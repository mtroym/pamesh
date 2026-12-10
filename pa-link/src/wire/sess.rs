//! 会话帧：`种类 u8 │ 通道 u32 │ 内容`，以及计量口径和到达时的检查。

use bytes::{BufMut, Bytes, BytesMut};

use crate::consts::{MAX_DATA, MAX_JSON_BLOB, MAX_REASON, MAX_SERVICE_NAME, METER_MIN, SFRAME_HDR};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FrameKind {
    Open = 0x01,
    Accept = 0x02,
    Reject = 0x03,
    Data = 0x04,
    Credit = 0x05,
    Close = 0x06,
    Ctrl = 0x07,
    Reset = 0x08,
    End = 0x09,
}

impl FrameKind {
    pub fn from_u8(b: u8) -> Option<Self> {
        Some(match b {
            0x01 => FrameKind::Open,
            0x02 => FrameKind::Accept,
            0x03 => FrameKind::Reject,
            0x04 => FrameKind::Data,
            0x05 => FrameKind::Credit,
            0x06 => FrameKind::Close,
            0x07 => FrameKind::Ctrl,
            0x08 => FrameKind::Reset,
            0x09 => FrameKind::End,
            _ => return None,
        })
    }

    /// 进重传缓冲的控制额度（CREDIT、CLOSE、RESET、END、CTRL、REJECT），其余（DATA、OPEN、ACCEPT）进普通额度。
    pub fn is_control(self) -> bool {
        matches!(self, FrameKind::Credit | FrameKind::Close | FrameKind::Reset | FrameKind::End | FrameKind::Ctrl | FrameKind::Reject)
    }
}

/// 计量（协议常量）：`max(种类 + 通道 + 内容 的字节数, 64)`。
pub fn meter(frame_len: usize) -> usize {
    frame_len.max(METER_MIN)
}

/// 编码一个会话帧。
pub fn encode(kind: FrameKind, ch: u32, content: &[u8]) -> Bytes {
    let mut b = BytesMut::with_capacity(SFRAME_HDR + content.len());
    b.put_u8(kind as u8);
    b.put_u32(ch);
    b.put_slice(content);
    b.freeze()
}

/// OPEN 的内容：`u8 len │ 服务名 │ 参数`。
pub fn encode_open(ch: u32, service: &str, params: &[u8]) -> Bytes {
    let mut c = Vec::with_capacity(1 + service.len() + params.len());
    c.push(service.len() as u8);
    c.extend_from_slice(service.as_bytes());
    c.extend_from_slice(params);
    encode(FrameKind::Open, ch, &c)
}

/// 服务名的字符规则：1–64 字节，`[a-z0-9._-]`。
pub fn valid_service_name(s: &[u8]) -> bool {
    !s.is_empty()
        && s.len() <= MAX_SERVICE_NAME
        && s.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

/// 到达时检查过的会话帧（内容的 JSON、UTF-8、通道状态交付时才查）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SFrame {
    pub kind: FrameKind,
    pub ch: u32,
    /// 内容（不含 5 字节头）。
    pub content: Bytes,
}

/// 到达时查不过 = 会话级违规。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArrivalError {
    TooShort,
    UnknownKind(u8),
    /// 通道 0 的规则不对：CTRL / END 必须在 0，其余必须 ≠ 0。
    Channel(FrameKind, u32),
    /// 内容长度不合会话帧的长度表。
    Length(FrameKind, usize),
}

/// SESS 一到就按会话帧的表查种类、通道 0 的规则和长度。
///
/// 规范的取舍（报告里列了）：会话帧的表把服务名的字符规则也写在「到达时查」一列，失败处理又写「服务名不合规 → REJECT
/// `nosvc`」。这里按更不伤会话的理解：**长度**（服务名 1–64 字节、参数 0–8192 字节）在到达时查，查不过是违规；
/// **字符**交付时查，不合规回 REJECT `nosvc`。
pub fn check_arrival(frame: &Bytes) -> Result<SFrame, ArrivalError> {
    if frame.len() < SFRAME_HDR {
        return Err(ArrivalError::TooShort);
    }
    let kind = FrameKind::from_u8(frame[0]).ok_or(ArrivalError::UnknownKind(frame[0]))?;
    let ch = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]);
    let content = frame.slice(SFRAME_HDR..);
    let n = content.len();
    let zero_ch = matches!(kind, FrameKind::Ctrl | FrameKind::End);
    if zero_ch != (ch == 0) {
        return Err(ArrivalError::Channel(kind, ch));
    }
    let ok = match kind {
        FrameKind::Open => {
            // u8 len │ 服务名 │ 参数：服务名 1–64 字节，参数 0–8192 字节
            match content.first() {
                Some(&l) => {
                    let l = l as usize;
                    (1..=MAX_SERVICE_NAME).contains(&l) && n > l && n - 1 - l <= MAX_JSON_BLOB
                }
                None => false,
            }
        }
        FrameKind::Accept => n <= MAX_JSON_BLOB,
        FrameKind::Reject | FrameKind::Close | FrameKind::Reset | FrameKind::End => n <= MAX_REASON,
        FrameKind::Data => (1..=MAX_DATA).contains(&n),
        FrameKind::Credit => n == 4 && u32::from_be_bytes([content[0], content[1], content[2], content[3]]) >= 1,
        FrameKind::Ctrl => (1..=MAX_JSON_BLOB).contains(&n),
    };
    if !ok {
        return Err(ArrivalError::Length(kind, n));
    }
    Ok(SFrame { kind, ch, content })
}

/// OPEN 内容拆成服务名和参数（到达时已经查过长度）。
pub fn split_open(content: &[u8]) -> (&[u8], &[u8]) {
    let l = content[0] as usize;
    (&content[1..1 + l], &content[1 + l..])
}

/// 原因：不是合法 UTF-8 当空串处理。
pub fn reason_text(content: &[u8]) -> (String, bool) {
    match std::str::from_utf8(content) {
        Ok(s) => (s.to_owned(), true),
        Err(_) => (String::new(), false),
    }
}

/// OPEN 参数、ACCEPT 结果（`docs/specs/link-protocol.md` §3.1）：空 = 没有；非空必须是一个合法的 UTF-8 JSON 值。`IgnoredAny` 跳过字符串时不查 UTF-8，
/// 所以先整体查一遍。
pub fn valid_json_blob(b: &[u8]) -> bool {
    b.is_empty() || (std::str::from_utf8(b).is_ok() && serde_json::from_slice::<serde::de::IgnoredAny>(b).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arr(kind: FrameKind, ch: u32, content: &[u8]) -> Result<SFrame, ArrivalError> {
        check_arrival(&encode(kind, ch, content))
    }

    #[test]
    fn meter_floor() {
        assert_eq!(meter(5), 64);
        assert_eq!(meter(6), 64);
        assert_eq!(meter(64), 64);
        assert_eq!(meter(65), 65);
        assert_eq!(meter(32773), 32773);
    }

    #[test]
    fn channel_zero_rules() {
        assert!(arr(FrameKind::Ctrl, 0, b"{}").is_ok());
        assert!(arr(FrameKind::Ctrl, 1, b"{}").is_err());
        assert!(arr(FrameKind::End, 0, b"").is_ok());
        assert!(arr(FrameKind::End, 2, b"").is_err());
        assert!(arr(FrameKind::Data, 0, b"x").is_err());
        assert!(arr(FrameKind::Reset, 0, b"").is_err());
    }

    #[test]
    fn lengths() {
        assert!(arr(FrameKind::Data, 1, b"").is_err());
        assert!(arr(FrameKind::Data, 1, &vec![0; MAX_DATA]).is_ok());
        assert!(arr(FrameKind::Data, 1, &vec![0; MAX_DATA + 1]).is_err());
        assert!(arr(FrameKind::Credit, 1, &1u32.to_be_bytes()).is_ok());
        assert!(arr(FrameKind::Credit, 1, &0u32.to_be_bytes()).is_err());
        assert!(arr(FrameKind::Credit, 1, &[0, 0, 1]).is_err());
        assert!(arr(FrameKind::Credit, 1, &[0, 0, 0, 1, 0]).is_err());
        assert!(arr(FrameKind::Reject, 1, &vec![b'a'; 256]).is_ok());
        assert!(arr(FrameKind::Reject, 1, &vec![b'a'; 257]).is_err());
        assert!(arr(FrameKind::Close, 1, &vec![b'a'; 257]).is_err());
        assert!(arr(FrameKind::End, 0, &vec![b'a'; 257]).is_err());
        assert!(arr(FrameKind::Accept, 1, &vec![b'1'; 8192]).is_ok());
        assert!(arr(FrameKind::Accept, 1, &vec![b'1'; 8193]).is_err());
        assert!(arr(FrameKind::Ctrl, 0, b"").is_err());
        assert!(arr(FrameKind::Ctrl, 0, &vec![b' '; 8193]).is_err());
        assert!(check_arrival(&encode_open(1, "rpc", b"")).is_ok());
        assert!(check_arrival(&encode_open(1, "", b"")).is_err());
        assert!(check_arrival(&encode_open(1, &"a".repeat(64), &vec![b'1'; 8192])).is_ok());
        assert!(check_arrival(&encode_open(1, &"a".repeat(65), b"")).is_err());
        assert!(check_arrival(&encode_open(1, "rpc", &vec![b'1'; 8193])).is_err());
        // len 字段比剩下的长
        assert!(arr(FrameKind::Open, 1, &[5, b'a']).is_err());
        assert!(arr(FrameKind::Open, 1, &[]).is_err());
        assert_eq!(check_arrival(&Bytes::from_static(&[0x0a, 0, 0, 0, 1])), Err(ArrivalError::UnknownKind(0x0a)));
        assert_eq!(check_arrival(&Bytes::from_static(&[0x04, 0, 0, 0])), Err(ArrivalError::TooShort));
    }

    #[test]
    fn service_names() {
        assert!(valid_service_name(b"term.attach"));
        assert!(valid_service_name(b"a-b_c.9"));
        assert!(!valid_service_name(b"Term"));
        assert!(!valid_service_name(b"a b"));
        assert!(!valid_service_name(b""));
    }

    #[test]
    fn json_blob() {
        assert!(valid_json_blob(b""));
        assert!(valid_json_blob(b"{\"a\":1}"));
        assert!(valid_json_blob(b"1"));
        assert!(!valid_json_blob(b"{"));
        assert!(!valid_json_blob(b"\xff"));
        assert!(!valid_json_blob(b"1 2"));
    }
}

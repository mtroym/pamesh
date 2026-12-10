//! 路由帧：Noise 传输消息解密后的明文 = `类型 u8 │ 内容`。

use bytes::{BufMut, Bytes, BytesMut};

use crate::consts::{MAX_BYE_REASON, MAX_PLAINTEXT, SESS_HDR, SFRAME_HDR};

pub const T_SESS: u8 = 0x01;
pub const T_ACK: u8 = 0x02;
pub const T_PING: u8 = 0x03;
pub const T_PONG: u8 = 0x04;
pub const T_BYE: u8 = 0x05;

/// 解出来的路由帧。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteFrame {
    /// `seq u64 │ ack u64 │ 会话帧`；`frame` 是会话帧本体（种类 + 通道 + 内容）。
    Sess {
        seq: u64,
        ack: u64,
        frame: Bytes,
    },
    Ack {
        ack: u64,
    },
    Ping {
        id: u64,
        ts_ms: u64,
    },
    /// 原样回 PING 的 16 字节。
    Pong {
        id: u64,
        ts_ms: u64,
    },
    /// 原因（ASCII，≤ 64 字节）；不是 ASCII 的原样留着，按「未知原因」处理。
    Bye {
        reason: Bytes,
    },
}

/// 路由帧格式错（未知类型、长度不对 → BYE `proto`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteFrameError {
    Empty,
    UnknownType(u8),
    BadLength(u8, usize),
}

pub fn decode(pt: Bytes) -> Result<RouteFrame, RouteFrameError> {
    let Some(&t) = pt.first() else { return Err(RouteFrameError::Empty) };
    let len = pt.len();
    let be = |o: usize| u64::from_be_bytes(pt[o..o + 8].try_into().unwrap_or([0; 8]));
    match t {
        T_SESS => {
            // 22–65519：头 17 字节 + 会话帧头 5 字节 + 内容
            if !(SESS_HDR + SFRAME_HDR..=MAX_PLAINTEXT).contains(&len) {
                return Err(RouteFrameError::BadLength(t, len));
            }
            Ok(RouteFrame::Sess { seq: be(1), ack: be(9), frame: pt.slice(SESS_HDR..) })
        }
        T_ACK => {
            if len != 9 {
                return Err(RouteFrameError::BadLength(t, len));
            }
            Ok(RouteFrame::Ack { ack: be(1) })
        }
        T_PING | T_PONG => {
            if len != 17 {
                return Err(RouteFrameError::BadLength(t, len));
            }
            let (id, ts_ms) = (be(1), be(9));
            Ok(if t == T_PING { RouteFrame::Ping { id, ts_ms } } else { RouteFrame::Pong { id, ts_ms } })
        }
        T_BYE => {
            if !(1..=1 + MAX_BYE_REASON).contains(&len) {
                return Err(RouteFrameError::BadLength(t, len));
            }
            Ok(RouteFrame::Bye { reason: pt.slice(1..) })
        }
        _ => Err(RouteFrameError::UnknownType(t)),
    }
}

/// SESS：`0x01 │ seq │ ack │ 会话帧`。
pub fn encode_sess(seq: u64, ack: u64, frame: &[u8]) -> Bytes {
    let mut b = BytesMut::with_capacity(SESS_HDR + frame.len());
    b.put_u8(T_SESS);
    b.put_u64(seq);
    b.put_u64(ack);
    b.put_slice(frame);
    b.freeze()
}

pub fn encode_ack(ack: u64) -> Bytes {
    let mut b = BytesMut::with_capacity(9);
    b.put_u8(T_ACK);
    b.put_u64(ack);
    b.freeze()
}

pub fn encode_ping(id: u64, ts_ms: u64) -> Bytes {
    encode_16(T_PING, id, ts_ms)
}

pub fn encode_pong(id: u64, ts_ms: u64) -> Bytes {
    encode_16(T_PONG, id, ts_ms)
}

fn encode_16(t: u8, a: u64, b2: u64) -> Bytes {
    let mut b = BytesMut::with_capacity(17);
    b.put_u8(t);
    b.put_u64(a);
    b.put_u64(b2);
    b.freeze()
}

/// BYE：原因超过 64 字节时截断（只会是本端的 bug，`ByeReason` 都很短）。
pub fn encode_bye(reason: &str) -> Bytes {
    let r = &reason.as_bytes()[..reason.len().min(MAX_BYE_REASON)];
    let mut b = BytesMut::with_capacity(1 + r.len());
    b.put_u8(T_BYE);
    b.put_slice(r);
    b.freeze()
}

/// BYE 的原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ByeReason {
    Close,
    Dead,
    Proto,
    Replaced,
    Roster,
    Busy,
    Lost,
    Revoked,
    /// 对方换了实例号（握手确认之后第 4 条）。叫 `newinc` 不叫 `replaced`：免得和保留集合的 `replaced` 一词两用。
    /// 属于「立即关」那一组。收到的一端结束这个会话（同 `lost`）。
    NewInc,
}

impl ByeReason {
    pub fn as_str(self) -> &'static str {
        match self {
            ByeReason::Close => "close",
            ByeReason::Dead => "dead",
            ByeReason::Proto => "proto",
            ByeReason::Replaced => "replaced",
            ByeReason::Roster => "roster",
            ByeReason::Busy => "busy",
            ByeReason::Lost => "lost",
            ByeReason::Revoked => "revoked",
            ByeReason::NewInc => "newinc",
        }
    }

    /// 解原因；未知的（包括空串、非 ASCII）返回 `None`（只关这条路由）。
    pub fn parse(b: &[u8]) -> Option<Self> {
        Some(match b {
            b"close" => ByeReason::Close,
            b"dead" => ByeReason::Dead,
            b"proto" => ByeReason::Proto,
            b"replaced" => ByeReason::Replaced,
            b"roster" => ByeReason::Roster,
            b"busy" => ByeReason::Busy,
            b"lost" => ByeReason::Lost,
            b"revoked" => ByeReason::Revoked,
            b"newinc" => ByeReason::NewInc,
            _ => return None,
        })
    }

    /// 发 BYE 的一端要不要等对方关：`close`、`replaced`、`roster`、`busy` 等；其余立即关。
    pub fn waits_for_peer(self) -> bool {
        matches!(self, ByeReason::Close | ByeReason::Replaced | ByeReason::Roster | ByeReason::Busy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let s = encode_sess(5, 3, &[4, 0, 0, 0, 1, 9]);
        assert_eq!(decode(s).unwrap(), RouteFrame::Sess { seq: 5, ack: 3, frame: Bytes::from_static(&[4, 0, 0, 0, 1, 9]) });
        assert_eq!(decode(encode_ack(7)).unwrap(), RouteFrame::Ack { ack: 7 });
        assert_eq!(decode(encode_ping(1, 2)).unwrap(), RouteFrame::Ping { id: 1, ts_ms: 2 });
        assert_eq!(decode(encode_pong(1, 2)).unwrap(), RouteFrame::Pong { id: 1, ts_ms: 2 });
        assert_eq!(decode(encode_bye("dead")).unwrap(), RouteFrame::Bye { reason: Bytes::from_static(b"dead") });
        assert_eq!(decode(encode_bye("")).unwrap(), RouteFrame::Bye { reason: Bytes::new() });
    }

    #[test]
    fn lengths_checked() {
        // SESS 至少 22 字节（会话帧至少 5 字节头）
        let short = encode_sess(1, 0, &[4, 0, 0, 0]);
        assert_eq!(short.len(), 21);
        assert_eq!(decode(short), Err(RouteFrameError::BadLength(T_SESS, 21)));
        assert!(decode(Bytes::from(vec![T_SESS; MAX_PLAINTEXT + 1])).is_err());
        assert!(decode(Bytes::from(vec![T_SESS; MAX_PLAINTEXT])).is_ok());
        assert!(decode(Bytes::from_static(&[T_ACK, 0, 0, 0, 0, 0, 0, 0])).is_err());
        assert!(decode(Bytes::from_static(&[T_ACK, 0, 0, 0, 0, 0, 0, 0, 0, 0])).is_err());
        assert!(decode(Bytes::from(vec![T_PING; 16])).is_err());
        assert!(decode(Bytes::from(vec![T_PONG; 18])).is_err());
        assert!(decode(Bytes::from(vec![T_BYE; 66])).is_err());
        assert!(decode(Bytes::from(vec![T_BYE; 65])).is_ok());
        assert_eq!(decode(Bytes::from_static(&[0x06])), Err(RouteFrameError::UnknownType(6)));
        assert_eq!(decode(Bytes::new()), Err(RouteFrameError::Empty));
    }

    #[test]
    fn bye_reasons() {
        for r in [
            ByeReason::Close,
            ByeReason::Dead,
            ByeReason::Proto,
            ByeReason::Replaced,
            ByeReason::Roster,
            ByeReason::Busy,
            ByeReason::Lost,
            ByeReason::Revoked,
            ByeReason::NewInc,
        ] {
            assert_eq!(ByeReason::parse(r.as_str().as_bytes()), Some(r));
        }
        assert_eq!(ByeReason::parse(b"idle"), None);
        assert_eq!(ByeReason::parse(b""), None);
        assert!(ByeReason::Close.waits_for_peer() && ByeReason::Busy.waits_for_peer());
        assert!(!ByeReason::Dead.waits_for_peer() && !ByeReason::Lost.waits_for_peer());
        assert!(!ByeReason::NewInc.waits_for_peer() && ByeReason::Replaced.waits_for_peer());
    }
}

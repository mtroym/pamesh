//! STUN 客户端（`srflx` 候选；RFC 8489 的 Binding），报文原语复用 [`pa_proto::stun`]。
//!
//! - 编解码：生成 Binding 请求（20 字节，不带属性）；解析回应（成功回应的 `XOR-MAPPED-ADDRESS`，IPv4 / IPv6；
//!   错误回应的 `ERROR-CODE`）；[`looks_like_stun`] 是 UDP 分流第 2 条的签名（`transport::udp::classify` 用它）。
//! - [`Query`]：一次查询的重试和超时，纯状态机（输入时刻和收到的包，输出要发的包或者结果；不碰网络、不起任务）。
//!   每次等 1.5 秒、重试 2 次，一共发 3 次、最多 4.5 秒（重传用同一个事务 ID）；只认来源等于服务器地址、
//!   事务 ID 对得上的回应：成功回应取地址，错误回应让这次查询当场结束，别的一律丢掉（同一个套接字上什么都收得到）。
//!
//! 解析照 RFC 8489 §5、§14：
//! - 头：首字节最高两位是 0、magic cookie、长度是 4 的倍数且等于实际长度；
//! - 属性按 4 字节补齐；长度越界算格式错；
//! - 不认识的「必须理解」的属性（类型 < 0x8000）：整条回应作废（RFC 8489 §6.3.3）；不认识的「可选」属性跳过；
//! - `MESSAGE-INTEGRITY` 之后的属性除了 `MESSAGE-INTEGRITY-SHA256`、`FINGERPRINT` 都忽略（RFC 8489 §14.5）；
//!   不验 `MESSAGE-INTEGRITY`（请求不带凭据，服务器也不会带）；
//! - `FINGERPRINT` 有就验（CRC-32 异或 0x5354554e，RFC 8489 §14.7），必须是最后一个属性。
//!
//! 不做的：长期 / 短期凭据、`ALTERNATE-SERVER` 重定向（300 系错误回应照样丢掉、等超时）、RFC 3489 的
//! `MAPPED-ADDRESS` 退路（只取 `XOR-MAPPED-ADDRESS`；只带 `MAPPED-ADDRESS` 的回应当格式错）。

use std::net::SocketAddr;
use std::time::Duration;
use tokio::time::Instant;

pub use pa_proto::stun::{
    BINDING_ERROR, BINDING_REQUEST, BINDING_SUCCESS, FINGERPRINT_XOR, HEADER_LEN, MAGIC_COOKIE, TxId, attr, crc32, looks_like_stun,
};

/// 「必须理解」的属性里认识的那些（类型 < 0x8000 的，不在这里就整条作废）。
fn known_required(t: u16) -> bool {
    use attr::*;
    matches!(
        t,
        MAPPED_ADDRESS
            | RESPONSE_ADDRESS
            | CHANGE_REQUEST
            | SOURCE_ADDRESS
            | CHANGED_ADDRESS
            | USERNAME
            | MESSAGE_INTEGRITY
            | ERROR_CODE
            | UNKNOWN_ATTRIBUTES
            | REALM
            | NONCE
            | MESSAGE_INTEGRITY_SHA256
            | PASSWORD_ALGORITHM
            | USERHASH
            | XOR_MAPPED_ADDRESS
            | PRIORITY
            | USE_CANDIDATE
            | PADDING
            | RESPONSE_PORT
    )
}

/// 格式错的种类（只用于诊断和测试）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StunError {
    /// 不满足分流用的签名（不是 STUN）。
    #[error("not stun")]
    NotStun,
    /// 消息类型不是期望的那种。
    #[error("unexpected message type {0:#06x}")]
    Type(u16),
    /// 属性的长度越界、补齐不对。
    #[error("truncated attribute")]
    Truncated,
    /// 不认识的「必须理解」的属性。
    #[error("unknown comprehension-required attribute {0:#06x}")]
    UnknownRequired(u16),
    /// `FINGERPRINT` 不对、或者不是最后一个属性。
    #[error("bad fingerprint")]
    Fingerprint,
    /// 成功回应里没有 `XOR-MAPPED-ADDRESS`。
    #[error("no xor-mapped-address")]
    NoMappedAddress,
    /// 地址属性的族、长度不对。
    #[error("bad address attribute")]
    BadAddress,
    /// `ERROR-CODE` 格式不对（错误回应里没有、或者长度不够）。
    #[error("bad error-code")]
    BadErrorCode,
}

/// 生成一个 Binding 请求：20 字节的头，不带属性（RFC 8489 §6.1：不带凭据的请求不需要任何属性）。
pub fn binding_request(txid: &TxId) -> [u8; HEADER_LEN] {
    pa_proto::stun::encode_binding_request(txid)
}

/// 解开的一条消息：类型、事务 ID、属性（MESSAGE-INTEGRITY 之后该忽略的已经去掉）。
#[derive(Debug)]
pub struct Message<'a> {
    pub typ: u16,
    pub txid: TxId,
    pub attrs: Vec<(u16, &'a [u8])>,
}

impl<'a> Message<'a> {
    /// 第一个这个类型的属性。
    pub fn get(&self, t: u16) -> Option<&'a [u8]> {
        self.attrs.iter().find(|(k, _)| *k == t).map(|(_, v)| *v)
    }
}

/// 解析一条消息：复用 [`pa_proto::stun::AttrIter`] 查头、属性边界与 `FINGERPRINT`，再按 `pa-link` 策略判必须理解属性。
pub fn parse(d: &[u8]) -> Result<Message<'_>, StunError> {
    use pa_proto::stun::{AttrIter, ParseError};
    let (hdr, iter) = AttrIter::new(d, usize::MAX, usize::MAX).map_err(|e| match e {
        ParseError::Short | ParseError::TooBig | ParseError::NotStun | ParseError::Cookie | ParseError::Length => StunError::NotStun,
        ParseError::TruncatedAttr | ParseError::TooManyAttrs => StunError::Truncated,
        ParseError::BadFingerprint => StunError::Fingerprint,
    })?;
    let mut attrs = Vec::new();
    let mut after_mi = false;
    for item in iter {
        let a = item.map_err(|e| match e {
            ParseError::BadFingerprint => StunError::Fingerprint,
            _ => StunError::Truncated,
        })?;
        if a.typ == attr::FINGERPRINT {
            attrs.push((a.typ, a.value));
        } else if after_mi && a.typ != attr::MESSAGE_INTEGRITY_SHA256 {
            // MESSAGE-INTEGRITY 之后的属性忽略（RFC 8489 §14.5），不查认不认识
        } else {
            if a.typ < 0x8000 && !known_required(a.typ) {
                return Err(StunError::UnknownRequired(a.typ));
            }
            if a.typ == attr::MESSAGE_INTEGRITY || a.typ == attr::MESSAGE_INTEGRITY_SHA256 {
                after_mi = true;
            }
            attrs.push((a.typ, a.value));
        }
    }
    Ok(Message { typ: hdr.typ, txid: hdr.txid, attrs })
}

/// 一条回应。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Response {
    /// 成功回应：服务器看到的来源（`XOR-MAPPED-ADDRESS`）。
    Success(SocketAddr),
    /// 错误回应：错误码（300–699）和原因短语。
    Error { code: u16, reason: String },
}

/// 解析一条 Binding 回应（成功或错误）。不核对事务 ID（调用方按自己记的核对，见 [`Query`]）。
pub fn parse_response(d: &[u8]) -> Result<(TxId, Response), StunError> {
    let m = parse(d)?;
    match m.typ {
        BINDING_SUCCESS => {
            let v = m.get(attr::XOR_MAPPED_ADDRESS).ok_or(StunError::NoMappedAddress)?;
            Ok((m.txid, Response::Success(decode_xor_addr(v, &m.txid)?)))
        }
        BINDING_ERROR => {
            let v = m.get(attr::ERROR_CODE).ok_or(StunError::BadErrorCode)?;
            if v.len() < 4 {
                return Err(StunError::BadErrorCode);
            }
            let code = (v[2] & 0x07) as u16 * 100 + v[3] as u16;
            let reason = String::from_utf8_lossy(&v[4..]).into_owned();
            Ok((m.txid, Response::Error { code, reason }))
        }
        t => Err(StunError::Type(t)),
    }
}

/// 解析一个 Binding 请求，返回事务 ID（假 STUN 服务器和测试用）。
pub fn parse_binding_request(d: &[u8]) -> Result<TxId, StunError> {
    let m = parse(d)?;
    if m.typ != BINDING_REQUEST {
        return Err(StunError::Type(m.typ));
    }
    Ok(m.txid)
}

/// 解 `XOR-MAPPED-ADDRESS`（RFC 8489 §14.2），直接复用 [`pa_proto::stun::decode_xor_addr_raw`]。
pub fn decode_xor_addr(v: &[u8], txid: &TxId) -> Result<SocketAddr, StunError> {
    pa_proto::stun::decode_xor_addr_raw(v, txid).ok_or(StunError::BadAddress)
}

/// 编 `XOR-MAPPED-ADDRESS` 的值（[`decode_xor_addr`] 的反函数）。IPv4-mapped 的 IPv6 地址先显式还原成 IPv4 后调用原始编码器。
pub fn encode_xor_addr(a: SocketAddr, txid: &TxId) -> Vec<u8> {
    let mut buf = [0u8; 20];
    let n = pa_proto::stun::encode_xor_addr_raw(canonical(a), txid, &mut buf);
    buf[..n].to_vec()
}

/// 拼一条消息：头 + 属性（自动补齐），`fingerprint` 为真时最后加 `FINGERPRINT`。给假 STUN 服务器和测试用。
pub fn encode(typ: u16, txid: &TxId, attrs: &[(u16, &[u8])], fingerprint: bool) -> Vec<u8> {
    let mut b = Vec::with_capacity(HEADER_LEN + 64);
    b.extend_from_slice(&typ.to_be_bytes());
    b.extend_from_slice(&[0, 0]);
    b.extend_from_slice(&MAGIC_COOKIE);
    b.extend_from_slice(txid);
    for (t, v) in attrs {
        b.extend_from_slice(&t.to_be_bytes());
        b.extend_from_slice(&(v.len() as u16).to_be_bytes());
        b.extend_from_slice(v);
        b.resize(b.len().next_multiple_of(4), 0);
    }
    let set_len = |b: &mut Vec<u8>, extra: usize| {
        let l = (b.len() + extra - HEADER_LEN) as u16;
        b[2..4].copy_from_slice(&l.to_be_bytes());
    };
    if fingerprint {
        set_len(&mut b, 8);
        let crc = crc32(&b) ^ FINGERPRINT_XOR;
        b.extend_from_slice(&attr::FINGERPRINT.to_be_bytes());
        b.extend_from_slice(&4u16.to_be_bytes());
        b.extend_from_slice(&crc.to_be_bytes());
    } else {
        set_len(&mut b, 0);
    }
    b
}

/// 一条 Binding 成功回应（假 STUN 服务器用）：`XOR-MAPPED-ADDRESS`，可选 `SOFTWARE` 和 `FINGERPRINT`。
pub fn binding_success(txid: &TxId, mapped: SocketAddr, software: Option<&str>, fingerprint: bool) -> Vec<u8> {
    if software.is_none() && fingerprint {
        let mut out = [0u8; pa_proto::stun::MAX_RESP];
        let n = pa_proto::stun::encode_binding_success(txid, canonical(mapped), &mut out);
        return out[..n].to_vec();
    }
    let xma = encode_xor_addr(mapped, txid);
    let mut attrs: Vec<(u16, &[u8])> = Vec::new();
    if let Some(s) = software {
        attrs.push((attr::SOFTWARE, s.as_bytes()));
    }
    attrs.push((attr::XOR_MAPPED_ADDRESS, &xma));
    encode(BINDING_SUCCESS, txid, &attrs, fingerprint)
}

// ═════════════ 一次查询的状态机 ═════════════

/// 重试和超时（1.5 秒超时、重试 2 次）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueryConfig {
    /// 每发一次等多久。
    pub timeout: Duration,
    /// 第一次之外再发几次（同一个事务 ID，RFC 8489 §6.2.1：重传不换事务 ID）。
    pub retries: u32,
}

impl Default for QueryConfig {
    fn default() -> Self {
        QueryConfig { timeout: Duration::from_millis(1500), retries: 2 }
    }
}

/// [`Query`] 要做的事。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Output {
    /// 发这个请求（第几次：1 是第一次）。往 IPv4 地址发时，双栈套接字要转成 IPv4-mapped，调用方转。
    Send { to: SocketAddr, data: [u8; HEADER_LEN], nth: u32 },
    /// 一次都没等到算数的回应，查询失败。
    TimedOut,
}

/// 收到的包为什么不算数（诊断用）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ignored {
    /// 查询还没开始、或者已经结束。
    NotActive,
    /// 来源不是本端发往的那个服务器地址。
    WrongSource,
    /// 不是 STUN、格式错。
    Malformed(StunError),
    /// 事务 ID 对不上。
    OtherTxid,
    /// 错误回应：事务 ID 对得上、来源是那个服务器的，这次查询当场结束（[`Query::is_done`]），算没拿到。
    ErrorResponse(u16),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Idle,
    Waiting { deadline: Instant },
    Done,
}

/// 一次 STUN 查询（一个服务器地址、一个事务 ID）。IPv4、IPv6 各查一次就是两个 `Query`。
///
/// 用法：[`start`](Query::start) 拿到第一个要发的包；之后每到 [`deadline`](Query::deadline) 调
/// [`on_timeout`](Query::on_timeout)（重发或者失败）；收到的 STUN 包交给 [`on_packet`](Query::on_packet)，
/// 返回 `Ok(地址)` 就成功结束。
#[derive(Clone, Debug)]
pub struct Query {
    server: SocketAddr,
    txid: TxId,
    cfg: QueryConfig,
    sent: u32,
    state: State,
}

impl Query {
    /// `server` 先把 IPv4-mapped 还原成 IPv4（比较之前先还原）。
    pub fn new(server: SocketAddr, txid: TxId, cfg: QueryConfig) -> Query {
        Query { server: canonical(server), txid, cfg, sent: 0, state: State::Idle }
    }

    pub fn server(&self) -> SocketAddr {
        self.server
    }

    pub fn txid(&self) -> &TxId {
        &self.txid
    }

    /// 已经发了几次。
    pub fn sent(&self) -> u32 {
        self.sent
    }

    pub fn is_done(&self) -> bool {
        self.state == State::Done
    }

    /// 开始：发第一次。已经开始过的返回 `None`。
    pub fn start(&mut self, now: Instant) -> Option<Output> {
        if self.state != State::Idle {
            return None;
        }
        Some(self.transmit(now))
    }

    /// 下一次要调 [`on_timeout`](Query::on_timeout) 的时刻；没在等时是 `None`。
    pub fn deadline(&self) -> Option<Instant> {
        match self.state {
            State::Waiting { deadline } => Some(deadline),
            _ => None,
        }
    }

    /// 到点了：还能重试就重发（同一个事务 ID），发满了就失败。没到点、或者不在等，返回 `None`。
    pub fn on_timeout(&mut self, now: Instant) -> Option<Output> {
        let State::Waiting { deadline } = self.state else { return None };
        if now < deadline {
            return None;
        }
        if self.sent > self.cfg.retries {
            self.state = State::Done;
            return Some(Output::TimedOut);
        }
        Some(self.transmit(now))
    }

    /// 收到一个包（`from` 是它的来源，IPv4-mapped 的会先还原）。成功回应就结束、返回服务器看到的地址；
    /// 错误回应也结束（返回 `Err(ErrorResponse)`，之后 [`is_done`](Query::is_done)），别的都不算数，查询照常等。
    pub fn on_packet(&mut self, from: SocketAddr, data: &[u8]) -> Result<SocketAddr, Ignored> {
        if !matches!(self.state, State::Waiting { .. }) {
            return Err(Ignored::NotActive);
        }
        if canonical(from) != self.server {
            return Err(Ignored::WrongSource);
        }
        let (txid, resp) = parse_response(data).map_err(Ignored::Malformed)?;
        if txid != self.txid {
            return Err(Ignored::OtherTxid);
        }
        match resp {
            Response::Success(a) => {
                self.state = State::Done;
                Ok(canonical(a))
            }
            // 错误回应让这次查询当场结束、算没拿到（同一个请求重传只会拿到同一个错误）
            Response::Error { code, .. } => {
                self.state = State::Done;
                Err(Ignored::ErrorResponse(code))
            }
        }
    }

    fn transmit(&mut self, now: Instant) -> Output {
        const MAX_TIMEOUT: Duration = Duration::from_secs(365 * 24 * 3600);
        self.sent += 1;
        // QueryConfig::timeout 设成极大值（如 Duration::MAX）时不溢出 panic
        let deadline = now.checked_add(self.cfg.timeout).or_else(|| now.checked_add(MAX_TIMEOUT)).unwrap_or(now);
        self.state = State::Waiting { deadline };
        Output::Send { to: self.server, data: binding_request(&self.txid), nth: self.sent }
    }
}

fn canonical(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(a.ip().to_canonical(), a.port())
}

#[cfg(test)]
mod tests;

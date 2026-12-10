//! TURN 用的 STUN 报文编解码（格式是 RFC 8489，方法和属性是 RFC 8656）和 ChannelData（RFC 8656 §12）。
//!
//! 为什么自己写、不用依赖树里的 `rtc-stun` / `rtc-turn` 的 `proto`：每个字节都来自公网，
//! 解析这一层要能证明不 panic、不越界、不按包分配；`stun.rs` 已经有一份这样写的 Binding 解析和 `junk_never_panics` 的口径，
//! 照它写只多几百行。`rtc-stun` 的解码按属性分配 `Vec`、出错路径多，而且会把 `rtc-crypto` 一整套 DTLS / SRTP 的密码学
//! 带进 pa-hub 的二进制。`rtc-turn`、`rtc-stun`、`webrtc` 隔离在独立测试包 `pa-interop-tests` 里当黑盒客户端用：两份独立的实现互相核对。
//!
//! 解析（`parse`）的规则：
//! - 至少 20 字节、不超过 `MAX_MSG`；首字节最高两位是 0；magic cookie 对；头里的长度是 4 的倍数、加 20 等于整个报文；
//! - 属性先查边界再取值（值补齐到 4 的倍数）；最多记 `MAX_ATTRS` 个，多了算格式不对（不按包分配，表是定长数组）；
//! - `MESSAGE-INTEGRITY` 必须正好 20 字节，记下位置；它后面的属性除了 `FINGERPRINT` 一律不看（RFC 8489 §14.5，
//!   `MESSAGE-INTEGRITY-SHA256` 也在内：我们不支持它，见 `check_mi`）；
//! - `FINGERPRINT` 必须正好 4 字节、是最后一个，CRC 要对（有就验）。
//!
//! 格式不对的一律静默丢掉（调用方只记一个 `bad`），不回错误：回错误就是给伪造来源的包放大。

use std::net::SocketAddr;

pub(crate) use pa_proto::stun::HEADER_LEN as HEADER;
use pa_proto::stun::{self, AttrIter, FINGERPRINT_XOR, MAGIC_COOKIE as COOKIE, ParseError, TxId as ProtoTxId, crc32};
use ring::hmac;
use subtle::ConstantTimeEq;

/// 收的 STUN 报文最长多少字节（UDP 的数据报、TCP 上的一帧都按它）。最大的正常报文是带满 `MAX_DATA` 的 Send indication：
/// 头 20 + `XOR-PEER-ADDRESS` 12 + `DATA` 4 + 1500 + 可能的 `FINGERPRINT` 8 = 1544 字节。更长的丢掉（TCP 上断开）。
pub(crate) const MAX_MSG: usize = 2048;
/// 一个包最多转多少字节的应用数据（Send / Data indication 的 `DATA`、ChannelData 的数据）。WebRTC 的包（SRTP、DTLS、
/// SCTP）都在 1200 字节上下，1500 是以太网的 MTU。更长的丢掉（TCP 上断开），RFC 8656 允许服务端不转太大的包。
pub(crate) const MAX_DATA: usize = 1500;
/// 一个报文最多记多少个属性（`MESSAGE-INTEGRITY`、`FINGERPRINT` 不算）。正常的 TURN 请求不到 10 个。
pub(crate) const MAX_ATTRS: usize = 32;

/// 事务 ID（96 位）。
pub(crate) type TxId = ProtoTxId;

/// 报文的类别（RFC 8489 §5）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Class {
    Request,
    Indication,
    Success,
    Error,
}

/// 方法（RFC 8656 §17）。
pub(crate) mod method {
    pub(crate) const BINDING: u16 = 0x001;
    pub(crate) const ALLOCATE: u16 = 0x003;
    pub(crate) const REFRESH: u16 = 0x004;
    pub(crate) const SEND: u16 = 0x006;
    pub(crate) const DATA: u16 = 0x007;
    pub(crate) const CREATE_PERMISSION: u16 = 0x008;
    pub(crate) const CHANNEL_BIND: u16 = 0x009;
}

/// 属性类型（复用 `pa_proto::stun::attr`，RFC 8489 §18.3、RFC 8656 §18）。
pub(crate) mod attr {
    pub(crate) use pa_proto::stun::attr::{
        ADDITIONAL_ADDRESS_FAMILY, CHANNEL_NUMBER, DATA, DONT_FRAGMENT, ERROR_CODE, EVEN_PORT, FINGERPRINT, LIFETIME, MESSAGE_INTEGRITY,
        MESSAGE_INTEGRITY_SHA256, NONCE, PASSWORD_ALGORITHM, REALM, REQUESTED_ADDRESS_FAMILY, REQUESTED_TRANSPORT, RESERVATION_TOKEN,
        UNKNOWN_ATTRIBUTES, USERNAME, XOR_MAPPED_ADDRESS, XOR_PEER_ADDRESS, XOR_RELAYED_ADDRESS,
    };
}

/// 方法和类别拼成头里的类型（RFC 8489 §5：类别的两位夹在方法的位中间）。
pub(crate) const fn msg_type(method: u16, class: Class) -> u16 {
    let c: u16 = match class {
        Class::Request => 0,
        Class::Indication => 1,
        Class::Success => 2,
        Class::Error => 3,
    };
    (method & 0x000F) | ((method & 0x0070) << 1) | ((method & 0x0F80) << 2) | ((c & 1) << 4) | ((c & 2) << 7)
}

fn split_type(t: u16) -> (u16, Class) {
    let method = (t & 0x000F) | ((t & 0x00E0) >> 1) | ((t & 0x3E00) >> 2);
    let class = match ((t >> 4) & 1) | ((t >> 7) & 2) {
        0 => Class::Request,
        1 => Class::Indication,
        2 => Class::Success,
        _ => Class::Error,
    };
    (method, class)
}

/// 报文为什么不收（单测核对用；线上只记 `bad`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Bad {
    /// 不到 20 字节
    Short,
    /// 超过 `MAX_MSG`
    TooBig,
    /// 首字节最高两位不是 0
    NotStun,
    /// 没有 magic cookie
    Cookie,
    /// 头里的长度不是 4 的倍数，或者加 20 不等于报文长度
    Length,
    /// 属性的长度越界
    Attr,
    /// 属性超过 `MAX_ATTRS` 个
    TooMany,
    /// `FINGERPRINT` 不对、长度不对、不是最后一个
    Fingerprint,
    /// `MESSAGE-INTEGRITY` 不是 20 字节
    Integrity,
}

#[derive(Clone, Copy, Default)]
struct At {
    t: u16,
    off: u16,
    len: u16,
}

/// 解析好的报文：属性只记位置（指回原来的字节），不复制。
pub(crate) struct Msg<'a> {
    pub(crate) d: &'a [u8],
    pub(crate) class: Class,
    pub(crate) method: u16,
    pub(crate) txid: TxId,
    /// `MESSAGE-INTEGRITY` 这个属性（属性头）在报文里的偏移
    pub(crate) mi: Option<usize>,
    /// 带了（对的）`FINGERPRINT`：回应也带
    pub(crate) fingerprint: bool,
    n: usize,
    at: [At; MAX_ATTRS],
}

impl<'a> Msg<'a> {
    /// 第一个 `t` 类型的属性的值（RFC 8489 §14：重复的只看第一个）。
    pub(crate) fn get(&self, t: u16) -> Option<&'a [u8]> {
        self.all(t).next()
    }

    pub(crate) fn has(&self, t: u16) -> bool {
        self.types().any(|x| x == t)
    }

    /// 所有 `t` 类型的属性的值（CreatePermission 可以带几个 `XOR-PEER-ADDRESS`）。
    pub(crate) fn all(&self, t: u16) -> impl Iterator<Item = &'a [u8]> + '_ {
        let d = self.d;
        self.at[..self.n].iter().filter(move |a| a.t == t).filter_map(move |a| d.get(a.off as usize..a.off as usize + a.len as usize))
    }

    /// 记下来的属性类型（`MESSAGE-INTEGRITY`、`FINGERPRINT` 和 MI 之后的不在内）。
    pub(crate) fn types(&self) -> impl Iterator<Item = u16> + '_ {
        self.at[..self.n].iter().map(|a| a.t)
    }
}

fn map_err(e: ParseError) -> Bad {
    match e {
        ParseError::Short => Bad::Short,
        ParseError::TooBig => Bad::TooBig,
        ParseError::NotStun => Bad::NotStun,
        ParseError::Cookie => Bad::Cookie,
        ParseError::Length => Bad::Length,
        ParseError::TruncatedAttr => Bad::Attr,
        ParseError::TooManyAttrs => Bad::TooMany,
        ParseError::BadFingerprint => Bad::Fingerprint,
    }
}

/// 解析一个 STUN 报文（复用 `pa_proto::stun::AttrIter`，规则见模块文档）。不许 panic：头从定长数组里读，属性一律先查边界。
pub(crate) fn parse(d: &[u8]) -> Result<Msg<'_>, Bad> {
    let (hdr, mut it) = AttrIter::new(d, MAX_MSG, MAX_ATTRS).map_err(map_err)?;
    let (method, class) = split_type(hdr.typ);
    let mut m = Msg { d, class, method, txid: hdr.txid, mi: None, fingerprint: false, n: 0, at: [At::default(); MAX_ATTRS] };
    for item in &mut it {
        let a = item.map_err(map_err)?;
        match a.typ {
            attr::FINGERPRINT => {}
            // MESSAGE-INTEGRITY 之后的（MESSAGE-INTEGRITY-SHA256 也一样）不看
            _ if m.mi.is_some() => {}
            attr::MESSAGE_INTEGRITY => {
                if a.value.len() != 20 {
                    return Err(Bad::Integrity);
                }
                m.mi = Some(a.offset);
            }
            _ => {
                let Some(slot) = m.at.get_mut(m.n) else { return Err(Bad::TooMany) };
                // offset + 4 + value.len() 不超过报文长度（≤ 2048），放得进 u16
                *slot = At { t: a.typ, off: (a.offset + 4) as u16, len: a.value.len() as u16 };
                m.n += 1;
            }
        }
    }
    m.fingerprint = it.has_fingerprint();
    Ok(m)
}

/// 长期凭据的 `MESSAGE-INTEGRITY`（RFC 8489 §14.5：HMAC-SHA1，密钥是 `turn::auth::long_term_key`）对不对。HMAC 盖住
/// 报文开头到这个属性之前，头里的长度按「到这个属性为止」算。比较必须使用 `subtle::ConstantTimeEq` 常数时间比较。
///
/// 只支持 SHA1 的这个：Chrome（libwebrtc）、Safari 和 webrtc-rs 0.21.1（`rtc-stun` 的 `MessageIntegrity`）发的都是它；
/// RFC 8489 的 `MESSAGE-INTEGRITY-SHA256` 要服务端先在 401 的 NONCE 里带「安全特性」的前缀（`obMatJos2`）告诉客户端，
/// 我们的 NONCE 是十六进制、不会带这个前缀，照 RFC 客户端就只用 SHA1 这个（RFC 8489 §9.2.3.1）。
pub(crate) fn check_mi(m: &Msg<'_>, key: &[u8]) -> bool {
    let Some(o) = m.mi else { return false };
    let (Some(h), Some(body), Some(got)) = (m.d.first_chunk::<HEADER>(), m.d.get(HEADER..o), m.d.get(o + 4..o + 24)) else {
        return false;
    };
    let mut h = *h;
    // o + 24 - 20 不超过报文长度
    h[2..4].copy_from_slice(&((o + 24 - HEADER) as u16).to_be_bytes());
    let mac_key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
    let mut ctx = hmac::Context::with_key(&mac_key);
    ctx.update(&h);
    ctx.update(body);
    let expected = ctx.sign();
    bool::from(expected.as_ref().ct_eq(got))
}

/// 拼报文：属性按顺序追加、补齐，头里的长度随时更新。`integrity`、`fingerprint` 要放在最后（先 MI 再 FINGERPRINT）。
pub(crate) struct Builder {
    b: Vec<u8>,
}

impl Builder {
    pub(crate) fn new(method: u16, class: Class, txid: &TxId) -> Builder {
        let mut b = Vec::with_capacity(96);
        b.extend_from_slice(&msg_type(method, class).to_be_bytes());
        b.extend_from_slice(&[0, 0]);
        b.extend_from_slice(&COOKIE);
        b.extend_from_slice(txid);
        Builder { b }
    }

    /// 头里的长度设成「现在的属性 + `extra`」。
    fn set_len(&mut self, extra: usize) {
        let l = (self.b.len() - HEADER + extra) as u16;
        self.b[2..4].copy_from_slice(&l.to_be_bytes());
    }

    pub(crate) fn attr(&mut self, t: u16, v: &[u8]) -> &mut Builder {
        self.b.extend_from_slice(&t.to_be_bytes());
        self.b.extend_from_slice(&(v.len() as u16).to_be_bytes());
        self.b.extend_from_slice(v);
        self.b.resize(self.b.len().next_multiple_of(4), 0);
        self.set_len(0);
        self
    }

    pub(crate) fn u32(&mut self, t: u16, v: u32) -> &mut Builder {
        self.attr(t, &v.to_be_bytes())
    }

    /// `XOR-MAPPED-ADDRESS` 这类异或过的地址（IPv4-mapped 不还原：调用方给什么写什么）。
    pub(crate) fn xor_addr(&mut self, t: u16, a: SocketAddr) -> &mut Builder {
        let mut txid = [0u8; 12];
        txid.copy_from_slice(&self.b[8..20]);
        let v = encode_xor(a, &txid);
        self.attr(t, &v)
    }

    /// `ERROR-CODE`（RFC 8489 §14.8）：类别（百位）和号码分开写，后面是原因（UTF-8，越短越好：放大倍数）。
    pub(crate) fn error(&mut self, code: u16, reason: &str) -> &mut Builder {
        let mut v = vec![0, 0, (code / 100) as u8, (code % 100) as u8];
        v.extend_from_slice(reason.as_bytes());
        self.attr(attr::ERROR_CODE, &v)
    }

    pub(crate) fn unknown(&mut self, ts: &[u16]) -> &mut Builder {
        let v: Vec<u8> = ts.iter().flat_map(|t| t.to_be_bytes()).collect();
        self.attr(attr::UNKNOWN_ATTRIBUTES, &v)
    }

    /// 追加 `MESSAGE-INTEGRITY`（HMAC-SHA1，`key` 是长期凭据的密钥）。
    pub(crate) fn integrity(&mut self, key: &[u8]) -> &mut Builder {
        self.set_len(24);
        let mac_key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
        let tag = hmac::sign(&mac_key, &self.b);
        self.attr(attr::MESSAGE_INTEGRITY, tag.as_ref())
    }

    pub(crate) fn fingerprint(&mut self) -> &mut Builder {
        self.set_len(8);
        let c = crc32(&self.b) ^ FINGERPRINT_XOR;
        self.attr(attr::FINGERPRINT, &c.to_be_bytes())
    }

    pub(crate) fn finish(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.b)
    }
}

/// 异或地址的值（RFC 8489 §14.2，按原族编码，不做 `.to_canonical()`）。
pub(crate) fn encode_xor(a: SocketAddr, txid: &TxId) -> Vec<u8> {
    let mut buf = [0u8; 20];
    let n = stun::encode_xor_addr_raw(a, txid, &mut buf);
    buf[..n].to_vec()
}

/// 解异或地址（按原族解码，严禁 `.to_canonical()`）：IPv4-mapped 之类原样交给对端过滤（`turn::peer`），
/// 由它按「伪装成 IPv6 的 IPv4」拒掉（守住 CVE-2026-27624 防线）。
pub(crate) fn decode_xor(v: &[u8], txid: &TxId) -> Option<SocketAddr> {
    stun::decode_xor_addr_raw(v, txid)
}

/// ChannelData 的通道号范围（RFC 8656 §12：0x4000–0x4FFF；0x5000–0x7FFF 是保留的）。
pub(crate) const CHAN_MIN: u16 = 0x4000;
pub(crate) const CHAN_MAX: u16 = 0x4FFF;

/// 收到的 ChannelData：(通道号, 数据)。号不在 `CHAN_MIN..=CHAN_MAX`、长度超过数据报的就是 `None`；数据后面多出来的
/// （UDP 上可以有、TCP 上必须有的补齐）不管。
pub(crate) fn parse_chan(d: &[u8]) -> Option<(u16, &[u8])> {
    let &[a, b, l0, l1] = d.first_chunk::<4>()?;
    let num = u16::from_be_bytes([a, b]);
    if !(CHAN_MIN..=CHAN_MAX).contains(&num) {
        return None;
    }
    let len = u16::from_be_bytes([l0, l1]) as usize;
    d.get(4..4 + len).map(|x| (num, x))
}

/// 拼一个 ChannelData；`pad` 时补齐到 4 的倍数（TCP 上必须补，RFC 8656 §12.5）。
pub(crate) fn chan_frame(num: u16, data: &[u8], pad: bool) -> Vec<u8> {
    let mut v = Vec::with_capacity(4 + data.len().next_multiple_of(4));
    v.extend_from_slice(&num.to_be_bytes());
    v.extend_from_slice(&(data.len() as u16).to_be_bytes());
    v.extend_from_slice(data);
    if pad {
        v.resize(v.len().next_multiple_of(4), 0);
    }
    v
}

//! 零外部依赖、零堆分配、绝不 panic 的 STUN 报文编解码原语（RFC 8489）。
//!
//! # 契约与安全边界
//! - **零外部依赖、零堆分配**：仅用标准库网络与切片类型，不在解析/编码热路径分配堆内存。
//! - **绝不 panic**：面向公网任意字节流，全部读取使用 `first_chunk` / `get` 与防溢出运算。
//! - **不隐式 `.to_canonical()`（CVE-2026-27624 防线）**：[`encode_xor_addr_raw`]、[`decode_xor_addr_raw`]
//!   与 [`encode_binding_success`] 一律按地址原族编解码；IPv4-mapped IPv6（`::ffff:127.0.0.1`）绝不会在协议层被
//!   静默还原为 IPv4，由调用方按自身安全策略（如 TURN 对端过滤）显式裁决。
//! - **不含 `MESSAGE-INTEGRITY` HMAC 计算**：[`AttrIter`] 只记录首个 `MESSAGE-INTEGRITY` 属性头偏移
//!   （[`AttrIter::mi_offset`]），HMAC-SHA1 由 `pa-hub` TURN 模块通过 `ring::hmac` + 常数时间比较独立完成。
//! - **未知 `< 0x8000` 属性策略归调用方**：`pa-hub` STUN 忽略、`pa-link` 拒包、`turn` 认证后回 420。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// STUN 报文头长度（RFC 8489 §5）。
pub const HEADER_LEN: usize = 20;
/// Magic Cookie（RFC 8489 §5）。
pub const MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];
const COOKIE_U32: u32 = 0x2112_A442;
/// `FINGERPRINT` 异或常量（RFC 8489 §14.7）。
pub const FINGERPRINT_XOR: u32 = 0x5354_554e;

/// Binding 消息类型（方法 Binding = 0x001）。
pub const BINDING_REQUEST: u16 = 0x0001;
pub const BINDING_SUCCESS: u16 = 0x0101;
pub const BINDING_ERROR: u16 = 0x0111;

/// 96 位事务 ID（RFC 8489 §5）。
pub type TxId = [u8; 12];

/// Binding 成功回应最大字节数：头 20 + `XOR-MAPPED-ADDRESS`（IPv6 24）+ `FINGERPRINT` 8 = 52。
pub const MAX_RESP: usize = HEADER_LEN + 4 + 20 + 8;

const _: () = assert!(MAX_RESP == 52 && MAX_RESP * 10 <= HEADER_LEN * 26);

/// STUN / TURN 属性类型常量（RFC 8489 §18.3、RFC 8656 §18、RFC 8445、RFC 5780）。
pub mod attr {
    pub const MAPPED_ADDRESS: u16 = 0x0001;
    pub const RESPONSE_ADDRESS: u16 = 0x0002;
    pub const CHANGE_REQUEST: u16 = 0x0003;
    pub const SOURCE_ADDRESS: u16 = 0x0004;
    pub const CHANGED_ADDRESS: u16 = 0x0005;
    pub const USERNAME: u16 = 0x0006;
    pub const MESSAGE_INTEGRITY: u16 = 0x0008;
    pub const ERROR_CODE: u16 = 0x0009;
    pub const UNKNOWN_ATTRIBUTES: u16 = 0x000A;
    pub const CHANNEL_NUMBER: u16 = 0x000C;
    pub const LIFETIME: u16 = 0x000D;
    pub const XOR_PEER_ADDRESS: u16 = 0x0012;
    pub const DATA: u16 = 0x0013;
    pub const REALM: u16 = 0x0014;
    pub const NONCE: u16 = 0x0015;
    pub const XOR_RELAYED_ADDRESS: u16 = 0x0016;
    pub const REQUESTED_ADDRESS_FAMILY: u16 = 0x0017;
    pub const EVEN_PORT: u16 = 0x0018;
    pub const REQUESTED_TRANSPORT: u16 = 0x0019;
    pub const DONT_FRAGMENT: u16 = 0x001A;
    pub const MESSAGE_INTEGRITY_SHA256: u16 = 0x001C;
    pub const PASSWORD_ALGORITHM: u16 = 0x001D;
    pub const USERHASH: u16 = 0x001E;
    pub const XOR_MAPPED_ADDRESS: u16 = 0x0020;
    pub const RESERVATION_TOKEN: u16 = 0x0022;
    pub const PRIORITY: u16 = 0x0024;
    pub const USE_CANDIDATE: u16 = 0x0025;
    pub const PADDING: u16 = 0x0026;
    pub const RESPONSE_PORT: u16 = 0x0027;
    pub const ADDITIONAL_ADDRESS_FAMILY: u16 = 0x8000;
    pub const SOFTWARE: u16 = 0x8022;
    pub const FINGERPRINT: u16 = 0x8028;
}

/// IEEE 802.3 CRC-32（供 `FINGERPRINT` 使用）。
pub fn crc32(d: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut t = [0u32; 256];
        let mut i = 0;
        while i < 256 {
            let mut c = i as u32;
            let mut k = 0;
            while k < 8 {
                c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
                k += 1;
            }
            t[i] = c;
            i += 1;
        }
        t
    };
    let mut c = 0xFFFF_FFFFu32;
    for &b in d {
        c = TABLE[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
    }
    c ^ 0xFFFF_FFFF
}

/// 快速判别报文是否符合 STUN 头签名（RFC 8489 §5）：QUIC、STUN、打洞包共用一个 UDP 套接字，收包时靠它把 STUN 分出来。
pub fn looks_like_stun(d: &[u8]) -> bool {
    let Some(h) = d.first_chunk::<HEADER_LEN>() else {
        return false;
    };
    let body_len = u16::from_be_bytes([h[2], h[3]]) as usize;
    d.len().is_multiple_of(4) && h[0] & 0xC0 == 0 && h[4..8] == MAGIC_COOKIE && HEADER_LEN + body_len == d.len()
}

/// 解析通过的 STUN 报文头。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub typ: u16,
    pub body_len: usize,
    pub txid: TxId,
}

/// STUN 报文头与属性迭代解析错误。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// 不到 20 字节。
    Short,
    /// 超过调用方指定的 `max_len`。
    TooBig,
    /// 首字节最高两位不是 0（非 STUN）。
    NotStun,
    /// Magic Cookie 不匹配。
    Cookie,
    /// 头内长度非 4 的倍数，或 `HEADER_LEN + body_len != d.len()`。
    Length,
    /// 属性头、值或 4 字节补齐越界。
    TruncatedAttr,
    /// 属性数量超过调用方指定的 `max_attrs`。
    TooManyAttrs,
    /// `FINGERPRINT` 长度不是 4、不是最后一个属性、或 CRC-32 校验失败。
    BadFingerprint,
}

/// 校验并解析 STUN 报文头；不分配内存、绝不 panic。
pub fn parse_header(d: &[u8], max_len: usize) -> Result<Header, ParseError> {
    let Some(h) = d.first_chunk::<HEADER_LEN>() else {
        return Err(ParseError::Short);
    };
    if d.len() > max_len {
        return Err(ParseError::TooBig);
    }
    if h[0] & 0xC0 != 0 {
        return Err(ParseError::NotStun);
    }
    if h[4..8] != MAGIC_COOKIE {
        return Err(ParseError::Cookie);
    }
    let body_len = u16::from_be_bytes([h[2], h[3]]) as usize;
    if !body_len.is_multiple_of(4) || HEADER_LEN + body_len != d.len() {
        return Err(ParseError::Length);
    }
    let typ = u16::from_be_bytes([h[0], h[1]]);
    let mut txid = [0u8; 12];
    txid.copy_from_slice(&h[8..20]);
    Ok(Header { typ, body_len, txid })
}

/// 单个 STUN 属性（零拷贝借用原始报文切片）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attr<'a> {
    /// 属性类型。
    pub typ: u16,
    /// 属性头（Type 字段）在原始报文中的字节偏移。
    pub offset: usize,
    /// 属性值切片（不含 4 字节属性头和末尾 4 字节对齐填充）。
    pub value: &'a [u8],
}

/// 零堆分配 STUN 属性流式迭代器。
///
/// - 校验每个属性的边界与 4 字节补齐；
/// - 遇到 `FINGERPRINT` 时校验其长度必须为 4、必须是最后一个属性且 CRC-32 正确；
/// - 记录首个 `MESSAGE-INTEGRITY` 属性头偏移（[`Self::mi_offset`]），不计算 HMAC；
/// - 对 `MESSAGE-INTEGRITY` 之前的常规属性按调用方传入的 `max_attrs` 限数（`MESSAGE-INTEGRITY`、`FINGERPRINT`
///   与 `MESSAGE-INTEGRITY` 之后的属性不计入上限，与 RFC 8489 §14.5 及 TURN 既有口径一致）。
pub struct AttrIter<'a> {
    raw: &'a [u8],
    offset: usize,
    max_attrs: usize,
    count: usize,
    mi_offset: Option<usize>,
    has_fingerprint: bool,
    done: bool,
}

impl<'a> AttrIter<'a> {
    /// 先校验报文头（含 `max_len`），再返回报文头与零分配属性迭代器。
    pub fn new(d: &'a [u8], max_len: usize, max_attrs: usize) -> Result<(Header, Self), ParseError> {
        let hdr = parse_header(d, max_len)?;
        let iter = AttrIter { raw: d, offset: HEADER_LEN, max_attrs, count: 0, mi_offset: None, has_fingerprint: false, done: false };
        Ok((hdr, iter))
    }

    /// 首个 `MESSAGE-INTEGRITY` 属性头在原始报文中的偏移（若已迭代到）。
    pub fn mi_offset(&self) -> Option<usize> {
        self.mi_offset
    }

    /// 是否已校验到合法的 `FINGERPRINT` 属性。
    pub fn has_fingerprint(&self) -> bool {
        self.has_fingerprint
    }
}

impl<'a> Iterator for AttrIter<'a> {
    type Item = Result<Attr<'a>, ParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.offset >= self.raw.len() {
            self.done = true;
            return None;
        }
        let o = self.offset;
        let Some(v0) = o.checked_add(4) else {
            self.done = true;
            return Some(Err(ParseError::TruncatedAttr));
        };
        let Some(&[t0, t1, l0, l1]) = self.raw.get(o..v0) else {
            self.done = true;
            return Some(Err(ParseError::TruncatedAttr));
        };
        let typ = u16::from_be_bytes([t0, t1]);
        let len = u16::from_be_bytes([l0, l1]) as usize;
        let Some(padded) = len.checked_next_multiple_of(4) else {
            self.done = true;
            return Some(Err(ParseError::TruncatedAttr));
        };
        let Some(next) = v0.checked_add(padded) else {
            self.done = true;
            return Some(Err(ParseError::TruncatedAttr));
        };
        if next > self.raw.len() {
            self.done = true;
            return Some(Err(ParseError::TruncatedAttr));
        }
        let Some(value) = self.raw.get(v0..v0 + len) else {
            self.done = true;
            return Some(Err(ParseError::TruncatedAttr));
        };
        self.offset = next;

        if typ == attr::FINGERPRINT {
            if next != self.raw.len() || len != 4 {
                self.done = true;
                return Some(Err(ParseError::BadFingerprint));
            }
            let &[a, b, c, e] = value else {
                self.done = true;
                return Some(Err(ParseError::BadFingerprint));
            };
            let Some(prefix) = self.raw.get(..o) else {
                self.done = true;
                return Some(Err(ParseError::BadFingerprint));
            };
            if crc32(prefix) ^ FINGERPRINT_XOR != u32::from_be_bytes([a, b, c, e]) {
                self.done = true;
                return Some(Err(ParseError::BadFingerprint));
            }
            self.has_fingerprint = true;
            return Some(Ok(Attr { typ, offset: o, value }));
        }

        if typ == attr::MESSAGE_INTEGRITY && self.mi_offset.is_none() {
            self.mi_offset = Some(o);
            return Some(Ok(Attr { typ, offset: o, value }));
        }

        if self.mi_offset.is_none() {
            if self.count >= self.max_attrs {
                self.done = true;
                return Some(Err(ParseError::TooManyAttrs));
            }
            self.count += 1;
        }

        Some(Ok(Attr { typ, offset: o, value }))
    }
}

/// 将 `XOR-*-ADDRESS` 属性值按地址**原族**编码进栈缓冲 `out`（IPv4 写 8 字节，IPv6 写 20 字节），返回写入长度。
///
/// **安全不变量（CVE-2026-27624）**：绝不对 `addr.ip()` 调用 `.to_canonical()`；
/// 调用方如需还原 IPv4-mapped IPv6，必须显式在调用前自行转换。
pub fn encode_xor_addr_raw(addr: SocketAddr, txid: &TxId, out: &mut [u8; 20]) -> usize {
    let xport = (addr.port() ^ (COOKIE_U32 >> 16) as u16).to_be_bytes();
    out[0] = 0;
    out[2] = xport[0];
    out[3] = xport[1];
    match addr.ip() {
        IpAddr::V4(v4) => {
            out[1] = 0x01;
            let octs = v4.octets();
            for i in 0..4 {
                out[4 + i] = octs[i] ^ MAGIC_COOKIE[i];
            }
            8
        }
        IpAddr::V6(v6) => {
            out[1] = 0x02;
            let octs = v6.octets();
            for i in 0..4 {
                out[4 + i] = octs[i] ^ MAGIC_COOKIE[i];
            }
            for i in 0..12 {
                out[8 + i] = octs[4 + i] ^ txid[i];
            }
            20
        }
    }
}

/// 将 `XOR-*-ADDRESS` 属性值按**原族**解码为 `SocketAddr`（IPv4 需 8 字节、IPv6 需 20 字节）。
///
/// **安全不变量（CVE-2026-27624）**：绝不隐式调用 `.to_canonical()`；
/// 编码为 IPv6 族的 `::ffff:127.0.0.1` 保持为 `IpAddr::V6`，交由上层过滤（如 TURN `peer.rs`）拦截。
pub fn decode_xor_addr_raw(v: &[u8], txid: &TxId) -> Option<SocketAddr> {
    let xport = |p0: u8, p1: u8| u16::from_be_bytes([p0, p1]) ^ (COOKIE_U32 >> 16) as u16;
    match *v {
        [_, 0x01, p0, p1, a, b, c, d] => {
            let ip = Ipv4Addr::new(a ^ MAGIC_COOKIE[0], b ^ MAGIC_COOKIE[1], c ^ MAGIC_COOKIE[2], d ^ MAGIC_COOKIE[3]);
            Some(SocketAddr::new(IpAddr::V4(ip), xport(p0, p1)))
        }
        [_, 0x02, p0, p1, a0, a1, a2, a3, b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11] => {
            let octs = [
                a0 ^ MAGIC_COOKIE[0],
                a1 ^ MAGIC_COOKIE[1],
                a2 ^ MAGIC_COOKIE[2],
                a3 ^ MAGIC_COOKIE[3],
                b0 ^ txid[0],
                b1 ^ txid[1],
                b2 ^ txid[2],
                b3 ^ txid[3],
                b4 ^ txid[4],
                b5 ^ txid[5],
                b6 ^ txid[6],
                b7 ^ txid[7],
                b8 ^ txid[8],
                b9 ^ txid[9],
                b10 ^ txid[10],
                b11 ^ txid[11],
            ];
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octs)), xport(p0, p1)))
        }
        _ => None,
    }
}

/// 编码 20 字节无属性 STUN Binding 请求（RFC 8489 §6.1）。
pub fn encode_binding_request(txid: &TxId) -> [u8; HEADER_LEN] {
    let mut b = [0u8; HEADER_LEN];
    b[0..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    b[4..8].copy_from_slice(&MAGIC_COOKIE);
    b[8..20].copy_from_slice(txid);
    b
}

/// 将 STUN Binding 成功回应（`XOR-MAPPED-ADDRESS` + `FINGERPRINT`）写入栈缓冲 `out`，返回总长度（IPv4 40 / IPv6 52）。
///
/// 按 [`encode_xor_addr_raw`] 原族编码，不做隐式 `.to_canonical()`。
pub fn encode_binding_success(txid: &TxId, mapped: SocketAddr, out: &mut [u8; MAX_RESP]) -> usize {
    let mut xbuf = [0u8; 20];
    let alen = encode_xor_addr_raw(mapped, txid, &mut xbuf);
    let body_len = 4 + alen + 8;
    out[0..2].copy_from_slice(&BINDING_SUCCESS.to_be_bytes());
    out[2..4].copy_from_slice(&(body_len as u16).to_be_bytes());
    out[4..8].copy_from_slice(&MAGIC_COOKIE);
    out[8..20].copy_from_slice(txid);

    let a = HEADER_LEN;
    out[a..a + 2].copy_from_slice(&attr::XOR_MAPPED_ADDRESS.to_be_bytes());
    out[a + 2..a + 4].copy_from_slice(&(alen as u16).to_be_bytes());
    out[a + 4..a + 4 + alen].copy_from_slice(&xbuf[..alen]);

    let f = a + 4 + alen;
    let crc = crc32(&out[..f]) ^ FINGERPRINT_XOR;
    out[f..f + 2].copy_from_slice(&attr::FINGERPRINT.to_be_bytes());
    out[f + 2..f + 4].copy_from_slice(&4u16.to_be_bytes());
    out[f + 4..f + 8].copy_from_slice(&crc.to_be_bytes());
    f + 8
}

#[cfg(test)]
mod tests;

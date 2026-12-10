//! 路由开头和 prologue。

use crate::consts::{MAX_CID, PROLOGUE_TAG, ROUTE_MAGIC};

/// cid 规则（同 Hub：`^[A-Za-z0-9._:@-]{1,64}$`，复用 `pa_proto::id::is_hub_cid`）。
pub fn valid_cid(cid: &str) -> bool {
    pa_proto::id::is_hub_cid(cid)
}

/// 解出来的路由开头。`msg1` 是同一条承载消息里跟在后面的 Noise 第 1 条消息。
#[derive(Debug, PartialEq, Eq)]
pub struct RouteHeader<'a> {
    pub initiator: &'a str,
    pub responder: &'a str,
    pub msg1: &'a [u8],
}

/// 编码：`"LNK1" │ u8 len │ 发起方 cid │ u8 len │ 响应方 cid │ Noise 第 1 条消息`。
pub fn encode_route_header(initiator: &str, responder: &str, msg1: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + initiator.len() + responder.len() + msg1.len());
    out.extend_from_slice(ROUTE_MAGIC);
    out.push(initiator.len() as u8);
    out.extend_from_slice(initiator.as_bytes());
    out.push(responder.len() as u8);
    out.extend_from_slice(responder.as_bytes());
    out.extend_from_slice(msg1);
    out
}

/// 解码。魔数、cid 长度或字符不对都返回 `None`（断开承载，不回任何东西）。
pub fn decode_route_header(msg: &[u8]) -> Option<RouteHeader<'_>> {
    let rest = msg.strip_prefix(&ROUTE_MAGIC[..])?;
    let (initiator, rest) = take_cid(rest)?;
    let (responder, msg1) = take_cid(rest)?;
    Some(RouteHeader { initiator, responder, msg1 })
}

fn take_cid(b: &[u8]) -> Option<(&str, &[u8])> {
    let (&len, rest) = b.split_first()?;
    let len = len as usize;
    if len == 0 || len > MAX_CID || rest.len() < len {
        return None;
    }
    let cid = std::str::from_utf8(&rest[..len]).ok()?;
    if !valid_cid(cid) {
        return None;
    }
    Some((cid, &rest[len..]))
}

/// prologue：`"pa/link/v1" 0x00 │ 名册 genesis（32 字节）│ u8 len │ 路由发起方 cid │ u8 len │ 路由响应方 cid`。
///
/// 两端都用本地已知的值：发起方用「自己的 cid + 拨号目标的 cid」，响应方用「线上读来的发起方 cid + 本地身份的 cid」。
pub fn prologue(genesis: &[u8; 32], initiator: &str, responder: &str) -> Vec<u8> {
    let mut p = Vec::with_capacity(PROLOGUE_TAG.len() + 1 + 32 + 2 + initiator.len() + responder.len());
    p.extend_from_slice(PROLOGUE_TAG);
    p.push(0);
    p.extend_from_slice(genesis);
    p.push(initiator.len() as u8);
    p.extend_from_slice(initiator.as_bytes());
    p.push(responder.len() as u8);
    p.extend_from_slice(responder.as_bytes());
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cid_rules() {
        assert!(valid_cid("mac-byte"));
        assert!(valid_cid("a.b_c:d@e-f"));
        assert!(valid_cid(&"x".repeat(64)));
        assert!(!valid_cid(""));
        assert!(!valid_cid(&"x".repeat(65)));
        assert!(!valid_cid("a b"));
        assert!(!valid_cid("a/b"));
        assert!(!valid_cid("é"));
    }

    #[test]
    fn header_roundtrip() {
        let m = encode_route_header("alice", "bob", b"noise");
        let h = decode_route_header(&m).unwrap();
        assert_eq!(h, RouteHeader { initiator: "alice", responder: "bob", msg1: b"noise" });
    }

    #[test]
    fn header_rejects_bad() {
        assert!(decode_route_header(b"LNK2\x01a\x01b").is_none());
        assert!(decode_route_header(b"LNK1\x00\x01b").is_none());
        assert!(decode_route_header(b"LNK1\x01a\x00").is_none());
        assert!(decode_route_header(b"LNK1\x05ab").is_none());
        assert!(decode_route_header(b"LNK1\x01 \x01b").is_none());
        assert!(decode_route_header(b"LNK1\x41aaaa").is_none());
        let long = "x".repeat(65);
        let mut m = b"LNK1".to_vec();
        m.push(65);
        m.extend_from_slice(long.as_bytes());
        m.extend_from_slice(b"\x01b");
        assert!(decode_route_header(&m).is_none());
    }

    #[test]
    fn prologue_layout() {
        let p = prologue(&[9u8; 32], "a", "bc");
        assert_eq!(&p[..11], b"pa/link/v1\0");
        assert_eq!(&p[11..43], &[9u8; 32]);
        assert_eq!(&p[43..], b"\x01a\x02bc");
    }
}

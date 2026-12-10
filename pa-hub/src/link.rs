//! 信箱连接上的在线和信令：hello 的 `caps`、`who`、`sig`（`docs/specs/hub-protocol.md` §3、§4；信令载荷见
//! `docs/specs/link-protocol.md` §2.2）。
//! 解码原语与常量统一复用 `pa_proto::bounded` / `pa_proto::id`；本模块保留令牌桶和 `check_sig` 检查顺序，
//! 连接上的收发在 `mailbox.rs`。

use std::time::Instant;

pub use pa_proto::CAP_SIG;
pub use pa_proto::MAX_SIG_BODY as SIG_BODY;
pub use pa_proto::bounded::{RQ_MAX, ServerLinkFrame as LinkFrame, parse_link_frame as link_frame, sig_body};
use pa_proto::id::{is_hub_cid, is_rq};

/// 每条连接的信令发送队列（帧）。满了投递方跳过、不计。
pub const SIG_QUEUE: usize = 64;
/// 令牌桶：每秒补多少、容量。
pub const RATE: f64 = 20.0;
pub const BURST: f64 = 40.0;

/// 合规的 `rq`；缺失、不是字符串、不合规都是 None。
pub fn rq_of(f: &LinkFrame) -> Option<&str> {
    f.rq.0.as_deref().filter(|s| is_rq(s))
}

// —— sig 的令牌桶和检查顺序 ——

/// sig 的令牌桶：容量 40、每秒补 20 个（按单调钟连续补），开始是满的。每个 sig 帧（格式不对的也算）拿一个；
/// 不够一个就限流，这次不扣。
pub struct Bucket {
    tokens: f64,
    last: Option<Instant>,
    rate: f64,
    burst: f64,
}

impl Bucket {
    pub fn new() -> Bucket {
        Bucket::with(RATE, BURST)
    }

    /// 别的速率（成员认证的几个桶，`member.rs`）：每秒补 `rate` 个、最多 `burst` 个，开始是满的。
    pub fn with(rate: f64, burst: f64) -> Bucket {
        Bucket { tokens: burst, last: None, rate, burst }
    }

    pub fn take(&mut self, now: Instant) -> bool {
        if let Some(l) = self.last {
            self.tokens = (self.tokens + now.saturating_duration_since(l).as_secs_f64() * self.rate).min(self.burst);
        }
        self.last = Some(now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// 一条可以投递的 sig。
#[derive(Debug, PartialEq)]
pub struct Sig {
    pub rq: String,
    pub to: String,
    pub body: Vec<u8>,
}

/// 不投递时回复里的 `rq`（不合规时为空串）和 `why`。
#[derive(Debug, PartialEq)]
pub struct Reject {
    pub rq: String,
    pub why: &'static str,
}

/// 检查顺序：先过令牌桶（rate）→ `rq`（bad，回复的 rq 为空串）→ `to`、`body`（bad）→ `to` 是自己（self）。
/// `me` 是发送方 hello 里的 cid。
pub fn check_sig(bucket: &mut Bucket, now: Instant, f: &LinkFrame, me: &str) -> Result<Sig, Reject> {
    let rq = rq_of(f);
    let rej = |why| Reject { rq: rq.unwrap_or_default().to_string(), why };
    if !bucket.take(now) {
        return Err(rej("rate"));
    }
    let Some(rq) = rq else { return Err(rej("bad")) };
    let to = f.to.0.as_deref().filter(|s| is_hub_cid(s));
    let body = f.body.0.as_deref().and_then(sig_body);
    let (Some(to), Some(body)) = (to, body) else { return Err(rej("bad")) };
    if to == me {
        return Err(rej("self"));
    }
    Ok(Sig { rq: rq.to_string(), to: to.to_string(), body })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use pa_proto::bounded::{Caps, Head, SIG_B64_MAX, exact, parse_json_object};
    use serde::Deserialize;

    use super::*;
    use crate::ws::b64_encode;

    #[derive(Deserialize)]
    struct H {
        caps: Option<Caps>,
    }

    fn caps(json: &str) -> Result<Vec<&'static str>, String> {
        parse_json_object::<H>(json.as_bytes()).map(|h| h.caps.unwrap_or_default().0)
    }

    #[test]
    fn hello_caps() {
        assert_eq!(caps(r#"{"caps":["sig"]}"#).unwrap(), ["sig"]);
        assert_eq!(caps(r#"{"caps":["x","sig","relay","sig"]}"#).unwrap(), ["sig"]);
        assert!(caps(r#"{"caps":["x"]}"#).unwrap().is_empty());
        assert!(caps(r#"{"caps":[]}"#).unwrap().is_empty());
        assert!(caps(r#"{}"#).unwrap().is_empty());
        assert!(caps(r#"{"caps":null}"#).unwrap().is_empty());
        assert_eq!(caps(r#"{"caps":["\u0073ig"]}"#).unwrap(), ["sig"]);
        for bad in [r#""sig""#, r#"{"sig":true}"#, "1", "true", r#"["sig",1]"#, r#"[["sig"]]"#, r#"[{"sig":1}]"#, "[null]"] {
            assert!(caps(&format!(r#"{{"caps":{bad}}}"#)).is_err(), "caps={bad}");
        }
    }

    #[test]
    fn lax_fields() {
        let f = link_frame(br#"{"t":"sig","rq":"a","to":5,"body":null,"x":{"y":[1,{"z":null}]}}"#);
        assert_eq!(f.rq.0.as_deref(), Some("a"));
        assert!(f.to.0.is_none() && f.body.0.is_none());
        for v in ["[1,2]", r#"{"a":"b"}"#, "true", "1.5", "-3", "null"] {
            let f = link_frame(format!(r#"{{"t":"who","rq":{v}}}"#).as_bytes());
            assert!(f.rq.0.is_none(), "rq={v}");
        }
        let f = link_frame(br#"{"t":"who","rq":"a","rq":"b"}"#);
        assert!(rq_of(&f).is_none());
        let long = |n: usize| format!(r#"{{"t":"sig","rq":"{}","to":"{}","body":"{}"}}"#, "r".repeat(n), "B".repeat(n), "A".repeat(n));
        let f = link_frame(long(RQ_MAX).as_bytes());
        assert_eq!((f.rq.0.as_deref().map(str::len), f.to.0.as_deref().map(str::len)), (Some(RQ_MAX), Some(RQ_MAX)));
        let f = link_frame(long(RQ_MAX + 1).as_bytes());
        assert!(f.rq.0.is_none() && f.to.0.is_none() && f.body.0.is_some());
        let f = link_frame(long(88_000).as_bytes());
        assert!(f.rq.0.is_none() && f.to.0.is_none() && f.body.0.is_none());
        let f = link_frame(format!(r#"{{"t":"who","rq":"{}"}}"#, "\\u0072".repeat(RQ_MAX + 1)).as_bytes());
        assert!(f.rq.0.is_none());
        let f = link_frame(format!(r#"{{"t":"who","rq":"{}"}}"#, "\\u0072".repeat(RQ_MAX)).as_bytes());
        assert_eq!(rq_of(&f).map(str::len), Some(RQ_MAX));
        let b = b64_encode(&[7u8; SIG_BODY]);
        assert_eq!(b.len(), SIG_B64_MAX);
        let f = link_frame(format!(r#"{{"t":"sig","rq":"s","to":"B","body":"{b}"}}"#).as_bytes());
        assert_eq!(f.body.0.as_deref().and_then(sig_body).map(|v| v.len()), Some(SIG_BODY));
    }

    #[test]
    fn head_only_t() {
        let t = |j: &[u8]| parse_json_object::<Head>(j).map(|h| exact(&h.t).map(str::to_string));
        assert_eq!(t(br#"{"t":"sig","body":5,"rq":[1]}"#).unwrap().as_deref(), Some("sig"));
        assert!(t(br#"{"t":"sig""#).is_err());
        assert!(t(br#"{"t":5}"#).is_err());
        assert!(t(br#"["sig"]"#).is_err());
        assert!(t(br#"{"t":null}"#).unwrap().is_none());
        let h = parse_json_object::<Head>(format!(r#"{{"t":"sig{}"}}"#, "x".repeat(88_000)).as_bytes()).unwrap();
        assert!(h.t.as_ref().is_some_and(|t| t.cut && t.s.len() == 8));
        assert!(t(format!(r#"{{"t":"sig{}"}}"#, "x".repeat(88_000)).as_bytes()).unwrap().is_none());
    }

    #[test]
    fn rq_and_body_rules() {
        assert!(is_rq("a") && is_rq("A-z_09") && is_rq(&"r".repeat(64)));
        assert!(!is_rq("") && !is_rq(&"r".repeat(65)) && !is_rq("a b") && !is_rq("a.b") && !is_rq("é"));
        assert_eq!(sig_body(&b64_encode(&[7u8; 4096])).unwrap().len(), 4096);
        assert!(sig_body(&b64_encode(&[7u8; 4097])).is_none());
        assert_eq!(sig_body("eA==").unwrap(), b"x");
        assert_eq!(sig_body("aGk=").unwrap(), b"hi");
        for bad in ["", "@@@@", "aGk", "-_8=", "aG\r\nk=", "aG k=", "aGk=\n", "aGk====", "aG=k", "aGl=", " aGk="] {
            assert!(sig_body(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn bucket_edges() {
        let t0 = Instant::now();
        let mut b = Bucket::new();
        for i in 1..=40 {
            assert!(b.take(t0), "第 {i} 个");
        }
        assert!(!b.take(t0), "第 41 个应限流");
        assert!(!b.take(t0 + Duration::from_millis(40)));
        assert!(b.take(t0 + Duration::from_millis(50)));
        assert!(!b.take(t0 + Duration::from_millis(50)));
        let t1 = t0 + Duration::from_secs(60);
        for _ in 0..40 {
            assert!(b.take(t1));
        }
        assert!(!b.take(t1));
        let t2 = t1 + Duration::from_secs(1);
        assert_eq!((0..40).filter(|_| b.take(t2)).count(), 20);
    }

    fn sig_of(json: &str, me: &str, b: &mut Bucket) -> Result<Sig, Reject> {
        check_sig(b, Instant::now(), &link_frame(json.as_bytes()), me)
    }

    #[test]
    fn sig_order() {
        let mut b = Bucket::new();
        let ok = sig_of(r#"{"t":"sig","rq":"s1","to":"B","body":"eA=="}"#, "A", &mut b).unwrap();
        assert_eq!(ok, Sig { rq: "s1".into(), to: "B".into(), body: b"x".to_vec() });
        let rej = |json: &str, b: &mut Bucket| sig_of(json, "A", b).unwrap_err();
        assert_eq!(rej(r#"{"t":"sig","rq":"a.b","to":"B","body":"eA=="}"#, &mut b), Reject { rq: "".into(), why: "bad" });
        assert_eq!(rej(r#"{"t":"sig","to":"B","body":"eA=="}"#, &mut b), Reject { rq: "".into(), why: "bad" });
        assert_eq!(rej(r#"{"t":"sig","rq":"s","to":"B/x","body":"eA=="}"#, &mut b).why, "bad");
        assert_eq!(rej(r#"{"t":"sig","rq":"s","to":"B","body":"aGl="}"#, &mut b), Reject { rq: "s".into(), why: "bad" });
        assert_eq!(rej(r#"{"t":"sig","rq":"s","to":"A","body":"eA=="}"#, &mut b), Reject { rq: "s".into(), why: "self" });
        assert_eq!(rej(r#"{"t":"sig","rq":"s","to":"A","body":"@@@@"}"#, &mut b).why, "bad");
        for _ in 0..33 {
            assert_eq!(rej(r#"{"t":"sig","rq":"s","to":"A","body":"eA=="}"#, &mut b).why, "self");
        }
        assert_eq!(rej(r#"{"t":"sig","rq":"r41","to":"A","body":"@@"}"#, &mut b), Reject { rq: "r41".into(), why: "rate" });
        assert_eq!(rej(r#"{"t":"sig","rq":"a.b","to":"B","body":"eA=="}"#, &mut b), Reject { rq: "".into(), why: "rate" });
    }
}

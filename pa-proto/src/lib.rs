//! Layer 0 权威线上与原语契约 SSOT（分层规则见 `AGENTS.md`）。
//!
//! # 职责与边界
//! - 唯一线上契约：`pa-proto` 统一收敛跨 crate 共享的身份原语、Hub 帧、零 AST 有界流式解码、
//!   Hub 成员认证 v1/v2、Relay 协议与零分配 STUN 编解码，杜绝多处重复实现与语义分叉。
//! - 严格零不安全代码：`#![forbid(unsafe_code)]`；零异步/网络运行时；零密钥/签名/HMAC/AEAD/TLS/旧哈希依赖，
//!   仅允许既有 `base64`、`hex`、`serde`、`serde_json` 与纯哈希 `sha2`（用于 `relay::jh`）。
//!
//! # 模块地图
//! - [`id`]：全局同构身份与网络原语（[`id::Fpr`]、[`id::Kid`]、[`id::NetGenesis`]、[`id::Kind`]、
//!   [`id::RosterHead`]、[`id::RosterState`]）与 PAR1/PAR2 标识符、`pid` 及 `subagent_id` 校验器。
//! - [`up`] / [`down`]：客户端视角的 Hub 上行/下行帧（[`Up`] / [`Down`]）与零拷贝标准 base64（[`b64`]）。
//!   **红线**：`pa-hub` 严禁导入或反序列化 `#[serde(tag = "t")]` 的 [`Up`]（防 `serde::Content` 无界 AST OOM）。
//! - [`bounded`]：服务端零 AST 有界流式解码原语（[`bounded::Short`]、[`bounded::Lax`]、[`bounded::Caps`]、
//!   [`bounded::BoundedSubs`]、[`bounded::Head`]、[`bounded::ServerHello`]、[`bounded::ServerInFrame`]、
//!   [`bounded::ServerLinkFrame`]），保持 88 KB 字段 / 11k `subs` 解码峰值受控。
//! - [`auth`]：Hub 成员认证 PAR1（`pa/hub-auth/v1`）与 PAR2（[`auth::AUTH_LABEL_V2`]、[`auth::PurposeV2`]、
//!   [`auth::transcript_v2`]）及独立只读名册连接限额（[`auth::READ_LIMIT`]、[`auth::MAX_ROSTER_ENTRY`]、
//!   [`auth::ROSTER_WRITE_LIMIT`] 编译期守恒断言）。
//! - [`relay`]：`/relay` 路径、配对凭据（[`relay::Pairing`]、`jh = SHA-256(j)`）与关闭码。
//! - [`stun`]：零外部依赖、零堆分配、绝不 panic 的 STUN 报文编解码与流式属性迭代器；
//!   `encode_xor_addr_raw` / `decode_xor_addr_raw` 绝不隐式调用 `.to_canonical()`（守住 CVE-2026-27624），
//!   不包含 `MESSAGE-INTEGRITY` HMAC 计算。
//! - [`service`]：跨 crate 权威服务目录与访问档位 SSOT（[`service::ServiceAccessLevel`]、[`service::ServiceSpec`]、
//!   [`service::ALL_SERVICE_SPECS`]、[`service::STANDARD_NODE_SERVICE_NAMES`]、[`service::DATA_PLANE_SERVICE_NAMES`]
//!   与 fail-closed [`service::service_required_level`]）。
//! - [`hub`]：Hub 网络域枚举（[`hub::HubZone`]、[`hub::parse_hub_zone`]，兼容别名 `"corp"` → `Intranet`）
//!   与内置兜底的默认 STUN 列表（[`hub::DEFAULT_STUN_SERVERS`]、[`hub::DEFAULT_STUN_URIS`]）。
//! - [`cli_meta`]：`cli-meta.json` 非敏感本地网络元数据权威线格式（[`cli_meta::CliMeta`]、[`cli_meta::CliMetaHub`]，
//!   同时兼容命令行和守护进程写的两种）。
//! - [`interaction`]：跨端结构化审批与交互确认框线格式（[`interaction::StructuredQuestion`]、
//!   [`interaction::StructuredQuestionOption`]、[`interaction::StructuredApprovalRequest`]、
//!   [`interaction::DialogOption`]、[`interaction::DialogTab`]、[`interaction::Dialog`]）。
//!
//! # 线格式不变量
//! - 下行帧未知 `t` 解成 [`Down::Unknown`]，未知字段忽略；已知字段类型错误即报错。
//! - 消息体在线上为标准 base64（带填充、无多余比特与空白）；下行 `"body":null`、缺失与 `""` 均视为空字节，
//!   上行一律编码为字符串而不发 `null`。

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub mod auth;
pub mod bounded;
pub mod cli_meta;
pub mod hub;
pub mod id;
pub mod interaction;
pub mod relay;
pub mod service;
pub mod stun;

pub use id::{MAX_SUBAGENT_DEPTH, MAX_SUBAGENT_ID_LEN, is_conv, is_hub_cid as is_cid, is_mid, is_rq, is_safe_subagent_id, is_valid_pid};

/// hello / welcome 里的 `proto`（Hub 不校验，恒为 1）。
pub const PROTO: i64 = 1;
/// 单条消息体上限（解码后），超了 Hub 回 `nack bad`。
pub const MAX_BODY: usize = 64 << 10;
/// 每条连接最多订阅多少个 conv。
pub const MAX_SUBS: usize = 64;
/// 信令 body 的上限（解码后 1–4096 字节）。
pub const MAX_SIG_BODY: usize = 4096;
/// 能力名：hello 里带 `sig` 表示能收信令；Hub 的 welcome 带 `sig`、`relay` 表示支持在线列表、信令和 Relay。
pub const CAP_SIG: &str = "sig";
pub const CAP_RELAY: &str = "relay";

/// WebSocket 关闭码。
pub mod close {
    pub const NORMAL: u16 = 1000;
    /// Hub 停机：`hub restart`（已连着的）、`hub shutting down`（停机时才发 hello 的）。
    pub const GOING_AWAY: u16 = 1001;
    pub const INVALID_DATA: u16 = 1007;
    pub const POLICY: u16 = 1008;
    pub const TOO_BIG: u16 = 1009;
    pub const INTERNAL: u16 = 1011;
}

/// 这次断开是不是 Hub 停机（重启）造成的：1001，原因是 `hub restart` 或 `hub shutting down`。
pub fn is_hub_restart(code: u16, reason: &str) -> bool {
    code == close::GOING_AWAY && (reason == "hub restart" || reason == "hub shutting down")
}

/// 消息体的 serde（`#[serde(with = "pa_proto::b64")]`）：标准 base64；解的时候走零拷贝 `visit_str`，
/// `null`、缺失（配合 `#[serde(default)]`）和 `""` 都是空。
pub mod b64 {
    use std::fmt;

    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use serde::de::{self, Visitor};
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(b: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&base64::display::Base64Display::new(b, &STANDARD))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a base64 string or null")
            }
            fn visit_none<E: de::Error>(self) -> Result<Vec<u8>, E> {
                Ok(Vec::new())
            }
            fn visit_unit<E: de::Error>(self) -> Result<Vec<u8>, E> {
                Ok(Vec::new())
            }
            fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Vec<u8>, D::Error> {
                d.deserialize_str(self)
            }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<Vec<u8>, E> {
                STANDARD.decode(s.as_bytes()).map_err(E::custom)
            }
        }
        d.deserialize_option(V)
    }
}

/// welcome / `who` 的 `caps`：只要字符串元素，别的跳过；不是数组当没有（老 Hub 不带）。
fn lenient_caps<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Vec<String>>, D::Error> {
    Ok(match Option::<serde_json::Value>::deserialize(d)? {
        Some(serde_json::Value::Array(a)) => Some(a.into_iter().filter_map(|v| v.as_str().map(str::to_string)).collect()),
        _ => None,
    })
}

/// 客户端 → Hub 的帧。
pub mod up {
    use super::*;

    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    #[serde(tag = "t", rename_all = "snake_case")]
    pub enum Up {
        Hello(Hello),
        Ping(Ping),
        Pub(Pub),
        Sub(Sub),
        Last(Last),
        Who(Who),
        Sig(Sig),
    }

    impl Up {
        /// 编成一个文本帧。
        pub fn to_text(&self) -> String {
            serde_json::to_string(self).expect("上行帧总能编码")
        }
    }

    /// 连上后的第一帧。`kind` 是 `probe` 的是探测连接（只回 pong）。
    #[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
    pub struct Hello {
        pub cid: String,
        pub kind: String,
        #[serde(default)]
        pub proto: i64,
        /// 客户端心跳间隔（毫秒），Hub 只用来算读超时（3 × hb + 15 秒）
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub hb_ms: Option<i64>,
        /// conv → 游标（已收到的最后一个 seq），Hub 从游标之后推
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subs: Option<BTreeMap<String, i64>>,
        /// `["sig"]`：能收信令、出现在 `who` 里
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub caps: Option<Vec<String>>,
    }

    #[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
    pub struct Ping {
        pub seq: i64,
        /// 客户端墙钟毫秒（Hub 原样回）
        #[serde(default)]
        pub cts: i64,
        /// 上一个心跳的 RTT（老探针协议 `/ws` 拿它做统计；`/hub` 忽略）
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rtt: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub probe: Option<bool>,
    }

    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    pub struct Pub {
        pub mid: String,
        pub cseq: i64,
        pub conv: String,
        #[serde(default, with = "b64")]
        pub body: Vec<u8>,
    }

    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    pub struct Sub {
        pub conv: String,
        pub after: i64,
    }

    /// 问 Hub 记的本 cid 最后一个 cseq。
    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    pub struct Last {
        pub id: i64,
    }

    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    pub struct Who {
        pub rq: String,
    }

    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    pub struct Sig {
        pub rq: String,
        pub to: String,
        #[serde(default, with = "b64")]
        pub body: Vec<u8>,
    }
}

/// Hub → 客户端的帧。
pub mod down {
    use super::*;

    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    #[serde(tag = "t", rename_all = "snake_case")]
    pub enum Down {
        Welcome(Welcome),
        Pong(Pong),
        Ack(Ack),
        Nack(Nack),
        Msg(Msg),
        CursorAhead(CursorAhead),
        Last(Last),
        Who(Who),
        SigAck(SigAck),
        Sig(Sig),
        /// 不认识的 `t`：忽略
        #[serde(other)]
        Unknown,
    }

    impl Down {
        /// 解一个文本帧。
        pub fn parse(text: &str) -> Result<Down, serde_json::Error> {
            serde_json::from_str(text)
        }

        /// 编成一个文本帧（测试里的假 Hub 用）。
        pub fn to_text(&self) -> String {
            serde_json::to_string(self).expect("下行帧总能编码")
        }
    }

    #[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
    pub struct Welcome {
        #[serde(default)]
        pub sid: String,
        /// 落点机房（经 CF 时是 `Cf-Ray` 的后缀，直连是 `DIRECT`）
        #[serde(default)]
        pub colo: String,
        /// 入口：`cf` / `direct`
        #[serde(default)]
        pub path: String,
        #[serde(default)]
        pub proto: i64,
        /// Hub 记的本 cid 最后一个 cseq；探测连接没有（为 0）
        #[serde(default)]
        pub last_cseq: i64,
        /// hello 里被接受的各 conv 的 last_seq（含 0）；探测连接、老 Hub 没有
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub heads: Option<BTreeMap<String, i64>>,
        /// Hub 通告的能力；老 Hub 没有
        #[serde(default, deserialize_with = "lenient_caps", skip_serializing_if = "Option::is_none")]
        pub caps: Option<Vec<String>>,
        /// 成员认证过的连接上 Hub 带的当前挑战（64 位小写 hex，`docs/specs/hub-protocol.md` §2 第 7 步）
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub chal: Option<String>,
    }

    #[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
    pub struct Pong {
        #[serde(default)]
        pub seq: i64,
        #[serde(default)]
        pub cts: i64,
        #[serde(default)]
        pub sts: i64,
        /// 成员认证过的连接上 Hub 带的当前挑战（64 位小写 hex，`docs/specs/hub-protocol.md` §2 第 7 步）
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub chal: Option<String>,
    }

    #[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
    pub struct Ack {
        pub mid: String,
        /// 这条在 Hub 上的 cseq（dup 时是当初落库的）
        pub cseq: i64,
        #[serde(default)]
        pub conv: String,
        #[serde(default)]
        pub seq: i64,
        #[serde(default)]
        pub dup: bool,
        /// Hub 期望本 cid 的下一个 cseq；老 Hub 不带（0）
        #[serde(default)]
        pub expect: i64,
    }

    #[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
    pub struct Nack {
        pub mid: String,
        pub cseq: i64,
        /// `gap` / `conflict` / `idclash` / `bad`（`NackWhy`）
        pub why: String,
        /// `bad` 没有
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub expect: Option<i64>,
    }

    /// nack 的原因。
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum NackWhy {
        Gap,
        Conflict,
        IdClash,
        Bad,
        Other,
    }

    impl Nack {
        pub fn kind(&self) -> NackWhy {
            match self.why.as_str() {
                "gap" => NackWhy::Gap,
                "conflict" => NackWhy::Conflict,
                "idclash" => NackWhy::IdClash,
                "bad" => NackWhy::Bad,
                _ => NackWhy::Other,
            }
        }
    }

    #[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
    pub struct Msg {
        pub conv: String,
        pub seq: i64,
        pub from: String,
        pub cseq: i64,
        pub mid: String,
        /// Hub 落库时的墙钟毫秒
        #[serde(default)]
        pub ts: i64,
        #[serde(default, with = "b64")]
        pub body: Vec<u8>,
    }

    #[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
    pub struct CursorAhead {
        pub conv: String,
        pub last_seq: i64,
        #[serde(default)]
        pub after: i64,
    }

    #[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
    pub struct Last {
        #[serde(default)]
        pub id: i64,
        #[serde(default)]
        pub last_cseq: i64,
    }

    #[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
    pub struct Who {
        #[serde(default)]
        pub rq: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub online: Option<BTreeMap<String, Peer>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub why: Option<String>,
    }

    /// `who` 里的一个在线 cid。
    #[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct Peer {
        /// hello 里自报的（Hub 截到 16 字节），只用于展示
        #[serde(default)]
        pub kind: String,
        /// 这个 cid 还在的连接里最早注册的那条的时刻（Hub 墙钟毫秒）
        #[serde(default)]
        pub since: i64,
        /// 对端 hello 自报的能力提示（老 Hub 不带，不是数组当没有）
        #[serde(default, deserialize_with = "lenient_caps", skip_serializing_if = "Option::is_none")]
        pub caps: Option<Vec<String>>,
    }

    #[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
    pub struct SigAck {
        #[serde(default)]
        pub rq: String,
        /// 放进了对方几条连接的队列
        #[serde(default)]
        pub n: i64,
        /// `bad` / `self` / `rate`
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub why: Option<String>,
    }

    /// 别人发给本 cid 的信令。`from` 是发送方 hello 里自报的，Hub 证明不了：内容要自己带认证（`docs/specs/link-protocol.md` §2.2）。
    #[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
    pub struct Sig {
        #[serde(default)]
        pub rq: String,
        pub from: String,
        #[serde(default)]
        pub to: String,
        #[serde(default)]
        pub ts: i64,
        #[serde(default, with = "b64")]
        pub body: Vec<u8>,
    }
}

pub use down::Down;
pub use up::Up;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validators() {
        assert!(is_cid("mac-byte") && is_cid("a.b:c@d_e-f") && is_cid(&"x".repeat(64)));
        assert!(!is_cid("") && !is_cid("a b") && !is_cid(&"x".repeat(65)) && !is_cid("a/b") && !is_cid("é"));
        assert!(is_conv("sys/roster") && is_conv(&"c".repeat(128)) && !is_conv(&"c".repeat(129)) && !is_conv("a b"));
        assert!(is_mid("9f3c_0d-1e") && !is_mid("a.b") && !is_mid("a:b") && !is_mid("a@b") && !is_mid(&"m".repeat(65)));
        assert!(is_rq("w1") && !is_rq("") && !is_rq("w.1"));
    }

    #[test]
    fn up_frames_encode() {
        let h = Up::Hello(up::Hello {
            cid: "mac".into(),
            kind: "node".into(),
            proto: PROTO,
            hb_ms: Some(25000),
            subs: Some([("soak".to_string(), 41)].into()),
            caps: Some(vec![CAP_SIG.into()]),
        });
        assert_eq!(h.to_text(), r#"{"t":"hello","cid":"mac","kind":"node","proto":1,"hb_ms":25000,"subs":{"soak":41},"caps":["sig"]}"#);
        let probe = Up::Hello(up::Hello { cid: "mac".into(), kind: "probe".into(), proto: 1, ..Default::default() });
        assert_eq!(probe.to_text(), r#"{"t":"hello","cid":"mac","kind":"probe","proto":1}"#);
        let p = Up::Pub(up::Pub { mid: "m".into(), cseq: 1, conv: "c".into(), body: vec![] });
        assert_eq!(p.to_text(), r#"{"t":"pub","mid":"m","cseq":1,"conv":"c","body":""}"#);
        let p = Up::Pub(up::Pub { mid: "m".into(), cseq: 2, conv: "c".into(), body: b"<&>".to_vec() });
        assert_eq!(p.to_text(), r#"{"t":"pub","mid":"m","cseq":2,"conv":"c","body":"PCY+"}"#);
        let s = Up::Sig(up::Sig { rq: "s1".into(), to: "b".into(), body: b"hi".to_vec() });
        assert_eq!(s.to_text(), r#"{"t":"sig","rq":"s1","to":"b","body":"aGk="}"#);
        assert_eq!(
            Up::Ping(up::Ping { seq: 3, cts: 5, rtt: None, probe: Some(true) }).to_text(),
            r#"{"t":"ping","seq":3,"cts":5,"probe":true}"#
        );
    }

    #[test]
    fn down_frames_decode() {
        let w = Down::parse(r#"{"colo":"NRT","heads":{"soak":42,"sys/roster":0},"last_cseq":6,"path":"cf","proto":1,"sid":"3f9a","t":"welcome","caps":["sig",1,null,"relay"],"chal":"aa"}"#).unwrap();
        let Down::Welcome(w) = w else { panic!("{w:?}") };
        assert_eq!((w.colo.as_str(), w.last_cseq, w.chal.as_deref()), ("NRT", 6, Some("aa")));
        assert_eq!(w.heads.unwrap()["sys/roster"], 0);
        assert_eq!(w.caps.unwrap(), vec!["sig".to_string(), "relay".to_string()]);
        let Down::Welcome(w) = Down::parse(r#"{"t":"welcome","colo":"","path":"cf","proto":1,"sid":"x","caps":"sig"}"#).unwrap() else {
            panic!()
        };
        assert_eq!((w.last_cseq, w.heads, w.caps, w.chal), (0, None, None, None));
        let Down::Pong(p) = Down::parse(r#"{"t":"pong","seq":7,"cts":1,"sts":2,"chal":"bb"}"#).unwrap() else { panic!() };
        assert_eq!((p.seq, p.cts, p.sts, p.chal.as_deref()), (7, 1, 2, Some("bb")));
        for body in [r#","body":null"#, "", r#","body":"""#] {
            let t = format!(r#"{{"t":"msg","conv":"c","seq":1,"from":"a","cseq":1,"mid":"m","ts":5{body}}}"#);
            let Down::Msg(m) = Down::parse(&t).unwrap() else { panic!() };
            assert!(m.body.is_empty(), "{t}");
            // 直解 struct 同样走零拷贝 visit_str 并兼容 null / 缺失 / ""
            let direct: down::Msg = serde_json::from_str(&t).unwrap();
            assert!(direct.body.is_empty(), "{t}");
        }
        for body in ["aGk", "aGl=", "aG k="] {
            let t = format!(r#"{{"t":"msg","conv":"c","seq":1,"from":"a","cseq":1,"mid":"m","body":"{body}"}}"#);
            assert!(Down::parse(&t).is_err(), "{body}");
        }
        let Down::Nack(n) = Down::parse(r#"{"cseq":0,"mid":"m4","t":"nack","why":"bad"}"#).unwrap() else { panic!() };
        assert_eq!((n.kind(), n.expect), (down::NackWhy::Bad, None));
        let Down::Nack(n) = Down::parse(r#"{"cseq":9,"expect":8,"mid":"x","t":"nack","why":"gap"}"#).unwrap() else { panic!() };
        assert_eq!((n.kind(), n.expect), (down::NackWhy::Gap, Some(8)));
        let Down::Ack(a) = Down::parse(r#"{"conv":"soak","cseq":7,"dup":false,"expect":8,"mid":"m","seq":42,"t":"ack"}"#).unwrap() else {
            panic!()
        };
        assert_eq!((a.cseq, a.seq, a.expect, a.dup), (7, 42, 8, false));
        let Down::Ack(a) = Down::parse(r#"{"t":"ack","mid":"m","cseq":1}"#).unwrap() else { panic!() };
        assert_eq!(a.expect, 0);
        assert_eq!(Down::parse(r#"{"t":"foo","x":1}"#).unwrap(), Down::Unknown);
        assert!(Down::parse(r#"{"t":"ack","mid":"m","cseq":"1"}"#).is_err());
        assert!(Down::parse(r#"{"x":1}"#).is_err());
        let Down::Who(w) = Down::parse(r#"{"t":"who","rq":"w1","online":{"a":{"kind":"node","since":7},"b":{"kind":"device","since":9,"caps":["sig",1,null,"par2ops:1"]},"c":{"kind":"web","since":1,"caps":"bad"}}}"#).unwrap() else { panic!() };
        let online = w.online.unwrap();
        assert_eq!(online["a"], down::Peer { kind: "node".into(), since: 7, caps: None });
        assert_eq!(online["b"], down::Peer { kind: "device".into(), since: 9, caps: Some(vec!["sig".into(), "par2ops:1".into()]) });
        assert_eq!(online["c"], down::Peer { kind: "web".into(), since: 1, caps: None });
        let Down::SigAck(s) = Down::parse(r#"{"t":"sig_ack","rq":"","n":0,"why":"bad"}"#).unwrap() else { panic!() };
        assert_eq!((s.n, s.why.as_deref()), (0, Some("bad")));
        let Down::Sig(s) = Down::parse(r#"{"t":"sig","rq":"s1","from":"a","to":"b","ts":9,"body":"aGk="}"#).unwrap() else { panic!() };
        assert_eq!(s.body, b"hi");
        let Down::CursorAhead(c) = Down::parse(r#"{"after":50,"conv":"soak","last_seq":30,"t":"cursor_ahead"}"#).unwrap() else { panic!() };
        assert_eq!((c.after, c.last_seq), (50, 30));
    }

    #[test]
    fn down_roundtrip() {
        let m = Down::Msg(down::Msg { conv: "c".into(), seq: 3, from: "a".into(), cseq: 2, mid: "m".into(), ts: 9, body: vec![0, 1, 2] });
        assert_eq!(Down::parse(&m.to_text()).unwrap(), m);
    }

    #[test]
    fn hub_restart_codes() {
        assert!(is_hub_restart(1001, "hub restart") && is_hub_restart(1001, "hub shutting down"));
        assert!(!is_hub_restart(1001, "") && !is_hub_restart(1000, "hub restart") && !is_hub_restart(1006, ""));
    }
}

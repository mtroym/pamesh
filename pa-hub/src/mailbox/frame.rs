//! 信箱服务端帧编解码、会话权限判定及读循环单帧分发（`step` / `who` / `sig`）。

use std::time::Instant;

use axum::body::Bytes;
use pa_proto::bounded::{B64, Head, ServerInFrame, exact, parse_json_object};
use pa_proto::id::{Kind, is_conv, is_mid, is_sys_conv};
use serde::Serialize;
use serde_json::{Value, json};

use super::registry::Conn;
use super::{Hub, MAX_BODY};
use crate::events::Fields;
use crate::fields;
use crate::link::{self, Bucket};
use crate::member::Auth;
use crate::space::Space;
use crate::store::Msg;
use crate::ws::encode_line;

/// 解一条 hello 之后的帧，连 body 的 base64 一起：坏的 base64 和坏 JSON 一样算格式错（1007），探测连接也一样。
/// base64 的原文（最大 87 KB）从帧里借来直接解，不另拷一份。
pub(super) fn parse_in(b: &[u8]) -> Result<(ServerInFrame, Vec<u8>), String> {
    let mut m: ServerInFrame = parse_json_object(b)?;
    let body = m.body.take().unwrap_or_default();
    Ok((m, body))
}

/// 读循环里一帧要做的事（`Hub::step` 算出来的）：都是小东西，帧的原文和解出来的帧已经丢了。
pub(super) enum Step {
    /// 回一帧：pong、who、sig_ack
    Reply(Value),
    /// 字段不对的 pub：回这个 nack、计数
    Nack(Value),
    /// 合法的 pub：落库、回 ack / nack
    Pub {
        mid: String,
        conv: String,
        cseq: i64,
        body: Vec<u8>,
    },
    Sub {
        conv: String,
        after: i64,
    },
    Last {
        id: i64,
    },
    /// JSON 本身解不开（或者已知字段的类型不对）：1007
    Bad(String),
    /// 违反模式/权限约束（如 `mode=roster` 发 `pub`/`sig`/`who` 或非法 `sub`，`Kind::Web` 越权订阅）：1008
    Forbid(&'static str),
    /// 不认得的帧、不合法的 sub：不回
    Skip,
}

/// `sys/` 与 `<net_id>/sys/`（名册、配对）排在前面，其余按字节序。
pub(super) fn sort_convs(v: &mut [String]) {
    v.sort_by(|a, b| is_sys_conv(b).cmp(&is_sys_conv(a)).then_with(|| a.cmp(b)));
}

impl Hub {
    /// 读循环收到的一帧：解码、校验，能当场做完的（`who`、`sig` 的投递）当场做完，返回要 await 的那一步。
    /// 拿走 `b`，返回时它和解出来的帧都已经丢掉（见读循环）。
    pub(super) fn step(&self, b: Bytes, cn: &Conn, bucket: &mut Bucket) -> Step {
        // 先只看 t：新帧（who、sig）单独解码，字段不对回 bad、不断连接；JSON 本身解不开按旧规则 1007
        let head = match parse_json_object::<Head>(&b) {
            Ok(h) => h,
            Err(e) => return Step::Bad(e),
        };
        match exact(&head.t) {
            Some("who") => {
                if cn.roster_mode {
                    return Step::Forbid("roster only");
                }
                return Step::Reply(self.who(&b, cn));
            }
            Some("sig") => {
                if cn.roster_mode {
                    return Step::Forbid("roster only");
                }
                return Step::Reply(self.sig(&b, cn, bucket));
            }
            _ => {}
        }
        let (m, body) = match parse_in(&b) {
            Ok(x) => x,
            Err(e) => return Step::Bad(e),
        };
        drop(b);
        let is_web = cn.grant.as_ref().is_some_and(|g| g.kind == Kind::Web);
        match exact(&m.t).unwrap_or("") {
            "ping" => {
                let mut v = json!({"t": "pong", "seq": m.seq.unwrap_or(0), "cts": m.cts.unwrap_or(0), "sts": crate::events::now_ms()});
                self.add_chal(cn, &mut v);
                Step::Reply(v)
            }
            "pub" => {
                if cn.roster_mode {
                    return Step::Forbid("roster only");
                }
                let (mid, conv, cseq) = (m.mid.unwrap_or_default(), m.conv.unwrap_or_default(), m.cseq.unwrap_or(0));
                let bad_conv = match conv.exact() {
                    Some(c) if is_conv(c) => {
                        !cn.space.owns_conv(c)
                            || (is_web && !cn.space.allows_web_conv(c))
                            || self.auth.as_ref().is_some_and(|a| a.is_par2_roster_conv(c))
                            || legacy_par2_pub_forbidden(cn.space, self.auth.as_deref(), c)
                    }
                    _ => true,
                };
                if bad_conv || !mid.exact().is_some_and(is_mid) || body.len() > MAX_BODY || cseq <= 0 {
                    return Step::Nack(json!({"t": "nack", "mid": mid.s, "cseq": cseq, "why": "bad"}));
                }
                Step::Pub { mid: mid.s, conv: conv.s, cseq, body }
            }
            "sub" => match exact(&m.conv) {
                Some(c) if is_conv(c) => {
                    if let Some(why) =
                        sub_forbid_reason(cn.space, cn.roster_mode, cn.roster_conv.as_deref(), is_web, self.auth.as_deref(), c)
                    {
                        return Step::Forbid(why);
                    }
                    Step::Sub { conv: c.to_string(), after: m.after.unwrap_or(0).max(0) }
                }
                _ if cn.roster_mode => Step::Forbid("roster only"),
                _ => Step::Skip,
            },
            "last" => {
                if cn.roster_mode {
                    return Step::Forbid("roster only");
                }
                Step::Last { id: m.id.unwrap_or(0) }
            }
            _ => Step::Skip,
        }
    }

    /// `who`（`docs/specs/hub-protocol.md` §3）：仅列同一 `Space`；PAR2 空间仅列成员认证过的连接。
    fn who(&self, b: &[u8], cn: &Conn) -> Value {
        let f = link::link_frame(b);
        let authed_only = matches!(cn.space, Space::Net(_));
        match link::rq_of(&f) {
            Some(rq) => json!({"t": "who", "rq": rq, "online": self.online(cn.space, authed_only)}),
            None => json!({"t": "who", "rq": "", "why": "bad"}),
        }
    }

    /// `sig`：仅向同一 `Space` 投递（`docs/specs/hub-protocol.md` §3）。
    fn sig(&self, b: &[u8], cn: &Conn, bucket: &mut Bucket) -> Value {
        let f = link::link_frame(b);
        let now = Instant::now();
        let checked = match &cn.grant {
            Some(g) => link::check_sig(&mut g.sig.lock().expect("member sig bucket mutex poisoned (fail-closed)"), now, &f, &cn.cid),
            None => link::check_sig(bucket, now, &f, &cn.cid),
        };
        let checked = match (checked, &self.auth, &cn.grant) {
            (Ok(s), Some(a), None) if !a.token_sig.lock().expect("token sig bucket mutex poisoned (fail-closed)").take(now) => {
                Err(link::Reject { rq: s.rq, why: "rate" })
            }
            (r, _, _) => r,
        };
        let (sender_class, token_class) = match (&self.auth, &cn.grant) {
            (Some(a), Some(g)) => (Some(&g.sig_bytes), Some(&a.token_sig_bytes)),
            (Some(a), None) => (Some(&a.token_sig_bytes), Some(&a.token_sig_bytes)),
            (None, _) => (None, None),
        };
        match checked {
            Err(r) => json!({"t": "sig_ack", "rq": r.rq, "n": 0, "why": r.why}),
            Ok(s) => {
                let n = match sig_line(&s, &cn.cid, crate::events::now_ms()) {
                    Ok(line) => self.deliver(cn.space, &s.to, &line.into(), sender_class, token_class),
                    Err(e) => {
                        self.log("hub_sig_err", fields! {"cid" => cn.cid, "err" => e});
                        0
                    }
                };
                json!({"t": "sig_ack", "rq": s.rq, "n": n})
            }
        }
    }
}

/// 投递给对方的 `sig` 帧，编成一行文本。只编码一次：同一个 cid 的几条连接的队列里放的都是它。
/// 按实际长度存（一帧最多约 5.6 KB；按倍增长的话占 8 KiB），64 帧的队列才是 64 帧的大小。
pub(super) fn sig_line(s: &link::Sig, from: &str, ts: i64) -> Result<String, String> {
    let f = SigFrame { body: B64(&s.body), from, rq: &s.rq, t: "sig", to: &s.to, ts };
    encode_line(&f, f.body.len() + from.len() + s.rq.len() + s.to.len() + 80, true)
}

/// 键按字母序（和别的用 `json!` 编的帧一样）。
#[derive(Serialize)]
struct SigFrame<'a> {
    body: B64<'a>,
    from: &'a str,
    rq: &'a str,
    t: &'static str,
    to: &'a str,
    ts: i64,
}

/// `msg` 帧：键按字段顺序输出（其余帧的键按字母序）。
#[derive(Serialize)]
pub(super) struct MsgFrame<'a> {
    t: &'static str,
    conv: &'a str,
    seq: i64,
    from: &'a str,
    cseq: i64,
    mid: &'a str,
    ts: i64,
    body: Option<B64<'a>>,
}

impl MsgFrame<'_> {
    /// 编出来大概多长（字段不用转义时略多一点）：推送时按它预留缓冲。
    pub(super) fn size(&self) -> usize {
        self.body.as_ref().map_or(0, B64::len) + self.conv.len() + self.from.len() + self.mid.len() + 160
    }
}

/// 纯令牌空间（`Space::LegacyToken`）对已配置 PAR2 网前缀 `<net>/…` 的写保护——仅放行 `<net>/sys/pair/…`：只持令牌的
/// 新设备还没有成员身份，配对要在名册 home 上的配对会话里做；这张网别的会话只给成员认证过的连接写。
fn legacy_par2_pub_forbidden(space: Space, auth: Option<&Auth>, conv: &str) -> bool {
    if !matches!(space, Space::LegacyToken) {
        return false;
    }
    let Some(auth) = auth else { return false };
    let Some((net_id, rest)) = pa_proto::id::parse_net_prefix(conv) else { return false };
    auth.has_par2_net(net_id) && !rest.starts_with("sys/pair/")
}

/// 校验订阅会话权限：违反 `mode=roster`、`Kind::Web`、PAR2 网络空间前缀边界或纯令牌越权读 PAR2 业务会话时返回关闭原因。
pub(super) fn sub_forbid_reason(
    space: Space,
    roster_mode: bool,
    roster_conv: Option<&str>,
    is_web: bool,
    auth: Option<&Auth>,
    conv: &str,
) -> Option<&'static str> {
    if roster_mode {
        return (roster_conv != Some(conv)).then_some("roster only");
    }
    if !space.owns_conv(conv) {
        return Some("bad conv");
    }
    if matches!(space, Space::LegacyToken)
        && let Some(auth) = auth
        && let Some((net_id, rest)) = pa_proto::id::parse_net_prefix(conv)
        && auth.has_par2_net(net_id)
        && rest != "sys/roster"
        && !rest.starts_with("sys/pair/")
    {
        return Some("bad conv");
    }
    if is_web && !space.allows_web_conv(conv) {
        return Some("web conv");
    }
    None
}

/// 推送用：连同消息和所属 `Space` 一起交给 `Wire::write_owned`，编完码就放掉。
pub(super) struct OwnedMsg(pub(super) Msg, pub(super) Space);

impl Serialize for OwnedMsg {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        msg_frame(&self.0, self.1).serialize(s)
    }
}

/// 空 body 发 `null`：和已有客户端看到的线上行为保持一致（库里读出的空 BLOB 一直编成 `null`）。
pub(super) fn msg_frame(x: &Msg, space: Space) -> MsgFrame<'_> {
    MsgFrame {
        t: "msg",
        conv: &x.conv,
        seq: x.seq,
        from: space.display_sender(&x.sender),
        cseq: x.cseq,
        mid: &x.mid,
        ts: x.ts,
        body: if x.body.is_empty() { None } else { Some(B64(&x.body)) },
    }
}

pub(super) fn ahead_frame(conv: &str, ls: i64, after: i64) -> Value {
    json!({"t": "cursor_ahead", "conv": conv, "last_seq": ls, "after": after})
}

pub(super) fn obj(v: &Value) -> Fields {
    v.as_object().cloned().unwrap_or_default()
}

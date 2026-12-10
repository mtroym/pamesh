//! Link 自己的 JSON（握手载荷、CTRL、信令内容），严格解析：
//! 未知字段、类型不对、缺必填字段、重复的键都算格式错。
//!
//! 做法：serde derive 加 `deny_unknown_fields`（derive 出来的反序列化遇到重复字段本来就报错），
//! 整数用 `u64` 接（`1.0`、`1e3`、负数都解不进来），再查 2^53 − 1 的上限；hex 自己查小写和长度。

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use zeroize::{Zeroize, Zeroizing};

use crate::consts::JSON_INT_MAX;
use crate::types::{AttemptId, Inc, RosterHead, RouteKind, SessId};

/// 格式错（后果按出错的场合各自不同）。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("json format: {0}")]
pub struct FormatError(pub String);

/// 解一个必须是 JSON 对象的载荷。serde 的派生实现也接受数组（按字段顺序），这里先挡掉：
/// 第一个非空白字节必须是 `{`。
fn from_object<'a, T: Deserialize<'a>>(b: &'a [u8]) -> Result<T, FormatError> {
    if b.iter().find(|c| !c.is_ascii_whitespace()) != Some(&b'{') {
        return Err(ferr("not a JSON object"));
    }
    serde_json::from_slice(b).map_err(|e| ferr(e.to_string()))
}

fn ferr(s: impl Into<String>) -> FormatError {
    FormatError(s.into())
}

/// 可选字段：缺失 = `None`；出现了就必须是正确的类型（`null` 也算类型不对）。
fn present<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(d).map(Some)
}

fn int(name: &str, v: u64) -> Result<u64, FormatError> {
    if v > JSON_INT_MAX { Err(ferr(format!("{name} out of range"))) } else { Ok(v) }
}

/// 小写 hex、长度正好 `N` 字节。
pub fn hex_exact<const N: usize>(name: &str, s: &str) -> Result<[u8; N], FormatError> {
    if s.len() != N * 2 || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(ferr(format!("{name}: want {} lowercase hex", N * 2)));
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(s, &mut out).map_err(|_| ferr(format!("{name}: hex")))?;
    Ok(out)
}

/// 地址串：IPv4 `a.b.c.d:端口`，IPv6 `[地址]:端口`（不带 zone），端口 1–65535。
pub fn parse_addr(s: &str) -> Result<SocketAddr, FormatError> {
    if s.contains('%') {
        return Err(ferr("addr: zone not allowed"));
    }
    let a: SocketAddr = s.parse().map_err(|_| ferr("addr"))?;
    if a.port() == 0 {
        return Err(ferr("addr: port 0"));
    }
    if let SocketAddr::V6(v6) = a
        && (v6.flowinfo() != 0 || v6.scope_id() != 0)
    {
        return Err(ferr("addr: v6 flow/scope"));
    }
    Ok(a)
}

/// 地址串的写法。IPv4-mapped 先还原成 IPv4。
pub fn format_addr(a: SocketAddr) -> String {
    match a {
        SocketAddr::V4(v4) => format!("{}:{}", v4.ip(), v4.port()),
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => format!("{}:{}", v4, v6.port()),
            None => format!("[{}]:{}", v6.ip(), v6.port()),
        },
    }
}

// ───────────── 握手第 1 条─────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    New,
    Resume,
}

/// 第 1 条消息的载荷（v1，校验过的）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Msg1 {
    pub mode: Mode,
    pub sess: SessId,
    pub inc: Inc,
    /// `new` 时为 `None`（线上是空串）。
    pub peer_inc: Option<Inc>,
    pub recv: u64,
    pub route: RouteKind,
    /// QUIC 时是升级尝试的 ID，其余为 `None`（线上是空串）。
    pub a: Option<AttemptId>,
    pub ts: u64,
    pub roster: RosterHead,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RosterRaw {
    n: u64,
    acc: String,
}

#[derive(Serialize)]
struct RosterOut {
    n: u32,
    acc: String,
}

fn roster_head(r: RosterRaw) -> Result<RosterHead, FormatError> {
    if r.n > u32::MAX as u64 {
        return Err(ferr("roster.n out of range"));
    }
    Ok(RosterHead { n: r.n as u32, acc: hex_exact::<32>("roster.acc", &r.acc)? })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Msg1Raw {
    v: u64,
    mode: String,
    sess: String,
    inc: String,
    peer_inc: String,
    recv: u64,
    route: String,
    a: String,
    ts: u64,
    roster: RosterRaw,
}

#[derive(Serialize)]
struct Msg1Out<'a> {
    v: u32,
    mode: &'a str,
    sess: String,
    inc: String,
    peer_inc: String,
    recv: u64,
    route: &'a str,
    a: String,
    ts: u64,
    roster: RosterOut,
}

/// 先只读 `v`（握手第 2 步）：载荷要是一个 JSON 对象、`v` 是整数，否则 `Err`（断开）。
/// 别的字段不管（v2 的发起方多带了字段，v1 的响应方也要能回 `version`）。
pub fn peek_version(b: &[u8]) -> Result<u64, FormatError> {
    #[derive(Deserialize)]
    struct VOnly {
        v: u64,
    }
    let v: VOnly = from_object(b)?;
    int("v", v.v)
}

impl Msg1 {
    /// v1 的严格解析（调用方已经用 [`peek_version`] 确认 `v == 1`）。
    pub fn parse(b: &[u8]) -> Result<Msg1, FormatError> {
        let r: Msg1Raw = from_object(b)?;
        if r.v != 1 {
            return Err(ferr("v"));
        }
        let mode = match r.mode.as_str() {
            "new" => Mode::New,
            "resume" => Mode::Resume,
            _ => return Err(ferr("mode")),
        };
        let route = match r.route.as_str() {
            "pipe" => RouteKind::Pipe,
            "relay" => RouteKind::Relay,
            "quic" => RouteKind::Quic,
            _ => return Err(ferr("route")),
        };
        let peer_inc = match mode {
            Mode::New if r.peer_inc.is_empty() => None,
            Mode::New => return Err(ferr("peer_inc: must be empty for new")),
            Mode::Resume => Some(Inc(hex_exact::<16>("peer_inc", &r.peer_inc)?)),
        };
        let recv = int("recv", r.recv)?;
        if mode == Mode::New && recv != 0 {
            return Err(ferr("recv: must be 0 for new"));
        }
        let a = match route {
            RouteKind::Quic => Some(AttemptId(hex_exact::<8>("a", &r.a)?)),
            _ if r.a.is_empty() => None,
            _ => return Err(ferr("a: must be empty unless quic")),
        };
        Ok(Msg1 {
            mode,
            sess: SessId(hex_exact::<16>("sess", &r.sess)?),
            inc: Inc(hex_exact::<16>("inc", &r.inc)?),
            peer_inc,
            recv,
            route,
            a,
            ts: int("ts", r.ts)?,
            roster: roster_head(r.roster)?,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let o = Msg1Out {
            v: 1,
            mode: match self.mode {
                Mode::New => "new",
                Mode::Resume => "resume",
            },
            sess: hex::encode(self.sess.0),
            inc: hex::encode(self.inc.0),
            peer_inc: self.peer_inc.map(|i| hex::encode(i.0)).unwrap_or_default(),
            recv: self.recv,
            route: self.route.as_str(),
            a: self.a.map(|a| hex::encode(a.0)).unwrap_or_default(),
            ts: self.ts,
            roster: RosterOut { n: self.roster.n, acc: hex::encode(self.roster.acc) },
        };
        serde_json::to_vec(&o).unwrap_or_default()
    }
}

// ───────────── 握手第 2 条─────────────

/// 拒绝的原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HsErr {
    NoSess,
    Dup,
    Busy,
    Roster,
    Version,
}

impl HsErr {
    pub fn as_str(self) -> &'static str {
        match self {
            HsErr::NoSess => "nosess",
            HsErr::Dup => "dup",
            HsErr::Busy => "busy",
            HsErr::Roster => "roster",
            HsErr::Version => "version",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Msg2 {
    Ok {
        inc: Inc,
        recv: u64,
        ts: u64,
        roster: RosterHead,
    },
    /// `vs` 只在 `version` 时有（非空）。
    Err {
        err: HsErr,
        vs: Vec<u64>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Msg2OkRaw {
    v: u64,
    inc: String,
    recv: u64,
    ts: u64,
    roster: RosterRaw,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Msg2ErrRaw {
    v: u64,
    err: String,
    #[serde(default, deserialize_with = "present")]
    vs: Option<Vec<u64>>,
}

impl Msg2 {
    /// 有 `err` 字段就按「拒绝」解析，否则按「成功」解析。
    pub fn parse(b: &[u8]) -> Result<Msg2, FormatError> {
        #[derive(Deserialize)]
        struct Probe {
            err: Option<serde::de::IgnoredAny>,
        }
        let probe: Probe = from_object(b)?;
        if probe.err.is_some() {
            let r: Msg2ErrRaw = from_object(b)?;
            if r.v != 1 {
                return Err(ferr("v"));
            }
            let err = match r.err.as_str() {
                "nosess" => HsErr::NoSess,
                "dup" => HsErr::Dup,
                "busy" => HsErr::Busy,
                "roster" => HsErr::Roster,
                "version" => HsErr::Version,
                _ => return Err(ferr("err")),
            };
            let vs = match (err, r.vs) {
                (HsErr::Version, Some(vs)) if !vs.is_empty() => {
                    for v in &vs {
                        int("vs", *v)?;
                    }
                    vs
                }
                (HsErr::Version, _) => return Err(ferr("vs required for version")),
                (_, Some(_)) => return Err(ferr("vs only for version")),
                (_, None) => Vec::new(),
            };
            Ok(Msg2::Err { err, vs })
        } else {
            let r: Msg2OkRaw = from_object(b)?;
            if r.v != 1 {
                return Err(ferr("v"));
            }
            Ok(Msg2::Ok {
                inc: Inc(hex_exact::<16>("inc", &r.inc)?),
                recv: int("recv", r.recv)?,
                ts: int("ts", r.ts)?,
                roster: roster_head(r.roster)?,
            })
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        match self {
            Msg2::Ok { inc, recv, ts, roster } => {
                #[derive(Serialize)]
                struct O {
                    v: u32,
                    inc: String,
                    recv: u64,
                    ts: u64,
                    roster: RosterOut,
                }
                serde_json::to_vec(&O {
                    v: 1,
                    inc: hex::encode(inc.0),
                    recv: *recv,
                    ts: *ts,
                    roster: RosterOut { n: roster.n, acc: hex::encode(roster.acc) },
                })
                .unwrap_or_default()
            }
            Msg2::Err { err, vs } => {
                #[derive(Serialize)]
                struct E<'a> {
                    v: u32,
                    err: &'a str,
                    #[serde(skip_serializing_if = "Option::is_none")]
                    vs: Option<&'a [u64]>,
                }
                let vs = (*err == HsErr::Version).then_some(vs.as_slice());
                serde_json::to_vec(&E { v: 1, err: err.as_str(), vs }).unwrap_or_default()
            }
        }
    }
}

// ───────────── 信令内容（docs/specs/link-protocol.md §2.2）─────────────

/// 信令载荷：`hub = None` 表示 PAR1 `v:1`（无 `hub` 字段），`hub = Some(id)` 表示 PAR2 `v:2`（`hub` 入 `mac`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigBody {
    pub hub: Option<String>,
    pub rid: [u8; 16],
    pub ts: u64,
    pub mac: [u8; 16],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SigRawV1 {
    v: u64,
    op: String,
    rid: String,
    ts: u64,
    mac: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SigRawV2 {
    v: u64,
    op: String,
    hub: String,
    rid: String,
    ts: u64,
    mac: String,
}

#[derive(Serialize)]
struct SigOutV1<'a> {
    v: u32,
    op: &'a str,
    rid: String,
    ts: u64,
    mac: String,
}

#[derive(Serialize)]
struct SigOutV2<'a> {
    v: u32,
    op: &'a str,
    hub: &'a str,
    rid: String,
    ts: u64,
    mac: String,
}

impl SigBody {
    pub fn v1(rid: [u8; 16], ts: u64, mac: [u8; 16]) -> SigBody {
        SigBody { hub: None, rid, ts, mac }
    }

    pub fn v2(hub: String, rid: [u8; 16], ts: u64, mac: [u8; 16]) -> SigBody {
        SigBody { hub: Some(hub), rid, ts, mac }
    }

    pub fn version(&self) -> u32 {
        if self.hub.is_some() { 2 } else { 1 }
    }

    pub fn parse(b: &[u8]) -> Result<SigBody, FormatError> {
        let v = peek_version(b)?;
        match v {
            1 => {
                let r: SigRawV1 = from_object(b)?;
                if r.v != 1 || r.op != "link" {
                    return Err(ferr("v/op"));
                }
                Ok(SigBody { hub: None, rid: hex_exact::<16>("rid", &r.rid)?, ts: int("ts", r.ts)?, mac: hex_exact::<16>("mac", &r.mac)? })
            }
            2 => {
                let r: SigRawV2 = from_object(b)?;
                if r.v != 2 || r.op != "link" {
                    return Err(ferr("v/op"));
                }
                if r.hub.is_empty() || r.hub.len() > 128 || !r.hub.is_ascii() {
                    return Err(ferr("hub"));
                }
                Ok(SigBody {
                    hub: Some(r.hub),
                    rid: hex_exact::<16>("rid", &r.rid)?,
                    ts: int("ts", r.ts)?,
                    mac: hex_exact::<16>("mac", &r.mac)?,
                })
            }
            _ => Err(ferr("v/op")),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        match &self.hub {
            Some(hub) => {
                serde_json::to_vec(&SigOutV2 { v: 2, op: "link", hub, rid: hex::encode(self.rid), ts: self.ts, mac: hex::encode(self.mac) })
                    .unwrap_or_default()
            }
            None => serde_json::to_vec(&SigOutV1 { v: 1, op: "link", rid: hex::encode(self.rid), ts: self.ts, mac: hex::encode(self.mac) })
                .unwrap_or_default(),
        }
    }
}

// ───────────── CTRL─────────────

/// 候选地址的种类。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandKind {
    Host,
    Srflx,
}

/// Debug 是手写的：`cand` 的 `pk` 是这次升级尝试的秘密（派生 `psk` / `hk`），打成 `<redacted>`。
#[derive(Clone, PartialEq, Eq)]
pub enum Ctrl {
    /// `{"t":"cand",...}`（直连升级用；不支持直连的实现只解析、记日志、忽略）。`pk` 释放时自动清零。
    Cand { a: AttemptId, pk: Zeroizing<[u8; 32]>, c: Vec<(CandKind, SocketAddr)>, why: Option<String> },
    /// `{"t":"route",...}`：诊断（直连升级用）。
    Route { a: AttemptId, ok: bool },
    /// `{"t":"netchg"}`（直连升级用）。
    NetChg,
    /// 未知的 `t`：忽略。
    Unknown(String),
}

impl std::fmt::Debug for Ctrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Ctrl::Cand { a, pk: _, c, why } => {
                f.debug_struct("Cand").field("a", a).field("pk", &"<redacted>").field("c", c).field("why", why).finish()
            }
            Ctrl::Route { a, ok } => f.debug_struct("Route").field("a", a).field("ok", ok).finish(),
            Ctrl::NetChg => f.write_str("NetChg"),
            Ctrl::Unknown(t) => f.debug_tuple("Unknown").field(t).finish(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CandItemRaw {
    k: String,
    a: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CandRaw {
    #[allow(dead_code)]
    t: String,
    a: String,
    pk: String,
    c: Vec<CandItemRaw>,
    #[serde(default, deserialize_with = "present")]
    why: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteRaw {
    #[allow(dead_code)]
    t: String,
    a: String,
    ok: bool,
    #[serde(default, deserialize_with = "present")]
    kind: Option<String>,
    #[serde(default, deserialize_with = "present")]
    addr: Option<String>,
    #[serde(default, deserialize_with = "present")]
    via: Option<String>,
    #[serde(default, deserialize_with = "present")]
    rtt_ms: Option<u64>,
    #[serde(default, deserialize_with = "present")]
    why: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NetChgRaw {
    #[allow(dead_code)]
    t: String,
}

impl Ctrl {
    /// 编 `cand`（直连升级第 1 步）：`c` 是空的时候带 `why`（`off` / `none`），否则不带。
    pub fn cand_json(a: AttemptId, pk: &[u8; 32], c: &[(CandKind, SocketAddr)], why: Option<&str>) -> Bytes {
        let c: Vec<serde_json::Value> = c
            .iter()
            .map(|(k, addr)| {
                let k = match k {
                    CandKind::Host => "host",
                    CandKind::Srflx => "srflx",
                };
                serde_json::json!({"k": k, "a": format_addr(*addr)})
            })
            .collect();
        let mut v = serde_json::json!({"t": "cand", "a": hex::encode(a.0), "pk": hex::encode(pk), "c": c});
        if let Some(w) = why {
            v["why"] = w.into();
        }
        Bytes::from(v.to_string())
    }

    /// 编成功的 `route`（直连升级第 5 步）：`kind` 总是 `quic`，`via` 是 `host` / `srflx` / `prflx`。
    pub fn route_ok_json(a: AttemptId, addr: SocketAddr, via: &str, rtt_ms: u64) -> Bytes {
        let v = serde_json::json!({"t": "route", "a": hex::encode(a.0), "ok": true, "kind": "quic", "addr": format_addr(addr), "via": via, "rtt_ms": rtt_ms});
        Bytes::from(v.to_string())
    }

    /// 编失败的 `route`（`ok:false`，`why` 最多 64 字节）。
    pub fn route_fail_json(a: AttemptId, why: &str) -> Bytes {
        Bytes::from(serde_json::json!({"t": "route", "a": hex::encode(a.0), "ok": false, "why": why}).to_string())
    }

    /// 编 `netchg`（会话响应方发）。
    pub fn netchg_json() -> Bytes {
        Bytes::from_static(br#"{"t":"netchg"}"#)
    }

    /// 解析 CTRL：不是 JSON 对象、缺 `t`、已知的 `t` 但字段不对 → `Err`（忽略这条、记日志）；未知的 `t` → `Unknown`。
    pub fn parse(b: &[u8]) -> Result<Ctrl, FormatError> {
        #[derive(Deserialize)]
        struct T {
            t: String,
        }
        let t: T = from_object(b)?;
        match t.t.as_str() {
            "cand" => {
                let mut r: CandRaw = from_object(b)?;
                if r.c.len() > 16 {
                    r.pk.zeroize();
                    return Err(ferr("cand: too many"));
                }
                let why = match (r.c.is_empty(), r.why) {
                    (true, Some(w)) if w == "off" || w == "none" => Some(w),
                    (true, _) => {
                        r.pk.zeroize();
                        return Err(ferr("cand: why required when c empty"));
                    }
                    (false, Some(_)) => {
                        r.pk.zeroize();
                        return Err(ferr("cand: why only when c empty"));
                    }
                    (false, None) => None,
                };
                let mut c = Vec::with_capacity(r.c.len());
                for it in r.c {
                    let k = match it.k.as_str() {
                        "host" => CandKind::Host,
                        "srflx" => CandKind::Srflx,
                        _ => {
                            r.pk.zeroize();
                            return Err(ferr("cand: k"));
                        }
                    };
                    match parse_addr(&it.a) {
                        Ok(addr) => c.push((k, addr)),
                        Err(e) => {
                            r.pk.zeroize();
                            return Err(e);
                        }
                    }
                }
                let pk_res = hex_exact::<32>("pk", &r.pk);
                r.pk.zeroize();
                let pk = Zeroizing::new(pk_res?);
                Ok(Ctrl::Cand { a: AttemptId(hex_exact::<8>("a", &r.a)?), pk, c, why })
            }
            "route" => {
                let r: RouteRaw = from_object(b)?;
                let a = AttemptId(hex_exact::<8>("a", &r.a)?);
                if r.ok {
                    let (Some(kind), Some(addr), Some(via), Some(rtt), None) = (r.kind, r.addr, r.via, r.rtt_ms, r.why) else {
                        return Err(ferr("route ok: fields"));
                    };
                    if kind != "quic" || !matches!(via.as_str(), "host" | "srflx" | "prflx") {
                        return Err(ferr("route ok: kind/via"));
                    }
                    parse_addr(&addr)?;
                    int("rtt_ms", rtt)?;
                } else {
                    let (None, None, None, None, Some(why)) = (r.kind, r.addr, r.via, r.rtt_ms, r.why) else {
                        return Err(ferr("route !ok: fields"));
                    };
                    if why.len() > 64 {
                        return Err(ferr("route: why too long"));
                    }
                }
                Ok(Ctrl::Route { a, ok: r.ok })
            }
            "netchg" => {
                let _: NetChgRaw = from_object(b)?;
                Ok(Ctrl::NetChg)
            }
            other => Ok(Ctrl::Unknown(other.to_owned())),
        }
    }
}

#[cfg(test)]
mod tests;

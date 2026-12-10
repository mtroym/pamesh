//! 信箱服务端：帧和判定见 `docs/specs/hub-protocol.md` §4。
//!
//! 每条连接两个任务：读循环处理 hello / ping / pub / sub / last；推送任务是这条连接唯一的下行
//! 消息写者，按游标从库里顺序读、顺序写，所以每个 conv 的下行连续不跳号。新消息只是唤醒它，
//! 内容一律以库为准。所有状态都在库里，Hub 重启后客户端按游标补齐。
//!
//! 在线和信令（解码和校验在 `link.rs`）：hello 带了 `caps:["sig"]` 的正式连接
//! 算在线（`who`）、收信令（`sig`）；welcome 固定通告 `caps:["sig","relay"]`。带了 sig 的连接另有一个信令写任务，
//! 从 64 帧的队列里取；投递方只往队列里放，满了跳过，从不等写。探测连接不通告、不处理新帧。
//!
//! 内存：一条连接常驻的是 tungstenite 的读写缓冲（只涨不缩：读缓冲约它见过的最大一帧，
//! 写缓冲按倍增长，帧大小不一时到最大一帧的两倍左右）、推送任务手上的一批消息（`BATCH_BYTES`）和信令队列（64 帧，
//! 一帧最多约 5.6 KB；一条信令只编码一次、按实际长度存，同一个 cid 的几条连接共享同一块内存）。推送一帧前先等上一帧
//! 写完，编完码就放掉那条消息：慢连接上手里只有写缓冲里那一帧。一条连接的信令队列满了是 64 帧 × 约 5.5 KB ≈ 350 KB，
//! 64 条连接都满就是 23 MB，所以所有信令队列另有一个合计的字节上限 `SIG_BYTES`（4 MiB）。实测最坏（hubstress
//! sigflood mutual：64 条慢读、互发信令、推送堵着、各发过一条最大的 pub；macOS debug 版 footprint）约 750 KB/条，
//! 有了合计上限约 680 KB/条。
//!
//! 帧本身不驻留：hello 的字符串字段解码时就截（`Short`），`subs` 边解边收、只留 64 个
//! （`Subs`；一条 89 KB、1 万多个键的 hello 解码峰值实测约 4 KB，原来整张表约 1 MB），解完马上拆开、丢掉原文；
//! 读循环里每一帧都先在 `step` 里解完、算好回复，原文（最大 87 KB，分片发来的是单独的一块）和解出来的帧在 await
//! 写之前就丢了；`who` / `sig` 的字段超过合规长度的不分配（`link::Lax`）。实测（hubstress，macOS debug 版
//! footprint 峰值，64 条）：88 KB 的 kind 25.1 → 13.1 MB，1.1 万个键的 subs 63.2 → 15.4 MB，
//! 慢读 + 推送堵着 + 分片的超长 rq 的 sig + 分片的最大 pub 34.5 → 26.8 MB。

mod frame;
mod pump;
mod registry;

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::ws::{Utf8Bytes, WebSocket};
use futures_util::StreamExt;
use pa_proto::bounded::{BoundedSubs, HUB_CAPS, ServerHello, exact, parse_json_object, trunc};
use pa_proto::id::{Kind, is_hub_cid};
pub use pa_proto::{MAX_BODY, MAX_SUBS};
use serde_json::{Value, json};
use tokio::sync::{Notify, Semaphore};
use tokio::time::{Instant as TInstant, timeout_at};
use tokio_util::sync::CancellationToken;

use self::frame::{Step, ahead_frame, obj, sub_forbid_reason};
use self::pump::sig_pump;
use self::registry::{Conn, Cursor, Registry, SigConn};
use crate::events::{Events, Fields, merge};
use crate::fields;
use crate::link::{Bucket, CAP_SIG};
use crate::member::{self, Auth, Grant};
use crate::space::Space;
use crate::store::{Status, Store};
use crate::ws::{ReadErr, Wire, drain, log_err, rand_hex, read_msg};

#[cfg(test)]
use self::frame::{msg_frame, parse_in, sig_line, sort_convs};
#[cfg(test)]
use self::registry::SigItem;
#[cfg(test)]
use crate::link::{self, SIG_QUEUE};
#[cfg(test)]
use crate::store::Msg;
#[cfg(test)]
use pa_proto::bounded::KIND_MAX;
#[cfg(test)]
use pa_proto::id::{is_conv, is_mid};
#[cfg(test)]
use tokio::sync::mpsc;

/// 一条 WebSocket 消息的上限：base64 之后的消息体再加帧的其余部分（见 `docs/specs/hub-protocol.md` §4）。
pub const READ_LIMIT: usize = MAX_BODY * 4 / 3 + 4096;
/// 写缓冲上限（`ws::limits`）。最大的一帧下行是消息体 64 KiB 的 `msg`（base64 之后 87384 字节，加上其余字段约 87.8 KB）；
/// 其余的帧都小得多（welcome 带 64 个 head 约 10 KB，`who` 在 `--max-conns 64` 时最多十几 KB）。
pub const WRITE_LIMIT: usize = 96 << 10;
/// 所有带 sig 的连接的信令发送队列合计最多占多少字节（帧长之和）。每条连接 64 帧（`SIG_QUEUE`）照旧，
/// 这是另加的一道：持令牌的人开满 `--max-conns` 条互发的连接、让每个队列都满着，64 × 64 帧 × 5.6 KB 约 23 MB；
/// 有了它最多 4 MiB。额度不够和队列满一样处理：这条连接不放、不计数，不等也不报错。
pub const SIG_BYTES: usize = 4 << 20;
/// 推送一次从库里取多少：最多 100 条、消息体合计不超过 64 KiB（至少一条）。推送任务写一帧要等对方读，
/// 网络差的客户端会让它拿着这一批等上好几秒，所以按字节限得紧；小消息照样一次 100 条。
const BATCH_MSGS: usize = 100;
const BATCH_BYTES: usize = MAX_BODY;
const _: () = assert!(BATCH_BYTES == 64 << 10, "推送一批的上限变了：先重算内存预算");

/// 这条连接从哪个入口进来的（CF 落点或直连）。
#[derive(Clone, Default)]
pub struct Meta {
    pub path: String,
    pub colo: String,
}

pub struct Hub {
    st: Store,
    ev: Events,
    reg: Mutex<Registry>,
    drained: Notify,
    next_id: AtomicU64,
    /// 停机开始了（`shutdown` 里和 `Registry::closing` 一起定）。还没发 hello 的连接不在 `reg.conns` 里，`shutdown`
    /// 关不到它们，等 hello 时看这个自己关
    stopping: CancellationToken,
    /// 开了成员认证（`--roster-conv`）
    auth: Option<Arc<Auth>>,
}

impl Hub {
    pub fn with_auth(st: Store, ev: Events, auth: Option<Arc<Auth>>) -> Arc<Hub> {
        Arc::new(Hub {
            st,
            ev,
            reg: Mutex::new(Registry::default()),
            drained: Notify::new(),
            next_id: AtomicU64::new(1),
            stopping: CancellationToken::new(),
            auth,
        })
    }

    pub fn store(&self) -> &Store {
        &self.st
    }

    fn is_closing(&self) -> bool {
        self.reg.lock().expect("hub registry mutex poisoned (fail-closed)").closing
    }

    /// `sig` 有值：这条连接带了 `caps:["sig"]`，算在线、收信令。
    fn register(&self, cn: &Arc<Conn>, sig: Option<SigConn>) -> bool {
        let mut r = self.reg.lock().expect("hub registry mutex poisoned (fail-closed)");
        if r.closing {
            return false;
        }
        r.reg_n += 1;
        let reg = r.reg_n;
        cn.reg.store(reg, Ordering::Relaxed);
        r.conns.insert(cn.id, cn.clone());
        for conv in cn.pos.lock().expect("conn cursor mutex poisoned").keys() {
            r.by_conv.entry(conv.clone()).or_default().insert(cn.id);
        }
        if let Some(sc) = sig {
            debug_assert!(!cn.roster_mode, "mode=roster 连接绝不允许进入 Registry::sigs");
            if !cn.roster_mode {
                r.sigs.entry((cn.space, cn.cid.clone())).or_default().insert(reg, sc);
            }
        }
        true
    }

    fn unregister(&self, cn: &Conn) {
        let mut r = self.reg.lock().expect("hub registry mutex poisoned (fail-closed)");
        r.conns.remove(&cn.id);
        r.by_conv.retain(|_, set| {
            set.remove(&cn.id);
            !set.is_empty()
        });
        let reg = cn.reg.load(Ordering::Relaxed);
        let sk = (cn.space, cn.cid.clone());
        if let Some(m) = r.sigs.get_mut(&sk) {
            m.remove(&reg);
            if m.is_empty() {
                r.sigs.remove(&sk);
            }
        }
        if r.conns.is_empty() {
            self.drained.notify_waiters();
        }
    }

    fn add_sub(&self, conv: &str, cn: &Conn) {
        let mut r = self.reg.lock().expect("hub registry mutex poisoned (fail-closed)");
        if r.conns.contains_key(&cn.id) {
            r.by_conv.entry(conv.to_string()).or_default().insert(cn.id);
        }
    }

    pub(crate) fn notify(&self, conv: &str) {
        let r = self.reg.lock().expect("hub registry mutex poisoned (fail-closed)");
        if let Some(set) = r.by_conv.get(conv) {
            for id in set {
                if let Some(cn) = r.conns.get(id) {
                    cn.poke();
                }
            }
        }
    }

    /// `who` 用的 `online`（`docs/specs/hub-protocol.md` §3）：仅列同一 `Space`（且在 PAR2 空间或有成员认证时仅列已认证成员），带上 `caps`。
    fn online(&self, space: Space, authed_only: bool) -> serde_json::Map<String, Value> {
        let r = self.reg.lock().expect("hub registry mutex poisoned (fail-closed)");
        r.sigs
            .iter()
            .filter(|((s, _), _)| *s == space)
            .filter_map(|((_, cid), m)| {
                let sc = if authed_only { m.values().find(|sc| sc.authed) } else { m.values().next() }?;
                Some((cid.clone(), json!({"kind": sc.kind, "since": sc.since, "caps": sc.caps})))
            })
            .collect()
    }

    fn deliver(
        &self,
        space: Space,
        to: &str,
        f: &Utf8Bytes,
        sender_class: Option<&Arc<Semaphore>>,
        token_class: Option<&Arc<Semaphore>>,
    ) -> usize {
        self.reg.lock().expect("hub registry mutex poisoned (fail-closed)").deliver(space, to, f, sender_class, token_class)
    }

    /// 当前的正式连接数（不含探测）。
    pub fn conns(&self) -> usize {
        self.reg.lock().expect("hub registry mutex poisoned (fail-closed)").conns.len()
    }

    /// 拒绝新连接，用 1001 关掉已有连接（客户端会重连并按游标补齐），最多等 d，之后硬断。还没发 hello 的连接自己看到
    /// `stopping` 也用 1001 关（`serve`），这里不等它们：停机时等所有连接退出的是 `lib.rs` 的 `finish`。
    pub async fn shutdown(&self, d: Duration) {
        let cs: Vec<Arc<Conn>> = {
            let mut r = self.reg.lock().expect("hub registry mutex poisoned (fail-closed)");
            r.closing = true;
            r.conns.values().cloned().collect()
        };
        self.stopping.cancel();
        for cn in &cs {
            let w = cn.wire.clone();
            tokio::spawn(async move { w.close(1001, "hub restart").await });
        }
        let deadline = TInstant::now() + d;
        loop {
            let wait = self.drained.notified();
            if self.conns() == 0 {
                return;
            }
            if timeout_at(deadline, wait).await.is_err() {
                break;
            }
        }
        for cn in &cs {
            cn.wire.kill.cancel();
        }
    }

    async fn ahead(&self, conv: &str, after: i64) -> Option<Value> {
        match self.st.last_seq(conv).await {
            Ok(ls) if after > ls => Some(ahead_frame(conv, ls, after)),
            _ => None,
        }
    }

    fn log(&self, ev: &str, f: Fields) {
        self.ev.log(ev, f);
    }

    /// 踢掉一条认证过的连接（`docs/specs/hub-protocol.md` §2 第 7 步）：4401，原因 revoked / frozen；`KICK_GRACE` 内关不完就硬断。
    async fn kick(&self, wire: &Arc<Wire>, g: Option<&Grant>) -> (&'static str, bool) {
        let why = match (&self.auth, g) {
            (Some(a), Some(g)) => a.kick_why_in(g.space, &g.fpr),
            _ => "revoked",
        };
        member::reap(wire);
        let need_drain = wire.finish_close(pa_proto::auth::CLOSE_AUTH, why).await;
        (why, need_drain)
    }

    /// 认证过的连接：welcome、pong 里带上对应空间的当前挑战。
    fn add_chal(&self, cn: &Conn, v: &mut Value) {
        if let (Some(a), Some(g)) = (&self.auth, &cn.grant) {
            v["chal"] = Value::String(a.chal_hex_in(g.space));
        }
    }

    /// 处理一条已经通过鉴权、完成升级的 WebSocket 连接，直到断开。`grant`：成员认证过的（`docs/specs/hub-protocol.md` §2 第 7 步），hello 的 cid 必须是
    /// 名册里这个成员的，不是就 4401 `cid`。
    pub async fn serve(self: Arc<Self>, ws: WebSocket, meta: Meta, ctl: crate::sock::Ctl, grant: Option<Grant>) {
        struct KillOnDrop(CancellationToken);
        impl Drop for KillOnDrop {
            fn drop(&mut self) {
                self.0.cancel();
            }
        }
        let start = Instant::now();
        let sid = rand_hex(6);
        let space = grant.as_ref().map_or(Space::LegacyToken, |g| g.space);
        let roster_mode = grant.as_ref().is_some_and(|g| g.roster_mode);
        let read_limit = if roster_mode { pa_proto::auth::READ_LIMIT } else { READ_LIMIT };
        let roster_conv = match space {
            Space::Net(_) => space.roster_conv(),
            Space::LegacyToken => self.auth.as_ref().and_then(|a| a.legacy_conv().map(str::to_owned)),
        };
        let (sink, mut rx) = ws.split();
        let wire = Arc::new(Wire::new(sink, ctl));
        let _kill = KillOnDrop(wire.kill.clone());
        // 认证过的连接另起一个只盯 `kick` 的小任务：一旦吊销或冻结，不依赖读循环回到 `select!`，
        // 立刻起 `reap`（`KICK_GRACE` 后 `kill_now` 硬断）并尽力发 4401。
        if let (Some(a), Some(g)) = (&self.auth, &grant) {
            let (a, sp, fpr, kick, w) = (a.clone(), g.space, g.fpr, g.kick.clone(), wire.clone());
            tokio::spawn(async move {
                tokio::select! {
                    _ = kick.cancelled() => {
                        member::reap(&w);
                        w.finish_close(pa_proto::auth::CLOSE_AUTH, a.kick_why_in(sp, &fpr)).await;
                    }
                    _ = w.kill.cancelled() => {}
                }
            });
        }

        let first = tokio::select! {
            biased;
            r = read_msg(&mut rx, &wire, Duration::from_secs(15), read_limit) => r,
            _ = self.stopping.cancelled() => {
                if wire.finish_close(1001, "hub shutting down").await {
                    drain(&mut rx, &wire).await;
                }
                return;
            }
            _ = member::kicked(grant.as_ref()) => {
                if self.kick(&wire, grant.as_ref()).await.1 {
                    drain(&mut rx, &wire).await;
                }
                return;
            }
        };
        let hello = match first.map(|b| parse_json_object::<ServerHello>(&b)) {
            Err(e) => {
                self.log("hub_bad_hello", fields! {"sid" => sid, "path" => meta.path, "err" => log_err(&e.text())});
                return;
            }
            Ok(Err(e)) => {
                self.log("hub_bad_hello", fields! {"sid" => sid, "path" => meta.path, "err" => log_err(&e)});
                wire.close(1007, "bad json").await;
                drain(&mut rx, &wire).await;
                return;
            }
            Ok(Ok(h)) => h,
        };
        let ServerHello { t, cid, kind, hb_ms, subs, caps } = hello;
        let cid = match exact(&cid) {
            Some(c) if exact(&t) == Some("hello") && is_hub_cid(c) => c.to_string(),
            _ => {
                self.log("hub_bad_hello", fields! {"sid" => sid, "path" => meta.path, "err" => ""});
                wire.close(1008, "bad hello").await;
                drain(&mut rx, &wire).await;
                return;
            }
        };
        if let Some(g) = &grant
            && g.cid != cid
        {
            self.log("hub_auth_cid", fields! {"sid" => sid, "path" => meta.path, "cid" => cid, "fpr" => g.fpr.short()});
            wire.close(pa_proto::auth::CLOSE_AUTH, "cid").await;
            drain(&mut rx, &wire).await;
            return;
        }
        if self.is_closing() {
            wire.close(1001, "hub shutting down").await;
            drain(&mut rx, &wire).await;
            return;
        }
        if exact(&kind) == Some("probe") {
            if roster_mode {
                wire.close(1008, "roster only").await;
                drain(&mut rx, &wire).await;
                return;
            }
            drop(subs);
            let kicked = tokio::select! {
                biased;
                _ = self.probe(&mut rx, &wire, &meta, &sid) => false,
                _ = self.stopping.cancelled() => {
                    wire.flush_started_close().await;
                    wire.kill.cancel();
                    return;
                }
                _ = member::kicked(grant.as_ref()) => true,
            };
            if kicked && self.kick(&wire, grant.as_ref()).await.1 {
                drain(&mut rx, &wire).await;
            }
            wire.kill.cancel();
            return;
        }
        let kind = kind.map(|k| k.s).unwrap_or_default();
        let store_sender = space.store_sender(&cid);

        let last = match self.st.last_cseq(&store_sender).await {
            Ok(v) => v,
            Err(e) => {
                self.log("hub_store_err", fields! {"sid" => sid, "cid" => cid, "err" => e});
                wire.close(1011, "store").await;
                drain(&mut rx, &wire).await;
                return;
            }
        };
        let caps = caps.unwrap_or_default();
        let is_web = grant.as_ref().is_some_and(|g| g.kind == Kind::Web);
        let BoundedSubs { keep, dropped } = subs.unwrap_or_default();
        // 校验初始订阅权限：mode=roster 仅允许本网名册会话；Kind::Web 仅允许 w/<pid>/…；PAR2 须带本网前缀；纯令牌禁越权读 PAR2 业务会话
        for conv in keep.keys() {
            if let Some(why) = sub_forbid_reason(space, roster_mode, roster_conv.as_deref(), is_web, self.auth.as_deref(), conv) {
                wire.close(1008, why).await;
                drain(&mut rx, &wire).await;
                return;
            }
        }
        let cn = Arc::new(Conn {
            id: self.next_id.fetch_add(1, Ordering::Relaxed),
            reg: AtomicU64::new(0),
            space,
            cid: cid.clone(),
            roster_mode,
            roster_conv: roster_conv.clone(),
            wake: Notify::new(),
            wire: wire.clone(),
            pos: Mutex::new(HashMap::new()),
            grant,
        });
        let mut ahead = Vec::new();
        let mut heads = BTreeMap::new();
        for (conv, after) in keep {
            let after = after.max(0);
            cn.pos.lock().expect("conn cursor mutex poisoned").insert(conv.clone(), Cursor { seq: after, generation: 0 });
            let Ok(ls) = self.st.last_seq(&conv).await else { continue };
            heads.insert(conv.clone(), ls);
            if after > ls {
                ahead.push(ahead_frame(&conv, ls, after));
            }
        }
        // mode=roster 严禁注册进 `Registry::sigs` / `online` / `who`，也不起 `sig_pump`
        let (sig, sig_rx) = if !roster_mode && caps.has(CAP_SIG) {
            let (sc, rx) = SigConn::new(&kind, cn.grant.is_some(), caps.0.clone());
            (Some(sc), Some(rx))
        } else {
            (None, None)
        };
        if !self.register(&cn, sig) {
            wire.close(1001, "hub shutting down").await;
            drain(&mut rx, &wire).await;
            return;
        }

        let base = fields! {"sid" => sid, "cid" => cid, "kind" => trunc(&kind, 16), "path" => meta.path, "colo" => meta.colo};
        let nsubs = cn.pos.lock().expect("conn cursor mutex poisoned").len();
        let mut open = fields! {"subs" => nsubs, "subs_dropped" => dropped, "last_cseq" => last, "caps" => caps.0};
        if roster_mode {
            open.insert("mode".into(), Value::String("roster".into()));
        }
        if let Some(g) = &cn.grant {
            open.insert("fpr".into(), Value::String(g.fpr.short()));
        }
        self.log("hub_open", merge(&base, open));
        let mut welcome_caps: Vec<&str> = HUB_CAPS.to_vec();
        if self.auth.as_ref().is_some_and(|a| a.has_par2()) {
            welcome_caps.push("net");
            welcome_caps.push("par2ops:1");
        }
        let mut welcome = json!({"t": "welcome", "sid": sid, "colo": meta.colo, "path": meta.path, "proto": 1, "last_cseq": last,
            "heads": heads, "caps": welcome_caps});
        self.add_chal(&cn, &mut welcome);
        if let Err(e) = wire.write(&welcome).await {
            if cn.grant.as_ref().is_some_and(|g| g.kick.is_cancelled()) {
                let (why, need_drain) = self.kick(&wire, cn.grant.as_ref()).await;
                self.log("hub_close", merge(&base, fields! {"dur_s" => secs(start), "code" => -1, "err" => format!("kicked: {why}")}));
                self.unregister(&cn);
                if need_drain {
                    drain(&mut rx, &wire).await;
                }
                return;
            }
            self.log("hub_close", merge(&base, fields! {"dur_s" => secs(start), "err" => format!("welcome: {e}")}));
            self.unregister(&cn);
            return;
        }
        for a in ahead {
            self.log("hub_cursor_ahead", merge(&base, obj(&a)));
            let _ = wire.write(&a).await;
        }

        let pushed = Arc::new(AtomicI64::new(0));
        let stop = CancellationToken::new();
        let pump = tokio::spawn(self.clone().pump(cn.clone(), stop.clone(), pushed.clone()));
        cn.poke();
        let sig_pump = sig_rx.map(|q| tokio::spawn(sig_pump(wire.clone(), q, stop.clone())));
        let mut bucket = Bucket::new();

        let hb = match hb_ms.unwrap_or(0) {
            v if v <= 0 => Duration::from_secs(25),
            v => Duration::from_millis(v as u64),
        };
        let read_timeout =
            hb.saturating_mul(3).saturating_add(Duration::from_secs(15)).clamp(Duration::from_secs(5), Duration::from_secs(300));
        let (mut pubs, mut dups, mut nacks) = (0i64, 0i64, 0i64);
        let mut closed_by_us = false;
        let rerr: ReadErr = loop {
            if cn.grant.as_ref().is_some_and(|g| g.kick.is_cancelled()) {
                let (why, need_drain) = self.kick(&wire, cn.grant.as_ref()).await;
                closed_by_us = need_drain;
                break ReadErr::Ws(format!("kicked: {why}"));
            }
            let b = tokio::select! {
                biased;
                _ = member::kicked(cn.grant.as_ref()) => {
                    let (why, need_drain) = self.kick(&wire, cn.grant.as_ref()).await;
                    closed_by_us = need_drain;
                    break ReadErr::Ws(format!("kicked: {why}"));
                }
                r = read_msg(&mut rx, &wire, read_timeout, read_limit) => match r {
                    Ok(b) => b,
                    Err(_) if cn.grant.as_ref().is_some_and(|g| g.kick.is_cancelled()) => {
                        let (why, need_drain) = self.kick(&wire, cn.grant.as_ref()).await;
                        closed_by_us = need_drain;
                        break ReadErr::Ws(format!("kicked: {why}"));
                    }
                    Err(e) => break e,
                },
            };
            match self.step(b, &cn, &mut bucket) {
                Step::Bad(e) => {
                    wire.close(1007, "bad json").await;
                    closed_by_us = true;
                    break ReadErr::Ws(e);
                }
                Step::Forbid(why) => {
                    wire.close(1008, why).await;
                    closed_by_us = true;
                    break ReadErr::Ws(why.into());
                }
                Step::Skip => {}
                Step::Reply(v) => {
                    let _ = wire.write(&v).await;
                }
                Step::Nack(v) => {
                    nacks += 1;
                    let _ = wire.write(&v).await;
                }
                Step::Pub { mid, conv, cseq, body } => {
                    let res = match self.st.append(&store_sender, cseq, &mid, &conv, body).await {
                        Ok(r) => r,
                        Err(e) => {
                            self.log("hub_store_err", merge(&base, fields! {"err" => e.clone()}));
                            wire.close(1011, "store").await;
                            closed_by_us = true;
                            break ReadErr::Ws(e);
                        }
                    };
                    if res.status == Status::Stored {
                        self.notify(&conv);
                        if let Some(a) = &self.auth
                            && a.legacy_conv() == Some(conv.as_str())
                        {
                            a.poke(res.seq);
                        }
                    }
                    match res.status {
                        Status::Stored | Status::Dup => {
                            pubs += 1;
                            if res.status == Status::Dup {
                                dups += 1;
                            }
                            let ack = json!({"t": "ack", "mid": mid, "cseq": res.cseq, "conv": conv, "seq": res.seq,
                                "dup": res.status == Status::Dup, "expect": res.expect});
                            let _ = wire.write(&ack).await;
                        }
                        st => {
                            nacks += 1;
                            let _ =
                                wire.write(&json!({"t": "nack", "mid": mid, "cseq": cseq, "why": st.as_str(), "expect": res.expect})).await;
                        }
                    }
                }
                Step::Sub { conv, after } => {
                    if cn.reset(&conv, after) {
                        self.add_sub(&conv, &cn);
                    }
                    if let Some(a) = self.ahead(&conv, after).await {
                        self.log("hub_cursor_ahead", merge(&base, obj(&a)));
                        let _ = wire.write(&a).await;
                    }
                    cn.poke();
                }
                Step::Last { id } => match self.st.last_cseq(&store_sender).await {
                    Ok(l) => {
                        let _ = wire.write(&json!({"t": "last", "id": id, "last_cseq": l})).await;
                    }
                    Err(e) => self.log("hub_store_err", merge(&base, fields! {"err" => e})),
                },
            }
        };
        stop.cancel();
        let _ = pump.await;
        if let Some(p) = sig_pump {
            let _ = p.await;
        }
        self.log(
            "hub_close",
            merge(
                &base,
                fields! {"dur_s" => secs(start), "code" => rerr.code(), "err" => log_err(&rerr.text()),
                "pubs" => pubs, "dups" => dups, "nacks" => nacks, "pushed" => pushed.load(Ordering::Relaxed)},
            ),
        );
        self.unregister(&cn);
        // 我们发了 1007 / 1011 的话，读到对方回的关闭帧（最多 5 秒）再断，关闭握手走完整。
        // 1009 不用：tungstenite 报了超限之后流就结束了，读不出东西；那种情况靠 lingering close 不让对方收到 RST
        if closed_by_us {
            drain(&mut rx, &wire).await;
        }
        wire.kill.cancel();
    }
}

/// 持续时间，精确到 0.1 秒（向下取整）。
pub fn secs(t: Instant) -> f64 {
    (t.elapsed().as_millis() / 100) as f64 / 10.0
}

#[cfg(test)]
mod tests;

//! Link 的 Relay（`docs/specs/hub-protocol.md` §7）：两条 WebSocket 按 rid 配对，之后原样转发二进制消息、不落库。
//!
//! - `GET /relay?k=<令牌>&r=<rid>&role=i&jh=<64 hex>` 路由发起方，先连
//! - `GET /relay?k=<令牌>&r=<rid>&role=r&j=<32 hex>` 路由响应方：SHA-256(j 解回的 16 个字节) == jh 才配对
//!
//! 挂载方（`lib.rs`）先查令牌（403）、停机（503）、Origin（403），再交给 `Relay::handle`：参数（400）、名额（503）、升级。
//!
//! 每条连接一个任务，只有它读自己的流。等待中的连接定时收 ping 的回应、看有没有早到的数据；配对以后，读到的二进制
//! 消息由读它的那个任务写给对方，写完才读下一条（每个方向一次只转一条，写超时 10 秒），缓冲不会越积越多。
//! 配对状态和墓碑在 `State` 里，一把同步锁，锁里不 await；一条连接要关时，由它自己的任务按定下的关闭码去关。
//! 计时（等待超时、ping、空闲）都在连接自己的任务里，不另起任务。
//!
//! 上限（升级之前查，超了 503）：有发起方的 rid 64 个（等待中或已配对）；每个来源没配对的连接 32 条；另外 pa-hub
//! 自己限 Relay 连接总数 160 条（含正在关的）——先到的响应方协议里没有全局上限，持令牌的人换着来源能一直开；
//! 64 对占满是 128 条，剩 32 条给等待中的。两个总数都按内存预算定。
//! 实测（macOS debug 版，hubstress）：配对过、两个方向各转过一条 65535 字节消息的连接常驻约 176 KB（tungstenite 的
//! 读写缓冲只涨不缩），先转 65534 再转 65535 字节的约 274 KB（写缓冲按倍增长）；等待中、发了半个 65535 字节帧的
//! 约 73 KB；直连口的 TLS 连接各再多 30–90 KB。
//! 升级之后：每个 rid 先到的响应方最多 4 条（第 5 条 4409 busy）；墓碑最多 65536 个，满了淘汰最老的；
//! 单条消息 65535 字节（读帧头时就拒，1009）；写缓冲 `WRITE_LIMIT`（一直发 ping 不读的连接，pong 排不下就不再排）。

mod session;
mod state;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{WebSocket, WebSocketUpgrade};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use tokio::sync::{Notify, Semaphore, oneshot};
use tokio::time::{Instant as TInstant, timeout_at};
use tokio_util::sync::CancellationToken;

pub(crate) use self::state::lower_hex;
#[cfg(test)]
pub(crate) use self::state::tomb_bytes;
pub use self::state::{Admission, Hold, Key, PairHold, Req, j_ok, parse_req};
use self::state::{Arrive, End, Ev, Fate, Pair, Rid, Side, Slot, State, Tombs, Waiter, rid8};
use crate::events::Events;
use crate::fields;
use crate::mailbox::secs;
use crate::member::{self, Auth, Grant, Share, space_fpr_key};
use crate::sock::Ctl;
use crate::space::Space;
use crate::ws::{self, Wire, drain};
use crate::{Sources, http_error, source_key};

#[cfg(test)]
use axum::body::Bytes;
#[cfg(test)]
use sha2::{Digest, Sha256};

/// 单条消息上限（一条 Noise 消息）。
pub const MAX_MSG: usize = 65535;
/// 写缓冲上限：最大的一帧下行是转发的 65535 字节二进制消息（帧头 4 字节），再留 4 KiB 给 pong、关闭帧、ping。
/// 一直发 ping 不读的连接，写缓冲最多到这里（`ws::limits`）。
pub const WRITE_LIMIT: usize = 68 << 10;
/// 配对成功时给两边各发的文本消息（就这 14 个字节，不带换行）。
const PAIRED: &str = r#"{"t":"paired"}"#;
const PING: &[u8] = b"pa";

/// 墓碑最多多少个（`Cfg::max_tombs` 的默认值）。满表的内存见 `Tombs`，上界在编译期检查（`tomb_bytes`）。
pub const MAX_TOMBS: usize = 65536;

/// 时间常数和上限。默认值是 Relay 契约的（`max_conns` 是 pa-hub 自己另加的总数）；只有测试会调小。
#[derive(Clone, Debug)]
pub struct Cfg {
    /// 发起方等响应方，到点 4408 nopeer
    pub init_wait: Duration,
    /// 先到的响应方等发起方，到点 4408 nopeer
    pub resp_wait: Duration,
    /// 配对后两个方向都没有数据消息，两边 4411 idle
    pub idle: Duration,
    /// 给等待中的连接发 ping 的间隔；ping 发出后这么久没有 pong 就当半开、直接断开
    pub ping: Duration,
    /// 写一个 ping 的超时（按进度算，最多 `ping`）：连着这么久写不出去（对方不读，pong 占满了写缓冲和内核）也当半开、
    /// 直接断开；等待到点时 ping 还没写出去也一样。线上等于 `ping`（编译期查），
    /// 只有单测调小
    pub ping_write: Duration,
    /// 转发一条消息的写超时，超了两边 4412 slow
    pub write: Duration,
    pub tomb: Duration,
    pub max_tombs: usize,
    /// 有发起方的 rid（等待中或已配对）
    pub max_pairs: usize,
    /// 每个来源还没配对的连接（两种 role 都算）
    pub max_per_src: usize,
    /// 每个 rid 先到、在等发起方的响应方
    pub max_wait_r: usize,
    /// Relay 连接总数（从放行到这条连接的任务结束）
    pub max_conns: usize,
    /// 下面五个只在开了成员认证（`--roster-conv`，`docs/specs/hub-protocol.md` §2 第 7 步）时用，都在上面的总数之内：
    /// 只有令牌的连接合计最多 `token_conns` 条、`token_pairs` 对（每个来源没配对的仍是 `max_per_src`）；
    /// 每个成员（FPR）最多 `fpr_conns` 条、其中没配对的 `fpr_wait` 条、`fpr_pairs` 对（不再按来源算）
    pub token_conns: usize,
    pub token_pairs: usize,
    pub fpr_conns: usize,
    pub fpr_wait: usize,
    pub fpr_pairs: usize,
}

impl Cfg {
    /// 线上用的（`Default` 也是它）。是常量，`lib.rs` 能在编译期查名额。
    pub const DEFAULT: Cfg = Cfg {
        init_wait: Duration::from_secs(30),
        resp_wait: Duration::from_secs(10),
        idle: Duration::from_secs(120),
        // 要比响应方的 10 秒等待短，半开的连接才发现得了
        ping: Duration::from_secs(5),
        ping_write: Duration::from_secs(5),
        write: Duration::from_secs(10),
        tomb: Duration::from_secs(600),
        max_tombs: MAX_TOMBS,
        max_pairs: 64,
        max_per_src: 32,
        max_wait_r: 4,
        max_conns: 160,
        token_conns: 40,
        token_pairs: 16,
        fpr_conns: 16,
        fpr_wait: 8,
        fpr_pairs: 8,
    };
}

impl Default for Cfg {
    fn default() -> Cfg {
        Cfg::DEFAULT
    }
}

pub struct Relay {
    cfg: Cfg,
    ev: Events,
    st: Mutex<State>,
    pairs: Arc<Semaphore>,
    total: Arc<Semaphore>,
    sources: Sources,
    drained: Notify,
    /// 开了成员认证才有；下面五个份额也只在那时用（`Cfg::token_conns` 等）
    auth: Option<Arc<Auth>>,
    token_total: Arc<Semaphore>,
    token_pairs: Arc<Semaphore>,
    fpr_conns: Sources,
    fpr_wait: Sources,
    fpr_pairs: Sources,
}

/// 登记在 `live` 里；丢掉时摘掉，全空了叫醒停机流程。
struct Live<'a>(&'a Relay, u64);

impl Drop for Live<'_> {
    fn drop(&mut self) {
        if let Ok(mut st) = self.0.st.lock() {
            st.live.remove(&self.1);
            if st.live.is_empty() {
                self.0.drained.notify_waiters();
            }
        }
    }
}

impl Relay {
    #[cfg(test)]
    pub fn new(ev: Events, cfg: Cfg) -> Arc<Relay> {
        Relay::with_auth(ev, cfg, None)
    }

    pub fn with_auth(ev: Events, cfg: Cfg, auth: Option<Arc<Auth>>) -> Arc<Relay> {
        Arc::new(Relay {
            ev,
            st: Mutex::new(State {
                slots: HashMap::new(),
                tombs: Tombs::new(cfg.tomb, cfg.max_tombs),
                live: HashMap::new(),
                next_id: 0,
                closing: false,
            }),
            pairs: Arc::new(Semaphore::new(cfg.max_pairs)),
            total: Arc::new(Semaphore::new(cfg.max_conns)),
            sources: Sources::default(),
            drained: Notify::new(),
            auth,
            token_total: Arc::new(Semaphore::new(cfg.token_conns)),
            token_pairs: Arc::new(Semaphore::new(cfg.token_pairs)),
            fpr_conns: Sources::default(),
            fpr_wait: Sources::default(),
            fpr_pairs: Sources::default(),
            cfg,
        })
    }

    pub fn auth(&self) -> Option<&Arc<Auth>> {
        self.auth.as_ref()
    }

    /// 令牌、停机、Origin 已由挂载方查过：参数不对 400，超限 503，都过了就升级。
    /// `src` 是来源地址（见 `lib.rs` 的 `relay_src`），`path` 是入口（cf / direct）。
    #[cfg(test)]
    pub fn handle(
        self: &Arc<Self>,
        q: &str,
        src: IpAddr,
        path: &'static str,
        ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
        lh: Ctl,
    ) -> Response {
        let Some(req) = parse_req(q) else { return http_error(StatusCode::BAD_REQUEST, "bad request") };
        self.handle_as(req, src, path, ws, lh, None)
    }

    /// 同 `handle`，参数已经解好（400 在挂载方），成员认证也已经查过（`grant`）：超限 503，过了就升级。
    pub fn handle_as(
        self: &Arc<Self>,
        req: Req,
        src: IpAddr,
        path: &'static str,
        ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
        lh: Ctl,
        grant: Option<Grant>,
    ) -> Response {
        let ws = match ws {
            Ok(ws) => ws,
            Err(r) => return r.into_response(),
        };
        let adm = match self.admit(&req.key, source_key(src), grant.as_ref()) {
            Ok(a) => a,
            Err(m) => return http_error(StatusCode::SERVICE_UNAVAILABLE, m),
        };
        let me = self.clone();
        // 超过上限的消息在读帧头时就被拒（不读内容），回 1009
        ws::limits(ws, MAX_MSG, WRITE_LIMIT).on_upgrade(move |s| me.serve(s, req, adm, path, lh, grant))
    }

    /// 占名额：总连接数、全局对数（只有 role=i）、每个来源。开了成员认证时再占它那一份：只有令牌的占令牌的
    /// 份额（连接数、对数）、照旧按来源算没配对的；成员按 FPR 占连接数、对数、没配对的。哪个满了都是 503；已经占到的
    /// 随返回值丢掉还回去。
    fn admit(&self, key: &Key, src: u128, grant: Option<&Grant>) -> Result<Admission, &'static str> {
        if self.st.lock().expect("relay state mutex poisoned (fail-closed)").closing {
            return Err("shutting down");
        }
        let total = self.total.clone().try_acquire_owned().map_err(|_| "busy")?;
        let init = matches!(key, Key::I(_));
        let pair = if init { Some(self.pairs.clone().try_acquire_owned().map_err(|_| "busy")?) } else { None };
        let sem = |s: &Arc<Semaphore>| s.clone().try_acquire_owned().map(|p| Share::Sem { _p: p }).map_err(|_| "busy");
        let (share, pshare, wait) = match (&self.auth, grant) {
            (None, _) => (None, None, self.sources.enter(src, self.cfg.max_per_src).ok_or("busy")?),
            (Some(_), None) => {
                let c = sem(&self.token_total)?;
                let p = if init { Some(sem(&self.token_pairs)?) } else { None };
                (Some(c), p, self.sources.enter(src, self.cfg.max_per_src).ok_or("busy")?)
            }
            (Some(_), Some(g)) => {
                let k = space_fpr_key(g.space, &g.fpr);
                let busy_fpr = if matches!(g.space, Space::Net(_)) { "busy fpr" } else { "busy" };
                let c = Share::Count { _g: self.fpr_conns.enter(k, self.cfg.fpr_conns).ok_or(busy_fpr)? };
                let p = match init {
                    true => Some(Share::Count { _g: self.fpr_pairs.enter(k, self.cfg.fpr_pairs).ok_or(busy_fpr)? }),
                    false => None,
                };
                (Some(c), p, self.fpr_wait.enter(k, self.cfg.fpr_wait).ok_or(busy_fpr)?)
            }
        };
        let pair = pair.map(|p| PairHold { _all: p, _share: pshare });
        Ok(Admission { total, share, hold: Hold { _src: wait, pair } })
    }

    /// 一条升级好的连接，直到它关掉。
    async fn serve(self: Arc<Self>, ws: WebSocket, req: Req, adm: Admission, path: &'static str, lh: Ctl, grant: Option<Grant>) {
        struct KillOnDrop(CancellationToken);
        impl Drop for KillOnDrop {
            fn drop(&mut self) {
                self.0.cancel();
            }
        }
        let Admission { total: _total, share: _share, hold } = adm;
        let (sink, mut rx) = ws.split();
        let wire = Arc::new(Wire::new(sink, lh));
        let _kill = KillOnDrop(wire.kill.clone());
        let id = {
            let mut st = self.st.lock().expect("relay state mutex poisoned (fail-closed)");
            st.next_id += 1;
            let id = st.next_id;
            st.live.insert(id, wire.clone());
            id
        };
        let _live = Live(&self, id);
        let space = grant.as_ref().map_or(Space::LegacyToken, |g| g.space);
        // 独立 500ms `kick` 看守任务，与 `mailbox.rs` 一致——即使主循环卡在 `ack_close`/写缓冲，吊销或冻结后 500ms 内必硬断。
        if let Some(g) = &grant {
            let (kick, w) = (g.kick.clone(), wire.clone());
            tokio::spawn(async move {
                tokio::select! {
                    _ = kick.cancelled() => {
                        member::reap(&w);
                    }
                    _ = w.kill.cancelled() => {}
                }
            });
        }
        let me = Arc::new(Side {
            id,
            space,
            key: req.key,
            path,
            wire,
            start: Instant::now(),
            sent: CancellationToken::new(),
            fate: Mutex::new(Fate { code: 0, why: "closed", rst: false }),
            grant,
        });
        let paired = match self.arrive(&me, &req, hold) {
            Arrive::Reject => {
                self.log_unpaired(&me, &req.rid);
                None
            }
            Arrive::Paired(p) => {
                self.ev.log("relay_pair", fields! {"rid" => rid8(&p.rid), "i_path" => p.i.path, "r_path" => p.r.path});
                Some((p, None))
            }
            Arrive::Wait(ev) => self.wait(&me, &req.rid, &mut rx, ev).await,
        };
        if let Some((p, first)) = paired {
            self.forward(&me, &p, &mut rx, first).await;
        }
        let f = me.fate();
        if f.code == pa_proto::auth::CLOSE_AUTH {
            // 被踢的：`KICK_GRACE`（500ms）内关不完就硬断
            member::reap(&me.wire);
        }
        if f.rst {
            me.wire.kill_now();
        } else if f.code != 0 {
            me.wire.close(f.code, f.why).await;
            drain(&mut rx, &me.wire).await;
        }
        me.wire.kill.cancel();
    }

    /// 到达时的配对状态机（按 `(Space, Rid)` 隔离，`docs/specs/hub-protocol.md` §7）。
    fn arrive(&self, me: &Arc<Side>, req: &Req, hold: Hold) -> Arrive {
        let mut guard = self.st.lock().expect("relay state mutex poisoned (fail-closed)");
        let st = &mut *guard;
        let now = Instant::now();
        let reject = |code, why| {
            me.set_fate(code, why);
            Arrive::Reject
        };
        if st.closing {
            return reject(1001, "shutdown");
        }
        let sk = (me.space, req.rid);
        // 配对过的、发起方配对前走了的：同 Space 内一律 busy
        if st.tombs.contains(me.space, &req.rid, now) {
            return reject(4409, "busy");
        }
        let (tx, rx) = oneshot::channel();
        let mine = Waiter { side: me.clone(), hold, tx };
        match (st.slots.remove(&sk), req.key) {
            (None, Key::I(_)) => {
                st.slots.insert(sk, Slot::Init(mine));
                Arrive::Wait(rx)
            }
            (None, Key::R(_)) => {
                st.slots.insert(sk, Slot::Resp(vec![mine]));
                Arrive::Wait(rx)
            }
            // 已经配上了，或者同一个 (Space, rid) 第二条 role=i
            (Some(s @ Slot::Paired { .. }), _) | (Some(s @ Slot::Init(_)), Key::I(_)) => {
                st.slots.insert(sk, s);
                reject(4409, "busy")
            }
            // 发起方到了，有先到的响应方：配最早到的、j 对的那条，其余 badj
            (Some(Slot::Resp(ws)), Key::I(jh)) => {
                let mut matched = None;
                for w in ws {
                    match w.side.key {
                        Key::R(j) if matched.is_none() && j_ok(&j, &jh) => matched = Some(w),
                        _ => w.end(4403, "badj"),
                    }
                }
                match matched {
                    Some(w) => Arrive::Paired(self.pair_locked(st, me.space, req.rid, mine, w, now)),
                    None => {
                        st.slots.insert(sk, Slot::Init(mine));
                        Arrive::Wait(rx)
                    }
                }
            }
            // 响应方到了，发起方在等
            (Some(Slot::Init(w)), Key::R(j)) => match w.side.key {
                Key::I(jh) if j_ok(&j, &jh) => Arrive::Paired(self.pair_locked(st, me.space, req.rid, w, mine, now)),
                _ => {
                    st.slots.insert(sk, Slot::Init(w));
                    reject(4403, "badj")
                }
            },
            // 响应方先到，前面已经有在等的
            (Some(Slot::Resp(mut ws)), Key::R(_)) => {
                if ws.len() >= self.cfg.max_wait_r {
                    st.slots.insert(sk, Slot::Resp(ws));
                    return reject(4409, "busy");
                }
                ws.push(mine);
                st.slots.insert(sk, Slot::Resp(ws));
                Arrive::Wait(rx)
            }
        }
    }

    /// 配成一对：在等的那边收到 Paired。两边的来源名额让出来；发起方占的全局对数跟着这一对，到结束才还。
    fn pair_locked(&self, st: &mut State, space: Space, rid: Rid, init: Waiter, resp: Waiter, now: Instant) -> Arc<Pair> {
        let Waiter { side: i, hold: ih, tx: itx } = init;
        let Waiter { side: r, hold: rh, tx: rtx } = resp;
        let p = Arc::new(Pair {
            space,
            rid,
            i,
            r,
            at: now,
            last: AtomicU64::new(0),
            inflight: AtomicU32::new(0),
            done: Notify::new(),
            bytes: Default::default(),
            msgs: Default::default(),
            end: CancellationToken::new(),
        });
        let Hold { _src, pair: permit } = ih;
        drop(_src);
        drop(rh);
        st.slots.insert((space, rid), Slot::Paired { pair: p.clone(), _permit: permit });
        // 到达的那边的接收端已经丢了，发不出去不要紧
        let _ = itx.send(Ev::Paired(p.clone()));
        let _ = rtx.send(Ev::Paired(p.clone()));
        p
    }

    /// 结束一对（只有第一次生效）并记 relay_close。
    fn end_pair(&self, p: &Arc<Pair>, how: End) {
        let first = self.end_pair_locked(&mut self.st.lock().expect("relay state mutex poisoned (fail-closed)"), p, how);
        if first {
            self.log_pair_close(p, how.word());
        }
    }

    /// 两边定下关闭码、rid 留墓碑、还全局对数的名额，然后叫醒两边的任务去关。第一次返回 true。
    fn end_pair_locked(&self, st: &mut State, p: &Arc<Pair>, how: End) -> bool {
        if p.end.is_cancelled() {
            return false;
        }
        let sk = (p.space, p.rid);
        if matches!(st.slots.get(&sk), Some(Slot::Paired { pair, .. }) if Arc::ptr_eq(pair, p)) {
            st.slots.remove(&sk);
        }
        st.tombs.add(p.space, p.rid, Instant::now());
        let both = |code, why| {
            p.i.set_fate(code, why);
            p.r.set_fate(code, why);
        };
        match how {
            End::Peer { leaver, code } => {
                let (l, o) = if leaver == p.i.id { (&p.i, &p.r) } else { (&p.r, &p.i) };
                // code 0：已经回过对方的关闭帧，或者连接断了，不再发关闭帧（原因用不上）
                l.set_fate(
                    code,
                    match code {
                        1003 => "binary only",
                        1009 => "message too big",
                        _ => "peer",
                    },
                );
                o.set_fate(4410, "peer");
            }
            End::Idle => both(4411, "idle"),
            End::Slow { slow } => {
                both(4412, "slow");
                // 写不进去的那一边：关闭帧也写不进去，直接 RST；快的一边照常收 4412
                let s = if slow == p.i.id { &p.i } else { &p.r };
                s.set_rst(4412, "slow");
            }
            End::Shutdown => both(1001, "shutdown"),
            End::Kicked { who, why } => {
                let (k, o) = if who == p.i.id { (&p.i, &p.r) } else { (&p.r, &p.i) };
                k.set_fate(pa_proto::auth::CLOSE_AUTH, why);
                o.set_fate(4410, "peer");
            }
        }
        p.end.cancel();
        true
    }

    /// 被踢的原因：revoked / frozen。
    fn kick_why(&self, me: &Side) -> &'static str {
        match (&self.auth, &me.grant) {
            (Some(a), Some(g)) => a.kick_why_in(g.space, &g.fpr),
            _ => "revoked",
        }
    }

    fn log_pair_close(&self, p: &Pair, why: &str) {
        let n = |a: &AtomicU64| a.load(Ordering::Relaxed);
        self.ev.log(
            "relay_close",
            fields! {"rid" => rid8(&p.rid), "dur_s" => secs(p.at), "bytes_ir" => n(&p.bytes[0]), "bytes_ri" => n(&p.bytes[1]),
            "msgs_ir" => n(&p.msgs[0]), "msgs_ri" => n(&p.msgs[1]), "why" => why},
        );
    }

    /// 没配对就结束的连接：why 是它的关闭原因（busy / badj / early / nopeer / closed / shutdown）。
    fn log_unpaired(&self, me: &Side, rid: &Rid) {
        self.ev.log(
            "relay_close",
            fields! {"rid" => rid8(rid), "dur_s" => secs(me.start), "bytes_ir" => 0, "bytes_ri" => 0, "msgs_ir" => 0,
            "msgs_ri" => 0, "why" => me.fate().why, "role" => me.key.role(), "paired" => false},
        );
    }

    /// 停机：拒绝新连接，所有 Relay 连接以 1001 关（relay_close 的 why 是 shutdown），最多等 d，之后硬断。
    pub async fn shutdown(&self, d: Duration) {
        let pairs: Vec<Arc<Pair>> = {
            let mut guard = self.st.lock().expect("relay state mutex poisoned (fail-closed)");
            let st = &mut *guard;
            st.closing = true;
            let mut pairs = Vec::new();
            for (_, s) in std::mem::take(&mut st.slots) {
                match s {
                    Slot::Init(w) => w.end(1001, "shutdown"),
                    Slot::Resp(ws) => ws.into_iter().for_each(|w| w.end(1001, "shutdown")),
                    Slot::Paired { pair, .. } => pairs.push(pair),
                }
            }
            pairs.retain(|p| self.end_pair_locked(st, p, End::Shutdown));
            pairs
        };
        for p in &pairs {
            self.log_pair_close(p, "shutdown");
        }
        let deadline = TInstant::now() + d;
        loop {
            let w = self.drained.notified();
            if self.st.lock().expect("relay state mutex poisoned (fail-closed)").live.is_empty() {
                return;
            }
            if timeout_at(deadline, w).await.is_err() {
                break;
            }
        }
        let left: Vec<Arc<Wire>> = self.st.lock().expect("relay state mutex poisoned (fail-closed)").live.values().cloned().collect();
        for w in left {
            w.kill.cancel();
        }
    }
}

#[cfg(test)]
mod tests;

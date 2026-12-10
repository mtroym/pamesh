//! 对外的入口：[`LinkHost`]（在 [`host`] 模块）和 [`LinkNode`]（每个本地身份一个：`dial`、`handle`、多 Hub 管理）。
//!
//! - `LinkNode`：按本地身份各一份的东西——服务处理函数、实例号、会话、`K_AB` 缓存、信令的去重和额度、握手额度，
//!   以及**按 Hub 拆分的 Multi-Hub 管理**（每台 Hub 各自独立 `signal_loop`、`hub_loop`、`HubGate`、`WhoPacer`、30s `who` 缓存、
//!   失败标记与退避；共同 Hub 选路与无退避 failover）。

pub(crate) mod accept;
mod dial;
pub(crate) mod direct;
pub(crate) mod host;
pub(crate) mod hs;
pub(crate) mod hubgate;
mod hubs;
pub(crate) mod off;
pub(crate) mod relay_plan;
pub(crate) mod roster_gate;
pub(crate) mod sess;
pub(crate) mod sigrx;

use bytes::Bytes;
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::consts::{Limits, Timing};
use crate::error::{DialError, LinkError};
#[cfg(test)]
use crate::session::VoidBy;
use crate::session::{Core, CoreInit, Effect, EndKind};
use crate::traits::{HubMeta, LocalIdentity, Signaling};
#[cfg(any(test, feature = "test-hooks"))]
use crate::types::RouteKind;
use crate::types::{Fpr, Inc, LinkPeer, NetGenesis, PeerInfo, Role, RosterState, SessId};
use crate::wire::route::ByeReason;
pub(crate) use host::Host;
#[cfg(test)]
pub(crate) use host::preauth_key;
use host::{RegErr, SessReserve, wait_closed};
pub(crate) use hubs::{HubSlot, HubState};
use relay_plan::{PlanCfg, RelayPlan};
use sigrx::{SigCfg, SigRx};

#[cfg(any(test, feature = "test-hooks"))]
pub use host::WrapFn;
pub use host::{HostConfig, LinkHost};
use sess::Sess;
pub use sess::{AcceptError, Channel, OpenRequest, RejectError, RouteSnapshot, SessSnapshot, SessionInfo, SwitchCounts};

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().expect("pa-link 状态锁已中毒（fail-closed）")
}

pub(crate) fn canonical(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(a.ip().to_canonical(), a.port())
}

type Handler = Arc<dyn Fn(OpenRequest) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// 新建会话的退避。
struct Backoff {
    step: usize,
    until: Instant,
    err: DialError,
}

type NewInflightRx = watch::Receiver<Option<Result<Arc<Sess>, DialError>>>;

pub(crate) struct NodeState {
    /// 会话按（对端 FPR，`sess`）查（握手第 5 步）。
    pub(crate) sessions: HashMap<(Fpr, SessId), Arc<Sess>>,
    /// 同一对端同一时间最多一个在建的 `new`。
    new_inflight: HashMap<Fpr, NewInflightRx>,
    backoff: HashMap<Fpr, Backoff>,
    /// 每个对端最近的实例号，以及最近换实例号的时刻（`link_inc_flap`）。
    peer_inc: HashMap<Fpr, Inc>,
    inc_changes: HashMap<Fpr, VecDeque<Instant>>,
    /// 握手额度（确认之后计，握手第 3 步）。
    pub(crate) hs_quota: HashMap<Fpr, VecDeque<Instant>>,
    /// 等确认的握手，按对端（整个 `LinkHost` 的总数在 `HostState`）。
    pub(crate) hs_pending: HashMap<Fpr, usize>,
    /// 信令的接收：去重、额度、排队、等配对的 `role=r`，都以 `from` 的 FPR 为键。
    pub(crate) sigrx: SigRx,
    /// 按 Hub 独立的运行态（`HubGate`、`WhoPacer`、30s `who` 缓存、失败降权、按 Hub 退避）。
    pub(crate) hub_states: HashMap<String, HubState>,
    /// 每个对端最近一次经由哪台 Hub 建路/失败（用于 Hub 回来时精确重置对应对端的退避）。
    pub(crate) peer_last_hub: HashMap<Fpr, String>,
    /// 上一次名册核对时名册追平了没有（「名册追上之后」重置退避只在从没追平变成追平时做）。
    caught_up: bool,
    /// `K_AB` 按对端 FPR 缓存（`docs/specs/link-protocol.md` §8）；每项记着算它用的对端 KexPub 和 cid，见 [`KabEntry`]。
    kab: HashMap<Fpr, KabEntry>,
    /// 每个对端没做决定的处理函数有几个：和它的会话共用一个计数（[`Core::set_peer_handlers`]），
    /// 跟着来件句柄走、会话结束不清。没有会话、没有名额还占着的项（只剩这里一个引用）建会话时顺手清掉。
    handler_slots: HashMap<Fpr, Arc<AtomicUsize>>,
}

/// `K_AB` 缓存的一项（`docs/specs/link-protocol.md` §8）：除了对端 FPR 这个键，算 `K_AB` 时随对端变的输入（KexPub、cid）也记下来，
/// 命中要求这两样都和这次问的 `LinkPeer` 一样，对不上就重算、替换。名册核对时（[`Node::recheck_roster`]）清掉
/// 已经和名册对不上的项（吊销、不在册、种类不能建 Link、KexPub 或 cid 变了、名册冻结）。`k` 释放时清零。
struct KabEntry {
    kex_pub: [u8; 32],
    cid: String,
    k: Zeroizing<[u8; 32]>,
}

impl NodeState {
    fn new(t: &Timing, l: &Limits) -> NodeState {
        NodeState {
            sessions: HashMap::new(),
            new_inflight: HashMap::new(),
            backoff: HashMap::new(),
            peer_inc: HashMap::new(),
            inc_changes: HashMap::new(),
            hs_quota: HashMap::new(),
            hs_pending: HashMap::new(),
            sigrx: SigRx::new(SigCfg::new(t, l)),
            hub_states: HashMap::new(),
            peer_last_hub: HashMap::new(),
            caught_up: false,
            kab: HashMap::new(),
            handler_slots: HashMap::new(),
        }
    }
}

pub(crate) struct Node {
    pub host: Arc<Host>,
    pub id: Arc<dyn LocalIdentity>,
    pub cid: String,
    pub kex_pub: [u8; 32],
    pub inc: Inc,
    /// 这个本地身份接着的所有 Hub（按登记顺序，支持运行期 `add_hub` / `remove_hub` 摘除任意一台）。叶子锁。
    pub(crate) hubs: Mutex<Vec<HubSlot>>,
    /// 服务表：叶子锁（交付 OPEN 时在会话的锁里查注册了没有，见 `sess` 模块的锁顺序）。
    services: RwLock<HashMap<String, Handler>>,
    st: Mutex<NodeState>,
    /// 这个本地身份关了（[`LinkNode::close`]）：Dial 报 `Closed`、不重试，新建的会话当场结束。
    closed: AtomicBool,
}

/// 这一对的会话数（会话计数）：算有路由的、恢复中的，**也算结束中的**；不算「记的对端实例号 ≠ 这次 `inc`」的。
pub(crate) fn pair_count_in(st: &NodeState, peer: &Fpr, inc: &Inc) -> usize {
    st.sessions.values().filter(|s| s.peer.fpr == *peer && s.peer_inc == *inc && !s.lock().is_ended()).count()
}

/// 窗口计数：清掉过期的，返回还剩几个。
pub(crate) fn window_count(q: &mut VecDeque<Instant>, now: Instant, win: Duration) -> usize {
    while q.front().is_some_and(|t| now.saturating_duration_since(*t) >= win) {
        q.pop_front();
    }
    q.len()
}

impl Node {
    pub(crate) fn new(host: Arc<Host>, id: Arc<dyn LocalIdentity>) -> Arc<Node> {
        let cid = id.cid().to_owned();
        let kex_pub = crate::crypto::x25519_pub(&id.kex_secret());
        let st = NodeState::new(&host.t, &host.lim);
        Arc::new(Node {
            host,
            id,
            cid,
            kex_pub,
            inc: Inc(crate::crypto::random()),
            hubs: Mutex::new(Vec::new()),
            services: RwLock::new(HashMap::new()),
            st: Mutex::new(st),
            closed: AtomicBool::new(false),
        })
    }

    pub(crate) fn st(&self) -> MutexGuard<'_, NodeState> {
        lock(&self.st)
    }

    pub(crate) fn try_st(&self) -> Option<MutexGuard<'_, NodeState>> {
        self.st.lock().ok()
    }

    pub(crate) fn peer_info(&self, peer: &LinkPeer) -> PeerInfo {
        PeerInfo { cid: peer.cid.clone(), kind: peer.kind, fpr: peer.fpr, net: NetGenesis(self.host.roster.genesis()) }
    }

    pub fn sessions(&self) -> Vec<Arc<Sess>> {
        self.st().sessions.values().cloned().collect()
    }

    /// 按会话表的键（对端 FPR，`sess`）找会话。
    pub(crate) fn session(&self, peer: &Fpr, sess: &SessId) -> Option<Arc<Sess>> {
        self.st().sessions.get(&(*peer, *sess)).cloned()
    }

    fn handler(&self, service: &str) -> Option<Handler> {
        self.services.read().ok().and_then(|g| g.get(service).cloned())
    }

    /// `K_AB`（`docs/specs/link-protocol.md` §2.3），按对端 FPR 缓存。DH 是全零（对方的 KexPub 是小阶点）时返回 `None`。
    ///
    /// 缓存命中要求条目记的 KexPub、cid 和 `peer` 的一样，不一样就按 `peer` 重算、替换（原来只看 FPR，
    /// 对端 KexPub 换了还给旧值）。算完放进缓存以后再问一次名册：`peer` 已经和名册对不上（比如调用方拿着吊销前查到的
    /// `LinkPeer`），就把刚放进去的这项删掉，不等下一次名册核对（和 [`Node::prune_kab`] 前后脚时也不会漏删）。
    pub fn kab(&self, peer: &LinkPeer) -> Option<Zeroizing<[u8; 32]>> {
        if let Some(e) = self.st().kab.get(&peer.fpr)
            && e.kex_pub == peer.kex_pub
            && e.cid == peer.cid
        {
            return Some(e.k.clone());
        }
        let k = crate::crypto::k_ab(&self.id.kex_secret(), &peer.kex_pub, &self.host.roster.genesis(), &self.cid, &peer.cid)?;
        self.st().kab.insert(peer.fpr, KabEntry { kex_pub: peer.kex_pub, cid: peer.cid.clone(), k: k.clone() });
        if !self.kab_current(&peer.fpr, &peer.kex_pub, &peer.cid) {
            self.drop_kab_if(&peer.fpr, &peer.kex_pub, &peer.cid);
        }
        Some(k)
    }

    /// 按这组输入算的 `K_AB` 还和名册对得上：名册没冻结，对端仍在册、种类能建 Link，KexPub 和 cid 都没变。
    /// 要问名册，不能拿着 `st` 调。
    fn kab_current(&self, fpr: &Fpr, kex_pub: &[u8; 32], cid: &str) -> bool {
        self.host.roster.state() != RosterState::Frozen
            && self.host.roster.member_by_fpr(fpr).is_some_and(|m| m.kind.can_link() && m.kex_pub == *kex_pub && m.cid == cid)
    }

    /// 删掉 `fpr` 这一项，但只在它还是按这组 KexPub、cid 算的时候删（别的调用方可能已经换成了对得上名册的新值）。
    fn drop_kab_if(&self, fpr: &Fpr, kex_pub: &[u8; 32], cid: &str) {
        let mut st = self.st();
        if st.kab.get(fpr).is_some_and(|e| e.kex_pub == *kex_pub && e.cid == cid) {
            st.kab.remove(fpr);
        }
    }

    /// 名册核对时清掉已经和名册对不上的 `K_AB` 缓存。先拷一份键、放开 `st` 再问名册，最后逐项删。
    fn prune_kab(&self) {
        let keys: Vec<(Fpr, [u8; 32], String)> = self.st().kab.iter().map(|(f, e)| (*f, e.kex_pub, e.cid.clone())).collect();
        for (f, k, c) in keys {
            if !self.kab_current(&f, &k, &c) {
                self.drop_kab_if(&f, &k, &c);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn kab_cached(&self, fpr: &Fpr) -> bool {
        self.st().kab.contains_key(fpr)
    }

    /// 本端身份自己还在册（KexPub 也对得上）。
    pub(crate) fn self_in_roster(&self) -> bool {
        self.host.roster.member(&self.cid).is_some_and(|m| m.kex_pub == self.kex_pub && m.kind.can_link())
    }

    /// 对端还能建 Link：在册、种类对、KexPub 没变、没有撞车。
    pub(crate) fn peer_ok(&self, peer: &LinkPeer) -> bool {
        self.host
            .roster
            .member_by_fpr(&peer.fpr)
            .is_some_and(|m| m.kind.can_link() && m.kex_pub == peer.kex_pub && m.cid == peer.cid && !self.host.roster.kex_clash(&m.kex_pub))
    }

    /// 名册变了（`docs/specs/link-protocol.md` §3.2）：
    /// - 冻结 → 所有会话 BYE `lost`、RESET `roster`，清空排队信令；
    /// - 本端或对方被吊销 → 对应会话 BYE `revoked`；
    /// - `HomeUnreachable` → 保留既有会话并暂停其 `idle_end` 计时，拒绝新建 `mode:"new"`；
    /// - `CaughtUp` → 恢复 `idle_end`、处理排队信令、从非追平转追平时重置退避；
    /// - 不管哪种状态，都清掉和名册对不上的 `K_AB` 缓存（冻结时全清）；
    /// - 冻结、本端或对方不在册了：当场结束对应的直连尝试（[`end_attempts`](Node::end_attempts)）。
    pub(crate) fn recheck_roster(self: &Arc<Self>) {
        self.prune_kab();
        let state = self.host.roster.state();
        let self_ok = self.self_in_roster();
        let now = Instant::now();
        let idle_paused = state == RosterState::HomeUnreachable;
        let mut gone: Vec<Fpr> = Vec::new();
        for s in self.sessions() {
            let kind = if state == RosterState::Frozen {
                Some(EndKind::Frozen)
            } else if !self_ok || !self.peer_ok(&s.peer) {
                Some(EndKind::Revoked)
            } else {
                None
            };
            if let Some(k) = kind {
                if self_ok && self.host.roster.member_by_fpr(&s.peer.fpr).is_none_or(|m| !m.kind.can_link()) && !gone.contains(&s.peer.fpr)
                {
                    gone.push(s.peer.fpr);
                }
                s.lock().end(k, now);
                s.driver.notify_one();
            } else {
                s.lock().set_idle_paused(idle_paused);
            }
        }
        self.end_attempts(state == RosterState::Frozen || !self_ok, &gone);
        match state {
            RosterState::Frozen => {
                let mut st = self.st();
                st.caught_up = false;
                st.sigrx.clear_queue();
            }
            RosterState::CaughtUp => {
                let was = std::mem::replace(&mut self.st().caught_up, true);
                if !was {
                    self.reset_all(|| now);
                }
                accept::drain_sig_queue(self);
            }
            RosterState::Behind => self.st().caught_up = false,
            RosterState::HomeUnreachable => {
                self.st().caught_up = false;
                // 若此前处于 Behind 排队的信令，HomeUnreachable 下也放行出队以便既有会话恢复（mode:"new" 会在握手第 4 步被拒）
                accept::drain_sig_queue(self);
            }
        }
    }

    /// 名册变了，当场结束这个本地身份的直连尝试（「结束」两端都：对方被吊销、本端名册冻结）：`all`（冻结、
    /// 本端自己不在册了）结束全部，否则结束 `gone` 里这些对端（不在册了、种类不能建 Link 的）的。不等会话的计时协程下一圈
    /// 看到会话进了结束中再结束（`end_session`）：那之前尝试还在打洞、拨号。KexPub 换了、撞车这类，会话照样结束，尝试由计时
    /// 协程结束。按会话结束算（不算失败、不发 `route`、不动退避）。不拿着任何 Link 的锁调（尝试表是叶子锁）。
    fn end_attempts(&self, all: bool, gone: &[Fpr]) {
        let Some(d) = &self.host.direct else { return };
        if !all && gone.is_empty() {
            return;
        }
        d.table(|t, _, now, out| {
            if all {
                t.end_matching(Some(self.cid.as_str()), None, now, out);
            }
            for f in gone {
                t.end_matching(Some(self.cid.as_str()), Some(f), now, out);
            }
        });
    }

    /// 处理会话的 [`Effect`]（在会话的计时协程里调，不拿着会话的锁）。
    pub(crate) fn on_effect(self: &Arc<Self>, s: &Arc<Sess>, e: Effect) {
        match e {
            Effect::Incoming { ch, service, params } => {
                // 交付时会话层已查过（含 ConnPolicy::allow_service）；Effect 晚一步再复核一次，防服务注销或策略收紧
                let h = self.handler(&service);
                let allowed = h.is_some() && self.host.conn_allow_service(&self.cid, &s.peer_info(), &service, &params);
                {
                    let mut c = s.lock();
                    if !c.incoming_live(ch) {
                        c.request_dropped(ch);
                        return;
                    }
                    if !allowed {
                        let _ = c.reject(ch, "nosvc");
                        return;
                    }
                }
                let Some(h) = h else { return };
                let req = OpenRequest::new(s.clone(), ch, service, params);
                let task = tokio::spawn(h(req));
                s.lock().set_handler_task(ch, task.abort_handle());
            }
            Effect::Ended(kind) => {
                {
                    let mut st = self.st();
                    let key = (s.peer.fpr, s.id);
                    if st.sessions.get(&key).is_some_and(|o| Arc::ptr_eq(o, s)) {
                        st.sessions.remove(&key);
                    }
                }
                if s.reserved.swap(false, Ordering::SeqCst) {
                    self.host.release_session(&s.peer.fpr);
                }
                s.plan_wake.notify_one();
                tracing::debug!(sess = %s.id.short(), peer = %s.peer.cid, ?kind, "link session ended");
                if matches!(kind, EndKind::Void(_)) {
                    self.note_void(s);
                }
            }
            Effect::Recovery => {
                s.plan().enter_recovery();
                self.kick(s);
            }
            Effect::Recovered => {
                s.plan().leave_recovery();
                s.plan_wake.notify_one();
            }
            // 生产路径不会产生（`new_sess` 填了 `Core::chan_release`，见 `Effect::ReleaseChannel`）；万一来了照放
            Effect::ReleaseChannel => self.host.release(&s.peer.fpr, self.host.lim.channel_reserve),
        }
    }

    /// 去重：`s` 不是保留的那个、由本端主控，三条同时成立时以 END `dup` 结束它。
    /// - 保留的那个 = 这一对在本端会话表里的全体会话中（主控方 cid，`sess`）按字节序最小的那个，条件 2、3 只看它
    ///   （原来是「有任何一个更小、有活路由的」就结束，保留的那个暂时没有活路由时也会结束 `s`）；
    /// - 条件 1（通道表空、没有在等的 Dial）和 `begin_end` 在同一把会话锁里判（原来查完放锁、再拿锁 END，
    ///   中间别的 Dial 能选中 `s`、分到 `seq` 发出 OPEN，END 就排到 OPEN 后面，那个 Dial 报 `Reset(Local(Closing))`）。
    pub(crate) fn check_dup(&self, s: &Arc<Sess>) {
        if s.role != Role::Initiator {
            return;
        }
        // 先在会话锁里粗筛一遍（计时协程每一圈都调，多数时候到这里就返回，不去拿 Node::st）
        {
            let c = s.lock();
            if c.phase != crate::session::Phase::Active || c.has_open_channels() {
                return;
            }
        }
        let keep_ok = {
            let st = self.st();
            let keep = st
                .sessions
                .values()
                .filter(|o| o.peer.fpr == s.peer.fpr)
                .min_by(|a, b| (a.ctl_cid.as_bytes(), &a.id.0).cmp(&(b.ctl_cid.as_bytes(), &b.id.0)));
            keep.is_some_and(|k| {
                !Arc::ptr_eq(k, s) && {
                    let c = k.lock();
                    c.phase == crate::session::Phase::Active && c.has_live_route()
                }
            })
        };
        if !keep_ok {
            return;
        }
        let mut c = s.lock();
        if c.phase == crate::session::Phase::Active && !c.has_open_channels() {
            tracing::debug!(sess = %s.id.short(), "link: duplicate session, END dup");
            c.begin_end("dup", Instant::now());
        }
    }

    /// 保留的会话先不发 END `idle`（去重第 3 条）：`s` 由本端主控、是这一对保留的那个，
    /// 这一对又有一个本端是响应方、还没结束的会话（不保留的那个，由对方主控）。对方随时可能以 END `dup` 结束那个会话，
    /// 本端这时以 END `idle` 结束保留的这个，两个会话就一起结束了。那个会话结束以后，空闲计时从头算。
    /// 计时协程每一圈计时之前调：拿 `Node::st` 和别的会话的锁，调用方不能拿着 `s` 的锁。
    pub(crate) fn idle_held(&self, s: &Arc<Sess>) -> bool {
        let st = self.st();
        let pair = || st.sessions.values().filter(|o| o.peer.fpr == s.peer.fpr);
        let keep = pair().min_by(|a, b| (a.ctl_cid.as_bytes(), &a.id.0).cmp(&(b.ctl_cid.as_bytes(), &b.id.0)));
        keep.is_some_and(|k| Arc::ptr_eq(k, s)) && pair().any(|o| !Arc::ptr_eq(o, s) && o.role == Role::Responder && !o.lock().is_ended())
    }

    /// 起一个会话的计时协程并登记，会话预留交给会话。
    pub(crate) fn register(self: &Arc<Self>, s: Arc<Sess>, reserve: SessReserve, pair_limit: Option<usize>) -> Result<(), RegErr> {
        {
            let mut st = self.st();
            let key = (s.peer.fpr, s.id);
            if st.sessions.contains_key(&key) {
                return Err(RegErr::Refused(ByeReason::Lost));
            }
            if pair_limit.is_some_and(|max| pair_count_in(&st, &s.peer.fpr, &s.peer_inc) >= max) {
                return Err(RegErr::Refused(ByeReason::Busy));
            }
            st.sessions.insert(key, s.clone());
            reserve.hand_over(&s);
        }
        tokio::spawn(sess::drive(s.clone()));
        let kind = if self.closed.load(Ordering::SeqCst) {
            Some(EndKind::Exit)
        } else if self.host.roster.state() == RosterState::Frozen {
            Some(EndKind::Frozen)
        } else if !self.self_in_roster() || !self.peer_ok(&s.peer) {
            Some(EndKind::Revoked)
        } else {
            None
        };
        match kind {
            Some(k) => {
                s.lock().end(k.clone(), Instant::now());
                s.driver.notify_one();
                Err(RegErr::Ended(k))
            }
            None => Ok(()),
        }
    }

    pub(crate) fn new_sess(self: &Arc<Self>, id: SessId, role: Role, peer: LinkPeer, peer_inc: Inc, off_ms: i64) -> Arc<Sess> {
        let ctl_cid = if role == Role::Initiator { self.cid.clone() } else { peer.cid.clone() };
        let mut core = Core::new(CoreInit {
            sess: id,
            role,
            peer: peer.clone(),
            local_cid: self.cid.clone(),
            my_inc: self.inc,
            peer_inc,
            timing: self.host.t.clone(),
            limits: self.host.lim.clone(),
            off_ms,
            now: Instant::now(),
        });
        core.set_idle_paused(self.host.roster.state() == RosterState::HomeUnreachable);
        core.set_peer_handlers({
            let mut st = self.st();
            st.handler_slots.retain(|_, n| Arc::strong_count(n) > 1);
            st.handler_slots.entry(peer.fpr).or_default().clone()
        });
        // 通道预留在会话锁里直接放（预算是叶子锁）：会话结束、计时协程退出以后才读空的通道也放得掉
        let (host, fpr) = (Arc::downgrade(&self.host), peer.fpr);
        core.chan_release = Some(Arc::new(move || {
            if let Some(h) = host.upgrade() {
                h.release(&fpr, h.lim.channel_reserve);
            }
        }));
        // 交付 OPEN 时查服务注册与 ConnPolicy::allow_service（早于 bad / limit 判定，根除枚举侧信道）
        let weak = Arc::downgrade(self);
        let peer_info = self.peer_info(&peer);
        core.svc_known = Some(Arc::new(move |svc: &str, params: &[u8]| {
            weak.upgrade().is_some_and(|n| n.handler(svc).is_some() && n.host.conn_allow_service(&n.cid, &peer_info, svc, params))
        }));
        let driver = core.driver.clone();
        let (t, l) = (&self.host.t, &self.host.lim);
        let now = Instant::now();
        let mut off = off::OffEstimator::new(t.off_window, now);
        let wall = self.host.clock.wall_ms();
        off.sample(now, wall, (wall as i64).saturating_sub(off_ms).max(0) as u64);
        Arc::new(Sess {
            id,
            role,
            peer,
            ctl_cid,
            peer_inc,
            core: Mutex::new(core),
            driver,
            node: Arc::downgrade(self),
            host: Arc::downgrade(&self.host),
            building: Default::default(),
            plan: Mutex::new(RelayPlan::new(PlanCfg::new(t, l), role == Role::Responder)),
            plan_wake: Default::default(),
            off: Mutex::new(off),
            void_noted: Default::default(),
            reserved: Default::default(),
            net: Default::default(),
            genesis: NetGenesis(self.host.roster.genesis()),
        })
    }

    /// 对端以实例号 `inc` 来 `new`（握手第 6 步和确认时复核）：这个对端别的实例在本地身份上、会话预留还占着的
    /// 会话有几个。新会话建成以后确认之后第 4 条（[`Node::note_peer_inc`]）就结束它们，所以名额和会话预留不算。在 `st` 锁里
    /// 数、在锁里占：会话预留放回之前一定先从表里删掉（`on_effect` 的 `Ended`），数到的都还没放，不会算两次。
    fn replacing_in(st: &NodeState, peer: &Fpr, inc: &Inc) -> usize {
        st.sessions.values().filter(|s| s.peer.fpr == *peer && s.peer_inc != *inc && s.reserved.load(Ordering::SeqCst)).count()
    }

    /// 响应方第 6 步：预算够不够再建一个会话（[`Node::replacing_in`] 的不算）。
    pub(crate) fn new_session_fits(&self, peer: &Fpr, inc: &Inc) -> bool {
        let st = self.st();
        self.host.session_fits(peer, Self::replacing_in(&st, peer, inc))
    }

    /// 响应方确认时复核：占会话名额和预留（[`Node::replacing_in`] 的不算）。
    pub(crate) fn reserve_new_session(&self, peer: &Fpr, inc: &Inc) -> Option<SessReserve> {
        let st = self.st();
        self.host.reserve_session_replacing(peer, Self::replacing_in(&st, peer, inc))
    }

    /// 对端换了实例号（握手确认之后第 4 条，两端对称）。
    pub(crate) fn note_peer_inc(&self, peer: &LinkPeer, inc: Inc) {
        let now = Instant::now();
        let old: Vec<Arc<Sess>> = {
            let mut st = self.st();
            let prev = st.peer_inc.insert(peer.fpr, inc);
            if prev.is_some_and(|p| p != inc) {
                let win = self.host.t.inc_flap_window;
                let q = st.inc_changes.entry(peer.fpr).or_default();
                q.push_back(now);
                if window_count(q, now, win) > self.host.lim.inc_flap_changes {
                    tracing::warn!(peer = %peer.cid, "link_inc_flap");
                }
            }
            st.sessions.values().filter(|s| s.peer.fpr == peer.fpr && s.peer_inc != inc).cloned().collect()
        };
        for s in old {
            s.lock().end(EndKind::NewInc, now);
            s.driver.notify_one();
        }
    }

    /// 关掉这个本地身份：叫停所有 Hub 的收信令与监控协程，结束所有会话。
    pub(crate) fn begin_close(self: &Arc<Self>) -> Vec<Arc<Sess>> {
        if self.closed.swap(true, Ordering::SeqCst) {
            return Vec::new();
        }
        for slot in lock(&self.hubs).iter_mut() {
            if let Some(tx) = slot.stop.take() {
                let _ = tx.send(true);
            }
        }
        {
            let mut st = self.host.st();
            if st.nodes.get(&self.cid).is_some_and(|w| std::ptr::eq(w.as_ptr(), Arc::as_ptr(self))) {
                st.nodes.remove(&self.cid);
            }
        }
        let ss = self.sessions();
        let now = Instant::now();
        for s in &ss {
            s.lock().end(EndKind::Exit, now);
            s.driver.notify_one();
        }
        ss
    }

    /// 取出所有 Hub 的收信令与监控协程句柄，供 `close()` 等待它们退出并释放 `Signaling::incoming` 接收端。
    pub(crate) fn take_sig_tasks(&self) -> Vec<tokio::task::JoinHandle<()>> {
        let mut out = Vec::new();
        for slot in lock(&self.hubs).iter_mut() {
            if let Some(h) = slot.sig_task.take() {
                out.push(h);
            }
            if let Some(h) = slot.hub_task.take() {
                out.push(h);
            }
        }
        out
    }

    /// 开始平滑升级排空（`docs/specs/auto-upgrade.md` §6.1）：停止所有 Hub 收信令/监控协程并从 `Host` 摘除本身份；
    /// 对已确认且有活路由的活跃会话发 `END`（原因 [`BYE_REASON_UPGRADE`](crate::consts::BYE_REASON_UPGRADE)），
    /// 刷空在途帧后与对端完成双向关闭；未确认或无活路由的会话直接按 `Exit` 结束。锁中毒时 fail-closed 不 panic。
    pub(crate) fn begin_upgrade_drain(self: &Arc<Self>) -> Vec<Arc<Sess>> {
        if self.closed.swap(true, Ordering::SeqCst) {
            return Vec::new();
        }
        if let Ok(mut hubs) = self.hubs.lock() {
            for slot in hubs.iter_mut() {
                if let Some(tx) = slot.stop.take() {
                    let _ = tx.send(true);
                }
            }
        } else {
            tracing::error!(cid = %self.cid, "link: hubs lock poisoned during upgrade drain");
        }
        self.host.unregister_node(&self.cid, self);
        let ss: Vec<Arc<Sess>> = match self.st.lock() {
            Ok(st) => st.sessions.values().cloned().collect(),
            Err(_) => {
                tracing::error!(cid = %self.cid, "link: node state lock poisoned during upgrade drain");
                Vec::new()
            }
        };
        let now = Instant::now();
        for s in &ss {
            if let Ok(mut c) = s.core.lock() {
                if c.phase == crate::session::Phase::Active && c.confirmed && c.has_live_route() {
                    c.begin_end(crate::consts::BYE_REASON_UPGRADE, now);
                } else {
                    c.end(EndKind::Exit, now);
                }
            } else {
                tracing::error!(cid = %self.cid, sess = %s.id.short(), "link: session lock poisoned during upgrade drain");
            }
            s.driver.notify_one();
        }
        ss
    }

    /// 在不调用 `into_inner()` 的前提下取出所有 Hub 后台协程句柄（锁中毒时 fail-closed 返回空）。
    pub(crate) fn take_sig_tasks_safe(&self) -> Vec<tokio::task::JoinHandle<()>> {
        let mut out = Vec::new();
        if let Ok(mut hubs) = self.hubs.lock() {
            for slot in hubs.iter_mut() {
                if let Some(h) = slot.sig_task.take() {
                    out.push(h);
                }
                if let Some(h) = slot.hub_task.take() {
                    out.push(h);
                }
            }
        } else {
            tracing::error!(cid = %self.cid, "link: hubs lock poisoned while taking sig tasks");
        }
        out
    }
}

/// 一个本地身份的 Link（[`LinkHost::add_node`] / [`LinkHost::add_node_hubs`] 加出来的）。克隆共用同一个本地身份。
///
/// **drop 不等于 close**：所有克隆都丢掉、没先 [`close`](Self::close)，这个本地身份不会被好好关掉。
/// - 会话不会马上结束，也不等路由关完：要等节点析构（后台还拿着它的协程，比如建 Relay 的、在建的 `new`，跑完之后），各会话的
///   计时协程下次醒来发现节点没了，才以 `Lost` 结束（对方收到 BYE `lost`，通道以本地 `lost` 交给上层）。会话预留、通道预留
///   照常放回。
/// - 节点析构之前，同一个 cid 再 `add_node` 报 [`LinkError::DuplicateIdentity`]。
///
/// 要换掉一个本地身份，先 `close().await`，再丢、再加。
#[derive(Clone)]
pub struct LinkNode {
    inner: Arc<Node>,
}

impl LinkNode {
    pub(crate) fn from_arc(inner: Arc<Node>) -> LinkNode {
        LinkNode { inner }
    }

    pub fn cid(&self) -> &str {
        &self.inner.cid
    }

    /// 本地身份这次启动的实例号。
    pub fn inc(&self) -> Inc {
        self.inner.inc
    }

    /// 注册服务处理函数（`docs/specs/link-protocol.md` §3.1：对方 OPEN 这个服务名时调用；没注册回 REJECT `nosvc`）。
    /// 服务名不合规报 [`LinkError::BadServiceName`]；同名服务已经注册过报 [`LinkError::DuplicateService`]，原来的处理函数不动
    /// （原来直接覆盖、不报错，后注册的悄悄顶掉先注册的）。查和插在同一把锁里。
    pub fn handle<F, Fut>(&self, service: &str, f: F) -> Result<(), LinkError>
    where
        F: Fn(OpenRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        if !crate::wire::sess::valid_service_name(service.as_bytes()) {
            return Err(LinkError::BadServiceName);
        }
        let h: Handler = Arc::new(move |r| Box::pin(f(r)));
        let mut services = self.inner.services.write().expect("pa-link 服务表锁已中毒（fail-closed）");
        match services.entry(service.to_owned()) {
            std::collections::hash_map::Entry::Occupied(_) => Err(LinkError::DuplicateService),
            std::collections::hash_map::Entry::Vacant(v) => {
                v.insert(h);
                Ok(())
            }
        }
    }

    /// 开通道，默认 30 秒超时。
    pub async fn dial(&self, peer_cid: &str, service: &str, params: &[u8]) -> Result<Channel, DialError> {
        self.inner.dial(peer_cid, service, params, self.inner.host.t.dial_timeout).await
    }

    /// 开通道，自定超时。
    pub async fn dial_timeout(&self, peer_cid: &str, service: &str, params: &[u8], t: Duration) -> Result<Channel, DialError> {
        self.inner.dial(peer_cid, service, params, t).await
    }

    /// 所有会话的诊断信息。
    pub fn sessions(&self) -> Vec<SessionInfo> {
        self.inner.sessions().iter().map(|s| s.info()).collect()
    }

    /// 所有会话的诊断快照。
    pub fn snapshot(&self) -> Vec<SessSnapshot> {
        self.inner.sessions().iter().map(|s| s.snapshot()).collect()
    }

    /// 这个本地身份所在的 `LinkHost` 的直连诊断。
    pub fn direct_snapshot(&self) -> Option<crate::direct::rt::DirectSnapshot> {
        self.inner.host.direct.as_ref().map(|d| d.snapshot())
    }

    /// 关掉这个本地身份，等待路由关闭及所有 Hub 的收信令协程退出（最多 2 秒）。所有会话以进程退出结束（BYE `lost`），
    /// 之后的 Dial 报 `Closed`。丢掉 `LinkNode` 不会做这些，见 [`LinkNode`] 的「drop 不等于 close」。
    pub async fn close(&self) {
        let ss = self.inner.begin_close();
        wait_closed(ss, self.inner.take_sig_tasks()).await;
    }

    /// 平滑升级排空：以 [`BYE_REASON_UPGRADE`](crate::consts::BYE_REASON_UPGRADE) 优雅关闭活跃会话、刷空在途帧并停止本身份所有后台协程，
    /// 全程耗时严格受 `timeout` 上界约束（超时未收尾的会话兜底强制关闭，锁中毒时 fail-closed 不 panic）。
    pub async fn prepare_upgrade_drain(&self, timeout: Duration) {
        let (graceful_deadline, routes_deadline, final_deadline) = host::drain_deadlines(timeout);
        let ss = self.inner.begin_upgrade_drain();
        let sigs = self.inner.take_sig_tasks_safe();
        host::wait_upgrade_drained(ss, sigs, graceful_deadline, routes_deadline, final_deadline).await;
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub fn end_session(&self, peer: &Fpr, sess: SessId) -> bool {
        let Some(s) = self.inner.session(peer, &sess) else { return false };
        s.lock().begin_end("", Instant::now());
        s.driver.notify_one();
        true
    }

    pub fn send_ctrl(&self, peer: &Fpr, sess: SessId, json: Bytes) -> bool {
        self.inner.session(peer, &sess).is_some_and(|s| s.lock().send_ctrl(json))
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub async fn inject_attempt(&self, peer: &Fpr, sess: SessId, a: [u8; 8], pk: [u8; 32], peer_addr: SocketAddr) -> Result<(), LinkError> {
        hs::inject_attempt(&self.inner, peer, sess, a, pk, peer_addr).await
    }

    #[cfg(test)]
    pub(crate) fn with_core<R>(&self, peer: &Fpr, sess: SessId, f: impl FnOnce(&mut Core) -> R) -> Option<R> {
        let s = self.inner.session(peer, &sess)?;
        let r = f(&mut s.lock());
        s.driver.notify_one();
        Some(r)
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub fn close_routes(&self, peer: &Fpr, sess: SessId, kind: RouteKind, reason: ByeReason) {
        let now = Instant::now();
        let Some(s) = self.inner.session(peer, &sess) else { return };
        let mut c = s.lock();
        for (id, k, live) in c.route_kinds() {
            if k == kind && live {
                c.close_route(id, Some(reason), now);
            }
        }
        drop(c);
        s.driver.notify_one();
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub fn want_relay(&self, peer: &Fpr, sess: SessId, suspect_since: Instant) -> bool {
        let Some(s) = self.inner.session(peer, &sess) else { return false };
        self.inner.want_relay(&s, suspect_since);
        true
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub fn unwant_relay(&self, peer: &Fpr, sess: SessId) -> bool {
        let Some(s) = self.inner.session(peer, &sess) else { return false };
        self.inner.unwant_relay(&s);
        true
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub fn hub_refresh(&self) {
        self.inner.hub_refresh();
    }

    /// 运行期再接一台 Hub：立即启动其独立的 `signal_loop` 与 `hub_loop`，参与共同 Hub 选路。
    /// `hub_id` 重复报 [`LinkError::DuplicateHub`]，已关闭报 [`LinkError::NodeClosed`]。
    pub fn add_hub(&self, sig: Arc<dyn Signaling>) -> Result<(), LinkError> {
        self.inner.add_hub_runtime(sig)
    }

    /// 运行期摘掉任意一台 Hub（含第一台）：立即停掉其 `signal_loop` / `hub_loop` 并清理独立状态，摘到了返回 `true`。
    pub fn remove_hub(&self, hub_id: &str) -> bool {
        self.inner.remove_hub_runtime(hub_id)
    }

    /// 这个本地身份当前挂载的所有 Hub（按登记顺序）。
    pub fn hubs(&self) -> Vec<HubMeta> {
        self.inner.hubs_snapshot().into_iter().map(|(_, s)| s.hub_meta()).collect()
    }

    #[cfg(test)]
    pub(crate) fn node(&self) -> &Arc<Node> {
        &self.inner
    }

    #[cfg(test)]
    pub(crate) fn sig_waiting(&self, from: &Fpr) -> usize {
        self.inner.st().sigrx.waiting_of(from)
    }

    /// 这个对端当前的新建退避：第几档、退到什么时候。给「断言记了 / 没记退避」的用例用，不必靠退避期的时间窗。
    #[cfg(test)]
    pub(crate) fn new_backoff_of(&self, peer: &Fpr) -> Option<(usize, Instant)> {
        self.inner.st().backoff.get(peer).map(|b| (b.step, b.until))
    }
}

#[cfg(test)]
#[path = "tests/hubs.rs"]
mod tests_hubs;

#[cfg(test)]
#[path = "tests/node_core.rs"]
mod tests_node_core;

#[cfg(test)]
#[path = "../tests/upgrade_drain.rs"]
mod tests_upgrade_drain;

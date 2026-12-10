//! 名册和本地身份：用 `pa-e2e` 实现 `pa-link` 的 `Roster`、`LocalIdentity`。
//!
//! 单轨共享名册架构：
//! - [`E2eRoster::from_shared`] 包裹按 `NetGenesis` 共享、零私钥的 `Arc<SharedRoster>`；
//! - 每个本机身份通过 [`E2eIdentity::from_member`] 绑定各自的 `Arc<MemberSession>`；
//! - 同机任一身份收到的吊销、分叉、高水位与 `HomeUnreachable` 状态立即同步给全部身份和 Link 层。
//!
//! 关键安全不变量：
//! - **锁中毒全局 fail-closed（严禁 `into_inner()`）**：底层锁中毒后 `state()` 永久上报 [`RosterState::Frozen`]，
//!   `changes()` 立即递增触发 Link 拆链，`member`/`member_by_fpr` 返回 `None`，`kex_clash` 返回 `true`。
//! - **事件回调在锁外按序交付**：避免回调重入死锁；回调内 panic 就地 `catch_unwind` 记录 error 并跳过，
//!   不杀死 pump / `roster_watch` / 后台 tick，不导致名册锁中毒。
//! - **同步停摆感知**：生产上的收件循环（节点守护进程的热追平泵、网页网关的名册泵）拿
//!   [`pa_e2e::FeederGuard`]，退出或卡住时共享名册自己报 `HomeUnreachable`，这里原样透传；测试内建的 `pump` /
//!   `pump_roster` 起过且当前一个都不在跑时，原本 `CaughtUp` 的名册降级上报 [`RosterState::Behind`] 并递增 `changes()`。
//! - **变化当场通知**：生产上喂入方直接喂 `SharedRoster`（不经这里），共享名册 `changes()` 一变就经
//!   [`SharedRoster::add_change_listener`] 当场推动 `changes()`，不等每秒一次的后台检查（同步恢复后 Link 立刻重新核对、放出排队信令）。

#[cfg(test)]
use std::future::Future;
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, TryLockError, Weak};
use std::time::Duration;

#[cfg(test)]
use pa_client::mailbox::{ClientEvent, Inbox, Msg};
#[cfg(test)]
use pa_client::roster_conn::RosterEvent;
#[cfg(test)]
use pa_e2e::{Handled, HubLinkEvent, Incoming};
use pa_e2e::{HeadStatus, MemberSession, SharedRoster};
use pa_link::traits::{LocalIdentity as LinkLocalIdentity, Roster as LinkRoster};
use pa_link::types::LinkPeer;
use pa_proto::id::{Fpr, Kind, RosterHead, RosterState};
#[cfg(test)]
use tokio::sync::mpsc;
use tokio::sync::watch;
use zeroize::Zeroizing;

/// 后台检查「状态有没有随时间变」的间隔（`ROSTER_WAIT` 超时、`HomeUnreachable` 10 分钟判定、锁中毒通知）。
const TICK: Duration = Duration::from_secs(1);

fn member(r: &pa_e2e::Rec) -> LinkPeer {
    LinkPeer { cid: r.member.cid.clone(), fpr: r.fpr, kind: r.member.kind, kex_pub: r.member.kex_pub }
}

struct SharedTrack {
    seen: u64,
    last: Option<RosterState>,
}

/// `pa-e2e` 共享名册到 `pa-link` `Roster` 的只读适配器（零私钥）。
pub(crate) struct E2eRoster {
    genesis: [u8; 32],
    #[cfg(test)]
    rconv: String,
    shared: Arc<SharedRoster>,
    track: Mutex<SharedTrack>,
    tx: watch::Sender<u64>,
    /// 正在跑的测试内建 `pump` / `pump_roster` 数量（生产的热追平泵在上层守护进程里）。
    #[cfg(test)]
    pumps: AtomicUsize,
    /// 是否起过测试内建 `pump` / `pump_roster`。
    #[cfg(test)]
    pumped: AtomicBool,
    /// 锁中毒时确保 `changes()` 至少递增通知一次（无需 `into_inner()`）。
    poison_notified: AtomicBool,
}

impl E2eRoster {
    /// 包裹按 `NetGenesis` 共享、零私钥的 `Arc<SharedRoster>`。须在 tokio runtime 中调用。
    ///
    /// 不再接管 `SharedRoster` 的 `EventSink`：由 `SharedRoster` 内建锁外 `EventDispatcher` 直接分发，
    /// 避免宿主 `Gate` 析构或延迟 `TICK` 截留事件。
    pub(crate) fn from_shared(shared: Arc<SharedRoster>) -> Result<Arc<E2eRoster>, String> {
        if shared.is_poisoned() {
            return Err("SharedRoster 锁已中毒（fail-closed）".into());
        }
        let genesis = shared.genesis().0;
        #[cfg(test)]
        let rconv = shared.roster_conv().to_owned();
        let seen = shared.changes();
        let (tx, _) = watch::channel(0);
        let r = Arc::new(E2eRoster {
            genesis,
            #[cfg(test)]
            rconv,
            shared,
            track: Mutex::new(SharedTrack { seen, last: None }),
            tx,
            #[cfg(test)]
            pumps: AtomicUsize::new(0),
            #[cfg(test)]
            pumped: AtomicBool::new(false),
            poison_notified: AtomicBool::new(false),
        });
        let weak = Arc::downgrade(&r);
        r.shared.add_change_listener(Arc::new(move || weak.upgrade().map(|r| r.wake()).is_some()));
        tokio::spawn(tick(Arc::downgrade(&r)));
        Ok(r)
    }

    /// 共享名册 `changes()` 变了（喂入方放锁以后回调）：当场推动 `changes()`。不回调共享名册的加锁方法；
    /// `track` 正被本线程拿着（`publish_now` 里读状态时）就直接推一次，多一次重核对无害。
    fn wake(&self) {
        if self.shared.is_poisoned() {
            self.notify_poisoned();
            return;
        }
        let ch = self.shared.changes();
        match self.track.try_lock() {
            Ok(mut tr) => {
                if tr.seen != ch {
                    tr.seen = ch;
                    self.tx.send_modify(|v| *v = v.wrapping_add(1));
                }
            }
            Err(TryLockError::WouldBlock) => self.tx.send_modify(|v| *v = v.wrapping_add(1)),
            Err(TryLockError::Poisoned(_)) => self.notify_poisoned(),
        }
    }

    /// 锁中毒时只记录一次 error 并递增 `changes()`，让 Link 立即按 `Frozen` 拆链（严禁 `into_inner()`）。
    fn notify_poisoned(&self) {
        if !self.poison_notified.swap(true, Ordering::SeqCst) {
            tracing::error!("pa-gate::bridge: roster lock poisoned (fail-closed), reporting the roster as frozen until restart");
            self.tx.send_modify(|v| *v = v.wrapping_add(1));
        }
    }

    #[cfg(not(test))]
    fn effective_roster_state(&self) -> RosterState {
        self.shared.roster_state()
    }

    #[cfg(test)]
    fn effective_roster_state(&self) -> RosterState {
        match self.shared.roster_state() {
            RosterState::CaughtUp if self.pumped.load(Ordering::SeqCst) && self.pumps.load(Ordering::SeqCst) == 0 => RosterState::Behind,
            other => other,
        }
    }

    fn publish_shared(&self) {
        if self.shared.is_poisoned() {
            self.notify_poisoned();
            return;
        }
        let st = self.effective_roster_state();
        let ch = self.shared.changes();
        match self.track.lock() {
            Ok(mut tr) => {
                if ch != tr.seen || tr.last != Some(st) {
                    tr.seen = ch;
                    tr.last = Some(st);
                    self.tx.send_modify(|v| *v = v.wrapping_add(1));
                }
            }
            Err(_) => self.notify_poisoned(),
        }
    }

    /// 刷新状态变化（给 `tick` 用，严禁 `into_inner()`）。
    fn publish_tick(&self) {
        self.publish_shared();
    }

    fn note_head(&self, from: &Fpr, head: RosterHead) {
        let who = self.shared.active_member_by_fpr(from).map(|r| (r.member.cid, r.member.kind));
        match self.shared.note_peer_head(from, pa_e2e::Head { n: head.n, h: head.acc }) {
            Ok(res) => {
                log_head_note(who.as_ref(), head.n, res);
                self.publish_shared();
            }
            Err(_) => self.notify_poisoned(),
        }
    }
}

#[cfg(test)]
impl E2eRoster {
    pub(crate) fn shared(&self) -> &Arc<SharedRoster> {
        &self.shared
    }

    /// pump 起停时非阻塞尝试发布；拿不到锁留给每秒 tick，锁中毒直接通知。
    fn publish_now(&self) {
        if self.shared.is_poisoned() {
            self.notify_poisoned();
        } else if let Ok(mut tr) = self.track.try_lock() {
            let st = self.effective_roster_state();
            let ch = self.shared.changes();
            if ch != tr.seen || tr.last != Some(st) {
                tr.seen = ch;
                tr.last = Some(st);
                self.tx.send_modify(|v| *v = v.wrapping_add(1));
            }
        } else if self.track.is_poisoned() {
            self.notify_poisoned();
        }
    }

    /// 名册会话名（信箱客户端应将其放进 `Config::replay`）。
    pub(crate) fn roster_conv(&self) -> String {
        self.rconv.clone()
    }

    /// 每次启动都要从第 1 条重放的会话列表（`pa_client::mailbox::Config::replay`）。
    pub(crate) fn replay_convs(&self) -> Vec<String> {
        vec![self.rconv.clone()]
    }

    /// 喂一条 Hub 推来的消息：名册会话转交 `SharedRoster::handle_roster`（业务信封应交由各身份自己的 [`MemberSession::handle`]）。
    pub(crate) fn handle(&self, m: &Msg) -> Handled {
        if m.conv != self.rconv {
            Handled::Consumed
        } else {
            let inc = Incoming { conv: &m.conv, seq: m.seq, cseq: m.cseq, from: &m.from, body: &m.body };
            match self.shared.handle_roster(&inc) {
                Ok(_) => {
                    self.publish_shared();
                    Handled::Consumed
                }
                Err(_) => {
                    self.notify_poisoned();
                    Handled::Retry
                }
            }
        }
    }

    /// 信箱连接事件（按会话号，见 [`HubLinkEvent`]）：转交共享名册，先后由它处理。
    pub(crate) fn on_hub_event(&self, ev: &HubLinkEvent) {
        if self.shared.on_hub_event(ev).is_err() {
            self.notify_poisoned();
        } else {
            self.publish_shared();
        }
    }

    /// 直接上报 home Hub welcome 的名册会话 `last_seq`（不带会话号：供独立 `/hub?mode=roster` 连接与测试使用）。
    pub(crate) fn on_welcome_seq(&self, roster_last_seq: Option<i64>) {
        if self.shared.on_welcome(roster_last_seq).is_err() {
            self.notify_poisoned();
        } else {
            self.publish_shared();
        }
    }

    /// 上报与名册 home Hub 断连（启动 `T = 10min` `HomeUnreachable` 计时）。
    pub(crate) fn on_home_disconnected(&self) {
        if self.shared.on_home_disconnected().is_err() {
            self.notify_poisoned();
        } else {
            self.publish_shared();
        }
    }

    /// 上报 home Hub `cursor_ahead`（Hub 名册短于本地游标），启动影子重放以检测在线回滚与分叉。
    pub(crate) fn on_cursor_ahead(&self) {
        if self.shared.on_cursor_ahead().is_err() {
            self.notify_poisoned();
        } else {
            self.publish_shared();
        }
    }

    /// 单连接信箱同步泵：名册消息喂给名册并按结果 ack/retry；连接事件经 [`crate::hub_link_event`] 按会话号喂给共享名册。
    pub(crate) fn pump(
        self: Arc<Self>,
        mut inbox: Inbox,
        mut events: mpsc::Receiver<ClientEvent>,
    ) -> impl Future<Output = ()> + Send + 'static {
        let alive = PumpAlive::new(self);
        async move {
            let r = &alive.0;
            let (mut inbox_open, mut events_open) = (true, true);
            while inbox_open || events_open {
                tokio::select! {
                    d = inbox.recv(), if inbox_open => match d {
                        Some(d) => match r.handle(&d.msg) {
                            Handled::Retry => d.retry(),
                            Handled::Consumed => d.ack(),
                            Handled::Deliver(m) => {
                                tracing::warn!(conv = %m.conv, seq = m.seq, "pa-gate::bridge: roster pump dropped a non-roster message (only the roster conversation should be subscribed)");
                                d.ack();
                            }
                        },
                        None => inbox_open = false,
                    },
                    e = events.recv(), if events_open => match e {
                        Some(ev) => {
                            if let Some(le) = crate::hub_link_event(&ev) {
                                r.on_hub_event(&le);
                            }
                        }
                        None => events_open = false,
                    },
                }
            }
        }
    }

    /// 独立只读 `/hub?mode=roster` 连接同步泵：把 [`RosterEvent`] 直接喂给共享名册。
    pub(crate) fn pump_roster(self: Arc<Self>, mut rx: mpsc::Receiver<RosterEvent>) -> impl Future<Output = ()> + Send + 'static {
        let alive = PumpAlive::new(self);
        async move {
            let r = &alive.0;
            while let Some(ev) = rx.recv().await {
                match ev {
                    RosterEvent::Welcome { last_seq, .. } => r.on_welcome_seq(last_seq),
                    RosterEvent::Msg(m) => {
                        let _ = r.handle(&m);
                    }
                    RosterEvent::CursorAhead { .. } => r.on_cursor_ahead(),
                    RosterEvent::Disconnected { .. } | RosterEvent::AllCredsRevoked => {
                        r.on_home_disconnected();
                    }
                    RosterEvent::CredSwitched { from_cid, to_cid, why } => {
                        tracing::info!(from = %from_cid, to = %to_cid, why = %why, "pa-gate::bridge: roster connection switched credential");
                    }
                }
            }
        }
    }
}

fn log_head_note(who: Option<&(String, Kind)>, n: u32, res: Option<HeadStatus>) {
    let (cid, device) = match who {
        Some((c, k)) => (c.as_str(), *k == Kind::Device),
        None => ("?", false),
    };
    match res {
        Some(HeadStatus::Forked) if device => {
            tracing::error!(from = %cid, n, "pa-gate::bridge: roster fork evidence from a device over Link, e2e roster frozen");
        }
        Some(HeadStatus::Forked) => {
            tracing::warn!(from = %cid, n, "pa-gate::bridge: roster fork claim from a non-device over Link (warning only)");
        }
        Some(HeadStatus::Ahead) if device => {
            tracing::info!(from = %cid, n, "pa-gate::bridge: device reported a newer roster head over Link");
        }
        Some(_) => {}
        None => {
            tracing::warn!(from = %cid, n, "pa-gate::bridge: roster head over Link not counted (bogus, signer not active, or already frozen)");
        }
    }
}

/// 一个在跑的 `pump` / `pump_roster`：drop 时减一，减到 0 即触发落后通知。
#[cfg(test)]
struct PumpAlive(Arc<E2eRoster>);

#[cfg(test)]
impl PumpAlive {
    fn new(r: Arc<E2eRoster>) -> PumpAlive {
        r.pumps.fetch_add(1, Ordering::SeqCst);
        r.pumped.store(true, Ordering::SeqCst);
        let a = PumpAlive(r);
        a.0.publish_now();
        a
    }
}

#[cfg(test)]
impl Drop for PumpAlive {
    fn drop(&mut self) {
        if self.0.pumps.fetch_sub(1, Ordering::SeqCst) == 1 {
            tracing::warn!("pa-gate::bridge: roster pump stopped (returned, panicked or aborted), reporting the roster as behind");
        }
        self.0.publish_now();
    }
}

impl Drop for E2eRoster {
    fn drop(&mut self) {
        if std::thread::panicking() {
            return;
        }
        self.shared.flush_pending_events();
    }
}

async fn tick(r: Weak<E2eRoster>) {
    loop {
        tokio::time::sleep(TICK).await;
        let Some(r) = r.upgrade() else { return };
        r.publish_tick();
    }
}

impl LinkRoster for E2eRoster {
    fn genesis(&self) -> [u8; 32] {
        self.genesis
    }

    fn head(&self) -> RosterHead {
        match self.shared.head() {
            Some(h) => RosterHead { n: h.n, acc: h.h },
            None => RosterHead { n: 0, acc: self.genesis },
        }
    }

    fn acc_at(&self, n: u32) -> Option<[u8; 32]> {
        self.shared
            .with_roster(|r| if let Some(h) = r.head_at(n) { Some(h.h) } else { (n == 0 && r.head().is_none()).then_some(self.genesis) })
            .ok()
            .flatten()
    }

    fn state(&self) -> RosterState {
        if self.shared.is_poisoned() {
            self.notify_poisoned();
            RosterState::Frozen
        } else {
            self.effective_roster_state()
        }
    }

    /// 共享名册「真正确认过追平」（断开 home 以后状态还是 `CaughtUp`，这里当场是 `false`，Link 的 `resume` 计时从
    /// 这时开始）。
    fn confirmed(&self) -> bool {
        self.state() == RosterState::CaughtUp && self.shared.confirmed()
    }

    /// 只拦 Link 握手：共享名册等满放弃了对端声称的名册头、条目还没到，或者影子重放还没追上本端（锁中毒为真）。
    /// 本网关的 L4（动作类开流等）照 `state()`，不看它。
    fn handshake_hold(&self) -> bool {
        self.shared.handshake_hold()
    }

    fn member(&self, cid: &str) -> Option<LinkPeer> {
        self.shared.active_member_by_cid(cid).as_ref().map(member)
    }

    fn member_by_fpr(&self, fpr: &Fpr) -> Option<LinkPeer> {
        self.shared.active_member_by_fpr(fpr).as_ref().map(member)
    }

    fn kex_clash(&self, kex_pub: &[u8; 32]) -> bool {
        self.shared.with_roster(|r| r.active().filter(|x| x.member.kex_pub == *kex_pub).count() >= 2).unwrap_or(true)
    }

    fn note_newer_head(&self, from: &Fpr, head: RosterHead) {
        self.note_head(from, head);
    }

    fn note_fork(&self, from: &Fpr, head: RosterHead) {
        self.note_head(from, head);
    }

    fn changes(&self) -> watch::Receiver<u64> {
        self.tx.subscribe()
    }
}

/// `pa-e2e` 身份到 `pa-link` `LocalIdentity` 的适配：cid、种类（按名册）、X25519 私钥（drop 时清零）。
pub(crate) struct E2eIdentity {
    cid: String,
    kind: Kind,
    kex: Zeroizing<[u8; 32]>,
}

impl E2eIdentity {
    /// 种类由调用方按名册给（`pa-e2e` 的身份里不存种类）。
    pub(crate) fn new(id: &pa_e2e::Identity, k: Kind) -> Arc<E2eIdentity> {
        let (_sig, kex) = id.secret_bytes();
        Arc::new(E2eIdentity { cid: id.cid().to_owned(), kind: k, kex })
    }

    /// 构造方法：从独占的 `Arc<MemberSession>` 提取本机身份，并按共享名册核对在册状态与种类。
    /// 任一锁中毒、不在册或已吊销时返回 `Err`（fail-closed）。
    pub(crate) fn from_member(member: Arc<MemberSession>) -> Result<Arc<E2eIdentity>, String> {
        if member.is_poisoned() {
            return Err("MemberSession 或 SharedRoster 锁已中毒（fail-closed）".into());
        }
        let id = member.identity();
        let rec =
            member.shared_roster().active_member_by_fpr(&id.fpr()).ok_or_else(|| format!("{} 不在名册里（或者已经吊销）", id.cid()))?;
        Ok(E2eIdentity::new(id, rec.member.kind))
    }
}

impl std::fmt::Debug for E2eIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("E2eIdentity").field("cid", &self.cid).field("kind", &self.kind).finish_non_exhaustive()
    }
}

impl LinkLocalIdentity for E2eIdentity {
    fn cid(&self) -> &str {
        &self.cid
    }

    fn kind(&self) -> Kind {
        self.kind
    }

    fn kex_secret(&self) -> Zeroizing<[u8; 32]> {
        self.kex.clone()
    }
}

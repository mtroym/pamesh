//! 按 `NetGenesis` 共享的只读名册状态机（`docs/specs/e2e.md` §5）：**零私钥、零签名能力**。
//!
//! 同机多身份共享一份 [`SharedRoster`]：
//! - 统一维护只读 [`Roster`]、追平/落后/[`RosterState::HomeUnreachable`]（默认 `T = 10min`，支持注入时钟）；
//! - 仅由密码学验签的 `Kind::Device` 触发 `frozen` / `ahead`（node / web 只告警 `ForkClaim`，不可冻结或拖慢）；
//! - 维护所有挂载本地身份的联合防回滚高水位集合，并以单一物理文件 `roster_high.json`（[`HighWaterStore`]）单写落盘；
//!   落盘不在名册状态锁里做：锁里只记下要写的高水位，放锁后由单独的落盘锁串行写完再提交，慢盘不堵 Link 读名册；
//! - 名册喂入方存活：收件循环拿 [`FeederGuard`] 并每轮 [`FeederGuard::beat`]，退出或超过 [`FEEDER_STALL_AFTER`]
//!   没推进，名册立即按 [`RosterState::HomeUnreachable`] 上报；
//! - 状态变化通知：[`SharedRoster::add_change_listener`] 在 `changes()` 变了、放锁以后回调（Link 视图据此当场重新核对）；
//! - 严禁 `into_inner()`：锁中毒后全局 fail-closed，同时阻断全部挂载身份的 `seal`/`handle`/`propose` 与 Link。
//!
//! 子模块分工：
//! - `checkpoint`：对端名册头检查点（报来的 `(n, h)` 按报头者记下，名册长到第 n 条时核对哈希，对不上按分叉冻结）；
//! - `dispatcher`：锁外事件派发器（`EventDispatcher`），隔离回调重入与 panic；
//! - `feeder`：名册喂入方存活凭据 [`FeederGuard`]（按 [`FeederRole`] 分开记）；
//! - `inner`：`SharedInner` 无锁核心状态定义、连接/欢迎/定时器、喂入方存活与 `RosterState` 状态机；
//! - `replay`：`SharedInner` 名册消息重放（含影子重放）、高水位校验与待落盘记录、对端名册头观测与查询。

use std::fmt;
use std::panic::{self, AssertUnwindSafe};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use crate::keys::{Fpr, Identity, NetGenesis, RosterState, short_hex};
use crate::member_session::{MemberConfig, MemberSession};
use crate::par2::HubRecord;
use crate::roster::{Change, Entry, Head, HeadStatus, Rec, Roster, RosterError};
use crate::session_types::{Clock, DEFAULT_ROSTER_CONV, Error, Event, EventSink, Incoming, Proposal, ProposalStatus};
use crate::store::{HighWaterStore, State, StateStore, StoreError, open_dir_split};

mod checkpoint;
#[cfg(test)]
mod checkpoint_tests;
mod dispatcher;
mod feeder;
#[cfg(test)]
mod head_bound_tests;
mod inner;
mod link;
mod replay;

pub(crate) use dispatcher::EventDispatcher;
pub use feeder::{FeederGuard, FeederRole};
pub(crate) use inner::{EnvHead, EnvHeadKey, SharedInner};
pub use link::{HubLinkEvent, HubLinkLog, WelcomeHeads};

/// 连不上名册 home（或连着却没追平 home 名册头）超过此时长进入 [`RosterState::HomeUnreachable`]（`docs/specs/e2e.md` §4.1）。
pub const HOME_UNREACHABLE_AFTER: Duration = Duration::from_secs(10 * 60);
/// 拿过 [`FeederGuard`] 的网，喂入方超过这么久没 [`FeederGuard::beat`] 就算卡住，按 [`RosterState::HomeUnreachable`] 上报。
/// 收件循环每轮（至少每 250ms 的定时器一次）都要报；按单调钟算，墙钟跳变、机器睡眠不算卡住。
pub const FEEDER_STALL_AFTER: Duration = Duration::from_secs(5);

/// 状态变化回调（[`SharedRoster::add_change_listener`]）：返回 `false` 即注销。
///
/// 在放开名册状态锁以后调用，可能在任意线程、任意 `SharedRoster` 方法的末尾调；回调里**不得**再调会推进状态的
/// `SharedRoster` 方法（只读 `changes()` / `is_poisoned()` 这类原子量、转发一个通知即可），也不得 panic。
pub type ChangeListener = Arc<dyn Fn() -> bool + Send + Sync>;

/// 已挂载的 `roster_high.json` 单写者存储（落盘锁保护，绝不在名册状态锁里写）。
struct HighStores {
    stores: Vec<Box<dyn HighWaterStore>>,
    /// 已写进全部存储的最高高水位（并发推进时防止旧的覆盖新的）。
    last: Option<Head>,
}
/// 信封或 Link 报来的名册头序号最多比 home 名册会话条数多这么多，再多判为离谱。
pub(crate) const HEAD_SLACK: i64 = 16;

pub(crate) fn elapsed(now: SystemTime, since: SystemTime) -> Duration {
    now.duration_since(since).unwrap_or(Duration::ZERO)
}

/// 构造 [`SharedRoster`] 的配置。
pub struct SharedRosterConfig {
    /// 名册会话，必须在 `sys/` 或 `<net_id>/sys/` 下且不能在 `sys/pair/` 下。
    pub roster_conv: String,
    /// 时钟（测试可注入假时钟验证 `T = 10min` 失联与 `ROSTER_WAIT` 超时）。
    pub clock: Clock,
    /// `HomeUnreachable` 判定阈值，默认 [`HOME_UNREACHABLE_AFTER`]（10 分钟）。
    pub home_unreachable_after: Duration,
    /// 名册级事件回调（`RosterApplied` / `RosterFork` / `HomeUnreachable` 等）。
    pub events: Option<EventSink>,
    /// 是否启用 M2 名册操作规则（16–19，仍受 `upgrade` 门控）。
    pub enable_m2_ops: bool,
    /// `roster_high.json` 单写者存储；`None` 时仅在内存维护高水位。
    pub high_store: Option<Box<dyn HighWaterStore>>,
    /// 额外初始高水位检查点（如迁移自旧 `state.json.roster_acc`）。
    pub initial_high: Option<Head>,
}

impl Default for SharedRosterConfig {
    fn default() -> Self {
        Self {
            roster_conv: DEFAULT_ROSTER_CONV.to_owned(),
            clock: std::sync::Arc::new(SystemTime::now),
            home_unreachable_after: HOME_UNREACHABLE_AFTER,
            events: None,
            enable_m2_ops: false,
            high_store: None,
            initial_high: None,
        }
    }
}

/// 按 [`NetGenesis`] 共享的只读名册对象（`docs/specs/e2e.md` §5）：**不含任何私钥与签名能力**。
///
/// 同机多个 [`crate::MemberSession`] 共享同一个 `Arc<SharedRoster>`；锁顺序严格单向：
/// **`MemberSession` → 落盘锁 → 名册状态锁**（名册状态锁里绝不落盘、绝不反向加锁）。任何锁中毒均触发全局
/// fail-closed（永不调用 `into_inner()`）；锁外落盘 panic 时先拿住名册状态锁再继续 panic，照样把它毒化。
pub struct SharedRoster {
    genesis: NetGenesis,
    rconv: String,
    changes_atomic: AtomicU64,
    inner: Mutex<SharedInner>,
    persist: Mutex<HighStores>,
    events: EventDispatcher,
    listeners: Mutex<Vec<ChangeListener>>,
    notified: AtomicU64,
}

impl fmt::Debug for SharedRoster {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedRoster")
            .field("net_id", &self.genesis.net_id())
            .field("roster_conv", &self.rconv)
            .field("poisoned", &self.is_poisoned())
            .finish_non_exhaustive()
    }
}

impl SharedRoster {
    /// 创建一个新的共享名册实例（按 `genesis` 钉住创世）。
    pub fn new(genesis: NetGenesis, cfg: SharedRosterConfig) -> Result<Self, Error> {
        if !crate::pair::valid_roster_conv(&cfg.roster_conv) {
            return Err(Error::BadRosterConv(cfg.roster_conv));
        }
        let rconv = cfg.roster_conv;
        let stored_hw = match &cfg.high_store {
            Some(hs) => hs.load().map_err(Error::State)?,
            None => None,
        };
        let (inner, init_evs) =
            SharedInner::new(genesis.0, cfg.clock, cfg.home_unreachable_after, cfg.enable_m2_ops, stored_hw, cfg.initial_high);
        let stores = HighStores { stores: cfg.high_store.into_iter().collect(), last: stored_hw };
        let out = Self::assemble(genesis, rconv, inner, stores, cfg.events);
        out.events.dispatch(init_evs);
        Ok(out)
    }

    fn assemble(genesis: NetGenesis, rconv: String, inner: SharedInner, stores: HighStores, events: Option<EventSink>) -> Self {
        let changes = inner.changes;
        Self {
            genesis,
            rconv,
            changes_atomic: AtomicU64::new(changes),
            inner: Mutex::new(inner),
            persist: Mutex::new(stores),
            events: EventDispatcher::new(events),
            listeners: Mutex::new(Vec::new()),
            notified: AtomicU64::new(changes),
        }
    }

    /// 单身份便捷入口：从成员目录打开（独占目录锁 + `identity.json` / `state.json` / `roster_high.json` 物理分文件单写者，
    /// 若存在旧版 `state.json.roster_acc` 先 `fsync` 迁移到 `roster_high.json`），返回 `(Arc<SharedRoster>, Arc<MemberSession>)`。
    pub fn open_single_dir(
        dir: &Path,
        cfg: SharedRosterConfig,
        member_cfg: MemberConfig,
    ) -> Result<(Arc<SharedRoster>, Arc<MemberSession>), Error> {
        let (id, st, store, hw, hw_file) = open_dir_split(dir)?;
        if !crate::pair::valid_roster_conv(&cfg.roster_conv) {
            return Err(Error::BadRosterConv(cfg.roster_conv));
        }
        let genesis = st.genesis.ok_or(Error::NotPinned)?;
        let shared = Arc::new(SharedRoster::new(NetGenesis(genesis), cfg)?);
        shared.mount_high_water_store(hw, Box::new(hw_file))?;
        let member = Arc::new(MemberSession::from_parts(id, st, Box::new(store), shared.clone(), member_cfg));
        Ok((shared, member))
    }

    /// 单身份便捷入口：用调用方持有的内存/自定义存储与序列化状态字节（如 [`crate::new_state`]）打开，
    /// 返回 `(Arc<SharedRoster>, Arc<MemberSession>)`。未钉住创世时返回 [`Error::NotPinned`]。
    pub fn open_single_mem(
        id: Identity,
        state: Option<&[u8]>,
        store: Box<dyn StateStore>,
        cfg: SharedRosterConfig,
        member_cfg: MemberConfig,
    ) -> Result<(Arc<SharedRoster>, Arc<MemberSession>), Error> {
        let mut st = match state {
            Some(b) => State::from_bytes(b).map_err(|e| Error::Store(StoreError::StateFormat(e)))?,
            None => State::new(id.cid()),
        };
        if st.cid != id.cid() {
            return Err(Error::Store(StoreError::StateFormat(format!("状态是 {:?} 的，身份是 {:?}", st.cid, id.cid()))));
        }
        if !crate::pair::valid_roster_conv(&cfg.roster_conv) {
            return Err(Error::BadRosterConv(cfg.roster_conv));
        }
        let genesis = st.genesis.ok_or(Error::NotPinned)?;
        let hw_from_state = st.high.take();
        let shared = Arc::new(SharedRoster::new(NetGenesis(genesis), cfg)?);
        if let Some(hw) = hw_from_state {
            shared.mount_high_water(hw)?;
        }
        let member = Arc::new(MemberSession::from_parts(id, st, store, shared.clone(), member_cfg));
        Ok((shared, member))
    }

    pub(crate) fn from_inner(genesis: NetGenesis, rconv: String, inner: SharedInner, events: Option<EventSink>) -> Self {
        Self::assemble(genesis, rconv, inner, HighStores { stores: Vec::new(), last: None }, events)
    }

    pub fn genesis(&self) -> NetGenesis {
        self.genesis
    }

    pub fn roster_conv(&self) -> &str {
        &self.rconv
    }

    pub fn is_poisoned(&self) -> bool {
        self.inner.is_poisoned() || self.persist.is_poisoned()
    }

    pub(crate) fn lock_inner(&self) -> Result<MutexGuard<'_, SharedInner>, Error> {
        self.inner.lock().map_err(|_| {
            self.changes_atomic.fetch_add(1, Ordering::AcqRel);
            Error::Poisoned
        })
    }

    pub(crate) fn sync_changes(&self, g: &SharedInner) {
        self.changes_atomic.store(g.changes, Ordering::Release);
    }

    /// 放锁以后交付事件，并在 `changes()` 变了时通知状态变化回调。
    pub(crate) fn dispatch_events(&self, evs: Vec<Event>) {
        self.events.dispatch(evs);
        self.notify_changes();
    }

    /// 注册状态变化回调（见 [`ChangeListener`] 的约束）：`changes()` 每次变化后、放开名册状态锁以后调用。
    pub fn add_change_listener(&self, f: ChangeListener) {
        if let Ok(mut ls) = self.listeners.lock() {
            ls.push(f);
        }
    }

    /// `changes()` 比上次通知时变了就逐个调回调（不拿着回调表的锁调；回调 panic 或返回 `false` 即注销）。
    pub(crate) fn notify_changes(&self) {
        let cur = self.changes_atomic.load(Ordering::Acquire);
        if self.notified.swap(cur, Ordering::AcqRel) == cur || std::thread::panicking() {
            return;
        }
        let Ok(ls) = self.listeners.lock().map(|ls| ls.clone()) else { return };
        let dead: Vec<ChangeListener> =
            ls.into_iter().filter(|f| !panic::catch_unwind(AssertUnwindSafe(|| f())).unwrap_or(false)).collect();
        if !dead.is_empty()
            && let Ok(mut ls) = self.listeners.lock()
        {
            ls.retain(|f| !dead.iter().any(|d| Arc::ptr_eq(f, d)));
        }
    }

    /// 在名册状态锁外做的落盘、加解密：panic 时先拿住名册状态锁再继续 panic，让它中毒（全局 fail-closed，和以前在锁里 panic 一样）。
    pub(crate) fn poison_on_panic<R>(&self, f: impl FnOnce() -> R) -> R {
        match panic::catch_unwind(AssertUnwindSafe(f)) {
            Ok(r) => r,
            Err(p) => {
                let _held = self.inner.lock();
                panic::resume_unwind(p)
            }
        }
    }

    /// 把锁里记下的待落盘高水位在名册状态锁外写进全部 `roster_high.json`，都写成了才提交到防回滚集合。
    /// 落盘锁串行、只进不退；返回以前落盘已做完（交付方据此才 ack）。
    pub(crate) fn persist_high(&self, head: Head, evs: &mut Vec<Event>) -> Result<(), Error> {
        let mut hs = self.persist.lock().map_err(|_| {
            self.changes_atomic.fetch_add(1, Ordering::AcqRel);
            Error::Poisoned
        })?;
        if hs.last.is_some_and(|l| l.n >= head.n) {
            return Ok(());
        }
        let genesis = self.genesis.0;
        let mut all_ok = true;
        for s in &hs.stores {
            match self.poison_on_panic(|| s.save(genesis, head)) {
                Ok(()) => {
                    if let Some(w) = s.take_warning() {
                        evs.push(Event::StateError { err: format!("目录 fsync 失败（高水位文件已更新）：{w}") });
                    }
                }
                Err(e) => {
                    all_ok = false;
                    evs.push(Event::StateError { err: e.to_string() });
                }
            }
        }
        if !all_ok {
            return Ok(());
        }
        hs.last = Some(head);
        let mut g = self.lock_inner()?;
        g.commit_high(head);
        self.sync_changes(&g);
        Ok(())
    }

    /// 每次状态变化递增；锁中毒后亦单调可见，不 panic。
    pub fn changes(&self) -> u64 {
        if self.inner.is_poisoned() {
            return self.changes_atomic.load(Ordering::Acquire).saturating_add(1);
        }
        self.changes_atomic.load(Ordering::Acquire)
    }

    /// 替换共享名册的事件回调（只拿独立回调锁，不碰名册状态锁）。
    pub fn replace_events(&self, sink: Option<EventSink>) -> Result<Option<EventSink>, Error> {
        self.events.replace(sink)
    }

    /// 立即刷出挂起事件（如初始重放暂存的旧格式告警）；放锁后交付回调。
    pub fn flush_pending_events(&self) {
        let mut evs = Vec::new();
        if let Ok(mut g) = self.inner.lock() {
            g.flush_pending_old_format(&mut |ev| evs.push(ev));
            self.sync_changes(&g);
        }
        self.dispatch_events(evs);
    }

    /// 挂载一个本地身份的历史高水位检查点（加入联合防回滚集合）。
    pub fn mount_high_water(&self, hw: Head) -> Result<(), Error> {
        let mut evs = Vec::new();
        {
            let mut g = self.lock_inner()?;
            g.mount_high_water(hw, &mut |ev| evs.push(ev));
            self.sync_changes(&g);
        }
        self.dispatch_events(evs);
        Ok(())
    }

    /// 挂载一个本地身份的 `roster_high.json` 单写者存储：先载入并纳入联合防回滚集合，
    /// 若当前共享高水位已领先则立即补写该存储，后续名册推进时同步落盘全部已挂载存储。
    /// 补写在落盘锁里、名册状态锁外做，和名册推进的落盘串行。
    pub fn mount_high_water_store(&self, hw: Option<Head>, store: Box<dyn HighWaterStore>) -> Result<(), Error> {
        let stored = store.load().map_err(Error::State)?;
        let mut evs = Vec::new();
        {
            let mut hs = self.persist.lock().map_err(|_| Error::Poisoned)?;
            let cur = {
                let mut g = self.lock_inner()?;
                if let Some(h) = stored {
                    g.mount_high_water(h, &mut |ev| evs.push(ev));
                }
                if let Some(h) = hw {
                    g.mount_high_water(h, &mut |ev| evs.push(ev));
                }
                self.sync_changes(&g);
                g.high
            };
            if let Some(cur) = cur
                && stored.is_none_or(|s| cur.n > s.n)
            {
                match self.poison_on_panic(|| store.save(self.genesis.0, cur)) {
                    Ok(()) => {
                        if let Some(w) = store.take_warning() {
                            evs.push(Event::StateError { err: format!("目录 fsync 失败（高水位文件已更新）：{w}") });
                        }
                    }
                    Err(e) => evs.push(Event::StateError { err: e.to_string() }),
                }
            }
            hs.stores.push(store);
        }
        self.dispatch_events(evs);
        Ok(())
    }

    /// 处理一条名册会话消息，返回生效的 [`Change`]（若忽略或出错返回 `None`）；高水位在锁外落盘完才返回，放锁后交付回调。
    pub fn handle_roster(&self, m: &Incoming<'_>) -> Result<Option<Change>, Error> {
        let mut evs = Vec::new();
        let (c, plan) = {
            let mut g = self.lock_inner()?;
            let c = g.on_roster(m, &mut |ev| evs.push(ev));
            let plan = g.pending_high.take();
            self.sync_changes(&g);
            (c, plan)
        };
        let res = match plan {
            Some(head) => self.persist_high(head, &mut evs),
            None => Ok(()),
        };
        self.dispatch_events(evs);
        res.map(|()| c)
    }

    /// 信箱连接事件（按会话号，规则见 [`HubLinkEvent`] 所在模块）：宿主收到的 pa-client 事件都从这里进（`pa-gate` 的
    /// `hub_link_event` 负责翻译），不自己判断 welcome、`Up`、`Down` 的先后；放锁后交付回调。
    ///
    /// 一份共享名册只能由一条信箱连接喂（会话号是各个 pa-client 自己从 1 编的）。这里不带连接的标识，查不出来；宿主有能把
    /// 多条连接挂到同一份名册的接口时，用 [`SharedRoster::link_events_guard`] 占住（节点守护进程的连接事件泵就这样做）。
    pub fn on_hub_event(&self, ev: &HubLinkEvent) -> Result<(), Error> {
        let mut evs = Vec::new();
        {
            let mut g = self.lock_inner()?;
            g.on_hub_event(ev, &self.rconv, &mut |e| evs.push(e));
            self.sync_changes(&g);
        }
        self.dispatch_events(evs);
        Ok(())
    }

    /// 按 [`SharedRoster::on_hub_event`] 跟踪的当前信箱会话（`Up` 过、还没断）；宿主据此判断连没连着，不再自己按会话号
    /// 判断一遍。锁中毒返回 `None`（当成断着）。
    pub fn hub_session(&self) -> Option<u64> {
        self.lock_inner().ok().and_then(|g| g.link.active())
    }

    /// 不带会话号的 welcome（独立名册连接的 `RosterEvent::Welcome`、测试）：当场按连上处理。信箱客户端的事件要走
    /// [`SharedRoster::on_hub_event`]，否则 failover、切换时会按错的那一段算；放锁后交付回调。
    pub fn on_welcome(&self, roster_last_seq: Option<i64>) -> Result<(), Error> {
        let mut evs = Vec::new();
        {
            let mut g = self.lock_inner()?;
            g.on_welcome(roster_last_seq, &mut |ev| evs.push(ev));
            self.sync_changes(&g);
        }
        self.dispatch_events(evs);
        Ok(())
    }

    /// 上报 home Hub `cursor_ahead`（Hub 名册短于本地游标），启动影子重放校验并保留内存吊销记录；放锁后交付回调。
    pub fn on_cursor_ahead(&self) -> Result<(), Error> {
        let mut evs = Vec::new();
        {
            let mut g = self.lock_inner()?;
            g.begin_resync(&mut |ev| evs.push(ev));
            self.sync_changes(&g);
        }
        self.dispatch_events(evs);
        Ok(())
    }

    /// 不带会话号的断连（独立名册连接、收件循环退出；启动 `T = 10min` 失联计时）：之后当前会话的 welcome 也要等下一个
    /// `Up` 才生效；放锁后交付回调。
    pub fn on_home_disconnected(&self) -> Result<(), Error> {
        let mut evs = Vec::new();
        {
            let mut g = self.lock_inner()?;
            g.on_home_disconnected(&mut |ev| evs.push(ev));
            self.sync_changes(&g);
        }
        self.dispatch_events(evs);
        Ok(())
    }

    /// 推进定时器（墙钟回跳夹取、`ROSTER_WAIT` 超时、`HomeUnreachable` 10 分钟判定）；放锁后交付回调。
    pub fn poll_timers(&self) -> Result<(), Error> {
        let mut evs = Vec::new();
        {
            let mut g = self.lock_inner()?;
            g.poll_timers(&mut |ev| evs.push(ev));
            self.sync_changes(&g);
        }
        self.dispatch_events(evs);
        Ok(())
    }

    /// 上报经密码学认证的对端名册头（如 Link 握手）；只有 `Kind::Device` 会触发冻结或落后；放锁后交付回调。
    ///
    /// 返回比对结果（不理的回 `None`：已冻结、名册为空、报头者不在册或已吊销、连着 home 时判为离谱）。同一台 device 对同一个
    /// 未来位置前后报了两个哈希时当场冻结、回 `Forked`，和本端已有位置对不上一样（`docs/specs/e2e.md` §4.1「对端名册头检查点」）。
    pub fn note_peer_head(&self, signer: &Fpr, head: Head) -> Result<Option<HeadStatus>, Error> {
        let mut evs = Vec::new();
        let st = {
            let mut g = self.lock_inner()?;
            let st = g.note_peer_head(signer, head, &mut |ev| evs.push(ev));
            self.sync_changes(&g);
            st
        };
        self.dispatch_events(evs);
        Ok(st)
    }

    /// 当前名册状态（锁中毒时返回 [`RosterState::Frozen`]，fail-closed）；放锁后交付回调。
    ///
    /// device 报的更新名册头等满 [`crate::ROSTER_WAIT`] 放弃（`RosterWithheld`）以后，这里回到 [`RosterState::CaughtUp`]：
    /// 宿主（`pa-gate` 的动作类开流、节点守护进程、网页网关）和 Link 的 `Dial`、Relay 信令、`idle_end` 都照追平处理。只有 Link 的
    /// 握手另看 [`Self::handshake_hold`]（「只拦握手」）。
    pub fn roster_state(&self) -> RosterState {
        let mut evs = Vec::new();
        let st = {
            let Ok(mut g) = self.inner.lock() else {
                return RosterState::Frozen;
            };
            let st = g.roster_state(&mut |ev| evs.push(ev));
            self.sync_changes(&g);
            st
        };
        self.dispatch_events(evs);
        st
    }

    /// 名册此刻是不是**真正确认过追平**：连着名册 home、读到了这一段连接 welcome 报的名册头、喂入方在推进、没有
    /// 等着没到的对端名册头、没冻结，而且 [`Self::handshake_hold`] 为假（等满放弃的对端名册头真的追上了、没在影子重放或者
    /// 重放已经追上本端已有的条数，`docs/specs/e2e.md` §4.1「只拦 Link 握手」）。比 `roster_state() == CaughtUp` 严：断开 home 以后
    /// 的前 T（默认 10 分钟）里状态仍是 `CaughtUp`，这里已经是 `false`。Link 的 `resume` 10 分钟上限从最近一次确认以后第一次
    /// `false` 起算（`pa-gate`、linkprobe 经 `pa_link::Roster::confirmed` 交上去）；由 `true` 变 `false` 的那一刻 `changes()` 都会递增
    /// （断开、喂入方停摆、目标抬高、落后、开始影子重放都递增）。锁中毒返回 `false`。
    ///
    /// 喂入方停摆以后恢复、队列里排着的条目还没应用完的那一小段，这里照样是 `true`（没有信号能知道 Hub 那边的积压排完了，
    /// 只有下一次 welcome 才重新报 Hub 的名册头）。
    pub fn confirmed(&self) -> bool {
        let mut evs = Vec::new();
        let ok = {
            let Ok(mut g) = self.inner.lock() else {
                return false;
            };
            let ok = g.confirmed(&mut |ev| evs.push(ev));
            self.sync_changes(&g);
            ok
        };
        self.dispatch_events(evs);
        ok
    }

    /// Link 握手要不要把 `CaughtUp` 当成名册落后处理（「只拦握手」）：为真时 `new` 握手拒、`resume`
    /// 握手按 10 分钟上限（`pa-link` 经 `pa_link::Roster::handshake_hold` 读，`pa-gate`、linkprobe 转交），别的地方照
    /// [`Self::roster_state`] 处理。两种情况：
    /// - device 报的更新名册头等满 [`crate::ROSTER_WAIT`] 放弃了、名册还没长到那一条。重连拿到仍不含那一条的 welcome
    ///   不清（Hub 扣着条目时断一次线不能绕过），只有条目到达或进程重启（这份证据只在内存里）才解除。放弃时按「本端已应用
    ///   的条数 + 16」封顶：离谱的名册头最多拦到名册从放弃那一刻再长 16 条；报来那一刻不超过本端 + 16
    ///   的真名册头不受影响，Hub 造出什么事件序列都抹不掉。从上一次记下这个名册头起名册没长的，同一个名册头再报不重新等；
    ///   同一封信不管被投多少次只按第一次处理记一段（`docs/specs/e2e.md` §3.2 第 6 步、§4.1）。
    ///   这里按条数解除；名册长到报的位置那一刻另由检查点核对哈希：Hub 在被扣的位置（或更早）送另一条签名合法的条目，
    ///   哈希对不上，当场按分叉冻结（[`Self::roster_state`] 报 `Frozen`）。被封顶的名册头在封顶处按条数解除，哈希要等名册
    ///   长到它报的位置才核对（已知限制「被封顶的名册头只能事后核对」，`docs/specs/e2e.md` §4.1）；
    /// - 影子重放还没追上本端已经应用的条数（Hub 回滚、本端又没有高水位挡着时，`roster_state()` 重放到 Hub 报的旧头
    ///   就报 `CaughtUp`）。Hub 真丢了那几条时，要等它补回来或者进程重启；重启以后本端就忘了那几条，其中的吊销在本端失效，
    ///   直到 Hub 补回或者重新吊销（`docs/specs/e2e.md` §4.1）。
    ///
    /// 为真时 [`Self::confirmed`] 一定为假；变成真的那一刻（放弃、开始影子重放）`changes()` 都递增。锁中毒返回 `true`。
    pub fn handshake_hold(&self) -> bool {
        let mut evs = Vec::new();
        let hold = {
            let Ok(mut g) = self.inner.lock() else {
                return true;
            };
            let hold = g.handshake_hold(&mut |ev| evs.push(ev));
            self.sync_changes(&g);
            hold
        };
        self.dispatch_events(evs);
        hold
    }

    pub fn is_home_unreachable(&self) -> bool {
        self.roster_state() == RosterState::HomeUnreachable
    }

    pub fn caught_up(&self) -> bool {
        self.caught_up_with(false)
    }

    pub(crate) fn caught_up_with(&self, old_format_ok: bool) -> bool {
        let mut evs = Vec::new();
        let ok = {
            let Ok(mut g) = self.inner.lock() else {
                return false;
            };
            let ok = g.caught_up_with(old_format_ok, &mut |ev| evs.push(ev));
            self.sync_changes(&g);
            ok
        };
        self.dispatch_events(evs);
        ok
    }

    /// 冻结原因；锁中毒时 fail-closed 返回中毒提示。
    pub fn frozen(&self) -> Option<String> {
        let Ok(g) = self.inner.lock() else {
            return Some("SharedRoster 锁已中毒（fail-closed）".into());
        };
        g.freeze().map(str::to_owned)
    }

    /// 不可由恢复条目解除的硬冻结原因（分叉、PAR2 升级冻结、或锁中毒 fail-closed）。
    pub fn hard_freeze(&self) -> Option<String> {
        let Ok(g) = self.inner.lock() else {
            return Some("SharedRoster 锁已中毒（fail-closed）".into());
        };
        g.hard_freeze().map(str::to_owned)
    }

    /// 设置 `HomeUnreachable` 判定阈值（默认 10 分钟，测试可按需调整）。
    pub fn set_home_unreachable_after(&self, d: Duration) -> Result<(), Error> {
        let mut g = self.lock_inner()?;
        g.home_unreachable_after = d;
        self.sync_changes(&g);
        Ok(())
    }

    /// 设置喂入方卡住的判定阈值（默认 [`FEEDER_STALL_AFTER`]，测试可按需调整）。
    pub fn set_feeder_stall_after(&self, d: Duration) -> Result<(), Error> {
        let mut evs = Vec::new();
        {
            let mut g = self.lock_inner()?;
            g.feeder.stall_after = d;
            g.poll_timers(&mut |ev| evs.push(ev));
            self.sync_changes(&g);
        }
        self.dispatch_events(evs);
        Ok(())
    }

    /// 已收到 Hub welcome 时返回名册会话的 `last_seq`。
    pub fn hub_roster_len(&self) -> Option<i64> {
        let g = self.inner.lock().ok()?;
        g.welcomed.then_some(g.roster_target)
    }

    /// 创世条目是否已在本地名册生效。
    pub fn genesis_applied(&self) -> bool {
        self.inner.lock().ok().is_some_and(|g| !g.roster.is_empty())
    }

    /// 当前恢复公钥短指纹（PAR1 为 `rfpr`，PAR2 为 `kfpr`；创世未生效或锁中毒返回 `None`）。
    pub fn recovery_id(&self) -> Option<String> {
        let g = self.inner.lock().ok()?;
        (!g.roster.is_empty()).then(|| short_hex(&g.roster.recovery_id()))
    }

    /// 按精确 `cid` 或短指纹前缀唯一查找成员。
    pub fn find(&self, q: &str, with_revoked: bool) -> Result<Rec, Error> {
        let g = self.lock_inner()?;
        let hits: Vec<&Rec> = g
            .roster
            .all()
            .filter(|x| with_revoked || !x.is_revoked())
            .filter(|x| x.member.cid == q || x.fpr.short().starts_with(q))
            .collect();
        match hits[..] {
            [one] => Ok(one.clone()),
            _ => Err(Error::NotFound { query: q.to_owned(), matches: hits.len() }),
        }
    }

    /// 预览连带吊销：返回当前名册头及 `f` 子树下的成员列表。
    pub fn revoke_preview(&self, f: &Fpr) -> Option<(Head, Vec<Rec>)> {
        let g = self.inner.lock().ok()?;
        Some((g.roster.head()?, g.roster.added_by(f).into_iter().cloned().collect()))
    }

    /// 返回由指定条目哈希吊销的成员列表。
    pub fn revoked_by(&self, hash: &[u8; 32]) -> Vec<Rec> {
        let Ok(g) = self.inner.lock() else {
            return Vec::new();
        };
        let Some(n) = g.roster.contains(hash) else {
            return Vec::new();
        };
        g.roster.all().filter(|x| x.revoked_at == Some(n)).cloned().collect()
    }

    /// 在名册追平且未硬冻结的前提下构造并登记观察提案（供无 `MemberSession` 的自举阶段使用）。
    pub(crate) fn propose_entry(
        &self,
        now_ms: i64,
        build: impl FnOnce(&Roster, i64) -> Result<Entry, RosterError>,
    ) -> Result<Proposal, Error> {
        let mut sh_evs = Vec::new();
        let res = {
            let mut g = self.lock_inner()?;
            let res = (|| -> Result<Proposal, Error> {
                if let Some(f) = g.hard_freeze().map(str::to_owned) {
                    return Err(Error::Frozen(f));
                }
                if !g.caught_up_with(true, &mut |ev| sh_evs.push(ev)) {
                    return Err(Error::RosterBehind);
                }
                let e = build(&g.roster, now_ms).map_err(Error::Roster)?;
                if (e.by() != g.roster.recovery_id() || e.n() < 2)
                    && let Some(why) = g.freeze().map(str::to_owned)
                {
                    g.flush_pending_old_format(&mut |ev| sh_evs.push(ev));
                    return Err(Error::Frozen(why));
                }
                Ok(g.watch_entry(e))
            })();
            self.sync_changes(&g);
            res
        };
        self.dispatch_events(sh_evs);
        res
    }

    pub fn head(&self) -> Option<Head> {
        self.inner.lock().ok()?.roster.head()
    }

    pub fn acc_at(&self, n: u32) -> Option<[u8; 32]> {
        self.inner.lock().ok()?.roster.head_at(n).map(|h| h.h)
    }

    pub fn high_water(&self) -> Option<Head> {
        self.inner.lock().ok()?.high
    }

    pub fn lookup(&self, f: &Fpr) -> Option<Rec> {
        self.inner.lock().ok()?.roster.lookup(f).cloned()
    }

    pub fn active_member_by_cid(&self, cid: &str) -> Option<Rec> {
        self.inner.lock().ok()?.active_member_by_cid(cid)
    }

    pub fn active_member_by_fpr(&self, f: &Fpr) -> Option<Rec> {
        self.inner.lock().ok()?.active_member_by_fpr(f)
    }

    /// 锁中毒时返回 `true`（fail-closed，拒绝建立连接）。
    pub fn kex_clash(&self, f: &Fpr) -> bool {
        let Ok(g) = self.inner.lock() else {
            return true;
        };
        g.kex_clash(f)
    }

    pub fn hubs(&self) -> Vec<HubRecord> {
        self.inner.lock().ok().map_or_else(Vec::new, |g| g.roster.hubs())
    }

    pub fn home(&self) -> Option<HubRecord> {
        self.inner.lock().ok()?.roster.home().cloned()
    }

    pub fn proposal_status(&self, hash: &[u8; 32]) -> ProposalStatus {
        let Ok(g) = self.inner.lock() else {
            return ProposalStatus::Frozen;
        };
        g.proposal_status(hash)
    }

    pub fn proposal_forget(&self, hash: &[u8; 32]) {
        if let Ok(mut g) = self.inner.lock() {
            g.proposal_forget(hash);
        }
    }

    /// 在锁内只读访问底层 [`Roster`]；锁中毒返回 [`Error::Poisoned`]。
    pub fn with_roster<R>(&self, f: impl FnOnce(&Roster) -> R) -> Result<R, Error> {
        let g = self.lock_inner()?;
        Ok(f(&g.roster))
    }
}

impl Drop for SharedRoster {
    fn drop(&mut self) {
        if std::thread::panicking() {
            return;
        }
        let mut evs = Vec::new();
        if let Ok(mut g) = self.inner.lock() {
            g.flush_pending_old_format(&mut |ev| evs.push(ev));
        }
        self.events.dispatch(evs);
    }
}

//! 运行期名册热追平与 `PersonDirectory` 同步。
//!
//! 严格遵循以下 fail-closed 不变量：
//! - 消费 `sys/roster` 条目遇到 `Handled::Retry` 一律 `retry()`，绝不 ack 未生效条目；
//! - 后台泵全程持有 `SharedRoster::feeder_guard()`，退出或卡住时共享名册立即切入 `HomeUnreachable`；
//! - `LiveRoster::effective_state` 在共享名册之上叠加 Hub 断线与泵存活双重检查，`Frozen` 永远优先；
//! - 先从 `SharedRoster::with_roster` 拷贝成员归属切片，释放锁后再写入 `pa_gate::PersonDirectory`，避免锁序交叉。

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use pa_client::mailbox::Msg;
use pa_e2e::{FeederGuard, Handled, Incoming, MemberSession, SharedRoster};
use pa_gate::{PersonDirectory, PersonId};
use pa_proto::id::{Fpr, RosterState};
use tokio::task::JoinHandle;

use crate::events::{DaemonEvent, DaemonEventBus};
use crate::hub_link::HubConnection;
use crate::sanitize_display;

/// 热追平泵推进 `poll_timers()` 的周期。
pub const POLL_EVERY: Duration = Duration::from_millis(250);

/// 延迟身份挂载回调（名册在后台首次追平且有合法头部时执行一次）。
pub type DeferredMountFn = Box<dyn FnOnce() + Send + 'static>;

/// 实时同步 `SharedRoster` 的人员归属表到 `pa_gate::PersonDirectory`（支持 M2 多人网与 M1 单人网）。
pub fn sync_persons_from_roster(shared: &SharedRoster, persons: &PersonDirectory) {
    let net = shared.genesis();
    let Ok(snapshot) = shared.with_roster(|r| {
        let is_par2 = r.is_par2();
        let rows: Vec<(Fpr, bool, Option<String>)> = r
            .all()
            .map(|rec| {
                let active = !rec.is_revoked();
                let owner = r.member_owner(&rec.fpr).map(str::to_owned);
                (rec.fpr, active, owner)
            })
            .collect();
        (is_par2, rows)
    }) else {
        tracing::error!(net = %net.net_id(), "failed to read roster while syncing persons (fail-closed)");
        return;
    };

    let (is_par2, rows) = snapshot;
    let default_pid = PersonId::new("self").ok();
    for (fpr, active, owner_opt) in rows {
        if !active {
            let _ = persons.remove_member(net, &fpr);
            continue;
        }
        let pid_opt = if is_par2 { owner_opt.and_then(|s| PersonId::new(s).ok()) } else { default_pid.clone() };
        match pid_opt {
            Some(pid) => {
                let _ = persons.set_owner(net, fpr, pid);
            }
            None => {
                let _ = persons.remove_member(net, &fpr);
            }
        }
    }
}

/// 一张热追平网的名册状态封装。
pub struct LiveRoster {
    shared: Arc<SharedRoster>,
    hub: Option<Arc<HubConnection>>,
    pump_alive: AtomicBool,
    mounted: AtomicBool,
    applied: AtomicU64,
}

impl std::fmt::Debug for LiveRoster {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveRoster")
            .field("net_id", &self.shared.genesis().net_id())
            .field("has_hub", &self.hub.is_some())
            .field("pump_alive", &self.pump_alive.load(Ordering::SeqCst))
            .field("mounted", &self.mounted.load(Ordering::SeqCst))
            .finish_non_exhaustive()
    }
}

impl LiveRoster {
    /// 构造热追平句柄；`hub = None` 时永远不报告 `CaughtUp`。
    pub fn new(shared: Arc<SharedRoster>, hub: Option<Arc<HubConnection>>) -> Arc<Self> {
        Arc::new(Self { shared, hub, pump_alive: AtomicBool::new(false), mounted: AtomicBool::new(false), applied: AtomicU64::new(0) })
    }

    pub fn shared(&self) -> &Arc<SharedRoster> {
        &self.shared
    }

    /// 后台泵是否在运行（退出后该网永久 fail-closed，直到重新挂载）。
    pub fn pump_alive(&self) -> bool {
        self.pump_alive.load(Ordering::SeqCst)
    }

    /// 记录本地节点已挂载到 `pa-gate`。
    pub fn set_mounted(&self, mounted: bool) {
        self.mounted.store(mounted, Ordering::SeqCst);
    }

    /// 本地节点是否已挂载到 `pa-gate`。
    pub fn is_mounted(&self) -> bool {
        self.mounted.load(Ordering::SeqCst)
    }

    /// 已处理通过的名册消息条数（诊断用）。
    pub fn roster_msgs_handled(&self) -> u64 {
        self.applied.load(Ordering::SeqCst)
    }

    /// 实时有效名册状态：共享名册状态 + 泵存活与 Hub 在线纵深护栏。
    pub fn effective_state(&self) -> RosterState {
        let st = self.shared.roster_state();
        if st == RosterState::Frozen {
            return RosterState::Frozen;
        }
        let Some(hub) = &self.hub else {
            return RosterState::HomeUnreachable;
        };
        if !self.pump_alive() {
            return RosterState::HomeUnreachable;
        }
        if st == RosterState::CaughtUp && !hub.snapshot().is_ok_and(|s| s.connected) {
            return RosterState::HomeUnreachable;
        }
        st
    }
}

fn feed(live: &LiveRoster, member: &MemberSession, delivery: pa_client::mailbox::Delivery) {
    if apply(live, member, &delivery.msg) { delivery.ack() } else { delivery.retry() }
}

fn apply(live: &LiveRoster, member: &MemberSession, msg: &Msg) -> bool {
    if msg.conv != live.shared.roster_conv() {
        tracing::warn!(
            net = %live.shared.genesis().net_id(),
            conv = %msg.conv,
            seq = msg.seq,
            "unexpected non-roster message on roster inbox; acked"
        );
        return true;
    }
    let inc = Incoming { conv: &msg.conv, seq: msg.seq, cseq: msg.cseq, from: &msg.from, body: &msg.body };
    match member.handle(&inc) {
        Handled::Retry => {
            tracing::warn!(net = %live.shared.genesis().net_id(), seq = msg.seq, "roster entry not applied yet; retrying");
            false
        }
        _ => {
            live.applied.fetch_add(1, Ordering::SeqCst);
            true
        }
    }
}

pub(crate) fn apply_and_beat(live: &LiveRoster, member: &MemberSession, guard: &FeederGuard, msg: &Msg) -> Option<bool> {
    let ack = apply(live, member, msg);
    guard.beat().ok().map(|()| ack)
}

fn maybe_trigger_deferred(live: &LiveRoster, deferred: &mut Option<DeferredMountFn>) {
    if deferred.is_none() {
        return;
    }
    if live.shared.frozen().is_some() {
        let _ = deferred.take();
        return;
    }
    if live.effective_state() != RosterState::CaughtUp || live.shared.head().is_none() {
        return;
    }
    if let Some(cb) = deferred.take() {
        cb();
    }
}

fn sync_opt_persons(live: &LiveRoster, persons: Option<&PersonDirectory>) {
    if let Some(dir) = persons {
        sync_persons_from_roster(&live.shared, dir);
    }
}

/// 热追平泵看到的一网状态（有效名册状态、挂载、冻结原因、名册头序号）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RosterView {
    pub(crate) state: RosterState,
    pub(crate) mounted: bool,
    pub(crate) frozen: Option<String>,
    pub(crate) head_n: Option<u32>,
}

impl RosterView {
    fn of(live: &LiveRoster) -> Self {
        Self {
            state: live.effective_state(),
            mounted: live.is_mounted(),
            frozen: live.shared.frozen(),
            head_n: live.shared.head().map(|h| h.n),
        }
    }
}

/// 拿这次看到的 `now` 和上次的 `last` 比：头序号推进发 `RosterApplied`；名册状态、挂载、冻结任一变了发 `StateChanged`，
/// 同时记一条 info（泵每个条目、每次轮询都会调，没变化的什么都不做）。没有事件总线时照样记日志。
pub(crate) fn note_roster_change(last: &mut RosterView, now: RosterView, net: &str, bus: Option<&DaemonEventBus>) {
    if now.head_n != last.head_n && now.head_n.is_some() {
        last.head_n = now.head_n;
        if let Some(bus) = bus {
            bus.emit(DaemonEvent::RosterApplied { head_n: now.head_n, roster_state: format!("{:?}", now.state) });
        }
    }
    if now.state != last.state || now.mounted != last.mounted || now.frozen != last.frozen {
        let from = last.state;
        last.state = now.state;
        last.mounted = now.mounted;
        last.frozen = now.frozen.clone();
        let frozen = now.frozen.as_deref().map(sanitize_display);
        tracing::info!(
            net = %net,
            from = ?from,
            to = ?now.state,
            mounted = now.mounted,
            head_n = now.head_n,
            frozen = frozen.as_deref(),
            "roster state changed"
        );
        if let Some(bus) = bus {
            bus.emit(DaemonEvent::StateChanged {
                roster_state: format!("{:?}", now.state),
                mounted: now.mounted,
                head_n: now.head_n,
                frozen: now.frozen,
            });
        }
    }
}

/// 热追平泵起来时记一次当时的状态：守护进程先做首屏同步再起泵，起泵前那段的追平不会在泵里算成一次切换，
/// 不记这一条的话，一切正常时日志里就看不到名册状态。
pub(crate) fn log_roster_baseline(net: &str, v: &RosterView) {
    let frozen = v.frozen.as_deref().map(sanitize_display);
    tracing::info!(
        net = %net,
        state = ?v.state,
        mounted = v.mounted,
        head_n = v.head_n,
        frozen = frozen.as_deref(),
        "roster pump started"
    );
}

fn emit_state_if_changed(live: &LiveRoster, net: &str, event_bus: Option<&DaemonEventBus>, last: &mut RosterView) {
    note_roster_change(last, RosterView::of(live), net, event_bus);
}

fn fail_pump(live: &LiveRoster, deferred: &mut Option<DeferredMountFn>) {
    live.pump_alive.store(false, Ordering::SeqCst);
    let _ = deferred.take();
    let _ = live.shared.on_home_disconnected();
}

/// 启动后台名册热追平泵：持续消费 `inbox`，定时推进 `poll_timers()`、可选同步 `PersonDirectory` 并广播状态变化。
pub fn spawn_pump(
    live: Arc<LiveRoster>,
    member: Arc<MemberSession>,
    persons: Option<Arc<PersonDirectory>>,
    mut inbox: pa_client::mailbox::Inbox,
    mut deferred: Option<DeferredMountFn>,
    event_bus: Option<DaemonEventBus>,
) -> JoinHandle<()> {
    live.pump_alive.store(true, Ordering::SeqCst);
    let guard = live.shared.feeder_guard();
    tokio::spawn(async move {
        let Ok(guard) = guard else {
            fail_pump(&live, &mut deferred);
            if let Some(bus) = event_bus.as_ref() {
                bus.emit(DaemonEvent::StateChanged {
                    roster_state: format!("{:?}", live.effective_state()),
                    mounted: live.is_mounted(),
                    head_n: live.shared.head().map(|h| h.n),
                    frozen: live.shared.frozen(),
                });
            }
            tracing::error!(net = %live.shared.genesis().net_id(), "roster state poisoned; pump not started");
            return;
        };
        sync_opt_persons(&live, persons.as_deref());
        maybe_trigger_deferred(&live, &mut deferred);
        let net = live.shared.genesis().net_id();
        let mut last = RosterView::of(&live);
        log_roster_baseline(&net, &last);

        let mut poll = tokio::time::interval(POLL_EVERY);
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                item = inbox.recv() => match item {
                    Some(delivery) => {
                        let Some(ack) = apply_and_beat(&live, &member, &guard, &delivery.msg) else {
                            delivery.retry();
                            fail_pump(&live, &mut deferred);
                            emit_state_if_changed(&live, &net, event_bus.as_ref(), &mut last);
                            tracing::error!(net = %live.shared.genesis().net_id(), "roster poisoned; pump exiting");
                            break;
                        };
                        if ack { delivery.ack() } else { delivery.retry() }
                        sync_opt_persons(&live, persons.as_deref());
                        maybe_trigger_deferred(&live, &mut deferred);
                        emit_state_if_changed(&live, &net, event_bus.as_ref(), &mut last);
                    }
                    None => {
                        fail_pump(&live, &mut deferred);
                        emit_state_if_changed(&live, &net, event_bus.as_ref(), &mut last);
                        tracing::warn!(net = %live.shared.genesis().net_id(), "roster inbox closed; net fails closed");
                        break;
                    }
                },
                _ = poll.tick() => {
                    if member.poll_timers().is_err() {
                        fail_pump(&live, &mut deferred);
                        emit_state_if_changed(&live, &net, event_bus.as_ref(), &mut last);
                        tracing::error!(net = %live.shared.genesis().net_id(), "roster poll_timers poisoned; pump exiting");
                        break;
                    }
                    sync_opt_persons(&live, persons.as_deref());
                    maybe_trigger_deferred(&live, &mut deferred);
                    emit_state_if_changed(&live, &net, event_bus.as_ref(), &mut last);
                }
            }
            if guard.beat().is_err() {
                fail_pump(&live, &mut deferred);
                emit_state_if_changed(&live, &net, event_bus.as_ref(), &mut last);
                tracing::error!(net = %live.shared.genesis().net_id(), "roster feeder beat failed; pump exiting");
                break;
            }
        }
    })
}

/// 启动期首屏同步：在 `timeout` 内消费已有信箱名册条目直到追平、冻结或超时（绝不 ack 未生效条目）。
pub async fn initial_sync(live: &LiveRoster, member: &MemberSession, inbox: &mut pa_client::mailbox::Inbox, timeout: Duration) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let st = live.shared.roster_state();
        if st == RosterState::Frozen || (st == RosterState::CaughtUp && live.shared.head().is_some()) {
            return;
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return;
        }
        let step = (deadline - now).min(Duration::from_millis(100));
        match tokio::time::timeout(step, inbox.recv()).await {
            Ok(Some(delivery)) => feed(live, member, delivery),
            Ok(None) => return,
            Err(_) => {
                if member.poll_timers().is_err() {
                    let _ = live.shared.on_home_disconnected();
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "live_roster_tests.rs"]
mod tests;

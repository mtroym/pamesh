//! `Kind::Device` 嵌入式宿主的 `SharedRoster` 首屏同步、热追平泵与 fail-closed 健康看守状态机。
//!
//! 契约边界：
//! - 严守仅调用 `pa-gate` / `pa-e2e` / `pa-client` / `pa-proto` 公开接口；
//! - `RosterWatchState` 原子维护 `unhealthy <=> cancel_token.is_cancelled()`，锁中毒一律 fail-closed；
//! - 遇 `Frozen` / `HomeUnreachable` / 落后 / 断联 / 本地 `Kind::Device` 被吊销 / 通道关闭 / `Note::HubLost`
//!   立即 `mark_stale()` 切断全部存活前端会话；恢复 `CaughtUp` 且在册未吊销时原子换入新令牌自动恢复。

use std::sync::{Arc, Mutex};
use std::time::Duration;

use pa_client::mailbox::{ClientEvent, Inbox, Note};
use pa_e2e::{FeederGuard, Handled, Incoming, MemberSession, SharedRoster};
use pa_gate::RosterState;
use pa_proto::id::Kind;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// 运行期热追平泵的定时器推进周期（推进 `SharedRoster` 失联计时与墙钟回跳夹取）。
pub const ROSTER_PUMP_POLL_INTERVAL: Duration = Duration::from_millis(250);

#[derive(Debug)]
struct RosterWatchInner {
    unhealthy: bool,
    cancel_token: CancellationToken,
}

/// 运行期名册健康看守句柄（原子维持 `unhealthy <=> cancel_token.is_cancelled()`，严防状态撕裂；锁中毒一律 fail-closed）。
#[derive(Clone, Debug)]
pub struct RosterWatchState {
    inner: Arc<Mutex<RosterWatchInner>>,
}

impl Default for RosterWatchState {
    fn default() -> Self {
        Self::new()
    }
}

impl RosterWatchState {
    pub fn new() -> Self {
        Self { inner: Arc::new(Mutex::new(RosterWatchInner { unhealthy: false, cancel_token: CancellationToken::new() })) }
    }

    /// 标记名册/连接进入不健康态：立即阻断新流并取消当前 `CancellationToken` 切断全部存活连接。
    pub fn mark_stale(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.unhealthy = true;
            g.cancel_token.cancel();
        }
    }

    /// 恢复为健康态（仅在名册重新 `CaughtUp`、未冻结、本地未吊销且 Hub 已连通时调用）：
    /// 保留已取消的旧令牌（旧会话不会复活），并在同一把锁下原子换入新的未取消令牌以便恢复后正常服务。
    pub fn mark_healthy(&self) {
        if let Ok(mut g) = self.inner.lock()
            && g.unhealthy
        {
            g.cancel_token.cancel();
            g.cancel_token = CancellationToken::new();
            g.unhealthy = false;
        }
    }

    /// 当前是否处于不健康/fail-closed 状态（锁中毒返回 `true`）。
    pub fn is_stale(&self) -> bool {
        match self.inner.lock() {
            Ok(g) => g.unhealthy,
            Err(_) => {
                tracing::error!("pamesh-runtime: roster watch lock poisoned; failing closed");
                true
            }
        }
    }

    /// 返回当前代次的取消令牌（不健康或锁中毒时返回已取消的令牌）。
    pub fn token(&self) -> CancellationToken {
        match self.inner.lock() {
            Ok(g) => g.cancel_token.clone(),
            Err(_) => {
                tracing::error!("pamesh-runtime: roster watch lock poisoned; returning cancelled token");
                let t = CancellationToken::new();
                t.cancel();
                t
            }
        }
    }
}

/// 启动期共享名册首屏同步结果。
#[derive(Clone, Copy, Debug)]
pub struct InitialSharedRosterSync {
    pub synced_seq: i64,
}

/// 启动期重放 Hub 名册会话至 `SharedRoster` 达到 `CaughtUp`：消费 `events` + `inbox` + 250ms `poll_timers`，
/// 严格遵守 `Handled::Retry => d.retry()` 契约。
pub async fn sync_initial_shared_roster_from_hub(
    member: &MemberSession,
    inbox: &mut Inbox,
    events: &mut mpsc::Receiver<ClientEvent>,
    timeout: Duration,
) -> Result<InitialSharedRosterSync, String> {
    let shared = member.shared_roster();
    let rconv = shared.roster_conv().to_owned();
    let mut synced_seq: i64 = 0;

    let res = tokio::time::timeout(timeout, async {
        let mut poll = tokio::time::interval(ROSTER_PUMP_POLL_INTERVAL);
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            if let Some(why) = shared.frozen() {
                return Err(format!("shared roster frozen during initial sync: {why}"));
            }
            if hub_connected(shared) && shared.roster_state() == RosterState::CaughtUp && shared.head().is_some() {
                return Ok(InitialSharedRosterSync { synced_seq });
            }

            tokio::select! {
                ev = events.recv() => {
                    let Some(ev) = ev else {
                        return Err("hub mailbox event stream closed before shared roster caught up".to_owned());
                    };
                    apply_hub_event_to_shared(shared, &ev).map_err(|e| format!("shared roster poisoned on hub event: {e}"))?;
                }
                deliv = inbox.recv() => {
                    let Some(d) = deliv else {
                        return Err("hub mailbox inbox closed before shared roster caught up".to_owned());
                    };
                    if d.msg.conv != rconv {
                        warn_non_roster(&d.msg.conv, d.msg.seq);
                        d.ack();
                        continue;
                    }
                    let outcome = member.handle(&Incoming {
                        conv: &d.msg.conv,
                        seq: d.msg.seq,
                        cseq: d.msg.cseq,
                        from: &d.msg.from,
                        body: &d.msg.body,
                    });
                    if apply_sync_outcome(outcome, &d.msg.conv, &rconv, d.msg.seq, &mut synced_seq) {
                        d.ack();
                    } else {
                        d.retry();
                    }
                }
                _ = poll.tick() => {
                    member.poll_timers().map_err(|e| format!("shared roster timer poll failed: {e}"))?;
                }
            }
        }
    })
    .await;

    match res {
        Ok(inner) => inner,
        Err(_) => Err(format!("timed out after {}s waiting for shared roster catch-up", timeout.as_secs())),
    }
}

fn apply_hub_event_to_shared(shared: &SharedRoster, ev: &ClientEvent) -> Result<(), pa_e2e::Error> {
    if let Some(le) = pa_gate::hub_link_event(ev) {
        shared.on_hub_event(&le)?;
    }
    if matches!(ev, ClientEvent::Note(Note::HubLost { .. })) {
        shared.on_cursor_ahead()?;
    }
    Ok(())
}

fn hub_connected(shared: &SharedRoster) -> bool {
    shared.hub_session().is_some()
}

/// 综合评估运行期网关名册健康度：必须已连上 Hub、无锁中毒、未冻结、处于 `CaughtUp` 且本地身份仍为在册未吊销 `Kind::Device`。
pub fn is_shared_roster_healthy(member: &MemberSession, connected: bool) -> bool {
    let shared = member.shared_roster();
    if !connected || member.is_poisoned() || shared.is_poisoned() || shared.frozen().is_some() {
        return false;
    }
    if shared.roster_state() != RosterState::CaughtUp {
        return false;
    }
    let local_cid = member.identity().cid();
    let local_fpr = member.identity().fpr();
    shared.active_member_by_fpr(&local_fpr).is_some_and(|rec| rec.member.cid == local_cid && rec.member.kind == Kind::Device)
}

/// 根据当前名册与 Hub 连接健康度同步更新 [`RosterWatchState`]。
pub fn sync_watch_health(member: &MemberSession, watch: &RosterWatchState) {
    if is_shared_roster_healthy(member, hub_connected(member.shared_roster())) {
        watch.mark_healthy();
    } else {
        watch.mark_stale();
    }
}

/// 运行期 `Kind::Device` 热追平名册泵：消费 `inbox`/`events`、推进 `poll_timers()` 并维护 [`RosterWatchState`]。
pub fn spawn_shared_roster_pump(
    member: Arc<MemberSession>,
    mut inbox: Inbox,
    mut events: mpsc::Receiver<ClientEvent>,
    watch: RosterWatchState,
    initial: InitialSharedRosterSync,
) -> JoinHandle<()> {
    let guard = member.shared_roster().feeder_guard();
    tokio::spawn(async move {
        let Ok(guard) = guard else {
            tracing::error!("pamesh-runtime: shared roster poisoned before the roster pump started; failing closed");
            watch.mark_stale();
            return;
        };
        let shared = member.shared_roster().clone();
        let rconv = shared.roster_conv().to_owned();
        let mut synced_seq = initial.synced_seq;
        let mut poll = tokio::time::interval(ROSTER_PUMP_POLL_INTERVAL);
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        sync_watch_health(&member, &watch);

        loop {
            if guard.beat().is_err() {
                tracing::error!("pamesh-runtime: shared roster poisoned while reporting pump progress; failing closed");
                watch.mark_stale();
                break;
            }
            tokio::select! {
                ev = events.recv() => {
                    let Some(ev) = ev else {
                        tracing::warn!("pamesh-runtime: hub event stream closed; marking roster unhealthy (fail-closed)");
                        let _ = shared.on_home_disconnected();
                        watch.mark_stale();
                        break;
                    };
                    let force_stale = matches!(ev, ClientEvent::Note(Note::HubLost { .. }));
                    if apply_hub_event_to_shared(&shared, &ev).is_err() {
                        tracing::error!("pamesh-runtime: shared roster poisoned on hub event; failing closed");
                        watch.mark_stale();
                        break;
                    }
                    if force_stale {
                        tracing::warn!("pamesh-runtime: hub lost messages; triggering resync and failing closed");
                        watch.mark_stale();
                    } else {
                        sync_watch_health(&member, &watch);
                    }
                }
                deliv = inbox.recv() => {
                    let Some(d) = deliv else {
                        tracing::warn!("pamesh-runtime: hub inbox closed; marking roster unhealthy (fail-closed)");
                        let _ = shared.on_home_disconnected();
                        watch.mark_stale();
                        break;
                    };
                    if d.msg.conv != rconv {
                        warn_non_roster(&d.msg.conv, d.msg.seq);
                        d.ack();
                        continue;
                    }
                    let inc = Incoming { conv: &d.msg.conv, seq: d.msg.seq, cseq: d.msg.cseq, from: &d.msg.from, body: &d.msg.body };
                    let Some(ack) = handle_roster_delivery(&member, &guard, &watch, &inc, &rconv, &mut synced_seq) else {
                        tracing::error!("pamesh-runtime: shared roster poisoned while reporting pump progress; failing closed");
                        watch.mark_stale();
                        break;
                    };
                    if ack {
                        d.ack();
                    } else {
                        tracing::warn!(seq = d.msg.seq, "pamesh-runtime: roster entry returned Retry; retrying delivery");
                        d.retry();
                    }
                }
                _ = poll.tick() => {
                    if member.poll_timers().is_err() {
                        tracing::error!("pamesh-runtime: member/shared roster poisoned during poll_timers; failing closed");
                        watch.mark_stale();
                        break;
                    }
                    sync_watch_health(&member, &watch);
                }
            }
        }
    })
}

/// 处理一条名册投递：`member.handle` 一返回就立即报进度并评估健康，防止慢落盘在空隙误判 `HomeUnreachable`。
pub fn handle_roster_delivery(
    member: &MemberSession,
    guard: &FeederGuard,
    watch: &RosterWatchState,
    inc: &Incoming<'_>,
    rconv: &str,
    synced_seq: &mut i64,
) -> Option<bool> {
    let outcome = member.handle(inc);
    guard.beat().ok()?;
    let ack = apply_sync_outcome(outcome, inc.conv, rconv, inc.seq, synced_seq);
    sync_watch_health(member, watch);
    Some(ack)
}

fn warn_non_roster(conv: &str, seq: i64) {
    tracing::warn!(conv = %conv, seq, "pamesh-runtime: non-roster message on the roster inbox dropped (only the roster conversation should be subscribed)");
}

/// 根据 [`MemberSession::handle`] 返回值决定信箱游标行为：`Handled::Retry` 返回 `false`，其余返回 `true`。
pub fn apply_sync_outcome(outcome: Handled, msg_conv: &str, rconv: &str, seq: i64, synced_seq: &mut i64) -> bool {
    match outcome {
        Handled::Retry => false,
        Handled::Consumed | Handled::Deliver(_) => {
            if msg_conv == rconv {
                *synced_seq = (*synced_seq).max(seq);
            }
            true
        }
    }
}

#[cfg(test)]
#[path = "watch_tests.rs"]
mod tests;

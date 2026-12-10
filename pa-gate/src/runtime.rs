//! 网关内部运行时状态（[`GateInner`]）、活跃通道登记与后台实时新鲜度/策略重判循环（[`monitor_loop`]）。
//! 全部 crate 私有，绝不对外暴露。

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::Duration;

use pa_proto::id::{Fpr, Kind, NetGenesis, RosterState};
use tokio::sync::watch;
use tokio::time::Instant;

use crate::channel::GateChannel;
use crate::derived::{ChannelGuard, DerivedLimits, TcpForwardAllowlist};
use crate::error::GateError;
use crate::idem::{GateClock, IdemTable};
use crate::link::{GatedRoster, LocalIndex, PolicyStore, verify_live_ticket};
use crate::policy::{GatePeer, PeerPerson, PersonResolver, PolicyCtx, PolicyDir, TicketGrant, TicketQuery, TicketVerifier};
use crate::service::ServiceId;

/// 单次监控定时的最大步长（防 `expires_at_ms = Some(u64::MAX)` 或极端 `behind_grace` 引发 `Instant` 加法溢出 panic）。
const MAX_TIMER_STEP: Duration = Duration::from_secs(86_400);

fn safe_deadline(now: Instant, delta: Duration) -> Instant {
    let step = delta.min(MAX_TIMER_STEP);
    now.checked_add(step).unwrap_or(now)
}

pub(crate) struct ActiveChannelEntry {
    pub(crate) local_identity: Fpr,
    local_kind: Kind,
    dir: PolicyDir,
    service: ServiceId,
    action: bool,
    peer: GatePeer,
    ticket_id: Option<String>,
    ticket_expires_at_ms: Option<u64>,
    raw_ticket: Option<Vec<u8>>,
    raw_ch: Weak<Mutex<pa_link::Channel>>,
    guard: Arc<ChannelGuard>,
}

static NEXT_CHANNEL_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
pub(crate) struct NodeEntry {
    pub(crate) node: pa_link::LinkNode,
    pub(crate) kind: Kind,
    pub(crate) closed: Arc<AtomicBool>,
}

pub(crate) struct GateInner {
    pub(crate) net: NetGenesis,
    pub(crate) policy: Arc<PolicyStore>,
    pub(crate) locals: Arc<LocalIndex>,
    pub(crate) persons: Arc<dyn PersonResolver>,
    pub(crate) tickets: Arc<dyn TicketVerifier>,
    pub(crate) clock: Arc<dyn GateClock>,
    pub(crate) idem: Arc<IdemTable>,
    pub(crate) derived_limits: DerivedLimits,
    pub(crate) tcp_allowlist: Arc<TcpForwardAllowlist>,
    pub(crate) behind_grace: Duration,
    /// 底层原始名册（供 `add_node` 校验新本地身份与实时监控校验成员是否被吊销）。
    pub(crate) raw_roster: Arc<dyn pa_link::Roster>,
    /// [`crate::Gate::from_shared_roster`] 建的网关所包的共享名册（`add_node` 用 `Arc::ptr_eq` 核对身份会话绑的是不是它）。
    pub(crate) shared: Option<Arc<pa_e2e::SharedRoster>>,
    /// 交给 `LinkHost` 的过滤名册（`GatedRoster`）。
    pub(crate) gated: Arc<GatedRoster>,
    pub(crate) host: pa_link::LinkHost,
    /// 本地身份表（FPR → 节点、本地种类、节点关闭标志）。**安全状态锁**：严禁 `into_inner()`，中毒即 fail-closed。
    pub(crate) nodes: Mutex<HashMap<Fpr, NodeEntry>>,
    /// 活跃通道表（channel_id → 通道监控项）。**安全状态锁**：严禁 `into_inner()`，中毒即 fail-closed。
    pub(crate) active: Mutex<HashMap<u64, ActiveChannelEntry>>,
    /// 策略 / 人层 / 票据 / 通道登记变化通知（唤醒实时新鲜度监控任务）。
    pub(crate) recheck_tx: watch::Sender<u64>,
    pub(crate) closed: AtomicBool,
}

pub(crate) type Nodes<'a> = MutexGuard<'a, HashMap<Fpr, NodeEntry>>;

impl GateInner {
    /// 安全状态锁：严禁 `into_inner()`，中毒即 fail-closed 返回 [`GateError::Closed`]。
    pub(crate) fn nodes(&self) -> Result<Nodes<'_>, GateError> {
        self.nodes.lock().map_err(|_| {
            tracing::error!(net = ?self.net, "pa-gate: node table lock poisoned; failing closed");
            GateError::Closed
        })
    }

    pub(crate) fn is_security_poisoned(&self) -> bool {
        self.nodes.is_poisoned() || self.locals.is_poisoned() || self.policy.is_poisoned() || self.active.is_poisoned()
    }

    pub(crate) fn roster_state(&self) -> RosterState {
        if self.is_security_poisoned() {
            return RosterState::Frozen;
        }
        self.gated.current_state()
    }

    pub(crate) fn bump_recheck(&self) {
        self.recheck_tx.send_modify(|v| *v = v.wrapping_add(1));
    }

    pub(crate) fn resolve_person_and_ticket(
        &self,
        local_fpr: Fpr,
        peer_fpr: Fpr,
        dir: PolicyDir,
        service: &ServiceId,
        raw_ticket: Option<&[u8]>,
    ) -> (PeerPerson, Option<TicketGrant>) {
        if self.persons.is_same_person(self.net, &local_fpr, &peer_fpr) {
            return (PeerPerson::Same, None);
        }
        if !service.cross_ticketable() {
            return (PeerPerson::Cross { ticket: false }, None);
        }
        let q = TicketQuery { net: self.net, local_identity: local_fpr, peer: peer_fpr, dir, service: Some(service), raw_ticket };
        match verify_live_ticket(&*self.tickets, &*self.clock, &q) {
            Some(grant) => (PeerPerson::Cross { ticket: true }, Some(grant)),
            None => (PeerPerson::Cross { ticket: false }, None),
        }
    }

    /// 统一同步复核（`Gate::open` 拨号前后、`GateRequest::accept` 接受前后共用），彻底消除异步等待期间的 TOCTOU 窗口：
    /// 依次核对关闭/锁中毒 → 双端仍在名册且可建 Link → 若已有实际通道则核对 `peer.net`/`fpr`/`kind` 防 `cid` 复用 →
    /// 最新人归属与票据 → ① 策略 → ② 名册新鲜度。
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn verify_live_open(
        &self,
        node_closed: Option<&AtomicBool>,
        local_identity: Fpr,
        local_kind: Kind,
        dir: PolicyDir,
        service: &ServiceId,
        expected_peer: &GatePeer,
        actual_peer: Option<&pa_link::PeerInfo>,
        raw_ticket: Option<&[u8]>,
    ) -> Result<Option<TicketGrant>, GateError> {
        if self.closed.load(Ordering::SeqCst) || self.is_security_poisoned() || node_closed.is_some_and(|c| c.load(Ordering::SeqCst)) {
            return Err(GateError::Closed);
        }
        if !local_kind.can_link() || !expected_peer.kind.can_link() || expected_peer.fpr == local_identity {
            return Err(GateError::Denied);
        }
        if self.locals.lookup_fpr(&local_identity).is_none_or(|(_, k)| k != local_kind) {
            return Err(GateError::Denied);
        }
        if self.raw_roster.member_by_fpr(&local_identity).is_none_or(|m| m.kind != local_kind || !m.kind.can_link()) {
            return Err(GateError::Denied);
        }
        if let Some(ap) = actual_peer
            && (ap.net != self.net || ap.fpr != expected_peer.fpr || ap.kind != expected_peer.kind || !ap.kind.can_link())
        {
            return Err(GateError::Denied);
        }
        if self.raw_roster.member_by_fpr(&expected_peer.fpr).is_none_or(|m| m.kind != expected_peer.kind || !m.kind.can_link()) {
            return Err(GateError::Denied);
        }
        let (peer_person, ticket) = self.resolve_person_and_ticket(local_identity, expected_peer.fpr, dir, service, raw_ticket);
        let ctx = PolicyCtx::new(self.net, local_identity, local_kind, dir, service.clone(), expected_peer.clone(), peer_person);
        let Some(table) = self.policy.read() else { return Err(GateError::Closed) };
        table.decide(&ctx, self.roster_state())?;
        Ok(ticket)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn register_channel(
        self: &Arc<Self>,
        raw: pa_link::Channel,
        local_identity: Fpr,
        local_kind: Kind,
        dir: PolicyDir,
        service: ServiceId,
        peer: GatePeer,
        ticket: Option<TicketGrant>,
        raw_ticket: Option<Vec<u8>>,
    ) -> Result<GateChannel, GateError> {
        let data = raw.data().to_vec();
        let ticket_id = ticket.as_ref().map(|t| t.ticket_id.clone());
        let ticket_expires_at_ms = ticket.as_ref().and_then(|t| t.expires_at_ms);
        let guard = ChannelGuard::new_with_recheck(
            service.clone(),
            ticket_expires_at_ms,
            self.derived_limits.clone(),
            self.tcp_allowlist.clone(),
            self.clock.clone(),
            Some(self.recheck_tx.clone()),
        );
        let inner = Arc::new(Mutex::new(raw));
        let id = NEXT_CHANNEL_ID.fetch_add(1, Ordering::Relaxed);
        let entry = ActiveChannelEntry {
            local_identity,
            local_kind,
            dir,
            action: service.is_action(),
            service: service.clone(),
            peer: peer.clone(),
            ticket_id: ticket_id.clone(),
            ticket_expires_at_ms,
            raw_ticket,
            raw_ch: Arc::downgrade(&inner),
            guard: guard.clone(),
        };
        {
            let Ok(mut active) = self.active.lock() else {
                tracing::error!(net = ?self.net, "pa-gate: active channel lock poisoned; failing closed");
                if let Ok(ch) = inner.lock() {
                    let _ = ch.reset("poisoned");
                }
                guard.close_all("poisoned");
                return Err(GateError::Closed);
            };
            if self.closed.load(Ordering::SeqCst) {
                drop(active);
                if let Ok(ch) = inner.lock() {
                    let _ = ch.reset("closing");
                }
                guard.close_all("closing");
                return Err(GateError::Closed);
            }
            active.insert(id, entry);
        }
        self.bump_recheck();
        Ok(GateChannel {
            id,
            gate: self.clone(),
            inner,
            guard,
            service,
            peer,
            data,
            idem: None,
            ticket_id,
            rd_eof: false,
            wr_closed: false,
        })
    }

    pub(crate) fn unregister_channel(&self, id: u64) {
        if let Ok(mut active) = self.active.lock() {
            active.remove(&id);
        }
    }

    /// 关掉某个本地身份（或全网）的全部活跃通道及其派生会话（在锁外执行 RESET 与派生清理）。
    pub(crate) fn close_channels_where(&self, pred: impl Fn(&ActiveChannelEntry) -> bool, reason: &str) {
        let targets: Vec<(Weak<Mutex<pa_link::Channel>>, Arc<ChannelGuard>)> = {
            let Ok(mut active) = self.active.lock() else {
                tracing::error!(net = ?self.net, "pa-gate: active channel lock poisoned during close");
                return;
            };
            let kill_ids: Vec<u64> = active.iter().filter(|(_, e)| pred(e)).map(|(id, _)| *id).collect();
            kill_ids.into_iter().filter_map(|id| active.remove(&id)).map(|e| (e.raw_ch, e.guard)).collect()
        };
        for (weak_ch, guard) in targets {
            guard.close_all(reason);
            if let Some(ch_arc) = weak_ch.upgrade()
                && let Ok(ch) = ch_arc.lock()
            {
                let _ = ch.reset(reason);
            }
        }
    }

    /// 平滑升级排空：标记网关关闭并唤醒监控协程退出，以升级原因关闭全部活跃通道与派生会话、摘除全部本地身份，
    /// 再委托底层 `LinkHost::prepare_upgrade_drain` 在 `timeout` 内优雅排空会话与后台任务。
    pub(crate) async fn prepare_upgrade_drain(&self, timeout: Duration) {
        self.closed.store(true, Ordering::SeqCst);
        self.bump_recheck();
        self.close_channels_where(|_| true, pa_link::consts::BYE_REASON_UPGRADE);
        if let Ok(mut nodes) = self.nodes.lock() {
            for entry in nodes.values() {
                entry.closed.store(true, Ordering::SeqCst);
            }
            nodes.clear();
        }
        self.locals.clear_cleanup();
        self.host.prepare_upgrade_drain(timeout).await;
    }

    /// 按当前名册状态、成员在册情况、人归属、策略表与票据有效期重判全部活跃通道（`docs/specs/gate-policy.md` §5.2）。
    /// 返回下一次需要定时唤醒的最近单调钟截止点（如 `Behind` 2 分钟宽限到期或票据到期）。
    pub(crate) fn recheck_active(&self, behind_since: &mut Option<Instant>, now_mono: Instant, now_wall: u64) -> Option<Instant> {
        // 先清理已被底层名册吊销的本地身份索引，避免已吊销身份继续停留在 LocalIndex / GatedRoster 中。
        if let Some(locals) = self.locals.all_locals() {
            let mut pruned_any = false;
            for (local_fpr, local_kind) in locals {
                if self.raw_roster.member_by_fpr(&local_fpr).is_none_or(|m| m.kind != local_kind || !m.kind.can_link()) {
                    self.locals.remove_by_fpr(&local_fpr);
                    pruned_any = true;
                }
            }
            if pruned_any {
                self.gated.bump_changes();
            }
        }

        let state = self.roster_state();
        match state {
            RosterState::Behind => {
                behind_since.get_or_insert(now_mono);
            }
            _ => {
                *behind_since = None;
            }
        }
        let behind_expired = behind_since.is_some_and(|s| now_mono.saturating_duration_since(s) >= self.behind_grace);
        let mut next_deadline: Option<Instant> = None;
        let mut push_deadline = |d: Instant| {
            next_deadline = Some(match next_deadline {
                Some(cur) => cur.min(d),
                None => d,
            });
        };

        // 第一步：在 active 锁内做快照拷贝后立刻放锁，绝不持 active 锁调用外部 trait 或锁通道。
        let snapshot: Vec<(u64, ActiveSnapshot)> = {
            let Ok(active) = self.active.lock() else {
                tracing::error!(net = ?self.net, "pa-gate: active channel lock poisoned during monitor recheck");
                return None;
            };
            active
                .iter()
                .map(|(id, e)| {
                    (
                        *id,
                        ActiveSnapshot {
                            local_identity: e.local_identity,
                            local_kind: e.local_kind,
                            dir: e.dir,
                            service: e.service.clone(),
                            action: e.action,
                            peer: e.peer.clone(),
                            ticket_id: e.ticket_id.clone(),
                            ticket_expires_at_ms: e.ticket_expires_at_ms,
                            raw_ticket: e.raw_ticket.clone(),
                            raw_ch: e.raw_ch.clone(),
                            guard: e.guard.clone(),
                        },
                    )
                })
                .collect()
        };

        let mut to_kill: Vec<KillTarget> = Vec::new();
        let mut dead_ids: Vec<u64> = Vec::new();

        for (id, e) in snapshot {
            if e.guard.is_explicitly_closed() {
                dead_ids.push(id);
                continue;
            }
            let Some(ch_arc) = e.raw_ch.upgrade() else {
                e.guard.close_all("channel_dropped");
                dead_ids.push(id);
                continue;
            };
            if let Ok(ch) = ch_arc.lock()
                && ch.reset_reason().is_some()
            {
                drop(ch);
                to_kill.push(KillTarget { id, raw_ch: e.raw_ch, guard: e.guard, reason: "peer_reset" });
                continue;
            }
            drop(ch_arc);

            // 1. 名册状态（docs/specs/gate-policy.md §5.2）
            if state == RosterState::Frozen {
                to_kill.push(KillTarget { id, raw_ch: e.raw_ch, guard: e.guard, reason: "frozen" });
                continue;
            }
            if state == RosterState::HomeUnreachable && e.action {
                to_kill.push(KillTarget { id, raw_ch: e.raw_ch, guard: e.guard, reason: "home_unreachable" });
                continue;
            }
            if state == RosterState::Behind && e.action {
                if behind_expired {
                    to_kill.push(KillTarget { id, raw_ch: e.raw_ch, guard: e.guard, reason: "roster_behind" });
                    continue;
                } else if let Some(since) = *behind_since {
                    let rem = self.behind_grace.saturating_sub(now_mono.saturating_duration_since(since));
                    push_deadline(safe_deadline(now_mono, rem.max(Duration::from_millis(1))));
                }
            }

            // 2. 本端与对端在册 / 吊销核对
            let local_ok = self.raw_roster.member_by_fpr(&e.local_identity).is_some_and(|m| m.kind.can_link());
            let peer_ok = self.raw_roster.member_by_fpr(&e.peer.fpr).is_some_and(|m| m.kind.can_link());
            if !local_ok || !peer_ok {
                to_kill.push(KillTarget { id, raw_ch: e.raw_ch, guard: e.guard, reason: "revoked" });
                continue;
            }

            // 3. 人层归属 + 票据有效期/撤销（保留内联 raw_ticket）+ 策略表重判（docs/specs/gate-policy.md §5.2）
            let (peer_person, ticket_expired) = if self.persons.is_same_person(self.net, &e.local_identity, &e.peer.fpr) {
                (PeerPerson::Same, false)
            } else if let Some(tid) = &e.ticket_id
                && e.service.cross_ticketable()
            {
                if e.ticket_expires_at_ms.is_some_and(|exp| now_wall >= exp) {
                    (PeerPerson::Cross { ticket: false }, true)
                } else {
                    let q = TicketQuery {
                        net: self.net,
                        local_identity: e.local_identity,
                        peer: e.peer.fpr,
                        dir: e.dir,
                        service: Some(&e.service),
                        raw_ticket: e.raw_ticket.as_deref(),
                    };
                    let valid = self.tickets.is_still_valid(&q, tid);
                    if valid && let Some(exp) = e.ticket_expires_at_ms {
                        let rem = exp.saturating_sub(now_wall);
                        push_deadline(safe_deadline(now_mono, Duration::from_millis(rem.max(1))));
                    }
                    (PeerPerson::Cross { ticket: valid }, !valid)
                }
            } else {
                (PeerPerson::Cross { ticket: false }, false)
            };

            let allowed = match self.policy.read() {
                Some(table) => {
                    let ctx =
                        PolicyCtx::new(self.net, e.local_identity, e.local_kind, e.dir, e.service.clone(), e.peer.clone(), peer_person);
                    table.allows(&ctx)
                }
                None => false,
            };
            if !allowed {
                let reason = if ticket_expired { "ticket_expired" } else { "policy_revoked" };
                to_kill.push(KillTarget { id, raw_ch: e.raw_ch, guard: e.guard, reason });
            } else if let Some(next_derived_exp) = e.guard.close_expired_children(now_wall) {
                let rem = next_derived_exp.saturating_sub(now_wall);
                push_deadline(safe_deadline(now_mono, Duration::from_millis(rem.max(1))));
            }
        }

        // 第二步：从活跃表摘除已终止项
        if (!dead_ids.is_empty() || !to_kill.is_empty())
            && let Ok(mut active) = self.active.lock()
        {
            for id in dead_ids {
                active.remove(&id);
            }
            for k in &to_kill {
                active.remove(&k.id);
            }
        }

        // 第三步：在锁外立即关闭派生会话并在底层 Link 上发送 RESET
        for k in to_kill {
            k.guard.close_all(k.reason);
            if let Some(ch_arc) = k.raw_ch.upgrade()
                && let Ok(ch) = ch_arc.lock()
            {
                let _ = ch.reset(k.reason);
            }
        }

        next_deadline
    }
}

struct KillTarget {
    id: u64,
    raw_ch: Weak<Mutex<pa_link::Channel>>,
    guard: Arc<ChannelGuard>,
    reason: &'static str,
}

struct ActiveSnapshot {
    local_identity: Fpr,
    local_kind: Kind,
    dir: PolicyDir,
    service: ServiceId,
    action: bool,
    peer: GatePeer,
    ticket_id: Option<String>,
    ticket_expires_at_ms: Option<u64>,
    raw_ticket: Option<Vec<u8>>,
    raw_ch: Weak<Mutex<pa_link::Channel>>,
    guard: Arc<ChannelGuard>,
}

pub(crate) fn reject_reason_for(err: &GateError) -> &'static str {
    match err {
        GateError::HomeUnreachable | GateError::RosterStale => "stale",
        _ => "denied",
    }
}

pub(crate) fn reset_reason_for(err: &GateError) -> &'static str {
    match err {
        GateError::HomeUnreachable => "home_unreachable",
        GateError::RosterStale => "stale",
        GateError::Closed => "closing",
        _ => "denied",
    }
}

async fn wait_opt_watch(rx: &mut Option<watch::Receiver<u64>>) -> bool {
    match rx {
        Some(r) => r.changed().await.is_ok(),
        None => std::future::pending().await,
    }
}

async fn sleep_opt_deadline(deadline: Option<Instant>) {
    match deadline {
        Some(d) => tokio::time::sleep_until(d).await,
        None => std::future::pending().await,
    }
}

/// 后台实时新鲜度与策略重判监控任务（持有 `Weak<GateInner>`，随 `Gate` 析构或 `close()` 自动退出）。
pub(crate) async fn monitor_loop(
    weak: Weak<GateInner>,
    mut roster_rx: watch::Receiver<u64>,
    mut recheck_rx: watch::Receiver<u64>,
    mut person_rx: Option<watch::Receiver<u64>>,
    mut ticket_rx: Option<watch::Receiver<u64>>,
) {
    let mut behind_since: Option<Instant> = None;
    loop {
        let (next_deadline, closed) = {
            let Some(g) = weak.upgrade() else { return };
            if g.closed.load(Ordering::SeqCst) {
                return;
            }
            let now_mono = g.clock.now();
            let now_wall = g.clock.wall_ms();
            let d = g.recheck_active(&mut behind_since, now_mono, now_wall);
            (d, g.closed.load(Ordering::SeqCst))
        };
        if closed {
            return;
        }
        tokio::select! {
            r = roster_rx.changed() => {
                if r.is_err() {
                    return;
                }
            }
            r = recheck_rx.changed() => {
                if r.is_err() {
                    return;
                }
            }
            ok = wait_opt_watch(&mut person_rx) => {
                if !ok {
                    person_rx = None;
                } else if let Some(g) = weak.upgrade() {
                    g.gated.bump_changes();
                }
            }
            ok = wait_opt_watch(&mut ticket_rx) => {
                if !ok {
                    ticket_rx = None;
                } else if let Some(g) = weak.upgrade() {
                    g.gated.bump_changes();
                }
            }
            () = sleep_opt_deadline(next_deadline) => {}
        }
    }
}

//! 和 `pa-link` 接的那一层（全部 crate 私有，绝不导出）：
//! - [`LocalIndex`]：`Gate` 自维护的 `cid -> (Fpr, Kind)` 叶子锁索引，让 [`GateConnPolicy`] 在连接级热路径上绝不反锁名册；
//! - [`PolicyStore`]：`RwLock<PolicyTable>` 安全状态包装，中毒即 fail-closed；
//! - [`GatedRoster`]：按已注册本地身份做连接级过滤、绝不过滤自己、拒绝与不在册/吊销不可区分（均返回 `None`）；
//! - [`GateConnPolicy`]：实现 `pa_link::ConnPolicy`（`check` 与 `allow_service`），强制 `ConnDecision { allow, direct }`；
//! - 错误和元数据换算。

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

use pa_link::{
    ConnDecision, ConnDir, ConnPolicy, ConnReq, DialError, HubMeta, LinkError as PaLinkError, LinkPeer, Roster, RouteKind, ServiceReq,
    SessSnapshot,
};
use pa_proto::id::{Fpr, Kind, NetGenesis, RosterHead, RosterState};
use tokio::sync::watch;

use crate::error::GateError;
use crate::idem::{GateClock, parse_open_params};
use crate::policy::{GatePeer, PeerPerson, PersonResolver, PolicyCtx, PolicyDir, PolicyTable, TicketGrant, TicketQuery, TicketVerifier};
use crate::service::ServiceId;
use crate::types::{GateHubMeta, GateLinkPath, GatePeerLinkStatus};

// ═════════════ 热路径本地身份索引（避免反锁名册）═════════════

#[derive(Default)]
struct LocalIndexState {
    by_cid: HashMap<String, (Fpr, Kind)>,
    by_fpr: HashMap<Fpr, (String, Kind)>,
}

/// `Gate` 自维护的 `cid -> (Fpr, Kind)` 与 `Fpr -> (cid, Kind)` 叶子锁索引。
///
/// `GateConnPolicy` 和 `GatedRoster` 只查这里，不在连接/开流热路径反锁底层名册；
/// 安全状态锁严禁 `into_inner()`，中毒即 fail-closed（查不到任何身份，全部拒绝）。
#[derive(Default)]
pub(crate) struct LocalIndex {
    st: RwLock<LocalIndexState>,
}

impl LocalIndex {
    pub(crate) fn new() -> Arc<LocalIndex> {
        Arc::new(LocalIndex::default())
    }

    #[cfg(test)]
    pub(crate) fn insert(&self, cid: String, fpr: Fpr, kind: Kind) -> Result<(), GateError> {
        let mut st = self.st.write().map_err(|_| {
            tracing::error!("pa-gate: local identity index lock poisoned; failing closed");
            GateError::Closed
        })?;
        st.by_cid.insert(cid.clone(), (fpr, kind));
        st.by_fpr.insert(fpr, (cid, kind));
        Ok(())
    }

    /// 原子登记一条新本地身份；若 `cid` 或 `fpr` 已存在，不做任何修改并返回 `Ok(false)`（保护存活节点索引不被覆写或破坏双向一致）。
    pub(crate) fn insert_unique(&self, cid: String, fpr: Fpr, kind: Kind) -> Result<bool, GateError> {
        let mut st = self.st.write().map_err(|_| {
            tracing::error!("pa-gate: local identity index lock poisoned; failing closed");
            GateError::Closed
        })?;
        if st.by_cid.contains_key(&cid) || st.by_fpr.contains_key(&fpr) {
            return Ok(false);
        }
        st.by_cid.insert(cid.clone(), (fpr, kind));
        st.by_fpr.insert(fpr, (cid, kind));
        Ok(true)
    }

    pub(crate) fn remove_by_fpr(&self, fpr: &Fpr) {
        let Ok(mut st) = self.st.write() else {
            tracing::error!("pa-gate: local identity index lock poisoned during remove");
            return;
        };
        if let Some((cid, _)) = st.by_fpr.remove(fpr) {
            st.by_cid.remove(&cid);
        }
    }

    /// 仅当索引中 `fpr` 精确对应 `cid` 时移除（用于 `add_node` 失败回滚，绝不误删已有存活节点）。
    pub(crate) fn remove_exact(&self, cid: &str, fpr: &Fpr) {
        let Ok(mut st) = self.st.write() else {
            tracing::error!("pa-gate: local identity index lock poisoned during rollback");
            return;
        };
        if st.by_fpr.get(fpr).is_some_and(|(c, _)| c == cid) {
            st.by_fpr.remove(fpr);
            st.by_cid.remove(cid);
        }
    }

    /// 关闭清理路径：尽力清空索引，锁中毒也不 panic。
    pub(crate) fn clear_cleanup(&self) {
        if let Ok(mut st) = self.st.write() {
            st.by_cid.clear();
            st.by_fpr.clear();
        }
    }

    pub(crate) fn lookup_cid(&self, cid: &str) -> Option<(Fpr, Kind)> {
        let Ok(st) = self.st.read() else {
            tracing::error!("pa-gate: local identity index lock poisoned; failing closed");
            return None;
        };
        st.by_cid.get(cid).copied()
    }

    pub(crate) fn lookup_fpr(&self, fpr: &Fpr) -> Option<(String, Kind)> {
        let Ok(st) = self.st.read() else {
            tracing::error!("pa-gate: local identity index lock poisoned; failing closed");
            return None;
        };
        st.by_fpr.get(fpr).cloned()
    }

    pub(crate) fn all_locals(&self) -> Option<Vec<(Fpr, Kind)>> {
        let Ok(st) = self.st.read() else {
            tracing::error!("pa-gate: local identity index lock poisoned; failing closed");
            return None;
        };
        Some(st.by_fpr.iter().map(|(f, (_, k))| (*f, *k)).collect())
    }

    pub(crate) fn is_poisoned(&self) -> bool {
        self.st.is_poisoned()
    }

    #[cfg(test)]
    pub(crate) fn poison_for_test(&self) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = self.st.write();
            panic!("inject local index lock poison");
        }));
    }
}

// ═════════════ 安全策略表锁（中毒 fail-closed）═════════════

pub(crate) struct PolicyStore {
    inner: RwLock<PolicyTable>,
}

impl PolicyStore {
    pub(crate) fn new(table: PolicyTable) -> Arc<PolicyStore> {
        Arc::new(PolicyStore { inner: RwLock::new(table) })
    }

    pub(crate) fn read(&self) -> Option<RwLockReadGuard<'_, PolicyTable>> {
        match self.inner.read() {
            Ok(g) => Some(g),
            Err(_) => {
                tracing::error!("pa-gate: policy table lock poisoned; failing closed");
                None
            }
        }
    }

    pub(crate) fn write(&self) -> Result<RwLockWriteGuard<'_, PolicyTable>, GateError> {
        self.inner.write().map_err(|_| {
            tracing::error!("pa-gate: policy table lock poisoned; failing closed");
            GateError::Closed
        })
    }

    pub(crate) fn is_poisoned(&self) -> bool {
        self.inner.is_poisoned()
    }

    #[cfg(test)]
    pub(crate) fn poison_for_test(&self) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = self.inner.write();
            panic!("inject policy store lock poison");
        }));
    }
}

// ═════════════ 票据有效期辅助 ═════════════

pub(crate) fn verify_live_ticket(tickets: &dyn TicketVerifier, clock: &dyn GateClock, query: &TicketQuery<'_>) -> Option<TicketGrant> {
    let grant = tickets.verify(query)?;
    if grant.expires_at_ms.is_some_and(|exp| clock.wall_ms() >= exp) {
        return None;
    }
    Some(grant)
}

// ═════════════ GatedRoster（连接级名册过滤）═════════════

/// 包在真名册外面交给 `LinkHost` 的名册（`docs/specs/gate-policy.md` §4.2）。
///
/// - **按已注册本地身份做连接级过滤**：对非自身成员，同人可见；跨人仅当存在匹配的 `CrossPerson::Ticket` 策略行且
///   [`TicketVerifier`] 验出未过期有效票时可见；`Kind::Web` 对端不可见；
/// - **绝不过滤自己**：只要成员 FPR 在 [`LocalIndex`] 中且底层名册未将其吊销，永远返回 `Some`；
/// - **防枚举 / 不可区分**：被策略隐藏的对端返回 `None`，与不在册或已吊销完全不可区分；
/// - **锁中毒 fail-closed**：本地索引或策略表锁中毒时，`member` / `member_by_fpr` 返回 `None`，`state()` 返回 `Frozen`。
pub(crate) struct GatedRoster {
    net: NetGenesis,
    inner: Arc<dyn Roster>,
    locals: Arc<LocalIndex>,
    policy: Arc<PolicyStore>,
    persons: Arc<dyn PersonResolver>,
    tickets: Arc<dyn TicketVerifier>,
    clock: Arc<dyn GateClock>,
    /// 合并底层名册变化与网关策略/人层/票据变化的通知通道（在 tokio 运行时里启用）。
    merged_tx: Option<watch::Sender<u64>>,
}

impl GatedRoster {
    pub(crate) fn new(
        net: NetGenesis,
        inner: Arc<dyn Roster>,
        locals: Arc<LocalIndex>,
        policy: Arc<PolicyStore>,
        persons: Arc<dyn PersonResolver>,
        tickets: Arc<dyn TicketVerifier>,
        clock: Arc<dyn GateClock>,
    ) -> Arc<GatedRoster> {
        let merged_tx = if tokio::runtime::Handle::try_current().is_ok() {
            let (tx, _) = watch::channel(0u64);
            let mut rx = inner.changes();
            let tx_fwd = tx.clone();
            tokio::spawn(async move {
                while rx.changed().await.is_ok() {
                    if tx_fwd.is_closed() {
                        return;
                    }
                    tx_fwd.send_modify(|v| *v = v.wrapping_add(1));
                }
            });
            Some(tx)
        } else {
            None
        };
        Arc::new(GatedRoster { net, inner, locals, policy, persons, tickets, clock, merged_tx })
    }

    /// 策略收紧、人归属变化或票据撤销时主动唤醒 `pa-link` 的 `roster_watch` 重新核对全部会话。
    pub(crate) fn bump_changes(&self) {
        if let Some(tx) = &self.merged_tx {
            tx.send_modify(|v| *v = v.wrapping_add(1));
        }
    }

    pub(crate) fn current_state(&self) -> RosterState {
        if self.locals.is_poisoned() || self.policy.is_poisoned() {
            return RosterState::Frozen;
        }
        self.inner.state()
    }

    fn visible(&self, peer: &LinkPeer) -> bool {
        // 任一安全锁中毒（LocalIndex 或 PolicyStore）一律全盘 fail-closed（包括自身，配合 state()=Frozen）。
        if self.policy.is_poisoned() {
            return false;
        }
        let Some(locals) = self.locals.all_locals() else { return false };
        // 绝不过滤自己：只要这个成员就是本网关已登记的本地身份，永远保留（底层名册吊销它时 inner 已先返回 None）。
        if locals.iter().any(|(fpr, _)| *fpr == peer.fpr) {
            return true;
        }
        // 非可建 Link 种类（Kind::Web）一律隐藏。
        if !peer.kind.can_link() {
            return false;
        }
        // 未登记本地身份或策略锁中毒 → fail-closed。
        // 核对每个本地身份仍在底层名册中且未吊销（即使监控尚未清理，已吊销本地身份也绝不继续暴露远端成员）。
        let active_locals: Vec<(Fpr, Kind)> = locals
            .into_iter()
            .filter(|(local_fpr, local_kind)| {
                local_kind.can_link() && self.inner.member_by_fpr(local_fpr).is_some_and(|lm| lm.kind == *local_kind && lm.kind.can_link())
            })
            .collect();
        if active_locals.is_empty() {
            return false;
        }
        let Some(table) = self.policy.read() else { return false };
        let mut cross_candidates: Vec<(Fpr, bool, bool)> = Vec::new();
        for (local_fpr, local_kind) in active_locals {
            if self.persons.is_same_person(self.net, &local_fpr, &peer.fpr) {
                return true;
            }
            let (can_in, can_out) = table.cross_candidate_dirs(self.net, &local_fpr, local_kind, &peer.fpr, peer.kind);
            if can_in || can_out {
                cross_candidates.push((local_fpr, can_in, can_out));
            }
        }
        drop(table);
        for (local_fpr, can_in, can_out) in cross_candidates {
            if can_in {
                let q = TicketQuery {
                    net: self.net,
                    local_identity: local_fpr,
                    peer: peer.fpr,
                    dir: PolicyDir::Inbound,
                    service: None,
                    raw_ticket: None,
                };
                if verify_live_ticket(&*self.tickets, &*self.clock, &q).is_some() {
                    return true;
                }
            }
            if can_out {
                let q = TicketQuery {
                    net: self.net,
                    local_identity: local_fpr,
                    peer: peer.fpr,
                    dir: PolicyDir::Outbound,
                    service: None,
                    raw_ticket: None,
                };
                if verify_live_ticket(&*self.tickets, &*self.clock, &q).is_some() {
                    return true;
                }
            }
        }
        false
    }
}

impl Roster for GatedRoster {
    fn genesis(&self) -> [u8; 32] {
        self.inner.genesis()
    }
    fn head(&self) -> RosterHead {
        self.inner.head()
    }
    fn acc_at(&self, n: u32) -> Option<[u8; 32]> {
        self.inner.acc_at(n)
    }
    fn state(&self) -> RosterState {
        self.current_state()
    }
    fn confirmed(&self) -> bool {
        self.current_state() == RosterState::CaughtUp && self.inner.confirmed()
    }
    fn handshake_hold(&self) -> bool {
        self.inner.handshake_hold()
    }
    fn member(&self, cid: &str) -> Option<LinkPeer> {
        let m = self.inner.member(cid)?;
        self.visible(&m).then_some(m)
    }
    fn member_by_fpr(&self, fpr: &Fpr) -> Option<LinkPeer> {
        let m = self.inner.member_by_fpr(fpr)?;
        self.visible(&m).then_some(m)
    }
    fn kex_clash(&self, kex_pub: &[u8; 32]) -> bool {
        self.inner.kex_clash(kex_pub)
    }
    fn note_newer_head(&self, from: &Fpr, head: RosterHead) {
        self.inner.note_newer_head(from, head)
    }
    fn note_fork(&self, from: &Fpr, head: RosterHead) {
        self.inner.note_fork(from, head)
    }
    fn changes(&self) -> watch::Receiver<u64> {
        match &self.merged_tx {
            Some(tx) => tx.subscribe(),
            None => self.inner.changes(),
        }
    }
}

// ═════════════ GateConnPolicy（连接级与服务可见性钩子，零反锁名册）═════════════

/// 网关交给 `LinkHost` 的连接级策略（实现 `pa_link::ConnPolicy`）。
///
/// 不持有任何 `Roster` 引用：本地身份全部从 `Gate` 自维护的 [`LocalIndex`] 查询，彻底避免在 `pa-link` 热路径上反锁名册。
pub(crate) struct GateConnPolicy {
    net: NetGenesis,
    policy: Arc<PolicyStore>,
    locals: Arc<LocalIndex>,
    persons: Arc<dyn PersonResolver>,
    tickets: Arc<dyn TicketVerifier>,
    clock: Arc<dyn GateClock>,
}

impl GateConnPolicy {
    pub(crate) fn new(
        net: NetGenesis,
        policy: Arc<PolicyStore>,
        locals: Arc<LocalIndex>,
        persons: Arc<dyn PersonResolver>,
        tickets: Arc<dyn TicketVerifier>,
        clock: Arc<dyn GateClock>,
    ) -> GateConnPolicy {
        GateConnPolicy { net, policy, locals, persons, tickets, clock }
    }
}

impl ConnPolicy for GateConnPolicy {
    fn check(&self, req: &ConnReq<'_>) -> ConnDecision {
        if req.net != self.net || req.peer.net != self.net || !req.peer.kind.can_link() {
            return ConnDecision::deny();
        }
        let Some((local_fpr, local_kind)) = self.locals.lookup_cid(req.local_cid) else {
            return ConnDecision::deny();
        };
        if !local_kind.can_link() || local_fpr == req.peer.fpr {
            return ConnDecision::deny();
        }
        if self.policy.is_poisoned() {
            return ConnDecision::deny();
        }
        // 同人同网：放行且允许直连（direct = true）；先判同人避免热路径不必要的策略读锁。
        if self.persons.is_same_person(self.net, &local_fpr, &req.peer.fpr) {
            return ConnDecision::allow_all();
        }
        let Some(table) = self.policy.read() else {
            return ConnDecision::deny();
        };
        // 跨人：默认拒；仅在对应方向有可带票策略行且验票通过时放行，直连由 TicketGrant.direct 控制（默认 false）。
        let dir = match req.dir {
            ConnDir::Inbound => PolicyDir::Inbound,
            ConnDir::Outbound => PolicyDir::Outbound,
        };
        if !table.allows_cross_conn(self.net, &local_fpr, local_kind, dir, &req.peer.fpr, req.peer.kind) {
            return ConnDecision::deny();
        }
        drop(table);
        let q = TicketQuery { net: self.net, local_identity: local_fpr, peer: req.peer.fpr, dir, service: None, raw_ticket: None };
        match verify_live_ticket(&*self.tickets, &*self.clock, &q) {
            Some(grant) => ConnDecision { allow: true, direct: grant.direct },
            None => ConnDecision::deny(),
        }
    }

    fn allow_service(&self, req: &ServiceReq<'_>) -> bool {
        if req.net != self.net || req.peer.net != self.net || !req.peer.kind.can_link() {
            return false;
        }
        let Ok(service) = ServiceId::new(req.service) else {
            return false;
        };
        let Some((local_fpr, local_kind)) = self.locals.lookup_cid(req.local_cid) else {
            return false;
        };
        if !local_kind.can_link() || local_fpr == req.peer.fpr {
            return false;
        }
        let peer_person = if self.persons.is_same_person(self.net, &local_fpr, &req.peer.fpr) {
            PeerPerson::Same
        } else if service.cross_ticketable() {
            let raw_ticket = parse_open_params(req.params).ok().and_then(|m| m.ticket);
            let q = TicketQuery {
                net: self.net,
                local_identity: local_fpr,
                peer: req.peer.fpr,
                dir: PolicyDir::Inbound,
                service: Some(&service),
                raw_ticket: raw_ticket.as_deref(),
            };
            PeerPerson::Cross { ticket: verify_live_ticket(&*self.tickets, &*self.clock, &q).is_some() }
        } else {
            PeerPerson::Cross { ticket: false }
        };
        let Some(table) = self.policy.read() else {
            return false;
        };
        let peer = GatePeer { cid: req.peer.cid.clone(), fpr: req.peer.fpr, kind: req.peer.kind };
        let ctx = PolicyCtx::new(self.net, local_fpr, local_kind, PolicyDir::Inbound, service, peer, peer_person);
        table.allows(&ctx)
    }
}

pub(crate) fn hub_meta_to_link(m: GateHubMeta) -> HubMeta {
    HubMeta { hub_id: m.hub_id, zone: m.zone, rtt_ms: m.rtt_ms }
}

pub(crate) fn hub_meta_from_link(m: HubMeta) -> GateHubMeta {
    GateHubMeta { hub_id: m.hub_id, zone: m.zone, rtt_ms: m.rtt_ms }
}

/// 出站开流的错误换算：
/// - 对端不在册、种类不对、对方策略拒（`nosvc` / `denied`）统一成 `Denied`（防枚举）；
/// - 对方回 `stale` → `RosterStale`；
/// - 对方回 `dup` / `dup:...` / `busy` / `idem_conflict` → `DuplicateIdempotencyKey`；
/// - 本端名册没准备好时，本端 `HomeUnreachable` 报 `HomeUnreachable`，否则 `RosterStale`。
pub(crate) fn map_dial(e: DialError, local: RosterState) -> GateError {
    match e {
        DialError::NotMember | DialError::WrongKind | DialError::SelfDial | DialError::LocalRevoked => GateError::Denied,
        DialError::Rejected(r) if r == "nosvc" || r == "denied" => GateError::Denied,
        DialError::Rejected(r) if r == "stale" => GateError::RosterStale,
        DialError::Rejected(r) if r == "dup" || r.starts_with("dup:") || r == "busy" || r == "idem_conflict" => {
            GateError::DuplicateIdempotencyKey
        }
        DialError::RosterNotReady if local == RosterState::HomeUnreachable => GateError::HomeUnreachable,
        DialError::RosterNotReady | DialError::Roster { .. } => GateError::RosterStale,
        DialError::Closed => GateError::Closed,
        e => GateError::Transport(e.to_string()),
    }
}

pub(crate) fn map_link(e: PaLinkError) -> GateError {
    match e {
        PaLinkError::HostClosed | PaLinkError::NodeClosed => GateError::Closed,
        e => GateError::Transport(e.to_string()),
    }
}

/// 将底层单条 `SessSnapshot` 脱敏汇总为 [`GatePeerLinkStatus`]（绝不输出原始对端 IP）。
pub(crate) fn summarize_sess_snapshot(snap: &SessSnapshot) -> GatePeerLinkStatus {
    let route_count = snap.routes.iter().filter(|r| r.live).count();
    let active = snap
        .routes
        .iter()
        .find(|r| r.send && r.live)
        .or_else(|| snap.routes.iter().find(|r| r.send))
        .or_else(|| snap.routes.iter().find(|r| r.live));

    let path = match active {
        Some(r) => match r.kind {
            RouteKind::Pipe => GateLinkPath::LocalPipe,
            RouteKind::Relay => GateLinkPath::HubRelay,
            RouteKind::Quic => match r.peer_addr {
                Some(addr) => GateLinkPath::classify_direct_ip(addr.ip()),
                None => GateLinkPath::P2pDirect,
            },
        },
        None => match snap.send_route {
            Some(RouteKind::Pipe) => GateLinkPath::LocalPipe,
            Some(RouteKind::Relay) => GateLinkPath::HubRelay,
            Some(RouteKind::Quic) => GateLinkPath::P2pDirect,
            None => GateLinkPath::Connecting,
        },
    };

    let srtt_ms = active
        .and_then(|r| r.srtt)
        .or_else(|| snap.routes.iter().filter(|r| r.live).filter_map(|r| r.srtt).min())
        .map(|d| u32::try_from(d.as_millis()).unwrap_or(u32::MAX));

    let has_direct_backup = snap.routes.iter().any(|r| r.live && !r.send && matches!(r.kind, RouteKind::Quic | RouteKind::Pipe));
    let has_relay_backup = snap.routes.iter().any(|r| r.live && !r.send && r.kind == RouteKind::Relay);

    GatePeerLinkStatus { peer_cid: snap.peer.clone(), path, hops: path.hops(), srtt_ms, route_count, has_direct_backup, has_relay_backup }
}

fn status_rank(st: &GatePeerLinkStatus) -> (u8, usize, u8) {
    let active_score = u8::from(st.path != GateLinkPath::Connecting);
    let path_pref = match st.path {
        GateLinkPath::LocalPipe => 4,
        GateLinkPath::LanDirect => 3,
        GateLinkPath::P2pDirect => 2,
        GateLinkPath::HubRelay => 1,
        GateLinkPath::Connecting => 0,
    };
    (active_score, st.route_count, path_pref)
}

pub(crate) fn peer_link_status_from_snapshots(snaps: &[SessSnapshot], peer_cid: &str) -> Option<GatePeerLinkStatus> {
    snaps.iter().filter(|s| s.peer == peer_cid).map(summarize_sess_snapshot).max_by_key(status_rank)
}

pub(crate) fn peer_link_statuses_from_snapshots(snaps: &[SessSnapshot]) -> Vec<GatePeerLinkStatus> {
    let mut best: BTreeMap<String, GatePeerLinkStatus> = BTreeMap::new();
    for s in snaps {
        let cand = summarize_sess_snapshot(s);
        let replace = best.get(&cand.peer_cid).is_none_or(|cur| status_rank(&cand) > status_rank(cur));
        if replace {
            best.insert(cand.peer_cid.clone(), cand);
        }
    }
    best.into_values().collect()
}

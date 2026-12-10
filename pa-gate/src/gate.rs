//! 网关本体：[`Gate`]（一张网一个，独占 `LinkHost`，单轨绑定零私钥 [`pa_e2e::SharedRoster`]）与
//! [`GateNode`]（一个本地身份一个，独占 `LinkNode`）。

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pa_proto::id::{Fpr, Kind, NetGenesis};
use tokio::sync::watch;

use crate::channel::{GateChannel, GateRequest};
use crate::error::GateError;
use crate::idem::{IdemDecision, IdemTable, parse_open_params};
use crate::link::{
    GateConnPolicy, GatedRoster, LocalIndex, PolicyStore, hub_meta_from_link, map_dial, map_link, peer_link_status_from_snapshots,
    peer_link_statuses_from_snapshots,
};
use crate::policy::{GatePeer, PolicyCtx, PolicyDir, PolicyTable};
use crate::runtime::{GateInner, NodeEntry, monitor_loop, reset_reason_for};
use crate::service::ServiceId;
use crate::types::{GateConfig, GateHandler, GateHubMeta, GateIdentity, GateOptions, GatePeerLinkStatus, GateSignaling};

/// 底层 Link 线上协议版本号（供平滑升级前核验协议代际，绝不暴露 `pa_link` 类型）。
pub const fn link_protocol_version() -> u32 {
    pa_link::consts::LINK_PROTOCOL_VERSION
}

/// 一张网（一个 genesis）的网关：独占这张网的 `LinkHost`（per-net `LinkHost`）。
#[derive(Clone)]
pub struct Gate {
    inner: Arc<GateInner>,
}

impl std::fmt::Debug for Gate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Gate").field("net", &self.inner.net).finish_non_exhaustive()
    }
}

impl Gate {
    /// 共享名册入口（默认安全选项）：见 [`Gate::from_shared_roster`]。
    pub fn new_shared(shared: Arc<pa_e2e::SharedRoster>, table: PolicyTable, cfg: GateConfig) -> Result<Gate, GateError> {
        Gate::from_shared_roster(shared, table, cfg, GateOptions::default())
    }

    /// 共享名册入口：包裹按 `NetGenesis` 共享、零私钥的 [`pa_e2e::SharedRoster`] 建网关（要在 tokio 运行时里调）。
    ///
    /// 调用方继续持有同一个 `Arc<SharedRoster>`，把 Hub 推来的名册条目、`welcome`、连接事件与定时器喂给它（热追平）；
    /// 网关每秒（及每次变化）从共享名册读状态与成员，新增/吊销即时生效，`Frozen` / `Behind` / `HomeUnreachable` 照常 fail-closed。
    /// 本地身份用 [`GateIdentity::from_member`] 构造后经 [`Gate::add_node`] 挂载。
    pub fn from_shared_roster(
        shared: Arc<pa_e2e::SharedRoster>,
        table: PolicyTable,
        cfg: GateConfig,
        opts: GateOptions,
    ) -> Result<Gate, GateError> {
        let e2e = crate::bridge::roster::E2eRoster::from_shared(shared.clone()).map_err(GateError::Transport)?;
        let roster: Arc<dyn pa_link::Roster> = e2e;
        Gate::assemble(roster, Some(shared), table, cfg, opts)
    }

    #[cfg(test)]
    pub(crate) fn build(roster: Arc<dyn pa_link::Roster>, table: PolicyTable, cfg: GateConfig) -> Result<Gate, GateError> {
        Gate::build_with_options(roster, table, cfg, GateOptions::default())
    }

    #[cfg(test)]
    pub(crate) fn build_with_options(
        raw_roster: Arc<dyn pa_link::Roster>,
        table: PolicyTable,
        cfg: GateConfig,
        opts: GateOptions,
    ) -> Result<Gate, GateError> {
        Gate::assemble(raw_roster, None, table, cfg, opts)
    }

    fn assemble(
        raw_roster: Arc<dyn pa_link::Roster>,
        shared: Option<Arc<pa_e2e::SharedRoster>>,
        table: PolicyTable,
        cfg: GateConfig,
        opts: GateOptions,
    ) -> Result<Gate, GateError> {
        let net = NetGenesis(raw_roster.genesis());
        let policy = PolicyStore::new(table);
        let locals = LocalIndex::new();
        let gated = GatedRoster::new(
            net,
            raw_roster.clone(),
            locals.clone(),
            policy.clone(),
            opts.persons.clone(),
            opts.tickets.clone(),
            opts.clock.clone(),
        );
        let gated_dyn: Arc<dyn pa_link::Roster> = gated.clone();
        let conn_policy =
            GateConnPolicy::new(net, policy.clone(), locals.clone(), opts.persons.clone(), opts.tickets.clone(), opts.clock.clone());
        let mut direct = pa_link::direct::rt::DirectCfg {
            stun_servers: opts.stun_servers.clone(),
            corp_if_allowlist: opts.corp_if_allowlist.clone(),
            portmap: pa_link::direct::portmap::PortmapCfg { enabled: opts.portmap_enabled, ..Default::default() },
            ..Default::default()
        };
        if let Some(excluded) = &opts.excluded_ifaces {
            direct.excluded_ifaces = excluded.clone();
        }
        let hc = pa_link::HostConfig {
            quic_bind: cfg.quic_bind,
            bind_if: cfg.bind_if,
            direct_enabled: cfg.direct_enabled,
            direct,
            policy: Some(Arc::new(conn_policy)),
            ..pa_link::HostConfig::default()
        };
        let host =
            pa_link::LinkHost::new(gated_dyn, Arc::new(pa_link::SystemClock), hc).map_err(|e| GateError::Transport(e.to_string()))?;
        let idem = IdemTable::new(opts.idem, opts.clock.clone());
        let (recheck_tx, recheck_rx) = watch::channel(0u64);
        let roster_rx = raw_roster.changes();
        let person_rx = opts.persons.changes();
        let ticket_rx = opts.tickets.changes();
        let inner = Arc::new(GateInner {
            net,
            policy,
            locals,
            persons: opts.persons,
            tickets: opts.tickets,
            clock: opts.clock,
            idem,
            derived_limits: opts.derived_limits,
            tcp_allowlist: Arc::new(opts.tcp_allowlist),
            behind_grace: opts.behind_grace,
            raw_roster,
            shared,
            gated,
            host,
            nodes: Mutex::new(HashMap::new()),
            active: Mutex::new(HashMap::new()),
            recheck_tx,
            closed: AtomicBool::new(false),
        });
        if tokio::runtime::Handle::try_current().is_ok() {
            tokio::spawn(monitor_loop(Arc::downgrade(&inner), roster_rx, recheck_rx, person_rx, ticket_rx));
        }
        Ok(Gate { inner })
    }

    /// 这个网关管的网。
    pub fn net(&self) -> NetGenesis {
        self.inner.net
    }

    /// 底层 Link 线上协议版本号。
    pub const fn link_protocol_version() -> u32 {
        link_protocol_version()
    }

    /// 网关持有的幂等去重表（供诊断或测试检查）。
    pub fn idempotency(&self) -> Arc<IdemTable> {
        self.inner.idem.clone()
    }

    /// 当前活跃通道总数（锁中毒时返回 `None`）。
    pub fn active_channel_count(&self) -> Option<usize> {
        self.inner.active.lock().ok().map(|a| a.len())
    }

    /// 收紧策略表（`docs/specs/gate-policy.md` §2 第 1 条、§5.2）：只允许删除/收窄策略行（若 `table` 包含不在现行表中的新行，拒绝并报 [`GateError::Denied`]）。
    /// 生效后立即触发活跃通道重判与 `GatedRoster` 刷新。
    pub fn tighten_policy(&self, table: PolicyTable) -> Result<(), GateError> {
        if self.inner.closed.load(Ordering::SeqCst) {
            return Err(GateError::Closed);
        }
        {
            let mut cur = self.inner.policy.write()?;
            if !table.is_tightening_of(&cur) {
                return Err(GateError::Denied);
            }
            *cur = table;
        }
        self.trigger_recheck();
        Ok(())
    }

    /// 替换策略表（用于产品层经带外确认后的策略放宽或完整配置重载，`docs/specs/gate-policy.md` §2 第 1 条），并立即重判活跃通道。
    pub fn update_policy(&self, table: PolicyTable) -> Result<(), GateError> {
        if self.inner.closed.load(Ordering::SeqCst) {
            return Err(GateError::Closed);
        }
        {
            let mut cur = self.inner.policy.write()?;
            *cur = table;
        }
        self.trigger_recheck();
        Ok(())
    }

    /// 显式触发一次活跃通道重判与连接级名册变化通知（例如外部票据撤销或策略更新后）。
    pub fn trigger_recheck(&self) {
        self.inner.gated.bump_changes();
        self.inner.bump_recheck();
        let mut behind = None;
        let _ = self.inner.recheck_active(&mut behind, self.inner.clock.now(), self.inner.clock.wall_ms());
    }

    /// 加一个本地身份，接一组 Hub（每台一个 [`GateSignaling`]，主 Hub 在前；空 = 只走本机管道）。
    ///
    /// 和名册核对（不过的一律 [`GateError::Denied`]）：cid 在册未吊销、种类能建 Link（`Kind::Web` 硬拒）且和身份报的一致、
    /// 身份密钥的 FPR 就是名册里这个成员的 FPR；共享名册网关只收 [`GateIdentity::from_member`] 绑在同一个
    /// `SharedRoster`（`Arc::ptr_eq`）上的会话。同时写入自维护 `LocalIndex` 供热路径查本地身份，绝不反锁名册。
    pub fn add_node(&self, identity: GateIdentity, hubs: Vec<GateSignaling>) -> Result<GateNode, GateError> {
        if self.inner.is_security_poisoned() {
            return Err(GateError::Closed);
        }
        // 身份会话绑在另一个 SharedRoster 上（哪怕同一张网）就拒收：两边的吊销、分叉、高水位和停摆状态各走各的，
        // 本网关看到的名册替这个身份做不了主。
        if let (Some(gate), Some(own)) = (&self.inner.shared, &identity.shared)
            && !Arc::ptr_eq(gate, own)
        {
            tracing::warn!(cid = %identity.cid(), fpr = %identity.fpr.short(), "pa-gate: member session is bound to a different SharedRoster than this gate, refusing add_node");
            return Err(GateError::Denied);
        }
        let m = self.inner.raw_roster.member(identity.cid()).ok_or(GateError::Denied)?;
        if !m.kind.can_link() || m.kind != identity.inner.kind() || m.fpr != identity.fpr {
            return Err(GateError::Denied);
        }
        let mut nodes = self.inner.nodes()?;
        if self.inner.closed.load(Ordering::SeqCst) {
            return Err(GateError::Closed);
        }
        // 在触碰 LocalIndex 或 LinkHost 之前先判重复身份（含 fpr 或 cid 冲突），绝不覆写或误删已存活节点索引。
        if nodes.contains_key(&m.fpr) || nodes.values().any(|e| e.node.cid() == m.cid) {
            return Err(GateError::Transport(format!("duplicate local identity {}", m.cid)));
        }
        if !self.inner.locals.insert_unique(m.cid.clone(), m.fpr, m.kind)? {
            return Err(GateError::Transport(format!("duplicate local identity {}", m.cid)));
        }
        let sigs = hubs.into_iter().map(|h| h.inner).collect();
        let node = match self.inner.host.add_node_hubs(identity.inner, sigs) {
            Ok(n) => n,
            Err(e) => {
                self.inner.locals.remove_exact(&m.cid, &m.fpr);
                return Err(map_link(e));
            }
        };
        let node_closed = Arc::new(AtomicBool::new(false));
        nodes.insert(m.fpr, NodeEntry { node: node.clone(), kind: m.kind, closed: node_closed.clone() });
        drop(nodes);
        self.inner.gated.bump_changes();
        Ok(GateNode { inner: node, gate: self.inner.clone(), local: m.fpr, kind: m.kind, closed: node_closed })
    }

    /// 以本地身份 `local_identity` 向 `peer`（cid）开 `service`（显式带本地身份，没有默认值，`docs/specs/gate-policy.md` §3.1）。
    /// 严格按「① 策略 → ② 名册新鲜度 → ③ 参数/幂等格式校验 → 拨号 → 拨号后全量同步复核」顺序执行：策略层一切不过统一 [`GateError::Denied`]（防枚举）。
    pub async fn open(&self, local_identity: &Fpr, peer: &str, service: &ServiceId, params: &[u8]) -> Result<GateChannel, GateError> {
        let g = &self.inner;
        if g.closed.load(Ordering::SeqCst) || g.is_security_poisoned() {
            return Err(GateError::Closed);
        }
        let NodeEntry { node, kind, closed: node_closed } = g.nodes()?.get(local_identity).cloned().ok_or(GateError::Denied)?;
        if node_closed.load(Ordering::SeqCst) {
            return Err(GateError::Closed);
        }
        let m = g.raw_roster.member(peer).ok_or(GateError::Denied)?;
        let gp = GatePeer { cid: m.cid, fpr: m.fpr, kind: m.kind };
        let parsed = parse_open_params(params);
        let raw_ticket = parsed.as_ref().ok().and_then(|pm| pm.ticket.clone());
        // ① 策略 → ② 名册新鲜度（拨号前同步核验）
        let _ =
            g.verify_live_open(Some(&node_closed), *local_identity, kind, PolicyDir::Outbound, service, &gp, None, raw_ticket.as_deref())?;
        // ③ 出站参数 / 幂等结构校验
        let meta = parsed.map_err(|e| GateError::Transport(e.to_string()))?;
        if g.idem.config().require_on_side_effect && service.is_side_effect() && meta.idem.is_none() {
            return Err(GateError::Transport("idempotency token required for side-effect service".into()));
        }
        let ch = node.dial(peer, service.as_str(), params).await.map_err(|e| map_dial(e, g.roster_state()))?;
        // 拨号完成瞬间全量同步复核（含 ch.peer().fpr / kind 防 cid 复用、策略收紧、改人、票撤、吊销与新鲜度）
        let fresh_ticket = match g.verify_live_open(
            Some(&node_closed),
            *local_identity,
            kind,
            PolicyDir::Outbound,
            service,
            &gp,
            Some(ch.peer()),
            raw_ticket.as_deref(),
        ) {
            Ok(t) => t,
            Err(e) => {
                let _ = ch.reset(reset_reason_for(&e));
                return Err(e);
            }
        };
        g.register_channel(ch, *local_identity, kind, PolicyDir::Outbound, service.clone(), gp, fresh_ticket, raw_ticket)
    }

    /// 关掉网关：所有活跃通道及其派生会话立即关闭、所有本地身份一起关（最多等 2 秒），之后的 `open` / `add_node` 报 [`GateError::Closed`]。
    pub async fn close(&self) {
        self.inner.closed.store(true, Ordering::SeqCst);
        self.inner.bump_recheck();
        self.inner.close_channels_where(|_| true, "gate_closed");
        if let Ok(mut nodes) = self.inner.nodes.lock() {
            nodes.clear();
        }
        self.inner.locals.clear_cleanup();
        self.inner.host.close().await;
    }

    /// 平滑升级排空：以升级原因关闭所有活跃通道及其派生会话，并在 `timeout` 内优雅排空底层会话与后台任务；
    /// 排空开始后新的 `open` / `add_node` 一律报 [`GateError::Closed`]。
    pub async fn prepare_upgrade_drain(&self, timeout: Duration) {
        self.inner.prepare_upgrade_drain(timeout).await;
    }

    #[cfg(test)]
    pub(crate) fn poison_nodes_for_test(&self) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = self.inner.nodes.lock();
            panic!("inject gate nodes lock poison");
        }));
    }

    #[cfg(test)]
    pub(crate) fn poison_policy_for_test(&self) {
        self.inner.policy.poison_for_test();
    }

    #[cfg(test)]
    pub(crate) fn poison_locals_for_test(&self) {
        self.inner.locals.poison_for_test();
    }

    #[cfg(test)]
    pub(crate) fn poison_active_for_test(&self) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = self.inner.active.lock();
            panic!("inject gate active channels lock poison");
        }));
    }
}

/// 网关里的一个本地身份。
#[derive(Clone)]
pub struct GateNode {
    inner: pa_link::LinkNode,
    gate: Arc<GateInner>,
    local: Fpr,
    kind: Kind,
    /// 这个本地身份 [`GateNode::close`] 过了（所有克隆共享）。
    closed: Arc<AtomicBool>,
}

impl std::fmt::Debug for GateNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GateNode").field("cid", &self.cid()).field("local", &self.local).finish_non_exhaustive()
    }
}

impl GateNode {
    pub fn cid(&self) -> &str {
        self.inner.cid()
    }

    /// 本地身份的 FPR（策略键里的 `local_identity`）。
    pub fn local_identity(&self) -> Fpr {
        self.local
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst) || self.gate.closed.load(Ordering::SeqCst) || self.gate.is_security_poisoned()
    }

    /// 注册服务。这个本地身份在这张网上没有这个服务的**入站**策略行的，报 [`GateError::Denied`]（`docs/specs/gate-policy.md` §2 第 3 条默认拒；出站行不算）；
    /// 关了的报 [`GateError::Closed`]。
    ///
    /// 对方开过来时严格按「① 策略（不通过回 `denied`；接上 `ConnPolicy::allow_service` 后由 `pa-link` 直接回 `nosvc`）
    /// → ② 名册新鲜度（不通过回 `stale`）→ ③ 幂等去重（重复回 `dup`、在途/满额回 `busy`、过期/冷启动回 `stale`、内容哈希冲突回
    /// `idem_conflict`）」顺序判定，不通过的一律不进处理函数。
    pub fn serve(&self, service: ServiceId, handler: GateHandler) -> Result<(), GateError> {
        if self.is_closed() {
            return Err(GateError::Closed);
        }
        let g = self.gate.clone();
        {
            let Some(table) = g.policy.read() else { return Err(GateError::Closed) };
            if !table.has_inbound(&g.net, &self.local, &service) {
                return Err(GateError::Denied);
            }
        }
        let (local, kind) = (self.local, self.kind);
        let svc = service.clone();
        let link_node = self.inner.clone();
        let node_closed = self.closed.clone();
        self.inner
            .handle(service.as_str(), move |req: pa_link::OpenRequest| {
                let (g, handler, svc, link_node, node_closed) =
                    (g.clone(), handler.clone(), svc.clone(), link_node.clone(), node_closed.clone());
                async move {
                    if node_closed.load(Ordering::SeqCst) || g.closed.load(Ordering::SeqCst) || g.is_security_poisoned() {
                        let _ = req.reject("denied");
                        return;
                    }
                    let p = req.peer();
                    if p.fpr == local {
                        let _ = req.reject("denied");
                        return;
                    }
                    let parsed = parse_open_params(req.params());
                    let raw_ticket = parsed.as_ref().ok().and_then(|pm| pm.ticket.as_deref());
                    let (peer_person, ticket) = g.resolve_person_and_ticket(local, p.fpr, PolicyDir::Inbound, &svc, raw_ticket);
                    let peer = GatePeer { cid: p.cid, fpr: p.fpr, kind: p.kind };
                    let ctx = PolicyCtx::new(p.net, local, kind, PolicyDir::Inbound, svc.clone(), peer, peer_person);

                    // ① 策略 → ② 名册新鲜度（严格先后：策略不通过绝不暴露名册状态或幂等状态）
                    let decide_res = match g.policy.read() {
                        Some(table) => table.decide(&ctx, g.roster_state()),
                        None => Err(GateError::Denied),
                    };
                    if let Err(e) = decide_res {
                        let why = if e == GateError::Denied { "denied" } else { "stale" };
                        let _ = req.reject(why);
                        return;
                    }

                    // ③ 幂等校验与去重（docs/specs/gate-policy.md §6）
                    let meta = match parsed {
                        Ok(m) => m,
                        Err(_) => {
                            let _ = req.reject("idem_invalid");
                            return;
                        }
                    };
                    let idem_handle = match meta.idem {
                        Some(token) => {
                            let off_ms = session_off_ms(&link_node, &ctx.peer.fpr);
                            match g.idem.check_and_begin(p.net, local, ctx.peer.fpr, svc.clone(), token, off_ms) {
                                IdemDecision::Proceed(h) => Some(h),
                                IdemDecision::Duplicate { summary } => {
                                    let why = if summary.is_empty() { "dup".to_owned() } else { format!("dup:{summary}") };
                                    let _ = req.reject(&why);
                                    return;
                                }
                                IdemDecision::Busy | IdemDecision::QuotaExceeded => {
                                    let _ = req.reject("busy");
                                    return;
                                }
                                IdemDecision::Stale | IdemDecision::Poisoned => {
                                    let _ = req.reject("stale");
                                    return;
                                }
                                IdemDecision::Conflict => {
                                    let _ = req.reject("idem_conflict");
                                    return;
                                }
                            }
                        }
                        None => {
                            if g.idem.config().require_on_side_effect && svc.is_side_effect() {
                                let _ = req.reject("idem_required");
                                return;
                            }
                            None
                        }
                    };

                    let greq = GateRequest {
                        inner: req,
                        gate: g,
                        node_closed,
                        local,
                        local_kind: kind,
                        service: ctx.service,
                        peer: ctx.peer,
                        idem: idem_handle,
                        ticket,
                        raw_ticket: meta.ticket,
                    };
                    (handler.f)(greq).await;
                }
            })
            .map_err(map_link)
    }

    /// 再接一台 Hub。
    pub fn add_hub(&self, hub: GateSignaling) -> Result<(), GateError> {
        if self.is_closed() {
            return Err(GateError::Closed);
        }
        self.inner.add_hub(hub.inner).map_err(map_link)
    }

    /// 摘掉一台 Hub，摘到了返回 `true`。
    pub fn remove_hub(&self, hub_id: &str) -> bool {
        self.inner.remove_hub(hub_id)
    }

    /// 接着的 Hub（主 Hub 在前）。
    pub fn hubs(&self) -> Vec<GateHubMeta> {
        self.inner.hubs().into_iter().map(hub_meta_from_link).collect()
    }

    /// 查询单个对端的脱敏当前连接方式与延迟（绝不暴露原始对端 IP；节点已关或无活跃会话返回 `None`）。
    pub fn peer_link_status(&self, peer_cid: &str) -> Option<GatePeerLinkStatus> {
        if self.is_closed() {
            return None;
        }
        let snaps = self.inner.snapshot();
        peer_link_status_from_snapshots(&snaps, peer_cid)
    }

    /// 列出本节点全部已建链对端的脱敏连接方式与延迟（按 `peer_cid` 稳定排序，绝不暴露原始对端 IP）。
    pub fn peer_link_statuses(&self) -> Vec<GatePeerLinkStatus> {
        if self.is_closed() {
            return Vec::new();
        }
        let snaps = self.inner.snapshot();
        peer_link_statuses_from_snapshots(&snaps)
    }

    /// 同步从网关与底层 `LinkHost` 立即摘除本节点（供同步挂载路径出错回滚使用）：
    /// 立即清理本地索引与通道，同步推进 `LinkNode::close` 首拍完成 `begin_close` 注销，并在存在 Tokio 运行时时后台收尾信号协程。
    pub fn detach(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.gate.close_channels_where(|e| e.local_identity == self.local, "node_closed");
        if let Ok(mut nodes) = self.gate.nodes.lock() {
            nodes.remove(&self.local);
        }
        self.gate.locals.remove_by_fpr(&self.local);
        self.gate.gated.bump_changes();
        let inner = self.inner.clone();
        let mut close_fut = Box::pin(async move {
            inner.close().await;
        });
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        if close_fut.as_mut().poll(&mut cx).is_pending()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            handle.spawn(close_fut);
        }
    }

    /// 关掉这个本地身份（最多等 2 秒）：其下全部活跃通道与派生会话立即关闭，之后网关不再用它开流。
    pub async fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.gate.close_channels_where(|e| e.local_identity == self.local, "node_closed");
        if let Ok(mut nodes) = self.gate.nodes.lock() {
            nodes.remove(&self.local);
        }
        self.gate.locals.remove_by_fpr(&self.local);
        self.gate.gated.bump_changes();
        self.inner.close().await;
    }

    /// 平滑升级排空单个本地身份：以升级原因关闭其下全部活跃通道与派生会话、从网关摘除该身份，
    /// 并在 `timeout` 内优雅排空底层节点会话与后台任务。
    pub async fn prepare_upgrade_drain(&self, timeout: Duration) {
        self.closed.store(true, Ordering::SeqCst);
        self.gate.close_channels_where(|e| e.local_identity == self.local, pa_link::consts::BYE_REASON_UPGRADE);
        if let Ok(mut nodes) = self.gate.nodes.lock() {
            nodes.remove(&self.local);
        }
        self.gate.locals.remove_by_fpr(&self.local);
        self.gate.gated.bump_changes();
        self.inner.prepare_upgrade_drain(timeout).await;
    }
}

/// 从 `LinkNode` 的活跃会话列表中提取与对端 `peer_fpr` 关联的时钟偏差 `off_ms`。
/// 多条活跃会话并存时取 `.min()`（与 `pa-link` `OffEstimator` 最小单程延迟样本口径一致），
/// 避免仅因 1ms 网络抖动丢弃样本回退 `None` 触发钟快对端重放窗。
fn session_off_ms(node: &pa_link::LinkNode, peer_fpr: &Fpr) -> Option<i64> {
    node.sessions().into_iter().filter(|s| s.peer.fpr == *peer_fpr && !s.closing).filter_map(|s| s.off_ms).min()
}

//! 守护进程成员运行时：连接 Hub、挂接共享名册与 `pa-gate`、执行 STUN 解析与本地服务复用。

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pa_client::Token;
use pa_e2e::{HubRecord, MemberConfig, MemberSession, SharedRoster, SharedRosterConfig};
use pa_gate::{
    Gate, GateChannel, GateConfig, GateError, GateHandler, GateHubZone, GateIdentity, GateLinkPath, GateNode, GateOptions,
    GatePeerLinkStatus, GateRequest, PersonDirectory, ServiceId, StunListIntent,
};
use pa_proto::cli_meta::CliMeta;
use pa_proto::hub::hub_zone_or_unknown;
use pa_proto::id::{Fpr, Kind, NetGenesis, RosterState};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{broadcast, oneshot};
use tokio::task::JoinHandle;

use crate::config::{HubConfig, PameshConfig, resolve_effective_stun_specs};
use crate::daemon::events::{API_VERSION, DaemonEvent, DaemonEventBus};
use crate::daemon::hub_link::{HubConnection, HubLinkConfig, HubStatusSnapshot};
use crate::daemon::live_roster::{DeferredMountFn, LiveRoster, initial_sync, spawn_pump, sync_persons_from_roster};
use crate::daemon::policy::{
    ServiceRuntimePolicy, build_policy_table, build_service_policies, parse_app_service_id, ping_service_id, validate_service_name,
};
use crate::error::{PameshError, PameshResult};
use crate::mgmt::fs_io::{load_token_file, read_pinned_genesis, verify_existing_dir_permissions, verify_identity_file_0600};
use crate::mgmt::hub_io::resolve_hub_token;
use crate::mgmt::meta::{is_loopback_ws_url, is_placeholder_addr, load_meta, parse_spki_pins, resolve_roster_conv};
use crate::paths::expand_tilde;

const PING_FRAME_LEN: usize = 16;
const PING_MAGIC: u64 = 0x706d_7368_7069_6e67;

/// 成员运行时状态快照（用于 UDS `status`）。
#[derive(Clone, Debug, Serialize)]
pub struct MemberStatusView {
    pub net_id: String,
    pub roster_conv: String,
    pub cid: String,
    pub fpr: String,
    pub fpr_hex: String,
    pub kind: String,
    pub protocol_version: u32,
    pub roster_state: String,
    pub mounted: bool,
    pub frozen: Option<String>,
    pub head_n: Option<u32>,
    pub active_channels: Option<usize>,
    pub hubs: Vec<HubStatusSnapshot>,
}

/// 合并名册成员、Hub 在线视图与链路路由状态后的脱敏对端视图（绝不暴露原始 IP）。
#[derive(Clone, Debug, Serialize)]
pub struct PeerView {
    pub cid: String,
    pub fpr_short: String,
    pub kind: String,
    pub person: Option<String>,
    pub online_hubs: Vec<String>,
    pub link_path: Option<String>,
    pub hops: Option<u8>,
    pub srtt_ms: Option<u32>,
    pub route_count: usize,
    pub has_direct_backup: bool,
    pub has_relay_backup: bool,
}

/// `pamesh ping` 参数。
#[derive(Clone, Debug)]
pub struct PingRunOpts {
    pub count: u64,
    pub interval: Duration,
    pub until_direct: bool,
    pub timeout: Duration,
}

type ServeWaiterQueue = VecDeque<(u64, oneshot::Sender<GateRequest>)>;

/// 当客户端等待入站请求却提前断开或取消时，清理自身留下的 waiter。
pub struct ServeGuard {
    service: String,
    id: u64,
    waiters: Arc<Mutex<HashMap<String, ServeWaiterQueue>>>,
}

impl Drop for ServeGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.waiters.lock()
            && let Some(q) = map.get_mut(&self.service)
        {
            q.retain(|(wid, _)| *wid != self.id);
            if q.is_empty() {
                map.remove(&self.service);
            }
        }
    }
}

/// 节点成员守护运行时：持有一张网的 `SharedRoster`、`MemberSession`、`Gate` 与各 Hub 长连接。
pub struct MemberRuntime {
    net: NetGenesis,
    local_cid: String,
    local_fpr: Fpr,
    local_kind: Kind,
    roster_conv: String,
    gate: Gate,
    gate_node: Arc<Mutex<Option<GateNode>>>,
    live: Arc<LiveRoster>,
    member: Arc<MemberSession>,
    hubs: Vec<Arc<HubConnection>>,
    pump: Mutex<Option<JoinHandle<()>>>,
    service_policies: HashMap<String, ServiceRuntimePolicy>,
    event_bus: DaemonEventBus,
    serve_waiters: Arc<Mutex<HashMap<String, ServeWaiterQueue>>>,
    registered_services: Mutex<HashSet<String>>,
    next_waiter_id: Mutex<u64>,
}

/// 按 STUN 解析链为守护进程选出实际 `pa-gate` 要问的 STUN 服务器地址。
///
/// 规则：
/// - `direct_enabled == false`：返回空（不问 STUN）；
/// - 非隧道/非 overlay（未设 `disable_stun` 且地址非纯回环/占位域）名册 Hub 的 `stun` 作为第一级，与配置并集；
/// - 调用 `pa-gate` 时带上从用户原始 `[link].stun` 判定的意图：用户留空走默认意图，即使拼出非空有效列表，
///   名册 DNS 解析超时或空结果仍回落到内置默认兜底；显式非空配置走显式意图，禁止公共回退；`none` 直接禁用。
pub async fn resolve_daemon_stun_servers(cfg: &PameshConfig, roster_hubs: &[HubRecord]) -> Vec<SocketAddr> {
    if !cfg.link.direct_enabled {
        return Vec::new();
    }
    let intent = StunListIntent::from_specs(&cfg.link.stun);
    let cfg_by_id: HashMap<&str, &HubConfig> = cfg.hub.iter().map(|h| (h.id.as_str(), h)).collect();
    let mut roster_stuns = Vec::new();
    for hr in roster_hubs {
        let skip = if let Some(hc) = cfg_by_id.get(hr.hub_id.as_str()) {
            hc.disable_stun || (!hc.route.is_empty() && hc.route.iter().all(|r| is_loopback_ws_url(&r.url)))
        } else {
            !hr.addrs.is_empty() && hr.addrs.iter().all(|a| is_placeholder_addr(a))
        };
        if skip {
            continue;
        }
        roster_stuns.extend(hr.stun.iter().cloned());
    }
    let specs = resolve_effective_stun_specs(&roster_stuns, &cfg.link.stun);
    pa_gate::resolve_stun_servers_for_intent(&specs, intent).await
}

impl MemberRuntime {
    /// 按配置启动成员运行时、连接 Hub、同步名册并准备 `pa-gate` 网关。
    pub async fn start(cfg: &PameshConfig) -> PameshResult<Arc<Self>> {
        let id_dir = cfg.resolved_identity_dir()?;
        let _ = verify_existing_dir_permissions(&id_dir)?;
        verify_identity_file_0600(&id_dir)?;

        let meta = load_meta(&id_dir)?;
        let pinned_gen = read_pinned_genesis(&id_dir)?
            .ok_or_else(|| PameshError::Daemon(format!("目录 {} 尚未完成配对或初始化，无法启动成员守护", id_dir.display())))?;
        let par2 = meta.as_ref().is_none_or(|m| m.par2);
        let roster_conv = resolve_roster_conv(None, None, meta.as_ref(), Some(pinned_gen), !par2)?;

        let shared_cfg = SharedRosterConfig { roster_conv: roster_conv.clone(), enable_m2_ops: true, ..SharedRosterConfig::default() };
        let (shared, member) = SharedRoster::open_single_dir(&id_dir, shared_cfg, MemberConfig::default())?;
        let net = shared.genesis();
        let local_cid = member.identity().cid().to_owned();
        let local_fpr = member.identity().fpr();
        let local_kind = parse_runtime_kind(meta.as_ref(), &shared, &local_fpr)?;
        // 服务策略只依赖本地身份和配置，在连 Hub 之前构造：违反安全公理的配置在任何网络动作之前就报错退出。
        let service_policies = build_service_policies(&cfg.service)?;
        let policy = build_policy_table(net, local_fpr, local_kind, &cfg.service)?;

        let endpoints = collect_hub_endpoints(cfg, meta.as_ref())?;
        if endpoints.is_empty() {
            return Err(PameshError::Daemon("未配置任何 [[hub]] 路由且本地 cli-meta.json 无可用 Hub URL".into()));
        }
        let primary_idx = select_primary_hub_index(&endpoints, meta.as_ref(), &shared);

        let event_bus = DaemonEventBus::new();
        let mut hubs = Vec::with_capacity(endpoints.len());
        let mut signalings = Vec::with_capacity(endpoints.len());
        for (idx, ep) in endpoints.iter().enumerate() {
            let bus_for_hub = event_bus.clone();
            let conn = Arc::new(HubConnection::connect(HubLinkConfig {
                hub_id: ep.hub_id.clone(),
                zone: ep.zone,
                cid: local_cid.clone(),
                kind: local_kind.as_str().to_owned(),
                urls: ep.urls.clone(),
                token: ep.token.clone(),
                spki_pins: ep.spki_pins.clone(),
                state_path: Some(id_dir.join(format!("hub-{}.state.json", ep.hub_id))),
                subs: Vec::new(),
                replay: if idx == primary_idx { vec![roster_conv.clone()] } else { Vec::new() },
                on_change: Some(Arc::new(move |snap| {
                    bus_for_hub.emit(DaemonEvent::HubChanged {
                        hub_id: snap.hub_id.clone(),
                        connected: snap.connected,
                        active_path: snap.active_path.clone(),
                        last_event: snap.last_event.clone(),
                    });
                })),
            })?);
            signalings.push(conn.take_gate_signaling()?);
            hubs.push(conn);
        }

        let primary_hub = hubs[primary_idx].clone();
        let live = LiveRoster::new(shared.clone(), Some(primary_hub.clone()));
        primary_hub.attach_shared_roster(shared.clone())?;
        let mut pump_inbox = primary_hub.take_inbox()?;
        if primary_hub.wait_connected(Duration::from_secs(3)).await.is_ok() {
            initial_sync(&live, &member, &mut pump_inbox, Duration::from_secs(3)).await;
        }
        if let Some(why) = shared.frozen() {
            for h in &hubs {
                h.close().await;
            }
            return Err(PameshError::E2e(format!("名册已冻结（{why}），拒绝挂载成员运行时")));
        }

        let persons = Arc::new(PersonDirectory::new());
        sync_persons_from_roster(&shared, &persons);

        let roster_hubs = shared.with_roster(|r| r.hubs()).unwrap_or_default();
        let stun_servers = resolve_daemon_stun_servers(cfg, &roster_hubs).await;

        let quic_bind: Option<SocketAddr> = if cfg.link.direct_enabled {
            Some(
                cfg.link
                    .quic_bind
                    .parse()
                    .map_err(|e| PameshError::Config(format!("[link].quic_bind {:?} 无效：{e}", cfg.link.quic_bind)))?,
            )
        } else {
            None
        };
        let gate_cfg = GateConfig { quic_bind, bind_if: cfg.link.bind_if.clone(), direct_enabled: cfg.link.direct_enabled };
        let mut gate_opts = GateOptions::default()
            .with_persons(persons.clone())
            .with_stun_servers(stun_servers)
            .with_portmap_enabled(cfg.link.portmap_enabled)
            .with_corp_if_allowlist(cfg.link.corp_if_allowlist.clone());
        if !cfg.link.excluded_ifaces.is_empty() {
            gate_opts = gate_opts.with_excluded_ifaces(cfg.link.excluded_ifaces.clone());
        }

        let gate = Gate::from_shared_roster(shared.clone(), policy, gate_cfg, gate_opts)?;

        let rt = Arc::new(Self {
            net,
            local_cid,
            local_fpr,
            local_kind,
            roster_conv,
            gate,
            gate_node: Arc::new(Mutex::new(None)),
            live: live.clone(),
            member: member.clone(),
            hubs,
            pump: Mutex::new(None),
            service_policies,
            event_bus: event_bus.clone(),
            serve_waiters: Arc::new(Mutex::new(HashMap::new())),
            registered_services: Mutex::new(HashSet::new()),
            next_waiter_id: Mutex::new(1),
        });

        let deferred: Option<DeferredMountFn> = if live.effective_state() == RosterState::CaughtUp
            && shared.head().is_some()
            && verify_local_in_roster(&shared, &rt.local_fpr, &rt.local_cid, rt.local_kind)?
        {
            rt.mount_node(signalings)?;
            None
        } else {
            let rt_clone = rt.clone();
            Some(Box::new(move || {
                if verify_local_in_roster(rt_clone.live.shared(), &rt_clone.local_fpr, &rt_clone.local_cid, rt_clone.local_kind)
                    .unwrap_or(false)
                {
                    if let Err(e) = rt_clone.mount_node(signalings) {
                        tracing::error!(cid = %rt_clone.local_cid, err = %e, "deferred mount_node failed");
                    }
                } else {
                    tracing::error!(cid = %rt_clone.local_cid, "deferred mount rejected: identity invalid or revoked");
                }
            }))
        };

        let handle = spawn_pump(live, member, Some(persons), pump_inbox, deferred, Some(event_bus));
        if let Ok(mut g) = rt.pump.lock() {
            *g = Some(handle);
        }
        Ok(rt)
    }

    fn mount_node(&self, signalings: Vec<pa_gate::GateSignaling>) -> PameshResult<()> {
        let gate_id = GateIdentity::from_member(self.member.clone())?;
        let node = self.gate.add_node(gate_id, signalings)?;
        node.serve(ping_service_id(), GateHandler::new(handle_ping_request))?;
        {
            let mut g = self.gate_node.lock().map_err(|_| PameshError::LockPoisoned)?;
            *g = Some(node);
        }
        self.live.set_mounted(true);
        self.event_bus.emit(DaemonEvent::StateChanged {
            roster_state: format!("{:?}", self.live.effective_state()),
            mounted: true,
            head_n: self.live.shared().head().map(|h| h.n),
            frozen: self.live.shared().frozen(),
        });
        Ok(())
    }

    /// 返回成员运行时实时事件订阅流。
    pub fn subscribe_events(&self) -> broadcast::Receiver<DaemonEvent> {
        self.event_bus.subscribe()
    }

    /// 返回当前有效名册状态。
    pub fn effective_roster_state(&self) -> RosterState {
        self.live.effective_state()
    }

    /// 生成 `events` 订阅首帧（以及发生 `Lagged` 后的重同步全量快照）。
    pub fn events_snapshot_json(&self) -> PameshResult<Value> {
        let snap = self.status_snapshot()?;
        Ok(json!({
            "ok": true,
            "event": "snapshot",
            "api_version": API_VERSION,
            "net_id": snap.net_id,
            "mounted": snap.mounted,
            "roster_state": snap.roster_state,
            "head_n": snap.head_n,
            "frozen": snap.frozen,
            "hubs": snap.hubs,
        }))
    }

    /// 返回当前成员与全部 Hub 连接的只读状态摘要。
    pub fn status_snapshot(&self) -> PameshResult<MemberStatusView> {
        let shared = self.live.shared();
        let mounted = self.gate_node.lock().map_err(|_| PameshError::LockPoisoned)?.is_some();
        let mut hub_snaps = Vec::with_capacity(self.hubs.len());
        for h in &self.hubs {
            hub_snaps.push(h.snapshot()?);
        }
        Ok(MemberStatusView {
            net_id: self.net.net_id(),
            roster_conv: self.roster_conv.clone(),
            cid: self.local_cid.clone(),
            fpr: self.local_fpr.short(),
            fpr_hex: self.local_fpr.to_hex(),
            kind: self.local_kind.as_str().to_owned(),
            protocol_version: pa_gate::link_protocol_version(),
            roster_state: format!("{:?}", self.live.effective_state()),
            mounted,
            frozen: shared.frozen(),
            head_n: shared.head().map(|h| h.n),
            active_channels: self.gate.active_channel_count(),
            hubs: hub_snaps,
        })
    }

    /// 刷新 Hub `who` 并返回脱敏对端列表与当前路由分类（不含原始 IP）。
    pub async fn peers_snapshot(&self) -> PameshResult<Vec<PeerView>> {
        let mut online_map: HashMap<String, Vec<String>> = HashMap::new();
        for h in &self.hubs {
            if let Ok(list) = h.refresh_online_peers().await {
                for p in list {
                    online_map.entry(p.cid).or_default().push(h.hub_id().to_owned());
                }
            }
        }
        let link_map: HashMap<String, GatePeerLinkStatus> = {
            let guard = self.gate_node.lock().map_err(|_| PameshError::LockPoisoned)?;
            guard.as_ref().map(|n| n.peer_link_statuses().into_iter().map(|s| (s.peer_cid.clone(), s)).collect()).unwrap_or_default()
        };
        let peers = self.live.shared().with_roster(|r| {
            r.all()
                .filter(|m| !m.is_revoked() && m.fpr != self.local_fpr)
                .map(|m| {
                    let link = link_map.get(&m.member.cid);
                    PeerView {
                        cid: m.member.cid.clone(),
                        fpr_short: m.fpr.short(),
                        kind: m.member.kind.as_str().to_owned(),
                        person: r.member_owner(&m.fpr).map(str::to_owned),
                        online_hubs: online_map.remove(&m.member.cid).unwrap_or_default(),
                        link_path: link.map(|l| l.path.as_str().to_owned()),
                        hops: link.map(|l| l.hops),
                        srtt_ms: link.and_then(|l| l.srtt_ms),
                        route_count: link.map_or(0, |l| l.route_count),
                        has_direct_backup: link.is_some_and(|l| l.has_direct_backup),
                        has_relay_backup: link.is_some_and(|l| l.has_relay_backup),
                    }
                })
                .collect::<Vec<_>>()
        })?;
        Ok(peers)
    }

    /// 返回当前共享名册只读快照 JSON（绝不含私钥/恢复密钥）。
    pub fn roster_snapshot(&self) -> PameshResult<Value> {
        let state_label = format!("{:?}", self.live.effective_state());
        let val = self.live.shared().with_roster(|r| {
            let members: Vec<Value> = r
                .all()
                .map(|m| {
                    json!({
                        "cid": m.member.cid,
                        "kind": m.member.kind.as_str(),
                        "fpr_short": m.fpr.short(),
                        "active": !m.is_revoked(),
                        "added_at": m.added_at,
                        "revoked_at": m.revoked_at,
                        "person": r.member_owner(&m.fpr),
                    })
                })
                .collect();
            let hubs: Vec<Value> = r.hubs().into_iter().map(|h| json!({ "hub_id": h.hub_id, "addrs": h.addrs, "zone": h.zone })).collect();
            json!({
                "net_id": self.net.net_id(),
                "roster_conv": self.roster_conv,
                "roster_state": state_label,
                "head_n": r.head().map(|h| h.n),
                "members": members,
                "hubs": hubs,
            })
        })?;
        Ok(val)
    }

    /// 纯本地读取底层链路路由遥测（不发任何网络 `who` 查询）。
    pub fn link_status_snapshot(&self, peer: Option<&str>) -> PameshResult<Value> {
        let state = format!("{:?}", self.live.effective_state());
        let node_opt = {
            let guard = self.gate_node.lock().map_err(|_| PameshError::LockPoisoned)?;
            guard.clone()
        };
        let statuses: Vec<GatePeerLinkStatus> = match (node_opt.as_ref(), peer) {
            (None, _) => Vec::new(),
            (Some(node), Some(cid)) => node.peer_link_status(cid).into_iter().collect(),
            (Some(node), None) => node.peer_link_statuses(),
        };
        let links: Vec<Value> = statuses.iter().map(link_status_json).collect();
        Ok(json!({
            "ok": true,
            "roster_state": state,
            "links": links,
        }))
    }

    /// 读取单个对端的轻量链路遥测（供 UDS `open` 响应附带）。
    pub fn peer_link_json(&self, peer: &str) -> Option<Value> {
        let guard = self.gate_node.lock().ok()?;
        let st = guard.as_ref()?.peer_link_status(peer)?;
        Some(link_status_json(&st))
    }

    /// 判断某服务是否要求名册实时追平（内置动作类或配置 `class="action"` / `require_fresh_roster=true`）。
    pub fn requires_fresh_roster(&self, sid: &ServiceId) -> bool {
        sid.is_action() || self.service_policies.get(sid.as_str()).is_some_and(|p| p.require_fresh_roster)
    }

    /// 校验当前名册是否处于 `CaughtUp`，否则按失联或陈旧返回结构化 `GateError`。
    pub fn check_fresh_roster(&self) -> PameshResult<()> {
        match self.live.effective_state() {
            RosterState::CaughtUp => Ok(()),
            RosterState::HomeUnreachable => Err(PameshError::Gate(GateError::HomeUnreachable)),
            RosterState::Behind | RosterState::Frozen => Err(PameshError::Gate(GateError::RosterStale)),
        }
    }

    /// 从当前名册读取指定指纹成员所属人标识（如果有）。
    pub fn resolve_peer_person(&self, fpr: &Fpr) -> Option<String> {
        self.live.shared().with_roster(|r| r.member_owner(fpr).map(str::to_owned)).ok().flatten()
    }

    /// 经 `pa-gate` 打开出站服务通道（支持 `"data"` / `"action"` 及 `require_fresh_roster` TOCTOU 复核）。
    pub async fn open_channel(&self, peer: &str, service: &str, params: &[u8]) -> PameshResult<GateChannel> {
        let sid = parse_app_service_id(service)?;
        let fresh = self.requires_fresh_roster(&sid);
        if self.gate_node.lock().map_err(|_| PameshError::LockPoisoned)?.is_none() {
            if fresh {
                self.check_fresh_roster()?;
            }
            return Err(PameshError::Daemon("名册尚未追平或成员未挂载，暂无法打开出站通道".into()));
        }
        if fresh {
            self.check_fresh_roster()?;
        }
        let ch = self.gate.open(&self.local_fpr, peer, &sid, params).await?;
        if fresh && let Err(e) = self.check_fresh_roster() {
            let _ = ch.reset("roster_stale");
            return Err(e);
        }
        Ok(ch)
    }

    /// 为 UDS `serve` 注册一次入站服务等待器（支持按配置推断或显式指定 `"data"` / `"action"`）。
    pub fn register_serve_waiter(
        &self,
        service: &str,
        class: Option<&str>,
    ) -> PameshResult<(oneshot::Receiver<GateRequest>, ServeGuard, bool)> {
        let trimmed = service.trim();
        let explicit = class.map(str::trim).filter(|s| !s.is_empty());
        let configured = self.service_policies.get(trimmed);
        let effective_class = match (explicit, configured) {
            (Some(c), Some(pol)) if c != pol.class => {
                return Err(PameshError::InvalidArg(format!("服务 {trimmed:?} 的 class={c:?} 与配置声明 {:?} 不一致", pol.class)));
            }
            (Some(c), _) => c,
            (None, Some(pol)) => pol.class.as_str(),
            (None, None) => "data",
        };
        let sid = validate_service_name(trimmed, effective_class)?;
        let fresh = effective_class == "action" || self.requires_fresh_roster(&sid);
        let node = {
            let g = self.gate_node.lock().map_err(|_| PameshError::LockPoisoned)?;
            g.clone().ok_or_else(|| PameshError::Daemon("名册尚未追平或成员未挂载，暂无法提供服务".into()))?
        };
        let key = sid.as_str().to_owned();
        {
            let mut reg = self.registered_services.lock().map_err(|_| PameshError::LockPoisoned)?;
            if !reg.contains(&key) {
                let waiters = self.serve_waiters.clone();
                let svc_key = key.clone();
                let live = self.live.clone();
                node.serve(
                    sid,
                    GateHandler::new(move |req| {
                        let waiters = waiters.clone();
                        let svc_key = svc_key.clone();
                        let live = live.clone();
                        async move {
                            if fresh && live.effective_state() != RosterState::CaughtUp {
                                let _ = req.reject("stale");
                                return;
                            }
                            let tx_opt = waiters.lock().ok().and_then(|mut map| {
                                let q = map.get_mut(&svc_key)?;
                                while let Some((_, tx)) = q.pop_front() {
                                    if !tx.is_closed() {
                                        return Some(tx);
                                    }
                                }
                                None
                            });
                            match tx_opt {
                                Some(tx) => {
                                    if let Err(req) = tx.send(req) {
                                        let _ = req.reject("unavailable");
                                    }
                                }
                                None => {
                                    let _ = req.reject("unavailable");
                                }
                            }
                        }
                    }),
                )?;
                reg.insert(key.clone());
            }
        }

        let waiter_id = {
            let mut id_g = self.next_waiter_id.lock().map_err(|_| PameshError::LockPoisoned)?;
            let cur = *id_g;
            *id_g = id_g.wrapping_add(1);
            cur
        };
        let (tx, rx) = oneshot::channel();
        {
            let mut map = self.serve_waiters.lock().map_err(|_| PameshError::LockPoisoned)?;
            map.entry(key.clone()).or_default().push_back((waiter_id, tx));
        }
        let guard = ServeGuard { service: key, id: waiter_id, waiters: self.serve_waiters.clone() };
        Ok((rx, guard, fresh))
    }

    /// 经 `pamesh.ping` 向对端发送 16 字节往返探测帧并逐条上报结果。
    pub async fn ping_peer<F>(&self, peer: &str, opts: PingRunOpts, mut on_pong: F) -> PameshResult<Value>
    where
        F: FnMut(Value),
    {
        let node = {
            let g = self.gate_node.lock().map_err(|_| PameshError::LockPoisoned)?;
            g.clone().ok_or_else(|| PameshError::Daemon("名册尚未追平或成员未挂载".into()))?
        };
        let deadline = tokio::time::Instant::now() + opts.timeout;
        let ping_id = ping_service_id();

        let mut ch = loop {
            match self.gate.open(&self.local_fpr, peer, &ping_id, b"").await {
                Ok(c) => break c,
                Err(GateError::Denied) => return Err(PameshError::Daemon("策略拒绝打开 ping 通道".into())),
                Err(GateError::Closed) => return Err(PameshError::Daemon("网关已关闭".into())),
                Err(e) => {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(PameshError::Timeout(format!("打开到 {peer} 的 ping 通道超时：{e}")));
                    }
                    tokio::time::sleep(Duration::from_millis(120)).await;
                }
            }
        };

        let mut sent = 0u64;
        let mut received = 0u64;
        let mut rtt_sum = 0.0f64;
        let mut last_route = "-".to_owned();
        let started_all = Instant::now();

        loop {
            if opts.count > 0 && sent >= opts.count {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            sent += 1;
            let seq = sent;
            let frame = encode_ping_frame(seq);
            let st_before = node.peer_link_status(peer);
            let route_before = st_before.as_ref().map_or("-", |s| s.path.as_str()).to_owned();
            last_route = route_before.clone();

            let t0 = Instant::now();
            ch.write_all(&frame).await?;
            ch.flush().await?;
            let mut reply = [0u8; PING_FRAME_LEN];
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            tokio::time::timeout(rem, ch.read_exact(&mut reply)).await.map_err(|_| PameshError::Timeout("等待 ping 回显超时".into()))??;
            if decode_ping_frame(&reply) != Some(seq) {
                return Err(PameshError::Daemon("收到损坏的 ping 回显帧".into()));
            }
            let rtt_ms = (t0.elapsed().as_secs_f64() * 10000.0).round() / 10.0;
            received += 1;
            rtt_sum += rtt_ms;

            let is_direct = is_direct_path(st_before.as_ref());
            on_pong(json!({
                "ok": true,
                "event": "pong",
                "seq": seq,
                "peer": peer,
                "route": route_before,
                "rtt_ms": rtt_ms,
                "direct": is_direct,
            }));

            if opts.until_direct && is_direct {
                break;
            }
            if opts.count == 0 || sent < opts.count {
                let rem_sleep = deadline.saturating_duration_since(tokio::time::Instant::now()).min(opts.interval);
                if !rem_sleep.is_zero() {
                    tokio::time::sleep(rem_sleep).await;
                }
            }
        }

        let final_st = node.peer_link_status(peer);
        let final_route = final_st.as_ref().map_or_else(|| last_route.clone(), |s| s.path.as_str().to_owned());
        let direct_ok = is_direct_path(final_st.as_ref());
        let _ = ch.shutdown().await;

        let ok = if opts.until_direct { direct_ok } else { sent > 0 && sent == received };
        let avg_rtt_ms = if received > 0 { Some(((rtt_sum / received as f64) * 10.0).round() / 10.0) } else { None };
        Ok(json!({
            "ok": ok,
            "event": "done",
            "peer": peer,
            "sent": sent,
            "received": received,
            "direct": direct_ok,
            "route": final_route,
            "avg_rtt_ms": avg_rtt_ms,
            "elapsed_ms": started_all.elapsed().as_millis() as u64,
        }))
    }

    /// 优雅关闭守护进程成员运行时。
    pub async fn shutdown(&self, drain_timeout: Duration) {
        self.gate.prepare_upgrade_drain(drain_timeout).await;
        let pump = self.pump.lock().ok().and_then(|mut g| g.take());
        if let Some(h) = pump {
            h.abort();
            let _ = h.await;
        }
        for h in &self.hubs {
            h.close().await;
        }
    }
}

fn link_status_json(st: &GatePeerLinkStatus) -> Value {
    json!({
        "peer_cid": st.peer_cid,
        "path": st.path.as_str(),
        "hops": st.hops,
        "srtt_ms": st.srtt_ms,
        "route_count": st.route_count,
        "has_direct_backup": st.has_direct_backup,
        "has_relay_backup": st.has_relay_backup,
    })
}

fn is_direct_path(st: Option<&GatePeerLinkStatus>) -> bool {
    st.is_some_and(|s| matches!(s.path, GateLinkPath::LanDirect | GateLinkPath::P2pDirect | GateLinkPath::LocalPipe))
}

fn encode_ping_frame(seq: u64) -> [u8; PING_FRAME_LEN] {
    let mut out = [0u8; PING_FRAME_LEN];
    out[..8].copy_from_slice(&seq.to_be_bytes());
    out[8..].copy_from_slice(&(seq ^ PING_MAGIC).to_be_bytes());
    out
}

fn decode_ping_frame(buf: &[u8; PING_FRAME_LEN]) -> Option<u64> {
    let seq = u64::from_be_bytes(buf[..8].try_into().ok()?);
    (u64::from_be_bytes(buf[8..].try_into().ok()?) == (seq ^ PING_MAGIC)).then_some(seq)
}

async fn handle_ping_request(req: GateRequest) {
    let Ok(mut ch) = req.accept(b"").await else {
        return;
    };
    let mut buf = [0u8; PING_FRAME_LEN];
    while ch.read_exact(&mut buf).await.is_ok() {
        if ch.write_all(&buf).await.is_err() || ch.flush().await.is_err() {
            break;
        }
    }
    let _ = ch.shutdown().await;
}

fn parse_runtime_kind(meta: Option<&CliMeta>, shared: &SharedRoster, fpr: &Fpr) -> PameshResult<Kind> {
    if let Some(k_str) = meta.and_then(|m| m.kind.as_deref()) {
        return match k_str {
            "node" => Ok(Kind::Node),
            "device" => Ok(Kind::Device),
            other => Err(PameshError::Daemon(format!("守护进程不支持成员类型 {other:?}"))),
        };
    }
    if let Some(rec) = shared.lookup(fpr) {
        if rec.member.kind == Kind::Web {
            return Err(PameshError::Daemon("守护进程禁止以 web 身份运行".into()));
        }
        return Ok(rec.member.kind);
    }
    Ok(Kind::Node)
}

fn verify_local_in_roster(shared: &SharedRoster, local_fpr: &Fpr, local_cid: &str, local_kind: Kind) -> PameshResult<bool> {
    let rec = shared.lookup(local_fpr).ok_or_else(|| PameshError::Daemon(format!("本地身份 {local_cid} 不在名册中，拒绝挂载")))?;
    if rec.is_revoked() {
        return Err(PameshError::Daemon(format!("本地身份 {local_cid} 已被吊销，拒绝挂载")));
    }
    if rec.member.cid != local_cid || rec.member.kind != local_kind {
        return Err(PameshError::Daemon(format!(
            "本地身份角色与名册不一致（名册={}/{}, 本地={}/{})",
            rec.member.cid,
            rec.member.kind.as_str(),
            local_cid,
            local_kind.as_str()
        )));
    }
    Ok(true)
}

struct EndpointSpec {
    hub_id: String,
    zone: GateHubZone,
    urls: Vec<String>,
    token: Token,
    spki_pins: Vec<[u8; 32]>,
}

fn collect_hub_endpoints(cfg: &PameshConfig, meta: Option<&CliMeta>) -> PameshResult<Vec<EndpointSpec>> {
    if !cfg.hub.is_empty() {
        let mut out = Vec::with_capacity(cfg.hub.len());
        for h in &cfg.hub {
            let urls: Vec<String> = h
                .route
                .iter()
                .map(|r| match r.connect_ip {
                    Some(ip) => format!("{}={}@{ip}", r.name, r.url),
                    None => format!("{}={}", r.name, r.url),
                })
                .collect();
            let token = match h.token_file.as_deref() {
                Some(tf) => load_token_file(&expand_tilde(tf)?)?,
                None => resolve_hub_token(None, false, Some(cfg), Some(&h.id))?,
            };
            let spki_pins = parse_spki_pins(&h.pins)?;
            out.push(EndpointSpec { hub_id: h.id.clone(), zone: hub_zone_or_unknown(h.zone.as_deref()), urls, token, spki_pins });
        }
        return Ok(out);
    }

    let Some(m) = meta.filter(|m| !m.hub_urls.is_empty()) else {
        return Ok(Vec::new());
    };
    let hub_id = m.hub_id.clone().unwrap_or_else(|| "home".to_owned());
    let token = resolve_hub_token(None, false, Some(cfg), Some(&hub_id))?;
    let spki_pins = parse_spki_pins(&m.hub_pins)?;
    Ok(vec![EndpointSpec { hub_id, zone: hub_zone_or_unknown(m.hub_zone.as_deref()), urls: m.hub_urls.clone(), token, spki_pins }])
}

fn select_primary_hub_index(endpoints: &[EndpointSpec], meta: Option<&CliMeta>, shared: &SharedRoster) -> usize {
    let home_id = shared.with_roster(|r| r.home().map(|h| h.hub_id.clone())).ok().flatten().or_else(|| meta.and_then(|m| m.hub_id.clone()));
    if let Some(hid) = home_id
        && let Some(idx) = endpoints.iter().position(|e| e.hub_id == hid)
    {
        return idx;
    }
    0
}

#[cfg(test)]
#[path = "runtime_tests.rs"]
mod tests;

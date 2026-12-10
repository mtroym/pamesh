//! 外部集成测试：**只导入 `pa_gate` 和 `pa_proto`**（不碰 `pa_link`），验证公开 API 自成一体、零泄漏，
//! 以及策略语义：
//! - 策略键按 `(net, local_identity, dir)` 隔离，出站行绝不授权入站；
//! - `PolicyTable::default_for_net` 对齐 `docs/specs/gate-policy.md` §3.2 的 8 个核心服务方向矩阵与跨人不可票清单；
//! - 动作类服务入站只收 device 对端、出站只有 device 本地身份能开；`Kind::Web` 禁入；
//! - 跨人不可票清单（含 `term.attach`、`term.input`、`approve`、`files.push`、`screen.*`、`fwd.tcp` 及全部未开放跨人的应用服务 / 未登记服务）配置期硬拒、判定期再拒；
//! - 名册新鲜度（`docs/specs/gate-policy.md` §5.1）：`HomeUnreachable` / `Behind` 只拒动作类，`Frozen` 拒一切新开；
//! - 防枚举：策略层的任何不过都统一是 `GateError::Denied`，且先于名册新鲜度。
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::time::Duration;

use pa_gate::{
    CORE_SERVICES, CrossPerson, DEFAULT_BEHIND_GRACE, DEFAULT_LINK_STUN_SPECS, DenyAllTickets, DerivedError, DerivedKind, DerivedLimits,
    DerivedScope, DerivedSession, Gate, GateChannel, GateClock, GateConfig, GateError, GateHandler, GateHubMeta, GateHubZone, GateIdentity,
    GateLinkPath, GateNode, GateOptions, GatePeer, GatePeerLinkStatus, GateRequest, GateSignaling, HubKey, IdemConfig, IdemDecision,
    IdemHandle, IdemKey, IdemTable, IdemToken, PeerPerson, PeerSelector, PersonDirectory, PersonId, PersonResolver, PolicyCtx, PolicyDir,
    PolicyError, PolicyKey, PolicyRule, PolicyTable, SVC_AGENT_CLOSE, SVC_AGENT_LAUNCH, SVC_AGENT_SESSIONS, SVC_APPROVE, SVC_FILES_PUSH,
    SVC_FWD_TCP, SVC_NODE_EVENTS, SVC_RTC_SIGNAL, SVC_SCREEN_INPUT, SVC_SCREEN_VIEW, SVC_SESSION_ITEMS, SVC_TASK_DISPATCH, SVC_TASK_LIST,
    SVC_TERM_ATTACH, SVC_TERM_INPUT, SVC_TERM_LIST, ServiceId, SinglePerson, SystemGateClock, TcpForwardAllowlist, TicketGrant,
    TicketQuery, TicketVerifier, link_protocol_version, member_auth, member_auth_v2, parse_open_params, resolve_stun_servers,
};
use pa_proto::id::{Fpr, Kind, NetGenesis, RosterState};

use PolicyDir::{Inbound, Outbound};

const NET1: NetGenesis = NetGenesis([1; 32]);
const NET2: NetGenesis = NetGenesis([2; 32]);
const ME: Fpr = Fpr([10; 32]);
const MY_OTHER: Fpr = Fpr([11; 32]);

fn peer(kind: Kind) -> GatePeer {
    GatePeer { cid: "peer".into(), fpr: Fpr([20; 32]), kind }
}

/// 本地身份是 `local_kind`、对端是 `peer_kind` 的一次开流。
fn ctx(net: NetGenesis, local: Fpr, local_kind: Kind, dir: PolicyDir, svc: &ServiceId, peer_kind: Kind, person: PeerPerson) -> PolicyCtx {
    PolicyCtx::new(net, local, local_kind, dir, svc.clone(), peer(peer_kind), person)
}

/// 本端 node、对端同一个人的常见情形。
fn same(net: NetGenesis, local: Fpr, dir: PolicyDir, svc: &ServiceId, peer_kind: Kind) -> PolicyCtx {
    ctx(net, local, Kind::Node, dir, svc, peer_kind, PeerPerson::Same)
}

fn rule(dir: PolicyDir, svc: &ServiceId, sel: PeerSelector) -> PolicyRule {
    PolicyRule::same_person(NET1, ME, dir, svc.clone(), sel)
}

/// 编译期断言：整套公开 API 只用 `pa_gate` + `pa_proto` 的类型就能写出来（任何签名里冒出 `pa_link` 类型，
/// 这里就得导入它，而测试只认公开 API，绝不依赖 `pa_link`）。
#[allow(dead_code)]
async fn api_surface_compiles(gate: Gate, id: GateIdentity, hub: GateSignaling) -> Result<(), GateError> {
    let net: NetGenesis = gate.net();
    let _: (&str, Fpr) = (id.cid(), id.fpr());
    let _opts = GateOptions::default()
        .with_persons(Arc::new(SinglePerson))
        .with_tickets(Arc::new(DenyAllTickets))
        .with_clock(Arc::new(SystemGateClock))
        .with_idem(IdemConfig::default())
        .with_derived_limits(DerivedLimits::default())
        .with_tcp_allowlist(TcpForwardAllowlist::new())
        .with_behind_grace(DEFAULT_BEHIND_GRACE);
    let _idem_tbl: Arc<IdemTable> = gate.idempotency();
    let _: Option<usize> = gate.active_channel_count();
    let _ = gate.tighten_policy(PolicyTable::new());
    let _ = gate.update_policy(PolicyTable::default_for_net(net, id.fpr(), Kind::Node));
    gate.trigger_recheck();

    let node: GateNode = gate.add_node(id, vec![hub.clone()])?;
    node.serve(
        SVC_TASK_DISPATCH,
        GateHandler::new(|mut req: GateRequest| async move {
            let _p: &GatePeer = req.peer();
            let _s: &ServiceId = req.service();
            let _b: &[u8] = req.params();
            let _tid: Option<&str> = req.ticket_id();
            let _tc: Option<&[u8]> = req.ticket_constraints();
            let _ih: Option<IdemHandle> = req.take_idem_handle();
            let _ch: Result<GateChannel, GateError> = req.accept(b"").await;
        }),
    )?;
    node.add_hub(hub)?;
    let _: bool = node.remove_hub("hub-b");
    let _: Vec<GateHubMeta> = node.hubs();
    let _: Option<GatePeerLinkStatus> = node.peer_link_status("peer");
    let _: Vec<GatePeerLinkStatus> = node.peer_link_statuses();
    let _: (GateLinkPath, u8) = (GateLinkPath::LanDirect, GateLinkPath::HubRelay.hops());
    let local: Fpr = node.local_identity();
    let mut ch: GateChannel = gate.open(&local, "peer", &SVC_TASK_DISPATCH, b"{}").await?;
    let _: (&ServiceId, &GatePeer, &[u8]) = (ch.service(), ch.peer(), ch.data());
    let _: DerivedScope = ch.effective_scope();
    let _: Option<i64> = ch.peer_clock_offset_ms();
    let _: Option<&str> = ch.ticket_id();
    let _: bool = ch.is_closed();
    let _: Option<String> = ch.close_reason();
    let _: Option<&mut IdemHandle> = ch.idem_mut();
    let ds: Result<DerivedSession, DerivedError> = ch.derive_default(DerivedKind::Custom { label: "x".into() }, None);
    let _ = ds;
    ch.reset("done")?;
    let _: &[&str] = &DEFAULT_LINK_STUN_SPECS;
    let _: Vec<std::net::SocketAddr> = resolve_stun_servers(&[]).await;
    let _ = (HubKey::new, member_auth, member_auth_v2);
    let _ = (
        SVC_AGENT_SESSIONS,
        SVC_AGENT_LAUNCH,
        SVC_AGENT_CLOSE,
        SVC_SESSION_ITEMS,
        SVC_TERM_LIST,
        SVC_TASK_LIST,
        SVC_RTC_SIGNAL,
        SVC_NODE_EVENTS,
    );
    let _ = (net, GateConfig::default(), GateHubZone::Intranet, Duration::from_secs(1));
    let _ = (CORE_SERVICES, PersonDirectory::new(), TicketGrant::default());
    let _ = parse_open_params(b"{}");
    let _ = (
        IdemKey { net, local_identity: local, peer: local, service: SVC_APPROVE, id: [0; 16] },
        IdemToken { at: 0, id: [0; 16], h: [0; 32] },
    );
    let _: &dyn GateClock = &SystemGateClock;
    let _: &dyn PersonResolver = &SinglePerson;
    let _: &dyn TicketVerifier = &DenyAllTickets;
    let _ = TicketQuery { net, local_identity: local, peer: local, dir: Inbound, service: None, raw_ticket: None };
    let _ = PersonId::new("alice");
    let _ = IdemDecision::Busy;
    let _: u32 = link_protocol_version();
    let _: u32 = Gate::link_protocol_version();
    node.prepare_upgrade_drain(Duration::from_secs(1)).await;
    gate.prepare_upgrade_drain(Duration::from_secs(1)).await;
    node.close().await;
    gate.close().await;
    Ok(())
}

#[test]
fn service_ids_are_exact_and_validated() {
    let stage3_services = [
        SVC_AGENT_SESSIONS,
        SVC_AGENT_LAUNCH,
        SVC_AGENT_CLOSE,
        SVC_SESSION_ITEMS,
        SVC_TERM_LIST,
        SVC_TASK_LIST,
        SVC_RTC_SIGNAL,
        SVC_NODE_EVENTS,
    ];
    for s in CORE_SERVICES.iter().chain(&stage3_services) {
        assert_eq!(&ServiceId::new(s.as_str()).unwrap(), s);
    }
    for bad in ["", "Term.attach", "term attach", "screen.*", "a/b", "x".repeat(65).as_str()] {
        assert!(ServiceId::new(bad).is_err(), "{bad:?}");
    }
    assert!(ServiceId::new("x".repeat(64)).is_ok());
    let action: Vec<bool> = [
        SVC_TERM_INPUT,
        SVC_APPROVE,
        SVC_SCREEN_INPUT,
        SVC_AGENT_LAUNCH,
        SVC_AGENT_CLOSE,
        SVC_TERM_ATTACH,
        SVC_TASK_DISPATCH,
        SVC_AGENT_SESSIONS,
        SVC_SESSION_ITEMS,
        SVC_TERM_LIST,
        SVC_TASK_LIST,
        SVC_RTC_SIGNAL,
        SVC_NODE_EVENTS,
    ]
    .iter()
    .map(ServiceId::is_action)
    .collect();
    assert_eq!(action, [true, true, true, true, true, false, false, false, false, false, false, false, false]);
    let side_effect: Vec<bool> =
        [SVC_APPROVE, SVC_TASK_DISPATCH, SVC_FILES_PUSH, SVC_TERM_ATTACH, SVC_TERM_INPUT, SVC_AGENT_LAUNCH, SVC_AGENT_CLOSE]
            .iter()
            .map(ServiceId::is_side_effect)
            .collect();
    assert_eq!(side_effect, [true, true, true, false, false, false, false]);
    for s in &stage3_services {
        assert!(s.is_node_hosted(), "{s} 应由 Node 承载");
        assert!(!s.cross_ticketable(), "{s} 跨人不可票");
    }
    assert!(!SVC_FILES_PUSH.is_node_hosted());
    assert!(SVC_TASK_DISPATCH.cross_ticketable());
    let unknown = ServiceId::new("custom.unknown").unwrap();
    assert!(!unknown.cross_ticketable(), "未登记服务跨人必须 fail-closed");
    assert!(!unknown.is_node_hosted());
}

#[test]
fn policy_is_isolated_by_net_local_identity_and_direction() {
    let mut t = PolicyTable::new();
    t.insert(rule(Inbound, &SVC_TASK_DISPATCH, PeerSelector::SamePerson)).unwrap();
    let ok = |net, local, dir| t.decide(&same(net, local, dir, &SVC_TASK_DISPATCH, Kind::Node), RosterState::CaughtUp);
    assert_eq!(ok(NET1, ME, Inbound), Ok(()));
    assert_eq!(ok(NET2, ME, Inbound), Err(GateError::Denied), "别的网");
    assert_eq!(ok(NET1, MY_OTHER, Inbound), Err(GateError::Denied), "同机另一个本地身份");
    assert_eq!(ok(NET1, ME, Outbound), Err(GateError::Denied), "入站行不授权出站");
    assert!(t.has_inbound(&NET1, &ME, &SVC_TASK_DISPATCH));
    assert!(!t.has_inbound(&NET2, &ME, &SVC_TASK_DISPATCH) && !t.has_inbound(&NET1, &MY_OTHER, &SVC_TASK_DISPATCH));

    let mut t = PolicyTable::new();
    t.insert(rule(Outbound, &SVC_TASK_DISPATCH, PeerSelector::SamePerson)).unwrap();
    assert!(!t.has_inbound(&NET1, &ME, &SVC_TASK_DISPATCH), "出站行绝不授权入站 serve");

    let mut t = PolicyTable::new();
    t.insert(rule(Inbound, &SVC_FILES_PUSH, PeerSelector::SamePersonKind(Kind::Device))).unwrap();
    t.insert(rule(Inbound, &SVC_TERM_ATTACH, PeerSelector::Member(Fpr([20; 32])))).unwrap();
    assert_eq!(t.decide(&same(NET1, ME, Inbound, &SVC_FILES_PUSH, Kind::Device), RosterState::CaughtUp), Ok(()));
    assert_eq!(t.decide(&same(NET1, ME, Inbound, &SVC_FILES_PUSH, Kind::Node), RosterState::CaughtUp), Err(GateError::Denied));
    assert_eq!(t.decide(&same(NET1, ME, Inbound, &SVC_TERM_ATTACH, Kind::Node), RosterState::CaughtUp), Ok(()));
    let mut other = same(NET1, ME, Inbound, &SVC_TERM_ATTACH, Kind::Node);
    other.peer.fpr = Fpr([21; 32]);
    assert_eq!(t.decide(&other, RosterState::CaughtUp), Err(GateError::Denied));
    assert_eq!(t.rules().count(), 2);
    let key = PolicyKey {
        net: NET1,
        local_identity: ME,
        dir: Inbound,
        service: SVC_FILES_PUSH,
        peer: PeerSelector::SamePersonKind(Kind::Device),
    };
    assert!(t.rules().any(|r| r.key == key && r.cross == CrossPerson::Deny));
}

#[test]
fn action_services_follow_direction() {
    let mut t = PolicyTable::new();
    t.insert(rule(Outbound, &SVC_TERM_INPUT, PeerSelector::SamePersonKind(Kind::Node))).unwrap();
    t.insert(rule(Inbound, &SVC_TERM_INPUT, PeerSelector::SamePerson)).unwrap();
    let st = RosterState::CaughtUp;
    assert_eq!(t.decide(&ctx(NET1, ME, Kind::Device, Outbound, &SVC_TERM_INPUT, Kind::Node, PeerPerson::Same), st), Ok(()));
    assert_eq!(t.decide(&ctx(NET1, ME, Kind::Node, Outbound, &SVC_TERM_INPUT, Kind::Node, PeerPerson::Same), st), Err(GateError::Denied));
    assert_eq!(t.decide(&ctx(NET1, ME, Kind::Node, Inbound, &SVC_TERM_INPUT, Kind::Device, PeerPerson::Same), st), Ok(()));
    assert_eq!(t.decide(&ctx(NET1, ME, Kind::Node, Inbound, &SVC_TERM_INPUT, Kind::Node, PeerPerson::Same), st), Err(GateError::Denied));
}

#[test]
fn outbound_rule_never_authorizes_inbound() {
    let mut t = PolicyTable::new();
    t.insert(rule(Outbound, &SVC_FILES_PUSH, PeerSelector::SamePersonKind(Kind::Node))).unwrap();
    t.insert(rule(Inbound, &SVC_FILES_PUSH, PeerSelector::SamePersonKind(Kind::Device))).unwrap();
    let st = RosterState::CaughtUp;
    let dev = |dir, peer_kind| ctx(NET1, ME, Kind::Device, dir, &SVC_FILES_PUSH, peer_kind, PeerPerson::Same);
    assert_eq!(t.decide(&dev(Outbound, Kind::Node), st), Ok(()), "device → node 推文件");
    assert_eq!(t.decide(&dev(Inbound, Kind::Device), st), Ok(()), "收 device 推来的");
    assert_eq!(t.decide(&dev(Inbound, Kind::Node), st), Err(GateError::Denied), "不收 node 推来的");
    assert_eq!(t.decide(&dev(Outbound, Kind::Device), st), Err(GateError::Denied), "出站也只到 node");
}

#[test]
fn cross_person_non_ticketable_services_are_rejected() {
    let ticket = |svc: &ServiceId, sel| PolicyRule {
        key: PolicyKey { net: NET1, local_identity: ME, dir: Inbound, service: svc.clone(), peer: sel },
        cross: CrossPerson::Ticket,
    };
    let mut t = PolicyTable::new();
    let screen_other = ServiceId::new("screen.audio").unwrap();
    let custom_unknown = ServiceId::new("custom.unknown").unwrap();
    for svc in [
        &SVC_TERM_ATTACH,
        &SVC_TERM_INPUT,
        &SVC_APPROVE,
        &SVC_FILES_PUSH,
        &SVC_SCREEN_VIEW,
        &SVC_SCREEN_INPUT,
        &screen_other,
        &SVC_FWD_TCP,
        &SVC_AGENT_SESSIONS,
        &SVC_AGENT_LAUNCH,
        &SVC_AGENT_CLOSE,
        &SVC_SESSION_ITEMS,
        &SVC_TERM_LIST,
        &SVC_TASK_LIST,
        &SVC_RTC_SIGNAL,
        &SVC_NODE_EVENTS,
        &custom_unknown,
    ] {
        for sel in [PeerSelector::CrossPerson, PeerSelector::Member(Fpr([20; 32]))] {
            assert_eq!(t.insert(ticket(svc, sel)), Err(PolicyError::NotTicketable(svc.clone())), "{svc}");
        }
        assert!(!svc.cross_ticketable());
    }
    assert_eq!(t.rules().count(), 0, "出错时表不变");
    t.insert(ticket(&SVC_TASK_DISPATCH, PeerSelector::CrossPerson)).unwrap();
    assert_eq!(t.insert(ticket(&SVC_TASK_DISPATCH, PeerSelector::CrossPerson)), Err(PolicyError::Duplicate));
    let cross = |ticket| ctx(NET1, ME, Kind::Node, Inbound, &SVC_TASK_DISPATCH, Kind::Node, PeerPerson::Cross { ticket });
    assert_eq!(t.decide(&cross(true), RosterState::CaughtUp), Ok(()));
    assert_eq!(t.decide(&cross(false), RosterState::CaughtUp), Err(GateError::Denied), "没票");
    assert_eq!(t.insert(ticket(&SVC_TASK_DISPATCH, PeerSelector::SamePerson)), Err(PolicyError::Inconsistent));
    let deny_cross = PolicyRule { cross: CrossPerson::Deny, ..ticket(&SVC_TASK_DISPATCH, PeerSelector::CrossPerson) };
    assert_eq!(t.insert(deny_cross), Err(PolicyError::Inconsistent));
    t.insert(rule(Inbound, &SVC_TERM_INPUT, PeerSelector::SamePerson)).unwrap();
    let c = ctx(NET1, ME, Kind::Node, Inbound, &SVC_TERM_INPUT, Kind::Device, PeerPerson::Cross { ticket: true });
    assert_eq!(t.decide(&c, RosterState::CaughtUp), Err(GateError::Denied));
}

#[test]
fn roster_freshness_after_policy() {
    let mut t = PolicyTable::new();
    t.insert(rule(Inbound, &SVC_TASK_DISPATCH, PeerSelector::SamePerson)).unwrap();
    t.insert(rule(Inbound, &SVC_TERM_INPUT, PeerSelector::SamePerson)).unwrap();
    let data = same(NET1, ME, Inbound, &SVC_TASK_DISPATCH, Kind::Node);
    let act = same(NET1, ME, Inbound, &SVC_TERM_INPUT, Kind::Device);
    assert_eq!(t.decide(&act, RosterState::HomeUnreachable), Err(GateError::HomeUnreachable));
    assert_eq!(t.decide(&data, RosterState::HomeUnreachable), Ok(()));
    assert_eq!(t.decide(&data, RosterState::Frozen), Err(GateError::RosterStale));
    assert_eq!(t.decide(&data, RosterState::Behind), Ok(()));
    assert_eq!(t.decide(&act, RosterState::Behind), Err(GateError::RosterStale));
    assert_eq!(t.decide(&act, RosterState::CaughtUp), Ok(()));
    let mut lie = act.clone();
    lie.action = false;
    assert_eq!(t.decide(&lie, RosterState::Behind), Err(GateError::RosterStale));
    assert_eq!(t.decide(&lie, RosterState::HomeUnreachable), Err(GateError::HomeUnreachable));
}

#[test]
fn every_policy_failure_is_the_same_denied() {
    let mut t = PolicyTable::new();
    t.insert(rule(Inbound, &SVC_TERM_INPUT, PeerSelector::SamePerson)).unwrap();
    let cases = [
        same(NET1, ME, Inbound, &SVC_APPROVE, Kind::Device),
        same(NET2, ME, Inbound, &SVC_TERM_INPUT, Kind::Device),
        same(NET1, ME, Inbound, &SVC_TERM_INPUT, Kind::Node),
        same(NET1, ME, Outbound, &SVC_TERM_INPUT, Kind::Device),
        ctx(NET1, ME, Kind::Node, Inbound, &SVC_TERM_INPUT, Kind::Device, PeerPerson::Cross { ticket: true }),
    ];
    for state in [RosterState::CaughtUp, RosterState::Behind, RosterState::Frozen, RosterState::HomeUnreachable] {
        for c in &cases {
            assert!(!t.allows(c));
            let e = t.decide(c, state).unwrap_err();
            assert_eq!(e, GateError::Denied, "{c:?} {state:?}：策略层先于名册新鲜度，不泄露名册状态");
            assert_eq!(e.to_string(), "denied");
        }
    }
}

/// 共享名册公开 API 端到端测试：仅用 `pa_gate` + `pa_e2e` + `pa_proto`（零 `pa_link` 导入），
/// 验证 `Gate::from_shared_roster` / `Gate::new_shared` + `GateIdentity::from_member` + `HubKey` / `member_auth*`：
/// - 同网双身份挂载、共享名册热追平新增/吊销成员实时生效；
/// - 未在册或已吊销成员调用 `GateIdentity::from_member` 一律 fail-closed 返回 `GateError::Denied`。
#[tokio::test]
async fn shared_roster_gate_and_member_identity_surface() {
    use pa_e2e::{
        Entry, Handled, Identity, Incoming, MemStore, MemberConfig, MemberSession, RecoveryKey, Roster, SharedRoster, SharedRosterConfig,
    };

    let dev = Identity::generate("dev-shared").unwrap();
    let node = Identity::generate("node-shared").unwrap();
    let extra = Identity::generate("node-extra").unwrap();
    let rk = RecoveryKey::generate();

    let g = Entry::genesis(&dev, &rk, 1_732_800_000_000);
    let mut wire = Roster::new(g.hash());
    wire.apply(g.bytes()).unwrap();
    let add_node = wire.new_add(&dev, node.member(Kind::Node), 1_732_800_000_001).unwrap();
    wire.apply(add_node.bytes()).unwrap();

    let genesis = NetGenesis(g.hash());
    let shared = Arc::new(SharedRoster::new(genesis, SharedRosterConfig::default()).unwrap());

    let clone_id = |id: &Identity| {
        let (s, k) = id.secret_bytes();
        Identity::from_secret(id.cid(), &s, &k).unwrap()
    };
    let mem_dev =
        Arc::new(MemberSession::open(clone_id(&dev), None, Box::new(MemStore::new()), shared.clone(), MemberConfig::default()).unwrap());
    let mem_node =
        Arc::new(MemberSession::open(clone_id(&node), None, Box::new(MemStore::new()), shared.clone(), MemberConfig::default()).unwrap());
    let mem_extra =
        Arc::new(MemberSession::open(clone_id(&extra), None, Box::new(MemStore::new()), shared.clone(), MemberConfig::default()).unwrap());

    // 追平前不在册的身份构造 GateIdentity 一律 fail-closed Denied
    assert_eq!(GateIdentity::from_member(mem_dev.clone()).unwrap_err(), GateError::Denied);

    for (seq, e) in [(1, &g), (2, &add_node)] {
        assert_eq!(
            mem_dev.handle(&Incoming { conv: pa_e2e::DEFAULT_ROSTER_CONV, seq, cseq: seq, from: "dev-shared", body: e.bytes() }),
            Handled::Consumed
        );
    }
    shared.on_welcome(Some(2)).unwrap();
    assert_eq!(shared.roster_state(), RosterState::CaughtUp);

    let mut table = PolicyTable::default_for_net(genesis, dev.fpr(), Kind::Device);
    for r in PolicyTable::default_for_net(genesis, node.fpr(), Kind::Node).rules().cloned() {
        table.insert(r).unwrap();
    }
    let gate = Gate::from_shared_roster(
        shared.clone(),
        table,
        GateConfig { quic_bind: None, bind_if: None, direct_enabled: false },
        GateOptions::default(),
    )
    .unwrap();
    assert_eq!(gate.net(), genesis);
    // 成员认证公开出口（由吸收后的 bridge::hubauth 提供）
    let _hub_key = HubKey::new(&dev);
    assert_eq!(member_auth("hub.test", &dev).unwrap().hub_id(), "hub.test");
    let a2 = member_auth_v2("hub.test", genesis, &dev).unwrap();
    assert!(a2.is_par2());
    assert_eq!(a2.genesis(), Some(genesis));

    // 同网挂载 dev + node 双身份；未在册的 extra 拒挂
    let id_dev = GateIdentity::from_member(mem_dev.clone()).unwrap();
    let id_node = GateIdentity::from_member(mem_node.clone()).unwrap();
    assert_eq!((id_dev.cid(), id_dev.fpr()), ("dev-shared", dev.fpr()));
    assert_eq!((id_node.cid(), id_node.fpr()), ("node-shared", node.fpr()));
    assert_eq!(GateIdentity::from_member(mem_extra.clone()).unwrap_err(), GateError::Denied);

    let _n_dev = gate.add_node(id_dev, vec![]).unwrap();
    let n_node = gate.add_node(id_node, vec![]).unwrap();
    n_node
        .serve(
            SVC_TASK_DISPATCH,
            GateHandler::new(|req: GateRequest| async move {
                let _ = req.accept(b"ok").await;
            }),
        )
        .unwrap();

    // 通过共享名册热追平新增 extra 成员 → GateIdentity::from_member 立即可构造
    let add_extra = wire.new_add(&dev, extra.member(Kind::Node), 1_732_800_000_002).unwrap();
    wire.apply(add_extra.bytes()).unwrap();
    assert_eq!(
        mem_dev.handle(&Incoming { conv: pa_e2e::DEFAULT_ROSTER_CONV, seq: 3, cseq: 3, from: "dev-shared", body: add_extra.bytes() }),
        Handled::Consumed
    );
    let id_extra = GateIdentity::from_member(mem_extra.clone()).unwrap();
    assert_eq!(id_extra.cid(), "node-extra");

    // 热追平吊销 extra → GateIdentity::from_member 立即 fail-closed 返回 Denied
    let rev_extra = wire.new_revoke(&dev, extra.fpr(), false, 1_732_800_000_003).unwrap();
    wire.apply(rev_extra.bytes()).unwrap();
    assert_eq!(
        mem_dev.handle(&Incoming { conv: pa_e2e::DEFAULT_ROSTER_CONV, seq: 4, cseq: 4, from: "dev-shared", body: rev_extra.bytes() }),
        Handled::Consumed
    );
    assert_eq!(GateIdentity::from_member(mem_extra).unwrap_err(), GateError::Denied);

    // 简化入口 Gate::new_shared 同样可用
    let gate2 = Gate::new_shared(
        shared,
        PolicyTable::default_for_net(genesis, dev.fpr(), Kind::Device),
        GateConfig { quic_bind: None, bind_if: None, direct_enabled: false },
    )
    .unwrap();
    assert_eq!(gate2.net(), genesis);
    gate2.close().await;
    gate.close().await;
}

#[test]
fn gate_link_path_classifies_lan_cgnat_ula_link_local_vs_public_p2p_and_hops() {
    use std::net::IpAddr;

    // 内网 / Wi-Fi / VPN / 本机回环 / 链路本地 / IPv6 ULA → LanDirect (1 跳)
    for raw in [
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.1.42",
        "100.64.0.1",
        "100.127.255.254",
        "198.18.0.1",
        "198.19.255.254",
        "169.254.10.20",
        "127.0.0.1",
        "::1",
        "fc00::1",
        "fd12:3456:789a::1",
        "fe80::1",
        "febf::dead:beef",
        "::ffff:192.168.31.8",
        "::ffff:100.64.12.34",
    ] {
        let ip: IpAddr = raw.parse().unwrap();
        let path = GateLinkPath::classify_direct_ip(ip);
        assert_eq!(path, GateLinkPath::LanDirect, "{raw} 应判为 LanDirect");
        assert_eq!(path.hops(), 1);
    }

    // 公网单播（含 CGNAT / 198.18 边界外与 IPv4-mapped IPv6 公网）→ P2pDirect (1 跳)
    for raw in [
        "1.1.1.1",
        "8.8.8.8",
        "100.63.255.255",
        "100.128.0.1",
        "198.17.255.255",
        "198.20.0.1",
        "172.32.0.1",
        "2606:4700:4700::1111",
        "2001:4860:4860::8888",
        "::ffff:8.8.4.4",
    ] {
        let ip: IpAddr = raw.parse().unwrap();
        let path = GateLinkPath::classify_direct_ip(ip);
        assert_eq!(path, GateLinkPath::P2pDirect, "{raw} 应判为 P2pDirect");
        assert_eq!(path.hops(), 1);
    }

    // 各路径跳数与机器串口径
    assert_eq!((GateLinkPath::LocalPipe.as_str(), GateLinkPath::LocalPipe.hops()), ("local_pipe", 0));
    assert_eq!((GateLinkPath::LanDirect.as_str(), GateLinkPath::LanDirect.hops()), ("lan_direct", 1));
    assert_eq!((GateLinkPath::P2pDirect.as_str(), GateLinkPath::P2pDirect.hops()), ("p2p_direct", 1));
    assert_eq!((GateLinkPath::HubRelay.as_str(), GateLinkPath::HubRelay.hops()), ("hub_relay", 2));
    assert_eq!((GateLinkPath::Connecting.as_str(), GateLinkPath::Connecting.hops()), ("connecting", 0));
}

#[tokio::test]
async fn gate_node_reports_local_pipe_link_status_over_in_process_channel() {
    use pa_e2e::{
        Entry, Handled, Identity, Incoming, MemStore, MemberConfig, MemberSession, RecoveryKey, SharedRoster, SharedRosterConfig,
    };
    use pa_gate::{PeerSelector, PolicyDir, PolicyRule};

    let dev = Identity::generate("dev-link").unwrap();
    let node = Identity::generate("node-link").unwrap();
    let rk = RecoveryKey::generate();
    let g0 = Entry::genesis(&dev, &rk, 1_732_800_000_000);
    let genesis = NetGenesis(g0.hash());
    let mut wire = pa_e2e::Roster::new(g0.hash());
    wire.apply(g0.bytes()).unwrap();
    let e1 = wire.new_add(&dev, node.member(Kind::Node), 1_732_800_000_001).unwrap();
    wire.apply(e1.bytes()).unwrap();

    let dev_fpr = dev.fpr();
    let node_fpr = node.fpr();
    let shared = Arc::new(SharedRoster::new(genesis, SharedRosterConfig::default()).unwrap());
    let mem_dev = Arc::new(MemberSession::open(dev, None, Box::new(MemStore::new()), shared.clone(), MemberConfig::default()).unwrap());
    let mem_node = Arc::new(MemberSession::open(node, None, Box::new(MemStore::new()), shared.clone(), MemberConfig::default()).unwrap());
    assert_eq!(
        mem_dev.handle(&Incoming { conv: pa_e2e::DEFAULT_ROSTER_CONV, seq: 1, cseq: 1, from: "dev-link", body: g0.bytes() }),
        Handled::Consumed
    );
    assert_eq!(
        mem_dev.handle(&Incoming { conv: pa_e2e::DEFAULT_ROSTER_CONV, seq: 2, cseq: 2, from: "dev-link", body: e1.bytes() }),
        Handled::Consumed
    );
    shared.on_welcome(Some(2)).unwrap();

    let mut policy = PolicyTable::new();
    policy.insert(PolicyRule::same_person(genesis, dev_fpr, PolicyDir::Outbound, SVC_TASK_DISPATCH, PeerSelector::SamePerson)).unwrap();
    policy.insert(PolicyRule::same_person(genesis, node_fpr, PolicyDir::Inbound, SVC_TASK_DISPATCH, PeerSelector::SamePerson)).unwrap();

    let gate = Gate::new_shared(shared, policy, GateConfig { quic_bind: None, bind_if: None, direct_enabled: false }).unwrap();
    let n_dev = gate.add_node(GateIdentity::from_member(mem_dev).unwrap(), vec![]).unwrap();
    let n_node = gate.add_node(GateIdentity::from_member(mem_node).unwrap(), vec![]).unwrap();
    let (ch_tx, mut ch_rx) = tokio::sync::mpsc::channel(1);
    n_node
        .serve(
            SVC_TASK_DISPATCH,
            GateHandler::new(move |req: GateRequest| {
                let tx = ch_tx.clone();
                async move {
                    if let Ok(ch) = req.accept(b"").await {
                        let _ = tx.send(ch).await;
                    }
                }
            }),
        )
        .unwrap();

    let ch = gate.open(&dev_fpr, "node-link", &SVC_TASK_DISPATCH, b"").await.unwrap();
    let _srv_ch = ch_rx.recv().await.expect("服务端应收到 accepted 通道");
    let st = n_dev.peer_link_status("node-link").expect("建链后应能查到 LocalPipe 链路状态");
    assert_eq!(st.peer_cid, "node-link");
    assert_eq!(st.path, GateLinkPath::LocalPipe);
    assert_eq!(st.hops, 0);
    assert!(st.route_count >= 1);
    assert!(!st.has_relay_backup);
    assert!(n_dev.peer_link_statuses().iter().any(|x| x.peer_cid == "node-link" && x.path == GateLinkPath::LocalPipe));
    assert!(n_dev.peer_link_status("no-such-peer").is_none());

    drop(ch);
    gate.close().await;
}

#[test]
fn link_protocol_version_surface_matches_v1() {
    const V_FREE: u32 = link_protocol_version();
    const V_ASSOC: u32 = Gate::link_protocol_version();
    assert_eq!(std::hint::black_box(V_FREE), 1);
    assert_eq!(std::hint::black_box(V_ASSOC), 1);
}

#[tokio::test]
async fn gate_and_node_prepare_upgrade_drain_close_cleanly_and_allow_restarted_identity() {
    use pa_e2e::{
        Entry, Handled, Identity, Incoming, MemStore, MemberConfig, MemberSession, RecoveryKey, SharedRoster, SharedRosterConfig,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let Ok(dev) = Identity::generate("dev-drain") else {
        panic!("generate dev identity");
    };
    let Ok(node) = Identity::generate("node-drain") else {
        panic!("generate node identity");
    };
    let (dev_s, dev_k) = dev.secret_bytes();
    let Ok(dev_restart_copy) = Identity::from_secret(dev.cid(), &dev_s, &dev_k) else {
        panic!("clone dev identity");
    };
    let rk = RecoveryKey::generate();
    let g0 = Entry::genesis(&dev, &rk, 1_732_800_000_000);
    let genesis = NetGenesis(g0.hash());
    let mut wire = pa_e2e::Roster::new(g0.hash());
    assert!(wire.apply(g0.bytes()).is_ok());
    let Ok(e1) = wire.new_add(&dev, node.member(Kind::Node), 1_732_800_000_001) else {
        panic!("create add entry");
    };
    assert!(wire.apply(e1.bytes()).is_ok());

    let dev_fpr = dev.fpr();
    let node_fpr = node.fpr();
    let Ok(shared) = SharedRoster::new(genesis, SharedRosterConfig::default()).map(Arc::new) else {
        panic!("create SharedRoster");
    };
    let Ok(mem_dev1) = MemberSession::open(dev, None, Box::new(MemStore::new()), shared.clone(), MemberConfig::default()).map(Arc::new)
    else {
        panic!("open mem_dev1");
    };
    let Ok(mem_dev2) =
        MemberSession::open(dev_restart_copy, None, Box::new(MemStore::new()), shared.clone(), MemberConfig::default()).map(Arc::new)
    else {
        panic!("open mem_dev2");
    };
    let Ok(mem_node) = MemberSession::open(node, None, Box::new(MemStore::new()), shared.clone(), MemberConfig::default()).map(Arc::new)
    else {
        panic!("open mem_node");
    };
    assert_eq!(
        mem_dev1.handle(&Incoming { conv: pa_e2e::DEFAULT_ROSTER_CONV, seq: 1, cseq: 1, from: "dev-drain", body: g0.bytes() }),
        Handled::Consumed
    );
    assert_eq!(
        mem_dev1.handle(&Incoming { conv: pa_e2e::DEFAULT_ROSTER_CONV, seq: 2, cseq: 2, from: "dev-drain", body: e1.bytes() }),
        Handled::Consumed
    );
    assert!(shared.on_welcome(Some(2)).is_ok());

    let mut policy = PolicyTable::new();
    assert!(policy.insert(PolicyRule::same_person(genesis, dev_fpr, Outbound, SVC_TERM_ATTACH, PeerSelector::SamePerson)).is_ok());
    assert!(policy.insert(PolicyRule::same_person(genesis, node_fpr, Inbound, SVC_TERM_ATTACH, PeerSelector::SamePerson)).is_ok());

    let Ok(gate) = Gate::new_shared(shared, policy, GateConfig { quic_bind: None, bind_if: None, direct_enabled: false }) else {
        panic!("create Gate");
    };
    let Ok(id_dev1) = GateIdentity::from_member(mem_dev1) else {
        panic!("GateIdentity dev1");
    };
    let Ok(id_node) = GateIdentity::from_member(mem_node) else {
        panic!("GateIdentity node");
    };
    let Ok(n_dev1) = gate.add_node(id_dev1, vec![]) else {
        panic!("add n_dev1");
    };
    let Ok(n_node) = gate.add_node(id_node, vec![]) else {
        panic!("add n_node");
    };

    let (srv_closed_tx, mut srv_closed_rx) = tokio::sync::mpsc::unbounded_channel();
    assert!(
        n_node
            .serve(
                SVC_TERM_ATTACH,
                GateHandler::new(move |req: GateRequest| {
                    let tx = srv_closed_tx.clone();
                    async move {
                        let Ok(mut ch) = req.accept(b"").await else { return };
                        let mut buf = [0u8; 64];
                        if let Ok(n) = ch.read(&mut buf).await
                            && n > 0
                        {
                            let _ = ch.write_all(&buf[..n]).await;
                        }
                        let mut tail = [0u8; 16];
                        let res = ch.read(&mut tail).await;
                        let _ = tx.send(res.is_err());
                    }
                }),
            )
            .is_ok()
    );

    let Ok(mut ch1) = gate.open(&dev_fpr, "node-drain", &SVC_TERM_ATTACH, b"{}").await else {
        panic!("open first channel");
    };
    let Ok(ds1) = ch1.derive_default(DerivedKind::Custom { label: "upgrade-child-1".into() }, None) else {
        panic!("derive child 1");
    };
    assert!(ch1.write_all(b"hello-drain").await.is_ok());
    let mut echoed = [0u8; 11];
    assert!(ch1.read_exact(&mut echoed).await.is_ok());
    assert_eq!(&echoed, b"hello-drain");
    assert!(n_node.peer_link_status("dev-drain").is_some());

    // 1. 节点级平滑升级排空：通道与派生会话立即以 "upgrade" 关闭，对端快速感知且同身份可重新挂载通信。
    let t0 = tokio::time::Instant::now();
    n_dev1.prepare_upgrade_drain(Duration::from_secs(2)).await;
    assert!(t0.elapsed() < Duration::from_secs(2));
    assert!(ch1.is_closed());
    assert_eq!(ch1.close_reason().as_deref(), Some("upgrade"));
    assert!(ds1.is_closed());
    assert_eq!(ds1.close_reason().as_deref(), Some("upgrade"));

    let saw_err = tokio::time::timeout(Duration::from_secs(2), srv_closed_rx.recv()).await;
    assert_eq!(saw_err, Ok(Some(true)), "服务端通道应立即感知对端升级排空关闭");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while n_node.peer_link_status("dev-drain").is_some() {
        assert!(tokio::time::Instant::now() < deadline, "n_node 未及时清理已排空的对端会话");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let Ok(id_dev2) = GateIdentity::from_member(mem_dev2.clone()) else {
        panic!("GateIdentity dev2");
    };
    let Ok(_n_dev2) = gate.add_node(id_dev2, vec![]) else {
        panic!("re-add dev2 after node drain");
    };
    let Ok(mut ch2) = gate.open(&dev_fpr, "node-drain", &SVC_TERM_ATTACH, b"{}").await else {
        panic!("open second channel after identity restart");
    };
    let Ok(ds2) = ch2.derive_default(DerivedKind::Custom { label: "upgrade-child-2".into() }, None) else {
        panic!("derive child 2");
    };
    assert!(ch2.write_all(b"after-drain").await.is_ok());
    let mut echoed2 = [0u8; 11];
    assert!(ch2.read_exact(&mut echoed2).await.is_ok());
    assert_eq!(&echoed2, b"after-drain");

    // 2. 整网 Gate::prepare_upgrade_drain：全部活跃通道与派生会话以 "upgrade" 收口，后续 open / add_node 均报 Closed。
    let t1 = tokio::time::Instant::now();
    gate.prepare_upgrade_drain(Duration::from_secs(2)).await;
    assert!(t1.elapsed() < Duration::from_secs(2));
    assert!(ch2.is_closed());
    assert_eq!(ch2.close_reason().as_deref(), Some("upgrade"));
    assert!(ds2.is_closed());
    assert_eq!(ds2.close_reason().as_deref(), Some("upgrade"));
    assert_eq!(gate.active_channel_count(), Some(0));
    assert_eq!(gate.open(&dev_fpr, "node-drain", &SVC_TERM_ATTACH, b"{}").await.err(), Some(GateError::Closed));
    let Ok(id_dev3) = GateIdentity::from_member(mem_dev2) else {
        panic!("GateIdentity dev3");
    };
    assert_eq!(gate.add_node(id_dev3, vec![]).err(), Some(GateError::Closed));
}

/// 共享名册网关只收绑在**同一个** `SharedRoster` 上的会话。同一张网另开一个 `SharedRoster`、照样追平在册，
/// 拿它的会话建的身份也挂不上（两边的吊销、分叉、高水位和停摆状态各走各的）；绑同一个的照常挂上。
#[tokio::test]
async fn add_node_rejects_member_bound_to_another_shared_roster() {
    use pa_e2e::{
        Entry, Handled, Identity, Incoming, MemStore, MemberConfig, MemberSession, RecoveryKey, SharedRoster, SharedRosterConfig,
    };

    let dev = Identity::generate("dev-147").unwrap();
    let node = Identity::generate("node-147").unwrap();
    let rk = RecoveryKey::generate();
    let g0 = Entry::genesis(&dev, &rk, 1_732_800_000_000);
    let genesis = NetGenesis(g0.hash());
    let mut wire = pa_e2e::Roster::new(g0.hash());
    wire.apply(g0.bytes()).unwrap();
    let e1 = wire.new_add(&dev, node.member(Kind::Node), 1_732_800_000_001).unwrap();
    wire.apply(e1.bytes()).unwrap();
    let node_twin = || {
        let (s, k) = node.secret_bytes();
        Identity::from_secret(node.cid(), &s, &k).unwrap()
    };
    let open = |id: Identity| {
        let shared = Arc::new(SharedRoster::new(genesis, SharedRosterConfig::default()).unwrap());
        let mem = Arc::new(MemberSession::open(id, None, Box::new(MemStore::new()), shared.clone(), MemberConfig::default()).unwrap());
        for (seq, e) in [(1, &g0), (2, &e1)] {
            let inc = Incoming { conv: pa_e2e::DEFAULT_ROSTER_CONV, seq, cseq: seq, from: "dev-147", body: e.bytes() };
            assert_eq!(mem.handle(&inc), Handled::Consumed);
        }
        shared.on_welcome(Some(2)).unwrap();
        (shared, mem)
    };
    let (shared_a, mem_a) = open(node_twin());
    let (_shared_b, mem_b) = open(node_twin());
    let gate =
        Gate::new_shared(shared_a, PolicyTable::new(), GateConfig { quic_bind: None, bind_if: None, direct_enabled: false }).unwrap();

    let id_b = GateIdentity::from_member(mem_b).unwrap();
    assert_eq!(gate.add_node(id_b, vec![]).err(), Some(GateError::Denied), "会话绑的是另一个 SharedRoster，要拒收");
    let id_a = GateIdentity::from_member(mem_a).unwrap();
    assert!(gate.add_node(id_a, vec![]).is_ok(), "同一个 SharedRoster 上的会话照常挂上");
}

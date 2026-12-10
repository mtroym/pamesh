//! 外部黑盒对抗与回归测试：**仅导入 `pa_gate`、`pa_proto` 与公开构造入参 `pa_e2e`（零 `pa_link` 导入）**。
//!
//! 完整覆盖网关的对抗矩阵：
//! 1. `PolicyTable::default_for_net` 全 8 个核心服务 × 本端种类 × 对端种类 × 入出站方向 × 同人/跨人无票/跨人带票矩阵；
//! 2. 两人防枚举：不同拒绝原因统一 `GateError::Denied`，策略永远先于名册新鲜度与幂等；
//! 3. 入出站方向防提权（`files.push`、`term.input`、`approve`、`screen.input`、`fwd.tcp`）；
//! 4. 同机多身份互不串权（同机 node + device / 双 node 的策略表与幂等表隔离）；
//! 5. 跨网默认拒（`Net-Public-A` / `Net-Public-B` / `Net-Corp` 策略、人层、幂等表全面隔离）；
//! 6. `Kind::Web` 四重禁入（默认策略空、配置期拒、判定期拒、真 `pa_e2e::SharedRoster` 运行期 `Gate::add_node` / `open` 硬拒）；
//! 7. 幂等表对抗边界：正负时钟偏差 `at + off_ms`、冷启动无 `off` 拒 `stale`、启动 10s 安全边际、未来 >120s 拒、
//!    过期 TTL 回收、满额 1024 拒新绝不淘汰他人或自己活跃条目、同键不同 `h` 冲突、失败前重试、未标 drop fail-closed、
//!    严格 JSON 参数解析抗畸形/重复键/`\u0069dem` 转义走私/深度嵌套；
//! 8. 派生会话权限收敛与 `fwd.tcp` 目标红线（IPv4-mapped 规范化、`0.0.0.0/8`、`::`、链路本地、云元数据、保留端口）；
//! 9. 真 `pa_e2e::SharedRoster` 端到端黑盒运行期测试（含 `Gate::from_shared_roster` / `add_node` / `serve` / `open`、自定义中毒 resolver fail-closed）。
#![allow(clippy::unwrap_used)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pa_gate::{
    CORE_SERVICES, DerivedError, DerivedScope, Gate, GateClock, GateConfig, GateError, GateHandler, GateIdentity, GateOptions, GatePeer,
    GateRequest, IdemConfig, IdemDecision, IdemTable, IdemToken, OpenParamsMeta, ParamsParseError, PeerPerson, PeerSelector,
    PersonDirectory, PersonId, PersonResolver, PolicyCtx, PolicyDir, PolicyError, PolicyRule, PolicyTable, SVC_APPROVE, SVC_FILES_PUSH,
    SVC_TASK_DISPATCH, SVC_TERM_ATTACH, SVC_TERM_INPUT, ServiceId, TcpForwardAllowlist, TicketGrant, TicketQuery, TicketVerifier,
    canonicalize_addr, forbidden_tcp_target_reason, parse_open_params,
};
use pa_proto::id::{Fpr, Kind, NetGenesis, RosterState};

use PolicyDir::{Inbound, Outbound};

const NET_PUB_A: NetGenesis = NetGenesis([0x0a; 32]);
const NET_PUB_B: NetGenesis = NetGenesis([0x0b; 32]);
const NET_CORP: NetGenesis = NetGenesis([0x0c; 32]);

const ALICE_DEV: Fpr = Fpr([0x11; 32]);
const ALICE_DEV2: Fpr = Fpr([0x15; 32]);
const ALICE_NODE: Fpr = Fpr([0x12; 32]);
const ALICE_NODE2: Fpr = Fpr([0x13; 32]);
const ALICE_WEB: Fpr = Fpr([0x14; 32]);
const BOB_DEV: Fpr = Fpr([0x21; 32]);
const BOB_NODE: Fpr = Fpr([0x22; 32]);

struct ManualClock {
    wall: AtomicU64,
}

impl ManualClock {
    fn new(wall_ms: u64) -> Arc<ManualClock> {
        Arc::new(ManualClock { wall: AtomicU64::new(wall_ms) })
    }

    fn advance(&self, delta_ms: u64) {
        self.wall.fetch_add(delta_ms, Ordering::SeqCst);
    }
}

impl GateClock for ManualClock {
    fn wall_ms(&self) -> u64 {
        self.wall.load(Ordering::SeqCst)
    }
}

fn mk_peer(cid: &str, fpr: Fpr, kind: Kind) -> GatePeer {
    GatePeer { cid: cid.into(), fpr, kind }
}

/// 1. `PolicyTable::default_for_net` 全 8 个核心服务矩阵精确核对（对齐 `docs/specs/gate-policy.md` §3.2）。
#[test]
fn default_for_net_matches_spec_matrix_exhaustively() {
    let node_tbl = PolicyTable::default_for_net(NET_PUB_B, ALICE_NODE, Kind::Node);
    let dev_tbl = PolicyTable::default_for_net(NET_PUB_B, ALICE_DEV, Kind::Device);
    let web_tbl = PolicyTable::default_for_net(NET_PUB_B, ALICE_WEB, Kind::Web);

    // Web 默认表为空
    assert_eq!(web_tbl.rules().count(), 0);

    let check = |tbl: &PolicyTable, local_fpr, local_kind, dir, svc: &ServiceId, peer_fpr, peer_kind, person| {
        let c = PolicyCtx::new(NET_PUB_B, local_fpr, local_kind, dir, svc.clone(), mk_peer("p", peer_fpr, peer_kind), person);
        tbl.allows(&c)
    };

    // Node 入站：8 个核心服务逐一验证
    for svc in &CORE_SERVICES {
        let same_dev = check(&node_tbl, ALICE_NODE, Kind::Node, Inbound, svc, ALICE_DEV, Kind::Device, PeerPerson::Same);
        let same_node = check(&node_tbl, ALICE_NODE, Kind::Node, Inbound, svc, ALICE_NODE2, Kind::Node, PeerPerson::Same);
        let cross_no = check(&node_tbl, ALICE_NODE, Kind::Node, Inbound, svc, BOB_DEV, Kind::Device, PeerPerson::Cross { ticket: false });
        let cross_yes_dev =
            check(&node_tbl, ALICE_NODE, Kind::Node, Inbound, svc, BOB_DEV, Kind::Device, PeerPerson::Cross { ticket: true });
        let cross_yes_node =
            check(&node_tbl, ALICE_NODE, Kind::Node, Inbound, svc, BOB_NODE, Kind::Node, PeerPerson::Cross { ticket: true });
        let same_web = check(&node_tbl, ALICE_NODE, Kind::Node, Inbound, svc, ALICE_WEB, Kind::Web, PeerPerson::Same);

        assert!(!same_web, "Web 对端绝不允许入站 {svc}");
        assert!(!cross_no, "跨人无票绝不允许入站 {svc}");

        let (exp_dev, exp_node, exp_cross_ticket) = match svc.as_str() {
            "term.attach" | "term.input" | "approve" | "screen.view" | "screen.input" => (true, false, false),
            "files.push" => (true, true, false),
            "task.dispatch" => (true, true, true),
            "fwd.tcp" => (false, false, false),
            other => panic!("unexpected core service {other}"),
        };
        assert_eq!(same_dev, exp_dev, "node inbound {svc} from same device");
        assert_eq!(same_node, exp_node, "node inbound {svc} from same node");
        assert_eq!(cross_yes_dev, exp_cross_ticket, "node inbound {svc} from cross device with ticket");
        assert_eq!(cross_yes_node, exp_cross_ticket, "node inbound {svc} from cross node with ticket");
    }

    // Node 出站：只能向同人 node 发 task.dispatch / files.push，或持票跨人 task.dispatch；绝不向 device 推 files.push！
    for svc in &CORE_SERVICES {
        let to_dev = check(&node_tbl, ALICE_NODE, Kind::Node, Outbound, svc, ALICE_DEV, Kind::Device, PeerPerson::Same);
        let to_node = check(&node_tbl, ALICE_NODE, Kind::Node, Outbound, svc, ALICE_NODE2, Kind::Node, PeerPerson::Same);
        let to_cross_yes =
            check(&node_tbl, ALICE_NODE, Kind::Node, Outbound, svc, BOB_NODE, Kind::Node, PeerPerson::Cross { ticket: true });
        let to_cross_dev_yes =
            check(&node_tbl, ALICE_NODE, Kind::Node, Outbound, svc, BOB_DEV, Kind::Device, PeerPerson::Cross { ticket: true });
        let to_cross_no =
            check(&node_tbl, ALICE_NODE, Kind::Node, Outbound, svc, BOB_NODE, Kind::Node, PeerPerson::Cross { ticket: false });
        assert!(!to_dev, "node 默认不得向 device 出站 {svc}");
        assert!(!to_cross_dev_yes, "node 绝不能跨人向 device 出站 {svc}（防权限倒挂）");
        assert!(!to_cross_no, "跨人无票不得出站 {svc}");
        let (exp_node, exp_cross) = match svc.as_str() {
            "task.dispatch" => (true, true),
            "files.push" => (true, false),
            _ => (false, false),
        };
        assert_eq!(to_node, exp_node, "node outbound {svc} to same node");
        assert_eq!(to_cross_yes, exp_cross, "node outbound {svc} to cross node with ticket");
    }

    // Device 入站：只允许同人 device 推 files.push，绝不允许 node 推 files.push，其余全拒！
    for svc in &CORE_SERVICES {
        let from_dev = check(&dev_tbl, ALICE_DEV, Kind::Device, Inbound, svc, ALICE_DEV2, Kind::Device, PeerPerson::Same);
        let from_node = check(&dev_tbl, ALICE_DEV, Kind::Device, Inbound, svc, ALICE_NODE, Kind::Node, PeerPerson::Same);
        let from_cross = check(&dev_tbl, ALICE_DEV, Kind::Device, Inbound, svc, BOB_DEV, Kind::Device, PeerPerson::Cross { ticket: true });
        assert!(!from_node, "device 默认绝不收 node 发起的 {svc}（files.push 方向防提权）");
        assert!(!from_cross, "device 默认不收跨人 {svc}");
        assert_eq!(from_dev, svc == &SVC_FILES_PUSH, "device inbound {svc} from same device");
    }

    // Device 出站：fwd.tcp 默认关，files.push 可到 node / device，其余 6 服务仅到同人 node（task.dispatch 可跨人带票且仅到 node）
    for svc in &CORE_SERVICES {
        let to_node = check(&dev_tbl, ALICE_DEV, Kind::Device, Outbound, svc, ALICE_NODE, Kind::Node, PeerPerson::Same);
        let to_dev = check(&dev_tbl, ALICE_DEV, Kind::Device, Outbound, svc, ALICE_DEV2, Kind::Device, PeerPerson::Same);
        let to_cross_yes =
            check(&dev_tbl, ALICE_DEV, Kind::Device, Outbound, svc, BOB_NODE, Kind::Node, PeerPerson::Cross { ticket: true });
        let to_cross_dev_yes =
            check(&dev_tbl, ALICE_DEV, Kind::Device, Outbound, svc, BOB_DEV, Kind::Device, PeerPerson::Cross { ticket: true });
        let to_cross_no =
            check(&dev_tbl, ALICE_DEV, Kind::Device, Outbound, svc, BOB_NODE, Kind::Node, PeerPerson::Cross { ticket: false });
        assert!(!to_cross_no);
        assert!(!to_cross_dev_yes, "device 绝不能跨人向 device 发 {svc}（防权限倒挂）");
        let (exp_node, exp_dev, exp_cross) = match svc.as_str() {
            "fwd.tcp" => (false, false, false),
            "files.push" => (true, true, false),
            "task.dispatch" => (true, false, true),
            _ => (true, false, false),
        };
        assert_eq!(to_node, exp_node, "device outbound {svc} to same node");
        assert_eq!(to_dev, exp_dev, "device outbound {svc} to same device");
        assert_eq!(to_cross_yes, exp_cross, "device outbound {svc} to cross node with ticket");
    }

    // 硬编码不变量：fwd.tcp 绝不允许 Node → Device 反向、Node → Node 或 Device → Device（配置期 + 判定期双拒）
    let mut fwd_tbl = PolicyTable::new();
    assert_eq!(
        fwd_tbl.insert(PolicyRule::same_person(
            NET_PUB_B,
            ALICE_DEV,
            Inbound,
            pa_gate::SVC_FWD_TCP,
            PeerSelector::SamePersonKind(Kind::Node)
        )),
        Err(PolicyError::Inconsistent)
    );
    assert_eq!(
        fwd_tbl.insert(PolicyRule::same_person(
            NET_PUB_B,
            ALICE_NODE,
            Outbound,
            pa_gate::SVC_FWD_TCP,
            PeerSelector::SamePersonKind(Kind::Device)
        )),
        Err(PolicyError::Inconsistent)
    );
    // 即使配最宽的 SamePerson，allows 依然只放行 Device → Node，硬拒其余三种组合
    fwd_tbl.insert(PolicyRule::same_person(NET_PUB_B, ALICE_DEV, Inbound, pa_gate::SVC_FWD_TCP, PeerSelector::SamePerson)).unwrap();
    fwd_tbl.insert(PolicyRule::same_person(NET_PUB_B, ALICE_NODE, Outbound, pa_gate::SVC_FWD_TCP, PeerSelector::SamePerson)).unwrap();
    fwd_tbl.insert(PolicyRule::same_person(NET_PUB_B, ALICE_NODE, Inbound, pa_gate::SVC_FWD_TCP, PeerSelector::SamePerson)).unwrap();
    fwd_tbl.insert(PolicyRule::same_person(NET_PUB_B, ALICE_DEV, Outbound, pa_gate::SVC_FWD_TCP, PeerSelector::SamePerson)).unwrap();
    assert!(!check(&fwd_tbl, ALICE_DEV, Kind::Device, Inbound, &pa_gate::SVC_FWD_TCP, ALICE_NODE, Kind::Node, PeerPerson::Same));
    assert!(!check(&fwd_tbl, ALICE_NODE, Kind::Node, Outbound, &pa_gate::SVC_FWD_TCP, ALICE_DEV, Kind::Device, PeerPerson::Same));
    assert!(!check(&fwd_tbl, ALICE_NODE, Kind::Node, Inbound, &pa_gate::SVC_FWD_TCP, ALICE_NODE2, Kind::Node, PeerPerson::Same));
    assert!(!check(&fwd_tbl, ALICE_DEV, Kind::Device, Outbound, &pa_gate::SVC_FWD_TCP, ALICE_DEV2, Kind::Device, PeerPerson::Same));
    assert!(check(&fwd_tbl, ALICE_NODE, Kind::Node, Inbound, &pa_gate::SVC_FWD_TCP, ALICE_DEV, Kind::Device, PeerPerson::Same));
    assert!(check(&fwd_tbl, ALICE_DEV, Kind::Device, Outbound, &pa_gate::SVC_FWD_TCP, ALICE_NODE, Kind::Node, PeerPerson::Same));

    // 选择器偏序收窄验证：SamePerson → SamePersonKind / Member 合法；放宽或 CrossPerson 单独转 Member(Ticket) 拒
    let mut base_t = PolicyTable::new();
    base_t.insert(PolicyRule::same_person(NET_PUB_B, ALICE_NODE, Inbound, SVC_TERM_ATTACH, PeerSelector::SamePerson)).unwrap();
    base_t.insert(PolicyRule::cross_ticket(NET_PUB_B, ALICE_NODE, Inbound, SVC_TASK_DISPATCH, PeerSelector::CrossPerson)).unwrap();
    let mut narrow_ok = PolicyTable::new();
    narrow_ok
        .insert(PolicyRule::same_person(NET_PUB_B, ALICE_NODE, Inbound, SVC_TERM_ATTACH, PeerSelector::SamePersonKind(Kind::Device)))
        .unwrap();
    assert!(narrow_ok.is_tightening_of(&base_t));
    let mut narrow_member = PolicyTable::new();
    narrow_member
        .insert(PolicyRule::same_person(NET_PUB_B, ALICE_NODE, Inbound, SVC_TERM_ATTACH, PeerSelector::Member(ALICE_DEV)))
        .unwrap();
    assert!(narrow_member.is_tightening_of(&base_t));
    assert!(!base_t.is_tightening_of(&narrow_ok), "SamePersonKind 放宽回 SamePerson 必须被拒");
    // CrossPerson 单独不能收窄成 Member(Ticket)（因为后者附带同人权限，属于放宽）
    let mut widen_cross = PolicyTable::new();
    widen_cross.insert(PolicyRule::cross_ticket(NET_PUB_B, ALICE_NODE, Inbound, SVC_TASK_DISPATCH, PeerSelector::Member(BOB_DEV))).unwrap();
    assert!(!widen_cross.is_tightening_of(&base_t));

    // TicketGrant 默认 direct = false
    assert!(!TicketGrant::default().direct);
    assert!(!TicketGrant::new("tk-1").direct);
}

/// 2. 两人防枚举：跨人攻击者在任意名册状态下探测全部核心服务，返回错误恒为同一个 `GateError::Denied`。
#[test]
fn two_person_anti_enumeration_across_all_services_and_roster_states() {
    let persons = PersonDirectory::new();
    let alice = PersonId::new("alice").unwrap();
    let bob = PersonId::new("bob").unwrap();
    persons.set_owner(NET_PUB_A, ALICE_NODE, alice.clone()).unwrap();
    persons.set_owner(NET_PUB_A, ALICE_DEV, alice).unwrap();
    persons.set_owner(NET_PUB_A, BOB_DEV, bob.clone()).unwrap();
    persons.set_owner(NET_PUB_A, BOB_NODE, bob).unwrap();

    assert!(persons.is_same_person(NET_PUB_A, &ALICE_NODE, &ALICE_DEV));
    assert!(!persons.is_same_person(NET_PUB_A, &ALICE_NODE, &BOB_DEV));
    // 跨网即便同一个 FPR 也不算同人（因为 NET_PUB_B 未登记归属，fail-closed）
    assert!(!persons.is_same_person(NET_PUB_B, &ALICE_NODE, &ALICE_DEV));

    let tbl = PolicyTable::default_for_net(NET_PUB_A, ALICE_NODE, Kind::Node);
    for state in [RosterState::CaughtUp, RosterState::Behind, RosterState::Frozen, RosterState::HomeUnreachable] {
        for svc in &CORE_SERVICES {
            // 跨人无票探测任何已注册或未注册服务：永远是 Denied，不泄露名册状态也不泄露服务存在性
            let c_bob = PolicyCtx::new(
                NET_PUB_A,
                ALICE_NODE,
                Kind::Node,
                Inbound,
                svc.clone(),
                mk_peer("bob-dev", BOB_DEV, Kind::Device),
                PeerPerson::Cross { ticket: false },
            );
            assert_eq!(tbl.decide(&c_bob, state), Err(GateError::Denied), "{svc} @ {state:?}");

            // 跨人即使拿着票，对 7 个不可票服务依然恒为 Denied
            if svc != &SVC_TASK_DISPATCH {
                let c_bob_tk = PolicyCtx::new(
                    NET_PUB_A,
                    ALICE_NODE,
                    Kind::Node,
                    Inbound,
                    svc.clone(),
                    mk_peer("bob-dev", BOB_DEV, Kind::Device),
                    PeerPerson::Cross { ticket: true },
                );
                assert_eq!(tbl.decide(&c_bob_tk, state), Err(GateError::Denied), "不可票 {svc} @ {state:?}");
            }
        }
    }
}

/// 3. 同机多身份互不串权 + 4. 跨网默认拒（`Net-Public-A` / `Net-Public-B` / `Net-Corp`）。
#[test]
fn multi_identity_and_multi_net_strict_isolation() {
    let mut tbl = PolicyTable::default_for_net(NET_PUB_B, ALICE_DEV, Kind::Device);
    tbl.add_defaults_for_identity(NET_PUB_B, ALICE_NODE, Kind::Node);
    tbl.add_defaults_for_identity(NET_CORP, ALICE_NODE2, Kind::Node);

    // 同机 device 身份不能借同机 node 身份的入站 term.attach 权限
    let dev_as_node = PolicyCtx::new(
        NET_PUB_B,
        ALICE_DEV,
        Kind::Device,
        Inbound,
        SVC_TERM_ATTACH,
        mk_peer("d", ALICE_DEV, Kind::Device),
        PeerPerson::Same,
    );
    assert_eq!(tbl.decide(&dev_as_node, RosterState::CaughtUp), Err(GateError::Denied));
    assert!(!tbl.has_inbound(&NET_PUB_B, &ALICE_DEV, &SVC_TERM_ATTACH));
    assert!(tbl.has_inbound(&NET_PUB_B, &ALICE_NODE, &SVC_TERM_ATTACH));

    // 同机 node 身份不能借同机 device 身份的出站 term.input 权限
    let node_out_action = PolicyCtx::new(
        NET_PUB_B,
        ALICE_NODE,
        Kind::Node,
        Outbound,
        SVC_TERM_INPUT,
        mk_peer("n2", ALICE_NODE2, Kind::Node),
        PeerPerson::Same,
    );
    assert_eq!(tbl.decide(&node_out_action, RosterState::CaughtUp), Err(GateError::Denied));

    // 跨网默认拒：ALICE_NODE 在 NET_PUB_B 的权限在 NET_CORP 和 NET_PUB_A 下全无效
    for other_net in [NET_PUB_A, NET_CORP] {
        let cross_net = PolicyCtx::new(
            other_net,
            ALICE_NODE,
            Kind::Node,
            Inbound,
            SVC_TERM_ATTACH,
            mk_peer("dev", ALICE_DEV, Kind::Device),
            PeerPerson::Same,
        );
        assert_eq!(tbl.decide(&cross_net, RosterState::CaughtUp), Err(GateError::Denied));
        assert!(!tbl.has_inbound(&other_net, &ALICE_NODE, &SVC_TERM_ATTACH));
    }
}

/// 5. `Kind::Web` 四重禁入策略验证。
#[test]
fn kind_web_is_unconditionally_denied_in_policy() {
    let mut t = PolicyTable::new();
    // 配置期禁止选择 Kind::Web
    assert_eq!(
        t.insert(PolicyRule::same_person(NET_PUB_A, ALICE_NODE, Inbound, SVC_TERM_ATTACH, PeerSelector::SamePersonKind(Kind::Web))),
        Err(PolicyError::Inconsistent)
    );
    // 即便配了宽松的 SamePerson 或直接点名 Member(ALICE_WEB)，判定期依然硬拒 Web
    t.insert(PolicyRule::same_person(NET_PUB_A, ALICE_NODE, Inbound, SVC_TERM_ATTACH, PeerSelector::SamePerson)).unwrap();
    t.insert(PolicyRule::same_person(NET_PUB_A, ALICE_NODE, Inbound, SVC_FILES_PUSH, PeerSelector::Member(ALICE_WEB))).unwrap();
    t.insert(PolicyRule::same_person(NET_PUB_A, ALICE_WEB, Outbound, SVC_TERM_ATTACH, PeerSelector::SamePerson)).unwrap();

    let web_peer =
        PolicyCtx::new(NET_PUB_A, ALICE_NODE, Kind::Node, Inbound, SVC_TERM_ATTACH, mk_peer("w", ALICE_WEB, Kind::Web), PeerPerson::Same);
    let web_member =
        PolicyCtx::new(NET_PUB_A, ALICE_NODE, Kind::Node, Inbound, SVC_FILES_PUSH, mk_peer("w", ALICE_WEB, Kind::Web), PeerPerson::Same);
    let web_local =
        PolicyCtx::new(NET_PUB_A, ALICE_WEB, Kind::Web, Outbound, SVC_TERM_ATTACH, mk_peer("n", ALICE_NODE, Kind::Node), PeerPerson::Same);
    for c in [web_peer, web_member, web_local] {
        assert!(!t.allows(&c));
        assert_eq!(t.decide(&c, RosterState::CaughtUp), Err(GateError::Denied));
    }
}

/// 6. 幂等表全维度对抗测试：`(net, local_identity)` 隔离、正负时钟偏差 `at + off_ms`、冷启动拒、满额不淘汰、TTL 回收、JSON 严格解析。
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn idempotency_table_isolation_clock_skew_quota_and_parser() {
    let clock = ManualClock::new(1_700_000_000_000);
    let cfg = IdemConfig {
        ttl: Duration::from_secs(600),
        max_future: Duration::from_secs(120),
        boot_margin: Duration::from_secs(10),
        cold_boot_wait: Duration::from_secs(120),
        max_per_peer: 2,
        max_total: 10,
        require_on_side_effect: false,
    };
    let tbl = IdemTable::new(cfg, clock.clone());

    // 启动 5s 内：无 off_ms 一律 Stale；有 off_ms 但 at_local < boot + 10s 也 Stale
    clock.advance(5_000);
    tokio::time::advance(Duration::from_secs(5)).await;
    let t0 = IdemToken { at: clock.wall_ms(), id: [1; 16], h: [0x11; 32] };
    assert!(matches!(tbl.check_and_begin(NET_PUB_A, ALICE_NODE, ALICE_DEV, SVC_APPROVE, t0, None), IdemDecision::Stale));
    assert!(matches!(tbl.check_and_begin(NET_PUB_A, ALICE_NODE, ALICE_DEV, SVC_APPROVE, t0, Some(0)), IdemDecision::Stale));

    // 启动 20s 后：无 off_ms 仍在 120s 冷启动窗口内 → Stale
    clock.advance(15_000);
    tokio::time::advance(Duration::from_secs(15)).await;
    let now = clock.wall_ms();
    assert!(matches!(
        tbl.check_and_begin(NET_PUB_A, ALICE_NODE, ALICE_DEV, SVC_APPROVE, IdemToken { at: now, id: [1; 16], h: [0x11; 32] }, None),
        IdemDecision::Stale
    ));

    // 正负时钟偏差验证（pa-link 口径 off_ms = local_wall - peer_wall，故 at_local = at + off_ms）：
    // (a) 对方钟快 10 分钟（peer_wall = local + 600s → off = -600_000）：对方刚签发的 at = now + 600_000 必须换算回 now 并通过！
    let fast_peer_tok = IdemToken { at: now + 600_000, id: [0x10; 16], h: [0xaa; 32] };
    let h_fast = match tbl.check_and_begin(NET_PUB_A, ALICE_NODE, ALICE_DEV, SVC_APPROVE, fast_peer_tok, Some(-600_000)) {
        IdemDecision::Proceed(mut h) => {
            h.mark_completed("fast-ok");
            h
        }
        other => panic!("fast peer clock should be normalized by at + off_ms, got {other:?}"),
    };
    drop(h_fast);
    // 若错误写成 at - off_ms，会算成 now + 1200s（> max_future 120s）而误拒；再重放必须命 dup 且带摘要
    match tbl.check_and_begin(NET_PUB_A, ALICE_NODE, ALICE_DEV, SVC_APPROVE, fast_peer_tok, Some(-600_000)) {
        IdemDecision::Duplicate { summary } => assert_eq!(summary, "fast-ok"),
        other => panic!("expected Duplicate, got {other:?}"),
    }

    // (b) 对方钟慢 10 分钟（peer_wall = local - 600s → off = +600_000）：对方刚签发的 at = now - 600_000 换算回 now 通过！
    let slow_peer_tok = IdemToken { at: now - 600_000, id: [0x11; 16], h: [0xbb; 32] };
    let mut h_slow = match tbl.check_and_begin(NET_PUB_A, ALICE_NODE, ALICE_DEV, SVC_APPROVE, slow_peer_tok, Some(600_000)) {
        IdemDecision::Proceed(h) => h,
        other => panic!("slow peer clock should be normalized by at + off_ms, got {other:?}"),
    };
    h_slow.mark_completed("slow-ok");
    drop(h_slow);

    // (c) 对方发超过未来 120s 的 at：Stale
    let future_tok = IdemToken { at: now + 121_000, id: [0x12; 16], h: [0xcc; 32] };
    assert!(matches!(tbl.check_and_begin(NET_PUB_A, ALICE_NODE, ALICE_DEV, SVC_APPROVE, future_tok, Some(0)), IdemDecision::Stale));

    // (d) 满额拒新（max_per_peer = 2，已有 0x10 和 0x11 两条），绝不淘汰自己或他人！
    let third_tok = IdemToken { at: now, id: [0x13; 16], h: [0xdd; 32] };
    assert!(matches!(tbl.check_and_begin(NET_PUB_A, ALICE_NODE, ALICE_DEV, SVC_APPROVE, third_tok, Some(0)), IdemDecision::QuotaExceeded));
    // 验证旧条目未被淘汰
    assert!(matches!(
        tbl.check_and_begin(NET_PUB_A, ALICE_NODE, ALICE_DEV, SVC_APPROVE, fast_peer_tok, Some(-600_000)),
        IdemDecision::Duplicate { .. }
    ));

    // (e) 按 (net, local_identity, peer) 隔离：同一个 id 在不同网、同机不同本地身份、不同对端互不串扰！
    assert!(matches!(
        tbl.check_and_begin(NET_PUB_B, ALICE_NODE, ALICE_DEV, SVC_APPROVE, fast_peer_tok, Some(-600_000)),
        IdemDecision::Proceed(_)
    ));
    assert!(matches!(
        tbl.check_and_begin(NET_PUB_A, ALICE_NODE2, ALICE_DEV, SVC_APPROVE, fast_peer_tok, Some(-600_000)),
        IdemDecision::Proceed(_)
    ));
    assert!(matches!(
        tbl.check_and_begin(NET_PUB_A, ALICE_NODE, BOB_DEV, SVC_APPROVE, fast_peer_tok, Some(-600_000)),
        IdemDecision::Proceed(_)
    ));

    // (f) 防重放边界验证：
    //     1) 精确边界 now_wall == t0 + ttl（差一测试）：slow_peer_tok 恰在 +600s 必须判 Stale，绝不剪掉旧条目二次执行；
    //     2) off_ms 漂移增大：+605s 时 off_ms 增大 10s（at_local > now - ttl），仍被 max_future 护城河拦为 Duplicate；
    //     3) 钟快对端 + off_ms 回退 None：+605s 时 fast_peer_tok（原 token.at = t0 + 600s）无 off_ms 仍拦为 Duplicate！
    clock.advance(600_000);
    tokio::time::advance(Duration::from_secs(600)).await;
    assert!(
        matches!(tbl.check_and_begin(NET_PUB_A, ALICE_NODE, ALICE_DEV, SVC_APPROVE, slow_peer_tok, Some(600_000)), IdemDecision::Stale),
        "精确边界 at_local == now - ttl 必须判 Stale"
    );
    clock.advance(5_000);
    tokio::time::advance(Duration::from_secs(5)).await;
    assert!(
        matches!(
            tbl.check_and_begin(NET_PUB_A, ALICE_NODE, ALICE_DEV, SVC_APPROVE, slow_peer_tok, Some(610_000)),
            IdemDecision::Duplicate { .. }
        ),
        "off_ms 漂移增大时绝不能提前回收条目导致二次执行"
    );
    assert!(
        matches!(tbl.check_and_begin(NET_PUB_A, ALICE_NODE, ALICE_DEV, SVC_APPROVE, fast_peer_tok, None), IdemDecision::Duplicate { .. }),
        "钟快对端回退无 off_ms 时绝不能提前回收条目导致二次执行"
    );

    // 越过完整保留期（ttl + max_future = 720s）后，slow_peer_tok 过期回收，配额释放！
    clock.advance(120_000);
    tokio::time::advance(Duration::from_secs(120)).await;
    let fresh_tok = IdemToken { at: clock.wall_ms(), id: [0x14; 16], h: [0xee; 32] };
    assert!(matches!(tbl.check_and_begin(NET_PUB_A, ALICE_NODE, ALICE_DEV, SVC_APPROVE, fresh_tok, None), IdemDecision::Proceed(_)));

    // (g) OPEN 参数严格解析对抗
    let valid_p = fresh_tok.to_json_params();
    assert_eq!(parse_open_params(&valid_p).unwrap().idem, Some(fresh_tok));
    let with_extra =
        format!(r#"{{"cmd":"run","idem":{{"at":{},"id":"{}","h":"{}"}},"ticket":"tk-9"}}"#, fresh_tok.at, "14".repeat(16), "ee".repeat(32));
    let parsed_extra = parse_open_params(with_extra.as_bytes()).unwrap();
    assert_eq!(parsed_extra.idem, Some(fresh_tok));
    assert_eq!(parsed_extra.ticket.as_deref(), Some(b"tk-9".as_slice()));

    // 畸形 / 大写 hex / 缺字段 / 多余未知字段 / 重复 idem 键 / 深层嵌套炸弹 / 超 8192 字节全拒
    assert_eq!(parse_open_params(br#"{"idem":null}"#), Err(ParamsParseError::MalformedIdem));
    assert_eq!(
        parse_open_params(format!(r#"{{"idem":{{"at":1,"id":"{}","h":"{}"}}}}"#, "AA".repeat(16), "bb".repeat(32)).as_bytes()),
        Err(ParamsParseError::MalformedIdem)
    );
    assert_eq!(
        parse_open_params(format!(r#"{{"idem":{{"at":1,"id":"{}","h":"{}","x":1}}}}"#, "aa".repeat(16), "bb".repeat(32)).as_bytes()),
        Err(ParamsParseError::MalformedIdem)
    );
    let dup_idem = format!(
        r#"{{"idem":{{"at":1,"id":"{}","h":"{}"}},"idem":{{"at":2,"id":"{}","h":"{}"}}}}"#,
        "aa".repeat(16),
        "bb".repeat(32),
        "cc".repeat(16),
        "dd".repeat(32)
    );
    assert_eq!(parse_open_params(dup_idem.as_bytes()), Err(ParamsParseError::MalformedIdem));
    // Unicode 转义键名走私防护：\u0069dem 解码后就是 "idem"，既能正常解析，也不能绕过重复键检查
    let escaped_idem = format!(r#"{{"\u0069dem":{{"at":{},"id":"{}","h":"{}"}}}}"#, fresh_tok.at, "14".repeat(16), "ee".repeat(32));
    assert_eq!(parse_open_params(escaped_idem.as_bytes()).unwrap().idem, Some(fresh_tok));
    let smuggled_dup = format!(
        r#"{{"\u0069dem":{{"at":1,"id":"{}","h":"{}"}},"idem":{{"at":2,"id":"{}","h":"{}"}}}}"#,
        "aa".repeat(16),
        "bb".repeat(32),
        "cc".repeat(16),
        "dd".repeat(32)
    );
    assert_eq!(parse_open_params(smuggled_dup.as_bytes()), Err(ParamsParseError::MalformedIdem));
    let deep = format!("{}{}", "[".repeat(40), "]".repeat(40));
    assert_eq!(parse_open_params(deep.as_bytes()), Err(ParamsParseError::TooDeep));
    let too_big = vec![b' '; 8193];
    assert_eq!(parse_open_params(&too_big), Err(ParamsParseError::TooLong));
}

/// OPEN 参数解析各层的检查范围（`docs/specs/gate-policy.md` §6）：网关只为自己读的 `idem`、`ticket` 消除歧义，
/// 这两个键和 `idem` 对象内部从严；其余顶层键属于应用，只查语法，不拒未知键、也不查重复。
#[test]
fn open_params_strict_on_gate_keys_and_passes_app_keys_through() {
    use ParamsParseError::{InvalidJson, MalformedIdem, MalformedTicket, TooDeep};
    let (id, h) = ("aa".repeat(16), "bb".repeat(32));
    let want = IdemToken { at: 7, id: [0xaa; 16], h: [0xbb; 32] };
    let none = OpenParamsMeta::default();

    // `ticket` 重复即拒，转义写法的键名解码后也算同一个键
    assert_eq!(parse_open_params(br#"{"ticket":"t1","ticket":"t2"}"#), Err(MalformedTicket));
    assert_eq!(parse_open_params(br#"{"ticket":null,"ticket":"t2"}"#), Err(MalformedTicket));
    assert_eq!(parse_open_params(br#"{"\u0074icket":"t1","ticket":"t2"}"#), Err(MalformedTicket));
    // `ticket` 只能是非空字符串（≤ 4096 字节）或 `null`
    assert_eq!(parse_open_params(br#"{"ticket":""}"#), Err(MalformedTicket));
    assert_eq!(parse_open_params(br#"{"ticket":1}"#), Err(MalformedTicket));
    assert_eq!(parse_open_params(br#"{"ticket":null}"#), Ok(none.clone()));
    let at_max = format!(r#"{{"ticket":"{}"}}"#, "t".repeat(4096));
    assert_eq!(parse_open_params(at_max.as_bytes()).unwrap().ticket.map(|t| t.len()), Some(4096));
    let over = format!(r#"{{"ticket":"{}"}}"#, "t".repeat(4097));
    assert_eq!(parse_open_params(over.as_bytes()), Err(MalformedTicket));

    // `idem` 对象内：重复、缺少都拒；`at` 不带符号、小数、指数、前导零，也不能超出 u64
    let dup_at = format!(r#"{{"idem":{{"at":1,"at":2,"id":"{id}","h":"{h}"}}}}"#);
    assert_eq!(parse_open_params(dup_at.as_bytes()), Err(MalformedIdem));
    let dup_h = format!(r#"{{"idem":{{"at":1,"id":"{id}","h":"{h}","h":"{h}"}}}}"#);
    assert_eq!(parse_open_params(dup_h.as_bytes()), Err(MalformedIdem));
    let missing_h = format!(r#"{{"idem":{{"at":1,"id":"{id}"}}}}"#);
    assert_eq!(parse_open_params(missing_h.as_bytes()), Err(MalformedIdem));
    for bad_at in ["-1", "1.0", "1e3", "01", "18446744073709551616", "\"1\""] {
        let s = format!(r#"{{"idem":{{"at":{bad_at},"id":"{id}","h":"{h}"}}}}"#);
        assert_eq!(parse_open_params(s.as_bytes()), Err(MalformedIdem), "at = {bad_at}");
    }

    // 其余顶层键：未知键放行，重复也放行，值里嵌套对象的重复键同样不管；网关读到的 `idem`、`ticket` 不受影响
    let app = format!(r#"{{"cmd":"a","cmd":"b","opts":{{"k":1,"k":2}},"idem":{{"at":7,"id":"{id}","h":"{h}"}},"ticket":"tk"}}"#);
    let meta = parse_open_params(app.as_bytes()).unwrap();
    assert_eq!(meta.idem, Some(want));
    assert_eq!(meta.ticket.as_deref(), Some(b"tk".as_slice()));
    // 只认顶层：值里嵌套的 `idem`、`ticket` 不当回事
    assert_eq!(parse_open_params(br#"{"x":{"idem":"junk","ticket":""}}"#), Ok(none.clone()));
    // 应用键的值也要语法合法
    assert_eq!(parse_open_params(br#"{"cmd":tru}"#), Err(InvalidJson));

    // 空参数和顶层不是对象的都不算错，当作没有 `idem`、`ticket`
    let not_object: [&[u8]; 6] = [b"", b"[]", b"1", b"null", br#""idem""#, br#"[{"idem":{"at":1}}]"#];
    for s in not_object {
        assert_eq!(parse_open_params(s), Ok(none.clone()), "{}", String::from_utf8_lossy(s));
    }
    // 尾随垃圾、非 UTF-8 都拒
    assert_eq!(parse_open_params(b"{} x"), Err(InvalidJson));
    assert_eq!(parse_open_params(b"{}{}"), Err(InvalidJson));
    assert_eq!(parse_open_params(b"{\"a\":\"\xff\"}"), Err(InvalidJson));

    // 深度边界：顶层值算第 0 层，每进一层对象或数组加 1；第 32 层上的值还收，第 33 层上的任何值都拒
    let nest = |n: usize, inner: &str| format!("{}{inner}{}", "[".repeat(n), "]".repeat(n));
    assert_eq!(parse_open_params(nest(33, "").as_bytes()), Ok(none.clone()));
    assert_eq!(parse_open_params(nest(34, "").as_bytes()), Err(TooDeep));
    assert_eq!(parse_open_params(nest(32, "1").as_bytes()), Ok(none.clone()));
    assert_eq!(parse_open_params(nest(33, "1").as_bytes()), Err(TooDeep));
    assert_eq!(parse_open_params(format!(r#"{{"x":{}}}"#, nest(32, "")).as_bytes()), Ok(none));
    assert_eq!(parse_open_params(format!(r#"{{"x":{}}}"#, nest(33, "")).as_bytes()), Err(TooDeep));
}

/// 7. `DerivedScope` 单调收敛与 `TcpForwardAllowlist` 硬禁地址对抗测试。
#[test]
fn derived_scope_and_tcp_forward_allowlist_hard_rules() {
    let ro = DerivedScope::read_only(Some(10_000));
    let rw = DerivedScope::read_write(Some(10_000));
    let act = DerivedScope::action(Some(10_000));
    assert!(ro.is_subset_of(&rw));
    assert!(rw.is_subset_of(&act));
    assert!(!rw.is_subset_of(&ro));
    assert!(!act.is_subset_of(&rw));
    // 不能延长或去掉父级到期时刻
    assert!(!DerivedScope::read_only(None).is_subset_of(&ro));
    assert!(!DerivedScope::read_only(Some(10_001)).is_subset_of(&ro));
    assert!(DerivedScope::read_only(Some(9_999)).is_subset_of(&ro));

    // fwd.tcp 地址规范化与硬禁清单（docs/specs/gate-policy.md §7.2）
    let forbidden = [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 80),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 1, 2, 3)), 80),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 80),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 0),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 80),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)), 80),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)), 80),
        // IPv4-mapped 绕过尝试：::ffff:169.254.169.254 与 ::ffff:0.0.0.0
        SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0xa9fe)), 80),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0)), 80),
    ];
    let mut al = TcpForwardAllowlist::new();
    for a in forbidden {
        assert!(forbidden_tcp_target_reason(a).is_some(), "应硬禁 {a}");
        assert!(matches!(al.allow(a), Err(DerivedError::TargetDenied(_))), "禁止登记 {a}");
        assert!(matches!(al.check(a), Err(DerivedError::TargetDenied(_))), "禁止放行 {a}");
    }

    // 回环逐个端口登记：只允许 127.0.0.1:3000，不放开 127.0.0.1:3001；保留口 127.0.0.1:18700 跨地址族封禁全部回环 IP 的 18700 端口
    let p3000 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3000);
    let p3001 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3001);
    let hub_port = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 18700);
    let hub_port_v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 18700);
    let hub_port_v4_2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 18700);
    let hub_port_mapped = SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 2)), 18700);
    let p3000_v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 1)), 3000);
    al.allow(hub_port_v6).unwrap();
    al.reserve_forbidden(hub_port);
    for blocked in [hub_port, hub_port_v6, hub_port_v4_2, hub_port_mapped] {
        assert!(matches!(al.allow(blocked), Err(DerivedError::TargetDenied(_))), "跨地址族回环保留口应被拒 {blocked}");
        assert!(matches!(al.check(blocked), Err(DerivedError::TargetDenied(_))), "已登记回环保留口应被清除 {blocked}");
    }
    al.allow(p3000).unwrap();
    assert_eq!(al.check(p3000), Ok(p3000));
    assert_eq!(al.check(p3000_v6), Ok(canonicalize_addr(p3000_v6)));
    assert!(matches!(al.check(p3001), Err(DerivedError::TargetDenied(_))));
}

/// 可中毒的自定义 `PersonResolver` + `TicketVerifier`（模拟外部自定义实现锁中毒后 fail-closed）。
struct PoisonableAuth {
    inner: Mutex<bool>,
}

impl PoisonableAuth {
    fn new() -> Arc<Self> {
        Arc::new(Self { inner: Mutex::new(true) })
    }

    fn poison(&self) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = self.inner.lock();
            panic!("poison custom resolver/verifier");
        }));
    }
}

impl PersonResolver for PoisonableAuth {
    fn owner_of(&self, _net: NetGenesis, _member: &Fpr) -> Option<PersonId> {
        let _g = self.inner.lock().ok()?;
        PersonId::new("alice").ok()
    }
}

impl TicketVerifier for PoisonableAuth {
    fn verify(&self, _q: &TicketQuery<'_>) -> Option<TicketGrant> {
        let _g = self.inner.lock().ok()?;
        Some(TicketGrant::new("tk-custom"))
    }
}

/// 8. 真 `pa_e2e::SharedRoster` 端到端黑盒运行期测试（零 `pa_link` 导入）：
///    - 真名册注册 `dev`（Device）、`node`（Node）、`web`（Web）；
///    - `Gate::from_shared_roster` + `GateIdentity::from_member` + `Gate::add_node` 严格禁入 `Kind::Web`；
///    - 同机多身份 `dev` + `node` 通过 `PolicyTable::default_for_net` 走本机管道真实开流，且 `files.push` 方向防提权生效；
///    - 自定义 `PersonResolver` / `TicketVerifier` 锁中毒后 fail-closed，立即拒新开流并 RESET 在途通道。
#[tokio::test(flavor = "current_thread")]
async fn real_e2e_session_bars_kind_web_and_enforces_gate_runtime() {
    let now_ms = 1_700_000_000_000i64;
    let dev_id = pa_e2e::Identity::generate("dev-1").unwrap();
    let node_id = pa_e2e::Identity::generate("node-1").unwrap();
    let web_id = pa_e2e::Identity::generate("web-1").unwrap();
    let rk = pa_e2e::RecoveryKey::generate();

    let genesis = pa_e2e::Entry::genesis(&dev_id, &rk, now_ms);
    let mut local_roster = pa_e2e::Roster::new(genesis.hash());
    local_roster.apply(genesis.bytes()).unwrap();
    let e_node = local_roster.new_add(&dev_id, node_id.member(Kind::Node), now_ms + 1).unwrap();
    local_roster.apply(e_node.bytes()).unwrap();
    let e_web = local_roster.new_add(&dev_id, web_id.member(Kind::Web), now_ms + 2).unwrap();
    local_roster.apply(e_web.bytes()).unwrap();

    let net = NetGenesis(genesis.hash());
    let dev_fpr = dev_id.fpr();
    let node_fpr = node_id.fpr();

    let st = pa_e2e::new_state(dev_id.cid(), Some(&genesis));
    let (shared, mem_dev) = pa_e2e::SharedRoster::open_single_mem(
        dev_id,
        Some(&st),
        Box::new(pa_e2e::MemStore::new()),
        pa_e2e::SharedRosterConfig::default(),
        pa_e2e::MemberConfig::default(),
    )
    .unwrap();
    for (i, e) in [&genesis, &e_node, &e_web].into_iter().enumerate() {
        let seq = (i + 1) as i64;
        let _ = mem_dev.handle(&pa_e2e::Incoming { conv: pa_e2e::DEFAULT_ROSTER_CONV, seq, cseq: seq, from: "dev-1", body: e.bytes() });
    }
    shared.on_welcome(Some(3)).unwrap();

    let mut table = PolicyTable::default_for_net(net, dev_fpr, Kind::Device);
    table.add_defaults_for_identity(net, node_fpr, Kind::Node);

    let auth = PoisonableAuth::new();
    let opts = GateOptions::default().with_persons(auth.clone()).with_tickets(auth.clone());
    let gate = Gate::from_shared_roster(shared, table, GateConfig { quic_bind: None, ..GateConfig::default() }, opts).unwrap();
    assert_eq!(gate.net(), net);

    // 1. `Kind::Web` 即使真在名册里且私钥/FPR 全匹配，也绝不准进入 Gate
    let web_gate_id = GateIdentity::from_e2e(&web_id, Kind::Web);
    assert_eq!(gate.add_node(web_gate_id, vec![]).err(), Some(GateError::Denied), "真名册里的 Kind::Web 必须被 Gate::add_node 硬拒");

    // 2. 合法 Device 与 Node 挂载到同一 Gate
    let dev_gate_id = GateIdentity::from_member(mem_dev).unwrap();
    assert_eq!(dev_gate_id.fpr(), dev_fpr);
    let dev_node = gate.add_node(dev_gate_id, vec![]).unwrap();
    let node_node = gate.add_node(GateIdentity::from_e2e(&node_id, Kind::Node), vec![]).unwrap();

    // 3. `files.push` 方向防提权：dev 可向 node 推文件，但 node 绝不能向 dev 推文件；dev 也不能向 web 开流
    let handled = Arc::new(AtomicUsize::new(0));
    let h2 = handled.clone();
    let (ch_tx, mut ch_rx) = tokio::sync::mpsc::channel(4);
    node_node
        .serve(
            SVC_FILES_PUSH,
            GateHandler::new(move |req: GateRequest| {
                let h = h2.clone();
                let ch_tx = ch_tx.clone();
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    if let Ok(ch) = req.accept(br#"{"ok":true}"#).await {
                        let _ = ch_tx.send(ch).await;
                    }
                }
            }),
        )
        .unwrap();
    dev_node
        .serve(
            SVC_FILES_PUSH,
            GateHandler::new(|req: GateRequest| async move {
                let _ = req.accept(b"").await;
            }),
        )
        .unwrap();

    let ch = gate.open(&dev_fpr, "node-1", &SVC_FILES_PUSH, b"").await.unwrap();
    let _srv_ch = ch_rx.recv().await.unwrap();
    assert_eq!(ch.peer().cid, "node-1");
    assert_eq!(ch.data(), br#"{"ok":true}"#);
    assert_eq!(handled.load(Ordering::SeqCst), 1);

    // node → dev 推文件必须被策略硬拒
    assert_eq!(gate.open(&node_fpr, "dev-1", &SVC_FILES_PUSH, b"").await.err(), Some(GateError::Denied));
    // dev → web 任何服务必须被硬拒
    assert_eq!(gate.open(&dev_fpr, "web-1", &SVC_FILES_PUSH, b"").await.err(), Some(GateError::Denied));

    // 4. 自定义 PersonResolver/TicketVerifier 锁中毒 → fail-closed：拒绝新开流，trigger_recheck 后在途通道被 RESET
    auth.poison();
    assert_eq!(gate.open(&dev_fpr, "node-1", &SVC_FILES_PUSH, b"").await.err(), Some(GateError::Denied));
    gate.trigger_recheck();
    assert!(ch.is_closed(), "人层锁中毒后重判必须立即关闭在途通道");

    gate.close().await;
}

//! 网关内部进程内测试：使用 `pa-link` 的 `test-hooks`（假名册、假身份、本机管道 / 假 Hub）验证：
//! - 策略先于拨号、方向隔离、防枚举、身份核对与关闭；
//! - `GateConnPolicy` 热路径零反锁名册（用 panic 计数桩证明不触碰 `Roster::member`）、`ConnDecision { allow, direct }`；
//! - `GatedRoster` 按本地身份连接级过滤、绝不过滤自己、跨人无票与不在册/吊销不可区分、带有效票放行、Web 隐藏；
//! - 实时新鲜度监控：`HomeUnreachable` / `Frozen` / 对端吊销 / M2 改人 / 策略收紧 / M3 票撤销或到期立即 RESET 在途动作通道，
//!   同时 `HomeUnreachable` 放行已有会话数据类通道；`Behind` 遵守 2 分钟宽限期（中途追平不中断、超时必 RESET）；
//! - 端到端实时幂等去重（`dup` / `busy` / `stale` / `idem_conflict` / 失败前允许重试 / 未标 drop fail-closed / 满额拒新不淘汰 /
//!   正负时钟偏差 `at + off_ms` / 冷启动无 `off` 拒 `stale`）；
//! - 派生会话权限收敛（`screen.view` 禁派 `WebRtcInput`、多级子会话单调收窄）与父关子必关级联关闭；
//! - 全套安全状态锁中毒 fail-closed（`nodes` / `LocalIndex` / `PolicyStore` / `active` / `IdemTable` / `PersonDirectory` / `ChannelGuard`）。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pa_link::testkit::{FakeHub, FakeId, FakeRoster};
use pa_link::{ConnDir, ConnPolicy, ConnReq, ConnStage, LinkPeer, PeerInfo, Roster, RosterHead, ServiceReq};
use pa_proto::id::{Fpr, Kind, NetGenesis, RosterState};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch};

use crate::derived::ChannelGuard;
use crate::link::{GateConnPolicy, GatedRoster, LocalIndex, PolicyStore};
use crate::*;

use PolicyDir::{Inbound, Outbound};

fn cfg() -> GateConfig {
    GateConfig { quic_bind: None, ..GateConfig::default() }
}

fn ident(roster: &FakeRoster, id: Arc<FakeId>) -> GateIdentity {
    let fpr = roster.member(pa_link::LocalIdentity::cid(&*id)).map(|m| m.fpr).unwrap_or(Fpr([0; 32]));
    GateIdentity::from_link(id, fpr)
}

/// 可控墙钟 + tokio 单调钟（测试时钟偏差、冷启动、`Behind` 2 分钟宽限与票据到期）。
struct TestGateClock {
    wall_ms: AtomicU64,
}

impl TestGateClock {
    fn new(start_wall_ms: u64) -> Arc<TestGateClock> {
        Arc::new(TestGateClock { wall_ms: AtomicU64::new(start_wall_ms) })
    }

    fn advance_wall_ms(&self, delta: u64) {
        self.wall_ms.fetch_add(delta, Ordering::SeqCst);
    }
}

impl GateClock for TestGateClock {
    fn wall_ms(&self) -> u64 {
        self.wall_ms.load(Ordering::SeqCst)
    }
}

/// 可控测试验票器：支持预存/随包票据、撤销通知与 `direct` 配置。
struct FakeTicketVerifier {
    grants: Mutex<HashMap<(NetGenesis, Fpr, Fpr, PolicyDir), TicketGrant>>,
    tx: watch::Sender<u64>,
}

impl FakeTicketVerifier {
    fn new() -> Arc<FakeTicketVerifier> {
        let (tx, _) = watch::channel(0);
        Arc::new(FakeTicketVerifier { grants: Mutex::new(HashMap::new()), tx })
    }

    fn grant(&self, net: NetGenesis, local: Fpr, peer: Fpr, dir: PolicyDir, grant: TicketGrant) {
        self.grants.lock().unwrap().insert((net, local, peer, dir), grant);
        self.tx.send_modify(|v| *v = v.wrapping_add(1));
    }

    fn revoke(&self, net: NetGenesis, local: Fpr, peer: Fpr, dir: PolicyDir) {
        self.grants.lock().unwrap().remove(&(net, local, peer, dir));
        self.tx.send_modify(|v| *v = v.wrapping_add(1));
    }
}

impl TicketVerifier for FakeTicketVerifier {
    fn verify(&self, q: &TicketQuery<'_>) -> Option<TicketGrant> {
        let g = self.grants.lock().ok()?;
        let grant = g.get(&(q.net, q.local_identity, q.peer, q.dir))?.clone();
        if let Some(raw) = q.raw_ticket
            && raw != grant.ticket_id.as_bytes()
        {
            return None;
        }
        Some(grant)
    }

    fn changes(&self) -> Option<watch::Receiver<u64>> {
        Some(self.tx.subscribe())
    }
}

/// 包装名册，一旦 `member` / `member_by_fpr` 被调用就计数（用于证明 `GateConnPolicy` 热路径绝不反锁名册）。
struct CountingRoster {
    inner: Arc<FakeRoster>,
    member_calls: Arc<AtomicUsize>,
}

impl Roster for CountingRoster {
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
        self.inner.state()
    }
    fn handshake_hold(&self) -> bool {
        self.inner.handshake_hold()
    }
    fn member(&self, cid: &str) -> Option<LinkPeer> {
        self.member_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.member(cid)
    }
    fn member_by_fpr(&self, fpr: &Fpr) -> Option<LinkPeer> {
        self.member_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.member_by_fpr(fpr)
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
        self.inner.changes()
    }
}

struct World {
    roster: Arc<FakeRoster>,
    gate: Gate,
    a: GateNode,
    b: GateNode,
    calls: Arc<AtomicUsize>,
    got: mpsc::Receiver<(GatePeer, GateChannel)>,
}

/// a 是 device、b 是 node。a 出站能开 `task.dispatch`、`term.attach`、`term.input`（到 node）；b 入站收 `inbound` 选中的对端开的
/// `task.dispatch`、device 开的 `term.input`；b 也配了出站 `term.input`（但 node 开不了动作类）。
fn world(inbound: PeerSelector) -> World {
    let roster = FakeRoster::new();
    let ida = roster.add("a", Kind::Device);
    let idb = roster.add("b", Kind::Node);
    let net = NetGenesis(roster.genesis());
    let fa = roster.member("a").unwrap().fpr;
    let fb = roster.member("b").unwrap().fpr;
    let mut t = PolicyTable::new();
    for (local, dir, svc, sel) in [
        (fa, Outbound, SVC_TASK_DISPATCH, PeerSelector::SamePerson),
        (fa, Outbound, SVC_TERM_ATTACH, PeerSelector::SamePerson),
        (fa, Outbound, SVC_TERM_INPUT, PeerSelector::SamePersonKind(Kind::Node)),
        (fb, Inbound, SVC_TASK_DISPATCH, inbound),
        (fb, Inbound, SVC_TERM_INPUT, PeerSelector::SamePerson),
        (fb, Outbound, SVC_TERM_INPUT, PeerSelector::SamePerson),
    ] {
        t.insert(PolicyRule::same_person(net, local, dir, svc, sel)).unwrap();
    }
    let roster_dyn: Arc<dyn Roster> = roster.clone();
    let gate = Gate::build(roster_dyn, t, cfg()).unwrap();
    let a = gate.add_node(ident(&roster, ida), vec![]).unwrap();
    let b = gate.add_node(ident(&roster, idb), vec![]).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let (tx, got) = mpsc::channel(8);
    for svc in [SVC_TASK_DISPATCH, SVC_TERM_INPUT] {
        let (c2, tx) = (calls.clone(), tx.clone());
        b.serve(
            svc.clone(),
            GateHandler::new(move |req: GateRequest| {
                c2.fetch_add(1, Ordering::SeqCst);
                let tx = tx.clone();
                async move {
                    let peer = req.peer().clone();
                    if let Ok(ch) = req.accept(b"").await {
                        let _ = tx.send((peer, ch)).await;
                    }
                }
            }),
        )
        .unwrap();
    }
    World { roster, gate, a, b, calls, got }
}

#[tokio::test(flavor = "current_thread")]
async fn open_checks_policy_before_dialing() {
    let mut w = world(PeerSelector::SamePersonKind(Kind::Device));
    let fa = w.a.local_identity();
    assert_eq!(w.b.cid(), "b");
    let ch = w.gate.open(&fa, "b", &SVC_TASK_DISPATCH, b"").await.unwrap();
    assert_eq!(ch.peer().cid, "b");
    assert_eq!(ch.service(), &SVC_TASK_DISPATCH);
    let (peer, _bch) = w.got.recv().await.unwrap();
    assert_eq!((peer.cid.as_str(), peer.kind), ("a", Kind::Device));

    let h = GateHandler::new(|_req: GateRequest| async {});
    assert_eq!(w.b.serve(SVC_TERM_ATTACH, h.clone()), Err(GateError::Denied));
    assert_eq!(w.a.serve(SVC_TASK_DISPATCH, h), Err(GateError::Denied), "出站行不授权入站 serve");
    assert_eq!(w.gate.open(&fa, "b", &SVC_TERM_ATTACH, b"").await.err(), Some(GateError::Denied));
    assert_eq!(w.gate.open(&fa, "b", &SVC_APPROVE, b"").await.err(), Some(GateError::Denied));
    assert_eq!(w.gate.open(&fa, "zz", &SVC_TASK_DISPATCH, b"").await.err(), Some(GateError::Denied));
    assert_eq!(w.gate.open(&Fpr([9; 32]), "b", &SVC_TASK_DISPATCH, b"").await.err(), Some(GateError::Denied));
    assert_eq!(w.calls.load(Ordering::SeqCst), 1);

    let idd = w.roster.add("d", Kind::Node);
    let _d = w.gate.add_node(ident(&w.roster, idd), vec![]).unwrap();
    w.roster.set_state(RosterState::HomeUnreachable);
    assert_eq!(w.gate.open(&fa, "b", &SVC_TERM_INPUT, b"").await.err(), Some(GateError::HomeUnreachable));
    assert!(w.gate.open(&fa, "b", &SVC_TASK_DISPATCH, b"").await.is_ok(), "已有会话在 HomeUnreachable 下继续放行数据类通道");
    let _ = w.got.recv().await.unwrap();
    assert_eq!(w.gate.open(&fa, "d", &SVC_TASK_DISPATCH, b"").await.err(), Some(GateError::HomeUnreachable));
    w.roster.set_state(RosterState::Behind);
    assert_eq!(w.gate.open(&fa, "b", &SVC_TERM_INPUT, b"").await.err(), Some(GateError::RosterStale));
    w.roster.set_state(RosterState::Frozen);
    assert_eq!(w.gate.open(&fa, "b", &SVC_TASK_DISPATCH, b"").await.err(), Some(GateError::RosterStale));
    w.roster.set_state(RosterState::HomeUnreachable);
    assert_eq!(w.gate.open(&fa, "b", &SVC_APPROVE, b"").await.err(), Some(GateError::Denied));
    w.roster.set_state(RosterState::CaughtUp);

    w.gate.close().await;
    assert_eq!(w.gate.open(&fa, "b", &SVC_TASK_DISPATCH, b"").await.err(), Some(GateError::Closed));
    let idc = w.roster.add("c", Kind::Node);
    assert_eq!(w.gate.add_node(ident(&w.roster, idc), vec![]).err(), Some(GateError::Closed));
    assert_eq!(w.b.serve(SVC_TASK_DISPATCH, GateHandler::new(|_req: GateRequest| async {})), Err(GateError::Closed));
}

#[tokio::test(flavor = "current_thread")]
async fn action_services_follow_direction() {
    let mut w = world(PeerSelector::SamePerson);
    let (fa, fb) = (w.a.local_identity(), w.b.local_identity());
    let ch = w.gate.open(&fa, "b", &SVC_TERM_INPUT, b"").await.unwrap();
    assert_eq!(ch.service(), &SVC_TERM_INPUT);
    let (peer, _bch) = w.got.recv().await.unwrap();
    assert_eq!(peer.kind, Kind::Device);
    assert_eq!(w.gate.open(&fb, "a", &SVC_TERM_INPUT, b"").await.err(), Some(GateError::Denied));
    assert_eq!(w.calls.load(Ordering::SeqCst), 1);
    w.gate.close().await;
}

#[tokio::test(flavor = "current_thread")]
async fn inbound_policy_denies_before_handler_and_identity_is_checked() {
    let w = world(PeerSelector::SamePersonKind(Kind::Node));
    let fa = w.a.local_identity();
    assert_eq!(w.gate.open(&fa, "b", &SVC_TASK_DISPATCH, b"").await.err(), Some(GateError::Denied));
    assert_eq!(w.calls.load(Ordering::SeqCst), 0, "策略不过不进处理函数");

    let stranger = FakeId::random("x", Kind::Node);
    assert_eq!(w.gate.add_node(GateIdentity::from_link(stranger, Fpr([3; 32])), vec![]).err(), Some(GateError::Denied));
    let idc = w.roster.add("c", Kind::Node);
    assert_eq!(w.gate.add_node(GateIdentity::from_link(idc, Fpr([3; 32])), vec![]).err(), Some(GateError::Denied), "FPR 不对");
    w.roster.add("d", Kind::Node);
    let fd = w.roster.member("d").unwrap().fpr;
    let lie = FakeId::random("d", Kind::Device);
    assert_eq!(w.gate.add_node(GateIdentity::from_link(lie, fd), vec![]).err(), Some(GateError::Denied), "种类对不上");
    w.roster.add("w", Kind::Web);
    let fw = w.roster.member("w").unwrap().fpr;
    let web = FakeId::random("w", Kind::Web);
    assert_eq!(w.gate.add_node(GateIdentity::from_link(web, fw), vec![]).err(), Some(GateError::Denied), "web 不能建 Link");
    assert!(w.a.hubs().is_empty() && !w.a.remove_hub("h"));
    w.b.close().await;
    assert_eq!(w.b.serve(SVC_TASK_DISPATCH, GateHandler::new(|_req: GateRequest| async {})), Err(GateError::Closed));
    w.gate.close().await;
}

/// 证明 `GateConnPolicy` 热路径绝不反锁名册、强制 `ConnDecision { allow, direct }`（同人 direct=true，跨人拒/带票默认 direct=false），
/// 且 `GatedRoster` 按本地身份过滤、绝不过滤自己、拒绝与不在册/吊销不可区分。
#[test]
fn conn_policy_hot_path_no_roster_lock_and_gated_roster_filtering() {
    let raw = FakeRoster::new();
    raw.add("alice-dev", Kind::Device);
    raw.add("alice-node", Kind::Node);
    raw.add("bob-node", Kind::Node);
    raw.add("alice-web", Kind::Web);
    let net = NetGenesis(raw.genesis());
    let fa_dev = raw.member("alice-dev").unwrap().fpr;
    let fa_node = raw.member("alice-node").unwrap().fpr;
    let fb_node = raw.member("bob-node").unwrap().fpr;
    let fw = raw.member("alice-web").unwrap().fpr;

    let member_calls = Arc::new(AtomicUsize::new(0));
    let counting: Arc<dyn Roster> = Arc::new(CountingRoster { inner: raw.clone(), member_calls: member_calls.clone() });

    let persons = Arc::new(PersonDirectory::new());
    let alice = PersonId::new("alice").unwrap();
    let bob = PersonId::new("bob").unwrap();
    persons.set_owner(net, fa_dev, alice.clone()).unwrap();
    persons.set_owner(net, fa_node, alice.clone()).unwrap();
    persons.set_owner(net, fb_node, bob.clone()).unwrap();
    persons.set_owner(net, fw, alice).unwrap();

    let tickets = FakeTicketVerifier::new();
    let clock = TestGateClock::new(1_700_000_000_000);
    let locals = LocalIndex::new();
    locals.insert("alice-node".into(), fa_node, Kind::Node).unwrap();

    let table = PolicyTable::default_for_net(net, fa_node, Kind::Node);
    let policy = PolicyStore::new(table);

    let conn_policy = GateConnPolicy::new(net, policy.clone(), locals.clone(), persons.clone(), tickets.clone(), clock.clone());
    let gated = GatedRoster::new(net, counting, locals.clone(), policy.clone(), persons.clone(), tickets.clone(), clock.clone());

    let p_alice_dev = PeerInfo { cid: "alice-dev".into(), kind: Kind::Device, fpr: fa_dev, net };
    let p_bob = PeerInfo { cid: "bob-node".into(), kind: Kind::Node, fpr: fb_node, net };
    let p_self = PeerInfo { cid: "alice-node".into(), kind: Kind::Node, fpr: fa_node, net };
    let p_web = PeerInfo { cid: "alice-web".into(), kind: Kind::Web, fpr: fw, net };

    // 清零计数，随后全部 GateConnPolicy 调用必须保持 member_calls == 0（零反锁名册！）
    member_calls.store(0, Ordering::SeqCst);

    // 1. 同人同网：allow=true, direct=true
    let d_same =
        conn_policy.check(&ConnReq { net, local_cid: "alice-node", peer: &p_alice_dev, dir: ConnDir::Inbound, stage: ConnStage::Dial });
    assert_eq!(d_same, pa_link::ConnDecision { allow: true, direct: true });

    // 2. 跨人无票：deny
    let d_cross_no_ticket =
        conn_policy.check(&ConnReq { net, local_cid: "alice-node", peer: &p_bob, dir: ConnDir::Inbound, stage: ConnStage::Dial });
    assert_eq!(d_cross_no_ticket, pa_link::ConnDecision::deny());

    // 3. 跨人带有效票（默认 direct=false）：allow=true, direct=false
    tickets.grant(net, fa_node, fb_node, Inbound, TicketGrant::new("tk-1"));
    let d_cross_ticket =
        conn_policy.check(&ConnReq { net, local_cid: "alice-node", peer: &p_bob, dir: ConnDir::Inbound, stage: ConnStage::Dial });
    assert_eq!(d_cross_ticket, pa_link::ConnDecision { allow: true, direct: false });
    // 出站没票仍拒
    let d_cross_out =
        conn_policy.check(&ConnReq { net, local_cid: "alice-node", peer: &p_bob, dir: ConnDir::Outbound, stage: ConnStage::Dial });
    assert_eq!(d_cross_out, pa_link::ConnDecision::deny());

    // 4. 跨网、自己、Web、未知本地身份全部拒
    assert_eq!(
        conn_policy.check(&ConnReq {
            net: NetGenesis([9; 32]),
            local_cid: "alice-node",
            peer: &p_alice_dev,
            dir: ConnDir::Inbound,
            stage: ConnStage::Dial
        }),
        pa_link::ConnDecision::deny()
    );
    assert_eq!(
        conn_policy.check(&ConnReq { net, local_cid: "alice-node", peer: &p_self, dir: ConnDir::Inbound, stage: ConnStage::Dial }),
        pa_link::ConnDecision::deny()
    );
    assert_eq!(
        conn_policy.check(&ConnReq { net, local_cid: "alice-node", peer: &p_web, dir: ConnDir::Inbound, stage: ConnStage::Dial }),
        pa_link::ConnDecision::deny()
    );
    assert_eq!(
        conn_policy.check(&ConnReq { net, local_cid: "unknown", peer: &p_alice_dev, dir: ConnDir::Inbound, stage: ConnStage::Dial }),
        pa_link::ConnDecision::deny()
    );

    // 5. allow_service：同人可见 term.input / task.dispatch；跨人带票只见 task.dispatch、不可票的 term.attach 拒
    assert!(conn_policy.allow_service(&ServiceReq {
        net,
        local_cid: "alice-node",
        peer: &p_alice_dev,
        service: "term.input",
        params: b""
    }));
    assert!(conn_policy.allow_service(&ServiceReq {
        net,
        local_cid: "alice-node",
        peer: &p_bob,
        service: "task.dispatch",
        params: br#"{"ticket":"tk-1"}"#,
    }));
    assert!(!conn_policy.allow_service(&ServiceReq {
        net,
        local_cid: "alice-node",
        peer: &p_bob,
        service: "term.attach",
        params: br#"{"ticket":"tk-1"}"#,
    }));
    assert!(!conn_policy.allow_service(&ServiceReq {
        net,
        local_cid: "alice-node",
        peer: &p_bob,
        service: "task.dispatch",
        params: br#"{"ticket":"wrong"}"#,
    }));

    // 关键断言：上述全部热路径检查一次都没碰过底层 Roster！
    assert_eq!(member_calls.load(Ordering::SeqCst), 0, "GateConnPolicy 热路径严禁反锁名册");

    // 6. GatedRoster 过滤断言
    // 先撤销票：跨人 bob 对 alice-node 不可见，与不在册 ("ghost") 完全不可区分（同为 None）
    tickets.revoke(net, fa_node, fb_node, Inbound);
    assert!(gated.member("alice-node").is_some(), "绝不过滤自己");
    assert!(gated.member_by_fpr(&fa_node).is_some(), "绝不过滤自己（by fpr）");
    assert!(gated.member("alice-dev").is_some(), "同人可见");
    assert_eq!(gated.member("bob-node"), None, "跨人无票不可见");
    assert_eq!(gated.member_by_fpr(&fb_node), None, "跨人无票与不在册不可区分");
    assert_eq!(gated.member("ghost"), None);
    assert_eq!(gated.member("alice-web"), None, "Web 成员不可见");

    // 哪怕把自己的归属人从 PersonDirectory 删掉，也绝不过滤自己！
    persons.remove_member(net, &fa_node).unwrap();
    assert!(gated.member("alice-node").is_some(), "人层未知时也绝不过滤自己");
    assert_eq!(gated.member("alice-dev"), None, "此时同人关系未知，fail-closed 隐藏对端");
    persons.set_owner(net, fa_node, PersonId::new("alice").unwrap()).unwrap();

    // 给 bob 有效票后，GatedRoster 放行 bob；到期后重新隐藏
    let mut g_exp = TicketGrant::new("tk-2");
    g_exp.expires_at_ms = Some(clock.wall_ms() + 5_000);
    tickets.grant(net, fa_node, fb_node, Inbound, g_exp);
    assert!(gated.member("bob-node").is_some());
    clock.advance_wall_ms(5_000);
    assert_eq!(gated.member("bob-node"), None, "票到期后 GatedRoster 立即隐藏");

    // 底层名册吊销自己后，GatedRoster 仍返回 None（不能掩盖吊销）
    raw.revoke("alice-node");
    assert_eq!(gated.member("alice-node"), None);
}

/// 实时新鲜度监控：`HomeUnreachable` 当场 RESET 在途 `term.input` + `screen.input` 及派生会话，同时放行已有会话的数据类通道 `term.attach`。
#[tokio::test(flavor = "current_thread")]
async fn realtime_reset_on_home_unreachable_and_keeps_data_channel_alive() {
    let hub = FakeHub::new();
    let r_a = FakeRoster::new();
    let r_b = r_a.view();
    let ida = r_a.add("dev-a", Kind::Device);
    let idb = r_a.add("node-b", Kind::Node);
    let net = NetGenesis(r_a.genesis());
    let fa = r_a.member("dev-a").unwrap().fpr;
    let fb = r_a.member("node-b").unwrap().fpr;

    let gate_a = Gate::build(r_a.clone(), PolicyTable::default_for_net(net, fa, Kind::Device), cfg()).unwrap();
    let gate_b = Gate::build(r_b.clone(), PolicyTable::default_for_net(net, fb, Kind::Node), cfg()).unwrap();
    let _na = gate_a.add_node(ident(&r_a, ida), vec![GateSignaling::from_link(hub.client("dev-a"))]).unwrap();
    let nb = gate_b.add_node(ident(&r_b, idb), vec![GateSignaling::from_link(hub.client("node-b"))]).unwrap();

    let (tx, mut rx) = mpsc::channel::<GateChannel>(8);
    for svc in [SVC_TERM_ATTACH, SVC_TERM_INPUT, SVC_SCREEN_INPUT] {
        let tx = tx.clone();
        nb.serve(
            svc,
            GateHandler::new(move |req: GateRequest| {
                let tx = tx.clone();
                async move {
                    if let Ok(ch) = req.accept(b"").await {
                        let _ = tx.send(ch).await;
                    }
                }
            }),
        )
        .unwrap();
    }

    let mut ch_data_a = gate_a.open(&fa, "node-b", &SVC_TERM_ATTACH, b"").await.unwrap();
    let mut ch_data_b = rx.recv().await.unwrap();
    let mut ch_act_a = gate_a.open(&fa, "node-b", &SVC_TERM_INPUT, b"").await.unwrap();
    let mut ch_act_b = rx.recv().await.unwrap();
    let _ch_scr_a = gate_a.open(&fa, "node-b", &SVC_SCREEN_INPUT, b"").await.unwrap();
    let ch_scr_b = rx.recv().await.unwrap();

    // 在 screen.input 下挂 WebRTC 媒体 + 键鼠派生会话，验证父被 HomeUnreachable RESET 时派生会话必关
    let hook_called = Arc::new(AtomicBool::new(false));
    let hook_flag = hook_called.clone();
    let derived_input = ch_scr_b
        .derive_default(
            DerivedKind::WebRtcInput,
            Some(Box::new(move |_| {
                hook_flag.store(true, Ordering::SeqCst);
            })),
        )
        .unwrap();
    let derived_media = ch_scr_b.derive_default(DerivedKind::WebRtcMedia, None).unwrap();

    // B 端进入 HomeUnreachable：
    r_b.set_state(RosterState::HomeUnreachable);

    // 动作通道及其派生会话在极短时间内被主动 RESET 并关闭
    let reason_act = tokio::time::timeout(Duration::from_secs(2), ch_act_b.closed()).await.unwrap();
    assert_eq!(reason_act, "home_unreachable");
    let reason_der = tokio::time::timeout(Duration::from_secs(2), derived_input.closed()).await.unwrap();
    assert_eq!(reason_der, "home_unreachable");
    assert!(derived_media.is_closed());
    assert!(hook_called.load(Ordering::SeqCst), "派生会话清理回调必须执行");

    // 动作通道随后读写立报 ConnectionReset，不再交付按键
    let mut tmp = [0u8; 8];
    assert!(ch_act_b.read(&mut tmp).await.is_err());
    // 远端 A 侧也收到 RESET
    let mut remote_closed = false;
    for _ in 0..20 {
        let _ = ch_act_a.write_all(b"key").await;
        if ch_act_a.read(&mut tmp).await.is_err() {
            remote_closed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(remote_closed, "对端必须观察到在途动作通道被 RESET");

    // 已有会话上的数据类通道（term.attach）照常通信！
    assert!(!ch_data_b.is_closed());
    ch_data_a.write_all(b"hello-term").await.unwrap();
    let mut buf = [0u8; 10];
    ch_data_b.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hello-term");

    // 已有会话上 B 处于 HomeUnreachable 时：A 新开数据类 term.attach 允许，新开动作类 term.input 被 B 拒为 RosterStale！
    let ch_data2 = gate_a.open(&fa, "node-b", &SVC_TERM_ATTACH, b"").await.unwrap();
    let _ch_data2_b = rx.recv().await.unwrap();
    assert!(!ch_data2.is_closed());
    assert_eq!(gate_a.open(&fa, "node-b", &SVC_TERM_INPUT, b"").await.err(), Some(GateError::RosterStale));

    // 进入 Frozen：数据类通道也必须立刻 RESET！
    r_b.set_state(RosterState::Frozen);
    let reason_frozen = tokio::time::timeout(Duration::from_secs(2), ch_data_b.closed()).await.unwrap();
    assert_eq!(reason_frozen, "frozen");

    gate_a.close().await;
    gate_b.close().await;
}

/// `Behind` 2 分钟宽限期测试（使用暂停时钟，0ms 墙钟耗时）：119s 内不中断、提前追平重计时、满 120s 主动 RESET 动作通道。
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn behind_grace_period_resets_action_only_after_two_minutes() {
    let roster = FakeRoster::new();
    let ida = roster.add("dev-a", Kind::Device);
    let idb = roster.add("node-b", Kind::Node);
    let net = NetGenesis(roster.genesis());
    let fa = roster.member("dev-a").unwrap().fpr;
    let fb = roster.member("node-b").unwrap().fpr;

    let mut table = PolicyTable::default_for_net(net, fa, Kind::Device);
    table.add_defaults_for_identity(net, fb, Kind::Node);
    let gate = Gate::build_with_options(roster.clone(), table, cfg(), GateOptions::default()).unwrap();
    let _na = gate.add_node(ident(&roster, ida), vec![]).unwrap();
    let nb = gate.add_node(ident(&roster, idb), vec![]).unwrap();

    let (tx, mut rx) = mpsc::channel::<GateChannel>(4);
    for svc in [SVC_TERM_INPUT, SVC_TERM_ATTACH] {
        let tx = tx.clone();
        nb.serve(
            svc,
            GateHandler::new(move |req: GateRequest| {
                let tx = tx.clone();
                async move {
                    if let Ok(ch) = req.accept(b"").await {
                        let _ = tx.send(ch).await;
                    }
                }
            }),
        )
        .unwrap();
    }

    let _act_a = gate.open(&fa, "node-b", &SVC_TERM_INPUT, b"").await.unwrap();
    let act_b = rx.recv().await.unwrap();
    let _data_a = gate.open(&fa, "node-b", &SVC_TERM_ATTACH, b"").await.unwrap();
    let data_b = rx.recv().await.unwrap();

    // 进 Behind，让监控任务观测到切换，过 100s 未到期，中途追平 → 不中断
    roster.set_state(RosterState::Behind);
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_secs(100)).await;
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    assert!(!act_b.is_closed(), "100s < 120s 宽限期内不中断");
    roster.set_state(RosterState::CaughtUp);
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }

    // 再次进 Behind，让监控任务记录起始时刻；过 119s 仍活着，再过 2s（满 121s）主动 RESET 动作通道，数据通道仍活着
    roster.set_state(RosterState::Behind);
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_secs(119)).await;
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    assert!(!act_b.is_closed(), "119s 仍在宽限期内");

    tokio::time::advance(Duration::from_secs(2)).await;
    let why = tokio::time::timeout(Duration::from_secs(5), act_b.closed()).await.unwrap();
    assert_eq!(why, "roster_behind");
    assert!(!data_b.is_closed(), "Behind 超时只关动作类，数据类照常");

    gate.close().await;
}

/// 运行中重判（`docs/specs/gate-policy.md` §5.2）：M2 改人、策略收紧、M3 票据撤销或到期、对端吊销 → 立即 RESET 在途通道与派生会话。
#[tokio::test(flavor = "current_thread")]
async fn realtime_recheck_on_person_change_policy_tighten_ticket_revoke_and_peer_revoke() {
    let roster = FakeRoster::new();
    let ida = roster.add("dev-a", Kind::Device);
    let idb = roster.add("node-b", Kind::Node);
    let idc = roster.add("node-c", Kind::Node);
    let net = NetGenesis(roster.genesis());
    let fa = roster.member("dev-a").unwrap().fpr;
    let fb = roster.member("node-b").unwrap().fpr;
    let fc = roster.member("node-c").unwrap().fpr;

    let persons = Arc::new(PersonDirectory::new());
    let alice = PersonId::new("alice").unwrap();
    let bob = PersonId::new("bob").unwrap();
    persons.set_owner(net, fa, alice.clone()).unwrap();
    persons.set_owner(net, fb, alice.clone()).unwrap();
    persons.set_owner(net, fc, bob.clone()).unwrap();

    let tickets = FakeTicketVerifier::new();
    let clock = TestGateClock::new(1_700_000_000_000);
    let mut table = PolicyTable::default_for_net(net, fa, Kind::Device);
    table.add_defaults_for_identity(net, fb, Kind::Node);
    table.add_defaults_for_identity(net, fc, Kind::Node);

    let opts = GateOptions::default().with_persons(persons.clone()).with_tickets(tickets.clone()).with_clock(clock.clone());
    let gate = Gate::build_with_options(roster.clone(), table.clone(), cfg(), opts).unwrap();
    let _na = gate.add_node(ident(&roster, ida), vec![]).unwrap();
    let nb = gate.add_node(ident(&roster, idb), vec![]).unwrap();
    let nc = gate.add_node(ident(&roster, idc), vec![]).unwrap();

    let (tx, mut rx) = mpsc::channel::<GateChannel>(8);
    for (node, svc) in [(&nb, SVC_TERM_ATTACH), (&nb, SVC_TASK_DISPATCH), (&nc, SVC_TASK_DISPATCH)] {
        let tx = tx.clone();
        node.serve(
            svc,
            GateHandler::new(move |req: GateRequest| {
                let tx = tx.clone();
                async move {
                    if let Ok(ch) = req.accept(b"").await {
                        let _ = tx.send(ch).await;
                    }
                }
            }),
        )
        .unwrap();
    }

    // 1. 策略收紧（删掉 dev-a -> node-b 的 term.attach）：尝试放宽（插入新行）被拒，纯收紧立刻 RESET
    let _ch_att_a = gate.open(&fa, "node-b", &SVC_TERM_ATTACH, b"").await.unwrap();
    let ch_att_b = rx.recv().await.unwrap();
    let mut relaxed = table.clone();
    relaxed.insert(PolicyRule::same_person(net, fb, Inbound, SVC_FWD_TCP, PeerSelector::SamePersonKind(Kind::Device))).unwrap();
    assert_eq!(gate.tighten_policy(relaxed), Err(GateError::Denied), "tighten_policy 拒绝任何放宽");

    let mut tighter = table.clone();
    assert!(tighter.remove(&PolicyRule::same_person(net, fb, Inbound, SVC_TERM_ATTACH, PeerSelector::SamePersonKind(Kind::Device))));
    gate.tighten_policy(tighter.clone()).unwrap();
    let why = tokio::time::timeout(Duration::from_secs(2), ch_att_b.closed()).await.unwrap();
    assert_eq!(why, "policy_revoked");

    // 2. M3 跨人带票通道：票被撤销时立即 RESET
    let mut g_out = TicketGrant::new("tk-cross");
    g_out.constraints = b"max=1".to_vec();
    let g_in = g_out.clone();
    tickets.grant(net, fa, fc, Outbound, g_out);
    tickets.grant(net, fc, fa, Inbound, g_in);
    let _ch_tk_a = gate.open(&fa, "node-c", &SVC_TASK_DISPATCH, br#"{"ticket":"tk-cross"}"#).await.unwrap();
    let ch_tk_c = rx.recv().await.unwrap();
    assert_eq!(ch_tk_c.ticket_id(), Some("tk-cross"));
    tickets.revoke(net, fc, fa, Inbound);
    let why = tokio::time::timeout(Duration::from_secs(2), ch_tk_c.closed()).await.unwrap();
    assert_eq!(why, "ticket_expired");

    // 3. M2 改人：把 dev-a 移到 bob 名下，dev-a ↔ node-b 的同人通道立刻 RESET
    let _ch_disp_a = gate.open(&fa, "node-b", &SVC_TASK_DISPATCH, b"").await.unwrap();
    let ch_disp_b = rx.recv().await.unwrap();
    persons.set_owner(net, fa, bob).unwrap();
    let why = tokio::time::timeout(Duration::from_secs(2), ch_disp_b.closed()).await.unwrap();
    assert_eq!(why, "policy_revoked");

    // 恢复归属后再测 4. 对端吊销立即 RESET
    persons.set_owner(net, fa, alice).unwrap();
    let _ch_rev_a = gate.open(&fa, "node-b", &SVC_TASK_DISPATCH, b"").await.unwrap();
    let ch_rev_b = rx.recv().await.unwrap();
    roster.revoke("dev-a");
    let why = tokio::time::timeout(Duration::from_secs(2), ch_rev_b.closed()).await.unwrap();
    assert_eq!(why, "revoked");

    gate.close().await;
}

/// 端到端实时幂等测试：在途 `busy`、完成 `dup`、未开始失败允许重试、未标 drop fail-closed、不同 `h` 冲突、过期/冷启动 `stale`。
#[tokio::test(flavor = "current_thread")]
async fn end_to_end_idempotency_pipeline_over_link() {
    let roster = FakeRoster::new();
    let ida = roster.add("dev-a", Kind::Device);
    let idb = roster.add("node-b", Kind::Node);
    let net = NetGenesis(roster.genesis());
    let fa = roster.member("dev-a").unwrap().fpr;
    let fb = roster.member("node-b").unwrap().fpr;

    let clock = TestGateClock::new(1_700_000_000_000);
    let mut table = PolicyTable::default_for_net(net, fa, Kind::Device);
    table.add_defaults_for_identity(net, fb, Kind::Node);

    let idem_cfg = IdemConfig {
        boot_margin: Duration::from_secs(10),
        cold_boot_wait: Duration::from_secs(120),
        require_on_side_effect: true,
        ..IdemConfig::default()
    };
    let opts = GateOptions::default().with_clock(clock.clone()).with_idem(idem_cfg);
    let gate = Gate::build_with_options(roster.clone(), table, cfg(), opts).unwrap();
    let _na = gate.add_node(ident(&roster, ida), vec![]).unwrap();
    let nb = gate.add_node(ident(&roster, idb), vec![]).unwrap();

    let exec_count = Arc::new(AtomicUsize::new(0));
    let (tx, mut rx) = mpsc::channel::<GateChannel>(8);
    let exec2 = exec_count.clone();
    nb.serve(
        SVC_TASK_DISPATCH,
        GateHandler::new(move |req: GateRequest| {
            let tx = tx.clone();
            let exec = exec2.clone();
            async move {
                exec.fetch_add(1, Ordering::SeqCst);
                if let Ok(ch) = req.accept(b"").await {
                    let _ = tx.send(ch).await;
                }
            }
        }),
    )
    .unwrap();

    // 1. require_on_side_effect = true：缺少 idem 参数被拒
    assert!(matches!(gate.open(&fa, "node-b", &SVC_TASK_DISPATCH, b"").await, Err(GateError::Transport(_))));

    // 2. 启动 0s 内（at < boot + 10s）：被收端判 stale → RosterStale
    let tok_early = IdemToken { at: clock.wall_ms(), id: [1; 16], h: [0xaa; 32] };
    assert_eq!(
        gate.open(&fa, "node-b", &SVC_TASK_DISPATCH, &tok_early.to_json_params()).await.err(),
        Some(GateError::RosterStale),
        "早于启动安全边际应判 stale"
    );

    // 推进墙钟越过 10s 启动安全边际
    clock.advance_wall_ms(20_000);
    let tok1 = IdemToken { at: clock.wall_ms(), id: [2; 16], h: [0xbb; 32] };
    let params1 = tok1.to_json_params();

    // 3. 首次开流成功（在途中）
    let _ch1_a = gate.open(&fa, "node-b", &SVC_TASK_DISPATCH, &params1).await.unwrap();
    let mut ch1_b = rx.recv().await.unwrap();
    assert_eq!(exec_count.load(Ordering::SeqCst), 1);
    assert_eq!(ch1_b.idem().unwrap().request_hash(), [0xbb; 32]);

    // 4. 在途时同键重试：busy → DuplicateIdempotencyKey，且不进处理函数
    assert_eq!(gate.open(&fa, "node-b", &SVC_TASK_DISPATCH, &params1).await.err(), Some(GateError::DuplicateIdempotencyKey));
    assert_eq!(exec_count.load(Ordering::SeqCst), 1);

    // 5. 同键但不同 h：conflict → DuplicateIdempotencyKey
    let tok1_tamper = IdemToken { at: clock.wall_ms(), id: [2; 16], h: [0xcc; 32] };
    assert_eq!(
        gate.open(&fa, "node-b", &SVC_TASK_DISPATCH, &tok1_tamper.to_json_params()).await.err(),
        Some(GateError::DuplicateIdempotencyKey)
    );

    // 6. 应用标「没开始就失败了」→ 允许同键同 h 重试！
    ch1_b.idem_mut().unwrap().mark_failed_before_start();
    drop(ch1_b);
    let _ch1_retry_a = gate.open(&fa, "node-b", &SVC_TASK_DISPATCH, &params1).await.unwrap();
    let ch1_retry_b = rx.recv().await.unwrap();
    assert_eq!(exec_count.load(Ordering::SeqCst), 2);

    // 7. 应用不标记直接 drop 通道 → fail-closed 按「已完成」处理，再重试回 dup！
    drop(ch1_retry_b);
    assert_eq!(gate.open(&fa, "node-b", &SVC_TASK_DISPATCH, &params1).await.err(), Some(GateError::DuplicateIdempotencyKey));
    assert_eq!(exec_count.load(Ordering::SeqCst), 2);

    // 8. 检查策略先于幂等：无权服务即使带着畸形/过期 idem 也必须回 Denied 而非 RosterStale！
    let tok_expired = IdemToken { at: 1, id: [9; 16], h: [0x11; 32] };
    assert_eq!(
        gate.open(&fa, "node-b", &SVC_FWD_TCP, &tok_expired.to_json_params()).await.err(),
        Some(GateError::Denied),
        "策略不通过绝不暴露幂等或名册状态"
    );

    gate.close().await;
}

/// 派生会话的通道内权限收敛与 `fwd.tcp` 配额/速率/白名单，以及多级子孙级联关闭。
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn derived_sessions_attenuation_limits_and_cascade_close() {
    let roster = FakeRoster::new();
    let ida = roster.add("dev-a", Kind::Device);
    let idb = roster.add("node-b", Kind::Node);
    let net = NetGenesis(roster.genesis());
    let fa = roster.member("dev-a").unwrap().fpr;
    let fb = roster.member("node-b").unwrap().fpr;

    let mut table = PolicyTable::default_for_net(net, fa, Kind::Device);
    table.add_defaults_for_identity(net, fb, Kind::Node);
    // 显式开启 fwd.tcp 用于测试转发规则
    table.insert(PolicyRule::same_person(net, fa, Outbound, SVC_FWD_TCP, PeerSelector::SamePersonKind(Kind::Node))).unwrap();
    table.insert(PolicyRule::same_person(net, fb, Inbound, SVC_FWD_TCP, PeerSelector::SamePersonKind(Kind::Device))).unwrap();

    let mut allowlist = TcpForwardAllowlist::new();
    let ok_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8080);
    allowlist.allow(ok_addr).unwrap();
    allowlist.reserve_forbidden(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 18700));

    let opts = GateOptions::default().with_tcp_allowlist(allowlist);
    let gate = Gate::build_with_options(roster.clone(), table, cfg(), opts).unwrap();
    let _na = gate.add_node(ident(&roster, ida), vec![]).unwrap();
    let nb = gate.add_node(ident(&roster, idb), vec![]).unwrap();

    let (tx, mut rx) = mpsc::channel::<GateChannel>(8);
    for svc in [SVC_SCREEN_VIEW, SVC_FWD_TCP] {
        let tx = tx.clone();
        nb.serve(
            svc,
            GateHandler::new(move |req: GateRequest| {
                let tx = tx.clone();
                async move {
                    if let Ok(ch) = req.accept(b"").await {
                        let _ = tx.send(ch).await;
                    }
                }
            }),
        )
        .unwrap();
    }

    // 1. 只读 screen.view：允许 1 个 WebRtcMedia，禁止第 2 个，严禁 WebRtcInput 或提权 allow_write/allow_action
    let _sv_a = gate.open(&fa, "node-b", &SVC_SCREEN_VIEW, b"").await.unwrap();
    let sv_b = rx.recv().await.unwrap();
    assert_eq!(sv_b.derive_default(DerivedKind::WebRtcInput, None).err(), Some(DerivedError::PrivilegeEscalation));
    assert_eq!(
        sv_b.derive(DerivedKind::Custom { label: "x".into() }, DerivedScope::read_write(None), None).err(),
        Some(DerivedError::PrivilegeEscalation)
    );
    let pc1 = sv_b.derive_default(DerivedKind::WebRtcMedia, None).unwrap();
    assert_eq!(sv_b.derive_default(DerivedKind::WebRtcMedia, None).err(), Some(DerivedError::ConcurrencyLimit));

    // 多级派生：pc1（只读）派生只读孙会话成功，派生写孙会话被拒；关闭父通道 sv_b 时 pc1 与孙会话同时关闭
    assert_eq!(
        pc1.derive(DerivedKind::Custom { label: "esc".into() }, DerivedScope::read_write(None), None).err(),
        Some(DerivedError::PrivilegeEscalation)
    );
    let grand = pc1.derive(DerivedKind::Custom { label: "sub-view".into() }, DerivedScope::read_only(None), None).unwrap();
    sv_b.reset("done").unwrap();
    assert!(pc1.is_closed());
    assert!(grand.is_closed());

    // 2. fwd.tcp：IPv4-mapped 白名单地址规范化后放行，硬禁地址拒，速率 4/s，并发 16
    let _fwd_a = gate.open(&fa, "node-b", &SVC_FWD_TCP, b"").await.unwrap();
    let fwd_b = rx.recv().await.unwrap();
    let v4_mapped_ok = SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 1)), 8080);
    let v4_mapped_meta = SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0xa9fe)), 80);
    assert!(matches!(fwd_b.derive_default(DerivedKind::TcpForward { target: v4_mapped_meta }, None), Err(DerivedError::TargetDenied(_))));

    let mut conns = Vec::new();
    for round in 0..4 {
        for _ in 0..4 {
            conns.push(fwd_b.derive_default(DerivedKind::TcpForward { target: v4_mapped_ok }, None).unwrap());
        }
        if round < 3 {
            // 同 1 秒内第 5 条触发速率限制
            assert_eq!(
                fwd_b.derive_default(DerivedKind::TcpForward { target: v4_mapped_ok }, None).err(),
                Some(DerivedError::RateLimitExceeded)
            );
            tokio::time::advance(Duration::from_millis(1001)).await;
        }
    }
    // 已占满 16 条并发，过 2 秒速率恢复仍触发并发上限
    tokio::time::advance(Duration::from_secs(2)).await;
    assert_eq!(fwd_b.derive_default(DerivedKind::TcpForward { target: v4_mapped_ok }, None).err(), Some(DerivedError::ConcurrencyLimit));
    // 释放 1 条后允许再建 1 条
    conns.pop();
    let extra = fwd_b.derive_default(DerivedKind::TcpForward { target: v4_mapped_ok }, None).unwrap();
    // drop 父通道 fwd_b → 全部 16 条 TCP 派生会话必关
    drop(fwd_b);
    assert!(extra.is_closed());
    assert!(conns.iter().all(DerivedSession::is_closed));

    gate.close().await;
}

/// 安全状态锁中毒 fail-closed 回归测试：逐个注入线程 panic 使安全锁中毒，验证绝不 `into_inner()` 放行。
#[tokio::test(flavor = "current_thread")]
async fn all_security_locks_fail_closed_on_poison() {
    let net = NetGenesis([7; 32]);
    let fa = Fpr([1; 32]);
    let fb = Fpr([2; 32]);

    // 1. PersonDirectory 锁中毒 → owner_of 返回 None，is_same_person 返回 false，set_owner 返回 Closed
    let persons = PersonDirectory::new();
    persons.set_owner(net, fa, PersonId::new("alice").unwrap()).unwrap();
    persons.set_owner(net, fb, PersonId::new("alice").unwrap()).unwrap();
    assert!(persons.is_same_person(net, &fa, &fb));
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = persons.with_lock_for_test(|_| panic!("poison person dir"));
    }));
    assert_eq!(persons.owner_of(net, &fa), None);
    assert!(!persons.is_same_person(net, &fa, &fb));
    assert_eq!(persons.set_owner(net, fa, PersonId::new("alice").unwrap()), Err(GateError::Closed));

    // 2. IdemTable 锁中毒 → 返回 Poisoned（不执行、不 panic）
    let clock = TestGateClock::new(1_700_000_000_000);
    let idem = IdemTable::new(IdemConfig::default(), clock.clone());
    clock.advance_wall_ms(20_000);
    idem.poison_for_test();
    let tok = IdemToken { at: clock.wall_ms(), id: [3; 16], h: [4; 32] };
    assert!(matches!(idem.check_and_begin(net, fa, fb, SVC_APPROVE, tok, Some(0)), IdemDecision::Poisoned));
    assert_eq!(idem.len(), None);

    // 3. LocalIndex 与 PolicyStore 锁中毒 → GateConnPolicy 拒绝、GatedRoster 返回 None + Frozen
    let raw = FakeRoster::new();
    raw.add("a", Kind::Device);
    raw.add("b", Kind::Node);
    let rnet = NetGenesis(raw.genesis());
    let rfa = raw.member("a").unwrap().fpr;
    let rfb = raw.member("b").unwrap().fpr;
    let locals = LocalIndex::new();
    locals.insert("a".into(), rfa, Kind::Device).unwrap();
    let policy = PolicyStore::new(PolicyTable::default_for_net(rnet, rfa, Kind::Device));
    let cp = GateConnPolicy::new(rnet, policy.clone(), locals.clone(), Arc::new(SinglePerson), Arc::new(DenyAllTickets), clock.clone());
    let gr = GatedRoster::new(
        rnet,
        raw.clone(),
        locals.clone(),
        policy.clone(),
        Arc::new(SinglePerson),
        Arc::new(DenyAllTickets),
        clock.clone(),
    );
    let peer_b = PeerInfo { cid: "b".into(), kind: Kind::Node, fpr: rfb, net: rnet };
    assert!(cp.check(&ConnReq { net: rnet, local_cid: "a", peer: &peer_b, dir: ConnDir::Outbound, stage: ConnStage::Dial }).allow);

    policy.poison_for_test();
    assert_eq!(
        cp.check(&ConnReq { net: rnet, local_cid: "a", peer: &peer_b, dir: ConnDir::Outbound, stage: ConnStage::Dial }),
        pa_link::ConnDecision::deny()
    );
    assert_eq!(gr.state(), RosterState::Frozen);
    assert_eq!(gr.member("a"), None);
    assert_eq!(gr.member("b"), None);

    locals.poison_for_test();
    assert_eq!(locals.lookup_cid("a"), None);
    assert_eq!(locals.insert("c".into(), Fpr([9; 32]), Kind::Node), Err(GateError::Closed));

    // 4. ChannelGuard 锁中毒 → fail-closed 拒绝派生
    let cg = ChannelGuard::new(SVC_SCREEN_INPUT, None, DerivedLimits::default(), Arc::new(TcpForwardAllowlist::new()), clock);
    assert_eq!(cg.derived_count(), Some(0));
    cg.poison_for_test();
    assert_eq!(cg.derived_count(), None);
    assert!(cg.is_closed());
    assert_eq!(cg.derive(DerivedKind::WebRtcInput, DerivedScope::action(None), None).err(), Some(DerivedError::ParentClosed));

    // 5. Gate::nodes / policy / locals / active 锁中毒 → open / add_node / serve 全部 fail-closed
    for mode in 0..4 {
        let w = world(PeerSelector::SamePerson);
        let lfa = w.a.local_identity();
        match mode {
            0 => w.gate.poison_nodes_for_test(),
            1 => w.gate.poison_policy_for_test(),
            2 => w.gate.poison_locals_for_test(),
            _ => w.gate.poison_active_for_test(),
        }
        assert_eq!(w.gate.open(&lfa, "b", &SVC_TASK_DISPATCH, b"").await.err(), Some(GateError::Closed));
        assert_eq!(w.b.serve(SVC_TASK_DISPATCH, GateHandler::new(|_| async {})), Err(GateError::Closed));
        w.gate.close().await;
    }
}

/// 跨人带票通道随墙钟/定时自动到期 RESET（无需显式撤销），且 `expires_at_ms = Some(u64::MAX)` 不触发 `Instant` 溢出 panic。
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn ticket_auto_expires_by_clock_and_handles_u64_max_without_panic() {
    let roster = FakeRoster::new();
    let ida = roster.add("dev-a", Kind::Device);
    let idb = roster.add("node-b", Kind::Node);
    let net = NetGenesis(roster.genesis());
    let fa = roster.member("dev-a").unwrap().fpr;
    let fb = roster.member("node-b").unwrap().fpr;

    let persons = Arc::new(PersonDirectory::new());
    persons.set_owner(net, fa, PersonId::new("alice").unwrap()).unwrap();
    persons.set_owner(net, fb, PersonId::new("bob").unwrap()).unwrap();

    let tickets = FakeTicketVerifier::new();
    let clock = TestGateClock::new(1_700_000_000_000);
    let mut table = PolicyTable::default_for_net(net, fa, Kind::Device);
    table.add_defaults_for_identity(net, fb, Kind::Node);

    let opts = GateOptions::default().with_persons(persons).with_tickets(tickets.clone()).with_clock(clock.clone());
    let gate = Gate::build_with_options(roster.clone(), table, cfg(), opts).unwrap();
    let _na = gate.add_node(ident(&roster, ida), vec![]).unwrap();
    let nb = gate.add_node(ident(&roster, idb), vec![]).unwrap();

    let (tx, mut rx) = mpsc::channel::<GateChannel>(4);
    nb.serve(
        SVC_TASK_DISPATCH,
        GateHandler::new(move |req: GateRequest| {
            let tx = tx.clone();
            async move {
                if let Ok(ch) = req.accept(b"").await {
                    let _ = tx.send(ch).await;
                }
            }
        }),
    )
    .unwrap();

    // 1. 10 秒后到期的票：9 秒时尚活着，第 11 秒由 monitor_loop 定时唤醒自动 RESET（未调 revoke）
    let mut g_short = TicketGrant::new("tk-exp");
    g_short.expires_at_ms = Some(clock.wall_ms() + 10_000);
    tickets.grant(net, fa, fb, Outbound, g_short.clone());
    tickets.grant(net, fb, fa, Inbound, g_short);

    let _ch_a = gate.open(&fa, "node-b", &SVC_TASK_DISPATCH, br#"{"ticket":"tk-exp"}"#).await.unwrap();
    let ch_b = rx.recv().await.unwrap();
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }

    clock.advance_wall_ms(9_000);
    tokio::time::advance(Duration::from_secs(9)).await;
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    assert!(!ch_b.is_closed(), "9s < 10s 到期前不应中断");

    clock.advance_wall_ms(2_000);
    tokio::time::advance(Duration::from_secs(2)).await;
    let why = tokio::time::timeout(Duration::from_secs(5), ch_b.closed()).await.unwrap();
    assert_eq!(why, "ticket_expired");

    // 2. 极端值 expires_at_ms = Some(u64::MAX)：monitor_loop 不得因 Instant + Duration 溢出而 panic
    let mut g_max = TicketGrant::new("tk-max");
    g_max.expires_at_ms = Some(u64::MAX);
    tickets.grant(net, fa, fb, Outbound, g_max.clone());
    tickets.grant(net, fb, fa, Inbound, g_max);

    let _ch_max_a = gate.open(&fa, "node-b", &SVC_TASK_DISPATCH, br#"{"ticket":"tk-max"}"#).await.unwrap();
    let ch_max_b = rx.recv().await.unwrap();
    clock.advance_wall_ms(60_000);
    tokio::time::advance(Duration::from_secs(60)).await;
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    assert!(!ch_max_b.is_closed(), "u64::MAX 到期票 60s 后仍应存活且监控任务未崩溃");
    tickets.revoke(net, fb, fa, Inbound);
    let why2 = tokio::time::timeout(Duration::from_secs(5), ch_max_b.closed()).await.unwrap();
    assert_eq!(why2, "ticket_expired");

    gate.close().await;
}

/// 全双工独立半关（对端写完 `shutdown()` 触发本端读 EOF 不阻断回写、不杀派生会话、不脱管监控；锁中毒时 `poll_shutdown` fail-closed）。
#[tokio::test(flavor = "current_thread")]
async fn half_close_eof_preserves_write_and_derived_sessions_and_poisoned_shutdown_fails_closed() {
    let roster = FakeRoster::new();
    let ida = roster.add("dev-a", Kind::Device);
    let idb = roster.add("node-b", Kind::Node);
    let net = NetGenesis(roster.genesis());
    let fa = roster.member("dev-a").unwrap().fpr;
    let fb = roster.member("node-b").unwrap().fpr;

    let mut table = PolicyTable::default_for_net(net, fa, Kind::Device);
    table.add_defaults_for_identity(net, fb, Kind::Node);
    let gate = Gate::build_with_options(roster.clone(), table, cfg(), GateOptions::default()).unwrap();
    let _na = gate.add_node(ident(&roster, ida), vec![]).unwrap();
    let nb = gate.add_node(ident(&roster, idb), vec![]).unwrap();

    let (tx, mut rx) = mpsc::channel::<GateChannel>(8);
    for svc in [SVC_TASK_DISPATCH, SVC_SCREEN_VIEW] {
        let tx = tx.clone();
        nb.serve(
            svc,
            GateHandler::new(move |req: GateRequest| {
                let tx = tx.clone();
                async move {
                    if let Ok(ch) = req.accept(b"").await {
                        let _ = tx.send(ch).await;
                    }
                }
            }),
        )
        .unwrap();
    }

    // 1. 请求-响应半关流：发起方 write_all + shutdown()，接收方 read_to_end 后仍能 write_all + shutdown() 回写响应
    let mut ch_a = gate.open(&fa, "node-b", &SVC_TASK_DISPATCH, b"").await.unwrap();
    let mut ch_b = rx.recv().await.unwrap();
    ch_a.write_all(b"req-payload").await.unwrap();
    ch_a.shutdown().await.unwrap();
    assert!(!ch_a.is_closed(), "单向 shutdown 写端不应关闭双向通道");

    let mut req_body = Vec::new();
    ch_b.read_to_end(&mut req_body).await.unwrap();
    assert_eq!(req_body, b"req-payload");
    assert!(!ch_b.is_closed(), "收到对端单向 EOF 绝不可关闭写方向或脱管监控");
    assert!(gate.active_channel_count().unwrap() >= 2);

    ch_b.write_all(b"resp-ok").await.unwrap();
    ch_b.shutdown().await.unwrap();
    assert!(ch_b.is_closed(), "收发双向均收口后应关闭通道生命周期");

    let mut resp_body = Vec::new();
    ch_a.read_to_end(&mut resp_body).await.unwrap();
    assert_eq!(resp_body, b"resp-ok");
    assert!(ch_a.is_closed());

    // 2. 握手半关不杀派生会话，且通道仍在监控下（进入 Frozen 时立刻级联关闭派生会话）
    let mut sv_a = gate.open(&fa, "node-b", &SVC_SCREEN_VIEW, b"").await.unwrap();
    let mut sv_b = rx.recv().await.unwrap();
    let media = sv_b.derive_default(DerivedKind::WebRtcMedia, None).unwrap();
    sv_a.write_all(b"sdp-offer").await.unwrap();
    sv_a.shutdown().await.unwrap();

    let mut offer = Vec::new();
    sv_b.read_to_end(&mut offer).await.unwrap();
    assert_eq!(offer, b"sdp-offer");
    assert!(!sv_b.is_closed(), "握手半关不能关闭 screen.view 通道");
    assert!(!media.is_closed(), "握手半关绝不能杀掉存活的 WebRtcMedia 派生会话");

    // 通道仍在实时监控中：名册进入 Frozen 时立即 RESET 并关闭派生会话
    roster.set_state(RosterState::Frozen);
    let why = tokio::time::timeout(Duration::from_secs(2), media.closed()).await.unwrap();
    assert_eq!(why, "frozen");

    // 3. 安全锁中毒后 poll_shutdown 必须 fail-closed 报 ConnectionReset
    roster.set_state(RosterState::CaughtUp);
    let mut ch_p_a = gate.open(&fa, "node-b", &SVC_TASK_DISPATCH, b"").await.unwrap();
    let _ch_p_b = rx.recv().await.unwrap();
    gate.poison_policy_for_test();
    assert_eq!(ch_p_a.shutdown().await.unwrap_err().kind(), std::io::ErrorKind::ConnectionReset);

    gate.close().await;
}

/// `GateRequest::accept` 在通道交出前遇 `HomeUnreachable` / `RosterStale` 失败时，自动标 `FailedBeforeStart`，
/// 名册恢复后发起方持同一 `IdemToken` 重试必须成功（绝不因误标 `Completed` 永久 `dup` 丢请求）。
#[tokio::test(flavor = "current_thread")]
async fn accept_pre_delivery_failure_marks_failed_before_start_allowing_retry() {
    let roster = FakeRoster::new();
    let ida = roster.add("dev-a", Kind::Device);
    let idb = roster.add("node-b", Kind::Node);
    let net = NetGenesis(roster.genesis());
    let fa = roster.member("dev-a").unwrap().fpr;
    let fb = roster.member("node-b").unwrap().fpr;

    let clock = TestGateClock::new(1_700_000_000_000);
    let mut table = PolicyTable::default_for_net(net, fa, Kind::Device);
    table.add_defaults_for_identity(net, fb, Kind::Node);

    let opts = GateOptions::default().with_clock(clock.clone());
    let gate = Gate::build_with_options(roster.clone(), table, cfg(), opts).unwrap();
    let _na = gate.add_node(ident(&roster, ida), vec![]).unwrap();
    let nb = gate.add_node(ident(&roster, idb), vec![]).unwrap();

    clock.advance_wall_ms(20_000);
    let fail_once = Arc::new(AtomicBool::new(true));
    let roster_h = roster.clone();
    let (tx, mut rx) = mpsc::channel::<GateChannel>(4);
    nb.serve(
        SVC_APPROVE,
        GateHandler::new(move |req: GateRequest| {
            let fail_once = fail_once.clone();
            let roster_h = roster_h.clone();
            let tx = tx.clone();
            async move {
                if fail_once.swap(false, Ordering::SeqCst) {
                    // 模拟收端刚进 handler、尚未 accept 之前名册进入 HomeUnreachable
                    roster_h.set_state(RosterState::HomeUnreachable);
                    let err = req.accept(b"").await.unwrap_err();
                    assert_eq!(err, GateError::HomeUnreachable);
                    return;
                }
                if let Ok(ch) = req.accept(b"").await {
                    let _ = tx.send(ch).await;
                }
            }
        }),
    )
    .unwrap();

    let tok = IdemToken { at: clock.wall_ms(), id: [0x77; 16], h: [0x88; 32] };
    let params = tok.to_json_params();

    // 首次请求在 accept 前置复核处失败（对端收到 stale → RosterStale）
    assert_eq!(gate.open(&fa, "node-b", &SVC_APPROVE, &params).await.err(), Some(GateError::RosterStale));

    // 名册恢复后，用完全相同的 IdemToken 重试必须成功交付！
    roster.set_state(RosterState::CaughtUp);
    let _ch_a = gate.open(&fa, "node-b", &SVC_APPROVE, &params).await.unwrap();
    let mut ch_b = rx.recv().await.unwrap();
    ch_b.idem_mut().unwrap().mark_completed("approved");
    drop(ch_b);

    // 真正执行完成后再重试才回 dup
    assert_eq!(gate.open(&fa, "node-b", &SVC_APPROVE, &params).await.err(), Some(GateError::DuplicateIdempotencyKey));
    gate.close().await;
}

/// 重复 `add_node` 绝不破坏存活节点的 `LocalIndex`；已吊销本地身份立刻从 `LocalIndex` / `GatedRoster` 摘除。
#[tokio::test(flavor = "current_thread")]
async fn duplicate_add_node_preserves_live_index_and_revoked_local_identity_is_pruned() {
    let roster = FakeRoster::new();
    let ida = roster.add("dev-a", Kind::Device);
    let idb = roster.add("node-b", Kind::Node);
    let idc = roster.add("node-c", Kind::Node);
    let net = NetGenesis(roster.genesis());
    let fa = roster.member("dev-a").unwrap().fpr;
    let fb = roster.member("node-b").unwrap().fpr;
    let fc = roster.member("node-c").unwrap().fpr;

    let persons = Arc::new(PersonDirectory::new());
    persons.set_owner(net, fa, PersonId::new("alice").unwrap()).unwrap();
    persons.set_owner(net, fb, PersonId::new("alice").unwrap()).unwrap();
    persons.set_owner(net, fc, PersonId::new("bob").unwrap()).unwrap();

    let mut table = PolicyTable::default_for_net(net, fa, Kind::Device);
    table.add_defaults_for_identity(net, fb, Kind::Node);
    table.add_defaults_for_identity(net, fc, Kind::Node);
    let opts = GateOptions::default().with_persons(persons.clone());
    let gate = Gate::build_with_options(roster.clone(), table, cfg(), opts).unwrap();

    let _na = gate.add_node(ident(&roster, ida.clone()), vec![]).unwrap();
    let nb = gate.add_node(ident(&roster, idb), vec![]).unwrap();
    let _nc = gate.add_node(ident(&roster, idc), vec![]).unwrap();
    nb.serve(
        SVC_TASK_DISPATCH,
        GateHandler::new(|req: GateRequest| async move {
            let _ = req.accept(b"").await;
        }),
    )
    .unwrap();

    // 1. 重复 add_node 同一身份：返回错误，但原节点 dev-a 仍照常工作（LocalIndex 未被误删）
    assert!(matches!(gate.add_node(ident(&roster, ida), vec![]), Err(GateError::Transport(_))));
    let ch = gate.open(&fa, "node-b", &SVC_TASK_DISPATCH, b"").await.unwrap();
    assert_eq!(ch.peer().cid, "node-b");
    drop(ch);

    // 2. 直接验证 GatedRoster：当本地身份 dev-a 被底层名册吊销后，不能继续借 dev-a 的人归属暴露 alice 的 node-b！
    let locals = LocalIndex::new();
    locals.insert("dev-a".into(), fa, Kind::Device).unwrap();
    locals.insert("node-c".into(), fc, Kind::Node).unwrap();
    let policy = PolicyStore::new(PolicyTable::default_for_net(net, fa, Kind::Device));
    let clock = TestGateClock::new(1_700_000_000_000);
    let gr = GatedRoster::new(net, roster.clone(), locals.clone(), policy, persons, Arc::new(DenyAllTickets), clock);
    assert!(gr.member("node-b").is_some(), "dev-a 在册时同人 node-b 可见");
    roster.revoke("dev-a");
    assert_eq!(gr.member("dev-a"), None, "已吊销自身返回 None");
    assert_eq!(gr.member("node-b"), None, "dev-a 被吊销后绝不能再借它暴露 alice 的 node-b");
    assert!(gr.member("node-c").is_some(), "未吊销的 bob 自身 node-c 仍可见");

    // 同步确认 gate 侧重判也把已吊销的 dev-a 从 LocalIndex 清理并拒绝开流
    gate.trigger_recheck();
    assert_eq!(gate.open(&fa, "node-b", &SVC_TASK_DISPATCH, b"").await.err(), Some(GateError::Denied));

    gate.close().await;
}

/// 无状态内联验票器：仅当 `q.raw_ticket` 携带合法签名字节才通过，绝不依赖全局预存表。
struct StatelessInlineTicketVerifier {
    secret: Vec<u8>,
    expires_at_ms: u64,
}

impl TicketVerifier for StatelessInlineTicketVerifier {
    fn verify(&self, q: &TicketQuery<'_>) -> Option<TicketGrant> {
        // 连接级无 raw_ticket 时仅校验方向为 task.dispatch 候选连接，通道级强制校验 raw_ticket 精确匹配
        if q.service.is_some() && q.raw_ticket != Some(self.secret.as_slice()) {
            return None;
        }
        let mut g = TicketGrant::new("tk-inline");
        g.expires_at_ms = Some(self.expires_at_ms);
        Some(g)
    }
}

/// 无状态内联 `raw_ticket` 经 `recheck_active` 存活并按期自动到期；`accept` 前策略收紧立即同步拒；
/// 派生会话自定义 `max_expires_at_ms` 实时按 `GateClock` 拒绝过期派生并自动关闭。
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn stateless_inline_ticket_survives_recheck_accept_rechecks_policy_and_derived_expires() {
    let roster = FakeRoster::new();
    let ida = roster.add("dev-a", Kind::Device);
    let idb = roster.add("node-b", Kind::Node);
    let net = NetGenesis(roster.genesis());
    let fa = roster.member("dev-a").unwrap().fpr;
    let fb = roster.member("node-b").unwrap().fpr;

    let persons = Arc::new(PersonDirectory::new());
    persons.set_owner(net, fa, PersonId::new("alice").unwrap()).unwrap();
    persons.set_owner(net, fb, PersonId::new("bob").unwrap()).unwrap();

    let clock = TestGateClock::new(1_700_000_000_000);
    let exp = clock.wall_ms() + 10_000;
    let tickets = Arc::new(StatelessInlineTicketVerifier { secret: b"inline-sig-ok".to_vec(), expires_at_ms: exp });

    let mut table = PolicyTable::default_for_net(net, fa, Kind::Device);
    table.add_defaults_for_identity(net, fb, Kind::Node);
    let opts = GateOptions::default().with_persons(persons.clone()).with_tickets(tickets).with_clock(clock.clone());
    let gate = Gate::build_with_options(roster.clone(), table.clone(), cfg(), opts).unwrap();
    let _na = gate.add_node(ident(&roster, ida), vec![]).unwrap();
    let nb = gate.add_node(ident(&roster, idb), vec![]).unwrap();

    let (tx, mut rx) = mpsc::channel::<GateChannel>(4);
    nb.serve(
        SVC_TASK_DISPATCH,
        GateHandler::new(move |req: GateRequest| {
            let tx = tx.clone();
            async move {
                if let Ok(ch) = req.accept(b"").await {
                    let _ = tx.send(ch).await;
                }
            }
        }),
    )
    .unwrap();

    // 1. 内联 raw_ticket 建流后经 trigger_recheck 与后台 monitor_loop 重判必须保持存活，到期后自动 RESET
    let ch_a = gate.open(&fa, "node-b", &SVC_TASK_DISPATCH, br#"{"ticket":"inline-sig-ok"}"#).await.unwrap();
    let ch_b = rx.recv().await.unwrap();
    gate.trigger_recheck();
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    assert!(!ch_a.is_closed() && !ch_b.is_closed(), "无状态内联票据必须被 ActiveChannelEntry 保留并通过 recheck_active");

    // 2. 派生会话自定义 max_expires_at_ms：已过期立即拒；未过期 5s 后自动关闭并触发 on_close 回调
    let already_expired = DerivedScope::read_only(Some(clock.wall_ms()));
    assert_eq!(ch_b.derive(DerivedKind::Custom { label: "old".into() }, already_expired, None).err(), Some(DerivedError::ParentClosed));
    let hook_fired = Arc::new(AtomicBool::new(false));
    let hf = hook_fired.clone();
    let custom_exp = DerivedScope::read_only(Some(clock.wall_ms() + 5_000));
    let derived = ch_b
        .derive(
            DerivedKind::Custom { label: "short".into() },
            custom_exp,
            Some(Box::new(move |why| {
                if why == "expired" {
                    hf.store(true, Ordering::SeqCst);
                }
            })),
        )
        .unwrap();
    clock.advance_wall_ms(4_000);
    tokio::time::advance(Duration::from_secs(4)).await;
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    assert!(!derived.is_closed());
    clock.advance_wall_ms(2_000);
    tokio::time::advance(Duration::from_secs(2)).await;
    let d_why = tokio::time::timeout(Duration::from_secs(5), derived.closed()).await.unwrap();
    assert_eq!(d_why, "expired");
    assert!(derived.is_closed());
    assert!(hook_fired.load(Ordering::SeqCst));

    // 到 11s 时整条带票通道随票自动到期 RESET
    clock.advance_wall_ms(5_000);
    tokio::time::advance(Duration::from_secs(5)).await;
    let ch_why = tokio::time::timeout(Duration::from_secs(5), ch_b.closed()).await.unwrap();
    assert_eq!(ch_why, "ticket_expired");

    // 3. TOCTOU：handler 收到请求但在 req.accept 前策略被收紧 → accept 必须同步报 Denied
    persons.set_owner(net, fb, PersonId::new("alice").unwrap()).unwrap();
    let gate_h = gate.clone();
    let mut tighter = table.clone();
    assert!(tighter.remove(&PolicyRule::same_person(net, fb, Inbound, SVC_TERM_ATTACH, PeerSelector::SamePersonKind(Kind::Device))));
    let (res_tx, mut res_rx) = mpsc::channel::<Result<(), GateError>>(1);
    nb.serve(
        SVC_TERM_ATTACH,
        GateHandler::new(move |req: GateRequest| {
            let gate_h = gate_h.clone();
            let tighter = tighter.clone();
            let res_tx = res_tx.clone();
            async move {
                gate_h.tighten_policy(tighter).unwrap();
                let r = req.accept(b"").await.map(|_| ());
                let _ = res_tx.send(r).await;
            }
        }),
    )
    .unwrap();
    assert_eq!(gate.open(&fa, "node-b", &SVC_TERM_ATTACH, b"").await.err(), Some(GateError::Denied));
    assert_eq!(res_rx.recv().await.unwrap(), Err(GateError::Denied));

    gate.close().await;
}

#[test]
fn summarize_sess_snapshot_classifies_quic_lan_p2p_relay_pipe_and_backups() {
    use pa_link::{Role, RouteKind, RouteSnapshot, SessId, SessSnapshot, SwitchCounts};
    use std::net::SocketAddr;

    let mk_snap = |peer: &str, send_route: Option<RouteKind>, routes: Vec<RouteSnapshot>| SessSnapshot {
        id: SessId([1; 16]),
        role: Role::Initiator,
        peer: peer.into(),
        send_route,
        routes,
        switches: SwitchCounts::default(),
        rewritten: 0,
        delivered: 0,
    };

    // 1. QUIC 私网直连 + Relay 备路 → LanDirect (1 跳), has_relay_backup=true, srtt=4ms
    let lan_snap = mk_snap(
        "mac-lan",
        Some(RouteKind::Quic),
        vec![
            RouteSnapshot {
                id: 1,
                kind: RouteKind::Relay,
                live: true,
                send: false,
                suspect: false,
                srtt: Some(Duration::from_millis(65)),
                rtt_idle: None,
                peer_addr: None,
            },
            RouteSnapshot {
                id: 2,
                kind: RouteKind::Quic,
                live: true,
                send: true,
                suspect: false,
                srtt: Some(Duration::from_millis(4)),
                rtt_idle: None,
                peer_addr: Some("192.168.1.20:54321".parse::<SocketAddr>().unwrap()),
            },
        ],
    );
    let st_lan = crate::link::summarize_sess_snapshot(&lan_snap);
    assert_eq!(st_lan.path, GateLinkPath::LanDirect);
    assert_eq!(st_lan.hops, 1);
    assert_eq!(st_lan.srtt_ms, Some(4));
    assert_eq!(st_lan.route_count, 2);
    assert!(!st_lan.has_direct_backup);
    assert!(st_lan.has_relay_backup);

    // 2. QUIC 公网直连 → P2pDirect (1 跳), srtt=28ms
    let p2p_snap = mk_snap(
        "mac-p2p",
        Some(RouteKind::Quic),
        vec![RouteSnapshot {
            id: 3,
            kind: RouteKind::Quic,
            live: true,
            send: true,
            suspect: false,
            srtt: Some(Duration::from_millis(28)),
            rtt_idle: None,
            peer_addr: Some("1.1.1.1:4433".parse::<SocketAddr>().unwrap()),
        }],
    );
    let st_p2p = crate::link::summarize_sess_snapshot(&p2p_snap);
    assert_eq!(st_p2p.path, GateLinkPath::P2pDirect);
    assert_eq!(st_p2p.hops, 1);
    assert_eq!(st_p2p.srtt_ms, Some(28));

    // 3. Hub Relay 主路 + QUIC 直连备路 → HubRelay (2 跳), has_direct_backup=true
    let relay_snap = mk_snap(
        "mac-relay",
        Some(RouteKind::Relay),
        vec![
            RouteSnapshot {
                id: 4,
                kind: RouteKind::Relay,
                live: true,
                send: true,
                suspect: false,
                srtt: Some(Duration::from_millis(82)),
                rtt_idle: None,
                peer_addr: None,
            },
            RouteSnapshot {
                id: 5,
                kind: RouteKind::Quic,
                live: true,
                send: false,
                suspect: false,
                srtt: Some(Duration::from_millis(12)),
                rtt_idle: None,
                peer_addr: Some("100.64.1.9:50000".parse::<SocketAddr>().unwrap()),
            },
        ],
    );
    let st_relay = crate::link::summarize_sess_snapshot(&relay_snap);
    assert_eq!(st_relay.path, GateLinkPath::HubRelay);
    assert_eq!(st_relay.hops, 2);
    assert_eq!(st_relay.srtt_ms, Some(82));
    assert!(st_relay.has_direct_backup);
    assert!(!st_relay.has_relay_backup);

    // 4. 无活跃路由 → Connecting (0 跳)
    let conn_snap = mk_snap("mac-init", None, vec![]);
    let st_conn = crate::link::summarize_sess_snapshot(&conn_snap);
    assert_eq!(st_conn.path, GateLinkPath::Connecting);
    assert_eq!(st_conn.hops, 0);
    assert_eq!(st_conn.srtt_ms, None);
    assert_eq!(st_conn.route_count, 0);
}

#[tokio::test]
async fn gate_options_wire_direct_stun_and_portmap() {
    let stun = crate::resolve_stun_servers(&["203.0.113.186:3478".to_owned(), "162.159.207.0:3478".to_owned()]).await;
    assert!(!stun.is_empty());
    assert!(crate::resolve_stun_servers(&["none".to_owned()]).await.is_empty());

    let roster = FakeRoster::new();
    let _id = roster.add("a", Kind::Node);
    let roster_dyn: Arc<dyn Roster> = roster.clone();
    assert!(GateOptions::default().excluded_ifaces.is_none());
    let opts = GateOptions::default()
        .with_stun_servers(stun)
        .with_portmap_enabled(true)
        .with_excluded_ifaces(vec!["eth9".to_owned()])
        .with_corp_if_allowlist(vec!["utun4".to_owned()]);
    assert_eq!(opts.excluded_ifaces, Some(vec!["eth9".to_owned()]));
    let gate =
        Gate::build_with_options(roster_dyn, PolicyTable::new(), GateConfig { quic_bind: None, bind_if: None, direct_enabled: true }, opts)
            .expect("GateOptions with stun/portmap/excluded/allowlist must construct cleanly");
    gate.close().await;
}

/// 默认 STUN 列表（pa-proto）就是 pa-link 的内置兜底那一对，顺序也一样：两处只要有一处改了，这里就挂。
#[test]
fn default_stun_specs_match_link_fallback() {
    let parsed: Vec<SocketAddr> = crate::DEFAULT_LINK_STUN_SPECS.iter().map(|s| s.parse().expect("默认 STUN 必须是 IP 字面量")).collect();
    assert_eq!(parsed, pa_link::direct::srflx::FALLBACK_STUN_SERVERS.to_vec());
}

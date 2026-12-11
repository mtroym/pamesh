//! 「只拦握手」（`docs/specs/link-protocol.md` §3.2）的生产链路端到端：真的 `SharedRoster`（假墙钟）→ `Gate::new_shared`（里面是
//! `E2eRoster` → `GatedRoster`）→ pa-link 的握手闸门，三个本地身份走本机管道。只导入 `pa_gate`、`pa_proto`、`pa_e2e`。
//!
//! 两种情况共享名册都报追平、`handshake_hold()` 为真，要新建会话的被 Link 握手闸门拒（`GateError::RosterStale`），条目到了
//! 当场恢复：
//! - device 报了更新的名册头、Hub 等满 `ROSTER_WAIT` 还不给那一条，共享名册放弃等待；这时已有会话上照常开新通道
//!   （`Dial` 看追平）；
//! - Hub 回滚、本端又没有高水位，影子重放到 Hub 报的旧头就报追平，本端已有的那条还没重新核对。
//!
//! 中间任何一层没把 `handshake_hold` 交上去（比如写成 `false`；trait 里没有默认实现），新建就会被放行。`resume` 的 10 分钟上限要暂停 tokio 钟、
//! 断路由，这里不做，见 `pa-link` 的 `roster_limit` 用例。
//!
//! 到达按哈希核对（`docs/specs/e2e.md` §4.1「对端名册头检查点」）：Hub 在被扣的位置换一条别的合法条目，共享名册按分叉冻结，
//! 这一层不用改也接得上（`state()` 报 `Frozen`，已有会话拆掉、新开一律拒）。
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use pa_e2e::{Entry, Identity, Incoming, MemStore, MemberConfig, MemberSession, RecoveryKey, SharedRoster, SharedRosterConfig};
use pa_gate::{
    Gate, GateConfig, GateError, GateHandler, GateIdentity, GateNode, GateRequest, PeerSelector, PolicyDir, PolicyRule, PolicyTable,
    SVC_TASK_DISPATCH,
};
use pa_proto::id::{Fpr, Kind, NetGenesis, RosterState};

/// 一个网：device `dev-hold` 建网，依次加 node-1、node-2、node-3（`entries` 共 4 条，`claim` 是 4 条的名册头），共享名册用
/// 可拨的假墙钟。`ids` 是 dev-hold、node-1、node-2 的私钥，[`start`] 时交给 gate。`sub` 是 dev-hold 在第 3 条（加 node-3 的位置）
/// 签的另一条（加 node-4）：签名合法，和 `entries[3]` 不同。
struct Net {
    ids: Vec<Identity>,
    fprs: Vec<Fpr>,
    genesis: NetGenesis,
    entries: Vec<Entry>,
    claim: pa_e2e::Head,
    sub: Entry,
    skew: Arc<AtomicU64>,
    shared: Arc<SharedRoster>,
}

fn net() -> Net {
    let ids: Vec<Identity> = ["dev-hold", "node-1", "node-2"].into_iter().map(|c| Identity::generate(c).unwrap()).collect();
    let rk = RecoveryKey::generate();
    let g0 = Entry::genesis(&ids[0], &rk, 1_732_800_000_000);
    let genesis = NetGenesis(g0.hash());
    let mut wire = pa_e2e::Roster::new(g0.hash());
    wire.apply(g0.bytes()).unwrap();
    let mut entries = vec![g0];
    let n3 = Identity::generate("node-3").unwrap();
    let mut sub = None;
    for (i, id) in [&ids[1], &ids[2], &n3].into_iter().enumerate() {
        if i == 2 {
            let n4 = Identity::generate("node-4").unwrap();
            sub = Some(wire.new_add(&ids[0], n4.member(Kind::Node), 1_732_800_000_009).unwrap());
        }
        let e = wire.new_add(&ids[0], id.member(Kind::Node), 1_732_800_000_001 + i as i64).unwrap();
        wire.apply(e.bytes()).unwrap();
        entries.push(e);
    }
    let claim = wire.head().unwrap();
    let sub = sub.unwrap();
    let fprs = ids.iter().map(Identity::fpr).collect();
    let skew = Arc::new(AtomicU64::new(0));
    let sk = skew.clone();
    let clock: pa_e2e::Clock = Arc::new(move || SystemTime::now() + Duration::from_secs(sk.load(Ordering::SeqCst)));
    let shared = Arc::new(SharedRoster::new(genesis, SharedRosterConfig { clock, ..SharedRosterConfig::default() }).unwrap());
    Net { ids, fprs, genesis, entries, claim, sub, skew, shared }
}

/// 名册会话第 from+1 到第 to 条（seq 从 1 起）。
fn feed(shared: &SharedRoster, entries: &[Entry], from: usize, to: usize) {
    for (i, e) in entries.iter().enumerate().take(to).skip(from) {
        let m = Incoming { conv: pa_e2e::DEFAULT_ROSTER_CONV, seq: i as i64 + 1, cseq: i as i64 + 1, from: "dev-hold", body: e.bytes() };
        shared.handle_roster(&m).unwrap();
    }
}

/// 在网的共享名册上建 gate：dev 出站、node-1 / node-2 入站提供 `SVC_TASK_DISPATCH`。三个身份都要已经在本端名册里。
fn start(net: &mut Net) -> (Gate, Fpr, Vec<GateNode>) {
    let (shared, fprs) = (&net.shared, &net.fprs);
    let mut policy = PolicyTable::new();
    policy.insert(PolicyRule::same_person(net.genesis, fprs[0], PolicyDir::Outbound, SVC_TASK_DISPATCH, PeerSelector::SamePerson)).unwrap();
    for f in &fprs[1..] {
        policy.insert(PolicyRule::same_person(net.genesis, *f, PolicyDir::Inbound, SVC_TASK_DISPATCH, PeerSelector::SamePerson)).unwrap();
    }
    let gate = Gate::new_shared(shared.clone(), policy, GateConfig { quic_bind: None, bind_if: None, direct_enabled: false }).unwrap();
    let mut nodes = Vec::new();
    for (i, id) in std::mem::take(&mut net.ids).into_iter().enumerate() {
        let m = MemberSession::open(id, None, Box::new(MemStore::new()), shared.clone(), MemberConfig::default()).unwrap();
        let n = gate.add_node(GateIdentity::from_member(Arc::new(m)).unwrap(), vec![]).unwrap();
        if i > 0 {
            n.serve(
                SVC_TASK_DISPATCH,
                GateHandler::new(|req: GateRequest| async move {
                    let _ = req.accept(b"").await;
                }),
            )
            .unwrap();
        }
        nodes.push(n);
    }
    (gate, fprs[0], nodes)
}

#[tokio::test]
async fn withheld_head_blocks_new_handshake_keeps_existing_session() {
    let mut net = net();
    let shared = net.shared.clone();
    feed(&shared, &net.entries, 0, 3);
    shared.on_welcome(Some(3)).unwrap();
    assert_eq!(shared.roster_state(), RosterState::CaughtUp);
    let (gate, dev_fpr, nodes) = start(&mut net);

    // 追平时先和 node-1 建好会话
    let ch1 = gate.open(&dev_fpr, "node-1", &SVC_TASK_DISPATCH, b"").await.unwrap();

    // device 报了更新的名册头（含 node-3 那一条），Hub 一直不给：等满 ROSTER_WAIT 放弃，回到追平，只拦握手
    assert_eq!(shared.note_peer_head(&dev_fpr, net.claim).unwrap(), Some(pa_e2e::HeadStatus::Ahead));
    assert_eq!(shared.roster_state(), RosterState::Behind);
    net.skew.store(pa_e2e::ROSTER_WAIT.as_secs() + 1, Ordering::SeqCst);
    assert_eq!(shared.roster_state(), RosterState::CaughtUp, "放弃以后宿主照追平处理");
    assert!(shared.handshake_hold());

    let ch2 = gate.open(&dev_fpr, "node-1", &SVC_TASK_DISPATCH, b"").await;
    assert!(ch2.is_ok(), "已有会话上照常开新通道: {:?}", ch2.err());
    let err = gate.open(&dev_fpr, "node-2", &SVC_TASK_DISPATCH, b"").await.err();
    assert!(matches!(err, Some(GateError::RosterStale)), "要新建会话的被握手闸门拒: {err:?}");

    // Hub 补上那一条：不再拦握手，新建照常
    feed(&shared, &net.entries, 3, 4);
    assert!(!shared.handshake_hold(), "条目到了");
    let ch3 = gate.open(&dev_fpr, "node-2", &SVC_TASK_DISPATCH, b"").await;
    assert!(ch3.is_ok(), "条目到了以后新建照常: {:?}", ch3.err());

    drop((ch1, ch2, ch3, nodes));
    gate.close().await;
}

/// welcome 报 5 条、本端应用了 3 条（落后，没追平过、没有高水位），Hub 回滚，重连 welcome 报 2 条，影子重放
/// 2 条名册就报追平。本端已有的第 3 条（加 node-2）还没重新核对，要新建会话的被拒；Hub 补回第 3 条恢复。本端从没追平过，
/// 回滚之前建不了会话，所以这里没有「已有会话开新通道」那一步（那一步看的是 `state()`，和等满放弃那种情况同一处，上一个用例覆盖）。
#[tokio::test]
async fn rollback_replay_behind_local_blocks_new_handshake() {
    let mut net = net();
    let shared = net.shared.clone();
    shared.on_welcome(Some(5)).unwrap();
    feed(&shared, &net.entries, 0, 3);
    assert_eq!(shared.roster_state(), RosterState::Behind, "Hub 报 5 条，本端 3 条");
    assert_eq!(shared.high_water(), None, "没有高水位");
    shared.on_home_disconnected().unwrap();
    shared.on_welcome(Some(2)).unwrap();
    feed(&shared, &net.entries, 0, 2);
    assert_eq!(shared.roster_state(), RosterState::CaughtUp, "原有行为，重放到 Hub 报的旧头就追平");
    assert!(shared.handshake_hold(), "重放还没追上本端已有的 3 条");
    let (gate, dev_fpr, nodes) = start(&mut net);

    let err = gate.open(&dev_fpr, "node-2", &SVC_TASK_DISPATCH, b"").await.err();
    assert!(matches!(err, Some(GateError::RosterStale)), "要新建会话的被握手闸门拒: {err:?}");

    // Hub 补回本端已有的第 3 条：重放追上本端，新建照常
    feed(&shared, &net.entries, 2, 3);
    assert!(!shared.handshake_hold(), "重放追上本端");
    let ch = gate.open(&dev_fpr, "node-2", &SVC_TASK_DISPATCH, b"").await;
    assert!(ch.is_ok(), "追上以后新建照常: {:?}", ch.err());

    drop((ch, nodes));
    gate.close().await;
}

/// 断开 home 时 device 报的离谱名册头（`n = 本端 + 1000`），和连着时一个 16 条以内的假名册头（`n = 本端 + 15`），
/// 在 Link 握手闸门上的效果一样：落后的 `ROSTER_WAIT` 里新建会话被拒；放弃以后新建仍被拒、已有会话上照常开新通道。名册
/// 再长 16 条以后解除那一步在 `pa-e2e` 的 `offline_bogus_head_costs_like_connected_fake_head`（三样读数逐步相同）。要是
/// 在重连 welcome 时丢掉离谱的那个名册头，重连以后新建就放行了，这个用例会挂。
#[tokio::test]
async fn offline_bogus_head_gates_like_connected_fake_head() {
    let mut rows = Vec::new();
    for offline in [true, false] {
        let mut net = net();
        let shared = net.shared.clone();
        feed(&shared, &net.entries, 0, 3);
        shared.on_welcome(Some(3)).unwrap();
        let (gate, dev_fpr, nodes) = start(&mut net);
        let ch1 = gate.open(&dev_fpr, "node-1", &SVC_TASK_DISPATCH, b"").await.unwrap();
        if offline {
            shared.on_home_disconnected().unwrap();
            assert_eq!(shared.note_peer_head(&dev_fpr, pa_e2e::Head { n: 3 + 1000, h: [7; 32] }).unwrap(), Some(pa_e2e::HeadStatus::Ahead));
            shared.on_welcome(Some(3)).unwrap();
        } else {
            assert_eq!(shared.note_peer_head(&dev_fpr, pa_e2e::Head { n: 3 + 15, h: [7; 32] }).unwrap(), Some(pa_e2e::HeadStatus::Ahead));
        }
        let behind = shared.roster_state();
        let new_behind = gate.open(&dev_fpr, "node-2", &SVC_TASK_DISPATCH, b"").await.err();
        net.skew.store(pa_e2e::ROSTER_WAIT.as_secs() + 1, Ordering::SeqCst);
        let (gave_up, hold) = (shared.roster_state(), shared.handshake_hold());
        let existing = gate.open(&dev_fpr, "node-1", &SVC_TASK_DISPATCH, b"").await;
        let new_held = gate.open(&dev_fpr, "node-2", &SVC_TASK_DISPATCH, b"").await.err();
        let row = (
            behind,
            matches!(new_behind, Some(GateError::RosterStale)),
            gave_up,
            hold,
            existing.is_ok(),
            matches!(new_held, Some(GateError::RosterStale)),
        );
        assert_eq!(row, (RosterState::Behind, true, RosterState::CaughtUp, true, true, true), "离谱的在断开时报={offline}");
        rows.push(row);
        drop((ch1, existing, nodes));
        gate.close().await;
    }
    assert_eq!(rows[0], rows[1]);
}

/// device 报了更新的名册头（含 node-3 那一条），Hub 扣着、等满放弃，已有会话照常；Hub 在那个位置换一条别的签名合法的条目
/// （加 node-4）送来：共享名册按分叉冻结，已有会话被拆（`frozen`），往哪个节点新开都拒（`GateError::RosterStale`）。只按条数算
/// 到达的话，这一条一到就解除拦握手、新建放行，被扣的那一条其实没到。
#[tokio::test]
async fn substituted_entry_freezes_and_tears_down_sessions() {
    let mut net = net();
    let shared = net.shared.clone();
    feed(&shared, &net.entries, 0, 3);
    shared.on_welcome(Some(3)).unwrap();
    let (gate, dev_fpr, nodes) = start(&mut net);
    let ch1 = gate.open(&dev_fpr, "node-1", &SVC_TASK_DISPATCH, b"").await.unwrap();

    assert_eq!(shared.note_peer_head(&dev_fpr, net.claim).unwrap(), Some(pa_e2e::HeadStatus::Ahead));
    net.skew.store(pa_e2e::ROSTER_WAIT.as_secs() + 1, Ordering::SeqCst);
    assert_eq!(shared.roster_state(), RosterState::CaughtUp, "放弃");
    assert!(shared.handshake_hold());

    let sub = net.sub.clone();
    feed(&shared, &[net.entries[..3].to_vec(), vec![sub]].concat(), 3, 4);
    assert_eq!(shared.roster_state(), RosterState::Frozen, "换进来的条目按分叉冻结");
    assert!(shared.frozen().is_some_and(|f| f.contains("peer_check")), "{:?}", shared.frozen());
    gate.trigger_recheck();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !ch1.is_closed() {
        assert!(tokio::time::Instant::now() < deadline, "冻结以后已有会话没拆");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // 三个身份挂在同一份共享名册上，两端同时冻结：本端网关重判拆（`frozen`）和对端 Link 拆会话（`peer_reset`）谁先到都行
    let why = ch1.close_reason();
    assert!(matches!(why.as_deref(), Some("frozen" | "peer_reset")), "{why:?}");
    for node in ["node-1", "node-2"] {
        let err = gate.open(&dev_fpr, node, &SVC_TASK_DISPATCH, b"").await.err();
        assert!(matches!(err, Some(GateError::RosterStale)), "冻结以后往 {node} 新开: {err:?}");
    }

    drop((ch1, nodes));
    gate.close().await;
}

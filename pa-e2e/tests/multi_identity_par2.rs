//! `pa-e2e` 同机多身份与 PAR2 的集成测试：
//! - `SharedRoster` + `MemberSession` 同机双身份物理隔离（`docs/specs/e2e.md` §5）、单写者分文件迁移、`O_NOFOLLOW` 与锁中毒全局 fail-closed；
//! - PAR2 M1 容器、签名块规范顺序防篡改、两级优先基准、`hubs` TLV（含未知字段跳过与 home 路由更新）、`set_home`、`upgrade` 门控与 M2 操作；
//! - 人层 `may_author` / `recipients` 跨人默认拒收；
//! - `HomeUnreachable` `T = 10min` 失联判定、动作拒收保 `ctr` 不断链与断连恢复。

#![allow(clippy::unwrap_used)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pa_e2e::*;

const T0_MS: i64 = 1_796_000_000_000;

#[derive(Clone)]
struct FakeClock {
    base: SystemTime,
    off_secs: Arc<AtomicU64>,
}

impl FakeClock {
    fn new() -> Self {
        Self { base: UNIX_EPOCH + Duration::from_millis(T0_MS as u64), off_secs: Arc::new(AtomicU64::new(0)) }
    }
    fn advance(&self, d: Duration) {
        self.off_secs.fetch_add(d.as_secs(), Ordering::SeqCst);
    }
    fn now_ms(&self) -> i64 {
        let s = self.off_secs.load(Ordering::SeqCst);
        T0_MS + (s as i64) * 1000
    }
    fn clock(&self) -> Clock {
        let me = self.clone();
        Arc::new(move || me.base + Duration::from_secs(me.off_secs.load(Ordering::SeqCst)))
    }
}

fn home_hub(id: &str, addr: &str, zone: &str, pins: Vec<[u8; 32]>) -> HubRecord {
    HubRecord {
        hub_id: id.into(),
        addrs: vec![addr.into()],
        zone: Some(zone.into()),
        pins,
        stun: vec!["stun.example.com:3478".into()],
        turn: vec![],
        order_pub: None,
    }
}

fn inc<'a>(conv: &'a str, seq: i64, from: &'a str, body: &'a [u8]) -> Incoming<'a> {
    Incoming { conv, seq, cseq: seq, from, body }
}

/// 1. 同机双身份共享 `SharedRoster`：吊销/高水位/分叉即时共享、node 不可冻结、独立物理文件、锁中毒全局 fail-closed。
#[test]
fn shared_roster_dual_identity_isolation_and_poison_fail_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let clk = FakeClock::new();
    let dir_dev = tmp.path().join("dev");
    let dir_node = tmp.path().join("node");
    let dir_shared = tmp.path().join("shared");

    let (dev_id, rk, g0) = create_first_device(&dir_dev, "mac", clk.now_ms()).unwrap();
    let node_id = create_member(&dir_node, "box1").unwrap();
    let peer_id = Identity::generate("phone").unwrap();

    // 构造名册链：0=genesis(mac), 1=add(box1), 2=add(phone)
    let mut truth = Roster::new(g0.hash());
    truth.apply(g0.bytes()).unwrap();
    let e1 = truth.new_add(&dev_id, node_id.member(Kind::Node), clk.now_ms()).unwrap();
    truth.apply(e1.bytes()).unwrap();
    let e2 = truth.new_add(&dev_id, peer_id.member(Kind::Device), clk.now_ms()).unwrap();
    truth.apply(e2.bytes()).unwrap();

    // 给 box1 的 state.json 写入带旧版 roster_acc 的状态（模拟升级前旧文件，测试先 fsync roster_high.json 再清 state.json.roster_acc）
    let legacy_hw = truth.head_at(1).unwrap();
    let legacy_json = serde_json::json!({
        "v": 2,
        "cid": "box1",
        "genesis": hex::encode(g0.hash()),
        "ctr_floor": 0,
        "sent": {},
        "recv": {},
        "roster_acc": { "n": legacy_hw.n, "h": hex::encode(legacy_hw.h) }
    });
    fs::write(dir_node.join("state.json"), serde_json::to_vec(&legacy_json).unwrap()).unwrap();

    let hw_file = HighWaterFile::open_dir(&dir_shared, Some(g0.hash())).unwrap();
    let shared_events = Arc::new(Mutex::new(Vec::<Event>::new()));
    let sh_ev_c = shared_events.clone();
    let shared = Arc::new(
        SharedRoster::new(
            NetGenesis(g0.hash()),
            SharedRosterConfig {
                roster_conv: DEFAULT_ROSTER_CONV.into(),
                clock: clk.clock(),
                home_unreachable_after: HOME_UNREACHABLE_AFTER,
                events: Some(Box::new(move |e| sh_ev_c.lock().unwrap().push(e.clone()))),
                enable_m2_ops: false,
                high_store: Some(Box::new(hw_file)),
                initial_high: None,
            },
        )
        .unwrap(),
    );

    let dev_sess = MemberSession::open_dir(&dir_dev, shared.clone(), MemberConfig { clock: clk.clock(), events: None }).unwrap();
    let node_sess = MemberSession::open_dir(&dir_node, shared.clone(), MemberConfig { clock: clk.clock(), events: None }).unwrap();

    // 验证旧 state.json.roster_acc 已单向迁移到 dir_node/roster_high.json（0600），且 state.json 不再含 roster_acc
    let migrated_hw_path = dir_node.join(FILE_ROSTER_HIGH);
    assert!(migrated_hw_path.exists(), "迁移必须先落盘 roster_high.json");
    assert_eq!(fs::metadata(&migrated_hw_path).unwrap().permissions().mode() & 0o777, 0o600);
    let node_state_txt = fs::read_to_string(dir_node.join("state.json")).unwrap();
    assert!(!node_state_txt.contains("roster_acc"), "迁移后 state.json 不应残留 roster_acc");
    assert_eq!(shared.high_water(), Some(legacy_hw), "挂载身份的高水位应进入共享防回滚集合");

    // 符号链接攻击防御（O_NOFOLLOW）：把一个临时目录的 roster_high.json 换成软链应被拒绝
    let sym_dir = tmp.path().join("sym");
    fs::create_dir_all(&sym_dir).unwrap();
    let target = tmp.path().join("outside");
    fs::write(&target, b"x").unwrap();
    std::os::unix::fs::symlink(&target, sym_dir.join(FILE_ROSTER_HIGH)).unwrap();
    let sym_hw = HighWaterFile::new(sym_dir.join(FILE_ROSTER_HIGH), None);
    assert!(sym_hw.save(g0.hash(), legacy_hw).is_err(), "O_NOFOLLOW 必须拒绝覆盖符号链接");

    // 喂入名册 0..=2，经由 dev_sess 推入后，node_sess 立即追平并可用
    shared.on_welcome(Some(3)).unwrap();
    assert_eq!(dev_sess.handle(&inc(DEFAULT_ROSTER_CONV, 1, "mac", g0.bytes())), Handled::Consumed);
    assert_eq!(dev_sess.handle(&inc(DEFAULT_ROSTER_CONV, 2, "mac", e1.bytes())), Handled::Consumed);
    assert_eq!(dev_sess.handle(&inc(DEFAULT_ROSTER_CONV, 3, "mac", e2.bytes())), Handled::Consumed);
    assert_eq!(shared.roster_state(), RosterState::CaughtUp);
    assert_eq!(shared.high_water(), truth.head());
    assert!(dir_shared.join(FILE_ROSTER_HIGH).exists(), "SharedRoster 单写者应写出独立 roster_high.json");
    assert_eq!(fs::metadata(dir_shared.join(FILE_ROSTER_HIGH)).unwrap().permissions().mode() & 0o777, 0o600);

    // 双身份互相通信：dev 发 Action 给 box1，box1 收到并落盘自己的 state.json；两边 rename 不互盖
    let ct1 = dev_sess.seal("n/box1/cmd", Class::Action, b"run").unwrap();
    match node_sess.handle(&inc("n/box1/cmd", 1, "mac", &ct1)) {
        Handled::Deliver(msg) => assert_eq!(msg.body, b"run"),
        other => panic!("期望 Deliver，实际 {other:?}"),
    }
    assert!(!fs::read_to_string(dir_dev.join("state.json")).unwrap().contains("roster_acc"));
    assert!(!fs::read_to_string(dir_node.join("state.json")).unwrap().contains("roster_acc"));

    // Node 报来伪造分叉头：只记 ForkClaim，绝不能冻结或拖慢任一身份
    let fake_fork = Head { n: 1, h: [0xee; 32] };
    assert_eq!(shared.note_peer_head(&node_id.fpr(), fake_fork).unwrap(), Some(HeadStatus::Forked));
    assert!(shared.frozen().is_none(), "Kind::Node 不能触发 frozen");
    assert_eq!(shared.roster_state(), RosterState::CaughtUp);

    // 经 dev_sess 收到 phone 的吊销条目：node_sess 立即感知 phone 被吊销并拒收 phone 消息
    let e_rev = truth.new_revoke(&rk, peer_id.fpr(), false, clk.now_ms()).unwrap();
    truth.apply(e_rev.bytes()).unwrap();
    shared.on_welcome(Some(4)).unwrap();
    assert_eq!(dev_sess.handle(&inc(DEFAULT_ROSTER_CONV, 4, "mac", e_rev.bytes())), Handled::Consumed);
    assert!(shared.active_member_by_fpr(&peer_id.fpr()).is_none());
    let phone_env = seal(
        &peer_id,
        &Header { conv: "n/box1/cmd".into(), class: Class::Data, ctr: 1, prev_ctr: 0, ts_ms: clk.now_ms(), head: truth.head().unwrap() },
        &[node_id.member(Kind::Node)],
        b"after-revoke",
    )
    .unwrap();
    assert_eq!(node_sess.handle(&inc("n/box1/cmd", 2, "phone", &phone_env.bytes)), Handled::Consumed);
    assert_eq!(node_sess.stats().unwrap().rejected(RejectReason::Revoked), 1);

    // 联合防回滚检查：新 SharedRoster 挂载两份历史高水位 (n=1, n=3)，若 Hub 只给到 n=2 立即报 RosterRollback 并拦住
    let shared_rb =
        SharedRoster::new(NetGenesis(g0.hash()), SharedRosterConfig { clock: clk.clock(), ..SharedRosterConfig::default() }).unwrap();
    shared_rb.mount_high_water(truth.head_at(1).unwrap()).unwrap();
    shared_rb.mount_high_water(truth.head_at(3).unwrap()).unwrap();
    shared_rb.on_welcome(Some(2)).unwrap();
    shared_rb.handle_roster(&inc(DEFAULT_ROSTER_CONV, 1, "mac", g0.bytes())).unwrap();
    shared_rb.handle_roster(&inc(DEFAULT_ROSTER_CONV, 2, "mac", e1.bytes())).unwrap();
    assert_eq!(shared_rb.roster_state(), RosterState::Behind, "回滚后不得追平");

    // 锁中毒全局 fail-closed：制造 SharedRoster 锁中毒，同时阻断 dev_sess 与 node_sess 全部读写操作与 Link 查询
    let sh_clone = shared.clone();
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _ = sh_clone.with_roster(|_| panic!("simulate lock poison"));
    }));
    assert!(shared.is_poisoned());
    assert_eq!(shared.roster_state(), RosterState::Frozen);
    assert!(shared.frozen().is_some());
    assert!(shared.kex_clash(&dev_id.fpr()), "锁中毒时 kex_clash 必须 fail-closed 返回 true");
    assert!(shared.active_member_by_cid("mac").is_none());
    assert!(matches!(dev_sess.seal("n/box1/cmd", Class::Data, b"blocked"), Err(Error::Poisoned)));
    assert!(matches!(node_sess.seal("n/box1/cmd", Class::Data, b"blocked"), Err(Error::Poisoned)));
    assert!(matches!(dev_sess.propose_revoke(node_id.fpr()), Err(Error::Poisoned)));
    assert_eq!(dev_sess.handle(&inc("n/box1/cmd", 9, "box1", &ct1)), Handled::Retry);
    assert_eq!(node_sess.handle(&inc("n/box1/cmd", 9, "mac", &ct1)), Handled::Retry);
}

/// 2. PAR2 M1 容器：签名块排序防篡改、`hubs` TLV（含未知字段跳过、home 路由更新、防旧 hubs 重放）、`set_home`、两级优先、`rotate`。
#[test]
fn par2_m1_container_hubs_set_home_and_two_level_baselines() {
    let rk = RecoveryKey::generate();
    let alice_dev = Identity::generate("alice-mac").unwrap();
    let alice_node = Identity::generate("alice-box").unwrap();
    let home0 = home_hub("hub-home", "wss://home.example.com/hub", "public", vec![[0x11; 32]]);

    // 创世（单人网：组密钥 == 人密钥，同时签角色 2 和 3）
    let g0 = Roster::par2_genesis("alice", &alice_dev, &rk, &rk, home0.clone(), T0_MS).unwrap();
    assert!(g0.is_par2());
    assert_eq!(g0.par2_sigs().unwrap().len(), 3);

    // 签名块篡改测试：对调两个签名块顺序 或 复制一块签名块，均必须被严格解析拒绝
    let raw = g0.bytes().to_vec();
    let body_end = g0.signed_bytes().len();
    assert_eq!(raw[body_end], 3);
    let blk_len = 1 + 1 + 32 + 64;
    let b0 = &raw[body_end + 1..body_end + 1 + blk_len];
    let b1 = &raw[body_end + 1 + blk_len..body_end + 1 + 2 * blk_len];
    let b2 = &raw[body_end + 1 + 2 * blk_len..body_end + 1 + 3 * blk_len];
    let mut swapped = raw[..body_end + 1].to_vec();
    swapped.extend_from_slice(b1);
    swapped.extend_from_slice(b0);
    swapped.extend_from_slice(b2);
    assert_eq!(Entry::parse(&swapped).unwrap_err(), RosterError::Malformed, "签名块乱序必须拒绝");

    let mut duped = raw[..body_end].to_vec();
    duped.push(4);
    duped.extend_from_slice(b0);
    duped.extend_from_slice(b1);
    duped.extend_from_slice(b2);
    duped.extend_from_slice(b2);
    assert_eq!(Entry::parse(&duped).unwrap_err(), RosterError::Malformed, "签名块重复必须拒绝");

    let mut r = Roster::new(g0.hash());
    r.apply(g0.bytes()).unwrap();
    assert!(r.is_par2());
    assert_eq!(r.home().unwrap().hub_id, "hub-home");
    assert_eq!(r.hubs().len(), 1);

    // 添加 node（拒绝非法 PAR2 cid 含 '@' 或 ':'）
    let bad_cid_id = Identity::generate("bad@cid").unwrap();
    assert!(matches!(
        r.new_par2_add(Par2Key::Member(&alice_dev), bad_cid_id.member(Kind::Node), MailboxHome::default(), T0_MS),
        Err(RosterError::Rule(Rule::Member(KeyError::BadCid)))
    ));
    let e_add_node = r.new_par2_add(Par2Key::Member(&alice_dev), alice_node.member(Kind::Node), MailboxHome::default(), T0_MS).unwrap();
    r.apply(e_add_node.bytes()).unwrap();

    // op 5 `hubs`：加入 corp1，并同时更新 home 的地址与证书钉（含新旧双钉过渡）
    let corp1 = home_hub("hub-corp1", "wss://corp1.local/hub", "corp", vec![[0xaa; 32]]);
    let home_updated = home_hub("hub-home", "wss://home-v2.example.com/hub", "public", vec![[0x11; 32], [0x22; 32]]);
    let head_before_hubs = r.head().unwrap();
    let e_hubs_old = r.new_par2_hubs(&rk, vec![corp1.clone()], T0_MS).unwrap();
    let e_hubs_new = r.new_par2_hubs(&rk, vec![home_updated.clone(), corp1.clone()], T0_MS + 1).unwrap();
    // 重复 hub_id 必须拒绝
    assert!(matches!(r.new_par2_hubs(&rk, vec![corp1.clone(), corp1.clone()], T0_MS), Err(RosterError::Rule(Rule::DuplicateHubId(_)))));

    // 先让新 hubs 生效；被扣住的旧 hubs 在后面到达必须作废（组级基准推进）
    r.apply(e_hubs_new.bytes()).unwrap();
    assert_eq!(r.home().unwrap().addrs, vec!["wss://home-v2.example.com/hub"]);
    assert_eq!(r.home().unwrap().pins, vec![[0x11; 32], [0x22; 32]]);
    assert_eq!(r.hubs().len(), 2);
    assert!(matches!(r.apply(e_hubs_old.bytes()), Err(RosterError::Dead(Rule::BaseTooEarly))));
    assert!(r.is_dead(&e_hubs_old.hash()));

    // 验证两级基准差异：先基于当前头签一条组级 hubs 扣住，再由人密钥签一条人级 set_home 生效，前一条组级 hubs 仍可按优先权生效
    let base_for_group = r.head().unwrap();
    let corp2 = home_hub("hub-corp2", "wss://corp2.local/hub", "corp", vec![[0xbb; 32]]);
    let withheld_group =
        r.new_par2_hubs_at(base_for_group, &rk, vec![home_updated.clone(), corp1.clone(), corp2.clone()], T0_MS + 2).unwrap();

    // op 6 `set_home`：node 自己不能签（通用验签层即按 BadSigner 拒收）；gen 必须正好 +1；人密钥签的生效后只推进人级基准
    assert!(matches!(
        r.new_par2_set_home(Par2Key::Member(&alice_node), SetHomeTarget::Node(alice_node.fpr()), "hub-corp1".into(), 1, T0_MS + 3),
        Err(RosterError::BadSigner)
    ));
    assert!(matches!(
        r.new_par2_set_home(Par2Key::Member(&alice_dev), SetHomeTarget::Node(alice_node.fpr()), "hub-corp1".into(), 2, T0_MS + 3),
        Err(RosterError::Rule(Rule::InvalidMailboxHome))
    ));
    let e_sh =
        r.new_par2_set_home(Par2Key::Recovery(&rk), SetHomeTarget::Node(alice_node.fpr()), "hub-corp1".into(), 1, T0_MS + 3).unwrap();
    r.apply(e_sh.bytes()).unwrap();
    assert_eq!(r.member_mailbox_home(&alice_node.fpr()).unwrap(), &MailboxHome { hub_id: "hub-corp1".into(), generation: 1 });
    // 现在释放 withheld_group：因为人级条目没推进组级基准，它按优先权生效！
    r.apply(withheld_group.bytes()).unwrap();
    assert_eq!(r.hubs().len(), 3);

    // 清单撤掉 hub-corp1 后，effective_mailbox_hub 必须退回名册 home
    let e_drop_corp1 = r.new_par2_hubs(&rk, vec![home_updated.clone(), corp2.clone()], T0_MS + 4).unwrap();
    r.apply(e_drop_corp1.bytes()).unwrap();
    let mh = r.member_mailbox_home(&alice_node.fpr()).unwrap();
    assert_eq!(r.effective_mailbox_hub(mh).unwrap().hub_id, "hub-home");

    // HubRecord TLV 含未知字段号（tag = 99）：必须跳过而不失败
    let mut patched_hub_bytes = e_drop_corp1.bytes().to_vec();
    let _ = head_before_hubs;
    let _ = patched_hub_bytes.pop(); // 仅确认普通字节流长度非零；下面用原生编码直接构造带未知 TLV 的 HubRecord
    let mut raw_hubs_body = Vec::new();
    raw_hubs_body.push(1u8); // count = 1
    let mut inner = Vec::new();
    // tag 1: hub_id = "hub-tlv"
    inner.push(1u8);
    inner.extend_from_slice(&(7u16.to_be_bytes()));
    inner.extend_from_slice(b"hub-tlv");
    // tag 2: addr = "wss://tlv.local/hub"
    inner.push(2u8);
    inner.extend_from_slice(&(19u16.to_be_bytes()));
    inner.extend_from_slice(b"wss://tlv.local/hub");
    // tag 99: unknown TLV field (4 bytes)
    inner.push(99u8);
    inner.extend_from_slice(&(4u16.to_be_bytes()));
    inner.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    raw_hubs_body.extend_from_slice(&(inner.len() as u16).to_be_bytes());
    raw_hubs_body.extend_from_slice(&inner);
    let e_tlv = r.build_par2_raw(r.head().unwrap(), OP_HUBS, raw_hubs_body, T0_MS + 5, &[(SigRole::Group, 0, Par2Key::Recovery(&rk))]);
    r.apply(e_tlv.bytes()).unwrap();
    assert_eq!(r.ordinary_hubs().len(), 1);
    assert_eq!(r.ordinary_hubs()[0].hub_id, "hub-tlv");

    // op 4 单人网 `rotate`：一条同时换组、人两个角色，旧钥匙失效、新钥匙立即生效
    let rk2 = RecoveryKey::generate();
    let e_rot = r.new_par2_rotate(&rk, &rk2, T0_MS + 6).unwrap();
    r.apply(e_rot.bytes()).unwrap();
    assert_eq!(r.group_id(), rk2.kfpr());
    assert_eq!(r.person("alice").unwrap().kfpr, rk2.kfpr());
    // 旧恢复密钥不能再签
    assert!(matches!(r.new_par2_hubs(&rk, vec![], T0_MS + 7), Err(RosterError::BadSigner)));
    // 新恢复密钥可以签
    let e_after_rot = r.new_par2_hubs(&rk2, vec![corp2], T0_MS + 7).unwrap();
    r.apply(e_after_rot.bytes()).unwrap();
}

/// 3. `upgrade` 门控 + M2 人层规则（`may_author` / `recipients` 跨人默认拒收、`cid` 禁跨人复用）。
#[test]
fn par2_upgrade_gating_and_person_layer_isolation() {
    let clk = FakeClock::new();
    let group_k = RecoveryKey::generate();
    let alice_k = RecoveryKey::generate();
    let bob_k = RecoveryKey::generate();
    let alice_dev = Identity::generate("alice-mac").unwrap();
    let alice_node = Identity::generate("alice-box").unwrap();
    let alice_web = Identity::generate("alice-web").unwrap();
    let bob_dev = Identity::generate("bob-mac").unwrap();
    let bob_web = Identity::generate("bob-web").unwrap();

    let home = home_hub("hub-home", "wss://home.example.com/hub", "public", vec![]);
    let g0 = Roster::par2_genesis("alice", &alice_dev, &group_k, &alice_k, home, clk.now_ms()).unwrap();
    let net_id = NetGenesis(g0.hash()).net_id();
    let rconv = format!("{net_id}/sys/roster");

    // 两套客户端：r_m1 不开 M2 op，r_m2 开 M2 op（16–19）
    let mut r_m1 = Roster::new(g0.hash());
    let mut r_m2 = Roster::with_m2_ops(g0.hash());
    r_m1.apply(g0.bytes()).unwrap();
    r_m2.apply(g0.bytes()).unwrap();

    // upgrade 不能声明基础集合 1–7
    assert!(matches!(
        r_m2.new_par2_upgrade(&group_k, vec![OP_HUBS], "2.0".into(), "bad".into(), clk.now_ms()),
        Err(RosterError::Rule(Rule::InvalidUpgrade))
    ));

    // 在 upgrade 声明之前发一条 person_add（op 16）：无论 M1 还是 M2 都必须按未声明忽略、不推进也不冻结
    let bob_rec = PersonRecord { pid: "bob".into(), pub_key: bob_k.public(), home: MailboxHome::default() };
    let padd_body_bytes = {
        let mut b = Vec::new();
        b.push(3u8);
        b.extend_from_slice(b"bob");
        b.extend_from_slice(&bob_k.public());
        b.push(0u8);
        b.extend_from_slice(&0u16.to_be_bytes());
        b
    };
    let e_early_op16 = r_m2.build_par2_raw(
        r_m2.head().unwrap(),
        OP_PERSON_ADD,
        padd_body_bytes,
        clk.now_ms(),
        &[(SigRole::Group, 0, Par2Key::Recovery(&group_k))],
    );
    assert_eq!(r_m1.apply(e_early_op16.bytes()).unwrap_err(), RosterError::UndeclaredOp(OP_PERSON_ADD));
    assert_eq!(r_m2.apply(e_early_op16.bytes()).unwrap_err(), RosterError::UndeclaredOp(OP_PERSON_ADD));
    assert!(r_m1.upgrade_required().is_none(), "未声明的 op 不得冻结 M1");

    // 组密钥签 upgrade 声明 M2 op 16–19：M1 和 M2 都能应用 upgrade（本身不冻结）
    let e_upg = r_m2
        .new_par2_upgrade(
            &group_k,
            vec![OP_PERSON_ADD, OP_PERSON_REVOKE, OP_PERSON_ROTATE, OP_GROUP_ROTATE],
            "2.0.0".into(),
            "多人名册".into(),
            clk.now_ms(),
        )
        .unwrap();
    r_m1.apply(e_upg.bytes()).unwrap();
    r_m2.apply(e_upg.bytes()).unwrap();
    assert!(r_m1.upgrade_required().is_none(), "upgrade 条目本身不冻结客户端");

    // 现在组密钥发第一条 person_add(bob)：M1 冻结（UpgradeRequired），M2 正常应用！
    let e_add_bob = r_m2.new_par2_person_add(&group_k, bob_rec, clk.now_ms()).unwrap();
    assert_eq!(r_m1.apply(e_add_bob.bytes()).unwrap_err(), RosterError::UpgradeRequired(OP_PERSON_ADD));
    assert_eq!(r_m1.upgrade_required().unwrap().min_version, "2.0.0");
    r_m2.apply(e_add_bob.bytes()).unwrap();

    // 在 M2 名册上加入 alice_node、alice_web、bob_dev、bob_web
    let e_an = r_m2.new_par2_add(Par2Key::Member(&alice_dev), alice_node.member(Kind::Node), MailboxHome::default(), clk.now_ms()).unwrap();
    r_m2.apply(e_an.bytes()).unwrap();
    let e_aw = r_m2.new_par2_add(Par2Key::Member(&alice_dev), alice_web.member(Kind::Web), MailboxHome::default(), clk.now_ms()).unwrap();
    r_m2.apply(e_aw.bytes()).unwrap();
    let e_bd = r_m2.new_par2_add(Par2Key::Recovery(&bob_k), bob_dev.member(Kind::Device), MailboxHome::default(), clk.now_ms()).unwrap();
    r_m2.apply(e_bd.bytes()).unwrap();
    let e_bw = r_m2.new_par2_add(Par2Key::Member(&bob_dev), bob_web.member(Kind::Web), MailboxHome::default(), clk.now_ms()).unwrap();
    r_m2.apply(e_bw.bytes()).unwrap();

    // 挂载到 SharedRoster + 各身份 MemberSession 验证人层收件人与跨人拒收规则
    let shared = Arc::new(
        SharedRoster::new(
            NetGenesis(g0.hash()),
            SharedRosterConfig { roster_conv: rconv.clone(), clock: clk.clock(), enable_m2_ops: true, ..SharedRosterConfig::default() },
        )
        .unwrap(),
    );
    let entries: [&Entry; 7] = [&g0, &e_upg, &e_add_bob, &e_an, &e_aw, &e_bd, &e_bw];
    shared.on_welcome(Some(entries.len() as i64)).unwrap();
    for (i, e) in entries.iter().enumerate() {
        shared.handle_roster(&inc(&rconv, (i + 1) as i64, "alice-mac", e.bytes())).unwrap();
    }
    assert_eq!(shared.roster_state(), RosterState::CaughtUp);

    let mk_sess = |id: &Identity| {
        let (s, k) = id.secret_bytes();
        let copy = Identity::from_secret(id.cid(), &s, &k).unwrap();
        MemberSession::open(copy, None, Box::new(MemStore::new()), shared.clone(), MemberConfig { clock: clk.clock(), events: None })
            .unwrap()
    };
    let s_alice_dev = mk_sess(&alice_dev);
    let s_alice_node = mk_sess(&alice_node);
    let s_alice_web = mk_sess(&alice_web);
    let s_bob_dev = mk_sess(&bob_dev);
    let s_bob_web = mk_sess(&bob_web);

    // n/<alice-box>: 同人 device 可发 Action，收件人仅 alice-box + alice-mac（不含 bob-mac！）
    let conv_n = format!("{net_id}/n/alice-box/cmd");
    let ct_n = s_alice_dev.seal(&conv_n, Class::Action, b"alice-act").unwrap();
    assert!(matches!(s_alice_node.handle(&inc(&conv_n, 1, "alice-mac", &ct_n)), Handled::Deliver(m) if m.body == b"alice-act"));
    assert_eq!(s_bob_dev.handle(&inc(&conv_n, 1, "alice-mac", &ct_n)), Handled::Consumed);
    assert_eq!(s_bob_dev.stats().unwrap().not_for_me, 1, "n/<alice-box> 绝不能加密给 bob 的 device");

    // 跨人动作/数据默认拒收：bob-mac 尝试向 n/alice-box 发 Action 或 Data 都被拒绝（CrossPerson）
    assert!(matches!(s_bob_dev.seal(&conv_n, Class::Action, b"evil"), Err(Error::Forbidden { why: RejectReason::CrossPerson, .. })));
    // 即使 bob-mac 绕过 seal 强行构造合法签名的信封发到 n/alice-box，alice-box 收到也拒收（CrossPerson）
    let forged_bob = seal(
        &bob_dev,
        &Header { conv: conv_n.clone(), class: Class::Action, ctr: 1, prev_ctr: 0, ts_ms: clk.now_ms(), head: shared.head().unwrap() },
        &[alice_node.member(Kind::Node)],
        b"cross-person-act",
    )
    .unwrap();
    assert_eq!(s_alice_node.handle(&inc(&conv_n, 2, "bob-mac", &forged_bob.bytes)), Handled::Consumed);
    assert_eq!(s_alice_node.stats().unwrap().rejected(RejectReason::CrossPerson), 1);

    // d/<alice>: 仅限同人 device（alice 收得到，bob 既不能发也收不到）
    let conv_d = format!("{net_id}/d/alice/notes");
    let ct_d = s_alice_dev.seal(&conv_d, Class::Data, b"private-note").unwrap();
    assert!(matches!(s_alice_dev.handle(&inc(&conv_d, 1, "alice-mac", &ct_d)), Handled::Deliver(m) if m.body == b"private-note"));
    assert!(matches!(s_bob_dev.seal(&conv_d, Class::Data, b"intrude"), Err(Error::Forbidden { why: RejectReason::CrossPerson, .. })));

    // g/team: 全组 device 共享（仅 Data；Alice 和 Bob 的 device 都能收）
    let conv_g = format!("{net_id}/g/team");
    assert!(matches!(s_alice_dev.seal(&conv_g, Class::Action, b"no"), Err(Error::Forbidden { why: RejectReason::Kind, .. })));
    let ct_g = s_alice_dev.seal(&conv_g, Class::Data, b"hello-team").unwrap();
    assert!(matches!(s_bob_dev.handle(&inc(&conv_g, 1, "alice-mac", &ct_g)), Handled::Deliver(m) if m.body == b"hello-team"));

    // w/<alice>: 仅限该人 device + web（alice-web 收到，bob-web 收不到；带 @g 后缀非法）
    let conv_w = format!("{net_id}/w/alice/dash");
    let ct_w = s_alice_dev.seal(&conv_w, Class::Data, b"web-ui").unwrap();
    assert!(matches!(s_alice_web.handle(&inc(&conv_w, 1, "alice-mac", &ct_w)), Handled::Deliver(m) if m.body == b"web-ui"));
    assert_eq!(s_bob_web.handle(&inc(&conv_w, 1, "alice-mac", &ct_w)), Handled::Consumed);
    assert_eq!(s_bob_web.stats().unwrap().not_for_me, 1);
    assert!(matches!(
        s_alice_dev.seal(&format!("{net_id}/w/alice@g1/dash"), Class::Data, b"x"),
        Err(Error::Forbidden { why: RejectReason::Conv, .. })
    ));

    // 吊销 alice-box 后，bob 不能复用 cid "alice-box"（CidOwnedByOther）
    let e_rev_an = r_m2.new_par2_revoke(SigRole::Member, Par2Key::Member(&alice_dev), alice_node.fpr(), false, clk.now_ms()).unwrap();
    r_m2.apply(e_rev_an.bytes()).unwrap();
    let bob_steal_cid = Identity::generate("alice-box").unwrap();
    assert!(matches!(
        r_m2.new_par2_add(Par2Key::Member(&bob_dev), bob_steal_cid.member(Kind::Node), MailboxHome::default(), clk.now_ms()),
        Err(RosterError::Rule(Rule::CidOwnedByOther(_)))
    ));

    // person_revoke(bob) 连带吊销 bob 名下所有成员，且 pid "bob" 不可再用
    let e_prev = r_m2.new_par2_person_revoke(&group_k, "bob".into(), clk.now_ms()).unwrap();
    let ch = r_m2.apply(e_prev.bytes()).unwrap();
    assert!(ch.revoked.contains(&bob_dev.fpr()) && ch.revoked.contains(&bob_web.fpr()));
    let bob_k2 = RecoveryKey::generate();
    assert!(matches!(
        r_m2.new_par2_person_add(
            &group_k,
            PersonRecord { pid: "bob".into(), pub_key: bob_k2.public(), home: MailboxHome::default() },
            clk.now_ms()
        ),
        Err(RosterError::Rule(Rule::PidTaken(_)))
    ));
}

/// 4. `HomeUnreachable`（`T = 10min`）：超时拒收动作但保留 `ctr` 不断链，数据与发送照常，断连期间超前信封稍后重试，连回后立即恢复。
#[test]
fn home_unreachable_timeout_preserves_action_ctr_and_recovers() {
    let clk = FakeClock::new();
    let dev = Identity::generate("mac").unwrap();
    let node = Identity::generate("vps").unwrap();
    let rk = RecoveryKey::generate();
    let g0 = Entry::genesis(&dev, &rk, clk.now_ms());
    let mut truth = Roster::new(g0.hash());
    truth.apply(g0.bytes()).unwrap();
    let e1 = truth.new_add(&dev, node.member(Kind::Node), clk.now_ms()).unwrap();
    truth.apply(e1.bytes()).unwrap();

    let events = Arc::new(Mutex::new(Vec::<Event>::new()));
    let ev_c = events.clone();
    let shared = Arc::new(
        SharedRoster::new(
            NetGenesis(g0.hash()),
            SharedRosterConfig {
                roster_conv: DEFAULT_ROSTER_CONV.into(),
                clock: clk.clock(),
                home_unreachable_after: HOME_UNREACHABLE_AFTER,
                events: Some(Box::new(move |e| ev_c.lock().unwrap().push(e.clone()))),
                ..SharedRosterConfig::default()
            },
        )
        .unwrap(),
    );
    shared.on_welcome(Some(2)).unwrap();
    shared.handle_roster(&inc(DEFAULT_ROSTER_CONV, 1, "mac", g0.bytes())).unwrap();
    shared.handle_roster(&inc(DEFAULT_ROSTER_CONV, 2, "mac", e1.bytes())).unwrap();
    assert_eq!(shared.roster_state(), RosterState::CaughtUp);

    let (ds, dk) = dev.secret_bytes();
    let (ns, nk) = node.secret_bytes();
    let s_dev = MemberSession::open(
        Identity::from_secret("mac", &ds, &dk).unwrap(),
        None,
        Box::new(MemStore::new()),
        shared.clone(),
        MemberConfig { clock: clk.clock(), events: None },
    )
    .unwrap();
    let s_node = MemberSession::open(
        Identity::from_secret("vps", &ns, &nk).unwrap(),
        None,
        Box::new(MemStore::new()),
        shared.clone(),
        MemberConfig { clock: clk.clock(), events: None },
    )
    .unwrap();

    // 正常状态下先发第 1 条 Action
    let a1 = s_dev.seal("n/vps/cmd", Class::Action, b"act1").unwrap();
    assert!(matches!(s_node.handle(&inc("n/vps/cmd", 1, "mac", &a1)), Handled::Deliver(m) if m.body == b"act1"));

    // 断开与 home 的连接，推进 9 分 59 秒：尚未失联，动作照常
    shared.on_home_disconnected().unwrap();
    clk.advance(Duration::from_secs(9 * 60 + 59));
    assert_eq!(shared.roster_state(), RosterState::CaughtUp);

    // 断开期间收到一个陌生签名者/超前名册头的信封：一律 Retry（不判离谱、不计 2 分钟等待）
    let stranger = Identity::generate("ghost").unwrap();
    let ahead_env = seal(
        &stranger,
        &Header {
            conv: "n/vps/cmd".into(),
            class: Class::Data,
            ctr: 1,
            prev_ctr: 0,
            ts_ms: clk.now_ms(),
            head: Head { n: 99, h: [7; 32] },
        },
        &[node.member(Kind::Node)],
        b"future",
    )
    .unwrap();
    assert_eq!(s_node.handle(&inc("n/vps/cmd", 50, "ghost", &ahead_env.bytes)), Handled::Retry);
    assert_eq!(s_node.stats().unwrap().rejected(RejectReason::UnknownSigner), 0);

    // 再推进 1 秒到达 T = 10 分钟：进入 HomeUnreachable！
    clk.advance(Duration::from_secs(1));
    assert_eq!(shared.roster_state(), RosterState::HomeUnreachable);
    assert!(events.lock().unwrap().iter().any(|e| matches!(e, Event::HomeUnreachable { .. })));

    // HomeUnreachable 期间：Data 收发照常；Action 拒收（HomeUnreachable）但必须落盘 ctr！
    let d1 = s_dev.seal("n/vps/cmd", Class::Data, b"data-ok").unwrap();
    assert!(matches!(s_node.handle(&inc("n/vps/cmd", 2, "mac", &d1)), Handled::Deliver(m) if m.body == b"data-ok"));
    let a2 = s_dev.seal("n/vps/cmd", Class::Action, b"act2-blocked").unwrap();
    assert_eq!(s_node.handle(&inc("n/vps/cmd", 3, "mac", &a2)), Handled::Consumed);
    assert_eq!(s_node.stats().unwrap().rejected(RejectReason::HomeUnreachable), 1);

    // 连回 home 并追平 welcome：立即恢复 CaughtUp，下一条 Action（prev_ctr = a2.ctr）不报 ActionGap！
    shared.on_welcome(Some(2)).unwrap();
    assert_eq!(shared.roster_state(), RosterState::CaughtUp);
    assert!(events.lock().unwrap().iter().any(|e| matches!(e, Event::HomeRecovered)));

    let a3 = s_dev.seal("n/vps/cmd", Class::Action, b"act3-ok").unwrap();
    assert!(matches!(s_node.handle(&inc("n/vps/cmd", 4, "mac", &a3)), Handled::Deliver(m) if m.body == b"act3-ok"));
    assert_eq!(s_node.stats().unwrap().rejected(RejectReason::ActionGap), 0, "失联期拒收的动作必须已记 ctr，恢复后不得断链");
}

/// 5. 回归：`MemberSession::open_dir` 必须将各身份目录的 `roster_high.json` 写句柄挂载进 `SharedRoster`，
///    名册推进到 n=5 后重启，即使恶意 Hub 回滚到 n=1 隐瞒吊销，也必须命中防回滚拦住（绝不 `CaughtUp`）。
#[test]
fn open_dir_persists_roster_high_across_restart_blocks_rollback() {
    let clk = FakeClock::new();
    let root = tempfile::tempdir().unwrap();
    let dir_dev = root.path().join("dev");
    let dir_node = root.path().join("node");
    let (dev, rk, g0) = create_first_device(&dir_dev, "mac-dev", clk.now_ms()).unwrap();
    let node = create_member(&dir_node, "mac-node").unwrap();
    let node_state = serde_json::json!({
        "v": 2,
        "cid": "mac-node",
        "genesis": hex::encode(g0.hash()),
        "ctr_floor": 0,
        "sent": {},
        "recv": {},
    });
    fs::write(dir_node.join("state.json"), serde_json::to_vec(&node_state).unwrap()).unwrap();
    let victim = Identity::generate("stolen-dev").unwrap();
    let n2 = Identity::generate("box2").unwrap();
    let n3 = Identity::generate("box3").unwrap();

    let mut truth = Roster::new(g0.hash());
    truth.apply(g0.bytes()).unwrap();
    let e1 = truth.new_add(&dev, node.member(Kind::Node), clk.now_ms()).unwrap();
    truth.apply(e1.bytes()).unwrap();
    let e2 = truth.new_add(&dev, victim.member(Kind::Device), clk.now_ms()).unwrap();
    truth.apply(e2.bytes()).unwrap();
    let e3 = truth.new_add(&dev, n2.member(Kind::Node), clk.now_ms()).unwrap();
    truth.apply(e3.bytes()).unwrap();
    let e4 = truth.new_add(&dev, n3.member(Kind::Node), clk.now_ms()).unwrap();
    truth.apply(e4.bytes()).unwrap();
    let e5 = truth.new_revoke(&rk, victim.fpr(), false, clk.now_ms()).unwrap();
    truth.apply(e5.bytes()).unwrap();
    assert_eq!(truth.head().unwrap().n, 5);

    // 第一次运行：默认 SharedRoster（high_store: None），挂载两个独立 0700 目录，推进到 n=5
    {
        let shared = Arc::new(
            SharedRoster::new(
                NetGenesis(g0.hash()),
                SharedRosterConfig { roster_conv: DEFAULT_ROSTER_CONV.into(), clock: clk.clock(), ..SharedRosterConfig::default() },
            )
            .unwrap(),
        );
        let s_dev = MemberSession::open_dir(&dir_dev, shared.clone(), MemberConfig { clock: clk.clock(), events: None }).unwrap();
        let s_node = MemberSession::open_dir(&dir_node, shared.clone(), MemberConfig { clock: clk.clock(), events: None }).unwrap();
        shared.on_welcome(Some(6)).unwrap();
        for (i, e) in [&g0, &e1, &e2, &e3, &e4, &e5].iter().enumerate() {
            assert_eq!(s_dev.handle(&inc(DEFAULT_ROSTER_CONV, i as i64 + 1, "mac-dev", e.bytes())), Handled::Consumed);
        }
        assert_eq!(shared.roster_state(), RosterState::CaughtUp);
        assert_eq!(shared.high_water().unwrap().n, 5);
        drop((s_dev, s_node, shared));
    }

    // 确认两份身份目录下的 roster_high.json 均真实落盘 n=5
    for d in [&dir_dev, &dir_node] {
        let raw = std::fs::read_to_string(d.join(pa_e2e::store::FILE_ROSTER_HIGH)).unwrap();
        assert!(raw.contains("\"n\":5") || raw.contains("\"n\": 5"), "高水位未真实落盘：{raw}");
    }

    // 重启后仅挂载 node 目录；恶意 home Hub 回滚名册只推到 n=1（隐瞒第 5 条吊销）
    let rb_events = Arc::new(Mutex::new(Vec::<Event>::new()));
    let rb_c = rb_events.clone();
    let shared2 = Arc::new(
        SharedRoster::new(
            NetGenesis(g0.hash()),
            SharedRosterConfig {
                roster_conv: DEFAULT_ROSTER_CONV.into(),
                clock: clk.clock(),
                events: Some(Box::new(move |e| rb_c.lock().unwrap().push(e.clone()))),
                ..SharedRosterConfig::default()
            },
        )
        .unwrap(),
    );
    let s_node2 = MemberSession::open_dir(&dir_node, shared2.clone(), MemberConfig { clock: clk.clock(), events: None }).unwrap();
    shared2.on_welcome(Some(2)).unwrap();
    shared2.handle_roster(&inc(DEFAULT_ROSTER_CONV, 1, "mac-dev", g0.bytes())).unwrap();
    shared2.handle_roster(&inc(DEFAULT_ROSTER_CONV, 2, "mac-dev", e1.bytes())).unwrap();
    assert_eq!(shared2.roster_state(), RosterState::Behind, "重启后回滚到 n=1 绝不能判 CaughtUp");
    assert!(rb_events.lock().unwrap().iter().any(|e| matches!(e, Event::RosterRollback { have: 2, high: 6 })));
    assert!(matches!(s_node2.seal("n/mac-node/out", Class::Data, b"secret"), Err(Error::RosterBehind)));
}

/// 5b. `MemberSession::open_dir_read_only`（`pamesh roster head` 用）：落盘的高水位只核对、不推进，目录里的文件一个字节都不改，
/// 照样拿目录锁。
/// - 照常打开推进到第 2 条、落盘；只读打开以后名册长到第 5 条、追平，内存里的高水位跟着走，盘上的文件不变（照常打开的话
///   `roster_high.json` 会落到第 5 条，下一次运行就把这次 Hub 给的那一段当成以前钉住的）；
/// - 只读打开期间照常打开同一个目录报 `Locked`，照常打开（守护进程就是这样）期间只读打开也报 `Locked`；
/// - 只核对照样拦：Hub 在第 2 条换一条别的，只读打开的名册长到第 2 条就按分叉冻结，盘上照样不变。
#[test]
fn open_dir_read_only_checks_high_water_without_persisting() {
    let clk = FakeClock::new();
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("dev");
    let (dev, rk, g0) = create_first_device(&dir, "mac-dev", clk.now_ms()).unwrap();
    let victim = Identity::generate("stolen-dev").unwrap();
    let mut truth = Roster::new(g0.hash());
    truth.apply(g0.bytes()).unwrap();
    let mut all = vec![g0.clone()];
    for i in 0..5 {
        let e = match i {
            1 => truth.new_add(&dev, victim.member(Kind::Device), clk.now_ms()).unwrap(),
            4 => truth.new_revoke(&rk, victim.fpr(), false, clk.now_ms()).unwrap(),
            _ => truth.new_add(&dev, Identity::generate(&format!("box{i}")).unwrap().member(Kind::Node), clk.now_ms()).unwrap(),
        };
        truth.apply(e.bytes()).unwrap();
        all.push(e);
    }
    let new_shared = || {
        let cfg = SharedRosterConfig { roster_conv: DEFAULT_ROSTER_CONV.into(), clock: clk.clock(), ..SharedRosterConfig::default() };
        Arc::new(SharedRoster::new(NetGenesis(g0.hash()), cfg).unwrap())
    };
    let mcfg = || MemberConfig { clock: clk.clock(), events: None };
    let feed = |s: &MemberSession, entries: &[Entry]| {
        for (i, e) in entries.iter().enumerate() {
            let _ = s.handle(&inc(DEFAULT_ROSTER_CONV, i as i64 + 1, "mac-dev", e.bytes()));
        }
    };
    // 目录里每个文件的名字和内容（比较时不打印内容：identity.json 里有私钥）
    let files = || {
        let mut v: Vec<(String, Vec<u8>)> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap())
            .map(|e| (e.file_name().to_string_lossy().into_owned(), fs::read(e.path()).unwrap()))
            .collect();
        v.sort();
        v
    };
    let locked = |r: Result<MemberSession, Error>| matches!(r, Err(Error::Store(StoreError::Locked(_))));
    {
        let shared = new_shared();
        let m = MemberSession::open_dir(&dir, shared.clone(), mcfg()).unwrap();
        shared.on_welcome(Some(3)).unwrap();
        feed(&m, &all[..3]);
        assert_eq!(shared.high_water().map(|h| h.n), Some(2));
        assert!(locked(MemberSession::open_dir_read_only(&dir, new_shared(), mcfg())), "照常打开期间只读打开要报 Locked");
    }
    let before = files();
    let names: Vec<&str> = before.iter().map(|(n, _)| n.as_str()).collect();
    assert!(names.contains(&FILE_ROSTER_HIGH), "{names:?}");

    let shared = new_shared();
    let ro = MemberSession::open_dir_read_only(&dir, shared.clone(), mcfg()).unwrap();
    assert!(locked(MemberSession::open_dir(&dir, new_shared(), mcfg())), "只读打开期间照常打开要报 Locked");
    shared.on_welcome(Some(6)).unwrap();
    feed(&ro, &all);
    assert_eq!(shared.roster_state(), RosterState::CaughtUp);
    assert_eq!(shared.high_water().map(|h| h.n), Some(5), "内存里的高水位照常跟着名册走");
    assert!(files() == before, "只读打开改了目录里的文件（{names:?}）");
    drop(ro);

    let mut r = Roster::new(g0.hash());
    for e in &all[..2] {
        r.apply(e.bytes()).unwrap();
    }
    let sub = r.new_add(&dev, Identity::generate("box-y").unwrap().member(Kind::Node), clk.now_ms()).unwrap();
    let shared = new_shared();
    let ro = MemberSession::open_dir_read_only(&dir, shared.clone(), mcfg()).unwrap();
    shared.on_welcome(Some(3)).unwrap();
    feed(&ro, &[all[0].clone(), all[1].clone(), sub]);
    assert_eq!(shared.roster_state(), RosterState::Frozen, "高水位只核对也照样拦住第 2 条被换");
    assert!(shared.frozen().is_some_and(|f| f.contains("本地记下的不一致")), "{:?}", shared.frozen());
    assert!(files() == before, "冻结以后也不改文件（{names:?}）");
}

/// 6. 回归：① `Node`/`Web` 签 `SigRole::Member` 不能冻死 M1；② `upgrade_hold` 后停机不再应用旧组条目；
///    ③ 未来含 `SigRole::NewKey` 的未知 `op` 在未声明时忽略、已声明时冻结（防止新老分叉）。
#[test]
fn par2_node_web_cannot_freeze_m1_upgrade_hold_halts_and_newkey_unknown_op() {
    let clk = FakeClock::new();
    let group_k = RecoveryKey::generate();
    let alice_k = RecoveryKey::generate();
    let alice_dev = Identity::generate("alice-mac").unwrap();
    let alice_node = Identity::generate("alice-node").unwrap();
    let alice_web = Identity::generate("alice-web").unwrap();
    let home = home_hub("hub-home", "wss://home.example.com/hub", "public", vec![]);

    let g0 = Roster::par2_genesis("alice", &alice_dev, &group_k, &alice_k, home.clone(), clk.now_ms()).unwrap();
    let mut r_m1 = Roster::new(g0.hash());
    let mut r_m2 = Roster::with_m2_ops(g0.hash());
    r_m1.apply(g0.bytes()).unwrap();
    r_m2.apply(g0.bytes()).unwrap();

    let e_an = r_m2.new_par2_add(Par2Key::Member(&alice_dev), alice_node.member(Kind::Node), MailboxHome::default(), clk.now_ms()).unwrap();
    r_m1.apply(e_an.bytes()).unwrap();
    r_m2.apply(e_an.bytes()).unwrap();
    let e_aw = r_m2.new_par2_add(Par2Key::Member(&alice_dev), alice_web.member(Kind::Web), MailboxHome::default(), clk.now_ms()).unwrap();
    r_m1.apply(e_aw.bytes()).unwrap();
    r_m2.apply(e_aw.bytes()).unwrap();
    let e_upg = r_m2.new_par2_upgrade(&group_k, vec![OP_PERSON_ADD], "2.0.0".into(), "多人".into(), clk.now_ms()).unwrap();
    r_m1.apply(e_upg.bytes()).unwrap();
    r_m2.apply(e_upg.bytes()).unwrap();

    // 1) Node 和 Web 伪造已声明的 op=16（SigRole::Member）→ 必须报 BadSigner，绝不触发 M1 冻结！
    let bob_k = RecoveryKey::generate();
    let fake_op16_body = {
        let mut b = Vec::new();
        b.push(3u8);
        b.extend_from_slice(b"bob");
        b.extend_from_slice(&bob_k.public());
        b.push(0u8);
        b.extend_from_slice(&0u16.to_be_bytes());
        b
    };
    let head_now = r_m1.head().unwrap();
    let by_node = r_m1.build_par2_raw(
        head_now,
        OP_PERSON_ADD,
        fake_op16_body.clone(),
        clk.now_ms(),
        &[(SigRole::Member, 0, Par2Key::Member(&alice_node))],
    );
    let by_web =
        r_m1.build_par2_raw(head_now, OP_PERSON_ADD, fake_op16_body, clk.now_ms(), &[(SigRole::Member, 0, Par2Key::Member(&alice_web))]);
    assert_eq!(r_m1.apply(by_node.bytes()).unwrap_err(), RosterError::BadSigner);
    assert_eq!(r_m1.apply(by_web.bytes()).unwrap_err(), RosterError::BadSigner);
    assert!(r_m1.upgrade_required().is_none(), "低权 Node/Web 绝不能冻死 M1 客户端");

    // 3) 未来未知 op=99 带 (Group, 0) + (NewKey, 0)：未声明前忽略（UndeclaredOp），声明后必须冻结（UpgradeRequired）
    let new_k = RecoveryKey::generate();
    let unknown_99_before = r_m1.build_par2_raw(
        r_m1.head().unwrap(),
        99,
        vec![1, 2, 3, 4],
        clk.now_ms(),
        &[(SigRole::Group, 0, Par2Key::Recovery(&group_k)), (SigRole::NewKey, 0, Par2Key::Recovery(&new_k))],
    );
    assert_eq!(r_m1.apply(unknown_99_before.bytes()).unwrap_err(), RosterError::UndeclaredOp(99));
    assert!(r_m1.upgrade_required().is_none());

    // 准备一个基于当前头的合法组条目（稍后在 upgrade_hold 之后投喂，验证 M1 停机不再应用）
    let corp = home_hub("hub-corp", "wss://corp.local/hub", "corp", vec![]);
    let withheld_group = r_m1.new_par2_hubs(&group_k, vec![home.clone(), corp], clk.now_ms() + 1).unwrap();

    // 触发 M1 upgrade_hold（由组密钥签发合法的 op=16）
    let e_add_bob = r_m2
        .new_par2_person_add(
            &group_k,
            PersonRecord { pid: "bob".into(), pub_key: bob_k.public(), home: MailboxHome::default() },
            clk.now_ms() + 2,
        )
        .unwrap();
    assert_eq!(r_m1.apply(e_add_bob.bytes()).unwrap_err(), RosterError::UpgradeRequired(OP_PERSON_ADD));
    assert!(r_m1.upgrade_required().is_some());
    let len_at_freeze = r_m1.len();

    // 2) upgrade_hold 之后再投喂原本合法的 withheld_group：必须停机拒收（UpgradeRequired），不能继续 commit 导致分叉
    assert_eq!(r_m1.apply(withheld_group.bytes()).unwrap_err(), RosterError::UpgradeRequired(OP_PERSON_ADD));
    assert_eq!(r_m1.len(), len_at_freeze, "升级冻结后名册长度不得继续推进");

    // 单独验证已声明的带 NewKey 未知 op=99 命中 UpgradeRequired(99)
    let mut r_nk = Roster::new(g0.hash());
    r_nk.apply(g0.bytes()).unwrap();
    let e_upg99 = r_nk.new_par2_upgrade(&group_k, vec![99], "3.0.0".into(), "新轮换".into(), clk.now_ms()).unwrap();
    r_nk.apply(e_upg99.bytes()).unwrap();
    let unknown_99_after = r_nk.build_par2_raw(
        r_nk.head().unwrap(),
        99,
        vec![9, 9, 9],
        clk.now_ms() + 1,
        &[(SigRole::Group, 0, Par2Key::Recovery(&group_k)), (SigRole::NewKey, 0, Par2Key::Recovery(&new_k))],
    );
    assert_eq!(r_nk.apply(unknown_99_after.bytes()).unwrap_err(), RosterError::UpgradeRequired(99));
    assert_eq!(r_nk.upgrade_required().unwrap().op, 99);
}

/// 7. 回归：多人网中人 A 的 Device 向未知节点 `<net>/n/ghost-node/...` 发信封：
///    - `Forked` 头：直接拒收（`RejectReason::Conv`），绝不 `fork_freeze`；
///    - `Known` 头（包入人 B 公钥）：直接拒收（`RejectReason::Conv`），绝不交付、不写 `recv`；
///    - `Ahead` 头：仅暂缓 `wait_known`，归属未明前绝不推进全局 `shared.head_ahead`（保持 `CaughtUp`）。
#[test]
fn unknown_cid_cross_person_cannot_freeze_deliver_or_behind() {
    let clk = FakeClock::new();
    let group_k = RecoveryKey::generate();
    let alice_k = RecoveryKey::generate();
    let bob_k = RecoveryKey::generate();
    let alice_dev = Identity::generate("alice-dev").unwrap();
    let bob_dev = Identity::generate("bob-dev").unwrap();
    let home = home_hub("hub-home", "wss://home.example.com/hub", "public", vec![]);

    let g0 = Roster::par2_genesis("alice", &alice_dev, &group_k, &alice_k, home, clk.now_ms()).unwrap();
    let net_id = NetGenesis(g0.hash()).net_id();
    let rconv = format!("{net_id}/sys/roster");
    let mut r = Roster::with_m2_ops(g0.hash());
    r.apply(g0.bytes()).unwrap();
    let e_upg = r.new_par2_upgrade(&group_k, vec![OP_PERSON_ADD], "2.0".into(), "m2".into(), clk.now_ms()).unwrap();
    r.apply(e_upg.bytes()).unwrap();
    let e_bob = r
        .new_par2_person_add(
            &group_k,
            PersonRecord { pid: "bob".into(), pub_key: bob_k.public(), home: MailboxHome::default() },
            clk.now_ms(),
        )
        .unwrap();
    r.apply(e_bob.bytes()).unwrap();
    let e_bdev = r.new_par2_add(Par2Key::Recovery(&bob_k), bob_dev.member(Kind::Device), MailboxHome::default(), clk.now_ms()).unwrap();
    r.apply(e_bdev.bytes()).unwrap();

    let shared = Arc::new(
        SharedRoster::new(
            NetGenesis(g0.hash()),
            SharedRosterConfig { roster_conv: rconv.clone(), clock: clk.clock(), enable_m2_ops: true, ..SharedRosterConfig::default() },
        )
        .unwrap(),
    );
    shared.on_welcome(Some(4)).unwrap();
    for (i, e) in [&g0, &e_upg, &e_bob, &e_bdev].iter().enumerate() {
        shared.handle_roster(&inc(&rconv, i as i64 + 1, "alice-dev", e.bytes())).unwrap();
    }
    assert_eq!(shared.roster_state(), RosterState::CaughtUp);

    let (as_, ak) = alice_dev.secret_bytes();
    let s_alice = MemberSession::open(
        Identity::from_secret("alice-dev", &as_, &ak).unwrap(),
        None,
        Box::new(MemStore::new()),
        shared.clone(),
        MemberConfig { clock: clk.clock(), events: None },
    )
    .unwrap();

    let ghost_conv = format!("{net_id}/n/ghost-node/cmd");
    let head = shared.head().unwrap();

    // 1) 伪造 Forked 头 → 必须先拦权限（Conv），绝不冻结 SharedRoster
    let env_fork = seal(
        &bob_dev,
        &Header {
            conv: ghost_conv.clone(),
            class: Class::Data,
            ctr: 1,
            prev_ctr: 0,
            ts_ms: clk.now_ms(),
            head: Head { n: 1, h: [0xee; 32] },
        },
        &[alice_dev.member(Kind::Device)],
        b"fork-attack",
    )
    .unwrap();
    assert_eq!(s_alice.handle(&inc(&ghost_conv, 1, "bob-dev", &env_fork.bytes)), Handled::Consumed);
    assert!(shared.frozen().is_none(), "未知 cid 跨人信封绝不能触发 fork_freeze");
    assert_eq!(shared.roster_state(), RosterState::CaughtUp);
    assert_eq!(s_alice.stats().unwrap().rejected(RejectReason::Conv), 1);

    // 2) Known 头（包入 alice_dev 公钥）→ 必须拒收（Conv），绝不交付
    let env_known = seal(
        &bob_dev,
        &Header { conv: ghost_conv.clone(), class: Class::Data, ctr: 2, prev_ctr: 0, ts_ms: clk.now_ms(), head },
        &[alice_dev.member(Kind::Device)],
        b"spoof-known",
    )
    .unwrap();
    assert_eq!(s_alice.handle(&inc(&ghost_conv, 2, "bob-dev", &env_known.bytes)), Handled::Consumed);
    assert_eq!(s_alice.stats().unwrap().delivered, 0);
    assert_eq!(s_alice.stats().unwrap().rejected(RejectReason::Conv), 2);

    // 3) Ahead 头 → 仅本地 wait_known 返回 Retry，绝不把全局 SharedRoster 打入 Behind
    let env_ahead = seal(
        &bob_dev,
        &Header {
            conv: ghost_conv.clone(),
            class: Class::Data,
            ctr: 3,
            prev_ctr: 0,
            ts_ms: clk.now_ms(),
            head: Head { n: head.n + 1, h: [0xdd; 32] },
        },
        &[alice_dev.member(Kind::Device)],
        b"ahead-probe",
    )
    .unwrap();
    assert_eq!(s_alice.handle(&inc(&ghost_conv, 3, "bob-dev", &env_ahead.bytes)), Handled::Retry);
    assert_eq!(shared.roster_state(), RosterState::CaughtUp, "未知 cid 归属未明前不得推进全局 head_ahead");
}

/// 8. 回归：`SharedRoster` 与 `MemberSession` 的 `EventSink` 必须放锁后派发（回调内重入查询不死锁），
///    且回调内 panic 被隔离，绝不毒化名册或会话锁。
#[test]
fn event_sink_reentry_and_panic_isolation() {
    let clk = FakeClock::new();
    let dev = Identity::generate("mac").unwrap();
    let node = Identity::generate("box").unwrap();
    let rk = RecoveryKey::generate();
    let g0 = Entry::genesis(&dev, &rk, clk.now_ms());
    let mut truth = Roster::new(g0.hash());
    truth.apply(g0.bytes()).unwrap();
    let e1 = truth.new_add(&dev, node.member(Kind::Node), clk.now_ms()).unwrap();
    truth.apply(e1.bytes()).unwrap();

    let shared_cell: Arc<std::sync::OnceLock<Arc<SharedRoster>>> = Arc::new(std::sync::OnceLock::new());
    let mem_cell: Arc<std::sync::OnceLock<Arc<MemberSession>>> = Arc::new(std::sync::OnceLock::new());
    let reentered = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    let sc = shared_cell.clone();
    let re1 = reentered.clone();
    let shared = Arc::new(
        SharedRoster::new(
            NetGenesis(g0.hash()),
            SharedRosterConfig {
                roster_conv: DEFAULT_ROSTER_CONV.into(),
                clock: clk.clock(),
                events: Some(Box::new(move |_| {
                    if let Some(sh) = sc.get() {
                        let _ = (sh.roster_state(), sh.head(), sh.hubs());
                        re1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                })),
                ..SharedRosterConfig::default()
            },
        )
        .unwrap(),
    );
    shared_cell.set(shared.clone()).ok().unwrap();

    let mc = mem_cell.clone();
    let re2 = reentered.clone();
    let (ds, dk) = dev.secret_bytes();
    let member = Arc::new(
        MemberSession::open(
            Identity::from_secret("mac", &ds, &dk).unwrap(),
            None,
            Box::new(MemStore::new()),
            shared.clone(),
            MemberConfig {
                clock: clk.clock(),
                events: Some(Box::new(move |_| {
                    if let Some(m) = mc.get() {
                        let _ = (m.status(), m.stats());
                        re2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                })),
            },
        )
        .unwrap(),
    );
    mem_cell.set(member.clone()).ok().unwrap();

    let (tx, rx) = std::sync::mpsc::channel();
    let (sh_t, mem_t) = (shared.clone(), member.clone());
    std::thread::spawn(move || {
        sh_t.on_welcome(Some(2)).unwrap();
        mem_t.handle(&inc(DEFAULT_ROSTER_CONV, 1, "mac", g0.bytes()));
        mem_t.handle(&inc(DEFAULT_ROSTER_CONV, 2, "mac", e1.bytes()));
        // 触发 MemberSession 回调（Reject 事件）
        mem_t.handle(&inc("n/box/cmd", 1, "mac", b"not-an-envelope"));
        let _ = tx.send(());
    });
    rx.recv_timeout(Duration::from_secs(3)).expect("EventSink 重入 SharedRoster/MemberSession 绝不能死锁");
    assert!(reentered.load(std::sync::atomic::Ordering::SeqCst) >= 3);

    // 回调 panic 隔离：绝不毒化 SharedRoster 或 MemberSession
    shared.replace_events(Some(Box::new(|_| panic!("shared sink panic")))).unwrap();
    member.replace_events(Some(Box::new(|_| panic!("member sink panic")))).unwrap();
    assert_eq!(member.handle(&inc("n/box/cmd", 2, "mac", b"bad-env")), Handled::Consumed);
    let _ = shared.handle_roster(&inc(DEFAULT_ROSTER_CONV, 3, "mac", b"bad-roster-entry")).unwrap();
    assert!(!shared.is_poisoned() && !member.is_poisoned(), "回调 panic 绝不能毒化状态锁");
    assert_eq!(shared.roster_state(), RosterState::CaughtUp);
}

/// 9. 回归：`SharedRoster::open_single_mem` + `MemberSession` 的提案方法在 PAR2 名册上自动生成合法 PAR2 条目。
#[test]
fn single_mem_member_session_par2_proposals() {
    let clk = FakeClock::new();
    let dev = Identity::generate("alice-dev").unwrap();
    let node = Identity::generate("alice-node").unwrap();
    let node2 = Identity::generate("alice-node2").unwrap();
    let rk = RecoveryKey::generate();
    let rk2 = RecoveryKey::generate();
    let home = home_hub("hub-home", "wss://home.example.com/hub", "public", vec![]);
    let g0 = Roster::par2_genesis("alice", &dev, &rk, &rk, home, clk.now_ms()).unwrap();
    let rconv = format!("{}/sys/roster", NetGenesis(g0.hash()).net_id());

    let st = pa_e2e::new_state("alice-dev", Some(&g0));
    let (ds, dk) = dev.secret_bytes();
    let (shared, member) = SharedRoster::open_single_mem(
        Identity::from_secret("alice-dev", &ds, &dk).unwrap(),
        Some(&st),
        Box::new(MemStore::new()),
        SharedRosterConfig { roster_conv: rconv.clone(), clock: clk.clock(), enable_m2_ops: true, ..SharedRosterConfig::default() },
        MemberConfig { clock: clk.clock(), events: None },
    )
    .unwrap();
    shared.on_welcome(Some(1)).unwrap();
    assert_eq!(member.handle(&inc(&rconv, 1, "alice-dev", g0.bytes())), Handled::Consumed);

    let p_add = member.propose_add_by_me(node.member(Kind::Node)).unwrap();
    assert!(Entry::parse(p_add.body()).unwrap().is_par2());
    shared.on_welcome(Some(2)).unwrap();
    assert_eq!(member.handle(&inc(&rconv, 2, "alice-dev", p_add.body())), Handled::Consumed);

    let p_rev = member.propose_revoke(node.fpr()).unwrap();
    assert!(Entry::parse(p_rev.body()).unwrap().is_par2());
    shared.on_welcome(Some(3)).unwrap();
    assert_eq!(member.handle(&inc(&rconv, 3, "alice-dev", p_rev.body())), Handled::Consumed);

    let p_radd = member.propose_recovery_add(&rk, node2.member(Kind::Node)).unwrap();
    assert!(Entry::parse(p_radd.body()).unwrap().is_par2());
    shared.on_welcome(Some(4)).unwrap();
    assert_eq!(member.handle(&inc(&rconv, 4, "alice-dev", p_radd.body())), Handled::Consumed);

    let p_rrev = member.propose_recovery_revoke(&rk, node2.fpr(), false, None).unwrap();
    assert!(Entry::parse(p_rrev.body()).unwrap().is_par2());
    shared.on_welcome(Some(5)).unwrap();
    assert_eq!(member.handle(&inc(&rconv, 5, "alice-dev", p_rrev.body())), Handled::Consumed);

    let p_rot = member.propose_recovery_rotate(&rk, &rk2).unwrap();
    assert!(Entry::parse(p_rot.body()).unwrap().is_par2());
    shared.on_welcome(Some(6)).unwrap();
    assert_eq!(member.handle(&inc(&rconv, 6, "alice-dev", p_rot.body())), Handled::Consumed);
    assert_eq!(shared.with_roster(|r| r.group_id()).unwrap(), rk2.kfpr());
}

/// 10. 回归：
///     ① `HomeUnreachable` 期间扣留尾帧重连 `Welcome` 绝不提前清除 `HomeUnreachable`，失守设备 `Action` 保持阻断；
///     ② `on_welcome(None)` 在追平后启动 10 分钟失联计时进入 `HomeUnreachable`；
///     ③ 在线不重启遇 `on_cursor_ahead` / `Welcome` 短序号时保留内存吊销、准确上报 `RosterRollback` 并在重放分叉条目时立即 `Frozen`；
///     ④ 合法全量重放无分叉追平后自动清除 `resync` 并继续应用后续新条目。
#[test]
fn home_unreachable_not_cleared_by_withheld_welcome_and_online_resync_rollback_fork() {
    let clk = FakeClock::new();
    let dev = Identity::generate("honest-dev").unwrap();
    let stolen = Identity::generate("stolen-dev").unwrap();
    let node = Identity::generate("mac-node").unwrap();
    let extra = Identity::generate("extra-node").unwrap();
    let rk = RecoveryKey::generate();

    let g0 = Entry::genesis(&dev, &rk, clk.now_ms());
    let mut truth = Roster::new(g0.hash());
    truth.apply(g0.bytes()).unwrap();
    let e1 = truth.new_add(&dev, stolen.member(Kind::Device), clk.now_ms()).unwrap();
    truth.apply(e1.bytes()).unwrap();
    let e2 = truth.new_add(&dev, node.member(Kind::Node), clk.now_ms()).unwrap();
    truth.apply(e2.bytes()).unwrap();
    let e3_rev_extra = truth.new_add(&dev, extra.member(Kind::Node), clk.now_ms()).unwrap();
    truth.apply(e3_rev_extra.bytes()).unwrap();
    let e4_rev = truth.new_revoke(&dev, extra.fpr(), false, clk.now_ms()).unwrap();
    truth.apply(e4_rev.bytes()).unwrap();
    // 第 6 条（n=5）：由恢复密钥吊销 stolen（稍后由作恶 Home Hub 扣留）
    let e5_rev_stolen = truth.new_revoke(&rk, stolen.fpr(), false, clk.now_ms()).unwrap();
    let mut truth_with_e5 = truth.clone();
    truth_with_e5.apply(e5_rev_stolen.bytes()).unwrap();
    let head5 = truth_with_e5.head().unwrap();
    assert_eq!(head5.n, 5);

    // 构造分叉条目（基于 n=1 的 acc_1 另签一条不同 n=2 条目）
    let mut fork_base = Roster::new(g0.hash());
    fork_base.apply(g0.bytes()).unwrap();
    fork_base.apply(e1.bytes()).unwrap();
    let bogus_node = Identity::generate("fork-node").unwrap();
    let e2_fork = fork_base.new_add(&dev, bogus_node.member(Kind::Node), clk.now_ms() + 99).unwrap();

    // --- 子场景 A：扣留尾帧重连 Welcome 绝不清除 HomeUnreachable ---
    let evs = Arc::new(Mutex::new(Vec::<Event>::new()));
    let evc = evs.clone();
    let shared = Arc::new(
        SharedRoster::new(
            NetGenesis(g0.hash()),
            SharedRosterConfig {
                roster_conv: DEFAULT_ROSTER_CONV.into(),
                clock: clk.clock(),
                events: Some(Box::new(move |e| evc.lock().unwrap().push(e.clone()))),
                ..SharedRosterConfig::default()
            },
        )
        .unwrap(),
    );
    let (ns, nk) = node.secret_bytes();
    let m_node = MemberSession::open(
        Identity::from_secret("mac-node", &ns, &nk).unwrap(),
        None,
        Box::new(MemStore::new()),
        shared.clone(),
        MemberConfig { clock: clk.clock(), events: None },
    )
    .unwrap();
    shared.on_welcome(Some(5)).unwrap();
    for (i, e) in [&g0, &e1, &e2, &e3_rev_extra, &e4_rev].iter().enumerate() {
        shared.handle_roster(&inc(DEFAULT_ROSTER_CONV, i as i64 + 1, "honest-dev", e.bytes())).unwrap();
    }
    assert_eq!(shared.roster_state(), RosterState::CaughtUp);
    assert_eq!(shared.high_water().unwrap().n, 4);

    // 诚实 dev 经其他通道带来 head.n=5 → 记 ahead_n=6
    let env_ahead = seal(
        &dev,
        &Header { conv: "n/mac-node/cmd".into(), class: Class::Data, ctr: 1, prev_ctr: 0, ts_ms: clk.now_ms(), head: head5 },
        &[node.member(Kind::Node)],
        b"ping",
    )
    .unwrap();
    assert_eq!(m_node.handle(&inc("n/mac-node/cmd", 1, "honest-dev", &env_ahead.bytes)), Handled::Retry);
    assert_eq!(shared.roster_state(), RosterState::Behind);

    // Home 断联满 10 分钟 → HomeUnreachable，阻断 stolen 的 Class::Action
    shared.on_home_disconnected().unwrap();
    clk.advance(HOME_UNREACHABLE_AFTER + Duration::from_secs(1));
    assert_eq!(shared.roster_state(), RosterState::HomeUnreachable);

    // 作恶 Home 放通连接但仍扣留第 6 条，发 Welcome(Some(5))：绝不能清除 HomeUnreachable！
    shared.on_welcome(Some(5)).unwrap();
    assert_eq!(shared.roster_state(), RosterState::HomeUnreachable, "未追平 ahead_n 时 Welcome 绝不可清除 HomeUnreachable");
    assert!(!evs.lock().unwrap().iter().any(|e| matches!(e, Event::HomeRecovered)));
    let stolen_act = seal(
        &stolen,
        &Header {
            conv: "n/mac-node/cmd".into(),
            class: Class::Action,
            ctr: 1,
            prev_ctr: 0,
            ts_ms: clk.now_ms(),
            head: truth.head().unwrap(),
        },
        &[node.member(Kind::Node)],
        b"rm -rf",
    )
    .unwrap();
    assert_eq!(m_node.handle(&inc("n/mac-node/cmd", 2, "stolen-dev", &stolen_act.bytes)), Handled::Retry);
    assert_eq!(m_node.stats().unwrap().delivered, 0, "未追平且 HomeUnreachable 期间绝不可交付失守设备的 Action");

    // --- 子场景 B：在线不重启 CursorAhead 回滚仍保持 HomeUnreachable、保留内存吊销、报 RosterRollback ---
    shared.on_cursor_ahead().unwrap();
    shared.on_welcome(Some(2)).unwrap();
    shared.handle_roster(&inc(DEFAULT_ROSTER_CONV, 1, "honest-dev", g0.bytes())).unwrap();
    shared.handle_roster(&inc(DEFAULT_ROSTER_CONV, 2, "honest-dev", e1.bytes())).unwrap();
    assert_eq!(shared.roster_state(), RosterState::HomeUnreachable, "在线回滚绝不可假报 CaughtUp 或清 HomeUnreachable");
    assert!(evs.lock().unwrap().iter().any(|e| matches!(e, Event::RosterRollback { have: 2, high: 5 })));
    assert!(shared.with_roster(|r| r.lookup(&extra.fpr()).is_some_and(Rec::is_revoked)).unwrap(), "影子重放期间不得清空内存吊销记录");
    assert!(matches!(m_node.seal("n/mac-node/out", Class::Data, b"blocked"), Err(Error::RosterBehind)));

    // --- 子场景 C：在线回滚后重放分叉条目 e2_fork → 立即 Frozen + Event::RosterFork ---
    shared.handle_roster(&inc(DEFAULT_ROSTER_CONV, 3, "honest-dev", e2_fork.bytes())).unwrap();
    assert_eq!(shared.roster_state(), RosterState::Frozen);
    assert!(evs.lock().unwrap().iter().any(|e| matches!(e, Event::RosterFork { .. })));

    // --- 子场景 D：on_welcome(None) 触发 10 分钟失联计时 + 合法在线 resync 无分叉追平后正常收新条目 ---
    let clk2 = FakeClock::new();
    let shared2 = Arc::new(
        SharedRoster::new(
            NetGenesis(g0.hash()),
            SharedRosterConfig { roster_conv: DEFAULT_ROSTER_CONV.into(), clock: clk2.clock(), ..SharedRosterConfig::default() },
        )
        .unwrap(),
    );
    shared2.on_welcome(Some(5)).unwrap();
    for (i, e) in [&g0, &e1, &e2, &e3_rev_extra, &e4_rev].iter().enumerate() {
        shared2.handle_roster(&inc(DEFAULT_ROSTER_CONV, i as i64 + 1, "honest-dev", e.bytes())).unwrap();
    }
    assert_eq!(shared2.roster_state(), RosterState::CaughtUp);
    // 空 Hub 发 Welcome(None)：10 分钟后必须转 HomeUnreachable
    shared2.on_welcome(None).unwrap();
    clk2.advance(HOME_UNREACHABLE_AFTER + Duration::from_secs(1));
    assert_eq!(shared2.roster_state(), RosterState::HomeUnreachable);
    // 随后 Hub 完整无分叉重放 1..=5 并追加第 6 条 e5_rev_stolen：resync 清除、恢复 CaughtUp 且高水位推进到 n=5
    shared2.on_cursor_ahead().unwrap();
    shared2.on_welcome(Some(6)).unwrap();
    for (i, e) in [&g0, &e1, &e2, &e3_rev_extra, &e4_rev, &e5_rev_stolen].iter().enumerate() {
        shared2.handle_roster(&inc(DEFAULT_ROSTER_CONV, i as i64 + 1, "honest-dev", e.bytes())).unwrap();
    }
    assert_eq!(shared2.roster_state(), RosterState::CaughtUp);
    assert_eq!(shared2.high_water().unwrap().n, 5);
    assert!(shared2.with_roster(|r| r.lookup(&stolen.fpr()).is_some_and(Rec::is_revoked)).unwrap());
}

/// 11. 回归：`SharedRoster` + `MemberSession` + `pa_e2e::pairing` 在 PAR2 `<net_id>/sys/roster` 上完整跑通：
///     ① `PairAcceptSigner::Device` 配对（`<net_id>/sys/pair/<cid>`）；
///     ② `PairAcceptSigner::Recovery(&rk)`（按 `kfpr` 核验与签发 PAR2 `add` / `Welcome`）；
///     ③ `BootstrapMachine`（多条目 PAR2 链自举并按 `kfpr` 找回名册、签 PAR2 `add`）。
#[test]
fn par2_pairing_and_bootstrap_with_net_prefix_and_kfpr() {
    use pa_e2e::pairing::{AcceptMachine, BootstrapConfig, BootstrapMachine, JoinConfig, JoinMachine, PairAcceptSigner};

    let clk = FakeClock::new();
    let dev = Identity::generate("alice-dev").unwrap();
    let node1 = Identity::generate("alice-node1").unwrap();
    let node2 = Identity::generate("alice-node2").unwrap();
    let boot_dev = Identity::generate("alice-boot").unwrap();
    let rk = RecoveryKey::generate();
    let home = home_hub("hub-home", "wss://home.example.com/hub", "public", vec![]);
    let g0 = Roster::par2_genesis("alice", &dev, &rk, &rk, home, clk.now_ms()).unwrap();
    let net_id = NetGenesis(g0.hash()).net_id();
    let rconv = format!("{net_id}/sys/roster");

    // 迷你内存 Hub 消息路由（按 conv 存 seq -> (from, body)）
    let mut hub: std::collections::BTreeMap<String, Vec<(String, Vec<u8>)>> = std::collections::BTreeMap::new();
    let push = |hub: &mut std::collections::BTreeMap<String, Vec<(String, Vec<u8>)>>, conv: &str, from: &str, body: Vec<u8>| -> i64 {
        let list = hub.entry(conv.to_owned()).or_default();
        list.push((from.to_owned(), body));
        list.len() as i64
    };
    let feed_alice = |hub: &std::collections::BTreeMap<String, Vec<(String, Vec<u8>)>>,
                      shared: &SharedRoster,
                      member: &MemberSession,
                      accept: Option<&mut AcceptMachine>,
                      conv: &str| {
        if conv == shared.roster_conv() {
            shared.on_welcome(Some(hub.get(conv).map_or(0, Vec::len) as i64)).unwrap();
        }
        if let Some(list) = hub.get(conv) {
            let mut acc = accept;
            for (i, (from, body)) in list.iter().enumerate() {
                let m = inc(conv, i as i64 + 1, from, body);
                if let Some(a) = acc.as_deref_mut() {
                    let _ = a.handle(&m, shared, member);
                } else {
                    let _ = member.handle(&m);
                }
            }
        }
    };
    let feed_joiner = |hub: &std::collections::BTreeMap<String, Vec<(String, Vec<u8>)>>, joiner: &mut JoinMachine, conv: &str| {
        if conv == joiner.roster_conv() {
            joiner.on_welcome(Some(hub.get(conv).map_or(0, Vec::len) as i64)).unwrap();
        }
        if let Some(list) = hub.get(conv) {
            for (i, (from, body)) in list.iter().enumerate() {
                let _ = joiner.handle(&inc(conv, i as i64 + 1, from, body));
            }
        }
    };

    push(&mut hub, &rconv, "alice-dev", g0.bytes().to_vec());
    let (ds, dk) = dev.secret_bytes();
    let (alice_shared, alice_member) = SharedRoster::open_single_mem(
        Identity::from_secret("alice-dev", &ds, &dk).unwrap(),
        Some(&new_state("alice-dev", Some(&g0))),
        Box::new(MemStore::new()),
        SharedRosterConfig { roster_conv: rconv.clone(), clock: clk.clock(), enable_m2_ops: true, ..SharedRosterConfig::default() },
        MemberConfig { clock: clk.clock(), events: None },
    )
    .unwrap();
    feed_alice(&hub, &alice_shared, &alice_member, None, &rconv);
    assert!(alice_shared.caught_up());

    // ① PairAcceptSigner::Device 配对 node1；② PairAcceptSigner::Recovery(&rk) 配对 node2
    for (joiner_id, by_rec) in [(node1, false), (node2, true)] {
        let cid = joiner_id.cid().to_owned();
        let expected_pconv = format!("{net_id}/sys/pair/{cid}");
        let code_str = PairCode::new(&joiner_id, Kind::Node, Duration::from_secs(300), clk.now_ms()).unwrap().to_text();
        let code = PairCode::parse(&code_str, clk.now_ms()).unwrap();
        let (js, jk) = joiner_id.secret_bytes();
        let mut joiner = JoinMachine::new(
            Identity::from_secret(&cid, &js, &jk).unwrap(),
            code.clone(),
            JoinConfig { roster_conv: rconv.clone(), clock: clk.clock(), ..JoinConfig::default() },
        )
        .unwrap();
        assert_eq!(joiner.replay_convs(), vec![rconv.clone(), expected_pconv.clone()]);

        let signer = if by_rec { PairAcceptSigner::Recovery(&rk) } else { PairAcceptSigner::Device };
        let mut accept = AcceptMachine::new(&code, Kind::Node, MailboxHome::default(), false, &rconv).unwrap();

        let mut alice_done = None;
        let mut joiner_done = None;
        let mut pinned_genesis = None;
        for _ in 0..16 {
            if alice_done.is_none() {
                match accept.poll(&alice_shared, &alice_member, signer).unwrap() {
                    Step::SubscribeReplay { conv } => {
                        assert_eq!(conv, expected_pconv);
                        feed_alice(&hub, &alice_shared, &alice_member, Some(&mut accept), &conv);
                    }
                    Step::Publish { conv, body } => {
                        if conv == rconv {
                            assert!(Entry::parse(&body).unwrap().is_par2());
                        } else {
                            assert_eq!(conv, expected_pconv);
                        }
                        push(&mut hub, &conv, "alice-dev", body);
                        feed_alice(&hub, &alice_shared, &alice_member, Some(&mut accept), &conv);
                        feed_joiner(&hub, &mut joiner, &conv);
                    }
                    Step::Wait => {
                        feed_alice(&hub, &alice_shared, &alice_member, Some(&mut accept), &rconv);
                        feed_alice(&hub, &alice_shared, &alice_member, Some(&mut accept), &expected_pconv);
                    }
                    Step::Done(rec) => alice_done = Some(rec),
                }
            }
            if joiner_done.is_none() {
                feed_joiner(&hub, &mut joiner, &expected_pconv);
                feed_joiner(&hub, &mut joiner, &rconv);
                match joiner
                    .poll_with_pin(|g, _h| {
                        pinned_genesis = Some(g);
                        Ok(())
                    })
                    .unwrap()
                {
                    Step::Publish { conv, body } => {
                        assert_eq!(conv, expected_pconv);
                        push(&mut hub, &conv, &cid, body);
                        feed_alice(&hub, &alice_shared, &alice_member, Some(&mut accept), &conv);
                    }
                    Step::Done(j) => joiner_done = Some(j),
                    Step::Wait | Step::SubscribeReplay { .. } => {}
                }
            }
            if alice_done.is_some() && joiner_done.is_some() {
                break;
            }
        }
        let rec = alice_done.expect("alice accept 必须完成");
        let joined = joiner_done.expect("joiner join 必须完成");
        assert_eq!(pinned_genesis, Some(g0.hash()));
        assert_eq!(rec.member.cid, cid);
        assert_eq!(joined.kind, Kind::Node);
        if by_rec {
            assert_eq!(joined.by, JoinedBy::Recovery);
        } else {
            assert!(matches!(joined.by, JoinedBy::Member { .. }));
        }
    }

    // ③ PAR2 BootstrapMachine 在多条目 PAR2 链上找回名册并签 PAR2 add
    let (bs, bk) = boot_dev.secret_bytes();
    let mut boot = BootstrapMachine::new(
        Identity::from_secret("alice-boot", &bs, &bk).unwrap(),
        RecoveryKey::parse_text(&rk.to_text()).unwrap(),
        BootstrapConfig { roster_conv: rconv.clone(), clock: clk.clock(), ..BootstrapConfig::default() },
    )
    .unwrap();
    boot.on_welcome(Some(hub.get(&rconv).map_or(0, Vec::len) as i64)).unwrap();
    for (i, (from, body)) in hub.get(&rconv).unwrap().iter().enumerate() {
        assert_eq!(boot.handle(&inc(&rconv, i as i64 + 1, from, body)), Handled::Consumed);
    }
    let Step::Publish { conv, body } = boot.poll_with_pin(|_, _| Ok(())).unwrap() else {
        panic!("PAR2 bootstrap 必须发布 add 条目");
    };
    assert_eq!(conv, rconv);
    assert!(Entry::parse(&body).unwrap().is_par2());
    let seq = push(&mut hub, &rconv, "alice-boot", body);
    boot.on_welcome(Some(seq)).unwrap();
    let last_body = &hub.get(&rconv).unwrap().last().unwrap().1;
    assert_eq!(boot.handle(&inc(&rconv, seq, "alice-boot", last_body)), Handled::Consumed);
    let mut boot_pinned = None;
    let Step::Done(boot_rec) = boot
        .poll_with_pin(|g, h| {
            boot_pinned = Some((g, h));
            Ok(())
        })
        .unwrap()
    else {
        panic!("PAR2 bootstrap 回放生效后必须 Done");
    };
    assert_eq!(boot_pinned.unwrap().0, g0.hash());
    assert_eq!(boot_rec.member.cid, "alice-boot");
    assert_eq!(boot_rec.member.kind, Kind::Device);
    assert_eq!(boot.shared_roster().unwrap().with_roster(Roster::len).unwrap(), 4);
}

/// 12. 单身份入口：`SharedRoster::open_single_dir` / `open_single_mem`、`pin_member_dir_with_high_water`
///     及 M2 扩展操作（`upgrade` + `OP_PERSON_ADD`）下的 `JoinMachine` / `AcceptMachine` / `BootstrapMachine` 与 `settle` 检测。
#[test]
fn single_constructors_pin_dir_and_m2_pairing_end_to_end() {
    use pa_e2e::pairing::{
        AcceptMachine, BootstrapConfig, BootstrapMachine, JoinConfig, JoinMachine, PairAcceptSigner, derive_pair_conv,
        pin_member_dir_with_high_water, roster_matches_recovery_key,
    };

    let tmp = tempfile::tempdir().unwrap();
    let clk = FakeClock::new();

    // 1) SharedRoster::open_single_dir & open_single_mem 基础与错误路径
    let dir_single = tmp.path().join("single");
    let (_, _, g_par1) = create_first_device(&dir_single, "mac-s", clk.now_ms()).unwrap();
    let (sh_d, mem_d) = SharedRoster::open_single_dir(&dir_single, SharedRosterConfig::default(), MemberConfig::default()).unwrap();
    assert_eq!(sh_d.genesis(), NetGenesis(g_par1.hash()));
    assert_eq!(mem_d.identity().cid(), "mac-s");
    // 目录排他锁生效
    assert!(matches!(
        SharedRoster::open_single_dir(&dir_single, SharedRosterConfig::default(), MemberConfig::default()),
        Err(Error::Store(StoreError::Locked(_)))
    ));
    drop((sh_d, mem_d));
    // 非法 roster_conv 拒绝
    assert!(matches!(
        SharedRoster::open_single_dir(
            &dir_single,
            SharedRosterConfig { roster_conv: "sys/pair/bad".into(), ..SharedRosterConfig::default() },
            MemberConfig::default(),
        ),
        Err(Error::BadRosterConv(_))
    ));
    // 未钉住成员目录拒绝
    let dir_unpinned = tmp.path().join("unpinned");
    create_member(&dir_unpinned, "newbie").unwrap();
    assert!(matches!(
        SharedRoster::open_single_dir(&dir_unpinned, SharedRosterConfig::default(), MemberConfig::default()),
        Err(Error::NotPinned)
    ));
    // open_single_mem：None 报 NotPinned，cid 不匹配报 StateFormat
    assert!(matches!(
        SharedRoster::open_single_mem(
            Identity::generate("m1").unwrap(),
            None,
            Box::new(MemStore::new()),
            SharedRosterConfig::default(),
            MemberConfig::default(),
        ),
        Err(Error::NotPinned)
    ));
    assert!(matches!(
        SharedRoster::open_single_mem(
            Identity::generate("m2").unwrap(),
            Some(&new_state("m1", Some(&g_par1))),
            Box::new(MemStore::new()),
            SharedRosterConfig::default(),
            MemberConfig::default(),
        ),
        Err(Error::Store(StoreError::StateFormat(_)))
    ));

    // 2) M2 名册（upgrade + OP_PERSON_ADD bob）下完整跑通 AcceptMachine + JoinMachine(poll_pin_dir + settle) + BootstrapMachine(poll_pin_dir)
    let group_k = RecoveryKey::generate();
    let alice_k = RecoveryKey::generate();
    let bob_k = RecoveryKey::generate();
    let alice_dev = Identity::generate("alice-dev").unwrap();
    let home = home_hub("hub-home", "wss://home.example.com/hub", "public", vec![]);
    let corp = home_hub("hub-corp", "wss://corp.local/hub", "corp", vec![]);
    let g0 = Roster::par2_genesis("alice", &alice_dev, &group_k, &alice_k, home.clone(), clk.now_ms()).unwrap();
    let net_id = NetGenesis(g0.hash()).net_id();
    let rconv = format!("{net_id}/sys/roster");

    let mut truth = Roster::with_m2_ops(g0.hash());
    truth.apply(g0.bytes()).unwrap();
    let e_hubs = truth.new_par2_hubs(&group_k, vec![home, corp], clk.now_ms()).unwrap();
    truth.apply(e_hubs.bytes()).unwrap();
    let e_upg = truth
        .new_par2_upgrade(
            &group_k,
            vec![OP_PERSON_ADD, OP_PERSON_REVOKE, OP_PERSON_ROTATE, OP_GROUP_ROTATE],
            "2.0".into(),
            "M2".into(),
            clk.now_ms(),
        )
        .unwrap();
    truth.apply(e_upg.bytes()).unwrap();
    let e_bob = truth
        .new_par2_person_add(
            &group_k,
            PersonRecord { pid: "bob".into(), pub_key: bob_k.public(), home: MailboxHome::default() },
            clk.now_ms(),
        )
        .unwrap();
    truth.apply(e_bob.bytes()).unwrap();
    assert!(roster_matches_recovery_key(&truth, &alice_k));
    assert!(roster_matches_recovery_key(&truth, &bob_k));
    assert!(!roster_matches_recovery_key(&truth, &group_k));

    let mut hub: std::collections::BTreeMap<String, Vec<(String, Vec<u8>)>> = std::collections::BTreeMap::new();
    for e in [&g0, &e_hubs, &e_upg, &e_bob] {
        hub.entry(rconv.clone()).or_default().push(("alice-dev".into(), e.bytes().to_vec()));
    }

    let (as_, ak) = alice_dev.secret_bytes();
    let (alice_sh, alice_mem) = SharedRoster::open_single_mem(
        Identity::from_secret("alice-dev", &as_, &ak).unwrap(),
        Some(&new_state("alice-dev", Some(&g0))),
        Box::new(MemStore::new()),
        SharedRosterConfig { roster_conv: rconv.clone(), clock: clk.clock(), enable_m2_ops: true, ..SharedRosterConfig::default() },
        MemberConfig { clock: clk.clock(), events: None },
    )
    .unwrap();
    alice_sh.on_welcome(Some(4)).unwrap();
    for (i, (from, body)) in hub[&rconv].iter().enumerate() {
        assert_eq!(alice_mem.handle(&inc(&rconv, i as i64 + 1, from, body)), Handled::Consumed);
    }
    assert_eq!(alice_sh.roster_state(), RosterState::CaughtUp);

    // Bob 的 node 用 JoinMachine + AcceptMachine（以 bob_k + 自定义 MailboxHome）完成配对并原子钉住目录
    let dir_bob_node = tmp.path().join("bob-node");
    let bob_node_id = create_member(&dir_bob_node, "bob-node").unwrap();
    let pconv = derive_pair_conv(&rconv, "bob-node");
    let code = PairCode::new(&bob_node_id, Kind::Node, Duration::from_secs(300), clk.now_ms()).unwrap();
    let (bns, bnk) = bob_node_id.secret_bytes();
    let mut joiner = JoinMachine::new(
        Identity::from_secret("bob-node", &bns, &bnk).unwrap(),
        code.clone(),
        JoinConfig { roster_conv: rconv.clone(), clock: clk.clock(), ..JoinConfig::default() },
    )
    .unwrap();
    // 模拟早到名册消息在 Welcome 到达前先入队缓冲
    joiner.on_welcome(Some(4)).unwrap();
    for (i, (from, body)) in hub[&rconv].iter().enumerate() {
        assert_eq!(joiner.handle(&inc(&rconv, i as i64 + 1, from, body)), Handled::Consumed);
    }
    let mut accept =
        AcceptMachine::new(&code, Kind::Node, MailboxHome { hub_id: "hub-corp".into(), generation: 0 }, false, &rconv).unwrap();

    let mut rec_done = None;
    let mut join_done = None;
    for _ in 0..16 {
        if rec_done.is_none() {
            match accept.poll(&alice_sh, &alice_mem, PairAcceptSigner::Recovery(&bob_k)).unwrap() {
                Step::SubscribeReplay { conv } => assert_eq!(conv, pconv),
                Step::Publish { conv, body } => {
                    let list = hub.entry(conv.clone()).or_default();
                    list.push(("alice-dev".into(), body.clone()));
                    let seq = list.len() as i64;
                    if conv == rconv {
                        alice_sh.on_welcome(Some(seq)).unwrap();
                        joiner.on_welcome(Some(seq)).unwrap();
                    }
                    let _ = accept.handle(&inc(&conv, seq, "alice-dev", &body), &alice_sh, &alice_mem);
                    let _ = joiner.handle(&inc(&conv, seq, "alice-dev", &body));
                }
                Step::Wait => {}
                Step::Done(r) => rec_done = Some(r),
            }
        }
        if join_done.is_none() {
            match joiner.poll_pin_dir(&dir_bob_node).unwrap() {
                Step::Publish { conv, body } => {
                    let list = hub.entry(conv.clone()).or_default();
                    list.push(("bob-node".into(), body.clone()));
                    let seq = list.len() as i64;
                    let _ = accept.handle(&inc(&conv, seq, "bob-node", &body), &alice_sh, &alice_mem);
                }
                Step::Done(j) => join_done = Some(j),
                Step::Wait | Step::SubscribeReplay { .. } => {}
            }
        }
        if rec_done.is_some() && join_done.is_some() {
            break;
        }
    }
    assert_eq!(rec_done.unwrap().member.cid, "bob-node");
    assert_eq!(join_done.unwrap().by, JoinedBy::Recovery);
    assert_eq!(fs::metadata(dir_bob_node.join(FILE_ROSTER_HIGH)).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(fs::metadata(dir_bob_node.join("state.json")).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(!fs::read_to_string(dir_bob_node.join("state.json")).unwrap().contains("roster_acc"));
    assert_eq!(alice_sh.with_roster(|r| r.member_owner(&bob_node_id.fpr()).map(str::to_owned)).unwrap().as_deref(), Some("bob"));
    assert_eq!(
        alice_sh.with_roster(|r| r.member_mailbox_home(&bob_node_id.fpr()).cloned()).unwrap(),
        Some(MailboxHome { hub_id: "hub-corp".into(), generation: 0 })
    );

    // settle 观察窗：配对完成后收到异创世合法 MAC 欢迎 → second_welcomes 递增
    let evil_w = Welcome::new(&code, [0x99; 32], Head::default(), [0x88; 32]);
    assert_eq!(joiner.handle(&inc(&pconv, 99, "evil", &evil_w.to_bytes())), Handled::Consumed);
    assert_eq!(joiner.second_welcomes(), 1);

    // pin_member_dir_with_high_water：拒绝跨网覆盖与同位分叉
    assert!(matches!(
        pin_member_dir_with_high_water(&dir_bob_node, "bob-node", [0x55; 32], Head { n: 1, h: [1; 32] }),
        Err(Error::State(_) | Error::Store(StoreError::StateFormat(_)))
    ));
    let cur_head = alice_sh.head().unwrap();
    assert!(matches!(
        pin_member_dir_with_high_water(&dir_bob_node, "bob-node", g0.hash(), Head { n: cur_head.n, h: [0xee; 32] }),
        Err(Error::Store(StoreError::StateFormat(_)))
    ));
    // 回滚低于现有 roster_high.json 也必须 fail-closed
    if cur_head.n > 1 {
        assert!(matches!(
            pin_member_dir_with_high_water(&dir_bob_node, "bob-node", g0.hash(), Head { n: cur_head.n - 1, h: [0xdd; 32] }),
            Err(Error::Store(StoreError::StateFormat(_)))
        ));
    }

    // 只有旧式 state.json（尚无 roster_high.json）时：跨网/错 cid 拒绝后不得写入 roster_high.json，
    // 且不得绕过 legacy state.json.roster_acc 回滚或分叉校验
    let dir_unsplit = tmp.path().join("legacy-unsplit");
    let _unsplit_id = create_member(&dir_unsplit, "legacy-node").unwrap();
    let other_gen = [0x44u8; 32];
    let legacy_head = Head { n: 5, h: [0x77; 32] };
    std::fs::write(
        dir_unsplit.join("state.json"),
        serde_json::json!({
            "v": 2,
            "cid": "legacy-node",
            "genesis": hex::encode(g0.hash()),
            "ctr_floor": 0,
            "sent": {},
            "recv": {},
            "roster_acc": { "n": legacy_head.n, "h": hex::encode(legacy_head.h) }
        })
        .to_string(),
    )
    .unwrap();
    assert!(!dir_unsplit.join(FILE_ROSTER_HIGH).exists());
    // 跨网覆盖拒绝且不污染磁盘 roster_high.json
    assert!(matches!(
        pin_member_dir_with_high_water(&dir_unsplit, "legacy-node", other_gen, cur_head),
        Err(Error::Store(StoreError::StateFormat(_)))
    ));
    assert!(!dir_unsplit.join(FILE_ROSTER_HIGH).exists(), "拒绝跨网时绝不可先行写入 roster_high.json");
    // 错 cid 覆盖拒绝且不污染磁盘 roster_high.json
    assert!(matches!(
        pin_member_dir_with_high_water(&dir_unsplit, "wrong-cid", g0.hash(), cur_head),
        Err(Error::Store(StoreError::StateFormat(_)))
    ));
    assert!(!dir_unsplit.join(FILE_ROSTER_HIGH).exists(), "拒绝错 cid 时绝不可先行写入 roster_high.json");
    // 低于 legacy roster_acc 的回滚与同 n 分叉均拒绝且不污染 roster_high.json
    assert!(matches!(
        pin_member_dir_with_high_water(&dir_unsplit, "legacy-node", g0.hash(), Head { n: 4, h: [0x11; 32] }),
        Err(Error::Store(StoreError::StateFormat(_)))
    ));
    assert!(matches!(
        pin_member_dir_with_high_water(&dir_unsplit, "legacy-node", g0.hash(), Head { n: 5, h: [0x12; 32] }),
        Err(Error::Store(StoreError::StateFormat(_)))
    ));
    assert!(!dir_unsplit.join(FILE_ROSTER_HIGH).exists());
    // 高于或等于 legacy roster_acc 的合法推进写入 roster_high.json 并清除 state.json.roster_acc
    pin_member_dir_with_high_water(&dir_unsplit, "legacy-node", g0.hash(), legacy_head).unwrap();
    assert!(dir_unsplit.join(FILE_ROSTER_HIGH).exists());

    // Bob 用 BootstrapMachine 在 M2 名册上自举 device 并原子钉住目录（不触发 UpgradeRequired）
    let dir_bob_dev = tmp.path().join("bob-dev");
    let bob_dev_id = create_member(&dir_bob_dev, "bob-dev").unwrap();
    let (bds, bdk) = bob_dev_id.secret_bytes();
    let mut boot = BootstrapMachine::new(
        Identity::from_secret("bob-dev", &bds, &bdk).unwrap(),
        RecoveryKey::parse_text(&bob_k.to_text()).unwrap(),
        BootstrapConfig { roster_conv: rconv.clone(), clock: clk.clock(), ..BootstrapConfig::default() },
    )
    .unwrap();
    boot.on_welcome(Some(hub[&rconv].len() as i64)).unwrap();
    for (i, (from, body)) in hub[&rconv].iter().enumerate() {
        assert_eq!(boot.handle(&inc(&rconv, i as i64 + 1, from, body)), Handled::Consumed);
    }
    let Step::Publish { conv, body } = boot.poll_pin_dir(&dir_bob_dev).unwrap() else {
        panic!("M2 bootstrap 必须发布 PAR2 add");
    };
    assert_eq!(conv, rconv);
    let list = hub.entry(rconv.clone()).or_default();
    list.push(("bob-dev".into(), body.clone()));
    let seq = list.len() as i64;
    boot.on_welcome(Some(seq)).unwrap();
    assert_eq!(boot.handle(&inc(&rconv, seq, "bob-dev", &body)), Handled::Consumed);
    let Step::Done(brec) = boot.poll_pin_dir(&dir_bob_dev).unwrap() else {
        panic!("M2 bootstrap 必须完成并钉住目录");
    };
    assert_eq!(brec.member.cid, "bob-dev");
    assert_eq!(brec.member.kind, Kind::Device);
    // 钉住后可直接用 SharedRoster::open_single_dir 重新打开
    let (sh_reopen, mem_reopen) = SharedRoster::open_single_dir(
        &dir_bob_dev,
        SharedRosterConfig { roster_conv: rconv, enable_m2_ops: true, ..SharedRosterConfig::default() },
        MemberConfig::default(),
    )
    .unwrap();
    assert_eq!(sh_reopen.genesis(), NetGenesis(g0.hash()));
    assert_eq!(mem_reopen.identity().cid(), "bob-dev");
}

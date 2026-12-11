//! 会话层的测试：用模拟 Hub（crate::sim）驱动。
//! 「等到超时」在这里是「再推也没有进展」；「过了 2 分钟」是把成员的时钟往后拨。

use std::io;
use std::time::{Duration, UNIX_EPOCH};

use crate::envelope::{Class, Envelope, Header, seal as seal_env};
use crate::keys::{Fpr, Identity, Kind, Member, RecoveryKey, short_hex};
use crate::pair::{DEFAULT_CODE_TTL, PairAck, PairCode, Welcome, pair_conv};
use crate::roster::{AddedBy, Entry, EntryBody, Head, HeadStatus, Roster, RosterError, next_head};
use crate::session_types::{
    AcceptBy, AcceptCancelled, Clock, Config, DEFAULT_ROSTER_CONV, Error, Event, Handled, Incoming, JoinedBy, Mode, ProposalStatus,
    ROSTER_WAIT, RejectReason, Step,
};
use crate::sim::*;
use crate::store::{MemStore, StateStore, StoreError, create_first_device, create_member, new_state};
use crate::testutil::TestSession;

const MIN: Duration = Duration::from_secs(60);

fn id(cid: &str) -> Identity {
    Identity::generate(cid).unwrap()
}

/// 绕开 `Session::seal` 直接封装（模拟失守的成员、被扣下的旧信封）。
#[allow(clippy::too_many_arguments)]
fn raw_seal(id: &Identity, conv: &str, class: Class, ctr: u64, ts_ms: i64, head: Head, to: &[Member], body: &str) -> Vec<u8> {
    seal_env(id, &Header { conv: conv.into(), class, ctr, prev_ctr: 0, ts_ms, head }, to, body.as_bytes()).unwrap().bytes
}

/// 以 net 里某个成员的身份直接封装（时间戳取 net 的当前时刻）。
#[allow(clippy::too_many_arguments)]
fn nseal(net: &mut Net, who: &str, conv: &str, class: Class, ctr: u64, head: Head, to: &[Member], body: &str) -> Vec<u8> {
    let now = net.now_ms();
    raw_seal(net.c(who).id(), conv, class, ctr, now, head, to, body)
}

fn ctr(net: &mut Net, name: &str) -> u64 {
    net.c(name).s.next_ctr_for_test()
}

fn mem(net: &mut Net, name: &str, kind: Kind) -> Member {
    net.c(name).id().member(kind)
}

fn fpr(net: &mut Net, name: &str) -> Fpr {
    net.c(name).id().fpr()
}

fn genesis(net: &mut Net, name: &str) -> [u8; 32] {
    net.c(name).s.roster().unwrap().genesis()
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn has(bodies: &[String], s: &str) -> bool {
    bodies.iter().any(|b| b.contains(s))
}

/// 一个不在 Net 里推的会话（按 Hub 推送的顺序手动喂消息）：打开 name 的本地状态的一份副本。
fn manual(net: &mut Net, name: &str, subs: &[&str]) -> Client {
    let (id, st) = {
        let c = net.c(name);
        (clone_id(c.id()), c.store.get())
    };
    Client::open(&net.hub, id, st, Open::member(subs), net.clock()).unwrap()
}

fn feed_all(c: &mut Client, msgs: &[Stored]) {
    for m in msgs {
        assert_ne!(c.s.handle(&m.incoming()), Handled::Retry, "seq {}", m.seq);
    }
}

fn evil_roster(net: &mut Net, conv: &str, member: Member) -> (Identity, Entry, Entry) {
    let evil = id("evil");
    let erk = RecoveryKey::generate();
    let eg = Entry::genesis(&evil, &erk, net.now_ms());
    let mut er = Roster::new(eg.hash());
    er.apply(eg.bytes()).unwrap();
    let ea = er.new_add(&evil, member, net.now_ms()).unwrap();
    net.publish("evil", conv, eg.bytes());
    net.publish("evil", conv, ea.bytes());
    (evil, eg, ea)
}

// —— 基本收发、名册与配对 ——

#[test]
fn pair_and_chat() {
    let (mut net, _rk) = setup();
    let secret = "secret-plaintext-0123456789";
    net.send("mac", "n/vps/chat", Class::Action, secret).unwrap();
    net.settle();
    assert_eq!(net.c("vps").bodies(), [format!("mac:action:{secret}")]);
    net.send("vps", "n/vps/chat", Class::Data, "reply").unwrap();
    net.settle();
    let want = [format!("mac:action:{secret}"), "vps:data:reply".into()];
    assert_eq!(net.c("vps").bodies(), want, "vps 也收到自己那条");
    assert_eq!(net.c("mac").bodies(), want);
    // 权限：node 不能发动作、不能发 d/…、不能发别的节点的会话；device 不能发给不在册的节点、不在命名空间里的会话
    let e = net.send("vps", "n/vps/chat", Class::Action, "x").unwrap_err();
    assert!(matches!(e, Error::Forbidden { why: RejectReason::NodeAction, .. }), "{e}");
    assert!(matches!(net.send("vps", "d/notes", Class::Data, "x"), Err(Error::Forbidden { why: RejectReason::Kind, .. })));
    assert!(matches!(net.send("vps", "n/mac/x", Class::Data, "x"), Err(Error::Forbidden { why: RejectReason::Kind, .. })));
    assert!(matches!(net.send("mac", "n/other/chat", Class::Data, "x"), Err(Error::NodeNotActive(_))));
    for bad in ["chat", "n/vps", "n/vps/", "d/", "w/", "n/bad cid/x"] {
        assert!(matches!(net.send("mac", bad, Class::Data, "x"), Err(Error::Forbidden { why: RejectReason::Conv, .. })), "{bad}");
    }
    // Hub 上只有密文
    let msgs = net.hub.msgs("n/vps/chat");
    assert_eq!(msgs.len(), 2);
    for m in msgs {
        assert!(m.body.starts_with(b"PAE2") && !contains(&m.body, secret.as_bytes()) && !contains(&m.body, b"reply"), "Hub 上不能有明文");
    }
    // 重启后照常（状态里钉住了创世；名册从第 1 条重放；业务会话的游标照旧，不会重复交付）
    net.reopen("vps", Open::member(&[])).unwrap();
    net.settle();
    assert!(net.c("vps").s.caught_up());
    net.send("mac", "n/vps/chat", Class::Action, "after restart").unwrap();
    net.settle();
    let b = net.c("vps").bodies();
    assert_eq!((b.len(), b[2].as_str()), (3, "mac:action:after restart"));
    assert_eq!(net.c("vps").s.stats().dups, 0);
}

/// Hub 作恶：重放、冒用 cid、塞没见过的签名者、伪造名册头。
#[test]
fn rejects_hub_tricks() {
    let (mut net, _) = setup();
    net.send("mac", "n/vps/chat", Class::Action, "one").unwrap();
    net.settle();
    assert_eq!(net.c("vps").got.len(), 1);
    let captured = net.hub.msgs("n/vps/chat")[0].body.clone();
    // 重放：同一个信封以 mac 的名义再发一遍 → 当重复丢掉
    net.publish("mac", "n/vps/chat", &captured);
    net.settle();
    assert_eq!(net.c("vps").s.stats().dups, 1);
    // 冒用 cid：别的发送方发 mac 签的信封 → from 对不上
    net.publish("evil", "n/vps/chat", &captured);
    net.settle();
    assert_eq!(net.c("vps").rejected(RejectReason::FromMismatch), 1);
    // 没见过的签名者，声称的名册头本地已经有了：直接拒
    let stranger = id("evil");
    let head = net.c("mac").head();
    let to = [mem(&mut net, "vps", Kind::Node)];
    let now = net.now_ms();
    let seal_as = |h: Head| raw_seal(&stranger, "n/vps/chat", Class::Action, 1, now, h, &to, "rm -rf");
    net.publish("evil", "n/vps/chat", &seal_as(head));
    net.settle();
    assert_eq!(net.c("vps").rejected(RejectReason::UnknownSigner), 1);
    // 声称更新一点的名册头：先等名册，等满 ROSTER_WAIT 再拒
    net.publish("evil", "n/vps/chat", &seal_as(Head { n: head.n + 1, h: [0; 32] }));
    let r0 = net.c("vps").retries;
    net.settle();
    net.round();
    assert!(net.c("vps").retries >= r0 + 2);
    assert_eq!(net.c("vps").rejected(RejectReason::UnknownSigner), 1, "没等够就拒了");
    net.c("vps").clock.shift(ROSTER_WAIT - Duration::from_secs(1));
    net.settle();
    assert_eq!(net.c("vps").rejected(RejectReason::UnknownSigner), 1, "还差一秒");
    net.c("vps").clock.shift(Duration::from_secs(2));
    net.settle();
    assert_eq!(net.c("vps").rejected(RejectReason::UnknownSigner), 2, "等够了再拒");
    assert_eq!(net.c("vps").logged("e2e_roster_wait_expired"), 1);
    // 离谱的名册头（比名册会话的消息数多出一截）：直接拒
    net.publish("evil", "n/vps/chat", &seal_as(Head { n: head.n + 1000, h: [0; 32] }));
    net.settle();
    assert_eq!(net.c("vps").rejected(RejectReason::UnknownSigner), 3);
    // 垃圾
    net.publish("evil", "n/vps/chat", b"PAE2junk");
    net.settle();
    assert_eq!(net.c("vps").rejected(RejectReason::Format), 1);
    assert_eq!(net.c("vps").got.len(), 1, "不该再交付任何东西");
}

/// 动作的新鲜度和断链只在执行它的节点上查。
#[test]
fn action_freshness_and_gap() {
    let (mut net, _) = setup();
    net.send("mac", "n/vps/chat", Class::Action, "a1").unwrap();
    net.settle();
    assert_eq!(net.c("vps").got.len(), 1);
    // 丢一条：mac 封了 a2 却没发出去（直接推进「上一条」模拟 Hub 扣下了 a2）
    let x = ctr(&mut net, "mac");
    net.c("mac").s.set_sent_ctr_for_test("n/vps/chat".into(), x);
    net.send("mac", "n/vps/chat", Class::Action, "a3").unwrap();
    net.settle();
    assert_eq!(net.c("vps").rejected(RejectReason::ActionGap), 1);
    net.send("mac", "n/vps/chat", Class::Action, "a4").unwrap(); // 链接上了，后面照常
    net.settle();
    assert_eq!(net.c("vps").got.len(), 2);
    assert!(has(&net.c("mac").bodies(), "a3"), "mac 自己也收得到 a3（不是执行方，不查断链）");
    // 过期的动作（Hub 扣了很久才投）
    net.c("mac").clock.back(10 * MIN);
    net.send("mac", "n/vps/chat", Class::Action, "stale").unwrap();
    net.settle();
    assert_eq!(net.c("vps").rejected(RejectReason::StaleAction), 1);
    net.c("mac").clock.shift(10 * MIN);
    // 来自将来的也不收
    net.c("mac").clock.shift(10 * MIN);
    net.send("mac", "n/vps/chat", Class::Action, "future").unwrap();
    net.settle();
    assert_eq!(net.c("vps").rejected(RejectReason::StaleAction), 2);
    net.c("mac").clock.back(10 * MIN);
    net.send("mac", "n/vps/chat", Class::Action, "a5").unwrap();
    net.settle();
    assert_eq!(net.c("vps").bodies(), ["mac:action:a1", "mac:action:a4", "mac:action:a5"]);
    // 数据类消息不查新鲜度和断链
    net.c("mac").clock.back(10 * MIN);
    net.send("mac", "n/vps/chat", Class::Data, "old data").unwrap();
    net.settle();
    assert!(has(&net.c("vps").bodies(), "old data"));
}

/// 吊销：被吊销的成员发不出、发了也不收；收件人里不再有它。
#[test]
fn revoke() {
    let (mut net, _) = setup();
    let vps_rec = net.c("mac").s.find("vps", false).unwrap();
    // 吊销前 vps 封好一条，吊销后由 Hub 投出去
    let head = net.c("vps").head();
    let c = ctr(&mut net, "vps");
    let to = [mem(&mut net, "mac", Kind::Device), mem(&mut net, "vps", Kind::Node)];
    let late = nseal(&mut net, "vps", "n/vps/chat", Class::Data, c, head, &to, "late");
    net.append_ok("mac", |s| s.propose_revoke(vps_rec.fpr));
    assert_eq!(net.c("vps").last_event("e2e_self_revoked"), Some(Event::SelfRevoked { pos: 2 }), "vps 知道自己被吊销");
    assert!(matches!(net.send("vps", "n/vps/chat", Class::Data, "x"), Err(Error::NotInRoster)));
    net.publish("vps", "n/vps/chat", &late);
    net.settle();
    assert_eq!(net.c("mac").rejected(RejectReason::Revoked), 1);
    assert!(matches!(net.send("mac", "n/vps/chat", Class::Data, "x"), Err(Error::NodeNotActive(_))), "节点被吊销后，它的会话没有收件节点");
    assert!(net.c("mac").s.find("vps", false).is_err());
    assert_eq!(net.c("mac").s.find("vps", true).unwrap().fpr, vps_rec.fpr);
}

/// 名册分叉的证据（device 签的信封带着本地同序号却不同哈希的名册头）：冻结收发。
#[test]
fn fork_freezes() {
    let (mut net, _) = setup();
    let c = ctr(&mut net, "mac");
    let to = [mem(&mut net, "vps", Kind::Node)];
    let env = nseal(&mut net, "mac", "n/vps/chat", Class::Data, c, Head { n: 1, h: [9; 32] }, &to, "x");
    net.publish("mac", "n/vps/chat", &env);
    net.settle();
    assert_eq!(net.c("vps").logged("e2e_roster_fork"), 1);
    assert!(matches!(net.send("vps", "n/vps/chat", Class::Data, "y"), Err(Error::Frozen(_))));
    assert!(net.c("vps").s.frozen().is_some());
    assert!(net.c("mac").s.frozen().is_some(), "mac 自己也收到这条（它签的分叉证据），也冻结");
    // 冻结之后不收（游标不动）：同一个签名者再来一条名册头正常的
    let head = net.c("mac").head();
    let c = ctr(&mut net, "mac");
    let env = nseal(&mut net, "mac", "n/vps/chat", Class::Data, c, head, &to, "after");
    net.publish("mac", "n/vps/chat", &env);
    net.settle();
    assert!(net.c("vps").got.is_empty());
    assert!(matches!(net.c("vps").s.propose_revoke(Fpr([0; 32])), Err(Error::Frozen(_))));
}

/// 名册头比本地新：进入「名册落后」，消息稍后重试；名册追上后照常交付。
#[test]
fn roster_ahead_retries() {
    let (mut net, _) = setup();
    let head = net.c("mac").head();
    let c = ctr(&mut net, "mac");
    let now = net.now_ms();
    let e = {
        let m = net.c("mac");
        m.s.roster().unwrap().new_add(m.s.identity(), id("phone").member(Kind::Device), now).unwrap()
    };
    let to = [mem(&mut net, "vps", Kind::Node)];
    let env = nseal(&mut net, "mac", "n/vps/chat", Class::Data, c, next_head(&head, &e), &to, "from the future");
    net.publish("mac", "n/vps/chat", &env);
    net.settle();
    assert_eq!(net.c("vps").logged("e2e_roster_behind"), 1);
    assert!(matches!(net.send("vps", "n/vps/chat", Class::Data, "y"), Err(Error::RosterBehind)));
    assert!(!net.c("vps").s.status().caught_up);
    // 已认证的签名者等名册要等够时间：多重试几轮也不丢
    let r0 = net.c("vps").retries;
    net.round();
    net.round();
    assert!(net.c("vps").retries >= r0 + 2);
    // 名册条目到了：追上，消息交付
    net.publish("mac", DEFAULT_ROSTER_CONV, e.bytes());
    net.settle();
    assert_eq!(net.c("vps").bodies(), ["mac:data:from the future"]);
    net.send("vps", "n/vps/chat", Class::Data, "y").unwrap();
}

#[test]
fn lock_and_state_loss() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("mac");
    create_first_device(&dir, "mac", 1).unwrap();
    let s1 = TestSession::open_dir(&dir, Config::default()).unwrap();
    assert!(matches!(TestSession::open_dir(&dir, Config::default()), Err(Error::Store(StoreError::Locked(_)))), "同一身份同时只能一个进程");
    drop(s1);
    TestSession::open_dir(&dir, Config::default()).unwrap();
    let dir2 = tmp.path().join("vps");
    let vid = create_member(&dir2, "vps").unwrap();
    assert!(matches!(TestSession::open_dir(&dir2, Config::default()), Err(Error::NotPinned)), "没配对完、也不是在配对，不能打开");
    std::fs::remove_file(dir2.join("state.json")).unwrap();
    let code = PairCode::new(&vid, Kind::Node, DEFAULT_CODE_TTL, 1).unwrap();
    let cfg = Config { mode: Mode::Join(code), ..Config::default() };
    assert!(matches!(TestSession::open_dir(&dir2, cfg), Err(Error::Store(StoreError::StateLost(_)))), "状态文件丢了要拒绝");
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(dir.join("state.json")).unwrap().permissions().mode() & 0o777, 0o600);
    // 名册会话名不对（PAR2 带网前缀的同一套规则见 roster_conv_accepts_net_prefix）
    for bad in ["roster", "sys/", "sys/pair/x", "d/x"] {
        let cfg = Config { roster_conv: bad.into(), ..Config::default() };
        assert!(matches!(TestSession::open_dir(&dir, cfg), Err(Error::BadRosterConv(_))), "{bad}");
    }
    // 状态和身份不是同一个 cid
    let other = id("other");
    let st = new_state("mac", None);
    assert!(matches!(
        TestSession::open(other, Some(&st), Box::new(MemStore::new()), Config::default()),
        Err(Error::Store(StoreError::StateFormat(_)))
    ));
}

/// PAR2 的名册会话带网前缀 `<net_id>/sys/roster`（`pa_proto::id::is_sys_conv`，和 Hub 的 `is_sys` 同一口径）：要能打开；
/// 带不带前缀的配对会话、前缀不合规的、空名字都拒。
#[test]
fn roster_conv_accepts_net_prefix() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("mac");
    create_first_device(&dir, "mac", 1).unwrap();
    let longest = format!("sys/{}", "r".repeat(124));
    for good in [DEFAULT_ROSTER_CONV, "0123456789abcdef/sys/roster", "0123456789abcdef/sys/x", "sys/pairing", longest.as_str()] {
        let cfg = Config { roster_conv: good.into(), ..Config::default() };
        let s = TestSession::open_dir(&dir, cfg).unwrap_or_else(|e| panic!("{good}: {e}"));
        assert_eq!(s.roster_conv(), good);
        drop(s);
    }
    for bad in [
        "0123456789abcdef/sys/pair/x",
        "sys/pair/x",
        "0123456789abcdef/sys/",
        "0123456789abcdef/roster",
        "0123456789ABCDEF/sys/roster",
        "0123456789abcde/sys/roster",
        "x/sys/roster",
        "/sys/roster",
        "sys/pair",
        "0123456789abcdef/sys/pair",
        "sys//pair/x",
        "sys///",
        "0123456789abcdef/sys//roster",
        "sys/ro ster",
        "sys/roster\n",
        format!("sys/{}", "r".repeat(125)).as_str(),
    ] {
        let cfg = Config { roster_conv: bad.into(), ..Config::default() };
        assert!(matches!(TestSession::open_dir(&dir, cfg), Err(Error::BadRosterConv(_))), "{bad}");
    }
}

/// 已经初始化过的 Hub 不能再 init；第二个知道配对码的人发来不同创世的欢迎要告警（配对完成之后也一样）。
#[test]
fn init_once_and_second_welcome() {
    let mut net = Net::new();
    setup_first(&mut net, "mac", MAC_SUBS);
    let code = pair_new(&mut net, "mac", "vps", Kind::Node, &["n/vps/chat"]);
    let id2 = id("mac2");
    let g2 = Entry::genesis(&id2, &RecoveryKey::generate(), net.now_ms());
    net.open("mac2", id2, Some(new_state("mac2", Some(&g2))), Open::member(&[])).unwrap();
    assert_ne!(net.c("mac2").s.hub_roster_len(), Some(0), "名册会话不空，init 的前置检查要拦住");
    // 硬发也没用：已有的成员不认第二个创世
    net.publish("mac2", DEFAULT_ROSTER_CONV, g2.bytes());
    net.settle();
    assert!(net.c("mac").logged("e2e_roster_skip") >= 1);
    assert_eq!(net.c("vps").s.roster().unwrap().len(), 2, "已有成员的名册不变");
    // 配对完成之后同一个名册的欢迎（接受方重发的）：不告警
    let (g, h, mf) = (genesis(&mut net, "mac"), net.c("mac").head(), fpr(&mut net, "mac"));
    for _ in 0..=MAX_PAIR_ACKS_FOR_TEST {
        net.publish("mac", &pair_conv("vps"), &Welcome::new(&code, g, h, mf.0).to_bytes());
    }
    net.settle();
    assert_eq!((net.c("vps").s.second_welcomes(), net.c("vps").logged("e2e_welcome_flood")), (0, 0));
    // 用 vps 的配对码（知道 secret 的第三方）发另一个创世的欢迎
    let evil = id("evil");
    let eg = Entry::genesis(&evil, &RecoveryKey::generate(), net.now_ms());
    let w = Welcome::new(&code, eg.hash(), Head::default(), evil.fpr().0);
    net.publish("evil", &pair_conv("vps"), &w.to_bytes());
    net.settle();
    assert_eq!(net.c("vps").logged("e2e_second_welcome"), 1);
    assert_eq!(net.c("vps").s.second_welcomes(), 1);
    assert!(net.c("vps").s.caught_up(), "配对完成之后的告警不影响收发");
}

/// 失守的节点绕开自己的 seal 检查直接发：收件方按名册里的种类拦住。
#[test]
fn recv_authorization() {
    let (mut net, _) = setup();
    let head = net.c("vps").head();
    let to = [mem(&mut net, "mac", Kind::Device)];
    let seal = |net: &mut Net, conv: &str, class: Class, body: &str| {
        let c = ctr(net, "vps");
        nseal(net, "vps", conv, class, c, head, &to, body)
    };
    let b = seal(&mut net, "n/vps/chat", Class::Action, "node action");
    net.publish("vps", "n/vps/chat", &b);
    net.settle();
    assert_eq!(net.c("mac").rejected(RejectReason::NodeAction), 1);
    let b = seal(&mut net, "d/notes", Class::Data, "node in d/");
    net.publish("vps", "d/notes", &b);
    net.settle();
    assert_eq!(net.c("mac").rejected(RejectReason::Kind), 1);
    // 信封里写的会话和 Hub 帧不一致（Hub 把 n/vps/chat 的信封搬到 d/notes）
    let b = seal(&mut net, "n/vps/chat", Class::Data, "moved");
    net.publish("vps", "d/notes", &b);
    net.settle();
    assert_eq!(net.c("mac").rejected(RejectReason::ConvMismatch), 1);
    // 不在命名空间里的会话：信封和帧对得上也不收
    net.c("mac").subs.insert("chat".into());
    let b = seal(&mut net, "chat", Class::Data, "nowhere");
    net.publish("vps", "chat", &b);
    net.settle();
    assert_eq!(net.c("mac").rejected(RejectReason::Conv), 1);
    // 签名坏了
    let mut b = seal(&mut net, "n/vps/chat", Class::Data, "bad sig");
    let l = b.len();
    b[l - 1] ^= 1;
    net.publish("vps", "n/vps/chat", &b);
    net.settle();
    assert_eq!(net.c("mac").rejected(RejectReason::BadSig), 1);
    assert!(net.c("mac").got.is_empty(), "不该交付：{:?}", net.c("mac").bodies());
}

/// T 等的签名确认必须是新成员那把钥匙签的：伪造的确认不算。
#[test]
fn accept_needs_real_ack() {
    let (mut net, _) = setup();
    let phone = id("phone");
    let code = PairCode::new(&phone, Kind::Device, DEFAULT_CODE_TTL, net.now_ms()).unwrap();
    let t = net.c("mac").s.accept_start(&code, Kind::Device, AcceptBy::Me, false).unwrap();
    assert!(matches!(net.c("mac").s.accept_start(&code, Kind::Device, AcceptBy::Me, false), Err(Error::AlreadyPairing(_))));
    let j = net.run(Job::accept("mac", t));
    assert!(j.out.is_none(), "phone 不在线，等不到确认");
    assert!(net.c("mac").s.find("phone", false).is_ok(), "add(phone) 生效了");
    let (head, g) = (net.c("mac").head(), genesis(&mut net, "mac"));
    let mut forged = PairAck::create(&phone, g, head);
    let l = forged.len();
    forged[l - 64..].fill(0);
    net.publish("phone", &pair_conv("phone"), &forged);
    net.publish("phone", &pair_conv("phone"), &PairAck::create(&id("phone"), g, head));
    let j = net.run(j);
    assert!(j.out.is_none(), "伪造的确认不能让配对完成");
    assert_eq!(net.c("mac").logged("e2e_ack_skip"), 1);
    // 确认里的名册头比 add(phone) 早：不算
    let h0 = net.c("mac").s.roster().unwrap().head_at(0).unwrap();
    net.publish("phone", &pair_conv("phone"), &PairAck::create(&phone, g, h0));
    let j = net.run(j);
    assert!(j.out.is_none(), "名册头早于 add 的确认不算");
    net.publish("phone", &pair_conv("phone"), &PairAck::create(&phone, g, Head { n: head.n, h: [9; 32] }));
    let j = net.run(j);
    assert!(j.out.is_none(), "名册头分叉的确认不算");
    net.publish("phone", &pair_conv("phone"), &PairAck::create(&phone, g, head));
    let rec = net.run(j).ok().rec();
    assert_eq!((rec.member.cid.as_str(), rec.member.kind), ("phone", Kind::Device));
    assert!(matches!(net.c("mac").s.accept_poll(t), Err(Error::UnknownTask)), "结束了的 accept 不能再推");
}

/// web 只收 w/…：d/、n/ 的信封里没有它的密钥；它也不能发。
#[test]
fn web_only_gets_w() {
    let (mut net, _) = setup();
    let _ = pair_new(&mut net, "mac", "web", Kind::Web, &["w/inbox", "d/notes", "n/vps/chat"]);
    net.c("mac").subs.insert("w/inbox".into());
    net.send("mac", "w/inbox", Class::Data, "hello web").unwrap();
    net.send("mac", "d/notes", Class::Data, "secret note").unwrap();
    net.send("vps", "n/vps/chat", Class::Data, "node out").unwrap();
    net.settle();
    assert_eq!(net.c("web").bodies(), ["mac:data:hello web"]);
    assert_eq!(net.c("web").s.stats().not_for_me, 2);
    assert!(matches!(net.send("web", "w/inbox", Class::Data, "x"), Err(Error::Forbidden { kind: Kind::Web, .. })), "web 不能发");
    // 绕开 seal 硬发：收件方按名册里的种类拦住
    let head = net.c("web").head();
    let to = [mem(&mut net, "mac", Kind::Device)];
    let env = nseal(&mut net, "web", "w/inbox", Class::Data, 1, head, &to, "from web");
    net.publish("web", "w/inbox", &env);
    net.settle();
    assert_eq!(net.c("mac").rejected(RejectReason::Kind), 1);
}

/// 知道配对码的人抢先发了另一个名册的欢迎：
/// - 两个欢迎 N 都在 join 时看到：N 报配对码泄露、什么都不钉住；
/// - N 已经被拉走、回了确认，T 才 accept：T 从验签通过的确认里看出来，不把 N 加进名册、也不发欢迎。
#[test]
fn accept_detects_hijack() {
    for early in [false, true] {
        let (mut net, _) = setup();
        let pid = id("phone");
        let code = PairCode::new(&pid, Kind::Node, DEFAULT_CODE_TTL, net.now_ms()).unwrap();
        let (evil, eg, ea) = evil_roster(&mut net, "sys/roster-evil", pid.member(Kind::Node));
        let w = Welcome::new(&code, eg.hash(), next_head(&Head { n: 0, h: eg.hash() }, &ea), evil.fpr().0);
        let pc = pair_conv("phone");
        net.publish("evil", &pc, &w.to_bytes());
        let phone_open = Open::join(code.clone(), &[]).conv("sys/roster-evil");
        if !early {
            let t = net.c("mac").s.accept_start(&code, Kind::Node, AcceptBy::Me, false).unwrap();
            let a = net.run(Job::accept("mac", t));
            assert_eq!(net.hub.count(&pc, b"PAW1"), 2, "mac 的欢迎");
            net.open("phone", pid, None, phone_open).unwrap();
            let j = net.run(Job::join("phone"));
            assert!(matches!(j.err(), Some(Error::PairCodeLeaked(_))), "两个名册的欢迎都看到了，应该报配对码泄露");
            assert!(!net.c("phone").pinned(), "配对码泄露时什么都不该钉住");
            assert!(net.run(a).out.is_none(), "phone 没确认，accept 不该成功");
            assert!(matches!(net.c("mac").s.accept_cancel(t), Some(AcceptCancelled { entry_sent: true, welcome_sent: true })));
            continue;
        }
        net.open("phone", pid, None, phone_open).unwrap();
        let joined = net.run(Job::join("phone")).ok().joined();
        assert!(matches!(&joined.by, JoinedBy::Member { cid, .. } if cid == "evil"), "phone 被 evil 拉走");
        assert_eq!(net.hub.count(&pc, b"PAK1"), 1);
        let t = net.c("mac").s.accept_start(&code, Kind::Node, AcceptBy::Me, false).unwrap();
        assert!(matches!(net.run(Job::accept("mac", t)).err(), Some(Error::PairHijacked)));
        assert!(net.c("mac").s.find("phone", true).is_err(), "看出被抢之后不该再把它加进名册");
        assert_eq!(net.hub.count(&pc, b"PAW1"), 1, "看出被抢之后不该再发欢迎");
        assert_eq!(net.c("mac").logged("e2e_ack_foreign_genesis"), 1);
    }
}

/// 所有 device 都丢了：新机器拿恢复密钥自举，只认这把恢复密钥管的名册。
#[test]
fn bootstrap_with_recovery_key() {
    let (mut net, rk) = setup();
    let evil = id("evil");
    net.publish("evil", DEFAULT_ROSTER_CONV, Entry::genesis(&evil, &RecoveryKey::generate(), net.now_ms()).bytes());
    net.settle();
    assert!(net.c("mac").logged("e2e_roster_skip") >= 1, "mac 忽略塞进来的创世");
    let nid = id("mac-new");
    assert!(matches!(Client::open(&net.hub, clone_id(&nid), None, Open::member(&[]), net.clock()), Err(Error::NotPinned)));
    net.open("mac-new", nid, None, Open::bootstrap(clone_rk(&rk), &["d/notes"])).unwrap();
    assert!(matches!(net.c("mac-new").s.join_poll(), Err(Error::WrongMode(_))));
    let rec = net.run(Job::bootstrap("mac-new")).ok().rec();
    assert_eq!((rec.member.kind, rec.member.cid.as_str(), rec.added_by), (Kind::Device, "mac-new", AddedBy::Recovery(rk.rfpr())));
    assert_ne!(rec.added_at, 0);
    assert!(net.c("mac-new").pinned(), "自举后要钉住创世");
    assert!(net.c("mac").s.find("mac-new", false).is_ok());
    net.send("mac-new", "d/notes", Class::Data, "back").unwrap();
    net.settle();
    assert!(has(&net.c("mac").bodies(), "mac-new:data:back"));
    // 上次自举的 add 生效了、但没来得及钉住（等待超时 / 崩溃）：重跑不再追加，直接钉住
    {
        let c = net.c("mac-new");
        let mut st = crate::store::State::from_bytes(&c.store.get().unwrap()).unwrap();
        st.genesis = None;
        c.store.clone().save(&st.to_bytes()).unwrap();
    }
    let before = net.c("mac").head();
    net.reopen("mac-new", Open::bootstrap(clone_rk(&rk), &[])).unwrap();
    let rec2 = net.run(Job::bootstrap("mac-new")).ok().rec();
    assert_eq!(rec2.fpr, rec.fpr);
    assert_eq!(net.c("mac").head(), before, "重跑自举不该再追加");
    assert!(net.c("mac-new").pinned());
    // 拿一把不管任何名册的恢复密钥：找不到
    net.open("x", id("x"), None, Open::bootstrap(RecoveryKey::generate(), &[])).unwrap();
    assert!(matches!(net.run(Job::bootstrap("x")).err(), Some(Error::BootstrapRosters(0))));
}

/// 被偷的 device 加了一个 node、然后自吊销；恢复密钥照样能连带吊销它加的 node。
#[test]
fn cascade_revokes_node() {
    let (mut net, rk) = setup();
    let _ = pair_new(&mut net, "mac", "phone", Kind::Device, &[]);
    let _ = pair_new(&mut net, "phone", "box", Kind::Node, &[]);
    let pf = fpr(&mut net, "phone");
    net.append_ok("phone", |s| s.propose_revoke(pf));
    assert!(net.c("mac").s.find("phone", false).is_err(), "phone 应该不在册了");
    let target = net.c("mac").s.find("phone", true).unwrap();
    let (seen, preview) = net.c("mac").s.revoke_preview(&target.fpr).unwrap();
    assert_eq!(preview.iter().map(|r| r.member.cid.as_str()).collect::<Vec<_>>(), ["box"], "连带吊销前的预览");
    let p = net.c("mac").s.propose_recovery_revoke(&rk, target.fpr, true, Some(seen)).unwrap();
    net.publish("mac", DEFAULT_ROSTER_CONV, p.body());
    net.settle();
    assert!(matches!(net.c("mac").s.proposal_status(&p.hash()), ProposalStatus::Applied { .. }));
    assert_eq!(net.c("mac").s.revoked_by(&p.hash()).iter().map(|r| r.member.cid.as_str()).collect::<Vec<_>>(), ["box"]);
    assert!(net.c("mac").s.find("box", false).is_err(), "box 应该被连带吊销");
    assert_eq!(net.c("box").logged("e2e_self_revoked"), 1);
}

/// 在册 node 签一个「比本地新一点」（不离谱）的名册头：只有这条自己等着，device 不因此进入名册落后。
#[test]
fn node_cannot_stall_device() {
    let (mut net, _) = setup();
    let head = net.c("vps").head();
    let c = ctr(&mut net, "vps");
    let to = [mem(&mut net, "mac", Kind::Device), mem(&mut net, "vps", Kind::Node)];
    let env = nseal(&mut net, "vps", "n/vps/chat", Class::Data, c, Head { n: head.n + 1, h: [0; 32] }, &to, "x");
    net.publish("vps", "n/vps/chat", &env);
    let r0 = net.c("mac").retries;
    net.settle();
    net.round();
    assert!(net.c("mac").retries >= r0 + 2, "这条先等");
    net.send("mac", "d/notes", Class::Data, "y").expect("node 的名册头不该拖住 device");
    net.c("mac").clock.shift(ROSTER_WAIT + Duration::from_secs(1));
    net.settle();
    assert_eq!(net.c("mac").rejected(RejectReason::HeadAhead), 1, "等够了拒收");
}

/// device 声称的名册更新一直追不上（Hub 扣着）：超过 ROSTER_WAIT 告警、放弃等它，照常收发。
#[test]
fn roster_withheld_expires() {
    let (mut net, _) = setup();
    let head = net.c("mac").head();
    let c = ctr(&mut net, "mac");
    let to = [mem(&mut net, "vps", Kind::Node)];
    let env = nseal(&mut net, "mac", "n/vps/chat", Class::Data, c, Head { n: head.n + 1, h: [7; 32] }, &to, "withheld");
    net.publish("mac", "n/vps/chat", &env);
    net.settle();
    assert_eq!(net.c("vps").logged("e2e_roster_behind"), 1);
    assert!(matches!(net.send("vps", "n/vps/chat", Class::Data, "y"), Err(Error::RosterBehind)));
    net.c("vps").clock.shift(ROSTER_WAIT + Duration::from_secs(1));
    net.settle();
    assert!(net.c("vps").logged("e2e_roster_withheld") >= 1);
    assert_eq!(net.c("vps").rejected(RejectReason::HeadAhead), 1, "放弃等、拒收那条");
    net.send("vps", "n/vps/chat", Class::Data, "y").expect("放弃等之后照常发");
    // 同一个（已经放弃过的）名册头再来：不再让本地进入名册落后
    let c = ctr(&mut net, "mac");
    let env = nseal(&mut net, "mac", "n/vps/chat", Class::Data, c, Head { n: head.n + 1, h: [7; 32] }, &to, "again");
    net.publish("mac", "n/vps/chat", &env);
    net.settle();
    assert_eq!(net.c("vps").logged("e2e_roster_behind"), 1);
    net.send("vps", "n/vps/chat", Class::Data, "z").unwrap();
}

/// 在册 node 在自己的会话里签一个分叉的名册头：只拒收、告警，device 不冻结（只有 device 签的分叉证据才冻结）。
#[test]
fn node_fork_claim_does_not_freeze() {
    let (mut net, _) = setup();
    let c = ctr(&mut net, "vps");
    let to = [mem(&mut net, "mac", Kind::Device), mem(&mut net, "vps", Kind::Node)];
    let env = nseal(&mut net, "vps", "n/vps/chat", Class::Data, c, Head { n: 0, h: [1; 32] }, &to, "x");
    net.publish("vps", "n/vps/chat", &env);
    net.settle();
    let m = net.c("mac");
    assert_eq!(m.rejected(RejectReason::ForkClaim), 1);
    assert_eq!((m.logged("e2e_fork_claim"), m.logged("e2e_roster_fork")), (1, 0), "应只告警不冻结");
    net.send("mac", "d/notes", Class::Data, "y").expect("node 的分叉声明不该冻结 device");
}

/// 上一次 accept 等不到（N 当时不在线），之后 N 用那次的欢迎配好、回了确认，名册又动过：
/// 再 accept 一次（同一进程、或重启后）要认出这条确认，而不是一直等。
#[test]
fn accept_sees_earlier_confirm() {
    for restart in [false, true] {
        let (mut net, _) = setup();
        let pid = id("phone");
        let code = PairCode::new(&pid, Kind::Device, DEFAULT_CODE_TTL, net.now_ms()).unwrap();
        let t = net.c("mac").s.accept_start(&code, Kind::Device, AcceptBy::Me, false).unwrap();
        assert!(net.run(Job::accept("mac", t)).out.is_none(), "N 不在线，应等不到确认");
        assert_eq!(net.c("mac").s.accept_cancel(t), Some(AcceptCancelled { entry_sent: true, welcome_sent: true }));
        net.open("phone", pid, None, Open::join(code, &[])).unwrap();
        net.run(Job::join("phone")).ok();
        assert_eq!(net.hub.count(&pair_conv("phone"), b"PAK1"), 1);
        let vf = fpr(&mut net, "vps");
        net.append_ok("mac", |s| s.propose_revoke(vf)); // 名册又动了
        if restart {
            net.reopen("mac", Open::member(&[])).unwrap();
            net.settle();
        }
        let now = net.now_ms();
        let code2 = PairCode::new(net.c("phone").id(), Kind::Device, DEFAULT_CODE_TTL, now).unwrap();
        let t2 = net.c("mac").s.accept_start(&code2, Kind::Device, AcceptBy::Me, false).unwrap();
        let rec = net.run(Job::accept("mac", t2)).ok().rec();
        assert_eq!(rec.member.cid, "phone", "restart={restart}");
        assert_eq!(net.hub.count(&pair_conv("phone"), b"PAW1"), 1, "认出之前的确认，不再发欢迎");
    }
}

/// 本地记下的名册高水位那一条，Hub 后来给的是另一条（同一位置哈希不同）：冻结。
#[test]
fn high_water_fork() {
    let (mut net, _) = setup();
    assert_eq!(net.c("mac").s.high_water().map(|h| h.n), Some(1), "高水位应记到第 1 条");
    let g = genesis(&mut net, "mac");
    let first = net.hub.msgs(DEFAULT_ROSTER_CONV)[0].body.clone();
    let mut r = Roster::new(g);
    r.apply(&first).unwrap();
    let now = net.now_ms();
    let other = r.new_add(net.c("mac").id(), id("other").member(Kind::Node), now).unwrap();
    net.publish("hub", "sys/roster-fk", &first);
    net.publish("hub", "sys/roster-fk", other.bytes());
    net.reopen("mac", Open::member(&[]).conv("sys/roster-fk")).unwrap();
    net.settle();
    assert_eq!(net.c("mac").logged("e2e_roster_fork"), 1);
    assert!(matches!(net.send("mac", "d/notes", Class::Data, "x"), Err(Error::Frozen(_))));
}

/// 同时追加输了：别的 device 的条目先到 Hub，自己这条按生效时的名册不成立：马上知道是「输了」，不用等超时。
#[test]
fn append_lost_race() {
    let (mut net, _) = setup();
    let _ = pair_new(&mut net, "mac", "phone", Kind::Device, &[]);
    net.c("phone").stopped = true;
    let pid = clone_id(net.c("phone").id());
    let (w1, w2) = (id("web1"), id("web2"));
    let p = net.c("mac").s.propose_add_by_me(w1.member(Kind::Web)).unwrap();
    let now = net.now_ms();
    let rival = net.c("mac").s.roster().unwrap().new_add(&pid, w2.member(Kind::Web), now).unwrap();
    net.publish("phone", DEFAULT_ROSTER_CONV, rival.bytes()); // 对手的条目先进 Hub：同一位置、同一个 prev
    net.publish("mac", DEFAULT_ROSTER_CONV, p.body());
    net.settle();
    assert_eq!(net.c("mac").s.proposal_status(&p.hash()), ProposalStatus::LostRace);
    assert!(net.c("mac").s.find("web2", false).is_ok(), "对手的条目应生效");
    // 按当前状态就不成立的条目根本发不出去
    let vf = fpr(&mut net, "vps");
    net.append_ok("mac", |s| s.propose_revoke(vf));
    assert!(matches!(net.c("mac").s.propose_revoke(vf), Err(Error::Roster(RosterError::Rule(_)))));
}

/// join 试每个创世相同的欢迎：知道配对码的人抢先发一个名册头「比本地新一点」的欢迎，接受方的真欢迎照样能完成配对。
#[test]
fn join_tries_every_welcome() {
    let (mut net, _) = setup();
    let pid = id("phone");
    let code = PairCode::new(&pid, Kind::Node, DEFAULT_CODE_TTL, net.now_ms()).unwrap();
    let (g, l) = (genesis(&mut net, "mac"), net.c("mac").s.roster().unwrap().len());
    let mf = fpr(&mut net, "mac");
    net.publish("evil", &pair_conv("phone"), &Welcome::new(&code, g, Head { n: l + 1, h: [7; 32] }, mf.0).to_bytes());
    net.open("phone", pid, None, Open::join(code.clone(), &[])).unwrap();
    let t = net.c("mac").s.accept_start(&code, Kind::Node, AcceptBy::Me, false).unwrap();
    let mut jobs = [Job::join("phone"), Job::accept("mac", t)];
    net.drive(&mut jobs);
    let [j, a] = jobs;
    j.ok();
    a.ok();
}

/// 名册追上之后核对不过的欢迎（名册头分叉）、或者欢迎多得不正常，都是配对码泄露的迹象：报泄露，什么都不钉。
#[test]
fn join_bad_welcomes() {
    for (n, forked) in [(1, true), (MAX_PAIR_ACKS_FOR_TEST + 1, false)] {
        let (mut net, _) = setup();
        let pid = id("phone");
        let code = PairCode::new(&pid, Kind::Node, DEFAULT_CODE_TTL, net.now_ms()).unwrap();
        let (g, l) = (genesis(&mut net, "mac"), net.c("mac").s.roster().unwrap().len());
        let mf = fpr(&mut net, "mac");
        let head = if forked { Head { n: 0, h: [1; 32] } } else { Head { n: l + 1, h: [2; 32] } };
        for _ in 0..n {
            net.publish("evil", &pair_conv("phone"), &Welcome::new(&code, g, head, mf.0).to_bytes());
        }
        net.open("phone", pid, None, Open::join(code, &[])).unwrap();
        assert!(matches!(net.run(Job::join("phone")).err(), Some(Error::PairCodeLeaked(_))), "forked={forked}");
        assert!(!net.c("phone").pinned(), "不该钉住");
        let name = if forked { "e2e_welcome_bad" } else { "e2e_welcome_flood" };
        assert_eq!(net.c("phone").logged(name), 1);
    }
}

const MAX_PAIR_ACKS_FOR_TEST: usize = 8;

/// 已认证的 node 声称的名册头比本地新（它先看到了新名册条目）：不进入「名册落后」，这条按自己的计时等，
/// 等够之前多重试几轮也不丢，名册条目到了就交付。
#[test]
fn known_signer_waits_for_roster() {
    let (mut net, _) = setup();
    let head = net.c("mac").head();
    let now = net.now_ms();
    let e = {
        let m = net.c("mac");
        m.s.roster().unwrap().new_add(m.s.identity(), id("web").member(Kind::Web), now).unwrap()
    };
    let c = ctr(&mut net, "vps");
    let to = [mem(&mut net, "mac", Kind::Device)];
    let env = nseal(&mut net, "vps", "n/vps/chat", Class::Data, c, next_head(&head, &e), &to, "node ahead");
    let r0 = net.c("mac").retries;
    net.publish("vps", "n/vps/chat", &env);
    net.settle();
    net.round();
    net.round();
    assert!(net.c("mac").retries >= r0 + 3, "等了三轮");
    assert_eq!(net.c("mac").logged("e2e_roster_behind"), 0, "node 声称的名册头不该让 device 进入名册落后");
    net.c("mac").clock.shift(ROSTER_WAIT - Duration::from_secs(5));
    net.settle();
    net.publish("mac", DEFAULT_ROSTER_CONV, e.bytes());
    net.settle();
    assert!(has(&net.c("mac").bodies(), "node ahead"), "名册条目到了就交付");
}

/// 钥匙已经由别的成员加进名册（比如被偷的 device 抄了配对码里的公钥抢先加的）：accept 不悄悄沿用，报 AddedByOther；
/// 人确认是自己的设备加的，才用 allow_other 只重发欢迎（by 写当初加它的那个）。
#[test]
fn accept_added_by_other() {
    let (mut net, _) = setup();
    let _ = pair_new(&mut net, "mac", "phone", Kind::Device, &[]);
    let bid = id("box");
    let code = PairCode::new(&bid, Kind::Node, DEFAULT_CODE_TTL, net.now_ms()).unwrap();
    let m = code.member.clone();
    net.append_ok("phone", |s| s.propose_add_by_me(m));
    assert!(net.c("mac").s.find("box", false).is_ok());
    let t = net.c("mac").s.accept_start(&code, Kind::Node, AcceptBy::Me, false).unwrap();
    match net.run(Job::accept("mac", t)).err() {
        Some(Error::AddedByOther { adder, .. }) => assert!(adder.starts_with("phone"), "{adder}"),
        other => panic!("别人加的钥匙不能悄悄沿用：{other:?}"),
    }
    // 种类和名册里的不一样
    let t = net.c("mac").s.accept_start(&code, Kind::Device, AcceptBy::Me, true).unwrap();
    assert!(matches!(net.run(Job::accept("mac", t)).err(), Some(Error::KeyMismatch { kind: Kind::Node, .. })));
    net.open("box", bid, None, Open::join(code.clone(), &[])).unwrap();
    let t = net.c("mac").s.accept_start(&code, Kind::Node, AcceptBy::Me, true).unwrap();
    let mut jobs = [Job::join("box"), Job::accept("mac", t)];
    net.drive(&mut jobs);
    let [j, a] = jobs;
    let joined = j.ok().joined();
    let rec = a.ok().rec();
    let pf = fpr(&mut net, "phone");
    assert_eq!(rec.added_by, AddedBy::Member(pf), "by 应是当初加它的 phone");
    assert!(matches!(joined.by, JoinedBy::Member { fpr, .. } if fpr == pf));
    assert_eq!(net.c("mac").logged("e2e_rewelcome"), 1);
    // 创世成员的钥匙：没有签 add 的一方，不能配对
    let now = net.now_ms();
    let mac_code = PairCode::new(net.c("mac").id(), Kind::Device, DEFAULT_CODE_TTL, now).unwrap();
    let t = net.c("phone").s.accept_start(&mac_code, Kind::Device, AcceptBy::Me, true).unwrap();
    assert!(matches!(net.run(Job::accept("phone", t)).err(), Some(Error::GenesisMember)));
    // 吊销过的钥匙
    let bf = fpr(&mut net, "box");
    net.append_ok("mac", |s| s.propose_revoke(bf));
    let t = net.c("mac").s.accept_start(&code, Kind::Node, AcceptBy::Me, true).unwrap();
    assert!(matches!(net.run(Job::accept("mac", t)).err(), Some(Error::KeyRevoked(_))));
}

// —— 安全问题的回归测试 ——

/// 在册 node 签一个带「分叉」名册头的信封，投到它根本无权发的 d/notes：先查权限，device 不冻结。
#[test]
fn node_cannot_freeze_device_in_unauthorized_conv() {
    let (mut net, _) = setup();
    let c = ctr(&mut net, "vps");
    let to = [mem(&mut net, "mac", Kind::Device)];
    let env = nseal(&mut net, "vps", "d/notes", Class::Data, c, Head { n: 0, h: [1; 32] }, &to, "x");
    net.publish("vps", "d/notes", &env);
    net.settle();
    assert_eq!(net.c("mac").rejected(RejectReason::Kind), 1);
    assert_eq!(net.c("mac").logged("e2e_roster_fork"), 0);
    net.send("mac", "d/notes", Class::Data, "y").expect("node 在无权发的会话里不能冻结 device");
}

/// 在册 node 在自己的会话里签一个名册头序号很大的信封：离谱，直接拒；device 不会永远「名册落后」。
#[test]
fn node_cannot_wedge_device_with_future_head() {
    let (mut net, _) = setup();
    let c = ctr(&mut net, "vps");
    let to = [mem(&mut net, "mac", Kind::Device), mem(&mut net, "vps", Kind::Node)];
    let env = nseal(&mut net, "vps", "n/vps/chat", Class::Data, c, Head { n: u32::MAX - 1, h: [0; 32] }, &to, "x");
    net.publish("vps", "n/vps/chat", &env);
    net.settle();
    net.c("mac").clock.shift(Duration::from_secs(3600));
    net.settle();
    net.send("mac", "d/notes", Class::Data, "y").expect("node 用一个假的未来名册头让 device 永久落后");
    assert_eq!(net.c("mac").rejected(RejectReason::HeadBogus), 1);
}

/// 名册头序号 = u32::MAX：不溢出、不卡住会话。
#[test]
fn head_n_max_does_not_wedge_conv() {
    let (mut net, _) = setup();
    let c = ctr(&mut net, "vps");
    let to = [mem(&mut net, "mac", Kind::Device), mem(&mut net, "vps", Kind::Node)];
    let env = nseal(&mut net, "vps", "n/vps/chat", Class::Data, c, Head { n: u32::MAX, h: [0; 32] }, &to, "poison");
    net.publish("vps", "n/vps/chat", &env);
    net.settle();
    net.send("vps", "n/vps/chat", Class::Data, "after").unwrap();
    net.settle();
    assert!(has(&net.c("mac").bodies(), "after"), "n/vps/chat 被一条 n=u32::MAX 的信封卡住");
    // device 签的也一样（device 签的超前名册头会让本地进入名册落后：离谱的先拒，不进入）
    let c = ctr(&mut net, "mac");
    let to = [mem(&mut net, "vps", Kind::Node)];
    let env = nseal(&mut net, "mac", "n/vps/chat", Class::Data, c, Head { n: u32::MAX, h: [0; 32] }, &to, "poison2");
    net.publish("mac", "n/vps/chat", &env);
    net.settle();
    assert!(net.c("vps").s.caught_up());
    assert_eq!(net.c("vps").logged("e2e_roster_behind"), 0);
}

/// 会话里的第一条动作被 Hub 扣下：第二条（prev_ctr ≠ 0）在执行方被当成断链拒掉。
#[test]
fn first_action_drop_detected() {
    let (mut net, _) = setup();
    let x = ctr(&mut net, "mac");
    net.c("mac").s.set_sent_ctr_for_test("n/vps/chat".into(), x);
    net.send("mac", "n/vps/chat", Class::Action, "second").unwrap();
    net.settle();
    assert_eq!(net.c("vps").rejected(RejectReason::ActionGap), 1, "第一条被扣、第二条照样执行：{:?}", net.c("vps").bodies());
}

/// 上一次 accept 已把 N 加进名册，但 N 没收到欢迎。N 沿用身份、换新配对码重试：T 不再追加，只重发欢迎。
#[test]
fn join_retry_after_add() {
    let (mut net, _) = setup();
    let pid = id("phone");
    let code1 = PairCode::new(&pid, Kind::Device, DEFAULT_CODE_TTL, net.now_ms()).unwrap();
    let t = net.c("mac").s.accept_start(&code1, Kind::Device, AcceptBy::Me, false).unwrap();
    assert!(net.run(Job::accept("mac", t)).out.is_none(), "N 不在线，应等不到确认");
    net.c("mac").s.accept_cancel(t);
    let code2 = PairCode::new(&pid, Kind::Device, DEFAULT_CODE_TTL, net.now_ms()).unwrap();
    net.open("phone", pid, None, Open::join(code2.clone(), &[])).unwrap();
    let before = net.c("mac").head();
    let t = net.c("mac").s.accept_start(&code2, Kind::Device, AcceptBy::Me, false).unwrap();
    let mut jobs = [Job::join("phone"), Job::accept("mac", t)];
    net.drive(&mut jobs);
    let [j, a] = jobs;
    j.ok();
    a.ok();
    assert_eq!(net.c("mac").head(), before, "不再追加");
}

// —— 小偷抢跑、陌生签名者的等待额度、重启回滚、假确认灌水 ——

/// 被偷的 device 不停地往名册追加合法条目（本地预先串好链），恢复密钥的吊销照样生效（优先权）。
#[test]
fn thief_cannot_outrace_recovery_revoke() {
    let (mut net, rk) = setup();
    let _ = pair_new(&mut net, "mac", "phone", Kind::Device, &[]);
    let thief = clone_id(net.c("phone").id());
    net.c("phone").stopped = true;
    let mut tr = Roster::new(genesis(&mut net, "mac"));
    for m in net.hub.msgs(DEFAULT_ROSTER_CONV) {
        let _ = tr.apply(&m.body);
    }
    let mut pending: Option<Identity> = None;
    let mut i = 0;
    let mut thief_step = |net: &mut Net, tr: &mut Roster| {
        let e = match pending.take() {
            None => {
                let w = id(&format!("w{i}"));
                i += 1;
                let e = tr.new_add(&thief, w.member(Kind::Web), net.now_ms()).unwrap();
                pending = Some(w);
                e
            }
            Some(w) => tr.new_revoke(&thief, w.fpr(), false, net.now_ms()).unwrap(),
        };
        tr.apply(e.bytes()).unwrap();
        net.publish("phone", DEFAULT_ROSTER_CONV, e.bytes());
    };
    for _ in 0..4 {
        thief_step(&mut net, &mut tr);
    }
    net.settle();
    let target = net.c("mac").s.find("phone", false).unwrap().fpr;
    let p = net.c("mac").s.propose_recovery_revoke(&rk, target, true, None).unwrap();
    for _ in 0..6 {
        thief_step(&mut net, &mut tr); // mac 的条目进 Hub 之前，小偷又追加了 6 条
    }
    net.publish("mac", DEFAULT_ROSTER_CONV, p.body());
    net.settle();
    assert!(
        matches!(net.c("mac").s.proposal_status(&p.hash()), ProposalStatus::Applied { .. }),
        "被偷的 device 连续抢先追加，恢复密钥吊销失败"
    );
    assert!(net.c("mac").s.find("phone", true).unwrap().is_revoked());
    let len = net.c("mac").s.roster().unwrap().len();
    thief_step(&mut net, &mut tr);
    net.settle();
    assert_eq!(net.c("mac").s.roster().unwrap().len(), len, "吊销之后小偷签的条目不再生效");
}

/// 陌生签名者 + 「比本地新一点」的名册头：所有这样的消息共用一份等待额度，塞多少条也只卡一个 ROSTER_WAIT。
#[test]
fn unknown_signer_junk_shares_one_wait() {
    let (mut net, _) = setup();
    let head = net.c("mac").head();
    for i in 0..3 {
        let x = id(&format!("x{i}"));
        let env =
            raw_seal(&x, "d/notes", Class::Data, 1, net.now_ms(), Head { n: head.n + 1, h: [0; 32] }, &[x.member(Kind::Node)], "junk");
        net.publish("vps", "d/notes", &env);
    }
    let r0 = net.c("mac").retries;
    net.settle();
    assert!(net.c("mac").retries > r0, "第一条垃圾开始等");
    net.send("mac", "d/notes", Class::Data, "legit").unwrap();
    net.c("mac").clock.shift(ROSTER_WAIT + Duration::from_secs(1));
    net.settle();
    assert!(has(&net.c("mac").bodies(), "legit"), "d/notes 被未认证垃圾卡住");
    assert_eq!(net.c("mac").rejected(RejectReason::UnknownSigner), 3);
    // 卡住期间（名册没长）新的陌生签名者直接拒，不再等
    let x = id("x9");
    let env = raw_seal(&x, "d/notes", Class::Data, 1, net.now_ms(), Head { n: head.n + 2, h: [0; 32] }, &[x.member(Kind::Node)], "junk");
    net.publish("vps", "d/notes", &env);
    let r1 = net.c("mac").retries;
    net.settle();
    assert_eq!((net.c("mac").retries, net.c("mac").rejected(RejectReason::UnknownSigner)), (r1, 4));
}

/// 成员重启后从第 0 条重建名册：失守的 Hub 只给它看吊销之前的那段名册，本地高水位发现回滚，不收不发。
#[test]
fn restart_rollback_detected() {
    let (mut net, _) = setup();
    let _ = pair_new(&mut net, "mac", "web", Kind::Web, &["w/inbox"]);
    let before: Vec<Vec<u8>> = net.hub.msgs(DEFAULT_ROSTER_CONV).iter().map(|m| m.body.clone()).collect();
    let wf = fpr(&mut net, "web");
    net.append_ok("mac", |s| s.propose_revoke(wf));
    for b in &before {
        net.publish("hub", "sys/roster-rb", b);
    }
    net.reopen("mac", Open::member(&["w/inbox"]).conv("sys/roster-rb")).unwrap();
    net.settle();
    assert_eq!(net.c("mac").logged("e2e_roster_rollback"), 1, "发现名册被回滚");
    assert_eq!(net.c("mac").last_event("e2e_roster_rollback"), Some(Event::RosterRollback { have: 3, high: 4 }));
    assert!(matches!(net.send("mac", "w/inbox", Class::Data, "after revoke"), Err(Error::RosterBehind)), "已吊销的 web 不能又成了收件人");
}

/// 知道配对码的人先往配对会话塞 8 条签名不对的确认、再抢先发欢迎：确认当场验签，挤不掉 N 回的真确认，T 照样看出被抢。
#[test]
fn early_ack_flood_cannot_hide_hijack() {
    let (mut net, _) = setup();
    let pid = id("phone");
    let code = PairCode::new(&pid, Kind::Node, DEFAULT_CODE_TTL, net.now_ms()).unwrap();
    let (evil, eg, ea) = evil_roster(&mut net, "sys/roster-evil", pid.member(Kind::Node));
    let pc = pair_conv("phone");
    let mut junk = PairAck::create(&pid, eg.hash(), Head::default());
    let l = junk.len();
    junk[l - 64..].fill(0);
    for _ in 0..MAX_PAIR_ACKS_FOR_TEST {
        net.publish("evil", &pc, &junk);
    }
    let w = Welcome::new(&code, eg.hash(), next_head(&Head { n: 0, h: eg.hash() }, &ea), evil.fpr().0);
    net.publish("evil", &pc, &w.to_bytes());
    net.open("phone", pid, None, Open::join(code.clone(), &[]).conv("sys/roster-evil")).unwrap();
    let joined = net.run(Job::join("phone")).ok().joined();
    assert!(matches!(&joined.by, JoinedBy::Member { cid, .. } if cid == "evil"));
    assert_eq!(net.hub.count(&pc, b"PAK1"), MAX_PAIR_ACKS_FOR_TEST + 1);
    net.c("phone").stopped = true;
    let t = net.c("mac").s.accept_start(&code, Kind::Node, AcceptBy::Me, false).unwrap();
    assert!(matches!(net.run(Job::accept("mac", t)).err(), Some(Error::PairHijacked)), "垃圾确认挤掉了真确认");
}

// —— 累积哈希挡合并的分叉、等满以后的等待额度、编造的欢迎 ——

/// 端到端：失守的 Hub 让 mac 重启后看到「第 3 条换成小偷那条」的名册：累积哈希让高水位对不上，冻结。
#[test]
fn merged_fork_cannot_resurrect_revoked_node() {
    let (mut net, rk) = setup();
    let _ = pair_new(&mut net, "mac", "phone", Kind::Device, &[]);
    let thief = clone_id(net.c("phone").id());
    net.c("phone").stopped = true;
    let prefix: Vec<Vec<u8>> = net.hub.msgs(DEFAULT_ROSTER_CONV).iter().map(|m| m.body.clone()).collect();
    assert_eq!(prefix.len(), 3);
    let mut base = Roster::new(genesis(&mut net, "mac"));
    for b in &prefix {
        base.apply(b).unwrap();
    }
    let rec = base.new_revoke(&rk, thief.fpr(), true, net.now_ms()).unwrap(); // Hub 扣着
    let y = base.new_add(&thief, id("w").member(Kind::Web), net.now_ms()).unwrap(); // 小偷在第 3 条签的另一条
    let vf = fpr(&mut net, "vps");
    net.append_ok("mac", |s| s.propose_revoke(vf)); // 真名册第 3 条：吊销 vps
    net.publish("hub", DEFAULT_ROSTER_CONV, rec.bytes()); // 真名册第 4 条
    net.settle();
    assert!(net.c("mac").s.roster().unwrap().contains(&rec.hash()).is_some());
    assert_eq!(net.c("mac").s.high_water().map(|h| h.n), Some(4));
    for b in prefix.iter().map(|b| &b[..]).chain([y.bytes(), rec.bytes()]) {
        net.publish("hub", "sys/roster-mg", b);
    }
    net.reopen("mac", Open::member(&["n/vps/chat"]).conv("sys/roster-mg")).unwrap();
    net.settle();
    assert_eq!(net.c("mac").logged("e2e_roster_fork"), 1, "合并的分叉骗过了高水位");
    assert!(matches!(net.send("mac", "n/vps/chat", Class::Data, "after revoke"), Err(Error::Frozen(_))));
}

/// 共用等待额度「等满过」之后，已认证的 device 的信封比它依赖的名册条目早到一步：照样等，不丢。
#[test]
fn stuck_budget_does_not_drop_legit_message() {
    let (mut net, _) = setup();
    let _ = pair_new(&mut net, "mac", "phone", Kind::Device, &[]);
    net.c("mac").stopped = true;
    let mut s = manual(&mut net, "mac", &["d/notes"]);
    feed_all(&mut s, net.hub.msgs(DEFAULT_ROSTER_CONV));
    assert!(s.s.caught_up(), "应已追上");
    let l = s.s.roster().unwrap().len();
    // 1. 垃圾：陌生签名者，名册头声称第 l 条（比本地新一条，不离谱）
    let x = id("x");
    let junk = raw_seal(&x, "d/notes", Class::Data, 1, net.now_ms(), Head { n: l, h: [0; 32] }, &[x.member(Kind::Node)], "junk");
    let jm = Stored { conv: "d/notes".into(), seq: 1, cseq: 1, from: "vps".into(), body: junk };
    assert_eq!(s.s.handle(&jm.incoming()), Handled::Retry, "垃圾先等");
    s.clock.shift(ROSTER_WAIT + Duration::from_secs(1));
    assert_eq!(s.s.handle(&jm.incoming()), Handled::Consumed, "等满拒收");
    // 2. 合法：phone 吊销 vps（名册第 l 条），紧接着在 d/notes 发一条
    let vf = fpr(&mut net, "vps");
    net.append_ok("phone", |s| s.propose_revoke(vf));
    net.send("phone", "d/notes", Class::Data, "legit").unwrap();
    // 3. d/notes 先于名册会话
    let (dm, rm) = (net.hub.last("d/notes"), net.hub.last(DEFAULT_ROSTER_CONV));
    let first = s.s.handle(&dm.incoming());
    assert_eq!(s.s.handle(&rm.incoming()), Handled::Consumed);
    let got = if first == Handled::Retry { s.s.handle(&dm.incoming()) } else { first };
    assert!(matches!(&got, Handled::Deliver(m) if m.body == b"legit"), "合法 device 的消息只因为早到一步就被拒收：{got:?}");
}

/// 知道配对码的人抢先发一个「创世和真名册一样、名册头编得很大」的欢迎：卡不住真欢迎。
#[test]
fn leaked_code_same_genesis_cannot_wedge_join() {
    let (mut net, _) = setup();
    let pid = id("phone");
    let code = PairCode::new(&pid, Kind::Node, DEFAULT_CODE_TTL, net.now_ms()).unwrap();
    let (g, mf) = (genesis(&mut net, "mac"), fpr(&mut net, "mac"));
    net.publish("evil", &pair_conv("phone"), &Welcome::new(&code, g, Head { n: 1 << 20, h: [0; 32] }, mf.0).to_bytes());
    net.open("phone", pid, None, Open::join(code.clone(), &[])).unwrap();
    let t = net.c("mac").s.accept_start(&code, Kind::Node, AcceptBy::Me, false).unwrap();
    let mut jobs = [Job::join("phone"), Job::accept("mac", t)];
    net.drive(&mut jobs);
    let [j, a] = jobs;
    j.ok();
    a.ok();
}

// —— 按会话分开的计时器、配对和自举的边界、v2.2 旧格式冻结 ——

/// node 在自己的会话里先把第 L 号的计时器「预先走完」，不影响 device 在 d/… 里声称同一个序号的消息。
#[test]
fn node_aged_timer_does_not_drop_device_message() {
    let (mut net, _) = setup();
    let _ = pair_new(&mut net, "mac", "phone", Kind::Device, &[]);
    net.c("mac").stopped = true;
    let mut s = manual(&mut net, "mac", &["d/notes", "n/vps/chat"]);
    feed_all(&mut s, net.hub.msgs(DEFAULT_ROSTER_CONV));
    assert!(s.s.caught_up());
    let l = s.s.roster().unwrap().len();
    // 1. 在册 node 在自己的会话里发一条声称第 l 条的信封（权限对、签名对，走「已认证签名者等名册」）
    let c = ctr(&mut net, "vps");
    let env = nseal(&mut net, "vps", "n/vps/chat", Class::Data, c, Head { n: l, h: [9; 32] }, &[s.id().member(Kind::Device)], "node");
    let nm = Stored { conv: "n/vps/chat".into(), seq: 1, cseq: 1, from: "vps".into(), body: env };
    assert_eq!(s.s.handle(&nm.incoming()), Handled::Retry, "node 的信封先等");
    // 2. 两分钟后
    s.clock.shift(ROSTER_WAIT + Duration::from_secs(1));
    // 3. phone 追加名册第 l 条，紧接着在 d/notes 发一条；信封比名册条目早到一步
    let w = id("w");
    net.append_ok("phone", |s| s.propose_add_by_me(w.member(Kind::Web)));
    net.send("phone", "d/notes", Class::Data, "legit").unwrap();
    let (dm, rm) = (net.hub.last("d/notes"), net.hub.last(DEFAULT_ROSTER_CONV));
    let first = s.s.handle(&dm.incoming());
    assert_eq!(s.s.handle(&rm.incoming()), Handled::Consumed);
    let got = if first == Handled::Retry { s.s.handle(&dm.incoming()) } else { first };
    assert!(matches!(&got, Handled::Deliver(m) if m.body == b"legit"), "device 的合法消息被 node 预先走完的计时器拒收：{got:?}");
}

/// N 连上 Hub 之后名册正常地长了 40 条：接受方的真欢迎不能被当成编造的。
#[test]
fn join_ok_after_roster_grows() {
    let (mut net, _) = setup();
    let pid = id("phone");
    let code = PairCode::new(&pid, Kind::Node, DEFAULT_CODE_TTL, net.now_ms()).unwrap();
    net.open("phone", pid, None, Open::join(code.clone(), &[])).unwrap();
    for i in 0..40 {
        let w = id(&format!("w{i}"));
        net.append_ok("mac", |s| s.propose_add_by_me(w.member(Kind::Web)));
    }
    let t = net.c("mac").s.accept_start(&code, Kind::Node, AcceptBy::Me, false).unwrap();
    let mut jobs = [Job::join("phone"), Job::accept("mac", t)];
    net.drive(&mut jobs);
    let [j, a] = jobs;
    j.ok();
    a.ok();
}

/// 自举发出的 add 被 Hub 扣下，公钥被人抄去用被偷的 phone 抢先加了：重跑自举不能悄悄钉住（它挂在 phone 名下）。
#[test]
fn bootstrap_rejects_key_added_by_thief() {
    let (mut net, rk) = setup();
    let _ = pair_new(&mut net, "mac", "phone", Kind::Device, &[]);
    let g = genesis(&mut net, "mac");
    net.c("mac").stopped = true; // 所有 device 都丢了
    let nid = id("mac-new");
    let mut base = Roster::new(g);
    for m in net.hub.msgs(DEFAULT_ROSTER_CONV) {
        let _ = base.apply(&m.body);
    }
    let first = base.new_add(&rk, nid.member(Kind::Device), net.now_ms()).unwrap(); // 第一次自举发出的（Hub 扣着）
    let m = nid.member(Kind::Device);
    net.append_ok("phone", |s| s.propose_add_by_me(m)); // 小偷用 phone 抢先加同一把钥匙
    net.publish("hub", DEFAULT_ROSTER_CONV, first.bytes()); // Hub 再放出恢复密钥那条：作废
    net.settle();
    assert!(net.c("phone").s.roster().unwrap().is_dead(&first.hash()));
    net.open("mac-new", nid, None, Open::bootstrap(clone_rk(&rk), &["d/notes"])).unwrap();
    match net.run(Job::bootstrap("mac-new")).err() {
        Some(Error::BootstrapAddedByMember(by)) => assert!(by.starts_with("phone"), "{by}"),
        other => panic!("重跑自举不能钉住被偷的 phone 加的钥匙：{other:?}"),
    }
    assert!(!net.c("mac-new").pinned());
}

/// v2.2 格式的名册（prev 是上一条的条目哈希）：签名对的第 2 条报格式不对，冻结、告警，不静默回到吊销之前。
#[test]
fn v22_roster_freezes() {
    let mut net = Net::new();
    let (mac, vps) = (id("mac"), id("vps"));
    let g = Entry::genesis(&mac, &RecoveryKey::generate(), net.now_ms());
    let add = Entry::build(1, g.hash(), 1, EntryBody::Add { member: vps.member(Kind::Node) }, mac.fpr().0, &[&mac]).unwrap();
    let rev = Entry::build(2, add.hash(), 1, EntryBody::Revoke { target: vps.fpr(), flags: 0 }, mac.fpr().0, &[&mac]).unwrap();
    for e in [&g, &add, &rev] {
        net.publish("mac", DEFAULT_ROSTER_CONV, e.bytes());
    }
    net.open("mac", mac, Some(new_state("mac", Some(&g))), Open::member(&["n/vps/chat"])).unwrap();
    net.settle();
    let c = net.c("mac");
    assert_eq!(c.logged("e2e_roster_old_format"), 1);
    assert!(c.s.frozen().is_some() && !c.s.caught_up());
    assert!(matches!(net.send("mac", "n/vps/chat", Class::Data, "x"), Err(Error::Frozen(_))));
}

/// signer 签的一条 v2.2 格式的条目：要接的序号是 who 本地名册的长度，prev 是最后生效那一条的条目哈希（不是累积哈希）。
fn old_format_entry(net: &mut Net, who: &str, signer: &Identity) -> Entry {
    let r = net.c(who).s.roster().unwrap();
    let n = r.len();
    let last = net
        .hub
        .msgs(DEFAULT_ROSTER_CONV)
        .iter()
        .filter_map(|m| Entry::parse(&m.body).ok())
        .find(|e| r.contains(&e.hash()) == Some(n - 1))
        .expect("最后生效的那一条在 Hub 上");
    Entry::build(n, last.hash(), net.now_ms(), EntryBody::Add { member: id("junk").member(Kind::Node) }, signer.fpr().0, &[signer]).unwrap()
}

/// 回归：被偷的 device 签一条 v2.2 格式的条目，
/// 用户用恢复密钥吊销它（连带）。每次启动都从第 1 条重放名册：重放到小偷那条时它还在册、签名有效，又冻结一次；
/// 接着重放到吊销，名册越过那一条，解除。修之前每次启动都冻结、seal 报 Frozen，恢复密钥救不回来。
#[test]
fn old_format_entry_does_not_freeze_forever() {
    let mut net = Net::new();
    let (dev, thief) = (id("mac"), id("thief"));
    let rk = RecoveryKey::generate();
    let t0 = net.now_ms();
    let g0 = Entry::genesis(&dev, &rk, t0);
    let mut r = Roster::new(g0.hash());
    r.apply(g0.bytes()).unwrap();
    let add = r.new_add(&dev, thief.member(Kind::Device), t0).unwrap();
    r.apply(add.bytes()).unwrap();
    // 小偷（在册 device）签一条 prev = 上一条「条目哈希」的 add：v2.2 的格式
    let e = Entry::build(2, add.hash(), t0, EntryBody::Add { member: id("junk").member(Kind::Node) }, thief.fpr().0, &[&thief]).unwrap();
    assert_eq!(r.apply(e.bytes()).unwrap_err(), RosterError::OldFormat);
    // 用户发现后用恢复密钥吊销小偷（连带）：这一条正常生效
    let rev = r.new_revoke(&rk, thief.fpr(), true, t0).unwrap();
    r.apply(rev.bytes()).unwrap();
    for (from, b) in [("mac", &g0), ("mac", &add), ("thief", &e), ("mac", &rev)] {
        net.publish(from, DEFAULT_ROSTER_CONV, b.bytes());
    }
    net.open("mac", dev, Some(new_state("mac", Some(&g0))), Open::member(&["d/x"])).unwrap();
    for round in 0..2usize {
        if round > 0 {
            net.reopen("mac", Open::member(&["d/x"])).unwrap();
        }
        net.settle();
        let c = net.c("mac");
        assert!(c.s.roster().unwrap().lookup(&thief.fpr()).unwrap().is_revoked(), "吊销生效了");
        assert_eq!(c.s.frozen(), None, "第 {round} 次启动：名册越过了小偷那条，不该冻结");
        assert!(c.s.caught_up());
        assert_eq!(c.logged("e2e_roster_old_format"), 0, "启动重放前已解除的历史旧格式不再重复打冻结告警");
        assert_eq!(c.logged("e2e_roster_old_format_cleared"), 0);
        assert_eq!(c.logged("e2e_roster_old_format_resolved"), round + 1, "每次启动重放合并成一条已解决记录");
        assert!(
            matches!(
                c.last_event("e2e_roster_old_format_resolved"),
                Some(Event::RosterOldFormatResolved { hold_seq: 3, clear_seq: 4, at: 2, pos: 2 })
            ),
            "{:?}",
            c.last_event("e2e_roster_old_format_resolved")
        );
        net.send("mac", "d/x", Class::Data, "hi").unwrap_or_else(|e| panic!("第 {round} 次启动：应该可以 seal：{e}"));
    }
}

/// v2.2 格式的条目引起的冻结期间：不收不发，device 不能改名册（`propose_add_by_me`、`propose_revoke`，
/// 还有 `propose` 里 device 签的）；恢复密钥照样能发吊销，生效后所有成员当场解除，冻结期间挡住的消息接着收到。
/// 重启后重放：又冻结、又解除。
#[test]
fn recovery_revoke_lifts_old_format_freeze() {
    let (mut net, rk) = setup();
    let thief = id("thief");
    let tm = thief.member(Kind::Device);
    net.append_ok("mac", |s| s.propose_add_by_me(tm));
    let n = net.c("mac").s.roster().unwrap().len();
    let o = old_format_entry(&mut net, "mac", &thief);
    net.publish("thief", DEFAULT_ROSTER_CONV, o.bytes());
    net.settle();
    for who in ["mac", "vps"] {
        let c = net.c(who);
        assert_eq!(c.logged("e2e_roster_old_format"), 1, "{who}");
        assert!(c.s.frozen().is_some_and(|f| f.contains("thief")), "{who}：{:?}", c.s.frozen());
        assert!(!c.s.caught_up() && c.s.status().frozen.is_some(), "{who}");
    }
    assert!(matches!(net.send("mac", "n/vps/chat", Class::Data, "x"), Err(Error::Frozen(_))));
    let (vf, me) = (fpr(&mut net, "vps"), clone_id(net.c("mac").id()));
    let c = net.c("mac");
    assert!(matches!(c.s.propose_add_by_me(id("y").member(Kind::Web)), Err(Error::Frozen(_))), "device 不能改名册");
    assert!(matches!(c.s.propose_revoke(vf), Err(Error::Frozen(_))));
    assert!(matches!(c.s.propose(|r, now| r.new_add(&me, id("z").member(Kind::Web), now)), Err(Error::Frozen(_))));
    // 冻结期间到的信封：挡住（游标不动）
    let head = net.c("mac").head();
    let ct = ctr(&mut net, "mac");
    let to = [mem(&mut net, "vps", Kind::Node)];
    let env = nseal(&mut net, "mac", "n/vps/chat", Class::Data, ct, head, &to, "held");
    net.publish("mac", "n/vps/chat", &env);
    net.settle();
    assert!(net.c("vps").got.is_empty(), "冻结期间不收");
    // 恢复密钥吊销小偷：冻结期间照样能发，生效就解除
    let tf = thief.fpr();
    let st = net.append("mac", |s| s.propose_recovery_revoke(&rk, tf, true, None)).unwrap();
    assert_eq!(st, ProposalStatus::Applied { pos: n });
    for who in ["mac", "vps"] {
        let c = net.c(who);
        assert_eq!(c.s.frozen(), None, "{who}");
        assert!(c.s.caught_up(), "{who}");
        assert!(
            matches!(c.last_event("e2e_roster_old_format_cleared"), Some(Event::RosterOldFormatCleared { at, pos, .. }) if at == n && pos == n),
            "{who}"
        );
    }
    assert_eq!(net.c("vps").bodies(), ["mac:data:held"], "冻结期间挡住的接着收到");
    net.send("mac", "n/vps/chat", Class::Data, "after").unwrap();
    net.settle();
    assert!(has(&net.c("vps").bodies(), "mac:data:after"));
    // 重启：重放历史里已经解除的旧格式合并记成 resolved，不再重复打冻结告警，照样能发
    net.reopen("vps", Open::member(&["n/vps/chat"])).unwrap();
    net.settle();
    let c = net.c("vps");
    assert_eq!(
        (c.logged("e2e_roster_old_format"), c.logged("e2e_roster_old_format_cleared"), c.logged("e2e_roster_old_format_resolved")),
        (1, 1, 1)
    );
    assert_eq!(c.s.frozen(), None);
    net.send("vps", "n/vps/chat", Class::Data, "back").unwrap();
}

/// 解除只针对旧格式这一种：device 签的分叉证据已经让 vps 冻结，之后再有旧格式条目、恢复密钥的吊销让名册越过它，
/// 分叉的冻结照旧（原因不变，seal 照样报 Frozen）。
#[test]
fn old_format_lift_keeps_fork_freeze() {
    let (mut net, rk) = setup();
    let thief = id("thief");
    let tm = thief.member(Kind::Device);
    net.append_ok("mac", |s| s.propose_add_by_me(tm));
    let ct = ctr(&mut net, "mac");
    let to = [mem(&mut net, "vps", Kind::Node)];
    let env = nseal(&mut net, "mac", "n/vps/chat", Class::Data, ct, Head { n: 1, h: [9; 32] }, &to, "x");
    net.publish("mac", "n/vps/chat", &env);
    net.settle();
    let fork = net.c("vps").s.frozen().expect("分叉证据：冻结");
    assert_eq!(net.c("vps").logged("e2e_roster_fork"), 1);
    // mac 自己也收到这条、也冻结了：吊销直接用名册生成（不经过 mac 的会话）
    let o = old_format_entry(&mut net, "mac", &thief);
    let now = net.now_ms();
    let rev = net.c("mac").s.roster().unwrap().new_revoke(&rk, thief.fpr(), true, now).unwrap();
    net.publish("thief", DEFAULT_ROSTER_CONV, o.bytes());
    net.publish("mac", DEFAULT_ROSTER_CONV, rev.bytes());
    // 这两条手动喂给 vps，解除的那一刻就核对：分叉证据那条信封游标没动，一推就会重投、重新冻结，会盖住「一起解除了」的错
    net.c("vps").stopped = true;
    let msgs: Vec<Stored> = net.hub.msgs(DEFAULT_ROSTER_CONV).iter().rev().take(2).rev().cloned().collect();
    let c = net.c("vps");
    for m in &msgs {
        assert_eq!(c.s.handle(&m.incoming()), Handled::Consumed);
    }
    assert_eq!((c.logged("e2e_roster_old_format"), c.logged("e2e_roster_old_format_cleared")), (1, 1));
    assert!(c.s.roster().unwrap().lookup(&thief.fpr()).unwrap().is_revoked());
    assert_eq!(c.s.frozen().as_deref(), Some(fork.as_str()), "分叉的冻结不受影响");
    assert!(!c.s.caught_up());
    assert!(matches!(c.s.propose_recovery_add(&rk, id("x").member(Kind::Node)), Err(Error::Frozen(_))), "分叉冻结期间恢复密钥也不能发");
    assert!(matches!(net.send("vps", "n/vps/chat", Class::Data, "y"), Err(Error::Frozen(_))));
}

/// 旧格式条目引起冻结期间到的分叉证据只是挡住（游标不动），没丢：解除后接着处理，照样冻结（一直有效）。
#[test]
fn fork_evidence_during_old_format_freeze_not_lost() {
    let (mut net, rk) = setup();
    let thief = id("thief");
    let tm = thief.member(Kind::Device);
    net.append_ok("mac", |s| s.propose_add_by_me(tm));
    let o = old_format_entry(&mut net, "mac", &thief);
    net.publish("thief", DEFAULT_ROSTER_CONV, o.bytes());
    net.settle();
    assert!(net.c("vps").s.frozen().is_some());
    let ct = ctr(&mut net, "mac");
    let to = [mem(&mut net, "vps", Kind::Node)];
    let env = nseal(&mut net, "mac", "n/vps/chat", Class::Data, ct, Head { n: 1, h: [9; 32] }, &to, "x");
    net.publish("mac", "n/vps/chat", &env);
    net.settle();
    assert_eq!(net.c("vps").logged("e2e_roster_fork"), 0, "冻结期间挡住，还没处理");
    let tf = thief.fpr();
    net.append_ok("mac", |s| s.propose_recovery_revoke(&rk, tf, true, None));
    let c = net.c("vps");
    assert_eq!(c.logged("e2e_roster_old_format_cleared"), 1);
    assert_eq!(c.logged("e2e_roster_fork"), 1, "解除后接着处理分叉证据");
    assert!(c.s.frozen().is_some_and(|f| !f.contains("v2.2")), "{:?}", c.s.frozen());
}

/// 真正的 v2.2 名册：冻结不会解除，重启也一样。v2.2 里基于创世的恢复密钥条目（n = 1）按优先权生效了，也不算越过。
#[test]
fn v22_roster_still_frozen_after_restart() {
    let mut net = Net::new();
    let (mac, vps) = (id("mac"), id("vps"));
    let rk = RecoveryKey::generate();
    let t = net.now_ms();
    let g = Entry::genesis(&mac, &rk, t);
    let add = Entry::build(1, g.hash(), t, EntryBody::Add { member: vps.member(Kind::Node) }, mac.fpr().0, &[&mac]).unwrap();
    let rev = Entry::build(2, add.hash(), t, EntryBody::Revoke { target: vps.fpr(), flags: 0 }, mac.fpr().0, &[&mac]).unwrap();
    let rec = Entry::build(1, g.hash(), t, EntryBody::Add { member: id("box").member(Kind::Node) }, rk.rfpr(), &[&rk]).unwrap();
    for e in [&g, &add, &rev, &rec] {
        net.publish("mac", DEFAULT_ROSTER_CONV, e.bytes());
    }
    net.open("mac", mac, Some(new_state("mac", Some(&g))), Open::member(&["d/x"])).unwrap();
    for round in 0..2 {
        if round > 0 {
            net.reopen("mac", Open::member(&["d/x"])).unwrap();
        }
        net.settle();
        let c = net.c("mac");
        assert_eq!(c.s.roster().unwrap().len(), 3, "恢复密钥那条按优先权生效了");
        assert!(c.s.frozen().is_some_and(|f| f.contains("第 2 条")), "第 {round} 次启动：{:?}", c.s.frozen());
        assert_eq!(c.logged("e2e_roster_old_format_cleared"), 0);
        assert!(matches!(net.send("mac", "d/x", Class::Data, "x"), Err(Error::Frozen(_))));
    }
}

/// 所有 device 都丢了，名册还因为小偷的旧格式条目冻结着：用恢复密钥自举新 device。自举的 add 是恢复密钥签的，冻结期间照样能发，
/// 它生效就让名册越过那一条、解除；新 device 接着用恢复密钥吊销小偷。
#[test]
fn bootstrap_lifts_old_format_freeze() {
    let (mut net, rk) = setup();
    let thief = id("thief");
    let tm = thief.member(Kind::Device);
    net.append_ok("mac", |s| s.propose_add_by_me(tm));
    let o = old_format_entry(&mut net, "mac", &thief);
    net.publish("thief", DEFAULT_ROSTER_CONV, o.bytes());
    net.settle();
    assert!(net.c("vps").s.frozen().is_some());
    net.c("mac").stopped = true; // mac 丢了
    net.open("mac-new", id("mac-new"), None, Open::bootstrap(clone_rk(&rk), &["d/notes"])).unwrap();
    let rec = net.run(Job::bootstrap("mac-new")).ok().rec();
    assert_eq!((rec.member.kind, rec.added_by), (Kind::Device, AddedBy::Recovery(rk.rfpr())));
    for who in ["mac-new", "vps"] {
        assert_eq!(net.c(who).s.frozen(), None, "{who}");
        assert_eq!(net.c(who).logged("e2e_roster_old_format_cleared"), 1, "{who}");
    }
    let tf = thief.fpr();
    net.append_ok("mac-new", |s| s.propose_recovery_revoke(&rk, tf, true, None));
    net.send("mac-new", "n/vps/chat", Class::Data, "back").unwrap();
    net.settle();
    assert!(has(&net.c("vps").bodies(), "mac-new:data:back"));
}

/// 回归：真正的 v2.2 名册里，被 v2.2 吊销的 device 不能自己解冻、复活。
/// v2.2 名册的第 2 条是恢复密钥连带吊销 thief，prev = 第 1 条的条目哈希：升级后 mac 冻结在第 2 条、提示重建。
/// 这时 v2.2 的吊销在 v2.3 看来不存在，thief 还在册，钥匙在小偷手里。小偷签一条 v2.3 格式、n = 2 的 add(evil: device)：
/// 它照常生效（按名册规则这一条合法），但不是恢复密钥签的，不解除。mac 照样不发，不会给 thief、evil 加密；重启也一样。
/// 修之前任何签名者的 n ≥ 2 条目都解除：mac 解冻后发的消息 thief 和 evil 都解得开。
#[test]
fn v22_revoked_device_cannot_lift_freeze() {
    let mut net = Net::new();
    let (mac, thief, evil) = (id("mac"), id("thief"), id("evil"));
    let rk = RecoveryKey::generate();
    let t = net.now_ms();
    let g = Entry::genesis(&mac, &rk, t);
    let add = Entry::build(1, g.hash(), t, EntryBody::Add { member: thief.member(Kind::Device) }, mac.fpr().0, &[&mac]).unwrap();
    let rev = Entry::build(2, add.hash(), t, EntryBody::Revoke { target: thief.fpr(), flags: 1 }, rk.rfpr(), &[&rk]).unwrap();
    for e in [&g, &add, &rev] {
        net.publish("mac", DEFAULT_ROSTER_CONV, e.bytes());
    }
    net.open("mac", mac, Some(new_state("mac", Some(&g))), Open::member(&["d/x"])).unwrap();
    net.settle();
    assert!(net.c("mac").s.frozen().is_some_and(|f| f.contains("第 2 条")), "v2.2 名册：冻结在第 2 条");
    let r = net.c("mac").s.roster().unwrap();
    let e = r.new_add(&thief, evil.member(Kind::Device), net.now_ms()).unwrap();
    assert_eq!(e.n(), 2, "v2.3 格式、n = 2：修之前这样就能解除");
    net.publish("thief", DEFAULT_ROSTER_CONV, e.bytes());
    for round in 0..2usize {
        if round > 0 {
            net.reopen("mac", Open::member(&["d/x"])).unwrap();
        }
        net.settle();
        let c = net.c("mac");
        let ro = c.s.roster().unwrap();
        assert_eq!(ro.len(), 3, "第 {round} 次启动：小偷签的合法条目照常生效");
        assert!(ro.lookup(&evil.fpr()).is_some_and(|m| !m.is_revoked()));
        assert!(!ro.lookup(&thief.fpr()).unwrap().is_revoked(), "v2.2 的吊销没生效：所以冻结不能解除");
        assert_eq!(ro.old_format().map(|h| h.at), Some(2), "第 {round} 次启动");
        assert!(c.s.frozen().is_some_and(|f| f.contains("第 2 条")), "第 {round} 次启动：{:?}", c.s.frozen());
        assert_eq!((c.logged("e2e_roster_old_format"), c.logged("e2e_roster_old_format_cleared")), (round + 1, 0));
        assert!(!c.s.caught_up());
        assert!(matches!(c.s.seal("d/x", Class::Data, b"secret"), Err(Error::Frozen(_))), "第 {round} 次启动：不给 thief、evil 加密");
    }
}

// —— 其他 ——

/// 交给应用之前落盘最大 ctr；写不进去就稍后重来，不交付（不然崩溃后可能重放）。封装时落盘失败，计数器退回去。
#[test]
fn state_save_failure() {
    let (mut net, _) = setup();
    net.c("vps").store.set_fail(true);
    net.send("mac", "n/vps/chat", Class::Action, "x").unwrap();
    let r0 = net.c("vps").retries;
    net.settle();
    assert!(net.c("vps").got.is_empty());
    assert!(net.c("vps").retries > r0);
    assert!(net.c("vps").logged("e2e_state_err") >= 1);
    net.c("vps").store.set_fail(false);
    net.settle();
    assert_eq!(net.c("vps").bodies(), ["mac:action:x"]);
    // 封装时落盘失败：返回错误，「上一条」不变，下一条接得上（执行方不报断链）
    net.c("mac").store.set_fail(true);
    assert!(matches!(net.send("mac", "n/vps/chat", Class::Action, "lost"), Err(Error::State(_))));
    net.c("mac").store.set_fail(false);
    net.send("mac", "n/vps/chat", Class::Action, "y").unwrap();
    net.settle();
    assert_eq!(net.c("vps").bodies(), ["mac:action:x", "mac:action:y"]);
    assert_eq!(net.c("vps").rejected(RejectReason::ActionGap), 0);
}

/// 计数器：重启、时钟回拨之后也严格递增（从落盘的预留上限往上走）。
#[test]
fn ctr_survives_restart_and_clock_rollback() {
    let (mut net, _) = setup();
    net.send("mac", "d/notes", Class::Data, "x1").unwrap();
    let floor = net.c("mac").s.ctr_floor();
    net.c("mac").clock.back(Duration::from_secs(3600));
    net.reopen("mac", Open::member(&[])).unwrap();
    net.settle();
    net.send("mac", "d/notes", Class::Data, "x2").unwrap();
    net.settle();
    assert_eq!(net.c("mac").bodies(), ["mac:data:x1", "mac:data:x2"], "第二条不能被当成重复");
    assert!(net.c("mac").s.ctr_floor() > floor);
    let m = &net.hub.msgs("d/notes")[1];
    let e = Envelope::parse(&m.body).unwrap();
    assert!(e.header().ctr > floor, "重启后的 ctr 从预留上限往上走");
}

/// 恢复密钥换钥、旧钥匙签的条目不再生效；不连带吊销基于人看过的名册头（seen）。
#[test]
fn recovery_rotate_and_revoke_at_seen() {
    let (mut net, rk) = setup();
    let _ = pair_new(&mut net, "mac", "phone", Kind::Device, &[]);
    let nk = RecoveryKey::generate();
    net.append_ok("mac", |s| s.propose_recovery_rotate(&rk, &nk));
    assert_eq!(net.c("vps").s.recovery_id(), Some(short_hex(&nk.rfpr())));
    let pf = fpr(&mut net, "phone");
    assert!(matches!(net.c("mac").s.propose_recovery_revoke(&rk, pf, false, None), Err(Error::Roster(RosterError::BadSigner))));
    let (seen, _) = net.c("mac").s.revoke_preview(&pf).unwrap();
    let _ = pair_new(&mut net, "phone", "box", Kind::Node, &[]); // 预览之后 phone 加的
    let p = net.c("mac").s.propose_recovery_revoke(&nk, pf, false, Some(seen)).unwrap();
    net.publish("mac", DEFAULT_ROSTER_CONV, p.body());
    net.settle();
    assert!(matches!(net.c("mac").s.proposal_status(&p.hash()), ProposalStatus::Applied { .. }));
    let revoked: Vec<String> = net.c("mac").s.revoked_by(&p.hash()).into_iter().map(|r| r.member.cid).collect();
    assert_eq!(revoked, ["phone", "box"], "预览之后才加进来的一起吊销");
    // 用恢复密钥加成员（不经配对）
    let x = id("x");
    net.append_ok("mac", |s| s.propose_recovery_add(&nk, x.member(Kind::Node)));
    assert_eq!(net.c("vps").s.find("x", false).unwrap().added_by, AddedBy::Recovery(nk.rfpr()));
}

/// 配对中（欢迎到了、内存里有名册、还没核对完落盘）：业务消息不收不发，钉住之后再收。
#[test]
fn join_holds_envelopes_until_pinned() {
    let (mut net, _) = setup();
    let pid = id("phone");
    let code = PairCode::new(&pid, Kind::Device, DEFAULT_CODE_TTL, net.now_ms()).unwrap();
    net.open("phone", pid, None, Open::join(code.clone(), &["d/notes"])).unwrap();
    let t = net.c("mac").s.accept_start(&code, Kind::Device, AcceptBy::Me, false).unwrap();
    let a = net.run(Job::accept("mac", t)); // 追加 add(phone)、发欢迎，等确认
    assert!(a.out.is_none());
    net.send("mac", "d/notes", Class::Data, "early").unwrap();
    net.settle();
    assert!(net.c("phone").s.roster().is_some_and(|r| r.len() == 3), "欢迎到了，内存里有名册");
    assert!(net.c("phone").got.is_empty() && net.c("phone").s.stats().not_for_me == 0, "没钉住之前不该处理业务消息");
    assert!(matches!(net.c("phone").s.seal("d/notes", Class::Data, b"x"), Err(Error::NotPinned)));
    let mut jobs = [Job::join("phone"), a];
    net.drive(&mut jobs);
    let [j, a] = jobs;
    j.ok();
    a.ok();
    net.settle();
    assert_eq!(net.c("phone").bodies(), ["mac:data:early"]);
}

/// 配对期间被吊销了（接受方加了它、又吊销了它）：报 RevokedDuringJoin，不当成配对码泄露，什么都不钉住。
#[test]
fn revoked_during_join() {
    let (mut net, _) = setup();
    let pid = id("box");
    let code = PairCode::new(&pid, Kind::Node, DEFAULT_CODE_TTL, net.now_ms()).unwrap();
    let t = net.c("mac").s.accept_start(&code, Kind::Node, AcceptBy::Me, false).unwrap();
    assert!(net.run(Job::accept("mac", t)).out.is_none(), "box 不在线，应等不到确认");
    net.c("mac").s.accept_cancel(t);
    let bf = pid.fpr();
    net.append_ok("mac", |s| s.propose_revoke(bf));
    net.open("box", pid, None, Open::join(code, &[])).unwrap();
    assert!(matches!(net.run(Job::join("box")).err(), Some(Error::RevokedDuringJoin)));
    assert!(!net.c("box").pinned());
    assert_eq!(net.c("box").logged("e2e_welcome_bad"), 0);
}

/// 自举只认「不在名册里」或「在册的、由恢复密钥或创世加的 device」：node、吊销过的钥匙都拒绝。
#[test]
fn bootstrap_key_state() {
    let (mut net, rk) = setup();
    let _ = pair_new(&mut net, "mac", "box", Kind::Node, &[]);
    let bid = clone_id(net.c("box").id());
    net.open("box-boot", clone_id(&bid), None, Open::bootstrap(clone_rk(&rk), &[])).unwrap();
    assert!(matches!(net.run(Job::bootstrap("box-boot")).err(), Some(Error::BootstrapKeyState { kind: Kind::Node, revoked: false })));
    let bf = bid.fpr();
    net.append_ok("mac", |s| s.propose_revoke(bf));
    net.open("box-boot2", bid, None, Open::bootstrap(clone_rk(&rk), &[])).unwrap();
    assert!(matches!(net.run(Job::bootstrap("box-boot2")).err(), Some(Error::BootstrapKeyState { kind: Kind::Node, revoked: true })));
    assert!(!net.c("box-boot2").pinned());
}

/// 陌生签名者的计时表有上限（MAX_WAIT_CLAIMS）：名册长过去的序号要从表里清掉，
/// 不然 Hub 每长一条名册塞一条垃圾，表就被过期的序号占满，之后真正的新成员（add 还没到）一上来就被拒。
#[test]
fn stale_wait_claims_do_not_fill_the_table() {
    let (mut net, _) = setup();
    let _ = pair_new(&mut net, "mac", "phone", Kind::Device, &[]);
    net.c("mac").stopped = true;
    let mut s = manual(&mut net, "mac", &["d/notes"]);
    feed_all(&mut s, net.hub.msgs(DEFAULT_ROSTER_CONV));
    let mut seq = 0;
    let mut junk = |s: &mut Client, x: &Identity, head: Head, now: i64| {
        seq += 1;
        let body = raw_seal(x, "d/notes", Class::Data, 1, now, head, &[x.member(Kind::Node)], "junk");
        let m = Stored { conv: "d/notes".into(), seq, cseq: seq, from: "vps".into(), body };
        s.s.handle(&m.incoming())
    };
    for i in 0..MAX_WAIT_CLAIMS_FOR_TEST {
        let l = s.s.roster().unwrap().len();
        let x = id(&format!("x{i}"));
        assert_eq!(junk(&mut s, &x, Head { n: l, h: [0; 32] }, net.now_ms()), Handled::Retry, "第 {i} 条垃圾先等");
        let w = id(&format!("w{i}"));
        net.append_ok("phone", |p| p.propose_add_by_me(w.member(Kind::Web)));
        assert_eq!(s.s.handle(&net.hub.last(DEFAULT_ROSTER_CONV).incoming()), Handled::Consumed);
    }
    // 新 device：phone 加它的条目还没到，它的消息先到
    let tab = id("tab");
    let now = net.now_ms();
    let e = {
        let p = net.c("phone");
        p.s.roster().unwrap().new_add(p.s.identity(), tab.member(Kind::Device), now).unwrap()
    };
    let head = next_head(&s.head(), &e);
    let to = [s.id().member(Kind::Device)];
    let body = raw_seal(&tab, "d/notes", Class::Data, 1, now, head, &to, "hello from tab");
    let m = Stored { conv: "d/notes".into(), seq: 1000, cseq: 1000, from: "tab".into(), body };
    assert_eq!(s.s.handle(&m.incoming()), Handled::Retry, "新成员的消息应该等名册，而不是因为计时表满了被拒");
    net.publish("phone", DEFAULT_ROSTER_CONV, e.bytes());
    assert_eq!(s.s.handle(&net.hub.last(DEFAULT_ROSTER_CONV).incoming()), Handled::Consumed);
    assert!(matches!(s.s.handle(&m.incoming()), Handled::Deliver(d) if d.body == b"hello from tab"));
}

const MAX_WAIT_CLAIMS_FOR_TEST: usize = 64;

/// 陌生签名者声称的名册头离谱（比名册会话的消息数多出一截）：直接拒，不等、不占等待额度。
#[test]
fn unknown_signer_bogus_head_rejected_at_once() {
    let (mut net, _) = setup();
    let head = net.c("vps").head();
    let x = id("evil");
    let to = [mem(&mut net, "vps", Kind::Node)];
    let env = raw_seal(&x, "n/vps/chat", Class::Data, 1, net.now_ms(), Head { n: head.n + 1000, h: [0; 32] }, &to, "x");
    net.publish("evil", "n/vps/chat", &env);
    let r0 = net.c("vps").retries;
    net.settle();
    assert_eq!((net.c("vps").retries, net.c("vps").rejected(RejectReason::UnknownSigner)), (r0, 1));
    assert!(net.c("vps").s.high_water().is_some());
}

/// 名册高水位追上 Hub 之后才往前推、落盘：重启后重放离线期间长出来的一段名册，只落盘一两次，不是每条一次。
#[test]
fn replay_saves_high_water_once() {
    let (mut net, _) = setup();
    net.c("vps").stopped = true;
    for i in 0..20 {
        let w = id(&format!("w{i}"));
        net.append_ok("mac", |s| s.propose_add_by_me(w.member(Kind::Web)));
    }
    let before = net.c("vps").hw_store.saves();
    net.reopen("vps", Open::member(&[])).unwrap();
    net.c("vps").stopped = false;
    net.settle();
    let mh = net.c("mac").head();
    assert_eq!(net.c("vps").s.high_water(), Some(mh), "追上之后高水位记到最新");
    let n = net.c("vps").hw_store.saves() - before;
    assert!((1..=2).contains(&n), "重放 20 条落盘了 {n} 次");
}

// —— 别的途径（Link 握手）认证过的名册头，`note_peer_head` ——

/// device 报的分叉证据：和它签的信封带来的一样冻结（`RosterFork`），`seal`、device 提案都报 Frozen，同样的证据不再告警。
/// node 报的只告警（`ForkClaim`），不冻结。陌生人、已吊销的、离谱的、和本地一致的都不理。
#[test]
fn peer_head_fork() {
    let (mut net, _) = setup();
    let (mac, vps) = (fpr(&mut net, "mac"), fpr(&mut net, "vps"));
    let forked = Head { n: 1, h: [9; 32] };
    let stranger = id("evil").fpr();
    let head = net.c("vps").head();
    let c = net.c("vps");
    assert_eq!(c.s.note_peer_head(&stranger, forked), None, "不在册的不理");
    assert_eq!(c.s.note_peer_head(&mac, Head { n: head.n + 1000, h: [9; 32] }), None, "离谱的不理");
    assert_eq!(c.s.note_peer_head(&mac, head), Some(HeadStatus::Known));
    assert_eq!((c.logged("e2e_roster_fork"), c.logged("e2e_fork_claim"), c.logged("e2e_roster_behind")), (0, 0, 0));
    assert!(c.s.caught_up());
    // node 报的：只告警
    assert_eq!(net.c("mac").s.note_peer_head(&vps, forked), Some(HeadStatus::Forked));
    let m = net.c("mac");
    assert_eq!((m.logged("e2e_fork_claim"), m.logged("e2e_roster_fork")), (1, 0));
    assert!(m.s.frozen().is_none());
    net.send("mac", "d/notes", Class::Data, "y").expect("node 报的分叉不该冻结 device");
    // device 报的：冻结
    let changes = net.c("vps").s.changes();
    assert_eq!(net.c("vps").s.note_peer_head(&mac, forked), Some(HeadStatus::Forked));
    let c = net.c("vps");
    assert_eq!(c.logged("e2e_roster_fork"), 1);
    assert!(c.s.frozen().is_some_and(|f| f.contains("signer=mac")), "{:?}", c.s.frozen());
    assert!(c.s.changes() > changes);
    assert!(!c.s.status().caught_up);
    assert_eq!(c.s.note_peer_head(&mac, forked), None, "已经冻结了");
    assert_eq!(c.logged("e2e_roster_fork"), 1);
    assert!(matches!(net.send("vps", "n/vps/chat", Class::Data, "y"), Err(Error::Frozen(_))));
    assert!(matches!(net.c("vps").s.propose_revoke(Fpr([0; 32])), Err(Error::Frozen(_))));
    // 冻结之后不收（游标不动）
    net.send("mac", "n/vps/chat", Class::Data, "after").unwrap();
    net.settle();
    assert!(net.c("vps").got.is_empty());
    // 已吊销的 node 报的：不理
    net.append_ok("mac", |s| s.propose_revoke(vps));
    let m = net.c("mac");
    assert_eq!(m.s.note_peer_head(&vps, forked), None);
    assert_eq!(m.logged("e2e_fork_claim"), 1);
}

/// device 报的更新的名册头：和信封带来的一样让本地进入名册落后（`RosterBehind`，`conv` 为空），不加密发送；名册条目到了就追上。
/// node 报的不理（不能拖住 device）。一直追不上的按会话的时钟等满 2 分钟放弃（`RosterWithheld`），之后同一个名册头不再算，
/// 更新的照样算。
#[test]
fn peer_head_ahead() {
    let (mut net, _) = setup();
    let (mac, vps) = (fpr(&mut net, "mac"), fpr(&mut net, "vps"));
    let head = net.c("mac").head();
    // node 报的：device 不落后
    let m = net.c("mac");
    assert_eq!(m.s.note_peer_head(&vps, Head { n: head.n + 1, h: [7; 32] }), Some(HeadStatus::Ahead));
    assert_eq!(m.logged("e2e_roster_behind"), 0);
    net.send("mac", "d/notes", Class::Data, "y").expect("node 报的名册头不该拖住 device");
    // device 报的、真有的下一条：落后，条目到了就追上
    let now = net.now_ms();
    let e = {
        let m = net.c("mac");
        m.s.roster().unwrap().new_add(m.s.identity(), id("phone").member(Kind::Device), now).unwrap()
    };
    let next = next_head(&head, &e);
    let c = net.c("vps");
    assert_eq!(c.s.note_peer_head(&mac, next), Some(HeadStatus::Ahead));
    assert!(
        matches!(c.last_event("e2e_roster_behind"), Some(Event::RosterBehind { ref conv, seq: 0, head_n, local }) if conv.is_empty() && head_n == next.n && local == head.n + 1),
        "{:?}",
        c.last_event("e2e_roster_behind")
    );
    assert!(!c.s.caught_up());
    assert!(matches!(net.send("vps", "n/vps/chat", Class::Data, "y"), Err(Error::RosterBehind)));
    net.publish("mac", DEFAULT_ROSTER_CONV, e.bytes());
    net.settle();
    assert!(net.c("vps").s.caught_up());
    net.send("vps", "n/vps/chat", Class::Data, "y").unwrap();
    // device 报的、一直追不上的：等满 2 分钟放弃
    let head = net.c("vps").head();
    let withheld = Head { n: head.n + 1, h: [7; 32] };
    let c = net.c("vps");
    assert_eq!(c.s.note_peer_head(&mac, withheld), Some(HeadStatus::Ahead));
    assert_eq!(c.logged("e2e_roster_behind"), 2);
    c.clock.shift(ROSTER_WAIT - Duration::from_secs(1));
    assert!(!c.s.caught_up(), "还没等满");
    c.clock.shift(Duration::from_secs(2));
    assert!(c.s.caught_up(), "等满了，放弃");
    assert_eq!(c.logged("e2e_roster_withheld"), 1);
    assert_eq!(c.s.note_peer_head(&mac, withheld), Some(HeadStatus::Ahead));
    assert!(c.s.caught_up(), "放弃过的不再算");
    assert_eq!(c.logged("e2e_roster_behind"), 2);
    assert_eq!(c.s.note_peer_head(&mac, Head { n: head.n + 2, h: [7; 32] }), Some(HeadStatus::Ahead));
    assert!(!c.s.caught_up(), "更新的照样算");
}

/// v2.2 格式条目引起的冻结期间，device 报的分叉证据照样记下（名册只追加，第 n 条的累积哈希冻结前后不变，判出来和解除以后
/// 再判一样）：恢复密钥解除那次冻结之后，还是因为分叉冻结着。
#[test]
fn peer_head_fork_during_old_format_freeze_kept() {
    let (mut net, rk) = setup();
    let thief = id("thief");
    let tm = thief.member(Kind::Device);
    net.append_ok("mac", |s| s.propose_add_by_me(tm));
    let o = old_format_entry(&mut net, "mac", &thief);
    net.publish("thief", DEFAULT_ROSTER_CONV, o.bytes());
    net.settle();
    assert!(net.c("vps").s.frozen().is_some_and(|f| f.contains("v2.2")));
    let mac = fpr(&mut net, "mac");
    assert_eq!(net.c("vps").s.note_peer_head(&mac, Head { n: 1, h: [9; 32] }), Some(HeadStatus::Forked));
    assert_eq!(net.c("vps").logged("e2e_roster_fork"), 1);
    let tf = thief.fpr();
    net.append_ok("mac", |s| s.propose_recovery_revoke(&rk, tf, true, None));
    let c = net.c("vps");
    assert_eq!(c.logged("e2e_roster_old_format_cleared"), 1);
    assert!(c.s.frozen().is_some_and(|f| f.contains("peer_head")), "{:?}", c.s.frozen());
}

/// v2.2 格式条目引起的冻结
/// 期间，device 经 Link 报的更新名册头不记账（分叉照样处理，见上一个）。解除以后不落后、也没在冻结期间把 2 分钟用完；那个
/// device 下次握手再报，从那时起落后、等满 2 分钟。和信封一致：同样的名册头放进信封，冻结期间挡住，解除以后才判、从那时起等。
///
/// 修之前：冻结期间照样记账、照会话时钟计时，冻结超过 2 分钟的，解除那一刻当场放弃（`e2e_roster_withheld`），之后同一个
/// 名册头再报也不再算。
#[test]
fn peer_head_ahead_during_old_format_freeze_not_counted() {
    let (mut net, rk) = setup();
    let thief = id("thief");
    let tm = thief.member(Kind::Device);
    net.append_ok("mac", |s| s.propose_add_by_me(tm));
    let o = old_format_entry(&mut net, "mac", &thief);
    net.publish("thief", DEFAULT_ROSTER_CONV, o.bytes());
    net.settle();
    assert!(net.c("vps").s.frozen().is_some_and(|f| f.contains("v2.2")));
    // mac 报的名册头：解除冻结用的那条（恢复密钥吊销小偷）之后还有一条（Hub 扣着不给）
    let len = net.c("vps").s.roster().unwrap().len();
    let claimed = Head { n: len + 1, h: [7; 32] };
    let mac = fpr(&mut net, "mac");
    let c = net.c("vps");
    assert_eq!(c.s.note_peer_head(&mac, claimed), Some(HeadStatus::Ahead), "比对结果照报");
    assert_eq!(c.logged("e2e_roster_behind"), 0, "冻结期间不记账");
    // 冻结持续了 2 分钟多，然后恢复密钥吊销小偷、解除
    c.clock.shift(ROSTER_WAIT + Duration::from_secs(1));
    let tf = thief.fpr();
    net.append_ok("mac", |s| s.propose_recovery_revoke(&rk, tf, true, None));
    let c = net.c("vps");
    assert_eq!(c.s.frozen(), None, "解除了");
    assert_eq!(c.s.roster().unwrap().len(), len + 1, "mac 报的那条没到");
    assert!(c.s.caught_up(), "冻结期间报的没记，解除以后不落后");
    assert_eq!(c.logged("e2e_roster_withheld"), 0, "等待没在冻结期间用掉");
    // mac 下次握手再报：从这时起落后，等满 2 分钟才放弃
    assert_eq!(c.s.note_peer_head(&mac, claimed), Some(HeadStatus::Ahead));
    assert_eq!(c.logged("e2e_roster_behind"), 1);
    assert!(!c.s.caught_up(), "解除以后再报的，从这时起落后");
    assert!(matches!(net.send("vps", "n/vps/chat", Class::Data, "y"), Err(Error::RosterBehind)));
    let c = net.c("vps");
    c.clock.shift(ROSTER_WAIT - Duration::from_secs(1));
    assert!(!c.s.caught_up(), "还没等满");
    c.clock.shift(Duration::from_secs(2));
    assert!(c.s.caught_up(), "等满了，放弃");
    assert_eq!(c.logged("e2e_roster_withheld"), 1);
}

/// v2.2 格式条目引起的冻结期间，device 经 Link 报的更新名册头不记账（上一个），但检查点照记（`docs/specs/e2e.md` §4.1
/// 「对端名册头检查点」）：mac 报的位置正好是后来解除冻结的那一条（恢复密钥吊销小偷）落的位置，哈希对不上，那一条生效时按分叉
/// 冻结。检查点要是跟着记账一起被冻结期间跳过，这里就漏了。冻结期间 Link 按 `Frozen` 拒握手、信封第 0 步也挡住，只有直接调
/// `note_peer_head` 走得到这里。
#[test]
fn peer_head_checkpoint_kept_during_old_format_freeze() {
    let (mut net, rk) = setup();
    let thief = id("thief");
    let tm = thief.member(Kind::Device);
    net.append_ok("mac", |s| s.propose_add_by_me(tm));
    let o = old_format_entry(&mut net, "mac", &thief);
    net.publish("thief", DEFAULT_ROSTER_CONV, o.bytes());
    net.settle();
    assert!(net.c("vps").s.frozen().is_some_and(|f| f.contains("v2.2")));
    let len = net.c("vps").s.roster().unwrap().len();
    let mac = fpr(&mut net, "mac");
    let c = net.c("vps");
    assert_eq!(c.s.note_peer_head(&mac, Head { n: len, h: [7; 32] }), Some(HeadStatus::Ahead));
    assert_eq!(c.logged("e2e_roster_behind"), 0, "冻结期间不记账");
    let tf = thief.fpr();
    net.append_ok("mac", |s| s.propose_recovery_revoke(&rk, tf, true, None));
    let c = net.c("vps");
    assert_eq!(c.logged("e2e_roster_old_format_cleared"), 1);
    assert!(c.s.frozen().is_some_and(|f| f.contains("peer_check")), "{:?}", c.s.frozen());
}

/// device 报了更新的名册头、
/// 本地落后以后墙钟往回拨 1 小时（NTP 大步校正、手动改时间、虚拟机恢复）。从看到回拨的那一刻起重新等满 2 分钟就放弃，不多挂
/// 回拨的那一小时（`pa-gate` 桥接层每秒看一次状态，看到回拨最多晚 1 秒）。信封带来的落后是同一份记账，一起受益。
///
/// 修之前：`elapsed` 在墙钟早于开始等的时刻时算 0，要等墙钟走回报的那一刻再过 2 分钟，落后多挂回拨的那一小时（这期间
/// `pa-link` 拒所有握手、`seal` 报 `RosterBehind`）。
#[test]
fn peer_head_wait_bounded_when_wall_clock_steps_back() {
    let (mut net, _) = setup();
    let mac = fpr(&mut net, "mac");
    let head = net.c("vps").head();
    let c = net.c("vps");
    assert_eq!(c.s.note_peer_head(&mac, Head { n: head.n + 1, h: [7; 32] }), Some(HeadStatus::Ahead));
    c.clock.back(Duration::from_secs(3600));
    assert!(!c.s.caught_up(), "回拨的当下还在落后");
    c.clock.shift(ROSTER_WAIT - Duration::from_secs(1));
    assert!(!c.s.caught_up(), "从看到回拨起还没等满");
    assert_eq!(c.logged("e2e_roster_withheld"), 0);
    c.clock.shift(Duration::from_secs(2));
    assert!(c.s.caught_up(), "从看到回拨起等满 2 分钟就放弃，不多挂回拨的那一小时");
    assert_eq!(c.logged("e2e_roster_withheld"), 1);
}

/// 陌生签名者等名册期间墙钟往回跳 1 小时：从看到回跳的那一轮起最多再等满 2 分钟就拒收，不把会话多卡一小时。
#[test]
fn unknown_signer_wait_bounded_when_wall_clock_steps_back() {
    let (mut net, _) = setup();
    let stranger = id("evil");
    let head = net.c("mac").head();
    let to = [mem(&mut net, "vps", Kind::Node)];
    let now = net.now_ms();
    let env = raw_seal(&stranger, "n/vps/chat", Class::Action, 1, now, Head { n: head.n + 1, h: [0; 32] }, &to, "rm -rf");
    net.publish("evil", "n/vps/chat", &env);
    net.settle();
    assert_eq!(net.c("vps").rejected(RejectReason::UnknownSigner), 0, "刚开始等");

    net.c("vps").clock.back(Duration::from_secs(3600));
    net.round();
    assert_eq!(net.c("vps").rejected(RejectReason::UnknownSigner), 0, "看到回跳的当下继续等");

    net.c("vps").clock.shift(ROSTER_WAIT - Duration::from_secs(1));
    net.round();
    assert_eq!(net.c("vps").rejected(RejectReason::UnknownSigner), 0, "从看到回跳起还没等满 2 分钟");

    net.c("vps").clock.shift(Duration::from_secs(2));
    net.settle();
    assert_eq!(net.c("vps").rejected(RejectReason::UnknownSigner), 1, "从看到回跳起等满 2 分钟就拒收");
    assert_eq!(net.c("vps").logged("e2e_roster_wait_expired"), 1);
}

/// 已认证签名者（如 node）声称更新名册头、在 `known_wait` 里等待期间墙钟往回跳 1 小时：
/// 从看到回跳起最多再等满 2 分钟就拒收，不把会话多卡一小时。
#[test]
fn known_signer_wait_bounded_when_wall_clock_steps_back() {
    let (mut net, _) = setup();
    let head = net.c("vps").head();
    let c = ctr(&mut net, "vps");
    let to = [mem(&mut net, "mac", Kind::Device), mem(&mut net, "vps", Kind::Node)];
    let env = nseal(&mut net, "vps", "n/vps/chat", Class::Data, c, Head { n: head.n + 1, h: [0; 32] }, &to, "ahead");
    net.publish("vps", "n/vps/chat", &env);
    net.settle();
    assert_eq!(net.c("mac").rejected(RejectReason::HeadAhead), 0, "刚开始等");

    net.c("mac").clock.back(Duration::from_secs(3600));
    net.round();
    assert_eq!(net.c("mac").rejected(RejectReason::HeadAhead), 0, "看到回跳的当下继续等");

    net.c("mac").clock.shift(ROSTER_WAIT - Duration::from_secs(1));
    net.round();
    assert_eq!(net.c("mac").rejected(RejectReason::HeadAhead), 0, "从看到回跳起还没等满 2 分钟");

    net.c("mac").clock.shift(Duration::from_secs(2));
    net.settle();
    assert_eq!(net.c("mac").rejected(RejectReason::HeadAhead), 1, "从看到回跳起等满 2 分钟就拒收");
    assert_eq!(net.c("mac").logged("e2e_roster_wait_expired"), 1);
}

/// 恢复密钥加进名册的成员没收到欢迎，之后恢复密钥换了新钥：用当前恢复密钥重跑 accept，
/// 认出都是恢复密钥加的（不报 `AddedByOther`），欢迎里的 `by` 仍填当初签 add 的旧 rfpr，新成员能核对通过。
#[test]
fn accept_recovery_rewelcome_after_key_rotation() {
    let (mut net, rk) = setup();
    let pid = id("phone");
    let code1 = PairCode::new(&pid, Kind::Device, DEFAULT_CODE_TTL, net.now_ms()).unwrap();
    let t1 = net.c("mac").s.accept_start(&code1, Kind::Device, AcceptBy::Recovery(clone_rk(&rk)), false).unwrap();
    assert!(net.run(Job::accept("mac", t1)).out.is_none(), "phone 不在线，先等不到确认");
    net.c("mac").s.accept_cancel(t1);
    assert_eq!(net.c("mac").s.find("phone", false).unwrap().added_by, AddedBy::Recovery(rk.rfpr()));

    let nk = RecoveryKey::generate();
    net.append_ok("mac", |s| s.propose_recovery_rotate(&rk, &nk));
    let before = net.c("mac").head();

    let code2 = PairCode::new(&pid, Kind::Device, DEFAULT_CODE_TTL, net.now_ms()).unwrap();
    // 拿已经换掉的旧恢复密钥 accept：必须按 BadSigner 拒掉
    let bad_t = net.c("mac").s.accept_start(&code2, Kind::Device, AcceptBy::Recovery(clone_rk(&rk)), false).unwrap();
    assert!(matches!(net.run(Job::accept("mac", bad_t)).err(), Some(Error::Roster(RosterError::BadSigner))));

    // 拿当前恢复密钥 nk 重跑 accept（allow_other = false）：直接重发欢迎并完成配对
    net.open("phone", pid, None, Open::join(code2.clone(), &[])).unwrap();
    let t2 = net.c("mac").s.accept_start(&code2, Kind::Device, AcceptBy::Recovery(clone_rk(&nk)), false).unwrap();
    let mut jobs = [Job::join("phone"), Job::accept("mac", t2)];
    net.drive(&mut jobs);
    let [j, a] = jobs;
    let joined = j.ok().joined();
    let rec = a.ok().rec();
    assert_eq!(joined.by, JoinedBy::Recovery);
    assert_eq!(rec.added_by, AddedBy::Recovery(rk.rfpr()));
    assert_eq!(net.c("mac").head(), before, "只重发欢迎，不再追加");
}

/// v2.2 格式条目引起的冻结期间，本 device 的 accept 被拦，但当前恢复密钥签的 accept（`AcceptBy::Recovery`）照样能发 add，
/// 生效后解除冻结并完成配对。
#[test]
fn accept_with_recovery_key_lifts_old_format_freeze() {
    let (mut net, rk) = setup();
    let thief = id("thief");
    net.append_ok("mac", |s| s.propose_add_by_me(thief.member(Kind::Device)));
    let o = old_format_entry(&mut net, "mac", &thief);
    net.publish("thief", DEFAULT_ROSTER_CONV, o.bytes());
    net.settle();
    assert!(net.c("mac").s.frozen().is_some());

    let pid = id("phone");
    let code = PairCode::new(&pid, Kind::Device, DEFAULT_CODE_TTL, net.now_ms()).unwrap();
    // device 自己签的 accept 仍被冻结拦住
    let dm = net.c("mac").s.accept_start(&code, Kind::Device, AcceptBy::Me, false).unwrap();
    assert!(matches!(net.run(Job::accept("mac", dm)).err(), Some(Error::Frozen(_))));
    // 错误的恢复密钥不能借机推进
    let wrong = net.c("mac").s.accept_start(&code, Kind::Device, AcceptBy::Recovery(RecoveryKey::generate()), false).unwrap();
    assert!(matches!(net.run(Job::accept("mac", wrong)).err(), Some(Error::Roster(RosterError::BadSigner))));

    // 当前恢复密钥签的 accept：追加 add(phone)（n ≥ 2）解除冻结，随后发欢迎、收确认完成配对
    net.open("phone", pid, None, Open::join(code.clone(), &["d/notes"])).unwrap();
    let rt = net.c("mac").s.accept_start(&code, Kind::Device, AcceptBy::Recovery(clone_rk(&rk)), false).unwrap();
    let mut jobs = [Job::join("phone"), Job::accept("mac", rt)];
    net.drive(&mut jobs);
    let [j, a] = jobs;
    assert_eq!(j.ok().joined().by, JoinedBy::Recovery);
    assert_eq!(a.ok().rec().added_by, AddedBy::Recovery(rk.rfpr()));
    for who in ["mac", "vps", "phone"] {
        assert_eq!(net.c(who).s.frozen(), None, "{who}");
    }
}

/// 高水位核对不受旧格式冻结屏蔽：作恶 Hub 先塞一条旧格式条目让名册进入 `OldFormatHold`，再给一条高水位处累积哈希不同的分叉链，
/// 成员必须当场检出高水位分叉并进入不可解除的分叉冻结，阻止恢复密钥在分叉链上签新条目。
#[test]
fn high_water_fork_detected_during_old_format_freeze() {
    let (mut net, rk) = setup();
    let thief = id("thief");
    net.append_ok("mac", |s| s.propose_add_by_me(thief.member(Kind::Device)));
    net.append_ok("mac", |s| s.propose_add_by_me(id("web").member(Kind::Web)));
    assert_eq!(net.c("mac").s.high_water().map(|h| h.n), Some(3));

    // 构造另一条链：前两条（g, add(vps)）相同，第 2 条先塞一条旧格式条目触发 OldFormatHold，再接两条不同的合法条目到 n = 3
    let msgs = net.hub.msgs(DEFAULT_ROSTER_CONV);
    let (b0, b1) = (msgs[0].body.clone(), msgs[1].body.clone());
    let g = genesis(&mut net, "mac");
    let mut fk = Roster::new(g);
    fk.apply(&b0).unwrap();
    fk.apply(&b1).unwrap();
    let mac_id = clone_id(net.c("mac").id());
    let e1_hash = Entry::parse(&b1).unwrap().hash();
    let now = net.now_ms();
    let old_fmt =
        Entry::build(2, e1_hash, now, EntryBody::Add { member: id("junk").member(Kind::Node) }, mac_id.fpr().0, &[&mac_id]).unwrap();
    let alt2 = fk.new_add(&mac_id, id("alt1").member(Kind::Node), now).unwrap();
    fk.apply(alt2.bytes()).unwrap();
    let alt3 = fk.new_add(&mac_id, id("alt2").member(Kind::Node), now).unwrap();
    fk.apply(alt3.bytes()).unwrap();

    for b in [&b0[..], &b1[..], old_fmt.bytes(), alt2.bytes(), alt3.bytes()] {
        net.publish("hub", "sys/roster-hwfk", b);
    }
    net.reopen("mac", Open::member(&[]).conv("sys/roster-hwfk")).unwrap();
    net.settle();
    let c = net.c("mac");
    assert_eq!(c.logged("e2e_roster_fork"), 1, "旧格式冻结期间也必须核对高水位哈希");
    assert!(c.s.frozen().is_some_and(|f| f.contains("不一致")), "{:?}", c.s.frozen());
    assert!(
        matches!(c.s.propose_recovery_add(&rk, id("x").member(Kind::Node)), Err(Error::Frozen(_))),
        "高水位分叉后恢复密钥也不能在分叉链上签条目"
    );
}

/// 名册同时存在旧格式冻结与高水位回滚（Hub 截断了后面的条目并塞了一条旧格式条目）时，
/// 立即报 `e2e_roster_rollback`，且阻止恢复密钥在被回滚的名册上签提案。
#[test]
fn rollback_blocks_recovery_propose_during_old_format_freeze() {
    let (mut net, rk) = setup();
    let thief = id("thief");
    net.append_ok("mac", |s| s.propose_add_by_me(thief.member(Kind::Device)));
    net.append_ok("mac", |s| s.propose_add_by_me(id("w1").member(Kind::Web)));
    net.append_ok("mac", |s| s.propose_add_by_me(id("w2").member(Kind::Web)));
    assert_eq!(net.c("mac").s.high_water().map(|h| h.n), Some(4));

    // 只保留前 4 条（0..=3，长度 4 == hw.n=4，正好卡在 `len <= hw.n` 紧边界），再接一条小偷签的旧格式条目
    let msgs: Vec<Vec<u8>> = net.hub.msgs(DEFAULT_ROSTER_CONV)[..4].iter().map(|m| m.body.clone()).collect();
    let e3_hash = Entry::parse(&msgs[3]).unwrap().hash();
    let old_fmt =
        Entry::build(4, e3_hash, net.now_ms(), EntryBody::Add { member: id("junk").member(Kind::Node) }, thief.fpr().0, &[&thief]).unwrap();
    for b in msgs.iter().map(Vec::as_slice).chain([old_fmt.bytes()]) {
        net.publish("hub", "sys/roster-hwrb", b);
    }
    net.reopen("mac", Open::member(&[]).conv("sys/roster-hwrb")).unwrap();
    net.settle();
    let c = net.c("mac");
    assert_eq!(c.logged("e2e_roster_rollback"), 1, "旧格式冻结下追完仍短于高水位应立即告警回滚");
    assert!(
        matches!(c.s.propose_recovery_revoke(&rk, thief.fpr(), true, None), Err(Error::RosterBehind)),
        "名册被回滚时恢复密钥提案必须被拦住"
    );
}

/// 自举会话面对大量候选创世和伪造创世时按 `prev` 索引单次路由，不退化成 `O(G · M)`，
/// 且包含优先权恢复条目和旧格式条目的目标链重放结果完全一致。
#[test]
fn bootstrap_scales_with_many_candidate_rosters() {
    let mut net = Net::new();
    let t0 = net.now_ms();
    // 先塞一批签名错误的伪造创世：验签不过，不该进入候选名册表
    for i in 0..32 {
        let d = id(&format!("bad{i}"));
        let k = RecoveryKey::generate();
        let mut raw = Entry::genesis(&d, &k, t0).bytes().to_vec();
        let last = raw.len() - 1;
        raw[last] ^= 0xff;
        net.publish("noise", DEFAULT_ROSTER_CONV, &raw);
    }
    // 120 条无关的合法创世链（各有后续 add）
    for i in 0..120 {
        let d = id(&format!("noise{i}"));
        let k = RecoveryKey::generate();
        let g = Entry::genesis(&d, &k, t0);
        let mut r = Roster::new(g.hash());
        r.apply(g.bytes()).unwrap();
        let a = r.new_add(&d, id(&format!("n{i}")).member(Kind::Node), t0).unwrap();
        net.publish("noise", DEFAULT_ROSTER_CONV, g.bytes());
        net.publish("noise", DEFAULT_ROSTER_CONV, a.bytes());
    }
    // 真正要找回的名册：含换钥、优先权吊销、还有一条未解除的旧格式条目
    let old_mac = id("old-mac");
    let thief = id("thief");
    let rk0 = RecoveryKey::generate();
    let rk1 = RecoveryKey::generate();
    let g = Entry::genesis(&old_mac, &rk0, t0);
    let mut truth = Roster::new(g.hash());
    truth.apply(g.bytes()).unwrap();
    let a1 = truth.new_add(&old_mac, thief.member(Kind::Device), t0).unwrap();
    truth.apply(a1.bytes()).unwrap();
    let seen = truth.head().unwrap();
    let a2 = truth.new_add(&thief, id("sub").member(Kind::Node), t0).unwrap();
    truth.apply(a2.bytes()).unwrap();
    let pri_rev = truth.new_revoke_at(seen, &rk0, thief.fpr(), true, t0).unwrap();
    truth.apply(pri_rev.bytes()).unwrap();
    let rot = truth.new_recovery(&rk0, &rk1, t0).unwrap();
    truth.apply(rot.bytes()).unwrap();
    let old_fmt =
        Entry::build(truth.len(), rot.hash(), t0, EntryBody::Add { member: id("junk").member(Kind::Node) }, old_mac.fpr().0, &[&old_mac])
            .unwrap();
    assert_eq!(truth.apply(old_fmt.bytes()).unwrap_err(), RosterError::OldFormat);
    for e in [&g, &a1, &a2, &pri_rev, &rot, &old_fmt] {
        net.publish("old-mac", DEFAULT_ROSTER_CONV, e.bytes());
    }

    let fresh = id("new-mac");
    crate::roster::reset_test_counters();
    net.open("new-mac", fresh, None, Open::bootstrap(clone_rk(&rk1), &["d/x"])).unwrap();
    net.settle();
    let (apply_calls, _, _) = crate::roster::test_counters();
    let total_msgs = net.hub.msgs(DEFAULT_ROSTER_CONV).len() as u64;
    // 每条消息最多路由到 1 个候选名册调 1 次 apply_entry（非创世坏路由为 0 次）；退回 O(G·M)会飙到 > 15000 次
    assert!(apply_calls <= total_msgs, "apply_entry 调用次数 {apply_calls} 超过消息总数 {total_msgs}（退回 O(G·M)）");
    // 候选表里只收了 121 个合法创世（32 条坏签名创世没入表）
    assert_eq!(net.c("new-mac").s.candidate_count(), Some(121));
    let out = net.run(Job::bootstrap("new-mac"));
    let rec = out.ok().rec();
    assert_eq!(rec.member.cid, "new-mac");
    assert_eq!(net.c("new-mac").s.frozen(), None, "自举的恢复密钥 add（n ≥ 2）顺带解除了旧格式冻结");
    net.send("new-mac", "d/x", Class::Data, "back").unwrap();
}

/// 小偷 T 签旧格式条目后先加下属 D 再自吊销，随后 D 连续加 200 个成员并逐个吊销：
/// `OldFormatHold` 按增量集合维护在册下属，文案重算与子树遍历次数均为常数，不随链长平方增长。
#[test]
fn old_format_self_revoked_subtree_growth_stays_linear() {
    let (mac, thief, sub_dev) = (id("mac"), id("thief"), id("sub-dev"));
    let rk = RecoveryKey::generate();
    let t0 = 1_795_000_000_000i64;
    let g0 = Entry::genesis(&mac, &rk, t0);
    let mut r = Roster::new(g0.hash());
    r.apply(g0.bytes()).unwrap();
    let a_thief = r.new_add(&mac, thief.member(Kind::Device), t0).unwrap();
    r.apply(a_thief.bytes()).unwrap();
    let a_sub = r.new_add(&thief, sub_dev.member(Kind::Device), t0).unwrap();
    r.apply(a_sub.bytes()).unwrap();

    crate::roster::reset_test_counters();
    let old_fmt =
        Entry::build(r.len(), a_sub.hash(), t0, EntryBody::Add { member: id("j").member(Kind::Node) }, thief.fpr().0, &[&thief]).unwrap();
    assert_eq!(r.apply(old_fmt.bytes()).unwrap_err(), RosterError::OldFormat);
    let self_rev = r.new_revoke(&thief, thief.fpr(), false, t0).unwrap();
    r.apply(self_rev.bytes()).unwrap();
    assert!(r.old_format().unwrap().why().contains("子树里还有在册成员"));

    let mut leaf_fprs = Vec::new();
    for i in 0..200 {
        let m = id(&format!("leaf-{i}")).member(Kind::Node);
        leaf_fprs.push(m.fpr());
        let add = r.new_add(&sub_dev, m, t0).unwrap();
        r.apply(add.bytes()).unwrap();
    }
    let (_, why_after_adds, desc_after_adds) = crate::roster::test_counters();
    // 1 次创建 hold + 1 次 thief 自吊销跃迁 = 2 次文案生成；active_descendants 只在自吊销那一刻扫过 1 条边（thief -> sub_dev）
    assert_eq!(why_after_adds, 2, "200 次下属追加期间不应重算文案");
    assert!(desc_after_adds <= 2, "200 次下属追加期间不应重复遍历子树：desc_visits={desc_after_adds}");
    assert!(r.old_format().unwrap().why().contains("子树里还有在册成员"));

    // 把全部 200 个叶子和 sub_dev 本身都吊销光：只在最后一个在册下属清空时再重算 1 次文案
    for f in leaf_fprs {
        let rev = r.new_revoke(&sub_dev, f, false, t0).unwrap();
        r.apply(rev.bytes()).unwrap();
    }
    let rev_sub = r.new_revoke(&sub_dev, sub_dev.fpr(), false, t0).unwrap();
    r.apply(rev_sub.bytes()).unwrap();
    let (_, why_total, _) = crate::roster::test_counters();
    assert_eq!(why_total, 3, "全部下属吊销完只再跃迁重算 1 次文案");
    assert!(r.old_format().unwrap().why().contains("目标已吊销失败"));
}

/// 连续多条旧格式条目在会话层只保留第一条的 `at`/`by`（抓「后面的覆盖前面的」的变异），且：
/// 1) 恢复密钥签的旧格式条目提示很可能是真 v2.2 名册、不要强行解冻；
/// 2) 签名者签完旧格式条目后自吊销时，冻结文案随之改成 `pa recover rotate` 或连带吊销；
/// 3) 启动重放结束仍未解除的旧格式冻结照常发出 `e2e_roster_old_format`。
#[test]
fn old_format_keeps_first_hold_and_updates_self_revoked_why() {
    // 情况 A：恢复密钥自己签的旧格式条目
    let mut net = Net::new();
    let (mac, vps) = (id("mac"), id("vps"));
    let rk = RecoveryKey::generate();
    let t0 = net.now_ms();
    let g0 = Entry::genesis(&mac, &rk, t0);
    let mut r = Roster::new(g0.hash());
    r.apply(g0.bytes()).unwrap();
    let a1 = r.new_add(&mac, vps.member(Kind::Node), t0).unwrap();
    r.apply(a1.bytes()).unwrap();
    let rec_old = Entry::build(2, a1.hash(), t0, EntryBody::Add { member: id("j").member(Kind::Node) }, rk.rfpr(), &[&rk]).unwrap();
    for e in [&g0, &a1, &rec_old] {
        net.publish("mac", DEFAULT_ROSTER_CONV, e.bytes());
    }
    net.open("mac", clone_id(&mac), Some(new_state("mac", Some(&g0))), Open::member(&[])).unwrap();
    net.settle();
    let c = net.c("mac");
    assert_eq!(c.logged("e2e_roster_old_format"), 1, "未解除的历史旧格式在重放结束时必须告警");
    let why_rec = c.s.frozen().expect("恢复密钥签的旧格式也冻结");
    assert!(why_rec.contains("签名者是恢复密钥") && why_rec.contains("不要用恢复密钥强行解除"), "{why_rec}");

    // 情况 B：thief 在第 2 条签旧格式，随后：
    // - mac 在第 2 条正常加 thief2，thief2 在第 3 条再签一条旧格式（会话层必须仍保留第 2 条 thief 的冻结）；
    // - thief 先没有在册下属地自吊销：文案提示不能再 revoke 目标，要用 pa recover rotate（或恢复密钥加成员）；
    // - 另一条分支里 thief 先加了在册下属 sub 再自吊销：文案提示连带吊销或 pa recover rotate。
    let (mut net2, rk2) = setup();
    let (thief, thief2, sub) = (id("thief"), id("thief2"), id("sub"));
    net2.append_ok("mac", |s| s.propose_add_by_me(thief.member(Kind::Device)));
    net2.append_ok("mac", |s| s.propose_add_by_me(thief2.member(Kind::Device)));
    let first_at = net2.c("mac").s.roster().unwrap().len();
    let o1 = old_format_entry(&mut net2, "mac", &thief);
    net2.publish("thief", DEFAULT_ROSTER_CONV, o1.bytes());
    net2.settle();
    let why1 = net2.c("mac").s.frozen().unwrap();
    assert!(why1.contains(&format!("第 {first_at} 条")) && why1.contains("thief（") && why1.contains("n ≥ 2"), "{why1}");

    // 紧接着垫一条合法条目后 thief2 在更后面再发一条旧格式：hold 仍停在 first_at / thief
    let now2 = net2.now_ms();
    let mac_id = clone_id(net2.c("mac").id());
    let pad = net2.c("mac").s.roster().unwrap().new_add(&mac_id, id("pad").member(Kind::Web), now2).unwrap();
    net2.publish("mac", DEFAULT_ROSTER_CONV, pad.bytes());
    net2.settle();
    let o2 = old_format_entry(&mut net2, "mac", &thief2);
    net2.publish("thief2", DEFAULT_ROSTER_CONV, o2.bytes());
    net2.settle();
    let r_mac = net2.c("mac").s.roster().unwrap();
    let hold = r_mac.old_format().unwrap();
    assert_eq!((hold.at, hold.by), (first_at, thief.fpr().0), "后续旧格式条目不能覆盖第一条");
    assert_eq!(net2.c("mac").logged("e2e_roster_old_format"), 1);

    // thief 自吊销（无在册下属）：直接 revoke 会报 TargetRevoked，冻结文案随之提示 rotate
    let self_rev = net2.c("mac").s.roster().unwrap().new_revoke(&thief, thief.fpr(), false, now2).unwrap();
    net2.publish("thief", DEFAULT_ROSTER_CONV, self_rev.bytes());
    net2.settle();
    assert!(matches!(
        net2.c("mac").s.propose_recovery_revoke(&rk2, thief.fpr(), true, None),
        Err(Error::Roster(RosterError::Rule(crate::Rule::TargetRevoked)))
    ));
    let why_self_rev = net2.c("mac").s.frozen().unwrap();
    assert!(why_self_rev.contains("目标已吊销失败") && why_self_rev.contains("pa recover rotate"), "{why_self_rev}");
    let nk2 = RecoveryKey::generate();
    net2.append_ok("mac", |s| s.propose_recovery_rotate(&rk2, &nk2));
    assert_eq!(net2.c("mac").s.frozen(), None, "换恢复密钥解除自吊销小偷留下的冻结");

    // 再测有在册下属时自吊销：文案提示连带吊销或 rotate，且连带吊销能解除
    let sub_add = net2.c("mac").s.roster().unwrap().new_add(&thief2, sub.member(Kind::Node), now2).unwrap();
    net2.publish("thief2", DEFAULT_ROSTER_CONV, sub_add.bytes());
    net2.settle();
    let o3 = old_format_entry(&mut net2, "mac", &thief2);
    let self_rev2 = net2.c("mac").s.roster().unwrap().new_revoke(&thief2, thief2.fpr(), false, now2).unwrap();
    net2.publish("thief2", DEFAULT_ROSTER_CONV, o3.bytes());
    net2.publish("thief2", DEFAULT_ROSTER_CONV, self_rev2.bytes());
    net2.settle();
    let why_sub = net2.c("mac").s.frozen().unwrap();
    assert!(why_sub.contains("子树里还有在册成员") && why_sub.contains("连带吊销"), "{why_sub}");
    net2.append_ok("mac", |s| s.propose_recovery_revoke(&nk2, thief2.fpr(), true, None));
    assert_eq!(net2.c("mac").s.frozen(), None);
}

/// 名册增长时，已认证签名者等名册表 `known_wait` 里已追平的序号必须及时清掉，未追平的保留（以前变异检查抓不到）。
#[test]
fn known_wait_cleaned_when_roster_grows() {
    let (mut net, _rk) = setup();
    let vps_fpr = fpr(&mut net, "vps");
    let to = [mem(&mut net, "mac", Kind::Device)];
    // 本地名册当前长度 2（序号 0、1）；node（vps）连续发两条声称 head.n = 2 和 head.n = 3 的信封，
    // node 不会把 mac 推入 RosterBehind，所以两条都会记进 mac 的 known_wait
    for want_n in [2u32, 3u32] {
        let ct = ctr(&mut net, "vps");
        let env = nseal(&mut net, "vps", "n/vps/chat", Class::Data, ct, Head { n: want_n, h: [7; 32] }, &to, "later");
        let m = Incoming { conv: "n/vps/chat", seq: i64::from(want_n), cseq: i64::from(want_n), from: "vps", body: &env };
        assert_eq!(net.c("mac").s.handle(&m), Handled::Retry);
    }
    assert!(net.c("mac").s.has_known_wait_for_test(2, vps_fpr));
    assert!(net.c("mac").s.has_known_wait_for_test(3, vps_fpr));

    // 名册长到长度 3（最高序号 2）：head.n = 2 已追到，必须从 known_wait 清掉；head.n = 3 还没追到，保留
    net.append_ok("mac", |s| s.propose_add_by_me(id("w1").member(Kind::Web)));
    assert!(!net.c("mac").s.has_known_wait_for_test(2, vps_fpr), "已追平的序号必须从 known_wait 清理");
    assert!(net.c("mac").s.has_known_wait_for_test(3, vps_fpr), "仍超前的序号保留原计时");

    // 名册再长到长度 4（最高序号 3）：head.n = 3 也必须清掉
    net.append_ok("mac", |s| s.propose_add_by_me(id("w2").member(Kind::Web)));
    assert!(net.c("mac").s.known_wait_is_empty_for_test(), "所有已追平条目都应清干净");
}

/// 自举时若名册会话里存在 0 个或多个由同一把恢复密钥管理的合法名册，必须报 `BootstrapRosters(n)` 拒绝钉住（以前变异检查抓不到）。
#[test]
fn bootstrap_rejects_multiple_matching_rosters() {
    let mut net = Net::new();
    let t0 = net.now_ms();
    let rk = RecoveryKey::generate();

    // 0 个匹配名册：报 BootstrapRosters(0)
    let other_g = Entry::genesis(&id("other"), &RecoveryKey::generate(), t0);
    net.publish("other", DEFAULT_ROSTER_CONV, other_g.bytes());
    net.open("boot0", id("boot0"), None, Open::bootstrap(clone_rk(&rk), &[])).unwrap();
    net.settle();
    assert!(matches!(net.run(Job::bootstrap("boot0")).err(), Some(Error::BootstrapRosters(0))));
    assert_eq!(net.c("boot0").s.pinned_genesis(), None);

    // 第 1 个匹配名册：创世直接用 rk
    let g1 = Entry::genesis(&id("old1"), &rk, t0);
    net.publish("old1", DEFAULT_ROSTER_CONV, g1.bytes());

    // 第 2 个匹配名册：创世用 rk0，再换钥成同一把 rk
    let rk0 = RecoveryKey::generate();
    let old2 = id("old2");
    let g2 = Entry::genesis(&old2, &rk0, t0);
    let mut r2 = Roster::new(g2.hash());
    r2.apply(g2.bytes()).unwrap();
    let rot = r2.new_recovery(&rk0, &rk, t0).unwrap();
    net.publish("old2", DEFAULT_ROSTER_CONV, g2.bytes());
    net.publish("old2", DEFAULT_ROSTER_CONV, rot.bytes());

    net.open("boot2", id("boot2"), None, Open::bootstrap(clone_rk(&rk), &[])).unwrap();
    net.settle();
    assert!(matches!(net.run(Job::bootstrap("boot2")).err(), Some(Error::BootstrapRosters(2))));
    assert_eq!(net.c("boot2").s.pinned_genesis(), None, "匹配到多个名册时绝不能任选一个钉住");
}

/// 新成员配对期间若名册处于旧格式冻结，`join_poll` 必须等待（不钉住落盘、不发确认），`join_progress` 暴露冻结原因；
/// 恢复密钥解除冻结后配对自动完成（以前变异检查抓不到）。
#[test]
fn join_waits_for_old_format_freeze_to_lift() {
    let (mut net, rk) = setup();
    let thief = id("thief");
    net.append_ok("mac", |s| s.propose_add_by_me(thief.member(Kind::Device)));

    let pid = id("phone");
    let code = PairCode::new(&pid, Kind::Device, DEFAULT_CODE_TTL, net.now_ms()).unwrap();
    // 先发一条名册头超前的欢迎并让 phone 轮询一次，写入 last_err = "名册还没追到欢迎里的名册头"
    let g = genesis(&mut net, "mac");
    let mac_fpr = fpr(&mut net, "mac").0;
    let ahead_w = crate::pair::Welcome::new(&code, g, Head { n: 99, h: [5; 32] }, mac_fpr);
    net.publish("mac", &pair_conv("phone"), &ahead_w.to_bytes());
    net.open("phone", pid, None, Open::join(code.clone(), &["d/x"])).unwrap();
    net.settle();
    assert_eq!(net.c("phone").s.join_poll().unwrap(), Step::Wait);
    assert!(net.c("phone").s.join_progress().unwrap().last_err.as_deref().is_some_and(|e| e.contains("还没追到")));

    let t = net.c("mac").s.accept_start(&code, Kind::Device, AcceptBy::Me, false).unwrap();
    // mac 把真正的 add(phone) 发上链并收到 phone 的等待后发真欢迎，紧接着小偷塞一条旧格式条目让名册冻结
    assert_eq!(net.c("mac").s.accept_poll(t).unwrap(), Step::SubscribeReplay { conv: pair_conv("phone") });
    net.c("mac").subscribe_replay(&pair_conv("phone"));
    net.settle();
    let Step::Publish { conv: pconv, body: sync } = net.c("mac").s.accept_poll(t).unwrap() else { panic!() };
    net.publish("mac", &pconv, &sync);
    net.settle();
    let Step::Publish { conv: rconv, body: add_body } = net.c("mac").s.accept_poll(t).unwrap() else { panic!() };
    net.publish("mac", &rconv, &add_body);
    let o = Entry::build(
        4,
        Entry::parse(&add_body).unwrap().hash(),
        net.now_ms(),
        EntryBody::Add { member: id("junk").member(Kind::Node) },
        thief.fpr().0,
        &[&thief],
    )
    .unwrap();
    net.publish("thief", DEFAULT_ROSTER_CONV, o.bytes());
    net.settle();
    let Step::Publish { conv: wconv, body: wbody } = net.c("mac").s.accept_poll(t).unwrap() else { panic!() };
    net.publish("mac", &wconv, &wbody);
    net.settle();

    // phone 收到真欢迎且名册已重放到 add(phone)，但处于旧格式冻结：必须等待，且 join_progress 优先显示冻结而非旧的 NotCaughtUp
    assert_eq!(net.c("phone").s.join_poll().unwrap(), Step::Wait, "旧格式冻结期间不能完成核对钉住");
    assert_eq!(net.c("phone").s.pinned_genesis(), None, "解除冻结前不能把创世落盘");
    let prog = net.c("phone").s.join_progress().expect("join 模式有进度");
    assert_eq!(prog.welcomes, 2);
    assert!(prog.last_err.as_deref().is_some_and(|e| e.contains("名册已冻结")), "{prog:?}");

    // 恢复密钥吊销小偷解除冻结：phone 和 mac 双双完成配对
    net.append_ok("mac", |s| s.propose_recovery_revoke(&rk, thief.fpr(), true, None));
    let mut jobs = [Job::join("phone"), Job::accept("mac", t)];
    net.drive(&mut jobs);
    let [j, a] = jobs;
    assert_eq!(j.ok().joined().kind, Kind::Device);
    assert_eq!(a.ok().rec().member.cid, "phone");
    assert!(net.c("phone").s.pinned_genesis().is_some());
}

/// 回归：
/// 1) 同名册失守 device 抢先以更高权限 `Kind::Device` 添加 `box` 并完成欢迎与 `PairAck` 后，
///    诚实 `mac` 按 `Kind::Node`（或 `allow_other = false`）跑 `accept` 必须报 `KeyMismatch` / `AddedByOther`，绝不能因已有 `PairAck` 静默返回 `Done`；
/// 2) 非在册 `Device`（如 `vps` 节点或已吊销设备）调 `AcceptBy::Me` 在 `CatchUp` 即被 `BadSigner` 拦下；
/// 3) 成员已由恢复密钥在册（甚至已有 `PairAck`）但名册处于旧格式冻结时，`AcceptBy::Recovery` 报 `Frozen` 且不误打 `e2e_rewelcome`。
#[test]
fn accept_plan_checks_kind_adder_signer_and_freeze_before_prior_ack() {
    let (mut net, rk) = setup();
    let _ = pair_new(&mut net, "mac", "thief", Kind::Device, &[]);

    // 1. thief 拿到配对码，抢先把申请 node 的 box 加成全权限 device 并完成配对（sys/pair/box 上已有合法 PairAck）
    let bid = id("box");
    let code = PairCode::new(&bid, Kind::Node, DEFAULT_CODE_TTL, net.now_ms()).unwrap();
    net.open("box", bid, None, Open::join(code.clone(), &[])).unwrap();
    let tt = net.c("thief").s.accept_start(&code, Kind::Device, AcceptBy::Me, false).unwrap();
    let mut jobs = [Job::join("box"), Job::accept("thief", tt)];
    net.drive(&mut jobs);
    let [jb, ab] = jobs;
    assert_eq!(jb.ok().joined().kind, Kind::Device);
    let _ = ab.ok();

    // mac 按用户确认的 Kind::Node 执行 accept：必须报 KeyMismatch，不能被已有的 PairAck 短路成 Done
    let tm_kind = net.c("mac").s.accept_start(&code, Kind::Node, AcceptBy::Me, false).unwrap();
    assert!(matches!(net.run(Job::accept("mac", tm_kind)).err(), Some(Error::KeyMismatch { kind: Kind::Device, .. })));
    // mac 即便传 Kind::Device，只要 allow_other = false，仍必须报 AddedByOther（box 挂在 thief 名下）
    let tm_other = net.c("mac").s.accept_start(&code, Kind::Device, AcceptBy::Me, false).unwrap();
    assert!(matches!(net.run(Job::accept("mac", tm_other)).err(), Some(Error::AddedByOther { .. })));

    // 2. node（vps）以 AcceptBy::Me 跑 accept（哪怕 allow_other = true）：必须在 CatchUp 就按 BadSigner 拒掉
    let tv_bad = net.c("vps").s.accept_start(&code, Kind::Device, AcceptBy::Me, true).unwrap();
    assert!(matches!(net.run(Job::accept("vps", tv_bad)).err(), Some(Error::Roster(RosterError::BadSigner))));

    // 3. 恢复密钥已加过 phone（含无 PairAck 和有 PairAck 两种），随后旧格式冻结：AcceptBy::Recovery 报 Frozen 且不打 Rewelcome
    let pid = id("phone");
    let pcode = PairCode::new(&pid, Kind::Device, DEFAULT_CODE_TTL, net.now_ms()).unwrap();
    let tp1 = net.c("mac").s.accept_start(&pcode, Kind::Device, AcceptBy::Recovery(clone_rk(&rk)), false).unwrap();
    assert!(net.run(Job::accept("mac", tp1)).out.is_none());
    net.c("mac").s.accept_cancel(tp1);

    let thief_id = clone_id(net.c("thief").id());
    let o = old_format_entry(&mut net, "mac", &thief_id);
    net.publish("thief", DEFAULT_ROSTER_CONV, o.bytes());
    net.settle();

    let tp_frozen = net.c("mac").s.accept_start(&pcode, Kind::Device, AcceptBy::Recovery(clone_rk(&rk)), false).unwrap();
    assert!(matches!(net.run(Job::accept("mac", tp_frozen)).err(), Some(Error::Frozen(_))));
    assert_eq!(net.c("mac").logged("e2e_rewelcome"), 0, "冻结拒发欢迎时不能误打 Rewelcome");

    // 即便配对会话里已经有 phone 早先签的 PairAck，名册仍冻结时也不能返回 Done
    let ack = crate::pair::PairAck::create(&pid, genesis(&mut net, "mac"), net.c("mac").head());
    net.publish("phone", &pair_conv("phone"), &ack);
    net.settle();
    let tp_frozen_ack = net.c("mac").s.accept_start(&pcode, Kind::Device, AcceptBy::Recovery(clone_rk(&rk)), false).unwrap();
    assert!(matches!(net.run(Job::accept("mac", tp_frozen_ack)).err(), Some(Error::Frozen(_))));
}

/// 回归：
/// 1) 作恶 Hub 虚报很大的 `last_seq` 扣留尾帧时，超时、触发 `Frozen`、收到 `on_welcome(None)` 或 `Session` 析构都不会吞掉 `e2e_roster_old_format`；
/// 2) 异步通道里名册消息先于 `on_welcome` 到达时，`on_welcome` 当场补发未解除告警；
/// 3) 同一次启动重放经历「旧格式 → 解除 → 再次旧格式未解除」时，同时发出 `resolved` 和 `old_format`；
/// 4) 初始重放追平后，重连期间的新旧格式攻击立即告警；
/// 5) `Mode::Bootstrap` 遇到旧格式冻结时照发 `e2e_roster_old_format`，且 `!need_add` 在未解冻时报 `Frozen`、不落盘高水位。
#[test]
fn pending_old_format_never_swallowed_and_bootstrap_handles_freeze() {
    use std::sync::{Arc, Mutex};

    let mac = id("mac");
    let thief = id("thief");
    let rk = RecoveryKey::generate();
    let t0 = 1_795_000_000_000i64;
    let g0 = Entry::genesis(&mac, &rk, t0);
    let mut r = Roster::new(g0.hash());
    r.apply(g0.bytes()).unwrap();
    let a1 = r.new_add(&mac, thief.member(Kind::Device), t0).unwrap();
    r.apply(a1.bytes()).unwrap();
    let o1 = Entry::build(2, a1.hash(), t0, EntryBody::Add { member: id("j1").member(Kind::Node) }, thief.fpr().0, &[&thief]).unwrap();

    let make_session = |events: Arc<Mutex<Vec<String>>>, clock: Clock| {
        let evs = events.clone();
        TestSession::open(
            clone_id(&mac),
            Some(&new_state("mac", Some(&g0))),
            Box::new(crate::store::MemStore::new()),
            Config {
                roster_conv: DEFAULT_ROSTER_CONV.to_owned(),
                mode: Mode::Member,
                clock,
                events: Some(Box::new(move |ev| evs.lock().unwrap().push(ev.name().to_owned()))),
            },
        )
        .unwrap()
    };
    let feed = |s: &mut TestSession, seq: i64, e: &Entry| {
        s.handle(&Incoming { conv: DEFAULT_ROSTER_CONV, seq, cseq: seq, from: "mac", body: e.bytes() });
    };

    let base_time = UNIX_EPOCH + Duration::from_millis(t0 as u64);
    // 1a. 裸 Session：不直接调 caught_up()，完全照冻结短路轮询（只看 frozen()）+ 喂业务信封 + 拨钟 30 分钟，
    //     on_envelope 开头的 poll_timers 必须在满 ROSTER_WAIT 后发出 e2e_roster_old_format
    let clk = TestClock::new(base_time);
    let evs = Arc::new(Mutex::new(Vec::new()));
    let mut s = make_session(evs.clone(), clk.clock());
    s.on_welcome(Some(100));
    feed(&mut s, 1, &g0);
    feed(&mut s, 2, &a1);
    feed(&mut s, 3, &o1);
    assert!(s.frozen().is_some());
    assert!(!evs.lock().unwrap().iter().any(|n| n == "e2e_roster_old_format"));
    let dummy_env = Incoming { conv: "d/x", seq: 1, cseq: 1, from: "thief", body: b"not-even-parsed-while-frozen" };
    for step in 0..30 {
        if step < 2 {
            clk.shift(Duration::from_secs(50));
            assert_eq!(s.handle(&dummy_env), Handled::Retry);
            if step == 0 {
                assert!(!evs.lock().unwrap().iter().any(|n| n == "e2e_roster_old_format"), "未满 ROSTER_WAIT 先暂存");
            }
        } else {
            clk.shift(Duration::from_secs(60));
            assert!(s.frozen().is_some());
            assert_eq!(s.handle(&dummy_env), Handled::Retry);
        }
    }
    assert_eq!(evs.lock().unwrap().iter().filter(|n| n.as_str() == "e2e_roster_old_format").count(), 1);

    // 1b. 未到超时就断连析构：Drop 保底发出 e2e_roster_old_format
    let evs_drop = Arc::new(Mutex::new(Vec::new()));
    {
        let mut s_drop = make_session(evs_drop.clone(), TestClock::new(base_time).clock());
        s_drop.on_welcome(Some(100));
        feed(&mut s_drop, 1, &g0);
        feed(&mut s_drop, 2, &a1);
        feed(&mut s_drop, 3, &o1);
        assert_eq!(evs_drop.lock().unwrap().iter().filter(|n| n.as_str() == "e2e_roster_old_format").count(), 0);
    }
    assert_eq!(evs_drop.lock().unwrap().iter().filter(|n| n.as_str() == "e2e_roster_old_format").count(), 1);

    // 1c. 重连收到 on_welcome(None)：清掉 welcomed 并立即补发挂起告警
    let evs_none = Arc::new(Mutex::new(Vec::new()));
    let mut s_none = make_session(evs_none.clone(), TestClock::new(base_time).clock());
    s_none.on_welcome(Some(100));
    feed(&mut s_none, 1, &g0);
    feed(&mut s_none, 2, &a1);
    feed(&mut s_none, 3, &o1);
    s_none.on_welcome(None);
    assert_eq!(s_none.hub_roster_len(), None);
    assert_eq!(evs_none.lock().unwrap().iter().filter(|n| n.as_str() == "e2e_roster_old_format").count(), 1);

    // 2. 异步通道乱序：名册 seq 1..=3 先于 on_welcome(Some(3)) 到达，on_welcome 当场补发
    let evs_ooo = Arc::new(Mutex::new(Vec::new()));
    let mut s_ooo = make_session(evs_ooo.clone(), TestClock::new(base_time).clock());
    feed(&mut s_ooo, 1, &g0);
    feed(&mut s_ooo, 2, &a1);
    feed(&mut s_ooo, 3, &o1);
    s_ooo.on_welcome(Some(3));
    assert_eq!(evs_ooo.lock().unwrap().iter().filter(|n| n.as_str() == "e2e_roster_old_format").count(), 1);

    // 3 & 4. 启动重放「冻结 → 解除 → 再冻结未解除」，以及追平后重连期间的新攻击立即告警
    let thief2 = id("thief2");
    let a2 = r.new_add(&mac, thief2.member(Kind::Device), t0).unwrap();
    r.apply(a2.bytes()).unwrap();
    let rev1 = r.new_revoke(&rk, thief.fpr(), true, t0).unwrap();
    r.apply(rev1.bytes()).unwrap();
    let o2 = Entry::build(4, rev1.hash(), t0, EntryBody::Add { member: id("j2").member(Kind::Node) }, thief2.fpr().0, &[&thief2]).unwrap();
    let evs_seq = Arc::new(Mutex::new(Vec::new()));
    let mut s_seq = make_session(evs_seq.clone(), TestClock::new(base_time).clock());
    s_seq.on_welcome(Some(6));
    for (seq, e) in [(1, &g0), (2, &a1), (3, &o1), (4, &a2), (5, &rev1), (6, &o2)] {
        feed(&mut s_seq, seq, e);
    }
    {
        let log = evs_seq.lock().unwrap();
        assert_eq!(log.iter().filter(|n| n.as_str() == "e2e_roster_old_format_resolved").count(), 1);
        assert_eq!(log.iter().filter(|n| n.as_str() == "e2e_roster_old_format").count(), 1);
    }
    // 追平后再模拟重连（last_seq 变大）且新旧格式到达：因 initial_replay_done 已置位，当场告警不缓冲
    let rev2 = r.new_revoke(&rk, thief2.fpr(), true, t0).unwrap();
    r.apply(rev2.bytes()).unwrap();
    let thief3 = id("thief3");
    let a3 = r.new_add(&mac, thief3.member(Kind::Device), t0).unwrap();
    r.apply(a3.bytes()).unwrap();
    let o3 = Entry::build(6, a3.hash(), t0, EntryBody::Add { member: id("j3").member(Kind::Node) }, thief3.fpr().0, &[&thief3]).unwrap();
    feed(&mut s_seq, 7, &rev2);
    feed(&mut s_seq, 8, &a3);
    s_seq.on_welcome(Some(50));
    feed(&mut s_seq, 9, &o3);
    assert_eq!(evs_seq.lock().unwrap().iter().filter(|n| n.as_str() == "e2e_roster_old_format").count(), 2, "运行期重连后的新攻击立即告警");

    // 5. Mode::Bootstrap：已在册（!need_add，例如上次自举 add 是 n = 1）但名册随后因旧格式冻结时，
    //    发 e2e_roster_old_format、报专门的 BootstrapOldFormatFrozen、不写高水位；按错误提示在本 Bootstrap Session 上调
    //    propose_recovery_revoke 生效解冻后，再调 bootstrap_poll 即可成功钉住落盘！
    let mut net = Net::new();
    let boot_id = id("boot-mac");
    let mut rb = Roster::new(g0.hash());
    rb.apply(g0.bytes()).unwrap();
    let add_boot = rb.new_add(&rk, boot_id.member(Kind::Device), t0).unwrap();
    rb.apply(add_boot.bytes()).unwrap();
    let ob = Entry::build(2, add_boot.hash(), t0, EntryBody::Add { member: id("jb").member(Kind::Node) }, mac.fpr().0, &[&mac]).unwrap();
    for e in [&g0, &add_boot, &ob] {
        net.publish("mac", DEFAULT_ROSTER_CONV, e.bytes());
    }
    net.open("boot-mac", boot_id, None, Open::bootstrap(clone_rk(&rk), &["d/x"])).unwrap();
    net.settle();
    let err = net.run(Job::bootstrap("boot-mac")).err().expect("冻结未解不能直接钉住");
    assert!(matches!(&err, Error::BootstrapOldFormatFrozen(_)), "{err:?}");
    assert!(err.to_string().contains("propose_recovery_revoke"), "{err}");
    assert!(!err.to_string().contains("propose_recovery_rotate"), "签名者是在册 device：只给吊销这一条路：{err}");
    assert_eq!(net.c("boot-mac").logged("e2e_roster_old_format"), 1);
    assert_eq!(net.c("boot-mac").s.pinned_genesis(), None, "冻结未解除前自举不能钉住");
    assert_eq!(net.c("boot-mac").s.high_water(), None, "冻结未解除前自举不能落盘高水位");

    // 照提示在同一个自举状态机上发 n ≥ 2 的恢复吊销，生效解冻后再跑 bootstrap_poll 完成钉住
    net.append_ok("boot-mac", |s| s.propose_recovery_revoke(&rk, mac.fpr(), true, None));
    let done = net.run(Job::bootstrap("boot-mac")).ok().rec();
    assert_eq!(done.member.cid, "boot-mac");
    assert!(net.c("boot-mac").s.pinned_genesis().is_some());
    assert!(net.c("boot-mac").s.high_water().is_some());
    net.send("boot-mac", "d/x", Class::Data, "recovered").unwrap();
}

/// 自举已在册、名册因旧格式冻结时，`BootstrapOldFormatFrozen` 的下一步按签名者给。签名者是恢复密钥（真 v2.2 名册多半是这样）
/// 或已自吊销、子树里没有在册成员时，要调 `propose_recovery_rotate`，不能说「吊销失守设备」；照提示换恢复密钥、生效解冻后，
/// `bootstrap_poll` 照常钉住。签名者是在册 device 的情形见 `pending_old_format_never_swallowed_and_bootstrap_handles_freeze`。
#[test]
fn bootstrap_old_format_frozen_hint_follows_signer() {
    let mac = id("mac");
    let rk = RecoveryKey::generate();
    let t0 = 1_795_000_000_000i64;
    let g0 = Entry::genesis(&mac, &rk, t0);
    let bootstrap_frozen = |boot: &Identity, entries: &[&Entry]| {
        let mut net = Net::new();
        for e in entries {
            net.publish("mac", DEFAULT_ROSTER_CONV, e.bytes());
        }
        net.open(boot.cid(), clone_id(boot), None, Open::bootstrap(clone_rk(&rk), &["d/x"])).unwrap();
        net.settle();
        let err = net.run(Job::bootstrap(boot.cid())).err().expect("冻结没解不能钉住");
        assert!(matches!(&err, Error::BootstrapOldFormatFrozen(_)), "{err:?}");
        assert_eq!(net.c(boot.cid()).s.pinned_genesis(), None, "冻结没解不能钉住");
        (net, err.to_string())
    };

    // 1. 旧格式条目是恢复密钥签的：只给换恢复密钥这条路；照做之后 bootstrap_poll 钉住
    let boot_a = id("boot-a");
    let mut ra = Roster::new(g0.hash());
    ra.apply(g0.bytes()).unwrap();
    let add_a = ra.new_add(&rk, boot_a.member(Kind::Device), t0).unwrap();
    ra.apply(add_a.bytes()).unwrap();
    let old_a = Entry::build(2, add_a.hash(), t0, EntryBody::Add { member: id("ja").member(Kind::Node) }, rk.rfpr(), &[&rk]).unwrap();
    assert!(ra.apply(old_a.bytes()).is_err() && ra.old_format().is_some(), "恢复密钥签的旧格式条目也冻结");
    let (mut net_a, msg) = bootstrap_frozen(&boot_a, &[&g0, &add_a, &old_a]);
    assert!(msg.contains("签名者是恢复密钥"), "{msg}");
    assert!(msg.contains("propose_recovery_rotate"), "{msg}");
    assert!(!msg.contains("propose_recovery_revoke") && !msg.contains("失守"), "签名者是恢复密钥，没有失守的 device 可吊销：{msg}");
    let rk2 = RecoveryKey::generate();
    net_a.append_ok("boot-a", |s| s.propose_recovery_rotate(&rk, &rk2));
    let done = net_a.run(Job::bootstrap("boot-a")).ok().rec();
    assert_eq!(done.member.cid, "boot-a");
    assert!(net_a.c("boot-a").s.pinned_genesis().is_some(), "换恢复密钥生效解冻后照常钉住");

    // 2. 旧格式条目是 mac 签的，之后 mac 自吊销；boot 是恢复密钥加的，mac 的子树里没有在册成员：再吊销会失败，只给换恢复密钥
    let boot_c = id("boot-c");
    let mut rc = Roster::new(g0.hash());
    rc.apply(g0.bytes()).unwrap();
    let add_c = rc.new_add(&rk, boot_c.member(Kind::Device), t0).unwrap();
    rc.apply(add_c.bytes()).unwrap();
    let old_c = Entry::build(2, add_c.hash(), t0, EntryBody::Add { member: id("jc").member(Kind::Node) }, mac.fpr().0, &[&mac]).unwrap();
    assert!(rc.apply(old_c.bytes()).is_err());
    let self_rev = rc.new_revoke(&mac, mac.fpr(), false, t0).unwrap();
    rc.apply(self_rev.bytes()).unwrap();
    assert!(rc.old_format().is_some(), "签名者自吊销不解除冻结");
    let (_net_c, msg) = bootstrap_frozen(&boot_c, &[&g0, &add_c, &old_c, &self_rev]);
    assert!(msg.contains("propose_recovery_rotate") && msg.contains("再吊销会失败"), "{msg}");
    assert!(!msg.contains("propose_recovery_revoke") && !msg.contains("失守"), "{msg}");
}

/// `rename` / `hard_link` 已经成功之后目录 `fsync` 失败：
/// 1) link 身份文件之后的目录 `fsync` 失败，`create_first_device_with_warnings` 不报错丢掉恢复密钥，告警放在返回值里
///    （写状态之后的目录 `fsync` 失败照旧报错中止，见 store 的 `create_dir_fsync_failure_policy`）；
/// 2) `seal` 不回滚内存 `sent[conv]`、只发 `Event::StateError`，崩溃重启后接着发 `Class::Action` 不会触发 `ActionGap`；
/// 3) `EINVAL` / `ENOTSUP`（`InvalidInput` / `Unsupported`）当「不支持目录 fsync」在同一个 `DirStore` 上只报一次，而 `EIO` 每次都报。
#[test]
fn dir_fsync_failure_emits_state_error_without_rollback() {
    use std::sync::{Arc, Mutex};

    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            crate::store::set_test_sync_dir_err(None);
        }
    }
    let _guard = Guard;

    let tmp = tempfile::tempdir().unwrap();
    let mac_dir = tmp.path().join("mac");
    let vps_dir = tmp.path().join("vps");

    // 1. link 身份文件之后目录 fsync 报 EIO：照样成功返回恢复密钥、带一条告警，身份与状态均已落盘
    crate::store::set_test_sync_dir_err_after("identity.json", || io::Error::from_raw_os_error(libc::EIO));
    let created = crate::create_first_device_with_warnings(&mac_dir, "mac", 1_795_000_000_000).expect("身份已落盘，不能丢掉恢复密钥");
    assert_eq!(created.warnings.len(), 1, "{:?}", created.warnings);
    let (mac_id, rk, g0) = created.value;
    let vps_id = crate::create_member(&vps_dir, "vps").unwrap();
    crate::store::set_test_sync_dir_err(None);

    let mut r = Roster::new(g0.hash());
    r.apply(g0.bytes()).unwrap();
    let add_vps = r.new_add(&mac_id, vps_id.member(Kind::Node), 1_795_000_000_000).unwrap();
    r.apply(add_vps.bytes()).unwrap();
    let _ = rk;

    let open_mac = |evs: Arc<Mutex<Vec<String>>>| {
        let mut s = TestSession::open_dir(
            &mac_dir,
            Config { events: Some(Box::new(move |ev| evs.lock().unwrap().push(ev.name().to_owned()))), ..Config::default() },
        )
        .unwrap();
        s.on_welcome(Some(2));
        s.handle(&Incoming { conv: DEFAULT_ROSTER_CONV, seq: 1, cseq: 1, from: "mac", body: g0.bytes() });
        s.handle(&Incoming { conv: DEFAULT_ROSTER_CONV, seq: 2, cseq: 2, from: "mac", body: add_vps.bytes() });
        s
    };

    // 2. EIO：连续两次 seal 都成功返回密文，每次都发 StateError；模拟崩溃重启后再发第二条 Action，节点收两条都不报 ActionGap
    let evs1 = Arc::new(Mutex::new(Vec::new()));
    let mut s_mac = open_mac(evs1.clone());
    evs1.lock().unwrap().clear();
    crate::store::set_test_sync_dir_err(Some(|| io::Error::other("disk dir sync io error")));
    let act1 = s_mac.seal("n/vps/cmd", Class::Action, b"k1").expect("rename 已成功，seal 不能报错回滚");
    let _ = s_mac.seal("d/notes", Class::Data, b"d1").unwrap();
    assert_eq!(evs1.lock().unwrap().iter().filter(|n| n.as_str() == "e2e_state_err").count(), 2, "非不支持类错误每次都告警");
    drop(s_mac); // 模拟重启

    crate::store::set_test_sync_dir_err(None);
    let evs2 = Arc::new(Mutex::new(Vec::new()));
    let mut s_mac2 = open_mac(evs2);
    let act2 = s_mac2.seal("n/vps/cmd", Class::Action, b"k2").unwrap();

    // vps 依次收 act1、act2：prev_ctr 完全衔接，不报 ActionGap
    let mut s_vps =
        TestSession::open(vps_id, Some(&new_state("vps", Some(&g0))), Box::new(crate::store::MemStore::new()), Config::default()).unwrap();
    s_vps.on_welcome(Some(2));
    s_vps.handle(&Incoming { conv: DEFAULT_ROSTER_CONV, seq: 1, cseq: 1, from: "mac", body: g0.bytes() });
    s_vps.handle(&Incoming { conv: DEFAULT_ROSTER_CONV, seq: 2, cseq: 2, from: "mac", body: add_vps.bytes() });
    assert!(matches!(s_vps.handle(&Incoming { conv: "n/vps/cmd", seq: 1, cseq: 1, from: "mac", body: &act1 }), Handled::Deliver(_)));
    assert!(matches!(s_vps.handle(&Incoming { conv: "n/vps/cmd", seq: 2, cseq: 2, from: "mac", body: &act2 }), Handled::Deliver(_)));
    assert_eq!(s_vps.stats().rejected(RejectReason::ActionGap), 0);

    // 3. EINVAL / ENOTSUP（文件系统不支持目录 fsync）：连续多次落盘只告警 1 次
    drop(s_mac2);
    let evs3 = Arc::new(Mutex::new(Vec::new()));
    crate::store::set_test_sync_dir_err(Some(|| io::Error::new(io::ErrorKind::InvalidInput, "EINVAL on dir fsync")));
    let mut s_mac3 = open_mac(evs3.clone());
    evs3.lock().unwrap().clear();
    for _ in 0..5 {
        s_mac3.seal("d/notes", Class::Data, b"ok").unwrap();
    }
    assert_eq!(evs3.lock().unwrap().iter().filter(|n| n.as_str() == "e2e_state_err").count(), 1, "不支持目录 fsync 只告警一次");
}

/// 旧格式冻结期间，基于创世预览 `seen = Some(head_0)` 生成的 `n = 1` 恢复提案不能解除冻结，
/// `Session::propose` 必须按 `Frozen` 拦下；改按当前名册头（`seen = None`，`n ≥ 2`）签发即可一并吊销并解冻。
#[test]
fn propose_rejects_n1_recovery_entry_during_old_format_freeze() {
    let (mut net, rk) = setup();
    let mac_fpr = fpr(&mut net, "mac");
    let head0 = net.c("mac").s.roster().unwrap().head_at(0).unwrap();
    let thief = id("thief");
    net.append_ok("mac", |s| s.propose_add_by_me(thief.member(Kind::Device)));
    let o = old_format_entry(&mut net, "mac", &thief);
    net.publish("thief", DEFAULT_ROSTER_CONV, o.bytes());
    net.settle();

    assert!(
        matches!(net.c("vps").s.propose_recovery_revoke(&rk, mac_fpr, true, Some(head0)), Err(Error::Frozen(_))),
        "n = 1 的恢复条目生效后解不开旧格式冻结，必须在生成时拦住"
    );
    net.append_ok("vps", |s| s.propose_recovery_revoke(&rk, thief.fpr(), true, None));
    assert_eq!(net.c("vps").s.frozen(), None);
}

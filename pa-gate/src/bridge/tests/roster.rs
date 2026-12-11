//! `E2eRoster` / `E2eIdentity` 不经 Hub：测试名册的条目直接喂进去，看 `pa-link` 读到的名册视图、状态、`changes()`，
//! 以及 Link 报的名册头、分叉证据怎么处理。同步停了（pump 结束、锁中毒）、事件回调里再调名册也在这里；
//! 只有 pump 在处理途中 panic 那一个用例要真的 Hub 推条目。

#![allow(clippy::unwrap_used)]

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, SystemTime};

use pa_client::mailbox::{Client, Config, Msg, Streams};
use pa_e2e::{
    Class, Event, Header, HighWaterStore, Identity, Incoming, Kind as EKind, MemStore, MemberConfig, MemberSession, SharedRoster,
    SharedRosterConfig,
};
use pa_link::traits::{LocalIdentity, Roster};
use pa_link::{Fpr, Kind, RosterHead, RosterState};

use super::common::*;
use crate::bridge::roster::{E2eIdentity, E2eRoster};

fn clone_id(id: &Identity) -> Identity {
    let (s, k) = id.secret_bytes();
    Identity::from_secret(id.cid(), &s, &k).unwrap()
}

fn fpr(id: &Identity) -> Fpr {
    Fpr(id.fpr().0)
}

/// `changes()` 从上次看过以后有没有动过（看完记下）。
fn bumped(rx: &mut tokio::sync::watch::Receiver<u64>) -> bool {
    rx.has_changed().unwrap() && {
        rx.borrow_and_update();
        true
    }
}

/// 视图跟着 `SharedRoster` / `MemberSession` 走：喂条目之前是落后、只有创世；喂完、welcome 报齐了是追平；成员、指纹、种类、
/// KexPub 对得上；本地身份的种类按名册、私钥是成员自己的；吊销以后查不到；Hub 报名册会话更长了就是落后。每次变化 `changes()` 都动。
#[tokio::test]
async fn view_follows_e2e_session() {
    let mut r = TestRoster::new();
    let ia = Identity::generate("node-a").unwrap();
    let ib = Identity::generate("node-b").unwrap();
    r.add(ia.member(EKind::Node));
    r.add(ib.member(EKind::Node));
    let g = r.genesis().hash();
    let (shared, member) = r.open_single(clone_id(&ia));
    let roster = E2eRoster::from_shared(shared).unwrap();
    let mut rx = roster.changes();
    assert_eq!(roster.genesis(), g);
    assert_eq!(roster.state(), RosterState::Behind, "还没 welcome、没喂条目");
    assert_eq!(roster.head(), RosterHead { n: 0, acc: g }, "acc_0 = h_0");
    assert_eq!(roster.acc_at(0), Some(g));
    assert_eq!(roster.acc_at(1), None);
    assert!(roster.member("node-a").is_none());
    assert!(E2eIdentity::from_member(member.clone()).is_err(), "自己还不在册");
    feed_local(&roster, &r);
    assert!(bumped(&mut rx));
    assert_eq!(roster.state(), RosterState::CaughtUp);
    let head = roster.head();
    assert_eq!(head.n, 2, "创世、加 a、加 b");
    assert_eq!(roster.acc_at(2), Some(head.acc));
    assert_eq!(roster.acc_at(3), None);
    let ma = roster.member("node-a").unwrap();
    assert_eq!((ma.cid.as_str(), ma.kind, ma.fpr, ma.kex_pub), ("node-a", Kind::Node, fpr(&ia), ia.member(EKind::Node).kex_pub));
    assert_eq!(roster.member_by_fpr(&fpr(&ib)).unwrap().cid, "node-b");
    assert_eq!(roster.member("dev").unwrap().kind, Kind::Device);
    assert!(!roster.kex_clash(&ma.kex_pub));
    let me = E2eIdentity::from_member(member.clone()).unwrap();
    assert_eq!((me.cid(), me.kind()), ("node-a", Kind::Node));
    assert_eq!(*me.kex_secret(), *ia.secret_bytes().1);
    assert!(!format!("{me:?}").contains(&format!("{:?}", &ia.secret_bytes().1[..4])), "Debug 不打私钥");
    // 吊销 b
    let e = r.revoke(ib.fpr());
    roster.handle(&roster_msg(4, e.bytes()));
    assert!(bumped(&mut rx));
    assert!(roster.member("node-b").is_none() && roster.member_by_fpr(&fpr(&ib)).is_none());
    assert_eq!(roster.head().n, 3);
    // Hub 报名册会话有 10 条（本地才 4 条）：落后；报回 4 条：追平
    roster.on_welcome_seq(Some(10));
    assert!(bumped(&mut rx));
    assert_eq!(roster.state(), RosterState::Behind);
    roster.on_welcome_seq(Some(4));
    assert!(bumped(&mut rx));
    assert_eq!(roster.state(), RosterState::CaughtUp);
    // 自己被吊销以后：本地身份拿不到
    let e = r.revoke(ia.fpr());
    roster.handle(&roster_msg(5, e.bytes()));
    assert!(E2eIdentity::from_member(member).is_err());
}

/// Link 握手里报的名册头（`note_newer_head`）：device 报的更新的让本端落后，追上了就回到追平；node 报的、已吊销成员报的、
/// 明显是编的（比 Hub 上名册会话的条数多 16 条以上）都不理。
#[tokio::test]
async fn newer_head_over_link() {
    let mut r = TestRoster::new();
    let ia = Identity::generate("node-a").unwrap();
    let ib = Identity::generate("node-b").unwrap();
    let dev2 = Identity::generate("dev2").unwrap();
    r.add(ia.member(EKind::Node));
    r.add(ib.member(EKind::Node));
    r.add(dev2.member(EKind::Device));
    let (shared, _member) = r.open_single(clone_id(&ia));
    let roster = E2eRoster::from_shared(shared).unwrap();
    feed_local(&roster, &r);
    assert_eq!(roster.state(), RosterState::CaughtUp);
    let mut rx = roster.changes();
    rx.borrow_and_update();
    let head = roster.head();
    // device 报的是真名册头（下一条加 node-c），node 报的同一位置是编的哈希：不理，名册长到那里也不核对
    let ic = Identity::generate("node-c").unwrap();
    let e = r.add(ic.member(EKind::Node));
    let newer = head_after(head, &e);
    roster.note_newer_head(&fpr(&ib), RosterHead { n: newer.n, acc: [9; 32] });
    assert_eq!(roster.state(), RosterState::CaughtUp, "node 报的不理");
    roster.note_newer_head(&fpr(&dev2), RosterHead { n: head.n + 1 + 16, acc: [9; 32] });
    assert_eq!(roster.state(), RosterState::CaughtUp, "编的不理（Hub 上一共 {} 条）", head.n + 1);
    assert!(!bumped(&mut rx));
    roster.note_newer_head(&fpr(&dev2), newer);
    assert_eq!(roster.state(), RosterState::Behind, "device 报的更新的名册头：落后");
    assert!(bumped(&mut rx));
    roster.handle(&roster_msg(i64::from(head.n) + 2, e.bytes()));
    roster.on_welcome_seq(Some(i64::from(head.n) + 2));
    assert_eq!(roster.state(), RosterState::CaughtUp);
    assert!(bumped(&mut rx));
    let e = r.revoke_by_recovery(dev2.fpr());
    roster.handle(&roster_msg(i64::from(head.n) + 3, e.bytes()));
    roster.on_welcome_seq(Some(i64::from(head.n) + 3));
    roster.note_newer_head(&fpr(&dev2), RosterHead { n: roster.head().n + 1, acc: [9; 32] });
    assert_eq!(roster.state(), RosterState::CaughtUp);
}

/// Link 握手里的分叉证据（`note_fork`）：node 报的只告警；累积哈希其实一样的不算；device 报的冻结 Link，一直冻着。
#[tokio::test]
async fn fork_over_link() {
    let mut r = TestRoster::new();
    let ia = Identity::generate("node-a").unwrap();
    let ib = Identity::generate("node-b").unwrap();
    r.add(ia.member(EKind::Node));
    r.add(ib.member(EKind::Node));
    let (shared, _member) = r.open_single(clone_id(&ia));
    let roster = E2eRoster::from_shared(shared).unwrap();
    feed_local(&roster, &r);
    let mut rx = roster.changes();
    rx.borrow_and_update();
    let head = roster.head();
    let forked = RosterHead { n: 1, acc: [5; 32] };
    roster.note_fork(&fpr(&ib), forked);
    assert_eq!(roster.state(), RosterState::CaughtUp, "node 报的只告警");
    roster.note_fork(&Fpr(r.dev.fpr().0), head);
    assert_eq!(roster.state(), RosterState::CaughtUp, "和本地一样，不是分叉");
    assert!(!bumped(&mut rx));
    roster.note_fork(&Fpr(r.dev.fpr().0), forked);
    assert_eq!(roster.state(), RosterState::Frozen);
    assert!(bumped(&mut rx));
    roster.on_welcome_seq(Some(3));
    assert_eq!(roster.state(), RosterState::Frozen, "一直冻着");
}

type Events = Arc<Mutex<Vec<Event>>>;

/// 给 `SharedRoster` / `MemberSession` 用的时钟：系统时间加上拨过的秒数。
#[derive(Clone, Default)]
struct Shift(Arc<AtomicU64>);

impl Shift {
    fn clock(&self) -> pa_e2e::Clock {
        let s = self.0.clone();
        Arc::new(move || SystemTime::now() + Duration::from_secs(s.load(Ordering::SeqCst)))
    }

    fn add(&self, d: Duration) {
        self.0.fetch_add(d.as_secs(), Ordering::SeqCst);
    }
}

/// 带事件回调（记进返回的 `Events`）、时钟可拨的共享名册 + 成员会话。
fn session_ev(r: &TestRoster, id: Identity, clock: &Shift) -> (Arc<SharedRoster>, Arc<MemberSession>, Events) {
    let ev = Events::default();
    let sink_sh = ev.clone();
    let sink_mem = ev.clone();
    let st = pa_e2e::new_state(id.cid(), Some(r.genesis()));
    let scfg = SharedRosterConfig {
        clock: clock.clock(),
        events: Some(Box::new(move |e: &Event| sink_sh.lock().unwrap().push(e.clone()))),
        ..SharedRosterConfig::default()
    };
    let mcfg = MemberConfig { clock: clock.clock(), events: Some(Box::new(move |e: &Event| sink_mem.lock().unwrap().push(e.clone()))) };
    let (shared, member) = SharedRoster::open_single_mem(id, Some(&st), Box::new(MemStore::new()), scfg, mcfg).unwrap();
    (shared, member, ev)
}

fn count(ev: &Events, name: &str) -> usize {
    ev.lock().unwrap().iter().filter(|e| e.name() == name).count()
}

/// 分叉冻结断言：有冻结原因、不算追平，`seal`（连 Action）、device 提案都报 Frozen，`EventSink` 收到一次 `RosterFork`。
fn assert_session_frozen(roster: &E2eRoster, shared: &SharedRoster, member: &MemberSession, ev: &Events) {
    assert_eq!(roster.state(), RosterState::Frozen);
    assert!(shared.frozen().is_some(), "SharedRoster 冻结");
    assert!(!member.status().unwrap().caught_up);
    let sealed = member.seal("d/chat", Class::Action, b"keystrokes");
    assert!(matches!(sealed, Err(pa_e2e::Error::Frozen(_))), "信封不能再封：{:?}", sealed.map(|b| b.len()));
    let ic = Identity::generate("node-c").unwrap();
    let p = member.propose_add_by_me(ic.member(EKind::Node));
    assert!(matches!(p, Err(pa_e2e::Error::Frozen(_))), "device 提案不能再发：{:?}", p.map(|p| p.hash()));
    assert_eq!(count(ev, "e2e_roster_fork"), 1, "经 EventSink 告警一次");
}

/// 在册 device 在 Link 握手里报的分叉证据，效果要和同样的名册头经它签的信封送进来一样：冻结且不收不发。
#[tokio::test]
async fn link_fork_freezes_session() {
    let mut r = TestRoster::new();
    let me = Identity::generate("dev2").unwrap();
    let ib = Identity::generate("node-b").unwrap();
    r.add(me.member(EKind::Device));
    r.add(ib.member(EKind::Node));
    let forked = RosterHead { n: 1, acc: [5; 32] };

    // Link：先是 node 报的（只告警），再是 device 报的（冻结）
    let (shared, member, ev) = session_ev(&r, clone_id(&me), &Shift::default());
    let roster = E2eRoster::from_shared(shared.clone()).unwrap();
    feed_local(&roster, &r);
    assert_eq!(roster.state(), RosterState::CaughtUp);
    roster.note_fork(&fpr(&ib), forked);
    assert_eq!(roster.state(), RosterState::CaughtUp, "node 报的不冻结");
    assert_eq!((count(&ev, "e2e_fork_claim"), count(&ev, "e2e_roster_fork")), (1, 0), "node 报的经 EventSink 告警（ForkClaim）");
    assert!(member.seal("d/chat", Class::Data, b"x").is_ok());
    roster.note_fork(&Fpr(r.dev.fpr().0), forked);
    assert_session_frozen(&roster, &shared, &member, &ev);
    roster.note_fork(&Fpr(r.dev.fpr().0), forked);
    assert_eq!(count(&ev, "e2e_roster_fork"), 1, "已经冻结了，同样的证据不再告警");

    // 对照：同一个 device 用信封带同样的名册头，结果一样
    let (shared2, member2, ev2) = session_ev(&r, clone_id(&me), &Shift::default());
    let roster2 = E2eRoster::from_shared(shared2.clone()).unwrap();
    feed_local(&roster2, &r);
    let h =
        Header { conv: "d/chat".into(), class: Class::Data, ctr: 1, prev_ctr: 0, ts_ms: now_ms(), head: pa_e2e::Head { n: 1, h: [5; 32] } };
    let to = vec![r.dev.member(EKind::Device), me.member(EKind::Device)];
    let env = pa_e2e::seal(&r.dev, &h, &to, b"hi").unwrap();
    let inc = Incoming { conv: "d/chat", seq: 1, cseq: 1, from: "dev", body: &env.bytes };
    assert_eq!(member2.handle(&inc), pa_e2e::Handled::Retry);
    assert_session_frozen(&roster2, &shared2, &member2, &ev2);
}

/// 在册 device 在 Link 握手里报的更新的名册头让共享名册与成员会话一起进入名册落后。
///
/// 只拦握手（`docs/specs/link-protocol.md` §3.2）：一直追不上、等满 `ROSTER_WAIT` 放弃以后，Link 看到的 `state()` 回到 `CaughtUp`
/// （本网关的 L4、`Dial`、Relay 信令、`idle_end` 照追平处理），但 `handshake_hold()` 一直为真、没确认（握手 `new` 拒、`resume`
/// 按 10 分钟上限），直到名册真的长到那一条。放弃以后完全不拦握手，被那一条吊销的成员就能一直新建、续上会话；
/// `state()` 一直报 `Behind`，已有会话上开新通道、入站 Relay 信令又都会被挡。
#[tokio::test]
async fn link_newer_head_holds_session() {
    let mut r = TestRoster::new();
    let me = Identity::generate("node-a").unwrap();
    r.add(me.member(EKind::Node));
    let clock = Shift::default();
    let (shared, member, ev) = session_ev(&r, clone_id(&me), &clock);
    let roster = E2eRoster::from_shared(shared.clone()).unwrap();
    feed_local(&roster, &r);
    // device 报的是真名册头：下一条（加 node-c）先造好，Hub 一直扣着
    let c = Identity::generate("node-c").unwrap();
    let e = r.add(c.member(EKind::Node));
    let newer = head_after(roster.head(), &e);
    roster.note_newer_head(&Fpr(r.dev.fpr().0), newer);
    assert_eq!(roster.state(), RosterState::Behind, "Link 落后");
    assert!(!member.status().unwrap().caught_up, "MemberSession 也落后");
    let sealed = member.seal("n/node-a/out", Class::Data, b"output");
    assert!(matches!(sealed, Err(pa_e2e::Error::RosterBehind)), "落后时不加密发送：{:?}", sealed.map(|b| b.len()));
    assert_eq!(count(&ev, "e2e_roster_behind"), 1);
    let behind = ev.lock().unwrap().iter().find(|e| e.name() == "e2e_roster_behind").cloned();
    assert!(matches!(behind, Some(Event::RosterBehind { head_n, local: 2, .. }) if head_n == newer.n), "{behind:?}");
    assert!(!roster.handshake_hold(), "真落后时看 state()，不另拦");
    // 一直追不上：等满 ROSTER_WAIT 放弃，照常收发，只拦握手
    clock.add(pa_e2e::ROSTER_WAIT + Duration::from_secs(1));
    assert_eq!(roster.state(), RosterState::CaughtUp, "放弃等它");
    assert!(roster.handshake_hold(), "放弃以后握手仍按落后");
    assert!(!roster.confirmed());
    assert_eq!(count(&ev, "e2e_roster_withheld"), 1);
    assert!(member.seal("n/node-a/out", Class::Data, b"output").is_ok());
    // 放弃过的名册头再报：不再落后、不重新等，握手照样拦
    roster.note_newer_head(&Fpr(r.dev.fpr().0), newer);
    assert_eq!(roster.state(), RosterState::CaughtUp);
    assert!(roster.handshake_hold());
    assert_eq!(count(&ev, "e2e_roster_behind"), 1);
    clock.add(pa_e2e::HOME_UNREACHABLE_AFTER);
    assert_eq!(roster.state(), RosterState::CaughtUp, "连着 home：不转 HomeUnreachable");
    assert!(roster.handshake_hold(), "不随时间解除");
    // 名册真的长到报的那一条：不再拦握手、确认（Link 当场收到通知）
    let mut rx = roster.changes();
    rx.borrow_and_update();
    let n = r.entries.len() as i64;
    assert_eq!(roster.handle(&roster_msg(n, e.bytes())), pa_e2e::Handled::Consumed);
    roster.on_welcome_seq(Some(n));
    assert_eq!(shared.head().map(|h| h.n), Some(newer.n));
    assert!(rx.has_changed().unwrap(), "条目到了要当场通知 Link");
    assert!(!roster.handshake_hold(), "条目到了");
    assert!(roster.confirmed());
}

// ═════════════ 名册同步停了 ═════════════

/// 连不上的信箱客户端（地址没人听）：`Inbox`、事件一直开着、什么也不交付，只用来起 `pump`。
fn idle_client(cid: &str) -> (Client, Streams) {
    let p = pa_client::Path::new("h", "ws://127.0.0.1:9/hub").unwrap();
    Client::start(Config::new(cid, fast_conn(vec![p], "idle"))).unwrap()
}

/// 起过的 `pump` 一个都不在跑了（被 abort、客户端停了正常返回、还没 poll 就丢掉），`state()` 报落后、`changes()` 动。
#[tokio::test]
async fn pump_end_reports_behind() {
    within(30, async {
        let mut r = TestRoster::new();
        let ia = Identity::generate("node-a").unwrap();
        r.add(ia.member(EKind::Node));
        let (shared, _member) = r.open_single(clone_id(&ia));
        let roster = E2eRoster::from_shared(shared).unwrap();
        feed_local(&roster, &r);
        assert_eq!(roster.state(), RosterState::CaughtUp, "没起过 pump：按 SharedRoster");
        let mut rx = roster.changes();
        rx.borrow_and_update();
        let (c1, s1) = idle_client("node-a");
        let p1 = tokio::spawn(roster.clone().pump(s1.inbox, s1.events));
        tokio::task::yield_now().await;
        assert_eq!(roster.state(), RosterState::CaughtUp, "pump 在跑");
        p1.abort();
        assert!(p1.await.unwrap_err().is_cancelled());
        assert_eq!(roster.state(), RosterState::Behind, "pump 被 abort 了还报追平");
        assert!(bumped(&mut rx), "pump 停了 changes() 要动");
        let (c2, s2) = idle_client("node-a");
        let p2 = tokio::spawn(roster.clone().pump(s2.inbox, s2.events));
        assert_eq!(roster.state(), RosterState::CaughtUp, "新的 pump 在跑");
        assert!(bumped(&mut rx), "pump 又起来了 changes() 也要动");
        let _ = c2.close().await;
        p2.await.unwrap();
        assert_eq!(roster.state(), RosterState::Behind, "pump 正常返回了还报追平");
        assert!(bumped(&mut rx), "pump 正常返回 changes() 要动");
        let (c3, s3) = idle_client("node-a");
        let f = roster.clone().pump(s3.inbox, s3.events);
        assert_eq!(roster.state(), RosterState::CaughtUp);
        drop(f);
        assert_eq!(roster.state(), RosterState::Behind, "没 poll 过就丢掉的 pump");
        let _ = c1.close().await;
        let _ = c3.close().await;
    })
    .await;
}

/// 事件回调 panic 不能把交付它的 pump 杀掉，接着同步下一条（吊销）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn callback_panic_does_not_kill_pump() {
    within(30, async {
        let hub = Hub::start().await;
        let mut r = TestRoster::new();
        let ia = Identity::generate("node-a").unwrap();
        r.add(ia.member(EKind::Node));
        let pubr = Publisher::start(vec![hub.path()], &hub.token);
        pubr.publish(&r.entries).await;
        let panics = Arc::new(AtomicU64::new(0));
        let p2 = panics.clone();
        let st = pa_e2e::new_state(ia.cid(), Some(r.genesis()));
        let sink = move |e: &Event| {
            if let Event::RosterApplied { added: Some((cid, ..)), .. } = e
                && cid == "node-c"
            {
                p2.fetch_add(1, Ordering::SeqCst);
                panic!("事件回调 panic（测试）");
            }
        };
        let scfg = SharedRosterConfig { events: Some(Box::new(sink)), ..SharedRosterConfig::default() };
        let (shared, _member) =
            SharedRoster::open_single_mem(clone_id(&ia), Some(&st), Box::new(MemStore::new()), scfg, MemberConfig::default()).unwrap();
        let roster = E2eRoster::from_shared(shared).unwrap();
        let mut cfg = Config::new("node-a", fast_conn(vec![hub.path()], &hub.token));
        cfg.replay = roster.replay_convs();
        let (client, s) = Client::start(cfg).unwrap();
        let pump = tokio::spawn(roster.clone().pump(s.inbox, s.events));
        wait_for("名册追平", secs(10), || roster.state() == RosterState::CaughtUp).await;
        let ic = Identity::generate("node-c").unwrap();
        let e = r.add(ic.member(EKind::Node));
        pubr.publish(&[e]).await;
        wait_for("回调在 node-c 生效时 panic 了", secs(10), || panics.load(Ordering::SeqCst) == 1).await;
        let e = r.revoke(ic.fpr());
        pubr.publish(&[e]).await;
        let synced = async {
            while roster.member("node-c").is_some() && !pump.is_finished() {
                tokio::time::sleep(ms(20)).await;
            }
        };
        let _ = tokio::time::timeout(secs(10), synced).await;
        assert!(!pump.is_finished(), "回调 panic 把 pump 杀掉了");
        assert!(roster.member("node-c").is_none(), "pump 活着，吊销同步到了");
        assert_eq!(roster.state(), RosterState::CaughtUp);
        pump.abort();
        let _ = client.close().await;
        let _ = pubr.c.close().await;
    })
    .await;
}

/// `armed` 以后高水位落盘时 panic 的存储：让 `SharedRoster::handle_roster` 在锁里 panic，锁中毒。
struct PanicHighStore(Arc<AtomicBool>);

impl HighWaterStore for PanicHighStore {
    fn load(&self) -> std::io::Result<Option<pa_e2e::Head>> {
        Ok(None)
    }

    fn save(&self, _: [u8; 32], _: pa_e2e::Head) -> std::io::Result<()> {
        assert!(!self.0.load(Ordering::SeqCst), "高水位落盘时 panic（测试）");
        Ok(())
    }
}

/// `SharedRoster::handle_roster` 在锁里 panic 以后（锁中毒），`state()` 报冻结，每秒一次的后台检查把变化发布出去。
#[tokio::test]
async fn poisoned_lock_reports_frozen() {
    within(30, async {
        let mut r = TestRoster::new();
        let ia = Identity::generate("node-a").unwrap();
        r.add(ia.member(EKind::Node));
        let armed = Arc::new(AtomicBool::new(false));
        let st = pa_e2e::new_state(ia.cid(), Some(r.genesis()));
        let scfg = SharedRosterConfig { high_store: Some(Box::new(PanicHighStore(armed.clone()))), ..SharedRosterConfig::default() };
        let (shared, _member) =
            SharedRoster::open_single_mem(clone_id(&ia), Some(&st), Box::new(MemStore::new()), scfg, MemberConfig::default()).unwrap();
        let roster = E2eRoster::from_shared(shared).unwrap();
        feed_local(&roster, &r);
        assert_eq!(roster.state(), RosterState::CaughtUp);
        let mut rx = roster.changes();
        rx.borrow_and_update();
        armed.store(true, Ordering::SeqCst);
        let ic = Identity::generate("node-c").unwrap();
        let seq = r.entries.len() as i64 + 1;
        let m = roster_msg(seq, r.add(ic.member(EKind::Node)).bytes());
        let r2 = roster.clone();
        assert!(std::thread::spawn(move || r2.handle(&m)).join().is_err(), "handle 在锁里 panic 了");
        assert_eq!(roster.state(), RosterState::Frozen, "锁中毒以后还报 {:?}", roster.state());
        // 锁中毒时 handshake_hold 为真、没确认（fail-closed；Link 先看到 Frozen，这里单独钉住契约）
        assert!(roster.handshake_hold(), "锁中毒以后 handshake_hold 报 false");
        assert!(!roster.confirmed());
        wait_for("锁中毒以后 changes() 动了", secs(3), || bumped(&mut rx)).await;
        assert_eq!(roster.state(), RosterState::Frozen, "一直冻着");
    })
    .await;
}

// ═════════════ 事件回调在锁外面调 ═════════════

/// 事件回调里再调 `E2eRoster`（`state()`、`shared().with_roster(...)`、`E2eIdentity::from_member`）不死锁，
/// `handle` 照常返回；回调里看到的是这一条生效以后的名册。
#[tokio::test]
async fn event_sink_can_reenter_roster() {
    let mut r = TestRoster::new();
    let me = Identity::generate("node-a").unwrap();
    r.add(me.member(EKind::Node));
    let cell: Arc<OnceLock<Weak<E2eRoster>>> = Arc::new(OnceLock::new());
    let mem_cell: Arc<OnceLock<Arc<MemberSession>>> = Arc::new(OnceLock::new());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (c2, mc2, s2) = (cell.clone(), mem_cell.clone(), seen.clone());
    let sink = move |ev: &Event| {
        if let Event::RosterApplied { pos, .. } = ev
            && let Some(r) = c2.get().and_then(Weak::upgrade)
            && let Some(m) = mc2.get()
        {
            let st = r.state();
            let len = r.shared().with_roster(pa_e2e::Roster::len).unwrap();
            s2.lock().unwrap().push((*pos, st, len, E2eIdentity::from_member(m.clone()).is_ok()));
        }
    };
    let scfg = SharedRosterConfig { events: Some(Box::new(sink)), ..SharedRosterConfig::default() };
    let st = pa_e2e::new_state(me.cid(), Some(r.genesis()));
    let (shared, member) =
        SharedRoster::open_single_mem(clone_id(&me), Some(&st), Box::new(MemStore::new()), scfg, MemberConfig::default()).unwrap();
    let roster = E2eRoster::from_shared(shared).unwrap();
    cell.set(Arc::downgrade(&roster)).unwrap();
    mem_cell.set(member).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let msgs: Vec<Msg> = r.entries.iter().enumerate().map(|(i, e)| roster_msg(i as i64 + 1, e.bytes())).collect();
    let r2 = roster.clone();
    std::thread::spawn(move || {
        for m in &msgs {
            r2.handle(m);
        }
        let _ = tx.send(());
    });
    if rx.recv_timeout(Duration::from_secs(3)).is_err() {
        std::mem::forget(roster);
        panic!("回调里调 E2eRoster：handle 3 秒没返回（死锁）");
    }
    let seen = seen.lock().unwrap().clone();
    let pos: Vec<u32> = seen.iter().map(|x| x.0).collect();
    assert_eq!(pos, (0..r.entries.len() as u32).collect::<Vec<_>>(), "每条生效回调一次、按顺序：{seen:?}");
    for (pos, st, len, me_ok) in &seen {
        assert_eq!(*st, RosterState::Behind, "还没 welcome");
        assert_eq!(*len, *pos + 1, "回调里看到的是这一条生效以后的名册");
        assert_eq!(*me_ok, *pos >= 1, "加了 node-a 以后自己在册");
    }
}

/// 事件先排队、放锁以后再转发。单线程时和 `SharedRoster` 直接回调的事件一模一样（顺序也一样）；
/// 几个线程并发 `handle`、另一个线程一直读 `state()` 时，每条消息的事件到且只到一次，同一个线程的按它调用的先后到；回调里照样调 `E2eRoster`。
#[tokio::test]
async fn queued_events_keep_order_none_lost() {
    let me = Identity::generate("node-a").unwrap();
    let ib = Identity::generate("node-b").unwrap();
    let mut r1 = TestRoster::new();
    r1.add(me.member(EKind::Node));
    r1.add(ib.member(EKind::Node));
    r1.revoke(ib.fpr());
    r1.revoke(me.fpr());
    let n = r1.entries.len() as i64;
    let mut msgs: Vec<Msg> = r1.entries.iter().enumerate().map(|(i, e)| roster_msg(i as i64 + 1, e.bytes())).collect();
    msgs.push(roster_msg(n + 1, b"not an entry"));

    // 对照 1：直接经 MemberSession 处理名册消息时，吊销自己紧跟 RosterApplied 后发 SelfRevoked
    let (direct_sh, direct_mem, ev_mem) = session_ev(&r1, clone_id(&me), &Shift::default());
    for m in &msgs {
        direct_mem.handle(&Incoming { conv: &m.conv, seq: m.seq, cseq: m.cseq, from: &m.from, body: &m.body });
    }
    direct_sh.on_welcome(Some(n + 1)).unwrap();
    let ev_mem = ev_mem.lock().unwrap().clone();
    let mem_names: Vec<&str> = ev_mem.iter().map(Event::name).collect();
    assert!(mem_names.windows(2).any(|w| w == ["e2e_roster", "e2e_self_revoked"]), "{mem_names:?}");

    // 对照 2：直接回调的 SharedRoster 和包进 E2eRoster 的，名册事件序列完全一致
    let (direct_sh2, _m1, ev1) = session_ev(&r1, clone_id(&me), &Shift::default());
    for m in &msgs {
        direct_sh2.handle_roster(&Incoming { conv: &m.conv, seq: m.seq, cseq: m.cseq, from: &m.from, body: &m.body }).unwrap();
    }
    direct_sh2.on_welcome(Some(n + 1)).unwrap();
    let (wrapped_sh, _m2, ev2) = session_ev(&r1, clone_id(&me), &Shift::default());
    let roster = E2eRoster::from_shared(wrapped_sh).unwrap();
    for m in &msgs {
        roster.handle(m);
    }
    roster.on_welcome_seq(Some(n + 1));
    let (ev1, ev2) = (ev1.lock().unwrap().clone(), ev2.lock().unwrap().clone());
    assert_eq!(ev1, ev2);
    drop(roster);

    // 并发：4 个线程各喂 50 条（不是名册条目，每条一个 RosterSkip，seq 各不相同），另一个线程一直读状态
    const T: i64 = 4;
    const N: i64 = 50;
    let mut r = TestRoster::new();
    r.add(me.member(EKind::Node));
    let cell: Arc<OnceLock<Weak<E2eRoster>>> = Arc::new(OnceLock::new());
    let mem_cell: Arc<OnceLock<Arc<MemberSession>>> = Arc::new(OnceLock::new());
    let got = Arc::new(Mutex::new(Vec::new()));
    let (c2, mc2, g2) = (cell.clone(), mem_cell.clone(), got.clone());
    let sink = move |ev: &Event| {
        if let Event::RosterSkip { seq, .. } = ev {
            g2.lock().unwrap().push(*seq);
            if let Some(r) = c2.get().and_then(Weak::upgrade)
                && let Some(m) = mc2.get()
            {
                let _ = (r.state(), E2eIdentity::from_member(m.clone()).is_ok());
            }
        }
    };
    let scfg = SharedRosterConfig { events: Some(Box::new(sink)), ..SharedRosterConfig::default() };
    let st = pa_e2e::new_state(me.cid(), Some(r.genesis()));
    let (shared, member) =
        SharedRoster::open_single_mem(clone_id(&me), Some(&st), Box::new(MemStore::new()), scfg, MemberConfig::default()).unwrap();
    let roster = E2eRoster::from_shared(shared).unwrap();
    cell.set(Arc::downgrade(&roster)).unwrap();
    mem_cell.set(member).unwrap();
    feed_local(&roster, &r);
    let (tx, rx) = std::sync::mpsc::channel();
    for t in 0..T {
        let (r2, tx) = (roster.clone(), tx.clone());
        std::thread::spawn(move || {
            for i in 0..N {
                r2.handle(&roster_msg(1000 * (t + 1) + i, format!("not an entry {t} {i}").as_bytes()));
            }
            let _ = tx.send(());
        });
    }
    let stop = Arc::new(AtomicBool::new(false));
    let (r3, stop2) = (roster.clone(), stop.clone());
    let reader = std::thread::spawn(move || {
        while !stop2.load(Ordering::SeqCst) {
            let _ = (r3.state(), r3.member("node-a"));
        }
    });
    for _ in 0..T {
        if rx.recv_timeout(Duration::from_secs(10)).is_err() {
            stop.store(true, Ordering::SeqCst);
            std::mem::forget(roster);
            panic!("并发 handle 10 秒没做完（死锁）");
        }
    }
    stop.store(true, Ordering::SeqCst);
    reader.join().unwrap();
    let got = got.lock().unwrap().clone();
    let mut sorted = got.clone();
    sorted.sort_unstable();
    let want: Vec<i64> = (0..T).flat_map(|t| (0..N).map(move |i| 1000 * (t + 1) + i)).collect();
    assert_eq!(sorted, want, "每条的事件到且只到一次");
    for t in 0..T {
        let mine: Vec<i64> = got.iter().copied().filter(|s| s / 1000 == t + 1).collect();
        assert!(mine.windows(2).all(|w| w[0] < w[1]), "线程 {t} 的事件乱了序：{mine:?}");
    }
}

// ═════════════ 回调 panic ═════════════

/// 时钟可拨、事件回调带开关的共享名册：`armed` 时每个事件都 panic，`calls` 记回调被调了几次（panic 的也算）。
fn panicky_session(
    r: &TestRoster,
    id: Identity,
    clock: &Shift,
) -> (Arc<SharedRoster>, Arc<MemberSession>, Arc<AtomicBool>, Arc<AtomicU64>) {
    let (armed, calls) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicU64::new(0)));
    let (a2, c2) = (armed.clone(), calls.clone());
    let sink = move |_: &Event| {
        c2.fetch_add(1, Ordering::SeqCst);
        assert!(!a2.load(Ordering::SeqCst), "事件回调 panic（测试）");
    };
    let st = pa_e2e::new_state(id.cid(), Some(r.genesis()));
    let scfg = SharedRosterConfig { clock: clock.clock(), events: Some(Box::new(sink)), ..SharedRosterConfig::default() };
    let mcfg = MemberConfig { clock: clock.clock(), events: None };
    let (shared, member) = SharedRoster::open_single_mem(id, Some(&st), Box::new(MemStore::new()), scfg, mcfg).unwrap();
    (shared, member, armed, calls)
}

/// 回调 panic 不从 `E2eRoster` 的方法里冒出来，交付它的线程照常往下走，后面的事件照样交。
#[tokio::test]
async fn callback_panic_stays_in_flush() {
    within(30, async {
        let mut r = TestRoster::new();
        let me = Identity::generate("node-a").unwrap();
        r.add(me.member(EKind::Node));
        let clock = Shift::default();
        let (shared, _member, armed, calls) = panicky_session(&r, clone_id(&me), &clock);
        let roster = E2eRoster::from_shared(shared.clone()).unwrap();
        feed_local(&roster, &r);
        let dev = Fpr(r.dev.fpr().0);
        let head_n = roster.head().n;
        let wait = pa_e2e::ROSTER_WAIT + Duration::from_secs(1);
        roster.note_newer_head(&dev, RosterHead { n: head_n + 1, acc: [9; 32] });
        assert_eq!(roster.state(), RosterState::Behind);
        armed.store(true, Ordering::SeqCst);

        // 1. state() 让 SharedRoster 发事件（等满放弃）、回调 panic：state() 照常返回
        clock.add(wait);
        let c0 = calls.load(Ordering::SeqCst);
        let r2 = roster.clone();
        let st = std::thread::spawn(move || r2.state()).join();
        assert!(matches!(st, Ok(RosterState::CaughtUp)), "回调 panic 从 state() 冒出来了：{st:?}");
        assert_eq!(calls.load(Ordering::SeqCst), c0 + 1, "等满放弃的事件交了一次");

        // 2. 一次排队两个事件、第一个就 panic：第二个照样交，state() 照常返回
        let c0 = calls.load(Ordering::SeqCst);
        let (r2, sh2) = (roster.clone(), shared.clone());
        let two = move || {
            for seq in [1000, 1001] {
                sh2.handle_roster(&Incoming { conv: pa_e2e::DEFAULT_ROSTER_CONV, seq, cseq: seq, from: "dev", body: b"not an entry" })
                    .unwrap();
            }
            let _ = r2.state();
        };
        assert!(std::thread::spawn(two).join().is_ok(), "回调 panic 从 flush 冒出来了");
        assert_eq!(calls.load(Ordering::SeqCst), c0 + 2, "第一个 panic 了，第二个照样交");

        // 3. 后台检查自己交到会 panic 的事件也不死：连着两次让状态只随时间变，changes() 每次都动
        let mut rx = roster.changes();
        for k in 2..4 {
            roster.note_newer_head(&dev, RosterHead { n: head_n + k, acc: [9; 32] });
            assert_eq!(roster.state(), RosterState::Behind, "第 {k} 次");
            rx.borrow_and_update();
            clock.add(wait);
            let got = tokio::time::timeout(secs(3), rx.changed()).await;
            assert!(matches!(got, Ok(Ok(()))), "第 {k} 次：后台检查死了，只随时间变的状态没发布");
        }
        armed.store(false, Ordering::SeqCst);
        assert_eq!(roster.state(), RosterState::CaughtUp);
    })
    .await;
}

/// `pump()` 调用里那次发布让回调 panic 的话，计数不能永远多 1。
#[tokio::test]
async fn callback_panic_in_pump_call_keeps_count() {
    within(30, async {
        let mut r = TestRoster::new();
        let me = Identity::generate("node-a").unwrap();
        r.add(me.member(EKind::Node));
        let clock = Shift::default();
        let (shared, _member, armed, calls) = panicky_session(&r, clone_id(&me), &clock);
        let roster = E2eRoster::from_shared(shared).unwrap();
        feed_local(&roster, &r);
        roster.note_newer_head(&Fpr(r.dev.fpr().0), RosterHead { n: roster.head().n + 1, acc: [9; 32] });
        assert_eq!(roster.state(), RosterState::Behind);
        armed.store(true, Ordering::SeqCst);
        clock.add(pa_e2e::ROSTER_WAIT + Duration::from_secs(1));
        let (c1, s1) = idle_client("node-a");
        let c0 = calls.load(Ordering::SeqCst);
        let r2 = roster.clone();
        let f = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || r2.pump(s1.inbox, s1.events)));
        assert_eq!(calls.load(Ordering::SeqCst), c0 + 1, "pump() 里那次发布交了一个事件、回调 panic 了");
        drop(f);
        armed.store(false, Ordering::SeqCst);
        let (c2, s2) = idle_client("node-a");
        let p = tokio::spawn(roster.clone().pump(s2.inbox, s2.events));
        tokio::task::yield_now().await;
        assert_eq!(roster.state(), RosterState::CaughtUp, "有一个 pump 在跑");
        p.abort();
        let _ = p.await;
        assert_eq!(roster.state(), RosterState::Behind, "pump 都停了还报追平（计数多了 1）");
        let _ = c1.close().await;
        let _ = c2.close().await;
    })
    .await;
}

/// 作恶 Hub 在 welcome 报 `last_seq = 100`，只推 `[创世, add, 旧格式]` 就停住：
/// 1) `E2eRoster` 报 `Frozen`，满 `ROSTER_WAIT` 后 `state()` 或后台 `tick` 必须把 `e2e_roster_old_format` 交到 `sink`；
/// 2) 未满 `ROSTER_WAIT` 时直接 `drop(roster)`，`E2eRoster::drop` 必须把暂存告警交付给 `sink`。
#[tokio::test]
async fn old_format_withheld_tail_flushes_on_timeout_and_drop() {
    within(30, async {
        let mut r = TestRoster::new();
        let me = Identity::generate("node-a").unwrap();
        let add_me = r.add(me.member(EKind::Node));
        let mut tmp_r = pa_e2e::Roster::new(r.genesis().hash());
        tmp_r.apply(r.entries[0].bytes()).unwrap();
        tmp_r.apply(r.entries[1].bytes()).unwrap();
        let tmpl = tmp_r.new_add(&r.dev, Identity::generate("junk").unwrap().member(EKind::Node), now_ms()).unwrap();
        let mut old_fmt_bytes = tmpl.bytes().to_vec();
        old_fmt_bytes[8..40].copy_from_slice(&add_me.hash());
        let signed_end = old_fmt_bytes.len() - 65;
        let sig = pa_e2e::RosterSigner::sign_roster(&r.dev, &old_fmt_bytes[..signed_end]);
        old_fmt_bytes[signed_end + 1..].copy_from_slice(&sig);
        assert_eq!(tmp_r.apply(&old_fmt_bytes).unwrap_err(), pa_e2e::RosterError::OldFormat);

        let feed_stalled = |roster: &E2eRoster, r: &TestRoster| {
            roster.on_welcome_seq(Some(100));
            roster.handle(&roster_msg(1, r.entries[0].bytes()));
            roster.handle(&roster_msg(2, r.entries[1].bytes()));
            roster.handle(&roster_msg(3, &old_fmt_bytes));
        };

        // 情形 1a：轮询 30 次 state()、墙钟前进 30 分钟、期间喂业务信封
        let clock1 = Shift::default();
        let (sh1, mem1, ev1) = session_ev(&r, clone_id(&me), &clock1);
        let roster1 = E2eRoster::from_shared(sh1).unwrap();
        feed_stalled(&roster1, &r);
        assert_eq!(roster1.state(), RosterState::Frozen);
        assert_eq!(count(&ev1, "e2e_roster_skip"), 1);
        assert_eq!(count(&ev1, "e2e_roster_old_format"), 0, "初始重放未追平且未超时前先暂存");
        let env_inc = Incoming { conv: "n/node-a/in", seq: 1, cseq: 1, from: "dev", body: b"x" };
        for _ in 0..30 {
            clock1.add(Duration::from_secs(60));
            assert_eq!(mem1.handle(&env_inc), pa_e2e::Handled::Retry);
            assert_eq!(roster1.state(), RosterState::Frozen);
        }
        assert_eq!(count(&ev1, "e2e_roster_old_format"), 1, "满 ROSTER_WAIT 后 state() 必须把冻结告警交到 sink");

        // 情形 1b：完全不手动调 state() / handle()，单靠 E2eRoster 后台每秒一次的 tick，拨钟后也自动交付告警
        let clock_tick = Shift::default();
        let (sh_tick, _mem_tick, ev_tick) = session_ev(&r, clone_id(&me), &clock_tick);
        let roster_tick = E2eRoster::from_shared(sh_tick).unwrap();
        feed_stalled(&roster_tick, &r);
        assert_eq!(count(&ev_tick, "e2e_roster_old_format"), 0);
        clock_tick.add(pa_e2e::ROSTER_WAIT + Duration::from_secs(1));
        wait_for("后台 tick 交付旧格式冻结告警", secs(3), || count(&ev_tick, "e2e_roster_old_format") == 1).await;
        drop(roster_tick);
        assert_eq!(count(&ev_tick, "e2e_roster_old_format"), 1, "已交付过的告警在 drop 时不重复发");

        // 未满 ROSTER_WAIT 时直接 drop E2eRoster，析构必须把告警从 SharedRoster 刷出并交到原来的 sink
        let clock2 = Shift::default();
        let (sh2, _mem2, ev2) = session_ev(&r, clone_id(&me), &clock2);
        let roster2 = E2eRoster::from_shared(sh2).unwrap();
        feed_stalled(&roster2, &r);
        assert_eq!(count(&ev2, "e2e_roster_old_format"), 0);
        drop(roster2);
        assert_eq!(count(&ev2, "e2e_roster_old_format"), 1, "drop(E2eRoster) 必须把暂存告警交到 sink");
    })
    .await;
}

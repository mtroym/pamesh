//! 从 `node/mod.rs` 迁出的核心单元测试：锁顺序、`Effect::Incoming` 晚一步、会话登记与 `add_node` 去重、`check_dup`、`handle` 重复注册、
//! 选会话 / Dial 重试上限 / 新建退避和合并（节点层的变异检查）。

use super::*;
use crate::testkit::{FakeRoster, TestClock};
use crate::traits::Roster as _;
use crate::transport::Transport;
use crate::types::{Kind, RouteKind};
use crate::wire::route::RouteFrame;
use crate::wire::sess::{self as sf, FrameKind};
use std::sync::atomic::AtomicUsize;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn note_void_does_not_hold_core_lock_while_taking_node_state() {
    let roster = FakeRoster::new();
    let ida = roster.add("a", Kind::Node);
    let _idb = roster.add("b", Kind::Node);
    let host = LinkHost::new(roster.clone(), TestClock::new(), HostConfig { quic_bind: None, ..Default::default() }).unwrap();
    let a = host.add_node(ida, None).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let node = a.node().clone();
    let peer = roster.member("b").unwrap();
    let s = node.new_sess(SessId([9; 16]), Role::Initiator, peer, Inc([3; 16]), 0);
    s.lock().ended_kind = Some(EndKind::Void(VoidBy::Bye(Some(ByeReason::Busy))));
    let g = node.st();
    let (n2, s2) = (node.clone(), s.clone());
    let th = std::thread::spawn(move || n2.note_void(&s2));
    std::thread::sleep(Duration::from_millis(300));
    let core_held = s.core.try_lock().is_err();
    drop(g);
    th.join().unwrap();
    assert!(!core_held, "note_void 拿着会话锁在等 Node::st：和 pick() 的加锁顺序相反，会死锁");
    let r = a.dial("b", "echo", b"").await;
    assert!(matches!(r, Err(DialError::Busy { retry_at: Some(_) })), "{r:?}");
    node.note_void(&s);
}

#[tokio::test(flavor = "current_thread")]
async fn incoming_after_peer_reset_does_not_call_handler() {
    let roster = FakeRoster::new();
    let _ida = roster.add("a", Kind::Node);
    let idb = roster.add("b", Kind::Node);
    let host = LinkHost::new(roster.clone(), TestClock::new(), HostConfig { quic_bind: None, ..Default::default() }).unwrap();
    let b = host.add_node(idb, None).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let c2 = calls.clone();
    b.handle("svc", move |req: OpenRequest| {
        c2.fetch_add(1, Ordering::SeqCst);
        async move {
            let _ = req.accept(b"").await;
        }
    })
    .unwrap();
    let node = b.node().clone();
    let s = node.new_sess(SessId([7; 16]), Role::Responder, roster.member("a").unwrap(), Inc([5; 16]), 0);
    let (t, _peer) = crate::transport::pipe::pair();
    let now = Instant::now();
    let effects = {
        let mut c = s.lock();
        let (id, _) = c.attach_route(RouteKind::Relay, t.closer.clone(), false, 0, now);
        c.on_frame(id, RouteFrame::Ping { id: 1, ts_ms: 0 }, now);
        let open = [&[3u8][..], b"svc"].concat();
        c.on_frame(id, RouteFrame::Sess { seq: 1, ack: 0, frame: sf::encode(FrameKind::Open, 1, &open) }, now);
        c.on_frame(id, RouteFrame::Sess { seq: 2, ack: 0, frame: sf::encode(FrameKind::Reset, 1, b"") }, now);
        std::mem::take(&mut c.effects)
    };
    assert!(effects.iter().any(|e| matches!(e, Effect::Incoming { .. })), "{effects:?}");
    for e in effects {
        node.on_effect(&s, e);
    }
    tokio::task::yield_now().await;
    assert_eq!(calls.load(Ordering::SeqCst), 0, "通道已经结束了：不调处理函数");
    assert_eq!(s.lock().chans_len(), 0, "表项不留");
    let effects = {
        let mut c = s.lock();
        let id = c.route_kinds()[0].0;
        let open = [&[3u8][..], b"svc"].concat();
        c.on_frame(id, RouteFrame::Sess { seq: 3, ack: 0, frame: sf::encode(FrameKind::Open, 3, &open) }, now);
        std::mem::take(&mut c.effects)
    };
    for e in effects {
        node.on_effect(&s, e);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn incoming_after_service_unregistered_gets_nosvc() {
    let roster = FakeRoster::new();
    let _ida = roster.add("a", Kind::Node);
    let idb = roster.add("b", Kind::Node);
    let host = LinkHost::new(roster.clone(), TestClock::new(), HostConfig { quic_bind: None, ..Default::default() }).unwrap();
    let b = host.add_node(idb, None).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let c2 = calls.clone();
    b.handle("svc", move |req: OpenRequest| {
        c2.fetch_add(1, Ordering::SeqCst);
        async move {
            let _ = req.accept(b"").await;
        }
    })
    .unwrap();
    let node = b.node().clone();
    let s = node.new_sess(SessId([7; 16]), Role::Responder, roster.member("a").unwrap(), Inc([5; 16]), 0);
    let (t, _peer) = crate::transport::pipe::pair();
    let now = Instant::now();
    let (id, effects) = {
        let mut c = s.lock();
        let (id, _) = c.attach_route(RouteKind::Relay, t.closer.clone(), false, 0, now);
        c.on_frame(id, RouteFrame::Ping { id: 1, ts_ms: 0 }, now);
        let open = [&[3u8][..], b"svc"].concat();
        c.on_frame(id, RouteFrame::Sess { seq: 1, ack: 0, frame: sf::encode(FrameKind::Open, 1, &open) }, now);
        (id, std::mem::take(&mut c.effects))
    };
    assert!(effects.iter().any(|e| matches!(e, Effect::Incoming { .. })), "交付时服务还在：{effects:?}");
    node.services.write().unwrap().remove("svc");
    for e in effects {
        node.on_effect(&s, e);
    }
    tokio::task::yield_now().await;
    assert_eq!(calls.load(Ordering::SeqCst), 0, "不调处理函数");
    {
        let c = s.lock();
        assert_eq!(c.undecided_handlers(), 0, "不再算没做决定");
        assert_eq!(c.chans_len(), 0, "表项不留");
    }
    let mut rejects = vec![];
    let mut c = s.lock();
    while let crate::session::WriteOut::Frame { pt, .. } = c.writer_next(id, now, 0) {
        if let Ok(RouteFrame::Sess { frame, .. }) = crate::wire::route::decode(pt)
            && frame[0] == FrameKind::Reject as u8
        {
            rejects.push((u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]), frame.slice(5..)));
        }
    }
    assert_eq!(rejects, vec![(1, bytes::Bytes::from_static(b"nosvc"))]);
}

fn setup() -> (Arc<FakeRoster>, LinkHost, LinkNode) {
    let roster = FakeRoster::new();
    let _ida = roster.add("a", Kind::Node);
    let idb = roster.add("b", Kind::Node);
    let host = LinkHost::new(roster.clone(), TestClock::new(), HostConfig { quic_bind: None, ..Default::default() }).unwrap();
    let b = host.add_node(idb, None).unwrap();
    (roster, host, b)
}

fn sess(node: &Arc<Node>, roster: &FakeRoster, id: u8) -> Arc<Sess> {
    node.new_sess(SessId([id; 16]), Role::Responder, roster.member("a").unwrap(), Inc([5; 16]), 0)
}

fn reserve(node: &Arc<Node>) -> SessReserve {
    node.host.reserve_session(&Fpr([0; 32])).expect("budget")
}

async fn settle(cond: impl Fn() -> bool) {
    for _ in 0..200 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("condition not reached");
}

#[tokio::test(flavor = "current_thread")]
async fn register_refuses_taken_key_and_full_pair() {
    let (roster, host, b) = setup();
    let node = b.node().clone();
    let s1 = sess(&node, &roster, 7);
    assert_eq!(node.register(s1.clone(), reserve(&node), Some(4)), Ok(()));
    let s2 = sess(&node, &roster, 7);
    assert_eq!(node.register(s2.clone(), reserve(&node), Some(4)), Err(RegErr::Refused(ByeReason::Lost)));
    let ss = node.sessions();
    assert!(ss.len() == 1 && Arc::ptr_eq(&ss[0], &s1), "表项还是先登记的那个");
    assert_eq!(host.usage().1, 1, "被拒的那个的预留当场放回");
    assert!(!s2.reserved.load(Ordering::SeqCst));
    let s3 = sess(&node, &roster, 8);
    assert_eq!(node.register(s3, reserve(&node), Some(1)), Err(RegErr::Refused(ByeReason::Busy)));
    assert_eq!((node.sessions().len(), host.usage().1), (1, 1));
}

#[tokio::test(flavor = "current_thread")]
async fn ended_removes_only_its_own_entry_and_reserve() {
    let (roster, host, b) = setup();
    let node = b.node().clone();
    let s1 = sess(&node, &roster, 7);
    assert_eq!(node.register(s1.clone(), reserve(&node), Some(4)), Ok(()));
    let other = sess(&node, &roster, 7);
    node.on_effect(&other, Effect::Ended(EndKind::Lost));
    let ss = node.sessions();
    assert!(ss.len() == 1 && Arc::ptr_eq(&ss[0], &s1), "别人的表项不动");
    assert_eq!(host.usage().1, 1, "别人的预留不动");
    s1.lock().end(EndKind::Lost, Instant::now());
    s1.driver.notify_one();
    settle(|| node.sessions().is_empty() && host.usage().1 == 0).await;
    let _hold = reserve(&node);
    node.on_effect(&s1, Effect::Ended(EndKind::Lost));
    assert_eq!(host.usage().1, 1, "只放一次");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn initiator_refused_on_taken_sess_sends_bye_lost() {
    let roster = FakeRoster::new();
    let ida = roster.add("a", Kind::Node);
    let idb = roster.add("b", Kind::Node);
    let host = LinkHost::new(roster.clone(), TestClock::new(), HostConfig { quic_bind: None, ..Default::default() }).unwrap();
    let a = host.add_node(ida, None).unwrap();
    let b = host.add_node(idb, None).unwrap();
    let (an, bn) = (a.node().clone(), b.node().clone());
    let mb = roster.member("b").unwrap();
    let x = SessId([9; 16]);
    let s0 = an.new_sess(x, Role::Responder, mb.clone(), bn.inc, 0);
    assert_eq!(an.register(s0.clone(), reserve(&an), None), Ok(()));
    let (t, tb) = crate::transport::pipe::pair();
    let bh = bn.host.clone();
    let resp = tokio::spawn(async move {
        let mut tb = tb;
        let first = Transport::recv(tb.stream.as_mut(), &tb.closer).await.unwrap();
        hs::respond(bh, tb, first, hs::RespCtx::Pipe).await;
    });
    let r = hs::initiate(&an, t, &mb, hs::Want::New(x, reserve(&an)), None).await;
    assert!(matches!(r, Err(hs::InitErr::Rejected(crate::wire::json::HsErr::Dup, _))), "{:?}", r.as_ref().err());
    tokio::time::timeout(Duration::from_secs(3), resp).await.unwrap().unwrap();
    let ss = an.sessions();
    assert!(ss.len() == 1 && Arc::ptr_eq(&ss[0], &s0), "表项还是原来那个");
    assert!(bn.sessions().is_empty(), "第一条传输消息是 BYE：b 没建会话");
    assert_eq!(host.usage().1, 1, "这次的预留放回了");
}

#[tokio::test(flavor = "current_thread")]
async fn register_after_close_ends_at_once() {
    let (roster, host, b) = setup();
    let node = b.node().clone();
    b.close().await;
    let s = sess(&node, &roster, 7);
    assert_eq!(node.register(s.clone(), reserve(&node), Some(4)), Err(RegErr::Ended(EndKind::Exit)));
    assert!(s.lock().is_ended());
    settle(|| node.sessions().is_empty() && host.usage().1 == 0).await;
}

#[tokio::test(flavor = "current_thread")]
async fn close_then_drop_at_once_gives_back_reserve() {
    let (roster, host, b) = setup();
    let node = b.node().clone();
    let s = sess(&node, &roster, 7);
    assert_eq!(node.register(s.clone(), reserve(&node), Some(4)), Ok(()));
    assert_eq!(host.usage().1, 1);
    b.close().await;
    assert!(s.lock().is_ended());
    let gone = Arc::downgrade(&node);
    drop(node);
    drop(b);
    assert!(gone.upgrade().is_none(), "节点析构了，计时协程还没跑过");
    settle(|| host.usage() == (0, 0)).await;
    assert!(!s.reserved.load(Ordering::SeqCst));
}

#[tokio::test(flavor = "current_thread")]
async fn add_node_refuses_live_duplicate_allows_after_close_or_drop() {
    let roster = FakeRoster::new();
    let idb = roster.add("b", Kind::Node);
    let host = LinkHost::new(roster.clone(), TestClock::new(), HostConfig { quic_bind: None, ..Default::default() }).unwrap();
    let in_table = |n: &LinkNode| host.inner.node("b").is_some_and(|x| Arc::ptr_eq(&x, n.node()));
    let b1 = host.add_node(idb.clone(), None).unwrap();
    assert!(matches!(host.add_node(idb.clone(), None), Err(LinkError::DuplicateIdentity)));
    assert!(in_table(&b1), "表项还是第一个");
    b1.close().await;
    let b2 = host.add_node(idb.clone(), None).unwrap();
    assert!(in_table(&b2));
    drop(b2);
    let b3 = host.add_node(idb.clone(), None).unwrap();
    assert!(in_table(&b3));
    let b3c = b3.clone();
    drop(b3);
    assert!(matches!(host.add_node(idb.clone(), None), Err(LinkError::DuplicateIdentity)));
    assert!(in_table(&b3c));
    host.close().await;
    drop(b3c);
    assert!(matches!(host.add_node(idb, None), Err(LinkError::HostClosed)));
    assert!(host.inner.node("b").is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn note_void_roster_records_backoff_idempotently_before_ended_driver() {
    let roster = FakeRoster::new();
    let ida = roster.add("a", Kind::Node);
    let _idb = roster.add("b", Kind::Node);
    let host = LinkHost::new(roster.clone(), TestClock::new(), HostConfig { quic_bind: None, ..Default::default() }).unwrap();
    let a = host.add_node(ida, None).unwrap();
    let node = a.node().clone();
    let peer = roster.member("b").unwrap();
    let fpr = peer.fpr;
    let s = node.new_sess(SessId([8; 16]), Role::Initiator, peer, Inc([4; 16]), 0);
    s.lock().ended_kind = Some(EndKind::Void(VoidBy::Bye(Some(ByeReason::Roster))));

    node.note_void(&s);
    assert!(matches!(a.dial("b", "echo", b"").await, Err(DialError::Roster { retry_at: Some(_) })));
    let (step_first, until_first) = {
        let st = node.st();
        let b = st.backoff.get(&fpr).expect("roster backoff must be recorded");
        (b.step, b.until)
    };
    // 再次调用 note_void（如 Effect::Ended 随后到达）应严格幂等，不重复递增退避步数
    node.note_void(&s);
    let st = node.st();
    let b = st.backoff.get(&fpr).expect("roster backoff remains recorded");
    assert_eq!(b.step, step_first);
    assert_eq!(b.until, until_first);
}

// ═════════════ 去重 ═════════════

/// 去重用的会话：本端（b）主控、`sess` = `[id; 16]`；`live` 时挂一条路由。直接放进会话表、不起计时协程，`check_dup` 由测试调。
fn dup_sess(node: &Arc<Node>, roster: &FakeRoster, id: u8, live: bool) -> Arc<Sess> {
    let peer = roster.member("a").unwrap();
    let s = node.new_sess(SessId([id; 16]), Role::Initiator, peer.clone(), Inc([5; 16]), 0);
    if live {
        attach_dummy_route(&s);
    }
    node.st().sessions.insert((peer.fpr, s.id), s.clone());
    s
}

/// 挂一条只有状态、没有读写协程的路由（`Core` 里算活路由）。
fn attach_dummy_route(s: &Sess) {
    let (t, _peer) = crate::transport::pipe::pair();
    s.lock().attach_route(RouteKind::Relay, t.closer.clone(), true, 0, Instant::now());
}

fn active(s: &Sess) -> bool {
    s.lock().phase == crate::session::Phase::Active
}

/// 三个会话 `s1` < `s2` < `s3`（主控方都是本端，按 `sess` 排），保留的是 `s1`。`s1` 暂时没有活路由时，`s2`、`s3` 都不结束
/// （修之前 `s3` 看到「`s2` 更小、有活路由」就 END `dup`）；`s1` 有了活路由，`s2`、`s3` 才 END `dup`，`s1` 自己不结束。
/// 同时钉住「保留的是（主控方 cid，`sess`）最小的那个」（比较方向反过来时结束的是 `s1`）。
#[tokio::test(flavor = "current_thread")]
async fn check_dup_judges_by_the_kept_smallest_session_only() {
    let (roster, _host, b) = setup();
    let node = b.node().clone();
    let s1 = dup_sess(&node, &roster, 1, false);
    let s2 = dup_sess(&node, &roster, 2, true);
    let s3 = dup_sess(&node, &roster, 3, true);
    for s in [&s1, &s2, &s3] {
        node.check_dup(s);
    }
    assert!(active(&s1) && active(&s2) && active(&s3), "保留的 s1 暂时没有活路由：谁都不结束");
    attach_dummy_route(&s1);
    for s in [&s1, &s2, &s3] {
        node.check_dup(s);
    }
    assert!(active(&s1), "保留的那个不结束");
    assert!(s2.lock().is_closing() && s3.lock().is_closing(), "不保留的两个 END dup");
}

/// 「通道表空、没有在等的 Dial」和 END `dup` 在同一把会话锁里判。测试拿住 `Node::st`，把 `check_dup` 卡在粗筛之后；
/// 这时一个 Dial 选中了 `s2`、开始在上面等（`dial_begin`）。放开以后 `s2` 不能结束。修之前粗筛过了就不再复判，照样 END `dup`，
/// 这个 Dial 的 OPEN 之后分到 `seq`、排在 END 后面发出（两端同时 Dial 偶发 `Reset(Local(Closing))` 的根因）。
///
/// **这个用例钉住的是「拿到 `Node::st` 之后还要复判」，钉不住「复判和 `begin_end` 在同一把会话锁里」**：
/// 复判拆成「锁一次判、放锁、再锁一次 `begin_end`」时它照过，因为 `dial_begin` 发生在复判之前；拆开以后的窗口只有几条指令，
/// 统计上测不到。「同一把锁」靠代码（`let mut c = s.lock();` 一直拿到 `begin_end`）和 Dial 的规定保证。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn check_dup_rechecks_waiting_dial_under_the_session_lock() {
    let (roster, _host, b) = setup();
    let node = b.node().clone();
    let _s1 = dup_sess(&node, &roster, 1, true);
    let s2 = dup_sess(&node, &roster, 2, true);
    let started = Arc::new(AtomicBool::new(false));
    let g = node.st();
    let th = {
        let (n, s, started) = (node.clone(), s2.clone(), started.clone());
        std::thread::spawn(move || {
            started.store(true, Ordering::SeqCst);
            n.check_dup(&s);
        })
    };
    while !started.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(1));
    }
    std::thread::sleep(Duration::from_millis(200));
    assert!(!th.is_finished(), "check_dup 过了粗筛、卡在 Node::st 上");
    s2.lock().dial_begin();
    drop(g);
    th.join().unwrap();
    assert!(active(&s2), "有在等的 Dial：不 END dup");
    // 这个 Dial 走了（OPEN 分到 `seq` 之前撤掉），再判：END dup
    s2.lock().dial_end(false);
    node.check_dup(&s2);
    assert!(s2.lock().is_closing());
}

// ═════════════ LinkNode::handle ═════════════

/// 同名服务第二次注册报 `DuplicateService`，原来的处理函数不动；别的名字照常注册。修之前：后注册的悄悄顶掉先注册的。
#[tokio::test(flavor = "current_thread")]
async fn handle_refuses_duplicate_service_and_keeps_the_first() {
    let (_roster, _host, b) = setup();
    let node = b.node().clone();
    b.handle("svc", |_req: OpenRequest| async {}).unwrap();
    let first = node.handler("svc").expect("registered");
    assert_eq!(b.handle("svc", |_req: OpenRequest| async {}), Err(LinkError::DuplicateService));
    assert!(Arc::ptr_eq(&first, &node.handler("svc").unwrap()), "原来的处理函数不动");
    assert_eq!(b.handle("other", |_req: OpenRequest| async {}), Ok(()));
}

// ═════════════ 节点层的测试缺口（节点层的变异检查）═════════════

/// 让出执行权，直到 `cond` 成立（`current_thread`：被 spawn 的 Dial 只在这里让出时跑）。最多让 1000 次，不看时间。
async fn yield_until(mut cond: impl FnMut() -> bool) -> bool {
    for _ in 0..1000 {
        if cond() {
            return true;
        }
        tokio::task::yield_now().await;
    }
    cond()
}

fn spawn_dial(node: &Arc<Node>) -> tokio::task::JoinHandle<Result<Channel, DialError>> {
    let n = node.clone();
    tokio::spawn(async move { n.dial("a", "svc", b"", Duration::from_secs(30)).await })
}

/// 选会话时有活路由的优先，然后才按（主控方 cid，`sess`）。`s1` 更小但暂时没有活路由（没在结束中，
/// 照样能开通道）、`s2` 有活路由：Dial 开在 `s2` 上。
#[tokio::test(flavor = "current_thread")]
async fn dial_picks_session_with_live_route_first() {
    let (roster, _host, b) = setup();
    let node = b.node().clone();
    let s1 = dup_sess(&node, &roster, 1, false);
    let s2 = dup_sess(&node, &roster, 2, true);
    assert!(s1.lock().available(), "s1 没有活路由也能开通道：选不选它只看优先级");
    let t = spawn_dial(&node);
    assert!(yield_until(|| s1.lock().chans_len() + s2.lock().chans_len() > 0).await, "Dial 开了通道");
    assert_eq!((s1.lock().chans_len(), s2.lock().chans_len()), (0, 1), "开在有活路由的 s2 上");
    t.abort();
}

/// OPEN 还没写到任何路由上会话就结束了（`Unsent`，自动重试第 3 种）：Dial 换个会话重试（变异检查：改成不重试时这里会挂），
/// 但只重试一次（改成不限次数也会挂）。三个有活路由的会话（`sess` 1 < 2 < 3），Dial 先开在 1 号上；测试让开了通道的会话当场结束
/// （写协程没起，OPEN 一直没写出）：第二次开在 2 号上，2 号也结束以后 Dial 报错，不再开到 3 号上。
#[tokio::test(flavor = "current_thread")]
async fn dial_retries_unsent_open_once_on_another_session() {
    let (roster, _host, b) = setup();
    let node = b.node().clone();
    let ss: Vec<Arc<Sess>> = (1..=3).map(|i| dup_sess(&node, &roster, i, true)).collect();
    let t = spawn_dial(&node);
    let mut opened = vec![];
    for _ in 0..1000 {
        tokio::task::yield_now().await;
        for (i, s) in ss.iter().enumerate() {
            let mut c = s.lock();
            if c.chans_len() > 0 && c.phase == crate::session::Phase::Active {
                opened.push(i + 1);
                c.end(EndKind::Lost, Instant::now());
            }
        }
        if t.is_finished() {
            break;
        }
    }
    assert_eq!(opened, vec![1, 2], "1 号上没写出 → 换到 2 号重试一次 → 不再重试");
    assert!(t.is_finished(), "Dial 已经返回");
    let r = t.await.unwrap();
    assert!(matches!(r, Err(DialError::Reset(_))), "{r:?}");
}

/// 新建会话失败、在退避期内，Dial 不再新建，直接报退避里记的错。退避直接放进表里（到期在
/// 1 小时以后），不靠退避期的时间窗。
#[tokio::test(flavor = "current_thread")]
async fn dial_in_new_backoff_fails_without_new_session() {
    let (roster, _host, b) = setup();
    let node = b.node().clone();
    let fpr = roster.member("a").unwrap().fpr;
    let until = Instant::now() + Duration::from_secs(3600);
    let err = DialError::Unreachable { why: "backoff".into(), retry_at: Some(until) };
    node.st().backoff.insert(fpr, Backoff { step: 2, until, err: err.clone() });
    let r = tokio::time::timeout(Duration::from_secs(10), b.dial("a", "svc", b"")).await.expect("退避期内当场返回");
    assert!(matches!(&r, Err(e) if *e == err), "{r:?}");
    assert!(node.st().new_inflight.is_empty(), "没起新建");
    assert_eq!(b.new_backoff_of(&fpr), Some((2, until)), "退避没动");
}

/// 同一个对端同一时间只新建一次，别的 Dial 等它的结果。测试先放一个「正在新建」的记录：Dial 选不到会话，
/// 就等它；结果来了照它报，不自己再起一次新建，也不另记退避。
#[tokio::test(flavor = "current_thread")]
async fn dial_joins_new_session_already_in_flight() {
    let (roster, _host, b) = setup();
    let node = b.node().clone();
    let fpr = roster.member("a").unwrap().fpr;
    let (tx, rx) = watch::channel(None);
    node.st().new_inflight.insert(fpr, rx);
    let t = spawn_dial(&node);
    yield_until(|| false).await;
    assert!(!t.is_finished(), "在等那次新建的结果");
    let marker = DialError::Unreachable { why: "joined".into(), retry_at: None };
    tx.send(Some(Err(marker.clone()))).unwrap();
    assert!(yield_until(|| t.is_finished()).await, "结果来了就返回");
    let r = t.await.unwrap();
    assert!(matches!(&r, Err(e) if *e == marker), "{r:?}");
    assert!(b.new_backoff_of(&fpr).is_none(), "等别人的结果，不另记退避");
}

/// 有打开的通道的会话不 END `dup`（去重的条件 1）。`s1` 是保留的、有活路由；`s2` 上开着一个通道：`s2` 不结束；通道结束
/// 以后才 END `dup`（对照，证明除了通道以外 `s2` 该被去重）。`check_dup` 在粗筛和会话锁里的复判两处都查通道表：单独去掉一处
/// 另一处兜住（等价变异），两处都去掉这个用例才抓得到。
#[tokio::test(flavor = "current_thread")]
async fn check_dup_spares_session_with_open_channel() {
    let (roster, _host, b) = setup();
    let node = b.node().clone();
    let _s1 = dup_sess(&node, &roster, 1, true);
    let s2 = dup_sess(&node, &roster, 2, true);
    let ch = {
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match s2.lock().poll_open(&mut cx, "svc", b"") {
            std::task::Poll::Ready(Ok((ch, _rx))) => ch,
            other => panic!("open: {other:?}"),
        }
    };
    node.check_dup(&s2);
    assert!(active(&s2), "开着通道：不 END dup");
    s2.lock().local_reset(ch, "");
    assert!(!s2.lock().has_open_channels(), "通道结束了");
    node.check_dup(&s2);
    assert!(s2.lock().is_closing(), "没有通道了：END dup");
}

/// 会话在结束中、有一个「OPEN 已发」的通道（写协程取走了、对方没回）时，
/// 名册冻结、对方被吊销（`recheck_roster`）、对方换了实例号（`note_peer_inc`）、关掉本地身份（`begin_close`）结束会话：
/// Dial 报那件事的本地原因（`roster` / `revoked` / `replaced` / `closing`）、不重试（OPEN 写出去过）。
#[tokio::test(flavor = "current_thread")]
async fn closing_session_ended_by_node_paths_reports_that_reason() {
    use crate::error::{ChannelReset, LocalReason};
    use crate::session::WriteOut;
    use crate::session::chan::OpenOutcome;
    use std::task::{Context, Poll, Waker};
    let cases = [
        ("frozen", EndKind::Frozen, LocalReason::Roster),
        ("revoked", EndKind::Revoked, LocalReason::Revoked),
        ("newinc", EndKind::NewInc, LocalReason::Replaced),
        ("exit", EndKind::Exit, LocalReason::Closing),
    ];
    for (case, kind, want) in cases {
        let (roster, _host, b) = setup();
        let node = b.node().clone();
        let s = sess(&node, &roster, 7);
        assert_eq!(node.register(s.clone(), reserve(&node), Some(4)), Ok(()));
        let (t, _peer) = crate::transport::pipe::pair();
        let now = Instant::now();
        let mut rx = {
            let mut c = s.lock();
            let (id, _) = c.attach_route(RouteKind::Relay, t.closer.clone(), false, 0, now);
            c.on_frame(id, RouteFrame::Ping { id: 1, ts_ms: 0 }, now);
            let Poll::Ready(Ok((_, rx))) = c.poll_open(&mut Context::from_waker(Waker::noop()), "svc", b"") else { panic!("{case}: open") };
            while let WriteOut::Frame { .. } = c.writer_next(id, now, 0) {}
            c.begin_end("idle", now);
            assert!(c.is_closing() && c.open_channels() == 1, "{case}: 结束中，留着「OPEN 已发」的通道");
            rx
        };
        match case {
            "frozen" => {
                roster.set_state(RosterState::Frozen);
                node.recheck_roster();
            }
            "revoked" => {
                roster.revoke("a");
                node.recheck_roster();
            }
            "newinc" => node.note_peer_inc(&roster.member("a").unwrap(), Inc([6; 16])),
            _ => drop(node.begin_close()),
        }
        assert_eq!(s.lock().ended_kind, Some(kind), "{case}");
        match rx.try_recv() {
            Ok(OpenOutcome::Reset(r)) => assert_eq!(r, ChannelReset::Local(want), "{case}"),
            other => panic!("{case}: OPEN 写出去过，应报 Reset、不重试：{other:?}"),
        }
    }
}

/// 这一对有两个会话，保留的 s1 由本端（a，cid 小）主控、空闲；不保留的 s2 由对方（b）主控。
/// b 随时可能以 END `dup` 结束 s2，a 这时以 END `idle` 结束 s1，两个会话就一起结束了。修了以后 s2 还在时 a 不对 s1 发
/// END `idle`；s2 结束以后 s1 的空闲计时从头算，满了才发，发的确实是 END `idle`（原来只看进了结束中）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kept_session_holds_idle_end_while_peer_controls_a_duplicate() {
    let roster = FakeRoster::new();
    let ida = roster.add("a", Kind::Node);
    let _idb = roster.add("b", Kind::Node);
    let idle = Duration::from_millis(1500);
    let cfg = HostConfig { quic_bind: None, timing: Timing { idle_end: idle, ..Timing::default() }, ..Default::default() };
    let host = LinkHost::new(roster.clone(), TestClock::new(), cfg).unwrap();
    let a = host.add_node(ida, None).unwrap();
    let node = a.node().clone();
    let peer = roster.member("b").unwrap();
    let mut pipes = vec![];
    let mut up = |id: u8, role: Role| {
        let s = node.new_sess(SessId([id; 16]), role, peer.clone(), Inc([5; 16]), 0);
        let (t, other) = crate::transport::pipe::pair();
        let rid = {
            let mut c = s.lock();
            let (rid, _) = c.attach_route(RouteKind::Relay, t.closer.clone(), role == Role::Initiator, 0, Instant::now());
            c.on_frame(rid, RouteFrame::Ping { id: 1, ts_ms: 0 }, Instant::now());
            rid
        };
        pipes.push((t, other));
        assert_eq!(node.register(s.clone(), node.host.reserve_session(&peer.fpr).unwrap(), None), Ok(()));
        (s, rid)
    };
    let (s1, r1) = up(1, Role::Initiator);
    let (s2, _) = up(2, Role::Responder);
    let idle_ended = |s: &Arc<Sess>| {
        let c = s.lock();
        c.is_closing() || c.is_ended()
    };
    tokio::time::sleep(idle * 3).await;
    assert!(!idle_ended(&s1), "s2 还在：保留的 s1 不发 END idle");
    s2.lock().end(EndKind::Lost, Instant::now());
    s2.driver.notify_one();
    // 从 s2 结束之前算起：调度慢只会让 END 更晚，不会让下面的「至少过了一整个 idle_end」误报
    let t0 = Instant::now();
    settle(|| !node.sessions().iter().any(|s| Arc::ptr_eq(s, &s2))).await;
    let end = t0 + Duration::from_secs(8);
    // 看到 s1 结束的同一把锁里取出它在路由上要写的 END（没人抽这条路由，帧都还排着）：没发 END 就结束了的、
    // 以别的原因 END 的都不算
    let ends = loop {
        assert!(Instant::now() < end, "满了以后照常 END idle");
        {
            let mut c = s1.lock();
            if c.is_closing() || c.is_ended() {
                let mut ends = vec![];
                while let crate::session::WriteOut::Frame { pt, .. } = c.writer_next(r1, Instant::now(), 0) {
                    if let Ok(RouteFrame::Sess { frame, .. }) = crate::wire::route::decode(pt)
                        && let Ok(f) = sf::check_arrival(&frame)
                        && f.kind == FrameKind::End
                    {
                        ends.push(f.content);
                    }
                }
                break ends;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert!(t0.elapsed() >= idle, "s2 结束以后空闲计时从头算：{:?} < {idle:?}", t0.elapsed());
    assert_eq!(ends, vec![bytes::Bytes::from_static(b"idle")], "s1 以 END idle 结束");
    drop(pipes);
}

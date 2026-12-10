//! 名册超过 `Timing::roster_resume_limit`（10 分钟）没确认过追平就拒
//! `mode:"resume"`，握手各处的接线（握手第 4 步、确认时复核，发起方发第 1 条之前和收到第 2 条时，建 Relay 之前）；
//! 「确认」看 `Roster::confirmed`，名册报 `CaughtUp` 但没确认的那段也计时。「只拦握手」：
//! 名册报 `CaughtUp` 但 `Roster::handshake_hold` 为真时，握手各处都按 `Behind` 判（每个接线的用例都带上 [`Lag::Hold`]），
//! Dial 在已有会话上开新通道、入站 Relay 信令、`idle_end` 照 `CaughtUp` 处理（[`hold_leaves_dial_signals_idle_like_caught_up`]）。
//!
//! 用暂停的 tokio 时钟：`advance` 直接跳到 9 分 59 秒 / 10 分 01 秒。会话的计时（PING、判死、空闲、恢复窗口）都调到
//! 2 小时，跳的期间已建好的会话不会因为对端不回 PING 而判死。响应方那几条用「没有这个会话的 `resume`」看第 4 步：
//! 过了第 4 步（名册）落到第 5 步回 `nosess`，没过回 `roster`。

use super::*;
use tokio::time::advance;

const LIMIT: Duration = Duration::from_secs(600);

fn slow_timing() -> Timing {
    let h = secs(7200);
    Timing {
        ping_interval: h,
        dead_after: h,
        idle_end: h,
        ack_stall: h,
        recover_initiator: h,
        recover_responder: h,
        roster_resume_limit: LIMIT,
        ..fast_timing()
    }
}

/// 单个 Host（Pipe），b 当响应方，c 手工当发起方。
async fn hs_slow() -> Hs {
    let env = Env::with(Carrier::Pipe, slow_timing(), Limits::default());
    let idc = env.roster.add("c", Kind::Node);
    settle().await;
    Hs { env, idc }
}

/// 让名册监视协程把这次变化看完（暂停的钟只在所有任务都闲下来时才往前走）。
async fn settle() {
    sleep(ms(10)).await;
}

async fn set(h: &Hs, s: RosterState) {
    h.env.roster.set_state(s);
    settle().await;
}

/// 名册没确认追平的几种：真的落后、home 失联，或者报 `CaughtUp` 但只拦握手（共享名册等满放弃了对端声称的名册头、
/// 影子重放还没追上本端）。
#[derive(Clone, Copy, Debug)]
enum Lag {
    State(RosterState),
    Hold,
}

const BEHIND: Lag = Lag::State(RosterState::Behind);

/// 让这个名册视图进入 `l`（`Hold`：状态仍是 `CaughtUp`）。
fn lag_on(r: &FakeRoster, l: Lag) {
    match l {
        Lag::State(s) => r.set_state(s),
        Lag::Hold => r.set_hold(true),
    }
}

async fn lag(h: &Hs, l: Lag) {
    lag_on(&h.env.roster, l);
    settle().await;
}

/// 对 b 发一个没有这个会话的 `resume`（或 `new`），返回第 2 条里的错误。
async fn refused(h: &Hs, mode: Mode) -> Option<HsErr> {
    let mut m = h.msg1(mode);
    if mode == Mode::Resume {
        m.peer_inc = Some(h.env.b.inc());
    }
    match h.send(h.craft(&m)).await {
        HsOut::Err(e) => Some(e),
        HsOut::Ok { .. } => None,
        HsOut::Dropped => panic!("{mode:?}: dropped"),
    }
}

/// 响应方第 4 步：`Behind`、`HomeUnreachable`、只拦握手都是 9 分 59 秒放行（落到第 5 步 `nosess`），10 分 01 秒回
/// `roster`；`new` 一直回 `roster`。计时从名册监视看到变化的那一刻算，不是从第一次握手算（9 分 59 秒那次握手不会重新计时）。
/// 修之前：`resume` 一直放行；没有「只拦握手」之前，那种情形 `new`、`resume` 都放行。
#[tokio::test(start_paused = true)]
async fn responder_resume_until_limit_then_roster() {
    for s in [BEHIND, Lag::State(RosterState::HomeUnreachable), Lag::Hold] {
        let h = hs_slow().await;
        lag(&h, s).await;
        assert_eq!(refused(&h, Mode::New).await, Some(HsErr::Roster), "{s:?}: new");
        advance(secs(599)).await;
        assert_eq!(refused(&h, Mode::Resume).await, Some(HsErr::NoSess), "{s:?}: 9 分 59 秒过第 4 步");
        advance(secs(2)).await;
        assert_eq!(refused(&h, Mode::Resume).await, Some(HsErr::Roster), "{s:?}: 10 分 01 秒拒");
        assert_eq!(refused(&h, Mode::New).await, Some(HsErr::Roster), "{s:?}: new");
    }
}

/// 回到 `CaughtUp` 清零：落后 9 分钟、追平、再落后 9 分钟照样放行，再过 1 分 01 秒才拒；追平以后 `new` 照常建。
/// `Frozen` 当场就拒 `resume`（和计时无关）。
#[tokio::test(start_paused = true)]
async fn responder_caught_up_resets_frozen_refuses_new_unaffected() {
    let h = hs_slow().await;
    set(&h, RosterState::Behind).await;
    advance(secs(540)).await;
    set(&h, RosterState::CaughtUp).await;
    assert_eq!(refused(&h, Mode::New).await, None, "追平以后 new 照常");
    set(&h, RosterState::Behind).await;
    advance(secs(540)).await;
    assert_eq!(refused(&h, Mode::Resume).await, Some(HsErr::NoSess), "离最近一次离开 9 分钟");
    advance(secs(61)).await;
    assert_eq!(refused(&h, Mode::Resume).await, Some(HsErr::Roster), "离最近一次离开 10 分 01 秒");
    set(&h, RosterState::CaughtUp).await;
    assert_eq!(refused(&h, Mode::Resume).await, Some(HsErr::NoSess), "追平就放行");
    set(&h, RosterState::Frozen).await;
    assert_eq!(refused(&h, Mode::Resume).await, Some(HsErr::Roster), "冻结当场拒");
}

/// 计时从名册第一次确认不了算（`Roster::confirmed`），不是从离开 `CaughtUp` 算。模拟共享名册断开 home：名册仍报
/// `CaughtUp`、但没确认，前 10 分钟 `new`、`resume` 都过第 4 步；10 分 01 秒名册转 `HomeUnreachable`，`resume` 当场拒。
/// 修之前从这一刻才开始计，要再过 10 分钟（共约 20 分钟）。真正确认以后清零：再落后，9 分 59 秒照常放行。
#[tokio::test(start_paused = true)]
async fn responder_counts_from_first_unconfirmed() {
    let h = hs_slow().await;
    h.env.roster.set_unconfirmed(true);
    settle().await;
    assert_eq!(refused(&h, Mode::New).await, None, "还报 CaughtUp：new 照常");
    advance(secs(601)).await;
    assert_eq!(refused(&h, Mode::Resume).await, Some(HsErr::NoSess), "还报 CaughtUp：resume 过第 4 步");
    set(&h, RosterState::HomeUnreachable).await;
    assert_eq!(refused(&h, Mode::Resume).await, Some(HsErr::Roster), "转 HomeUnreachable 时已经 10 分 01 秒没确认");
    h.env.roster.set_unconfirmed(false);
    set(&h, RosterState::CaughtUp).await;
    set(&h, RosterState::Behind).await;
    advance(secs(599)).await;
    assert_eq!(refused(&h, Mode::Resume).await, Some(HsErr::NoSess), "确认过以后重新计时");
}

/// 确认时复核：9 分 59 秒拿到成功的第 2 条，确认在 10 分 01 秒才到，回 BYE `roster`。已经在跑、没断路由的会话不受影响
/// （名册核对不因为超时结束会话，原来那条路由还挂着）。落后和只拦握手一样。
#[tokio::test(start_paused = true)]
async fn confirm_after_limit_byes_roster_running_session_untouched() {
    for l in [BEHIND, Lag::Hold] {
        let h = hs_slow().await;
        let m = h.msg1(Mode::New);
        let HsOut::Ok { t: mut t1, nt: n1, .. } = h.send(h.craft(&m)).await else { panic!("new") };
        Hs::confirm_ping(&mut t1, &n1).await;
        lag(&h, l).await;
        advance(secs(599)).await;
        let mut r = h.msg1(Mode::Resume);
        (r.sess, r.inc, r.peer_inc) = (m.sess, m.inc, Some(h.env.b.inc()));
        let out = h.send(h.craft(&r)).await;
        let HsOut::Ok { t: mut t2, nt: n2, .. } = out else { panic!("{l:?}: resume at 9:59: {out:?}") };
        advance(secs(2)).await;
        Hs::confirm(&mut t2, &n2, rf::encode_ping(1, 0)).await;
        assert_eq!(Hs::next(&mut t2, &n2).await, Some(RouteFrame::Bye { reason: Bytes::from_static(b"roster") }), "{l:?}");
        settle().await;
        let routes = h.env.b.sessions().iter().find(|s| s.id == m.sess).map(|s| s.routes.len());
        assert_eq!(routes, Some(1), "{l:?}: 原来的会话和路由还在");
    }
}

/// 发起方：9 分 59 秒照常发出第 1 条（对端关了，报的是别的错），10 分 01 秒在发第 1 条之前报名册没就绪；`new` 一直在
/// 发第 1 条之前报名册没就绪。落后和只拦握手一样。
#[tokio::test(start_paused = true)]
async fn initiator_resume_until_limit_then_roster() {
    for l in [BEHIND, Lag::Hold] {
        let h = hs_slow().await;
        let an = h.env.a.node().clone();
        let mc = h.env.roster.member("c").unwrap();
        let c_inc = Inc(crypto::random());
        let (t, tc) = pipe::pair();
        let resp = tokio::spawn(super::attach_and_release::c_answer(h.env.roster.clone(), h.idc.clone(), tc, c_inc));
        let reserve = an.host.reserve_session(&mc.fpr).unwrap();
        let s = hs::initiate(&an, t, &mc, hs::Want::New(SessId(crypto::random()), reserve), None).await.unwrap().unwrap();
        let _c = resp.await.unwrap();
        lag(&h, l).await;
        let (t, _tc) = pipe::pair();
        let reserve = an.host.reserve_session(&mc.fpr).unwrap();
        let r = hs::initiate(&an, t, &mc, hs::Want::New(SessId(crypto::random()), reserve), None).await.map(|o| o.is_some());
        assert!(matches!(r, Err(hs::InitErr::Roster)), "{l:?}: new 出站: {r:?}");
        advance(secs(599)).await;
        let (t, tc) = pipe::pair();
        drop(tc);
        let r = hs::initiate(&an, t, &mc, hs::Want::Resume(s.clone()), None).await.map(|o| o.is_some());
        assert!(!matches!(r, Err(hs::InitErr::Roster)), "{l:?}: 9 分 59 秒照常发起: {r:?}");
        advance(secs(2)).await;
        let (t, _tc) = pipe::pair();
        let r = hs::initiate(&an, t, &mc, hs::Want::Resume(s.clone()), None).await.map(|o| o.is_some());
        assert!(matches!(r, Err(hs::InitErr::Roster)), "{l:?}: 10 分 01 秒: {r:?}");
    }
}

/// 发起方收到第 2 条时复核名册（和响应方确认时复核对称）。9 分 59 秒发出第 1 条（放行），对端拖到 10 分 01 秒
/// 才回成功的第 2 条：发起方不挂这条路由，回 BYE `roster`、报名册没就绪，会话原来的路由不受影响。修之前不复核，路由照样
/// 挂上（`Ok`）。
#[tokio::test(start_paused = true)]
async fn initiator_rechecks_roster_on_msg2() {
    for l in [BEHIND, Lag::Hold] {
        let h = hs_slow().await;
        let an = h.env.a.node().clone();
        let mc = h.env.roster.member("c").unwrap();
        let c_inc = Inc(crypto::random());
        let (t, tc) = pipe::pair();
        let resp = tokio::spawn(super::attach_and_release::c_answer(h.env.roster.clone(), h.idc.clone(), tc, c_inc));
        let reserve = an.host.reserve_session(&mc.fpr).unwrap();
        let s = hs::initiate(&an, t, &mc, hs::Want::New(SessId(crypto::random()), reserve), None).await.unwrap().unwrap();
        let _c = resp.await.unwrap();
        lag(&h, l).await;
        advance(secs(599)).await;
        let (t, mut tc) = pipe::pair();
        let (an2, mc2, s2) = (an.clone(), mc.clone(), s.clone());
        let init = tokio::spawn(async move { hs::initiate(&an2, t, &mc2, hs::Want::Resume(s2), None).await.map(|o| o.is_some()) });
        let first = Transport::recv(tc.stream.as_mut(), &tc.closer).await.unwrap();
        advance(secs(2)).await;
        let hd = header::decode_route_header(&first).unwrap();
        let prologue = header::prologue(&h.env.roster.genesis(), hd.initiator, hd.responder);
        let r = noise::responder_msg1(&h.idc.secret, &prologue, false, hd.msg1).unwrap();
        let ok = Msg2::Ok { inc: c_inc, recv: 0, ts: SystemClock.wall_ms(), roster: h.env.roster.head() };
        let (m2, nt) = r.msg2(None, &ok.encode()).unwrap();
        Transport::send(tc.sink.as_mut(), &tc.closer, Bytes::from(m2)).await.unwrap();
        let r = init.await.unwrap();
        assert!(matches!(r, Err(hs::InitErr::Roster)), "{l:?}: 10 分 01 秒才到的第 2 条: {r:?}");
        assert_eq!(Hs::next(&mut tc, &nt).await, Some(RouteFrame::Bye { reason: Bytes::from_static(b"roster") }), "{l:?}");
        assert_eq!(s.lock().route_count(), 1, "{l:?}: 原来的路由还在，新路由没挂上");
    }
}

/// 两个 host 经同一台假 Hub 走 Relay；返回 a 那一端的名册视图（改它的状态）、两个 host（拿着不让它们停）、a、b 和 Hub。
fn relay_pair() -> (Arc<FakeRoster>, [LinkHost; 2], LinkNode, LinkNode, Arc<FakeHub>) {
    let base = FakeRoster::new();
    let (ida, idb) = (base.add("a", Kind::Node), base.add("b", Kind::Node));
    let hub = FakeHub::new();
    let cfg = || {
        let mut c = HostConfig { timing: slow_timing(), wrap: None, ..HostConfig::default() };
        loopback_direct(&mut c);
        c
    };
    let va = base.view();
    let ha = LinkHost::new(va.clone(), TestClock::new(), cfg()).unwrap();
    let hb = LinkHost::new(base.view(), TestClock::new(), cfg()).unwrap();
    let a = ha.add_node(ida, Some(hub.client("a") as Arc<dyn Signaling>)).unwrap();
    let b = hb.add_node(idb, Some(hub.client("b") as Arc<dyn Signaling>)).unwrap();
    (va, [ha, hb], a, b, hub)
}

/// 建 Relay 之前（`relay_route`）的名册检查。a 的名册落后：9 分 59 秒照常建 Relay（问 Hub、发信令、和 b 配上），
/// 10 分 01 秒当场报名册没追平，不问 Hub、不发信令、不连 Relay。之前没有用例钉住它（变异检查：去掉这处
/// 检查，pa-link 全部测试照过；去掉以后发起前那一处 `initiate_rid` 照样拦，代价是白建一轮 Relay）。
#[tokio::test(start_paused = true)]
async fn relay_route_refuses_resume_after_limit() {
    for l in [BEHIND, Lag::Hold] {
        let (va, _hosts, a, b, hub) = relay_pair();
        let (an, mb) = (a.node().clone(), va.member("b").unwrap());
        settle().await;
        lag_on(&va, l);
        settle().await;
        advance(secs(599)).await;
        let r = hs::relay_route(&an, &mb, Mode::Resume).await;
        assert!(r.is_ok(), "{l:?}: 9 分 59 秒照常建 Relay: {:?}", r.err());
        let before = (hub.who_calls.load(Ordering::SeqCst), hub.initiator_conns.load(Ordering::SeqCst), hub.signals_from("a"));
        assert!(before.1 >= 1 && before.2 >= 1, "{l:?}: {before:?}");
        advance(secs(2)).await;
        let r = hs::relay_route(&an, &mb, Mode::Resume).await;
        assert_eq!(r.err().as_deref(), Some("roster not caught up"), "{l:?}: 10 分 01 秒");
        let after = (hub.who_calls.load(Ordering::SeqCst), hub.initiator_conns.load(Ordering::SeqCst), hub.signals_from("a"));
        assert_eq!(after, before, "{l:?}: 不问 Hub、不连 Relay、不发信令");
        drop(b);
    }
}

/// 只拦握手的那段（共享名册等满放弃了对端声称的名册头）计时照旧从第一次确认不了算：对端报头那一刻名册落后、没确认，
/// 2 分钟后放弃、回到 `CaughtUp` 但只拦握手，放弃不是确认、不清零。所以 `resume` 在离报头 9 分 59 秒放行、10 分 01 秒拒，
/// 不是离放弃 10 分钟；`new` 一直拒。
#[tokio::test(start_paused = true)]
async fn hold_after_give_up_counts_from_claim() {
    let h = hs_slow().await;
    set(&h, RosterState::Behind).await;
    advance(secs(121)).await;
    h.env.roster.set_state(RosterState::CaughtUp);
    lag(&h, Lag::Hold).await;
    assert_eq!(refused(&h, Mode::New).await, Some(HsErr::Roster), "放弃以后 new 拒");
    advance(secs(478)).await;
    assert_eq!(refused(&h, Mode::Resume).await, Some(HsErr::NoSess), "离报头 9 分 59 秒放行");
    advance(secs(2)).await;
    assert_eq!(refused(&h, Mode::Resume).await, Some(HsErr::Roster), "离报头 10 分 01 秒（离放弃 8 分钟）拒");
}

/// 条目到了（共享名册不再拦握手、确认），超过 10 分钟被拒的 `resume` 和一直被拒的 `new` 都当场恢复。
#[tokio::test(start_paused = true)]
async fn hold_released_restores_both_modes() {
    let h = hs_slow().await;
    lag(&h, Lag::Hold).await;
    advance(secs(601)).await;
    assert_eq!(refused(&h, Mode::New).await, Some(HsErr::Roster));
    assert_eq!(refused(&h, Mode::Resume).await, Some(HsErr::Roster));
    h.env.roster.set_hold(false);
    settle().await;
    assert_eq!(refused(&h, Mode::Resume).await, Some(HsErr::NoSess), "resume 恢复");
    assert_eq!(refused(&h, Mode::New).await, None, "new 恢复");
}

/// 「只拦握手」：名册报 `CaughtUp` 但只拦握手时，握手以外的三处和 `CaughtUp` 一样（三个 host 经
/// 假 Hub 走 Relay，a 的名册视图拦握手）：
/// - Dial 在已有会话上开新通道照常（`Behind` 时直接报名册没就绪）；要新建会话的 Dial 当场报名册没就绪，不问 Hub、不发信令；
/// - 入站 Relay 信令不排队、照常处理，真正握手时由闸门拒 `new`：c 拨 a 当场拿到对端的 `roster` 拒绝（`Behind` 时信令排队到
///   过期，c 等到超时）；
/// - `idle_end` 不暂停（`HomeUnreachable` 才暂停），空闲会话照常结束。
///
/// 条目到了（不再拦握手）以后 a 新建会话照常。
#[tokio::test(start_paused = true)]
async fn hold_leaves_dial_signals_idle_like_caught_up() {
    let base = FakeRoster::new();
    let ids = [base.add("a", Kind::Node), base.add("b", Kind::Node), base.add("c", Kind::Node)];
    let hub = FakeHub::new();
    let idle = secs(60);
    let cfg = || {
        let mut c = HostConfig { timing: Timing { idle_end: idle, ..slow_timing() }, wrap: None, ..HostConfig::default() };
        loopback_direct(&mut c);
        c
    };
    let va = base.view();
    let views = [va.clone(), base.view(), base.view()];
    let hosts: Vec<LinkHost> = views.iter().map(|v| LinkHost::new(v.clone(), TestClock::new(), cfg()).unwrap()).collect();
    let nodes: Vec<LinkNode> =
        ids.iter().zip(&hosts).map(|(id, h)| h.add_node(id.clone(), Some(hub.client(&id.cid) as Arc<dyn Signaling>)).unwrap()).collect();
    let (a, c) = (&nodes[0], &nodes[2]);
    for n in &nodes {
        echo(n);
    }
    let ch_hold = a.dial("b", "echo", b"").await.unwrap();
    let sess = a.sessions()[0].id;
    let fpr_b = va.member("b").unwrap().fpr;
    va.set_hold(true);
    settle().await;

    let ch2 = a.dial("b", "echo", b"").await;
    assert!(ch2.is_ok(), "已有会话上开新通道: {:?}", ch2.err());
    let before = (hub.who_calls.load(Ordering::SeqCst), hub.initiator_conns.load(Ordering::SeqCst), hub.signals_from("a"));
    let err = a.dial("c", "echo", b"").await.err();
    assert!(matches!(err, Some(DialError::RosterNotReady)), "要新建会话: {err:?}");
    let after = (hub.who_calls.load(Ordering::SeqCst), hub.initiator_conns.load(Ordering::SeqCst), hub.signals_from("a"));
    assert_eq!(after, before, "不问 Hub、不连 Relay、不发信令");
    let err = c.dial("a", "echo", b"").await.err();
    assert!(matches!(err, Some(DialError::Roster { .. })), "a 照常处理 c 的信令、握手时拒 new: {err:?}");

    assert_eq!(a.with_core(&fpr_b, sess, |core| core.idle_paused()), Some(false), "不暂停 idle_end");
    drop((ch_hold, ch2));
    sleep(idle + secs(5)).await;
    assert!(a.sessions().is_empty(), "空闲会话照常结束");

    va.set_hold(false);
    settle().await;
    let ch = a.dial("c", "echo", b"").await;
    assert!(ch.is_ok(), "条目到了以后新建照常: {:?}", ch.err());
}

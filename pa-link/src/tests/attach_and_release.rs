//! 挂路由前后的竞态、按（对端，`sess`）找会话、丢掉节点时的预留和信令接收端、名册落后时的 `resume` 这几处的回归测试
//! （同一个 cid 加两次的在 `add_node_and_dup.rs` 和 `node::tests_node_core` 的 `add_node_refuses_live_duplicate_allows_after_close_or_drop`；
//! 节点层的单元测试也在 `node::tests_node_core`）。
//!
//! - 握手确认了、复核也过了，到挂路由（`Sess::attach`）的时候会话已经结束 / 在结束中 / 路由满了。挂不上的那条路由上
//!   要按确认时复核的表发 BYE 再关，不能直接关。用 [`Gate`] 把窗口撑开、排成确定的先后。
//! - 测试钩子和 `send_ctrl` 按（对端 FPR，`sess`）找会话：两个对端用了同一个 `sess` 时不会找错。
//! - 上层没 `close` 就丢掉 `LinkNode`，会话结束时会话预留、通道预留照常放回，「丢掉再加」不会把名额耗光。
//! - 节点 `close` 了（`close` 返回之前）、析构了，收信令的协程就放掉 `Signaling::incoming` 交出来的接收端。
//! - `new` 登记以后、挂路由之前会话结束了（挂不上）。发起方按新建失败报错、记退避；响应方回 BYE 后直接返回，不做确认之后
//!   第 4 条（`note_peer_inc`）。同样用 [`Gate`] 把窗口撑开。发起方另两个分支（`Frozen` → 名册没就绪、`Revoked` → 不在册，
//!   都不进退避）由 `initiator_new_frozen_or_revoked_before_attach_reports_that_reason` 钉住。
//! - 本端名册落后时 `resume` 照样放行（两个方向），`new` 仍拒；冻结、吊销照旧拒。放行只到「确认之后第 1 条」
//!   为止：对端是 device、名册头比本端新时照旧 BYE `roster`（这次没动，有用例钉住）。

use super::*;
use crate::error::LinkError;
use std::sync::atomic::{AtomicBool, AtomicU8};
use tokio::sync::watch;

const OFF: u8 = 0;
/// 卡在下一次 `acc_at`：只在 `roster_head_ok` 里调，在确认时复核之后、登记（new）/ 挂路由（resume）之前。
const AT_ACC: u8 = 1;
/// 卡在 `acc_at` 之后的下一次 `kex_clash`：`Node::register` 登记以后的名册复核（`peer_ok`）。这时会话已经进了表、
/// 计时协程起了，路由还没挂上。
const AT_REGISTER: u8 = 2;

/// 名册包一层：按 [`AT_ACC`] / [`AT_REGISTER`] 在指定的地方卡住一次（阻塞调用它的线程），直到测试放行，最多 5 秒。
struct Gate {
    inner: Arc<FakeRoster>,
    mode: AtomicU8,
    after_acc: AtomicBool,
    entered: AtomicBool,
    release: AtomicBool,
}

impl Gate {
    fn new(inner: Arc<FakeRoster>) -> Arc<Gate> {
        Arc::new(Gate {
            inner,
            mode: AtomicU8::new(OFF),
            after_acc: AtomicBool::new(false),
            entered: AtomicBool::new(false),
            release: AtomicBool::new(false),
        })
    }

    fn arm(&self, mode: u8) {
        self.entered.store(false, Ordering::SeqCst);
        self.release.store(false, Ordering::SeqCst);
        self.after_acc.store(false, Ordering::SeqCst);
        self.mode.store(mode, Ordering::SeqCst);
    }

    fn hold(&self) {
        self.entered.store(true, Ordering::SeqCst);
        let t0 = std::time::Instant::now();
        while !self.release.load(Ordering::SeqCst) && t0.elapsed() < secs(5) {
            std::thread::sleep(ms(1));
        }
    }

    async fn entered(&self) {
        wait_until("gate entered", secs(3), || self.entered.load(Ordering::SeqCst)).await;
    }

    fn open(&self) {
        self.release.store(true, Ordering::SeqCst);
    }
}

impl Roster for Gate {
    fn genesis(&self) -> [u8; 32] {
        self.inner.genesis()
    }
    fn head(&self) -> RosterHead {
        self.inner.head()
    }
    fn acc_at(&self, n: u32) -> Option<[u8; 32]> {
        match self.mode.load(Ordering::SeqCst) {
            AT_ACC => {
                if self.mode.compare_exchange(AT_ACC, OFF, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
                    self.hold();
                }
            }
            AT_REGISTER => self.after_acc.store(true, Ordering::SeqCst),
            _ => {}
        }
        self.inner.acc_at(n)
    }
    fn state(&self) -> RosterState {
        self.inner.state()
    }
    fn handshake_hold(&self) -> bool {
        self.inner.handshake_hold()
    }
    fn member(&self, cid: &str) -> Option<LinkPeer> {
        self.inner.member(cid)
    }
    fn member_by_fpr(&self, fpr: &Fpr) -> Option<LinkPeer> {
        self.inner.member_by_fpr(fpr)
    }
    fn kex_clash(&self, k: &[u8; 32]) -> bool {
        if self.after_acc.load(Ordering::SeqCst) && self.mode.compare_exchange(AT_REGISTER, OFF, Ordering::SeqCst, Ordering::SeqCst).is_ok()
        {
            self.hold();
        }
        self.inner.kex_clash(k)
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

/// 一个 Host（名册包了 [`Gate`]，不开 QUIC），上面一个本地身份 `local`；名册里另有手工驱动的 `c`。
struct World {
    base: Arc<FakeRoster>,
    gate: Arc<Gate>,
    host: LinkHost,
    node: LinkNode,
    idc: Arc<FakeId>,
}

async fn world(local: &str, lim: Limits) -> World {
    world_with(local, lim, false).await
}

/// `quic`：开 QUIC（绑 127.0.0.1，`inject_attempt` 要）。
async fn world_with(local: &str, lim: Limits, quic: bool) -> World {
    world_cfg(local, lim, quic, fast_timing()).await
}

/// `timing`：自己给计时。退避相关的用例把第一档新建退避调长，断言就不靠 `fast_timing` 的 200 毫秒窗口。
async fn world_cfg(local: &str, lim: Limits, quic: bool, timing: Timing) -> World {
    let base = FakeRoster::new();
    let idl = base.add(local, Kind::Node);
    let idc = base.add("c", Kind::Node);
    let gate = Gate::new(base.clone());
    let quic_bind = quic.then(|| "127.0.0.1:0".parse().unwrap());
    let mut cfg = HostConfig { timing, limits: lim, quic_bind, wrap: None, ..HostConfig::default() };
    loopback_direct(&mut cfg);
    let host = LinkHost::new(gate.clone(), TestClock::new(), cfg).unwrap();
    let node = host.add_node(idl, None).unwrap();
    // 名册监视协程第一次全量核对跑完再开始
    sleep(ms(100)).await;
    World { base, gate, host, node, idc }
}

fn msg1(base: &FakeRoster, mode: Mode, sess: SessId, inc: Inc, peer_inc: Option<Inc>) -> Msg1 {
    Msg1 { mode, sess, inc, peer_inc, recv: 0, route: RouteKind::Pipe, a: None, ts: SystemClock.wall_ms(), roster: base.head() }
}

/// `from`（身份 `id`）手工当发起方，对 `w.node` 发路由开头和第 1 条，要求第 2 条成功；返回承载和传输状态（还没确认）。
async fn hs_in(w: &World, id: &FakeId, from: &str, m: &Msg1) -> (Transport, Arc<NoiseTransport>) {
    let to = w.node.cid().to_owned();
    let (mut t, tb) = pipe::pair();
    let prologue = header::prologue(&w.base.genesis(), from, &to);
    let (hs0, m1) = noise::initiator_msg1(&id.secret, &w.base.member(&to).unwrap().kex_pub, &prologue, None, &m.encode()).unwrap();
    let first = Bytes::from(header::encode_route_header(from, &to, &m1));
    tokio::spawn(hs::respond(w.node.node().host.clone(), tb, first, RespCtx::Pipe));
    let m2 = timeout(secs(3), Transport::recv(t.stream.as_mut(), &t.closer)).await.unwrap().unwrap();
    let (p2, nt) = noise::initiator_msg2(hs0, &m2).unwrap();
    assert!(matches!(Msg2::parse(&p2).unwrap(), Msg2::Ok { .. }), "msg2 ok");
    (t, nt)
}

/// c 手工当路由响应方：读路由开头和第 1 条，回成功的第 2 条（实例号 `inc`），返回承载和传输状态。
pub(super) async fn c_answer(base: Arc<FakeRoster>, idc: Arc<FakeId>, mut t: Transport, inc: Inc) -> (Transport, Arc<NoiseTransport>) {
    let first = timeout(secs(3), Transport::recv(t.stream.as_mut(), &t.closer)).await.unwrap().unwrap();
    let h = header::decode_route_header(&first).unwrap();
    let prologue = header::prologue(&base.genesis(), h.initiator, h.responder);
    let r = noise::responder_msg1(&idc.secret, &prologue, false, h.msg1).unwrap();
    Msg1::parse(&r.payload).unwrap();
    let ok = Msg2::Ok { inc, recv: 0, ts: SystemClock.wall_ms(), roster: base.head() };
    let (m2, nt) = r.msg2(None, &ok.encode()).unwrap();
    Transport::send(t.sink.as_mut(), &t.closer, Bytes::from(m2)).await.unwrap();
    (t, nt)
}

/// 读到下一个路由帧（解不开 / 断开 / 超时 → None）。
async fn next_frame(t: &mut Transport, nt: &NoiseTransport, d: Duration) -> Option<RouteFrame> {
    let m = timeout(d, Transport::recv(t.stream.as_mut(), &t.closer)).await.ok()?.ok()?;
    rf::decode(nt.open(&m).ok()?).ok()
}

fn bye(reason: &'static [u8]) -> Option<RouteFrame> {
    Some(RouteFrame::Bye { reason: Bytes::from_static(reason) })
}

// ═════════════ 登记以后、挂路由之前会话结束：响应方 ═════════════

#[derive(Clone, Copy, Debug)]
enum Cause {
    /// 本地身份关了（进程退出）：会话以 `Exit` 结束，BYE `lost`。
    Exit,
    /// 对方被吊销：名册核对以 `Revoked` 结束会话，BYE `revoked`。
    Revoke,
}

/// `new`：登记以后、挂路由之前会话结束了（登记以后的名册复核已经过了，复核不过的那条路走不到）。没挂上的路由上第一条传输消息是
/// BYE（没建会话的，只会写 BYE），预留放回。修之前：承载直接被关，c 只看到断开。
async fn new_ended_before_attach(cause: Cause, want: &'static [u8]) {
    timeout(secs(30), async {
        let w = world("b", Limits::default()).await;
        let m = msg1(&w.base, Mode::New, SessId(crypto::random()), Inc(crypto::random()), None);
        let (mut t, nt) = hs_in(&w, &w.idc, "c", &m).await;
        w.gate.arm(AT_REGISTER);
        Hs::confirm(&mut t, &nt, rf::encode_ping(1, 0)).await;
        w.gate.entered().await;
        assert_eq!(w.node.sessions().len(), 1, "登记了、还没挂路由");
        match cause {
            Cause::Exit => w.node.close().await,
            Cause::Revoke => {
                w.base.revoke("c");
                // 只等会话结束（名册核对做的）：删表项的是它的计时协程，那个协程刚由卡住的这个线程 spawn、可能还在它的
                // LIFO 槽里（别的线程偷不走），放行之前不一定跑得到
                wait_until("session ended by the roster check", secs(3), || w.node.node().sessions().iter().all(|s| s.lock().is_ended()))
                    .await;
            }
        }
        w.gate.open();
        assert_eq!(next_frame(&mut t, &nt, secs(3)).await, bye(want), "{cause:?}: first transport message on the unattached route");
        wait_until("table entry and reservation gone", secs(3), || w.node.sessions().is_empty() && w.host.usage().1 == 0).await;
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_exit_between_register_and_attach_gets_bye_lost() {
    new_ended_before_attach(Cause::Exit, b"lost").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_revoked_between_register_and_attach_gets_bye_revoked() {
    new_ended_before_attach(Cause::Revoke, b"revoked").await;
}

type Route = (Transport, Arc<NoiseTransport>);

/// c 和 b 建好会话（第一条路由确认过），再拿到一条 resume 路由的第 2 条（还没确认）。返回（会话的 `sess`，c 的实例号，
/// 第一条路由，resume 路由）。
async fn session_and_resume(w: &World) -> (SessId, Inc, Route, Route) {
    let (sess, inc) = (SessId(crypto::random()), Inc(crypto::random()));
    let (mut t1, n1) = hs_in(w, &w.idc, "c", &msg1(&w.base, Mode::New, sess, inc, None)).await;
    Hs::confirm_ping(&mut t1, &n1).await;
    assert_eq!(w.node.sessions().len(), 1);
    let r = hs_in(w, &w.idc, "c", &msg1(&w.base, Mode::Resume, sess, inc, Some(w.node.inc()))).await;
    (sess, inc, (t1, n1), r)
}

/// resume：确认时复核过了，挂路由之前会话被吊销结束了。没挂上的路由上回 BYE `revoked`（和这个会话别的路由一样）。
/// 修之前：直接关承载。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resume_revoked_before_attach_gets_bye_revoked() {
    timeout(secs(30), async {
        let w = world("b", Limits::default()).await;
        let (_sess, _inc, _r1, (mut t2, n2)) = session_and_resume(&w).await;
        w.gate.arm(AT_ACC);
        Hs::confirm(&mut t2, &n2, rf::encode_ping(1, 0)).await;
        w.gate.entered().await;
        w.base.revoke("c");
        wait_until("session ended by the roster check", secs(3), || w.node.sessions().is_empty()).await;
        w.gate.open();
        assert_eq!(next_frame(&mut t2, &n2, secs(3)).await, bye(b"revoked"));
    })
    .await
    .unwrap();
}

/// resume：挂路由之前会话进入了结束中（确认时复核：「不在结束中」不过 → BYE `lost`）。修之前：直接关承载。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resume_closing_before_attach_gets_bye_lost() {
    timeout(secs(30), async {
        let w = world("b", Limits::default()).await;
        let (sess, _inc, _r1, (mut t2, n2)) = session_and_resume(&w).await;
        w.gate.arm(AT_ACC);
        Hs::confirm(&mut t2, &n2, rf::encode_ping(1, 0)).await;
        w.gate.entered().await;
        assert!(w.node.end_session(&w.base.member("c").unwrap().fpr, sess));
        assert!(w.node.sessions()[0].closing);
        w.gate.open();
        assert_eq!(next_frame(&mut t2, &n2, secs(3)).await, bye(b"lost"));
    })
    .await
    .unwrap();
}

/// resume：两条 resume 路由都过了确认时复核（路由数 1 < 2），后挂的那条挂路由时已经满了（确认时复核：路由数到上限 → BYE `busy`）。
/// 修之前：直接关承载。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resume_routes_full_before_attach_gets_bye_busy() {
    timeout(secs(30), async {
        let w = world("b", Limits { routes_per_session: 2, ..Limits::default() }).await;
        let (sess, inc, _r1, (mut t2, n2)) = session_and_resume(&w).await;
        // 第二条 resume 也拿到第 2 条
        let (mut t3, n3) = hs_in(&w, &w.idc, "c", &msg1(&w.base, Mode::Resume, sess, inc, Some(w.node.inc()))).await;
        w.gate.arm(AT_ACC);
        Hs::confirm(&mut t2, &n2, rf::encode_ping(1, 0)).await;
        w.gate.entered().await;
        // 另一条先挂上：路由到了 2 条
        Hs::confirm_ping(&mut t3, &n3).await;
        assert_eq!(w.node.sessions()[0].routes.len(), 2);
        w.gate.open();
        assert_eq!(next_frame(&mut t2, &n2, secs(3)).await, bye(b"busy"));
        assert_eq!(w.node.sessions()[0].routes.len(), 2, "没挂上");
    })
    .await
    .unwrap();
}

// ═════════════ 登记以后、挂路由之前会话结束：发起方 ═════════════

/// 发起方 `new`：登记以后、挂路由之前本地身份关了。没挂上的路由上发 BYE `lost` 再关（和登记以后复核不过的那条路一样），
/// 对方还在待确认、不建会话（第一条是 BYE 不算确认）。修之前：直接关承载。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn initiator_new_exit_between_register_and_attach_sends_bye_lost() {
    timeout(secs(30), async {
        let w = world("a", Limits::default()).await;
        let an = w.node.node().clone();
        let mc = w.base.member("c").unwrap();
        let (t, tc) = pipe::pair();
        let resp = tokio::spawn(c_answer(w.base.clone(), w.idc.clone(), tc, Inc(crypto::random())));
        w.gate.arm(AT_REGISTER);
        let reserve = an.host.reserve_session(&mc.fpr).unwrap();
        let init = {
            let an = an.clone();
            tokio::spawn(async move { hs::initiate(&an, t, &mc, hs::Want::New(SessId(crypto::random()), reserve), None).await.map(|_| ()) })
        };
        let (mut tc, nc) = resp.await.unwrap();
        w.gate.entered().await;
        assert_eq!(w.node.sessions().len(), 1, "登记了、还没挂路由");
        w.node.close().await;
        w.gate.open();
        let r = timeout(secs(3), init).await.unwrap().unwrap();
        // `new` 没挂上就是没成功，按会话结束的原因（这里是进程退出）报错，不再返回已经结束的会话
        assert!(matches!(r, Err(hs::InitErr::Gone)), "{r:?}");
        assert_eq!(next_frame(&mut tc, &nc, secs(3)).await, bye(b"lost"));
        wait_until("table entry and reservation gone", secs(3), || w.node.sessions().is_empty() && w.host.usage().1 == 0).await;
    })
    .await
    .unwrap();
}

/// 发起方 resume：收到第 2 条以后、挂路由之前会话进入了结束中。没挂上的路由上发 BYE `lost` 再关。修之前：直接关承载。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn initiator_resume_closing_before_attach_sends_bye_lost() {
    timeout(secs(30), async {
        let w = world("a", Limits::default()).await;
        let an = w.node.node().clone();
        let mc = w.base.member("c").unwrap();
        let c_inc = Inc(crypto::random());
        // 先建好会话（c 不回 PONG 也不要紧：会话在 a 这边是活的）
        let (t, tc) = pipe::pair();
        let resp = tokio::spawn(c_answer(w.base.clone(), w.idc.clone(), tc, c_inc));
        let reserve = an.host.reserve_session(&mc.fpr).unwrap();
        let s = hs::initiate(&an, t, &mc, hs::Want::New(SessId(crypto::random()), reserve), None).await.unwrap().unwrap();
        let _r1 = resp.await.unwrap();
        // resume 路由
        let (t, tc) = pipe::pair();
        let resp = tokio::spawn(c_answer(w.base.clone(), w.idc.clone(), tc, c_inc));
        w.gate.arm(AT_ACC);
        let init = {
            let (an, mc, s) = (an.clone(), mc.clone(), s.clone());
            tokio::spawn(async move { hs::initiate(&an, t, &mc, hs::Want::Resume(s), None).await.map(|_| ()) })
        };
        let (mut tc, nc) = resp.await.unwrap();
        w.gate.entered().await;
        assert!(w.node.end_session(&s.peer.fpr, s.id));
        w.gate.open();
        let r = timeout(secs(3), init).await.unwrap().unwrap();
        assert!(matches!(r, Err(hs::InitErr::Gone)), "{r:?}");
        assert_eq!(next_frame(&mut tc, &nc, secs(3)).await, bye(b"lost"));
    })
    .await
    .unwrap();
}

// ═════════════ new 挂不上之后的控制流 ═════════════

/// 发起方：Dial 新建的 `new` 登记以后、挂路由之前会话结束了（这里是对方换了实例号，`note_peer_inc` 以 `NewInc` 结束它），
/// 节点没关。Dial 报新建失败（「连不上」、带重试时刻）、记新建的退避，退避期内再 Dial 直接报同样的错、不再握手；对方的第一条
/// 传输消息是 BYE，没建会话。修之前：`initiate` 返回 `Ok(Some(已经结束的会话))`，`create_session` 当成功、不记退避，Dial 报
/// `Reset(Local(Lost))`，下一次 Dial 马上又握手。
///
/// 「记了退避」直接看退避表（第几档、`until` 在未来），不靠退避期还没过这件事；第二次 Dial 要落在退避期内才有意义，所以这个
/// 用例把第一档新建退避调成 5 秒，不用 `fast_timing` 的 200 毫秒（CI 卡顿超过 200 毫秒就会真的去握手、
/// 拿到 c 的 REJECT `nosvc`）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn initiator_new_ended_before_attach_fails_dial_into_backoff() {
    timeout(secs(30), async {
        let t = Timing { new_backoff: vec![secs(5), secs(10)], ..fast_timing() };
        let w = world_cfg("a", Limits::default(), false, t).await;
        // c 也是这个 Host 上的本地身份：a 拨 c 走本机管道，c 的响应方是真的
        let c = w.host.add_node(w.idc.clone(), None).unwrap();
        sleep(ms(100)).await;
        let mc = w.base.member("c").unwrap();
        w.gate.arm(AT_REGISTER);
        let dial = {
            let a = w.node.clone();
            tokio::spawn(async move { a.dial_timeout("c", "nope", b"", secs(5)).await.map(|_| ()) })
        };
        w.gate.entered().await;
        assert_eq!(w.node.sessions().len(), 1, "登记了、还没挂路由");
        w.node.node().note_peer_inc(&mc, Inc(crypto::random()));
        w.gate.open();
        let r = timeout(secs(5), dial).await.unwrap().unwrap();
        assert!(matches!(r, Err(DialError::Unreachable { retry_at: Some(_), .. })), "{r:?}");
        // 退避表里有这个对端：从第一档起、退避期还没过（不靠时间窗断言）
        let b = w.node.new_backoff_of(&mc.fpr);
        assert!(matches!(b, Some((0, until)) if until > Instant::now()), "记了新建退避：{b:?}");
        // 退避期内（这个用例的第一档是 5 秒）：直接报同样的错。真握手的话 c 会回 REJECT `nosvc`
        let r2 = w.node.dial_timeout("c", "nope", b"", secs(2)).await.map(|_| ());
        assert!(matches!(r2, Err(DialError::Unreachable { retry_at: Some(_), .. })), "{r2:?}");
        assert!(c.sessions().is_empty(), "第一条传输消息是 BYE：c 没建会话");
        wait_until("a's table entry and reservations gone", secs(3), || w.node.sessions().is_empty() && w.host.usage().1 == 0).await;
    })
    .await
    .unwrap();
}

/// 响应方：c 的旧实例和 b 有一个会话；c 的新实例来 `new`，登记以后、挂路由之前只有这个新会话结束了。挂不上的路由上回 BYE
/// `lost`、直接返回，不做确认之后第 4 条：旧实例的会话不被这个没建成的会话牵连。修之前：照走 `note_peer_inc`，旧实例的会话
/// 被以 `NewInc` 结束（BYE `newinc`）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn responder_new_ended_before_attach_skips_note_peer_inc() {
    timeout(secs(30), async {
        let w = world("b", Limits::default()).await;
        let fc = w.base.member("c").unwrap().fpr;
        let old = SessId(crypto::random());
        let (mut t1, n1) = hs_in(&w, &w.idc, "c", &msg1(&w.base, Mode::New, old, Inc(crypto::random()), None)).await;
        Hs::confirm_ping(&mut t1, &n1).await;
        let new = SessId(crypto::random());
        let (mut t2, n2) = hs_in(&w, &w.idc, "c", &msg1(&w.base, Mode::New, new, Inc(crypto::random()), None)).await;
        w.gate.arm(AT_REGISTER);
        Hs::confirm(&mut t2, &n2, rf::encode_ping(1, 0)).await;
        w.gate.entered().await;
        assert_eq!(w.node.sessions().len(), 2, "新会话登记了、还没挂路由");
        assert_eq!(w.node.with_core(&fc, new, |c| c.end(crate::session::EndKind::Lost, Instant::now())), Some(()));
        w.gate.open();
        assert_eq!(next_frame(&mut t2, &n2, secs(3)).await, bye(b"lost"));
        sleep(ms(300)).await;
        let ss = w.node.sessions();
        assert!(ss.len() == 1 && ss[0].id == old && !ss[0].closing, "旧实例的会话还在：{:?}", ss.iter().map(|s| s.id).collect::<Vec<_>>());
    })
    .await
    .unwrap();
}

/// 发起方挂不上时按会话结束的原因报错的另两个分支：`Frozen` → `InitErr::Roster` → Dial 报「名册没就绪」；`Revoked` →
/// `InitErr::Revoked` → Dial 报「不在册」。两种都**不进**新建退避（`new_session` 只给 busy / roster / 连不上记退避），
/// 所以上层看到的是当场的原因、不是「连不上 + 重试时刻」。把 `Revoked` 映射成 `Gone` 的变异曾经让全量测试照过，
/// 这个用例把两个分支钉住。
///
/// 这里用测试钩子直接把刚登记的会话以 `Frozen` / `Revoked` 结束：真实路径是冻结、吊销正好落在 `register` 的名册复核之后、
/// 挂路由之前（名册监视协程 `recheck_roster` 结束它）。落在复核之前的走 `RegErr::Ended`，映射一样、是另一条路。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn initiator_new_frozen_or_revoked_before_attach_reports_that_reason() {
    timeout(secs(40), async {
        let w = world("a", Limits::default()).await;
        let _c = w.host.add_node(w.idc.clone(), None).unwrap();
        sleep(ms(100)).await;
        let mc = w.base.member("c").unwrap();
        for (kind, want) in
            [(crate::session::EndKind::Frozen, DialError::RosterNotReady), (crate::session::EndKind::Revoked, DialError::NotMember)]
        {
            w.gate.arm(AT_REGISTER);
            let dial = {
                let a = w.node.clone();
                tokio::spawn(async move { a.dial_timeout("c", "nope", b"", secs(5)).await.map(|_| ()) })
            };
            w.gate.entered().await;
            let ss = w.node.sessions();
            assert_eq!(ss.len(), 1, "{kind:?}：登记了、还没挂路由");
            let k = kind.clone();
            assert_eq!(w.node.with_core(&mc.fpr, ss[0].id, |c| c.end(k, Instant::now())), Some(()), "{kind:?}");
            w.gate.open();
            let r = timeout(secs(5), dial).await.unwrap().unwrap();
            assert_eq!(r, Err(want), "{kind:?}");
            assert_eq!(w.node.new_backoff_of(&mc.fpr), None, "{kind:?}：不进新建退避");
            wait_until("table entry gone", secs(3), || w.node.sessions().is_empty()).await;
        }
    })
    .await
    .unwrap();
}

// ═════════════ 名册落后期间放行 resume、只拦 new ═════════════

/// 响应方：本端名册落后时，`resume` 照样过第 4 步和确认时复核、挂得上，`new` 仍回 `err:"roster"`。
/// 修之前：`resume` 也回 `roster`，这期间断了路由的会话恢复不了。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn behind_responder_admits_resume_refuses_new() {
    timeout(secs(30), async {
        let h = Hs::new().await;
        let m = h.msg1(Mode::New);
        let HsOut::Ok { t: mut t1, nt: n1, .. } = h.send(h.craft(&m)).await else { panic!("new") };
        Hs::confirm_ping(&mut t1, &n1).await;
        h.env.roster.set_state(RosterState::Behind);
        sleep(ms(100)).await;
        let mut r = h.msg1(Mode::Resume);
        (r.sess, r.inc, r.peer_inc) = (m.sess, m.inc, Some(h.env.b.inc()));
        let out = h.send(h.craft(&r)).await;
        let HsOut::Ok { t: mut t2, nt: n2, .. } = out else { panic!("resume while behind: {out:?}") };
        Hs::confirm_ping(&mut t2, &n2).await;
        let routes = h.env.b.sessions().iter().find(|s| s.id == m.sess).map(|s| s.routes.len());
        assert_eq!(routes, Some(2), "resume 路由挂上了");
        assert!(matches!(h.send(h.craft(&h.msg1(Mode::New))).await, HsOut::Err(HsErr::Roster)), "new 仍拒");
    })
    .await
    .unwrap();
}

/// 安全边界：放行的只是「本端名册没追平」。名册落后、对方在确认之前被吊销的，确认时复核照旧回 BYE `revoked`；冻结时
/// `resume` 照旧在第 4 步回 `roster`（会话已经因冻结结束，放行的话会落到第 5 步回 `nosess`）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn behind_resume_still_refuses_revoked_and_frozen() {
    timeout(secs(40), async {
        let resume_of = |h: &Hs, m: &Msg1| {
            let mut r = h.msg1(Mode::Resume);
            (r.sess, r.inc, r.peer_inc) = (m.sess, m.inc, Some(h.env.b.inc()));
            r
        };
        // 落后 + 吊销
        let h = Hs::new().await;
        let m = h.msg1(Mode::New);
        let HsOut::Ok { t: mut t1, nt: n1, .. } = h.send(h.craft(&m)).await else { panic!("new") };
        Hs::confirm_ping(&mut t1, &n1).await;
        h.env.roster.set_state(RosterState::Behind);
        sleep(ms(100)).await;
        let HsOut::Ok { t: mut t2, nt: n2, .. } = h.send(h.craft(&resume_of(&h, &m))).await else { panic!("resume") };
        h.env.roster.revoke("c");
        sleep(ms(100)).await;
        Hs::confirm(&mut t2, &n2, rf::encode_ping(1, 0)).await;
        assert_eq!(Hs::next(&mut t2, &n2).await, bye(b"revoked"));
        wait_until("c's session torn down", secs(3), || h.b_sessions() == 0).await;
        // 冻结
        let h = Hs::new().await;
        let m = h.msg1(Mode::New);
        let HsOut::Ok { t: mut t1, nt: n1, .. } = h.send(h.craft(&m)).await else { panic!("new") };
        Hs::confirm_ping(&mut t1, &n1).await;
        h.env.roster.set_state(RosterState::Frozen);
        sleep(ms(100)).await;
        let out = h.send(h.craft(&resume_of(&h, &m))).await;
        assert!(matches!(out, HsOut::Err(HsErr::Roster)), "{out:?}");
    })
    .await
    .unwrap();
}

/// 发起方（`docs/specs/link-protocol.md` §3.2 同一个口径）：本端名册落后时自己也能发起 `resume`，路由挂得上；`new` 仍在发第 1 条之前报名册没就绪。
/// 修之前：`resume` 也在发第 1 条之前被拒（`InitErr::Roster`），建 Relay 的协程同样被 `relay_route` 拦下。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn behind_initiator_resumes_refuses_new() {
    timeout(secs(30), async {
        let w = world("a", Limits::default()).await;
        let an = w.node.node().clone();
        let mc = w.base.member("c").unwrap();
        let c_inc = Inc(crypto::random());
        let (t, tc) = pipe::pair();
        let resp = tokio::spawn(c_answer(w.base.clone(), w.idc.clone(), tc, c_inc));
        let reserve = an.host.reserve_session(&mc.fpr).unwrap();
        let s = hs::initiate(&an, t, &mc, hs::Want::New(SessId(crypto::random()), reserve), None).await.unwrap().unwrap();
        let _r1 = resp.await.unwrap();
        w.base.set_state(RosterState::Behind);
        sleep(ms(100)).await;
        let (t, tc) = pipe::pair();
        let resp = tokio::spawn(c_answer(w.base.clone(), w.idc.clone(), tc, c_inc));
        let r = hs::initiate(&an, t, &mc, hs::Want::Resume(s.clone()), None).await.map(|o| o.is_some());
        assert!(matches!(r, Ok(false)), "{r:?}");
        let _r2 = resp.await.unwrap();
        assert_eq!(s.lock().route_count(), 2, "resume 路由挂上了");
        let (t, _tc) = pipe::pair();
        let reserve = an.host.reserve_session(&mc.fpr).unwrap();
        let r = hs::initiate(&an, t, &mc, hs::Want::New(SessId(crypto::random()), reserve), None).await.map(|o| o.is_some());
        assert!(matches!(r, Err(hs::InitErr::Roster)), "{r:?}");
    })
    .await
    .unwrap();
}

/// 放行只到「确认之后第 1 条」为止：对端是 **device**、报的名册头比本端新时，`resume` 照旧在确认之后第 1 条回 BYE
/// `roster`（这条不分 `new` / `resume`，本来就是本端进入名册落后的来源，握手确认之后第 1 条）。这次没动它，钉住边界：
/// 「device 报了更新的头」引起的落后，和**那台 device** 的 `resume` 仍连不上，原来的路由和会话不受影响。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn behind_resume_still_bye_roster_when_device_reports_newer_head() {
    timeout(secs(30), async {
        let h = Hs::new().await;
        let dev = h.env.roster.add("dev", Kind::Device);
        let from_dev = |m: &Msg1| {
            let mut c = h.craft(m);
            c.from = "dev".into();
            c.secret = dev.secret.clone();
            c
        };
        // 先和这台 device 建好一个会话（名册头一致）
        let m = h.msg1(Mode::New);
        let HsOut::Ok { t: mut t1, nt: n1, .. } = h.send(from_dev(&m)).await else { panic!("new") };
        Hs::confirm_ping(&mut t1, &n1).await;
        // 它报了更新的名册头、本端落后：resume 过了第 4 步（拿到成功的第 2 条），确认之后第 1 条仍回 BYE roster
        h.env.roster.set_state(RosterState::Behind);
        sleep(ms(100)).await;
        let mut r = h.msg1(Mode::Resume);
        (r.sess, r.inc, r.peer_inc) = (m.sess, m.inc, Some(h.env.b.inc()));
        r.roster = RosterHead { n: h.env.roster.head().n + 5, acc: [7; 32] };
        let out = h.send(from_dev(&r)).await;
        let HsOut::Ok { t: mut t2, nt: n2, .. } = out else { panic!("resume msg2: {out:?}") };
        Hs::confirm(&mut t2, &n2, rf::encode_ping(1, 0)).await;
        assert_eq!(Hs::next(&mut t2, &n2).await, bye(b"roster"), "确认之后第 1 条照旧回 BYE roster");
        assert_eq!(h.env.roster.newer_noted().len(), 1, "更新的头交给了 note_newer_head");
        sleep(ms(300)).await;
        let routes = h.env.b.sessions().iter().find(|s| s.id == m.sess).map(|s| s.routes.len());
        assert_eq!(routes, Some(1), "原来的路由和会话不受影响");
    })
    .await
    .unwrap();
}

// ═════════════ 两个对端用了同一个 sess ═════════════

/// 读这条路由 `d` 这么久，收集收到的 CTRL 的内容（会话帧种类 CTRL）；别的帧跳过。
async fn ctrls(t: &mut Transport, nt: &NoiseTransport, d: Duration) -> Vec<Bytes> {
    let end = Instant::now() + d;
    let mut got = Vec::new();
    while let Ok(Ok(m)) = timeout(end.saturating_duration_since(Instant::now()), Transport::recv(t.stream.as_mut(), &t.closer)).await {
        if let Ok(pt) = nt.open(&m)
            && let Ok(RouteFrame::Sess { frame, .. }) = rf::decode(pt)
            && frame[0] == crate::wire::sess::FrameKind::Ctrl as u8
        {
            got.push(frame.slice(5..));
        }
    }
    got
}

/// b 上有两个会话，对端 a、c 用了**同一个 `sess`**（响应方会话的 `sess` 是对端选的）。`send_ctrl` 和测试钩子按（对端 FPR，
/// `sess`）找会话：每个都只碰指定对端的那个会话；给一个没有这个 `sess` 的对端，什么都找不到、什么都不做。
/// 修之前只按 `sess` 找：`find` 在 HashMap 里随便挑一个（两个方向里总有一个找错），`close_routes` 两个会话一起关。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn same_sess_two_peers_lookup_by_peer_and_sess() {
    timeout(secs(30), async {
        let w = world_with("b", Limits::default(), true).await;
        let ida = w.base.add("a", Kind::Node);
        let _idx = w.base.add("x", Kind::Node);
        let sess = SessId(crypto::random());
        let (mut ta, na) = hs_in(&w, &ida, "a", &msg1(&w.base, Mode::New, sess, Inc(crypto::random()), None)).await;
        Hs::confirm_ping(&mut ta, &na).await;
        let (mut tc, nc) = hs_in(&w, &w.idc, "c", &msg1(&w.base, Mode::New, sess, Inc(crypto::random()), None)).await;
        Hs::confirm_ping(&mut tc, &nc).await;
        assert_eq!(w.node.sessions().len(), 2, "two sessions with the same sess");
        let fpr = |cid: &str| w.base.member(cid).unwrap().fpr;
        let (fa, fc, fx) = (fpr("a"), fpr("c"), fpr("x"));
        // with_core
        assert_eq!(w.node.with_core(&fa, sess, |c| c.peer.cid.clone()).as_deref(), Some("a"));
        assert_eq!(w.node.with_core(&fc, sess, |c| c.peer.cid.clone()).as_deref(), Some("c"));
        assert_eq!(w.node.with_core(&fx, sess, |c| c.peer.cid.clone()), None);
        // send_ctrl：两个方向各发一条，各自只到指定的对端
        let (to_a, to_c) = (Bytes::from_static(br#"{"t":"to-a"}"#), Bytes::from_static(br#"{"t":"to-c"}"#));
        assert!(w.node.send_ctrl(&fc, sess, to_c.clone()));
        assert!(w.node.send_ctrl(&fa, sess, to_a.clone()));
        assert!(!w.node.send_ctrl(&fx, sess, to_a.clone()), "x has no such session");
        assert_eq!(ctrls(&mut tc, &nc, ms(500)).await, vec![to_c]);
        assert_eq!(ctrls(&mut ta, &na, ms(500)).await, vec![to_a]);
        // inject_attempt：尝试（连同 PSK）登记在指定对端的会话上（b 是两个会话的响应方，只登记、不拨）
        let addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let (aa, ac): ([u8; 8], [u8; 8]) = (crypto::random(), crypto::random());
        w.node.inject_attempt(&fa, sess, aa, crypto::random(), addr).await.unwrap();
        w.node.inject_attempt(&fc, sess, ac, crypto::random(), addr).await.unwrap();
        assert!(matches!(w.node.inject_attempt(&fx, sess, crypto::random(), crypto::random(), addr).await, Err(LinkError::NoSession)));
        let d = w.node.node().host.direct.clone().expect("gate");
        let scope = |f: &Fpr| crate::direct::attempt::Scope { local: "b".into(), peer: *f, sess };
        let found = |a: [u8; 8], f: &Fpr| d.table(|t, _, _, _| t.psk(&scope(f), &AttemptId(a)).is_some());
        assert!(found(aa, &fa) && !found(aa, &fc));
        assert!(found(ac, &fc) && !found(ac, &fa));
        // end_session：只让 c 的会话进入结束中
        assert!(!w.node.end_session(&fx, sess));
        assert!(w.node.end_session(&fc, sess));
        let closing = |cid: &str| w.node.sessions().iter().find(|s| s.peer.cid == cid).map(|s| s.closing);
        assert_eq!((closing("a"), closing("c")), (Some(false), Some(true)));
        // close_routes：只关 a 的路由（BYE lost），c 的照旧是活的
        w.node.close_routes(&fx, sess, RouteKind::Pipe, ByeReason::Lost);
        w.node.close_routes(&fa, sess, RouteKind::Pipe, ByeReason::Lost);
        assert_eq!(next_frame_skipping(&mut ta, &na).await, bye(b"lost"));
        let live = |cid: &str| w.node.sessions().iter().find(|s| s.peer.cid == cid).map(|s| s.routes.iter().any(|r| r.1));
        assert_eq!((live("a"), live("c")), (Some(false), Some(true)));
    })
    .await
    .unwrap();
}

/// 读到下一个 BYE（最多 3 秒），中间的 PING、会话帧（比如没被确认的 CTRL 重传）跳过。
async fn next_frame_skipping(t: &mut Transport, nt: &NoiseTransport) -> Option<RouteFrame> {
    let end = Instant::now() + secs(3);
    loop {
        match next_frame(t, nt, end.saturating_duration_since(Instant::now())).await? {
            f @ RouteFrame::Bye { .. } => return Some(f),
            _ => continue,
        }
    }
}

// ═════════════ 上层没 close 就丢掉 LinkNode ═════════════

/// `from`（身份 `id`）手工当发起方对本机身份 `to` 握手，返回承载、传输状态和第 2 条的载荷（不要求成功）。
async fn hs_to(
    host: &Arc<crate::node::Host>,
    base: &FakeRoster,
    id: &FakeId,
    from: &str,
    to: &str,
    m: &Msg1,
) -> (Transport, Arc<NoiseTransport>, Msg2) {
    let (mut t, tb) = pipe::pair();
    let prologue = header::prologue(&base.genesis(), from, to);
    let (hs0, m1) = noise::initiator_msg1(&id.secret, &base.member(to).unwrap().kex_pub, &prologue, None, &m.encode()).unwrap();
    tokio::spawn(hs::respond(host.clone(), tb, Bytes::from(header::encode_route_header(from, to, &m1)), RespCtx::Pipe));
    let m2 = timeout(secs(3), Transport::recv(t.stream.as_mut(), &t.closer)).await.unwrap().unwrap();
    let (p2, nt) = noise::initiator_msg2(hs0, &m2).unwrap();
    (t, nt, Msg2::parse(&p2).unwrap())
}

/// 上层没 `close` 就把
/// `LinkNode` 丢了，会话由计时协程以 `Lost` 结束（对方收到 BYE `lost`），会话预留照常放回；照文档「丢掉再加」几轮以后，
/// 会话名额还在，新的 `new` 照常成功。
///
/// 修之前：计时协程发现节点没了，`end(Lost)` 完直接返回，`Effect::Ended` 不处理，`usage()` 每轮多 1、不回落；会话总数 2 的
/// 时候第 3 次的 `new` 回 `busy`。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropped_node_gives_back_session_reserve_and_readd_works() {
    timeout(secs(30), async {
        let base = FakeRoster::new();
        let idb = base.add("b", Kind::Node);
        let idc = base.add("c", Kind::Node);
        let lim = Limits { sessions_total: 2, ..Limits::default() };
        let reserve = lim.session_reserve;
        let cfg = HostConfig { timing: fast_timing(), limits: lim, quic_bind: None, wrap: None, ..HostConfig::default() };
        let host = LinkHost::new(base.clone(), TestClock::new(), cfg).unwrap();
        let mut keep = Vec::new();
        for round in 0..2usize {
            let b = host.add_node(idb.clone(), None).expect("re-add after drop");
            sleep(ms(100)).await;
            let bh = b.node().host.clone();
            let (mut t, nt, m2) =
                hs_to(&bh, &base, &idc, "c", "b", &msg1(&base, Mode::New, SessId(crypto::random()), Inc(crypto::random()), None)).await;
            assert!(matches!(m2, Msg2::Ok { .. }), "round {round}: {m2:?}");
            Hs::confirm_ping(&mut t, &nt).await;
            assert_eq!(b.sessions().len(), 1);
            assert_eq!(host.usage().1, 1, "round {round}: only this round's session holds a reservation");
            drop(bh);
            // 上层没 close 就丢掉了 LinkNode
            drop(b);
            assert_eq!(next_frame_skipping(&mut t, &nt).await, bye(b"lost"), "round {round}: b's session ended after the node was dropped");
            wait_until("session reservation given back", secs(2), || host.usage() == (0, 0)).await;
            keep.push((t, nt));
        }
        // 第三次：名额都还在，新建照常成功
        let b = host.add_node(idb.clone(), None).unwrap();
        sleep(ms(100)).await;
        let bh = b.node().host.clone();
        let (mut t, nt, m2) =
            hs_to(&bh, &base, &idc, "c", "b", &msg1(&base, Mode::New, SessId(crypto::random()), Inc(crypto::random()), None)).await;
        assert!(matches!(m2, Msg2::Ok { .. }), "{m2:?}");
        Hs::confirm_ping(&mut t, &nt).await;
        assert_eq!(b.sessions().len(), 1);
        assert_eq!(host.usage(), (reserve, 1));
    })
    .await
    .unwrap();
}

/// 通道那一半：丢掉的节点上有打开的通道（本端 Dial 开的，预留在通道身上），会话以 `Lost` 结束时通道预留也放回。
/// 上层手里的 `Channel` 还没 drop 也一样（预留跟着通道的结束走，不跟着句柄）。对方（同一个 Host 上的 b）收到 BYE `lost`，
/// 它那边照常结束、放回。
///
/// 修之前：a 这边的会话预留和通道预留都不还，`usage()` 停在（会话预留 + 通道预留，1）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropped_node_gives_back_channel_reserve() {
    timeout(secs(30), async {
        let Env { hosts, a, b, .. } = Env::new(Carrier::Pipe).await;
        let lim = Limits::default();
        assert_eq!(hosts[0].usage(), (0, 0));
        let mut ch = a.dial("b", "echo", b"").await.expect("dial");
        ch.write_all(b"hi").await.unwrap();
        let mut buf = [0u8; 2];
        ch.read_exact(&mut buf).await.unwrap();
        // a、b 各一个会话（预留在会话身上），各一个通道（a 的在 Dial 时、b 的在 accept 时预留）
        assert_eq!(hosts[0].usage(), (2 * (lim.session_reserve + lim.channel_reserve), 2));
        drop(a);
        wait_until("both sessions gone on b", secs(3), || b.sessions().is_empty()).await;
        wait_until("all reservations given back", secs(2), || hosts[0].usage() == (0, 0)).await;
        assert!(ch.read(&mut buf).await.is_err(), "channel ended with the session");
    })
    .await
    .unwrap();
}

// ═════════════ 节点关了、析构了，放掉信令的接收端 ═════════════

/// 只记下 `incoming` 交出去的发送端（看节点放没放掉接收端），别的都报不可用。
#[derive(Default)]
struct SigProbe {
    txs: Mutex<Vec<tokio::sync::mpsc::Sender<SigIn>>>,
}

impl SigProbe {
    fn released(&self, i: usize) -> bool {
        self.txs.lock().unwrap()[i].is_closed()
    }
}

#[async_trait::async_trait]
impl Signaling for SigProbe {
    fn caps(&self) -> Caps {
        Caps::default()
    }
    async fn sig(&self, _: &str, _: Bytes) -> Result<u32, crate::traits::SigError> {
        Err(crate::traits::SigError::Unavailable("probe".into()))
    }
    fn incoming(&self) -> tokio::sync::mpsc::Receiver<SigIn> {
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        self.txs.lock().unwrap().push(tx);
        rx
    }
    async fn who(&self) -> Result<crate::traits::Online, crate::traits::SigError> {
        Err(crate::traits::SigError::Unavailable("probe".into()))
    }
    async fn relay(&self, _: [u8; 16], _: RelayRole) -> Result<Box<dyn crate::traits::RelayConn>, crate::traits::RelayError> {
        Err(crate::traits::RelayError::Unavailable("probe".into()))
    }
    fn epoch(&self) -> crate::traits::Epoch {
        crate::traits::Epoch { conn: 0, checked: 0 }
    }
    fn refresh(&self) {}
}

/// `LinkNode::close()` 返回的时候，收信令的协程已经停了、接收端已经放了，同一个 `Signaling`
/// 马上就能交给新的节点；不 close 直接丢掉的，析构以后也很快放掉（不等下一条信令）；`LinkHost::close()` 也一样。
///
/// 修之前：收信令的协程只在下一条信令到了、发现节点没了时才停，三处都一直拿着接收端。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closed_or_dropped_node_releases_signal_receiver() {
    timeout(secs(30), async {
        let base = FakeRoster::new();
        let idb = base.add("b", Kind::Node);
        let host = LinkHost::new(base.clone(), TestClock::new(), HostConfig { quic_bind: None, ..HostConfig::default() }).unwrap();
        let p = Arc::new(SigProbe::default());
        let b = host.add_node(idb.clone(), Some(p.clone() as Arc<dyn Signaling>)).unwrap();
        sleep(ms(100)).await;
        assert!(!p.released(0), "节点在用");
        b.close().await;
        assert!(p.released(0), "close 返回时接收端已经放了");
        // 不 close、直接丢掉
        let b = host.add_node(idb.clone(), Some(p.clone() as Arc<dyn Signaling>)).unwrap();
        sleep(ms(100)).await;
        assert!(!p.released(1));
        drop(b);
        wait_until("dropped node releases the signal receiver", secs(2), || p.released(1)).await;
        // LinkHost::close
        let b = host.add_node(idb, Some(p.clone() as Arc<dyn Signaling>)).unwrap();
        sleep(ms(100)).await;
        assert!(!p.released(2));
        host.close().await;
        assert!(p.released(2), "LinkHost::close 返回时接收端已经放了");
        drop(b);
    })
    .await
    .unwrap();
}

//! 握手到登记会话这一段的竞态和计数：同一个 `sess` 的并发、先后 `new`，复核和登记之间名册变了，按对数的会话上限，
//! 第 1 步就回 BYE `roster` 的握手照样计入额度。

use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize};
use tokio::sync::watch;

/// 名册包一层：armed 时第一次 `acc_at`（只在 roster_head_ok 里调：确认时复核、`has_sess` 之后，登记之前）阻塞，
/// 直到测试放行（最多 3 秒）。用来把「同一个 `sess` 的两个 `new` 握手并发确认」的竞态窗口撑开、排成确定的先后。
struct GateRoster {
    inner: Arc<FakeRoster>,
    armed: AtomicBool,
    entered: AtomicBool,
    release: AtomicBool,
}

impl Roster for GateRoster {
    fn genesis(&self) -> [u8; 32] {
        self.inner.genesis()
    }
    fn head(&self) -> RosterHead {
        self.inner.head()
    }
    fn acc_at(&self, n: u32) -> Option<[u8; 32]> {
        if self.armed.swap(false, Ordering::SeqCst) {
            self.entered.store(true, Ordering::SeqCst);
            let t0 = std::time::Instant::now();
            while !self.release.load(Ordering::SeqCst) && t0.elapsed() < std::time::Duration::from_secs(3) {
                std::thread::sleep(ms(1));
            }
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

/// c 手工当发起方：发路由开头和第 1 条，等第 2 条，返回承载、传输状态（还没确认）和第 2 条的载荷。
async fn c_hs(host: &Arc<crate::node::Host>, base: &FakeRoster, idc: &FakeId, m: &Msg1) -> (Transport, Arc<NoiseTransport>, Msg2) {
    let (t, tb) = pipe::pair();
    let mut t = t;
    let prologue = header::prologue(&base.genesis(), "c", "b");
    let (hs0, msg1) = noise::initiator_msg1(&idc.secret, &base.member("b").unwrap().kex_pub, &prologue, None, &m.encode()).unwrap();
    tokio::spawn(hs::respond(host.clone(), tb, Bytes::from(header::encode_route_header("c", "b", &msg1)), RespCtx::Pipe));
    let m2 = timeout(secs(3), Transport::recv(t.stream.as_mut(), &t.closer)).await.unwrap().unwrap();
    let (p2, nt) = noise::initiator_msg2(hs0, &m2).unwrap();
    (t, nt, Msg2::parse(&p2).unwrap())
}

/// 同上，要求第 2 条是成功的。
async fn c_new(host: &Arc<crate::node::Host>, base: &FakeRoster, idc: &FakeId, m: &Msg1) -> (Transport, Arc<NoiseTransport>) {
    let (t, nt, m2) = c_hs(host, base, idc, m).await;
    assert!(matches!(m2, Msg2::Ok { .. }), "msg2 ok");
    (t, nt)
}

fn msg1_for(base: &FakeRoster, sess: SessId, inc: Inc) -> Msg1 {
    Msg1 {
        mode: Mode::New,
        sess,
        inc,
        peer_inc: None,
        recv: 0,
        route: RouteKind::Pipe,
        a: None,
        ts: SystemClock.wall_ms(),
        roster: base.head(),
    }
}

/// 读到下一个路由帧（解不开 / 断开 / 超时 → None）。
async fn next_frame(t: &mut Transport, nt: &NoiseTransport, d: Duration) -> Option<RouteFrame> {
    let m = timeout(d, Transport::recv(t.stream.as_mut(), &t.closer)).await.ok()?.ok()?;
    rf::decode(nt.open(&m).ok()?).ok()
}

/// 起 b（名册包一层 [`GateRoster`]，没拦着），注册一个只计数、回 REJECT 的服务 `svc`。返回名册、c 的身份、名册的包装、主机、b、
/// 处理函数被调的次数。
async fn gated(lim: Limits) -> (Arc<FakeRoster>, Arc<FakeId>, Arc<GateRoster>, LinkHost, LinkNode, Arc<AtomicUsize>) {
    let base = FakeRoster::new();
    let idb = base.add("b", Kind::Node);
    let idc = base.add("c", Kind::Node);
    let gr = Arc::new(GateRoster {
        inner: base.clone(),
        armed: AtomicBool::new(false),
        entered: AtomicBool::new(false),
        release: AtomicBool::new(false),
    });
    let cfg = HostConfig { timing: fast_timing(), limits: lim, quic_bind: None, wrap: None, ..HostConfig::default() };
    let host = LinkHost::new(gr.clone(), TestClock::new(), cfg).unwrap();
    let b = host.add_node(idb, None).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let calls2 = calls.clone();
    b.handle("svc", move |req: OpenRequest| {
        let calls = calls2.clone();
        async move {
            calls.fetch_add(1, Ordering::SeqCst);
            let _ = req.reject("denied");
        }
    })
    .unwrap();
    sleep(ms(100)).await;
    (base, idc, gr, host, b, calls)
}

/// 同一个对端用**同一个 `sess`** 并发做两个 `new`，两个都拿到了第 2 条、都过了
/// 确认时复核的 `has_sess`（都还没登记）。登记在 `Node::st` 锁里先查后插：先登记的 B 建成；A 不登记、不覆盖会话表，
/// 第一条传输消息是 BYE `lost`，预留当场放回。表里那个照常受名册核对管：吊销 c 以后被拆、预留放回，c 也调不到处理函数。
/// 修之前：A 覆盖了 B 的表项，B 成了表里看不到的孤儿，吊销以后照样活着、能调处理函数，预留永远不放。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn same_sess_concurrent_new_does_not_overwrite_table() {
    timeout(secs(30), async {
        let (base, idc, gr, host, b, calls) = gated(Limits::default()).await;
        let bh = b.node().host.clone();
        let sess = SessId(crypto::random());
        let inc = Inc(crypto::random());
        // 两个握手都走到第 2 条（这时都还没登记，第 6 步的 has_sess 都过）
        let (mut ta, na) = c_new(&bh, &base, &idc, &msg1_for(&base, sess, inc)).await;
        let (mut tb, nb) = c_new(&bh, &base, &idc, &msg1_for(&base, sess, inc)).await;
        // A 先确认：过了确认时复核和 has_sess，停在 roster_head_ok 的 acc_at 里（还没登记）
        gr.armed.store(true, Ordering::SeqCst);
        Hs::confirm(&mut ta, &na, rf::encode_ping(1, 0)).await;
        wait_until("A is inside roster_head_ok", secs(2), || gr.entered.load(Ordering::SeqCst)).await;
        // B 确认：A 还没登记，has_sess 照样过；B 登记、回 PONG
        Hs::confirm_ping(&mut tb, &nb).await;
        assert_eq!(b.sessions().len(), 1);
        // 放 A：登记时 sess 撞车，不登记，回 BYE lost
        gr.release.store(true, Ordering::SeqCst);
        assert_eq!(next_frame(&mut ta, &na, secs(3)).await, Some(RouteFrame::Bye { reason: Bytes::from_static(b"lost") }), "A refused");
        assert_eq!(b.sessions().len(), 1, "one live session, one table entry");
        assert_eq!(host.usage().1, 1, "A's reservation released on the spot");
        // 吊销 c：表里那个（B）被拆掉、预留放回；c 再在 B 上开通道，处理函数不被调
        base.revoke("c");
        wait_until("B torn down", secs(2), || b.sessions().is_empty()).await;
        let open = crate::wire::sess::encode_open(1, "svc", b"");
        if let Ok(ct) = nb.seal(&rf::encode_sess(1, 0, &open)) {
            let _ = Transport::send(tb.sink.as_mut(), &tb.closer, ct).await;
        }
        wait_until("reservation released", secs(2), || host.usage().1 == 0).await;
        sleep(ms(300)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 0, "revoked c never reaches b's service handler");
        drop((ta, tb));
    })
    .await
    .unwrap();
}

/// 不注入任何延迟，c 对同一个 `sess` 做两个 `new`、两个确认背靠背发出去。每一次
/// 都只建成一个、另一个的第一条传输消息是 BYE `lost`；最后会话表每次一项，预留和表项一样多。修之前 200 次里有 29 次两个都
/// 建成了（表里只有一个、预留多占一个），这里跑 40 次（修之前至少撞上一次的概率约 99.8%）。实例号每次都一样（换了的话
/// 前面的会话会以 newinc 结束），每对的上限放开。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn same_sess_race_without_injected_delay_creates_one() {
    timeout(secs(60), async {
        let base = FakeRoster::new();
        let idb = base.add("b", Kind::Node);
        let idc = base.add("c", Kind::Node);
        let lim = Limits {
            handshakes_per_peer: 100_000,
            sessions_total: 100_000,
            sessions_per_pair: 100_000,
            budget: u64::MAX / 4,
            ..Limits::default()
        };
        let cfg = HostConfig { timing: fast_timing(), limits: lim, quic_bind: None, wrap: None, ..HostConfig::default() };
        let host = LinkHost::new(base.clone(), TestClock::new(), cfg).unwrap();
        let b = host.add_node(idb, None).unwrap();
        sleep(ms(100)).await;
        let bh = b.node().host.clone();
        let trials = 40;
        let inc = Inc(crypto::random());
        let lost = Some(RouteFrame::Bye { reason: Bytes::from_static(b"lost") });
        let created = |f: &Option<RouteFrame>| matches!(f, Some(f) if !matches!(f, RouteFrame::Bye { .. }));
        let mut keep = Vec::new();
        for i in 0..trials {
            let sess = SessId(crypto::random());
            let (mut ta, na) = c_new(&bh, &base, &idc, &msg1_for(&base, sess, inc)).await;
            let (mut tb, nb) = c_new(&bh, &base, &idc, &msg1_for(&base, sess, inc)).await;
            let ca = na.seal(&rf::encode_ping(1, 0)).unwrap();
            let cb = nb.seal(&rf::encode_ping(1, 0)).unwrap();
            let (r1, r2) =
                tokio::join!(Transport::send(ta.sink.as_mut(), &ta.closer, ca), Transport::send(tb.sink.as_mut(), &tb.closer, cb));
            r1.unwrap();
            r2.unwrap();
            let fa = next_frame(&mut ta, &na, secs(2)).await;
            let fb = next_frame(&mut tb, &nb, secs(2)).await;
            assert!((created(&fa) && fb == lost) || (fa == lost && created(&fb)), "trial {i}: exactly one created: {fa:?} / {fb:?}");
            keep.push((ta, tb));
        }
        assert_eq!(b.sessions().len(), trials, "one table entry per trial");
        assert_eq!(host.usage().1, trials, "one reservation per table entry");
        drop(keep);
    })
    .await
    .unwrap();
}

/// 同一类竞态：每对的上限（默认每对最多 4 个，这里设成 1）也在登记的那把锁里再查。两个**不同** `sess`、同一个实例号
/// 的 `new` 并发确认，都过了确认时复核的 `pair_count`：先登记的 B 建成；A 登记时满了，不登记，回 BYE `busy`，预留放回。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_new_over_pair_limit_gets_bye_busy() {
    timeout(secs(30), async {
        let (base, idc, gr, host, b, _calls) = gated(Limits { sessions_per_pair: 1, ..Limits::default() }).await;
        let bh = b.node().host.clone();
        let inc = Inc(crypto::random());
        let (mut ta, na) = c_new(&bh, &base, &idc, &msg1_for(&base, SessId(crypto::random()), inc)).await;
        let (mut tb, nb) = c_new(&bh, &base, &idc, &msg1_for(&base, SessId(crypto::random()), inc)).await;
        gr.armed.store(true, Ordering::SeqCst);
        Hs::confirm(&mut ta, &na, rf::encode_ping(1, 0)).await;
        wait_until("A is inside roster_head_ok", secs(2), || gr.entered.load(Ordering::SeqCst)).await;
        Hs::confirm_ping(&mut tb, &nb).await;
        gr.release.store(true, Ordering::SeqCst);
        assert_eq!(next_frame(&mut ta, &na, secs(3)).await, Some(RouteFrame::Bye { reason: Bytes::from_static(b"busy") }), "A refused");
        assert_eq!(b.sessions().len(), 1, "per-pair limit 1 holds");
        assert_eq!(host.usage().1, 1, "A's reservation released on the spot");
        drop((ta, tb));
    })
    .await
    .unwrap();
}

/// 名册包一层：armed 以后第一次 `acc_at`（只在 roster_head_ok 里调：确认时复核之后、登记之前）在别的线程上跑一段钩子
/// （冻结、吊销本端、关本地身份、制造撞车），再阻塞 300ms，让名册变化的全量核对先跑完（它看不到还没登记的会话）。
struct HookRoster {
    inner: Arc<FakeRoster>,
    hook: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Roster for HookRoster {
    fn genesis(&self) -> [u8; 32] {
        self.inner.genesis()
    }
    fn head(&self) -> RosterHead {
        self.inner.head()
    }
    fn acc_at(&self, n: u32) -> Option<[u8; 32]> {
        let hook = self.hook.lock().unwrap().take();
        if let Some(f) = hook {
            std::thread::spawn(f).join().unwrap();
            std::thread::sleep(ms(300));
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

#[derive(Clone, Copy, Debug)]
enum Race {
    Freeze,
    SelfRevoked,
    KexClash,
    Exit,
}

/// 吊销以外的几种（吊销的见 `hardening::handshake_and_keys`）：名册冻结、本端被吊销、对方 KexPub 撞车、本地身份关了，落在「确认时复核」和
/// 「登记」之间。登记以后的复核要当场结束会话：第一条传输消息是 BYE，处理函数不被调，预留还回去。
async fn register_race(race: Race, want: &'static [u8]) {
    timeout(secs(40), async {
        let base = FakeRoster::new();
        let idb = base.add("b", Kind::Node);
        let idc = base.add("c", Kind::Node);
        let hr = Arc::new(HookRoster { inner: base.clone(), hook: std::sync::Mutex::new(None) });
        let cfg = HostConfig { timing: fast_timing(), limits: Limits::default(), quic_bind: None, wrap: None, ..HostConfig::default() };
        let host = LinkHost::new(hr.clone(), TestClock::new(), cfg).unwrap();
        let b = host.add_node(idb, None).unwrap();
        let called = Arc::new(AtomicBool::new(false));
        let called2 = called.clone();
        b.handle("svc", move |req: OpenRequest| {
            let called = called2.clone();
            async move {
                called.store(true, Ordering::SeqCst);
                let _ = req.reject("denied");
            }
        })
        .unwrap();
        sleep(ms(100)).await;
        let bh = b.node().host.clone();
        let (mut t, nt) = c_new(&bh, &base, &idc, &msg1_for(&base, SessId(crypto::random()), Inc(crypto::random()))).await;
        let hook: Box<dyn FnOnce() + Send> = match race {
            Race::Freeze => {
                let r = base.clone();
                Box::new(move || r.set_state(RosterState::Frozen))
            }
            Race::SelfRevoked => {
                let r = base.clone();
                Box::new(move || r.revoke("b"))
            }
            Race::KexClash => {
                let (r, k) = (base.clone(), base.member("c").unwrap().kex_pub);
                Box::new(move || {
                    r.add_with_key("x", Kind::Node, k);
                })
            }
            Race::Exit => {
                let (hd, b2) = (tokio::runtime::Handle::current(), b.clone());
                Box::new(move || hd.block_on(b2.close()))
            }
        };
        *hr.hook.lock().unwrap() = Some(hook);
        Hs::confirm(&mut t, &nt, rf::encode_ping(1, 0)).await;
        let f = next_frame(&mut t, &nt, secs(3)).await;
        assert_eq!(f, Some(RouteFrame::Bye { reason: Bytes::from_static(want) }), "{race:?}: first transport message");
        let open = crate::wire::sess::encode_open(1, "svc", b"");
        if let Ok(ct) = nt.seal(&rf::encode_sess(1, 0, &open)) {
            let _ = Transport::send(t.sink.as_mut(), &t.closer, ct).await;
        }
        wait_until("session gone", secs(2), || b.sessions().is_empty()).await;
        sleep(ms(300)).await;
        assert!(!called.load(Ordering::SeqCst), "{race:?}: handler never called");
        assert_eq!(host.usage().1, 0, "{race:?}: reservation released");
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn freeze_between_recheck_and_register_is_caught() {
    register_race(Race::Freeze, b"lost").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn self_revoked_between_recheck_and_register_is_caught() {
    register_race(Race::SelfRevoked, b"revoked").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kex_clash_between_recheck_and_register_is_caught() {
    register_race(Race::KexClash, b"revoked").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exit_between_recheck_and_register_is_caught() {
    register_race(Race::Exit, b"lost").await;
}

/// 握手第 1 步：以 BYE `roster` 关了路由的握手照样计入握手额度，免得「报一个分叉 / 更新的名册头、
/// 被关、再来」绕开每分钟 20 次。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn step1_bye_roster_counts_toward_quota() {
    timeout(secs(30), async {
        let h = Hs::with(Limits { handshakes_per_peer: 2, ..Limits::default() }).await;
        for i in 0..2 {
            let mut m = h.msg1(Mode::New);
            m.roster = RosterHead { n: m.roster.n, acc: [7u8; 32] };
            let HsOut::Ok { mut t, nt, .. } = h.send(h.craft(&m)).await else { panic!("msg2 {i}") };
            Hs::confirm(&mut t, &nt, rf::encode_ping(1, 0)).await;
            assert_eq!(Hs::next(&mut t, &nt).await, Some(RouteFrame::Bye { reason: Bytes::from_static(b"roster") }), "{i}");
        }
        let m = h.msg1(Mode::New);
        assert!(dropped(&h.send(h.craft(&m)).await), "the two BYE roster handshakes used up the quota");
    })
    .await
    .unwrap();
}

/// 握手第 1 步：以 BYE `roster` 关了路由的握手，第 1 条的临时公钥照样进缓存：原样重放这条第 1 条
/// 拿不到第 2 条。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn step1_bye_roster_still_caches_ephemeral() {
    timeout(secs(30), async {
        let base = FakeRoster::new();
        let idb = base.add("b", Kind::Node);
        let idc = base.add("c", Kind::Node);
        let cfg = HostConfig { timing: fast_timing(), limits: Limits::default(), quic_bind: None, wrap: None, ..HostConfig::default() };
        let host = LinkHost::new(base.clone(), TestClock::new(), cfg).unwrap();
        let b = host.add_node(idb, None).unwrap();
        sleep(ms(100)).await;
        let bh = b.node().host.clone();
        let mut m = msg1_for(&base, SessId(crypto::random()), Inc(crypto::random()));
        m.roster = RosterHead { n: m.roster.n, acc: [7u8; 32] };
        let prologue = header::prologue(&base.genesis(), "c", "b");
        let (hs0, msg1) = noise::initiator_msg1(&idc.secret, &base.member("b").unwrap().kex_pub, &prologue, None, &m.encode()).unwrap();
        let first = Bytes::from(header::encode_route_header("c", "b", &msg1));
        let (mut t, tb) = pipe::pair();
        tokio::spawn(hs::respond(bh.clone(), tb, first.clone(), RespCtx::Pipe));
        let m2 = timeout(secs(3), Transport::recv(t.stream.as_mut(), &t.closer)).await.unwrap().unwrap();
        let (_p2, nt) = noise::initiator_msg2(hs0, &m2).unwrap();
        Hs::confirm(&mut t, &nt, rf::encode_ping(1, 0)).await;
        assert_eq!(next_frame(&mut t, &nt, secs(3)).await, Some(RouteFrame::Bye { reason: Bytes::from_static(b"roster") }));
        // 原样重放
        let (mut t2, tb2) = pipe::pair();
        tokio::spawn(hs::respond(bh.clone(), tb2, first, RespCtx::Pipe));
        let r = timeout(secs(1), Transport::recv(t2.stream.as_mut(), &t2.closer)).await;
        assert!(!matches!(r, Ok(Ok(_))), "replayed msg1 after BYE roster must not get a msg2");
    })
    .await
    .unwrap();
}

/// 握手第 6 步：这个对端已经有同一个 `sess` 的会话，新的 `new` 在第 2 条就回 `err:"dup"`。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_with_existing_sess_gets_dup() {
    timeout(secs(30), async {
        let base = FakeRoster::new();
        let idb = base.add("b", Kind::Node);
        let idc = base.add("c", Kind::Node);
        let cfg = HostConfig { timing: fast_timing(), limits: Limits::default(), quic_bind: None, wrap: None, ..HostConfig::default() };
        let host = LinkHost::new(base.clone(), TestClock::new(), cfg).unwrap();
        let b = host.add_node(idb, None).unwrap();
        sleep(ms(100)).await;
        let bh = b.node().host.clone();
        let (sess, inc) = (SessId(crypto::random()), Inc(crypto::random()));
        let (mut ta, na) = c_new(&bh, &base, &idc, &msg1_for(&base, sess, inc)).await;
        Hs::confirm_ping(&mut ta, &na).await;
        assert_eq!(b.sessions().len(), 1);
        let (_tb, _nb, m2) = c_hs(&bh, &base, &idc, &msg1_for(&base, sess, inc)).await;
        assert!(matches!(m2, Msg2::Err { err: HsErr::Dup, .. }), "second new with the same sess: {m2:?}");
        assert_eq!(b.sessions().len(), 1);
        assert_eq!(host.usage().1, 1);
    })
    .await
    .unwrap();
}

///确认时复核：两个同一个 `sess` 的 `new` 都拿到了第 2 条，先确认的建会话；后确认的复核时 `sess` 撞车，
/// 回 BYE `lost`，不覆盖会话表、不多占预留。（这是**先后**确认的情况；并发确认见 `same_sess_concurrent_new_does_not_overwrite_table`。）
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn second_confirm_with_same_sess_gets_bye_lost() {
    timeout(secs(30), async {
        let base = FakeRoster::new();
        let idb = base.add("b", Kind::Node);
        let idc = base.add("c", Kind::Node);
        let cfg = HostConfig { timing: fast_timing(), limits: Limits::default(), quic_bind: None, wrap: None, ..HostConfig::default() };
        let host = LinkHost::new(base.clone(), TestClock::new(), cfg).unwrap();
        let b = host.add_node(idb, None).unwrap();
        sleep(ms(100)).await;
        let bh = b.node().host.clone();
        let (sess, inc) = (SessId(crypto::random()), Inc(crypto::random()));
        let (mut ta, na) = c_new(&bh, &base, &idc, &msg1_for(&base, sess, inc)).await;
        let (mut tb, nb) = c_new(&bh, &base, &idc, &msg1_for(&base, sess, inc)).await;
        Hs::confirm_ping(&mut tb, &nb).await;
        Hs::confirm(&mut ta, &na, rf::encode_ping(1, 0)).await;
        assert_eq!(next_frame(&mut ta, &na, secs(3)).await, Some(RouteFrame::Bye { reason: Bytes::from_static(b"lost") }));
        sleep(ms(200)).await;
        assert_eq!(b.sessions().len(), 1);
        assert_eq!(host.usage().1, 1, "only one reservation");
    })
    .await
    .unwrap();
}

//! 节点层的测试：落在节点层的用例，以及各个安全上限的「恶意对端打满」用例（等确认的握手、信令的去重 / 排队 /
//! 等配对、认证前限流、每对计数和份额）。
//!
//! 纯状态机（[`RelayPlan`](crate::node::relay_plan)、`HubGate` / `WhoPacer`、`SigRx`、`OffEstimator`）的单测在各自的文件里；
//! 这里测它们接进节点以后的行为，用真时间、调快的计时（和 `crate::tests` 一样）。

use super::*;
use crate::session::{Core, CoreInit, EndKind, ReadOut, WriteOut};
use crate::testkit::RefreshMode;
use crate::transport::{MsgStream, RawCloser, RecvEnd, TransportCloser};
use crate::types::AttemptId;
use crate::wire::sess::{self as sf, FrameKind};
use std::net::IpAddr;
use std::sync::atomic::AtomicBool;
use tokio::time::sleep_until;

// ═════════════ 环境 ═════════════

/// 节点层的计时：在 [`fast_timing`] 上把路由存活的几个间隔按比例缩短。
fn node_timing() -> Timing {
    Timing {
        hub_poll: ms(50),
        who_interval: secs(1),
        who_advance_gap: secs(3),
        hub_back_gap: secs(3),
        hub_back_jitter: ms(500),
        refresh_wait: secs(1),
        relay_backoff: vec![ms(300), ms(600), secs(1)],
        relay_lived: secs(2),
        relay_responder_gap: secs(3),
        relay_responder_exempt: ms(1500),
        relay_rate_window: secs(4),
        sig_queue_ttl: secs(1),
        ..fast_timing()
    }
}

/// 两个 `LinkHost`（a、b，各一个本地身份），经进程内的假 Hub 建 Relay。和 `Env` 的区别：留着每个身份的假信箱（`epoch` /
/// `refresh`）、各自的名册视图和时钟。
struct Two {
    roster: Arc<FakeRoster>,
    vb: Arc<FakeRoster>,
    hub: Arc<FakeHub>,
    _hosts: Vec<LinkHost>,
    a: LinkNode,
    b: LinkNode,
    sa: Arc<FakeSignaling>,
    ca: Arc<TestClock>,
    cb: Arc<TestClock>,
    ida: Arc<FakeId>,
    /// 打开以后 a 新建的 Relay 承载只收第一条（第 2 条），之后收到的都丢掉：路由挂得上、但永远等不到第一次进展。
    deaf: Arc<AtomicBool>,
    /// b 的公钥（b 被吊销以后也要用它伪造发给 b 的信令）。
    kb: [u8; 32],
    faults: Faults,
}

impl Two {
    fn new(t: Timing, l: Limits) -> Two {
        let roster = FakeRoster::new();
        let ida = roster.add("a", Kind::Node);
        let idb = roster.add("b", Kind::Node);
        let hub = FakeHub::new();
        let (va, vb) = (roster.view(), roster.view());
        let (ca, cb) = (TestClock::new(), TestClock::new());
        let faults = Faults::default();
        let deaf = Arc::new(AtomicBool::new(false));
        let cfg = |h: usize| {
            let base = wrap_fn(h, &faults);
            let deaf = deaf.clone();
            let wrap: WrapFn = Arc::new(move |kind, t| {
                let mut t = base(kind, t);
                if h == 0 && kind == RouteKind::Relay && deaf.load(Ordering::SeqCst) {
                    t.stream = Box::new(DeafAfterFirst { inner: t.stream, n: 0 });
                }
                t
            });
            HostConfig { timing: t.clone(), limits: l.clone(), quic_bind: None, wrap: Some(wrap), ..HostConfig::default() }
        };
        let ha = LinkHost::new(va, ca.clone(), cfg(0)).unwrap();
        let hb = LinkHost::new(vb.clone(), cb.clone(), cfg(1)).unwrap();
        let (sa, sb) = (hub.client("a"), hub.client("b"));
        let a = ha.add_node(ida.clone(), Some(sa.clone() as Arc<dyn Signaling>)).unwrap();
        let b = hb.add_node(idb, Some(sb as Arc<dyn Signaling>)).unwrap();
        echo(&a);
        echo(&b);
        let kb = roster.member("b").unwrap().kex_pub;
        Two { roster, vb, hub, _hosts: vec![ha, hb], a, b, sa, ca, cb, ida, deaf, kb, faults }
    }

    fn fpr(&self, cid: &str) -> Fpr {
        self.roster.member(cid).expect("member").fpr
    }

    /// a 拨 b 建好会话（Relay），返回 `sess`。
    async fn connect(&self) -> SessId {
        let ch = self.a.dial("b", "echo", b"").await.expect("dial");
        let sess = ch.session();
        drop(ch);
        wait_until("relay route on both", secs(5), || live_relays(&self.a, sess) == 1 && live_relays(&self.b, sess) == 1).await;
        sess
    }

    /// 断开 host `h` 上所有的承载（两端读到断开 → 路由死亡 → 恢复窗口）。
    fn cut(&self, h: usize) {
        for (hh, _, c) in self.faults.lock().unwrap().iter() {
            if *hh == h {
                c.cut();
            }
        }
    }

    /// 伪造一条 `from` → b 的 Link 信令（用 `from` 的私钥算 `K_AB`、`mac`）。
    fn signal_to_b(&self, id: &FakeId, from: &str, rid: [u8; 16], ts: u64) -> SigIn {
        let kab = crypto::k_ab(&id.secret, &self.kb, &self.roster.genesis(), from, "b").unwrap();
        let mac = crypto::sig_mac(&kab, from, "b", "link", &rid, ts);
        SigIn { hub: String::new(), from: from.into(), to: "b".into(), ts, body: Bytes::from(SigBody::v1(rid, ts, mac).encode()) }
    }

    fn conns(&self) -> u32 {
        self.hub.responder_conns.load(Ordering::SeqCst)
    }

    fn a_session(&self, sess: SessId) -> Option<crate::node::SessionInfo> {
        self.a.sessions().into_iter().find(|s| s.id == sess)
    }
}

/// 只收第一条，之后收到的都丢掉（[`Two::deaf`]）。
struct DeafAfterFirst {
    inner: Box<dyn MsgStream>,
    n: u32,
}

#[async_trait::async_trait]
impl MsgStream for DeafAfterFirst {
    async fn recv(&mut self) -> Result<Bytes, RecvEnd> {
        loop {
            let m = self.inner.recv().await?;
            self.n += 1;
            if self.n == 1 {
                return Ok(m);
            }
        }
    }
}

fn live_relays(n: &LinkNode, sess: SessId) -> usize {
    n.sessions().iter().filter(|s| s.id == sess).flat_map(|s| s.routes.iter()).filter(|r| r.0 == RouteKind::Relay && r.1).count()
}

fn rid(n: u32) -> [u8; 16] {
    let mut r = [0u8; 16];
    r[..4].copy_from_slice(&n.to_be_bytes());
    r[15] = 0xA5;
    r
}

/// 稍等一会儿，让异步的信令处理跑完（断言「什么都没发生」用）。
async fn settle() {
    sleep(ms(250)).await;
}

fn hs_on(carrier: Carrier, t: Timing, l: Limits) -> Hs {
    let env = Env::with(carrier, t, l);
    let idc = env.roster.add("c", Kind::Node);
    Hs { env, idc }
}

/// 读到 BYE 为止（返回原因），中间的 PING / PONG 跳过；断开、到点返回 `None`。
async fn first_bye(t: &mut Transport, nt: &NoiseTransport) -> Option<Vec<u8>> {
    loop {
        match Hs::next(t, nt).await? {
            RouteFrame::Bye { reason } => return Some(reason.to_vec()),
            _ => continue,
        }
    }
}

// ═════════════ 握手 ═════════════

/// 「本地身份被吊销」：等确认期间本地身份被吊销 → 确认时复核回 BYE `revoked`、不建会话；
/// 本地身份已经被吊销时来的第 1 条 → 第 1 步断开、不回第 2 条。Dial 也当场报「被吊销」、不发信令。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_identity_revoked() {
    timeout(secs(30), async {
        let h = hs_on(Carrier::Pipe, fast_timing(), Limits::default());
        let m = h.msg1(Mode::New);
        let HsOut::Ok { mut t, nt, .. } = h.send(h.craft(&m)).await else { panic!("msg2") };
        let later = h.craft(&h.msg1(Mode::New));
        h.env.roster.revoke("b");
        Hs::confirm(&mut t, &nt, rf::encode_ping(1, 0)).await;
        assert_eq!(first_bye(&mut t, &nt).await.as_deref(), Some(&b"revoked"[..]), "确认时复核");
        assert_eq!(h.b_sessions(), 0);
        assert!(dropped(&h.send(later).await), "第 1 步断开、不回第 2 条");
        assert!(matches!(h.env.b.dial("c", "echo", b"").await, Err(DialError::LocalRevoked)));
    })
    .await
    .unwrap();
    // Relay 上：本地身份被吊销以后 Dial 当场报错、一条信令都不发
    timeout(secs(30), async {
        let e = Two::new(node_timing(), Limits::default());
        e.roster.revoke("a");
        settle().await;
        assert!(matches!(e.a.dial("b", "echo", b"").await, Err(DialError::LocalRevoked)));
        assert_eq!(e.hub.signals.load(Ordering::SeqCst), 0);
    })
    .await
    .unwrap();
}

/// 「等确认的握手」的恶意对端打满：同一个成员同时发 9 个握手、都不确认 → 第 9 个在第 1 步之后断开、
/// 不回第 2 条；别的成员不受这个上限影响；前 8 个等确认超时（这里 3 秒）丢掉以后照常能握手。全程不建会话、不预留。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pending_handshakes_per_peer_capped() {
    timeout(secs(40), async {
        let h = hs_on(Carrier::Pipe, fast_timing(), Limits::default());
        let idd = h.env.roster.add("d", Kind::Node);
        let mut held = Vec::new();
        for i in 0..8 {
            let HsOut::Ok { t, nt, .. } = h.send(h.craft(&h.msg1(Mode::New))).await else { panic!("handshake {i}") };
            held.push((t, nt));
        }
        assert!(dropped(&h.send(h.craft(&h.msg1(Mode::New))).await), "第 9 个");
        let mut c = h.craft(&h.msg1(Mode::New));
        c.from = "d".into();
        c.secret = idd.secret.clone();
        let HsOut::Ok { .. } = h.send(c).await else { panic!("另一个成员照常") };
        assert_eq!(h.b_sessions(), 0);
        assert_eq!(h.env.hosts[0].usage(), (0, 0), "等确认的不预留");
        // 前 8 个到点被丢掉（confirm_wait 3 秒），名额放回
        let end = Instant::now() + secs(6);
        loop {
            if let HsOut::Ok { .. } = h.send(h.craft(&h.msg1(Mode::New))).await {
                break;
            }
            assert!(Instant::now() < end, "名额没放回");
        }
        drop(held);
    })
    .await
    .unwrap();
}

/// 同上，每个 `LinkHost` 的总数（这里设成 3）：两个成员合起来占满以后，谁再来都在第 1 步之后断开。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pending_handshakes_total_capped() {
    timeout(secs(30), async {
        let h = hs_on(Carrier::Pipe, fast_timing(), Limits { hs_pending_total: 3, ..Limits::default() });
        let idd = h.env.roster.add("d", Kind::Node);
        let from_d = |m: &Msg1| {
            let mut c = h.craft(m);
            c.from = "d".into();
            c.secret = idd.secret.clone();
            c
        };
        let mut held = Vec::new();
        for _ in 0..2 {
            let HsOut::Ok { t, nt, .. } = h.send(h.craft(&h.msg1(Mode::New))).await else { panic!("c") };
            held.push((t, nt));
        }
        let HsOut::Ok { t, nt, .. } = h.send(from_d(&h.msg1(Mode::New))).await else { panic!("d") };
        held.push((t, nt));
        assert!(dropped(&h.send(from_d(&h.msg1(Mode::New))).await), "d：整个宿主满了");
        assert!(dropped(&h.send(h.craft(&h.msg1(Mode::New))).await), "c：整个宿主满了");
        // 确认一个：它不再是「等确认的」，名额空出来
        let (mut t, nt) = held.pop().unwrap();
        Hs::confirm_ping(&mut t, &nt).await;
        let HsOut::Ok { .. } = h.send(h.craft(&h.msg1(Mode::New))).await else { panic!("确认以后放回一个") };
        drop((held, t));
    })
    .await
    .unwrap();
}

/// 握手第 3 步和确认时复核的 QUIC 那几项，「QUIC：同一个 `a` 的两条连接」：
/// 来源不在这个尝试的探测地址集合里 → 断开；同一个 `a` 两条都过了第 1–6 步、等确认时，第 3 条（名下没挂上的已经 2 条）
/// 断开；先确认的挂上、后确认的 BYE `busy`；挂上以后再来的同一个 `a` 在第 3 步断开。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_attempt_rules() {
    timeout(secs(40), async {
        let h = hs_on(Carrier::Quic, Timing { confirm_wait: secs(8), ..fast_timing() }, Limits::default());
        let ch = h.env.a.dial("b", "echo", b"").await.unwrap();
        let sess = ch.session();
        let probe: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let aid: [u8; 8] = crypto::random();
        let pk: [u8; 32] = crypto::random();
        // b 是会话响应方：钩子只登记尝试、不拨
        h.env.b.inject_attempt(&h.env.fpr("a"), sess, aid, pk, probe).await.unwrap();
        let craft = |from: SocketAddr| {
            let mut r = h.msg1(Mode::Resume);
            r.sess = sess;
            r.inc = h.env.a.node().inc;
            r.peer_inc = Some(h.env.b.node().inc);
            r.route = RouteKind::Quic;
            r.a = Some(AttemptId(aid));
            let mut c = h.craft(&r);
            c.from = "a".into();
            c.secret = h.env.ida.secret.clone();
            c.kind = RouteKind::Quic;
            c.ctx = RespCtx::Quic { from };
            c.psk = Some(crate::direct::probe::Keys::derive(&pk).psk);
            c
        };
        assert!(dropped(&h.send(craft("127.0.0.1:10".parse().unwrap())).await), "来源不在探测地址集合里");
        // IPv4-mapped 的同一个地址算在集合里
        let HsOut::Ok { t: mut t1, nt: n1, .. } = h.send(craft("[::ffff:127.0.0.1]:9".parse().unwrap())).await else { panic!("1st") };
        let HsOut::Ok { t: mut t2, nt: n2, .. } = h.send(craft(probe)).await else { panic!("2nd") };
        assert!(dropped(&h.send(craft(probe)).await), "名下没挂上的已经 2 条");
        Hs::confirm_ping(&mut t1, &n1).await;
        Hs::confirm(&mut t2, &n2, rf::encode_ping(1, 0)).await;
        assert_eq!(first_bye(&mut t2, &n2).await.as_deref(), Some(&b"busy"[..]), "这个 a 已经挂上过路由");
        assert!(dropped(&h.send(craft(probe)).await), "挂上以后再来的同一个 a");
        drop((ch, t1));
    })
    .await
    .unwrap();
}

/// 认证前限流的键（`docs/specs/link-protocol.md` §8）：IP，不带端口；IPv4 按 /32（IPv4-mapped 算同一个），IPv6 按 /64。恶意对端在
/// 自己的 /64 里换地址打满：第 61 次被挡，别的 /64、别的 IPv4 地址不受影响。
#[tokio::test]
async fn preauth_keyed_by_ip_and_v6_prefix() {
    let h = hs_on(Carrier::Pipe, fast_timing(), Limits::default());
    let host = &h.env.b.node().host;
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    for i in 0..60 {
        assert!(host.preauth_ok(ip(&format!("2001:db8:1:2::{:x}", i + 1))), "{i}");
    }
    assert!(!host.preauth_ok(ip("2001:db8:1:2:ffff:ffff:ffff:ffff")), "同一个 /64 里换地址");
    assert!(host.preauth_ok(ip("2001:db8:1:3::1")), "别的 /64");
    for i in 0..60 {
        assert!(host.preauth_ok(ip("198.51.100.7")), "{i}");
    }
    assert!(!host.preauth_ok(ip("::ffff:198.51.100.7")), "IPv4-mapped 是同一个键");
    assert!(host.preauth_ok(ip("198.51.100.8")));
    assert_eq!(crate::node::preauth_key(ip("2001:db8:1:2:aaaa::5")), ip("2001:db8:1:2::"));
}

// ═════════════ 每对 4 个（结束中的也算）、END 10 秒、每个对端的份额 ═════════════

/// 每对最多 4 个会话，**结束中的也算**：对端建满 4 个、其中一个进了结束中（它一直不回），第 5 个 `new` 回 `busy`；结束中的
/// 那个结束以后，名额空出来。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pair_count_includes_closing() {
    timeout(secs(40), async {
        let h = hs_on(Carrier::Pipe, fast_timing(), Limits::default());
        let inc = Inc(crypto::random());
        let new = || {
            let mut m = h.msg1(Mode::New);
            m.inc = inc;
            m
        };
        let mut held = Vec::new();
        let mut first = None;
        for i in 0..4 {
            let m = new();
            let HsOut::Ok { mut t, nt, .. } = h.send(h.craft(&m)).await else { panic!("new {i}") };
            Hs::confirm_ping(&mut t, &nt).await;
            first.get_or_insert(m.sess);
            held.push((t, nt));
        }
        assert!(h.env.b.end_session(&h.env.fpr("c"), first.unwrap()));
        assert!(h.env.b.sessions().iter().any(|s| s.closing));
        assert!(matches!(h.send(h.craft(&new())).await, HsOut::Err(HsErr::Busy)), "结束中的也占名额");
        // 结束中的那个最多 end_max（这里 4 秒）就结束；别的 3 个这时也在恢复窗口里（c 不回 PING），照样算
        wait_until("closing session ended", secs(8), || h.env.b.sessions().iter().all(|s| !s.closing && s.id != first.unwrap())).await;
        let HsOut::Ok { .. } = h.send(h.craft(&new())).await else { panic!("名额空出来了") };
        drop(held);
    })
    .await
    .unwrap();
}

struct Nop;
impl RawCloser for Nop {
    fn close(&self) {}
}

/// 一个会话（本端是 `role`）加一条路由，对方已经确认过（照 `session/tests.rs` 的 `solo`）。
fn solo(role: Role) -> (Core, crate::session::RouteId) {
    let (peer, me) = if role == Role::Initiator { ("b", "a") } else { ("a", "b") };
    let peer = LinkPeer { cid: peer.into(), fpr: Fpr([2; 32]), kind: Kind::Node, kex_pub: [2; 32] };
    let mut c = Core::new(CoreInit {
        sess: SessId([7; 16]),
        role,
        peer,
        local_cid: me.into(),
        my_inc: Inc([1; 16]),
        peer_inc: Inc([2; 16]),
        timing: Arc::new(Timing::default()),
        limits: Arc::new(Limits::default()),
        off_ms: 0,
        now: Instant::now(),
    });
    let (id, _) = c.attach_route(RouteKind::Relay, TransportCloser::new(Box::new(Nop)), role == Role::Initiator, 0, Instant::now());
    c.on_frame(id, RouteFrame::Ping { id: 1, ts_ms: 0 }, Instant::now());
    while let WriteOut::Frame { .. } = c.writer_next(id, Instant::now(), 0) {}
    (c, id)
}

/// 结束流程第 4 步：对方先发 END、一直不确认本端回的 END → 进入结束中 10 秒结束，不等 30 秒；本端先发 END
/// 的不受这条管（照旧 30 秒）。
#[tokio::test(start_paused = true)]
async fn peer_first_end_unacked_ends_after_10s() {
    let (mut c, id) = solo(Role::Responder);
    assert_eq!(
        c.on_frame(id, RouteFrame::Sess { seq: 1, ack: 0, frame: sf::encode(FrameKind::End, 0, b"idle") }, Instant::now()),
        ReadOut::Continue
    );
    assert!(c.is_closing());
    let mut t = Duration::ZERO;
    while t < ms(9_900) {
        tokio::time::advance(ms(100)).await;
        t += ms(100);
        c.on_frame(id, RouteFrame::Ping { id: 2, ts_ms: 0 }, Instant::now());
        while let WriteOut::Frame { .. } = c.writer_next(id, Instant::now(), 0) {}
        c.poll_timers(Instant::now());
        assert!(!c.is_ended(), "10 秒之前不结束（{t:?}）");
    }
    tokio::time::advance(ms(200)).await;
    c.poll_timers(Instant::now());
    assert_eq!(c.ended_kind.clone(), Some(EndKind::Normal));
    // 对照：本端先发 END（不是回 END 的一方），对方不确认：10 秒不结束
    let (mut c, id) = solo(Role::Initiator);
    c.begin_end("", Instant::now());
    while let WriteOut::Frame { .. } = c.writer_next(id, Instant::now(), 0) {}
    for _ in 0..150 {
        tokio::time::advance(ms(100)).await;
        c.on_frame(id, RouteFrame::Ping { id: 2, ts_ms: 0 }, Instant::now());
        while let WriteOut::Frame { .. } = c.writer_next(id, Instant::now(), 0) {}
        c.poll_timers(Instant::now());
    }
    assert!(!c.is_ended(), "本端先发 END 的照旧最多 30 秒");
}

/// 每个对端成员的份额的恶意对端打满：份额设成 2 个会话。在册成员 c 对 b 建满份额以后，对 b、对同一个
/// `LinkHost` 上的另一个本地身份 d 再 `new` 都回 `busy`（份额按 FPR、所有本地身份合起来）；c 占的预留不超过总预算的 1/4；
/// 另一个成员 a 照常新建。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_budget_share_capped() {
    timeout(secs(40), async {
        let sr = Limits::default().session_reserve;
        let l = Limits { budget: 8 * sr, ..Limits::default() };
        let h = hs_on(Carrier::Pipe, fast_timing(), l.clone());
        let idd = h.env.roster.add("d", Kind::Device);
        let _d = h.env.hosts[0].add_node(idd, None).unwrap();
        // 同一个实例（inc 不变）：换了 inc 的 new 会让 b 作废和 c 的旧会话，就打不满了
        let inc = Inc(crypto::random());
        let new = || {
            let mut m = h.msg1(Mode::New);
            m.inc = inc;
            m
        };
        let mut held = Vec::new();
        for i in 0..2 {
            let HsOut::Ok { mut t, nt, .. } = h.send(h.craft(&new())).await else { panic!("new {i}") };
            Hs::confirm_ping(&mut t, &nt).await;
            held.push((t, nt));
        }
        let o = h.send(h.craft(&new())).await;
        assert!(matches!(o, HsOut::Err(HsErr::Busy)), "对 b：{o:?}");
        let mut c = h.craft(&new());
        c.to = "d".into();
        c.to_pub = h.env.roster.member("d").unwrap().kex_pub;
        assert!(matches!(h.send(c).await, HsOut::Err(HsErr::Busy)), "对同一个宿主的另一个本地身份 d");
        let host = &h.env.b.node().host;
        assert!(host.peer_used(&h.env.fpr("c")) <= l.budget / 4);
        assert_eq!(h.b_sessions(), 2);
        // 别的成员照常新建
        h.env.a.dial("b", "echo", b"").await.expect("另一个成员不受 c 的份额影响");
        drop(held);
    })
    .await
    .unwrap();
}

/// 份额也管通道（和这个对端的所有会话、通道的预留都算在里面）：份额 = 1 个会话 + 2 个通道时，第 3 个通道 Dial 报
/// busy；关掉一个以后又能开。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_budget_share_counts_channels() {
    timeout(secs(30), async {
        let d = Limits::default();
        let share = d.session_reserve + 2 * d.channel_reserve;
        let env = Env::with(Carrier::Pipe, fast_timing(), Limits { budget: 4 * share, ..d });
        let c1 = env.a.dial("b", "echo", b"").await.expect("1");
        let c2 = env.a.dial("b", "echo", b"").await.expect("2");
        assert!(matches!(env.a.dial("b", "echo", b"").await, Err(DialError::Busy { .. })), "第 3 个通道超了份额");
        drop(c1);
        let end = Instant::now() + secs(5);
        loop {
            match env.a.dial("b", "echo", b"").await {
                Ok(_) => break,
                Err(DialError::Busy { .. }) if Instant::now() < end => sleep(ms(50)).await,
                Err(e) => panic!("{e:?}"),
            }
        }
        drop(c2);
    })
    .await
    .unwrap();
}

// ═════════════ 信令的接收方 ═════════════

/// 「信令」：7 步每一步一个反例（第 1 步：`from` 不在册、本地身份被吊销；第 2 步 `mac`；第 3 步 `ts`；第 4 步重复；
/// 第 5 步排队、追平以后再连），合法的才连 `role=r`。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signal_receiver_steps() {
    timeout(secs(30), async {
        let e = Two::new(node_timing(), Limits::default());
        let now = || e.cb.wall_ms();
        e.hub.inject_signal(e.signal_to_b(&e.ida, "a", rid(1), now()));
        wait_until("legit signal connects role=r", secs(3), || e.conns() == 1).await;
        // 第 4 步：同一个 (from, rid)
        e.hub.inject_signal(e.signal_to_b(&e.ida, "a", rid(1), now()));
        // 第 2 步：mac 不对
        let mut bad = e.signal_to_b(&e.ida, "a", rid(2), now());
        let mut body = bad.body.to_vec();
        let n = body.len();
        body[n - 4] ^= 1;
        bad.body = Bytes::from(body);
        e.hub.inject_signal(bad);
        // 第 3 步：ts 超出 ±120 秒
        e.hub.inject_signal(e.signal_to_b(&e.ida, "a", rid(3), now() - 200_000));
        // 第 1 步：from 不在册（自己算得出 mac 也没用）
        let x = FakeId::random("x", Kind::Node);
        e.hub.inject_signal(e.signal_to_b(&x, "x", rid(4), now()));
        settle().await;
        assert_eq!(e.conns(), 1);
        // 第 5 步：名册落后 → 排队（不连）；追平以后连
        e.vb.set_state(RosterState::Behind);
        settle().await;
        e.hub.inject_signal(e.signal_to_b(&e.ida, "a", rid(5), now()));
        settle().await;
        assert_eq!(e.conns(), 1, "排队");
        e.vb.set_state(RosterState::CaughtUp);
        wait_until("queued signal connects after catch-up", secs(3), || e.conns() == 2).await;
        assert_eq!(e.hub.responder_rids.lock().unwrap().last(), Some(&rid(5)));
        // 第 1 步：本地身份被吊销以后，收到的信令都丢掉
        e.roster.revoke("b");
        settle().await;
        e.hub.inject_signal(e.signal_to_b(&e.ida, "a", rid(6), now()));
        settle().await;
        assert_eq!(e.conns(), 2);
    })
    .await
    .unwrap();
}

/// 第 6 步：额度满了的信令**不进去重表**（之后重发的进得来）；同一条信令经两条信箱连接到两次，只连一次、只计一次额度
/// （第 4–7 步原子）。恶意对端灌信令：连 `role=r` 的次数不超过额度。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signal_quota_and_dedup() {
    timeout(secs(30), async {
        let e = Two::new(Timing { rate_window: secs(1), ..node_timing() }, Limits { sig_per_from: 3, ..Limits::default() });
        let now = || e.cb.wall_ms();
        // 每条信令投两次：去重，只连一次、只计一次额度。一对一对投、等上一条的 `role=r` 连过、放回等配对的名额再投下一对：
        // 一口气投完的话，信令循环可能在第一条的 `relay_answer` 跑之前就处理完了三条，第三条撞上「同时最多 2 条在等配对」，
        // 计了额度、进了去重表却不连（原来偶发超时的根因，测试的时序问题，不是代码的）
        let fa = e.fpr("a");
        for i in 0..3 {
            let m = e.signal_to_b(&e.ida, "a", rid(10 + i), now());
            e.hub.inject_signal(m.clone());
            e.hub.inject_signal(m);
            wait_until("connect and slot back", secs(3), || e.conns() == i + 1 && e.b.sig_waiting(&fa) == 0).await;
        }
        settle().await;
        assert_eq!(e.conns(), 3, "重复投的不再连");
        // 灌：额度满了，一条都不连
        for i in 0..50 {
            e.hub.inject_signal(e.signal_to_b(&e.ida, "a", rid(100 + i), now()));
        }
        settle().await;
        assert_eq!(e.conns(), 3, "额度满了");
        // 额度回来（1 秒）：额度满时到的那一条重发，进得来（没进去重表）
        sleep(ms(1100)).await;
        e.hub.inject_signal(e.signal_to_b(&e.ida, "a", rid(100), now()));
        wait_until("retried signal connects", secs(3), || e.conns() == 4).await;
        assert_eq!(e.hub.responder_rids.lock().unwrap().last(), Some(&rid(100)));
    })
    .await
    .unwrap();
}

/// 信令等配对上限的恶意对端打满：同一个成员突发 20 条合法信令，同时在等配对的 `role=r` 不超过 2 条；到了上限的照样计额度
/// （等的那两条到点放掉以后，第 21 条也因为额度满了不连）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signal_burst_waiting_capped() {
    timeout(secs(30), async {
        let e = Two::new(node_timing(), Limits::default());
        e.hub.hold_responders.store(true, Ordering::SeqCst);
        let now = || e.cb.wall_ms();
        for i in 0..20 {
            e.hub.inject_signal(e.signal_to_b(&e.ida, "a", rid(200 + i), now()));
        }
        wait_until("2 waiting", secs(3), || e.hub.responders_waiting.load(Ordering::SeqCst) == 2).await;
        settle().await;
        assert_eq!(e.conns(), 2, "只连了 2 条");
        assert_eq!(e.hub.responders_waiting.load(Ordering::SeqCst), 2);
        // 等配对的到点（relay_paired_wait 5 秒）放掉
        wait_until("waiting released", secs(8), || e.hub.responders_waiting.load(Ordering::SeqCst) == 0).await;
        e.hub.inject_signal(e.signal_to_b(&e.ida, "a", rid(300), now()));
        settle().await;
        assert_eq!(e.conns(), 2, "到了上限的 18 条照样计了额度");
    })
    .await
    .unwrap();
}

/// 排队：同一个 `from` 来一条 `ts` 更旧的不顶掉新的；排了超过 20 秒（这里 1 秒）的丢掉；冻结时清空；出队时
/// 对方已经被吊销的丢掉。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signal_queue_rules() {
    timeout(secs(40), async {
        let e = Two::new(node_timing(), Limits::default());
        let now = || e.cb.wall_ms();
        let behind = || async {
            e.vb.set_state(RosterState::Behind);
            settle().await;
        };
        let caught_up = || async {
            e.vb.set_state(RosterState::CaughtUp);
            settle().await;
        };
        // 旧的不顶掉新的
        behind().await;
        let t = now();
        e.hub.inject_signal(e.signal_to_b(&e.ida, "a", rid(1), t));
        e.hub.inject_signal(e.signal_to_b(&e.ida, "a", rid(2), t - 5_000));
        settle().await;
        caught_up().await;
        wait_until("one connect", secs(3), || e.conns() == 1).await;
        settle().await;
        assert_eq!(*e.hub.responder_rids.lock().unwrap(), vec![rid(1)], "重放的旧信令顶不掉当前那条");
        // 排久了的丢掉
        behind().await;
        e.hub.inject_signal(e.signal_to_b(&e.ida, "a", rid(3), now()));
        sleep(ms(1200)).await;
        caught_up().await;
        assert_eq!(e.conns(), 1, "排了超过 ttl");
        // 冻结时清空
        behind().await;
        e.hub.inject_signal(e.signal_to_b(&e.ida, "a", rid(4), now()));
        settle().await;
        e.vb.set_state(RosterState::Frozen);
        settle().await;
        caught_up().await;
        assert_eq!(e.conns(), 1, "冻结清空了队列");
        // 出队时对方已经被吊销（追平的那一段里吊销的）
        behind().await;
        e.hub.inject_signal(e.signal_to_b(&e.ida, "a", rid(5), now()));
        settle().await;
        e.roster.revoke("a");
        caught_up().await;
        assert_eq!(e.conns(), 1, "出队时重查第 1 步");
    })
    .await
    .unwrap();
}

/// 去重、额度、排队以 FPR 为键：吊销 X、把同一个 cid 给新成员 X' 以后，X 排着的信令出队时被丢；X' 用 X
/// 用过的 `rid` 发的信令不被 X 的去重条目挡住。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signal_keys_are_fpr() {
    timeout(secs(30), async {
        let e = Two::new(node_timing(), Limits::default());
        let now = || e.cb.wall_ms();
        let x = e.roster.add("x", Kind::Node);
        settle().await;
        e.hub.inject_signal(e.signal_to_b(&x, "x", rid(1), now()));
        wait_until("x connects", secs(3), || e.conns() == 1).await;
        e.vb.set_state(RosterState::Behind);
        settle().await;
        e.hub.inject_signal(e.signal_to_b(&x, "x", rid(2), now()));
        settle().await;
        // 追平的那一段里：吊销 X、cid 给了 X'
        e.roster.revoke("x");
        let x2 = e.roster.add("x", Kind::Node);
        e.vb.set_state(RosterState::CaughtUp);
        settle().await;
        assert_eq!(e.conns(), 1, "X 排着的信令出队时 FPR 对不上，丢掉");
        e.hub.inject_signal(e.signal_to_b(&x2, "x", rid(1), now()));
        wait_until("x' not blocked by x's dedup entry", secs(3), || e.conns() == 2).await;
    })
    .await
    .unwrap();
}

// ═════════════ 发起方：sig_ack 按进度等、35 秒兜底、paired 先到 ═════════════

/// `sig()` 报 `Stalled` → 这次失败、调一次 `refresh()`；`refresh()` 有结论之前（这里一直没有，最多 1 秒）
/// 按 Hub 不可用：建 Relay 当场失败、不发信令；之后照退避接着建。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sig_stalled_refreshes_and_gates() {
    timeout(secs(30), async {
        let e = Two::new(node_timing(), Limits::default());
        let sess = e.connect().await;
        let s0 = e.hub.signals_from("a");
        e.hub.stall_signals.store(true, Ordering::SeqCst);
        e.sa.set_refresh(RefreshMode::Never);
        let t0 = Instant::now();
        assert!(e.a.want_relay(&e.fpr("b"), sess, t0));
        wait_until("refresh called", secs(2), || e.sa.refreshes.load(Ordering::SeqCst) == 1).await;
        // 停滞以后 1 秒（refresh_wait）里不发信令（退避 300 毫秒到了也不发）
        sleep_until(t0 + ms(1100)).await;
        assert_eq!(e.hub.signals_from("a"), s0 + 1, "refresh() 有结论之前不发信令");
        assert!(!e.a.node().hub_available() || Instant::now() >= t0 + ms(1150));
        // 1 秒以后回到看 caps：照退避接着建
        wait_until("retries after refresh_wait", secs(4), || e.hub.signals_from("a") > s0 + 1).await;
        wait_until("每次停滞都调 refresh()", secs(2), || e.sa.refreshes.load(Ordering::SeqCst) >= 2).await;
    })
    .await
    .unwrap();
}

/// `sig_ack` 一直不来（信箱连接上一直有别的帧）：由 35 秒（这里 5 秒）兜底，按普通失败退避，不调 `refresh()`；退避从失败的
/// 时刻算（不是从开始建算）。`paired` 先到了就照常往下走，不等 `sig_ack`。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sig_ack_never_comes() {
    timeout(secs(30), async {
        let e = Two::new(node_timing(), Limits::default());
        let sess = e.connect().await;
        // paired 先到：信令投出去了、sig_ack 一直不来，对方连上 role=r 配了对，路由照常建成
        e.hub.hang_signals.store(true, Ordering::SeqCst);
        assert!(e.a.want_relay(&e.fpr("b"), sess, Instant::now()));
        wait_until("relay built without sig_ack", secs(3), || live_relays(&e.a, sess) == 2).await;
        // 等它有过一次进展、算建成（建成时清掉这次触发：在那之前再调 want_relay 算同一次）
        sleep(secs(1)).await;
        // 投不出去、也不回：5 秒兜底
        e.hub.drop_signals.store(true, Ordering::SeqCst);
        let s0 = e.hub.signals_from("a");
        assert!(e.a.want_relay(&e.fpr("b"), sess, Instant::now()));
        wait_until("second attempt", secs(10), || e.hub.signals_from("a") >= s0 + 2).await;
        let ts = e.hub.signal_times("a");
        let gap = ts[s0 + 1] - ts[s0];
        assert!(gap >= ms(5_300), "退避从 5 秒兜底失败的时刻算：{gap:?}");
        assert!(gap < ms(6_500), "{gap:?}");
        assert_eq!(e.sa.refreshes.load(Ordering::SeqCst), 0, "普通失败不调 refresh()");
    })
    .await
    .unwrap();
}

// ═════════════ 并行建 Relay ═════════════

/// 可疑触发的入口（给第 3 步接线、会话层的路由选择用的 `want_relay`）：建一条 Relay、挂进会话，建成以后清掉这次触发；`n:0` 立即失败，
/// 按 2 / 10 / 30 秒（这里 300 / 600 / 1000 毫秒）退避，从失败的时刻算；同一时间只有一条在建。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn want_relay_builds_and_backs_off() {
    timeout(secs(30), async {
        let e = Two::new(node_timing(), Limits::default());
        let sess = e.connect().await;
        let i0 = e.hub.initiator_conns.load(Ordering::SeqCst);
        assert!(e.a.want_relay(&e.fpr("b"), sess, Instant::now()));
        wait_until("second relay", secs(3), || live_relays(&e.a, sess) == 2).await;
        settle().await;
        assert_eq!(e.hub.initiator_conns.load(Ordering::SeqCst), i0 + 1, "建成以后不再建");
        // n:0：立即失败，退避
        e.hub.drop_signals.store(true, Ordering::SeqCst);
        let s0 = e.hub.signals_from("a");
        assert!(e.a.want_relay(&e.fpr("b"), sess, Instant::now()));
        wait_until("4 attempts", secs(6), || e.hub.signals_from("a") >= s0 + 4).await;
        let ts = e.hub.signal_times("a");
        for (k, want) in [ms(300), ms(600), secs(1)].into_iter().enumerate() {
            let gap = ts[s0 + k + 1] - ts[s0 + k];
            assert!(gap >= want && gap < want + ms(400), "第 {k} 级：{gap:?}");
        }
        // 不再可疑：不建了
        assert!(e.a.unwant_relay(&e.fpr("b"), sess));
        sleep(ms(1500)).await;
        let n = e.hub.signals_from("a");
        sleep(ms(1500)).await;
        assert_eq!(e.hub.signals_from("a"), n);
    })
    .await
    .unwrap();
}

/// 「建成」= 挂上 + 一次进展：挂上以后第一次进展之前就死了的算失败、按退避再建，不算建成（算建成
/// 会清掉这次触发、不再建）。a 新建的 Relay 承载收到第 2 条以后什么都收不到：挂上了，PONG 永远不来，3 秒判死。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attached_without_progress_is_failure() {
    timeout(secs(30), async {
        let e = Two::new(node_timing(), Limits::default());
        let sess = e.connect().await;
        e.deaf.store(true, Ordering::SeqCst);
        let s0 = e.hub.signals_from("a");
        assert!(e.a.want_relay(&e.fpr("b"), sess, Instant::now()));
        wait_until("first relay attached", secs(3), || live_relays(&e.a, sess) == 2).await;
        wait_until("retried after the route died before progress", secs(8), || e.hub.signals_from("a") >= s0 + 2).await;
        let ts = e.hub.signal_times("a");
        assert!(ts[s0 + 1] - ts[s0] >= secs(3), "第一条挂上以后等到判死才算失败");
    })
    .await
    .unwrap();
}

/// 频率上限：可疑触发、建成了的 Relay，最近 60 秒（这里 4 秒）最多 2 条：一直可疑，第 3 条要等最早那条滑出窗口。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn suspect_relays_rate_limited() {
    timeout(secs(30), async {
        let e = Two::new(node_timing(), Limits::default());
        let sess = e.connect().await;
        let i0 = e.hub.initiator_conns.load(Ordering::SeqCst);
        let t0 = Instant::now();
        while Instant::now() < t0 + ms(3500) {
            e.a.want_relay(&e.fpr("b"), sess, t0);
            sleep(ms(50)).await;
        }
        assert_eq!(e.hub.initiator_conns.load(Ordering::SeqCst), i0 + 2, "4 秒里最多 2 条");
        wait_until("third after the window", secs(4), || {
            e.a.want_relay(&e.fpr("b"), sess, t0);
            e.hub.initiator_conns.load(Ordering::SeqCst) == i0 + 3
        })
        .await;
        assert!(Instant::now() >= t0 + secs(4));
    })
    .await
    .unwrap();
}

// ═════════════ 重试节奏：Hub 不可用、Hub 回来、who、refresh ═════════════

/// Hub 没有 `caps`（回滚）：恢复窗口里不发信令、不建 Relay、不问 `who`；`caps` 回来以后退避重置、立即重试（这里退避的第二级
/// 是 10 秒，不重置就要等 10 秒）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hub_caps_gone_then_back() {
    timeout(secs(30), async {
        let e = Two::new(Timing { resume_backoff: vec![ms(300), secs(10)], ..node_timing() }, Limits::default());
        let sess = e.connect().await;
        *e.hub.caps.lock().unwrap() = Caps { sig: false, relay: false };
        settle().await;
        let (s0, w0) = (e.hub.signals.load(Ordering::SeqCst), e.hub.who_calls.load(Ordering::SeqCst));
        e.cut(0);
        wait_until("a recovering", secs(3), || e.a_session(sess).is_some_and(|s| s.recovering)).await;
        sleep(ms(1500)).await;
        assert_eq!(e.hub.signals.load(Ordering::SeqCst), s0, "Hub 不可用：不发信令");
        assert_eq!(e.hub.who_calls.load(Ordering::SeqCst), w0, "Hub 不可用：不问 who");
        *e.hub.caps.lock().unwrap() = Caps { sig: true, relay: true };
        let back = Instant::now();
        wait_until("recovered after caps back", secs(3), || live_relays(&e.a, sess) >= 1 || live_relays(&e.b, sess) >= 1).await;
        assert!(Instant::now() < back + secs(2), "退避被重置（不重置要等 10 秒）");
        assert!(e.hub.who_calls.load(Ordering::SeqCst) > w0, "恢复窗口里、Hub 回来以后问 who");
    })
    .await
    .unwrap();
}

/// `who` 的节奏：只在有会话在恢复窗口里时问、每个本地身份最多每 10 秒（这里 1 秒）一次；对方的 `since` 变了：
/// 下一次重试提前到现在、退避级别不变；30 秒（这里 3 秒）里第二次变化不再提前。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_pacing_and_since_advance() {
    timeout(secs(30), async {
        let e = Two::new(Timing { resume_backoff: vec![ms(300), secs(20)], ..node_timing() }, Limits::default());
        let sess = e.connect().await;
        sleep(ms(1200)).await;
        assert_eq!(e.hub.who_calls.load(Ordering::SeqCst), 0, "没有会话在恢复窗口里：不问");
        e.hub.drop_signals.store(true, Ordering::SeqCst);
        e.cut(0);
        wait_until("a recovering", secs(3), || e.a_session(sess).is_some_and(|s| s.recovering)).await;
        let t0 = Instant::now();
        sleep(ms(3200)).await;
        let w = e.hub.who_calls.load(Ordering::SeqCst);
        assert!((2..=8).contains(&w), "两个身份、每个最多每秒一次：{w}");
        // 现在 a 的下一次重试在 20 秒以后；b 的 since 变了 → 提前到现在
        assert!(Instant::now() >= t0 + secs(3), "离第一次 who 引起的提前已经 3 秒以上");
        let n0 = e.hub.signals_from("a");
        e.hub.since.lock().unwrap().insert("b".into(), 7);
        wait_until("advanced", secs(2), || e.hub.signals_from("a") > n0).await;
        let n1 = e.hub.signals_from("a");
        // 3 秒里第二次变化：不再提前；级别没回第一级（不然 300 毫秒以后又会重试）
        sleep(ms(300)).await;
        e.hub.since.lock().unwrap().insert("b".into(), 8);
        sleep(ms(1600)).await;
        assert_eq!(e.hub.signals_from("a"), n1, "30 秒里第二次不提前，级别不变");
    })
    .await
    .unwrap();
}

/// `refresh()` 的三种结论：一直没结论 → 最多 10 秒（这里 1 秒）按 Hub 不可用，之后回到看 `caps`、
/// 不重置；旧连接还通（`conn` 没变）→ 不重置；换上了新连接 → 重置、立即重试（不加抖动），30 秒（这里 3 秒）里第二次不重置
/// （信箱自己重连的也算在里面），之后信箱自己重连 → 重置（加抖动，这里 0–500 毫秒）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refresh_conclusions() {
    timeout(secs(40), async {
        let e = Two::new(
            Timing { resume_backoff: vec![ms(300), secs(30)], recover_initiator: secs(20), recover_responder: secs(25), ..node_timing() },
            Limits::default(),
        );
        let sess = e.connect().await;
        e.hub.drop_signals.store(true, Ordering::SeqCst);
        e.cut(0);
        wait_until("a recovering", secs(3), || e.a_session(sess).is_some_and(|s| s.recovering)).await;
        // 等 a 的恢复退避到第二级（30 秒），who 引起的那次提前也过去
        sleep(ms(1500)).await;
        quiet(&e, "基线：退避在第二级").await;
        let node = e.a.node().clone();
        // 一直没结论
        e.sa.set_refresh(RefreshMode::Never);
        e.a.hub_refresh();
        assert!(!node.hub_available(), "有结论之前按 Hub 不可用");
        sleep(ms(1100)).await;
        assert!(node.hub_available(), "最多等 1 秒");
        quiet(&e, "没结论：不重置").await;
        // 旧连接还通
        e.sa.set_refresh(RefreshMode::Alive);
        e.a.hub_refresh();
        assert!(node.hub_available());
        quiet(&e, "旧连接还通：不重置").await;
        // 换上了新连接：重置、立即重试
        e.sa.set_refresh(RefreshMode::NewConn);
        let n = e.hub.signals_from("a");
        let t = Instant::now();
        e.a.hub_refresh();
        wait_until("reset on new conn", secs(1), || e.hub.signals_from("a") > n).await;
        assert!(Instant::now() < t + ms(400), "不加抖动");
        sleep(ms(500)).await;
        // 3 秒里第二次（refresh 换上新连接、信箱自己重连都算）：不重置
        e.a.hub_refresh();
        e.sa.reconnect();
        quiet(&e, "3 秒里第二次").await;
        // 过了 3 秒，信箱自己重连：重置，第一次重试在 0–500 毫秒里
        sleep_until(t + ms(3200)).await;
        let n = e.hub.signals_from("a");
        e.sa.reconnect();
        wait_until("reset on mailbox reconnect", secs(2), || e.hub.signals_from("a") > n).await;
    })
    .await
    .unwrap();
}

/// 800 毫秒里 a 一条信令都没发（退避没被重置）。
async fn quiet(e: &Two, what: &str) {
    let n = e.hub.signals_from("a");
    sleep(ms(800)).await;
    assert_eq!(e.hub.signals_from("a"), n, "{what}");
}

// ═════════════ off ═════════════

/// 时钟偏差 `off`：握手的 `ts` 是第一个样本；对方墙钟往前校，下一个 PING 之后 `off` 跟上（取最小值）；对方往后
/// 跳，30 秒里仍是旧的最小值；本端墙钟跳了，清掉样本、从下一个样本重算。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn off_tracks_pings_and_local_jumps() {
    timeout(secs(30), async {
        let e = Two::new(node_timing(), Limits::default());
        e.cb.shift(-5_000);
        let ch = e.a.dial("b", "echo", b"").await.unwrap();
        let near = |v: Option<i64>, want: i64| v.is_some_and(|v| (v - want).abs() < 400);
        assert!(near(ch.peer_clock_offset_ms(), 5_000), "{:?}", ch.peer_clock_offset_ms());
        // 对方往前校 3 秒：下一个 PING（500 毫秒一个）之后跟上
        e.cb.shift(3_000);
        wait_until("off follows", secs(3), || near(ch.peer_clock_offset_ms(), 2_000)).await;
        // 对方往后跳：仍是窗口里的最小值
        e.cb.shift(-3_000);
        sleep(secs(1)).await;
        assert!(near(ch.peer_clock_offset_ms(), 2_000), "{:?}", ch.peer_clock_offset_ms());
        // 本端墙钟往前跳 3 秒（不到睡眠的 5 秒）：旧样本清掉，重算出来的是现在的 3 + 5 秒
        e.ca.shift(3_000);
        wait_until("off recomputed after local jump", secs(3), || near(ch.peer_clock_offset_ms(), 8_000)).await;
        let info = e.a.sessions().into_iter().next().unwrap();
        assert!(near(info.off_ms, 8_000));
    })
    .await
    .unwrap();
}

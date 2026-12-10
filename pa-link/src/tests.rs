//! 集成测试（会话层整体的验收）：
//!
//! - 同一套会话测试在三种承载上跑：本机管道（一个 `LinkHost` 两个本地身份）、Relay（两个 `LinkHost` 加进程内的假 Hub）、
//!   QUIC（两个 `LinkHost` 绑 127.0.0.1，先在 Relay 上建会话，再用测试钩子 `inject_attempt` 登记尝试、拨 QUIC，
//!   然后以 BYE `replaced` 关掉 Relay，会话只剩 QUIC 路由）。`carrier_tests!` 给每个用例生成三个测试。
//! - 握手的负面测试：直接对 `hs::respond` 发构造好的路由开头和第 1 条（握手每一步、「第一条是 BYE 不算确认」）。
//! - 信令、Relay、QUIC 承载的专项。
//!
//! 用真时间（quinn 不能用 tokio 的暂停时钟），计时参数调快（[`fast_timing`]）。每个测试整体套一个超时。

use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, sleep, timeout};
use zeroize::Zeroizing;

use crate::consts::*;
use crate::crypto;
use crate::error::DialError;
use crate::node::hs::{self, RespCtx};
use crate::node::{HostConfig, LinkHost, LinkNode, OpenRequest, WrapFn};
use crate::noise::{self, NoiseTransport};
use crate::testkit::*;
use crate::traits::{Caps, Clock, RelayRole, Roster, SigIn, Signaling, SystemClock};
use crate::transport::fault::{self, FaultCtl};
use crate::transport::{Transport, pipe};
use crate::types::*;
use crate::wire::header;
use crate::wire::json::{HsErr, Mode, Msg1, Msg2, SigBody};
use crate::wire::route::{self as rf, ByeReason, RouteFrame};

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// 调快的计时。比例大致保持：判死 3 秒、恢复窗口 8 / 12 秒、END 4 秒。
fn fast_timing() -> Timing {
    Timing {
        msg2_wait: secs(3),
        confirm_wait: secs(3),
        ping_interval: ms(500),
        dead_after: secs(3),
        write_timeout: secs(3),
        ack_stall: secs(20),
        recover_initiator: secs(8),
        recover_responder: secs(12),
        end_wait_peer: ms(800),
        end_max: secs(4),
        switch_gap: ms(500),
        extra_route_grace: secs(2),
        resume_backoff: vec![ms(50), ms(200), ms(500), secs(1)],
        new_backoff: vec![ms(200), ms(500), secs(1), secs(2)],
        dial_timeout: secs(10),
        relay_paired_wait: secs(5),
        relay_header_wait: secs(3),
        quic_handshake: secs(3),
        quic_header_wait: secs(3),
        ..Timing::default()
    }
}

/// QUIC 承载的测试（真套接字、127.0.0.1，尝试由测试钩子 `inject_attempt` 登记）：放过回环，不自己发起直连
/// （对方的 `cand` 回 `off`），网卡列表是空的。
fn loopback_direct(c: &mut HostConfig) {
    c.direct.allow_loopback = true;
    c.direct_enabled = false;
    c.net_env = Some(FakeNetEnv::new(Vec::new()));
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Carrier {
    Pipe,
    Relay,
    Quic,
}

impl Carrier {
    fn kind(self) -> RouteKind {
        match self {
            Carrier::Pipe => RouteKind::Pipe,
            Carrier::Relay => RouteKind::Relay,
            Carrier::Quic => RouteKind::Quic,
        }
    }
}

/// 每条新建承载的故障开关：（哪个 host，承载种类，开关）。
type Faults = Arc<Mutex<Vec<(usize, RouteKind, Arc<FaultCtl>)>>>;

fn wrap_fn(host: usize, f: &Faults) -> WrapFn {
    let f = f.clone();
    Arc::new(move |kind, t| {
        let ctl = FaultCtl::new();
        f.lock().unwrap().push((host, kind, ctl.clone()));
        fault::wrap(t, ctl)
    })
}

struct Env {
    carrier: Carrier,
    roster: Arc<FakeRoster>,
    hosts: Vec<LinkHost>,
    a: LinkNode,
    b: LinkNode,
    ida: Arc<FakeId>,
    faults: Faults,
    hub: Option<Arc<FakeHub>>,
}

/// 回显服务：读到什么写回什么，读到 EOF 后关写方向。
fn echo(node: &LinkNode) {
    node.handle("echo", |req: OpenRequest| async move {
        let Ok(mut ch) = req.accept(b"").await else { return };
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match ch.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if ch.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            }
        }
        let _ = ch.shutdown().await;
    })
    .unwrap();
}

impl Env {
    async fn new(carrier: Carrier) -> Env {
        Self::with(carrier, fast_timing(), Limits::default())
    }

    fn with(carrier: Carrier, t: Timing, l: Limits) -> Env {
        Self::with_wrap(carrier, t, l, wrap_fn)
    }

    /// 同 [`with`](Env::with)，每个 host 的承载怎么包由 `wrap` 给（要登记进 `Faults` 的自己登记）。
    fn with_wrap(carrier: Carrier, t: Timing, l: Limits, wrap: impl Fn(usize, &Faults) -> WrapFn) -> Env {
        Self::with_cfg(carrier, t, l, wrap, |_| {})
    }

    /// 同 [`with_wrap`](Env::with_wrap)，最后再按 `tweak` 改每个 host 的配置。
    fn with_cfg(carrier: Carrier, t: Timing, l: Limits, wrap: impl Fn(usize, &Faults) -> WrapFn, tweak: impl Fn(&mut HostConfig)) -> Env {
        let roster = FakeRoster::new();
        let ida = roster.add("a", Kind::Node);
        let idb = roster.add("b", Kind::Node);
        let faults = Faults::default();
        let clock = TestClock::new();
        let cfg = |host: usize, quic: bool| {
            let mut c = HostConfig {
                timing: t.clone(),
                limits: l.clone(),
                quic_bind: quic.then(|| "127.0.0.1:0".parse().unwrap()),
                wrap: Some(wrap(host, &faults)),
                ..HostConfig::default()
            };
            loopback_direct(&mut c);
            tweak(&mut c);
            c
        };
        let (hosts, a, b, hub) = match carrier {
            Carrier::Pipe => {
                let h = LinkHost::new(roster.clone(), clock.clone(), cfg(0, false)).unwrap();
                let a = h.add_node(ida.clone(), None).unwrap();
                let b = h.add_node(idb, None).unwrap();
                (vec![h], a, b, None)
            }
            Carrier::Relay | Carrier::Quic => {
                let hub = FakeHub::new();
                let quic = carrier == Carrier::Quic;
                let ha = LinkHost::new(roster.view(), clock.clone(), cfg(0, quic)).unwrap();
                let hb = LinkHost::new(roster.view(), clock.clone(), cfg(1, quic)).unwrap();
                let a = ha.add_node(ida.clone(), Some(hub.client("a") as Arc<dyn Signaling>)).unwrap();
                let b = hb.add_node(idb, Some(hub.client("b") as Arc<dyn Signaling>)).unwrap();
                (vec![ha, hb], a, b, Some(hub))
            }
        };
        echo(&a);
        echo(&b);
        Env { carrier, roster, hosts, a, b, ida, faults, hub }
    }

    /// 建好会话，并且让它跑在这种承载上。返回 `sess`。
    async fn connect(&self) -> SessId {
        let ch = self.a.dial("b", "echo", b"").await.expect("first dial");
        let sess = ch.session();
        drop(ch);
        if self.carrier == Carrier::Quic {
            self.to_quic(sess).await;
        }
        let k = self.carrier.kind();
        wait_until("send route on carrier", secs(10), || {
            self.a.sessions().iter().any(|s| s.id == sess && s.send_route == Some(k))
                && self.b.sessions().iter().any(|s| s.id == sess && s.send_route == Some(k))
        })
        .await;
        sess
    }

    /// 测试钩子登记尝试、拨 QUIC，再关掉 Relay。
    async fn to_quic(&self, sess: SessId) {
        let qa = self.hosts[0].quic_addr().unwrap();
        let qb = self.hosts[1].quic_addr().unwrap();
        let aid: [u8; 8] = crypto::random();
        let pk: [u8; 32] = crypto::random();
        self.b.inject_attempt(&self.fpr("a"), sess, aid, pk, qa).await.expect("responder attempt");
        self.a.inject_attempt(&self.fpr("b"), sess, aid, pk, qb).await.expect("initiator attempt");
        wait_until("quic route live on both", secs(5), || {
            let has = |n: &LinkNode| n.sessions().iter().any(|s| s.id == sess && s.routes.iter().any(|r| r.0 == RouteKind::Quic && r.1));
            has(&self.a) && has(&self.b)
        })
        .await;
        self.a.close_routes(&self.fpr("b"), sess, RouteKind::Relay, ByeReason::Replaced);
        wait_until("only quic left", secs(5), || {
            let only =
                |n: &LinkNode| n.sessions().iter().any(|s| s.id == sess && s.routes.iter().filter(|r| r.1).all(|r| r.0 == RouteKind::Quic));
            only(&self.a) && only(&self.b)
        })
        .await;
    }

    /// 对端的 FPR（按会话做事的测试钩子按（对端 FPR，`sess`）找会话）。
    fn fpr(&self, cid: &str) -> Fpr {
        self.roster.member(cid).expect("member").fpr
    }

    /// host `h` 上某种承载的所有故障开关（含已经关掉的）。
    fn ctls(&self, h: usize, kind: RouteKind) -> Vec<Arc<FaultCtl>> {
        self.faults.lock().unwrap().iter().filter(|(hh, k, _)| *hh == h && *k == kind).map(|x| x.2.clone()).collect()
    }

    fn routes_made(&self) -> usize {
        self.faults.lock().unwrap().len()
    }
}

async fn wait_until(what: &str, limit: Duration, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + limit;
    while !f() {
        assert!(Instant::now() < end, "timeout waiting: {what}");
        sleep(ms(20)).await;
    }
}

fn pattern(n: usize, seed: u32) -> Vec<u8> {
    (0..n as u32).map(|i| (i.wrapping_mul(2654435761).wrapping_add(seed) >> 13) as u8).collect()
}

/// 经回显通道送 `data`，边写边读，返回读回来的。
async fn echo_through(node: &LinkNode, data: Vec<u8>) -> Vec<u8> {
    let ch = node.dial("b", "echo", b"").await.expect("dial echo");
    let (mut r, mut w) = tokio::io::split(ch);
    let wt = tokio::spawn(async move {
        w.write_all(&data).await.expect("write");
        w.shutdown().await.expect("shutdown");
        w
    });
    let mut got = Vec::new();
    r.read_to_end(&mut got).await.expect("read back");
    let _w = wt.await.unwrap();
    got
}

async fn run<F, Fut>(c: Carrier, f: F)
where
    F: FnOnce(Env) -> Fut,
    Fut: Future<Output = ()>,
{
    let env = Env::new(c).await;
    timeout(secs(90), f(env)).await.expect("test timed out");
}

macro_rules! carrier_tests {
    ($($name:ident),* $(,)?) => {
        mod on_pipe {
            $( #[tokio::test(flavor = "multi_thread", worker_threads = 4)] async fn $name() { super::run(super::Carrier::Pipe, super::$name).await } )*
        }
        mod on_relay {
            $( #[tokio::test(flavor = "multi_thread", worker_threads = 4)] async fn $name() { super::run(super::Carrier::Relay, super::$name).await } )*
        }
        mod on_quic {
            $( #[tokio::test(flavor = "multi_thread", worker_threads = 4)] async fn $name() { super::run(super::Carrier::Quic, super::$name).await } )*
        }
    };
}

carrier_tests!(
    echo_bulk_both_ways,
    many_channels_concurrently,
    route_cut_recovers_without_loss,
    silent_path_death_recovers,
    end_normal_without_recovery,
    nosvc_reject,
    reader_reset_stops_writer,
    slow_reader_holds_writer_at_window,
    dial_right_after_peer_end_succeeds,
    inflight_stays_within_w,
    immediate_bye_reaches_peer,
);

// ═════════════ 三种承载上都跑的会话测试 ═════════════

async fn echo_bulk_both_ways(env: Env) {
    env.connect().await;
    let data = pattern(3 * 1024 * 1024, 1);
    let got = echo_through(&env.a, data.clone()).await;
    assert_eq!(got.len(), data.len());
    assert!(got == data, "字节流不丢、不重、不乱");
    // 反方向：b 开、a 回显
    let ch = env.b.dial("a", "echo", b"").await.expect("dial back");
    assert_eq!(ch.peer().cid, "a");
    let (mut r, mut w) = tokio::io::split(ch);
    let d2 = pattern(512 * 1024, 2);
    let d3 = d2.clone();
    tokio::spawn(async move {
        w.write_all(&d3).await.unwrap();
        w.shutdown().await.unwrap();
    });
    let mut got = Vec::new();
    r.read_to_end(&mut got).await.unwrap();
    assert!(got == d2);
    // 一直是同一个会话
    assert_eq!(env.a.sessions().len(), 1);
}

async fn many_channels_concurrently(env: Env) {
    env.connect().await;
    let mut tasks = Vec::new();
    for i in 0..40u32 {
        let a = env.a.clone();
        tasks.push(tokio::spawn(async move {
            let data = pattern(64 * 1024 + i as usize * 100, i);
            let got = echo_through(&a, data.clone()).await;
            assert!(got == data, "channel {i}");
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    assert_eq!(env.a.sessions().len(), 1);
}

async fn route_cut_recovers_without_loss(env: Env) {
    let sess = env.connect().await;
    let kind = env.carrier.kind();
    let data = pattern(4 * 1024 * 1024, 3);
    let a = env.a.clone();
    let d = data.clone();
    let t = tokio::spawn(async move { echo_through(&a, d).await });
    sleep(ms(300)).await;
    // 承载断开：两端读到断开 → 路由死亡 → 恢复窗口 → resume（管道上再建管道，其余在 Relay 上）
    for c in env.ctls(0, kind) {
        c.cut();
    }
    let got = t.await.unwrap();
    assert!(got == data, "断路由、恢复之后字节流不丢、不重、不乱");
    let s = env.a.sessions();
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].id, sess, "恢复的是同一个会话");
}

async fn silent_path_death_recovers(env: Env) {
    let sess = env.connect().await;
    let kind = env.carrier.kind();
    let a = env.a.clone();
    let data = pattern(256 * 1024, 4);
    let d = data.clone();
    // 路径静默断开（两个方向都黑洞，连接不断）：3 秒没有进展判死，恢复
    for c in env.ctls(0, kind) {
        c.blackhole(true);
    }
    let started = Instant::now();
    let got = echo_through(&a, d).await;
    assert!(got == data);
    assert!(started.elapsed() < secs(20));
    assert_eq!(env.a.sessions()[0].id, sess);
}

async fn end_normal_without_recovery(env: Env) {
    env.connect().await;
    let got = echo_through(&env.a, b"hi".to_vec()).await;
    assert_eq!(got, b"hi");
    wait_until("channels closed", secs(5), || env.a.sessions().iter().all(|s| s.open_channels == 0)).await;
    let made = env.routes_made();
    let paired = env.hub.as_ref().map(|h| h.relays_paired.load(Ordering::SeqCst));
    // END 只有 idle、dup 两个来源：这里用测试钩子 end_session
    for s in env.a.sessions() {
        env.a.end_session(&s.peer.fpr, s.id);
    }
    wait_until("both ended", secs(6), || env.a.sessions().is_empty() && env.b.sessions().is_empty()).await;
    sleep(ms(500)).await;
    // 正常结束：不进恢复、不建新路由、不发信令
    assert_eq!(env.routes_made(), made);
    assert_eq!(env.hub.as_ref().map(|h| h.relays_paired.load(Ordering::SeqCst)), paired);
}

async fn nosvc_reject(env: Env) {
    env.connect().await;
    match env.a.dial("b", "nope", b"").await {
        Err(DialError::Rejected(r)) => assert_eq!(r, "nosvc"),
        other => panic!("{other:?}"),
    }
    // 服务名字符不合规：本地就拒、不发 OPEN，报本地的错、不是「被拒」
    let made = env.routes_made();
    assert!(matches!(env.a.dial("b", "Echo", b"").await, Err(DialError::Invalid(crate::error::InvalidArg::ServiceName))));
    assert_eq!(env.routes_made(), made);
    // 处理函数没做决定就 drop 了请求：REJECT abort（接的一方在回 ACCEPT 之前只能回 REJECT）
    env.b.handle("undecided", |req: OpenRequest| async move { drop(req) }).unwrap();
    // 注册服务时也查服务名
    assert!(matches!(env.b.handle("Bad", |_req: OpenRequest| async move {}), Err(crate::error::LinkError::BadServiceName)));
    assert!(matches!(env.a.dial("b", "undecided", b"").await, Err(DialError::Rejected(r)) if r == "abort"));
    assert_eq!(env.a.sessions().len(), 1, "会话照常");
    assert!(matches!(env.a.dial("b", "echo", b"{not json").await, Err(DialError::Invalid(crate::error::InvalidArg::ParamsNotJson))));
}

async fn reader_reset_stops_writer(env: Env) {
    env.connect().await;
    env.b
        .handle("drop", |req: OpenRequest| async move {
            let ch = req.accept(b"").await;
            drop(ch);
        })
        .unwrap();
    let mut ch = env.a.dial("b", "drop", b"").await.unwrap();
    let chunk = vec![0u8; 4096];
    let res = timeout(secs(5), async {
        loop {
            if let Err(e) = ch.write_all(&chunk).await {
                return e;
            }
            sleep(ms(5)).await;
        }
    })
    .await
    .expect("writer should see RESET");
    assert!(res.get_ref().is_some_and(|e| e.is::<crate::error::ChannelReset>()), "{res:?}");
}

async fn slow_reader_holds_writer_at_window(env: Env) {
    env.connect().await;
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let rx = Arc::new(Mutex::new(Some(rx)));
    let (dtx, drx) = tokio::sync::oneshot::channel::<usize>();
    let dtx = Arc::new(Mutex::new(Some(dtx)));
    env.b
        .handle("slow", move |req: OpenRequest| {
            let rx = rx.lock().unwrap().take();
            let dtx = dtx.lock().unwrap().take();
            async move {
                let mut ch = req.accept(b"").await.unwrap();
                if let Some(rx) = rx {
                    let _ = rx.await;
                }
                let mut all = Vec::new();
                ch.read_to_end(&mut all).await.unwrap();
                if let Some(d) = dtx {
                    let _ = d.send(all.len());
                }
            }
        })
        .unwrap();
    let mut ch = env.a.dial("b", "slow", b"").await.unwrap();
    let chunk = vec![1u8; 16 * 1024];
    let mut sent = 0usize;
    // 对方不读：写到窗口（256 KiB）就停住
    while timeout(ms(800), ch.write_all(&chunk)).await.is_ok() {
        sent += chunk.len();
        assert!(sent <= CHAN_WINDOW as usize + chunk.len(), "超过窗口还在写：{sent}");
    }
    assert!(sent >= CHAN_WINDOW as usize - chunk.len(), "{sent}");
    // 对方开始读：剩下的照常写完
    tx.send(()).unwrap();
    for _ in 0..20 {
        ch.write_all(&chunk).await.unwrap();
    }
    ch.shutdown().await.unwrap();
    let total = timeout(secs(10), drx).await.unwrap().unwrap();
    assert!(total >= sent + 20 * chunk.len() - chunk.len());
}

async fn immediate_bye_reaches_peer(env: Env) {
    // 「立即关」那一组的 BYE 要真的送到（QUIC 上写 BYE、finish、等对方关最多 1 秒再关）。
    // a 在会话唯一的路由上发 BYE lost：b 收到就结束会话、不进恢复；a 这边恢复时 resume 拿到 nosess，也结束。
    // BYE 丢了的话 b 只看到承载断了，会进恢复窗口、接受 a 的 resume，会话活下来。
    let sess = env.connect().await;
    env.a.close_routes(&env.fpr("b"), sess, env.carrier.kind(), ByeReason::Lost);
    wait_until("b ended by BYE lost", secs(3), || env.b.sessions().iter().all(|s| s.id != sess)).await;
    wait_until("a ended (resume gets nosess)", secs(10), || env.a.sessions().iter().all(|s| s.id != sess)).await;
    // 之后照常能开新会话
    assert_eq!(echo_through(&env.a, b"after".to_vec()).await, b"after");
}

async fn dial_right_after_peer_end_succeeds(env: Env) {
    env.connect().await;
    // 对方在结束这个会话：Dial 要么不选它、要么收到 REJECT closing 后在新会话上重试一次，都要成功
    for s in env.b.sessions() {
        env.b.end_session(&s.peer.fpr, s.id);
    }
    let got = echo_through(&env.a, b"again".to_vec()).await;
    assert_eq!(got, b"again");
}

async fn inflight_stays_within_w(env: Env) {
    // 在途上限（回归测试，三种承载都跑）：任何时刻发送路由的在途量不超过 W 加一帧
    let sess = env.connect().await;
    let a = env.a.clone();
    let data = pattern(4 * 1024 * 1024, 5);
    let d = data.clone();
    let t = tokio::spawn(async move { echo_through(&a, d).await });
    let limit = INFLIGHT_W + crate::wire::sess::meter(SFRAME_HDR + MAX_DATA);
    let mut max = 0;
    while !t.is_finished() {
        for (n, peer) in [(&env.a, env.fpr("b")), (&env.b, env.fpr("a"))] {
            let v = n.with_core(&peer, sess, |c| c.send_inflight()).unwrap_or(0);
            max = max.max(v);
            assert!(v < limit, "在途量 {v} 超过 W 加一帧");
        }
        sleep(ms(1)).await;
    }
    assert!(t.await.unwrap() == data);
    assert!(max > 0);
}

// ═════════════ 握手的负面测试（直接对 hs::respond 发构造的第 1 条）═════════════

/// 构造的第 1 条。
struct Craft {
    genesis: [u8; 32],
    from: String,
    to: String,
    secret: Zeroizing<[u8; 32]>,
    to_pub: [u8; 32],
    payload: Vec<u8>,
    kind: RouteKind,
    ctx: RespCtx,
    psk: Option<Zeroizing<[u8; 32]>>,
}

enum HsOut {
    /// 断开、没回第 2 条。
    Dropped,
    Err(HsErr),
    Ok {
        inc: Inc,
        recv: u64,
        t: Transport,
        nt: Arc<NoiseTransport>,
    },
}

impl std::fmt::Debug for HsOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HsOut::Dropped => write!(f, "Dropped"),
            HsOut::Err(e) => write!(f, "Err({})", e.as_str()),
            HsOut::Ok { .. } => write!(f, "Ok"),
        }
    }
}

struct Hs {
    env: Env,
    idc: Arc<FakeId>,
}

impl Hs {
    async fn new() -> Hs {
        Self::with(Limits::default()).await
    }

    async fn with(l: Limits) -> Hs {
        let env = Env::with(Carrier::Pipe, fast_timing(), l);
        let idc = env.roster.add("c", Kind::Node);
        Hs { env, idc }
    }

    fn msg1(&self, mode: Mode) -> Msg1 {
        Msg1 {
            mode,
            sess: SessId(crypto::random()),
            inc: Inc(crypto::random()),
            peer_inc: None,
            recv: 0,
            route: RouteKind::Pipe,
            a: None,
            ts: SystemClock.wall_ms(),
            roster: self.env.roster.head(),
        }
    }

    fn craft(&self, m: &Msg1) -> Craft {
        Craft {
            genesis: self.env.roster.genesis(),
            from: "c".into(),
            to: "b".into(),
            secret: self.idc.secret.clone(),
            to_pub: self.env.roster.member("b").unwrap().kex_pub,
            payload: m.encode(),
            kind: RouteKind::Pipe,
            ctx: RespCtx::Pipe,
            psk: None,
        }
    }

    async fn send(&self, c: Craft) -> HsOut {
        let host = self.env.b.node().host.clone();
        let (mut ta, mut tb) = pipe::pair();
        ta.kind = c.kind;
        tb.kind = c.kind;
        let prologue = header::prologue(&c.genesis, &c.from, &c.to);
        let (hs, msg1) = noise::initiator_msg1(&c.secret, &c.to_pub, &prologue, c.psk.as_ref(), &c.payload).unwrap();
        let first = Bytes::from(header::encode_route_header(&c.from, &c.to, &msg1));
        tokio::spawn(hs::respond(host, tb, first, c.ctx));
        let Ok(Ok(m2)) = timeout(secs(2), Transport::recv(ta.stream.as_mut(), &ta.closer)).await else { return HsOut::Dropped };
        let (p2, nt) = noise::initiator_msg2(hs, &m2).expect("msg2 decrypts");
        match Msg2::parse(&p2).expect("msg2 format") {
            Msg2::Err { err, .. } => HsOut::Err(err),
            Msg2::Ok { inc, recv, .. } => HsOut::Ok { inc, recv, t: ta, nt },
        }
    }

    async fn confirm(t: &mut Transport, nt: &NoiseTransport, f: Bytes) {
        let ct = nt.seal(&f).unwrap();
        Transport::send(t.sink.as_mut(), &t.closer, ct).await.unwrap();
    }

    /// 等对方的下一条路由帧（解不开 / 断开 → `None`）。
    async fn next(t: &mut Transport, nt: &NoiseTransport) -> Option<RouteFrame> {
        let m = timeout(secs(3), Transport::recv(t.stream.as_mut(), &t.closer)).await.ok()?.ok()?;
        rf::decode(nt.open(&m).ok()?).ok()
    }

    /// 发确认 PING，等到 PONG（会话建好、路由挂上）。
    async fn confirm_ping(t: &mut Transport, nt: &NoiseTransport) {
        Self::confirm(t, nt, rf::encode_ping(1, 0)).await;
        loop {
            match Self::next(t, nt).await {
                Some(RouteFrame::Pong { id: 1, .. }) => return,
                Some(_) => continue,
                None => panic!("no PONG"),
            }
        }
    }

    fn b_sessions(&self) -> usize {
        self.env.b.sessions().len()
    }
}

fn dropped(o: &HsOut) -> bool {
    matches!(o, HsOut::Dropped)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hs_baseline_creates_session_after_confirmation() {
    timeout(secs(30), async {
        let h = Hs::new().await;
        let m = h.msg1(Mode::New);
        let HsOut::Ok { mut t, nt, .. } = h.send(h.craft(&m)).await else { panic!("baseline") };
        // 密钥确认之前什么都不建
        sleep(ms(200)).await;
        assert_eq!(h.b_sessions(), 0);
        Hs::confirm_ping(&mut t, &nt).await;
        assert_eq!(h.b_sessions(), 1);
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hs_responder_checks_drop_without_reply() {
    timeout(secs(60), async {
        let h = Hs::new().await;
        let base = h.msg1(Mode::New);
        // 名册的 genesis 不对：prologue 对不上，解不开
        let mut c = h.craft(&base);
        c.genesis = [9; 32];
        assert!(dropped(&h.send(c).await), "genesis");
        // 路由开头的响应方 cid 不是本地身份
        let mut c = h.craft(&base);
        c.to = "zz".into();
        assert!(dropped(&h.send(c).await), "responder cid");
        // 发起方不在册
        let mut c = h.craft(&base);
        c.from = "x".into();
        assert!(dropped(&h.send(c).await), "not a member");
        // web 成员
        let w = h.env.roster.add("w", Kind::Web);
        let mut c = h.craft(&base);
        c.from = "w".into();
        c.secret = w.secret.clone();
        assert!(dropped(&h.send(c).await), "web kind");
        // 静态公钥不等于名册里的 KexPub（拿 a 的私钥自称 c）
        let mut c = h.craft(&base);
        c.secret = h.env.ida.secret.clone();
        assert!(dropped(&h.send(c).await), "static key");
        // ts 超出 ±120 秒
        let mut m = h.msg1(Mode::New);
        m.ts -= 200_000;
        assert!(dropped(&h.send(h.craft(&m)).await), "ts window");
        // route 字段和承载不一致
        let mut m = h.msg1(Mode::New);
        m.route = RouteKind::Relay;
        assert!(dropped(&h.send(h.craft(&m)).await), "route mismatch");
        // 载荷格式错（严格解析）：多余字段、数组
        let mut c = h.craft(&base);
        let mut v: serde_json::Value = serde_json::from_slice(&c.payload).unwrap();
        v["extra"] = serde_json::json!(1);
        c.payload = serde_json::to_vec(&v).unwrap();
        assert!(dropped(&h.send(c).await), "unknown field");
        // Relay 上路由开头的 cid 和信令的 from / to 不一致
        let mut c = h.craft(&h.msg1(Mode::New));
        c.ctx = RespCtx::Relay { from: "a".into(), to: "b".into() };
        c.kind = RouteKind::Relay;
        let mut m = h.msg1(Mode::New);
        m.route = RouteKind::Relay;
        c.payload = m.encode();
        assert!(dropped(&h.send(c).await), "relay header cid");
        // 以上都没留下状态
        assert_eq!(h.b_sessions(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hs_revoked_and_kex_clash() {
    timeout(secs(30), async {
        let h = Hs::new().await;
        let m = h.msg1(Mode::New);
        assert!(matches!(h.send(h.craft(&m)).await, HsOut::Ok { .. }));
        // 撞车：另一个在册成员用了 c 的 KexPub
        h.env.roster.add_with_key("d", Kind::Node, h.idc.kex_pub());
        assert!(dropped(&h.send(h.craft(&h.msg1(Mode::New))).await), "kex clash");
        let h = Hs::new().await;
        h.env.roster.revoke("c");
        assert!(dropped(&h.send(h.craft(&h.msg1(Mode::New))).await), "revoked");
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hs_msg1_replay_is_dropped() {
    timeout(secs(30), async {
        let h = Hs::new().await;
        let m = h.msg1(Mode::New);
        let c = h.craft(&m);
        let host = h.env.b.node().host.clone();
        let prologue = header::prologue(&c.genesis, &c.from, &c.to);
        let (hs1, msg1) = noise::initiator_msg1(&c.secret, &c.to_pub, &prologue, None, &c.payload).unwrap();
        let first = Bytes::from(header::encode_route_header(&c.from, &c.to, &msg1));
        let (mut ta, tb) = pipe::pair();
        tokio::spawn(hs::respond(host.clone(), tb, first.clone(), RespCtx::Pipe));
        let m2 = Transport::recv(ta.stream.as_mut(), &ta.closer).await.unwrap();
        let (_, nt) = noise::initiator_msg2(hs1, &m2).unwrap();
        Hs::confirm_ping(&mut ta, &nt).await;
        // 同一条第 1 条再来一次：临时公钥在缓存里，断开
        let (mut ta2, tb2) = pipe::pair();
        tokio::spawn(hs::respond(host, tb2, first, RespCtx::Pipe));
        assert!(timeout(secs(2), Transport::recv(ta2.stream.as_mut(), &ta2.closer)).await.map(|r| r.is_err()).unwrap_or(true));
        assert_eq!(h.b_sessions(), 1);
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hs_errors_version_roster_nosess() {
    timeout(secs(30), async {
        let h = Hs::new().await;
        // v = 2：回 err:"version"
        let mut c = h.craft(&h.msg1(Mode::New));
        let mut v: serde_json::Value = serde_json::from_slice(&c.payload).unwrap();
        v["v"] = serde_json::json!(2);
        c.payload = serde_json::to_vec(&v).unwrap();
        assert!(matches!(h.send(c).await, HsOut::Err(HsErr::Version)));
        // resume 一个不存在的会话：nosess
        let mut m = h.msg1(Mode::Resume);
        m.peer_inc = Some(h.env.b.inc());
        assert!(matches!(h.send(h.craft(&m)).await, HsOut::Err(HsErr::NoSess)));
        // 本端名册没追平或 home 失联：均 fail-closed 拒新建 new（err:"roster"）
        h.env.roster.set_state(RosterState::Behind);
        assert!(matches!(h.send(h.craft(&h.msg1(Mode::New))).await, HsOut::Err(HsErr::Roster)));
        h.env.roster.set_state(RosterState::HomeUnreachable);
        assert!(matches!(h.send(h.craft(&h.msg1(Mode::New))).await, HsOut::Err(HsErr::Roster)));
        assert_eq!(h.env.b.dial_timeout("a", "echo", b"{}", secs(1)).await.unwrap_err(), DialError::RosterNotReady);
        h.env.roster.set_state(RosterState::CaughtUp);
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hs_quic_rules() {
    timeout(secs(30), async {
        let h = Hs::new().await;
        // QUIC 上只能 resume：mode new 断开
        let mut m = h.msg1(Mode::New);
        m.route = RouteKind::Quic;
        m.a = Some(AttemptId([1; 8]));
        let mut c = h.craft(&m);
        c.kind = RouteKind::Quic;
        c.ctx = RespCtx::Quic { from: "127.0.0.1:9".parse::<SocketAddr>().unwrap() };
        c.psk = Some(Zeroizing::new([5; 32]));
        assert!(dropped(&h.send(c).await), "quic new");
        // 没登记过的尝试 / PSK 不对：解不开，断开
        let mut m = h.msg1(Mode::Resume);
        m.route = RouteKind::Quic;
        m.a = Some(AttemptId([2; 8]));
        m.peer_inc = Some(h.env.b.inc());
        let mut c = h.craft(&m);
        c.kind = RouteKind::Quic;
        c.ctx = RespCtx::Quic { from: "127.0.0.1:9".parse::<SocketAddr>().unwrap() };
        c.psk = Some(Zeroizing::new([6; 32]));
        assert!(dropped(&h.send(c).await), "quic wrong psk");
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hs_first_message_bye_is_not_confirmation() {
    // 待确认期间收到的第一条传输消息是 BYE：立即关、不建会话、不占名额和预算
    timeout(secs(30), async {
        let h = Hs::new().await;
        let before = h.env.hosts[0].usage();
        let m = h.msg1(Mode::New);
        let HsOut::Ok { mut t, nt, .. } = h.send(h.craft(&m)).await else { panic!() };
        Hs::confirm(&mut t, &nt, rf::encode_bye("roster")).await;
        sleep(ms(300)).await;
        assert_eq!(h.b_sessions(), 0);
        assert_eq!(h.env.hosts[0].usage(), before);
        // 之后 b 的 Dial 不会选中一个没有路由的会话
        assert!(h.env.b.sessions().is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hs_roster_head_rules_device_vs_node() {
    timeout(secs(30), async {
        // node 报更新的名册头：忽略，照常建会话
        let h = Hs::new().await;
        let mut m = h.msg1(Mode::New);
        m.roster = RosterHead { n: h.env.roster.head().n + 5, acc: [7; 32] };
        let HsOut::Ok { mut t, nt, .. } = h.send(h.craft(&m)).await else { panic!() };
        Hs::confirm_ping(&mut t, &nt).await;
        assert_eq!(h.b_sessions(), 1);
        assert!(h.env.roster.newer_noted().is_empty());
        // device 报更新的名册头：确认之后 BYE roster，本端进入名册落后，不建会话
        let h = Hs::new().await;
        let dev = h.env.roster.add("dev", Kind::Device);
        let mut m = h.msg1(Mode::New);
        m.roster = RosterHead { n: h.env.roster.head().n + 5, acc: [7; 32] };
        let mut c = h.craft(&m);
        c.from = "dev".into();
        c.secret = dev.secret.clone();
        let HsOut::Ok { mut t, nt, .. } = h.send(c).await else { panic!() };
        Hs::confirm(&mut t, &nt, rf::encode_ping(1, 0)).await;
        let mut saw_bye = false;
        while let Some(f) = Hs::next(&mut t, &nt).await {
            if f == (RouteFrame::Bye { reason: Bytes::from_static(b"roster") }) {
                saw_bye = true;
                break;
            }
        }
        assert!(saw_bye);
        assert_eq!(h.b_sessions(), 0);
        assert_eq!(h.env.roster.newer_noted().len(), 1);
        // 分叉证据（n 不超过本地、acc 不同）：BYE roster
        let h = Hs::new().await;
        let mut m = h.msg1(Mode::New);
        m.roster = RosterHead { n: h.env.roster.head().n, acc: [8; 32] };
        let HsOut::Ok { mut t, nt, .. } = h.send(h.craft(&m)).await else { panic!() };
        Hs::confirm(&mut t, &nt, rf::encode_ping(1, 0)).await;
        let mut saw_bye = false;
        while let Some(f) = Hs::next(&mut t, &nt).await {
            if matches!(f, RouteFrame::Bye { .. }) {
                saw_bye = true;
                break;
            }
        }
        assert!(saw_bye);
        assert_eq!(h.env.roster.forks_noted().len(), 1);
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hs_recheck_busy_at_confirmation() {
    // 两条 new 同时过第 6 步（每对 1 个会话），第二条在确认时复核回 BYE busy
    timeout(secs(30), async {
        let h = Hs::with(Limits { sessions_per_pair: 1, ..Limits::default() }).await;
        let inc = Inc(crypto::random());
        let mut m1 = h.msg1(Mode::New);
        m1.inc = inc;
        let mut m2 = h.msg1(Mode::New);
        m2.inc = inc;
        let HsOut::Ok { t: mut t1, nt: n1, .. } = h.send(h.craft(&m1)).await else { panic!() };
        let HsOut::Ok { t: mut t2, nt: n2, .. } = h.send(h.craft(&m2)).await else { panic!() };
        Hs::confirm_ping(&mut t1, &n1).await;
        Hs::confirm(&mut t2, &n2, rf::encode_ping(1, 0)).await;
        let f = Hs::next(&mut t2, &n2).await;
        assert_eq!(f, Some(RouteFrame::Bye { reason: Bytes::from_static(b"busy") }));
        assert_eq!(h.b_sessions(), 1);
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hs_peer_restart_not_blocked_and_old_sessions_end_newinc() {
    // 会话计数、握手第 6 步：不算旧实例号的会话；确认之后旧实例号的会话以 BYE newinc 结束、不进恢复窗口
    timeout(secs(40), async {
        let h = Hs::new().await;
        let old = Inc(crypto::random());
        let mut olds = Vec::new();
        for _ in 0..4 {
            let mut m = h.msg1(Mode::New);
            m.inc = old;
            let HsOut::Ok { mut t, nt, .. } = h.send(h.craft(&m)).await else { panic!() };
            Hs::confirm_ping(&mut t, &nt).await;
            olds.push((t, nt));
        }
        assert_eq!(h.b_sessions(), 4);
        // 同一个实例号的第 5 个：busy
        let mut m = h.msg1(Mode::New);
        m.inc = old;
        assert!(matches!(h.send(h.craft(&m)).await, HsOut::Err(HsErr::Busy)));
        // 新实例：不被挡住
        let m = h.msg1(Mode::New);
        let HsOut::Ok { mut t, nt, .. } = h.send(h.craft(&m)).await else { panic!("restart blocked") };
        Hs::confirm_ping(&mut t, &nt).await;
        wait_until("old sessions ended", secs(5), || h.b_sessions() == 1).await;
        for (mut t, nt) in olds {
            let mut got = None;
            while let Some(f) = Hs::next(&mut t, &nt).await {
                if let RouteFrame::Bye { reason } = f {
                    got = Some(reason);
                    break;
                }
            }
            assert_eq!(got, Some(Bytes::from_static(b"newinc")));
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hs_resume_recv_beyond_max_sent_is_dropped() {
    timeout(secs(30), async {
        let h = Hs::new().await;
        let m = h.msg1(Mode::New);
        let HsOut::Ok { mut t, nt, inc, .. } = h.send(h.craft(&m)).await else { panic!() };
        Hs::confirm_ping(&mut t, &nt).await;
        assert_eq!(inc, h.env.b.inc());
        // resume 带的 recv 超过响应方在这个会话里发出过的最大序号：断开（握手第 5 步）
        let mut r = h.msg1(Mode::Resume);
        r.sess = m.sess;
        r.inc = m.inc;
        r.peer_inc = Some(inc);
        r.recv = 1000;
        assert!(dropped(&h.send(h.craft(&r)).await));
        // 对的 recv：挂上
        r.recv = 0;
        assert!(matches!(h.send(h.craft(&r)).await, HsOut::Ok { recv: 0, .. }));
        // 发起方实例号不是记的那个、或者 peer_inc 不是本端的实例号：nosess（握手第 5 步）
        let mut w = h.msg1(Mode::Resume);
        w.sess = m.sess;
        w.peer_inc = Some(inc);
        assert!(matches!(h.send(h.craft(&w)).await, HsOut::Err(HsErr::NoSess)), "inc");
        w.inc = m.inc;
        w.peer_inc = Some(Inc([0; 16]));
        assert!(matches!(h.send(h.craft(&w)).await, HsOut::Err(HsErr::NoSess)), "peer_inc");
        // 别的成员拿这个 sess：nosess（会话按（对端 FPR，sess）查）
        let mut c = h.craft(&r);
        c.from = "a".into();
        c.secret = h.env.ida.secret.clone();
        assert!(matches!(h.send(c).await, HsOut::Err(HsErr::NoSess)));
    })
    .await
    .unwrap();
}

// ═════════════ 信令和 Relay ═════════════

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signal_mac_and_ts_checked() {
    timeout(secs(30), async {
        let env = Env::new(Carrier::Relay).await;
        let hub = env.hub.clone().unwrap();
        let mb = env.roster.member("b").unwrap();
        let kab = env.a.node().kab(&mb).unwrap();
        // 测试自己扮 a：先连 role=i，再往 b 推信令；b 照着信令连 role=r 才会配对
        let try_signal = |mac_ok: bool, ts_shift: i64| {
            let hub = hub.clone();
            let kab = kab.clone();
            async move {
                let rid: [u8; 16] = crypto::random();
                let j = crypto::relay_j(&kab, &rid);
                let jh = crypto::relay_jh(&j);
                let me = hub.client("a-test");
                let mut conn = me.relay(rid, RelayRole::Initiator { jh }).await.unwrap();
                let ts = (SystemClock.wall_ms() as i64 + ts_shift) as u64;
                let mut mac = crypto::sig_mac(&kab, "a", "b", "link", &rid, ts);
                if !mac_ok {
                    mac[0] ^= 1;
                }
                let body = SigBody::v1(rid, ts, mac).encode();
                hub.inject_signal(SigIn { hub: String::new(), from: "a".into(), to: "b".into(), ts, body: Bytes::from(body) });
                timeout(ms(1500), conn.paired()).await.is_ok_and(|r| r.is_ok())
            }
        };
        assert!(try_signal(true, 0).await, "合法的信令：b 去配对");
        assert!(!try_signal(false, 0).await, "mac 不对：忽略");
        assert!(!try_signal(true, -200_000).await, "ts 超窗：忽略");
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_failures_are_fast() {
    timeout(secs(30), async {
        // 信令 n:0：立即失败，不等 35 秒
        let env = Env::new(Carrier::Relay).await;
        env.hub.as_ref().unwrap().drop_signals.store(true, Ordering::SeqCst);
        let t0 = Instant::now();
        assert!(matches!(env.a.dial("b", "echo", b"").await, Err(DialError::Unreachable { .. })));
        assert!(t0.elapsed() < secs(2));
        // welcome 没有 caps：不发信令
        let env = Env::new(Carrier::Relay).await;
        *env.hub.as_ref().unwrap().caps.lock().unwrap() = Caps { sig: false, relay: false };
        assert!(matches!(env.a.dial("b", "echo", b"").await, Err(DialError::Unreachable { .. })));
        assert_eq!(env.hub.as_ref().unwrap().signals.load(Ordering::SeqCst), 0);
        // 退避期内直接报同样的错（带重试时刻）
        match env.a.dial("b", "echo", b"").await {
            Err(e @ DialError::Unreachable { .. }) => assert!(e.retry_at().is_some()),
            other => panic!("{other:?}"),
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn duplicate_signal_still_one_session() {
    timeout(secs(30), async {
        let env = Env::new(Carrier::Relay).await;
        env.hub.as_ref().unwrap().dup_signals.store(true, Ordering::SeqCst);
        env.connect().await;
        sleep(ms(500)).await;
        assert_eq!(env.a.sessions().len(), 1);
        assert_eq!(env.b.sessions().len(), 1);
        assert_eq!(env.hub.as_ref().unwrap().relays_paired.load(Ordering::SeqCst), 1);
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_text_message_is_bye_proto_and_session_recovers() {
    timeout(secs(40), async {
        let env = Env::new(Carrier::Relay).await;
        let sess = env.connect().await;
        // b 那一端看到一条文本消息：BYE proto 关这条路由，会话照常（恢复）
        for c in env.ctls(1, RouteKind::Relay) {
            c.inject_text();
        }
        let got = echo_through(&env.a, b"after".to_vec()).await;
        assert_eq!(got, b"after");
        assert_eq!(env.a.sessions()[0].id, sess);
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revocation_tears_down_sessions() {
    timeout(secs(30), async {
        let env = Env::new(Carrier::Relay).await;
        env.connect().await;
        let ch = env.a.dial("b", "echo", b"").await.unwrap();
        env.roster.revoke("b");
        wait_until("sessions torn down", secs(5), || env.a.sessions().is_empty() && env.b.sessions().is_empty()).await;
        let mut ch = ch;
        let mut buf = [0u8; 4];
        let e = ch.read(&mut buf).await.unwrap_err();
        // 本地原因，和对方帧里的原因分开：a 自己的名册先看到吊销是 `revoked`，b 先看到、它的
        // BYE `revoked` 先到是 `peer_revoked`，先到的定
        use crate::error::{ChannelReset, LocalReason};
        let r = e.get_ref().and_then(|x| x.downcast_ref::<ChannelReset>()).cloned();
        assert!(matches!(r, Some(ChannelReset::Local(LocalReason::Revoked | LocalReason::PeerRevoked))), "{e:?}");
    })
    .await
    .unwrap();
}

// ═════════════ QUIC 承载 ═════════════

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_fixed_bit_always_set_and_stranger_ignored() {
    timeout(secs(40), async {
        let env = Env::new(Carrier::Quic).await;
        env.connect().await;
        let data = pattern(1024 * 1024, 9);
        assert!(echo_through(&env.a, data.clone()).await == data);
        // 包装层看到的每个 QUIC 包首字节 0x40 位都是 1（代替抓包，grease 关掉了）
        for h in &env.hosts {
            let st = h.quic_stats().unwrap();
            assert!(st.quic_in.load(Ordering::SeqCst) > 100);
            assert_eq!(st.quic_in_fixed_clear.load(Ordering::SeqCst), 0);
            assert_eq!(st.quic_out_fixed_clear.load(Ordering::SeqCst), 0);
        }
        // 来源地址不在探测地址集合里：ignore，什么都不回（握手超时）
        let stranger = crate::transport::quic::QuicEp::bind("127.0.0.1:0".parse().unwrap(), &Limits::default()).unwrap();
        let r = stranger.connect(env.hosts[1].quic_addr().unwrap(), secs(1)).await;
        assert!(r.is_err());
    })
    .await
    .unwrap();
}

// ═════════════ 写超时按进度算 ═════════════

/// 写协程不再给每次写套 10 秒的总时长：一次写卡了 4 秒（比写超时 3 秒长），这期间对方还在确认之前写出的
/// 东西（a 的出方向有 3 秒延迟，卡住之前写出的 PING 的 PONG 陆续回来），路由不判死、不断；放开以后照常收发。
/// 按进度算的到点约在卡住后 5.5–6 秒，比放开的 4 秒晚，留了负载下的余量。
/// 卡住 4 秒、之后一直没有进展的对照见 `session::tests::routes` 的写超时用例（Core 按进度判）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn write_blocked_with_progress_is_not_a_write_timeout() {
    timeout(secs(40), async {
        // 握手的消息也走这 3 秒的延迟：等第 2 条、等确认、等路由开头都放宽
        let t = Timing {
            write_timeout: secs(3),
            dead_after: secs(10),
            msg2_wait: secs(10),
            confirm_wait: secs(10),
            relay_header_wait: secs(10),
            ..fast_timing()
        };
        let env = Env::with_wrap(Carrier::Relay, t, Limits::default(), |h, f| {
            let f = f.clone();
            Arc::new(move |kind, t| {
                let t = if h == 0 && kind == RouteKind::Relay {
                    fault::shape(t, fault::ShapeCtl::new(fault::ShapeCfg { delay: secs(3), ..Default::default() }))
                } else {
                    t
                };
                let ctl = FaultCtl::new();
                f.lock().unwrap().push((h, kind, ctl.clone()));
                fault::wrap(t, ctl)
            })
        });
        let sess = env.connect().await;
        // 周期 PING 每 500ms 一个，3 秒的延迟线里一直有几个在路上
        sleep(secs(4)).await;
        let ctl = env.ctls(0, RouteKind::Relay)[0].clone();
        ctl.stall(true);
        sleep(secs(4)).await;
        ctl.stall(false);
        sleep(secs(1)).await;
        assert!(!ctl.is_cut(), "卡了 4 秒、期间有进展：不算写超时");
        let live = |n: &LinkNode| n.sessions().iter().any(|s| s.id == sess && s.routes.iter().any(|r| r.0 == RouteKind::Relay && r.1));
        assert!(live(&env.a));
        assert_eq!(echo_through(&env.a, pattern(20_000, 3)).await, pattern(20_000, 3));
    })
    .await
    .unwrap();
}

/// `add_node` 同一个 cid 加两次要被拒，`dup` 重试有上限。
mod add_node_and_dup;
/// 登记会话到挂上路由之间的竞态、名册落后时放行 `resume` 拒 `new`、同一个 `sess` 两个对端、丢掉 node 以后放回预留和信令接收端
/// （`add_node` 去重的在 `add_node_and_dup` 和 `node::tests_node_core`）。
mod attach_and_release;
/// 「绑网卡」接进 `LinkHost`：候选只剩那块网卡、设不上照常起、网络变化时重新解析。
mod bindif;
/// 处理函数名额按对端算、通道预留读空才放、换 inc 不被旧会话挡。
mod budget;
/// 写被取消、两端同时 Dial。
mod cancel_and_race;
/// 结束中、取消、名额和预留的集成用例。
mod closing_and_limits;
/// 加固用的回归测试：会话层的边界情形和安全检查。
mod hardening;
/// 节点层：等确认的握手、每对计数和份额、信令接收方、并行建 Relay、Hub 节奏、off。
mod node_layer;
/// 端口映射（对称 NAT + NAT-PMP 网关）的进程内端到端、映射判断接进快照。
mod portmap;
/// 握手到登记会话这一段的竞态和计数。
mod register_races;
/// 名册超过 `roster_resume_limit` 没确认过追平就拒 `resume`（握手各处的接线，暂停的时钟）；名册报
/// `CaughtUp` 但只拦握手（`Roster::handshake_hold`）。
mod roster_limit;
/// 两个 `LinkHost` 在 `VirtualNet` 上的进程内端到端（Relay → 打洞 → 直连）。
mod vnet_e2e;

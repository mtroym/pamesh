//! 节点层的进程内端到端：两个 `LinkHost`（各一个 `LinkNode`）放在 `VirtualNet` 上，Hub 一侧用
//! `FakeHub`（信令、进程内 Relay）。走完整的生产路径：先建 Relay 会话，CTRL `cand` 交换候选、打洞、QUIC 上 IKpsk2 握手、
//! 验证新直连、换上直连，Relay 被保留集合关掉。
//!
//! 每个场景开一个回显通道一直在送（[`Flow`]），最后按哈希核对不丢、不重、不乱。假时间（`start_paused`）。Relay 两个方向
//! 各加 50ms 延迟（进程内的 Relay 没有延迟，加上像真的 Relay；直连优先不比 RTT）；每台机器 UDP 上行 15ms。

use super::*;
use crate::direct::rt::DirectCfg;
use crate::node::SessSnapshot;
use crate::transport::fault::{ShapeCfg, ShapeCtl, shape};
use crate::vnet::{FakeStun, HostId, LinkCfg, NatConfig, SockOpts, VirtualNet, ZoneId, any_v6, ip, sa};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize};

const STUN: &str = "198.51.100.200:3478";
const ONE_WAY: Duration = Duration::from_millis(15);
const RELAY_ONE_WAY: Duration = Duration::from_millis(50);

/// 套接字照哪个平台的 quinn-udp 行为（「`VirtualNet`」的两个开关，同 `direct/tests/e2e.rs`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Plat {
    Linux,
    Mac,
}

const PLATS: [Plat; 2] = [Plat::Linux, Plat::Mac];

impl Plat {
    fn opts(self) -> SockOpts {
        let mac = self == Plat::Mac;
        SockOpts { v4_mapped_only: mac, v4_src_ip_ignored: mac, ..SockOpts::default() }
    }
}

struct World {
    net: VirtualNet,
    stun: FakeStun,
    hub: Arc<FakeHub>,
    roster: Arc<FakeRoster>,
    /// 每边 `LinkHost` 用的名册视图（改冻结、落后这类状态用）。
    views: [Arc<FakeRoster>; 2],
    clocks: [Arc<TestClock>; 2],
    sigs: [Arc<FakeSignaling>; 2],
    _hosts: Vec<LinkHost>,
    vh: [HostId; 2],
    /// 每边第一个网卡所在的区域。
    zones: [ZoneId; 2],
    a: LinkNode,
    b: LinkNode,
}

fn relay_delay() -> WrapFn {
    Arc::new(
        |k, t| if k == RouteKind::Relay { shape(t, ShapeCtl::new(ShapeCfg { delay: RELAY_ONE_WAY, ..ShapeCfg::default() })) } else { t },
    )
}

/// 建两边。`ifaces[i]`：第 i 边的网卡（区域、地址）。
fn world_with(plat: Plat, net: VirtualNet, ifaces: [Vec<(ZoneId, IpAddr)>; 2]) -> World {
    world_cfg(plat, net, ifaces, |_, _| {})
}

/// 同 [`world_with`]，最后按 `tweak(第几边, 配置)` 改配置。
fn world_cfg(plat: Plat, net: VirtualNet, ifaces: [Vec<(ZoneId, IpAddr)>; 2], tweak: impl Fn(usize, &mut HostConfig)) -> World {
    world_sig(plat, net, ifaces, tweak, |_, s| s as Arc<dyn Signaling>)
}

/// 同 [`world_cfg`]，每边交给 `LinkNode` 的信令由 `sig(第几边, 假信箱)` 包一层（`World::sigs` 里还是没包的假信箱）。
fn world_sig(
    plat: Plat,
    net: VirtualNet,
    ifaces: [Vec<(ZoneId, IpAddr)>; 2],
    tweak: impl Fn(usize, &mut HostConfig),
    sig: impl Fn(usize, Arc<FakeSignaling>) -> Arc<dyn Signaling>,
) -> World {
    let h = net.add_host("stun", &[(net.public(), ip("198.51.100.200"))]);
    let stun = FakeStun::spawn(&net, h, sa(STUN), None).unwrap();
    let roster = FakeRoster::new();
    let ids = [roster.add("a", Kind::Node), roster.add("b", Kind::Node)];
    let hub = FakeHub::new();
    let clocks = [TestClock::new(), TestClock::new()];
    let sigs = [hub.client("a"), hub.client("b")];
    let views = [roster.view(), roster.view()];
    let mut vh = Vec::new();
    let mut hosts = Vec::new();
    let mut nodes = Vec::new();
    for i in 0..2 {
        let name = ["a", "b"][i];
        let host = net.add_host(name, &ifaces[i]);
        net.set_uplink(host, LinkCfg::delay(ONE_WAY));
        let sock = net.bind_with(host, any_v6(5000), plat.opts()).unwrap();
        let mut cfg = HostConfig {
            socket: Some(sock as Arc<dyn quinn::AsyncUdpSocket>),
            net_env: Some(net.net_env(host)),
            direct: DirectCfg { stun_servers: vec![sa(STUN)], ..DirectCfg::default() },
            wrap: Some(relay_delay()),
            ..HostConfig::default()
        };
        tweak(i, &mut cfg);
        let lh = LinkHost::new(views[i].clone(), clocks[i].clone(), cfg).unwrap();
        let n = lh.add_node(ids[i].clone(), Some(sig(i, sigs[i].clone()))).unwrap();
        echo(&n);
        vh.push(host);
        hosts.push(lh);
        nodes.push(n);
    }
    let b = nodes.pop().unwrap();
    let a = nodes.pop().unwrap();
    World { net, stun, hub, roster, views, clocks, sigs, _hosts: hosts, vh: [vh[0], vh[1]], zones: [ifaces[0][0].0, ifaces[1][0].0], a, b }
}

/// a 在 `na` 后面、b 在 `nb` 后面：各自一个 NAT（外部 203.0.113.n），里面是 192.168.n.2。
fn world(plat: Plat, na: NatConfig, nb: NatConfig) -> World {
    let net = VirtualNet::new();
    let za = net.add_nat(net.public(), ip("203.0.113.1"), na);
    let zb = net.add_nat(net.public(), ip("203.0.113.2"), nb);
    world_with(plat, net, [vec![(za, ip("192.168.1.2"))], vec![(zb, ip("192.168.2.2"))]])
}

/// 两边在同一个 NAT 后面的同一个网段（host 候选直接通）。
fn lan(plat: Plat) -> World {
    lan_cfg(plat, |_, _| {})
}

/// 同 [`lan`]，按 `tweak` 改配置。
fn lan_cfg(plat: Plat, tweak: impl Fn(usize, &mut HostConfig)) -> World {
    let net = VirtualNet::new();
    let z = net.add_nat(net.public(), ip("203.0.113.1"), NatConfig::port_restricted());
    world_cfg(plat, net, [vec![(z, ip("192.168.1.2"))], vec![(z, ip("192.168.1.3"))]], tweak)
}

/// 后台每 50ms 看一次本端的尝试表，数主控方发起了几次（进行中的从 0 变成非 0）。
fn count_starts(n: &LinkNode) -> Arc<AtomicUsize> {
    let d = n.node().host.direct.clone().unwrap();
    let c = Arc::new(AtomicUsize::new(0));
    let c2 = c.clone();
    tokio::spawn(async move {
        let mut busy = false;
        loop {
            let b = d.gate().table().counts().0 > 0;
            if b && !busy {
                c2.fetch_add(1, Ordering::SeqCst);
            }
            busy = b;
            sleep(ms(50)).await;
        }
    });
    c
}

/// 本端（主控方，应答方）进行中的尝试个数。
fn attempts(n: &LinkNode) -> (usize, usize) {
    n.node().host.direct.as_ref().unwrap().gate().table().counts()
}

/// 一个节点上（唯一的那个会话）的发送路由，以及活的 Relay、QUIC 路由各几条。
fn state(n: &LinkNode) -> (Option<RouteKind>, usize, usize) {
    let ss = n.snapshot();
    let Some(s) = ss.first() else { return (None, 0, 0) };
    let count = |k| s.routes.iter().filter(|r| r.live && r.kind == k).count();
    (s.send_route, count(RouteKind::Relay), count(RouteKind::Quic))
}

/// 两边都换上了直连、Relay 路由都关掉了（直连可用时不留 Relay）。
async fn wait_direct(w: &World, what: &str, limit: Duration) {
    wait_until(what, limit, || {
        let (sa_, ra, qa) = state(&w.a);
        let (sb, rb, qb) = state(&w.b);
        sa_ == Some(RouteKind::Quic) && sb == Some(RouteKind::Quic) && ra == 0 && rb == 0 && qa >= 1 && qb >= 1
    })
    .await;
}

/// 一个一直在送的回显通道：每 200ms 写 512 字节，读回来的按哈希和写出去的核对。
struct Flow {
    stop: Arc<AtomicBool>,
    w: tokio::task::JoinHandle<Vec<u8>>,
    r: tokio::task::JoinHandle<Vec<u8>>,
}

async fn flow(node: &LinkNode) -> Flow {
    let ch = node.dial("b", "echo", b"").await.expect("dial echo");
    let (mut r, mut w) = tokio::io::split(ch);
    let stop = Arc::new(AtomicBool::new(false));
    let st = stop.clone();
    let w = tokio::spawn(async move {
        let mut sent = Vec::new();
        let mut i = 0u32;
        while !st.load(Ordering::SeqCst) {
            let chunk = pattern(512, i);
            i += 1;
            if w.write_all(&chunk).await.is_err() {
                break;
            }
            sent.extend_from_slice(&chunk);
            sleep(ms(200)).await;
        }
        let _ = w.shutdown().await;
        sent
    });
    let r = tokio::spawn(async move {
        let mut got = Vec::new();
        let _ = r.read_to_end(&mut got).await;
        got
    });
    Flow { stop, w, r }
}

impl Flow {
    async fn check(self, what: &str) {
        self.stop.store(true, Ordering::SeqCst);
        let sent = timeout(secs(30), self.w).await.expect("writer done").unwrap();
        let got = timeout(secs(60), self.r).await.expect("echo drained").unwrap();
        assert!(sent.len() >= 512 * 10, "{what}: only {} bytes sent", sent.len());
        assert_eq!((got.len(), crypto::sha256(&got)), (sent.len(), crypto::sha256(&sent)), "{what}: echoed stream differs");
    }
}

/// 走到直连（建 Relay 会话、升级、判过、换上、Relay 关掉）。
async fn up(w: &World, what: &str) -> Flow {
    let f = flow(&w.a).await;
    assert_eq!(state(&w.a).0, Some(RouteKind::Relay), "{what}: session starts on relay");
    wait_direct(w, &format!("{what}: upgraded to direct"), secs(120)).await;
    f
}

#[tokio::test(start_paused = true)]
async fn lan_upgrades_to_direct() {
    for plat in PLATS {
        timeout(secs(600), async {
            let w = lan(plat);
            let what = format!("lan {plat:?}");
            let starts = count_starts(&w.a);
            let f = up(&w, &what).await;
            // 挂上就结束了这次尝试；已经有不可疑的直连，主控方不再发起（实现口径）。直连上接着送一阵
            wait_until(&format!("{what}: attempt done once attached"), secs(2), || attempts(&w.a).0 == 0).await;
            sleep(secs(30)).await;
            assert_eq!(starts.load(Ordering::SeqCst), 1, "{what}: one attempt, none while the direct route is fine");
            // 诊断快照里能看到这次升级
            let s = &w.a.snapshot()[0];
            assert!(s.routes.iter().any(|r| r.kind == RouteKind::Quic && r.send && r.rtt_idle.is_some()), "{what}: {s:?}");
            assert!(s.switches.better >= 1, "{what}: switched to direct as better: {s:?}");
            assert!(s.delivered > 0, "{what}");
            f.check(&what).await;
            wait_direct(&w, &format!("{what}: still direct"), secs(5)).await;
            // 有直连路由时 STUN 每 5 分钟重查（直连路由数经 `Direct::set_direct_routes` 报过去）
            let q = w.stun.requests();
            sleep(secs(330)).await;
            assert!(w.stun.requests() > q, "{what}: stun re-queried while a direct route is up");
        })
        .await
        .unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn cone_nats_upgrade_to_direct() {
    for plat in PLATS {
        for (na, nb, name) in [
            (NatConfig::full_cone(), NatConfig::full_cone(), "full cone"),
            (NatConfig::port_restricted(), NatConfig::port_restricted(), "port restricted"),
        ] {
            timeout(secs(600), async {
                let w = world(plat, na, nb);
                let what = format!("{name} {plat:?}");
                let f = up(&w, &what).await;
                sleep(secs(5)).await;
                f.check(&what).await;
                wait_direct(&w, &format!("{what}: still direct"), secs(5)).await;
            })
            .await
            .unwrap();
        }
    }
}

#[tokio::test(start_paused = true)]
async fn symmetric_pair_stays_on_relay() {
    timeout(secs(600), async {
        let w = world(Plat::Linux, NatConfig::symmetric(), NatConfig::symmetric());
        let f = flow(&w.a).await;
        // 两分钟里：一直在 Relay 上、没挂上过直连、Relay 只有一条、没有反复重建。a 的尝试失败时发 `route` `ok:false`，
        // b 收到就结束它那边的（不等 40 秒）
        let (mut a_busy, mut a_ended, mut ends) = (false, None::<Instant>, 0);
        for _ in 0..1200 {
            sleep(ms(100)).await;
            for n in [&w.a, &w.b] {
                let (send, relays, quics) = state(n);
                assert_eq!((send, relays, quics), (Some(RouteKind::Relay), 1, 0));
            }
            let busy = attempts(&w.a).0 > 0;
            if a_busy && !busy {
                a_ended = Some(Instant::now());
                ends += 1;
            }
            a_busy = busy;
            if let Some(t) = a_ended {
                if attempts(&w.b).1 == 0 {
                    a_ended = None;
                } else {
                    assert!(t.elapsed() < secs(3), "b's attempt ends on a's `route`");
                }
            }
        }
        assert!(ends >= 1, "a's attempts failed");
        assert_eq!(w.hub.relays_paired.load(Ordering::SeqCst), 1, "relay not rebuilt");
        f.check("symmetric").await;
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn blackholed_direct_falls_back_to_relay_and_returns() {
    timeout(secs(1200), async {
        let w = world(Plat::Linux, NatConfig::full_cone(), NatConfig::full_cone());
        let f = up(&w, "blackhole").await;
        // 直连两个方向都黑洞掉：判可疑、并行建 Relay、换过去（数据不丢）
        let hole = LinkCfg::delay(ONE_WAY).with_blackhole(true);
        w.net.set_uplink(w.vh[0], hole.clone());
        w.net.set_uplink(w.vh[1], hole);
        wait_until("on relay after blackhole", secs(30), || {
            state(&w.a).0 == Some(RouteKind::Relay) && state(&w.b).0 == Some(RouteKind::Relay)
        })
        .await;
        // 快照：按「静默」换走的，或者 b 先判出来、建了 Relay、在上面发了新数据，a 跟过去的（
        // 快照里并在 `follow` 里）；直连上没确认的帧在 Relay 上重写了
        let s = &w.a.snapshot()[0];
        assert!(s.switches.silent + s.switches.follow >= 1 && s.rewritten > 0, "{s:?}");
        // 旧直连 45 秒判死以后再恢复：之后按 `docs/specs/link-protocol.md` §6 的退避重新发起，换回直连、Relay 关掉
        sleep(secs(60)).await;
        assert_eq!(state(&w.a).2, 0, "old direct route dead");
        w.net.set_uplink(w.vh[0], LinkCfg::delay(ONE_WAY));
        w.net.set_uplink(w.vh[1], LinkCfg::delay(ONE_WAY));
        wait_direct(&w, "back to direct", secs(900)).await;
        f.check("blackhole").await;
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn blackhole_with_ack_lost_on_return_switches_when_relay_attaches() {
    // 真机场景 1 的关键是挡上那一刻有经直连送到了、确认还在回程上的帧。先挡 b 的
    // 上行 250ms（a 这期间经直连送到的帧，确认、回显都丢在回程），再挡 a 的上行。Relay 已经被保留集合关掉，要现建。
    // 修后 a 约 3.0 秒换到 Relay；「新鲜」恒真（等于修前）约 4.1 秒，门限 3.5 秒抓得到
    timeout(secs(1200), async {
        let w = world(Plat::Linux, NatConfig::full_cone(), NatConfig::full_cone());
        let f = up(&w, "staged blackhole").await;
        let hole = LinkCfg::delay(ONE_WAY).with_blackhole(true);
        w.net.set_uplink(w.vh[1], hole.clone());
        sleep(ms(250)).await;
        w.net.set_uplink(w.vh[0], hole);
        wait_until("a on relay within 3.5s", ms(3500), || state(&w.a).0 == Some(RouteKind::Relay)).await;
        wait_until("both on relay", secs(30), || state(&w.a).0 == Some(RouteKind::Relay) && state(&w.b).0 == Some(RouteKind::Relay)).await;
        f.check("staged blackhole").await;
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn responder_address_change() {
    timeout(secs(1200), async {
        let w = lan(Plat::Linux);
        let f = up(&w, "netchg").await;
        let refreshed = w.sigs[1].refreshes.load(Ordering::SeqCst);
        // b（会话响应方、QUIC 服务端）换了地址：这条直连的本地 IP 不在了，b 当场标可疑；网络变化去抖以后 b 调
        // refresh()、发 netchg，a 重新发起，换到新地址上的直连
        let z = w.zones[1];
        w.net.remove_iface(w.vh[1], ip("192.168.1.3"));
        w.net.add_iface(w.vh[1], z, ip("192.168.1.5"));
        // 当场：不等去抖，也不等 3 秒的静默门限
        wait_until("b's route marked suspect at once", ms(1500), || {
            w.b.snapshot()[0].routes.iter().any(|r| r.kind == RouteKind::Quic && r.suspect)
        })
        .await;
        wait_until("b refreshed the mailbox", secs(30), || w.sigs[1].refreshes.load(Ordering::SeqCst) > refreshed).await;
        wait_direct(&w, "direct again", secs(300)).await;
        f.check("netchg").await;
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn initiator_address_change() {
    timeout(secs(1200), async {
        // a（主控方、QUIC 客户端）换了地址：这条直连的本地 IP（包装层按收包的 `dst_ip` 记的）
        // 不在了，a 当场标可疑；之后重新发起，换到新地址上的直连。macOS 的 `SockOpts` 不填 `dst_ip`，只测 Linux
        let w = lan(Plat::Linux);
        let f = up(&w, "initiator netchg").await;
        w.net.remove_iface(w.vh[0], ip("192.168.1.2"));
        w.net.add_iface(w.vh[0], w.zones[0], ip("192.168.1.6"));
        wait_until("a's route marked suspect at once", ms(1500), || {
            w.a.snapshot()[0].routes.iter().any(|r| r.kind == RouteKind::Quic && r.suspect)
        })
        .await;
        wait_direct(&w, "direct again", secs(300)).await;
        f.check("initiator netchg").await;
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn net_change_probes_idle_direct() {
    timeout(secs(600), async {
        // 会话空闲（周期 PING 拉长到 60 秒），直连悄悄断了，同时 a 多了一个地址（和路由无关的网络变化）：去抖以后直连发
        // 探测 PING（不标可疑），PONG 不回，几秒内判可疑、换到新建的 Relay；不等下一个周期 PING
        let w = lan_cfg(Plat::Linux, |_, c| c.timing.ping_interval = secs(60));
        let f = up(&w, "idle").await;
        f.check("idle").await;
        sleep(secs(2)).await;
        let hole = LinkCfg::delay(ONE_WAY).with_blackhole(true);
        w.net.set_uplink(w.vh[0], hole.clone());
        w.net.set_uplink(w.vh[1], hole);
        w.net.add_iface(w.vh[0], w.zones[0], ip("192.168.1.9"));
        wait_until("probe after the change finds the direct dead", secs(10), || state(&w.a).0 == Some(RouteKind::Relay)).await;
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn netchg_resets_backoff() {
    timeout(secs(1200), async {
        // b 起初发不出 UDP（上行黑洞）：a 的尝试失败两次、退到 120 秒那一档。b 换了地址、上行也好了：b 发 `netchg`，
        // a 收到就重置退避、重新发起（10 秒间隔照样管），不等 120 秒
        let w = lan(Plat::Linux);
        w.net.set_uplink(w.vh[1], LinkCfg::delay(ONE_WAY).with_blackhole(true));
        let f = flow(&w.a).await;
        let (mut busy, mut fails) = (false, 0);
        wait_until("two failed attempts", secs(300), || {
            let b = attempts(&w.a).0 > 0;
            if busy && !b {
                fails += 1;
            }
            busy = b;
            fails >= 2
        })
        .await;
        assert_eq!(state(&w.a), (Some(RouteKind::Relay), 1, 0));
        let refreshed = w.sigs[1].refreshes.load(Ordering::SeqCst);
        w.net.set_uplink(w.vh[1], LinkCfg::delay(ONE_WAY));
        w.net.remove_iface(w.vh[1], ip("192.168.1.3"));
        w.net.add_iface(w.vh[1], w.zones[1], ip("192.168.1.5"));
        wait_until("b saw the change", secs(30), || w.sigs[1].refreshes.load(Ordering::SeqCst) > refreshed).await;
        wait_direct(&w, "direct soon after netchg", secs(40)).await;
        f.check("netchg backoff").await;
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn slower_direct_still_used() {
    timeout(secs(900), async {
        // 「直连优先」的取舍（有意的，属已知限制）：直连 RTT 约 300ms（两边 UDP 上行各 150ms），Relay 约 50ms（两个方向
        // 各 25ms）。直连验证过就换上、一直用直连，Relay 被保留集合关掉；验证过算这次尝试成功，之后不再发起。原来这里判
        // 「没比 Relay 好」，关掉直连、连续两次以后 1 小时不再试，会话一直走 Relay
        let relay_25ms: WrapFn =
            Arc::new(
                |k, t| {
                    if k == RouteKind::Relay { shape(t, ShapeCtl::new(ShapeCfg { delay: ms(25), ..ShapeCfg::default() })) } else { t }
                },
            );
        let w = lan_cfg(Plat::Linux, move |_, c| c.wrap = Some(relay_25ms.clone()));
        for h in w.vh {
            w.net.set_uplink(h, LinkCfg::delay(ms(150)));
        }
        let starts = count_starts(&w.a);
        let f = up(&w, "slower direct").await;
        let t0 = Instant::now();
        while t0.elapsed() < secs(300) {
            assert_eq!(state(&w.a), (Some(RouteKind::Quic), 0, 1), "stays on the slower direct route");
            sleep(ms(100)).await;
        }
        let s = &w.a.snapshot()[0];
        let q = s.routes.iter().find(|r| r.kind == RouteKind::Quic && r.send).expect("direct is the send route");
        assert!(q.srtt.is_some_and(|v| v >= ms(300)), "direct srtt {:?}", q.srtt);
        assert_eq!(starts.load(Ordering::SeqCst), 1, "verified = success: no more attempts");
        f.check("slower direct").await;
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn session_end_ends_attempt() {
    timeout(secs(300), async {
        // 尝试进行中会话结束了（b 被吊销）：a 当场结束这次尝试，不等回复的 60 秒
        let w = lan(Plat::Linux);
        w.b.node().host.ignore_cand.store(true, Ordering::Relaxed);
        let ch = w.a.dial("b", "echo", b"").await.expect("dial echo");
        wait_until("attempt begins", secs(5), || attempts(&w.a).0 == 1).await;
        sleep(secs(5)).await;
        assert_eq!(attempts(&w.a).0, 1, "still waiting for the reply");
        w.roster.revoke("b");
        wait_until("attempt ended with the session", secs(3), || attempts(&w.a).0 == 0).await;
        drop(ch);
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn sleep_wake() {
    timeout(secs(1200), async {
        let w = lan(Plat::Mac);
        let f = up(&w, "sleep").await;
        let refreshed = w.sigs[0].refreshes.load(Ordering::SeqCst);
        // a 睡了 10 秒（含睡眠的钟比单调钟多走 10 秒）：所有路由发探测 PING、标可疑，调 refresh()；路由其实是好的，
        // PONG 回来以后照旧走直连
        w.clocks[0].shift_boot(10_000);
        wait_until("a refreshed the mailbox", secs(5), || w.sigs[0].refreshes.load(Ordering::SeqCst) > refreshed).await;
        wait_direct(&w, "direct after wake", secs(120)).await;
        f.check("sleep").await;
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn peer_off_stays_on_relay_with_backoff() {
    timeout(secs(600), async {
        // b 关掉了直连：a 的每次尝试都收到 `why:"off"`，算失败、按 `docs/specs/link-protocol.md` §6 退避（30 秒 × 0.8–1.2），会话照常走 Relay
        let net = VirtualNet::new();
        let z = net.add_nat(net.public(), ip("203.0.113.1"), NatConfig::port_restricted());
        let w = world_cfg(Plat::Linux, net, [vec![(z, ip("192.168.1.2"))], vec![(z, ip("192.168.1.3"))]], |i, c| {
            if i == 1 {
                c.direct_enabled = false;
            }
        });
        let f = flow(&w.a).await;
        let (mut starts, mut ends) = (Vec::new(), Vec::new());
        let mut busy = false;
        let t0 = Instant::now();
        while t0.elapsed() < secs(90) {
            let now_busy = attempts(&w.a).0 > 0;
            if now_busy != busy {
                let v = if now_busy { &mut starts } else { &mut ends };
                v.push(t0.elapsed());
            }
            busy = now_busy;
            assert_eq!(state(&w.a), (Some(RouteKind::Relay), 1, 0));
            sleep(ms(50)).await;
        }
        assert!(starts.len() >= 2, "{starts:?}");
        assert!(starts[0] < secs(2), "first attempt right after the session: {starts:?}");
        for g in starts.windows(2) {
            assert!(g[1] - g[0] >= secs(24), "backoff between attempts: {starts:?}");
        }
        // `off` 一到这次就失败了，不等 60 秒
        for (s, e) in starts.iter().zip(&ends) {
            assert!(*e - *s < secs(2), "ended by the `off` reply: {starts:?} {ends:?}");
        }
        f.check("peer off").await;
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn peer_ignores_cand() {
    timeout(secs(600), async {
        // 对方不懂 `cand`：b 不理 `cand`。a 等回复 60 秒算失败、按 `docs/specs/link-protocol.md` §6 退避（30 秒 × 0.8–1.2），会话照常走 Relay
        let net = VirtualNet::new();
        let z = net.add_nat(net.public(), ip("203.0.113.1"), NatConfig::port_restricted());
        // a 的「`cand` 没写出去」的时限改成 20 秒：60 秒是从 `cand` 写到路由上算的，不是从发起算
        let w = world_cfg(Plat::Linux, net, [vec![(z, ip("192.168.1.2"))], vec![(z, ip("192.168.1.3"))]], |i, c| {
            if i == 0 {
                c.direct.attempt.unwritten = secs(20);
            }
        });
        w.b.node().host.ignore_cand.store(true, Ordering::Relaxed);
        let f = flow(&w.a).await;
        let (mut starts, mut ends) = (Vec::new(), Vec::new());
        let mut busy = false;
        let t0 = Instant::now();
        while t0.elapsed() < secs(150) {
            let now_busy = attempts(&w.a).0 > 0;
            if now_busy != busy {
                let v = if now_busy { &mut starts } else { &mut ends };
                v.push(t0.elapsed());
            }
            busy = now_busy;
            assert_eq!(state(&w.a), (Some(RouteKind::Relay), 1, 0));
            sleep(ms(50)).await;
        }
        assert!(starts.len() >= 2 && !ends.is_empty(), "{starts:?} {ends:?}");
        assert!(starts[0] < secs(2), "first attempt right after the session: {starts:?}");
        let held = ends[0] - starts[0];
        assert!(held >= secs(59) && held < secs(64), "waits 60s for the reply: {starts:?} {ends:?}");
        assert!(starts[1] - ends[0] >= secs(24), "backoff after the timeout: {starts:?} {ends:?}");
        f.check("peer ignores cand").await;
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn accept_retry_and_prefirst_quota() {
    timeout(secs(300), async {
        // b 是 QUIC 服务端（QUIC accept 循环）；M 不是在册成员，但它的地址都在 b 的探测地址集合里（替它登记了尝试），
        // 连上以后不发路由开头。M 有一个 IPv4、三个同一个 /64 的 IPv6
        let net = VirtualNet::new();
        let pubz = net.public();
        let hb = net.add_host("b", &[(pubz, ip("198.51.100.2")), (pubz, ip("2001:db8:2::2"))]);
        let sock = net.bind_with(hb, any_v6(5000), SockOpts::default()).unwrap();
        let roster = FakeRoster::new();
        let idb = roster.add("b", Kind::Node);
        let mut cfg = HostConfig {
            socket: Some(sock as Arc<dyn quinn::AsyncUdpSocket>),
            net_env: Some(net.net_env(hb)),
            timing: Timing { quic_header_wait: secs(10), ..Timing::default() },
            ..HostConfig::default()
        };
        cfg.direct.attempt.responder_ttl = secs(120);
        let host = LinkHost::new(roster.view(), TestClock::new(), cfg).unwrap();
        let b = host.add_node(idb, None).unwrap();
        let h = b.node().host.clone();
        let d = h.direct.clone().unwrap();
        let m_ips = ["198.51.100.66", "2001:db8:66::1", "2001:db8:66::2", "2001:db8:66::3"];
        let hm = net.add_host("m", &m_ips.iter().map(|a| (pubz, ip(a))).collect::<Vec<_>>());
        for (i, a) in m_ips.iter().enumerate() {
            let n = i as u8 + 1;
            let scope = crate::direct::attempt::Scope { local: "b".into(), peer: Fpr([n; 32]), sess: SessId([n; 16]) };
            let addr = SocketAddr::new(ip(a), 6000 + i as u16);
            d.table(|t, _, now, out| t.inject(scope, Role::Responder, [n; 8], [7; 32], addr, now, out));
        }
        // vnet 的端口按机器算：每个地址用自己的端口（和上面登记的一致）
        let ep = |i: usize| {
            let s = net.bind_with(hm, SocketAddr::new(ip(m_ips[i]), 6000 + i as u16), SockOpts::default()).unwrap();
            Arc::new(crate::transport::quic::QuicEp::with_socket(s, &Limits::default()).unwrap())
        };
        let v4 = ep(0);
        let to_v4 = sa("198.51.100.2:5000");
        // 伪造来源（M 收不到回包，代替「别人用 M 的地址发 Initial」）：b 只回 Retry，不计认证前限流、不占名额
        net.set_downlink(hm, LinkCfg::blackholed());
        for _ in 0..3 {
            assert!(v4.connect(to_v4, secs(3)).await.is_err());
        }
        assert_eq!(h.accept_counts(ip(m_ips[0])), (0, 0), "unvalidated initials are not counted");
        // M 自己真的来连（带着 Retry 的令牌重发）：照常 accept，这时才计
        net.set_downlink(hm, LinkCfg::delay(Duration::ZERO));
        let mut c1 = v4.connect(to_v4, secs(3)).await.expect("validated connection accepted");
        assert_eq!(h.accept_counts(ip(m_ips[0])), (1, 1));
        // 读完第 1 条就放回名额（握手不对，这条随后被关）
        Transport::send(c1.0.sink.as_mut(), &c1.0.closer, Bytes::from_static(b"not a handshake")).await.unwrap();
        wait_until("slot back after the first message", secs(1), || h.accept_counts(ip(m_ips[0])).1 == 0).await;
        // 同一个 /64 里两条还没读完第 1 条的连接占满名额，换地址开的第 3 条被 ignore（不计限流）
        let to_v6 = sa("[2001:db8:2::2]:5000");
        let (e1, e2, e3) = (ep(1), ep(2), ep(3));
        let c2 = e1.connect(to_v6, secs(3)).await.expect("first in /64");
        let c3 = e2.connect(to_v6, secs(3)).await.expect("second in /64");
        assert_eq!(h.accept_counts(ip(m_ips[3])), (2, 2));
        assert!(e3.connect(to_v6, secs(3)).await.is_err(), "third before-first-message connection in the /64 ignored");
        assert_eq!(h.accept_counts(ip(m_ips[3])), (2, 2));
        // 路由开头 10 秒没来：断开、放回名额，之后再来的照常
        sleep(secs(10)).await;
        assert_eq!(h.accept_counts(ip(m_ips[3])).1, 0);
        assert_eq!(h.accept_counts(ip(m_ips[0])).1, 0);
        let _c4 = e3.connect(to_v6, secs(3)).await.expect("accepted after the slots are back");
        drop((c1, c2, c3));
    })
    .await
    .unwrap();
}

/// 直连可疑时（这里是睡醒，所有路由标可疑、发探测 PING）主控方发起新尝试，新直连挂上时旧直连已经恢复、还是发送路由。
/// 新直连照常验证，直连之间比 `rtt_idle`，一样快就不换，多出来的那条交给保留集合关掉；之后旧直连真死了
/// （这里两个方向黑洞 60 秒），恢复网络以后照常回到直连。原来拿新直连和旧直连比「没比 Relay 好」，
/// 两次短睡以后判了两次 `worse`、直连 1 小时不再试，900 秒内回不到直连（这套比较后来删了）。
/// 对照：没有前面两次短睡（`old_direct_dies_back_to_direct`）。
#[tokio::test(start_paused = true)]
async fn wake_new_direct_not_judged_against_old() {
    timeout(secs(1500), async {
        let w = lan(Plat::Linux);
        let starts = count_starts(&w.a);
        let f = up(&w, "wake").await;
        let base = starts.load(Ordering::SeqCst);
        let mut second_direct = 0;
        for _ in 0..2 {
            // 睡 10 秒：所有路由标可疑、发探测 PING，PONG 30ms 后回来，旧直连恢复
            w.clocks[0].shift_boot(10_000);
            let (mut seen, t0) = (false, Instant::now());
            while t0.elapsed() < secs(45) {
                seen |= state(&w.a).2 >= 2;
                sleep(ms(20)).await;
            }
            second_direct += seen as usize;
            assert_eq!(state(&w.a).0, Some(RouteKind::Quic), "still on the old direct");
        }
        eprintln!(
            "wake: attempts begun after the wakes: {}, rounds with a second direct attached: {second_direct}",
            starts.load(Ordering::SeqCst) - base
        );
        // 旧直连真死了：两个方向黑洞 60 秒（45 秒判死），换到 Relay；再恢复网络
        let hole = LinkCfg::delay(ONE_WAY).with_blackhole(true);
        w.net.set_uplink(w.vh[0], hole.clone());
        w.net.set_uplink(w.vh[1], hole);
        sleep(secs(60)).await;
        assert_eq!(state(&w.a).2, 0, "old direct route dead");
        w.net.set_uplink(w.vh[0], LinkCfg::delay(ONE_WAY));
        w.net.set_uplink(w.vh[1], LinkCfg::delay(ONE_WAY));
        wait_direct(&w, "wake: back to direct after the old one died", secs(900)).await;
        f.check("wake").await;
    })
    .await
    .unwrap();
}

/// `wake_new_direct_not_judged_against_old` 的对照：同一个网络、同样的黑洞，前面没有两次短睡，
/// 旧直连死了以后照常回到直连。
#[tokio::test(start_paused = true)]
async fn old_direct_dies_back_to_direct() {
    timeout(secs(1500), async {
        let w = lan(Plat::Linux);
        let f = up(&w, "no wake").await;
        sleep(secs(90)).await;
        let hole = LinkCfg::delay(ONE_WAY).with_blackhole(true);
        w.net.set_uplink(w.vh[0], hole.clone());
        w.net.set_uplink(w.vh[1], hole);
        sleep(secs(60)).await;
        assert_eq!(state(&w.a).2, 0, "old direct route dead");
        w.net.set_uplink(w.vh[0], LinkCfg::delay(ONE_WAY));
        w.net.set_uplink(w.vh[1], LinkCfg::delay(ONE_WAY));
        wait_direct(&w, "no wake: back to direct", secs(900)).await;
        f.check("no wake").await;
    })
    .await
    .unwrap();
}

/// 「结束」：会话进了结束中以后，应答方收到的 `cand` 不再交给尝试表。原来
/// `node::direct::tick` 只在第一次看到会话不在 Active 时调一次 `end_session`，可结束中照样交付 CTRL（`Core::deliver`
/// 不看阶段）：`on_cand` → `register` 给这个会话重建了按会话记的状态（`SessState`），以后再没人删；还为结束中的会话登记了
/// 一次尝试（占 `by_pair` 和一个应答方名额、对方的候选进探测地址集合），回复写不出去才以 Unwritten 结束。恶意成员每建一个
/// 会话、让它结束、在收到 END 前发一条 `cand`，就漏一份。这里循环 3 次，每次两边会话都没了以后尝试表里不剩按会话记的状态。
#[tokio::test(start_paused = true)]
async fn cand_in_closing_leaves_no_sess_state() {
    use crate::wire::json::{CandKind, Ctrl};
    timeout(secs(600), async {
        // a 不发起（免得它自己的尝试占 b 的 `cand` 额度），只用测试钩子发 `cand`
        let w = lan_cfg(Plat::Linux, |i, c| {
            if i == 0 {
                c.direct_enabled = false;
            }
        });
        let fa = w.roster.member("a").expect("a").fpr;
        let fb = w.roster.member("b").expect("b").fpr;
        let left = || w.b.node().host.direct.as_ref().unwrap().gate().table().sessions_len();
        let mut seen = Vec::new();
        for i in 0..3u8 {
            let ch = w.a.dial("b", "echo", b"").await.expect("dial echo");
            sleep(secs(1)).await;
            let sess = w.a.snapshot().first().expect("session").id;
            // b 结束会话（发 END、进结束中）；a 还没收到 END（Relay 单程 50ms），马上发一条 `cand`
            assert!(w.b.end_session(&fa, sess));
            sleep(ms(1)).await;
            let cand = Ctrl::cand_json(AttemptId([0xA0 + i; 8]), &[i + 1; 32], &[(CandKind::Host, sa("192.168.1.2:5000"))], None);
            assert!(w.a.send_ctrl(&fb, sess, cand), "a still active when it sends cand");
            drop(ch);
            wait_until("both sessions gone", secs(60), || w.a.snapshot().is_empty() && w.b.snapshot().is_empty()).await;
            // 等 `cand` 额度回来（每 10 秒一个）
            sleep(secs(12)).await;
            seen.push(left());
        }
        assert_eq!(seen, vec![0, 0, 0], "SessState left in b's attempt table after every session ended");
    })
    .await
    .unwrap();
}

/// 同上，`netchg` 那条路：主控方在结束中收到 `netchg`（`Core::on_peer_netchg` 不看
/// 阶段），原来 `tick` → `peer_netchg` → `sess()` 又建了 `SessState`。这条路不用 `cand` 额度，只受建会话的速度限制。
#[tokio::test(start_paused = true)]
async fn netchg_in_closing_leaves_no_sess_state() {
    use crate::wire::json::Ctrl;
    timeout(secs(600), async {
        let w = lan(Plat::Linux);
        let fa = w.roster.member("a").expect("a").fpr;
        let fb = w.roster.member("b").expect("b").fpr;
        let left = || w.a.node().host.direct.as_ref().unwrap().gate().table().sessions_len();
        let mut seen = Vec::new();
        for _ in 0..3 {
            let ch = w.a.dial("b", "echo", b"").await.expect("dial echo");
            sleep(secs(1)).await;
            let sess = w.a.snapshot().first().expect("session").id;
            // a（主控方）结束会话；b 还没收到 END，马上发 `netchg`
            assert!(w.a.end_session(&fb, sess));
            sleep(ms(1)).await;
            assert!(w.b.send_ctrl(&fa, sess, Ctrl::netchg_json()), "b still active when it sends netchg");
            drop(ch);
            wait_until("both sessions gone", secs(60), || w.a.snapshot().is_empty() && w.b.snapshot().is_empty()).await;
            sleep(secs(1)).await;
            seen.push(left());
        }
        assert_eq!(seen, vec![0, 0, 0], "SessState left in a's attempt table after every session ended");
    })
    .await
    .unwrap();
}

/// 上层不 close 就丢掉主控方的
/// `LinkNode`，会话由计时协程的孤儿分支以 `Lost` 结束。孤儿分支不调 `direct::tick`，所以要自己做「结束」：尝试表里这个
/// 会话的 `SessState`（最近 8 个 `a`、退避）收掉，和正常结束的一边（b）一样不剩。
///
/// 修之前：`release_orphaned` 只放预留，a 的表里一直剩 1 份（实测 `a (dropped) = 1, b (ended normally) = 0`）。
#[tokio::test(start_paused = true)]
async fn dropped_node_leaves_no_sess_state() {
    timeout(secs(600), async {
        let mut w = lan(Plat::Linux);
        let f = up(&w, "drop").await;
        let da = w.a.node().host.direct.clone().unwrap();
        let db = w.b.node().host.direct.clone().unwrap();
        let left_a = || da.gate().table().sessions_len();
        let left_b = || db.gate().table().sessions_len();
        assert_eq!(left_a(), 1, "a（主控方）发起过直连，表里记着这个会话");
        let gone = Arc::downgrade(w.a.node());
        // 换一个没人用的节点占住 `w.a` 的位置，把原来那个丢掉（不 close）
        let spare = w._hosts[0].add_node(w.roster.add("a2", Kind::Node), None).unwrap();
        drop(std::mem::replace(&mut w.a, spare));
        wait_until("a 的节点析构了", secs(10), || gone.upgrade().is_none()).await;
        wait_until("两边的会话都没了", secs(60), || w.b.snapshot().is_empty()).await;
        let _ = timeout(secs(30), f.w).await;
        let _ = timeout(secs(30), f.r).await;
        sleep(secs(10)).await;
        assert_eq!(left_b(), 0, "正常结束的一边不剩");
        assert_eq!(left_a(), 0, "丢掉的节点的会话结束时，尝试表里它的状态也收掉了");
    })
    .await
    .unwrap();
}

// ═════════════ 真机场景 2：换网络以后新直连升级不上去 ═════════════

/// 信令开关：`drop` 时这一边发的信令一律不投递（`n:0`），模拟真机场景 2 里换网络时信箱连接半开（`sig_ack` 停滞、
/// Hub 不可用），这一边建不了 Relay。收对方的信令、以 role=r 连 Relay 照常，所以对方建的 Relay 照样挂得上。
struct GateSig {
    inner: Arc<FakeSignaling>,
    drop: Arc<AtomicBool>,
}

#[async_trait::async_trait]
impl Signaling for GateSig {
    fn caps(&self) -> Caps {
        self.inner.caps()
    }
    async fn sig(&self, to: &str, body: Bytes) -> Result<u32, crate::traits::SigError> {
        if self.drop.load(Ordering::SeqCst) {
            return Ok(0);
        }
        self.inner.sig(to, body).await
    }
    fn incoming(&self) -> tokio::sync::mpsc::Receiver<SigIn> {
        self.inner.incoming()
    }
    async fn who(&self) -> Result<crate::traits::Online, crate::traits::SigError> {
        self.inner.who().await
    }
    async fn relay(&self, rid: [u8; 16], role: RelayRole) -> Result<Box<dyn crate::traits::RelayConn>, crate::traits::RelayError> {
        self.inner.relay(rid, role).await
    }
    fn epoch(&self) -> crate::traits::Epoch {
        self.inner.epoch()
    }
    fn refresh(&self) {
        self.inner.refresh()
    }
}

/// 吞吐的收端：读到什么都丢掉，读到 EOF 后关写方向。
fn sink(node: &LinkNode) {
    node.handle("sink", |req: OpenRequest| async move {
        let Ok(mut ch) = req.accept(b"").await else { return };
        let mut buf = vec![0u8; 64 * 1024];
        while let Ok(n) = ch.read(&mut buf).await {
            if n == 0 {
                break;
            }
        }
        let _ = ch.shutdown().await;
    })
    .unwrap();
}

/// `linkprobe` 默认负载的缩小版（真机场景 2 的 probe）：回显每 100ms 一条 32 字节，加上 a→b 约 64 KiB/s 的定速吞吐
/// （每 31ms 写 2 KiB），会话从不空闲：发送路由的在途量一直不是 0，对方的回显也一直在来。返回停下的开关。
async fn busy(node: &LinkNode) -> Arc<AtomicBool> {
    let stop = Arc::new(AtomicBool::new(false));
    let (mut r, mut w) = tokio::io::split(node.dial("b", "echo", b"").await.expect("dial echo"));
    let st = stop.clone();
    tokio::spawn(async move {
        let mut i = 0u32;
        while !st.load(Ordering::SeqCst) {
            if w.write_all(&pattern(32, i)).await.is_err() {
                break;
            }
            i += 1;
            sleep(ms(100)).await;
        }
        let _ = w.shutdown().await;
    });
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while let Ok(n) = r.read(&mut buf).await {
            if n == 0 {
                break;
            }
        }
    });
    let mut ch = node.dial("b", "sink", b"").await.expect("dial sink");
    let st = stop.clone();
    tokio::spawn(async move {
        let chunk = pattern(2048, 7);
        while !st.load(Ordering::SeqCst) {
            if ch.write_all(&chunk).await.is_err() {
                break;
            }
            sleep(ms(31)).await;
        }
        let _ = ch.shutdown().await;
    });
    stop
}

fn snap(n: &LinkNode) -> SessSnapshot {
    n.snapshot().into_iter().next().expect("one session")
}

/// 每条路由一段诊断（种类、`*` 发送路由、`!` 可疑、srtt、rtt_idle，毫秒），给失败信息和 `eprintln` 用。
fn routes_line(s: &SessSnapshot) -> String {
    s.routes
        .iter()
        .map(|r| {
            format!(
                "{:?}{}{} srtt={:?} idle={:?}",
                r.kind,
                if r.send { "*" } else { "" },
                if r.suspect { "!" } else { "" },
                r.srtt.map(|d| d.as_millis()),
                r.rtt_idle.map(|d| d.as_millis())
            )
        })
        .collect::<Vec<_>>()
        .join(" | ")
}

/// 真机场景 2（换网络）的进程内复现。a（主控方，probe）和 b（响应方，serve）在同一个局域网网段，会话一直带载（[`busy`]）、
/// 跑在直连上。a 先收不到（回显卡住），1 秒后也发不出，同时 `gated` 那一边的信箱半开、发不出信令：两边都判直连可疑，
/// 只有另一边建得成 Relay，两边都换到它上面。之后 a 换到另一个网络（手机热点：另一个 NAT 后面，旧直连回不来），
/// 信箱也好了，a 按网络变化重新发起直连，新直连挂上。
///
/// 返回：两边都换到 Relay 上以后 a、b 的快照；新直连挂上以后 a 换上它用了多久（`limit` 内没换上为 `None`）；到那时 a 的快照。
async fn netswitch_busy(gated: usize, limit: Duration) -> (SessSnapshot, SessSnapshot, Option<Duration>, SessSnapshot) {
    let gates = [Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false))];
    let net = VirtualNet::new();
    let home = net.add_nat(net.public(), ip("203.0.113.1"), NatConfig::port_restricted());
    let hotspot = net.add_nat(net.public(), ip("203.0.113.9"), NatConfig::port_restricted());
    let g = gates.clone();
    let ifaces = [vec![(home, ip("192.168.1.2"))], vec![(home, ip("192.168.1.3"))]];
    let w = world_sig(
        Plat::Linux,
        net,
        ifaces,
        |_, _| {},
        move |i, s| Arc::new(GateSig { inner: s, drop: g[i].clone() }) as Arc<dyn Signaling>,
    );
    sink(&w.b);
    let stop = busy(&w.a).await;
    assert_eq!(state(&w.a).0, Some(RouteKind::Relay), "session starts on relay");
    // 一直忙也升得上去：直连验证过就换上
    wait_direct(&w, "busy: upgraded to direct", secs(60)).await;
    sleep(secs(10)).await;
    // 换网络：a 先收不到（回显卡住，b 这期间写出的回显都没送到、也没被确认），1 秒后也发不出；`gated` 那边的信箱同时半开
    w.net.set_downlink(w.vh[0], LinkCfg::blackholed());
    sleep(secs(1)).await;
    w.net.set_uplink(w.vh[0], LinkCfg::blackholed());
    gates[gated].store(true, Ordering::SeqCst);
    wait_until("both on the new relay", secs(60), || state(&w.a).0 == Some(RouteKind::Relay) && state(&w.b).0 == Some(RouteKind::Relay))
        .await;
    // 等 Relay 挂上时连发的 3 个 PING 都回来
    sleep(secs(2)).await;
    let (on_relay_a, on_relay_b) = (snap(&w.a), snap(&w.b));
    // 新网络：旧地址没了，换到另一个 NAT 后面；信箱也好了
    w.net.remove_iface(w.vh[0], ip("192.168.1.2"));
    w.net.add_iface(w.vh[0], hotspot, ip("192.168.9.2"));
    w.net.set_uplink(w.vh[0], LinkCfg::delay(ONE_WAY));
    gates[gated].store(false, Ordering::SeqCst);
    wait_until("new direct attached", secs(300), || snap(&w.a).routes.iter().any(|r| r.kind == RouteKind::Quic && r.live && !r.suspect))
        .await;
    let t0 = Instant::now();
    let mut took = None;
    while t0.elapsed() < limit {
        if state(&w.a).0 == Some(RouteKind::Quic) {
            took = Some(t0.elapsed());
            break;
        }
        sleep(ms(100)).await;
    }
    let end = snap(&w.a);
    stop.store(true, Ordering::SeqCst);
    (on_relay_a, on_relay_b, took, end)
}

/// 对照：换网络时 b 的信箱半开，Relay 是 a（主控方）建的；新直连挂上以后验证过就换上，10 秒内。
#[tokio::test(start_paused = true)]
async fn netswitch_busy_initiator_built_relay_upgrades() {
    timeout(secs(1200), async {
        let (ra, rb, took, end) = netswitch_busy(1, secs(30)).await;
        eprintln!("initiator-built relay: on relay a: {}; b: {}", routes_line(&ra), routes_line(&rb));
        eprintln!("initiator-built relay: new direct -> send route after {took:?}; a: {}", routes_line(&end));
        assert!(ra.routes.iter().any(|r| r.kind == RouteKind::Relay && r.send), "a sends on the relay: {}", routes_line(&ra));
        assert!(took.is_some_and(|t| t <= secs(10)), "a switched to the new direct within 10s: {took:?}, {}", routes_line(&end));
    })
    .await
    .unwrap();
}

/// 真机场景 2 的回归测试：换网络时 a 的信箱半开，Relay 是 b
/// （响应方）建的。b 是路由发起方，挂上就把它当发送路由，密钥确认的 PING 后面紧跟着重写的会话帧（a 没收到的那些回显），
/// a 的第一个 PING 的 PONG 排在这些会话帧后面，不算空载样本；之后这条 Relay 一直带载，a 在它上面一直没有 `rtt_idle`。
/// 原来的「直连没比 Relay 好」要拿这条 Relay 的 `rtt_idle` 比，新直连 90 秒里当不上发送路由（先用「响应方先等 PONG」补过，
/// 后来连同这套比较一起删了）。现在不比 RTT：新直连验证过就换上，10 秒内；a 在这条 Relay 上照旧没有 `rtt_idle`。
#[tokio::test(start_paused = true)]
async fn netswitch_busy_responder_built_relay_upgrades() {
    timeout(secs(1200), async {
        let (ra, rb, took, end) = netswitch_busy(0, secs(90)).await;
        eprintln!("responder-built relay: on relay a: {}; b: {}", routes_line(&ra), routes_line(&rb));
        eprintln!("responder-built relay: new direct -> send route after {took:?}; a: {}", routes_line(&end));
        let relay = ra.routes.iter().find(|r| r.kind == RouteKind::Relay && r.send).expect("a sends on the relay");
        let relay_b = rb.routes.iter().find(|r| r.kind == RouteKind::Relay && r.send).expect("b sends on the relay");
        // 场景 2 的形状：a 这边这条 b 建的 Relay 有 srtt、没有 rtt_idle；b 那边有（它自己的密钥确认 PING）
        assert!(relay.srtt.is_some() && relay.rtt_idle.is_none(), "a: relay has srtt but no idle sample: {}", routes_line(&ra));
        assert!(relay_b.rtt_idle.is_some(), "b: the relay it built has an idle sample: {}", routes_line(&rb));
        assert!(took.is_some_and(|t| t <= secs(10)), "a switched to the new direct within 10s: {took:?}, {}", routes_line(&end));
    })
    .await
    .unwrap();
}

/// 「换下的时刻」/ 已知限制：丢包重、反复可疑的直连，主控方的冷却按次数翻倍（30、60、120、240 秒），这期间留在 Relay。
/// 直连每次换回以后 40 秒就黑洞 UDP（两个方向）到换上 Relay 之后再多 1 秒。每一轮 node 都发起一次新尝试、挂上一条新直连，
/// 冷却是会话级的，新直连也要等（要是冷却按路由算，每轮 5 秒就回到新直连）。
#[tokio::test(start_paused = true)]
async fn flapping_direct_cooldown_not_bypassed_by_new_attempt() {
    timeout(secs(3000), async {
        let w = lan(Plat::Linux);
        let f = up(&w, "flap").await;
        let starts = count_starts(&w.a);
        let hole = LinkCfg::delay(ONE_WAY).with_blackhole(true);
        let mut backs = Vec::new();
        for i in 0..4u32 {
            sleep(secs(40)).await;
            assert_eq!(state(&w.a).0, Some(RouteKind::Quic), "cycle {i}: on direct");
            w.net.set_uplink(w.vh[0], hole.clone());
            w.net.set_uplink(w.vh[1], hole.clone());
            wait_until(&format!("cycle {i}: on relay"), secs(30), || state(&w.a).0 == Some(RouteKind::Relay)).await;
            let t_relay = Instant::now();
            sleep(secs(1)).await;
            w.net.set_uplink(w.vh[0], LinkCfg::delay(ONE_WAY));
            w.net.set_uplink(w.vh[1], LinkCfg::delay(ONE_WAY));
            wait_until(&format!("cycle {i}: back on direct"), secs(1200), || state(&w.a).0 == Some(RouteKind::Quic)).await;
            backs.push(t_relay.elapsed());
        }
        let n = starts.load(Ordering::SeqCst);
        f.check("flap").await;
        for (i, b) in backs.iter().enumerate() {
            let hold = secs(30 << i);
            assert!(
                *b >= hold - secs(1) && *b <= hold + secs(10),
                "cycle {i}: back on direct after {b:?}, cooldown should be {hold:?}; all {backs:?}; attempts {n}"
            );
        }
        assert!(n <= backs.len(), "每一轮最多发起一次尝试：{n}");
    })
    .await
    .unwrap();
}

mod access;
mod direct_dial;
mod roam;

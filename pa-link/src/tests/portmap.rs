//! 端口映射的进程内端到端（`VirtualNet`，假时间）：a 在「对称 NAT + 只会 NAT-PMP 的网关」后面，b 在端口受限的 NAT 后面
//! （已知限制：对称对端口受限打不通）。不开端口映射一直在 Relay 上；开了，网关给的外部地址当 `srflx` 报出去，直连打通。
//! 顺带看映射判断：两边各配两个 STUN 服务器，a（对称 NAT）是「随目的地变」、b 是「不随」。
//! 走完整的生产路径（`LinkHost`、假 Hub 的信令和 Relay），只把端口映射的网络换成 `vnet` 的（`VnetPmNet`）。
//! 另外两个接线：映射候选排在 STUN 的前面；直连的驱动报网络变化时，端口映射当场续一次。

use super::*;
use crate::direct::natcheck::Verdict;
use crate::direct::portmap::{PmStatus, PortmapCfg, Proto};
use crate::direct::rt::DirectCfg;
use crate::direct::srflx::Purpose;
use crate::transport::fault::{ShapeCfg, ShapeCtl, shape};
use crate::vnet::portmap::{FIRST_PORT, FakePmpGateway, VnetPmNet};
use crate::vnet::{FakeStun, LinkCfg, NatConfig, VirtualNet, ZoneId, any_v6, ip, sa};
use crate::wire::json::CandKind;
use std::net::Ipv4Addr;

const STUN1: &str = "198.51.100.200:3478";
const STUN2: &str = "198.51.100.201:3478";

struct World {
    net: VirtualNet,
    _stuns: Vec<FakeStun>,
    gw: FakePmpGateway,
    za: ZoneId,
    hosts: Vec<LinkHost>,
    a: LinkNode,
    b: LinkNode,
}

fn relay_delay() -> WrapFn {
    Arc::new(|k, t| if k == RouteKind::Relay { shape(t, ShapeCtl::new(ShapeCfg { delay: ms(50), ..ShapeCfg::default() })) } else { t })
}

fn world(portmap: bool) -> World {
    world_opts(portmap, true)
}

/// `a_stun = false` 时 a 不配 STUN（只有端口映射的候选能把 a 的外部地址告诉 b）。
fn world_opts(portmap: bool, a_stun: bool) -> World {
    world_full(portmap, a_stun, false)
}

/// `gw_says_b = true`：a 的假网关报的是 b 那边 NAT 的外部 IP（203.0.113.2，映射也开在那个 NAT 上）。只用来让映射候选和 STUN
/// 看到的地址不一样、看得出顺序（同一个 NAT 上的静态映射会让 STUN 也看到它，去重以后分不出先后），这种世界里不测打洞。
fn world_full(portmap: bool, a_stun: bool, gw_says_b: bool) -> World {
    let net = VirtualNet::new();
    let za = net.add_nat(net.public(), ip("203.0.113.1"), NatConfig::symmetric());
    let zb = net.add_nat(net.public(), ip("203.0.113.2"), NatConfig::port_restricted());
    let s1 = net.add_host("stun1", &[(net.public(), ip("198.51.100.200"))]);
    let s2 = net.add_host("stun2", &[(net.public(), ip("198.51.100.201"))]);
    let stuns = vec![FakeStun::spawn(&net, s1, sa(STUN1), None).unwrap(), FakeStun::spawn(&net, s2, sa(STUN2), None).unwrap()];
    let gwh = net.add_host("gw", &[(za, ip("192.168.1.1"))]);
    let gw = FakePmpGateway::spawn(&net, if gw_says_b { zb } else { za }, gwh, sa("192.168.1.1:5351")).unwrap();
    let roster = FakeRoster::new();
    let ids = [roster.add("a", Kind::Node), roster.add("b", Kind::Node)];
    let hub = FakeHub::new();
    let mut hosts = Vec::new();
    let mut nodes = Vec::new();
    for (i, (name, zone, addr)) in [("a", za, "192.168.1.2"), ("b", zb, "192.168.2.2")].into_iter().enumerate() {
        let host = net.add_host(name, &[(zone, ip(addr))]);
        net.set_uplink(host, LinkCfg::delay(ms(15)));
        let sock = net.bind(host, any_v6(5000)).unwrap();
        let stun = if i == 0 && !a_stun { vec![] } else { vec![sa(STUN1), sa(STUN2)] };
        let mut direct = DirectCfg { stun_servers: stun, ..DirectCfg::default() };
        if i == 0 && portmap {
            direct.portmap =
                PortmapCfg { enabled: true, net: Some(VnetPmNet::new(&net, host, Ipv4Addr::new(192, 168, 1, 1))), ..PortmapCfg::default() };
        }
        let cfg = HostConfig {
            socket: Some(sock as Arc<dyn quinn::AsyncUdpSocket>),
            net_env: Some(net.net_env(host)),
            direct,
            wrap: Some(relay_delay()),
            ..HostConfig::default()
        };
        let lh = LinkHost::new(roster.view(), TestClock::new(), cfg).unwrap();
        let n = lh.add_node(ids[i].clone(), Some(hub.client(name) as Arc<dyn Signaling>)).unwrap();
        echo(&n);
        hosts.push(lh);
        nodes.push(n);
    }
    let b = nodes.pop().unwrap();
    let a = nodes.pop().unwrap();
    World { net, _stuns: stuns, gw, za, hosts, a, b }
}

fn send_route(n: &LinkNode) -> Option<RouteKind> {
    n.snapshot().first().and_then(|s| s.send_route)
}

/// 本端（主控方）进行中的尝试个数。
fn attempts(n: &LinkNode) -> usize {
    n.node().host.direct.as_ref().unwrap().gate().table().counts().0
}

#[tokio::test(start_paused = true)]
async fn portmap_e2e_off_stays_on_relay() {
    timeout(secs(600), async {
        let w = world(false);
        let _ch = w.a.dial("b", "echo", b"").await.expect("dial echo");
        // 90 秒里一直在 Relay 上，a 的尝试失败过（第一次 + 30 秒退避以后至少再一次）
        let (mut busy, mut ended) = (false, 0);
        for _ in 0..900 {
            sleep(ms(100)).await;
            assert_eq!((send_route(&w.a), send_route(&w.b)), (Some(RouteKind::Relay), Some(RouteKind::Relay)));
            let now = attempts(&w.a) > 0;
            ended += usize::from(busy && !now);
            busy = now;
        }
        assert!(ended >= 2, "a's attempts failed: {ended}");
        // 映射判断：a 在对称 NAT 后面，两个 STUN 看到的端口不一样；b（端口受限，与目的无关的映射）一样
        let (da, db) = (w.a.direct_snapshot().unwrap(), w.b.direct_snapshot().unwrap());
        assert_eq!(da.nat.v4, Verdict::Varies { ip: false, port: true }, "{da:?}");
        assert_eq!(db.nat.v4, Verdict::Fixed, "{db:?}");
        assert_eq!(da.nat.srflx.len(), 2);
        assert_eq!((da.portmap, db.portmap), (None, None), "默认关");
        assert_eq!(w.gw.counts.maps.load(Ordering::SeqCst) + w.gw.counts.pcp.load(Ordering::SeqCst), 0, "没开就不和网关说话");
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn portmap_e2e_on_goes_direct() {
    timeout(secs(600), async {
        let w = world(true);
        let _ch = w.a.dial("b", "echo", b"").await.expect("dial echo");
        wait_until("direct on both sides", secs(180), || {
            send_route(&w.a) == Some(RouteKind::Quic) && send_route(&w.b) == Some(RouteKind::Quic)
        })
        .await;
        // 网关先被问了 PCP（回「不支持的版本」），再用 NAT-PMP 给了映射，NAT 上开了这条端口映射
        let pm = w.a.direct_snapshot().unwrap().portmap.expect("portmap on");
        assert_eq!(pm.status, PmStatus::Mapped);
        let m = pm.mapping.unwrap();
        assert_eq!(
            (m.proto, m.external, m.internal),
            (Proto::NatPmp, "203.0.113.1:61000".parse().unwrap(), "192.168.1.2:5000".parse().unwrap())
        );
        assert!(w.gw.counts.pcp.load(Ordering::SeqCst) >= 1);
        assert_eq!(w.net.nat_port_maps(w.za), vec![(FIRST_PORT, sa("192.168.1.2:5000"))]);
        // 关节点时删映射
        w.hosts[0].close().await;
        assert_eq!(w.gw.counts.deletes.load(Ordering::SeqCst), 1);
        assert!(w.net.nat_port_maps(w.za).is_empty());
        let pm = w.a.direct_snapshot().unwrap().portmap.unwrap();
        assert_eq!((pm.status, pm.mapping), (PmStatus::Closed, None));
    })
    .await
    .unwrap();
}

/// 只靠映射候选直连：`portmap_e2e_on_goes_direct` 里 `vnet` 的静态映射让 a 往外的包也用 61000，两个 STUN
/// 看到的也是 203.0.113.1:61000，`candidates()` 不报映射照样直连，测不到接线。这里 a 不配 STUN，只有映射候选能让 b 知道
/// 61000：开了端口映射应当直连。
#[tokio::test(start_paused = true)]
async fn portmap_e2e_candidate_alone_goes_direct() {
    timeout(secs(600), async {
        let w = world_opts(true, false);
        let _ch = w.a.dial("b", "echo", b"").await.expect("dial echo");
        wait_until("direct on both sides (portmap candidate only)", secs(180), || {
            send_route(&w.a) == Some(RouteKind::Quic) && send_route(&w.b) == Some(RouteKind::Quic)
        })
        .await;
    })
    .await
    .unwrap();
}

fn mapped(n: &LinkNode) -> bool {
    n.direct_snapshot().and_then(|d| d.portmap).is_some_and(|p| p.status == PmStatus::Mapped)
}

/// 端口映射拿到的外部地址在候选里排在 STUN 查到的前面（截断时先留它）。a 在对称 NAT 后面，两个
/// STUN 服务器看到的端口不一样；映射报的是另一个外部 IP，三个 `srflx` 互不相同。
#[tokio::test(start_paused = true)]
async fn portmap_e2e_candidate_comes_before_stun() {
    timeout(secs(600), async {
        let w = world_full(true, true, true);
        wait_until("mapped", secs(60), || mapped(&w.a)).await;
        let m = w.a.direct_snapshot().unwrap().portmap.unwrap().mapping.unwrap();
        assert_eq!(m.external, "203.0.113.2:61000".parse().unwrap());
        let d = w.a.node().host.direct.clone().expect("direct on");
        let c = d.candidates(Purpose::Own).await;
        let srflx: Vec<SocketAddr> = c.iter().filter(|(k, _)| *k == CandKind::Srflx).map(|(_, a)| *a).collect();
        assert_eq!(srflx.len(), 3, "映射一个 + 两个 STUN 服务器各看到一个：{c:?}");
        assert_eq!(srflx[0], SocketAddr::V4(m.external), "映射排第一：{c:?}");
        assert!(srflx[1..].iter().all(|a| a.ip() == ip("203.0.113.1")), "后面是 STUN 的：{c:?}");
    })
    .await
    .unwrap();
}

/// 直连的驱动报网络变化（这里用睡醒：`Direct::on_wake` 走同一个 `net_change`）时叫端口映射当场续一次，不等
/// 2 分钟的 `refresh_max`（网关的 5 秒轮询只看网关变没变，不续约）。
#[tokio::test(start_paused = true)]
async fn portmap_e2e_net_change_renews_mapping() {
    timeout(secs(600), async {
        let w = world(true);
        wait_until("mapped", secs(60), || mapped(&w.a)).await;
        sleep(secs(20)).await;
        let before = w.gw.counts.maps.load(Ordering::SeqCst);
        assert_eq!(w.a.direct_snapshot().unwrap().portmap.unwrap().renewals, 0, "20 秒里没到点续");
        w.a.node().host.direct.clone().expect("direct on").on_wake();
        wait_until("renewed on net change", secs(3), || w.gw.counts.maps.load(Ordering::SeqCst) > before).await;
        let pm = w.a.direct_snapshot().unwrap().portmap.unwrap();
        assert_eq!((pm.status, pm.renewals), (PmStatus::Mapped, 1));
    })
    .await
    .unwrap();
}

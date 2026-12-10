//! NAT 模拟逐条对 RFC 4787 的定义：映射（§4.1）、过滤（§5）、端口分配（§4.2）、空闲过期和刷新（§4.3）、重新绑定、
//! 换外部地址、回流（RFC 4787 §6 REQ-9）、两层 NAT；另有按目的地换出口（多出口）。

use super::super::*;
use super::ms;
use std::time::Duration;

/// NAT（外部 203.0.113.1）后面一台机器 a（192.168.1.2），套接字端口 5000；公网上两台观察者：
/// s1 = 198.51.100.1（端口 1000、2000 各一个套接字）、s2 = 198.51.100.2（端口 1000）。
struct Rig {
    net: VirtualNet,
    z: ZoneId,
    a: Arc<VSocket>,
    s1: Arc<VSocket>,
    s1b: Arc<VSocket>,
    s2: Arc<VSocket>,
}

const SRV1: &str = "198.51.100.1:1000";
const SRV1B: &str = "198.51.100.1:2000";
const SRV2: &str = "198.51.100.2:1000";

fn rig(cfg: NatConfig) -> Rig {
    let net = VirtualNet::new();
    let w = net.public();
    let z = net.add_nat(w, ip("203.0.113.1"), cfg);
    let ha = net.add_host("a", &[(z, ip("192.168.1.2"))]);
    let h1 = net.add_host("s1", &[(w, ip("198.51.100.1"))]);
    let h2 = net.add_host("s2", &[(w, ip("198.51.100.2"))]);
    let a = net.bind(ha, any_v4(5000)).unwrap();
    let s1 = net.bind(h1, sa(SRV1)).unwrap();
    let s1b = net.bind(h1, sa(SRV1B)).unwrap();
    let s2 = net.bind(h2, sa(SRV2)).unwrap();
    Rig { net, z, a, s1, s1b, s2 }
}

async fn tick() {
    tokio::time::sleep(ms(1)).await;
}

/// a 往 `to` 发一个包，返回观察者看到的来源。
async fn out(r: &Rig, to: &str, obs: &VSocket) -> SocketAddr {
    r.a.send_to(b"o", sa(to)).unwrap();
    tick().await;
    let d = obs.try_recv().expect("观察者应当收到");
    assert_eq!(d.src.ip(), ip("203.0.113.1"), "来源改写成 NAT 的外部地址");
    d.src
}

/// 观察者往 a 的外部端点 `ext` 发一个包，a 收到了没有。
async fn inb(r: &Rig, obs: &VSocket, ext: SocketAddr) -> bool {
    obs.send_to(b"i", ext).unwrap();
    tick().await;
    match r.a.try_recv() {
        Some(d) => {
            assert_eq!(d.src, obs.local_addr(), "往里的包来源不改");
            assert_eq!(d.dst, sa("192.168.1.2:5000"), "目的改回内部端点");
            true
        }
        None => false,
    }
}

#[tokio::test(start_paused = true)]
async fn mapping_behaviours() {
    // RFC 4787 §4.1：同一个内部端点发往（s1:1000、s1:2000、s2:1000），外部端口是否相同
    for (m, same_port_diff_dst_port, same_ip_diff_dst_ip) in [
        (Mapping::EndpointIndependent, true, true),
        (Mapping::AddressDependent, true, false),
        (Mapping::AddressPortDependent, false, false),
    ] {
        let r = rig(NatConfig::new(m, Filtering::EndpointIndependent));
        let e1 = out(&r, SRV1, &r.s1).await;
        let e1b = out(&r, SRV1B, &r.s1b).await;
        let e2 = out(&r, SRV2, &r.s2).await;
        assert_eq!(e1 == e1b, same_port_diff_dst_port, "{m:?}：只换目的端口");
        assert_eq!(e1 == e2, same_ip_diff_dst_ip, "{m:?}：换目的地址");
        // 同一个目的地再发一次：映射不变
        assert_eq!(out(&r, SRV1, &r.s1).await, e1, "{m:?}：同一目的地复用映射");
        let maps = r.net.nat_mappings(r.z);
        let want = match m {
            Mapping::EndpointIndependent => vec![None],
            Mapping::AddressDependent => vec![Some(sa("198.51.100.1:0")), Some(sa("198.51.100.2:0"))],
            Mapping::AddressPortDependent => vec![Some(sa(SRV1)), Some(sa(SRV1B)), Some(sa(SRV2))],
        };
        assert_eq!(maps.iter().map(|x| x.for_dst).collect::<Vec<_>>(), want, "{m:?}");
        assert!(maps.iter().all(|x| x.internal == sa("192.168.1.2:5000")));
        assert_eq!(r.net.nat_stats(r.z).created, want.len() as u64);
    }
}

#[tokio::test(start_paused = true)]
async fn filtering_behaviours() {
    // RFC 4787 §5：a 只往 s1:1000 发过；s1:1000、s1:2000（同地址别的端口）、s2:1000（别的地址）往映射发，谁进得来
    for (f, from_s1b, from_s2) in [
        (Filtering::EndpointIndependent, true, true),
        (Filtering::AddressDependent, true, false),
        (Filtering::AddressPortDependent, false, false),
    ] {
        let r = rig(NatConfig::new(Mapping::EndpointIndependent, f));
        let ext = out(&r, SRV1, &r.s1).await;
        assert!(inb(&r, &r.s1, ext).await, "{f:?}：发往过的端点总能回");
        assert_eq!(inb(&r, &r.s1b, ext).await, from_s1b, "{f:?}：同地址别的端口");
        assert_eq!(inb(&r, &r.s2, ext).await, from_s2, "{f:?}：别的地址");
        let blocked = [from_s1b, from_s2].iter().filter(|x| !**x).count() as u64;
        assert_eq!(r.net.nat_stats(r.z).filtered, blocked);
        assert_eq!(r.net.stats().dropped(DropReason::NatFiltered), blocked);
        // a 往 s2 发过以后，s2 也进得来（按映射记发往过的目的地）
        r.a.send_to(b"o", sa(SRV2)).unwrap();
        tick().await;
        r.s2.drain();
        assert!(inb(&r, &r.s2, ext).await, "{f:?}：发过以后放行");
    }
    // 没有映射的端口：谁发都进不来
    let r = rig(NatConfig::full_cone());
    assert!(!inb(&r, &r.s1, sa("203.0.113.1:20000")).await);
    assert_eq!(r.net.stats().dropped(DropReason::NatNoMapping), 1);
}

#[tokio::test(start_paused = true)]
async fn port_allocation_sequential_random_and_exhaustion() {
    // 顺序分配：从 ports.0 起，不保留内部端口 5000
    let r = rig(NatConfig::symmetric());
    let ports: Vec<u16> =
        [out(&r, SRV1, &r.s1).await, out(&r, SRV1B, &r.s1b).await, out(&r, SRV2, &r.s2).await].iter().map(|a| a.port()).collect();
    assert_eq!(ports, vec![20000, 20001, 20002]);
    // 随机分配：在范围里、不连续，同一个种子结果一样
    let rand_ports = || async {
        let r = rig(NatConfig::symmetric().with_port_alloc(PortAlloc::Random).with_ports(30000, 39999));
        let v: Vec<u16> =
            [out(&r, SRV1, &r.s1).await, out(&r, SRV1B, &r.s1b).await, out(&r, SRV2, &r.s2).await].iter().map(|a| a.port()).collect();
        v
    };
    let p = rand_ports().await;
    assert!(p.iter().all(|x| (30000..=39999).contains(x)), "{p:?}");
    assert!(p.windows(2).any(|w| w[1] != w[0] + 1), "随机分配不应当恰好连续：{p:?}");
    assert_eq!(rand_ports().await, p);
    // 紧区间抽足样本，上下界放宽或收紧都抓得到
    let r = rig(NatConfig::symmetric().with_port_alloc(PortAlloc::Random).with_ports(30000, 30009));
    let mut drawn = Vec::new();
    for _ in 0..20 {
        for (to, obs) in [(SRV1, &r.s1), (SRV1B, &r.s1b), (SRV2, &r.s2)] {
            drawn.push(out(&r, to, obs).await.port());
        }
        r.net.nat_rebind(r.z);
    }
    assert!(drawn.iter().all(|x| (30000..=30009).contains(x)), "越界：{drawn:?}");
    assert_eq!(*drawn.iter().min().unwrap(), 30000, "下界没抽到：{drawn:?}");
    assert_eq!(*drawn.iter().max().unwrap(), 30009, "上界没抽到：{drawn:?}");
    // PortAlloc::Preserve 尽量保留内部端口（5000 不在 20000..=60000 里也照保留），占着就退回从 ports 里顺序分
    {
        let net = VirtualNet::new();
        let w = net.public();
        let z = net.add_nat(w, ip("203.0.113.1"), NatConfig::port_restricted().with_port_alloc(PortAlloc::Preserve));
        let ha = net.add_host("a", &[(z, ip("192.168.1.2"))]);
        let hb = net.add_host("b", &[(z, ip("192.168.1.3"))]);
        let hs = net.add_host("s", &[(w, ip("198.51.100.1"))]);
        let a = net.bind(ha, any_v4(5000)).unwrap();
        let b = net.bind(hb, any_v4(5000)).unwrap();
        let s = net.bind(hs, sa(SRV1)).unwrap();
        a.send_to(b"1", sa(SRV1)).unwrap();
        b.send_to(b"2", sa(SRV1)).unwrap();
        tick().await;
        let seen = s.drain();
        assert_eq!(seen[0].src, sa("203.0.113.1:5000"), "空着就直接保留内部端口 5000");
        assert_eq!(seen[1].src, sa("203.0.113.1:20000"), "5000 已被占着，退回顺序分配");
        tokio::time::sleep(Duration::from_secs(31)).await;
        b.send_to(b"3", sa(SRV1)).unwrap();
        tick().await;
        assert_eq!(s.try_recv().unwrap().src, sa("203.0.113.1:5000"), "旧映射过期后重新保留 5000");
    }
    // 端口用完
    let r = rig(NatConfig::symmetric().with_ports(30000, 30001));
    out(&r, SRV1, &r.s1).await;
    out(&r, SRV1B, &r.s1b).await;
    r.a.send_to(b"o", sa(SRV2)).unwrap();
    tick().await;
    assert_eq!(r.s2.queued(), 0);
    assert_eq!(r.net.stats().dropped(DropReason::NatExhausted), 1);
    // 过期的映射能回收
    tokio::time::sleep(Duration::from_secs(31)).await;
    assert_eq!(out(&r, SRV2, &r.s2).await.port(), 30000);
}

#[tokio::test(start_paused = true)]
async fn idle_expiry_and_refresh() {
    // 默认 30 秒；只有往外的包刷新（RFC 4787 REQ-6 的 outbound refresh）
    let r = rig(NatConfig::port_restricted());
    let t0 = Instant::now();
    let ext = out(&r, SRV1, &r.s1).await;
    tokio::time::sleep_until(t0 + Duration::from_secs(29)).await;
    assert!(inb(&r, &r.s1, ext).await, "29 秒还在");
    tokio::time::sleep_until(t0 + Duration::from_secs(31)).await;
    assert!(!inb(&r, &r.s1, ext).await, "往里的包不刷新：31 秒过期");
    assert_eq!(r.net.nat_stats(r.z).expired, 1);
    assert!(r.net.nat_mappings(r.z).is_empty());
    // 过期以后再往外发：换了端口（对方要重新学）
    let ext2 = out(&r, SRV1, &r.s1).await;
    assert_ne!(ext2, ext);
    // 往外的包刷新：每 20 秒发一次，一直不过期
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_secs(20)).await;
        assert_eq!(out(&r, SRV1, &r.s1).await, ext2);
    }
    // 往里的也刷新（inbound_refresh）
    let r = rig(NatConfig::port_restricted().with_inbound_refresh(true).with_idle_timeout(Duration::from_secs(10)));
    let ext = out(&r, SRV1, &r.s1).await;
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_secs(8)).await;
        assert!(inb(&r, &r.s1, ext).await);
    }
}

#[tokio::test(start_paused = true)]
async fn filter_permission_expires_per_destination() {
    // a 在 t=0 往 SRV1 发，t=20s 往 SRV2 发（此时 SRV1 才 20s，outbound 不清它）；到 t=35s 映射离上次发包才 15s（还活着），
    // 但 SRV1 已经安静了 35s（> 30s），inbound 判过滤时必须单独拒掉 SRV1
    for cfg in [NatConfig::port_restricted(), NatConfig::address_restricted()] {
        let r = rig(cfg.clone());
        let ext = out(&r, SRV1, &r.s1).await;
        tokio::time::sleep(Duration::from_secs(20)).await;
        assert_eq!(out(&r, SRV2, &r.s2).await, ext, "t=20s 往 SRV2 发续命映射（EIM 共用外部端口）");
        tokio::time::sleep(Duration::from_secs(15)).await;
        // t=35s：SRV2 离上次发包 15s，照常进得来；SRV1 离上次发包 35s，即使没再触发 outbound 清理也必须被 check_entry 挡掉
        assert!(inb(&r, &r.s2, ext).await, "{cfg:?}：活跃的 SRV2 照常放行");
        assert!(!inb(&r, &r.s1, ext).await, "{cfg:?}：安静 35 秒的 SRV1 过滤放行应当已过期");
        assert_eq!(r.net.nat_stats(r.z).filtered, 1, "{cfg:?}");
        assert_eq!(r.net.stats().dropped(DropReason::NatFiltered), 1, "{cfg:?}");
        // 再过 25s（t=60s，其间每 20s 往 SRV2 发）后重发 SRV1：恢复放行
        assert_eq!(out(&r, SRV2, &r.s2).await, ext);
        tokio::time::sleep(Duration::from_secs(20)).await;
        assert_eq!(out(&r, SRV2, &r.s2).await, ext);
        assert!(!inb(&r, &r.s1, ext).await, "{cfg:?}：60 秒后仍挡");
        assert_eq!(out(&r, SRV1, &r.s1).await, ext);
        assert!(inb(&r, &r.s1, ext).await, "{cfg:?}：重发后恢复放行");
    }
    // 关掉 filter_expiry 时退回旧行为：跟着映射一起活
    let r = rig(NatConfig::port_restricted().with_filter_expiry(false));
    let ext = out(&r, SRV1, &r.s1).await;
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert_eq!(out(&r, SRV2, &r.s2).await, ext);
    tokio::time::sleep(Duration::from_secs(15)).await;
    assert!(inb(&r, &r.s1, ext).await, "filter_expiry=false 时跟映射一起活");
}

#[tokio::test(start_paused = true)]
async fn stateful_firewall_ipv6() {
    // IPv6 家庭路由器的有状态防火墙（只过滤、不改写地址和端口）
    let net = VirtualNet::new();
    let w = net.public();
    let fw = net.add_firewall(w, NatConfig::firewall(Filtering::AddressPortDependent));
    let ha1 = net.add_host("a1", &[(fw, ip("2001:db8:1::2"))]);
    let ha2 = net.add_host("a2", &[(fw, ip("2001:db8:1::3"))]);
    let hs = net.add_host("s", &[(w, ip("2001:db8::9"))]);
    // 同区域两台机器绑同一个端口 5000：区域内直通，各自有独立的防火墙状态
    let a1 = net.bind(ha1, any_v6(5000)).unwrap();
    let a2 = net.bind(ha2, any_v6(5000)).unwrap();
    let s = net.bind(hs, sa("[2001:db8::9]:1000")).unwrap();
    let s_other = net.bind(hs, sa("[2001:db8::9]:2000")).unwrap();
    a1.send_to(b"lan", sa("[2001:db8:1::3]:5000")).unwrap();
    tick().await;
    assert_eq!(a2.try_recv().unwrap().src, sa("[2001:db8:1::2]:5000"), "同一防火墙区域内直接互通");
    // 公网主动往里发：两边都没往外发过，都被防火墙挡掉（NatFiltered）
    s.send_to(b"in", sa("[2001:db8:1::2]:5000")).unwrap();
    s.send_to(b"in", sa("[2001:db8:1::3]:5000")).unwrap();
    tick().await;
    assert_eq!((a1.queued(), a2.queued()), (0, 0));
    assert_eq!(net.stats().dropped(DropReason::NatFiltered), 2);
    // a1 往 s:1000 发：源地址和端口原样保留；s:1000 能回给 a1，但 s:2000 和往 a2 发的照样被挡
    a1.send_to(b"out", sa("[2001:db8::9]:1000")).unwrap();
    tick().await;
    assert_eq!(s.try_recv().unwrap().src, sa("[2001:db8:1::2]:5000"), "不改写源地址和端口");
    s.send_to(b"ok", sa("[2001:db8:1::2]:5000")).unwrap();
    s_other.send_to(b"bad_port", sa("[2001:db8:1::2]:5000")).unwrap();
    s.send_to(b"to_a2", sa("[2001:db8:1::3]:5000")).unwrap();
    tick().await;
    assert_eq!(a1.drain().len(), 1);
    assert_eq!(a2.queued(), 0, "a1 的出站不放开同端口的 a2");
    assert_eq!(net.nat_stats(fw).filtered, 4);
    assert_eq!(net.nat_mappings(fw).len(), 1);
    // 空闲过期后又被挡
    tokio::time::sleep(Duration::from_secs(31)).await;
    s.send_to(b"expired", sa("[2001:db8:1::2]:5000")).unwrap();
    tick().await;
    assert_eq!(a1.queued(), 0);
    assert_eq!(net.nat_stats(fw).expired, 1);
}

#[tokio::test(start_paused = true)]
async fn hairpin_to_auxiliary_exit_ip_hits_wrong_exit() {
    // 边界锁定：往 nat_add_exit 配的辅助出口地址回流，不管 hairpin 开没开，都先到父区域再进 child_nats，按 NatWrongExit 丢
    for cfg in [NatConfig::full_cone(), NatConfig::full_cone().with_hairpin(true)] {
        let net = VirtualNet::new();
        let w = net.public();
        let z = net.add_nat(w, ip("203.0.113.1"), cfg);
        net.nat_add_exit(z, ip("198.51.100.2"), ip("203.0.113.101"));
        let ha = net.add_host("a", &[(z, ip("192.168.1.2"))]);
        let hb = net.add_host("b", &[(z, ip("192.168.1.3"))]);
        let hs2 = net.add_host("s2", &[(w, ip("198.51.100.2"))]);
        let a = net.bind(ha, any_v4(5000)).unwrap();
        let b = net.bind(hb, any_v4(5000)).unwrap();
        let s2 = net.bind(hs2, sa(SRV2)).unwrap();
        b.send_to(b"o", sa(SRV2)).unwrap();
        tick().await;
        let b_exit = s2.try_recv().unwrap().src;
        assert_eq!(b_exit.ip(), ip("203.0.113.101"));
        a.send_to(b"h", b_exit).unwrap();
        tick().await;
        assert_eq!(b.queued(), 0);
        assert_eq!(net.stats().dropped(DropReason::NoHairpin), 0);
        assert_eq!(net.stats().dropped(DropReason::NatWrongExit), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn forced_rebind_and_external_ip_change() {
    let r = rig(NatConfig::port_restricted());
    let ext = out(&r, SRV1, &r.s1).await;
    r.net.nat_rebind(r.z);
    assert!(!inb(&r, &r.s1, ext).await, "重新绑定以后旧映射没了");
    assert_eq!(r.net.stats().dropped(DropReason::NatNoMapping), 1);
    let ext2 = out(&r, SRV1, &r.s1).await;
    assert_eq!(ext2.ip(), ext.ip());
    assert_ne!(ext2.port(), ext.port(), "新映射不会拿到原来的端口");
    assert_eq!(r.net.nat_stats(r.z).rebinds, 1);
    // 换外部地址（运营商换 IP）：映射全没、新包从新地址出去，往旧地址发的到不了
    r.net.nat_set_external_ip(r.z, ip("203.0.113.9"));
    assert_eq!(r.net.nat_external_ip(r.z), ip("203.0.113.9"));
    r.a.send_to(b"o", sa(SRV1)).unwrap();
    tick().await;
    assert_eq!(r.s1.try_recv().unwrap().src.ip(), ip("203.0.113.9"));
    r.s1.send_to(b"i", ext2).unwrap();
    tick().await;
    assert_eq!(r.a.queued(), 0);
    assert_eq!(r.net.stats().dropped(DropReason::NoRoute), 1);
}

#[tokio::test(start_paused = true)]
async fn per_destination_exit() {
    // 像有的企业网络那样：发往 s2 的走另一个出口 203.0.113.101，端口和主出口一样；每个出口只认自己带出去的流：
    // s2 往主出口发、s1 往 .101 发都丢掉，不过滤（全锥）也一样
    let r = rig(NatConfig::full_cone());
    r.net.nat_add_exit(r.z, ip("198.51.100.2"), ip("203.0.113.101"));
    r.a.send_to(b"o", sa(SRV1)).unwrap();
    r.a.send_to(b"o", sa(SRV2)).unwrap();
    tick().await;
    let e1 = r.s1.try_recv().unwrap().src;
    let e2 = r.s2.try_recv().unwrap().src;
    assert_eq!((e1.ip(), e2.ip()), (ip("203.0.113.1"), ip("203.0.113.101")));
    assert_eq!(e1.port(), e2.port(), "端口原样保留（同一个映射）");
    assert!(inb(&r, &r.s2, e2).await, "s2 从它自己的出口回得来");
    assert!(inb(&r, &r.s1, e1).await);
    assert!(!inb(&r, &r.s1, e2).await, "s1 往 s2 的出口发：丢");
    assert!(!inb(&r, &r.s2, e1).await, "s2 往主出口发：丢");
    assert_eq!(r.net.stats().dropped(DropReason::NatWrongExit), 2);
    assert_eq!(r.net.nat_stats(r.z).wrong_exit, 2);
    assert_eq!(r.net.nat_mappings(r.z).len(), 1);
}

#[tokio::test(start_paused = true)]
async fn hairpin() {
    // 同一个 NAT 后面 a、b，b 先往外发（建了映射 = b 的 srflx）；a 往 b 的外部端点发
    for (cfg, want) in [
        (NatConfig::full_cone(), None),
        (NatConfig::full_cone().with_hairpin(true), Some(true)),
        (NatConfig::port_restricted().with_hairpin(true), Some(false)),
    ] {
        let net = VirtualNet::new();
        let w = net.public();
        let z = net.add_nat(w, ip("203.0.113.1"), cfg.clone());
        let ha = net.add_host("a", &[(z, ip("192.168.1.2"))]);
        let hb = net.add_host("b", &[(z, ip("192.168.1.3"))]);
        let hs = net.add_host("s", &[(w, ip("198.51.100.1"))]);
        let a = net.bind(ha, any_v4(5000)).unwrap();
        let b = net.bind(hb, any_v4(5000)).unwrap();
        let s = net.bind(hs, sa(SRV1)).unwrap();
        a.send_to(b"o", sa(SRV1)).unwrap();
        b.send_to(b"o", sa(SRV1)).unwrap();
        tick().await;
        let seen = s.drain();
        let (a_ext, b_ext) = (seen[0].src, seen[1].src);
        a.send_to(b"h", b_ext).unwrap();
        tick().await;
        match want {
            None => {
                assert_eq!(b.queued(), 0, "{cfg:?}");
                assert_eq!(net.stats().dropped(DropReason::NoHairpin), 1);
            }
            Some(true) => {
                // REQ-9：回流的包来源是 a 的外部端点，不是内部地址
                let d = b.try_recv().unwrap();
                assert_eq!(d.src, a_ext, "{cfg:?}");
                assert_eq!(net.nat_stats(z).hairpinned, 1);
            }
            Some(false) => {
                // 回流照样过过滤：b 没往 a 的外部端点发过，挡掉；b 发过以后放行
                assert_eq!(b.queued(), 0);
                assert_eq!(net.stats().dropped(DropReason::NatFiltered), 1);
                b.send_to(b"h", a_ext).unwrap();
                tick().await;
                assert_eq!(a.try_recv().unwrap().src, b_ext);
                a.send_to(b"h", b_ext).unwrap();
                tick().await;
                assert_eq!(b.try_recv().unwrap().src, a_ext);
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn two_level_nat_and_cgn_hairpin() {
    // 家庭路由器的 NAT（外部地址 100.64.x）挂在运营商 NAT（外部 203.0.113.50）后面
    let net = VirtualNet::new();
    let w = net.public();
    let cgn = net.add_nat(w, ip("203.0.113.50"), NatConfig::port_restricted().with_hairpin(true).with_ports(40000, 50000));
    let home1 = net.add_nat(cgn, ip("100.64.0.2"), NatConfig::port_restricted());
    let home2 = net.add_nat(cgn, ip("100.64.0.3"), NatConfig::port_restricted());
    let ha = net.add_host("a", &[(home1, ip("192.168.1.2"))]);
    let hb = net.add_host("b", &[(home2, ip("192.168.1.2"))]);
    let hs = net.add_host("s", &[(w, ip("198.51.100.1"))]);
    let a = net.bind(ha, any_v4(5000)).unwrap();
    let b = net.bind(hb, any_v4(5000)).unwrap();
    let s = net.bind(hs, sa(SRV1)).unwrap();
    a.send_to(b"o", sa(SRV1)).unwrap();
    b.send_to(b"o", sa(SRV1)).unwrap();
    tick().await;
    let seen = s.drain();
    let (a_ext, b_ext) = (seen[0].src, seen[1].src);
    // 公网看到的是运营商 NAT 的地址；两层各有一个映射
    assert_eq!((a_ext.ip(), b_ext.ip()), (ip("203.0.113.50"), ip("203.0.113.50")));
    assert_eq!(net.nat_mappings(home1)[0].internal, sa("192.168.1.2:5000"));
    assert_eq!(net.nat_mappings(home1)[0].external, sa("100.64.0.2:20000"));
    assert_eq!(net.nat_mappings(cgn).iter().map(|m| m.internal).collect::<Vec<_>>(), vec![sa("100.64.0.2:20000"), sa("100.64.0.3:20000")]);
    // 回包穿过两层回到 a
    s.send_to(b"i", a_ext).unwrap();
    tick().await;
    let d = a.try_recv().unwrap();
    assert_eq!((d.src, d.dst), (sa(SRV1), sa("192.168.1.2:5000")));
    // 两个家在同一个运营商 NAT 后面：靠运营商 NAT 的回流互通（各自先往对方发一次，过两层的过滤）
    a.send_to(b"h", b_ext).unwrap();
    b.send_to(b"h", a_ext).unwrap();
    tick().await;
    a.send_to(b"h2", b_ext).unwrap();
    tick().await;
    assert_eq!(a.try_recv().unwrap().src, b_ext);
    assert_eq!(b.drain().last().unwrap().src, a_ext);
    assert!(net.nat_stats(cgn).hairpinned >= 2);
}

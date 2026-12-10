//! NAT 矩阵。两边各用一个套接字：先向假 STUN 查 `srflx`，再拿对方的候选（host、srflx）手写探测——
//! 每 200ms 向所有已知地址发 `P`；收到 `P` 就从来源回 `R`，并把没见过的来源记成学到的地址（prflx）也开始探测；
//! 收到自己探测过的地址回的 `R` 就算这条路通了。这不是生产的打洞，只用来断言底座的 NAT 行为让每一格
//! 「能不能通、靠哪个地址通、多久通」符合 RFC 4787 的定义。对称对全锥那两格再在打通的映射上跑一次 QUIC。
//!
//! 每台机器上行 15ms，所以一个方向 15ms、往返 30ms。

use super::super::*;
use super::{ms, quic_connect, transfer};
use crate::stun::QueryConfig;
use std::time::Duration;

const STUN: &str = "198.51.100.200:3478";
const PROBE_EVERY: Duration = Duration::from_millis(200);
const PUNCH_FOR: Duration = Duration::from_secs(3);

struct World {
    net: VirtualNet,
    _stun: FakeStun,
}

fn world() -> World {
    let net = VirtualNet::new();
    let h = net.add_host("stun", &[(net.public(), ip("198.51.100.200"))]);
    let stun = FakeStun::spawn(&net, h, sa(STUN), None).unwrap();
    World { net, _stun: stun }
}

struct Peer {
    zone: ZoneId,
    sock: Arc<VSocket>,
    host_cand: SocketAddr,
    srflx: SocketAddr,
}

impl Peer {
    fn cands(&self) -> Vec<SocketAddr> {
        let mut v = vec![self.host_cand];
        if self.srflx != self.host_cand {
            v.push(self.srflx);
        }
        v
    }
}

/// 在区域 `zone` 里放一台机器（地址 `addr`、套接字端口 5000），查好 `srflx`，再设上行延迟。
async fn peer(w: &World, name: &str, zone: ZoneId, addr: &str) -> Peer {
    let h = w.net.add_host(name, &[(zone, ip(addr))]);
    let sock = w.net.bind(h, any_v4(5000)).unwrap();
    let srflx = stun_query(&sock, sa(STUN), QueryConfig::default()).await.mapped.expect("STUN 应当查得到");
    w.net.set_uplink(h, LinkCfg::delay(ms(15)));
    Peer { zone, sock, host_cand: SocketAddr::new(ip(addr), 5000), srflx }
}

#[derive(Debug, Default)]
struct Side {
    /// 通了：对方哪个地址回的 `R`、从开始探测算用了多久。
    ok: Option<(SocketAddr, Duration)>,
    /// 学到的地址（候选里没有、发来 `P` 的来源）。
    learned: Vec<SocketAddr>,
}

async fn side(sock: &VSocket, mut targets: Vec<SocketAddr>) -> Side {
    let t0 = Instant::now();
    let end = t0 + PUNCH_FOR;
    let mut res = Side::default();
    let mut tick = tokio::time::interval(PROBE_EVERY);
    loop {
        // biased：同一时刻都就绪时按固定顺序处理，结果不随 select! 的随机顺序变
        tokio::select! {
            biased;
            _ = tokio::time::sleep_until(end) => return res,
            d = sock.recv() => match d.data.first() {
                Some(b'P') => {
                    let _ = sock.send_to(b"R", d.src);
                    if !targets.contains(&d.src) {
                        targets.push(d.src);
                        res.learned.push(d.src);
                    }
                }
                Some(b'R') if targets.contains(&d.src) && res.ok.is_none() => res.ok = Some((d.src, t0.elapsed())),
                _ => {}
            },
            _ = tick.tick() => for t in &targets {
                let _ = sock.send_to(b"P", *t);
            },
        }
    }
}

/// 两边同时探测（a 拿 b 给的候选，b 拿 a 给的）。
async fn punch(a: &Peer, a_gives: Vec<SocketAddr>, b: &Peer, b_gives: Vec<SocketAddr>) -> (Side, Side) {
    tokio::join!(side(&a.sock, b_gives), side(&b.sock, a_gives))
}

fn assert_ok(s: &Side, via: SocketAddr, within: Duration, what: &str) {
    let (addr, at) = s.ok.unwrap_or_else(|| panic!("{what}：应当打通，{s:?}"));
    assert_eq!(addr, via, "{what}：走的地址");
    assert!(at <= within, "{what}：{at:?} 才通（应当 ≤ {within:?}）");
}

fn assert_fail(s: &Side, what: &str) {
    assert!(s.ok.is_none(), "{what}：不应当打通，{s:?}");
}

/// 第 `n` 边（a = 1、b = 2）：`cfg` 为 `None` 就在公网上（198.51.100.n），否则在 NAT（外部 203.0.113.n）后面的
/// 192.168.n.2。
async fn site(w: &World, n: u8, cfg: Option<NatConfig>) -> Peer {
    let name = if n == 1 { "a" } else { "b" };
    match cfg {
        None => peer(w, name, w.net.public(), &format!("198.51.100.{n}")).await,
        Some(c) => {
            let z = w.net.add_nat(w.net.public(), ip(&format!("203.0.113.{n}")), c);
            peer(w, name, z, &format!("192.168.{n}.2")).await
        }
    }
}

/// 跑一格：a 在 `ca` 后面、b 在 `cb` 后面，互换全部候选（host、srflx）。
async fn cell(ca: Option<NatConfig>, cb: Option<NatConfig>) -> (World, Peer, Peer, Side, Side) {
    let w = world();
    let a = site(&w, 1, ca).await;
    let b = site(&w, 2, cb).await;
    let (ra, rb) = punch(&a, a.cands(), &b, b.cands()).await;
    (w, a, b, ra, rb)
}

#[tokio::test(start_paused = true)]
async fn no_nat_on_either_side() {
    let (_w, a, b, ra, rb) = cell(None, None).await;
    assert_eq!(a.srflx, a.host_cand, "公网上 srflx 就是 host");
    assert_ok(&ra, b.host_cand, ms(30), "a");
    assert_ok(&rb, a.host_cand, ms(30), "b");
}

#[tokio::test(start_paused = true)]
async fn same_lan_uses_host_candidates() {
    // 两边在同一个 NAT 后面的同一个网段：host 候选直接通；srflx 要回流，这个 NAT 不支持
    let w = world();
    let z = w.net.add_nat(w.net.public(), ip("203.0.113.1"), NatConfig::port_restricted());
    let a = peer(&w, "a", z, "192.168.1.2").await;
    let b = peer(&w, "b", z, "192.168.1.3").await;
    let (ra, rb) = punch(&a, a.cands(), &b, b.cands()).await;
    assert_ok(&ra, b.host_cand, ms(30), "a");
    assert_ok(&rb, a.host_cand, ms(30), "b");
    assert!(w.net.stats().dropped(DropReason::NoHairpin) > 0);
}

#[tokio::test(start_paused = true)]
async fn full_cone_both_sides() {
    let (w, a, b, ra, rb) = cell(Some(NatConfig::full_cone()), Some(NatConfig::full_cone())).await;
    assert_ok(&ra, b.srflx, ms(30), "a");
    assert_ok(&rb, a.srflx, ms(30), "b");
    assert!(ra.learned.is_empty() && rb.learned.is_empty());
    assert_eq!(w.net.stats().dropped(DropReason::NatFiltered), 0, "全锥不过滤");
}

#[tokio::test(start_paused = true)]
async fn port_restricted_both_sides() {
    // 同时发：先到的一边被对方的过滤挡掉（对方还没往这边发过），后到的过得去；下一轮两边都通
    let (w, a, b, ra, rb) = cell(Some(NatConfig::port_restricted()), Some(NatConfig::port_restricted())).await;
    assert_ok(&ra, b.srflx, ms(230), "a");
    assert_ok(&rb, a.srflx, ms(230), "b");
    assert!(w.net.stats().dropped(DropReason::NatFiltered) > 0, "头一轮先到的那一边被端口受限挡掉");
    assert!(ra.ok.unwrap().1.max(rb.ok.unwrap().1) >= ms(200), "被挡的那一边要等下一轮");
}

#[tokio::test(start_paused = true)]
async fn address_restricted_both_sides() {
    // 按地址受限同样挡掉头一轮先到的一边（换成全锥时 NatFiltered == 0、30ms 就通）
    let (w, a, b, ra, rb) = cell(Some(NatConfig::address_restricted()), Some(NatConfig::address_restricted())).await;
    assert_ok(&ra, b.srflx, ms(230), "a");
    assert_ok(&rb, a.srflx, ms(230), "b");
    assert!(w.net.stats().dropped(DropReason::NatFiltered) > 0, "头一轮先到的那一边被按地址受限挡掉");
    assert!(ra.ok.unwrap().1.max(rb.ok.unwrap().1) >= ms(200), "被挡的那一边要等下一轮");
}

#[tokio::test(start_paused = true)]
async fn symmetric_initiator_to_full_cone_via_prflx_then_quic() {
    // 对称 NAT 在主控方（QUIC 客户端）一侧：主控方靠应答方从 srflx 回的 R 验证；应答方学到主控方的 prflx 再探测验证
    let (_w, a, b, ra, rb) = cell(Some(NatConfig::symmetric()), Some(NatConfig::full_cone())).await;
    assert_ok(&ra, b.srflx, ms(30), "a（对称）");
    assert_eq!(rb.learned.len(), 1, "{rb:?}");
    let prflx = rb.learned[0];
    assert_eq!(prflx.ip(), a.srflx.ip());
    assert_ne!(prflx, a.srflx, "对称 NAT 往 b 用的是另一个端口，不是查 STUN 时的那个");
    assert_ok(&rb, prflx, ms(230), "b");
    // 在打通的映射上跑 QUIC：a 拨 b 的 srflx
    a.sock.drain();
    b.sock.drain();
    let mut q = quic_connect(a.sock.clone(), b.sock.clone(), b.srflx).await;
    assert_eq!(q.server_conn.remote_address(), prflx, "服务端看到的就是学到的 prflx");
    transfer(&mut q.client, &mut q.server, 8, 4096).await;
    transfer(&mut q.server, &mut q.client, 8, 4096).await;
}

#[tokio::test(start_paused = true)]
async fn full_cone_initiator_to_symmetric_responder_via_prflx_then_quic() {
    // 对称 NAT 在应答方（QUIC 服务端）一侧：主控方从应答方的探测学到 prflx，再探测验证，然后拨这个 prflx
    let (_w, a, b, ra, rb) = cell(Some(NatConfig::full_cone()), Some(NatConfig::symmetric())).await;
    assert_ok(&rb, a.srflx, ms(30), "b（对称）");
    assert_eq!(ra.learned.len(), 1, "{ra:?}");
    let prflx = ra.learned[0];
    assert_ne!(prflx, b.srflx);
    assert_ok(&ra, prflx, ms(230), "a");
    a.sock.drain();
    b.sock.drain();
    let mut q = quic_connect(a.sock.clone(), b.sock.clone(), prflx).await;
    assert_eq!(q.server_conn.remote_address(), a.srflx);
    transfer(&mut q.client, &mut q.server, 8, 4096).await;
    transfer(&mut q.server, &mut q.client, 8, 4096).await;
}

#[tokio::test(start_paused = true)]
async fn symmetric_to_address_restricted() {
    // 按地址过滤只看 IP：对称 NAT 换了端口照样进得来（b 往 a 的 srflx 发过，IP 一样）。头一轮先到的被挡，
    // a 下一轮通；b 要等学到 prflx 以后的下一轮
    let (w, _a, b, ra, rb) = cell(Some(NatConfig::symmetric()), Some(NatConfig::address_restricted())).await;
    assert_ok(&ra, b.srflx, ms(230), "a（对称）");
    assert!(ra.ok.unwrap().1 >= ms(200), "头一轮先到的被按地址受限挡掉");
    assert!(w.net.stats().dropped(DropReason::NatFiltered) > 0);
    assert_eq!(rb.learned.len(), 1, "{rb:?}");
    assert_ok(&rb, rb.learned[0], ms(430), "b");
}

#[tokio::test(start_paused = true)]
async fn symmetric_to_port_restricted_fails() {
    let (w, _a, _b, ra, rb) = cell(Some(NatConfig::symmetric()), Some(NatConfig::port_restricted())).await;
    assert_fail(&ra, "a（对称）");
    assert_fail(&rb, "b（端口受限）");
    assert!(ra.learned.is_empty() && rb.learned.is_empty(), "两边都收不到对方的探测");
    assert!(w.net.stats().dropped(DropReason::NatFiltered) > 0);
}

#[tokio::test(start_paused = true)]
async fn symmetric_to_symmetric_fails() {
    let (_w, _a, _b, ra, rb) = cell(Some(NatConfig::symmetric()), Some(NatConfig::symmetric())).await;
    assert_fail(&ra, "a");
    assert_fail(&rb, "b");
}

#[tokio::test(start_paused = true)]
async fn same_nat_srflx_only_needs_hairpin() {
    // 两端在同一个 NAT 后面、只交换 srflx（比如企业内网不同网段、host 候选互相不通）：要靠回流
    for hairpin in [true, false] {
        let w = world();
        let z = w.net.add_nat(w.net.public(), ip("203.0.113.1"), NatConfig::port_restricted().with_hairpin(hairpin));
        let a = peer(&w, "a", z, "10.1.0.2").await;
        let b = peer(&w, "b", z, "10.2.0.2").await;
        let (ra, rb) = punch(&a, vec![a.srflx], &b, vec![b.srflx]).await;
        if hairpin {
            assert_ok(&ra, b.srflx, ms(230), "a");
            assert_ok(&rb, a.srflx, ms(230), "b");
            assert!(w.net.nat_stats(z).hairpinned > 0);
        } else {
            assert_fail(&ra, "a（不回流）");
            assert_fail(&rb, "b（不回流）");
            assert!(w.net.stats().dropped(DropReason::NoHairpin) > 0);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn two_level_nat() {
    // a 在家庭路由器的 NAT 后面、家庭路由器的 NAT 在运营商 NAT 后面（都是端口受限）；b 在全锥后面
    let w = world();
    let cgn = w.net.add_nat(w.net.public(), ip("203.0.113.50"), NatConfig::port_restricted().with_ports(40000, 50000));
    let home = w.net.add_nat(cgn, ip("100.64.0.2"), NatConfig::port_restricted());
    let a = peer(&w, "a", home, "192.168.1.2").await;
    let b = site(&w, 2, Some(NatConfig::full_cone())).await;
    assert_eq!(a.srflx.ip(), ip("203.0.113.50"), "STUN 看到的是运营商 NAT 的地址");
    let (ra, rb) = punch(&a, a.cands(), &b, b.cands()).await;
    // 两边同时发、谁的包先到 NAT 由事件顺序定：先到的那个被对方的端口受限过滤挡掉，下一轮才通
    assert_ok(&ra, b.srflx, ms(230), "a");
    assert_ok(&rb, a.srflx, ms(230), "b");
    // 同一个运营商 NAT 后面的两个家、只交换 srflx：要运营商 NAT 回流，两边都是端口受限，头一轮先到的一边被挡
    w.net.nat_update(cgn, |c| c.hairpin = true);
    let home2 = w.net.add_nat(cgn, ip("100.64.0.3"), NatConfig::port_restricted());
    let c = peer(&w, "c", home2, "192.168.1.2").await;
    let (ra, rc) = punch(&a, vec![a.srflx], &c, vec![c.srflx]).await;
    assert_ok(&ra, c.srflx, ms(230), "a");
    assert_ok(&rc, a.srflx, ms(230), "c");
    assert!(w.net.stats().dropped(DropReason::NatFiltered) > 0);
    assert!(ra.ok.unwrap().1.max(rc.ok.unwrap().1) >= ms(200));
}

#[tokio::test(start_paused = true)]
async fn ipv6_stateful_firewall_both_sides() {
    // 两边都在 IPv6 家庭路由器的有状态防火墙后面（只过滤、不改写，等于 EIM + APDF）：
    // STUN 看到的还是 host 地址本身，但只有一边探测打不通，必须双向同时探测打开两侧防火墙
    let net = VirtualNet::new();
    let wan = net.public();
    let hs = net.add_host("stun6", &[(wan, ip("2001:db8::200"))]);
    let _stun = FakeStun::spawn(&net, hs, sa("[2001:db8::200]:3478"), None).unwrap();
    let fw1 = net.add_firewall(wan, NatConfig::firewall(Filtering::AddressPortDependent));
    let fw2 = net.add_firewall(wan, NatConfig::firewall(Filtering::AddressPortDependent));
    let ha = net.add_host("a", &[(fw1, ip("2001:db8:1::2"))]);
    let hb = net.add_host("b", &[(fw2, ip("2001:db8:2::2"))]);
    let sa_sock = net.bind(ha, any_v6(5000)).unwrap();
    let sb_sock = net.bind(hb, any_v6(5000)).unwrap();
    let a_host = sa("[2001:db8:1::2]:5000");
    let b_host = sa("[2001:db8:2::2]:5000");
    let a_srflx = stun_query(&sa_sock, sa("[2001:db8::200]:3478"), QueryConfig::default()).await.mapped.unwrap();
    let b_srflx = stun_query(&sb_sock, sa("[2001:db8::200]:3478"), QueryConfig::default()).await.mapped.unwrap();
    assert_eq!((a_srflx, b_srflx), (a_host, b_host), "有状态防火墙不改写地址和端口");
    net.set_uplink(ha, LinkCfg::delay(ms(15)));
    net.set_uplink(hb, LinkCfg::delay(ms(15)));
    // 只有 a 探测、b 不探测：b 的防火墙一直挡，打不通
    let (ra_one, _) = tokio::join!(side(&sa_sock, vec![b_host]), side(&sb_sock, vec![]));
    assert_fail(&ra_one, "只有一边探测过不了对方的 IPv6 有状态防火墙");
    assert!(net.stats().dropped(DropReason::NatFiltered) > 0);
    // 两边同时探测：头一轮先到的被挡，下一轮两边都按 host 候选打通
    let before = net.stats().dropped(DropReason::NatFiltered);
    let (ra, rb) = tokio::join!(side(&sa_sock, vec![b_host]), side(&sb_sock, vec![a_host]));
    assert_ok(&ra, b_host, ms(230), "a（IPv6 防火墙）");
    assert_ok(&rb, a_host, ms(230), "b（IPv6 防火墙）");
    assert!(net.stats().dropped(DropReason::NatFiltered) > before, "头一轮先到的探测被防火墙挡掉");
    assert!(ra.ok.unwrap().1.max(rb.ok.unwrap().1) >= ms(200));
}

#[tokio::test(start_paused = true)]
async fn nat_rebinding_on_either_side() {
    // 应答方（b）一侧的 NAT 重新绑定：旧的 srflx 失效，b 发出来的换了端口，被 a 的端口受限过滤挡掉——拿旧候选打不通，
    // 要重新查 STUN、重新交换候选
    let w = world();
    let a = site(&w, 1, Some(NatConfig::port_restricted())).await;
    let mut b = site(&w, 2, Some(NatConfig::port_restricted())).await;
    let (ra, rb) = punch(&a, a.cands(), &b, b.cands()).await;
    assert!(ra.ok.is_some() && rb.ok.is_some());
    w.net.nat_rebind(b.zone);
    let before = w.net.stats();
    let (ra, rb) = punch(&a, a.cands(), &b, b.cands()).await;
    assert_fail(&ra, "a（旧候选）");
    assert_fail(&rb, "b（旧候选）");
    let after = w.net.stats();
    assert!(after.dropped(DropReason::NatNoMapping) > before.dropped(DropReason::NatNoMapping), "往 b 的旧映射发的被丢");
    assert!(after.dropped(DropReason::NatFiltered) > before.dropped(DropReason::NatFiltered), "b 的新端口被 a 挡掉");
    let old = b.srflx;
    b.srflx = stun_query(&b.sock, sa(STUN), QueryConfig::default()).await.mapped.unwrap();
    assert_eq!(b.srflx.ip(), old.ip());
    assert_ne!(b.srflx.port(), old.port(), "只变了端口");
    let (ra, rb) = punch(&a, a.cands(), &b, b.cands()).await;
    assert_ok(&ra, b.srflx, ms(230), "a（新候选）");
    assert_ok(&rb, a.srflx, ms(230), "b（新候选）");

    // 主控方（a）一侧重新绑定、b 是全锥：a 发出来的换了端口，b 学到新的 prflx，不用重新交换候选也能通
    let w = world();
    let a = site(&w, 1, Some(NatConfig::port_restricted())).await;
    let b = site(&w, 2, Some(NatConfig::full_cone())).await;
    let (ra, _) = punch(&a, a.cands(), &b, b.cands()).await;
    assert!(ra.ok.is_some());
    w.net.nat_rebind(a.zone);
    let (ra, rb) = punch(&a, a.cands(), &b, b.cands()).await;
    assert_ok(&ra, b.srflx, ms(30), "a");
    assert_eq!(rb.learned.len(), 1, "{rb:?}");
    assert_ne!(rb.learned[0], a.srflx);
    assert_ok(&rb, rb.learned[0], ms(230), "b");
}

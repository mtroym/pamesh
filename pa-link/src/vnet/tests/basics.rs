//! 链路条件、套接字（dst_ip / src_ip、GRO / GSO、双栈）、拓扑的基本行为。全部用 tokio 的暂停时钟，时刻是精确的。

use super::super::*;
use crate::traits::NetEnv;
use crate::transport::udp::{Class, DemuxSocket};
use std::future::poll_fn;
use std::io::IoSliceMut;
use std::task::Poll;
use std::time::Duration;

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// 公网上两台机器 A（198.51.100.1）、B（198.51.100.2），各绑一个 IPv4 套接字。
fn two_hosts() -> (VirtualNet, HostId, HostId, Arc<VSocket>, Arc<VSocket>) {
    let net = VirtualNet::new();
    let w = net.public();
    let a = net.add_host("a", &[(w, ip("198.51.100.1"))]);
    let b = net.add_host("b", &[(w, ip("198.51.100.2"))]);
    let sa = net.bind(a, any_v4(1000)).unwrap();
    let sb = net.bind(b, any_v4(2000)).unwrap();
    (net, a, b, sa, sb)
}

/// 调一次 `poll_recv`（不等），返回（RecvMeta，缓冲里的内容）。
async fn poll_once(s: &VSocket, n: usize, buf_len: usize) -> Vec<(RecvMeta, Vec<u8>)> {
    let mut store = vec![vec![0u8; buf_len]; n];
    let mut meta = vec![RecvMeta::default(); n];
    let got = poll_fn(|cx| {
        let mut bufs: Vec<IoSliceMut<'_>> = store.iter_mut().map(|b| IoSliceMut::new(&mut b[..])).collect();
        match quinn::AsyncUdpSocket::poll_recv(s, cx, &mut bufs, &mut meta) {
            Poll::Ready(r) => Poll::Ready(r.unwrap()),
            Poll::Pending => Poll::Ready(0),
        }
    })
    .await;
    (0..got).map(|i| (meta[i], store[i][..meta[i].len].to_vec())).collect()
}

use quinn::udp::{RecvMeta, Transmit};

#[tokio::test(start_paused = true)]
async fn delay_is_exact_under_paused_time() {
    let (net, a, b, sa, sb) = two_hosts();
    net.set_uplink(a, LinkCfg::delay(ms(30)));
    net.set_downlink(b, LinkCfg::delay(ms(20)));
    let t0 = Instant::now();
    sa.send_to(b"hi", sa_("198.51.100.2:2000")).unwrap();
    let d = sb.recv().await;
    assert_eq!(t0.elapsed(), ms(50), "上行 30 + 下行 20");
    assert_eq!(d.src, sa_("198.51.100.1:1000"));
    assert_eq!(d.dst, sa_("198.51.100.2:2000"));
    assert_eq!(&d.data[..], b"hi");
    // 反方向没设延迟
    let t1 = Instant::now();
    sb.send_to(b"yo", d.src).unwrap();
    let _ = sa.recv().await;
    assert_eq!(t1.elapsed(), Duration::ZERO);
    let st = net.stats();
    assert_eq!((st.sent, st.delivered), (2, 2));
}

fn sa_(s: &str) -> SocketAddr {
    sa(s)
}

#[tokio::test(start_paused = true)]
async fn loss_rate_is_about_right_and_deterministic() {
    let run = |seed| async move {
        let net = VirtualNet::with_seed(seed);
        let w = net.public();
        let a = net.add_host("a", &[(w, ip("198.51.100.1"))]);
        let b = net.add_host("b", &[(w, ip("198.51.100.2"))]);
        let sa = net.bind(a, any_v4(1000)).unwrap();
        let sb = net.bind(b, any_v4(2000)).unwrap();
        net.set_uplink(a, LinkCfg::default().with_loss(0.25));
        let mut lost = 0;
        for i in 0..2000u32 {
            if sa.send_to(&i.to_be_bytes(), sa_("198.51.100.2:2000")) == Err(DropReason::Loss) {
                lost += 1;
            }
        }
        tokio::time::sleep(ms(1)).await;
        let got = sb.drain().len();
        assert_eq!(got + lost, 2000);
        assert_eq!(net.stats().dropped(DropReason::Loss), lost as u64);
        got
    };
    let g = run(7).await;
    assert!((1350..=1650).contains(&g), "25% 丢包收到 {g} / 2000");
    assert_eq!(run(7).await, g, "同一个种子结果一样");
}

#[tokio::test(start_paused = true)]
async fn one_way_blackhole_path_rule_and_runtime_change() {
    let (net, a, b, sa, sb) = two_hosts();
    let c = net.add_host("c", &[(net.public(), ip("198.51.100.3"))]);
    let sc = net.bind(c, any_v4(3000)).unwrap();
    let to_b = sa_("198.51.100.2:2000");
    // A 的上行黑洞：A 发的都没了，B → A 照常
    net.set_uplink(a, LinkCfg::blackholed());
    assert_eq!(sa.send_to(b"x", to_b), Err(DropReason::Blackhole));
    sb.send_to(b"y", sa_("198.51.100.1:1000")).unwrap();
    tokio::time::sleep(ms(1)).await;
    assert_eq!(sa.drain().len(), 1);
    assert_eq!(sb.queued(), 0);
    // 运行中恢复
    net.set_uplink(a, LinkCfg::default());
    sa.send_to(b"x", to_b).unwrap();
    tokio::time::sleep(ms(1)).await;
    assert_eq!(sb.drain().len(), 1);
    // 路径规则：只黑洞 A → B，A → C、B → A 都照常
    net.set_path(a, ip("198.51.100.2"), Some(LinkCfg::blackholed()));
    assert_eq!(sa.send_to(b"x", to_b), Err(DropReason::Blackhole));
    sa.send_to(b"x", sa_("198.51.100.3:3000")).unwrap();
    sb.send_to(b"y", sa_("198.51.100.1:1000")).unwrap();
    tokio::time::sleep(ms(1)).await;
    assert_eq!((sb.queued(), sc.drain().len(), sa.drain().len()), (0, 1, 1));
    // 在路上的包碰上下行黑洞照样丢（下行在到达时判）
    net.set_path(a, ip("198.51.100.2"), None);
    net.set_uplink(a, LinkCfg::delay(ms(10)));
    sa.send_to(b"late", to_b).unwrap();
    net.set_downlink(b, LinkCfg::blackholed());
    tokio::time::sleep(ms(20)).await;
    assert_eq!(sb.queued(), 0);
    assert_eq!(net.stats().dropped(DropReason::Blackhole), 3);
}

#[tokio::test(start_paused = true)]
async fn fifo_queues_policer_drops() {
    // 800 kbps = 100 000 字节/秒；972 字节载荷 + 28 = 1000 线上字节，一个 10ms
    let payload = vec![0u8; 972];
    let to_b = sa_("198.51.100.2:2000");
    // 有界 FIFO（按字节，1 万字节）：前 10 个进队列，按 10ms 一个到；后面的丢
    {
        let (net, a, _b, sa, sb) = two_hosts();
        net.set_uplink(a, LinkCfg::default().fifo_bytes(800_000, 10_000));
        let t0 = Instant::now();
        let ok = (0..20).filter(|_| sa.send_to(&payload, to_b).is_ok()).count();
        assert_eq!(ok, 10);
        assert_eq!(net.stats().dropped(DropReason::Queue), 10);
        let mut at = Vec::new();
        for _ in 0..10 {
            sb.recv().await;
            at.push(t0.elapsed());
        }
        assert_eq!(at, (1..=10).map(|k| ms(10 * k)).collect::<Vec<_>>(), "bufferbloat：排队的时间加在延迟上");
    }
    // 有界 FIFO（按时长，45ms）：排队不超过 45ms 的进得去（0、10、20、30、40ms）
    {
        let (net, a, _b, sa, _sb) = two_hosts();
        net.set_uplink(a, LinkCfg::default().fifo_time(800_000, ms(45)));
        assert_eq!((0..20).filter(|_| sa.send_to(&payload, to_b).is_ok()).count(), 5);
    }
    // policer（桶深 5000 字节）：前 5 个马上过、不加延迟，后面的当场丢；过 20ms 补 2000 字节，又能过 2 个
    {
        let (net, a, _b, sa, sb) = two_hosts();
        net.set_uplink(a, LinkCfg::delay(ms(5)).police(800_000, 5000));
        let t0 = Instant::now();
        assert_eq!((0..20).filter(|_| sa.send_to(&payload, to_b).is_ok()).count(), 5);
        assert_eq!(net.stats().dropped(DropReason::Policer), 15);
        for _ in 0..5 {
            sb.recv().await;
        }
        assert_eq!(t0.elapsed(), ms(5), "policer 不排队");
        tokio::time::sleep_until(t0 + ms(20)).await;
        assert_eq!((0..5).filter(|_| sa.send_to(&payload, to_b).is_ok()).count(), 2);
    }
}

#[tokio::test(start_paused = true)]
async fn dst_ip_and_src_ip_on_multihomed_host() {
    let net = VirtualNet::new();
    let w = net.public();
    let a = net.add_host("a", &[(w, ip("198.51.100.1"))]);
    // B 有两个公网地址；默认源地址是第一个
    let b = net.add_host("b", &[(w, ip("198.51.100.2")), (w, ip("198.51.100.3")), (w, ip("2001:db8::b"))]);
    let sa = net.bind(a, any_v4(1000)).unwrap();
    let sb = net.bind(b, any_v6(2000)).unwrap();
    sa.send_to(b"probe", sa_("198.51.100.3:2000")).unwrap();
    tokio::time::sleep(ms(1)).await;
    // quinn 看到的：来源是 IPv4-mapped（双栈套接字），dst_ip 是探测的目的地址，也是 IPv4-mapped（和 Linux、macOS 一样）
    let got = poll_once(&sb, 4, 2048).await;
    assert_eq!(got.len(), 1);
    let (m, data) = &got[0];
    assert_eq!(m.addr, sa_("[::ffff:198.51.100.1]:1000"));
    assert_eq!(m.dst_ip, Some(ip("::ffff:198.51.100.3")));
    assert_eq!(&data[..], b"probe");
    // 回应从目的地址发出去（Transmit::src_ip = dst_ip）：A 看到的来源就是它探测的地址
    let t = Transmit { destination: m.addr, ecn: None, contents: b"resp", segment_size: None, src_ip: m.dst_ip };
    quinn::AsyncUdpSocket::try_send(&*sb, &t).unwrap();
    // 不指定源地址：走「默认路由」的第一个地址，来源对不上探测的目标
    sb.send_to(b"resp2", sa_("[::ffff:198.51.100.1]:1000")).unwrap();
    tokio::time::sleep(ms(1)).await;
    let r = sa.drain();
    assert_eq!(r[0].src, sa_("198.51.100.3:2000"));
    assert_eq!(r[1].src, sa_("198.51.100.2:2000"));
    // 不是这台机器的源地址：发不出去
    assert_eq!(sb.send_from(b"x", sa_("[::ffff:198.51.100.1]:1000"), ip("198.51.100.9")), Err(DropReason::BadSource));
    // IPv6：按目的地址族选源地址
    let a6 = net.add_host("a6", &[(w, ip("2001:db8::a"))]);
    let s6 = net.bind(a6, any_v6(1000)).unwrap();
    sb.send_to(b"v6", sa_("[2001:db8::a]:1000")).unwrap();
    tokio::time::sleep(ms(1)).await;
    let d = s6.recv().await;
    assert_eq!(d.src, sa_("[2001:db8::b]:2000"));
    // IPv4 套接字：dst_ip 就是 IPv4
    let sb4 = net.bind(b, any_v4(2002)).unwrap();
    sa.send_to(b"p", sa_("198.51.100.3:2002")).unwrap();
    tokio::time::sleep(ms(1)).await;
    assert_eq!(poll_once(&sb4, 1, 64).await[0].0.dst_ip, Some(ip("198.51.100.3")));
    // 拿不到目的地址的平台：dst_ip 是 None
    let sb2 = net.bind_with(b, any_v4(2001), SockOpts { dst_ip: false, ..SockOpts::default() }).unwrap();
    sa.send_to(b"p", sa_("198.51.100.3:2001")).unwrap();
    tokio::time::sleep(ms(1)).await;
    assert_eq!(poll_once(&sb2, 1, 64).await[0].0.dst_ip, None);
}

#[tokio::test(start_paused = true)]
async fn dual_stack_family_rules() {
    let net = VirtualNet::new();
    let w = net.public();
    let a = net.add_host("a", &[(w, ip("198.51.100.1")), (w, ip("2001:db8::a"))]);
    let b = net.add_host("b", &[(w, ip("198.51.100.2")), (w, ip("2001:db8::b"))]);
    let v4 = net.bind(a, any_v4(1000)).unwrap();
    let dual = net.bind(a, any_v6(1001)).unwrap();
    let v6only = net.bind_with(a, any_v6(1002), SockOpts { v6only: true, ..SockOpts::default() }).unwrap();
    let rx = net.bind(b, any_v6(2000)).unwrap();
    // IPv4 套接字发不了 IPv6；只收 IPv6 的套接字发不了 IPv4
    assert_eq!(v4.send_to(b"x", sa_("[2001:db8::b]:2000")), Err(DropReason::Family));
    assert_eq!(v6only.send_to(b"x", sa_("198.51.100.2:2000")), Err(DropReason::Family));
    // 双栈套接字往 IPv4-mapped 地址发（quinn 的 ensure_ipv6）：按 IPv4 走
    dual.send_to(b"m", sa_("[::ffff:198.51.100.2]:2000")).unwrap();
    v6only.send_to(b"6", sa_("[2001:db8::b]:2000")).unwrap();
    tokio::time::sleep(ms(1)).await;
    let r = rx.drain();
    assert_eq!(r.iter().map(|d| d.src).collect::<Vec<_>>(), vec![sa_("198.51.100.1:1001"), sa_("[2001:db8::a]:1002")]);
    // 只收 IPv6 的套接字收不到 IPv4
    rx.send_to(b"back", sa_("[::ffff:198.51.100.1]:1002")).unwrap();
    tokio::time::sleep(ms(1)).await;
    assert_eq!(v6only.queued(), 0);
    assert_eq!(net.stats().dropped(DropReason::NoSocket), 1);
    // 双栈套接字往不带 mapped 的 IPv4 地址发：默认按 macOS（`sendto` 报 EINVAL，quinn-udp 吞掉）丢掉，`try_send` 照样 Ok
    let to_b = sa_("198.51.100.2:2000");
    assert_eq!(dual.send_to(b"x", to_b), Err(DropReason::Family));
    let t = Transmit { destination: to_b, ecn: None, contents: b"x", segment_size: None, src_ip: None };
    quinn::AsyncUdpSocket::try_send(&*dual, &t).unwrap();
    // 关掉 v4_mapped_only 是 Linux 的行为：照发
    let lax = net.bind_with(a, any_v6(1003), SockOpts { v4_mapped_only: false, ..SockOpts::default() }).unwrap();
    lax.send_to(b"l", to_b).unwrap();
    tokio::time::sleep(ms(1)).await;
    assert_eq!(rx.drain().iter().map(|d| d.src).collect::<Vec<_>>(), vec![sa_("198.51.100.1:1003")]);
    assert_eq!(net.stats().dropped(DropReason::Family), 4, "前面两个加这里两个");
}

#[tokio::test(start_paused = true)]
async fn v4_src_ip_honored_or_ignored() {
    // 多宿主的 B 在 198.51.100.3 收到探测，用 `Transmit::src_ip = dst_ip` 回：默认（Linux）从 .3 发出去；开了
    // v4_src_ip_ignored（macOS 上的 quinn-udp）不认，从默认路由的第一个地址 .2 发出去。IPv6 的 src_ip 两种都认
    let net = VirtualNet::new();
    let w = net.public();
    let a = net.add_host("a", &[(w, ip("198.51.100.1")), (w, ip("2001:db8::a"))]);
    let b = net.add_host("b", &[(w, ip("198.51.100.2")), (w, ip("198.51.100.3")), (w, ip("2001:db8::b1")), (w, ip("2001:db8::b2"))]);
    let sa = net.bind(a, any_v6(1000)).unwrap();
    for (port, ignored, from4) in [(2000, false, "198.51.100.3"), (2001, true, "198.51.100.2")] {
        let sb = net.bind_with(b, any_v6(port), SockOpts { v4_src_ip_ignored: ignored, ..SockOpts::default() }).unwrap();
        sa.send_to(b"probe", SocketAddr::new(ip("::ffff:198.51.100.3"), port)).unwrap();
        tokio::time::sleep(ms(1)).await;
        let m = poll_once(&sb, 1, 64).await[0].0;
        let t = Transmit { destination: m.addr, ecn: None, contents: b"resp", segment_size: None, src_ip: m.dst_ip };
        quinn::AsyncUdpSocket::try_send(&*sb, &t).unwrap();
        let t6 = Transmit {
            destination: sa_("[2001:db8::a]:1000"),
            ecn: None,
            contents: b"v6",
            segment_size: None,
            src_ip: Some(ip("2001:db8::b2")),
        };
        quinn::AsyncUdpSocket::try_send(&*sb, &t6).unwrap();
        tokio::time::sleep(ms(1)).await;
        let got: Vec<_> = sa.drain().iter().map(|d| d.src).collect();
        assert_eq!(got, vec![SocketAddr::new(ip(from4), port), SocketAddr::new(ip("2001:db8::b2"), port)], "v4_src_ip_ignored = {ignored}");
    }
}

#[tokio::test(start_paused = true)]
async fn gro_coalesces_like_linux_and_demux_splits_it() {
    let net = VirtualNet::new();
    let w = net.public();
    let a = net.add_host("a", &[(w, ip("198.51.100.1"))]);
    let c = net.add_host("c", &[(w, ip("198.51.100.3"))]);
    let b = net.add_host("b", &[(w, ip("198.51.100.2"))]);
    let sa = net.bind(a, any_v4(1000)).unwrap();
    let sc = net.bind(c, any_v4(3000)).unwrap();
    let sb = net.bind_with(b, any_v4(2000), SockOpts { gro_segments: 4, ..SockOpts::default() }).unwrap();
    let to = sa_("198.51.100.2:2000");
    let p = |b: u8, n| vec![b; n];
    // 队列：A100 A100 C100 A100 A100 A100 A40
    sa.send_to(&p(1, 100), to).unwrap();
    sa.send_to(&p(2, 100), to).unwrap();
    sc.send_to(&p(3, 100), to).unwrap();
    sa.send_to(&p(4, 100), to).unwrap();
    sa.send_to(&p(5, 100), to).unwrap();
    sa.send_to(&p(6, 100), to).unwrap();
    sa.send_to(&p(7, 40), to).unwrap();
    tokio::time::sleep(ms(1)).await;
    let got = poll_once(&sb, 8, 4096).await;
    let shape: Vec<_> = got.iter().map(|(m, _)| (m.addr.port(), m.len, m.stride)).collect();
    // 来源变了就断开；同一来源最多 4 段，最后一段可以更短（短的只能在最后）
    assert_eq!(shape, vec![(1000, 200, 100), (3000, 100, 100), (1000, 340, 100)]);
    assert_eq!(&got[2].1[..100], &p(4, 100)[..]);
    assert_eq!(&got[2].1[300..], &p(7, 40)[..]);
    assert_eq!(sb.stats().gro_batches.load(std::sync::atomic::Ordering::Relaxed), 2);
    // 短的一段后面不再拼：A40 A100 → 两个 RecvMeta
    sa.send_to(&p(8, 40), to).unwrap();
    sa.send_to(&p(9, 100), to).unwrap();
    tokio::time::sleep(ms(1)).await;
    let got = poll_once(&sb, 8, 4096).await;
    assert_eq!(got.iter().map(|(m, _)| (m.len, m.stride)).collect::<Vec<_>>(), vec![(40, 40), (100, 100)]);
    // 短的一段只能是最后一段：A100 A40 A100（gro_segments=4）→ (140, 100) 后立即断开，后面那段单独一个 (100, 100)
    sa.send_to(&p(10, 100), to).unwrap();
    sa.send_to(&p(11, 40), to).unwrap();
    sa.send_to(&p(12, 100), to).unwrap();
    tokio::time::sleep(ms(1)).await;
    let got = poll_once(&sb, 8, 4096).await;
    assert_eq!(got.iter().map(|(m, _)| (m.len, m.stride)).collect::<Vec<_>>(), vec![(140, 100), (100, 100)]);
    assert_eq!(&got[0].1[..100], &p(10, 100)[..]);
    assert_eq!(&got[0].1[100..], &p(11, 40)[..]);
    assert_eq!(&got[1].1[..], &p(12, 100)[..]);

    // 套上分流包装层：一个 GRO 的 RecvMeta 里夹着 STUN（最后一段、更短），分出去，QUIC 的段留下
    let (demux, mut side) = DemuxSocket::new(sb.clone(), 16, 16, None);
    let quic = |b: u8| {
        let mut v = vec![b; 100];
        v[0] = 0x41;
        v
    };
    sa.send_to(&quic(1), to).unwrap();
    sa.send_to(&quic(2), to).unwrap();
    sa.send_to(&crate::stun::binding_request(&[7; 12]), to).unwrap();
    tokio::time::sleep(ms(1)).await;
    let mut store = vec![vec![0u8; 4096]; 4];
    let mut meta = vec![RecvMeta::default(); 4];
    let n = poll_fn(|cx| {
        let mut bufs: Vec<IoSliceMut<'_>> = store.iter_mut().map(|b| IoSliceMut::new(&mut b[..])).collect();
        quinn::AsyncUdpSocket::poll_recv(&*demux, cx, &mut bufs, &mut meta)
    })
    .await
    .unwrap();
    assert_eq!(n, 1);
    assert_eq!((meta[0].len, meta[0].stride), (200, 100), "STUN 那段挪走了");
    let s = side.stun.try_recv().unwrap();
    assert_eq!(s.class, Class::Stun);
    assert_eq!(s.from, sa_("198.51.100.1:1000"));
}

#[tokio::test(start_paused = true)]
async fn gso_transmit_is_split_into_datagrams() {
    let (_net, _a, _b, sa, sb) = two_hosts();
    let data: Vec<u8> = (0..250u8).collect();
    let t = Transmit { destination: sa_("198.51.100.2:2000"), ecn: None, contents: &data, segment_size: Some(100), src_ip: None };
    quinn::AsyncUdpSocket::try_send(&*sa, &t).unwrap();
    tokio::time::sleep(ms(1)).await;
    let r = sb.drain();
    assert_eq!(r.iter().map(|d| d.data.len()).collect::<Vec<_>>(), vec![100, 100, 50]);
    assert_eq!(&r[2].data[..], &data[200..]);
    assert_eq!(sa.stats().gso_sends.load(std::sync::atomic::Ordering::Relaxed), 1);
}

#[tokio::test(start_paused = true)]
async fn mtu_and_receive_buffer() {
    let net = VirtualNet::new();
    let w = net.public();
    let a = net.add_host("a", &[(w, ip("198.51.100.1")), (w, ip("2001:db8::a"))]);
    let b = net.add_host("b", &[(w, ip("198.51.100.2")), (w, ip("2001:db8::b"))]);
    let sa = net.bind(a, any_v6(1000)).unwrap();
    let sb = net.bind_with(b, any_v6(2000), SockOpts { rcvbuf: 1000, ..SockOpts::default() }).unwrap();
    // MTU 1500：IPv4 载荷最多 1472，IPv6 最多 1452
    assert!(sa.send_to(&[0; 1472], sa_("[::ffff:198.51.100.2]:2000")).is_ok());
    assert_eq!(sa.send_to(&[0; 1473], sa_("[::ffff:198.51.100.2]:2000")), Err(DropReason::Mtu));
    assert_eq!(sa.send_to(&[0; 1453], sa_("[2001:db8::b]:2000")), Err(DropReason::Mtu));
    tokio::time::sleep(ms(1)).await;
    assert_eq!(net.stats().dropped(DropReason::RcvBuf), 1, "1472 字节比接收缓冲（1000）大");
    for _ in 0..3 {
        sa.send_to(&[0; 400], sa_("[2001:db8::b]:2000")).unwrap();
    }
    tokio::time::sleep(ms(1)).await;
    assert_eq!(sb.drain().len(), 2);
    assert_eq!(net.stats().dropped(DropReason::RcvBuf), 2);
}

#[tokio::test(start_paused = true)]
async fn overlapping_private_addresses_are_isolated() {
    let net = VirtualNet::new();
    let w = net.public();
    let za = net.add_nat(w, ip("203.0.113.1"), NatConfig::full_cone());
    let zb = net.add_nat(w, ip("203.0.113.2"), NatConfig::full_cone());
    let a = net.add_host("a", &[(za, ip("192.168.1.2"))]);
    let b = net.add_host("b", &[(zb, ip("192.168.1.2"))]);
    let sa = net.bind(a, any_v4(5000)).unwrap();
    let sb = net.bind(b, any_v4(5000)).unwrap();
    // A 发往「对方的」私网地址：落在 A 自己的局域网里（到了 A 自己），B 收不到
    sa.send_to(b"x", sa_("192.168.1.2:5000")).unwrap();
    // 别的私网地址：出不了 NAT
    sa.send_to(b"x", sa_("192.168.2.9:5000")).unwrap();
    tokio::time::sleep(ms(1)).await;
    assert_eq!(sa.drain().len(), 1);
    assert_eq!(sb.queued(), 0);
    assert_eq!(net.stats().dropped(DropReason::NoRoute), 1);
}

#[tokio::test(start_paused = true)]
async fn interface_changes_and_net_env() {
    let net = VirtualNet::new();
    let w = net.public();
    let wifi1 = net.add_nat(w, ip("203.0.113.1"), NatConfig::full_cone());
    let wifi2 = net.add_nat(w, ip("203.0.113.2"), NatConfig::full_cone());
    let a = net.add_host("a", &[(wifi1, ip("192.168.1.5")), (w, ip("2001:db8::5"))]);
    let s = net.add_host("s", &[(w, ip("198.51.100.9"))]);
    let sa = net.bind(a, any_v6(0)).unwrap();
    assert!(sa.local_addr().port() >= 40000);
    let ss = net.bind(s, any_v4(9)).unwrap();
    let env = net.net_env(a);
    let mut rx = env.changed();
    let addrs = env.addrs().unwrap();
    assert_eq!(
        addrs.iter().map(|x| (x.ifname.as_str(), x.ip)).collect::<Vec<_>>(),
        vec![("eth0", ip("192.168.1.5")), ("eth1", ip("2001:db8::5"))]
    );
    assert!(addrs[1].v6.is_some() && addrs[0].v6.is_none());
    sa.send_to(b"1", sa_("[::ffff:198.51.100.9]:9")).unwrap();
    // 换热点：Wi-Fi 的地址换了、NAT 也换了；绑通配地址的套接字照常用新地址
    net.remove_iface(a, ip("192.168.1.5"));
    net.add_iface(a, wifi2, ip("192.168.7.5"));
    assert!(rx.has_changed().unwrap());
    assert_eq!(*rx.borrow_and_update(), 4, "加两个网卡地址、减一个、加一个，各算一次");
    assert_eq!(net.host_ips(a), vec![ip("2001:db8::5"), ip("192.168.7.5")]);
    sa.send_to(b"2", sa_("[::ffff:198.51.100.9]:9")).unwrap();
    tokio::time::sleep(ms(1)).await;
    let r = ss.drain();
    assert_eq!(r[0].src.ip(), ip("203.0.113.1"));
    assert_eq!(r[1].src.ip(), ip("203.0.113.2"));
    // 绑在被拿掉的地址上的套接字：发不出去
    let sb = net.bind(a, sa_("192.168.7.5:7000")).unwrap();
    net.remove_iface(a, ip("192.168.7.5"));
    assert_eq!(sb.send_to(b"x", sa_("198.51.100.9:9")), Err(DropReason::BadSource));
}

#[tokio::test(start_paused = true)]
async fn bind_rules() {
    let net = VirtualNet::new();
    let a = net.add_host("a", &[(net.public(), ip("198.51.100.1"))]);
    assert_eq!(net.bind(a, sa_("198.51.100.2:1")).unwrap_err().kind(), std::io::ErrorKind::AddrNotAvailable);
    let s = net.bind(a, any_v4(1000)).unwrap();
    assert_eq!(net.bind(a, sa_("198.51.100.1:1000")).unwrap_err().kind(), std::io::ErrorKind::AddrInUse);
    assert_eq!(quinn::AsyncUdpSocket::local_addr(&*s).unwrap(), sa_("0.0.0.0:1000"));
    drop(s);
    assert!(net.bind(a, sa_("198.51.100.1:1000")).is_ok(), "丢掉以后端口空出来");
}

#[test]
#[should_panic(expected = "假地址段")]
fn rejects_non_test_addresses() {
    let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
    rt.block_on(async {
        let net = VirtualNet::new();
        net.add_host("x", &[(net.public(), ip("127.0.0.1"))]);
    });
}

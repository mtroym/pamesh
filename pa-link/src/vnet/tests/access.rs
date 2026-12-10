//! 接入链路：同一台机器的 UDP 和经 Hub 的 Relay 共用一个速率、一个队列；FIFO 满了 UDP 尾丢、Relay 等；policer
//! 不够 UDP 丢、Relay 等令牌；没开的时候 Relay 只加 Hub 的延迟。全部在暂停时钟上，时刻按线上字节精确算。

use super::super::access::relay_segments;
use super::*;
use crate::transport::pipe;
use crate::types::RouteKind;

/// 公网上两台机器 a、b，各绑一个 IPv4 套接字；a 和 b 之间另有一条管道当进程内 Relay（a 写、b 读），a 那头按 a 的接入链路包上
/// 出方向、Hub 延迟 30ms。
fn setup() -> (VirtualNet, HostId, Arc<VSocket>, Arc<VSocket>, Transport, Transport) {
    let net = VirtualNet::new();
    let w = net.public();
    let a = net.add_host("a", &[(w, ip("198.51.100.1"))]);
    let b = net.add_host("b", &[(w, ip("198.51.100.2"))]);
    let sa = net.bind(a, any_v4(1000)).unwrap();
    let sb = net.bind(b, any_v4(2000)).unwrap();
    let (ra, rb) = pipe::pair();
    let ra = relay_wrap(net.clone(), a, ms(30))(RouteKind::Relay, ra);
    (net, a, sa, sb, ra, rb)
}

fn wire_time(bytes: usize, bps: u64) -> Duration {
    Duration::from_nanos((bytes as u128 * 8 * 1_000_000_000 / bps as u128) as u64)
}

fn near(got: Duration, want: Duration, what: &str) {
    let d = got.abs_diff(want);
    assert!(d <= ms(2), "{what}: {got:?}，应约为 {want:?}");
}

#[test]
fn relay_segments_follow_tls_ws_tcp_framing() {
    // 100 字节：WebSocket 头 6（掩码 4）、一个 TLS 记录 22、一段 TCP 头 52
    assert_eq!(relay_segments(100), vec![180]);
    // 4000 字节：WebSocket 8、TLS 22，流 4030 字节 = 两个满段加 1134
    assert_eq!(relay_segments(4000), vec![1500, 1500, 1186]);
    // 刚过一个 TLS 记录：两个记录
    let s = relay_segments(16 * 1024 + 1);
    assert_eq!(s.iter().map(|w| w - 52).sum::<usize>(), 16 * 1024 + 1 + 8 + 2 * 22);
}

/// 没开接入链路：Relay 只加 Hub 的延迟，UDP 照旧。
#[tokio::test(start_paused = true)]
async fn access_off_relay_is_just_hub_delay() {
    let (net, a, sa, sb, mut ra, mut rb) = setup();
    let t0 = Instant::now();
    ra.sink.send(bytes::Bytes::from(vec![1u8; 4000])).await.unwrap();
    sa.send_to(b"x", sa_v4("198.51.100.2:2000")).unwrap();
    let _ = sb.recv().await;
    assert_eq!(t0.elapsed(), Duration::ZERO);
    assert_eq!(rb.stream.recv().await.unwrap().len(), 4000);
    assert_eq!(t0.elapsed(), ms(30));
    assert_eq!(net.access_stats(a), AccessStats::default());
}

/// FIFO（80 kbps、上限 20 000 字节）：Relay 先排进去的 3 条消息（12 558 字节）在前，紧接着的 UDP 包排在它们后面；
/// Relay 一下子写 10 条（超过上限）时不丢、按速率排着出去，队列一直差不多是满的（空出来的不到一段），这时一下子来的
/// 10 个 1000 字节的 UDP 包最多进去一个，其余尾丢。
#[tokio::test(start_paused = true)]
async fn access_fifo_shared_by_udp_and_relay() {
    let (net, a, sa, sb, mut ra, mut rb) = setup();
    let bps = 80_000;
    net.set_access(a, Some(LinkCfg::default().fifo_bytes(bps, 20_000)));
    let msg = |i: u8| bytes::Bytes::from(vec![i; 4000]);
    let per_msg: usize = relay_segments(4000).iter().sum();
    assert_eq!(per_msg, 4186);
    let t0 = Instant::now();
    for i in 0..3 {
        ra.sink.send(msg(i)).await.unwrap();
    }
    // 让 Relay 的节拍任务把这 3 条排进接入链路
    tokio::time::sleep(ms(1)).await;
    let backlog = net.access_backlog(a);
    near(backlog + ms(1), wire_time(3 * per_msg, bps), "3 条 Relay 消息排的队");
    let t_udp = Instant::now();
    sa.send_to(&[0u8; 100], sa_v4("198.51.100.2:2000")).unwrap();
    let _ = sb.recv().await;
    near(t_udp.elapsed(), backlog + wire_time(128, bps), "UDP 排在 Relay 后面");
    for i in 0..3 {
        assert_eq!(rb.stream.recv().await.unwrap(), msg(i));
    }
    near(t0.elapsed(), wire_time(3 * per_msg, bps) + ms(30), "第 3 条 Relay 消息到对面");
    // 一下子 10 条：Relay 不丢、等；队列满着，UDP 尾丢
    tokio::time::sleep(ms(1000)).await;
    let t1 = Instant::now();
    let w = tokio::spawn(async move {
        for i in 10..20 {
            ra.sink.send(msg(i)).await.unwrap();
        }
        ra
    });
    tokio::time::sleep(ms(500)).await;
    assert!(net.access_backlog(a) >= wire_time(20_000 - 1500, bps), "队列满着：{:?}", net.access_backlog(a));
    for _ in 0..10 {
        let _ = sa.send_to(&[0u8; 1000], sa_v4("198.51.100.2:2000"));
    }
    for i in 10..20 {
        assert_eq!(rb.stream.recv().await.unwrap(), msg(i));
    }
    let st = net.access_stats(a);
    assert!(st.udp_dropped >= 9 && st.udp_packets + st.udp_dropped == 11, "{st:?}");
    // 进去了的那个 UDP 包也占了带宽
    let udp_in = (st.udp_bytes - 128) as usize;
    near(t1.elapsed(), wire_time(10 * per_msg + udp_in, bps) + ms(30), "10 条 Relay 消息按速率排完");
    let _ra = w.await.unwrap();
    assert_eq!(st.relay_segments, 13 * 3, "{st:?}");
    assert_eq!(st.relay_bytes, 13 * per_msg as u64, "{st:?}");
    assert_eq!(net.stats().dropped(DropReason::Queue), st.udp_dropped);
}

/// policer（80 kbps、桶 3000 字节）：Relay 等令牌（不丢），令牌一直被它用到不剩一段，一下子来的 10 个 1000 字节的 UDP 包
/// 最多过去一个。
#[tokio::test(start_paused = true)]
async fn access_policer_relay_waits_udp_dropped() {
    let (net, a, sa, _sb, mut ra, mut rb) = setup();
    let bps = 80_000;
    net.set_access(a, Some(LinkCfg::default().police(bps, 3000)));
    let per_msg: usize = relay_segments(4000).iter().sum();
    let t0 = Instant::now();
    let w = tokio::spawn(async move {
        for i in 0..5u8 {
            ra.sink.send(bytes::Bytes::from(vec![i; 4000])).await.unwrap();
        }
        ra
    });
    tokio::time::sleep(ms(300)).await;
    for _ in 0..10 {
        let _ = sa.send_to(&[0u8; 1000], sa_v4("198.51.100.2:2000"));
    }
    for _ in 0..5 {
        rb.stream.recv().await.unwrap();
    }
    // 桶里起初 3000 字节，之后按速率补：5 条要等 (5×4186 − 3000) 字节的令牌，过去的那个 UDP 包再多占一点
    let want = wire_time(5 * per_msg - 3000, bps) + ms(30);
    assert!(t0.elapsed() >= want - ms(2) && t0.elapsed() <= want + ms(150), "{:?} vs {want:?}", t0.elapsed());
    let _ra = w.await.unwrap();
    let st = net.access_stats(a);
    assert!(st.udp_dropped >= 9 && st.udp_packets + st.udp_dropped == 10, "{st:?}");
    assert_eq!(net.stats().dropped(DropReason::Policer), st.udp_dropped);
}

/// 随机丢包：Relay 的段丢了占了带宽、重发，消息照样全到、按序；黑洞时 Relay 卡住，去掉以后接着走。
#[tokio::test(start_paused = true)]
async fn access_loss_and_blackhole_relay_retransmits() {
    let (net, a, _sa, _sb, mut ra, mut rb) = setup();
    net.set_access(a, Some(LinkCfg::default().fifo_bytes(800_000, 64 * 1024).with_loss(0.3)));
    for i in 0..20u8 {
        ra.sink.send(bytes::Bytes::from(vec![i; 4000])).await.unwrap();
    }
    for i in 0..20u8 {
        assert_eq!(rb.stream.recv().await.unwrap()[0], i);
    }
    let st = net.access_stats(a);
    assert_eq!(st.relay_segments, 60);
    assert!(st.relay_lost > 5, "丢包率 0.3 下 60 段应当丢了一些：{st:?}");
    net.set_access(a, Some(LinkCfg::blackholed()));
    ra.sink.send(bytes::Bytes::from_static(b"held")).await.unwrap();
    tokio::time::sleep(ms(5000)).await;
    assert_eq!(net.access_stats(a).relay_segments, 60, "黑洞时过不去");
    net.set_access(a, None);
    assert_eq!(&rb.stream.recv().await.unwrap()[..], b"held");
}

fn sa_v4(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

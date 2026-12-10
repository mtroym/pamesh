//! quinn 跑在 `VirtualNet` 上：生产的 `QuicEp`（经 `with_socket` 套上生产的分流包装层），全程暂停时钟。
//! 断言握手、双向传数据在延迟、丢包、两种限速下都成立；GSO / GRO 经过分流包装层不出错；两边 NAT 重新绑定的区别
//! （客户端换端口 = QUIC 迁移，连接不断；服务端换端口 = 客户端丢掉陌生来源的包，连接最后空闲超时）。

use super::super::*;
use super::{ms, quic_connect, transfer};
use crate::stun::QueryConfig;
use crate::transport::udp::Class;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

const SERVER: &str = "198.51.100.2:4433";

/// 客户端在端口受限 NAT（203.0.113.1）后面的 192.168.1.2:5000；服务端在公网 198.51.100.2，双栈套接字 `[::]:4433`。
fn topo(opts: SockOpts) -> (VirtualNet, ZoneId, HostId, HostId, Arc<VSocket>, Arc<VSocket>) {
    let net = VirtualNet::new();
    let w = net.public();
    let z = net.add_nat(w, ip("203.0.113.1"), NatConfig::port_restricted());
    let hc = net.add_host("client", &[(z, ip("192.168.1.2"))]);
    let hs = net.add_host("server", &[(w, ip("198.51.100.2"))]);
    let c = net.bind_with(hc, any_v4(5000), opts.clone()).unwrap();
    let s = net.bind_with(hs, any_v6(4433), opts).unwrap();
    (net, z, hc, hs, c, s)
}

#[tokio::test(start_paused = true)]
async fn handshake_and_transfer_with_delay_loss_and_rate_limits() {
    let (net, _z, hc, hs, c, s) = topo(SockOpts::default());
    // 客户端上行 2 Mbps、64 KiB 的 FIFO；服务端上行 10 Mbps、最多排 50ms 的 FIFO；两边各 25ms、1% 丢包
    net.set_uplink(hc, LinkCfg::delay(ms(25)).with_loss(0.01).fifo_bytes(2_000_000, 64 * 1024));
    net.set_uplink(hs, LinkCfg::delay(ms(25)).with_loss(0.01).fifo_time(10_000_000, ms(50)));
    let t0 = Instant::now();
    let mut q = quic_connect(c.clone(), s.clone(), sa(SERVER)).await;
    let hs_time = t0.elapsed();
    assert!(hs_time >= ms(75), "握手加第一条消息至少一个半往返（单向 25ms）：{hs_time:?}");
    // 服务端是双栈套接字：看到的客户端地址是 IPv4-mapped 的 NAT 外部地址
    let remote = q.server_conn.remote_address();
    assert_eq!(SocketAddr::new(remote.ip().to_canonical(), remote.port()).ip(), ip("203.0.113.1"));
    // 上行 512 KiB：至少要 2 Mbps 下的发送时间
    let up = transfer(&mut q.client, &mut q.server, 32, 16 * 1024).await;
    assert!(up >= Duration::from_millis(512 * 1024 * 8 * 1000 / 2_000_000), "限速没生效：{up:?}");
    assert!(up < Duration::from_secs(30), "{up:?}");
    // 下行 1 MiB
    let down = transfer(&mut q.server, &mut q.client, 64, 16 * 1024).await;
    assert!(down >= Duration::from_millis(1024 * 1024 * 8 * 1000 / 10_000_000), "{down:?}");
    assert!(down < Duration::from_secs(30), "{down:?}");
    let st = net.stats();
    assert!(st.dropped(DropReason::Loss) > 0, "{st:?}");
    // 分流包装层：全是 QUIC，没有分出去的
    assert!(q.server_ep.stats.quic_in.load(Relaxed) > 0);
    assert_eq!(q.server_ep.stats.side_in.load(Relaxed) + q.client_ep.stats.side_in.load(Relaxed), 0);
    eprintln!("handshake {hs_time:?}, up 512 KiB {up:?}, down 1 MiB {down:?}, {st:?}");
}

#[tokio::test(start_paused = true)]
async fn policer_rate_limit_still_transfers() {
    // 超了就丢的 policer：QUIC 靠丢包降速，照样传完
    let (net, _z, hc, _hs, c, s) = topo(SockOpts::default());
    net.set_uplink(hc, LinkCfg::delay(ms(20)).police(4_000_000, 32 * 1024));
    let mut q = quic_connect(c, s, sa(SERVER)).await;
    let up = transfer(&mut q.client, &mut q.server, 64, 16 * 1024).await;
    assert!(up >= Duration::from_millis(1024 * 1024 * 8 * 1000 / 4_000_000 - 100), "{up:?}");
    assert!(net.stats().dropped(DropReason::Policer) > 0);
}

#[tokio::test(start_paused = true)]
async fn gso_gro_through_demux_and_side_packets() {
    let opts = SockOpts { gro_segments: 8, gso_segments: 8, ..SockOpts::default() };
    let (net, _z, hc, hs, c, s) = topo(opts);
    net.set_uplink(hc, LinkCfg::delay(ms(5)));
    net.set_uplink(hs, LinkCfg::delay(ms(5)));
    let mut q = quic_connect(c.clone(), s.clone(), sa(SERVER)).await;
    transfer(&mut q.client, &mut q.server, 64, 16 * 1024).await;
    transfer(&mut q.server, &mut q.client, 64, 16 * 1024).await;
    assert!(c.stats().gso_sends.load(Relaxed) > 0, "quinn 应当用了 GSO");
    assert!(s.stats().gro_batches.load(Relaxed) > 0, "同一时刻到的段应当拼成 GRO");
    // 连接进行中，第三方往服务端套接字发 STUN：分到旁路，不影响连接
    let x = net.add_host("x", &[(net.public(), ip("198.51.100.9"))]);
    let xs = net.bind(x, any_v4(7)).unwrap();
    xs.send_to(&crate::stun::binding_request(&[9; 12]), sa(SERVER)).unwrap();
    let mut side = q.server_ep.side.lock().unwrap().take().unwrap();
    let p = tokio::time::timeout(Duration::from_secs(1), side.recv()).await.unwrap().unwrap();
    assert_eq!((p.class, p.from), (Class::Stun, sa("198.51.100.9:7")));
    transfer(&mut q.client, &mut q.server, 4, 1000).await;
}

#[tokio::test(start_paused = true)]
async fn client_nat_rebinding_is_migration() {
    let (net, z, _hc, _hs, c, s) = topo(SockOpts::default());
    let mut q = quic_connect(c, s, sa(SERVER)).await;
    transfer(&mut q.client, &mut q.server, 4, 1000).await;
    let before = q.server_conn.remote_address();
    net.nat_rebind(z);
    // 客户端的包从新端口出去：服务端按 QUIC 迁移验证新路径，连接不断
    transfer(&mut q.client, &mut q.server, 4, 1000).await;
    transfer(&mut q.server, &mut q.client, 4, 1000).await;
    let after = q.server_conn.remote_address();
    assert_ne!(after.port(), before.port());
    assert_eq!(after.ip(), before.ip());
    assert!(q.client_conn.close_reason().is_none());
}

#[tokio::test(start_paused = true)]
async fn server_nat_rebinding_is_not_migration() {
    // 服务端在全锥 NAT 后面，先查 STUN 拿 srflx（建了映射），客户端拨这个地址
    let net = VirtualNet::new();
    let w = net.public();
    let st_host = net.add_host("stun", &[(w, ip("198.51.100.200"))]);
    let _stun = FakeStun::spawn(&net, st_host, sa("198.51.100.200:3478"), None).unwrap();
    let z = net.add_nat(w, ip("203.0.113.2"), NatConfig::full_cone());
    let hs = net.add_host("server", &[(z, ip("192.168.2.2"))]);
    let hc = net.add_host("client", &[(w, ip("198.51.100.1"))]);
    let s = net.bind(hs, any_v4(4433)).unwrap();
    let c = net.bind(hc, any_v4(5000)).unwrap();
    let srflx = stun_query(&s, sa("198.51.100.200:3478"), QueryConfig::default()).await.mapped.unwrap();
    let mut q = quic_connect(c, s, srflx).await;
    transfer(&mut q.client, &mut q.server, 4, 1000).await;
    transfer(&mut q.server, &mut q.client, 4, 1000).await;
    net.nat_rebind(z);
    let t0 = Instant::now();
    let quic_in = q.client_ep.stats.quic_in.load(Relaxed);
    // 两边都还在写：客户端的包打到旧映射上被丢；服务端的包从新端口出去，客户端（QUIC 客户端不接受对方迁移）丢掉
    q.client.sink.send(bytes::Bytes::from_static(b"after")).await.unwrap();
    q.server.sink.send(bytes::Bytes::from_static(b"after")).await.unwrap();
    let got_s = tokio::time::timeout(Duration::from_secs(5), q.server.stream.recv()).await;
    assert!(got_s.is_err(), "服务端不应当收到");
    let got_c = tokio::time::timeout(Duration::from_secs(5), q.client.stream.recv()).await;
    assert!(got_c.is_err(), "客户端不应当收到");
    assert!(net.stats().dropped(DropReason::NatNoMapping) > 0);
    assert!(q.client_ep.stats.quic_in.load(Relaxed) > quic_in, "服务端从新端口发的包到了客户端的套接字，被 quinn 丢掉");
    // 60 秒空闲超时
    tokio::time::sleep_until(t0 + Duration::from_secs(65)).await;
    assert!(matches!(q.client_conn.close_reason(), Some(quinn::ConnectionError::TimedOut)), "{:?}", q.client_conn.close_reason());
}

//! 「绑网卡」（真机实测时补的）接进 `LinkHost` 以后：默认不绑；绑上了的 host 候选只剩这块网卡上的地址；网卡不在、
//! 设不上照常起、候选照旧；网络变化时按名字重新解析、绑上。
//!
//! 真套接字（`[::]:0`），绑的是本机真的回环网卡（名字、网卡号从 `getifaddrs` 拿），网卡列表用假的 `NetEnv`（回环 + 一块假的
//! `en0`）。测试构建放过回环（`allow_loopback`），回环才进得了候选。远端 Linux 没有 `CAP_NET_RAW` 也能第一次设上（内核 5.7
//! 起）；哪台机器上设不上，就断言「没绑上、候选照旧」。

use super::*;
use crate::direct::srflx::Purpose;
use crate::wire::json::CandKind;
use std::net::IpAddr;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// 本机真的回环网卡（Linux `lo`、macOS `lo0`），地址填 `127.0.0.1`。
fn real_lo() -> crate::netenv::IfAddr {
    let all = crate::sys::interfaces().unwrap();
    let lo = all.iter().find(|a| a.loopback && a.ip == ip("127.0.0.1") && a.index != 0).expect("回环网卡");
    with_index(if_addr(&lo.ifname, "127.0.0.1"), lo.index)
}

/// 这台机器上能不能把一个新的 `[::]` 套接字绑到这个网卡号（直接调 socket2，不经被测的代码）：能的话下面就严格断言绑上了。
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios"))]
fn can_bind(index: u32) -> bool {
    let s = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None).unwrap();
    s.bind_device_by_index_v6(std::num::NonZeroU32::new(index)).is_ok()
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios")))]
fn can_bind(_: u32) -> bool {
    false
}

fn with_index(mut a: crate::netenv::IfAddr, i: u32) -> crate::netenv::IfAddr {
    a.index = i;
    a
}

fn host(bind_if: Option<&str>, env: Arc<FakeNetEnv>) -> (LinkHost, LinkNode) {
    let roster = FakeRoster::new();
    let id = roster.add("a", Kind::Node);
    let mut c = HostConfig {
        quic_bind: Some("[::]:0".parse().unwrap()),
        bind_if: bind_if.map(str::to_owned),
        net_env: Some(env),
        ..HostConfig::default()
    };
    c.direct.allow_loopback = true;
    let h = LinkHost::new(roster, TestClock::new(), c).expect("绑不绑得上，LinkHost 都要起得来");
    let n = h.add_node(id, None).unwrap();
    (h, n)
}

/// 本端现在会报的 host 候选的 IP。
async fn hosts(n: &LinkNode) -> Vec<IpAddr> {
    let d = n.node().host.direct.clone().unwrap();
    d.candidates(Purpose::Own).await.into_iter().filter(|(k, _)| *k == CandKind::Host).map(|(_, a)| a.ip()).collect()
}

#[tokio::test]
async fn bind_if_limits_host_candidates_to_that_interface() {
    timeout(secs(30), async {
        let lo = real_lo();
        let en0 = if_addr("en0", "192.168.1.5");
        let env = FakeNetEnv::new(vec![lo.clone(), en0]);
        // 默认不绑：两块网卡的地址都报
        let (h0, n0) = host(None, env.clone());
        assert_eq!(h0.bound_if(), None);
        assert_eq!(hosts(&n0).await, [ip("192.168.1.5"), ip("127.0.0.1")]);
        // 绑回环：只剩回环上的
        let (h, n) = host(Some(&lo.ifname), env.clone());
        assert!(h.quic_addr().is_some());
        match h.bound_if() {
            Some(b) => {
                assert_eq!(b, (lo.ifname.clone(), lo.index));
                assert_eq!(hosts(&n).await, [ip("127.0.0.1")]);
            }
            None => {
                assert!(!can_bind(lo.index), "这台机器绑得上回环，LinkHost 建好时却没绑上");
                eprintln!("这台机器上绑回环设不上：断言候选照旧");
                assert_eq!(hosts(&n).await, [ip("192.168.1.5"), ip("127.0.0.1")]);
            }
        }
        h.close().await;
        h0.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn bind_if_missing_or_bad_index_still_starts_then_resolves_on_net_change() {
    timeout(secs(30), async {
        let lo = real_lo();
        let en0 = if_addr("en0", "192.168.1.5");
        // 起的时候网卡列表里没有它：记 warn、不绑，LinkHost 照常起，候选照旧
        let env = FakeNetEnv::new(vec![en0.clone()]);
        let (h, n) = host(Some(&lo.ifname), env.clone());
        assert!(h.quic_addr().is_some());
        assert_eq!(h.bound_if(), None);
        assert_eq!(hosts(&n).await, [ip("192.168.1.5")]);
        // 名字出现了、网卡号设不上（u32::MAX：Linux EINVAL、macOS ENXIO）：照旧
        let bogus = with_index(lo.clone(), u32::MAX);
        env.set(vec![bogus, en0.clone()]);
        sleep(ms(300)).await;
        assert_eq!(h.bound_if(), None);
        assert_eq!(hosts(&n).await, [ip("192.168.1.5"), ip("127.0.0.1")]);
        // 网络变化，号对了：按名字重新解析、绑上（这台机器设不上的话照旧）
        env.set(vec![lo.clone(), en0]);
        let t0 = Instant::now();
        while h.bound_if().is_none() && t0.elapsed() < secs(3) {
            sleep(ms(20)).await;
        }
        match h.bound_if() {
            Some(b) => {
                assert_eq!(b, (lo.ifname.clone(), lo.index));
                assert!(t0.elapsed() < secs(1), "NetEnv 通知以后当场重新解析：{:?}", t0.elapsed());
                assert_eq!(hosts(&n).await, [ip("127.0.0.1")]);
            }
            None => {
                assert!(!can_bind(lo.index), "这台机器绑得上回环，网络变化以后却没绑上");
                eprintln!("这台机器上绑回环设不上");
            }
        }
        h.close().await;
    })
    .await
    .unwrap();
}

/// QUIC 真的跑在绑了网卡的 `[::]` 双栈套接字上、拨的是 IPv4（走 IPv4-mapped）。上面两个用例只看候选，
/// 没有一个包经过绑了网卡的套接字走 quinn-udp 的 sendmsg / recvmsg。Linux 上是 `SO_BINDTOIFINDEX`；在 Mac 上跑就是
/// `IPV6_BOUND_IF` + IPv4-mapped + quinn-udp 带 `IP_TOS` / pktinfo cmsg 的 sendmsg 这个组合（协调者的 Python 预试是裸 sendto）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_route_over_bound_dual_stack_socket_v4_mapped() {
    timeout(secs(60), async {
        let lo = real_lo();
        let env = Env::with_cfg(Carrier::Relay, fast_timing(), Limits::default(), wrap_fn, |c| {
            c.quic_bind = Some("[::]:0".parse().unwrap());
            c.bind_if = Some(lo.ifname.clone());
            c.net_env = Some(FakeNetEnv::new(vec![lo.clone()]));
        });
        for h in &env.hosts {
            match h.bound_if() {
                Some(b) => assert_eq!(b, (lo.ifname.clone(), lo.index)),
                None => assert!(!can_bind(lo.index), "这台机器绑得上回环，LinkHost 却没绑上"),
            }
        }
        let sess = env.connect().await;
        let v4 = |h: &LinkHost| SocketAddr::new(ip("127.0.0.1"), h.quic_addr().unwrap().port());
        let (qa, qb) = (v4(&env.hosts[0]), v4(&env.hosts[1]));
        let aid: [u8; 8] = crypto::random();
        let pk: [u8; 32] = crypto::random();
        env.b.inject_attempt(&env.fpr("a"), sess, aid, pk, qa).await.expect("responder attempt");
        env.a.inject_attempt(&env.fpr("b"), sess, aid, pk, qb).await.expect("initiator attempt");
        wait_until("quic route live on both", secs(5), || {
            let has = |n: &LinkNode| n.sessions().iter().any(|s| s.id == sess && s.routes.iter().any(|r| r.0 == RouteKind::Quic && r.1));
            has(&env.a) && has(&env.b)
        })
        .await;
        env.a.close_routes(&env.fpr("b"), sess, RouteKind::Relay, ByeReason::Replaced);
        wait_until("only quic left", secs(5), || {
            let only =
                |n: &LinkNode| n.sessions().iter().any(|s| s.id == sess && s.routes.iter().filter(|r| r.1).all(|r| r.0 == RouteKind::Quic));
            only(&env.a) && only(&env.b)
        })
        .await;
        let data = pattern(256 * 1024, 7);
        let got = echo_through(&env.a, data.clone()).await;
        assert!(got == data, "绑了网卡的双栈套接字上 QUIC 收发不丢不乱");
        for h in &env.hosts {
            let st = h.quic_stats().unwrap();
            assert!(st.quic_out.load(Ordering::Relaxed) > 0 && st.quic_in.load(Ordering::Relaxed) > 0);
            assert_eq!(st.send_blocked.load(Ordering::Relaxed), 0);
        }
        for h in &env.hosts {
            h.close().await;
        }
    })
    .await
    .unwrap();
}

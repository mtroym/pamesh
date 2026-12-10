//! 映射随不随目的地变：几个 STUN 服务器的结果一样 / 不一样、两个地址族分开判、隔得太久的不比（10 秒）。

use std::time::Duration;
use tokio::time::Instant;

use super::sa;
use crate::direct::natcheck::{Verdict, WINDOW, judge};
use crate::direct::srflx::{Purpose, StunCfg, StunDriver};
use crate::stun;

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

#[tokio::test(start_paused = true)]
async fn same_mapping_is_fixed() {
    let t = Instant::now();
    let r = [(sa("198.51.100.1:3478"), sa("203.0.113.9:41000"), t), (sa("198.51.100.2:3478"), sa("203.0.113.9:41000"), t)];
    let c = judge(&r);
    assert_eq!((c.v4, c.v6), (Verdict::Fixed, Verdict::Unknown));
    assert_eq!(c.srflx.len(), 2);
}

#[tokio::test(start_paused = true)]
async fn port_or_ip_differs_varies() {
    let t = Instant::now();
    // 对称 NAT：IP 一样、端口不一样
    let r = [(sa("198.51.100.1:3478"), sa("203.0.113.9:41000"), t), (sa("198.51.100.2:3478"), sa("203.0.113.9:41001"), t)];
    assert_eq!(judge(&r).v4, Verdict::Varies { ip: false, port: true });
    // 多出口：IP 不一样、端口一样（有的企业网络就是这样）
    let r = [(sa("198.51.100.1:3478"), sa("203.0.113.9:41000"), t), (sa("198.51.100.2:3478"), sa("203.0.113.10:41000"), t)];
    assert_eq!(judge(&r).v4, Verdict::Varies { ip: true, port: false });
    // 三个服务器里只有第三个不一样也算
    let r = [
        (sa("198.51.100.1:3478"), sa("203.0.113.9:41000"), t),
        (sa("198.51.100.2:3478"), sa("203.0.113.9:41000"), t),
        (sa("198.51.100.3:3478"), sa("203.0.113.11:41002"), t),
    ];
    assert_eq!(judge(&r).v4, Verdict::Varies { ip: true, port: true });
}

#[tokio::test(start_paused = true)]
async fn families_judged_separately_and_one_server_is_unknown() {
    let t = Instant::now();
    // 同一个服务器的 IPv4、IPv6 地址各一个结果：两族各只有一个，都不知道（不拿 IPv4 和 IPv6 比）
    let r = [(sa("198.51.100.1:3478"), sa("203.0.113.9:41000"), t), (sa("[2001:db8::1]:3478"), sa("[2001:db8:1::5]:41000"), t)];
    let c = judge(&r);
    assert_eq!((c.v4, c.v6), (Verdict::Unknown, Verdict::Unknown));
    // IPv6 两个服务器一样、IPv4 两个不一样
    let r = [
        (sa("198.51.100.1:3478"), sa("203.0.113.9:41000"), t),
        (sa("198.51.100.2:3478"), sa("203.0.113.9:42000"), t),
        (sa("[2001:db8::1]:3478"), sa("[2001:db8:1::5]:41000"), t),
        (sa("[2001:db8::2]:3478"), sa("[2001:db8:1::5]:41000"), t),
    ];
    let c = judge(&r);
    assert_eq!((c.v4, c.v6), (Verdict::Varies { ip: false, port: true }, Verdict::Fixed));
    assert!(judge(&[]) == Default::default());
}

#[tokio::test(start_paused = true)]
async fn results_far_apart_not_compared() {
    let t0 = Instant::now();
    let t1 = t0 + Duration::from_secs(61);
    // 隔了 61 秒（中间映射过期重建、换了端口）：只比最新那个往前 10 秒以内的，只剩一个，不知道
    let r = [(sa("198.51.100.1:3478"), sa("203.0.113.9:41000"), t0), (sa("198.51.100.2:3478"), sa("203.0.113.9:41001"), t1)];
    let c = judge(&r);
    assert_eq!(c.v4, Verdict::Unknown);
    assert_eq!(c.srflx, vec![(sa("198.51.100.2:3478"), sa("203.0.113.9:41001"))]);
    // 正好 10 秒还算挨着；同一轮查询最慢也在这以内（一次查询最多 4.5 秒，IP 变了再查一次也不超过 9 秒）
    assert_eq!(WINDOW, Duration::from_secs(10));
    let r = [(sa("198.51.100.1:3478"), sa("203.0.113.9:41000"), t0), (sa("198.51.100.2:3478"), sa("203.0.113.9:41001"), t0 + WINDOW)];
    assert_eq!(judge(&r).v4, Verdict::Varies { ip: false, port: true });
    let r = [(sa("198.51.100.1:3478"), sa("203.0.113.9:41000"), t0), (sa("198.51.100.2:3478"), sa("203.0.113.9:41001"), t0 + ms(9000))];
    assert_eq!(judge(&r).v4, Verdict::Varies { ip: false, port: true });
}

/// 常见 NAT 的 UDP 空闲超时是 30 秒。一个服务器这轮没回、30 秒后单独重查时，中间映射已经过期重建、换了端口；
/// 和另一个服务器 30 秒前的结果比，会把「不随目的地变」误判成「随」（以前按 STUN 缓存的 60 秒比就是这样）。
/// 现在只比 10 秒以内的：不知道。`WINDOW` 改回 60 秒这个用例就挂。
#[tokio::test(start_paused = true)]
async fn mapping_rebuilt_after_nat_idle_timeout_is_not_varies() {
    let t0 = Instant::now();
    for gap in [Duration::from_secs(30), WINDOW + ms(1)] {
        let r = [(sa("198.51.100.1:3478"), sa("203.0.113.9:41000"), t0), (sa("198.51.100.2:3478"), sa("203.0.113.9:52000"), t0 + gap)];
        let c = judge(&r);
        assert_eq!(c.v4, Verdict::Unknown, "隔 {gap:?} 的两个结果不比");
        assert_eq!(c.srflx, vec![(sa("198.51.100.2:3478"), sa("203.0.113.9:52000"))]);
    }
    // 第三个服务器和最新那个挨着：比这两个（一样就是不随，不受 30 秒前那个的影响）
    let r = [
        (sa("198.51.100.1:3478"), sa("203.0.113.9:41000"), t0),
        (sa("198.51.100.2:3478"), sa("203.0.113.9:52000"), t0 + Duration::from_secs(30)),
        (sa("198.51.100.3:3478"), sa("203.0.113.9:52000"), t0 + Duration::from_secs(31)),
    ];
    assert_eq!(judge(&r).v4, Verdict::Fixed);
}

/// STUN 驱动给的结果：每个服务器最近一次的，过期了也在；网络变化时清掉。
#[tokio::test(start_paused = true)]
async fn stun_driver_results_feed_the_verdict() {
    let t = Instant::now();
    let (a, b) = (sa("198.51.100.1:3478"), sa("198.51.100.2:3478"));
    let mut d = StunDriver::new(&[a, b], StunCfg::default());
    let mut out = Vec::new();
    d.ensure(t, Purpose::Own, &mut out);
    assert_eq!(out.len(), 2);
    let (mut o, mut ev) = (Vec::new(), Vec::new());
    for (i, (to, req)) in out.iter().enumerate() {
        let txid = stun::parse_binding_request(req).unwrap();
        let mapped = if i == 0 { sa("203.0.113.9:41000") } else { sa("203.0.113.9:41007") };
        d.on_packet(t, *to, &stun::binding_success(&txid, mapped, None, false), &mut o, &mut ev);
    }
    assert_eq!(d.results().len(), 2);
    assert_eq!(judge(&d.results()).v4, Verdict::Varies { ip: false, port: true });
    // 过了缓存期也还在（只是快照用的是最近的结果）
    tokio::time::advance(Duration::from_secs(120)).await;
    assert!(d.cached(Instant::now()).is_empty());
    assert_eq!(judge(&d.results()).v4, Verdict::Varies { ip: false, port: true });
    d.invalidate();
    assert!(d.results().is_empty());
    assert_eq!(judge(&d.results()).v4, Verdict::Unknown);
}

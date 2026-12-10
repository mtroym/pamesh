//! 假 STUN 的每种故障注入，客户端用生产的 `stun::Query` 状态机（经 `stun_query`）。时刻是精确的假时间：
//! STUN 的 1.5 秒超时、重试 2 次 = 0、1.5、3.0 秒各发一次，4.5 秒放弃。

use super::super::*;
use super::ms;
use crate::stun::{Ignored, QueryConfig};
use std::time::Duration;

const MAIN: &str = "198.51.100.200:3478";
const ALT: &str = "198.51.100.201:3479";

struct Rig {
    net: VirtualNet,
    stun: FakeStun,
    /// 公网上的客户端 198.51.100.1:5000。
    public: Arc<VSocket>,
    /// 端口受限 NAT（203.0.113.1）后面的客户端 192.168.1.2:5000。
    natted: Arc<VSocket>,
    z: ZoneId,
}

fn rig() -> Rig {
    let net = VirtualNet::new();
    let w = net.public();
    let sh = net.add_host("stun", &[(w, ip("198.51.100.200")), (w, ip("198.51.100.201"))]);
    let stun = FakeStun::spawn(&net, sh, sa(MAIN), Some(sa(ALT))).unwrap();
    let pc = net.add_host("pub", &[(w, ip("198.51.100.1"))]);
    let public = net.bind(pc, any_v4(5000)).unwrap();
    let z = net.add_nat(w, ip("203.0.113.1"), NatConfig::port_restricted());
    let nc = net.add_host("nat", &[(z, ip("192.168.1.2"))]);
    let natted = net.bind(nc, any_v4(5000)).unwrap();
    Rig { net, stun, public, natted, z }
}

async fn query(s: &VSocket) -> StunOutcome {
    stun_query(s, sa(MAIN), QueryConfig::default()).await
}

#[tokio::test(start_paused = true)]
async fn reports_the_observed_source() {
    let r = rig();
    r.net.set_uplink(r.natted.host(), LinkCfg::delay(ms(10)));
    let o = query(&r.natted).await;
    assert_eq!(o.mapped, Some(sa("203.0.113.1:20000")), "NAT 后面：看到的是外部端点");
    assert_eq!((o.sent, o.elapsed), (1, ms(10)));
    assert!(o.ignored.is_empty());
    let o = query(&r.public).await;
    assert_eq!(o.mapped, Some(sa("198.51.100.1:5000")), "公网上：就是自己");
    assert_eq!((r.stun.requests(), r.stun.replies()), (2, 2));
    assert_eq!(r.stun.sources(), vec![sa("203.0.113.1:20000"), sa("198.51.100.1:5000")]);
    // 双栈套接字也查得到：`stun_query` 像生产的驱动一样先转成 IPv4-mapped 再发，不然 vnet 默认按 macOS 丢掉
    let dual = r.net.bind(r.public.host(), any_v6(5001)).unwrap();
    assert_eq!(query(&dual).await.mapped, Some(sa("198.51.100.1:5001")));
}

#[tokio::test(start_paused = true)]
async fn mapping_per_server_reveals_symmetric_nat() {
    // 向两个服务器查：EIM 的 NAT 两次一样，APDM（对称）的不一样
    for (cfg, same) in [(NatConfig::port_restricted(), true), (NatConfig::symmetric(), false)] {
        let net = VirtualNet::new();
        let w = net.public();
        let h1 = net.add_host("stun1", &[(w, ip("198.51.100.200"))]);
        let h2 = net.add_host("stun2", &[(w, ip("198.51.100.210"))]);
        let _s1 = FakeStun::spawn(&net, h1, sa(MAIN), None).unwrap();
        let _s2 = FakeStun::spawn(&net, h2, sa("198.51.100.210:3478"), None).unwrap();
        let z = net.add_nat(w, ip("203.0.113.1"), cfg.clone());
        let c = net.add_host("c", &[(z, ip("192.168.1.2"))]);
        let s = net.bind(c, any_v4(5000)).unwrap();
        let m1 = query(&s).await.mapped.unwrap();
        let m2 = stun_query(&s, sa("198.51.100.210:3478"), QueryConfig::default()).await.mapped.unwrap();
        assert_eq!(m1 == m2, same, "{cfg:?}: {m1} {m2}");
    }
}

#[tokio::test(start_paused = true)]
async fn silent_server_times_out_after_three_sends() {
    let r = rig();
    r.stun.set(StunFault { silent: true, ..StunFault::default() });
    let o = query(&r.natted).await;
    assert_eq!(o.mapped, None);
    assert_eq!((o.sent, o.elapsed), (3, Duration::from_millis(4500)));
    assert_eq!((r.stun.requests(), r.stun.replies()), (3, 0));
    // 重传用同一个事务 ID（RFC 8489 §6.2.1），服务器看到的来源也一样
    assert_eq!(r.stun.sources(), vec![sa("203.0.113.1:20000"); 3]);
}

#[tokio::test(start_paused = true)]
async fn slow_replies() {
    // 回慢 2 秒：第一次的回应在第二次发出（1.5 秒）之后到，照样算（同一个事务 ID）
    let r = rig();
    r.stun.set(StunFault { delay: Duration::from_secs(2), ..StunFault::default() });
    let o = query(&r.natted).await;
    assert_eq!(o.mapped, Some(sa("203.0.113.1:20000")));
    assert_eq!((o.sent, o.elapsed), (2, Duration::from_secs(2)));
    // 回慢 5 秒：都来不及
    let r = rig();
    r.stun.set(StunFault { delay: Duration::from_secs(5), ..StunFault::default() });
    let o = query(&r.natted).await;
    assert_eq!((o.mapped, o.sent, o.elapsed), (None, 3, Duration::from_millis(4500)));
}

#[tokio::test(start_paused = true)]
async fn reply_from_another_address_is_dropped() {
    let r = rig();
    r.stun.set(StunFault { from_alt: true, ..StunFault::default() });
    // 公网上的客户端收得到，状态机按来源丢掉
    let o = query(&r.public).await;
    assert_eq!(o.mapped, None);
    assert_eq!(o.ignored, vec![(sa(ALT), Ignored::WrongSource); 3]);
    // NAT 后面的客户端：端口受限过滤先挡掉了
    let o = query(&r.natted).await;
    assert_eq!(o.mapped, None);
    assert!(o.ignored.is_empty());
    assert_eq!(r.net.stats().dropped(DropReason::NatFiltered), 3);
}

#[tokio::test(start_paused = true)]
async fn wrong_transaction_id_is_ignored() {
    let r = rig();
    r.stun.set(StunFault { wrong_txid: true, ..StunFault::default() });
    let o = query(&r.natted).await;
    assert_eq!(o.mapped, None);
    assert_eq!(o.ignored, vec![(sa(MAIN), Ignored::OtherTxid); 3]);
    assert_eq!(r.stun.replies(), 3);
}

#[tokio::test(start_paused = true)]
async fn injected_mapping_changes() {
    let r = rig();
    let real = query(&r.natted).await.mapped.unwrap();
    r.stun.set(StunFault { map_ip: Some(ip("203.0.113.77")), ..StunFault::default() });
    let o = query(&r.natted).await.mapped.unwrap();
    assert_eq!((o.ip(), o.port()), (ip("203.0.113.77"), real.port()), "只变 IP");
    r.stun.set(StunFault { map_port: Some(1234), ..StunFault::default() });
    let o = query(&r.natted).await.mapped.unwrap();
    assert_eq!((o.ip(), o.port()), (real.ip(), 1234), "只变端口");
    // IPv6 的映射也编得出来（XOR-MAPPED-ADDRESS 的 IPv6 形式），状态机照样解
    r.stun.set(StunFault { map_ip: Some(ip("2001:db8::77")), ..StunFault::default() });
    let o = query(&r.natted).await.mapped.unwrap();
    assert_eq!(o, SocketAddr::new(ip("2001:db8::77"), real.port()));
}

#[tokio::test(start_paused = true)]
async fn requery_after_real_network_changes() {
    let r = rig();
    let m1 = query(&r.natted).await.mapped.unwrap();
    // NAT 重新绑定：IP 不变、端口变了
    r.net.nat_rebind(r.z);
    let m2 = query(&r.natted).await.mapped.unwrap();
    assert_eq!(m2.ip(), m1.ip());
    assert_ne!(m2.port(), m1.port());
    // 运营商换了 IP
    r.net.nat_set_external_ip(r.z, ip("203.0.113.99"));
    let m3 = query(&r.natted).await.mapped.unwrap();
    assert_eq!(m3.ip(), ip("203.0.113.99"));
}

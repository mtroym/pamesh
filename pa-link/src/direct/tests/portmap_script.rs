//! 端口映射里不用真套接字的部分：脚本化的 UDP / TCP、暂停时钟，不受机器负载影响。
//!
//! - SSDP 只认网关 IP 发回来的、LOCATION 只认网关（`upnp::discover`）；设备描述里的 `URLBase` / `controlURL` 只认网关
//!   （`upnp::control`）。回环上的假网关测不出这两条：127.x 都不是私网地址，原来的「同网段私网主机」那条规则本来就不放行；
//! - 三种都不支持时退避封顶（永远不回的网络 + 暂停时钟，按假时间精确比）；
//! - 续约间隔（`renew_delay`）、外部地址能不能报（`PmMapping::usable`）、查系统出口用的地址（`egress_probe`、`rt::pick_opts`）。

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, sleep};

use crate::direct::filter::EXCLUDED_IFACES;
use crate::direct::portmap::upnp;
use crate::direct::portmap::{Gw, PickOpts, PmMapping, PmNet, PmStream, PmUdp, Portmap, PortmapCfg, Proto, egress_probe, renew_delay};
use crate::direct::rt::{DirectCfg, pick_opts};
use crate::netenv::IfAddr;
use crate::testkit::FakeNetEnv;

const GW: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);
/// 和网关同网段的另一台主机（不可信的一方）。
const OTHER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 66);

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().expect("portmap script mutex poisoned")
}

fn gw() -> Gw {
    Gw { ip: GW, local: Ipv4Addr::new(192, 168, 1, 2), prefix: 24 }
}

fn ifa(name: &str, ip: &str, prefix: u8) -> IfAddr {
    let ip: IpAddr = ip.parse().unwrap();
    IfAddr {
        ifname: name.into(),
        index: 1,
        ip,
        prefix_len: prefix,
        up: true,
        running: true,
        loopback: ip.is_loopback(),
        point_to_point: false,
        v6: None,
    }
}

/// 按顺序吐出给定回应的 UDP（发什么都成功、记下目的地址），吐完了就一直等。
struct ScriptUdp {
    replies: Mutex<VecDeque<(Vec<u8>, SocketAddr)>>,
    sent: Mutex<Vec<SocketAddr>>,
}

impl ScriptUdp {
    fn new(replies: Vec<(Vec<u8>, SocketAddr)>) -> ScriptUdp {
        ScriptUdp { replies: Mutex::new(replies.into()), sent: Mutex::default() }
    }
}

#[async_trait::async_trait]
impl PmUdp for ScriptUdp {
    async fn send_to(&self, _data: &[u8], to: SocketAddr) -> io::Result<()> {
        lock(&self.sent).push(to);
        Ok(())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let next = lock(&self.replies).pop_front();
        match next {
            Some((d, from)) => {
                let n = d.len().min(buf.len());
                buf[..n].copy_from_slice(&d[..n]);
                Ok((n, from))
            }
            None => std::future::pending().await,
        }
    }
}

fn ssdp_reply(loc: &str) -> Vec<u8> {
    format!("HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nST: {}\r\nLOCATION: {loc}\r\n\r\n", upnp::IGD_V1).into_bytes()
}

/// SSDP 回应只认网关 IP 发回来的（同网段的人抢先回的丢掉），LOCATION 只认网关（网关发回来、但 LOCATION
/// 指到同网段别的主机的也丢掉）。两条各有一个回应挡在真回应前面，哪条没查就会先返回那个。
#[tokio::test(start_paused = true)]
async fn ssdp_reply_and_location_must_be_the_gateway() {
    let cfg = PortmapCfg::default();
    let good = "http://192.168.1.1:5000/rootDesc.xml";
    let udp = ScriptUdp::new(vec![
        // 同网段的人抢先回，LOCATION 写的是网关（路径不一样，认错了看得出来）
        (ssdp_reply("http://192.168.1.1:5000/evil.xml"), SocketAddr::from((OTHER, 1900))),
        // 网关 IP 发回来的，LOCATION 指到同网段别的主机
        (ssdp_reply("http://192.168.1.66:5000/rootDesc.xml"), SocketAddr::from((GW, 1900))),
        (ssdp_reply(good), SocketAddr::from((GW, 1900))),
    ]);
    let mut dropped = 0;
    let u = upnp::discover(&udp, &gw(), &cfg, &mut dropped).await;
    assert_eq!(u, upnp::parse_url(good));
    assert_eq!(dropped, 2);
    let sent = lock(&udp.sent).clone();
    assert!(!sent.is_empty() && sent.iter().all(|a| *a == SocketAddr::from((GW, cfg.ssdp_port))), "只单播给网关：{sent:?}");
}

/// 设备描述的 HTTP 服务器：谁连都回同一份描述，记下连过哪些地址。
struct DescNet {
    desc: String,
    connects: Mutex<Vec<SocketAddr>>,
}

#[async_trait::async_trait]
impl PmNet for DescNet {
    fn default_routes(&self) -> io::Result<Vec<(Ipv4Addr, String)>> {
        Ok(vec![(GW, "en0".into())])
    }
    async fn udp(&self) -> io::Result<Box<dyn PmUdp>> {
        Err(io::Error::other("unused"))
    }
    async fn tcp(&self, to: SocketAddr) -> io::Result<Box<dyn PmStream>> {
        lock(&self.connects).push(to);
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}", self.desc.len(), self.desc);
        tokio::spawn(async move {
            let mut b = [0u8; 4096];
            let _ = server.read(&mut b).await;
            let _ = server.write_all(resp.as_bytes()).await;
            let _ = server.shutdown().await;
        });
        Ok(Box::new(client))
    }
}

fn desc(url_base: Option<&str>, control: &str) -> String {
    let base = url_base.map(|b| format!("<URLBase>{b}</URLBase>")).unwrap_or_default();
    format!(
        "<?xml version=\"1.0\"?><root>{base}<device><serviceList><service><serviceType>{}</serviceType>\
         <controlURL>{control}</controlURL></service></serviceList></device></root>",
        upnp::SERVICES[1]
    )
}

/// 设备描述里的 `URLBase`、`controlURL` 指到同网段别的主机的不认（之后的 SOAP 就不会发给它）；指到网关的照常。
#[tokio::test]
async fn upnp_description_urls_must_be_the_gateway() {
    let cfg = PortmapCfg::default();
    let loc = upnp::parse_url("http://192.168.1.1:5000/rootDesc.xml").unwrap();
    let ok = "http://192.168.1.1:5000/ctl/IPConn";
    for (base, cu, want) in [
        (None, "/ctl/IPConn", Some(ok)),
        (Some("http://192.168.1.1:5000/"), "ctl/IPConn", Some(ok)),
        (Some("http://192.168.1.66:5000/"), "/ctl/IPConn", None),
        (None, "http://192.168.1.66:5000/ctl/IPConn", None),
    ] {
        let net = DescNet { desc: desc(base, cu), connects: Mutex::default() };
        let c = tokio::time::timeout(secs(10), upnp::control(&net, &loc, &gw(), &cfg)).await.expect("control hung");
        assert_eq!(c.map(|c| c.url), want.map(|w| upnp::parse_url(w).unwrap()), "URLBase {base:?}, controlURL {cu}");
        assert_eq!(*lock(&net.connects), vec![loc.addr()], "只连过网关（取描述）");
    }
}

/// 永远不回的网络：默认路由是回环（`lo`），UDP 发出去没人回，没有 TCP。
struct SilentNet;
struct SilentUdp;

#[async_trait::async_trait]
impl PmUdp for SilentUdp {
    async fn send_to(&self, _data: &[u8], _to: SocketAddr) -> io::Result<()> {
        Ok(())
    }
    async fn recv_from(&self, _buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        std::future::pending().await
    }
}

#[async_trait::async_trait]
impl PmNet for SilentNet {
    fn default_routes(&self) -> io::Result<Vec<(Ipv4Addr, String)>> {
        Ok(vec![(Ipv4Addr::LOCALHOST, "lo".into())])
    }
    async fn udp(&self) -> io::Result<Box<dyn PmUdp>> {
        Ok(Box::new(SilentUdp))
    }
    async fn tcp(&self, _to: SocketAddr) -> io::Result<Box<dyn PmStream>> {
        Err(io::Error::other("no tcp"))
    }
}

/// 三种都不支持时退避翻倍、封顶在 `backoff_max`（1、2、4、4、4 秒，不是 8、16）。暂停时钟上按假时间比。
#[tokio::test(start_paused = true)]
async fn unsupported_backoff_is_capped() {
    let c = PortmapCfg {
        enabled: true,
        rto: ms(40),
        sends: 3,
        ssdp_wait: ms(400),
        backoff: secs(1),
        backoff_max: secs(4),
        poll_every: ms(200),
        net: Some(Arc::new(SilentNet)),
        ..PortmapCfg::default()
    };
    let env = FakeNetEnv::new(vec![ifa("lo", "127.0.0.1", 8)]);
    env.set_routes(Some("lo"), None, vec![]);
    let excluded = EXCLUDED_IFACES.iter().map(|s| s.to_string()).collect();
    let pm = Portmap::start(c, env, 40123, PickOpts { bound: None, excluded, allow_loopback: true, egress_probe: None });
    let t0 = Instant::now();
    let mut at = Vec::new();
    while at.len() < 6 {
        sleep(ms(5)).await;
        let f = pm.snapshot().failures as usize;
        if f > at.len() {
            assert_eq!(f, at.len() + 1, "一轮一轮来");
            at.push(t0.elapsed());
        }
        assert!(t0.elapsed() < secs(120), "{at:?}");
    }
    // 一轮扫描：PCP、NAT-PMP 各 40 + 80 + 160ms，SSDP 等 400ms，共 960ms
    let scan = ms(960);
    assert!(at[0].abs_diff(scan) <= ms(20), "头一轮：{at:?}");
    for (i, want) in [1u64, 2, 4, 4, 4].into_iter().enumerate() {
        let gap = at[i + 1] - at[i];
        assert!(gap.abs_diff(secs(want) + scan) <= ms(20), "第 {} 轮之后等 {want} 秒：{gap:?}（全部：{at:?}）", i + 1);
    }
}

/// 按网关给的寿命的一半续，绝对下限 5 秒（以前 1 秒、第一版 30 秒：网关给 10 秒寿命时第 10–30 秒报的是过期的
/// 映射）；PCP / NAT-PMP（`capped`）最多隔 `refresh_max`，UPnP 不封顶、改成每 `refresh_max` 只读检查。
#[test]
fn renew_delay_floor_and_caps() {
    let d = PortmapCfg::default();
    assert_eq!((d.lease, d.refresh_max), (secs(7200), secs(120)));
    assert_eq!(renew_delay(secs(7200), &d, true), secs(120), "一半是 1 小时，但 PCP / NAT-PMP 最多隔 refresh_max");
    assert_eq!(renew_delay(secs(7200), &d, false), secs(3600), "UPnP 按租期的一半写");
    assert_eq!(renew_delay(secs(10), &d, true), secs(5), "网关只给 10 秒：5 秒续，赶在过期之前");
    assert_eq!(renew_delay(secs(40), &d, true), secs(20));
    assert_eq!(renew_delay(secs(1), &d, true), secs(5), "网关只给 1 秒：也至少隔 5 秒");
    assert_eq!(renew_delay(secs(100), &d, false), secs(50));
    assert_eq!(renew_delay(Duration::ZERO, &d, true), secs(120), "寿命 0 按要的租期算");
    assert_eq!(renew_delay(Duration::ZERO, &d, false), secs(3600));
    // 测试里租期只有 2 秒：下限不超过要的租期的一半
    let short = PortmapCfg { lease: secs(2), ..d.clone() };
    assert_eq!(renew_delay(secs(2), &short, true), secs(1));
    assert_eq!(renew_delay(secs(2), &short, false), secs(1));
    // refresh_max 比下限还短：PCP / NAT-PMP 照 refresh_max，UPnP 不受它限制
    let fast = PortmapCfg { lease: secs(3600), refresh_max: secs(1), ..d };
    assert_eq!(renew_delay(secs(3600), &fast, true), secs(1));
    assert_eq!(renew_delay(secs(3600), &fast, false), secs(1800));
}

/// 查系统出口用配置里第一个 IPv4 STUN 服务器（IPv4 映射的 IPv6 也算），没有 IPv4 的才退到文档地址（`None`）。
#[test]
fn egress_probe_is_the_first_ipv4_stun() {
    let sa = |s: &str| s.parse::<SocketAddr>().unwrap();
    assert_eq!(
        egress_probe(&[sa("[2001:db8::1]:3478"), sa("198.51.100.7:3478"), sa("192.0.2.9:3478")]),
        Some(Ipv4Addr::new(198, 51, 100, 7))
    );
    assert_eq!(egress_probe(&[sa("[::ffff:198.51.100.8]:3478")]), Some(Ipv4Addr::new(198, 51, 100, 8)));
    assert_eq!(egress_probe(&[sa("[2001:db8::1]:3478")]), None);
    assert_eq!(egress_probe(&[]), None);
    // 私网、CGN、回环、链路本地、未指定地址的服务器跳过（去那里的路由不是公网出口），后面有公网的用公网的，
    // 一个都没有退到文档地址
    for bad in ["10.1.2.3", "172.16.0.9", "192.168.1.5", "100.64.0.1", "127.0.0.1", "169.254.1.1", "0.0.0.0", "[::ffff:192.168.1.5]"] {
        assert_eq!(egress_probe(&[sa(&format!("{bad}:3478"))]), None, "{bad}");
    }
    assert_eq!(egress_probe(&[sa("10.1.2.3:3478"), sa("100.64.0.1:3478"), sa("198.51.100.7:3478")]), Some(Ipv4Addr::new(198, 51, 100, 7)));
}

/// 直连起端口映射时把 STUN 服务器接到 `PickOpts::egress_probe`（`Direct::start` 用的就是 `pick_opts`）。
#[test]
fn direct_passes_stun_to_egress_probe() {
    let sa = |s: &str| s.parse::<SocketAddr>().unwrap();
    let cfg = DirectCfg { stun_servers: vec![sa("192.168.1.9:3478"), sa("198.51.100.7:3478")], ..DirectCfg::default() };
    assert_eq!(pick_opts(&cfg).egress_probe, Some(Ipv4Addr::new(198, 51, 100, 7)));
    assert_eq!(pick_opts(&DirectCfg::default()).egress_probe, None);
}

/// 外部地址是私网、CGN、回环、链路本地、假 IP 段、端口 0 的不报成候选。
#[test]
fn usable_only_for_reachable_external() {
    let m = |ip: &str, port: u16| PmMapping {
        proto: Proto::NatPmp,
        gateway: GW,
        internal: SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 2), 5000),
        external: SocketAddrV4::new(ip.parse().unwrap(), port),
        lifetime: secs(7200),
    };
    assert!(m("203.0.113.77", 5000).usable());
    for bad in
        ["10.0.0.1", "172.16.5.4", "192.168.0.9", "100.64.1.1", "127.0.0.1", "169.254.3.3", "0.0.0.0", "198.18.0.5", "255.255.255.255"]
    {
        assert!(!m(bad, 5000).usable(), "{bad}");
    }
    assert!(!m("203.0.113.77", 0).usable(), "端口 0");
}

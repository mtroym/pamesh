//! 端口映射。
//!
//! - 纯函数：PCP / NAT-PMP 的编解码、UPnP 的 URL / XML / HTTP 解析、[`Gw::url_ok`]、[`pick_gateway`]、两个平台的路由表解析；
//! - 回环上的假网关（[`FakeGw`]：PCP / NAT-PMP 一个 UDP 端口，SSDP 一个 UDP 端口，一个最小的 HTTP 服务器），真时间、
//!   计时调快：拿到映射、三种协议依次退、续约、外部地址变了跟着换、网关重启丢映射后重新要、不支持时退避、关的时候删、
//!   异常的回应（超长、格式错、不是给这个请求的、别的来源）丢掉、LOCATION / controlURL 指到别处不连、SOAP 太大 / 不回。

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};

use crate::direct::filter::EXCLUDED_IFACES;
use crate::direct::portmap::upnp::{self, Url};
use crate::direct::portmap::{
    Gw, PickOpts, PmMapping, PmNet, PmStatus, PmStream, PmUdp, Portmap, PortmapCfg, PortmapSnapshot, Proto, SystemPmNet, pcp, pick_gateway,
    pmp,
};
use crate::netenv::IfAddr;
use crate::testkit::FakeNetEnv;

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().expect("portmap test mutex poisoned")
}

const LO: Ipv4Addr = Ipv4Addr::LOCALHOST;
const EXT_IP: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 77);
const PORT: u16 = 40123;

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

fn excl() -> Vec<String> {
    EXCLUDED_IFACES.iter().map(|s| s.to_string()).collect()
}

// ───────────── 纯函数 ─────────────

#[test]
fn pcp_codec() {
    let nonce = [7u8; 12];
    let req = pcp::map_request(&nonce, Ipv4Addr::new(192, 168, 1, 2), 5000, 7200, Some(SocketAddrV4::new(EXT_IP, 6000)));
    assert_eq!((req.len(), req[0], req[1], req[36]), (60, 2, 1, 17));
    assert_eq!(&req[4..8], &7200u32.to_be_bytes());
    assert_eq!(&req[8..24], &Ipv4Addr::new(192, 168, 1, 2).to_ipv6_mapped().octets());
    assert_eq!(&req[40..44], &[0x13, 0x88, 0x17, 0x70]);
    // 回应：R 位、结果码 0、寿命、外部地址
    let mut resp = req;
    resp[1] = 0x81;
    resp[3] = 0;
    resp[42..44].copy_from_slice(&6001u16.to_be_bytes());
    assert_eq!(pcp::parse_map(&resp, &nonce, 5000), Some(pcp::Reply::Ok { lifetime: 7200, external: SocketAddrV4::new(EXT_IP, 6001) }));
    // 不是给这个请求的：nonce、内部端口、协议对不上；格式不对：没有 R 位、太短、不是 4 的倍数、超过 1100 字节
    assert_eq!(pcp::parse_map(&resp, &[8u8; 12], 5000), None);
    assert_eq!(pcp::parse_map(&resp, &nonce, 5001), None);
    let mut r2 = resp;
    r2[36] = 6;
    assert_eq!(pcp::parse_map(&r2, &nonce, 5000), None);
    assert_eq!(pcp::parse_map(&req, &nonce, 5000), None);
    assert_eq!(pcp::parse_map(&resp[..56], &nonce, 5000), None);
    let mut long = resp.to_vec();
    long.extend([0u8; 2]);
    assert_eq!(pcp::parse_map(&long, &nonce, 5000), None);
    let mut huge = resp.to_vec();
    huge.resize(1104, 0);
    assert_eq!(pcp::parse_map(&huge, &nonce, 5000), None);
    huge.truncate(1100);
    assert!(pcp::parse_map(&huge, &nonce, 5000).is_some(), "带选项、不超过 1100 字节的照认");
    // 错误码；NAT-PMP 网关回的「不支持的版本」
    let mut err = resp;
    err[3] = 8;
    assert_eq!(pcp::parse_map(&err, &nonce, 5000), Some(pcp::Reply::Err(8)));
    assert_eq!(pcp::parse_map(&[0, 0x81, 0, 1, 0, 0, 0, 5], &nonce, 5000), Some(pcp::Reply::NotPcp));
}

#[test]
fn pmp_codec() {
    assert_eq!(pmp::addr_request(), [0, 0]);
    assert_eq!(pmp::map_request(5000, 6000, 7200), [0, 1, 0, 0, 0x13, 0x88, 0x17, 0x70, 0, 0, 0x1c, 0x20]);
    let addr = [0, 128, 0, 0, 0, 0, 0, 9, 203, 0, 113, 77];
    assert_eq!(pmp::parse_addr(&addr), Some(Ok(EXT_IP)));
    assert_eq!(pmp::parse_addr(&addr[..11]), None);
    assert_eq!(pmp::parse_addr(&[0, 128, 0, 3, 0, 0, 0, 9]), Some(Err(3)));
    assert_eq!(pmp::parse_addr(&[1, 128, 0, 0, 0, 0, 0, 9, 203, 0, 113, 77]), None, "版本不对");
    let map = [0, 129, 0, 0, 0, 0, 0, 9, 0x13, 0x88, 0x17, 0x71, 0, 0, 0x1c, 0x20];
    assert_eq!(pmp::parse_map(&map, 5000), Some(Ok((6001, 7200))));
    assert_eq!(pmp::parse_map(&map, 5001), None, "内部端口对不上");
    assert_eq!(pmp::parse_map(&map[..15], 5000), None);
    assert_eq!(pmp::parse_map(&addr, 5000), None, "外部地址的回应不是映射的回应");
    let mut huge = map.to_vec();
    huge.resize(1101, 0);
    assert_eq!(pmp::parse_map(&huge, 5000), None);
}

#[test]
fn upnp_urls() {
    let u = upnp::parse_url("http://192.168.1.1:5000/rootDesc.xml").unwrap();
    assert_eq!(u, Url { ip: Ipv4Addr::new(192, 168, 1, 1), port: 5000, path: "/rootDesc.xml".into() });
    assert_eq!(upnp::parse_url("HTTP://192.168.1.1").unwrap().port, 80);
    for bad in [
        "https://192.168.1.1/x",
        "http://router.lan/x",
        "http://[fe80::1]/x",
        "http://u:p@192.168.1.1/x",
        "http://192.168.1.1:0/x",
        "http://192.168.1.1/a b",
        "http://192.168.1.1/a\r\nHost: x",
        "ftp://192.168.1.1/",
    ] {
        assert_eq!(upnp::parse_url(bad), None, "{bad}");
    }
    let base = upnp::parse_url("http://192.168.1.1:5000/dev/rootDesc.xml").unwrap();
    assert_eq!(upnp::resolve(&base, "/ctl/IPConn").unwrap().path, "/ctl/IPConn");
    assert_eq!(upnp::resolve(&base, "ctl/IPConn").unwrap().path, "/dev/ctl/IPConn");
    assert_eq!(upnp::resolve(&base, "http://192.168.1.9:80/c").unwrap().ip, Ipv4Addr::new(192, 168, 1, 9));
    assert_eq!(upnp::resolve(&base, "//192.0.2.1/c"), None);
}

#[test]
fn upnp_xml_and_http() {
    let desc = "<root><device><serviceList>\
        <service><serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType><controlURL>/l3f</controlURL></service>\
        <service><serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType><controlURL>/ppp</controlURL></service>\
        <service>\n <serviceType> urn:schemas-upnp-org:service:WANIPConnection:1 </serviceType>\n <controlURL>/ip</controlURL></service>\
        </serviceList></device></root>";
    assert_eq!(upnp::find_service(desc), Some(("urn:schemas-upnp-org:service:WANIPConnection:1", "/ip")));
    assert_eq!(upnp::xml_text("<s:Body><m:NewExternalIPAddress>1.2.3.4</m:NewExternalIPAddress>", "NewExternalIPAddress"), Some("1.2.3.4"));
    assert_eq!(upnp::xml_text("<NewExternalIPAddressX>1</NewExternalIPAddressX>", "NewExternalIPAddress"), None);
    assert_eq!(upnp::xml_text("<XNewExternalIPAddress>1</XNewExternalIPAddress>", "NewExternalIPAddress"), None);
    // HTTP：Content-Length、chunked、读到 EOF、还没收全、格式不对
    let r = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    assert_eq!(upnp::parse_http(r, false), Ok(Some((200, b"hello".to_vec()))));
    assert_eq!(upnp::parse_http(&r[..r.len() - 1], false), Ok(None));
    assert_eq!(upnp::parse_http(&r[..r.len() - 1], true), Err(upnp::BadHttp));
    let c = b"HTTP/1.1 500 Internal\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n";
    assert_eq!(upnp::parse_http(c, false), Ok(Some((500, b"abcde".to_vec()))));
    assert_eq!(upnp::parse_http(b"HTTP/1.0 200 OK\r\n\r\nall of it", true), Ok(Some((200, b"all of it".to_vec()))));
    assert_eq!(upnp::parse_http(b"SSH-2.0-x\r\n\r\n", true), Err(upnp::BadHttp));
    assert_eq!(upnp::parse_http(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", false), Err(upnp::BadHttp));
    // SSDP
    let s = b"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nlocation:  http://192.168.1.1:5000/rootDesc.xml \r\n\r\n";
    assert_eq!(upnp::parse_ssdp(s), Some("http://192.168.1.1:5000/rootDesc.xml"));
    assert_eq!(upnp::parse_ssdp(b"NOTIFY * HTTP/1.1\r\nLOCATION: http://192.168.1.1/\r\n\r\n"), None);
}

/// UPnP 的 URL 只认网关自己，同网段别的主机（.254、.66）也不认。
#[test]
fn url_ok_only_the_gateway() {
    let g = Gw { ip: Ipv4Addr::new(192, 168, 1, 1), local: Ipv4Addr::new(192, 168, 1, 2), prefix: 24 };
    assert!(g.url_ok(Ipv4Addr::new(192, 168, 1, 1)));
    for bad in [
        "192.168.1.254",
        "192.168.1.66",
        "192.168.1.2",
        "192.168.1.0",
        "192.168.1.255",
        "192.168.2.1",
        "10.0.0.1",
        "127.0.0.1",
        "198.51.100.1",
        "169.254.1.1",
    ] {
        assert!(!g.url_ok(bad.parse().unwrap()), "{bad}");
    }
}

#[test]
fn pick_gateway_rules() {
    let addrs = vec![ifa("en0", "192.168.1.2", 24), ifa("utun4", "198.18.0.1", 16), ifa("en1", "10.0.0.5", 8)];
    let r = |v: &[(&str, &str)]| v.iter().map(|(g, n)| (g.parse::<Ipv4Addr>().unwrap(), n.to_string())).collect::<Vec<_>>();
    // 没绑网卡时系统出口网卡就是 en0（`egress`），除非另外写
    let gw = |routes: &[(&str, &str)], bound: Option<&str>| pick_gateway(&r(routes), &addrs, bound, Some("en0"), &excl(), false);
    assert_eq!(
        gw(&[("192.168.1.1", "en0")], None),
        Some(Gw { ip: Ipv4Addr::new(192, 168, 1, 1), local: Ipv4Addr::new(192, 168, 1, 2), prefix: 24 })
    );
    // 公网网关、不在本机网卡子网里的网关不要
    assert_eq!(gw(&[("203.0.113.1", "en0")], None), None);
    assert_eq!(gw(&[("192.168.9.1", "en0")], None), None);
    // 绑了网卡的只看那块网卡
    assert_eq!(gw(&[("192.168.1.1", "en0"), ("10.0.0.1", "en1")], Some("en1")).map(|g| g.local), Some(Ipv4Addr::new(10, 0, 0, 5)));
    // 网卡名拿不到：在系统出口那块网卡里找子网
    let en1 = pick_gateway(&r(&[("10.0.0.1", "")]), &addrs, None, Some("en1"), &excl(), false);
    assert_eq!(en1.map(|g| g.local), Some(Ipv4Addr::new(10, 0, 0, 5)));
    // 回环只有测试构建打开 allow_loopback 才认
    let lo = vec![ifa("lo", "127.0.0.1", 8)];
    assert_eq!(pick_gateway(&r(&[("127.0.0.1", "lo")]), &lo, None, Some("lo"), &excl(), false), None);
    assert!(pick_gateway(&r(&[("127.0.0.1", "lo")]), &lo, None, Some("lo"), &excl(), true).is_some());
}

/// 套接字没绑网卡时 Link 的包走主默认路由。主默认路由在 VPN / TUN 上（或者系统发往公网的出口不是网关那块网卡）时，
/// 映射开在局域网路由器上也收不到回包、白开一个公网端口：判没有网关，不往后找别的网卡的限定默认路由。绑了网卡的照旧看那块。
#[test]
fn pick_gateway_unbound_uses_only_the_primary_route() {
    let addrs = vec![ifa("en0", "192.168.1.2", 24), ifa("utun4", "198.18.0.1", 16), ifa("en1", "10.0.0.5", 8)];
    let r = |v: &[(&str, &str)]| v.iter().map(|(g, n)| (g.parse::<Ipv4Addr>().unwrap(), n.to_string())).collect::<Vec<_>>();
    let gw = |routes: &[(&str, &str)], bound: Option<&str>, egress: Option<&str>| {
        pick_gateway(&r(routes), &addrs, bound, egress, &excl(), false).map(|g| g.ip)
    };
    let home = Some(Ipv4Addr::new(192, 168, 1, 1));
    // 主默认路由指向 TUN（代理的假网关不是私网、网卡是排除的），后面是 en0 的限定默认路由（macOS）：没绑网卡不要 en0 的
    let tun_first = [("198.18.0.1", "utun4"), ("192.168.1.1", "en0")];
    assert_eq!(gw(&tun_first, None, Some("utun4")), None);
    assert_eq!(gw(&tun_first, None, Some("en0")), None);
    assert_eq!(gw(&tun_first, Some("en0"), None), home, "绑了 en0 照样用 en0 的限定默认路由");
    // 第一条不能用（公网网关）、第二条能用：也不往后找
    assert_eq!(gw(&[("203.0.113.1", "en0"), ("10.0.0.1", "en1")], None, Some("en0")), None);
    assert_eq!(gw(&[("203.0.113.1", "en0"), ("10.0.0.1", "en1")], None, Some("en1")), None);
    // 主默认路由是 en0，但系统发往公网走 utun4（没有网关的 TUN 默认路由、分流全部公网的 TUN，都不在 routes 里）：不要
    assert_eq!(gw(&[("192.168.1.1", "en0")], None, Some("utun4")), None);
    assert_eq!(gw(&[("192.168.1.1", "en0")], None, Some("en0")), home);
    assert_eq!(gw(&[("192.168.1.1", "en0")], None, None), None, "查不到出口网卡判没有网关");
    assert_eq!(gw(&[("192.168.1.1", "en0")], Some("en0"), Some("utun4")), home, "绑了网卡的不看系统出口");
    // 网卡名拿不到的路由：本机地址要在系统出口那块网卡上
    assert_eq!(gw(&[("192.168.1.1", "")], None, Some("utun4")), None);
    assert_eq!(gw(&[("192.168.1.1", "")], None, Some("en0")), home);
}

#[test]
fn route_tables() {
    let proc = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
        wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
        eth0\t00000000\t01000A0A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
        eth0\t0000000A\t00000000\t0001\t0\t0\t100\t000000FF\t0\t0\t0\n\
        tun0\t00000000\t00000000\t0001\t0\t0\t50\t00000000\t0\t0\t0\n";
    assert_eq!(
        crate::sys::parse_proc_route(proc),
        vec![(Ipv4Addr::new(10, 10, 0, 1), "eth0".to_string()), (Ipv4Addr::new(192, 168, 1, 1), "wlan0".to_string())],
        "按 metric 排、只要有网关的默认路由（小端机器上的字节序）"
    );
    // macOS 的 rt_msghdr（92 字节）+ sockaddr：一条限定（RTF_IFSCOPE）的默认路由排在后面，一条主默认路由，一条不是默认的
    fn msg(index: u16, flags: i32, dst: [u8; 4], gw: Option<[u8; 4]>, mask_len: u8) -> Vec<u8> {
        let mut addrs: i32 = 0x1 | 0x4;
        let mut sas = Vec::new();
        let sin = |a: [u8; 4]| {
            let mut s = vec![16u8, 2, 0, 0];
            s.extend(a);
            s.extend([0u8; 8]);
            s
        };
        sas.extend(sin(dst));
        if let Some(g) = gw {
            addrs |= 0x2;
            sas.extend(sin(g));
        } else {
            // AF_LINK 的网关（直连路由）
            addrs |= 0x2;
            sas.extend([20u8, 18, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        }
        // 截短的掩码：sa_len 0 占 4 字节
        let mut mask = vec![mask_len, 0];
        mask.resize(if mask_len == 0 { 4 } else { ((mask_len as usize) + 3) & !3 }, 0);
        sas.extend(mask);
        let mut m = vec![0u8; 92];
        let len = (92 + sas.len()) as u16;
        m[0..2].copy_from_slice(&len.to_ne_bytes());
        m[2] = 5;
        m[4..6].copy_from_slice(&index.to_ne_bytes());
        m[8..12].copy_from_slice(&flags.to_ne_bytes());
        m[12..16].copy_from_slice(&addrs.to_ne_bytes());
        m.extend(sas);
        m
    }
    let mut buf = msg(7, 0x1 | 0x2 | 0x100_0000, [0, 0, 0, 0], Some([10, 0, 0, 1]), 0);
    buf.extend(msg(4, 0x1 | 0x2, [0, 0, 0, 0], Some([192, 168, 1, 1]), 0));
    buf.extend(msg(4, 0x1 | 0x2, [10, 9, 0, 0], Some([192, 168, 1, 254]), 7));
    buf.extend(msg(9, 0x1 | 0x2, [0, 0, 0, 0], None, 0));
    assert_eq!(crate::sys::parse_rt_dump(&buf), vec![(Ipv4Addr::new(192, 168, 1, 1), 4), (Ipv4Addr::new(10, 0, 0, 1), 7)]);
    // 长度不对就停（已经解析出来的照用）
    let mut cut = buf.clone();
    cut.truncate(buf.len() - 3);
    assert_eq!(crate::sys::parse_rt_dump(&cut).len(), 2);
    assert!(crate::sys::parse_rt_dump(&[0u8; 10]).is_empty());
}

// ───────────── 回环上的假网关 ─────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Igd {
    V1,
    V2,
}

#[derive(Clone, Debug, Default)]
struct Behave {
    pcp: bool,
    pmp: bool,
    upnp: Option<Igd>,
    /// PCP 请求回 NAT-PMP 的「不支持的版本」。
    pcp_says_pmp: bool,
    /// 每个真回应之前先发三个该丢掉的：超长的、不是给这个请求的、从别的端口发的（外部端口各不一样，认错了看得出来）。
    garbage: bool,
    /// 之后给的外部端口一律是这个（PCP / NAT-PMP 续约时「外部地址变了」）。
    force_port: Option<u16>,
    /// 外部 IP 换成这个（三种都用；`None` = `EXT_IP`）。
    ext_ip: Option<Ipv4Addr>,
    location: Option<String>,
    control_url: Option<String>,
    soap_oversize: bool,
    soap_hang: bool,
    /// PCP 照 RFC 6887 认 nonce：已有的映射，续约、删除要用当初的 nonce，对不上回 NOT_AUTHORIZED（结果码 2）。
    check_nonce: bool,
    /// 删映射的请求收下、不回（PCP / NAT-PMP 寿命 0、UPnP `DeletePortMapping` 一直不回）。
    slow_delete: bool,
    /// UPnP 只给永久租期：`NewLeaseDuration` 不是 0 的回 725。
    permanent_only: bool,
    /// UPnP 重复加同一条（外部端口已经有映射，哪怕是同一个客户端）也回 718（有的路由器这样）。
    conflict_readd: bool,
    /// UPnP 的 `GetSpecificPortMappingEntry` 回这个错误码（查不了归属）。
    entry_err: Option<u16>,
}

#[derive(Debug, Default)]
struct GwState {
    b: Behave,
    /// 内部端口 → 外部端口。
    maps: HashMap<u16, u16>,
    next_port: u16,
    pcp_maps: u32,
    pcp_deletes: u32,
    pmp_addr: u32,
    pmp_maps: u32,
    pmp_deletes: u32,
    ssdp: u32,
    http: Vec<String>,
    /// PCP：内部端口 → 映射的 nonce（`check_nonce` 用）；被拒的请求个数。
    nonces: HashMap<u16, [u8; 12]>,
    nonce_rejects: u32,
    /// UPnP：外部端口 → （内部客户端，内部端口，租期）。按外部端口记，路由器上多留了一条看得出来。
    upnp_live: BTreeMap<u16, (String, u16, u32)>,
    /// UPnP 的写操作和查询：（动作，外部端口，租期）。
    upnp_log: Vec<(String, u16, u32)>,
}

impl GwState {
    fn alloc(&mut self, internal: u16, suggest: u16) -> u16 {
        if let Some(p) = self.b.force_port {
            self.maps.insert(internal, p);
            return p;
        }
        if let Some(p) = self.maps.get(&internal) {
            return *p;
        }
        let p = if suggest >= 1024 && !self.maps.values().any(|v| *v == suggest) {
            suggest
        } else {
            self.next_port += 1;
            self.next_port
        };
        self.maps.insert(internal, p);
        p
    }
}

struct FakeGw {
    udp_port: u16,
    ssdp_port: u16,
    http_port: u16,
    st: Arc<Mutex<GwState>>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for FakeGw {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl FakeGw {
    async fn start(b: Behave) -> FakeGw {
        let udp = Arc::new(UdpSocket::bind((LO, 0)).await.unwrap());
        let other = Arc::new(UdpSocket::bind((LO, 0)).await.unwrap());
        let ssdp = Arc::new(UdpSocket::bind((LO, 0)).await.unwrap());
        let http = TcpListener::bind((LO, 0)).await.unwrap();
        let st = Arc::new(Mutex::new(GwState { b, next_port: 50000, ..GwState::default() }));
        let (udp_port, ssdp_port, http_port) =
            (udp.local_addr().unwrap().port(), ssdp.local_addr().unwrap().port(), http.local_addr().unwrap().port());
        let tasks = vec![
            tokio::spawn(serve_udp(udp, other, st.clone())),
            tokio::spawn(serve_ssdp(ssdp, http_port, st.clone())),
            tokio::spawn(serve_http(http, st.clone())),
        ];
        FakeGw { udp_port, ssdp_port, http_port, st, tasks }
    }

    fn st(&self) -> MutexGuard<'_, GwState> {
        lock(&self.st)
    }

    fn set(&self, f: impl FnOnce(&mut Behave)) {
        f(&mut self.st().b);
    }

    /// 网关重启：映射全丢，之后分的端口不一样。
    fn restart(&self) {
        let mut s = self.st();
        s.maps.clear();
        s.nonces.clear();
        s.upnp_live.clear();
        s.next_port += 100;
    }

    /// UPnP：外部端口 `ext` 被局域网里别的客户端（`client` 的内部端口 `iport`）占了（比如路由器重启后它先要到），本机原来那条没了。
    fn steal(&self, ext: u16, client: &str, iport: u16) {
        let mut s = self.st();
        s.upnp_live.insert(ext, (client.into(), iport, 0));
        s.maps.remove(&PORT);
    }

    /// UPnP：路由器上现在有映射的外部端口。
    fn upnp_ports(&self) -> Vec<u16> {
        self.st().upnp_live.keys().copied().collect()
    }

    /// UPnP：某个动作发过几次（只数写操作和查询，[`GwState::upnp_log`]）。
    fn upnp_count(&self, action: &str) -> usize {
        self.st().upnp_log.iter().filter(|(a, _, _)| a == action).count()
    }

    fn mapped(&self) -> Option<u16> {
        self.st().maps.get(&PORT).copied()
    }
}

/// 假网关对一个 UDP 请求的回答：真回应，和之前先发的那些（是不是从别的端口发，内容）。
type Answer = (Option<Vec<u8>>, Vec<(bool, Vec<u8>)>);

async fn serve_udp(sock: Arc<UdpSocket>, other: Arc<UdpSocket>, st: Arc<Mutex<GwState>>) {
    let mut buf = [0u8; 2048];
    loop {
        let Ok((n, from)) = sock.recv_from(&mut buf).await else { return };
        let d = &buf[..n];
        let epoch = 77u32.to_be_bytes();
        let (reply, garbage): Answer = {
            let mut s = lock(&st);
            let ext_ip = s.b.ext_ip.unwrap_or(EXT_IP);
            match d.first() {
                Some(2) if n == 60 => {
                    if s.b.pcp_says_pmp {
                        (Some([&[0, 0x81, 0, 1][..], &epoch].concat()), vec![])
                    } else if !s.b.pcp {
                        (None, vec![])
                    } else {
                        let nonce: [u8; 12] = d[24..36].try_into().unwrap();
                        let internal = u16::from_be_bytes([d[40], d[41]]);
                        let suggest = u16::from_be_bytes([d[42], d[43]]);
                        let life = u32::from_be_bytes([d[4], d[5], d[6], d[7]]);
                        assert_eq!(&d[8..24], &LO.to_ipv6_mapped().octets(), "PCP 的客户端地址是本机连着网关的那个");
                        let mk = |nonce: &[u8; 12], port: u16| {
                            let mut r = pcp::map_request(nonce, LO, internal, life, Some(SocketAddrV4::new(ext_ip, port)));
                            r[1] = 0x81;
                            r[8..12].copy_from_slice(&epoch);
                            r
                        };
                        if s.b.check_nonce && s.nonces.get(&internal).is_some_and(|n| *n != nonce) {
                            s.nonce_rejects += 1;
                            let mut r = mk(&nonce, 0);
                            r[3] = 2;
                            (Some(r.to_vec()), vec![])
                        } else if life == 0 && s.b.slow_delete {
                            s.pcp_deletes += 1;
                            (None, vec![])
                        } else {
                            let ext = if life == 0 {
                                s.pcp_deletes += 1;
                                s.maps.remove(&internal);
                                s.nonces.remove(&internal);
                                0
                            } else {
                                s.pcp_maps += 1;
                                s.nonces.insert(internal, nonce);
                                s.alloc(internal, suggest)
                            };
                            let g = if s.b.garbage {
                                let mut long = mk(&nonce, 3333).to_vec();
                                long.resize(1200, 0);
                                vec![(false, long), (false, mk(&[0xee; 12], 2222).to_vec()), (true, mk(&nonce, 1111).to_vec())]
                            } else {
                                vec![]
                            };
                            (Some(mk(&nonce, ext).to_vec()), g)
                        }
                    }
                }
                Some(0) if s.b.pmp && d == [0, 0] => {
                    s.pmp_addr += 1;
                    let g = if s.b.garbage { vec![(true, [&[0, 128, 0, 0][..], &epoch, &[198, 51, 100, 66]].concat())] } else { vec![] };
                    (Some([&[0, 128, 0, 0][..], &epoch, &ext_ip.octets()].concat()), g)
                }
                Some(0) if s.b.pmp && n == 12 && d[1] == 1 => {
                    let internal = u16::from_be_bytes([d[4], d[5]]);
                    let suggest = u16::from_be_bytes([d[6], d[7]]);
                    let life = u32::from_be_bytes([d[8], d[9], d[10], d[11]]);
                    if life == 0 && s.b.slow_delete {
                        s.pmp_deletes += 1;
                        continue;
                    }
                    let ext = if life == 0 {
                        s.pmp_deletes += 1;
                        s.maps.remove(&internal);
                        0
                    } else {
                        s.pmp_maps += 1;
                        s.alloc(internal, suggest)
                    };
                    let mk = |ip: u16, port: u16| {
                        [&[0, 129, 0, 0][..], &epoch, &ip.to_be_bytes(), &port.to_be_bytes(), &life.to_be_bytes()].concat()
                    };
                    let g = if s.b.garbage {
                        let mut long = mk(internal, 3333);
                        long.resize(1200, 0);
                        vec![(false, long), (false, mk(internal.wrapping_add(1), 2222)), (true, mk(internal, 1111))]
                    } else {
                        vec![]
                    };
                    (Some(mk(internal, ext)), g)
                }
                _ => (None, vec![]),
            }
        };
        for (from_other, g) in garbage {
            let s = if from_other { &other } else { &sock };
            let _ = s.send_to(&g, from).await;
        }
        if let Some(r) = reply {
            let _ = sock.send_to(&r, from).await;
        }
    }
}

async fn serve_ssdp(sock: Arc<UdpSocket>, http_port: u16, st: Arc<Mutex<GwState>>) {
    let mut buf = [0u8; 2048];
    loop {
        let Ok((n, from)) = sock.recv_from(&mut buf).await else { return };
        let loc = {
            let mut s = lock(&st);
            if s.b.upnp.is_none() || !buf[..n].starts_with(b"M-SEARCH * HTTP/1.1\r\n") {
                continue;
            }
            s.ssdp += 1;
            s.b.location.clone().unwrap_or_else(|| format!("http://127.0.0.1:{http_port}/rootDesc.xml"))
        };
        let r = format!("HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nST: {}\r\nUSN: uuid:x\r\nLOCATION: {loc}\r\n\r\n", upnp::IGD_V1);
        let _ = sock.send_to(r.as_bytes(), from).await;
    }
}

async fn serve_http(l: TcpListener, st: Arc<Mutex<GwState>>) {
    loop {
        let Ok((c, _)) = l.accept().await else { return };
        tokio::spawn(http_conn(c, st.clone()));
    }
}

fn soap_ok(action: &str, service: &str, inner: &str) -> String {
    let body = format!("<s:Envelope><s:Body><u:{action}Response xmlns:u=\"{service}\">{inner}</u:{action}Response></s:Body></s:Envelope>");
    format!("HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\n\r\n{body}", body.len())
}

fn soap_err(code: u16) -> String {
    let body = format!(
        "<s:Envelope><s:Body><s:Fault><detail><UPnPError><errorCode>{code}</errorCode></UPnPError></detail></s:Fault></s:Body></s:Envelope>"
    );
    // chunked，顺便测客户端的 chunked
    format!("HTTP/1.1 500 Internal Server Error\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n", body.len())
}

async fn http_conn(mut c: tokio::net::TcpStream, st: Arc<Mutex<GwState>>) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let (head, body) = loop {
        let Ok(n) = c.read(&mut chunk).await else { return };
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(h) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..h]).into_owned();
            let len =
                head.lines().find_map(|l| l.strip_prefix("Content-Length: ").and_then(|v| v.trim().parse::<usize>().ok())).unwrap_or(0);
            if buf.len() >= h + 4 + len {
                break (head, String::from_utf8_lossy(&buf[h + 4..h + 4 + len]).into_owned());
            }
        }
    };
    let action =
        head.lines().find_map(|l| l.strip_prefix("SOAPAction: ")).and_then(|v| v.trim_matches('"').split('#').nth(1)).map(str::to_owned);
    let (resp, hang) = {
        let mut s = lock(&st);
        let igd = s.b.upnp;
        let service = if igd == Some(Igd::V2) { upnp::SERVICES[0] } else { upnp::SERVICES[1] };
        match action {
            // 共享机器上别的进程会连进回环上复用的临时端口（实测见过外来的 `GET /`）：只记、只答描述的路径
            None if !head.starts_with("GET /rootDesc.xml ") => ("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_owned(), false),
            None => {
                s.http.push(head.lines().next().unwrap_or("").to_owned());
                let cu = s.b.control_url.clone().unwrap_or_else(|| "ctl/IPConn".into());
                let desc = format!(
                    "<?xml version=\"1.0\"?><root><device><deviceList><device><serviceList><service>\
                     <serviceType>{service}</serviceType><controlURL>{cu}</controlURL></service></serviceList></device>\
                     </deviceList></device></root>"
                );
                (format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{desc}", desc.len()), false)
            }
            Some(a) => {
                s.http.push(a.clone());
                let arg = |k: &str| upnp::xml_text(&body, k).unwrap_or("").to_owned();
                if s.b.soap_hang {
                    (String::new(), true)
                } else if s.b.soap_oversize {
                    let big = "x".repeat(100 * 1024);
                    (format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{big}", big.len()), false)
                } else {
                    let ext: u16 = arg("NewExternalPort").parse().unwrap_or(0);
                    let lease: u32 = arg("NewLeaseDuration").parse().unwrap_or(0);
                    let (client, iport) = (arg("NewInternalClient"), arg("NewInternalPort").parse::<u16>().unwrap_or(0));
                    if a != "GetExternalIPAddress" {
                        s.upnp_log.push((a.clone(), ext, lease));
                    }
                    let readd = s.b.conflict_readd;
                    match a.as_str() {
                        "GetExternalIPAddress" => {
                            let ip = s.b.ext_ip.unwrap_or(EXT_IP);
                            (soap_ok(&a, service, &format!("<NewExternalIPAddress>{ip}</NewExternalIPAddress>")), false)
                        }
                        "AddAnyPortMapping" | "AddPortMapping" if s.b.permanent_only && lease != 0 => (soap_err(725), false),
                        "AddAnyPortMapping" if igd == Some(Igd::V2) => {
                            let p = s.alloc(iport, ext);
                            s.upnp_live.insert(p, (client, iport, lease));
                            (soap_ok(&a, service, &format!("<NewReservedPort>{p}</NewReservedPort>")), false)
                        }
                        "AddPortMapping" => {
                            assert_eq!(client, "127.0.0.1");
                            assert_eq!(arg("NewProtocol"), "UDP");
                            if s.upnp_live.get(&ext).is_some_and(|(c, ip, _)| *c != client || *ip != iport || readd) {
                                (soap_err(718), false)
                            } else {
                                s.upnp_live.insert(ext, (client, iport, lease));
                                s.maps.insert(iport, ext);
                                (soap_ok(&a, service, ""), false)
                            }
                        }
                        "DeletePortMapping" if s.b.slow_delete => (String::new(), true),
                        "DeletePortMapping" => {
                            s.upnp_live.remove(&ext);
                            s.maps.retain(|_, v| *v != ext);
                            (soap_ok(&a, service, ""), false)
                        }
                        "GetSpecificPortMappingEntry" => match (s.b.entry_err, s.upnp_live.get(&ext)) {
                            (Some(code), _) => (soap_err(code), false),
                            (None, Some((c, ip, l))) => {
                                let inner = format!(
                                    "<NewInternalPort>{ip}</NewInternalPort><NewInternalClient>{c}</NewInternalClient>\
                                     <NewEnabled>1</NewEnabled><NewPortMappingDescription>x</NewPortMappingDescription>\
                                     <NewLeaseDuration>{l}</NewLeaseDuration>"
                                );
                                (soap_ok(&a, service, &inner), false)
                            }
                            (None, None) => (soap_err(714), false),
                        },
                        _ => (soap_err(401), false),
                    }
                }
            }
        }
    };
    if hang {
        sleep(Duration::from_secs(30)).await;
        return;
    }
    let _ = c.write_all(resp.as_bytes()).await;
    let _ = c.shutdown().await;
}

/// 回环上的 [`PmNet`]：默认路由是 127.0.0.1（网卡 `lo`），UDP 绑 127.0.0.1。
struct LoopNet;

#[async_trait::async_trait]
impl PmNet for LoopNet {
    fn default_routes(&self) -> std::io::Result<Vec<(Ipv4Addr, String)>> {
        Ok(vec![(LO, "lo".into())])
    }
    async fn udp(&self) -> std::io::Result<Box<dyn PmUdp>> {
        SystemPmNet::udp_on(LO).await
    }
    async fn tcp(&self, to: SocketAddr) -> std::io::Result<Box<dyn PmStream>> {
        Ok(Box::new(tokio::net::TcpStream::connect(to).await?))
    }
}

fn cfg(gw: &FakeGw) -> PortmapCfg {
    PortmapCfg {
        enabled: true,
        lease: Duration::from_secs(60),
        rto: ms(40),
        sends: 3,
        ssdp_wait: ms(400),
        http_timeout: ms(500),
        backoff: Duration::from_secs(1),
        backoff_max: Duration::from_secs(4),
        release_wait: ms(500),
        poll_every: ms(200),
        pcp_port: gw.udp_port,
        ssdp_port: gw.ssdp_port,
        net: Some(Arc::new(LoopNet)),
        ..PortmapCfg::default()
    }
}

/// 没绑网卡、系统出口是 `lo`（默认路由在 `lo` 上）。
fn start(c: PortmapCfg) -> (Portmap, Arc<FakeNetEnv>) {
    let env = FakeNetEnv::new(vec![ifa("lo", "127.0.0.1", 8)]);
    env.set_routes(Some("lo"), None, vec![]);
    let pm = Portmap::start(c, env.clone(), PORT, opts(None));
    (pm, env)
}

fn opts(bound: Option<&str>) -> PickOpts {
    PickOpts { bound: bound.map(str::to_owned), excluded: excl(), allow_loopback: true, egress_probe: None }
}

async fn wait_for(what: &str, limit: Duration, pm: &Portmap, f: impl Fn(&PortmapSnapshot) -> bool) -> PortmapSnapshot {
    let end = Instant::now() + limit;
    loop {
        let s = pm.snapshot();
        if f(&s) {
            return s;
        }
        assert!(Instant::now() < end, "timeout waiting: {what}: {s:?}");
        sleep(ms(20)).await;
    }
}

async fn mapped(pm: &Portmap, what: &str) -> PmMapping {
    wait_for(what, Duration::from_secs(10), pm, |s| s.status == PmStatus::Mapped).await.mapping.unwrap()
}

#[tokio::test]
async fn portmap_pcp_first() {
    timeout(Duration::from_secs(20), async {
        let gw = FakeGw::start(Behave { pcp: true, pmp: true, upnp: Some(Igd::V1), ..Behave::default() }).await;
        let (pm, _env) = start(cfg(&gw));
        let m = mapped(&pm, "pcp").await;
        assert_eq!((m.proto, *m.external.ip(), m.internal), (Proto::Pcp, EXT_IP, SocketAddrV4::new(LO, PORT)));
        assert_eq!(m.external.port(), PORT, "建议的外部端口 = 内部端口，假网关照给");
        assert_eq!(m.lifetime, Duration::from_secs(60));
        assert!(m.usable());
        assert_eq!(pm.external(), Some(m.external), "拿到的当候选报");
        let s = gw.st();
        assert_eq!((s.pcp_maps, s.pmp_addr, s.ssdp), (1, 0, 0), "PCP 成了就不再试别的");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn portmap_falls_back_to_natpmp_then_upnp() {
    timeout(Duration::from_secs(30), async {
        // PCP 回「不支持的版本」（只会 NAT-PMP 的网关）：当场换 NAT-PMP
        let gw = FakeGw::start(Behave { pcp_says_pmp: true, pmp: true, ..Behave::default() }).await;
        // 重传间隔放到 300ms（PCP 超时要 2.1 秒）：1 秒内拿到就说明没等 PCP 超时
        let (pm, _env) = start(PortmapCfg { rto: ms(300), ..cfg(&gw) });
        let t0 = Instant::now();
        let m = mapped(&pm, "nat-pmp").await;
        assert_eq!((m.proto, m.external), (Proto::NatPmp, SocketAddrV4::new(EXT_IP, PORT)));
        assert!(t0.elapsed() < Duration::from_secs(1), "不等 PCP 超时：{:?}", t0.elapsed());
        drop(pm);
        // PCP、NAT-PMP 都不回：UPnP（IGDv1 用 AddPortMapping，IGDv2 用 AddAnyPortMapping）
        for (igd, action) in [(Igd::V1, "AddPortMapping"), (Igd::V2, "AddAnyPortMapping")] {
            let gw = FakeGw::start(Behave { upnp: Some(igd), ..Behave::default() }).await;
            let (pm, _env) = start(cfg(&gw));
            let m = mapped(&pm, "upnp").await;
            assert_eq!((m.proto, m.external), (Proto::Upnp, SocketAddrV4::new(EXT_IP, PORT)), "{igd:?}");
            let s = gw.st();
            assert_eq!(s.http, vec!["GET /rootDesc.xml HTTP/1.1".to_string(), "GetExternalIPAddress".into(), action.into()], "{igd:?}");
            assert!(s.ssdp >= 1);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn portmap_renews_and_follows_new_address() {
    timeout(Duration::from_secs(30), async {
        // PCP 的假网关照 RFC 6887 认 nonce：续约换了 nonce 就被拒
        for b in [
            Behave { pcp: true, check_nonce: true, ..Behave::default() },
            Behave { pmp: true, ..Behave::default() },
            Behave { upnp: Some(Igd::V1), ..Behave::default() },
        ] {
            let gw = FakeGw::start(b).await;
            // 租期 2 秒：每 1 秒续一次
            let (pm, _env) = start(PortmapCfg { lease: Duration::from_secs(2), ..cfg(&gw) });
            let m = mapped(&pm, "first").await;
            let t0 = Instant::now();
            wait_for("renewed twice", Duration::from_secs(5), &pm, |s| s.renewals >= 2).await;
            let took = t0.elapsed();
            assert!(took >= ms(1900) && took < ms(3500), "{:?}: 按租期的一半续：{took:?}", m.proto);
            assert_eq!(pm.snapshot().mapping, Some(m), "续约拿到的一样");
            // 网关续约时给了别的外部 IP（运营商换了地址）：跟着换
            let ip2 = Ipv4Addr::new(203, 0, 113, 78);
            gw.set(|b| b.ext_ip = Some(ip2));
            let s = wait_for("new ip", Duration::from_secs(3), &pm, |s| s.mapping.is_some_and(|x| *x.external.ip() == ip2)).await;
            assert_eq!(s.status, PmStatus::Mapped);
            assert_eq!(pm.external(), Some(SocketAddrV4::new(ip2, PORT)), "{:?}", m.proto);
            // PCP / NAT-PMP：网关续约时给了别的外部端口，也跟着换
            if m.proto != Proto::Upnp {
                gw.set(|b| b.force_port = Some(4444));
                wait_for("new port", Duration::from_secs(3), &pm, |s| s.mapping.is_some_and(|x| x.external.port() == 4444)).await;
                assert_eq!(pm.external(), Some(SocketAddrV4::new(ip2, 4444)), "{:?}", m.proto);
            }
            assert_eq!(gw.st().nonce_rejects, 0, "{:?}: 续约用的是同一个 nonce", m.proto);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn portmap_gateway_restart_remaps() {
    timeout(Duration::from_secs(30), async {
        for b in [Behave { pcp: true, ..Behave::default() }, Behave { pmp: true, ..Behave::default() }] {
            let gw = FakeGw::start(b).await;
            // 租期一小时，但 PCP / NAT-PMP 最多隔 refresh_max 就重发：网关重启丢了映射，最晚这么久重新建上
            let (pm, _env) = start(PortmapCfg { lease: Duration::from_secs(3600), refresh_max: Duration::from_secs(1), ..cfg(&gw) });
            let m = mapped(&pm, "first").await;
            assert_eq!(gw.mapped(), Some(PORT));
            gw.restart();
            assert_eq!(gw.mapped(), None);
            let t0 = Instant::now();
            while gw.mapped().is_none() {
                assert!(t0.elapsed() < Duration::from_secs(3), "{:?}: 网关重启后没重新要", m.proto);
                sleep(ms(20)).await;
            }
            assert!(t0.elapsed() < ms(1500), "{:?}: {:?}", m.proto, t0.elapsed());
            assert_eq!(pm.snapshot().mapping.map(|x| x.external), Some(m.external), "建议原来的端口，网关照给");
        }
        // UPnP：续约（租期的一半）时 AddPortMapping 重新建上
        let gw = FakeGw::start(Behave { upnp: Some(Igd::V1), ..Behave::default() }).await;
        let (pm, _env) = start(PortmapCfg { lease: Duration::from_secs(2), ..cfg(&gw) });
        mapped(&pm, "upnp").await;
        gw.restart();
        let t0 = Instant::now();
        while gw.mapped().is_none() {
            assert!(t0.elapsed() < Duration::from_secs(3), "upnp: 网关重启后没重新要");
            sleep(ms(20)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn portmap_unsupported_backs_off() {
    timeout(Duration::from_secs(30), async {
        // 网关什么都不回
        let gw = FakeGw::start(Behave::default()).await;
        let (pm, _env) = start(cfg(&gw));
        let s = wait_for("unsupported", Duration::from_secs(5), &pm, |s| s.status == PmStatus::Unsupported).await;
        assert_eq!((s.failures, s.mapping), (1, None));
        assert_eq!(pm.external(), None);
        // 退避 1 秒里不再扫；之后再扫一轮，退避翻倍
        let t1 = Instant::now();
        sleep(ms(500)).await;
        assert_eq!(pm.snapshot().failures, 1, "退避期间不扫");
        wait_for("second round", Duration::from_secs(5), &pm, |s| s.failures == 2).await;
        let gap = t1.elapsed();
        assert!(gap >= ms(900), "再扫的一轮在退避之后：{gap:?}");
        let t2 = Instant::now();
        wait_for("third round", Duration::from_secs(8), &pm, |s| s.failures == 3).await;
        assert!(t2.elapsed() >= ms(1900), "退避翻倍：{:?}", t2.elapsed());
        // 网关后来支持了：下一轮拿到（退避到点才试）
        gw.set(|b| b.pmp = true);
        let m = mapped(&pm, "later").await;
        assert_eq!(m.proto, Proto::NatPmp);
        assert_eq!(pm.snapshot().failures, 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn portmap_release_deletes() {
    timeout(Duration::from_secs(30), async {
        for b in [
            Behave { pcp: true, ..Behave::default() },
            Behave { pmp: true, ..Behave::default() },
            Behave { upnp: Some(Igd::V2), ..Behave::default() },
        ] {
            let gw = FakeGw::start(b).await;
            let (pm, _env) = start(cfg(&gw));
            let m = mapped(&pm, "mapped").await;
            assert!(gw.mapped().is_some());
            let t0 = Instant::now();
            pm.release().await;
            assert!(t0.elapsed() < Duration::from_secs(1), "{:?}: {:?}", m.proto, t0.elapsed());
            assert_eq!(gw.mapped(), None, "{:?}: 关的时候删了", m.proto);
            {
                let s = gw.st();
                match m.proto {
                    Proto::Pcp => assert_eq!(s.pcp_deletes, 1),
                    Proto::NatPmp => assert_eq!(s.pmp_deletes, 1),
                    Proto::Upnp => assert_eq!(s.http.last().map(String::as_str), Some("DeletePortMapping")),
                }
            }
            let snap = pm.snapshot();
            assert_eq!((snap.status, snap.mapping), (PmStatus::Closed, None));
            assert_eq!(pm.external(), None);
            pm.release().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn portmap_drops_bogus_replies() {
    timeout(Duration::from_secs(30), async {
        // 每个真回应之前：超长的（外部端口 3333）、不是给这个请求的（2222）、从别的端口发来的（1111）
        for b in [Behave { pcp: true, garbage: true, ..Behave::default() }, Behave { pmp: true, garbage: true, ..Behave::default() }] {
            let gw = FakeGw::start(b).await;
            let (pm, _env) = start(cfg(&gw));
            let m = mapped(&pm, "mapped despite garbage").await;
            assert_eq!(m.external, SocketAddrV4::new(EXT_IP, PORT), "{:?}", m.proto);
            let s = pm.snapshot();
            assert!(s.dropped >= 3, "{:?}: {s:?}", m.proto);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn portmap_upnp_refuses_urls_off_the_gateway_lan() {
    timeout(Duration::from_secs(30), async {
        let port = |gw: &FakeGw| gw.http_port;
        // LOCATION 指到别处（别的网段、写主机名）：不连；controlURL 指到别处：不调 SOAP
        for (loc, cu) in [
            (Some("http://192.0.2.1:{p}/rootDesc.xml"), None),
            (Some("http://localhost:{p}/rootDesc.xml"), None),
            (None, Some("http://192.0.2.1:{p}/ctl")),
        ] {
            let gw = FakeGw::start(Behave { upnp: Some(Igd::V1), ..Behave::default() }).await;
            let p = port(&gw).to_string();
            gw.set(|b| {
                b.location = loc.map(|s| s.replace("{p}", &p));
                b.control_url = cu.map(|s| s.replace("{p}", &p));
            });
            let (pm, _env) = start(cfg(&gw));
            let s = wait_for("unsupported", Duration::from_secs(5), &pm, |s| s.status == PmStatus::Unsupported).await;
            let st = gw.st();
            assert!(st.ssdp >= 1);
            if loc.is_some() {
                assert!(st.http.is_empty(), "LOCATION {loc:?} 不该去连：{:?}", st.http);
                assert!(s.dropped >= 1);
            } else {
                assert_eq!(st.http, vec!["GET /rootDesc.xml HTTP/1.1".to_string()], "controlURL 指到别处，不该调 SOAP");
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn portmap_upnp_soap_limits() {
    timeout(Duration::from_secs(30), async {
        for (big, hang) in [(true, false), (false, true)] {
            let gw = FakeGw::start(Behave { upnp: Some(Igd::V1), soap_oversize: big, soap_hang: hang, ..Behave::default() }).await;
            let (pm, _env) = start(cfg(&gw));
            let t0 = Instant::now();
            wait_for("unsupported", Duration::from_secs(5), &pm, |s| s.status == PmStatus::Unsupported).await;
            // PCP、NAT-PMP 各约 280ms，SSDP 很快，描述，一次 SOAP（不回的按 500ms 的总时长放弃）
            assert!(t0.elapsed() < Duration::from_secs(3), "big={big} hang={hang}: {:?}", t0.elapsed());
            assert_eq!(gw.st().http.last().map(String::as_str), Some("GetExternalIPAddress"));
            assert_eq!(pm.external(), None);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn portmap_gateway_change_drops_mapping() {
    timeout(Duration::from_secs(20), async {
        let gw = FakeGw::start(Behave { pcp: true, ..Behave::default() }).await;
        let (pm, env) = start(cfg(&gw));
        mapped(&pm, "mapped").await;
        // 网卡没了（换网络）：找不到网关，映射马上不再报；连续两轮没有网关（`poll_every` 200ms 一轮）丢掉，网关 IP 没变（新的是
        // 「没有」），尽力删一次（这里删得到）；回来了重新要
        env.set(vec![]);
        let s = wait_for("no gateway", Duration::from_secs(3), &pm, |s| s.status == PmStatus::NoGateway).await;
        assert_eq!((s.mapping, s.gateway), (None, None));
        assert_eq!(pm.external(), None);
        let t0 = Instant::now();
        while gw.st().pcp_deletes == 0 {
            assert!(t0.elapsed() < Duration::from_secs(5), "连续两轮没有网关：该删");
            sleep(ms(20)).await;
        }
        env.set(vec![ifa("lo", "127.0.0.1", 8)]);
        mapped(&pm, "back").await;
        let st = gw.st();
        // 删除按 `rto` 重传，线程卡住时假网关可能收到不止一次
        assert!(st.pcp_maps == 2 && st.pcp_deletes >= 1, "maps {}, deletes {}", st.pcp_maps, st.pcp_deletes);
    })
    .await
    .unwrap();
}

/// chunked 的块长写成接近 usize::MAX：`dechunk` 里 `end + 2` 不能溢出（debug 是加法溢出 panic，release 回绕成 0
/// 以后切片越界 panic）。期望：返回 `Err(BadHttp)` 或「还没收全」，不 panic。
#[test]
fn portmap_dechunk_huge_size_no_panic() {
    // body = "ffffffffffffffec\r\n"：p = 18，size = usize::MAX - 19，end = usize::MAX - 1，checked_add 过了，end + 2 溢出
    let r: &[u8] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffec\r\n";
    let got = std::panic::catch_unwind(|| upnp::parse_http(r, false));
    assert!(matches!(got, Ok(Err(_)) | Ok(Ok(None))), "parse_http panicked on a hostile chunk size");
}

/// LOCATION 指向的（局域网里的）HTTP 服务回上面那个块长：修之前后台任务 panic 死掉，状态停在 `probing`，
/// `release()` 等满 5 秒兜底。期望：这一轮算失败（`unsupported`）、`release()` 1 秒内返回。
#[tokio::test]
async fn portmap_hostile_chunk_is_a_failed_round() {
    timeout(Duration::from_secs(30), async {
        let evil = TcpListener::bind((LO, 0)).await.unwrap();
        let ep = evil.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut c, _)) = evil.accept().await else { return };
                tokio::spawn(async move {
                    let mut b = [0u8; 4096];
                    let _ = c.read(&mut b).await;
                    let _ = c.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffec\r\n").await;
                    sleep(Duration::from_secs(20)).await;
                });
            }
        });
        let gw = FakeGw::start(Behave {
            upnp: Some(Igd::V1),
            location: Some(format!("http://127.0.0.1:{ep}/rootDesc.xml")),
            ..Behave::default()
        })
        .await;
        let (pm, _env) = start(cfg(&gw));
        let end = Instant::now() + Duration::from_secs(5);
        let mut st = pm.snapshot();
        while Instant::now() < end && st.status != PmStatus::Unsupported {
            sleep(ms(50)).await;
            st = pm.snapshot();
        }
        let t0 = Instant::now();
        pm.release().await;
        let took = t0.elapsed();
        srv.abort();
        assert!(
            st.status == PmStatus::Unsupported && took < Duration::from_secs(1),
            "status after 5 s = {:?}; release took {took:?}",
            st.status
        );
    })
    .await
    .unwrap();
}

/// 后台任务 panic 了（兜底）：状态改成 `closed`、没有映射，`release()` 不用等 5 秒的兜底。
#[tokio::test]
async fn portmap_task_panic_marks_closed() {
    struct PanicNet;
    #[async_trait::async_trait]
    impl PmNet for PanicNet {
        fn default_routes(&self) -> std::io::Result<Vec<(Ipv4Addr, String)>> {
            panic!("injected: default_routes")
        }
        async fn udp(&self) -> std::io::Result<Box<dyn PmUdp>> {
            Err(std::io::Error::other("unused"))
        }
        async fn tcp(&self, _to: SocketAddr) -> std::io::Result<Box<dyn PmStream>> {
            Err(std::io::Error::other("unused"))
        }
    }
    timeout(Duration::from_secs(30), async {
        let c = PortmapCfg { enabled: true, net: Some(Arc::new(PanicNet)), ..PortmapCfg::default() };
        let (pm, _env) = start(c);
        let s = wait_for("closed after panic", Duration::from_secs(5), &pm, |s| s.status == PmStatus::Closed).await;
        assert_eq!(s.mapping, None);
        assert_eq!(pm.external(), None);
        let t0 = Instant::now();
        pm.release().await;
        assert!(t0.elapsed() < Duration::from_secs(1), "release took {:?}", t0.elapsed());
    })
    .await
    .unwrap();
}

// ───────────── 释放等待、租期、端口冲突和出口网卡的用例 ─────────────

/// 网关不回删映射（PCP / NAT-PMP 寿命 0、UPnP `DeletePortMapping`）时，`release()` 最多等 `release_wait`。
/// 不限时的话 PCP / NAT-PMP 要等完 6 次重传（约 2.5 秒）、UPnP 要等满 HTTP 的 2 秒。
#[tokio::test]
async fn portmap_release_bounded_when_delete_hangs() {
    timeout(Duration::from_secs(30), async {
        for b in [
            Behave { pcp: true, slow_delete: true, ..Behave::default() },
            Behave { pmp: true, slow_delete: true, ..Behave::default() },
            Behave { upnp: Some(Igd::V1), slow_delete: true, ..Behave::default() },
        ] {
            let gw = FakeGw::start(b).await;
            let upnp = gw.st().b.upnp.is_some();
            // PCP / NAT-PMP 的删除一共发 6 次（40ms 起翻倍，约 2.5 秒）；UPnP 前面的 PCP、NAT-PMP 照常 3 次、HTTP 等 2 秒
            let sends = if upnp { 3 } else { 6 };
            let c = PortmapCfg { sends, http_timeout: Duration::from_secs(2), release_wait: ms(200), ..cfg(&gw) };
            let (pm, _env) = start(c);
            let m = mapped(&pm, "mapped").await;
            let t0 = Instant::now();
            pm.release().await;
            let took = t0.elapsed();
            assert!(took < Duration::from_secs(1), "{:?}: release 等了 {took:?}", m.proto);
            let s = gw.st();
            let asked = match m.proto {
                Proto::Pcp => s.pcp_deletes,
                Proto::NatPmp => s.pmp_deletes,
                Proto::Upnp => s.upnp_log.iter().filter(|(a, _, _)| a == "DeletePortMapping").count() as u32,
            };
            assert!(asked >= 1, "{:?}: 删除发出去了", m.proto);
            assert_eq!(pm.snapshot().status, PmStatus::Closed);
        }
    })
    .await
    .unwrap();
}

/// 两层 NAT 的里层路由器给的外部地址是私网的：快照里看得到，不当候选报。
#[tokio::test]
async fn portmap_private_external_not_reported() {
    timeout(Duration::from_secs(20), async {
        let gw = FakeGw::start(Behave { pmp: true, ext_ip: Some(Ipv4Addr::new(10, 0, 0, 1)), ..Behave::default() }).await;
        let (pm, _env) = start(cfg(&gw));
        let m = mapped(&pm, "mapped").await;
        assert_eq!(m.external, SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), PORT));
        assert!(!m.usable());
        assert_eq!(pm.external(), None, "私网外部地址不报");
    })
    .await
    .unwrap();
}

/// UPnP 网关只给永久租期（725）的不要，这一轮按不支持算（退避），路由器上不留映射。
#[tokio::test]
async fn portmap_upnp_permanent_only_refused() {
    timeout(Duration::from_secs(20), async {
        let gw = FakeGw::start(Behave { upnp: Some(Igd::V1), permanent_only: true, ..Behave::default() }).await;
        let (pm, _env) = start(cfg(&gw));
        let s = wait_for("unsupported", Duration::from_secs(5), &pm, |s| s.status == PmStatus::Unsupported).await;
        assert!(s.failures >= 1 && s.mapping.is_none(), "{s:?}");
        assert_eq!(pm.external(), None);
        assert_eq!(gw.upnp_ports(), Vec::<u16>::new(), "路由器上没有映射");
        let st = gw.st();
        assert!(st.upnp_log.iter().any(|(a, _, l)| a == "AddPortMapping" && *l == 60), "{:?}", st.upnp_log);
        assert!(!st.upnp_log.iter().any(|(a, _, l)| a.starts_with("Add") && *l == 0), "没有改要永久租期：{:?}", st.upnp_log);
    })
    .await
    .unwrap();
}

/// 要的租期按秒取整、至少 1 秒。配成不到 1 秒也不会发 `NewLeaseDuration` 0（UPnP 的 0 是永久）。
#[tokio::test]
async fn portmap_upnp_lease_never_zero() {
    timeout(Duration::from_secs(20), async {
        let gw = FakeGw::start(Behave { upnp: Some(Igd::V1), ..Behave::default() }).await;
        let (pm, _env) = start(PortmapCfg { lease: ms(500), ..cfg(&gw) });
        let m = mapped(&pm, "mapped").await;
        assert_eq!(m.lifetime, Duration::from_secs(1));
        assert_eq!(gw.st().upnp_log.first().map(|(a, _, l)| (a.clone(), *l)), Some(("AddPortMapping".to_string(), 1)));
    })
    .await
    .unwrap();
}

/// 续约时原来的端口冲突（718），而路由器上那条还记在本机名下（有的路由器重复加同一条也回 718）：先删掉、再要同一个
/// 端口。不删的话（修之前）换一个随机端口，原来那条没人续、留在路由器上。
#[tokio::test]
async fn portmap_upnp_renewal_conflict_deletes_own_entry() {
    timeout(Duration::from_secs(20), async {
        let gw = FakeGw::start(Behave { upnp: Some(Igd::V1), conflict_readd: true, ..Behave::default() }).await;
        let (pm, _env) = start(PortmapCfg { lease: Duration::from_secs(2), ..cfg(&gw) });
        let m = mapped(&pm, "first").await;
        assert_eq!(m.external.port(), PORT);
        wait_for("renewed twice", Duration::from_secs(5), &pm, |s| s.renewals >= 2).await;
        // 每秒一次「删、加」：赶上中间那一下时路由器上一条都没有，所以只断言没有别的端口
        assert!(gw.upnp_ports().iter().all(|p| *p == PORT), "路由器上只有本机那一条：{:?}", gw.upnp_ports());
        assert_eq!(pm.external(), Some(SocketAddrV4::new(EXT_IP, PORT)), "外部地址不变");
        let st = gw.st();
        let log: Vec<(&str, u16)> = st.upnp_log.iter().map(|(a, p, _)| (a.as_str(), *p)).collect();
        let seq = [("AddPortMapping", PORT), ("GetSpecificPortMappingEntry", PORT), ("DeletePortMapping", PORT), ("AddPortMapping", PORT)];
        assert!(log.windows(4).any(|w| w == seq), "{log:?}");
    })
    .await
    .unwrap();
}

/// 端口冲突的边界：冲突的端口记在别人名下（第一次要、或者路由器重启后被别人占了）时不删别人的，换随机端口。本机 IP、但内部端口
/// 不一样的（本机别的程序要的）也是别人的（变异检查：只比 IP 会把它删掉）。
#[tokio::test]
async fn portmap_upnp_conflict_with_other_client_not_deleted() {
    timeout(Duration::from_secs(30), async {
        // 第一次要就冲突：不查、不删，直接换端口
        let gw = FakeGw::start(Behave { upnp: Some(Igd::V1), ..Behave::default() }).await;
        gw.steal(PORT, "127.0.0.9", PORT);
        let (pm, _env) = start(cfg(&gw));
        let m = mapped(&pm, "first").await;
        assert_ne!(m.external.port(), PORT);
        assert_eq!((gw.upnp_count("DeletePortMapping"), gw.upnp_count("GetSpecificPortMappingEntry")), (0, 0));
        assert_eq!(gw.st().upnp_live.get(&PORT).map(|e| e.0.clone()), Some("127.0.0.9".to_string()));
        drop(pm);
        // 续约时冲突、那条已经是别人的：查一下、不删，换端口
        let gw = FakeGw::start(Behave { upnp: Some(Igd::V1), ..Behave::default() }).await;
        let (pm, _env) = start(PortmapCfg { lease: Duration::from_secs(2), ..cfg(&gw) });
        assert_eq!(mapped(&pm, "first").await.external.port(), PORT);
        gw.steal(PORT, "127.0.0.9", PORT);
        let s = wait_for("moved", Duration::from_secs(5), &pm, |s| s.mapping.is_some_and(|x| x.external.port() != PORT)).await;
        assert_eq!(s.status, PmStatus::Mapped);
        assert_eq!(gw.upnp_count("DeletePortMapping"), 0, "不删别人的映射");
        assert_eq!(gw.upnp_count("GetSpecificPortMappingEntry"), 1);
        assert_eq!(gw.st().upnp_live.get(&PORT).map(|e| e.0.clone()), Some("127.0.0.9".to_string()));
        drop(pm);
        // 续约时冲突、那条记在本机 IP 的另一个内部端口名下：也不删，换端口
        let gw = FakeGw::start(Behave { upnp: Some(Igd::V1), ..Behave::default() }).await;
        let (pm, _env) = start(PortmapCfg { lease: Duration::from_secs(2), ..cfg(&gw) });
        assert_eq!(mapped(&pm, "first").await.external.port(), PORT);
        gw.steal(PORT, "127.0.0.1", PORT + 1);
        wait_for("moved", Duration::from_secs(5), &pm, |s| s.mapping.is_some_and(|x| x.external.port() != PORT)).await;
        assert_eq!(gw.upnp_count("DeletePortMapping"), 0, "内部端口不一样：不是本机这条");
        assert_eq!(gw.st().upnp_live.get(&PORT).map(|e| (e.0.clone(), e.1)), Some(("127.0.0.1".to_string(), PORT + 1)));
    })
    .await
    .unwrap();
}

/// 续约 718，查不了冲突的那条是谁的（`GetSpecificPortMappingEntry` 出错），或者是本机的但删不掉
/// （`DeletePortMapping` 不回）：不删、也不换随机端口，这一轮算失败（马上从头再要一次，还是同一个端口，再不行按不支持退避）；
/// 路由器上只有本机原来那一条，等它过期以后就要得到。换随机端口的话原来那条就没人续、也没人删了。第三种：手里的是随机端口
/// （第一次要时内部端口被别人占了），重新要的时候也要这个随机端口，不是内部端口。租期放到一小时、用 `kick` 当场续约，不卡
/// 租期过半的时刻。
#[tokio::test]
async fn portmap_upnp_conflict_unsure_keeps_the_port() {
    timeout(Duration::from_secs(60), async {
        for (b, stolen) in [
            (Behave { entry_err: Some(501), ..Behave::default() }, false),
            (Behave { slow_delete: true, ..Behave::default() }, false),
            (Behave { entry_err: Some(501), ..Behave::default() }, true),
        ] {
            let unreadable = b.entry_err.is_some();
            let gw = FakeGw::start(Behave { upnp: Some(Igd::V1), conflict_readd: true, ..b }).await;
            if stolen {
                gw.steal(PORT, "127.0.0.9", PORT);
            }
            let (pm, _env) = start(PortmapCfg { lease: Duration::from_secs(3600), ..cfg(&gw) });
            let port = mapped(&pm, "first").await.external.port();
            assert_eq!(port == PORT, !stolen);
            // 当场续约 718 → 拿不准 / 删不掉 → 续约失败 → 马上从头再要（还是这个端口，又 718）→ 按不支持退避
            pm.kick();
            let s = wait_for("gave up", Duration::from_secs(15), &pm, |s| s.status == PmStatus::Unsupported).await;
            assert_eq!((s.mapping, pm.external()), (None, None));
            let st = gw.st();
            let adds: Vec<u16> = st.upnp_log.iter().filter(|(a, _, _)| a.starts_with("Add")).map(|(_, p, _)| *p).collect();
            let since: Vec<u16> = adds.iter().copied().skip_while(|p| *p != port).collect();
            assert!(since.len() >= 3 && since.iter().all(|p| *p == port), "case {unreadable}/{stolen}: 一直要同一个端口 {port}：{adds:?}");
            let deletes = st.upnp_log.iter().filter(|(a, _, _)| a == "DeletePortMapping").count();
            if unreadable {
                assert_eq!(deletes, 0, "查不了是谁的：不删");
            } else {
                assert!(deletes >= 1, "是本机的：删了（只是删不掉）");
            }
            let mut want = vec![port];
            if stolen {
                want.push(PORT);
                want.sort_unstable();
            }
            assert_eq!(st.upnp_live.keys().copied().collect::<Vec<_>>(), want, "case {unreadable}/{stolen}: 路由器上只有原来那些");
        }
    })
    .await
    .unwrap();
}

/// 默认路由（网关 IP）可以换的回环 [`PmNet`]。
struct SwitchNet(Mutex<Ipv4Addr>);

#[async_trait::async_trait]
impl PmNet for SwitchNet {
    fn default_routes(&self) -> std::io::Result<Vec<(Ipv4Addr, String)>> {
        Ok(vec![(*lock(&self.0), "lo".into())])
    }
    async fn udp(&self) -> std::io::Result<Box<dyn PmUdp>> {
        SystemPmNet::udp_on(LO).await
    }
    async fn tcp(&self, to: SocketAddr) -> std::io::Result<Box<dyn PmStream>> {
        Ok(Box::new(tokio::net::TcpStream::connect(to).await?))
    }
}

/// 丢掉映射时，网关 IP 没变、只是出口变了（VPN 打开，判成没有网关）的尽力删一次，不然要在路由器上留到
/// 租期过期；网关换了 IP 的不删（旧网关多半已经到不了）。
#[tokio::test]
async fn portmap_dropped_mapping_deleted_only_if_same_gateway() {
    timeout(Duration::from_secs(30), async {
        let gw = FakeGw::start(Behave { pcp: true, ..Behave::default() }).await;
        let net = Arc::new(SwitchNet(Mutex::new(LO)));
        let (pm, env) = start(PortmapCfg { net: Some(net.clone()), ..cfg(&gw) });
        mapped(&pm, "mapped").await;
        // 网关换成 127.0.0.2（那里没有网关，按不支持退避）：原来那条不删
        *lock(&net.0) = Ipv4Addr::new(127, 0, 0, 2);
        wait_for("new gateway", Duration::from_secs(5), &pm, |s| {
            s.gateway == Some(Ipv4Addr::new(127, 0, 0, 2)) && s.status == PmStatus::Unsupported
        })
        .await;
        assert_eq!(gw.st().pcp_deletes, 0, "网关换了：不删");
        // 换回来、重新要到；然后出口变成隧道（判没有网关），网关 IP 没变：删一次
        *lock(&net.0) = LO;
        mapped(&pm, "back").await;
        env.set_routes(Some("utun4"), None, vec![]);
        wait_for("egress is a tunnel", Duration::from_secs(5), &pm, |s| s.status == PmStatus::NoGateway).await;
        let t0 = Instant::now();
        while gw.st().pcp_deletes == 0 {
            assert!(t0.elapsed() < Duration::from_secs(5), "出口变了、网关没变：该删一次");
            sleep(ms(20)).await;
        }
        assert_eq!(gw.mapped(), None);
    })
    .await
    .unwrap();
}

/// UPnP 每 `refresh_max` 只读检查一次（`GetSpecificPortMappingEntry` + `GetExternalIPAddress`），
/// 没问题不往路由器写，两次检查至少隔 `refresh_max`；外部 IP 变了、路由器重启丢了映射、那条被别人占了（含本机 IP 的另一个内部
/// 端口）、检查本身出错，下一次检查当场续约。租期一小时（一半 = 30 分钟才续）、`refresh_max` 1 秒；HTTP 时限放到 3 秒，机器卡
/// 一下也不会把检查变成写。
#[tokio::test]
async fn portmap_upnp_checked_every_refresh_max() {
    timeout(Duration::from_secs(60), async {
        let gw = FakeGw::start(Behave { upnp: Some(Igd::V1), ..Behave::default() }).await;
        let c = PortmapCfg {
            lease: Duration::from_secs(3600),
            refresh_max: Duration::from_secs(1),
            http_timeout: Duration::from_secs(3),
            ..cfg(&gw)
        };
        let (pm, _env) = start(c);
        mapped(&pm, "first").await;
        let checks = |gw: &FakeGw| gw.upnp_count("GetSpecificPortMappingEntry");
        let t0 = Instant::now();
        while checks(&gw) < 3 {
            assert!(t0.elapsed() < Duration::from_secs(10), "没有定期检查：{:?}", gw.st().upnp_log);
            sleep(ms(20)).await;
        }
        assert_eq!(gw.upnp_count("AddPortMapping"), 1, "检查没问题就不写：{:?}", gw.st().upnp_log);
        assert_eq!(pm.snapshot().renewals, 0);
        // 检查之间至少隔 `refresh_max`（检查通过不更新时刻就成了背靠背的忙循环）。按实际过去的时间算上界：机器卡只会
        // 少查、不会多查
        let (c0, t1) = (checks(&gw), Instant::now());
        sleep(Duration::from_secs(3)).await;
        let n = checks(&gw) - c0;
        assert!(n <= t1.elapsed().as_secs() as usize + 2, "检查太密：{:?} 里 {n} 次", t1.elapsed());
        // 外部 IP 变了：检查发现、当场续约
        let ip2 = Ipv4Addr::new(203, 0, 113, 78);
        gw.set(|b| b.ext_ip = Some(ip2));
        wait_for("new ip", Duration::from_secs(5), &pm, |s| s.mapping.is_some_and(|x| *x.external.ip() == ip2)).await;
        assert_eq!(pm.external(), Some(SocketAddrV4::new(ip2, PORT)));
        // 路由器重启、映射没了：检查发现、重新加
        gw.restart();
        assert_eq!(gw.mapped(), None);
        let t0 = Instant::now();
        while gw.mapped().is_none() {
            assert!(t0.elapsed() < Duration::from_secs(5), "路由器重启后没重新加");
            sleep(ms(20)).await;
        }
        assert_eq!(gw.upnp_count("AddPortMapping"), 3);
        // 那条被别人占了（检查看到记在别人名下）：当场续约，718、是别人的，换端口，不删别人的
        gw.steal(PORT, "127.0.0.9", PORT);
        let s = wait_for("moved off", Duration::from_secs(10), &pm, |s| s.mapping.is_some_and(|x| x.external.port() != PORT)).await;
        assert_eq!(gw.upnp_count("DeletePortMapping"), 0);
        // 那条记在本机 IP 的另一个内部端口名下（本机别的程序）：检查也要看出不是这条（只比 IP 会当成没问题、不续）
        let r = s.mapping.map(|x| x.external.port()).unwrap_or_default();
        gw.steal(r, "127.0.0.1", PORT + 1);
        wait_for("moved off again", Duration::from_secs(10), &pm, |s| s.mapping.is_some_and(|x| x.external.port() != r)).await;
        assert_eq!(gw.upnp_count("DeletePortMapping"), 0);
        // 检查本身出错（`GetSpecificPortMappingEntry` 回 501）：当成要续约，走正常的 add，不删
        let before = pm.snapshot().renewals;
        gw.set(|b| b.entry_err = Some(501));
        wait_for("renewed after a failed check", Duration::from_secs(10), &pm, |s| s.renewals > before).await;
        assert_eq!(gw.upnp_count("DeletePortMapping"), 0);
    })
    .await
    .unwrap();
}

/// `kick`（直连的驱动报网络变化）时手里有映射就当场续一次，不等到点（`refresh_max` 60 秒）。三种协议都是。
#[tokio::test]
async fn portmap_kick_renews_now() {
    timeout(Duration::from_secs(30), async {
        for b in [
            Behave { pcp: true, ..Behave::default() },
            Behave { pmp: true, ..Behave::default() },
            Behave { upnp: Some(Igd::V1), ..Behave::default() },
        ] {
            let gw = FakeGw::start(b).await;
            let c = PortmapCfg { lease: Duration::from_secs(3600), refresh_max: Duration::from_secs(60), ..cfg(&gw) };
            let (pm, _env) = start(c);
            let m = mapped(&pm, "first").await;
            let asked = |gw: &FakeGw| {
                let s = gw.st();
                match m.proto {
                    Proto::Pcp => s.pcp_maps as usize,
                    Proto::NatPmp => s.pmp_maps as usize,
                    Proto::Upnp => s.upnp_log.iter().filter(|(a, _, _)| a == "AddPortMapping").count(),
                }
            };
            let before = asked(&gw);
            sleep(ms(500)).await;
            assert_eq!((asked(&gw), pm.snapshot().renewals), (before, 0), "{:?}: 没到点不续", m.proto);
            pm.kick();
            let s = wait_for("renewed on kick", Duration::from_secs(2), &pm, |s| s.renewals == 1).await;
            assert_eq!((asked(&gw), s.status), (before + 1, PmStatus::Mapped), "{:?}", m.proto);
            // 只续一次：之后几个 `poll_every`（200ms）醒来都不再续（变异检查：`kicked` 不复位就每次醒来都续）
            sleep(Duration::from_secs(1)).await;
            assert_eq!((asked(&gw), pm.snapshot().renewals), (before + 1, 1), "{:?}: kick 只续一次", m.proto);
        }
    })
    .await
    .unwrap();
}

/// 出口网卡的接线：没绑网卡时 `Runner` 拿系统发往公网的出口网卡（`NetEnv::route_iface(EGRESS_PROBE)`）去比主默认路由的网卡。
/// 分流全部公网的 TUN（128/1 走 utun4）、没有网关的 TUN 默认路由，都判没有网关、不和网关要映射；TUN 关了重新要。
/// 绑了网卡的不看系统出口。
#[tokio::test]
async fn portmap_no_gateway_while_egress_is_a_tunnel() {
    timeout(Duration::from_secs(20), async {
        let gw = FakeGw::start(Behave { pcp: true, ..Behave::default() }).await;
        let env = FakeNetEnv::new(vec![ifa("lo", "127.0.0.1", 8), ifa("utun4", "198.18.0.1", 16)]);
        env.set_routes(Some("lo"), None, vec![("128.0.0.0".parse().unwrap(), 1, "utun4")]);
        let pm = Portmap::start(cfg(&gw), env.clone(), PORT, opts(None));
        wait_for("no gateway", Duration::from_secs(3), &pm, |s| s.status == PmStatus::NoGateway).await;
        env.set_routes(Some("utun4"), None, vec![]);
        sleep(ms(600)).await;
        assert_eq!(pm.snapshot().status, PmStatus::NoGateway);
        assert_eq!(gw.st().pcp_maps, 0, "不和网关要映射");
        env.set_routes(Some("lo"), None, vec![]);
        mapped(&pm, "tunnel gone").await;
        drop(pm);
        // 绑了 lo：系统出口是 utun4 也照样用 lo 的网关
        env.set_routes(Some("utun4"), None, vec![]);
        let pm = Portmap::start(cfg(&gw), env.clone(), PORT, opts(Some("lo")));
        mapped(&pm, "bound").await;
        drop(pm);
        // 没绑网卡、出口查不到（没有默认路由、也没有能匹配的路由）：判没有网关
        env.set_routes(None, None, vec![]);
        let pm = Portmap::start(cfg(&gw), env.clone(), PORT, opts(None));
        wait_for("no egress", Duration::from_secs(3), &pm, |s| s.status == PmStatus::NoGateway).await;
        drop(pm);
        // 探测地址用第一个 IPv4 STUN 服务器：TUN 把保留段排除在外（文档地址走 lo），STUN 服务器走 utun4，判没有网关
        env.set_routes(Some("lo"), None, vec![("198.51.100.7".parse().unwrap(), 32, "utun4")]);
        let stun = PickOpts { egress_probe: Some(Ipv4Addr::new(198, 51, 100, 7)), ..opts(None) };
        let pm = Portmap::start(cfg(&gw), env.clone(), PORT, stun);
        wait_for("stun via tunnel", Duration::from_secs(3), &pm, |s| s.status == PmStatus::NoGateway).await;
        drop(pm);
        let pm = Portmap::start(cfg(&gw), env.clone(), PORT, opts(None));
        mapped(&pm, "probe is the doc address").await;
    })
    .await
    .unwrap();
}

/// 手里有映射时判成没有网关，头一轮只挂起：候选里马上撤掉，不删、不重新要；下一轮还是原来的网关就原样恢复
/// （不重新探测：PCP 假网关认 nonce，从头要会换 nonce 被拒、`renewals` 也不会加）；连续两轮没有网关才删。`poll_every` 放到一小时，
/// 轮次全靠 `kick` 推（`kick` 算网络变化，恢复的那一轮当场续一次），不靠时间窗。
#[tokio::test]
async fn portmap_no_gateway_once_is_debounced() {
    timeout(Duration::from_secs(30), async {
        let gw = FakeGw::start(Behave { pcp: true, check_nonce: true, ..Behave::default() }).await;
        let hour = Duration::from_secs(3600);
        let (pm, env) = start(PortmapCfg { lease: hour, poll_every: hour, ..cfg(&gw) });
        let m = mapped(&pm, "mapped").await;
        // 头一轮没有网关：挂起，不报、不删
        env.set(vec![]);
        pm.kick();
        let s = wait_for("parked", Duration::from_secs(5), &pm, |s| s.status == PmStatus::NoGateway).await;
        assert_eq!((s.mapping, pm.external()), (None, None), "挂起期间候选里没有映射");
        assert_eq!(gw.st().pcp_deletes, 0, "头一轮不删");
        // 下一轮回来了、还是同一个网关：原样恢复，当场续一次（同一个 nonce），不删、不从头要
        env.set(vec![ifa("lo", "127.0.0.1", 8)]);
        pm.kick();
        let s = wait_for("restored", Duration::from_secs(5), &pm, |s| s.status == PmStatus::Mapped && s.renewals == 1).await;
        assert_eq!((s.mapping.map(|x| x.external), pm.external()), (Some(m.external), Some(m.external)));
        {
            let st = gw.st();
            // PCP 按 `rto` 重传，线程卡住时假网关可能多收一次，`pcp_maps` 只看下限；「续约、不是从头要」靠 `renewals` 和 nonce
            assert!(
                st.pcp_maps >= 2 && (st.pcp_deletes, st.nonce_rejects) == (0, 0),
                "{:?}",
                (st.pcp_maps, st.pcp_deletes, st.nonce_rejects)
            );
        }
        // 连续两轮没有网关：头一轮挂起，下一轮删
        env.set(vec![]);
        pm.kick();
        wait_for("parked again", Duration::from_secs(5), &pm, |s| s.status == PmStatus::NoGateway).await;
        assert_eq!(gw.st().pcp_deletes, 0);
        pm.kick();
        let t0 = Instant::now();
        while gw.st().pcp_deletes == 0 {
            assert!(t0.elapsed() < Duration::from_secs(5), "连续两轮没有网关：该删");
            sleep(ms(20)).await;
        }
        assert_eq!((gw.mapped(), pm.external()), (None, None));
        // 回来了重新要；挂起的时候关节点：挂起的那条也删（按判成没有网关丢掉）
        env.set(vec![ifa("lo", "127.0.0.1", 8)]);
        pm.kick();
        mapped(&pm, "mapped again").await;
        env.set(vec![]);
        pm.kick();
        wait_for("parked before release", Duration::from_secs(5), &pm, |s| s.status == PmStatus::NoGateway).await;
        let before = gw.st().pcp_deletes;
        pm.release().await;
        let after = gw.st().pcp_deletes;
        assert!(after > before && gw.mapped().is_none(), "关的时候挂起的那条也删了：{before} → {after}");
    })
    .await
    .unwrap();
}

/// 网关 IP 没变、本机地址变了（家和咖啡馆的网关可能都是 192.168.1.1，其实已经换了网络）时，UPnP 删之前先用
/// `GetSpecificPortMappingEntry` 核对那条的内部地址和端口还是本机这条，是才删；记在别人名下、查不了的不删（IGDv1 删映射不核对是谁
/// 的）。核对加删一起最多等 `release_wait`（删除挂住时不限时，要等满 30 秒的 HTTP 时限）。SSDP 先关掉，丢掉以后重新要
/// 不到，路由器上的变化只来自删除；也免得用新地址去加（假网关只认 127.0.0.1）。
#[tokio::test]
async fn portmap_upnp_drop_deletes_only_own_entry() {
    timeout(Duration::from_secs(60), async {
        for case in ["others", "ours", "unreadable", "hangs"] {
            let gw = FakeGw::start(Behave { upnp: Some(Igd::V1), ..Behave::default() }).await;
            // `release_wait` 放到 3 秒（机器卡一下不会把「核对 + 删」截断）；删除挂住时 HTTP 要等 30 秒，下面只等 10 秒
            let c = PortmapCfg {
                lease: Duration::from_secs(3600),
                http_timeout: Duration::from_secs(30),
                release_wait: Duration::from_secs(3),
                ..cfg(&gw)
            };
            let (pm, env) = start(c);
            mapped(&pm, case).await;
            gw.set(|b| {
                b.upnp = None;
                b.entry_err = (case == "unreadable").then_some(501);
                b.slow_delete = case == "hangs";
            });
            if case == "others" {
                gw.steal(PORT, "127.0.0.9", PORT);
            }
            // 本机地址 127.0.0.1 → 127.0.0.2，网关还是 127.0.0.1
            env.set(vec![ifa("lo", "127.0.0.2", 8)]);
            wait_for("dropped, probed again", Duration::from_secs(10), &pm, |s| s.status == PmStatus::Unsupported).await;
            let deleted = case == "ours" || case == "hangs";
            assert_eq!(gw.upnp_count("DeletePortMapping"), usize::from(deleted), "{case}");
            assert_eq!(gw.upnp_count("GetSpecificPortMappingEntry"), 1, "{case}: 删之前核对一次");
            let left = gw.st().upnp_live.get(&PORT).map(|e| e.0.clone());
            let want = match case {
                "ours" => None,
                "others" => Some("127.0.0.9"),
                _ => Some("127.0.0.1"),
            };
            assert_eq!(left.as_deref(), want, "{case}");
        }
    })
    .await
    .unwrap();
}

/// 路由器不支持 `GetSpecificPortMappingEntry`、重加同一条又回 718 时，续约失败以后
/// 一直要原来的端口，过了一个租期也不换随机端口、不在路由器上多留一条，宁可拿不到映射（只有进程重启后才换端口）。假网关不让
/// 条目过期，就是「把有限期当永久存」的路由器：「过一个租期就换端口」在这上面每个租期会多留一条，所以不这么做。
#[tokio::test]
async fn portmap_upnp_unsure_conflict_keeps_the_port_past_a_lease() {
    timeout(Duration::from_secs(30), async {
        let gw = FakeGw::start(Behave { upnp: Some(Igd::V1), conflict_readd: true, entry_err: Some(401), ..Behave::default() }).await;
        let (pm, _env) = start(PortmapCfg { lease: Duration::from_secs(2), ..cfg(&gw) });
        assert_eq!(mapped(&pm, "first").await.external.port(), PORT);
        let t0 = Instant::now();
        // 1 秒续约失败 → 从头再要也失败（失败第 1 次）→ 退避 1 秒、2 秒再试：第 3 次开始时离最后一次加成功早过了 2 秒的租期
        while pm.snapshot().failures < 3 {
            assert!(gw.upnp_ports() == [PORT], "换了端口、路由器上多了一条：{:?}", gw.st().upnp_log);
            assert!(t0.elapsed() < Duration::from_secs(20), "没有按不支持退避：{:?}", pm.snapshot());
            sleep(ms(20)).await;
        }
        assert!(t0.elapsed() > Duration::from_secs(2), "过了一个租期：{:?}", t0.elapsed());
        assert_eq!((pm.snapshot().mapping, pm.external()), (None, None));
        let st = gw.st();
        let adds: Vec<u16> = st.upnp_log.iter().filter(|(a, _, _)| a.starts_with("Add")).map(|(_, p, _)| *p).collect();
        assert!(adds.len() >= 4 && adds.iter().all(|p| *p == PORT), "一直只要原来的端口：{adds:?}");
        assert_eq!(st.upnp_log.iter().filter(|(a, _, _)| a == "DeletePortMapping").count(), 0, "查不了是谁的：不删");
        assert_eq!(st.upnp_live.keys().copied().collect::<Vec<_>>(), [PORT], "路由器上只有原来那一条");
    })
    .await
    .unwrap();
}

/// 718 之后路由器说那个端口上没有映射（714）：再要一次同一个端口；还 718 就按别人的处理、换随机端口，不删。
#[tokio::test]
async fn portmap_upnp_conflict_then_no_entry_asks_once_more() {
    timeout(Duration::from_secs(20), async {
        let gw = FakeGw::start(Behave { upnp: Some(Igd::V1), conflict_readd: true, entry_err: Some(714), ..Behave::default() }).await;
        // HTTP 时限放到 3 秒：机器卡一下不会让某个请求超时、打乱下面精确比的请求序列
        let (pm, _env) = start(PortmapCfg { lease: Duration::from_secs(3600), http_timeout: Duration::from_secs(3), ..cfg(&gw) });
        assert_eq!(mapped(&pm, "first").await.external.port(), PORT);
        pm.kick();
        let s = wait_for("moved", Duration::from_secs(10), &pm, |s| s.mapping.is_some_and(|x| x.external.port() != PORT)).await;
        let r = s.mapping.map(|x| x.external.port()).unwrap_or_default();
        let st = gw.st();
        let log: Vec<(&str, u16)> = st.upnp_log.iter().map(|(a, p, _)| (a.as_str(), *p)).collect();
        let add = "AddPortMapping";
        assert_eq!(log, [(add, PORT), (add, PORT), ("GetSpecificPortMappingEntry", PORT), (add, PORT), (add, r)]);
    })
    .await
    .unwrap();
}

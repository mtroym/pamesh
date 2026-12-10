//! 候选（报 / 不报、临时地址、排除的网卡、截断、过滤、去重）和网络变化的比较。

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Duration;
use tokio::time::Instant;

use super::{ip, sa};
use crate::direct::cand::{
    MAX_CANDS, NetChangeReason, NetFingerprint, NetWatch, clean_peer, gather, gather_with_allowlist, host_ips, on_bound_if,
};
use crate::direct::filter::{Class, EXCLUDED_IFACES, Filter, allowlisted, excluded, select_hosts};
use crate::netenv::{IfAddr, V6Flags};
use crate::testkit::if_addr;
use crate::wire::json::CandKind;

fn excl() -> Vec<String> {
    EXCLUDED_IFACES.iter().map(|s| s.to_string()).collect()
}

fn v6(ifname: &str, a: &str, temporary: bool, deprecated: bool) -> IfAddr {
    let mut x = if_addr(ifname, a);
    x.v6 = Some(V6Flags { temporary, deprecated, ..V6Flags::default() });
    x
}

#[test]
fn each_class_reported_or_not() {
    // 报：全局单播 IPv6、ULA、IPv4 私网（三段）、公网
    let report = ["2001:db8::1", "fd00::1", "fc00::1", "10.0.0.2", "172.16.0.1", "192.168.1.5", "198.51.100.7"];
    // 不报：回环、未指定、组播、链路本地、CGN、Teredo、IPv4-mapped、IPv4-compatible、0/8、广播
    let skip = [
        "127.0.0.1",
        "::1",
        "0.0.0.0",
        "::",
        "224.0.0.1",
        "ff02::1",
        "fe80::1",
        "169.254.1.1",
        "100.64.0.1",
        "100.127.255.254",
        "2001:0:4136:e378::1",
        "::ffff:192.168.1.9",
        "::192.168.1.9",
        "0.1.2.3",
        "255.255.255.255",
    ];
    let addrs: Vec<IfAddr> = report.iter().chain(&skip).map(|a| if_addr("en0", a)).collect();
    let got: Vec<IpAddr> = select_hosts(&addrs, &excl()).into_iter().map(|(a, _)| a).collect();
    assert_eq!(got, report.iter().map(|a| ip(a)).collect::<Vec<_>>());
    // 100.63.x、100.128.x 不在 CGN 段里，照报
    let edge = [if_addr("en0", "100.63.255.255"), if_addr("en0", "100.128.0.1")];
    assert_eq!(select_hosts(&edge, &excl()).len(), 2);
    let classes: Vec<Class> = select_hosts(&addrs, &excl()).into_iter().map(|(_, c)| c).collect();
    assert_eq!(classes, [Class::StableV6, Class::Ula, Class::Ula, Class::V4, Class::V4, Class::V4, Class::V4]);
}

#[test]
fn temporary_and_deprecated_v6() {
    // en0 有稳定的全局 IPv6：临时的、弃用的都不报；en1 只有临时地址：只报一个没被弃用的，排最后
    let addrs = vec![
        v6("en0", "2001:db8::1", false, false),
        v6("en0", "2001:db8::aaaa", true, false),
        v6("en0", "2001:db8::dead", false, true),
        v6("en1", "2001:db8:1::a", true, true),
        v6("en1", "2001:db8:1::b", true, false),
        v6("en1", "2001:db8:1::c", true, false),
        if_addr("en1", "192.168.1.5"),
        // ULA 的临时地址不报
        v6("en1", "fd00::7", true, false),
    ];
    let got = select_hosts(&addrs, &excl());
    assert_eq!(got, vec![(ip("2001:db8::1"), Class::StableV6), (ip("2001:db8:1::b"), Class::TempV6), (ip("192.168.1.5"), Class::V4)]);
    let c = gather(&addrs, 5000, &[], &excl(), &Filter::new(&addrs));
    assert_eq!(c.last(), Some(&(CandKind::Host, sa("[2001:db8:1::b]:5000"))), "临时地址排最后：{c:?}");
    // en1 的稳定地址也弃用了：同样只报一个临时的
    let only_dep = vec![v6("en1", "2001:db8:1::1", false, true), v6("en1", "2001:db8:1::b", true, false)];
    assert_eq!(select_hosts(&only_dep, &excl()), vec![(ip("2001:db8:1::b"), Class::TempV6)]);
    // 标志拿不到（`v6: None`）的当稳定地址
    let mut unknown = if_addr("en0", "2001:db8::5");
    unknown.v6 = None;
    assert_eq!(select_hosts(&[unknown], &excl()), vec![(ip("2001:db8::5"), Class::StableV6)]);
    // DAD 中（tentative）或 DAD 失败（duplicated）的 IPv6 地址不能用，一律不报
    let mut tent = if_addr("en0", "2001:db8::6");
    tent.v6 = Some(V6Flags { tentative: true, ..V6Flags::default() });
    let mut dup = if_addr("en0", "2001:db8::7");
    dup.v6 = Some(V6Flags { duplicated: true, ..V6Flags::default() });
    let mut tent_ula = if_addr("en0", "fd00::6");
    tent_ula.v6 = Some(V6Flags { tentative: true, ..V6Flags::default() });
    assert!(select_hosts(&[tent, dup, tent_ula], &excl()).is_empty());
}

#[test]
fn excluded_interfaces() {
    let names =
        ["utun3", "ppp0", "ipsec0", "tun0", "tap1", "wg0", "tailscale0", "zt5", "docker0", "br-1a2b", "veth9", "virbr0", "vmnet8", "cni0"];
    let mut addrs: Vec<IfAddr> = names.iter().enumerate().map(|(i, n)| if_addr(n, &format!("10.{i}.0.2"))).collect();
    addrs.push(if_addr("en0", "192.168.1.5"));
    assert_eq!(select_hosts(&addrs, &excl()), vec![(ip("192.168.1.5"), Class::V4)]);
    // 可配置：不排除时都报
    assert_eq!(select_hosts(&addrs, &[]).len(), names.len() + 1);
    // 排除了的网卡上的地址照样算本机地址（过滤、网络变化都要用）
    let f = Filter::new(&addrs);
    assert!(!f.allows(sa("10.0.0.2:5000")) && f.is_local(ip("10.13.0.2")));
}

#[test]
fn bound_if_keeps_only_that_interfaces_hosts() {
    // 「绑网卡」（真机实测时补的）：套接字绑在 en1（Wi-Fi）上，别的网卡来的包它不处理，host 只报 en1 上的地址；
    // srflx（从这个套接字发 STUN 查到的）照报。候选过滤还是按全部网卡建（本机地址那一条不变）
    let addrs = vec![
        if_addr("en0", "192.168.2.9"),
        if_addr("en0", "2001:db8::9"),
        if_addr("en1", "192.168.1.173"),
        if_addr("en1", "2001:db8:1::173"),
        if_addr("utun4", "198.18.0.1"),
        if_addr("bridge100", "192.168.64.1"),
        if_addr("lo0", "127.0.0.1"),
    ];
    let f = Filter::new(&addrs);
    let srflx = [sa("203.0.113.9:47000")];
    let bound = gather(&on_bound_if(addrs.clone(), Some("en1")), 47000, &srflx, &excl(), &f);
    assert_eq!(
        bound,
        vec![
            (CandKind::Host, sa("[2001:db8:1::173]:47000")),
            (CandKind::Host, sa("192.168.1.173:47000")),
            (CandKind::Srflx, sa("203.0.113.9:47000"))
        ]
    );
    // 没绑（没配、没绑上）：原样，en0、en1 都报（bridge100 没被默认排除表排掉，也报）
    assert_eq!(on_bound_if(addrs.clone(), None), addrs);
    let all = gather(&addrs, 47000, &srflx, &excl(), &f);
    assert_eq!(all.len(), 6, "{all:?}");
    // 绑着的网卡不在列表里（网卡没了）：一个 host 都不报，只剩 srflx
    assert_eq!(gather(&on_bound_if(addrs, Some("en7")), 47000, &srflx, &excl(), &f), vec![(CandKind::Srflx, srflx[0])]);
}

#[test]
fn srflx_same_as_host_not_repeated() {
    let addrs = [if_addr("en0", "198.51.100.7"), if_addr("en0", "192.168.1.5")];
    let f = Filter::new(&addrs);
    let c = gather(&addrs, 5000, &[sa("198.51.100.7:5000"), sa("[::ffff:203.0.113.9]:41000")], &excl(), &f);
    assert_eq!(
        c,
        vec![
            (CandKind::Host, sa("198.51.100.7:5000")),
            (CandKind::Host, sa("192.168.1.5:5000")),
            (CandKind::Srflx, sa("203.0.113.9:41000"))
        ]
    );
}

#[test]
fn truncation_keeps_srflx() {
    // 10 个稳定 IPv6、10 个 IPv4 的机器，截断以后 srflx 还在
    let mut addrs: Vec<IfAddr> = (1..=10).map(|i| if_addr("en0", &format!("2001:db8::{i}"))).collect();
    addrs.extend((1..=10).map(|i| if_addr("en0", &format!("192.168.1.{i}"))));
    addrs.extend((1..=3).map(|i| if_addr("en0", &format!("fd00::{i}"))));
    addrs.push(v6("en1", "2001:db8:1::77", true, false));
    let f = Filter::new(&addrs);
    let srflx = [sa("203.0.113.9:41000"), sa("[2001:db8:ffff::1]:41000")];
    let c = gather(&addrs, 5000, &srflx, &excl(), &f);
    assert_eq!(c.len(), MAX_CANDS);
    let count = |p: &dyn Fn(&(CandKind, std::net::SocketAddr)) -> bool| c.iter().filter(|x| p(x)).count();
    assert_eq!(count(&|x| x.0 == CandKind::Srflx), 2, "{c:?}");
    // 先按份额取：稳定 IPv6 4、srflx 2（份额 3，这里只有 2 个）、IPv4 6、ULA 2、临时 1 = 15；再按「稳定 IPv6 → IPv4 → ULA →
    // srflx → 临时」补 1 个稳定 IPv6
    let host = |p: &str| count(&|x: &(CandKind, std::net::SocketAddr)| x.0 == CandKind::Host && x.1.ip().to_string().starts_with(p));
    assert_eq!(host("2001:db8::"), 5);
    assert_eq!(host("192.168."), 6);
    assert_eq!(host("fd00"), 2);
    assert_eq!(host("2001:db8:1::"), 1);
    // 地址少的时候补位那一步把各类剩下的补进去
    let mut v4: Vec<IfAddr> = (1..=20).map(|i| if_addr("en0", &format!("10.0.0.{i}"))).collect();
    v4.push(if_addr("en0", "fd00::1"));
    let c = gather(&v4, 5000, &[sa("203.0.113.9:41000")], &excl(), &Filter::new(&v4));
    assert_eq!(c.len(), 16);
    assert!(c.contains(&(CandKind::Srflx, sa("203.0.113.9:41000"))));
    assert!(c.contains(&(CandKind::Host, sa("[fd00::1]:5000"))));
    // 重复的网卡地址去重
    let dup = [if_addr("en0", "192.168.1.5"), if_addr("en1", "192.168.1.5")];
    assert_eq!(gather(&dup, 5000, &[], &excl(), &Filter::new(&dup)).len(), 1);
}

#[test]
fn srflx_from_several_servers_all_reported_once() {
    // 几个 STUN 服务器查到的 srflx 去重以后都报（多出口：IPv4 不一样、端口一样），按服务器的顺序；
    // 服务器之间一样的（IPv6 没有 NAT，各服务器看到的都是网卡上的地址）、和 host 一样的只报一个
    let addrs = [if_addr("en0", "192.168.1.5"), if_addr("en0", "2001:db8::5")];
    let f = Filter::new(&addrs);
    let srflx = [
        sa("203.0.113.9:5000"),
        sa("[2001:db8::5]:5000"),
        sa("[::ffff:198.51.100.77]:5000"),
        sa("[2001:db8::5]:5000"),
        sa("[::ffff:203.0.113.9]:5000"),
    ];
    let c = gather(&addrs, 5000, &srflx, &excl(), &f);
    assert_eq!(
        c,
        vec![
            (CandKind::Host, sa("[2001:db8::5]:5000")),
            (CandKind::Host, sa("192.168.1.5:5000")),
            (CandKind::Srflx, sa("203.0.113.9:5000")),
            (CandKind::Srflx, sa("198.51.100.77:5000")),
        ]
    );
}

#[test]
fn truncation_keeps_three_srflx() {
    // srflx 的份额是 3（两个服务器的 IPv4 各一个加一个 IPv6），份额加起来正好 16：地址多的机器上四个服务器地址查到
    // 4 个不一样的 srflx，按份额取时按服务器的顺序留前 3 个，第 4 个没有空位补
    let mut addrs: Vec<IfAddr> = (1..=10).map(|i| if_addr("en0", &format!("2001:db8::{i}"))).collect();
    addrs.extend((1..=10).map(|i| if_addr("en0", &format!("192.168.1.{i}"))));
    addrs.extend((1..=3).map(|i| if_addr("en0", &format!("fd00::{i}"))));
    addrs.push(v6("en1", "2001:db8:1::77", true, false));
    let f = Filter::new(&addrs);
    let srflx = [sa("203.0.113.9:41000"), sa("[2001:db8:ffff::1]:41000"), sa("198.51.100.77:41000"), sa("[2001:db8:ffff::2]:41000")];
    let c = gather(&addrs, 5000, &srflx, &excl(), &f);
    assert_eq!(c.len(), MAX_CANDS);
    let got: Vec<_> = c.iter().filter(|x| x.0 == CandKind::Srflx).map(|x| x.1).collect();
    assert_eq!(got, srflx[..3].to_vec(), "{c:?}");
    let host = |p: &str| c.iter().filter(|x| x.0 == CandKind::Host && x.1.ip().to_string().starts_with(p)).count();
    assert_eq!((host("2001:db8::"), host("192.168."), host("fd00"), host("2001:db8:1::")), (4, 6, 2, 1));
    // 地址少的时候四个都报
    let few = [if_addr("en0", "192.168.1.5")];
    let c = gather(&few, 5000, &srflx, &excl(), &Filter::new(&few));
    assert_eq!(c.iter().filter(|x| x.0 == CandKind::Srflx).map(|x| x.1).collect::<Vec<_>>(), srflx.to_vec());
}

#[test]
fn own_port_below_1024_never_reported() {
    let addrs = [if_addr("en0", "192.168.1.5")];
    assert!(gather(&addrs, 443, &[sa("203.0.113.9:80")], &excl(), &Filter::new(&addrs)).is_empty());
}

#[test]
fn peer_candidates_filtered() {
    // 本机：192.168.1.2/24（en0）、2001:db8::2、utun0 上的 10.9.0.2；对方报来的这些都不探测、不拨
    let addrs = [if_addr("en0", "192.168.1.2"), if_addr("en0", "2001:db8::2"), if_addr("utun0", "10.9.0.2"), if_addr("lo0", "127.0.0.1")];
    let f = Filter::new(&addrs);
    let bad = [
        "127.0.0.1:5000",
        "[::1]:5000",
        "[::ffff:127.0.0.1]:5000",
        "0.0.0.0:5000",
        "[::]:5000",
        "0.9.9.9:5000",
        "224.0.0.251:5353",
        "239.1.1.1:5000",
        "[ff02::fb]:5353",
        "169.254.3.4:5000",
        "[fe80::1]:5000",
        "255.255.255.255:5000",
        "192.168.1.255:5000",
        "[::ffff:192.168.1.255]:5000",
        "100.64.0.1:5000",
        "100.127.1.1:5000",
        "192.168.1.2:5000",
        "[::ffff:192.168.1.2]:6000",
        "[2001:db8::2]:5000",
        "10.9.0.2:5000",
        "192.168.1.9:53",
        "192.168.1.9:1023",
        "[2001:db8::9]:80",
    ];
    for b in bad {
        assert!(!f.allows(sa(b)), "{b}");
    }
    let good =
        ["192.168.1.9:1024", "192.168.1.9:5000", "[::ffff:198.51.100.7]:5000", "[2001:db8::9]:5000", "[fd00::9]:5000", "10.9.0.3:5000"];
    for g in good {
        assert!(f.allows(sa(g)), "{g}");
    }
    // /31、/32 没有广播地址；前缀长度拿不到（0）的不算
    let mut p2p = if_addr("en0", "198.51.100.10");
    p2p.prefix_len = 31;
    let mut zero = if_addr("en1", "203.0.113.20");
    zero.prefix_len = 0;
    let f2 = Filter::new(&[p2p, zero]);
    assert!(f2.allows(sa("198.51.100.11:5000")));
    assert!(f2.allows(sa("203.0.113.255:5000")));
}

#[test]
fn ipv6_embedded_v4_and_subnet_router_anycast_filtered() {
    // NAT64 的 64:ff9b::/96 里嵌的非全局 / 本机 / 广播 IPv4、废弃的 ::/96、本机 IPv6 子网的 subnet-router anycast 全部滤掉
    let mut ula = if_addr("utun0", "fd00:abcd::5");
    ula.prefix_len = 48;
    let addrs = [if_addr("en0", "192.168.1.2"), if_addr("en1", "198.51.100.2"), if_addr("en0", "2001:db8:1::2"), ula];
    let f = Filter::new(&addrs);
    let bad = [
        "[64:ff9b::c0a8:101]:5000",  // NAT64 嵌私网 192.168.1.1
        "[64:ff9b::a00:1]:5000",     // NAT64 嵌私网 10.0.0.1
        "[64:ff9b::ac10:1]:5000",    // NAT64 嵌私网 172.16.0.1
        "[64:ff9b::7f00:1]:5000",    // NAT64 嵌回环 127.0.0.1
        "[64:ff9b::6440:1]:5000",    // NAT64 嵌 CGN 100.64.0.1
        "[64:ff9b::a9fe:101]:5000",  // NAT64 嵌链路本地 169.254.1.1
        "[64:ff9b::ffff:ffff]:5000", // NAT64 嵌广播
        "[64:ff9b::c633:6402]:5000", // NAT64 嵌本机公网地址 198.51.100.2
        "[64:ff9b::c633:64ff]:5000", // NAT64 嵌本机子网广播 198.51.100.255
        "[::192.168.1.9]:5000",      // 废弃的 IPv4-compatible ::/96
        "[::198.51.100.7]:5000",
        "[::127.0.0.1]:5000",
        "[::2]:5000",
        "[2001:db8:1::]:5000", // 本机 /64 的 subnet-router anycast（全 0 接口 ID）
        "[fd00:abcd::]:5000",  // 本机 /48 的 subnet-router anycast
    ];
    for b in bad {
        assert!(!f.allows(sa(b)), "应当滤掉 {b}");
    }
    assert!(!f.allows_own(sa("[2001:db8:1::]:5000")));
    assert!(!f.allows_own(sa("[64:ff9b::c0a8:101]:5000")));
    // NAT64 嵌正常公网 IPv4、非全 0 接口 ID、别的 /64 前缀不误拦；/127、/128、前缀 0 不算 anycast
    for g in ["[64:ff9b::cb00:7109]:5000", "[2001:db8:1::9]:5000", "[2001:db8:2::]:5000"] {
        assert!(f.allows(sa(g)), "不应当拦 {g}");
    }
    let mut p127 = if_addr("en0", "2001:db8:9::1");
    p127.prefix_len = 127;
    let mut p128 = if_addr("en1", "2001:db8:a::");
    p128.prefix_len = 128;
    let f2 = Filter::new(&[p127, p128]);
    assert!(f2.allows(sa("[2001:db8:9::]:5000")));
    assert!(f2.allows_own(sa("[2001:db8:a::]:5000")));
}

#[test]
fn stable_non_eui64_preferred_over_eui64_and_unknown_flags() {
    // 稳定 IPv6 里优先选非 EUI-64（如 RFC 7217），再选拿不到标志（v6: None）的非 EUI-64，最后才是带 ff:fe 的 EUI-64
    let eui = v6("en0", "2001:db8::200:5eff:fe00:5301", false, false);
    let mut unk_eui = if_addr("en0", "2001:db8::200:5eff:fe00:5302");
    unk_eui.v6 = None;
    let mut unk_priv = if_addr("en0", "2001:db8::cafe");
    unk_priv.v6 = None;
    let rfc7217 = v6("en0", "2001:db8::7217", false, false);
    let got: Vec<IpAddr> = select_hosts(&[unk_eui, eui, unk_priv, rfc7217], &excl()).into_iter().map(|(a, _)| a).collect();
    assert_eq!(
        got,
        vec![ip("2001:db8::7217"), ip("2001:db8::cafe"), ip("2001:db8::200:5eff:fe00:5301"), ip("2001:db8::200:5eff:fe00:5302"),]
    );
    // 按份额截断、各份额占满 16 个时，非 EUI-64 的稳定地址优先占满 4 个 StableV6 份额，EUI-64 先被截掉
    let mut many = vec![v6("en0", "2001:db8::200:5eff:fe00:1", false, false)];
    many.extend((1..=4).map(|i| v6("en0", &format!("2001:db8::{i}"), false, false)));
    many.extend((1..=6).map(|i| if_addr("en0", &format!("192.168.1.{i}"))));
    many.extend((1..=2).map(|i| v6("en0", &format!("fd00::{i}"), false, false)));
    many.push(v6("en1", "2001:db8:1::99", true, false));
    let srflx = [sa("203.0.113.1:5000"), sa("203.0.113.2:5000"), sa("203.0.113.3:5000")];
    let c = gather(&many, 5000, &srflx, &excl(), &Filter::new(&many));
    assert_eq!(c.len(), 16);
    assert!(!c.iter().any(|(_, a)| a.ip() == ip("2001:db8::200:5eff:fe00:1")), "有足够非 EUI-64 时不报 EUI-64：{c:?}");
}

#[test]
fn peer_candidates_deduped_then_filtered_then_capped() {
    let f = Filter::new(&[if_addr("en0", "192.168.1.2")]);
    // 同一个地址填 16 遍（IPv4 和 IPv4-mapped 两种写法）：只剩一个
    let mut c: Vec<(CandKind, std::net::SocketAddr)> = (0..8).map(|_| (CandKind::Host, sa("192.168.1.9:5000"))).collect();
    c.extend((0..8).map(|_| (CandKind::Srflx, sa("[::ffff:192.168.1.9]:5000"))));
    assert_eq!(clean_peer(&c, &f), vec![(CandKind::Host, sa("192.168.1.9:5000"))]);
    // 先去重、过滤，剩下的超过 16 个只用前 16 个
    let mut c: Vec<(CandKind, std::net::SocketAddr)> = (0..10).map(|i| (CandKind::Host, sa(&format!("127.0.0.{i}:5000")))).collect();
    c.extend((1..=20).map(|i| (CandKind::Host, sa(&format!("198.51.100.{i}:5000")))));
    let got = clean_peer(&c, &f);
    assert_eq!(got.len(), 16);
    assert_eq!(got[0].1, sa("198.51.100.1:5000"));
    assert_eq!(got[15].1, sa("198.51.100.16:5000"));
}

#[test]
fn loopback_removed_by_default() {
    // 不开 test-hooks（或者开了但没打开 allow_loopback）时，回环在选法和过滤里都被去掉、分流时丢掉回环来源
    let addrs = [if_addr("lo0", "127.0.0.1"), if_addr("lo0", "::1"), if_addr("en0", "192.168.1.2")];
    let f = Filter::new(&addrs);
    assert_eq!(select_hosts(&addrs, &[]), vec![(ip("192.168.1.2"), Class::V4)]);
    assert_eq!(gather(&addrs, 5000, &[], &[], &f), vec![(CandKind::Host, sa("192.168.1.2:5000"))]);
    for a in ["127.0.0.1:5000", "[::1]:5000", "[::ffff:127.0.0.1]:5000"] {
        assert!(!f.allows(sa(a)) && !f.allows_own(sa(a)), "{a}");
        assert!(f.drop_loopback_source(sa(a).ip()));
    }
    assert!(!f.drop_loopback_source(ip("192.168.1.9")));
}

#[cfg(any(test, feature = "test-hooks"))]
#[test]
fn allow_loopback_in_test_builds() {
    let addrs = [if_addr("lo0", "127.0.0.1"), if_addr("en0", "192.168.1.2")];
    let mut f = Filter::new(&addrs);
    f.allow_loopback = true;
    assert!(f.allows(sa("127.0.0.1:5000")) && !f.drop_loopback_source(ip("127.0.0.1")));
    // 回环以外的本机地址照样去掉
    assert!(!f.allows(sa("192.168.1.2:5000")));
    let c = gather(&addrs, 5000, &[], &[], &f);
    assert!(c.contains(&(CandKind::Host, sa("127.0.0.1:5000"))), "{c:?}");
}

fn ips(list: &[&str]) -> BTreeSet<IpAddr> {
    list.iter().map(|a| ip(a)).collect()
}

#[tokio::test(start_paused = true)]
async fn net_watch_read_failure_pushes_the_recheck() {
    // 等着「1 秒后再比一次」时读网卡失败，那次比较推到 1 秒后，`next_wake` 不停在过去
    let t0 = Instant::now();
    let s = Duration::from_secs;
    let mut w = NetWatch::new();
    w.read_failed(t0);
    assert_eq!(w.next_wake(), None, "没有在等的比较，读失败不改什么");
    assert!(!w.observe(t0, ips(&["192.168.1.5"])));
    assert!(!w.observe(t0 + s(10), ips(&["192.168.1.6"])));
    assert_eq!(w.next_wake(), Some(t0 + s(11)));
    w.read_failed(t0 + s(10) + Duration::from_millis(500));
    assert_eq!(w.next_wake(), Some(t0 + s(11)), "还没到点的失败不动");
    w.read_failed(t0 + s(11));
    assert_eq!(w.next_wake(), Some(t0 + s(12)), "到点了读失败：推到 1 秒后");
    w.read_failed(t0 + s(15));
    assert_eq!(w.next_wake(), Some(t0 + s(16)), "一直失败就每秒复核一次");
    // 读回来了、还是那个结果：不到 1 秒不算，隔够了才报
    assert!(!w.observe(t0 + s(15) + Duration::from_millis(500), ips(&["192.168.1.6"])));
    assert!(w.observe(t0 + s(16), ips(&["192.168.1.6"])));
    assert_eq!(w.next_wake(), None);
}

#[tokio::test(start_paused = true)]
async fn net_watch_debounce_and_gap() {
    let t0 = Instant::now();
    let s = Duration::from_secs;
    let mut w = NetWatch::new();
    assert!(!w.observe(t0, ips(&["192.168.1.5"])), "第一次只记下来");
    assert!(!w.observe(t0 + s(5), ips(&["192.168.1.5"])));
    // 只出现一次的变化（下一次比较又变回去）不算
    assert!(!w.observe(t0 + s(10), ips(&["192.168.1.5", "10.0.0.2"])));
    assert_eq!(w.next_wake(), Some(t0 + s(11)), "1 秒后再比一次");
    assert!(!w.observe(t0 + s(11), ips(&["192.168.1.5"])));
    assert_eq!(w.next_wake(), None);
    // 连续两次看到同一个结果才算；不到 1 秒的第二次不算
    assert!(!w.observe(t0 + s(20), ips(&["192.168.1.6"])));
    assert!(!w.observe(t0 + s(20) + Duration::from_millis(500), ips(&["192.168.1.6"])));
    assert!(w.observe(t0 + s(21), ips(&["192.168.1.6"])));
    // 处理过令牌桶：突发 2 次，30 秒里的第二次变化当场处理（原来「两次至少隔 30 秒」要攒到第 51 秒）
    assert!(!w.observe(t0 + s(25), ips(&["192.168.1.7"])));
    assert!(w.observe(t0 + s(26), ips(&["192.168.1.7"])), "第二个令牌：当场处理");
    // 桶空了：又变了的攒到下一个令牌（第 21 秒用掉第一个起 30 秒）时一起报一次
    assert!(!w.stun_ip_changed(t0 + s(40)), "STUN 的变化攒着");
    assert_eq!(w.next_wake(), Some(t0 + s(51)));
    assert!(!w.poll(t0 + s(50)));
    assert!(w.poll(t0 + s(51)));
    assert!(!w.poll(t0 + s(52)), "只报一次");
    // 网卡 1 秒一闪（每 2 秒变一次，每次都过得了去抖）：第 81 秒补的那个令牌第 103 秒当场用掉，之后每 30 秒最多 1 次
    // （第 111、141、171、201 秒）；原来是每 30 秒最多 1 次、120 秒里 4 次
    let mut reports = 0;
    let mut t = t0 + s(100);
    for i in 0..120 {
        let set = if i % 4 < 2 { ips(&["192.168.1.7"]) } else { ips(&["192.168.1.7", "10.0.0.9"]) };
        if w.observe(t, set) {
            reports += 1;
        }
        if w.poll(t) {
            reports += 1;
        }
        t += s(1);
    }
    assert_eq!(reports, 5, "120 秒里报了 {reports} 次");
}

#[test]
fn host_ips_follow_the_reporting_rules() {
    // 比的是选出来的 host IP 集合：排除的网卡、不报的地址、没报成候选的临时地址都不算
    let a = vec![
        if_addr("en0", "192.168.1.5"),
        v6("en0", "2001:db8::1", false, false),
        v6("en0", "2001:db8::aaaa", true, false),
        if_addr("utun0", "10.9.0.2"),
        if_addr("lo0", "127.0.0.1"),
    ];
    assert_eq!(host_ips(&a, &excl()), ips(&["192.168.1.5", "2001:db8::1"]));
    let mut b = a.clone();
    b[2] = v6("en0", "2001:db8::bbbb", true, false);
    b[3] = if_addr("utun0", "10.9.0.3");
    assert_eq!(host_ips(&a, &excl()), host_ips(&b, &excl()), "临时地址轮换、VPN 换地址不算网络变化");
}

/// `docs/specs/link-protocol.md` §7 第 2、4 条：`corp_if_allowlist` 仅按精确接口名放行允许的隧道 host 候选（拒绝 `*` 通配符和前缀）、
/// 仍过滤 `198.18.0.0/15` fake-ip，且保留 `bridge0` 不被 `br-` 误伤。
#[test]
fn corp_if_allowlist_and_198_18_benchmark_filter() {
    let utun_corp = if_addr("utun4", "10.9.0.2");
    let utun_fake = if_addr("utun5", "198.18.0.1");
    let bridge0 = if_addr("bridge0", "192.168.64.1");
    let br_docker = if_addr("br-1a2b3c", "172.18.0.1");
    let addrs = [utun_corp.clone(), utun_fake.clone(), bridge0.clone(), br_docker.clone()];
    let f = Filter::new(&addrs);

    // 1. 不给 allowlist：绑 utun4 时 host 候选归零
    let c_none = gather_with_allowlist(std::slice::from_ref(&utun_corp), 5000, &[], &excl(), &[], &f);
    assert!(c_none.is_empty(), "无白名单时 utun4 仍被默认排除：{c_none:?}");

    // 2. 严格精确匹配：拒绝 `*` 通配符与裸前缀，只放行精确命名的接口，且 198.18.0.0/15 fake-ip 仍被 special() 过滤
    assert!(!allowlisted("utun4", &["utun*".to_owned()]), "禁止 * 通配符放行隧道");
    assert!(!allowlisted("utun4", &["utun".to_owned()]), "禁止裸前缀放行隧道");
    assert!(allowlisted("utun4", &["utun4".to_owned()]));
    let c_glob = gather_with_allowlist(std::slice::from_ref(&utun_corp), 5000, &[], &excl(), &["utun*".to_owned()], &f);
    assert!(c_glob.is_empty(), "通配符 utun* 不得放行任何隧道候选：{c_glob:?}");
    let allow_exact = vec!["utun4".to_owned(), "utun5".to_owned()];
    let c_exact = gather_with_allowlist(&[utun_corp, utun_fake], 5000, &[], &excl(), &allow_exact, &f);
    assert_eq!(c_exact, vec![(CandKind::Host, sa("10.9.0.2:5000"))], "精确白名单放行 utun4，但 utun5 的 198.18.0.0/15 fake-ip 仍必须滤掉");

    // 3. 198.18.0.0/15 在发送过滤中被拦，相邻公网 198.17.255.254 / 198.20.0.1 放行；bridge0 不被 br- 误匹配
    assert!(!f.allows(sa("198.18.0.1:5000")));
    assert!(!f.allows(sa("198.18.1.35:3478")));
    assert!(!f.allows(sa("198.19.255.254:5000")));
    assert!(f.allows(sa("198.17.255.254:5000")));
    assert!(f.allows(sa("198.20.0.1:5000")));
    assert!(!excluded("bridge0", &excl()), "bridge0 不应被 br- 误排除");
    assert!(excluded("br-1a2b3c", &excl()), "br-* 容器网桥应被排除");
}

/// `docs/specs/link-protocol.md` §7 第 1 条：`NetWatch::observe_net` 将 `utun*` 增删/换号与默认路由变化纳入指纹判定并返回具体原因。
#[tokio::test(start_paused = true)]
async fn vpn_net_watch_detects_utun_toggle_and_default_route() {
    let t0 = Instant::now();
    let s = Duration::from_secs;
    let mut w = NetWatch::new();
    let en0 = if_addr("en0", "192.168.1.5");
    let mut utun4 = if_addr("utun4", "10.9.0.2");
    utun4.index = 14;
    let mut utun6 = if_addr("utun6", "10.9.0.2");
    utun6.index = 16;

    let fp = |addrs: &[IfAddr], def4: Option<&str>| NetFingerprint {
        host_ips: host_ips(addrs, &excl()),
        tunnels: crate::direct::cand::tunnel_snapshot(addrs),
        default_v4: def4.map(str::to_owned),
        default_v6: None,
    };
    assert_eq!(w.observe_net(t0, fp(std::slice::from_ref(&en0), Some("en0"))), None);
    // VPN 打开：utun4 新增（物理 en0 IP 未变），1 秒后确认触发 TunnelIface
    let fp_vpn = fp(&[en0.clone(), utun4.clone()], Some("en0"));
    assert_eq!(w.observe_net(t0 + s(5), fp_vpn.clone()), None);
    assert_eq!(w.observe_net(t0 + s(6), fp_vpn), Some(NetChangeReason::TunnelIface));

    // 30 秒后默认路由切到 utun4 -> 触发 DefaultRoute
    let fp_def = fp(&[en0.clone(), utun4], Some("utun4"));
    assert_eq!(w.observe_net(t0 + s(40), fp_def.clone()), None);
    assert_eq!(w.observe_net(t0 + s(41), fp_def), Some(NetChangeReason::DefaultRoute));

    // 再 30 秒后 utun4 换号为 utun6 -> 触发 TunnelIface
    let fp_swap = fp(&[en0, utun6], Some("utun4"));
    assert_eq!(w.observe_net(t0 + s(80), fp_swap.clone()), None);
    assert_eq!(w.observe_net(t0 + s(81), fp_swap), Some(NetChangeReason::TunnelIface));
}

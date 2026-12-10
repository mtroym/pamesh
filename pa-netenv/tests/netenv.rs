//! `pa-netenv` 独立集成测试：验证网卡枚举、含睡眠单调钟、跨平台路由/事件解析器与候选过滤规则。

#![allow(clippy::unwrap_used)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use pa_netenv::filter::{
    Class, EXCLUDED_IFACES, Filter, allowlisted, canonical, excluded, host_class, iface_excluded, is_tunnel_iface,
    select_hosts_with_allowlist, special,
};
use pa_netenv::sys::{
    IfAddr, V6Flags, boot_ms, interfaces, linux_flags, parse_if_inet6, parse_netlink_route_msg, parse_pf_route_msg, parse_proc_route,
    parse_rt_dump, parse_rt_lookup_scoped, proc_v4_default_iface, proc_v4_route_iface,
};

fn mk_if(ifname: &str, ip: &str, prefix_len: u8, v6: Option<V6Flags>) -> IfAddr {
    IfAddr {
        ifname: ifname.to_owned(),
        index: 1,
        ip: ip.parse().unwrap(),
        prefix_len,
        up: true,
        running: true,
        loopback: false,
        point_to_point: false,
        v6,
    }
}

#[test]
fn interfaces_and_boot_clock_smoke() {
    let addrs = interfaces().unwrap();
    let lo = addrs.iter().find(|a| a.ip == IpAddr::V4(Ipv4Addr::LOCALHOST)).expect("loopback v4");
    assert!(lo.loopback && lo.up);
    assert_eq!(lo.prefix_len, 8);
    assert!(lo.v6.is_none());

    let b = boot_ms();
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    assert!(b.is_some());
    let _ = b;
}

#[test]
fn filter_rejects_special_local_broadcast_and_accepts_public() {
    let addrs = [
        mk_if("lo0", "127.0.0.1", 8, None),
        mk_if("en0", "192.168.1.10", 24, None),
        mk_if("en0", "2001:db8::10", 64, Some(V6Flags::default())),
    ];
    let f = Filter::new(&addrs);

    let sa = |s: &str| s.parse::<SocketAddr>().unwrap();
    assert!(!f.allows(sa("127.0.0.1:5000")));
    assert!(!f.allows(sa("[::1]:5000")));
    assert!(!f.allows(sa("192.168.1.10:5000")));
    assert!(!f.allows(sa("192.168.1.255:5000")));
    assert!(!f.allows(sa("100.64.0.1:5000")));
    assert!(!f.allows(sa("198.18.0.1:5000")));
    assert!(!f.allows(sa("198.51.100.5:80")));
    assert!(!f.allows(sa("[2001:db8::]:5000")));
    assert!(f.allows_own(sa("192.168.1.10:5000")));
    assert!(f.allows(sa("198.51.100.5:5000")));
    assert!(f.drop_loopback_source(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert_eq!(canonical(sa("[::ffff:198.51.100.5]:5000")), sa("198.51.100.5:5000"));
    assert!(special("198.18.1.2".parse().unwrap()));
    assert!(!special("198.51.100.5".parse().unwrap()));
}

#[test]
fn iface_exclusion_allowlist_and_host_selection() {
    let excl: Vec<String> = EXCLUDED_IFACES.iter().map(|s| (*s).to_owned()).collect();
    assert!(excluded("utun4", &excl));
    assert!(is_tunnel_iface("utun4"));
    assert!(!excluded("en0", &excl));
    assert!(allowlisted("utun4", &["utun4".to_owned()]));
    assert!(!allowlisted("utun4", &["utun*".to_owned()]));
    assert!(!iface_excluded("utun4", &excl, &["utun4".to_owned()]));

    let addrs = [
        mk_if("en0", "192.168.1.20", 24, None),
        mk_if("utun4", "10.9.0.2", 24, None),
        mk_if("en0", "2001:db8::2", 64, Some(V6Flags { deprecated: true, ..V6Flags::default() })),
        mk_if("en0", "2001:db8::3", 64, Some(V6Flags { temporary: true, ..V6Flags::default() })),
    ];
    assert_eq!(host_class(&addrs[2]), None);
    assert_eq!(host_class(&addrs[3]), Some(Class::TempV6));

    let picked = select_hosts_with_allowlist(&addrs, &excl, &["utun4".to_owned()]);
    assert!(picked.contains(&("192.168.1.20".parse().unwrap(), Class::V4)));
    assert!(picked.contains(&("10.9.0.2".parse().unwrap(), Class::V4)));
    assert!(picked.contains(&("2001:db8::3".parse().unwrap(), Class::TempV6)));
}

#[test]
fn cross_platform_route_and_event_parsers() {
    let if6 = "20010db800000000a1b2c3d4e5f60708 02 40 00 01 eth0\n";
    let m = parse_if_inet6(if6);
    assert!(linux_flags(m[&("eth0".to_owned(), "2001:db8::a1b2:c3d4:e5f6:708".parse().unwrap())]).temporary);

    let v4_ne = |a: u8, b: u8, c: u8, d: u8| format!("{:08X}", u32::from_ne_bytes([a, b, c, d]));
    let proc4 = format!(
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
         eth0\t{}\t{}\t0003\t0\t0\t100\t{}\t0\t0\t0\n",
        v4_ne(0, 0, 0, 0),
        v4_ne(192, 168, 1, 1),
        v4_ne(0, 0, 0, 0),
    );
    assert_eq!(parse_proc_route(&proc4), vec![(Ipv4Addr::new(192, 168, 1, 1), "eth0".to_owned())]);
    assert_eq!(proc_v4_default_iface(&proc4).as_deref(), Some("eth0"));
    assert_eq!(proc_v4_route_iface(&proc4, Ipv4Addr::new(8, 8, 8, 8)).as_deref(), Some("eth0"));

    assert!(parse_rt_dump(&[0u8; 10]).is_empty());
    assert_eq!(parse_rt_lookup_scoped(&[0u8; 10], false, None, None), None);

    let mut pf = [0u8; 8];
    pf[0..2].copy_from_slice(&8u16.to_ne_bytes());
    pf[2] = 5;
    pf[3] = 0x1;
    assert!(parse_pf_route_msg(&pf).route);

    let mut nl = [0u8; 16];
    nl[0..4].copy_from_slice(&16u32.to_ne_bytes());
    nl[4..6].copy_from_slice(&20u16.to_ne_bytes());
    assert!(parse_netlink_route_msg(&nl).addr);

    // 畸形超大 Netlink 消息长度（u32::MAX / usize::MAX）必须安全提前退出而非溢出切片
    let mut bad_nl = [0u8; 16];
    bad_nl[0..4].copy_from_slice(&u32::MAX.to_ne_bytes());
    bad_nl[4..6].copy_from_slice(&24u16.to_ne_bytes());
    assert!(!parse_netlink_route_msg(&bad_nl).any());

    // macOS RTF_IFSCOPE 限定网卡名不存在时必须 fail-closed 返回 None，不得静默降级为无作用域查询
    #[cfg(target_os = "macos")]
    assert_eq!(pa_netenv::sys::route_iface_scoped(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), Some("no_such_pa_iface_999")), None);
}

//! `pa-netenv` 共享网络分类、Fake-IP/CGNAT 过滤、`--bind-if` 解析与 `current_euid` 单元测试。

use std::net::{IpAddr, Ipv4Addr};

use pa_netenv::{
    IfAddr, IfClass, classify_if, current_euid, is_cgnat_v4, is_fake_ip, is_fake_ip_v4, is_local_or_private_ip, pick_bind_if,
    resolve_bind_if, resolve_bind_if_with_allowlist, usable_v4, usable_v4_opts, validate_corp_if_allowlist,
};

fn ifa(name: &str, ip: &str, p2p: bool) -> IfAddr {
    let ip: IpAddr = ip.parse().expect("valid test IP");
    IfAddr {
        ifname: name.into(),
        index: 7,
        ip,
        prefix_len: if ip.is_ipv4() { 24 } else { 64 },
        up: true,
        running: true,
        loopback: ip.is_loopback(),
        point_to_point: p2p,
        v6: None,
    }
}

#[test]
fn fake_ip_and_cgnat_and_usable_v4_boundaries() {
    assert!(is_fake_ip_v4(Ipv4Addr::new(198, 18, 0, 1)));
    assert!(is_fake_ip_v4(Ipv4Addr::new(198, 19, 255, 254)));
    assert!(!is_fake_ip_v4(Ipv4Addr::new(198, 17, 255, 255)));
    assert!(!is_fake_ip_v4(Ipv4Addr::new(198, 20, 0, 1)));
    assert!(is_fake_ip("::ffff:198.18.0.1".parse().expect("valid test IP")));
    assert!(!is_fake_ip("2001:db8::1".parse().expect("valid test IP")));

    assert!(is_cgnat_v4(Ipv4Addr::new(100, 64, 0, 1)));
    assert!(is_cgnat_v4(Ipv4Addr::new(100, 127, 255, 254)));
    assert!(!is_cgnat_v4(Ipv4Addr::new(100, 63, 255, 255)));
    assert!(!is_cgnat_v4(Ipv4Addr::new(100, 128, 0, 1)));

    for ok in ["192.168.1.5", "10.0.0.2", "172.16.5.9", "1.1.1.1", "198.17.255.254", "198.20.0.1", "::ffff:192.168.1.5"] {
        let ip: IpAddr = ok.parse().expect("valid test IP");
        assert!(usable_v4(ip), "expected usable_v4({ok}) == true");
    }

    for always_bad in ["0.0.0.0", "0.1.2.3", "127.0.0.1", "169.254.1.2", "224.0.0.1", "255.255.255.255", "::1", "2001:db8::1", "fe80::1"] {
        let ip: IpAddr = always_bad.parse().expect("valid test IP");
        assert!(!usable_v4(ip), "expected usable_v4({always_bad}) == false");
        assert!(!usable_v4_opts(ip, true), "expected usable_v4_opts({always_bad}, true) == false");
    }

    for tunnel_reserved in ["198.18.0.1", "198.19.10.20", "100.64.1.2", "::ffff:198.18.0.1"] {
        let ip: IpAddr = tunnel_reserved.parse().expect("valid test IP");
        assert!(!usable_v4(ip), "expected default usable_v4({tunnel_reserved}) == false");
        assert!(usable_v4_opts(ip, true), "expected allowlisted usable_v4_opts({tunnel_reserved}, true) == true");
    }
}

#[test]
fn local_or_private_ip_classification() {
    for lan in [
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.31.8",
        "100.64.0.1",
        "100.127.255.254",
        "198.18.0.1",
        "198.19.255.254",
        "169.254.10.20",
        "127.0.0.1",
        "0.0.0.0",
        "::1",
        "::",
        "fc00::1",
        "fd12:3456:789a::1",
        "fe80::1",
        "febf::dead:beef",
        "::ffff:192.168.31.8",
        "::ffff:100.64.12.34",
        "::ffff:198.18.1.2",
    ] {
        let ip: IpAddr = lan.parse().expect("valid test IP");
        assert!(is_local_or_private_ip(ip), "{lan} should be local/private");
    }

    for pub_ip in [
        "1.1.1.1",
        "8.8.8.8",
        "100.63.255.255",
        "100.128.0.1",
        "172.32.0.1",
        "198.17.255.255",
        "198.20.0.1",
        "2606:4700:4700::1111",
        "2001:4860:4860::8888",
        "::ffff:8.8.4.4",
    ] {
        let ip: IpAddr = pub_ip.parse().expect("valid test IP");
        assert!(!is_local_or_private_ip(ip), "{pub_ip} should be public");
    }
}

#[test]
fn ifclass_and_bind_if_resolution_rules() {
    assert_eq!(classify_if("en0", None), IfClass::Physical);
    assert_eq!(classify_if("eth0", None), IfClass::Physical);
    assert_eq!(classify_if("bridge0", None), IfClass::Bridge);
    assert_eq!(classify_if("br-1a2b", None), IfClass::Bridge);
    assert_eq!(classify_if("docker0", None), IfClass::Bridge);
    assert_eq!(classify_if("lo0", None), IfClass::Virtual);
    assert_eq!(classify_if("awdl0", None), IfClass::Virtual);
    assert_eq!(classify_if("veth99", None), IfClass::Virtual);
    assert_eq!(classify_if("utun4", None), IfClass::Tunnel);
    assert_eq!(classify_if("UTUN6", None), IfClass::Tunnel);
    let custom_p2p = ifa("corp0", "10.8.0.2", true);
    assert_eq!(classify_if("corp0", Some(&custom_p2p)), IfClass::Tunnel);
    assert_eq!(IfClass::Physical.to_string(), "physical");

    let home = vec![
        ifa("lo0", "127.0.0.1", false),
        ifa("en0", "fe80::1", false),
        ifa("en1", "192.168.1.173", false),
        ifa("utun4", "198.18.0.1", true),
        ifa("Meta", "198.18.0.2", false), // 非 utun 命名的 TUN Fake-IP 接口亦不会在 auto 中被误选
        ifa("bridge100", "192.168.2.1", false),
    ];
    assert_eq!(pick_bind_if(&home), Ok("en1".to_owned()));
    assert_eq!(resolve_bind_if_with_allowlist(Some("auto"), &[], Some(&home)), Ok(Some("en1".to_owned())));
    assert_eq!(resolve_bind_if(None), Ok(None));
    assert_eq!(resolve_bind_if(Some("  ")), Ok(None));

    // 仅含隧道或 Fake-IP 时 auto 报错
    let only_tunnel = vec![ifa("utun4", "10.9.0.2", true), ifa("Meta", "198.18.0.1", false)];
    assert!(pick_bind_if(&only_tunnel).is_err());

    // 显式隧道接口要求精确命中 corp_if_allowlist，且拒绝 `*` 与空项
    assert!(validate_corp_if_allowlist(&["utun*".to_owned()]).is_err());
    assert!(validate_corp_if_allowlist(&[" ".to_owned()]).is_err());
    assert!(resolve_bind_if_with_allowlist(Some("utun4"), &[], Some(&only_tunnel)).is_err());
    assert!(resolve_bind_if_with_allowlist(Some("utun6"), &["utun".to_owned()], Some(&only_tunnel)).is_err());
    assert_eq!(resolve_bind_if_with_allowlist(Some("utun4"), &["utun4".to_owned()], Some(&only_tunnel)), Ok(Some("utun4".to_owned())));

    let _ = current_euid();
}

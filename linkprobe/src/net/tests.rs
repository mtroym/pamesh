//! VPN 缺口 5 回归测试：`IfClass` 接口分类、`--bind-if auto` 永不选隧道、显式 `utunX` 白名单护栏与 Hub 重连耗时统计。

use std::time::Duration;

use super::*;

fn ifa(name: &str, ip: &str, p2p: bool) -> IfAddr {
    let ip: IpAddr = ip.parse().unwrap();
    IfAddr {
        ifname: name.into(),
        index: 5,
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
fn ifclass_classification_covers_all_four_classes() {
    assert_eq!(classify_if("en0", None), IfClass::Physical);
    assert_eq!(classify_if("eth0", None), IfClass::Physical);
    assert_eq!(classify_if("wlan0", None), IfClass::Physical);

    assert_eq!(classify_if("bridge0", None), IfClass::Bridge);
    assert_eq!(classify_if("bridge100", None), IfClass::Bridge);
    assert_eq!(classify_if("br-1a2b", None), IfClass::Bridge);
    assert_eq!(classify_if("docker0", None), IfClass::Bridge);

    assert_eq!(classify_if("lo0", None), IfClass::Virtual);
    assert_eq!(classify_if("lo", None), IfClass::Virtual);
    assert_eq!(classify_if("awdl0", None), IfClass::Virtual);
    assert_eq!(classify_if("veth123", None), IfClass::Virtual);
    assert_eq!(classify_if("vmnet8", None), IfClass::Virtual);

    assert_eq!(classify_if("utun4", None), IfClass::Tunnel);
    assert_eq!(classify_if("tun0", None), IfClass::Tunnel);
    assert_eq!(classify_if("wg0", None), IfClass::Tunnel);
    assert_eq!(classify_if("ppp0", None), IfClass::Tunnel);
    let custom_p2p = ifa("corp0", "10.8.0.2", true);
    assert_eq!(classify_if("corp0", Some(&custom_p2p)), IfClass::Tunnel);
}

#[test]
fn bind_if_auto_never_picks_tunnel_and_explicit_utun_requires_allowlist() {
    // 只有隧道接口（甚至带合法非 198.18 IP）时，--bind-if auto 绝不能选中 Tunnel
    let only_tunnel = vec![ifa("utun4", "10.9.0.2", true), ifa("wg0", "10.200.0.1", true), ifa("lo0", "127.0.0.1", false)];
    assert!(pick_bind_if(&only_tunnel).is_err(), "--bind-if auto 永不自动选 Tunnel");

    // 物理网卡如果配的是 198.18.0.0/15 fake-ip 也不算可用 IPv4
    let fake_only = vec![ifa("en0", "198.18.0.1", false)];
    assert!(pick_bind_if(&fake_only).is_err());

    // 显式 --bind-if utun4 未配置白名单 -> 拒绝
    let err = resolve_bind_if_with_allowlist(Some("utun4"), &[], Some(&only_tunnel)).unwrap_err();
    assert!(err.contains("corp-if-allowlist"), "{err}");

    // 白名单严格禁止 `*` 通配符与空项，也不允许裸前缀放行
    assert!(validate_corp_if_allowlist(&["utun*".to_owned()]).is_err());
    assert!(validate_corp_if_allowlist(&["   ".to_owned()]).is_err());
    let err_glob = resolve_bind_if_with_allowlist(Some("utun6"), &["utun*".to_owned()], Some(&only_tunnel)).unwrap_err();
    assert!(err_glob.contains("通配符"), "{err_glob}");
    let err_prefix = resolve_bind_if_with_allowlist(Some("utun6"), &["utun".to_owned()], Some(&only_tunnel)).unwrap_err();
    assert!(err_prefix.contains("corp-if-allowlist"), "{err_prefix}");

    // 显式 --bind-if utun4 精确命中白名单 -> 放行
    assert_eq!(
        resolve_bind_if_with_allowlist(Some("utun4"), &["utun4".to_owned(), "utun6".to_owned()], Some(&only_tunnel)),
        Ok(Some("utun4".to_owned()))
    );
    // 物理网卡不需要白名单直接放行
    assert_eq!(resolve_bind_if_with_allowlist(Some("en1"), &[], None), Ok(Some("en1".to_owned())));
}

#[tokio::test(start_paused = true)]
async fn hub_reconnect_tracker_measures_disconnect_and_rollover() {
    let mut tr = HubReconnectTracker::default();
    let t0 = Instant::now();
    // 首次建连不算重连
    assert_eq!(tr.observe(Some(1), t0), None);
    assert_eq!(tr.reconnects, 0);
    // 断线 350ms 后连上新会话 2
    assert_eq!(tr.observe(None, t0 + Duration::from_millis(100)), None);
    let ms = tr.observe(Some(2), t0 + Duration::from_millis(450)).unwrap();
    assert!((ms - 350.0).abs() < 0.2, "got {ms}");
    assert_eq!(tr.reconnects, 1);
    assert_eq!(tr.last_reconnect_ms, Some(ms));
    assert_eq!(tr.max_reconnect_ms, Some(ms));

    // 在两个采样点之间快速切会话（2 -> 3，未观测到 None）也记一次重连
    assert_eq!(tr.observe(Some(3), t0 + Duration::from_millis(550)), Some(0.0));
    assert_eq!(tr.reconnects, 2);
    assert_eq!(tr.max_reconnect_ms, Some(ms));
}

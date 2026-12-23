//! 守护进程 STUN 装配到 `pa-gate` 策略边界的确定性测试：全程用注入解析动作和暂停时钟，不做真实 DNS/STUN 探测。

use std::net::SocketAddr;
use std::time::Duration;

use pa_e2e::HubRecord;
use pa_gate::STUN_RESOLVER_FOR_TEST;
use tokio::time::Instant;

use crate::config::PameshConfig;
use crate::daemon::runtime::resolve_daemon_stun_servers;

fn default_pair() -> Vec<SocketAddr> {
    pa_gate::DEFAULT_LINK_STUN_SPECS.iter().map(|s| s.parse().expect("默认 STUN 必须是 IP 字面量")).collect()
}

fn roster_hub(stun: &[&str]) -> HubRecord {
    HubRecord {
        hub_id: "h1".into(),
        addrs: vec!["wss://hub.example.com/hub".into()],
        zone: Some("public".into()),
        pins: Vec::new(),
        stun: stun.iter().map(|s| (*s).into()).collect(),
        turn: Vec::new(),
        order_pub: None,
    }
}

fn parse_cfg(toml: &str) -> PameshConfig {
    PameshConfig::from_toml_str(toml).expect("测试配置应合法")
}

fn cfg_with_stun(list: &str) -> PameshConfig {
    parse_cfg(&format!(
        "[node]\nroles=[\"member\"]\n[[hub]]\nid=\"h1\"\n[[hub.route]]\nname=\"main\"\nurl=\"wss://hub.example.com/hub\"\n{list}"
    ))
}

// 迟到的结果既非空也不是默认兜底，避免将“等到结束后空结果回退”误判为按时取消。
fn late_success() -> (Duration, Vec<SocketAddr>) {
    (Duration::from_secs(30), vec!["203.0.113.77:3478".parse().unwrap()])
}

#[tokio::test(start_paused = true)]
async fn daemon_default_timeout_keeps_default_fallback_at_gate_boundary() {
    let cfg = cfg_with_stun("");
    let hubs = [roster_hub(&["slow.example.com:3478"])];
    let start = Instant::now();
    let got = STUN_RESOLVER_FOR_TEST
        .scope(
            |specs, fallback, allow| {
                assert_eq!(specs, ["slow.example.com:3478", pa_gate::DEFAULT_LINK_STUN_SPECS[0], pa_gate::DEFAULT_LINK_STUN_SPECS[1]]);
                assert_eq!(fallback, default_pair());
                assert!(allow);
                late_success()
            },
            resolve_daemon_stun_servers(&cfg, &hubs),
        )
        .await;
    assert_eq!(start.elapsed(), Duration::from_secs(4));
    assert_eq!(got, default_pair());
}

#[tokio::test(start_paused = true)]
async fn daemon_explicit_list_timeout_never_gains_public_fallback() {
    let cfg = cfg_with_stun("[link]\nstun=[\"192.0.2.10:3478\"]");
    let hubs = [roster_hub(&["slow.example.com:3478"])];
    let start = Instant::now();
    let got = STUN_RESOLVER_FOR_TEST
        .scope(
            |specs, fallback, allow| {
                assert_eq!(specs, ["slow.example.com:3478", "192.0.2.10:3478"]);
                assert!(fallback.is_empty());
                assert!(!allow);
                late_success()
            },
            resolve_daemon_stun_servers(&cfg, &hubs),
        )
        .await;
    assert_eq!(start.elapsed(), Duration::from_secs(4));
    assert!(got.is_empty(), "整次超时后连有效字面量也应丢弃");
}

#[tokio::test(start_paused = true)]
async fn daemon_none_remains_disabled_and_never_resolves() {
    let cfg = cfg_with_stun("[link]\nstun=[\"none\"]");
    let hubs = [roster_hub(&["198.51.100.20:3478"])];
    let start = Instant::now();
    let got = STUN_RESOLVER_FOR_TEST.scope(|_, _, _| panic!("禁用时不应解析"), resolve_daemon_stun_servers(&cfg, &hubs)).await;
    assert!(start.elapsed().is_zero());
    assert!(got.is_empty());
}

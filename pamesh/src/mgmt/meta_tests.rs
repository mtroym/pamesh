use super::*;
use crate::config::{HubConfig, HubRouteConfig, PameshConfig};

#[test]
fn loopback_ws_maps_to_invalid_placeholder_instead_of_fake_wss() {
    let out = normalize_par2_declared_addrs(
        &["home=ws://127.0.0.1:18800/hub".into(), "v6=ws://[::1]:18800/hub".into(), "local=ws://localhost:18800/hub".into()],
        "my_hub:01",
    )
    .expect("loopback ws normalizes");
    assert_eq!(out, vec!["wss://my-hub-01.invalid/hub".to_owned()]);
    assert!(is_placeholder_addr(&out[0]));
}

#[test]
fn remote_plain_ws_rejected_while_wss_edge_stripped_and_deduped() {
    assert!(normalize_par2_declared_addr("ws://203.0.113.10:8080/hub", "home").is_err());
    let out = normalize_par2_declared_addrs(
        &["e1=wss://hub.example.com/hub@198.51.100.1".into(), "e2=wss://hub.example.com/hub@198.51.100.2".into()],
        "home",
    )
    .expect("wss normalized");
    assert_eq!(out, vec!["wss://hub.example.com/hub".to_owned()]);
    assert!(!is_placeholder_addr(&out[0]));
}

#[test]
fn resolve_hub_paths_requires_source_and_respects_precedence() {
    assert!(resolve_hub_paths(&[], None, None).is_err());

    let mut cfg = PameshConfig::default();
    cfg.hub.push(HubConfig {
        id: "h1".into(),
        token_file: None,
        zone: None,
        pins: Vec::new(),
        disable_stun: false,
        route: vec![HubRouteConfig {
            name: "main".into(),
            url: "wss://hub.example.com/hub".into(),
            connect_ip: Some("203.0.113.2".parse().expect("valid ip")),
        }],
    });
    let from_cfg = resolve_hub_paths(&[], None, Some(&cfg)).expect("from cfg");
    assert_eq!(from_cfg.len(), 1);
    assert_eq!(from_cfg[0].name, "main");
    assert_eq!(from_cfg[0].url, "wss://hub.example.com/hub");

    let meta = CliMeta { hub_urls: vec!["meta=wss://meta.example.com/hub".into()], ..Default::default() };
    let from_meta = resolve_hub_paths(&[], Some(&meta), Some(&cfg)).expect("meta beats cfg");
    assert_eq!(from_meta[0].url, "wss://meta.example.com/hub");

    let from_cli = resolve_hub_paths(&["cli=ws://127.0.0.1:18800/hub".into()], Some(&meta), Some(&cfg)).expect("cli beats meta");
    assert_eq!(from_cli[0].url, "ws://127.0.0.1:18800/hub");
}

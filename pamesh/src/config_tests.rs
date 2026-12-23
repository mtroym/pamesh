use super::*;

#[test]
fn starter_template_parses_and_validates() {
    let tpl = PameshConfig::starter_template();
    let cfg = PameshConfig::from_toml_str(&tpl).expect("starter template must validate");
    assert_eq!(cfg.node.roles, vec![Role::Member]);
    assert_eq!(cfg.upgrade.channel, "alpha");
    assert!(!cfg.upgrade.auto_apply);
}

#[test]
fn config_rejects_invalid_combinations() {
    // 1. 空角色列表
    assert!(PameshConfig::from_toml_str("[node]\nroles = []\n").is_err());

    // 2. 开 hub 角色但缺 [hub_role]
    assert!(PameshConfig::from_toml_str("[node]\nroles = [\"hub\"]\n").is_err());

    // 3. [hub_role].listen 非回环地址
    let non_loopback = r#"
[node]
roles = ["hub"]
[hub_role]
hub_id = "home"
listen = "0.0.0.0:18800"
token_file = "/tmp/hub.token"
"#;
    assert!(PameshConfig::from_toml_str(non_loopback).is_err());

    // 4. TLS 证书未成对
    let unpaired_tls = r#"
[node]
roles = ["hub"]
[hub_role]
hub_id = "home"
listen = "127.0.0.1:18800"
token_file = "/tmp/hub.token"
direct_listen = "[::]:8443"
tls_cert_file = "/tmp/cert.pem"
"#;
    assert!(PameshConfig::from_toml_str(unpaired_tls).is_err());

    // 5. ACME 与静态 TLS 互斥
    let acme_and_tls = r#"
[node]
roles = ["hub"]
[hub_role]
hub_id = "home"
listen = "127.0.0.1:18800"
token_file = "/tmp/hub.token"
direct_listen = "[::]:8443"
tls_cert_file = "/tmp/cert.pem"
tls_key_file = "/tmp/key.pem"
acme_host = "hub.example.com"
"#;
    assert!(PameshConfig::from_toml_str(acme_and_tls).is_err());

    // 6. Hub 数据目录与成员身份目录重叠
    let overlap = r#"
[node]
state_dir = "/tmp/pamesh-test"
identity_dir = "/tmp/pamesh-test/shared"
roles = ["member", "hub"]
[[hub]]
id = "home"
[[hub.route]]
name = "local"
url = "ws://127.0.0.1:18800/hub"
[hub_role]
hub_id = "home"
listen = "127.0.0.1:18800"
token_file = "/tmp/hub.token"
data_dir = "/tmp/pamesh-test/shared/hub"
"#;
    assert!(PameshConfig::from_toml_str(overlap).is_err());

    // 7. 双角色下 hub_id 错配
    let mismatch_hub_id = r#"
[node]
roles = ["member", "hub"]
[[hub]]
id = "other"
[[hub.route]]
name = "local"
url = "ws://127.0.0.1:18800/hub"
[hub_role]
hub_id = "home"
listen = "127.0.0.1:18800"
token_file = "/tmp/hub.token"
"#;
    assert!(PameshConfig::from_toml_str(mismatch_hub_id).is_err());

    // 8. 非回环明文 ws://
    let bad_ws = r#"
[[hub]]
id = "home"
[[hub.route]]
name = "plain"
url = "ws://203.0.113.10:18800/hub"
"#;
    assert!(PameshConfig::from_toml_str(bad_ws).is_err());

    // 9. fwd.tcp、非法 class、动作类错标为 data 及 [api].max_connections 边界校验
    let fwd_tcp = r#"
[[service]]
name = "fwd.tcp"
allow = ["same-person"]
"#;
    assert!(PameshConfig::from_toml_str(fwd_tcp).is_err());

    let bad_class = r#"
[[service]]
name = "myapp.cmd"
class = "invalid"
allow = ["same-person"]
"#;
    assert!(PameshConfig::from_toml_str(bad_class).is_err());

    let action_as_data = r#"
[[service]]
name = "term.input"
class = "data"
allow = ["same-person:device"]
"#;
    assert!(PameshConfig::from_toml_str(action_as_data).is_err());

    let valid_services = r#"
[api]
max_connections = 256
[[service]]
name = "term.input"
class = "action"
allow = ["same-person:device"]
[[service]]
name = "myapp.cmd"
class = "data"
require_fresh_roster = true
allow = ["same-person"]
"#;
    let parsed_valid = PameshConfig::from_toml_str(valid_services).expect("action 与 require_fresh_roster 配置应合法");
    assert_eq!(parsed_valid.api.max_connections, 256);
    assert!(parsed_valid.service[0].effective_require_fresh_roster());
    assert!(parsed_valid.service[1].effective_require_fresh_roster());

    assert!(PameshConfig::from_toml_str("[api]\nmax_connections = 0\n").is_err());
    assert!(PameshConfig::from_toml_str("[api]\nmax_connections = 10000\n").is_err());

    // 10. 通配符隧道白名单拒绝
    let bad_allowlist = r#"
[link]
corp_if_allowlist = ["utun*"]
"#;
    assert!(PameshConfig::from_toml_str(bad_allowlist).is_err());

    // 11. 错误 SPKI pin 拒绝
    let bad_pin = r#"
[[hub]]
id = "home"
pins = ["deadbeef"]
[[hub.route]]
name = "v6"
url = "wss://[2001:db8::10]:8443/hub"
"#;
    assert!(PameshConfig::from_toml_str(bad_pin).is_err());
}

#[test]
fn effective_stun_chain_matches_contract() {
    let hub_stuns = vec!["203.0.113.20:3478".to_owned(), "198.51.100.30:3478".to_owned()];

    // 1. ["none"] 全关
    assert_eq!(resolve_effective_stun_specs(&hub_stuns, &[" none ".to_owned()]), vec!["none"]);

    // 2. 显式非空配置：名册 Hub STUN + 本机配置并集，不强制追加 Cloudflare
    assert_eq!(
        resolve_effective_stun_specs(&hub_stuns, &["198.51.100.30:3478".to_owned(), "192.0.2.9:3478".to_owned()]),
        vec!["203.0.113.20:3478", "198.51.100.30:3478", "192.0.2.9:3478"]
    );

    // 3. 空配置：名册 Hub STUN 在前 + 内置 Cloudflare 兜底在后（默认路径）
    let empty_cfg = resolve_effective_stun_specs(&hub_stuns, &[]);
    assert_eq!(empty_cfg, vec!["203.0.113.20:3478", "198.51.100.30:3478", DEFAULT_STUN_SERVERS[0], DEFAULT_STUN_SERVERS[1],]);

    // 4. 重复/混合大小写的 none 仍视为显式禁用
    assert_eq!(resolve_effective_stun_specs(&hub_stuns, &["none".to_owned(), " NONE ".to_owned()]), vec!["none"]);

    // 5. 显式列表里混入 none 时忽略 none，只保留显式自建项，不追加 Cloudflare
    assert_eq!(
        resolve_effective_stun_specs(&hub_stuns, &["none".to_owned(), "192.0.2.9:3478".to_owned()]),
        vec!["203.0.113.20:3478", "198.51.100.30:3478", "192.0.2.9:3478"]
    );

    // 6. 空配置且没有名册 Hub STUN：仍取默认 Cloudflare 这一对
    assert_eq!(resolve_effective_stun_specs(&[], &[]), vec![DEFAULT_STUN_SERVERS[0], DEFAULT_STUN_SERVERS[1]]);
}

#[test]
fn config_rejects_custom_service_declared_action() {
    // 网关只按内置服务名认动作类（只收设备、名册落后即拒），自定义名写 class = "action" 在网关里不生效，加载即拒。
    let custom_action = r#"
[[service]]
name = "myapp.exec"
class = "action"
direction = "inbound"
allow = ["same-person:device"]
"#;
    match PameshConfig::from_toml_str(custom_action) {
        Err(PameshError::Config(msg)) => assert!(msg.contains("不是内置动作类服务"), "错误信息没说清原因：{msg}"),
        other => panic!("自定义名声明 class = \"action\" 应报配置错误，实际是 {other:?}"),
    }

    // 想要同样的新鲜度门控，用 data + require_fresh_roster。
    let custom_fresh = r#"
[[service]]
name = "myapp.exec"
class = "data"
require_fresh_roster = true
direction = "inbound"
allow = ["same-person:device"]
"#;
    let cfg = PameshConfig::from_toml_str(custom_fresh).expect("自定义服务用 data + require_fresh_roster 合法");
    assert!(cfg.service[0].effective_require_fresh_roster());
}

use std::os::unix::fs::PermissionsExt;

use super::*;

fn sample_cfg(dir: &Path, token_file: PathBuf) -> EmbeddedHubConfig {
    EmbeddedHubConfig {
        exe_path: PathBuf::from("/usr/local/bin/pamesh"),
        hub_id: "home".into(),
        listen: "127.0.0.1:18800".parse().unwrap(),
        data_dir: dir.join("hub"),
        token_file,
        direct_listen: Some("[::]:8443".into()),
        tls_cert_file: Some(dir.join("tls/hub.crt.pem")),
        tls_key_file: Some(dir.join("tls/hub.key.pem")),
        acme_host: None,
        acme_http: None,
        acme_cache: None,
        stun_listen: Some("0.0.0.0:3478".into()),
        origins: vec!["app.example.com".into()],
        max_conns: Some(64),
    }
}

#[test]
fn isolation_validation_enforces_loopback_overlap_token_and_tls() {
    let tmp = tempfile::tempdir().unwrap();
    let tok = tmp.path().join("hub.token");
    std::fs::write(&tok, "0123456789abcdef0123\n").unwrap();
    std::fs::set_permissions(&tok, std::fs::Permissions::from_mode(0o600)).unwrap();

    let id_dir = tmp.path().join("node");
    std::fs::create_dir_all(&id_dir).unwrap();

    let ok_cfg = sample_cfg(tmp.path(), tok.clone());
    assert!(validate_embedded_hub_isolation(&ok_cfg, &[id_dir.as_path()]).is_ok());

    // 非回环 listen 拒绝
    let mut bad_listen = ok_cfg.clone();
    bad_listen.listen = "0.0.0.0:18800".parse().unwrap();
    assert!(validate_embedded_hub_isolation(&bad_listen, &[id_dir.as_path()]).is_err());

    // 数据目录重叠拒绝
    let mut overlap = ok_cfg.clone();
    overlap.data_dir = id_dir.join("hub");
    assert!(validate_embedded_hub_isolation(&overlap, &[id_dir.as_path()]).is_err());

    // 令牌权限过宽（0644）拒绝
    std::fs::set_permissions(&tok, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(validate_embedded_hub_isolation(&ok_cfg, &[id_dir.as_path()]).is_err());

    // 令牌过短拒绝
    std::fs::set_permissions(&tok, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&tok, "short").unwrap();
    assert!(validate_embedded_hub_isolation(&ok_cfg, &[id_dir.as_path()]).is_err());

    // TLS 未配对拒绝
    std::fs::write(&tok, "0123456789abcdef0123").unwrap();
    let mut bad_tls = ok_cfg;
    bad_tls.tls_key_file = None;
    assert!(validate_embedded_hub_isolation(&bad_tls, &[id_dir.as_path()]).is_err());
}

#[test]
fn build_hub_serve_args_includes_all_flags_without_secret() {
    let tmp = tempfile::tempdir().unwrap();
    let tok = tmp.path().join("hub.token");
    let cfg = sample_cfg(tmp.path(), tok);
    let args: Vec<String> = build_hub_serve_args(&cfg).into_iter().map(|s| s.to_string_lossy().into_owned()).collect();
    assert_eq!(args[0], "hub-worker");
    assert_eq!(args[1], "serve");
    assert!(args.windows(2).any(|w| w == ["--token-file", cfg.token_file.to_str().unwrap()]));
    assert!(!args.iter().any(|a| a == "--hub-id"));
    assert!(args.windows(2).any(|w| w == ["--direct-listen", "[::]:8443"]));
    assert!(args.windows(2).any(|w| w == ["--stun-listen", "0.0.0.0:3478"]));
    assert!(args.windows(2).any(|w| w == ["--origins", "app.example.com"]));
    assert!(!args.iter().any(|a| a == "--token"));
}

#[cfg(feature = "hub")]
#[test]
fn hub_worker_handles_version_flag() {
    assert_eq!(run_hub_worker_args(vec![OsString::from("--version")]), ExitCode::SUCCESS);
}

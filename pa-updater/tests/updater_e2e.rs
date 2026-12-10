//! `pa-updater` 端到端集成测试（基于 `127.0.0.1` 回环 HTTP/1.1 测试服务）。

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, STANDARD_NO_PAD as B64_NO_PAD};
use pa_updater::{
    ApplyOutcome, ArtifactEntry, ArtifactFormat, CheckOutcome, HttpClientConfig, InstallOptions, MANIFEST_SCHEMA_VERSION,
    MAX_MANIFEST_BYTES, MAX_PUBKEY_FILE_BYTES, MIN_PROD_INTERVAL_SECS, MIN_TEST_INTERVAL_MS, OFFICIAL_TRIPLES, ReleaseKeypair,
    ReleaseManifest, RollbackOptions, SemVer, TrustedKeys, TrustedReleaseKeys, UpdateConfig, UpdateCoordinator, UpdateError, UpgradeState,
    build_version, compute_backoff_delay, current_target_triple, decode_seed_hex, decode_signature_base64, decode_signature_bytes,
    decode_signature_hex, decode_signing_seed_bytes, derive_upgrade_state_dir, encode_pubkey_hex, encode_seed_hex_line_zeroizing,
    encode_seed_hex_zeroizing, encode_signature_base64, encode_signature_hex, extract_semver_from_version_output,
    fallback_version_from_state, generate_keypair, install_binary_with_options, parse_check_interval, parse_http_url, probe_binary_version,
    record_rollback_outcome, resolve_artifact_key, resolve_redirect_url, resolve_trusted_keys, resolve_version, run_version_smoke,
    sign_manifest_bytes, validate_channel, verify_manifest_bytes,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;

#[derive(Clone)]
enum MockReply {
    Fixed { status: u16, body: Vec<u8> },
    Chunked { status: u16, chunks: Vec<Vec<u8>> },
    Redirect { status: u16, location: String },
}

struct MockHttpServer {
    addr: SocketAddr,
    routes: Arc<RwLock<HashMap<String, MockReply>>>,
    stop: CancellationToken,
    handle: tokio::task::JoinHandle<()>,
}

impl MockHttpServer {
    async fn start(initial_routes: HashMap<String, MockReply>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("绑定回环测试端口");
        let addr = listener.local_addr().expect("读取本地绑定地址");
        let routes = Arc::new(RwLock::new(initial_routes));
        let stop = CancellationToken::new();
        let routes_bg = routes.clone();
        let stop_bg = stop.clone();

        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_bg.cancelled() => break,
                    accepted = listener.accept() => {
                        let Ok((mut stream, _)) = accepted else { break };
                        let routes_conn = routes_bg.clone();
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 4096];
                            let mut total = 0usize;
                            loop {
                                if total >= buf.len() {
                                    break;
                                }
                                let Ok(n) = stream.read(&mut buf[total..]).await else { return };
                                if n == 0 {
                                    break;
                                }
                                total += n;
                                if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                                    break;
                                }
                            }
                            let req = String::from_utf8_lossy(&buf[..total]);
                            let path = req
                                .lines()
                                .next()
                                .and_then(|line| line.split_whitespace().nth(1))
                                .unwrap_or("/")
                                .to_owned();
                            let reply = routes_conn.read().await.get(&path).cloned();
                            match reply {
                                Some(MockReply::Fixed { status, body }) => {
                                    let head = format!(
                                        "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                        body.len()
                                    );
                                    let _ = stream.write_all(head.as_bytes()).await;
                                    let _ = stream.write_all(&body).await;
                                }
                                Some(MockReply::Chunked { status, chunks }) => {
                                    let head = format!(
                                        "HTTP/1.1 {status} OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                                    );
                                    let _ = stream.write_all(head.as_bytes()).await;
                                    for chunk in chunks {
                                        let hdr = format!("{:x}\r\n", chunk.len());
                                        let _ = stream.write_all(hdr.as_bytes()).await;
                                        let _ = stream.write_all(&chunk).await;
                                        let _ = stream.write_all(b"\r\n").await;
                                    }
                                    let _ = stream.write_all(b"0\r\n\r\n").await;
                                }
                                Some(MockReply::Redirect { status, location }) => {
                                    let head = format!(
                                        "HTTP/1.1 {status} Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    );
                                    let _ = stream.write_all(head.as_bytes()).await;
                                }
                                None => {
                                    let _ = stream
                                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                        .await;
                                }
                            }
                            let _ = stream.shutdown().await;
                        });
                    }
                }
            }
        });

        Self { addr, routes, stop, handle }
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    async fn set_route(&self, path: &str, reply: MockReply) {
        self.routes.write().await.insert(path.to_owned(), reply);
    }

    async fn shutdown(self) {
        self.stop.cancel();
        let _ = self.handle.await;
    }
}

fn make_version_script(version_text: &str) -> Vec<u8> {
    format!("#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  printf 'pa-test {version_text}\\n'\n  exit 0\nfi\nexit 1\n").into_bytes()
}

/// 写测试可执行脚本：本进程不持有写句柄，避开同进程别的用例并发 fork 继承写句柄导致的 `ETXTBSY`。
fn write_executable_script(path: &Path, body: &[u8]) {
    pa_fs_sec::test_support::write_executable(path, body, 0o755).expect("写入测试可执行脚本");
}

/// 取可执行脚本的 `--version` 输出（要求退出码 0）。`.prev` 这类文件是生产代码在本进程里写出、没自检过的，并发 fork
/// 的子进程可能还持有写句柄，所以和生产一样走 `run_version_smoke`（遇到 `ETXTBSY` 有界退避重试）。
async fn run_version_output(path: &Path) -> String {
    run_version_smoke(path, "", Duration::from_secs(5)).await.expect("运行测试可执行脚本")
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    hex::encode(digest)
}

fn build_signed_manifest(
    kp: &ReleaseKeypair,
    version: &str,
    target_triple: &str,
    artifact_url: String,
    artifact_sha256: String,
    artifact_size: u64,
) -> (Vec<u8>, Vec<u8>) {
    let mut artifacts = BTreeMap::new();
    artifacts.insert(
        target_triple.to_owned(),
        ArtifactEntry { url: artifact_url, sha256: artifact_sha256, size: artifact_size, format: ArtifactFormat::Raw },
    );
    let manifest = ReleaseManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        version: version.to_owned(),
        min_protocol_version: 1,
        published_at: "2026-12-03T00:00:00Z".to_owned(),
        channel: "stable".to_owned(),
        artifacts,
    };
    let manifest_bytes = manifest.to_canonical_json_bytes().expect("序列化测试清单");
    let sig = kp.sign_manifest(&manifest_bytes);
    let sig_b64 = encode_signature_base64(&sig).into_bytes();
    (manifest_bytes, sig_b64)
}

fn loopback_config(
    current_version: &str,
    base_url: &str,
    trusted: TrustedReleaseKeys,
    target_exe: &Path,
    state_dir: &Path,
    target_triple: &str,
) -> UpdateConfig {
    let mut cfg =
        UpdateConfig::new(current_version, format!("{base_url}/manifest.json"), trusted, target_exe.to_path_buf(), state_dir.to_path_buf());
    cfg.target_triple = Some(target_triple.to_owned());
    cfg.http = HttpClientConfig {
        allow_insecure_loopback_http: true,
        connect_timeout: Duration::from_secs(5),
        total_timeout: Duration::from_secs(15),
        ..HttpClientConfig::default()
    };
    cfg
}

#[test]
fn semver_strict_parsing_and_ordering() {
    let chain = [
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-alpha.beta",
        "1.0.0-beta",
        "1.0.0-beta.2",
        "1.0.0-beta.11",
        "1.0.0-rc.1",
        "1.0.0",
        "1.0.1",
        "1.1.0",
        "2.0.0",
    ];
    let parsed: Vec<SemVer> = chain.iter().map(|s| SemVer::parse(s).expect("合法 SemVer")).collect();
    for pair in parsed.windows(2) {
        assert!(pair[0] < pair[1], "期望 {} < {}", pair[0], pair[1]);
    }

    let with_meta_a = SemVer::parse("1.0.0+build.1").expect("合法带 build 元数据");
    let with_meta_b = SemVer::parse("1.0.0+build.2").expect("合法带 build 元数据");
    let plain = SemVer::parse("1.0.0").expect("合法正式版");
    assert_eq!(with_meta_a, with_meta_b);
    assert_eq!(with_meta_a, plain);
    assert!(with_meta_a.has_build_metadata());
    assert!(SemVer::parse("1.0.0-01a").expect("字母数字预发布允许 01a").is_prerelease());

    for bad in [
        "",
        "1",
        "1.2",
        "1.2.3.4",
        "v1.2.3",
        "01.2.3",
        "1.02.3",
        "1.2.03",
        "+1.2.3",
        "1.2.3-",
        "1.2.3-01",
        "1.2.3-alpha..1",
        "1.2.3-.alpha",
        "1.2.3-alpha.",
        "1.2.3+",
        "1.2.3+a+b",
        "1.2.3+a..b",
        "1.2.3+bad_char",
        " 1.2.3",
    ] {
        assert!(SemVer::parse(bad).is_err(), "应当拒绝非法 SemVer: {bad:?}");
    }

    assert_eq!(resolve_version("0.1.0", None), "0.1.0");
    assert_eq!(resolve_version("0.1.0", Some("")), "0.1.0");
    assert_eq!(resolve_version("0.1.0", Some("0.9.0")), "0.9.0");
    const BUILT: &str = build_version!();
    assert!(!BUILT.is_empty());
    let triple = current_target_triple().expect("当前开发/测试宿主机应在 4 个官方目标平台内");
    assert!(!triple.is_empty());
}

#[test]
fn sign_and_trusted_keys_validation() {
    let kp1 = generate_keypair().expect("生成密钥对 1");
    let kp2 = generate_keypair().expect("生成密钥对 2");
    let payload = br#"{"schema_version":1,"version":"0.2.0"}"#;

    let sig1 = sign_manifest_bytes(kp1.seed(), payload);
    let sig2 = sign_manifest_bytes(kp2.seed(), payload);
    let sig1_hex = encode_signature_hex(&sig1);
    assert_eq!(decode_signature_hex(&sig1_hex).expect("hex 解码签名"), sig1);
    let sig1_b64 = encode_signature_base64(&sig1);
    assert_eq!(decode_signature_base64(&sig1_b64).expect("base64 解码签名"), sig1);
    assert_eq!(decode_signature_bytes(&sig1).expect("原始 64 字节解码"), sig1);
    assert_eq!(decode_signature_bytes(sig1_hex.as_bytes()).expect("hex 字节解码"), sig1);
    assert_eq!(decode_signature_bytes(sig1_b64.as_bytes()).expect("base64 字节解码"), sig1);

    let list_spec = format!("{}, {}, {}", kp1.public_key_hex(), kp2.public_key_hex(), kp1.public_key_hex());
    let trusted = TrustedReleaseKeys::parse_hex_list(&list_spec).expect("解析含重复项的多公钥列表");
    assert_eq!(trusted.len(), 2, "重复公钥应自动去重");
    assert_eq!(verify_manifest_bytes(&trusted, payload, &sig1).expect("公钥 1 验签"), kp1.public_key());
    assert_eq!(verify_manifest_bytes(&trusted, payload, &sig2).expect("公钥 2 验签"), kp2.public_key());

    assert!(TrustedReleaseKeys::new(vec![]).is_err());
    assert!(TrustedReleaseKeys::from_single([0u8; 32]).is_err(), "全零公钥必须拒绝");
    let mut identity_pt = [0u8; 32];
    identity_pt[0] = 1;
    assert!(TrustedReleaseKeys::from_single(identity_pt).is_err(), "单位元小阶公钥必须拒绝");
    assert!(TrustedReleaseKeys::parse_hex_list("").is_err());
    assert!(TrustedReleaseKeys::parse_hex_list(&format!("{},", kp1.public_key_hex())).is_err());

    let dbg = format!("{kp1:?}");
    assert!(!dbg.contains(&hex::encode(kp1.seed())), "Debug 绝不能输出私钥种子");
    let bad_seed = "deadbeef".repeat(8);
    let seed_err = decode_seed_hex(&format!("{bad_seed}zz")).expect_err("非法长度种子必须报错");
    assert!(!seed_err.to_string().contains(&bad_seed), "错误文本绝不能回显私钥输入");
    assert_eq!(encode_pubkey_hex(&kp1.public_key()), kp1.public_key_hex());
}

#[test]
fn url_and_redirect_security_policies() {
    assert!(parse_http_url("https://releases.example.com/pa/manifest.json", false).is_ok());
    assert!(parse_http_url("http://127.0.0.1:8080/manifest.json", false).is_err());
    assert!(parse_http_url("http://127.0.0.1:8080/manifest.json", true).is_ok());
    assert!(parse_http_url("http://[::1]:8080/manifest.json", true).is_ok());
    assert!(parse_http_url("http://localhost:8080/manifest.json", true).is_err());
    assert!(parse_http_url("http://127.0.0.2:8080/manifest.json", true).is_err());
    assert!(parse_http_url("http://example.com/manifest.json", true).is_err());
    assert!(parse_http_url("https://user:pass@example.com/manifest.json", false).is_err());
    assert!(parse_http_url("http://user@127.0.0.1:8080/manifest.json", true).is_err());
    assert!(parse_http_url("https://example.com/manifest.json#frag", false).is_err());
    assert!(parse_http_url("ftp://example.com/manifest.json", false).is_err());

    let https_origin = parse_http_url("https://releases.example.com/v1/manifest.json", false).expect("解析 HTTPS 源 URL");
    assert!(resolve_redirect_url(&https_origin, "http://releases.example.com/v2/manifest.json", false).is_err());
    assert!(
        resolve_redirect_url(&https_origin, "http://127.0.0.1:8080/manifest.json", true).is_err(),
        "即使测试开启回环明文，也严禁 HTTPS -> HTTP 重定向降级"
    );
    let next = resolve_redirect_url(&https_origin, "/cdn/bin", false).expect("允许同源相对路径重定向");
    assert!(next.is_tls);
    assert_eq!(next.connect_host, "releases.example.com");
    assert_eq!(next.path_and_query, "/cdn/bin");

    assert_eq!(compute_backoff_delay(Duration::from_secs(10), Duration::from_secs(60), 1), Duration::from_secs(10));
    assert_eq!(compute_backoff_delay(Duration::from_secs(10), Duration::from_secs(60), 2), Duration::from_secs(20));
    assert_eq!(compute_backoff_delay(Duration::from_secs(10), Duration::from_secs(60), 5), Duration::from_secs(60));
}

#[tokio::test]
async fn e2e_upgrade_redirect_chunked_inode_swap_and_rollback() {
    let tmp = tempfile::tempdir().expect("创建临时目录");
    let bin_dir = tmp.path().join("bin");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&bin_dir).expect("创建 bin 目录");

    let target_exe = bin_dir.join("pamesh");
    let old_script = make_version_script("0.1.0");
    write_executable_script(&target_exe, &old_script);
    let old_ino = fs::metadata(&target_exe).expect("读取旧文件元数据").ino();
    assert_eq!(run_version_output(&target_exe).await, "pa-test 0.1.0");

    let new_script = make_version_script("0.2.0");
    let new_sha = sha256_hex(&new_script);
    let kp = generate_keypair().expect("生成发布密钥对");
    let trusted = TrustedReleaseKeys::from_single(kp.public_key()).expect("构造信任锚");
    let triple = current_target_triple().expect("目标三元组");

    let server = MockHttpServer::start(HashMap::new()).await;
    let base = server.base_url();
    let (manifest_bytes, sig_bytes) =
        build_signed_manifest(&kp, "0.2.0", triple, format!("{base}/download/v0.2.0"), new_sha, new_script.len() as u64);

    let mid = new_script.len() / 2;
    server.set_route("/manifest.json", MockReply::Fixed { status: 200, body: manifest_bytes }).await;
    server.set_route("/manifest.json.sig", MockReply::Fixed { status: 200, body: sig_bytes }).await;
    server.set_route("/download/v0.2.0", MockReply::Redirect { status: 302, location: "/cdn/pamesh-0.2.0".to_owned() }).await;
    server
        .set_route(
            "/cdn/pamesh-0.2.0",
            MockReply::Chunked { status: 200, chunks: vec![new_script[..mid].to_vec(), new_script[mid..].to_vec()] },
        )
        .await;

    let cfg = loopback_config("0.1.0", &base, trusted, &target_exe, &state_dir, triple);
    let coordinator = UpdateCoordinator::new(cfg).expect("创建自升级协调器");
    let on_restart = CancellationToken::new();

    let applied = coordinator.check_and_apply(Some(&on_restart)).await.expect("完整自升级应成功");
    match applied {
        ApplyOutcome::Applied { previous, new_version, install } => {
            assert_eq!(previous.to_string(), "0.1.0");
            assert_eq!(new_version.to_string(), "0.2.0");
            assert!(install.smoke_output.contains("0.2.0"));
            assert!(install.backup_exe.is_some());
        }
        other => panic!("期望 ApplyOutcome::Applied，实际为 {other:?}"),
    }
    assert!(on_restart.is_cancelled(), "原子替换完成后必须触发 on_restart.cancel()");

    let new_ino = fs::metadata(&target_exe).expect("读取新文件元数据").ino();
    assert_ne!(old_ino, new_ino, "必须通过全新 inode 原子替换（AMFI / ETXTBSY 安全）");
    assert_eq!(run_version_output(&target_exe).await, "pa-test 0.2.0");

    let prev_path = bin_dir.join("pamesh.prev");
    assert!(prev_path.is_file(), "必须创建 .prev 备份文件");
    assert_eq!(run_version_output(&prev_path).await, "pa-test 0.1.0");

    let state_mode = fs::metadata(state_dir.join("upgrade-state.json")).expect("状态文件应存在").permissions().mode() & 0o777;
    assert_eq!(state_mode, 0o600, "upgrade-state.json 必须保持 0600 权限");

    let snap = coordinator.status().await;
    assert_eq!(snap.highest_seen_version, "0.2.0");
    assert_eq!(snap.active_version, "0.2.0");
    assert_eq!(snap.previous_version.as_deref(), Some("0.1.0"));
    assert!(snap.applied_pending_restart);

    let rollback_restart = CancellationToken::new();
    let rb = coordinator
        .rollback(
            RollbackOptions { verify_smoke: true, expected_version: Some("0.1.0".to_owned()), smoke_timeout: Duration::from_secs(5) },
            Some(&rollback_restart),
        )
        .await
        .expect("回滚应成功");
    assert!(rollback_restart.is_cancelled());
    assert!(rb.smoke_output.as_deref().is_some_and(|s| s.contains("0.1.0")));

    let rolled_ino = fs::metadata(&target_exe).expect("读取回滚后元数据").ino();
    assert_ne!(rolled_ino, new_ino, "回滚也必须使用全新 staging inode 原子替换");
    assert_eq!(run_version_output(&target_exe).await, "pa-test 0.1.0");

    let state_after_rb = UpgradeState::load_or_init(&state_dir, &SemVer::parse("0.1.0").expect("0.1.0")).expect("读取回滚后状态");
    assert_eq!(state_after_rb.highest_seen_version, "0.2.0", "回滚绝不可降低 highest_seen_version");

    server.shutdown().await;
}

#[tokio::test]
async fn e2e_rejects_tampered_signature() {
    let tmp = tempfile::tempdir().expect("创建临时目录");
    let target_exe = tmp.path().join("pamesh");
    let state_dir = tmp.path().join("state");
    write_executable_script(&target_exe, &make_version_script("0.1.0"));
    let old_ino = fs::metadata(&target_exe).expect("旧元数据").ino();

    let kp = generate_keypair().expect("密钥对");
    let trusted = TrustedReleaseKeys::from_single(kp.public_key()).expect("信任锚");
    let triple = current_target_triple().expect("三元组");
    let new_script = make_version_script("0.2.0");

    let server = MockHttpServer::start(HashMap::new()).await;
    let base = server.base_url();
    let (mut manifest_bytes, sig_bytes) =
        build_signed_manifest(&kp, "0.2.0", triple, format!("{base}/bin"), sha256_hex(&new_script), new_script.len() as u64);
    manifest_bytes.push(b' ');

    server.set_route("/manifest.json", MockReply::Fixed { status: 200, body: manifest_bytes }).await;
    server.set_route("/manifest.json.sig", MockReply::Fixed { status: 200, body: sig_bytes }).await;
    server.set_route("/bin", MockReply::Fixed { status: 200, body: new_script }).await;

    let coordinator = UpdateCoordinator::new(loopback_config("0.1.0", &base, trusted, &target_exe, &state_dir, triple)).expect("协调器");
    let restart = CancellationToken::new();
    let err = coordinator.check_and_apply(Some(&restart)).await.expect_err("篡改清单字节必须拒签");
    assert!(matches!(err, UpdateError::InvalidSignature(_)), "期望 InvalidSignature，实际 {err:?}");
    assert!(!restart.is_cancelled());
    assert_eq!(fs::metadata(&target_exe).expect("元数据").ino(), old_ino);

    server.shutdown().await;
}

#[tokio::test]
async fn e2e_rejects_sha256_and_size_mismatch() {
    let tmp = tempfile::tempdir().expect("创建临时目录");
    let target_exe = tmp.path().join("pamesh");
    let state_dir = tmp.path().join("state");
    write_executable_script(&target_exe, &make_version_script("0.1.0"));

    let kp = generate_keypair().expect("密钥对");
    let trusted = TrustedReleaseKeys::from_single(kp.public_key()).expect("信任锚");
    let triple = current_target_triple().expect("三元组");
    let new_script = make_version_script("0.2.0");

    let server = MockHttpServer::start(HashMap::new()).await;
    let base = server.base_url();

    // 场景 1：SHA-256 不匹配
    let wrong_sha = "a".repeat(64);
    let (m_sha, s_sha) = build_signed_manifest(&kp, "0.2.0", triple, format!("{base}/bin"), wrong_sha, new_script.len() as u64);
    server.set_route("/manifest.json", MockReply::Fixed { status: 200, body: m_sha }).await;
    server.set_route("/manifest.json.sig", MockReply::Fixed { status: 200, body: s_sha }).await;
    server.set_route("/bin", MockReply::Fixed { status: 200, body: new_script.clone() }).await;

    let coordinator = UpdateCoordinator::new(loopback_config("0.1.0", &base, trusted, &target_exe, &state_dir, triple)).expect("协调器");
    let restart = CancellationToken::new();
    let err = coordinator.check_and_apply(Some(&restart)).await.expect_err("SHA-256 不匹配必须拒绝");
    assert!(matches!(err, UpdateError::ChecksumMismatch), "期望 ChecksumMismatch，实际 {err:?}");
    assert!(!restart.is_cancelled());

    // 场景 2：文件大小不匹配（声明大小 != 实际响应大小）
    let (m_size, s_size) =
        build_signed_manifest(&kp, "0.2.0", triple, format!("{base}/bin"), sha256_hex(&new_script), (new_script.len() as u64) + 17);
    server.set_route("/manifest.json", MockReply::Fixed { status: 200, body: m_size }).await;
    server.set_route("/manifest.json.sig", MockReply::Fixed { status: 200, body: s_size }).await;

    let err2 = coordinator.check_and_apply(Some(&restart)).await.expect_err("大小不匹配必须拒绝");
    assert!(matches!(err2, UpdateError::SizeMismatch { .. }), "期望 SizeMismatch，实际 {err2:?}");
    assert!(!restart.is_cancelled());
    assert_eq!(run_version_output(&target_exe).await, "pa-test 0.1.0");

    server.shutdown().await;
}

#[tokio::test]
async fn e2e_rejects_downgrade_and_highest_seen_anti_rollback() {
    let tmp = tempfile::tempdir().expect("创建临时目录");
    let target_exe = tmp.path().join("pamesh");
    let state_dir = tmp.path().join("state");
    write_executable_script(&target_exe, &make_version_script("0.3.0"));

    let kp = generate_keypair().expect("密钥对");
    let trusted = TrustedReleaseKeys::from_single(kp.public_key()).expect("信任锚");
    let triple = current_target_triple().expect("三元组");
    let script_v2 = make_version_script("0.2.0");

    let server = MockHttpServer::start(HashMap::new()).await;
    let base = server.base_url();
    let (m_v2, s_v2) = build_signed_manifest(&kp, "0.2.0", triple, format!("{base}/bin"), sha256_hex(&script_v2), script_v2.len() as u64);
    server.set_route("/manifest.json", MockReply::Fixed { status: 200, body: m_v2 }).await;
    server.set_route("/manifest.json.sig", MockReply::Fixed { status: 200, body: s_v2 }).await;
    server.set_route("/bin", MockReply::Fixed { status: 200, body: script_v2 }).await;

    // 场景 1：当前 0.3.0 拒绝降级到 0.2.0
    let coord_v3 =
        UpdateCoordinator::new(loopback_config("0.3.0", &base, trusted.clone(), &target_exe, &state_dir, triple)).expect("协调器 v3");
    let err = coord_v3.check_once().await.expect_err("0.3.0 -> 0.2.0 必须触发防降级拒绝");
    assert!(matches!(err, UpdateError::RollbackRejected { .. }), "期望 RollbackRejected，实际 {err:?}");

    // 场景 2：状态记录 highest_seen = 0.3.0，即使当前进程是 0.1.0，也必须拒绝重放 0.2.0
    let mut high_state = UpgradeState::new_initial(&SemVer::parse("0.1.0").expect("0.1.0"));
    high_state.highest_seen_version = "0.3.0".to_owned();
    high_state.save(&state_dir).expect("持久化高水位状态");
    assert!(high_state.check_anti_rollback(&SemVer::parse("0.1.0").expect("0.1.0"), &SemVer::parse("0.1.0").expect("0.1.0")).is_err());
    assert!(high_state.check_anti_rollback(&SemVer::parse("0.1.0").expect("0.1.0"), &SemVer::parse("0.2.0").expect("0.2.0")).is_err());

    let coord_v1 = UpdateCoordinator::new(loopback_config("0.1.0", &base, trusted, &target_exe, &state_dir, triple)).expect("协调器 v1");
    let err2 = coord_v1.check_once().await.expect_err("低于 highest_seen_version 的候选必须拒绝");
    assert!(matches!(err2, UpdateError::RollbackRejected { .. }), "期望 RollbackRejected，实际 {err2:?}");

    server.shutdown().await;
}

#[tokio::test]
async fn e2e_rejects_oversized_manifest_and_bad_smoke() {
    let tmp = tempfile::tempdir().expect("创建临时目录");
    let target_exe = tmp.path().join("pamesh");
    let state_dir = tmp.path().join("state");
    write_executable_script(&target_exe, &make_version_script("0.1.0"));
    let old_ino = fs::metadata(&target_exe).expect("旧元数据").ino();

    let kp = generate_keypair().expect("密钥对");
    let trusted = TrustedReleaseKeys::from_single(kp.public_key()).expect("信任锚");
    let triple = current_target_triple().expect("三元组");

    let server = MockHttpServer::start(HashMap::new()).await;
    let base = server.base_url();

    // 场景 1：超过 MAX_MANIFEST_BYTES 的超大清单直接拒绝
    let huge = vec![b'x'; (MAX_MANIFEST_BYTES as usize) + 1024];
    server.set_route("/manifest.json", MockReply::Fixed { status: 200, body: huge }).await;
    let coordinator = UpdateCoordinator::new(loopback_config("0.1.0", &base, trusted, &target_exe, &state_dir, triple)).expect("协调器");
    let err = coordinator.check_once().await.expect_err("超大清单必须拒绝");
    assert!(matches!(err, UpdateError::ResponseTooLarge { limit } if limit == MAX_MANIFEST_BYTES));

    // 场景 2：签名与 SHA-256 合法，但 --version 输出版本不匹配，自检失败且原二进制完好无损
    let wrong_ver_script = make_version_script("9.9.9");
    let (m_smoke, s_smoke) = build_signed_manifest(
        &kp,
        "0.2.0",
        triple,
        format!("{base}/bad-smoke"),
        sha256_hex(&wrong_ver_script),
        wrong_ver_script.len() as u64,
    );
    server.set_route("/manifest.json", MockReply::Fixed { status: 200, body: m_smoke }).await;
    server.set_route("/manifest.json.sig", MockReply::Fixed { status: 200, body: s_smoke }).await;
    server.set_route("/bad-smoke", MockReply::Fixed { status: 200, body: wrong_ver_script }).await;

    let check = coordinator.check_once().await.expect("check_once 应发现 0.2.0");
    assert!(matches!(check, CheckOutcome::UpdateAvailable { .. }));
    let restart = CancellationToken::new();
    let smoke_err = coordinator.check_and_apply(Some(&restart)).await.expect_err("自检版本不匹配必须拒绝替换");
    assert!(matches!(smoke_err, UpdateError::SmokeCheckFailed(_)));
    assert!(!restart.is_cancelled());
    assert_eq!(fs::metadata(&target_exe).expect("原文件元数据").ino(), old_ino);

    server.shutdown().await;
}

#[tokio::test]
async fn e2e_spawn_background_applies_and_cancels_restart() {
    let tmp = tempfile::tempdir().expect("创建临时目录");
    let target_exe = tmp.path().join("pamesh");
    let state_dir = tmp.path().join("state");
    write_executable_script(&target_exe, &make_version_script("0.1.0"));

    let kp = generate_keypair().expect("密钥对");
    let trusted = TrustedReleaseKeys::from_single(kp.public_key()).expect("信任锚");
    let triple = current_target_triple().expect("三元组");
    let new_script = make_version_script("0.2.0");

    let server = MockHttpServer::start(HashMap::new()).await;
    let base = server.base_url();
    let (m_bytes, s_bytes) =
        build_signed_manifest(&kp, "0.2.0", triple, format!("{base}/bin"), sha256_hex(&new_script), new_script.len() as u64);
    server.set_route("/manifest.json", MockReply::Fixed { status: 200, body: m_bytes }).await;
    server.set_route("/manifest.json.sig", MockReply::Fixed { status: 200, body: s_bytes }).await;
    server.set_route("/bin", MockReply::Fixed { status: 200, body: new_script }).await;

    let mut cfg = loopback_config("0.1.0", &base, trusted, &target_exe, &state_dir, triple);
    cfg.check_interval = Duration::from_millis(25);
    cfg.backoff_base = Duration::from_millis(25);
    cfg.auto_apply = true;

    let coordinator = Arc::new(UpdateCoordinator::new(cfg).expect("协调器"));
    let stop = CancellationToken::new();
    let on_restart = CancellationToken::new();
    let bg = coordinator.spawn_background(stop.clone(), on_restart.clone());

    tokio::time::timeout(Duration::from_secs(5), on_restart.cancelled()).await.expect("后台升级应在超时前触发 on_restart");
    bg.await.expect("后台任务应干净退出");
    assert_eq!(run_version_output(&target_exe).await, "pa-test 0.2.0");

    stop.cancel();
    server.shutdown().await;
}

#[tokio::test]
async fn e2e_enforces_channel_protocol_version_and_preserves_prev_on_repeat_apply() {
    let tmp = tempfile::tempdir().expect("创建临时目录");
    let target_exe = tmp.path().join("pa-hub");
    let state_dir = tmp.path().join("state");
    write_executable_script(&target_exe, &make_version_script("0.1.0"));
    let backup_exe = target_exe.with_extension("prev");

    let kp = generate_keypair().expect("密钥对");
    let trusted = TrustedReleaseKeys::from_single(kp.public_key()).expect("信任锚");
    let triple = current_target_triple().expect("三元组");
    let v2_script = make_version_script("0.2.0");

    let server = MockHttpServer::start(HashMap::new()).await;
    let base = server.base_url();

    // 1. signed nightly manifest rejected by stable expected_channel
    let nightly_manifest = ReleaseManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        version: "0.2.0".to_owned(),
        min_protocol_version: 1,
        published_at: "2026-12-03T00:00:00Z".to_owned(),
        channel: "nightly".to_owned(),
        artifacts: BTreeMap::from([(
            triple.to_owned(),
            ArtifactEntry {
                url: format!("{base}/v2"),
                sha256: sha256_hex(&v2_script),
                size: v2_script.len() as u64,
                format: ArtifactFormat::Raw,
            },
        )]),
    };
    let m_nightly = nightly_manifest.to_canonical_json_bytes().expect("serialize nightly");
    let s_nightly = encode_signature_base64(&kp.sign_manifest(&m_nightly)).into_bytes();
    server.set_route("/manifest.json", MockReply::Fixed { status: 200, body: m_nightly }).await;
    server.set_route("/manifest.json.sig", MockReply::Fixed { status: 200, body: s_nightly }).await;
    server.set_route("/v2", MockReply::Fixed { status: 200, body: v2_script.clone() }).await;

    let mut cfg = loopback_config("0.1.0", &base, trusted, &target_exe, &state_dir, triple);
    cfg.expected_channel = Some("stable".to_owned());
    cfg.supported_protocol_version = Some(1);
    let coord = UpdateCoordinator::new(cfg).expect("coordinator");
    let err_chan = coord.check_once().await.expect_err("nightly channel must be rejected by stable policy");
    assert!(matches!(err_chan, UpdateError::InvalidManifest(ref msg) if msg.contains("channel") || msg.contains("渠道")));

    // 2. signed stable manifest with min_protocol_version = 2 rejected when supported_protocol_version = 1
    let future_proto_manifest = ReleaseManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        version: "0.2.0".to_owned(),
        min_protocol_version: 2,
        published_at: "2026-12-03T00:00:00Z".to_owned(),
        channel: "stable".to_owned(),
        artifacts: nightly_manifest.artifacts.clone(),
    };
    let m_proto = future_proto_manifest.to_canonical_json_bytes().expect("serialize proto");
    let s_proto = encode_signature_base64(&kp.sign_manifest(&m_proto)).into_bytes();
    server.set_route("/manifest.json", MockReply::Fixed { status: 200, body: m_proto }).await;
    server.set_route("/manifest.json.sig", MockReply::Fixed { status: 200, body: s_proto }).await;
    let err_proto = coord.check_once().await.expect_err("min_protocol_version > supported must be rejected");
    assert!(matches!(err_proto, UpdateError::InvalidManifest(ref msg) if msg.contains("协议")));

    // 3. valid stable v0.2.0 applies cleanly once; repeated check_and_apply before restart MUST preserve 0.1.0 in .prev
    let (m_ok, s_ok) = build_signed_manifest(&kp, "0.2.0", triple, format!("{base}/v2"), sha256_hex(&v2_script), v2_script.len() as u64);
    server.set_route("/manifest.json", MockReply::Fixed { status: 200, body: m_ok }).await;
    server.set_route("/manifest.json.sig", MockReply::Fixed { status: 200, body: s_ok }).await;

    let first = coord.check_and_apply(None).await.expect("first apply succeeds");
    assert!(matches!(first, ApplyOutcome::Applied { .. }));
    assert_eq!(run_version_output(&target_exe).await, "pa-test 0.2.0");
    assert_eq!(run_version_output(&backup_exe).await, "pa-test 0.1.0");

    // Simulate even a newer 0.3.0 appearing before restart: repeat check_and_apply on the same un-restarted coordinator must NOT clobber 0.1.0 in .prev!
    let v3_script = make_version_script("0.3.0");
    let (m_v3, s_v3) = build_signed_manifest(&kp, "0.3.0", triple, format!("{base}/v3"), sha256_hex(&v3_script), v3_script.len() as u64);
    server.set_route("/manifest.json", MockReply::Fixed { status: 200, body: m_v3 }).await;
    server.set_route("/manifest.json.sig", MockReply::Fixed { status: 200, body: s_v3 }).await;
    server.set_route("/v3", MockReply::Fixed { status: 200, body: v3_script }).await;

    let second = coord.check_and_apply(None).await.expect("repeat apply while pending restart is idempotent");
    assert!(matches!(second, ApplyOutcome::UpToDate { .. }), "expected UpToDate, got {second:?}");
    assert_eq!(run_version_output(&target_exe).await, "pa-test 0.2.0");
    assert_eq!(run_version_output(&backup_exe).await, "pa-test 0.1.0", ".prev backup must still contain 0.1.0");

    server.shutdown().await;
}

#[test]
fn redirect_relative_urls_with_embedded_schemes_and_seed_helpers() {
    let https_origin = parse_http_url("https://releases.example.com/v1/manifest.json", false).expect("解析 HTTPS 源 URL");

    let rel_root =
        resolve_redirect_url(&https_origin, "/dl?next=https://other.example/bin", false).expect("含 https:// 查询参数的根相对重定向应放行");
    assert!(rel_root.is_tls);
    assert_eq!(rel_root.connect_host, "releases.example.com");
    assert_eq!(rel_root.path_and_query, "/dl?next=https://other.example/bin");

    let proto_rel = resolve_redirect_url(&https_origin, "//cdn.example.com/x?r=https://other.example/y", false)
        .expect("含 https:// 查询参数的协议相对重定向应放行");
    assert!(proto_rel.is_tls);
    assert_eq!(proto_rel.connect_host, "cdn.example.com");
    assert_eq!(proto_rel.path_and_query, "/x?r=https://other.example/y");

    let rel_sub = resolve_redirect_url(&https_origin, "sub/bin?next=https://other.example/z", false)
        .expect("含 https:// 查询参数的子路径相对重定向应放行");
    assert_eq!(rel_sub.path_and_query, "/v1/sub/bin?next=https://other.example/z");

    let rel_query =
        resolve_redirect_url(&https_origin, "?next=https://other.example/q", false).expect("仅含查询参数的相对重定向应保留基础路径");
    assert_eq!(rel_query.path_and_query, "/v1/manifest.json?next=https://other.example/q");

    assert!(resolve_redirect_url(&https_origin, "HTTP://releases.example.com/v2", false).is_err());
    assert!(resolve_redirect_url(&https_origin, "javascript:alert(1)", false).is_err());
    assert!(resolve_redirect_url(&https_origin, "ftp://example.com/bin", false).is_err());
    assert!(resolve_redirect_url(&https_origin, "/dl#frag", false).is_err());

    let kp = generate_keypair().expect("生成密钥对");
    let hex_buf = encode_seed_hex_zeroizing(kp.seed());
    let hex_line = encode_seed_hex_line_zeroizing(kp.seed());
    assert_eq!(hex_line[64], b'\n');
    assert_eq!(&*decode_signing_seed_bytes(kp.seed()).expect("原始 32 字节种子解码"), kp.seed());
    assert_eq!(&*decode_signing_seed_bytes(&hex_buf[..]).expect("64-hex 种子解码"), kp.seed());
    assert_eq!(&*decode_signing_seed_bytes(&hex_line[..]).expect("带换行 64-hex 种子解码"), kp.seed());
    let b64_std = B64_STD.encode(kp.seed());
    let b64_nopad = B64_NO_PAD.encode(kp.seed());
    assert_eq!(&*decode_signing_seed_bytes(b64_std.as_str()).expect("标准 Base64 种子解码"), kp.seed());
    assert_eq!(&*decode_signing_seed_bytes(b64_nopad.as_str()).expect("无填充 Base64 种子解码"), kp.seed());
    let bad_err = decode_signing_seed_bytes("not-a-valid-secret-seed-token").expect_err("非法种子必须报错");
    assert!(!bad_err.to_string().contains("not-a-valid-secret-seed-token"), "报错绝不可回显私钥输入");

    assert_eq!(extract_semver_from_version_output("pamesh 0.1.0"), Some("0.1.0".to_owned()));
    assert_eq!(extract_semver_from_version_output("pa-hub v1.2.3-rc.1 (commit abcdef)"), Some("1.2.3-rc.1".to_owned()));
    assert_eq!(extract_semver_from_version_output("pa-hub (v2.0.0)"), Some("2.0.0".to_owned()));
    assert_eq!(extract_semver_from_version_output("pa-hub unknown"), None);
}

#[tokio::test]
async fn e2e_rollback_prevents_auto_apply_loop_and_allows_strictly_newer() {
    let tmp = tempfile::tempdir().expect("创建临时目录");
    let bin_dir = tmp.path().join("bin");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&bin_dir).expect("创建 bin 目录");

    let target_exe = bin_dir.join("pamesh");
    write_executable_script(&target_exe, &make_version_script("0.1.0"));

    let kp = generate_keypair().expect("密钥对");
    let trusted = TrustedReleaseKeys::from_single(kp.public_key()).expect("信任锚");
    let triple = current_target_triple().expect("三元组");
    let v2_script = make_version_script("0.2.0");
    let v3_script = make_version_script("0.3.0");

    let server = MockHttpServer::start(HashMap::new()).await;
    let base = server.base_url();
    let (m_v2, s_v2) = build_signed_manifest(&kp, "0.2.0", triple, format!("{base}/v2"), sha256_hex(&v2_script), v2_script.len() as u64);
    server.set_route("/manifest.json", MockReply::Fixed { status: 200, body: m_v2 }).await;
    server.set_route("/manifest.json.sig", MockReply::Fixed { status: 200, body: s_v2 }).await;
    server.set_route("/v2", MockReply::Fixed { status: 200, body: v2_script }).await;

    // 1. 升级 0.1.0 -> 0.2.0 后执行回滚至 0.1.0
    let coord1 =
        UpdateCoordinator::new(loopback_config("0.1.0", &base, trusted.clone(), &target_exe, &state_dir, triple)).expect("协调器 1");
    assert!(matches!(coord1.check_and_apply(None).await.expect("应用 0.2.0"), ApplyOutcome::Applied { .. }));
    coord1.rollback(RollbackOptions::default(), None).await.expect("回滚至 0.1.0");
    assert_eq!(run_version_output(&target_exe).await, "pa-test 0.1.0");

    let state_after_rb = UpgradeState::load_or_init(&state_dir, &SemVer::parse("0.1.0").expect("0.1.0")).expect("读取状态");
    assert_eq!(state_after_rb.active_version, "0.1.0");
    assert_eq!(state_after_rb.highest_seen_version, "0.2.0");
    assert_eq!(state_after_rb.rolled_back_from.as_deref(), Some("0.2.0"));

    // 2. 模拟以 0.1.0 重启（auto_apply=true）：远端仍为 0.2.0 时必须跳过，禁止自动重装死循环
    let rolled_ino = fs::metadata(&target_exe).expect("元数据").ino();
    let coord_auto = UpdateCoordinator::new(loopback_config("0.1.0", &base, trusted.clone(), &target_exe, &state_dir, triple))
        .expect("重启后 auto_apply 协调器");
    assert!(matches!(coord_auto.check_once().await.expect("跳过已回滚版本"), CheckOutcome::UpToDate { .. }));
    assert!(matches!(coord_auto.check_and_apply(None).await.expect("不重装已回滚版本"), ApplyOutcome::UpToDate { .. }));
    assert_eq!(fs::metadata(&target_exe).expect("元数据").ino(), rolled_ino);
    assert_eq!(run_version_output(&target_exe).await, "pa-test 0.1.0");

    // 3. 人工显式检查（auto_apply=false）仍可看到 0.2.0 候选
    let mut manual_cfg = loopback_config("0.1.0", &base, trusted.clone(), &target_exe, &state_dir, triple);
    manual_cfg.auto_apply = false;
    let coord_manual = UpdateCoordinator::new(manual_cfg).expect("手动检查协调器");
    assert!(matches!(coord_manual.check_once().await.expect("手动检查"), CheckOutcome::UpdateAvailable { .. }));

    // 4. 发布严格更高版本 0.3.0：auto_apply 自动应用并清除 rolled_back_from
    let (m_v3, s_v3) = build_signed_manifest(&kp, "0.3.0", triple, format!("{base}/v3"), sha256_hex(&v3_script), v3_script.len() as u64);
    server.set_route("/manifest.json", MockReply::Fixed { status: 200, body: m_v3 }).await;
    server.set_route("/manifest.json.sig", MockReply::Fixed { status: 200, body: s_v3 }).await;
    server.set_route("/v3", MockReply::Fixed { status: 200, body: v3_script }).await;

    let applied_v3 = coord_auto.check_and_apply(None).await.expect("0.3.0 应正常自动升级");
    assert!(matches!(applied_v3, ApplyOutcome::Applied { ref new_version, .. } if new_version.to_string() == "0.3.0"));
    let state_after_v3 = UpgradeState::load_or_init(&state_dir, &SemVer::parse("0.3.0").expect("0.3.0")).expect("读取 v3 状态");
    assert_eq!(state_after_v3.rolled_back_from, None, "应用严格更新版本后必须清除 rolled_back_from");
    assert_eq!(state_after_v3.highest_seen_version, "0.3.0");

    // 5. 验证 effective_ver 修复：磁盘遗留 active_version=0.3.0（无 rolled_back_from）时，重启后的 0.1.0 仍可重新升级到 0.3.0
    let stale_state_dir = tmp.path().join("stale-state");
    let stale = UpgradeState::new_initial(&SemVer::parse("0.3.0").expect("0.3.0"));
    stale.save(&stale_state_dir).expect("保存陈旧状态");
    let coord_stale =
        UpdateCoordinator::new(loopback_config("0.1.0", &base, trusted, &target_exe, &stale_state_dir, triple)).expect("陈旧状态协调器");
    assert!(
        matches!(coord_stale.check_once().await.expect("重启后不被陈旧 active_version 抬高"), CheckOutcome::UpdateAvailable { .. }),
        "applied_pending_restart == false 时 effective_ver 不应被 active_version 抬高"
    );

    // 6. 验证 record_rollback_outcome：全新状态目录依赖 smoke_output 提取版本，无 smoke_output 回退 previous_version
    let fresh_rb_dir = tmp.path().join("fresh-rb");
    let v2 = SemVer::parse("0.2.0").expect("0.2.0");
    let rb_from_smoke = record_rollback_outcome(&fresh_rb_dir, Some("pamesh v0.1.0"), Some(&v2)).expect("smoke 回滚落盘");
    assert_eq!(rb_from_smoke.active_version, "0.1.0");
    assert_eq!(rb_from_smoke.highest_seen_version, "0.2.0");
    assert_eq!(rb_from_smoke.rolled_back_from.as_deref(), Some("0.2.0"));

    let fallback_rb_dir = tmp.path().join("fallback-rb");
    let mut prev_state = UpgradeState::new_initial(&SemVer::parse("0.1.0").expect("0.1.0"));
    prev_state.record_applied(&SemVer::parse("0.1.0").expect("0.1.0"), &v2, 100).expect("record_applied");
    prev_state.save(&fallback_rb_dir).expect("save prev_state");
    let rb_from_prev = record_rollback_outcome(&fallback_rb_dir, None, Some(&v2)).expect("无 smoke 回退 previous_version");
    assert_eq!(rb_from_prev.active_version, "0.1.0");
    assert_eq!(rb_from_prev.rolled_back_from.as_deref(), Some("0.2.0"));

    server.shutdown().await;
}

#[tokio::test]
async fn e2e_verify_smoke_false_hardened_install_and_expected_binary_name() {
    let tmp = tempfile::tempdir().expect("创建临时目录");
    let bin_dir = tmp.path().join("bin");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&bin_dir).expect("创建 bin 目录");

    let target_exe = bin_dir.join("pamesh");
    write_executable_script(&target_exe, &make_version_script("0.1.0"));
    let old_ino = fs::metadata(&target_exe).expect("旧元数据").ino();

    // 模拟跨平台不可在本机执行的裸二进制内容（若执行自检必然失败）
    let cross_arch_bin = b"\x7fELF\x02\x01\x01\x00cross-arch-dummy-payload-v0.2.0".to_vec();
    let kp = generate_keypair().expect("密钥对");
    let trusted = TrustedReleaseKeys::from_single(kp.public_key()).expect("信任锚");
    let triple = current_target_triple().expect("三元组");

    let server = MockHttpServer::start(HashMap::new()).await;
    let base = server.base_url();
    let (m_bytes, s_bytes) =
        build_signed_manifest(&kp, "0.2.0", triple, format!("{base}/cross-bin"), sha256_hex(&cross_arch_bin), cross_arch_bin.len() as u64);
    server.set_route("/manifest.json", MockReply::Fixed { status: 200, body: m_bytes }).await;
    server.set_route("/manifest.json.sig", MockReply::Fixed { status: 200, body: s_bytes }).await;
    server.set_route("/cross-bin", MockReply::Fixed { status: 200, body: cross_arch_bin.clone() }).await;

    let mut cfg = loopback_config("0.1.0", &base, trusted, &target_exe, &state_dir, triple);
    cfg.verify_smoke = false;
    let coord = UpdateCoordinator::new(cfg).expect("no-smoke 协调器");
    let outcome = coord.check_and_apply(None).await.expect("verify_smoke=false 应安全完成原子替换");
    match outcome {
        ApplyOutcome::Applied { new_version, install, .. } => {
            assert_eq!(new_version.to_string(), "0.2.0");
            assert!(install.smoke_output.is_empty());
            assert!(install.backup_exe.is_some());
        }
        other => panic!("期望 ApplyOutcome::Applied，实际为 {other:?}"),
    }
    let meta = fs::metadata(&target_exe).expect("新元数据");
    assert_ne!(meta.ino(), old_ino);
    assert_eq!(meta.permissions().mode() & 0o777, 0o755);
    assert_eq!(fs::read(&target_exe).expect("读取已替换产物"), cross_arch_bin);
    assert_eq!(run_version_output(&bin_dir.join("pamesh.prev")).await, "pa-test 0.1.0");

    // 确认未残留任何 .staging / .prev.tmp 临时文件
    let names: Vec<String> =
        fs::read_dir(&bin_dir).expect("列出 bin 目录").map(|e| e.expect("目录项").file_name().to_string_lossy().into_owned()).collect();
    assert!(!names.iter().any(|n| n.contains(".staging.") || n.contains(".prev.tmp.")), "存在残留临时文件：{names:?}");

    // 即使 verify_smoke=false，也必须拒绝符号链接目标与符号链接 .prev 备份槽位
    let src_file = tmp.path().join("verified.bin");
    fs::write(&src_file, &cross_arch_bin).expect("写入源产物");
    let symlink_target = bin_dir.join("sym-target");
    symlink(&target_exe, &symlink_target).expect("创建符号链接目标");
    let no_smoke_opts = InstallOptions { verify_smoke: false, expected_binary_name: None };
    let sym_err = install_binary_with_options(&src_file, &symlink_target, "0.2.0", Duration::from_secs(2), &no_smoke_opts)
        .await
        .expect_err("verify_smoke=false 仍须拒绝符号链接目标");
    assert!(matches!(sym_err, UpdateError::FsSec(_)));

    // 校验 expected_binary_name
    let smoke_src = tmp.path().join("smoke-src.sh");
    write_executable_script(&smoke_src, &make_version_script("0.4.0"));
    let named_target = bin_dir.join("named-bin");
    let wrong_name = InstallOptions { verify_smoke: true, expected_binary_name: Some("pa-other".to_owned()) };
    let name_err = install_binary_with_options(&smoke_src, &named_target, "0.4.0", Duration::from_secs(5), &wrong_name)
        .await
        .expect_err("二进制名不匹配必须拒绝");
    assert!(matches!(name_err, UpdateError::SmokeCheckFailed(_)));
    let right_name = InstallOptions { verify_smoke: true, expected_binary_name: Some("pa-test".to_owned()) };
    let ok_install = install_binary_with_options(&smoke_src, &named_target, "0.4.0", Duration::from_secs(5), &right_name)
        .await
        .expect("二进制名匹配应通过");
    assert_eq!(ok_install.smoke_output, "pa-test 0.4.0");

    server.shutdown().await;
}

#[tokio::test]
async fn e2e_cli_support_helpers_and_version_probing() {
    assert_eq!(OFFICIAL_TRIPLES.len(), 4);
    assert_eq!(MIN_PROD_INTERVAL_SECS, 60);
    assert_eq!(MIN_TEST_INTERVAL_MS, 10);

    assert_eq!(
        resolve_artifact_key("pamesh", Some("x86_64-unknown-linux-gnu")).expect("官方面板三元组自动补组件前缀"),
        "pamesh-x86_64-unknown-linux-gnu"
    );
    assert_eq!(
        resolve_artifact_key("demo-app", Some("demo-app-aarch64-apple-darwin")).expect("完整键名原样保留"),
        "demo-app-aarch64-apple-darwin"
    );
    assert!(resolve_artifact_key("pa-hub", None).expect("默认三元组").starts_with("pa-hub-"));
    assert!(resolve_artifact_key("pa-hub", Some("")).is_err());
    assert!(resolve_artifact_key("pa-hub", Some("bad/key")).is_err());
    assert!(resolve_artifact_key("PA_BAD", None).is_err());

    assert_eq!(validate_channel(" stable ").expect("合法渠道"), "stable");
    assert_eq!(validate_channel("beta-1.0_rc").expect("合法渠道"), "beta-1.0_rc");
    assert!(validate_channel("").is_err());
    assert!(validate_channel("Stable").is_err());

    assert_eq!(parse_check_interval("6h", false).expect("6h"), Duration::from_secs(6 * 3600));
    assert_eq!(parse_check_interval("1h30m", false).expect("1h30m"), Duration::from_secs(5400));
    assert_eq!(parse_check_interval("1h 30m 15s", false).expect("复合间隔"), Duration::from_secs(5415));
    assert_eq!(parse_check_interval("60s", false).expect("生产下界 60s"), Duration::from_secs(60));
    assert!(parse_check_interval("59s", false).is_err(), "生产模式拒绝 <60s");
    assert_eq!(parse_check_interval("59s", true).expect("测试模式允许 59s"), Duration::from_secs(59));
    assert_eq!(parse_check_interval("10ms", true).expect("测试下界 10ms"), Duration::from_millis(10));
    assert!(parse_check_interval("9ms", true).is_err(), "测试模式拒绝 <10ms");
    assert!(parse_check_interval("not-a-duration", true).is_err());

    let tmp = tempfile::tempdir().expect("创建临时目录");
    let kp1 = generate_keypair().expect("密钥对 1");
    let kp2 = generate_keypair().expect("密钥对 2");
    let pk_file = tmp.path().join("trusted.pub");
    fs::write(&pk_file, format!("# comment\n\n{}\n{}\n", kp1.public_key_hex(), kp2.public_key_hex())).expect("写入公钥文件");
    let loaded = TrustedKeys::from_pubkey_file(&pk_file).expect("加载公钥文件");
    assert_eq!(loaded.len(), 2);

    let pk_link = tmp.path().join("trusted.link");
    symlink(&pk_file, &pk_link).expect("创建公钥符号链接");
    assert!(matches!(TrustedKeys::from_pubkey_file(&pk_link), Err(UpdateError::FsSec(_))));

    let huge_pk = tmp.path().join("huge.pub");
    fs::write(&huge_pk, vec![b'a'; (MAX_PUBKEY_FILE_BYTES as usize) + 64]).expect("写入超大公钥文件");
    assert!(matches!(TrustedKeys::from_pubkey_file(&huge_pk), Err(UpdateError::FsSec(_))));

    assert!(resolve_trusted_keys(Some(&kp1.public_key_hex()), Some(&pk_file), None, "--pubkey", "--pubkey-file").is_err());
    assert!(resolve_trusted_keys(None, None, None, "--pubkey", "--pubkey-file").is_err());
    assert_eq!(resolve_trusted_keys(None, Some(&pk_file), None, "--pubkey", "--pubkey-file").expect("解析文件公钥").len(), 2);

    let node_dir = tmp.path().join("node-state");
    assert_eq!(derive_upgrade_state_dir(Some(&node_dir), None, "pamesh").expect("派生节点升级目录"), node_dir.join("upgrade"));
    assert_eq!(
        derive_upgrade_state_dir(Some(&node_dir.join("upgrade")), None, "pamesh").expect("已是 upgrade 目录不重复拼接"),
        node_dir.join("upgrade")
    );
    assert_eq!(
        derive_upgrade_state_dir(None, Some(tmp.path()), "pa-hub").expect("自定义基础目录"),
        tmp.path().join("upgrade").join("pa-hub")
    );

    // probe_binary_version：存在合法二进制、缺失回退持久化状态 / 0.0.0、禁止缺失与损坏二进制 fail-closed
    let probe_bin = tmp.path().join("demo-app");
    write_executable_script(&probe_bin, b"#!/bin/sh\nprintf 'demo-app v0.7.2 (test)\\n'\n");
    assert_eq!(probe_binary_version(&probe_bin, &["--version"], None).await.expect("探测合法版本"), "0.7.2");

    let missing_bin = tmp.path().join("not-installed");
    let probe_state_dir = tmp.path().join("probe-state");
    assert_eq!(probe_binary_version(&missing_bin, &[], Some(&probe_state_dir)).await.expect("无状态文件时回退 0.0.0"), "0.0.0");
    assert_eq!(fallback_version_from_state(&probe_state_dir).expect("无状态目录回退 0.0.0"), "0.0.0");

    let persisted = UpgradeState::new_initial(&SemVer::parse("0.5.3").expect("0.5.3"));
    persisted.save(&probe_state_dir).expect("保存持久化状态");
    assert_eq!(probe_binary_version(&missing_bin, &[], Some(&probe_state_dir)).await.expect("从持久化状态读取 active_version"), "0.5.3");
    assert!(probe_binary_version(&missing_bin, &[], None).await.is_err(), "未允许回退时缺失二进制必须报错");

    let bad_bin = tmp.path().join("bad-ver");
    write_executable_script(&bad_bin, b"#!/bin/sh\nprintf 'broken output\\n'\n");
    assert!(probe_binary_version(&bad_bin, &[], Some(&probe_state_dir)).await.is_err(), "已存在二进制解析失败必须 fail-closed");

    let sym_bin = tmp.path().join("sym-bin");
    symlink(&probe_bin, &sym_bin).expect("创建符号链接二进制");
    assert!(matches!(probe_binary_version(&sym_bin, &[], None).await, Err(UpdateError::FsSec(_))));
}

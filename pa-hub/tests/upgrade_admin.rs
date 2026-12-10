//! `pa-hub` 管理口 `/hub/version` + `/hub/upgrade` 隔离/鉴权与签名自升级优雅 `1001` 停机端到端测试。

#![cfg(feature = "auto-upgrade")]

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, Permissions};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use pa_hub::embed::{AutoUpgradeOptions, Options};
use pa_updater::{
    ArtifactEntry, ArtifactFormat, MANIFEST_SCHEMA_VERSION, ReleaseKeypair, ReleaseManifest, current_target_triple,
    encode_signature_base64, generate_keypair,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;

const TOKEN: &str = "upgrade-test-hub-token-0123";
const ADMIN_TOKEN: &str = "upgrade-test-admin-token-4567";

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("{prefix}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
        fs::set_permissions(&path, Permissions::from_mode(0o700)).expect("chmod temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

async fn http_req(addr: SocketAddr, method: &str, path_q: &str, hdrs: &[(&str, &str)]) -> (u16, String, Vec<u8>) {
    let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect http");
    let mut req = format!("{method} {path_q} HTTP/1.1\r\nHost: 127.0.0.1\r\n");
    for (k, v) in hdrs {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("Connection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.expect("write http req");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read http resp");
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").expect("http header terminator");
    let head = String::from_utf8(raw[..split].to_vec()).expect("utf8 headers");
    let code: u16 = head.split(' ').nth(1).expect("status code").parse().expect("parse status");
    (code, head.to_ascii_lowercase(), raw[split + 4..].to_vec())
}

fn make_version_script(version: &str) -> Vec<u8> {
    format!("#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  printf 'pa-hub {version}\\n'\n  exit 0\nfi\nexit 1\n").into_bytes()
}

/// 写假二进制：本进程不持有写句柄，避开同进程别的用例并发 fork 继承写句柄导致的 `ETXTBSY`。
fn write_exec(path: &Path, body: &[u8]) {
    pa_fs_sec::test_support::write_executable(path, body, 0o755).expect("write executable");
}

/// 取假二进制的 `--version` 输出（要求退出码 0）。`.prev` 是生产代码在本进程里写出、没自检过的，并发 fork 的子进程
/// 可能还持有写句柄，所以和生产一样走 `run_version_smoke`（遇到 `ETXTBSY` 有界退避重试）。
async fn run_version(path: &Path) -> String {
    pa_updater::run_version_smoke(path, "", Duration::from_secs(5)).await.expect("run fake binary --version")
}

fn build_signed_release(kp: &ReleaseKeypair, version: &str, artifact_key: &str, base_url: &str, bin: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let digest: [u8; 32] = Sha256::digest(bin).into();
    let mut artifacts = BTreeMap::new();
    artifacts.insert(
        artifact_key.to_owned(),
        ArtifactEntry {
            url: format!("{base_url}/bins/{artifact_key}"),
            sha256: hex::encode(digest),
            size: bin.len() as u64,
            format: ArtifactFormat::Raw,
        },
    );
    let manifest = ReleaseManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        version: version.to_owned(),
        min_protocol_version: 1,
        published_at: "2026-12-03T00:00:00Z".to_owned(),
        channel: "stable".to_owned(),
        artifacts,
    };
    let manifest_bytes = manifest.to_canonical_json_bytes().expect("canonical manifest");
    let sig = kp.sign_manifest(&manifest_bytes);
    (manifest_bytes, encode_signature_base64(&sig).into_bytes())
}

async fn connect_ws_and_welcome(addr: SocketAddr, cid: &str) -> tokio_tungstenite::WebSocketStream<tokio::net::TcpStream> {
    let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect ws tcp");
    let (mut ws, _) = tokio_tungstenite::client_async(format!("ws://{addr}/hub?k={TOKEN}"), tcp).await.expect("ws handshake");
    ws.send(Message::Text(format!(r#"{{"t":"hello","cid":"{cid}","kind":"node","subs":{{"c":0}}}}"#).into())).await.expect("send hello");
    let msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("welcome timeout")
        .expect("ws stream open")
        .expect("ws message");
    match msg {
        Message::Text(txt) => {
            let v: serde_json::Value = serde_json::from_str(&txt).expect("welcome json");
            assert_eq!(v["t"], "welcome", "expected welcome frame: {v}");
        }
        other => panic!("unexpected first ws frame: {other:?}"),
    }
    ws
}

async fn expect_close_1001(ws: &mut tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let frame = tokio::time::timeout_at(deadline, ws.next())
            .await
            .expect("waiting for 1001 close timed out")
            .expect("ws ended before close frame")
            .expect("ws frame error");
        if let Message::Close(Some(cf)) = frame {
            assert_eq!(u16::from(cf.code), 1001, "expected 1001 GoingAway close code");
            assert_eq!(cf.reason.as_str(), "hub restart");
            return;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_upgrade_endpoints_isolated_and_authenticated() {
    let dir = TempDir::new("pa-hub-upgrade-auth");
    let mut o = Options::new(TOKEN, dir.path().join("hub.db"), dir.path().join("ev.jsonl"));
    o.admin_listen = "127.0.0.1:0".into();
    o.admin_token = ADMIN_TOKEN.into();
    o.shutdown_close = Duration::from_millis(300);
    o.conn_exit = Duration::from_millis(300);
    o.shutdown_linger = Duration::from_millis(300);

    let h = pa_hub::embed::start(o).await.expect("start hub");
    let admin = h.admin_addr().expect("admin addr bound");
    let bearer = format!("Bearer {ADMIN_TOKEN}");

    // 主入口永远 404（绝不暴露管理口）
    assert_eq!(http_req(h.addr(), "GET", "/hub/version", &[]).await.0, 404);
    assert_eq!(http_req(h.addr(), "GET", &format!("/hub/version?k={TOKEN}"), &[]).await.0, 404);
    assert_eq!(http_req(h.addr(), "POST", "/hub/upgrade", &[]).await.0, 404);
    assert_eq!(http_req(h.addr(), "POST", &format!("/hub/upgrade?k={TOKEN}"), &[]).await.0, 404);

    // 管理口：无鉴权 / URL ?k= 全部 403 且带 Cache-Control: no-store
    let (code, head, _) = http_req(admin, "GET", "/hub/version", &[]).await;
    assert_eq!(code, 403);
    assert!(head.contains("cache-control: no-store"), "{head}");

    let (code, head, _) = http_req(admin, "GET", &format!("/hub/version?k={ADMIN_TOKEN}"), &[]).await;
    assert_eq!(code, 403);
    assert!(head.contains("cache-control: no-store"), "{head}");

    let (code, _, _) = http_req(admin, "GET", &format!("/hub/version?k={ADMIN_TOKEN}"), &[("Authorization", &bearer)]).await;
    assert_eq!(code, 403, "同时带 URL ?k= 与 Bearer 仍须拒绝");

    let (code, head, _) = http_req(admin, "POST", "/hub/upgrade", &[]).await;
    assert_eq!(code, 403);
    assert!(head.contains("cache-control: no-store"), "{head}");

    let (code, _, _) = http_req(admin, "POST", &format!("/hub/upgrade?k={ADMIN_TOKEN}"), &[]).await;
    assert_eq!(code, 403);

    // 非法 HTTP 方法统一 404
    assert_eq!(http_req(admin, "POST", "/hub/version", &[("Authorization", &bearer)]).await.0, 404);
    assert_eq!(http_req(admin, "GET", "/hub/upgrade", &[("Authorization", &bearer)]).await.0, 404);

    // Bearer 鉴权通过（未配置自升级时：/hub/version 200，/hub/upgrade 503）
    let (code, head, body) = http_req(admin, "GET", "/hub/version", &[("Authorization", &bearer)]).await;
    assert_eq!(code, 200);
    assert!(head.contains("cache-control: no-store") && head.contains("content-type: application/json"), "{head}");
    let v: serde_json::Value = serde_json::from_slice(&body).expect("version json");
    assert_eq!(v["auto_upgrade_enabled"], false);
    assert!(v["version"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(v["status"].is_null());

    let (code, head, body) = http_req(admin, "HEAD", "/hub/version", &[("Authorization", &bearer)]).await;
    assert_eq!(code, 200);
    assert!(head.contains("cache-control: no-store"), "{head}");
    assert!(body.is_empty());

    let (code, head, body) = http_req(admin, "POST", "/hub/upgrade", &[("Authorization", &bearer)]).await;
    assert_eq!(code, 503);
    assert!(head.contains("cache-control: no-store"), "{head}");
    let u: serde_json::Value = serde_json::from_slice(&body).expect("upgrade 503 json");
    assert_eq!(u["ok"], false);
    assert_eq!(u["error"], "auto_upgrade_not_configured");

    h.stop().await.expect("stop hub");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_post_upgrade_applies_signed_manifest_and_closes_ws_1001() {
    let dir = TempDir::new("pa-hub-upgrade-post");
    let fake_exe = dir.path().join("fake-pa-hub");
    write_exec(&fake_exe, &make_version_script("0.1.0"));

    let kp = generate_keypair().expect("generate keypair");
    let triple = current_target_triple().expect("current target triple");
    let artifact_key = format!("pa-hub-{triple}");
    let new_bin = make_version_script("9.9.9");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock srv");
    let srv_addr = listener.local_addr().expect("mock srv addr");
    let base = format!("http://{srv_addr}");
    let (manifest_bytes, sig_bytes) = build_signed_release(&kp, "9.9.9", &artifact_key, &base, &new_bin);
    let routes = Arc::new(HashMap::from([
        ("/manifest.json".to_owned(), manifest_bytes),
        ("/manifest.json.sig".to_owned(), sig_bytes),
        (format!("/bins/{artifact_key}"), new_bin),
    ]));
    let srv_stop = CancellationToken::new();
    let srv_task = spawn_bound_mock_server(listener, routes, srv_stop.clone());

    let mut o = Options::new(TOKEN, dir.path().join("hub.db"), dir.path().join("ev.jsonl"));
    o.admin_listen = "127.0.0.1:0".into();
    o.admin_token = ADMIN_TOKEN.into();
    o.shutdown_close = Duration::from_millis(400);
    o.conn_exit = Duration::from_millis(400);
    o.shutdown_linger = Duration::from_millis(400);
    o.auto_upgrade = Some(AutoUpgradeOptions {
        manifest_url: format!("{base}/manifest.json"),
        pubkey_hex: kp.public_key_hex(),
        state_dir: dir.path().join("upgrade-state"),
        target_exe: Some(fake_exe.clone()),
        target_triple: Some(artifact_key),
        check_interval: Duration::from_secs(3600),
        allow_insecure_loopback_http: true,
    });

    let h = pa_hub::embed::start(o).await.expect("start hub with auto-upgrade");
    let admin = h.admin_addr().expect("admin addr");
    let bearer = format!("Bearer {ADMIN_TOKEN}");
    let mut ws = connect_ws_and_welcome(h.addr(), "upg-post-client").await;

    let (code, _, body) = http_req(admin, "GET", "/hub/version", &[("Authorization", &bearer)]).await;
    assert_eq!(code, 200);
    let ver_json: serde_json::Value = serde_json::from_slice(&body).expect("version json");
    assert_eq!(ver_json["auto_upgrade_enabled"], true);

    let (code, head, body) = http_req(admin, "POST", "/hub/upgrade", &[("Authorization", &bearer)]).await;
    assert_eq!(code, 200, "body={}", String::from_utf8_lossy(&body));
    assert!(head.contains("cache-control: no-store"), "{head}");
    let resp: serde_json::Value = serde_json::from_slice(&body).expect("upgrade response json");
    assert_eq!(resp["ok"], true);
    assert_eq!(resp["status"], "applied");
    assert_eq!(resp["new_version"], "9.9.9");
    assert_eq!(resp["restart_scheduled"], true);

    expect_close_1001(&mut ws).await;
    drop(ws);

    tokio::time::timeout(Duration::from_secs(5), h.wait_exit())
        .await
        .expect("hub wait_exit timeout")
        .expect("hub clean exit after upgrade");

    assert_eq!(run_version(&fake_exe).await, "pa-hub 9.9.9");
    let prev = dir.path().join("fake-pa-hub.prev");
    assert_eq!(run_version(&prev).await, "pa-hub 0.1.0");

    srv_stop.cancel();
    let _ = srv_task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn background_auto_upgrade_triggers_clean_1001_shutdown() {
    let dir = TempDir::new("pa-hub-upgrade-bg");
    let fake_exe = dir.path().join("fake-pa-hub");
    write_exec(&fake_exe, &make_version_script("0.1.0"));

    let kp = generate_keypair().expect("generate keypair");
    let triple = current_target_triple().expect("current target triple");
    let artifact_key = format!("pa-hub-{triple}");
    let new_bin = make_version_script("9.9.8");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock srv");
    let srv_addr = listener.local_addr().expect("mock srv addr");
    let base = format!("http://{srv_addr}");
    let (manifest_bytes, sig_bytes) = build_signed_release(&kp, "9.9.8", &artifact_key, &base, &new_bin);
    let routes = Arc::new(HashMap::from([
        ("/manifest.json".to_owned(), manifest_bytes),
        ("/manifest.json.sig".to_owned(), sig_bytes),
        (format!("/bins/{artifact_key}"), new_bin),
    ]));
    let srv_stop = CancellationToken::new();
    let srv_task = spawn_bound_mock_server(listener, routes, srv_stop.clone());

    let mut o = Options::new(TOKEN, dir.path().join("hub.db"), dir.path().join("ev.jsonl"));
    o.shutdown_close = Duration::from_millis(400);
    o.conn_exit = Duration::from_millis(400);
    o.shutdown_linger = Duration::from_millis(400);
    o.auto_upgrade = Some(AutoUpgradeOptions {
        manifest_url: format!("{base}/manifest.json"),
        pubkey_hex: kp.public_key_hex(),
        state_dir: dir.path().join("upgrade-state"),
        target_exe: Some(fake_exe.clone()),
        target_triple: Some(artifact_key),
        check_interval: Duration::from_millis(60),
        allow_insecure_loopback_http: true,
    });

    let h = pa_hub::embed::start(o).await.expect("start hub with bg auto-upgrade");
    let mut ws = connect_ws_and_welcome(h.addr(), "upg-bg-client").await;

    expect_close_1001(&mut ws).await;
    drop(ws);

    tokio::time::timeout(Duration::from_secs(5), h.wait_exit())
        .await
        .expect("hub bg wait_exit timeout")
        .expect("hub clean exit after bg upgrade");

    assert_eq!(run_version(&fake_exe).await, "pa-hub 9.9.8");

    srv_stop.cancel();
    let _ = srv_task.await;
}

fn spawn_bound_mock_server(
    listener: TcpListener,
    routes: Arc<HashMap<String, Vec<u8>>>,
    stop: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break };
                    let routes_conn = routes.clone();
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 4096];
                        let mut total = 0usize;
                        while total < buf.len() {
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
                        let path = req.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("/").to_owned();
                        match routes_conn.get(&path) {
                            Some(data) => {
                                let head = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    data.len()
                                );
                                let _ = stream.write_all(head.as_bytes()).await;
                                let _ = stream.write_all(data).await;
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
    })
}

//! `pamesh daemon` 3 场景端到端验收测试（双角色 Home Node、无域名自签 TLS 证书钉、回环/SSH 隧道 `.invalid` + 关 STUN）。

#![cfg(feature = "hub")]
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::Cursor;
use std::net::{SocketAddr, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use pamesh::api_client::UdsClient;
use pamesh::cert::{CertGenOpts, generate_self_signed};
use pamesh::config::PameshConfig;
use pamesh::daemon::api::{read_ctrl_frame, write_ctrl_frame};
use pamesh::daemon::run_daemon;
use pamesh::mgmt::fs_io::{CliIo, write_file_0600_atomic};
use pamesh::mgmt::run_args;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

const TEST_TOKEN: &str = "pamesh-daemon-e2e-token-0123456789";

fn pick_free_loopback_addr() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap()
}

async fn run_cli(args: &[&str], stdin_data: &str) -> String {
    let mut stdin = Cursor::new(stdin_data.as_bytes().to_vec());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut secret_out = Vec::new();
    let mut io = CliIo {
        stdin: &mut stdin,
        stdout: &mut stdout,
        stderr: &mut stderr,
        secret_out: &mut secret_out,
        stdin_is_tty: false,
        stdout_is_tty: false,
    };
    run_args(args, &mut io).await.unwrap();
    String::from_utf8(stdout).unwrap()
}

struct PairCodeSink {
    buf: Vec<u8>,
    tx: Option<oneshot::Sender<String>>,
}

impl std::io::Write for PairCodeSink {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(data);
        if self.tx.is_some()
            && let Ok(text) = std::str::from_utf8(&self.buf)
            && let Some(tok) = text.split_whitespace().find(|w| w.starts_with("PA1-"))
            && let Some(tx) = self.tx.take()
        {
            let _ = tx.send(tok.to_owned());
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
async fn pair_member(
    ws_url: &str,
    tok_path: &Path,
    net_id: &str,
    acc_dir: &Path,
    join_dir: &Path,
    cid: &str,
    kind: &str,
    pin: Option<&str>,
) {
    let (tx, rx) = oneshot::channel();
    let ws_j = ws_url.to_owned();
    let tok_j = tok_path.to_path_buf();
    let nid_j = net_id.to_owned();
    let jdir = join_dir.to_path_buf();
    let cid_j = cid.to_owned();
    let kind_j = kind.to_owned();
    let pin_j = pin.map(str::to_owned);

    let join_task = tokio::spawn(async move {
        let mut stdin = Cursor::new(Vec::<u8>::new());
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut secret_out = PairCodeSink { buf: Vec::new(), tx: Some(tx) };
        let mut io = CliIo {
            stdin: &mut stdin,
            stdout: &mut stdout,
            stderr: &mut stderr,
            secret_out: &mut secret_out,
            stdin_is_tty: false,
            stdout_is_tty: false,
        };
        let dir_s = jdir.to_string_lossy().into_owned();
        let tok_s = tok_j.to_string_lossy().into_owned();
        let mut args = vec!["pamesh", "--dir", &dir_s, "--hub", &ws_j, "--token-file", &tok_s, "--net-id", &nid_j, "--timeout", "30s"];
        if let Some(p) = pin_j.as_deref() {
            args.push("--spki-pin");
            args.push(p);
        }
        args.extend(["pair", "join", "--cid", &cid_j, "--kind", &kind_j, "--settle", "100ms"]);
        run_args(args, &mut io).await.unwrap();
    });

    let code = tokio::time::timeout(Duration::from_secs(10), rx).await.unwrap().unwrap();
    let acc_s = acc_dir.to_string_lossy().into_owned();
    let tok_s = tok_path.to_string_lossy().into_owned();
    let mut acc_args = vec!["pamesh", "--dir", &acc_s, "--token-file", &tok_s, "--yes", "--json"];
    if let Some(p) = pin {
        acc_args.push("--spki-pin");
        acc_args.push(p);
    }
    acc_args.extend(["pair", "accept", "--as", kind]);
    run_cli(&acc_args, &format!("{code}\n")).await;
    tokio::time::timeout(Duration::from_secs(15), join_task).await.unwrap().unwrap();
}

async fn wait_daemon_mounted(sock: &Path, expect_hub_worker: bool, timeout: Duration) -> Value {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if let Ok(mut c) = UdsClient::connect(sock).await
            && let Ok(st) = c.request_json(&json!({ "op": "status" })).await
            && st["member"]["mounted"].as_bool().unwrap_or(false)
            && st["member"]["roster_state"].as_str() == Some("CaughtUp")
            && (!expect_hub_worker || st["hub_worker"]["running"].as_bool().unwrap_or(false))
        {
            return st;
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    panic!("等待守护进程完成挂载与追平超时：{}", sock.display());
}

async fn assert_uds_ping_and_echo_flow(sock_a: &Path, sock_b: &Path, peer_a: &str) {
    // 1. B -> A UDS ping（重试最多几次直到 Hub `who` 双方相互可见）
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let summary = loop {
        let mut stream = tokio::net::UnixStream::connect(sock_b).await.unwrap();
        write_ctrl_frame(&mut stream, &json!({ "op": "ping", "peer": peer_a, "count": 3, "interval_ms": 50, "timeout_ms": 4000 }))
            .await
            .unwrap();
        let mut pongs = 0u64;
        let mut done: Option<Value> = None;
        while let Some(frame) = read_ctrl_frame(&mut stream).await.unwrap() {
            if !frame["ok"].as_bool().unwrap_or(false) {
                break;
            }
            match frame["event"].as_str() {
                Some("pong") => pongs += 1,
                Some("done") => {
                    done = Some(frame);
                    break;
                }
                _ => {}
            }
        }
        if let Some(d) = done
            && pongs == 3
            && d["ok"].as_bool().unwrap_or(false)
        {
            break d;
        }
        assert!(tokio::time::Instant::now() < deadline, "UDS ping 往返探测失败或超时");
        tokio::time::sleep(Duration::from_millis(120)).await;
    };
    assert_eq!(summary["received"], 3);

    // 2. A serve + B open `echo.data` 双向原始字节流 + 干净 EOF
    let (_listening, sess_a) = UdsClient::serve_once(sock_a, "echo.data", "data").await.unwrap();
    let srv_task = tokio::spawn(async move {
        let (incoming, mut stream) = sess_a.accept_incoming().await.unwrap();
        assert_eq!(incoming["service"], "echo.data");
        assert_eq!(incoming["params"], "hello-params");
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        stream.write_all(&received).await.unwrap();
        stream.shutdown().await.unwrap();
    });

    let mut cli_stream = UdsClient::open_stream(sock_b, peer_a, "echo.data", Some(json!("hello-params"))).await.unwrap();
    let payload = b"pamesh-bidirectional-e2e-payload\n";
    cli_stream.write_all(payload).await.unwrap();
    cli_stream.shutdown().await.unwrap();
    let mut echoed = Vec::new();
    cli_stream.read_to_end(&mut echoed).await.unwrap();
    assert_eq!(echoed, payload);
    srv_task.await.unwrap();
}

/// 场景 1：节点 A 双角色（`roles = ["member", "hub"]`）起真实 `pamesh hub-worker` 子进程，与节点 B 端到端互通。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_dual_role_home_node_and_peer_ping_and_data_stream() {
    let tmp = TempDir::new().unwrap();
    let tok_path = tmp.path().join("hub.token");
    write_file_0600_atomic(&tok_path, format!("{TEST_TOKEN}\n").as_bytes()).unwrap();

    let hub_listen = pick_free_loopback_addr();
    let hub_data = tmp.path().join("hub-data");
    fs::create_dir_all(&hub_data).unwrap();
    fs::set_permissions(&hub_data, fs::Permissions::from_mode(0o700)).unwrap();

    // 引导阶段临时在相同 hub.db 上完成创世与双节点配对，随后由节点 A 的真实 hub-worker 子进程接管该库
    let mut boot_opts = pa_hub::embed::Options::new(TEST_TOKEN, hub_data.join("hub.db"), hub_data.join("events.jsonl"));
    boot_opts.listen = hub_listen.to_string();
    boot_opts.shutdown_close = Duration::from_millis(150);
    boot_opts.conn_exit = Duration::from_millis(150);
    boot_opts.shutdown_linger = Duration::from_millis(150);
    let boot_hub = pa_hub::embed::start(boot_opts).await.unwrap();
    let ws_url = format!("ws://{}/hub", boot_hub.addr());

    let state_a = tmp.path().join("state-a");
    let dev_a = state_a.join("device");
    let node_a = state_a.join("node");
    let state_b = tmp.path().join("state-b");
    let node_b = state_b.join("node");
    let dev_a_s = dev_a.to_string_lossy().into_owned();
    let tok_s = tok_path.to_string_lossy().into_owned();

    let init_out =
        run_cli(&["pamesh", "--dir", &dev_a_s, "--hub", &ws_url, "--token-file", &tok_s, "--json", "init", "--cid", "home-cli"], "yes\n")
            .await;
    let net_id = serde_json::from_str::<Value>(&init_out).unwrap()["net_id"].as_str().unwrap().to_owned();
    pair_member(&ws_url, &tok_path, &net_id, &dev_a, &node_a, "node-a", "node", None).await;
    pair_member(&ws_url, &tok_path, &net_id, &dev_a, &node_b, "node-b", "node", None).await;
    boot_hub.stop().await.unwrap();

    let sock_a = state_a.join("api.sock");
    let sock_b = state_b.join("api.sock");
    let cfg_a = PameshConfig::from_toml_str(&format!(
        "[node]\nstate_dir = \"{}\"\nroles = [\"member\", \"hub\"]\n\n[[hub]]\nid = \"home\"\ntoken_file = \"{}\"\n\n[[hub.route]]\nname = \"local\"\nurl = \"{}\"\n\n[hub_role]\nhub_id = \"home\"\nlisten = \"{}\"\ntoken_file = \"{}\"\ndata_dir = \"{}\"\n\n[link]\nstun = [\"none\"]\n\n[api]\nsocket = \"{}\"\n\n[[service]]\nname = \"echo.data\"\ndirection = \"both\"\nclass = \"data\"\nallow = [\"same-person\"]\n",
        state_a.display(),
        tok_path.display(),
        ws_url,
        hub_listen,
        tok_path.display(),
        hub_data.display(),
        sock_a.display(),
    ))
    .unwrap();
    let cfg_b = PameshConfig::from_toml_str(&format!(
        "[node]\nstate_dir = \"{}\"\nroles = [\"member\"]\n\n[[hub]]\nid = \"home\"\ntoken_file = \"{}\"\n\n[[hub.route]]\nname = \"local\"\nurl = \"{}\"\n\n[link]\nstun = [\"none\"]\n\n[api]\nsocket = \"{}\"\n\n[[service]]\nname = \"echo.data\"\ndirection = \"both\"\nclass = \"data\"\nallow = [\"same-person\"]\n",
        state_b.display(),
        tok_path.display(),
        ws_url,
        sock_b.display(),
    ))
    .unwrap();

    let stop = CancellationToken::new();
    let exe = PathBuf::from(env!("CARGO_BIN_EXE_pamesh"));
    let da = tokio::spawn(run_daemon(cfg_a, Some(exe), stop.clone()));
    let db = tokio::spawn(run_daemon(cfg_b, None, stop.clone()));

    let st_a = wait_daemon_mounted(&sock_a, true, Duration::from_secs(12)).await;
    assert_eq!(st_a["hub_worker"]["enabled"], true);
    assert_eq!(st_a["hub_worker"]["running"], true);
    let _st_b = wait_daemon_mounted(&sock_b, false, Duration::from_secs(12)).await;

    // 检查 peers / roster 输出不含任何原始对端 IP（短轮询等待 node-a 在在线列表可见）
    let peers_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let mut c_b = UdsClient::connect(&sock_b).await.unwrap();
        let peers_b = c_b.request_json(&json!({ "op": "peers" })).await.unwrap();
        let peers_str = serde_json::to_string(&peers_b).unwrap();
        assert!(!peers_str.contains("127.0.0.1"), "peers 视图严禁暴露原始 IP: {peers_str}");
        if peers_b["peers"].as_array().is_some_and(|arr| arr.iter().any(|p| p["cid"] == "node-a")) {
            break;
        }
        assert!(tokio::time::Instant::now() < peers_deadline, "3s 内未在 peers 中见到 node-a: {peers_str}");
        tokio::time::sleep(Duration::from_millis(60)).await;
    }

    let mut c_a = UdsClient::connect(&sock_a).await.unwrap();
    let roster_a = c_a.request_json(&json!({ "op": "roster" })).await.unwrap();
    assert!(roster_a["roster"]["members"].as_array().unwrap().len() >= 3);

    assert_uds_ping_and_echo_flow(&sock_a, &sock_b, "node-a").await;

    stop.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), da).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), db).await;
}

/// 场景 2：无域名 Hub 使用自签 TLS 证书 + SPKI SHA-256 证书钉；错配证书钉的节点拒绝追平/挂载。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_domainless_self_signed_tls_spki_pin_daemon() {
    let tmp = TempDir::new().unwrap();
    let cert_path = tmp.path().join("hub.crt");
    let key_path = tmp.path().join("hub.key");
    let cert_res = generate_self_signed(&CertGenOpts {
        out_cert: cert_path.clone(),
        out_key: key_path.clone(),
        sans: vec!["127.0.0.1".into(), "localhost".into()],
        days: 30,
        force: false,
    })
    .unwrap();
    let pin = cert_res.spki_sha256_hex;

    let tok_path = tmp.path().join("hub.token");
    write_file_0600_atomic(&tok_path, format!("{TEST_TOKEN}\n").as_bytes()).unwrap();
    let mut hub_opts = pa_hub::embed::Options::new(TEST_TOKEN, tmp.path().join("hub.db"), tmp.path().join("events.jsonl"));
    hub_opts.direct_listen = "127.0.0.1:0".into();
    hub_opts.tls_cert_file = Some(cert_path);
    hub_opts.tls_key_file = Some(key_path);
    hub_opts.shutdown_close = Duration::from_millis(150);
    hub_opts.conn_exit = Duration::from_millis(150);
    hub_opts.shutdown_linger = Duration::from_millis(150);
    let hub = pa_hub::embed::start(hub_opts).await.unwrap();
    let wss_url = format!("wss://{}/hub", hub.direct_addr().unwrap());

    let state_a = tmp.path().join("state-a");
    let dev_a = state_a.join("device");
    let node_a = state_a.join("node");
    let state_b = tmp.path().join("state-b");
    let node_b = state_b.join("node");
    let dev_a_s = dev_a.to_string_lossy().into_owned();
    let tok_s = tok_path.to_string_lossy().into_owned();

    let init_out = run_cli(
        &["pamesh", "--dir", &dev_a_s, "--hub", &wss_url, "--token-file", &tok_s, "--spki-pin", &pin, "--json", "init", "--cid", "tls-cli"],
        "yes\n",
    )
    .await;
    let net_id = serde_json::from_str::<Value>(&init_out).unwrap()["net_id"].as_str().unwrap().to_owned();
    pair_member(&wss_url, &tok_path, &net_id, &dev_a, &node_a, "node-a", "node", Some(&pin)).await;
    pair_member(&wss_url, &tok_path, &net_id, &dev_a, &node_b, "node-b", "node", Some(&pin)).await;

    let sock_a = state_a.join("api.sock");
    let sock_b = state_b.join("api.sock");
    let mk_cfg = |state: &Path, sock: &Path, use_pin: &str| {
        PameshConfig::from_toml_str(&format!(
            "[node]\nstate_dir = \"{}\"\nroles = [\"member\"]\n\n[[hub]]\nid = \"home\"\ntoken_file = \"{}\"\npins = [\"{}\"]\n\n[[hub.route]]\nname = \"tls\"\nurl = \"{}\"\n\n[link]\nstun = [\"none\"]\n\n[api]\nsocket = \"{}\"\n\n[[service]]\nname = \"echo.data\"\ndirection = \"both\"\nclass = \"data\"\nallow = [\"same-person\"]\n",
            state.display(),
            tok_path.display(),
            use_pin,
            wss_url,
            sock.display(),
        ))
        .unwrap()
    };

    let stop = CancellationToken::new();
    let da = tokio::spawn(run_daemon(mk_cfg(&state_a, &sock_a, &pin), None, stop.clone()));
    let db = tokio::spawn(run_daemon(mk_cfg(&state_b, &sock_b, &pin), None, stop.clone()));
    wait_daemon_mounted(&sock_a, false, Duration::from_secs(10)).await;
    wait_daemon_mounted(&sock_b, false, Duration::from_secs(10)).await;

    assert_uds_ping_and_echo_flow(&sock_a, &sock_b, "node-a").await;
    stop.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), da).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), db).await;

    // 错配 SPKI 证书钉必须 fail-closed 无法连上也无法挂载
    let bad_stop = CancellationToken::new();
    let wrong_pin = "e".repeat(64);
    let sock_bad = state_b.join("bad-api.sock");
    let bad_task = tokio::spawn(run_daemon(mk_cfg(&state_b, &sock_bad, &wrong_pin), None, bad_stop.clone()));
    let bad_deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    let bad_st = loop {
        if let Ok(mut c) = UdsClient::connect(&sock_bad).await
            && let Ok(st) = c.request_json(&json!({ "op": "status" })).await
        {
            break st;
        }
        assert!(tokio::time::Instant::now() < bad_deadline, "错配证书钉守护进程应在 6s 内暴露只读 status UDS");
        tokio::time::sleep(Duration::from_millis(80)).await;
    };
    assert!(!bad_st["member"]["mounted"].as_bool().unwrap_or(true), "错配证书钉绝不允许挂载成员");
    assert_ne!(bad_st["member"]["roster_state"].as_str(), Some("CaughtUp"));
    bad_stop.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), bad_task).await;

    hub.stop().await.unwrap();
}

/// 场景 3：仅回环/SSH 隧道接入（名册内为 `wss://home.invalid/hub` 占位域、`disable_stun = true`、配置显式关 STUN）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_loopback_ssh_tunnel_invalid_placeholder_and_disable_stun() {
    let tmp = TempDir::new().unwrap();
    let tok_path = tmp.path().join("hub.token");
    write_file_0600_atomic(&tok_path, format!("{TEST_TOKEN}\n").as_bytes()).unwrap();

    let mut hub_opts = pa_hub::embed::Options::new(TEST_TOKEN, tmp.path().join("hub.db"), tmp.path().join("events.jsonl"));
    hub_opts.shutdown_close = Duration::from_millis(150);
    hub_opts.conn_exit = Duration::from_millis(150);
    hub_opts.shutdown_linger = Duration::from_millis(150);
    let hub = pa_hub::embed::start(hub_opts).await.unwrap();
    let ws_url = format!("ws://{}/hub", hub.addr());

    let state_a = tmp.path().join("state-a");
    let dev_a = state_a.join("device");
    let node_a = state_a.join("node");
    let state_b = tmp.path().join("state-b");
    let node_b = state_b.join("node");
    let dev_a_s = dev_a.to_string_lossy().into_owned();
    let tok_s = tok_path.to_string_lossy().into_owned();

    let init_out =
        run_cli(&["pamesh", "--dir", &dev_a_s, "--hub", &ws_url, "--token-file", &tok_s, "--json", "init", "--cid", "tun-cli"], "yes\n")
            .await;
    let net_id = serde_json::from_str::<Value>(&init_out).unwrap()["net_id"].as_str().unwrap().to_owned();
    let ji_out = run_cli(&["pamesh", "--dir", &dev_a_s, "--token-file", &tok_s, "--json", "join-info"], "").await;
    assert_eq!(serde_json::from_str::<Value>(&ji_out).unwrap()["hubs"][0]["addrs"][0], "wss://home.invalid/hub");

    pair_member(&ws_url, &tok_path, &net_id, &dev_a, &node_a, "node-a", "node", None).await;
    pair_member(&ws_url, &tok_path, &net_id, &dev_a, &node_b, "node-b", "node", None).await;

    let sock_a = state_a.join("api.sock");
    let sock_b = state_b.join("api.sock");
    let mk_cfg = |state: &Path, sock: &Path| {
        PameshConfig::from_toml_str(&format!(
            "[node]\nstate_dir = \"{}\"\nroles = [\"member\"]\n\n[[hub]]\nid = \"home\"\ntoken_file = \"{}\"\ndisable_stun = true\n\n[[hub.route]]\nname = \"ssh-tunnel\"\nurl = \"{}\"\n\n[link]\nstun = [\"none\"]\n\n[api]\nsocket = \"{}\"\n\n[[service]]\nname = \"echo.data\"\ndirection = \"both\"\nclass = \"data\"\nallow = [\"same-person\"]\n",
            state.display(),
            tok_path.display(),
            ws_url,
            sock.display(),
        ))
        .unwrap()
    };

    let stop = CancellationToken::new();
    let da = tokio::spawn(run_daemon(mk_cfg(&state_a, &sock_a), None, stop.clone()));
    let db = tokio::spawn(run_daemon(mk_cfg(&state_b, &sock_b), None, stop.clone()));
    wait_daemon_mounted(&sock_a, false, Duration::from_secs(10)).await;
    wait_daemon_mounted(&sock_b, false, Duration::from_secs(10)).await;

    assert_uds_ping_and_echo_flow(&sock_a, &sock_b, "node-a").await;

    stop.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), da).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), db).await;
    hub.stop().await.unwrap();
}

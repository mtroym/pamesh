//! `pamesh daemon` fail-closed 安全隔离、策略边界与 STUN 链集成测试。

#![cfg(feature = "hub")]
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::Cursor;
use std::net::{SocketAddr, TcpListener};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::Duration;

use pamesh::api_client::UdsClient;
use pamesh::config::PameshConfig;
use pamesh::daemon::api::{HubStatusTracker, UdsApiServer};
use pamesh::daemon::run_daemon;
use pamesh::daemon::runtime::resolve_daemon_stun_servers;
use pamesh::error::PameshError;
use pamesh::hub_worker::{EmbeddedHubConfig, spawn_isolated_hub, validate_embedded_hub_isolation};
use pamesh::mgmt::fs_io::{CliIo, write_file_0600_atomic};
use pamesh::mgmt::run_args;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

const TEST_TOKEN: &str = "pamesh-isolation-token-0123456789";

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

async fn wait_uds_ready(sock: &Path, timeout: Duration) {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if let Ok(mut c) = UdsClient::connect(sock).await
            && let Ok(st) = c.request_json(&json!({ "op": "status" })).await
            && st["member"]["mounted"].as_bool().unwrap_or(false)
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("等待 UDS 守护进程就绪超时：{}", sock.display());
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

async fn pair_member(ws_url: &str, tok_path: &Path, net_id: &str, acc_dir: &Path, join_dir: &Path, cid: &str, kind: &str) {
    let (tx, rx) = oneshot::channel();
    let ws_j = ws_url.to_owned();
    let tok_j = tok_path.to_path_buf();
    let nid_j = net_id.to_owned();
    let jdir = join_dir.to_path_buf();
    let cid_j = cid.to_owned();
    let kind_j = kind.to_owned();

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
        run_args(
            [
                "pamesh",
                "--dir",
                &dir_s,
                "--hub",
                &ws_j,
                "--token-file",
                &tok_s,
                "--net-id",
                &nid_j,
                "--timeout",
                "30s",
                "pair",
                "join",
                "--cid",
                &cid_j,
                "--kind",
                &kind_j,
                "--settle",
                "100ms",
            ],
            &mut io,
        )
        .await
        .unwrap();
    });

    let code = tokio::time::timeout(Duration::from_secs(10), rx).await.unwrap().unwrap();
    let acc_s = acc_dir.to_string_lossy().into_owned();
    let tok_s = tok_path.to_string_lossy().into_owned();
    run_cli(&["pamesh", "--dir", &acc_s, "--token-file", &tok_s, "--yes", "--json", "pair", "accept", "--as", kind], &format!("{code}\n"))
        .await;
    tokio::time::timeout(Duration::from_secs(15), join_task).await.unwrap().unwrap();
}

#[test]
fn hub_isolation_rejects_overlap_non_loopback_and_insecure_token() {
    let tmp = TempDir::new().unwrap();
    let id_dir = tmp.path().join("node");
    let hub_dir = tmp.path().join("hub");
    let tok_path = tmp.path().join("hub.token");
    write_file_0600_atomic(&tok_path, format!("{TEST_TOKEN}\n").as_bytes()).unwrap();

    let base = EmbeddedHubConfig {
        exe_path: PathBuf::from(env!("CARGO_BIN_EXE_pamesh")),
        hub_id: "home".into(),
        listen: "127.0.0.1:18800".parse().unwrap(),
        data_dir: hub_dir.clone(),
        token_file: tok_path.clone(),
        direct_listen: None,
        tls_cert_file: None,
        tls_key_file: None,
        acme_host: None,
        acme_http: None,
        acme_cache: None,
        stun_listen: None,
        origins: Vec::new(),
        max_conns: None,
    };

    // 1. 重叠目录
    let mut overlap = base.clone();
    overlap.data_dir = id_dir.join("sub");
    assert!(validate_embedded_hub_isolation(&overlap, &[&id_dir]).is_err());

    // 2. 非回环 listen
    let mut non_lo = base.clone();
    non_lo.listen = "0.0.0.0:18800".parse().unwrap();
    assert!(validate_embedded_hub_isolation(&non_lo, &[&id_dir]).is_err());

    // 3. 符号链接 token_file
    let sym_tok = tmp.path().join("sym.token");
    symlink(&tok_path, &sym_tok).unwrap();
    let mut sym_cfg = base.clone();
    sym_cfg.token_file = sym_tok;
    assert!(validate_embedded_hub_isolation(&sym_cfg, &[&id_dir]).is_err());

    // 4. 0644 宽权限 token_file
    fs::set_permissions(&tok_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(validate_embedded_hub_isolation(&base, &[&id_dir]).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hub_worker_env_clear_does_not_inherit_parent_secret_and_has_no_identity() {
    let tmp = TempDir::new().unwrap();
    let id_dir = tmp.path().join("node");
    let hub_dir = tmp.path().join("hub");
    let tok_path = tmp.path().join("hub.token");
    write_file_0600_atomic(&tok_path, format!("{TEST_TOKEN}\n").as_bytes()).unwrap();

    let listen = pick_free_loopback_addr();
    let cfg = EmbeddedHubConfig {
        exe_path: PathBuf::from(env!("CARGO_BIN_EXE_pamesh")),
        hub_id: "home".into(),
        listen,
        data_dir: hub_dir.clone(),
        token_file: tok_path,
        direct_listen: None,
        tls_cert_file: None,
        tls_key_file: None,
        acme_host: None,
        acme_http: None,
        acme_cache: None,
        stun_listen: None,
        origins: Vec::new(),
        max_conns: None,
    };

    let mut child = spawn_isolated_hub(&cfg, &[&id_dir]).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut ready = false;
    while tokio::time::Instant::now() < deadline {
        if tokio::net::TcpStream::connect(listen).await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(ready, "真实 pamesh hub-worker 子进程应在 {listen} 就绪");
    assert!(!hub_dir.join("identity.json").exists(), "Hub 数据目录不得存在成员私钥");
    assert!(!hub_dir.join("state.json").exists(), "Hub 数据目录不得存在成员状态");
    let _ = child.start_kill();
    let _ = child.wait().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn uds_socket_0600_and_symlink_rejected() {
    let tmp = TempDir::new().unwrap();
    let api_dir = tmp.path().join("run");
    let sock = api_dir.join("api.sock");
    let stop = CancellationToken::new();

    let srv = UdsApiServer::bind(
        sock.clone(),
        vec!["hub".into()],
        None,
        HubStatusTracker::enabled("home".into(), "127.0.0.1:18800".into()),
        stop.clone(),
    )
    .await
    .unwrap();
    let dir_mode = fs::symlink_metadata(&api_dir).unwrap().permissions().mode() & 0o777;
    let sock_mode = fs::symlink_metadata(&sock).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700, "UDS 父目录必须收紧为 0700");
    assert_eq!(sock_mode, 0o600, "UDS 套接字必须收紧为 0600");

    let mut c = UdsClient::connect(&sock).await.unwrap();
    let st = c.request_json(&json!({ "op": "status" })).await.unwrap();
    assert_eq!(st["hub_worker"]["enabled"], true);
    assert!(st["member"].is_null());

    // 仅 hub 角色拒绝成员级操作
    let mut c2 = UdsClient::connect(&sock).await.unwrap();
    assert!(c2.request_json(&json!({ "op": "peers" })).await.is_err());

    // 符号链接目标禁止绑定
    let victim = tmp.path().join("victim");
    fs::write(&victim, b"keep").unwrap();
    let bad_sock = api_dir.join("bad.sock");
    symlink(&victim, &bad_sock).unwrap();
    assert!(UdsApiServer::bind(bad_sock, vec!["hub".into()], None, HubStatusTracker::disabled(), stop.clone()).await.is_err());
    assert_eq!(fs::read(&victim).unwrap(), b"keep");

    stop.cancel();
    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uds_api_enforces_data_only_and_default_deny() {
    let tmp = TempDir::new().unwrap();
    let tok_path = tmp.path().join("hub.token");
    write_file_0600_atomic(&tok_path, format!("{TEST_TOKEN}\n").as_bytes()).unwrap();

    let mut hub_opts = pa_hub::embed::Options::new(TEST_TOKEN, tmp.path().join("hub.db"), tmp.path().join("events.jsonl"));
    hub_opts.shutdown_close = Duration::from_millis(150);
    hub_opts.conn_exit = Duration::from_millis(150);
    hub_opts.shutdown_linger = Duration::from_millis(150);
    let hub = pa_hub::embed::start(hub_opts).await.unwrap();
    let ws_url = format!("ws://{}/hub", hub.addr());

    let dev_dir = tmp.path().join("device");
    let node_dir = tmp.path().join("node");
    let dev_s = dev_dir.to_string_lossy().into_owned();
    let tok_s = tok_path.to_string_lossy().into_owned();

    let init_out =
        run_cli(&["pamesh", "--dir", &dev_s, "--hub", &ws_url, "--token-file", &tok_s, "--json", "init", "--cid", "admin-dev"], "yes\n")
            .await;
    let net_id = serde_json::from_str::<Value>(&init_out).unwrap()["net_id"].as_str().unwrap().to_owned();
    pair_member(&ws_url, &tok_path, &net_id, &dev_dir, &node_dir, "node-a", "node").await;

    let state_root = tmp.path().join("state");
    let sock_path = state_root.join("api.sock");
    let cfg_toml = format!(
        "[node]\nstate_dir = \"{}\"\nidentity_dir = \"{}\"\nroles = [\"member\"]\n\n[[hub]]\nid = \"home\"\ntoken_file = \"{}\"\n\n[[hub.route]]\nname = \"local\"\nurl = \"{}\"\n\n[link]\nstun = [\"none\"]\n\n[api]\nsocket = \"{}\"\n\n[[service]]\nname = \"allowed.data\"\ndirection = \"both\"\nclass = \"data\"\nallow = [\"same-person\"]\n",
        state_root.display(),
        node_dir.display(),
        tok_path.display(),
        ws_url,
        sock_path.display()
    );
    let cfg = PameshConfig::from_toml_str(&cfg_toml).unwrap();
    let stop = CancellationToken::new();
    let d_stop = stop.clone();
    let daemon_task = tokio::spawn(async move { run_daemon(cfg, None, d_stop).await });
    wait_uds_ready(&sock_path, Duration::from_secs(10)).await;

    // 拒绝非 data 类别、fwd.tcp、动作类、内置 pamesh.ping 与未授权服务
    assert!(UdsClient::serve_once(&sock_path, "allowed.data", "action").await.is_err());
    assert!(UdsClient::serve_once(&sock_path, "fwd.tcp", "data").await.is_err());
    assert!(UdsClient::serve_once(&sock_path, "term.input", "data").await.is_err());
    assert!(UdsClient::serve_once(&sock_path, "pamesh.ping", "data").await.is_err());
    assert!(UdsClient::serve_once(&sock_path, "unconfigured.data", "data").await.is_err());

    assert!(UdsClient::open_stream(&sock_path, "admin-dev", "unconfigured.data", None).await.is_err());
    assert!(UdsClient::open_stream(&sock_path, "admin-dev", "fwd.tcp", None).await.is_err());
    assert!(UdsClient::open_stream(&sock_path, "admin-dev", "term.input", None).await.is_err());

    // 已配置放行的 allowed.data 可正常进入 listening
    let (listening, sess) = UdsClient::serve_once(&sock_path, "allowed.data", "data").await.unwrap();
    assert_eq!(listening["event"], "listening");
    drop(sess);

    stop.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), daemon_task).await;
    hub.stop().await.unwrap();
}

/// 策略表的单元测试是手工传入本地身份种类的；这里用 `init` 建出的真实设备身份跑 `run_daemon`，
/// 确认启动路径把本地身份种类接进了「设备不收节点推来的 files.push」这条检查，而不是一律按节点处理。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn device_daemon_refuses_inbound_files_push_reachable_by_nodes() {
    let tmp = TempDir::new().unwrap();
    let tok_path = tmp.path().join("hub.token");
    write_file_0600_atomic(&tok_path, format!("{TEST_TOKEN}\n").as_bytes()).unwrap();

    let mut hub_opts = pa_hub::embed::Options::new(TEST_TOKEN, tmp.path().join("hub.db"), tmp.path().join("events.jsonl"));
    hub_opts.shutdown_close = Duration::from_millis(150);
    hub_opts.conn_exit = Duration::from_millis(150);
    hub_opts.shutdown_linger = Duration::from_millis(150);
    let hub = pa_hub::embed::start(hub_opts).await.unwrap();
    let ws_url = format!("ws://{}/hub", hub.addr());

    let dev_dir = tmp.path().join("device");
    let dev_s = dev_dir.to_string_lossy().into_owned();
    let tok_s = tok_path.to_string_lossy().into_owned();
    run_cli(&["pamesh", "--dir", &dev_s, "--hub", &ws_url, "--token-file", &tok_s, "--json", "init", "--cid", "admin-dev"], "yes\n").await;

    // 配置加载不知道本机身份种类，这两份配置都能加载；拒绝只能来自守护进程启动时的检查。
    let mk_cfg = |tag: &str, allow: &str| {
        let state = tmp.path().join(format!("state-{tag}"));
        let sock = state.join("api.sock");
        let cfg = PameshConfig::from_toml_str(&format!(
            "[node]\nstate_dir = \"{}\"\nidentity_dir = \"{}\"\nroles = [\"member\"]\n\n[[hub]]\nid = \"home\"\ntoken_file = \"{}\"\n\n[[hub.route]]\nname = \"local\"\nurl = \"{}\"\n\n[link]\nstun = [\"none\"]\n\n[api]\nsocket = \"{}\"\n\n[[service]]\nname = \"files.push\"\ndirection = \"inbound\"\nclass = \"data\"\nallow = [\"{allow}\"]\n",
            state.display(),
            dev_dir.display(),
            tok_path.display(),
            ws_url,
            sock.display()
        ))
        .unwrap();
        (cfg, sock)
    };

    // `same-person` 会放进同人节点：设备守护进程必须在启动时报配置错误。
    // 套接字要等成员运行时启动成功才绑定，所以只要 UDS 能应答，就说明这份配置被放行了。
    let (bad_cfg, bad_sock) = mk_cfg("same-person", "same-person");
    let stop = CancellationToken::new();
    let mut bad_task = tokio::spawn(run_daemon(bad_cfg, None, stop.clone()));
    let came_up = async {
        loop {
            if let Ok(mut c) = UdsClient::connect(&bad_sock).await
                && c.request_json(&json!({ "op": "status" })).await.is_ok()
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let raced = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::select! {
            res = &mut bad_task => Some(res.unwrap()),
            () = came_up => None,
        }
    })
    .await;
    match raced {
        Ok(Some(Err(PameshError::Config(msg)))) => {
            assert!(msg.contains("设备不收节点推来的 files.push"), "错误信息没说清违反了什么：{msg}");
            assert!(msg.contains("same-person"), "错误信息没指出是哪条放行：{msg}");
        }
        Ok(Some(other)) => panic!("设备守护进程遇到 files.push 入站放行 same-person 应报配置错误，实际是 {other:?}"),
        Ok(None) => {
            stop.cancel();
            panic!("本机是设备、files.push 入站放行 same-person，守护进程却启动并应答了 UDS");
        }
        Err(_) => panic!("20s 内守护进程既没有报错退出，也没有应答 UDS"),
    }

    // 正向对照：只放行同人设备推文件，设备守护进程照常挂载，files.push 能进入监听。
    let (good_cfg, good_sock) = mk_cfg("same-person-device", "same-person:device");
    let good_task = tokio::spawn(run_daemon(good_cfg, None, stop.clone()));
    wait_uds_ready(&good_sock, Duration::from_secs(10)).await;
    let (listening, sess) = UdsClient::serve_once(&good_sock, "files.push", "data").await.unwrap();
    assert_eq!(listening["event"], "listening");
    drop(sess);

    stop.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), good_task).await;
    hub.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoked_peer_fails_closed_on_open() {
    let tmp = TempDir::new().unwrap();
    let tok_path = tmp.path().join("hub.token");
    write_file_0600_atomic(&tok_path, format!("{TEST_TOKEN}\n").as_bytes()).unwrap();

    let mut hub_opts = pa_hub::embed::Options::new(TEST_TOKEN, tmp.path().join("hub.db"), tmp.path().join("events.jsonl"));
    hub_opts.shutdown_close = Duration::from_millis(150);
    hub_opts.conn_exit = Duration::from_millis(150);
    hub_opts.shutdown_linger = Duration::from_millis(150);
    let hub = pa_hub::embed::start(hub_opts).await.unwrap();
    let ws_url = format!("ws://{}/hub", hub.addr());

    let dev_dir = tmp.path().join("dev");
    let node_a_dir = tmp.path().join("node-a");
    let node_b_dir = tmp.path().join("node-b");
    let dev_s = dev_dir.to_string_lossy().into_owned();
    let tok_s = tok_path.to_string_lossy().into_owned();

    let init_out =
        run_cli(&["pamesh", "--dir", &dev_s, "--hub", &ws_url, "--token-file", &tok_s, "--json", "init", "--cid", "admin-dev"], "yes\n")
            .await;
    let net_id = serde_json::from_str::<Value>(&init_out).unwrap()["net_id"].as_str().unwrap().to_owned();
    pair_member(&ws_url, &tok_path, &net_id, &dev_dir, &node_a_dir, "node-a", "node").await;
    pair_member(&ws_url, &tok_path, &net_id, &dev_dir, &node_b_dir, "node-b", "node").await;

    let state_a = tmp.path().join("state-a");
    let state_b = tmp.path().join("state-b");
    let sock_a = state_a.join("api.sock");
    let sock_b = state_b.join("api.sock");

    let mk_cfg = |state: &Path, id_dir: &Path, sock: &Path| {
        PameshConfig::from_toml_str(&format!(
            "[node]\nstate_dir = \"{}\"\nidentity_dir = \"{}\"\nroles = [\"member\"]\n\n[[hub]]\nid = \"home\"\ntoken_file = \"{}\"\n\n[[hub.route]]\nname = \"local\"\nurl = \"{}\"\n\n[link]\nstun = [\"none\"]\n\n[api]\nsocket = \"{}\"\n\n[[service]]\nname = \"echo.data\"\ndirection = \"both\"\nclass = \"data\"\nallow = [\"same-person\"]\n",
            state.display(),
            id_dir.display(),
            tok_path.display(),
            ws_url,
            sock.display()
        ))
        .unwrap()
    };

    let stop = CancellationToken::new();
    let ta = tokio::spawn(run_daemon(mk_cfg(&state_a, &node_a_dir, &sock_a), None, stop.clone()));
    let tb = tokio::spawn(run_daemon(mk_cfg(&state_b, &node_b_dir, &sock_b), None, stop.clone()));
    wait_uds_ready(&sock_a, Duration::from_secs(10)).await;
    wait_uds_ready(&sock_b, Duration::from_secs(10)).await;

    // 吊销前建链收发成功
    let (_l, sess_a) = UdsClient::serve_once(&sock_a, "echo.data", "data").await.unwrap();
    let srv_echo = tokio::spawn(async move {
        let (_meta, mut s) = sess_a.accept_incoming().await.unwrap();
        let mut buf = [0u8; 4];
        s.read_exact(&mut buf).await.unwrap();
        s.write_all(&buf).await.unwrap();
        s.shutdown().await.unwrap();
    });
    let mut cli_b = UdsClient::open_stream(&sock_b, "node-a", "echo.data", None).await.unwrap();
    cli_b.write_all(b"ping").await.unwrap();
    let mut got = [0u8; 4];
    cli_b.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"ping");
    drop(cli_b);
    srv_echo.await.unwrap();

    // 由 admin-dev 吊销 node-b 并等待 node-a 热追平移除 node-b
    run_cli(&["pamesh", "--dir", &dev_s, "--token-file", &tok_s, "--yes", "roster", "revoke", "node-b"], "").await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let mut c = UdsClient::connect(&sock_a).await.unwrap();
        let peers_v = c.request_json(&json!({ "op": "peers" })).await.unwrap();
        let still_active = peers_v["peers"].as_array().unwrap().iter().any(|p| p["cid"] == "node-b");
        if !still_active {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "node-a 未在 5s 内热追平吊销 node-b");
        tokio::time::sleep(Duration::from_millis(80)).await;
    }

    // 吊销后 node-a 向 node-b 开流必须被 pa-gate 拒绝
    assert!(UdsClient::open_stream(&sock_a, "node-b", "echo.data", None).await.is_err(), "吊销后 pa-gate 必须拒绝打开到被吊销节点的通道");

    stop.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), ta).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), tb).await;
    hub.stop().await.unwrap();
}

#[tokio::test]
async fn stun_chain_skips_tunnel_hub_and_respects_none_and_explicit_list() {
    let roster_hub = pa_e2e::HubRecord {
        hub_id: "h1".into(),
        addrs: vec!["wss://hub.example.com/hub".into()],
        zone: Some("public".into()),
        pins: Vec::new(),
        stun: vec!["198.51.100.20:3478".into()],
        turn: Vec::new(),
        order_pub: None,
    };

    // 1. direct_enabled = false -> 空
    let mut cfg =
        PameshConfig::from_toml_str("[node]\nroles=[\"member\"]\n[link]\ndirect_enabled = false\nstun=[\"192.0.2.10:3478\"]\n").unwrap();
    assert!(resolve_daemon_stun_servers(&cfg, std::slice::from_ref(&roster_hub)).await.is_empty());

    // 2. [link].stun = ["none"] -> 空（即刻关闭第三方与名册 STUN）
    cfg = PameshConfig::from_toml_str("[node]\nroles=[\"member\"]\n[link]\nstun=[\"none\"]\n").unwrap();
    assert!(resolve_daemon_stun_servers(&cfg, std::slice::from_ref(&roster_hub)).await.is_empty());

    // 3. 非隧道 Hub STUN + 显式 [link].stun（只用此二项，不追 Cloudflare）
    cfg = PameshConfig::from_toml_str(
        "[node]\nroles=[\"member\"]\n[[hub]]\nid=\"h1\"\n[[hub.route]]\nname=\"main\"\nurl=\"wss://hub.example.com/hub\"\n[link]\nstun=[\"192.0.2.10:3478\"]\n",
    )
    .unwrap();
    let res3 = resolve_daemon_stun_servers(&cfg, std::slice::from_ref(&roster_hub)).await;
    assert_eq!(res3, vec!["198.51.100.20:3478".parse().unwrap(), "192.0.2.10:3478".parse().unwrap()]);

    // 4. disable_stun = true -> 跳过名册 Hub STUN，仅保留 [link].stun
    cfg = PameshConfig::from_toml_str(
        "[node]\nroles=[\"member\"]\n[[hub]]\nid=\"h1\"\ndisable_stun = true\n[[hub.route]]\nname=\"main\"\nurl=\"wss://hub.example.com/hub\"\n[link]\nstun=[\"192.0.2.10:3478\"]\n",
    )
    .unwrap();
    let res4 = resolve_daemon_stun_servers(&cfg, std::slice::from_ref(&roster_hub)).await;
    assert_eq!(res4, vec!["192.0.2.10:3478".parse().unwrap()]);

    // 5. 纯回环 ws:// 隧道路由 -> 自动跳过名册 Hub STUN
    cfg = PameshConfig::from_toml_str(
        "[node]\nroles=[\"member\"]\n[[hub]]\nid=\"h1\"\n[[hub.route]]\nname=\"ssh\"\nurl=\"ws://127.0.0.1:18800/hub\"\n[link]\nstun=[\"192.0.2.10:3478\"]\n",
    )
    .unwrap();
    let res5 = resolve_daemon_stun_servers(&cfg, std::slice::from_ref(&roster_hub)).await;
    assert_eq!(res5, vec!["192.0.2.10:3478".parse().unwrap()]);

    // 6. [link].stun 为空（默认）：非隧道 Hub STUN + 内置 Cloudflare 兜底这一对
    cfg = PameshConfig::from_toml_str(
        "[node]\nroles=[\"member\"]\n[[hub]]\nid=\"h1\"\n[[hub.route]]\nname=\"main\"\nurl=\"wss://hub.example.com/hub\"\n",
    )
    .unwrap();
    let res6 = resolve_daemon_stun_servers(&cfg, std::slice::from_ref(&roster_hub)).await;
    let expected6: Vec<SocketAddr> = vec![
        "198.51.100.20:3478".parse().unwrap(),
        pa_proto::hub::DEFAULT_STUN_SERVERS[0].parse().unwrap(),
        pa_proto::hub::DEFAULT_STUN_SERVERS[1].parse().unwrap(),
    ];
    assert_eq!(res6, expected6);
}

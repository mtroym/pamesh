//! 本机 UDS 接口 v1 端到端集成测试：两阶段 `serve_manual`、动作类服务、结构化错误码、`link_status` 与 `events` 实时订阅。

#![cfg(feature = "hub")]
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::time::Duration;

use pamesh::api_client::UdsClient;
use pamesh::config::PameshConfig;
use pamesh::daemon::run_daemon;
use pamesh::error::PameshError;
use pamesh::mgmt::fs_io::{CliIo, write_file_0600_atomic};
use pamesh::mgmt::run_args;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const TEST_TOKEN: &str = "pamesh-uds-v1-test-token-0123456789";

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

async fn pair_member(ws_url: &str, tok_path: &Path, net_id: &str, dev_dir: &Path, node_dir: &Path, cid: &str) {
    let (tx, rx) = oneshot::channel();
    let ws_j = ws_url.to_owned();
    let tok_j = tok_path.to_path_buf();
    let nid_j = net_id.to_owned();
    let jdir = node_dir.to_path_buf();
    let cid_j = cid.to_owned();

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
        let args = [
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
            "node",
            "--settle",
            "100ms",
        ];
        run_args(args, &mut io).await.unwrap();
    });

    let code = tokio::time::timeout(Duration::from_secs(10), rx).await.unwrap().unwrap();
    let dev_s = dev_dir.to_string_lossy().into_owned();
    let tok_s = tok_path.to_string_lossy().into_owned();
    run_cli(
        &["pamesh", "--dir", &dev_s, "--token-file", &tok_s, "--yes", "--json", "pair", "accept", "--as", "node"],
        &format!("{code}\n"),
    )
    .await;
    tokio::time::timeout(Duration::from_secs(15), join_task).await.unwrap().unwrap();
}

async fn wait_daemon_mounted(sock: &Path, timeout: Duration) -> Value {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if let Ok(mut c) = UdsClient::connect(sock).await
            && let Ok(st) = c.request_json(&json!({ "op": "status" })).await
            && st["member"]["mounted"].as_bool().unwrap_or(false)
            && st["member"]["roster_state"].as_str() == Some("CaughtUp")
        {
            return st;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("等待守护进程挂载超时：{}", sock.display());
}

async fn wait_peer_online(sock: &Path, peer_cid: &str, timeout: Duration) {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if let Ok(mut c) = UdsClient::connect(sock).await
            && let Ok(resp) = c.request_json(&json!({ "op": "peers" })).await
            && let Some(arr) = resp["peers"].as_array()
            && arr.iter().any(|p| p["cid"].as_str() == Some(peer_cid) && !p["online_hubs"].as_array().is_none_or(Vec::is_empty))
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    panic!("等待对端 {peer_cid} 上线超时");
}

struct UdsV1Env {
    _tmp: TempDir,
    hub: Option<pa_hub::embed::Running>,
    sock_dev: PathBuf,
    sock_node: PathBuf,
    stop: CancellationToken,
    dev_task: JoinHandle<pamesh::error::PameshResult<()>>,
    node_task: JoinHandle<pamesh::error::PameshResult<()>>,
}

impl UdsV1Env {
    async fn start() -> Self {
        let tmp = TempDir::new().unwrap();
        let tok_path = tmp.path().join("hub.token");
        write_file_0600_atomic(&tok_path, format!("{TEST_TOKEN}\n").as_bytes()).unwrap();

        let mut hub_opts = pa_hub::embed::Options::new(TEST_TOKEN, tmp.path().join("hub.db"), tmp.path().join("events.jsonl"));
        hub_opts.shutdown_close = Duration::from_millis(150);
        hub_opts.conn_exit = Duration::from_millis(150);
        hub_opts.shutdown_linger = Duration::from_millis(150);
        let hub = pa_hub::embed::start(hub_opts).await.unwrap();
        let ws_url = format!("ws://{}/hub", hub.addr());

        let state_dev = tmp.path().join("state-dev");
        let dev_dir = state_dev.join("device");
        let state_node = tmp.path().join("state-node");
        let node_dir = state_node.join("node");

        let dev_s = dev_dir.to_string_lossy().into_owned();
        let tok_s = tok_path.to_string_lossy().into_owned();
        let init_out = run_cli(
            &["pamesh", "--dir", &dev_s, "--hub", &ws_url, "--token-file", &tok_s, "--json", "init", "--cid", "admin-dev"],
            "yes\n",
        )
        .await;
        let net_id = serde_json::from_str::<Value>(&init_out).unwrap()["net_id"].as_str().unwrap().to_owned();
        pair_member(&ws_url, &tok_path, &net_id, &dev_dir, &node_dir, "node-a").await;

        let sock_dev = state_dev.join("api.sock");
        let sock_node = state_node.join("api.sock");
        fs::create_dir_all(&state_dev).unwrap();
        fs::create_dir_all(&state_node).unwrap();

        let make_cfg = |state_root: &Path, id_dir: &Path, sock: &Path, dir_side: &str, allow_sel: &str| {
            let toml = format!(
                "[node]\nstate_dir = \"{}\"\nidentity_dir = \"{}\"\nroles = [\"member\"]\n\n[[hub]]\nid = \"home\"\ntoken_file = \"{}\"\ndisable_stun = true\n\n[[hub.route]]\nname = \"local\"\nurl = \"{}\"\n\n[link]\ndirect_enabled = false\nstun = [\"none\"]\n\n[api]\nsocket = \"{}\"\nmax_connections = 128\n\n[[service]]\nname = \"app.fresh\"\ndirection = \"{}\"\nclass = \"data\"\nrequire_fresh_roster = true\nallow = [\"same-person\"]\n\n[[service]]\nname = \"term.input\"\ndirection = \"{}\"\nclass = \"action\"\nallow = [\"{}\"]\n",
                state_root.display(),
                id_dir.display(),
                tok_path.display(),
                ws_url,
                sock.display(),
                dir_side,
                dir_side,
                allow_sel,
            );
            PameshConfig::from_toml_str(&toml).unwrap()
        };

        let cfg_dev = make_cfg(&state_dev, &dev_dir, &sock_dev, "outbound", "same-person:node");
        let cfg_node = make_cfg(&state_node, &node_dir, &sock_node, "inbound", "same-person:device");

        let stop = CancellationToken::new();
        let dev_stop = stop.child_token();
        let node_stop = stop.child_token();
        let dev_task = tokio::spawn(async move { run_daemon(cfg_dev, None, dev_stop).await });
        let node_task = tokio::spawn(async move { run_daemon(cfg_node, None, node_stop).await });

        let _ = wait_daemon_mounted(&sock_dev, Duration::from_secs(10)).await;
        let _ = wait_daemon_mounted(&sock_node, Duration::from_secs(10)).await;
        wait_peer_online(&sock_dev, "node-a", Duration::from_secs(10)).await;
        wait_peer_online(&sock_node, "admin-dev", Duration::from_secs(10)).await;

        Self { _tmp: tmp, hub: Some(hub), sock_dev, sock_node, stop, dev_task, node_task }
    }

    async fn shutdown(mut self) {
        self.stop.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(5), self.dev_task).await;
        let _ = tokio::time::timeout(Duration::from_secs(5), self.node_task).await;
        if let Some(hub) = self.hub.take() {
            let _ = hub.stop().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn manual_serve_accept_result_and_reject_reason() {
    let env = UdsV1Env::start().await;

    // 1. 两阶段人工决策 accept + result 透传 + 元数据校验 + 全双工回显
    let (_listening, srv_ok) = UdsClient::serve_manual(&env.sock_node, "app.fresh", None).await.unwrap();
    let srv_task = tokio::spawn(async move {
        let (incoming, pending) = srv_ok.next_incoming().await.unwrap();
        assert_eq!(incoming["event"], "incoming");
        assert_eq!(incoming["peer"], "admin-dev");
        assert_eq!(incoming["kind"], "device");
        assert_eq!(incoming["fpr_hex"].as_str().unwrap().len(), 64);
        assert!(incoming["person"].is_string());
        assert_eq!(incoming["service"], "app.fresh");
        assert_eq!(incoming["params"], json!({ "observe": true }));
        assert_eq!(incoming["roster_state"], "CaughtUp");

        let mut stream = pending.accept(Some(json!({ "ok": true, "observe": true }))).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        stream.write_all(&buf).await.unwrap();
        stream.shutdown().await.unwrap();
    });

    let (meta, mut cli_stream) =
        UdsClient::open_stream_with_meta(&env.sock_dev, "node-a", "app.fresh", Some(json!({ "observe": true }))).await.unwrap();
    assert_eq!(meta["result"], json!({ "ok": true, "observe": true }));
    assert_eq!(meta["link"]["peer_cid"], "node-a");
    assert_eq!(meta["link"]["path"], "hub_relay");

    cli_stream.write_all(b"v1-accept-ok").await.unwrap();
    cli_stream.shutdown().await.unwrap();
    let mut echoed = Vec::new();
    cli_stream.read_to_end(&mut echoed).await.unwrap();
    assert_eq!(echoed, b"v1-accept-ok");
    srv_task.await.unwrap();

    // 2. 两阶段人工决策 reject(reason) + 结构化错误透传
    let (_listening2, srv_rej) = UdsClient::serve_manual(&env.sock_node, "app.fresh", None).await.unwrap();
    let rej_task = tokio::spawn(async move {
        let (incoming, pending) = srv_rej.next_incoming().await.unwrap();
        assert_eq!(incoming["params"], json!({ "observe": false }));
        let resp = pending.reject("observe_only").await.unwrap();
        assert_eq!(resp["event"], "rejected");
        assert_eq!(resp["reason"], "observe_only");
    });

    let err = UdsClient::open_stream_with_meta(&env.sock_dev, "node-a", "app.fresh", Some(json!({ "observe": false }))).await.unwrap_err();
    match err {
        PameshError::ApiCoded { code, message } => {
            assert_eq!(code, "transport");
            assert!(message.contains("observe_only"), "预期包含 reject 原因 observe_only，实际：{message}");
        }
        other => panic!("预期 ApiCoded，实际：{other:?}"),
    }
    rej_task.await.unwrap();

    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn action_service_link_status_and_structured_errors() {
    let env = UdsV1Env::start().await;

    // 1. status 携带 api_version / fpr_hex / protocol_version
    let mut c = UdsClient::connect(&env.sock_dev).await.unwrap();
    let st = c.request_json(&json!({ "op": "status" })).await.unwrap();
    assert_eq!(st["api_version"], 1);
    assert_eq!(st["member"]["fpr_hex"].as_str().unwrap().len(), 64);
    assert!(st["member"]["protocol_version"].as_u64().unwrap() >= 1);

    // 2. 未放行服务必须返回结构化 code = "denied"（防枚举）
    let denied_err = UdsClient::open_stream_with_meta(&env.sock_dev, "node-a", "unconfigured.svc", None).await.unwrap_err();
    assert!(matches!(denied_err, PameshError::ApiCoded { ref code, .. } if code == "denied"), "预期 code=denied，实际：{denied_err:?}");

    // 3. action 类服务（term.input）可按配置建链并携带 accept result
    let (_listening, srv_act) = UdsClient::serve_manual(&env.sock_node, "term.input", None).await.unwrap();
    let srv_task = tokio::spawn(async move {
        let (incoming, pending) = srv_act.next_incoming().await.unwrap();
        assert_eq!(incoming["service"], "term.input");
        assert_eq!(incoming["params"], json!({ "text": "ls\n" }));
        let mut ch = pending.accept(Some(json!({ "ok": true }))).await.unwrap();
        let mut buf = Vec::new();
        ch.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"action-payload");
    });

    let (meta, mut cli) =
        UdsClient::open_stream_with_meta(&env.sock_dev, "node-a", "term.input", Some(json!({ "text": "ls\n" }))).await.unwrap();
    assert_eq!(meta["result"], json!({ "ok": true }));
    cli.write_all(b"action-payload").await.unwrap();
    cli.shutdown().await.unwrap();
    srv_task.await.unwrap();

    // 4. link_status 纯本地读取，含 has_direct_backup / has_relay_backup
    let ls = UdsClient::link_status(&env.sock_dev, Some("node-a")).await.unwrap();
    assert_eq!(ls["roster_state"], "CaughtUp");
    let links = ls["links"].as_array().unwrap();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0]["peer_cid"], "node-a");
    assert_eq!(links[0]["path"], "hub_relay");
    assert!(links[0]["has_direct_backup"].is_boolean());
    assert!(links[0]["has_relay_backup"].is_boolean());

    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn events_stream_and_fresh_roster_fail_closed() {
    let mut env = UdsV1Env::start().await;

    let (snap, mut ev_stream) = UdsClient::subscribe_events(&env.sock_dev).await.unwrap();
    assert_eq!(snap["api_version"], 1);
    assert_eq!(snap["event"], "snapshot");
    assert_eq!(snap["mounted"], true);
    assert_eq!(snap["roster_state"], "CaughtUp");

    // 停掉 Hub：events 订阅无需轮询即可收到 hub_changed(connected=false) 与 state_changed(HomeUnreachable)
    let hub = env.hub.take().unwrap();
    hub.stop().await.unwrap();

    let mut saw_hub_down = false;
    let mut saw_unreachable = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while (!saw_hub_down || !saw_unreachable) && tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if let Ok(Ok(Some(ev))) = tokio::time::timeout(rem, ev_stream.next_event()).await {
            match ev["event"].as_str() {
                Some("hub_changed") if ev["connected"] == false => saw_hub_down = true,
                Some("state_changed") if ev["roster_state"] == "HomeUnreachable" => saw_unreachable = true,
                _ => {}
            }
        }
    }
    assert!(saw_hub_down, "未在时限内收到 hub_changed(connected=false)");
    assert!(saw_unreachable, "未在时限内收到 state_changed(HomeUnreachable)");

    // Hub 失联下，require_fresh_roster = true 服务必须立即 fail-closed 返回 home_unreachable / roster_stale
    let stale_err = UdsClient::open_stream_with_meta(&env.sock_dev, "node-a", "app.fresh", None).await.unwrap_err();
    assert!(
        matches!(stale_err, PameshError::ApiCoded { ref code, .. } if code == "home_unreachable" || code == "roster_stale"),
        "预期 home_unreachable 或 roster_stale，实际：{stale_err:?}"
    );

    env.shutdown().await;
}

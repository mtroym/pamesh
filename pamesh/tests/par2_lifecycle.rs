//! PAR2 / PAR1 端到端集成测试：真实进程内 `pa-hub` + `pamesh` 全流程验证。

#![cfg(feature = "hub")]
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::{self, Cursor, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use pamesh::cert::{CertGenOpts, generate_self_signed};
use pamesh::error::PameshError;
use pamesh::mgmt::fs_io::{CliIo, write_file_0600_atomic};
use pamesh::mgmt::run_args;
use serde_json::Value;
use tempfile::TempDir;
use tokio::sync::oneshot;

const TEST_TOKEN: &str = "pamesh-test-hub-token-0123456789";

#[derive(Debug)]
struct CmdOut {
    stdout: String,
    stderr: String,
    secret_out: String,
}

async fn start_hub(tmp: &Path) -> (pa_hub::embed::Running, String, PathBuf) {
    let tok_path = tmp.join("hub-token");
    write_file_0600_atomic(&tok_path, format!("{TEST_TOKEN}\n").as_bytes()).unwrap();
    let mut opts = pa_hub::embed::Options::new(TEST_TOKEN, tmp.join("hub.db"), tmp.join("events.jsonl"));
    opts.shutdown_close = Duration::from_millis(200);
    opts.conn_exit = Duration::from_millis(200);
    opts.shutdown_linger = Duration::from_millis(200);
    let hub = pa_hub::embed::start(opts).await.unwrap();
    let ws_url = format!("ws://{}/hub", hub.addr());
    (hub, ws_url, tok_path)
}

async fn run_cli(args: &[&str], stdin_data: &str) -> Result<CmdOut, PameshError> {
    let mut stdin = Cursor::new(stdin_data.as_bytes().to_vec());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut secret_out = Vec::new();
    let res = {
        let mut io = CliIo {
            stdin: &mut stdin,
            stdout: &mut stdout,
            stderr: &mut stderr,
            secret_out: &mut secret_out,
            stdin_is_tty: false,
            stdout_is_tty: false,
        };
        run_args(args, &mut io).await
    };
    res?;
    Ok(CmdOut {
        stdout: String::from_utf8(stdout).unwrap(),
        stderr: String::from_utf8(stderr).unwrap(),
        secret_out: String::from_utf8(secret_out).unwrap(),
    })
}

fn extract_token_prefix(text: &str, prefix: &str) -> String {
    text.split_whitespace()
        .find(|w| w.starts_with(prefix))
        .unwrap_or_else(|| panic!("未在输出中找到 {prefix} 前缀，原始输出:\n{text}"))
        .to_owned()
}

fn assert_dir_0700_files_0600(dir: &Path) {
    let dm = fs::symlink_metadata(dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(dm, 0o700, "状态目录 {} 须为 0700，实际 {:o}", dir.display(), dm);
    for entry in fs::read_dir(dir).unwrap() {
        let p = entry.unwrap().path();
        if p.file_name().and_then(|n| n.to_str()) == Some("lock") {
            continue;
        }
        let fm = fs::symlink_metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(fm & 0o077, 0, "状态文件 {} 权限过宽: {:o}", p.display(), fm);
    }
}

/// 目录里每一项的名字和内容（子目录只记名字）。比较时不打印内容：identity.json 里有私钥。
fn dir_files(dir: &Path) -> Vec<(String, Option<Vec<u8>>)> {
    let mut v: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap())
        .map(|e| {
            let body = e.file_type().unwrap().is_file().then(|| fs::read(e.path()).unwrap());
            (e.file_name().to_string_lossy().into_owned(), body)
        })
        .collect();
    v.sort();
    v
}

fn assert_secret_never_leaked(secret: &str, dirs: &[&Path], streams: &[&str]) {
    for (idx, s) in streams.iter().enumerate() {
        assert!(!s.contains(secret), "恢复/人密钥泄露到非秘密流 #{idx}");
    }
    for dir in dirs {
        if !dir.exists() {
            continue;
        }
        for entry in fs::read_dir(dir).unwrap() {
            let p = entry.unwrap().path();
            if p.is_file() {
                let raw = fs::read_to_string(&p).unwrap_or_default();
                assert!(!raw.contains(secret), "恢复/人密钥严禁落盘，却出现在 {}", p.display());
            }
        }
    }
}

/// 边写 stdout 边抓取一次性配对码 `PA1-...`。
struct PairCodeWatcher {
    buf: Vec<u8>,
    tx: Option<oneshot::Sender<String>>,
}

impl Write for PairCodeWatcher {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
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

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_concurrent_pair(
    ws_url: &str,
    tok_path: &Path,
    net_id: &str,
    acceptor_dir: &Path,
    joiner_dir: &Path,
    joiner_cid: &str,
    req_kind: &str,
    accept_as: &str,
    spki_pin: Option<&str>,
) {
    let (tx, rx) = oneshot::channel::<String>();
    let ws_j = ws_url.to_owned();
    let tok_j = tok_path.to_path_buf();
    let nid_j = net_id.to_owned();
    let dir_j = joiner_dir.to_path_buf();
    let cid_j = joiner_cid.to_owned();
    let kind_j = req_kind.to_owned();
    let pin_j = spki_pin.map(str::to_owned);

    let join_task = tokio::spawn(async move {
        let mut stdin = Cursor::new(Vec::<u8>::new());
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut secret_out = PairCodeWatcher { buf: Vec::new(), tx: Some(tx) };
        let mut io = CliIo {
            stdin: &mut stdin,
            stdout: &mut stdout,
            stderr: &mut stderr,
            secret_out: &mut secret_out,
            stdin_is_tty: false,
            stdout_is_tty: false,
        };
        let dir_s = dir_j.to_string_lossy().into_owned();
        let tok_s = tok_j.to_string_lossy().into_owned();
        let mut args = vec!["pamesh", "--dir", &dir_s, "--hub", &ws_j, "--token-file", &tok_s, "--net-id", &nid_j, "--timeout", "30s"];
        if let Some(p) = pin_j.as_deref() {
            args.push("--spki-pin");
            args.push(p);
        }
        args.extend(["pair", "join", "--cid", &cid_j, "--kind", &kind_j, "--settle", "150ms"]);
        run_args(args, &mut io).await.unwrap();
        let stdout_s = String::from_utf8(stdout).unwrap();
        assert!(!stdout_s.contains("PA1-"), "配对码不得落入 stdout: {stdout_s}");
        stdout_s
    });

    let pair_code = tokio::time::timeout(Duration::from_secs(10), rx).await.unwrap().unwrap();
    let acc_dir_s = acceptor_dir.to_string_lossy().into_owned();
    let tok_s = tok_path.to_string_lossy().into_owned();
    let mut acc_args = vec!["pamesh", "--dir", &acc_dir_s, "--token-file", &tok_s, "--yes", "--json", "--timeout", "30s"];
    if let Some(p) = spki_pin {
        acc_args.push("--spki-pin");
        acc_args.push(p);
    }
    acc_args.extend(["pair", "accept", "--as", accept_as]);
    let acc_out = run_cli(&acc_args, &format!("{pair_code}\n")).await.unwrap();
    let acc_json: Value = serde_json::from_str(&acc_out.stdout).unwrap();
    assert_eq!(acc_json["cid"], joiner_cid);
    assert_eq!(acc_json["kind"], accept_as);

    let join_stdout = tokio::time::timeout(Duration::from_secs(15), join_task).await.unwrap().unwrap();
    assert!(join_stdout.contains("配对完成"), "join 输出应含配对完成: {join_stdout}");
    assert_dir_0700_files_0600(joiner_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn par2_full_lifecycle_init_pair_roster_hubs_revoke_recover_m2() {
    let tmp = TempDir::new().unwrap();
    let (hub, ws_url, tok_path) = start_hub(tmp.path()).await;
    let tok_s = tok_path.to_string_lossy().into_owned();

    let dev1 = tmp.path().join("dev1");
    let dev2 = tmp.path().join("dev2");
    let dev3 = tmp.path().join("dev3");
    let node1 = tmp.path().join("node1");
    let dev1_s = dev1.to_string_lossy().into_owned();
    let dev3_s = dev3.to_string_lossy().into_owned();

    // 1. 创世首台成员按规则拒绝 --kind node
    let bad_init =
        run_cli(&["pamesh", "--dir", &dev1_s, "--hub", &ws_url, "--token-file", &tok_s, "init", "--cid", "n0", "--kind", "node"], "yes\n")
            .await;
    assert!(bad_init.is_err(), "创世首台成员禁止为 node");

    // 2. PAR2 init（device，使用默认 hub_id="home"，回环 ws:// 自动映射 wss://home.invalid/hub）
    let init_out = run_cli(
        &[
            "pamesh",
            "--dir",
            &dev1_s,
            "--hub",
            &ws_url,
            "--token-file",
            &tok_s,
            "--json",
            "--timeout",
            "30s",
            "init",
            "--cid",
            "mac-dev",
            "--kind",
            "device",
            "--net-name",
            "home-net",
            "--zone",
            "public",
        ],
        "yes\n",
    )
    .await
    .unwrap();
    let rk1 = extract_token_prefix(&init_out.secret_out, "PAK1-");
    assert_dir_0700_files_0600(&dev1);
    assert_secret_never_leaked(&rk1, &[&dev1], &[&init_out.stdout, &init_out.stderr]);
    assert!(!init_out.stdout.contains(TEST_TOKEN) && !init_out.stderr.contains(TEST_TOKEN));

    let init_json: Value = serde_json::from_str(&init_out.stdout).unwrap();
    assert_eq!(init_json["format"], "PAR2");
    let net_id = init_json["net_id"].as_str().unwrap().to_owned();
    assert_eq!(init_json["roster_conv"], format!("{net_id}/sys/roster"));

    // 3. join-info
    let ji_out = run_cli(&["pamesh", "--dir", &dev1_s, "--token-file", &tok_s, "--json", "join-info"], "").await.unwrap();
    let ji: Value = serde_json::from_str(&ji_out.stdout).unwrap();
    assert_eq!(ji["net_id"], net_id);
    assert_eq!(ji["roster_state"], "CaughtUp");
    assert_eq!(ji["hubs"][0]["hub_id"], "home");
    assert_eq!(ji["hubs"][0]["addrs"][0], "wss://home.invalid/hub");
    assert_secret_never_leaked(&rk1, &[], &[&ji_out.stdout, &ji_out.stderr]);
    // 配对之前落盘的高水位（只有创世），下面 roster head 用它造一个「高水位低于名册头」的目录
    let early_hw = fs::read(dev1.join("roster_high.json")).unwrap();

    // 4. PAR2 pair（Device + Node 均走 <net_id>/sys/pair/<cid>）
    run_concurrent_pair(&ws_url, &tok_path, &net_id, &dev1, &dev2, "laptop-dev", "device", "device", None).await;
    run_concurrent_pair(&ws_url, &tok_path, &net_id, &dev1, &node1, "work-node", "node", "node", None).await;

    // 5. roster show / export / status（无 local_default_services，在线 CaughtUp + 离线 HomeUnreachable）
    let show_out = run_cli(&["pamesh", "--dir", &dev1_s, "--token-file", &tok_s, "--json", "roster", "show"], "").await.unwrap();
    let snap: Value = serde_json::from_str(&show_out.stdout).unwrap();
    assert_eq!(snap["format"], "PAR2");
    assert_eq!(snap["roster_state"], "CaughtUp");
    assert_eq!(snap["members"].as_array().unwrap().len(), 3);
    assert_eq!(snap["persons"].as_array().unwrap().len(), 1);
    assert_eq!(snap["hubs"].as_array().unwrap().len(), 1);
    assert!(snap.get("local_default_services").is_none(), "pamesh v0.0.1 名册快照不应再暴露 local_default_services");

    let export_path = tmp.path().join("roster-snapshot.json");
    let export_s = export_path.to_string_lossy().into_owned();
    run_cli(&["pamesh", "--dir", &dev1_s, "--token-file", &tok_s, "roster", "export", "--out", &export_s], "").await.unwrap();
    let exp_mode = fs::symlink_metadata(&export_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(exp_mode, 0o600, "导出快照文件须为 0600");
    let exp_raw = fs::read_to_string(&export_path).unwrap();
    assert!(!exp_raw.contains(&rk1) && !exp_raw.contains(TEST_TOKEN));
    let exp_json: Value = serde_json::from_str(&exp_raw).unwrap();
    assert_eq!(exp_json["members"].as_array().unwrap().len(), 3);

    let st_online = run_cli(&["pamesh", "--dir", &dev1_s, "--token-file", &tok_s, "--json", "roster", "status"], "").await.unwrap();
    assert_eq!(serde_json::from_str::<Value>(&st_online.stdout).unwrap()["roster_state"], "CaughtUp");
    let st_offline = run_cli(&["pamesh", "--dir", &dev1_s, "--json", "roster", "status", "--offline"], "").await.unwrap();
    assert_eq!(serde_json::from_str::<Value>(&st_offline.stdout).unwrap()["roster_state"], "HomeUnreachable");

    // roster head：名册头那一条的完整累积哈希和 roster show 的短指纹对得上；前面几条命令已经把高水位落盘到名册头，算覆盖到；
    // 越界报错；输出里没有令牌、恢复密钥
    let head_n = snap["head_n"].as_u64().unwrap();
    let head_short = snap["head_short"].as_str().unwrap().replace('-', "");
    let head_arg = head_n.to_string();
    let head_args = ["pamesh", "--dir", &dev1_s, "--token-file", &tok_s, "--json", "roster", "head", &head_arg];
    let hd_out = run_cli(&head_args, "").await.unwrap();
    let hd: Value = serde_json::from_str(&hd_out.stdout).unwrap();
    let acc = hd["acc"].as_str().unwrap();
    assert!(acc.len() == 64 && acc.starts_with(&head_short), "{acc} / {head_short}");
    assert_eq!((hd["n"].as_u64(), hd["roster_state"].as_str()), (Some(head_n), Some("CaughtUp")));
    assert_eq!((hd["high_water_n"].as_u64(), &hd["covered_by_prior_high_water"]), (Some(head_n), &Value::Bool(true)), "{hd}");
    // 只读：把落盘的高水位换回配对之前那份（低于名册头）再跑两次，两次都不算覆盖，roster_high.json 和目录里别的文件逐字节
    // 不变。照常打开的话第一次同步就把高水位推进到名册头，第二次会报覆盖到
    let hw_path = dev1.join("roster_high.json");
    fs::write(&hw_path, &early_hw).unwrap();
    let dir_before = dir_files(&dev1);
    for run in 0..2 {
        let out = run_cli(&head_args, "").await.unwrap();
        let v: Value = serde_json::from_str(&out.stdout).unwrap();
        assert_eq!((v["acc"].as_str(), &v["covered_by_prior_high_water"]), (Some(acc), &Value::Bool(false)), "第 {run} 次：{v}");
        assert!(v["high_water_n"].as_u64().is_some_and(|n| n < head_n), "第 {run} 次：{v}");
        assert!(fs::read(&hw_path).unwrap() == early_hw, "第 {run} 次：roster head 推进了落盘的高水位");
        let after = dir_files(&dev1);
        let names: Vec<&str> = after.iter().map(|(n, _)| n.as_str()).collect();
        assert!(after == dir_before, "第 {run} 次：roster head 改了成员目录里的文件（{names:?}）");
    }
    // 同一个身份目录被别的进程开着（守护进程就是这样打开的）：拿不到目录锁，报「已经有进程在用」，要先停掉它
    let roster_conv = init_json["roster_conv"].as_str().unwrap().to_owned();
    let held = pa_e2e::SharedRoster::open_single_dir(
        &dev1,
        pa_e2e::SharedRosterConfig { roster_conv, ..Default::default() },
        pa_e2e::MemberConfig::default(),
    )
    .unwrap();
    let err = run_cli(&head_args, "").await.unwrap_err();
    assert!(err.to_string().contains("已经有进程在用"), "{err}");
    drop(held);
    let g_out = run_cli(&["pamesh", "--dir", &dev1_s, "--token-file", &tok_s, "roster", "head", "0"], "").await.unwrap();
    assert!(g_out.stdout.contains("名册第 0 条的累积哈希："), "{}", g_out.stdout);
    assert!(g_out.stdout.contains("这条命令只读") && g_out.stdout.contains("已经不低于第 0 条"), "{}", g_out.stdout);
    let past = (head_n + 1).to_string();
    let err = run_cli(&["pamesh", "--dir", &dev1_s, "--token-file", &tok_s, "roster", "head", &past], "").await.unwrap_err();
    assert!(matches!(err, PameshError::InvalidArg(_)), "{err}");
    for out in [&hd_out, &g_out] {
        assert!(!out.stdout.contains(TEST_TOKEN) && !out.stderr.contains(TEST_TOKEN), "令牌出现在 roster head 的输出里");
    }
    assert_secret_never_leaked(&rk1, &[], &[&hd_out.stdout, &hd_out.stderr, &g_out.stdout, &g_out.stderr]);

    // 6. PAR2 M1 hubs add / set-addr（含 home 更新保留验证与 cli-meta 刷新）/ set-home / list / remove
    let pin_hex = "a".repeat(64);
    run_cli(
        &[
            "pamesh",
            "--dir",
            &dev1_s,
            "--token-file",
            &tok_s,
            "--yes",
            "--json",
            "hubs",
            "add",
            "--hub-id",
            "hub-corp",
            "--addr",
            "wss://corp.example.com/hub",
            "--zone",
            "corp",
            "--pin",
            &pin_hex,
        ],
        &format!("{rk1}\n"),
    )
    .await
    .unwrap();

    run_cli(
        &[
            "pamesh",
            "--dir",
            &dev1_s,
            "--hub",
            &ws_url,
            "--token-file",
            &tok_s,
            "--yes",
            "--json",
            "hubs",
            "set-addr",
            "--hub-id",
            "home",
            "--addr",
            "wss://edge.example.com/hub",
            "--zone",
            "public",
        ],
        &format!("{rk1}\n"),
    )
    .await
    .unwrap();

    // 验证 set-addr 更新 home 后已刷新本地 cli-meta.json 的 hub_urls，测试结束后恢复回真实 ws_url 以便后续操作
    let meta_after_set = pamesh::mgmt::meta::load_meta(&dev1).unwrap().unwrap();
    assert_eq!(meta_after_set.hub_urls, vec!["wss://edge.example.com/hub"]);

    run_cli(
        &[
            "pamesh",
            "--dir",
            &dev1_s,
            "--hub",
            &ws_url,
            "--token-file",
            &tok_s,
            "--yes",
            "--json",
            "hubs",
            "set-addr",
            "--hub-id",
            "hub-corp",
            "--addr",
            "wss://corp-v2.example.com/hub",
            "--zone",
            "home",
            "--clear-pins",
        ],
        &format!("{rk1}\n"),
    )
    .await
    .unwrap();

    let sh_out = run_cli(
        &[
            "pamesh",
            "--dir",
            &dev1_s,
            "--hub",
            &ws_url,
            "--token-file",
            &tok_s,
            "--yes",
            "--json",
            "hubs",
            "set-home",
            "--node",
            "work-node",
            "--hub-id",
            "hub-corp",
        ],
        "",
    )
    .await
    .unwrap();
    let sh_json: Value = serde_json::from_str(&sh_out.stdout).unwrap();
    assert_eq!(sh_json["generation"], 1);
    assert_eq!(sh_json["hub_id"], "hub-corp");

    let hl_out =
        run_cli(&["pamesh", "--dir", &dev1_s, "--hub", &ws_url, "--token-file", &tok_s, "--json", "hubs", "list"], "").await.unwrap();
    let hl: Value = serde_json::from_str(&hl_out.stdout).unwrap();
    let hubs_arr = hl["hubs"].as_array().unwrap();
    assert_eq!(hubs_arr.len(), 2);
    assert_eq!(hubs_arr[0]["hub_id"], "home");
    assert_eq!(hubs_arr[0]["addrs"][0], "wss://edge.example.com/hub");
    assert_eq!(hubs_arr[1]["hub_id"], "hub-corp");
    assert_eq!(hubs_arr[1]["zone"], "home");
    assert!(hubs_arr[1]["pins"].as_array().unwrap().is_empty());

    // 禁止删除创世 home Hub
    let rm_home = run_cli(
        &["pamesh", "--dir", &dev1_s, "--hub", &ws_url, "--token-file", &tok_s, "--yes", "hubs", "remove", "--hub-id", "home"],
        &format!("{rk1}\n"),
    )
    .await;
    assert!(rm_home.is_err(), "禁止移除名册 home Hub");

    run_cli(
        &["pamesh", "--dir", &dev1_s, "--hub", &ws_url, "--token-file", &tok_s, "--yes", "hubs", "remove", "--hub-id", "hub-corp"],
        &format!("{rk1}\n"),
    )
    .await
    .unwrap();

    // 将 home 设回真实本地 ws_url，校验 cli-meta.json 随之更新，名册仍写入 wss://home.invalid/hub
    run_cli(
        &[
            "pamesh",
            "--dir",
            &dev1_s,
            "--hub",
            &ws_url,
            "--token-file",
            &tok_s,
            "--yes",
            "--json",
            "hubs",
            "set-addr",
            "--hub-id",
            "home",
            "--addr",
            &ws_url,
        ],
        &format!("{rk1}\n"),
    )
    .await
    .unwrap();

    // 7. roster revoke（device 吊销 node）+ recover revoke --cascade（恢复密钥吊销失守 device）
    let rev_node = run_cli(&["pamesh", "--dir", &dev1_s, "--token-file", &tok_s, "--yes", "--json", "roster", "revoke", "work-node"], "")
        .await
        .unwrap();
    assert_eq!(serde_json::from_str::<Value>(&rev_node.stdout).unwrap()["revoked"][0]["cid"], "work-node");

    let rev_dev2 = run_cli(
        &["pamesh", "--dir", &dev1_s, "--token-file", &tok_s, "--yes", "--json", "recover", "revoke", "laptop-dev", "--cascade"],
        &format!("{rk1}\n"),
    )
    .await
    .unwrap();
    assert_eq!(serde_json::from_str::<Value>(&rev_dev2.stdout).unwrap()["revoked"][0]["cid"], "laptop-dev");

    // 8. recover rotate（新钥只出 secret_out、旧钥作废）+ recover bootstrap（用新钥自举新 device）
    let rot_out = run_cli(&["pamesh", "--dir", &dev1_s, "--token-file", &tok_s, "--json", "recover", "rotate"], &format!("{rk1}\nyes\n"))
        .await
        .unwrap();
    let rk2 = extract_token_prefix(&rot_out.secret_out, "PAK1-");
    assert_ne!(rk1, rk2);
    assert_secret_never_leaked(&rk2, &[&dev1, &dev2, &node1], &[&rot_out.stdout, &rot_out.stderr]);

    let old_key_try = run_cli(
        &[
            "pamesh",
            "--dir",
            &dev1_s,
            "--token-file",
            &tok_s,
            "--yes",
            "hubs",
            "add",
            "--hub-id",
            "hub-stale",
            "--addr",
            "wss://stale.example.com/hub",
        ],
        &format!("{rk1}\n"),
    )
    .await;
    assert!(old_key_try.is_err(), "轮换后旧组/恢复密钥必须被拒绝");

    let boot_out = run_cli(
        &[
            "pamesh",
            "--dir",
            &dev3_s,
            "--hub",
            &ws_url,
            "--token-file",
            &tok_s,
            "--net-id",
            &net_id,
            "--yes",
            "--json",
            "--timeout",
            "30s",
            "recover",
            "bootstrap",
            "--cid",
            "rescue-dev",
        ],
        &format!("{rk2}\n"),
    )
    .await
    .unwrap();
    assert_eq!(serde_json::from_str::<Value>(&boot_out.stdout).unwrap()["cid"], "rescue-dev");
    assert_dir_0700_files_0600(&dev3);

    // 9. PAR2 M2 upgrade 门控 + person add / assign / list / revoke
    let gated_person =
        run_cli(&["pamesh", "--dir", &dev1_s, "--token-file", &tok_s, "--yes", "person", "add", "--pid", "bob"], &format!("{rk2}\nyes\n"))
            .await;
    assert!(gated_person.is_err(), "未声明 upgrade M2 前必须拒绝 person add");

    let upg_before = run_cli(&["pamesh", "--dir", &dev1_s, "--token-file", &tok_s, "--json", "upgrade", "show"], "").await.unwrap();
    assert_eq!(serde_json::from_str::<Value>(&upg_before.stdout).unwrap()["m2_enabled"], false);

    let upg_decl = run_cli(
        &["pamesh", "--dir", &dev1_s, "--token-file", &tok_s, "--yes", "--json", "upgrade", "declare", "--m2"],
        &format!("{rk2}\n"),
    )
    .await
    .unwrap();
    assert_eq!(serde_json::from_str::<Value>(&upg_decl.stdout).unwrap()["ops"], serde_json::json!([16, 17, 18, 19]));

    let upg_after = run_cli(&["pamesh", "--dir", &dev1_s, "--token-file", &tok_s, "--json", "upgrade", "show"], "").await.unwrap();
    assert_eq!(serde_json::from_str::<Value>(&upg_after.stdout).unwrap()["m2_enabled"], true);

    let padd_out =
        run_cli(&["pamesh", "--dir", &dev1_s, "--token-file", &tok_s, "--json", "person", "add", "--pid", "bob"], &format!("{rk2}\nyes\n"))
            .await
            .unwrap();
    let bob_key = extract_token_prefix(&padd_out.secret_out, "PAK1-");
    assert_secret_never_leaked(&bob_key, &[&dev1, &dev3], &[&padd_out.stdout, &padd_out.stderr]);

    let bob_node_dir = tmp.path().join("bob-node");
    pa_e2e::create_member(&bob_node_dir, "bob-node").unwrap();
    let bob_node_s = bob_node_dir.to_string_lossy().into_owned();
    let assign_out = run_cli(
        &[
            "pamesh",
            "--dir",
            &dev1_s,
            "--token-file",
            &tok_s,
            "--yes",
            "--json",
            "person",
            "assign",
            "--pid",
            "bob",
            "--as",
            "node",
            "--member-dir",
            &bob_node_s,
        ],
        &format!("{bob_key}\n"),
    )
    .await
    .unwrap();
    let assign_json: Value = serde_json::from_str(&assign_out.stdout).unwrap();
    assert_eq!(assign_json["pid"], "bob");
    assert_eq!(assign_json["cid"], "bob-node");

    let plist_out = run_cli(&["pamesh", "--dir", &dev1_s, "--token-file", &tok_s, "--json", "person", "list"], "").await.unwrap();
    let plist: Value = serde_json::from_str(&plist_out.stdout).unwrap();
    assert_eq!(plist["m2_enabled"], true);
    let bob_rec = plist["persons"].as_array().unwrap().iter().find(|p| p["pid"] == "bob").unwrap();
    assert_eq!(bob_rec["members"][0]["cid"], "bob-node");

    run_cli(
        &["pamesh", "--dir", &dev1_s, "--token-file", &tok_s, "--yes", "--json", "person", "revoke", "--pid", "bob"],
        &format!("{rk2}\n"),
    )
    .await
    .unwrap();
    let final_show = run_cli(&["pamesh", "--dir", &dev1_s, "--token-file", &tok_s, "--json", "roster", "show"], "").await.unwrap();
    let final_snap: Value = serde_json::from_str(&final_show.stdout).unwrap();
    let bob_node_entry = final_snap["members"].as_array().unwrap().iter().find(|m| m["cid"] == "bob-node").unwrap();
    assert_eq!(bob_node_entry["active"], false);
    assert_eq!(bob_node_entry["person"], "bob");

    hub.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn par1_compat_init_and_roster_show() {
    let tmp = TempDir::new().unwrap();
    let (hub, ws_url, tok_path) = start_hub(tmp.path()).await;
    let tok_s = tok_path.to_string_lossy().into_owned();
    let p1 = tmp.path().join("par1-dev");
    let p1_s = p1.to_string_lossy().into_owned();

    let init_out = run_cli(
        &["pamesh", "--dir", &p1_s, "--hub", &ws_url, "--token-file", &tok_s, "--json", "init", "--par1", "--cid", "legacy-mac"],
        "yes\n",
    )
    .await
    .unwrap();
    let init_json: Value = serde_json::from_str(&init_out.stdout).unwrap();
    assert_eq!(init_json["format"], "PAR1");
    assert_eq!(init_json["roster_conv"], "sys/roster");

    let show_out = run_cli(&["pamesh", "--dir", &p1_s, "--token-file", &tok_s, "--json", "roster", "show"], "").await.unwrap();
    let snap: Value = serde_json::from_str(&show_out.stdout).unwrap();
    assert_eq!(snap["format"], "PAR1");
    assert_eq!(snap["roster_state"], "CaughtUp");
    assert_eq!(snap["members"][0]["cid"], "legacy-mac");

    hub.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn par2_m2_active_pair_join_person_assign_code_accept_and_bootstrap() {
    let tmp = TempDir::new().unwrap();
    let (hub, ws_url, tok_path) = start_hub(tmp.path()).await;
    let tok_s = tok_path.to_string_lossy().into_owned();

    let dev1 = tmp.path().join("m2-dev1");
    let dev1_s = dev1.to_string_lossy().into_owned();

    let init_out = run_cli(
        &[
            "pamesh",
            "--dir",
            &dev1_s,
            "--hub",
            &ws_url,
            "--token-file",
            &tok_s,
            "--json",
            "init",
            "--cid",
            "owner-dev",
            "--hub-id",
            "hub-main",
        ],
        "yes\n",
    )
    .await
    .unwrap();
    let owner_rk = extract_token_prefix(&init_out.secret_out, "PAK1-");
    let net_id = serde_json::from_str::<Value>(&init_out.stdout).unwrap()["net_id"].as_str().unwrap().to_owned();

    run_cli(&["pamesh", "--dir", &dev1_s, "--token-file", &tok_s, "--yes", "upgrade", "declare", "--op", "16"], &format!("{owner_rk}\n"))
        .await
        .unwrap();
    let upg_partial = run_cli(&["pamesh", "--dir", &dev1_s, "--token-file", &tok_s, "--json", "upgrade", "show"], "").await.unwrap();
    let pl_partial = run_cli(&["pamesh", "--dir", &dev1_s, "--token-file", &tok_s, "--json", "person", "list"], "").await.unwrap();
    assert_eq!(serde_json::from_str::<Value>(&upg_partial.stdout).unwrap()["m2_enabled"], false);
    assert_eq!(serde_json::from_str::<Value>(&pl_partial.stdout).unwrap()["m2_enabled"], false);

    run_cli(&["pamesh", "--dir", &dev1_s, "--token-file", &tok_s, "--yes", "upgrade", "declare", "--m2"], &format!("{owner_rk}\n"))
        .await
        .unwrap();
    let padd_out = run_cli(
        &["pamesh", "--dir", &dev1_s, "--token-file", &tok_s, "--json", "person", "add", "--pid", "bob"],
        &format!("{owner_rk}\nyes\n"),
    )
    .await
    .unwrap();
    let bob_key = extract_token_prefix(&padd_out.secret_out, "PAK1-");

    let grot_out = run_cli(
        &["pamesh", "--dir", &dev1_s, "--token-file", &tok_s, "--json", "recover", "rotate", "--group-only"],
        &format!("{owner_rk}\nyes\n"),
    )
    .await
    .unwrap();
    let grot_json: Value = serde_json::from_str(&grot_out.stdout).unwrap();
    assert_eq!(grot_json["old_key_still_active_as_person"], true);
    let new_group_rk = extract_token_prefix(&grot_out.secret_out, "PAK1-");

    let mut bad_rot_stdin = Cursor::new(format!("{new_group_rk}\nyes\n").into_bytes());
    let mut bad_rot_stdout = Vec::new();
    let mut bad_rot_stderr = Vec::new();
    let mut bad_rot_secret = Vec::new();
    {
        let mut io = CliIo {
            stdin: &mut bad_rot_stdin,
            stdout: &mut bad_rot_stdout,
            stderr: &mut bad_rot_stderr,
            secret_out: &mut bad_rot_secret,
            stdin_is_tty: false,
            stdout_is_tty: false,
        };
        let err = run_args(["pamesh", "--dir", &dev1_s, "--token-file", &tok_s, "recover", "rotate"], &mut io).await;
        assert!(err.is_err(), "组/人密钥分离后不带 --group-only/--person-only 必须拒绝");
    }
    assert!(bad_rot_secret.is_empty(), "预检失败前严禁提前生成或输出新恢复密钥");

    let bob_join_dir = tmp.path().join("bob-code-node");
    let (tx, rx) = oneshot::channel::<String>();
    let ws_j = ws_url.clone();
    let tok_j = tok_path.clone();
    let nid_j = net_id.clone();
    let bdir_j = bob_join_dir.clone();
    let join_task = tokio::spawn(async move {
        let mut stdin = Cursor::new(Vec::<u8>::new());
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut secret_out = PairCodeWatcher { buf: Vec::new(), tx: Some(tx) };
        let mut io = CliIo {
            stdin: &mut stdin,
            stdout: &mut stdout,
            stderr: &mut stderr,
            secret_out: &mut secret_out,
            stdin_is_tty: false,
            stdout_is_tty: false,
        };
        let dir_s = bdir_j.to_string_lossy().into_owned();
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
                "bob-code-node",
                "--kind",
                "node",
                "--settle",
                "150ms",
            ],
            &mut io,
        )
        .await
        .unwrap();
        let stdout_s = String::from_utf8(stdout).unwrap();
        assert!(!stdout_s.contains("PA1-"), "配对码不得落入 stdout: {stdout_s}");
        stdout_s
    });

    let bob_pair_code = tokio::time::timeout(Duration::from_secs(10), rx).await.unwrap().unwrap();
    let assign_code_out = run_cli(
        &[
            "pamesh",
            "--dir",
            &dev1_s,
            "--token-file",
            &tok_s,
            "--yes",
            "--json",
            "--timeout",
            "30s",
            "person",
            "assign",
            "--pid",
            "bob",
            "--as",
            "node",
        ],
        &format!("{bob_key}\n{bob_pair_code}\n"),
    )
    .await
    .unwrap();
    let assign_code_json: Value = serde_json::from_str(&assign_code_out.stdout).unwrap();
    assert_eq!(assign_code_json["pid"], "bob");
    assert_eq!(assign_code_json["cid"], "bob-code-node");

    let bob_join_stdout = tokio::time::timeout(Duration::from_secs(15), join_task).await.unwrap().unwrap();
    assert!(bob_join_stdout.contains("配对完成"), "{bob_join_stdout}");
    assert!(bob_join_dir.join("roster_high.json").is_file(), "配对落盘必须先写入 roster_high.json");
    assert_dir_0700_files_0600(&bob_join_dir);

    let owner_m2_node = tmp.path().join("owner-m2-node");
    run_concurrent_pair(&ws_url, &tok_path, &net_id, &dev1, &owner_m2_node, "owner-m2-node", "node", "node", None).await;

    let bob_boot_dir = tmp.path().join("bob-boot-dev");
    let bob_boot_s = bob_boot_dir.to_string_lossy().into_owned();
    let boot_out = run_cli(
        &[
            "pamesh",
            "--dir",
            &bob_boot_s,
            "--hub",
            &ws_url,
            "--token-file",
            &tok_s,
            "--net-id",
            &net_id,
            "--yes",
            "--json",
            "--timeout",
            "30s",
            "recover",
            "bootstrap",
            "--cid",
            "bob-rescue-dev",
        ],
        &format!("{bob_key}\n"),
    )
    .await
    .unwrap();
    assert_eq!(serde_json::from_str::<Value>(&boot_out.stdout).unwrap()["cid"], "bob-rescue-dev");
    assert!(bob_boot_dir.join("roster_high.json").is_file(), "bootstrap 必须写入 roster_high.json");

    let snap_out = run_cli(&["pamesh", "--dir", &bob_boot_s, "--token-file", &tok_s, "--json", "roster", "show"], "").await.unwrap();
    let snap: Value = serde_json::from_str(&snap_out.stdout).unwrap();
    let bob_dev_rec = snap["members"].as_array().unwrap().iter().find(|m| m["cid"] == "bob-rescue-dev").unwrap();
    assert_eq!(bob_dev_rec["person"], "bob");
    assert_eq!(bob_dev_rec["kind"], "device");

    hub.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offline_init_rollback_guard_cross_net_and_dedup() {
    let tmp = TempDir::new().unwrap();

    // 验证 @IP 剥离与多路径 URL 保序去重（使用文档示例域名）
    let dedup = pamesh::mgmt::meta::normalize_par2_declared_addrs(
        &[
            "wss://edge.example.com/hub@198.51.100.1".into(),
            "cf2=wss://edge.example.com/hub@198.51.100.2".into(),
            "wss://v6.example.com:8443/hub".into(),
        ],
        "home",
    )
    .unwrap();
    assert_eq!(dedup, vec!["wss://edge.example.com/hub", "wss://v6.example.com:8443/hub"]);
    assert!(pamesh::mgmt::meta::normalize_par2_declared_addr("wss://user@edge.example.com/hub", "home").is_err());

    // 离线 init 不连任何 Hub，需显式传入 --hub（不再存在硬编码公网默认路径）
    let off_dir = tmp.path().join("offline-dev");
    let off_s = off_dir.to_string_lossy().into_owned();
    let off_init = run_cli(
        &[
            "pamesh",
            "--dir",
            &off_s,
            "--hub",
            "wss://edge.example.com/hub@198.51.100.1",
            "--hub",
            "wss://edge.example.com/hub@198.51.100.2",
            "--hub",
            "wss://v6.example.com:8443/hub",
            "--json",
            "init",
            "--cid",
            "off-mac",
            "--offline",
        ],
        "yes\n",
    )
    .await
    .unwrap();
    let off_rk = extract_token_prefix(&off_init.secret_out, "PAK1-");
    assert!(off_dir.join("genesis.bin").is_file(), "--offline 必须保存公开 genesis.bin");
    assert!(off_dir.join("roster_high.json").is_file(), "init 必须同步写入初始 roster_high.json");
    assert_dir_0700_files_0600(&off_dir);

    let hub1_dir = tmp.path().join("hub1");
    fs::create_dir_all(&hub1_dir).unwrap();
    let (hub1, ws1, tok1) = start_hub(&hub1_dir).await;
    let tok1_s = tok1.to_string_lossy().into_owned();

    let show1 =
        run_cli(&["pamesh", "--dir", &off_s, "--hub", &ws1, "--token-file", &tok1_s, "--json", "roster", "show"], "").await.unwrap();
    let snap1: Value = serde_json::from_str(&show1.stdout).unwrap();
    assert_eq!(snap1["roster_state"], "CaughtUp");
    assert_eq!(snap1["hubs"][0]["addrs"].as_array().unwrap().len(), 2, "候选路径在 HubRecord 中应去重为 2 条");
    assert!(!off_dir.join("genesis.bin").exists(), "创世确认上链后应清理 genesis.bin");

    run_cli(
        &["pamesh", "--dir", &off_s, "--hub", &ws1, "--token-file", &tok1_s, "--yes", "upgrade", "declare", "--m2"],
        &format!("{off_rk}\n"),
    )
    .await
    .unwrap();
    let alice_out = run_cli(
        &["pamesh", "--dir", &off_s, "--hub", &ws1, "--token-file", &tok1_s, "--json", "person", "add", "--pid", "alice"],
        &format!("{off_rk}\nyes\n"),
    )
    .await
    .unwrap();
    let alice_key = extract_token_prefix(&alice_out.secret_out, "PAK1-");

    let foreign_dir = tmp.path().join("foreign-net-dev");
    let foreign_s = foreign_dir.to_string_lossy().into_owned();
    run_cli(
        &["pamesh", "--dir", &foreign_s, "--hub", "wss://foreign.example.com/hub", "--json", "init", "--cid", "foreign-dev", "--offline"],
        "yes\n",
    )
    .await
    .unwrap();
    let orig_state = fs::read(foreign_dir.join("state.json")).unwrap();
    let orig_meta = fs::read(foreign_dir.join("cli-meta.json")).unwrap();

    let cross_assign = run_cli(
        &[
            "pamesh",
            "--dir",
            &off_s,
            "--hub",
            &ws1,
            "--token-file",
            &tok1_s,
            "--yes",
            "person",
            "assign",
            "--pid",
            "alice",
            "--member-dir",
            &foreign_s,
        ],
        &format!("{alice_key}\n"),
    )
    .await;
    assert!(cross_assign.is_err(), "必须拒绝已钉住异网创世的 --member-dir");
    assert_eq!(fs::read(foreign_dir.join("state.json")).unwrap(), orig_state, "不得篡改异网 state.json");
    assert_eq!(fs::read(foreign_dir.join("cli-meta.json")).unwrap(), orig_meta, "不得篡改异网 cli-meta.json");

    let clean_mdir = tmp.path().join("alice-clean-node");
    pa_e2e::create_member(&clean_mdir, "alice-clean-node").unwrap();
    let clean_mdir_s = clean_mdir.to_string_lossy().into_owned();
    run_cli(
        &[
            "pamesh",
            "--dir",
            &off_s,
            "--hub",
            &ws1,
            "--token-file",
            &tok1_s,
            "--yes",
            "person",
            "assign",
            "--pid",
            "alice",
            "--member-dir",
            &clean_mdir_s,
        ],
        &format!("{alice_key}\n"),
    )
    .await
    .unwrap();
    assert!(clean_mdir.join("roster_high.json").is_file(), "--member-dir 归属后必须落盘 roster_high.json");
    assert_dir_0700_files_0600(&clean_mdir);

    let hub2_dir = tmp.path().join("hub2");
    fs::create_dir_all(&hub2_dir).unwrap();
    let (hub2, ws2, tok2) = start_hub(&hub2_dir).await;
    let tok2_s = tok2.to_string_lossy().into_owned();

    let withheld_show =
        run_cli(&["pamesh", "--dir", &off_s, "--hub", &ws2, "--token-file", &tok2_s, "--timeout", "400ms", "roster", "show"], "").await;
    assert!(matches!(withheld_show, Err(PameshError::Timeout(_))), "Hub 回滚/扣留未追平时 roster show 必须报错: {withheld_show:?}");

    let status_behind = run_cli(
        &["pamesh", "--dir", &off_s, "--hub", &ws2, "--token-file", &tok2_s, "--timeout", "400ms", "--json", "roster", "status"],
        "",
    )
    .await
    .unwrap();
    assert_eq!(serde_json::from_str::<Value>(&status_behind.stdout).unwrap()["roster_state"], "Behind");

    hub1.stop().await.unwrap();
    hub2.stop().await.unwrap();
}

/// 验证 CLI `<state_dir>/device` 与 node `<state_dir>/node` 物理分目录、无 `--dir` 即可共存，
/// 以及 `pamesh init` 默认向非 JSON 输出提醒选择长期在线主机并备份 `hub.db`。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dual_identity_dirs_and_home_hub_warning() {
    let tmp = TempDir::new().unwrap();
    let (hub, ws_url, tok_path) = start_hub(tmp.path()).await;
    let state_root = tmp.path().join("state");
    let cfg_path = tmp.path().join("config.toml");

    let cfg_toml = format!(
        "[node]\nstate_dir = \"{}\"\nroles = [\"member\"]\n\n[[hub]]\nid = \"home\"\ntoken_file = \"{}\"\n\n[[hub.route]]\nname = \"local\"\nurl = \"{}\"\n",
        state_root.display(),
        tok_path.display(),
        ws_url
    );
    write_file_0600_atomic(&cfg_path, cfg_toml.as_bytes()).unwrap();
    let cfg_s = cfg_path.to_string_lossy().into_owned();

    // 不传 --dir，init 应落到 <state_dir>/device 并输出 home Hub 持久性警告
    let init_out = run_cli(&["pamesh", "--config", &cfg_s, "init", "--cid", "home-mac"], "yes\n").await.unwrap();
    assert!(init_out.stdout.contains("hub.db"), "init 输出应提醒定期备份 hub.db: {}", init_out.stdout);
    let device_dir = state_root.join("device");
    assert!(device_dir.join("identity.json").is_file(), "CLI device 身份应存于 <state_dir>/device");
    assert_dir_0700_files_0600(&device_dir);

    let ji_out = run_cli(&["pamesh", "--config", &cfg_s, "--json", "join-info"], "").await.unwrap();
    let net_id = serde_json::from_str::<Value>(&ji_out.stdout).unwrap()["net_id"].as_str().unwrap().to_owned();

    // 同一份 config 下，pair join --kind node 自动落到 <state_dir>/node，pair accept 自动读 <state_dir>/device
    let (tx, rx) = oneshot::channel::<String>();
    let cfg_j = cfg_s.clone();
    let nid_j = net_id.clone();
    let join_task = tokio::spawn(async move {
        let mut stdin = Cursor::new(Vec::<u8>::new());
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut secret_out = PairCodeWatcher { buf: Vec::new(), tx: Some(tx) };
        let mut io = CliIo {
            stdin: &mut stdin,
            stdout: &mut stdout,
            stderr: &mut stderr,
            secret_out: &mut secret_out,
            stdin_is_tty: false,
            stdout_is_tty: false,
        };
        run_args(
            [
                "pamesh",
                "--config",
                &cfg_j,
                "--net-id",
                &nid_j,
                "--timeout",
                "30s",
                "pair",
                "join",
                "--cid",
                "local-daemon",
                "--kind",
                "node",
                "--settle",
                "150ms",
            ],
            &mut io,
        )
        .await
        .unwrap();
        let stdout_s = String::from_utf8(stdout).unwrap();
        assert!(!stdout_s.contains("PA1-"), "配对码不得落入 stdout: {stdout_s}");
        stdout_s
    });

    let code = tokio::time::timeout(Duration::from_secs(10), rx).await.unwrap().unwrap();
    let acc =
        run_cli(&["pamesh", "--config", &cfg_s, "--yes", "--json", "pair", "accept", "--as", "node"], &format!("{code}\n")).await.unwrap();
    assert_eq!(serde_json::from_str::<Value>(&acc.stdout).unwrap()["cid"], "local-daemon");

    let jout = tokio::time::timeout(Duration::from_secs(15), join_task).await.unwrap().unwrap();
    assert!(jout.contains("配对完成"), "{jout}");
    let node_dir = state_root.join("node");
    assert!(node_dir.join("identity.json").is_file(), "node 身份应独立存于 <state_dir>/node");
    assert_dir_0700_files_0600(&node_dir);

    hub.stop().await.unwrap();
}

/// 验证无域名自签 TLS 证书 + SPKI SHA-256 证书钉端到端 `init` 与 `pair`。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn self_signed_tls_pin_init_and_pair() {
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

    let tok_path = tmp.path().join("hub-token");
    write_file_0600_atomic(&tok_path, format!("{TEST_TOKEN}\n").as_bytes()).unwrap();
    let mut opts = pa_hub::embed::Options::new(TEST_TOKEN, tmp.path().join("hub.db"), tmp.path().join("events.jsonl"));
    opts.direct_listen = "127.0.0.1:0".into();
    opts.tls_cert_file = Some(cert_path);
    opts.tls_key_file = Some(key_path);
    opts.shutdown_close = Duration::from_millis(200);
    opts.conn_exit = Duration::from_millis(200);
    opts.shutdown_linger = Duration::from_millis(200);

    let hub = pa_hub::embed::start(opts).await.unwrap();
    let direct_addr = hub.direct_addr().expect("direct TLS listener bound");
    let wss_url = format!("wss://{direct_addr}/hub");
    let pin = cert_res.spki_sha256_hex;

    let dev1 = tmp.path().join("tls-dev1");
    let dev2 = tmp.path().join("tls-dev2");
    let dev1_s = dev1.to_string_lossy().into_owned();
    let tok_s = tok_path.to_string_lossy().into_owned();

    let init_out = run_cli(
        &[
            "pamesh",
            "--dir",
            &dev1_s,
            "--hub",
            &wss_url,
            "--token-file",
            &tok_s,
            "--spki-pin",
            &pin,
            "--json",
            "init",
            "--cid",
            "tls-owner",
        ],
        "yes\n",
    )
    .await
    .unwrap();
    let net_id = serde_json::from_str::<Value>(&init_out.stdout).unwrap()["net_id"].as_str().unwrap().to_owned();

    // 错配 SPKI 证书钉必须 fail-closed 拒绝连接
    let wrong_pin = "f".repeat(64);
    let bad_status =
        run_cli(&["pamesh", "--dir", &dev1_s, "--token-file", &tok_s, "--spki-pin", &wrong_pin, "--timeout", "3s", "roster", "status"], "")
            .await;
    assert!(bad_status.is_err(), "错配 SPKI 证书钉必须拒绝建立 TLS 连接");

    // 正确证书钉并发配对通过（accept 方自动从 init 写入的 cli-meta.json 读取 hub_pins）
    run_concurrent_pair(&wss_url, &tok_path, &net_id, &dev1, &dev2, "tls-node", "node", "node", Some(&pin)).await;

    hub.stop().await.unwrap();
}

/// 回归测试：`init --json --recovery-key-out` 输出纯 JSON 且落盘 0600 密钥，
/// `hubs add --recovery-key-file` 无需 stdin，且 `join-info` 在无令牌时退回展示本地已缓存名册。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn json_init_recovery_key_files_and_local_cached_join_info() {
    let tmp = TempDir::new().unwrap();
    let (hub, ws_url, tok_path) = start_hub(tmp.path()).await;
    let tok_s = tok_path.to_string_lossy().into_owned();
    let dev_dir = tmp.path().join("dev");
    let dev_s = dev_dir.to_string_lossy().into_owned();
    let rk_file = tmp.path().join("group.key");
    let rk_s = rk_file.to_string_lossy().into_owned();

    // 1. --json init --recovery-key-out：stdout 严格为纯 JSON，secret_out 不含密钥且不读 stdin
    let init_out = run_cli(
        &[
            "pamesh",
            "--dir",
            &dev_s,
            "--hub",
            &ws_url,
            "--token-file",
            &tok_s,
            "--json",
            "init",
            "--cid",
            "json-dev",
            "--recovery-key-out",
            &rk_s,
        ],
        "",
    )
    .await
    .unwrap();
    assert!(init_out.secret_out.trim().is_empty(), "指定 --recovery-key-out 后不得再向 secret_out 吐密钥");
    let init_json: Value = serde_json::from_str(&init_out.stdout).expect("init --json stdout 必须严格为合法 JSON");
    assert_eq!(init_json["ok"], true);
    let mode = fs::symlink_metadata(&rk_file).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "recovery-key-out 文件权限必须为 0600");

    // 2. 不得覆盖已存在的密钥文件
    let dev_dup = tmp.path().join("dev-dup");
    let dev_dup_s = dev_dup.to_string_lossy().into_owned();
    let dup_err = run_cli(
        &[
            "pamesh",
            "--dir",
            &dev_dup_s,
            "--hub",
            &ws_url,
            "--token-file",
            &tok_s,
            "--json",
            "init",
            "--cid",
            "dup-dev",
            "--recovery-key-out",
            &rk_s,
        ],
        "",
    )
    .await;
    assert!(dup_err.is_err(), "不得覆盖已存在的 --recovery-key-out 文件");

    // 3. hubs add 通过 --recovery-key-file 签名（无需 stdin）
    let add_out = run_cli(
        &[
            "pamesh",
            "--dir",
            &dev_s,
            "--token-file",
            &tok_s,
            "--recovery-key-file",
            &rk_s,
            "--yes",
            "--json",
            "hubs",
            "add",
            "--hub-id",
            "edge-jp",
            "--addr",
            "wss://edge.example.com/hub",
        ],
        "",
    )
    .await
    .unwrap();
    let add_json: Value = serde_json::from_str(&add_out.stdout).unwrap();
    assert_eq!(add_json["action"], "hub_added");

    // 4. join-info 不传 --token-file 时优雅退回本地持久化元数据与高水位摘要
    let ji_cached = run_cli(&["pamesh", "--dir", &dev_s, "--json", "join-info"], "").await.unwrap();
    assert!(ji_cached.stderr.contains("--token-file"), "无令牌退回本地时应在 stderr 提示 --token-file");
    let ji_json: Value = serde_json::from_str(&ji_cached.stdout).unwrap();
    assert_eq!(ji_json["roster_state"], "LocalCached");
    assert_eq!(ji_json["net_id"], init_json["net_id"]);
    assert!(ji_json["head"].as_str().is_some_and(|s| s.starts_with("1/")), "本地高水位应已反映 hubs add 推进后的 head=1");
    assert!(!ji_json["hubs"].as_array().unwrap().is_empty(), "本地 cached join-info 应包含 home Hub 元数据");

    // 5. 显式 --token-file 失效时 join-info 必须返回错误，不得静默降级为 LocalCached
    let bad_tok = run_cli(&["pamesh", "--dir", &dev_s, "--token-file", "/nonexistent/tok", "--json", "join-info"], "").await;
    assert!(bad_tok.is_err(), "显式传入不存在的 --token-file 时 join-info 必须报错");

    // 6. 传入 --token-file 时在线同步并返回新增普通 Hub edge-jp
    let ji_online = run_cli(&["pamesh", "--dir", &dev_s, "--token-file", &tok_s, "--json", "join-info"], "").await.unwrap();
    let ji_online_json: Value = serde_json::from_str(&ji_online.stdout).unwrap();
    assert_eq!(ji_online_json["roster_state"], "CaughtUp");
    assert!(ji_online_json["hubs"].as_array().unwrap().iter().any(|h| h["hub_id"] == "edge-jp"));

    hub.stop().await.unwrap();
}

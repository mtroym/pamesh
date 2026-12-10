//! 真实 `pamesh daemon` 进程在不设日志环境变量时（部署单元都不设，走守护进程的默认 info 级别）写出的日志。
//!
//! 打日志的同步函数在 `pamesh-runtime` 的单元测试里各自断言过，但那些测试盖不住三件事：Hub 事件泵有没有真的走到记上线日志
//! 的那一步、热追平泵起来时有没有记名册基线、守护进程装的日志过滤放不放行 `pamesh_runtime` 的 info。任何一处断了，
//! 守护进程日志里就少了对应的那条（过滤漏了是整片都没有），单元测试照样全过。所以这里起真实二进制，像 launchd 的
//! `StandardErrorPath` 那样把 stderr 接到日志文件，读文件断言。
//! 日志订阅器只在 `pamesh daemon` 命令入口安装，库里的 `run_daemon` 不装，在进程内调它看不到这条过滤链路。

#![cfg(feature = "hub")]
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::fs::{self, File};
use std::io::Cursor;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use pamesh::mgmt::fs_io::{CliIo, write_file_0600_atomic};
use pamesh::mgmt::run_args;
use serde_json::Value;
use tempfile::TempDir;

const TEST_TOKEN: &str = "pamesh-daemon-log-token-0123456789";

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

/// 读日志并先确认里面没有 Hub 令牌。后面的断言会把日志原文带进失败信息，令牌检查必须排在它们前面，
/// 失败信息本身也不带日志，免得检查失败时反而把令牌打出来。
fn read_log_without_token(path: &Path) -> String {
    let log = fs::read_to_string(path).unwrap();
    assert!(!log.contains(TEST_TOKEN), "守护进程日志里出现了 Hub 令牌");
    log
}

fn find_line<'a>(log: &'a str, target: &str, message: &str, field: &str) -> Option<&'a str> {
    let head = format!("{target}: {message} ");
    log.lines().find(|l| l.contains(" INFO ") && l.contains(&head) && l.split(' ').any(|w| w == field))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_info_log_has_hub_up_and_roster_baseline_without_token() {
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
    let init_out =
        run_cli(&["pamesh", "--dir", &dev_s, "--hub", &ws_url, "--token-file", &tok_s, "--json", "init", "--cid", "admin-dev"], "yes\n")
            .await;
    let net_id = serde_json::from_str::<Value>(&init_out).unwrap()["net_id"].as_str().unwrap().to_owned();

    let state = tmp.path().join("state");
    let cfg_path = tmp.path().join("pamesh.toml");
    let cfg_toml = format!(
        "[node]\nstate_dir = \"{}\"\nidentity_dir = \"{}\"\nroles = [\"member\"]\n\n[[hub]]\nid = \"home\"\ntoken_file = \"{}\"\n\n[[hub.route]]\nname = \"local\"\nurl = \"{}\"\n\n[link]\nstun = [\"none\"]\n\n[api]\nsocket = \"{}\"\n",
        state.display(),
        dev_dir.display(),
        tok_path.display(),
        ws_url,
        state.join("api.sock").display()
    );
    write_file_0600_atomic(&cfg_path, cfg_toml.as_bytes()).unwrap();

    // 部署单元不设 PAMESH_LOG，守护进程靠默认分支定成 info，这里照样不设，才能测到这条默认分支；
    // 同时去掉会改日志级别或改配置、身份、令牌来源的继承变量，结果不受跑测试的环境影响。
    let log_path = tmp.path().join("daemon.log");
    let mut daemon = tokio::process::Command::new(env!("CARGO_BIN_EXE_pamesh"))
        .arg("--config")
        .arg(&cfg_path)
        .arg("daemon")
        .env_remove("PAMESH_LOG")
        .env_remove("RUST_LOG")
        .env_remove("PAMESH_DIR")
        .env_remove("PAMESH_CONFIG")
        .env_remove("PAMESH_TOKEN_FILE")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(File::create(&log_path).unwrap()))
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    // 不拿 UDS 就绪当前提：要看的两条日志在挂载前后都可能出，等到两条都有、进程退出或到期为止，之后统一按日志内容断言，
    // 少了哪条报哪条，而不是卡在等待就绪上。
    let hub_target = "pamesh_runtime::hub_link";
    let roster_target = "pamesh_runtime::live_roster";
    let net_field = format!("net={net_id}");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let exited = loop {
        let log = read_log_without_token(&log_path);
        let both = find_line(&log, hub_target, "hub up", "hub=home").is_some()
            && find_line(&log, roster_target, "roster pump started", &net_field).is_some();
        if both || tokio::time::Instant::now() >= deadline {
            break None;
        }
        if let Some(status) = daemon.try_wait().unwrap() {
            break Some(status);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let _ = daemon.start_kill();
    let _ = daemon.wait().await;
    hub.stop().await.unwrap();

    let log = read_log_without_token(&log_path);
    assert!(exited.is_none(), "守护进程提前退出（{exited:?}），日志：\n{log}");

    // 上线日志只带 hub id 和路由名，不带路由 URL。
    let up = find_line(&log, hub_target, "hub up", "hub=home").unwrap_or_else(|| panic!("日志里没有 Hub 上线那条：\n{log}"));
    assert!(up.split(' ').any(|w| w == "path=local"), "上线日志没记路由名：{up}");
    assert!(!up.contains(&ws_url), "上线日志带了路由 URL：{up}");

    // 首屏同步在起泵之前做完，泵里看不到切换；一切正常时名册状态只能从这条基线看到。
    let base =
        find_line(&log, roster_target, "roster pump started", &net_field).unwrap_or_else(|| panic!("日志里没有名册泵基线那条：\n{log}"));
    assert!(base.contains(" state=") && base.contains(" mounted="), "名册泵基线没记状态和挂载：{base}");
}

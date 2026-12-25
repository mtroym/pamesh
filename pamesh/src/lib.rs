//! `pamesh` 单一二进制库根：守护进程、Hub 工作者、配置、自签证书、名册管理与网络诊断。
//!
//! # 契约边界
//! - 全 crate 禁用 `unsafe`（`#![forbid(unsafe_code)]`）与 `.into_inner()`；
//! - 严禁直接依赖 `pa-link`，所有成员会话与链路控制经 `pa-gate` / `pa-proto` / `pa-netenv`；
//! - `pamesh hub-worker ...` 在命令行解析前即透传给 `pa_hub::run_from_args`，保证子进程参数完整。

#![forbid(unsafe_code)]

pub mod api_client;
pub mod cert;
pub mod cli;
pub mod cli_mgmt;
pub mod config;
pub mod daemon;
pub mod error;
pub mod hub_worker;
pub mod log;
pub mod mgmt;
pub mod netcheck;
pub mod paths;

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use pa_proto::hub::DEFAULT_STUN_SERVERS_CSV;
use serde_json::json;
use tokio_util::sync::CancellationToken;

use crate::cert::{CertGenOpts, cert_pin_from_pem_file, generate_self_signed};
use crate::cli::{CertCmd, Cli, Cmd, ConfigCmd};
use crate::config::PameshConfig;
use crate::error::{PameshError, PameshResult};
use crate::mgmt::fs_io::CliIo;
use crate::netcheck::{NetcheckOpts, open_probe_out, render_summary, resolve_bind_if_arg, resolve_stun_list, run_netcheck};
use crate::paths::default_config_path;

/// 当前 `pamesh` 构建版本号（优先采用非空编译期 `PA_BUILD_VERSION`，否则回退 `CARGO_PKG_VERSION`）。
pub const VERSION: &str = pa_updater::build_version!();

/// 二进制主入口。
pub fn run_main() -> ExitCode {
    let raw_args: Vec<OsString> = std::env::args_os().collect();
    // 透传内部 hub-worker 子进程参数，避免与外层 pamesh 全局选项冲突。
    if raw_args.get(1).is_some_and(|a| a == "hub-worker") {
        return hub_worker::run_hub_worker_args(raw_args.into_iter().skip(2).collect());
    }

    let cli = Cli::parse_from(raw_args);
    match dispatch(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("pamesh: {e}");
            e.exit_code()
        }
    }
}

fn dispatch(cli: Cli) -> Result<ExitCode, PameshError> {
    let json_mode = cli.common.json;
    let common_cfg = cli.common.config.clone();
    match cli.cmd {
        Cmd::HubWorker { args } => Ok(hub_worker::run_hub_worker_args(args)),
        Cmd::Daemon => run_daemon_cmd(cli.common),
        Cmd::Status(args) => run_status_cli(args, common_cfg.as_deref(), json_mode, cli.common.verbose),
        Cmd::Ping(args) => run_ping_cli(args, &cli.common),
        Cmd::Cert { cmd } => run_cert(cmd, json_mode),
        Cmd::Config { cmd } => run_config(cmd, common_cfg, json_mode),
        Cmd::Netcheck(args) => run_netcheck_cmd(args, &cli.common),
        _ => run_mgmt_cli(cli),
    }
}

/// 守护进程最多开几条 tokio 工作线程（核少的机器按核数）。tokio 默认每核一条，每条的栈一直占着内存；
/// 实测（回环、明文、12 路并发）4 条的转发吞吐和 10 条一样，2 条会慢。
/// 要更多就设 `TOKIO_WORKER_THREADS`。
const MAX_WORKERS: usize = 4;

fn run_daemon_cmd(common: cli_mgmt::CommonOpts) -> Result<ExitCode, PameshError> {
    log::install_from_env(common.verbose, true);
    let cfg = common
        .load_optional_config()?
        .ok_or_else(|| PameshError::Config("未找到配置文件；请先执行 `pamesh config init` 或通过 `--config` 指定路径".into()))?;
    let mut rt = tokio::runtime::Builder::new_multi_thread();
    if std::env::var_os("TOKIO_WORKER_THREADS").is_none() {
        rt.worker_threads(std::thread::available_parallelism().map_or(MAX_WORKERS, |n| n.get().min(MAX_WORKERS)));
    }
    let rt = rt.enable_all().build().map_err(|e| PameshError::Daemon(format!("创建异步运行时失败：{e}")))?;
    rt.block_on(async move {
        let stop = CancellationToken::new();
        let stop_sig = stop.clone();
        tokio::spawn(async move {
            let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                Some(()) = async { match term.as_mut() { Some(s) => s.recv().await, None => std::future::pending().await } } => {}
            }
            stop_sig.cancel();
        });
        daemon::run_daemon(cfg, None, stop).await?;
        Ok(ExitCode::SUCCESS)
    })
}

fn run_status_cli(
    args: cli::StatusArgs,
    config_path: Option<&std::path::Path>,
    json_mode: bool,
    verbose: bool,
) -> Result<ExitCode, PameshError> {
    log::install_from_env(verbose, false);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| PameshError::Api(format!("创建异步运行时失败：{e}")))?;
    rt.block_on(api_client::run_status_cmd(args, config_path, json_mode))?;
    Ok(ExitCode::SUCCESS)
}

fn run_ping_cli(args: cli::PingArgs, common: &cli_mgmt::CommonOpts) -> Result<ExitCode, PameshError> {
    log::install_from_env(common.verbose, false);
    let ping_timeout = common.timeout_duration()?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| PameshError::Api(format!("创建异步运行时失败：{e}")))?;
    rt.block_on(api_client::run_ping_cmd(args, ping_timeout, common.config.as_deref(), common.json))?;
    Ok(ExitCode::SUCCESS)
}

/// 命令是否会隐式输出恢复密钥或一次性配对码（未显式指定受控导出文件）。
pub(crate) fn emits_secret_to_stream(cmd: &Cmd) -> bool {
    match cmd {
        Cmd::Init(a) => a.recovery_key_out.is_none(),
        Cmd::Recover { cmd: cli_mgmt::RecoverCmd::Rotate(a) } => a.recovery_key_out.is_none(),
        Cmd::Person { cmd: cli_mgmt::PersonCmd::Add(a) } => a.pub_hex.is_none() && a.recovery_key_out.is_none(),
        Cmd::Pair { cmd: cli_mgmt::PairCmd::Join(_) } | Cmd::Join(_) => true,
        _ => false,
    }
}

const SECRET_TTY_REQUIRED: &str = "没有可用的交互终端（/dev/tty）来安全显示恢复密钥或一次性配对码，已拒绝隐式秘密输出且未创建或更改身份；init / recover rotate / person add 请显式指定 --recovery-key-out <0600 文件路径>（不支持该选项的组合只能在交互终端运行），pair join 请在交互终端中运行";

/// 打开专用交互终端用于输出秘密。普通文本和 `--json` 模式共用；无可用终端时在创建或更改身份前拒绝。
fn open_secret_terminal() -> PameshResult<File> {
    let tty = OpenOptions::new().write(true).open("/dev/tty").map_err(|_| PameshError::InvalidArg(SECRET_TTY_REQUIRED.into()))?;
    if !tty.is_terminal() {
        return Err(PameshError::InvalidArg(SECRET_TTY_REQUIRED.into()));
    }
    Ok(tty)
}

fn run_mgmt_cli(cli: Cli) -> Result<ExitCode, PameshError> {
    log::install_from_env(cli.common.verbose, false);
    // 文本与 --json 都只把隐式秘密写专用交互终端，控制终端本身的录制仍能捕获秘密。
    let mut secret_writer: Box<dyn Write + Send> =
        if emits_secret_to_stream(&cli.cmd) { Box::new(open_secret_terminal()?) } else { Box::new(io::stdout()) };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| PameshError::Io { context: "启动 tokio 运行时".into(), source: e })?;

    let mut stdin_raw = io::stdin();
    let mut stdout_writer = io::stdout();
    let mut stderr_writer = io::stderr();
    let stdin_is_tty = stdin_raw.is_terminal();
    let stdout_is_tty = stdout_writer.is_terminal();
    if stdin_is_tty {
        mgmt::fs_io::install_tty_interrupt()?;
    }

    let mut cli_io = CliIo {
        stdin: &mut stdin_raw,
        stdout: &mut stdout_writer,
        stderr: &mut stderr_writer,
        secret_out: &mut *secret_writer,
        stdin_is_tty,
        stdout_is_tty,
    };

    rt.block_on(mgmt::run_with_io(cli, &mut cli_io))?;
    Ok(ExitCode::SUCCESS)
}

fn run_cert(cmd: CertCmd, json_mode: bool) -> Result<ExitCode, PameshError> {
    match cmd {
        CertCmd::Gen(a) => {
            let res = generate_self_signed(&CertGenOpts {
                out_cert: a.out_cert,
                out_key: a.out_key,
                sans: a.sans,
                days: a.days,
                force: a.force,
            })?;
            if json_mode {
                println!(
                    "{}",
                    json!({
                        "cert_path": res.cert_path,
                        "key_path": res.key_path,
                        "spki_sha256": res.spki_sha256_hex,
                        "sans": res.sans,
                        "days": res.days,
                    })
                );
            } else {
                println!("证书已写入：{}（0644）", res.cert_path.display());
                println!("私钥已写入：{}（0600）", res.key_path.display());
                println!("SPKI SHA-256：{}", res.spki_sha256_hex);
            }
            Ok(ExitCode::SUCCESS)
        }
        CertCmd::Pin(a) => {
            let pin = cert_pin_from_pem_file(&a.cert)?;
            if json_mode {
                println!("{}", json!({ "cert": a.cert, "spki_sha256": pin }));
            } else {
                println!("{pin}");
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn run_config(cmd: ConfigCmd, common_cfg: Option<PathBuf>, json_mode: bool) -> Result<ExitCode, PameshError> {
    match cmd {
        ConfigCmd::Init(a) => {
            let path = match a.out {
                Some(p) => p,
                None => default_config_path()?,
            };
            match fs::symlink_metadata(&path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(PameshError::Config(format!("拒绝写入符号链接：{}", path.display())));
                    }
                    if !a.force {
                        return Err(PameshError::Config(format!("配置文件已存在：{}（如需覆盖请加 --force）", path.display())));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(PameshError::io(format!("检查配置路径 {}", path.display()), e)),
            }
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                let _ = pa_fs_sec::ensure_dir_0700(parent)?;
            }
            let tpl = PameshConfig::starter_template();
            pa_fs_sec::atomic_write_0600(&path, tpl.as_bytes())?;
            if json_mode {
                println!("{}", json!({ "status": "created", "path": path }));
            } else {
                println!("已生成配置模板：{}", path.display());
            }
            Ok(ExitCode::SUCCESS)
        }
        ConfigCmd::Validate(a) => {
            let path = match a.path.or(common_cfg) {
                Some(p) => p,
                None => default_config_path()?,
            };
            let cfg = PameshConfig::load_file(&path)?;
            if json_mode {
                println!(
                    "{}",
                    json!({
                        "status": "valid",
                        "path": path,
                        "roles": cfg.node.roles,
                        "hubs": cfg.hub.len(),
                        "services": cfg.service.len(),
                    })
                );
            } else {
                println!("配置校验通过：{}", path.display());
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn run_netcheck_cmd(a: cli::NetcheckArgs, common: &cli_mgmt::CommonOpts) -> Result<ExitCode, PameshError> {
    log::install_from_env(common.verbose, false);
    let json_mode = common.json;
    let netcheck_timeout = common.timeout_duration_or(Duration::from_secs(2))?;
    let stun_csv = if a.stun.is_empty() { DEFAULT_STUN_SERVERS_CSV.to_owned() } else { a.stun.join(",") };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| PameshError::Netcheck(format!("创建异步运行时失败：{e}")))?;
    rt.block_on(async move {
        let servers = resolve_stun_list(&stun_csv).await?;
        let bind_if = resolve_bind_if_arg(a.bind_if.as_deref(), &a.corp_if_allowlist)?;
        let out = open_probe_out(a.out.as_ref())?;
        let mut opts = NetcheckOpts::new(servers, out);
        opts.rate = a.rate;
        opts.duration = a.duration;
        opts.timeout = netcheck_timeout;
        opts.size = a.size;
        opts.bind_if = bind_if;
        opts.corp_if_allowlist = a.corp_if_allowlist;
        opts.json_output = json_mode;

        let stop = CancellationToken::new();
        let stop_sig = stop.clone();
        tokio::spawn(async move {
            let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                Some(()) = async { match term.as_mut() { Some(s) => s.recv().await, None => std::future::pending().await } } => {}
            }
            stop_sig.cancel();
        });

        let res = run_netcheck(opts, stop).await?;
        if json_mode {
            println!("{}", res.summary);
        } else {
            print!("{}", render_summary(&res.summary));
        }
        Ok(if res.ok { ExitCode::SUCCESS } else { ExitCode::from(1) })
    })
}

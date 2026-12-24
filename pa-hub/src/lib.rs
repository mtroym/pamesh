//! # `pa-hub` L2 代码契约（pamesh Hub）
//!
//! 定位：Layer 2 无信任消息信箱、Link 信令/Relay 与可选 STUN/TURN 服务端；严禁直接依赖 `pa-link`/`pa-client`/`pa-gate`。
//!
//! ## 模块边界
//! - `cli`：命令行参数与启动强校验（`--listen`/`--admin-listen` 强制字面量回环，`--net` 当前限 ≤ 1，静态 TLS 与 ACME 互斥）。
//! - `ingress`：统一 tower 路由（`停机 → Origin → 令牌 → 参数 → 两级 PAR2 来源桶 → 成员认证 → 名额 → 升级`）与独立管理口 `/hub/stats`、`/hub/version`、`/hub/upgrade`。
//! - `app`：`App` 装配、流式 `/hub/stats`（`Held` 名额绑定）与有序停机状态机（`shutdown` / `finish`）。
//! - `server`：HTTP/1.1 连接循环、`write_stall`、直连 TLS（静态热重载 + ACME）与子服务启动。
//! - `upgrade`：可选 `auto-upgrade` 签名自升级（`pa-hub upgrade`、后台巡检与管理口按需升级）。
//! - `budget`：128 MiB cgroup 内存预算常数与集中编译期 `const _` 断言。
//! - `space` / `member` / `member::roster_http`：`Space` 隔离、PAR1 v1 + PAR2 v2 成员认证、32 槽 `mode=roster` 池、`POST/GET /hub/roster`。
//! - `mailbox` / `relay` / `ws` / `store` / `sock` / `linger`：信箱持久化（SQLite v3）、控制帧优写、`Kind::Web` 会话约束、Relay 500ms 踢人。
//! - `stun` / `turn` / `direct` / `auto-upgrade`：可选 feature（`default = ["direct-tls", "stun", "turn", "auto-upgrade"]`）。
//!
//! ## 硬不变量
//! - 零 `pa_proto::Up`（全部公网帧走 `pa_proto::bounded` 有界流式解码）；
//! - 安全/配额/状态锁严禁 `.into_inner()` 宽容（全部 fail-closed）；
//! - `turn/msg.rs` 零 `.to_canonical()`；`turn` 凭据上限 600s 且全部 4 方法直查 `member::Auth` 快照；
//! - 无 Hub-to-Hub 自动通道；对外稳定 API 仅 `pub mod embed`、`pub fn run_from_args` 与 `pub fn main`。

mod app;
mod budget;
mod cli;
#[cfg(feature = "direct-tls")]
mod direct;
pub mod embed;
mod events;
mod ingress;
mod linger;
mod link;
mod mailbox;
mod member;
#[cfg(test)]
mod memtest;
mod origin;
mod relay;
mod server;
mod sock;
mod space;
mod store;
#[cfg(any(feature = "stun", feature = "turn"))]
mod stun;
#[cfg(test)]
mod testutil;
#[cfg(feature = "turn")]
mod turn;
mod upgrade;
mod ws;

use std::process::ExitCode;

use clap::Parser;

const fn resolve_hub_version() -> &'static str {
    match option_env!("PA_BUILD_VERSION") {
        Some(v) => {
            if v.is_empty() {
                env!("CARGO_PKG_VERSION")
            } else {
                v
            }
        }
        None => env!("CARGO_PKG_VERSION"),
    }
}

/// 当前 `pa-hub` 构建版本号（优先采用非空编译期 `PA_BUILD_VERSION`，否则回退 `CARGO_PKG_VERSION`）。
pub(crate) const HUB_VERSION: &str = resolve_hub_version();

// 供 crate 内部子模块与测试沿用的稳定内部符号
#[cfg(all(test, feature = "turn"))]
pub(crate) use crate::cli::{Cli, Cmd};
pub(crate) use crate::ingress::{SourceGuard, Sources, http_error, query_get, source_key};
#[cfg(feature = "turn")]
pub(crate) use crate::sock::{SOCK_BUF, listen_on, tune};
#[cfg(test)]
pub(crate) use crate::{
    budget::LOCAL,
    ingress::{Ingress, relay_src},
    server::{linger_pools, run_http},
    sock::listen,
};

/// Hub 最多开几条 tokio 工作线程（核少的机器按核数）。tokio 默认每核一条，每条的栈一直占着内存；
/// 实测（回环、明文、12 路并发）4 条的转发吞吐和 10 条一样，2 条会慢。
/// 要更多就设 `TOKIO_WORKER_THREADS`。
const MAX_WORKERS: usize = 4;

/// 以指定命令行参数切片运行 `pa-hub`（供单一二进制 `pamesh` 的 `hub-worker` 入口复用；`args` 首项为程序名）。
pub fn run_from_args<I, T>(args: I) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let cli = match cli::Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(e) => {
            let _ = e.print();
            let code = e.exit_code();
            return if code == 0 { ExitCode::SUCCESS } else { ExitCode::from(u8::try_from(code).unwrap_or(2)) };
        }
    };
    sock::raise_nofile();
    let mut rt = tokio::runtime::Builder::new_multi_thread();
    if std::env::var_os("TOKIO_WORKER_THREADS").is_none() {
        rt.worker_threads(std::thread::available_parallelism().map_or(MAX_WORKERS, |n| n.get().min(MAX_WORKERS)));
    }
    let rt = match rt.enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("pa-hub: {e}");
            return ExitCode::FAILURE;
        }
    };
    let r = match cli.cmd {
        cli::Cmd::Serve(a) => server::run_to_exit(rt, server::serve(*a)),
        #[cfg(feature = "auto-upgrade")]
        cli::Cmd::Upgrade(a) => server::run_to_exit(rt, upgrade::run_cli(a)),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("pa-hub: {e}");
            ExitCode::FAILURE
        }
    }
}

/// 二进制 `pa-hub` 的入口（`main.rs` 只调它）。
pub fn main() -> ExitCode {
    run_from_args(std::env::args_os())
}

#[cfg(test)]
mod tests;

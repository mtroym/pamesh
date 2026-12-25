//! 同二进制双进程 Hub 工作者管理（成员父进程与 Hub 子进程隔离）。
//!
//! 当节点同时启用成员角色与 Hub 角色时，父进程保留成员私钥，另起受限环境（`env_clear`）
//! 的 `pamesh hub-worker serve ...` 子进程承接公网/回环信箱与中继；系统级部署也可拆为两个独立服务单元降权运行。

use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{ExitCode, Stdio};

use pa_proto::auth::is_hub_id;
use tokio::process::{Child, Command};

use crate::config::HubRoleConfig;
use crate::error::PameshError;
use crate::paths::{expand_tilde, paths_overlap};

const MAX_TOKEN_FILE_BYTES: u64 = 4096;
const MIN_TOKEN_LEN: usize = 16;

/// Hub 子进程运行配置（可执行文件路径必须在守护进程启动时解析一次固定，避免升级换掉二进制后 `/proc/self/exe` 失效）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmbeddedHubConfig {
    pub exe_path: PathBuf,
    pub hub_id: String,
    pub listen: SocketAddr,
    pub data_dir: PathBuf,
    pub token_file: PathBuf,
    pub direct_listen: Option<String>,
    pub tls_cert_file: Option<PathBuf>,
    pub tls_key_file: Option<PathBuf>,
    pub acme_host: Option<String>,
    pub acme_http: Option<String>,
    pub acme_cache: Option<PathBuf>,
    pub stun_listen: Option<String>,
    pub origins: Vec<String>,
    pub max_conns: Option<i64>,
}

impl EmbeddedHubConfig {
    /// 从已校验的 `[hub_role]` 配置与固定可执行文件路径构造 [`EmbeddedHubConfig`]。
    pub fn from_role_config(exe_path: PathBuf, data_dir: PathBuf, hr: &HubRoleConfig) -> Result<Self, PameshError> {
        let listen: SocketAddr = hr.listen.parse().map_err(|e| PameshError::HubWorker(format!("listen 地址 {:?} 无效：{e}", hr.listen)))?;
        let token_file = expand_tilde(&hr.token_file)?;
        let tls_cert_file = hr.tls_cert_file.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(expand_tilde).transpose()?;
        let tls_key_file = hr.tls_key_file.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(expand_tilde).transpose()?;
        let acme_cache = hr.acme_cache.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(expand_tilde).transpose()?;
        Ok(Self {
            exe_path,
            hub_id: hr.hub_id.clone(),
            listen,
            data_dir,
            token_file,
            direct_listen: hr.direct_listen.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned),
            tls_cert_file,
            tls_key_file,
            acme_host: hr.acme_host.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned),
            acme_http: hr.acme_http.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned),
            acme_cache,
            stun_listen: hr.stun_listen.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned),
            origins: hr.origins.iter().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).collect(),
            max_conns: hr.max_conns,
        })
    }
}

/// 在真正拉起子进程前，强制校验回环监听、数据目录隔离、`0600` 令牌文件与 TLS 配对。
pub fn validate_embedded_hub_isolation(cfg: &EmbeddedHubConfig, identity_dirs: &[&Path]) -> Result<(), PameshError> {
    if !cfg.listen.ip().is_loopback() {
        return Err(PameshError::HubWorker(format!("--listen 必须是字面量回环地址（当前 {}）", cfg.listen)));
    }
    if !is_hub_id(&cfg.hub_id) {
        return Err(PameshError::HubWorker(format!("无效的 hub_id：{:?}", cfg.hub_id)));
    }
    for id_dir in identity_dirs {
        if paths_overlap(&cfg.data_dir, id_dir) {
            return Err(PameshError::HubWorker(format!(
                "Hub 数据目录 ({}) 不能与成员身份目录 ({}) 重叠",
                cfg.data_dir.display(),
                id_dir.display()
            )));
        }
    }
    let has_cert = cfg.tls_cert_file.is_some();
    let has_key = cfg.tls_key_file.is_some();
    if has_cert != has_key {
        return Err(PameshError::HubWorker("tls_cert_file 与 tls_key_file 必须成对指定".into()));
    }
    let has_acme = cfg.acme_host.is_some();
    if let Some(dl) = &cfg.direct_listen {
        let _: SocketAddr = dl.parse().map_err(|e| PameshError::HubWorker(format!("direct_listen {dl:?} 无效：{e}")))?;
        if has_cert && has_acme {
            return Err(PameshError::HubWorker("静态 TLS 证书与 acme_host 互斥".into()));
        }
        if !has_cert && !has_acme {
            return Err(PameshError::HubWorker("配置 direct_listen 时必须提供 tls_cert_file+tls_key_file 或 acme_host".into()));
        }
    } else if has_cert {
        return Err(PameshError::HubWorker("配置 tls_cert_file / tls_key_file 时必须配置 direct_listen".into()));
    }

    let _ = pa_fs_sec::ensure_dir_0700(&cfg.data_dir)?;
    let raw_tok = pa_fs_sec::read_secret_file_0600(&cfg.token_file, MAX_TOKEN_FILE_BYTES)?;
    if raw_tok.trim().len() < MIN_TOKEN_LEN {
        return Err(PameshError::HubWorker(format!(
            "Hub 令牌文件 {} 长度不足（至少 {MIN_TOKEN_LEN} 个非空白字符）",
            cfg.token_file.display()
        )));
    }
    Ok(())
}

/// 构造传给 `pamesh hub-worker ...` 的参数列表（不含程序名本身，绝不在命令行中携带令牌明文）。
///
/// v0.0.1 内嵌 Hub 运行在令牌模式下，不传 `--net` / `--roster-conv`；
/// `pa-hub` 要求 `--hub-id` 必须与这两项之一配套，因此这里不传递 `--hub-id`。
pub fn build_hub_serve_args(cfg: &EmbeddedHubConfig) -> Vec<OsString> {
    let mut args = vec![
        OsString::from("hub-worker"),
        OsString::from("serve"),
        OsString::from("--listen"),
        OsString::from(cfg.listen.to_string()),
        OsString::from("--hub-db"),
        cfg.data_dir.join("hub.db").into_os_string(),
        OsString::from("--events"),
        cfg.data_dir.join("events.jsonl").into_os_string(),
        OsString::from("--token-file"),
        cfg.token_file.as_os_str().to_os_string(),
    ];
    if let Some(dl) = &cfg.direct_listen {
        args.push(OsString::from("--direct-listen"));
        args.push(OsString::from(dl));
    }
    if let (Some(cert), Some(key)) = (&cfg.tls_cert_file, &cfg.tls_key_file) {
        args.push(OsString::from("--tls-cert-file"));
        args.push(cert.as_os_str().to_os_string());
        args.push(OsString::from("--tls-key-file"));
        args.push(key.as_os_str().to_os_string());
    }
    if let Some(host) = &cfg.acme_host {
        args.push(OsString::from("--acme-host"));
        args.push(OsString::from(host));
    }
    if let Some(http) = &cfg.acme_http {
        args.push(OsString::from("--acme-http"));
        args.push(OsString::from(http));
    }
    if let Some(cache) = &cfg.acme_cache {
        args.push(OsString::from("--acme-cache"));
        args.push(cache.as_os_str().to_os_string());
    }
    if let Some(stun) = &cfg.stun_listen {
        args.push(OsString::from("--stun-listen"));
        args.push(OsString::from(stun));
    }
    if !cfg.origins.is_empty() {
        args.push(OsString::from("--origins"));
        args.push(OsString::from(cfg.origins.join(",")));
    }
    if let Some(max_conns) = cfg.max_conns {
        args.push(OsString::from("--max-conns"));
        args.push(OsString::from(max_conns.to_string()));
    }
    args
}

/// 清理环境变量并拉起独立 `hub-worker` 子进程；随返回的 `Child` drop 自动终止。
pub fn spawn_isolated_hub(cfg: &EmbeddedHubConfig, identity_dirs: &[&Path]) -> Result<Child, PameshError> {
    validate_embedded_hub_isolation(cfg, identity_dirs)?;
    let args = build_hub_serve_args(cfg);
    let mut cmd = Command::new(&cfg.exe_path);
    cmd.args(args);
    cmd.env_clear();
    for key in ["PATH", "TOKIO_WORKER_THREADS"] {
        if let Some(value) = std::env::var_os(key) {
            cmd.env(key, value);
        }
    }
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::inherit());
    cmd.kill_on_drop(true);
    cmd.spawn().map_err(|e| PameshError::HubWorker(format!("启动 Hub 子进程 {} 失败：{e}", cfg.exe_path.display())))
}

/// `pamesh hub-worker ...` 子进程入口（透传参数给 `pa_hub::run_from_args`）。
pub fn run_hub_worker_args(args: Vec<OsString>) -> ExitCode {
    #[cfg(feature = "hub")]
    {
        let mut argv = Vec::with_capacity(args.len() + 1);
        argv.push(OsString::from("pa-hub"));
        argv.extend(args);
        pa_hub::run_from_args(argv)
    }
    #[cfg(not(feature = "hub"))]
    {
        let _ = args;
        eprintln!("pamesh: 当前构建未启用 hub 特性，无法运行 hub-worker");
        ExitCode::from(2)
    }
}

#[cfg(test)]
#[path = "hub_worker_tests.rs"]
mod tests;

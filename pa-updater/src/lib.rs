//! `pa-updater`：运行时安全自升级核心库（零 `unsafe`）。
//!
//! # 职责边界与非目标
//! - **管什么**：`pa-hub` 和上层守护进程、命令行共享的自升级全流程——
//!   严格 SemVer 2.0.0 解析与排序（[`semver`]）、Ed25519 域分离发布签名校验（[`sign`]）、
//!   规范发布清单校验（[`manifest`]）、加固 HTTP/1.1 + `rustls`（`ring` + `webpki-roots`）流式校验下载（[`http`]）、
//!   基于 `pa-fs-sec` 的 `0700`/`0600` 持久化防降级状态机（[`state`]）、
//!   macOS AMFI 安全与 Linux `ETXTBSY` 安全的原子二进制替换及回滚（[`installer`]）、
//!   CLI/守护进程共享配置与版本探测辅助（[`cli_support`]），以及后台协调器（[`coordinator`]）。
//! - **不管什么**：不负责进程自身的优雅重启调度（由调用方监听协调器的 `CancellationToken` 完成）；不引入压缩归档解压（仅支持裸二进制 `raw`）。
//!
//! # 核心不变量与安全公理
//! - **零不安全代码**：全 crate 启用 `#![forbid(unsafe_code)]`，禁用 `.unwrap()` 与 `.into_inner()`。
//! - **先验签再解析**：发布清单严格校验 `MANIFEST_SIGN_DOMAIN || raw_manifest_bytes` 的 Ed25519 严格签名（`verify_strict`）后才解析 JSON。
//! - **严格防降级与防回放**：持久化 `highest_seen_version` 单调不减，任何满足 `manifest_ver <= current_ver` 或
//!   `manifest_ver < highest_seen_ver` 的升级候选一律拒绝。
//! - **传输安全与流式限额**：默认强制 `https://` 且显式构造 `ring` `CryptoProvider` + `webpki-roots`；
//!   严禁 `https -> http` 重定向降级与 URL userinfo（`@`）；仅在测试显式开启时放行字面 `127.0.0.1` / `::1` 明文回环 HTTP；
//!   下载直接流式写入 `0600` 临时文件并边写边算 SHA-256，校验通过前绝不进入替换阶段。
//! - **全新 inode 原子替换**：通过同目录新建 staging inode（`0755` + `fsync`）→ `--version` 空环境自检 → 备份 `.prev` → 原子 `rename` + 父目录 `fsync`，
//!   避免覆盖正在运行的二进制 inode。执行刚写出的二进制遇到 `ETXTBSY`（并发 fork 的子进程暂时继承了写句柄）时
//!   有界退避重试（[`EXEC_BUSY_RETRY_BUDGET`]），超时仍忙才判自检失败。

#![forbid(unsafe_code)]

pub mod cli_support;
pub mod coordinator;
pub mod http;
pub mod installer;
pub mod manifest;
pub mod semver;
pub mod sign;
pub mod state;

pub use cli_support::{
    DEFAULT_CHANNEL, DEFAULT_CHECK_INTERVAL_STR, MAX_PUBKEY_FILE_BYTES, MIN_PROD_INTERVAL_SECS, MIN_TEST_INTERVAL_MS, OFFICIAL_TRIPLES,
    TrustedKeys, derive_upgrade_state_dir, fallback_version_from_state, parse_check_interval, probe_binary_version, resolve_artifact_key,
    resolve_trusted_keys, validate_channel, validate_component,
};
pub use coordinator::{ApplyOutcome, CheckOutcome, UpdateConfig, UpdateCoordinator, UpgradeStatusSnapshot, compute_backoff_delay};
pub use http::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_TOTAL_TIMEOUT, HttpClient, HttpClientConfig, MAX_BINARY_BYTES, MAX_MANIFEST_BYTES, MAX_REDIRECTS,
    ParsedHttpUrl, VerifiedDownload, parse_http_url, resolve_redirect_url,
};
pub use installer::{
    DEFAULT_SMOKE_TIMEOUT, EXEC_BUSY_RETRY_BUDGET, InstallOptions, InstallOutcome, RollbackOptions, RollbackOutcome, backup_path_for,
    install_binary, install_binary_with_options, rollback_executable, run_version_smoke,
};
pub use manifest::{ArtifactEntry, ArtifactFormat, MANIFEST_SCHEMA_VERSION, ReleaseManifest};
pub use semver::{PrereleaseId, SemVer};
pub use sign::{
    MANIFEST_SIGN_DOMAIN, ReleaseKeypair, TrustedReleaseKeys, decode_pubkey_hex, decode_seed_hex, decode_signature_base64,
    decode_signature_bytes, decode_signature_hex, decode_signing_seed_bytes, encode_pubkey_hex, encode_seed_hex_line_zeroizing,
    encode_seed_hex_zeroizing, encode_signature_base64, encode_signature_hex, generate_keypair, sign_manifest_bytes, verify_manifest_bytes,
};
pub use state::{UPGRADE_STATE_FILE, UpgradeState, extract_semver_from_version_output, record_rollback_outcome};

/// 自升级全流程错误类型（所有错误消息严禁包含私钥或敏感凭据）。
#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    #[error("不支持的运行平台：{arch}-{os}")]
    UnsupportedTarget { arch: &'static str, os: &'static str },

    #[error("非法 SemVer 版本号：{0}")]
    InvalidVersion(String),

    #[error("升级配置无效：{0}")]
    InvalidConfig(String),

    #[error("发布公钥或密钥无效：{0}")]
    InvalidKey(String),

    #[error("发布清单格式或内容非法：{0}")]
    InvalidManifest(String),

    #[error("发布清单签名校验失败：{0}")]
    InvalidSignature(String),

    #[error("发布清单中缺少目标平台 `{0}` 的产物条目")]
    MissingArtifact(String),

    #[error("版本降级或回放被拒绝（当前={current}，历史最高={highest_seen}，候选={candidate}）")]
    RollbackRejected { current: String, highest_seen: String, candidate: String },

    #[error("URL 非法或违反传输安全策略：{0}")]
    InvalidUrl(String),

    #[error("HTTP/TLS 请求失败：{0}")]
    Http(String),

    #[error("响应体超出大小上限（上限 {limit} 字节）")]
    ResponseTooLarge { limit: u64 },

    #[error("下载产物大小不匹配：期望 {expected} 字节，实际 {actual} 字节")]
    SizeMismatch { expected: u64, actual: u64 },

    #[error("下载产物 SHA-256 摘要校验失败")]
    ChecksumMismatch,

    #[error("新二进制自检失败：{0}")]
    SmokeCheckFailed(String),

    #[error("备份文件不可用，无法执行回滚：{0}")]
    RollbackUnavailable(String),

    #[error("系统随机数生成失败：{0}")]
    Rng(String),

    #[error("文件系统安全原语校验失败：{0}")]
    FsSec(#[from] pa_fs_sec::FsSecError),

    #[error("系统 I/O 操作失败（{context}）：{source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },
}

pub(crate) fn io_err(context: impl Into<String>, source: std::io::Error) -> UpdateError {
    UpdateError::Io { context: context.into(), source }
}

/// 返回当前编译目标对应的发布三元组名称。
///
/// 仅支持官方发布矩阵的 4 个目标平台：
/// `x86_64-unknown-linux-gnu`、`aarch64-unknown-linux-gnu`、`aarch64-apple-darwin`、`x86_64-apple-darwin`。
pub fn current_target_triple() -> Result<&'static str, UpdateError> {
    match (std::env::consts::ARCH, std::env::consts::OS) {
        ("x86_64", "linux") => Ok("x86_64-unknown-linux-gnu"),
        ("aarch64", "linux") => Ok("aarch64-unknown-linux-gnu"),
        ("aarch64", "macos") => Ok("aarch64-apple-darwin"),
        ("x86_64", "macos") => Ok("x86_64-apple-darwin"),
        (arch, os) => Err(UpdateError::UnsupportedTarget { arch, os }),
    }
}

/// 解析构建版本号：当 `build_version` 为非空字符串时优先采用，否则回退到 `pkg_version`。
///
/// 声明为 `const fn`，支持在 `const` 常量及 CLI 版本属性中直接求值。
pub const fn resolve_version(pkg_version: &'static str, build_version: Option<&'static str>) -> &'static str {
    match build_version {
        Some(v) => {
            if v.is_empty() {
                pkg_version
            } else {
                v
            }
        }
        None => pkg_version,
    }
}

/// 返回调用方 crate 的构建版本号：优先取编译期环境变量 `PA_BUILD_VERSION`（非空时），
/// 否则回退到调用方包的 `CARGO_PKG_VERSION`。
#[macro_export]
macro_rules! build_version {
    () => {
        $crate::resolve_version(env!("CARGO_PKG_VERSION"), option_env!("PA_BUILD_VERSION"))
    };
}

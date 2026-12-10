//! `pamesh` 错误类型。所有错误消息严禁携带令牌、私钥或恢复密钥明文。

use std::io;
use std::process::ExitCode;

use thiserror::Error;

/// `pamesh` 执行结果简写。
pub type PameshResult<T> = Result<T, PameshError>;

/// `pamesh` 统一错误类型。
#[derive(Debug, Error)]
pub enum PameshError {
    #[error("配置无效：{0}")]
    Config(String),

    #[error("参数错误：{0}")]
    InvalidArg(String),

    #[error("输入或确认失败：{0}")]
    Input(String),

    #[error("操作已取消：{0}")]
    Cancelled(String),

    #[error("文件或目录安全校验失败：{0}")]
    InsecureFile(String),

    #[error("I/O 操作失败（{context}）：{source}")]
    Io {
        context: String,
        #[source]
        source: io::Error,
    },

    #[error("JSON 处理失败：{0}")]
    Json(#[from] serde_json::Error),

    #[error("文件系统安全检查失败：{0}")]
    FsSec(#[from] pa_fs_sec::FsSecError),

    #[error("E2E 协议错误：{0}")]
    E2e(String),

    #[error("名册规则错误：{0}")]
    Roster(String),

    #[error("Hub 通信失败：{0}")]
    Hub(String),

    #[error("等待超时：{0}")]
    Timeout(String),

    #[error("证书操作失败：{0}")]
    Cert(String),

    #[error("Hub 子进程错误：{0}")]
    HubWorker(String),

    #[error("网络探测失败：{0}")]
    Netcheck(String),

    #[error("升级操作失败：{0}")]
    Upgrade(String),

    #[error("守护进程运行失败：{0}")]
    Daemon(String),

    #[error("本机接口调用失败：{0}")]
    Api(String),

    #[error("{message} ({code})")]
    ApiCoded { code: String, message: String },

    #[error("网关策略或链路错误：{0}")]
    Gate(#[from] pa_gate::GateError),

    #[error("参数无效：{0}")]
    Usage(String),

    #[error("内部状态锁中毒（fail-closed）")]
    LockPoisoned,
}

impl PameshError {
    /// 构造带上下文描述的 I/O 错误。
    pub(crate) fn io(context: impl Into<String>, source: io::Error) -> Self {
        Self::Io { context: context.into(), source }
    }

    /// 映射退出码：参数/用法错误返回 `2`，取消/其他错误返回 `1`。
    pub fn exit_code(&self) -> ExitCode {
        match self {
            Self::Usage(_) | Self::InvalidArg(_) => ExitCode::from(2),
            _ => ExitCode::FAILURE,
        }
    }

    /// 映射为 UDS API 机器可读错误码。
    pub fn api_error_code(&self) -> &str {
        match self {
            Self::Gate(pa_gate::GateError::Denied) => "denied",
            Self::Gate(pa_gate::GateError::RosterStale) => "roster_stale",
            Self::Gate(pa_gate::GateError::HomeUnreachable) => "home_unreachable",
            Self::Gate(pa_gate::GateError::DuplicateIdempotencyKey) => "duplicate_idem",
            Self::Gate(pa_gate::GateError::Closed) => "closed",
            Self::Gate(pa_gate::GateError::Transport(_)) => "transport",
            Self::ApiCoded { code, .. } => code.as_str(),
            Self::InvalidArg(_) | Self::Usage(_) => "invalid_arg",
            Self::Timeout(_) => "timeout",
            Self::LockPoisoned => "lock_poisoned",
            Self::Config(_) => "config_error",
            Self::Api(_) => "api_error",
            Self::Daemon(_) => "daemon_error",
            _ => "internal_error",
        }
    }

    /// 若底层为 I/O 错误，返回其 `io::ErrorKind`。
    pub(crate) fn io_kind(&self) -> Option<io::ErrorKind> {
        match self {
            Self::Io { source, .. } => Some(source.kind()),
            Self::FsSec(pa_fs_sec::FsSecError::Io { source, .. }) => Some(source.kind()),
            _ => None,
        }
    }

    /// 是否属于文件/目录权限或符号链接安全校验失败。
    pub(crate) fn is_insecure_file(&self) -> bool {
        match self {
            Self::InsecureFile(_) => true,
            Self::FsSec(e) => !matches!(e, pa_fs_sec::FsSecError::Io { .. } | pa_fs_sec::FsSecError::Rng(_)),
            _ => false,
        }
    }
}

impl From<io::Error> for PameshError {
    fn from(source: io::Error) -> Self {
        Self::Io { context: "文件或终端读写".into(), source }
    }
}

impl From<pa_e2e::Error> for PameshError {
    fn from(e: pa_e2e::Error) -> Self {
        match e {
            pa_e2e::Error::Poisoned => Self::LockPoisoned,
            other => Self::E2e(other.to_string()),
        }
    }
}

impl From<pa_e2e::StoreError> for PameshError {
    fn from(e: pa_e2e::StoreError) -> Self {
        Self::E2e(e.to_string())
    }
}

impl From<pa_e2e::RosterError> for PameshError {
    fn from(e: pa_e2e::RosterError) -> Self {
        Self::Roster(e.to_string())
    }
}

impl From<pa_e2e::Rule> for PameshError {
    fn from(e: pa_e2e::Rule) -> Self {
        Self::Roster(e.to_string())
    }
}

impl From<pa_e2e::KeyError> for PameshError {
    fn from(e: pa_e2e::KeyError) -> Self {
        Self::E2e(e.to_string())
    }
}

impl From<pa_e2e::PairCodeError> for PameshError {
    fn from(e: pa_e2e::PairCodeError) -> Self {
        Self::E2e(e.to_string())
    }
}

impl From<pa_e2e::RecoveryTextError> for PameshError {
    fn from(e: pa_e2e::RecoveryTextError) -> Self {
        // RecoveryTextError 的 Display 仅含固定文案（不含原始输入密钥）。
        Self::E2e(e.to_string())
    }
}

impl From<pa_updater::UpdateError> for PameshError {
    fn from(e: pa_updater::UpdateError) -> Self {
        Self::Upgrade(e.to_string())
    }
}

impl From<pa_gate::PolicyError> for PameshError {
    fn from(e: pa_gate::PolicyError) -> Self {
        Self::Config(e.to_string())
    }
}

impl From<pamesh_runtime::hub_link::HubLinkError> for PameshError {
    fn from(e: pamesh_runtime::hub_link::HubLinkError) -> Self {
        use pamesh_runtime::hub_link::HubLinkError as H;
        match e {
            H::InvalidHubId(s) | H::InvalidUrl(s) | H::InvalidCid(s) => Self::InvalidArg(s),
            H::InsecureTokenFile(s) => Self::InsecureFile(s),
            H::Timeout(s) => Self::Timeout(s),
            H::LockPoisoned => Self::LockPoisoned,
            H::NoReachableUrls(s) | H::Attach(s) | H::TokenFile(s) => Self::Daemon(s),
            H::ClientStart(s) | H::Query(s) => Self::Hub(s),
        }
    }
}

//! 自升级全流程协调器模块。
//!
//! 职责：
//! - 串行化清单拉取、Ed25519 验签、防降级判定、流式 SHA-256 下载、`--version` 自检、原子替换与回滚；
//! - 维护可查询的 [`UpgradeStatusSnapshot`]；
//! - 提供带抖动与指数退避的后台巡检循环（[`UpdateCoordinator::spawn_background`]），
//!   在原子替换与状态落盘全部成功后才触发 `on_restart.cancel()` 通知调用方优雅重启。

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock};
use tokio_util::sync::CancellationToken;

use crate::http::{HttpClient, HttpClientConfig, MAX_MANIFEST_BYTES, parse_http_url};
use crate::installer::{
    DEFAULT_SMOKE_TIMEOUT, InstallOptions, InstallOutcome, RollbackOptions, RollbackOutcome, install_binary_with_options,
    rollback_executable,
};
use crate::manifest::{ArtifactEntry, ReleaseManifest};
use crate::semver::SemVer;
use crate::sign::{TrustedReleaseKeys, decode_signature_bytes};
use crate::state::UpgradeState;
pub use crate::state::{extract_semver_from_version_output, record_rollback_outcome};
use crate::{UpdateError, current_target_triple};

const MAX_SIGNATURE_BYTES: u64 = 4096;

/// 默认后台检查间隔（6 小时）。
pub const DEFAULT_CHECK_INTERVAL: Duration = Duration::from_secs(6 * 3600);
/// 默认失败退避基数（5 分钟）。
pub const DEFAULT_BACKOFF_BASE: Duration = Duration::from_secs(5 * 60);
/// 默认失败退避上限（6 小时）。
pub const DEFAULT_BACKOFF_MAX: Duration = Duration::from_secs(6 * 3600);

/// 自升级协调器配置。
#[derive(Clone)]
pub struct UpdateConfig {
    /// 当前运行二进制的版本号（通常来自 `build_version!()`）。
    pub current_version: String,
    /// 发布清单 JSON 的 URL（`manifest.json`）。
    pub manifest_url: String,
    /// 发布清单签名文件的 URL；为空时默认使用 `format!("{manifest_url}.sig")`。
    pub signature_url: Option<String>,
    /// 受信任的 Ed25519 发布公钥集合。
    pub trusted_keys: TrustedReleaseKeys,
    /// 目标平台三元组；为空时自动检测 [`current_target_triple`]。
    pub target_triple: Option<String>,
    /// 当前可执行文件的磁盘路径（替换与回滚的目标）。
    pub target_exe: PathBuf,
    /// 受保护的状态与下载临时文件目录（自动强校并收紧为 `0700`）。
    pub state_dir: PathBuf,
    /// 若设置，仅接受 `channel` 匹配的清单。
    pub expected_channel: Option<String>,
    /// 若设置，拒绝 `min_protocol_version` 超出本地支持上限的清单。
    pub supported_protocol_version: Option<u32>,
    /// 后台轮询基础周期。
    pub check_interval: Duration,
    /// 连续失败时的指数退避基础时长。
    pub backoff_base: Duration,
    /// 连续失败时的指数退避封顶时长。
    pub backoff_max: Duration,
    /// 后台巡检是否在发现新版本后自动下载并替换（`false` 时仅执行检查）。
    pub auto_apply: bool,
    /// 安装新二进制前是否执行 `--version` 空环境自检（默认 `true`；仅跨平台离线安装可设为 `false`）。
    pub verify_smoke: bool,
    /// 新二进制 `--version` 自检超时。
    pub smoke_timeout: Duration,
    /// HTTP/TLS 客户端安全配置。
    pub http: HttpClientConfig,
}

impl UpdateConfig {
    /// 以安全默认值构造配置（强制 HTTPS、6h 轮询、5m..6h 退避、启用 `--version` 自检、5s 自检超时）。
    pub fn new(
        current_version: impl Into<String>,
        manifest_url: impl Into<String>,
        trusted_keys: TrustedReleaseKeys,
        target_exe: PathBuf,
        state_dir: PathBuf,
    ) -> Self {
        Self {
            current_version: current_version.into(),
            manifest_url: manifest_url.into(),
            signature_url: None,
            trusted_keys,
            target_triple: None,
            target_exe,
            state_dir,
            expected_channel: None,
            supported_protocol_version: None,
            check_interval: DEFAULT_CHECK_INTERVAL,
            backoff_base: DEFAULT_BACKOFF_BASE,
            backoff_max: DEFAULT_BACKOFF_MAX,
            auto_apply: true,
            verify_smoke: true,
            smoke_timeout: DEFAULT_SMOKE_TIMEOUT,
            http: HttpClientConfig::default(),
        }
    }

    /// 返回生效的签名文件 URL。
    pub fn resolved_signature_url(&self) -> String {
        self.signature_url.clone().unwrap_or_else(|| format!("{}.sig", self.manifest_url))
    }
}

impl fmt::Debug for UpdateConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateConfig")
            .field("current_version", &self.current_version)
            .field("manifest_url", &self.manifest_url)
            .field("signature_url", &self.signature_url)
            .field("trusted_keys", &self.trusted_keys)
            .field("target_triple", &self.target_triple)
            .field("target_exe", &self.target_exe)
            .field("state_dir", &self.state_dir)
            .field("expected_channel", &self.expected_channel)
            .field("supported_protocol_version", &self.supported_protocol_version)
            .field("check_interval", &self.check_interval)
            .field("auto_apply", &self.auto_apply)
            .field("verify_smoke", &self.verify_smoke)
            .finish()
    }
}

/// 单次版本检查结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckOutcome {
    /// 当前已是最新（且未低于 `highest_seen_version`）。
    UpToDate { current: SemVer, latest: SemVer },
    /// 发现已验签、通过防降级校验且包含当前平台产物的更高版本。
    UpdateAvailable { current: SemVer, latest: SemVer, manifest: ReleaseManifest, artifact: ArtifactEntry },
}

/// 单次检查并应用升级的结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyOutcome {
    /// 当前已是最新，未执行下载或替换。
    UpToDate { current: SemVer, latest: SemVer },
    /// 已完成下载、校验、自检、备份与原子替换。
    Applied { previous: SemVer, new_version: SemVer, install: InstallOutcome },
}

/// 自升级状态只读快照（适合经 RPC / CLI / Dashboard 展示）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeStatusSnapshot {
    pub current_version: String,
    pub highest_seen_version: String,
    pub active_version: String,
    pub previous_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rolled_back_from: Option<String>,
    pub latest_known_version: Option<String>,
    pub update_available: bool,
    pub applied_pending_restart: bool,
    pub last_check_unix: u64,
    pub consecutive_failures: u32,
    pub last_error: Option<String>,
}

/// 自升级流程协调器。
pub struct UpdateCoordinator {
    config: UpdateConfig,
    current_ver: SemVer,
    target_triple: String,
    client: HttpClient,
    op_lock: Arc<Mutex<()>>,
    snapshot: Arc<RwLock<UpgradeStatusSnapshot>>,
}

impl UpdateCoordinator {
    /// 校验配置、初始化 TLS 客户端并加载（或初始化）防降级持久化状态。
    pub fn new(config: UpdateConfig) -> Result<Self, UpdateError> {
        let current_ver = SemVer::parse(&config.current_version)?;
        parse_http_url(&config.manifest_url, config.http.allow_insecure_loopback_http)?;
        let sig_url = config.resolved_signature_url();
        parse_http_url(&sig_url, config.http.allow_insecure_loopback_http)?;
        if config.target_exe.as_os_str().is_empty() {
            return Err(UpdateError::InvalidConfig("target_exe 不能为空".into()));
        }
        if config.state_dir.as_os_str().is_empty() {
            return Err(UpdateError::InvalidConfig("state_dir 不能为空".into()));
        }
        let target_triple = match &config.target_triple {
            Some(t) if !t.is_empty() => t.clone(),
            Some(_) => return Err(UpdateError::InvalidConfig("target_triple 不能为空字符串".into())),
            None => current_target_triple()?.to_owned(),
        };

        let client = HttpClient::new(config.http.clone())?;
        let state = UpgradeState::load_or_init(&config.state_dir, &current_ver)?;
        let initial_snapshot = UpgradeStatusSnapshot {
            current_version: current_ver.to_string(),
            highest_seen_version: state.highest_seen_version,
            active_version: state.active_version,
            previous_version: state.previous_version,
            rolled_back_from: state.rolled_back_from,
            latest_known_version: None,
            update_available: false,
            applied_pending_restart: false,
            last_check_unix: state.last_check_unix,
            consecutive_failures: state.consecutive_failures,
            last_error: None,
        };

        Ok(Self {
            config,
            current_ver,
            target_triple,
            client,
            op_lock: Arc::new(Mutex::new(())),
            snapshot: Arc::new(RwLock::new(initial_snapshot)),
        })
    }

    /// 返回当前配置只读引用。
    pub fn config(&self) -> &UpdateConfig {
        &self.config
    }

    /// 返回当前自升级状态快照。
    pub async fn status(&self) -> UpgradeStatusSnapshot {
        self.snapshot.read().await.clone()
    }

    /// 执行一次远程清单拉取、严格验签与防降级检查（不下载二进制）。
    pub async fn check_once(&self) -> Result<CheckOutcome, UpdateError> {
        let _guard = self.op_lock.lock().await;
        self.check_once_locked().await
    }

    /// 执行完整升级：检查清单 → 验签与防降级 → 流式 SHA-256 下载 → `--version` 自检 → 原子替换；
    /// 仅在原子替换与状态持久化全部完成后才触发 `on_restart.cancel()`。
    pub async fn check_and_apply(&self, on_restart: Option<&CancellationToken>) -> Result<ApplyOutcome, UpdateError> {
        let _guard = self.op_lock.lock().await;
        if self.snapshot.read().await.applied_pending_restart {
            let state = UpgradeState::load_or_init(&self.config.state_dir, &self.current_ver)?;
            let active_ver = SemVer::parse(&state.active_version).unwrap_or_else(|_| self.current_ver.clone());
            return Ok(ApplyOutcome::UpToDate { current: self.current_ver.clone(), latest: active_ver });
        }
        let check = self.check_once_locked().await?;
        let (current, latest, artifact) = match check {
            CheckOutcome::UpToDate { current, latest } => return Ok(ApplyOutcome::UpToDate { current, latest }),
            CheckOutcome::UpdateAvailable { current, latest, artifact, .. } => (current, latest, artifact),
        };

        let apply_res: Result<InstallOutcome, UpdateError> = async {
            let expected_sha256 = artifact.sha256_bytes()?;
            let download_dir = self.config.state_dir.join("downloads");
            let download = self.client.download_verified_temp_file(&artifact.url, &download_dir, artifact.size, &expected_sha256).await?;
            let install_opts = InstallOptions { verify_smoke: self.config.verify_smoke, expected_binary_name: None };
            let install = install_binary_with_options(
                download.path(),
                &self.config.target_exe,
                &latest.to_string(),
                self.config.smoke_timeout,
                &install_opts,
            )
            .await?;
            drop(download);
            Ok(install)
        }
        .await;

        let install = match apply_res {
            Ok(outcome) => outcome,
            Err(err) => {
                self.record_failure_state(&err).await;
                return Err(err);
            }
        };

        let now = now_unix_secs();
        let mut state = UpgradeState::load_or_init(&self.config.state_dir, &self.current_ver)?;
        state.record_applied(&current, &latest, now)?;
        state.save(&self.config.state_dir)?;

        {
            let mut snap = self.snapshot.write().await;
            snap.highest_seen_version = state.highest_seen_version;
            snap.active_version = state.active_version;
            snap.previous_version = state.previous_version;
            snap.rolled_back_from = state.rolled_back_from;
            snap.latest_known_version = Some(latest.to_string());
            snap.update_available = false;
            snap.applied_pending_restart = true;
            snap.last_check_unix = now;
            snap.consecutive_failures = 0;
            snap.last_error = None;
        }

        if let Some(token) = on_restart {
            token.cancel();
        }
        tracing::info!(from = %current, to = %latest, "自升级完成并已通知调用方重启");
        Ok(ApplyOutcome::Applied { previous: current, new_version: latest, install })
    }

    /// 从 `<exe>.prev` 执行安全原子回滚，并在回滚成功后可选触发 `on_restart.cancel()`。
    ///
    /// 注意：回滚不会降低持久化状态中的 `highest_seen_version`，并会记录 `rolled_back_from` 防止后台自动升级死循环。
    pub async fn rollback(&self, opts: RollbackOptions, on_restart: Option<&CancellationToken>) -> Result<RollbackOutcome, UpdateError> {
        let _guard = self.op_lock.lock().await;
        let outcome = rollback_executable(&self.config.target_exe, &opts).await?;
        let state = record_rollback_outcome(&self.config.state_dir, outcome.smoke_output.as_deref(), Some(&self.current_ver))?;

        {
            let mut snap = self.snapshot.write().await;
            snap.highest_seen_version = state.highest_seen_version;
            snap.active_version = state.active_version;
            snap.previous_version = state.previous_version;
            snap.rolled_back_from = state.rolled_back_from;
            snap.applied_pending_restart = true;
            snap.last_check_unix = state.last_check_unix;
            snap.consecutive_failures = 0;
            snap.last_error = None;
        }

        if let Some(token) = on_restart {
            token.cancel();
        }
        Ok(outcome)
    }

    /// 启动后台周期巡检任务（带 ±10% 抖动与失败指数退避），监听 `stop` 与 `on_restart` 取消信号优雅退出。
    pub fn spawn_background(self: Arc<Self>, stop: CancellationToken, on_restart: CancellationToken) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut failures = 0u32;
            loop {
                if stop.is_cancelled() || on_restart.is_cancelled() {
                    break;
                }
                let raw_delay = if failures == 0 {
                    self.config.check_interval
                } else {
                    compute_backoff_delay(self.config.backoff_base, self.config.backoff_max, failures)
                };
                let delay = jitter_duration(raw_delay);
                tokio::select! {
                    _ = stop.cancelled() => break,
                    _ = on_restart.cancelled() => break,
                    _ = tokio::time::sleep(delay) => {}
                }
                if stop.is_cancelled() || on_restart.is_cancelled() {
                    break;
                }

                if self.config.auto_apply {
                    match self.check_and_apply(Some(&on_restart)).await {
                        Ok(ApplyOutcome::Applied { previous, new_version, .. }) => {
                            tracing::info!(from = %previous, to = %new_version, "后台自升级应用完成，退出巡检循环");
                            break;
                        }
                        Ok(ApplyOutcome::UpToDate { .. }) => {
                            failures = 0;
                        }
                        Err(e) => {
                            failures = failures.saturating_add(1);
                            tracing::warn!(failures, error = %e, "后台自升级检查或应用失败，将按退避策略重试");
                        }
                    }
                } else {
                    match self.check_once().await {
                        Ok(_) => {
                            failures = 0;
                        }
                        Err(e) => {
                            failures = failures.saturating_add(1);
                            tracing::warn!(failures, error = %e, "后台自升级检查失败，将按退避策略重试");
                        }
                    }
                }
            }
        })
    }

    async fn check_once_locked(&self) -> Result<CheckOutcome, UpdateError> {
        let mut state = UpgradeState::load_or_init(&self.config.state_dir, &self.current_ver)?;
        let res = self.fetch_and_verify_manifest(&state).await;
        let (manifest, manifest_ver) = match res {
            Ok(pair) => pair,
            Err(err) => {
                self.record_failure_into(&mut state, &err).await;
                return Err(err);
            }
        };

        let now = now_unix_secs();
        let applied_pending_restart = self.snapshot.read().await.applied_pending_restart;
        let active_ver = SemVer::parse(&state.active_version)?;
        let effective_ver = if applied_pending_restart && active_ver > self.current_ver { active_ver } else { self.current_ver.clone() };
        if manifest_ver == effective_ver || (applied_pending_restart && manifest_ver <= effective_ver) {
            state.record_check_success(&manifest_ver, now)?;
            state.save(&self.config.state_dir)?;
            self.update_snapshot_from_check(&state, &manifest_ver, false).await;
            return Ok(CheckOutcome::UpToDate { current: effective_ver, latest: manifest_ver });
        }
        if self.config.auto_apply && state.is_rolled_back_version(&manifest_ver) {
            tracing::info!(
                current = %effective_ver,
                rolled_back_from = %manifest_ver,
                "候选版本与最近一次回滚来源版本一致，跳过自动升级以防死循环"
            );
            state.record_check_success(&manifest_ver, now)?;
            state.save(&self.config.state_dir)?;
            self.update_snapshot_from_check(&state, &manifest_ver, false).await;
            return Ok(CheckOutcome::UpToDate { current: effective_ver, latest: manifest_ver });
        }

        if let Err(err) = state.check_anti_rollback(&effective_ver, &manifest_ver) {
            self.record_failure_into(&mut state, &err).await;
            return Err(err);
        }
        let artifact = match manifest.artifact_for(&self.target_triple) {
            Ok(a) => a.clone(),
            Err(err) => {
                self.record_failure_into(&mut state, &err).await;
                return Err(err);
            }
        };

        state.record_check_success(&manifest_ver, now)?;
        state.save(&self.config.state_dir)?;
        self.update_snapshot_from_check(&state, &manifest_ver, true).await;
        Ok(CheckOutcome::UpdateAvailable { current: self.current_ver.clone(), latest: manifest_ver, manifest, artifact })
    }

    async fn fetch_and_verify_manifest(&self, state: &UpgradeState) -> Result<(ReleaseManifest, SemVer), UpdateError> {
        let sig_url = self.config.resolved_signature_url();
        let manifest_bytes = self.client.get_bytes(&self.config.manifest_url, MAX_MANIFEST_BYTES).await?;
        let sig_bytes = self.client.get_bytes(&sig_url, MAX_SIGNATURE_BYTES).await?;
        let sig = decode_signature_bytes(&sig_bytes)?;
        let manifest = ReleaseManifest::parse_verified(
            &manifest_bytes,
            &sig,
            &self.config.trusted_keys,
            self.config.http.allow_insecure_loopback_http,
        )?;
        if let Some(expected) = &self.config.expected_channel
            && manifest.channel != *expected
        {
            return Err(UpdateError::InvalidManifest(format!("发布渠道不匹配：期望 `{expected}`，实际 `{}`", manifest.channel)));
        }
        if let Some(max_proto) = self.config.supported_protocol_version
            && manifest.min_protocol_version > max_proto
        {
            return Err(UpdateError::InvalidManifest(format!(
                "清单要求最低协议版本 {} 高于本地支持版本 {max_proto}",
                manifest.min_protocol_version
            )));
        }
        let manifest_ver = manifest.parsed_version()?;
        let highest = state.highest_seen()?;
        if manifest_ver < self.current_ver || manifest_ver < highest {
            return Err(UpdateError::RollbackRejected {
                current: self.current_ver.to_string(),
                highest_seen: highest.to_string(),
                candidate: manifest_ver.to_string(),
            });
        }
        Ok((manifest, manifest_ver))
    }

    async fn update_snapshot_from_check(&self, state: &UpgradeState, latest: &SemVer, update_available: bool) {
        let mut snap = self.snapshot.write().await;
        snap.highest_seen_version = state.highest_seen_version.clone();
        snap.active_version = state.active_version.clone();
        snap.previous_version = state.previous_version.clone();
        snap.rolled_back_from = state.rolled_back_from.clone();
        snap.latest_known_version = Some(latest.to_string());
        snap.update_available = update_available;
        snap.last_check_unix = state.last_check_unix;
        snap.consecutive_failures = state.consecutive_failures;
        snap.last_error = None;
    }

    async fn record_failure_state(&self, err: &UpdateError) {
        if let Ok(mut state) = UpgradeState::load_or_init(&self.config.state_dir, &self.current_ver) {
            self.record_failure_into(&mut state, err).await;
        }
    }

    async fn record_failure_into(&self, state: &mut UpgradeState, err: &UpdateError) {
        let now = now_unix_secs();
        state.record_failure(now);
        let _ = state.save(&self.config.state_dir);
        let mut snap = self.snapshot.write().await;
        snap.highest_seen_version = state.highest_seen_version.clone();
        snap.last_check_unix = now;
        snap.consecutive_failures = state.consecutive_failures;
        snap.last_error = Some(err.to_string());
    }
}

/// 计算失败指数退避时长：`min(base * 2^(min(failures.saturating_sub(1), 16)), max)`。
pub fn compute_backoff_delay(base: Duration, max: Duration, consecutive_failures: u32) -> Duration {
    let shift = consecutive_failures.saturating_sub(1).min(16);
    let factor = 1u32 << shift;
    let scaled = base.saturating_mul(factor);
    scaled.min(max)
}

fn jitter_duration(base: Duration) -> Duration {
    let base_ms = u64::try_from(base.as_millis()).unwrap_or(u64::MAX);
    let delta = base_ms / 10;
    if delta == 0 {
        return base;
    }
    let mut rnd = [0u8; 8];
    if getrandom::fill(&mut rnd).is_err() {
        return base;
    }
    let span = delta.saturating_mul(2).saturating_add(1);
    let offset = u64::from_le_bytes(rnd) % span;
    Duration::from_millis(base_ms.saturating_sub(delta).saturating_add(offset))
}

fn now_unix_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

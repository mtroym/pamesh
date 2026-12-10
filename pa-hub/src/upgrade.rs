//! `pa-hub` 运行时自升级接入模块（CLI `upgrade` 子命令、后台轮询协调器与独立管理口 `/hub/version` + `/hub/upgrade`）。
//!
//! 安全不变量：
//! - `/hub/version`（仅 `GET`/`HEAD`）与 `/hub/upgrade`（仅 `POST`）只挂在独立回环管理口 `admin_router`，主入口与直连入口恒 `404`；
//! - 管理口严格核验 `Authorization: Bearer <admin-token>`（严禁 URL `?k=`），全部响应带 `Cache-Control: no-store`；
//! - 仅在 `pa-updater` 完成 Ed25519 严签校验、防降级、SHA-256 流式下载、`--version` 自检与原子替换后才触发优雅停机重启。

#[cfg(feature = "auto-upgrade")]
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(feature = "auto-upgrade")]
use std::sync::RwLock;
use std::sync::atomic::Ordering;
#[cfg(feature = "auto-upgrade")]
use std::time::Duration;

use axum::body::Body;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
#[cfg(feature = "auto-upgrade")]
use clap::Args;
#[cfg(feature = "auto-upgrade")]
use pa_updater::cli_support::{
    DEFAULT_CHANNEL, DEFAULT_CHECK_INTERVAL_STR, derive_upgrade_state_dir, parse_check_interval, resolve_artifact_key,
    resolve_trusted_keys, validate_channel,
};
#[cfg(feature = "auto-upgrade")]
use pa_updater::coordinator::{DEFAULT_BACKOFF_BASE, DEFAULT_BACKOFF_MAX};
#[cfg(feature = "auto-upgrade")]
use pa_updater::{
    ApplyOutcome, CheckOutcome, HttpClientConfig, RollbackOptions, SemVer, UpdateConfig, UpdateCoordinator, parse_http_url,
    record_rollback_outcome, rollback_executable,
};
#[cfg(feature = "auto-upgrade")]
use tokio::task::JoinHandle;
#[cfg(feature = "auto-upgrade")]
use tokio_util::sync::CancellationToken;

use crate::app::App;
#[cfg(feature = "auto-upgrade")]
use crate::fields;
use crate::ingress::{http_error, not_found};

#[cfg(feature = "auto-upgrade")]
const COMPONENT_NAME: &str = "pa-hub";
#[cfg(feature = "auto-upgrade")]
pub(crate) const HUB_PROTOCOL_VERSION: u32 = 1;

/// `pa-hub upgrade` 手动自升级 / 回滚子命令参数。
#[cfg(feature = "auto-upgrade")]
#[derive(Args, Clone, Debug)]
pub(crate) struct HubUpgradeArgs {
    /// 发布清单 URL（`--rollback` 时可省略）
    #[arg(long = "manifest-url")]
    pub(crate) manifest_url: Option<String>,
    /// 受信任发布公钥（64 位 hex，逗号分隔）
    #[arg(long = "pubkey", conflicts_with = "pubkey_file")]
    pub(crate) pubkey: Option<String>,
    /// 受信任发布公钥文件路径（拒绝符号链接）
    #[arg(long = "pubkey-file", conflicts_with = "pubkey")]
    pub(crate) pubkey_file: Option<PathBuf>,
    /// 防降级状态与下载目录（自动校验/收紧为 `0700`）
    #[arg(long = "state-dir")]
    pub(crate) state_dir: Option<PathBuf>,
    /// 期望接收的发布渠道（默认 `stable`，可选 `beta` / `nightly`）
    #[arg(long = "channel", default_value = DEFAULT_CHANNEL)]
    pub(crate) channel: String,
    /// 仅拉取并验签清单，检查是否有新版本，不下载或替换当前二进制
    #[arg(long = "check-only", default_value_t = false, conflicts_with = "rollback")]
    pub(crate) check_only: bool,
    /// 从 `<exe>.prev` 安全回滚到上一版本（不降低 `highest_seen_version`）
    #[arg(long = "rollback", default_value_t = false, conflicts_with = "check_only")]
    pub(crate) rollback: bool,
    /// 可选显式指定目标产物键名或平台三元组（默认 `pa-hub-<current-triple>`）
    #[arg(long = "target")]
    pub(crate) target: Option<String>,
    /// 仅测试用：放行字面回环 `127.0.0.1` / `[::1]` 明文 HTTP
    #[arg(long = "allow-insecure-loopback-http", default_value_t = false, hide = true)]
    pub(crate) allow_insecure_loopback_http: bool,
}

/// `pa-hub serve` 可选后台自升级参数（默认关闭；指定 `--auto-upgrade-manifest` 后启用）。
#[cfg(feature = "auto-upgrade")]
#[derive(Args, Clone, Debug)]
pub(crate) struct AutoUpgradeArgs {
    /// 启用后台自升级的签名清单 URL（留空则关闭）
    #[arg(long = "auto-upgrade-manifest")]
    pub(crate) auto_upgrade_manifest: Option<String>,
    /// 受信任发布公钥（64 位 hex，多个以逗号分隔）
    #[arg(long = "auto-upgrade-pubkey", conflicts_with = "auto_upgrade_pubkey_file")]
    pub(crate) auto_upgrade_pubkey: Option<String>,
    /// 受信任发布公钥文件路径（拒绝符号链接）
    #[arg(long = "auto-upgrade-pubkey-file", conflicts_with = "auto_upgrade_pubkey")]
    pub(crate) auto_upgrade_pubkey_file: Option<PathBuf>,
    /// 期望接收的发布渠道（未指定时默认 `stable`，可选 `beta` / `nightly`；须配合 `--auto-upgrade-manifest`）
    #[arg(long = "auto-upgrade-channel")]
    pub(crate) auto_upgrade_channel: Option<String>,
    /// 后台轮询检查间隔（`humantime` 格式，默认 `6h`）
    #[arg(long = "auto-upgrade-interval", default_value = DEFAULT_CHECK_INTERVAL_STR)]
    pub(crate) auto_upgrade_interval: String,
    /// 后台自升级状态目录（`0700`；留空时默认取 `--hub-db` 同目录下 `upgrade`）
    #[arg(long = "auto-upgrade-state-dir")]
    pub(crate) auto_upgrade_state_dir: Option<PathBuf>,
    /// 仅测试用：放行字面回环 `127.0.0.1` / `[::1]` 明文 HTTP
    #[arg(long = "auto-upgrade-allow-insecure-http", default_value_t = false, hide = true)]
    pub(crate) auto_upgrade_allow_insecure_http: bool,
}

#[cfg(feature = "auto-upgrade")]
impl Default for AutoUpgradeArgs {
    fn default() -> Self {
        Self {
            auto_upgrade_manifest: None,
            auto_upgrade_pubkey: None,
            auto_upgrade_pubkey_file: None,
            auto_upgrade_channel: None,
            auto_upgrade_interval: DEFAULT_CHECK_INTERVAL_STR.to_owned(),
            auto_upgrade_state_dir: None,
            auto_upgrade_allow_insecure_http: false,
        }
    }
}

#[cfg(feature = "auto-upgrade")]
impl AutoUpgradeArgs {
    /// 启动期校验并解析后台自升级配置；未指定 `--auto-upgrade-manifest` 时拒绝孤立参数并返回 `Ok(None)`。
    pub(crate) fn resolve_config(
        &self,
        hub_db: &str,
        target_exe_override: Option<PathBuf>,
        target_triple_override: Option<String>,
    ) -> Result<Option<UpdateConfig>, String> {
        let manifest = self.auto_upgrade_manifest.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let pubkey = self.auto_upgrade_pubkey.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let pubkey_file = self.auto_upgrade_pubkey_file.as_deref().filter(|p| !p.as_os_str().is_empty());
        let state_dir_arg = self.auto_upgrade_state_dir.as_deref();

        let Some(manifest_url) = manifest else {
            if self.auto_upgrade_pubkey.is_some()
                || self.auto_upgrade_pubkey_file.is_some()
                || self.auto_upgrade_channel.is_some()
                || state_dir_arg.is_some()
                || self.auto_upgrade_allow_insecure_http
            {
                return Err("--auto-upgrade-* 参数需要配合 --auto-upgrade-manifest 使用".into());
            }
            let _ = parse_check_interval(&self.auto_upgrade_interval, false).map_err(|e| format!("--auto-upgrade-interval：{e}"))?;
            return Ok(None);
        };

        let channel_raw = self.auto_upgrade_channel.as_deref().unwrap_or(DEFAULT_CHANNEL);
        let channel = validate_channel(channel_raw).map_err(|e| format!("--auto-upgrade-channel：{e}"))?;
        parse_http_url(manifest_url, self.auto_upgrade_allow_insecure_http).map_err(|e| format!("--auto-upgrade-manifest 非法：{e}"))?;
        let trusted_keys = resolve_trusted_keys(pubkey, pubkey_file, None, "--auto-upgrade-pubkey", "--auto-upgrade-pubkey-file")
            .map_err(|e| e.to_string())?;
        let interval = parse_check_interval(&self.auto_upgrade_interval, self.auto_upgrade_allow_insecure_http)
            .map_err(|e| format!("--auto-upgrade-interval：{e}"))?;

        let state_dir = match state_dir_arg {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            Some(_) => return Err("--auto-upgrade-state-dir 不能为空".into()),
            None => {
                let db_parent = Path::new(hub_db).parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
                db_parent.join("upgrade")
            }
        };
        let target_exe = match target_exe_override {
            Some(p) => p,
            None => std::env::current_exe().map_err(|e| format!("获取当前 pa-hub 可执行文件路径失败：{e}"))?,
        };
        let target_key = resolve_artifact_key(COMPONENT_NAME, target_triple_override.as_deref()).map_err(|e| e.to_string())?;

        let mut cfg = UpdateConfig::new(crate::HUB_VERSION, manifest_url, trusted_keys, target_exe, state_dir);
        cfg.target_triple = Some(target_key);
        cfg.expected_channel = Some(channel);
        cfg.supported_protocol_version = Some(HUB_PROTOCOL_VERSION);
        cfg.check_interval = interval;
        cfg.backoff_base = interval.min(DEFAULT_BACKOFF_BASE);
        cfg.backoff_max = interval.max(DEFAULT_BACKOFF_MAX);
        cfg.http = HttpClientConfig { allow_insecure_loopback_http: self.auto_upgrade_allow_insecure_http, ..HttpClientConfig::default() };
        Ok(Some(cfg))
    }
}

/// 挂在 `App` 上的自升级运行时槽位（仅在启用 `auto-upgrade` 特性时存在）。
#[cfg(feature = "auto-upgrade")]
pub(crate) struct UpgradeSlot {
    coordinator: Option<Arc<UpdateCoordinator>>,
    restart: RwLock<Option<CancellationToken>>,
}

#[cfg(feature = "auto-upgrade")]
impl UpgradeSlot {
    pub(crate) fn from_args(
        args: &AutoUpgradeArgs,
        hub_db: &str,
        target_exe_override: Option<PathBuf>,
        target_triple_override: Option<String>,
    ) -> Result<Self, String> {
        let cfg = args.resolve_config(hub_db, target_exe_override, target_triple_override)?;
        let coordinator = match cfg {
            Some(c) => Some(Arc::new(UpdateCoordinator::new(c).map_err(|e| format!("初始化自升级协调器失败：{e}"))?)),
            None => None,
        };
        Ok(Self { coordinator, restart: RwLock::new(None) })
    }

    pub(crate) fn start_background(&self, stop: CancellationToken, restart: CancellationToken) -> Option<JoinHandle<()>> {
        let coord = self.coordinator.clone()?;
        if let Ok(mut g) = self.restart.write() {
            *g = Some(restart.clone());
        }
        Some(coord.spawn_background(stop, restart))
    }

    pub(crate) fn coordinator(&self) -> Option<&Arc<UpdateCoordinator>> {
        self.coordinator.as_ref()
    }

    /// 延迟短暂窗口后触发 `upgrade_restart.cancel()`，确保 `/hub/upgrade` HTTP 200 响应先刷出再优雅停机。
    pub(crate) fn schedule_restart(&self, delay: Duration) -> bool {
        let token = self.restart.read().ok().and_then(|g| g.clone());
        let Some(tok) = token else {
            return false;
        };
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            tok.cancel();
        });
        true
    }
}

/// 独立管理口 `GET`/`HEAD /hub/version`：返回当前版本与自升级状态快照（严禁挂到主路由或直连路由）。
pub(crate) async fn admin_hub_version(State(app): State<Arc<App>>, method: Method, RawQuery(q): RawQuery, headers: HeaderMap) -> Response {
    if !(method == Method::GET || method == Method::HEAD) {
        return not_found().await;
    }
    if !app.auth_admin(&headers, q.as_deref()) {
        return forbidden_no_store();
    }

    #[cfg(feature = "auto-upgrade")]
    let body = if let Some(coord) = app.upgrade.coordinator() {
        let snap = coord.status().await;
        serde_json::json!({
            "version": crate::HUB_VERSION,
            "auto_upgrade_enabled": true,
            "status": snap,
        })
    } else {
        serde_json::json!({
            "version": crate::HUB_VERSION,
            "auto_upgrade_enabled": false,
            "status": serde_json::Value::Null,
        })
    };

    #[cfg(not(feature = "auto-upgrade"))]
    let body = serde_json::json!({
        "version": crate::HUB_VERSION,
        "auto_upgrade_enabled": false,
        "status": serde_json::Value::Null,
    });

    if method == Method::HEAD {
        return empty_json_no_store(StatusCode::OK);
    }
    json_no_store(StatusCode::OK, body)
}

/// 独立管理口 `POST /hub/upgrade`：按需触发一次签名自升级并在原子替换后排程优雅停机（未配置时返回 `503`）。
pub(crate) async fn admin_hub_upgrade(State(app): State<Arc<App>>, method: Method, RawQuery(q): RawQuery, headers: HeaderMap) -> Response {
    if method != Method::POST {
        return not_found().await;
    }
    if !app.auth_admin(&headers, q.as_deref()) {
        return forbidden_no_store();
    }
    if app.stopping.load(Ordering::SeqCst) {
        return json_no_store(StatusCode::SERVICE_UNAVAILABLE, serde_json::json!({"ok": false, "error": "shutting_down"}));
    }

    #[cfg(feature = "auto-upgrade")]
    {
        let Some(coord) = app.upgrade.coordinator() else {
            return json_no_store(
                StatusCode::SERVICE_UNAVAILABLE,
                serde_json::json!({"ok": false, "error": "auto_upgrade_not_configured"}),
            );
        };
        match coord.check_and_apply(None).await {
            Ok(ApplyOutcome::UpToDate { current, latest }) => {
                let pending = coord.status().await.applied_pending_restart;
                json_no_store(
                    StatusCode::OK,
                    serde_json::json!({
                        "ok": true,
                        "status": if pending { "pending_restart" } else { "up_to_date" },
                        "current_version": current.to_string(),
                        "latest_version": latest.to_string(),
                        "restart_scheduled": false,
                        "pending_restart": pending,
                    }),
                )
            }
            Ok(ApplyOutcome::Applied { previous, new_version, .. }) => {
                app.ev.log("upgrade_applied", fields! {"from" => previous.to_string(), "to" => new_version.to_string()});
                let restart_scheduled = app.upgrade.schedule_restart(Duration::from_millis(50));
                json_no_store(
                    StatusCode::OK,
                    serde_json::json!({
                        "ok": true,
                        "status": "applied",
                        "previous_version": previous.to_string(),
                        "new_version": new_version.to_string(),
                        "restart_scheduled": restart_scheduled,
                        "pending_restart": true,
                    }),
                )
            }
            Err(e) => json_no_store(StatusCode::BAD_GATEWAY, serde_json::json!({"ok": false, "error": e.to_string()})),
        }
    }

    #[cfg(not(feature = "auto-upgrade"))]
    {
        json_no_store(StatusCode::SERVICE_UNAVAILABLE, serde_json::json!({"ok": false, "error": "auto_upgrade_not_configured"}))
    }
}

/// 执行 `pa-hub upgrade` 一次性命令行操作（检查 / 应用 / 回滚）。
#[cfg(feature = "auto-upgrade")]
pub(crate) async fn run_cli(args: HubUpgradeArgs) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("获取当前 pa-hub 可执行文件路径失败：{e}"))?;
    let state_dir = resolve_cli_state_dir(args.state_dir)?;

    if args.rollback {
        let outcome = rollback_executable(&exe, &RollbackOptions::default()).await.map_err(|e| format!("回滚失败：{e}"))?;
        let current_ver = SemVer::parse(crate::HUB_VERSION).map_err(|e| e.to_string())?;
        let _state = record_rollback_outcome(&state_dir, outcome.smoke_output.as_deref(), Some(&current_ver))
            .map_err(|e| format!("保存自升级回滚状态失败：{e}"))?;
        println!("pa-hub 已从 {} 回滚到 {}", outcome.backup_exe.display(), outcome.target_exe.display());
        return Ok(());
    }

    let manifest_url = args.manifest_url.as_deref().map(str::trim).filter(|s| !s.is_empty()).ok_or("缺少 --manifest-url")?;
    let trusted_keys = resolve_trusted_keys(
        args.pubkey.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        args.pubkey_file.as_deref(),
        None,
        "--pubkey",
        "--pubkey-file",
    )
    .map_err(|e| e.to_string())?;
    let channel = validate_channel(&args.channel).map_err(|e| format!("--channel：{e}"))?;
    let target_key = resolve_artifact_key(COMPONENT_NAME, args.target.as_deref()).map_err(|e| e.to_string())?;

    let mut cfg = UpdateConfig::new(crate::HUB_VERSION, manifest_url, trusted_keys, exe, state_dir);
    cfg.target_triple = Some(target_key);
    cfg.expected_channel = Some(channel);
    cfg.supported_protocol_version = Some(HUB_PROTOCOL_VERSION);
    cfg.http = HttpClientConfig { allow_insecure_loopback_http: args.allow_insecure_loopback_http, ..HttpClientConfig::default() };

    let coord = UpdateCoordinator::new(cfg).map_err(|e| format!("初始化自升级协调器失败：{e}"))?;
    if args.check_only {
        match coord.check_once().await.map_err(|e| format!("检查更新失败：{e}"))? {
            CheckOutcome::UpToDate { current, latest } => {
                println!("pa-hub 已是最新版本：{current}（远端：{latest}）");
            }
            CheckOutcome::UpdateAvailable { current, latest, manifest, .. } => {
                println!("发现可用更新：{current} -> {latest}（channel={}，published_at={}）", manifest.channel, manifest.published_at);
            }
        }
        return Ok(());
    }

    match coord.check_and_apply(None).await.map_err(|e| format!("应用更新失败：{e}"))? {
        ApplyOutcome::UpToDate { current, latest } => {
            println!("pa-hub 已是最新版本：{current}（远端：{latest}）");
        }
        ApplyOutcome::Applied { previous, new_version, install } => {
            println!("pa-hub 自升级完成：{previous} -> {new_version}（目标={}，请重启服务生效）", install.target_exe.display());
        }
    }
    Ok(())
}

fn forbidden_no_store() -> Response {
    let mut r = http_error(StatusCode::FORBIDDEN, "forbidden");
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn empty_json_no_store(code: StatusCode) -> Response {
    let mut r = Response::new(Body::empty());
    *r.status_mut() = code;
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    r
}

fn json_no_store(code: StatusCode, val: serde_json::Value) -> Response {
    let mut bytes = serde_json::to_vec(&val).unwrap_or_else(|_| b"{\"ok\":false,\"error\":\"encode_failed\"}".to_vec());
    bytes.push(b'\n');
    let mut r = (code, bytes).into_response();
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    r
}

#[cfg(feature = "auto-upgrade")]
fn resolve_cli_state_dir(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(dir) = explicit {
        if dir.as_os_str().is_empty() {
            return Err("--state-dir 不能为空".into());
        }
        return Ok(dir);
    }
    derive_upgrade_state_dir(None, None, COMPONENT_NAME).map_err(|e| e.to_string())
}

#[cfg(all(test, feature = "auto-upgrade"))]
mod tests {
    use clap::Parser;
    use pa_updater::generate_keypair;

    use super::*;
    use crate::cli::Cli;

    #[test]
    fn auto_upgrade_args_conflicts_and_orphan_channel() {
        let kp = generate_keypair().expect("keygen");
        let pk = kp.public_key_hex();

        assert!(
            Cli::try_parse_from([
                "pa-hub",
                "serve",
                "--auto-upgrade-manifest",
                "https://releases.example.com/manifest.json",
                "--auto-upgrade-pubkey",
                &pk,
                "--auto-upgrade-pubkey-file",
                "/tmp/release.pub",
            ])
            .is_err(),
            "--auto-upgrade-pubkey 与 --auto-upgrade-pubkey-file 必须互斥"
        );

        let orphan_beta = AutoUpgradeArgs { auto_upgrade_channel: Some("beta".into()), ..AutoUpgradeArgs::default() };
        assert!(orphan_beta.resolve_config("/tmp/hub.db", None, None).is_err(), "无 manifest 时的孤立 --auto-upgrade-channel 必须报错");

        let orphan_stable = AutoUpgradeArgs { auto_upgrade_channel: Some("stable".into()), ..AutoUpgradeArgs::default() };
        assert!(
            orphan_stable.resolve_config("/tmp/hub.db", None, None).is_err(),
            "无 manifest 时显式传 --auto-upgrade-channel stable 也必须报错"
        );

        assert!(AutoUpgradeArgs::default().resolve_config("/tmp/hub.db", None, None).expect("default ok").is_none());
    }
}

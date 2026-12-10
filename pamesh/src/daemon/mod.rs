//! `pamesh daemon` 守护进程：双角色编排（成员运行时 + 隔离 Hub 工作者）、本机 UDS 接口与后台签名自升级。

pub mod api;
pub mod events;
pub mod hub_link;
pub mod live_roster;
pub mod policy;
pub mod runtime;

#[cfg(feature = "hub")]
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use pa_updater::UpdateConfig;
use pa_updater::cli_support::{parse_check_interval, resolve_artifact_key, resolve_trusted_keys};
use pa_updater::coordinator::UpdateCoordinator;
use tokio_util::sync::CancellationToken;

use crate::config::{PameshConfig, Role};
use crate::daemon::api::{HubStatusTracker, UdsApiServer};
use crate::daemon::runtime::MemberRuntime;
use crate::error::{PameshError, PameshResult};
#[cfg(feature = "hub")]
use crate::hub_worker::{EmbeddedHubConfig, spawn_isolated_hub, validate_embedded_hub_isolation};
use crate::paths::{default_api_socket_path, expand_tilde, upgrade_dir};

const UPGRADE_PUBKEY_ENV: &str = "PAMESH_RELEASE_PUBLIC_KEY";

/// 运行 `pamesh daemon` 直到收到退出信号或自升级触发重启。
pub async fn run_daemon(cfg: PameshConfig, exe_override: Option<PathBuf>, stop: CancellationToken) -> PameshResult<()> {
    cfg.validate()?;
    let exe_path = match exe_override {
        Some(p) => p,
        None => std::env::current_exe()?,
    };
    let state_dir = cfg.resolved_state_dir()?;
    let id_dir = cfg.resolved_identity_dir()?;
    let dev_dir = cfg.resolved_device_dir()?;

    let has_member = cfg.node.roles.contains(&Role::Member);
    let has_hub = cfg.node.roles.contains(&Role::Hub);

    if has_member && has_hub {
        eprintln!(
            "pamesh 提示：同一进程在当前用户权限下同时开启 member 与 hub 角色时，Hub 子进程无法进一步降权，且同一 UID 可访问本机 UDS 接口；若 Hub 面向公网，建议使用系统级双服务单元分别运行。"
        );
    }

    let hub_stop = stop.child_token();
    let (hub_tracker, hub_supervisor_task) =
        start_hub_supervisor_if_enabled(&cfg, &exe_path, &id_dir, &dev_dir, has_member, has_hub, &hub_stop).await?;

    let member_rt: Option<Arc<MemberRuntime>> = if has_member { Some(MemberRuntime::start(&cfg).await?) } else { None };

    let roles_str: Vec<String> = cfg
        .node
        .roles
        .iter()
        .map(|r| match r {
            Role::Member => "member".to_owned(),
            Role::Hub => "hub".to_owned(),
        })
        .collect();

    let api_server = match cfg.api.socket.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some("default") => Some(
            UdsApiServer::bind_with_limit(
                default_api_socket_path(&state_dir),
                roles_str,
                member_rt.clone(),
                hub_tracker,
                cfg.api.max_connections,
                stop.child_token(),
            )
            .await?,
        ),
        Some(raw) => {
            let p = expand_tilde(raw)?;
            Some(
                UdsApiServer::bind_with_limit(p, roles_str, member_rt.clone(), hub_tracker, cfg.api.max_connections, stop.child_token())
                    .await?,
            )
        }
        None => None,
    };

    let on_restart = CancellationToken::new();
    let upgrade_task = maybe_spawn_upgrade(&cfg, &state_dir, &exe_path, &stop, &on_restart)?;

    tokio::select! {
        _ = stop.cancelled() => {}
        _ = on_restart.cancelled() => {
            tracing::info!("background upgrade applied; shutting down daemon for restart");
        }
    }

    if let Some(srv) = api_server {
        srv.shutdown().await;
    }
    if let Some(rt) = member_rt {
        rt.shutdown(Duration::from_secs(3)).await;
    }
    hub_stop.cancel();
    if let Some(task) = hub_supervisor_task {
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
    }
    if let Some(ut) = upgrade_task {
        ut.abort();
        let _ = ut.await;
    }
    Ok(())
}

#[cfg(feature = "hub")]
fn spawn_hub_supervisor(cfg: EmbeddedHubConfig, tracker: HubStatusTracker, stop: CancellationToken) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut backoff = Duration::from_secs(1);
        loop {
            if stop.is_cancelled() {
                break;
            }
            let empty_id_dirs: [&Path; 0] = [];
            match spawn_isolated_hub(&cfg, &empty_id_dirs) {
                Ok(mut child) => {
                    tracker.set_running(true, None);
                    tokio::select! {
                        _ = stop.cancelled() => {
                            let _ = child.start_kill();
                            let _ = tokio::time::timeout(Duration::from_secs(3), child.wait()).await;
                            tracker.set_running(false, None);
                            break;
                        }
                        status = child.wait() => {
                            let msg = match status {
                                Ok(s) => format!("hub-worker 退出：{s}"),
                                Err(e) => format!("等待 hub-worker 失败：{e}"),
                            };
                            tracker.record_restart(msg);
                        }
                    }
                }
                Err(e) => {
                    tracker.record_restart(e.to_string());
                }
            }
            tokio::select! {
                _ = stop.cancelled() => break,
                _ = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    })
}

#[cfg(feature = "hub")]
async fn wait_local_hub_ready(listen: SocketAddr, stop: &CancellationToken, timeout: Duration) {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline && !stop.is_cancelled() {
        if tokio::net::TcpStream::connect(listen).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

fn maybe_spawn_upgrade(
    cfg: &PameshConfig,
    state_dir: &Path,
    exe_path: &Path,
    stop: &CancellationToken,
    on_restart: &CancellationToken,
) -> PameshResult<Option<tokio::task::JoinHandle<()>>> {
    let Some(manifest_url) = cfg.upgrade.manifest_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let pubkey_file = cfg.upgrade.pubkey_file.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(expand_tilde).transpose()?;
    let trusted = resolve_trusted_keys(
        cfg.upgrade.pubkey.as_deref(),
        pubkey_file.as_deref(),
        Some(UPGRADE_PUBKEY_ENV),
        "[upgrade].pubkey",
        "[upgrade].pubkey_file",
    )
    .map_err(|e| PameshError::Upgrade(e.to_string()))?;

    let interval = parse_check_interval(&cfg.upgrade.interval, false).map_err(|e| PameshError::Config(e.to_string()))?;
    let current_ver = crate::VERSION.strip_prefix('v').unwrap_or(crate::VERSION);
    let mut ucfg = UpdateConfig::new(current_ver, manifest_url, trusted, exe_path.to_path_buf(), upgrade_dir(state_dir));
    ucfg.target_triple = Some(resolve_artifact_key("pamesh", None).map_err(|e| PameshError::Upgrade(e.to_string()))?);
    ucfg.expected_channel = Some(cfg.upgrade.channel.clone());
    ucfg.supported_protocol_version = Some(pa_gate::link_protocol_version());
    ucfg.check_interval = interval;
    ucfg.auto_apply = cfg.upgrade.auto_apply;

    let coord = UpdateCoordinator::new(ucfg).map_err(|e| PameshError::Upgrade(e.to_string()))?;
    Ok(Some(Arc::new(coord).spawn_background(stop.clone(), on_restart.clone())))
}

#[cfg(feature = "hub")]
async fn start_hub_supervisor_if_enabled(
    cfg: &PameshConfig,
    exe_path: &Path,
    id_dir: &Path,
    dev_dir: &Path,
    has_member: bool,
    has_hub: bool,
    hub_stop: &CancellationToken,
) -> PameshResult<(HubStatusTracker, Option<tokio::task::JoinHandle<()>>)> {
    if !has_hub {
        return Ok((HubStatusTracker::disabled(), None));
    }
    let hr = cfg.hub_role.as_ref().ok_or_else(|| PameshError::Config("启用 hub 角色时必须提供 [hub_role]".into()))?;
    let hub_data_dir = cfg.resolved_hub_data_dir()?;
    let embedded = EmbeddedHubConfig::from_role_config(exe_path.to_path_buf(), hub_data_dir, hr)?;
    validate_embedded_hub_isolation(&embedded, &[id_dir, dev_dir])?;
    let listen_addr = embedded.listen;
    let tracker = HubStatusTracker::enabled(embedded.hub_id.clone(), listen_addr.to_string());
    let task = spawn_hub_supervisor(embedded, tracker.clone(), hub_stop.clone());
    if has_member {
        wait_local_hub_ready(listen_addr, hub_stop, Duration::from_secs(3)).await;
    }
    Ok((tracker, Some(task)))
}

#[cfg(not(feature = "hub"))]
async fn start_hub_supervisor_if_enabled(
    _cfg: &PameshConfig,
    _exe_path: &Path,
    _id_dir: &Path,
    _dev_dir: &Path,
    _has_member: bool,
    has_hub: bool,
    _hub_stop: &CancellationToken,
) -> PameshResult<(HubStatusTracker, Option<tokio::task::JoinHandle<()>>)> {
    if has_hub {
        return Err(PameshError::Daemon("当前构建未启用 hub 特性，无法以 hub 角色启动".into()));
    }
    Ok((HubStatusTracker::disabled(), None))
}

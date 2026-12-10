//! 本机 Unix 域套接字（UDS）控制与数据接口服务端。
//!
//! 线格式：4 字节大端无符号长度前缀 + UTF-8 JSON 控制帧（单帧上限 64 KiB）；
//! 当 `open` 建链成功或 `serve` 收到并接受对端请求后，控制帧立即结束并切为原始全双工字节流。

use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{broadcast, mpsc};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::daemon::events::API_VERSION;
use crate::daemon::runtime::{MemberRuntime, PingRunOpts};
use crate::error::{PameshError, PameshResult};
use crate::mgmt::fs_io::sanitize_display;

/// 单条 UDS 控制帧最大字节数（64 KiB）。
pub const MAX_CTRL_FRAME_BYTES: usize = 64 * 1024;
const DEFAULT_MAX_ACTIVE_API_CONNS: usize = 512;
const MAX_ACCEPT_RESULT_BYTES: usize = 8192;

/// Hub 工作者守护状态只读摘要（供 UDS `status` 汇报）。
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct HubWorkerStatusSnapshot {
    pub enabled: bool,
    pub running: bool,
    pub hub_id: Option<String>,
    pub listen: Option<String>,
    pub restarts: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// 共享的 Hub 工作者状态跟踪器（锁中毒时保持 fail-closed 安全默认值）。
#[derive(Clone, Default)]
pub struct HubStatusTracker {
    inner: Arc<Mutex<HubWorkerStatusSnapshot>>,
}

impl HubStatusTracker {
    pub fn disabled() -> Self {
        Self::default()
    }

    pub fn enabled(hub_id: String, listen: String) -> Self {
        Self {
            inner: Arc::new(Mutex::new(HubWorkerStatusSnapshot {
                enabled: true,
                running: false,
                hub_id: Some(hub_id),
                listen: Some(listen),
                restarts: 0,
                last_error: None,
            })),
        }
    }

    pub fn set_running(&self, running: bool, last_error: Option<String>) {
        if let Ok(mut g) = self.inner.lock() {
            g.running = running;
            g.last_error = last_error;
        }
    }

    pub fn record_restart(&self, err: String) {
        if let Ok(mut g) = self.inner.lock() {
            g.running = false;
            g.restarts = g.restarts.saturating_add(1);
            g.last_error = Some(err);
        }
    }

    pub fn snapshot(&self) -> HubWorkerStatusSnapshot {
        match self.inner.lock() {
            Ok(g) => g.clone(),
            Err(_) => HubWorkerStatusSnapshot {
                enabled: true,
                running: false,
                hub_id: None,
                listen: None,
                restarts: 0,
                last_error: Some("状态锁中毒".into()),
            },
        }
    }
}

/// 读取一条带 4 字节大端长度前缀的 JSON 控制帧（EOF 返回 `Ok(None)`）。
pub async fn read_ctrl_frame(stream: &mut UnixStream) -> PameshResult<Option<Value>> {
    let mut len_buf = [0u8; 4];
    match stream.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(PameshError::Api(format!("读取 UDS 帧头失败：{e}"))),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_CTRL_FRAME_BYTES {
        return Err(PameshError::Api(format!("UDS 控制帧长度非法：{len}（允许 1..={MAX_CTRL_FRAME_BYTES}）")));
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await.map_err(|e| PameshError::Api(format!("读取 UDS 帧体失败：{e}")))?;
    let val: Value = serde_json::from_slice(&body).map_err(|e| PameshError::Api(format!("UDS JSON 解码失败：{e}")))?;
    Ok(Some(val))
}

/// 写入一条带 4 字节大端长度前缀的 JSON 控制帧并刷新。
pub async fn write_ctrl_frame(stream: &mut UnixStream, val: &Value) -> PameshResult<()> {
    let bytes = serde_json::to_vec(val)?;
    if bytes.is_empty() || bytes.len() > MAX_CTRL_FRAME_BYTES {
        return Err(PameshError::Api(format!("待发送的 UDS 控制帧长度越界：{}", bytes.len())));
    }
    let hdr = (bytes.len() as u32).to_be_bytes();
    stream.write_all(&hdr).await.map_err(|e| PameshError::Api(format!("写入 UDS 帧头失败：{e}")))?;
    stream.write_all(&bytes).await.map_err(|e| PameshError::Api(format!("写入 UDS 帧体失败：{e}")))?;
    stream.flush().await.map_err(|e| PameshError::Api(format!("刷新 UDS 流失败：{e}")))?;
    Ok(())
}

/// 本机 UDS API 监听句柄，退出时负责摘除套接字文件。
pub struct UdsApiServer {
    path: PathBuf,
    task: JoinHandle<()>,
}

impl UdsApiServer {
    /// 使用默认并发上限绑定 `0600` UDS 套接字并启动接入循环。
    pub async fn bind(
        path: PathBuf,
        roles: Vec<String>,
        member: Option<Arc<MemberRuntime>>,
        hub_status: HubStatusTracker,
        stop: CancellationToken,
    ) -> PameshResult<Self> {
        Self::bind_with_limit(path, roles, member, hub_status, DEFAULT_MAX_ACTIVE_API_CONNS, stop).await
    }

    /// 安全绑定 `0600` UDS 套接字（拒绝符号链接或覆盖正活跃实例）并按指定并发上限启动接入循环。
    pub async fn bind_with_limit(
        path: PathBuf,
        roles: Vec<String>,
        member: Option<Arc<MemberRuntime>>,
        hub_status: HubStatusTracker,
        max_connections: usize,
        stop: CancellationToken,
    ) -> PameshResult<Self> {
        let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
            return Err(PameshError::Config(format!("UDS 路径 {:?} 缺少父目录", path.display())));
        };
        let _ = pa_fs_sec::ensure_dir_0700(parent)?;

        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                let ft = meta.file_type();
                if ft.is_symlink() {
                    return Err(PameshError::InsecureFile(format!("拒绝使用符号链接作为 UDS 套接字：{}", path.display())));
                }
                if !ft.is_socket() {
                    return Err(PameshError::InsecureFile(format!("UDS 路径已存在非套接字对象：{}", path.display())));
                }
                if UnixStream::connect(&path).await.is_ok() {
                    return Err(PameshError::Daemon(format!("本机 UDS 接口 {} 正被另一守护进程占用", path.display())));
                }
                fs::remove_file(&path).map_err(|e| PameshError::io(format!("清理陈旧 UDS 套接字 {}", path.display()), e))?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(PameshError::io(format!("检查 UDS 套接字 {}", path.display()), e)),
        }

        let listener = UnixListener::bind(&path).map_err(|e| PameshError::io(format!("绑定 UDS {}", path.display()), e))?;
        fs::set_permissions(&path, Permissions::from_mode(0o600))
            .map_err(|e| PameshError::io(format!("收紧 UDS 权限 {}", path.display()), e))?;

        let sem = Arc::new(tokio::sync::Semaphore::new(max_connections.clamp(16, 4096)));
        let roles = Arc::new(roles);
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop.cancelled() => break,
                    acc = listener.accept() => match acc {
                        Ok((stream, _)) => {
                            let Ok(permit) = sem.clone().try_acquire_owned() else {
                                drop(stream);
                                continue;
                            };
                            let roles = roles.clone();
                            let member = member.clone();
                            let hub_status = hub_status.clone();
                            let child_stop = stop.child_token();
                            tokio::spawn(async move {
                                let _permit = permit;
                                if let Err(e) = handle_connection(stream, roles, member, hub_status, child_stop).await {
                                    tracing::debug!(error = %e, "uds client connection ended");
                                }
                            });
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "uds accept failed");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        });

        Ok(Self { path, task })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 停止监听并清理本机 UDS 套接字文件。
    pub async fn shutdown(self) {
        self.task.abort();
        let _ = self.task.await;
        if let Ok(meta) = fs::symlink_metadata(&self.path)
            && meta.file_type().is_socket()
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
enum ApiRequest {
    Status,
    Peers,
    Roster,
    #[serde(rename = "link_status")]
    LinkStatus {
        #[serde(default)]
        peer: Option<String>,
    },
    Events,
    Ping {
        peer: String,
        #[serde(default)]
        count: Option<u64>,
        #[serde(default = "default_interval_ms")]
        interval_ms: u64,
        #[serde(default)]
        until_direct: bool,
        #[serde(default = "default_timeout_ms")]
        timeout_ms: u64,
    },
    Open {
        peer: String,
        service: String,
        #[serde(default)]
        params: Option<Value>,
    },
    Serve {
        service: String,
        #[serde(default)]
        class: Option<String>,
        #[serde(default)]
        manual_accept: bool,
    },
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "lowercase")]
enum ServeDecision {
    Accept {
        #[serde(default)]
        result: Option<Value>,
    },
    Reject {
        reason: String,
    },
}

fn default_interval_ms() -> u64 {
    200
}

fn default_timeout_ms() -> u64 {
    30_000
}

fn decode_payload_json(bytes: &[u8]) -> Value {
    if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice::<Value>(bytes).unwrap_or_else(|_| Value::String(String::from_utf8_lossy(bytes).into_owned()))
    }
}

fn valid_reject_reason(reason: &str) -> bool {
    !reason.is_empty() && reason.len() <= 64 && reason.bytes().all(|b| b.is_ascii_graphic())
}

async fn write_err(stream: &mut UnixStream, code: &str, msg: impl Into<String>) -> PameshResult<()> {
    write_ctrl_frame(stream, &json!({ "ok": false, "code": code, "error": msg.into() })).await
}

async fn write_pamesh_err(stream: &mut UnixStream, err: &PameshError) -> PameshResult<()> {
    write_err(stream, err.api_error_code(), err.to_string()).await
}

async fn handle_connection(
    mut stream: UnixStream,
    roles: Arc<Vec<String>>,
    member: Option<Arc<MemberRuntime>>,
    hub_status: HubStatusTracker,
    stop: CancellationToken,
) -> PameshResult<()> {
    let Some(raw) = tokio::time::timeout(Duration::from_secs(10), read_ctrl_frame(&mut stream))
        .await
        .map_err(|_| PameshError::Timeout("读取 UDS 控制请求超时".into()))??
    else {
        return Ok(());
    };
    let req: ApiRequest = match serde_json::from_value(raw) {
        Ok(r) => r,
        Err(e) => {
            let _ = write_err(&mut stream, "invalid_arg", format!("请求格式无效：{e}")).await;
            return Ok(());
        }
    };

    match req {
        ApiRequest::Status => {
            let member_json = match &member {
                Some(rt) => match rt.status_snapshot() {
                    Ok(s) => serde_json::to_value(s)?,
                    Err(e) => {
                        let _ = write_pamesh_err(&mut stream, &e).await;
                        return Ok(());
                    }
                },
                None => Value::Null,
            };
            let resp = json!({
                "ok": true,
                "api_version": API_VERSION,
                "version": crate::VERSION,
                "roles": *roles,
                "member": member_json,
                "hub_worker": hub_status.snapshot(),
            });
            write_ctrl_frame(&mut stream, &resp).await?;
        }
        ApiRequest::Peers => {
            let Some(rt) = member else {
                write_err(&mut stream, "daemon_error", "本节点未启用 member 角色").await?;
                return Ok(());
            };
            match rt.peers_snapshot().await {
                Ok(peers) => write_ctrl_frame(&mut stream, &json!({ "ok": true, "peers": peers })).await?,
                Err(e) => write_pamesh_err(&mut stream, &e).await?,
            }
        }
        ApiRequest::Roster => {
            let Some(rt) = member else {
                write_err(&mut stream, "daemon_error", "本节点未启用 member 角色").await?;
                return Ok(());
            };
            match rt.roster_snapshot() {
                Ok(roster) => write_ctrl_frame(&mut stream, &json!({ "ok": true, "roster": roster })).await?,
                Err(e) => write_pamesh_err(&mut stream, &e).await?,
            }
        }
        ApiRequest::LinkStatus { peer } => {
            let Some(rt) = member else {
                write_err(&mut stream, "daemon_error", "本节点未启用 member 角色").await?;
                return Ok(());
            };
            match rt.link_status_snapshot(peer.as_deref()) {
                Ok(snap) => write_ctrl_frame(&mut stream, &snap).await?,
                Err(e) => write_pamesh_err(&mut stream, &e).await?,
            }
        }
        ApiRequest::Events => {
            let Some(rt) = member else {
                write_err(&mut stream, "daemon_error", "本节点未启用 member 角色").await?;
                return Ok(());
            };
            handle_events_stream(&mut stream, &rt, stop).await?;
        }
        ApiRequest::Ping { peer, count, interval_ms, until_direct, timeout_ms } => {
            let Some(rt) = member else {
                write_err(&mut stream, "daemon_error", "本节点未启用 member 角色").await?;
                return Ok(());
            };
            let resolved_count = count.unwrap_or(if until_direct { 0 } else { 10 });
            let opts = PingRunOpts {
                count: resolved_count,
                interval: Duration::from_millis(interval_ms.clamp(1, 60_000)),
                until_direct,
                timeout: Duration::from_millis(timeout_ms.clamp(100, 3_600_000)),
            };
            let (tx, mut rx) = mpsc::unbounded_channel::<Value>();
            let ping_fut = rt.ping_peer(&peer, opts, move |ev| {
                let _ = tx.send(ev);
            });
            tokio::pin!(ping_fut);
            let mut ping_res = None;
            loop {
                tokio::select! {
                    biased;
                    ev_opt = rx.recv() => match ev_opt {
                        Some(ev) => write_ctrl_frame(&mut stream, &ev).await?,
                        None => break,
                    },
                    res = &mut ping_fut, if ping_res.is_none() => {
                        ping_res = Some(res);
                        break;
                    }
                }
            }
            while let Ok(ev) = rx.try_recv() {
                write_ctrl_frame(&mut stream, &ev).await?;
            }
            match ping_res {
                Some(Ok(summary)) => write_ctrl_frame(&mut stream, &summary).await?,
                Some(Err(e)) => write_pamesh_err(&mut stream, &e).await?,
                None => {
                    let res = ping_fut.await;
                    match res {
                        Ok(summary) => write_ctrl_frame(&mut stream, &summary).await?,
                        Err(e) => write_pamesh_err(&mut stream, &e).await?,
                    }
                }
            }
        }
        ApiRequest::Open { peer, service, params } => {
            let Some(rt) = member else {
                write_err(&mut stream, "daemon_error", "本节点未启用 member 角色").await?;
                return Ok(());
            };
            // `pa-gate` 要求非空 open params 必须是合法 UTF-8 JSON，统一序列化 JSON Value
            let param_bytes = match params {
                None | Some(Value::Null) => Vec::new(),
                Some(other) => serde_json::to_vec(&other)?,
            };
            match rt.open_channel(&peer, &service, &param_bytes).await {
                Ok(mut ch) => {
                    let result_val = decode_payload_json(ch.data());
                    let link_val = rt.peer_link_json(&peer).unwrap_or(Value::Null);
                    write_ctrl_frame(
                        &mut stream,
                        &json!({
                            "ok": true,
                            "peer": sanitize_display(&peer),
                            "service": service,
                            "result": result_val,
                            "link": link_val,
                        }),
                    )
                    .await?;
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut ch).await;
                }
                Err(e) => write_pamesh_err(&mut stream, &e).await?,
            }
        }
        ApiRequest::Serve { service, class, manual_accept } => {
            let Some(rt) = member else {
                write_err(&mut stream, "daemon_error", "本节点未启用 member 角色").await?;
                return Ok(());
            };
            handle_serve_request(stream, rt, service, class, manual_accept, stop).await?;
        }
    }
    Ok(())
}

async fn handle_events_stream(stream: &mut UnixStream, rt: &MemberRuntime, stop: CancellationToken) -> PameshResult<()> {
    let mut rx = rt.subscribe_events();
    let snap = rt.events_snapshot_json()?;
    write_ctrl_frame(stream, &snap).await?;

    let mut eof_buf = [0u8; 1];
    loop {
        tokio::select! {
            _ = stop.cancelled() => break,
            read_res = stream.read(&mut eof_buf) => {
                if matches!(read_res, Ok(0) | Err(_)) {
                    break;
                }
            }
            ev = rx.recv() => match ev {
                Ok(event) => {
                    let mut frame = serde_json::to_value(&event)?;
                    if let Some(obj) = frame.as_object_mut() {
                        obj.insert("ok".into(), Value::Bool(true));
                    }
                    write_ctrl_frame(stream, &frame).await?;
                }
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    let mut resync = rt.events_snapshot_json()?;
                    if let Some(obj) = resync.as_object_mut() {
                        obj.insert("lagged".into(), json!(skipped));
                    }
                    write_ctrl_frame(stream, &resync).await?;
                }
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    }
    Ok(())
}

async fn handle_serve_request(
    mut stream: UnixStream,
    rt: Arc<MemberRuntime>,
    service: String,
    class: Option<String>,
    manual_accept: bool,
    stop: CancellationToken,
) -> PameshResult<()> {
    let (rx, guard, require_fresh) = match rt.register_serve_waiter(&service, class.as_deref()) {
        Ok(triple) => triple,
        Err(e) => {
            write_pamesh_err(&mut stream, &e).await?;
            return Ok(());
        }
    };
    write_ctrl_frame(&mut stream, &json!({ "ok": true, "event": "listening", "service": service })).await?;

    let mut eof_buf = [0u8; 1];
    let req = tokio::select! {
        _ = stop.cancelled() => return Ok(()),
        res = rx => match res {
            Ok(r) => r,
            Err(_) => {
                let _ = write_err(&mut stream, "closed", "服务监听已关闭").await;
                return Ok(());
            }
        },
        read_res = stream.read(&mut eof_buf) => {
            let _ = read_res;
            return Ok(());
        }
    };
    drop(guard);

    let peer_cid = sanitize_display(&req.peer().cid);
    let peer_fpr_short = req.peer().fpr.short();
    let peer_fpr_hex = req.peer().fpr.to_hex();
    let peer_kind = req.peer().kind.as_str().to_owned();
    let peer_person = rt.resolve_peer_person(&req.peer().fpr);
    let svc_name = req.service().as_str().to_owned();
    let params_val = decode_payload_json(req.params());
    let roster_state = format!("{:?}", rt.effective_roster_state());

    let incoming_frame = json!({
        "ok": true,
        "event": "incoming",
        "peer": peer_cid,
        "fpr": peer_fpr_short,
        "fpr_hex": peer_fpr_hex,
        "kind": peer_kind,
        "person": peer_person,
        "service": svc_name,
        "params": params_val,
        "roster_state": roster_state,
    });

    if !manual_accept {
        if require_fresh && let Err(e) = rt.check_fresh_roster() {
            let _ = req.reject("stale");
            write_pamesh_err(&mut stream, &e).await?;
            return Ok(());
        }
        match req.accept(b"").await {
            Ok(mut ch) => {
                write_ctrl_frame(&mut stream, &incoming_frame).await?;
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut ch).await;
            }
            Err(e) => write_pamesh_err(&mut stream, &PameshError::Gate(e)).await?,
        }
        return Ok(());
    }

    write_ctrl_frame(&mut stream, &incoming_frame).await?;
    let decision_raw = tokio::select! {
        _ = stop.cancelled() => {
            let _ = req.reject("unavailable");
            return Ok(());
        }
        res = tokio::time::timeout(Duration::from_secs(10), read_ctrl_frame(&mut stream)) => match res {
            Ok(Ok(Some(v))) => v,
            _ => {
                let _ = req.reject("unavailable");
                return Ok(());
            }
        }
    };
    let decision: ServeDecision = match serde_json::from_value(decision_raw) {
        Ok(d) => d,
        Err(e) => {
            let _ = req.reject("unavailable");
            let _ = write_err(&mut stream, "invalid_arg", format!("决策帧格式无效：{e}")).await;
            return Ok(());
        }
    };

    match decision {
        ServeDecision::Accept { result } => {
            let result_bytes = match result {
                None | Some(Value::Null) => Vec::new(),
                Some(other) => serde_json::to_vec(&other)?,
            };
            if result_bytes.len() > MAX_ACCEPT_RESULT_BYTES {
                let _ = req.reject("unavailable");
                write_err(&mut stream, "invalid_arg", format!("accept result 超过 {MAX_ACCEPT_RESULT_BYTES} 字节上限")).await?;
                return Ok(());
            }
            if require_fresh && let Err(e) = rt.check_fresh_roster() {
                let _ = req.reject("stale");
                write_pamesh_err(&mut stream, &e).await?;
                return Ok(());
            }
            match req.accept(&result_bytes).await {
                Ok(mut ch) => {
                    write_ctrl_frame(&mut stream, &json!({ "ok": true, "event": "accepted" })).await?;
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut ch).await;
                }
                Err(e) => write_pamesh_err(&mut stream, &PameshError::Gate(e)).await?,
            }
        }
        ServeDecision::Reject { reason } => {
            let trimmed = reason.trim();
            if !valid_reject_reason(trimmed) {
                let _ = req.reject("unavailable");
                write_err(&mut stream, "invalid_arg", "reject reason 必须是 1..=64 字节 ASCII 可见字符").await?;
                return Ok(());
            }
            match req.reject(trimmed) {
                Ok(()) => write_ctrl_frame(&mut stream, &json!({ "ok": true, "event": "rejected", "reason": trimmed })).await?,
                Err(e) => write_pamesh_err(&mut stream, &PameshError::Gate(e)).await?,
            }
        }
    }
    Ok(())
}

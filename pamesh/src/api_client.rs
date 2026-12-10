//! 本机 Unix 域套接字（UDS）API 客户端，供 `pamesh status`、`pamesh ping` 及上层应用使用。

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::net::UnixStream;

use crate::cli_mgmt::{PingArgs, StatusArgs};
use crate::config::PameshConfig;
use crate::daemon::api::{read_ctrl_frame, write_ctrl_frame};
use crate::error::{PameshError, PameshResult};
use crate::paths::{default_api_socket_path, default_config_path, default_state_dir, expand_tilde};

fn decode_api_err(resp: &Value) -> PameshError {
    let msg = resp["error"].as_str().unwrap_or("未知错误").to_owned();
    match resp["code"].as_str() {
        Some(code) => PameshError::ApiCoded { code: code.to_owned(), message: msg },
        None => PameshError::Api(msg),
    }
}

/// 供 `serve_once` 返回的待接入等待器。
pub struct ServeSession {
    stream: UnixStream,
}

impl ServeSession {
    /// 等待下一个入站服务请求并完成控制帧切换，随后返回入站元数据与原始全双工字节流。
    pub async fn accept_incoming(mut self) -> PameshResult<(Value, UnixStream)> {
        let Some(resp) = read_ctrl_frame(&mut self.stream).await? else {
            return Err(PameshError::Api("等待入站请求期间 UDS 连接提前关闭".into()));
        };
        if !resp["ok"].as_bool().unwrap_or(false) {
            return Err(decode_api_err(&resp));
        }
        Ok((resp, self.stream))
    }
}

/// 两阶段 `serve_manual` 监听句柄（先接收 `incoming` 元数据再显式 `accept`/`reject`）。
pub struct ManualServeSession {
    stream: UnixStream,
}

impl ManualServeSession {
    /// 等待下一条入站请求并读取完整元数据帧。
    pub async fn next_incoming(mut self) -> PameshResult<(Value, PendingIncoming)> {
        let Some(resp) = read_ctrl_frame(&mut self.stream).await? else {
            return Err(PameshError::Api("等待入站请求期间 UDS 连接提前关闭".into()));
        };
        if !resp["ok"].as_bool().unwrap_or(false) {
            return Err(decode_api_err(&resp));
        }
        Ok((resp, PendingIncoming { stream: self.stream }))
    }
}

/// 待服务端应用决策的入站请求。
pub struct PendingIncoming {
    stream: UnixStream,
}

impl PendingIncoming {
    /// 携带可选 JSON `result` 接受入站流，确认后交出全双工字节流。
    pub async fn accept(mut self, result: Option<Value>) -> PameshResult<UnixStream> {
        let decision = json!({ "action": "accept", "result": result });
        write_ctrl_frame(&mut self.stream, &decision).await?;
        let Some(resp) = read_ctrl_frame(&mut self.stream).await? else {
            return Err(PameshError::Api("等待 accept 确认期间 UDS 连接提前关闭".into()));
        };
        if !resp["ok"].as_bool().unwrap_or(false) {
            return Err(decode_api_err(&resp));
        }
        Ok(self.stream)
    }

    /// 携带应用原因拒绝入站请求并结束控制连接。
    pub async fn reject(mut self, reason: &str) -> PameshResult<Value> {
        let decision = json!({ "action": "reject", "reason": reason });
        write_ctrl_frame(&mut self.stream, &decision).await?;
        let Some(resp) = read_ctrl_frame(&mut self.stream).await? else {
            return Err(PameshError::Api("等待 reject 确认期间 UDS 连接提前关闭".into()));
        };
        if !resp["ok"].as_bool().unwrap_or(false) {
            return Err(decode_api_err(&resp));
        }
        Ok(resp)
    }
}

/// UDS `events` 实时订阅流。
pub struct EventStream {
    stream: UnixStream,
}

impl EventStream {
    /// 读取下一条状态事件；守护进程有序关闭流时返回 `Ok(None)`。
    pub async fn next_event(&mut self) -> PameshResult<Option<Value>> {
        let Some(frame) = read_ctrl_frame(&mut self.stream).await? else {
            return Ok(None);
        };
        if !frame["ok"].as_bool().unwrap_or(false) {
            return Err(decode_api_err(&frame));
        }
        Ok(Some(frame))
    }
}

/// 已连接的 UDS 客户端。
pub struct UdsClient {
    stream: UnixStream,
}

impl UdsClient {
    /// 校验目标为非符号链接套接字并建连。
    pub async fn connect(path: &Path) -> PameshResult<Self> {
        let meta = fs::symlink_metadata(path).map_err(|e| PameshError::Api(format!("无法访问 UDS {}：{e}", path.display())))?;
        if meta.file_type().is_symlink() {
            return Err(PameshError::InsecureFile(format!("拒绝连接符号链接 UDS：{}", path.display())));
        }
        let stream =
            UnixStream::connect(path).await.map_err(|e| PameshError::Api(format!("连接本机守护进程 UDS {} 失败：{e}", path.display())))?;
        Ok(Self { stream })
    }

    /// 发送单次控制请求并读取响应帧。
    pub async fn request_json(&mut self, req: &Value) -> PameshResult<Value> {
        write_ctrl_frame(&mut self.stream, req).await?;
        let resp = read_ctrl_frame(&mut self.stream).await?.ok_or_else(|| PameshError::Api("守护进程提前关闭 UDS 连接".into()))?;
        if !resp["ok"].as_bool().unwrap_or(false) {
            return Err(decode_api_err(&resp));
        }
        Ok(resp)
    }

    /// 请求打开到对端的服务通道，同时返回含 `result` 与 `link` 的元数据响应帧及全双工流。
    pub async fn open_stream_with_meta(path: &Path, peer: &str, service: &str, params: Option<Value>) -> PameshResult<(Value, UnixStream)> {
        let mut client = Self::connect(path).await?;
        let req = json!({
            "op": "open",
            "peer": peer,
            "service": service,
            "params": params,
        });
        let meta = client.request_json(&req).await?;
        Ok((meta, client.stream))
    }

    /// 请求打开到对端的服务通道，完成握手帧后交出原始全双工 `UnixStream`。
    pub async fn open_stream(path: &Path, peer: &str, service: &str, params: Option<Value>) -> PameshResult<UnixStream> {
        let (_meta, stream) = Self::open_stream_with_meta(path, peer, service, params).await?;
        Ok(stream)
    }

    /// 注册一次兼容模式的自动接受入站等待器，校验 `listening` 确认帧后返回等待器会话。
    pub async fn serve_once(path: &Path, service: &str, class: &str) -> PameshResult<(Value, ServeSession)> {
        let mut client = Self::connect(path).await?;
        let req = json!({
            "op": "serve",
            "service": service,
            "class": class,
        });
        let listening = client.request_json(&req).await?;
        if listening["event"].as_str() != Some("listening") {
            return Err(PameshError::Api(format!("异常 serve 响应：{listening}")));
        }
        Ok((listening, ServeSession { stream: client.stream }))
    }

    /// 注册一次两阶段人工决策的入站等待器（`manual_accept = true`）。
    pub async fn serve_manual(path: &Path, service: &str, class: Option<&str>) -> PameshResult<(Value, ManualServeSession)> {
        let mut client = Self::connect(path).await?;
        let req = json!({
            "op": "serve",
            "service": service,
            "class": class,
            "manual_accept": true,
        });
        let listening = client.request_json(&req).await?;
        if listening["event"].as_str() != Some("listening") {
            return Err(PameshError::Api(format!("异常 serve 响应：{listening}")));
        }
        Ok((listening, ManualServeSession { stream: client.stream }))
    }

    /// 纯本地查询对端链路路由与延迟快照（不触发远端 Hub `who`）。
    pub async fn link_status(path: &Path, peer: Option<&str>) -> PameshResult<Value> {
        let mut client = Self::connect(path).await?;
        client.request_json(&json!({ "op": "link_status", "peer": peer })).await
    }

    /// 订阅守护进程实时状态事件，先返回首帧 `snapshot` 与后续事件流。
    pub async fn subscribe_events(path: &Path) -> PameshResult<(Value, EventStream)> {
        let mut client = Self::connect(path).await?;
        let snap = client.request_json(&json!({ "op": "events" })).await?;
        Ok((snap, EventStream { stream: client.stream }))
    }
}

/// 按优先级解析本机 API UDS 路径：`--socket` > 配置文件 `[api].socket` > 标准默认路径。
pub fn resolve_socket_path(explicit: Option<&Path>, cfg_path: Option<&Path>) -> PameshResult<PathBuf> {
    if let Some(p) = explicit {
        return Ok(p.to_path_buf());
    }
    let cfg = match cfg_path {
        Some(p) => Some(PameshConfig::load_file(p)?),
        None => {
            let def = default_config_path()?;
            if fs::symlink_metadata(&def).is_ok() { Some(PameshConfig::load_file(&def)?) } else { None }
        }
    };
    if let Some(c) = cfg {
        let state_dir = c.resolved_state_dir()?;
        match c.api.socket.as_deref().map(str::trim) {
            Some("") => return Err(PameshError::Api("配置中已禁用本机 API（[api].socket = \"\"）".into())),
            None | Some("default") => return Ok(default_api_socket_path(&state_dir)),
            Some(raw) => return expand_tilde(raw),
        }
    }
    let state_dir = default_state_dir()?;
    Ok(default_api_socket_path(&state_dir))
}

/// 执行 `pamesh status`：向本机守护进程 UDS 请求状态与对端路由视图并格式化输出。
pub async fn run_status_cmd(args: StatusArgs, config_path: Option<&Path>, json_mode: bool) -> PameshResult<()> {
    let sock = resolve_socket_path(args.socket.as_deref(), config_path)?;
    let mut client = UdsClient::connect(&sock).await?;
    let status = client.request_json(&json!({ "op": "status" })).await?;
    let peers = if status["member"].is_object() {
        let mut c2 = UdsClient::connect(&sock).await?;
        Some(c2.request_json(&json!({ "op": "peers" })).await?)
    } else {
        None
    };

    if json_mode {
        let merged = json!({
            "status": status,
            "peers": peers.as_ref().map(|p| &p["peers"]),
        });
        println!("{}", serde_json::to_string_pretty(&merged)?);
        return Ok(());
    }

    println!("pamesh 守护进程（v{}，UDS={}）", status["version"].as_str().unwrap_or("-"), sock.display());
    if let Some(hub) = status["hub_worker"].as_object()
        && hub.get("enabled").and_then(Value::as_bool).unwrap_or(false)
    {
        println!(
            "  Hub 工作者：running={} hub_id={} listen={} restarts={}",
            hub.get("running").and_then(Value::as_bool).unwrap_or(false),
            hub.get("hub_id").and_then(Value::as_str).unwrap_or("-"),
            hub.get("listen").and_then(Value::as_str).unwrap_or("-"),
            hub.get("restarts").and_then(Value::as_u64).unwrap_or(0),
        );
    }
    if let Some(m) = status["member"].as_object() {
        println!(
            "  成员运行时：cid={} kind={} fpr={} net_id={} 状态={} mounted={}",
            m.get("cid").and_then(Value::as_str).unwrap_or("-"),
            m.get("kind").and_then(Value::as_str).unwrap_or("-"),
            m.get("fpr").and_then(Value::as_str).unwrap_or("-"),
            m.get("net_id").and_then(Value::as_str).unwrap_or("-"),
            m.get("roster_state").and_then(Value::as_str).unwrap_or("-"),
            m.get("mounted").and_then(Value::as_bool).unwrap_or(false),
        );
        if let Some(hubs) = m.get("hubs").and_then(Value::as_array) {
            for h in hubs {
                println!(
                    "    Hub {}: connected={} active_path={}",
                    h["hub_id"].as_str().unwrap_or("-"),
                    h["connected"].as_bool().unwrap_or(false),
                    h["active_path"].as_str().unwrap_or("-"),
                );
            }
        }
    }
    if let Some(plist) = peers.as_ref().and_then(|p| p["peers"].as_array()) {
        println!("  对端（{}）：", plist.len());
        for p in plist {
            let route = p["link_path"].as_str().unwrap_or("-");
            let srtt = p["srtt_ms"].as_u64().map_or_else(|| "-".into(), |v| format!("{v}ms"));
            println!(
                "    {:<18} {:<7} {} route={:<12} srtt={}",
                p["cid"].as_str().unwrap_or("-"),
                p["kind"].as_str().unwrap_or("-"),
                p["fpr_short"].as_str().unwrap_or("-"),
                route,
                srtt
            );
        }
    }
    Ok(())
}

/// 执行 `pamesh ping`：通过本机守护进程 UDS 向对端发送往返探测并实时打印每跳路径与延迟。
pub async fn run_ping_cmd(args: PingArgs, ping_timeout: Duration, config_path: Option<&Path>, json_mode: bool) -> PameshResult<()> {
    let sock = resolve_socket_path(args.socket.as_deref(), config_path)?;
    let mut client = UdsClient::connect(&sock).await?;
    let resolved_count = args.count.unwrap_or(if args.until_direct { 0 } else { 10 });
    let req = json!({
        "op": "ping",
        "peer": args.peer,
        "count": resolved_count,
        "interval_ms": args.interval.as_millis().max(1) as u64,
        "until_direct": args.until_direct,
        "timeout_ms": ping_timeout.as_millis().clamp(100, 3_600_000) as u64,
    });
    write_ctrl_frame(&mut client.stream, &req).await?;

    let mut events = Vec::new();
    let final_summary = loop {
        let Some(frame) = read_ctrl_frame(&mut client.stream).await? else {
            return Err(PameshError::Api("ping 尚未结束前 UDS 连接已关闭".into()));
        };
        if !frame["ok"].as_bool().unwrap_or(false) && frame["event"].as_str() != Some("done") {
            let msg = frame["error"].as_str().unwrap_or("ping 失败");
            return Err(PameshError::Api(msg.to_owned()));
        }
        match frame["event"].as_str() {
            Some("pong") => {
                if json_mode {
                    events.push(frame);
                } else {
                    println!(
                        "seq={} peer={} route={} rtt={}ms",
                        frame["seq"].as_u64().unwrap_or(0),
                        frame["peer"].as_str().unwrap_or("-"),
                        frame["route"].as_str().unwrap_or("-"),
                        frame["rtt_ms"].as_f64().unwrap_or(0.0),
                    );
                }
            }
            Some("done") => break frame,
            _ => {}
        }
    };

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&json!({ "pongs": events, "summary": final_summary }))?);
    } else {
        println!(
            "汇总：sent={} received={} direct={} route={} avg_rtt={:?}",
            final_summary["sent"].as_u64().unwrap_or(0),
            final_summary["received"].as_u64().unwrap_or(0),
            final_summary["direct"].as_bool().unwrap_or(false),
            final_summary["route"].as_str().unwrap_or("-"),
            final_summary["avg_rtt_ms"],
        );
    }
    if final_summary["ok"].as_bool().unwrap_or(false) {
        Ok(())
    } else {
        Err(PameshError::Api("ping 未达目标（超时或未升上直连）".into()))
    }
}

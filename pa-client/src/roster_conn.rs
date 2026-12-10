//! 独立只读 `/hub?mode=roster` 名册连接：每网 1 条连向名册 home Hub。
//!
//! 设计要点（`docs/specs/e2e.md` §4.2）：
//! - **绝不独立探路**：通过 `tokio::sync::watch::Receiver<Option<Path>>` 跟随主连接选出的 `SelectedPath`；
//! - **强制 PAR2 认证**：仅接受 `MemberAuth::is_par2()`（`pa/hub-auth/v2`，`PurposeV2::HubRoster`），严禁降级 `plain()`；
//! - **连续序号防跳号与断线续订**：跨重连维护本进程连续确认的 `confirmed_seq`（首次启动从 0 重放，重连从 `confirmed_seq`
//!   续订避免打回 `Behind`），严格要求 `seq == confirmed_seq + 1`（跳号或 `cursor_ahead` 立即重连同步）；
//! - **凭据故障精确轮换**：遇 `4401 revoked` / `403 auth member` 按失败凭据的 `fpr` 精确标记并切至下一份存活凭据；
//! - **写超时与关流超时**：全部上行发送与关闭帧均套超时，防止黑洞连接挂死切路、`kick()` 或 `shutdown()`。

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use pa_proto::down::Down;
use pa_proto::{Up, up};
use tokio::sync::{Notify, mpsc, watch};
use tokio::time::Instant;
use tokio_rustls::rustls;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_util::sync::CancellationToken;

use crate::auth::{DialPurpose, MemberAuth, Mode as AuthMode, with_query};
use crate::dial::{DialError, DialOpts, default_tls};
use crate::mailbox::Msg;
use crate::path::{Path, Token};

const BACKOFF_MIN: Duration = Duration::from_millis(500);
const BACKOFF_MAX: Duration = Duration::from_secs(30);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const CLOSE_TIMEOUT: Duration = Duration::from_millis(500);
const EVENT_QUEUE: usize = 512;

/// 一组可用于 `/hub?mode=roster` 认证的本机身份凭据（必须为 PAR2 `MemberAuth::new_par2`）。
#[derive(Clone, Debug)]
pub struct RosterCred {
    pub cid: String,
    pub auth: MemberAuth,
}

/// 独立只读名册连接的配置。
#[derive(Clone)]
pub struct RosterConnConfig {
    /// 名册会话名（如 `<net_id>/sys/roster`）。
    pub roster_conv: String,
    /// 跟随主连接的 `SelectedPath` watch（不独立探路）。
    pub selected_path: watch::Receiver<Option<Path>>,
    /// 当主连接尚未选出路径时的兜底路径（可选）。
    pub fallback_paths: Vec<Path>,
    /// 访问令牌（PAR2 下一般为空）。
    pub token: Token,
    /// 本机属于该网的全部候选 PAR2 身份凭据（遇 `4401 revoked` / `403 auth member` 自动轮换）。
    pub creds: Vec<RosterCred>,
    pub hb: Duration,
    pub pong_timeout: Duration,
    pub dial_timeout: Duration,
    pub tls: Option<Arc<rustls::ClientConfig>>,
    pub max_message: usize,
}

impl RosterConnConfig {
    pub fn new(roster_conv: impl Into<String>, selected_path: watch::Receiver<Option<Path>>, creds: Vec<RosterCred>) -> Self {
        Self {
            roster_conv: roster_conv.into(),
            selected_path,
            fallback_paths: Vec::new(),
            token: Token::default(),
            creds,
            hb: Duration::from_secs(25),
            pong_timeout: Duration::from_secs(10),
            dial_timeout: Duration::from_secs(15),
            tls: None,
            max_message: pa_proto::auth::ROSTER_WRITE_LIMIT.max(64 << 10),
        }
    }
}

/// 独立名册连接吐给上层（如 `SharedRoster` 驱动）的事件。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RosterEvent {
    Welcome {
        last_seq: Option<i64>,
        path: String,
        cid: String,
    },
    Msg(Msg),
    /// Home Hub 报告其名册长度短于本地已确认游标，连接已归零重放供上层检测回滚/分叉。
    CursorAhead {
        last_seq: i64,
    },
    Disconnected {
        reason: String,
    },
    CredSwitched {
        from_cid: String,
        to_cid: String,
        why: String,
    },
    AllCredsRevoked,
}

enum RotateResult {
    Switched {
        from_cid: String,
        to_cid: String,
    },
    /// 并发 `set_credentials` 已替换凭据集合，原失败凭据不在当前环中，不误杀新凭据。
    AlreadyReplaced,
    AllRevoked,
}

struct CredRing {
    creds: Vec<RosterCred>,
    revoked: Vec<bool>,
    idx: usize,
}

impl CredRing {
    fn new(creds: Vec<RosterCred>) -> Self {
        let n = creds.len();
        Self { creds, revoked: vec![false; n], idx: 0 }
    }

    fn current(&self) -> Option<RosterCred> {
        if self.creds.is_empty() {
            return None;
        }
        if !self.revoked[self.idx] {
            return Some(self.creds[self.idx].clone());
        }
        let next = self.revoked.iter().position(|&r| !r)?;
        Some(self.creds[next].clone())
    }

    /// 按失败凭据的 `fpr` 精确标为已吊销并切换到下一份存活凭据（防并发 `set_credentials` 误杀新凭据）。
    fn mark_revoked_and_rotate(&mut self, failed_fpr: [u8; 32]) -> RotateResult {
        let Some(pos) = self.creds.iter().position(|c| c.auth.fpr() == failed_fpr) else {
            return RotateResult::AlreadyReplaced;
        };
        let old_cid = self.creds[pos].cid.clone();
        self.revoked[pos] = true;
        let n = self.creds.len();
        for step in 1..=n {
            let j = (pos + step) % n;
            if !self.revoked[j] {
                self.idx = j;
                return RotateResult::Switched { from_cid: old_cid, to_cid: self.creds[j].cid.clone() };
            }
        }
        RotateResult::AllRevoked
    }

    fn replace(&mut self, creds: Vec<RosterCred>) {
        let n = creds.len();
        self.creds = creds;
        self.revoked = vec![false; n];
        self.idx = 0;
    }
}

fn validate_creds(creds: &[RosterCred]) -> Result<(), String> {
    if creds.is_empty() {
        return Err("RosterConn 至少需要一个本机身份凭据".into());
    }
    if let Some(bad) = creds.iter().find(|c| !c.auth.is_par2()) {
        return Err(format!("RosterConn 仅允许 PAR2 成员认证凭据（PurposeV2::HubRoster），{:?} 为 PAR1", bad.cid));
    }
    Ok(())
}

/// 独立只读 `/hub?mode=roster` 连接句柄。
#[derive(Clone)]
pub struct RosterConn {
    stop: CancellationToken,
    done: CancellationToken,
    kick: Arc<Notify>,
    creds: Arc<Mutex<CredRing>>,
}

impl RosterConn {
    pub fn start(cfg: RosterConnConfig) -> Result<(Self, mpsc::Receiver<RosterEvent>), String> {
        if !pa_proto::is_conv(&cfg.roster_conv) {
            return Err(format!("名册会话名不合规：{:?}", cfg.roster_conv));
        }
        validate_creds(&cfg.creds)?;
        let (tx, rx) = mpsc::channel(EVENT_QUEUE);
        let stop = CancellationToken::new();
        let done = CancellationToken::new();
        let kick = Arc::new(Notify::new());
        let creds = Arc::new(Mutex::new(CredRing::new(cfg.creds.clone())));
        let h = RosterConn { stop: stop.clone(), done: done.clone(), kick: kick.clone(), creds: creds.clone() };
        tokio::spawn(async move {
            run_loop(cfg, creds, tx, stop, kick).await;
            done.cancel();
        });
        Ok((h, rx))
    }

    /// 立即打断退避重连（如网络/VPN 切换后调用）。
    pub fn kick(&self) {
        self.kick.notify_one();
    }

    /// 动态替换候选 PAR2 凭据列表（例如本机新增身份或恢复后调用）。
    pub fn set_credentials(&self, creds: Vec<RosterCred>) -> Result<(), String> {
        validate_creds(&creds)?;
        self.creds.lock().expect("RosterConn 凭据锁").replace(creds);
        self.kick.notify_one();
        Ok(())
    }

    pub async fn shutdown(&self) {
        self.stop.cancel();
        self.kick.notify_one();
        self.done.cancelled().await;
    }
}

async fn run_loop(
    mut cfg: RosterConnConfig,
    creds: Arc<Mutex<CredRing>>,
    tx: mpsc::Sender<RosterEvent>,
    stop: CancellationToken,
    kick: Arc<Notify>,
) {
    let opts = DialOpts { timeout: cfg.dial_timeout, max_message: cfg.max_message, tls: cfg.tls.clone().unwrap_or_else(default_tls) };
    let mut backoff = BACKOFF_MIN;
    let mut fb_idx = 0usize;
    let mut watch_open = true;
    // 跨重连维护本进程已连续确认的名册序号（首次启动 0 = 从头重放，重连从 confirmed_seq 续订）
    let mut confirmed_seq: i64 = 0;

    while !stop.is_cancelled() {
        let cur_cred = creds.lock().expect("RosterConn 凭据锁").current();
        let Some(cred) = cur_cred else {
            let _ = tx.send(RosterEvent::AllCredsRevoked).await;
            tokio::select! {
                _ = stop.cancelled() => break,
                _ = kick.notified() => {
                    backoff = BACKOFF_MIN;
                    continue;
                }
            }
        };
        let path = {
            let cur = cfg.selected_path.borrow_and_update().clone();
            match cur {
                Some(p) => p,
                None if !cfg.fallback_paths.is_empty() => {
                    let p = cfg.fallback_paths[fb_idx % cfg.fallback_paths.len()].clone();
                    fb_idx = fb_idx.wrapping_add(1);
                    p
                }
                None => {
                    tokio::select! {
                        _ = stop.cancelled() => break,
                        res = cfg.selected_path.changed(), if watch_open => {
                            if res.is_err() {
                                watch_open = false;
                            }
                            continue;
                        }
                        _ = kick.notified() => continue,
                    }
                }
            }
        };
        let target = match path.target() {
            Ok(t) => with_query(&t, "mode=roster"),
            Err(e) => {
                let _ = tx.send(RosterEvent::Disconnected { reason: e.to_string() }).await;
                sleep_interruptible(backoff, &stop, &kick, &mut cfg.selected_path, &mut watch_open).await;
                backoff = (backoff * 2).min(BACKOFF_MAX);
                continue;
            }
        };
        let ws = tokio::select! {
            r = crate::auth::dial(&target, path.connect_ip, &cfg.token, &opts, Some(&cred.auth), &DialPurpose::HubRoster, AuthMode::Dial) => r,
            _ = stop.cancelled() => break,
            _ = kick.notified() => {
                backoff = BACKOFF_MIN;
                continue;
            }
        };
        let ws = match ws {
            Ok(ws) => ws,
            Err(DialError::Http { status: 403, body }) if body.trim() == "auth member" || body.trim() == "auth revoked" => {
                let rot = creds.lock().expect("RosterConn 凭据锁").mark_revoked_and_rotate(cred.auth.fpr());
                match rot {
                    RotateResult::Switched { from_cid, to_cid } => {
                        let _ = tx.send(RosterEvent::CredSwitched { from_cid, to_cid, why: format!("403 {body}") }).await;
                        backoff = BACKOFF_MIN;
                        continue;
                    }
                    RotateResult::AlreadyReplaced => {
                        backoff = BACKOFF_MIN;
                        continue;
                    }
                    RotateResult::AllRevoked => {
                        let _ = tx.send(RosterEvent::AllCredsRevoked).await;
                        sleep_interruptible(backoff, &stop, &kick, &mut cfg.selected_path, &mut watch_open).await;
                        backoff = (backoff * 2).min(BACKOFF_MAX);
                        continue;
                    }
                }
            }
            Err(e) => {
                let _ = tx.send(RosterEvent::Disconnected { reason: e.to_string() }).await;
                if sleep_interruptible(backoff, &stop, &kick, &mut cfg.selected_path, &mut watch_open).await {
                    backoff = BACKOFF_MIN;
                } else {
                    backoff = (backoff * 2).min(BACKOFF_MAX);
                }
                continue;
            }
        };

        backoff = BACKOFF_MIN;
        let outcome = serve_roster(
            ws,
            &path,
            &cred,
            &cfg.roster_conv,
            &mut confirmed_seq,
            cfg.hb,
            cfg.pong_timeout,
            &tx,
            &stop,
            &kick,
            &mut cfg.selected_path,
            &mut watch_open,
        )
        .await;
        match outcome {
            ServeEnd::Stopped => break,
            ServeEnd::PathChanged | ServeEnd::Kicked => {
                let _ = tx.send(RosterEvent::Disconnected { reason: "path/kick refresh".into() }).await;
                backoff = BACKOFF_MIN;
            }
            ServeEnd::Resync(reason) => {
                let _ = tx.send(RosterEvent::Disconnected { reason }).await;
                backoff = BACKOFF_MIN;
            }
            ServeEnd::Revoked(why) => {
                let _ = tx.send(RosterEvent::Disconnected { reason: why.clone() }).await;
                let rot = creds.lock().expect("RosterConn 凭据锁").mark_revoked_and_rotate(cred.auth.fpr());
                match rot {
                    RotateResult::Switched { from_cid, to_cid } => {
                        let _ = tx.send(RosterEvent::CredSwitched { from_cid, to_cid, why }).await;
                        backoff = BACKOFF_MIN;
                    }
                    RotateResult::AlreadyReplaced => {
                        backoff = BACKOFF_MIN;
                    }
                    RotateResult::AllRevoked => {
                        let _ = tx.send(RosterEvent::AllCredsRevoked).await;
                        sleep_interruptible(backoff, &stop, &kick, &mut cfg.selected_path, &mut watch_open).await;
                        backoff = (backoff * 2).min(BACKOFF_MAX);
                    }
                }
            }
            ServeEnd::Dropped(reason) => {
                let _ = tx.send(RosterEvent::Disconnected { reason }).await;
                if sleep_interruptible(backoff, &stop, &kick, &mut cfg.selected_path, &mut watch_open).await {
                    backoff = BACKOFF_MIN;
                } else {
                    backoff = (backoff * 2).min(BACKOFF_MAX);
                }
            }
        }
    }
}

enum ServeEnd {
    Stopped,
    PathChanged,
    Kicked,
    Resync(String),
    Revoked(String),
    Dropped(String),
}

async fn send_with_timeout<S>(sink: &mut S, msg: Message, timeout: Duration) -> Result<(), String>
where
    S: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
{
    match tokio::time::timeout(timeout, sink.send(msg)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("roster conn write timeout".into()),
    }
}

async fn close_best_effort<S>(sink: &mut S, reason: &'static str)
where
    S: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
{
    let frame = Message::Close(Some(CloseFrame { code: CloseCode::Normal, reason: reason.into() }));
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, sink.send(frame)).await;
}

#[allow(clippy::too_many_arguments)]
async fn serve_roster(
    ws: crate::dial::Ws,
    path: &Path,
    cred: &RosterCred,
    roster_conv: &str,
    confirmed_seq: &mut i64,
    hb: Duration,
    pong_timeout: Duration,
    tx: &mpsc::Sender<RosterEvent>,
    stop: &CancellationToken,
    kick: &Notify,
    selected_path: &mut watch::Receiver<Option<Path>>,
    watch_open: &mut bool,
) -> ServeEnd {
    let (mut sink, mut rd) = ws.split();
    let mut subs = BTreeMap::new();
    subs.insert(roster_conv.to_owned(), *confirmed_seq);
    let hello = Up::Hello(up::Hello {
        cid: cred.cid.clone(),
        kind: "roster".into(),
        proto: pa_proto::PROTO,
        hb_ms: Some(hb.as_millis() as i64),
        subs: Some(subs),
        caps: None,
    })
    .to_text();
    if let Err(e) = send_with_timeout(&mut sink, Message::text(hello), WRITE_TIMEOUT).await {
        return ServeEnd::Dropped(e);
    }
    let mut ping_seq = 0i64;
    let mut wait_pong: Option<(i64, Instant)> = None;
    let mut hb_tick = tokio::time::interval_at(Instant::now() + hb, hb);
    let mut check_tick = tokio::time::interval((pong_timeout / 4).max(Duration::from_millis(50)));

    loop {
        tokio::select! {
            _ = stop.cancelled() => {
                close_best_effort(&mut sink, "shutdown").await;
                return ServeEnd::Stopped;
            }
            _ = kick.notified() => {
                close_best_effort(&mut sink, "kick").await;
                return ServeEnd::Kicked;
            }
            res = selected_path.changed(), if *watch_open => match res {
                Ok(()) => {
                    let cur = selected_path.borrow_and_update().clone();
                    if let Some(p) = cur
                        && p != *path
                    {
                        close_best_effort(&mut sink, "path switch").await;
                        return ServeEnd::PathChanged;
                    }
                }
                Err(_) => *watch_open = false,
            },
            _ = hb_tick.tick() => {
                ping_seq = ping_seq.wrapping_add(1);
                let cts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64);
                let frame = Up::Ping(up::Ping { seq: ping_seq, cts, rtt: None, probe: None }).to_text();
                if let Err(e) = send_with_timeout(&mut sink, Message::text(frame), WRITE_TIMEOUT).await {
                    return ServeEnd::Dropped(e);
                }
                wait_pong.get_or_insert((ping_seq, Instant::now()));
            }
            _ = check_tick.tick() => {
                if let Some((_, at)) = wait_pong
                    && at.elapsed() > pong_timeout
                {
                    return ServeEnd::Dropped("roster conn pong timeout".into());
                }
            }
            item = rd.next() => match item {
                None => return ServeEnd::Dropped("eof".into()),
                Some(Err(e)) => return ServeEnd::Dropped(e.to_string()),
                Some(Ok(Message::Close(frame))) => {
                    let (code, reason) = frame.map(|f| (u16::from(f.code), f.reason.to_string())).unwrap_or((1005, String::new()));
                    if code == pa_proto::auth::CLOSE_AUTH {
                        cred.auth.kicked(&reason);
                        if reason == "revoked" {
                            return ServeEnd::Revoked(format!("4401 {reason}"));
                        }
                    }
                    return ServeEnd::Dropped(format!("close {code} {reason}"));
                }
                Some(Ok(Message::Text(t))) => {
                    let Ok(frame) = Down::parse(t.as_str()) else { continue };
                    match frame {
                        Down::Welcome(w) => {
                            if let Some(c) = w.chal.as_deref() {
                                cred.auth.note_hex(c);
                            }
                            let head = w.heads.as_ref().and_then(|m| m.get(roster_conv).copied());
                            if tx.send(RosterEvent::Welcome { last_seq: head, path: path.name.clone(), cid: cred.cid.clone() }).await.is_err() {
                                return ServeEnd::Stopped;
                            }
                        }
                        Down::Pong(p) => {
                            if let Some(c) = p.chal.as_deref() {
                                cred.auth.note_hex(c);
                            }
                            if wait_pong.is_some_and(|(s, _)| s == p.seq) {
                                wait_pong = None;
                            }
                        }
                        Down::CursorAhead(ca) if ca.conv == roster_conv => {
                            // Hub 称其名册比本地短：先通知上层启动影子重放校验，再归零重放抓回滚/分叉
                            *confirmed_seq = 0;
                            if tx.send(RosterEvent::CursorAhead { last_seq: ca.last_seq }).await.is_err() {
                                return ServeEnd::Stopped;
                            }
                            close_best_effort(&mut sink, "cursor_ahead").await;
                            return ServeEnd::Resync(format!("roster cursor_ahead: last_seq={}", ca.last_seq));
                        }
                        Down::Msg(m) if m.conv == roster_conv => {
                            if m.seq <= *confirmed_seq {
                                continue;
                            }
                            if Some(m.seq) != confirmed_seq.checked_add(1) {
                                // 严格连续序号：跳号不推进也不丢弃中间条目，立即重连从 confirmed_seq 续订
                                let want = confirmed_seq.saturating_add(1);
                                close_best_effort(&mut sink, "seq gap").await;
                                return ServeEnd::Resync(format!("roster seq gap: want {want}, got {}", m.seq));
                            }
                            *confirmed_seq = m.seq;
                            if tx
                                .send(RosterEvent::Msg(Msg {
                                    conv: m.conv,
                                    seq: m.seq,
                                    from: m.from,
                                    cseq: m.cseq,
                                    mid: m.mid,
                                    ts: m.ts,
                                    body: m.body,
                                }))
                                .await
                                .is_err()
                            {
                                return ServeEnd::Stopped;
                            }
                        }
                        _ => {}
                    }
                }
                Some(Ok(_)) => {}
            }
        }
    }
}

/// 可被打断的退避等待：被 `kick` 或 `selected_path` 切换唤醒返回 `true`（重置退避）。
async fn sleep_interruptible(
    d: Duration,
    stop: &CancellationToken,
    kick: &Notify,
    selected_path: &mut watch::Receiver<Option<Path>>,
    watch_open: &mut bool,
) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(d) => false,
        _ = stop.cancelled() => false,
        _ = kick.notified() => true,
        res = selected_path.changed(), if *watch_open => match res {
            Ok(()) => true,
            Err(_) => {
                *watch_open = false;
                false
            }
        },
    }
}

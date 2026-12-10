//! 真实 `pa-hub` 长连接运行时（经 `pa-client` 维护信箱、名册事件泵与 `pa-gate::GateSignaling` 桥接）。
//!
//! 严格遵守安全红线：
//! - 访问令牌仅从 `--token-file`（`0600` 普通文件，经 `O_NOFOLLOW` + `fstat` 防 TOCTOU）读取或以 `pa_client::Token`
//!   传入，绝不硬编码、绝不打印进错误字符串、日志或状态快照；
//! - 自动过滤 `.invalid` 占位 URL；若配置了 SPKI 证书钉则在 TLS 建连时强校；
//! - 事件泵持有 `FeederGuard` 定时报心跳，断线时主动清空过期的 `active_path` 与 `online_peers`；
//! - 收到 `Note::HubLost` 时同步触发 `SharedRoster::on_cursor_ahead`，内部状态锁遇中毒一律 fail-closed。

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pa_client::conn::{Cause, ConnConfig, Event as ConnEvent, Why};
use pa_client::mailbox::{Client as MailboxClient, ClientEvent, Config as MailboxConfig, Inbox, Note, Peer};
use pa_client::{Path as HubPath, Token};
use pa_e2e::{FeederGuard, HubLinkEvent, HubLinkLog, SharedRoster};
use pa_fs_sec::FsSecError;
use pa_gate::{GateHubMeta, GateHubZone, GateSignaling};
use pa_proto::auth::is_hub_id;
use pa_proto::is_cid;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::{is_placeholder_url, sanitize_display};

/// 令牌文件最大读取字节数（4 KiB，防误指大文件导致内存放大）。
const MAX_TOKEN_FILE_BYTES: u64 = 4096;

/// 事件泵定时报进度的间隔：连接稳定时可长期无事件，定时报进度避免误判停摆。
pub(crate) const PUMP_BEAT_EVERY: Duration = Duration::from_secs(1);

fn now_unix_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// 真实 Hub 连接与令牌加载错误。
#[derive(Debug, Error)]
pub enum HubLinkError {
    #[error("读取令牌文件失败：{0}")]
    TokenFile(String),
    #[error("令牌文件安全校验失败（拒绝符号链接或过宽权限）：{0}")]
    InsecureTokenFile(String),
    #[error("无效的 hub_id：{0}")]
    InvalidHubId(String),
    #[error("非法的 Hub URL：{0}")]
    InvalidUrl(String),
    #[error("非法的 cid：{0}")]
    InvalidCid(String),
    #[error("没有可用的可达 Hub 路由（{0}）")]
    NoReachableUrls(String),
    #[error("启动 pa-client 失败：{0}")]
    ClientStart(String),
    #[error("Hub 查询失败：{0}")]
    Query(String),
    #[error("等待 Hub 建连超时：{0}")]
    Timeout(String),
    #[error("内部状态锁中毒（fail-closed）")]
    LockPoisoned,
    #[error("挂接共享名册失败：{0}")]
    Attach(String),
}

/// 从 `0600` 普通令牌文件读取 Hub 令牌（`O_NOFOLLOW | O_NONBLOCK` + `fstat` 消除 TOCTOU）。
pub fn load_token_file(path: &Path) -> Result<Token, HubLinkError> {
    let raw = pa_fs_sec::read_secret_file_0600(path, MAX_TOKEN_FILE_BYTES).map_err(|e| match e {
        FsSecError::EmptyPath
        | FsSecError::Symlink(_)
        | FsSecError::NotDirectory(_)
        | FsSecError::NotRegularFile(_)
        | FsSecError::PermissionsTooWide { .. } => HubLinkError::InsecureTokenFile(e.to_string()),
        other => HubLinkError::TokenFile(other.to_string()),
    })?;
    let trimmed = raw.trim();
    if trimmed.len() < 16 {
        return Err(HubLinkError::TokenFile("令牌长度不足 16 字符".into()));
    }
    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(HubLinkError::TokenFile("Hub 令牌含非法空白或控制字符".into()));
    }
    Ok(Token::new(trimmed))
}

/// 解析一条 Hub 候选路由（支持 `name=ws(s)://host/hub[@ip]` 或裸 `ws(s)://...` URL）。
pub fn parse_hub_path(idx: usize, raw: &str) -> Result<HubPath, HubLinkError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(HubLinkError::InvalidUrl("空的 Hub 路由 URL".into()));
    }
    if trimmed.starts_with("ws://") || trimmed.starts_with("wss://") {
        HubPath::parse(&format!("hub-{idx}={trimmed}")).map_err(|e| HubLinkError::InvalidUrl(e.to_string()))
    } else {
        HubPath::parse(trimmed).map_err(|e| HubLinkError::InvalidUrl(e.to_string()))
    }
}

/// 展示给 Dashboard、`peers` / `status` 与诊断接口的在线对端摘要。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnlinePeerView {
    pub cid: String,
    pub kind: String,
    pub since_ms: i64,
}

impl From<(String, Peer)> for OnlinePeerView {
    fn from((cid, p): (String, Peer)) -> Self {
        Self { cid: sanitize_display(&cid), kind: sanitize_display(&p.kind), since_ms: p.since }
    }
}

/// 单台 Hub 的实时连接状态快照（不含任何令牌）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubStatusSnapshot {
    pub hub_id: String,
    pub cid: String,
    pub kind: String,
    pub endpoints: Vec<String>,
    pub connected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_path: Option<String>,
    #[serde(default)]
    pub caps: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_event: Option<String>,
    #[serde(default)]
    pub online_peers: Vec<OnlinePeerView>,
    pub updated_at_ms: u64,
}

/// Hub 状态变化通知回调类型。
pub type HubChangeCallback = Arc<dyn Fn(&HubStatusSnapshot) + Send + Sync>;

/// 启动一条 Hub 连接所需的配置。
#[derive(Clone)]
pub struct HubLinkConfig {
    pub hub_id: String,
    pub zone: GateHubZone,
    pub cid: String,
    pub kind: String,
    pub urls: Vec<String>,
    pub token: Token,
    pub spki_pins: Vec<[u8; 32]>,
    pub state_path: Option<PathBuf>,
    pub subs: Vec<String>,
    pub replay: Vec<String>,
    pub on_change: Option<HubChangeCallback>,
}

#[derive(Default)]
pub(crate) struct RosterFeed {
    log: HubLinkLog,
    rosters: Vec<Arc<SharedRoster>>,
}

pub(crate) type RosterHooks = Arc<Mutex<RosterFeed>>;
pub(crate) type GuardTx = mpsc::UnboundedSender<FeederGuard>;

pub(crate) struct PumpIn {
    pub(crate) events: mpsc::Receiver<ClientEvent>,
    pub(crate) guards: mpsc::UnboundedReceiver<FeederGuard>,
    pub(crate) hooks: RosterHooks,
    pub(crate) status: Arc<Mutex<HubStatusSnapshot>>,
    pub(crate) heads: Arc<Mutex<BTreeMap<String, i64>>>,
    /// 这台 Hub 的区域（只用于上线 / 掉线日志）。
    pub(crate) zone: GateHubZone,
    pub(crate) on_change: Option<HubChangeCallback>,
}

/// 一个连接事件里给上线 / 掉线日志用的那点东西，在 [`update_status`] 拿走事件之前取。只取枚举、路径名和关闭码：
/// `Segment::err`、`close_reason` 可能带对面发来的原文，路径的 URL 不进日志。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LinkHint {
    Up { why: Why, path: String },
    Down { cause: Cause, close_code: Option<u16> },
    AllFailed,
}

impl LinkHint {
    pub(crate) fn of(ev: &ClientEvent) -> Option<Self> {
        match ev {
            ClientEvent::Conn(ConnEvent::Up { why, path, .. }) => Some(Self::Up { why: *why, path: path.clone() }),
            ClientEvent::Conn(ConnEvent::Down { segment, .. }) => Some(Self::Down { cause: segment.cause, close_code: segment.close_code }),
            ClientEvent::Conn(ConnEvent::AllFailed) => Some(Self::AllFailed),
            _ => None,
        }
    }
}

/// Hub 连线翻转的检测：泵每处理一个事件问一次，只在「连着」和「断了」之间翻转时报。
///
/// 「断了」只认 `Down` / `AllFailed` 或之前连着：首连时先到的 welcome 不算掉线；从没连上过的 Hub 第一次报连不上记一次，
/// 之后每轮重试的 `AllFailed` 不再记。
#[derive(Debug, Default)]
pub(crate) struct HubUpDown(Option<bool>);

impl HubUpDown {
    /// `connected`：事件处理完以后连没连着。返回 `Some(true)` = 刚上线，`Some(false)` = 刚掉线，`None` = 没翻转。
    pub(crate) fn observe(&mut self, connected: bool, hint: Option<&LinkHint>) -> Option<bool> {
        let now = if connected {
            true
        } else if matches!(hint, Some(LinkHint::Down { .. } | LinkHint::AllFailed)) || self.0 == Some(true) {
            false
        } else {
            return None;
        };
        if self.0 == Some(now) {
            return None;
        }
        self.0 = Some(now);
        Some(now)
    }
}

/// Hub 上线 / 掉线的 info 日志（只在 [`HubUpDown::observe`] 报翻转时调，调用方已放开状态锁）。
pub(crate) fn log_hub_flip(hub_id: &str, zone: GateHubZone, up: bool, hint: Option<&LinkHint>) {
    let (path, reason, close_code) = match hint {
        Some(LinkHint::Up { why, path }) => (Some(path.as_str()), format!("{why:?}"), None),
        Some(LinkHint::Down { cause, close_code }) => (None, format!("{cause:?}"), *close_code),
        Some(LinkHint::AllFailed) => (None, "all_failed".to_owned(), None),
        None => (None, "unknown".to_owned(), None),
    };
    if up {
        tracing::info!(hub = %hub_id, zone = %zone, path, reason = %reason, "hub up");
    } else {
        tracing::info!(hub = %hub_id, zone = %zone, reason = %reason, close_code, "hub down");
    }
}

pub(crate) fn feed_rosters(hooks: &RosterHooks, ev: &HubLinkEvent) -> Option<u64> {
    let Ok(mut feed) = hooks.lock() else {
        tracing::error!("hub roster hook lock poisoned; roster feed stopped (fail-closed)");
        return None;
    };
    feed.log.record(ev);
    for shared in &feed.rosters {
        if shared.on_hub_event(ev).is_err() {
            tracing::error!(net = %shared.genesis().net_id(), "shared roster poisoned while feeding hub event (fail-closed)");
        }
    }
    feed.log.active()
}

pub(crate) fn handle_hub_lost(hooks: &RosterHooks) {
    let Ok(feed) = hooks.lock() else {
        tracing::error!("hub roster hook lock poisoned on HubLost (fail-closed)");
        return;
    };
    for shared in &feed.rosters {
        if shared.on_cursor_ahead().is_err() {
            tracing::error!(net = %shared.genesis().net_id(), "shared roster poisoned while handling HubLost (fail-closed)");
        }
    }
}

pub(crate) fn attach_roster(hooks: &RosterHooks, guards: &GuardTx, shared: Arc<SharedRoster>) -> Result<(), HubLinkError> {
    let mut feed = hooks.lock().map_err(|_| HubLinkError::LockPoisoned)?;
    let guard = shared.link_events_guard().map_err(|e| HubLinkError::Attach(e.to_string()))?;
    for ev in feed.log.replay() {
        shared.on_hub_event(&ev).map_err(|e| HubLinkError::Query(e.to_string()))?;
    }
    if guards.send(guard).is_err() {
        return Err(HubLinkError::Attach("Hub 连接事件泵已经停了".into()));
    }
    feed.rosters.push(shared);
    Ok(())
}

/// 事件泵处理一个连接事件的同步部分：`HubLost` 先让名册重新核对，再喂名册、更新状态快照；连线翻转时放开状态锁以后记一条 info。
/// 返回要通知宿主的快照（没变化为 `None`）；状态锁中毒返回错误，泵随之退出。
pub(crate) fn pump_step(
    ev: ClientEvent,
    hooks: &RosterHooks,
    status: &Mutex<HubStatusSnapshot>,
    heads: &Mutex<BTreeMap<String, i64>>,
    zone: GateHubZone,
    updown: &mut HubUpDown,
) -> Result<Option<HubStatusSnapshot>, HubLinkError> {
    let ts = now_unix_ms();
    let is_reset_note = matches!(&ev, ClientEvent::Note(Note::HubLost { .. } | Note::CursorAhead { .. }));
    if matches!(&ev, ClientEvent::Note(Note::HubLost { .. })) {
        handle_hub_lost(hooks);
    }
    let hint = LinkHint::of(&ev);
    let active = pa_gate::hub_link_event(&ev).map(|le| feed_rosters(hooks, &le));
    let (notify, flip) = {
        let mut st = status.lock().map_err(|_| HubLinkError::LockPoisoned)?;
        let prev_conn = st.connected;
        let prev_path = st.active_path.clone();
        let prev_ev = st.last_event.clone();
        st.updated_at_ms = ts;
        update_status(&mut st, ev, active, heads);
        let changed = is_reset_note || st.connected != prev_conn || st.active_path != prev_path || st.last_event != prev_ev;
        let flip = updown.observe(st.connected, hint.as_ref()).map(|up| (up, st.hub_id.clone()));
        (changed.then(|| st.clone()), flip)
    };
    if let Some((up, hub_id)) = flip {
        log_hub_flip(&hub_id, zone, up, hint.as_ref());
    }
    Ok(notify)
}

pub(crate) async fn run_event_pump(p: PumpIn, beat_every: Duration) {
    let PumpIn { mut events, guards: mut guards_rx, hooks, status, heads, zone, on_change } = p;
    let mut guards: Vec<FeederGuard> = Vec::new();
    let mut guards_open = true;
    let mut updown = HubUpDown::default();
    let mut beat = tokio::time::interval(beat_every);
    beat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            ev = events.recv() => {
                let Some(ev) = ev else { break };
                let Ok(notify_snap) = pump_step(ev, &hooks, &status, &heads, zone, &mut updown) else {
                    tracing::error!("hub status lock poisoned; stopping event pump");
                    break;
                };
                if let (Some(snap), Some(cb)) = (notify_snap, &on_change) {
                    cb(&snap);
                }
            }
            g = guards_rx.recv(), if guards_open => match g {
                Some(g) => guards.push(g),
                None => guards_open = false,
            },
            _ = beat.tick() => {}
        }
        guards.retain(|g| g.beat().is_ok());
    }
}

pub(crate) fn apply_who(st: &mut HubStatusSnapshot, peers: &[OnlinePeerView], ts: u64) {
    if st.connected {
        st.online_peers = peers.to_vec();
    }
    st.updated_at_ms = ts;
}

pub(crate) fn update_status(
    st: &mut HubStatusSnapshot,
    ev: ClientEvent,
    active: Option<Option<u64>>,
    heads: &Mutex<BTreeMap<String, i64>>,
) {
    if let Some(cur) = active {
        st.connected = cur.is_some();
        if !st.connected {
            st.active_path = None;
            st.online_peers.clear();
        }
    }
    match ev {
        ClientEvent::Welcome(w) => {
            if let Some(h) = &w.heads
                && let Ok(mut hg) = heads.lock()
            {
                *hg = h.clone();
            }
            if active.flatten() == Some(w.session) {
                st.active_path = Some(w.path);
            }
            st.caps = w.caps.unwrap_or_default();
            st.last_event = Some("welcome".into());
        }
        ClientEvent::Conn(ConnEvent::Up { why, path, .. }) => {
            if st.connected {
                st.active_path = Some(path);
            }
            st.last_event = Some(format!("up:{why:?}"));
        }
        ClientEvent::Conn(ConnEvent::Down { segment, .. }) => st.last_event = Some(format!("down:{:?}", segment.cause)),
        ClientEvent::Conn(ConnEvent::AllFailed) => st.last_event = Some("all_failed".into()),
        ClientEvent::Conn(other) => st.last_event = Some(format!("{other:?}")),
        ClientEvent::Note(note) => st.last_event = Some(format!("note:{note:?}")),
    }
}

/// 一条已启动的真实 `pa-client` Hub 连接句柄。
pub struct HubConnection {
    hub_id: String,
    zone: GateHubZone,
    client: MailboxClient,
    signals: Mutex<Option<mpsc::Receiver<pa_client::mailbox::Sig>>>,
    inbox: Mutex<Option<Inbox>>,
    welcome_heads: Arc<Mutex<BTreeMap<String, i64>>>,
    roster_hooks: RosterHooks,
    guards: GuardTx,
    status: Arc<Mutex<HubStatusSnapshot>>,
    pump: Mutex<Option<JoinHandle<()>>>,
}

impl HubConnection {
    /// 启动 `pa-client::mailbox::Client` 连向目标 Hub 并跟踪连接状态与在线对端。
    pub fn connect(cfg: HubLinkConfig) -> Result<Self, HubLinkError> {
        if !is_hub_id(&cfg.hub_id) {
            return Err(HubLinkError::InvalidHubId(sanitize_display(&cfg.hub_id)));
        }
        if !is_cid(&cfg.cid) {
            return Err(HubLinkError::InvalidCid(sanitize_display(&cfg.cid)));
        }
        if cfg.urls.is_empty() {
            return Err(HubLinkError::InvalidUrl("至少需要一条 Hub 路由 URL".into()));
        }
        let mut paths = Vec::with_capacity(cfg.urls.len());
        let mut endpoints = Vec::with_capacity(cfg.urls.len());
        for (i, u) in cfg.urls.iter().enumerate() {
            let p = parse_hub_path(i, u)?;
            if is_placeholder_url(&p.url) {
                continue;
            }
            endpoints.push(p.url.clone());
            paths.push(p);
        }
        if paths.is_empty() {
            return Err(HubLinkError::NoReachableUrls(format!(
                "Hub {} 的路由均为 .invalid 占位地址，无法直拨；请在配置中填写实际可达地址",
                sanitize_display(&cfg.hub_id)
            )));
        }

        let mut conn_cfg = ConnConfig {
            paths,
            token: cfg.token,
            probe_pings: 2,
            probe_gap: Duration::from_millis(80),
            ping_timeout: Duration::from_secs(2),
            probe_timeout: Duration::from_secs(5),
            dial_timeout: Duration::from_secs(10),
            ..ConnConfig::default()
        };
        if !cfg.spki_pins.is_empty() {
            conn_cfg = conn_cfg.with_spki_pins(cfg.spki_pins).map_err(|e| HubLinkError::ClientStart(e.to_string()))?;
        }

        let mut mcfg = MailboxConfig::new(cfg.cid.clone(), conn_cfg);
        mcfg.kind = cfg.kind.clone();
        mcfg.signals = true;
        mcfg.state_path = cfg.state_path;
        mcfg.subs = cfg.subs;
        mcfg.replay = cfg.replay;

        let (client, streams) = MailboxClient::start(mcfg).map_err(|e| HubLinkError::ClientStart(e.to_string()))?;

        let status = Arc::new(Mutex::new(HubStatusSnapshot {
            hub_id: cfg.hub_id.clone(),
            cid: cfg.cid,
            kind: cfg.kind,
            endpoints,
            connected: false,
            active_path: None,
            caps: Vec::new(),
            last_event: Some("connecting".into()),
            online_peers: Vec::new(),
            updated_at_ms: now_unix_ms(),
        }));
        let welcome_heads = Arc::new(Mutex::new(BTreeMap::new()));
        let roster_hooks: RosterHooks = Arc::new(Mutex::new(RosterFeed::default()));

        let (guards, guards_rx) = mpsc::unbounded_channel();
        let pin = PumpIn {
            events: streams.events,
            guards: guards_rx,
            hooks: roster_hooks.clone(),
            status: status.clone(),
            heads: welcome_heads.clone(),
            zone: cfg.zone,
            on_change: cfg.on_change,
        };
        let pump = tokio::spawn(run_event_pump(pin, PUMP_BEAT_EVERY));

        Ok(Self {
            hub_id: cfg.hub_id,
            zone: cfg.zone,
            client,
            signals: Mutex::new(Some(streams.signals)),
            inbox: Mutex::new(Some(streams.inbox)),
            welcome_heads,
            roster_hooks,
            guards,
            status,
            pump: Mutex::new(Some(pump)),
        })
    }

    pub fn hub_id(&self) -> &str {
        &self.hub_id
    }

    pub fn mailbox_client(&self) -> &MailboxClient {
        &self.client
    }

    /// 取出一次性的 `pa-gate` [`GateSignaling`] 句柄交给 `Gate::add_node`（绝不绕过 `pa-gate`）。
    pub fn take_gate_signaling(&self) -> Result<GateSignaling, HubLinkError> {
        let rx = self
            .signals
            .lock()
            .map_err(|_| HubLinkError::LockPoisoned)?
            .take()
            .ok_or_else(|| HubLinkError::Query("signals 通道已被取出".into()))?;
        let meta = GateHubMeta { hub_id: self.hub_id.clone(), zone: self.zone, rtt_ms: None };
        Ok(GateSignaling::mailbox(self.client.clone(), rx, meta))
    }

    /// 取出信箱收件箱（用于从 Hub 重放 `sys/roster` 名册条目喂入 `pa_e2e::MemberSession`）。
    pub fn take_inbox(&self) -> Result<Inbox, HubLinkError> {
        self.inbox.lock().map_err(|_| HubLinkError::LockPoisoned)?.take().ok_or_else(|| HubLinkError::Query("inbox 已被取出".into()))
    }

    /// 查询最近一次 `welcome` 通告中某个会话的最新 seq。
    pub fn welcome_head(&self, conv: &str) -> Option<i64> {
        self.welcome_heads.lock().ok().and_then(|m| m.get(conv).copied())
    }

    /// 挂接共享名册并重放挂接前事件；一份共享名册只能挂在一条连接上，事件泵退出即刻切入 `HomeUnreachable`。
    pub fn attach_shared_roster(&self, shared: Arc<SharedRoster>) -> Result<(), HubLinkError> {
        attach_roster(&self.roster_hooks, &self.guards, shared)
    }

    /// 主动向远端 Hub 查询在线对端列表（`who`）并刷新本地状态快照。
    pub async fn refresh_online_peers(&self) -> Result<Vec<OnlinePeerView>, HubLinkError> {
        let map = self.client.who().await.map_err(|e| HubLinkError::Query(e.to_string()))?;
        let peers: Vec<OnlinePeerView> = map.into_iter().map(OnlinePeerView::from).collect();
        let ts = now_unix_ms();
        let mut st = self.status.lock().map_err(|_| HubLinkError::LockPoisoned)?;
        apply_who(&mut st, &peers, ts);
        Ok(peers)
    }

    /// 读取当前状态快照（不阻塞网络）。
    pub fn snapshot(&self) -> Result<HubStatusSnapshot, HubLinkError> {
        Ok(self.status.lock().map_err(|_| HubLinkError::LockPoisoned)?.clone())
    }

    /// 等待直至连接建立或超时。
    pub async fn wait_connected(&self, timeout: Duration) -> Result<HubStatusSnapshot, HubLinkError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let snap = self.snapshot()?;
            if snap.connected {
                return Ok(snap);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(HubLinkError::Timeout("等待 Hub 连接超时".into()));
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    /// 优雅关闭 Hub 连接并等待事件泵退出，确保挂接的名册喂入方凭据立即归还。
    pub async fn close(&self) {
        let _ = self.client.close().await;
        let pump = self.pump.lock().ok().and_then(|mut g| g.take());
        if let Some(h) = pump {
            h.abort();
            let _ = h.await;
        }
    }
}

#[cfg(test)]
#[path = "hub_link_tests.rs"]
mod tests;

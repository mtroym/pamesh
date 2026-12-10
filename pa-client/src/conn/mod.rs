//! 连接层：同时探测多条路径（CF 默认解析、CF 固定边缘 IP、IPv6 直连……），连当下最好的一条，保持应用层心跳，定期重新
//! 探测，明显更好且连续确认后才切换（先连新的、再在后台关旧的）。上面跑什么协议由调用方的 hello 决定：信箱客户端
//! （`mailbox`）用它连 `/hub`，以后的 soak 工具也能拿它连老探针 `/ws`。
//!
//! 行为：
//! 1. **探测**：每条路径单独建一条短连接（`probe`），按分数排名（`score`）。
//! 2. **连接**：按排名依次建正式会话，连上后立刻发一个心跳、收到回复才算可用。探测通过的都连不上时（探测的单心跳门槛比
//!    会话严），退一步同时连探测没过的，用最先通的那条，其余的立刻取消。
//! 3. **在线时**：每 `reprobe`（±10%）重新探测一轮；会话丢了一个心跳就提前探测一轮（冷却 `degraded_cooldown`）。按
//!    `select` 的规则判断要不要切，连续 `switch_confirm` 轮被明显比下去才切。
//! 4. **切换**：先连好新路径，再在后台用 1000 关旧的；旧会话正好在新会话建好时断了，直接接管新会话（failover）。
//! 5. **断线后**：立刻重新探测再连；这次在线不到 1 分钟就先退避（1 秒起，翻倍到 30 秒），在线超过 1 分钟才把退避清零。
//! 6. **Hub 重启**（会话被 1001 `hub restart` / `hub shutting down` 关掉，`Cause::HubRestart`）：不退避，马上重连，退避也
//!    重置成 0.5 秒起（重启窗口里连不上时按它重试，不沿用早先涨上去的）；连上以后按 `restart_followups`（默认 5 秒、30 秒）
//!    再补探，补探的结果**一轮就算数**（`switch_confirm` 当 1），门槛（好出 30% 且 150 ms）不变。切过去了、或者补探的一轮里
//!    所有路径都通了，剩下的补探就不做了；补探决定切但没切成，接着补（`rounds`）。
//!    - 原因（线上实测过）：Hub 重启时客户端马上探测，直连口正好碰上新旧进程交替的约 0.5 秒、探测失败，退到 CF；
//!      按连续 2 轮定期探测（每轮 10 分钟）的规矩，要约 20 分钟才回到直连，期间延迟是原来的 4 倍。
//!    - 别的断线（网络断、心跳超时、对面 1000）照旧：探测、连最好的、按连续 2 轮防抖，不会因为这条规则来回切。
//!
//! 不走系统代理，不开 TCP keepalive，存活只靠应用层心跳。令牌不会出现在事件和错误串里。`shutdown` 返回前，后台的探测、
//! 建连和关闭都已收尾。

mod probe;
mod rounds;
pub mod score;
mod select;
mod session;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use serde::Serialize;
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_rustls::rustls;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

pub use score::{Probe, summary};
pub use session::{Cause, Segment};

use crate::dial::DialOpts;
use crate::path::{Path, Token};
use probe::ProbeCfg;
use rounds::Rounds;
use select::{Streak, Thresholds};
use session::{SessCfg, Session};

/// 会话编号（这个 `Conn` 里从 1 起递增）。上层用它把回复和发出请求的那段会话对上。
pub type SessionId = u64;

/// 连接层参数。`Default` 给的是线上的值（路径、令牌除外）。
#[derive(Clone)]
pub struct ConnConfig {
    pub paths: Vec<Path>,
    pub token: Token,
    /// 应用层心跳间隔（CF 会掐掉静默约 125 秒的连接）
    pub hb: Duration,
    /// 单个心跳等回复的时间；连续 2 个没回判断线
    pub pong_timeout: Duration,
    /// 正式会话建连超时
    pub dial_timeout: Duration,
    /// 单条路径一次探测的总超时
    pub probe_timeout: Duration,
    /// 每次探测发几个心跳
    pub probe_pings: usize,
    /// 探测时单个心跳的超时
    pub ping_timeout: Duration,
    /// 探测心跳之间的间隔
    pub probe_gap: Duration,
    /// 在线时多久重新探测一轮（±10% 抖动）
    pub reprobe: Duration,
    /// 切换门槛：最好的候选 ≤ 当前 × `switch_ratio`，且好出 `switch_min_gain_ms` 毫秒以上……
    pub switch_ratio: f64,
    pub switch_min_gain_ms: f64,
    /// ……连续这么多轮
    pub switch_confirm: u32,
    /// 丢心跳触发提前探测的最小间隔
    pub degraded_cooldown: Duration,
    /// Hub 重启以后连上了，隔多久补探（依次，每次从上一次结束算起），补探一轮就算数
    pub restart_followups: Vec<Duration>,
    /// 单条下行消息的上限
    pub max_message: usize,
    /// wss 的 TLS 配置；`None` 用 webpki 的根证书（测试里换成自己的 CA）
    pub tls: Option<Arc<rustls::ClientConfig>>,
    /// 带名册成员身份认证（`docs/specs/hub-protocol.md` §2 第 7 步，`crate::auth`）；`None` 只用令牌
    pub auth: Option<crate::auth::MemberAuth>,
}

impl Default for ConnConfig {
    fn default() -> ConnConfig {
        ConnConfig {
            paths: Vec::new(),
            token: Token::default(),
            hb: Duration::from_secs(25),
            pong_timeout: Duration::from_secs(10),
            dial_timeout: Duration::from_secs(20),
            probe_timeout: Duration::from_secs(12),
            probe_pings: 7,
            ping_timeout: Duration::from_secs(2),
            probe_gap: Duration::from_millis(300),
            reprobe: Duration::from_secs(600),
            switch_ratio: 0.7,
            switch_min_gain_ms: 150.0,
            switch_confirm: 2,
            degraded_cooldown: Duration::from_secs(120),
            restart_followups: vec![Duration::from_secs(5), Duration::from_secs(30)],
            max_message: 1 << 20,
            tls: None,
            auth: None,
        }
    }
}

impl ConnConfig {
    /// 把所有候选路径标成允许在非回环的明文 `ws://` 上带令牌或成员凭据（**仅限测试**，见 [`Path::allow_insecure_ws`]）。
    pub fn allow_insecure_ws(mut self) -> ConnConfig {
        self.paths = self.paths.into_iter().map(Path::allow_insecure_ws).collect();
        self
    }

    /// 配置 SPKI SHA-256 证书钉（供内网自签 / 私有 CA Hub 使用）；`pins` 为空时清除钉、退回仅信任系统/webpki CA。
    pub fn with_spki_pins(mut self, pins: Vec<[u8; 32]>) -> Result<ConnConfig, String> {
        if pins.is_empty() {
            self.tls = None;
        } else {
            self.tls = Some(Arc::new(crate::tls_with_spki_pins(pins)?));
        }
        Ok(self)
    }
}

/// hello 是给探测连接的，还是给正式会话的。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HelloKind {
    Probe,
    Session,
}

/// 连上后的第一帧（文本）。每次建连时调用，正式会话的 hello 可以带上当时的游标。
pub type HelloFn = Arc<dyn Fn(&Path, HelloKind) -> String + Send + Sync>;

/// 探测、连上的原因。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Why {
    Start,
    /// 会话断了（不是 Hub 重启）
    Drop,
    /// 会话被 Hub 停机关掉
    HubRestart,
    /// 上一轮所有路径都连不上
    Retry,
    Periodic,
    /// 会话丢了一个心跳
    Degraded,
    /// Hub 重启以后的补探
    RestartFollowup,
    Switch,
    /// 同一路径重建（新连接落到了更好的机房）
    Reconnect,
    /// 正在用的会话断了，切换用的新会话正好建好
    Failover,
}

/// 连接层发生的事。
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "ev", rename_all = "snake_case")]
pub enum Event {
    /// 一轮探测；在线时带上当前路径和它按最近心跳打的分
    Probe {
        why: Why,
        probes: Vec<Probe>,
        #[serde(skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        live: f64,
        live_n: usize,
    },
    /// 换上了一段新会话（`fallback`：探测都没过，退一步同时建连连上的）
    Up {
        why: Why,
        fallback: bool,
        path: String,
        colo: String,
        session: SessionId,
    },
    /// 一段会话结束（断开或被切走）
    Down {
        session: SessionId,
        segment: Segment,
    },
    ConnectFail {
        path: String,
        err: String,
        fallback: bool,
    },
    SwitchFail {
        path: String,
        err: String,
    },
    AllFailed,
}

/// 连接层交给上层的：会话上收到的文本帧（pong 除外，welcome 也给）和事件，按发生的先后排在同一个队列里。
/// 同一段会话的 welcome 一定排在它的 `Up` 前面，它的所有帧都排在它的 `Down` 前面。
#[derive(Clone, Debug)]
pub enum Incoming {
    Frame { session: SessionId, path: String, text: String },
    Event(Event),
}

/// 当前在用的会话。
#[derive(Clone, Debug)]
pub struct Current {
    pub session: SessionId,
    pub path: Path,
    pub colo: String,
    /// welcome 里 Hub 通告的能力（`docs/specs/hub-protocol.md` §4）；老 Hub 没有
    pub caps: Vec<String>,
}

/// 发不出去。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendError {
    /// 现在没有会话（还没连上、在重连、停了）
    NotConnected,
    /// 当前会话的 welcome 里 Hub 没有通告这项能力，没有发
    NoCap,
    /// 当前会话的写队列满了，过一会儿再发
    Busy,
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            SendError::NotConnected => "还没连上 Hub",
            SendError::NoCap => "Hub 没有通告这项能力",
            SendError::Busy => "写队列满了",
        })
    }
}

impl std::error::Error for SendError {}

/// 参数不对。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

/// 退避的起点和上限。
const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(30);
/// Hub 重启以后，重连失败时退避的起点（之后照样翻倍到 `BACKOFF_MAX`）：新进程一般一两秒就起来，不该沿用早先涨上去的退避。
const RESTART_BACKOFF: Duration = Duration::from_millis(500);
/// 在线超过这么久，断了以后不退避。
const STABLE: Duration = Duration::from_secs(60);
/// 一个 `STABLE` 窗口里最多允许几次立即重连的 `HubRestart`（第 1 次发版、第 2 次紧接着回滚或连着重启；第 3 次起按普通断线
/// 退避，防故障或恶意的 Hub 狂发 1001 让客户端无退避死循环狂连）。
const MAX_FAST_RESTARTS: u32 = 2;
/// 切走的旧会话还在关，最多等这么久再去重新探测，剩下的交给后台。
const RETIRE_WAIT: Duration = Duration::from_secs(3);
/// 上层没及时读事件和帧时，最多攒这么多（满了会话的读任务等着，等久了心跳会超时）。
const INCOMING_QUEUE: usize = 1024;

struct Shared {
    cur: Mutex<Option<Arc<Session>>>,
    stop: CancellationToken,
    done: CancellationToken,
    /// 热唤醒代数：递增并触发 `kick` 以打断退避或触发在线立即重探。
    kick_gen: AtomicU64,
    kick: Notify,
    /// 当前选中路径的广播通道（供独立只读 `/hub?mode=roster` 连接跟随，不重复探路）。
    selected_path: watch::Sender<Option<Path>>,
}

/// 连接层的句柄（可以克隆）。丢掉最后一个句柄不会停：要 `shutdown`。
#[derive(Clone)]
pub struct Conn {
    sh: Arc<Shared>,
}

impl Conn {
    /// 在当前的 tokio runtime 上起管理循环。返回的接收端要一直读（读得慢会卡住会话的读任务）。
    pub fn start(cfg: ConnConfig, hello: HelloFn) -> Result<(Conn, mpsc::Receiver<Incoming>), ConfigError> {
        if cfg.paths.is_empty() {
            return Err(ConfigError("至少要一条路径".into()));
        }
        let mut seen = std::collections::HashSet::new();
        for p in &cfg.paths {
            if p.name.is_empty() || !seen.insert(p.name.clone()) {
                return Err(ConfigError(format!("路径名不能为空或重复：{:?}", p.name)));
            }
            let t = p.target().map_err(|e| ConfigError(e.to_string()))?;
            if !t.allows_credentials(p.connect_ip) && (!cfg.token.is_empty() || cfg.auth.is_some()) {
                return Err(ConfigError(format!(
                    "路径 {} 是非回环的明文 ws://，默认不允许带令牌或成员凭据；测试请连 127.0.0.1 / [::1] 或调 Path::allow_insecure_ws",
                    p.name
                )));
            }
        }
        if cfg.hb.is_zero() || cfg.pong_timeout.is_zero() || cfg.probe_pings == 0 || cfg.reprobe.is_zero() {
            return Err(ConfigError("hb、pong_timeout、probe_pings、reprobe 不能是 0".into()));
        }
        if !(cfg.switch_ratio > 0.0 && cfg.switch_ratio < 1.0) {
            return Err(ConfigError("switch_ratio 要在 (0, 1) 里".into()));
        }
        let (tx, rx) = mpsc::channel(INCOMING_QUEUE);
        let (path_tx, _) = watch::channel(None);
        let sh = Arc::new(Shared {
            cur: Mutex::new(None),
            stop: CancellationToken::new(),
            done: CancellationToken::new(),
            kick_gen: AtomicU64::new(0),
            kick: Notify::new(),
            selected_path: path_tx,
        });
        let opts = DialOpts {
            timeout: cfg.dial_timeout,
            max_message: cfg.max_message,
            tls: cfg.tls.clone().unwrap_or_else(crate::dial::default_tls),
        };
        let m = Arc::new(Manager { cfg, hello, inc: tx, sh: sh.clone(), tasks: TaskTracker::new(), next_id: AtomicU64::new(1), opts });
        struct Guard(Arc<Shared>);
        impl Drop for Guard {
            fn drop(&mut self) {
                self.0.stop.cancel();
                self.0.done.cancel();
            }
        }
        let guard = Guard(sh.clone());
        tokio::spawn(async move {
            let _guard = guard;
            m.run().await;
            m.tasks.close();
            m.tasks.wait().await;
        });
        Ok((Conn { sh }, rx))
    }

    fn cur(&self) -> Option<Arc<Session>> {
        self.sh.cur.lock().ok().and_then(|g| g.clone())
    }

    /// 往当前会话写一帧，返回写到的是哪段会话。切换中途写到的可能是旧会话，丢了要靠上层按游标补齐、超时重发。
    pub fn send(&self, text: String) -> Result<SessionId, SendError> {
        let s = self.cur().ok_or(SendError::NotConnected)?;
        match s.send(text) {
            Ok(()) => Ok(s.id),
            Err(mpsc::error::TrySendError::Full(_)) => Err(SendError::Busy),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(SendError::NotConnected),
        }
    }

    /// 和 `send` 一样，但只在当前会话的 welcome 通告了 `cap`（比如 `sig`）时才写。判断和写的是同一段会话：切换途中也
    /// 不会把新帧写到一个没通告能力的 Hub 上。
    pub fn send_cap(&self, cap: &str, text: String) -> Result<SessionId, SendError> {
        let s = self.cur().ok_or(SendError::NotConnected)?;
        if !s.has_cap(cap) {
            return Err(SendError::NoCap);
        }
        match s.send(text) {
            Ok(()) => Ok(s.id),
            Err(mpsc::error::TrySendError::Full(_)) => Err(SendError::Busy),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(SendError::NotConnected),
        }
    }

    /// 当前在用的会话；没连上时为 `None`。
    ///
    /// 管理循环先更新 `current()`、再把对应的 [`Event::Up`] / [`Event::Down`] 放进 [`Incoming`] 队列（保证收到 `Up` 的上层马上
    /// 能往新会话 `send`、收到 `Down` 时 `current()` 已经不再指向旧会话）；因此轮询 `current()` 可能比从 `Incoming` 读到 `Up`
    /// 早一点看到新会话。
    pub fn current(&self) -> Option<Current> {
        self.cur().map(|s| Current { session: s.id, path: (*s.path).clone(), colo: s.colo(), caps: s.caps() })
    }

    /// 当前会话和它从连上起收到的帧数（含 pong）；没连上时为 `None`。上层用它看连接上「有没有收到东西」（`pa-link` 等
    /// `sig_ack` 时按这个进度判断：发出信令以后既没收到 `sig_ack`、这条连接上也什么都没收到，才算连接半开）。
    pub fn received(&self) -> Option<(SessionId, u64)> {
        self.cur().map(|s| (s.id, s.received()))
    }

    /// 热唤醒连接层（VPN / 网络切换后调用）：
    /// - 断开退避中：立即打断 `sleep_or` 退避、将退避重置为最小值并立刻重连；
    /// - 已连接：立即触发一轮重探以感知新网络下的更优路径。不等。
    pub fn kick(&self) {
        self.sh.kick_gen.fetch_add(1, Ordering::Release);
        self.sh.kick.notify_waiters();
    }

    /// 订阅当前主连接选中的 [`Path`]（供 `/hub?mode=roster` 独立连接跟随）。
    pub fn selected_path(&self) -> watch::Receiver<Option<Path>> {
        self.sh.selected_path.subscribe()
    }

    /// 关掉当前会话（`Cause::Refresh`）并热唤醒管理循环立即重连（不退避）：
    /// - 已连接：以 `Cause::Refresh` 关闭当前会话并跳过退避立即重连；
    /// - 已断开：等价于 [`Conn::kick`]，立即打断退避重连（不再是 no-op）。不等。
    pub fn reconnect(&self) {
        self.kick();
        if let Some(s) = self.cur() {
            s.close(Cause::Refresh);
        }
    }

    /// 停：关掉所有会话（1000 `shutdown`），等后台的探测、建连、关闭都收尾才返回。可以重复调用。
    pub async fn shutdown(&self) {
        self.sh.stop.cancel();
        self.sh.done.cancelled().await;
    }

    /// 触发停机但不等待收尾（上层驱动异常退出时在 `Drop` 里兜底调用）。
    pub(crate) fn stop_bg(&self) {
        self.sh.stop.cancel();
    }
}

struct Manager {
    cfg: ConnConfig,
    hello: HelloFn,
    inc: mpsc::Sender<Incoming>,
    sh: Arc<Shared>,
    /// 后台的探测、建连、关闭：停的时候等它们
    tasks: TaskTracker,
    next_id: AtomicU64,
    opts: DialOpts,
}

/// 一次建连的结果。
type DialResult = Result<Arc<Session>, String>;

/// 等一个可能没有的任务（没有时永远不完成）。
async fn join<T>(h: &mut Option<JoinHandle<T>>) -> Option<T> {
    match h {
        Some(h) => h.await.ok(),
        None => std::future::pending().await,
    }
}

/// 可被打断的退避等待：收到 `kick`（代数推进）时立即返回 `true`，正常超时或停机返回 `false`。
async fn sleep_or_kick(d: Duration, stop: &CancellationToken, sh: &Shared, seen_kick: &mut u64) -> bool {
    let cur = sh.kick_gen.load(Ordering::Acquire);
    if cur != *seen_kick {
        *seen_kick = cur;
        return true;
    }
    let notified = sh.kick.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    let cur = sh.kick_gen.load(Ordering::Acquire);
    if cur != *seen_kick {
        *seen_kick = cur;
        return true;
    }
    tokio::select! {
        _ = tokio::time::sleep(d) => false,
        _ = stop.cancelled() => false,
        _ = &mut notified => {
            *seen_kick = sh.kick_gen.load(Ordering::Acquire);
            true
        }
    }
}

impl Manager {
    fn stop(&self) -> &CancellationToken {
        &self.sh.stop
    }

    async fn emit(&self, e: Event) {
        let _ = self.inc.send(Incoming::Event(e)).await;
    }

    fn set_cur(&self, s: Option<Arc<Session>>) {
        let path = s.as_ref().map(|x| (*x.path).clone());
        if let Ok(mut g) = self.sh.cur.lock() {
            *g = s;
        }
        self.sh.selected_path.send_replace(path);
    }

    fn path(&self, name: &str) -> Arc<Path> {
        Arc::new(self.cfg.paths.iter().find(|p| p.name == name).cloned().unwrap_or_else(|| Path::empty(name)))
    }

    fn jitter(&self) -> Duration {
        let d = self.cfg.reprobe;
        let span = (d / 5).as_millis() as u64;
        d - d / 10 + Duration::from_millis(if span == 0 { 0 } else { rand::random::<u64>() % (span + 1) })
    }

    fn thresholds(&self) -> Thresholds {
        Thresholds { ratio: self.cfg.switch_ratio, min_gain: self.cfg.switch_min_gain_ms }
    }

    async fn run(self: &Arc<Self>) {
        let mut backoff = BACKOFF_MIN;
        let mut why = Why::Start;
        // 上一段会话是被 Hub 重启关掉的：下一段会话连上以后补探
        let mut restarted = false;
        // 当前 STABLE 窗口里已经用掉几次立即重连的 HubRestart：(窗口起点, 次数)
        let mut restart_win: Option<(Instant, u32)> = None;
        while !self.stop().is_cancelled() {
            let mut seen_kick = self.sh.kick_gen.load(Ordering::Acquire);
            let ps = self.probe_all().await;
            if self.stop().is_cancelled() {
                break;
            }
            self.emit(Event::Probe { why, probes: ps.clone(), path: None, live: 0.0, live_n: 0 }).await;
            let Some(s) = self.connect_best(&ps, why).await else {
                if self.stop().is_cancelled() {
                    break;
                }
                self.emit(Event::AllFailed).await;
                if sleep_or_kick(backoff, self.stop(), &self.sh, &mut seen_kick).await {
                    backoff = BACKOFF_MIN;
                } else {
                    backoff = (backoff * 2).min(BACKOFF_MAX);
                }
                why = Why::Retry;
                continue;
            };
            let followups = if restarted { self.cfg.restart_followups.clone() } else { Vec::new() };
            let (up_for, cause) = self.serve(s, followups, &mut seen_kick).await;
            if up_for > STABLE {
                restart_win = None;
            }
            if cause == Some(Cause::HubRestart) {
                let fast = match &mut restart_win {
                    Some((since, n)) if since.elapsed() < STABLE => {
                        if *n < MAX_FAST_RESTARTS {
                            *n += 1;
                            true
                        } else {
                            false
                        }
                    }
                    w => {
                        *w = Some((Instant::now(), 1));
                        true
                    }
                };
                why = Why::HubRestart;
                if fast {
                    // 正常的 Hub 重启（及紧跟的一次连着重启）：不退避，马上重连；重启窗口里连不上按短退避重试
                    restarted = true;
                    backoff = RESTART_BACKOFF;
                    continue;
                }
                // 同一个 STABLE 窗口里连续收到超过 MAX_FAST_RESTARTS 次 1001，当作故障或恶意风暴，按普通退避睡过去
                restarted = false;
                backoff = backoff.max(BACKOFF_MIN);
                if sleep_or_kick(backoff, self.stop(), &self.sh, &mut seen_kick).await {
                    backoff = BACKOFF_MIN;
                } else {
                    backoff = (backoff * 2).min(BACKOFF_MAX);
                }
                continue;
            }
            restarted = false;
            why = Why::Drop;
            // 上层主动刷新（reconnect / kick）或在线超过 1 分钟：不退避，直接重置并立刻重连
            if cause == Some(Cause::Refresh) || up_for > STABLE || sleep_or_kick(backoff, self.stop(), &self.sh, &mut seen_kick).await {
                backoff = BACKOFF_MIN;
            } else {
                backoff = (backoff * 2).min(BACKOFF_MAX);
            }
        }
    }

    fn probe_cfg(&self) -> ProbeCfg {
        ProbeCfg {
            timeout: self.cfg.probe_timeout,
            pings: self.cfg.probe_pings,
            ping_timeout: self.cfg.ping_timeout,
            gap: self.cfg.probe_gap,
            auth: self.cfg.auth.clone(),
        }
    }

    /// 并发探测所有路径，按分数从好到坏排好。
    async fn probe_all(self: &Arc<Self>) -> Vec<Probe> {
        let hs: Vec<_> = self
            .cfg
            .paths
            .iter()
            .map(|p| {
                let m = self.clone();
                let p = p.clone();
                self.tasks.spawn(async move {
                    let hello = (m.hello)(&p, HelloKind::Probe);
                    probe::probe(&p, &m.cfg.token, hello, &m.probe_cfg(), &m.opts, &m.sh.stop, &m.tasks).await
                })
            })
            .collect();
        let mut out = Vec::with_capacity(hs.len());
        for (h, p) in hs.into_iter().zip(&self.cfg.paths) {
            out.push(h.await.unwrap_or_else(|e| Probe { path: p.name.clone(), err: Some(e.to_string()), ..Default::default() }));
        }
        score::rank(&mut out);
        out
    }

    /// 建一段正式会话：连上、发 hello、立刻发一个心跳，收到回复才算可用。`cancel` 取消时按 `cancel_why` 关掉。
    async fn dial(self: &Arc<Self>, path: Arc<Path>, cancel: &CancellationToken, cancel_why: Cause) -> DialResult {
        let t0 = Instant::now();
        let target = path.target().map_err(|e| e.to_string())?;
        let ws = tokio::select! {
            r = crate::auth::dial(
                &target,
                path.connect_ip,
                &self.cfg.token,
                &self.opts,
                self.cfg.auth.as_ref(),
                &crate::auth::DialPurpose::Hub,
                crate::auth::Mode::Dial,
            ) => r.map_err(|e| e.to_string())?,
            _ = cancel.cancelled() => return Err("取消了".into()),
        };
        let connect_ms = ms(t0.elapsed());
        let hello = (self.hello)(&path, HelloKind::Session);
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let cfg = SessCfg {
            hb: self.cfg.hb,
            pong_timeout: self.cfg.pong_timeout,
            ping_timeout: self.cfg.ping_timeout,
            auth: self.cfg.auth.clone(),
        };
        let s = Session::spawn(id, path, ws, connect_ms, t0, hello, self.inc.clone(), cfg, &self.tasks);
        tokio::select! {
            _ = s.ready.cancelled() => Ok(s),
            _ = s.ended.cancelled() => {
                let seg = s.segment();
                Err(seg.map(|g| format!("{}: {}", g.cause.as_str(), g.err.unwrap_or_default())).unwrap_or_default())
            }
            _ = tokio::time::sleep(self.cfg.pong_timeout) => {
                s.close(Cause::NotReady);
                s.ended.cancelled().await;
                Err("首个心跳没有回复".into())
            }
            _ = cancel.cancelled() => {
                s.close(cancel_why);
                s.ended.cancelled().await;
                Err("取消了".into())
            }
        }
    }

    /// 按探测排名依次建正式会话。探测通过的都连不上时，退一步同时试探测没过的路径：探测的标准（单个心跳
    /// `ping_timeout`）比正式会话（`pong_timeout`）严，网络很差时不能因此一直不连。
    async fn connect_best(self: &Arc<Self>, ps: &[Probe], why: Why) -> Option<Arc<Session>> {
        let mut rest = Vec::new();
        for pr in ps {
            if !pr.ok {
                rest.push(self.path(&pr.path));
                continue;
            }
            match self.dial(self.path(&pr.path), self.stop(), Cause::Shutdown).await {
                Ok(s) => return Some(self.up(s, why, false).await),
                Err(e) => {
                    if self.stop().is_cancelled() {
                        return None;
                    }
                    self.emit(Event::ConnectFail { path: pr.path.clone(), err: e, fallback: false }).await;
                }
            }
        }
        if !rest.is_empty()
            && !self.stop().is_cancelled()
            && let Some(s) = self.dial_any(rest).await
        {
            return Some(self.up(s, why, true).await);
        }
        None
    }

    async fn up(&self, s: Arc<Session>, why: Why, fallback: bool) -> Arc<Session> {
        self.set_cur(Some(s.clone()));
        self.emit(Event::Up { why, fallback, path: s.path.name.clone(), colo: s.colo(), session: s.id }).await;
        s
    }

    /// 并发建会话，用最先就绪的那条；选出赢家后取消其余的拨号（还没发 hello 的直接中止，建好了的关掉）。
    async fn dial_any(self: &Arc<Self>, paths: Vec<Arc<Path>>) -> Option<Arc<Session>> {
        let losers = self.stop().child_token();
        let mut tries: FuturesUnordered<_> = paths
            .into_iter()
            .map(|p| {
                let m = self.clone();
                let c = losers.clone();
                let name = p.name.clone();
                self.tasks.spawn(async move { (name, m.dial(p, &c, Cause::Abandon).await) })
            })
            .collect();
        let mut win = None;
        while let Some(r) = tries.next().await {
            let Ok((name, r)) = r else { continue };
            match r {
                Ok(s) if win.is_none() && s.alive() && !self.stop().is_cancelled() => {
                    win = Some(s);
                    losers.cancel();
                }
                Ok(s) => self.retire_quiet(s, Cause::Abandon),
                Err(e) => {
                    if win.is_none() && !self.stop().is_cancelled() {
                        self.emit(Event::ConnectFail { path: name, err: e, fallback: true }).await;
                    }
                }
            }
            if win.is_some() {
                break;
            }
        }
        // 剩下还没回来的：回来后建好了的关掉（取消以后它们自己会关，这里兜底）
        if !tries.is_empty() {
            let m = self.clone();
            self.tasks.spawn(async move {
                while let Some(r) = tries.next().await {
                    if let Ok((_, Ok(s))) = r {
                        m.retire_quiet(s, Cause::Abandon);
                    }
                }
            });
        }
        win
    }

    /// 在后台关掉一个没用上的会话，不发事件。
    fn retire_quiet(&self, s: Arc<Session>, why: Cause) {
        self.tasks.spawn(async move {
            s.close(why);
            s.ended.cancelled().await;
        });
    }

    fn spawn_dial(self: &Arc<Self>, to: &str) -> JoinHandle<DialResult> {
        let m = self.clone();
        let p = self.path(to);
        self.tasks.spawn(async move { m.dial(p, m.stop(), Cause::Shutdown).await })
    }

    fn spawn_probe(self: &Arc<Self>) -> JoinHandle<Vec<Probe>> {
        let m = self.clone();
        self.tasks.spawn(async move { m.probe_all().await })
    }

    async fn emit_down(&self, s: &Session) {
        if let Some(segment) = s.segment() {
            self.emit(Event::Down { session: s.id, segment }).await;
        }
    }

    /// 守着当前会话：定期探测，需要时先连新路径再关旧的。返回这次在线的总时长（含切换），以及最后那段会话为什么结束
    /// （停了的时候是 `None`）。`followups` 非空时按它补探（Hub 重启以后，见 `rounds`）。
    async fn serve(self: &Arc<Self>, mut s: Arc<Session>, followups: Vec<Duration>, seen_kick: &mut u64) -> (Duration, Option<Cause>) {
        let up_at = Instant::now();
        let mut streak = Streak::default();
        let mut probe: Option<JoinHandle<Vec<Probe>>> = None;
        let mut probe_why = Why::Periodic;
        let mut dial: Option<(String, JoinHandle<DialResult>)> = None;
        let mut retiring: FuturesUnordered<JoinHandle<Arc<Session>>> = FuturesUnordered::new();
        let reprobe = tokio::time::sleep(self.jitter());
        tokio::pin!(reprobe);
        let far = || tokio::time::Instant::now() + Duration::from_secs(86400 * 365);
        let mut rounds = Rounds::new(followups);
        let follow = tokio::time::sleep(rounds.arm().unwrap_or_default());
        tokio::pin!(follow);
        let mut last_deg: Option<Instant> = None;

        let end = loop {
            let kick_fut = self.sh.kick.notified();
            tokio::pin!(kick_fut);
            kick_fut.as_mut().enable();
            let kick_pending = self.sh.kick_gen.load(Ordering::Acquire) != *seen_kick;
            if kick_pending {
                *seen_kick = self.sh.kick_gen.load(Ordering::Acquire);
                if probe.is_none() && s.alive() {
                    probe_why = Why::Periodic;
                    probe = Some(self.spawn_probe());
                }
            }
            tokio::select! {
                _ = self.stop().cancelled() => {
                    s.close(Cause::Shutdown);
                    s.ended.cancelled().await;
                    break None;
                }
                _ = &mut kick_fut => {
                    *seen_kick = self.sh.kick_gen.load(Ordering::Acquire);
                    if probe.is_none() && s.alive() {
                        probe_why = Why::Periodic;
                        probe = Some(self.spawn_probe());
                    }
                }
                _ = s.ended.cancelled() => {
                    // 切换用的新会话恰好已经建好：直接接管，省掉一轮探测和重连
                    if let Some((to, h)) = dial.take() {
                        if h.is_finished() {
                            match h.await {
                                Ok(Ok(ns)) if ns.alive() => {
                                    self.swap(&mut s, ns, Why::Failover, false, &mut retiring).await;
                                    rounds.dialed(true, probe.is_some());
                                    continue;
                                }
                                Ok(Ok(ns)) => self.retire_quiet(ns, Cause::Abandon),
                                Ok(Err(e)) => self.emit(Event::SwitchFail { path: to, err: e }).await,
                                Err(_) => {}
                            }
                        } else {
                            dial = Some((to, h));
                        }
                    }
                    break s.segment().map(|g| g.cause);
                }
                Some(old) = retiring.next(), if !retiring.is_empty() => {
                    if let Ok(old) = old {
                        self.emit_down(&old).await;
                    }
                }
                _ = s.degraded.notified() => {
                    // 丢了一个心跳：不等定期探测，马上看看别的路；已经在探测就不占用冷却
                    if probe.is_none() && last_deg.is_none_or(|t| t.elapsed() >= self.cfg.degraded_cooldown) {
                        last_deg = Some(Instant::now());
                        probe_why = Why::Degraded;
                        probe = Some(self.spawn_probe());
                    }
                }
                _ = &mut reprobe => {
                    reprobe.as_mut().reset(far());
                    if probe.is_none() {
                        probe_why = Why::Periodic;
                        probe = Some(self.spawn_probe());
                    }
                }
                _ = &mut follow, if rounds.armed() => {
                    if rounds.fired(probe.is_some(), dial.is_some()) {
                        probe_why = Why::RestartFollowup;
                        probe = Some(self.spawn_probe());
                    }
                }
                ps = join(&mut probe), if probe.is_some() => {
                    probe = None;
                    reprobe.as_mut().reset(tokio::time::Instant::now() + self.jitter());
                    let Some(ps) = ps else { continue };
                    if self.stop().is_cancelled() {
                        continue;
                    }
                    // 上一次切换还在建连：这一轮只报事件、不判（`None`），欠着的补探留到建连结束
                    let verdict = rounds.judge(dial.is_some());
                    let why = if verdict == Some(true) { Why::RestartFollowup } else { probe_why };
                    let live = s.live();
                    self.emit(Event::Probe { why, probes: ps.clone(), path: Some(s.path.name.clone()), live: live.0, live_n: live.1 }).await;
                    let Some(followup) = verdict else { continue };
                    let confirm = if followup { 1 } else { self.cfg.switch_confirm };
                    if let Some(to) = streak.decide(&s.path.name, &s.colo(), live, &ps, self.thresholds(), confirm) {
                        rounds.dial(followup);
                        dial = Some((to.clone(), self.spawn_dial(&to)));
                    } else if let Some(d) = rounds.stay(followup, ps.iter().all(|p| p.ok)) {
                        follow.as_mut().reset(tokio::time::Instant::now() + d);
                    }
                }
                r = async { (&mut dial.as_mut().expect("select! 分支已守卫 dial.is_some()").1).await.ok() }, if dial.is_some() => {
                    let (to, _) = dial.take().expect("select! 分支已守卫 dial.is_some()");
                    let r = match r {
                        Some(Ok(ns)) if !ns.alive() => {
                            self.retire_quiet(ns, Cause::Abandon);
                            Err("新会话建好后马上断了".to_string())
                        }
                        Some(r) => r,
                        None => Err("建连任务没了".into()),
                    };
                    let ok = match r {
                        Ok(ns) if self.stop().is_cancelled() => {
                            self.retire_quiet(ns, Cause::Abandon);
                            false
                        }
                        Ok(ns) => {
                            let why = if to == s.path.name { Why::Reconnect } else { Why::Switch };
                            self.swap(&mut s, ns, why, true, &mut retiring).await;
                            true
                        }
                        Err(e) => {
                            self.emit(Event::SwitchFail { path: to, err: e }).await;
                            false
                        }
                    };
                    let (arm, now) = rounds.dialed(ok, probe.is_some());
                    if let Some(d) = arm {
                        follow.as_mut().reset(tokio::time::Instant::now() + d);
                    }
                    if now && !self.stop().is_cancelled() {
                        probe_why = Why::RestartFollowup;
                        probe = Some(self.spawn_probe());
                    }
                }
            }
        };
        self.finish(s, dial, retiring).await;
        (up_at.elapsed(), end)
    }

    /// 换上新会话；旧的在后台关（旧路径如果是黑洞，关闭握手要等好几秒，不能卡住管理循环），关完发 `Down`。
    /// 旧的已经断了（failover）就直接发它的 `Down`。
    async fn swap(
        self: &Arc<Self>,
        s: &mut Arc<Session>,
        ns: Arc<Session>,
        why: Why,
        close_old: bool,
        retiring: &mut FuturesUnordered<JoinHandle<Arc<Session>>>,
    ) {
        let old = std::mem::replace(s, ns);
        self.set_cur(Some(s.clone()));
        if close_old {
            retiring.push(self.tasks.spawn(async move {
                old.close(Cause::Switch);
                old.ended.cancelled().await;
                old
            }));
        } else {
            self.emit_down(&old).await;
        }
        self.emit(Event::Up { why, fallback: false, path: s.path.name.clone(), colo: s.colo(), session: s.id }).await;
    }

    /// 当前会话结束（或者停了）以后收尾：正在建的新会话建好了也关掉；切走的旧会话最多等 `RETIRE_WAIT`，剩下的交给后台。
    async fn finish(
        self: &Arc<Self>,
        s: Arc<Session>,
        dial: Option<(String, JoinHandle<DialResult>)>,
        mut retiring: FuturesUnordered<JoinHandle<Arc<Session>>>,
    ) {
        self.set_cur(None);
        if let Some((_, h)) = dial {
            let m = self.clone();
            self.tasks.spawn(async move {
                if let Ok(Ok(ns)) = h.await {
                    m.retire_quiet(ns, Cause::Abandon);
                }
            });
        }
        self.emit_down(&s).await;
        let wait = tokio::time::sleep(RETIRE_WAIT);
        tokio::pin!(wait);
        while !retiring.is_empty() {
            tokio::select! {
                Some(old) = retiring.next() => {
                    if let Ok(old) = old {
                        self.emit_down(&old).await;
                    }
                }
                _ = &mut wait => break,
            }
        }
        if !retiring.is_empty() {
            let m = self.clone();
            self.tasks.spawn(async move {
                while let Some(old) = retiring.next().await {
                    if let Ok(old) = old {
                        m.emit_down(&old).await;
                    }
                }
            });
        }
    }
}

pub(crate) fn round1(f: f64) -> f64 {
    (f * 10.0).round() / 10.0
}

/// 毫秒，保留一位小数。
pub(crate) fn ms(d: Duration) -> f64 {
    round1(d.as_micros() as f64 / 1000.0)
}

pub(crate) fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

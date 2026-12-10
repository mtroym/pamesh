//! Hub 应用状态装配、报表流式响应与有序停机状态机。
//!
//! 职责边界：
//! - `App` 持有令牌、来源白名单、信箱 `Hub`、中继 `Relay`、成员认证 `Auth`、PAR2 两级入口桶与停机标记；
//! - `StatsPages` 边翻页边流式输出 `/hub/stats` JSON，名额（`REPORTS_AT_ONCE = 1`）经 `Held` 绑定到最后一块响应体；
//! - `shutdown` 与 `finish` 严格按「1001 通知 → 等连接退出 → 关 SQLite → 等 linger」顺序收尾。

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use subtle::ConstantTimeEq;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use zeroize::Zeroizing;

use crate::budget::{CONN_EXIT, REPORTS_AT_ONCE, SHUTDOWN_CLOSE, SHUTDOWN_LINGER};
use crate::cli::ServeArgs;
use crate::events::Events;
use crate::fields;
use crate::ingress::{self, Par2Lim, http_error, query_get};
use crate::mailbox::Hub;
use crate::member;
use crate::relay;
use crate::store::{PAGE_ROWS, Store, Table};

/// 运行期核心应用状态。
pub(crate) struct App {
    pub(crate) token: Option<Zeroizing<String>>,
    pub(crate) admin_token: Option<Zeroizing<String>>,
    pub(crate) origins: Vec<String>,
    pub(crate) max_conns: i64,
    pub(crate) hub: Arc<Hub>,
    pub(crate) relay: Arc<relay::Relay>,
    pub(crate) ev: Events,
    /// 当前活跃的普通 `/hub` 请求与连接数（`--max-conns` 管控对象；不含独立 32 槽 `mode=roster`）
    pub(crate) active: AtomicI64,
    pub(crate) stopping: AtomicBool,
    /// `/hub/stats` 并发名额（上限 1，绑定响应内存生命周期 `Held`）
    pub(crate) hub_stats_slot: Arc<Semaphore>,
    pub(crate) tuning: Tuning,
    /// 按名册成员认证状态（同时承载可选 PAR1 兼容网与 PAR2 `--net`）
    pub(crate) member: Option<Arc<member::Auth>>,
    /// PAR2 两级入口来源限流表（定容预分配）
    pub(crate) par2_lim: Par2Lim,
    /// 运行期自升级协调器与管理口触发槽位（仅启用 `auto-upgrade` 特性时存在）
    #[cfg(feature = "auto-upgrade")]
    pub(crate) upgrade: crate::upgrade::UpgradeSlot,
}

/// 停机时限与子系统可调参数（线上为 `Tuning::DEFAULT`，`embed` 测试可调小）。
#[derive(Clone)]
pub(crate) struct Tuning {
    pub(crate) shutdown_close: Duration,
    pub(crate) conn_exit: Duration,
    pub(crate) shutdown_linger: Duration,
    pub(crate) relay: relay::Cfg,
    pub(crate) member: member::Times,
    #[cfg(feature = "turn")]
    pub(crate) turn_nonce_life: Option<Duration>,
    /// 可选覆盖 TURN 凭据最大 TTL（仅无成员认证的 `embed` 互操作测试放宽；线上及成员认证恒用 600s）
    #[cfg(feature = "turn")]
    pub(crate) turn_cred_max_ttl: Option<Duration>,
    /// 静态 TLS 热重载轮询间隔（默认 30s，测试可调小）
    #[cfg(feature = "direct-tls")]
    pub(crate) tls_reload_poll: Duration,
    /// 进程内测试专用：覆盖自升级目标二进制路径，避免改写测试进程自身
    #[cfg(feature = "auto-upgrade")]
    pub(crate) upgrade_target_exe: Option<std::path::PathBuf>,
    /// 进程内测试专用：覆盖自升级产物目标键名
    #[cfg(feature = "auto-upgrade")]
    pub(crate) upgrade_target_triple: Option<String>,
}

impl Tuning {
    pub(crate) const DEFAULT: Tuning = Tuning {
        shutdown_close: SHUTDOWN_CLOSE,
        conn_exit: CONN_EXIT,
        shutdown_linger: SHUTDOWN_LINGER,
        relay: relay::Cfg::DEFAULT,
        member: member::Times::DEFAULT,
        #[cfg(feature = "turn")]
        turn_nonce_life: None,
        #[cfg(feature = "turn")]
        turn_cred_max_ttl: None,
        #[cfg(feature = "direct-tls")]
        tls_reload_poll: crate::direct::STATIC_RELOAD_POLL,
        #[cfg(feature = "auto-upgrade")]
        upgrade_target_exe: None,
        #[cfg(feature = "auto-upgrade")]
        upgrade_target_triple: None,
    };
}

impl App {
    pub(crate) fn has_token(&self) -> bool {
        self.token.is_some()
    }

    /// 常数时间核对 PAR1 共享令牌（URL 参数 `k`）；纯 PAR2 未配置令牌时恒为 false。
    pub(crate) fn auth_token(&self, q: Option<&str>) -> bool {
        let Some(tok) = &self.token else { return false };
        let k = query_get(q.unwrap_or(""), "k").unwrap_or_default();
        k.as_bytes().ct_eq(tok.as_bytes()).into()
    }

    /// 常数时间核对独立管理口运维令牌：仅认 `Authorization: Bearer <token>`，严禁 URL `?k=`。
    pub(crate) fn auth_admin(&self, headers: &HeaderMap, q: Option<&str>) -> bool {
        let Some(tok) = &self.admin_token else { return false };
        if query_get(q.unwrap_or(""), "k").is_some() {
            return false;
        }
        let Some(val) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
            return false;
        };
        let Some(bearer) = val.strip_prefix("Bearer ") else {
            return false;
        };
        bearer.as_bytes().ct_eq(tok.as_bytes()).into()
    }
}

/// 占用 `App::active` 的一个普通 `/hub` 名额，丢弃时自动归还。
pub(crate) struct ActiveGuard(Arc<App>);

impl ActiveGuard {
    pub(crate) fn try_acquire(app: &Arc<App>) -> Option<Self> {
        let g = ActiveGuard(app.clone());
        if app.active.fetch_add(1, Ordering::SeqCst) + 1 > app.max_conns {
            return None;
        }
        Some(g)
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::SeqCst);
    }
}

/// 将响应体内存块与报表名额绑定（`Bytes::from_owner`）：最后一块交给内核或连接断开后一起释放。
struct Held {
    buf: Vec<u8>,
    _slot: Arc<OwnedSemaphorePermit>,
}

impl AsRef<[u8]> for Held {
    fn as_ref(&self) -> &[u8] {
        &self.buf
    }
}

fn held(buf: Vec<u8>, slot: &Arc<OwnedSemaphorePermit>) -> Bytes {
    Bytes::from_owner(Held { buf, _slot: slot.clone() })
}

/// `/hub/stats` 流式翻页响应（`REPORTS_AT_ONCE = 1`，`Cache-Control: no-store`）。
pub(crate) async fn hub_stats_response(app: &Arc<App>) -> Response {
    let Ok(slot) = app.hub_stats_slot.clone().try_acquire_owned() else {
        let mut r = http_error(StatusCode::SERVICE_UNAVAILABLE, "busy");
        r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return r;
    };
    let st = app.hub.store().clone();
    let first = match st.page(Table::Convs, None).await {
        Ok(p) => p,
        Err(e) => {
            let mut r = http_error(StatusCode::INTERNAL_SERVER_ERROR, &e);
            r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            return r;
        }
    };
    let head = format!(r#"{{"conns":{},"convs":{{"#, app.hub.conns());
    let pages = StatsPages {
        st,
        table: Some(Table::Convs),
        page: Some(first),
        after: None,
        head: head.into_bytes(),
        comma: false,
        slot: Arc::new(slot),
    };
    let mut r = Body::from_stream(futures_util::stream::unfold(pages, StatsPages::next)).into_response();
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

struct StatsPages {
    st: Store,
    table: Option<Table>,
    page: Option<Vec<(String, i64)>>,
    after: Option<String>,
    head: Vec<u8>,
    comma: bool,
    slot: Arc<OwnedSemaphorePermit>,
}

impl StatsPages {
    async fn next(mut self) -> Option<(Result<Bytes, String>, StatsPages)> {
        let table = self.table?;
        let page = match self.page.take() {
            Some(p) => p,
            None => match self.st.page(table, self.after.take()).await {
                Ok(p) => p,
                Err(e) => {
                    self.table = None;
                    return Some((Err(e), self));
                }
            },
        };
        let mut out = std::mem::take(&mut self.head);
        out.reserve(page.iter().map(|(k, _)| k.len() + 24).sum());
        for (k, v) in &page {
            if self.comma {
                out.push(b',');
            }
            self.comma = true;
            if let Err(e) = serde_json::to_writer(&mut out, k) {
                self.table = None;
                return Some((Err(e.to_string()), self));
            }
            out.push(b':');
            out.extend_from_slice(v.to_string().as_bytes());
        }
        if page.len() == PAGE_ROWS {
            self.after = page.into_iter().next_back().map(|(k, _)| k);
        } else {
            self.comma = false;
            match table {
                Table::Convs => {
                    out.extend_from_slice(br#"},"senders":{"#);
                    self.table = Some(Table::Senders);
                }
                Table::Senders => {
                    out.extend_from_slice(b"}}\n");
                    self.table = None;
                }
            }
        }
        let b = held(out, &self.slot);
        Some((Ok(b), self))
    }
}

/// 停机时需要等待的两组任务集合。
#[derive(Clone, Default)]
pub(crate) struct Tasks {
    pub(crate) conns: TaskTracker,
    pub(crate) lingers: TaskTracker,
}

/// 打开事件日志与 SQLite，构建 `App` 与主路由（及可选管理口路由）。
pub(crate) fn build(a: &ServeArgs) -> Result<(Arc<App>, Router), String> {
    build_tuned(a, Tuning::DEFAULT)
}

pub(crate) fn build_tuned(a: &ServeArgs, mut tuning: Tuning) -> Result<(Arc<App>, Router), String> {
    if let Some(c) = a.relay_token_conns {
        tuning.relay.token_conns = c;
    }
    if let Some(p) = a.relay_token_pairs {
        tuning.relay.token_pairs = p;
    }
    let token = a.resolve_token()?;
    let admin_token = a.resolve_admin_token()?;
    let nets = a.parse_nets()?;
    let ev = Events::open(&a.events).map_err(|e| format!("{}: {e}", a.events))?;
    let st = Store::open(&a.hub_db)?;
    let member = member_auth(a, &nets, &tuning, &st, &ev)?;
    let hub = Hub::with_auth(st, ev.clone(), member.clone());
    let relay = relay::Relay::with_auth(ev.clone(), tuning.relay.clone(), member.clone());
    #[cfg(feature = "auto-upgrade")]
    let upgrade = crate::upgrade::UpgradeSlot::from_args(
        &a.auto_upgrade,
        &a.hub_db,
        tuning.upgrade_target_exe.clone(),
        tuning.upgrade_target_triple.clone(),
    )?;
    let app = Arc::new(App {
        token,
        admin_token,
        origins: a.origins.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect(),
        max_conns: a.max_conns,
        hub,
        relay,
        ev,
        active: AtomicI64::new(0),
        stopping: AtomicBool::new(false),
        hub_stats_slot: Arc::new(Semaphore::new(REPORTS_AT_ONCE)),
        tuning,
        member,
        par2_lim: Par2Lim::new(),
        #[cfg(feature = "auto-upgrade")]
        upgrade,
    });
    let router = ingress::router(app.clone());
    Ok((app, router))
}

fn member_auth(
    a: &ServeArgs,
    nets: &[pa_proto::id::NetGenesis],
    tuning: &Tuning,
    st: &Store,
    ev: &Events,
) -> Result<Option<Arc<member::Auth>>, String> {
    let has_legacy = !a.roster_conv.is_empty();
    let has_par2 = !nets.is_empty();
    if !has_legacy && !has_par2 {
        if !a.roster_genesis.is_empty()
            || !a.hub_id.is_empty()
            || a.token_max_conns.is_some()
            || a.relay_token_conns.is_some()
            || a.relay_token_pairs.is_some()
        {
            return Err(
                "--roster-genesis、--hub-id、--token-max-conns、--relay-token-conns、--relay-token-pairs 要和 --roster-conv 或 --net 一起给"
                    .into(),
            );
        }
        return Ok(None);
    }
    if !pa_proto::auth::is_hub_id(&a.hub_id) {
        return Err("--hub-id 要 1–64 个 [A-Za-z0-9._:-]".into());
    }
    let legacy = if has_legacy {
        if !pa_proto::id::is_conv(&a.roster_conv) {
            return Err(format!("--roster-conv 不是合法的会话名：{:?}", a.roster_conv));
        }
        let g = member::parse_genesis(&a.roster_genesis).ok_or("--roster-genesis 要 64 位 hex（名册创世条目的哈希）")?;
        Some((a.roster_conv.as_str(), g))
    } else {
        if !a.roster_genesis.is_empty() {
            return Err("--roster-genesis 需要配合 --roster-conv 使用（PAR2 请用 --net）".into());
        }
        None
    };
    let token_mb = match a.token_max_conns {
        None => member::default_token_max_conns(a.max_conns),
        Some(n) => {
            if a.max_conns < 0 || i64::try_from(n).is_err() || (n as i64) > a.max_conns {
                return Err(format!("--token-max-conns（{n}）不能超过 --max-conns（{}）", a.max_conns));
            }
            n
        }
    };
    if tuning.relay.token_conns > tuning.relay.max_conns {
        return Err(format!("--relay-token-conns（{}）不能超过 Relay 总连接数（{}）", tuning.relay.token_conns, tuning.relay.max_conns));
    }
    if tuning.relay.token_pairs > tuning.relay.max_pairs || tuning.relay.token_pairs > tuning.relay.token_conns {
        return Err(format!(
            "--relay-token-pairs（{}）不能超过 Relay 总对数（{}）或 --relay-token-conns（{}）",
            tuning.relay.token_pairs, tuning.relay.max_pairs, tuning.relay.token_conns
        ));
    }
    Ok(Some(member::Auth::new_multi(legacy, nets, a.net_home, &a.hub_id, tuning.member, token_mb, st.clone(), ev.clone())))
}

/// 启动预读名册（限时 `prepare_wait`）。
pub(crate) async fn prepare(app: &App) {
    if let Some(a) = &app.member {
        let _ = tokio::time::timeout(app.tuning.member.prepare_wait, a.prepare_all()).await;
    }
}

pub(crate) fn start_event_fields(
    a: &ServeArgs,
    #[cfg(feature = "turn")] turn_cfg: Option<&crate::turn::Config>,
) -> serde_json::Map<String, serde_json::Value> {
    #[cfg(feature = "direct-tls")]
    let direct = a.direct_listen.as_str();
    #[cfg(not(feature = "direct-tls"))]
    let direct = "";
    #[cfg(feature = "stun")]
    let stun = a.stun_listen.as_str();
    #[cfg(not(feature = "stun"))]
    let stun = "";
    let mut start = fields! {"listen" => a.listen, "direct" => direct, "stun" => stun, "hub" => true, "impl" => "rust"};
    if !a.admin_listen.is_empty() {
        start.insert("admin".into(), serde_json::Value::String(a.admin_listen.clone()));
    }
    if !a.roster_conv.is_empty() {
        start.insert("roster_conv".into(), serde_json::Value::String(a.roster_conv.clone()));
    }
    if !a.nets.is_empty() {
        let ids: Vec<String> = a.nets.iter().filter_map(|h| pa_proto::id::NetGenesis::from_hex(h).map(|g| g.net_id())).collect();
        start.insert("nets".into(), serde_json::Value::String(ids.join(",")));
    }
    #[cfg(feature = "turn")]
    if let Some(tc) = turn_cfg {
        let addrs: Vec<String> = tc.listen.iter().map(ToString::to_string).collect();
        start.insert("turn".into(), serde_json::Value::String(addrs.join(",")));
    }
    start
}

/// 停机前半段：记 `stop`、拒新连接、以 1001 并行关闭信箱与 Relay 连接。
pub(crate) async fn shutdown(app: &App, restart: &CancellationToken, quit: impl Future<Output = ()>) {
    tokio::select! {
        _ = quit => {}
        _ = restart.cancelled() => {}
    }
    app.ev.log("stop", fields! {});
    app.stopping.store(true, Ordering::SeqCst);
    let d = app.tuning.shutdown_close;
    tokio::join!(app.hub.shutdown(d), app.relay.shutdown(d));
}

/// 停机后半段：等连接退出 → 关库 → 等 linger 排空。
pub(crate) async fn finish(tasks: &Tasks, limits: (Duration, Duration), close: impl Future<Output = ()>) -> (bool, bool) {
    tasks.conns.close();
    let exited = tokio::time::timeout(limits.0, tasks.conns.wait()).await.is_ok();
    if !exited {
        eprintln!("pa-hub: 停机时还有连接没退出（等了 {:?}），直接关库", limits.0);
    }
    close.await;
    tasks.lingers.close();
    let drained = tokio::time::timeout(limits.1, tasks.lingers.wait()).await.is_ok();
    if !drained {
        eprintln!("pa-hub: 停机时还有连接在 linger（{:?} 没等完），直接退出", limits.1);
    }
    (exited, drained)
}

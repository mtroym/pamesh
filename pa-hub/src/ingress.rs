//! 统一 HTTP / WebSocket 入口路由层与独立运维路由。
//!
//! 严格入口判定顺序（`/hub`、`/relay`）：
//! `方法(非 GET → 404) → 停机(503) → Origin(403；HTTPS/CF 拒 http://；/relay 拒一切 Origin) → 令牌/路由空间(403) → 参数(400) → 两级 PAR2 来源桶(503 rate) → 成员认证(v1 / PAR2 v2，PAR2 缺 fpr 403) → 名额(503 busy / busy fpr) → 升级`。
//!
//! 物理隔离红线：
//! - `/hub/stats` 仅挂载在 `admin_router`（`--admin-listen` 独立回环口），严禁出现在主路由或直连路由；
//! - 运维鉴权仅认 `Authorization: Bearer <admin-token>`（禁 URL `?k=`），保持 `hub_stats_slot = 1` 与 `Cache-Control: no-store`；
//! - 全路径未知路由与非法 HTTP 方法统一 `404`（不返回 `405` 或 `Allow`）。

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::Router;
use axum::body::Body;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::{Extension, RawQuery, Request, State, WebSocketUpgrade};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use pa_proto::auth::{Purpose, PurposeV2};

use crate::app::{ActiveGuard, App, hub_stats_response};
use crate::budget::{PAR2_T1_SOURCES, PAR2_T2_SOURCES, ROSTER_PER_FPR};
use crate::mailbox::{self, Meta};
use crate::member::rate::SampledLim;
use crate::member::roster_http;
use crate::member::{self, Share};
use crate::origin;
use crate::relay;
use crate::sock;
use crate::space::Space;
use crate::ws;

/// 请求从哪个监听进来：经 cloudflared 的本机监听、直连 TLS 入口、或独立管理口。
#[derive(Clone)]
pub(crate) struct Ingress {
    pub(crate) direct: bool,
    pub(crate) peer: SocketAddr,
    pub(crate) ctl: sock::Ctl,
}

/// PAR2 两级入口来源桶：
/// - Tier 1：纯 `src_key`（IPv4 `/32`、IPv6 `/64`），先于 401 挑战与未知 `fpr` 查询，绝不为未知 `fpr` 建表项；
/// - Tier 2：`(src_key, fpr)`，仅在内存名册确认 `fpr` 在册且未吊销后、Ed25519 验签前查/罚。
pub(crate) struct Par2Lim {
    t1: Mutex<SampledLim<u128>>,
    t2: Mutex<SampledLim<(u128, [u8; 32])>>,
}

impl Par2Lim {
    pub(crate) fn new() -> Self {
        let now = Instant::now();
        Self {
            t1: Mutex::new(SampledLim::new(PAR2_T1_SOURCES, 20.0, 60.0, now)),
            t2: Mutex::new(SampledLim::new(PAR2_T2_SOURCES, 4.0, 20.0, now)),
        }
    }

    pub(crate) fn take_t1(&self, src: u128, now: Instant) -> Result<(), u64> {
        self.t1.lock().expect("par2 tier1 mutex poisoned (fail-closed)").take(src, now)
    }

    pub(crate) fn take_t2(&self, key: (u128, [u8; 32]), now: Instant) -> Result<(), u64> {
        self.t2.lock().expect("par2 tier2 mutex poisoned (fail-closed)").take(key, now)
    }

    pub(crate) fn penalize_t2(&self, key: (u128, [u8; 32]), now: Instant, cost: f64) {
        self.t2.lock().expect("par2 tier2 mutex poisoned (fail-closed)").penalize(key, now, cost);
    }
}

/// 来源地址的计数键：IPv4 整个地址，IPv6 前 64 位（v4-mapped 当 IPv4）。
pub(crate) fn source_key(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => u32::from(v4) as u128,
            None => (u128::from(v6) >> 64) | (1 << 127),
        },
        IpAddr::V4(v4) => u32::from(v4) as u128,
    }
}

/// 每个来源的连接计数表（全路径 fail-closed；`Drop` 仅在锁未中毒时归还名额，避免展开期二次 panic）。
#[derive(Clone, Default)]
pub(crate) struct Sources(pub(crate) Arc<Mutex<HashMap<u128, usize>>>);

pub(crate) struct SourceGuard(Sources, u128);

impl Sources {
    pub(crate) fn enter(&self, key: u128, cap: usize) -> Option<SourceGuard> {
        let mut m = self.0.lock().expect("sources mutex poisoned (fail-closed)");
        let n = m.entry(key).or_insert(0);
        if *n >= cap {
            return None;
        }
        *n += 1;
        Some(SourceGuard(self.clone(), key))
    }
}

impl Drop for SourceGuard {
    fn drop(&mut self) {
        if let Ok(mut m) = (self.0).0.lock()
            && let Some(n) = m.get_mut(&self.1)
        {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.1);
            }
        }
    }
}

/// 查询参数的第一个值。
pub(crate) fn query_get(q: &str, key: &str) -> Option<String> {
    form_urlencoded::parse(q.as_bytes()).find(|(k, _)| k == key).map(|(_, v)| v.into_owned())
}

/// 纯文本错误响应。
pub(crate) fn http_error(code: StatusCode, msg: &str) -> Response {
    let mut r = (code, format!("{msg}\n")).into_response();
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    r
}

pub(crate) fn header_str(h: &HeaderMap, name: &str) -> String {
    h.get(name).map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()).unwrap_or_default()
}

/// 来源 IP 口径：直连 TLS 口看 TCP 对端；本机回环反代口信 `Cf-Connecting-Ip`，缺或非法时回落 TCP 对端。
pub(crate) fn relay_src(direct: bool, peer: IpAddr, cf_connecting_ip: &str) -> IpAddr {
    if direct {
        return peer;
    }
    cf_connecting_ip.trim().parse().unwrap_or(peer)
}

/// 是否经 HTTPS / Cloudflare 安全入口进入（用于禁止 `Origin: http://` 降级）。
fn is_secure_ingress(ing: &Ingress, h: &HeaderMap) -> bool {
    if ing.direct || h.contains_key("cf-ray") || h.contains_key("cf-connecting-ip") {
        return true;
    }
    if header_str(h, "x-forwarded-proto").eq_ignore_ascii_case("https") {
        return true;
    }
    header_str(h, "cf-visitor").contains("\"https\"")
}

/// 提取信箱 `Meta`（入口类型与 CF 落点机房）。
fn meta_of(ing: &Ingress, h: &HeaderMap) -> Meta {
    if ing.direct {
        return Meta { path: "direct".into(), colo: "DIRECT".into() };
    }
    let ray = header_str(h, "cf-ray");
    let colo = ray.rfind('-').map(|i| ray[i + 1..].to_string()).unwrap_or_default();
    Meta { path: "cf".into(), colo }
}

#[allow(clippy::result_large_err, reason = "Err 即响应")]
fn check_origin(app: &App, ing: &Ingress, h: &HeaderMap) -> Result<(), Response> {
    origin::authenticate(&header_str(h, "host"), &header_str(h, "origin"), &app.origins, is_secure_ingress(ing, h))
        .map_err(|e| http_error(StatusCode::FORBIDDEN, &e))
}

/// 路由判别：该请求属于 PAR2 网络空间还是传统令牌空间（第 3 步先于第 4 步参数校验完成空间与令牌校验）。
enum RouteSpace {
    Par2(Option<String>),
    LegacyToken,
}

#[allow(clippy::result_large_err, reason = "Err 即响应")]
fn route_space(app: &App, q: &str) -> Result<RouteSpace, Response> {
    if let Some(net) = query_get(q, "net") {
        return if app.member.as_ref().is_some_and(|m| m.has_par2_net(&net)) {
            Ok(RouteSpace::Par2(Some(net)))
        } else {
            Err(http_error(StatusCode::FORBIDDEN, "forbidden"))
        };
    }
    let has_k = query_get(q, "k").is_some();
    let has_fpr = query_get(q, pa_proto::auth::Q_FPR).is_some();
    let has_par2 = app.member.as_ref().is_some_and(|m| m.has_par2());
    let has_legacy = app.member.as_ref().is_some_and(|m| m.has_legacy());
    // 无 ?net= 时：纯 PAR2 模式、未带 k=、或双模（仅 --net 无 --roster-conv）带 fpr= 均走 PAR2，绝不静默降级为纯令牌
    if has_par2 && (!app.has_token() || !has_k || (!has_legacy && has_fpr)) {
        return Ok(RouteSpace::Par2(None));
    }
    if !app.auth_token(Some(q)) {
        return Err(http_error(StatusCode::FORBIDDEN, "forbidden"));
    }
    Ok(RouteSpace::LegacyToken)
}

/// PAR2 请求缺失 `fpr` 时：先过 Tier 1 来源桶（503 rate），再直接 `403 auth member`（先于参数解析防泄漏 400）。
#[allow(clippy::result_large_err, reason = "Err 即响应")]
fn require_par2_fpr(app: &App, q: &str, src_k: u128) -> Result<(), Response> {
    if query_get(q, pa_proto::auth::Q_FPR).is_some() {
        return Ok(());
    }
    if app.par2_lim.take_t1(src_k, Instant::now()).is_err() {
        return Err(http_error(StatusCode::SERVICE_UNAVAILABLE, "rate"));
    }
    Err(http_error(StatusCode::FORBIDDEN, "auth member"))
}

/// 构建主入口与直连入口共用路由（严禁挂载 `/hub/stats`、`/ws`、`/stats`、`/`）。
pub(crate) fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/healthz", any(healthz))
        .route("/hub", any(hub_ws))
        .route("/relay", any(relay_ws))
        .route("/hub/roster", any(roster_endpoint))
        .fallback(not_found)
        .layer(axum::middleware::from_fn_with_state(app.clone(), mark))
        .with_state(app)
}

/// 仅测试用：在主路由套上 `mark` 中间件之前合并受控慢/大测试路由（生产代码不存在）。
#[cfg(test)]
pub(crate) fn router_with_extra(app: Arc<App>, extra: Router) -> Router {
    Router::new()
        .route("/healthz", any(healthz))
        .route("/hub", any(hub_ws))
        .route("/relay", any(relay_ws))
        .route("/hub/roster", any(roster_endpoint))
        .fallback(not_found)
        .with_state(app.clone())
        .merge(extra)
        .layer(axum::middleware::from_fn_with_state(app, mark))
}

/// 构建独立运维管理口路由（仅挂载于 `--admin-listen` 强制回环地址）。
pub(crate) fn admin_router(app: Arc<App>) -> Router {
    Router::new()
        .route("/hub/stats", any(admin_hub_stats))
        .route("/hub/version", any(crate::upgrade::admin_hub_version))
        .route("/hub/upgrade", any(crate::upgrade::admin_hub_upgrade))
        .fallback(not_found)
        .layer(axum::middleware::from_fn_with_state(app.clone(), mark_admin))
        .with_state(app)
}

pub(crate) async fn not_found() -> Response {
    http_error(StatusCode::NOT_FOUND, "404 page not found")
}

async fn healthz(method: Method) -> Response {
    if method == Method::GET || method == Method::HEAD { (StatusCode::OK, "ok\n").into_response() } else { not_found().await }
}

/// 主入口请求标记中间件：仅传统令牌路径在令牌通过时预标记 `REQ_AUTHED`；PAR2 须在成员认证验签通过后记 `REQ_AUTHED`，升级后才 `trusted()`。
async fn mark(State(app): State<Arc<App>>, req: Request, next: axum::middleware::Next) -> Response {
    if let Some(ing) = req.extensions().get::<Ingress>() {
        let src = relay_src(ing.direct, ing.peer.ip(), &header_str(req.headers(), "cf-connecting-ip"));
        let q = req.uri().query().unwrap_or("");
        let authed = matches!(route_space(&app, q), Ok(RouteSpace::LegacyToken));
        ing.ctl.seen(source_key(src), authed);
    }
    next.run(req).await
}

/// 管理口请求标记中间件：仅在合法 `Authorization: Bearer` 运维令牌通过时记 `authed = true`。
async fn mark_admin(State(app): State<Arc<App>>, req: Request, next: axum::middleware::Next) -> Response {
    if let Some(ing) = req.extensions().get::<Ingress>() {
        let authed = app.auth_admin(req.headers(), req.uri().query());
        ing.ctl.seen(source_key(ing.peer.ip()), authed);
    }
    next.run(req).await
}

/// `--admin-listen` 上的 `/hub/stats`：仅 GET/HEAD、禁 URL `?k=`、强校 `Authorization: Bearer`、`Cache-Control: no-store`。
async fn admin_hub_stats(State(app): State<Arc<App>>, method: Method, RawQuery(q): RawQuery, headers: HeaderMap) -> Response {
    if !(method == Method::GET || method == Method::HEAD) {
        return not_found().await;
    }
    if !app.auth_admin(&headers, q.as_deref()) {
        let mut r = http_error(StatusCode::FORBIDDEN, "forbidden");
        r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return r;
    }
    hub_stats_response(&app).await
}

/// `/hub` 与 `/hub?mode=roster`：严格遵守入口判定顺序（`docs/specs/hub-protocol.md` §2）。
async fn hub_ws(
    State(app): State<Arc<App>>,
    method: Method,
    Extension(ing): Extension<Ingress>,
    RawQuery(q): RawQuery,
    headers: HeaderMap,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    if method != Method::GET {
        return not_found().await;
    }
    // 1. 停机（503）
    if app.stopping.load(Ordering::SeqCst) {
        return http_error(StatusCode::SERVICE_UNAVAILABLE, "shutting down");
    }
    // 2. Origin（403）
    if let Err(r) = check_origin(&app, &ing, &headers) {
        return r;
    }
    let q_str = q.as_deref().unwrap_or("");
    let src = relay_src(ing.direct, ing.peer.ip(), &header_str(&headers, "cf-connecting-ip"));
    let src_k = source_key(src);

    // 3. 令牌 / 路由空间（403；无效 ?net= 或无权令牌先于参数 400 拦截）
    let rspace = match route_space(&app, q_str) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if matches!(rspace, RouteSpace::Par2(_))
        && let Err(r) = require_par2_fpr(&app, q_str, src_k)
    {
        return r;
    }

    // 4. 参数（400）
    let roster_mode = match query_get(q_str, "mode").as_deref() {
        None => false,
        Some("roster") => true,
        Some(_) => return http_error(StatusCode::BAD_REQUEST, "bad request"),
    };

    // 5–6. 两级 PAR2 来源桶（503 rate）+ 成员认证（v1 / PAR2 v2）
    let grant = match rspace {
        RouteSpace::Par2(net_id) => {
            let Some(a) = &app.member else {
                return http_error(StatusCode::FORBIDDEN, "forbidden");
            };
            let purpose = if roster_mode { PurposeV2::HubRoster } else { PurposeV2::Hub };
            match a.check_par2(net_id.as_deref(), q_str, &purpose, roster_mode, src_k, &app.par2_lim) {
                Ok(g) => Some(g),
                Err(r) => return r,
            }
        }
        RouteSpace::LegacyToken => {
            if roster_mode {
                let Some(a) = &app.member else {
                    return http_error(StatusCode::FORBIDDEN, "auth member");
                };
                match a.check_legacy_roster_mode(q_str).await {
                    Ok(g) => Some(g),
                    Err(r) => return r,
                }
            } else if let Some(a) = &app.member
                && a.has_legacy()
            {
                match a.check(q_str, &Purpose::Hub).await {
                    Ok(g) => g,
                    Err(r) => return r,
                }
            } else {
                None
            }
        }
    };
    // 本次请求成员认证通过：仅置可被 Keep-Alive 下一次请求覆盖的 REQ_AUTHED，严禁在升级前调 `trusted()`
    if grant.is_some() {
        ing.ctl.seen(src_k, true);
    }

    // 7. 名额（503 busy / busy fpr）
    let (active, share): (Option<ActiveGuard>, Option<Share>) = if roster_mode {
        let Some(a) = &app.member else {
            return http_error(StatusCode::FORBIDDEN, "auth member");
        };
        let Some(g) = &grant else {
            return http_error(StatusCode::FORBIDDEN, "auth member");
        };
        let Ok(pool_p) = a.roster_pool.clone().try_acquire_owned() else {
            return http_error(StatusCode::SERVICE_UNAVAILABLE, "busy");
        };
        let Some(fpr_g) = a.fpr_roster.enter(member::space_fpr_key(g.space, &g.fpr), ROSTER_PER_FPR) else {
            return http_error(StatusCode::SERVICE_UNAVAILABLE, "busy fpr");
        };
        // 将独立 32 槽池令牌和每成员守卫一起随连接持有
        let combined = Share::Count { _g: fpr_g };
        // 用内部子作用域外移保存 pool_p：放进 on_upgrade 闭包
        return upgrade_hub(app, ing, headers, ws, None, grant, Some(combined), Some(pool_p), true);
    } else {
        let active = match ActiveGuard::try_acquire(&app) {
            Some(g) => g,
            None => return http_error(StatusCode::SERVICE_UNAVAILABLE, "busy"),
        };
        let share = match (&app.member, &grant) {
            (None, _) => None,
            (Some(a), None) => match a.token_mb.clone().try_acquire_owned() {
                Ok(p) => Some(Share::Sem { _p: p }),
                Err(_) => return http_error(StatusCode::SERVICE_UNAVAILABLE, "busy"),
            },
            (Some(a), Some(g)) => {
                let busy_msg = if matches!(g.space, Space::Net(_)) { "busy fpr" } else { "busy" };
                match a.fpr_mb.enter(member::space_fpr_key(g.space, &g.fpr), g.mb_cap()) {
                    Some(c) => Some(Share::Count { _g: c }),
                    None => return http_error(StatusCode::SERVICE_UNAVAILABLE, busy_msg),
                }
            }
        };
        (Some(active), share)
    };

    upgrade_hub(app, ing, headers, ws, active, grant, share, None, false)
}

#[allow(clippy::too_many_arguments)]
fn upgrade_hub(
    app: Arc<App>,
    ing: Ingress,
    headers: HeaderMap,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
    active: Option<ActiveGuard>,
    grant: Option<member::Grant>,
    share: Option<Share>,
    roster_pool_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    roster_mode: bool,
) -> Response {
    let ws = match ws {
        Ok(ws) => ws,
        Err(r) => return r.into_response(),
    };
    let meta = meta_of(&ing, &headers);
    let hub = app.hub.clone();
    let lh = ing.ctl.clone();
    let (read_lim, write_lim) = if roster_mode {
        (pa_proto::auth::READ_LIMIT, pa_proto::auth::ROSTER_WRITE_LIMIT)
    } else {
        (mailbox::READ_LIMIT, mailbox::WRITE_LIMIT)
    };
    ws::limits(ws, read_lim, write_lim).on_upgrade(move |socket| async move {
        let _g = (active, share, roster_pool_permit);
        hub.serve(socket, meta, lh, grant).await;
    })
}

/// `/relay`：停机(503) → Origin(403 拒一切 Origin) → 令牌/空间(403) → 参数(400) → 两级桶(503) → 成员认证 → 名额(503) → 升级。
async fn relay_ws(
    State(app): State<Arc<App>>,
    method: Method,
    Extension(ing): Extension<Ingress>,
    RawQuery(q): RawQuery,
    headers: HeaderMap,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    if method != Method::GET {
        return not_found().await;
    }
    // 1. 停机（503）
    if app.stopping.load(Ordering::SeqCst) {
        return http_error(StatusCode::SERVICE_UNAVAILABLE, "shutting down");
    }
    // 2. Origin（403：/relay 拒绝一切 Origin 头，响应体不以 "auth " 开头）
    if let Err(msg) = origin::reject_relay_origin(headers.contains_key(header::ORIGIN)) {
        return http_error(StatusCode::FORBIDDEN, msg);
    }
    let q_str = q.as_deref().unwrap_or("");
    let src = relay_src(ing.direct, ing.peer.ip(), &header_str(&headers, "cf-connecting-ip"));
    let src_k = source_key(src);

    // 3. 令牌 / 路由空间（403；无效 ?net= 或缺 fpr 的 PAR2 请求先于参数 400 拦截并过 Tier 1）
    let rspace = match route_space(&app, q_str) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if matches!(rspace, RouteSpace::Par2(_))
        && let Err(r) = require_par2_fpr(&app, q_str, src_k)
    {
        return r;
    }

    // 4. 参数（400）
    let Some(req) = relay::parse_req(q_str) else {
        return http_error(StatusCode::BAD_REQUEST, "bad request");
    };

    // 5–6. 两级 PAR2 来源桶（503 rate）+ 成员认证（`Kind::Web` 全路径禁 `/relay`）
    let (role, jh) = match req.key {
        relay::Key::I(jh) => (pa_proto::relay::Role::Initiator, jh),
        relay::Key::R(j) => (pa_proto::relay::Role::Responder, pa_proto::relay::jh(&j)),
    };
    let grant = match rspace {
        RouteSpace::Par2(net_id) => {
            let Some(a) = &app.member else {
                return http_error(StatusCode::FORBIDDEN, "forbidden");
            };
            let p = PurposeV2::Relay { rid: &req.rid, role, jh: &jh };
            match a.check_par2(net_id.as_deref(), q_str, &p, false, src_k, &app.par2_lim) {
                Ok(g) => Some(g),
                Err(r) => return r,
            }
        }
        RouteSpace::LegacyToken => match app.relay.auth() {
            Some(a) if a.has_legacy() => match a.check(q_str, &Purpose::Relay { rid: &req.rid, role, jh: &jh }).await {
                Ok(g) => g,
                Err(r) => return r,
            },
            _ => None,
        },
    };

    // 7–8. 名额与升级（仅置可覆盖的 REQ_AUTHED，真正升级进入 `Wire::new` 后才置 `UPGRADED`）
    if grant.is_some() {
        ing.ctl.seen(src_k, true);
    }
    let path = if ing.direct { "direct" } else { "cf" };
    app.relay.handle_as(req, src, path, ws, ing.ctl.clone(), grant)
}

/// `/hub/roster?net=<net_id>`：PAR2 名册写入口（POST）与读头入口（GET）。
async fn roster_endpoint(
    State(app): State<Arc<App>>,
    method: Method,
    Extension(ing): Extension<Ingress>,
    RawQuery(q): RawQuery,
    headers: HeaderMap,
    body: Body,
) -> Response {
    if !(method == Method::GET || method == Method::POST) {
        return not_found().await;
    }
    if app.stopping.load(Ordering::SeqCst) {
        return roster_http::no_store_text(StatusCode::SERVICE_UNAVAILABLE, "shutting down\n".into());
    }
    if let Err(mut r) = check_origin(&app, &ing, &headers) {
        r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return r;
    }
    let Some(auth) = &app.member else {
        return roster_http::no_store_text(StatusCode::NOT_FOUND, "404 page not found\n".into());
    };
    let q_str = q.as_deref().unwrap_or("");
    let net_id = query_get(q_str, "net");
    let src = relay_src(ing.direct, ing.peer.ip(), &header_str(&headers, "cf-connecting-ip"));
    let src_k = source_key(src);
    if method == Method::GET {
        let at = query_get(q_str, "at");
        roster_http::handle_get(auth, net_id.as_deref(), at.as_deref(), src_k)
    } else {
        roster_http::handle_post(auth, &app.hub, net_id.as_deref(), src_k, body).await
    }
}

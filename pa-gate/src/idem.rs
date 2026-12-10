//! 幂等去重与 OPEN 参数解析（`docs/specs/gate-policy.md` §6）。
//!
//! - 键为 `(net, local_identity, peer_fpr, service, id)`：按 `(net, local_identity)` 隔离，用对端 FPR 而非可复用的 cid；
//! - 有界配额：每个 `(net, local_identity, peer_fpr)` 默认上限 1024 条，全局上限 65536 条；满额拒新（`Busy`/`QuotaExceeded`），
//!   绝不淘汰他人或自己的活跃条目；
//! - 时间边界：`pa-link` 的 `off_ms = 本地墙钟 - 对方墙钟`，因此对方 `at` 换算为本地墙钟为 `at + off_ms`（而非 `at - off_ms`）；
//!   早于 `now - ttl`、晚于 `now + max_future`、早于 `boot + boot_margin`，或无 `off` 且处于进程启动后前 `cold_boot_wait`
//!   （默认 120s）均 fail-closed 拒回 `Stale`；
//! - 保留期：`max(插入时刻 + ttl, at_local + ttl)` 并叠加单调钟下界防墙钟回拨；
//! - 锁中毒：安全状态锁严禁 `into_inner()`，中毒即 fail-closed 返回 [`IdemDecision::Poisoned`]。

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pa_proto::id::{Fpr, NetGenesis};
use tokio::time::Instant;

use crate::service::ServiceId;

/// 网关内部时钟（不复用 `pa_link::Clock` 类型名，避免泄漏检查混淆）。
pub trait GateClock: Send + Sync + 'static {
    /// 本地墙钟毫秒。
    fn wall_ms(&self) -> u64;

    /// 单调钟时刻。
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// 默认系统时钟。
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemGateClock;

impl GateClock for SystemGateClock {
    fn wall_ms(&self) -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis().min(u64::MAX as u128) as u64).unwrap_or(0)
    }
}

/// 幂等表配置（默认值严格对齐 `docs/specs/gate-policy.md` §6）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdemConfig {
    /// 保留期（默认 10 分钟）。
    pub ttl: Duration,
    /// 允许 `at` 领先本机墙钟的最大窗口（默认 120 秒）。
    pub max_future: Duration,
    /// 进程重启后的安全边际（默认 10 秒）：`at_local < boot_wall + boot_margin` 判 `Stale`。
    pub boot_margin: Duration,
    /// 无 `off_ms` 时的冷启动拒绝窗（默认 120 秒）。
    pub cold_boot_wait: Duration,
    /// 每个 `(net, local_identity, peer_fpr)` 的条目上限（默认 1024；满额拒新不淘汰）。
    pub max_per_peer: usize,
    /// 整张幂等表全局条目上限（默认 65536；满额拒新不淘汰）。
    pub max_total: usize,
    /// 是否强制要求有副作用的服务（`approve` / `task.dispatch` / `files.push`）必须带 `idem` 参数。
    /// 默认 `false`（兼容未带 `idem` 的旧调用方；一旦带了 `idem` 或开启此开关则严格校验）。
    pub require_on_side_effect: bool,
}

impl Default for IdemConfig {
    fn default() -> Self {
        IdemConfig {
            ttl: Duration::from_secs(600),
            max_future: Duration::from_secs(120),
            boot_margin: Duration::from_secs(10),
            cold_boot_wait: Duration::from_secs(120),
            max_per_peer: 1024,
            max_total: 65_536,
            require_on_side_effect: false,
        }
    }
}

/// OPEN 参数里的幂等令牌：`{"idem":{"at":<ms>,"id":"<32 hex>","h":"<64 hex>"}}`（`docs/specs/gate-policy.md` §6）。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct IdemToken {
    /// 发送方签发时刻（发送方墙钟毫秒）。
    pub at: u64,
    /// 16 字节随机幂等 ID。
    pub id: [u8; 16],
    /// 请求体的 SHA-256（由应用在收到请求体后核对，网关负责同键一致性校验）。
    pub h: [u8; 32],
}

impl fmt::Debug for IdemToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdemToken").field("at", &self.at).field("id", &encode_hex(&self.id)).field("h", &encode_hex(&self.h[..8])).finish()
    }
}

impl IdemToken {
    /// 编码为标准 OPEN 参数 JSON：`{"idem":{"at":...,"id":"...","h":"..."}}`。
    pub fn to_json_params(&self) -> Vec<u8> {
        format!(r#"{{"idem":{{"at":{},"id":"{}","h":"{}"}}}}"#, self.at, encode_hex(&self.id), encode_hex(&self.h)).into_bytes()
    }
}

/// 幂等表唯一键：按 `(net, local_identity, peer_fpr, service, id)` 隔离。
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct IdemKey {
    pub net: NetGenesis,
    pub local_identity: Fpr,
    pub peer: Fpr,
    pub service: ServiceId,
    pub id: [u8; 16],
}

/// 幂等检查的判定结果。
#[derive(Debug)]
pub enum IdemDecision {
    /// 首次执行或上次标了「没开始就失败了」：放行并交出 [`IdemHandle`]；应用未标记即 drop 时 fail-closed 按已完成处理。
    Proceed(IdemHandle),
    /// 同键同 `h` 且已执行完成：回 `dup` 并带结果摘要。
    Duplicate { summary: String },
    /// 同键同 `h` 且仍在执行中：回 `busy`。
    Busy,
    /// `at` 过旧、超前 > 120s、早于启动安全边际，或无 `off` 处于启动后前 120s：回 `stale`。
    Stale,
    /// 同键但 `h` 不同（试图复写/篡改内容）：拒并告警。
    Conflict,
    /// 该对端或全局幂等配额已满（绝不淘汰活跃条目）：回 `busy`。
    QuotaExceeded,
    /// 幂等表锁中毒（fail-closed）：拒绝执行。
    Poisoned,
}

/// 交给应用处理函数的幂等句柄（`docs/specs/gate-policy.md` §6）：
/// - 必须核对 `SHA-256(请求体) == request_hash()`；
/// - 正常执行完调 [`mark_completed`](Self::mark_completed)；未开始就失败调 [`mark_failed_before_start`](Self::mark_failed_before_start)；
/// - **未标记即 `Drop`（含提前返回或 panic）按「已完成」处理（fail-closed）**。
pub struct IdemHandle {
    table: Arc<IdemTable>,
    key: IdemKey,
    hash: [u8; 32],
    settled: bool,
}

impl fmt::Debug for IdemHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdemHandle")
            .field("service", &self.key.service)
            .field("id", &encode_hex(&self.key.id))
            .field("settled", &self.settled)
            .finish()
    }
}

impl IdemHandle {
    /// 请求体期望的 SHA-256 哈希（应用收到请求体后必须核对，对不上即拒，`docs/specs/gate-policy.md` §6）。
    pub fn request_hash(&self) -> [u8; 32] {
        self.hash
    }

    /// 幂等 ID（16 字节）。
    pub fn id(&self) -> [u8; 16] {
        self.key.id
    }

    /// 标明「已执行完成」，记录结果摘要供后续同键重试回 `dup`（超长自动按 UTF-8 边界截断到 192 字节）。
    pub fn mark_completed(&mut self, summary: impl Into<String>) {
        if self.settled {
            return;
        }
        self.settled = true;
        let s = trunc_utf8(&summary.into(), MAX_SUMMARY_BYTES);
        self.table.set_state(&self.key, EntryState::Completed { summary: s });
    }

    /// 标明「还没开始执行就失败了」，允许后续同键同 `h` 的重试重新执行。
    pub fn mark_failed_before_start(&mut self) {
        if self.settled {
            return;
        }
        self.settled = true;
        self.table.set_state(&self.key, EntryState::FailedBeforeStart);
    }
}

impl Drop for IdemHandle {
    fn drop(&mut self) {
        if !self.settled {
            self.settled = true;
            self.table.set_state(&self.key, EntryState::Completed { summary: String::new() });
        }
    }
}

/// 摘要字节上限：保证 `"dup:" + summary` 不超过 Link 的 `MAX_REASON`（256 字节）。
const MAX_SUMMARY_BYTES: usize = 192;

#[derive(Clone, Debug, PartialEq, Eq)]
enum EntryState {
    InFlight,
    Completed { summary: String },
    FailedBeforeStart,
}

#[derive(Clone, Debug)]
struct Entry {
    hash: [u8; 32],
    state: EntryState,
    expires_wall_ms: u64,
    expires_mono: Instant,
}

type PeerScope = (NetGenesis, Fpr, Fpr);

#[derive(Default)]
struct TableState {
    entries: HashMap<IdemKey, Entry>,
    per_peer: HashMap<PeerScope, usize>,
}

impl TableState {
    fn prune_expired(&mut self, now_wall_ms: u64, now_mono: Instant) {
        let mut removed_scopes: Vec<PeerScope> = Vec::new();
        self.entries.retain(|k, e| {
            let expired = !matches!(e.state, EntryState::InFlight) && now_wall_ms >= e.expires_wall_ms && now_mono >= e.expires_mono;
            if expired {
                removed_scopes.push((k.net, k.local_identity, k.peer));
            }
            !expired
        });
        for scope in removed_scopes {
            if let Some(n) = self.per_peer.get_mut(&scope) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    self.per_peer.remove(&scope);
                }
            }
        }
    }
}

/// 按 `(net, local_identity)` 隔离的有界 TTL 幂等表（内存态、不落盘；安全状态锁，中毒即 fail-closed）。
pub struct IdemTable {
    cfg: IdemConfig,
    clock: Arc<dyn GateClock>,
    boot_wall_ms: u64,
    boot_mono: Instant,
    st: Mutex<TableState>,
}

impl fmt::Debug for IdemTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdemTable").field("cfg", &self.cfg).finish_non_exhaustive()
    }
}

impl IdemTable {
    pub fn new(cfg: IdemConfig, clock: Arc<dyn GateClock>) -> Arc<IdemTable> {
        let boot_wall_ms = clock.wall_ms();
        let boot_mono = clock.now();
        Arc::new(IdemTable { cfg, clock, boot_wall_ms, boot_mono, st: Mutex::new(TableState::default()) })
    }

    pub fn config(&self) -> &IdemConfig {
        &self.cfg
    }

    /// 核对时间边界并登记/去重。
    ///
    /// `off_ms` 为 `pa-link` 会话估算的时钟偏差 `本地墙钟 - 对方墙钟`（`Channel::peer_clock_offset_ms` / `SessionInfo::off_ms`）。
    /// 对方 `at` 换算到本地墙钟坐标为 `at + off_ms`。
    pub fn check_and_begin(
        self: &Arc<Self>,
        net: NetGenesis,
        local_identity: Fpr,
        peer: Fpr,
        service: ServiceId,
        token: IdemToken,
        off_ms: Option<i64>,
    ) -> IdemDecision {
        let now_wall = self.clock.wall_ms();
        let now_mono = self.clock.now();

        let ttl_ms = self.cfg.ttl.as_millis().min(u64::MAX as u128) as i128;
        let max_future_ms = self.cfg.max_future.as_millis().min(u64::MAX as u128) as i128;
        let boot_margin_ms = self.cfg.boot_margin.as_millis().min(u64::MAX as u128) as i128;

        // 无时钟偏差估计时，进程启动后前 cold_boot_wait（默认 120s）一律判 Stale（docs/specs/gate-policy.md §6）。
        let at_local: i128 = match off_ms {
            Some(off) => (token.at as i128) + (off as i128),
            None => {
                if now_mono.saturating_duration_since(self.boot_mono) < self.cfg.cold_boot_wait {
                    return IdemDecision::Stale;
                }
                token.at as i128
            }
        };

        let now_i = now_wall as i128;
        let boot_i = self.boot_wall_ms as i128;
        // 严格边界：at_local <= now - ttl 立即判 Stale（消除与 prune_expired 的 >= 精确差一重放洞）。
        if at_local <= now_i - ttl_ms || at_local > now_i + max_future_ms || at_local < boot_i + boot_margin_ms {
            return IdemDecision::Stale;
        }

        // 条目保留期在接收窗 ttl 基础上叠加 max_future 护城河并纳入原始 token.at，
        // 防止网络切路/Hub 延迟导致 off_ms 增大或钟快对端回退无 off_ms 时提前清理已完成条目造成二次执行。
        let ttl_u64 = self.cfg.ttl.as_millis().min(u64::MAX as u128) as u64;
        let max_future_u64 = self.cfg.max_future.as_millis().min(u64::MAX as u128) as u64;
        let retention_ms = ttl_u64.saturating_add(max_future_u64);
        let at_clamped = at_local.clamp(0, u64::MAX as i128) as u64;
        let expires_wall_ms = now_wall.max(at_clamped).max(token.at).saturating_add(retention_ms);
        let safe_retention = self.cfg.ttl.saturating_add(self.cfg.max_future).min(Duration::from_secs(86_400 * 365 * 10));
        let expires_mono = now_mono.checked_add(safe_retention).unwrap_or(now_mono);

        // 安全状态锁：严禁 into_inner()，中毒即 fail-closed。
        let Ok(mut st) = self.st.lock() else {
            tracing::error!(net = ?net, local = ?local_identity, peer = ?peer, "pa-gate: idempotency table lock poisoned; failing closed");
            return IdemDecision::Poisoned;
        };

        st.prune_expired(now_wall, now_mono);

        let key = IdemKey { net, local_identity, peer, service, id: token.id };
        if let Some(existing) = st.entries.get_mut(&key) {
            if existing.hash != token.h {
                tracing::warn!(
                    net = ?net,
                    local = ?local_identity,
                    peer = ?peer,
                    service = %key.service,
                    id = %encode_hex(&token.id),
                    "pa-gate: idempotency key conflict (different request hash)"
                );
                return IdemDecision::Conflict;
            }
            return match &existing.state {
                EntryState::InFlight => IdemDecision::Busy,
                EntryState::Completed { summary } => IdemDecision::Duplicate { summary: summary.clone() },
                EntryState::FailedBeforeStart => {
                    existing.state = EntryState::InFlight;
                    existing.expires_wall_ms = existing.expires_wall_ms.max(expires_wall_ms);
                    existing.expires_mono = existing.expires_mono.max(expires_mono);
                    IdemDecision::Proceed(IdemHandle { table: self.clone(), key, hash: token.h, settled: false })
                }
            };
        }

        let scope = (net, local_identity, peer);
        let peer_count = st.per_peer.get(&scope).copied().unwrap_or(0);
        if peer_count >= self.cfg.max_per_peer || st.entries.len() >= self.cfg.max_total {
            return IdemDecision::QuotaExceeded;
        }

        st.entries.insert(key.clone(), Entry { hash: token.h, state: EntryState::InFlight, expires_wall_ms, expires_mono });
        *st.per_peer.entry(scope).or_default() += 1;
        IdemDecision::Proceed(IdemHandle { table: self.clone(), key, hash: token.h, settled: false })
    }

    fn set_state(&self, key: &IdemKey, new_state: EntryState) {
        let Ok(mut st) = self.st.lock() else {
            tracing::error!(net = ?key.net, local = ?key.local_identity, "pa-gate: idempotency table lock poisoned during state update");
            return;
        };
        if let Some(entry) = st.entries.get_mut(key) {
            entry.state = new_state;
        }
    }

    /// 当前活着的条目总数（诊断与测试用；锁中毒时返回 `None`）。
    pub fn len(&self) -> Option<usize> {
        let now_wall = self.clock.wall_ms();
        let now_mono = self.clock.now();
        let mut st = self.st.lock().ok()?;
        st.prune_expired(now_wall, now_mono);
        Some(st.entries.len())
    }

    /// 幂等表是否为空（锁中毒时返回 `None`）。
    pub fn is_empty(&self) -> Option<bool> {
        self.len().map(|n| n == 0)
    }

    #[cfg(test)]
    pub(crate) fn poison_for_test(&self) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = self.st.lock();
            panic!("inject idempotency table lock poison");
        }));
    }
}

// ═════════════ 零依赖、有界深度、严格 RFC 8259 OPEN 参数提取器 ═════════════

/// 从 OPEN JSON 参数中提取的网关元数据（幂等令牌与可选授权票）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OpenParamsMeta {
    pub idem: Option<IdemToken>,
    pub ticket: Option<Vec<u8>>,
}

/// OPEN 参数解析错误。
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ParamsParseError {
    #[error("open params exceeds 8192 bytes")]
    TooLong,
    #[error("open params is not valid UTF-8 JSON")]
    InvalidJson,
    #[error("open params nesting exceeds limit")]
    TooDeep,
    #[error("malformed idem object in open params")]
    MalformedIdem,
    #[error("malformed ticket field in open params")]
    MalformedTicket,
}

const MAX_OPEN_PARAMS: usize = 8192;
const MAX_TICKET_BYTES: usize = 4096;
const MAX_JSON_DEPTH: usize = 32;

/// 严格流式解析 OPEN 参数中的 `idem` 与可选 `ticket` 字段（零 AST、有界深度、不依赖外部 JSON crate）。
///
/// - 空字节切片合法，返回空元数据；
/// - 非空时必须为 ≤ 8192 字节的合法 UTF-8 RFC 8259 JSON 值；
/// - 顶层若非对象（如 `[]` / `1` / `null`），返回空元数据；
/// - 顶层对象出现 `"idem"` 时必须为 `{"at": u64, "id": "<32 lower hex>", "h": "<64 lower hex>"}`，这个对象里禁止重复键或未知字段；
/// - 顶层对象出现 `"ticket"` 时必须为非空字符串（≤ 4096 字节）或 `null`；
/// - 顶层的 `idem`、`ticket` 各自只能出现一次；其余顶层键属于应用自己的参数，只做语法检查后跳过，不拒未知键、也不查重复
///   （网关只为自己要读的键消除歧义，见 `docs/specs/gate-policy.md` §6）。
pub fn parse_open_params(params: &[u8]) -> Result<OpenParamsMeta, ParamsParseError> {
    if params.is_empty() {
        return Ok(OpenParamsMeta::default());
    }
    if params.len() > MAX_OPEN_PARAMS {
        return Err(ParamsParseError::TooLong);
    }
    let s = std::str::from_utf8(params).map_err(|_| ParamsParseError::InvalidJson)?;
    let mut p = JsonScanner::new(s.as_bytes());
    p.skip_ws();
    let meta = match p.peek() {
        Some(b'{') => p.parse_top_object()?,
        Some(_) => {
            p.skip_value(0)?;
            OpenParamsMeta::default()
        }
        None => return Err(ParamsParseError::InvalidJson),
    };
    p.skip_ws();
    if p.pos != p.b.len() {
        return Err(ParamsParseError::InvalidJson);
    }
    Ok(meta)
}

struct JsonScanner<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> JsonScanner<'a> {
    fn new(b: &'a [u8]) -> Self {
        JsonScanner { b, pos: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(c) = self.peek() {
            if matches!(c, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect(&mut self, ch: u8) -> Result<(), ParamsParseError> {
        if self.peek() == Some(ch) {
            self.pos += 1;
            Ok(())
        } else {
            Err(ParamsParseError::InvalidJson)
        }
    }

    fn parse_top_object(&mut self) -> Result<OpenParamsMeta, ParamsParseError> {
        self.expect(b'{')?;
        self.skip_ws();
        let mut meta = OpenParamsMeta::default();
        let mut seen_idem = false;
        let mut seen_ticket = false;
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(meta);
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            self.expect(b':')?;
            self.skip_ws();
            if key == "idem" {
                if seen_idem {
                    return Err(ParamsParseError::MalformedIdem);
                }
                seen_idem = true;
                meta.idem = Some(self.parse_idem_object()?);
            } else if key == "ticket" {
                if seen_ticket {
                    return Err(ParamsParseError::MalformedTicket);
                }
                seen_ticket = true;
                if self.peek() == Some(b'n') {
                    self.consume_literal(b"null")?;
                } else if self.peek() == Some(b'"') {
                    let t = self.parse_string()?;
                    if t.is_empty() || t.len() > MAX_TICKET_BYTES {
                        return Err(ParamsParseError::MalformedTicket);
                    }
                    meta.ticket = Some(t.into_bytes());
                } else {
                    return Err(ParamsParseError::MalformedTicket);
                }
            } else {
                self.skip_value(1)?;
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(ParamsParseError::InvalidJson),
            }
        }
        Ok(meta)
    }

    fn parse_idem_object(&mut self) -> Result<IdemToken, ParamsParseError> {
        if self.peek() != Some(b'{') {
            return Err(ParamsParseError::MalformedIdem);
        }
        self.pos += 1;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            return Err(ParamsParseError::MalformedIdem);
        }
        let mut at: Option<u64> = None;
        let mut id: Option<[u8; 16]> = None;
        let mut h: Option<[u8; 32]> = None;
        loop {
            self.skip_ws();
            let key = self.parse_string().map_err(|_| ParamsParseError::MalformedIdem)?;
            self.skip_ws();
            self.expect(b':').map_err(|_| ParamsParseError::MalformedIdem)?;
            self.skip_ws();
            match key.as_str() {
                "at" => {
                    if at.is_some() {
                        return Err(ParamsParseError::MalformedIdem);
                    }
                    at = Some(self.parse_u64().map_err(|_| ParamsParseError::MalformedIdem)?);
                }
                "id" => {
                    if id.is_some() {
                        return Err(ParamsParseError::MalformedIdem);
                    }
                    let s = self.parse_string().map_err(|_| ParamsParseError::MalformedIdem)?;
                    id = Some(decode_lower_hex::<16>(&s).ok_or(ParamsParseError::MalformedIdem)?);
                }
                "h" => {
                    if h.is_some() {
                        return Err(ParamsParseError::MalformedIdem);
                    }
                    let s = self.parse_string().map_err(|_| ParamsParseError::MalformedIdem)?;
                    h = Some(decode_lower_hex::<32>(&s).ok_or(ParamsParseError::MalformedIdem)?);
                }
                _ => return Err(ParamsParseError::MalformedIdem),
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(ParamsParseError::MalformedIdem),
            }
        }
        match (at, id, h) {
            (Some(at), Some(id), Some(h)) => Ok(IdemToken { at, id, h }),
            _ => Err(ParamsParseError::MalformedIdem),
        }
    }

    fn parse_u64(&mut self) -> Result<u64, ParamsParseError> {
        let start = self.pos;
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if self.peek().is_some_and(|c| c.is_ascii_digit() || matches!(c, b'.' | b'e' | b'E')) {
                    return Err(ParamsParseError::InvalidJson);
                }
                return Ok(0);
            }
            Some(b'1'..=b'9') => {
                while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                    self.pos += 1;
                }
                if self.peek().is_some_and(|c| matches!(c, b'.' | b'e' | b'E')) {
                    return Err(ParamsParseError::InvalidJson);
                }
            }
            _ => return Err(ParamsParseError::InvalidJson),
        }
        let s = std::str::from_utf8(&self.b[start..self.pos]).map_err(|_| ParamsParseError::InvalidJson)?;
        s.parse::<u64>().map_err(|_| ParamsParseError::InvalidJson)
    }

    fn parse_string(&mut self) -> Result<String, ParamsParseError> {
        self.expect(b'"')?;
        let mut out = String::new();
        while self.pos < self.b.len() {
            let c = self.b[self.pos];
            if c == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if c < 0x20 {
                return Err(ParamsParseError::InvalidJson);
            }
            if c == b'\\' {
                self.pos += 1;
                let esc = *self.b.get(self.pos).ok_or(ParamsParseError::InvalidJson)?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let u = self.parse_u16_hex()?;
                        if (0xD800..=0xDBFF).contains(&u) {
                            if self.b.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err(ParamsParseError::InvalidJson);
                            }
                            self.pos += 2;
                            let low = self.parse_u16_hex()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(ParamsParseError::InvalidJson);
                            }
                            let cp = 0x10000 + (((u as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            let ch = char::from_u32(cp).ok_or(ParamsParseError::InvalidJson)?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&u) {
                            return Err(ParamsParseError::InvalidJson);
                        } else {
                            let ch = char::from_u32(u as u32).ok_or(ParamsParseError::InvalidJson)?;
                            out.push(ch);
                        }
                    }
                    _ => return Err(ParamsParseError::InvalidJson),
                }
            } else {
                // 复制连续非转义 UTF-8 片段（输入已整体校验过 UTF-8）
                let start = self.pos;
                while self.pos < self.b.len() {
                    let b = self.b[self.pos];
                    if b == b'"' || b == b'\\' || b < 0x20 {
                        break;
                    }
                    self.pos += 1;
                }
                let seg = std::str::from_utf8(&self.b[start..self.pos]).map_err(|_| ParamsParseError::InvalidJson)?;
                out.push_str(seg);
            }
        }
        Err(ParamsParseError::InvalidJson)
    }

    fn parse_u16_hex(&mut self) -> Result<u16, ParamsParseError> {
        let slice = self.b.get(self.pos..self.pos + 4).ok_or(ParamsParseError::InvalidJson)?;
        self.pos += 4;
        let mut val = 0u16;
        for &c in slice {
            let d = match c {
                b'0'..=b'9' => (c - b'0') as u16,
                b'a'..=b'f' => (c - b'a' + 10) as u16,
                b'A'..=b'F' => (c - b'A' + 10) as u16,
                _ => return Err(ParamsParseError::InvalidJson),
            };
            val = (val << 4) | d;
        }
        Ok(val)
    }

    fn consume_literal(&mut self, lit: &[u8]) -> Result<(), ParamsParseError> {
        if self.b.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(ParamsParseError::InvalidJson)
        }
    }

    fn skip_number(&mut self) -> Result<(), ParamsParseError> {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
            _ => return Err(ParamsParseError::InvalidJson),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !self.peek().is_some_and(|c| c.is_ascii_digit()) {
                return Err(ParamsParseError::InvalidJson);
            }
            while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !self.peek().is_some_and(|c| c.is_ascii_digit()) {
                return Err(ParamsParseError::InvalidJson);
            }
            while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        Ok(())
    }

    fn skip_value(&mut self, depth: usize) -> Result<(), ParamsParseError> {
        if depth > MAX_JSON_DEPTH {
            return Err(ParamsParseError::TooDeep);
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    self.skip_ws();
                    let _ = self.parse_string()?;
                    self.skip_ws();
                    self.expect(b':')?;
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(());
                        }
                        _ => return Err(ParamsParseError::InvalidJson),
                    }
                }
            }
            Some(b'[') => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(());
                        }
                        _ => return Err(ParamsParseError::InvalidJson),
                    }
                }
            }
            Some(b'"') => {
                let _ = self.parse_string()?;
                Ok(())
            }
            Some(b't') => self.consume_literal(b"true"),
            Some(b'f') => self.consume_literal(b"false"),
            Some(b'n') => self.consume_literal(b"null"),
            Some(b'-' | b'0'..=b'9') => self.skip_number(),
            _ => Err(ParamsParseError::InvalidJson),
        }
    }
}

fn decode_lower_hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let b = s.as_bytes();
    if b.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = lower_nibble(b[2 * i])?;
        let lo = lower_nibble(b[2 * i + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn lower_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    s
}

fn trunc_utf8(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut i = max;
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    s[..i].to_owned()
}

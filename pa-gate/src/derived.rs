//! 派生会话生命周期与权限收敛（`docs/specs/gate-policy.md` §7）。
//!
//! - **权限收敛（单调收窄）**：派生会话（WebRTC PeerConnection / Input DataChannel / `fwd.tcp` TCP 连接 / 嵌套子会话）
//!   的权限集 [`DerivedScope`] 必须是父通道（或父派生会话）权限的子集，绝不可越权（如只读 `screen.view` 绝不可派生
//!   `WebRtcInput` 或 `allow_action = true`；带到期时刻的父会话派生出的子会话不得超过父到期时刻）；
//! - **父关子必关**：父通道被显式 `reset`、`Drop`、对端关闭、或因名册失联 / 落后超时 / 冻结 / 吊销 / 策略收紧 / 人变更 /
//!   票据过期撤销 / 网关关闭而终止时，其下全部派生会话与多级子孙立即收到关闭通知并执行清理回调；
//! - **每通道配额与速率上限**（`docs/specs/gate-policy.md` §7.1）：`WebRtcMedia` ≤ 1、`WebRtcInput` ≤ 1、`fwd.tcp` 并发 ≤ 16 且新建速率 ≤ 4/s；
//! - **`fwd.tcp` 目标红线**（`docs/specs/gate-policy.md` §7.2）：强制规范化 IPv4-mapped IPv6，硬拒 `0.0.0.0/8`、`::`、链路本地、云元数据与未逐个登记的
//!   白名单外 `(IP, 端口)`；
//! - **锁中毒 fail-closed**：安全状态锁严禁 `into_inner()`；`on_close` 回调一律在锁外 `catch_unwind` 执行。

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::Instant;

use crate::error::DerivedError;
use crate::idem::GateClock;
use crate::service::{SVC_APPROVE, SVC_FWD_TCP, SVC_SCREEN_INPUT, SVC_SCREEN_VIEW, SVC_TERM_ATTACH, SVC_TERM_INPUT, ServiceId};

/// 派生会话的权限范围（单调收窄：子会话权限必须是父会话的子集）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DerivedScope {
    pub allow_read: bool,
    pub allow_write: bool,
    pub allow_action: bool,
    /// 到期墙钟毫秒；若父级有限期，子级不得为 `None` 且不得晚于父级。
    pub max_expires_at_ms: Option<u64>,
}

impl DerivedScope {
    /// 只读权限（无写、无动作）。
    pub const fn read_only(max_expires_at_ms: Option<u64>) -> DerivedScope {
        DerivedScope { allow_read: true, allow_write: false, allow_action: false, max_expires_at_ms }
    }

    /// 数据读写权限（无动作）。
    pub const fn read_write(max_expires_at_ms: Option<u64>) -> DerivedScope {
        DerivedScope { allow_read: true, allow_write: true, allow_action: false, max_expires_at_ms }
    }

    /// 含动作的完整权限（仅动作类通道可拥有）。
    pub const fn action(max_expires_at_ms: Option<u64>) -> DerivedScope {
        DerivedScope { allow_read: true, allow_write: true, allow_action: true, max_expires_at_ms }
    }

    /// 由父通道服务名与可选票据到期时刻推导出父通道的最大允许权限。
    pub fn for_service(service: &ServiceId, ticket_expires_at_ms: Option<u64>) -> DerivedScope {
        if service == &SVC_SCREEN_VIEW || service == &SVC_TERM_ATTACH {
            DerivedScope::read_only(ticket_expires_at_ms)
        } else if service == &SVC_SCREEN_INPUT || service == &SVC_TERM_INPUT || service == &SVC_APPROVE || service.is_action() {
            DerivedScope::action(ticket_expires_at_ms)
        } else {
            DerivedScope::read_write(ticket_expires_at_ms)
        }
    }

    /// 校验 `self` 是否严格收敛于 `parent`（`self ⊆ parent`）。
    pub fn is_subset_of(&self, parent: &DerivedScope) -> bool {
        if (self.allow_read && !parent.allow_read)
            || (self.allow_write && !parent.allow_write)
            || (self.allow_action && !parent.allow_action)
        {
            return false;
        }
        match (self.max_expires_at_ms, parent.max_expires_at_ms) {
            (Some(c), Some(p)) => c <= p,
            (None, Some(_)) => false,
            (_, None) => true,
        }
    }

    /// 按上界收窄自身权限（交集）。
    pub fn narrow(&self, bound: &DerivedScope) -> DerivedScope {
        let max_expires_at_ms = match (self.max_expires_at_ms, bound.max_expires_at_ms) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        DerivedScope {
            allow_read: self.allow_read && bound.allow_read,
            allow_write: self.allow_write && bound.allow_write,
            allow_action: self.allow_action && bound.allow_action,
            max_expires_at_ms,
        }
    }
}

/// 派生会话种类（`docs/specs/gate-policy.md` §7.1）。
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum DerivedKind {
    /// WebRTC 媒体 PeerConnection（仅 `screen.view` / `screen.input`，每通道最多 1 个，不可含动作权限）。
    WebRtcMedia,
    /// WebRTC 键鼠输入 DataChannel（仅 `screen.input`，每通道最多 1 个）。
    WebRtcInput,
    /// `fwd.tcp` 转发出的本机/目标 TCP 连接（仅 `fwd.tcp`，每通道并发 ≤ 16、每秒新建 ≤ 4，目标须逐个登记并过安全校验）。
    TcpForward { target: SocketAddr },
    /// 通用派生会话（受父级 [`DerivedScope`] 单调收窄与每通道上限约束）。
    Custom { label: String },
}

impl DerivedKind {
    /// 为该种类构造默认的最小收敛权限。
    pub fn default_scope(&self, parent: &DerivedScope) -> DerivedScope {
        match self {
            DerivedKind::WebRtcMedia => DerivedScope::read_only(parent.max_expires_at_ms).narrow(parent),
            DerivedKind::WebRtcInput => DerivedScope::action(parent.max_expires_at_ms).narrow(parent),
            DerivedKind::TcpForward { .. } => DerivedScope::read_write(parent.max_expires_at_ms).narrow(parent),
            DerivedKind::Custom { .. } => *parent,
        }
    }
}

/// 每通道的派生会话资源上限（默认值严格对齐 `docs/specs/gate-policy.md` §7.1）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerivedLimits {
    /// 每通道最多几个 WebRTC 媒体 PeerConnection（默认 1）。
    pub max_webrtc_media: usize,
    /// 每通道最多几个 WebRTC 键鼠输入 DataChannel（默认 1）。
    pub max_webrtc_input: usize,
    /// `fwd.tcp` 每通道并发 TCP 连接上限（默认 16）。
    pub max_tcp_concurrent: usize,
    /// `fwd.tcp` 每通道每秒新建 TCP 连接速率上限（默认 4）。
    pub max_tcp_per_sec: usize,
    /// 通用 `Custom` 每通道并发上限（默认 64）。
    pub max_custom_concurrent: usize,
}

impl Default for DerivedLimits {
    fn default() -> Self {
        DerivedLimits { max_webrtc_media: 1, max_webrtc_input: 1, max_tcp_concurrent: 16, max_tcp_per_sec: 4, max_custom_concurrent: 64 }
    }
}

/// `fwd.tcp` 目标地址白名单（`docs/specs/gate-policy.md` §7.2）：
/// - 逐个登记 `(IP, 端口)`，回环地址也不整段放开；
/// - 先规范化（IPv4-mapped IPv6 → IPv4）再比对；
/// - 一律硬拒 `0.0.0.0/8`、`::`、链路本地（`169.254.0.0/16`、`fe80::/10`）、云厂商元数据（`169.254.169.254`、`fd00:ec2::254`）、
///   组播/广播、端口 0，以及登记为保留口的节点守护进程 / dashboard / `pa-hub` 本机口。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TcpForwardAllowlist {
    allowed: HashSet<SocketAddr>,
    reserved: HashSet<SocketAddr>,
    reserved_loopback_ports: HashSet<u16>,
}

/// AWS / 云厂商 IPv6 元数据地址 `fd00:ec2::254`。
const CLOUD_META_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

/// 规范化 `SocketAddr`：把 IPv4-mapped IPv6（如 `::ffff:127.0.0.1`、`::ffff:169.254.169.254`）还原为标准 IPv4。
pub fn canonicalize_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

/// 检查地址是否命中 `docs/specs/gate-policy.md` §7.2 的硬禁清单（命中返回原因，未命中返回 `None`）。
pub fn forbidden_tcp_target_reason(addr: SocketAddr) -> Option<&'static str> {
    let addr = canonicalize_addr(addr);
    if addr.port() == 0 {
        return Some("port 0 is forbidden");
    }
    match addr.ip() {
        IpAddr::V4(v4) => {
            if v4.octets()[0] == 0 {
                return Some("0.0.0.0/8 is forbidden");
            }
            if v4.is_link_local() {
                return Some("169.254.0.0/16 link-local/metadata is forbidden");
            }
            if v4.is_broadcast() {
                return Some("broadcast address is forbidden");
            }
            if v4.is_multicast() {
                return Some("multicast address is forbidden");
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() {
                return Some(":: unspecified address is forbidden");
            }
            if (v6.segments()[0] & 0xffc0) == 0xfe80 {
                return Some("fe80::/10 link-local is forbidden");
            }
            if v6 == CLOUD_META_V6 {
                return Some("cloud metadata ipv6 is forbidden");
            }
            if v6.is_multicast() {
                return Some("multicast ipv6 is forbidden");
            }
        }
    }
    None
}

impl TcpForwardAllowlist {
    pub fn new() -> TcpForwardAllowlist {
        TcpForwardAllowlist::default()
    }

    fn is_reserved(&self, canonical: SocketAddr) -> bool {
        self.reserved.contains(&canonical) || (canonical.ip().is_loopback() && self.reserved_loopback_ports.contains(&canonical.port()))
    }

    /// 登记一个永不允许转发的本机保留端口（如节点守护进程、dashboard、`pa-hub --listen` / `--admin-listen`）。
    /// 当地址属于回环网段（`127.0.0.0/8` 或 `::1`）时，自动跨地址族封禁全部回环 IP 的该端口。
    pub fn reserve_forbidden(&mut self, addr: SocketAddr) {
        let c = canonicalize_addr(addr);
        self.reserved.insert(c);
        if c.ip().is_loopback() {
            self.reserved_loopback_ports.insert(c.port());
            self.allowed.retain(|a| !(a.ip().is_loopback() && a.port() == c.port()));
        } else {
            self.allowed.remove(&c);
        }
    }

    /// 显式逐个登记允许转发的 `(IP, 端口)`；若命中硬禁清单或本机保留端口，立即拒绝。
    pub fn allow(&mut self, addr: SocketAddr) -> Result<SocketAddr, DerivedError> {
        let c = canonicalize_addr(addr);
        if let Some(why) = forbidden_tcp_target_reason(c) {
            return Err(DerivedError::TargetDenied(why.into()));
        }
        if self.is_reserved(c) {
            return Err(DerivedError::TargetDenied("reserved local service endpoint".into()));
        }
        self.allowed.insert(c);
        Ok(c)
    }

    /// 校验目标地址是否允许转发，返回规范化后的地址。
    pub fn check(&self, addr: SocketAddr) -> Result<SocketAddr, DerivedError> {
        let c = canonicalize_addr(addr);
        if let Some(why) = forbidden_tcp_target_reason(c) {
            return Err(DerivedError::TargetDenied(why.into()));
        }
        if self.is_reserved(c) {
            return Err(DerivedError::TargetDenied("reserved local service endpoint".into()));
        }
        if !self.allowed.contains(&c) {
            return Err(DerivedError::TargetDenied(format!("target {c} is not in fwd.tcp allowlist")));
        }
        Ok(c)
    }
}

/// 派生会话的关闭回调（通道或父会话关闭时在锁外安全调用）。
pub type DerivedCloseHook = Box<dyn FnOnce(&str) + Send>;

static NEXT_DERIVED_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Default)]
struct ChannelDerivedState {
    closed_reason: Option<String>,
    webrtc_media: usize,
    webrtc_input: usize,
    tcp_concurrent: usize,
    custom_concurrent: usize,
    tcp_recent: VecDeque<Instant>,
    children: HashMap<u64, Arc<DerivedNode>>,
}

/// 一条通道的生命周期与派生会话控制块（由 `GateChannel` 与 `ActiveRegistry` 共享）。
pub(crate) struct ChannelGuard {
    service: ServiceId,
    effective_scope: DerivedScope,
    limits: DerivedLimits,
    tcp_allowlist: Arc<TcpForwardAllowlist>,
    clock: Arc<dyn GateClock>,
    recheck_tx: Option<watch::Sender<u64>>,
    closed: AtomicBool,
    close_tx: watch::Sender<Option<String>>,
    st: Mutex<ChannelDerivedState>,
}

impl ChannelGuard {
    #[cfg(test)]
    pub(crate) fn new(
        service: ServiceId,
        ticket_expires_at_ms: Option<u64>,
        limits: DerivedLimits,
        tcp_allowlist: Arc<TcpForwardAllowlist>,
        clock: Arc<dyn GateClock>,
    ) -> Arc<ChannelGuard> {
        Self::new_with_recheck(service, ticket_expires_at_ms, limits, tcp_allowlist, clock, None)
    }

    pub(crate) fn new_with_recheck(
        service: ServiceId,
        ticket_expires_at_ms: Option<u64>,
        limits: DerivedLimits,
        tcp_allowlist: Arc<TcpForwardAllowlist>,
        clock: Arc<dyn GateClock>,
        recheck_tx: Option<watch::Sender<u64>>,
    ) -> Arc<ChannelGuard> {
        let effective_scope = DerivedScope::for_service(&service, ticket_expires_at_ms);
        let (close_tx, _) = watch::channel(None);
        Arc::new(ChannelGuard {
            service,
            effective_scope,
            limits,
            tcp_allowlist,
            clock,
            recheck_tx,
            closed: AtomicBool::new(false),
            close_tx,
            st: Mutex::new(ChannelDerivedState::default()),
        })
    }

    fn bump_recheck(&self) {
        if let Some(tx) = &self.recheck_tx {
            tx.send_modify(|v| *v = v.wrapping_add(1));
        }
    }

    pub(crate) fn effective_scope(&self) -> DerivedScope {
        self.effective_scope
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
            || self.st.is_poisoned()
            || self.effective_scope.max_expires_at_ms.is_some_and(|exp| self.clock.wall_ms() >= exp)
    }

    /// 是否已显式执行过 `close_all`（不含仅由墙钟到期触发的只读判断，供 `recheck_active` 保证到期仍会发送 `RESET` 与清理回调）。
    pub(crate) fn is_explicitly_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    pub(crate) fn close_reason(&self) -> Option<String> {
        if self.st.is_poisoned() {
            return Some("poisoned".into());
        }
        self.close_tx
            .borrow()
            .clone()
            .or_else(|| self.effective_scope.max_expires_at_ms.filter(|&exp| self.clock.wall_ms() >= exp).map(|_| "expired".to_owned()))
    }

    /// 扫描并关闭本通道下所有 `max_expires_at_ms` 已到期的派生会话，返回剩余未到期派生会话的最近到期时刻（毫秒）。
    pub(crate) fn close_expired_children(&self, now_wall: u64) -> Option<u64> {
        let mut expired: Vec<Arc<DerivedNode>> = Vec::new();
        let mut min_exp: Option<u64> = None;
        {
            let Ok(st) = self.st.lock() else { return None };
            for child in st.children.values() {
                if let Some(exp) = child.scope.max_expires_at_ms {
                    if now_wall >= exp {
                        expired.push(child.clone());
                    } else {
                        min_exp = Some(min_exp.map_or(exp, |cur| cur.min(exp)));
                    }
                }
            }
        }
        for child in expired {
            child.close_tree("expired");
        }
        min_exp
    }

    pub(crate) async fn closed(&self) -> String {
        let mut rx = self.close_tx.subscribe();
        loop {
            if let Some(reason) = rx.borrow().clone() {
                return reason;
            }
            if self.st.is_poisoned() {
                return "poisoned".into();
            }
            if rx.changed().await.is_err() {
                return self.close_reason().unwrap_or_else(|| "closed".into());
            }
        }
    }

    /// 关掉本通道及其下全部派生会话（幂等；回调一律在锁外 `catch_unwind` 执行）。
    pub(crate) fn close_all(&self, reason: &str) {
        self.closed.store(true, Ordering::SeqCst);
        let _ = self.close_tx.send_if_modified(|cur| {
            if cur.is_none() {
                *cur = Some(reason.to_owned());
                true
            } else {
                false
            }
        });
        let children: Vec<Arc<DerivedNode>> = {
            let Ok(mut st) = self.st.lock() else {
                tracing::error!(service = %self.service, "pa-gate: channel derived state lock poisoned; failing closed");
                return;
            };
            if st.closed_reason.is_none() {
                st.closed_reason = Some(reason.to_owned());
            }
            st.webrtc_media = 0;
            st.webrtc_input = 0;
            st.tcp_concurrent = 0;
            st.custom_concurrent = 0;
            st.children.drain().map(|(_, n)| n).collect()
        };
        for child in children {
            child.close_tree(reason);
        }
    }

    fn validate_kind_and_scope(
        &self,
        parent_scope: &DerivedScope,
        kind: &DerivedKind,
        scope: &DerivedScope,
    ) -> Result<DerivedKind, DerivedError> {
        let now_wall = self.clock.wall_ms();
        if parent_scope.max_expires_at_ms.is_some_and(|exp| now_wall >= exp) || scope.max_expires_at_ms.is_some_and(|exp| now_wall >= exp) {
            return Err(DerivedError::ParentClosed);
        }
        if !scope.is_subset_of(parent_scope) {
            return Err(DerivedError::PrivilegeEscalation);
        }
        match kind {
            DerivedKind::WebRtcMedia => {
                if self.service != SVC_SCREEN_VIEW && self.service != SVC_SCREEN_INPUT {
                    return Err(DerivedError::PrivilegeEscalation);
                }
                if scope.allow_action {
                    return Err(DerivedError::PrivilegeEscalation);
                }
                Ok(DerivedKind::WebRtcMedia)
            }
            DerivedKind::WebRtcInput => {
                if self.service != SVC_SCREEN_INPUT || !parent_scope.allow_action {
                    return Err(DerivedError::PrivilegeEscalation);
                }
                Ok(DerivedKind::WebRtcInput)
            }
            DerivedKind::TcpForward { target } => {
                if self.service != SVC_FWD_TCP || scope.allow_action {
                    return Err(DerivedError::PrivilegeEscalation);
                }
                let canonical = self.tcp_allowlist.check(*target)?;
                Ok(DerivedKind::TcpForward { target: canonical })
            }
            DerivedKind::Custom { label } => Ok(DerivedKind::Custom { label: label.clone() }),
        }
    }

    fn reserve_slot(&self, st: &mut ChannelDerivedState, kind: &DerivedKind) -> Result<(), DerivedError> {
        match kind {
            DerivedKind::WebRtcMedia => {
                if st.webrtc_media >= self.limits.max_webrtc_media {
                    return Err(DerivedError::ConcurrencyLimit);
                }
                st.webrtc_media += 1;
            }
            DerivedKind::WebRtcInput => {
                if st.webrtc_input >= self.limits.max_webrtc_input {
                    return Err(DerivedError::ConcurrencyLimit);
                }
                st.webrtc_input += 1;
            }
            DerivedKind::TcpForward { .. } => {
                if st.tcp_concurrent >= self.limits.max_tcp_concurrent {
                    return Err(DerivedError::ConcurrencyLimit);
                }
                let now = self.clock.now();
                let window = Duration::from_secs(1);
                while st.tcp_recent.front().is_some_and(|t| now.saturating_duration_since(*t) >= window) {
                    st.tcp_recent.pop_front();
                }
                if st.tcp_recent.len() >= self.limits.max_tcp_per_sec {
                    return Err(DerivedError::RateLimitExceeded);
                }
                st.tcp_recent.push_back(now);
                st.tcp_concurrent += 1;
            }
            DerivedKind::Custom { .. } => {
                if st.custom_concurrent >= self.limits.max_custom_concurrent {
                    return Err(DerivedError::ConcurrencyLimit);
                }
                st.custom_concurrent += 1;
            }
        }
        Ok(())
    }

    fn release_slot(&self, id: u64, kind: &DerivedKind) {
        let Ok(mut st) = self.st.lock() else {
            return;
        };
        if st.children.remove(&id).is_some() {
            match kind {
                DerivedKind::WebRtcMedia => st.webrtc_media = st.webrtc_media.saturating_sub(1),
                DerivedKind::WebRtcInput => st.webrtc_input = st.webrtc_input.saturating_sub(1),
                DerivedKind::TcpForward { .. } => st.tcp_concurrent = st.tcp_concurrent.saturating_sub(1),
                DerivedKind::Custom { .. } => st.custom_concurrent = st.custom_concurrent.saturating_sub(1),
            }
        }
    }

    pub(crate) fn derive(
        self: &Arc<Self>,
        kind: DerivedKind,
        scope: DerivedScope,
        on_close: Option<DerivedCloseHook>,
    ) -> Result<DerivedSession, DerivedError> {
        if self.is_closed() {
            return Err(DerivedError::ParentClosed);
        }
        let kind = self.validate_kind_and_scope(&self.effective_scope, &kind, &scope)?;
        let id = NEXT_DERIVED_ID.fetch_add(1, Ordering::Relaxed);
        let node = DerivedNode::new(id, self.clone(), kind.clone(), scope, on_close);
        {
            let Ok(mut st) = self.st.lock() else {
                tracing::error!(service = %self.service, "pa-gate: channel derived state lock poisoned; failing closed");
                return Err(DerivedError::ParentClosed);
            };
            if self.closed.load(Ordering::SeqCst) || st.closed_reason.is_some() {
                return Err(DerivedError::ParentClosed);
            }
            self.reserve_slot(&mut st, &kind)?;
            st.children.insert(id, node.clone());
        }
        if scope.max_expires_at_ms.is_some() {
            self.bump_recheck();
        }
        Ok(DerivedSession { node })
    }

    fn derive_nested(
        self: &Arc<Self>,
        parent: &Arc<DerivedNode>,
        kind: DerivedKind,
        scope: DerivedScope,
        on_close: Option<DerivedCloseHook>,
    ) -> Result<DerivedSession, DerivedError> {
        if self.is_closed() || parent.is_closed() {
            return Err(DerivedError::ParentClosed);
        }
        // 子会话不能跨越种类提权（例如 WebRtcMedia 不能派生 WebRtcInput / TcpForward）。
        let kind_compatible = matches!(
            (&parent.kind, &kind),
            (_, DerivedKind::Custom { .. })
                | (DerivedKind::WebRtcMedia, DerivedKind::WebRtcMedia)
                | (DerivedKind::WebRtcInput, DerivedKind::WebRtcInput)
                | (DerivedKind::TcpForward { .. }, DerivedKind::TcpForward { .. })
        );
        if !kind_compatible {
            return Err(DerivedError::PrivilegeEscalation);
        }
        let kind = self.validate_kind_and_scope(&parent.scope, &kind, &scope)?;
        let id = NEXT_DERIVED_ID.fetch_add(1, Ordering::Relaxed);
        let child = DerivedNode::new(id, self.clone(), kind.clone(), scope, on_close);

        // 先占根通道名额（锁序：ChannelGuard.st → DerivedNode.st）
        {
            let Ok(mut cst) = self.st.lock() else {
                return Err(DerivedError::ParentClosed);
            };
            if self.closed.load(Ordering::SeqCst) || cst.closed_reason.is_some() {
                return Err(DerivedError::ParentClosed);
            }
            let Ok(mut pst) = parent.st.lock() else {
                return Err(DerivedError::ParentClosed);
            };
            if parent.closed.load(Ordering::SeqCst) || pst.closed {
                return Err(DerivedError::ParentClosed);
            }
            self.reserve_slot(&mut cst, &kind)?;
            cst.children.insert(id, child.clone());
            pst.children.insert(id, Arc::downgrade(&child));
        }
        if scope.max_expires_at_ms.is_some() {
            self.bump_recheck();
        }
        Ok(DerivedSession { node: child })
    }

    #[cfg(test)]
    pub(crate) fn derived_count(&self) -> Option<usize> {
        self.st.lock().ok().map(|s| s.children.len())
    }

    #[cfg(test)]
    pub(crate) fn poison_for_test(&self) {
        let _ = panic::catch_unwind(AssertUnwindSafe(|| {
            let _g = self.st.lock();
            panic!("inject channel guard lock poison");
        }));
    }
}

struct DerivedNodeState {
    closed: bool,
    on_close: Option<DerivedCloseHook>,
    children: HashMap<u64, Weak<DerivedNode>>,
}

struct DerivedNode {
    id: u64,
    root: Arc<ChannelGuard>,
    kind: DerivedKind,
    scope: DerivedScope,
    closed: AtomicBool,
    close_tx: watch::Sender<Option<String>>,
    st: Mutex<DerivedNodeState>,
}

impl DerivedNode {
    fn new(
        id: u64,
        root: Arc<ChannelGuard>,
        kind: DerivedKind,
        scope: DerivedScope,
        on_close: Option<DerivedCloseHook>,
    ) -> Arc<DerivedNode> {
        let (close_tx, _) = watch::channel(None);
        Arc::new(DerivedNode {
            id,
            root,
            kind,
            scope,
            closed: AtomicBool::new(false),
            close_tx,
            st: Mutex::new(DerivedNodeState { closed: false, on_close, children: HashMap::new() }),
        })
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
            || self.root.is_closed()
            || self.st.is_poisoned()
            || self.scope.max_expires_at_ms.is_some_and(|exp| self.root.clock.wall_ms() >= exp)
    }

    fn close_tree(&self, reason: &str) {
        let first = !self.closed.swap(true, Ordering::SeqCst);
        let _ = self.close_tx.send_if_modified(|cur| {
            if cur.is_none() {
                *cur = Some(reason.to_owned());
                true
            } else {
                false
            }
        });
        let (hook, children) = match self.st.lock() {
            Ok(mut st) => {
                st.closed = true;
                let hook = st.on_close.take();
                let children: Vec<Arc<DerivedNode>> = st.children.drain().filter_map(|(_, w)| w.upgrade()).collect();
                (hook, children)
            }
            Err(_) => {
                tracing::error!(id = self.id, "pa-gate: derived session lock poisoned during close");
                (None, Vec::new())
            }
        };
        if first {
            self.root.release_slot(self.id, &self.kind);
        }
        if let Some(f) = hook
            && panic::catch_unwind(AssertUnwindSafe(|| f(reason))).is_err()
        {
            tracing::error!(id = self.id, "pa-gate: derived session on_close callback panicked");
        }
        for child in children {
            child.close_tree(reason);
        }
    }
}

/// 绑定在某条 [`crate::GateChannel`]（或上级 `DerivedSession`）下的派生会话句柄。
///
/// - 父通道关闭 / RESET / 吊销 / 名册失联时自动关闭本会话及全部子孙；
/// - `Drop` 时自动注销并释放并发名额，同时关闭本会话下派生的所有子会话。
pub struct DerivedSession {
    node: Arc<DerivedNode>,
}

impl fmt::Debug for DerivedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DerivedSession")
            .field("id", &self.node.id)
            .field("kind", &self.node.kind)
            .field("scope", &self.node.scope)
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl DerivedSession {
    pub fn id(&self) -> u64 {
        self.node.id
    }

    pub fn kind(&self) -> &DerivedKind {
        &self.node.kind
    }

    pub fn scope(&self) -> DerivedScope {
        self.node.scope
    }

    pub fn is_closed(&self) -> bool {
        self.node.is_closed()
    }

    pub fn close_reason(&self) -> Option<String> {
        self.node.close_tx.borrow().clone().or_else(|| self.node.root.close_reason()).or_else(|| {
            self.node.scope.max_expires_at_ms.filter(|&exp| self.node.root.clock.wall_ms() >= exp).map(|_| "expired".to_owned())
        })
    }

    /// 异步等待本派生会话关闭，返回关闭原因。
    pub async fn closed(&self) -> String {
        let mut rx = self.node.close_tx.subscribe();
        loop {
            if let Some(r) = rx.borrow().clone() {
                return r;
            }
            if self.node.scope.max_expires_at_ms.is_some_and(|exp| self.node.root.clock.wall_ms() >= exp) {
                self.node.close_tree("expired");
                return self.close_reason().unwrap_or_else(|| "expired".into());
            }
            if self.node.is_closed() {
                return self.close_reason().unwrap_or_else(|| "closed".into());
            }
            if rx.changed().await.is_err() {
                return self.close_reason().unwrap_or_else(|| "closed".into());
            }
        }
    }

    /// 主动关闭本派生会话及其下全部子会话，释放配额。
    pub fn close(&self, reason: &str) {
        self.node.close_tree(reason);
    }

    /// 从本派生会话再派生下一级子会话（严格单调收窄 `scope ⊆ self.scope`，父关子必关）。
    pub fn derive(
        &self,
        kind: DerivedKind,
        scope: DerivedScope,
        on_close: Option<DerivedCloseHook>,
    ) -> Result<DerivedSession, DerivedError> {
        self.node.root.derive_nested(&self.node, kind, scope, on_close)
    }
}

impl Drop for DerivedSession {
    fn drop(&mut self) {
        self.node.close_tree("derived_dropped");
    }
}

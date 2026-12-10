//! 网关的错误。

use crate::service::ServiceId;

/// [`crate::Gate`] / [`crate::GateNode`] 的错误。
///
/// **防枚举**：策略不让开、对端不在册、服务没有策略行、本地身份不在这个网关里，一律 [`GateError::Denied`]，不分原因
/// （`docs/specs/gate-policy.md` §2 第 4 条：和服务没注册同一个结论）。过了策略才会看到名册新鲜度的两种原因或幂等错误。
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum GateError {
    /// 不让开（含一切策略层的原因，见上）。
    #[error("denied")]
    Denied,
    /// 名册不新鲜：本端名册落后（动作类服务）或冻结（`docs/specs/gate-policy.md` §5.1），或幂等时间窗过旧/超前/早于启动安全边际（`stale`）。
    #[error("roster stale")]
    RosterStale,
    /// 连续超过 T 连不上名册 home Hub（`docs/specs/gate-policy.md` §5.1、`docs/specs/e2e.md` §4.1）：动作类服务拒新开；数据类服务在已有会话上
    /// 照常，需要新建 Link 会话时由 `pa-link` 拒并映射为此错。
    #[error("roster home unreachable")]
    HomeUnreachable,
    /// 同一个幂等键已经执行过、正在执行、内容哈希冲突或该对端幂等配额已满（`docs/specs/gate-policy.md` §6）。
    #[error("duplicate idempotency key")]
    DuplicateIdempotencyKey,
    /// 网关或这个本地身份已经关了（或内部安全锁中毒触发 fail-closed）。
    #[error("gate closed")]
    Closed,
    /// 承载层的其余错误（超时、Hub 不可用、对方的应用拒绝……），只给人看，不参与判断。
    #[error("transport: {0}")]
    Transport(String),
}

/// 策略表配置错误（[`crate::PolicyTable::insert`]）。
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// 跨人不可票清单里的服务不能配 [`crate::CrossPerson::Ticket`]（编进代码的不变量，`docs/specs/gate-policy.md` §2 第 3 条）。
    #[error("service {0} cannot be opened cross-person, even with a ticket")]
    NotTicketable(ServiceId),
    /// 选择器和跨人规则对不上：同一个人的选择器配了 `Ticket`、跨人选择器配了 `Deny`，或试图选择不可建 Link 的 `Kind::Web`。
    #[error("peer selector and cross-person rule are inconsistent")]
    Inconsistent,
    /// 同一条规则写了两遍。
    #[error("duplicate policy rule")]
    Duplicate,
}

/// 人标识不合规（[`crate::PersonId::new`] 要求 `[a-z0-9._-]{1,24}`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("person id must be 1-24 bytes of [a-z0-9._-]")]
pub struct InvalidPersonId;

/// 派生会话创建或操作错误（`docs/specs/gate-policy.md` §7）。
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DerivedError {
    /// 父通道或父派生会话已关闭（或安全锁中毒 fail-closed）。
    #[error("parent channel or session is closed")]
    ParentClosed,
    /// 子会话请求的权限或类型超出了父通道允许的范围（违反权限收敛不变量）。
    #[error("derived session privilege escalation denied")]
    PrivilegeEscalation,
    /// 达到每通道并发派生会话上限（如 PeerConnection ≤ 1、`fwd.tcp` ≤ 16）。
    #[error("derived session concurrency limit exceeded")]
    ConcurrencyLimit,
    /// 达到每通道派生速率上限（如 `fwd.tcp` ≤ 4/s）。
    #[error("derived session rate limit exceeded")]
    RateLimitExceeded,
    /// `fwd.tcp` 目标地址被安全红线禁止（`0.0.0.0/8`、`::`、链路本地、云元数据、未逐个登记的白名单外地址）。
    #[error("tcp forward target denied: {0}")]
    TargetDenied(String),
}

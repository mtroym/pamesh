//! `pa-gate`（Layer 3）：唯一的应用安全网关（`docs/specs/gate-policy.md`）。
//! L2 代码契约头。
//!
//! **位置与封闭**：
//! - 一张网（一个 genesis）一个 [`Gate`]，独占这张网的 `pa_link::LinkHost` 和全部 `LinkNode`，并内聚吸收 `pa-e2e`/`pa-client`
//!   到 `pa-link` 的名册/信令/Relay 适配层（内部 `bridge` 模块）；上层只拿得到 [`Gate`] / [`GateNode`]，无法绕过策略注册服务或拨号。
//! - **单轨共享名册**：[`Gate::new_shared`] / [`Gate::from_shared_roster`] 仅绑定零私钥 [`pa_e2e::SharedRoster`]，每个本地身份经
//!   [`GateIdentity::from_member`]（或测试身份包装 [`GateIdentity::from_e2e`]）挂载；同时在 crate 根部导出 Hub 成员认证原语
//!   [`HubKey`] / [`member_auth`] / [`member_auth_v2`]，以及所有宿主共用的连接事件翻译 [`hub_link_event`]（信箱客户端事件 →
//!   [`pa_e2e::HubLinkEvent`]，按会话号喂共享名册）。
//! - **公开签名绝不出现 `pa_link::*` 类型、绝不 re-export 它们**（`check-arch.py` 机检）；对外仅暴露本 crate 类型、
//!   `pa_proto` 值类型与构造入口处的 `pa_e2e` / `pa_client` 句柄。产品层（守护进程、命令行等上层）禁止直接依赖 `pa-link`。
//!
//! **策略与硬不变量**：
//! - 键为 [`PolicyKey`] = `(net, local_identity, dir, service, peer_selector)`，[`ServiceId`] 精确匹配（无通配）且全部谓词委托
//!   `pa_proto::service` SSOT，入出站分离，默认拒。
//! - [`PolicyTable::default_for_net`] 对齐 `docs/specs/gate-policy.md` §3.2 的 8 个核心服务方向矩阵与跨人不可票清单；`Kind::Web` 在配置、
//!   入网、判定与名册过滤处四重禁止；动作类服务入站仅收 `Kind::Device`、出站仅 `Kind::Device`。
//! - 预留 M2 [`PersonResolver`]（[`SinglePerson`] / [`PersonDirectory`]）与 M3 [`TicketVerifier`]（[`TicketGrant::direct`] 默认 `false`）接缝。
//!
//! **连接级钩子与过滤名册**：
//! - 内部 `GateConnPolicy` 实现 `pa_link::ConnPolicy`（`check` 与 `allow_service`），本地身份查 `Gate` 自维护 `cid -> (Fpr, Kind)`
//!   索引，**热路径绝不反锁名册**；同人同网 `ConnDecision { allow: true, direct: true }`，跨人默认拒、带有效票默认 `direct = false`。
//! - 内部 `GatedRoster` 按已注册本地身份过滤对端、**绝不过滤自己**、策略拒绝与不在册/吊销不可区分（均返 `None`）。
//!
//! **判定顺序、实时新鲜度、幂等与派生会话**：
//! - 严格顺序：**① 策略 → ② 名册新鲜度 → ③ 幂等键去重**；策略拒统一 [`GateError::Denied`]（防枚举）。
//! - 后台实时监控订阅名册、策略、人层与票据变化：`Frozen` 全拒并即刻 RESET，`HomeUnreachable` 即刻 RESET 动作通道并拒新动作/新建 Link、
//!   放行已有会话数据类，`Behind` 给 2 分钟宽限（[`DEFAULT_BEHIND_GRACE`]）超时 RESET 动作通道；吊销/改人/策略收紧/票过期立即 RESET。
//! - 幂等表 [`IdemTable`] 按 `(net, local_identity, peer_fpr, service, id)` 隔离，有界配额满额拒新不淘汰，`Drop` 未标记 fail-closed 按已完成。
//! - 派生会话 [`DerivedSession`] 强制 [`DerivedScope`] 单调收敛、`fwd.tcp` 地址规范化与硬禁清单，父通道关闭时全部子孙级联关闭。
//! - 安全/策略/幂等/身份/活跃通道锁**严禁 `into_inner()`**，锁中毒一律 fail-closed。

#![forbid(unsafe_code)]

mod bridge;
mod channel;
mod derived;
mod error;
mod gate;
mod hub_event;
mod idem;
mod link;
mod policy;
mod runtime;
mod service;
mod types;

#[cfg(test)]
mod stun_tests;
#[cfg(test)]
mod tests;

pub use bridge::hubauth::{HubKey, member_auth, member_auth_v2};
pub use channel::{GateChannel, GateRequest};
pub use derived::{
    DerivedCloseHook, DerivedKind, DerivedLimits, DerivedScope, DerivedSession, TcpForwardAllowlist, canonicalize_addr,
    forbidden_tcp_target_reason,
};
pub use error::{DerivedError, GateError, InvalidPersonId, PolicyError};
pub use gate::{Gate, GateNode, link_protocol_version};
pub use hub_event::{hub_link_event, hub_welcome_event};
pub use idem::{
    GateClock, IdemConfig, IdemDecision, IdemHandle, IdemKey, IdemTable, IdemToken, OpenParamsMeta, ParamsParseError, SystemGateClock,
    parse_open_params,
};
pub use pa_proto::id::{Fpr, Kind, NetGenesis, RosterState};
pub use policy::{
    CrossPerson, DenyAllTickets, GatePeer, PeerPerson, PeerSelector, PersonDirectory, PersonId, PersonResolver, PolicyCtx, PolicyDir,
    PolicyKey, PolicyRule, PolicyTable, SinglePerson, TicketGrant, TicketQuery, TicketVerifier,
};
pub use service::{
    CORE_SERVICES, InvalidServiceId, SVC_AGENT_CLOSE, SVC_AGENT_LAUNCH, SVC_AGENT_SESSIONS, SVC_APPROVE, SVC_FILES_PUSH, SVC_FWD_TCP,
    SVC_NODE_EVENTS, SVC_RTC_SIGNAL, SVC_SCREEN_INPUT, SVC_SCREEN_VIEW, SVC_SESSION_ITEMS, SVC_TASK_DISPATCH, SVC_TASK_LIST,
    SVC_TERM_ATTACH, SVC_TERM_INPUT, SVC_TERM_LIST, ServiceId,
};
#[cfg(feature = "test-hooks")]
pub use types::STUN_RESOLVER_FOR_TEST;
pub use types::{
    DEFAULT_BEHIND_GRACE, DEFAULT_LINK_STUN_SPECS, GateConfig, GateHandler, GateHubMeta, GateHubZone, GateIdentity, GateLinkPath,
    GateOptions, GatePeerLinkStatus, GateSignaling, StunListIntent, resolve_stun_servers, resolve_stun_servers_for_intent,
};

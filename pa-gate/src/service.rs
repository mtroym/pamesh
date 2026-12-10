//! 服务名（精确匹配，没有前缀通配，`docs/specs/gate-policy.md` §2 第 3 条；元数据与谓词权威委托 `pa_proto::service` SSOT）。

use std::borrow::Cow;
use std::fmt;

use pa_proto::service as proto_svc;

/// 一个服务名：1–64 字节的 `[a-z0-9._-]`（和 `pa-link` 注册服务名的规则一致）。
/// 只做精确匹配：策略里没有通配，`screen.*` 这类写法只出现在文档里，代码里按 [`ServiceId::is_screen`] 逐个判。
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ServiceId(Cow<'static, str>);

/// 服务名不合规（[`ServiceId::new`]）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidServiceId;

impl fmt::Display for InvalidServiceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("service id must be 1-64 bytes of [a-z0-9._-]")
    }
}

impl std::error::Error for InvalidServiceId {}

const fn valid(b: &[u8]) -> bool {
    if b.is_empty() || b.len() > 64 {
        return false;
    }
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'_' || c == b'-') {
            return false;
        }
        i += 1;
    }
    true
}

/// 看终端（`term.attach`）：跨人不可票。
pub const SVC_TERM_ATTACH: ServiceId = ServiceId::from_static(proto_svc::SVC_TERM_ATTACH);
/// 往终端输入（`term.input`）：动作类（只认 device、要求名册新鲜），跨人不可票。
pub const SVC_TERM_INPUT: ServiceId = ServiceId::from_static(proto_svc::SVC_TERM_INPUT);
/// 审批（`approve`）：动作类、有副作用（幂等），跨人不可票。
pub const SVC_APPROVE: ServiceId = ServiceId::from_static(proto_svc::SVC_APPROVE);
/// 派活（`task.dispatch`）：有副作用（幂等），可带票（M3）。
pub const SVC_TASK_DISPATCH: ServiceId = ServiceId::from_static(proto_svc::SVC_TASK_DISPATCH);
/// 推文件（`files.push`，本端收）：有副作用（幂等），跨人不可票。
pub const SVC_FILES_PUSH: ServiceId = ServiceId::from_static(proto_svc::SVC_FILES_PUSH);
/// 看屏幕（`screen.view`）：跨人不可票。
pub const SVC_SCREEN_VIEW: ServiceId = ServiceId::from_static(proto_svc::SVC_SCREEN_VIEW);
/// 屏幕键鼠（`screen.input`）：动作类，跨人不可票。
pub const SVC_SCREEN_INPUT: ServiceId = ServiceId::from_static(proto_svc::SVC_SCREEN_INPUT);
/// 端口转发（`fwd.tcp`，默认关）：跨人不可票。
pub const SVC_FWD_TCP: ServiceId = ServiceId::from_static(proto_svc::SVC_FWD_TCP);

/// 查询统一 Agent 会话列表（`agent.sessions`）：L1 只读、节点承载，跨人不可票。
pub const SVC_AGENT_SESSIONS: ServiceId = ServiceId::from_static(proto_svc::SVC_AGENT_SESSIONS);
/// 远端拉起本地 Agent 会话（`agent.launch`）：L2 动作类、节点承载，跨人不可票。
pub const SVC_AGENT_LAUNCH: ServiceId = ServiceId::from_static(proto_svc::SVC_AGENT_LAUNCH);
/// 远端关闭本地托管会话或面板（`agent.close`）：L2 动作类、节点承载，跨人不可票。
pub const SVC_AGENT_CLOSE: ServiceId = ServiceId::from_static(proto_svc::SVC_AGENT_CLOSE);
/// 只读拉取统一格式的会话条目（分页/增量/全文，`session.items`）：L1 只读、节点承载，跨人不可票。
pub const SVC_SESSION_ITEMS: ServiceId = ServiceId::from_static(proto_svc::SVC_SESSION_ITEMS);
/// 查询终端面板列表（`term.list`）：L1 只读、节点承载，跨人不可票。
pub const SVC_TERM_LIST: ServiceId = ServiceId::from_static(proto_svc::SVC_TERM_LIST);
/// 查询近期派活任务（`task.list`）：L1 只读、节点承载，跨人不可票。
pub const SVC_TASK_LIST: ServiceId = ServiceId::from_static(proto_svc::SVC_TASK_LIST);
/// WebRTC 混合直连数据面 Offer/Answer/ICE 信令（`rtc.signal`）：L1、节点承载，跨人不可票。
pub const SVC_RTC_SIGNAL: ServiceId = ServiceId::from_static(proto_svc::SVC_RTC_SIGNAL);
/// 只读订阅节点实时失效事件（`node.events`）：L1 只读、节点承载，跨人不可票。
pub const SVC_NODE_EVENTS: ServiceId = ServiceId::from_static(proto_svc::SVC_NODE_EVENTS);

/// `docs/specs/gate-policy.md` §3.2 定义的 8 个核心服务。
pub const CORE_SERVICES: [ServiceId; 8] =
    [SVC_TERM_ATTACH, SVC_TERM_INPUT, SVC_APPROVE, SVC_TASK_DISPATCH, SVC_FILES_PUSH, SVC_SCREEN_VIEW, SVC_SCREEN_INPUT, SVC_FWD_TCP];

impl ServiceId {
    /// 校验后建一个服务名。
    pub fn new(s: impl Into<String>) -> Result<ServiceId, InvalidServiceId> {
        let s = s.into();
        if valid(s.as_bytes()) { Ok(ServiceId(Cow::Owned(s))) } else { Err(InvalidServiceId) }
    }

    /// 编译期常量用：不合规在编译期就报错（只在本 crate 的常量里用）。
    pub(crate) const fn from_static(s: &'static str) -> ServiceId {
        assert!(valid(s.as_bytes()), "invalid service id");
        ServiceId(Cow::Borrowed(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// `screen.` 开头（文档里写成 `screen.*` 的那一族），委托 [`pa_proto::service::service_is_screen`]。
    pub fn is_screen(&self) -> bool {
        proto_svc::service_is_screen(self.as_str())
    }

    /// 动作类服务（只认 device 对端、要求名册新鲜，`docs/specs/gate-policy.md` §5.1），委托 [`pa_proto::service::service_is_action`]。
    pub fn is_action(&self) -> bool {
        proto_svc::service_is_action(self.as_str())
    }

    /// 有副作用、需要幂等保护的服务（`docs/specs/gate-policy.md` §6），委托 [`pa_proto::service::service_is_side_effect`]。
    pub fn is_side_effect(&self) -> bool {
        proto_svc::service_is_side_effect(self.as_str())
    }

    /// 仅由 `Kind::Node` 承载的服务（入站本端须 `Node`，出站对端须 `Node`），委托 [`pa_proto::service::service_is_node_hosted`]。
    pub fn is_node_hosted(&self) -> bool {
        proto_svc::service_is_node_hosted(self.as_str())
    }

    /// 能不能给跨人配 [`crate::CrossPerson::Ticket`]（fail-closed：仅已登记且允许跨人带票的 `task.dispatch` 为 `true`），
    /// 委托 [`pa_proto::service::service_cross_ticketable`]。
    pub fn cross_ticketable(&self) -> bool {
        proto_svc::service_cross_ticketable(self.as_str())
    }
}

impl fmt::Debug for ServiceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ServiceId({:?})", self.as_str())
    }
}

impl fmt::Display for ServiceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

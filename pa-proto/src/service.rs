//! 跨 crate 权威服务目录与访问档位 SSOT（`pa-gate` 和上层应用共用；列出的服务名是应用服务的例子）。
//!
//! 统一收敛服务名常量、L1/L2 最低安全档位、标准节点 13 项服务白名单与 WebRTC 直连数据面 6 项服务清单，
//! 消除多处硬编码漂移；未登记服务一律按 fail-closed 要求 [`ServiceAccessLevel::L2`]。

use std::fmt;

use serde::{Deserialize, Serialize};

/// 跨端访问安全档位（默认 L1 只读，写/动作操作强制 L2 带外确认，严禁 L3）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ServiceAccessLevel {
    /// 只读档（仅允许观察与只读发现，拦截一切写操作）。
    L1,
    /// 交互/写档（需当前会话持有绑定 `(session_id, node_cid, service)` 的有效 L2 授权）。
    L2,
}

impl ServiceAccessLevel {
    /// 稳定大写档位字符串（`"L1"` / `"L2"`）。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::L1 => "L1",
            Self::L2 => "L2",
        }
    }
}

impl fmt::Display for ServiceAccessLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 单个服务的权威元数据规格。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ServiceSpec {
    pub name: &'static str,
    pub required_level: ServiceAccessLevel,
    pub data_plane: bool,
    pub standard_node: bool,
    /// 是否为动作类写操作（强制 `Kind::Device` 对端、禁止节点自发、强制 `RosterState::CaughtUp`）。
    pub is_action: bool,
    /// 是否有外部副作用并强制要求幂等键（`idem`）。
    pub is_side_effect: bool,
    /// 是否仅允许 `Kind::Node` 承载（入站本端须 `Node`，出站对端须 `Node`）。
    pub is_node_hosted: bool,
    /// 是否允许跨人 `CrossPerson::Ticket`（当前已登记服务仅 `task.dispatch` 为 `true`）。
    pub cross_ticketable: bool,
}

/// 看终端（`term.attach`）：L1 只读，支持 WebRTC 数据面，标准节点服务。
pub const SVC_TERM_ATTACH: &str = "term.attach";
/// 往终端输入（`term.input`）：L2 写动作，支持 WebRTC 数据面（带短时 L2 HMAC 票据），标准节点服务。
pub const SVC_TERM_INPUT: &str = "term.input";
/// 看屏幕快照（`screen.view`）：L1 只读，支持 WebRTC 数据面，标准节点服务。
pub const SVC_SCREEN_VIEW: &str = "screen.view";
/// 屏幕键鼠输入（`screen.input`）：L2 写动作，默认不进网关标准节点白名单。
pub const SVC_SCREEN_INPUT: &str = "screen.input";
/// 审批操作（`approve`）：L2 写动作（幂等），标准节点服务。
pub const SVC_APPROVE: &str = "approve";
/// 派活任务（`task.dispatch`）：L2 写动作（幂等），标准节点服务。
pub const SVC_TASK_DISPATCH: &str = "task.dispatch";
/// 查询近期派活任务（`task.list`）：L1 只读，标准节点服务。
pub const SVC_TASK_LIST: &str = "task.list";
/// 查询终端面板列表（`term.list`）：L1 只读，标准节点服务。
pub const SVC_TERM_LIST: &str = "term.list";
/// 查询统一 Agent 会话列表（`agent.sessions`）：L1 只读，支持 WebRTC 数据面，标准节点服务。
pub const SVC_AGENT_SESSIONS: &str = "agent.sessions";
/// 远端拉起本地 Agent 会话（`agent.launch`）：L2 写动作，标准节点服务。
pub const SVC_AGENT_LAUNCH: &str = "agent.launch";
/// 远端关闭本地托管会话或面板（`agent.close`）：L2 写动作，标准节点服务。
pub const SVC_AGENT_CLOSE: &str = "agent.close";
/// 只读拉取会话条目的分页/增量/全文（`session.items`）：L1 只读，支持 WebRTC 数据面，标准节点服务。
pub const SVC_SESSION_ITEMS: &str = "session.items";
/// WebRTC 混合直连数据面 Offer/Answer/ICE 信令（`rtc.signal`）：L1，标准节点服务。
pub const SVC_RTC_SIGNAL: &str = "rtc.signal";
/// 只读订阅节点实时失效事件（`node.events`）：L1 只读，支持 WebRTC 数据面，标准节点服务。
pub const SVC_NODE_EVENTS: &str = "node.events";
/// TCP 端口转发（`fwd.tcp`）：L2，默认关闭且不进网关标准节点白名单。
pub const SVC_FWD_TCP: &str = "fwd.tcp";
/// 推送文件（`files.push`）：L2（幂等），不进网关标准节点白名单。
pub const SVC_FILES_PUSH: &str = "files.push";

/// 全部已登记服务的权威规格表。
pub const ALL_SERVICE_SPECS: &[ServiceSpec] = &[
    ServiceSpec {
        name: SVC_TERM_ATTACH,
        required_level: ServiceAccessLevel::L1,
        data_plane: true,
        standard_node: true,
        is_action: false,
        is_side_effect: false,
        is_node_hosted: true,
        cross_ticketable: false,
    },
    ServiceSpec {
        name: SVC_TERM_INPUT,
        required_level: ServiceAccessLevel::L2,
        data_plane: true,
        standard_node: true,
        is_action: true,
        is_side_effect: false,
        is_node_hosted: true,
        cross_ticketable: false,
    },
    ServiceSpec {
        name: SVC_SCREEN_VIEW,
        required_level: ServiceAccessLevel::L1,
        data_plane: true,
        standard_node: true,
        is_action: false,
        is_side_effect: false,
        is_node_hosted: true,
        cross_ticketable: false,
    },
    ServiceSpec {
        name: SVC_SCREEN_INPUT,
        required_level: ServiceAccessLevel::L2,
        data_plane: false,
        standard_node: false,
        is_action: true,
        is_side_effect: false,
        is_node_hosted: true,
        cross_ticketable: false,
    },
    ServiceSpec {
        name: SVC_APPROVE,
        required_level: ServiceAccessLevel::L2,
        data_plane: false,
        standard_node: true,
        is_action: true,
        is_side_effect: true,
        is_node_hosted: true,
        cross_ticketable: false,
    },
    ServiceSpec {
        name: SVC_TASK_DISPATCH,
        required_level: ServiceAccessLevel::L2,
        data_plane: false,
        standard_node: true,
        is_action: false,
        is_side_effect: true,
        is_node_hosted: true,
        cross_ticketable: true,
    },
    ServiceSpec {
        name: SVC_TASK_LIST,
        required_level: ServiceAccessLevel::L1,
        data_plane: false,
        standard_node: true,
        is_action: false,
        is_side_effect: false,
        is_node_hosted: true,
        cross_ticketable: false,
    },
    ServiceSpec {
        name: SVC_TERM_LIST,
        required_level: ServiceAccessLevel::L1,
        data_plane: false,
        standard_node: true,
        is_action: false,
        is_side_effect: false,
        is_node_hosted: true,
        cross_ticketable: false,
    },
    ServiceSpec {
        name: SVC_AGENT_SESSIONS,
        required_level: ServiceAccessLevel::L1,
        data_plane: true,
        standard_node: true,
        is_action: false,
        is_side_effect: false,
        is_node_hosted: true,
        cross_ticketable: false,
    },
    ServiceSpec {
        name: SVC_AGENT_LAUNCH,
        required_level: ServiceAccessLevel::L2,
        data_plane: false,
        standard_node: true,
        is_action: true,
        is_side_effect: false,
        is_node_hosted: true,
        cross_ticketable: false,
    },
    ServiceSpec {
        name: SVC_AGENT_CLOSE,
        required_level: ServiceAccessLevel::L2,
        data_plane: false,
        standard_node: true,
        is_action: true,
        is_side_effect: false,
        is_node_hosted: true,
        cross_ticketable: false,
    },
    ServiceSpec {
        name: SVC_SESSION_ITEMS,
        required_level: ServiceAccessLevel::L1,
        data_plane: true,
        standard_node: true,
        is_action: false,
        is_side_effect: false,
        is_node_hosted: true,
        cross_ticketable: false,
    },
    ServiceSpec {
        name: SVC_RTC_SIGNAL,
        required_level: ServiceAccessLevel::L1,
        data_plane: false,
        standard_node: true,
        is_action: false,
        is_side_effect: false,
        is_node_hosted: true,
        cross_ticketable: false,
    },
    ServiceSpec {
        name: SVC_NODE_EVENTS,
        required_level: ServiceAccessLevel::L1,
        data_plane: true,
        standard_node: true,
        is_action: false,
        is_side_effect: false,
        is_node_hosted: true,
        cross_ticketable: false,
    },
    ServiceSpec {
        name: SVC_FWD_TCP,
        required_level: ServiceAccessLevel::L2,
        data_plane: false,
        standard_node: false,
        is_action: false,
        is_side_effect: false,
        is_node_hosted: true,
        cross_ticketable: false,
    },
    ServiceSpec {
        name: SVC_FILES_PUSH,
        required_level: ServiceAccessLevel::L2,
        data_plane: false,
        standard_node: false,
        is_action: false,
        is_side_effect: true,
        is_node_hosted: false,
        cross_ticketable: false,
    },
];

/// 网关节点标准全集 13 项服务名称（应用层网关的默认白名单和动态配对全集）。
pub const STANDARD_NODE_SERVICE_NAMES: [&str; 13] = [
    SVC_AGENT_SESSIONS,
    SVC_AGENT_LAUNCH,
    SVC_AGENT_CLOSE,
    SVC_SESSION_ITEMS,
    SVC_TERM_LIST,
    SVC_TERM_ATTACH,
    SVC_TERM_INPUT,
    SVC_SCREEN_VIEW,
    SVC_APPROVE,
    SVC_TASK_DISPATCH,
    SVC_TASK_LIST,
    SVC_NODE_EVENTS,
    SVC_RTC_SIGNAL,
];

/// 浏览器 WebRTC DataChannel 允许承载的 6 项数据面服务名称（应用层的 WebRTC 桥接用）。
pub const DATA_PLANE_SERVICE_NAMES: [&str; 6] =
    [SVC_AGENT_SESSIONS, SVC_SCREEN_VIEW, SVC_SESSION_ITEMS, SVC_NODE_EVENTS, SVC_TERM_ATTACH, SVC_TERM_INPUT];

/// WebRTC DataChannel 中需要短时 L2 HMAC 能力票据的写服务名称。
pub const DATA_PLANE_L2_SERVICE_NAMES: [&str; 1] = [SVC_TERM_INPUT];

const fn count_standard_node() -> usize {
    let mut n = 0;
    let mut i = 0;
    while i < ALL_SERVICE_SPECS.len() {
        if ALL_SERVICE_SPECS[i].standard_node {
            n += 1;
        }
        i += 1;
    }
    n
}

const fn count_data_plane() -> usize {
    let mut n = 0;
    let mut i = 0;
    while i < ALL_SERVICE_SPECS.len() {
        if ALL_SERVICE_SPECS[i].data_plane {
            n += 1;
        }
        i += 1;
    }
    n
}

const _: () = {
    assert!(count_standard_node() == STANDARD_NODE_SERVICE_NAMES.len());
    assert!(count_data_plane() == DATA_PLANE_SERVICE_NAMES.len());
};

/// 按精确服务名查找权威 [`ServiceSpec`]（无前缀通配）。
pub fn service_spec(name: &str) -> Option<&'static ServiceSpec> {
    ALL_SERVICE_SPECS.iter().find(|spec| spec.name == name)
}

/// 查询服务所需的最低访问安全档位；未知服务一律 fail-closed 返回 [`ServiceAccessLevel::L2`]。
pub fn service_required_level(name: &str) -> ServiceAccessLevel {
    service_spec(name).map_or(ServiceAccessLevel::L2, |spec| spec.required_level)
}

/// 是否为 `screen.` 前缀的一族屏幕服务（如 `screen.view` / `screen.input` / `screen.audio`）。
pub fn service_is_screen(name: &str) -> bool {
    name.starts_with("screen.")
}

/// 查询服务是否属于动作类写操作；未登记服务返回 `false`。
pub fn service_is_action(name: &str) -> bool {
    service_spec(name).is_some_and(|spec| spec.is_action)
}

/// 查询服务是否有外部副作用、要求幂等键 `idem`；未登记服务返回 `false`。
pub fn service_is_side_effect(name: &str) -> bool {
    service_spec(name).is_some_and(|spec| spec.is_side_effect)
}

/// 查询服务是否仅由 `Kind::Node` 承载（`screen.*` 一族亦视作节点承载）。
pub fn service_is_node_hosted(name: &str) -> bool {
    service_is_screen(name) || service_spec(name).is_some_and(|spec| spec.is_node_hosted)
}

/// 查询服务是否允许跨人 `CrossPerson::Ticket`（`screen.*` 一律不可票；其余已登记服务仅 `task.dispatch` 可票，未登记服务 fail-closed 不可票）。
pub fn service_cross_ticketable(name: &str) -> bool {
    !service_is_screen(name) && service_spec(name).is_some_and(|spec| spec.cross_ticketable)
}

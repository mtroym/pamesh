//! Hub 长连接运行时（核心实现已收口至 `pamesh_runtime::hub_link`）。

pub use pamesh_runtime::hub_link::{
    HubChangeCallback, HubConnection, HubLinkConfig, HubLinkError, HubStatusSnapshot, OnlinePeerView, parse_hub_path,
};

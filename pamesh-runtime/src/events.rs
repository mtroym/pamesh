//! 成员运行时实时事件广播总线（供本机 UDS `events` 订阅流或嵌入式宿主消费状态切换）。

use serde::Serialize;
use tokio::sync::broadcast;

/// 本机 UDS 控制协议版本号。
pub const API_VERSION: u32 = 1;

const EVENT_BUS_CAPACITY: usize = 256;

/// 守护进程推送给本机 UDS 订阅者的实时事件。
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum DaemonEvent {
    /// 成员运行时有效名册状态、挂载状态或冻结状态变化。
    StateChanged { roster_state: String, mounted: bool, head_n: Option<u32>, frozen: Option<String> },
    /// 某台 Hub 的连线状态或当前活跃路由变化。
    HubChanged { hub_id: String, connected: bool, active_path: Option<String>, last_event: Option<String> },
    /// 本地名册成功应用了新条目，头序号推进。
    RosterApplied { head_n: Option<u32>, roster_state: String },
}

/// 进程内无阻塞广播总线（无订阅者时丢弃，不阻塞名册或 Hub 事件泵）。
#[derive(Clone)]
pub struct DaemonEventBus {
    tx: broadcast::Sender<DaemonEvent>,
}

impl std::fmt::Debug for DaemonEventBus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonEventBus").field("subscribers", &self.tx.receiver_count()).finish()
    }
}

impl Default for DaemonEventBus {
    fn default() -> Self {
        Self::new()
    }
}

impl DaemonEventBus {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(EVENT_BUS_CAPACITY);
        Self { tx }
    }

    pub fn emit(&self, ev: DaemonEvent) {
        let _ = self.tx.send(ev);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<DaemonEvent> {
        self.tx.subscribe()
    }
}

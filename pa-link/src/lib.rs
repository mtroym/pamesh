//! `pa-link`：端到端 Link 层（安全传输、会话复用、多路由切换、直连升级与多 Hub 选路）。
//!
//! # 职责边界与非目标
//! - **管什么**：基于名册公钥的 Noise IK/IKpsk2 双向认证握手、多路由（本机管道 / Relay / QUIC）会话复用与无损切换、
//!   按通道信用流控、STUN/打洞/端口映射直连升级、按 Hub 拆分的 Multi-Hub 信令与共同 Hub 选路、VPN/路由变更适配。
//! - **不管什么**：不负责上层业务路由/策略表定义（由 `pa-gate` 通过 [`ConnPolicy`] 与 [`Roster`] 注入）；不依赖具体
//!   WebSocket/HTTP 客户端（由 `pa-gate` 实现 [`Signaling`]）；不做每身份多 UDP 套接字或逐包选网卡（保持单通配套接字）。
//!
//! # 核心不变量与安全公理
//! - **密钥不出层**：`K_AB`、Relay 配对凭据 `j`、升级尝试种子 `pk`/`hk`/`psk` 与 Noise 会话密钥严禁出 `pa-link` 或写入日志。
//! - **多 Hub 隔离**：一个 [`Signaling`] = 一台 Hub；每台 Hub 独立维护 `who` 缓存、`HubGate`、`epoch`、`caps` 与退避，
//!   一台 Hub 恢复只重置该 Hub 退避；PAR2 `sig v2` 将 `hub_id` 绑入 MAC，响应方严格回拨来源 Hub。
//! - **策略强制与防枚举**：[`ConnPolicy::check`] 在 Dial / 候选交换 / Relay 三处强制生效（`direct == false` 跳过直连仅走 Relay）；
//!   [`ConnPolicy::allow_service`] 在 `Core::on_open` 早于 `bad` / `limit` 判定接入，拒绝统一回 `nosvc`。
//! - **离线容灾**：`RosterState::HomeUnreachable` 拒绝新建 `mode:"new"`，已有会话继续收发、开新通道与 `mode:"resume"` 换路，
//!   同时暂停空闲 END 计时；`RosterState::Behind` 握手上同一个口径（只拦 `mode:"new"`，`resume` 两个方向都放行），
//!   但 Dial 仍报 `RosterNotReady`、入站 Relay 信令仍排队、不暂停空闲 END 计时；`RosterState::Frozen` 或成员吊销立即拆会话。
//!   名册不在 `CaughtUp`、而且已经超过 [`consts::Timing::roster_resume_limit`]（默认 10 分钟，单调钟，从最近一次确认
//!   追平以后第一次确认不了算、只有确认才清零）没确认过追平时 `mode:"resume"` 也拒（握手第 4 步、确认时复核、
//!   发起前、发起方收到第 2 条时）；已经在跑、没断路由的会话不受影响。「确认」由 `Roster` 实现经
//!   [`Roster::confirmed`] 报（默认等于 `CaughtUp`；共享名册断开 home 的那一刻就报没确认，虽然前 T 里仍是 `CaughtUp`），
//!   时刻由 Link 经 `changes()` 和每次握手检查观察得出，实现不报时刻。
//! - **只拦握手**：名册报 `CaughtUp` 但 [`Roster::handshake_hold`] 为真（共享名册等满放弃了对端
//!   声称的名册头、条目还没到，或者影子重放还没追上本端）时，握手各处（含 Dial 要新建会话、建 Relay 之前、直连尝试）按
//!   `Behind` 判：`new` 拒、`resume` 按上面的 10 分钟上限；Dial 在已有会话上开新通道、入站 Relay 信令、`idle_end`、
//!   名册变化时结束会话照 `state()`（也就是 `CaughtUp`）处理。它是必选方法、没有默认实现，包着别的名册的实现必须转交它。
//! - **锁顺序**：严格遵循 `Node::st` → `Host::st` → `Sess::core` → 叶子锁（`Host::budget` / `Node::services` / `Node::hubs` /
//!   `Sess::plan` / `Sess::off` / `Sess::net` / `direct::Gate`）。详细线上契约见 `docs/specs/link-protocol.md`。

pub mod consts;
pub(crate) mod crypto;
pub mod direct;
pub mod error;
pub mod netenv;
pub(crate) mod node;
pub(crate) mod noise;
pub(crate) mod session;
pub mod stun;
pub mod traits;
pub mod transport;
pub mod types;
pub mod wire;

#[cfg(any(test, feature = "test-hooks"))]
pub mod testkit;
#[cfg(any(test, feature = "test-hooks"))]
pub mod vnet;

#[cfg(test)]
mod tests;

pub use consts::{Limits, Timing};
pub use direct::cand::NetChangeReason;
pub use error::{ChannelReset, DialError, InvalidArg, LinkError, LocalReason};
pub use netenv::SystemNetEnv;
#[cfg(any(test, feature = "test-hooks"))]
pub use node::WrapFn;
pub use node::{
    AcceptError, Channel, HostConfig, LinkHost, LinkNode, OpenRequest, RejectError, RouteSnapshot, SessSnapshot, SessionInfo, SwitchCounts,
};
pub use pa_netenv::sys;
pub use pa_netenv::{IfAddr, V6Flags};
pub use traits::{
    AllowAllPolicy, Caps, Clock, ConnPolicy, HubMeta, HubZone, LocalIdentity, NetEnv, RelayRole, Roster, SigIn, Signaling, SystemClock,
};
pub use types::{
    ConnDecision, ConnDir, ConnReq, ConnStage, Fpr, Inc, Kind, LinkPeer, NetGenesis, PeerInfo, Role, RosterHead, RosterState, RouteKind,
    ServiceReq, SessId,
};

/// 测试用的计数分配器：数堆上活着的字节（只按 Layout 的大小，不含 malloc 的取整和块头）。
/// 全局的：并行跑的测试互相干扰，所以用它的 `session::tests::mem_*` 测试标了 `#[ignore]`、要单独跑（见那两个测试的注释）。
/// 平时只多两次 Relaxed 原子加减。
#[cfg(test)]
#[allow(unsafe_code)]
pub(crate) mod counting_alloc {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::sync::atomic::{AtomicIsize, Ordering};
    pub struct Counting;
    pub static LIVE: AtomicIsize = AtomicIsize::new(0);
    pub static COUNT: AtomicIsize = AtomicIsize::new(0);
    // SAFETY: 只转发给 System，另外记数
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            // SAFETY: 调用方满足 GlobalAlloc::alloc 的约定，原样转发
            let p = unsafe { System.alloc(l) };
            if !p.is_null() {
                LIVE.fetch_add(l.size() as isize, Ordering::Relaxed);
                COUNT.fetch_add(1, Ordering::Relaxed);
            }
            p
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            // SAFETY: 同上
            unsafe { System.dealloc(p, l) };
            LIVE.fetch_sub(l.size() as isize, Ordering::Relaxed);
            COUNT.fetch_sub(1, Ordering::Relaxed);
        }
        unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
            // SAFETY: 同上
            let q = unsafe { System.realloc(p, l, n) };
            if !q.is_null() {
                LIVE.fetch_add(n as isize - l.size() as isize, Ordering::Relaxed);
            }
            q
        }
    }
    #[global_allocator]
    static A: Counting = Counting;
}

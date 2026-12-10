//! 直连升级的测试。
//!
//! - `cand`：候选的报 / 不报、截断、过滤、去重，网络变化的比较（假 `NetEnv` 的网卡列表直接给）；
//! - `netwatch`：网络变化的按项去抖、10 秒兜底和处理的令牌桶（`docs/specs/link-protocol.md` §7 第 1 条）；
//! - `punch`：一次尝试的探测表、验证、prflx、triggered check、回探测的节流、拨号的顺序（直连升级第 2、3 步），打洞包的编解码；
//! - `attempt`：尝试表的作用域、撞车、生命周期、上限、`cand` 令牌桶、最近 8 个 `a`、探测地址集合、`docs/specs/link-protocol.md` §6 的退避；
//! - `srflx`：STUN 驱动（缓存、单飞、重查、去抖、错误回应）；
//! - `natcheck`：映射随不随目的地变；
//! - `portmap`：端口映射的编解码、网关的选法，回环上的假 PCP / NAT-PMP / UPnP 网关（真时间）；
//! - `rt`：驱动任务读网卡失败时不空转（假 `NetEnv`，数读网卡的次数）；
//! - `portmap_script`：端口映射里不用真套接字的部分（脚本化的 UDP / TCP、暂停时钟）：SSDP 来源和 URL 只认网关、退避封顶、
//!   续约间隔、外部地址能不能报；
//! - `e2e`：`VirtualNet` 上进程内的候选交换、打洞、QUIC 握手，NAT 矩阵、macOS 的两种 `SockOpts`、
//!   灌垃圾包、发送路径的目的地址过滤挡住 quinn 迁移时的包。
//!
//! 纯状态机的测试都在 tokio 的暂停时钟上跑（`start_paused = true`），时刻是精确的假时间；`portmap` 用真套接字，跑真时间。

mod attempt;
mod cand;
mod e2e;
mod natcheck;
mod netwatch;
mod portmap;
mod portmap_script;
mod punch;
mod rt;
mod srflx;

use std::net::{IpAddr, SocketAddr};

pub(super) fn sa(s: &str) -> SocketAddr {
    s.parse().expect("socket addr")
}

pub(super) fn ip(s: &str) -> IpAddr {
    s.parse().expect("ip")
}

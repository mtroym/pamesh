//! 「接入链路」：一台机器到运营商的那段上行（家庭宽带的上行、手机热点的上行）。这台机器经 UDP
//! 发出去的包（直连）和经 Hub 的 Relay（TCP 上的 WebSocket）都从它走，共用一个速率、一个队列；没有它的时候，`VirtualNet`
//! 的网卡链路只管 UDP，进程内 Relay 的限速（`transport::fault::shape`）各算各的，「共用一条上行」的情形复现不了。
//!
//! - 开关：[`VirtualNet::set_access`]，`None`（默认）就是没有，什么都不变。配置就是一条 [`LinkCfg`]：延迟、丢包、黑洞，
//!   速率加两种排队模型（policer；有界 FIFO、尾丢，按字节或按时长）。
//! - UDP：过了网卡上行（[`VirtualNet::set_uplink`] 那条，一般只有几十毫秒的延迟）以后、路径规则之前过它：FIFO 满了尾丢、
//!   令牌不够就丢、按丢包率丢，丢的都记在 [`AccessStats::udp_dropped`]（也照常记进 `NetStats::dropped`）。
//! - Relay：要在 `HostConfig::wrap` 里用 [`relay_wrap`] 包上出方向（两边各包自己的）。每条消息按 TLS 记录、WebSocket 帧
//!   折成 TCP 字节流，再按 MSS 切段，一段一段排进同一个队列（`LinkState::admit_reliable`：放不进就在发送方这边等，不丢；
//!   随机丢包占了带宽、马上重发一份），最后一段出了接入链路再过 `hub_delay` 交给进程内的 Relay。没开接入链路时只加
//!   `hub_delay`，和原来的 `relay_delay` 一样。
//! - 只管上行。下行（Hub 到这台机器、对方到这台机器）不经过它，要的话照旧用网卡的下行。
//!
//! 和真的家庭宽带上行比，简化了哪些（判断模拟逼不逼真用）：
//! - Relay 一侧没有拥塞控制和重传超时：放得进就进，所以一直有东西要发的 Relay 会把 FIFO 一直塞满（真的 TCP 会在丢包以后
//!   退一半，队列在满和半满之间来回）。这是偏坏的一边：Relay 满载时 UDP 看到的排队比真的长、尾丢比真的多。
//! - Relay 的段在发送方调用的那一刻进队列，UDP 的包在过完网卡上行（几十毫秒）以后进：两种包到队列的先后最多差一个网卡延迟。
//! - 每条 Relay 消息从新的一段开始（不和前一条拼段，像开了 `TCP_NODELAY`）；不模拟 ACK 在下行上占的带宽。

use super::link::{LinkState, Reliable};
use super::{HostId, LinkCfg, VirtualNet};
use crate::node::WrapFn;
use crate::transport::fault::{Pacer, ShapeCfg, ShapeCtl, shape_with};
use crate::types::RouteKind;
use async_trait::async_trait;
use rand::RngExt;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

/// TCP 一段最多带多少载荷（1500 的 MTU，IPv4 + TCP 头 + 时间戳选项）。
pub const TCP_MSS: usize = 1448;
/// 每段的 IPv4、TCP 头加时间戳选项：20 + 20 + 12 字节。
pub const TCP_SEG_HDR: usize = 52;
/// TLS 1.3 一个记录最多带多少明文。
const TLS_RECORD: usize = 16 * 1024;
/// TLS 1.3 每个记录的开销：5 字节头、1 字节内容类型、16 字节标签。
const TLS_RECORD_OVERHEAD: usize = 22;

/// 一台机器接入链路的计数。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccessStats {
    /// 过了接入链路的 UDP 包、线上字节。
    pub udp_packets: u64,
    pub udp_bytes: u64,
    /// 在接入链路上丢掉的 UDP 包（FIFO 满、令牌不够、随机丢、黑洞）。
    pub udp_dropped: u64,
    /// 过了接入链路的 Relay 的 TCP 段、线上字节（含重发的）。
    pub relay_segments: u64,
    pub relay_bytes: u64,
    /// Relay 的段随机丢了、重发的次数。
    pub relay_lost: u64,
}

/// 一台机器的接入链路。
pub(super) struct Access {
    link: LinkState,
    stats: AccessStats,
}

impl Access {
    /// 一个 UDP 包（`wire` 字节，含 IP / UDP 头）在 `at` 到了接入链路：返回出了接入链路的时刻，或者丢掉的原因。
    pub(super) fn admit_udp(&mut self, at: Instant, wire: usize, coin: impl FnOnce() -> f64) -> Result<Instant, super::DropReason> {
        match self.link.admit(at, wire, coin) {
            Ok(t) => {
                self.stats.udp_packets += 1;
                self.stats.udp_bytes += wire as u64;
                Ok(t)
            }
            Err(e) => {
                self.stats.udp_dropped += 1;
                Err(e)
            }
        }
    }
}

/// 一条 Relay 消息（`len` 字节）折成的 TCP 段，每段的线上字节数（载荷加 [`TCP_SEG_HDR`]）。
pub fn relay_segments(len: usize) -> Vec<usize> {
    let records = len.div_ceil(TLS_RECORD).max(1);
    // WebSocket 二进制帧，客户端发的带 4 字节掩码；长度超过 125 加 2 字节、超过 65535 加 8 字节（不是再加 2）
    let ws = 2
        + 4
        + if len > 65535 {
            8
        } else if len > 125 {
            2
        } else {
            0
        };
    let stream = len + ws + records * TLS_RECORD_OVERHEAD;
    let mut segs = vec![TCP_MSS + TCP_SEG_HDR; stream / TCP_MSS];
    if !stream.is_multiple_of(TCP_MSS) {
        segs.push(stream % TCP_MSS + TCP_SEG_HDR);
    }
    segs
}

impl VirtualNet {
    /// 设这台机器的接入链路（`None` = 去掉）。运行中改：FIFO 里已经排着的照旧按原来的速率走完（同 `set_uplink`）。
    pub fn set_access(&self, host: HostId, cfg: Option<LinkCfg>) {
        let mut st = self.st();
        let h = &mut st.hosts[host.0];
        match (cfg, h.access.as_mut()) {
            (None, _) => h.access = None,
            (Some(c), Some(a)) => a.link.set(c),
            (Some(c), None) => h.access = Some(Access { link: LinkState::new(c), stats: AccessStats::default() }),
        }
    }

    /// 这台机器接入链路的计数（没开的话全是 0）。
    pub fn access_stats(&self, host: HostId) -> AccessStats {
        self.st().hosts[host.0].access.as_ref().map(|a| a.stats.clone()).unwrap_or_default()
    }

    /// 这台机器的接入链路现在排着多久的队（FIFO 模型；没开、policer 都是 0）。
    pub fn access_backlog(&self, host: HostId) -> Duration {
        self.st().hosts[host.0].access.as_ref().map_or(Duration::ZERO, |a| a.link.backlog(Instant::now()))
    }

    /// 按名字找机器（`add_host` 时给的名字；重名的取第一台）。
    pub fn host_id(&self, name: &str) -> Option<HostId> {
        self.st().hosts.iter().position(|h| h.name == name).map(HostId)
    }

    /// Relay 的一段（`wire` 字节）在 `now` 想进这台机器的接入链路。没开接入链路的话当场「出去」。
    pub fn relay_admit(&self, host: HostId, now: Instant, wire: usize) -> Reliable {
        let mut st = self.st();
        let st = &mut *st;
        let rng = &mut st.rng;
        let Some(a) = st.hosts[host.0].access.as_mut() else { return Reliable::Sent(now) };
        let r = a.link.admit_reliable(now, wire, || rng.random::<f64>());
        match r {
            Reliable::Sent(_) => {
                a.stats.relay_segments += 1;
                a.stats.relay_bytes += wire as u64;
            }
            Reliable::Lost => {
                a.stats.relay_lost += 1;
                a.stats.relay_bytes += wire as u64;
            }
            Reliable::Wait(_) => {}
        }
        r
    }
}

/// Relay 出方向的节拍：每条消息的段排进接入链路（放不进就等），返回最后一段出接入链路的时刻。
struct AccessPacer {
    net: VirtualNet,
    host: HostId,
    /// 上一条消息最后一段出接入链路的时刻（`finish` 之类不带字节的条目排在它后面）。
    last: Instant,
}

#[async_trait]
impl Pacer for AccessPacer {
    async fn pace(&mut self, len: usize, _cfg: &ShapeCfg) -> Instant {
        if len == 0 {
            return self.last.max(Instant::now());
        }
        let mut out = Instant::now();
        for wire in relay_segments(len) {
            loop {
                match self.net.relay_admit(self.host, Instant::now(), wire) {
                    Reliable::Sent(t) => {
                        out = out.max(t);
                        break;
                    }
                    // 占了带宽、丢了：重发一份（让出一下，丢包率是 1 的时候也不把运行时卡死）
                    Reliable::Lost => tokio::task::yield_now().await,
                    Reliable::Wait(at) => tokio::time::sleep_until(at).await,
                }
            }
        }
        self.last = self.last.max(out);
        self.last
    }
}

/// 给 `HostConfig::wrap` 用：这台机器（`host`）建的每条 Relay 承载，出方向经它的接入链路、再过 `hub_delay`（经 Hub 的单向
/// 延迟）。别的承载不动。发送方的缓冲（还没进接入链路的字节）沿用 `ShapeCfg` 默认的 256 KiB，满了 `send` 挂着等。
pub fn relay_wrap(net: VirtualNet, host: HostId, hub_delay: Duration) -> WrapFn {
    Arc::new(move |k, t| {
        if k != RouteKind::Relay {
            return t;
        }
        let pacer = AccessPacer { net: net.clone(), host, last: Instant::now() };
        shape_with(t, ShapeCtl::new(ShapeCfg { delay: hub_delay, ..ShapeCfg::default() }), Box::new(pacer))
    })
}

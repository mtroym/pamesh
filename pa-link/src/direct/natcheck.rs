//! 映射随不随目的地变（借鉴 Tailscale netcheck 的 `MappingVariesByDestIP`）：同一个本地
//! 套接字问几个 STUN 服务器（`srflx` 本来就都查了），几个服务器看到的公网地址（IP 或端口）不一样，就是「随目的地变」
//! （对称 NAT、按目的地换出口的多出口网络），一样就是「不随目的地变」。纯函数。
//!
//! **不只是诊断**：IPv4 的判断会改行为。`node::direct` 的 `tick` 拿它算「本端随目的地变、又没有能用的端口映射」，交给
//! `AttemptTable::set_session_activity`，对端也像对称 NAT 时关掉有流退避缩短（`docs/specs/link-protocol.md` §6「双对称
//! NAT 保护」）。所以误判成「随目的地变」、对端又像对称 NAT 时，本该缩短的退避会留在 10 分钟；拿不准宁可判「不知道」。
//!
//! - IPv4、IPv6 分开判（一个服务器的 IPv4、IPv6 地址各算一个服务器地址，两族的 srflx 本来就不一样）；
//! - 同一族里要有至少两个服务器地址有结果才判，不然是「不知道」；
//! - 只比**时间上挨着**的结果：同一族里最新那个结果往前 [`WINDOW`]（10 秒）以内拿到的。一次 STUN 查询最多 4.5 秒（1.5 秒 ×
//!   3 次），同一轮一起发出去的几个查询、加上 IP 变了马上再查的那一次，都在 10 秒以内；隔得更久的两次之间 NAT 映射可能已经空闲
//!   超时（常见 30 秒）、重建换了端口，比了会把「不随目的地变」的 NAT 误判成随目的地变（原来按 STUN 缓存的 60 秒比）。
//!   代价：几个服务器错开查（一个这轮没回、下一次单独重查）时一直是「不知道」，直到它们又在同一轮里查到（偏向不开保护）；
//!   有直连路由或者进行中的尝试时每 5 分钟的定期重查会把所有服务器一起查一遍，网络变化后的那一轮也是。

use std::net::SocketAddr;
use std::time::Duration;
use tokio::time::Instant;

/// 一个地址族的判断。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Verdict {
    /// 不到两个服务器地址有（时间上挨着的）结果。
    #[default]
    Unknown,
    /// 几个服务器看到的一样：不随目的地变（RFC 4787 的 EIM，或者没有 NAT）。
    Fixed,
    /// 几个服务器看到的不一样：随目的地变。`ip`：IP 不一样（按目的地换出口）；`port`：端口不一样（对称 NAT）。
    Varies { ip: bool, port: bool },
}

impl Verdict {
    /// 给诊断输出用的名字：`unknown` / `fixed` / `varies`。
    pub fn name(self) -> &'static str {
        match self {
            Verdict::Unknown => "unknown",
            Verdict::Fixed => "fixed",
            Verdict::Varies { .. } => "varies",
        }
    }
}

/// 本端的映射判断（[`judge`]）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NatCheck {
    pub v4: Verdict,
    pub v6: Verdict,
    /// 参与判断的结果：（STUN 服务器地址，它看到的本端地址）。IPv4 的在前，同一族里按服务器列表的顺序。
    pub srflx: Vec<(SocketAddr, SocketAddr)>,
}

/// 只比和最新的结果相差不超过这么久的（模块头）。和 STUN 缓存时长（60 秒）无关。
pub const WINDOW: Duration = Duration::from_secs(10);

/// 按 STUN 的结果（服务器地址，它看到的本端地址，拿到的时刻）判，只比 [`WINDOW`] 以内的。服务器地址要先还原过 IPv4-mapped
/// （[`StunDriver`] 里就是）。
///
/// [`StunDriver`]: super::srflx::StunDriver
pub fn judge(results: &[(SocketAddr, SocketAddr, Instant)]) -> NatCheck {
    let mut out = NatCheck::default();
    for v6 in [false, true] {
        let fam: Vec<&(SocketAddr, SocketAddr, Instant)> = results.iter().filter(|r| r.0.is_ipv6() == v6).collect();
        let Some(newest) = fam.iter().map(|r| r.2).max() else { continue };
        let near: Vec<&(SocketAddr, SocketAddr, Instant)> =
            fam.into_iter().filter(|r| newest.saturating_duration_since(r.2) <= WINDOW).collect();
        out.srflx.extend(near.iter().map(|r| (r.0, r.1)));
        let verdict = match near.split_first() {
            Some((first, rest)) if !rest.is_empty() => {
                let ip = rest.iter().any(|r| r.1.ip() != first.1.ip());
                let port = rest.iter().any(|r| r.1.port() != first.1.port());
                if ip || port { Verdict::Varies { ip, port } } else { Verdict::Fixed }
            }
            _ => Verdict::Unknown,
        };
        if v6 {
            out.v6 = verdict;
        } else {
            out.v4 = verdict;
        }
    }
    out
}

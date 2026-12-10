//! Linux / Android 平台实现：`/proc/net/if_inet6` IPv6 标志、`/proc/net/{route,ipv6_route}` 路由表与 `NETLINK_ROUTE` 监听。

use std::net::{Ipv4Addr, Ipv6Addr};
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::{io, net::IpAddr};

use super::{RouteEvent, V6Flags};

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) struct V6Lookup {
    /// （网卡名，地址）→ IFA_F_* 的低 8 位。`None` = 读不到 /proc。
    table: Option<std::collections::HashMap<(String, Ipv6Addr), u8>>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl V6Lookup {
    pub(super) fn new() -> Self {
        V6Lookup { table: std::fs::read_to_string("/proc/net/if_inet6").ok().map(|s| parse_if_inet6(&s)) }
    }

    pub(super) fn flags(&mut self, name: &std::ffi::CStr, sa: &libc::sockaddr_in6) -> Option<V6Flags> {
        let ip = Ipv6Addr::from(sa.sin6_addr.s6_addr);
        let f = *self.table.as_ref()?.get(&(name.to_string_lossy().into_owned(), ip))?;
        Some(linux_flags(f))
    }
}

/// `linux/if_addr.h` 的 `IFA_F_*`（`/proc/net/if_inet6` 只给低 8 位，这几个都在里面）。
pub fn linux_flags(f: u8) -> V6Flags {
    const TEMPORARY: u8 = 0x01;
    const DADFAILED: u8 = 0x08;
    const DEPRECATED: u8 = 0x20;
    const TENTATIVE: u8 = 0x40;
    V6Flags {
        temporary: f & TEMPORARY != 0,
        deprecated: f & DEPRECATED != 0,
        tentative: f & TENTATIVE != 0,
        duplicated: f & DADFAILED != 0,
    }
}

/// 解析 `/proc/net/if_inet6`：每行「地址（32 位 hex） 序号 前缀长度 作用域 标志 网卡名」，数字都是 hex
/// （内核 `if6_seq_show`）。格式不对的行跳过。
pub fn parse_if_inet6(s: &str) -> std::collections::HashMap<(String, Ipv6Addr), u8> {
    let mut m = std::collections::HashMap::new();
    for line in s.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 6 || f[0].len() != 32 {
            continue;
        }
        let Ok(a) = u128::from_str_radix(f[0], 16) else { continue };
        let Ok(flags) = u8::from_str_radix(f[4], 16) else { continue };
        m.insert((f[5].to_owned(), Ipv6Addr::from(a)), flags);
    }
    m
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn default_routes_v4() -> io::Result<Vec<(Ipv4Addr, String)>> {
    Ok(parse_proc_route(&std::fs::read_to_string("/proc/net/route")?))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn default_iface(ipv6: bool) -> Option<String> {
    if ipv6 {
        proc_v6_default_iface(&std::fs::read_to_string("/proc/net/ipv6_route").ok()?)
    } else {
        proc_v4_default_iface(&std::fs::read_to_string("/proc/net/route").ok()?)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn route_iface(dst: IpAddr) -> Option<String> {
    match dst.to_canonical() {
        IpAddr::V4(v4) => proc_v4_route_iface(&std::fs::read_to_string("/proc/net/route").ok()?, v4),
        IpAddr::V6(v6) => proc_v6_route_iface(&std::fs::read_to_string("/proc/net/ipv6_route").ok()?, v6),
    }
}

/// 解析 `/proc/net/route`：表头一行，之后每行「网卡 目的 网关 标志 RefCnt Use Metric 掩码 …」，地址是内核按主机字节序打印的
/// `__be32`（`%08X`），所以按本机字节序还原成字节。只要目的和掩码都是 0、标志里有 `RTF_UP | RTF_GATEWAY` 的。
pub fn parse_proc_route(s: &str) -> Vec<(Ipv4Addr, String)> {
    const RTF_UP: u32 = 0x1;
    const RTF_GATEWAY: u32 = 0x2;
    let mut v: Vec<(u32, Ipv4Addr, String)> = Vec::new();
    for line in s.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 8 || f[1] != "00000000" || f[7] != "00000000" {
            continue;
        }
        let (Ok(gw), Ok(flags), Ok(metric)) = (u32::from_str_radix(f[2], 16), u32::from_str_radix(f[3], 16), f[6].parse::<u32>()) else {
            continue;
        };
        if flags & (RTF_UP | RTF_GATEWAY) != RTF_UP | RTF_GATEWAY || gw == 0 {
            continue;
        }
        v.push((metric, Ipv4Addr::from(gw.to_ne_bytes()), f[0].to_owned()));
    }
    v.sort_by_key(|x| x.0);
    v.into_iter().map(|(_, gw, n)| (gw, n)).collect()
}

/// 解析 `/proc/net/route` 的全部有效路由（不要求 `RTF_GATEWAY`，兼容点对点 `tun` / `wg` 路由）。
pub fn proc_v4_routes(s: &str) -> Vec<(u32, u8, u32, String)> {
    const RTF_UP: u32 = 0x1;
    const RTF_REJECT: u32 = 0x200;
    let mut out = Vec::new();
    for line in s.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 8 || f[0].is_empty() {
            continue;
        }
        let (Ok(dst_raw), Ok(flags), Ok(metric), Ok(mask_raw)) =
            (u32::from_str_radix(f[1], 16), u32::from_str_radix(f[3], 16), f[6].parse::<u32>(), u32::from_str_radix(f[7], 16))
        else {
            continue;
        };
        if flags & RTF_UP == 0 || flags & RTF_REJECT != 0 {
            continue;
        }
        let dst = u32::from(Ipv4Addr::from(dst_raw.to_ne_bytes()));
        let mask = u32::from(Ipv4Addr::from(mask_raw.to_ne_bytes()));
        let plen = mask.leading_ones() as u8;
        let norm_mask = if plen == 0 { 0 } else { u32::MAX << (32 - plen) };
        out.push((dst & norm_mask, plen, metric, f[0].to_owned()));
    }
    out
}

pub fn proc_v4_default_iface(s: &str) -> Option<String> {
    let routes = proc_v4_routes(s);
    let low = routes.iter().filter(|(n, p, _, _)| *p == 1 && *n == 0).min_by_key(|x| x.2);
    let high = routes.iter().filter(|(n, p, _, _)| *p == 1 && *n == 0x8000_0000).min_by_key(|x| x.2);
    if let (Some(a), Some(b)) = (low, high)
        && a.3 == b.3
    {
        return Some(a.3.clone());
    }
    routes.into_iter().filter(|(_, p, _, _)| *p == 0).min_by_key(|x| x.2).map(|x| x.3)
}

pub fn proc_v4_route_iface(s: &str, dst: Ipv4Addr) -> Option<String> {
    let d = u32::from(dst);
    proc_v4_routes(s)
        .into_iter()
        .filter(|(net, plen, _, _)| {
            let mask = if *plen == 0 { 0 } else { u32::MAX << (32 - *plen) };
            (d & mask) == *net
        })
        .min_by_key(|(_, plen, metric, _)| (std::cmp::Reverse(*plen), *metric))
        .map(|x| x.3)
}

/// 解析 `/proc/net/ipv6_route`。跳过 `lo`、未启用、reject 以及带源地址前缀策略的行。
pub fn proc_v6_routes(s: &str) -> Vec<(u128, u8, u32, String)> {
    const RTF_UP: u32 = 0x1;
    const RTF_REJECT: u32 = 0x200;
    let mut out = Vec::new();
    for line in s.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 || f[0].len() != 32 || f[9].is_empty() || f[9] == "lo" {
            continue;
        }
        let (Ok(dst_raw), Ok(plen), Ok(src_plen), Ok(metric), Ok(flags)) = (
            u128::from_str_radix(f[0], 16),
            u8::from_str_radix(f[1], 16),
            u8::from_str_radix(f[3], 16),
            u32::from_str_radix(f[5], 16),
            u32::from_str_radix(f[8], 16),
        ) else {
            continue;
        };
        if plen > 128 || src_plen != 0 || flags & RTF_UP == 0 || flags & RTF_REJECT != 0 {
            continue;
        }
        let mask = if plen == 0 { 0 } else { u128::MAX << (128 - plen as u32) };
        out.push((dst_raw & mask, plen, metric, f[9].to_owned()));
    }
    out
}

pub fn proc_v6_default_iface(s: &str) -> Option<String> {
    let routes = proc_v6_routes(s);
    let low = routes.iter().filter(|(n, p, _, _)| *p == 1 && *n == 0).min_by_key(|x| x.2);
    let high = routes.iter().filter(|(n, p, _, _)| *p == 1 && *n == (1u128 << 127)).min_by_key(|x| x.2);
    if let (Some(a), Some(b)) = (low, high)
        && a.3 == b.3
    {
        return Some(a.3.clone());
    }
    routes.into_iter().filter(|(_, p, _, _)| *p == 0).min_by_key(|x| x.2).map(|x| x.3)
}

pub fn proc_v6_route_iface(s: &str, dst: Ipv6Addr) -> Option<String> {
    let d = u128::from(dst);
    proc_v6_routes(s)
        .into_iter()
        .filter(|(net, plen, _, _)| {
            let mask = if *plen == 0 { 0 } else { u128::MAX << (128 - *plen as u32) };
            (d & mask) == *net
        })
        .min_by_key(|(_, plen, metric, _)| (std::cmp::Reverse(*plen), *metric))
        .map(|x| x.3)
}

// ───────────── Linux `NETLINK_ROUTE` 变更监听（`docs/specs/link-protocol.md` §7 第 1 条） ─────────────

/// `struct nlmsghdr`（16 字节：`nlmsg_len: u32`, `nlmsg_type: u16`, `nlmsg_flags: u16`, `nlmsg_seq: u32`, `nlmsg_pid: u32`）。
mod nl {
    pub const HDR_LEN: usize = 16;
    pub const RTM_NEWLINK: u16 = 16;
    pub const RTM_DELLINK: u16 = 17;
    pub const RTM_NEWADDR: u16 = 20;
    pub const RTM_DELADDR: u16 = 21;
    pub const RTM_NEWROUTE: u16 = 24;
    pub const RTM_DELROUTE: u16 = 25;
}

#[cfg(any(target_os = "linux", target_os = "android"))]
const _: () = {
    assert!(std::mem::size_of::<libc::nlmsghdr>() == nl::HDR_LEN);
    assert!(libc::RTM_NEWLINK == nl::RTM_NEWLINK);
    assert!(libc::RTM_DELLINK == nl::RTM_DELLINK);
    assert!(libc::RTM_NEWADDR == nl::RTM_NEWADDR);
    assert!(libc::RTM_DELADDR == nl::RTM_DELADDR);
    assert!(libc::RTM_NEWROUTE == nl::RTM_NEWROUTE);
    assert!(libc::RTM_DELROUTE == nl::RTM_DELROUTE);
};

/// 解析一段 `NETLINK_ROUTE` 消息缓冲，汇总链路、地址、路由变更标志。
pub fn parse_netlink_route_msg(buf: &[u8]) -> RouteEvent {
    let mut ev = RouteEvent::default();
    let mut off = 0;
    while off + nl::HDR_LEN <= buf.len() {
        let len = u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
        let kind = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
        if len < nl::HDR_LEN || len > buf.len().saturating_sub(off) {
            break;
        }
        match kind {
            nl::RTM_NEWLINK | nl::RTM_DELLINK => ev.link = true,
            nl::RTM_NEWADDR | nl::RTM_DELADDR => ev.addr = true,
            nl::RTM_NEWROUTE | nl::RTM_DELROUTE => ev.route = true,
            _ => {}
        }
        let Some(aligned) = len.checked_add(3).map(|n| n & !3) else {
            break;
        };
        if aligned == 0 {
            break;
        }
        off = off.saturating_add(aligned);
    }
    ev
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(unsafe_code)]
pub(super) fn open_route_socket() -> io::Result<OwnedFd> {
    // SAFETY: 标准 socket 调用，AF_NETLINK + NETLINK_ROUTE 不涉及指针解引用
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd 是上面刚创建的有效文件描述符，所有权移交给 OwnedFd 保证错误路径也会 close
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: sockaddr_nl 是纯数据，全 0 合法
    let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    sa.nl_groups =
        (libc::RTMGRP_LINK | libc::RTMGRP_IPV4_IFADDR | libc::RTMGRP_IPV6_IFADDR | libc::RTMGRP_IPV4_ROUTE | libc::RTMGRP_IPV6_ROUTE)
            as u32;
    // SAFETY: owned 持有有效 fd，sa 是完整的 sockaddr_nl，长度匹配
    let rc =
        unsafe { libc::bind(fd, (&raw const sa).cast::<libc::sockaddr>(), std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(owned)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(unsafe_code)]
pub(super) fn drain_route_socket(fd: BorrowedFd<'_>) -> io::Result<super::DrainResult> {
    let mut res = super::DrainResult::default();
    let mut buf = [0u8; 8192];
    for _ in 0..64 {
        // SAFETY: fd 为调用方持有的 BorrowedFd，保证在此次系统调用期间有效；buf 可写 8192 字节，MSG_DONTWAIT 非阻塞读
        let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) };
        if n > 0 {
            res.ev.merge(parse_netlink_route_msg(&buf[..n as usize]));
        } else if n == 0 {
            res.eof = true;
            break;
        } else {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if e.kind() == io::ErrorKind::WouldBlock {
                res.would_block = true;
                break;
            }
            if e.raw_os_error() == Some(libc::ENOBUFS) {
                // 内核通知队列溢出：一定有路由/网卡变动，置位后继续排空
                res.ev.route = true;
                continue;
            }
            return Err(e);
        }
    }
    Ok(res)
}

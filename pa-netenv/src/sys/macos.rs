//! macOS / iOS 平台实现：`SIOCGIFAFLAG_IN6`、`sysctl(NET_RT_FLAGS / NET_RT_DUMP)`（支持 `RTF_IFSCOPE` 区分）与 `PF_ROUTE` 监听。

#[cfg(any(target_os = "macos", target_os = "ios"))]
use std::io;
use std::net::{IpAddr, Ipv4Addr};
#[cfg(any(target_os = "macos", target_os = "ios"))]
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

use super::RouteEvent;
#[cfg(any(target_os = "macos", target_os = "ios"))]
use super::V6Flags;

// ───────────── IPv6 标志：macOS 用 ioctl(SIOCGIFAFLAG_IN6) ─────────────

#[cfg(any(target_os = "macos", target_os = "ios"))]
mod in6 {
    //! `<netinet6/in6_var.h>` 里的东西，libc crate 没有，照头文件抄的。在 macOS 15（Darwin 24.6，arm64）上
    //! 用 C 程序核对过：`sizeof(struct in6_ifreq) == 288`、`ifr_ifru` 在偏移 16、`SIOCGIFAFLAG_IN6 == 0xc1206949`
    //! （`_IOWR('i', 73, struct in6_ifreq)`，大小编码在请求号里）、`IN6_IFF_*` 的值如下；`en0` 上稳定地址的标志是
    //! 0x440（AUTOCONF | SECURED），临时地址是 0xc0（AUTOCONF | TEMPORARY）。x86_64 和 arm64 的布局一样（都是 LP64）。

    /// `struct in6_ifreq`：16 字节网卡名 + 一个 272 字节的联合（里面最大的是 `in6_ifstat` / `icmp6_ifstat`，
    /// 全是 `u_quad_t`，所以按 8 字节对齐）。
    #[repr(C)]
    pub(super) struct In6Ifreq {
        pub name: [libc::c_char; libc::IFNAMSIZ],
        pub ifru: In6IfreqU,
    }

    #[repr(C)]
    pub(super) union In6IfreqU {
        pub addr: libc::sockaddr_in6,
        pub flags6: libc::c_int,
        _size: [u64; 34],
    }

    const _: () = assert!(std::mem::size_of::<In6Ifreq>() == 288);
    const _: () = assert!(std::mem::offset_of!(In6Ifreq, ifru) == 16);

    pub(super) const SIOCGIFAFLAG_IN6: libc::c_ulong = 0xc120_6949;
    pub(super) const IN6_IFF_TENTATIVE: libc::c_int = 0x02;
    pub(super) const IN6_IFF_DUPLICATED: libc::c_int = 0x04;
    pub(super) const IN6_IFF_DEPRECATED: libc::c_int = 0x10;
    pub(super) const IN6_IFF_TEMPORARY: libc::c_int = 0x80;
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub(super) struct V6Lookup {
    /// 查标志用的 AF_INET6 套接字（-1 = 建不起来，标志都是 None）。
    fd: libc::c_int,
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
#[allow(unsafe_code)]
impl V6Lookup {
    pub(super) fn new() -> Self {
        // SAFETY: 普通的 socket 调用
        let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM, 0) };
        if fd >= 0 {
            // 设 FD_CLOEXEC：`interfaces()` 周期调用，避免子进程继承 fd
            // SAFETY: fd 是上面刚开的、有效的；F_SETFD 只改这个 fd 的标志
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        }
        V6Lookup { fd }
    }

    pub(super) fn flags(&mut self, name: &std::ffi::CStr, sa: &libc::sockaddr_in6) -> Option<V6Flags> {
        use in6::*;
        if self.fd < 0 {
            return None;
        }
        // SAFETY: In6Ifreq 是纯数据，全 0 合法
        let mut req: In6Ifreq = unsafe { std::mem::zeroed() };
        for (d, s) in req.name.iter_mut().zip(name.to_bytes().iter().take(libc::IFNAMSIZ - 1)) {
            *d = *s as libc::c_char;
        }
        // 原样传 getifaddrs 给的地址（链路本地的接口号可能嵌在地址里，内核认这个）
        req.ifru.addr = *sa;
        // SAFETY: req 是有效的 in6_ifreq，大小和请求号里编码的一致（上面的 const 断言）
        if unsafe { libc::ioctl(self.fd, SIOCGIFAFLAG_IN6, &mut req as *mut In6Ifreq) } != 0 {
            return None;
        }
        // SAFETY: ioctl 成功后联合里是 flags6
        let f = unsafe { req.ifru.flags6 };
        Some(V6Flags {
            temporary: f & IN6_IFF_TEMPORARY != 0,
            deprecated: f & IN6_IFF_DEPRECATED != 0,
            tentative: f & IN6_IFF_TENTATIVE != 0,
            duplicated: f & IN6_IFF_DUPLICATED != 0,
        })
    }
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
#[allow(unsafe_code)]
impl Drop for V6Lookup {
    fn drop(&mut self) {
        if self.fd >= 0 {
            // SAFETY: fd 是本结构自己开的
            unsafe { libc::close(self.fd) };
        }
    }
}

// ───────────── macOS 路由表解析（含 RTF_IFSCOPE 区分） ─────────────

/// macOS `struct rt_msghdr` 的布局（`<net/route.h>`）：大小 92 字节，`rtm_index` 在偏移 4、`rtm_flags` 在 8、`rtm_addrs` 在 12。
/// 写成常量是为了让 [`parse_rt_dump`] / [`parse_rt_lookup_scoped`] / [`parse_pf_route_msg`] 在 Linux 上也能测；
/// macOS 上用编译期断言和 libc 的定义对上。
mod rt {
    pub const HDR_LEN: usize = 92;
    pub const OFF_INDEX: usize = 4;
    pub const OFF_FLAGS: usize = 8;
    pub const OFF_ADDRS: usize = 12;
    pub const RTM_VERSION: u8 = 5;
    pub const RTM_ADD: u8 = 0x1;
    pub const RTM_DELETE: u8 = 0x2;
    pub const RTM_CHANGE: u8 = 0x3;
    pub const RTM_REDIRECT: u8 = 0x6;
    pub const RTM_NEWADDR: u8 = 0xc;
    pub const RTM_DELADDR: u8 = 0xd;
    pub const RTM_IFINFO: u8 = 0xe;
    pub const RTM_IFANNOUNCE: u8 = 0x11;
    pub const RTF_UP: i32 = 0x1;
    pub const RTF_GATEWAY: i32 = 0x2;
    pub const RTF_IFSCOPE: i32 = 0x100_0000;
    pub const RTA_DST: i32 = 0x1;
    pub const RTA_GATEWAY: i32 = 0x2;
    pub const RTA_NETMASK: i32 = 0x4;
    pub const RTAX_MAX: usize = 8;
    pub const AF_INET: u8 = 2;
    pub const AF_INET6: u8 = 30;
    pub const RTF_HOST: i32 = 0x4;
    pub const RTF_REJECT: i32 = 0x8;
    pub const RTF_BLACKHOLE: i32 = 0x1000;
    pub const RTF_MULTICAST: i32 = 0x0080_0000;
}

#[cfg(target_os = "macos")]
const _: () = {
    assert!(std::mem::size_of::<libc::rt_msghdr>() == rt::HDR_LEN);
    assert!(std::mem::offset_of!(libc::rt_msghdr, rtm_index) == rt::OFF_INDEX);
    assert!(std::mem::offset_of!(libc::rt_msghdr, rtm_flags) == rt::OFF_FLAGS);
    assert!(std::mem::offset_of!(libc::rt_msghdr, rtm_addrs) == rt::OFF_ADDRS);
    assert!(libc::RTM_VERSION == rt::RTM_VERSION as libc::c_int);
    assert!(libc::RTM_ADD == rt::RTM_ADD as libc::c_int);
    assert!(libc::RTM_DELETE == rt::RTM_DELETE as libc::c_int);
    assert!(libc::RTM_CHANGE == rt::RTM_CHANGE as libc::c_int);
    assert!(libc::RTM_REDIRECT == rt::RTM_REDIRECT as libc::c_int);
    assert!(libc::RTM_NEWADDR == rt::RTM_NEWADDR as libc::c_int);
    assert!(libc::RTM_DELADDR == rt::RTM_DELADDR as libc::c_int);
    assert!(libc::RTM_IFINFO == rt::RTM_IFINFO as libc::c_int);
    assert!(libc::RTF_IFSCOPE == rt::RTF_IFSCOPE);
    assert!(libc::RTF_HOST == rt::RTF_HOST);
    assert!(libc::RTF_REJECT == rt::RTF_REJECT);
    assert!(libc::RTF_BLACKHOLE == rt::RTF_BLACKHOLE);
    assert!(libc::RTF_MULTICAST == rt::RTF_MULTICAST);
    assert!(libc::RTAX_MAX as usize == rt::RTAX_MAX);
    assert!(libc::AF_INET == rt::AF_INET as libc::c_int);
    assert!(libc::AF_INET6 == rt::AF_INET6 as libc::c_int);
};

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn sysctl_route_query(mut mib: [libc::c_int; 6], label: &str) -> io::Result<Vec<u8>> {
    for _ in 0..3 {
        let mut len: libc::size_t = 0;
        // SAFETY: 只问长度（oldp 为空），mib 是有效的 6 个 int
        let r =
            unsafe { libc::sysctl(mib.as_mut_ptr(), mib.len() as libc::c_uint, std::ptr::null_mut(), &mut len, std::ptr::null_mut(), 0) };
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = vec![0u8; len + len / 2 + 1024];
        let mut got: libc::size_t = buf.len();
        // SAFETY: buf 有 got 字节可写，内核最多写这么多、把实际长度写回 got
        let r = unsafe {
            libc::sysctl(mib.as_mut_ptr(), mib.len() as libc::c_uint, buf.as_mut_ptr().cast(), &mut got, std::ptr::null_mut(), 0)
        };
        if r != 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ENOMEM) {
                continue;
            }
            return Err(e);
        }
        buf.truncate(got.min(buf.len()));
        return Ok(buf);
    }
    Err(io::Error::other(format!("sysctl {label}: table kept growing")))
}

#[cfg(target_os = "macos")]
pub(super) fn default_routes_v4() -> io::Result<Vec<(Ipv4Addr, String)>> {
    let mib = [libc::CTL_NET, libc::PF_ROUTE, 0, libc::AF_INET, libc::NET_RT_FLAGS, libc::RTF_GATEWAY];
    let buf = sysctl_route_query(mib, "route dump")?;
    Ok(parse_rt_dump(&buf).into_iter().map(|(gw, index)| (gw, if_name(index))).collect())
}

#[cfg(target_os = "macos")]
pub(super) fn default_iface(ipv6: bool) -> Option<String> {
    let af = if ipv6 { libc::AF_INET6 } else { libc::AF_INET };
    let buf = sysctl_rt_dump(af).ok()?;
    let idx = parse_rt_lookup(&buf, ipv6, None)?;
    let name = if_name(idx);
    (!name.is_empty()).then_some(name)
}

#[cfg(target_os = "macos")]
pub(super) fn route_iface_scoped(dst: IpAddr, scope_if: Option<&str>) -> Option<String> {
    let dst = dst.to_canonical();
    let ipv6 = dst.is_ipv6();
    let af = if ipv6 { libc::AF_INET6 } else { libc::AF_INET };
    let scope_idx = match scope_if {
        Some(name) => Some(if_index(name)?),
        None => None,
    };
    let buf = sysctl_rt_dump(af).ok()?;
    let idx = parse_rt_lookup_scoped(&buf, ipv6, Some(dst), scope_idx)?;
    let name = if_name(idx);
    (!name.is_empty()).then_some(name)
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn if_index(name: &str) -> Option<u32> {
    let c = std::ffi::CString::new(name).ok()?;
    // SAFETY: c 是合法的 NUL 结尾 C 字符串
    let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
    (idx != 0).then_some(idx)
}

/// 网卡号 → 名字（拿不到是空串）。
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn if_name(index: u32) -> String {
    let mut b = [0 as libc::c_char; libc::IFNAMSIZ];
    // SAFETY: b 有 IFNAMSIZ 字节，if_indextoname 最多写这么多（含结尾的 NUL）
    let p = unsafe { libc::if_indextoname(index, b.as_mut_ptr()) };
    if p.is_null() {
        return String::new();
    }
    // SAFETY: 成功时 b 里是 NUL 结尾的字符串
    unsafe { std::ffi::CStr::from_ptr(b.as_ptr()) }.to_string_lossy().into_owned()
}

#[cfg(target_os = "macos")]
fn sysctl_rt_dump(af: libc::c_int) -> io::Result<Vec<u8>> {
    sysctl_route_query([libc::CTL_NET, libc::PF_ROUTE, 0, af, libc::NET_RT_DUMP, 0], "NET_RT_DUMP")
}

/// 解析 `sysctl(NET_RT_FLAGS)` 的路由表：只要目的是 `0.0.0.0`、掩码是 0（或者没有）、网关是 IPv4 地址的；
/// 返回（网关，网卡号），不带 `RTF_IFSCOPE` 的排前面。
pub fn parse_rt_dump(buf: &[u8]) -> Vec<(Ipv4Addr, u32)> {
    let rd16 = |b: &[u8], o: usize| u16::from_ne_bytes([b[o], b[o + 1]]);
    let rd32 = |b: &[u8], o: usize| i32::from_ne_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
    let mut primary = Vec::new();
    let mut scoped = Vec::new();
    let mut off = 0;
    while off + rt::HDR_LEN <= buf.len() {
        let len = rd16(buf, off) as usize;
        if len < rt::HDR_LEN || off + len > buf.len() {
            break;
        }
        let m = &buf[off..off + len];
        off += len;
        if m[2] != rt::RTM_VERSION {
            continue;
        }
        let (index, flags, addrs) = (rd16(m, rt::OFF_INDEX) as u32, rd32(m, rt::OFF_FLAGS), rd32(m, rt::OFF_ADDRS));
        if flags & (rt::RTF_UP | rt::RTF_GATEWAY) != rt::RTF_UP | rt::RTF_GATEWAY {
            continue;
        }
        let mut sa: [Option<&[u8]>; rt::RTAX_MAX] = [None; rt::RTAX_MAX];
        let mut p = rt::HDR_LEN;
        let mut bad = false;
        for (i, slot) in sa.iter_mut().enumerate() {
            if addrs & (1 << i) == 0 {
                continue;
            }
            let Some(&l) = m.get(p) else {
                bad = true;
                break;
            };
            let l = l as usize;
            if p + l > m.len() {
                bad = true;
                break;
            }
            *slot = Some(&m[p..p + l]);
            p += if l == 0 { 4 } else { (l + 3) & !3 };
        }
        if bad {
            continue;
        }
        let v4 = |s: &[u8]| (s.len() >= 8 && s[1] == rt::AF_INET).then(|| Ipv4Addr::new(s[4], s[5], s[6], s[7]));
        let dst_any = addrs & rt::RTA_DST != 0 && sa[0].and_then(v4) == Some(Ipv4Addr::UNSPECIFIED);
        // 掩码常常被截短（`sa_len` 只到最后一个非 0 字节）：sin_addr 那 4 个字节里有的都要是 0
        let mask_zero = addrs & rt::RTA_NETMASK == 0 || sa[2].is_none_or(|s| s.iter().skip(4).take(4).all(|b| *b == 0));
        let gw = if addrs & rt::RTA_GATEWAY != 0 { sa[1].and_then(v4) } else { None };
        if let (true, true, Some(gw)) = (dst_any, mask_zero, gw)
            && !gw.is_unspecified()
        {
            if flags & rt::RTF_IFSCOPE != 0 {
                scoped.push((gw, index));
            } else {
                primary.push((gw, index));
            }
        }
    }
    primary.extend(scoped);
    primary
}

/// 解析 macOS `sysctl(NET_RT_DUMP)`（全局路由表，跳过 `RTF_IFSCOPE`）。
pub fn parse_rt_lookup(buf: &[u8], ipv6: bool, dst: Option<IpAddr>) -> Option<u32> {
    parse_rt_lookup_scoped(buf, ipv6, dst, None)
}

/// 解析 macOS `sysctl(NET_RT_DUMP)`（支持区分全局路由与 `RTF_IFSCOPE` 接口限定路由，`docs/specs/link-protocol.md` §7 第 4 条）：
/// - `scope_index == None`：查未绑网卡的全局路由表，跳过带 `RTF_IFSCOPE` 的接口限定路由；
/// - `scope_index == Some(want_idx)`：查绑到 `want_idx` 时的有效路由（同时纳入该接口的 `RTF_IFSCOPE` 路由和指向该接口的全局路由，
///   同等前缀长度时优先 `RTF_IFSCOPE` 路由；绝不返回别的接口的路由）。
pub fn parse_rt_lookup_scoped(buf: &[u8], ipv6: bool, dst: Option<IpAddr>, scope_index: Option<u32>) -> Option<u32> {
    let rd16 = |b: &[u8], o: usize| u16::from_ne_bytes([b[o], b[o + 1]]);
    let rd32 = |b: &[u8], o: usize| i32::from_ne_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
    // (net, plen, index, is_ifscope)
    let mut entries: Vec<(u128, u8, u32, bool)> = Vec::new();
    let mut off = 0;
    while off + rt::HDR_LEN <= buf.len() {
        let len = rd16(buf, off) as usize;
        if len < rt::HDR_LEN || off + len > buf.len() {
            break;
        }
        let m = &buf[off..off + len];
        off += len;
        if m[2] != rt::RTM_VERSION {
            continue;
        }
        let (index, flags, addrs) = (rd16(m, rt::OFF_INDEX) as u32, rd32(m, rt::OFF_FLAGS), rd32(m, rt::OFF_ADDRS));
        let is_ifscope = flags & rt::RTF_IFSCOPE != 0;
        if index == 0
            || flags & rt::RTF_UP == 0
            || flags & (rt::RTF_REJECT | rt::RTF_BLACKHOLE | rt::RTF_MULTICAST) != 0
            || addrs & rt::RTA_DST == 0
        {
            continue;
        }
        match scope_index {
            // 全局路由表查询：跳过 RTF_IFSCOPE
            None if is_ifscope => continue,
            // 接口限定查询：只看该接口（包含它的 RTF_IFSCOPE 路由和全局指向它的路由）
            Some(want) if index != want => continue,
            _ => {}
        }
        let mut sa: [Option<&[u8]>; rt::RTAX_MAX] = [None; rt::RTAX_MAX];
        let mut p = rt::HDR_LEN;
        let mut bad = false;
        for (i, slot) in sa.iter_mut().enumerate() {
            if addrs & (1 << i) == 0 {
                continue;
            }
            let Some(&l) = m.get(p) else {
                bad = true;
                break;
            };
            let l = l as usize;
            if p + l > m.len() {
                bad = true;
                break;
            }
            *slot = Some(&m[p..p + l]);
            p += if l == 0 { 4 } else { (l + 3) & !3 };
        }
        if bad {
            continue;
        }
        let Some(dst_sa) = sa[0] else { continue };
        if !ipv6 {
            if dst_sa.len() < 8 || dst_sa[1] != rt::AF_INET {
                continue;
            }
            let d = u32::from_be_bytes([dst_sa[4], dst_sa[5], dst_sa[6], dst_sa[7]]);
            let plen = if flags & rt::RTF_HOST != 0 {
                32
            } else if addrs & rt::RTA_NETMASK == 0 {
                0
            } else if let Some(ms) = sa[2] {
                let mut mb = [0u8; 4];
                for (i, &b) in ms.iter().skip(4).take(4).enumerate() {
                    mb[i] = b;
                }
                u32::from_be_bytes(mb).leading_ones() as u8
            } else {
                0
            };
            let mask = if plen == 0 { 0 } else { u32::MAX << (32 - plen) };
            entries.push(((d & mask) as u128, plen, index, is_ifscope));
        } else {
            if dst_sa.len() < 24 || dst_sa[1] != rt::AF_INET6 {
                continue;
            }
            let mut b = [0u8; 16];
            b.copy_from_slice(&dst_sa[8..24]);
            if (b[0] == 0xfe && b[1] & 0xc0 == 0x80) || (b[0] == 0xff && b[1] & 0x0f <= 0x02) {
                b[2] = 0;
                b[3] = 0;
            }
            let d = u128::from_be_bytes(b);
            let plen = if flags & rt::RTF_HOST != 0 {
                128
            } else if addrs & rt::RTA_NETMASK == 0 {
                0
            } else if let Some(ms) = sa[2] {
                let mut mb = [0u8; 16];
                for (i, &x) in ms.iter().skip(8).take(16).enumerate() {
                    mb[i] = x;
                }
                u128::from_be_bytes(mb).leading_ones() as u8
            } else {
                0
            };
            let mask = if plen == 0 { 0 } else { u128::MAX << (128 - plen as u32) };
            entries.push((d & mask, plen, index, is_ifscope));
        }
    }
    match dst {
        None => {
            let high_bit = if ipv6 { 1u128 << 127 } else { 0x8000_0000u128 };
            let low = entries.iter().find(|(n, p, _, _)| *p == 1 && *n == 0);
            let high = entries.iter().find(|(n, p, _, _)| *p == 1 && *n == high_bit);
            if let (Some(a), Some(b)) = (low, high)
                && a.2 == b.2
            {
                return Some(a.2);
            }
            // 同为默认路由时，若处于接口限定查询优先返回 RTF_IFSCOPE 记录
            entries.into_iter().filter(|(_, p, _, _)| *p == 0).max_by_key(|(_, _, _, scoped)| *scoped).map(|x| x.2)
        }
        Some(IpAddr::V4(v4)) if !ipv6 => {
            let d = u32::from(v4) as u128;
            let mut best: Option<(u8, bool, u32)> = None;
            for (net, plen, idx, scoped) in entries {
                let mask = if plen == 0 { 0 } else { (u32::MAX << (32 - plen)) as u128 };
                if (d & mask) == net && best.is_none_or(|(bp, bs, _)| (plen, scoped) > (bp, bs)) {
                    best = Some((plen, scoped, idx));
                }
            }
            best.map(|(_, _, idx)| idx)
        }
        Some(IpAddr::V6(v6)) if ipv6 => {
            let d = u128::from(v6);
            let mut best: Option<(u8, bool, u32)> = None;
            for (net, plen, idx, scoped) in entries {
                let mask = if plen == 0 { 0 } else { u128::MAX << (128 - plen as u32) };
                if (d & mask) == net && best.is_none_or(|(bp, bs, _)| (plen, scoped) > (bp, bs)) {
                    best = Some((plen, scoped, idx));
                }
            }
            best.map(|(_, _, idx)| idx)
        }
        _ => None,
    }
}

// ───────────── macOS `PF_ROUTE` 变更监听（`docs/specs/link-protocol.md` §7 第 1 条） ─────────────

/// 解析一段 macOS `PF_ROUTE` 消息缓冲（`rt_msghdr` / `if_msghdr` / `ifa_msghdr` 头部前 4 字节一致：
/// `u16 msglen`, `u8 version`, `u8 type`），汇总链路、地址、路由变更标志。
pub fn parse_pf_route_msg(buf: &[u8]) -> RouteEvent {
    let mut ev = RouteEvent::default();
    let mut off = 0;
    while off + 4 <= buf.len() {
        let len = u16::from_ne_bytes([buf[off], buf[off + 1]]) as usize;
        if len < 4 || off + len > buf.len() {
            break;
        }
        let ver = buf[off + 2];
        let kind = buf[off + 3];
        off += len;
        if ver != rt::RTM_VERSION {
            continue;
        }
        match kind {
            rt::RTM_ADD | rt::RTM_DELETE | rt::RTM_CHANGE | rt::RTM_REDIRECT => ev.route = true,
            rt::RTM_NEWADDR | rt::RTM_DELADDR => ev.addr = true,
            rt::RTM_IFINFO | rt::RTM_IFANNOUNCE => ev.link = true,
            _ => {}
        }
    }
    ev
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
#[allow(unsafe_code)]
pub(super) fn open_route_socket() -> io::Result<OwnedFd> {
    // SAFETY: 标准 PF_ROUTE 原始套接字创建，无指针解引用
    let fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_UNSPEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd 刚创建且有效，交给 OwnedFd 保证错误路径自动 close
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: owned 持有有效 fd；设置 FD_CLOEXEC 与 O_NONBLOCK
    unsafe {
        libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        let flags = libc::fcntl(fd, libc::F_GETFL, 0);
        if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(owned)
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
#[allow(unsafe_code)]
pub(super) fn drain_route_socket(fd: BorrowedFd<'_>) -> io::Result<super::DrainResult> {
    let mut res = super::DrainResult::default();
    let mut buf = [0u8; 4096];
    for _ in 0..64 {
        // SAFETY: fd 为调用方持有的 BorrowedFd，保证在此次系统调用期间有效；buf 可写 4096 字节，非阻塞读取
        let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if n > 0 {
            res.ev.merge(parse_pf_route_msg(&buf[..n as usize]));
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

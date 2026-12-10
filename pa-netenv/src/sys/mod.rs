//! 平台相关的底层能力：含睡眠的单调钟（`boot_ms`）、本机网卡地址列表（`interfaces`）、
//! 系统路由表与接口作用域路由查询（`default_routes_v4` / `default_iface` / `route_iface` /
//! `route_iface_scoped`），以及 OS 级路由/网卡变更监听套接字（Linux `NETLINK_ROUTE` / macOS `PF_ROUTE`）。
//!
//! 本模块**只依赖 `std` 和 `libc`**，不引用 `tokio` 或加密/传输层依赖；macOS 与 Linux 的纯二进制/文本解析器
//! 在全平台编译并公开导出，保证跨平台回归测试覆盖。

mod linux;
mod macos;

use std::io;
use std::net::{IpAddr, Ipv4Addr};
#[cfg(unix)]
use std::os::fd::{BorrowedFd, OwnedFd};

pub use linux::{
    linux_flags, parse_if_inet6, parse_netlink_route_msg, parse_proc_route, proc_v4_default_iface, proc_v4_route_iface, proc_v4_routes,
    proc_v6_default_iface, proc_v6_route_iface, proc_v6_routes,
};
pub use macos::{parse_pf_route_msg, parse_rt_dump, parse_rt_lookup, parse_rt_lookup_scoped};

/// 一次 OS 路由/网卡通知事件里包含的变化类别。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RouteEvent {
    pub link: bool,
    pub addr: bool,
    pub route: bool,
}

impl RouteEvent {
    pub fn any(self) -> bool {
        self.link || self.addr || self.route
    }

    pub fn merge(&mut self, other: RouteEvent) {
        self.link |= other.link;
        self.addr |= other.addr;
        self.route |= other.route;
    }
}

/// 单次非阻塞排空 OS 路由/网卡监听套接字的返回状态。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DrainResult {
    pub ev: RouteEvent,
    /// 读到了 `WouldBlock`（内核缓冲区已彻底排空，边缘触发下可安全 `clear_ready`）。
    pub would_block: bool,
    /// 读到了 `0`（EOF，套接字失效，调用方应停用监听套接字并退回轮询）。
    pub eof: bool,
}

/// 含睡眠的单调钟，毫秒，起点任意（只能拿来相减）：Linux `CLOCK_BOOTTIME`，macOS `CLOCK_MONOTONIC`
/// （macOS 的 `CLOCK_MONOTONIC` 基于 `mach_continuous_time`，含睡眠；tokio / std 的 `Instant` 在 macOS 上是
/// `CLOCK_UPTIME_RAW`，不含）。平台没有这样的钟、或者调用失败，返回 `None`（调用方退回比墙钟）。
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn boot_ms() -> Option<u64> {
    clock_ms(libc::CLOCK_BOOTTIME)
}

/// 同上（macOS：`CLOCK_MONOTONIC`）。
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub fn boot_ms() -> Option<u64> {
    clock_ms(libc::CLOCK_MONOTONIC)
}

/// 同上（别的平台：没有）。
#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios")))]
pub fn boot_ms() -> Option<u64> {
    None
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios"))]
#[allow(unsafe_code)]
fn clock_ms(id: libc::clockid_t) -> Option<u64> {
    // SAFETY: timespec 是纯数据，全 0 合法；有的目标上它带私有的填充字段，不能用结构体字面量建
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    // SAFETY: ts 是有效的、可写的 timespec
    if unsafe { libc::clock_gettime(id, &mut ts) } != 0 {
        return None;
    }
    Some((ts.tv_sec as u64).saturating_mul(1000).saturating_add(ts.tv_nsec as u64 / 1_000_000))
}

/// 一个网卡地址（`IfAddr`）：只给原始数据，候选怎么选、怎么过滤由调用方定。
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IfAddr {
    /// 网卡名（`en0`、`eth0`、`utun3`……），候选规则按它排除 VPN、容器网桥。
    pub ifname: String,
    /// 网卡序号（`if_nametoindex`；拿不到是 0）。
    pub index: u32,
    pub ip: IpAddr,
    /// 前缀长度（按子网掩码数出来的；拿不到是 0）。
    pub prefix_len: u8,
    /// 网卡的 `IFF_UP`、`IFF_RUNNING`、`IFF_LOOPBACK`、`IFF_POINTOPOINT`（隧道多半是点对点）。
    pub up: bool,
    pub running: bool,
    pub loopback: bool,
    pub point_to_point: bool,
    /// IPv6 地址的标志。IPv4 一律 `None`；IPv6 在拿不到标志的平台、或者这次没查到（如没挂 `/proc` 的容器）时也是 `None`
    /// （「不知道」，不等于确认过的稳定地址：候选的选法直接看 `v6` 本身，包括 `tentative` / `duplicated`）。
    pub v6: Option<V6Flags>,
}

impl IfAddr {
    /// 是确认过的 IPv6 临时地址（隐私扩展，RFC 8981）。注意：标志拿不到（`v6` 为 `None`）时也返回 `false`；
    /// 要区分「确认不是临时」和「拿不到标志」，请直接看 [`IfAddr::v6`]。
    pub fn temporary(&self) -> bool {
        self.v6.is_some_and(|f| f.temporary)
    }
    /// 是确认已经弃用的 IPv6 地址（首选生存期过了）。注意：标志拿不到（`v6` 为 `None`）时也返回 `false`；
    /// 要同时排除 `tentative` / `duplicated` 或区分 `None`，请直接看 [`IfAddr::v6`]。
    pub fn deprecated(&self) -> bool {
        self.v6.is_some_and(|f| f.deprecated)
    }
}

/// IPv6 地址的标志（Linux `IFA_F_*`，macOS `IN6_IFF_*`）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct V6Flags {
    /// 临时地址（Linux `IFA_F_TEMPORARY`，macOS `IN6_IFF_TEMPORARY`）。
    pub temporary: bool,
    /// 已弃用（Linux `IFA_F_DEPRECATED`，macOS `IN6_IFF_DEPRECATED`）。
    pub deprecated: bool,
    /// 重复地址检测还没做完，还不能用（Linux `IFA_F_TENTATIVE`，macOS `IN6_IFF_TENTATIVE`）。
    pub tentative: bool,
    /// 重复地址检测失败（Linux `IFA_F_DADFAILED`，macOS `IN6_IFF_DUPLICATED`）。
    pub duplicated: bool,
}

/// 列本机所有网卡地址（含回环、链路本地；只要 IPv4 / IPv6 的）。
#[cfg(unix)]
#[allow(unsafe_code)]
pub fn interfaces() -> io::Result<Vec<IfAddr>> {
    use std::ffi::CStr;

    struct List(*mut libc::ifaddrs);
    impl Drop for List {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: 指针来自 getifaddrs，只释放一次
                unsafe { libc::freeifaddrs(self.0) }
            }
        }
    }

    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: head 是有效的输出参数
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let list = List(head);
    let mut v6 = V6Lookup::new();
    let mut out = Vec::new();
    let mut p = list.0;
    while !p.is_null() {
        // SAFETY: getifaddrs 给的链表，在 freeifaddrs 之前一直有效
        let ifa = unsafe { &*p };
        p = ifa.ifa_next;
        if ifa.ifa_addr.is_null() || ifa.ifa_name.is_null() {
            continue;
        }
        // SAFETY: ifa_addr 非空，指向内核填的 sockaddr
        let Some(raw) = (unsafe { read_sockaddr(ifa.ifa_addr) }) else { continue };
        // SAFETY: ifa_name 是 NUL 结尾的字符串
        let cname = unsafe { CStr::from_ptr(ifa.ifa_name) };
        let ifname = cname.to_string_lossy().into_owned();
        let prefix_len = if ifa.ifa_netmask.is_null() {
            0
        } else {
            // SAFETY: ifa_netmask 非空
            unsafe { mask_prefix_inner(ifa.ifa_netmask, raw.ip().is_ipv6()) }
        };
        // SAFETY: cname 是 NUL 结尾的字符串
        let index = unsafe { libc::if_nametoindex(cname.as_ptr()) };
        let flags = ifa.ifa_flags as u64;
        let v6 = match &raw {
            Raw::V6(sa) => v6.flags(cname, sa),
            Raw::V4(_) => None,
        };
        out.push(IfAddr {
            ifname,
            index,
            ip: raw.ip(),
            prefix_len,
            up: flags & libc::IFF_UP as u64 != 0,
            running: flags & libc::IFF_RUNNING as u64 != 0,
            loopback: flags & libc::IFF_LOOPBACK as u64 != 0,
            point_to_point: flags & libc::IFF_POINTOPOINT as u64 != 0,
            v6,
        });
    }
    Ok(out)
}

/// 不是 unix 的平台：没有实现。
#[cfg(not(unix))]
pub fn interfaces() -> io::Result<Vec<IfAddr>> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "interfaces: unsupported platform"))
}

#[cfg(unix)]
enum Raw {
    V4(std::net::Ipv4Addr),
    V6(libc::sockaddr_in6),
}

#[cfg(unix)]
impl Raw {
    fn ip(&self) -> IpAddr {
        match self {
            Raw::V4(a) => IpAddr::V4(*a),
            Raw::V6(sa) => {
                let mut b = sa.sin6_addr.s6_addr;
                // KAME（BSD 系）把链路本地 / 组播地址的接口号嵌在第 2–3 字节里，按地址比较之前清掉
                if (b[0] == 0xfe && b[1] & 0xc0 == 0x80) || (b[0] == 0xff && b[1] & 0x0f <= 0x02) {
                    b[2] = 0;
                    b[3] = 0;
                }
                IpAddr::V6(std::net::Ipv6Addr::from(b))
            }
        }
    }
}

/// 按族读一个 sockaddr。
///
/// # Safety
/// `sa` 指向一个由内核填好的 sockaddr，长度和它的族对得上（getifaddrs 的 `ifa_addr` 是这样）。
#[cfg(unix)]
#[allow(unsafe_code)]
unsafe fn read_sockaddr(sa: *const libc::sockaddr) -> Option<Raw> {
    // SAFETY: 调用方保证 sa 有效；按族读对应的结构（read_unaligned：不假定对齐）
    unsafe {
        match (*sa).sa_family as libc::c_int {
            libc::AF_INET => {
                let s: libc::sockaddr_in = std::ptr::read_unaligned(sa as *const libc::sockaddr_in);
                Some(Raw::V4(std::net::Ipv4Addr::from(u32::from_be(s.sin_addr.s_addr))))
            }
            libc::AF_INET6 => Some(Raw::V6(std::ptr::read_unaligned(sa as *const libc::sockaddr_in6))),
            _ => None,
        }
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
unsafe fn mask_prefix_inner(sa: *const libc::sockaddr, v6: bool) -> u8 {
    let mut buf = [0u8; std::mem::size_of::<libc::sockaddr_in6>()];
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
    // SAFETY: BSD 系的 sockaddr 第一个字节是 sa_len
    let len = unsafe { (*sa).sa_len } as usize;
    #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd")))]
    let len = if v6 { std::mem::size_of::<libc::sockaddr_in6>() } else { std::mem::size_of::<libc::sockaddr_in>() };
    let len = len.min(buf.len());
    // SAFETY: 内核至少分配了 len 字节（BSD 按 sa_len，Linux 按族的完整结构）
    unsafe { std::ptr::copy_nonoverlapping(sa as *const u8, buf.as_mut_ptr(), len) };
    let bytes: &[u8] = if v6 {
        let off = std::mem::offset_of!(libc::sockaddr_in6, sin6_addr);
        &buf[off..off + 16]
    } else {
        let off = std::mem::offset_of!(libc::sockaddr_in, sin_addr);
        &buf[off..off + 4]
    };
    bytes.iter().map(|b| b.count_ones()).sum::<u32>().min(128) as u8
}

/// 子网掩码的前缀长度（仅在测试或 `test-hooks` 下对外开放，避免在生产根命名空间暴露裸指针 `unsafe fn`）。
///
/// # Safety
/// `sa` 是 `getifaddrs` 给的 `ifa_netmask`（或按对应地址族布局构造的有效 `sockaddr` 指针）。
#[cfg(all(unix, any(test, feature = "test-hooks")))]
#[allow(unsafe_code)]
pub unsafe fn mask_prefix(sa: *const libc::sockaddr, v6: bool) -> u8 {
    // SAFETY: 由调用方保证 sa 与 v6 地址族布局匹配且可读。
    unsafe { mask_prefix_inner(sa, v6) }
}

/// 返回当前进程的有效用户 ID（`geteuid`），供上层（`pa-client`、守护进程等）核验本地套接字与状态目录归属，
/// 避免业务 crate 手写 `unsafe extern "C"`。
#[cfg(unix)]
#[allow(unsafe_code)]
pub fn current_euid() -> u32 {
    // SAFETY: POSIX `geteuid()` 无入参、无前置条件且永不失败。
    unsafe { libc::geteuid() }
}

/// 非 Unix 平台兜底返回 `0`。
#[cfg(not(unix))]
pub fn current_euid() -> u32 {
    0
}

#[cfg(any(target_os = "linux", target_os = "android"))]
use linux::V6Lookup;
#[cfg(any(target_os = "macos", target_os = "ios"))]
use macos::V6Lookup;

#[cfg(all(unix, not(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios"))))]
struct V6Lookup;

#[cfg(all(unix, not(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios"))))]
impl V6Lookup {
    fn new() -> Self {
        V6Lookup
    }
    fn flags(&mut self, _: &std::ffi::CStr, _: &libc::sockaddr_in6) -> Option<V6Flags> {
        None
    }
}

// ───────────── IPv4 默认路由、默认出口网卡与目的地址出口网卡 ─────────────

/// IPv4 的默认路由：（网关地址，出口网卡名），优先的排在前面（Linux 按 metric 从小到大；macOS 不带 `RTF_IFSCOPE` 的那条
/// 在前，各网卡的限定默认路由在后）。只要有网关地址的（`RTF_GATEWAY`）；网卡名拿不到是空串。
pub fn default_routes_v4() -> io::Result<Vec<(Ipv4Addr, String)>> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        linux::default_routes_v4()
    }
    #[cfg(target_os = "macos")]
    {
        macos::default_routes_v4()
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    {
        Err(io::Error::new(io::ErrorKind::Unsupported, "default_routes_v4: unsupported platform"))
    }
}

/// 当前全局默认路由走的网卡名（`ipv6 = false` 查 IPv4，`true` 查 IPv6；含不带网关的点对点隧道默认路由及 `0/1 + 128/1`）。
pub fn default_iface(ipv6: bool) -> Option<String> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        linux::default_iface(ipv6)
    }
    #[cfg(target_os = "macos")]
    {
        macos::default_iface(ipv6)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    {
        let _ = ipv6;
        None
    }
}

/// 发往目的地址 `dst`（不绑网卡时按全局路由表最长前缀匹配）走的出口网卡名。
pub fn route_iface(dst: IpAddr) -> Option<String> {
    route_iface_scoped(dst, None)
}

/// 发往目的地址 `dst` 的出口网卡名；当 `scope_if` 为 `Some(ifname)` 时，在 macOS 上同时查该接口的 `RTF_IFSCOPE` 限定路由。
pub fn route_iface_scoped(dst: IpAddr, scope_if: Option<&str>) -> Option<String> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let _ = scope_if;
        linux::route_iface(dst)
    }
    #[cfg(target_os = "macos")]
    {
        macos::route_iface_scoped(dst, scope_if)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    {
        let _ = (dst, scope_if);
        None
    }
}

// ───────────── OS 路由/网卡变化监听套接字（`docs/specs/link-protocol.md` §7 第 1 条） ─────────────

/// 打开一个非阻塞的 OS 路由/网卡变化监听套接字（Linux `NETLINK_ROUTE` / macOS `PF_ROUTE`）。
#[cfg(unix)]
pub fn open_route_socket() -> io::Result<OwnedFd> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        linux::open_route_socket()
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        macos::open_route_socket()
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios")))]
    {
        Err(io::Error::new(io::ErrorKind::Unsupported, "route watch socket: unsupported platform"))
    }
}

/// 从路由监听套接字里以非阻塞方式排空待读内核消息，汇总事件类别以及排空/EOF 状态。
#[cfg(unix)]
pub fn drain_route_socket(fd: BorrowedFd<'_>) -> io::Result<DrainResult> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        linux::drain_route_socket(fd)
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        macos::drain_route_socket(fd)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios")))]
    {
        let _ = fd;
        Err(io::Error::new(io::ErrorKind::Unsupported, "route watch socket: unsupported platform"))
    }
}

//! 直连升级的地址规则：候选过滤（自己的候选、对方的候选、prflx、发送路径的目的地址都过它），和 host 候选的选法。
//!
//! 比较之前一律先还原 IPv4-mapped（[`canonical`]）。

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::sys::{IfAddr, interfaces};

/// 还原 IPv4-mapped（比较之前先还原）。
pub fn canonical(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(a.ip().to_canonical(), a.port())
}

/// 往外发时双栈套接字要的形式：本端是 IPv6 套接字、目的是 IPv4，就转成 IPv4-mapped。
pub fn outgoing(to: SocketAddr, local_is_v6: bool) -> SocketAddr {
    match to {
        SocketAddr::V4(v4) if local_is_v6 => SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port()),
        _ => to,
    }
}

/// 运营商级 NAT（CGNAT / Tailscale）地址段 `100.64.0.0/10`（RFC 6598）。
pub fn is_cgnat_v4(a: Ipv4Addr) -> bool {
    let o = a.octets();
    o[0] == 100 && (o[1] & 0xC0) == 64
}

/// RFC 2544 基准测试网段 `198.18.0.0/15`（Clash、Surge 这类代理的 TUN 模式常用的 Fake-IP 池，`docs/specs/link-protocol.md` §7 第 4 条）。
pub fn is_fake_ip_v4(a: Ipv4Addr) -> bool {
    let o = a.octets();
    o[0] == 198 && (o[1] & 0xFE) == 18
}

/// 判断 `IpAddr`（自动还原 IPv4-mapped IPv6）是否落在 `198.18.0.0/15` Fake-IP 段。
pub fn is_fake_ip(ip: IpAddr) -> bool {
    matches!(ip.to_canonical(), IpAddr::V4(v4) if is_fake_ip_v4(v4))
}

fn v6_link_local(a: Ipv6Addr) -> bool {
    (a.segments()[0] & 0xFFC0) == 0xFE80
}

/// 判断 IP 是否属于本机/局域网/内网/私有段（含 IPv4-mapped IPv6、RFC 1918、CGNAT `100.64/10`、
/// Fake-IP `198.18/15`、ULA `fc00::/7`、链路本地、回环与未指定地址；供 `pa-gate` 等统一链路分类）。
pub fn is_local_or_private_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            v4.is_private() || is_cgnat_v4(v4) || is_fake_ip_v4(v4) || v4.is_link_local() || v4.is_loopback() || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            let s0 = v6.segments()[0];
            let is_ula = (s0 & 0xfe00) == 0xfc00;
            v6.is_loopback() || v6.is_unspecified() || is_ula || v6_link_local(v6)
        }
    }
}

/// 判断 `IpAddr` 是否为可用于自动选卡与常规套接字绑定的单播 IPv4 地址（等价于 `usable_v4_opts(ip, false)`）：
/// 严格拒绝非 IPv4、`0.0.0.0/8`、未指定、回环、链路本地 `169.254/16`、组播、广播 `255.255.255.255`、
/// CGNAT `100.64.0.0/10` 与 TUN Fake-IP `198.18.0.0/15`。
pub fn usable_v4(ip: IpAddr) -> bool {
    usable_v4_opts(ip, false)
}

/// 带可选保留隧道网段放行开关的可用单播 IPv4 校验：
/// - 始终拒绝非 IPv4、`0.0.0.0/8`、未指定、回环、链路本地、组播与广播；
/// - 仅当 `allow_cgn_or_fake_ip == true`（如显式 `--bind-if` 且命中 `corp_if_allowlist` 的企业隧道）时放行 `100.64/10` 与 `198.18/15`。
pub fn usable_v4_opts(ip: IpAddr, allow_cgn_or_fake_ip: bool) -> bool {
    let IpAddr::V4(v4) = ip.to_canonical() else {
        return false;
    };
    if v4.octets()[0] == 0 || v4.is_unspecified() || v4.is_loopback() || v4.is_link_local() || v4.is_multicast() || v4.is_broadcast() {
        return false;
    }
    if !allow_cgn_or_fake_ip && (is_cgnat_v4(v4) || is_fake_ip_v4(v4)) {
        return false;
    }
    true
}

/// IPv6 接口 ID 中间是不是 `ff:fe`（RFC 4291 附 A 的 Modified EUI-64，由 48 位网卡 MAC 生成）。
pub fn is_eui64(a: Ipv6Addr) -> bool {
    let o = a.octets();
    o[11] == 0xff && o[12] == 0xfe
}

/// NAT64 知名前缀 `64:ff9b::/96`（RFC 6052）里嵌的 IPv4 地址。
fn nat64_embedded_v4(a: Ipv6Addr) -> Option<Ipv4Addr> {
    let s = a.segments();
    (s[..6] == [0x0064, 0xff9b, 0, 0, 0, 0]).then(|| Ipv4Addr::from(((s[6] as u32) << 16) | s[7] as u32))
}

/// 候选过滤里只看 IP 的那几条：未指定、回环、组播、链路本地、`255.255.255.255`、
/// `0.0.0.0/8`、CGN 的 `100.64/10`、RFC 2544 / 代理假 IP 段 `198.18.0.0/15`、废弃的 IPv4-compatible `::/96`。
/// `ip` 要先还原过。
pub fn special(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            a.octets()[0] == 0
                || a.is_loopback()
                || a.is_multicast()
                || a.is_link_local()
                || a.is_broadcast()
                || is_cgnat_v4(a)
                || is_fake_ip_v4(a)
        }
        IpAddr::V6(a) => a.is_unspecified() || a.is_loopback() || a.is_multicast() || v6_link_local(a) || a.segments()[..6] == [0; 6],
    }
}

/// 候选过滤（两端都做）：按本机网卡地址建，网卡变了就重建。
#[derive(Clone, Debug, Default)]
pub struct Filter {
    /// 本机任何网卡上的地址（还原过的），不管报不报。
    local: HashSet<IpAddr>,
    /// 本机所在 IPv4 子网的广播地址。
    bcast: HashSet<Ipv4Addr>,
    /// 本机所在 IPv6 子网的 subnet-router anycast 地址（前缀加全 0 接口 ID，RFC 4291 §2.6.1）。
    v6_anycast: HashSet<Ipv6Addr>,
    /// 生产上的候选不含回环：测试构建可以放过回环（选法、过滤、分流都放过；「本机网卡上的地址」照样去掉回环以外的）。
    /// 生产构建里没有这个字段（`cfg(test)` 和 `test-hooks` 都没开时）；默认关。
    #[cfg(any(test, feature = "test-hooks"))]
    pub allow_loopback: bool,
}

impl Filter {
    /// 按 `NetEnv::addrs()` 的全部地址建（含回环、VPN、容器网桥）。
    pub fn new(addrs: &[IfAddr]) -> Filter {
        let mut f = Filter::default();
        for a in addrs {
            let ip = a.ip.to_canonical();
            f.local.insert(ip);
            match ip {
                // /31、/32 没有广播地址；前缀长度拿不到（0）的不算
                IpAddr::V4(v4) if (1..=30).contains(&a.prefix_len) => {
                    let host_bits = u32::MAX >> a.prefix_len;
                    f.bcast.insert(Ipv4Addr::from(u32::from(v4) | host_bits));
                }
                // /127（点对点，RFC 6164）、/128（单机）没有 subnet-router anycast；前缀 0、特殊地址和 NAT64 不算
                IpAddr::V6(v6) if (1..=126).contains(&a.prefix_len) && !special(IpAddr::V6(v6)) && nat64_embedded_v4(v6).is_none() => {
                    let mask = u128::MAX << (128 - a.prefix_len as u32);
                    f.v6_anycast.insert(Ipv6Addr::from(u128::from(v6) & mask));
                }
                _ => {}
            }
        }
        f
    }

    fn loopback_ok(&self, ip: IpAddr) -> bool {
        #[cfg(any(test, feature = "test-hooks"))]
        if self.allow_loopback {
            return ip.is_loopback();
        }
        let _ = ip;
        false
    }

    /// 对方报来的候选、prflx、发送路径的目的地址：全部规则。
    pub fn allows(&self, a: SocketAddr) -> bool {
        self.check(a, true)
    }

    /// 自己的候选：同一套规则，只是不查「本机网卡上的地址」（实现口径：自己的 host 候选就是本机网卡地址，
    /// 字面上过这一条就一个都不剩）。
    pub fn allows_own(&self, a: SocketAddr) -> bool {
        self.check(a, false)
    }

    fn check(&self, a: SocketAddr, local_rule: bool) -> bool {
        let ip = a.ip().to_canonical();
        if a.port() < 1024 {
            return false;
        }
        if self.loopback_ok(ip) {
            return true;
        }
        if special(ip) {
            return false;
        }
        if local_rule && self.local.contains(&ip) {
            return false;
        }
        match ip {
            IpAddr::V4(v4) => !self.bcast.contains(&v4),
            IpAddr::V6(v6) => {
                if self.v6_anycast.contains(&v6) {
                    return false;
                }
                if let Some(v4) = nat64_embedded_v4(v6) {
                    // 64:ff9b::/96 里嵌的 IPv4 若是非全局地址（RFC 6052 §3.1 禁止转私网等）或过不了 IPv4 过滤，整个去掉
                    if special(IpAddr::V4(v4))
                        || v4.is_private()
                        || (local_rule && self.local.contains(&IpAddr::V4(v4)))
                        || self.bcast.contains(&v4)
                    {
                        return false;
                    }
                }
                true
            }
        }
    }

    /// 回环来源的打洞包、STUN 在分流时丢不丢（生产构建丢；测试构建打开 `allow_loopback` 时不丢）。
    pub fn drop_loopback_source(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        ip.is_loopback() && !self.loopback_ok(ip)
    }

    /// 这个 IP 在不在本机网卡上（判断「本地 IP 不在了」这种网络变化时也用它）。
    pub fn is_local(&self, ip: IpAddr) -> bool {
        self.local.contains(&ip.to_canonical())
    }
}

/// host 候选的类（截断时的份额按类算）。按补位的顺序排：稳定的全局 IPv6 → IPv4 → ULA → `srflx` → 临时 IPv6。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    StableV6,
    V4,
    Ula,
    Srflx,
    TempV6,
}

impl Class {
    /// 候选截断时先按类别分的份额，加起来正好 16（候选上限）。`srflx` 3 个，按两个 STUN 服务器算：IPv4 各一个（按目的地换出口的网络里
    /// 两个不一样），再留一个余量。IPv6 一般没有 NAT，查到的多半就是网卡上的地址，和 host 候选一样、去重时去掉；
    /// 不一样的（发 STUN 用的是不报的临时地址、NPTv6）两个服务器看到的一般也是同一个，算一个。
    pub fn quota(self) -> usize {
        match self {
            Class::StableV6 => 4,
            Class::V4 => 6,
            Class::Ula => 2,
            Class::Srflx => 3,
            Class::TempV6 => 1,
        }
    }
}

/// 一个网卡地址按「报 / 不报」的规则能算哪一类（不看网卡名，不处理「一块网卡只报一个临时地址」）。
/// `None` = 不报。临时的全局 IPv6 返回 `TempV6`，由调用方决定报不报。
///
/// 直接查 [`IfAddr::v6`]（不用 `temporary()` / `deprecated()`）：弃用（`deprecated`）、DAD 未完（`tentative`）、
/// DAD 失败（`duplicated`）的一律不报；`v6` 为 `None`（如没挂 `/proc` 的容器、或拿不到标志的平台）时分不出临时与稳定，
/// 为保连通退回按稳定类处理。
pub fn host_class(a: &IfAddr) -> Option<Class> {
    if let Some(f) = a.v6
        && (f.deprecated || f.tentative || f.duplicated)
    {
        return None;
    }
    let temp_v6 = match a.v6 {
        Some(f) => f.temporary,
        None => false,
    };
    match a.ip {
        IpAddr::V4(v4) => (!special(IpAddr::V4(v4))).then_some(Class::V4),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            // IPv4-mapped（::ffff:0:0/96）、IPv4-compatible（::/96，除了 :: 和 ::1，它们下面也不报）
            if v6.to_ipv4_mapped().is_some() || s[..6] == [0; 6] {
                return None;
            }
            if special(IpAddr::V6(v6)) {
                return None;
            }
            if (s[0] & 0xFE00) == 0xFC00 {
                // ULA：临时的不报（只有稳定的全局 IPv6 缺席时才拿临时的全局 IPv6 顶上）
                return (!temp_v6).then_some(Class::Ula);
            }
            // 全局单播 2000::/3，不含 Teredo 2001::/32
            if (s[0] & 0xE000) != 0x2000 || (s[0] == 0x2001 && s[1] == 0) {
                return None;
            }
            Some(if temp_v6 { Class::TempV6 } else { Class::StableV6 })
        }
    }
}

/// 默认排除的网卡（可配置）：按名字前缀（注意 `br-` 不匹配 macOS 的 `bridge0`）。
pub const EXCLUDED_IFACES: [&str; 14] =
    ["utun", "ppp", "ipsec", "tun", "tap", "wg", "tailscale", "zt", "docker", "br-", "veth", "virbr", "vmnet", "cni"];

/// 隧道类网卡名前缀（用于 VPN 网卡开关检测与接口分类）。
pub const TUNNEL_IFACES: [&str; 8] = ["utun", "tun", "tap", "wg", "ppp", "ipsec", "tailscale", "zt"];

/// 网卡名是不是排除的（前缀匹配）。
pub fn excluded(ifname: &str, prefixes: &[String]) -> bool {
    prefixes.iter().any(|p| ifname.starts_with(p.as_str()))
}

/// 网卡名是不是隧道类接口（前缀匹配）。
pub fn is_tunnel_iface(ifname: &str) -> bool {
    TUNNEL_IFACES.iter().any(|p| ifname.starts_with(p))
}

/// 网卡名是否命中显式企业/隧道白名单（`docs/specs/link-protocol.md` §7 第 2 条）：
/// 仅接受精确接口名匹配（如 `utun4`、`utun6`），拒绝任何含 `*` 的通配符与模糊前缀匹配，
/// 避免误把个人代理或系统其他隧道接口放进候选或重绑目标。
pub fn allowlisted(ifname: &str, allowlist: &[String]) -> bool {
    allowlist.iter().any(|entry| {
        let e = entry.trim();
        !e.is_empty() && !e.contains('*') && ifname == e
    })
}

/// 结合排除前缀和白名单判断网卡是否被排除：命中 `allowlist` 时放行，否则按 `excluded_ifaces` 判定。
pub fn iface_excluded(ifname: &str, excluded_ifaces: &[String], allowlist: &[String]) -> bool {
    !allowlisted(ifname, allowlist) && excluded(ifname, excluded_ifaces)
}

/// 稳定 IPv6 / ULA 内部的偏好顺序：
/// 0 = 确认非临时且非 EUI-64（如 RFC 7217 `stable-privacy`、静态地址）→
/// 1 = 拿不到标志（`v6: None`）但非 EUI-64 →
/// 2 = 确认非临时的 EUI-64（`ff:fe`）→
/// 3 = 拿不到标志的 EUI-64。
fn v6_rank(a: &IfAddr) -> u8 {
    let IpAddr::V6(v6) = a.ip.to_canonical() else { return 0 };
    match (is_eui64(v6), a.v6.is_none()) {
        (false, false) => 0,
        (false, true) => 1,
        (true, false) => 2,
        (true, true) => 3,
    }
}

/// 按候选规则从网卡列表里选 host 地址（还原过的 IP 和类），不含额外白名单。
pub fn select_hosts(addrs: &[IfAddr], excluded_ifaces: &[String]) -> Vec<(IpAddr, Class)> {
    select_hosts_with_allowlist(addrs, excluded_ifaces, &[])
}

/// 按候选规则从网卡列表里选 host 地址（还原过的 IP 和类），命中 `allowlist` 的隧道接口（如绑定的 `utun*`）不再被
/// `excluded_ifaces` 清零（`docs/specs/link-protocol.md` §7 第 2 条）：
/// - 排除的网卡（未命中白名单）、不报的地址去掉；
/// - 稳定 IPv6（及 ULA）内部优先挑非 EUI-64 的稳定地址（如 RFC 7217），再挑拿不到标志（`v6: None`）的非 EUI-64，最后才是
///   带 `ff:fe` 的 EUI-64，同档保持网卡列表顺序；
/// - 临时的全局 IPv6 只在它那块网卡上没有稳定的全局 IPv6 时报，每块网卡只报第一个没被弃用的。
pub fn select_hosts_with_allowlist(addrs: &[IfAddr], excluded_ifaces: &[String], allowlist: &[String]) -> Vec<(IpAddr, Class)> {
    let ok: Vec<(&IfAddr, Class)> = addrs
        .iter()
        .filter(|a| !iface_excluded(&a.ifname, excluded_ifaces, allowlist))
        .filter_map(|a| host_class(a).map(|c| (a, c)))
        .collect();
    let mut picked: Vec<(&IfAddr, Class)> = Vec::new();
    let mut temp_taken: HashSet<&str> = HashSet::new();
    for (a, c) in &ok {
        if *c == Class::TempV6 {
            let has_stable = ok.iter().any(|(b, k)| *k == Class::StableV6 && b.ifname == a.ifname);
            if has_stable || !temp_taken.insert(a.ifname.as_str()) {
                continue;
            }
        }
        picked.push((a, *c));
    }
    for cls in [Class::StableV6, Class::Ula] {
        let idxs: Vec<usize> = picked.iter().enumerate().filter_map(|(i, (_, c))| (*c == cls).then_some(i)).collect();
        let mut items: Vec<(&IfAddr, Class)> = idxs.iter().map(|&i| picked[i]).collect();
        items.sort_by_key(|(a, _)| v6_rank(a));
        for (i, item) in idxs.into_iter().zip(items) {
            picked[i] = item;
        }
    }
    picked.into_iter().map(|(a, c)| (a.ip.to_canonical(), c)).collect()
}

/// 本机网卡分类：用于在 `--bind-if auto` 中排除隧道/网桥/虚拟网卡，并统一各处（比如 `linkprobe`）的选卡口径。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IfClass {
    /// 物理网卡（如 `en0`、`en1`、`eth0`、`wlan0`、`eno1` 等）。
    Physical,
    /// 网桥 / 容器网桥（如 `bridge0`、`bridge100`、`br-*`、`virbr*`、`docker*`、`cni*`、`podman*`）。
    Bridge,
    /// 虚拟 / 回环 / 系统内部接口（如 `lo0`、`awdl0`、`llw0`、`anpi0`、`veth*`、`vmnet*`、`gif0`、`stf0`）。
    Virtual,
    /// 隧道 / VPN 接口（如 `utun*`、`tun*`、`tap*`、`wg*`、`ppp*`、`ipsec*`、`tailscale*`、`zt*`，或 `IFF_POINTOPOINT`）。
    Tunnel,
}

impl IfClass {
    pub fn as_str(self) -> &'static str {
        match self {
            IfClass::Physical => "physical",
            IfClass::Bridge => "bridge",
            IfClass::Virtual => "virtual",
            IfClass::Tunnel => "tunnel",
        }
    }
}

impl fmt::Display for IfClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 按接口名与可选 [`IfAddr`] 标志把网卡分为 [`IfClass::Physical`] / [`IfClass::Bridge`] / [`IfClass::Virtual`] / [`IfClass::Tunnel`]。
pub fn classify_if(ifname: &str, addr: Option<&IfAddr>) -> IfClass {
    let lower = ifname.to_ascii_lowercase();
    if addr.is_some_and(|a| a.loopback) || lower == "lo" || (lower.starts_with("lo") && lower[2..].bytes().all(|b| b.is_ascii_digit())) {
        return IfClass::Virtual;
    }
    if is_tunnel_iface(&lower) || addr.is_some_and(|a| a.point_to_point) {
        return IfClass::Tunnel;
    }
    const BRIDGE_PREFIXES: &[&str] = &["bridge", "br-", "virbr", "docker", "cni", "podman"];
    if BRIDGE_PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return IfClass::Bridge;
    }
    const VIRTUAL_PREFIXES: &[&str] = &["awdl", "llw", "anpi", "ap", "veth", "vmnet", "vboxnet", "gif", "stf", "feth", "dummy", "pdp_ip"];
    if VIRTUAL_PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return IfClass::Virtual;
    }
    IfClass::Physical
}

/// 校验 `--corp-if-allowlist`：仅允许精确接口名（如 `utun4`、`utun6`），禁止任何含 `*` 的通配符或空白项，
/// 避免误把个人代理或系统其他隧道接口放行。
pub fn validate_corp_if_allowlist(allowlist: &[String]) -> Result<(), String> {
    for raw in allowlist {
        let e = raw.trim();
        if e.is_empty() {
            return Err("--corp-if-allowlist 不能包含空接口名；请写精确接口名（如 utun4）".into());
        }
        if e.contains('*') {
            return Err(format!("--corp-if-allowlist 不允许通配符 `{e}`（避免误放行个人代理/其他隧道）；请写精确接口名（如 utun4,utun6）"));
        }
    }
    Ok(())
}

/// `--bind-if` 的值解析（无白名单便捷入口，等价于 [`resolve_bind_if_with_allowlist`] 传入空白名单）。
///
/// - `None` / 空串 = 不绑；
/// - `auto` = 仅从 [`IfClass::Physical`] 网卡里挑唯一一块（永不自动选 `Tunnel` / `Bridge` / `Virtual`）；
/// - 显式指定隧道网卡（如 `utun4`）时，未在 `--corp-if-allowlist` 精确白名单中会被拒绝。
pub fn resolve_bind_if(spec: Option<&str>) -> Result<Option<String>, String> {
    resolve_bind_if_with_allowlist(spec, &[], None)
}

/// 带企业隧道精确白名单与可选网卡快照的 `--bind-if` 解析：
/// - 先校验 `allowlist` 不含 `*` 通配符或空项；
/// - `--bind-if auto` 永不自动选 `Tunnel` / `Bridge` / `Virtual`；
/// - 显式 `--bind-if <tunnel>`（如 `utun4`）仅在精确命中 `allowlist` 时放行，否则报错拒绝。
pub fn resolve_bind_if_with_allowlist(
    spec: Option<&str>,
    allowlist: &[String],
    addrs: Option<&[IfAddr]>,
) -> Result<Option<String>, String> {
    validate_corp_if_allowlist(allowlist)?;
    match spec.map(str::trim) {
        None | Some("") => Ok(None),
        Some("auto") => {
            let owned;
            let list = match addrs {
                Some(a) => a,
                None => {
                    owned = interfaces().map_err(|e| format!("--bind-if auto 读不了网卡列表：{e}"))?;
                    &owned
                }
            };
            pick_bind_if(list).map(Some)
        }
        Some(n) => {
            let hit = addrs.and_then(|list| list.iter().find(|a| a.ifname == n));
            if classify_if(n, hit) == IfClass::Tunnel && !allowlisted(n, allowlist) {
                return Err(format!(
                    "--bind-if {n} 是隧道/VPN 网卡（tunnel），未在 --corp-if-allowlist 白名单里，拒绝绑定；\
                     如确需绑定企业隧道，请显式传 --corp-if-allowlist {n}"
                ));
            }
            Ok(Some(n.to_owned()))
        }
    }
}

/// `--bind-if auto` 的挑法：仅从 [`IfClass::Physical`] 网卡里挑选（永不选 `Tunnel`、`Bridge`、`Virtual`），
/// 要求开着（`up && running`）且有可用的单播 IPv4 地址（经 [`usable_v4`] 排除回环、`0.0.0.0/8`、链路本地 `169.254/16`、
/// 未指定、组播、广播、CGNAT `100.64/10` 与 `198.18.0.0/15` Fake-IP 段）。这样的网卡**正好一块**时选它，零块或多块都报错。
pub fn pick_bind_if(addrs: &[IfAddr]) -> Result<String, String> {
    let mut names: Vec<&str> = Vec::new();
    for a in addrs {
        let ok = a.up && a.running && !a.loopback && usable_v4(a.ip) && classify_if(&a.ifname, Some(a)) == IfClass::Physical;
        if ok && !names.contains(&a.ifname.as_str()) {
            names.push(&a.ifname);
        }
    }
    match names.as_slice() {
        [one] => Ok((*one).to_owned()),
        [] => {
            Err("--bind-if auto 没找到能用的网卡（仅选物理网卡，永不选 VPN/隧道/网桥，需开着且有 IPv4 地址）：用 --bind-if <网卡名> 明给"
                .into())
        }
        many => {
            Err(format!("--bind-if auto 找到 {} 块能用的网卡（{}），挑不出来：用 --bind-if <网卡名> 明给", many.len(), many.join("、")))
        }
    }
}

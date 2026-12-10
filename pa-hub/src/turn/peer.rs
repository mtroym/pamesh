//! 对端过滤：哪些地址不许中继过去（RFC 8656 §21.2.2、§21.4）。
//!
//! 持有凭据的人能让中继往任何地址发 UDP。不拦的话，它就能借中继所在的机器去打这台机器自己（回环、本机别的服务）、这台机器所在的内网和
//! 云厂商的元数据地址、同机 docker 网段（同一台机器上别的容器化服务），或者拿中继做组播 / 广播。coturn 在这上面两次被绕过：CVE-2020-26262
//! （`0.0.0.0` 和 `[::]` 当成本机）、CVE-2026-27624（IPv4-mapped 的 IPv6 地址 `::ffff:127.0.0.1` 绕过只写了 IPv4 网段的
//! 黑名单）。所以这里：
//! - **只中继 IPv4**（当前版本）。IPv6 一律拒；其中把 IPv4 装在 IPv6 里的几种（IPv4-mapped `::ffff:0:0/96`、NAT64
//!   `64:ff9b::/96` 和 `64:ff9b:1::/48`、6to4 `2002::/16`、Teredo `2001::/32`）单独认出来，按「伪装的 IPv4」拒（403），
//!   不还原成 IPv4 再查：以后开 IPv6 时也不会漏；普通 IPv6 按「族不对」拒（443）。中继的套接字本来就只开 IPv4，
//!   这是第二道；
//! - IPv4 默认拒：`0.0.0.0/8`、回环、私网（10/8、172.16/12、192.168/16）、CGN `100.64/10`、链路本地 `169.254/16`、
//!   IETF 协议用的 `192.0.0.0/24`、文档网段（`192.0.2/24`、`198.51.100/24`、`203.0.113/24`）、测速网段 `198.18/15`
//!   （代理软件的 fake-ip 也用它）、6to4 中继的 `192.88.99/24`、组播 `224/4`、保留的 `240/4`（含广播 255.255.255.255）；
//!   端口 0 也拒；
//! - **本机公网 IP**（`--turn-public-ip`）排在最前面单独看：`Policy::addr` 先拦掉中继端口段以外的端口（3478 的 STUN、22、
//!   别的在听的服务），`Server::check_peer_addr` 再要求该端口当前确实有未到期的分配在用（两端都走中继时，对端就是另一个
//!   分配的中继地址；段里没分出去的端口不放，防打到落在 Linux 临时端口段里的本机别的套接字）。它本身在不在上面的网段里
//!   都不管（单测里是 127.0.0.1）。
//!
//! CreatePermission 只看 IP（`Policy::ip`）：权限是按 IP 的，请求里的端口不算数。ChannelBind 绑的是 IP 加端口，
//! 当场就按 IP + 端口查（`Server::check_peer_addr`，端口 0、本机公网 IP 的端口规矩都在内），查过了才顺带建那个 IP 的权限。
//! 发包和收包时每次再按 IP + 端口查一遍（`Server::check_peer_addr`）：只经 CreatePermission 建的权限，本机公网 IP 的端口
//! 规矩只能在那时查。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};

/// 为什么拒（事件里按它分别计数，`Deny::name`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Deny {
    /// 普通 IPv6（当前版本只中继 IPv4）：协议上回 443
    V6,
    /// IPv4-mapped `::ffff:0:0/96`
    Mapped,
    /// NAT64 `64:ff9b::/96`、`64:ff9b:1::/48`
    Nat64,
    /// 6to4 `2002::/16`
    SixToFour,
    /// Teredo `2001::/32`
    Teredo,
    /// `0.0.0.0/8`（含未指定地址 0.0.0.0）
    ThisNet,
    Loopback,
    /// 10/8、172.16/12、192.168/16
    Private,
    /// 100.64/10
    Cgn,
    /// 169.254/16
    LinkLocal,
    /// 192.0.0.0/24、198.18/15、192.88.99/24
    Special,
    /// 192.0.2/24、198.51.100/24、203.0.113/24
    Doc,
    /// 224/4
    Multicast,
    /// 255.255.255.255
    Broadcast,
    /// 240/4（除了广播）
    Reserved,
    /// 端口 0
    Port0,
    /// 本机公网 IP 上不在中继端口段里的端口
    SelfPort,
}

impl Deny {
    pub(crate) const ALL: [Deny; 17] = [
        Deny::V6,
        Deny::Mapped,
        Deny::Nat64,
        Deny::SixToFour,
        Deny::Teredo,
        Deny::ThisNet,
        Deny::Loopback,
        Deny::Private,
        Deny::Cgn,
        Deny::LinkLocal,
        Deny::Special,
        Deny::Doc,
        Deny::Multicast,
        Deny::Broadcast,
        Deny::Reserved,
        Deny::Port0,
        Deny::SelfPort,
    ];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Deny::V6 => "v6",
            Deny::Mapped => "mapped",
            Deny::Nat64 => "nat64",
            Deny::SixToFour => "6to4",
            Deny::Teredo => "teredo",
            Deny::ThisNet => "this_net",
            Deny::Loopback => "loopback",
            Deny::Private => "private",
            Deny::Cgn => "cgn",
            Deny::LinkLocal => "link_local",
            Deny::Special => "special",
            Deny::Doc => "doc",
            Deny::Multicast => "multicast",
            Deny::Broadcast => "broadcast",
            Deny::Reserved => "reserved",
            Deny::Port0 => "port0",
            Deny::SelfPort => "self_port",
        }
    }

    pub(crate) fn index(self) -> usize {
        Deny::ALL.iter().position(|d| *d == self).unwrap_or(0)
    }
}

/// 对端过滤的参数：本机公网 IP 和中继端口段（闭区间）。
#[derive(Clone, Copy, Debug)]
pub(crate) struct Policy {
    pub(crate) public_ip: Ipv4Addr,
    pub(crate) ports: (u16, u16),
}

/// `ip` 在不在 `net/len` 里。
fn in_v4(ip: Ipv4Addr, net: [u8; 4], len: u32) -> bool {
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
    u32::from(ip) & mask == u32::from(Ipv4Addr::from(net)) & mask
}

fn in_v6(ip: Ipv6Addr, net: [u16; 8], len: u32) -> bool {
    let mask = if len == 0 { 0 } else { u128::MAX << (128 - len) };
    let n = Ipv6Addr::new(net[0], net[1], net[2], net[3], net[4], net[5], net[6], net[7]);
    u128::from(ip) & mask == u128::from(n) & mask
}

/// IPv4 的默认黑名单（不含本机公网 IP 的规矩）。
fn v4(ip: Ipv4Addr) -> Option<Deny> {
    const NETS: [([u8; 4], u32, Deny); 16] = [
        ([0, 0, 0, 0], 8, Deny::ThisNet),
        ([10, 0, 0, 0], 8, Deny::Private),
        ([100, 64, 0, 0], 10, Deny::Cgn),
        ([127, 0, 0, 0], 8, Deny::Loopback),
        ([169, 254, 0, 0], 16, Deny::LinkLocal),
        ([172, 16, 0, 0], 12, Deny::Private),
        ([192, 0, 0, 0], 24, Deny::Special),
        ([192, 0, 2, 0], 24, Deny::Doc),
        ([192, 88, 99, 0], 24, Deny::Special),
        ([192, 168, 0, 0], 16, Deny::Private),
        ([198, 18, 0, 0], 15, Deny::Special),
        ([198, 51, 100, 0], 24, Deny::Doc),
        ([203, 0, 113, 0], 24, Deny::Doc),
        ([224, 0, 0, 0], 4, Deny::Multicast),
        // 广播排在 240/4 前面：单独计数
        ([255, 255, 255, 255], 32, Deny::Broadcast),
        ([240, 0, 0, 0], 4, Deny::Reserved),
    ];
    NETS.iter().find(|(n, l, _)| in_v4(ip, *n, *l)).map(|(_, _, d)| *d)
}

/// IPv6：全拒，只分原因。
fn v6(ip: Ipv6Addr) -> Deny {
    if ip.to_ipv4_mapped().is_some() {
        Deny::Mapped
    } else if in_v6(ip, [0x64, 0xff9b, 0, 0, 0, 0, 0, 0], 96) || in_v6(ip, [0x64, 0xff9b, 1, 0, 0, 0, 0, 0], 48) {
        Deny::Nat64
    } else if in_v6(ip, [0x2002, 0, 0, 0, 0, 0, 0, 0], 16) {
        Deny::SixToFour
    } else if in_v6(ip, [0x2001, 0, 0, 0, 0, 0, 0, 0], 32) {
        Deny::Teredo
    } else {
        Deny::V6
    }
}

impl Policy {
    /// 能不能给 `ip` 建权限（只看 IP）。
    pub(crate) fn ip(&self, ip: IpAddr) -> Result<Ipv4Addr, Deny> {
        match ip {
            IpAddr::V6(v) => Err(v6(v)),
            IpAddr::V4(v) if v == self.public_ip => Ok(v),
            IpAddr::V4(v) => v4(v).map_or(Ok(v), Err),
        }
    }

    /// 能不能往 `a` 发、收 `a` 发来的（IP 加端口）。
    pub(crate) fn addr(&self, a: SocketAddr) -> Result<SocketAddrV4, Deny> {
        let ip = self.ip(a.ip())?;
        if a.port() == 0 {
            return Err(Deny::Port0);
        }
        if ip == self.public_ip && !(self.ports.0..=self.ports.1).contains(&a.port()) {
            return Err(Deny::SelfPort);
        }
        Ok(SocketAddrV4::new(ip, a.port()))
    }
}

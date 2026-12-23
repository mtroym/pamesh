//! STUN 驱动（`srflx` 候选、直连升级应答方第 6 步），纯状态机：在 [`crate::stun::Query`] 之上做
//! 缓存、单飞、定期重查和 IP 变化的去抖。
//!
//! - 可以配几个服务器（按目的地换出口的网络里，单个服务器查到的映射不一定是发往对端的那个）。每个服务器地址
//!   （IPv4、IPv6 各一个就是「同一个服务器、两个地址族」）一个槽，各查各的、各缓存各的；同一个槽同时最多一次查询，
//!   它进行中又要现查的等它的结果，不另起。重复的地址（还原 IPv4-mapped 以后）只算一个。
//! - 结果缓存 60 秒；网络变化时作废（[`invalidate`](StunDriver::invalidate)：缓存、进行中的查询、比较用的 IP 一起丢掉，
//!   之后的现查重新起，不用变化之前起的那次的结果）。
//! - 有直连路由或者进行中的尝试时（[`set_active`](StunDriver::set_active)）每 5 分钟重查一次。
//! - 有挂着等回复的尝试时（主控方从发起到收到回复、应答方从收到 `cand` 到回复写到路由上）给有缓存的服务器发保活
//!   （[`keepalive_matching`](StunDriver::keepalive_matching)）：这个槽最后一次发包起满 15 秒
//!   发一个 Binding 请求，不重传、不等、不计失败、回应不进缓存，只为让 NAT 记着这个映射，`cand` 和回复里的 `srflx`
//!   写出去以后还对。
//! - 节点启动和每次网络变化以后，后台对每个服务器预热最多 `neg_after` 次（[`warmup_matching`](StunDriver::warmup_matching)）：
//!   只判服务器活不活、决定进不进负缓存，查到的 `srflx` 不进缓存。
//! - 本端起的查询（[`Purpose::Own`]：主控方发 `cand` 之前的现查、定期重查）参与网络变化的判断：查到的 IP 和之前的不一样，
//!   马上再查一次，两次拿到同一个新 IP 才报 [`StunEvent::IpChanged`]；只是端口变了只更新缓存。比较按槽各比各的：
//!   不同服务器之间 IP 不同（多出口）不算变化。对方的 `cand` 引起的（[`Purpose::Peer`]）只填候选、更新缓存。
//! - 「现查最多等 2 秒、到点不取消」由调用方做：几个服务器共用这 2 秒，等到 [`pending`](StunDriver::pending) 变成
//!   `false`（没有新鲜缓存的槽都有了结果；缓存新鲜、正在定期重查的不等）或者 2 秒到点，拿 [`cached`](StunDriver::cached)
//!   里有的；查询照常在后台重传、等完，结果进缓存。
//!
//! 实现口径：网络变化以后第一次查到的 IP 直接当新的比较基准，不再算一次变化（变化已经报过了）。

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::Duration;
use tokio::time::Instant;

use super::filter::canonical;
use crate::crypto;
use crate::stun::{HEADER_LEN, Ignored, Output, Query, QueryConfig, TxId, binding_request};
use crate::traits::NetEnv;

/// 单个 `LinkHost` 最多跟踪几个 STUN 服务器地址：超了按顺序保留前 8 个并记 warn。
pub const MAX_STUN_SERVERS: usize = 8;

/// 内置兜底公共 STUN 服务器地址（字面量真实 IP，不经 DNS）：
/// 只放 Cloudflare 的公共 STUN（`stun.cloudflare.com` 的 IPv4、IPv6 地址各一个），不硬编码任何自建服务器地址，也不放
/// Google 的（`stun.l.google.com` 在一些网络里不通：兜底里多出死服务器，节点刚起和网络变化后的头一次升级就要白等它）。
/// 别的兜底地址（自建 STUN 的字面量 IP、在当地通的公共 STUN）由调用方用 [`resolve_stun_servers_with_fallback`] 自己传。
pub const FALLBACK_STUN_SERVERS: [SocketAddr; 2] = [
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(162, 159, 207, 0), 3478)),
    SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::new(0x2606, 0x4700, 0x0049, 0, 0, 0, 0, 0), 3478, 0, 0)),
];

/// 是不是代理常用的 fake-ip 段（`198.18.0.0/15`，RFC 2544 测试网段）。
pub fn is_fake_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 198 && (o[1] & 0xFE) == 18
        }
        IpAddr::V6(_) => false,
    }
}

/// 一次解析或一次 `candidates()` 内的路由查询缓存：每个地址族的默认网卡最多查一次，每个唯一服务器 IP 最多查一次。
struct RouteCache<'a> {
    env: &'a dyn NetEnv,
    default_if: [Option<Option<String>>; 2],
    routes: Vec<(IpAddr, Option<String>)>,
}

impl<'a> RouteCache<'a> {
    fn new(env: &'a dyn NetEnv) -> Self {
        RouteCache { env, default_if: [None, None], routes: Vec::new() }
    }

    fn default_iface(&mut self, v6: bool) -> Option<&str> {
        let slot = &mut self.default_if[usize::from(v6)];
        if slot.is_none() {
            *slot = Some(self.env.default_iface(v6));
        }
        slot.as_ref().and_then(Option::as_deref)
    }

    fn route_iface(&mut self, ip: IpAddr) -> Option<&str> {
        let ip = ip.to_canonical();
        if let Some(pos) = self.routes.iter().position(|(k, _)| *k == ip) {
            return self.routes[pos].1.as_deref();
        }
        let r = self.env.route_iface(ip);
        self.routes.push((ip, r));
        self.routes.last().and_then(|(_, v)| v.as_deref())
    }

    fn is_vpn_routed(&mut self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        let Some(def) = self.default_iface(ip.is_ipv6()).map(str::to_owned) else {
            return false;
        };
        let Some(out) = self.route_iface(ip) else {
            return false;
        };
        out != def
    }
}

/// 目的地址 `ip` 的系统路由出口网卡是不是偏离了该地址族的默认路由网卡（即走分流 VPN）。
pub fn is_vpn_routed(ip: IpAddr, env: &dyn NetEnv) -> bool {
    RouteCache::new(env).is_vpn_routed(ip)
}

fn push_unique(out: &mut Vec<SocketAddr>, a: SocketAddr) {
    let a = canonical(a);
    if !out.contains(&a) {
        out.push(a);
    }
}

/// 解析失败或解析结果不可信时的回退策略。
///
/// 默认路径（空配置/内置默认列表）用 [`Allow`](Self::Allow)，允许按调用方提供的 `fallback` 列表追加公共兜底；
/// 显式配置的 STUN 列表用 [`Forbid`](Self::Forbid)，解析失败只丢弃、绝不把探测发给公共 STUN。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StunFallbackPolicy {
    /// 允许追加 `fallback` 列表（按原有规则跳过 fake-ip / 分流路由的兜底项，除非全部兜底项都不可信）。
    Allow,
    /// 禁止追加任何回退地址；`fallback` 被忽略，失败项只丢弃，全部失败返回空。
    Forbid,
}

/// 解析一组 STUN 服务器配置（字面量 `IP:port` 或域名 `host:port`），默认以 [`FALLBACK_STUN_SERVERS`] 为兜底（按 [`MAX_STUN_SERVERS`] 封顶）。
pub async fn resolve_stun_servers(specs: &[&str], env: &dyn NetEnv) -> Vec<SocketAddr> {
    resolve_stun_servers_with_fallback(specs, &FALLBACK_STUN_SERVERS, env).await
}

/// 同 [`resolve_stun_servers`]，兜底列表由调用方显式指定（可把调用方配置的自建 STUN 字面量 IP 拼在后面）。
pub async fn resolve_stun_servers_with_fallback(specs: &[&str], fallback: &[SocketAddr], env: &dyn NetEnv) -> Vec<SocketAddr> {
    resolve_stun_servers_with_policy(specs, fallback, StunFallbackPolicy::Allow, env).await
}

/// 解析显式配置的 STUN 服务器列表：解析失败、无结果、fake-IP 或分流路由的地址只丢弃，绝不追加公共回退地址。
pub async fn resolve_stun_servers_without_fallback(specs: &[&str], env: &dyn NetEnv) -> Vec<SocketAddr> {
    resolve_stun_servers_with_policy(specs, &[], StunFallbackPolicy::Forbid, env).await
}

/// 同 [`resolve_stun_servers`]，回退行为由 `policy` 明确指定；[`StunFallbackPolicy::Forbid`] 时忽略 `fallback`。
pub async fn resolve_stun_servers_with_policy(
    specs: &[&str],
    fallback: &[SocketAddr],
    policy: StunFallbackPolicy,
    env: &dyn NetEnv,
) -> Vec<SocketAddr> {
    let mut cache = Vec::new();
    for raw in specs {
        for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty() && *s != "none") {
            if item.parse::<SocketAddr>().is_err() && !cache.iter().any(|(k, _): &(String, io::Result<Vec<SocketAddr>>)| k == item) {
                let r = tokio::net::lookup_host(item).await.map(|it| it.collect::<Vec<_>>());
                cache.push((item.to_owned(), r));
            }
        }
    }
    resolve_stun_with_policy(specs, env, fallback, policy, |host| {
        for (k, r) in &cache {
            if k == host {
                return match r {
                    Ok(v) => Ok(v.clone()),
                    Err(e) => Err(io::Error::new(e.kind(), e.to_string())),
                };
            }
        }
        Err(io::Error::new(io::ErrorKind::NotFound, "not resolved"))
    })
}

/// 同 [`resolve_stun_with_policy`]，采用默认的 [`StunFallbackPolicy::Allow`] 回退行为。
pub fn resolve_stun_with<F>(specs: &[&str], env: &dyn NetEnv, fallback: &[SocketAddr], lookup: F) -> Vec<SocketAddr>
where
    F: FnMut(&str) -> io::Result<Vec<SocketAddr>>,
{
    resolve_stun_with_policy(specs, env, fallback, StunFallbackPolicy::Allow, lookup)
}

/// 同步版 STUN 解析（注入 `lookup`、`fallback` 和 `policy`，供单测与 `VirtualNet` 测下面规则）：
/// - 域名解析失败或无结果：记 warn；[`StunFallbackPolicy::Allow`] 时启用 `fallback`，[`StunFallbackPolicy::Forbid`] 时不回退；
/// - 域名解析出的地址落在 `198.18.0.0/15`（fake-ip）或系统路由出口网卡不是默认路由那块网卡（走分流 VPN）：
///   记 warn，丢掉该不可信地址；`Allow` 时启用 `fallback`，`Forbid` 时不回退；
/// - 字面量 `IP:port` 直接接受（fake-ip / 分流路由只记 warn，不丢弃也不触发回退）；
/// - 去重后按 [`MAX_STUN_SERVERS`]（8 个）封顶。
pub fn resolve_stun_with_policy<F>(
    specs: &[&str],
    env: &dyn NetEnv,
    fallback: &[SocketAddr],
    policy: StunFallbackPolicy,
    mut lookup: F,
) -> Vec<SocketAddr>
where
    F: FnMut(&str) -> io::Result<Vec<SocketAddr>>,
{
    let mut rc = RouteCache::new(env);
    let mut out = Vec::new();
    let mut need_fallback = false;
    for raw in specs {
        for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty() && *s != "none") {
            if let Ok(sa) = item.parse::<SocketAddr>() {
                let sa = canonical(sa);
                if is_fake_ip(sa.ip()) || rc.is_vpn_routed(sa.ip()) {
                    let def = rc.default_iface(sa.is_ipv6()).map(str::to_owned);
                    let rt = rc.route_iface(sa.ip()).map(str::to_owned);
                    tracing::warn!(
                        spec = %item,
                        addr = %sa,
                        default_if = ?def,
                        route_if = ?rt,
                        "link: configured STUN literal IP routes away from default interface or is fake-ip"
                    );
                }
                push_unique(&mut out, sa);
                continue;
            }
            match lookup(item) {
                Ok(all) => {
                    let v4 = all.iter().find(|a| a.ip().to_canonical().is_ipv4()).copied();
                    let v6 = all.iter().find(|a| a.ip().to_canonical().is_ipv6()).copied();
                    let picked: Vec<SocketAddr> = v4.into_iter().chain(v6).map(canonical).collect();
                    if picked.is_empty() {
                        if policy == StunFallbackPolicy::Allow {
                            tracing::warn!(spec = %item, "link: STUN DNS returned no addresses, falling back to fallback STUN IPs");
                        } else {
                            tracing::warn!(spec = %item, "link: STUN DNS returned no addresses, dropping it (public fallback disabled)");
                        }
                        need_fallback = true;
                    }
                    for sa in picked {
                        let fake = is_fake_ip(sa.ip());
                        let vpn = rc.is_vpn_routed(sa.ip());
                        if fake || vpn {
                            let def = rc.default_iface(sa.is_ipv6()).map(str::to_owned);
                            let rt = rc.route_iface(sa.ip()).map(str::to_owned);
                            if policy == StunFallbackPolicy::Allow {
                                tracing::warn!(
                                    spec = %item,
                                    resolved = %sa,
                                    default_if = ?def,
                                    route_if = ?rt,
                                    fake_ip = fake,
                                    "link: resolved STUN address routes away from default interface or is fake-ip, switching to fallback STUN IPs"
                                );
                            } else {
                                tracing::warn!(
                                    spec = %item,
                                    resolved = %sa,
                                    default_if = ?def,
                                    route_if = ?rt,
                                    fake_ip = fake,
                                    "link: resolved STUN address routes away from default interface or is fake-ip, dropping it (public fallback disabled)"
                                );
                            }
                            need_fallback = true;
                        } else {
                            push_unique(&mut out, sa);
                        }
                    }
                }
                Err(e) => {
                    if policy == StunFallbackPolicy::Allow {
                        tracing::warn!(spec = %item, err = %e, "link: STUN DNS lookup failed, falling back to fallback STUN IPs");
                    } else {
                        tracing::warn!(spec = %item, err = %e, "link: STUN DNS lookup failed, dropping it (public fallback disabled)");
                    }
                    need_fallback = true;
                }
            }
        }
    }
    if need_fallback && policy == StunFallbackPolicy::Allow {
        let flags: Vec<(SocketAddr, bool)> = fallback.iter().map(|&a| (a, is_fake_ip(a.ip()) || rc.is_vpn_routed(a.ip()))).collect();
        let has_non_vpn = flags.iter().any(|(_, bad)| !*bad);
        for (fb, bad) in flags {
            if has_non_vpn && bad {
                continue;
            }
            push_unique(&mut out, fb);
        }
    }
    if out.len() > MAX_STUN_SERVERS {
        tracing::warn!(given = out.len(), max = MAX_STUN_SERVERS, "link: STUN server list exceeds cap, truncating");
        out.truncate(MAX_STUN_SERVERS);
    }
    out
}

/// 这组（服务器，`srflx`）在同一地址族内是否存在不一致的结果（无不一致时完全不用读系统路由表）。
pub fn has_srflx_mismatch(entries: &[(SocketAddr, SocketAddr)]) -> bool {
    if entries.len() < 2 {
        return false;
    }
    for v6 in [false, true] {
        let mut iter = entries.iter().filter(|(_, s)| s.ip().to_canonical().is_ipv6() == v6).map(|(_, s)| canonical(*s));
        if let Some(first) = iter.next()
            && iter.any(|s| s != first)
        {
            return true;
        }
    }
    false
}

/// 多个 STUN 服务器给的 `srflx` 不一致时，丢掉出口网卡不是默认路由网卡（走分流 VPN）的项。
/// 绑了网卡（`bound_if.is_some()`）时套接字按限定路由发包、不走全局路由表，不做此过滤；同一默认网卡的多出口 WAN 全部保留。
pub fn filter_vpn_srflx(entries: &[(SocketAddr, SocketAddr)], env: &dyn NetEnv, bound_if: Option<&str>) -> Vec<SocketAddr> {
    if bound_if.is_some() || !has_srflx_mismatch(entries) {
        return entries.iter().map(|(_, srflx)| *srflx).collect();
    }
    let mut rc = RouteCache::new(env);
    let mut drop_vpn_family = [false; 2];
    for v6 in [false, true] {
        let fam: Vec<(SocketAddr, SocketAddr)> = entries.iter().copied().filter(|(_, s)| s.ip().to_canonical().is_ipv6() == v6).collect();
        if fam.len() < 2 {
            continue;
        }
        let first = canonical(fam[0].1);
        if !fam.iter().any(|(_, s)| canonical(*s) != first) {
            continue;
        }
        let mut has_default = false;
        let mut has_vpn = false;
        for &(srv, _) in &fam {
            if rc.is_vpn_routed(srv.ip()) {
                has_vpn = true;
            } else {
                has_default = true;
            }
        }
        if has_default && has_vpn {
            drop_vpn_family[usize::from(v6)] = true;
        }
    }
    let mut out = Vec::with_capacity(entries.len());
    for &(srv, srflx) in entries {
        let v6 = srflx.ip().to_canonical().is_ipv6();
        if drop_vpn_family[usize::from(v6)] && rc.is_vpn_routed(srv.ip()) {
            let def = rc.default_iface(v6).map(str::to_owned);
            let rt = rc.route_iface(srv.ip()).map(str::to_owned);
            tracing::warn!(
                server = %srv,
                srflx = %srflx,
                default_if = ?def,
                route_if = ?rt,
                "link: dropping VPN-routed STUN srflx on mismatch with default-route STUN"
            );
            continue;
        }
        out.push(srflx);
    }
    out
}

/// STUN 驱动的常量。`Default` 就是规范的值。
#[derive(Clone, Debug)]
pub struct StunCfg {
    pub query: QueryConfig,
    /// 缓存多久。
    pub ttl: Duration,
    /// 有直连路由或者尝试时多久重查一次。
    pub recheck: Duration,
    /// 连续超时几次后进入永久负缓存（默认 2：单次超时可能是偶然丢包，第二次查询照等；
    /// 达到 `neg_after` 或收到 1 次 Binding 错误回应后一直不等，直到下次成功回应或 `invalidate` 网络变化为止，不按时间过期）。
    pub neg_after: u32,
    /// 有挂着等回复的尝试时，每个有缓存的服务器多久发一次保活：从这个槽最后一次发包算起，
    /// 比常见的 NAT 映射空闲过期（UDP 30 秒）短一半。
    pub keepalive: Duration,
}

impl Default for StunCfg {
    fn default() -> Self {
        StunCfg {
            query: QueryConfig::default(),
            ttl: Duration::from_secs(60),
            recheck: Duration::from_secs(300),
            neg_after: 2,
            keepalive: Duration::from_secs(15),
        }
    }
}

impl StunCfg {
    /// 每一轮预热每个服务器最多查几次（等于 `neg_after`）。
    fn warmup_rounds(&self) -> u8 {
        self.neg_after.min(u8::MAX as u32) as u8
    }
}

/// 谁要查。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// 本端起的（主控方发 `cand` 之前、定期重查）：参与网络变化的判断。
    Own,
    /// 对方的 `cand` 引起的（应答方）：只填候选、更新缓存。
    Peer,
}

/// 驱动报出来的事。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StunEvent {
    /// 有一次查询结束了（成功、超时、错误回应）：叫醒等结果的。
    Finished,
    /// STUN 拿到的 IP 变了（连续两次查询拿到同一个新 IP）：算一次网络变化。
    IpChanged,
}

struct Inflight {
    q: Query,
    own: bool,
    /// 后台预热起的、还没有现查或定期重查接手：结果只用来判服务器活不活，查到的 `srflx` 不进缓存；
    /// 超时只在同一轮有别的服务器回过包时才计入连续失败；现查不等它。接手以后就是普通查询。
    warmup: bool,
    /// 第一次有 `candidates()` 现查等这笔在途查询的时刻（后台预热/重查启动时为 `None`，等满一次 `max_wait` 后不再让后续现查重复等）。
    waited_since: Option<Instant>,
}

struct Slot {
    server: SocketAddr,
    cache: Option<(SocketAddr, Instant)>,
    /// 比较用的 srflx IP（只有 `Own` 的结果更新它）。
    known_ip: Option<IpAddr>,
    /// 第一次看到的新 IP，等下一次查询确认。
    candidate: Option<IpAddr>,
    query: Option<Inflight>,
    /// 这一轮（节点启动或上次 `invalidate` 以来）有没有回过包（成功或错误回应）：别的服务器预热超时算不算数看它。
    answered: bool,
    /// 这一轮还能预热几次（启动和 `invalidate` 时设成 `neg_after`，每次起查询减 1，回了包或进负缓存清零）。
    warmup_left: u8,
    /// 连续失败次数。
    failures: u32,
    /// 处于负缓存（一直保持到下次成功回应或 `invalidate`，不按 60 秒过期）。
    dead: bool,
    /// 最近一次往这个服务器发包（查询、重传、保活）的时刻：保活从它算 15 秒。
    last_tx: Option<Instant>,
    /// 最近一次保活的事务 ID：它的回应算等着的（分流时不当成没人等的 STUN 丢、不记 `drop_stun_unawaited`），收到就清掉。
    keepalive: Option<TxId>,
}

impl Slot {
    fn in_neg_cache(&self) -> bool {
        self.dead
    }
}

enum FinishOutcome {
    Ok(SocketAddr),
    TimedOut,
    ErrorResponse,
}

/// 要发的 STUN 请求（目的地址、内容）。往 IPv4 发时双栈套接字要转 IPv4-mapped，由包装层转。
pub type StunSend = (SocketAddr, [u8; HEADER_LEN]);

/// STUN 驱动（每个 `LinkHost` 一个）。
pub struct StunDriver {
    cfg: StunCfg,
    slots: Vec<Slot>,
    next_periodic: Option<Instant>,
    /// 下一次保活到点的时刻（上一次 [`keepalive_matching`](StunDriver::keepalive_matching) 算的；不用保活时为 `None`）。
    ka_next: Option<Instant>,
}

impl StunDriver {
    /// `servers`：STUN 服务器的地址，由调用方给（可以几个服务器，每个服务器 IPv4、IPv6 各一个地址；测试指到假的
    /// STUN）。重复的（还原 IPv4-mapped 以后一样的）只留第一个；总数超过 [`MAX_STUN_SERVERS`]（8 个）时记 warn 并截断。
    pub fn new(servers: &[SocketAddr], cfg: StunCfg) -> StunDriver {
        let mut slots: Vec<Slot> = Vec::new();
        let mut dropped = 0usize;
        for s in servers.iter().map(|s| canonical(*s)) {
            if slots.iter().any(|x| x.server == s) {
                continue;
            }
            if slots.len() >= MAX_STUN_SERVERS {
                dropped += 1;
                continue;
            }
            slots.push(Slot {
                server: s,
                cache: None,
                known_ip: None,
                candidate: None,
                query: None,
                answered: false,
                warmup_left: cfg.warmup_rounds(),
                failures: 0,
                dead: false,
                last_tx: None,
                keepalive: None,
            });
        }
        if dropped > 0 {
            tracing::warn!(
                given = slots.len() + dropped,
                max = MAX_STUN_SERVERS,
                "link: STUN server count exceeds MAX_STUN_SERVERS, truncating"
            );
        }
        StunDriver { cfg, slots, next_periodic: None, ka_next: None }
    }

    /// 有几个服务器地址（去重以后）。
    pub fn servers(&self) -> usize {
        self.slots.len()
    }

    /// 缓存里没过期的 `srflx`（按服务器的顺序，一个服务器地址最多一个；不同服务器拿到的一样的不在这里去重）。
    pub fn cached(&self, now: Instant) -> Vec<SocketAddr> {
        self.slots.iter().filter_map(|s| s.cache.filter(|(_, at)| now < *at + self.cfg.ttl).map(|(a, _)| a)).collect()
    }

    /// 缓存里没过期的（服务器地址，查到的 `srflx`）（按服务器出口路由过滤用）。
    pub fn cached_entries(&self, now: Instant) -> Vec<(SocketAddr, SocketAddr)> {
        self.slots.iter().filter_map(|s| s.cache.filter(|(_, at)| now < *at + self.cfg.ttl).map(|(a, _)| (s.server, a))).collect()
    }

    /// 每个服务器地址最近一次拿到的结果（服务器地址，查到的 `srflx`，拿到的时刻），过没过期都在；网络变化时清掉
    /// （[`invalidate`](StunDriver::invalidate)）。「映射随不随目的地变」用（[`super::natcheck::judge`]）。
    pub fn results(&self) -> Vec<(SocketAddr, SocketAddr, Instant)> {
        self.slots.iter().filter_map(|s| s.cache.map(|(a, at)| (s.server, a, at))).collect()
    }

    /// 缓存多久。（映射判断的比较窗口另有常量 [`super::natcheck::WINDOW`]。）
    pub fn ttl(&self) -> Duration {
        self.cfg.ttl
    }

    /// 有没有查询在进行。
    pub fn busy(&self) -> bool {
        self.slots.iter().any(|s| s.query.is_some())
    }

    /// 现查还要不要等：有没有哪个服务器地址没有新鲜缓存、不在负缓存里、又有查询在进行（几个服务器共用这 2 秒）。
    /// 缓存新鲜、正在定期重查或者确认新 IP 的不算（用缓存里的）；没缓存、也没在查的或已在负缓存里的也不算；
    /// 在查的是没被接手的后台预热（结果不进缓存）也不算。
    pub fn pending(&self, now: Instant) -> bool {
        self.pending_matching(now, None, |_| true)
    }

    /// 同 [`pending`](Self::pending)，另排除本地不可达的槽（`reachable` 为假）以及同一次在途查询已被现查等满过 `max_wait` 的槽。
    pub fn pending_matching(&self, now: Instant, max_wait: Option<Duration>, reachable: impl Fn(SocketAddr) -> bool) -> bool {
        self.slots.iter().any(|s| {
            reachable(s.server)
                && !s.in_neg_cache()
                && s.cache.is_none_or(|(_, at)| now >= at + self.cfg.ttl)
                && s.query.as_ref().is_some_and(|i| {
                    !i.warmup
                        && match (max_wait, i.waited_since) {
                            (Some(w), Some(ws)) => now < ws + w,
                            _ => true,
                        }
                })
        })
    }

    /// 分流用：来源是一个在等回应的服务器地址、事务 ID 是它在等的（进行中的查询，或者最近一次保活）。
    pub fn awaited(&self, from: SocketAddr, txid: &TxId) -> bool {
        let from = canonical(from);
        self.slots
            .iter()
            .any(|s| s.server == from && (s.query.as_ref().is_some_and(|i| i.q.txid() == txid) || s.keepalive.as_ref() == Some(txid)))
    }

    fn start(cfg: &QueryConfig, s: &mut Slot, now: Instant, own: bool, warmup: bool, waited: bool, out: &mut Vec<StunSend>) {
        let mut q = Query::new(s.server, crypto::random(), *cfg);
        if let Some(Output::Send { to, data, .. }) = q.start(now) {
            out.push((to, data));
        }
        s.warmup_left = s.warmup_left.saturating_sub(1);
        s.last_tx = Some(now);
        s.query = Some(Inflight { q, own, warmup, waited_since: waited.then_some(now) });
    }

    /// 现查：没有新鲜缓存、也没在查的服务器起一次查询；在查的不另起（`Own` 的把它标成参与网络变化的判断）。
    pub fn ensure(&mut self, now: Instant, purpose: Purpose, out: &mut Vec<StunSend>) {
        self.ensure_matching(now, purpose, |_| true, out);
    }

    /// 同 [`ensure`](Self::ensure)，但跳过当前本地不可达的服务器（`reachable` 为假）；负缓存中的服务器照常在后台发请求探活。
    pub fn ensure_matching(&mut self, now: Instant, purpose: Purpose, reachable: impl Fn(SocketAddr) -> bool, out: &mut Vec<StunSend>) {
        let own = purpose == Purpose::Own;
        let ttl = self.cfg.ttl;
        for s in &mut self.slots {
            if !reachable(s.server) {
                continue;
            }
            let fresh = s.cache.is_some_and(|(_, at)| now < at + ttl);
            let neg = s.in_neg_cache();
            if let Some(i) = &mut s.query {
                // 在途的后台预热由现查接手：结果照普通查询进缓存（它刚发出去不久，映射是新的）
                i.warmup = false;
                i.own |= own;
                if !fresh && !neg {
                    i.waited_since.get_or_insert(now);
                }
                continue;
            }
            if fresh {
                continue;
            }
            Self::start(&self.cfg.query, s, now, own, false, !neg, out);
        }
    }

    /// 后台预热：节点启动和每次网络变化（[`invalidate`](Self::invalidate)）以后，对可达、
    /// 这一轮还没回过包、没进负缓存、没有缓存的空闲槽起后台查询，每个槽这一轮最多 `neg_after` 次（现查起的也算在内），让未部署
    /// 或被拦的死 STUN 在约 10 秒内自己进持续负缓存，不等会话发起尝试时再白等。
    /// - 只判活不活：回了包清 `dead`，查到的 `srflx` 不进缓存（NAT 映射 30 秒左右就过期，缓存 60 秒；之后的现查照常查活的）；
    /// - 超时只在这一轮有别的服务器回过包时才计入连续失败（一个都没回当成网络还没通，不判死）。
    pub fn warmup_matching(&mut self, now: Instant, reachable: impl Fn(SocketAddr) -> bool, out: &mut Vec<StunSend>) {
        for s in &mut self.slots {
            if reachable(s.server) && s.query.is_none() && s.warmup_left > 0 && !s.in_neg_cache() && s.cache.is_none() {
                Self::start(&self.cfg.query, s, now, false, true, false, out);
            }
        }
    }

    /// 回复挂起期间的保活（`docs/specs/link-protocol.md` §6）。`waiting`：尝试表里有没有挂着等回复的尝试
    /// （[`super::attempt::AttemptTable::awaiting_reply`]）。
    /// - 何时发：`waiting` 为真时，对可达、有缓存（网络变化以后查到过 `srflx`）、不在负缓存里、没有查询在进行的槽，
    ///   从它最后一次发包（查询、重传、保活）起满 `keepalive`（15 秒）发一个 Binding 请求；
    /// - 何时停：`waiting` 变成假（主控方收到回复、应答方的回复写到路由上、尝试结束或放弃）就不再发；网络变化
    ///   （[`invalidate`](Self::invalidate)）清掉缓存，之后要等新查到的结果；
    /// - 保活不是查询：不重传、不等回应、超时不计失败、不进负缓存，回应只认事务 ID（不更新缓存、不参与网络变化的判断）。
    ///
    /// 不管有几个尝试在等，每个槽每 `keepalive` 最多一个包；能挂多久由尝试表的时限管（应答方：回复没写出 60 秒；主控方：
    /// `cand` 没写出 60 秒，写出以后从最后一次写出起等回复 60 秒）。
    pub fn keepalive_matching(&mut self, now: Instant, waiting: bool, reachable: impl Fn(SocketAddr) -> bool, out: &mut Vec<StunSend>) {
        self.ka_next = None;
        if !waiting {
            return;
        }
        let every = self.cfg.keepalive;
        for s in &mut self.slots {
            if !reachable(s.server) || s.cache.is_none() || s.in_neg_cache() || s.query.is_some() {
                continue;
            }
            let Some(last) = s.last_tx else { continue };
            let mut due = last + every;
            if now >= due {
                let txid: TxId = crypto::random();
                out.push((s.server, binding_request(&txid)));
                s.keepalive = Some(txid);
                s.last_tx = Some(now);
                due = now + every;
            }
            self.ka_next = Some(self.ka_next.map_or(due, |t| t.min(due)));
        }
    }

    fn finish(&mut self, i: usize, now: Instant, got: FinishOutcome, out: &mut Vec<StunSend>, ev: &mut Vec<StunEvent>) {
        let cfg = self.cfg.query;
        let neg_after = self.cfg.neg_after.max(1);
        let other_answered = self.slots.iter().enumerate().any(|(j, x)| j != i && x.answered);
        let s = &mut self.slots[i];
        let Some(inf) = s.query.take() else { return };
        ev.push(StunEvent::Finished);
        let addr = match got {
            FinishOutcome::Ok(a) => a,
            FinishOutcome::ErrorResponse => {
                s.answered = true;
                s.failures = s.failures.saturating_add(1).max(neg_after);
                s.warmup_left = 0;
                s.dead = true;
                return;
            }
            FinishOutcome::TimedOut => {
                if inf.warmup && !other_answered {
                    // 预热超时，这一轮别的服务器也一个都没回过：当成网络还没通，不算这个服务器的失败
                    return;
                }
                s.failures = s.failures.saturating_add(1);
                if s.failures >= neg_after {
                    s.warmup_left = 0;
                    s.dead = true;
                }
                return;
            }
        };
        s.answered = true;
        s.warmup_left = 0;
        s.failures = 0;
        s.dead = false;
        if inf.warmup {
            // 预热只判活不活，查到的 srflx 不进缓存
            return;
        }
        s.cache = Some((addr, now));
        if !inf.own {
            return;
        }
        let ip = addr.ip();
        match s.known_ip {
            None => s.known_ip = Some(ip),
            // 只是端口变了：只更新缓存
            Some(k) if k == ip => s.candidate = None,
            Some(_) if s.candidate == Some(ip) => {
                s.known_ip = Some(ip);
                s.candidate = None;
                ev.push(StunEvent::IpChanged);
            }
            Some(_) => {
                // 第一次看到新 IP：马上再查一次
                s.candidate = Some(ip);
                Self::start(&cfg, s, now, true, false, false, out);
            }
        }
    }

    /// 收到一个分给 STUN 的包。
    pub fn on_packet(&mut self, now: Instant, from: SocketAddr, data: &[u8], out: &mut Vec<StunSend>, ev: &mut Vec<StunEvent>) {
        for i in 0..self.slots.len() {
            let Some(inf) = &mut self.slots[i].query else { continue };
            match inf.q.on_packet(from, data) {
                Ok(a) => return self.finish(i, now, FinishOutcome::Ok(a), out, ev),
                Err(Ignored::ErrorResponse(_)) => return self.finish(i, now, FinishOutcome::ErrorResponse, out, ev),
                Err(_) => {}
            }
        }
        // 保活的回应：只认事务 ID，收到就清掉（不更新缓存，见 `keepalive_matching`）
        let from = canonical(from);
        let txid: Option<TxId> = data.get(8..20).and_then(|t| t.try_into().ok());
        let Some(txid) = txid else { return };
        if let Some(s) = self.slots.iter_mut().find(|s| s.server == from && s.keepalive == Some(txid)) {
            s.keepalive = None;
        }
    }

    /// 到点的事：重传、超时、定期重查。
    pub fn poll(&mut self, now: Instant, out: &mut Vec<StunSend>, ev: &mut Vec<StunEvent>) {
        for i in 0..self.slots.len() {
            let Some(inf) = &mut self.slots[i].query else { continue };
            match inf.q.on_timeout(now) {
                Some(Output::Send { to, data, .. }) => {
                    out.push((to, data));
                    self.slots[i].last_tx = Some(now);
                }
                Some(Output::TimedOut) => self.finish(i, now, FinishOutcome::TimedOut, out, ev),
                None => {}
            }
        }
        if self.next_periodic.is_some_and(|t| now >= t) {
            self.next_periodic = Some(now + self.cfg.recheck);
            let cfg = self.cfg.query;
            for s in &mut self.slots {
                match &mut s.query {
                    Some(i) => {
                        i.warmup = false;
                        i.own = true;
                    }
                    None => Self::start(&cfg, s, now, true, false, false, out),
                }
            }
        }
    }

    /// 下一次该调 [`poll`](StunDriver::poll) 的时刻。
    pub fn next_wake(&self) -> Option<Instant> {
        self.slots.iter().filter_map(|s| s.query.as_ref().and_then(|i| i.q.deadline())).chain(self.next_periodic).chain(self.ka_next).min()
    }

    /// 有没有直连路由或者进行中的尝试（有才定期重查）。
    pub fn set_active(&mut self, active: bool, now: Instant) {
        match (active, self.next_periodic) {
            (true, None) => self.next_periodic = Some(now + self.cfg.recheck),
            (false, _) => self.next_periodic = None,
            _ => {}
        }
    }

    /// 网络变化：缓存作废、进行中的查询丢掉、比较用的 IP 和负缓存一起清掉，重新开一轮预热（预热次数设回 `neg_after`，
    /// 变化以后只有第 1 次现查要等死服务器，确认查询由后台预热紧接着发）。返回丢掉了几个进行中的查询（要叫醒等结果的）。
    pub fn invalidate(&mut self) -> usize {
        let warmup = self.cfg.warmup_rounds();
        let mut n = 0;
        for s in &mut self.slots {
            n += usize::from(s.query.take().is_some());
            s.cache = None;
            s.known_ip = None;
            s.candidate = None;
            s.answered = false;
            s.warmup_left = warmup;
            s.failures = 0;
            s.dead = false;
            s.keepalive = None;
        }
        self.ka_next = None;
        n
    }

    /// 发出去的请求总数（测试用：只数在进行的查询发了几次）。
    pub fn inflight_sent(&self) -> u32 {
        self.slots.iter().filter_map(|s| s.query.as_ref().map(|i| i.q.sent())).sum()
    }
}

//! 候选：本端的候选怎么收集、截断；对方报来的候选怎么去重、过滤；网络变化怎么比。

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::time::Instant;

use super::filter::{Class, Filter, canonical, is_tunnel_iface, select_hosts_with_allowlist};
use crate::netenv::IfAddr;
use crate::wire::json::CandKind;

/// 每边最多几个候选。
pub const MAX_CANDS: usize = 16;

/// 本端的候选：host（网卡地址 + 套接字端口）和 `srflx`（STUN 查到的），先去重、过过滤，
/// 再按「每类份额 → 按类的顺序补满」截到 16 个。
pub fn gather(addrs: &[IfAddr], port: u16, srflx: &[SocketAddr], excluded: &[String], f: &Filter) -> Vec<(CandKind, SocketAddr)> {
    gather_with_allowlist(addrs, port, srflx, excluded, &[], f)
}

/// 同 [`gather`]，但支持显式企业/隧道白名单 `allowlist`（`docs/specs/link-protocol.md` §7 第 2 条）：命中白名单的 `utun*` 不再被 `excluded` 清零。
pub fn gather_with_allowlist(
    addrs: &[IfAddr],
    port: u16,
    srflx: &[SocketAddr],
    excluded: &[String],
    allowlist: &[String],
    f: &Filter,
) -> Vec<(CandKind, SocketAddr)> {
    let mut all: Vec<(Class, SocketAddr)> = Vec::new();
    let mut seen = HashSet::new();
    #[allow(unused_mut)]
    let mut hosts = select_hosts_with_allowlist(addrs, excluded, allowlist);
    // 「候选不含回环」：测试构建打开 `allow_loopback` 时，选法也放过回环（排在最后）
    #[cfg(any(test, feature = "test-hooks"))]
    if f.allow_loopback {
        hosts.extend(addrs.iter().filter(|a| a.ip.is_loopback()).map(|a| {
            let ip = a.ip.to_canonical();
            (ip, if ip.is_ipv4() { Class::V4 } else { Class::StableV6 })
        }));
    }
    for (ip, c) in &hosts {
        let a = SocketAddr::new(*ip, port);
        if f.allows_own(a) && seen.insert(a) {
            all.push((*c, a));
        }
    }
    // srflx 和某个 host 候选一样（本机就有公网地址）时不另报：上面的 seen 里已经有它
    for s in srflx {
        let a = canonical(*s);
        if f.allows_own(a) && seen.insert(a) {
            all.push((Class::Srflx, a));
        }
    }
    truncate(&all).into_iter().map(|(c, a)| (if c == Class::Srflx { CandKind::Srflx } else { CandKind::Host }, a)).collect()
}

/// 「绑网卡」：套接字绑上了网卡（`bound` 是它的名字）时，host 候选只取这块网卡上的地址：绑了以后别的网卡来的包
/// 这个套接字不处理，报了也收不到。`bound` 是 `None`（没配、没绑上）就原样返回。
pub fn on_bound_if(mut addrs: Vec<IfAddr>, bound: Option<&str>) -> Vec<IfAddr> {
    if let Some(n) = bound {
        addrs.retain(|a| a.ifname == n);
    }
    addrs
}

/// 「截断」：先每类挑到份额，再按类的顺序补满 16 个。
fn truncate(all: &[(Class, SocketAddr)]) -> Vec<(Class, SocketAddr)> {
    const ORDER: [Class; 5] = [Class::StableV6, Class::V4, Class::Ula, Class::Srflx, Class::TempV6];
    let mut take = [0usize; 5];
    let count = |c: Class| all.iter().filter(|(k, _)| *k == c).count();
    let mut left = MAX_CANDS;
    for (i, c) in ORDER.iter().enumerate() {
        take[i] = count(*c).min(c.quota()).min(left);
        left -= take[i];
    }
    for (i, c) in ORDER.iter().enumerate() {
        let more = (count(*c) - take[i]).min(left);
        take[i] += more;
        left -= more;
    }
    let mut out = Vec::new();
    for (i, c) in ORDER.iter().enumerate() {
        out.extend(all.iter().filter(|(k, _)| k == c).take(take[i]).copied());
    }
    out
}

/// 对方报来的候选：还原 IPv4-mapped、按地址去重，再过过滤，剩下的只用前 16 个。
pub fn clean_peer(c: &[(CandKind, SocketAddr)], f: &Filter) -> Vec<(CandKind, SocketAddr)> {
    let mut seen = HashSet::new();
    c.iter().map(|(k, a)| (*k, canonical(*a))).filter(|(_, a)| seen.insert(*a)).filter(|(_, a)| f.allows(*a)).take(MAX_CANDS).collect()
}

/// 「网络变化」比的 host 部分：按候选规则选出来的 host IP 集合（不含端口；临时 IPv6 只有被报成候选时才算）。
pub fn host_ips(addrs: &[IfAddr], excluded: &[String]) -> BTreeSet<IpAddr> {
    host_ips_with_allowlist(addrs, excluded, &[])
}

/// 同 [`host_ips`]，但纳入白名单放行的隧道接口。
pub fn host_ips_with_allowlist(addrs: &[IfAddr], excluded: &[String], allowlist: &[String]) -> BTreeSet<IpAddr> {
    select_hosts_with_allowlist(addrs, excluded, allowlist).into_iter().map(|(ip, _)| ip).collect()
}

/// 抽取隧道接口状态快照（接口名、序号、`up` 状态），供 VPN 开关/换号检测（`docs/specs/link-protocol.md` §7 第 1 条）。
pub fn tunnel_snapshot(addrs: &[IfAddr]) -> BTreeSet<(String, u32, bool)> {
    addrs.iter().filter(|a| is_tunnel_iface(&a.ifname) || a.point_to_point).map(|a| (a.ifname.clone(), a.index, a.up)).collect()
}

/// 触发 `Event::NetChange` 的原因（用于 `DirectSnapshot` 与 `linkprobe` JSONL 诊断）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetChangeReason {
    /// 宿主可用 IP 集合变化（普通物理网卡地址增删）。
    HostIps,
    /// 隧道网卡（如 `utun*` / `tun*` / `wg*`）增删、启停或换号（VPN 开关）。
    TunnelIface,
    /// 系统默认路由出口网卡变化（v4 或 v6）。
    DefaultRoute,
    /// STUN 观察到的公网反射 IP 变化。
    StunIp,
    /// 系统休眠唤醒（NAT 映射可能已失效，立即作废缓存并重探直连）。
    Wake,
}

impl NetChangeReason {
    pub fn as_str(self) -> &'static str {
        match self {
            NetChangeReason::HostIps => "host_ips",
            NetChangeReason::TunnelIface => "tunnel_iface",
            NetChangeReason::DefaultRoute => "default_route",
            NetChangeReason::StunIp => "stun_ip",
            NetChangeReason::Wake => "wake",
        }
    }
}

/// 一次网络快照的指纹：综合 host IP、隧道网卡状态与默认路由出口网卡（`docs/specs/link-protocol.md` §7 第 1 条）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetFingerprint {
    pub host_ips: BTreeSet<IpAddr>,
    pub tunnels: BTreeSet<(String, u32, bool)>,
    pub default_v4: Option<String>,
    pub default_v6: Option<String>,
}

impl NetFingerprint {
    pub fn from_host_ips(host_ips: BTreeSet<IpAddr>) -> Self {
        NetFingerprint { host_ips, tunnels: BTreeSet::new(), default_v4: None, default_v6: None }
    }
}

/// 指纹里的一项差异（跟上一次处理过的基线比）：按项去抖的单位。
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Item {
    HostAdd(IpAddr),
    HostDel(IpAddr),
    TunAdd((String, u32, bool)),
    TunDel((String, u32, bool)),
    DefV4(Option<String>),
    DefV6(Option<String>),
}

impl Item {
    fn reason(&self) -> NetChangeReason {
        match self {
            Item::HostAdd(_) | Item::HostDel(_) => NetChangeReason::HostIps,
            Item::TunAdd(_) | Item::TunDel(_) => NetChangeReason::TunnelIface,
            Item::DefV4(_) | Item::DefV6(_) => NetChangeReason::DefaultRoute,
        }
    }
}

/// 一组差异报哪个原因：host IP 优先，再是隧道网卡，再是默认路由（和原来整份比时的顺序一样）。
fn first_reason<'a>(items: impl IntoIterator<Item = &'a Item>) -> Option<NetChangeReason> {
    let rank = |r: NetChangeReason| match r {
        NetChangeReason::HostIps => 0,
        NetChangeReason::TunnelIface => 1,
        _ => 2,
    };
    items.into_iter().map(Item::reason).min_by_key(|r| rank(*r))
}

impl NetFingerprint {
    /// 从 `self`（基线）到 `now` 的每一项差异。
    fn items(&self, now: &Self) -> Vec<Item> {
        let mut out: Vec<Item> = now.host_ips.difference(&self.host_ips).map(|ip| Item::HostAdd(*ip)).collect();
        out.extend(self.host_ips.difference(&now.host_ips).map(|ip| Item::HostDel(*ip)));
        out.extend(now.tunnels.difference(&self.tunnels).map(|t| Item::TunAdd(t.clone())));
        out.extend(self.tunnels.difference(&now.tunnels).map(|t| Item::TunDel(t.clone())));
        if self.default_v4 != now.default_v4 {
            out.push(Item::DefV4(now.default_v4.clone()));
        }
        if self.default_v6 != now.default_v6 {
            out.push(Item::DefV6(now.default_v6.clone()));
        }
        out
    }

    /// 把确认了的一项并进基线。
    fn apply(&mut self, it: &Item) {
        match it {
            Item::HostAdd(ip) => {
                self.host_ips.insert(*ip);
            }
            Item::HostDel(ip) => {
                self.host_ips.remove(ip);
            }
            Item::TunAdd(t) => {
                self.tunnels.insert(t.clone());
            }
            Item::TunDel(t) => {
                self.tunnels.remove(t);
            }
            Item::DefV4(d) => self.default_v4 = d.clone(),
            Item::DefV6(d) => self.default_v6 = d.clone(),
        }
    }
}

/// 处理网络变化的令牌桶：容量 [`BURST`]，每 [`REFILL`] 补 1 个，满的时候不攒。
#[derive(Debug)]
struct Bucket {
    tokens: u32,
    at: Instant,
}

impl Bucket {
    fn refill(&mut self, now: Instant) {
        let n = (now.saturating_duration_since(self.at).as_nanos() / REFILL.as_nanos()) as u32;
        if n > 0 {
            self.tokens = self.tokens.saturating_add(n).min(BURST);
            self.at += REFILL * n;
        }
        if self.tokens >= BURST {
            self.at = now;
        }
    }
}

/// 网络变化的比较（网络变化 + VPN 开关检测，`docs/specs/link-protocol.md` §7 第 1 条），纯状态机：
/// - 网络指纹（host IP 集合 + 隧道网卡增删/换号 + 默认路由网卡）跟上一次处理过的基线比，**按每一项差异单独去抖**：
///   某个地址的增加或减少、某块隧道网卡的增删、默认路由换了网卡，在隔至少 1 秒的连续两次比较里
///   都还在，这一项就算数（[`next_wake`](NetWatch::next_wake) 给出再比一次的时刻），别的项在不在、变没变都不管；中间不见了的
///   那一项重新算。算数的项并进基线，没算数的照旧等；
/// - 兜底：跟基线一直有差异（不管是哪几项、内容怎么变）满 [`FALLBACK`]，处理一次（基线不动，差异还在就每 10 秒一次）；
/// - STUN 的 IP 变了（[`stun_ip_changed`](NetWatch::stun_ip_changed)，去抖在 STUN 驱动里按服务器做，不经过上面的比较）；
/// - 处理过令牌桶：突发 [`BURST`] 次，之后每 [`REFILL`] 补 1 次；桶空时又变了的攒着，
///   下一个令牌到了一起报一次。
#[derive(Debug, Default)]
pub struct NetWatch {
    base: Option<NetFingerprint>,
    /// 还没算数的差异 → 第一次看到的时刻（从那次起每次比较都还在）。
    pending: BTreeMap<Item, Instant>,
    /// 兜底到点的时刻：跟基线有差异起（中间一直没断过）、或者上一次兜底以后 [`FALLBACK`]。
    fallback_at: Option<Instant>,
    bucket: Option<Bucket>,
    queued: Option<NetChangeReason>,
}

/// 第一次看到以后多久再比一次（1–2 秒，取 1 秒）。
pub const RECHECK: Duration = Duration::from_secs(1);
/// 跟基线的差异一直在（内容怎么变都算）多久，就不管按项去抖、处理一次（兜底：一直在变的输入拖不住真的变化）。
pub const FALLBACK: Duration = Duration::from_secs(10);
/// 网络变化处理的令牌桶容量：连着最多处理几次（原来是「两次至少隔 30 秒」）。
pub const BURST: u32 = 2;
/// 网络变化处理的令牌桶每多久补 1 个。
pub const REFILL: Duration = Duration::from_secs(30);

impl NetWatch {
    pub fn new() -> NetWatch {
        NetWatch::default()
    }

    /// 比一次 host IP 集合（向后兼容接口）。返回 `true` = 现在报一次网络变化。
    pub fn observe(&mut self, now: Instant, ips: BTreeSet<IpAddr>) -> bool {
        self.observe_net(now, NetFingerprint::from_host_ips(ips)).is_some()
    }

    /// 比一次完整网络指纹（host IP + 隧道网卡 + 默认路由网卡）。返回 `Some(reason)` = 现在报一次网络变化。
    pub fn observe_net(&mut self, now: Instant, fp: NetFingerprint) -> Option<NetChangeReason> {
        let Some(base) = &mut self.base else {
            self.base = Some(fp);
            return None;
        };
        let items = base.items(&fp);
        if items.is_empty() {
            // 变回去了（或者本来就没变）：只出现过一次的变化不算
            self.pending.clear();
            self.fallback_at = None;
            return None;
        }
        // 这次还在的项保留第一次看到的时刻，这次不见了的丢掉（再出现从头算）
        let mut next = BTreeMap::new();
        for it in items {
            let at = self.pending.get(&it).copied().unwrap_or(now);
            next.insert(it, at);
        }
        self.pending = next;
        let confirmed: Vec<Item> = self.pending.iter().filter(|(_, at)| now >= **at + RECHECK).map(|(it, _)| it.clone()).collect();
        if let Some(reason) = first_reason(&confirmed) {
            for it in &confirmed {
                base.apply(it);
                self.pending.remove(it);
            }
            self.fallback_at = (!self.pending.is_empty()).then_some(now + FALLBACK);
            return self.changed(now, reason);
        }
        let due = *self.fallback_at.get_or_insert(now + FALLBACK);
        if now >= due {
            // 兜底：差异一直在、可没有哪一项连着两次都在（比如每秒一个只出现一次的假前缀），处理一次。基线不动：把这一刻的
            // 假地址并进基线的话，它下一秒没了又是一项「一直在」的差异，白白多处理一次；差异还在的，再过 10 秒再兜一次底
            self.fallback_at = Some(now + FALLBACK);
            return first_reason(self.pending.keys()).and_then(|r| self.changed(now, r));
        }
        None
    }

    /// 这一次读网卡失败（读失败的这一次跳过，不当成地址全没了）。正等着「1 秒后再比一次」（或者兜底）、又已经到点的，把那次
    /// 比较推到 `now + RECHECK`：不推的话 [`next_wake`](NetWatch::next_wake) 停在过去，驱动任务每圈都立刻醒、一直空转。
    /// 推的是第一次看到的时刻，所以读回来以后照样要隔至少 1 秒、两次看到同一项才算。
    pub fn read_failed(&mut self, now: Instant) {
        for at in self.pending.values_mut() {
            if *at + RECHECK <= now {
                *at = now;
            }
        }
        if let Some(f) = &mut self.fallback_at
            && *f <= now
        {
            *f = now + RECHECK;
        }
    }

    /// STUN 的 IP 变了（已经去抖过）。返回 `true` = 现在报。
    pub fn stun_ip_changed(&mut self, now: Instant) -> bool {
        self.stun_ip_changed_reason(now).is_some()
    }

    /// 同 [`Self::stun_ip_changed`]，返回触发原因。
    pub fn stun_ip_changed_reason(&mut self, now: Instant) -> Option<NetChangeReason> {
        self.changed(now, NetChangeReason::StunIp)
    }

    fn changed(&mut self, now: Instant, reason: NetChangeReason) -> Option<NetChangeReason> {
        let b = self.bucket.get_or_insert(Bucket { tokens: BURST, at: now });
        b.refill(now);
        if b.tokens == 0 {
            self.queued = Some(reason);
            return None;
        }
        b.tokens -= 1;
        self.queued = None;
        Some(reason)
    }

    /// 到点了：攒着的变化该报了就返回 `true`。
    pub fn poll(&mut self, now: Instant) -> bool {
        self.poll_reason(now).is_some()
    }

    /// 到点了（桶里又有令牌了）：攒着的变化该报了就返回对应原因。
    pub fn poll_reason(&mut self, now: Instant) -> Option<NetChangeReason> {
        let reason = self.queued?;
        let b = self.bucket.as_mut()?;
        b.refill(now);
        if b.tokens == 0 {
            return None;
        }
        b.tokens -= 1;
        self.queued = None;
        Some(reason)
    }

    /// 下一次该调 [`observe`](NetWatch::observe)（再比一次、兜底）或 [`poll`](NetWatch::poll) 的时刻。
    pub fn next_wake(&self) -> Option<Instant> {
        let a = self.pending.values().min().map(|at| *at + RECHECK);
        let b = self.queued.and(self.bucket.as_ref()).map(|b| b.at + REFILL);
        [a, self.fallback_at, b].into_iter().flatten().min()
    }
}

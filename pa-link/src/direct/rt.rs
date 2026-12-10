//! 直连的驱动任务：把纯状态机（尝试表、STUN 驱动、网络变化的比较）和分流包装层接起来。
//!
//! 每个 `LinkHost` 一个 [`Direct`]：
//! - 后台任务收打洞、STUN 两个队列，到点调各状态机的 `poll`，把要发的包经包装层发出去（过发送路径的目的地址过滤）；
//! - 至少每 5 秒（另外 `NetEnv::changed()` 通知时）重新读网卡：换候选过滤、按网络变化的规则比一次；配了绑网卡的
//!   按名字重新解析网卡号、变了就重新设；
//! - 网络变化（按项去抖、过了令牌桶的，[`NetWatch`]）：STUN 缓存作废、主控方的尝试全部放弃、退避重置，再报 [`Event::NetChange`]；
//! - 尝试表要拨号、尝试结束了，报 [`Event::Dial`] / [`Event::Ended`]，由调用方（`LinkNode`）去拨 QUIC、发 `route` CTRL；
//! - 开了端口映射的（[`PortmapCfg::enabled`]，默认关）另起 [`Portmap`] 的后台任务：拿到的外部地址在 [`Direct::candidates`]
//!   里当 `srflx` 报（排在 STUN 查到的前面），网络变化时叫它马上看一次网关，关节点时 [`Direct::release`] 删映射。
//!
//! 调用方改尝试表一律经 [`Direct::table`]：拿锁、调表的方法、把它产生的动作照常处理掉、叫醒后台任务。

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::Gate;
use super::attempt::{Action, AttemptCfg, AttemptTable, EndWhy, Scope};
use super::cand::{
    NetChangeReason, NetFingerprint, NetWatch, gather_with_allowlist, host_ips_with_allowlist, on_bound_if, tunnel_snapshot,
};
use super::filter::{Class as HostClass, EXCLUDED_IFACES, Filter, host_class, iface_excluded};
use super::natcheck::{NatCheck, judge};
use super::portmap::{PickOpts, Portmap, PortmapCfg, PortmapSnapshot, egress_probe};
use super::punch::Via;
use super::srflx::{Purpose, StunCfg, StunDriver, StunEvent, StunSend, filter_vpn_srflx, has_srflx_mismatch};
use crate::traits::NetEnv;
use crate::transport::udp::{DemuxSocket, IfBind, SideRx};
use crate::types::{AttemptId, Role};
use crate::wire::json::CandKind;

/// 直连的配置。`Default` 是规范的值（STUN 服务器除外：生产的列表由调用方给）。
#[derive(Clone, Debug)]
pub struct DirectCfg {
    pub attempt: AttemptCfg,
    pub stun: StunCfg,
    /// STUN 服务器的地址（可以几个服务器，每个服务器 IPv4、IPv6 各一个地址；重复的只算一个）。空的就不查 `srflx`。
    pub stun_servers: Vec<SocketAddr>,
    /// 排除的网卡名前缀（可配置）。
    pub excluded_ifaces: Vec<String>,
    /// 显式允许的企业/隧道网卡精确白名单（`docs/specs/link-protocol.md` §7 第 2 条，默认空，仅支持精确接口名如 `utun4`、`utun6`，禁止通配符）：
    /// 命中此表时不再被 `excluded_ifaces` 清零 host 候选；白名单内隧道换号时亦允许在白名单内重解析。
    pub corp_if_allowlist: Vec<String>,
    /// 分给打洞、STUN 的包队列。
    pub punch_queue: usize,
    pub stun_queue: usize,
    /// 多久重新读一次网卡、比一次（至少每 5 秒）。
    pub poll_every: Duration,
    /// 现查 STUN 最多等多久（直连升级第 6 步）。
    pub stun_wait: Duration,
    /// 端口映射：默认关。
    pub portmap: PortmapCfg,
    /// 「候选不含回环」：测试构建（`cfg(test)` 或 `test-hooks`）可以放过回环，默认关。生产构建里没有这个字段。
    #[cfg(any(test, feature = "test-hooks"))]
    pub allow_loopback: bool,
}

impl Default for DirectCfg {
    fn default() -> Self {
        DirectCfg {
            attempt: AttemptCfg::default(),
            stun: StunCfg::default(),
            stun_servers: Vec::new(),
            excluded_ifaces: EXCLUDED_IFACES.iter().map(|s| s.to_string()).collect(),
            corp_if_allowlist: Vec::new(),
            punch_queue: 256,
            stun_queue: 32,
            poll_every: Duration::from_secs(5),
            stun_wait: Duration::from_secs(2),
            portmap: PortmapCfg::default(),
            #[cfg(any(test, feature = "test-hooks"))]
            allow_loopback: false,
        }
    }
}

impl DirectCfg {
    /// 按这份配置建共享状态（尝试表、STUN 驱动、候选过滤）。`addrs`：当前的网卡地址（读不到就给空的，后台任务会再读）。
    pub fn gate(&self, addrs: &[crate::netenv::IfAddr]) -> Arc<Gate> {
        #[allow(unused_mut)]
        let mut f = Filter::new(addrs);
        #[cfg(any(test, feature = "test-hooks"))]
        {
            f.allow_loopback = self.allow_loopback;
        }
        Gate::new(AttemptTable::new(self.attempt.clone()), StunDriver::new(&self.stun_servers, self.stun.clone()), f)
    }
}

/// 报给调用方的事。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// 用 QUIC 拨 `addr`（主控方；3 秒握手，`mode:"resume"`、`route:"quic"`、`a`）。失败调
    /// `table(|t, ..| t.dial_failed(..))`；握手完、挂上之前核对尝试还在进行再调 `try_attach`（尝试已经结束的不挂）。
    Dial { a: AttemptId, scope: Scope, addr: SocketAddr, via: Via },
    /// 尝试结束了（主控方按 `why.route_why()` 发 `route` CTRL；失败已经记进退避）。
    Ended { a: AttemptId, scope: Scope, role: Role, why: EndWhy },
    /// 本机网络变了（按项去抖过、过了令牌桶：突发 2 次、之后每 30 秒 1 次，[`NetWatch`]）。已经做了：STUN 缓存作废、主控方的
    /// 尝试放弃、退避重置。
    /// 调用方另外做：所有直连路由发探测 PING（不标可疑）、调 `Signaling::refresh()`、主控方立即重试直连、
    /// 会话响应方发 `netchg`（「网络变化」的处理）。
    NetChange,
}

/// 直连这一层的诊断快照（[`Direct::snapshot`]；`LinkHost::direct_snapshot`、`linkprobe` 的 `nat` 事件用）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirectSnapshot {
    /// 映射随不随目的地变（IPv4 的判断也用于有流退避缩短的双对称 NAT 保护，`docs/specs/link-protocol.md` §6，`node::direct`）。
    pub nat: NatCheck,
    /// 端口映射（没开是 `None`）。
    pub portmap: Option<PortmapSnapshot>,
    /// 最近一次观察到的默认/有效路由出口网卡（用于 VPN 诊断）。
    pub route_iface: Option<String>,
    /// 最近一次触发 `Event::NetChange` 的原因（`host_ips` / `tunnel_iface` / `default_route` / `stun_ip`）。
    pub netchg_reason: Option<NetChangeReason>,
}

struct Shared {
    gate: Arc<Gate>,
    sock: Arc<DemuxSocket>,
    env: Arc<dyn NetEnv>,
    cfg: DirectCfg,
    events: mpsc::UnboundedSender<Event>,
    /// 每有一次 STUN 查询结束（或者被作废）加 1：现查的等它。
    stun_done: watch::Sender<u64>,
    direct_routes: AtomicUsize,
    /// 套接字绑网卡；没配是 `None`。
    bind: Option<Arc<IfBind>>,
    /// 端口映射；没开是 `None`。
    portmap: Option<Portmap>,
    /// 最近一次 `read_env` 读到的网卡快照（给 STUN 等待前的可达性判断复用，避免在等完前多调一次 `getifaddrs`）。
    cached_addrs: RwLock<Option<Arc<[crate::netenv::IfAddr]>>>,
    /// 最近一次观察到的路由出口网卡。
    last_route_iface: RwLock<Option<String>>,
    /// 最近一次触发 `Event::NetChange` 的原因。
    last_netchg_reason: RwLock<Option<NetChangeReason>>,
    /// 睡醒或外部请求立即重读网卡并强制发起一轮唤醒重连。
    force_wake: AtomicBool,
}

/// 直连的驱动（每个 `LinkHost` 一个）。丢掉就停后台任务。
pub struct Direct {
    sh: Arc<Shared>,
    task: JoinHandle<()>,
}

impl Drop for Direct {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// 端口映射选网关要的东西（跟着直连的配置）：没绑网卡时查系统出口用第一个公网 IPv4 STUN 服务器（[`egress_probe`]）。
pub(super) fn pick_opts(cfg: &DirectCfg) -> PickOpts {
    PickOpts {
        bound: None,
        excluded: cfg.excluded_ifaces.clone(),
        #[cfg(any(test, feature = "test-hooks"))]
        allow_loopback: cfg.allow_loopback,
        #[cfg(not(any(test, feature = "test-hooks")))]
        allow_loopback: false,
        egress_probe: egress_probe(&cfg.stun_servers),
    }
}

impl Direct {
    /// 起后台任务。`sock` 要是挂了 `gate` 的包装层（`QuicEp::with_gate`），`side` 是它的两个队列。`bind`：套接字绑网卡，
    /// 每次读网卡时 `refresh`；`None` = 不绑。要在 tokio 运行时里调。
    pub fn start(
        gate: Arc<Gate>,
        sock: Arc<DemuxSocket>,
        side: SideRx,
        env: Arc<dyn NetEnv>,
        cfg: DirectCfg,
        bind: Option<Arc<IfBind>>,
    ) -> (Direct, mpsc::UnboundedReceiver<Event>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let portmap = cfg.portmap.enabled.then(|| {
            let port = quinn::AsyncUdpSocket::local_addr(&*sock).map(|a| a.port()).unwrap_or(0);
            Portmap::start_with_bind(cfg.portmap.clone(), env.clone(), port, pick_opts(&cfg), bind.clone())
        });
        let sh = Arc::new(Shared {
            gate,
            sock,
            env,
            cfg,
            events: tx,
            stun_done: watch::channel(0).0,
            direct_routes: AtomicUsize::new(0),
            bind,
            portmap,
            cached_addrs: RwLock::new(None),
            last_route_iface: RwLock::new(None),
            last_netchg_reason: RwLock::new(None),
            force_wake: AtomicBool::new(false),
        });
        let task = tokio::spawn(pump(sh.clone(), side));
        (Direct { sh, task }, rx)
    }

    pub fn gate(&self) -> &Arc<Gate> {
        &self.sh.gate
    }

    /// 改尝试表：`f(表, 当前的候选过滤, 现在, 动作)`。产生的动作（发探测、拨号、结束）照常处理掉，再叫醒后台任务。
    pub fn table<R>(&self, f: impl FnOnce(&mut AttemptTable, &Filter, Instant, &mut Vec<Action>) -> R) -> R {
        let filter = self.sh.gate.filter();
        let mut out = Vec::new();
        let r = f(&mut self.sh.gate.table(), &filter, Instant::now(), &mut out);
        self.sh.apply(out);
        self.sh.gate.wake.notify_one();
        r
    }

    /// 改尝试表但仅在确实产生了待处理动作时唤醒后台任务（避免稳态高频轮询制造 wake 风暴）。
    pub(crate) fn table_quiet<R>(&self, f: impl FnOnce(&mut AttemptTable, &Filter, Instant, &mut Vec<Action>) -> R) -> R {
        let filter = self.sh.gate.filter();
        let mut out = Vec::new();
        let r = f(&mut self.sh.gate.table(), &filter, Instant::now(), &mut out);
        let had_out = !out.is_empty();
        self.sh.apply(out);
        if had_out {
            self.sh.gate.wake.notify_one();
        }
        r
    }

    pub(crate) fn wake_pump(&self) {
        self.sh.gate.wake.notify_one();
    }

    /// 系统休眠唤醒通知：同步作废 STUN 缓存，并交由 `pump` 先刷新网卡/路由再统一发出一次 `Event::NetChange`（不过 `NetWatch` 的令牌桶）。
    pub fn on_wake(&self) {
        if self.sh.gate.stun().invalidate() > 0 {
            self.sh.stun_done.send_modify(|v| *v += 1);
        }
        self.sh.force_wake.store(true, Ordering::Release);
        self.sh.gate.wake.notify_one();
    }

    /// 本端的候选：网卡地址 + 套接字端口，加上 `srflx`：端口映射拿到的外部地址（开了、拿到了、外部 IP 到得了的；
    /// 线上照样是 `srflx`）排在前面，再是 STUN 的（每个服务器地址查到的，去重以后都报）。缓存没有的
    /// 现查、最多等 2 秒：几个服务器共用这 2 秒，没有新鲜缓存的都有了结果（拿到或者失败）就不再等，缓存新鲜、正在重查的
    /// 不等（[`StunDriver::pending`]），到点时有几个用几个；到点不取消，查询在后台接着重传，结果进缓存（这次的 `cand` 就不带
    /// 它们了，不补发）。
    /// 套接字绑上了网卡的，host 只取这块网卡上的地址。
    pub async fn candidates(&self, purpose: Purpose) -> Vec<(CandKind, SocketAddr)> {
        let sh = &self.sh;
        let now = Instant::now();
        // 等待前只用最近缓存的网卡快照判 STUN 可达性（pump 尚未首轮运行时才回退读一次并缓存）；
        // 等完 STUN（最多 2 秒）后再现读最新网卡列表填 host 候选。
        let pre_addrs = {
            let g = sh.cached_addrs.read().ok().and_then(|g| g.clone());
            match g {
                Some(a) => Some(a),
                None => sh.env.addrs().ok().map(|v| {
                    let a: Arc<[crate::netenv::IfAddr]> = v.into();
                    if let Ok(mut w) = sh.cached_addrs.write() {
                        *w = Some(a.clone());
                    }
                    a
                }),
            }
        };
        let pre_bound = self.bound_if();
        let pre_bound_name = pre_bound.as_ref().map(|(n, _)| n.as_str());
        let pre_filter = sh.gate.filter();
        let reachable = |srv: SocketAddr| {
            stun_server_reachable(
                srv,
                pre_addrs.as_deref(),
                pre_bound_name,
                &sh.cfg.excluded_ifaces,
                &sh.cfg.corp_if_allowlist,
                &pre_filter,
            )
        };
        let mut rx = sh.stun_done.subscribe();
        let mut sends = Vec::new();
        sh.gate.stun().ensure_matching(now, purpose, reachable, &mut sends);
        sh.send_stun(sends);
        sh.gate.wake.notify_one();
        let deadline = now + sh.cfg.stun_wait;
        while sh.gate.stun().pending_matching(Instant::now(), Some(sh.cfg.stun_wait), reachable) {
            tokio::select! {
                r = rx.changed() => if r.is_err() { break },
                _ = tokio::time::sleep_until(deadline) => break,
            }
        }
        let fresh_raw = sh.env.addrs().ok();
        if let Some(v) = &fresh_raw
            && let Ok(mut w) = sh.cached_addrs.write()
        {
            *w = Some(v.clone().into());
        }
        let bound = self.bound_if();
        let bound_name = bound.as_ref().map(|(n, _)| n.as_str());
        let addrs = on_bound_if(fresh_raw.unwrap_or_default(), bound_name);
        let port = quinn::AsyncUdpSocket::local_addr(&*sh.sock).map(|a| a.port()).unwrap_or(0);
        let pm = sh.portmap.as_ref().and_then(|p| p.external()).map(SocketAddr::V4);
        let mut srflx: Vec<SocketAddr> = pm.into_iter().collect();
        let stun_entries = sh.gate.stun().cached_entries(Instant::now());
        if bound_name.is_none() && has_srflx_mismatch(&stun_entries) {
            let env = sh.env.clone();
            let entries_bg = stun_entries.clone();
            let filtered = tokio::task::spawn_blocking(move || filter_vpn_srflx(&entries_bg, &*env, None))
                .await
                .unwrap_or_else(|_| stun_entries.iter().map(|(_, s)| *s).collect());
            srflx.extend(filtered);
        } else {
            srflx.extend(stun_entries.iter().map(|(_, s)| *s));
        }
        let c = gather_with_allowlist(&addrs, port, &srflx, &sh.cfg.excluded_ifaces, &sh.cfg.corp_if_allowlist, &sh.gate.filter());
        if let Some(pm) = pm {
            tracing::debug!(portmap = %pm, reported = c.iter().any(|(_, a)| *a == pm), "link: candidates include the port mapping");
        }
        c
    }

    /// 诊断快照：映射随不随目的地变（按 STUN 驱动里各服务器最近的结果）、端口映射的状态、路由出口与最近一次网络变化原因。
    pub fn snapshot(&self) -> DirectSnapshot {
        let nat = {
            let s = self.sh.gate.stun();
            judge(&s.results())
        };
        DirectSnapshot {
            nat,
            portmap: self.sh.portmap.as_ref().map(Portmap::snapshot),
            route_iface: self.sh.last_route_iface.read().ok().and_then(|g| g.clone()),
            netchg_reason: self.sh.last_netchg_reason.read().ok().and_then(|g| *g),
        }
    }

    /// 关节点（`LinkHost::close`）：删端口映射（最多等 [`PortmapCfg::release_wait`]）。没开端口映射的直接返回。
    pub async fn release(&self) {
        if let Some(p) = &self.sh.portmap {
            p.release().await;
        }
    }

    /// 套接字现在绑着的网卡（名字、网卡号）；没配、没绑上是 `None`。
    pub fn bound_if(&self) -> Option<(String, u32)> {
        let b = self.sh.bind.as_ref()?;
        let idx = b.index()?;
        let name = b.active_name().unwrap_or_else(|| b.name().to_owned());
        Some((name, idx))
    }

    /// 本端现在有几条直连路由（有直连路由或者进行中的尝试时 STUN 每 5 分钟重查）。
    pub fn set_direct_routes(&self, n: usize) {
        self.sh.direct_routes.store(n, Ordering::Relaxed);
        self.sh.gate.wake.notify_one();
    }
}

/// 这个 STUN 服务器当前在本机有没有可能发出去并收到回包：
/// - 过不了候选/发送路径过滤（比如就是本机网卡上的地址，或未开回环测试开关时的回环）→ `send_side` 必定拦掉，不等；
/// - 远端非回环 IPv6 地址，而本机在已绑定网卡（未绑时为排除名单以外的网卡）上没有任何可用的全局单播 IPv6 地址
///   （`2000::/3`，不含 ULA `fc00::/7`、Teredo 和 `deprecated / tentative / duplicated`）→ 发不出去，不等。
///
/// 网卡列表读失败（`addrs = None`）时按可达处理，不误跳过。
fn stun_server_reachable(
    server: SocketAddr,
    addrs: Option<&[crate::netenv::IfAddr]>,
    bound_if: Option<&str>,
    excluded_ifaces: &[String],
    allowlist: &[String],
    filter: &Filter,
) -> bool {
    if !filter.allows(server) {
        return false;
    }
    let ip = server.ip().to_canonical();
    if ip.is_ipv6()
        && !ip.is_loopback()
        && let Some(addrs) = addrs
    {
        return addrs.iter().any(|a| {
            let iface_ok = match bound_if {
                Some(b) => a.ifname == b,
                None => !iface_excluded(&a.ifname, excluded_ifaces, allowlist),
            };
            a.up && iface_ok && matches!(host_class(a), Some(HostClass::StableV6 | HostClass::TempV6))
        });
    }
    true
}

impl Shared {
    fn bound_name(&self) -> Option<String> {
        let b = self.bind.as_ref()?;
        b.index().map(|_| b.active_name().unwrap_or_else(|| b.name().to_owned()))
    }
    fn send_stun(&self, sends: Vec<StunSend>) {
        for (to, data) in sends {
            let _ = self.sock.send_side(to, &data);
        }
    }

    fn apply(&self, out: Vec<Action>) {
        for a in out {
            let ev = match a {
                Action::Send { to, src_ip, data } => {
                    let _ = self.sock.send_side_from(to, &data, src_ip);
                    continue;
                }
                Action::Dial { a, scope, addr, via } => Event::Dial { a, scope, addr, via },
                Action::Ended { a, scope, role, why } => Event::Ended { a, scope, role, why },
            };
            let _ = self.events.send(ev);
        }
    }

    fn stun_events(&self, ev: &[StunEvent], nw: &mut NetWatch, now: Instant) {
        for e in ev {
            match e {
                StunEvent::Finished => self.stun_done.send_modify(|v| *v += 1),
                StunEvent::IpChanged => {
                    if let Some(reason) = nw.stun_ip_changed_reason(now) {
                        self.net_change(now, reason);
                    }
                }
            }
        }
    }

    fn net_change(&self, now: Instant, reason: NetChangeReason) {
        if let Ok(mut g) = self.last_netchg_reason.write() {
            *g = Some(reason);
        }
        tracing::info!(reason = reason.as_str(), "link: network change detected");
        if self.gate.stun().invalidate() > 0 {
            self.stun_done.send_modify(|v| *v += 1);
        }
        let mut out = Vec::new();
        self.gate.table().network_changed(now, &mut out);
        self.apply(out);
        if let Some(p) = &self.portmap {
            p.kick();
        }
        let _ = self.events.send(Event::NetChange);
    }

    /// 重新读网卡与默认路由：绑网卡的按名字/白名单重新解析（失效即清除）、换候选过滤、比一次完整网络指纹（含 `utun*` 与默认路由）。
    /// 读失败的这一次跳过（不当成地址全没了），在等的「1 秒后再比一次」推后 1 秒。返回是否已触发过一次 `net_change`。
    fn read_env(&self, nw: &mut NetWatch, now: Instant, override_reason: Option<NetChangeReason>) -> bool {
        let Ok(addrs) = self.env.addrs() else {
            nw.read_failed(now);
            return false;
        };
        if let Some(b) = &self.bind {
            b.refresh(&addrs);
        }
        self.gate.set_filter(Filter::new(&addrs));
        if let Ok(mut w) = self.cached_addrs.write() {
            *w = Some(addrs.clone().into());
        }
        let default_v4 = self.env.default_iface(false);
        let default_v6 = self.env.default_iface(true);
        let bound_name = self.bound_name();
        let route_if = bound_name
            .as_deref()
            .and_then(|b| {
                self.cfg.stun_servers.first().and_then(|s| self.env.route_iface_scoped(s.ip(), Some(b))).or_else(|| Some(b.to_owned()))
            })
            .or_else(|| default_v4.clone())
            .or_else(|| default_v6.clone());
        if let Ok(mut w) = self.last_route_iface.write() {
            *w = route_if;
        }
        let fp = NetFingerprint {
            host_ips: host_ips_with_allowlist(&addrs, &self.cfg.excluded_ifaces, &self.cfg.corp_if_allowlist),
            tunnels: tunnel_snapshot(&addrs),
            default_v4,
            default_v6,
        };
        if let Some(reason) = nw.observe_net(now, fp) {
            self.net_change(now, override_reason.unwrap_or(reason));
            return true;
        }
        false
    }
}

async fn pump(sh: Arc<Shared>, mut side: SideRx) {
    let mut nw = NetWatch::new();
    let mut env_rx = sh.env.changed();
    // 通知的发送端没了（`changed()` 一直返回错误）就不再等它，只靠每 5 秒比一次，免得空转
    let mut env_live = true;
    let mut next_env = Instant::now();
    // 节点启动 1 秒后开始后台预热 STUN 槽（避开刚启动即建连的同毫秒竞争，约 10 秒内把死服务器送进持续负缓存）。
    // 网络变化（`invalidate`）重开一轮预热，那时早过了这 1 秒，紧接着就发。预热只判服务器活不活，不写缓存
    let warmup_after = next_env + Duration::from_secs(1);
    loop {
        let now = Instant::now();
        // 网卡
        let woke = sh.force_wake.swap(false, Ordering::AcqRel);
        if woke || now >= next_env || nw.next_wake().is_some_and(|t| now >= t) {
            let emitted = sh.read_env(&mut nw, now, woke.then_some(NetChangeReason::Wake));
            next_env = now + sh.cfg.poll_every;
            if woke && !emitted {
                sh.net_change(now, NetChangeReason::Wake);
            }
        }
        if let Some(reason) = nw.poll_reason(now) {
            sh.net_change(now, reason);
        }
        // STUN：有直连路由或者进行中的尝试时定期重查；启动 1 秒后、每次网络变化后对这一轮还没回过包的可达槽做后台预热；
        // 有挂着等回复的尝试时给有缓存的槽保活
        let mut sends = Vec::new();
        let mut ev = Vec::new();
        {
            // 尝试表的锁取完就放，再拿 STUN 的（叶子锁、不嵌套）
            let (busy, waiting) = {
                let t = sh.gate.table();
                (!t.is_empty(), t.awaiting_reply())
            };
            let active = busy || sh.direct_routes.load(Ordering::Relaxed) > 0;
            let cached_addrs = sh.cached_addrs.read().ok().and_then(|g| g.clone());
            let bound = sh.bound_name();
            let filter = sh.gate.filter();
            let reachable = |srv| {
                stun_server_reachable(
                    srv,
                    cached_addrs.as_deref(),
                    bound.as_deref(),
                    &sh.cfg.excluded_ifaces,
                    &sh.cfg.corp_if_allowlist,
                    &filter,
                )
            };
            let mut s = sh.gate.stun();
            s.set_active(active, now);
            s.poll(now, &mut sends, &mut ev);
            if now >= warmup_after {
                s.warmup_matching(now, reachable, &mut sends);
            }
            s.keepalive_matching(now, waiting, reachable, &mut sends);
        }
        sh.send_stun(sends);
        sh.stun_events(&ev, &mut nw, now);
        // 尝试表
        let mut out = Vec::new();
        sh.gate.table().poll(now, &mut out);
        sh.apply(out);

        // STUN、尝试表的锁各拿各的、取完就放（`Gate` 的锁是叶子锁、不嵌套：写在一个数组里的话，两个临时 guard
        // 都活到语句结束，拿着 stun 的锁又去拿 table 的）
        let stun_wake = sh.gate.stun().next_wake();
        let table_wake = sh.gate.table().next_wake(now);
        let wake = [Some(next_env), (now < warmup_after).then_some(warmup_after), nw.next_wake(), stun_wake, table_wake]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(now + sh.cfg.poll_every);
        tokio::select! {
            biased;
            p = side.punch.recv() => {
                let Some(p) = p else { return };
                let f = sh.gate.filter();
                let mut out = Vec::new();
                sh.gate.table().on_packet(p.from, p.dst_ip, &p.data, &f, Instant::now(), &mut out);
                sh.apply(out);
            }
            p = side.stun.recv() => {
                let Some(p) = p else { return };
                let (mut sends, mut ev) = (Vec::new(), Vec::new());
                let now = Instant::now();
                sh.gate.stun().on_packet(now, p.from, &p.data, &mut sends, &mut ev);
                sh.send_stun(sends);
                sh.stun_events(&ev, &mut nw, now);
            }
            r = env_rx.changed(), if env_live => match r {
                Ok(()) => next_env = Instant::now(),
                Err(_) => env_live = false,
            },
            _ = sh.gate.wake.notified() => {}
            _ = tokio::time::sleep_until(wake) => {}
        }
    }
}

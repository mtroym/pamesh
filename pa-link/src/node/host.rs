//! `LinkHost`（per-net 的共享宿主）：QUIC endpoint、直连驱动、预算记账、握手/认证前限流守卫、
//! 名册监视与睡眠检测。

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::{Instant, timeout_at};

use super::accept;
use super::direct;
use super::sess::Sess;
use super::{LinkNode, Node, lock};
use crate::consts::{EXIT_WAIT, Limits, Timing};
use crate::direct::rt::{Direct, DirectCfg};
use crate::error::LinkError;
use crate::netenv::SystemNetEnv;
use crate::session::EndKind;
use crate::session::sleep::SleepWatch;
use crate::traits::{AllowAllPolicy, Clock, ConnPolicy, LocalIdentity, NetEnv, Roster, Signaling};
use crate::transport::Transport;
use crate::transport::quic::QuicEp;
use crate::transport::udp::IfBind;
#[cfg(any(test, feature = "test-hooks"))]
use crate::types::RouteKind;
use crate::types::{AttemptId, ConnDecision, ConnDir, ConnReq, ConnStage, Fpr, NetGenesis, PeerInfo, ServiceReq};
use crate::wire::route::ByeReason;

/// 测试用：包在每条新建承载外面（故障注入）。
#[cfg(any(test, feature = "test-hooks"))]
pub type WrapFn = Arc<dyn Fn(RouteKind, Transport) -> Transport + Send + Sync>;

/// `LinkHost` 的配置。
pub struct HostConfig {
    pub timing: Timing,
    pub limits: Limits,
    /// QUIC 的 UDP 套接字绑哪儿（生产是双栈 `[::]:0`）。`None`（又没给 [`socket`](HostConfig::socket)）= 不开 QUIC，
    /// 也不试直连。
    pub quic_bind: Option<SocketAddr>,
    /// 分流包装层「里面那层」的 UDP 套接字：给了就不按 `quic_bind` 绑，比如测试用 `vnet::VirtualNet` 的。
    pub socket: Option<Arc<dyn quinn::AsyncUdpSocket>>,
    /// 把按 `quic_bind` 绑的 UDP 套接字再绑到这块网卡上（网卡名，`en0`、`eth0`）。
    /// `None`（默认）= 不绑。给了 [`socket`](HostConfig::socket) 的不管它。尽力而为：网卡不在、设不上只记 warn、照常跑；
    /// 网络变化时按名字重新解析网卡号，失效时清除绑定或按 `direct.corp_if_allowlist` 重解析。
    pub bind_if: Option<String>,
    /// 直连：尝试表的常量、STUN 服务器、排除的网卡、企业隧道白名单（`corp_if_allowlist`）。
    pub direct: DirectCfg,
    /// 本端开着直连：关了就不发起尝试，对方的 `cand` 回 `why:"off"`。
    pub direct_enabled: bool,
    /// 网卡列表（`NetEnv`）。`None` = 系统的（OS 路由事件监听 + 每 5 秒兜底轮询）。
    pub net_env: Option<Arc<dyn NetEnv>>,
    /// 连接级策略（[`ConnPolicy`]）。`None`（默认）= [`AllowAllPolicy`]。
    /// 在 Dial、候选交换（`cand`）、Relay 以及入站服务可见性（`allow_service` → `nosvc`）全面强制生效。
    pub policy: Option<Arc<dyn ConnPolicy>>,
    #[cfg(any(test, feature = "test-hooks"))]
    pub wrap: Option<WrapFn>,
}

impl Default for HostConfig {
    fn default() -> Self {
        HostConfig {
            timing: Timing::default(),
            limits: Limits::default(),
            quic_bind: Some(SocketAddr::from(([0u16; 8], 0))),
            socket: None,
            bind_if: None,
            direct: DirectCfg::default(),
            direct_enabled: true,
            net_env: None,
            policy: None,
            #[cfg(any(test, feature = "test-hooks"))]
            wrap: None,
        }
    }
}

/// 会话总数和内存预算（记账）。单独一把**叶子锁**：`accept` 的第 3 步、Dial 占到名额以后的预留都在会话的锁里做，
/// 拿着它时不再拿任何锁（锁的先后见 `sess` 模块）。
#[derive(Default)]
struct Budget {
    used: u64,
    sessions: usize,
    /// 每个对端成员（按 FPR，所有本地身份合起来）的预留（最多总预算的 1/4）。
    per_peer: HashMap<Fpr, u64>,
}

impl Budget {
    fn release(&mut self, peer: &Fpr, n: u64) {
        self.used = self.used.saturating_sub(n);
        if let Some(u) = self.per_peer.get_mut(peer) {
            *u = u.saturating_sub(n);
            if *u == 0 {
                self.per_peer.remove(peer);
            }
        }
    }
}

#[derive(Default)]
pub(crate) struct HostState {
    eph: HashMap<[u8; 32], Instant>,
    eph_order: VecDeque<([u8; 32], Instant)>,
    /// 本地身份表，按 cid。一个 cid 同时只有一个活着的节点（[`LinkHost::add_node`]）。
    pub(crate) nodes: HashMap<String, Weak<Node>>,
    /// `LinkHost::close` 开始了：之后不再加本地身份（加了 close 也关不到它）。
    closed: bool,
    /// 宿主级后台任务句柄（`roster_watch` / `sleep_detector` / `quic_accept_loop` / `direct::events` / `direct::local_ips`）。
    bg_tasks: Vec<tokio::task::JoinHandle<()>>,
    /// QUIC accept 第 3 步：每个来源 IP（[`preauth_key`]）现在有几条 accept 了、还没读完第 1 条的连接。
    prefirst: HashMap<IpAddr, usize>,
    /// QUIC 认证前限流：来源 IP（IPv6 取前 64 位，[`preauth_key`]）→ 最近一分钟的握手时刻。
    preauth: HashMap<IpAddr, VecDeque<Instant>>,
    preauth_lru: VecDeque<IpAddr>,
    /// 整个 `LinkHost` 等确认的握手数。
    pub(crate) hs_pending: usize,
}

/// QUIC 认证前限流的键（`docs/specs/link-protocol.md` §8）：IP，不带端口；IPv4（含 IPv4-mapped）按整个地址，IPv6 按前 64 位。
pub(crate) fn preauth_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let mut o = v6.octets();
            o[8..].fill(0);
            IpAddr::V6(o.into())
        }
        v4 => v4,
    }
}

pub(crate) struct Host {
    pub roster: Arc<dyn Roster>,
    pub clock: Arc<dyn Clock>,
    pub t: Arc<Timing>,
    pub lim: Arc<Limits>,
    pub quic: Option<Arc<QuicEp>>,
    /// 直连的驱动（有 QUIC 才有）：尝试表、STUN、网卡轮询，和分流包装层共享 `Gate`。
    pub direct: Option<Arc<Direct>>,
    /// 本端开着直连（[`HostConfig::direct_enabled`]）。
    pub direct_on: bool,
    /// 网卡列表（「本地 IP 不在了」也看它；有 QUIC 才有）。
    pub env: Option<Arc<dyn NetEnv>>,
    /// 连接级策略（[`HostConfig::policy`]，没给是 [`AllowAllPolicy`]）。
    policy: Arc<dyn ConnPolicy>,
    /// 叫停宿主级后台循环（`prepare_upgrade_drain` 时置 `true`）。
    stop_tx: watch::Sender<bool>,
    st: Mutex<HostState>,
    budget: Mutex<Budget>,
    /// 名册多久没确认过追平了（见 [`super::roster_gate`]）。
    pub(super) roster_age: super::roster_gate::RosterAge,
    #[cfg(any(test, feature = "test-hooks"))]
    wrap: Option<WrapFn>,
    /// 测试：收到的 `cand` 一概不理，扮不支持直连的对端。
    #[cfg(test)]
    pub ignore_cand: std::sync::atomic::AtomicBool,
    /// 测试：收到的 `route` CTRL（`a`、`ok`），按处理的先后记（回归测试看对方发没发、按什么顺序发）。
    #[cfg(test)]
    pub route_ctrls: Mutex<Vec<(AttemptId, bool)>>,
    /// 测试：主控方拨直连，握手完、路由挂上以后先停在这里等测试放行（模拟多线程运行时里拨号协程迟迟没被调度）。
    #[cfg(test)]
    pub dial_pause: Mutex<Option<Arc<tokio::sync::Semaphore>>>,
    /// 测试：主控方拨直连失败的原因（`dial` 返回的错误串），按先后记（回归测试看握手确实走到了挂上前的核对）。
    #[cfg(test)]
    pub dial_errs: Mutex<Vec<String>>,
}

impl Host {
    pub(crate) fn st(&self) -> MutexGuard<'_, HostState> {
        lock(&self.st)
    }

    pub(crate) fn try_st(&self) -> Option<MutexGuard<'_, HostState>> {
        self.st.lock().ok()
    }

    /// 入站服务可见性检查的唯一入口（[`ConnPolicy::allow_service`]，`net` 由这里填）：`false` = 和服务没注册一样回 `nosvc`。
    pub fn conn_allow_service(&self, local_cid: &str, peer: &PeerInfo, service: &str, params: &[u8]) -> bool {
        let req = ServiceReq { net: NetGenesis(self.roster.genesis()), local_cid, peer, service, params };
        self.policy.allow_service(&req)
    }

    /// 连接级策略检查的唯一入口（`net` 由这里按本端名册填，调用方不能填错网）。
    pub fn conn_check(&self, local_cid: &str, peer: &PeerInfo, dir: ConnDir, stage: ConnStage) -> ConnDecision {
        let req = ConnReq { net: NetGenesis(self.roster.genesis()), local_cid, peer, dir, stage };
        self.policy.check(&req)
    }

    /// 给新建的承载套上测试钩子。
    pub fn wrap(&self, t: Transport) -> Transport {
        #[cfg(any(test, feature = "test-hooks"))]
        if let Some(w) = &self.wrap {
            return w(t.kind, t);
        }
        t
    }

    fn budget(&self) -> MutexGuard<'_, Budget> {
        lock(&self.budget)
    }

    /// 每个对端成员的份额（总预算的 1/4，`peer_budget_div` 是 0 就不分份额）。
    fn peer_share(&self) -> u64 {
        match self.lim.peer_budget_div {
            0 => self.lim.budget,
            d => self.lim.budget / d,
        }
    }

    /// 总预算和这个对端的份额都还放得下 `n`；`freed` 是马上要放回、这时不算的那部分（见 [`Host::session_fits`]）。
    fn fits(&self, b: &Budget, peer: &Fpr, n: u64, freed: u64) -> bool {
        let mine = b.per_peer.get(peer).copied().unwrap_or(0);
        b.used.saturating_sub(freed).saturating_add(n) <= self.lim.budget
            && mine.saturating_sub(freed).saturating_add(n) <= self.peer_share()
    }

    /// 会话总数和预算够不够再建一个会话。`replacing`：建成以后马上要结束、会话预留还占着的会话有几个，它们的名额和会话
    /// 预留不算（换了实例号的 `new`：确认之后第 4 条结束对方旧实例的会话）。
    fn session_fits_in(&self, b: &Budget, peer: &Fpr, replacing: usize) -> bool {
        b.sessions.saturating_sub(replacing) < self.lim.sessions_total
            && self.fits(b, peer, self.lim.session_reserve, replacing as u64 * self.lim.session_reserve)
    }

    /// 预留预算（记账），记在对端 `peer` 的份额上（和这个对端的会话、通道的预留都算，不管是谁建的）。
    /// 叶子锁：可以在会话的锁里调。
    pub fn reserve(&self, peer: &Fpr, n: u64) -> bool {
        let mut b = self.budget();
        if !self.fits(&b, peer, n, 0) {
            return false;
        }
        b.used += n;
        *b.per_peer.entry(*peer).or_default() += n;
        true
    }

    pub fn release(&self, peer: &Fpr, n: u64) {
        if let Ok(mut b) = self.budget.lock() {
            b.release(peer, n);
        }
    }

    /// 本端的会话总数、预算（含这个对端的份额）够不够再建一个会话（只查不占）。`replacing` 见 [`Host::session_fits_in`]。
    pub fn session_fits(&self, peer: &Fpr, replacing: usize) -> bool {
        self.session_fits_in(&self.budget(), peer, replacing)
    }

    /// 占一个会话名额和预留（发起方在发第 1 条之前，响应方在确认时），记在对端 `peer` 的份额上。
    pub fn reserve_session(self: &Arc<Self>, peer: &Fpr) -> Option<SessReserve> {
        self.reserve_session_replacing(peer, 0)
    }

    /// 同 [`Host::reserve_session`]，`replacing` 个马上要结束的会话不算（[`Host::session_fits_in`]）。占下以后、那几个会话
    /// 放回之前，这个对端的预留会暂时多出这一份；那之前又确认的 `new` 各再多一份（受握手额度限制，握手第 6 步）。
    pub fn reserve_session_replacing(self: &Arc<Self>, peer: &Fpr, replacing: usize) -> Option<SessReserve> {
        let mut b = self.budget();
        if !self.session_fits_in(&b, peer, replacing) {
            return None;
        }
        b.sessions += 1;
        b.used += self.lim.session_reserve;
        *b.per_peer.entry(*peer).or_default() += self.lim.session_reserve;
        Some(SessReserve { host: self.clone(), peer: *peer, armed: true })
    }

    pub fn release_session(&self, peer: &Fpr) {
        if let Ok(mut b) = self.budget.lock() {
            b.sessions = b.sessions.saturating_sub(1);
            b.release(peer, self.lim.session_reserve);
        }
    }

    /// 和这个对端有关的预留（测试用）。
    #[cfg(test)]
    pub fn peer_used(&self, peer: &Fpr) -> u64 {
        self.budget().per_peer.get(peer).copied().unwrap_or(0)
    }

    /// 第 1 条消息的临时公钥见过没有（握手第 2 步）。
    pub fn eph_seen(&self, e: &[u8; 32]) -> bool {
        let now = Instant::now();
        let mut st = self.st();
        let ttl = self.t.eph_ttl;
        while let Some((k, at)) = st.eph_order.front().copied() {
            if now.saturating_duration_since(at) < ttl {
                break;
            }
            st.eph_order.pop_front();
            if st.eph.get(&k) == Some(&at) {
                st.eph.remove(&k);
            }
        }
        st.eph.contains_key(e)
    }

    /// 确认之后把临时公钥放进缓存（握手确认之后第 3 步；最多 4096 条，满了淘汰最老的）。
    pub fn eph_insert(&self, e: [u8; 32]) {
        let now = Instant::now();
        let mut st = self.st();
        while st.eph.len() >= self.lim.eph_cache {
            let Some((k, at)) = st.eph_order.pop_front() else { break };
            if st.eph.get(&k) == Some(&at) {
                st.eph.remove(&k);
            }
        }
        st.eph.insert(e, now);
        st.eph_order.push_back((e, now));
    }

    pub fn node(&self, cid: &str) -> Option<Arc<Node>> {
        self.st().nodes.get(cid).and_then(Weak::upgrade)
    }

    /// QUIC 认证前限流（`docs/specs/link-protocol.md` §8）：每个来源 IP（IPv6 按 /64，[`preauth_key`]）每分钟 60 次；表最多 1024 个键。
    pub fn preauth_ok(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let win = self.t.rate_window;
        let ip = preauth_key(ip);
        let mut st = self.st();
        if !st.preauth.contains_key(&ip) && st.preauth.len() >= self.lim.quic_preauth_table {
            while let Some(old) = st.preauth_lru.pop_front() {
                if st.preauth.remove(&old).is_some() {
                    break;
                }
            }
        }
        st.preauth_lru.retain(|x| *x != ip);
        st.preauth_lru.push_back(ip);
        let q = st.preauth.entry(ip).or_default();
        while q.front().is_some_and(|t| now.saturating_duration_since(*t) >= win) {
            q.pop_front();
        }
        if q.len() >= self.lim.quic_preauth_per_addr {
            return false;
        }
        q.push_back(now);
        true
    }

    /// QUIC accept 第 3 步：这个来源 IP 同时最多 2 条 accept 了、还没读完第 1 条的连接。
    pub fn prefirst_claim(self: &Arc<Self>, ip: IpAddr) -> Option<PreFirst> {
        let ip = preauth_key(ip);
        let mut st = self.st();
        let n = st.prefirst.entry(ip).or_default();
        if *n >= self.lim.quic_prefirst_per_ip {
            return None;
        }
        *n += 1;
        Some(PreFirst { host: self.clone(), ip })
    }

    pub(crate) fn all_nodes(&self) -> Vec<Arc<Node>> {
        self.st().nodes.values().filter_map(Weak::upgrade).collect()
    }

    /// 从宿主节点表安全摘除指定身份（不使用 `into_inner()`，锁中毒时 fail-closed 忽略）。
    pub(crate) fn unregister_node(&self, cid: &str, me: &Arc<Node>) {
        if let Ok(mut st) = self.st.lock()
            && st.nodes.get(cid).is_some_and(|w| std::ptr::eq(w.as_ptr(), Arc::as_ptr(me)))
        {
            st.nodes.remove(cid);
        }
    }

    /// 测试用：这个 IP 现在在认证前限流的窗口里记了几次、占着几个「还没读完第 1 条」的名额。
    #[cfg(test)]
    pub fn accept_counts(&self, ip: IpAddr) -> (usize, usize) {
        let ip = preauth_key(ip);
        let st = self.st();
        (st.preauth.get(&ip).map_or(0, |q| q.len()), st.prefirst.get(&ip).copied().unwrap_or(0))
    }
}

/// 一张网的 Link 宿主（per-net `LinkHost`）。
#[derive(Clone)]
pub struct LinkHost {
    pub(crate) inner: Arc<Host>,
}

impl LinkHost {
    /// 建 Link（要在 tokio 运行时里调）：开 QUIC endpoint 和直连的驱动（配置了的话）、名册监视、睡眠检测。
    pub fn new(roster: Arc<dyn Roster>, clock: Arc<dyn Clock>, cfg: HostConfig) -> std::io::Result<LinkHost> {
        let lim = Arc::new(cfg.limits);
        let mut bind = None;
        let inner: Option<Arc<dyn quinn::AsyncUdpSocket>> = match (cfg.socket, cfg.quic_bind) {
            (Some(s), _) => {
                if let Some(n) = &cfg.bind_if {
                    tracing::warn!(ifname = %n, "link: bind-if ignored: HostConfig::socket given");
                }
                Some(s)
            }
            (None, Some(addr)) => {
                let sock = crate::transport::udp::bind(addr)?;
                bind = cfg.bind_if.as_deref().and_then(|n| IfBind::with_allowlist(n, &sock, &cfg.direct.corp_if_allowlist)).map(Arc::new);
                Some(quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, sock)?)
            }
            (None, None) => None,
        };
        let poll_every = cfg.direct.poll_every;
        let (quic, direct, env, events) = match inner {
            Some(inner) => {
                let env: Arc<dyn NetEnv> = match cfg.net_env {
                    Some(e) => e,
                    None => SystemNetEnv::new(crate::netenv::POLL_EVERY),
                };
                let addrs = env.addrs();
                // 第一次绑网卡在发任何包（STUN、探测）之前；之后由直连的驱动每次读网卡时重新解析
                if let (Some(b), Ok(a)) = (&bind, &addrs) {
                    b.refresh(a);
                }
                let gate = cfg.direct.gate(addrs.as_deref().unwrap_or_default());
                // 读不到网卡：过滤里还没有本机地址集合，第一次读成功之前不发起尝试、对方的 `cand` 回 `off`
                if addrs.is_err() {
                    gate.mark_local_unknown();
                }
                let ep = Arc::new(QuicEp::with_gate(inner, &lim, gate.clone(), &cfg.direct)?);
                let side = ep.take_side().ok_or_else(|| std::io::Error::other("side queues taken"))?;
                let (d, rx) = Direct::start(gate, ep.socket.clone(), side, env.clone(), cfg.direct, bind);
                (Some(ep), Some(Arc::new(d)), Some(env), Some(rx))
            }
            None => (None, None, None, None),
        };
        let (stop_tx, _) = watch::channel(false);
        let host = Arc::new(Host {
            roster,
            clock,
            t: Arc::new(cfg.timing),
            lim,
            quic,
            direct,
            direct_on: cfg.direct_enabled,
            env,
            policy: cfg.policy.unwrap_or_else(|| Arc::new(AllowAllPolicy)),
            stop_tx: stop_tx.clone(),
            st: Mutex::new(HostState::default()),
            budget: Mutex::new(Budget::default()),
            roster_age: Default::default(),
            #[cfg(any(test, feature = "test-hooks"))]
            wrap: cfg.wrap,
            #[cfg(test)]
            ignore_cand: Default::default(),
            #[cfg(test)]
            route_ctrls: Default::default(),
            #[cfg(test)]
            dial_pause: Default::default(),
            #[cfg(test)]
            dial_errs: Default::default(),
        });
        let mut bg_tasks = Vec::with_capacity(5);
        bg_tasks.push(spawn_host_task(&stop_tx, roster_watch(Arc::downgrade(&host), host.roster.changes())));
        bg_tasks.push(spawn_host_task(&stop_tx, sleep_detector(Arc::downgrade(&host))));
        if host.quic.is_some() {
            bg_tasks.push(spawn_host_task(&stop_tx, accept::quic_accept_loop(Arc::downgrade(&host))));
        }
        if let Some(rx) = events {
            bg_tasks.push(spawn_host_task(&stop_tx, direct::events(Arc::downgrade(&host), rx)));
            bg_tasks.push(spawn_host_task(&stop_tx, direct::local_ips(Arc::downgrade(&host), poll_every)));
        }
        if let Ok(mut st) = host.st.lock() {
            st.bg_tasks = bg_tasks;
        }
        Ok(LinkHost { inner: host })
    }

    /// 加一个本地身份，只接一台 Hub（或没有 Hub）：[`add_node_hubs`](Self::add_node_hubs) 的薄委托。
    pub fn add_node(&self, id: Arc<dyn LocalIdentity>, signaling: Option<Arc<dyn Signaling>>) -> Result<LinkNode, LinkError> {
        self.add_node_hubs(id, signaling.into_iter().collect())
    }

    /// 加一个本地身份，接一组 Hub（每台 Hub 一个 [`Signaling`]，按 [`Signaling::hub_meta`] 的 `hub_id` 区分；空 = 没有 Hub）。
    /// 同一组里 `hub_id` 重复的报 [`LinkError::DuplicateHub`]，什么都不改。
    ///
    /// 每台 Hub 各自独立起信令接收循环、独立 `HubGate` / `WhoPacer` / `who` 缓存与按 Hub 退避，并共同参与共同 Hub 选路。
    pub fn add_node_hubs(&self, id: Arc<dyn LocalIdentity>, signalings: Vec<Arc<dyn Signaling>>) -> Result<LinkNode, LinkError> {
        let mut seen: Vec<String> = Vec::with_capacity(signalings.len());
        for s in &signalings {
            let hub = s.hub_meta().hub_id;
            if seen.contains(&hub) {
                return Err(LinkError::DuplicateHub);
            }
            seen.push(hub);
        }
        let cid = id.cid().to_owned();
        let node = Node::new(self.inner.clone(), id);
        // 查和插在同一把锁里：并发加同一个 cid 也只有一个成功。只看强引用数、不 upgrade
        let refused = {
            let mut st = self.inner.st();
            if st.closed {
                Some(LinkError::HostClosed)
            } else if st.nodes.get(&cid).is_some_and(|w| w.strong_count() > 0) {
                Some(LinkError::DuplicateIdentity)
            } else {
                st.nodes.insert(cid, Arc::downgrade(&node));
                None
            }
        };
        if let Some(e) = refused {
            return Err(e);
        }
        for (hub_id, sig) in seen.into_iter().zip(signalings) {
            node.attach_hub(hub_id, sig);
        }
        Ok(LinkNode::from_arc(node))
    }

    /// QUIC 套接字的本地地址。
    pub fn quic_addr(&self) -> Option<SocketAddr> {
        self.inner.quic.as_ref().and_then(|q| q.local_addr().ok())
    }

    /// UDP 套接字现在绑着的网卡（名字、网卡号）；没配 [`HostConfig::bind_if`]、没绑上是 `None`。
    pub fn bound_if(&self) -> Option<(String, u32)> {
        self.inner.direct.as_ref().and_then(|d| d.bound_if())
    }

    /// QUIC 分流的计数（测试代替抓包）。
    pub fn quic_stats(&self) -> Option<Arc<crate::transport::udp::DemuxStats>> {
        self.inner.quic.as_ref().map(|q| q.stats.clone())
    }

    /// 预算用了多少、会话总数（测试用）。
    pub fn usage(&self) -> (u64, usize) {
        let b = self.inner.budget();
        (b.used, b.sessions)
    }

    /// 宿主进程正常退出：关掉所有本地身份，所有本地身份一起等，最多 2 秒。
    /// 关了以后不能再 [`add_node`](Self::add_node)。
    pub async fn close(&self) {
        let nodes: Vec<Arc<Node>> = {
            let mut st = self.inner.st();
            st.closed = true;
            st.nodes.values().filter_map(Weak::upgrade).collect()
        };
        let mut all = Vec::new();
        let mut sigs = Vec::new();
        for n in nodes {
            all.extend(n.begin_close());
            sigs.extend(n.take_sig_tasks());
        }
        let release = async {
            if let Some(d) = &self.inner.direct {
                d.release().await;
            }
        };
        tokio::join!(wait_closed(all, sigs), release);
    }

    /// 平滑升级排空：以 [`BYE_REASON_UPGRADE`](crate::consts::BYE_REASON_UPGRADE) 优雅关闭所有本地身份下的活跃会话、
    /// 刷空在途帧、释放端口映射、关闭 QUIC 端点并干净停止全部宿主/节点后台任务，全程严格受 `timeout` 上界约束。
    /// 排空开始后不能再 [`add_node`](Self::add_node)；锁中毒时 fail-closed 不 panic。
    pub async fn prepare_upgrade_drain(&self, timeout: Duration) {
        let (graceful_deadline, node_deadline, final_deadline) = drain_deadlines(timeout);
        let nodes: Vec<Arc<Node>> = match self.inner.st.lock() {
            Ok(mut st) => {
                st.closed = true;
                let live = st.nodes.values().filter_map(Weak::upgrade).collect();
                st.nodes.clear();
                live
            }
            Err(_) => {
                tracing::error!("link: host state lock poisoned during upgrade drain");
                Vec::new()
            }
        };
        let mut all = Vec::new();
        let mut sigs = Vec::new();
        for n in nodes {
            all.extend(n.begin_upgrade_drain());
            sigs.extend(n.take_sig_tasks_safe());
        }
        let release = async {
            if let Some(d) = &self.inner.direct {
                let _ = timeout_at(node_deadline, d.release()).await;
            }
        };
        tokio::join!(wait_upgrade_drained(all, sigs, graceful_deadline, node_deadline, node_deadline), release);
        let _ = self.inner.stop_tx.send(true);
        if let Some(q) = &self.inner.quic {
            q.endpoint.close(0u32.into(), b"");
        }
        let bg_tasks = match self.inner.st.lock() {
            Ok(mut st) => std::mem::take(&mut st.bg_tasks),
            Err(_) => Vec::new(),
        };
        for h in bg_tasks {
            let abort = h.abort_handle();
            if timeout_at(final_deadline, h).await.is_err() {
                abort.abort();
            }
        }
    }

    /// 直连这一层的诊断快照（只读）：映射随不随目的地变、端口映射的状态、路由出口与最近一次网络变化原因。
    pub fn direct_snapshot(&self) -> Option<crate::direct::rt::DirectSnapshot> {
        self.inner.direct.as_ref().map(|d| d.snapshot())
    }
}

/// QUIC 连接占着的「accept 了、还没读完第 1 条」的名额（[`Host::prefirst_claim`]）。
pub(crate) struct PreFirst {
    host: Arc<Host>,
    ip: IpAddr,
}

impl Drop for PreFirst {
    fn drop(&mut self) {
        if let Some(mut st) = self.host.try_st()
            && let Some(n) = st.prefirst.get_mut(&self.ip)
        {
            *n = n.saturating_sub(1);
            if *n == 0 {
                st.prefirst.remove(&self.ip);
            }
        }
    }
}

/// QUIC 连接在尝试名下占着的「读完第 1 条、还没挂上」的名额（`AttemptTable::quic_admit`）：握手走完就放回。
pub(crate) struct AttemptHold {
    pub direct: Arc<Direct>,
    pub a: AttemptId,
}

impl Drop for AttemptHold {
    fn drop(&mut self) {
        if let Ok(mut t) = self.direct.gate().table.lock() {
            t.quic_release(&self.a);
        }
    }
}

/// 一个「等确认的握手」：读完第 1 条、过了第 1 步，到确认、被拒或者断开为止。drop 时放回。
pub(crate) struct HsPending {
    pub(super) node: Arc<Node>,
    pub(super) peer: Fpr,
}

impl Drop for HsPending {
    fn drop(&mut self) {
        if let Some(mut st) = self.node.try_st()
            && let Some(n) = st.hs_pending.get_mut(&self.peer)
        {
            *n = n.saturating_sub(1);
            if *n == 0 {
                st.hs_pending.remove(&self.peer);
            }
        }
        if let Some(mut hst) = self.node.host.try_st() {
            hst.hs_pending = hst.hs_pending.saturating_sub(1);
        }
    }
}

/// 会话预留的守卫（[`Host::reserve_session`]）。
pub(crate) struct SessReserve {
    host: Arc<Host>,
    peer: Fpr,
    armed: bool,
}

impl SessReserve {
    /// 会话登记了：预留交给这个会话（记在它身上），之后由它的 `Effect::Ended` 释放。
    pub fn hand_over(mut self, s: &Sess) {
        s.reserved.store(true, Ordering::SeqCst);
        self.armed = false;
    }
}

impl Drop for SessReserve {
    fn drop(&mut self) {
        if self.armed {
            self.host.release_session(&self.peer);
        }
    }
}

/// [`Node::register`] 没成。
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum RegErr {
    /// 没登记：表里已经有这个（对端 FPR，`sess`）的会话（BYE `lost`），或者这一对的会话满了（BYE `busy`）。
    Refused(ByeReason),
    /// 登记了，登记以后的复核不过、当场结束了，带结束的原因。
    Ended(EndKind),
}

/// 进程退出：等这些会话的路由都关完（BYE `lost` 写出、等对方关），最多 2 秒，到点直接返回。
async fn wait_routes_gone(ss: Vec<Arc<Sess>>) {
    let deadline = Instant::now() + EXIT_WAIT;
    while Instant::now() < deadline && ss.iter().any(|s| s.lock().route_count() > 0) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// 关本地身份（[`LinkNode::close`]、[`LinkHost::close`]）：等路由关完，再等所有 Hub 的收信令协程停下、放掉接收端，一共最多 2 秒。
pub(crate) async fn wait_closed(ss: Vec<Arc<Sess>>, sigs: Vec<tokio::task::JoinHandle<()>>) {
    let deadline = Instant::now() + EXIT_WAIT;
    wait_routes_gone(ss).await;
    for h in sigs {
        let _ = timeout_at(deadline, h).await;
    }
}

/// 单次升级排空允许的最大超时上界（防 `Duration::MAX` 造成 `Instant` 加法溢出）。
const MAX_DRAIN_TIMEOUT: Duration = Duration::from_secs(86_400);

/// 计算升级排空三段截止时刻：`graceful_deadline`（等双向 `END` 优雅收尾）、`node_deadline`（兜底刷空路由与节点任务）、
/// `final_deadline`（宿主后台任务收尾总上界）。
pub(crate) fn drain_deadlines(timeout: Duration) -> (Instant, Instant, Instant) {
    let bounded = timeout.min(MAX_DRAIN_TIMEOUT);
    let start = Instant::now();
    let final_deadline = start.checked_add(bounded).unwrap_or(start);
    let graceful = start.checked_add((bounded * 3) / 4).unwrap_or(start);
    let tail_reserve = Duration::from_millis(10).min(bounded / 8);
    let node_deadline = final_deadline.checked_sub(tail_reserve).unwrap_or(start);
    (graceful.min(node_deadline), node_deadline, final_deadline)
}

fn spawn_host_task<F>(stop_tx: &watch::Sender<bool>, fut: F) -> tokio::task::JoinHandle<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let mut stop_rx = stop_tx.subscribe();
    tokio::spawn(async move {
        if *stop_rx.borrow() {
            return;
        }
        tokio::select! {
            biased;
            _ = stop_rx.changed() => {}
            () = fut => {}
        }
    })
}

/// 平滑升级排空等待：先等活跃会话完成 `END("upgrade")` + `BYE("close")` 并释放会话预留；
/// 若到 `graceful_deadline` 仍有对端失联未收尾的会话，转为 `EndKind::Exit` 刷出 `BYE` 后在 `routes_deadline` 内收口，
/// 最后在 `final_deadline` 内等待所有 Hub 收信令/监控任务退出。
pub(crate) async fn wait_upgrade_drained(
    ss: Vec<Arc<Sess>>,
    sigs: Vec<tokio::task::JoinHandle<()>>,
    graceful_deadline: Instant,
    routes_deadline: Instant,
    final_deadline: Instant,
) {
    while Instant::now() < graceful_deadline
        && ss.iter().any(|s| s.reserved.load(Ordering::SeqCst) || s.core.lock().is_ok_and(|c| !c.is_ended() || c.route_count() > 0))
    {
        let next = (Instant::now() + Duration::from_millis(5)).min(graceful_deadline);
        tokio::time::sleep_until(next).await;
    }
    let now = Instant::now();
    for s in &ss {
        if let Ok(mut c) = s.core.lock()
            && !c.is_ended()
        {
            c.end(EndKind::Exit, now);
            drop(c);
            s.driver.notify_one();
        }
    }
    while Instant::now() < routes_deadline
        && ss.iter().any(|s| s.reserved.load(Ordering::SeqCst) || s.core.lock().is_ok_and(|c| c.route_count() > 0))
    {
        let next = (Instant::now() + Duration::from_millis(5)).min(routes_deadline);
        tokio::time::sleep_until(next).await;
    }
    for h in sigs {
        let abort = h.abort_handle();
        if timeout_at(final_deadline, h).await.is_err() {
            abort.abort();
        }
    }
}

/// 名册变了：按当前名册全量重新核对。
async fn roster_watch(host: Weak<Host>, mut rx: watch::Receiver<u64>) {
    rx.mark_changed();
    loop {
        if rx.changed().await.is_err() {
            return;
        }
        let Some(h) = host.upgrade() else { return };
        h.observe_roster_age();
        for n in h.all_nodes() {
            n.recheck_roster();
        }
    }
}

/// 睡眠检测：整个 `LinkHost` 一份 [`SleepWatch`]，每秒兜底比一次，顺带给新会话装上。
async fn sleep_detector(host: Weak<Host>) {
    let Some(h) = host.upgrade() else { return };
    let watch = SleepWatch::new(h.clock.clone(), h.t.sleep_jump, Instant::now());
    let mut wakes = watch.wakes();
    drop(h);
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let Some(h) = host.upgrade() else { return };
        let now = Instant::now();
        for n in h.all_nodes() {
            for s in n.sessions() {
                s.lock().set_sleep_watch(watch.clone());
            }
        }
        watch.check(now);
        for n in h.all_nodes() {
            for s in n.sessions() {
                s.lock().sleep_sync(now);
            }
        }
        if wakes.has_changed().unwrap_or(false) {
            wakes.borrow_and_update();
            for n in h.all_nodes() {
                n.hub_refresh();
            }
            if let Some(d) = &h.direct {
                d.on_wake();
            }
        }
    }
}

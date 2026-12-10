//! `VirtualNet`：内存里的 UDP 网络（在进程内测直连用），加上 RFC 4787 的
//! NAT 模拟和假 STUN 服务器。只在测试和 `feature = "test-hooks"` 里编，生产构建里没有。
//!
//! # 模型
//!
//! - **区域**（[`ZoneId`]）：一个地址空间。[`VirtualNet::public`] 是根（「公网」）；[`VirtualNet::add_nat`] 在某个区域里
//!   放一个 NAT，返回 NAT 里面的新区域；[`VirtualNet::add_firewall`] 放一个只过滤、不改写地址和端口的有状态防火墙（比如
//!   IPv6 家庭路由器的 CPE 防火墙）。NAT 里面还能再放 NAT（两层 NAT、运营商 NAT）。不同区域可以用同样的私网地址，互不相干
//!   （两家都是 `192.168.1.2`）。
//! - **机器**（[`HostId`]）：有一个或几个网卡地址，每个地址属于一个区域（双栈机器常见的是 IPv4 在 NAT 后面、IPv6 在公网或有状态
//!   防火墙后面）。套接字绑在机器上（[`VirtualNet::bind`]）：绑通配地址就收发所有网卡地址。注意：通配套接字不指定 `src_ip` 时，
//!   默认源地址直接取「目的地址族的第一个网卡地址」（真机内核是按路由表选的），多宿主用例的结果取决于加网卡的顺序。
//!   网卡地址能在运行中加、减（换网络、换热点）。
//! - **路由**：包在发送方的区域里找目的地址：是本区域的网卡地址就直接到；是本区域里某个 NAT / 防火墙管着的地址，就经它
//!   往里（映射、过滤）；都不是就经本区域的 NAT / 防火墙往外（映射、改写来源，防火墙不改写）再在上一层找；根区域里找不到就丢。
//!   内部往 NAT 自己的主外部地址发是回流（hairpin），NAT 支持才转回来（往 `nat_add_exit` 配的辅助出口地址发不走回流，见
//!   `nat` 模块文档的三处边界）。
//! - **链路**：每个网卡地址有上行、下行两条链路（[`LinkCfg`]：延迟、丢包、黑洞、限速），另外可以按（发送方机器，目的 IP）
//!   设路径规则（[`VirtualNet::set_path`]，比如只黑洞 A 到 B 这一个方向）。都能在运行中改。限速有 policer 和有界 FIFO
//!   （按字节或按时长）两种排队模型。另外每台机器可以有一条**接入链路**（[`VirtualNet::set_access`]）：
//!   这台机器的 UDP 和经 Hub 的 Relay（[`relay_wrap`]）共用的上行，见 `access` 模块。
//! - **时间**：一个包在发送方上行（和路径规则）上走完的那一刻过 NAT（映射、过滤都按这一刻算），再走接收方的下行。
//!   所有计时都是 tokio 的 `Instant`，事件由一个后台任务按时间顺序处理：能和 `tokio::time::pause()` 一起用
//!   （测试 `#[tokio::test(start_paused = true)]`），延迟是精确的，空闲时自动跳到下一个事件。
//!
//! # 假地址
//!
//! 只允许下列假地址段（测试规定的段，加上几段同样过得了候选过滤、或者本来就该被过滤掉的私有段），写错了直接 panic：
//! 局域网 `10/8`、`172.16/12`、`192.168/16`，运营商 NAT 内部 `100.64/10`（候选不报，测两层 NAT 用），
//! 公网用文档地址 `192.0.2/24`、`198.51.100/24`、`203.0.113/24`、`2001:db8::/32`，IPv6 局域网 ULA `fc00::/7`。
//! 回环、链路本地、真的公网地址都不行：测试走的就是生产的候选规则，不用放宽。
//!
//! # 用法
//!
//! ```ignore
//! let net = VirtualNet::new();                                   // 要在 tokio 运行时里建（起事件任务）
//! let wan = net.public();
//! let home = net.add_nat(wan, ip("203.0.113.10"), NatConfig::port_restricted());
//! let a = net.add_host("a", &[(home, ip("192.168.1.2"))]);
//! let b = net.add_host("b", &[(wan, ip("198.51.100.7"))]);
//! net.set_uplink(a, LinkCfg::delay(ms(20)).fifo_bytes(1_000_000, 64 * 1024));
//! let sa = net.bind(a, "[::]:0".parse()?)?;                      // Arc<VSocket>：quinn 的 AsyncUdpSocket
//! let ep = QuicEp::with_socket(sa.clone(), &Limits::default())?; // 或者 sa.send_to(...) / sa.recv().await 手工收发
//! let stun = FakeStun::spawn(&net, b, "198.51.100.7:3478".parse()?, None)?;
//! ```

pub mod access;
pub mod link;
pub mod nat;
pub mod portmap;
mod socket;
pub mod stun_server;

#[cfg(test)]
mod tests;

pub use access::{AccessStats, relay_wrap};
pub use link::{DropReason, LinkCfg, Queue, Rate};
pub use nat::{Filtering, Mapping, NatConfig, NatMapping, NatStats, PortAlloc};
pub use socket::{Datagram, SockOpts, SockStats, VSocket};
pub use stun_server::{FakeStun, StunFault, StunOutcome, stun_query};

use bytes::Bytes;
use quinn::udp::EcnCodepoint;
use rand::rngs::SmallRng;
use rand::{RngExt, SeedableRng};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap, HashMap};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use tokio::sync::{Notify, watch};
use tokio::time::Instant;

use link::LinkState;
use nat::Nat;
use socket::SockShared;

/// 一个地址空间（根区域，或者某个 NAT 里面）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ZoneId(usize);

/// 一台机器。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HostId(usize);

/// 计数（测试看「哪些到了、哪些为什么没到」）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetStats {
    /// 发出去的数据报（过了发送方上行的）。
    pub sent: u64,
    /// 放进了接收队列的。
    pub delivered: u64,
    /// 丢掉的，按原因。
    pub dropped: BTreeMap<DropReason, u64>,
}

impl NetStats {
    pub fn dropped(&self, r: DropReason) -> u64 {
        self.dropped.get(&r).copied().unwrap_or(0)
    }
}

/// 内存里的 UDP 网络。克隆是同一个网络的句柄。
#[derive(Clone)]
pub struct VirtualNet {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for VirtualNet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VirtualNet").finish_non_exhaustive()
    }
}

pub(crate) struct Inner {
    st: Mutex<State>,
    wake: Arc<Notify>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        // 叫醒事件任务，让它发现网络没了、退出
        self.wake.notify_one();
    }
}

struct Zone {
    parent: Option<ZoneId>,
    nat: Option<Nat>,
    /// 本区域的网卡地址 → 机器。
    ifaces: HashMap<IpAddr, HostId>,
    /// 本区域里的 NAT：外部地址 → NAT 里面的区域。
    child_nats: HashMap<IpAddr, ZoneId>,
}

struct Iface {
    zone: ZoneId,
    ip: IpAddr,
    up: LinkState,
    down: LinkState,
}

struct Host {
    name: String,
    ifaces: Vec<Iface>,
    /// 明细路由（前缀，前缀长度，走哪块本地网卡的 IP），模拟分流 VPN 把特定目标引到第二块网卡。
    routes: Vec<(IpAddr, u8, IpAddr)>,
    /// 网卡地址变了（`net_env` 的通知）。
    env: watch::Sender<u64>,
    /// 接入链路（[`VirtualNet::set_access`]）：UDP 和 Relay 共用的上行。
    access: Option<access::Access>,
}

struct Slot {
    bind_ip: IpAddr,
    v6only: bool,
    id: u64,
    shared: Arc<SockShared>,
}

struct Ev {
    at: Instant,
    seq: u64,
    kind: EvKind,
}

enum EvKind {
    /// 走完了发送方的上行：这一刻走路由（NAT 的映射、过滤都在这一刻）。
    Route { zone: ZoneId, src: SocketAddr, dst: SocketAddr, data: Bytes, ecn: Option<EcnCodepoint> },
    /// 走完了接收方的下行：放进套接字。
    Deliver { host: HostId, src: SocketAddr, dst: SocketAddr, data: Bytes, ecn: Option<EcnCodepoint> },
}

impl PartialEq for Ev {
    fn eq(&self, o: &Self) -> bool {
        (self.at, self.seq) == (o.at, o.seq)
    }
}
impl Eq for Ev {}
impl PartialOrd for Ev {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}
impl Ord for Ev {
    /// 反过来比：`BinaryHeap` 是大顶堆，最早的（同一时刻先进来的）排最上面。
    fn cmp(&self, o: &Self) -> Ordering {
        (o.at, o.seq).cmp(&(self.at, self.seq))
    }
}

struct State {
    zones: Vec<Zone>,
    hosts: Vec<Host>,
    socks: HashMap<(HostId, u16), Slot>,
    paths: HashMap<(HostId, IpAddr), LinkState>,
    events: BinaryHeap<Ev>,
    seq: u64,
    rng: SmallRng,
    stats: NetStats,
    /// IP 层的 MTU（默认 1500）：UDP 载荷最多 MTU − 28（IPv4）/ − 48（IPv6），超了丢。
    mtu: usize,
    next_port: u16,
    next_sock: u64,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().expect("vnet 状态锁已中毒")
}

fn canonical(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(a.ip().to_canonical(), a.port())
}

fn hdr(ip: &IpAddr) -> usize {
    if ip.is_ipv4() { 28 } else { 48 }
}

/// 允许的假地址段（见模块文档）。
fn check_test_addr(ip: IpAddr) {
    let ok = match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            o[0] == 10
                || (o[0] == 172 && (16..32).contains(&o[1]))
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 100 && (64..128).contains(&o[1]))
                || (o[0] == 192 && o[1] == 0 && o[2] == 2)
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || (o[0] == 198 && o[1] == 51 && o[2] == 100)
                || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            (s[0] == 0x2001 && s[1] == 0x0db8) || s[0] & 0xfe00 == 0xfc00
        }
    };
    assert!(ok, "VirtualNet 只用允许的假地址段（10/8、172.16/12、192.168/16、100.64/10、文档地址、2001:db8::/32、ULA），不能用 {ip}");
}

impl Default for VirtualNet {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtualNet {
    /// 新建一个网络（随机数种子 0：丢包、随机端口都是确定的）。要在 tokio 运行时里调。
    pub fn new() -> VirtualNet {
        Self::with_seed(0)
    }

    /// 指定随机数种子。
    pub fn with_seed(seed: u64) -> VirtualNet {
        let root = Zone { parent: None, nat: None, ifaces: HashMap::new(), child_nats: HashMap::new() };
        let st = State {
            zones: vec![root],
            hosts: Vec::new(),
            socks: HashMap::new(),
            paths: HashMap::new(),
            events: BinaryHeap::new(),
            seq: 0,
            rng: SmallRng::seed_from_u64(seed),
            stats: NetStats::default(),
            mtu: 1500,
            next_port: 40000,
            next_sock: 0,
        };
        let wake = Arc::new(Notify::new());
        let inner = Arc::new(Inner { st: Mutex::new(st), wake: wake.clone() });
        tokio::spawn(driver(Arc::downgrade(&inner), wake));
        VirtualNet { inner }
    }

    fn st(&self) -> MutexGuard<'_, State> {
        lock(&self.inner.st)
    }

    /// 根区域（「公网」）。
    pub fn public(&self) -> ZoneId {
        ZoneId(0)
    }

    /// 改 MTU（IP 层，默认 1500）。
    pub fn set_mtu(&self, mtu: usize) {
        self.st().mtu = mtu.max(68);
    }

    /// 在区域 `parent` 里放一个 NAT，外部地址 `external_ip`（属于 `parent`）。返回 NAT 里面的新区域。
    pub fn add_nat(&self, parent: ZoneId, external_ip: IpAddr, mut cfg: NatConfig) -> ZoneId {
        check_test_addr(external_ip);
        cfg.firewall = false;
        let mut st = self.st();
        let id = ZoneId(st.zones.len());
        let p = &mut st.zones[parent.0];
        assert!(!p.ifaces.contains_key(&external_ip) && !p.child_nats.contains_key(&external_ip), "{external_ip} 在这个区域里已经有了");
        p.child_nats.insert(external_ip, id);
        st.zones.push(Zone {
            parent: Some(parent),
            nat: Some(Nat::new(cfg, external_ip)),
            ifaces: HashMap::new(),
            child_nats: HashMap::new(),
        });
        id
    }

    /// 在区域 `parent` 里放一个「只过滤、不改写」的有状态防火墙（比如 IPv6 家庭路由器的 CPE 防火墙，[`NatConfig::firewall`]），
    /// 返回防火墙里面的新区域。加进这个区域的网卡地址在区域内直通，从 `parent` 往里过有状态过滤、往外建状态且不改写源地址和端口。
    pub fn add_firewall(&self, parent: ZoneId, mut cfg: NatConfig) -> ZoneId {
        cfg.firewall = true;
        cfg.mapping = Mapping::EndpointIndependent;
        let mut st = self.st();
        assert!(parent.0 < st.zones.len(), "parent 不存在");
        let id = ZoneId(st.zones.len());
        let dummy = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        st.zones.push(Zone { parent: Some(parent), nat: Some(Nat::new(cfg, dummy)), ifaces: HashMap::new(), child_nats: HashMap::new() });
        id
    }

    /// 加一台机器。`ifaces` 是它的网卡地址（区域，地址）；通配套接字不指定 `src_ip` 时取同目的地址族的第一个网卡地址当默认源地址
    /// （多宿主用例注意加网卡的顺序）。
    pub fn add_host(&self, name: &str, ifaces: &[(ZoneId, IpAddr)]) -> HostId {
        let id = {
            let mut st = self.st();
            let id = HostId(st.hosts.len());
            st.hosts.push(Host { name: name.to_owned(), ifaces: Vec::new(), routes: Vec::new(), env: watch::channel(0).0, access: None });
            id
        };
        for &(z, ip) in ifaces {
            self.add_iface(id, z, ip);
        }
        id
    }

    /// 给机器加一个网卡地址（链路条件是理想的，要的话再 `set_iface_link`）。
    pub fn add_iface(&self, host: HostId, zone: ZoneId, ip: IpAddr) {
        check_test_addr(ip);
        let mut st = self.st();
        let fw_parent = st.zones[zone.0].nat.as_ref().is_some_and(|n| n.cfg.firewall).then_some(st.zones[zone.0].parent).flatten();
        if let Some(parent) = fw_parent {
            let p = &st.zones[parent.0];
            assert!(!p.ifaces.contains_key(&ip) && !p.child_nats.contains_key(&ip), "{ip} 在父区域里已经有了");
        }
        let z = &mut st.zones[zone.0];
        assert!(!z.ifaces.contains_key(&ip) && !z.child_nats.contains_key(&ip), "{ip} 在这个区域里已经有了");
        z.ifaces.insert(ip, host);
        if let Some(parent) = fw_parent {
            st.zones[parent.0].child_nats.insert(ip, zone);
        }
        let h = &mut st.hosts[host.0];
        h.ifaces.push(Iface { zone, ip, up: LinkState::new(LinkCfg::default()), down: LinkState::new(LinkCfg::default()) });
        h.env.send_modify(|v| *v += 1);
    }

    /// 拿掉机器的一个网卡地址（换网络）。绑在这个地址上的套接字之后发不出去、也收不到；绑通配地址的照常用剩下的地址。
    pub fn remove_iface(&self, host: HostId, ip: IpAddr) {
        let mut st = self.st();
        let h = &mut st.hosts[host.0];
        let Some(i) = h.ifaces.iter().position(|x| x.ip == ip) else { return };
        let zone = h.ifaces.remove(i).zone;
        h.env.send_modify(|v| *v += 1);
        st.zones[zone.0].ifaces.remove(&ip);
        let fw_parent = st.zones[zone.0].nat.as_ref().is_some_and(|n| n.cfg.firewall).then_some(st.zones[zone.0].parent).flatten();
        if let Some(parent) = fw_parent {
            if let Some(nat) = st.zones[zone.0].nat.as_mut() {
                nat.remove_internal_ip(ip);
            }
            st.zones[parent.0].child_nats.remove(&ip);
        }
    }

    /// 机器现在的网卡地址。
    pub fn host_ips(&self, host: HostId) -> Vec<IpAddr> {
        self.st().hosts[host.0].ifaces.iter().map(|i| i.ip).collect()
    }

    /// 机器所有网卡地址的上行。
    pub fn set_uplink(&self, host: HostId, cfg: LinkCfg) {
        for i in &mut self.st().hosts[host.0].ifaces {
            i.up.set(cfg.clone());
        }
    }

    /// 机器所有网卡地址的下行。
    pub fn set_downlink(&self, host: HostId, cfg: LinkCfg) {
        for i in &mut self.st().hosts[host.0].ifaces {
            i.down.set(cfg.clone());
        }
    }

    /// 一个网卡地址的上行和下行。
    pub fn set_iface_link(&self, host: HostId, ip: IpAddr, up: LinkCfg, down: LinkCfg) {
        let mut st = self.st();
        let i = st.hosts[host.0].ifaces.iter_mut().find(|i| i.ip == ip).expect("没有这个网卡地址");
        i.up.set(up);
        i.down.set(down);
    }

    /// 路径规则：`host` 发往 `to`（发送方填的目的 IP，NAT 改写之前）的包，过了上行以后再过这条链路。`None` = 去掉。
    /// 只设一个方向就是单向（黑洞「A 到 B」，B 到 A 照常）。
    pub fn set_path(&self, host: HostId, to: IpAddr, cfg: Option<LinkCfg>) {
        let mut st = self.st();
        let key = (host, to.to_canonical());
        match cfg {
            None => {
                st.paths.remove(&key);
            }
            Some(c) => match st.paths.get_mut(&key) {
                Some(l) => l.set(c),
                None => {
                    st.paths.insert(key, LinkState::new(c));
                }
            },
        }
    }

    /// 绑一个套接字（默认选项）。`addr` 是通配地址（`0.0.0.0` / `[::]`）或者这台机器的地址；端口 0 = 随机分一个。
    pub fn bind(&self, host: HostId, addr: SocketAddr) -> io::Result<Arc<VSocket>> {
        self.bind_with(host, addr, SockOpts::default())
    }

    /// 绑一个套接字。一台机器上一个端口只能绑一个（不支持 `SO_REUSEADDR`）。
    pub fn bind_with(&self, host: HostId, addr: SocketAddr, opts: SockOpts) -> io::Result<Arc<VSocket>> {
        let mut st = self.st();
        let ip = addr.ip().to_canonical();
        let bind_ip = if ip.is_unspecified() { addr.ip() } else { ip };
        if !ip.is_unspecified() && !st.hosts[host.0].ifaces.iter().any(|i| i.ip == ip) {
            return Err(io::Error::new(io::ErrorKind::AddrNotAvailable, format!("{ip} 不是这台机器的地址")));
        }
        let port = if addr.port() == 0 {
            let mut p = None;
            for _ in 0..25536 {
                let c = st.next_port;
                st.next_port = if c == 65535 { 40000 } else { c + 1 };
                if !st.socks.contains_key(&(host, c)) {
                    p = Some(c);
                    break;
                }
            }
            p.ok_or_else(|| io::Error::new(io::ErrorKind::AddrInUse, "端口用完了"))?
        } else {
            addr.port()
        };
        if st.socks.contains_key(&(host, port)) {
            return Err(io::Error::new(io::ErrorKind::AddrInUse, format!("端口 {port} 已经绑了")));
        }
        let id = st.next_sock;
        st.next_sock += 1;
        let v6only = opts.v6only && bind_ip.is_ipv6();
        let shared = Arc::new(SockShared::new(opts));
        st.socks.insert((host, port), Slot { bind_ip, v6only, id, shared: shared.clone() });
        Ok(Arc::new(VSocket { net: self.inner.clone(), host, port, bind_ip, v6only, id, shared }))
    }

    /// NAT 重新绑定（NAT 重启）：所有映射作废，之后往外的包拿新端口，往旧映射发的包被丢。
    pub fn nat_rebind(&self, zone: ZoneId) {
        self.st().zones[zone.0].nat.as_mut().expect("不是 NAT 区域").rebind();
    }

    /// 换 NAT 的外部地址（运营商换了 IP）：所有映射一起作废。
    pub fn nat_set_external_ip(&self, zone: ZoneId, ip: IpAddr) {
        check_test_addr(ip);
        let mut st = self.st();
        let parent = st.zones[zone.0].parent.expect("不是 NAT 区域");
        let nat = st.zones[zone.0].nat.as_mut().expect("不是 NAT 区域");
        assert!(!nat.cfg.firewall, "防火墙区域没有单独的外部地址");
        let old = nat.external_ip;
        nat.external_ip = ip;
        nat.rebind();
        let p = &mut st.zones[parent.0];
        p.child_nats.remove(&old);
        assert!(!p.ifaces.contains_key(&ip) && !p.child_nats.contains_key(&ip), "{ip} 在这个区域里已经有了");
        p.child_nats.insert(ip, zone);
    }

    /// 按目的地换出口（多出口，见 `nat` 的模块文档）：发往 `dst` 的包从 `exit`（属于 NAT 所在的区域）出去、端口照映射不变；
    /// 往 `exit` 来的包只收 `dst` 发来的。已有的映射保留。注意三处模型边界：往 `exit` 发的回流不走 `hairpin`、一律按
    /// `NatWrongExit` 丢；出口检查排在过滤之前（全锥也一样）；所有出口共用一份映射寿命和 `sent_to`。
    pub fn nat_add_exit(&self, zone: ZoneId, dst: IpAddr, exit: IpAddr) {
        check_test_addr(exit);
        let mut st = self.st();
        let parent = st.zones[zone.0].parent.expect("不是 NAT 区域");
        let nat = st.zones[zone.0].nat.as_mut().expect("不是 NAT 区域");
        assert!(!nat.cfg.firewall, "防火墙区域不支持按目的地换出口");
        assert_ne!(exit, nat.external_ip, "出口要是另一个地址");
        nat.exits.insert(dst, exit);
        let p = &mut st.zones[parent.0];
        match p.child_nats.get(&exit) {
            Some(z) => assert_eq!(*z, zone, "{exit} 是别的 NAT 的地址"),
            None => {
                assert!(!p.ifaces.contains_key(&exit), "{exit} 在这个区域里已经有了");
                p.child_nats.insert(exit, zone);
            }
        }
    }

    /// 运行中改 NAT 的配置（比如开关回流、改过滤）。已有的映射保留。
    pub fn nat_update(&self, zone: ZoneId, f: impl FnOnce(&mut NatConfig)) {
        f(&mut self.st().zones[zone.0].nat.as_mut().expect("不是 NAT 区域").cfg);
    }

    /// NAT 上还活着的映射。
    pub fn nat_mappings(&self, zone: ZoneId) -> Vec<NatMapping> {
        self.st().zones[zone.0].nat.as_ref().expect("不是 NAT 区域").mappings(Instant::now())
    }

    /// 端口映射（NAT-PMP / PCP / UPnP 给的，见 `nat` 的模块文档）：NAT 的外部端口 `ext` 固定给内部端点 `internal`。端口被别的
    /// 映射占着时返回 `false`。
    pub fn nat_port_map(&self, zone: ZoneId, internal: SocketAddr, ext: u16) -> bool {
        let now = Instant::now();
        let mut st = self.st();
        let nat = st.zones[zone.0].nat.as_mut().expect("不是 NAT 区域");
        assert!(!nat.cfg.firewall, "防火墙区域不支持端口映射");
        nat.port_map(now, canonical(internal), ext)
    }

    /// 去掉内部端点 `internal` 的端口映射。返回原来有没有。
    pub fn nat_port_unmap(&self, zone: ZoneId, internal: SocketAddr) -> bool {
        self.st().zones[zone.0].nat.as_mut().expect("不是 NAT 区域").port_unmap(canonical(internal))
    }

    /// NAT 上现在的端口映射（外部端口，内部端点）。
    pub fn nat_port_maps(&self, zone: ZoneId) -> Vec<(u16, SocketAddr)> {
        self.st().zones[zone.0].nat.as_ref().expect("不是 NAT 区域").port_maps()
    }

    /// NAT 的计数。
    pub fn nat_stats(&self, zone: ZoneId) -> NatStats {
        self.st().zones[zone.0].nat.as_ref().expect("不是 NAT 区域").stats
    }

    /// NAT 的外部地址。
    pub fn nat_external_ip(&self, zone: ZoneId) -> IpAddr {
        self.st().zones[zone.0].nat.as_ref().expect("不是 NAT 区域").external_ip
    }

    /// 网络的计数。
    pub fn stats(&self) -> NetStats {
        self.st().stats.clone()
    }

    /// 还没处理完的包（在路上的）个数。
    pub fn in_flight(&self) -> usize {
        self.st().events.len()
    }

    /// 这台机器的网卡地址，当 [`crate::traits::NetEnv`] 用（加、减网卡地址时发通知）。网卡名按地址加进来的顺序叫
    /// `eth0`、`eth1`……，IPv6 都报成稳定地址；要测临时 / 弃用地址、排除的网卡名，用 `testkit::FakeNetEnv`。
    pub fn net_env(&self, host: HostId) -> Arc<VnetEnv> {
        Arc::new(VnetEnv { net: self.clone(), host })
    }

    /// 机器的名字（诊断用）。
    pub fn host_name(&self, host: HostId) -> String {
        self.st().hosts[host.0].name.clone()
    }

    /// 给机器 `host` 加一条明细出口路由：发往 `prefix/prefix_len`（通配套接字未指定 `src_ip` 时）从 `iface_ip` 那块网卡出去，
    /// 同时反映在 [`VnetEnv::route_iface`] 里（模拟分流 VPN 接管特定网段或假 IP）。
    pub fn add_route(&self, host: HostId, prefix: IpAddr, prefix_len: u8, iface_ip: IpAddr) {
        let (prefix, iface_ip) = (prefix.to_canonical(), iface_ip.to_canonical());
        check_test_addr(prefix);
        check_test_addr(iface_ip);
        assert_eq!(prefix.is_ipv6(), iface_ip.is_ipv6(), "路由前缀和出口网卡地址族必须一致");
        let mut st = self.st();
        let h = &mut st.hosts[host.0];
        assert!(h.ifaces.iter().any(|i| i.ip == iface_ip), "{iface_ip} 不在机器 {} 的网卡上", h.name);
        h.routes.push((prefix, prefix_len, iface_ip));
    }
}

fn prefix_matches(dst: IpAddr, net: IpAddr, plen: u8) -> bool {
    match (dst, net) {
        (IpAddr::V4(d), IpAddr::V4(n)) if plen <= 32 => {
            let mask = if plen == 0 { 0 } else { u32::MAX << (32 - plen) };
            (u32::from(d) & mask) == (u32::from(n) & mask)
        }
        (IpAddr::V6(d), IpAddr::V6(n)) if plen <= 128 => {
            let mask = if plen == 0 { 0 } else { u128::MAX << (128 - plen as u32) };
            (u128::from(d) & mask) == (u128::from(n) & mask)
        }
        _ => false,
    }
}

impl Host {
    fn route_source(&self, dst: IpAddr) -> Option<IpAddr> {
        let mut best: Option<(u8, IpAddr)> = None;
        for &(net, plen, via) in &self.routes {
            if prefix_matches(dst, net, plen) && self.ifaces.iter().any(|i| i.ip == via) && best.is_none_or(|(bp, _)| plen > bp) {
                best = Some((plen, via));
            }
        }
        best.map(|(_, via)| via).or_else(|| self.ifaces.iter().find(|i| i.ip.is_ipv4() == dst.is_ipv4()).map(|i| i.ip))
    }
}

/// [`VirtualNet::net_env`]。
pub struct VnetEnv {
    net: VirtualNet,
    host: HostId,
}

impl crate::traits::NetEnv for VnetEnv {
    fn addrs(&self) -> io::Result<Vec<crate::netenv::IfAddr>> {
        let st = self.net.st();
        Ok(st.hosts[self.host.0]
            .ifaces
            .iter()
            .enumerate()
            .map(|(i, f)| crate::netenv::IfAddr {
                ifname: format!("eth{i}"),
                index: i as u32 + 2,
                ip: f.ip,
                prefix_len: if f.ip.is_ipv4() { 24 } else { 64 },
                up: true,
                running: true,
                loopback: false,
                point_to_point: false,
                v6: f.ip.is_ipv6().then(crate::netenv::V6Flags::default),
            })
            .collect())
    }

    fn changed(&self) -> watch::Receiver<u64> {
        self.net.st().hosts[self.host.0].env.subscribe()
    }

    fn default_iface(&self, ipv6: bool) -> Option<String> {
        let st = self.net.st();
        st.hosts[self.host.0].ifaces.iter().position(|i| i.ip.is_ipv6() == ipv6).map(|idx| format!("eth{idx}"))
    }

    fn route_iface(&self, dst: IpAddr) -> Option<String> {
        let dst = dst.to_canonical();
        let st = self.net.st();
        let h = &st.hosts[self.host.0];
        let via = h.route_source(dst)?;
        h.ifaces.iter().position(|i| i.ip == via).map(|idx| format!("eth{idx}"))
    }
}

impl Inner {
    /// 一个套接字发一个数据报（`VSocket::send_to` 和 `try_send` 都走这里）。
    pub(crate) fn send(
        &self,
        s: &VSocket,
        dst: SocketAddr,
        src_ip: Option<IpAddr>,
        data: &[u8],
        ecn: Option<EcnCodepoint>,
    ) -> Result<(), DropReason> {
        let r = {
            let mut st = lock(&self.st);
            let r = st.send(Instant::now(), s, dst, src_ip, data, ecn);
            if let Err(e) = r {
                st.drop_count(e);
            }
            r
        };
        if r.is_ok() {
            self.wake.notify_one();
        }
        r
    }

    pub(crate) fn unbind(&self, host: HostId, port: u16, id: u64) {
        let Ok(mut st) = self.st.lock() else { return };
        if st.socks.get(&(host, port)).is_some_and(|s| s.id == id) {
            st.socks.remove(&(host, port));
        }
    }
}

impl State {
    fn drop_count(&mut self, r: DropReason) {
        *self.stats.dropped.entry(r).or_insert(0) += 1;
    }

    fn push(&mut self, at: Instant, kind: EvKind) {
        self.seq += 1;
        self.events.push(Ev { at, seq: self.seq, kind });
    }

    fn send(
        &mut self,
        now: Instant,
        s: &VSocket,
        dst: SocketAddr,
        src_ip: Option<IpAddr>,
        data: &[u8],
        ecn: Option<EcnCodepoint>,
    ) -> Result<(), DropReason> {
        let opts = &s.shared.opts;
        // 双栈套接字往不带 mapped 的 IPv4 地址发：macOS 上 `sendto` 报 EINVAL、quinn-udp 吞掉。
        // 要在 `canonical` 之前判，还原以后就分不出调用方给的是哪种形式了
        if opts.v4_mapped_only && s.bind_ip.is_ipv6() && dst.is_ipv4() {
            return Err(DropReason::Family);
        }
        let dst = canonical(dst);
        // macOS 上 quinn-udp 给 IPv4 指定的来源不生效
        let src_ip = src_ip.filter(|_| !(opts.v4_src_ip_ignored && dst.is_ipv4()));
        let bind = s.bind_ip.to_canonical();
        // 族：IPv4 套接字发不了 IPv6；IPv6 套接字只有双栈的通配绑定才能发 IPv4（发往 IPv4-mapped 地址）
        if bind.is_ipv4() && dst.is_ipv6() {
            return Err(DropReason::Family);
        }
        if bind.is_ipv6() && dst.is_ipv4() && (s.v6only || !bind.is_unspecified()) {
            return Err(DropReason::Family);
        }
        let host = &mut self.hosts[s.host.0];
        let ip = if !bind.is_unspecified() {
            bind
        } else if let Some(x) = src_ip {
            x.to_canonical()
        } else {
            host.route_source(dst.ip()).ok_or(DropReason::NoRoute)?
        };
        if ip.is_ipv4() != dst.is_ipv4() {
            return Err(DropReason::Family);
        }
        let iface = host.ifaces.iter_mut().find(|i| i.ip == ip).ok_or(DropReason::BadSource)?;
        if data.len() + hdr(&ip) > self.mtu {
            return Err(DropReason::Mtu);
        }
        let wire = data.len() + hdr(&ip);
        let rng = &mut self.rng;
        let mut t = iface.up.admit(now, wire, || rng.random::<f64>())?;
        if let Some(a) = host.access.as_mut() {
            t = a.admit_udp(t, wire, || rng.random::<f64>())?;
        }
        if let Some(p) = self.paths.get_mut(&(s.host, dst.ip())) {
            t = p.admit(t, wire, || rng.random::<f64>())?;
        }
        let zone = iface.zone;
        let src = SocketAddr::new(ip, s.port);
        self.push(t, EvKind::Route { zone, src, dst, data: Bytes::copy_from_slice(data), ecn });
        self.stats.sent += 1;
        Ok(())
    }

    /// 从区域 `zone` 里的 `src` 发往 `dst`：返回（目的机器，目的地址，目的机器看到的来源）。NAT 的映射、过滤都在这里做。
    fn route(
        &mut self,
        now: Instant,
        mut zone: ZoneId,
        mut src: SocketAddr,
        mut dst: SocketAddr,
    ) -> Result<(HostId, SocketAddr, SocketAddr), DropReason> {
        for _ in 0..32 {
            let z = &self.zones[zone.0];
            if let Some(&h) = z.ifaces.get(&dst.ip()) {
                return Ok((h, dst, src));
            }
            let parent = z.parent;
            if let Some(&child) = z.child_nats.get(&dst.ip()) {
                // 往里：经 child 的 NAT
                let nat = self.zones[child.0].nat.as_mut().ok_or(DropReason::NoRoute)?;
                dst = nat.inbound(now, src, dst)?;
                zone = child;
                continue;
            }
            if parent.is_none() {
                return Err(DropReason::NoRoute);
            }
            // 往外：经本区域的 NAT / 防火墙
            let rng = &mut self.rng;
            let nat = self.zones[zone.0].nat.as_mut().ok_or(DropReason::NoRoute)?;
            if !nat.cfg.firewall && dst.ip() == nat.external_ip {
                // 回流只认主外部地址（辅助出口走上一层再进 child_nats，按 NatWrongExit 丢）：
                // 来源改成发送方的外部地址，再按往里处理（过滤照样做，RFC 4787 REQ-9）
                if !nat.cfg.hairpin {
                    return Err(DropReason::NoHairpin);
                }
                let ext = nat.outbound(now, src, dst, rng)?;
                nat.stats.hairpinned += 1;
                dst = nat.inbound(now, ext, dst)?;
                src = ext;
                continue;
            }
            src = nat.outbound(now, src, dst, rng)?;
            zone = parent.unwrap_or(zone);
        }
        Err(DropReason::Loop)
    }

    /// 处理到点的事件。返回下一个事件的时刻和要叫醒的读者。
    fn process(&mut self, now: Instant) -> (Option<Instant>, Vec<std::task::Waker>) {
        let mut wakers = Vec::new();
        while self.events.peek().is_some_and(|e| e.at <= now) {
            let Some(ev) = self.events.pop() else { break };
            match ev.kind {
                EvKind::Route { zone, src, dst, data, ecn } => match self.route(ev.at, zone, src, dst) {
                    Err(r) => self.drop_count(r),
                    Ok((host, dst, src)) => {
                        let wire = data.len() + hdr(&dst.ip());
                        let rng = &mut self.rng;
                        let Some(iface) = self.hosts[host.0].ifaces.iter_mut().find(|i| i.ip == dst.ip()) else {
                            self.drop_count(DropReason::NoRoute);
                            continue;
                        };
                        match iface.down.admit(ev.at, wire, || rng.random::<f64>()) {
                            Err(r) => self.drop_count(r),
                            Ok(t) => self.push(t, EvKind::Deliver { host, src, dst, data, ecn }),
                        }
                    }
                },
                EvKind::Deliver { host, src, dst, data, ecn } => match self.deliver(host, Datagram { src, dst, data, ecn }) {
                    Err(r) => self.drop_count(r),
                    Ok(w) => {
                        self.stats.delivered += 1;
                        wakers.extend(w);
                    }
                },
            }
        }
        (self.events.peek().map(|e| e.at), wakers)
    }

    fn deliver(&mut self, host: HostId, d: Datagram) -> Result<Option<std::task::Waker>, DropReason> {
        let slot = self.socks.get(&(host, d.dst.port())).ok_or(DropReason::NoSocket)?;
        let bind = slot.bind_ip.to_canonical();
        let ok = if bind.is_unspecified() {
            if d.dst.is_ipv4() { bind.is_ipv4() || !slot.v6only } else { bind.is_ipv6() }
        } else {
            bind == d.dst.ip()
        };
        if !ok {
            return Err(DropReason::NoSocket);
        }
        slot.shared.push(d)
    }
}

/// 事件任务：按时间顺序处理在路上的包。只拿弱引用，网络没了就退出。
async fn driver(inner: Weak<Inner>, wake: Arc<Notify>) {
    loop {
        let next = {
            let Some(inner) = inner.upgrade() else { return };
            let (next, wakers) = lock(&inner.st).process(Instant::now());
            for w in wakers {
                w.wake();
            }
            next
        };
        match next {
            Some(t) => {
                tokio::select! {
                    _ = tokio::time::sleep_until(t) => {}
                    _ = wake.notified() => {}
                }
            }
            None => wake.notified().await,
        }
    }
}

/// 写测试用的小工具。
pub fn ip(s: &str) -> IpAddr {
    s.parse().expect("ip")
}

/// 同上。
pub fn sa(s: &str) -> SocketAddr {
    s.parse().expect("socket addr")
}

/// IPv4 通配地址加端口（`0.0.0.0:p`）。
pub fn any_v4(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)
}

/// 双栈通配地址加端口（`[::]:p`）。
pub fn any_v6(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port)
}

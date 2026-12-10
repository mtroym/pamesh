//! 端口映射（思路参考 Tailscale `net/portmapper`，BSD-3，代码是自己写的）：向默认网关依次试
//! PCP（RFC 6887）、NAT-PMP（RFC 6886）、UPnP-IGD（SSDP + SOAP，IGDv1 / v2），给 Link 的 UDP 套接字的本地端口要一个外部
//! 映射。拿到的外部地址当候选报：线上是 `"k":"srflx"`（线上只认 host / srflx，带别的类型的 `cand` 整帧被对端拒掉），本端诊断里记来源
//! `portmap`（[`PortmapSnapshot`]）。[`PortmapCfg`] 默认关（[`PortmapCfg::enabled`]）；上层按自己的配置项
//! 打开（比如 `linkprobe --portmap`），打开以后这里的行为就是真实网络上的行为。
//!
//! - **只和默认网关说话**：默认网关从路由表取（[`crate::sys::default_routes_v4`]），要是私网地址、在本机某块网卡的子网里；
//!   套接字没绑网卡时只看主默认路由，系统发往公网的出口网卡（查第一个公网 IPv4 STUN 服务器走哪块网卡，[`PickOpts::egress_probe`]）
//!   不是它那块（VPN / TUN 接管了默认路由）、或者查不到，就当没有网关（[`pick_gateway`]）。PCP / NAT-PMP 的回应来源要正好
//!   是网关的 5351、长度不超过 1100 字节；SSDP 只单播给网关、只收网关 IP 发回来的；LOCATION、`URLBase`、`controlURL` 只接受
//!   就是网关的 IPv4 字面地址（[`Gw::url_ok`]，防 SSRF 到别处）；HTTP 响应大小、每次请求的总时长有上限（`upnp`）。
//!   NAT-PMP 没有 nonce：同网段的人抢在网关前面伪造回应（来源写成网关），能让本端报一个它给的外部地址。
//! - **续约**：按网关给的寿命的一半（不少于 5 秒）重发同一个请求。PCP / NAT-PMP 最多隔 [`PortmapCfg::refresh_max`]（2 分钟）
//!   就重发；UPnP 不往路由器多写，改成每 `refresh_max` 做一次只读检查（`GetSpecificPortMappingEntry` + `GetExternalIPAddress`），
//!   条目不在、不是本机的、外部 IP 变了、检查失败才当场续约。网关重启丢了映射、外部 IP 变了，最晚 `refresh_max` 补上；
//!   直连的驱动报网络变化（[`Portmap::kick`]）时有映射的当场续一次。续约拿到的外部地址变了就换成新的（之后收集的候选用新的）。
//!   续约失败就丢掉映射、从头再试一轮。
//! - **不留没人管的映射**：UPnP 网关只给永久租期（725）的不要，这一轮按不支持算；要本进程拿过的端口时冲突（718），
//!   路由器上那条还记在本机名下的先删掉再要同一个端口，别人的不删、换随机端口；查不了是谁的、删不掉的，这一轮算失败，下一轮
//!   还要这个端口（不换端口，免得把本机原来那条留在路由器上）。查不了归属、重加又回 718 的路由器上宁可拿不到映射，也不换端口
//!   留下旧条目，只有进程重启后才换端口。
//! - **网关、本机地址变了**（每 [`PortmapCfg::poll_every`] 看一次，直连的驱动报网络变化时当场看，各算一轮）：丢掉旧的映射，
//!   退避清零、重新要。网关 IP 没变（本机地址、出口变了，比如 VPN 打开判成没有网关）的先尽力删一次（最多等 `release_wait`；
//!   UPnP 先核对那条还记在本机名下）；网关换了 IP 的不删（旧网关多半已经到不了）。手里有映射时判成没有网关，这一轮只挂起
//!   （不报、不删），下一轮还是原来的网关就原样恢复，连续两轮没有才丢掉。
//! - **都不支持**：退避 [`PortmapCfg::backoff`] 起、每轮翻倍、最多 [`PortmapCfg::backoff_max`]，别每次都扫。
//! - **关节点**（`LinkHost::close`）时删映射，最多等 [`PortmapCfg::release_wait`]；只丢掉不关的（进程被杀）留在网关上等租期过期。
//!
//! 外部 IP 是私网、CGN 等到不了的地址（两层 NAT 的里层路由器）时只在诊断里看得到，不报成候选。

pub mod pcp;
pub mod pmp;
pub mod upnp;

use async_trait::async_trait;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::filter::{excluded, special};
use crate::netenv::IfAddr;
use crate::traits::NetEnv;
use crate::transport::udp::IfBind;

/// 端口映射的配置。`Default` 是规范的值，**默认关**。
#[derive(Clone)]
pub struct PortmapCfg {
    /// 开不开（默认关；`linkprobe --portmap` 或上层的配置打开）。
    pub enabled: bool,
    /// 要的租期（PCP / NAT-PMP 的寿命、UPnP 的 `NewLeaseDuration`；按秒取整、至少 1 秒，不要永久的）。
    pub lease: Duration,
    /// PCP / NAT-PMP 最多隔多久重发一次续约；UPnP 每隔这么久做一次只读检查（不对就当场续约）。网关重启丢了映射、外部 IP
    /// 变了，最晚这么久补上。
    pub refresh_max: Duration,
    /// PCP / NAT-PMP 的第一次重传间隔（之后每次翻倍）和一共发几次。
    pub rto: Duration,
    pub sends: u32,
    /// SSDP 等回应最多多久（`rto` 以后再发一遍 M-SEARCH）。
    pub ssdp_wait: Duration,
    /// UPnP 每次 HTTP 请求（连、写、读完）最多多久。
    pub http_timeout: Duration,
    /// 三种都不行时的退避：头一回都不行以后等这么久，之后每回翻倍，最多 `backoff_max`。
    pub backoff: Duration,
    pub backoff_max: Duration,
    /// 关节点时删映射最多等多久。
    pub release_wait: Duration,
    /// 多久看一次网关、本机地址变没变。
    pub poll_every: Duration,
    /// 网关的 PCP / NAT-PMP 端口（5351）、SSDP 端口（1900）。测试指到回环上的假网关。
    pub pcp_port: u16,
    pub ssdp_port: u16,
    /// 和网关说话用的网络（`None` = 系统的，[`SystemPmNet`]）。测试换成回环上的假网关或者 `vnet`。
    pub net: Option<Arc<dyn PmNet>>,
}

impl Default for PortmapCfg {
    fn default() -> Self {
        PortmapCfg {
            enabled: false,
            lease: Duration::from_secs(7200),
            refresh_max: Duration::from_secs(120),
            rto: Duration::from_millis(250),
            sends: 3,
            ssdp_wait: Duration::from_secs(2),
            http_timeout: Duration::from_secs(3),
            backoff: Duration::from_secs(60),
            backoff_max: Duration::from_secs(1800),
            release_wait: Duration::from_secs(1),
            poll_every: Duration::from_secs(5),
            pcp_port: 5351,
            ssdp_port: 1900,
            net: None,
        }
    }
}

impl fmt::Debug for PortmapCfg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortmapCfg")
            .field("enabled", &self.enabled)
            .field("lease", &self.lease)
            .field("refresh_max", &self.refresh_max)
            .field("pcp_port", &self.pcp_port)
            .field("ssdp_port", &self.ssdp_port)
            .field("net", &self.net.as_ref().map(|_| "custom"))
            .finish_non_exhaustive()
    }
}

/// 用的哪种协议。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto {
    Pcp,
    NatPmp,
    Upnp,
}

impl Proto {
    pub fn name(self) -> &'static str {
        match self {
            Proto::Pcp => "pcp",
            Proto::NatPmp => "nat-pmp",
            Proto::Upnp => "upnp",
        }
    }
}

/// 网关给的一个映射。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PmMapping {
    pub proto: Proto,
    pub gateway: Ipv4Addr,
    /// 本机这一侧（连着网关的那个地址，Link 套接字的端口）。
    pub internal: SocketAddrV4,
    /// 网关给的外部地址。
    pub external: SocketAddrV4,
    /// 网关给的租期（不会是 0：UPnP 只给永久租期的不要）。
    pub lifetime: Duration,
}

impl PmMapping {
    /// 能不能报成候选：外部 IP 不是私网、CGN、回环这类到不了的地址（两层 NAT 的里层路由器给的是私网地址）。
    pub fn usable(&self) -> bool {
        let ip = *self.external.ip();
        self.external.port() != 0 && !special(IpAddr::V4(ip)) && !ip.is_private()
    }
}

/// 端口映射现在的状态。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PmStatus {
    /// 刚起来，还没看网关。
    #[default]
    Starting,
    /// 找不到能用的默认网关（没有、不是私网地址、不在本机网卡的子网里）。
    NoGateway,
    /// 正在要。
    Probing,
    /// 有映射。
    Mapped,
    /// 三种都不行，退避中。
    Unsupported,
    /// 节点关了（映射删过了）。
    Closed,
}

impl PmStatus {
    pub fn name(self) -> &'static str {
        match self {
            PmStatus::Starting => "starting",
            PmStatus::NoGateway => "no_gateway",
            PmStatus::Probing => "probing",
            PmStatus::Mapped => "mapped",
            PmStatus::Unsupported => "unsupported",
            PmStatus::Closed => "closed",
        }
    }
}

/// 端口映射的诊断快照（[`Portmap::snapshot`]，`LinkHost::direct_snapshot` 里的 `portmap`）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PortmapSnapshot {
    pub status: PmStatus,
    pub gateway: Option<Ipv4Addr>,
    pub mapping: Option<PmMapping>,
    /// 连续失败了几轮（退避按它算；拿到映射、网关变了清零）。
    pub failures: u32,
    /// 续约成功了几次。
    pub renewals: u64,
    /// 丢掉的回应（来源不对、太长、格式不对、不是给这个请求的、LOCATION 不是网关）。
    pub dropped: u64,
}

/// 选出来的默认网关。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gw {
    pub ip: Ipv4Addr,
    /// 本机连着它的地址（PCP 的客户端地址、UPnP 的 `NewInternalClient`）和那块网卡的前缀长度。
    pub local: Ipv4Addr,
    pub prefix: u8,
}

fn same_net(a: Ipv4Addr, b: Ipv4Addr, prefix: u8) -> bool {
    let m = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix.min(32)) };
    u32::from(a) & m == u32::from(b) & m
}

impl Gw {
    /// UPnP 的 URL（SSDP 的 LOCATION、设备描述里的 `URLBase` / `controlURL`）能不能去连：只认网关自己。网段里别的主机
    /// 不认：同网段不可信的一方能抢在网关前面回 SSDP、或者在描述里写自己，让本端去连它、把它编的外部地址当 `srflx` 报出去。
    /// 设备描述和控制点放在网段里另一台机器上的路由器（少见）因此用不了 UPnP；现有配置里没有同类开关，不加。
    pub fn url_ok(&self, ip: Ipv4Addr) -> bool {
        ip == self.ip
    }
}

/// 没绑网卡时，拿一个公网地址查系统路由表「发往公网走哪块网卡」（只查路由、不发包）。分流全部公网的 TUN（1/8、2/7 …
/// 128/1，或者 0/1 + 128/1）和没有网关的 TUN 默认路由都在 [`default_routes`](PmNet::default_routes) 里看不到，只能这样查出来。
/// 优先用配置里第一个公网 IPv4 STUN 服务器的地址（[`PickOpts::egress_probe`]，和 `srflx` 走的是同一条路）；没有才用这个文档
/// 地址（TEST-NET-3）：有的 TUN 配置把保留段排除在外、走局域网，查它会以为没走 TUN。
pub const EGRESS_PROBE: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);

/// 配置里第一个公网 IPv4（含 IPv4 映射的 IPv6）STUN 服务器的地址，给 [`PickOpts::egress_probe`] 用。私网、CGN、回环、链路本地、
/// 未指定这类地址的服务器跳过：去那里的路由不是公网出口，TUN 接管了公网时会漏判、企业 VPN 只分流 10/8
/// 时会误判成没有网关。一个都没有返回 `None`（用 [`EGRESS_PROBE`]）。
pub fn egress_probe(stun_servers: &[SocketAddr]) -> Option<Ipv4Addr> {
    stun_servers.iter().find_map(|s| match s.ip().to_canonical() {
        IpAddr::V4(v4) if !special(IpAddr::V4(v4)) && !v4.is_private() => Some(v4),
        _ => None,
    })
}

/// 选默认网关（纯函数）：
/// - 网关是私网 IPv4（测试构建 `allow_loopback` 时也认回环）；出口网卡不是排除的（VPN 隧道、容器网桥）；
/// - 本机在那块网卡上有一个 IPv4 地址、网关在它的子网里（网卡名拿不到时看所有不是排除的网卡）；
/// - **套接字没绑网卡**（`bound` 是 `None`）：Link 的包走主默认路由，只看 `routes` 的第一条（主默认路由）；系统实际
///   发往公网的出口网卡 `egress_if`（[`EGRESS_PROBE`] 那样查出来的）不是它那块的，说明默认路由被 VPN / TUN 接管了，包不从
///   这个网关出去，映射开了也白开：不要。`egress_if` 查不到（`None`）也不要（宁可不开映射）。第一条不能用就是没有
///   网关，不往后找（后面的是别的网卡的限定默认路由，macOS 才有）；
/// - **绑了网卡**：按 `routes` 的顺序找那块网卡上的第一条（macOS 的限定默认路由），不看 `egress_if`。
pub fn pick_gateway(
    routes: &[(Ipv4Addr, String)],
    addrs: &[IfAddr],
    bound: Option<&str>,
    egress_if: Option<&str>,
    excluded_ifaces: &[String],
    allow_loopback: bool,
) -> Option<Gw> {
    let (routes, want) = match (bound, egress_if) {
        (Some(b), _) => (routes, b),
        (None, Some(e)) => (&routes[..routes.len().min(1)], e),
        (None, None) => return None,
    };
    routes.iter().find_map(|(gw, ifname)| {
        let gw_ok = gw.is_private() || (allow_loopback && gw.is_loopback());
        if !gw_ok || (!ifname.is_empty() && (excluded(ifname, excluded_ifaces) || ifname != want)) {
            return None;
        }
        addrs.iter().find_map(|a| {
            let IpAddr::V4(ip) = a.ip.to_canonical() else { return None };
            let name_ok = if ifname.is_empty() { a.ifname == want && !excluded(&a.ifname, excluded_ifaces) } else { a.ifname == *ifname };
            let ip_ok = !special(IpAddr::V4(ip)) || (allow_loopback && ip.is_loopback());
            (name_ok && ip_ok && a.up && (1..=32).contains(&a.prefix_len) && same_net(ip, *gw, a.prefix_len)).then_some(Gw {
                ip: *gw,
                local: ip,
                prefix: a.prefix_len,
            })
        })
    })
}

/// 和网关说话用的 UDP 套接字（只用来发给网关、收网关的）。
#[async_trait]
pub trait PmUdp: Send + Sync {
    async fn send_to(&self, data: &[u8], to: SocketAddr) -> io::Result<()>;
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)>;
}

/// UPnP 的 HTTP 连接。
pub trait PmStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> PmStream for T {}

/// 端口映射要用的网络：默认路由、UDP 套接字、TCP 连接。生产是 [`SystemPmNet`]；测试换成回环上的假网关或者 `vnet`。
#[async_trait]
pub trait PmNet: Send + Sync + 'static {
    /// IPv4 的默认路由（网关，出口网卡名），优先的在前（[`crate::sys::default_routes_v4`]）。
    fn default_routes(&self) -> io::Result<Vec<(Ipv4Addr, String)>>;
    /// 开一个 UDP 套接字（IPv4 通配地址、随机端口）。
    async fn udp(&self) -> io::Result<Box<dyn PmUdp>>;
    /// 连 TCP。
    async fn tcp(&self, to: SocketAddr) -> io::Result<Box<dyn PmStream>>;
}

/// 系统的网络：路由表、tokio 的 UDP / TCP。
pub struct SystemPmNet;

struct TokioUdp(tokio::net::UdpSocket);

#[async_trait]
impl PmUdp for TokioUdp {
    async fn send_to(&self, data: &[u8], to: SocketAddr) -> io::Result<()> {
        self.0.send_to(data, to).await.map(|_| ())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.0.recv_from(buf).await
    }
}

impl SystemPmNet {
    /// 绑在 `ip` 上的 UDP 套接字（测试绑回环用）。
    pub async fn udp_on(ip: Ipv4Addr) -> io::Result<Box<dyn PmUdp>> {
        Ok(Box::new(TokioUdp(tokio::net::UdpSocket::bind(SocketAddrV4::new(ip, 0)).await?)))
    }
}

#[async_trait]
impl PmNet for SystemPmNet {
    fn default_routes(&self) -> io::Result<Vec<(Ipv4Addr, String)>> {
        crate::sys::default_routes_v4()
    }
    async fn udp(&self) -> io::Result<Box<dyn PmUdp>> {
        Self::udp_on(Ipv4Addr::UNSPECIFIED).await
    }
    async fn tcp(&self, to: SocketAddr) -> io::Result<Box<dyn PmStream>> {
        Ok(Box::new(tokio::net::TcpStream::connect(to).await?))
    }
}

/// 选网关时要的东西（跟着直连的配置）。
#[derive(Clone, Debug, Default)]
pub struct PickOpts {
    /// 套接字绑的网卡；`None` = 没绑。
    pub bound: Option<String>,
    pub excluded: Vec<String>,
    /// 测试构建：网关、本机地址可以是回环。
    pub allow_loopback: bool,
    /// 没绑网卡时查系统出口用的地址（[`egress_probe`]：配置里第一个公网 IPv4 STUN 服务器；`None` 用 [`EGRESS_PROBE`]）。
    pub egress_probe: Option<Ipv4Addr>,
}

struct Shared {
    view: Mutex<PortmapSnapshot>,
    kick: Notify,
    stop: watch::Sender<bool>,
    done: watch::Sender<bool>,
}

/// 端口映射（每个 `LinkHost` 一个，跟着直连的驱动）。丢掉就停后台任务（不删映射；要删用 [`release`](Portmap::release)）。
pub struct Portmap {
    sh: Arc<Shared>,
    task: JoinHandle<()>,
}

impl Drop for Portmap {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Portmap {
    /// 起后台任务：给本地端口 `port`（Link 的 UDP 套接字的端口）要映射。要在 tokio 运行时里调。
    pub fn start(cfg: PortmapCfg, env: Arc<dyn NetEnv>, port: u16, opts: PickOpts) -> Portmap {
        Self::start_with_bind(cfg, env, port, opts, None)
    }

    /// 同 [`Portmap::start`]，附加动态 `IfBind`：每次网关探测实时读取 `bind.active_name()`。
    pub fn start_with_bind(cfg: PortmapCfg, env: Arc<dyn NetEnv>, port: u16, opts: PickOpts, bind: Option<Arc<IfBind>>) -> Portmap {
        let sh =
            Arc::new(Shared { view: Mutex::default(), kick: Notify::new(), stop: watch::channel(false).0, done: watch::channel(false).0 });
        let net: Arc<dyn PmNet> = cfg.net.clone().unwrap_or_else(|| Arc::new(SystemPmNet));
        let r = Runner { sh: sh.clone(), cfg, net, env, port, opts, bind };
        let stop = sh.stop.subscribe();
        let task = tokio::spawn(async move {
            let _fin = Finished(r.sh.clone());
            r.run(stop).await;
        });
        Portmap { sh, task }
    }

    pub fn snapshot(&self) -> PortmapSnapshot {
        self.sh.view.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// 现在能报成候选的外部地址（有映射、[`PmMapping::usable`]）。
    pub fn external(&self) -> Option<SocketAddrV4> {
        self.sh.view.lock().ok().and_then(|g| g.mapping.filter(PmMapping::usable).map(|m| m.external))
    }

    /// 网络变了：马上看一次网关、本机地址。
    pub fn kick(&self) {
        self.sh.kick.notify_one();
    }

    /// 关节点：删映射（最多等 [`PortmapCfg::release_wait`]）、停后台任务。重复调、任务已经停了都直接返回。
    pub async fn release(&self) {
        self.sh.stop.send_replace(true);
        let mut done = self.sh.done.subscribe();
        // 任务自己给删映射限了时；这里再兜一个底，免得它卡在别处
        let _ = tokio::time::timeout(Duration::from_secs(5), done.wait_for(|d| *d)).await;
    }
}

/// 后台任务结束时（正常返回、panic 展开、被 abort）置位 `done`；不是正常返回的，状态改成 `closed`、清掉映射，
/// 免得停在 `probing` / `mapped` 把失效的地址当候选报、[`Portmap::release`] 白等 5 秒的兜底。
struct Finished(Arc<Shared>);

impl Drop for Finished {
    fn drop(&mut self) {
        if let Ok(mut v) = self.0.view.lock()
            && v.status != PmStatus::Closed
        {
            v.status = PmStatus::Closed;
            v.mapping = None;
        }
        self.0.done.send_replace(true);
    }
}

/// 拿着的映射，加上续约、删除要的东西。
struct Held {
    m: PmMapping,
    how: How,
    /// 拿到（或者上次续约）的时刻；UPnP 上次只读检查过的时刻。
    at: Instant,
    checked: Instant,
}

enum How {
    Pcp { nonce: [u8; 12] },
    Pmp,
    Upnp { ctl: upnp::Control },
}

/// 网关给的寿命很短时，续约也至少隔这么久（不超过要的租期的一半），免得每秒续一次。寿命不到 10 秒的映射在续约前会过期
/// 一会儿（两种做法里选了「按寿命的一半续、绝对下限 5 秒」，没选「寿命短的不报」：现实里网关给的寿命至少两分钟）。
const RENEW_FLOOR: Duration = Duration::from_secs(5);

/// 拿到映射（或者上次续约）以后多久再续：网关给的寿命的一半，不少于 [`RENEW_FLOOR`]（但不超过要的租期的一半）。`capped`
/// （PCP / NAT-PMP）的最多隔 [`PortmapCfg::refresh_max`]（重发很便宜，网关重启丢了映射、外部 IP 变了，最晚这么久补上）；
/// UPnP 不封顶，改成每 `refresh_max` 只读检查一次（`Held::check_at`）。至少 1 秒。寿命是 0 的（不该有）按要的租期算。
pub(crate) fn renew_delay(granted: Duration, cfg: &PortmapCfg, capped: bool) -> Duration {
    let life = if granted.is_zero() { cfg.lease } else { granted };
    let d = (life / 2).max(RENEW_FLOOR.min(cfg.lease / 2));
    if capped { d.min(cfg.refresh_max) } else { d }.max(Duration::from_secs(1))
}

impl Held {
    fn upnp(&self) -> bool {
        matches!(self.how, How::Upnp { .. })
    }

    /// 下一次续约的时刻（[`renew_delay`]）。
    fn renew_at(&self, cfg: &PortmapCfg) -> Instant {
        self.at + renew_delay(self.m.lifetime, cfg, !self.upnp())
    }

    /// UPnP 下一次只读检查的时刻：上次检查（或者拿到）以后 `refresh_max`，赶在续约之前才有。
    fn check_at(&self, cfg: &PortmapCfg) -> Option<Instant> {
        let t = self.checked + cfg.refresh_max.max(Duration::from_secs(1));
        (self.upnp() && t < self.renew_at(cfg)).then_some(t)
    }
}

struct Runner {
    sh: Arc<Shared>,
    cfg: PortmapCfg,
    net: Arc<dyn PmNet>,
    env: Arc<dyn NetEnv>,
    port: u16,
    opts: PickOpts,
    bind: Option<Arc<IfBind>>,
}

/// UPnP 端口冲突时换的随机外部端口（1024–65534）。
fn random_port() -> u16 {
    1024 + u16::from_be_bytes(crate::crypto::random()) % (65535 - 1024)
}

/// 停下来的信号（`release` 置位，或者 `Portmap` 没了）。
async fn stopped(rx: &mut watch::Receiver<bool>) {
    let _ = rx.wait_for(|s| *s).await;
}

/// PCP / NAT-PMP 的回应最长多少字节。
const MAX_UDP: usize = pcp::MAX_LEN;

/// 「外部地址变了」最多隔这么久记一条 info，其余记 debug：NAT-PMP 没有 nonce，同网段的伪造方每次续约（最快 5 秒）给一个不同的
/// 外部地址就能刷屏。
const ADDR_LOG_EVERY: Duration = Duration::from_secs(60);

impl Runner {
    fn set(&self, f: impl FnOnce(&mut PortmapSnapshot)) {
        if let Ok(mut v) = self.sh.view.lock() {
            f(&mut v);
        }
    }

    /// 要的租期（秒）。至少 1：0 对 UPnP 是永久（不要永久映射），对 PCP / NAT-PMP 是删映射。
    fn lease_secs(&self) -> u32 {
        self.cfg.lease.as_secs().clamp(1, u32::MAX as u64) as u32
    }

    fn gateway(&self) -> Option<Gw> {
        let routes = self.net.default_routes().ok()?;
        let addrs = self.env.addrs().ok()?;
        // 实时读取 `IfBind::active_name()`（未绑定时退回初始 `name()`），避免接口换号后继续沿用启动时冻结的旧名
        let dyn_bound = self.bind.as_ref().map(|b| b.active_name().unwrap_or_else(|| b.name().to_owned()));
        let bound = dyn_bound.as_deref().or(self.opts.bound.as_deref());
        // 没绑网卡时看系统实际发往公网的出口网卡（查不到再退到默认路由的出口网卡；都查不到判没有网关）
        let egress = match bound {
            Some(_) => None,
            None => {
                let probe = self.opts.egress_probe.unwrap_or(EGRESS_PROBE);
                self.env.route_iface(IpAddr::V4(probe)).or_else(|| self.env.default_iface(false))
            }
        };
        pick_gateway(&routes, &addrs, bound, egress.as_deref(), &self.opts.excluded, self.opts.allow_loopback)
    }

    async fn run(&self, mut stop: watch::Receiver<bool>) {
        let mut held: Option<Held> = None;
        let mut gw: Option<Gw> = None;
        let mut fails = 0u32;
        let mut retry_at: Option<Instant> = None;
        let mut first = true;
        // 网络变了（直连的驱动 `kick`）：网关没变、手里有映射的当场续一次（外部 IP 变了、路由器重启丢了映射，不用等到点）
        let mut kicked = false;
        // 本进程在哪个网关上最后拿着哪个 UPnP 外部端口：续约失败、重新要的时候还先要它（718 时它可能是本机自己留下的）。
        // 不设过期：过一个租期就换端口的做法只在把有限期当永久存的路由器上改变行为，而在那上面每个租期会多留一条（这种做法
        // 试过又撤回了：不在路由器上留下映射）
        let mut upnp_port: Option<(Ipv4Addr, u16)> = None;
        // 判成没有网关时先挂起的映射
        let mut parked: Option<Held> = None;
        let mut addr_logged: Option<Instant> = None;
        while !*stop.borrow() {
            let now = Instant::now();
            let g = self.gateway();
            // 防抖：手里有映射时第一次判成没有网关（两个出口查询偶尔都失败也会这样），先挂起：候选里马上撤掉，不删、不重新要。
            // 下一轮（`poll_every` 到点或者 `kick`）还是原来的网关就原样恢复；还是没有、或者换了网关，放回去照下面「网关变了」处理
            if let Some(h) = parked.take() {
                if g == gw {
                    let m = h.m;
                    self.set(|v| {
                        v.gateway = Some(m.gateway);
                        v.mapping = Some(m);
                        v.status = PmStatus::Mapped;
                    });
                }
                held = Some(h);
            } else if g.is_none() && gw.is_some() && held.is_some() {
                parked = held.take();
                self.set(|v| {
                    v.gateway = None;
                    v.mapping = None;
                    v.status = PmStatus::NoGateway;
                });
            }
            if parked.is_none() && (g != gw || first) {
                first = false;
                let (old, old_gw) = (held.take(), gw);
                gw = g;
                fails = 0;
                retry_at = None;
                self.set(|v| {
                    v.gateway = gw.map(|g| g.ip);
                    v.mapping = None;
                    v.failures = 0;
                    v.status = if gw.is_some() { PmStatus::Probing } else { PmStatus::NoGateway };
                });
                if let (Some(h), Some(o)) = (old, old_gw) {
                    self.drop_mapping(&o, g, &h).await;
                }
            }
            if let Some(g) = gw.filter(|_| parked.is_none()) {
                let mut due = match &held {
                    Some(h) => kicked || now >= h.renew_at(&self.cfg),
                    None => retry_at.is_none_or(|t| now >= t),
                };
                // UPnP 每 `refresh_max` 只读检查一次：没问题就不往路由器写，有问题（含检查失败）当场续约
                if !due
                    && let Some(h) = held.as_mut()
                    && h.check_at(&self.cfg).is_some_and(|t| now >= t)
                {
                    let ok = tokio::select! {
                        ok = self.upnp_check(h) => ok,
                        _ = stopped(&mut stop) => break,
                    };
                    if ok {
                        h.checked = Instant::now();
                    } else {
                        due = true;
                    }
                }
                if due {
                    if kicked && let Some(h) = &held {
                        tracing::debug!(proto = h.m.proto.name(), external = %h.m.external, "portmap: network changed, renewing now");
                    }
                    let was = held.take();
                    let last_upnp = upnp_port.filter(|(ip, _)| *ip == g.ip).map(|(_, p)| p);
                    let got = tokio::select! {
                        r = self.attempt(&g, was.as_ref(), last_upnp) => r,
                        _ = stopped(&mut stop) => {
                            held = was;
                            break;
                        }
                    };
                    match (got, was) {
                        (Some(h), was) => {
                            match &was {
                                Some(w) if w.m.external != h.m.external => {
                                    let (old, new) = (w.m.external, h.m.external);
                                    if addr_logged.is_none_or(|t| now >= t + ADDR_LOG_EVERY) {
                                        addr_logged = Some(now);
                                        tracing::info!(proto = h.m.proto.name(), %old, %new, "portmap: external address changed");
                                    } else {
                                        tracing::debug!(proto = h.m.proto.name(), %old, %new, "portmap: external address changed");
                                    }
                                }
                                Some(_) => {}
                                None => tracing::info!(proto = h.m.proto.name(), gateway = %g.ip, external = %h.m.external,
                                    lifetime_s = h.m.lifetime.as_secs(), usable = h.m.usable(), "portmap: mapped"),
                            }
                            fails = 0;
                            retry_at = None;
                            if h.upnp() {
                                upnp_port = Some((g.ip, h.m.external.port()));
                            }
                            let m = h.m;
                            held = Some(h);
                            self.set(|v| {
                                v.status = PmStatus::Mapped;
                                v.mapping = Some(m);
                                v.failures = 0;
                                v.renewals += u64::from(was.is_some());
                            });
                        }
                        (None, Some(w)) => {
                            // 续约失败（网关不回了、拒了）：丢掉映射，马上从头再试一轮
                            tracing::info!(proto = w.m.proto.name(), external = %w.m.external, "portmap: renewal failed, probing again");
                            self.set(|v| {
                                v.status = PmStatus::Probing;
                                v.mapping = None;
                            });
                            continue;
                        }
                        (None, None) => {
                            fails += 1;
                            let k = (fails - 1).min(16);
                            let wait = self.cfg.backoff.saturating_mul(1 << k).min(self.cfg.backoff_max);
                            retry_at = Some(Instant::now() + wait);
                            tracing::debug!(gateway = %g.ip, fails, retry_in_s = wait.as_secs(), "portmap: gateway supports none of PCP / NAT-PMP / UPnP");
                            self.set(|v| {
                                v.status = PmStatus::Unsupported;
                                v.failures = fails;
                            });
                        }
                    }
                }
            }
            kicked = false;
            let now = Instant::now();
            let next = held.as_ref().map(|h| h.check_at(&self.cfg).unwrap_or_else(|| h.renew_at(&self.cfg))).or(if gw.is_some() {
                retry_at
            } else {
                None
            });
            let wake = next.map_or(now + self.cfg.poll_every, |t| t.min(now + self.cfg.poll_every));
            tokio::select! {
                _ = tokio::time::sleep_until(wake) => {}
                _ = self.sh.kick.notified() => kicked = true,
                _ = stopped(&mut stop) => break,
            }
        }
        match (held, parked, gw) {
            (Some(h), _, Some(g)) => {
                let ok = tokio::time::timeout(self.cfg.release_wait, self.delete(&g, &h)).await.unwrap_or(false);
                tracing::info!(proto = h.m.proto.name(), external = %h.m.external, confirmed = ok, "portmap: mapping deleted");
            }
            // 挂起时关了：按判成没有网关丢掉（UPnP 先核对再删，可能已经换了网络）
            (None, Some(h), Some(g)) => self.drop_mapping(&g, None, &h).await,
            _ => {}
        }
        self.set(|v| {
            v.status = PmStatus::Closed;
            v.mapping = None;
        });
    }

    /// 网关或本机地址变了，丢掉手里的映射。网关 IP 没变（只是本机地址、出口变了，比如 VPN 打开判成没有网关）的，旧网关
    /// 多半还到得了：尽力删一次（最多等 `release_wait`），不然要在路由器上留到租期过期。网关换了 IP 的不删
    /// （旧网关多半已经到不了）。
    ///
    /// 网关 IP 一样不等于还是原来的网络（家和咖啡馆的网关都可能是 192.168.1.1）：UPnP 先用 `GetSpecificPortMappingEntry` 核对
    /// 那条的内部地址和端口还是本机这条，是才删，查不了、记在别人名下的不删（IGDv1 删映射不核对是谁的，
    /// 不核对就可能删掉新网络里别人的映射）。核对和删一起算在 `release_wait` 里。PCP、NAT-PMP 不用核对：PCP 删除要带当初的
    /// nonce（RFC 6887：已有映射的 nonce 对不上回 NOT_AUTHORIZED），客户端地址还要和包的来源一致，只删得到本机建的；
    /// NAT-PMP 的映射按请求的来源 IP 记、按内部端口删（RFC 6886 §3.4），只删得到本机现在这个地址上、Link 端口的那条。
    async fn drop_mapping(&self, old: &Gw, new: Option<Gw>, h: &Held) {
        if new.is_some_and(|n| n.ip != old.ip) {
            tracing::info!(old = %old.ip, new = ?new.map(|n| n.ip), external = %h.m.external, "portmap: gateway changed, mapping dropped");
            return;
        }
        let checked_delete = async {
            if let How::Upnp { ctl } = &h.how {
                let entry = upnp::entry(&*self.net, ctl, h.m.external.port(), self.cfg.http_timeout).await;
                if !matches!(entry, Ok(Some(e)) if e == h.m.internal) {
                    tracing::debug!(external = %h.m.external, ?entry, "portmap: upnp entry not ours or unreadable, not deleting");
                    return false;
                }
            }
            self.delete(old, h).await
        };
        let ok = tokio::time::timeout(self.cfg.release_wait, checked_delete).await.unwrap_or(false);
        tracing::info!(proto = h.m.proto.name(), external = %h.m.external, confirmed = ok,
            "portmap: local address or egress changed, mapping deleted");
    }

    /// UPnP 的只读检查：`GetSpecificPortMappingEntry` 看那条还在、还记在本机名下，`GetExternalIPAddress` 看
    /// 外部 IP 没变，都对才算过。检查失败（出错、超时、回应解析不了）也算没过：调用方走正常的续约（同一个端口的
    /// `AddPortMapping`，不删），守规范的路由器上那只是一次更新，代价是多写一次；当成过了的话，路由器重启丢了映射会一直报
    /// 失效的候选，直到租期过半。
    async fn upnp_check(&self, h: &Held) -> bool {
        let How::Upnp { ctl } = &h.how else { return true };
        let t = self.cfg.http_timeout;
        let entry = upnp::entry(&*self.net, ctl, h.m.external.port(), t).await;
        if !matches!(entry, Ok(Some(e)) if e == h.m.internal) {
            tracing::debug!(external = %h.m.external, ?entry, "portmap: upnp entry gone, not ours, or unreadable; renewing");
            return false;
        }
        let ip = upnp::external_ip(&*self.net, ctl, t).await;
        let ok = matches!(ip, Ok(ip) if ip == *h.m.external.ip());
        if !ok {
            tracing::debug!(external = %h.m.external, ?ip, "portmap: upnp external IP changed or unreadable; renewing");
        }
        ok
    }

    /// 要一次（`was` 有的是续约：同一种协议、同样的参数）。`last_upnp` 是本进程在这个网关上最后拿着的 UPnP 外部端口。
    async fn attempt(&self, g: &Gw, was: Option<&Held>, last_upnp: Option<u16>) -> Option<Held> {
        match was {
            Some(h) => match &h.how {
                How::Pcp { nonce } => self.pcp(g, Some(*nonce), Some(h.m.external)).await,
                How::Pmp => self.pmp(g, Some(h.m.external.port())).await,
                How::Upnp { ctl } => self.upnp(g, Some(ctl.clone()), Some(h.m.external.port())).await,
            },
            None => {
                if let Some(h) = self.pcp(g, None, None).await {
                    return Some(h);
                }
                if let Some(h) = self.pmp(g, None).await {
                    return Some(h);
                }
                self.upnp(g, None, last_upnp).await
            }
        }
    }

    fn dropped(&self, n: u64) {
        if n > 0 {
            self.set(|v| v.dropped += n);
        }
    }

    /// 发 `req` 给 `to`，等 `f` 认的回应：`rto` 起每次翻倍、一共发 `sends` 次。来源不是 `to`、超过 1100 字节的、`f` 不认的丢掉。
    async fn exchange<T>(&self, udp: &dyn PmUdp, to: SocketAddr, req: &[u8], mut f: impl FnMut(&[u8]) -> Option<T>) -> Option<T> {
        let mut buf = vec![0u8; MAX_UDP + 1];
        let mut wait = self.cfg.rto;
        let mut dropped = 0;
        let mut out = None;
        'sends: for _ in 0..self.cfg.sends {
            if udp.send_to(req, to).await.is_err() {
                break;
            }
            let deadline = Instant::now() + wait;
            loop {
                let Ok(Ok((n, from))) = tokio::time::timeout_at(deadline, udp.recv_from(&mut buf)).await else { break };
                if from != to || n > MAX_UDP {
                    dropped += 1;
                    continue;
                }
                match f(&buf[..n]) {
                    Some(t) => {
                        out = Some(t);
                        break 'sends;
                    }
                    None => dropped += 1,
                }
            }
            wait = wait.saturating_mul(2);
        }
        self.dropped(dropped);
        out
    }

    fn held(&self, proto: Proto, g: &Gw, external: SocketAddrV4, lifetime: u32, how: How) -> Held {
        let internal = SocketAddrV4::new(g.local, self.port);
        let m = PmMapping { proto, gateway: g.ip, internal, external, lifetime: Duration::from_secs(lifetime.into()) };
        let now = Instant::now();
        Held { m, how, at: now, checked: now }
    }

    async fn pcp(&self, g: &Gw, nonce: Option<[u8; 12]>, prev: Option<SocketAddrV4>) -> Option<Held> {
        let udp = self.net.udp().await.ok()?;
        let nonce = nonce.unwrap_or_else(crate::crypto::random);
        // 建议的外部地址：续约时是上一次给的；第一次只建议端口 = 内部端口（和 NAT-PMP 一样），IP 不建议
        let suggest = prev.unwrap_or(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, self.port));
        let req = pcp::map_request(&nonce, g.local, self.port, self.lease_secs(), Some(suggest));
        let to = SocketAddr::V4(SocketAddrV4::new(g.ip, self.cfg.pcp_port));
        match self.exchange(&*udp, to, &req, |d| pcp::parse_map(d, &nonce, self.port)).await? {
            pcp::Reply::Ok { lifetime, external } if lifetime > 0 && external.port() != 0 && !external.ip().is_unspecified() => {
                Some(self.held(Proto::Pcp, g, external, lifetime, How::Pcp { nonce }))
            }
            r => {
                tracing::debug!(reply = ?r, "portmap: pcp gave no mapping");
                None
            }
        }
    }

    async fn pmp(&self, g: &Gw, prev_port: Option<u16>) -> Option<Held> {
        let udp = self.net.udp().await.ok()?;
        let to = SocketAddr::V4(SocketAddrV4::new(g.ip, self.cfg.pcp_port));
        let ip = match self.exchange(&*udp, to, &pmp::addr_request(), pmp::parse_addr).await? {
            Ok(ip) if !ip.is_unspecified() => ip,
            r => {
                tracing::debug!(reply = ?r, "portmap: nat-pmp gave no external address");
                return None;
            }
        };
        let req = pmp::map_request(self.port, prev_port.unwrap_or(self.port), self.lease_secs());
        match self.exchange(&*udp, to, &req, |d| pmp::parse_map(d, self.port)).await? {
            Ok((port, life)) if port != 0 && life > 0 => Some(self.held(Proto::NatPmp, g, SocketAddrV4::new(ip, port), life, How::Pmp)),
            r => {
                tracing::debug!(reply = ?r, "portmap: nat-pmp gave no mapping");
                None
            }
        }
    }

    /// UPnP。`ctl` 有的是续约（用同一个控制点）；`own` 是本进程在这个网关上拿过的外部端口（续约时就是手里那个）：先要它，
    /// 718 时也只有它可能是本机自己留下的。没有就要内部端口。
    async fn upnp(&self, g: &Gw, ctl: Option<upnp::Control>, own: Option<u16>) -> Option<Held> {
        let t = self.cfg.http_timeout;
        let ctl = match ctl {
            Some(c) => c,
            None => {
                let udp = self.net.udp().await.ok()?;
                let mut dropped = 0;
                let loc = upnp::discover(&*udp, g, &self.cfg, &mut dropped).await;
                self.dropped(dropped);
                upnp::control(&*self.net, &loc?, g, &self.cfg).await?
            }
        };
        let ip = match upnp::external_ip(&*self.net, &ctl, t).await {
            Ok(ip) if !ip.is_unspecified() => ip,
            r => {
                tracing::debug!(reply = ?r, "portmap: upnp GetExternalIPAddress failed");
                return None;
            }
        };
        let internal = SocketAddrV4::new(g.local, self.port);
        let lease = self.lease_secs();
        let mut ext = own.unwrap_or(self.port);
        let mut own = own;
        // 先要原来的端口；端口冲突换一个随机的；要求内外端口一样的用内部端口。最多 3 次
        for _ in 0..3 {
            match upnp::add(&*self.net, &ctl, ext, internal, lease, t).await {
                Ok(port) => return Some(self.held(Proto::Upnp, g, SocketAddrV4::new(ip, port), lease, How::Upnp { ctl })),
                // 只给永久租期的不要：进程被杀时永久映射会一直留在路由器上。这一轮按 UPnP 不可用算（退避）
                Err(upnp::SoapErr::Upnp(upnp::E_PERMANENT_ONLY)) => {
                    tracing::debug!(lease_s = lease, "portmap: upnp gateway only grants permanent leases, refused");
                    return None;
                }
                // 冲突的正好是本进程拿过的端口：路由器上那条还记在本机名下（有的路由器重复加同一条也回 718）就删掉、再要
                // 同一个（外部地址不变）；记在别人名下（路由器重启后被别人占了）不删，换随机端口。查不了是谁的、删不掉的，这一轮
                // 算失败（续约失败会马上从头再要一次，还不行按不支持退避），下一轮还要这个端口：换随机端口的话本机原来那条就没人
                // 续、也没人删了
                Err(upnp::SoapErr::Upnp(upnp::E_CONFLICT)) if own == Some(ext) => {
                    own = None;
                    match upnp::entry(&*self.net, &ctl, ext, t).await {
                        Ok(Some(e)) if e == internal => {
                            let r = upnp::delete(&*self.net, &ctl, ext, t).await;
                            tracing::debug!(external_port = ext, deleted = ?r, "portmap: upnp port conflicted with our own stale entry");
                            r.ok()?;
                        }
                        Ok(Some(_)) => ext = random_port(),
                        // 路由器说这个端口上没有映射：再要一次同一个
                        Ok(None) => {}
                        Err(err) => {
                            tracing::debug!(
                                external_port = ext,
                                ?err,
                                "portmap: upnp could not tell whose the conflicting entry is, keeping the port"
                            );
                            return None;
                        }
                    }
                }
                Err(upnp::SoapErr::Upnp(upnp::E_CONFLICT)) => ext = random_port(),
                Err(upnp::SoapErr::Upnp(upnp::E_SAME_PORT)) if ext != self.port => ext = self.port,
                Err(e) => {
                    tracing::debug!(err = ?e, "portmap: upnp AddPortMapping failed");
                    return None;
                }
            }
        }
        None
    }

    /// 删映射。返回网关确认了没有（回了成功；回错误码的不算）。
    async fn delete(&self, g: &Gw, h: &Held) -> bool {
        match &h.how {
            How::Pcp { nonce } => {
                let Ok(udp) = self.net.udp().await else { return false };
                let req = pcp::map_request(nonce, g.local, self.port, 0, None);
                let to = SocketAddr::V4(SocketAddrV4::new(g.ip, self.cfg.pcp_port));
                matches!(self.exchange(&*udp, to, &req, |d| pcp::parse_map(d, nonce, self.port)).await, Some(pcp::Reply::Ok { .. }))
            }
            How::Pmp => {
                let Ok(udp) = self.net.udp().await else { return false };
                let to = SocketAddr::V4(SocketAddrV4::new(g.ip, self.cfg.pcp_port));
                matches!(self.exchange(&*udp, to, &pmp::map_request(self.port, 0, 0), |d| pmp::parse_map(d, self.port)).await, Some(Ok(_)))
            }
            How::Upnp { ctl } => upnp::delete(&*self.net, ctl, h.m.external.port(), self.cfg.http_timeout).await.is_ok(),
        }
    }
}

//! 网关公开配置、身份、信令、链路路径与处理函数包装类型。
//! 公开签名里绝不出现 `pa_link::*` 类型，仅暴露本 crate 类型、`pa_proto` 值类型与构造入口处的 `pa_e2e` / `pa_client` 句柄。

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use pa_link::direct::srflx::StunFallbackPolicy;
use pa_proto::id::Fpr;

use crate::channel::GateRequest;
use crate::derived::{DerivedLimits, TcpForwardAllowlist};
use crate::error::GateError;
use crate::idem::{GateClock, IdemConfig, SystemGateClock};
use crate::link::{hub_meta_from_link, hub_meta_to_link};
use crate::policy::{DenyAllTickets, PersonResolver, SinglePerson, TicketVerifier};

pub use pa_proto::hub::{DEFAULT_STUN_SERVERS as DEFAULT_LINK_STUN_SPECS, HubZone as GateHubZone};

/// `RosterState::Behind` 时在途动作通道的默认宽限期（2 分钟，`docs/specs/gate-policy.md` §5.2）。
pub const DEFAULT_BEHIND_GRACE: Duration = Duration::from_secs(120);

/// [`crate::Gate`] 的承载配置（`pa-link` 的 `HostConfig` 里网关放给调用方的那几项）。
#[derive(Clone, Debug)]
pub struct GateConfig {
    /// QUIC 的 UDP 套接字绑哪儿（生产是双栈 `[::]:0`）；`None` = 不开 QUIC、不试直连（只有本机管道和 Relay）。
    pub quic_bind: Option<SocketAddr>,
    /// UDP 套接字绑到哪块网卡（开着 TUN 模式 VPN 时用）；`None` = 不绑。
    pub bind_if: Option<String>,
    /// 本端开不开直连。
    pub direct_enabled: bool,
}

impl Default for GateConfig {
    fn default() -> GateConfig {
        GateConfig { quic_bind: Some(SocketAddr::from(([0u16; 8], 0))), bind_if: None, direct_enabled: true }
    }
}

/// 整次 STUN 解析的超时上限：超时按解析失败处理，不阻塞启动。
pub(crate) const STUN_RESOLVE_TIMEOUT: Duration = Duration::from_secs(4);

/// 调用方对 STUN 列表的实际意图。
///
/// 不能只凭已装配好的有效列表是否为空来反推：`pamesh daemon` 在用户未配置 `[link].stun` 的默认路径下，
/// 会把非隧道名册 Hub STUN 与内置 Cloudflare 兜底拼成非空列表；这仍是默认意图，解析超时或空结果要保留兜底地址。
/// 显式配置的列表必须禁止公共回退，`none` 必须关闭 STUN。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StunListIntent {
    /// 用户未显式配置 STUN（默认路径）；解析超时或空结果回落到默认兜底地址。
    Default,
    /// 用户显式配置了非空 STUN 列表；禁止公共回退，超时或全部失败返回空。
    Explicit,
    /// 用户显式写 `none`；不解析，直接关闭 STUN。
    Disabled,
}

impl StunListIntent {
    /// 从用户配置的原始 STUN 列表判定意图；不能把名册 Hub / 默认兜底拼进来的有效列表传进来。
    pub fn from_specs(specs: &[String]) -> Self {
        let cleaned: Vec<&str> = specs.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
        if cleaned.is_empty() {
            return Self::Default;
        }
        if cleaned.iter().all(|s| s.eq_ignore_ascii_case("none")) {
            return Self::Disabled;
        }
        Self::Explicit
    }
}

/// 解析并校验供 `pa-link` 直连使用的 STUN 地址列表（整次解析 4 秒上限，永不阻塞启动）。
///
/// 按输入自身推断意图（兼容 `pamesh netcheck` 与直接库调用）：
/// - 空列表（含全空白）：走默认路径，使用 [`DEFAULT_LINK_STUN_SPECS`]（内置 Cloudflare 公共 STUN 的 IPv4、IPv6 字面量），
///   超时或空结果时回落到 `pa_link::direct::srflx::FALLBACK_STUN_SERVERS`（与默认列表同一对）；
/// - 只含 `"none"`（忽略首尾空白和 ASCII 大小写，可重复）：返回空列表，关闭 STUN；
/// - 其他非空列表：视为显式自建/指定服务器，**禁止公共回退**。DNS 失败、无结果、解析到 fake-IP（`198.18.0.0/15`）或走分流路由的
///   地址只丢弃该项（其余合法项照用）；整次解析 4 秒超时或全部失败时返回空列表，绝不追加或改用 Cloudflare 公共 STUN。
///
/// 已装配好非空有效列表的调用方（例如 `pamesh daemon` 的默认路径）应改用 [`resolve_stun_servers_for_intent`] 明确意图。
pub async fn resolve_stun_servers(specs: &[String]) -> Vec<SocketAddr> {
    resolve_stun_servers_for_intent(specs, StunListIntent::from_specs(specs)).await
}

/// 按调用方实际意图解析 STUN 地址列表（整次解析 4 秒上限，永不阻塞启动）。
///
/// - [`StunListIntent::Default`]：即使 `specs` 已经拼入了非空名册 Hub STUN 与默认兜底，仍按默认路径允许兜底；
///   超时或空结果返回 `pa_link::direct::srflx::FALLBACK_STUN_SERVERS`；`specs` 为空/全空白/只含 `none` 时使用
///   [`DEFAULT_LINK_STUN_SPECS`]。
/// - [`StunListIntent::Explicit`]：忽略 `none` 项后按显式列表解析，禁止公共回退；超时或全部失败返回空列表。
/// - [`StunListIntent::Disabled`]：不调用解析器，直接返回空列表。
pub async fn resolve_stun_servers_for_intent(specs: &[String], intent: StunListIntent) -> Vec<SocketAddr> {
    let fallback = pa_link::direct::srflx::FALLBACK_STUN_SERVERS;
    resolve_stun_servers_with_timeout(specs, intent, STUN_RESOLVE_TIMEOUT, &fallback, |own_specs, fallback, allow_fallback| async move {
        #[cfg(feature = "test-hooks")]
        if let Ok((delay, result)) = STUN_RESOLVER_FOR_TEST.try_with(|resolve| resolve(&own_specs, &fallback, allow_fallback)) {
            tokio::time::sleep(delay).await;
            return result;
        }
        let env = pa_link::SystemNetEnv::new(pa_link::netenv::POLL_EVERY);
        let refs: Vec<&str> = own_specs.iter().map(String::as_str).collect();
        let policy = if allow_fallback { StunFallbackPolicy::Allow } else { StunFallbackPolicy::Forbid };
        pa_link::direct::srflx::resolve_stun_servers_with_policy(&refs, &fallback, policy, &*env).await
    })
    .await
}

/// 把输入整理成解析器实际要看的列表，并返回是否允许默认兜底；`Disabled` 返回 `None`（不调用解析器）。
fn prepare_stun_specs(specs: &[String], intent: StunListIntent) -> Option<(Vec<String>, bool)> {
    if intent == StunListIntent::Disabled {
        return None;
    }
    let filtered: Vec<String> =
        specs.iter().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none")).collect();
    match intent {
        StunListIntent::Default => {
            let own_specs = if filtered.is_empty() { DEFAULT_LINK_STUN_SPECS.iter().map(|s| (*s).to_owned()).collect() } else { filtered };
            Some((own_specs, true))
        }
        StunListIntent::Explicit => Some((filtered, false)),
        StunListIntent::Disabled => None,
    }
}

/// 策略层的超时与兜底实现（注入实际解析动作，测试用假 DNS / 路由 / 时钟跑同一套判定）。
///
/// - `Default`：允许 `fallback`；超时或空结果回落 `fallback`；
/// - `Explicit`：禁止回退，解析器拿不到回退列表，超时或空结果返回空；
/// - `Disabled`：直接返回空，不调用解析器。
pub(crate) async fn resolve_stun_servers_with_timeout<F, Fut>(
    specs: &[String],
    intent: StunListIntent,
    timeout: Duration,
    fallback: &[SocketAddr],
    resolve: F,
) -> Vec<SocketAddr>
where
    F: FnOnce(Vec<String>, Vec<SocketAddr>, bool) -> Fut,
    Fut: Future<Output = Vec<SocketAddr>>,
{
    let Some((own_specs, allow_fallback)) = prepare_stun_specs(specs, intent) else {
        return Vec::new();
    };
    let provided_fallback = if allow_fallback { fallback.to_vec() } else { Vec::new() };
    let on_timeout = if allow_fallback { fallback.to_vec() } else { Vec::new() };
    let resolved = tokio::time::timeout(timeout, resolve(own_specs, provided_fallback, allow_fallback)).await.unwrap_or(on_timeout);
    if resolved.is_empty() && allow_fallback { fallback.to_vec() } else { resolved }
}

#[cfg(feature = "test-hooks")]
tokio::task_local! {
    /// 只在当前测试任务内替代实际网络解析，保留上层意图传递、策略判定与超时。
    #[doc(hidden)]
    pub static STUN_RESOLVER_FOR_TEST: fn(&[String], &[SocketAddr], bool) -> (Duration, Vec<SocketAddr>);
}

/// [`crate::Gate`] 的扩展安全选项（M2 人层、M3 验票、幂等配置、派生会话上限、`fwd.tcp` 白名单、`Behind` 宽限期、时钟、直连网络参数）。
///
/// 与 [`GateConfig`] 拆分保持结构体字面量兼容。
#[derive(Clone)]
pub struct GateOptions {
    pub persons: Arc<dyn PersonResolver>,
    pub tickets: Arc<dyn TicketVerifier>,
    pub clock: Arc<dyn GateClock>,
    pub idem: IdemConfig,
    pub derived_limits: DerivedLimits,
    pub tcp_allowlist: TcpForwardAllowlist,
    pub behind_grace: Duration,
    pub stun_servers: Vec<SocketAddr>,
    pub portmap_enabled: bool,
    pub excluded_ifaces: Option<Vec<String>>,
    pub corp_if_allowlist: Vec<String>,
}

impl Default for GateOptions {
    fn default() -> GateOptions {
        GateOptions {
            persons: Arc::new(SinglePerson),
            tickets: Arc::new(DenyAllTickets),
            clock: Arc::new(SystemGateClock),
            idem: IdemConfig::default(),
            derived_limits: DerivedLimits::default(),
            tcp_allowlist: TcpForwardAllowlist::default(),
            behind_grace: DEFAULT_BEHIND_GRACE,
            stun_servers: Vec::new(),
            portmap_enabled: false,
            excluded_ifaces: None,
            corp_if_allowlist: Vec::new(),
        }
    }
}

impl std::fmt::Debug for GateOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GateOptions")
            .field("idem", &self.idem)
            .field("derived_limits", &self.derived_limits)
            .field("behind_grace", &self.behind_grace)
            .field("stun_servers", &self.stun_servers.len())
            .field("portmap_enabled", &self.portmap_enabled)
            .field("excluded_ifaces", &self.excluded_ifaces.as_ref().map(Vec::len))
            .finish_non_exhaustive()
    }
}

impl GateOptions {
    pub fn with_persons(mut self, persons: Arc<dyn PersonResolver>) -> Self {
        self.persons = persons;
        self
    }

    pub fn with_tickets(mut self, tickets: Arc<dyn TicketVerifier>) -> Self {
        self.tickets = tickets;
        self
    }

    pub fn with_clock(mut self, clock: Arc<dyn GateClock>) -> Self {
        self.clock = clock;
        self
    }

    pub fn with_idem(mut self, idem: IdemConfig) -> Self {
        self.idem = idem;
        self
    }

    pub fn with_derived_limits(mut self, limits: DerivedLimits) -> Self {
        self.derived_limits = limits;
        self
    }

    pub fn with_tcp_allowlist(mut self, allowlist: TcpForwardAllowlist) -> Self {
        self.tcp_allowlist = allowlist;
        self
    }

    pub fn with_behind_grace(mut self, grace: Duration) -> Self {
        self.behind_grace = grace;
        self
    }

    pub fn with_stun_servers(mut self, stun_servers: Vec<SocketAddr>) -> Self {
        self.stun_servers = stun_servers;
        self
    }

    pub fn with_portmap_enabled(mut self, enabled: bool) -> Self {
        self.portmap_enabled = enabled;
        self
    }

    /// 覆盖直连候选过滤的默认排除网卡前缀列表；`None` 保持 `pa-netenv` 默认表。
    pub fn with_excluded_ifaces(mut self, excluded: Vec<String>) -> Self {
        self.excluded_ifaces = Some(excluded);
        self
    }

    pub fn with_corp_if_allowlist(mut self, allowlist: Vec<String>) -> Self {
        self.corp_if_allowlist = allowlist;
        self
    }
}

/// 一台 Hub 的元数据：`hub_id` 按连接配（不是全局单例）。
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct GateHubMeta {
    pub hub_id: String,
    pub zone: GateHubZone,
    /// 到这台 Hub 的往返时延（毫秒），预留字段：网关自己不量，仓库里构造它的地方也都填 `None`。填了值的话，多 Hub 选路和
    /// 回切比高低时同区域内按它升序排；都是 `None` 时就是先按区域、再按登记顺序（`docs/specs/link-protocol.md` §4）。
    pub rtt_ms: Option<u32>,
}

/// 对端当前主发送链路的抽象分类（绝不暴露原始对端 IP）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GateLinkPath {
    /// 本机进程内管道（0 跳）。
    LocalPipe,
    /// 同网段内网 / Wi-Fi / VPN 直连（1 跳：RFC1918 / CGNAT `100.64/10` / `198.18/15` / Link-Local / Loopback / IPv6 ULA & `fe80::/10`）。
    LanDirect,
    /// 公网 UDP 穿透 P2P 直连（1 跳：其他公网单播地址）。
    P2pDirect,
    /// 经 Hub Relay 中继（2 跳）。
    HubRelay,
    /// 正在建链或暂无活跃发送路由。
    Connecting,
}

impl GateLinkPath {
    /// 链路跳数（`LocalPipe`/`Connecting` 为 0，`LanDirect`/`P2pDirect` 为 1，`HubRelay` 为 2）。
    pub fn hops(self) -> u8 {
        match self {
            Self::LocalPipe | Self::Connecting => 0,
            Self::LanDirect | Self::P2pDirect => 1,
            Self::HubRelay => 2,
        }
    }

    /// 稳定机器可读枚举串（供 HTTP JSON 序列化与前端样式匹配）。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LocalPipe => "local_pipe",
            Self::LanDirect => "lan_direct",
            Self::P2pDirect => "p2p_direct",
            Self::HubRelay => "hub_relay",
            Self::Connecting => "connecting",
        }
    }

    /// 供产品界面展示的中文连接方式标签。
    pub fn display_label(self) -> &'static str {
        match self {
            Self::LocalPipe => "本机管道直连 (0 跳)",
            Self::LanDirect => "内网/Wi-Fi 直连 (1 跳)",
            Self::P2pDirect => "P2P 公网直连 (1 跳)",
            Self::HubRelay => "Hub Relay 中继 (2 跳)",
            Self::Connecting => "建链中",
        }
    }

    /// 按对端 `IpAddr` 将 QUIC 直连地址分类为 [`GateLinkPath::LanDirect`] 或 [`GateLinkPath::P2pDirect`]（自动解包 IPv4-mapped IPv6）。
    pub fn classify_direct_ip(ip: IpAddr) -> Self {
        if pa_netenv::is_local_or_private_ip(ip) { Self::LanDirect } else { Self::P2pDirect }
    }
}

/// 单个已建链对端的脱敏连接方式与延迟快照（绝不包含原始对端 IP）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatePeerLinkStatus {
    pub peer_cid: String,
    pub path: GateLinkPath,
    pub hops: u8,
    pub srtt_ms: Option<u32>,
    pub route_count: usize,
    pub has_direct_backup: bool,
    pub has_relay_backup: bool,
}

/// 一个本地身份（私钥在里面，`Debug` 只打 cid 和 FPR）。带着从身份密钥算出来的 FPR，[`crate::Gate::add_node`] 拿它和名册核对。
#[derive(Clone)]
pub struct GateIdentity {
    pub(crate) inner: Arc<dyn pa_link::LocalIdentity>,
    pub(crate) fpr: Fpr,
    /// [`GateIdentity::from_member`] 建的身份所绑的共享名册（[`crate::Gate::add_node`] 核对是不是本网关那一个）。
    pub(crate) shared: Option<Arc<pa_e2e::SharedRoster>>,
}

impl GateIdentity {
    /// 用 `pa-e2e` 的身份建；种类按名册给（`pa-e2e` 的身份里不存种类，[`crate::Gate::add_node`] 会和名册核对）。
    pub fn from_e2e(id: &pa_e2e::Identity, kind: pa_e2e::Kind) -> GateIdentity {
        GateIdentity { inner: crate::bridge::roster::E2eIdentity::new(id, kind), fpr: id.fpr(), shared: None }
    }

    /// 多身份入口：从该身份独占的 [`pa_e2e::MemberSession`] 取本地身份，种类按共享名册核对。
    ///
    /// 会话锁中毒、本身份不在册或已吊销一律 [`GateError::Denied`]（fail-closed，防枚举，与 [`crate::Gate::add_node`] 同一结论）。
    /// 会话绑的共享名册随身份带上，[`crate::Gate::add_node`] 只收绑在本网关同一个 `SharedRoster` 上的会话。
    pub fn from_member(member: Arc<pa_e2e::MemberSession>) -> Result<GateIdentity, GateError> {
        let fpr = member.identity().fpr();
        let shared = member.shared_roster().clone();
        match crate::bridge::roster::E2eIdentity::from_member(member) {
            Ok(inner) => Ok(GateIdentity { inner, fpr, shared: Some(shared) }),
            Err(why) => {
                tracing::warn!(fpr = %fpr.short(), why = %why, "pa-gate: member identity rejected (fail-closed)");
                Err(GateError::Denied)
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn from_link(inner: Arc<dyn pa_link::LocalIdentity>, fpr: Fpr) -> GateIdentity {
        GateIdentity { inner, fpr, shared: None }
    }

    pub fn cid(&self) -> &str {
        self.inner.cid()
    }

    /// 身份密钥的 FPR。
    pub fn fpr(&self) -> Fpr {
        self.fpr
    }
}

impl std::fmt::Debug for GateIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GateIdentity").field("cid", &self.cid()).field("fpr", &self.fpr).finish_non_exhaustive()
    }
}

/// 一台 Hub 的信令和 Relay（一台 Hub 一个，不聚合）。
#[derive(Clone)]
pub struct GateSignaling {
    pub(crate) inner: Arc<dyn pa_link::Signaling>,
}

impl GateSignaling {
    /// 用这台 Hub 的信箱客户端建（客户端要打开 `Config::signals`；`signals` 是 `Client::start` 交出来的 `Streams::signals`）。
    ///
    /// **网关拿着 `client` 的一份句柄（强引用）**：`pa-client` 说的「所有句柄都丢掉等于 `close`」，网关手里这份也算。
    /// 它挂在这台 Hub 所在的本地身份上，只有两种情况网关才放：`GateNode::remove_hub` 摘掉这台 Hub（这台 Hub 的后台协程
    /// 收到停止以后放，不是当场）；或者这个身份没了——`Gate::close`、`GateNode::close` 只停收信令、不摘 Hub，要等外面拿着的
    /// `GateNode` 克隆和这个身份的会话任务都放掉才放。所以交给网关以后，只丢掉自己手里的 `Client` **不会**结束驱动：Hub
    /// 连接不断、状态文件锁（`<state_path>.lock`）不放、`Streams::events` 不关，靠事件流结束才归还的东西也一直占着（比如
    /// 宿主事件泵拿着的共享名册连接事件喂入方凭据，`SharedRoster::link_events_guard`）；用同一个状态文件再
    /// `Client::start` 会一直报锁被占（`StartError::is_locked`）。
    ///
    /// 要停或者换实例，一律先在任意一份克隆上 `close().await`（可以重复调用），再用同一个状态文件起新的：
    ///
    /// ```ignore
    /// old.close().await?; // 先停旧的：驱动收尾、锁放掉；网关手里那份跟着失效，这台 Hub 的信令和 Relay 从此报不可用
    /// let (client, streams) = Client::start(cfg)?; // 再起新的
    /// ```
    ///
    /// `close().await` 返回时驱动已经收尾、锁已经放了，事件流也到头了；但读 `Streams::events` 的任务要等下次被调度、读到
    /// 结束才退出，靠它归还的东西（上面说的喂入方凭据）**不保证当场还**。要等它还清，宿主的关闭流程得等读事件流的那个任务结束
    /// 再返回。
    ///
    /// 不要写成 `self.client = Client::start(cfg)?`：右边先求值，那时旧句柄还活着（网关也拿着），必然报锁被占。
    /// `close` 以后网关不会自己换用新起的 `Client`，新的要连同新建的 `GateSignaling` 重新挂上去：旧的还占着节点 Hub 表里
    /// 同一个 `hub_id` 的位置（`close` 不摘），直接 `GateNode::add_hub` 报重复（`GateError::Transport`）。同一个 `hub_id`
    /// 要先 `GateNode::remove_hub` 再 `add_hub` 新的；或者关掉这个身份，等它的节点放掉（节点还在时同一个 cid 再加报重复）
    /// 以后再 `Gate::add_node`。
    pub fn mailbox(
        client: pa_client::mailbox::Client,
        signals: tokio::sync::mpsc::Receiver<pa_client::mailbox::Sig>,
        meta: GateHubMeta,
    ) -> GateSignaling {
        GateSignaling { inner: crate::bridge::signaling::HubSignaling::with_meta(client, signals, hub_meta_to_link(meta)) }
    }

    #[cfg(test)]
    pub(crate) fn from_link(inner: Arc<dyn pa_link::Signaling>) -> GateSignaling {
        GateSignaling { inner }
    }

    pub fn hub_meta(&self) -> GateHubMeta {
        hub_meta_from_link(self.inner.hub_meta())
    }
}

impl std::fmt::Debug for GateSignaling {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GateSignaling").field("hub", &self.hub_meta()).finish()
    }
}

pub(crate) type BoxFut = Pin<Box<dyn Future<Output = ()> + Send>>;

/// 服务处理函数：对方开这个服务、过了策略→新鲜度→幂等三步检查以后调用（[`crate::GateNode::serve`]）。
#[derive(Clone)]
pub struct GateHandler {
    pub(crate) f: Arc<dyn Fn(GateRequest) -> BoxFut + Send + Sync>,
}

impl GateHandler {
    pub fn new<F, Fut>(f: F) -> GateHandler
    where
        F: Fn(GateRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        GateHandler { f: Arc::new(move |r| Box::pin(f(r))) }
    }
}

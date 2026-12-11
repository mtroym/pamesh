//! `pa-link` 只依赖的几个 trait：名册、本地身份、信令（含 Relay）、时间、本机网卡。
//!
//! 适配写在 `pa-gate` 的内部桥接层里：`pa-e2e` 实现 [`Roster`]、[`LocalIdentity`]，
//! `pa-client` 实现 [`Signaling`]。本 crate 自己的测试用 `testkit` 里的假实现。

use async_trait::async_trait;
use bytes::Bytes;
use std::sync::Arc;
use tokio::sync::{mpsc, watch};
use zeroize::Zeroizing;

use crate::types::{ConnDecision, ConnReq, Fpr, Kind, LinkPeer, RosterHead, RosterState, ServiceReq};

/// 名册的只读视图（`pa-e2e` 实现）。
///
/// 所有方法都是同步的、应该很快（读内存里的状态）：`pa-link` 会在握手的关键路径上调用。
pub trait Roster: Send + Sync + 'static {
    /// 钉住的创世条目哈希 `h_0`。
    fn genesis(&self) -> [u8; 32];
    /// 当前名册头 `(n, acc_n)`。
    fn head(&self) -> RosterHead;
    /// 第 `n` 条的累积哈希，用来判分叉（握手确认之后第 1 条）。`n` 超过本地名册头时返回 `None`。
    fn acc_at(&self, n: u32) -> Option<[u8; 32]>;
    /// 已追平 / 落后 / 冻结 / home 失联。
    fn state(&self) -> RosterState;
    /// 名册此刻是不是**真正确认过追平**：`resume` 的 10 分钟上限从「最近一次确认以后、第一次确认不了」起算，只有
    /// 确认才清零（`docs/specs/link-protocol.md` §3.2）。`state()` 报 `CaughtUp` 时不一定确认了：比如断开名册 home 以后的前 T
    /// （默认 10 分钟）里共享名册仍报 `CaughtUp`；[`Roster::handshake_hold`] 为真时（等满放弃了对端声称的更新名册头、
    /// 影子重放还没追上本端已有的条数）也没确认。
    ///
    /// 默认实现是 `state() == CaughtUp`：没有 home 连接的实现（测试名册），追平就算确认。包着共享名册的实现（`pa-gate` 的
    /// `E2eRoster` / `GatedRoster`、linkprobe 的 `ProbeRoster`）交共享名册报的事实。由「确认」变成「没确认」时必须递增 [`Roster::changes`]（和状态变化
    /// 同一个约定），`pa-link` 据此记下计时的起点；晚一次通知，起点就晚一次。
    fn confirmed(&self) -> bool {
        self.state() == RosterState::CaughtUp
    }
    /// 名册报 `CaughtUp`，但 Link **握手**要按名册落后处理（「只拦握手」）：为真时 `pa-link` 的握手
    /// 闸门（握手第 4 步和确认时复核、发起方发第 1 条之前和收到第 2 条时、建 Relay 之前、直连尝试，以及 Dial 要新建会话时）
    /// 把 `CaughtUp` 当 `Behind`：`new` 拒，`resume` 按 [`crate::consts::Timing::roster_resume_limit`]。别的地方照 `state()`
    /// 处理：Dial 在已有会话上开新通道、入站 Relay 信令（不排队，真正握手时再由闸门判）、`idle_end`、名册变化时结束会话，都和
    /// `CaughtUp` 一样。`state()` 不是 `CaughtUp` 时不看它。
    ///
    /// 共享名册在两种情况下为真：等满 `ROSTER_WAIT` 放弃了对端声称的更新名册头、条目还没到（重连的 welcome 不清）；影子重放
    /// 还没追上本端已有的条数。为真时 [`Roster::confirmed`] 必须为假（`pa-link` 也按没确认计时）。
    ///
    /// 没有默认实现：默认 `false` 时，包着别的名册、忘了转交的实现编译照过，悄悄 fail-open。每个实现
    /// 都要显式写：**包着别的名册的必须转交**（`pa-gate` 的 `E2eRoster` / `GatedRoster`、linkprobe 的 `ProbeRoster`，测试里的
    /// 包装也一样），自己管状态的按语义返回（没有「放弃等待」「影子重放」这两件事的就是 `false`）。
    fn handshake_hold(&self) -> bool;
    /// 在册、没被吊销的成员（任何种类都返回，种类由 `pa-link` 自己查）。
    fn member(&self, cid: &str) -> Option<LinkPeer>;
    /// 同上，按指纹查。
    fn member_by_fpr(&self, fpr: &Fpr) -> Option<LinkPeer>;
    /// 名册里有没有两个在册成员的 KexPub 都等于它。
    fn kex_clash(&self, kex_pub: &[u8; 32]) -> bool;
    /// device 报了比本地新的名册头：本端进入名册落后（握手确认之后第 1 条）。`pa-link` 只管交上来、照样以 BYE `roster`
    /// 关这条路由；离谱（比本地知道的大太多）的不理、等满放弃过的同一个名册头不再重新等（放弃以后共享名册在条目到达前只拦握手，见 [`Roster::handshake_hold`]），
    /// 这些判断由实现做（`pa-gate` 交给 `pa-e2e` 的 `Session::note_peer_head`，和信封第 6 步同一份规则）。实现还要按位置记下
    /// `head` 的累积哈希，名册长到那一条时核对、对不上按分叉冻结（`docs/specs/e2e.md` §4.1「对端名册头检查点」）：只按条数算到达的话，
    /// Hub 在那个位置换一条别的合法条目就能解除拦握手。
    fn note_newer_head(&self, from: &Fpr, head: RosterHead);
    /// 分叉证据：device → 冻结，node → 只告警（握手确认之后第 1 条）。
    fn note_fork(&self, from: &Fpr, head: RosterHead);
    /// 名册的版本号：名册有任何变化（追加条目、吊销、冻结、追平、落后）就加 1。
    ///
    /// 不用 `events() -> broadcast::Receiver<RosterEvent>`：broadcast 在接收端落后时会丢事件
    /// （`Lagged`），丢掉的可能正是一条吊销。这里改成不丢的做法：`watch` 只保留最新值，
    /// 不会丢「变了」这件事；`pa-link` 每次看到变化，就按当前名册全量重新核对所有会话和进行中的握手
    /// （对方还在册、种类、KexPub 撞车、本端自己还在册、名册状态），不依赖逐条事件。
    fn changes(&self) -> watch::Receiver<u64>;
}

/// 本地身份（`pa-e2e` 实现）。一个 `LinkHost` 可以有多个。
pub trait LocalIdentity: Send + Sync + 'static {
    fn cid(&self) -> &str;
    fn kind(&self) -> Kind;
    /// X25519 私钥。snow 要原始私钥，`K_AB` 的 X25519 也用它。
    fn kex_secret(&self) -> Zeroizing<[u8; 32]>;
}

/// 时间（测试注入）。单调钟用 tokio 的 `Instant`（测试里 `tokio::time::pause()`），墙钟和含睡眠的钟从这里拿。
pub trait Clock: Send + Sync + 'static {
    /// 墙钟毫秒（协议里的 `ts`）。
    fn wall_ms(&self) -> u64;
    /// 含睡眠的单调钟，毫秒，起点任意、只能拿来相减（睡眠检测用）：
    /// 机器睡着时照样走、不受 NTP 影响。和单调钟（tokio 的 `Instant`，睡着时不走）比，多走的就是睡掉的时间。
    /// `None` = 平台没有这样的钟（或者这次读失败了），调用方走睡眠检测的「退路」。实现不能拿墙钟顶替，不然 pa-link
    /// 分不出自己是不是在退路上。
    fn boot_ms(&self) -> Option<u64>;
}

/// 系统时钟：墙钟是 `SystemTime`；含睡眠的钟 Linux 是 `CLOCK_BOOTTIME`、macOS 是 `CLOCK_MONOTONIC`（见 [`crate::sys::boot_ms`]）。
/// 别的平台没有含睡眠的单调钟，`boot_ms` 返回 `None`（退回比墙钟，只标可疑、不判死）。
#[derive(Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn wall_ms(&self) -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
    }
    fn boot_ms(&self) -> Option<u64> {
        crate::sys::boot_ms()
    }
}

/// 本机网卡地址（给 host 候选和网络变化用）。生产用 [`crate::netenv::SystemNetEnv`]，
/// 测试注入假的（`testkit::FakeNetEnv`，或者 `vnet::VirtualNet::net_env`）。
///
/// 只给原始数据：候选怎么选、怎么过滤、怎么截断由调用方定。
pub trait NetEnv: Send + Sync + 'static {
    /// 当前所有网卡地址（含回环、链路本地、临时 / 弃用的 IPv6，每条带网卡名和标志）。
    /// 出错返回 `Err`（调用方不要把它当成「地址全没了」，否则一次读失败就是一次网络变化）。
    fn addrs(&self) -> std::io::Result<Vec<crate::netenv::IfAddr>>;
    /// 地址变了的通知：值是版本号，**原始列表有任何变化**就加 1（包括 `awdl0` / `utun*` 的链路本地地址增减、排除网卡变动、
    /// 临时 IPv6 轮换；可以合并、晚到，不会丢「变了」这件事，同 [`Roster::changes`]）。调用方必须拿按候选规则选出来的候选去比并去抖
    /// （如 `direct::cand::host_ips` + `NetWatch`），不能把每次通知都当成网络变化。
    /// 生产实现靠轮询（默认每 5 秒比一次），没有系统的实时通知。
    fn changed(&self) -> watch::Receiver<u64>;
    /// 当前全局默认路由的出口网卡名（`ipv6 = false` 查 IPv4，`true` 查 IPv6；按出口网卡过滤 STUN 结果，防 VPN 的假 IP 混进来）。
    /// 平台不支持、没有默认路由或测试桩未配路由时返回 `None`。
    fn default_iface(&self, _ipv6: bool) -> Option<String> {
        None
    }
    /// 发往目的地址 `dst`（不绑网卡时按全局路由表）走的出口网卡名。查不到返回 `None`。
    fn route_iface(&self, _dst: std::net::IpAddr) -> Option<String> {
        None
    }
    /// 发往目的地址 `dst` 且套接字绑定到 `bound_if` 时的出口网卡名（macOS 上尊重 `RTF_IFSCOPE` 限定路由）。
    fn route_iface_scoped(&self, dst: std::net::IpAddr, bound_if: Option<&str>) -> Option<String> {
        let _ = bound_if;
        self.route_iface(dst)
    }
}

/// welcome 里的 `caps`。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Caps {
    pub sig: bool,
    pub relay: bool,
}

/// 连接级策略（`docs/specs/link-protocol.md` §5）：由网关（`pa-gate`）提供，`pa-link` 在建会话、交换候选、
/// 建 Relay 之前问它。经 [`crate::HostConfig::policy`] 交给 `LinkHost`，不给 = [`AllowAllPolicy`]。
///
/// 各调用点和被拒时的行为见 `docs/specs/link-protocol.md` §5 的表。
/// 实现必须同步、很快、不阻塞（会在握手的关键路径上调），并且对同一输入给同一结论。
pub trait ConnPolicy: Send + Sync + 'static {
    fn check(&self, req: &ConnReq<'_>) -> ConnDecision;
    /// 入站服务可见性（防枚举，`docs/specs/link-protocol.md` §3.1）：对方 OPEN 一个已注册的服务时，在 `pa-link` 判 `bad` / `limit`、
    /// 交付处理函数之前调；`false` = 当作没注册，回 REJECT `nosvc`（和真没注册线上不可区分）。默认 `true`。
    ///
    /// `Core::on_open` 在判 `bad` / `limit` 之前调它，派发给处理函数之前再复核一次。
    fn allow_service(&self, _req: &ServiceReq<'_>) -> bool {
        true
    }
}

/// 默认策略：一概放行、允许直连（等价于没有策略钩子，[`crate::HostConfig::policy`] 为 `None` 时用它）。
#[derive(Clone, Copy, Debug, Default)]
pub struct AllowAllPolicy;

impl ConnPolicy for AllowAllPolicy {
    fn check(&self, _req: &ConnReq<'_>) -> ConnDecision {
        ConnDecision::allow_all()
    }
}

/// Hub 所在的网络域（复用 `pa-proto` SSOT 定义：公网 / 内网 / 本机 / 未配置）。
///
/// 在 `pa-link` 中仅用于选路的偏好和诊断，不参与任何安全判断。
pub use pa_proto::hub::HubZone;

/// 一台 Hub 的元数据（[`Signaling::hub_meta`]）。`hub_id` 是按连接传的、不是全局单例（多 Hub 时每台各一份）。
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct HubMeta {
    /// Hub 的 `hub_id`（和 `pa/hub-auth/v2` 里绑定的同一个）；没配是空串。同一个 `LinkNode` 上的 Hub 按它区分。
    pub hub_id: String,
    pub zone: HubZone,
    /// 到这台 Hub 的往返时延（毫秒），预留字段：`pa-link` 自己不量，`Signaling` 实现只交出调用方给的值，仓库里非测试
    /// 代码都填 `None`。调用方填了值，多 Hub 选路和回切比高低时同区域内会按它升序排（`None` 排在有值的后面）；都是
    /// `None` 时就是先按区域、再按登记顺序（`docs/specs/link-protocol.md` §4）。
    pub rtt_ms: Option<u32>,
}

/// 收到的一条信令（Hub 推下来的 `sig` 帧）。
#[derive(Clone, Debug)]
pub struct SigIn {
    /// 来源 Hub 的 `hub_id`（同 [`Signaling::hub_meta`]，多 Hub 时回包要走同一台；单 Hub、没配的是空串）。
    pub hub: String,
    /// Hub 帧里的 `from`（Hub 证明不了它，内容自己带认证）。
    pub from: String,
    /// Hub 帧里的 `to`。
    pub to: String,
    /// Hub 的墙钟毫秒（只用于展示）。
    pub ts: u64,
    /// 解码后的 `body`。
    pub body: Bytes,
}

/// `sig` / `who` 的错误（Hub 回的 `why`，加上断线）。
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SigError {
    #[error("rate")]
    Rate,
    #[error("bad")]
    Bad,
    #[error("self")]
    SelfTarget,
    #[error("hub unavailable: {0}")]
    Unavailable(String),
    /// `sig()` 发出以后**连续 5 秒**既没收到 `sig_ack`、这条信箱连接上也什么都没收到：多半半开了。
    /// `pa-link` 收到它算这次失败、调一次 [`Signaling::refresh`]。这 5 秒里收到过别的帧的，实现接着等，
    /// 不报这个错（`pa-link` 那边由 35 秒兜底）。
    #[error("sig_ack stalled: nothing received on the mailbox connection for 5 seconds")]
    Stalled,
}

/// 信箱连接的代数（分成 `conn`、`checked` 两个计数）。`pa-link` 只比较变没变，不看差了多少：
/// 实现可以一次加不止 1（比如直接用信箱客户端递增的会话编号当 `conn`）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Epoch {
    /// 每换一条新的信箱连接（收到新的 welcome）就变，不管是信箱自己重连的、还是 `refresh()` 重连的。
    pub conn: u64,
    /// `refresh()` 每有一个结论就变：确认旧连接还通，或者换上了新连接（这时 `conn` 也变）。重连还没成功不算结论。
    pub checked: u64,
}

/// `who` 的结果：在线的 cid。
#[derive(Clone, Debug, Default)]
pub struct Online(pub Vec<(String, String, u64)>);

/// Relay 的角色和配对凭据。Debug 是手写的，不打 `j` / `jh`（配对凭据）；
/// 释放时自动清零 `Responder { j }`（实现 `ZeroizeOnDrop`）。
#[derive(Clone)]
pub enum RelayRole {
    /// 路由发起方：`role=i&jh=<64 hex>`。
    Initiator { jh: [u8; 32] },
    /// 路由响应方：`role=r&j=<32 hex>`。
    Responder { j: [u8; 16] },
}

impl Drop for RelayRole {
    fn drop(&mut self) {
        if let RelayRole::Responder { j } = self {
            zeroize::Zeroize::zeroize(j);
        }
    }
}

impl zeroize::ZeroizeOnDrop for RelayRole {}

impl std::fmt::Debug for RelayRole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RelayRole::Initiator { .. } => f.write_str("Initiator { jh: <redacted> }"),
            RelayRole::Responder { .. } => f.write_str("Responder { j: <redacted> }"),
        }
    }
}

/// Relay 的错误。关闭码原样交给 `pa-link`。
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RelayError {
    /// WebSocket 升级之前的 HTTP 错误（403 / 400 / 503）。
    #[error("relay http {0}")]
    Http(u16),
    /// 连接被关，带关闭码（4408 nopeer、4409 busy、4410 peer……）；`None` = 没有关闭帧就断了。
    #[error("relay closed {0:?}")]
    Closed(Option<u16>),
    /// Hub 不可用、网络错误等。
    #[error("relay unavailable: {0}")]
    Unavailable(String),
}

/// Relay 上收到的东西。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayRecv {
    /// 一条二进制消息 = 一条 Noise 消息。
    Binary(Bytes),
    /// 文本消息（配对之后收到 = 违规，BYE `proto`）。
    Text,
    /// 连接关了：关闭码（`None` = 没有关闭帧）。
    Closed(Option<u16>),
}

/// 一条连上了的 Relay 连接（「连上就返回；paired() 等配对；send / recv 二进制消息；close(code)」）。
///
/// Relay 承载就抽象成这个「给我一条已配对的双向消息通道」；真的实现在 `pa-client` 的 `relay` 模块。
#[async_trait]
pub trait RelayConn: Send + 'static {
    /// 等 Hub 的 `{"t":"paired"}`。配对之前不能发任何数据消息（`4400 early`）。
    async fn paired(&mut self) -> Result<(), RelayError>;
    /// 这条 WebSocket 的本地地址（「网络变化」的「本地 IP 不在了」要用）；拿不到返回 `None`
    /// （拿不到本地 IP 的路由不做那一条，按普通的网络变化处理）。
    fn local_addr(&self) -> Option<std::net::SocketAddr>;
    /// 拆成发送、接收两半和一个关闭句柄（每条路由一个写协程、一个读协程）。
    fn split(self: Box<Self>) -> (Box<dyn RelaySink>, Box<dyn RelayStream>, Arc<dyn RelayCloser>);
}

/// Relay 的发送一半。
#[async_trait]
pub trait RelaySink: Send + 'static {
    /// 发一条二进制消息。会一直等到写进去（对端不读时可能一直挂着，`pa-link` 自己套写超时）。
    async fn send(&mut self, msg: Bytes) -> Result<(), RelayError>;
}

/// Relay 的接收一半。实现要一直读（WebSocket 库在读的时候才回 Hub 的 ping），
/// WebSocket 的 ping / pong 不交上来。
#[async_trait]
pub trait RelayStream: Send + 'static {
    async fn recv(&mut self) -> RelayRecv;
}

/// 关 Relay 连接（发关闭帧）。同步、幂等：可能在 drop 或者别的锁里调用，实现自己 spawn。
pub trait RelayCloser: Send + Sync + 'static {
    fn close(&self, code: u16);
}

/// 信令和 Relay（`pa-client` 实现，每个本地身份一份：它用自己的信箱连接收信令）。
#[async_trait]
pub trait Signaling: Send + Sync + 'static {
    /// welcome 的 `caps`；没连上 Hub 时两个都是 false。
    fn caps(&self) -> Caps;
    /// 发一条信令，返回 `sig_ack` 的 `n`。
    ///
    /// **按进度等 `sig_ack`**：发出以后这条信箱连接上连续 5 秒什么都没收到（`sig_ack` 也没有），
    /// 返回 [`SigError::Stalled`]；收到过别的帧就接着等。`pa-link` 另有 35 秒兜底（future 被 drop 就算放弃）。
    async fn sig(&self, to: &str, body: Bytes) -> Result<u32, SigError>;
    /// 收到的信令。`pa-link` 在 `LinkNode` 建好时调一次、拿走接收端；节点 `close` 了，`close` 返回之前放掉它。
    /// 只析构、没 `close` 的，不在析构当场放：要等收信令的协程被调度到才放，所以丢掉马上再加同一个身份时，旧的接收端多半还在。
    /// 一个实现同一时间只交给一个 `LinkNode` 收；前一个还没放掉时又调、放掉以后要不要再交，实现自定（`pa-gate` 的
    /// `HubSignaling` 每次都交出活的，信令给最早的那个还在的，前一个一放新的就接上）。
    fn incoming(&self) -> mpsc::Receiver<SigIn>;
    /// 在线列表。
    async fn who(&self) -> Result<Online, SigError>;
    /// 连 Relay：WebSocket 连上就返回，之后用 [`RelayConn::paired`] 等配对。
    async fn relay(&self, rid: [u8; 16], role: RelayRole) -> Result<Box<dyn RelayConn>, RelayError>;
    /// 信箱连接的代数：`pa-link` 调了 [`refresh`](Self::refresh) 以后，到 `checked` 变了之前按 Hub 不可用
    /// 处理（最多 10 秒），`conn` 变没变决定重不重置退避；`conn` 变了也是「Hub 回来」的信号。
    fn epoch(&self) -> Epoch;
    /// 查信箱连接还通不通，不通就重连（睡醒、网络变化、`sig_ack` 停滞时调）。**不阻塞**，结论看
    /// [`epoch`](Self::epoch)。怎么查实现自定：可以直接断开重连，也可以在旧连接上发一个有回应的请求（比如 `who`），
    /// 5 秒内没回应再重连。上一次还没有结论时又调的，合并成一次。
    fn refresh(&self);
    /// 这台 Hub 的元数据（`hub_id`、网络域、往返时延）。**一个 `Signaling` = 一台 Hub**：多 Hub 时每台 Hub 一个实现，
    /// 交给 [`crate::LinkHost::add_node_hubs`] / [`crate::LinkNode::add_hub`]，不在实现里把几台 Hub 聚合成一个（ADR 决策 3：
    /// 聚合会让 `SigIn` / `Online` 丢来源 Hub，单个 `epoch` / `caps` 让退避串台）。默认是空的 [`HubMeta`]（老的单 Hub 用法）。
    fn hub_meta(&self) -> HubMeta {
        HubMeta::default()
    }
}

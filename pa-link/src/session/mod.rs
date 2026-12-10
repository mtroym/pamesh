//! 会话：序号、确认、重传、重排、待发区、通道状态机、credit、恢复、结束、空闲；
//! 以及会话里每条路由的记账、存活和选择（探测 PING、可疑、换路由的预算、
//! 直连优先）、睡醒以后怎么办。
//!
//! [`Core`] 是同步的状态机，不碰 IO：路由的读写协程、会话的计时协程在锁里调它（`node` 模块），
//! 它把要外面做的事放进 [`Core::effects`]，会话层往外报的事放进 [`Core::events`]（由 node 接线）。
//! 这样同一套逻辑既能接真的承载，也能在单测里两个 `Core` 直接对接。

pub mod budget;
pub mod chan;
pub mod inflight;
pub mod live;
pub mod pending;
pub mod route;
pub mod sleep;

mod chan_ops;
mod io;
mod lifecycle;
mod select;
mod timers;

use bytes::Bytes;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io as stdio;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::task::{Context, Waker};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::consts::*;
use crate::error::{ChannelReset, LocalReason};
use crate::types::{Inc, LinkPeer, Role, RouteKind, SessId};
use crate::wire::json::Ctrl;
use crate::wire::route::ByeReason;
use crate::wire::sess::{self as sf, FrameKind};

use budget::Budget;
pub use budget::Cause;
use chan::{Chan, EndCause};
pub use live::SuspectClass;
use pending::Pending;
pub use route::{CloseMode, Route, RouteId};
#[cfg(test)]
use route::{RouteStatus, Verify};
use sleep::{SleepMark, SleepWatch};

/// 会话的阶段。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Phase {
    Active,
    /// 结束中（结束流程第 2 步）。
    Closing(Closing),
    Ended,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Closing {
    pub since: Instant,
    /// 本端的 END 进重传缓冲时分到的 seq。
    pub my_end_seq: Option<u64>,
    /// 本端的 END 被确认的时刻。
    pub my_end_acked_at: Option<Instant>,
    /// 收到（按序交付了）对方的 END。
    pub peer_end: bool,
    /// 对方先发的 END、本端是回 END 的一方（结束流程第 4 步）：进入结束中 10 秒以后本端的 END 还没被
    /// 确认就直接结束。
    pub peer_first: bool,
}

/// 会话为什么结束（交给上层的 RESET 原因、node 怎么收尾）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndKind {
    /// 正常结束（END 走完了）。
    Normal,
    /// 恢复窗口到点、BYE `lost`、resume 回 `nosess`：通道 RESET `lost`。
    Lost,
    /// 本端名册看到对方或本端被吊销。
    Revoked,
    /// 收到对方的 BYE `revoked`（对方说的，本地原因和本端名册看到的分开）。其余路由照样发 BYE `revoked`。
    PeerRevoked,
    /// 名册冻结：通道 RESET `roster`，每条路由 BYE `lost`。
    Frozen,
    /// 对方换了实例号（握手确认之后第 4 条）：路由上发 BYE `newinc`，通道 RESET `replaced`。
    NewInc,
    /// 收到对方的 BYE `newinc`（对方说本端的身份另有一个实例连上了它）：其余路由照样发 BYE `newinc`，
    /// 通道 RESET `peer_newinc`。
    PeerNewInc,
    /// 会话级违规。
    Proto(String),
    /// 新建的会话在被对方确认之前唯一的路由被关了。
    Void(VoidBy),
    /// 进程正常退出、或者关掉了这个本地身份的 `LinkNode`：每条路由 BYE `lost`、立即关，
    /// 不发 END，通道以本地原因 `closing` 交给上层。
    Exit,
}

/// `new` 会话为什么作废。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoidBy {
    /// 收到了对方的 BYE（原因；不认识的原因为 `None`）。对方写的第一个传输消息是 BYE，就证明它没建这个会话、没交付过
    /// 任何会话帧（响应方建会话和放 PONG 在同一步），所以写出去过的 OPEN 也当作没交付过、自动重试。
    Bye(Option<ByeReason>),
    /// 路由不是因为收到对方的 BYE 关的（承载断开、写超时、解不开、判死、本端关的）：对方可能已经确认、交付了 OPEN。
    Route,
}

impl EndKind {
    /// 交给上层的本地原因（「本地原因」的表）。
    pub fn reset_reason(&self) -> LocalReason {
        match self {
            EndKind::Normal | EndKind::Exit => LocalReason::Closing,
            EndKind::Lost => LocalReason::Lost,
            EndKind::Revoked => LocalReason::Revoked,
            EndKind::Frozen => LocalReason::Roster,
            EndKind::NewInc => LocalReason::Replaced,
            EndKind::PeerRevoked => LocalReason::PeerRevoked,
            EndKind::PeerNewInc => LocalReason::PeerNewInc,
            EndKind::Proto(_) => LocalReason::Proto,
            // `new` 在被确认之前作废：按收到的 BYE 定，其余（包括承载断开）→ lost
            EndKind::Void(VoidBy::Bye(Some(ByeReason::Revoked))) => LocalReason::PeerRevoked,
            EndKind::Void(VoidBy::Bye(Some(ByeReason::NewInc))) => LocalReason::PeerNewInc,
            EndKind::Void(VoidBy::Bye(Some(ByeReason::Roster))) => LocalReason::Roster,
            EndKind::Void(_) => LocalReason::Lost,
        }
    }
}

/// 要外面（`node`）做的事。
#[derive(Debug)]
pub enum Effect {
    /// 对方开了一个通道，交给服务处理函数（服务名的字符、参数的 JSON 在交付时查过了）。
    Incoming { ch: u32, service: String, params: Bytes },
    /// 会话结束了：从 node 里摘掉、释放预留。
    Ended(EndKind),
    /// 所有路由都死了，进了恢复窗口：开始按节奏建 resume 路由。
    Recovery,
    /// 有活路由了，恢复结束。
    Recovered,
    /// 释放一个通道的预留。**生产路径不再产生**：node 建会话时都填了 [`Core::chan_release`]，通道
    /// 预留在会话锁里直接放，因为会话结束、计时协程退出以后才读空或 drop 的通道没人处理 `Effect`。留给没填回调的裸
    /// `Core`（会话层单测数它断言预留放回）；node 的 `on_effect`、`release_orphaned` 里对应的分支只为穷尽匹配。
    ReleaseChannel,
}

/// 会话层往外报的事（由 node 取走处理）。只记、不等，按发生的先后排在一条队列里。
/// 对方能不限速灌进来的只有 `Ctrl`（每收到一个 `cand` / `route` 一条）：它最多攒 [`PEER_CTRL_EVENTS_MAX`] 条，满了丢新来的；
/// 本端自己的事不丢，条数靠各自的上界（见 `Core::push_event`）。原来是一共 64 条、满了丢最老的，对方在两次取事件之间灌
/// 64 个以上 CTRL 就能把本端的 `CtrlWritten`、`Direct` 挤掉。
///
/// Debug 是手写的：`CtrlWritten` 里是原样的 CTRL JSON，`cand` 带着升级尝试的秘密 `pk`（派生 `psk` / `hk`），
/// 只打长度（`Ctrl` 自己的 Debug 早就把 `pk` 打成 `<redacted>`）。
#[derive(Clone, PartialEq, Eq)]
pub enum LinkEvent {
    /// 一条路由被标成可疑（改算静默不另报）。
    Suspect { route: RouteId, class: SuspectClass },
    /// 换了发送路由（`from` 为 `None` = 之前没有活的发送路由，包括它刚死了、被关了：`cause` 是 `Dead`）。诊断、`linkprobe` 数切换次数用。
    Switched { from: Option<RouteId>, to: RouteId, cause: Cause },
    /// 发送路由可疑、又没有别的能换的活路由、这次可疑的预算还有：想并行建一条 Relay。
    /// 只是提醒：要不要建、什么时候建看 [`Core::relay_want`]（名额、退避、频率、响应方的 30 秒是 node 的），
    /// 真开始建了调 [`Core::relay_started`] 扣预算。
    WantRelay,
    /// 主控方验证完了一条新直连。`NoPing` 时这条直连已经以 BYE `replaced` 关掉；两种都要发
    /// CTRL `route`（直连升级第 5 步）、按直连的退避规则处理。
    Direct { route: RouteId, verdict: DirectVerdict },
    /// 主控方处理了对方的 `netchg`（每 10 秒最多一个）：直连路由已经各发了探测 PING；
    /// 立即重试直连、重置退避由 node 做。
    PeerNetChg,
    /// 收到对方的 `cand` / `route` CTRL，交给 node（尝试表在 node 那层）。
    Ctrl(Ctrl),
    /// 本端的一个 CTRL 写到了路由上（交给承载、写成功；写过不止一次的每次都报）：`cand` 的时限从最后一次写出算。
    CtrlWritten(Bytes),
}

/// Debug 里代替原样字节：只打长度（[`LinkEvent`]、[`WriteOut`] 的手写 Debug 用）。
struct Redacted<'a>(&'a Bytes);

impl std::fmt::Debug for Redacted<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "<{} bytes>", self.0.len())
    }
}

impl std::fmt::Debug for LinkEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LinkEvent::Suspect { route, class } => f.debug_struct("Suspect").field("route", route).field("class", class).finish(),
            LinkEvent::Switched { from, to, cause } => {
                f.debug_struct("Switched").field("from", from).field("to", to).field("cause", cause).finish()
            }
            LinkEvent::WantRelay => f.write_str("WantRelay"),
            LinkEvent::Direct { route, verdict } => f.debug_struct("Direct").field("route", route).field("verdict", verdict).finish(),
            LinkEvent::PeerNetChg => f.write_str("PeerNetChg"),
            LinkEvent::Ctrl(c) => f.debug_tuple("Ctrl").field(c).finish(),
            LinkEvent::CtrlWritten(json) => f.debug_tuple("CtrlWritten").field(&Redacted(json)).finish(),
        }
    }
}

/// 新直连验证的结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectVerdict {
    /// 验证过了：`route` 发 `ok:true`，`rtt_ms` 填这个（`rtt_idle`，还没有就填 `srtt`）。
    Ok { rtt: Option<Duration> },
    /// 挂上 2 秒，连发的 3 个 PING 一个 PONG 都没回：`ok:false`、`why:"noping"`，算这次尝试失败。
    NoPing,
}

/// [`Core::events`] 里对方触发的 [`LinkEvent::Ctrl`] 最多攒几条（满了丢新来的）。诚实的对端每个会话的
/// `cand` 每 10 秒约一个、突发 3 个，远到不了。
pub const PEER_CTRL_EVENTS_MAX: usize = 64;

/// 想并行建 Relay（[`Core::relay_want`]）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayWant {
    /// 可疑的那条发送路由。
    pub route: RouteId,
    pub class: SuspectClass,
    /// 从什么时候起连续可疑（响应方「连续可疑 15 秒以上」不受 30 秒间隔管）。
    pub since: Instant,
    /// 这次可疑已经扣过预算了（建失败以后按退避重建，不再扣）。
    pub charged: bool,
}

/// 会话的诊断计数（[`Core::stats`]）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CoreStats {
    /// 换发送路由的次数，按原因（下标是 [`Cause`] 的顺序：`Dead`、`Silent`、`Queue`、`Better`、`Follow`、`PeerMoved`、
    /// `SilentFresh`）。
    pub switches: [u64; 7],
    /// 重写的会话帧字节（这一帧之前已经有路由写过）。
    pub rewritten: u64,
    /// 对方确认了的会话帧字节（送达量）。
    pub delivered: u64,
}

/// 一条路由的诊断（`linkprobe`、node 判「建成」用）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteLive {
    pub id: RouteId,
    pub kind: RouteKind,
    pub live: bool,
    pub send: bool,
    pub suspect: Option<SuspectClass>,
    pub srtt: Option<Duration>,
    pub rtt_idle: Option<Duration>,
    /// 在途量（计量）。
    pub inflight: u64,
    /// 挂上以后有过进展（「并行建 Relay」的「建成」）。
    pub progressed: bool,
    pub attached_at: Instant,
}

/// 一条路由是怎么没的（排队动作的结局要分）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Gone {
    /// 死了：45 秒没有进展、写超时、承载断开、收到 BYE `dead`。
    Dead,
    /// 没死就被关掉了（保留集合、收到只关这条路由的别的 BYE、本端判它违规……）。
    Closed,
    /// 睡醒当场判死的（不算结局）。
    Sleep,
}

/// 关一条路由的附带信息。
#[derive(Debug, Clone, Copy)]
struct Loss {
    void: VoidBy,
    gone: Gone,
    /// 判死的时刻离现在多久（恢复窗口从判死的时刻算）：平时是 0，睡醒判死的是「挪过的 `t_progress` + 45 秒」，
    /// 可能落在睡着的时候。按时长记、不记 `Instant`：开机不久就睡了很久的机器，单调钟减不出那么早的时刻。
    ago: Duration,
}

/// 写协程从会话里取到的东西。
///
/// Debug 是手写的：`pt` 是路由帧明文（CTRL 帧里就是原样的 `cand` JSON，带 `pk`；DATA 帧里是上层的数据），`ctrl` 是
/// 原样的 CTRL JSON，两样都只打长度。
pub enum WriteOut {
    /// 要加密写出的路由帧明文。`ping` = 这是 PING（写出后记时刻）；`ctrl` = 这是一个 CTRL 会话帧，带着它的内容
    /// （写出后调 [`Core::ctrl_written`]）。
    Frame { pt: Bytes, ping: Option<u64>, ctrl: Option<Bytes> },
    /// 没东西可写，等叫醒。
    Wait,
    /// 这条路由关了，按 [`CloseMode`] 收尾（BYE 已经写完，或者不发 BYE）。
    Finish(CloseMode),
}

impl std::fmt::Debug for WriteOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WriteOut::Frame { pt, ping, ctrl } => {
                f.debug_struct("Frame").field("pt", &Redacted(pt)).field("ping", ping).field("ctrl", &ctrl.as_ref().map(Redacted)).finish()
            }
            WriteOut::Wait => f.write_str("Wait"),
            WriteOut::Finish(mode) => f.debug_tuple("Finish").field(mode).finish(),
        }
    }
}

/// 读协程处理完一帧之后。
#[derive(Debug, PartialEq, Eq)]
pub enum ReadOut {
    Continue,
    /// 这条路由不再读（收到 BYE、路由级违规、会话结束）。
    Stop,
}

/// Dial 在这个会话上开不了通道（OPEN 没分到 `seq`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenErr {
    /// 会话在本端变得不可用（进入结束中、结束了、通道号用完了）：自动重试第 2 种。带的是重试用过了时要报的本地原因。
    Unavailable(LocalReason),
    /// 本端自己开的、没结束的通道已经 64 个：报「被拒（`limit`）」、不重试（实现自定的那一种）。
    Limit,
    /// 预留不到这个通道的 256 KiB：报 busy。
    Busy,
    /// 服务名、参数长度不合规（调用方先查过，这里兜底：不发，免得对方判违规）。
    Invalid,
}

/// `accept` 没成（接受的四步）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcceptErr {
    /// 第 1 步：通道已经结束了（对方 RESET、会话进入结束中或者结束）。什么帧都不生成。
    Ended(Option<ChannelReset>),
    /// 第 2 步：结果不合规。不生成帧，仍算没做决定。
    Invalid,
    /// 第 3 步：预留不到。算决定了 REJECT `limit`（REJECT 进了待发区）。
    Limit,
}

/// 通道读写的错误：对方、本地原因的 RESET 带 [`ChannelReset`]（`io::Error::get_ref` 能拿到）。
fn chan_err(cause: Option<&EndCause>, otherwise: &'static str) -> stdio::Error {
    match cause {
        Some(EndCause::Peer(r)) => stdio::Error::new(stdio::ErrorKind::ConnectionReset, ChannelReset::Peer(r.clone())),
        Some(EndCause::Local(r)) => stdio::Error::new(stdio::ErrorKind::ConnectionReset, ChannelReset::Local(*r)),
        Some(EndCause::Own) => stdio::Error::new(stdio::ErrorKind::BrokenPipe, "channel reset by this end"),
        None => stdio::Error::new(stdio::ErrorKind::BrokenPipe, otherwise),
    }
}

/// Dial 在一个会话上的进度（调用方保存、每次 poll 原样传进来；drop 时由调用方放掉还拿着的）：
/// 占没占着「等回应」的名额，有没有预留这个通道的 256 KiB（占到名额以后、等普通额度之前预留）。
#[derive(Debug, Default)]
pub struct DialSlot {
    pub slot: bool,
    pub reserved: bool,
}

struct RetxEntry {
    seq: u64,
    frame: Bytes,
    meter: usize,
    control: bool,
    kind: FrameKind,
    // 每一帧记下哪些路由写过它、最后写它的路由，以及第一次写完它时那条路由的 `written`。路由代号不复用，
    // 「哪些路由写过」只要「第一个写的」加「有没有别的也写过」就够判「只在这条路由上写过」（摘掉的路由也算在内）。
    /// 第一个写它的路由（0 = 还没写过）。
    first_writer: RouteId,
    /// 最后写它的路由（进展、B 按它算）。
    last_writer: RouteId,
    /// 不止一条路由写过它。
    multi: bool,
    /// 第一次写完它时那条路由的 `written`。
    first_written: u64,
    /// 最后一次写完它时最后写它的那条路由的 `written`（判「新鲜的进展」用）。
    last_written: u64,
}

/// 会话状态机。
pub struct Core {
    pub sess: SessId,
    pub role: Role,
    pub peer: LinkPeer,
    // 下面三项和 off_ms 是诊断信息（按键新鲜度按 off 校正时用），会话本身的逻辑不读
    #[allow(dead_code)]
    pub local_cid: String,
    #[allow(dead_code)]
    pub my_inc: Inc,
    #[allow(dead_code)]
    pub peer_inc: Inc,
    pub t: Arc<Timing>,
    pub lim: Arc<Limits>,
    pub phase: Phase,
    /// 新建的会话（本端是主控方）收到了对方的第一个非 BYE 传输消息。响应方建会话时就是 true。
    pub confirmed: bool,
    /// 握手时估的时钟偏差：本地收到时刻 − 对方 `ts`。
    #[allow(dead_code)]
    pub off_ms: i64,
    // ── 发送 ──
    /// 已分配的最大 seq。
    next_seq: u64,
    /// 所有路由上取出去写过的最大 seq（「发出过的最大序号」，握手第 5 步）。
    max_written: u64,
    acked: u64,
    retx: VecDeque<RetxEntry>,
    normal_used: usize,
    ctrl_used: usize,
    pending: Pending,
    /// 本端开的、OPEN 还没等到回应就被本端 RESET、而 RESET 还在待发区（没分到 `seq`）的通道。
    /// 它们照样算「等回应」：RESET 分到 `seq`、或者对方的 ACCEPT / REJECT 到了才不算。
    reset_unanswered: HashSet<u32>,
    /// 过了「等回应的 OPEN」名额检查、占着名额、还没分到 `seq` 的 Dial：一过名额检查
    /// 就占一个名额，「等回应」从占名额时算起，只会比对方数得多，不会让对方冤枉本端。
    open_slots: usize,
    /// 正在这个会话上开通道、还没分到 `seq` 的 Dial（在等名额、等普通额度的都算）。
    /// 空闲判定和 END `dup` 的「没有打开的通道」要算上它们。
    pending_dials: usize,
    /// 登记了的 ACCEPT（`accept` 的第 4 步），按登记的先后等普通额度、由会话层分 `seq`。句柄在登记以后没了的，
    /// 分到 `seq` 以后再 RESET `abort`。
    accept_queue: VecDeque<u32>,
    // ── 接收 ──
    recv: u64,
    reorder: BTreeMap<u64, Bytes>,
    reorder_used: usize,
    // ── 通道 ──
    chans: HashMap<u32, Chan>,
    next_local_ch: u64,
    next_peer_ch: u64,
    // ── 路由 ──
    routes: Vec<Route>,
    next_route_id: RouteId,
    send_route: Option<RouteId>,
    last_switch: Option<Instant>,
    /// 响应方：最近收到主控方 SESS 的那条路由。
    last_peer_sess_route: Option<RouteId>,
    /// 主控方：「探测 PING」第 2 条触发时记下的（对方新挂的路由，当时的发送路由，挂上的时刻）。
    peer_new: Option<(RouteId, RouteId, Instant)>,
    // ── 恢复 ──
    /// 恢复窗口的截止时刻。
    pub recovery: Option<Instant>,
    /// 响应方：这个会话上在等密钥确认的 resume 路由（窗口到点时等它们的结果）。
    pub pending_resume: u32,
    // ── 计时 ──
    /// 确认停滞的起点。
    stall_ref: Instant,
    /// 从什么时候起没有打开的通道（空闲 END）。
    idle_since: Option<Instant>,
    /// `RosterState::HomeUnreachable` 期间暂停空闲 END（`docs/specs/link-protocol.md` §3.2），避免无主 Hub 期间主动拆掉已有会话。
    idle_paused: bool,
    /// 去重时先不发 END `idle`（去重第 3 条）：node 每一圈计时之前按 `Node::idle_held` 填。
    idle_held: bool,
    /// 等普通额度的写者（DATA、OPEN、ACCEPT），以及等「等回应的 OPEN」名额的 Dial。叫醒是提示，
    /// 醒来的一方自己再查一遍。
    quota_waiters: Vec<Waker>,
    pub effects: Vec<Effect>,
    /// 会话结束的原因（Dial 用来把作废的会话映射成对应的错误）。
    pub ended_kind: Option<EndKind>,
    /// 叫醒会话的计时协程。
    pub driver: Arc<Notify>,
    /// 服务名是否对这个对端可见（交付 OPEN 的第 4 项，早于 `bad` / `limit` 判定，含 `ConnPolicy::allow_service`）。
    /// node 填；没填（会话层单测）当作都可见。在会话锁里调，只触碰叶子锁 / 无锁策略表。
    pub svc_known: Option<SvcKnown>,
    /// 放掉一个通道的预留：node 填（预算是叶子锁，会话锁里可以调）。通道可能在会话结束、计时协程退出以后才放
    /// （接收缓冲那时才读空、句柄那时才 drop），所以不走 `Effect`。没填（会话层单测）放进 `effects`。
    pub chan_release: Option<ChanRelease>,
    /// 这个（本地身份，对端 FPR）没做决定的处理函数有几个：同一对端的会话共用一个，node 在建会话时换成它的
    /// （[`Core::set_peer_handlers`]）。
    peer_handlers: Arc<AtomicUsize>,
    // ── 换路由的预算、往外报的事、睡眠 ──
    /// 换路由的预算（每个会话每一端一份）。
    budget: Budget,
    /// 排队的动作之后在看哪条可疑路由的结局。
    queue_watch: Option<RouteId>,
    /// 会话层往外报的事（[`LinkEvent`]）：node 取走处理。
    pub events: VecDeque<LinkEvent>,
    /// `events` 里对方触发的 [`LinkEvent::Ctrl`] 有几条（上限 [`PEER_CTRL_EVENTS_MAX`]，取走时清零）。
    peer_ctrl_events: usize,
    /// 诊断的计数（[`Core::stats`]）。
    stats: CoreStats,
    /// 会话最近约 4 秒的送达量，定在途上限 W。按会话记，换发送路由时照用。
    delivered_w: inflight::Delivered,
    /// 测试用：W 不低于这个（[`Core::pin_w_max`]）。
    #[cfg(test)]
    w_floor: u64,
    /// 上一次算的「想并行建 Relay」：从没有变成有的时候报一次 [`LinkEvent::WantRelay`]。
    want_reported: bool,
    /// 发送路由下一次要重选的时刻（响应方驻留到点、预算回来），计时协程按它醒。
    reselect_at: Option<Instant>,
    /// 主控方最近一次处理对方 `netchg` 的时刻（每 10 秒最多一个）。
    last_netchg: Option<Instant>,
    /// 主控方的直连因为可疑被换下的冷却：上一次换下时的 n（冷却 = min(10 分钟, 30 秒 × 2^n)）；
    /// `None` = 清零了（还没换下过、直连连续当了 5 分钟发送路由、网络变化）。
    direct_flap: Option<u32>,
    /// 直连连续当发送路由的这一回从什么时候起（直连之间互换、中间短暂没有发送路由都不算中断；因为可疑被换下、换到
    /// Relay / 本机管道就结束）：这一回满 5 分钟，n 清零。
    direct_since: Option<Instant>,
    /// 主控方会话级的直连冷却（直连因为可疑被换下的时刻，冷却）。冷却里任何直连（旧的、新挂上的）
    /// 都不当发送路由，别的活路由都死了除外。
    direct_hold: Option<(Instant, Duration)>,
    /// 睡眠检测：处理事件之前先比一次钟。`None` = 不管睡眠（会话层单测、还没装上）。
    pub sleep: Option<Arc<SleepWatch>>,
    /// 这个会话已经处理过的睡眠。
    sleep_seen: SleepMark,
}

/// 查服务对当前对端是否可见（已注册且过 `ConnPolicy::allow_service`，[`Core::svc_known`]）。
pub type SvcKnown = Arc<dyn Fn(&str, &[u8]) -> bool + Send + Sync>;

/// 放掉一个通道的预留（[`Core::chan_release`]）。
pub type ChanRelease = Arc<dyn Fn() + Send + Sync>;

/// 新建 [`Core`] 的参数。
pub struct CoreInit {
    pub sess: SessId,
    pub role: Role,
    pub peer: LinkPeer,
    pub local_cid: String,
    pub my_inc: Inc,
    pub peer_inc: Inc,
    pub timing: Arc<Timing>,
    pub limits: Arc<Limits>,
    pub off_ms: i64,
    pub now: Instant,
}

impl Core {
    pub fn new(i: CoreInit) -> Self {
        Core {
            sess: i.sess,
            role: i.role,
            peer: i.peer,
            local_cid: i.local_cid,
            my_inc: i.my_inc,
            peer_inc: i.peer_inc,
            t: i.timing,
            lim: i.limits,
            phase: Phase::Active,
            confirmed: i.role == Role::Responder,
            off_ms: i.off_ms,
            next_seq: 0,
            max_written: 0,
            acked: 0,
            retx: VecDeque::new(),
            normal_used: 0,
            ctrl_used: 0,
            pending: Pending::default(),
            reset_unanswered: HashSet::new(),
            open_slots: 0,
            pending_dials: 0,
            accept_queue: VecDeque::new(),
            recv: 0,
            reorder: BTreeMap::new(),
            reorder_used: 0,
            chans: HashMap::new(),
            next_local_ch: if i.role == Role::Initiator { 1 } else { 2 },
            next_peer_ch: if i.role == Role::Initiator { 2 } else { 1 },
            routes: Vec::new(),
            next_route_id: 1,
            send_route: None,
            last_switch: None,
            last_peer_sess_route: None,
            peer_new: None,
            recovery: None,
            pending_resume: 0,
            stall_ref: i.now,
            idle_since: Some(i.now),
            idle_paused: false,
            idle_held: false,
            quota_waiters: Vec::new(),
            effects: Vec::new(),
            ended_kind: None,
            driver: Arc::new(Notify::new()),
            svc_known: None,
            chan_release: None,
            peer_handlers: Arc::default(),
            budget: Budget::default(),
            queue_watch: None,
            events: VecDeque::new(),
            peer_ctrl_events: 0,
            stats: CoreStats::default(),
            delivered_w: inflight::Delivered::new(i.now),
            #[cfg(test)]
            w_floor: 0,
            want_reported: false,
            reselect_at: None,
            last_netchg: None,
            direct_flap: None,
            direct_since: None,
            direct_hold: None,
            sleep: None,
            sleep_seen: SleepMark::default(),
        }
    }

    pub fn is_ended(&self) -> bool {
        self.phase == Phase::Ended
    }

    pub fn is_closing(&self) -> bool {
        matches!(self.phase, Phase::Closing(_))
    }

    #[cfg(test)]
    pub fn live_routes(&self) -> usize {
        self.routes.iter().filter(|r| r.live()).count()
    }

    /// 还没被彻底摘掉的路由数（含正在发 BYE / 等对方关的）。
    pub fn route_count(&self) -> usize {
        self.routes.len()
    }

    pub fn has_live_route(&self) -> bool {
        self.routes.iter().any(|r| r.live())
    }

    pub fn recv(&self) -> u64 {
        self.recv
    }

    pub fn acked(&self) -> u64 {
        self.acked
    }

    /// 发出过的最大序号（握手第 5 步）。
    pub fn max_written(&self) -> u64 {
        self.max_written
    }

    pub fn send_route(&self) -> Option<RouteId> {
        self.send_route
    }

    pub fn send_route_kind(&self) -> Option<RouteKind> {
        self.send_route.and_then(|id| self.route(id)).map(|r| r.kind)
    }

    /// 各条路由的（编号、种类、是否活着），给 `SessionInfo` 用。
    pub fn route_kinds(&self) -> Vec<(RouteId, RouteKind, bool)> {
        self.routes.iter().map(|r| (r.id, r.kind, r.live())).collect()
    }

    pub fn route_srtt(&self, id: RouteId) -> Option<Duration> {
        self.route(id).and_then(|r| r.srtt)
    }

    /// 没结束的通道个数（含「OPEN 已发」「等决定」「进行中」；不含还没分到 `seq` 的 Dial）。
    pub fn open_channels(&self) -> usize {
        self.chans.values().filter(|c| !c.ended()).count()
    }

    /// 有没有打开的通道（或者正在这个会话上开通道、还没分到 `seq` 的 Dial）：
    /// 空闲 END、END `dup`、恢复窗口到期之外是否可以拆会话，都看它。
    pub fn has_open_channels(&self) -> bool {
        self.open_channels() > 0 || self.pending_dials > 0 || self.pending.ending_channels().next().is_some()
    }

    /// 重传缓冲占用（普通、控制），测试用。
    #[cfg(test)]
    pub fn retx_usage(&self) -> (usize, usize) {
        (self.normal_used, self.ctrl_used)
    }

    /// 重排缓冲占用，测试用。
    #[cfg(test)]
    pub fn reorder_usage(&self) -> usize {
        self.reorder_used
    }

    /// 通道表项数（验证句柄 drop 后表项不泄漏），测试用。
    #[cfg(test)]
    pub fn chans_len(&self) -> usize {
        self.chans.len()
    }

    /// 对方下一个该开的通道号：号码正确的 OPEN 交付时 +2（之后回 ACCEPT、回 REJECT 还是因「超过 16 个等回应」判违规都已
    /// 加过；号码不对的 OPEN 在 `chan_ops.rs` 里直接判违规返回，不 +2），只增不减，会话结束以后也不变，测试用
    /// （数对方在这个会话上开过几个通道）。
    #[cfg(test)]
    pub fn next_peer_ch(&self) -> u64 {
        self.next_peer_ch
    }

    /// 还没分到 `seq` 的 Dial（占着名额的、总数），测试用。
    #[cfg(test)]
    pub fn dial_slots(&self) -> (usize, usize) {
        (self.open_slots, self.pending_dials)
    }

    /// 待发区里的帧数（验证结束、清通道后不泄漏），测试用。
    #[cfg(test)]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// 会话还能开新通道吗（没进结束中、没结束、通道号没用完）。
    pub fn available(&self) -> bool {
        self.phase == Phase::Active && self.next_local_ch <= u32::MAX as u64
    }

    /// 这条路由是不是已经在关（写协程用它选写超时：关路由时 BYE 最多等 1 秒）。
    pub fn route_closing(&self, id: RouteId) -> bool {
        self.route(id).is_none_or(|r| !r.live())
    }

    /// 通道以 RESET 结束的原因（本端自己 RESET 的、正常结束的、还没结束的为 `None`）。
    pub fn chan_reset_reason(&self, ch: u32) -> Option<ChannelReset> {
        self.chans.get(&ch).and_then(|c| c.reset.as_ref()).and_then(EndCause::channel_reset)
    }

    /// 没做决定的处理函数：来件句柄还在、还没做决定的个数，对方 RESET 了的也算。
    pub fn undecided_handlers(&self) -> usize {
        self.chans.values().filter(|c| c.undecided.is_some()).count()
    }

    /// node 建会话时调：这个（本地身份，对端 FPR）没做决定的处理函数的计数，同一对端的会话共用。
    pub fn set_peer_handlers(&mut self, count: Arc<AtomicUsize>) {
        self.peer_handlers = count;
    }

    /// node 起了跑处理函数的任务：留着它的 `AbortHandle`。还没做决定、通道却已经结束了（中间对方 RESET 了、会话结束了）
    /// 就当场取消。已经做了决定的（多线程运行时上处理函数可能比这一步先跑到 `accept`）、
    /// 句柄已经没了的不取消：规范只取消没做决定的处理函数。
    pub fn set_handler_task(&mut self, ch: u32, task: tokio::task::AbortHandle) {
        match self.chans.get_mut(&ch) {
            Some(c) if c.undecided.is_some() && c.ended() => task.abort(),
            Some(c) if c.undecided.is_some() => c.task = Some(task),
            _ => {}
        }
    }

    /// node 处理 `Effect::Incoming` 时：这个通道还在等处理函数做决定吗（没结束）。
    pub fn incoming_live(&self, ch: u32) -> bool {
        self.chans.get(&ch).is_some_and(|c| c.undecided.is_some() && !c.ended())
    }

    /// 写协程把一个 CTRL 会话帧写到了路由上（[`WriteOut::Frame`] 的 `ctrl`）：报给 node（`cand` 的时限）。
    pub fn ctrl_written(&mut self, json: Bytes) {
        self.push_event(LinkEvent::CtrlWritten(json));
    }

    /// 诊断（`linkprobe`）：切换次数（按原因）、重写的字节、对方确认了的字节。
    pub fn stats(&self) -> CoreStats {
        self.stats.clone()
    }

    /// 取走会话层往外报的事。
    pub fn take_events(&mut self) -> Vec<LinkEvent> {
        self.peer_ctrl_events = 0;
        let v = self.events.drain(..).collect();
        if self.phase == Phase::Ended {
            // 会话结束以后不会再有事要报（计时协程最后一圈取走）：还掉容量，对方能把它撑到 64 条以上（同 `finish`）
            self.events = VecDeque::new();
        }
        v
    }

    /// 某条路由当前是否存活、挂载时间与是否已有进展（`node/hs.rs` 可疑触发 Relay 记账用）。
    pub fn route_state(&self, id: RouteId) -> Option<(bool, Instant, bool)> {
        self.route(id).map(|r| (r.live(), r.attached_at, r.srtt.is_some() || r.t_progress > r.attached_at))
    }

    /// 每条路由的诊断（`linkprobe`；node 判可疑触发的 Relay「建成」看 `progressed`）。
    pub fn route_live(&self) -> Vec<RouteLive> {
        self.routes
            .iter()
            .map(|r| RouteLive {
                id: r.id,
                kind: r.kind,
                live: r.live(),
                send: self.send_route == Some(r.id),
                suspect: r.suspect.map(|s| s.class),
                srtt: r.srtt,
                rtt_idle: r.rtt_idle(),
                inflight: r.inflight(),
                progressed: r.progressed,
                attached_at: r.attached_at,
            })
            .collect()
    }

    /// `RosterState::HomeUnreachable` 期间暂停空闲 END（`docs/specs/link-protocol.md` §3.2），主 Hub 回来后恢复重新计时。
    pub fn set_idle_paused(&mut self, paused: bool) {
        if self.idle_paused != paused {
            self.idle_paused = paused;
            if paused {
                self.idle_since = None;
            }
            self.driver.notify_one();
        }
    }

    /// 主控方的空闲计时这一圈会不会走（活跃、没有打开的通道、没有因为 HomeUnreachable 暂停）：node 只在这时去算
    /// `Node::idle_held`。
    pub fn idle_counting(&self) -> bool {
        self.phase == Phase::Active && !self.has_open_channels() && !self.idle_paused
    }

    /// 去重时先不发 END `idle`：先不发的这段时间不算空闲，放开以后空闲计时从头算。
    pub fn set_idle_held(&mut self, held: bool) {
        self.idle_held = held;
        if held {
            self.idle_since = None;
        }
    }

    #[cfg(test)]
    pub fn idle_paused(&self) -> bool {
        self.idle_paused
    }

    /// 测试用：发送路由的在途量（`written − proven`）。
    #[cfg(test)]
    pub fn send_inflight(&self) -> usize {
        self.send_route.and_then(|id| self.route(id)).map_or(0, |r| r.inflight() as usize)
    }

    /// 在途上限 W：按会话最近约 4 秒的送达量，16–64 KiB。
    fn inflight_limit(&mut self, now: Instant) -> u64 {
        let w = self.delivered_w.w(now);
        #[cfg(test)]
        let w = w.max(self.w_floor);
        w
    }

    /// 测试用：现在的在途上限 W。
    #[cfg(test)]
    pub fn inflight_w(&mut self, now: Instant) -> usize {
        self.inflight_limit(now) as usize
    }

    /// 测试用：W 固定在上限 64 KiB（改成自适应之前的默认），给和 W 无关、要一窗写完的用例。
    #[cfg(test)]
    pub fn pin_w_max(&mut self) {
        self.w_floor = inflight::W_MAX;
    }

    fn route(&self, id: RouteId) -> Option<&Route> {
        self.routes.iter().find(|r| r.id == id)
    }

    fn route_mut(&mut self, id: RouteId) -> Option<&mut Route> {
        self.routes.iter_mut().find(|r| r.id == id)
    }

    fn wake_routes(&self) {
        for r in &self.routes {
            r.notify.notify_one();
        }
    }

    fn log(&self, s: &str) {
        tracing::debug!(peer = %self.peer.cid, sess = %self.sess.short(), "{s}");
    }

    /// 报一件事（[`LinkEvent`]），叫醒计时协程：它每一圈都把队列取空（`node/sess.rs` 的 `drive`）。
    ///
    /// 对方触发的 `Ctrl` 满了 [`PEER_CTRL_EVENTS_MAX`] 条就丢新来的：丢最老的会让对方用新的顶掉旧的，丢新的
    /// 只亏对方自己。本端的事不丢、不占它的名额，两次取之间的条数各有上界：`Suspect` 每条路由锁存一次、有新鲜的进展才清；
    /// `Switched` 有切换间隔、跟着切的预算，判死引起的不超过路由数；`WantRelay` 只在从没有变成有时报；`Direct` 每条新直连
    /// 一次；`PeerNetChg` 每 10 秒最多一个；`CtrlWritten` 每个 CTRL 帧在每条路由上最多写一次（游标不往回退），
    /// 本端的 CTRL 待发最多 16 条、在途受控制额度管。
    fn push_event(&mut self, e: LinkEvent) {
        if matches!(e, LinkEvent::Ctrl(_)) {
            if self.peer_ctrl_events >= PEER_CTRL_EVENTS_MAX {
                self.log("peer ctrl events full, dropped");
                return;
            }
            self.peer_ctrl_events += 1;
        }
        self.events.push_back(e);
        self.driver.notify_one();
    }

    fn normal_fits(&self, frame_len: usize) -> bool {
        self.normal_used + sf::meter(frame_len) <= RETX_NORMAL
    }

    /// 叫醒等普通额度、等「等回应的 OPEN」名额的一方（它们醒来自己再查）。
    fn wake_waiters(&mut self) {
        for w in self.quota_waiters.drain(..) {
            w.wake();
        }
    }

    /// 登记等普通额度的唤醒（同一个任务反复 poll 只留一个：写被取消、重写时不越攒越多）。
    fn wait_quota(&mut self, cx: &Context<'_>) {
        if !self.quota_waiters.iter().any(|w| w.will_wake(cx.waker())) {
            self.quota_waiters.push(cx.waker().clone());
        }
    }
}

/// 截到 `max` 字节以内的 UTF-8 边界。
pub fn truncate_utf8(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut i = max;
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    &s[..i]
}

/// 排队动作的结局：死前这么久什么都没收到才算「真的」。
const QUEUE_REAL_SILENCE: Duration = Duration::from_secs(10);
/// 因为可疑被换下的路由，这么久不再当发送路由；主控方的直连反复被换下时按次数翻倍。
const SWAPPED_OUT_HOLD: Duration = Duration::from_secs(30);
/// 主控方的直连反复被换下时，冷却最长这么久。
const DIRECT_SWAPPED_OUT_HOLD_MAX: Duration = Duration::from_secs(600);
/// 直连当发送路由连续这么久没被换下，冷却的 n 清零；换回直连以后不到这么久又被换下，n 加 1。
const DIRECT_STABLE: Duration = Duration::from_secs(300);
/// 新直连的验证：3 个 PING 没都回的，挂上这么久回过 PONG 就算验证过，一个都没回算 `noping`。
const DIRECT_VERIFY_WAIT: Duration = Duration::from_secs(2);
/// 「最近回过 PONG」的窗口 `max(3s, 3×rtt)` 里 `3×rtt` 最多算这么久（修复方自取）：空载 RTT
/// 2 秒以内的路由（地球同步卫星约 0.6 秒）不受影响；更长的窗口只会来自没有 `rtt_idle`、退回带排队的 `srtt` 的路由，
/// 那时 PONG 隔得越久越说明不了现在通不通。比周期 PING 的 15 秒短得多：闲着的路由要靠「探测 PING」第 5 条现问。
const PONG_FRESH_MAX: Duration = Duration::from_secs(6);
/// 主控方每个会话每这么久最多处理一个 `netchg`。
const NETCHG_GAP: Duration = Duration::from_secs(10);
/// 低速分帧（实现自定、默认这样做）：DATA 每帧最多 `max(4 KiB, B ÷ 4)`，不超过 32 KiB。
const SLOW_FRAME_MIN: usize = 4 * 1024;

#[cfg(test)]
mod tests;

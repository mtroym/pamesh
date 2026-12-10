//! 会话与配对共享的公共数据结构、错误类型、事件与常量（`docs/specs/e2e.md`）。
//!
//! 供 [`crate::SharedRoster`]、[`crate::MemberSession`] 与 [`crate::pairing`] 共同使用，
//! 全部经由 crate 根部重新导出（如 `pa_e2e::Handled`、`pa_e2e::Incoming`、`pa_e2e::Error`）。

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use crate::envelope::{Class, SealError};
use crate::keys::{Fpr, Kind, RecoveryKey};
#[cfg(test)]
use crate::pair::PairCode;
use crate::roster::{Entry, RosterError};
use crate::store::StoreError;

/// 默认的名册会话。soak 之类可以换成别的 `sys/…`，和真名册互不干扰。
pub const DEFAULT_ROSTER_CONV: &str = "sys/roster";
/// 等名册的上限：陌生签名者共用的额度、已认证签名者各自的计时、device 声称的更新的名册头，都按这个时长。
pub const ROSTER_WAIT: Duration = Duration::from_secs(120);
/// 动作类消息的时刻和本地时间最多差这么多（防 Hub 扣着晚点投）。
pub const ACTION_MAX_SKEW: Duration = Duration::from_secs(300);

/// 时钟（测试里换成可调的）。
pub type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// 事件回调：拒收、名册变化、告警。不要阻塞。
///
/// 注意：[`crate::SharedRoster`] 析构时（非 panic 栈展开）若还有初始启动重放暂存未发的旧格式冻结告警，
/// 会在放开状态锁后同步派发此回调；回调内部通过独立派发器隔离重入与 panic。
pub type EventSink = Box<dyn FnMut(&Event) + Send>;

/// 打开单身份测试流程的模式（仅供 `pa-e2e` 内部回归测试模拟器使用）。
#[cfg(test)]
pub(crate) enum Mode {
    /// 已经钉住创世的成员（配对完、init 过、自举过）。
    Member,
    /// 正在配对的新成员：等这个配对码的欢迎（见 [`crate::pairing::JoinMachine`]）。
    Join(PairCode),
    /// 所有 device 都丢了，按这把恢复密钥找回名册（见 [`crate::pairing::BootstrapMachine`]）。
    Bootstrap(RecoveryKey),
}

/// 单身份测试会话配置（仅供 `pa-e2e` 内部回归测试使用）。
#[cfg(test)]
pub(crate) struct Config {
    /// 名册会话，必须在 `sys/` 或 `<net_id>/sys/` 下、不能在（带不带网前缀的）`sys/pair/` 下。默认 [`DEFAULT_ROSTER_CONV`]。
    pub roster_conv: String,
    pub mode: Mode,
    pub clock: Clock,
    pub events: Option<EventSink>,
}

#[cfg(test)]
impl Default for Config {
    fn default() -> Config {
        Config { roster_conv: DEFAULT_ROSTER_CONV.to_owned(), mode: Mode::Member, clock: Arc::new(SystemTime::now), events: None }
    }
}

/// Hub 推来的一条消息（客户端库从帧里取出来）。`body` 对客户端库是不透明的字节。
#[derive(Clone, Copy, Debug)]
pub struct Incoming<'a> {
    pub conv: &'a str,
    pub seq: i64,
    /// 发送方在 Hub 上的序号（传输层，不受签名保护，只用来诊断）。
    pub cseq: i64,
    /// Hub 帧里的发送方 cid。
    pub from: &'a str,
    pub body: &'a [u8],
}

/// 校验、解密后的业务消息。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub conv: String,
    pub seq: i64,
    pub cseq: i64,
    pub from: String,
    pub kind: Kind,
    pub class: Class,
    /// 发送方的时刻（毫秒，受签名保护）。
    pub ts_ms: i64,
    pub body: Vec<u8>,
}

/// [`crate::MemberSession::handle`]（及配对状态机 `handle`）的结果。
#[derive(Debug, PartialEq, Eq)]
pub enum Handled {
    /// 处理完了（包括拒收、重复、不是给我的）：游标前进。
    Consumed,
    /// 交给应用：游标前进。已经同步落盘了这个签名者的最大 ctr，所以交付是至多一次。
    Deliver(Message),
    /// 稍后重试：游标不动。
    Retry,
}

/// 多步流程的一步：调用方照做之后再 poll。
#[derive(Debug, PartialEq, Eq)]
pub enum Step<T> {
    Publish { conv: String, body: Vec<u8> },
    SubscribeReplay { conv: String },
    Wait,
    Done(T),
}

/// 配对完成。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Joined {
    /// 名册里给自己定的种类（T 那边由人确认，可以和申请的不同）。
    pub kind: Kind,
    /// 把自己加进来的是谁（给人核对）。
    pub by: JoinedBy,
    /// 钉住的创世的短哈希。
    pub roster_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JoinedBy {
    Member {
        cid: String,
        fpr: Fpr,
    },
    /// 恢复密钥（可能是换钥之前的那把）。
    Recovery,
}

/// join 的进度（等待超时时给人看）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinProgress {
    pub welcomes: usize,
    pub second: u32,
    /// 最后一次核对不过的原因。
    pub last_err: Option<String>,
}

/// 用谁的名义加成员（拥有式；借用式等价类型为 [`crate::pairing::PairAcceptSigner`]）。
// 恢复密钥不装箱：一次 accept 只有一个，装箱只会多一份要清零的拷贝
#[allow(clippy::large_enum_variant)]
pub enum AcceptBy {
    /// 本 device。
    Me,
    /// 恢复密钥（想绕开连带吊销后重建时）。
    Recovery(RecoveryKey),
}

/// 一次 accept 的句柄（仅供 `pa-e2e` 内部测试包装器使用）。
#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) struct AcceptTask(#[allow(dead_code)] pub(crate) u64);

/// 取消 accept 时它已经做到哪一步。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AcceptCancelled {
    /// add 条目已经交给调用方发出：之后仍可能生效（要提示人用名册确认）。
    pub entry_sent: bool,
    /// 欢迎已经交给调用方发出。
    pub welcome_sent: bool,
}

/// 拒收的原因（统计和事件里用）。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub enum RejectReason {
    Format,
    ConvMismatch,
    Conv,
    UnknownSigner,
    Revoked,
    FromMismatch,
    BadSig,
    Kind,
    NodeAction,
    CrossPerson,
    HeadBogus,
    ForkClaim,
    HeadAhead,
    HomeUnreachable,
    StaleAction,
    ActionGap,
    Open,
}

impl RejectReason {
    pub fn as_str(self) -> &'static str {
        match self {
            RejectReason::Format => "format",
            RejectReason::ConvMismatch => "conv_mismatch",
            RejectReason::Conv => "conv",
            RejectReason::UnknownSigner => "unknown_signer",
            RejectReason::Revoked => "revoked",
            RejectReason::FromMismatch => "from_mismatch",
            RejectReason::BadSig => "bad_sig",
            RejectReason::Kind => "kind",
            RejectReason::NodeAction => "node_action",
            RejectReason::CrossPerson => "cross_person",
            RejectReason::HeadBogus => "head_bogus",
            RejectReason::ForkClaim => "fork_claim",
            RejectReason::HeadAhead => "head_ahead",
            RejectReason::HomeUnreachable => "home_unreachable",
            RejectReason::StaleAction => "stale_action",
            RejectReason::ActionGap => "action_gap",
            RejectReason::Open => "open",
        }
    }
}

impl fmt::Display for RejectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 会话里发生的事（日志、告警）。[`Event::name`] 是给日志用的事件名。
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    Reject { why: RejectReason, conv: String, seq: i64, from: String, detail: String },
    RosterApplied { seq: i64, from: String, pos: u32, op: String, added: Option<(String, Kind, Fpr)>, revoked: Vec<(String, Fpr)> },
    RosterSkip { seq: i64, from: String, err: String },
    RosterOldFormat { seq: i64, from: String },
    RosterOldFormatCleared { seq: i64, from: String, at: u32, pos: u32 },
    RosterOldFormatResolved { hold_seq: i64, clear_seq: i64, at: u32, pos: u32 },
    RosterUpgradeRequired { op: u16, min_version: String, desc: String },
    RosterFork { evidence: String },
    ForkClaim { evidence: String },
    RosterRollback { have: u32, high: u32 },
    RosterBehind { conv: String, seq: i64, head_n: u32, local: u32 },
    RosterWithheld { want: u64, have: u32 },
    HomeUnreachable { disconnected_secs: u64 },
    HomeRecovered,
    WaitExpired { head_n: u32, local: u32, signer: Option<Fpr> },
    SelfRevoked { pos: u32 },
    HubNoHeads,
    StateError { err: String },
    RecipientSkipped { conv: String, cid: String },
    WelcomeSkip { seq: i64, from: String, err: String },
    Pinned { genesis: String, by: String, from: String },
    SecondWelcome { seq: i64, from: String, genesis: String },
    WelcomeFlood { seq: i64, from: String },
    WelcomeBad { head_n: u32, by: String, err: String },
    AckSkip { seq: i64, from: String },
    AckForeignGenesis { seq: i64, cid: String, fpr: Fpr, genesis: String },
    Rewelcome { cid: String, fpr: Fpr },
}

impl Event {
    pub fn name(&self) -> &'static str {
        match self {
            Event::Reject { .. } => "e2e_reject",
            Event::RosterApplied { .. } => "e2e_roster",
            Event::RosterSkip { .. } => "e2e_roster_skip",
            Event::RosterOldFormat { .. } => "e2e_roster_old_format",
            Event::RosterOldFormatCleared { .. } => "e2e_roster_old_format_cleared",
            Event::RosterOldFormatResolved { .. } => "e2e_roster_old_format_resolved",
            Event::RosterUpgradeRequired { .. } => "e2e_roster_upgrade_required",
            Event::RosterFork { .. } => "e2e_roster_fork",
            Event::ForkClaim { .. } => "e2e_fork_claim",
            Event::RosterRollback { .. } => "e2e_roster_rollback",
            Event::RosterBehind { .. } => "e2e_roster_behind",
            Event::RosterWithheld { .. } => "e2e_roster_withheld",
            Event::HomeUnreachable { .. } => "e2e_home_unreachable",
            Event::HomeRecovered => "e2e_home_recovered",
            Event::WaitExpired { .. } => "e2e_roster_wait_expired",
            Event::SelfRevoked { .. } => "e2e_self_revoked",
            Event::HubNoHeads => "e2e_hub_no_heads",
            Event::StateError { .. } => "e2e_state_err",
            Event::RecipientSkipped { .. } => "e2e_recipient_skipped",
            Event::WelcomeSkip { .. } => "e2e_welcome_skip",
            Event::Pinned { .. } => "e2e_pinned",
            Event::SecondWelcome { .. } => "e2e_second_welcome",
            Event::WelcomeFlood { .. } => "e2e_welcome_flood",
            Event::WelcomeBad { .. } => "e2e_welcome_bad",
            Event::AckSkip { .. } => "e2e_ack_skip",
            Event::AckForeignGenesis { .. } => "e2e_ack_foreign_genesis",
            Event::Rewelcome { .. } => "e2e_rewelcome",
        }
    }
}

/// 累计计数。
#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct Stats {
    pub delivered: u64,
    pub dups: u64,
    pub not_for_me: u64,
    pub rejected: BTreeMap<RejectReason, u64>,
    pub sealed: u64,
}

impl Stats {
    pub fn rejected(&self, why: RejectReason) -> u64 {
        self.rejected.get(&why).copied().unwrap_or(0)
    }
}

/// 给人看的一行状态。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    pub cid: String,
    pub fpr: String,
    pub caught_up: bool,
    pub roster_seq: i64,
    pub roster_target: i64,
    pub welcomed: bool,
    pub roster_len: Option<u32>,
    pub frozen: Option<String>,
}

/// 提交到名册的条目（等它生效）。
#[derive(Clone, Debug)]
pub struct Proposal {
    pub entry: Entry,
}

impl Proposal {
    pub fn body(&self) -> &[u8] {
        self.entry.bytes()
    }
    pub fn hash(&self) -> [u8; 32] {
        self.entry.hash()
    }
}

/// 提交的条目现在怎样了。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProposalStatus {
    Pending,
    Applied { pos: u32 },
    LostRace,
    Rejected(RosterError),
    Frozen,
}

/// 会话层的错误。
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    Frozen(String),
    RosterBehind,
    NotInRoster,
    Forbidden {
        kind: Kind,
        conv: String,
        class: Class,
        why: RejectReason,
    },
    BadConv(String),
    NodeNotActive(String),
    Seal(SealError),
    Roster(RosterError),
    LostRace,
    NotApplied(RosterError),
    PairCodeLeaked(Option<String>),
    RevokedDuringJoin,
    PairHijacked,
    AddedByOther {
        adder: String,
        at: u32,
    },
    AlreadyPairing(String),
    KeyRevoked(String),
    KeyMismatch {
        cid: String,
        kind: Kind,
    },
    GenesisMember,
    BootstrapRosters(usize),
    BootstrapKeyState {
        kind: Kind,
        revoked: bool,
    },
    BootstrapAddedByMember(String),
    BootstrapOldFormatFrozen(String),
    #[cfg(test)]
    WrongMode(&'static str),
    UnknownTask,
    NotFound {
        query: String,
        matches: usize,
    },
    BadRosterConv(String),
    NotPinned,
    /// 信任/名册锁中毒（全局 fail-closed）。
    Poisoned,
    /// 这份共享名册已经有一个活着的连接事件喂入方（[`crate::SharedRoster::link_events_guard`]）。
    FeederTaken,
    State(io::Error),
    Store(StoreError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Frozen(why) => write!(f, "名册已冻结（分叉，或格式不对）：{why}"),
            Error::RosterBehind => f.write_str("名册还没追上，稍后再发"),
            Error::NotInRoster => f.write_str("自己不在册"),
            Error::Forbidden { kind, conv, class, why } => write!(f, "{kind} 不能在 {conv} 发 {class} 消息（{why}）"),
            Error::BadConv(c) => write!(f, "会话 {c:?} 不在允许的命名空间里（n/<节点>/…、d/…、g/…、w/…）"),
            Error::NodeNotActive(c) => write!(f, "节点 {c:?} 不在册"),
            Error::Seal(e) => write!(f, "{e}"),
            Error::Roster(e) => write!(f, "{e}"),
            Error::LostRace => f.write_str("名册条目没生效（别的设备同时追加了），请按新状态重新确认"),
            Error::NotApplied(e) => write!(f, "名册条目没生效（按生效时的名册状态不成立）：{e}"),
            Error::PairCodeLeaked(d) => {
                f.write_str("收到不该有的欢迎：配对码泄露了。什么都没钉住；换新配对码重来，只经你自己的终端传")?;
                if let Some(d) = d {
                    write!(f, "（核对不过的欢迎：{d}）")?;
                }
                Ok(())
            }
            Error::RevokedDuringJoin => {
                f.write_str("配对期间名册里的这把钥匙被吊销了（比如加它的 device 被连带吊销）：什么都没钉住，换个目录重新配对")
            }
            Error::PairHijacked => f.write_str("新成员用它的钥匙确认了另一个名册：配对码泄露了，它被别人抢先拉走（吊销它，重新配对）"),
            Error::AddedByOther { adder, at } => write!(f, "这把钥匙已经由 {adder} 在第 {at} 条加进名册了"),
            Error::AlreadyPairing(c) => write!(f, "已经在和 {c} 配对了"),
            Error::KeyRevoked(c) => write!(f, "{c} 的这把钥匙已经吊销过，要在它上面生成新身份"),
            Error::KeyMismatch { cid, kind } => write!(f, "这把钥匙已经以 {cid}/{kind} 在册"),
            Error::GenesisMember => f.write_str("这是创世成员的钥匙"),
            Error::BootstrapRosters(n) => write!(f, "Hub 上有 {n} 个由这把恢复密钥管的名册（应为 1 个）"),
            Error::BootstrapKeyState { kind, revoked } => {
                write!(f, "这把钥匙已经以 {kind} 在名册里（吊销={revoked}），换一个目录重新生成身份")
            }
            Error::BootstrapAddedByMember(by) => {
                write!(f, "这把钥匙已经在名册里，但不是恢复密钥加的（由 {by} 加入）：换一个目录、换一个 cid 重新自举")
            }
            Error::BootstrapOldFormatFrozen(msg) => write!(
                f,
                "自举身份已在名册里，但名册正因旧格式冻结（重跑 bootstrap_poll 不会再发条目解冻）：{msg}；\
                 这条 n ≥ 2 的恢复条目生效、解除冻结后再调 bootstrap 钉住"
            ),
            #[cfg(test)]
            Error::WrongMode(m) => write!(f, "不是{m}模式"),
            Error::UnknownTask => f.write_str("没有这个流程（已经结束或取消了）"),
            Error::NotFound { query, matches } => write!(f, "{query:?} 匹配到 {matches} 个成员"),
            Error::BadRosterConv(c) => write!(f, "名册会话要在 sys/ 或 <net_id>/sys/ 下、不能在 sys/pair/ 下：{c:?}"),
            Error::NotPinned => f.write_str("还没配对完（没有钉住的创世）"),
            Error::Poisoned => f.write_str("信任状态锁已中毒（fail-closed）"),
            Error::FeederTaken => f.write_str("这份共享名册已经由另一条信箱连接喂着连接事件（一份名册只能由一条连接喂）"),
            Error::State(e) => write!(f, "状态落盘失败：{e}"),
            Error::Store(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<StoreError> for Error {
    fn from(e: StoreError) -> Error {
        Error::Store(e)
    }
}

//! 给上层的错误。

use tokio::time::Instant;

/// Dial 的错误。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DialError {
    /// 不在册或已吊销（`Roster::member` 只返回在册、没吊销的成员，两者分不开）。
    #[error("peer not a member (or revoked)")]
    NotMember,
    /// 种类不对（web 成员不能建 Link）。
    #[error("peer kind cannot link")]
    WrongKind,
    /// 名册里有别的在册成员和它的 KexPub 撞车。
    #[error("kex pub clash")]
    KexClash,
    /// 拨自己（同一个本地身份）。
    #[error("cannot dial self")]
    SelfDial,
    /// 这个本地身份自己已经不在册、被吊销了（胶水线报告）：当场报错，不发信令、不连 Relay。
    #[error("local identity revoked")]
    LocalRevoked,
    /// 拨号前的本地检查不过：服务名、参数不合规。本地的错，不是对方拒的，没发 OPEN。
    #[error("invalid argument: {0}")]
    Invalid(InvalidArg),
    /// 本端名册没追平或冻结（包括握手时看到 device 报了更新的名册头、本端进入名册落后）。
    #[error("roster not ready")]
    RosterNotReady,
    /// 对方回 `busy`，或者本端的会话总数、预算到上限。`retry_at`：退避期到哪儿（本端资源不够时为 `None`）。
    #[error("busy")]
    Busy { retry_at: Option<Instant> },
    /// 对方回 `roster`。
    #[error("peer roster not ready")]
    Roster { retry_at: Option<Instant> },
    /// 连不上：Hub 不可用、welcome 没有 `caps`、Relay 建不起来、握手超时、握手失败。
    #[error("unreachable: {why}")]
    Unreachable { why: String, retry_at: Option<Instant> },
    /// 对方回 `err:"version"`，带它支持的版本。
    #[error("version not supported, peer supports {0:?}")]
    Version(Vec<u64>),
    /// 被拒：对方的 REJECT，或者本端自己开的通道已经 64 个（本地报 `limit`，和对方回 `limit` 同一个错）。
    #[error("rejected: {0}")]
    Rejected(String),
    /// Dial 超时。
    #[error("dial timeout")]
    Timeout,
    /// 通道被 RESET：OPEN 已经写出去、还没等到回应会话就结束了（本地原因），结束中收到 ACCEPT（本地 `closing`），
    /// 或者自动重试用过了又碰上。对方帧里的原因和本地原因分开（[`ChannelReset`]）。
    #[error("reset: {0}")]
    Reset(ChannelReset),
    /// 本地身份已经关了。
    #[error("node closed")]
    Closed,
}

impl DialError {
    /// 退避期（Dial 在这之前直接报同样的错）。
    pub fn retry_at(&self) -> Option<Instant> {
        match self {
            DialError::Busy { retry_at } | DialError::Roster { retry_at } | DialError::Unreachable { retry_at, .. } => *retry_at,
            _ => None,
        }
    }

    pub(crate) fn with_retry_at(mut self, at: Instant) -> Self {
        match &mut self {
            DialError::Busy { retry_at } | DialError::Roster { retry_at } | DialError::Unreachable { retry_at, .. } => *retry_at = Some(at),
            _ => {}
        }
        self
    }
}

/// 拨号前本地检查不过的是哪一项（[`DialError::Invalid`]）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InvalidArg {
    /// 服务名不合规：1–64 字节、字符 `[a-z0-9._-]`。
    #[error("service name")]
    ServiceName,
    /// OPEN 参数超过 8192 字节。
    #[error("params longer than 8192 bytes")]
    ParamsTooLong,
    /// OPEN 参数非空但不是合法的 UTF-8 JSON（`docs/specs/link-protocol.md` §3.1）。
    #[error("params not JSON")]
    ParamsNotJson,
}

/// 本地原因（「本地原因」那张表）：只出现在本地交给上层的 RESET 里，不上线。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LocalReason {
    /// 会话没了：恢复窗口到点、resume 拿到 `nosess`、收到 BYE `lost`、`new` 在被确认之前作废（不是下面三种）。
    Lost,
    /// 本端名册看到对方或本端被吊销。对方 BYE 说的是 [`LocalReason::PeerRevoked`]。
    Revoked,
    /// 本端看到对方换了实例号，结束它旧实例号的会话（握手确认之后第 4 条）。对方 BYE 说的是 [`LocalReason::PeerNewInc`]。
    Replaced,
    /// 对方说有一方被吊销了：收到 BYE `revoked`（`new` 会话在被确认之前收到的也算）。只是对方的说法，本端名册没这么说；
    /// 双方名册都看到了吊销时，先到的那件事定原因，两种都可能。
    PeerRevoked,
    /// 对方说本端的身份另有一个实例连上了它：收到 BYE `newinc`（`new` 会话在被确认之前收到的也算）。只是对方的说法。
    PeerNewInc,
    /// 本端名册冻结；`new` 在被确认之前收到 BYE `roster`。
    Roster,
    /// 本端判了会话级违规。
    Proto,
    /// 会话进入结束中时打开的通道、对方开的还没 ACCEPT 的通道；结束中收到 ACCEPT 的通道；会话因为结束中本身走完而结束
    /// （END 收尾、结束中超时、结束中所有路由都断了，结束流程第 3–5 步）时还没等到回应的「OPEN 已发」通道；本端进程正常退出
    /// （结束中的也算）。结束中又因为别的事结束的，按那件事定。
    Closing,
    /// 本端开的通道：对方的 ACCEPT 结果格式错，本端发了 RESET `bad`。
    Bad,
}

impl LocalReason {
    pub fn as_str(self) -> &'static str {
        match self {
            LocalReason::Lost => "lost",
            LocalReason::Revoked => "revoked",
            LocalReason::Replaced => "replaced",
            LocalReason::PeerRevoked => "peer_revoked",
            LocalReason::PeerNewInc => "peer_newinc",
            LocalReason::Roster => "roster",
            LocalReason::Proto => "proto",
            LocalReason::Closing => "closing",
            LocalReason::Bad => "bad",
        }
    }
}

impl std::fmt::Display for LocalReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 通道被 RESET 的原因：对方 RESET 帧里给的原因，或者本地原因，分成两个变体，撞了词也分得清。
/// 通道的 io 错误里带着它（`io::Error::get_ref` 能拿到）。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChannelReset {
    /// 对方 RESET 帧里的原因（不是合法 UTF-8 的当空串）。
    #[error("reset by peer: {0:?}")]
    Peer(String),
    /// 本地原因。
    #[error("reset locally: {0}")]
    Local(LocalReason),
}

/// `inject_attempt`、`add_node` 等的错误。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LinkError {
    #[error("no such session")]
    NoSession,
    #[error("quic not enabled")]
    NoQuic,
    #[error("{0}")]
    Failed(String),
    /// 服务名不合规（1–64 字节，`[a-z0-9._-]`；注册时也查）。
    #[error("invalid service name")]
    BadServiceName,
    /// RESET 的原因超过 256 字节：不发，免得对方在到达时判违规、拆掉整个会话。
    #[error("reason longer than 256 bytes")]
    ReasonTooLong,
    /// `LinkHost::add_node`：这个 cid 已经有一个还活着的 `LinkNode`。先 `close().await` 旧的再加。
    #[error("a LinkNode for this identity already exists; close it first")]
    DuplicateIdentity,
    /// `LinkHost::add_node`：`LinkHost::close` 已经开始了。
    #[error("link host closed")]
    HostClosed,
    /// `LinkHost::add_node_hubs` / `LinkNode::add_hub`：同一个本地身份上已经有这个 `hub_id` 的 Hub（`Signaling::hub_meta`）。
    #[error("a hub with this hub_id is already attached to this identity")]
    DuplicateHub,
    /// `LinkNode::add_hub`：这个本地身份已经 `close` 了。
    #[error("link node closed")]
    NodeClosed,
    /// `LinkNode::handle`：这个本地身份上已经注册了同名服务。原来的处理函数不动，这次的不注册。
    #[error("a handler for this service is already registered")]
    DuplicateService,
}

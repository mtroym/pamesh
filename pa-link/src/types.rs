//! 名册、成员、会话相关的基本类型。

use std::fmt;

pub use pa_proto::id::{Fpr, Kind, NetGenesis, RosterHead, RosterState};

/// 名册里一个在册、没被吊销的成员在 Link 数据面的只读视图（`Roster::member`）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkPeer {
    pub cid: String,
    pub fpr: Fpr,
    pub kind: Kind,
    /// X25519 收信公钥，也是 Noise 的静态公钥。
    pub kex_pub: [u8; 32],
}

/// 会话 ID（16 字节随机）。当作秘密：`Debug` 只打前 4 字节。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessId(pub [u8; 16]);

impl fmt::Debug for SessId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sess:{}", hex::encode(&self.0[..4]))
    }
}

impl SessId {
    /// 日志里用的前 4 字节 hex。
    pub fn short(&self) -> String {
        hex::encode(&self.0[..4])
    }
}

/// 实例号（每个本地身份每次进程启动随机生成）。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Inc(pub [u8; 16]);

impl fmt::Debug for Inc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "inc:{}", hex::encode(&self.0[..4]))
    }
}

/// 升级尝试的 ID（随机 8 字节）。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct AttemptId(pub [u8; 8]);

impl fmt::Debug for AttemptId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a:{}", hex::encode(self.0))
    }
}

/// 承载种类（握手载荷里的 `route`）。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum RouteKind {
    Pipe,
    Relay,
    Quic,
}

impl RouteKind {
    pub fn as_str(self) -> &'static str {
        match self {
            RouteKind::Pipe => "pipe",
            RouteKind::Relay => "relay",
            RouteKind::Quic => "quic",
        }
    }
}

/// 会话角色：建会话的一方是主控方。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    /// 主控方（会话发起方）。
    Initiator,
    /// 会话响应方。
    Responder,
}

/// 对端成员的信息，交给服务处理函数判权限。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerInfo {
    pub cid: String,
    pub kind: Kind,
    pub fpr: Fpr,
    /// 对端所在的网：本端名册钉住的创世 `NetGenesis(roster.genesis())`。一个 `LinkHost` 只有一份
    /// 名册，所以同一个 `LinkHost` 上所有对端的 `net` 都一样；网关按 `(net, local_identity)` 隔离策略时用它。
    pub net: NetGenesis,
}

/// 连接级策略检查的方向（[`ConnReq::dir`]）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConnDir {
    /// 本端发起（Dial、本端发 `cand`、本端敲 Relay）。
    Outbound,
    /// 对端发起（对方的 `new` 握手、对方的 `cand`、对方的 Relay 配对）。
    Inbound,
}

/// 连接级策略检查发生在哪一步（越早越好，`docs/specs/link-protocol.md` §5）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConnStage {
    /// 建会话之前（本端 Dial 之前 / 对方 `new` 握手确认之前）。
    Dial,
    /// 交换直连候选（`cand`）之前：`direct = false` 时不交换、不升级直连。
    CandidateExchange,
    /// 建 Relay 路由之前（发起或配对）。
    Relay,
}

/// 一次连接级策略检查的输入（[`crate::ConnPolicy::check`]）。只借用，不拷贝。
#[derive(Clone, Copy, Debug)]
pub struct ConnReq<'a> {
    /// 本端名册钉住的创世（同 [`PeerInfo::net`]）。
    pub net: NetGenesis,
    /// 本地身份的 cid（一个 `LinkHost` 可以有多个本地身份）。
    pub local_cid: &'a str,
    /// 对端（在册、未吊销；种类已由 `pa-link` 查过）。
    pub peer: &'a PeerInfo,
    pub dir: ConnDir,
    pub stage: ConnStage,
}

/// 入站服务可见性检查的输入（[`crate::ConnPolicy::allow_service`]）：对方 OPEN 了 `service`，交付处理函数之前问网关
/// 「这个对端看不看得见这个服务」（防枚举：看不见的和没注册的一样回 `nosvc`，`docs/specs/link-protocol.md` §3.1）。只借用。
#[derive(Clone, Copy, Debug)]
pub struct ServiceReq<'a> {
    pub net: NetGenesis,
    /// 收到 OPEN 的本地身份。
    pub local_cid: &'a str,
    pub peer: &'a PeerInfo,
    /// OPEN 里的服务名（已经按 `[a-z0-9._-]{1,64}` 校验过）。
    pub service: &'a str,
    /// OPEN 带的参数（还没做 JSON 校验：可见性要先于 `bad` / `limit` 判，不然拒绝原因本身就泄露服务存在）。
    pub params: &'a [u8],
}

/// 连接级策略的结论。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ConnDecision {
    /// 让不让建（`false` = 不建会话 / 不放行 Relay，不计额度）。
    pub allow: bool,
    /// 允许的话，让不让交换候选、升级直连（跨人放行时为 `false`，只走中继，`docs/specs/gate-policy.md` §4.1）。
    pub direct: bool,
}

impl ConnDecision {
    /// 放行，且允许直连（默认策略 [`crate::AllowAllPolicy`] 的结论）。
    pub const fn allow_all() -> ConnDecision {
        ConnDecision { allow: true, direct: true }
    }

    /// 拒绝（也不直连）。
    pub const fn deny() -> ConnDecision {
        ConnDecision { allow: false, direct: false }
    }
}

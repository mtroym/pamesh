//! 尝试表的公开值类型、配置、事件动作与单次尝试 / 会话退避内部状态。

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::crypto;
use crate::direct::filter::canonical;
use crate::direct::probe::Keys;
use crate::direct::punch::{Punch, PunchCfg, Via};
use crate::types::{AttemptId, Fpr, Role, SessId};
use crate::wire::json::CandKind;

/// 尝试的作用域（除了 `a` 的三项）。
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Scope {
    /// 本地身份的 cid。
    pub local: String,
    pub peer: Fpr,
    pub sess: SessId,
}

impl Scope {
    pub(super) fn pair(&self) -> (String, Fpr) {
        (self.local.clone(), self.peer)
    }
}

/// 尝试表的常量。`Default` 就是规范的值。
#[derive(Clone, Debug)]
pub struct AttemptCfg {
    pub punch: PunchCfg,
    pub max_initiator: usize,
    pub max_responder: usize,
    /// 主控方同一个会话两次发起至少隔多久（从开始算）。
    pub initiator_gap: Duration,
    /// 主控方：`cand` 写到路由上起等回复。
    pub reply_wait: Duration,
    /// 主控方：收到回复起。
    pub after_reply: Duration,
    /// 应答方：回复写到路由上起。
    pub responder_ttl: Duration,
    /// `cand` / 回复进重传缓冲起还没写出去。
    pub unwritten: Duration,
    /// 结束后探测地址集合再留多久（只给长包头过滤）。
    pub linger: Duration,
    pub bucket_cap: u32,
    pub bucket_every: Duration,
    /// 每个会话记几个最近的 `a`。
    pub recent: usize,
    /// 每个尝试同时最多几条读完第 1 条、还没挂上的 QUIC 连接。
    pub unattached: usize,
    /// 每个会话处理 `netchg` 的最短间隔。
    pub netchg_gap: Duration,
    /// `docs/specs/link-protocol.md` §6 的退避（用完以后一直用最后一个），每档乘 0.8–1.2。
    pub backoff: Vec<Duration>,
    /// 有流退避缩短（`docs/specs/link-protocol.md` §6）：有活跃打开通道时的缩短直连重试退避（默认 30s / 1m / 2m，之后每 2m；双对称 NAT 且无端口映射时退回 `backoff`）。
    pub backoff_active: Vec<Duration>,
}

impl Default for AttemptCfg {
    fn default() -> Self {
        let s = Duration::from_secs;
        AttemptCfg {
            punch: PunchCfg::default(),
            max_initiator: 8,
            max_responder: 8,
            initiator_gap: s(10),
            reply_wait: s(60),
            after_reply: s(25),
            responder_ttl: s(40),
            unwritten: s(60),
            linger: s(5),
            bucket_cap: 3,
            bucket_every: s(10),
            recent: 8,
            unattached: 2,
            netchg_gap: s(10),
            backoff: vec![s(30), s(120), s(600)],
            backoff_active: vec![s(30), s(60), s(120)],
        }
    }
}

/// 尝试为什么结束了。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndWhy {
    /// 成功：一条带这个 `a` 的 QUIC 路由挂上了。
    Attached,
    /// 主控方：没有验证过的地址。
    NoPath,
    /// 主控方：验证过的都拨失败了。
    DialFailed,
    /// 主控方：`cand` 写出去 60 秒没等到回复（也包括对方不支持直连、不懂 `cand`）。
    ReplyTimeout,
    /// 主控方：收到回复起 25 秒；应答方：回复写出起 40 秒。
    Timeout,
    /// `cand` / 回复进重传缓冲起 60 秒还没写出去。
    Unwritten,
    /// 对方回 `why:"off"` / `"none"`。
    PeerOff,
    PeerNone,
    /// 应答方：本端没有候选（回了 `why:"none"`）。
    NoCands,
    /// 应答方：这个会话来了新的 `a`。
    Replaced,
    /// 应答方：收到这个 `a` 的 `route` CTRL。
    RouteCtrl,
    /// 主控方：方向相反的会话撞上、让给对方。不算失败、不发 `route`。
    Yielded,
    /// 主控方：网络变了、收到 `netchg`。不算失败、不发 `route`。
    Abandoned,
    /// 会话结束了、对方被吊销、本端名册冻结。
    SessionEnded,
}

impl EndWhy {
    /// 算不算「失败」（主控方按退避重试）。
    pub fn is_failure(self) -> bool {
        matches!(
            self,
            EndWhy::NoPath
                | EndWhy::DialFailed
                | EndWhy::ReplyTimeout
                | EndWhy::Timeout
                | EndWhy::Unwritten
                | EndWhy::PeerOff
                | EndWhy::PeerNone
        )
    }

    /// 主控方在 `route` CTRL 里发的 `why`（失败才发；成功的 `route` 等「直连优先」验证过才发）。
    pub fn route_why(self) -> Option<&'static str> {
        Some(match self {
            EndWhy::NoPath => "nopath",
            EndWhy::DialFailed => "handshake",
            EndWhy::ReplyTimeout | EndWhy::Timeout | EndWhy::Unwritten => "timeout",
            EndWhy::PeerOff => "off",
            EndWhy::PeerNone => "none",
            _ => return None,
        })
    }
}

/// 尝试表要调用方做的事。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// 发一个打洞包（经包装层，过发送路径的目的地址过滤）。
    Send { to: SocketAddr, src_ip: Option<IpAddr>, data: [u8; 38] },
    /// 用 QUIC 拨（主控方）：3 秒握手，照常握手（`mode:"resume"`、`route:"quic"`、`a`）。握手完、挂上**之前**在
    /// 同一把表锁里核对尝试还在进行（[`is_active`](super::AttemptTable::is_active)）并调
    /// [`try_attach`](super::AttemptTable::try_attach)，不成立的不挂；没挂上（握手失败、不挂）调
    /// [`dial_failed`](super::AttemptTable::dial_failed)，尝试已经不在表里的什么也不做。
    Dial { a: AttemptId, scope: Scope, addr: SocketAddr, via: Via },
    /// 尝试结束了。主控方按 `why` 发 `route` CTRL（[`EndWhy::route_why`]）。
    Ended { a: AttemptId, scope: Scope, role: Role, why: EndWhy },
}

/// 主控方发起不了的原因。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BeginRefused {
    /// 这一对有进行中的尝试（不管哪个会话、哪一方发起）。
    Pair,
    /// 离这个会话上一次发起不到 10 秒。
    Gap,
    /// 这个 `LinkHost` 本端发起的尝试已经有 8 个。
    Busy,
    /// `docs/specs/link-protocol.md` §6 的退避还没到点。
    Backoff,
}

/// 应答方忽略 `cand` 的原因（不回）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ignore {
    /// `a` 在这个会话最近 8 个 `a` 的表里（已经结束的尝试、或者重复的 `cand`）。
    Seen,
    /// 令牌桶空了：记 `link_cand_rate`。
    Rate,
    /// `a` 撞车：记 `link_cand_dup_a`（本地身份、对端 cid、`a` 前 4 字节）。
    DupA,
    /// 这一对在别的会话里有进行中的尝试（本端的 cid 小，或者它也是应答方的）。
    Collide,
    /// 这个 `LinkHost` 应答方的尝试已经有 8 个。
    Busy,
}

/// 收到 `cand`（本端是会话响应方）的结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CandOutcome {
    /// 登记了：收集自己的候选（STUN 有缓存就用，没有就现查、最多等 2 秒）、回 `cand`；回复写到路由上时调
    /// [`reply_written`](super::AttemptTable::reply_written)。没有候选：回 `why:"none"`，调 `end(…, NoCands)`。
    Accepted,
    /// 回 `"c":[]`、`"why":"off"`（不登记）。
    Off,
    /// 忽略、不回。
    Ignored(Ignore),
}

/// 主控方收到回复的结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplyOutcome {
    /// 开始探测。
    Started,
    /// `a` 不是这个会话进行中的尝试、`pk` 对不上、已经收到过回复：忽略。
    Ignored,
    /// 对方回了 `off` / `none`：尝试结束（`Action::Ended` 里有原因）。
    Ended,
}

/// 「直连优先」里新直连验证的结论（会话层验证完以后报给表，影响 `docs/specs/link-protocol.md` §6 的退避）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// 验证过了：算成功，退避清零。
    Ok,
    /// 挂上 2 秒 3 个 PING 一个 PONG 都没回（`why:"noping"`）：算失败。
    NoPing,
}

/// `docs/specs/link-protocol.md` §6 的退避（每个会话一个）。
#[derive(Clone, Debug, Default)]
pub(super) struct Backoff {
    pub(super) level: usize,
    pub(super) next: Option<Instant>,
}

fn jitter() -> f64 {
    let u = u64::from_be_bytes(crypto::random()) as f64 / u64::MAX as f64;
    0.8 + 0.4 * u
}

impl Backoff {
    pub(super) fn ready(&self, now: Instant) -> bool {
        self.next.is_none_or(|t| now >= t)
    }

    /// 一次失败：走一档退避。
    pub(super) fn fail(&mut self, now: Instant, steps: &[Duration]) {
        let step = steps.get(self.level).or(steps.last()).copied().unwrap_or_default();
        self.next = Some(now + step.mul_f64(jitter()));
        self.level += 1;
    }

    pub(super) fn reset(&mut self) {
        *self = Backoff::default();
    }
}

#[derive(Default)]
pub(super) struct SessState {
    /// 最近的 `a`（先进先出），带「挂上过路由」的标记。
    pub(super) recent: VecDeque<([u8; 8], bool)>,
    pub(super) last_start: Option<Instant>,
    pub(super) last_netchg: Option<Instant>,
    pub(super) backoff: Backoff,
    /// 有流退避缩短用：当前会话是否存在打开的通道。
    pub(super) active_channels: bool,
    /// 有流退避缩短用：本端处于对称 NAT（`Varies`）且无端口映射。
    pub(super) local_sym_no_pm: bool,
    /// 有流退避缩短用：对方 `cand` 里含多个同族不同端口的 `srflx`（推测对方也为对称 NAT）。
    pub(super) peer_sym_nat: bool,
}

impl SessState {
    pub(super) fn shorten_backoff(&self) -> bool {
        self.active_channels && !(self.local_sym_no_pm && self.peer_sym_nat)
    }

    pub(super) fn backoff_steps<'a>(&self, cfg: &'a AttemptCfg) -> &'a [Duration] {
        if self.shorten_backoff() && !cfg.backoff_active.is_empty() { &cfg.backoff_active } else { &cfg.backoff }
    }
}

/// 对方 `cand` 里是否有 ≥2 个同地址族但不同端口的 `srflx`（推测对方为对称 NAT，`docs/specs/link-protocol.md` §6）。
pub(super) fn peer_looks_symmetric(cands: &[(CandKind, SocketAddr)]) -> bool {
    for v6 in [false, true] {
        let mut first_port: Option<u16> = None;
        for (k, a) in cands {
            if *k != CandKind::Srflx {
                continue;
            }
            let a = canonical(*a);
            if a.is_ipv6() != v6 {
                continue;
            }
            match first_port {
                None => first_port = Some(a.port()),
                Some(p) if p != a.port() => return true,
                Some(_) => {}
            }
        }
    }
    false
}

pub(super) struct Bucket {
    pub(super) tokens: u32,
    pub(super) at: Instant,
}

impl Bucket {
    pub(super) fn refill(&mut self, now: Instant, cap: u32, every: Duration) {
        let n = (now.saturating_duration_since(self.at).as_nanos() / every.as_nanos().max(1)) as u32;
        if n > 0 {
            self.tokens = self.tokens.saturating_add(n).min(cap);
            self.at += every * n;
        }
        if self.tokens >= cap {
            // 满的时候不攒
            self.at = now;
        }
    }
}

/// 一次尝试在分流层记的重放去重环大小。
pub(super) const SEEN_PUNCH_RING: usize = 128;
/// 分流层每个已知来源（及未知来源合计）打洞包的突发上限（兼容多宿主同轮多探测）。
pub(super) const PUNCH_RATE_BURST: u32 = 8;
/// 对上本端未匹配探测的真 `Response` 独立令牌桶突发上限（与 `Probe` 桶隔离，防洪泛饿死真回应）。
pub(super) const MATCHED_RESP_BURST: u32 = 32;

/// 一次进行中的尝试。
pub struct Attempt {
    pub scope: Scope,
    pub role: Role,
    pub(super) pk: Zeroizing<[u8; 32]>,
    pub(super) keys: Keys,
    pub(super) punch: Punch,
    pub(super) created: Instant,
    /// `cand`（主控方）/ 回复（应答方）最近一次写到路由上的时刻。
    pub(super) written: Option<Instant>,
    /// 主控方：收到回复的时刻。
    pub(super) reply_at: Option<Instant>,
    /// 读完第 1 条、还没挂上的 QUIC 连接。
    pub(super) unattached: usize,
    /// 分流时去重近期窗口内见过的 `(kind, nonce)`。
    pub(super) seen_punch: [Option<(u8, u64)>; SEEN_PUNCH_RING],
    pub(super) seen_pos: usize,
    /// 探测地址集合内各来源的速率桶（只记 `punch.contains(from)` 的地址，最多 24 项，不会无界涨）。
    pub(super) src_rates: HashMap<SocketAddr, Bucket>,
    /// 还不认识的来源（潜在 prflx）共用的速率桶。
    pub(super) unknown_rate: Bucket,
    /// 分流时已放行进队列的真匹配回应随机数（上界 `max_nonces = 600`，防同一真回应在驱动消费前被重放刷满队列）。
    pub(super) admitted_resp: HashSet<u64>,
    /// 真匹配回应专用速率桶。
    pub(super) resp_rate: Bucket,
}

impl Attempt {
    pub fn punch(&self) -> &Punch {
        &self.punch
    }

    /// 到点结束的时刻和原因。
    pub(super) fn deadline(&self, cfg: &AttemptCfg) -> (Instant, EndWhy) {
        match (self.role, self.reply_at, self.written) {
            (Role::Initiator, Some(r), _) => (r + cfg.after_reply, EndWhy::Timeout),
            (Role::Initiator, None, Some(w)) => (w + cfg.reply_wait, EndWhy::ReplyTimeout),
            (Role::Responder, _, Some(w)) => (w + cfg.responder_ttl, EndWhy::Timeout),
            // 应答方从收到 `cand` 算起（回复要先收集候选、最多 2 秒才进重传缓冲，这里取早的那个，只会更严）
            (_, _, None) => (self.created + cfg.unwritten, EndWhy::Unwritten),
        }
    }
}

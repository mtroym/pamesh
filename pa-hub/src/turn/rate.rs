//! TURN 限速表、带宽令牌桶、统计计数与成员实时准入检查 trait（从 `turn/server.rs` 拆出，守住模块行数上限）。

use std::collections::HashMap;
use std::time::Instant;

use tokio_util::sync::CancellationToken;

use crate::stun;
use crate::turn::msg::attr;
use crate::turn::peer::Deny;

/// 服务端认识的全部 STUN/TURN 属性（RFC 8656 / 8489）；不在此列的必须理解属性（`< 0x8000`）回 `420`。
pub(crate) const KNOWN: [u16; 14] = [
    attr::USERNAME,
    attr::MESSAGE_INTEGRITY,
    attr::CHANNEL_NUMBER,
    attr::LIFETIME,
    attr::XOR_PEER_ADDRESS,
    attr::DATA,
    attr::REALM,
    attr::NONCE,
    attr::REQUESTED_ADDRESS_FAMILY,
    attr::EVEN_PORT,
    attr::REQUESTED_TRANSPORT,
    attr::MESSAGE_INTEGRITY_SHA256,
    attr::PASSWORD_ALGORITHM,
    attr::RESERVATION_TOKEN,
];

pub(crate) fn reason(code: u16) -> &'static str {
    match code {
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        420 => "Unknown Attribute",
        437 => "Allocation Mismatch",
        438 => "Stale Nonce",
        440 => "Address Family not Supported",
        441 => "Wrong Credentials",
        442 => "Unsupported Transport Protocol",
        443 => "Peer Address Family Mismatch",
        486 => "Allocation Quota Reached",
        500 => "Server Error",
        _ => "Insufficient Capacity",
    }
}

/// 未认证限速表满时最多隔多久扫一次回满的项。
const SWEEP_EVERY_MS: u64 = 1000;
/// 未认证限速表清完仍满时随机抽样几个槽位挑令牌最多的淘汰。
const EVICT_SAMPLE: usize = 4;
/// 成员状态表最多留多少项（含分配刚删光、带宽桶尚未在 1 秒内回满的冷却项）。
pub(crate) const MAX_MEMBER_STATES: usize = 256;
/// 「NONCE 有效但凭据不对」失败桶的来源表最多多少项。
pub(crate) const FAIL_SOURCES: usize = 256;
/// TCP 来源在未认证限速表里的键多带这一位，和同一个 IP 的 UDP 分开记。
pub(crate) const TCP_KEY_BIT: u128 = 1 << 126;

/// 实时查 `member::Auth` 只读名册快照的结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MemberStatus {
    /// 名册在册、未吊销、`Kind::Device | Kind::Node`（非 `Web`）、未冻结
    Allowed,
    /// 不在册、已吊销、`Kind::Web` 或名册已冻结（删分配、断 TCP、回 403）
    Denied,
    /// 名册尚未预读完成或短暂读库异常（回 500，不踢已有分配）
    Unavailable,
}

/// TURN 对 `member::Auth` 的零 IPC 同步只读查询与吊销订阅接口。
pub(crate) trait MemberChecker: Send + Sync {
    fn check_turn_member(&self, member: &str) -> MemberStatus;
    fn turn_kick_token(&self, member: &str) -> Option<CancellationToken>;
}

/// 计数（事件 `turn` 里记的是增量，名字见 `C::NAMES`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum C {
    AllocOk,
    AllocEnd,
    Binding,
    Bad,
    Ignored,
    Limited,
    Global,
    Full,
    BadUser,
    BadMi,
    BadRealm,
    E400,
    E401,
    E403,
    E420,
    E437,
    E438,
    E440,
    E441,
    E442,
    E443,
    E486,
    E508,
    NoAlloc,
    NoPerm,
    NoChan,
    TooBig,
    Df,
    BwUser,
    BwGlobal,
    UpPkts,
    UpBytes,
    DownPkts,
    DownBytes,
    PortBusy,
    TcpOpen,
    TcpFull,
    TcpIdle,
    TcpEvict,
    FrameErr,
    QueueFull,
    SendErr,
    RecvErr,
    Throttled,
}

impl C {
    pub(crate) const N: usize = 44;
    pub(crate) const NAMES: [&'static str; C::N] = [
        "alloc_ok",
        "alloc_end",
        "binding",
        "bad",
        "ignored",
        "limited",
        "global",
        "full",
        "bad_user",
        "bad_mi",
        "bad_realm",
        "e400",
        "e401",
        "e403",
        "e420",
        "e437",
        "e438",
        "e440",
        "e441",
        "e442",
        "e443",
        "e486",
        "e508",
        "no_alloc",
        "no_perm",
        "no_chan",
        "too_big",
        "df",
        "bw_user",
        "bw_global",
        "up_pkts",
        "up_bytes",
        "down_pkts",
        "down_bytes",
        "port_busy",
        "tcp_open",
        "tcp_full",
        "tcp_idle",
        "tcp_evict",
        "frame_err",
        "queue_full",
        "send_err",
        "recv_err",
        "throttled",
    ];

    pub(crate) fn of_code(code: u16) -> C {
        match code {
            400 => C::E400,
            401 => C::E401,
            403 => C::E403,
            420 => C::E420,
            437 => C::E437,
            438 => C::E438,
            440 => C::E440,
            441 => C::E441,
            442 => C::E442,
            443 => C::E443,
            486 => C::E486,
            _ => C::E508,
        }
    }
}

const _: () = assert!(C::Throttled as usize + 1 == C::N, "C 和 C::NAMES 的个数对不上");

/// 计数表。
#[derive(Clone, Debug)]
pub(crate) struct Counts {
    c: Vec<u64>,
    deny: [u64; Deny::ALL.len()],
}

impl Counts {
    pub(crate) fn new() -> Counts {
        Counts { c: vec![0; C::N], deny: [0; Deny::ALL.len()] }
    }

    pub(crate) fn add(&mut self, c: C, n: u64) {
        self.c[c as usize] += n;
    }

    pub(crate) fn bump(&mut self, c: C) {
        self.add(c, 1);
    }

    #[cfg(test)]
    pub(crate) fn get(&self, c: C) -> u64 {
        self.c[c as usize]
    }

    pub(crate) fn deny(&mut self, d: Deny) {
        self.deny[d.index()] += 1;
    }

    #[cfg(test)]
    pub(crate) fn denied(&self, d: Deny) -> u64 {
        self.deny[d.index()]
    }

    pub(crate) fn snapshot(&self) -> Vec<(String, u64)> {
        let a = C::NAMES.iter().zip(&self.c).map(|(k, v)| (k.to_string(), *v));
        let b = Deny::ALL.iter().zip(self.deny).map(|(d, v)| (format!("deny_{}", d.name()), v));
        a.chain(b).collect()
    }
}

/// 单测用：认证里算了几次 NONCE MAC 与长期凭据密钥。
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Hashes {
    pub(crate) nonce: u64,
    pub(crate) ltk: u64,
}

/// 按字节的令牌桶（容量是 1 秒的量）。
#[derive(Clone, Copy, Debug)]
pub(crate) struct Rate {
    pub(crate) tokens: f64,
    at: Instant,
}

impl Rate {
    pub(crate) fn new(now: Instant, rate: u32) -> Rate {
        Rate { tokens: rate as f64, at: now }
    }

    pub(crate) fn peek(&self, now: Instant, rate: u32) -> f64 {
        let dt = now.saturating_duration_since(self.at).as_secs_f64();
        (self.tokens + dt * rate as f64).min(rate as f64)
    }

    pub(crate) fn refill(&mut self, now: Instant, rate: u32) {
        self.tokens = self.peek(now, rate);
        if now > self.at {
            self.at = now;
        }
    }

    pub(crate) fn idle(&self, now: Instant, rate: u32) -> bool {
        self.peek(now, rate) >= rate as f64
    }
}

/// 每个成员的并发分配数与总带宽桶。
pub(crate) struct MemberState {
    pub(crate) allocs: u32,
    pub(crate) bw: Rate,
}

/// 成员状态查询（热路径先查后插，避免无谓分配）。
pub(crate) fn member_state<'a>(
    users: &'a mut HashMap<Box<str>, MemberState>,
    member: &str,
    now: Instant,
    ubps: u32,
) -> Option<&'a mut MemberState> {
    if !users.contains_key(member) {
        users.insert(member.into(), MemberState { allocs: 0, bw: Rate::new(now, ubps) });
    }
    users.get_mut(member)
}

/// 三层带宽上限（单分配单方向 / 单成员双向合计 / 全局双向合计）。
#[derive(Clone, Copy, Debug)]
pub(crate) struct BwCaps {
    pub(crate) max_bps: u32,
    pub(crate) user_bps: u32,
    pub(crate) bps_capacity: u32,
}

/// 转 `n` 字节：单分配桶、成员合计桶、全局桶三层都够才同时扣。
pub(crate) fn take_bw(own: &mut Rate, member: &mut Rate, global: &mut Rate, now: Instant, caps: BwCaps, n: usize) -> Result<(), C> {
    own.refill(now, caps.max_bps);
    member.refill(now, caps.user_bps);
    global.refill(now, caps.bps_capacity);
    let n = n as f64;
    if own.tokens < n || member.tokens < n {
        return Err(C::BwUser);
    }
    if global.tokens < n {
        return Err(C::BwGlobal);
    }
    own.tokens -= n;
    member.tokens -= n;
    global.tokens -= n;
    Ok(())
}

/// 未认证回应限速表占多少字节。
pub(crate) const fn unauth_table_bytes(sources: usize) -> usize {
    let cap = 2 * sources;
    let buckets = if cap < 4 {
        4
    } else if cap < 8 {
        8
    } else {
        (cap * 8 / 7).next_power_of_two()
    };
    buckets * (24 + 1) + 16 + sources * 32
}

#[derive(Clone, Copy, Debug)]
struct UnauthBucket {
    tokens: f64,
    at: u64,
}

impl UnauthBucket {
    fn full(burst: u32, now: u64) -> UnauthBucket {
        UnauthBucket { tokens: burst as f64, at: now }
    }

    fn peek(&self, now: u64, rate: u32, burst: u32) -> f64 {
        let dt = now.saturating_sub(self.at) as f64 / 1000.0;
        (self.tokens + dt * rate as f64).min(burst as f64)
    }

    fn refill(&mut self, now: u64, rate: u32, burst: u32) {
        self.tokens = self.peek(now, rate, burst);
        self.at = self.at.max(now);
    }

    fn idle(&self, now: u64, rate: u32, burst: u32) -> bool {
        self.peek(now, rate, burst) >= burst as f64
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UnauthVerdict {
    Ok,
    Evicted,
    Limited,
    Global,
}

/// 未认证回应（401、438、400、Binding）的定容抽样淘汰限速器。
pub(crate) struct UnauthLim {
    lim: stun::Limits,
    epoch: Instant,
    index: HashMap<u128, usize>,
    slots: Vec<(u128, UnauthBucket)>,
    global: UnauthBucket,
    swept: Option<u64>,
}

impl UnauthLim {
    pub(crate) fn new(lim: stun::Limits, epoch: Instant) -> UnauthLim {
        UnauthLim {
            lim,
            epoch,
            index: HashMap::with_capacity(2 * lim.sources),
            slots: Vec::with_capacity(lim.sources),
            global: UnauthBucket::full(lim.global_burst, 0),
            swept: None,
        }
    }

    fn ms(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.epoch).as_millis() as u64
    }

    fn sweep(&mut self, t: u64) {
        let l = self.lim;
        let mut i = self.slots.len();
        while i > 0 {
            i -= 1;
            if self.slots[i].1.idle(t, l.rate, l.burst) {
                let (old_key, _) = self.slots.swap_remove(i);
                self.index.remove(&old_key);
                if i < self.slots.len() {
                    let moved_key = self.slots[i].0;
                    self.index.insert(moved_key, i);
                }
            }
        }
    }

    pub(crate) fn check(&mut self, key: u128, now: Instant, global: bool) -> UnauthVerdict {
        let t = self.ms(now);
        let l = self.lim;
        if let Some(&idx) = self.index.get(&key) {
            if self.slots[idx].1.peek(t, l.rate, l.burst) < 1.0 {
                self.slots[idx].1.refill(t, l.rate, l.burst);
                return UnauthVerdict::Limited;
            }
            if global && self.global.peek(t, l.global_rate, l.global_burst) < 1.0 {
                self.global.refill(t, l.global_rate, l.global_burst);
                return UnauthVerdict::Global;
            }
            self.slots[idx].1.refill(t, l.rate, l.burst);
            self.slots[idx].1.tokens -= 1.0;
            if global {
                self.global.refill(t, l.global_rate, l.global_burst);
                self.global.tokens -= 1.0;
            }
            return UnauthVerdict::Ok;
        }
        if l.sources == 0 || l.burst == 0 {
            return UnauthVerdict::Limited;
        }
        if global && self.global.peek(t, l.global_rate, l.global_burst) < 1.0 {
            self.global.refill(t, l.global_rate, l.global_burst);
            return UnauthVerdict::Global;
        }
        if self.slots.len() >= l.sources && self.swept.is_none_or(|s| t.saturating_sub(s) >= SWEEP_EVERY_MS) {
            self.swept = Some(t);
            self.sweep(t);
        }
        let mut fresh = UnauthBucket::full(l.burst, t);
        fresh.tokens -= 1.0;
        if global {
            self.global.refill(t, l.global_rate, l.global_burst);
            self.global.tokens -= 1.0;
        }
        if self.slots.len() < l.sources {
            let idx = self.slots.len();
            self.slots.push((key, fresh));
            self.index.insert(key, idx);
            return UnauthVerdict::Ok;
        }
        let n = self.slots.len();
        let mut best_idx = rand::random_range(0..n);
        let mut best_score = (self.slots[best_idx].1.peek(t, l.rate, l.burst), std::cmp::Reverse(self.slots[best_idx].1.at));
        for _ in 1..EVICT_SAMPLE {
            let cand = rand::random_range(0..n);
            let score = (self.slots[cand].1.peek(t, l.rate, l.burst), std::cmp::Reverse(self.slots[cand].1.at));
            if score > best_score {
                best_idx = cand;
                best_score = score;
            }
        }
        let old_key = self.slots[best_idx].0;
        self.index.remove(&old_key);
        self.slots[best_idx] = (key, fresh);
        self.index.insert(key, best_idx);
        UnauthVerdict::Evicted
    }

    pub(crate) fn has_source_quota(&self, key: u128, now: Instant) -> bool {
        if self.lim.sources == 0 || self.lim.burst == 0 {
            return false;
        }
        let Some(&idx) = self.index.get(&key) else { return true };
        self.slots[idx].1.peek(self.ms(now), self.lim.rate, self.lim.burst) >= 1.0
    }

    #[cfg(test)]
    pub(crate) fn len_and_cap(&self) -> (usize, usize) {
        (self.slots.len(), self.index.capacity())
    }
}

//! Relay 请求参数解析、墓碑表、配对槽位与连接运行态数据结构。

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::ws::Message;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::{Notify, OwnedSemaphorePermit, oneshot};
use tokio::time::{Instant as TInstant, sleep_until};
use tokio_util::sync::CancellationToken;

use super::MAX_TOMBS;
use crate::member::{Grant, Share};
use crate::space::Space;
use crate::ws::{Wire, bad_utf8, too_big};
use crate::{SourceGuard, query_get};

// —— 请求参数 ——

pub(crate) type Rid = [u8; 16];

/// role 和它带的那一个参数。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    /// 发起方：jh = SHA-256(j)
    I([u8; 32]),
    /// 响应方：j
    R([u8; 16]),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Req {
    pub(crate) rid: Rid,
    pub(crate) key: Key,
}

impl Key {
    pub(super) fn role(&self) -> &'static str {
        match self {
            Key::I(_) => "i",
            Key::R(_) => "r",
        }
    }
}

/// 查询参数（每个取第一个值）：`r` 32 位、`jh` 64 位、`j` 32 位小写 hex，`role` 只能是 i / r；
/// role=i 带的 j、role=r 带的 jh、别的参数都不看。不对返回 None（400）。
pub fn parse_req(q: &str) -> Option<Req> {
    let rid = lower_hex(&query_get(q, "r")?)?;
    let key = match query_get(q, "role")?.as_str() {
        "i" => Key::I(lower_hex(&query_get(q, "jh")?)?),
        "r" => Key::R(lower_hex(&query_get(q, "j")?)?),
        _ => return None,
    };
    Some(Req { rid, key })
}

/// 正好 2N 位的小写 hex。
pub(crate) fn lower_hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != 2 * N || !s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(s, &mut out).ok()?;
    Some(out)
}

/// 响应方的 j 对不对得上发起方的 jh：SHA-256(j 的 16 个原始字节) == jh，常数时间比较。
pub fn j_ok(j: &[u8; 16], jh: &[u8; 32]) -> bool {
    Sha256::digest(j).as_slice().ct_eq(jh.as_slice()).into()
}

/// 日志里的 rid：前 8 位 hex。
pub(super) fn rid8(rid: &Rid) -> String {
    hex::encode(&rid[..4])
}

// —— 墓碑 ——

/// 配对过的、或者发起方在配对前走了的 rid，留 `ttl`；最多 `cap` 个，满了先淘汰最老的。
/// 同一个 rid 只留一条（已经在里面的不再加），所以队列和集合一一对应，队列按到期先后排。
///
/// 内存（满 65536 个）：存的是 rid 的 64 位带密钥哈希（`keys`，进程启动时随机，同 `probe.rs` 的
/// `seen`），不是 16 字节的 rid；到期时刻存成离 `base` 多少个 0.1 秒（u32，够 13 年）。集合 hashbrown 131072 个桶
/// × 9 字节 ≈ 1.2 MB，队列一项 16 字节（8 + 4，按 8 对齐）× 65536 = 1 MB，合计约 2.2 MB；原来存 rid 和 `Instant`
/// （集合 17 字节一桶 2.2 MB、队列 32 字节一项 2 MB）约 4.2 MB。
/// - 到期按 0.1 秒向上取整：墓碑最多多留 0.1 秒；
/// - 撞哈希：一个新 rid 和满表 65536 个墓碑之一撞上的概率约 2¹⁶ / 2⁶⁴ ≈ 4·10⁻¹⁵，后果是这个 rid 被当成用过的拒掉；
///   对方不知道密钥，造不出撞的。两种情况客户端都是照常失败、换新 rid 重来，没影响。
pub(super) struct Tombs {
    ttl: Duration,
    cap: usize,
    pub(super) base: Instant,
    keys: RandomState,
    pub(super) set: HashSet<u64>,
    pub(super) q: VecDeque<(u64, u32)>,
}

/// 墓碑到期时刻的单位。
const TOMB_TICK_MS: u128 = 100;

/// 满 `cap` 个墓碑时集合和队列一共占多少字节（上界）：hashbrown 放得下 `cap` 个要 `cap·8/7` 个桶（2 的幂；
/// 不到 8 个时是 4 或 8 个），一桶 8 字节的值加 1 字节的控制位；队列按倍增长（最少 4 项），一项 16 字节
/// （`(u64, u32)` 按 8 对齐）。
pub const fn tomb_bytes(cap: usize) -> usize {
    let buckets = if cap < 4 {
        4
    } else if cap < 8 {
        8
    } else {
        (cap * 8 / 7).next_power_of_two()
    };
    let q = cap.next_power_of_two();
    let q = if q < 4 { 4 } else { q };
    buckets * 9 + q * 16
}

// 线上满表的上界（内存预算按 2.2 MB 算）：`MAX_TOMBS` 改大到超过 2.5 MiB 的话编译不过，先改预算再改这里
const _: () = assert!(tomb_bytes(MAX_TOMBS) <= 5 << 19, "墓碑满表超过 2.5 MiB：先重算内存预算");

impl Tombs {
    pub(super) fn new(ttl: Duration, cap: usize) -> Tombs {
        Tombs { ttl, cap: cap.max(1), base: Instant::now(), keys: RandomState::new(), set: HashSet::new(), q: VecDeque::new() }
    }

    fn key(&self, space: Space, rid: &Rid) -> u64 {
        self.keys.hash_one((space, rid))
    }

    /// `t` 离 `base` 多少个 0.1 秒：`up` 向上取整（到期时刻），否则向下（现在）。
    fn tick(&self, t: Instant, up: bool) -> u32 {
        let ms = t.saturating_duration_since(self.base).as_millis();
        let n = if up { ms.div_ceil(TOMB_TICK_MS) } else { ms / TOMB_TICK_MS };
        u32::try_from(n).unwrap_or(u32::MAX)
    }

    fn purge(&mut self, now: Instant) {
        let now = self.tick(now, false);
        while let Some(&(k, exp)) = self.q.front()
            && exp <= now
        {
            self.q.pop_front();
            self.set.remove(&k);
        }
    }

    pub(super) fn contains(&mut self, space: Space, rid: &Rid, now: Instant) -> bool {
        self.purge(now);
        self.set.contains(&self.key(space, rid))
    }

    pub(super) fn add(&mut self, space: Space, rid: Rid, now: Instant) {
        self.purge(now);
        let k = self.key(space, &rid);
        if self.set.contains(&k) {
            return;
        }
        while self.q.len() >= self.cap {
            if let Some((old, _)) = self.q.pop_front() {
                self.set.remove(&old);
            }
        }
        self.set.insert(k);
        let exp = self.tick(now + self.ttl, true);
        self.q.push_back((k, exp));
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.set.len()
    }
}

// —— 连接和配对的状态 ——

/// 一条 Relay 连接（这条连接的任务和配对的另一边都拿着）。
pub(super) struct Side {
    pub(super) id: u64,
    pub(super) space: Space,
    pub(super) key: Key,
    /// 入口：cf / direct
    pub(super) path: &'static str,
    pub(super) wire: Arc<Wire>,
    pub(super) start: Instant,
    /// 配对消息写完了（或者写失败了）：往这边转发之前要等它
    pub(super) sent: CancellationToken,
    /// 结束时定下的关闭码和原因（code 0 = 不发关闭帧，直接断）；谁定的都由这条连接自己的任务去关
    pub(super) fate: Mutex<Fate>,
    /// 成员认证过的：吊销、冻结时被踢
    pub(super) grant: Option<Grant>,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Fate {
    pub(super) code: u16,
    /// 关闭原因；没配对的连接这也是 relay_close 的 why
    pub(super) why: &'static str,
    /// 不发关闭帧，直接 RST（4412 时读得慢的那一边）
    pub(super) rst: bool,
}

impl Side {
    pub(super) fn set_fate(&self, code: u16, why: &'static str) {
        *self.fate.lock().expect("relay fate mutex poisoned") = Fate { code, why, rst: false };
    }
    /// 写不进去的那一边（4412）：写通道堵着，关闭帧排在没写完的转发后面也发不出去，所以直接 RST。
    /// 原来照样写关闭帧，再干等一个写超时才 RST，等的这段时间这条连接白占着名额。
    pub(super) fn set_rst(&self, code: u16, why: &'static str) {
        *self.fate.lock().expect("relay fate mutex poisoned") = Fate { code, why, rst: true };
    }
    pub(super) fn fate(&self) -> Fate {
        *self.fate.lock().expect("relay fate mutex poisoned")
    }
}

/// 一对。两边的任务都拿着；`end` 取消 = 这一对结束了（只在 State 的锁里取消，第一次结束才算）。
pub(super) struct Pair {
    pub(super) space: Space,
    pub(super) rid: Rid,
    pub(super) i: Arc<Side>,
    pub(super) r: Arc<Side>,
    pub(super) at: Instant,
    /// 最近一次数据活动（收到一条数据消息、或者转发写完）：距 `at` 的纳秒（两个方向共用，空闲按它算）
    pub(super) last: AtomicU64,
    /// 正在写的转发有几条（每个方向最多一条）。写着的时候不算空闲（`idle`）
    pub(super) inflight: AtomicU32,
    /// 一条转发写完了（叫醒在等空闲的）
    pub(super) done: Notify,
    /// [0] i→r，[1] r→i
    pub(super) bytes: [AtomicU64; 2],
    pub(super) msgs: [AtomicU64; 2],
    pub(super) end: CancellationToken,
}

impl Pair {
    pub(super) fn touch(&self) {
        self.last.fetch_max(self.at.elapsed().as_nanos() as u64, Ordering::Relaxed);
    }
    fn last_data(&self) -> Instant {
        self.at + Duration::from_nanos(self.last.load(Ordering::Relaxed))
    }

    /// 等到空闲到点：两个方向连着 `idle` 没有数据活动，而且没有正在写的转发。写超时按进度算以后，
    /// 一条消息给读得慢、但一直在读的对方能写很久（120 秒的 `idle` 下读速低于约 546 B/s 时会超过 `idle`）：原来这时
    /// 慢的那一边自己的任务照样按「最后一条数据消息」到点，两边 4411、正在转的那条被截断、也不计数。现在写着的时候
    /// 不算空闲，写完那一刻也算一次活动（`touch`），空闲从那时重新算。
    pub(super) async fn idle(&self, idle: Duration) {
        loop {
            // 先登记再看：看完之后才写完的那一次也叫得醒
            let done = self.done.notified();
            tokio::pin!(done);
            done.as_mut().enable();
            if self.inflight.load(Ordering::SeqCst) > 0 {
                done.await;
                continue;
            }
            let at = TInstant::from_std(self.last_data()) + idle;
            if TInstant::now() >= at {
                return;
            }
            tokio::select! {
                _ = sleep_until(at) => {}
                _ = &mut done => {}
            }
        }
    }
}

/// 一对是怎么结束的。
#[derive(Clone, Copy)]
pub(super) enum End {
    /// 一边走了（或者违规：配对后发文本 1003、超长 1009）：它按 `code` 关（0 = 直接断），另一边 4410
    Peer {
        leaver: u64,
        code: u16,
    },
    Idle,
    /// 往 `slow` 那一边写，连着写超时没有进展
    Slow {
        slow: u64,
    },
    Shutdown,
    /// `who` 那一边的成员被吊销了、或者名册冻结：它 4401（原因 revoked / frozen），另一边 4410
    Kicked {
        who: u64,
        why: &'static str,
    },
}

impl End {
    pub(super) fn word(self) -> &'static str {
        match self {
            End::Peer { .. } => "peer",
            End::Idle => "idle",
            End::Slow { .. } => "slow",
            End::Shutdown => "shutdown",
            End::Kicked { why, .. } => why,
        }
    }
}

/// 发给等待中的连接：配上了，或者被别人结束了（badj、停机，关闭码已经定在它的 Side 上）。
pub(super) enum Ev {
    Paired(Arc<Pair>),
    End,
}

/// 升级之前占的名额：没配对的名额（按来源；开了成员认证时成员按 FPR。配对时让出，只靠丢掉它来还）、全局对数
/// （只有 role=i，跟着这一对到结束）。
pub struct Hold {
    pub(super) _src: SourceGuard,
    pub(super) pair: Option<PairHold>,
}

/// 一对的名额：全局对数，开了成员认证时再加只有令牌的那一份或者这个成员的那一份。
pub struct PairHold {
    pub(super) _all: OwnedSemaphorePermit,
    pub(super) _share: Option<Share>,
}

/// `admit` 放行时拿到的：总连接数的名额（这条连接的任务结束才还），开了成员认证时它那一份的连接数，和 `Hold`。
pub struct Admission {
    pub(super) total: OwnedSemaphorePermit,
    pub(super) share: Option<Share>,
    pub(super) hold: Hold,
}

/// 在等的一条连接。从 State 里摘掉（丢掉）时名额跟着还。
pub(super) struct Waiter {
    pub(super) side: Arc<Side>,
    pub(super) hold: Hold,
    pub(super) tx: oneshot::Sender<Ev>,
}

impl Waiter {
    /// 别人替它结束（badj、停机）：定下关闭码、通知它的任务。
    pub(super) fn end(self, code: u16, why: &'static str) {
        self.side.set_fate(code, why);
        let _ = self.tx.send(Ev::End);
    }
}

pub(super) enum Slot {
    /// 发起方在等（这时不会有先到的响应方：发起方到的时候它们都已经配上或者被拒了）
    Init(Waiter),
    /// 发起方还没来，先到的响应方（按到达先后）
    Resp(Vec<Waiter>),
    /// 配上了；全局对数的名额放在这里，结束时随 Slot 一起还
    Paired { pair: Arc<Pair>, _permit: Option<PairHold> },
}

pub(super) struct State {
    pub(super) slots: HashMap<(Space, Rid), Slot>,
    pub(super) tombs: Tombs,
    /// 所有还在的连接（停机时等它们退出，到点硬断）
    pub(super) live: HashMap<u64, Arc<Wire>>,
    pub(super) next_id: u64,
    pub(super) closing: bool,
}

pub(super) enum Arrive {
    /// 到达时就被拒了（关闭码已经定好）
    Reject,
    Wait(oneshot::Receiver<Ev>),
    Paired(Arc<Pair>),
}

/// 读到的一件事。
pub(super) enum In {
    Bin(Bytes),
    /// 文本消息（包括不是合法 UTF-8 的）
    Text,
    Ping,
    Pong,
    /// 超过 65535 字节
    TooBig,
    /// 对方发了关闭帧（已经回了）
    Closed,
    /// 断了、读错了，或者我们自己在硬断
    Gone,
}

impl In {
    pub(super) async fn of(m: Option<Result<Message, axum::Error>>, wire: &Wire) -> In {
        match m {
            None => In::Gone,
            Some(Err(e)) if too_big(&e) => In::TooBig,
            Some(Err(e)) if bad_utf8(&e) => In::Text,
            Some(Err(_)) => In::Gone,
            Some(Ok(Message::Binary(b))) => In::Bin(b),
            Some(Ok(Message::Text(_))) => In::Text,
            Some(Ok(Message::Ping(_))) => In::Ping,
            Some(Ok(Message::Pong(_))) => In::Pong,
            Some(Ok(Message::Close(_))) => {
                wire.ack_close().await;
                In::Closed
            }
        }
    }
}

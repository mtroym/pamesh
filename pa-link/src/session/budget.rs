//! 「换路由的预算」：每个会话每一端各一份，单调钟。
//!
//! 纯状态机：调用方问「这一类现在能不能换」（[`Budget::allows`]）、换了以后记一次（[`Budget::charge`]），
//! 排队的动作有了结局以后告诉它（[`Budget::queue_outcome`]）。不知道路由，也不拿时钟。

use std::collections::VecDeque;
use std::time::Duration;
use tokio::time::Instant;

/// 发送路由为什么换（换路由表的一行）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Cause {
    /// 当前的死了、被关了（或者还没有发送路由）：不限。
    Dead,
    /// 当前的可疑，静默：最近 60 秒最多 3 次。
    Silent,
    /// 当前的可疑，排队：最近 60 秒最多 1 次，误报以后越来越少。
    Queue,
    /// 换到更好的（主控方；含直连优先换到直连的）：最近 60 秒最多 2 次。两次至少隔 5 秒由调用方管。
    Better,
    /// 跟着主控方（响应方）：最近 60 秒最多 4 次。
    Follow,
    /// 跟到对方新挂的路由（主控方；「探测 PING」第 2 条触发以后，对方的新数据从新路由上来、当前的没有进展）：
    /// 最近 60 秒最多 2 次。
    PeerMoved,
    /// 当前的可疑，静默，静默的预算用完了，换到最近 `max(3s, 3×rtt)` 里回过 PONG 的路由：最近 60 秒
    /// 最多 1 次。
    SilentFresh,
}

/// 滑动窗口（最近 60 秒）。
pub const WINDOW: Duration = Duration::from_secs(60);
/// 排队误报的退避：`min(10 分钟, 60 秒 × 2^k)`；连续 10 分钟没有排队的可疑就把 `k` 清零。
const QUEUE_BACKOFF_BASE: Duration = Duration::from_secs(60);
const QUEUE_BACKOFF_MAX: Duration = Duration::from_secs(600);
const QUEUE_QUIET_RESET: Duration = Duration::from_secs(600);

fn limit(c: Cause) -> usize {
    match c {
        Cause::Dead => usize::MAX,
        Cause::Silent => 3,
        Cause::Queue => 1,
        Cause::Better => 2,
        Cause::Follow => 4,
        Cause::PeerMoved => 2,
        Cause::SilentFresh => 1,
    }
}

fn slot(c: Cause) -> Option<usize> {
    match c {
        Cause::Dead => None,
        Cause::Silent => Some(0),
        Cause::Queue => Some(1),
        Cause::Better => Some(2),
        Cause::Follow => Some(3),
        Cause::PeerMoved => Some(4),
        Cause::SilentFresh => Some(5),
    }
}

#[derive(Debug, Default)]
pub struct Budget {
    /// 每一类最近 60 秒里换过的时刻。
    win: [VecDeque<Instant>; 6],
    /// 排队误报的次数（真的清零）。
    k: u32,
    last_queue_action: Option<Instant>,
    /// 最近一次有路由被判成排队的可疑。
    last_queue_suspect: Option<Instant>,
}

impl Budget {
    fn prune(&mut self, now: Instant) {
        for q in &mut self.win {
            while q.front().is_some_and(|t| now.saturating_duration_since(*t) >= WINDOW) {
                q.pop_front();
            }
        }
        if self.last_queue_suspect.is_some_and(|t| now.saturating_duration_since(t) >= QUEUE_QUIET_RESET) {
            self.k = 0;
        }
    }

    /// 排队的动作之间至少隔多久：`min(10 分钟, 60 秒 × 2^k)`。
    pub fn queue_gap(&self) -> Duration {
        QUEUE_BACKOFF_BASE.saturating_mul(1u32.checked_shl(self.k).unwrap_or(u32::MAX)).min(QUEUE_BACKOFF_MAX)
    }

    /// 这一类现在还能换一次吗。
    pub fn allows(&mut self, c: Cause, now: Instant) -> bool {
        self.prune(now);
        let Some(i) = slot(c) else { return true };
        if self.win[i].len() >= limit(c) {
            return false;
        }
        if c == Cause::Queue
            && let Some(t) = self.last_queue_action
            && now.saturating_duration_since(t) < self.queue_gap()
        {
            return false;
        }
        true
    }

    /// 换了一次（或者因为可疑开始建了一条 Relay）。
    pub fn charge(&mut self, c: Cause, now: Instant) {
        self.prune(now);
        if let Some(i) = slot(c) {
            self.win[i].push_back(now);
        }
        if c == Cause::Queue {
            self.last_queue_action = Some(now);
        }
    }

    /// 有一条路由被判成排队的可疑（连续 10 分钟没有就把 `k` 清零）。
    pub fn note_queue_suspect(&mut self, now: Instant) {
        self.prune(now);
        self.last_queue_suspect = Some(now);
    }

    /// 一次排队动作的结局：真的 → `k` 清零；误报 → `k` 加 1。
    pub fn queue_outcome(&mut self, real: bool) {
        if real {
            self.k = 0;
        } else {
            self.k = self.k.saturating_add(1);
        }
    }

    /// 有哪一类的预算会在之后回来：最早的那个时刻（调用方到点重选）。
    pub fn next_return(&self, now: Instant) -> Option<Instant> {
        let mut next: Option<Instant> = None;
        let mut take = |t: Instant| {
            if t > now {
                next = Some(next.map_or(t, |n| n.min(t)));
            }
        };
        for q in &self.win {
            if let Some(&t) = q.front() {
                take(t + WINDOW);
            }
        }
        if let Some(t) = self.last_queue_action {
            take(t + self.queue_gap());
        }
        next
    }

    #[cfg(test)]
    pub fn k(&self) -> u32 {
        self.k
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn per_class_limits_in_sliding_60s() {
        let t0 = Instant::now();
        for (c, n) in [(Cause::Silent, 3), (Cause::Better, 2), (Cause::Follow, 4)] {
            let mut b = Budget::default();
            for i in 0..n {
                assert!(b.allows(c, t0 + s(i)), "{c:?} 第 {} 次", i + 1);
                b.charge(c, t0 + s(i));
            }
            assert!(!b.allows(c, t0 + s(30)), "{c:?} 第 {} 次在 60 秒里不行", n + 1);
            assert_eq!(b.next_return(t0 + s(30)), Some(t0 + s(60)));
            assert!(!b.allows(c, t0 + s(59)));
            assert!(b.allows(c, t0 + s(60)), "{c:?} 最早那次滑出 60 秒就回来");
        }
        // 各类互不相扰；死了的不限
        let mut b = Budget::default();
        for _ in 0..3 {
            b.charge(Cause::Silent, t0);
        }
        assert!(b.allows(Cause::Queue, t0) && b.allows(Cause::Better, t0) && b.allows(Cause::Follow, t0));
        for _ in 0..100 {
            assert!(b.allows(Cause::Dead, t0));
            b.charge(Cause::Dead, t0);
        }
    }

    #[test]
    fn queue_backoff_grows_and_resets() {
        let t0 = Instant::now();
        let mut b = Budget::default();
        b.note_queue_suspect(t0);
        assert!(b.allows(Cause::Queue, t0));
        b.charge(Cause::Queue, t0);
        assert!(!b.allows(Cause::Queue, t0 + s(59)), "60 秒 1 次");
        b.queue_outcome(false);
        assert_eq!(b.k(), 1);
        // 误报一次：下一次离上一次至少 2 分钟
        b.note_queue_suspect(t0 + s(90));
        assert!(!b.allows(Cause::Queue, t0 + s(90)));
        assert!(!b.allows(Cause::Queue, t0 + s(119)));
        assert!(b.allows(Cause::Queue, t0 + s(120)));
        b.charge(Cause::Queue, t0 + s(120));
        b.queue_outcome(false);
        // 再误报：隔 4 分钟
        assert!(!b.allows(Cause::Queue, t0 + s(120 + 239)));
        assert!(b.allows(Cause::Queue, t0 + s(120 + 240)));
        // 第 0、2、6、14 分钟各一次，之后每 10 分钟
        let mut b = Budget::default();
        let mut at = Vec::new();
        let mut t = 0;
        while t <= 3600 {
            let now = t0 + s(t);
            b.note_queue_suspect(now);
            if b.allows(Cause::Queue, now) {
                b.charge(Cause::Queue, now);
                b.queue_outcome(false);
                at.push(t / 60);
            }
            t += 10;
        }
        assert_eq!(&at[..5], &[0, 2, 6, 14, 24]);
        assert!(at.windows(2).skip(4).all(|w| w[1] - w[0] == 10), "{at:?}");
        // 真的：k 清零
        b.queue_outcome(true);
        assert_eq!(b.k(), 0);
        // 连续 10 分钟没有排队的可疑：k 清零
        let mut b = Budget::default();
        b.queue_outcome(false);
        b.queue_outcome(false);
        b.note_queue_suspect(t0);
        b.note_queue_suspect(t0 + s(599));
        assert_eq!(b.k(), 2, "还没满 10 分钟");
        b.note_queue_suspect(t0 + s(599 + 600));
        assert_eq!(b.k(), 0, "10 分钟没有排队的可疑");
        assert_eq!(b.queue_gap(), s(60));
        // k 很大也封顶 10 分钟、不溢出
        let mut b = Budget::default();
        for _ in 0..80 {
            b.queue_outcome(false);
        }
        assert_eq!(b.queue_gap(), s(600));
    }
}

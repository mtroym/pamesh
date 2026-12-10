//! 「信令的接收方」的第 4–7 步和名册落后时的排队。
//! 每个本地身份一份，放在 `Node::st` 里：第 4–7 步在同一把锁里做完（同一条信令经两条信箱连接几乎同时到，也只连一次
//! `role=r`、只计一次额度）。
//!
//! 去重表、额度、排队、等配对的计数都**以 `from` 的 FPR 为键**（第 1 步查名册时得到），不以 cid 为键。
//! 第 1–3 步（身份、`mac`、`ts`）要名册和 `K_AB`，在 `hs::on_signal` 里做。

use std::collections::{HashMap, VecDeque};
use std::time::Duration;
use tokio::time::Instant;

use crate::consts::{Limits, Timing};
use crate::traits::SigIn;
use crate::types::Fpr;

/// 计时和上限（从 [`Timing`] / [`Limits`] 取）。
#[derive(Clone, Debug)]
pub(crate) struct SigCfg {
    pub dedup_ttl: Duration,
    pub dedup_max: usize,
    pub per_from: usize,
    pub rate_window: Duration,
    pub queue_max: usize,
    pub queue_ttl: Duration,
    pub waiting_max: usize,
}

impl SigCfg {
    pub fn new(t: &Timing, l: &Limits) -> SigCfg {
        SigCfg {
            dedup_ttl: t.sig_dedup_ttl,
            dedup_max: l.sig_dedup_table,
            per_from: l.sig_per_from,
            rate_window: t.rate_window,
            queue_max: l.sig_queue,
            queue_ttl: t.sig_queue_ttl,
            waiting_max: l.sig_waiting_per_from,
        }
    }
}

/// 排着队的一条信令（名册落后时，第 5 步）。
#[derive(Debug, Clone)]
pub(crate) struct Queued {
    /// 入队时第 1 步查出来的 FPR（出队时重查、不一样就丢）。
    pub fpr: Fpr,
    pub rid: [u8; 16],
    pub ts: u64,
    pub m: SigIn,
    /// 收到的时刻（留 20 秒、满了淘汰最老的都按它）。
    pub at: Instant,
}

/// 第 4–7 步的结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Admit {
    /// 第 4 步：`(from, rid)` 在去重表里。
    Dup,
    /// 第 5 步：名册没追平，进了队列。
    Queued,
    /// 第 5 步：名册没追平，但队列里这个 `from` 已经有 `ts` 不比它小的、或者同一个 `rid` 的：丢掉。
    QueueDrop,
    /// 第 6 步：这个 `from` 一分钟的额度满了（不进去重表）。
    Quota,
    /// 第 7 步：插了去重表、计了额度，去连 `role=r`（占了一个等配对的名额，连完要 [`SigRx::waiting_done`]）。
    Connect,
    /// 第 7 步：插了去重表、计了额度，但这个 `from` 已经有 2 条在等配对的 `role=r`：不连，丢掉。
    WaitingFull,
}

#[derive(Debug)]
pub(crate) struct SigRx {
    cfg: SigCfg,
    seen: HashMap<(Fpr, [u8; 16]), Instant>,
    order: VecDeque<((Fpr, [u8; 16]), Instant)>,
    quota: HashMap<Fpr, VecDeque<Instant>>,
    queue: VecDeque<Queued>,
    waiting: HashMap<Fpr, usize>,
}

impl SigRx {
    pub fn new(cfg: SigCfg) -> SigRx {
        SigRx { cfg, seen: HashMap::new(), order: VecDeque::new(), quota: HashMap::new(), queue: VecDeque::new(), waiting: HashMap::new() }
    }

    fn expire(&mut self, now: Instant) {
        while let Some((k, at)) = self.order.front().copied() {
            if now.saturating_duration_since(at) < self.cfg.dedup_ttl {
                break;
            }
            self.order.pop_front();
            if self.seen.get(&k) == Some(&at) {
                self.seen.remove(&k);
            }
        }
        let ttl = self.cfg.queue_ttl;
        self.queue.retain(|q| now.saturating_duration_since(q.at) < ttl);
    }

    /// 第 4–7 步（调用方拿着 `Node::st`，所以是原子的）。`caught_up`：本端名册追平了。`m`：名册没追平时要排队的原样信令。
    pub fn admit(&mut self, now: Instant, fpr: Fpr, rid: [u8; 16], ts: u64, caught_up: bool, m: &SigIn) -> Admit {
        self.expire(now);
        // 第 4 步
        if self.seen.contains_key(&(fpr, rid)) {
            return Admit::Dup;
        }
        // 第 5 步：排队，不进去重表、不计额度
        if !caught_up {
            return self.enqueue(Queued { fpr, rid, ts, m: m.clone(), at: now });
        }
        // 第 6 步：满了不进去重表（不然额度满时到的诚实信令，之后重发也进不来）
        let q = self.quota.entry(fpr).or_default();
        while q.front().is_some_and(|t| now.saturating_duration_since(*t) >= self.cfg.rate_window) {
            q.pop_front();
        }
        if q.len() >= self.cfg.per_from {
            return Admit::Quota;
        }
        // 第 7 步
        q.push_back(now);
        while self.seen.len() >= self.cfg.dedup_max.max(1) {
            let Some((k, at)) = self.order.pop_front() else { break };
            if self.seen.get(&k) == Some(&at) {
                self.seen.remove(&k);
            }
        }
        self.seen.insert((fpr, rid), now);
        self.order.push_back(((fpr, rid), now));
        let w = self.waiting.entry(fpr).or_default();
        if *w >= self.cfg.waiting_max {
            return Admit::WaitingFull;
        }
        *w += 1;
        Admit::Connect
    }

    /// 排队（第 5 步）：每个 `from`（FPR）只留 `ts` 最新的一条，新来的 `ts` 更大才顶掉旧的；`(from, rid)` 和队列里的一样的
    /// 丢掉；满了（16 个不同的 `from`）淘汰最老的（按收到的先后）。
    fn enqueue(&mut self, q: Queued) -> Admit {
        if let Some(i) = self.queue.iter().position(|x| x.fpr == q.fpr) {
            if self.queue[i].rid == q.rid || q.ts <= self.queue[i].ts {
                return Admit::QueueDrop;
            }
            self.queue.remove(i);
        } else if self.queue.len() >= self.cfg.queue_max {
            self.queue.pop_front();
        }
        self.queue.push_back(q);
        Admit::Queued
    }

    /// 名册追平：按收到的先后取出排着的（过了 20 秒的丢掉），调用方每条从第 1 步重新查，再走 [`admit`](Self::admit)。
    pub fn take_queue(&mut self, now: Instant) -> Vec<Queued> {
        self.expire(now);
        std::mem::take(&mut self.queue).into()
    }

    /// 名册冻结：清空队列。
    pub fn clear_queue(&mut self) {
        self.queue.clear();
    }

    /// 一条 `role=r` 等配对结束了（配上了、或者失败了）：放回名额。
    pub fn waiting_done(&mut self, fpr: &Fpr) {
        if let Some(w) = self.waiting.get_mut(fpr) {
            *w = w.saturating_sub(1);
            if *w == 0 {
                self.waiting.remove(fpr);
            }
        }
    }

    /// 这个 FPR 现在占着几个等配对的名额（测试用）。
    #[cfg(test)]
    pub fn waiting_of(&self, fpr: &Fpr) -> usize {
        self.waiting.get(fpr).copied().unwrap_or(0)
    }

    #[cfg(test)]
    pub fn sizes(&self) -> (usize, usize) {
        (self.seen.len(), self.queue.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    fn s(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    fn rx() -> SigRx {
        SigRx::new(SigCfg::new(&Timing::default(), &Limits::default()))
    }

    fn m(from: &str) -> SigIn {
        SigIn { hub: String::new(), from: from.into(), to: "b".into(), ts: 0, body: Bytes::new() }
    }

    fn f(n: u8) -> Fpr {
        Fpr([n; 32])
    }

    /// 去重以 FPR 为键：同一个 cid 换了人（X 吊销、X' 拿到同一个 cid），X' 不继承 X 的去重条目和额度。
    #[test]
    fn keys_are_fpr() {
        let mut r = rx();
        let t0 = Instant::now();
        let rid = [7; 16];
        assert_eq!(r.admit(t0, f(1), rid, 0, true, &m("x")), Admit::Connect);
        assert_eq!(r.admit(t0, f(1), rid, 0, true, &m("x")), Admit::Dup);
        assert_eq!(r.admit(t0, f(2), rid, 0, true, &m("x")), Admit::Connect, "同一个 cid 的新成员：不同的 FPR");
        // 额度也按 FPR：f(1) 用满 20 次，f(2) 照样进
        for i in 1..20u8 {
            r.waiting_done(&f(1));
            assert_eq!(r.admit(t0, f(1), [100 + i; 16], 0, true, &m("x")), Admit::Connect);
        }
        assert_eq!(r.admit(t0, f(1), [99; 16], 0, true, &m("x")), Admit::Quota);
        // 满了不进去重表：额度回来以后同一条照样进
        r.waiting_done(&f(1));
        assert_eq!(r.admit(t0 + s(60), f(1), [99; 16], 0, true, &m("x")), Admit::Connect);
        r.waiting_done(&f(2));
        assert_eq!(r.admit(t0, f(2), [50; 16], 0, true, &m("x")), Admit::Connect);
    }

    /// 每个（本地身份，`from`）最多 2 条在等配对：到了上限照样进去重表、计额度，但不连。
    #[test]
    fn waiting_limit_still_counts() {
        let mut r = rx();
        let t0 = Instant::now();
        assert_eq!(r.admit(t0, f(1), [1; 16], 0, true, &m("x")), Admit::Connect);
        assert_eq!(r.admit(t0, f(1), [2; 16], 0, true, &m("x")), Admit::Connect);
        assert_eq!(r.admit(t0, f(1), [3; 16], 0, true, &m("x")), Admit::WaitingFull);
        assert_eq!(r.admit(t0, f(1), [3; 16], 0, true, &m("x")), Admit::Dup, "进了去重表");
        for i in 4..21u8 {
            assert_eq!(r.admit(t0, f(1), [i; 16], 0, true, &m("x")), Admit::WaitingFull);
        }
        assert_eq!(r.admit(t0, f(1), [21; 16], 0, true, &m("x")), Admit::Quota, "计了额度");
        r.waiting_done(&f(1));
        assert_eq!(r.admit(t0 + s(60), f(1), [22; 16], 0, true, &m("x")), Admit::Connect, "放回一个名额");
    }

    /// 排队：每个 `from` 只留 `ts` 最新的；同一个 `rid` 的、`ts` 不比它大的丢掉；满了淘汰最老的；留 20 秒。
    #[test]
    fn queue_rules() {
        let mut r = rx();
        let t0 = Instant::now();
        assert_eq!(r.admit(t0, f(1), [1; 16], 100, false, &m("x")), Admit::Queued);
        assert_eq!(r.admit(t0, f(1), [2; 16], 90, false, &m("x")), Admit::QueueDrop, "重放的旧信令顶不掉当前那条");
        assert_eq!(r.admit(t0, f(1), [2; 16], 100, false, &m("x")), Admit::QueueDrop, "ts 一样也顶不掉");
        assert_eq!(r.admit(t0, f(1), [1; 16], 200, false, &m("x")), Admit::QueueDrop, "同一个 rid");
        assert_eq!(r.admit(t0, f(1), [3; 16], 200, false, &m("x")), Admit::Queued);
        for i in 2..=16u8 {
            assert_eq!(r.admit(t0 + s(1), f(i), [i; 16], 1, false, &m("y")), Admit::Queued);
        }
        assert_eq!(r.sizes().1, 16);
        // 第 17 个不同的 from：淘汰最老的（f(1)）
        assert_eq!(r.admit(t0 + s(2), f(17), [17; 16], 1, false, &m("z")), Admit::Queued);
        let q = r.take_queue(t0 + s(2));
        assert_eq!(q.len(), 16);
        assert!(q.iter().all(|x| x.fpr != f(1)));
        assert_eq!(q[0].fpr, f(2), "按收到的先后");
        assert_eq!(r.sizes(), (0, 0), "排队不进去重表");
        // 20 秒过期
        r.admit(t0, f(1), [1; 16], 1, false, &m("x"));
        assert!(r.take_queue(t0 + s(20)).is_empty());
        // 冻结清空
        r.admit(t0, f(1), [1; 16], 1, false, &m("x"));
        r.clear_queue();
        assert!(r.take_queue(t0).is_empty());
    }

    /// 恶意成员灌信令：连 `role=r` 的次数受每分钟 20 次的额度管；去重表最多 4096 条（满了淘汰最老的），每条 5 分钟。
    #[test]
    fn flood_is_bounded() {
        let rid_of = |i: u32| {
            let mut rid = [0u8; 16];
            rid[..4].copy_from_slice(&i.to_be_bytes());
            rid
        };
        // 5 个成员各每 50 毫秒一条，灌 100 秒：每个最多 20 + 20 次
        let mut r = rx();
        let t0 = Instant::now();
        let mut connects = 0;
        for i in 0..10_000u32 {
            let from = f((i % 5) as u8);
            let t = t0 + Duration::from_millis(10 * i as u64);
            if r.admit(t, from, rid_of(i), 0, true, &m("x")) == Admit::Connect {
                connects += 1;
                r.waiting_done(&from);
            }
        }
        assert_eq!(connects, 5 * 40);
        // 250 个成员：去重表不超过 4096 条
        let mut r = rx();
        let mut t = t0;
        for i in 0..10_000u32 {
            let from = f((i % 250) as u8);
            if r.admit(t, from, rid_of(i), 0, true, &m("x")) == Admit::Connect {
                r.waiting_done(&from);
            }
            assert!(r.sizes().0 <= 4096);
            t += Duration::from_millis(10);
        }
        assert_eq!(r.sizes().0, 4096);
        assert_eq!(r.admit(t + s(300), f(0), [0; 16], 0, true, &m("x")), Admit::Connect, "过期的条目不再挡");
    }
}

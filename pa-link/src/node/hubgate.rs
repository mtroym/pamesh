//! 「重试节奏」里每个本地身份一份的那部分：Hub 什么时候算可用、什么时候算「Hub 回来」（[`HubGate`]），`who` 什么时候问、
//! 问回来以后哪些对端的下一次重试提前（[`WhoPacer`]）。
//!
//! 纯状态机，时刻和 `caps()` / `epoch()` 都由调用方给（`node::hub_loop` 每 500 毫秒看一次，建 Relay 之前也看一次）。

use std::collections::HashMap;
use std::time::Duration;
use tokio::time::Instant;

use crate::consts::Timing;
use crate::traits::{Epoch, Online};
use crate::types::Fpr;

/// [`HubGate::poll`] 看到的事。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HubEvent {
    Nothing,
    /// Hub 回来了：重置这个本地身份所有要经 Hub 的退避（新建、恢复、可疑触发）、立即重试。`jitter`：信箱自己重连引起的，
    /// 重置以后的第一次重试在 0–5 秒里随机挑；`refresh()` 换上了新连接的不加（这时正等着恢复）。
    Back {
        jitter: bool,
    },
}

/// Hub 可用不可用、回没回来。
#[derive(Debug)]
pub(crate) struct HubGate {
    refresh_wait: Duration,
    back_gap: Duration,
    /// 上一次看到的（caps 齐不齐，`epoch.conn`）。
    seen: Option<(bool, u64)>,
    /// 调了 `refresh()`、还没有结论：（调的时刻，那时的 `checked`，那时的 `conn`）。
    refresh: Option<(Instant, u64, u64)>,
    /// 上一次因为「Hub 回来」重置退避的时刻（每 30 秒最多一次，信箱自己重连的、`refresh()` 换上新连接的合起来算）。
    last_back: Option<Instant>,
}

impl HubGate {
    pub fn new(t: &Timing) -> HubGate {
        HubGate { refresh_wait: t.refresh_wait, back_gap: t.hub_back_gap, seen: None, refresh: None, last_back: None }
    }

    /// 调了 `refresh()`（睡醒、网络变化、`sig_ack` 停滞）。`ep` 是调之前的 `epoch()`。上一次还没有结论的合并成一次。
    pub fn refresh_called(&mut self, now: Instant, ep: Epoch) {
        if self.refresh.is_none() {
            self.refresh = Some((now, ep.checked, ep.conn));
        }
    }

    /// 能不能发信令、建 Relay、问 `who`：`caps` 里有 `sig` 和 `relay`，而且不在 `refresh()` 等结论的那最多 10 秒里。
    pub fn available(&self, now: Instant, caps_ok: bool, ep: Epoch) -> bool {
        caps_ok && !self.refresh.is_some_and(|(t, chk, _)| ep.checked == chk && now < t + self.refresh_wait)
    }

    /// 看一眼现在的 `caps` 和 `epoch()`，判有没有「Hub 回来」。
    ///
    /// - `refresh()` 有了结论（`checked` 变了）：`conn` 没变 = 旧连接还通，只结束「按 Hub 不可用处理」、不重置；变了 = 换上了
    ///   新连接，算 Hub 回来（不加抖动）。10 秒还没结论：不再等它，回到平时的判断，不重置。
    /// - 没在等 `refresh()`：`conn` 变了（信箱自己重连），或者 `caps` 从不齐变成齐了，算 Hub 回来（加抖动）。
    /// - 30 秒里第二次「Hub 回来」：只结束「Hub 不可用」，不重置（返回 `Nothing`）。
    pub fn poll(&mut self, now: Instant, caps_ok: bool, ep: Epoch) -> HubEvent {
        let prev = self.seen.replace((caps_ok, ep.conn));
        let mut back = None;
        if let Some((t, chk, conn0)) = self.refresh {
            if ep.checked != chk {
                self.refresh = None;
                if ep.conn != conn0 {
                    back = Some(false);
                }
            } else if now >= t + self.refresh_wait {
                self.refresh = None;
            } else {
                return HubEvent::Nothing;
            }
        } else if let Some((caps0, conn0)) = prev
            && (ep.conn != conn0 || !caps0)
        {
            back = Some(true);
        }
        match back {
            Some(jitter) if caps_ok => {
                if self.last_back.is_some_and(|t| now < t + self.back_gap) {
                    return HubEvent::Nothing;
                }
                self.last_back = Some(now);
                HubEvent::Back { jitter }
            }
            _ => HubEvent::Nothing,
        }
    }
}

/// `who` 的节奏。
#[derive(Debug)]
pub(crate) struct WhoPacer {
    interval: Duration,
    advance_gap: Duration,
    last_ask: Option<Instant>,
    /// 上一次 `who` 里的在线表：cid → `since`。还没问过的当作都不在。
    seen: HashMap<String, u64>,
    /// 每个对端上一次因为 `who` 提前的时刻（每 30 秒最多一次）。
    last_advance: HashMap<Fpr, Instant>,
}

impl WhoPacer {
    pub fn new(t: &Timing) -> WhoPacer {
        WhoPacer {
            interval: t.who_interval,
            advance_gap: t.who_advance_gap,
            last_ask: None,
            seen: HashMap::new(),
            last_advance: HashMap::new(),
        }
    }

    /// 该不该问：只在有会话在恢复窗口里、或者有对端在新建的退避里时（`needed`）问，最多每 10 秒一次。问了就记下时刻。
    pub fn ask(&mut self, now: Instant, needed: bool) -> bool {
        if !needed || self.last_ask.is_some_and(|t| now < t + self.interval) {
            return false;
        }
        self.last_ask = Some(now);
        true
    }

    /// `who` 回来了：从「不在」变成「在」、或者 `since` 变了的 cid，按 `fpr_of`（名册里查，查不到的跳过）换成对端 FPR，
    /// 每个对端 30 秒最多一次，返回要提前的对端。
    pub fn on_reply(&mut self, now: Instant, online: &Online, fpr_of: impl Fn(&str) -> Option<Fpr>) -> Vec<Fpr> {
        let mut out = Vec::new();
        let next: HashMap<String, u64> = online.0.iter().map(|(c, _, since)| (c.clone(), *since)).collect();
        for (cid, since) in &next {
            if self.seen.get(cid) == Some(since) {
                continue;
            }
            let Some(f) = fpr_of(cid) else { continue };
            if self.last_advance.get(&f).is_some_and(|t| now < *t + self.advance_gap) || out.contains(&f) {
                continue;
            }
            self.last_advance.insert(f, now);
            out.push(f);
        }
        self.seen = next;
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    fn ep(conn: u64, checked: u64) -> Epoch {
        Epoch { conn, checked }
    }

    /// `refresh()` 以后到有结论之前按 Hub 不可用，最多 10 秒；旧连接还通：不重置；换上新连接：重置、不加抖动。
    #[test]
    fn refresh_conclusions() {
        let t = Timing::default();
        let mut g = HubGate::new(&t);
        let t0 = Instant::now();
        assert_eq!(g.poll(t0, true, ep(1, 0)), HubEvent::Nothing, "第一次看到不算回来");
        assert!(g.available(t0, true, ep(1, 0)));
        g.refresh_called(t0, ep(1, 0));
        assert!(!g.available(t0 + s(1), true, ep(1, 0)), "等结论：按不可用");
        assert_eq!(g.poll(t0 + s(1), true, ep(1, 0)), HubEvent::Nothing);
        // 旧连接还通
        assert!(g.available(t0 + s(2), true, ep(1, 1)));
        assert_eq!(g.poll(t0 + s(2), true, ep(1, 1)), HubEvent::Nothing, "conn 没变：不重置");
        // 再 refresh，这次换上了新连接
        g.refresh_called(t0 + s(3), ep(1, 1));
        g.refresh_called(t0 + s(4), ep(1, 1));
        assert_eq!(g.poll(t0 + s(5), true, ep(2, 2)), HubEvent::Back { jitter: false });
        // 10 秒没结论：回到平时的判断，不重置
        g.refresh_called(t0 + s(40), ep(2, 2));
        assert!(!g.available(t0 + s(49), true, ep(2, 2)));
        assert!(g.available(t0 + s(50), true, ep(2, 2)));
        assert_eq!(g.poll(t0 + s(50), true, ep(2, 2)), HubEvent::Nothing);
        assert!(g.available(t0 + s(51), true, ep(2, 2)));
        // caps 不齐时一律不可用
        assert!(!g.available(t0 + s(51), false, ep(2, 2)));
    }

    /// 信箱自己重连、caps 回来：算 Hub 回来（加抖动）；30 秒里第二次不重置（`refresh()` 换上新连接的也算在这 30 秒里）。
    #[test]
    fn back_at_most_every_30s() {
        let t = Timing::default();
        let mut g = HubGate::new(&t);
        let t0 = Instant::now();
        g.poll(t0, true, ep(1, 0));
        assert_eq!(g.poll(t0 + s(1), true, ep(2, 0)), HubEvent::Back { jitter: true });
        assert_eq!(g.poll(t0 + s(2), true, ep(3, 0)), HubEvent::Nothing, "30 秒里第二次");
        g.refresh_called(t0 + s(3), ep(3, 0));
        assert_eq!(g.poll(t0 + s(4), true, ep(4, 1)), HubEvent::Nothing, "refresh 换上新连接也算在这 30 秒里");
        assert_eq!(g.poll(t0 + s(31), true, ep(5, 1)), HubEvent::Back { jitter: true });
        // 回滚到不带 caps 的 Hub、又回来
        assert_eq!(g.poll(t0 + s(40), false, ep(6, 1)), HubEvent::Nothing);
        assert_eq!(g.poll(t0 + s(41), false, ep(6, 1)), HubEvent::Nothing);
        assert_eq!(g.poll(t0 + s(70), true, ep(7, 1)), HubEvent::Back { jitter: true });
    }

    /// `who`：只在需要时问、最多每 10 秒；从「不在」变成「在」、`since` 变了的提前，每个对端 30 秒最多一次。
    #[test]
    fn who_pacing_and_advance() {
        let t = Timing::default();
        let mut w = WhoPacer::new(&t);
        let t0 = Instant::now();
        assert!(!w.ask(t0, false), "没有恢复中的会话、没有新建退避：不问");
        assert!(w.ask(t0, true));
        assert!(!w.ask(t0 + s(9), true));
        assert!(w.ask(t0 + s(10), true));
        let f = |c: &str| (c != "stranger").then(|| Fpr([c.as_bytes()[0]; 32]));
        let on = |v: &[(&str, u64)]| Online(v.iter().map(|(c, s)| (c.to_string(), String::new(), *s)).collect());
        let fb = Fpr([b'b'; 32]);
        let fc = Fpr([b'c'; 32]);
        // 第一次：都算从不在变成在
        assert_eq!(w.on_reply(t0, &on(&[("b", 1), ("stranger", 1)]), f), vec![fb]);
        assert!(w.on_reply(t0 + s(10), &on(&[("b", 1)]), f).is_empty(), "没变");
        assert!(w.on_reply(t0 + s(20), &on(&[("b", 2)]), f).is_empty(), "since 变了，但 30 秒里第二次");
        let mut got = w.on_reply(t0 + s(30), &on(&[("b", 3), ("c", 1)]), f);
        got.sort_by_key(|x| x.0);
        assert_eq!(got, vec![fb, fc]);
        assert!(w.on_reply(t0 + s(40), &on(&[("c", 1)]), f).is_empty(), "b 不在了");
        assert_eq!(w.on_reply(t0 + s(70), &on(&[("b", 3), ("c", 1)]), f), vec![fb], "b 从不在变成在");
    }
}

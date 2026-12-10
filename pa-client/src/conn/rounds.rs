//! 在线时每轮探测的结果怎么用（纯逻辑，不碰网络、不看钟；`serve` 按它的回答设定时器、起探测、判切换）：
//!
//! - **建连中不判**：上一次切换的新会话还在建，这一轮的结果只报事件、不拿来判。判了会再起一条建连、把前一条的句柄顶掉，
//!   前一条建好的会话就没人管了。
//! - **Hub 重启以后的补探**（`ConnConfig::restart_followups`）：补探那一轮 `switch_confirm` 当 1。
//!   - 补探到点时已经有一轮在探：那一轮的结果当补探用；正在建连：等建连结束，切过去了就不用补了，没切成就马上补这一轮
//!     （原来这一轮会被吞掉，剩下的补探也跟着没了）；
//!   - 补探决定切、但没切成（建连失败）：接着按剩下的间隔补探（原来决定切的那一刻就把剩下的清掉了）；
//!   - 切成了，或者补探的一轮里所有路径都通了：剩下的补探不做了。

use std::collections::VecDeque;
use std::time::Duration;

#[derive(Debug, Default)]
pub(crate) struct Rounds {
    /// 还没用的补探间隔（每次从上一次补探判完算起）
    left: VecDeque<Duration>,
    /// 补探定时器在走
    armed: bool,
    /// 补探到点了，这一轮还没判
    due: bool,
    /// 正在建的新会话是补探那一轮决定切过去的
    dial_followup: bool,
}

impl Rounds {
    pub fn new(followups: impl IntoIterator<Item = Duration>) -> Rounds {
        Rounds { left: followups.into_iter().collect(), ..Default::default() }
    }

    /// 取下一个补探间隔、把定时器设上；没有了返回 `None`。
    pub fn arm(&mut self) -> Option<Duration> {
        let d = self.left.pop_front()?;
        self.armed = true;
        Some(d)
    }

    pub fn armed(&self) -> bool {
        self.armed
    }

    /// 补探定时器到点。返回要不要马上起一轮探测：已经在探（那一轮当补探）或者正在建连（等它结束）就不起。
    pub fn fired(&mut self, probing: bool, dialing: bool) -> bool {
        self.armed = false;
        self.due = true;
        !probing && !dialing
    }

    /// 一轮探测的结果到了。正在建连时返回 `None`：这一轮不判（欠着的补探留到建连结束）。否则返回这一轮算不算补探，算的话
    /// 就此用掉。
    pub fn judge(&mut self, dialing: bool) -> Option<bool> {
        if dialing {
            return None;
        }
        Some(std::mem::take(&mut self.due))
    }

    /// 判完决定切：开始建连。
    pub fn dial(&mut self, followup: bool) {
        self.dial_followup = followup;
    }

    /// 判完不切。补探的一轮：所有路径都通了（重启的影响已经看清了）就不再补，否则接着补。返回下一次补探的间隔。
    pub fn stay(&mut self, followup: bool, all_ok: bool) -> Option<Duration> {
        if !followup {
            return None;
        }
        if all_ok {
            self.left.clear();
            return None;
        }
        self.arm()
    }

    /// 建连结束（`ok`：换上了新会话）。切成了：剩下的补探都不做了。没切成：补探决定的那次接着补；建连期间到点的补探现在
    /// 补。返回 (下一次补探的间隔, 要不要马上起一轮探测)。
    pub fn dialed(&mut self, ok: bool, probing: bool) -> (Option<Duration>, bool) {
        let from_followup = std::mem::take(&mut self.dial_followup);
        if ok {
            *self = Rounds::default();
            return (None, false);
        }
        let arm = if from_followup && !self.armed && !self.due { self.arm() } else { None };
        (arm, self.due && !probing)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: fn(u64) -> Duration = Duration::from_millis;

    fn r(ms: &[u64]) -> Rounds {
        Rounds::new(ms.iter().map(|&m| MS(m)))
    }

    /// 补探：到点起一轮，判完不切、没全通就接着补；全通了就不补了；普通的一轮不动补探。
    #[test]
    fn followups_until_all_ok() {
        let mut x = r(&[5, 30, 60]);
        assert_eq!(x.arm(), Some(MS(5)));
        assert!(x.armed());
        assert_eq!(x.judge(false), Some(false), "补探到点之前的一轮不算补探");
        assert_eq!(x.stay(false, false), None);
        assert!(x.fired(false, false), "到点、没在探也没在建连：马上起一轮");
        assert!(!x.armed());
        assert_eq!(x.judge(false), Some(true));
        assert_eq!(x.stay(true, false), Some(MS(30)), "没全通：接着补");
        assert!(x.fired(false, false));
        assert_eq!(x.judge(false), Some(true));
        assert_eq!(x.stay(true, true), None, "全通了：剩下的不补");
        assert!(!x.armed());
        assert_eq!(x.arm(), None);
    }

    /// 补探到点时已经在探：那一轮当补探用，不另起。
    #[test]
    fn running_round_counts_as_followup() {
        let mut x = r(&[5]);
        x.arm();
        assert!(!x.fired(true, false));
        assert_eq!(x.judge(false), Some(true));
        assert_eq!(x.judge(false), Some(false), "只用一次");
    }

    /// 建连中不判，欠着的补探不丢；建连失败后马上补。
    #[test]
    fn no_judging_while_dialing() {
        let mut x = r(&[5, 30]);
        x.arm();
        x.dial(false);
        assert!(!x.fired(false, true), "建连中到点：先不起");
        assert_eq!(x.judge(true), None, "建连中的一轮不判");
        assert_eq!(x.judge(true), None);
        assert_eq!(x.dialed(false, false), (None, true), "没切成：马上补这一轮");
        assert_eq!(x.judge(false), Some(true));
        assert_eq!(x.stay(true, false), Some(MS(30)));
        // 欠着补探时已经有一轮在探：不另起，那一轮当补探
        let mut x = r(&[5]);
        x.arm();
        x.dial(false);
        x.fired(false, true);
        assert_eq!(x.dialed(false, true), (None, false));
        assert_eq!(x.judge(false), Some(true));
    }

    /// 补探决定切但没切成：接着按剩下的间隔补。
    #[test]
    fn failed_switch_keeps_followups() {
        let mut x = r(&[5, 30, 60]);
        x.arm();
        x.fired(false, false);
        assert_eq!(x.judge(false), Some(true));
        x.dial(true);
        assert!(!x.armed(), "决定切了：建连期间不设补探定时器");
        assert_eq!(x.dialed(false, false), (Some(MS(30)), false));
        assert!(x.armed());
        // 不是补探决定的切换没切成：补探照旧（定时器本来就在走）
        let mut x = r(&[5, 30]);
        x.arm();
        x.dial(false);
        assert_eq!(x.dialed(false, false), (None, false));
        assert!(x.armed());
    }

    /// 切成了：剩下的补探、欠着的补探都不要了。
    #[test]
    fn switched_clears_followups() {
        let mut x = r(&[5, 30]);
        x.arm();
        x.dial(false);
        x.fired(false, true);
        assert_eq!(x.dialed(true, false), (None, false));
        assert!(!x.armed());
        assert_eq!(x.judge(false), Some(false));
        assert_eq!(x.arm(), None);
    }
}

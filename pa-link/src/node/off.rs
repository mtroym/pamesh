//! 时钟偏差 `off`（持续更新）：每个会话一份。
//!
//! - 样本 = 本地收到时刻（墙钟）− 对方的墙钟时刻：握手里对方的 `ts`，这个会话任何一条路由上收到的 PING 的 `ts_ms`。
//! - `off` = 最近 30 秒（单调钟）里所有样本的最小值；30 秒里没有样本时用最近的一个。
//! - 本端墙钟跳了（墙钟和单调钟的差变了 1 秒以上）：清掉样本，从下一个样本重新算。
//!
//! 实现口径：墙钟跳没跳不另起每秒一次的循环，在每次取样、读 `off` 时和上一次比（判断的结果一样：用到 `off` 之前一定比过）。
//! 单调钟用 tokio 的 `Instant`：它不含睡眠，睡醒以后也会被当成墙钟跳了、清一次样本，只是从下一个样本重算。

use std::collections::VecDeque;
use std::time::Duration;
use tokio::time::Instant;

/// 墙钟和单调钟的差变了多少算墙钟跳了。
const JUMP_MS: i64 = 1000;

#[derive(Debug)]
pub(crate) struct OffEstimator {
    window: Duration,
    samples: VecDeque<(Instant, i64)>,
    /// 上一次比的时候「墙钟毫秒 − 单调钟毫秒」。
    base: Option<i64>,
    t0: Instant,
}

impl OffEstimator {
    pub fn new(window: Duration, now: Instant) -> OffEstimator {
        OffEstimator { window, samples: VecDeque::new(), base: None, t0: now }
    }

    fn check_jump(&mut self, now: Instant, wall_ms: u64) {
        let d = wall_ms as i64 - now.saturating_duration_since(self.t0).as_millis() as i64;
        if self.base.is_some_and(|b| (d - b).abs() >= JUMP_MS) {
            self.samples.clear();
        }
        self.base = Some(d);
    }

    /// 收到一个样本：`peer_wall_ms` 是对方的墙钟时刻（握手的 `ts`、PING 的 `ts_ms`），`wall_ms` 是本地收到时的墙钟。
    pub fn sample(&mut self, now: Instant, wall_ms: u64, peer_wall_ms: u64) {
        self.check_jump(now, wall_ms);
        let off = wall_ms as i64 - peer_wall_ms as i64;
        // 只留窗口里的，加上窗口外最近的一个（窗口里没有样本时用它）
        while self.samples.len() > 1 && self.samples.get(1).is_some_and(|(t, _)| now.saturating_duration_since(*t) >= self.window) {
            self.samples.pop_front();
        }
        self.samples.push_back((now, off));
    }

    /// 现在的 `off`（毫秒）。墙钟刚跳过、还没有新样本时为 `None`。
    pub fn get(&mut self, now: Instant, wall_ms: u64) -> Option<i64> {
        self.check_jump(now, wall_ms);
        let in_win = self.samples.iter().filter(|(t, _)| now.saturating_duration_since(*t) < self.window).map(|x| x.1).min();
        in_win.or_else(|| self.samples.back().map(|x| x.1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    /// 取最近 30 秒的最小值；30 秒里没有就用最近的一个；本端墙钟跳了清掉、从下一个重算。
    #[test]
    fn min_over_window_and_jump_clears() {
        let t0 = Instant::now();
        let w0 = 1_000_000u64;
        let wall = |t: Instant| w0 + t.saturating_duration_since(t0).as_millis() as u64;
        let mut o = OffEstimator::new(s(30), t0);
        assert_eq!(o.get(t0, wall(t0)), None);
        // 对方慢 500 毫秒，样本里另带 20 / 80 毫秒的单程延迟
        o.sample(t0, wall(t0), wall(t0) - 500 - 80);
        o.sample(t0 + s(5), wall(t0 + s(5)), wall(t0 + s(5)) - 500 - 20);
        assert_eq!(o.get(t0 + s(6), wall(t0 + s(6))), Some(520), "最小值");
        // 对方的钟往前校了 300 毫秒：下一个样本就是新的最小值
        o.sample(t0 + s(10), wall(t0 + s(10)), wall(t0 + s(10)) - 200 - 30);
        assert_eq!(o.get(t0 + s(11), wall(t0 + s(11))), Some(230));
        // 30 秒里没有新样本：用最近的一个
        assert_eq!(o.get(t0 + s(100), wall(t0 + s(100))), Some(230));
        // 窗口滑过去，老的最小值不再算
        o.sample(t0 + s(101), wall(t0 + s(101)), wall(t0 + s(101)) - 400);
        assert_eq!(o.get(t0 + s(102), wall(t0 + s(102))), Some(400));
        // 本端墙钟往前跳了 1 小时：清掉，从下一个样本重算
        let j = 3_600_000;
        assert_eq!(o.get(t0 + s(103), wall(t0 + s(103)) + j), None);
        o.sample(t0 + s(104), wall(t0 + s(104)) + j, wall(t0 + s(104)) - 400);
        assert_eq!(o.get(t0 + s(105), wall(t0 + s(105)) + j), Some(j as i64 + 400));
        // 不到 1 秒的抖动不算跳
        assert_eq!(o.get(t0 + s(106), wall(t0 + s(106)) + j + 900), Some(j as i64 + 400));
    }
}

//! 睡眠检测。
//!
//! 一个 `LinkHost` 一份 [`SleepWatch`]：比 `Clock::boot_ms()`（含睡眠的单调钟）和 tokio 的 `Instant`（单调钟）各走了多少，
//! 含睡眠的多走了 `S ≥ 5` 秒就当作刚醒、睡了 `S` 秒；`boot_ms()` 是 `None` 时退回比 `Clock::wall_ms()`。
//! 检测到的睡眠累计在 [`SleepMark`] 里：每个会话记着自己处理到哪儿了，处理任何事件之前先 [`SleepWatch::check`]、
//! 把没处理过的那一段按睡眠检测的规则处理掉（`Core::sleep_sync`）。所以谁先比到都一样，每段睡眠每个会话只处理一次，
//! 醒来以后先到的断开事件也排在睡眠规则后面。

use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::traits::Clock;

/// 到现在为止检测到的睡眠（累计）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SleepMark {
    /// 按含睡眠的钟测到的睡眠时间之和（「醒来以后」的 5 条按它做）。
    pub slept: Duration,
    /// 退路上（`boot_ms()` 是 `None`）墙钟跳了几次（只做第 3 条：探测、标可疑）。
    pub wall_jumps: u64,
}

struct State {
    boot: Option<u64>,
    wall: u64,
    mono: Instant,
    mark: SleepMark,
}

pub struct SleepWatch {
    clock: Arc<dyn Clock>,
    jump: Duration,
    st: Mutex<State>,
    /// 按含睡眠的钟测到的睡醒次数（告诉信令一侧检查信箱连接，`Signaling::refresh()`）。
    wakes: watch::Sender<u64>,
}

impl SleepWatch {
    /// `jump`：多走多少算睡醒（5 秒，`Timing::sleep_jump`）。
    pub fn new(clock: Arc<dyn Clock>, jump: Duration, now: Instant) -> Arc<SleepWatch> {
        let st = State { boot: clock.boot_ms(), wall: clock.wall_ms(), mono: now, mark: SleepMark::default() };
        Arc::new(SleepWatch { clock, jump, st: Mutex::new(st), wakes: watch::channel(0).0 })
    }

    /// 不比钟，只看到现在为止的累计。
    pub fn mark(&self) -> SleepMark {
        self.st.lock().map(|g| g.mark).unwrap_or_default()
    }

    /// 比一次钟（叶子锁，拿着任何锁都能调）。`now` 是调用方的单调钟时刻；比上一次比的还早（别的线程先比过了）
    /// 就按上一次的算，不往回退。
    pub fn check(&self, now: Instant) -> SleepMark {
        let Ok(mut st) = self.st.lock() else {
            return SleepMark::default();
        };
        // 两个钟都在锁里读：并发比的时候，谁后拿到锁谁读到的就更晚
        let boot = self.clock.boot_ms();
        let wall = self.clock.wall_ms();
        let mono = now.max(st.mono);
        let dm = mono - st.mono;
        match (st.boot, boot) {
            (Some(b0), Some(b1)) => {
                let db = Duration::from_millis(b1.saturating_sub(b0));
                if db >= dm + self.jump {
                    st.mark.slept += db - dm;
                    tracing::info!(slept_ms = (db - dm).as_millis() as u64, "link: woke from sleep");
                    self.wakes.send_modify(|n| *n += 1);
                }
            }
            // 退路：平台没有含睡眠的钟。墙钟能被 NTP、手动改时间往前推，所以只探测、标可疑，不挪计时、不判死
            _ => {
                let dw = Duration::from_millis(wall.saturating_sub(st.wall));
                if dw >= dm + self.jump {
                    st.mark.wall_jumps += 1;
                    tracing::info!(jump_ms = (dw - dm).as_millis() as u64, "link: wall clock jumped (no boot clock)");
                }
            }
        }
        st.boot = boot;
        st.wall = wall;
        st.mono = mono;
        st.mark
    }

    /// 按含睡眠的钟测到的睡醒次数（每次变了，对每个本地身份调一次 `Signaling::refresh()`）。
    pub fn wakes(&self) -> watch::Receiver<u64> {
        self.wakes.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::TestClock;
    use std::sync::atomic::Ordering;

    #[tokio::test(start_paused = true)]
    async fn compares_boot_clock_with_monotonic() {
        let clock = TestClock::new();
        let w = SleepWatch::new(clock.clone(), Duration::from_secs(5), Instant::now());
        let mut wakes = w.wakes();
        // 平时两个钟一起走
        tokio::time::advance(Duration::from_secs(30)).await;
        assert_eq!(w.check(Instant::now()), SleepMark::default());
        // 只跳墙钟（NTP）：不算
        clock.shift(60_000);
        assert_eq!(w.check(Instant::now()), SleepMark::default());
        // 睡 4 秒：不算；睡 5 秒：算
        clock.sleep(Duration::from_secs(4));
        assert_eq!(w.check(Instant::now()).slept, Duration::ZERO);
        clock.sleep(Duration::from_secs(5));
        assert_eq!(w.check(Instant::now()).slept, Duration::from_secs(5));
        assert!(wakes.has_changed().unwrap());
        assert_eq!(*wakes.borrow_and_update(), 1);
        // 累计；再比一次不会重复算
        clock.sleep(Duration::from_secs(600));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(w.check(Instant::now()).slept, Duration::from_secs(605));
        assert_eq!(w.check(Instant::now()).slept, Duration::from_secs(605));
        assert_eq!(w.mark().wall_jumps, 0);
        // 比的时刻比上一次还早（别的线程先比过）：不往回退，不误判
        let early = Instant::now() - Duration::from_secs(10);
        tokio::time::advance(Duration::from_secs(2)).await;
        assert_eq!(w.check(early).slept, Duration::from_secs(605));
    }

    #[tokio::test(start_paused = true)]
    async fn falls_back_to_wall_clock_without_boot_clock() {
        let clock = TestClock::new();
        clock.boot_unavailable.store(true, Ordering::SeqCst);
        let w = SleepWatch::new(clock.clone(), Duration::from_secs(5), Instant::now());
        let wakes = w.wakes();
        // 墙钟往前跳 60 秒：退路上算一次，但不累计睡眠、不通知 refresh
        clock.shift(60_000);
        let m = w.check(Instant::now());
        assert_eq!(m.wall_jumps, 1);
        assert_eq!(m.slept, Duration::ZERO);
        assert!(!wakes.has_changed().unwrap());
        // 有了含睡眠的钟以后，只跳墙钟就不算了
        clock.boot_unavailable.store(false, Ordering::SeqCst);
        w.check(Instant::now());
        clock.shift(60_000);
        assert_eq!(w.check(Instant::now()).wall_jumps, 1);
    }
}

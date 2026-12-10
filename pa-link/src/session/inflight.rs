//! 在途上限 W 的默认取值：按会话最近的送达量自适应，
//! `W = clamp(4 秒 × 会话最近的送达速率, 16 KiB, 64 KiB)`。原来固定 64 KiB：对方上行很慢时，一窗 64 KiB 的积压要几十秒才排完，
//! 只看输出的一端 45 秒判死、建新路由、对方在新路由上又是一窗积压，一直循环。
//!
//! 「4 秒 × 速率」直接取最近 4 秒（8 格、每格 500ms 的环）被确认的会话帧计量之和，不用再除以时长。按会话记、不按路由：
//! 换发送路由时照用，慢链路上新路由不从 64 KiB 起步。会话刚开始、或者空闲了 4 秒以上，是下限 16 KiB；快链路上一窗 16 KiB
//! 几个 RTT 就把它推到上限（快链路上换路由后约 1 秒才涨回来）。线上格式不变：W 取得更小不影响互通。

use std::time::Duration;
use tokio::time::Instant;

/// W 的上限（原来的固定值，也是「累计 64 KiB 没确认立即发确认」那个数）。
pub const W_MAX: u64 = crate::consts::INFLIGHT_W as u64;
/// W 的下限。
pub const W_MIN: u64 = 16 * 1024;
/// 按多久的送达量算（约 4 秒）。
pub const W_SPAN: Duration = Duration::from_secs(4);
const SLOT: Duration = Duration::from_millis(500);
const SLOTS: usize = (W_SPAN.as_millis() / SLOT.as_millis()) as usize;

/// 会话最近 [`W_SPAN`] 里被确认的会话帧计量（8 格的环，单调钟）。
#[derive(Debug, Clone)]
pub struct Delivered {
    base: Instant,
    slot: u64,
    buckets: [u64; SLOTS],
}

impl Delivered {
    pub fn new(now: Instant) -> Self {
        Delivered { base: now, slot: 0, buckets: [0; SLOTS] }
    }

    fn advance(&mut self, now: Instant) {
        let slot = (now.saturating_duration_since(self.base).as_millis() / SLOT.as_millis()) as u64;
        if slot <= self.slot {
            return;
        }
        let gap = (slot - self.slot).min(SLOTS as u64);
        for i in 1..=gap {
            self.buckets[((self.slot + i) % SLOTS as u64) as usize] = 0;
        }
        self.slot = slot;
    }

    /// 确认了 `meter` 字节（计量）。
    pub fn add(&mut self, now: Instant, meter: u64) {
        self.advance(now);
        self.buckets[(self.slot % SLOTS as u64) as usize] += meter;
    }

    /// 现在的 W：最近约 4 秒的送达量，夹在 [`W_MIN`] 和 [`W_MAX`] 之间。
    pub fn w(&mut self, now: Instant) -> u64 {
        self.advance(now);
        self.buckets.iter().sum::<u64>().clamp(W_MIN, W_MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn w_tracks_recent_delivery_between_16_and_64_kib() {
        let t0 = Instant::now();
        let ms = |n| t0 + Duration::from_millis(n);
        let mut d = Delivered::new(t0);
        assert_eq!(d.w(t0), W_MIN, "刚开始：下限");
        // 12 kbps 的链路（1500 B/s）：4 秒约 6000 字节，还是下限
        for i in 0..40 {
            d.add(ms(i * 100), 150);
        }
        assert_eq!(d.w(ms(4000)), W_MIN);
        // 128 kbps（16 000 B/s）：4 秒 64 000 字节，在中间
        let mut d = Delivered::new(t0);
        for i in 0..40 {
            d.add(ms(i * 100), 1600);
        }
        assert_eq!(d.w(ms(3999)), 64_000);
        // 快链路：上限
        d.add(ms(3999), 1 << 20);
        assert_eq!(d.w(ms(3999)), W_MAX);
        // 空闲 4 秒以上：回到下限
        assert_eq!(d.w(ms(8500)), W_MIN);
    }
}

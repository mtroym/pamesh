//! 路由存活的纯计算：`R_in`、排队余量 Q、探测 PING 和可疑的门限、可疑的两种分类。
//!
//! 只有公式和小的记账结构，不碰 IO、不拿时钟（时刻都由调用方传进来）；什么时候判、判了以后怎么办在 `Core` 里。

use std::time::Duration;
use tokio::time::Instant;

/// `R_in` 的一格（实现自定：每 500ms 一格、4 格的环）。
const RIN_SLOT: Duration = Duration::from_millis(500);
const RIN_SLOTS: usize = 4;
/// `R_in` 的窗口：约 2 秒。
const RIN_WINDOW_SECS: f64 = 2.0;

/// 一条路由最近约 2 秒收到、解得开的传输消息的字节数。每条消息按「Noise 消息长度 + 2」算。
#[derive(Debug, Clone)]
pub struct RinRing {
    base: Instant,
    /// 当前这一格的编号（从 `base` 起每 500ms 加 1）。
    slot: u64,
    buckets: [u64; RIN_SLOTS],
}

impl RinRing {
    pub fn new(now: Instant) -> Self {
        RinRing { base: now, slot: 0, buckets: [0; RIN_SLOTS] }
    }

    fn advance(&mut self, now: Instant) {
        let slot = (now.saturating_duration_since(self.base).as_millis() / RIN_SLOT.as_millis()) as u64;
        if slot <= self.slot {
            return;
        }
        let gap = (slot - self.slot).min(RIN_SLOTS as u64);
        for i in 1..=gap {
            self.buckets[((self.slot + i) % RIN_SLOTS as u64) as usize] = 0;
        }
        self.slot = slot;
    }

    pub fn add(&mut self, now: Instant, bytes: u64) {
        self.advance(now);
        self.buckets[(self.slot % RIN_SLOTS as u64) as usize] += bytes;
    }

    /// `R_in`，字节每秒。0 = 最近约 2 秒什么都没收到。
    pub fn rate(&mut self, now: Instant) -> f64 {
        self.advance(now);
        self.buckets.iter().sum::<u64>() as f64 / RIN_WINDOW_SECS
    }
}

/// 一条传输消息按多少字节算进 `R_in`：Noise 消息长度（明文 + 16 字节标签）+ 2（Relay 上没有长度前缀也照加）。
pub fn rin_bytes(plaintext_len: usize) -> u64 {
    (plaintext_len + crate::consts::NOISE_TAG + 2) as u64
}

/// 排队余量 Q：`R_in = 0` 时 0；否则 `min(30 s, max(192 KiB, 1.25 s × R_in + 64 KiB) ÷ R_in)`。
pub fn q_margin(rin: f64) -> Duration {
    if rin <= 0.0 {
        return Duration::ZERO;
    }
    let backlog = (192.0 * 1024.0f64).max(1.25 * rin + 64.0 * 1024.0);
    Duration::from_secs_f64((backlog / rin).min(30.0))
}

/// 补发探测 PING 的门限：`max(1s, 2×rtt)`。也是响应方的驻留时间。
pub fn probe_after(rtt: Duration) -> Duration {
    (rtt * 2).max(Duration::from_secs(1))
}

/// 可疑的门限：`min(40 s, max(3s, 3×rtt) + Q)`。
pub fn suspect_after(rtt: Duration, q: Duration) -> Duration {
    ((rtt * 3).max(Duration::from_secs(3)) + q).min(Duration::from_secs(40))
}

/// 可疑的两种。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SuspectClass {
    /// `R_in = 0`，或者被「探测 PING」第 3 条直接标的：多半真断了。
    Silent,
    /// `R_in > 0`：对方还在这条路由上发，多半是链路慢。
    Queue,
}

impl SuspectClass {
    /// 标上的那一刻按 `R_in` 分。
    pub fn by_rin(rin: f64) -> Self {
        if rin > 0.0 { SuspectClass::Queue } else { SuspectClass::Silent }
    }
}

/// 一次可疑（从标上到这条路由有进展、或者死了）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Suspect {
    pub class: SuspectClass,
    pub since: Instant,
    /// 这次可疑已经扣过预算（换走了，或者开始建 Relay 了）：一次可疑只扣一次。
    pub charged: bool,
    /// 标上那一刻这条路由的 `written`。新确认的帧里有这之后才写在它上面的，才算新鲜的进展、清掉可疑；之前写的
    /// 帧的确认不清（真机实测时补的）。
    pub written: u64,
    /// 当发送路由时是静默的，已经给别的路由各发过一个探测 PING（「探测 PING」第 5 条）：一次可疑只发一次。
    pub probed: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kib(n: f64) -> f64 {
        n * 1024.0
    }

    #[test]
    fn q_formula_points() {
        // R_in = 0：Q = 0
        assert_eq!(q_margin(0.0), Duration::ZERO);
        // 1 Mbps = 125000 B/s：max(192 KiB, 1.25 × 125000 + 64 KiB) = 221786 → 1.774 秒
        let q = q_margin(125_000.0);
        assert!((q.as_secs_f64() - (1.25 * 125_000.0 + kib(64.0)) / 125_000.0).abs() < 1e-6, "{q:?}");
        // 100 kbps = 12500 B/s：192 KiB 那一项大 → 196608 / 12500 = 15.73 秒
        let q = q_margin(12_500.0);
        assert!((q.as_secs_f64() - kib(192.0) / 12_500.0).abs() < 1e-6, "{q:?}");
        // 25 kbps = 3125 B/s：62.9 秒，封顶 30 秒
        assert_eq!(q_margin(3_125.0), Duration::from_secs(30));
        // 两项正好相等的那一点：1.25 R + 64 KiB = 192 KiB → R = 104857.6
        let r = kib(128.0) / 1.25;
        assert!((q_margin(r).as_secs_f64() - kib(192.0) / r).abs() < 1e-6);
    }

    #[test]
    fn thresholds() {
        let ms = Duration::from_millis;
        assert_eq!(probe_after(ms(0)), Duration::from_secs(1));
        assert_eq!(probe_after(ms(700)), ms(1400));
        assert_eq!(suspect_after(ms(0), Duration::ZERO), Duration::from_secs(3));
        assert_eq!(suspect_after(ms(1500), Duration::ZERO), ms(4500));
        assert_eq!(suspect_after(ms(100), Duration::from_secs(2)), Duration::from_secs(5));
        // 门限整个封顶 40 秒
        assert_eq!(suspect_after(ms(100), Duration::from_secs(30)), Duration::from_secs(33));
        assert_eq!(suspect_after(Duration::from_secs(5), Duration::from_secs(30)), Duration::from_secs(40));
    }

    #[test]
    fn rin_window_is_about_two_seconds() {
        let t0 = Instant::now();
        let mut r = RinRing::new(t0);
        assert_eq!(r.rate(t0), 0.0);
        r.add(t0, 1000);
        assert_eq!(r.rate(t0), 500.0);
        assert_eq!(r.rate(t0 + Duration::from_millis(1900)), 500.0, "还在 4 格里");
        assert_eq!(r.rate(t0 + Duration::from_millis(2000)), 0.0, "满 2 秒滑出去");
        r.add(t0 + Duration::from_millis(2600), 10);
        r.add(t0 + Duration::from_millis(2700), 10);
        assert_eq!(r.rate(t0 + Duration::from_millis(2700)), 10.0);
        // 跳过很久：整个环清掉
        assert_eq!(r.rate(t0 + Duration::from_secs(60)), 0.0);
        assert_eq!(SuspectClass::by_rin(0.0), SuspectClass::Silent);
        assert_eq!(SuspectClass::by_rin(0.5), SuspectClass::Queue);
        assert_eq!(rin_bytes(17), 35);
    }
}

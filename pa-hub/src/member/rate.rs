//! 定容预分配 + 随机抽样淘汰令牌桶表（`docs/specs/hub-protocol.md` §2 第 6 步、§6）。
//!
//! 供 PAR2 两级入口来源桶（Tier 1 `u128`、Tier 2 `(u128, [u8; 32])`）与 `/hub/roster` HTTP 来源桶共用：
//! - 索引表按 `2 * cap` 一次性预分配，项数永不超过 `cap`，不发生运行时扩容；
//! - 表满时先至多每秒清一次已回满的空闲项；仍满则随机抽样 8 项淘汰剩余令牌最多（最不活跃）的项，
//!   防止攻击者伪造源刷满表后把正在受限的高频来源洗白；
//! - 支持惩罚性多扣（例如 `/hub/roster` 验签失败扣 16 次）与建议退避毫秒估算（`Retry-After`）。

use std::collections::HashMap;
use std::hash::Hash;
use std::time::{Duration, Instant};

const SWEEP_EVERY_MS: u64 = 1000;
const EVICT_SAMPLES: usize = 8;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Bucket {
    tokens: f64,
    at_ms: u64,
}

impl Bucket {
    pub(crate) fn full(burst: f64, now_ms: u64) -> Self {
        Self { tokens: burst, at_ms: now_ms }
    }

    pub(crate) fn refill(&mut self, now_ms: u64, rate: f64, burst: f64) {
        let dt = now_ms.saturating_sub(self.at_ms) as f64 / 1000.0;
        self.tokens = (self.tokens + dt * rate).min(burst);
        self.at_ms = self.at_ms.max(now_ms);
    }

    pub(crate) fn peek(&self, now_ms: u64, rate: f64, burst: f64) -> f64 {
        let mut b = *self;
        b.refill(now_ms, rate, burst);
        b.tokens
    }

    pub(crate) fn take(&mut self, now_ms: u64, rate: f64, burst: f64, cost: f64) -> Result<(), u64> {
        self.refill(now_ms, rate, burst);
        if self.tokens >= cost {
            self.tokens -= cost;
            Ok(())
        } else {
            let need = (cost - self.tokens).max(0.001);
            let wait_ms = ((need / rate.max(0.001)) * 1000.0).ceil() as u64;
            Err(wait_ms.max(1))
        }
    }

    /// 惩罚扣减（可扣至 0 以下或 0，用于验签失败放大代价）。
    pub(crate) fn penalize(&mut self, now_ms: u64, rate: f64, burst: f64, cost: f64) {
        self.refill(now_ms, rate, burst);
        self.tokens = (self.tokens - cost).max(0.0);
    }

    fn is_idle(&self, now_ms: u64, rate: f64, burst: f64) -> bool {
        self.peek(now_ms, rate, burst) >= burst
    }
}

/// 定容预分配 + 抽样淘汰令牌桶表。
pub(crate) struct SampledLim<K: Eq + Hash + Copy> {
    cap: usize,
    rate: f64,
    burst: f64,
    epoch: Instant,
    slots: Vec<(K, Bucket)>,
    index: HashMap<K, usize>,
    swept_ms: Option<u64>,
    rng: u64,
}

impl<K: Eq + Hash + Copy> SampledLim<K> {
    pub(crate) fn new(cap: usize, rate: f64, burst: f64, epoch: Instant) -> Self {
        let cap = cap.max(1);
        Self {
            cap,
            rate,
            burst,
            epoch,
            slots: Vec::with_capacity(cap),
            index: HashMap::with_capacity(2 * cap),
            swept_ms: None,
            rng: rand::random::<u64>() | 1,
        }
    }

    fn ms(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.epoch).as_millis() as u64
    }

    fn next_rand(&mut self) -> usize {
        let mut x = self.rng;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng = x;
        x as usize
    }

    fn sweep(&mut self, t: u64) {
        self.swept_ms = Some(t);
        let mut i = 0;
        while i < self.slots.len() {
            if self.slots[i].1.is_idle(t, self.rate, self.burst) {
                let removed = self.slots.swap_remove(i).0;
                self.index.remove(&removed);
                if i < self.slots.len() {
                    let moved = self.slots[i].0;
                    self.index.insert(moved, i);
                }
            } else {
                i += 1;
            }
        }
    }

    fn ensure_slot(&mut self, key: K, t: u64) -> usize {
        if let Some(&idx) = self.index.get(&key) {
            return idx;
        }
        if self.slots.len() >= self.cap && self.swept_ms.is_none_or(|s| t.saturating_sub(s) >= SWEEP_EVERY_MS) {
            self.sweep(t);
        }
        if self.slots.len() < self.cap {
            let idx = self.slots.len();
            self.slots.push((key, Bucket::full(self.burst, t)));
            self.index.insert(key, idx);
            return idx;
        }
        // 抽样淘汰最不活跃（剩余令牌最多）的项
        let len = self.slots.len();
        let mut best_idx = self.next_rand() % len;
        let mut best_tokens = self.slots[best_idx].1.peek(t, self.rate, self.burst);
        for _ in 1..EVICT_SAMPLES.min(len) {
            let cand = self.next_rand() % len;
            let tok = self.slots[cand].1.peek(t, self.rate, self.burst);
            if tok > best_tokens {
                best_idx = cand;
                best_tokens = tok;
            }
        }
        let old_key = self.slots[best_idx].0;
        self.index.remove(&old_key);
        // 表满非空闲淘汰时严禁凭空发放满额 burst（防轮换 cap+1 个来源绕过限流），最多继承被淘汰槽剩余令牌且封顶 1.0
        let inherited = best_tokens.min(1.0);
        self.slots[best_idx] = (key, Bucket { tokens: inherited, at_ms: t });
        self.index.insert(key, best_idx);
        best_idx
    }

    /// 扣除 1 个令牌；不够时返回建议等待的毫秒数。
    pub(crate) fn take(&mut self, key: K, now: Instant) -> Result<(), u64> {
        let t = self.ms(now);
        let idx = self.ensure_slot(key, t);
        self.slots[idx].1.take(t, self.rate, self.burst, 1.0)
    }

    /// 只读预检某键是否有至少 1 个令牌（不写入新键，用于验签前预检签名者桶）。
    pub(crate) fn peek_ok(&self, key: K, now: Instant) -> Result<(), u64> {
        let t = self.ms(now);
        let Some(&idx) = self.index.get(&key) else {
            return Ok(());
        };
        let tok = self.slots[idx].1.peek(t, self.rate, self.burst);
        if tok >= 1.0 {
            Ok(())
        } else {
            let wait_ms = (((1.0 - tok) / self.rate.max(0.001)) * 1000.0).ceil() as u64;
            Err(wait_ms.max(1))
        }
    }

    /// 惩罚性额外扣减（例如验签失败扣 16 次）。
    pub(crate) fn penalize(&mut self, key: K, now: Instant, extra_cost: f64) {
        let t = self.ms(now);
        let idx = self.ensure_slot(key, t);
        self.slots[idx].1.penalize(t, self.rate, self.burst, extra_cost);
    }
}

/// 单例全局令牌桶（如 `/hub/roster` 的 device 合计桶）。
pub(crate) struct SingleLim {
    rate: f64,
    burst: f64,
    epoch: Instant,
    bucket: Bucket,
}

impl SingleLim {
    pub(crate) fn new(rate: f64, burst: f64, epoch: Instant) -> Self {
        Self { rate, burst, epoch, bucket: Bucket::full(burst, 0) }
    }

    pub(crate) fn take(&mut self, now: Instant) -> Result<(), u64> {
        let t = now.saturating_duration_since(self.epoch).as_millis() as u64;
        self.bucket.take(t, self.rate, self.burst, 1.0)
    }
}

/// 辅助：把等待毫秒数转为 `Retry-After` 秒（向上取整，至少 1 秒）。
pub(crate) fn retry_after_secs(wait_ms: u64) -> u64 {
    Duration::from_millis(wait_ms).as_secs().max(if wait_ms > 0 { wait_ms.div_ceil(1000) } else { 1 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sampled_lim_never_grows_and_preserves_hot_victim() {
        let t0 = Instant::now();
        for cap in [8, 32, 63] {
            let mut lim = SampledLim::<u32>::new(cap, 10.0, 20.0, t0);
            let index_cap = lim.index.capacity();
            let slots_cap = lim.slots.capacity();
            assert!(index_cap >= 2 * cap && slots_cap >= cap);
            // HashMap 删除后可用容量可能因墓碑减少。逐步检查预分配上界和双向索引，不要求可用容量恒定。
            for key in 0..200 {
                let _ = lim.take(key, t0);
                assert_eq!(lim.slots.len(), cap.min(key as usize + 1));
                assert_eq!(lim.slots.capacity(), slots_cap);
                assert!(lim.index.capacity() <= index_cap);
                assert_eq!(lim.index.len(), lim.slots.len());
                for (idx, (k, _)) in lim.slots.iter().enumerate() {
                    assert_eq!(lim.index.get(k), Some(&idx));
                }
            }
        }

        // 抽样只保证在样本内选剩余令牌最多者。让首个候选必为耗尽的热点，后续候选中有更空闲的桶。
        let mut lim = SampledLim::<u32>::new(32, 10.0, 20.0, t0);
        for key in 0..32 {
            assert!(lim.take(key, t0).is_ok());
        }
        lim.rng = 3;
        let hot = (lim.next_rand() % 32) as u32;
        assert_ne!(lim.next_rand() % 32, hot as usize);
        lim.rng = 3;
        for _ in 1..20 {
            assert!(lim.take(hot, t0).is_ok());
        }
        assert!(lim.take(hot, t0).is_err());
        let t = t0 + Duration::from_millis(10);
        assert!(lim.take(999, t).is_ok(), "应淘汰仍有余额的桶");
        assert!(lim.index.contains_key(&hot), "热点必须保留，不能靠新槽的限额碰巧拒绝");
        assert_eq!(lim.take(hot, t), Err(90));
        // 后续可能抽到全空样本，热点不保证常驻；即使换槽也不能重获额度。
        for key in 1000..1200 {
            let _ = lim.take(key, t);
        }
        assert!(lim.take(hot, t0 + Duration::from_millis(20)).is_err());
    }

    #[test]
    fn sampled_lim_full_eviction_never_mints_burst() {
        let t0 = Instant::now();
        let mut lim = SampledLim::<u32>::new(8, 1.0, 10.0, t0);
        // 1. 全表 8 槽全部打空至 0：再轮换新来源不得凭空造出任何令牌
        for k in 1..=8u32 {
            for _ in 0..10 {
                assert!(lim.take(k, t0).is_ok());
            }
            assert!(lim.take(k, t0).is_err());
        }
        for k in 100..120u32 {
            assert!(lim.take(k, t0).is_err(), "全表耗尽后轮换新来源 {k} 不得绕过限流");
        }

        // 2. 全表 8 槽均处于活跃未满（剩余 5 < burst 10）：淘汰后新来源至多获得 1 个令牌，绝不重置为满额 burst
        let mut lim2 = SampledLim::<u32>::new(8, 1.0, 10.0, t0);
        for k in 1..=8u32 {
            for _ in 0..5 {
                assert!(lim2.take(k, t0).is_ok());
            }
        }
        assert!(lim2.take(999, t0).is_ok(), "被淘汰槽有余量时新来源最多拿 1 次");
        assert!(lim2.take(999, t0).is_err(), "淘汰槽绝不可发放满额 burst");
    }
}

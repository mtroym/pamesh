//! 往返时间的统计（`ping`、`udpcheck` 共用）：分位数、抖动、一组样本的汇总。

use serde_json::{Value, json};

use crate::track::round1;

/// 已经排好序的样本里的 `q` 分位（0..=1）：下标取 `round((n-1) × q)`，和 `run.rs` 里回显汇总的 `pct` 一个取法。
pub(crate) fn quantile(sorted: &[f64], q: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let i = ((sorted.len() - 1) as f64 * q).round() as usize;
    Some(sorted[i.min(sorted.len() - 1)])
}

/// 抖动：序号相邻、两个都有回应的往返时间差（绝对值）的平均。中间丢了的那一对不算（隔着一个丢包的两个样本不是「相邻」）。
/// 一对都没有时是 `None`。`rtts[i]` 是第 `i` 个请求的往返时间（毫秒），没回应的是 `None`。
pub(crate) fn jitter(rtts: &[Option<f64>]) -> Option<f64> {
    let (mut sum, mut n) = (0.0, 0u32);
    for w in rtts.windows(2) {
        if let [Some(a), Some(b)] = w {
            sum += (b - a).abs();
            n += 1;
        }
    }
    (n > 0).then(|| sum / f64::from(n))
}

/// 一组往返时间（毫秒）的汇总：`{min, avg, p50, p90, p99, max}`；没有样本是 `null`。
pub(crate) fn rtt_json(samples: &[f64]) -> Value {
    if samples.is_empty() {
        return Value::Null;
    }
    let mut s = samples.to_vec();
    s.sort_by(f64::total_cmp);
    let avg = s.iter().sum::<f64>() / s.len() as f64;
    json!({
        "min": s[0], "avg": round1(avg),
        "p50": quantile(&s, 0.5), "p90": quantile(&s, 0.9), "p99": quantile(&s, 0.99),
        "max": s[s.len() - 1],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quantiles() {
        assert_eq!(quantile(&[], 0.5), None);
        assert_eq!(quantile(&[7.0], 0.99), Some(7.0));
        let s: Vec<f64> = (1..=100).map(f64::from).collect();
        // 下标 round(99 × q)：p50 -> 49.5 进到 50（第 51 个），p90 -> 89.1 -> 89（第 90 个），p99 -> 98.01 -> 98（第 99 个）
        assert_eq!((quantile(&s, 0.5), quantile(&s, 0.9), quantile(&s, 0.99)), (Some(51.0), Some(90.0), Some(99.0)));
        assert_eq!((quantile(&s, 0.0), quantile(&s, 1.0)), (Some(1.0), Some(100.0)));
    }

    #[test]
    fn jitter_counts_only_adjacent_answered_pairs() {
        assert_eq!(jitter(&[]), None);
        assert_eq!(jitter(&[Some(10.0)]), None);
        // 10、20、15：差 10、5，平均 7.5
        assert_eq!(jitter(&[Some(10.0), Some(20.0), Some(15.0)]), Some(7.5));
        // 中间丢了一个：20 和 15 不相邻，只剩第一对（10、20）
        assert_eq!(jitter(&[Some(10.0), Some(20.0), None, Some(15.0)]), Some(10.0));
        // 一对相邻的都没有
        assert_eq!(jitter(&[Some(1.0), None, Some(9.0), None]), None);
        // 全是同一个值：抖动 0（不是 None）
        assert_eq!(jitter(&[Some(5.0), Some(5.0), Some(5.0)]), Some(0.0));
    }

    #[test]
    fn rtt_summary() {
        assert_eq!(rtt_json(&[]), Value::Null);
        let v = rtt_json(&[30.0, 10.0, 20.0]);
        assert_eq!(
            (v["min"].as_f64(), v["p50"].as_f64(), v["max"].as_f64(), v["avg"].as_f64()),
            (Some(10.0), Some(20.0), Some(30.0), Some(20.0))
        );
    }
}

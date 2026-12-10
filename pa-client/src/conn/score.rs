//! 探测结果和打分。
//!
//! 分数 = p50 + 0.5 ×（p90 − p50）+ 0.1 × 建连耗时，单位毫秒，越小越好。抖动和建连慢都说明路上在丢包重传（TCP 不会真丢，
//! 只会变慢），打字和审批的体感主要受它们影响；用 p90 不用最大值，7 个样本里一个离群点不至于把整条路判死。
//! 超时的心跳按 2 × 探测心跳超时计入样本。正在用的会话按它最近的心跳、同一口径打分。

use serde::Serialize;

use super::round1;

/// 一次探测的结果：单独建一条连接，发 hello、等 welcome，再连发几个心跳量 RTT，然后正常关闭（1000）。
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Probe {
    pub path: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub err: Option<String>,
    /// TCP + TLS + WebSocket 升级
    pub connect_ms: f64,
    /// 每个心跳的往返时间；超时的记惩罚值
    pub rtts: Vec<f64>,
    /// 超时没回的心跳数
    pub lost: usize,
    pub colo: String,
    /// 毫秒，越小越好；只有 `ok` 时有意义
    pub score: f64,
}

pub(crate) fn score(rtts: &[f64], connect_ms: f64) -> f64 {
    if rtts.is_empty() {
        return 0.0;
    }
    let mut s = rtts.to_vec();
    s.sort_by(f64::total_cmp);
    let p50 = s[s.len() / 2];
    let p90 = s[(0.9 * (s.len() - 1) as f64 + 0.5) as usize];
    round1(p50 + 0.5 * (p90 - p50) + 0.1 * connect_ms)
}

/// p50、p95、最大值。
pub(crate) fn pct(xs: &[f64]) -> (f64, f64, f64) {
    if xs.is_empty() {
        return (0.0, 0.0, 0.0);
    }
    let mut s = xs.to_vec();
    s.sort_by(f64::total_cmp);
    let at = |q: f64| s[(q * (s.len() - 1) as f64 + 0.5) as usize];
    (round1(at(0.5)), round1(at(0.95)), round1(s[s.len() - 1]))
}

/// 成功的排在前面、按分数从好到坏；分数相同或都失败时保持配置里的顺序。
pub(crate) fn rank(ps: &mut [Probe]) {
    ps.sort_by(|a, b| match (a.ok, b.ok) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        (true, true) => a.score.total_cmp(&b.score),
        (false, false) => std::cmp::Ordering::Equal,
    });
}

/// 一轮探测压成一行，方便写日志：`sjc=283(SJC) cf=1205(LAX) direct=x`。
pub fn summary(ps: &[Probe]) -> String {
    let parts: Vec<String> =
        ps.iter().map(|p| if p.ok { format!("{}={:.0}({})", p.path, p.score, p.colo) } else { format!("{}=x", p.path) }).collect();
    parts.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn score_and_rank() {
        assert_eq!(score(&[], 100.0), 0.0);
        // 7 个样本：p50 = 第 4 个，p90 = 第 round(0.9 × 6) = 第 6 个（下标 5）
        let r = [10.0, 11.0, 12.0, 13.0, 14.0, 50.0, 900.0];
        assert_eq!(score(&r, 100.0), 13.0 + 0.5 * (50.0 - 13.0) + 10.0);
        assert_eq!(pct(&r), (13.0, 900.0, 900.0));
        let p = |path: &str, ok: bool, score: f64| Probe { path: path.into(), ok, score, ..Default::default() };
        let mut ps = vec![p("a", false, 0.0), p("b", true, 300.0), p("c", true, 100.0), p("d", false, 0.0), p("e", true, 300.0)];
        rank(&mut ps);
        let order: Vec<&str> = ps.iter().map(|p| p.path.as_str()).collect();
        assert_eq!(order, ["c", "b", "e", "a", "d"]);
        assert_eq!(summary(&ps[..2]), "c=100() b=300()");
        assert_eq!(summary(&ps[3..4]), "a=x");
    }
}

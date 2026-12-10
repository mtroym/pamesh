//! 在线时要不要切路径（纯逻辑，不碰网络）。
//!
//! - 当前路径的分数优先用会话自己最近的心跳：同一条路径新建的探测连接可能落到别的 CF 机房，探测失败（握手慢、
//!   服务端忙）也不代表正在用的会话不好。心跳样本不足 `MIN_LIVE` 个时才退回用同名路径的探测结果；同名路径的探测也没过，
//!   就拿会话仅有的那一两个心跳比；一个心跳也没有就没法比，**不算被比下去**（原来算被比下去，Hub 重启后
//!   的补探只要一轮，当前路径的探测碰巧失败一次，就会切到慢得多的路上，一待就是两轮定期探测）。会话真的坏了会自己断（心跳
//!   超时），断了以后重新探测、连最好的。
//! - 用会话实测打分时，同名路径的探测落到了**另一个机房**才算候选：它明显更好，说明新连接会落到更好的机房，就在同一
//!   路径上重建。落点相同（含直连）时重建解决不了问题，分数差多半是采样口径不同，不考虑。
//! - 最好的候选分数 ≤ 当前 × `ratio`、并且好出 `min_gain` 毫秒以上，连续 `confirm` 轮都这样才切。计的是「当前路径连续几轮
//!   被比下去」，不要求每轮都是同一个候选。
//! - `confirm` 由调用方给：定期探测和丢心跳触发的探测用配置里的（默认 2，防抖）；Hub 重启后的补探用 1（见 `conn` 模块的
//!   说明：重启那一刻的探测碰上新旧进程交替，失败的那条路并不差，补探发现它好就马上回去）。

use super::score::Probe;

/// 用当前会话自己的心跳打分所需的最少样本数。
pub(crate) const MIN_LIVE: usize = 3;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Thresholds {
    pub ratio: f64,
    pub min_gain: f64,
}

/// 当前路径连续几轮被明显比下去。
#[derive(Default, Debug)]
pub(crate) struct Streak {
    n: u32,
}

impl Streak {
    /// 这一轮探测之后要不要切、切到哪（可以是当前路径自己：同一路径重建）。
    pub fn decide(&mut self, cur: &str, cur_colo: &str, live: (f64, usize), ps: &[Probe], th: Thresholds, confirm: u32) -> Option<String> {
        let use_live = live.1 >= MIN_LIVE;
        let mut mine = if use_live { Some(live.0) } else { None };
        let mut best: Option<&Probe> = None;
        for p in ps {
            if p.path == cur {
                if !use_live {
                    if p.ok {
                        mine = Some(p.score);
                    }
                    continue;
                }
                if p.colo.is_empty() || p.colo == cur_colo {
                    continue;
                }
            }
            if p.ok && best.is_none() {
                best = Some(p);
            }
        }
        let Some(best) = best else {
            self.n = 0;
            return None;
        };
        if mine.is_none() && live.1 > 0 {
            mine = Some(live.0);
        }
        let beaten = match mine {
            None => false,
            Some(m) => best.score <= m * th.ratio && m - best.score >= th.min_gain,
        };
        if !beaten {
            self.n = 0;
            return None;
        }
        self.n += 1;
        if self.n < confirm.max(1) {
            return None;
        }
        self.n = 0;
        Some(best.path.clone())
    }
}

#[cfg(test)]
mod tests;

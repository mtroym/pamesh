//! 信箱单连接双车道交付队列（纵深防御）：
//! - **高优系统车道（`sys_queue` / `sys_delivering`）**：承载 `pa_proto::id::is_sys_conv(&conv)` 会话
//!   （`sys/roster`、`<net_id>/sys/roster`、`sys/pair/…` 等），拥有独立的容量预算与交付槽，
//!   即使业务队列满载或存在未 `ack` 的业务 [`crate::mailbox::Delivery`]，系统车道仍可优先出队交付；
//! - **普通业务车道（`biz_queue` / `biz_delivering`）**：承载普通业务会话，互不阻塞。

use std::collections::{BTreeSet, HashMap, VecDeque};

use super::Msg;

#[derive(Default)]
pub(crate) struct Lane {
    pub(crate) queue: VecDeque<Msg>,
    pub(crate) queued: HashMap<String, usize>,
    pub(crate) qbytes: usize,
    pub(crate) overflow: BTreeSet<String>,
    pub(crate) delivering: Option<String>,
}

impl Lane {
    fn can_fit(&self, body_len: usize, max_queue: usize, max_queue_bytes: usize) -> bool {
        self.queue.len() < max_queue && self.qbytes.saturating_add(body_len) <= max_queue_bytes
    }

    fn push_back(&mut self, msg: Msg) {
        *self.queued.entry(msg.conv.clone()).or_default() += 1;
        self.qbytes += msg.body.len();
        self.queue.push_back(msg);
    }

    fn push_front_undeliver(&mut self, msg: Msg) {
        self.delivering = None;
        *self.queued.entry(msg.conv.clone()).or_default() += 1;
        self.qbytes += msg.body.len();
        self.queue.push_front(msg);
    }

    fn pop_next(&mut self) -> Option<Msg> {
        if self.delivering.is_some() {
            return None;
        }
        let m = self.queue.pop_front()?;
        if self.queue.is_empty() {
            // 离线攒下的一大批交付完，把峰值时的几百 KiB 空位还掉（`VecDeque` 自己不缩）
            self.queue.shrink_to(16);
        }
        if let Some(q) = self.queued.get_mut(&m.conv) {
            *q -= 1;
            if *q == 0 {
                self.queued.remove(&m.conv);
            }
        }
        self.qbytes -= m.body.len();
        self.delivering = Some(m.conv.clone());
        Some(m)
    }

    fn clear_delivering(&mut self) {
        self.delivering = None;
    }

    fn retain_le_seq(&mut self, conv: &str, max_seq: i64) {
        let mut dropped = 0usize;
        let mut dropped_n = 0usize;
        self.queue.retain(|m| {
            let keep = m.conv != conv || m.seq <= max_seq;
            if !keep {
                dropped += m.body.len();
                dropped_n += 1;
            }
            keep
        });
        if dropped_n > 0
            && let Some(q) = self.queued.get_mut(conv)
        {
            *q = q.saturating_sub(dropped_n);
            if *q == 0 {
                self.queued.remove(conv);
            }
        }
        self.qbytes -= dropped;
    }

    fn drop_conv_for_hold(&mut self, conv: &str, low: &mut i64) {
        let mut dropped = 0usize;
        self.queue.retain(|x| {
            if x.conv == conv {
                *low = (*low).min(x.seq - 1);
                dropped += x.body.len();
                false
            } else {
                true
            }
        });
        self.queued.remove(conv);
        self.qbytes -= dropped;
    }

    fn resume_overflow(&mut self, max_queue: usize, max_queue_bytes: usize) -> Vec<String> {
        debug_assert_eq!(self.queued.values().sum::<usize>(), self.queue.len());
        if self.overflow.is_empty() {
            return Vec::new();
        }
        let low_water = self.queue.len() <= max_queue / 2 && self.qbytes <= max_queue_bytes / 2;
        let has_room =
            self.queue.len() < max_queue && self.qbytes.saturating_add(pa_proto::MAX_BODY.min(max_queue_bytes)) <= max_queue_bytes;
        let resume: Vec<String> = self
            .overflow
            .iter()
            .filter(|c| low_water || (has_room && !self.queued.contains_key(*c) && self.delivering.as_deref() != Some(c.as_str())))
            .cloned()
            .collect();
        for c in &resume {
            self.overflow.remove(c);
        }
        resume
    }
}

/// 单连接双车道交付队列：`sys` 高优车道（名册/配对）优先于 `biz` 普通业务车道，彼此容量与在途槽完全独立。
#[derive(Default)]
pub(crate) struct DeliveryQueues {
    pub(crate) sys: Lane,
    pub(crate) biz: Lane,
}

impl DeliveryQueues {
    fn is_sys(conv: &str) -> bool {
        pa_proto::id::is_sys_conv(conv)
    }

    fn lane(&self, conv: &str) -> &Lane {
        if Self::is_sys(conv) { &self.sys } else { &self.biz }
    }

    fn lane_mut(&mut self, conv: &str) -> &mut Lane {
        if Self::is_sys(conv) { &mut self.sys } else { &mut self.biz }
    }

    pub(crate) fn is_overflow(&self, conv: &str) -> bool {
        self.lane(conv).overflow.contains(conv)
    }

    /// 尝试入队；该车道超限时记入对应 `overflow` 集合并返回 `false`。
    pub(crate) fn push(&mut self, msg: Msg, max_queue: usize, max_queue_bytes: usize) -> bool {
        let lane = self.lane_mut(&msg.conv);
        if !lane.can_fit(msg.body.len(), max_queue, max_queue_bytes) {
            lane.overflow.insert(msg.conv);
            return false;
        }
        lane.push_back(msg);
        true
    }

    /// 高优 `sys` 车道优先出队；两条车道各自维护独立的 `delivering` 槽，互不阻塞。
    pub(crate) fn pop_next(&mut self) -> Option<Msg> {
        if let Some(m) = self.sys.pop_next() {
            return Some(m);
        }
        self.biz.pop_next()
    }

    pub(crate) fn undeliver(&mut self, msg: Msg) {
        self.lane_mut(&msg.conv).push_front_undeliver(msg);
    }

    pub(crate) fn finish_delivering(&mut self, conv: &str) {
        self.lane_mut(conv).clear_delivering();
    }

    pub(crate) fn retain_le_seq(&mut self, conv: &str, max_seq: i64) {
        self.lane_mut(conv).retain_le_seq(conv, max_seq);
    }

    pub(crate) fn drop_conv_for_hold(&mut self, conv: &str, low: &mut i64) {
        self.lane_mut(conv).drop_conv_for_hold(conv, low);
    }

    pub(crate) fn resume_overflow(&mut self, max_queue: usize, max_queue_bytes: usize) -> Vec<String> {
        let mut out = self.sys.resume_overflow(max_queue, max_queue_bytes);
        out.extend(self.biz.resume_overflow(max_queue, max_queue_bytes));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 积压的一大批交付完以后，队列不留着峰值时的空位。
    #[test]
    fn drained_queue_gives_its_memory_back() {
        let mut q = DeliveryQueues::default();
        for seq in 1..=4096 {
            assert!(q.push(Msg { conv: "c".into(), seq, body: vec![0; 8], ..Msg::default() }, 4096, 1 << 20));
        }
        for seq in 1..=4096 {
            assert_eq!(q.pop_next().map(|m| m.seq), Some(seq));
            q.finish_delivering("c");
        }
        let bytes = q.biz.queue.capacity() * size_of::<Msg>();
        assert!(bytes <= 4 << 10, "空队列还占 {bytes} 字节");
    }
}

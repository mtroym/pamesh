//! 控制帧的待发区：CREDIT、CLOSE、RESET、END、CTRL、REJECT 生成后先进这里，排进控制额度时才分配 `seq`。
//!
//! - 按通道合并：每个通道最多一个 CREDIT（`n` 相加）、一个 CLOSE、一个 RESET、一个 REJECT；排了 RESET，这个通道待发的
//!   CREDIT、CLOSE 一起丢掉。END 最多一个。CTRL 最多 16 条，满了丢新的。
//! - REJECT 也放在这里：会话层在交付循环里回的 REJECT 不能等普通额度。它有界：REJECT 分到
//!   `seq` 才算回了，待发的每个都算在「等回应」里，对方最多让 16 个 OPEN 等回应，
//!   第 17 个判违规，所以待发的 REJECT 最多 16 个。
//! - 通道一结束，它在这里剩下的、不用再发的帧都丢掉：本端排了 RESET 就丢
//!   CREDIT、CLOSE；对方的 RESET / REJECT 结束了通道就全丢（[`Pending::drop_channel`]）；两个方向都 CLOSE 了只丢
//!   CREDIT（[`Pending::drop_credit`]），本端的 CLOSE 照发，它分到 `seq` 之前通道还算没结束。
//! - 按进待发区的先后排进额度，合并的帧保留第一次的位置。
//! - 额度满了就在这里等：不丢，也不阻塞调用方（RESET 常在通道句柄 drop 时发，drop 里不能等）。

use bytes::Bytes;
use std::collections::{HashMap, VecDeque};

use crate::consts::PENDING_CTRL_MAX;
use crate::wire::sess::FrameKind;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Key {
    Credit(u32),
    Close(u32),
    Reset(u32),
    Reject(u32),
    End,
    Ctrl(u64),
}

#[derive(Default, Debug)]
pub struct Pending {
    order: VecDeque<Key>,
    credit: HashMap<u32, u32>,
    close: HashMap<u32, Bytes>,
    reset: HashMap<u32, Bytes>,
    reject: HashMap<u32, Bytes>,
    end: Option<Bytes>,
    ctrl: HashMap<u64, Bytes>,
    next_ctrl: u64,
}

/// 从待发区取出来、准备进重传缓冲的一帧。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Out {
    pub kind: FrameKind,
    pub ch: u32,
    pub content: Bytes,
}

impl Pending {
    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.order.len()
    }

    /// CREDIT：同一个通道已经有待发的就把 `n` 加上去，位置不变。
    pub fn credit(&mut self, ch: u32, n: u32) {
        if self.reset.contains_key(&ch) {
            return;
        }
        match self.credit.get_mut(&ch) {
            Some(v) => *v = v.saturating_add(n),
            None => {
                self.credit.insert(ch, n);
                self.order.push_back(Key::Credit(ch));
            }
        }
    }

    /// CLOSE：每个通道最多一个。
    pub fn close(&mut self, ch: u32, reason: Bytes) {
        if self.reset.contains_key(&ch) || self.close.contains_key(&ch) {
            return;
        }
        self.close.insert(ch, reason);
        self.order.push_back(Key::Close(ch));
    }

    /// RESET：吞掉这个通道待发的 CREDIT、CLOSE。
    pub fn reset(&mut self, ch: u32, reason: Bytes) {
        if self.reset.contains_key(&ch) {
            return;
        }
        if self.credit.remove(&ch).is_some() {
            self.order.retain(|k| *k != Key::Credit(ch));
        }
        if self.close.remove(&ch).is_some() {
            self.order.retain(|k| *k != Key::Close(ch));
        }
        self.reset.insert(ch, reason);
        self.order.push_back(Key::Reset(ch));
    }

    /// 有待发的 CLOSE、RESET 或 REJECT 的通道（还没进重传缓冲）。对方要等收到它们才算这个通道结束，所以本端数
    /// 「自己开的、没结束的通道」和「对方开的、没结束的通道」时都要算上。
    /// 按通道号去重（RESET 会吞掉 CLOSE，但 CLOSE 和 REJECT 理论上可以并存）。
    pub fn ending_channels(&self) -> impl Iterator<Item = u32> + use<> {
        let set: std::collections::BTreeSet<u32> = self.close.keys().chain(self.reset.keys()).chain(self.reject.keys()).copied().collect();
        set.into_iter()
    }

    /// REJECT（回对方的 OPEN）：每个通道最多一个，不丢、不合并。
    pub fn reject(&mut self, ch: u32, reason: Bytes) {
        if self.reject.contains_key(&ch) {
            return;
        }
        self.reject.insert(ch, reason);
        self.order.push_back(Key::Reject(ch));
    }

    /// 对方 RESET 了这个通道：它在待发区里剩下的帧（CREDIT、CLOSE、RESET、REJECT）都不用发了（对方收到也只是丢掉）。
    pub fn drop_channel(&mut self, ch: u32) {
        let a = self.credit.remove(&ch).is_some();
        let b = self.close.remove(&ch).is_some();
        let c = self.reset.remove(&ch).is_some();
        let d = self.reject.remove(&ch).is_some();
        if a || b || c || d {
            self.order.retain(|k| !matches!(k, Key::Credit(x) | Key::Close(x) | Key::Reset(x) | Key::Reject(x) if *x == ch));
        }
    }

    /// 通道两个方向都 CLOSE 了（正常结束）：待发的 CREDIT 不用发了。本端的 CLOSE 留着：
    /// 它分到 `seq` 之前这个通道还算没结束。
    pub fn drop_credit(&mut self, ch: u32) {
        if self.credit.remove(&ch).is_some() {
            self.order.retain(|k| *k != Key::Credit(ch));
        }
    }

    /// 待发的 REJECT 有几个（「等回应的 OPEN」的计数用）。
    pub fn rejects(&self) -> usize {
        self.reject.len()
    }

    /// END：最多一个。
    pub fn end(&mut self, reason: Bytes) {
        if self.end.is_none() {
            self.end = Some(reason);
            self.order.push_back(Key::End);
        }
    }

    /// CTRL：最多 16 条，满了丢新的（返回 false，调用方记日志）。
    pub fn ctrl(&mut self, json: Bytes) -> bool {
        if self.ctrl.len() >= PENDING_CTRL_MAX {
            return false;
        }
        let id = self.next_ctrl;
        self.next_ctrl += 1;
        self.ctrl.insert(id, json);
        self.order.push_back(Key::Ctrl(id));
        true
    }

    /// 进入结束中：丢掉待发的 CREDIT、CLOSE、CTRL（结束流程第 2 步「不再发 OPEN、ACCEPT、DATA、CREDIT、CLOSE、CTRL」；
    /// 等着的 ACCEPT 不在待发区里，由 `Core::enter_closing` 撤掉）。RESET、REJECT 留着（同一步「REJECT、RESET、END
    /// 照发」）：REJECT 回的是对方在等回应的 OPEN，REJECT `closing` 就是结束中生成的。
    pub fn drop_for_closing(&mut self) {
        self.credit.clear();
        self.close.clear();
        self.ctrl.clear();
        self.order.retain(|k| matches!(k, Key::Reset(_) | Key::Reject(_) | Key::End));
    }

    /// 看排在最前面的一帧（不取走）。
    pub fn front(&self) -> Option<Out> {
        let k = *self.order.front()?;
        Some(self.build(k))
    }

    /// 取走排在最前面的一帧。
    pub fn pop(&mut self) -> Option<Out> {
        let k = self.order.pop_front()?;
        let out = self.build(k);
        match k {
            Key::Credit(ch) => {
                self.credit.remove(&ch);
            }
            Key::Close(ch) => {
                self.close.remove(&ch);
            }
            Key::Reset(ch) => {
                self.reset.remove(&ch);
            }
            Key::Reject(ch) => {
                self.reject.remove(&ch);
            }
            Key::End => self.end = None,
            Key::Ctrl(id) => {
                self.ctrl.remove(&id);
            }
        }
        Some(out)
    }

    fn build(&self, k: Key) -> Out {
        match k {
            Key::Credit(ch) => Out { kind: FrameKind::Credit, ch, content: Bytes::copy_from_slice(&self.credit[&ch].to_be_bytes()) },
            Key::Close(ch) => Out { kind: FrameKind::Close, ch, content: self.close[&ch].clone() },
            Key::Reset(ch) => Out { kind: FrameKind::Reset, ch, content: self.reset[&ch].clone() },
            Key::Reject(ch) => Out { kind: FrameKind::Reject, ch, content: self.reject[&ch].clone() },
            Key::End => Out { kind: FrameKind::End, ch: 0, content: self.end.clone().unwrap_or_default() },
            Key::Ctrl(id) => Out { kind: FrameKind::Ctrl, ch: 0, content: self.ctrl[&id].clone() },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credit_merges_in_place() {
        let mut p = Pending::default();
        p.credit(1, 10);
        p.close(3, Bytes::new());
        p.credit(1, 5);
        let a = p.pop().unwrap();
        assert_eq!((a.kind, a.ch, &a.content[..]), (FrameKind::Credit, 1, &15u32.to_be_bytes()[..]));
        assert_eq!(p.pop().unwrap().kind, FrameKind::Close);
        assert!(p.pop().is_none());
    }

    #[test]
    fn reset_swallows_credit_and_close() {
        let mut p = Pending::default();
        p.credit(1, 10);
        p.close(1, Bytes::new());
        p.credit(2, 1);
        p.reset(1, Bytes::from_static(b"x"));
        // 之后同一通道的 CREDIT / CLOSE / RESET 都不再进
        p.credit(1, 3);
        p.close(1, Bytes::new());
        p.reset(1, Bytes::new());
        let v: Vec<_> = std::iter::from_fn(|| p.pop()).map(|o| (o.kind, o.ch)).collect();
        assert_eq!(v, vec![(FrameKind::Credit, 2), (FrameKind::Reset, 1)]);
    }

    #[test]
    fn reject_one_per_channel_and_dropped_by_peer_reset() {
        let mut p = Pending::default();
        p.reject(5, Bytes::from_static(b"nosvc"));
        p.reject(5, Bytes::from_static(b"limit"));
        p.reject(7, Bytes::from_static(b"closing"));
        assert_eq!(p.rejects(), 2);
        p.credit(7, 1);
        p.close(7, Bytes::new());
        p.credit(9, 1);
        p.drop_channel(7);
        assert_eq!(p.ending_channels().collect::<Vec<_>>(), vec![5]);
        assert_eq!(p.pop().map(|o| (o.kind, o.ch)), Some((FrameKind::Reject, 5)));
        p.reject(5, Bytes::from_static(b"nosvc"));
        // 结束中也留着
        p.drop_for_closing();
        let v: Vec<_> = std::iter::from_fn(|| p.pop()).map(|o| (o.kind, o.ch, o.content)).collect();
        assert_eq!(v, vec![(FrameKind::Reject, 5, Bytes::from_static(b"nosvc"))]);
    }

    #[test]
    fn ctrl_cap_and_end_once() {
        let mut p = Pending::default();
        for _ in 0..16 {
            assert!(p.ctrl(Bytes::from_static(b"{}")));
        }
        assert!(!p.ctrl(Bytes::from_static(b"{}")));
        p.end(Bytes::from_static(b"a"));
        p.end(Bytes::from_static(b"b"));
        assert_eq!(p.len(), 17);
        p.drop_for_closing();
        let o = p.pop().unwrap();
        assert_eq!((o.kind, &o.content[..]), (FrameKind::End, &b"a"[..]));
        assert!(p.is_empty());
    }
}

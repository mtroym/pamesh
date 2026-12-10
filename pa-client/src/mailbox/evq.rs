//! 交给上层的事件队列（[`super::Streams::events`]）的发送端：连接生命周期事件（各段会话的 welcome、连接层的 `Up` /
//! `Down` / `AllFailed`）和两种要上层当场处理的记录（`Note::CursorAhead`、`Note::HubLost`）不会被普通事件（`Probe`、
//! 别的 `Note` 等）挤掉（后两种以前算普通事件，会被挤掉）。
//!
//! - 队列有空位：照常 `try_send`，先后不变；
//! - 队列满了：生命周期事件进积压（按到达先后），普通事件丢掉（`Stats::event_drops`）；积压不空时后来的普通事件也直接丢，
//!   不插到积压前面去，所以上层读到的事件先后和发生的先后一致，只是少了一些普通事件；
//! - 驱动用 [`EventOut::sender`] 的 `reserve` 等出空位，每腾出一个就按序补发积压（[`EventOut::send_permit`]）；
//! - 积压上限 [`LIFECYCLE_BACKLOG`] 条：上层一直不读、积压满了才丢最老的那条（也记 `event_drops`）。上层（共享名册的
//!   适配层）对「丢了某个生命周期事件」本来就按 fail-closed 处理，丢最老的保住的是最近几段会话的事件；
//! - 上层丢掉了接收端：积压清空，以后什么都不送。

use std::collections::VecDeque;

use tokio::sync::mpsc::{self, error::TrySendError};

use super::{ClientEvent, Note};
use crate::conn::Event;

/// 生命周期事件积压的上限（和事件队列一样长）。
pub(super) const LIFECYCLE_BACKLOG: usize = 1024;

/// 不能丢的事件，不让普通事件挤掉：
/// - 会话生命周期事件（welcome、`Up`、`Down`、`AllFailed`）：共享名册按会话号排它们的先后，丢了就要按 fail-closed 处理；
/// - `Note::CursorAhead`：Hub 上的会话比本地游标短（Hub 丢过数据），名册据此开始影子重放、查在线回滚；丢了就查不到；
/// - `Note::HubLost`：Hub 收下过的消息不见了，上层（比如网页端）据此把名册标成过期；丢了就一直当成新鲜的。
///
/// 后两种都很少（Hub 丢数据、恢复备份时才有），放进积压不会挤占生命周期事件的上限。
pub(super) fn is_lifecycle(e: &ClientEvent) -> bool {
    matches!(
        e,
        ClientEvent::Welcome(_)
            | ClientEvent::Conn(Event::Up { .. } | Event::Down { .. } | Event::AllFailed)
            | ClientEvent::Note(Note::CursorAhead { .. } | Note::HubLost { .. })
    )
}

pub(super) struct EventOut {
    tx: mpsc::Sender<ClientEvent>,
    backlog: VecDeque<ClientEvent>,
    cap: usize,
}

impl EventOut {
    pub(super) fn new(tx: mpsc::Sender<ClientEvent>) -> EventOut {
        EventOut::with_cap(tx, LIFECYCLE_BACKLOG)
    }

    pub(super) fn with_cap(tx: mpsc::Sender<ClientEvent>, cap: usize) -> EventOut {
        EventOut { tx, backlog: VecDeque::new(), cap: cap.max(1) }
    }

    /// 送一条事件，返回丢掉了几条（调用方记进 `event_drops`）。
    pub(super) fn emit(&mut self, e: ClientEvent) -> u64 {
        self.flush();
        let lifecycle = is_lifecycle(&e);
        if !self.backlog.is_empty() {
            return if lifecycle { self.push(e) } else { 1 };
        }
        match self.tx.try_send(e) {
            Ok(()) => 0,
            Err(TrySendError::Full(e)) if lifecycle => self.push(e),
            Err(TrySendError::Full(_) | TrySendError::Closed(_)) => 1,
        }
    }

    fn push(&mut self, e: ClientEvent) -> u64 {
        if self.tx.is_closed() {
            self.backlog.clear();
            return 1;
        }
        self.backlog.push_back(e);
        let mut dropped = 0;
        while self.backlog.len() > self.cap {
            self.backlog.pop_front();
            dropped += 1;
        }
        dropped
    }

    /// 有空位就按序补发积压（不等）。
    pub(super) fn flush(&mut self) {
        while let Some(e) = self.backlog.pop_front() {
            match self.tx.try_send(e) {
                Ok(()) => {}
                Err(TrySendError::Full(e)) => {
                    self.backlog.push_front(e);
                    return;
                }
                Err(TrySendError::Closed(_)) => {
                    self.backlog.clear();
                    return;
                }
            }
        }
    }

    /// 积压里还有没送出去的。
    pub(super) fn backlogged(&self) -> bool {
        !self.backlog.is_empty()
    }

    /// 给驱动 `reserve_owned` 等空位用（不借用 `self`，驱动的其他分支照常拿 `&mut self`）。
    pub(super) fn sender(&self) -> mpsc::Sender<ClientEvent> {
        self.tx.clone()
    }

    /// `reserve` 拿到了一个空位：送积压里最老的那条，再把还能放下的按序补上。
    pub(super) fn send_permit(&mut self, permit: mpsc::OwnedPermit<ClientEvent>) {
        if let Some(e) = self.backlog.pop_front() {
            let _ = permit.send(e);
        }
        self.flush();
    }

    /// 上层丢掉了接收端（`reserve` 报错）：积压没人要了。
    pub(super) fn closed(&mut self) {
        self.backlog.clear();
    }
}

#[cfg(test)]
#[path = "evq_tests.rs"]
mod tests;

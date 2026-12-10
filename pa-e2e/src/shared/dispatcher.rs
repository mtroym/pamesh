//! 锁外事件派发器：供 `SharedRoster` 与 `MemberSession` 共用，放开状态锁后再顺序调用外部 `EventSink`，
//! 避免回调内重入造成同线程死锁，并以 `catch_unwind` 隔离回调 panic 防止状态锁中毒。

use std::collections::VecDeque;
use std::panic::{self, AssertUnwindSafe};
use std::sync::{Mutex, TryLockError};

use crate::session_types::{Error, Event, EventSink};

/// 锁外事件派发器：把锁内产出的事件排队，放开状态锁后再顺序调用外部 `EventSink`，
/// 避免回调内重入 `SharedRoster` / `MemberSession` 造成同线程死锁，并 `catch_unwind` 隔离回调 panic 防锁中毒。
pub(crate) struct EventDispatcher {
    queue: Mutex<VecDeque<Event>>,
    sink: Mutex<Option<EventSink>>,
}

impl EventDispatcher {
    pub(crate) fn new(sink: Option<EventSink>) -> Self {
        Self { queue: Mutex::new(VecDeque::new()), sink: Mutex::new(sink) }
    }

    fn drain_locked(queue: &Mutex<VecDeque<Event>>, sink: &mut Option<EventSink>) {
        loop {
            let ev = match queue.lock() {
                Ok(mut q) => q.pop_front(),
                Err(_) => return,
            };
            let Some(ev) = ev else { break };
            if let Some(f) = sink.as_mut() {
                let _ = panic::catch_unwind(AssertUnwindSafe(|| f(&ev)));
            }
        }
    }

    fn drain(&self) {
        loop {
            let empty = match self.queue.lock() {
                Ok(q) => q.is_empty(),
                Err(_) => return,
            };
            if empty {
                return;
            }
            let mut sink = match self.sink.try_lock() {
                Ok(s) => s,
                Err(TryLockError::WouldBlock | TryLockError::Poisoned(_)) => return,
            };
            Self::drain_locked(&self.queue, &mut sink);
        }
    }

    pub(crate) fn dispatch(&self, evs: Vec<Event>) {
        if evs.is_empty() {
            return;
        }
        {
            let Ok(mut q) = self.queue.lock() else { return };
            q.extend(evs);
        }
        self.drain();
    }

    pub(crate) fn replace(&self, sink: Option<EventSink>) -> Result<Option<EventSink>, Error> {
        let old = {
            let mut s = self.sink.lock().map_err(|_| Error::Poisoned)?;
            let old = std::mem::replace(&mut *s, sink);
            Self::drain_locked(&self.queue, &mut s);
            old
        };
        self.drain();
        Ok(old)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Barrier, Mutex};

    use super::*;

    #[test]
    fn replace_drains_concurrently_enqueued_events() {
        let disp = Arc::new(EventDispatcher::new(None));
        let received = Arc::new(Mutex::new(Vec::<String>::new()));

        // 模拟 replace() 持 self.sink 锁期间，另一线程调用 dispatch() 因 try_lock WouldBlock 提前返回
        let sink_locked = Arc::new(Barrier::new(2));
        let enqueued = Arc::new(Barrier::new(2));

        let d_hold = disp.clone();
        let b1 = sink_locked.clone();
        let b2 = enqueued.clone();
        let holder = std::thread::spawn(move || {
            let _guard = d_hold.sink.lock().unwrap();
            b1.wait();
            b2.wait();
        });

        sink_locked.wait();
        // 此时 self.sink 被锁住，dispatch 只入队并直接返回
        disp.dispatch(vec![Event::HubNoHeads]);
        enqueued.wait();
        holder.join().unwrap();

        // replace 换上新回调时必须主动排空积压队列，不丢失事件
        let recv_clone = received.clone();
        disp.replace(Some(Box::new(move |ev| {
            recv_clone.lock().unwrap().push(ev.name().to_owned());
        })))
        .unwrap();

        assert_eq!(received.lock().unwrap().as_slice(), ["e2e_hub_no_heads"]);
    }
}

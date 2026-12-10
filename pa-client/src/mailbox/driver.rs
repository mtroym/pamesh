//! 信箱客户端后台驱动任务：统一串行推进状态机、连接收发、消息交付与阻塞落盘。

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pa_proto::{Up, up};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::evq::EventOut;
use super::machine::{Core, ReqKind};
use super::state;
use super::types::Outcome;
use super::{ClientEvent, Cmd, Delivery, LinkError, Note, PublishError, Published, Sig, SubscribeError};
use crate::conn::{Conn, Event, Incoming, SendError};

/// 状态文件写失败后隔多久再试。
const SAVE_RETRY: Duration = Duration::from_secs(1);
/// 会话写队列满（`SendError::Busy`）时控制帧隔多久重发一次。
const OUT_RETRY: Duration = Duration::from_millis(50);

/// 等出箱落盘的一次 publish：(版本, mid, 回复)。
pub(super) type Waiter = (u64, String, oneshot::Sender<Result<Published, PublishError>>);

/// 一次落盘的结果。
struct Saved {
    ver: u64,
    /// 这次写进去的消息体
    bodies: Vec<String>,
    /// 这次要删的消息体（失败时还给状态机，下次再删）
    garbage: Vec<String>,
    r: std::io::Result<Option<String>>,
}

pub(super) struct SaveTask {
    ver: u64,
    garbage: Vec<String>,
    handle: JoinHandle<Saved>,
}

/// 在阻塞线程上落一次盘（编码、写盘都在这里，不占着状态机的锁）。`lock` 是状态文件的锁，写完才放掉这一份。
fn spawn_save(path: PathBuf, job: state::Save, lock: Option<Arc<std::fs::File>>) -> SaveTask {
    let ver = job.ver;
    let garbage_backup = job.garbage.clone();
    let handle = tokio::task::spawn_blocking(move || {
        let r = state::save(&path, &job);
        drop(lock);
        Saved { ver: job.ver, bodies: job.bodies.into_iter().map(|(k, _)| k).collect(), garbage: job.garbage, r }
    });
    SaveTask { ver, garbage: garbage_backup, handle }
}

async fn finish_save(t: SaveTask) -> Saved {
    match t.handle.await {
        Ok(s) => s,
        Err(e) => {
            Saved {
                ver: t.ver, bodies: Vec::new(), garbage: t.garbage, r: Err(std::io::Error::other(format!("落盘任务异常退出：{e}")))
            }
        }
    }
}

pub(super) struct Driver {
    pub(super) core: Arc<Mutex<Core>>,
    pub(super) conn: Conn,
    pub(super) state_path: Option<PathBuf>,
    /// 状态文件的锁：驱动结束时随它一起放掉
    pub(super) lock: Option<Arc<std::fs::File>>,
    /// 交给上层的事件（连接生命周期事件不会被普通事件挤掉，见 `evq`）
    pub(super) ev: EventOut,
    pub(super) sigs: mpsc::Sender<Sig>,
    pub(super) inbox: mpsc::Sender<Delivery>,
    pub(super) done_tx: mpsc::UnboundedSender<Outcome>,
    pub(super) outbox_space: Arc<tokio::sync::Notify>,
    /// 等出箱落盘的 publish：(版本, mid, 回复)
    pub(super) waiters: Vec<Waiter>,
    pub(super) saving: Option<SaveTask>,
    /// 上次写失败了：这之前不再写
    pub(super) save_after: Option<Instant>,
    pub(super) last_err: Option<String>,
    /// 已经报过一次 `Note::DirSyncUnsupported`
    pub(super) sync_dir_noted: bool,
    /// 上层丢掉了 Inbox（已经记过 `Note::InboxClosed`）
    pub(super) inbox_gone: bool,
    pub(super) tick: Duration,
    #[cfg(test)]
    pub(super) panic_on_next_cmd: Arc<std::sync::atomic::AtomicBool>,
}

/// 等一个可能没有的落盘任务（没有时永远不完成；取消安全：没完成前不能把 `SaveTask` 从 `Option` 里拿走；panic 时转成 `SaveErr` 而不连带杀掉驱动）。
async fn join_save(h: &mut Option<SaveTask>) -> Saved {
    let res = match h.as_mut() {
        Some(t) => (&mut t.handle).await,
        None => std::future::pending().await,
    };
    let t = h.take().expect("落盘任务已完成");
    match res {
        Ok(s) => s,
        Err(e) => {
            Saved {
                ver: t.ver, bodies: Vec::new(), garbage: t.garbage, r: Err(std::io::Error::other(format!("落盘任务异常退出：{e}")))
            }
        }
    }
}

impl Driver {
    pub(super) async fn run(
        mut self,
        mut cmds: mpsc::UnboundedReceiver<Cmd>,
        mut incoming: mpsc::Receiver<Incoming>,
        mut done: mpsc::UnboundedReceiver<Outcome>,
    ) {
        let mut next_tick = Instant::now() + self.tick;
        let mut ticked = true;
        let closing = loop {
            let Ok(wake) = self.flush(ticked) else {
                break None;
            };
            ticked = false;
            let mut at = next_tick;
            if let Some(w) = wake {
                at = at.min(w.into());
            }
            if self.saving.is_none()
                && let Some(t) = self.save_after
            {
                at = at.min(t);
            }
            tokio::select! {
                c = cmds.recv() => match c {
                    Some(Cmd::Close { tx }) => break Some(tx),
                    None => break None,
                    Some(c) => if !self.on_cmd(c) { break None; },
                },
                i = incoming.recv() => match i {
                    Some(i) => if !self.on_incoming(i) { break None; },
                    None => break None,
                },
                Some(o) = done.recv() => if !self.on_done(o) { break None; },
                r = join_save(&mut self.saving), if self.saving.is_some() => if !self.on_saved(r) { break None; },
                // 事件队列满时积压的生命周期事件：上层读走一条就补发一条
                p = self.ev.sender().reserve_owned(), if self.ev.backlogged() => match p {
                    Ok(p) => self.ev.send_permit(p),
                    Err(_) => self.ev.closed(),
                },
                _ = tokio::time::sleep_until(at) => {
                    if Instant::now() >= next_tick {
                        next_tick = Instant::now() + self.tick;
                        ticked = true;
                    }
                }
            }
        };
        self.shutdown(&mut incoming, &mut done).await;
        if let Some(tx) = closing {
            let _ = tx.send(self.last_err.take().map_or(Ok(()), Err));
        }
    }

    fn on_cmd(&mut self, c: Cmd) -> bool {
        #[cfg(test)]
        if self.panic_on_next_cmd.swap(false, std::sync::atomic::Ordering::SeqCst) {
            panic!("injected driver panic");
        }
        let Ok(mut core) = self.core.lock() else {
            match c {
                Cmd::Publish { tx, .. } => {
                    let _ = tx.send(Err(PublishError::Closed));
                }
                Cmd::Subscribe { tx, .. } => {
                    let _ = tx.send(Err(SubscribeError::Closed));
                }
                Cmd::Who { tx } | Cmd::Sig { tx, .. } => {
                    let _ = tx.send(Err(LinkError::Closed));
                }
                Cmd::Close { .. } => unreachable!("在 run 里处理"),
            }
            self.last_err = Some("信箱状态机锁已中毒（fail-closed）".into());
            return false;
        };
        match c {
            Cmd::Publish { conv, body, tx } => match core.publish(&conv, body) {
                Ok((mid, v)) if core.cfg.persist => self.waiters.push((v, mid, tx)),
                Ok((mid, _)) => {
                    let _ = tx.send(Ok(Published { mid, durable: false }));
                }
                Err(e) => {
                    let _ = tx.send(Err(e));
                }
            },
            Cmd::Subscribe { conv, replay, tx } => {
                let r = if replay { core.subscribe_replay(&conv) } else { core.subscribe(&conv) };
                let _ = tx.send(r);
            }
            Cmd::Who { tx } => {
                let rq = core.next_rq('w');
                match self.conn.send_cap(pa_proto::CAP_SIG, Up::Who(up::Who { rq: rq.clone() }).to_text()) {
                    Ok(s) => core.await_reply(rq, ReqKind::Who, s, tx),
                    Err(e) => {
                        let _ = tx.send(Err(e.into()));
                    }
                }
            }
            Cmd::Sig { to, body, tx } => {
                let rq = core.next_rq('s');
                match self.conn.send_cap(pa_proto::CAP_SIG, Up::Sig(up::Sig { rq: rq.clone(), to, body }).to_text()) {
                    Ok(s) => core.await_reply(rq, ReqKind::Sig, s, tx),
                    Err(e) => {
                        let _ = tx.send(Err(e.into()));
                    }
                }
            }
            Cmd::Close { .. } => unreachable!("在 run 里处理"),
        }
        true
    }

    fn on_incoming(&mut self, i: Incoming) -> bool {
        let now = std::time::Instant::now();
        let Ok(mut core) = self.core.lock() else {
            self.last_err = Some("信箱状态机锁已中毒（fail-closed）".into());
            return false;
        };
        match i {
            Incoming::Frame { session, path, text } => core.on_frame(session, &path, &text, now),
            Incoming::Event(e) => {
                match &e {
                    Event::Up { .. } => core.on_up(),
                    Event::Down { session, .. } => core.on_down(*session),
                    _ => {}
                }
                core.stats.event_drops += self.ev.emit(ClientEvent::Conn(e));
            }
        }
        true
    }

    fn on_done(&mut self, o: Outcome) -> bool {
        let now = std::time::Instant::now();
        let Ok(mut core) = self.core.lock() else {
            self.last_err = Some("信箱状态机锁已中毒（fail-closed）".into());
            return false;
        };
        core.delivered(&o.conv, o.seq, o.ep, o.how, now);
        true
    }

    fn on_saved(&mut self, s: Saved) -> bool {
        let Ok(mut core) = self.core.lock() else {
            for (_, _, tx) in std::mem::take(&mut self.waiters) {
                let _ = tx.send(Err(PublishError::Closed));
            }
            self.last_err = Some("信箱状态机锁已中毒（fail-closed）".into());
            return false;
        };
        let v = s.ver;
        let durable = match s.r {
            Ok(unsupported) => {
                if let Some(err) = unsupported
                    && !self.sync_dir_noted
                {
                    self.sync_dir_noted = true;
                    core.notes.push(Note::DirSyncUnsupported { err });
                }
                core.saved(v, &s.bodies);
                self.save_after = None;
                self.last_err = None;
                true
            }
            Err(e) => {
                core.save_failed(s.garbage);
                let err = e.to_string();
                core.stats.save_errs += 1;
                core.notes.push(Note::SaveErr { err: err.clone() });
                self.save_after = Some(Instant::now() + SAVE_RETRY);
                self.last_err = Some(err);
                false
            }
        };
        let (done, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut self.waiters).into_iter().partition(|w| w.0 <= v);
        self.waiters = keep;
        // 写失败也回 Ok：这条已经在出箱里，照样会发（编号落了盘才发，见 `Core::due`）。回 Err 的话调用方会再 publish 一次，
        // 换了 mid，Hub 不去重，对方收到两条
        for (_, mid, tx) in done {
            let _ = tx.send(Ok(Published { mid, durable }));
        }
        true
    }

    /// 把状态机攒下的东西送出去：控制帧、到点的 pub、事件、信令、下一条交付、落盘。返回状态机下一个到点的时刻。
    fn flush(&mut self, ticked: bool) -> Result<Option<std::time::Instant>, ()> {
        let now = std::time::Instant::now();
        let Ok(mut core) = self.core.lock() else {
            self.last_err = Some("信箱状态机锁已中毒（fail-closed）".into());
            return Err(());
        };
        if let Some(bad) = core.bad_session.take()
            && self.conn.current().is_some_and(|c| c.session == bad)
        {
            self.conn.reconnect();
        }
        if std::mem::take(&mut core.freed) {
            self.outbox_space.notify_waiters();
        }
        let mut wake = core.release(now);
        let mut out = std::mem::take(&mut core.out).into_iter();
        while let Some(f) = out.next() {
            match self.conn.send(f.clone()) {
                Ok(_) => {}
                // 写队列满时把控制帧留回 core.out，稍后再试；只有真没连上时才丢（下次 on_up 会重发所有订阅、清 last_q）
                Err(SendError::Busy) => {
                    core.out.push(f);
                    core.out.extend(out);
                    let retry_at = now + OUT_RETRY;
                    wake = Some(wake.map_or(retry_at, |w| w.min(retry_at)));
                    break;
                }
                Err(SendError::NotConnected | SendError::NoCap) => break,
            }
        }
        if core.out.is_empty() && (std::mem::take(&mut core.kick) || ticked) {
            let mut due = core.due(now).into_iter();
            while let Some((mid, f)) = due.next() {
                if self.conn.send(f).is_err() {
                    let mut back = vec![mid];
                    back.extend(due.map(|(m, _)| m));
                    core.unsend(&back);
                    break;
                }
            }
        }
        let evs = std::mem::take(&mut core.welcomes)
            .into_iter()
            .map(ClientEvent::Welcome)
            .chain(std::mem::take(&mut core.notes).into_iter().map(ClientEvent::Note))
            .collect::<Vec<_>>();
        for e in evs {
            core.stats.event_drops += self.ev.emit(e);
        }
        for s in std::mem::take(&mut core.sigs) {
            core.stats.sigs += 1;
            let from = s.from.clone();
            match self.sigs.try_send(s) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    core.stats.sig_drops += 1;
                    core.stats.event_drops += self.ev.emit(ClientEvent::Note(Note::SigDrop { from }));
                }
                Err(mpsc::error::TrySendError::Closed(_)) => core.stats.sig_drops += 1,
            }
        }
        if self.inbox.is_closed() {
            // 没人收了：不再交付，游标不动（不能替上层 ack）。收下的留在交付队列里，满了暂停那个 conv
            if !self.inbox_gone {
                self.inbox_gone = true;
                core.stats.event_drops += self.ev.emit(ClientEvent::Note(Note::InboxClosed));
            }
        } else {
            // 双车道纵深防御：sys_delivering 与 biz_delivering 各占 1 个槽（inbox 容量为 2），sys 优先出队
            while let Some((msg, ep, attempt)) = core.next_delivery() {
                let d = Delivery { msg, ep, attempt, done: Some(self.done_tx.clone()) };
                match self.inbox.try_send(d) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(mut d) | mpsc::error::TrySendError::Closed(mut d)) => {
                        d.done = None;
                        core.undeliver(std::mem::take(&mut d.msg));
                        break;
                    }
                }
            }
        }
        if let Some(path) = &self.state_path
            && self.saving.is_none()
            && self.save_after.is_none_or(|t| Instant::now() >= t)
        {
            self.save_after = None;
            if let Some(job) = core.snapshot() {
                self.saving = Some(spawn_save(path.clone(), job, self.lock.clone()));
            }
        }
        Ok(wake)
    }

    /// 停：关连接层（期间照样处理它交上来的帧和事件，免得它等着往满了的队列里塞），把已经回来的交付结果记上（停之前 ack
    /// 的也落盘），等在写的状态文件，再写最后一次。
    async fn shutdown(&mut self, incoming: &mut mpsc::Receiver<Incoming>, done: &mut mpsc::UnboundedReceiver<Outcome>) {
        let conn = self.conn.clone();
        let sd = conn.shutdown();
        tokio::pin!(sd);
        loop {
            tokio::select! {
                _ = &mut sd => break,
                i = incoming.recv() => match i {
                    Some(i) => {
                        let _ = self.on_incoming(i);
                    }
                    None => {
                        sd.as_mut().await;
                        break;
                    }
                },
            }
        }
        while let Ok(i) = incoming.try_recv() {
            let _ = self.on_incoming(i);
        }
        while let Ok(o) = done.try_recv() {
            let _ = self.on_done(o);
        }
        if let Ok(mut core) = self.core.lock() {
            core.fail_pending();
        }
        if let Some(t) = self.saving.take() {
            let r = finish_save(t).await;
            let _ = self.on_saved(r);
        }
        if let Some(path) = self.state_path.clone() {
            let job = self.core.lock().ok().and_then(|mut core| core.snapshot());
            if let Some(job) = job {
                let r = finish_save(spawn_save(path, job, self.lock.clone())).await;
                let _ = self.on_saved(r);
            }
        }
        // 上面最后那次落盘（不管成没成）已经回过所有在等的，这里一般是空的。若锁未中毒且已进出箱仍回 Ok，锁中毒时 fail-closed 回 Closed
        let poisoned = self.core.is_poisoned();
        for (_, mid, tx) in std::mem::take(&mut self.waiters) {
            let res = if poisoned { Err(PublishError::Closed) } else { Ok(Published { mid, durable: false }) };
            let _ = tx.send(res);
        }
        // 最后的事件（落盘失败之类）；积压的生命周期事件尽量送出去（不等，上层不读也不卡停机）
        if let Ok(mut core) = self.core.lock() {
            for n in std::mem::take(&mut core.notes) {
                core.stats.event_drops += self.ev.emit(ClientEvent::Note(n));
            }
        }
        self.ev.flush();
    }
}

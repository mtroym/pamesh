//! 信箱客户端：在连接层（`conn`）上跑 `/hub` 的信箱协议（`docs/specs/hub-protocol.md` §4），给上层「不丢、不重、按序」的收发。
//!
//! - **发**：`publish` 放进出箱就返回 `Ok(Published)`（配了状态文件时，等出箱落了盘才返回）；之后在后台按 cseq 逐条发、
//!   超时重发、换会话从头重发，直到 Hub ack。Hub 按 `(cid, mid)` 去重，所以重发不会重。出箱有条数和字节上限
//!   （`Config::max_outbox`、`max_outbox_bytes`），满了 `publish` 返回 `Full`。**`publish` 返回 `Ok` 时这条已经进了出箱，
//!   不要再发**（再发是新的 mid，Hub 不去重）；状态文件写失败时也是 `Ok`，只是 [`Published::durable`] 为假，这时
//!   要等落盘成功才发（见 `durable` 的文档）。返回 `Err` 时这条没进出箱，可以重发，例外见 [`PublishError::Closed`]
//!   （runtime 停掉、驱动 panic）。publish 的 future 被 `timeout` / `select!` 取消（超时）时**不知道**这条进没进出箱，
//!   不要据此重发。
//! - **收**：订阅的 conv 按 seq 逐条交给 `Inbox`，交付方 `Delivery::ack` 之后游标才前进（落盘）；重启后从游标处续收。
//!   同一时刻只交出一条，交付方处理完（ack / retry / 丢掉）才给下一条。没 ack 就丢掉（处理被取消、超时、panic）等于
//!   retry；丢掉整个 `Inbox` 以后不再交付，游标停住。交付是「至少一次」：崩溃、换会话、retry 都可能让同一条再来一次，
//!   按 `(conv, seq)` 去重是交付方的事。retry 没有次数上限：每次都失败的那条会一直重投、卡住这个 conv，
//!   [`Delivery::attempt`] 给出本进程里第几次交付，到上限跳过还是转进死信由交付方决定（写法见 [`Delivery`]）。
//! - **在线和信令**：Hub 在 welcome 里通告了 `sig` 才发 `who` / `sig`；`Config::signals` 打开时 hello 带 `caps:["sig"]`、
//!   收别人发来的信令（`Streams::signals`）。Relay 的拨号见 `relay` 模块，`Client::relay` 用当前会话的路径去连。
//!
//! 同一个状态文件同一时刻只能给一个 `Client` 实例用：`start` 对 `<state_path>.lock` 加排他锁，拿不到最多再等
//! 200 毫秒，还拿不到就返回 `StartError`（`is_locked()` 为真）；驱动结束（含停机时最后那次落盘）才放锁。所以丢掉旧句柄
//! 以后要先 `close().await` 完再起新的，不然新的可能起不来（旧驱动还在收尾）。交给别处的克隆也是句柄（比如交给网关的信令
//! 句柄，网关拿着它直到那个本地身份彻底没了）：只丢自己手里那份，驱动不停、锁不放，要停一律 `close().await`
//! （任意一份克隆都行）。**锁被占可能是暂时的**：`close().await` 完了
//! 也可能，本进程里别的线程刚 fork 出子进程、还没 exec 的那一下，子进程也拿着这把锁；`is_locked()` 的调用方应该重试，
//! 重试之间要 await（让出），不然没 close 的旧驱动收不了尾（见 [`StartError::is_locked`]）。
//! 消息体是不透明的字节，端到端加密在上面一层做。
//!
//! 内部：一个驱动任务独占状态机（`machine`），连接层的帧和事件、上层的操作（命令）、交付的结果、落盘的结果都在这个任务里
//! 依次处理，所以「发出 who 时登记等回复」和「收到回复」不会乱序。落盘在阻塞线程上做，同一时刻最多一次：锁里只拷元数据
//! 和还没写过的消息体的引用，编码和写盘都在锁外（`state`：元数据整份重写，消息体每条只写一次）。

mod driver;
mod evq;
mod machine;
mod queues;
mod state;
mod types;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

pub use pa_proto::down::Peer;

use self::driver::Driver;
use self::machine::{Core, CoreCfg, Reply};
pub use self::types::{
    ClientEvent, Config, Delivery, Inbox, LinkError, Msg, Note, PublishError, Published, Renumber, Sig, StartError, Stats, Streams,
    SubscribeError, Welcome,
};
use crate::conn::{Conn, ConnConfig, Current, HelloFn, HelloKind, SessionId};
use crate::relay;

const EVENT_QUEUE: usize = 1024;
const SIG_QUEUE: usize = 256;

enum Cmd {
    Publish { conv: String, body: Vec<u8>, tx: oneshot::Sender<Result<Published, PublishError>> },
    Subscribe { conv: String, replay: bool, tx: oneshot::Sender<Result<(), SubscribeError>> },
    Who { tx: oneshot::Sender<Result<Reply, LinkError>> },
    Sig { to: String, body: Vec<u8>, tx: oneshot::Sender<Result<Reply, LinkError>> },
    Close { tx: oneshot::Sender<Result<(), String>> },
}

struct Inner {
    cmd: mpsc::UnboundedSender<Cmd>,
    core: Arc<Mutex<Core>>,
    conn: Conn,
    cid: String,
    conn_cfg: ConnConfig,
    reply_timeout: Duration,
    done: CancellationToken,
    outbox_space: Arc<tokio::sync::Notify>,
    #[cfg(test)]
    panic_on_next_cmd: Arc<std::sync::atomic::AtomicBool>,
}

/// 信箱客户端的句柄（可以克隆）。所有句柄都丢掉等于 `close`（但不等它收尾）：驱动收尾完才放掉状态文件的锁，
/// 这之前用同一个状态文件的 `start` 返回 `StartError`（[`StartError::is_locked`]）。
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

impl Client {
    /// 读状态文件、在当前的 tokio runtime 上起连接层和驱动任务。配了状态文件时先拿它的锁（`<state_path>.lock`）：
    /// 拿不到的话最多再等 200 毫秒（同步地等，阻塞调用线程），别的实例（同一个进程里的也算）还拿着就返回
    /// `StartError`，[`StartError::is_locked`] 为真，可能是暂时的，过一会儿重试；上一级目录不在也返回 `StartError`。
    ///
    /// 这 200 毫秒只对锁在别处放的情况有用（fork 出来、还没 exec 的子进程，由它自己 exec 时放）。丢掉了旧句柄、没
    /// `close().await` 的，旧驱动要在本进程的运行时上收尾，同步等的这段时间它跑不了，等也白等：重试之间要 await（让出），
    /// 见 [`StartError::is_locked`]。
    pub fn start(cfg: Config) -> Result<(Client, Streams), StartError> {
        Client::start_with_event_queue(cfg, EVENT_QUEUE)
    }

    /// 同 [`Client::start`]，事件队列长 `event_queue`（测试用短队列验证满了以后的行为）。
    pub(crate) fn start_with_event_queue(cfg: Config, event_queue: usize) -> Result<(Client, Streams), StartError> {
        if !pa_proto::is_cid(&cfg.cid) {
            return Err(StartError::new(format!("cid 不合规：{:?}", cfg.cid)));
        }
        for c in cfg.subs.iter().chain(&cfg.replay) {
            if !pa_proto::is_conv(c) {
                return Err(StartError::new(format!("conv 不合规：{c:?}")));
            }
        }
        let n = cfg.subs.iter().chain(&cfg.replay).collect::<std::collections::BTreeSet<_>>().len();
        if n > pa_proto::MAX_SUBS {
            return Err(StartError::new(format!("订阅了 {n} 个 conv，最多 {}", pa_proto::MAX_SUBS)));
        }
        if cfg.window == 0 || cfg.retransmit.is_zero() || cfg.max_outbox == 0 || cfg.max_outbox_bytes == 0 {
            return Err(StartError::new("window、retransmit、max_outbox、max_outbox_bytes 不能是 0"));
        }
        if cfg.max_outbox_bytes < pa_proto::MAX_BODY {
            return Err(StartError::new(format!(
                "max_outbox_bytes（{}）不能小于单条消息体上限 {} 字节",
                cfg.max_outbox_bytes,
                pa_proto::MAX_BODY
            )));
        }
        // 先拿锁再读：拿着锁的实例才能读、写、清理消息体。锁交给驱动，驱动结束（含最后那次落盘）才放；在写盘的阻塞
        // 线程也各拿一份，驱动被提前丢掉（runtime 停了）时，还没写完的那次写完才放
        let lock = match &cfg.state_path {
            Some(p) => Some(Arc::new(state::lock(p)?)),
            None => None,
        };
        let file = match &cfg.state_path {
            Some(p) => state::load(p, &cfg.cid).map_err(StartError::new)?,
            None => None,
        };
        let ccfg = CoreCfg {
            cid: cfg.cid.clone(),
            kind: cfg.kind.clone(),
            hb_ms: cfg.conn.hb.as_millis() as i64,
            signals: cfg.signals,
            persist: cfg.state_path.is_some(),
            retransmit: cfg.retransmit,
            window: cfg.window,
            max_outbox: cfg.max_outbox,
            max_outbox_bytes: cfg.max_outbox_bytes,
            max_queue: self::machine::MAX_QUEUE,
            max_queue_bytes: self::machine::MAX_QUEUE_BYTES,
        };
        let core = Arc::new(Mutex::new(Core::new(ccfg, file, &cfg.subs, &cfg.replay)));
        let c2 = core.clone();
        let hello: HelloFn = Arc::new(move |_: &crate::path::Path, kind| match c2.lock() {
            Ok(g) => g.hello(kind == HelloKind::Probe),
            Err(_) => String::new(),
        });
        let (conn, incoming) = Conn::start(cfg.conn.clone(), hello).map_err(|e| StartError::new(e.0))?;
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (ev_tx, ev_rx) = mpsc::channel(event_queue.max(1));
        let (sig_tx, sig_rx) = mpsc::channel(SIG_QUEUE);
        let (in_tx, in_rx) = mpsc::channel(2);
        let (done_tx, done_rx) = mpsc::unbounded_channel();
        let done = CancellationToken::new();
        let outbox_space = Arc::new(tokio::sync::Notify::new());
        #[cfg(test)]
        let panic_on_next_cmd = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let d = Driver {
            core: core.clone(),
            conn: conn.clone(),
            state_path: cfg.state_path.clone(),
            lock,
            ev: self::evq::EventOut::new(ev_tx),
            sigs: sig_tx,
            inbox: in_tx,
            done_tx,
            outbox_space: outbox_space.clone(),
            waiters: Vec::new(),
            saving: None,
            save_after: None,
            last_err: None,
            sync_dir_noted: false,
            inbox_gone: false,
            tick: (cfg.retransmit / 3).min(Duration::from_secs(1)),
            #[cfg(test)]
            panic_on_next_cmd: panic_on_next_cmd.clone(),
        };
        struct DriverGuard {
            core: Arc<Mutex<Core>>,
            conn: Conn,
            done: CancellationToken,
            outbox_space: Arc<tokio::sync::Notify>,
        }
        impl Drop for DriverGuard {
            fn drop(&mut self) {
                if let Ok(mut g) = self.core.lock() {
                    g.fail_pending();
                }
                self.conn.stop_bg();
                self.done.cancel();
                self.outbox_space.notify_waiters();
            }
        }
        let guard = DriverGuard { core: core.clone(), conn: conn.clone(), done: done.clone(), outbox_space: outbox_space.clone() };
        tokio::spawn(async move {
            let _guard = guard;
            d.run(cmd_rx, incoming, done_rx).await;
        });
        let inner = Inner {
            cmd: cmd_tx,
            core,
            conn,
            cid: cfg.cid,
            conn_cfg: cfg.conn,
            reply_timeout: cfg.reply_timeout,
            done,
            outbox_space,
            #[cfg(test)]
            panic_on_next_cmd,
        };
        Ok((Client { inner: Arc::new(inner) }, Streams { inbox: Inbox { rx: in_rx }, events: ev_rx, signals: sig_rx }))
    }

    #[cfg(test)]
    fn arm_driver_panic(&self) {
        self.inner.panic_on_next_cmd.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    fn send(&self, c: Cmd) -> bool {
        self.inner.cmd.send(c).is_ok()
    }

    /// 放进出箱，返回 mid（[`Published`]）。配了状态文件时等这次落盘有了结果才返回：写失败也返回 `Ok`，`durable` 为假
    /// （这条留在出箱里，等之后落盘成功才发）。出箱满了返回 `Full`（没放进去）。
    ///
    /// 返回 `Err` 时这条没进出箱，例外见 [`PublishError::Closed`]（runtime 停掉、驱动 panic）。这个 future 被 `timeout` /
    /// `select!` 取消（超时）时，这条可能已经进了出箱、之后照样发：**不知道结果不等于没进出箱，不要据此重发**。
    pub async fn publish(&self, conv: &str, body: Vec<u8>) -> Result<Published, PublishError> {
        let (tx, rx) = oneshot::channel();
        if !self.send(Cmd::Publish { conv: conv.into(), body, tx }) {
            return Err(PublishError::Closed);
        }
        rx.await.unwrap_or(Err(PublishError::Closed))
    }

    /// 等出箱腾出能放下一条 `need_bytes` 字节消息体的空位（[`PublishError::Full`] 之后调，不用自己轮询）。
    /// `need_bytes > MAX_BODY` 直接返回 `TooBig`；出箱序号用尽返回 `SeqExhausted`；客户端停了返回 `Closed`。
    pub async fn wait_outbox(&self, need_bytes: usize) -> Result<(), PublishError> {
        if need_bytes > pa_proto::MAX_BODY {
            return Err(PublishError::TooBig(need_bytes));
        }
        loop {
            let notified = self.inner.outbox_space.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.inner.done.is_cancelled() || self.inner.cmd.is_closed() {
                return Err(PublishError::Closed);
            }
            {
                let Ok(g) = self.inner.core.lock() else {
                    return Err(PublishError::Closed);
                };
                if g.is_seq_exhausted() {
                    return Err(PublishError::SeqExhausted);
                }
                if g.has_outbox_room(need_bytes) {
                    return Ok(());
                }
            }
            tokio::select! {
                _ = &mut notified => {}
                _ = self.inner.done.cancelled() => return Err(PublishError::Closed),
            }
        }
    }

    /// 订阅（沿用游标）；已经订阅了什么也不做。
    pub async fn subscribe(&self, conv: &str) -> Result<(), SubscribeError> {
        self.sub(conv, false).await
    }

    /// 订阅并从第 1 条读起（不沿用游标）；已经订阅了就和 `subscribe` 一样。
    pub async fn subscribe_replay(&self, conv: &str) -> Result<(), SubscribeError> {
        self.sub(conv, true).await
    }

    async fn sub(&self, conv: &str, replay: bool) -> Result<(), SubscribeError> {
        let (tx, rx) = oneshot::channel();
        if !self.send(Cmd::Subscribe { conv: conv.into(), replay, tx }) {
            return Err(SubscribeError::Closed);
        }
        rx.await.unwrap_or(Err(SubscribeError::Closed))
    }

    async fn ask(&self, c: Cmd, rx: oneshot::Receiver<Result<Reply, LinkError>>) -> Result<Reply, LinkError> {
        if !self.send(c) {
            return Err(LinkError::Closed);
        }
        match tokio::time::timeout(self.inner.reply_timeout, rx).await {
            Err(_) => Err(LinkError::Timeout),
            Ok(Err(_)) => Err(LinkError::Closed),
            Ok(Ok(r)) => r,
        }
    }

    /// 现在在线（带了 `caps:["sig"]` 的正式连接）的 cid（`docs/specs/hub-protocol.md` §3「`who` 语义」）。要当前会话的 Hub 通告了 `sig`。
    pub async fn who(&self) -> Result<BTreeMap<String, Peer>, LinkError> {
        let (tx, rx) = oneshot::channel();
        match self.ask(Cmd::Who { tx }, rx).await? {
            Reply::Who(m) => Ok(m),
            Reply::Sig(_) => Err(LinkError::Closed),
        }
    }

    /// 给 `to` 发一条信令（载荷见 `docs/specs/link-protocol.md` §2.2），返回放进了对方几条连接的队列（0 = 不在线或者都满了）。不落库、不重发。
    pub async fn signal(&self, to: &str, body: Vec<u8>) -> Result<i64, LinkError> {
        if !pa_proto::is_cid(to) {
            return Err(LinkError::Bad("to 不是合规的 cid"));
        }
        if to == self.inner.cid {
            return Err(LinkError::Bad("不能发给自己"));
        }
        if body.is_empty() || body.len() > pa_proto::MAX_SIG_BODY {
            return Err(LinkError::Bad("body 要 1–4096 字节"));
        }
        let (tx, rx) = oneshot::channel();
        match self.ask(Cmd::Sig { to: to.into(), body, tx }, rx).await? {
            Reply::Sig(n) => Ok(n),
            Reply::Who(_) => Err(LinkError::Closed),
        }
    }

    /// 用当前会话的路径（和令牌、TLS 配置）连 Relay（`docs/specs/hub-protocol.md` §7）。要当前会话的 Hub 通告了 `relay`。
    pub async fn relay(&self, rid: [u8; 16], role: pa_proto::relay::Role, j: [u8; 16]) -> Result<relay::Waiting, relay::RelayError> {
        self.relay_with(rid, pa_proto::relay::Pairing::from_j(role, &j)).await
    }

    /// 同 [`Client::relay`]，配对凭据直接给：发起方只给 `jh`（`pa-link` 交给信令层的只有它）。
    pub async fn relay_with(&self, rid: [u8; 16], pairing: pa_proto::relay::Pairing) -> Result<relay::Waiting, relay::RelayError> {
        let cur = self.current().ok_or(relay::RelayError::NotConnected)?;
        if !cur.caps.iter().any(|c| c == pa_proto::CAP_RELAY) {
            return Err(relay::RelayError::NoCap);
        }
        let c = &self.inner.conn_cfg;
        let o = relay::Options { timeout: c.dial_timeout, tls: c.tls.clone(), ..relay::Options::default() };
        relay::connect_as(&cur.path, &c.token, &rid, &pairing, &o, c.auth.as_ref()).await
    }

    /// `Config::cid`。
    pub fn cid(&self) -> &str {
        &self.inner.cid
    }

    pub fn stats(&self) -> Stats {
        self.inner.core.lock().map(|g| g.stats).unwrap_or_default()
    }

    /// 出箱里还没 ack 的条数。
    pub fn pending(&self) -> usize {
        self.inner.core.lock().map(|g| g.pending_len()).unwrap_or(0)
    }

    /// 这个 conv 已经交付（ack）到哪一条。
    pub fn cursor(&self, conv: &str) -> i64 {
        self.inner.core.lock().map(|g| g.cursor(conv)).unwrap_or(0)
    }

    pub fn current(&self) -> Option<Current> {
        self.inner.conn.current()
    }

    /// 当前会话和它收到的帧数（[`Conn::received`]）。
    pub fn received(&self) -> Option<(SessionId, u64)> {
        self.inner.conn.received()
    }

    /// 热唤醒底层连接（[`Conn::kick`]）：断开退避中立即打断退避重连，在线时触发立即重探。
    pub fn kick(&self) {
        self.inner.conn.kick();
    }

    /// 订阅当前主连接选中的 [`crate::Path`]（供 `/hub?mode=roster` 独立连接跟随）。
    pub fn selected_path(&self) -> tokio::sync::watch::Receiver<Option<crate::Path>> {
        self.inner.conn.selected_path()
    }

    /// 关掉当前会话、照断线重连（[`Conn::reconnect`]）。
    pub fn reconnect(&self) {
        self.inner.conn.reconnect();
    }

    /// 停：关掉连接（等后台收尾），最后写一次状态文件。返回最后那次写的错误。可以重复调用。
    pub async fn close(&self) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        let r = if self.send(Cmd::Close { tx }) { rx.await.unwrap_or(Ok(())) } else { Ok(()) };
        self.inner.done.cancelled().await;
        r
    }

    /// 非阻塞触发停机（给 `ClientSupervisor::drop` 兜底，避免外部克隆持有 `Client` 时泄漏后台任务）。
    pub(crate) fn close_nowait(&self) {
        let (tx, _rx) = oneshot::channel();
        let _ = self.send(Cmd::Close { tx });
    }
}

#[cfg(test)]
mod tests;

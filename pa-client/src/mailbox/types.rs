//! 信箱客户端的公开数据类型、错误类型、配置、交付句柄与流定义。

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use serde::Serialize;
use tokio::sync::mpsc;

use super::machine::Done;
use crate::conn::{ConnConfig, Event, SendError, SessionId};

/// 收到的一条消息。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Msg {
    pub conv: String,
    /// Hub 给的序号，每个 conv 从 1 起逐条 +1
    pub seq: i64,
    /// 发送方的 cid（hello 里自报的，Hub 证明不了）
    pub from: String,
    pub cseq: i64,
    pub mid: String,
    /// Hub 收下时的墙钟毫秒
    pub ts: i64,
    pub body: Vec<u8>,
}

/// 一段会话的 welcome（连接层的 `Up` 之前到）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Welcome {
    pub session: SessionId,
    pub path: String,
    /// Hub 记的这个 cid 最后一条 cseq
    pub last_cseq: i64,
    /// hello 里每个 conv 在 Hub 上的最后一条 seq（老 Hub 没有）
    pub heads: Option<BTreeMap<String, i64>>,
    /// Hub 通告的能力（`docs/specs/hub-protocol.md` §4；老 Hub 没有）
    pub caps: Option<Vec<String>>,
}

/// 别人发给本 cid 的信令（载荷见 `docs/specs/link-protocol.md` §2.2）。`from` 是对方 hello 里自报的，Hub 证明不了：内容要自己带认证。同一条信令经两条
/// 会话（切换途中）可能到两次。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sig {
    pub rq: String,
    pub from: String,
    pub to: String,
    pub ts: i64,
    pub body: Vec<u8>,
}

/// 为什么重新编号。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Renumber {
    /// Hub 在这个 cseq 上存的是别的消息（状态文件是旧的，或者同一 cid 有别的进程在发）
    Conflict,
    /// 编号不确定时，Hub 的 ack 说它期望的下一条比我们的小：往下挪
    Realign,
}

/// 信箱层值得记一笔的事（都不需要上层处理，给日志和测试看）。以后还会加新的种类（`#[non_exhaustive]`）：在别的 crate 里
/// `match` 要留 `_` 分支。
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "note", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Note {
    /// 待发的 `n` 条从 `from` 起改成从 `to` 起编号
    Renumber { why: Renumber, from: i64, to: i64, n: usize },
    /// Hub 收下并 ack 过的 `[lost_from, lost_to]` 不见了（库被恢复到旧备份之类）；那几条补不回来，待发的 `n` 条重新编号
    HubLost { lost_from: i64, lost_to: i64, n: usize },
    /// 随机 mid 撞了，换了一个
    IdClash { cseq: i64 },
    /// Hub 说这条永远不会收（`nack bad`），丢掉了
    Rejected { cseq: i64, conv: String, size: usize },
    /// 本地的下一个 cseq 比 Hub 记的旧（没状态文件重启、或者状态文件是旧的），接着 Hub 的往下编
    StateBehind { next: i64, hub_last_cseq: i64 },
    /// 跳号：想要 `have + 1`，来的是 `got`；已经从 `have` 处重订
    Gap { conv: String, have: i64, got: i64 },
    /// 本地游标比 Hub 的新（Hub 丢过数据），退回到 `hub_last_seq`
    CursorAhead { conv: String, had: i64, hub_last_seq: i64 },
    /// 交付队列满了，这个 conv 暂停在 `at`，交付追上后续订
    Overflow { conv: String, at: i64 },
    /// 状态文件写失败（1 秒后重试；出箱里的照样发）
    SaveErr { err: String },
    /// 状态目录所在的文件系统不支持目录 `fsync`（`EINVAL` / `ENOTSUP` / `ENOSYS`）：报这一次以后继续正常运行（文件本身的 `fsync` 照做）
    DirSyncUnsupported { err: String },
    /// 上层丢掉了 `Inbox`：不再交付，游标停在 ack 过的位置（收下的消息留在交付队列里，满了就暂停那个 conv）
    InboxClosed,
    /// 收到解不开的帧
    BadFrame { path: String, err: String },
    /// 信令队列满了（上层没及时读 `signals`），丢了一条
    SigDrop { from: String },
}

/// 计数（从启动起累计）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Stats {
    pub published: u64,
    pub acked: u64,
    /// ack 里 `dup:true` 的（重发、或者状态文件里留着已经收过的）
    pub ack_dups: u64,
    pub resent: u64,
    pub nacks: u64,
    /// 对不上出箱的 nack（迟到的、重新编号前的）
    pub stale_nacks: u64,
    pub renumbered: u64,
    pub delivered: u64,
    pub dup_drops: u64,
    pub gaps: u64,
    /// 续订后的宽限期里丢掉的跳号
    pub skipped: u64,
    pub overflows: u64,
    /// 交付方要求稍后重试的次数
    pub retries: u64,
    /// 交付方没 ack 也没 retry 就丢掉了 `Delivery`（按 retry 处理）的次数
    pub dropped: u64,
    /// 出箱满了、`publish` 返回 `Full` 的次数
    pub outbox_full: u64,
    pub save_errs: u64,
    pub sigs: u64,
    pub sig_drops: u64,
    /// 上层没及时读 `events`、丢掉的事件
    pub event_drops: u64,
    pub bad_frames: u64,
}

/// `publish` 成功：这条已经进了出箱（Hub 收下以前一直重发，Hub 按 mid 去重）。**不要因为 `durable` 为假就再 publish
/// 一次**：那是一条新的 mid，Hub 不去重，对方会收到两条。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Published {
    pub mid: String,
    /// **返回那一刻**这条有没有写进状态文件。为真：客户端崩溃、重启以后从状态文件读出来接着发。
    ///
    /// 为假分两种：
    /// - 没配状态文件：总是假。这条只在内存的出箱里，马上就发；客户端停掉（崩溃、`close`）以前 Hub 没收下的话就丢了。
    /// - 配了状态文件：这次落盘失败了（`Note::SaveErr`，`Stats::save_errs` 加一）。**编号没落盘就不发**，所以这条要等
    ///   之后某次落盘成功才发出去（1 秒后重试；成功了它照样进状态文件，只是这里不会再告诉你）。一直写不进去就一直不发、
    ///   留在出箱里，出箱满了以后的 publish 返回 `Full`。`close` 时最后那次落盘也失败的话，这条**一定丢**（它从没发出去过）。
    ///
    /// 在意可靠性的调用方要看这个字段或者 `Note::SaveErr`（比如报警、停下来查磁盘），但不要拿它当重发的理由。
    pub durable: bool,
}

/// `publish` 失败：这条没进出箱，不会发出去（可以改了再发，或者过一会儿重发）。以后还可能加新的原因（`#[non_exhaustive]`）：
/// 在别的 crate 里 `match` 要留 `_` 分支。
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PublishError {
    /// conv 不合规（1–128 个 `[A-Za-z0-9._:@/-]`）
    BadConv,
    /// 消息体超过 64 KiB
    TooBig(usize),
    /// 出箱满了（`Config::max_outbox` 条或 `Config::max_outbox_bytes` 字节）：没放进去，可调 [`Client::wait_outbox`](super::Client::wait_outbox) 等有空位再发
    Full,
    /// 本 cid 的出箱序号已到协议上限（`MAX_SEQ`），不能再分配新消息（`wait_outbox` 也返回它，不会忙等）
    SeqExhausted,
    /// 客户端已经停了。例外：tokio runtime 停掉、或者驱动任务 panic，驱动没收尾就没了时，还在等落盘的 publish 也拿到
    /// `Closed`：那条已经进了出箱，可能已经写进了状态文件，下次启动照样发，这时重发会多一条
    Closed,
}

impl std::fmt::Display for PublishError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PublishError::BadConv => f.write_str("conv 不合规"),
            PublishError::TooBig(n) => write!(f, "消息体 {n} 字节，超过 {} 字节", pa_proto::MAX_BODY),
            PublishError::Full => f.write_str("出箱满了，等 Hub 收下一些再发"),
            PublishError::SeqExhausted => f.write_str("出箱序号已用尽"),
            PublishError::Closed => f.write_str("客户端已经停了"),
        }
    }
}

impl std::error::Error for PublishError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubscribeError {
    BadConv,
    /// 已经订了 64 个
    TooMany,
    Closed,
}

impl std::fmt::Display for SubscribeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            SubscribeError::BadConv => "conv 不合规",
            SubscribeError::TooMany => "订阅数到上限了",
            SubscribeError::Closed => "客户端已经停了",
        })
    }
}

impl std::error::Error for SubscribeError {}

/// `who` / `signal` 失败。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkError {
    /// 现在没有会话，或者发出请求的那段会话在回复之前断了
    NotConnected,
    /// 当前会话的 Hub 没有通告 `sig`（不支持信令）
    NoCap,
    /// 写队列满了
    Busy,
    /// 本地就能判断不合规（`to` 不是合规的 cid、是自己、body 不是 1–4096 字节）
    Bad(&'static str),
    /// Hub 回了 `why`（`bad` / `self` 之类）
    Rejected(String),
    /// Hub 限流（每条连接每秒 20 个）
    Rate,
    /// 等回复超时
    Timeout,
    Closed,
}

impl From<SendError> for LinkError {
    fn from(e: SendError) -> LinkError {
        match e {
            SendError::NotConnected => LinkError::NotConnected,
            SendError::NoCap => LinkError::NoCap,
            SendError::Busy => LinkError::Busy,
        }
    }
}

impl std::fmt::Display for LinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LinkError::NotConnected => f.write_str("没连上 Hub，或者会话在回复之前断了"),
            LinkError::NoCap => f.write_str("Hub 没有通告 sig 能力"),
            LinkError::Busy => f.write_str("写队列满了"),
            LinkError::Bad(w) => write!(f, "参数不对：{w}"),
            LinkError::Rejected(w) => write!(f, "Hub 拒绝了：{w}"),
            LinkError::Rate => f.write_str("Hub 限流"),
            LinkError::Timeout => f.write_str("等回复超时"),
            LinkError::Closed => f.write_str("客户端已经停了"),
        }
    }
}

impl std::error::Error for LinkError {}

/// 启动失败（参数、状态文件）。[`is_locked`](StartError::is_locked) 区分「状态文件的锁被占着」（可能是暂时的，可以重试）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartError {
    msg: String,
    locked: bool,
}

impl StartError {
    pub(crate) fn new(msg: impl Into<String>) -> StartError {
        StartError { msg: msg.into(), locked: false }
    }

    pub(crate) fn locked(msg: String) -> StartError {
        StartError { msg, locked: true }
    }

    /// 状态文件的锁被别人占着，`start` 已经在里面等了 200 毫秒还没拿到。**可能是暂时的**：旧实例还在
    /// 收尾（丢掉了句柄、没 `close().await`），或者本进程里别的线程刚 fork 出子进程、还没 exec（子进程在 exec 之前共享这把
    /// 锁）。调用方过一会儿重试，**重试之间要 await（让出线程，比如 `tokio::time::sleep`）**：旧实例收尾要在本进程的运行时上
    /// 跑，`start` 里同步等的那 200 毫秒它一步也走不了（在工作线程上丢掉最后一个句柄时，旧驱动进了这个线程的 LIFO 槽，别的
    /// 线程偷不走），不让出就一直重试，一直拿不到。一直拿不到，才是真的有另一个实例在用这个状态文件。
    pub fn is_locked(&self) -> bool {
        self.locked
    }
}

impl std::fmt::Display for StartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.msg)
    }
}

impl std::error::Error for StartError {}

/// 信箱客户端的参数。
#[derive(Clone)]
pub struct Config {
    /// 1–64 个 `[A-Za-z0-9._:@-]`
    pub cid: String,
    /// hello 里自报的类型，只用于展示（Hub 截到 16 字节）
    pub kind: String,
    pub conn: ConnConfig,
    /// 启动时订阅的 conv（沿用状态文件里的游标）
    pub subs: Vec<String>,
    /// 启动时订阅、并从第 1 条读起的 conv（不沿用游标）
    pub replay: Vec<String>,
    /// 状态文件（出箱、下一个 cseq、游标）。`None`：只在内存里，重启后从头来。
    ///
    /// 要放在支持 `flock` 的本机磁盘上，上一级目录必须事先建好（不在时 `start` 直接报错）：Linux NFS 把 `flock` 转成 POSIX
    /// 锁模拟（同进程不互斥、关任一 fd 放锁），无锁文件系统（部分 FUSE / sshfs / 老 SMB）会让 `start` 直接失败
    pub state_path: Option<PathBuf>,
    /// hello 带 `caps:["sig"]`：算在线（`who`）、收信令
    pub signals: bool,
    /// 发出去多久没 ack 就重发
    pub retransmit: Duration,
    /// 最多几条在途（编号不确定时只放 1 条）
    pub window: usize,
    /// `who` / `signal` 等回复的时间
    pub reply_timeout: Duration,
    /// 出箱最多放多少条、消息体合计多少字节（Hub 连不上时攒着的；`max_outbox_bytes` 至少要 64 KiB 即 `MAX_BODY`），满了
    /// `publish` 返回 `Full`（可调 [`Client::wait_outbox`](super::Client::wait_outbox) 等空位）。从状态文件读进来的超过了也照收，只是收下一些之前不能再放
    pub max_outbox: usize,
    pub max_outbox_bytes: usize,
}

impl Config {
    pub fn new(cid: impl Into<String>, conn: ConnConfig) -> Config {
        Config {
            cid: cid.into(),
            kind: "node".into(),
            conn,
            subs: Vec::new(),
            replay: Vec::new(),
            state_path: None,
            signals: false,
            retransmit: Duration::from_secs(15),
            window: 64,
            reply_timeout: Duration::from_secs(10),
            max_outbox: 4096,
            max_outbox_bytes: 32 << 20,
        }
    }
}

/// 信箱层交给上层的事：连接层的事件、welcome、记一笔的事。上层读得慢、队列满了不卡收发：普通事件（`Probe`、别的 `Note`
/// 等）丢掉（`Stats::event_drops`）；会话生命周期事件（各段会话的 `Welcome`、连接层的 `Up` / `Down` / `AllFailed`）和
/// `Note::CursorAhead`、`Note::HubLost` 不丢，先在驱动里积压、有空位按原来的先后补发（上限 1024 条，上层一直不读、积压满了
/// 才丢最老的）。上层读到的事件先后和发生的先后一致。共享名册按会话号排生命周期事件的先后（`pa-e2e` 的 `HubLinkEvent`），
/// 靠 `CursorAhead` 开始影子重放，上层（比如网页端）靠 `HubLost` 标记名册过期，都丢不起。
#[derive(Clone, Debug)]
pub enum ClientEvent {
    Conn(Event),
    Welcome(Welcome),
    Note(Note),
}

/// 交付给上层的一条消息。`ack` 之后游标才前进；`retry` 让这个 conv 暂停一会儿（0.5 秒起翻倍到 10 秒）再从这条重来。
///
/// 没 `ack` 也没 `retry` 就丢掉（处理它的 future 被 `select!` / `timeout` 取消、任务被 abort、处理途中 panic、`?` 提前返回）
/// 等于 `retry`：游标不动，这条稍后再交付一次（`Stats::dropped` 记一笔）。要跳过一条就显式 `ack`。
///
/// **重投没有次数上限**：每次都失败、超时或 panic 的那条（毒消息）每 10 秒重投一次，游标不前进，这个 conv 后面的
/// 消息都卡住（别的 conv 不受影响）。库不替交付方决定死信策略：用 [`attempt`](Delivery::attempt) 看这是第几次，过了上限就
/// 记下来（日志、报警，或者转进自己的死信存储），然后显式 `ack` 跳过。在交出来时就查，前几次是怎么没成的都算在内（处理放在
/// 单独的任务里、途中 panic 丢掉了 `Delivery` 的也一样）：
///
/// ```no_run
/// # use pa_client::mailbox::{Inbox, Msg};
/// # async fn handle(_: &Msg) -> Result<(), String> { Ok(()) }
/// # async fn dead_letter(_: &Msg) {}
/// # async fn run(mut inbox: Inbox) {
/// const MAX_ATTEMPTS: u32 = 5;
/// while let Some(d) = inbox.recv().await {
///     if d.attempt() > MAX_ATTEMPTS {
///         dead_letter(&d.msg).await; // 前 5 次都没成：记下来或者转进死信
///         d.ack(); // 跳过：游标前进，这个 conv 后面的消息接着交付
///         continue;
///     }
///     match tokio::time::timeout(std::time::Duration::from_secs(30), handle(&d.msg)).await {
///         Ok(Ok(())) => d.ack(),
///         _ => d.retry(), // 失败或超时：退避以后再交付这一条，attempt() 加一
///     }
/// }
/// # }
/// ```
///
/// **兜不住让整个进程退出的毒消息**：处理它时 abort、OOM、栈溢出、被系统杀掉的，进程重启以后 `attempt` 从 1 重新数（只在
/// 内存里数），这条每次都把进程带走，永远到不了上限。要防这种，交付方得在处理之前自己把 `(conv, seq)` 的次数持久化
/// （先记一笔、落了盘再处理，ack 以后删），按落了盘的次数决定跳过。
pub struct Delivery {
    pub msg: Msg,
    pub(super) ep: u64,
    pub(super) attempt: u32,
    pub(super) done: Option<mpsc::UnboundedSender<Outcome>>,
}

pub(super) struct Outcome {
    pub(super) conv: String,
    pub(super) seq: i64,
    pub(super) ep: u64,
    pub(super) how: Done,
}

impl Delivery {
    /// 这个 `Client` 里第几次交付这一条（同一个 `(conv, seq)`，从 1 起）：retry、丢掉（取消、超时、panic）以后再交付一次
    /// 加一，`ack` 以后清掉。只在内存里数、不落盘：重新 `start`（包括进程重启）以后从 1 重新数，所以让整个进程退出的毒消息
    /// 靠它兜不住（见 [`Delivery`]）。Hub 丢过数据、同一个 seq 换成了别的消息（mid 不同）的，也从 1 数。
    pub fn attempt(&self) -> u32 {
        self.attempt
    }

    pub fn ack(mut self) {
        self.finish(Done::Ack);
    }

    pub fn retry(mut self) {
        self.finish(Done::Retry);
    }

    fn finish(&mut self, how: Done) {
        if let Some(tx) = self.done.take() {
            let _ = tx.send(Outcome { conv: self.msg.conv.clone(), seq: self.msg.seq, ep: self.ep, how });
        }
    }
}

impl Drop for Delivery {
    fn drop(&mut self) {
        self.finish(Done::Dropped);
    }
}

impl std::fmt::Debug for Delivery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Delivery")
            .field("conv", &self.msg.conv)
            .field("seq", &self.msg.seq)
            .field("attempt", &self.attempt)
            .finish_non_exhaustive()
    }
}

/// 收消息的那一端。丢掉它以后不再交付、游标停在 ack 过的位置（`Note::InboxClosed`）：收下的消息留在交付队列里（满了就
/// 暂停那个 conv），下次启动从游标处再收。不想收就别订阅。
pub struct Inbox {
    pub(super) rx: mpsc::Receiver<Delivery>,
}

impl Inbox {
    /// 下一条；客户端停了以后是 `None`。
    pub async fn recv(&mut self) -> Option<Delivery> {
        self.rx.recv().await
    }
}

/// `Client::start` 交出来的几个接收端。
pub struct Streams {
    pub inbox: Inbox,
    pub events: mpsc::Receiver<ClientEvent>,
    /// `Config::signals` 打开时收到的信令；满了丢（`Stats::sig_drops`）
    pub signals: mpsc::Receiver<Sig>,
}

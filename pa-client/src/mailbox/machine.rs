//! 信箱客户端的状态机：出箱、编号、游标、交付队列、补齐和各种异常兜底。不碰网络、不碰磁盘、不看钟（时间由调用方给），
//! 所以离线的帧测试可以直接喂帧、看它要发什么。要发的帧、要报的事放进 `out` / `notes` / `welcomes` / `sigs`，由驱动
//! （`mailbox::Client` 的任务）取走去做。
//!
//! 要点：
//! - 上行：mid 去重、cseq 逐条 +1；换了会话从头重发没 ack 的；编号不确定（从状态文件启动、刚重新编号）时一次只放一条在途，
//!   等 ack 说明 Hub 在我们给的编号上收下、而且那就是 Hub 的最后一条（`expect` = 编号 + 1），才放开；
//! - 编号先落盘才发（配了状态文件时）；
//! - 下行：只收 seq 正好是游标 +1 的；跳号重订（3 秒内最多一次）；`cursor_ahead` 退回游标、epoch 加 1；
//!   交付队列满了暂停这个 conv，交付追上后从游标处续订；交付方要求稍后重试（或者没回就丢掉了交付）的，退回游标、暂停、
//!   退避后续订。落盘的游标只是交付方 `ack` 过的位置；同一条（同一个 conv、seq、mid）连着交付了几次只在内存里数，ack 时清掉；
//! - 出箱有条数和字节上限，满了 `publish` 返回 `Full`；落盘时只拷元数据和还没写过的消息体的引用（`snapshot`），编码和写盘
//!   在驱动的阻塞线程上做。

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use pa_proto::down::{self, Down, NackWhy};
use pa_proto::{Up, up};
use tokio::sync::oneshot;

use super::queues::DeliveryQueues;
use super::state::{File, Meta, MetaEntry, Save, VERSION};
use super::{LinkError, Msg, Note, Peer, PublishError, Renumber, Sig, Stats, SubscribeError, Welcome};
use crate::conn::SessionId;

/// 交付队列上限（条数、消息体字节）：满了就暂停收那个 conv，等交付追上（降到一半以下，或者这个 conv 自己在队列和交付中
/// 的消息都交完了且队列有空位）再从游标处续订。按字节也限，免得恶意 Hub 用大消息把内存撑爆。
pub(crate) const MAX_QUEUE: usize = 4096;
pub(crate) const MAX_QUEUE_BYTES: usize = 64 << 20;
/// 合法的 Hub 序号上界（`i64::MAX / 2`，每秒十亿条也能用一百多年）：留出一半余量，避免 `last_cseq + 1`、重新编号时溢出。
pub(crate) const MAX_SEQ: i64 = i64::MAX / 2;
/// 从游标处续订之后这么久内，再跳号就当是 Hub 还没处理到那条 sub：不算新的跳号、也不再重订。
pub(crate) const RESYNC_GRACE: Duration = Duration::from_secs(3);
/// 交付方要求稍后重试时的退避。
pub(crate) const RETRY_MIN: Duration = Duration::from_millis(500);
pub(crate) const RETRY_MAX: Duration = Duration::from_secs(10);

pub(crate) struct Entry {
    /// 消息体在状态目录里的文件名：publish 时的 mid，之后换了 mid 也不变
    key: String,
    pub mid: String,
    /// 0 = 还没编号
    pub cseq: i64,
    pub conv: String,
    pub body: Arc<[u8]>,
    sent_at: Option<Instant>,
    /// 编号定在哪个状态版本里；配了状态文件时，落盘版本追上它之前不能发
    num_ver: u64,
    /// 消息体已经写进状态目录（之后落盘不再写它）
    stored: bool,
}

#[derive(Clone)]
pub(crate) struct CoreCfg {
    pub cid: String,
    pub kind: String,
    pub hb_ms: i64,
    /// hello 带 `caps:["sig"]`
    pub signals: bool,
    /// 配了状态文件
    pub persist: bool,
    pub retransmit: Duration,
    pub window: usize,
    /// 出箱上限：条数、消息体字节数
    pub max_outbox: usize,
    pub max_outbox_bytes: usize,
    /// 交付队列上限（生产固定用 [`MAX_QUEUE`] / [`MAX_QUEUE_BYTES`]，模拟测试里可调小）
    pub max_queue: usize,
    pub max_queue_bytes: usize,
}

/// 交付方怎么处理的一条交付。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Done {
    Ack,
    /// 交付方要求稍后重试
    Retry,
    /// 没 ack 也没 retry 就丢掉了（处理被取消、超时、panic）：和 `Retry` 一样处理
    Dropped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReqKind {
    Who,
    Sig,
}

pub(crate) enum Reply {
    Who(BTreeMap<String, Peer>),
    Sig(i64),
}

pub(crate) struct Pending {
    kind: ReqKind,
    session: SessionId,
    tx: oneshot::Sender<Result<Reply, LinkError>>,
}

pub(crate) struct Core {
    pub cfg: CoreCfg,
    next: i64,
    pub outbox: Vec<Entry>,
    /// 出箱里消息体的总字节数
    obytes: usize,
    /// 已经不在出箱里、但消息体还在状态目录里的 key：下次元数据落盘以后删
    garbage: Vec<String>,
    /// 已经交付（ack）的游标（落盘）
    cursors: BTreeMap<String, i64>,
    /// 已经收下（进了交付队列）的游标，≥ cursors
    recv: HashMap<String, i64>,
    subs: BTreeSet<String>,
    /// 状态是从文件读的
    loaded: bool,
    /// 这个进程收到过 welcome
    synced: bool,
    /// 编号还没被 Hub 确认过：一次只放一条在途
    pub unsure: bool,
    /// 单连接双车道交付队列：`sys`（名册/配对）高优独立于业务队列，互不阻塞（纵深防御：业务堆积挡不住名册吊销）。
    pub(crate) queues: DeliveryQueues,
    qid: i64,
    /// 在途的 last 查询：(id, 发出时出箱最小的 cseq)
    last_q: Option<(i64, i64)>,
    resync_at: HashMap<String, Instant>,
    /// 每次 cursor_ahead 退回游标加 1：退回之前取出交付的，交付完不能再推进落盘游标
    epoch: HashMap<String, u64>,
    /// 最近一次 cursor_ahead 时 Hub 的最后一条：不超过它的旧消息仍然有效
    ahead_at: HashMap<String, i64>,
    /// 交付方要求稍后重试而暂停的 conv → 什么时候续订
    held: HashMap<String, Instant>,
    backoff: HashMap<String, Duration>,
    /// 每个 conv 最近交付、还没 ack 的那一条：(seq, mid, 交付了几次)（`Delivery::attempt`）。只在本进程里数、不落盘；
    /// ack 时清掉，所以每个 conv 最多一项（订阅数有上限，没有退订）
    attempts: HashMap<String, (i64, String, u32)>,
    pub stats: Stats,
    /// 状态版本，每次变更加 1
    ver: u64,
    /// 已经落盘的版本
    saved_ver: u64,
    rq_n: u64,
    pending: HashMap<String, Pending>,
    /// 要发的控制帧（sub、last）
    pub out: Vec<String>,
    pub notes: Vec<Note>,
    pub welcomes: Vec<Welcome>,
    pub sigs: Vec<Sig>,
    /// 出箱有变化，要看看有没有能发的
    pub kick: bool,
    /// 出箱腾出了位置（ack 或 bad 删掉了条目），唤醒等空位的 publish 调用方
    pub freed: bool,
    /// 收到序号越界的坏帧，让驱动断开这段异常会话重连
    pub bad_session: Option<SessionId>,
}

fn sub_frame(conv: &str, after: i64) -> String {
    Up::Sub(up::Sub { conv: conv.into(), after }).to_text()
}

pub(crate) fn new_mid() -> String {
    hex::encode(rand::random::<[u8; 12]>())
}

impl Core {
    /// `file` 是状态文件里读出来的（没有就是 `None`）。`subs` 和 `replay` 已经校验过；`replay` 里的 conv 不沿用游标。
    pub fn new(cfg: CoreCfg, file: Option<File>, subs: &[String], replay: &[String]) -> Core {
        let loaded = file.is_some();
        let mut c = Core {
            cfg,
            next: 1,
            outbox: Vec::new(),
            obytes: 0,
            garbage: Vec::new(),
            cursors: BTreeMap::new(),
            recv: HashMap::new(),
            subs: BTreeSet::new(),
            loaded,
            synced: false,
            unsure: loaded,
            queues: DeliveryQueues::default(),
            qid: 0,
            last_q: None,
            resync_at: HashMap::new(),
            epoch: HashMap::new(),
            ahead_at: HashMap::new(),
            held: HashMap::new(),
            backoff: HashMap::new(),
            attempts: HashMap::new(),
            stats: Stats::default(),
            ver: 0,
            saved_ver: 0,
            rq_n: 0,
            pending: HashMap::new(),
            out: Vec::new(),
            notes: Vec::new(),
            welcomes: Vec::new(),
            sigs: Vec::new(),
            kick: false,
            freed: false,
            bad_session: None,
        };
        if let Some(f) = file {
            c.next = f.next_cseq.clamp(1, MAX_SEQ + 1);
            for e in f.outbox {
                // 防一手：编号不能和出箱里的撞
                if e.cseq >= c.next {
                    c.next = e.cseq.saturating_add(1);
                }
                c.obytes += e.body.len();
                c.outbox.push(Entry {
                    key: e.key,
                    mid: e.mid,
                    cseq: e.cseq,
                    conv: e.conv,
                    body: e.body.into(),
                    sent_at: None,
                    num_ver: 0,
                    stored: true,
                });
            }
            c.cursors = f.cursors;
        }
        for (k, &v) in &c.cursors {
            c.recv.insert(k.clone(), v);
        }
        c.subs.extend(subs.iter().cloned());
        for s in replay {
            c.subs.insert(s.clone());
            c.cursors.remove(s);
            c.recv.remove(s);
        }
        c
    }

    /// 记一次状态变更，返回新版本号。
    fn mark(&mut self) -> u64 {
        self.ver += 1;
        self.ver
    }

    /// 要落盘的话，给出这次要写的东西：元数据（拷一份，不含消息体）、还没写过的消息体（只拿引用）、元数据落盘以后可以删的
    /// 消息体。在锁里调用，花的时间只和出箱条数成正比、和消息体大小无关；编码、写盘在调用方的阻塞线程上做。
    pub fn snapshot(&mut self) -> Option<Save> {
        if !self.cfg.persist || self.ver == self.saved_ver {
            return None;
        }
        let meta = Meta {
            v: VERSION,
            cid: self.cfg.cid.clone(),
            next_cseq: self.next,
            outbox: self
                .outbox
                .iter()
                .map(|e| MetaEntry { key: e.key.clone(), mid: e.mid.clone(), cseq: e.cseq, conv: e.conv.clone(), len: e.body.len() })
                .collect(),
            // 只能是 ack 过的位置（cursors），不是收到的位置（recv）：收到了还没处理完就崩溃，重启后要再交付
            cursors: self.cursors.clone(),
        };
        let bodies = self.outbox.iter().filter(|e| !e.stored).map(|e| (e.key.clone(), e.body.clone())).collect();
        Some(Save { ver: self.ver, meta, bodies, garbage: std::mem::take(&mut self.garbage) })
    }

    /// 版本 `v` 落盘了（`bodies` 是这次写进去的消息体）：放行这之前编的号，这些消息体以后不再写。
    pub fn saved(&mut self, v: u64, bodies: &[String]) {
        if !bodies.is_empty() {
            let mut written: HashSet<&str> = bodies.iter().map(String::as_str).collect();
            for e in &mut self.outbox {
                if written.remove(e.key.as_str()) {
                    e.stored = true;
                }
            }
            // 写的时候还在、写完已经不在出箱里的（刚写进去的元数据还引用着它）：等下次元数据落了盘再删
            self.garbage.extend(written.into_iter().map(String::from));
        }
        if v > self.saved_ver {
            self.saved_ver = v;
            self.kick = true;
        }
    }

    /// 落盘失败：本来要删的消息体留到下次（磁盘上的元数据可能还引用着它们）。
    pub fn save_failed(&mut self, garbage: Vec<String>) {
        self.garbage.extend(garbage);
    }

    /// 从出箱里拿掉一条：消息体已经写进状态目录的，等元数据落了盘再删文件。
    fn take_entry(&mut self, i: usize) -> Entry {
        let e = self.outbox.remove(i);
        self.obytes -= e.body.len();
        if e.stored {
            self.garbage.push(e.key.clone());
        }
        self.freed = true;
        e
    }

    /// 出箱现在放不放得下一条 `need` 字节的消息体。
    pub fn has_outbox_room(&self, need: usize) -> bool {
        self.outbox.len() < self.cfg.max_outbox && self.obytes.saturating_add(need) <= self.cfg.max_outbox_bytes
    }

    /// 已经拿到起始编号（读过状态文件或收到过 welcome），且下一个 `cseq` 超过了 `MAX_SEQ`：不能再分配新消息。
    pub fn is_seq_exhausted(&self) -> bool {
        (self.loaded || self.synced) && self.next > MAX_SEQ
    }

    pub fn hello(&self, probe: bool) -> String {
        if probe {
            return Up::Hello(up::Hello { cid: self.cfg.cid.clone(), kind: "probe".into(), proto: pa_proto::PROTO, ..Default::default() })
                .to_text();
        }
        let subs = self.subs.iter().map(|c| (c.clone(), self.recv.get(c).copied().unwrap_or(0))).collect();
        Up::Hello(up::Hello {
            cid: self.cfg.cid.clone(),
            kind: self.cfg.kind.clone(),
            proto: pa_proto::PROTO,
            hb_ms: Some(self.cfg.hb_ms),
            subs: Some(subs),
            caps: self.cfg.signals.then(|| vec![pa_proto::CAP_SIG.to_string()]),
        })
        .to_text()
    }

    // ---- 上层的操作 ----

    /// 放进出箱，返回 mid 和这次变更的版本（落盘到它才算进了出箱）。出箱到了条数或字节上限返回 `Full`（等 Hub 收下一些）。
    pub fn publish(&mut self, conv: &str, body: Vec<u8>) -> Result<(String, u64), PublishError> {
        if !pa_proto::is_conv(conv) {
            return Err(PublishError::BadConv);
        }
        if body.len() > pa_proto::MAX_BODY {
            return Err(PublishError::TooBig(body.len()));
        }
        if self.is_seq_exhausted() {
            return Err(PublishError::SeqExhausted);
        }
        if !self.has_outbox_room(body.len()) {
            self.stats.outbox_full += 1;
            return Err(PublishError::Full);
        }
        let assign = (self.loaded || self.synced) && self.outbox.last().is_none_or(|l| l.cseq != 0);
        let mid = new_mid();
        self.obytes += body.len();
        let mut e =
            Entry { key: mid.clone(), mid, cseq: 0, conv: conv.into(), body: body.into(), sent_at: None, num_ver: 0, stored: false };
        // 出箱里已编号的必须排在未编号的前面、cseq 连续：还有没编号的（还没等到 welcome），新的也先不编号，
        // 等 welcome 时按顺序一起编
        if assign {
            e.cseq = self.next;
            self.next += 1;
        }
        self.stats.published += 1;
        let v = self.mark();
        e.num_ver = v;
        let mid = e.mid.clone();
        self.outbox.push(e);
        self.kick = true;
        Ok((mid, v))
    }

    pub fn subscribe(&mut self, conv: &str) -> Result<(), SubscribeError> {
        if !pa_proto::is_conv(conv) {
            return Err(SubscribeError::BadConv);
        }
        if self.subs.contains(conv) {
            return Ok(());
        }
        if self.subs.len() >= pa_proto::MAX_SUBS {
            return Err(SubscribeError::TooMany);
        }
        self.subs.insert(conv.into());
        let after = self.recv.get(conv).copied().unwrap_or(0);
        // 没连上时这条会丢：不要紧，下次连上会把所有订阅重发一遍
        self.out.push(sub_frame(conv, after));
        Ok(())
    }

    /// 订阅，并从第 1 条读起（不沿用状态文件里的游标）；已经订阅了就和 `subscribe` 一样。
    pub fn subscribe_replay(&mut self, conv: &str) -> Result<(), SubscribeError> {
        if pa_proto::is_conv(conv) && !self.subs.contains(conv) && self.subs.len() < pa_proto::MAX_SUBS {
            self.cursors.remove(conv);
            self.recv.remove(conv);
            self.mark();
        }
        self.subscribe(conv)
    }

    pub fn cursor(&self, conv: &str) -> i64 {
        self.cursors.get(conv).copied().unwrap_or(0)
    }

    // ---- 连接层的事件 ----

    /// 换上了新会话：没 ack 的全部重发（旧会话上发出的可能丢了，Hub 按 mid 去重）；在途的 last 查询可能随旧会话丢了，
    /// 清掉；hello 之后才订阅的 conv 不在这条会话的 hello 里，重发一遍所有订阅（Hub 那边幂等）。
    pub fn on_up(&mut self) {
        for e in &mut self.outbox {
            e.sent_at = None;
        }
        self.last_q = None;
        self.out.clear();
        let subs: Vec<String> = self.subs.iter().filter(|c| !self.queues.is_overflow(c) && !self.held.contains_key(*c)).cloned().collect();
        for c in subs {
            let after = self.recv.get(&c).copied().unwrap_or(0);
            self.out.push(sub_frame(&c, after));
        }
        self.kick = true;
    }

    fn reject_frame(&mut self, session: SessionId, path: &str, err: impl Into<String>) {
        self.stats.bad_frames += 1;
        self.notes.push(Note::BadFrame { path: path.into(), err: err.into() });
        self.bad_session = Some(session);
    }

    /// 一段会话结束：在它上面等回复的 who / sig 不会再有回复了。
    pub fn on_down(&mut self, session: SessionId) {
        let gone: Vec<String> = self.pending.iter().filter(|(_, p)| p.session == session).map(|(k, _)| k.clone()).collect();
        for rq in gone {
            if let Some(p) = self.pending.remove(&rq) {
                let _ = p.tx.send(Err(LinkError::NotConnected));
            }
        }
    }

    /// 会话上收到的一个文本帧。
    pub fn on_frame(&mut self, session: SessionId, path: &str, text: &str, now: Instant) {
        let f = match Down::parse(text) {
            Ok(f) => f,
            Err(e) => {
                self.stats.bad_frames += 1;
                self.notes.push(Note::BadFrame { path: path.into(), err: e.to_string() });
                return;
            }
        };
        match f {
            Down::Msg(m) => self.on_msg(session, path, m, now),
            Down::Welcome(w) => self.on_welcome(session, path, w),
            Down::Ack(a) => self.on_ack(session, path, a),
            Down::Nack(n) => self.on_nack(session, path, n),
            Down::Last(l) => self.on_last(session, path, l),
            Down::CursorAhead(c) => self.on_cursor_ahead(session, path, c, now),
            Down::Who(w) => self.on_who(w),
            Down::SigAck(a) => self.on_sig_ack(a),
            Down::Sig(s) => self.on_sig(s),
            Down::Pong(_) | Down::Unknown => {}
        }
    }

    fn on_msg(&mut self, session: SessionId, path: &str, m: down::Msg, now: Instant) {
        if !(1..=MAX_SEQ).contains(&m.seq) {
            return self.reject_frame(session, path, format!("msg seq 越界：{}", m.seq));
        }
        if !self.subs.contains(&m.conv) || self.queues.is_overflow(&m.conv) || self.held.contains_key(&m.conv) {
            return;
        }
        let r = self.recv.get(&m.conv).copied().unwrap_or(0);
        if m.seq <= r {
            self.stats.dup_drops += 1;
        } else if Some(m.seq) == r.checked_add(1) {
            let conv_name = m.conv.clone();
            let msg = Msg { conv: m.conv, seq: m.seq, from: m.from, cseq: m.cseq, mid: m.mid, ts: m.ts, body: m.body };
            if !self.queues.push(msg, self.cfg.max_queue, self.cfg.max_queue_bytes) {
                self.stats.overflows += 1;
                self.notes.push(Note::Overflow { conv: conv_name, at: r });
                return;
            }
            self.recv.insert(conv_name, m.seq);
        } else {
            if self.resync_at.get(&m.conv).is_some_and(|&t| now.saturating_duration_since(t) <= RESYNC_GRACE) {
                // 刚从游标处续订过（暂停后续订、或者上一次跳号重订），Hub 处理到那条 sub 之前还会从旧位置推：丢掉，等续订生效
                self.stats.skipped += 1;
                return;
            }
            self.stats.gaps += 1;
            self.resync_at.insert(m.conv.clone(), now);
            self.out.push(sub_frame(&m.conv, r));
            self.notes.push(Note::Gap { conv: m.conv, have: r, got: m.seq });
        }
    }

    /// 我们的游标比 Hub 的还新：Hub 丢过数据（库被恢复到旧备份之类），之后的新消息会重新用 `last_seq + 1` 起的序号。
    /// 把游标退回去、从那里续订，否则这些新消息会被当成重复丢掉。
    fn on_cursor_ahead(&mut self, session: SessionId, path: &str, f: down::CursorAhead, now: Instant) {
        if !(0..=MAX_SEQ).contains(&f.last_seq) {
            return self.reject_frame(session, path, format!("cursor_ahead last_seq 越界：{}", f.last_seq));
        }
        if !self.subs.contains(&f.conv) {
            return;
        }
        let ls = f.last_seq;
        let had = self.recv.get(&f.conv).copied().unwrap_or(0);
        let after = had.min(ls);
        self.recv.insert(f.conv.clone(), after);
        if let Some(c) = self.cursors.get_mut(&f.conv) {
            *c = (*c).min(ls);
        }
        self.queues.retain_le_seq(&f.conv, ls);
        *self.epoch.entry(f.conv.clone()).or_default() += 1;
        self.ahead_at.insert(f.conv.clone(), ls);
        self.mark();
        if !self.queues.is_overflow(&f.conv) && !self.held.contains_key(&f.conv) {
            self.resync_at.insert(f.conv.clone(), now);
            self.out.push(sub_frame(&f.conv, after));
        }
        self.notes.push(Note::CursorAhead { conv: f.conv, had, hub_last_seq: ls });
    }

    fn on_welcome(&mut self, session: SessionId, path: &str, w: down::Welcome) {
        if !(0..=MAX_SEQ).contains(&w.last_cseq) {
            return self.reject_frame(session, path, format!("welcome last_cseq 越界：{}", w.last_cseq));
        }
        let first = !self.synced;
        self.synced = true;
        // 没有已编号的待发消息时，Hub 记的比我们新说明状态落后（没状态文件重启、或者状态文件是旧的）：接着 Hub 的往下编，
        // 否则新消息会撞上旧 cseq。有已编号的待发消息时交给 conflict 处理
        let assigned = self.outbox.iter().any(|e| e.cseq != 0);
        if !assigned && self.next <= w.last_cseq {
            if self.loaded || !first {
                self.notes.push(Note::StateBehind { next: self.next, hub_last_cseq: w.last_cseq });
            }
            self.next = w.last_cseq + 1;
            self.mark();
        }
        let mut v = 0;
        for i in 0..self.outbox.len() {
            if self.outbox[i].cseq == 0 {
                if self.next > MAX_SEQ {
                    break;
                }
                if v == 0 {
                    v = self.mark();
                }
                let e = &mut self.outbox[i];
                e.cseq = self.next;
                e.num_ver = v;
                self.next += 1;
            }
        }
        if self.is_seq_exhausted() {
            self.freed = true;
        }
        self.kick = true;
        self.welcomes.push(Welcome { session, path: path.into(), last_cseq: w.last_cseq, heads: w.heads, caps: w.caps });
    }

    fn index(&self, mid: &str) -> Option<usize> {
        self.outbox.iter().position(|e| e.mid == mid)
    }

    /// 出箱里第一条已编号的下标（已编号的都在前面）。
    fn first_numbered(&self) -> Option<usize> {
        self.outbox.first().filter(|e| e.cseq != 0).map(|_| 0)
    }

    /// 出箱里已编号的条数（已编号的都在前面）。
    fn numbered(&self) -> usize {
        self.outbox.iter().take_while(|e| e.cseq != 0).count()
    }

    /// `n` 条已编号的消息从 `from` 起重新编号以后，最后一条 `from + n - 1` 还在 `MAX_SEQ` 以内。越界的编号
    /// 状态文件写得进、读不回（`state::load` 只认 `cseq <= MAX_SEQ`、`next_cseq <= MAX_SEQ + 1`），客户端就再也起不来：
    /// 调 [`Self::renumber`] 之前都要先查，不过的整帧按坏帧处理、什么都不改。
    fn renumber_fits(from: i64, n: usize) -> bool {
        let span = i64::try_from(n.saturating_sub(1)).unwrap_or(i64::MAX);
        from >= 1 && from.checked_add(span).is_some_and(|last| last <= MAX_SEQ)
    }

    /// 把所有已编号的待发消息按原顺序从 `from` 起重新编号，标成待重发；落盘之前不会发。调用方已经用
    /// [`Self::renumber_fits`] 查过不越界。
    fn renumber(&mut self, from: i64) {
        debug_assert!(Self::renumber_fits(from, self.numbered()), "renumber 越界：from={from} n={}", self.numbered());
        let v = self.mark();
        let mut n = from;
        for e in &mut self.outbox {
            if e.cseq == 0 {
                break;
            }
            e.cseq = n;
            e.sent_at = None;
            e.num_ver = v;
            n = n.saturating_add(1);
        }
        self.next = n;
        // 正好编到 MAX_SEQ：序号用尽，唤醒卡在 wait_outbox 里的调用方，让它拿到 SeqExhausted（同 on_welcome）
        if self.is_seq_exhausted() {
            self.freed = true;
        }
        self.unsure = true;
        self.stats.renumbered += 1;
    }

    fn on_ack(&mut self, session: SessionId, path: &str, a: down::Ack) {
        if !(1..=MAX_SEQ).contains(&a.cseq) || !(0..=MAX_SEQ).contains(&a.expect) {
            return self.reject_frame(session, path, format!("ack 序号越界：cseq={} expect={}", a.cseq, a.expect));
        }
        // 按 mid 删：重新编号前后迟到的 ack 也不会删错。只删这一条；它前面没 ack 的（ack 随旧会话丢了）会在重发时被 Hub
        // 按 mid 认出来、回 dup
        let Some(i) = self.index(&a.mid) else { return };
        let ecseq = self.outbox[i].cseq;
        // 对齐 = Hub 在我们给的编号上收下这条，而且 Hub 记的最后一条就是它。dup 只说明这一条收过，说明不了 Hub 后面没有
        // 别的（比如状态文件是旧备份，Hub 上之后还收过几条）：要看 expect。老 Hub 的 ack 不带 expect（0）：新收下的那条
        // 一定是 Hub 的最后一条，dup 则不算
        let aligned = a.cseq == ecseq && (Some(a.expect) == ecseq.checked_add(1) || (a.expect == 0 && !a.dup));
        // 下面没对齐时会把剩下的已编号消息挪到 expect 起：删这条之前先算好剩下几条、首条是多少，挪完越过 MAX_SEQ 就整帧按坏帧
        // 处理、这条也不删。只往下挪，编号本来都在 MAX_SEQ 以内时不会越界，这里兜住编号已经不对的情况
        if self.unsure && !aligned && a.expect > 0 {
            let mut rest = self.outbox.iter().enumerate().take_while(|(_, e)| e.cseq != 0).filter(|&(j, _)| j != i);
            if let Some((_, first)) = rest.next()
                && first.cseq > a.expect
                && !Self::renumber_fits(a.expect, 1 + rest.count())
            {
                return self.reject_frame(session, path, format!("ack 的 expect={} 让重新编号越界", a.expect));
            }
        }
        self.take_entry(i);
        self.stats.acked += 1;
        if a.dup {
            self.stats.ack_dups += 1;
        }
        if self.unsure {
            if aligned {
                self.unsure = false;
            } else if a.expect > 0 {
                // 还没对齐，但 Hub 告诉了我们它期望的下一条。unsure 时只有出箱头一条在途（就是刚 ack 的这条），剩下的还没发过：
                // 编号比 Hub 期望的大，就直接往下挪到 expect 起（往上的差距交给 conflict）。不挪的话下一条会撞 gap，最后走
                // last 查询，误报一次 hub_lost
                match self.first_numbered() {
                    Some(j) if self.outbox[j].cseq > a.expect => {
                        self.notes.push(Note::Renumber {
                            why: Renumber::Realign,
                            from: self.outbox[j].cseq,
                            to: a.expect,
                            n: self.outbox.len() - j,
                        });
                        self.renumber(a.expect);
                    }
                    None if self.next > a.expect => self.next = a.expect,
                    _ => {}
                }
            }
        }
        self.mark();
        self.kick = true;
    }

    fn on_nack(&mut self, session: SessionId, path: &str, n: down::Nack) {
        if matches!(n.kind(), NackWhy::Gap | NackWhy::Conflict)
            && let Some(x) = n.expect
            && !(1..=MAX_SEQ).contains(&x)
        {
            return self.reject_frame(session, path, format!("nack expect 越界：{x}"));
        }
        let hit = self.index(&n.mid).filter(|&i| self.outbox[i].cseq > 0 && self.outbox[i].cseq == n.cseq);
        // conflict 要把所有已编号的从 expect 起重新编号：`expect` 本身合法（<= MAX_SEQ），但往下编会越过 MAX_SEQ（3 条、
        // expect = MAX_SEQ 时编成 MAX_SEQ..=MAX_SEQ+2）。越界的状态写得进、读不回，按坏帧处理、什么都不改
        if hit.is_some()
            && matches!(n.kind(), NackWhy::Conflict)
            && let Some(x) = n.expect
            && !Self::renumber_fits(x, self.numbered())
        {
            return self.reject_frame(session, path, format!("conflict nack 的 expect={x} 让 {} 条重新编号越界", self.numbered()));
        }
        self.stats.nacks += 1;
        let Some(i) = hit else {
            // 这条已经 ack 了（旧会话上迟到的 nack），或者 nack 针对的是重新编号之前的编号：不用管
            self.stats.stale_nacks += 1;
            return;
        };
        let expect = n.expect.unwrap_or(0);
        match n.kind() {
            NackWhy::Gap | NackWhy::Conflict if expect < 1 => self.stats.stale_nacks += 1,
            NackWhy::Gap => {
                let lowest = self.outbox[0].cseq;
                for e in &mut self.outbox {
                    if e.cseq >= expect {
                        e.sent_at = None;
                    }
                }
                // Hub 期望的比我们最早没 ack 的还小：要么是别的会话上的 nack 迟到了，要么 Hub 丢过数据。发一个 last 查询确认
                // （查询在收到这之前的 ack 之后才发，回答一定不旧）
                if expect < lowest && self.last_q.is_none() {
                    self.qid += 1;
                    self.last_q = Some((self.qid, lowest));
                    self.out.push(Up::Last(up::Last { id: self.qid }).to_text());
                }
            }
            NackWhy::Conflict => {
                // Hub 在这个 cseq 上存的是另一条：我们的编号过期了（状态文件是旧的，或者同一 cid 有别的进程在发）
                self.notes.push(Note::Renumber { why: Renumber::Conflict, from: self.outbox[0].cseq, to: expect, n: self.outbox.len() });
                self.renumber(expect);
            }
            NackWhy::IdClash => {
                // 随机 id 撞了（几乎不可能）：换一个，落盘之后再发
                let v = self.mark();
                let e = &mut self.outbox[i];
                e.mid = new_mid();
                e.sent_at = None;
                e.num_ver = v;
                self.notes.push(Note::IdClash { cseq: n.cseq });
            }
            NackWhy::Bad => {
                // Hub 永远不会收这条（本地校验和 Hub 一致，不该发生）：丢掉，后面的往前挪一位补上空号
                let e = self.take_entry(i);
                self.notes.push(Note::Rejected { cseq: e.cseq, conv: e.conv, size: e.body.len() });
                let v = self.mark();
                for x in &mut self.outbox[i..] {
                    if x.cseq != 0 {
                        x.cseq -= 1;
                        x.sent_at = None;
                        x.num_ver = v;
                    }
                }
                self.next -= 1;
            }
            NackWhy::Other => {}
        }
        self.kick = true;
    }

    fn on_last(&mut self, session: SessionId, path: &str, l: down::Last) {
        if !(0..=MAX_SEQ).contains(&l.last_cseq) {
            if self.last_q.is_some_and(|(id, _)| l.id != 0 && l.id == id) {
                self.last_q = None;
            }
            return self.reject_frame(session, path, format!("last_cseq 越界：{}", l.last_cseq));
        }
        let Some((id, base)) = self.last_q else { return };
        if l.id == 0 || l.id != id {
            return;
        }
        self.last_q = None;
        if l.last_cseq >= base - 1 || self.first_numbered().is_none() {
            return;
        }
        // Hub 收下并 ack 过的 [last+1, base-1] 不见了（库被恢复到旧备份之类）。那几条我们已经删了，补不回来；把待发的从
        // last+1 起重新编号，免得卡死
        let from = l.last_cseq + 1;
        // 查询发出以后出箱可能又被往下重新编号、又编了新的，这时从 from 起是往上挪，同样可能越过 MAX_SEQ
        if !Self::renumber_fits(from, self.numbered()) {
            return self.reject_frame(session, path, format!("last_cseq={} 让 {} 条重新编号越界", l.last_cseq, self.numbered()));
        }
        self.notes.push(Note::HubLost { lost_from: from, lost_to: base - 1, n: self.outbox.len() });
        self.renumber(from);
        self.kick = true;
    }

    /// 现在该发（或者重发）的 pub：(mid, 帧)。标成已发；发不出去的调用方用 `unsend` 退回。
    pub fn due(&mut self, now: Instant) -> Vec<(String, String)> {
        let window = if self.unsure { 1 } else { self.cfg.window };
        let rt = self.cfg.retransmit;
        let recent = |e: &Entry| e.sent_at.is_some_and(|t| now.saturating_duration_since(t) < rt);
        let mut inflight = self.outbox.iter().filter(|e| recent(e)).count();
        let mut out = Vec::new();
        for e in &mut self.outbox {
            if e.cseq == 0 {
                break;
            }
            if self.cfg.persist && e.num_ver > self.saved_ver {
                break; // 编号还没落盘：先别发（发了之后崩溃，重启时的编号就比 Hub 旧了）
            }
            if recent(e) {
                continue;
            }
            if inflight >= window {
                break;
            }
            if e.sent_at.is_some() {
                self.stats.resent += 1;
            }
            e.sent_at = Some(now);
            inflight += 1;
            out.push((
                e.mid.clone(),
                Up::Pub(up::Pub { mid: e.mid.clone(), cseq: e.cseq, conv: e.conv.clone(), body: e.body.to_vec() }).to_text(),
            ));
        }
        out
    }

    pub fn unsend(&mut self, mids: &[String]) {
        for e in &mut self.outbox {
            if mids.contains(&e.mid) {
                e.sent_at = None;
            }
        }
    }

    // ---- 交付 ----

    /// 到点的暂停 conv 从游标处续订；因为队列满暂停的 conv 在全局队列降到一半以下、或者它自己在队列和交付中的消息都处理完且
    /// 队列有空位时续订（不再等全局队列彻底清空，免得被一直活跃的别的 conv 饿死）。返回下一个到点的时刻。
    pub fn release(&mut self, now: Instant) -> Option<Instant> {
        let mut wake: Option<Instant> = None;
        let due: Vec<String> = self.held.iter().filter(|&(_, &at)| at <= now).map(|(c, _)| c.clone()).collect();
        for (_, &at) in self.held.iter().filter(|&(_, &at)| at > now) {
            wake = Some(wake.map_or(at, |w| w.min(at)));
        }
        for c in due {
            self.held.remove(&c);
            self.resync_at.insert(c.clone(), now);
            let after = self.recv.get(&c).copied().unwrap_or(0);
            self.out.push(sub_frame(&c, after));
        }
        for c in self.queues.resume_overflow(self.cfg.max_queue, self.cfg.max_queue_bytes) {
            self.resync_at.insert(c.clone(), now);
            let after = self.recv.get(&c).copied().unwrap_or(0);
            self.out.push(sub_frame(&c, after));
        }
        wake
    }

    /// 下一条要交付的消息（高优 `sys` 车道优先于普通业务车道，各自独立维护 `delivering` 槽）。
    pub fn next_delivery(&mut self) -> Option<(Msg, u64, u32)> {
        let m = self.queues.pop_next()?;
        let ep = self.epoch.get(&m.conv).copied().unwrap_or(0);
        let a = self.attempts.entry(m.conv.clone()).or_insert_with(|| (m.seq, m.mid.clone(), 0));
        if a.0 != m.seq || a.1 != m.mid {
            *a = (m.seq, m.mid.clone(), 0);
        }
        a.2 = a.2.saturating_add(1);
        let n = a.2;
        Some((m, ep, n))
    }

    /// 交给交付方的那条没交出去（`Inbox` 刚好满或关了）：放回对应车道队头，游标不动。
    pub fn undeliver(&mut self, m: Msg) {
        if let Some(a) = self.attempts.get_mut(&m.conv)
            && a.0 == m.seq
            && a.1 == m.mid
        {
            a.2 -= 1;
            if a.2 == 0 {
                self.attempts.remove(&m.conv);
            }
        }
        self.queues.undeliver(m);
    }

    /// 交付完了一条。只有 `Ack` 推进游标（并且清掉这一条的交付次数）；`Retry` 和 `Dropped` 都退回这条之前并暂停该 conv。
    pub fn delivered(&mut self, conv: &str, seq: i64, ep: u64, how: Done, now: Instant) {
        self.queues.finish_delivering(conv);
        match how {
            Done::Ack => {
                self.attempts.remove(conv);
            }
            Done::Retry => {
                self.stats.retries += 1;
                return self.hold(conv, seq, ep, now);
            }
            Done::Dropped => {
                self.stats.dropped += 1;
                return self.hold(conv, seq, ep, now);
            }
        }
        self.backoff.remove(conv);
        let cur_ep = self.epoch.get(conv).copied().unwrap_or(0);
        let cursor = self.cursors.get(conv).copied().unwrap_or(0);
        let recv = self.recv.get(conv).copied().unwrap_or(0);
        if ep == cur_ep && seq > cursor && seq <= recv {
            self.cursors.insert(conv.into(), seq);
        }
        self.stats.delivered += 1;
        self.mark();
    }

    fn hold(&mut self, conv: &str, seq: i64, ep: u64, now: Instant) {
        let mut low = self.recv.get(conv).copied().unwrap_or(0);
        if ep == self.epoch.get(conv).copied().unwrap_or(0) || seq <= self.ahead_at.get(conv).copied().unwrap_or(0) {
            low = low.min(seq - 1);
        }
        self.queues.drop_conv_for_hold(conv, &mut low);
        self.recv.insert(conv.into(), low.max(0));
        let b = self.backoff.get(conv).copied().unwrap_or(RETRY_MIN);
        self.held.insert(conv.into(), now + b);
        self.backoff.insert(conv.into(), (b * 2).min(RETRY_MAX));
    }

    // ---- 在线、信令 ----

    pub fn next_rq(&mut self, prefix: char) -> String {
        self.rq_n += 1;
        format!("{prefix}{}", self.rq_n)
    }

    /// 请求已经写到了 `session` 上，等它的回复。
    pub fn await_reply(&mut self, rq: String, kind: ReqKind, session: SessionId, tx: oneshot::Sender<Result<Reply, LinkError>>) {
        // 调用方已经不等了的（超时放弃）顺手清掉
        self.pending.retain(|_, p| !p.tx.is_closed());
        self.pending.insert(rq, Pending { kind, session, tx });
    }

    fn take_pending(&mut self, rq: &str, kind: ReqKind) -> Option<Pending> {
        // 对不上的、类型不对的丢掉（已经超时放弃了的、或者 Hub 回了个空 rq）
        if self.pending.get(rq)?.kind != kind {
            return None;
        }
        self.pending.remove(rq)
    }

    fn on_who(&mut self, w: down::Who) {
        let Some(p) = self.take_pending(&w.rq, ReqKind::Who) else { return };
        let r = match w.why {
            Some(why) => Err(LinkError::Rejected(why)),
            None => Ok(Reply::Who(w.online.unwrap_or_default())),
        };
        let _ = p.tx.send(r);
    }

    fn on_sig_ack(&mut self, a: down::SigAck) {
        let Some(p) = self.take_pending(&a.rq, ReqKind::Sig) else { return };
        let r = match a.why.as_deref() {
            None => Ok(Reply::Sig(a.n)),
            Some("rate") => Err(LinkError::Rate),
            Some(w) => Err(LinkError::Rejected(w.into())),
        };
        let _ = p.tx.send(r);
    }

    fn on_sig(&mut self, s: down::Sig) {
        if self.cfg.signals {
            self.sigs.push(Sig { rq: s.rq, from: s.from, to: s.to, ts: s.ts, body: s.body });
        }
    }

    /// 停的时候：还在等回复的都不会有回复了。
    pub fn fail_pending(&mut self) {
        for (_, p) in self.pending.drain() {
            let _ = p.tx.send(Err(LinkError::NotConnected));
        }
    }

    pub fn pending_len(&self) -> usize {
        self.outbox.len()
    }
}

#[cfg(test)]
mod tests;

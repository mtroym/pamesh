//! 会话里一条路由的记账（写路径、按路由确认、存活）。

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;

use super::live::{RinRing, Suspect};
use crate::transport::TransportCloser;
use crate::types::RouteKind;
use crate::wire::route::ByeReason;

/// 路由代号：会话里递增、不复用（「路由的位图」的实现口径：用递增的代号代替复用槽位的位图，摘掉的路由的代号
/// 不会被新路由拿到，新路由也就继承不了旧路由在重传缓冲里的记录，实现自定）。
pub type RouteId = u64;

/// 小帧队列里的东西。ACK 的值在写出时现填。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Small {
    Ack,
    Ping(u64),
    Pong(u64, u64),
    Bye(ByeReason),
}

/// 关路由的方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseMode {
    /// 写 BYE，然后等对方关（最多 2 秒），这期间只读不写。
    WaitPeer,
    /// 把 BYE 交给写协程，最多等 1 秒写出去；写出去了再等对方关，最多 1 秒，到点自己关。
    Flush,
    /// 不发 BYE，立即关（Noise 解不开、承载断了、收到了 BYE）。
    Silent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteStatus {
    Live,
    Closing(CloseMode),
}

/// 本端在这条路由上写出的一个 PING。
#[derive(Debug, Clone, Copy)]
pub struct PingRec {
    pub id: u64,
    /// 真正写完的时刻（RTT 从这里算）；取出还没写完时为 `None`。
    pub sent: Option<Instant>,
    /// 写出时这条路由的 `written`（PONG 回来，`proven` 推到这里；也用来判「写在最后一帧会话帧之后」）。
    pub written_at: u64,
    /// 探测 PING；别的（周期、新路由连发、被 W 挡住时补的）都当周期 PING。
    pub probe: bool,
    /// 写出时这条路由的在途量是 0（空载样本的第一个条件，`rtt_idle`）。
    pub idle: bool,
    /// 写出时这条路由上收到过几个 SESS（第二个条件：到 PONG 之前没再收到）。
    pub sess_rx_at: u64,
}

/// 新直连的验证（只有主控方的直连有）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verify {
    /// 不用验证（Relay、本机管道、响应方的路由），或者已经验证过了。
    Done,
    /// 还没验证：不当发送路由（别的活路由都死了或可疑时除外，选上就当场算验证过）、不参加「换到更好的」。
    Pending,
}

pub struct Route {
    pub id: RouteId,
    pub kind: RouteKind,
    pub status: RouteStatus,
    /// BYE 已经交给写协程写出（之后这条路由不再写任何东西）。
    pub bye_sent: bool,
    /// 叫醒这条路由的写协程。
    pub notify: Arc<Notify>,
    pub closer: Arc<TransportCloser>,
    /// 本端是这条路由的发起方（发 Noise 第 1 条的一方）。
    #[allow(dead_code)]
    pub we_initiated: bool,
    /// 收到过对方在这条路由上的非 BYE 传输消息（新建会话的确认；恢复窗口要不要重新计时）。
    pub peer_heard: bool,
    pub attached_at: Instant,
    // ── 存活的记账 ──
    pub srtt: Option<Duration>,
    /// 最近 5 个空载样本（`rtt_idle` = 它们的最小值，不按时间过期）。
    pub idle_samples: VecDeque<Duration>,
    pub t_progress: Instant,
    /// 挂上以后有过进展（「并行建 Relay」的「建成」要看它）。
    pub progressed: bool,
    /// 最近一次从「不在等」变成「在等」的时刻。
    pub t_wait: Option<Instant>,
    /// 上一次算的「在等」（`t_wait` 只在从 false 变成 true 时记）。
    pub waiting: bool,
    /// 最近一次带来进展或者对方的新数据（保留集合用）。
    pub last_activity: Instant,
    /// 最近一次不再是发送路由的时刻（保留集合：「换下来 10 秒后」）。
    pub last_send_at: Option<Instant>,
    /// 最近一次因为可疑被换下发送路由的时刻（`swapped_hold` 内不再选它）。
    pub swapped_out_at: Option<Instant>,
    /// 那次换下以后多久不再当发送路由：30 秒；主控方的直连按反复的次数翻倍，最长 10 分钟。
    pub swapped_hold: Duration,
    /// 可疑：锁存到这条路由有进展。
    pub suspect: Option<Suspect>,
    /// 「探测 PING」第 2 条：到这个时刻还没有进展就标可疑。
    pub probe_mark: Option<Instant>,
    /// `R_in`：最近约 2 秒收到、解得开的传输消息的字节数。
    pub rin: RinRing,
    /// 最近一次收到解得开的传输消息（排队动作的结局：死前 10 秒有没有收到东西）。
    pub last_rx: Option<Instant>,
    /// 这条路由上收到过几个 SESS（空载样本的第二个条件）。
    pub sess_rx: u64,
    /// 新直连的验证。
    pub verify: Verify,
    /// 收到过几个 PONG；挂上时连发的 3 个 PING（id 1–3）回了几个。
    pub pongs: u32,
    /// 最近一次收到本端 PING 的 PONG（当前的静默可疑时，挑最近回过 PONG 的路由用它）。
    pub last_pong: Option<Instant>,
    pub initial_answered: u32,
    /// 写协程手里正在写的这一帧是从什么时候开始写的（写超时按进度算）；没在写为 `None`。
    pub writing_since: Option<Instant>,
    // ── PING ──
    pub next_ping_id: u64,
    /// 在途的 PING，最多 8 个，更早的忘掉。
    pub pings: VecDeque<PingRec>,
    pub initial_pings_left: u32,
    pub next_ping_at: Instant,
    pub ping_queued: bool,
    /// 排着的那个 PING 是探测 PING。
    pub queued_probe: bool,
    // ── 小帧队列 ──
    pub smallq: VecDeque<Small>,
    pub pongs_queued: usize,
    // ── 按路由的确认──
    pub last_ack_sent: u64,
    pub owed_since: Option<Instant>,
    pub unacked_frames: u32,
    pub unacked_bytes: usize,
    // ── 发送游标、在途量──
    /// 下一个要写的 `seq`。从不往回退。
    pub cursor: u64,
    /// 写进这条路由承载的会话帧（计量）之和。
    pub written: u64,
    /// 其中确定已经从这条路由送到对方的部分。在途量 = `written − proven`。
    pub proven: u64,
    /// 这条路由写过的、别的路由也写过的帧里，最靠后的那一帧写完时的 `written`（被 W 挡住时补 PING 用：
    /// `proven` 没到这里，在途量里就有确认推不动的帧）。
    pub multi_end: u64,
    /// B：最近 1 秒被确认的、最后写在这条路由上的帧（时刻，计量）。成为发送路由时清空。
    pub b_acked: VecDeque<(Instant, u64)>,
}

/// 最近几个空载样本。
const IDLE_SAMPLES: usize = 5;

impl Route {
    pub fn new(id: RouteId, kind: RouteKind, notify: Arc<Notify>, closer: Arc<TransportCloser>, we_initiated: bool, now: Instant) -> Self {
        Route {
            id,
            kind,
            status: RouteStatus::Live,
            bye_sent: false,
            notify,
            closer,
            we_initiated,
            peer_heard: !we_initiated,
            attached_at: now,
            srtt: None,
            idle_samples: VecDeque::new(),
            t_progress: now,
            progressed: false,
            t_wait: None,
            waiting: false,
            last_activity: now,
            last_send_at: None,
            swapped_out_at: None,
            swapped_hold: Duration::ZERO,
            suspect: None,
            probe_mark: None,
            rin: RinRing::new(now),
            last_rx: None,
            sess_rx: 0,
            verify: Verify::Done,
            pongs: 0,
            last_pong: None,
            initial_answered: 0,
            writing_since: None,
            next_ping_id: 1,
            pings: VecDeque::new(),
            initial_pings_left: crate::consts::INITIAL_PINGS,
            next_ping_at: now,
            ping_queued: false,
            queued_probe: false,
            smallq: VecDeque::new(),
            pongs_queued: 0,
            last_ack_sent: 0,
            owed_since: None,
            unacked_frames: 0,
            unacked_bytes: 0,
            cursor: 1,
            written: 0,
            proven: 0,
            multi_end: 0,
            b_acked: VecDeque::new(),
        }
    }

    pub fn live(&self) -> bool {
        self.status == RouteStatus::Live
    }

    /// 空载 RTT：最近 5 个空载样本的最小值。
    pub fn rtt_idle(&self) -> Option<Duration> {
        self.idle_samples.iter().min().copied()
    }

    /// 门限里的 `rtt`：有 `rtt_idle` 取它，没有取 `srtt`，都没有按 0 算。
    pub fn rtt_thr(&self) -> Duration {
        self.rtt_idle().or(self.srtt).unwrap_or_default()
    }

    /// 在途量：`written − proven`。
    pub fn inflight(&self) -> u64 {
        self.written - self.proven
    }

    /// 收到一个 RTT 样本：第一个直接取，之后 α = 1/8。
    pub fn rtt_sample(&mut self, rtt: Duration) {
        self.srtt = Some(match self.srtt {
            None => rtt,
            Some(s) => (s * 7 + rtt) / 8,
        });
    }

    pub fn idle_sample(&mut self, rtt: Duration) {
        if self.idle_samples.len() >= IDLE_SAMPLES {
            self.idle_samples.pop_front();
        }
        self.idle_samples.push_back(rtt);
    }

    /// `proven` 推到 `to`（只往前）。
    pub fn prove(&mut self, to: u64) {
        self.proven = self.proven.max(to.min(self.written));
    }

    /// B：最近 1 秒被确认的、最后写在这条路由上的帧的计量之和。
    pub fn b(&mut self, now: Instant) -> u64 {
        while self.b_acked.front().is_some_and(|(t, _)| now.saturating_duration_since(*t) >= Duration::from_secs(1)) {
            self.b_acked.pop_front();
        }
        self.b_acked.iter().map(|(_, m)| m).sum()
    }

    pub fn b_add(&mut self, now: Instant, meter: u64) {
        match self.b_acked.back_mut() {
            Some((t, m)) if *t == now => *m += meter,
            _ => self.b_acked.push_back((now, meter)),
        }
        let _ = self.b(now);
    }

    /// 有一个还没回的探测 PING（排着的也算）。
    pub fn probe_outstanding(&self) -> bool {
        (self.ping_queued && self.queued_probe) || self.pings.iter().any(|p| p.probe)
    }

    /// 往小帧队列放 ACK：只留一条，位置不变。
    pub fn queue_ack(&mut self) -> bool {
        if self.smallq.contains(&Small::Ack) {
            return false;
        }
        self.smallq.push_back(Small::Ack);
        true
    }

    /// 回 PONG：排队的 PONG 到 60 个时丢掉新来的。
    pub fn queue_pong(&mut self, id: u64, ts: u64) -> bool {
        if self.pongs_queued >= crate::consts::SMALLQ_PONG_MAX || self.smallq.len() >= crate::consts::SMALLQ_MAX {
            return false;
        }
        self.pongs_queued += 1;
        self.smallq.push_back(Small::Pong(id, ts));
        true
    }

    /// 发 PING：本端自己的 PING 最多一个在排。
    pub fn queue_ping(&mut self) -> bool {
        if self.ping_queued {
            return false;
        }
        let id = self.next_ping_id;
        self.next_ping_id += 1;
        self.ping_queued = true;
        self.queued_probe = false;
        self.smallq.push_back(Small::Ping(id));
        true
    }

    /// 发探测 PING：经小帧队列；已经有一个本端的 PING 在排，就把它当探测 PING。
    pub fn queue_probe(&mut self) {
        self.queue_ping();
        self.queued_probe = true;
    }

    /// 发 BYE：最多一个在排，排在最后，之后不再写任何东西。
    pub fn queue_bye(&mut self, r: ByeReason) {
        if !self.smallq.iter().any(|s| matches!(s, Small::Bye(_))) {
            self.smallq.push_back(Small::Bye(r));
        }
    }

    /// 欠对方一个确认。`counted`：这个 SESS 让 recv 前进了或者进了重排缓冲（带计量）；`None` = 重复帧。
    pub fn owe_ack(&mut self, now: Instant, counted: Option<usize>) {
        if self.owed_since.is_none() {
            self.owed_since = Some(now);
        }
        if let Some(m) = counted {
            self.unacked_frames += 1;
            self.unacked_bytes += m;
        }
    }

    /// 带着 `recv` 的帧（SESS 或 ACK）写出去了：这份确认清掉。
    pub fn ack_carried(&mut self, recv: u64) {
        self.last_ack_sent = recv;
        self.owed_since = None;
        self.unacked_frames = 0;
        self.unacked_bytes = 0;
    }
}

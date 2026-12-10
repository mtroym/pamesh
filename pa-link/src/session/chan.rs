//! 通道的状态。状态机和流控的判断在 `session::Core` 里，这里只放数据。

use bytes::{Buf, BytesMut};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Waker;
use tokio::sync::oneshot;
use tokio::task::AbortHandle;
use tokio::time::Instant;

use crate::consts::CHAN_WINDOW;
use crate::error::{ChannelReset, LocalReason};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChanState {
    /// 本端发了 OPEN，等 ACCEPT / REJECT。这时只能发 RESET（放弃）。
    OpenSent,
    /// 对方开的，处理函数还没决定（算「等回应的 OPEN」）。
    AwaitDecision,
    /// 打开了。
    Open,
    /// 结束了（协议上）。句柄可能还在读缓冲里剩下的字节。
    Ended,
}

/// 通道为什么结束（交给上层的东西）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndCause {
    /// 对方的 RESET、REJECT 帧里的原因。
    Peer(String),
    /// 本地原因。
    Local(LocalReason),
    /// 本端自己结束的：句柄 `reset`、Dial 超时放弃、本端回了 REJECT。之后再读写报「本端已经 RESET」。
    Own,
}

impl EndCause {
    /// 交给上层的 RESET 原因；本端自己结束的没有（`None`）。
    pub fn channel_reset(&self) -> Option<ChannelReset> {
        match self {
            EndCause::Peer(r) => Some(ChannelReset::Peer(r.clone())),
            EndCause::Local(r) => Some(ChannelReset::Local(*r)),
            EndCause::Own => None,
        }
    }
}

/// Dial 等 OPEN 的结果。
#[derive(Debug)]
pub enum OpenOutcome {
    Accepted(bytes::Bytes),
    /// 对方的 REJECT。`retry`：自动重试第 1 种——原因是 `closing`，而且交付它的时候本端在这个会话上已经进入结束中
    /// （不在结束中时收到的 `closing` 当普通的 REJECT）。
    Rejected {
        reason: String,
        retry: bool,
    },
    /// 还没等到回应通道就结束了，OPEN 已经写出去过：不重试。
    Reset(ChannelReset),
    /// 会话在本端结束了，而 OPEN 还没写到任何一条路由上，或者 `new` 在被确认之前因为收到对方的 BYE 作废：
    /// 自动重试第 3 种。带的是重试用过了时要报的本地原因。
    Unsent(ChannelReset),
}

/// 「没做决定的处理函数」在（本地身份，对端 FPR）上占的一个名额：跟着通道表项走，表项删掉（句柄做了决定、
/// 被 drop）或者整个 `Core` 析构时放回。会话结束不放：处理函数不理取消、攥着句柄不放时，它照样算在这个对端头上。
pub struct HandlerSlot(Arc<AtomicUsize>);

impl HandlerSlot {
    /// 计数没到 `max` 就占一个（比较再加，同一对端的几个会话各在自己的锁里交付 OPEN，不会一起越过上限）。
    /// 手写比较交换循环：`fetch_update` 在新的 stable（1.100）上已弃用、改名 `try_update`，而 `try_update` 1.95 才稳定，
    /// 高于工作区的 MSRV 1.89。
    pub fn claim(count: &Arc<AtomicUsize>, max: usize) -> Option<HandlerSlot> {
        let mut n = count.load(Ordering::SeqCst);
        loop {
            if n >= max {
                return None;
            }
            match count.compare_exchange_weak(n, n + 1, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => return Some(HandlerSlot(count.clone())),
                Err(cur) => n = cur,
            }
        }
    }
}

impl Drop for HandlerSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

pub struct Chan {
    pub id: u32,
    /// 本端开的。
    pub local: bool,
    pub state: ChanState,
    /// 诊断用（会话逻辑不读）。
    #[allow(dead_code)]
    pub service: String,
    /// 本端开的：OPEN 的 seq（判「写出去过没有」）。
    pub open_seq: u64,
    // ── 写方向（本端 → 对方）──
    /// 本端发了 CLOSE（半关）。
    pub wr_closed: bool,
    /// 收到的总额度：256 KiB + 收到的 CREDIT 之和（u64）。
    pub credit_total: u64,
    /// 发出的 DATA 总字节（第一次入重传缓冲时计）。
    pub sent_total: u64,
    // ── 读方向（对方 → 本端）──
    /// 对方发了 CLOSE。
    pub rd_closed: bool,
    /// 给出的总额度：256 KiB + 生成的 CREDIT 之和。
    pub given_total: u64,
    /// 收到的 DATA 总字节。
    pub recv_total: u64,
    /// 接收缓冲：按字节存，最多 256 KiB。
    pub buf: BytesMut,
    /// 上层已经读走、还没报成 CREDIT 的字节，以及从什么时候开始攒的。
    pub unreported: u64,
    pub unreported_since: Option<Instant>,
    /// 结束的原因。`None` = 正常结束（两个方向都 CLOSE 了）或者还没结束。
    pub reset: Option<EndCause>,
    pub read_waker: Option<Waker>,
    pub write_waker: Option<Waker>,
    /// Dial 在等 ACCEPT / REJECT。
    pub open_tx: Option<oneshot::Sender<OpenOutcome>>,
    /// 预留了内存预算（256 KiB）。
    pub reserved: bool,
    /// 上层的句柄还在（`Channel` 或者 `OpenRequest`）。句柄没了、协议上也结束了，才从表里删掉。
    pub handle_alive: bool,
    /// 对方开的：ACCEPT 登记进会话了（`accept` 的第 4 步），在等普通额度、等分 `seq`。登记了就不能撤回：
    /// 句柄没了，由会话层照发，分到 `seq` 以后再 RESET `abort`。
    pub accept_result: Option<bytes::Bytes>,
    /// 对方开的：来件句柄还在、还没做决定（每会话最多 32 个；带着它在这个对端头上占的
    /// 名额）。从交付 OPEN、交给 node 起算（这时句柄还没造出来，只会数得多），做了决定或者句柄 drop 了才清；
    /// 对方 RESET 了、会话结束了也照样算。
    pub undecided: Option<HandlerSlot>,
    /// 对方开的：跑处理函数的任务。通道在做决定之前结束就 abort。
    pub task: Option<AbortHandle>,
    /// 对方开的：等 ACCEPT 分到 `seq` 的 `accept` 调用。
    pub accept_waker: Option<Waker>,
}

impl Chan {
    pub fn new(id: u32, local: bool, state: ChanState, service: String) -> Self {
        Chan {
            id,
            local,
            state,
            service,
            open_seq: 0,
            wr_closed: false,
            credit_total: 0,
            sent_total: 0,
            rd_closed: false,
            given_total: 0,
            recv_total: 0,
            buf: BytesMut::new(),
            unreported: 0,
            unreported_since: None,
            reset: None,
            read_waker: None,
            write_waker: None,
            open_tx: None,
            reserved: false,
            handle_alive: true,
            accept_result: None,
            undecided: None,
            task: None,
            accept_waker: None,
        }
    }

    /// 通道打开时开始算窗口：开的一方收到 ACCEPT、接的一方发出 ACCEPT。
    pub fn start_windows(&mut self) {
        self.credit_total = CHAN_WINDOW;
        self.given_total = CHAN_WINDOW;
    }

    pub fn ended(&self) -> bool {
        self.state == ChanState::Ended
    }

    /// 本端还能往对方写多少字节（发送方算的窗口）。
    pub fn window(&self) -> u64 {
        self.credit_total.saturating_sub(self.sent_total)
    }

    pub fn wake_all(&mut self) {
        if let Some(w) = self.read_waker.take() {
            w.wake();
        }
        if let Some(w) = self.write_waker.take() {
            w.wake();
        }
        if let Some(w) = self.accept_waker.take() {
            w.wake();
        }
    }

    /// 从接收缓冲读走最多 `out.len()` 字节。
    pub fn take_bytes(&mut self, out: &mut [u8]) -> usize {
        let n = out.len().min(self.buf.len());
        out[..n].copy_from_slice(&self.buf[..n]);
        self.buf.advance(n);
        n
    }
}

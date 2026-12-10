//! 关连接时的「lingering close」：丢掉一条连接时先发 FIN，再把对方还在发的数据读掉扔掉，直到对方关；对方关了以后
//! 再等我们发出去的东西（关闭帧、响应的尾巴、FIN）都被确认，然后才真正关 fd。
//!
//! 为什么要：我们主动关的时候对方可能还在写。tungstenite 一看帧头超限就报错，不会读完这一帧；这时直接关 socket，
//! 内核看到接收缓冲里还有没读的数据，会回 RST 而不是 FIN。对方的写操作报 connection reset，接收缓冲里的关闭帧
//! 也可能被丢掉，于是看不到 1009。所以关闭时要把对方剩下的帧读完扔掉，这里在 socket 这一层做。
//!
//! 包在 hyper 下面：`serve_conn` 把每条连接的 IO 包成 `Linger`（里面是 `sock::Sock`，直连口是 TLS 套着它），
//! 按这条连接的 `sock::Ctl` 决定丢掉的时候怎么关：
//! - 我们发了关闭帧（`ws::Wire::close` → `Ctl::graceful`）：linger；
//! - 中止（`Ctl::abort`：写超时、关闭帧发不出去、读超时、半开）：不 linger，`Sock` 直接 RST；
//! - 别的（普通 HTTP 连接、对方先关的）：发送队列空就照常直接关；还有数据没被确认（`Connection: close` 的响应、
//!   回给对方的关闭帧还在路上）也 linger，让对方读完，不然 `Sock` 只能 RST。
//!
//! 等多久：和写超时一样按进度算（`Lim`）。对方还在确认我们发的字节（发送队列在变短），就接着等；
//! 连续 `stall` 没有进展、或者一共等了 `max`，才放弃。原来是总共 5 秒：网络差、但一直在读的客户端，`Connection: close`
//! 的大响应（直连口上读速低于约 16 KB/s）或者关闭帧前面堆着的几十 KB 读不完就被 RST 截断；正常关闭应该是 FIN 跟在数据后面、
//! 由内核接着送。放弃时（对方不读、读得慢到 `max` 也读不完），丢掉 `Sock` 时它发 RST：不留带着发送缓冲的孤儿。
//! 停机时主流程先等所有连接退出（交给了 linger 任务的也算退出），关库，再等 linger
//! 任务都结束，最多 3 秒（`lib.rs` 的 `finish`；linger 任务都登记在 `Pools::tasks` 里）。1001 已经交给 rustls 或内核的
//! 连接，借这 3 秒让客户端读完；3 秒内还没把关闭帧写出去的，停机的 1001 握手到点时已经中止（RST）。
//! 还没等完的随 `rt.shutdown_timeout` 一起丢，`Sock` 按发送队列定 RST。
//!
//! 名额分池。原来进程级一共 64 个，谁都能占：没令牌的人流水线发一串 `GET /nope`、最后一个带
//! `Connection: close`、接收缓冲设小以后不读也不关，单个来源约 13 条/秒就能一直占满；这期间持令牌用户的正常关闭只要
//! 发送队列不空就被 RST。现在：
//! - 持令牌的连接（`Ctl::authed`：升级后的 WebSocket，或者这条连接上出示过对的令牌）用 `Pool::authed`：进程级
//!   `AUTHED_SLOTS` 个，每个来源（`Ctl::source`，IPv6 按 /64）最多 `AUTHED_PER_SOURCE` 个，按 `AUTHED_LIM` 等；
//! - 没令牌的（404、403、ACME 验证的响应……）用所在监听自己的小池（`Pool::plain`，大小是 `ListenCfg::linger`），
//!   每个来源最多 `PLAIN_PER_SOURCE` 个，按 `PLAIN_LIM` 最多等 5 秒（和原来一样）。没令牌的人灌满的只是这个小池：
//!   满了的没令牌连接发送队列不空就 RST（它们本来就只是错误页），持令牌用户的池子不受影响。
//!
//! 两种池子加起来正好是原来的 64 条（`lib.rs` 里编译期检查）。linger 里**一直在读**对方发来的、读了就扔：
//! 直连口的 shutdown 是 tokio-rustls 的，要先把 rustls 里没发完的 TLS 记录写出去才轮到 `SHUT_WR`，对方不读时
//! 这一步会卡住（最多 `stall`，有进展的话到 `max`）。原来卡着的这段时间不读 socket，持令牌的人边不读边往 Hub 灌，接收
//! 方向就堆满（35–47 KB）；现在 shutdown 和读一起 poll（`shutdown_draining`），接收方向不攒。每条的上界（用户态是
//! macOS debug 版的实测 footprint，内核按 `SOCK_BUF` 32 KiB、Linux 记账翻倍：发送 `wmem_queued` 实测最多
//! 81920，接收 `rmem_alloc` 没人读时实测 35–47 KB）：
//!
//! | 监听 | 用户态 | 内核发送 | 内核接收 | 每条 |
//! |---|---|---|---|---|
//! | 本机口、ACME 口（明文） | 约 26 KB | ≤ 80 KB | 一直在读，约 0（任务被饿着时最多约 47 KB） | 约 106 KB（≤ 153 KB） |
//! | 直连口（TLS） | 约 83 KB | ≤ 80 KB | 同上 | 约 163 KB（≤ 210 KB） |
//!
//! 合计（最坏：持令牌的 52 条都放到直连口，每个来源 16 条、4 个来源就够）：持令牌 52 × 163 KB ≈ 8.5 MB，没令牌的三个
//! 小池 4 × 106 + 4 × 163 + 4 × 106 KB ≈ 1.5 MB，一共约 10 MB；接收方向也按满算（Hub 的任务读不上）是 64 × 47 KB 再加
//! 约 3 MB，封顶约 13 MB。
//! 名额由调用方注入（`Pools`）：线上 `lib.rs` 建一份，单测各建各的，互不影响。

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, Interval, MissedTickBehavior};
use tokio_util::task::TaskTracker;

use crate::sock::{Ctl, How};
use crate::{SourceGuard, Sources};

/// 最多读掉对方多少字节（之后不等了）。
const LINGER_BYTES: usize = 16 << 20;
/// 多久看一次进展、发送队列清空了没有。
const LINGER_POLL: Duration = Duration::from_millis(50);
/// 我们发的（含 FIN）都确认了、只差对方的 EOF 时最多再等多久（对方收到了关闭帧，正常客户端马上就关）。
const EOF_WAIT: Duration = Duration::from_secs(5);

/// 一条连接在 linger 里最多等多久。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lim {
    /// 连着这么久发送队列一点没变短（对方没确认任何字节）就放弃
    pub stall: Duration,
    /// 一共最多等这么久
    pub max: Duration,
}

/// 持令牌的：规则和写超时一样（`ws::WRITE_TIMEOUT`，连续 10 秒没有进展才断），另加 60 秒的总上限。
/// 60 秒里内核发送缓冲（最多约 80 KB）读完只要求对方平均 1.3 KB/s。
pub const AUTHED_LIM: Lim = Lim { stall: Duration::from_secs(10), max: Duration::from_secs(60) };
/// 没令牌的：和原来一样最多 5 秒。
pub const PLAIN_LIM: Lim = Lim { stall: Duration::from_secs(5), max: Duration::from_secs(5) };
/// 持令牌的池子大小、每个来源最多占几个。加上三个监听各自没令牌的小池（`ListenCfg::linger`）一共 64。
pub const AUTHED_SLOTS: usize = 52;
pub const AUTHED_PER_SOURCE: usize = 16;
/// 没令牌的小池里每个来源最多占几个。
pub const PLAIN_PER_SOURCE: usize = 2;

/// 一个 linger 池（见文件开头）。
pub struct Pool {
    slots: Arc<Semaphore>,
    sources: Sources,
    per_source: usize,
    lim: Lim,
}

impl Pool {
    pub fn new(cap: usize, per_source: usize, lim: Lim) -> Arc<Pool> {
        Arc::new(Pool { slots: Arc::new(Semaphore::new(cap)), sources: Sources::default(), per_source, lim })
    }

    /// 持令牌连接的池子（线上一个进程一份）。
    pub fn authed() -> Arc<Pool> {
        Pool::new(AUTHED_SLOTS, AUTHED_PER_SOURCE, AUTHED_LIM)
    }

    /// 一个监听上没令牌连接的小池。
    pub fn plain(cap: usize) -> Arc<Pool> {
        Pool::new(cap, PLAIN_PER_SOURCE, PLAIN_LIM)
    }

    /// 占一个名额：池子满了、或者这个来源占满了是 None。
    fn enter(&self, src: u128) -> Option<Slot> {
        let permit = self.slots.clone().try_acquire_owned().ok()?;
        let source = self.sources.enter(src, self.per_source)?;
        Some(Slot { _permit: permit, _source: source })
    }

    /// 还剩几个名额（单测看）。
    #[cfg(test)]
    pub fn available(&self) -> usize {
        self.slots.available_permits()
    }
}

/// 占着的一个 linger 名额（池子和来源），linger 任务结束时还。
struct Slot {
    _permit: OwnedSemaphorePermit,
    _source: SourceGuard,
}

/// 一个监听上的连接用的两个池子：持令牌的（进程共用）和这个监听自己没令牌的。
#[derive(Clone)]
pub struct Pools {
    pub authed: Arc<Pool>,
    pub plain: Arc<Pool>,
    /// linger 任务都起在这里（进程共用一个）：停机时等它们（`lib.rs` 的 `finish`）。原来关完库以后
    /// 看名额都回来了没有（`wait_idle`）：还没轮到调度、还没进 linger 的连接看不到；现在先等连接都交出来，再等这里
    pub tasks: TaskTracker,
}

pub struct Linger<I: AsyncRead + AsyncWrite + Unpin + Send + 'static> {
    io: Option<I>,
    ctl: Ctl,
    pools: Pools,
}

impl<I: AsyncRead + AsyncWrite + Unpin + Send + 'static> Linger<I> {
    /// `ctl` 是 `io` 最里面那个 `Sock` 的（`Sock::ctl`）。
    pub fn new(io: I, ctl: Ctl, pools: Pools) -> Linger<I> {
        Linger { io: Some(io), ctl, pools }
    }

    fn io(&mut self) -> &mut I {
        // 只在 Drop 里取走，之后不会再被 poll
        self.io.as_mut().expect("linger: io taken")
    }
}

impl<I: AsyncRead + AsyncWrite + Unpin + Send + 'static> Drop for Linger<I> {
    fn drop(&mut self) {
        let Some(io) = self.io.take() else { return };
        let wait = match self.ctl.how() {
            How::Abort => false,
            How::Graceful => true,
            How::Plain => self.ctl.outq().is_some_and(|n| n > 0),
        };
        if !wait {
            return;
        }
        // 关闭帧只发在升级后的 WebSocket 上，那些都持令牌；没令牌的只会是 Plain
        let pool = if self.ctl.authed() { &self.pools.authed } else { &self.pools.plain };
        // 名额满了、这个来源占满了、或者停机时 runtime 已经在关：不等，直接丢（`Sock` 看发送队列定 FIN 还是 RST）
        let Some(slot) = pool.enter(self.ctl.source()) else { return };
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let (ctl, lim) = (self.ctl.clone(), pool.lim);
            self.pools.tasks.spawn_on(
                async move {
                    let _slot = slot;
                    discard(io, &ctl, lim).await;
                },
                &rt,
            );
            // 交给 linger 任务了（`tasks` 里登记着）：停机等连接退出时不用再等这条
            self.ctl.untrack();
        }
    }
}

/// 先发 FIN（TLS 先发 close_notify），读掉对方发来的直到它关，再等我们发的都被确认。每一步都按 `Watch` 的规矩：
/// 发送队列一直不变短到 `lim.stall`、或者总共到 `lim.max`，就不等了（返回，丢掉 io 时 `Sock` 发 RST）。
/// 从头到尾都在读：shutdown 卡着的时候也读（`shutdown_draining`），接收方向不攒（见文件开头）。
/// 「对方关了」：明文读到 0；TLS 读到 close_notify（0），或者 TCP 收到 FIN、没有 close_notify（rustls 报 `UnexpectedEof`，
/// `peer_closed`）。后一种原来当成出错、马上放弃，发送队列不空就 RST；对方半关以后还在读的话，
/// 我们发的尾巴就被截掉了。现在和明文一样，接着等它读完。
async fn discard<I: AsyncRead + AsyncWrite + Unpin>(mut io: I, ctl: &Ctl, lim: Lim) {
    let mut w = Watch::new(ctl, lim);
    let mut buf = [0u8; 4096];
    let mut n = 0;
    // 关闭帧、响应的尾巴可能还在 TLS 层里：shutdown 要先把它们写出去，对方不读的话这一步就会卡住
    let eof = match w.during(ctl, false, shutdown_draining(&mut io, &mut buf, &mut n)).await {
        Some(Ok(eof)) => eof,
        // 断了、读够了，或者不等了
        _ => return,
    };
    // shutdown 做完之前对方就关了的不用再读
    if !eof {
        loop {
            match w.during(ctl, false, io.read(&mut buf)).await {
                // 对方关了
                Some(Ok(0)) => break,
                Some(Ok(k)) => {
                    n += k;
                    if n >= LINGER_BYTES {
                        return;
                    }
                }
                // TCP 半关、没发 close_notify（TLS）：也是对方关了
                Some(Err(e)) if peer_closed(&e) => break,
                // 已经断了（对方 RST 之类），或者不等了
                Some(Err(_)) | None => return,
            }
        }
    }
    // 对方关了：等它确认完我们发的（它要是关了还不读，按上面的规矩到点放弃，由 `Sock` 发 RST）
    if ctl.outq().is_some_and(|q| q > 0) {
        w.during(ctl, true, std::future::pending::<()>()).await;
    }
}

/// shutdown，同时把对方发来的读掉扔掉：两个一起 poll，shutdown 卡着（TLS 要先写完 rustls 里攒着的
/// 记录，对方不读）的时候接收方向照样读空。读到的字节数记进 `n`，到 `LINGER_BYTES` 就不读了（返回错误，调用方放弃）。
/// 返回 shutdown 做完时对方是不是已经关了（读到了 EOF）。明文的 `Sock` 上 shutdown 马上就做完，等于没变。
async fn shutdown_draining<I: AsyncRead + AsyncWrite + Unpin>(io: &mut I, buf: &mut [u8], n: &mut usize) -> io::Result<bool> {
    let mut eof = false;
    std::future::poll_fn(|cx| {
        if Pin::new(&mut *io).poll_shutdown(cx)?.is_ready() {
            return Poll::Ready(Ok(eof));
        }
        // shutdown 没做完（已经登记了写就绪的唤醒）：读到没东西可读为止（登记读就绪的唤醒），对方关了以后就只等 shutdown
        while !eof {
            let mut rb = ReadBuf::new(&mut buf[..]);
            match Pin::new(&mut *io).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) if rb.filled().is_empty() => eof = true,
                Poll::Ready(Ok(())) => {
                    *n += rb.filled().len();
                    if *n >= LINGER_BYTES {
                        return Poll::Ready(Err(io::Error::other("linger: peer keeps sending")));
                    }
                }
                Poll::Ready(Err(e)) if peer_closed(&e) => eof = true,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => break,
            }
        }
        Poll::Pending
    })
    .await
}

/// 读出来的错误其实是「对方关了」：TLS 下对方 TCP 半关、没发 close_notify，rustls 报 `UnexpectedEof`。
/// 常见的 TLS 实现和浏览器不这么关，少见；照明文读到 0 的规矩处理，接着等对方读完我们发的。
fn peer_closed(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::UnexpectedEof
}

/// linger 里的计时（`Lim`）。进展和写超时一样看 `sock::Progress::since`：发送队列变短（对方确认了字节）。
struct Watch {
    lim: Lim,
    start: Instant,
    /// 上一次有进展的时刻
    last: Instant,
    seen: crate::sock::Progress,
    /// 发送队列什么时候清空的（只差对方的 EOF）
    drained: Option<Instant>,
    tick: Interval,
}

impl Watch {
    fn new(ctl: &Ctl, lim: Lim) -> Watch {
        let now = Instant::now();
        let mut tick = tokio::time::interval_at(now + LINGER_POLL, LINGER_POLL);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        Watch { lim, start: now, last: now, seen: ctl.progress(), drained: None, tick }
    }

    /// 跑 `fut`，同时每 `LINGER_POLL` 看一次该不该停。停了（放弃，或者 `eof` 之后发送队列清空了）返回 None。
    async fn during<F: std::future::Future>(&mut self, ctl: &Ctl, eof: bool, fut: F) -> Option<F::Output> {
        tokio::pin!(fut);
        loop {
            tokio::select! {
                r = &mut fut => return Some(r),
                _ = self.tick.tick() => {
                    if self.stop(ctl, eof) {
                        return None;
                    }
                }
            }
        }
    }

    fn stop(&mut self, ctl: &Ctl, eof: bool) -> bool {
        let now = ctl.progress();
        if now.since(&self.seen) {
            self.last = Instant::now();
        }
        self.seen = now;
        if self.start.elapsed() >= self.lim.max {
            return true;
        }
        if ctl.outq().is_none_or(|q| q == 0) {
            // 我们发的（含 FIN）对方都确认了：它也关了就完事；没关的再给它一会儿（读掉它还在发的，免得关 fd 时回 RST）
            if eof {
                return true;
            }
            return self.drained.get_or_insert_with(Instant::now).elapsed() >= EOF_WAIT;
        }
        self.drained = None;
        self.last.elapsed() >= self.lim.stall
    }
}

impl<I: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncRead for Linger<I> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.io()).poll_read(cx, buf)
    }
}

impl<I: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncWrite for Linger<I> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(self.io()).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.io()).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.io()).poll_shutdown(cx)
    }
    fn poll_write_vectored(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[io::IoSlice<'_>]) -> Poll<io::Result<usize>> {
        Pin::new(self.io()).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.io.as_ref().is_some_and(|i| i.is_write_vectored())
    }
}

#[cfg(test)]
mod tests;

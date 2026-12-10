//! 测试用的故障注入（只在测试和 `test-hooks` 里编）：包在任何承载外面，模拟路由断开、黑洞、写阻塞、丢消息；
//! 另有 [`shape`]：出方向的限速和延迟（给 Relay、管道用）。
//!
//! 承载本身是可靠、有序的，所以「丢、乱、重」在会话层是靠多条路由交错、换路由重发造出来的；
//! 在一条承载上丢一条消息，Noise 的 nonce 就对不上，对方解不开、关路由，也是要测的情形。

use async_trait::async_trait;
use bytes::Bytes;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::{Notify, mpsc, watch};
use tokio::time::Instant;

use super::{MsgSink, MsgStream, RecvEnd, Transport, TransportCloser};
use crate::types::RouteKind;

/// 一条承载的故障开关。
#[derive(Default)]
pub struct FaultCtl {
    blackhole_out: AtomicBool,
    blackhole_in: AtomicBool,
    stall: AtomicBool,
    drop_sends: AtomicU32,
    /// 下一次收的时候报「收到文本消息」（Relay 配对后收到文本 = BYE proto）。
    text_next: AtomicBool,
    changed: Notify,
    closer: std::sync::Mutex<Option<Arc<TransportCloser>>>,
    /// 写出去、收到的消息数（含被黑洞吞掉的）。
    pub sent: AtomicU64,
    pub received: AtomicU64,
    pub kind: std::sync::Mutex<Option<RouteKind>>,
}

impl FaultCtl {
    pub fn new() -> Arc<Self> {
        Arc::new(FaultCtl::default())
    }

    /// 双向黑洞：写的直接丢、收到的也丢，连接不断（路径静默断开）。
    pub fn blackhole(&self, on: bool) {
        self.blackhole_out.store(on, Ordering::SeqCst);
        self.blackhole_in.store(on, Ordering::SeqCst);
    }

    /// 单向黑洞：只丢本端写出去的（「只断 A→B」）。
    pub fn blackhole_out(&self, on: bool) {
        self.blackhole_out.store(on, Ordering::SeqCst);
    }

    /// 写阻塞：`send` 一直挂着（模拟对端不读、写缓冲满）。
    pub fn stall(&self, on: bool) {
        self.stall.store(on, Ordering::SeqCst);
        self.changed.notify_waiters();
    }

    /// 悄悄丢掉接下来的 `n` 条写出的消息（对方的 Noise nonce 会对不上）。
    pub fn drop_sends(&self, n: u32) {
        self.drop_sends.store(n, Ordering::SeqCst);
    }

    /// 让对方看起来发了一条文本消息（只对 Relay 有意义）。
    pub fn inject_text(&self) {
        self.text_next.store(true, Ordering::SeqCst);
        self.changed.notify_waiters();
    }

    /// 底下的承载关了没有（本端关的、被 [`cut`](FaultCtl::cut) 的都算）。
    pub fn is_cut(&self) -> bool {
        self.closer.lock().ok().and_then(|g| g.as_ref().map(|c| c.is_closed())).unwrap_or(false)
    }

    /// 断开：关掉底下的承载（对方读到 EOF / 连接断开）。
    pub fn cut(&self) {
        if let Some(c) = self.closer.lock().ok().and_then(|g| g.clone()) {
            c.close();
        }
        self.changed.notify_waiters();
    }
}

struct Sink {
    inner: Box<dyn MsgSink>,
    ctl: Arc<FaultCtl>,
}

#[async_trait]
impl MsgSink for Sink {
    async fn send(&mut self, msg: Bytes) -> io::Result<()> {
        loop {
            let n = self.ctl.changed.notified();
            if !self.ctl.stall.load(Ordering::SeqCst) {
                break;
            }
            n.await;
        }
        self.ctl.sent.fetch_add(1, Ordering::Relaxed);
        if self.ctl.blackhole_out.load(Ordering::SeqCst) {
            return Ok(());
        }
        if self.ctl.drop_sends.load(Ordering::SeqCst) > 0 {
            self.ctl.drop_sends.fetch_sub(1, Ordering::SeqCst);
            return Ok(());
        }
        self.inner.send(msg).await
    }

    async fn finish(&mut self) {
        self.inner.finish().await
    }

    async fn peer_closed(&mut self) {
        self.inner.peer_closed().await
    }
}

struct Stream {
    inner: Box<dyn MsgStream>,
    ctl: Arc<FaultCtl>,
}

#[async_trait]
impl MsgStream for Stream {
    async fn recv(&mut self) -> Result<Bytes, RecvEnd> {
        loop {
            if self.ctl.text_next.swap(false, Ordering::SeqCst) {
                return Err(RecvEnd::Text);
            }
            // 不能拿 select 去打断 inner.recv()：字节流上的分界读到一半被取消，后面就全乱了
            let m = self.inner.recv().await?;
            if self.ctl.text_next.swap(false, Ordering::SeqCst) {
                return Err(RecvEnd::Text);
            }
            self.ctl.received.fetch_add(1, Ordering::Relaxed);
            if !self.ctl.blackhole_in.load(Ordering::SeqCst) {
                return Ok(m);
            }
        }
    }
}

/// 把承载包上故障开关。
pub fn wrap(t: Transport, ctl: Arc<FaultCtl>) -> Transport {
    if let Ok(mut g) = ctl.closer.lock() {
        *g = Some(t.closer.clone());
    }
    if let Ok(mut g) = ctl.kind.lock() {
        *g = Some(t.kind);
    }
    Transport {
        kind: t.kind,
        sink: Box::new(Sink { inner: t.sink, ctl: ctl.clone() }),
        stream: Box::new(Stream { inner: t.stream, ctl }),
        closer: t.closer,
        peer_addr: t.peer_addr,
        local_ip: t.local_ip,
        relay_hub: t.relay_hub,
    }
}

// ═════════════ 限速、延迟（Relay 一侧也要能限速、设延迟）═════════════

/// 一条承载出方向的限速和延迟（[`shape`]）。运行中能改（[`ShapeCtl::set`]）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShapeCfg {
    /// 单向延迟（发完以后再加）。
    pub delay: Duration,
    /// 速率（比特每秒，按消息的字节数算，不算 WebSocket / TLS 的开销）；`None` = 不限。
    pub rate_bps: Option<u64>,
    /// 发送方最多排这么多字节（发送缓冲里还没按速率「发完」的字节，像 TCP 的发送缓冲；已经发完、在延迟线上的字节不算进来）：
    /// 满了 `send` 就挂着等、不丢（Relay 走 TCP，限速的结果是背压、排队变长，不是丢包）。排空的时候总能放进一条，不管多长。
    pub queue_bytes: usize,
}

impl Default for ShapeCfg {
    fn default() -> Self {
        ShapeCfg { delay: Duration::ZERO, rate_bps: None, queue_bytes: 256 * 1024 }
    }
}

/// **一条**承载上 [`shape`] 的开关和计数（不要把同一个 `Arc<ShapeCtl>` 传给几条承载共用，否则排队字节共用而速率各算各的；
/// 每条新建承载各建一个，像 `HostConfig::wrap` 那样）。
pub struct ShapeCtl {
    cfg: std::sync::Mutex<ShapeCfg>,
    /// 排着、还没「发完」的字节。
    queued: AtomicUsize,
    drained: Notify,
    /// 交给底下承载的消息数、字节数。
    pub delivered: AtomicU64,
    pub delivered_bytes: AtomicU64,
}

impl ShapeCtl {
    pub fn new(cfg: ShapeCfg) -> Arc<ShapeCtl> {
        Arc::new(ShapeCtl {
            cfg: std::sync::Mutex::new(cfg),
            queued: AtomicUsize::new(0),
            drained: Notify::new(),
            delivered: AtomicU64::new(0),
            delivered_bytes: AtomicU64::new(0),
        })
    }

    /// 改配置：之后开始发的消息按新的算（已经算好发完时刻的不改）。
    pub fn set(&self, cfg: ShapeCfg) {
        if let Ok(mut g) = self.cfg.lock() {
            *g = cfg;
        }
        self.drained.notify_waiters();
    }

    pub fn cfg(&self) -> ShapeCfg {
        self.cfg.lock().map(|g| *g).unwrap_or_default()
    }

    /// 排着的字节数。
    pub fn queued(&self) -> usize {
        self.queued.load(Ordering::SeqCst)
    }
}

enum ShapeItem {
    Msg(Bytes),
    Finish,
    WaitPeer,
}

/// [`shape_with`] 的节拍：一条消息（`len` 字节；`finish` 这类不带字节的条目 `len` 是 0）什么时候「发完」（出了发送方这一头，
/// 之后再过 `ShapeCfg::delay` 交给底下的承载）。在这里等着就是背压：等的时候后面的消息排在发送方的缓冲里。
/// 返回的时刻要单调不减（延迟线按先后逐条交）。
#[async_trait]
pub trait Pacer: Send + 'static {
    async fn pace(&mut self, len: usize, cfg: &ShapeCfg) -> Instant;
}

/// [`shape`] 的节拍：按 `ShapeCfg::rate_bps` 一条条发完（FIFO）。
struct RatePacer {
    busy: Instant,
}

#[async_trait]
impl Pacer for RatePacer {
    async fn pace(&mut self, len: usize, cfg: &ShapeCfg) -> Instant {
        self.busy = self.busy.max(Instant::now());
        if let (Some(bps), true) = (cfg.rate_bps, len > 0) {
            self.busy += Duration::from_nanos((len as u128 * 8 * 1_000_000_000 / bps.max(1) as u128) as u64);
        }
        tokio::time::sleep_until(self.busy).await;
        self.busy
    }
}

/// 把承载的**出方向**包上限速和延迟：消息按速率一条条「发完」（FIFO），再过 `delay` 交给底下的承载，先后不变。
/// 两个方向都要的话，两端各包自己的出方向（比如都在 `HostConfig::wrap` 里按 `RouteKind::Relay` 包）。
/// QUIC 用 `vnet::VirtualNet` 模拟更真（有丢包、有拥塞控制），这个主要给 Relay 和管道用。要在 tokio 运行时里调。
pub fn shape(t: Transport, ctl: Arc<ShapeCtl>) -> Transport {
    shape_with(t, ctl, Box::new(RatePacer { busy: Instant::now() }))
}

/// 同 [`shape`]，「发完」的节拍由 `pacer` 定（比如 `vnet::relay_wrap`：排进机器的接入链路）。`ShapeCfg::rate_bps`
/// 只有 [`shape`] 自己的节拍认；发送方缓冲的上限（`queue_bytes`）和延迟照旧。
pub fn shape_with(t: Transport, ctl: Arc<ShapeCtl>, mut pacer: Box<dyn Pacer>) -> Transport {
    let (tx, mut rx) = mpsc::unbounded_channel::<ShapeItem>();
    let (dtx, mut drx) = mpsc::unbounded_channel::<(ShapeItem, Instant)>();
    let (peer_tx, peer_rx) = watch::channel(false);
    let broken = Arc::new(AtomicBool::new(false));
    // 串行「发送」：按节拍算每条什么时候发完
    let c = ctl.clone();
    tokio::spawn(async move {
        while let Some(item) = rx.recv().await {
            let cfg = c.cfg();
            let len = match &item {
                ShapeItem::Msg(m) => m.len(),
                _ => 0,
            };
            let done = pacer.pace(len, &cfg).await;
            c.queued.fetch_sub(len, Ordering::SeqCst);
            c.drained.notify_waiters();
            if dtx.send((item, done + cfg.delay)).is_err() {
                return;
            }
        }
    });
    // 延迟线：到点交给底下的承载
    let mut inner = t.sink;
    let c = ctl.clone();
    let b = broken.clone();
    tokio::spawn(async move {
        while let Some((item, at)) = drx.recv().await {
            tokio::time::sleep_until(at).await;
            match item {
                ShapeItem::Msg(m) => {
                    let n = m.len() as u64;
                    if inner.send(m).await.is_err() {
                        b.store(true, Ordering::SeqCst);
                        c.drained.notify_waiters();
                        return;
                    }
                    c.delivered.fetch_add(1, Ordering::Relaxed);
                    c.delivered_bytes.fetch_add(n, Ordering::Relaxed);
                }
                ShapeItem::Finish => inner.finish().await,
                ShapeItem::WaitPeer => {
                    inner.peer_closed().await;
                    let _ = peer_tx.send(true);
                    return;
                }
            }
        }
    });
    Transport {
        kind: t.kind,
        sink: Box::new(ShapedSink { tx, ctl, broken, peer: peer_rx }),
        stream: t.stream,
        closer: t.closer,
        peer_addr: t.peer_addr,
        local_ip: t.local_ip,
        relay_hub: t.relay_hub,
    }
}

struct ShapedSink {
    tx: mpsc::UnboundedSender<ShapeItem>,
    ctl: Arc<ShapeCtl>,
    broken: Arc<AtomicBool>,
    peer: watch::Receiver<bool>,
}

#[async_trait]
impl MsgSink for ShapedSink {
    async fn send(&mut self, msg: Bytes) -> io::Result<()> {
        let len = msg.len();
        loop {
            let n = self.ctl.drained.notified();
            if self.broken.load(Ordering::SeqCst) {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "shaped transport broken"));
            }
            let q = self.ctl.queued.load(Ordering::SeqCst);
            if q == 0 || q + len <= self.ctl.cfg().queue_bytes {
                break;
            }
            n.await;
        }
        self.ctl.queued.fetch_add(len, Ordering::SeqCst);
        self.tx.send(ShapeItem::Msg(msg)).map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "shaper gone"))
    }

    async fn finish(&mut self) {
        let _ = self.tx.send(ShapeItem::Finish);
    }

    async fn peer_closed(&mut self) {
        let _ = self.tx.send(ShapeItem::WaitPeer);
        if self.peer.wait_for(|v| *v).await.is_err() {
            // 底下的承载先断了（发送出错）：和 Relay、管道一样，没有「对方关了」这个信号
            std::future::pending::<()>().await
        }
    }
}

#[cfg(test)]
mod shape_tests {
    use super::*;

    /// 管道承载包上 80 kbps（10 000 字节/秒）+ 30ms：每条 1000 字节的消息隔 100ms 到、第一条 130ms 到；
    /// 队列上限 2500 字节时第 4 条 `send` 要等前面的发完才返回；中途改配置生效；顺序、内容不变。
    #[tokio::test(start_paused = true)]
    async fn shaped_pipe_rate_delay_backpressure() {
        let (a, mut b) = super::super::pipe::pair();
        let ctl = ShapeCtl::new(ShapeCfg { delay: Duration::from_millis(30), rate_bps: Some(80_000), queue_bytes: 2500 });
        let mut a = shape(a, ctl.clone());
        let t0 = Instant::now();
        let rd = tokio::spawn(async move {
            let mut got = Vec::new();
            for _ in 0..6 {
                let m = Transport::recv(&mut *b.stream, &b.closer).await.unwrap();
                got.push((m, t0.elapsed()));
            }
            got
        });
        let mut sent_at = Vec::new();
        for i in 0..5u8 {
            Transport::send(&mut *a.sink, &a.closer, Bytes::from(vec![i; 1000])).await.unwrap();
            sent_at.push(t0.elapsed());
        }
        let ms = |n| Duration::from_millis(n);
        // 前 2 条马上进队列（排着的不超过 2500）；之后每条要等前面的一条发完（背压，不丢）
        assert_eq!(sent_at, vec![ms(0), ms(0), ms(100), ms(200), ms(300)]);
        // 等前 5 条都到了，去掉限速：之后的只加延迟
        tokio::time::sleep_until(t0 + ms(600)).await;
        assert_eq!(ctl.delivered.load(Ordering::Relaxed), 5);
        ctl.set(ShapeCfg { delay: Duration::from_millis(30), rate_bps: None, queue_bytes: 2500 });
        Transport::send(&mut *a.sink, &a.closer, Bytes::from(vec![9u8; 10])).await.unwrap();
        let got = rd.await.unwrap();
        for (i, (m, _)) in got.iter().take(5).enumerate() {
            assert_eq!(&m[..], &vec![i as u8; 1000][..]);
        }
        assert_eq!(&got[5].0[..], &[9u8; 10][..]);
        let at: Vec<_> = got.iter().map(|g| g.1).collect();
        assert_eq!(at, vec![ms(130), ms(230), ms(330), ms(430), ms(530), ms(630)]);
        assert_eq!(ctl.delivered.load(Ordering::Relaxed), 6);
        assert_eq!(ctl.queued(), 0);
    }
}

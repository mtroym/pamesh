//! 承载：本机管道、Relay、QUIC。每种承载都提供「消息」：按顺序、可靠地收发长度 ≤ 65535 字节的字节串。
//!
//! 统一成三样东西：发送一半（[`MsgSink`]）、接收一半（[`MsgStream`]）、关闭句柄（[`TransportCloser`]）。
//! 每条路由一个写协程拿发送一半、一个读协程拿接收一半（写路径不能阻塞会话）。

pub mod pipe;
pub mod quic;
pub mod relay;
pub mod udp;

#[cfg(any(test, feature = "test-hooks"))]
pub mod fault;

use async_trait::async_trait;
use bytes::Bytes;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Notify;

use crate::consts::MAX_MSG;
use crate::types::RouteKind;

/// 接收结束的原因。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecvEnd {
    /// 对方正常关了（EOF、关闭帧、QUIC 关连接）。
    Eof,
    /// 承载出错、断了。
    Broken(String),
    /// Relay：配对后收到文本消息（BYE `proto`）。
    Text,
    /// 本端关的。
    Closed,
}

#[async_trait]
pub trait MsgSink: Send + 'static {
    /// 发一条消息。可能一直等（对端不读），调用方套写超时。
    async fn send(&mut self, msg: Bytes) -> io::Result<()>;
    /// 不再写（发 BYE 之后等对方关时用）：QUIC `SendStream::finish()`，管道关写方向，Relay 什么都不做。
    async fn finish(&mut self) {}
    /// 等对方关这条承载（QUIC：`Connection::closed()`）。没有这个信号的承载（Relay、管道）永远不返回：调用方套超时，
    /// 并且同时等本端的关闭句柄——读协程读到对方关了（Relay 的关闭帧、`4410`、断开；管道的 EOF）会关它。
    ///
    /// 「立即关」那一组（`dead` `proto` `revoked` `lost` `newinc`）也等对方关：
    /// BYE 最多等 1 秒写出去，写出去了 `finish()`、再等对方关最多 1 秒，到点自己关（QUIC `close(0, b"")`，
    /// Relay 发关闭帧 1000 再断开）。QUIC 上直接 `close()` 的话，quinn 不再发流数据，刚写进流缓冲的 BYE 会被丢掉；
    /// Relay 上立刻发 1000 的话，Hub 可能截掉正在转的 BYE（协议没规定 Hub 读到关闭帧之前先转完）。
    async fn peer_closed(&mut self) {
        std::future::pending::<()>().await
    }
}

#[async_trait]
pub trait MsgStream: Send + 'static {
    async fn recv(&mut self) -> Result<Bytes, RecvEnd>;
}

/// 承载自己的关闭动作（同步、幂等）。
pub trait RawCloser: Send + Sync + 'static {
    fn close(&self);
}

/// 关闭句柄：调底下承载的关闭动作，同时让本端的读、写立刻返回。
pub struct TransportCloser {
    raw: Box<dyn RawCloser>,
    closed: AtomicBool,
    notify: Notify,
}

impl TransportCloser {
    pub fn new(raw: Box<dyn RawCloser>) -> Arc<Self> {
        Arc::new(TransportCloser { raw, closed: AtomicBool::new(false), notify: Notify::new() })
    }

    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            self.raw.close();
            self.notify.notify_waiters();
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// 等到本端关闭。
    pub async fn closed(&self) {
        loop {
            let n = self.notify.notified();
            if self.is_closed() {
                return;
            }
            n.await;
        }
    }
}

/// 一条连上了的承载。
pub struct Transport {
    pub kind: RouteKind,
    pub sink: Box<dyn MsgSink>,
    pub stream: Box<dyn MsgStream>,
    pub closer: Arc<TransportCloser>,
    /// QUIC 的对方地址（诊断用）。
    pub peer_addr: Option<SocketAddr>,
    /// 这条承载的本地 IP：QUIC 服务端是 `Connection::local_ip()`，客户端由拨号的一方按包装层记的
    /// 填，Relay 是 `RelayConn::local_addr()` 的 IP。拿不到是 `None`。
    pub local_ip: Option<std::net::IpAddr>,
    /// 若为通过 Hub 建立的 Relay 承载，记录所属 `hub_id`（供高优 Hub 恢复后按需回切）。
    pub relay_hub: Option<String>,
}

impl Transport {
    /// 收一条消息；本端关了就返回 `Closed`。
    pub async fn recv(stream: &mut dyn MsgStream, closer: &TransportCloser) -> Result<Bytes, RecvEnd> {
        if closer.is_closed() {
            return Err(RecvEnd::Closed);
        }
        tokio::select! {
            r = stream.recv() => r,
            _ = closer.closed() => Err(RecvEnd::Closed),
        }
    }

    /// 发一条消息；本端关了就报错。
    pub async fn send(sink: &mut dyn MsgSink, closer: &TransportCloser, msg: Bytes) -> io::Result<()> {
        if closer.is_closed() {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "closed"));
        }
        tokio::select! {
            r = sink.send(msg) => r,
            _ = closer.closed() => Err(io::Error::new(io::ErrorKind::NotConnected, "closed")),
        }
    }
}

// ───────────── 字节流上的分界：2 字节长度 + 内容（管道、QUIC）─────────────

/// 字节流的发送一半。
pub struct FramedSink<W> {
    pub w: W,
}

#[async_trait]
impl<W: AsyncWrite + Unpin + Send + 'static> MsgSink for FramedSink<W> {
    async fn send(&mut self, msg: Bytes) -> io::Result<()> {
        if msg.len() > MAX_MSG {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "message too long"));
        }
        let mut b = Vec::with_capacity(2 + msg.len());
        b.extend_from_slice(&(msg.len() as u16).to_be_bytes());
        b.extend_from_slice(&msg);
        self.w.write_all(&b).await?;
        self.w.flush().await
    }

    async fn finish(&mut self) {
        let _ = self.w.shutdown().await;
    }
}

/// 字节流的接收一半。
pub struct FramedStream<R> {
    pub r: R,
}

#[async_trait]
impl<R: AsyncRead + Unpin + Send + 'static> MsgStream for FramedStream<R> {
    async fn recv(&mut self) -> Result<Bytes, RecvEnd> {
        let mut len = [0u8; 2];
        // 第一个字节就是 EOF = 正常关；读到一半断了 = 出错
        match self.r.read(&mut len[..1]).await {
            Ok(0) => return Err(RecvEnd::Eof),
            Ok(_) => {}
            Err(e) => return Err(RecvEnd::Broken(e.to_string())),
        }
        self.r.read_exact(&mut len[1..]).await.map_err(|e| RecvEnd::Broken(e.to_string()))?;
        let n = u16::from_be_bytes(len) as usize;
        let mut buf = vec![0u8; n];
        self.r.read_exact(&mut buf).await.map_err(|e| RecvEnd::Broken(e.to_string()))?;
        Ok(Bytes::from(buf))
    }
}

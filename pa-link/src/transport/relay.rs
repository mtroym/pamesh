//! Hub Relay 承载：一条 WebSocket 二进制消息 = 一条 Noise 消息。
//!
//! 真的 WebSocket 在 `pa-client` 里；这里只把 [`RelayConn`] 的两半包成 [`MsgSink`] / [`MsgStream`]。
//! 建 Relay 的流程（rid、`j` / `jh`、信令、等 `paired`）要用 `K_AB`，在 `node::hs` 里。

use async_trait::async_trait;
use bytes::Bytes;
use std::io;
use std::sync::Arc;

use super::{MsgSink, MsgStream, RawCloser, RecvEnd, Transport, TransportCloser};
use crate::consts::MAX_MSG;
use crate::traits::{RelayCloser, RelayConn, RelayRecv, RelaySink, RelayStream};
use crate::types::RouteKind;

/// 正常关闭的关闭码（收到 BYE 的一端发关闭帧 1000；发 BYE 的一端等对方关、到点了也发 1000 再断开）。
pub const CLOSE_NORMAL: u16 = 1000;

struct Sink(Box<dyn RelaySink>);

#[async_trait]
impl MsgSink for Sink {
    async fn send(&mut self, msg: Bytes) -> io::Result<()> {
        if msg.len() > MAX_MSG {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "message too long"));
        }
        self.0.send(msg).await.map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))
    }
    // finish：Relay 什么都不做（发 BYE 的一端写完继续读，等对方关）；peer_closed 用默认的（读协程看到对方关了
    // 会关本端的关闭句柄，写协程同时等它）
}

struct Stream(Box<dyn RelayStream>);

#[async_trait]
impl MsgStream for Stream {
    async fn recv(&mut self) -> Result<Bytes, RecvEnd> {
        match self.0.recv().await {
            RelayRecv::Binary(b) if b.len() > MAX_MSG => Err(RecvEnd::Broken("relay message too long".into())),
            RelayRecv::Binary(b) => Ok(b),
            RelayRecv::Text => Err(RecvEnd::Text),
            RelayRecv::Closed(Some(CLOSE_NORMAL)) => Err(RecvEnd::Eof),
            // 4410 / 4411 / 4412 / 1001、没有关闭帧就断：路由死亡
            RelayRecv::Closed(code) => Err(RecvEnd::Broken(format!("relay closed {code:?}"))),
        }
    }
}

struct Closer(Arc<dyn RelayCloser>);

impl RawCloser for Closer {
    fn close(&self) {
        self.0.close(CLOSE_NORMAL);
    }
}

/// 配对之后的 Relay 连接 → 承载。
pub fn from_conn(conn: Box<dyn RelayConn>) -> Transport {
    let local_ip = conn.local_addr().map(|a| a.ip());
    let (sink, stream, closer) = conn.split();
    Transport {
        kind: RouteKind::Relay,
        sink: Box::new(Sink(sink)),
        stream: Box::new(Stream(stream)),
        closer: TransportCloser::new(Box::new(Closer(closer))),
        peer_addr: None,
        local_ip,
        relay_hub: None,
    }
}

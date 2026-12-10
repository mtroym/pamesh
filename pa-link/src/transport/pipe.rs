//! 本机管道：同一个 `LinkHost` 里两个本地身份之间。`tokio::io::duplex`，每个方向缓冲 256 KiB，
//! 消息按「2 字节长度 + 内容」分界。照样走 Noise 和全部检查。

use super::{FramedSink, FramedStream, RawCloser, Transport, TransportCloser};
use crate::types::RouteKind;

/// 每个方向的缓冲。
pub const PIPE_BUFFER: usize = 256 * 1024;

/// 管道的关闭：读写协程看到关闭句柄就退出、drop 自己那一头，对方读到 EOF。
struct PipeCloser;

impl RawCloser for PipeCloser {
    fn close(&self) {}
}

/// 一对接好的管道承载：（路由发起方用的，路由响应方用的）。
pub fn pair() -> (Transport, Transport) {
    let (a, b) = tokio::io::duplex(PIPE_BUFFER);
    (wrap(a), wrap(b))
}

fn wrap(s: tokio::io::DuplexStream) -> Transport {
    let (r, w) = tokio::io::split(s);
    Transport {
        kind: RouteKind::Pipe,
        sink: Box::new(FramedSink { w }),
        stream: Box::new(FramedStream { r }),
        closer: TransportCloser::new(Box::new(PipeCloser)),
        peer_addr: None,
        local_ip: None,
        relay_hub: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::RecvEnd;
    use bytes::Bytes;

    #[tokio::test]
    async fn messages_and_eof() {
        let (mut a, mut b) = pair();
        a.sink.send(Bytes::from_static(b"hello")).await.unwrap();
        a.sink.send(Bytes::new()).await.unwrap();
        assert_eq!(b.stream.recv().await.unwrap(), Bytes::from_static(b"hello"));
        assert_eq!(b.stream.recv().await.unwrap(), Bytes::new());
        // 65535 字节正好是上限；65536 被拒
        assert!(a.sink.send(Bytes::from(vec![0u8; 65536])).await.is_err());
        let big = tokio::spawn(async move { b.stream.recv().await.map(|m| m.len()) });
        a.sink.send(Bytes::from(vec![7u8; 65535])).await.unwrap();
        assert_eq!(big.await.unwrap(), Ok(65535));
        let (mut c, mut d) = pair();
        c.sink.finish().await;
        assert_eq!(d.stream.recv().await, Err(RecvEnd::Eof));
    }

    #[tokio::test]
    async fn closer_unblocks_reader() {
        let (_a, mut b) = pair();
        let closer = b.closer.clone();
        let h = tokio::spawn(async move { Transport::recv(b.stream.as_mut(), &b.closer).await });
        tokio::task::yield_now().await;
        closer.close();
        assert_eq!(h.await.unwrap(), Err(RecvEnd::Closed));
    }
}

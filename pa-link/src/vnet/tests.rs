//! `VirtualNet` 自己的测试，全部在 tokio 的暂停时钟上跑（`start_paused = true`），断言里的时刻是精确的假时间。
//!
//! - `access`：接入链路：UDP 和 Relay 共用的上行，两种排队模型下谁等、谁丢；
//! - `basics`：链路条件（延迟、丢包、单向黑洞、两种限速）、套接字（dst_ip / src_ip、GRO / GSO、双栈、MTU、接收缓冲）、拓扑；
//! - `nat`：NAT 模拟逐条对 RFC 4787 的定义；
//! - `matrix`：NAT 矩阵，用手写的 UDP 探测（不是生产的打洞）断言每一格通不通、靠哪个地址、用了多久；
//! - `quic`：quinn（经生产的分流包装层 `QuicEp::with_socket`）跑在 `VirtualNet` 上：延迟、丢包、限速下握手和传数据，
//!   两边 NAT 重新绑定；
//! - `stun`：假 STUN 的每种故障注入，用生产的 `stun::Query` 状态机查。

mod access;
mod basics;
mod matrix;
mod nat;
mod quic;
mod stun;

use super::*;
use crate::consts::Limits;
use crate::transport::Transport;
use crate::transport::quic::{QuicEp, transport};
use std::time::Duration;

pub(super) fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// 两个套接字上各建一个 QUIC endpoint（生产的 `QuicEp`），`client` 拨 `to`。
pub(super) struct QuicPair {
    pub client_ep: QuicEp,
    pub server_ep: QuicEp,
    pub client: Transport,
    pub client_conn: quinn::Connection,
    pub server: Transport,
    pub server_conn: quinn::Connection,
}

/// 握手、开流（客户端先发一条 `hello`，服务端才 accept 得到流），返回两边的承载。
pub(super) async fn quic_connect(client: Arc<VSocket>, server: Arc<VSocket>, to: SocketAddr) -> QuicPair {
    let lim = Limits::default();
    let client_ep = QuicEp::with_socket(client, &lim).unwrap();
    let server_ep = QuicEp::with_socket(server, &lim).unwrap();
    let ep = server_ep.endpoint.clone();
    let accept = tokio::spawn(async move { ep.accept().await.unwrap().accept().unwrap().await.unwrap() });
    let (mut c, client_conn) = client_ep.connect(to, Duration::from_secs(10)).await.unwrap();
    c.sink.send(bytes::Bytes::from_static(b"hello")).await.unwrap();
    let server_conn = accept.await.unwrap();
    let (send, recv) = server_conn.accept_bi().await.unwrap();
    let mut server = transport(&server_conn, send, recv);
    assert_eq!(&server.stream.recv().await.unwrap()[..], b"hello");
    QuicPair { client_ep, server_ep, client: c, client_conn, server, server_conn }
}

/// 从 `from` 往 `to` 发 `n` 条、每条 `size` 字节的消息（内容带序号），对面逐条核对。返回用了多久。
pub(super) async fn transfer(from: &mut Transport, to: &mut Transport, n: usize, size: usize) -> Duration {
    let t0 = Instant::now();
    let msg = |i: usize| bytes::Bytes::from((0..size).map(|k| (i * 31 + k) as u8).collect::<Vec<u8>>());
    let send = async {
        for i in 0..n {
            from.sink.send(msg(i)).await.unwrap();
        }
    };
    let recv = async {
        for i in 0..n {
            let m = to.stream.recv().await.unwrap();
            assert_eq!(m, msg(i), "第 {i} 条");
        }
    };
    tokio::join!(send, recv);
    t0.elapsed()
}

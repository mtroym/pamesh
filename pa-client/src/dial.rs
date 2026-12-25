//! 建一条到 Hub 的 WebSocket：TCP（固定 IP，或者解析域名后错开 250 毫秒依次试）、TLS（wss，ring + webpki 根证书）、
//! WebSocket 握手（令牌放进查询参数 `k`）。
//!
//! 不走任何代理（固定边缘 IP 的路径本来就不能经代理，几条路径要在同一张网上比），不开 TCP keepalive（存活只靠应用层
//! 心跳），开 TCP_NODELAY。错误串里不会有令牌。

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::rustls;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

use crate::path::{Target, Token, query_escape, redact};

/// 一条连好的 WebSocket。
pub(crate) type Ws = WebSocketStream<Io>;

/// 明文或者 TLS 的 TCP。
pub(crate) enum Io {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for Io {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Io::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Io::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Io {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Io::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Io::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Io::Plain(s) => Pin::new(s).poll_flush(cx),
            Io::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Io::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Io::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

impl Io {
    /// 这条 TCP 的本地地址（`pa-link` 的 `RelayConn::local_addr`：网络变化时按它判断这条 Relay 走的本地地址还在不在）。
    pub(crate) fn local_addr(&self) -> Option<SocketAddr> {
        match self {
            Io::Plain(s) => s.local_addr().ok(),
            Io::Tls(s) => s.get_ref().0.local_addr().ok(),
        }
    }
}

/// 建连失败。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DialError {
    /// 域名解析不出来
    Resolve(String),
    /// TCP 连不上
    Connect(String),
    /// TLS 握手失败
    Tls(String),
    /// Hub 回了 HTTP 错误（403 令牌不对、503 满了或者在停机……），`body` 是响应体的头一行
    Http { status: u16, body: String },
    /// WebSocket 握手失败（不是 HTTP 错误码）
    Handshake(String),
    /// 整个建连超时
    Timeout,
}

impl fmt::Display for DialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DialError::Resolve(e) => write!(f, "解析不了：{e}"),
            DialError::Connect(e) => write!(f, "连不上：{e}"),
            DialError::Tls(e) => write!(f, "TLS：{e}"),
            DialError::Http { status, body } if body.is_empty() => write!(f, "HTTP {status}"),
            DialError::Http { status, body } => write!(f, "HTTP {status}：{body}"),
            DialError::Handshake(e) => write!(f, "WebSocket 握手：{e}"),
            DialError::Timeout => f.write_str("建连超时"),
        }
    }
}

impl std::error::Error for DialError {}

/// TLS 配置：线上用 webpki 的根证书；测试可以换成自己的（`ConnConfig::tls`）。
pub(crate) fn default_tls() -> Arc<rustls::ClientConfig> {
    static CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CFG.get_or_init(|| {
        let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        Arc::new(tls_with_roots(roots))
    })
    .clone()
}

/// 用给定的根证书建一份客户端 TLS 配置（ring，默认的协议版本，ALPN 只有 http/1.1：WebSocket 升级要 HTTP/1.1）。
pub fn tls_with_roots(roots: rustls::RootCertStore) -> rustls::ClientConfig {
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("ring 支持默认的协议版本")
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    cfg
}

/// 每条 WebSocket 的读缓冲，也是每次从 socket 最多读多少。tungstenite 默认 128 KiB，连上就分配、每次读之前整段填零，
/// 一条空闲的信箱或 Relay 连接就常驻这么多。大消息照样收：读到帧头时按声明的长度一次预留，再按这个大小分几次读。
/// 实测 8 KiB 的 Relay 吞吐和延迟不比 128 KiB 差；再小下去每条连接也只多省 4 KiB。
const READ_BUF: usize = 8 << 10;

/// 写缓冲上限。tungstenite 默认不设：对面一直发 ping、一个字节都不读时，每个 ping 自动回的 pong 都排进来，几秒就能涨到
/// 几百 MB。要大于它默认攒 128 KiB 才写的阈值，也装得下我们最大的一帧（64 KiB 消息体编成 base64）；排满了再写就报错断开。
const OUT_MAX: usize = 256 << 10;

/// 拨号参数。
#[derive(Clone)]
pub(crate) struct DialOpts {
    pub timeout: Duration,
    /// 单条下行消息的上限（超了 tungstenite 报错、连接结束）
    pub max_message: usize,
    pub tls: Arc<rustls::ClientConfig>,
}

/// 连 `t`，整个过程（解析、TCP、TLS、握手）最多 `o.timeout`。`query` 是要追加的查询参数（不含令牌），令牌最后拼上。
pub(crate) async fn dial(t: &Target, connect_ip: Option<IpAddr>, token: &Token, o: &DialOpts) -> Result<Ws, DialError> {
    tokio::time::timeout(o.timeout, dial_inner(t, connect_ip, token, o)).await.unwrap_or(Err(DialError::Timeout))
}

async fn dial_inner(t: &Target, connect_ip: Option<IpAddr>, token: &Token, o: &DialOpts) -> Result<Ws, DialError> {
    if !t.allows_credentials(connect_ip) && (!token.is_empty() || t.path_query.contains("fpr=")) {
        return Err(DialError::Handshake(
            "拒绝在非回环的明文 ws:// 上带令牌或成员凭据；测试请连 127.0.0.1 / [::1] 或调 Path::allow_insecure_ws".into(),
        ));
    }
    let addrs: Vec<SocketAddr> = match connect_ip {
        Some(ip) => vec![SocketAddr::new(ip, t.port)],
        None => tokio::net::lookup_host((t.host.as_str(), t.port)).await.map_err(|e| DialError::Resolve(e.to_string()))?.collect(),
    };
    let tcp = connect_any(addrs).await.map_err(|e| DialError::Connect(e.to_string()))?;
    let _ = tcp.set_nodelay(true);
    let io = if t.tls {
        let name = rustls::pki_types::ServerName::try_from(t.host.clone()).map_err(|e| DialError::Tls(e.to_string()))?;
        let s = tokio_rustls::TlsConnector::from(o.tls.clone()).connect(name, tcp).await.map_err(|e| DialError::Tls(e.to_string()))?;
        Io::Tls(Box::new(s))
    } else {
        Io::Plain(tcp)
    };
    let scheme = if t.tls { "wss" } else { "ws" };
    let sep = if t.path_query.contains('?') { '&' } else { '?' };
    let mut uri = format!("{scheme}://{}{}", t.authority, t.path_query);
    if !token.is_empty() {
        uri.push(sep);
        uri.push_str("k=");
        uri.push_str(&query_escape(token.expose()));
    }
    let cfg = WebSocketConfig::default()
        .read_buffer_size(READ_BUF)
        .max_write_buffer_size(OUT_MAX)
        .max_message_size(Some(o.max_message))
        .max_frame_size(Some(o.max_message));
    match tokio_tungstenite::client_async_with_config(uri, io, Some(cfg)).await {
        Ok((ws, _)) => Ok(ws),
        Err(tungstenite::Error::Http(r)) => {
            let body = r.body().as_deref().map(|b| String::from_utf8_lossy(b).lines().next().unwrap_or("").trim().to_string());
            Err(DialError::Http { status: r.status().as_u16(), body: redact(&body.unwrap_or_default()) })
        }
        Err(e) => Err(DialError::Handshake(redact(&e.to_string()))),
    }
}

/// 依次连这些地址，前一个 250 毫秒还没连上就同时开始下一个（简化的 Happy Eyeballs），先连上的赢，其余的丢掉。
async fn connect_any(addrs: Vec<SocketAddr>) -> io::Result<TcpStream> {
    const STAGGER: Duration = Duration::from_millis(250);
    let mut left = addrs.into_iter();
    let mut tries = FuturesUnordered::new();
    let mut last = None;
    loop {
        if tries.is_empty() {
            match left.next() {
                Some(a) => tries.push(TcpStream::connect(a)),
                None => return Err(last.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "没有地址"))),
            }
        }
        let more = !left.as_slice().is_empty();
        tokio::select! {
            Some(r) = tries.next() => match r {
                Ok(s) => return Ok(s),
                Err(e) => last = Some(e),
            },
            _ = tokio::time::sleep(STAGGER), if more => {
                if let Some(a) = left.next() {
                    tries.push(TcpStream::connect(a));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 第一个地址没人听（连接被拒）、第二个在听：照样连上。
    #[tokio::test]
    async fn connect_any_falls_through() {
        let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
        let live = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let s = connect_any(vec![dead_addr, live.local_addr().unwrap()]).await.unwrap();
        assert_eq!(s.peer_addr().unwrap(), live.local_addr().unwrap());
        assert!(connect_any(vec![dead_addr]).await.is_err());
        assert!(connect_any(vec![]).await.is_err());
    }

    /// 拨出来的连接（信箱、探测、Relay、名册都走 `dial`）读缓冲是小的、写缓冲有上限；比读缓冲大得多的消息照样完整收到。
    #[tokio::test]
    async fn dialed_connection_has_small_and_bounded_buffers() {
        use futures_util::SinkExt;
        use tungstenite::Message;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let t = crate::path::Path::new("t", format!("ws://{}/hub", l.local_addr().unwrap())).unwrap().target().unwrap();
        let big: Vec<u8> = (0..60_000u32).map(|i| i as u8).collect();
        let msg = Message::Binary(big.clone().into());
        let srv = tokio::spawn(async move {
            let mut ws = tokio_tungstenite::accept_async(l.accept().await.unwrap().0).await.unwrap();
            ws.send(msg).await.unwrap();
            ws
        });
        let o = DialOpts { timeout: Duration::from_secs(10), max_message: 65_535, tls: default_tls() };
        let mut ws = dial(&t, None, &Token::default(), &o).await.unwrap();
        assert!(ws.get_config().read_buffer_size <= 16 << 10, "{:?}", ws.get_config());
        assert!(ws.get_config().max_write_buffer_size <= 256 << 10, "{:?}", ws.get_config());
        assert_eq!(ws.next().await.unwrap().unwrap().into_data(), big);
        srv.await.unwrap();
    }
}

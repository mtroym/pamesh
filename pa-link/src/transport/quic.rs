//! QUIC 承载：quinn 0.11 + rustls 0.23（ring）+ rcgen。
//!
//! - 一个 `LinkHost` 一个 Endpoint，既监听又拨号，底下是分流套接字（[`super::udp::DemuxSocket`]）。
//! - 两端都不通告 grease_quic_bit、只用 v1、ALPN `pa-link/1`、TLS 1.3、不用 0-RTT、不发票据、不要客户端证书。
//! - 服务端证书：进程启动时生成的 ECDSA P-256 自签证书。客户端不校验证书链和名字，只验 CertificateVerify，
//!   并且显式要求对方的证书是 P-256、签名算法是 `ecdsa_secp256r1_sha256`。
//! - 客户端开唯一一条双向流，消息按「2 字节长度 + 内容」分界。
//!
//! 来源地址过滤（`Incoming::ignore`）、认证前限流、握手和路由开头的 3 秒在 `node::hs` 里（要看进行中的尝试）。

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Connection, Endpoint, EndpointConfig, ServerConfig, TransportConfig, VarInt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::sync::mpsc;

use super::udp::{DemuxSocket, DemuxStats, SidePacket, SideRx};
use super::{FramedSink, FramedStream, MsgSink, RawCloser, Transport, TransportCloser};
use crate::consts::{ALPN, Limits, QUIC_SNI};
use crate::direct::Gate;
use crate::direct::rt::DirectCfg;
use crate::types::RouteKind;

/// 流窗口、连接窗口、发送窗口（各 1 MiB）。
const WINDOW: u32 = 1 << 20;
/// `max_idle_timeout`（60 秒，必须长于 45 秒判死）。
const IDLE: Duration = Duration::from_secs(60);

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn transport_config(server: bool) -> Arc<TransportConfig> {
    let mut tc = TransportConfig::default();
    tc.max_idle_timeout(Some(IDLE.try_into().unwrap_or_else(|_| unreachable!())))
        .keep_alive_interval(None)
        .max_concurrent_uni_streams(0u32.into())
        .max_concurrent_bidi_streams(if server { 1u32 } else { 0u32 }.into())
        .stream_receive_window(WINDOW.into())
        .receive_window(WINDOW.into())
        .send_window(WINDOW as u64)
        .datagram_receive_buffer_size(None);
    Arc::new(tc)
}

/// 只含 P-256 的签名算法表：`verify_tls13_signature` 只认这里列的算法，所以对方的证书公钥不是 P-256 就验不过
/// （provider 默认的表里 `ECDSA_NISTP256_SHA256` 还对应 P-384 公钥）。rustls 要 `'static` 的切片，进程里建一次。
fn p256_only() -> &'static WebPkiSupportedAlgorithms {
    static ALGS: OnceLock<WebPkiSupportedAlgorithms> = OnceLock::new();
    ALGS.get_or_init(|| {
        let all = rustls::crypto::ring::default_provider().signature_verification_algorithms;
        let p256: Vec<&'static dyn rustls::pki_types::SignatureVerificationAlgorithm> = all
            .all
            .iter()
            .copied()
            .filter(|a| {
                a.public_key_alg_id() == rustls::pki_types::alg_id::ECDSA_P256
                    && a.signature_alg_id() == rustls::pki_types::alg_id::ECDSA_SHA256
            })
            .collect();
        let p256: &'static [&'static dyn rustls::pki_types::SignatureVerificationAlgorithm] = Box::leak(p256.into_boxed_slice());
        let mapping: &'static [(SignatureScheme, &'static [&'static dyn rustls::pki_types::SignatureVerificationAlgorithm])] =
            Box::leak(vec![(SignatureScheme::ECDSA_NISTP256_SHA256, p256)].into_boxed_slice());
        WebPkiSupportedAlgorithms { all: p256, mapping }
    })
}

/// 客户端校验器：不校验证书链和名字，只验 TLS 1.3 的 CertificateVerify 签名。
#[derive(Debug)]
struct Verifier;

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("tls1.2 not allowed".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        // 先判签名算法（rustls 不替校验器查对方用的算法是不是自己通告过的，
        // verify_tls13_signature 本身接受 provider 支持的任何 TLS 1.3 算法）。错误用 PeerMisbehaved。
        if dss.scheme != SignatureScheme::ECDSA_NISTP256_SHA256 {
            return Err(rustls::Error::PeerMisbehaved(rustls::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme));
        }
        rustls::crypto::verify_tls13_signature(message, cert, dss, p256_only())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

fn err(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

fn server_config(lim: &Limits) -> io::Result<ServerConfig> {
    let ck = rcgen::generate_simple_self_signed(vec![QUIC_SNI.to_string()]).map_err(err)?;
    let cert = ck.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()));
    let mut tls = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(err)?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .map_err(err)?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.max_early_data_size = 0;
    tls.send_tls13_tickets = 0;
    // 不发票据就没有会话可恢复，rustls 默认预先分配的会话缓存（每个 endpoint 三十多 KiB）用不上
    tls.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    let q = QuicServerConfig::try_from(tls).map_err(err)?;
    let mut sc = ServerConfig::with_crypto(Arc::new(q));
    sc.transport_config(transport_config(true));
    // quinn 还没处理的连接请求
    sc.max_incoming(lim.quic_max_incoming)
        .incoming_buffer_size(lim.quic_incoming_buffer)
        .incoming_buffer_size_total(lim.quic_incoming_buffer_total);
    // 不发 NEW_TOKEN（少留状态；不影响互通）
    let mut vt = quinn::ValidationTokenConfig::default();
    vt.sent(0);
    sc.validation_token_config(vt);
    // 迁移用 quinn 默认（允许客户端迁移）
    Ok(sc)
}

fn client_config() -> io::Result<ClientConfig> {
    let mut tls = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(err)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Verifier))
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.resumption = rustls::client::Resumption::disabled();
    tls.enable_early_data = false;
    let q = QuicClientConfig::try_from(tls).map_err(err)?;
    let mut cc = ClientConfig::new(Arc::new(q));
    cc.transport_config(transport_config(false));
    Ok(cc)
}

/// 一个 `LinkHost` 的 QUIC endpoint。
pub struct QuicEp {
    pub endpoint: Endpoint,
    client: ClientConfig,
    pub socket: Arc<DemuxSocket>,
    pub stats: Arc<DemuxStats>,
    /// 分给 STUN 的包（不挂 [`Gate`] 的测试取出来看；挂了的用 [`take_side`](QuicEp::take_side) 连同打洞的一起交给
    /// `direct::rt::Direct`）。
    pub side: std::sync::Mutex<Option<mpsc::Receiver<SidePacket>>>,
    /// 分给打洞的包。
    pub punch_side: std::sync::Mutex<Option<mpsc::Receiver<SidePacket>>>,
}

impl QuicEp {
    /// 建 endpoint（要在 tokio 运行时里调）。
    pub fn bind(addr: SocketAddr, lim: &Limits) -> io::Result<QuicEp> {
        let sock = super::udp::bind(addr)?;
        let inner = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, sock)?;
        Self::with_socket(inner, lim)
    }

    /// 用给定的套接字当分流包装层「里面那层」建 endpoint（生产是真的双栈套接字，
    /// 测试用 `vnet::VirtualNet` 的套接字）。外面的分流包装层不管里面是什么都一样。要在 tokio 运行时里调。
    ///
    /// 不挂 [`Gate`]：只分流（见 `transport::udp` 的模块文档）。
    pub fn with_socket(inner: Arc<dyn quinn::AsyncUdpSocket>, lim: &Limits) -> io::Result<QuicEp> {
        Self::build(inner, lim, None, lim.side_queue, DirectCfg::default().stun_queue)
    }

    /// 同 [`with_socket`](QuicEp::with_socket)，分流包装层挂上 [`Gate`]（分流时就丢、长包头过滤、发送路径的
    /// 目的地址过滤、客户端连接的本地 IP）。两个包队列用 [`take_side`](QuicEp::take_side) 取给 `direct::rt::Direct`。
    pub fn with_gate(inner: Arc<dyn quinn::AsyncUdpSocket>, lim: &Limits, gate: Arc<Gate>, cfg: &DirectCfg) -> io::Result<QuicEp> {
        Self::build(inner, lim, Some(gate), cfg.punch_queue, cfg.stun_queue)
    }

    fn build(
        inner: Arc<dyn quinn::AsyncUdpSocket>,
        lim: &Limits,
        gate: Option<Arc<Gate>>,
        punch_queue: usize,
        stun_queue: usize,
    ) -> io::Result<QuicEp> {
        let runtime = Arc::new(quinn::TokioRuntime);
        let (socket, side) = DemuxSocket::new(inner, punch_queue, stun_queue, gate);
        let mut ep = EndpointConfig::default();
        // 默认 true：会通告 grease_quic_bit，对方就以 1/2 的概率清掉固定位，分流就分错了
        ep.grease_quic_bit(false);
        // 默认还带草案版本
        ep.supported_versions(vec![1]);
        let endpoint = Endpoint::new_with_abstract_socket(ep, Some(server_config(lim)?), socket.clone(), runtime)?;
        Ok(QuicEp {
            endpoint,
            client: client_config()?,
            stats: socket.stats.clone(),
            socket,
            side: std::sync::Mutex::new(Some(side.stun)),
            punch_side: std::sync::Mutex::new(Some(side.punch)),
        })
    }

    /// 取打洞、STUN 两个包队列（只能取一次；任何一个已经被取走了就是 `None`）。
    pub fn take_side(&self) -> Option<SideRx> {
        let (mut stun, mut punch) = (self.side.lock().ok()?, self.punch_side.lock().ok()?);
        if stun.is_none() || punch.is_none() {
            return None;
        }
        Some(SideRx { punch: punch.take()?, stun: stun.take()? })
    }

    /// 本端拨出去的、到 `remote` 的连接的本地 IP：按收到它的包的 `RecvMeta::dst_ip`
    /// 记。没挂 `Gate`、还没收到过、平台拿不到 `dst_ip` 的都是 `None`（按「拿不到本地 IP」处理）。
    pub fn client_local_ip(&self, remote: SocketAddr) -> Option<std::net::IpAddr> {
        self.socket.gate().and_then(|g| g.client_local_ip(remote))
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    /// 拨号（主控方 = 客户端）：3 秒内握手完成，开唯一一条双向流。
    ///
    /// 挂了 `Gate` 的，拨之前把 `addr` 登记进客户端连接的本地 IP 表，连接关了（或者没拨成）注销。
    pub async fn connect(&self, addr: SocketAddr, handshake: Duration) -> io::Result<(Transport, Connection)> {
        // 登记一项；拨号失败、或者这个 future 被 drop（调用方取消）时由 guard 注销，拨成了就交给连接关闭时注销
        let guard = self.socket.gate().map(|g| ClientReg::new(g.clone(), addr));
        let r = self.connect_inner(addr, handshake).await;
        if let (Some(g), Ok((_, conn))) = (guard, &r) {
            let conn = conn.clone();
            tokio::spawn(async move {
                conn.closed().await;
                drop(g);
            });
        }
        r
    }

    async fn connect_inner(&self, addr: SocketAddr, handshake: Duration) -> io::Result<(Transport, Connection)> {
        let connecting = self.endpoint.connect_with(self.client.clone(), addr, QUIC_SNI).map_err(err)?;
        // 到点 drop 掉 Connecting：它是最后一个句柄，quinn 会关掉这条连接
        let conn = tokio::time::timeout(handshake, connecting)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "quic handshake"))?
            .map_err(err)?;
        check_alpn(&conn)?;
        let (send, recv) = conn.open_bi().await.map_err(err)?;
        Ok((transport(&conn, send, recv), conn))
    }
}

/// 客户端连接的本地 IP 表里的一项：建的时候登记，drop 时注销。
struct ClientReg {
    gate: Arc<Gate>,
    remote: SocketAddr,
}

impl ClientReg {
    fn new(gate: Arc<Gate>, remote: SocketAddr) -> ClientReg {
        gate.client_register(remote);
        ClientReg { gate, remote }
    }
}

impl Drop for ClientReg {
    fn drop(&mut self) {
        self.gate.client_unregister(self.remote);
    }
}

impl Drop for QuicEp {
    /// `LinkHost` 没了就关 endpoint：accept 循环拿的是 `Endpoint` 的克隆，不关它不会退出。
    fn drop(&mut self) {
        self.endpoint.close(VarInt::from_u32(0), b"");
    }
}

/// 握手成功就一定是 `pa-link/1`（rustls 在 QUIC 下选不出 ALPN 就让握手失败），这里再核对一次。
pub fn check_alpn(conn: &Connection) -> io::Result<()> {
    let ok = conn
        .handshake_data()
        .and_then(|h| h.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|h| h.protocol)
        .is_some_and(|p| p == ALPN);
    if ok { Ok(()) } else { Err(io::Error::other("alpn")) }
}

struct QuicCloser(Connection);

impl RawCloser for QuicCloser {
    fn close(&self) {
        // 应用错误码 0、原因为空
        self.0.close(VarInt::from_u32(0), b"");
    }
}

/// QUIC 的发送一半：分界同字节流，另外能等 `Connection::closed()`（等对方关时用）。
struct QuicSink {
    inner: FramedSink<quinn::SendStream>,
    conn: Connection,
}

#[async_trait::async_trait]
impl MsgSink for QuicSink {
    async fn send(&mut self, msg: bytes::Bytes) -> io::Result<()> {
        self.inner.send(msg).await
    }

    async fn finish(&mut self) {
        // `SendStream::finish()` 是同步的；不要用 `stopped()` 代替等对方关（它只说明数据到了对方的
        // QUIC 栈，对方收到 CONNECTION_CLOSE 后还可能丢掉没交给应用的数据）
        let _ = self.inner.w.finish();
    }

    async fn peer_closed(&mut self) {
        self.conn.closed().await;
    }
}

/// 一条 QUIC 连接上的那条双向流 → 承载。
pub fn transport(conn: &Connection, send: quinn::SendStream, recv: quinn::RecvStream) -> Transport {
    Transport {
        kind: RouteKind::Quic,
        sink: Box::new(QuicSink { inner: FramedSink { w: send }, conn: conn.clone() }),
        stream: Box::new(FramedStream { r: recv }),
        closer: TransportCloser::new(Box::new(QuicCloser(conn.clone()))),
        peer_addr: Some(conn.remote_address()),
        local_ip: conn.local_ip(),
        relay_hub: None,
    }
}

/// 服务端：盯着对方开第二条流、开单向流、发 DATAGRAM。quinn 按传输参数自己会以传输错误关连接，
/// 这里是第二道：第一条流结束之后对方又开的流也要发现，所以一直 accept。
pub fn watch_violations(conn: Connection, closer: Arc<TransportCloser>) {
    // 超出流上限的流（第二条并发的双向流、单向流）和 DATAGRAM 由 quinn 自己以传输错误关连接；
    // 第一条流完全结束以后 quinn 会放开名额，对方可以再开一条，所以这里一直 accept，再来的流由本端 close(0, "")。
    tokio::spawn(async move {
        let violated = tokio::select! {
            r = conn.accept_bi() => r.is_ok(),
            r = conn.accept_uni() => r.is_ok(),
            r = conn.read_datagram() => r.is_ok(),
            _ = closer.closed() => return,
        };
        if !violated {
            // 连接正常关闭（如对端发完 BYE 后立即发 CONNECTION_CLOSE）：直接退出，让 Transport::recv 排空流里已缓冲的 BYE 帧
            return;
        }
        tracing::debug!("quic: peer opened extra stream / datagram");
        conn.close(VarInt::from_u32(0), b"");
        closer.close();
    });
}

/// 必须协商出 `pa-link/1`：两道关各测一条。
#[cfg(test)]
mod alpn_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::internal::msgs::codec::{Codec, Reader};

    /// `DigitallySignedStruct::new` 是 crate 私有的；按线上格式（u16 算法 │ u16 长度 │ 签名）解一个出来。
    fn dss(scheme: SignatureScheme, sig: &[u8]) -> DigitallySignedStruct {
        let mut b = u16::from(scheme).to_be_bytes().to_vec();
        b.extend_from_slice(&(sig.len() as u16).to_be_bytes());
        b.extend_from_slice(sig);
        DigitallySignedStruct::read(&mut Reader::init(&b)).unwrap()
    }

    #[test]
    fn both_configs_carry_our_transport_config() {
        // 客户端也要挂 TransportConfig，否则空闲超时是 quinn 默认的 30 秒、还会通告 DATAGRAM。
        // quinn 不提供读对方通告的 max_idle_timeout 的接口，这里核对两端配置里的值（Debug 输出）
        let cc = format!("{:?}", client_config().unwrap());
        let sc = format!("{:?}", server_config(&Limits::default()).unwrap());
        for s in [&cc, &sc] {
            assert!(s.contains("max_idle_timeout: Some(60000)"), "{s}");
            assert!(s.contains("datagram_receive_buffer_size: None"), "{s}");
            assert!(s.contains("max_concurrent_uni_streams: 0"), "{s}");
        }
    }

    #[tokio::test]
    async fn negotiated_idle_timeout_is_60s_without_pings() {
        // quinn 0.11 不公开对方的传输参数，空闲超时按行为测：握手完成后暂停时钟、
        // 没有 Link 的 PING（这里直接用 QUIC 承载，没有会话层），45 秒时连接还在（客户端没挂 TransportConfig 的话
        // 两端取小是 30 秒），过了 60 秒 quinn 以空闲超时关掉。quinn 0.11 的 tokio 运行时按 tokio 的时钟算时间。
        let lim = Limits::default();
        let a = QuicEp::bind("127.0.0.1:0".parse().unwrap(), &lim).unwrap();
        let b = QuicEp::bind("127.0.0.1:0".parse().unwrap(), &lim).unwrap();
        let addr = b.local_addr().unwrap();
        let ep = b.endpoint.clone();
        let server = tokio::spawn(async move { ep.accept().await.unwrap().accept().unwrap().await.unwrap() });
        let (_t, conn) = tokio::time::timeout(Duration::from_secs(10), a.connect(addr, Duration::from_secs(3))).await.unwrap().unwrap();
        let sconn = tokio::time::timeout(Duration::from_secs(10), server).await.unwrap().unwrap();
        // 让握手收尾的包（HANDSHAKE_DONE、ACK）走完再停表
        tokio::time::sleep(Duration::from_millis(300)).await;
        tokio::time::pause();
        tokio::time::sleep(Duration::from_secs(45)).await;
        assert!(conn.close_reason().is_none(), "45 秒：客户端这边还连着");
        assert!(sconn.close_reason().is_none(), "45 秒：服务端这边还连着");
        tokio::time::sleep(Duration::from_secs(20)).await;
        assert!(matches!(conn.close_reason(), Some(quinn::ConnectionError::TimedOut)), "{:?}", conn.close_reason());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn neither_side_advertises_datagram() {
        // 握手后核对对方没有通告 max_datagram_frame_size（quinn 的 `max_datagram_size()` 只看对方的传输参数）
        tokio::time::timeout(Duration::from_secs(10), async {
            let lim = Limits::default();
            let a = QuicEp::bind("127.0.0.1:0".parse().unwrap(), &lim).unwrap();
            let b = QuicEp::bind("127.0.0.1:0".parse().unwrap(), &lim).unwrap();
            let addr = b.local_addr().unwrap();
            let ep = b.endpoint.clone();
            let server = tokio::spawn(async move { ep.accept().await.unwrap().accept().unwrap().await.unwrap() });
            let (_t, conn) = a.connect(addr, Duration::from_secs(3)).await.unwrap();
            let sconn = server.await.unwrap();
            assert_eq!(conn.max_datagram_size(), None, "服务端没通告 DATAGRAM");
            assert_eq!(sconn.max_datagram_size(), None, "客户端没通告 DATAGRAM");
        })
        .await
        .unwrap();
    }

    #[test]
    fn verifier_requires_p256_scheme_before_checking_signature() {
        // 签名算法不是 ECDSA P-256 的，在验签之前就拒绝
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["pa-link".into()]).unwrap().self_signed(&key).unwrap();
        let der = cert.der().clone();
        let v = Verifier;
        for scheme in [SignatureScheme::ED25519, SignatureScheme::RSA_PSS_SHA256, SignatureScheme::ECDSA_NISTP384_SHA384] {
            let dss = dss(scheme, &[0u8; 64]);
            match v.verify_tls13_signature(b"msg", &der, &dss) {
                Err(rustls::Error::PeerMisbehaved(rustls::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme)) => {}
                other => panic!("{scheme:?}: {other:?}"),
            }
        }
        // P-256 的算法过了第一关，签名不对照样被拒（错误不同）
        let dss = dss(SignatureScheme::ECDSA_NISTP256_SHA256, &[0u8; 64]);
        assert!(!matches!(
            v.verify_tls13_signature(b"msg", &der, &dss),
            Err(rustls::Error::PeerMisbehaved(rustls::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme)) | Ok(_)
        ));
        assert_eq!(v.supported_verify_schemes(), vec![SignatureScheme::ECDSA_NISTP256_SHA256]);
    }
}

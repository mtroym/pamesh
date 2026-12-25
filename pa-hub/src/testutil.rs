//! 单测用的小工具（`lib.rs` 里 `#[cfg(test)]`）：
//! - `TempDir`：临时目录，丢掉时删掉，测试 panic 了也删（远端做变异检查时，测试被杀以后 /tmp 里留下了
//!   几十 GB 的 `pa-stats-big-*`）；
//! - `squeeze_peers`、`slow_read`：让「对方不读」「读得慢」在 macOS 上也真的堵住写的一方；`SinceProgress`：量写的一方多久没有进展；
//! - `tls_acceptor`、`tls_connect`：直连口（TLS）的单测用的自签证书和不校验证书的客户端。

use std::path::{Path, PathBuf};
#[cfg(feature = "direct-tls")]
use std::sync::Arc;

#[cfg(feature = "direct-tls")]
use tokio_rustls::rustls;

/// `std::env::temp_dir()` 下的一个新目录（`<前缀>-<随机>`），丢掉时连里面的东西一起删。
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(prefix: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("{prefix}-{}", crate::ws::rand_hex(6)));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    /// 目录下 `name` 的路径（字符串，给只收 `&str` 的接口）。
    pub fn file(&self, name: &str) -> String {
        self.0.join(name).to_string_lossy().into_owned()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// 让之后连到 `addr` 的客户端「不读」时真的堵得住 Hub。`addr` 是本进程里一个已经在监听的 TCP 口（按地址找，所以 `embed`
/// 自己开的监听也能用）；在客户端 connect **之前**调，客户端照旧在 connect 之前把 `SO_RCVBUF` 设小（2–8 KiB）。
/// Linux 上什么都不做：那边小的 `SO_RCVBUF` 直接算数。只给测试用：产品的监听口不能这么设，会丢掉窗口缩放和大 MSS。
///
/// macOS 本机回环上只设小 `SO_RCVBUF` 没有用：连上以后内核按 MSS 把它改回约 320 KB，对方一个字节都不读，也要先收下
/// 三百多 KB 才堵得住；过几秒还会再多收几 KB，按进度算的写超时又从头计时。在监听口上设 `TCP_NOOPT`，SYN-ACK 就不带选项，
/// 客户端没有窗口缩放、MSS 按 512 算，设小的 `SO_RCVBUF` 才留得住。实测（`SO_RCVBUF` 设 2–8 KiB）：
/// - 对方不读：它的内核一共收下 18–24 KB，加上 Hub 的发送缓冲（等于监听口的，`sock::inherit_send_buf`）就到头了，之后不再多收。
///   所以监听口是 8 KiB 时一共约 28 KB，`sock::SOCK_BUF` 时约 53 KB，比一条 65535 字节的 Relay 消息小；
/// - 对方慢慢读：累计读走约 9 KB 内核才通告一次新窗口，之后每 8 KB 一次，Hub 要到这时才看得到进展；
/// - Hub 写满以后，对方才读几个字节（例如应答头）再停下：窗口里剩一点零头，内核过约 5 秒（偶尔 10 秒）把它填上，最多几百字节，
///   200 条连接里条条都有。这也算一次进展，写超时从那时重新计时。Hub 开始写之前就读完的一般没有，只在一次写百来字节、零碎地
///   写满时见过。读到应答头时 Hub 写满了没有，测试说了不算，所以要量「多久没有进展就断」的，用 `SinceProgress`，别从停下不读算起。
///
/// 关连接以后还要对方读全的测试，监听口的发送缓冲用 8 KiB，别用 `sock::SOCK_BUF`（`listen`）：`TCP_NOOPT` 加 32 KiB 的发送缓冲，
/// 队列不空时关写，macOS 会提前发 FIN，对方读到干净的 EOF 却少几 KB，剩下的一直不确认。实测 126 次里 87 次少；8 KiB 的 129 次、
/// 不设 `TCP_NOOPT`（和产品的监听一样）的 480 次都读得全，所以是这个办法带来的，不是产品的错。看写超时、RST 的不受影响。
///
/// 上面收下多少、多久看得到进展，由 `squeezed_peer_blocks_writer` 看着。内核里到底压着多少，用 `sock::queues` 现量。
#[cfg_attr(target_os = "macos", allow(unsafe_code))]
pub(crate) fn squeeze_peers(addr: std::net::SocketAddr) {
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        let mut done = 0;
        crate::sock::find_sock(|s| {
            // 监听的 socket：本地地址就是它、没有对端（macOS 上查不了 `SO_ACCEPTCONN`）。同一个地址上已经断掉的连接也没有对端，
            // 对它设不成，或者设了也没有影响，所以不停在第一个
            if s.local_addr().ok().and_then(|a| a.as_socket()) == Some(addr) && s.peer_addr().is_err() {
                let on: libc::c_int = 1;
                let len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                // SAFETY:fd 由借来的 `s` 持有；只读传进去的 int
                let r =
                    unsafe { libc::setsockopt(s.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_NOOPT, (&on as *const libc::c_int).cast(), len) };
                done += usize::from(r == 0);
            }
            None::<()>
        });
        assert!(done > 0, "{addr} 上没有本进程的监听，或者设不上 TCP_NOOPT");
    }
    #[cfg(not(target_os = "macos"))]
    let _ = addr;
}

/// 「慢慢读、但一直有进展」的一方一次最多读多少字节。Linux 上一次读空（64 KiB）：接收窗口本来就只有几 KB。macOS 上
/// 窗口再小也有约 18 KB，一次读空就不慢了，所以由测试给一个 `macos`。它要配合读的间隔：Hub 每 8 KB（头一次 9 KB）才看得到
/// 一次进展，两次进展之间不能超过写超时。
pub(crate) const fn slow_read(macos: usize) -> usize {
    if cfg!(target_os = "macos") { macos } else { 64 << 10 }
}

/// 不读的客户端 `c` 停下以后，Hub 的写有多久没有进展了。Linux 上就是从 `new` 算起的时间。macOS 上每次 `elapsed` 都看一眼
/// `c` 的接收队列：长了就是内核又替它收下几个字节（`squeeze_peers` 说的零头），从这时重新算。只看对方收下了多少，不看 Hub
/// 的写超时怎么算：产品要是把别的也当成进展、断晚了，照样量得出来。`c` 要在本进程里，`new` 以后一个字节都不能再读。
pub(crate) struct SinceProgress {
    last: std::time::Instant,
    #[cfg(target_os = "macos")]
    peer: (std::time::Instant, u16, u16, usize),
}

impl SinceProgress {
    pub(crate) fn new(c: &tokio::net::TcpStream) -> SinceProgress {
        #[cfg(not(target_os = "macos"))]
        let _ = c;
        // 已经收下的先记下来，只有之后再长的才算进展
        #[cfg(target_os = "macos")]
        let (me, hub) = (c.local_addr().unwrap().port(), c.peer_addr().unwrap().port());
        #[cfg(target_os = "macos")]
        let held = crate::sock::queues(me, hub).map_or(0, |q| q.1);
        let last = std::time::Instant::now();
        SinceProgress {
            last,
            #[cfg(target_os = "macos")]
            peer: (last, me, hub, held),
        }
    }

    pub(crate) fn elapsed(&mut self) -> std::time::Duration {
        #[cfg(target_os = "macos")]
        {
            let (start, me, hub, held) = &mut self.peer;
            // 断了以后就找不到这条连接了：停在最后一次进展
            if let Some((_, rx)) = crate::sock::queues(*me, *hub)
                && rx > *held
            {
                (*held, self.last) = (rx, std::time::Instant::now());
                // 零头最多补一两次。一直在收就是没堵住（或者有人在读），别让调用的测试一直等下去
                assert!(start.elapsed() < std::time::Duration::from_secs(20), "停下 {:?} 了还在收，接收队列 {rx}", start.elapsed());
            }
        }
        self.last.elapsed()
    }
}

/// 直连口的 TLS：`localhost` 的自签证书（rcgen），配置和线上的 `direct.rs` 一样（ring、默认的协议版本、ALPN http/1.1）。
#[cfg(feature = "direct-tls")]
pub fn tls_acceptor() -> tokio_rustls::TlsAcceptor {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    let k = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap().self_signed(&k).unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(k.serialize_der()));
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key)
        .unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
}

/// 在 `tcp` 上做 TLS 握手（客户端，不校验证书：对面是 `tls_acceptor` 的自签证书）。
#[cfg(feature = "direct-tls")]
pub async fn tls_connect(tcp: tokio::net::TcpStream) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await.unwrap()
}

/// 证书一律接受（签名照样按算法验）。
#[cfg(feature = "direct-tls")]
#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

#[cfg(feature = "direct-tls")]
impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(feature = "stun")]
pub(crate) fn stun_encode_pkt(typ: u16, txid: &pa_proto::stun::TxId, attrs: &[(u16, &[u8])], fp: bool) -> Vec<u8> {
    let mut d = Vec::with_capacity(pa_proto::stun::HEADER_LEN + 64);
    d.extend_from_slice(&typ.to_be_bytes());
    d.extend_from_slice(&[0, 0]);
    d.extend_from_slice(&pa_proto::stun::MAGIC_COOKIE);
    d.extend_from_slice(txid);
    for &(t, v) in attrs {
        d.extend_from_slice(&t.to_be_bytes());
        d.extend_from_slice(&(v.len() as u16).to_be_bytes());
        d.extend_from_slice(v);
        d.resize(d.len().next_multiple_of(4), 0);
    }
    if fp {
        let len = (d.len() - pa_proto::stun::HEADER_LEN + 8) as u16;
        d[2..4].copy_from_slice(&len.to_be_bytes());
        let crc = pa_proto::stun::crc32(&d) ^ pa_proto::stun::FINGERPRINT_XOR;
        d.extend_from_slice(&pa_proto::stun::attr::FINGERPRINT.to_be_bytes());
        d.extend_from_slice(&4u16.to_be_bytes());
        d.extend_from_slice(&crc.to_be_bytes());
    } else {
        let len = (d.len() - pa_proto::stun::HEADER_LEN) as u16;
        d[2..4].copy_from_slice(&len.to_be_bytes());
    }
    d
}

#[cfg(any(feature = "stun", feature = "turn"))]
pub(crate) fn stun_parse_resp(d: &[u8]) -> Option<(pa_proto::stun::TxId, std::net::SocketAddr)> {
    let (h, mut it) = pa_proto::stun::AttrIter::new(d, pa_proto::stun::MAX_RESP, 16).ok()?;
    if h.typ != pa_proto::stun::BINDING_SUCCESS {
        return None;
    }
    let mut mapped = None;
    for a in &mut it {
        let a = a.ok()?;
        if a.typ == pa_proto::stun::attr::XOR_MAPPED_ADDRESS && mapped.is_none() {
            mapped = pa_proto::stun::decode_xor_addr_raw(a.value, &h.txid);
        }
    }
    Some((h.txid, mapped?))
}

#[cfg(any(feature = "stun", feature = "turn"))]
pub(crate) async fn stun_ask(
    server: std::net::SocketAddr,
    bind: std::net::SocketAddr,
) -> (std::net::SocketAddr, Result<std::net::SocketAddr, String>, Vec<String>) {
    let c = tokio::net::UdpSocket::bind(bind).await.unwrap();
    let me = c.local_addr().unwrap();
    let tx: pa_proto::stun::TxId = rand::random();
    let req = pa_proto::stun::encode_binding_request(&tx);
    let mut ignored = Vec::new();
    let mut buf = [0u8; 1500];
    for _ in 0..5 {
        c.send_to(&req, server).await.unwrap();
        let dl = tokio::time::Instant::now() + std::time::Duration::from_millis(300);
        loop {
            match tokio::time::timeout_at(dl, c.recv_from(&mut buf)).await {
                Ok(Ok((n, from))) => {
                    if from != server {
                        ignored.push(format!("wrong source {from}"));
                        continue;
                    }
                    match stun_parse_resp(&buf[..n]) {
                        Some((t, a)) if t == tx => return (me, Ok(a), ignored),
                        Some(_) => ignored.push("wrong txid".into()),
                        None => ignored.push("bad response".into()),
                    }
                }
                Ok(Err(e)) => return (me, Err(e.to_string()), ignored),
                Err(_) => break,
            }
        }
    }
    (me, Err("timed out".into()), ignored)
}

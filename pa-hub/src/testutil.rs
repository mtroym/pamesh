//! 单测用的小工具（`lib.rs` 里 `#[cfg(test)]`）：
//! - `TempDir`：临时目录，丢掉时删掉，测试 panic 了也删（远端做变异检查时，测试被杀以后 /tmp 里留下了
//!   几十 GB 的 `pa-stats-big-*`）；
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

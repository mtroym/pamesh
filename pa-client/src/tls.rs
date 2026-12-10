//! TLS SPKI SHA-256 证书钉（`docs/specs/e2e.md` §4.3）：
//! - 无钉时仅信任系统 / webpki CA（[`crate::tls_with_roots`] / `default_tls()`）；
//! - 配置 SPKI 证书钉后（供内网自签或私有 CA 签发证书的 Hub 使用），仅在服务端叶证书的
//!   ASN.1 DER `SubjectPublicKeyInfo` SHA-256 常数时间命中任一钉时放行，支持多钉新旧证书轮换。

use std::sync::Arc;

use subtle::ConstantTimeEq;
use tokio_rustls::rustls;
use tokio_rustls::rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use tokio_rustls::rustls::crypto::WebPkiSupportedAlgorithms;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{CertificateError, DigitallySignedStruct, Error as TlsError, SignatureScheme};

struct DerTlv<'a> {
    tag: u8,
    tlv: &'a [u8],
    val: &'a [u8],
    rest: &'a [u8],
}

/// 严格读取一个 ASN.1 DER TLV。
fn der_read_tlv(input: &[u8]) -> Result<DerTlv<'_>, String> {
    if input.len() < 2 {
        return Err("DER 截断".into());
    }
    let tag = input[0];
    let len_byte = input[1];
    let (len, hdr_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2usize)
    } else {
        let n = (len_byte & 0x7f) as usize;
        if n == 0 || n > 4 || input.len() < 2 + n {
            return Err("DER 长度字段非法".into());
        }
        if input[2] == 0 {
            return Err("DER 长度含非最小前导 0".into());
        }
        let mut v = 0usize;
        for &b in &input[2..2 + n] {
            v = (v << 8) | (b as usize);
        }
        if v < 128 {
            return Err("DER 长格式编码短长度".into());
        }
        (v, 2 + n)
    };
    let end = hdr_len.checked_add(len).ok_or_else(|| "DER 长度溢出".to_string())?;
    if end > input.len() {
        return Err("DER 长度越界".into());
    }
    Ok(DerTlv { tag, tlv: &input[..end], val: &input[hdr_len..end], rest: &input[end..] })
}

fn der_expect<'a>(input: &'a [u8], want_tag: u8, what: &str) -> Result<DerTlv<'a>, String> {
    let t = der_read_tlv(input)?;
    if t.tag != want_tag {
        return Err(format!("X.509 {what} 标签应为 0x{want_tag:02x}，实际 0x{:02x}", t.tag));
    }
    Ok(t)
}

fn sha256_ring(data: &[u8]) -> [u8; 32] {
    let suite = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256.tls13().expect("TLS13_AES_128_GCM_SHA256 必为 TLS 1.3 套件");
    let digest = suite.common.hash_provider.hash(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

/// 提取 X.509 DER 证书的 `SubjectPublicKeyInfo` 原样 DER 字节并计算 SHA-256 指纹（SPKI 证书钉）。
pub fn cert_spki_sha256(cert_der: &[u8]) -> Result<[u8; 32], String> {
    let cert = der_expect(cert_der, 0x30, "Certificate")?;
    if !cert.rest.is_empty() {
        return Err("X.509 Certificate 末尾存在多余字节".into());
    }
    let mut tbs = der_expect(cert.val, 0x30, "TBSCertificate")?.val;
    // 可选 [0] EXPLICIT version
    if tbs.first() == Some(&0xa0) {
        tbs = der_read_tlv(tbs)?.rest;
    }
    // serialNumber (INTEGER)
    tbs = der_expect(tbs, 0x02, "serialNumber")?.rest;
    // signature (AlgorithmIdentifier SEQUENCE)
    tbs = der_expect(tbs, 0x30, "signature")?.rest;
    // issuer (Name SEQUENCE)
    tbs = der_expect(tbs, 0x30, "issuer")?.rest;
    // validity (Validity SEQUENCE)
    tbs = der_expect(tbs, 0x30, "validity")?.rest;
    // subject (Name SEQUENCE)
    tbs = der_expect(tbs, 0x30, "subject")?.rest;
    // subjectPublicKeyInfo (SubjectPublicKeyInfo SEQUENCE)
    let spki = der_expect(tbs, 0x30, "subjectPublicKeyInfo")?;
    Ok(sha256_ring(spki.tlv))
}

#[derive(Debug)]
struct PinnedServerCertVerifier {
    pins: Vec<[u8; 32]>,
    algs: WebPkiSupportedAlgorithms,
}

impl PinnedServerCertVerifier {
    fn new(pins: Vec<[u8; 32]>) -> Self {
        let algs = rustls::crypto::ring::default_provider().signature_verification_algorithms;
        Self { pins, algs }
    }
}

impl ServerCertVerifier for PinnedServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let got = cert_spki_sha256(end_entity.as_ref()).map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        let mut matched = false;
        for pin in &self.pins {
            if bool::from(got.ct_eq(pin)) {
                matched = true;
            }
        }
        if matched { Ok(ServerCertVerified::assertion()) } else { Err(TlsError::InvalidCertificate(CertificateError::BadSignature)) }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// 构造使用 SPKI SHA-256 证书钉的客户端 TLS 配置（支持自签/私有 CA，支持多钉并存轮换）。
/// `pins` 不能为空：无钉的 Hub 应使用系统/webpki CA（`ConnConfig::tls = None`）。
pub fn tls_with_spki_pins(pins: Vec<[u8; 32]>) -> Result<rustls::ClientConfig, String> {
    if pins.is_empty() {
        return Err("SPKI 证书钉列表不能为空；无钉时请使用默认系统/webpki CA".into());
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("ring 支持默认的协议版本")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedServerCertVerifier::new(pins)))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spki_pin_extract_and_reject_empty() {
        assert!(tls_with_spki_pins(vec![]).is_err());
        let cert = rcgen::generate_simple_self_signed(vec!["corp1.local".into()]).unwrap();
        let pin = cert_spki_sha256(cert.cert.der()).unwrap();
        assert_ne!(pin, [0u8; 32]);
        assert_eq!(pin, cert_spki_sha256(cert.cert.der()).unwrap());
        assert!(cert_spki_sha256(b"not-a-cert").is_err());
        assert!(tls_with_spki_pins(vec![pin]).is_ok());
    }
}

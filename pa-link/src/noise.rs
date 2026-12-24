//! Noise 握手和传输，用 snow。
//!
//! - 本机管道、Relay：`Noise_IK_25519_ChaChaPoly_SHA256`；QUIC：`Noise_IKpsk2_25519_ChaChaPoly_SHA256`。
//! - psk2 用在第 2 条：响应方先不给 PSK 构造，读完第 1 条、找到升级尝试之后 `set_psk(2, …)`，再写第 2 条。
//! - 传输阶段用 snow 的 `StatelessTransportState`：读协程、写协程各自数 nonce，不用加锁（承载有序可靠，
//!   nonce 就是这条路由上这个方向的消息序号）。
//!
//! snow 0.10 不依赖 zeroize：它内部拷的静态私钥、链密钥、传输密钥 drop 时**不会**清零。我们这边的副本都用
//! `Zeroizing` 包着（报告里记了这一条）。

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use snow::{Builder, HandshakeState, StatelessTransportState};
use zeroize::Zeroizing;

use crate::consts::NOISE_TAG;

const IK: &str = "Noise_IK_25519_ChaChaPoly_SHA256";
const IKPSK2: &str = "Noise_IKpsk2_25519_ChaChaPoly_SHA256";

#[derive(Debug, thiserror::Error)]
#[error("noise: {0}")]
pub struct NoiseError(pub String);

impl From<snow::Error> for NoiseError {
    fn from(e: snow::Error) -> Self {
        NoiseError(e.to_string())
    }
}

/// 握手消息比载荷最多多这么些字节：第 1 条的临时公钥、加密的静态公钥和两个标签（第 2 条更短）。
/// 缓冲按实际要用的长度分：对方还没认证就要读第 1 条，不能每来一条都先占满一条最大的消息。
const HS_OVERHEAD: usize = 32 + 32 + 2 * NOISE_TAG;

fn params(psk: bool) -> snow::params::NoiseParams {
    // 两个常量串都是合法的 Noise 名字，parse 不会失败。
    (if psk { IKPSK2 } else { IK }).parse().unwrap_or_else(|_| unreachable!())
}

/// 发起方：构造握手状态并写第 1 条消息（载荷是 JSON）。
pub fn initiator_msg1(
    secret: &Zeroizing<[u8; 32]>,
    peer_kex_pub: &[u8; 32],
    prologue: &[u8],
    psk: Option<&Zeroizing<[u8; 32]>>,
    payload: &[u8],
) -> Result<(HandshakeState, Vec<u8>), NoiseError> {
    let mut b = Builder::new(params(psk.is_some())).local_private_key(&secret[..])?.remote_public_key(peer_kex_pub)?.prologue(prologue)?;
    if let Some(psk) = psk {
        b = b.psk(2, psk)?;
    }
    let mut hs = b.build_initiator()?;
    let mut buf = vec![0u8; payload.len() + HS_OVERHEAD];
    let n = hs.write_message(payload, &mut buf)?;
    buf.truncate(n);
    Ok((hs, buf))
}

/// 发起方：读第 2 条，返回载荷和传输状态。
pub fn initiator_msg2(mut hs: HandshakeState, msg2: &[u8]) -> Result<(Vec<u8>, Arc<NoiseTransport>), NoiseError> {
    let mut buf = vec![0u8; msg2.len()];
    let n = hs.read_message(msg2, &mut buf)?;
    buf.truncate(n);
    let t = hs.into_stateless_transport_mode()?;
    Ok((buf, NoiseTransport::new(t)))
}

/// 响应方读完第 1 条之后的状态。
pub struct Responder {
    hs: HandshakeState,
    /// 对方的静态公钥（snow：`get_remote_static()`）。
    pub remote_static: [u8; 32],
    /// 第 1 条消息的临时公钥（IK 的第 1 条以 `e` 开头，就是消息的前 32 字节；snow 没有公开取 `re` 的方法）。
    pub remote_ephemeral: [u8; 32],
    /// 解出来的载荷。
    pub payload: Vec<u8>,
}

/// 响应方：读第 1 条。`psk_mode` 时按 IKpsk2 构造（先不给 PSK）。
pub fn responder_msg1(secret: &Zeroizing<[u8; 32]>, prologue: &[u8], psk_mode: bool, msg1: &[u8]) -> Result<Responder, NoiseError> {
    if msg1.len() < 32 {
        return Err(NoiseError("msg1 too short".into()));
    }
    let mut hs = Builder::new(params(psk_mode)).local_private_key(&secret[..])?.prologue(prologue)?.build_responder()?;
    let mut buf = vec![0u8; msg1.len()];
    let n = hs.read_message(msg1, &mut buf)?;
    buf.truncate(n);
    let rs = hs.get_remote_static().ok_or_else(|| NoiseError("no remote static".into()))?;
    let remote_static: [u8; 32] = rs.try_into().map_err(|_| NoiseError("remote static len".into()))?;
    let mut remote_ephemeral = [0u8; 32];
    remote_ephemeral.copy_from_slice(&msg1[..32]);
    Ok(Responder { hs, remote_static, remote_ephemeral, payload: buf })
}

impl Responder {
    /// 写第 2 条（QUIC 时先设 PSK），返回消息和传输状态。
    pub fn msg2(mut self, psk: Option<&Zeroizing<[u8; 32]>>, payload: &[u8]) -> Result<(Vec<u8>, Arc<NoiseTransport>), NoiseError> {
        if let Some(psk) = psk {
            self.hs.set_psk(2, &psk[..])?;
        }
        let mut buf = vec![0u8; payload.len() + HS_OVERHEAD];
        let n = self.hs.write_message(payload, &mut buf)?;
        buf.truncate(n);
        let t = self.hs.into_stateless_transport_mode()?;
        Ok((buf, NoiseTransport::new(t)))
    }
}

/// 传输阶段。读、写各一个 nonce 计数器，可以分给读协程和写协程。
pub struct NoiseTransport {
    st: StatelessTransportState,
    send_nonce: AtomicU64,
    recv_nonce: AtomicU64,
}

impl NoiseTransport {
    fn new(st: StatelessTransportState) -> Arc<Self> {
        Arc::new(NoiseTransport { st, send_nonce: AtomicU64::new(0), recv_nonce: AtomicU64::new(0) })
    }

    /// 加密一条传输消息（明文 ≤ 65519 字节）。只能由这条路由唯一的写协程调用。
    pub fn seal(&self, pt: &[u8]) -> Result<Bytes, NoiseError> {
        let n = self.send_nonce.fetch_add(1, Ordering::Relaxed);
        let mut out = vec![0u8; pt.len() + NOISE_TAG];
        let len = self.st.write_message(n, pt, &mut out)?;
        out.truncate(len);
        Ok(Bytes::from(out))
    }

    /// 解密一条传输消息。只能由这条路由唯一的读协程调用。解不开 = 这条路由的密钥对不上（立即关承载）。
    pub fn open(&self, ct: &[u8]) -> Result<Bytes, NoiseError> {
        if ct.len() < NOISE_TAG {
            return Err(NoiseError("short".into()));
        }
        let n = self.recv_nonce.fetch_add(1, Ordering::Relaxed);
        let mut out = vec![0u8; ct.len()];
        let len = self.st.read_message(n, ct, &mut out)?;
        out.truncate(len);
        Ok(Bytes::from(out))
    }
}

/// 测试用：造一对互相认识的 X25519 钥匙。
#[cfg(test)]
pub(crate) fn test_keypair() -> (Zeroizing<[u8; 32]>, [u8; 32]) {
    let s = Zeroizing::new(crate::crypto::random::<32>());
    let p = crate::crypto::x25519_pub(&s);
    (s, p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consts::MAX_MSG;

    #[test]
    fn ik_roundtrip_and_static_key_visible() {
        let (si, pi) = test_keypair();
        let (sr, pr) = test_keypair();
        let (hs, m1) = initiator_msg1(&si, &pr, b"pro", None, b"hello").unwrap();
        let r = responder_msg1(&sr, b"pro", false, &m1).unwrap();
        assert_eq!(r.remote_static, pi);
        assert_eq!(r.payload, b"hello");
        assert_eq!(r.remote_ephemeral, m1[..32]);
        let (m2, tr) = r.msg2(None, b"ok").unwrap();
        let (p2, ti) = initiator_msg2(hs, &m2).unwrap();
        assert_eq!(p2, b"ok");
        let c = ti.seal(b"ping").unwrap();
        assert_eq!(&tr.open(&c).unwrap()[..], b"ping");
        let c2 = tr.seal(b"pong").unwrap();
        assert_eq!(&ti.open(&c2).unwrap()[..], b"pong");
        // 重放同一条：nonce 不对，解不开
        assert!(tr.open(&c).is_err());
    }

    /// 握手的四块缓冲都跟消息一样大，不按最大的消息分。
    #[test]
    fn handshake_buffers_fit_the_message() {
        let (si, _) = test_keypair();
        let (sr, pr) = test_keypair();
        let fits = |b: &Vec<u8>| b.capacity() <= b.len() + HS_OVERHEAD;
        for (n, psk) in [(0, false), (300, false), (300, true), (60_000, true)] {
            let (p, k) = (vec![7u8; n], psk.then(|| Zeroizing::new([1u8; 32])));
            let (hs, m1) = initiator_msg1(&si, &pr, b"p", k.as_ref(), &p).unwrap();
            let r = responder_msg1(&sr, b"p", psk, &m1).unwrap();
            assert!(r.payload == p && fits(&r.payload) && fits(&m1), "第 1 条，载荷 {n}");
            let (m2, _) = r.msg2(k.as_ref(), &p).unwrap();
            let (p2, _) = initiator_msg2(hs, &m2).unwrap();
            assert!(p2 == p && fits(&p2) && fits(&m2), "第 2 条，载荷 {n}");
        }
        // 缓冲不再固定成最大的消息，超过 65535 字节的照样不许发
        for (n, ok) in [(MAX_MSG - HS_OVERHEAD, true), (MAX_MSG - HS_OVERHEAD + 1, false), (MAX_MSG, false)] {
            assert_eq!(initiator_msg1(&si, &pr, b"p", None, &vec![7u8; n]).is_ok(), ok, "载荷 {n}");
        }
    }

    #[test]
    fn prologue_mismatch_fails() {
        let (si, _) = test_keypair();
        let (sr, pr) = test_keypair();
        let (_, m1) = initiator_msg1(&si, &pr, b"a\x01b", None, b"x").unwrap();
        assert!(responder_msg1(&sr, b"a\x01c", false, &m1).is_err());
    }

    #[test]
    fn psk2_mismatch_fails_at_msg2() {
        let (si, _) = test_keypair();
        let (sr, pr) = test_keypair();
        let k1 = Zeroizing::new([1u8; 32]);
        let k2 = Zeroizing::new([2u8; 32]);
        let (hs, m1) = initiator_msg1(&si, &pr, b"p", Some(&k1), b"x").unwrap();
        // 响应方不知道 PSK 也能读第 1 条
        let r = responder_msg1(&sr, b"p", true, &m1).unwrap();
        let (m2, _) = r.msg2(Some(&k2), b"y").unwrap();
        assert!(initiator_msg2(hs, &m2).is_err());
        // PSK 对得上就通
        let (hs, m1) = initiator_msg1(&si, &pr, b"p", Some(&k1), b"x").unwrap();
        let r = responder_msg1(&sr, b"p", true, &m1).unwrap();
        let (m2, _) = r.msg2(Some(&k1), b"y").unwrap();
        assert!(initiator_msg2(hs, &m2).is_ok());
    }

    #[test]
    fn wrong_responder_key_fails() {
        let (si, _) = test_keypair();
        let (_, pr) = test_keypair();
        let (sx, _) = test_keypair();
        let (_, m1) = initiator_msg1(&si, &pr, b"p", None, b"x").unwrap();
        assert!(responder_msg1(&sx, b"p", false, &m1).is_err());
    }
}

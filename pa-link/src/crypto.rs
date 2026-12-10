//! 密码学小工具：HKDF、HMAC、`K_AB`、信令 `mac`、Relay 的 `j` / `jh`、升级尝试的 `hk` / `psk`。
//! 原语全部用 RustCrypto（hkdf、hmac、sha2、x25519-dalek），不自己造。
//!
//! 私钥的栈上副本（**没改**，在这一层改不了）：x25519-dalek 3.0 只能按值装私钥（`StaticSecret` 只有
//! `From<[u8; 32]>`），`diffie_hellman`、`PublicKey::from(&StaticSecret)` 里面也按值拷私钥去乘（curve25519-dalek 5.0 的
//! `mul_clamped` / `mul_base_clamped` 先夹成 `Scalar`，`Scalar` 只实现了 `Zeroize`、drop 时不清零）。所以 [`k_ab`]、
//! [`x25519_pub`] 调用期间栈上会留下没清零的私钥副本，在这一层用 safe Rust 清不掉：先拷进 `Zeroizing` 再按值交出去，
//! 只是多一份副本。长期留在内存里的都会清零：本地身份给的私钥（`LocalIdentity::kex_secret` 返回 `Zeroizing`）、
//! `StaticSecret`、`SharedSecret`（drop 时清零，`static_secret_is_zeroize_on_drop` 钉着前者）、`K_AB`（`Zeroizing`，
//! 缓存和名册对不上就删，见 `node`）。

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// 随机字节。
pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    rand::fill(&mut b[..]);
    b
}

/// `HKDF-SHA256(salt, ikm, info)`，32 字节。salt 为空写 `None`。
pub fn hkdf32(salt: Option<&[u8]>, ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(salt, ikm);
    let mut okm = Zeroizing::new([0u8; 32]);
    // 32 字节远小于 HKDF-SHA256 的上限（255 × 32），expand 不会失败。
    let _ = hk.expand(info, &mut okm[..]);
    okm
}

/// `HMAC-SHA256(key, msg)`。
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    // HMAC 接受任意长度的钥匙，new_from_slice 不会失败。
    let mut m = <HmacSha256 as KeyInit>::new_from_slice(key).unwrap_or_else(|_| unreachable!());
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// 常量时间比较。
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// `SHA-256(x)`。
pub fn sha256(x: &[u8]) -> [u8; 32] {
    Sha256::digest(x).into()
}

/// X25519 公钥（从私钥算）。
pub fn x25519_pub(secret: &[u8; 32]) -> [u8; 32] {
    let s = x25519_dalek::StaticSecret::from(*secret);
    x25519_dalek::PublicKey::from(&s).to_bytes()
}

/// `K_AB`（`docs/specs/link-protocol.md` §2.3）：
/// `HKDF-SHA256(ikm = X25519(本端 kex 私钥, 对端 KexPub), salt = 名册 genesis,
///  info = "pa/link/k/v1" 0x00 ‖ 两个 cid 按字节序排好、中间用 0x00 隔开)`。
///
/// DH 结果是全 0（对端给了小阶点）时返回 `None`：名册入册时已经校验过 KexPub，这里再挡一次。
pub fn k_ab(my_secret: &[u8; 32], peer_kex_pub: &[u8; 32], genesis: &[u8; 32], cid_a: &str, cid_b: &str) -> Option<Zeroizing<[u8; 32]>> {
    let s = x25519_dalek::StaticSecret::from(*my_secret);
    let shared = s.diffie_hellman(&x25519_dalek::PublicKey::from(*peer_kex_pub));
    if !shared.was_contributory() {
        return None;
    }
    let (lo, hi) = if cid_a.as_bytes() <= cid_b.as_bytes() { (cid_a, cid_b) } else { (cid_b, cid_a) };
    let mut info = Vec::with_capacity(16 + lo.len() + hi.len());
    info.extend_from_slice(b"pa/link/k/v1\0");
    info.extend_from_slice(lo.as_bytes());
    info.push(0);
    info.extend_from_slice(hi.as_bytes());
    Some(hkdf32(Some(&genesis[..]), shared.as_bytes(), &info))
}

/// 信令的 `mac`（PAR1 v1，`docs/specs/link-protocol.md` §2.2）：
/// `HMAC-SHA256(K_AB, "pa/link/sig/v1" 0x00 ‖ from ‖ 0x00 ‖ to ‖ 0x00 ‖ op ‖ 0x00 ‖ rid（16 字节）‖ ts u64)[:16]`。
pub fn sig_mac(k_ab: &[u8; 32], from: &str, to: &str, op: &str, rid: &[u8; 16], ts: u64) -> [u8; 16] {
    let full = hmac_sha256(
        k_ab,
        &[b"pa/link/sig/v1\0", from.as_bytes(), b"\0", to.as_bytes(), b"\0", op.as_bytes(), b"\0", rid, &ts.to_be_bytes()],
    );
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

/// 信令的 `mac`（PAR2 v2 多 Hub，`docs/specs/link-protocol.md` §2.2）：把 `hub`（`hub_id`）绑进 MAC，阻止跨 Hub 重放或篡改来源 Hub：
/// `HMAC-SHA256(K_AB, "pa/link/sig/v2" 0x00 ‖ hub ‖ 0x00 ‖ from ‖ 0x00 ‖ to ‖ 0x00 ‖ op ‖ 0x00 ‖ rid（16 字节）‖ ts u64)[:16]`。
pub fn sig_mac_v2(k_ab: &[u8; 32], hub: &str, from: &str, to: &str, op: &str, rid: &[u8; 16], ts: u64) -> [u8; 16] {
    let full = hmac_sha256(
        k_ab,
        &[
            b"pa/link/sig/v2\0",
            hub.as_bytes(),
            b"\0",
            from.as_bytes(),
            b"\0",
            to.as_bytes(),
            b"\0",
            op.as_bytes(),
            b"\0",
            rid,
            &ts.to_be_bytes(),
        ],
    );
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

/// Relay 的 `j`（`docs/specs/link-protocol.md` §2.3）：`HMAC-SHA256(K_AB, "pa/link/relay/v1" 0x00 ‖ rid)[:16]`。释放时自动清零。
pub fn relay_j(k_ab: &[u8; 32], rid: &[u8; 16]) -> Zeroizing<[u8; 16]> {
    let full = Zeroizing::new(hmac_sha256(k_ab, &[b"pa/link/relay/v1\0", rid]));
    let mut out = Zeroizing::new([0u8; 16]);
    out.copy_from_slice(&full[..16]);
    out
}

/// Relay 的 `jh`：`SHA-256(j 的 16 个原始字节)`。
pub fn relay_jh(j: &[u8; 16]) -> [u8; 32] {
    sha256(j)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn k_ab_symmetric_and_bound_to_cids_and_genesis() {
        let a = random::<32>();
        let b = random::<32>();
        let (pa, pb) = (x25519_pub(&a), x25519_pub(&b));
        let g = [7u8; 32];
        let kab = k_ab(&a, &pb, &g, "alice", "bob").unwrap();
        let kba = k_ab(&b, &pa, &g, "bob", "alice").unwrap();
        assert_eq!(*kab, *kba);
        assert_ne!(*kab, *k_ab(&a, &pb, &[8u8; 32], "alice", "bob").unwrap());
        assert_ne!(*kab, *k_ab(&a, &pb, &g, "alice", "bob2").unwrap());
    }

    #[test]
    fn k_ab_rejects_low_order_point() {
        assert!(k_ab(&random::<32>(), &[0u8; 32], &[0u8; 32], "a", "b").is_none());
    }

    #[test]
    fn jh_is_sha256_of_raw_j() {
        let k = [1u8; 32];
        let rid = [2u8; 16];
        let j = relay_j(&k, &rid);
        assert_eq!(relay_jh(&j), sha256(&*j));
        // 不能是对 hex 串算的
        assert_ne!(relay_jh(&j), sha256(hex::encode(*j).as_bytes()));
    }

    #[test]
    fn attempt_keys_differ() {
        let k = crate::direct::probe::Keys::derive(&[3u8; 32]);
        assert_ne!(*k.hk, *k.psk);
    }

    #[test]
    fn hkdf_known_answer_rfc5869_case1() {
        // RFC 5869 A.1，取前 32 字节
        let ikm = [0x0bu8; 22];
        let salt: Vec<u8> = (0u8..=0x0c).collect();
        let info: Vec<u8> = (0xf0u8..=0xf9).collect();
        let okm = hkdf32(Some(&salt), &ikm, &info);
        assert_eq!(hex::encode(*okm), "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf");
    }

    /// 升级 x25519-dalek 3.0.0（含 zeroize feature）后的编译期守恒断言。
    #[test]
    fn static_secret_is_zeroize_on_drop() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<x25519_dalek::StaticSecret>();
    }
}

//! 打洞包（直连升级第 2 步）：
//!
//! ```text
//! 0x1F "PAL" │ 版本 u8 = 1 │ 类型 u8（1 = 探测，2 = 回应）│ 尝试 ID（8 字节）│ 随机数 u64 │ HMAC-SHA256(hk, 前面全部)[:16]
//! ```
//!
//! 一共 38 字节。钥匙 `hk = HKDF-SHA256(salt = 空, ikm = pk, info = "pa/link/probe/v1")`，`psk` 同理换 info。

use zeroize::Zeroizing;

use crate::crypto;
use crate::transport::udp::{PUNCH_LEN, PUNCH_MAGIC};

pub const VERSION: u8 = 1;

/// 探测还是回应。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Probe = 1,
    Response = 2,
}

/// 解开的一个打洞包（HMAC 已经验过）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet {
    pub kind: Kind,
    pub a: [u8; 8],
    pub nonce: u64,
}

/// 尝试的两把钥匙。
pub struct Keys {
    pub hk: Zeroizing<[u8; 32]>,
    pub psk: Zeroizing<[u8; 32]>,
}

impl Keys {
    pub fn derive(pk: &[u8; 32]) -> Keys {
        Keys { hk: crypto::hkdf32(None, pk, b"pa/link/probe/v1"), psk: crypto::hkdf32(None, pk, b"pa/link/psk/v1") }
    }
}

/// 分流用：取尝试 ID（第 6–13 字节）。长度、魔数不对返回 `None`。
pub fn attempt_id(d: &[u8]) -> Option<[u8; 8]> {
    if d.len() != PUNCH_LEN || d[..4] != PUNCH_MAGIC {
        return None;
    }
    d[6..14].try_into().ok()
}

fn mac(hk: &[u8; 32], head: &[u8]) -> [u8; 16] {
    let full = crypto::hmac_sha256(hk, &[head]);
    let mut m = [0u8; 16];
    m.copy_from_slice(&full[..16]);
    m
}

pub fn encode(hk: &[u8; 32], kind: Kind, a: &[u8; 8], nonce: u64) -> [u8; PUNCH_LEN] {
    let mut b = [0u8; PUNCH_LEN];
    b[..4].copy_from_slice(&PUNCH_MAGIC);
    b[4] = VERSION;
    b[5] = kind as u8;
    b[6..14].copy_from_slice(a);
    b[14..22].copy_from_slice(&nonce.to_be_bytes());
    let m = mac(hk, &b[..22]);
    b[22..].copy_from_slice(&m);
    b
}

/// 解一个打洞包、用 `hk` 验 HMAC。长度、魔数、版本、类型、HMAC 任何一样不对都返回 `None`。
pub fn decode(hk: &[u8; 32], d: &[u8]) -> Option<Packet> {
    let a = attempt_id(d)?;
    if d[4] != VERSION {
        return None;
    }
    let kind = match d[5] {
        1 => Kind::Probe,
        2 => Kind::Response,
        _ => return None,
    };
    if !crypto::ct_eq(&mac(hk, &d[..22]), &d[22..]) {
        return None;
    }
    let nonce = u64::from_be_bytes(d[14..22].try_into().ok()?);
    Some(Packet { kind, a, nonce })
}

//! 信封（`n/*`、`d/*`、`w/*` 会话里 Hub 消息的 body；`docs/specs/e2e.md` §3.2）：
//!
//! ```text
//! "PAE2" ‖ u16 suite=1 ‖ str16 conv ‖ u8 class ‖ u64 ctr ‖ u64 prev_ctr ‖ i64 ts_ms
//! ‖ u32 roster_n ‖ [32] roster_h ‖ [32] signer fpr ‖ [32] commit
//! ‖ u8 nrecip ‖ nrecip × ([8] kid ‖ [32] enc ‖ [48] wrapped)
//! ‖ [12] nonce ‖ u32 len ‖ ct ‖ [64] sig
//! ```
//!
//! 每条消息随机 32 字节 K；`HKDF-SHA256(K, salt=空, info="pa/e2e/v2 keys")` 的前 32 字节是内容密钥、后 32 字节是 commit；
//! 每个收件人 `enc ‖ wrapped = HPKE.Seal(收信公钥, info="pa/e2e/v2 wrap", K)`；
//! `ct = AES-256-GCM(内容密钥, nonce, 填充后的明文, aad = 魔数到 nonce)`；`sig = Ed25519("pa/env/v2" ‖ 0x00 ‖ 魔数到 ct)`。

use std::collections::HashSet;
use std::fmt;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, OpModeR, OpModeS, Serializable};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::keys::{Fpr, Identity, Kid, Member, check_kex_pub, verify_sig};
use crate::roster::Head;
use crate::wire::{Malformed, Reader, Writer, random_bytes};

type Kem = X25519HkdfSha256;

const MAGIC: &[u8; 4] = b"PAE2";
/// HPKE(DHKEM-X25519-HKDF-SHA256, HKDF-SHA256, AES-256-GCM) 包消息密钥 + AES-256-GCM。
pub const SUITE_X25519: u16 = 1;
pub(crate) const LABEL_ENV: &str = "pa/env/v2";
const INFO_WRAP: &[u8] = b"pa/e2e/v2 wrap";
const INFO_KEYS: &[u8] = b"pa/e2e/v2 keys";
const ENC_LEN: usize = 32;
const WRAP_LEN: usize = 32 + 16;
const RECIP_LEN: usize = 8 + ENC_LEN + WRAP_LEN;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const MAX_RECIPS: usize = 255;
/// 信封上限，和 Hub 的消息体上限一致。
pub const MAX_ENVELOPE: usize = 64 << 10;

/// 消息类别，受签名保护。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Class {
    /// 输出、状态、对话记录。
    Data = 1,
    /// 会驱动 agent 的输入（消息、按键、审批）：只收 device 发的，还要查新鲜度和断链。
    Action = 2,
}

impl Class {
    pub fn from_u8(v: u8) -> Option<Class> {
        match v {
            1 => Some(Class::Data),
            2 => Some(Class::Action),
            _ => None,
        }
    }
}

impl fmt::Display for Class {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Class::Data => "data",
            Class::Action => "action",
        })
    }
}

/// 信封里受签名保护的路由与防重放字段。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Header {
    pub conv: String,
    pub class: Class,
    /// 发送方严格递增。
    pub ctr: u64,
    /// 发送方在这个会话里上一条的 ctr（第一条为 0）。
    pub prev_ctr: u64,
    /// 发送方的时刻（毫秒）。
    pub ts_ms: i64,
    /// 发送方封装时的名册头。
    pub head: Head,
}

/// 封装失败。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealError {
    ConvLength,
    Recipients(usize),
    TooLarge(usize),
    Hpke,
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SealError::ConvLength => f.write_str("conv 长度不对"),
            SealError::Recipients(n) => write!(f, "收件人数 {n} 不对（应为 1 到 {MAX_RECIPS}）"),
            SealError::TooLarge(n) => write!(f, "信封 {n} 字节，超过上限 {MAX_ENVELOPE}"),
            SealError::Hpke => f.write_str("HPKE 封装失败"),
        }
    }
}

impl std::error::Error for SealError {}

/// 解析、验签、解密失败。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvError {
    /// 结构不对、套件不认识、内容解不开或填充不对。
    Format,
    /// 签名不对，或给的签名者不是信封里写的那个。
    BadSig,
    /// 收件人里没有我。
    NotForMe,
    /// 密钥承诺对不上（发送方作恶或有 bug）。
    Commit,
}

impl fmt::Display for EnvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            EnvError::Format => "信封格式不对",
            EnvError::BadSig => "信封签名不对",
            EnvError::NotForMe => "这条不是发给我的",
            EnvError::Commit => "密钥承诺对不上（发送方作恶或有 bug）",
        })
    }
}

impl std::error::Error for EnvError {}

/// 封装的结果：信封，以及收信公钥不合法、被跳过的收件人（调用方告警）。
#[derive(Debug)]
pub struct Sealed {
    pub bytes: Vec<u8>,
    pub skipped: Vec<Member>,
}

/// `HKDF-SHA256(K, salt=空, info="pa/e2e/v2 keys")` 导出 64 字节：前 32 是内容密钥，后 32 是密钥承诺。
fn derive_keys(k: &[u8; 32]) -> (Zeroizing<[u8; 32]>, [u8; 32]) {
    let mut okm = Zeroizing::new([0u8; 64]);
    Hkdf::<Sha256>::new(None, k).expand(INFO_KEYS, &mut okm[..]).expect("64 字节在 HKDF-SHA256 的上限之内");
    let ck = Zeroizing::new(okm[..32].try_into().expect("32"));
    (ck, okm[32..].try_into().expect("32"))
}

/// 明文分档：`u32 原长 ‖ 原文 ‖ 0…` 补到 64、256、1024、4096、16384 字节，再往上按 16384 的倍数（防止从长度认出按键）。
fn pad_len(n: usize) -> usize {
    [64, 256, 1024, 4096, 16384].into_iter().find(|&b| n <= b).unwrap_or_else(|| n.div_ceil(16384) * 16384)
}

fn pad(pt: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(vec![0u8; pad_len(4 + pt.len())]);
    out[..4].copy_from_slice(&(pt.len() as u32).to_be_bytes());
    out[4..4 + pt.len()].copy_from_slice(pt);
    out
}

fn unpad(b: &[u8]) -> Result<Vec<u8>, EnvError> {
    if b.len() < 4 {
        return Err(EnvError::Format);
    }
    let n = u32::from_be_bytes(b[..4].try_into().expect("4")) as usize;
    if n > b.len() - 4 || pad_len(4 + n) != b.len() || b[4 + n..].iter().any(|&c| c != 0) {
        return Err(EnvError::Format);
    }
    Ok(b[4..4 + n].to_vec())
}

fn envelope_size(conv_len: usize, nrecip: usize, padded: usize) -> usize {
    4 + 2 + 2 + conv_len + 1 + 8 + 8 + 8 + 4 + 32 + 32 + 32 + 1 + nrecip * RECIP_LEN + NONCE_LEN + 4 + padded + TAG_LEN + 64
}

/// 把明文封成发给 `to` 里所有成员的信封（`to` 里应该包括自己），由 `id` 签名。
/// 收信公钥不合法的收件人跳过（在 [`Sealed::skipped`] 里，调用方告警）；一个都封不成就报错。
pub fn seal(id: &Identity, h: &Header, to: &[Member], plaintext: &[u8]) -> Result<Sealed, SealError> {
    if h.conv.is_empty() || h.conv.len() > u16::MAX as usize {
        return Err(SealError::ConvLength);
    }
    let mut seen = HashSet::new();
    let mut rs = Vec::new();
    let mut skipped = Vec::new();
    for m in to {
        if !seen.insert(m.fpr()) {
            continue;
        }
        if check_kex_pub(&m.kex_pub).is_err() {
            skipped.push(m.clone());
            continue;
        }
        rs.push(m);
    }
    if rs.is_empty() || rs.len() > MAX_RECIPS {
        return Err(SealError::Recipients(rs.len()));
    }
    let padded = pad(plaintext);
    let size = envelope_size(h.conv.len(), rs.len(), padded.len());
    if size > MAX_ENVELOPE {
        return Err(SealError::TooLarge(size));
    }
    let mut k = Zeroizing::new([0u8; 32]);
    random_bytes(&mut k[..]);
    let (ck, commit) = derive_keys(&k);

    let mut w = Writer::with_capacity(size);
    w.raw(MAGIC);
    w.u16(SUITE_X25519);
    w.str16(h.conv.as_bytes()).map_err(|_| SealError::TooLarge(size))?;
    w.u8(h.class as u8);
    w.u64(h.ctr);
    w.u64(h.prev_ctr);
    w.i64(h.ts_ms);
    w.u32(h.head.n);
    w.raw(&h.head.h);
    w.raw(&id.fpr().0);
    w.raw(&commit);
    w.u8(rs.len() as u8);
    for m in rs {
        let pk = <Kem as hpke::Kem>::PublicKey::from_bytes(&m.kex_pub).map_err(|_| SealError::Hpke)?;
        let (enc, wrapped) = hpke::single_shot_seal::<AesGcm256, HkdfSha256, Kem>(&OpModeS::Base, &pk, INFO_WRAP, &k[..], &[])
            .map_err(|_| SealError::Hpke)?;
        let enc = enc.to_bytes();
        if enc.len() != ENC_LEN || wrapped.len() != WRAP_LEN {
            return Err(SealError::Hpke);
        }
        w.raw(&m.fpr().kid().0);
        w.raw(&enc);
        w.raw(&wrapped);
    }
    let mut nonce = [0u8; NONCE_LEN];
    random_bytes(&mut nonce);
    w.raw(&nonce);
    let gcm = Aes256Gcm::new_from_slice(&ck[..]).expect("32 字节密钥");
    let ct = gcm.encrypt(&Nonce::from(nonce), Payload { msg: &padded, aad: w.as_slice() }).map_err(|_| SealError::Hpke)?;
    w.u32(ct.len() as u32);
    w.raw(&ct);
    let sig = id.sign(LABEL_ENV, &[w.as_slice()]);
    w.raw(&sig);
    debug_assert_eq!(w.len(), size);
    Ok(Sealed { bytes: w.into_vec(), skipped })
}

#[derive(Clone, Debug)]
struct Recip {
    kid: Kid,
    /// `enc ‖ wrapped` 在 raw 里的起点。
    off: usize,
}

/// 解析出来、还没验签的信封。先 [`Envelope::verify`]，验过签的 [`Verified`] 才能解密。
#[derive(Clone, Debug)]
pub struct Envelope {
    header: Header,
    signer: Fpr,
    commit: [u8; 32],
    recips: Vec<Recip>,
    nonce: [u8; NONCE_LEN],
    /// aad 的终点（= nonce 之后），ct 的起点和终点（= 被签部分的终点）。
    aad_end: usize,
    ct: (usize, usize),
    sig: [u8; 64],
    raw: Vec<u8>,
}

impl Envelope {
    /// 只做严格的结构解析（长度不多不少、套件和类别认识、至少一个收件人），不验签、不解密。
    pub fn parse(b: &[u8]) -> Result<Envelope, EnvError> {
        if b.len() > MAX_ENVELOPE {
            return Err(EnvError::Format);
        }
        Self::parse_inner(b).map_err(|_| EnvError::Format)
    }

    fn parse_inner(b: &[u8]) -> Result<Envelope, Malformed> {
        let mut r = Reader::new(b);
        if r.take(4)? != MAGIC || r.u16()? != SUITE_X25519 {
            return Err(Malformed);
        }
        // conv 要和 Hub 帧的会话名（JSON 字符串）逐字节相等，不是 UTF-8 的不可能相等：直接当格式错
        let conv = std::str::from_utf8(r.str16()?).map_err(|_| Malformed)?.to_owned();
        let class = Class::from_u8(r.u8()?).ok_or(Malformed)?;
        let ctr = r.u64()?;
        let prev_ctr = r.u64()?;
        let ts_ms = r.i64()?;
        let head = Head { n: r.u32()?, h: r.arr()? };
        let signer = Fpr(r.arr()?);
        let commit = r.arr()?;
        let nrecip = r.u8()? as usize;
        let mut recips = Vec::with_capacity(nrecip);
        for _ in 0..nrecip {
            let kid = Kid(r.arr()?);
            let off = r.pos();
            r.take(ENC_LEN + WRAP_LEN)?;
            recips.push(Recip { kid, off });
        }
        let nonce = r.arr()?;
        let aad_end = r.pos();
        let ct_len = r.u32()? as usize;
        let ct_start = r.pos();
        r.take(ct_len)?;
        let ct_end = r.pos();
        let sig = r.arr()?;
        r.finish()?;
        if conv.is_empty() || nrecip == 0 || ct_len < TAG_LEN {
            return Err(Malformed);
        }
        Ok(Envelope {
            header: Header { conv, class, ctr, prev_ctr, ts_ms, head },
            signer,
            commit,
            recips,
            nonce,
            aad_end,
            ct: (ct_start, ct_end),
            sig,
            raw: b.to_vec(),
        })
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    /// 信封里写的签名者指纹（还没验证）。
    pub fn signer(&self) -> Fpr {
        self.signer
    }

    /// 用签名者的公钥验签；`signer` 的指纹必须就是信封里写的签名者。
    /// 签名者在不在册、cid 对不对、权限、防重放，由调用方按名册判断。
    pub fn verify(self, signer: &Member) -> Result<Verified, EnvError> {
        if signer.fpr() != self.signer || !verify_sig(&signer.sig_pub, LABEL_ENV, &[&self.raw[..self.ct.1]], &self.sig) {
            return Err(EnvError::BadSig);
        }
        Ok(Verified(self))
    }
}

/// 验过签的信封。
#[derive(Clone, Debug)]
pub struct Verified(Envelope);

impl Verified {
    pub fn header(&self) -> &Header {
        &self.0.header
    }

    pub fn signer(&self) -> Fpr {
        self.0.signer
    }

    /// 解出明文。kid 撞了就逐个试；第一个 HPKE 解得开的那一份就是我的（别人的那份用我的私钥解不开）。
    pub fn open(&self, me: &Identity) -> Result<Vec<u8>, EnvError> {
        let e = &self.0;
        let my_kid = me.fpr().kid();
        let sk = <Kem as hpke::Kem>::PrivateKey::from_bytes(me.kex_secret().as_bytes()).map_err(|_| EnvError::Format)?;
        let mut found = false;
        for rc in e.recips.iter().filter(|rc| rc.kid == my_kid) {
            found = true;
            let w = &e.raw[rc.off..rc.off + ENC_LEN + WRAP_LEN];
            let Ok(enc) = <Kem as hpke::Kem>::EncappedKey::from_bytes(&w[..ENC_LEN]) else { continue };
            let Ok(k) = hpke::single_shot_open::<AesGcm256, HkdfSha256, Kem>(&OpModeR::Base, &sk, &enc, INFO_WRAP, &w[ENC_LEN..], &[])
            else {
                continue;
            };
            let k = Zeroizing::new(k);
            let Ok(k): Result<&[u8; 32], _> = k.as_slice().try_into() else { continue };
            let (ck, commit) = derive_keys(k);
            if commit.ct_ne(&e.commit).into() {
                return Err(EnvError::Commit);
            }
            let gcm = Aes256Gcm::new_from_slice(&ck[..]).expect("32 字节密钥");
            let padded = gcm
                .decrypt(&Nonce::from(e.nonce), Payload { msg: &e.raw[e.ct.0..e.ct.1], aad: &e.raw[..e.aad_end] })
                .map_err(|_| EnvError::Format)?; // 签名对、承诺对、内容解不开：发送方的 bug
            let padded = Zeroizing::new(padded);
            return unpad(&padded);
        }
        Err(if found { EnvError::Format } else { EnvError::NotForMe })
    }
}

#[cfg(test)]
pub(crate) mod tests;

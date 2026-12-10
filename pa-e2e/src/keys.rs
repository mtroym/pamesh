//! 成员、指纹、公钥校验、本成员的私钥和离线恢复密钥（`docs/specs/e2e.md` §1.1）。

use std::fmt;

use curve25519_dalek::edwards::CompressedEdwardsY;
use data_encoding::BASE32_NOPAD;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as XPublic, StaticSecret};
use zeroize::Zeroizing;

use crate::wire::{Malformed, Reader, Writer, hash_labeled, labeled, random_bytes, sha256};

pub(crate) use pa_proto::id::short_hex;
pub use pa_proto::id::{Fpr, Kid, Kind, NetGenesis, RosterHead, RosterState};

const _: () = {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    let _ = assert_zeroize_on_drop::<StaticSecret>;
};

/// cid 规则和 Hub 一致：`[A-Za-z0-9._:@-]{1,64}`（PAR1 兼容）。
pub fn valid_cid(cid: &str) -> bool {
    pa_proto::id::is_hub_cid(cid)
}

/// PAR2 收窄后的 cid 规则：`[A-Za-z0-9._-]{1,48}`（不含 `@`、`:`，避免与 `@g<gen>` 代数后缀冲突）。
pub fn valid_par2_cid(cid: &str) -> bool {
    pa_proto::id::is_par2_cid(cid)
}

/// PAR2 人标识（`pid`）规则：`[a-z0-9._-]{1,24}`（不含 `/`、`@`、大写字母）。
pub fn valid_pid(pid: &str) -> bool {
    pa_proto::id::is_valid_pid(pid)
}

/// 经过校验的人标识（PAR2 人层归属）。
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct PersonId(String);

impl PersonId {
    pub fn new(pid: impl Into<String>) -> Result<Self, KeyError> {
        let s = pid.into();
        if !valid_pid(&s) {
            return Err(KeyError::BadPid);
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for PersonId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PersonId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// 名册里的一个成员（只有公钥）。成员记录：`str8 cid ‖ u8 kind ‖ [32] 签名公钥 ‖ [32] 收信公钥`。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Member {
    pub cid: String,
    pub kind: Kind,
    pub sig_pub: [u8; 32],
    pub kex_pub: [u8; 32],
}

impl Member {
    pub fn fpr(&self) -> Fpr {
        Fpr(hash_labeled("pa/fpr/v1", &[&self.sig_pub, &self.kex_pub]))
    }

    pub(crate) fn encode(&self, w: &mut Writer) -> Result<(), Malformed> {
        w.str8(self.cid.as_bytes())?;
        w.u8(self.kind as u8);
        w.raw(&self.sig_pub);
        w.raw(&self.kex_pub);
        Ok(())
    }

    /// 严格解析：cid 不合规则、种类不认识都当格式错（种类和 cid 是结构的一部分）；公钥另由 `validate` 查。
    pub(crate) fn decode(r: &mut Reader<'_>) -> Result<Member, Malformed> {
        let cid = std::str::from_utf8(r.str8()?).map_err(|_| Malformed)?;
        if !valid_cid(cid) {
            return Err(Malformed);
        }
        let kind = Kind::from_u8(r.u8()?).ok_or(Malformed)?;
        Ok(Member { cid: cid.to_owned(), kind, sig_pub: r.arr()?, kex_pub: r.arr()? })
    }

    /// 检查 cid 和两把公钥（加入名册、接受配对码时都做）。
    pub fn validate(&self) -> Result<(), KeyError> {
        if !valid_cid(&self.cid) {
            return Err(KeyError::BadCid);
        }
        check_sig_pub(&self.sig_pub)?;
        check_kex_pub(&self.kex_pub)
    }
}

/// 公钥、cid、种类不合法。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    BadCid,
    BadPid,
    BadKind,
    /// Ed25519 公钥不在曲线上。
    SigNotOnCurve,
    /// Ed25519 公钥不是规范编码（y ≥ p，或 x = 0 却带符号位）。
    SigNonCanonical,
    /// Ed25519 公钥是小阶点：对任何消息都有人人能算出的「合法签名」。
    SigSmallOrder,
    /// X25519 公钥不是规范编码（最高位为 1，或 u ≥ 2^255-19）。
    KexNonCanonical,
    /// X25519 公钥是小阶点：和谁做 DH 都得全 0。
    KexSmallOrder,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            KeyError::BadCid => "cid 不合法",
            KeyError::BadPid => "pid 不合法",
            KeyError::BadKind => "成员种类不合法",
            KeyError::SigNotOnCurve => "签名公钥不在曲线上",
            KeyError::SigNonCanonical => "签名公钥不是规范编码",
            KeyError::SigSmallOrder => "签名公钥是小阶点",
            KeyError::KexNonCanonical => "收信公钥不是规范编码",
            KeyError::KexSmallOrder => "收信公钥是小阶点",
        })
    }
}

impl std::error::Error for KeyError {}

/// Ed25519 公钥必须在曲线上、规范编码、不是小阶点。
///
/// 解码接受非规范的 y（和多数实现一样按 mod p 归约），所以要拿重新编码的结果和原字节比；
/// 小阶点用「乘以余因子 8 之后是单位元」判断，覆盖 libsodium 黑名单里的全部 8 个点和它们的非规范编码。
pub fn check_sig_pub(b: &[u8; 32]) -> Result<(), KeyError> {
    let p = CompressedEdwardsY(*b).decompress().ok_or(KeyError::SigNotOnCurve)?;
    if p.compress().to_bytes() != *b {
        return Err(KeyError::SigNonCanonical);
    }
    if p.is_small_order() {
        return Err(KeyError::SigSmallOrder);
    }
    Ok(())
}

/// 试做 DH 用的固定私钥。X25519 的私钥都会被钳成 8 的倍数，所以小阶公钥和任何私钥做 DH 都得全 0、
/// 大阶公钥（在曲线上或在扭曲线上）和任何私钥都得不到全 0：用固定私钥和用随机私钥结论一样，
/// 而且所有成员对同一把公钥的判断一定相同（名册规则要求各成员结果一致）。
const KEX_PROBE: [u8; 32] = [0x5a; 32];

/// X25519 公钥必须规范编码（最高位为 0、u < 2^255-19），而且试做一次 DH 结果不是全 0。
pub fn check_kex_pub(b: &[u8; 32]) -> Result<(), KeyError> {
    // p = 2^255-19 的小端编码是 ed ff … ff 7f；u ≥ p 只能是最高字节 7f、中间全 ff、最低字节 ≥ ed
    if b[31] & 0x80 != 0 || (b[31] == 0x7f && b[0] >= 0xed && b[1..31].iter().all(|&c| c == 0xff)) {
        return Err(KeyError::KexNonCanonical);
    }
    if x25519_dalek::x25519(KEX_PROBE, *b) == [0u8; 32] {
        return Err(KeyError::KexSmallOrder);
    }
    Ok(())
}

/// 验签：RFC 8032 不带余因子，S 必须 < L，重算出的 R 按字节和签名里的 R 比较，
/// 不查 R 的阶。和 Go 的 `crypto/ed25519.Verify` 逐字节等价。
///
/// 不能用 `verify_strict`：它还拒绝 R 是小阶点的签名。诚实的签名者签不出这种签名，但失守的 device 手里有私钥，
/// 能故意签一条「不带余因子的验签认、strict 验签不认」的名册条目，口径不一的成员就从这一条起分叉。
/// 名册规则要求所有成员对同一条条目的判断一致，所以口径统一按 RFC 8032 不带余因子，不能各自更严。
///
/// 公钥先过一遍 [`check_sig_pub`]：系统里的签名公钥进名册、接受配对码时都查过，这里再查一遍兜底，
/// 挡住「单位元当公钥 + 万能签名」（非 strict 的验签只比 R 的字节，公钥是小阶点时对任何消息都成立）。
pub(crate) fn verify_sig(pub_key: &[u8; 32], label: &str, msg: &[&[u8]], sig: &[u8; 64]) -> bool {
    if check_sig_pub(pub_key).is_err() {
        return false;
    }
    let Ok(vk) = VerifyingKey::from_bytes(pub_key) else { return false };
    vk.verify(&labeled(label, msg), &Signature::from_bytes(sig)).is_ok()
}

/// Hub 成员认证 v1 的签名标签（`docs/specs/e2e.md` §1.2、`docs/specs/hub-protocol.md` §2 第 7 步）。和名册、信封、配对的标签都不同，签出来的东西不能互相冒充。
pub const LABEL_HUB_AUTH: &str = pa_proto::auth::AUTH_LABEL_V1;
/// Hub 成员认证 v2 的签名标签（PAR2 多网 + 独立只读名册连接，`pa/hub-auth/v2`）。
pub const LABEL_HUB_AUTH_V2: &str = pa_proto::auth::AUTH_LABEL_V2;
/// 8 位配对初始化私钥持有证明（PoP）签名标签（`pa/pair-init/v1`）。
pub const LABEL_PAIR_INIT: &str = "pa/pair-init/v1";

/// 验 Hub 成员认证 v1 的签名（Hub 用）：口径和名册的验签一样（`verify_sig`，公钥先过 `check_sig_pub`）。
pub fn verify_hub_auth(sig_pub: &[u8; 32], transcript: &[u8], sig: &[u8; 64]) -> bool {
    verify_sig(sig_pub, LABEL_HUB_AUTH, &[transcript], sig)
}

/// 验 Hub 成员认证 v2 的签名（`pa/hub-auth/v2`，transcript 含 `PurposeV2` 与 `genesis[32]`）。
pub fn verify_hub_auth_v2(sig_pub: &[u8; 32], transcript: &[u8], sig: &[u8; 64]) -> bool {
    verify_sig(sig_pub, LABEL_HUB_AUTH_V2, &[transcript], sig)
}

/// 验 8 位配对初始化私钥持有证明（PoP）签名（`pa/pair-init/v1 ‖ 0x00 ‖ cid ‖ kex_pub ‖ ts_ms(be64) ‖ nonce[16]`）。
pub fn verify_pair_pop_sig(sig_pub: &[u8; 32], cid: &str, kex_pub: &[u8; 32], ts_ms: u64, nonce: &[u8; 16], sig: &[u8; 64]) -> bool {
    let ts_bytes = ts_ms.to_be_bytes();
    verify_sig(sig_pub, LABEL_PAIR_INIT, &[cid.as_bytes(), kex_pub, &ts_bytes, nonce], sig)
}

/// 本成员的私钥。种类由名册决定（配对时由已在册的 device 确认），不存在这里。
/// 私钥在 drop 时清零（`SigningKey`、`StaticSecret` 都实现了 `ZeroizeOnDrop`）。
pub struct Identity {
    cid: String,
    sig: SigningKey,
    kex: StaticSecret,
}

impl Identity {
    /// 生成新身份（随机密钥几乎不可能过不了公钥校验，过不了就重来）。
    pub fn generate(cid: &str) -> Result<Identity, KeyError> {
        if !valid_cid(cid) {
            return Err(KeyError::BadCid);
        }
        loop {
            let mut seed = Zeroizing::new([0u8; 32]);
            let mut kex = Zeroizing::new([0u8; 32]);
            random_bytes(&mut seed[..]);
            random_bytes(&mut kex[..]);
            if let Ok(id) = Identity::from_secret(cid, &seed, &kex) {
                return Ok(id);
            }
        }
    }

    /// 从保存的私钥恢复（签名私钥种子 32 字节、X25519 私钥 32 字节）。
    /// `x25519_dalek::StaticSecret` 只有按值接收 `[u8; 32]` 的构造器（无 `&[u8; 32]` 入口），内部 drop 时清零。
    pub fn from_secret(cid: &str, sig_seed: &[u8; 32], kex_secret: &[u8; 32]) -> Result<Identity, KeyError> {
        let id = Identity { cid: cid.to_owned(), sig: SigningKey::from_bytes(sig_seed), kex: StaticSecret::from(*kex_secret) };
        id.member(Kind::Node).validate()?;
        Ok(id)
    }

    pub fn cid(&self) -> &str {
        &self.cid
    }

    /// 签名私钥种子和 X25519 私钥（落盘用；返回的副本 drop 时清零）。
    pub fn secret_bytes(&self) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
        (Zeroizing::new(self.sig.to_bytes()), Zeroizing::new(self.kex.to_bytes()))
    }

    /// 这个身份在名册里的成员记录（种类由调用方按名册给）。
    pub fn member(&self, kind: Kind) -> Member {
        Member { cid: self.cid.clone(), kind, sig_pub: self.sig.verifying_key().to_bytes(), kex_pub: XPublic::from(&self.kex).to_bytes() }
    }

    pub fn fpr(&self) -> Fpr {
        self.member(Kind::Node).fpr()
    }

    pub(crate) fn sign(&self, label: &str, msg: &[&[u8]]) -> [u8; 64] {
        self.sig.sign(&labeled(label, msg)).to_bytes()
    }

    /// 连 Hub 时的成员认证（`docs/specs/hub-protocol.md` §2 第 7 步）：签 `pa/hub-auth/v1 ‖ 0x00 ‖ transcript`。
    /// transcript 由调用方按协议拼好（`pa_proto::auth::transcript`），这里只管标签和私钥，不看内容。
    pub fn sign_hub_auth(&self, transcript: &[u8]) -> [u8; 64] {
        self.sign(LABEL_HUB_AUTH, &[transcript])
    }

    /// 连 Hub 时的 PAR2 成员认证（`pa/hub-auth/v2 ‖ 0x00 ‖ transcript_v2`）。
    pub fn sign_hub_auth_v2(&self, transcript: &[u8]) -> [u8; 64] {
        self.sign(LABEL_HUB_AUTH_V2, &[transcript])
    }

    /// 签发 8 位配对初始化私钥持有证明（PoP）：签 `pa/pair-init/v1 ‖ 0x00 ‖ cid ‖ kex_pub ‖ ts_ms(be64) ‖ nonce[16]`。
    pub fn sign_pair_pop(&self, kex_pub: &[u8; 32], ts_ms: u64, nonce: &[u8; 16]) -> [u8; 64] {
        let ts_bytes = ts_ms.to_be_bytes();
        self.sign(LABEL_PAIR_INIT, &[self.cid.as_bytes(), kex_pub, &ts_bytes, nonce])
    }

    pub(crate) fn kex_secret(&self) -> &StaticSecret {
        &self.kex
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Identity({} {})", self.cid, self.fpr().short())
    }
}

/// 离线恢复密钥（`docs/specs/e2e.md` §1.1）：只有它能吊销 device、连带吊销那台 device 加进来的成员、换恢复密钥。
/// `init` 时生成、只显示一次，由用户自己保存；平时不在任何机器上。私钥在 drop 时清零。
pub struct RecoveryKey {
    sk: SigningKey,
}

/// 恢复密钥文本前缀（人类可读的 `PAK1-` + 无填充 Base32，只经终端/标准输入读写，从不上网）。
/// 注意与 `sys/pair/<cid>` 上 168 字节二进制配对确认帧的魔数 [`crate::pair::ACK_MAGIC`]（`b"PAK1"`）历史重名：
/// 两者的通道、编码（带连字符的 ASCII Base32 文本 vs 定长二进制帧）和解析入口完全隔离；为兼容已保存的恢复密钥与线上节点不改前缀。
const RECOVERY_PREFIX: &str = "PAK1-";

impl RecoveryKey {
    pub fn generate() -> RecoveryKey {
        loop {
            let mut seed = Zeroizing::new([0u8; 32]);
            random_bytes(&mut seed[..]);
            let k = RecoveryKey { sk: SigningKey::from_bytes(&seed) };
            if check_sig_pub(&k.public()).is_ok() {
                return k;
            }
        }
    }

    pub fn public(&self) -> [u8; 32] {
        self.sk.verifying_key().to_bytes()
    }

    /// 恢复公钥的指纹，用在 PAR1 名册条目的 `by` 里。
    pub fn rfpr(&self) -> [u8; 32] {
        rfpr(&self.public())
    }

    /// PAR2 组/人/新钥匙指纹：`SHA-256("pa/kfpr/v2" ‖ 0x00 ‖ 公钥)`。
    pub fn kfpr(&self) -> [u8; 32] {
        kfpr(&self.public())
    }

    pub(crate) fn sign(&self, label: &str, msg: &[&[u8]]) -> [u8; 64] {
        self.sk.sign(&labeled(label, msg)).to_bytes()
    }

    /// 给人保存的文本：`PAK1-` + base32（RFC 4648，无填充）编码的 `种子 ‖ SHA-256(种子) 前 4 字节`。
    /// 返回值 drop 时清零；全程写入定长或预分配的 `Zeroizing` 缓冲，不经过未包清零的临时 `String`。
    /// 调用方只能显示给用户，不能写进文件或日志。
    pub fn to_text(&self) -> Zeroizing<String> {
        let mut b = Zeroizing::new([0u8; 36]);
        b[..32].copy_from_slice(self.sk.as_bytes());
        let sum = Zeroizing::new(sha256(self.sk.as_bytes()));
        b[32..].copy_from_slice(&sum[..4]);
        let pfx = RECOVERY_PREFIX.len();
        let enc_len = BASE32_NOPAD.encode_len(b.len());
        let mut out = Zeroizing::new(vec![0u8; pfx + enc_len]);
        out[..pfx].copy_from_slice(RECOVERY_PREFIX.as_bytes());
        BASE32_NOPAD.encode_mut(&b[..], &mut out[pfx..]);
        Zeroizing::new(String::from_utf8(std::mem::take(&mut *out)).expect("base32 只产出 ASCII"))
    }

    /// 解析 `to_text` 的输出；忽略空白和大小写。校验和对不上（抄错了）报错。
    pub fn parse_text(s: &str) -> Result<RecoveryKey, RecoveryTextError> {
        // to_ascii_uppercase 不改变任何字符的 UTF-8 字节长度，预留 s.len() 绝不会扩容留下旧堆副本
        let mut norm = Zeroizing::new(String::with_capacity(s.len()));
        for c in s.chars().filter(|c| !c.is_whitespace()) {
            norm.push(c.to_ascii_uppercase());
        }
        let body = norm.strip_prefix(RECOVERY_PREFIX).ok_or(RecoveryTextError::Prefix)?;
        let cap = BASE32_NOPAD.decode_len(body.len()).map_err(|_| RecoveryTextError::Format)?;
        let mut b = Zeroizing::new(vec![0u8; cap]);
        let n = BASE32_NOPAD.decode_mut(body.as_bytes(), &mut b).map_err(|_| RecoveryTextError::Format)?;
        if n != 36 {
            return Err(RecoveryTextError::Format);
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&b[..32]);
        let sum = Zeroizing::new(sha256(&seed[..]));
        if sum[..4].ct_ne(&b[32..36]).into() {
            return Err(RecoveryTextError::Checksum);
        }
        Ok(RecoveryKey { sk: SigningKey::from_bytes(&seed) })
    }
}

impl fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RecoveryKey({})", short_hex(&self.rfpr()))
    }
}

/// 恢复密钥文本不对。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryTextError {
    Prefix,
    Format,
    Checksum,
}

impl fmt::Display for RecoveryTextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            RecoveryTextError::Prefix => "不是恢复密钥（应以 PAK1- 开头）",
            RecoveryTextError::Format => "恢复密钥格式不对",
            RecoveryTextError::Checksum => "恢复密钥校验和不对（抄错了？）",
        })
    }
}

impl std::error::Error for RecoveryTextError {}

/// 恢复密钥的「指纹」：`SHA-256("pa/rfpr/v1" ‖ 0x00 ‖ 恢复公钥)`（和成员指纹不同标签，不会撞）。
pub fn rfpr(pub_key: &[u8; 32]) -> [u8; 32] {
    hash_labeled("pa/rfpr/v1", &[pub_key])
}

/// PAR2 组密钥、人密钥与换钥新钥匙的指纹：`SHA-256("pa/kfpr/v2" ‖ 0x00 ‖ 公钥)`（`docs/specs/e2e.md` §1.2）。
pub fn kfpr(pub_key: &[u8; 32]) -> [u8; 32] {
    hash_labeled("pa/kfpr/v2", &[pub_key])
}

#[cfg(test)]
mod tests;

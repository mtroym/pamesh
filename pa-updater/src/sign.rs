//! 发布清单 Ed25519 域分离签名与验签模块。
//!
//! 安全不变量：
//! - 签名原像固定为 `MANIFEST_SIGN_DOMAIN || manifest_bytes`，与其他协议域彻底隔离；
//! - 验签采用 `ed25519_dalek::VerifyingKey::verify_strict`，且公钥在构造 [`TrustedReleaseKeys`] 时
//!   即完成非全零、曲线解压、规范编码与非小阶点校验；
//! - 私钥种子以 [`Zeroizing`] 托管并在 drop 时清零，[`ReleaseKeypair`] 的 `Debug` 实现与全部错误文本绝不泄漏种子。

use std::fmt;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::UpdateError;
use crate::cli_support::MAX_PUBKEY_FILE_BYTES;

/// 发布清单 Ed25519 签名域分离前缀（`MANIFEST_SIGN_DOMAIN || manifest_bytes`）。
pub const MANIFEST_SIGN_DOMAIN: &[u8] = b"pa-release-manifest-v1\n";

/// 发布签名密钥对（仅用于离线签名工具与集成测试；私钥种子由 `Zeroizing` 托管）。
pub struct ReleaseKeypair {
    seed: Zeroizing<[u8; 32]>,
    public_key: [u8; 32],
}

impl ReleaseKeypair {
    /// 从 32 字节私钥种子派生密钥对，并验证派生公钥满足曲线规范与非小阶点约束。
    pub fn from_seed(seed: [u8; 32]) -> Result<Self, UpdateError> {
        let seed = Zeroizing::new(seed);
        let sk = SigningKey::from_bytes(&seed);
        let public_key = sk.verifying_key().to_bytes();
        validate_ed25519_pubkey(&public_key)?;
        Ok(Self { seed, public_key })
    }

    /// 返回 32 字节私钥种子引用（调用方切勿记录到日志或错误文本）。
    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    /// 返回 32 字节 Ed25519 公钥。
    pub fn public_key(&self) -> [u8; 32] {
        self.public_key
    }

    /// 返回 64 位小写十六进制公钥字符串。
    pub fn public_key_hex(&self) -> String {
        encode_pubkey_hex(&self.public_key)
    }

    /// 使用当前密钥对原始清单字节执行域分离签名。
    pub fn sign_manifest(&self, manifest_bytes: &[u8]) -> [u8; 64] {
        sign_manifest_bytes(&self.seed, manifest_bytes)
    }
}

impl fmt::Debug for ReleaseKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let pk_prefix = hex::encode(&self.public_key[..4]);
        f.debug_struct("ReleaseKeypair").field("public_key_prefix", &pk_prefix).finish_non_exhaustive()
    }
}

/// 受信任的发布公钥集合（至少 1 把合法 Ed25519 公钥，支持平滑密钥轮换）。
#[derive(Clone)]
pub struct TrustedReleaseKeys {
    keys: Vec<[u8; 32]>,
    verifiers: Vec<VerifyingKey>,
}

impl TrustedReleaseKeys {
    /// 从原始 32 字节公钥列表构造信任锚集合（拒绝空集合、全零/弱/非规范公钥，并自动去重）。
    pub fn new(raw_keys: Vec<[u8; 32]>) -> Result<Self, UpdateError> {
        if raw_keys.is_empty() {
            return Err(UpdateError::InvalidKey("至少需要配置 1 把受信任的发布公钥".into()));
        }
        let mut keys = Vec::with_capacity(raw_keys.len());
        let mut verifiers = Vec::with_capacity(raw_keys.len());
        for raw in raw_keys {
            let vk = validate_ed25519_pubkey(&raw)?;
            if keys.contains(&raw) {
                continue;
            }
            keys.push(raw);
            verifiers.push(vk);
        }
        Ok(Self { keys, verifiers })
    }

    /// 从单把 32 字节公钥构造信任锚集合。
    pub fn from_single(key: [u8; 32]) -> Result<Self, UpdateError> {
        Self::new(vec![key])
    }

    /// 从单个十六进制公钥或逗号分隔的十六进制公钥列表构造信任锚集合。
    ///
    /// 拒绝空串、空逗号项、非法 hex 及弱/全零公钥；重复公钥自动去重。
    pub fn parse_hex_list(spec: &str) -> Result<Self, UpdateError> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err(UpdateError::InvalidKey("发布公钥列表不能为空".into()));
        }
        let mut raw_keys = Vec::new();
        for item in trimmed.split(',') {
            let token = item.trim();
            if token.is_empty() {
                return Err(UpdateError::InvalidKey("发布公钥列表包含空项".into()));
            }
            raw_keys.push(decode_pubkey_hex(token)?);
        }
        Self::new(raw_keys)
    }

    /// 从受保护的常规公钥文件加载信任锚集合（`O_NOFOLLOW | O_NONBLOCK` + `fstat` 常规文件 + 8 KiB 上限；
    /// 自动忽略空行与 `#` 注释行，每行可包含逗号分隔的多把 64 位 hex 公钥）。
    pub fn from_pubkey_file(path: &Path) -> Result<Self, UpdateError> {
        let raw = pa_fs_sec::read_regular_bytes_bounded(path, MAX_PUBKEY_FILE_BYTES)?;
        let text = std::str::from_utf8(&raw).map_err(|_| UpdateError::InvalidKey(format!("公钥文件 {} 不是合法 UTF-8", path.display())))?;
        let lines: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
        if lines.is_empty() {
            return Err(UpdateError::InvalidKey(format!("公钥文件 {} 不包含有效公钥", path.display())));
        }
        Self::parse_hex_list(&lines.join(","))
    }

    /// 返回去重后的受信任公钥切片。
    pub fn keys(&self) -> &[[u8; 32]] {
        &self.keys
    }

    /// 返回受信任公钥数量（恒 `>= 1`）。
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// 信任锚集合是否为空（合法构造的实例恒为 `false`）。
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

impl fmt::Debug for TrustedReleaseKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hexes: Vec<String> = self.keys.iter().map(encode_pubkey_hex).collect();
        f.debug_struct("TrustedReleaseKeys").field("count", &self.keys.len()).field("pubkeys", &hexes).finish()
    }
}

/// 生成新的随机 Ed25519 发布签名密钥对（基于操作系统 CSPRNG）。
pub fn generate_keypair() -> Result<ReleaseKeypair, UpdateError> {
    loop {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut seed[..]).map_err(|e| UpdateError::Rng(e.to_string()))?;
        let sk = SigningKey::from_bytes(&seed);
        let public_key = sk.verifying_key().to_bytes();
        if validate_ed25519_pubkey(&public_key).is_ok() {
            return Ok(ReleaseKeypair { seed, public_key });
        }
    }
}

/// 对原始清单字节执行域分离 Ed25519 签名（`MANIFEST_SIGN_DOMAIN || manifest_bytes`）。
pub fn sign_manifest_bytes(seed: &[u8; 32], manifest_bytes: &[u8]) -> [u8; 64] {
    let sk = SigningKey::from_bytes(seed);
    let preimage = build_signed_preimage(manifest_bytes);
    sk.sign(&preimage).to_bytes()
}

/// 使用信任锚集合严格校验清单原始字节的 Ed25519 签名（`verify_strict`）。
///
/// 验签通过时返回命中的受信任公钥字节，供调用方记录审计日志。
pub fn verify_manifest_bytes(trusted: &TrustedReleaseKeys, manifest_bytes: &[u8], sig: &[u8; 64]) -> Result<[u8; 32], UpdateError> {
    let signature = Signature::from_bytes(sig);
    let preimage = build_signed_preimage(manifest_bytes);
    for (raw, vk) in trusted.keys.iter().zip(trusted.verifiers.iter()) {
        if vk.verify_strict(&preimage, &signature).is_ok() {
            return Ok(*raw);
        }
    }
    Err(UpdateError::InvalidSignature("没有任何受信任发布公钥通过严格验签".into()))
}

/// 将 32 字节公钥编码为 64 位小写十六进制字符串。
pub fn encode_pubkey_hex(pubkey: &[u8; 32]) -> String {
    hex::encode(pubkey)
}

/// 解析 64 位十六进制 Ed25519 公钥。
pub fn decode_pubkey_hex(s: &str) -> Result<[u8; 32], UpdateError> {
    let trimmed = s.trim();
    if trimmed.len() != 64 {
        return Err(UpdateError::InvalidKey("公钥十六进制长度必须为 64 字符".into()));
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(trimmed, &mut out).map_err(|_| UpdateError::InvalidKey("公钥包含非法十六进制字符".into()))?;
    Ok(out)
}

/// 解析 64 位十六进制 Ed25519 私钥种子到 `Zeroizing` 缓冲（报错绝不回显原始输入）。
pub fn decode_seed_hex(s: &str) -> Result<Zeroizing<[u8; 32]>, UpdateError> {
    let trimmed = s.trim();
    if trimmed.len() != 64 {
        return Err(UpdateError::InvalidKey("私钥种子十六进制长度必须为 64 字符".into()));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(trimmed, &mut out[..]).map_err(|_| UpdateError::InvalidKey("私钥种子包含非法十六进制字符".into()))?;
    Ok(out)
}

/// 解析发布签名私钥种子（兼容原始 32 字节二进制、64 位 hex 或标准 Base64 含/无填充；
/// 全程使用栈上 `Zeroizing` 缓冲，零堆副本，报错绝不回显原始输入）。
pub fn decode_signing_seed_bytes(raw: impl AsRef<[u8]>) -> Result<Zeroizing<[u8; 32]>, UpdateError> {
    let raw = raw.as_ref();
    if raw.len() == 32 {
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(raw);
        return Ok(seed);
    }
    let text =
        std::str::from_utf8(raw).map_err(|_| UpdateError::InvalidKey("发布签名私钥既非 32 字节原始二进制，也非合法 UTF-8 文本".into()))?;
    let trimmed = text.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return decode_seed_hex(trimmed);
    }
    let mut buf = Zeroizing::new([0u8; 48]);
    let decoded_len = if trimmed.len() == 43 && !trimmed.contains('=') {
        STANDARD_NO_PAD.decode_slice(trimmed, &mut buf[..])
    } else if trimmed.len() <= 48 {
        STANDARD.decode_slice(trimmed, &mut buf[..])
    } else {
        return Err(UpdateError::InvalidKey("发布签名私钥格式无效（须为 32 字节原始二进制、64 位 hex 或标准 Base64）".into()));
    }
    .map_err(|_| UpdateError::InvalidKey("发布签名私钥格式无效（须为 32 字节原始二进制、64 位 hex 或标准 Base64）".into()))?;
    if decoded_len != 32 {
        return Err(UpdateError::InvalidKey("发布签名私钥解码后长度必须为 32 字节".into()));
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&buf[..32]);
    Ok(seed)
}

/// 将 32 字节私钥种子直接编码为 64 字节小写十六进制栈缓冲（零堆 `String` 泄漏，drop 自动清零）。
pub fn encode_seed_hex_zeroizing(seed: &[u8; 32]) -> Zeroizing<[u8; 64]> {
    let mut out = Zeroizing::new([0u8; 64]);
    let _ = hex::encode_to_slice(seed, &mut out[..]);
    out
}

/// 将 32 字节私钥种子直接编码为带尾部换行符的 65 字节小写十六进制栈缓冲（适合 `0600` 原子落盘，零堆 `String` 泄漏）。
pub fn encode_seed_hex_line_zeroizing(seed: &[u8; 32]) -> Zeroizing<[u8; 65]> {
    let mut out = Zeroizing::new([0u8; 65]);
    let _ = hex::encode_to_slice(seed, &mut out[..64]);
    out[64] = b'\n';
    out
}

/// 将 64 字节签名编码为 128 位小写十六进制字符串。
pub fn encode_signature_hex(sig: &[u8; 64]) -> String {
    hex::encode(sig)
}

/// 解析 128 位十六进制 Ed25519 签名。
pub fn decode_signature_hex(s: &str) -> Result<[u8; 64], UpdateError> {
    let trimmed = s.trim();
    if trimmed.len() != 128 {
        return Err(UpdateError::InvalidSignature("十六进制签名长度必须为 128 字符".into()));
    }
    let mut out = [0u8; 64];
    hex::decode_to_slice(trimmed, &mut out).map_err(|_| UpdateError::InvalidSignature("签名包含非法十六进制字符".into()))?;
    Ok(out)
}

/// 将 64 字节签名编码为标准 Base64 字符串。
pub fn encode_signature_base64(sig: &[u8; 64]) -> String {
    STANDARD.encode(sig)
}

/// 解析标准 Base64（允许有填充或无填充）编码的 64 字节 Ed25519 签名。
pub fn decode_signature_base64(s: &str) -> Result<[u8; 64], UpdateError> {
    let trimmed = s.trim();
    let decoded = if trimmed.len() == 86 && !trimmed.contains('=') { STANDARD_NO_PAD.decode(trimmed) } else { STANDARD.decode(trimmed) }
        .map_err(|_| UpdateError::InvalidSignature("Base64 签名解码失败".into()))?;
    let sig: [u8; 64] = decoded.try_into().map_err(|_| UpdateError::InvalidSignature("Base64 签名解码长度不是 64 字节".into()))?;
    Ok(sig)
}

/// 解析网络获取的 `.sig` 文件字节：兼容原始 64 字节二进制、128 位十六进制文本及标准 Base64 文本。
pub fn decode_signature_bytes(raw: &[u8]) -> Result<[u8; 64], UpdateError> {
    if raw.len() == 64 {
        let mut sig = [0u8; 64];
        sig.copy_from_slice(raw);
        return Ok(sig);
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| UpdateError::InvalidSignature("签名文件既非 64 字节原始二进制，也非合法 UTF-8 文本".into()))?;
    let trimmed = text.trim();
    if trimmed.len() == 128 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return decode_signature_hex(trimmed);
    }
    decode_signature_base64(trimmed)
}

fn build_signed_preimage(manifest_bytes: &[u8]) -> Vec<u8> {
    let mut preimage = Vec::with_capacity(MANIFEST_SIGN_DOMAIN.len() + manifest_bytes.len());
    preimage.extend_from_slice(MANIFEST_SIGN_DOMAIN);
    preimage.extend_from_slice(manifest_bytes);
    preimage
}

fn validate_ed25519_pubkey(raw: &[u8; 32]) -> Result<VerifyingKey, UpdateError> {
    if *raw == [0u8; 32] {
        return Err(UpdateError::InvalidKey("拒绝全零 Ed25519 公钥".into()));
    }
    let point = CompressedEdwardsY(*raw).decompress().ok_or_else(|| UpdateError::InvalidKey("Ed25519 公钥不在曲线上".into()))?;
    if point.compress().to_bytes() != *raw {
        return Err(UpdateError::InvalidKey("Ed25519 公钥不是规范编码".into()));
    }
    if point.is_small_order() {
        return Err(UpdateError::InvalidKey("拒绝弱/小阶 Ed25519 公钥".into()));
    }
    VerifyingKey::from_bytes(raw).map_err(|_| UpdateError::InvalidKey("Ed25519 公钥校验失败".into()))
}

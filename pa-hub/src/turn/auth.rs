//! TURN 的认证（RFC 8656 + `docs/specs/hub-protocol.md` §8）：
//! - 用户名 `<到期的 unix 秒>:<成员标识>`，PAR2 格式为 `<exp>:<net_id>.<fpr>`（81 字节成员标识，`MAX_MEMBER = 96`、`MAX_USER = 117`）；
//! - 凭据最长有效期 `MAX_TTL = 600s`（10 分钟，缩短已吊销凭据与离线凭据窗口）；
//! - 密码 `base64(HMAC-SHA1(secret, 用户名))`（`ring::hmac`）；长期凭据密钥 `MD5(用户名:realm:密码)`；
//! - NONCE 带时效和来源绑定，`Nonces::check` 强制 `subtle::ConstantTimeEq`。

use std::path::Path;
use std::time::Duration;

use base64::Engine;
use md5::{Digest, Md5};
use pa_fs_sec::FsSecError;
use pa_proto::id::Fpr;
use ring::hmac;
use zeroize::Zeroizing;

/// 凭据有效期上限（10 分钟 / 600 秒）。
pub(crate) const MAX_TTL: Duration = Duration::from_secs(600);
/// NONCE 有效期（600 秒）。
pub(crate) const NONCE_LIFE: Duration = Duration::from_secs(600);
/// 成员标识最长字节数（扩至 96 以完整容纳 81 字节 `<net_id>.<fpr>`）。
pub(crate) const MAX_MEMBER: usize = 96;
/// 用户名最长字节数（到期时间最多 20 位 + 冒号 + 成员标识 = 117）。
pub(crate) const MAX_USER: usize = 20 + 1 + MAX_MEMBER;

const _: () =
    assert!(MAX_MEMBER == 96 && MAX_USER == 117 && MAX_TTL.as_secs() == 600, "TURN 凭据常数被改动（见 docs/specs/hub-protocol.md §8）");

/// 共享密钥。`Debug` 不打印内容，析构自动清零。
#[derive(Clone)]
pub(crate) struct Secret(Zeroizing<Vec<u8>>);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Secret({} 字节)", self.0.len())
    }
}

impl Secret {
    #[cfg(test)]
    pub(crate) fn new(b: &[u8]) -> Secret {
        Secret(Zeroizing::new(b.to_vec()))
    }
}

/// 读 `--turn-secret-file`（`O_NOFOLLOW | O_NONBLOCK` + 0600/0400 权限强校，去空白后 ≥ 16 字节、≤ 4096 字节）。
pub(crate) fn read_secret(path: &str) -> Result<Secret, String> {
    let raw = pa_fs_sec::read_secret_bytes_0600(Path::new(path), 4096).map_err(|e| match e {
        FsSecError::PermissionsTooWide { actual, .. } => {
            format!("--turn-secret-file {path}：权限是 {actual:04o}，组和其他人不能有任何权限（chmod 600）")
        }
        FsSecError::NotRegularFile(_) => format!("--turn-secret-file {path}：不是普通文件"),
        FsSecError::TooLarge { max_bytes, .. } => format!("--turn-secret-file {path}：超过 {max_bytes} 字节"),
        FsSecError::Symlink(_) => format!("--turn-secret-file {path}：拒绝符号链接"),
        other => format!("--turn-secret-file {path}：{other}"),
    })?;
    let s = raw.trim_ascii();
    if s.len() < 16 {
        return Err(format!("--turn-secret-file {path}：密钥太短（去掉首尾空白后要至少 16 字节）"));
    }
    Ok(Secret(Zeroizing::new(s.to_vec())))
}

/// 成员标识合不合规矩：1–`MAX_MEMBER` 个 `[A-Za-z0-9._-]`。
pub(crate) fn valid_member(m: &str) -> bool {
    !m.is_empty() && m.len() <= MAX_MEMBER && m.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// 解析 PAR2 TURN 成员标识 `<net_id>.<fpr>`（严格 81 字节：16 位小写 hex + `.` + 64 位小写 hex）。
pub(crate) fn parse_par2_member(member: &str) -> Option<(&str, Fpr)> {
    if member.len() != 81 || member.as_bytes()[16] != b'.' {
        return None;
    }
    let net_id = &member[..16];
    let fpr_hex = &member[17..];
    crate::relay::lower_hex::<8>(net_id)?;
    let fpr = Fpr(crate::relay::lower_hex::<32>(fpr_hex)?);
    Some((net_id, fpr))
}

/// 用户名对应的密码：`base64(HMAC-SHA1(secret, 用户名))`。
pub(crate) fn password(secret: &Secret, username: &str) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret.0[..]);
    let tag = hmac::sign(&key, username.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(tag.as_ref())
}

/// 长期凭据密钥（RFC 8489 §9.2.2）：`MD5(用户名 ":" realm ":" 密码)`。
pub(crate) fn long_term_key(username: &str, realm: &str, password: &str) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(username.as_bytes());
    h.update(b":");
    h.update(realm.as_bytes());
    h.update(b":");
    h.update(password.as_bytes());
    let mut o = [0u8; 16];
    o.copy_from_slice(&h.finalize());
    o
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Cred {
    pub(crate) username: String,
    pub(crate) password: String,
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn issue(secret: &Secret, member: &str, now: u64, ttl: Duration) -> Result<Cred, String> {
    if !valid_member(member) {
        return Err(format!("成员标识 {member:?} 不合规矩（1–{MAX_MEMBER} 个 A-Za-z0-9._-）"));
    }
    if ttl.is_zero() || ttl > MAX_TTL {
        return Err(format!("有效期要在 0 到 {} 秒之间", MAX_TTL.as_secs()));
    }
    let username = format!("{}:{member}", now + ttl.as_secs());
    let password = password(secret, &username);
    Ok(Cred { username, password })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UserErr {
    Format,
    Expired,
    TooFar,
}

/// 按给定 `max_ttl_secs` 解析 TURN REST 用户名 `<exp>:<member>`。
pub(crate) fn parse_username_with_max_ttl(u: &str, now: u64, max_ttl_secs: u64) -> Result<(u64, &str), UserErr> {
    if u.len() > MAX_USER {
        return Err(UserErr::Format);
    }
    let Some((ts, member)) = u.split_once(':') else { return Err(UserErr::Format) };
    if ts.is_empty() || ts.len() > 20 || !ts.bytes().all(|b| b.is_ascii_digit()) || !valid_member(member) {
        return Err(UserErr::Format);
    }
    let Ok(exp) = ts.parse::<u64>() else { return Err(UserErr::Format) };
    if exp <= now {
        return Err(UserErr::Expired);
    }
    if exp - now > max_ttl_secs {
        return Err(UserErr::TooFar);
    }
    Ok((exp, member))
}

/// 解析 TURN REST 用户名（默认强制 `MAX_TTL = 600s`）。
#[cfg(test)]
pub(crate) fn parse_username(u: &str, now: u64) -> Result<(u64, &str), UserErr> {
    parse_username_with_max_ttl(u, now, MAX_TTL.as_secs())
}

pub(crate) struct Nonces {
    key: Zeroizing<[u8; 32]>,
    life: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NonceCheck {
    Ok,
    Stale,
    Bad,
}

const NONCE_LEN: usize = 24;

impl Nonces {
    pub(crate) fn new(key: [u8; 32], life: Duration) -> Nonces {
        Nonces { key: Zeroizing::new(key), life }
    }

    fn mac(&self, t: u32, from: std::net::SocketAddr) -> [u8; 8] {
        let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &self.key[..]);
        let mut ctx = hmac::Context::with_key(&key);
        ctx.update(&t.to_be_bytes());
        let ip = match from.ip() {
            std::net::IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            std::net::IpAddr::V6(v6) => v6,
        };
        ctx.update(&ip.octets());
        ctx.update(&from.port().to_be_bytes());
        let tag = ctx.sign();
        let mut o = [0u8; 8];
        o.copy_from_slice(&tag.as_ref()[..8]);
        o
    }

    pub(crate) fn make(&self, t: u32, from: std::net::SocketAddr) -> String {
        format!("{t:08x}{}", hex::encode(self.mac(t, from)))
    }

    pub(crate) fn check(&self, n: &[u8], now: u32, from: std::net::SocketAddr) -> NonceCheck {
        if n.len() != NONCE_LEN || !n.iter().all(u8::is_ascii_hexdigit) {
            return NonceCheck::Bad;
        }
        let Ok(s) = std::str::from_utf8(n) else { return NonceCheck::Bad };
        let (Ok(t), Ok(tag)) = (u32::from_str_radix(&s[..8], 16), hex::decode(&s[8..])) else { return NonceCheck::Bad };
        use subtle::ConstantTimeEq;
        if !bool::from(tag.as_slice().ct_eq(&self.mac(t, from))) {
            return NonceCheck::Bad;
        }
        if t > now || u64::from(now - t) >= self.life.as_secs() {
            return NonceCheck::Stale;
        }
        NonceCheck::Ok
    }
}

//! 配对消息（`docs/specs/e2e.md` §3.3）：新成员 N 显示配对码 → 在册 device T 校验、由人确认种类、追加 add(N)
//! → T 在 `sys/pair/<N 的 cid>` 发欢迎（明文 + MAC）→ N 验 MAC、钉住创世、重建名册、核对 add(N) → N 回签名确认。

use std::fmt;
use std::time::Duration;

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::keys::{Fpr, Identity, KeyError, Kind, Member, verify_sig};
use crate::roster::{AddedBy, Head, HeadStatus, Roster};
use crate::wire::{Malformed, Reader, Writer, labeled, random_bytes, sha256};

const CODE_PREFIX: &str = "PA1-";
const CODE_VERSION: u8 = 1;
const LABEL_PAIR: &str = "pa/pair/v1";
const LABEL_PAIR_ACK: &str = "pa/pair-ack/v1";
pub(crate) const WELCOME_MAGIC: &[u8; 4] = b"PAW1";
/// `sys/pair/<cid>` 上 168 字节二进制签名确认帧的魔数（Pair AcK v1）。
/// 注意与离线恢复密钥文本前缀 `PAK1-`（`keys::RECOVERY_PREFIX`，带连字符的 Base32 文本、从不上网）历史重名；
/// 两者通道与格式完全隔离，为保持线上协议兼容不改魔数。
pub(crate) const ACK_MAGIC: &[u8; 4] = b"PAK1";

/// 配对码默认有效期。
pub const DEFAULT_CODE_TTL: Duration = Duration::from_secs(10 * 60);
/// 配对码过期后再等这么久的欢迎（T 在过期前一刻接受了配对码、欢迎晚到）；再晚到的不收。
pub const WELCOME_GRACE: Duration = Duration::from_secs(10 * 60);

/// 和 cid 配对用的会话。
pub fn pair_conv(cid: &str) -> String {
    format!("sys/pair/{cid}")
}

/// 名册会话名合不合规（打开 [`crate::SharedRoster`] 或配对状态机时查）：是合法会话名（`pa_proto::id::is_conv`：≤128 字节、无空白控制字符），和 Hub 认
/// `sys/` 的口径一致（`pa_proto::id::is_sys_conv`：`sys/<name>` 或 PAR2 的 `<16 hex net_id>/sys/<name>`），再排除配对会话
/// （`sys/pair` 和 `sys/pair/...`，带不带网前缀都一样）和空路径段（`//`）。
pub(crate) fn valid_roster_conv(conv: &str) -> bool {
    let rest = pa_proto::id::parse_net_prefix(conv).map_or(conv, |(_, rest)| rest);
    pa_proto::id::is_conv(conv)
        && pa_proto::id::is_sys_conv(conv)
        && rest != "sys/pair"
        && !rest.starts_with("sys/pair/")
        && !rest.contains("//")
}

/// 新成员显示的配对码。它等同于一次性凭据：只能经可信通道（扫屏幕、自己的 SSH 会话）交给 T。
/// secret 在 drop 时清零。
#[derive(Clone)]
pub struct PairCode {
    /// 申请的成员记录（种类是申请的种类；T 那边由人确认，默认 node）。
    pub member: Member,
    secret: Zeroizing<[u8; 16]>,
    /// 过期时刻（毫秒）。
    pub expiry_ms: i64,
}

/// 配对码不对。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairCodeError {
    Prefix,
    Format,
    Checksum,
    Version(u8),
    Key(KeyError),
    Expired,
}

impl fmt::Display for PairCodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PairCodeError::Prefix => f.write_str("不是配对码（应以 PA1- 开头）"),
            PairCodeError::Format => f.write_str("配对码格式不对"),
            PairCodeError::Checksum => f.write_str("配对码校验和不对（抄错了？）"),
            PairCodeError::Version(v) => write!(f, "不认识的配对码版本 {v}"),
            PairCodeError::Key(e) => write!(f, "配对码里的公钥不合法：{e}"),
            PairCodeError::Expired => f.write_str("配对码过期了，请在新成员上重新生成"),
        }
    }
}

impl std::error::Error for PairCodeError {}

impl PairCode {
    /// 给 id 生成一个配对码，申请 `kind`，`ttl` 后过期。
    pub fn new(id: &Identity, kind: Kind, ttl: Duration, now_ms: i64) -> Result<PairCode, KeyError> {
        let member = id.member(kind);
        member.validate()?;
        let mut secret = Zeroizing::new([0u8; 16]);
        random_bytes(&mut secret[..]);
        Ok(PairCode { member, secret, expiry_ms: now_ms.saturating_add(ttl.as_millis() as i64) })
    }

    pub fn fpr(&self) -> Fpr {
        self.member.fpr()
    }

    /// 编码配对码文本并校验内部成员字段合法性；若公开字段 `member` 被外部篡改为超长/非法 `cid` 则返回错误而不截断。
    pub fn try_to_text(&self) -> Result<Zeroizing<String>, PairCodeError> {
        self.member.validate().map_err(PairCodeError::Key)?;
        // 最长二进制：1(version) + 1+64(cid) + 1(kind) + 32 + 32 + 16 + 8 + 4 = 159 字节 ≤ 160，不会扩容
        let mut w = Writer::with_capacity(160);
        w.u8(CODE_VERSION);
        self.member.encode(&mut w).map_err(|_| PairCodeError::Format)?;
        w.raw(&self.secret[..]);
        w.i64(self.expiry_ms);
        let sum = sha256(w.as_slice());
        w.raw(&sum[..4]);
        debug_assert!(w.as_slice().len() <= 160);
        let b = Zeroizing::new(w.into_vec());
        let pfx = CODE_PREFIX.len();
        let enc_len = BASE32_NOPAD.encode_len(b.len());
        let mut out = Zeroizing::new(vec![0u8; pfx + enc_len]);
        out[..pfx].copy_from_slice(CODE_PREFIX.as_bytes());
        BASE32_NOPAD.encode_mut(&b, &mut out[pfx..]);
        String::from_utf8(std::mem::take(&mut *out)).map(Zeroizing::new).map_err(|_| PairCodeError::Format)
    }

    /// `PA1-` + base32（RFC 4648，无填充）编码的
    /// `u8 版本=1 ‖ str8 cid ‖ u8 申请的 kind ‖ [32] 签名公钥 ‖ [32] 收信公钥 ‖ [16] secret ‖ i64 过期时刻 ms ‖ [4] 校验和`，
    /// 校验和是前面所有字节 SHA-256 的前 4 字节。返回值 drop 时清零；全程写入预分配的 `Zeroizing` 缓冲，不经过未包清零的临时 `String` 或扩容重分配。
    pub fn to_text(&self) -> Zeroizing<String> {
        self.try_to_text().unwrap_or_else(|_| Zeroizing::new(String::new()))
    }

    /// 解析并校验配对码：校验和、版本、结构、公钥、是否过期。忽略空白和大小写。
    pub fn parse(s: &str, now_ms: i64) -> Result<PairCode, PairCodeError> {
        // to_ascii_uppercase 不改变任何字符的 UTF-8 字节长度，预留 s.len() 绝不会扩容留下旧堆副本
        let mut norm = Zeroizing::new(String::with_capacity(s.len()));
        for c in s.chars().filter(|c| !c.is_whitespace()) {
            norm.push(c.to_ascii_uppercase());
        }
        let body = norm.strip_prefix(CODE_PREFIX).ok_or(PairCodeError::Prefix)?;
        let cap = BASE32_NOPAD.decode_len(body.len()).map_err(|_| PairCodeError::Format)?;
        let mut b = Zeroizing::new(vec![0u8; cap]);
        let n = BASE32_NOPAD.decode_mut(body.as_bytes(), &mut b).map_err(|_| PairCodeError::Format)?;
        if n < 5 {
            return Err(PairCodeError::Format);
        }
        let (raw, sum) = b[..n].split_at(n - 4);
        if sha256(raw)[..4].ct_ne(sum).into() {
            return Err(PairCodeError::Checksum);
        }
        let code = Self::decode(raw)?;
        code.member.validate().map_err(PairCodeError::Key)?;
        if now_ms > code.expiry_ms {
            return Err(PairCodeError::Expired);
        }
        Ok(code)
    }

    fn decode(body: &[u8]) -> Result<PairCode, PairCodeError> {
        let mut r = Reader::new(body);
        let v = r.u8().map_err(|_| PairCodeError::Format)?;
        if v != CODE_VERSION {
            return Err(PairCodeError::Version(v));
        }
        let rest = || -> Result<PairCode, Malformed> {
            let member = Member::decode(&mut r)?;
            let secret = Zeroizing::new(r.arr()?);
            let expiry_ms = r.i64()?;
            r.finish()?;
            Ok(PairCode { member, secret, expiry_ms })
        };
        rest().map_err(|_| PairCodeError::Format)
    }

    #[cfg(test)]
    pub(crate) fn secret(&self) -> [u8; 16] {
        *self.secret
    }

    #[cfg(test)]
    pub(crate) fn with_secret(&self, s: [u8; 16]) -> PairCode {
        PairCode { secret: Zeroizing::new(s), ..self.clone() }
    }
}

impl fmt::Debug for PairCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PairCode({} {} {})", self.member.cid, self.member.kind, self.fpr().short())
    }
}

/// T 发给 N 的欢迎（明文：内容本来就是公开的；MAC 证明发送方见过配对码）：
/// `"PAW1" ‖ [32] genesis ‖ u32 n ‖ [32] acc_n ‖ [32] by ‖ i64 过期时刻 ‖ [32] mac`。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Welcome {
    pub genesis: [u8; 32],
    /// T 追加 add(N) 生效后的名册头。
    pub head: Head,
    /// 签 add(N) 的一方：T 的 fpr；恢复密钥加的成员是恢复密钥的 rfpr。
    pub by: [u8; 32],
    pub expiry_ms: i64,
    pub mac: [u8; 32],
}

/// 欢迎不对。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WelcomeError {
    Format,
    ExpiryMismatch,
    TooLate,
    Mac,
}

impl fmt::Display for WelcomeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            WelcomeError::Format => "不是合法的欢迎消息",
            WelcomeError::ExpiryMismatch => "欢迎消息的过期时刻和配对码不一致",
            WelcomeError::TooLate => "配对码过期太久了，不再接受欢迎",
            WelcomeError::Mac => "欢迎消息的 MAC 不对",
        })
    }
}

impl std::error::Error for WelcomeError {}

/// `mac = HMAC-SHA256(secret, "pa/pair/v1" ‖ 0x00 ‖ N.fpr ‖ genesis ‖ u32 n ‖ acc_n ‖ T.fpr ‖ i64 过期时刻)`。
fn welcome_mac(secret: &[u8; 16], n: &Fpr, genesis: &[u8; 32], head: &Head, by: &[u8; 32], expiry_ms: i64) -> Hmac<Sha256> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret).expect("HMAC 接受任意长度的密钥");
    mac.update(&labeled(LABEL_PAIR, &[&n.0, genesis, &head.n.to_be_bytes(), &head.h, by, &expiry_ms.to_be_bytes()]));
    mac
}

impl Welcome {
    /// 由 T 生成。
    pub fn new(code: &PairCode, genesis: [u8; 32], head: Head, by: [u8; 32]) -> Welcome {
        let mac = welcome_mac(&code.secret, &code.fpr(), &genesis, &head, &by, code.expiry_ms).finalize().into_bytes().into();
        Welcome { genesis, head, by, expiry_ms: code.expiry_ms, mac }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(4 + 32 + 4 + 32 + 32 + 8 + 32);
        w.raw(WELCOME_MAGIC);
        w.raw(&self.genesis);
        w.u32(self.head.n);
        w.raw(&self.head.h);
        w.raw(&self.by);
        w.i64(self.expiry_ms);
        w.raw(&self.mac);
        w.into_vec()
    }

    pub fn parse(b: &[u8]) -> Result<Welcome, WelcomeError> {
        let inner = || -> Result<Welcome, Malformed> {
            let mut r = Reader::new(b);
            if r.take(4)? != WELCOME_MAGIC {
                return Err(Malformed);
            }
            let w =
                Welcome { genesis: r.arr()?, head: Head { n: r.u32()?, h: r.arr()? }, by: r.arr()?, expiry_ms: r.i64()?, mac: r.arr()? };
            r.finish()?;
            Ok(w)
        };
        inner().map_err(|_| WelcomeError::Format)
    }

    /// 由 N 用自己的配对码核对：过期时刻和配对码一致、没过期太久、MAC 对（常数时间比较）。
    pub fn check(&self, code: &PairCode, now_ms: i64) -> Result<(), WelcomeError> {
        if self.expiry_ms != code.expiry_ms {
            return Err(WelcomeError::ExpiryMismatch);
        }
        if now_ms > code.expiry_ms.saturating_add(WELCOME_GRACE.as_millis() as i64) {
            return Err(WelcomeError::TooLate);
        }
        welcome_mac(&code.secret, &code.fpr(), &self.genesis, &self.head, &self.by, self.expiry_ms)
            .verify_slice(&self.mac)
            .map_err(|_| WelcomeError::Mac)
    }
}

/// N 重建名册之后核对欢迎不过。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmError {
    GenesisMismatch,
    NotCaughtUp,
    Forked,
    NotInRoster,
    Revoked,
    WrongAdder,
}

impl fmt::Display for ConfirmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ConfirmError::GenesisMismatch => "名册钉住的不是欢迎里的创世",
            ConfirmError::NotCaughtUp => "名册还没追到欢迎里的名册头",
            ConfirmError::Forked => "名册和欢迎里的名册头分叉了",
            ConfirmError::NotInRoster => "名册里没有自己",
            ConfirmError::Revoked => "自己已经被吊销了",
            ConfirmError::WrongAdder => "名册里自己的记录不是欢迎发送方加的，或者 cid 不一致",
        })
    }
}

impl std::error::Error for ConfirmError {}

impl Roster {
    /// N 在钉住 `w.genesis`、重建名册之后核对：名册至少追到欢迎里的名册头；里面有欢迎里那个 `by` 签的 add(自己)，
    /// cid 和两把公钥（fpr 相同）都和自己一致。返回名册里给自己定的种类（T 由人确认，可以和申请的不同）。
    ///
    /// 只看 add(自己) 的签名者是不是 `by`（名册里的 `added_by` 本身就证明了是谁签的）：
    /// 恢复密钥加的成员、之后恢复密钥换过钥的，by 是旧 rfpr，也照样对得上。
    pub fn confirm(&self, w: &Welcome, me: &Identity) -> Result<Kind, ConfirmError> {
        if self.genesis() != w.genesis {
            return Err(ConfirmError::GenesisMismatch);
        }
        match self.check_head(&w.head) {
            HeadStatus::Ahead => return Err(ConfirmError::NotCaughtUp),
            HeadStatus::Forked => return Err(ConfirmError::Forked),
            HeadStatus::Known => {}
        }
        let rec = self.lookup(&me.fpr()).ok_or(ConfirmError::NotInRoster)?;
        if rec.is_revoked() {
            return Err(ConfirmError::Revoked);
        }
        // 创世成员没有签 add 的一方（AddedBy::Genesis 的 id 是 None），不可能对得上任何欢迎
        if rec.added_by.id() != Some(w.by) || rec.member.cid != me.cid() {
            return Err(ConfirmError::WrongAdder);
        }
        debug_assert!(!matches!(rec.added_by, AddedBy::Genesis));
        Ok(rec.member.kind)
    }
}

/// N 配对完成后的签名确认：`"PAK1" ‖ [32] genesis ‖ u32 n ‖ [32] acc_n ‖ [32] N.fpr ‖ [64] sig`，
/// `sig = Ed25519(N, "pa/pair-ack/v1" ‖ 0x00 ‖ genesis ‖ u32 n ‖ acc_n ‖ N.fpr)`（魔数不在被签的内容里）。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PairAck {
    pub genesis: [u8; 32],
    pub head: Head,
    pub signer: Fpr,
    sig: [u8; 64],
}

impl PairAck {
    fn signed(genesis: &[u8; 32], head: &Head, signer: &Fpr) -> [u8; 32 + 4 + 32 + 32] {
        let mut b = [0u8; 100];
        b[..32].copy_from_slice(genesis);
        b[32..36].copy_from_slice(&head.n.to_be_bytes());
        b[36..68].copy_from_slice(&head.h);
        b[68..].copy_from_slice(&signer.0);
        b
    }

    /// 由 N 生成，返回消息体。
    pub fn create(id: &Identity, genesis: [u8; 32], head: Head) -> Vec<u8> {
        let signed = Self::signed(&genesis, &head, &id.fpr());
        let sig = id.sign(LABEL_PAIR_ACK, &[&signed]);
        let mut b = Vec::with_capacity(4 + 100 + 64);
        b.extend_from_slice(ACK_MAGIC);
        b.extend_from_slice(&signed);
        b.extend_from_slice(&sig);
        b
    }

    pub fn parse(b: &[u8]) -> Result<PairAck, WelcomeError> {
        let inner = || -> Result<PairAck, Malformed> {
            let mut r = Reader::new(b);
            if r.take(4)? != ACK_MAGIC {
                return Err(Malformed);
            }
            let a = PairAck { genesis: r.arr()?, head: Head { n: r.u32()?, h: r.arr()? }, signer: Fpr(r.arr()?), sig: r.arr()? };
            r.finish()?;
            Ok(a)
        };
        inner().map_err(|_| WelcomeError::Format)
    }

    /// 由 T 核对：签名者是配对码里的那把钥匙。
    pub fn verify(&self, m: &Member) -> bool {
        self.signer == m.fpr()
            && verify_sig(&m.sig_pub, LABEL_PAIR_ACK, &[&Self::signed(&self.genesis, &self.head, &self.signer)], &self.sig)
    }
}

#[cfg(test)]
mod tests;

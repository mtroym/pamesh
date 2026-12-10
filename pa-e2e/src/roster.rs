//! 名册（公钥目录，会话 `sys/roster`；`docs/specs/e2e.md` §2）。
//!
//! 条目：`"PAR1" ‖ u32 n ‖ [32] prev ‖ u8 op ‖ i64 ts_ms ‖ 操作内容 ‖ [32] by ‖ u8 nsig ‖ nsig × [64] sig`。
//! 被签的内容 = `"pa/roster/v1" ‖ 0x00 ‖ 魔数到 by`；条目哈希 = `SHA-256("pa/rhash/v1" ‖ 0x00 ‖ 整条)`；
//! 名册头用累积哈希：`acc_0 = h_0`，`acc_n = SHA-256("pa/racc/v1" ‖ 0x00 ‖ acc_{n-1} ‖ h_n)`。

use std::collections::{HashMap, HashSet};

use crate::keys::{Fpr, Identity, Kid, Kind, Member, RecoveryKey, check_sig_pub, rfpr, verify_sig};
use crate::par2::{LABEL_RACC_V2, PAR2_MAGIC, Par2Body, Par2Data, Par2Sig, Par2State, entry_op_name, parse_par2, placeholder_body};
use crate::wire::{Malformed, Reader, Writer, hash_labeled};

const MAGIC: &[u8; 4] = b"PAR1";
pub(crate) const LABEL_ROSTER: &str = "pa/roster/v1";
const LABEL_RHASH: &str = "pa/rhash/v1";
const LABEL_RACC: &str = "pa/racc/v1";

/// revoke 的 flags 第 0 位：恢复密钥吊销时连带吊销目标整棵 add 子树里还在册的成员。
pub const FLAG_CASCADE: u8 = 1;

/// 名册头：第 `n` 条（从 0 起）和第 0 到第 n 条的累积哈希。信封、欢迎、确认、本地高水位都用它。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct Head {
    pub n: u32,
    pub h: [u8; 32],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Op {
    Genesis = 1,
    Add = 2,
    Revoke = 3,
    Recovery = 4,
}

mod display;
pub use display::{RosterError, Rule, Stale};

/// 条目的操作内容。
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum EntryBody {
    /// 第一台 device 和恢复公钥；这台 device 和恢复密钥各签一次。
    Genesis { member: Member, recovery_pub: [u8; 32] },
    /// 一台在册 device 或当前恢复密钥签。
    Add { member: Member },
    /// 恢复密钥（任何在册目标，可连带）或在册 device（node / web / 它自己，flags 为 0）。
    Revoke { target: Fpr, flags: u8 },
    /// 旧、新恢复密钥各签一次。
    Recovery { new_pub: [u8; 32] },
}

impl EntryBody {
    pub fn op(&self) -> Op {
        match self {
            EntryBody::Genesis { .. } => Op::Genesis,
            EntryBody::Add { .. } => Op::Add,
            EntryBody::Revoke { .. } => Op::Revoke,
            EntryBody::Recovery { .. } => Op::Recovery,
        }
    }
}

/// 一条名册条目（解析过、还没查规则；支持 PAR1 与 PAR2）。
#[derive(Clone, Debug)]
pub struct Entry {
    n: u32,
    prev: [u8; 32],
    ts_ms: i64,
    body: EntryBody,
    by: [u8; 32],
    sigs: Vec<[u8; 64]>,
    raw: Vec<u8>,
    signed_len: usize,
    hash: [u8; 32],
    par2: Option<Par2Data>,
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for crate::keys::Identity {}
    impl Sealed for crate::keys::RecoveryKey {}
}

/// 能签名册条目的一方：在册 device（[`Identity`]）或恢复密钥（[`RecoveryKey`]）。只有这两种，外面不能再实现。
pub trait RosterSigner: sealed::Sealed {
    /// 条目 `by` 里写的：成员 fpr 或恢复密钥 rfpr。
    fn roster_id(&self) -> [u8; 32];
    #[doc(hidden)]
    fn sign_roster(&self, signed: &[u8]) -> [u8; 64];
}

impl RosterSigner for Identity {
    fn roster_id(&self) -> [u8; 32] {
        self.fpr().0
    }
    fn sign_roster(&self, signed: &[u8]) -> [u8; 64] {
        self.sign(LABEL_ROSTER, &[signed])
    }
}

impl RosterSigner for RecoveryKey {
    fn roster_id(&self) -> [u8; 32] {
        self.rfpr()
    }
    fn sign_roster(&self, signed: &[u8]) -> [u8; 64] {
        self.sign(LABEL_ROSTER, &[signed])
    }
}

impl Entry {
    /// 严格解析一条名册条目（不验签、不查规则）。
    pub fn parse(b: &[u8]) -> Result<Entry, RosterError> {
        Self::parse_inner(b).map_err(|_| RosterError::Malformed)
    }

    fn parse_inner(b: &[u8]) -> Result<Entry, Malformed> {
        if b.starts_with(PAR2_MAGIC) {
            return parse_par2(b);
        }
        let mut r = Reader::new(b);
        if r.take(4)? != MAGIC {
            return Err(Malformed);
        }
        let n = r.u32()?;
        let prev = r.arr()?;
        let op = r.u8()?;
        let ts_ms = r.i64()?;
        let body = match op {
            1 => EntryBody::Genesis { member: Member::decode(&mut r)?, recovery_pub: r.arr()? },
            2 => EntryBody::Add { member: Member::decode(&mut r)? },
            3 => EntryBody::Revoke { target: Fpr(r.arr()?), flags: r.u8()? },
            4 => EntryBody::Recovery { new_pub: r.arr()? },
            _ => return Err(Malformed),
        };
        let by = r.arr()?;
        let signed_len = r.pos();
        let nsig = r.u8()?;
        let sigs = (0..nsig).map(|_| r.arr()).collect::<Result<Vec<[u8; 64]>, _>>()?;
        r.finish()?;
        Ok(Entry { n, prev, ts_ms, body, by, sigs, raw: b.to_vec(), signed_len, hash: hash_labeled(LABEL_RHASH, &[b]), par2: None })
    }

    pub(crate) fn from_par2(n: u32, prev: [u8; 32], ts_ms: i64, by: [u8; 32], raw: Vec<u8>, hash: [u8; 32], data: Par2Data) -> Entry {
        let signed_len = data.body_end;
        let sigs = data.sigs.iter().map(|s| s.sig).collect();
        Entry { n, prev, ts_ms, body: placeholder_body(), by, sigs, raw, signed_len, hash, par2: Some(data) }
    }

    /// 按字段编码、由 signers 依次签名（第一个就是 `by`），显式校验线格式边界，不查业务规则。
    pub(crate) fn build(
        n: u32,
        prev: [u8; 32],
        ts_ms: i64,
        body: EntryBody,
        by: [u8; 32],
        signers: &[&dyn RosterSigner],
    ) -> Result<Entry, RosterError> {
        let signed = Self::encode_signed(n, prev, ts_ms, &body, by)?;
        let sigs = signers.iter().map(|s| s.sign_roster(&signed)).collect();
        Self::assemble(signed, sigs)
    }

    fn encode_signed(n: u32, prev: [u8; 32], ts_ms: i64, body: &EntryBody, by: [u8; 32]) -> Result<Vec<u8>, RosterError> {
        let mut w = Writer::with_capacity(256);
        w.raw(MAGIC);
        w.u32(n);
        w.raw(&prev);
        w.u8(body.op() as u8);
        w.i64(ts_ms);
        match body {
            EntryBody::Genesis { member, recovery_pub } => {
                member.encode(&mut w).map_err(|_| RosterError::Malformed)?;
                w.raw(recovery_pub);
            }
            EntryBody::Add { member } => member.encode(&mut w).map_err(|_| RosterError::Malformed)?,
            EntryBody::Revoke { target, flags } => {
                w.raw(&target.0);
                w.u8(*flags);
            }
            EntryBody::Recovery { new_pub } => w.raw(new_pub),
        }
        w.raw(&by);
        Ok(w.into_vec())
    }

    fn assemble(signed: Vec<u8>, sigs: Vec<[u8; 64]>) -> Result<Entry, RosterError> {
        let nsig = u8::try_from(sigs.len()).map_err(|_| RosterError::Malformed)?;
        let mut raw = signed;
        raw.push(nsig);
        for s in &sigs {
            raw.extend_from_slice(s);
        }
        Entry::parse(&raw)
    }

    /// 换掉签名（测试里构造签名不对的条目）。
    #[cfg(test)]
    pub(crate) fn with_sigs(&self, sigs: Vec<[u8; 64]>) -> Entry {
        Self::assemble(self.raw[..self.signed_len].to_vec(), sigs).expect("替换已解析条目的签名必可解析")
    }

    /// 创世：第一台 device 和恢复密钥各签一次（`Identity` 已强制保证 `cid` 为 1–64 字节合法 ASCII）。
    pub fn genesis(dev: &Identity, rk: &RecoveryKey, ts_ms: i64) -> Entry {
        let member = dev.member(Kind::Device);
        let recovery_pub = rk.public();
        let by = dev.roster_id();
        let mut w = Writer::with_capacity(256);
        w.raw(MAGIC);
        w.u32(0);
        w.raw(&[0u8; 32]);
        w.u8(Op::Genesis as u8);
        w.i64(ts_ms);
        w.u8(member.cid.len() as u8);
        w.raw(member.cid.as_bytes());
        w.u8(Kind::Device as u8);
        w.raw(&member.sig_pub);
        w.raw(&member.kex_pub);
        w.raw(&recovery_pub);
        w.raw(&by);
        let signed_len = w.len();
        let sig0 = dev.sign_roster(w.as_slice());
        let sig1 = rk.sign_roster(w.as_slice());
        w.u8(2);
        w.raw(&sig0);
        w.raw(&sig1);
        let raw = w.into_vec();
        let hash = hash_labeled(LABEL_RHASH, &[&raw]);
        Entry {
            n: 0,
            prev: [0; 32],
            ts_ms,
            body: EntryBody::Genesis { member, recovery_pub },
            by,
            sigs: vec![sig0, sig1],
            raw,
            signed_len,
            hash,
            par2: None,
        }
    }

    pub fn n(&self) -> u32 {
        self.n
    }
    pub fn prev(&self) -> [u8; 32] {
        self.prev
    }
    pub fn op(&self) -> Op {
        self.body.op()
    }
    pub fn body(&self) -> &EntryBody {
        &self.body
    }
    /// 只用来展示。
    pub fn ts_ms(&self) -> i64 {
        self.ts_ms
    }
    pub fn by(&self) -> [u8; 32] {
        self.by
    }
    pub fn sigs(&self) -> &[[u8; 64]] {
        &self.sigs
    }
    /// 线上编码（发到名册会话的消息体）。
    pub fn bytes(&self) -> &[u8] {
        &self.raw
    }
    /// 被签的部分（魔数到 by）。
    pub fn signed_bytes(&self) -> &[u8] {
        &self.raw[..self.signed_len]
    }
    /// 条目自己的哈希（去重、作废、找位置用；名册头和 prev 用的是累积哈希）。
    pub fn hash(&self) -> [u8; 32] {
        self.hash
    }
    pub fn is_par2(&self) -> bool {
        self.par2.is_some()
    }
    pub fn par2_body(&self) -> Option<&Par2Body> {
        self.par2.as_ref().map(|d| &d.body)
    }
    pub fn par2_sigs(&self) -> Option<&[Par2Sig]> {
        self.par2.as_ref().map(|d| d.sigs.as_slice())
    }
    pub fn op_name(&self) -> String {
        entry_op_name(self)
    }
    pub(crate) fn par2_data(&self) -> Option<&Par2Data> {
        self.par2.as_ref()
    }

    fn verify_with(&self, pub_key: &[u8; 32], i: usize) -> bool {
        verify_sig(pub_key, LABEL_ROSTER, &[self.signed_bytes()], &self.sigs[i])
    }
}

/// 谁把这个成员加进名册。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AddedBy {
    /// 创世成员。
    Genesis,
    /// 在册 device 签的 add。
    Member(Fpr),
    /// 恢复密钥签的 add（当时的恢复密钥的 rfpr）。
    Recovery([u8; 32]),
}

impl AddedBy {
    /// 签 add 的一方在条目 `by` 里的写法；创世成员没有。
    pub fn id(&self) -> Option<[u8; 32]> {
        match self {
            AddedBy::Genesis => None,
            AddedBy::Member(f) => Some(f.0),
            AddedBy::Recovery(r) => Some(*r),
        }
    }
}

/// 名册里的一个成员（加过的都留着，吊销了也不删）。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Rec {
    pub member: Member,
    pub fpr: Fpr,
    pub added_by: AddedBy,
    /// 加入它的条目在名册里的位置。
    pub added_at: u32,
    /// 吊销它的条目在名册里的位置；在册时是 `None`。
    pub revoked_at: Option<u32>,
}

impl Rec {
    pub fn is_revoked(&self) -> bool {
        self.revoked_at.is_some()
    }
}

/// 拿别人带来的名册头和本地名册比对的结果。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HeadStatus {
    /// 本地已有这一条，累积哈希一致。
    Known,
    /// 比本地新：本地名册落后。
    Ahead,
    /// 同一位置累积哈希不同：名册分叉（带签名的就是证据）。
    Forked,
}

/// 条目生效带来的变化。
#[derive(Clone, Debug)]
pub struct Change {
    pub entry: Entry,
    /// 生效的位置（恢复密钥的条目可以和它自己写的 `n` 不同）。
    pub pos: u32,
    pub added: Option<Rec>,
    /// 这一条吊销的成员（目标在第一个，后面是连带的；已经吊销过的不重复列）。
    pub revoked: Vec<Fpr>,
    /// 这一条解除了 v2.2 格式条目引起的那次冻结（它是当前恢复密钥签的、自己写的 `n ≥ 2`），值是那一条的位置（见 [`OldFormatHold`]）。
    pub old_format_cleared: Option<u32>,
}

#[cfg(test)]
std::thread_local! {
    static TEST_APPLY_CALLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static TEST_WHY_CALLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static TEST_DESC_VISITS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn reset_test_counters() {
    TEST_APPLY_CALLS.set(0);
    TEST_WHY_CALLS.set(0);
    TEST_DESC_VISITS.set(0);
}

#[cfg(test)]
pub(crate) fn test_counters() -> (u64, u64, u64) {
    (TEST_APPLY_CALLS.get(), TEST_WHY_CALLS.get(), TEST_DESC_VISITS.get())
}

#[cfg(test)]
pub(super) fn bump_why_calls() {
    TEST_WHY_CALLS.set(TEST_WHY_CALLS.get() + 1);
}

/// v2.2 格式的条目引起的冻结（和 v2.2 不兼容），还没解除。
///
/// 解除条件只有一个：记下冻结之后，有一条**当前恢复密钥签的**、**自己写的 `n ≥ 2`** 的条目生效。
/// 不然被偷的 device 签一条旧格式的条目，所有成员每次启动重放到这里都冻结，恢复密钥的吊销也救不回来。
///
/// - 不比较位置：冻结记下时 `at` 就是名册长度，之后生效的条目都接在第 `at` 条及以后，名册一定已经越过 `at`
///   （原来的「长度超过 `at`」恒为真）。也不拿条目自己写的 `n` 和 `at` 比：
///   按优先权接在末尾的恢复密钥条目，自己写的 `n` 可以比 `at` 小，照样解除。
/// - 为什么只认当前恢复密钥：真正的 v2.2 名册里，第 2 条起的吊销在 v2.3 看来都不存在，被 v2.2 吊销的 device 仍然在册，
///   它的钥匙多半在小偷手里。任何在册 device 签的条目都能解除的话，小偷签一条 v2.3 格式的条目就能解冻，
///   让被吊销的 device 重新成为收件人。别的签名者签的合法条目照常生效，只是不解除。
/// - 为什么要 `n ≥ 2`：这种条目的 prev 是第 1 条及以后的累积哈希，v2.2 的条目（prev 是条目哈希）不可能满足。
///   `n = 1` 的条目 prev 是 `acc_0 = h_0`，两种格式写出来一样：真正的 v2.2 名册里也可能有（基于创世的恢复密钥条目，
///   按优先权接在末尾生效），它生效不能当成解除，不然 v2.2 名册里第 2 条起的吊销会被悄悄丢掉。
#[derive(Clone, Debug)]
pub struct OldFormatHold {
    /// 检测到时名册的长度，也就是那条旧格式条目要接的序号。
    pub at: u32,
    /// 那条条目的哈希。
    pub entry: [u8; 32],
    /// 签它的：在册 device 的 fpr，或恢复密钥的 rfpr。
    pub by: [u8; 32],
    why: String,
    by_revoked: bool,
    active_sub: HashSet<Fpr>,
}

impl PartialEq for OldFormatHold {
    fn eq(&self, other: &Self) -> bool {
        self.at == other.at && self.entry == other.entry && self.by == other.by && self.why == other.why
    }
}

impl Eq for OldFormatHold {}

impl OldFormatHold {
    /// 给人看的原因（会话层冻结时报这个）。
    pub fn why(&self) -> &str {
        &self.why
    }
}

/// 从名册会话第 0 条起重放出来的名册。只接受钉住的创世开头的链；不满足规则的条目忽略、不推进。
#[derive(Clone)]
pub struct Roster {
    pinned: [u8; 32],
    /// `hashes[n]` = 第 n 条自己的哈希。
    hashes: Vec<[u8; 32]>,
    /// `accs[n]` = 第 n 条生效后的累积哈希。名册头和 prev 都用它。
    accs: Vec<[u8; 32]>,
    /// 条目哈希 → 位置（同一条不能生效两次）。
    pos: HashMap<[u8; 32], u32>,
    /// 作废的恢复密钥条目（验过签、按当时的状态不成立）：之后再来也不生效，不然扣下的旧条目能在任意时刻翻出来用。
    dead: HashSet<[u8; 32]>,
    /// 最后一条生效的恢复密钥条目（创世也算）的位置：恢复密钥的条目不能基于它之前的名册。
    last_rec: u32,
    members: HashMap<Fpr, Rec>,
    /// 加入顺序。
    order: Vec<Fpr>,
    /// add 关系：签 add 的成员 → 它加进来的成员（连带吊销沿着它走）。
    children: HashMap<Fpr, Vec<Fpr>>,
    /// 在册成员 cid → fpr。
    active: HashMap<String, Fpr>,
    /// 所有加过的成员的 kid。
    kids: HashMap<Kid, Fpr>,
    rec_pub: [u8; 32],
    rec_id: [u8; 32],
    /// v2.2 格式的条目引起、还没解除的冻结。由名册会话的消息序列唯一决定：每次启动重放，结果都一样。
    old_format: Option<OldFormatHold>,
    pub(crate) par2: Option<Par2State>,
    pub(crate) enable_m2_ops: bool,
}

impl Roster {
    /// 空名册，只认 `pinned` 这个创世（条目哈希）。
    pub fn new(pinned: [u8; 32]) -> Roster {
        Roster {
            pinned,
            hashes: Vec::new(),
            accs: Vec::new(),
            pos: HashMap::new(),
            dead: HashSet::new(),
            last_rec: 0,
            members: HashMap::new(),
            order: Vec::new(),
            children: HashMap::new(),
            active: HashMap::new(),
            kids: HashMap::new(),
            rec_pub: [0; 32],
            rec_id: [0; 32],
            old_format: None,
            par2: None,
            enable_m2_ops: false,
        }
    }

    /// 钉住的创世的条目哈希。
    pub fn genesis(&self) -> [u8; 32] {
        self.pinned
    }

    /// 已生效的条目数。
    pub fn len(&self) -> u32 {
        self.hashes.len() as u32
    }

    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }

    /// 名册头 `(n, acc_n)`：n 是最后一条生效条目的位置；还没有创世时是 `None`。
    pub fn head(&self) -> Option<Head> {
        self.head_at(self.len().checked_sub(1)?)
    }

    /// 第 n 条生效时的名册头。
    pub fn head_at(&self, n: u32) -> Option<Head> {
        self.accs.get(n as usize).map(|h| Head { n, h: *h })
    }

    /// 比对别人带来的名册头。
    pub fn check_head(&self, h: &Head) -> HeadStatus {
        match self.accs.get(h.n as usize) {
            None => HeadStatus::Ahead,
            Some(acc) if *acc == h.h => HeadStatus::Known,
            Some(_) => HeadStatus::Forked,
        }
    }

    /// 按指纹查成员（含已吊销的）。
    pub fn lookup(&self, f: &Fpr) -> Option<&Rec> {
        self.members.get(f)
    }

    /// 在册成员，按加入顺序。
    pub fn active(&self) -> impl Iterator<Item = &Rec> {
        self.all().filter(|r| !r.is_revoked())
    }

    /// 加过的所有成员（含已吊销的），按加入顺序。
    pub fn all(&self) -> impl Iterator<Item = &Rec> {
        self.order.iter().map(|f| &self.members[f])
    }

    /// 当前恢复公钥的 rfpr（还没有创世时全 0）。
    pub fn recovery_id(&self) -> [u8; 32] {
        self.rec_id
    }

    /// 哈希为 h 的条目是否已经生效、在第几条。
    pub fn contains(&self, h: &[u8; 32]) -> Option<u32> {
        self.pos.get(h).copied()
    }

    /// 这条恢复密钥条目是否已经作废。
    pub fn is_dead(&self, h: &[u8; 32]) -> bool {
        self.dead.contains(h)
    }

    /// v2.2 格式的条目引起、还没解除的冻结（见 [`OldFormatHold`]）。会话层有它就不收不发。
    pub fn old_format(&self) -> Option<&OldFormatHold> {
        self.old_format.as_ref()
    }

    /// `by` 的 add 树里它下面的所有成员（沿 add 关系递归，含已吊销的中间成员），按加入顺序：
    /// 恢复密钥连带吊销前给人看。
    pub fn added_by(&self, by: &Fpr) -> Vec<&Rec> {
        self.descendants(by).iter().map(|f| &self.members[f]).collect()
    }

    /// 尝试让一条条目生效。不满足规则就返回错误、名册不变。例外：恢复密钥的条目判为作废会记下来；
    /// 签名对的 v2.2 格式条目（[`RosterError::OldFormat`]）会记成冻结（[`Roster::old_format`]）。
    pub fn apply(&mut self, b: &[u8]) -> Result<Change, RosterError> {
        let e = Entry::parse(b)?;
        self.apply_entry(e)
    }

    pub(crate) fn apply_entry(&mut self, e: Entry) -> Result<Change, RosterError> {
        #[cfg(test)]
        TEST_APPLY_CALLS.set(TEST_APPLY_CALLS.get() + 1);
        if e.is_par2() {
            if let Err(err) = self.check_par2(&e) {
                match err {
                    RosterError::Dead(_) => {
                        self.dead.insert(e.hash);
                    }
                    RosterError::UpgradeRequired(op) => self.record_upgrade_hold(op),
                    _ => {}
                }
                return Err(err);
            }
            return Ok(self.commit_par2(e));
        }
        if self.par2.is_some() {
            return Err(RosterError::Malformed);
        }
        if let Err(err) = self.check(&e) {
            match err {
                RosterError::Dead(_) => {
                    self.dead.insert(e.hash);
                }
                // 只记第一条：还没解除时，后来的旧格式条目（同一处或更靠后）都算在这一次里，解除时一起解除
                RosterError::OldFormat if self.old_format.is_none() => self.old_format = Some(self.old_format_hold(&e)),
                _ => {}
            }
            return Err(err);
        }
        Ok(self.commit(e))
    }

    fn old_format_hold(&self, e: &Entry) -> OldFormatHold {
        let at = self.len();
        let why = self.old_format_why_for(at, &e.by, false);
        OldFormatHold { at, entry: e.hash, by: e.by, why, by_revoked: false, active_sub: HashSet::new() }
    }

    fn check(&self, e: &Entry) -> Result<(), RosterError> {
        let n = self.len();
        if self.pos.contains_key(&e.hash) {
            return Err(RosterError::Stale(Stale::AlreadyApplied));
        }
        if self.dead.contains(&e.hash) {
            return Err(RosterError::Stale(Stale::Dead));
        }
        let by_recovery = n > 0 && e.by == self.rec_id;
        // 当前恢复密钥签的条目有优先权：prev 可以是链上更早一条的 acc（e.n 是那一条 +1），按当前状态检查、接在末尾生效。
        // 否则被偷的 device 不停抢先追加，恢复密钥的吊销永远「输掉竞争」。所有成员处理的是同一个序列，结果仍一致。
        // 基准（第 e.n-1 条）不能早于上一条生效的恢复密钥条目：之后任何一次恢复操作生效，都让之前被扣着的恢复条目作废。
        let priority = by_recovery && e.n != n && e.n > self.last_rec && e.n < n && self.accs[e.n as usize - 1] == e.prev;
        if e.n != n && !priority {
            return Err(RosterError::Stale(Stale::WrongN { got: e.n, want: n }));
        }
        let mut old_format = false;
        if n == 0 {
            if e.op() != Op::Genesis || e.prev != [0; 32] {
                return Err(RosterError::FirstNotGenesis);
            }
            if e.hash != self.pinned {
                return Err(RosterError::NotPinnedGenesis);
            }
        } else if !priority && e.prev != self.accs[n as usize - 1] {
            if e.prev != self.hashes[n as usize - 1] {
                return Err(RosterError::PrevMismatch);
            }
            old_format = true; // 验过签再报：不然谁都能塞一条这样的垃圾让成员冻结
        }
        let need = match e.op() {
            Op::Genesis | Op::Recovery => 2,
            Op::Add | Op::Revoke => 1,
        };
        if e.sigs.len() != need {
            return Err(RosterError::SigCount { op: e.op(), need, got: e.sigs.len() });
        }
        let signer = if n > 0 && !by_recovery {
            match self.members.get(&Fpr(e.by)) {
                Some(s) if !s.is_revoked() && s.member.kind == Kind::Device => Some(s),
                _ => return Err(RosterError::BadSigner),
            }
        } else {
            None
        };
        if n > 0 {
            let pk = signer.map_or(self.rec_pub, |s| s.member.sig_pub);
            if !e.verify_with(&pk, 0) {
                return Err(RosterError::BadSignature);
            }
        }
        if old_format {
            return Err(RosterError::OldFormat);
        }
        self.rules(e, n, by_recovery, signer).map_err(|r| if by_recovery { RosterError::Dead(r) } else { RosterError::Rule(r) })
    }

    fn rules(&self, e: &Entry, n: u32, by_recovery: bool, signer: Option<&Rec>) -> Result<(), Rule> {
        match &e.body {
            EntryBody::Genesis { member, recovery_pub } => {
                if n != 0 {
                    return Err(Rule::GenesisNotFirst);
                }
                member.validate().map_err(Rule::Member)?;
                if member.kind != Kind::Device {
                    return Err(Rule::GenesisNotDevice);
                }
                check_sig_pub(recovery_pub).map_err(Rule::RecoveryPub)?;
                if e.by != member.fpr().0 {
                    return Err(Rule::GenesisBy);
                }
                if !e.verify_with(&member.sig_pub, 0) || !e.verify_with(recovery_pub, 1) {
                    return Err(Rule::GenesisSigs);
                }
            }
            EntryBody::Add { member } => {
                member.validate().map_err(Rule::Member)?;
                let f = member.fpr();
                if self.members.contains_key(&f) {
                    return Err(Rule::KeyAdded);
                }
                if self.kids.contains_key(&f.kid()) {
                    return Err(Rule::KidCollision);
                }
                if self.active.contains_key(&member.cid) {
                    return Err(Rule::CidTaken(member.cid.clone()));
                }
            }
            EntryBody::Revoke { target, flags } => {
                let t = self.members.get(target).ok_or(Rule::TargetUnknown)?;
                if t.is_revoked() && !self.also_revoked(e.n, target, *flags, by_recovery).iter().any(|f| !self.members[f].is_revoked()) {
                    return Err(Rule::TargetRevoked);
                }
                if by_recovery {
                    if flags & !FLAG_CASCADE != 0 {
                        return Err(Rule::RecoveryFlags);
                    }
                } else {
                    if *flags != 0 {
                        return Err(Rule::DeviceFlags);
                    }
                    let signer = signer.expect("n > 0 且不是恢复密钥：签名者已查过");
                    if t.member.kind == Kind::Device && *target != signer.fpr {
                        return Err(Rule::DeviceRevokesDevice);
                    }
                }
            }
            EntryBody::Recovery { new_pub } => {
                if !by_recovery {
                    return Err(Rule::RotateNotRecovery);
                }
                check_sig_pub(new_pub).map_err(Rule::RecoveryPub)?;
                if *new_pub == self.rec_pub {
                    return Err(Rule::RotateSame);
                }
                if !e.verify_with(new_pub, 1) {
                    return Err(Rule::RotateNewSig);
                }
            }
        }
        Ok(())
    }

    fn commit(&mut self, e: Entry) -> Change {
        let n = self.len();
        let by_recovery = n > 0 && e.by == self.rec_id;
        let mut added = None;
        let mut revoked = Vec::new();
        match &e.body {
            EntryBody::Genesis { member, recovery_pub } => {
                added = Some(self.add_member(member.clone(), AddedBy::Genesis, n));
                self.rec_pub = *recovery_pub;
                self.rec_id = rfpr(recovery_pub);
            }
            EntryBody::Add { member } => {
                let by = if by_recovery { AddedBy::Recovery(e.by) } else { AddedBy::Member(Fpr(e.by)) };
                added = Some(self.add_member(member.clone(), by, n));
            }
            EntryBody::Revoke { target, flags } => {
                let also = self.also_revoked(e.n, target, *flags, by_recovery);
                for f in std::iter::once(*target).chain(also) {
                    let m = self.members.get_mut(&f).expect("吊销目标和子树都在名册里");
                    if m.revoked_at.is_none() {
                        m.revoked_at = Some(n);
                        if self.active.get(&m.member.cid) == Some(&f) {
                            self.active.remove(&m.member.cid);
                        }
                        revoked.push(f);
                    }
                }
            }
            EntryBody::Recovery { new_pub } => {
                self.rec_pub = *new_pub;
                self.rec_id = rfpr(new_pub);
            }
        }
        if by_recovery {
            self.last_rec = n;
        }
        let acc = match self.accs.last() {
            None => e.hash, // 创世：累积哈希就是它自己的哈希
            Some(prev) => hash_labeled(LABEL_RACC, &[prev, &e.hash]),
        };
        self.pos.insert(e.hash, n);
        self.hashes.push(e.hash);
        self.accs.push(acc);
        // 解除 v2.2 格式条目引起的冻结：只认当前恢复密钥签的、自己写的 n ≥ 2 的条目（为什么见 OldFormatHold）。
        // by_recovery 是应用这一条之前算的：换恢复密钥的条目由当时的恢复密钥签，也算。不用再比位置：这一条一定接在 at 及以后
        let lifts = by_recovery && e.n >= 2 && self.old_format.is_some();
        let old_format_cleared = if lifts {
            self.old_format.take().map(|h| h.at)
        } else {
            // O(1) 增量维护签名者吊销状态与在册下属集合，只在状态跃迁（至多两次）时重算文案，避免重放退化成 O(M²)
            if let Some(mut h) = self.old_format.take() {
                if let Some(a) = &added
                    && let AddedBy::Member(p) = a.added_by
                    && h.by_revoked
                    && h.active_sub.contains(&p)
                {
                    h.active_sub.insert(a.fpr);
                }
                if !revoked.is_empty() {
                    let by_fpr = Fpr(h.by);
                    if !h.by_revoked && revoked.contains(&by_fpr) {
                        h.by_revoked = true;
                        h.active_sub = self.active_descendants(&by_fpr);
                        h.why = self.old_format_why_for(h.at, &h.by, !h.active_sub.is_empty());
                    } else if h.by_revoked && !h.active_sub.is_empty() {
                        for r_fpr in &revoked {
                            h.active_sub.remove(r_fpr);
                        }
                        if h.active_sub.is_empty() {
                            h.why = self.old_format_why_for(h.at, &h.by, false);
                        }
                    }
                }
                self.old_format = Some(h);
            }
            None
        };
        Change { entry: e, pos: n, added, revoked, old_format_cleared }
    }

    fn add_member(&mut self, member: Member, by: AddedBy, n: u32) -> Rec {
        let f = member.fpr();
        if let AddedBy::Member(p) = by {
            self.children.entry(p).or_default().push(f);
        }
        self.order.push(f);
        self.active.insert(member.cid.clone(), f);
        self.kids.insert(f.kid(), f);
        let rec = Rec { member, fpr: f, added_by: by, added_at: n, revoked_at: None };
        self.members.insert(f, rec.clone());
        rec
    }

    fn active_descendants(&self, root: &Fpr) -> HashSet<Fpr> {
        let mut out = HashSet::new();
        let mut stack = vec![*root];
        let mut seen = HashSet::from([*root]);
        while let Some(f) = stack.pop() {
            for c in self.children.get(&f).into_iter().flatten() {
                #[cfg(test)]
                TEST_DESC_VISITS.set(TEST_DESC_VISITS.get() + 1);
                if seen.insert(*c) {
                    if !self.members[c].is_revoked() {
                        out.insert(*c);
                    }
                    stack.push(*c);
                }
            }
        }
        out
    }

    /// root 签 add 进来的成员，沿整棵 add 树递归（中间成员吊销了也照样往下走），按加入顺序。
    /// 只看在册成员会被绕过：小偷用偷来的 device 加 E、E 再加 G，然后 E 自吊销，链就断了。
    fn descendants(&self, root: &Fpr) -> Vec<Fpr> {
        let mut out = Vec::new();
        let mut stack = vec![*root];
        let mut seen = HashSet::from([*root]);
        while let Some(f) = stack.pop() {
            for c in self.children.get(&f).into_iter().flatten() {
                #[cfg(test)]
                TEST_DESC_VISITS.set(TEST_DESC_VISITS.get() + 1);
                if seen.insert(*c) {
                    out.push(*c);
                    stack.push(*c);
                }
            }
        }
        out.sort_by_key(|f| self.members[f].added_at);
        out
    }

    /// 吊销条目除目标之外一起吊销的成员（只有恢复密钥的吊销有）：
    /// - 连带：目标的整棵 add 树；
    /// - 不连带：add 树里第 `e_n` 条及以后才加进来的。人是按第 `e_n - 1` 条的名册看的预览、决定不连带；
    ///   条目按优先权接在更后面生效时，中间（小偷用被偷的 device）加进来的成员没被人看过，不能留下。
    fn also_revoked(&self, e_n: u32, target: &Fpr, flags: u8, by_recovery: bool) -> Vec<Fpr> {
        if !by_recovery {
            return Vec::new();
        }
        let mut ds = self.descendants(target);
        if flags & FLAG_CASCADE == 0 {
            ds.retain(|f| self.members[f].added_at >= e_n);
        }
        ds
    }

    // —— 生成条目 ——

    /// 基于名册头 base 生成条目（base 不是当前头时只有恢复密钥的条目能生效），按本地当前状态先查一遍：不满足规则的不发。
    fn next_at(&self, base: Head, body: EntryBody, ts_ms: i64, signers: &[&dyn RosterSigner]) -> Result<Entry, RosterError> {
        if self.check_head(&base) != HeadStatus::Known {
            return Err(RosterError::BaseUnknown);
        }
        let e = Entry::build(base.n + 1, base.h, ts_ms, body, signers[0].roster_id(), signers)?;
        match self.check(&e) {
            Ok(()) => Ok(e),
            Err(RosterError::Dead(r)) => Err(RosterError::Rule(r)), // 还没发出去：谈不上作废
            Err(err) => Err(err),
        }
    }

    fn current(&self) -> Result<Head, RosterError> {
        self.head().ok_or(RosterError::NoGenesis)
    }

    /// 「加成员」条目：在册 device 或当前恢复密钥签。
    pub fn new_add(&self, signer: &dyn RosterSigner, member: Member, ts_ms: i64) -> Result<Entry, RosterError> {
        self.next_at(self.current()?, EntryBody::Add { member }, ts_ms, &[signer])
    }

    /// 「吊销」条目；`cascade` 只有恢复密钥能用。
    pub fn new_revoke(&self, signer: &dyn RosterSigner, target: Fpr, cascade: bool, ts_ms: i64) -> Result<Entry, RosterError> {
        self.new_revoke_at(self.current()?, signer, target, cascade, ts_ms)
    }

    /// 基于人看预览时的名册头 `base` 生成吊销：恢复密钥不连带时，base 之后才加进目标 add 树的成员一起吊销。
    pub fn new_revoke_at(
        &self,
        base: Head,
        signer: &dyn RosterSigner,
        target: Fpr,
        cascade: bool,
        ts_ms: i64,
    ) -> Result<Entry, RosterError> {
        let flags = if cascade { FLAG_CASCADE } else { 0 };
        self.next_at(base, EntryBody::Revoke { target, flags }, ts_ms, &[signer])
    }

    /// 「换恢复密钥」条目：旧、新恢复密钥各签一次。
    pub fn new_recovery(&self, old: &RecoveryKey, new: &RecoveryKey, ts_ms: i64) -> Result<Entry, RosterError> {
        self.next_at(self.current()?, EntryBody::Recovery { new_pub: new.public() }, ts_ms, &[old, new])
    }

    pub(crate) fn pos_contains(&self, h: &[u8; 32]) -> bool {
        self.pos.contains_key(h)
    }
    pub(crate) fn acc_at(&self, n: u32) -> Option<[u8; 32]> {
        self.accs.get(n as usize).copied()
    }
    pub(crate) fn has_kid(&self, k: &Kid) -> bool {
        self.kids.contains_key(k)
    }
    pub(crate) fn has_active_cid(&self, cid: &str) -> bool {
        self.active.contains_key(cid)
    }
    pub(crate) fn also_revoked_pub(&self, e_n: u32, t: &Fpr, fl: u8, pri: bool) -> Vec<Fpr> {
        self.also_revoked(e_n, t, fl, pri)
    }
    pub(crate) fn set_recovery_key(&mut self, pk: [u8; 32], id: [u8; 32]) {
        self.rec_pub = pk;
        self.rec_id = id;
    }
    pub(crate) fn insert_member_raw(&mut self, m: Member, by: AddedBy, n: u32) -> Rec {
        self.add_member(m, by, n)
    }
    pub(crate) fn mark_revoked_raw(&mut self, f: &Fpr, n: u32) -> bool {
        let Some(m) = self.members.get_mut(f) else { return false };
        if m.revoked_at.is_some() {
            return false;
        }
        m.revoked_at = Some(n);
        if self.active.get(&m.member.cid) == Some(f) {
            self.active.remove(&m.member.cid);
        }
        true
    }
    pub(crate) fn push_committed_par2(&mut self, e: Entry, n: u32, added: Option<Rec>, revoked: Vec<Fpr>) -> Change {
        let acc = match self.accs.last() {
            None => e.hash,
            Some(prev) => hash_labeled(LABEL_RACC_V2, &[prev, &e.hash]),
        };
        self.pos.insert(e.hash, n);
        self.hashes.push(e.hash);
        self.accs.push(acc);
        Change { entry: e, pos: n, added, revoked, old_format_cleared: None }
    }
}

/// `prev` 后面接上条目 `e` 生效后的名册头（累积哈希）。
pub fn next_head(prev: &Head, e: &Entry) -> Head {
    let label = if e.is_par2() { LABEL_RACC_V2 } else { LABEL_RACC };
    Head { n: prev.n + 1, h: hash_labeled(label, &[&prev.h, &e.hash]) }
}

#[cfg(test)]
pub(crate) mod tests;

//! `Stale`、`Rule`、`RosterError` 定义与 `OldFormatHold` 的人类可读展示实现（拆分以控制 `roster.rs` 行数）。

use std::fmt;

use crate::keys::{Fpr, KeyError};

use super::{Op, Roster};

/// 条目序号不对（不是下一条）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Stale {
    /// 同一条（条目哈希相同）已经生效过。
    AlreadyApplied,
    /// 这条恢复密钥条目之前判过不成立，作废了。
    Dead,
    /// 序号不是下一条（同时追加时输掉的那条、Hub 重放的旧条目）。
    WrongN { got: u32, want: u32 },
}

/// 名册规则不满足。
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Rule {
    GenesisNotFirst,
    Member(KeyError),
    GenesisNotDevice,
    RecoveryPub(KeyError),
    GenesisBy,
    GenesisSigs,
    KeyAdded,
    KidCollision,
    CidTaken(String),
    TargetUnknown,
    TargetRevoked,
    RecoveryFlags,
    DeviceFlags,
    DeviceRevokesDevice,
    RotateNotRecovery,
    RotateSame,
    RotateNewSig,
    InvalidPid(String),
    PidTaken(String),
    InvalidHubRecord(String),
    DuplicateHubId(String),
    UnknownHub(String),
    InvalidMailboxHome,
    KeyReuse,
    CidOwnedByOther(String),
    BadSigRoles,
    CrossPerson,
    RotateNotSinglePerson,
    InvalidUpgrade,
    BaseTooEarly,
    SoftLimit,
    HardLimit,
}

/// 条目没生效的原因。
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum RosterError {
    Malformed,
    Stale(Stale),
    FirstNotGenesis,
    NotPinnedGenesis,
    PrevMismatch,
    /// 签名对、prev 却是上一条的条目哈希：v2.2 的名册格式（v2.3 起 prev 是累积哈希，不兼容）。
    OldFormat,
    SigCount {
        op: Op,
        need: usize,
        got: usize,
    },
    BadSigner,
    BadSignature,
    Rule(Rule),
    /// 当前恢复/组/人密钥签的条目验签通过、按当时的状态不成立：这条从此作废。
    Dead(Rule),
    /// 生成条目时：名册还没有创世。
    NoGenesis,
    /// 生成条目时：基准名册头不在本地名册里。
    BaseUnknown,
    /// PAR2 非基础 op 未被 `upgrade` 声明：忽略、不推进名册。
    UndeclaredOp(u16),
    /// PAR2 非基础 op 已被 `upgrade` 声明但本机未实现：冻结至升级。
    UpgradeRequired(u16),
}

impl RosterError {
    pub fn is_stale(&self) -> bool {
        matches!(self, RosterError::Stale(_))
    }
}

impl std::error::Error for RosterError {}

impl fmt::Display for Op {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Op::Genesis => "genesis",
            Op::Add => "add",
            Op::Revoke => "revoke",
            Op::Recovery => "recovery",
        })
    }
}

impl Roster {
    pub(super) fn old_format_why_for(&self, at: u32, by: &[u8; 32], has_active_sub: bool) -> String {
        #[cfg(test)]
        super::bump_why_calls();
        match self.lookup(&Fpr(*by)) {
            None => format!(
                "名册第 {at} 条是 v2.2 的格式（prev 是上一条的条目哈希），签名者是恢复密钥：名册多半确实是 v2.2 的，\
                 要重新建名册、所有成员重新配对（不要用恢复密钥强行解除，否则 v2.2 第 2 条起的吊销、换钥都会丢失）；\
                 确认不是 v2.2 名册时，用当前恢复密钥按当前名册头（n ≥ 2）签一条条目生效即可解除（n = 1 或别的成员签的条目不解除）"
            ),
            Some(m) if !m.is_revoked() => {
                let who = format!("{}（{}）", m.member.cid, m.fpr.short());
                format!(
                    "名册第 {at} 条是 v2.2 的格式（prev 是上一条的条目哈希），签名者是 {who}。名册确实是 v2.2 的：\
                     要重新建名册、所有成员重新配对；不是的话签名者多半失守了：用当前恢复密钥按当前名册头（n ≥ 2）吊销它，\
                     恢复密钥的这一条生效就解除冻结（n = 1 或别的成员签的条目不解除）"
                )
            }
            Some(m) => {
                let who = format!("{}（{}）", m.member.cid, m.fpr.short());
                if has_active_sub {
                    format!(
                        "名册第 {at} 条是 v2.2 的格式（prev 是上一条的条目哈希），签名者是 {who}（之后已吊销，但它的 add 子树里还有在册成员）：\
                         名册确实是 v2.2 的就重新建名册；不是的话用当前恢复密钥按当前名册头（n ≥ 2）对它连带吊销，或执行 pa recover rotate 换恢复密钥，\
                         生效即解除冻结（n = 1 或别的成员签的条目不解除）"
                    )
                } else {
                    format!(
                        "名册第 {at} 条是 v2.2 的格式（prev 是上一条的条目哈希），签名者是 {who}（之后已吊销，再对它执行 revoke 会因目标已吊销失败）：\
                         名册确实是 v2.2 的就重新建名册；不是的话用当前恢复密钥按当前名册头（n ≥ 2）执行 pa recover rotate 换恢复密钥（或用恢复密钥加成员），\
                         生效即解除冻结（n = 1 或别的成员签的条目不解除）"
                    )
                }
            }
        }
    }
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Rule::GenesisNotFirst => f.write_str("只有第 0 条能是创世"),
            Rule::Member(e) => write!(f, "成员记录不合法：{e}"),
            Rule::GenesisNotDevice => f.write_str("创世成员必须是 device"),
            Rule::RecoveryPub(e) => write!(f, "恢复公钥不合法：{e}"),
            Rule::GenesisBy => f.write_str("创世的 by 必须是创世成员"),
            Rule::GenesisSigs => f.write_str("创世签名不对"),
            Rule::KeyAdded => f.write_str("这把钥匙加过了（吊销过的也不能再加）"),
            Rule::KidCollision => f.write_str("kid 和已加过的成员撞了"),
            Rule::CidTaken(c) => write!(f, "cid {c:?} 已有在册成员"),
            Rule::TargetUnknown => f.write_str("吊销目标不在名册里"),
            Rule::TargetRevoked => f.write_str("吊销目标已经吊销了（要一起吊销的成员也都不在册了）"),
            Rule::RecoveryFlags => f.write_str("吊销的 flags 不对"),
            Rule::DeviceFlags => f.write_str("device 吊销不能带 flags"),
            Rule::DeviceRevokesDevice => f.write_str("device 只能吊销 node、web 和它自己；吊销别的 device 要用恢复密钥"),
            Rule::RotateNotRecovery => f.write_str("换恢复密钥必须由当前恢复密钥签"),
            Rule::RotateSame => f.write_str("新恢复公钥和当前的一样"),
            Rule::RotateNewSig => f.write_str("新恢复密钥的签名不对"),
            Rule::InvalidPid(p) => write!(f, "pid {p:?} 不合法"),
            Rule::PidTaken(p) => write!(f, "pid {p:?} 已使用过（吊销后也不能复用）"),
            Rule::InvalidHubRecord(d) => write!(f, "Hub 记录不合法：{d}"),
            Rule::DuplicateHubId(id) => write!(f, "Hub 清单中 hub_id {id:?} 重复"),
            Rule::UnknownHub(id) => write!(f, "信箱目标 hub_id {id:?} 不在当前清单中"),
            Rule::InvalidMailboxHome => f.write_str("信箱 home 或代数不合法"),
            Rule::KeyReuse => f.write_str("公钥已在网内使用过，禁止复用"),
            Rule::CidOwnedByOther(c) => write!(f, "cid {c:?} 曾归属他人，禁止跨人复用"),
            Rule::BadSigRoles => f.write_str("签名块角色或签名者权限不符合该操作"),
            Rule::CrossPerson => f.write_str("禁止跨人操作"),
            Rule::RotateNotSinglePerson => f.write_str("组密钥与人密钥不是同一把，不能用单人网 rotate"),
            Rule::InvalidUpgrade => f.write_str("upgrade 声明的 op 列表不合法"),
            Rule::BaseTooEarly => f.write_str("优先条目基准早于上一条同级/组级条目"),
            Rule::SoftLimit => f.write_str("名册已达软上限，拒绝 device 签的增长类条目"),
            Rule::HardLimit => f.write_str("名册已达硬上限"),
        }
    }
}

impl fmt::Display for RosterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RosterError::Malformed => f.write_str("不是合法的名册条目"),
            RosterError::Stale(Stale::AlreadyApplied) => f.write_str("名册条目序号不是下一条（这一条已经生效过）"),
            RosterError::Stale(Stale::Dead) => f.write_str("名册条目序号不是下一条（这条恢复密钥条目之前判过不成立）"),
            RosterError::Stale(Stale::WrongN { got, want }) => write!(f, "名册条目序号不是下一条（第 {got} 条，应为第 {want} 条）"),
            RosterError::FirstNotGenesis => f.write_str("第 0 条必须是创世"),
            RosterError::NotPinnedGenesis => f.write_str("不是钉住的那个创世"),
            RosterError::PrevMismatch => f.write_str("prev 和上一条的名册头对不上"),
            RosterError::OldFormat => {
                f.write_str("名册是 v2.2 的格式（prev 是上一条的条目哈希），v2.3 起改成累积哈希、不兼容：要重新建名册、所有成员重新配对")
            }
            RosterError::SigCount { op, need, got } => write!(f, "{op} 需要 {need} 个签名，有 {got} 个"),
            RosterError::BadSigner => f.write_str("签名者不是在册 device，也不是恢复密钥"),
            RosterError::BadSignature => f.write_str("名册条目签名不对"),
            RosterError::Rule(r) => write!(f, "{r}"),
            RosterError::Dead(r) => write!(f, "{r}（这条恢复密钥条目作废了）"),
            RosterError::NoGenesis => f.write_str("名册还没有创世"),
            RosterError::BaseUnknown => f.write_str("基准名册头不在本地名册里"),
            RosterError::UndeclaredOp(op) => write!(f, "未声明的 PAR2 扩展操作 op={op}（忽略）"),
            RosterError::UpgradeRequired(op) => write!(f, "已声明但本机未实现的 PAR2 操作 op={op}（请升级客户端）"),
        }
    }
}

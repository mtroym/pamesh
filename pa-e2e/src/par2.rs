//! PAR2 名册容器、M1 基础操作（1–7）、`upgrade` 门控与 M2 操作（16–19）及人层状态（`docs/specs/e2e.md` §2.2、§3.1）。
//!
//! 容器布局：
//! `"PAR2" ‖ u8 ver=1 ‖ u32 n ‖ [32] prev ‖ u16 op ‖ i64 ts_ms ‖ u32 body_len ‖ body`
//! `‖ u8 nsig ‖ nsig × ( u8 role ‖ u8 slot ‖ [32] signer_fpr ‖ [64] sig )`。
//! 被签内容：`"pa/roster/v2" ‖ 0x00 ‖ raw[..body_end] ‖ role ‖ slot ‖ signer_fpr`。
//!
//! 子模块分工：
//! - `records`：基础记录与签名块数据结构（`SigRole`/`Par2Sig`/`MailboxHome`/`HubRecord`/`PersonRecord`/`PersonRec`/`Par2Member`/`SetHomeTarget`/`UpgradeHold`）；
//! - `codec`：操作号、`Par2Body` 编解码与容器解析/签发/验签原语；
//! - `rules`：验签、两级优先与基准、`upgrade` 门控与 M1/M2 操作规则校验；
//! - `commit`：状态提交（`commit_par2`）与升级冻结记录；
//! - `builders`：`Roster` 上的 PAR2 条目构造器。

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::keys::{Fpr, NetGenesis, RecoveryKey};
use crate::roster::{Entry, EntryBody, Roster};

mod builders;
mod codec;
mod commit;
mod records;
mod rules;

pub use codec::{Par2Body, Par2Key, Par2Op};
pub(crate) use codec::{Par2Data, parse_par2};
pub use records::{HubRecord, MailboxHome, Par2Member, Par2Sig, PersonRec, PersonRecord, SetHomeTarget, SigRole, UpgradeHold};

pub(crate) const PAR2_MAGIC: &[u8; 4] = b"PAR2";
pub(crate) const PAR2_VER: u8 = 1;
pub(crate) const LABEL_ROSTER_V2: &str = "pa/roster/v2";
pub(crate) const LABEL_RHASH_V2: &str = "pa/rhash/v2";
pub(crate) const LABEL_RACC_V2: &str = "pa/racc/v2";

/// PAR2 条数软上限：达到后拒绝 device 签的增长类条目（`add`、`set_home`），`revoke` 与组/人密钥签的照收。
pub const PAR2_SOFT_LIMIT: u32 = 4096;
/// PAR2 条数硬上限：达到后不再接受任何新条目。
pub const PAR2_HARD_LIMIT: u32 = 16384;

/// M1 基础操作号集合（1–7）。
pub const OP_GENESIS: u16 = 1;
pub const OP_ADD: u16 = 2;
pub const OP_REVOKE: u16 = 3;
pub const OP_ROTATE: u16 = 4;
pub const OP_HUBS: u16 = 5;
pub const OP_SET_HOME: u16 = 6;
pub const OP_UPGRADE: u16 = 7;

/// M2 操作号集合（16–19，受 `upgrade` 门控）。
pub const OP_PERSON_ADD: u16 = 16;
pub const OP_PERSON_REVOKE: u16 = 17;
pub const OP_PERSON_ROTATE: u16 = 18;
pub const OP_GROUP_ROTATE: u16 = 19;

pub(crate) fn is_base_op(op: u16) -> bool {
    (OP_GENESIS..=OP_UPGRADE).contains(&op)
}

pub(crate) fn m1_ops() -> BTreeSet<u16> {
    (OP_GENESIS..=OP_UPGRADE).collect()
}

pub(crate) fn m2_ops() -> BTreeSet<u16> {
    let mut s = m1_ops();
    s.extend([OP_PERSON_ADD, OP_PERSON_REVOKE, OP_PERSON_ROTATE, OP_GROUP_ROTATE]);
    s
}

/// 名册内部维护的 PAR2 状态。
#[derive(Clone, Debug)]
pub(crate) struct Par2State {
    pub(crate) group_pub: [u8; 32],
    pub(crate) group_id: [u8; 32],
    pub(crate) last_group: u32,
    pub(crate) persons: BTreeMap<String, PersonRec>,
    pub(crate) person_by_kfpr: HashMap<[u8; 32], String>,
    pub(crate) member_owner: HashMap<Fpr, String>,
    pub(crate) cid_owner: HashMap<String, String>,
    pub(crate) member_home: HashMap<Fpr, MailboxHome>,
    pub(crate) used_pubkeys: HashSet<[u8; 32]>,
    pub(crate) genesis_home: HubRecord,
    pub(crate) effective_home: HubRecord,
    pub(crate) ordinary_hubs: Vec<HubRecord>,
    pub(crate) declared_ops: BTreeMap<u16, (String, String)>,
    pub(crate) supported_ops: BTreeSet<u16>,
    pub(crate) upgrade_hold: Option<UpgradeHold>,
}

impl Par2State {
    pub(super) fn has_hub(&self, hub_id: &str) -> bool {
        hub_id.is_empty() || hub_id == self.genesis_home.hub_id || self.ordinary_hubs.iter().any(|h| h.hub_id == hub_id)
    }

    pub(super) fn active_person_by_kfpr(&self, fpr: &[u8; 32]) -> Option<&PersonRec> {
        let pid = self.person_by_kfpr.get(fpr)?;
        let p = self.persons.get(pid)?;
        (!p.is_revoked()).then_some(p)
    }

    pub(super) fn group_person_pid(&self) -> Option<String> {
        let pid = self.person_by_kfpr.get(&self.group_id)?;
        let p = self.persons.get(pid)?;
        (!p.is_revoked() && p.pub_key == self.group_pub).then(|| pid.clone())
    }
}

impl Roster {
    /// 创建一个同时启用 M2 操作规则（16–19，仍受 `upgrade` 门控）的名册。
    pub fn with_m2_ops(pinned: [u8; 32]) -> Roster {
        let mut r = Roster::new(pinned);
        r.enable_m2_ops = true;
        r
    }

    /// 是否已应用 PAR2 创世。
    pub fn is_par2(&self) -> bool {
        self.par2.is_some()
    }

    /// 网络创世哈希封装（供 `pa/hub-auth/v2` 与会话前缀使用）。
    pub fn net_genesis(&self) -> NetGenesis {
        NetGenesis(self.genesis())
    }

    /// 当前生效的名册 home Hub 记录（PAR1 返回 `None`；PAR2 优先返回 `hubs` 中对 home 的路由更新）。
    pub fn home(&self) -> Option<&HubRecord> {
        self.par2.as_ref().map(|p| &p.effective_home)
    }

    /// 当前清单中的全部 Hub（名册 home 在首位，随后是 `hubs` 条目里的普通 Hub；PAR1 返回空）。
    pub fn hubs(&self) -> Vec<HubRecord> {
        let Some(p) = &self.par2 else { return Vec::new() };
        let mut out = Vec::with_capacity(1 + p.ordinary_hubs.len());
        out.push(p.effective_home.clone());
        out.extend(p.ordinary_hubs.iter().cloned());
        out
    }

    /// 普通 Hub 列表（不含 home；PAR1 返回空）。
    pub fn ordinary_hubs(&self) -> &[HubRecord] {
        self.par2.as_ref().map_or(&[], |p| &p.ordinary_hubs)
    }

    /// 按 `pid` 查人记录（含已吊销）。
    pub fn person(&self, pid: &str) -> Option<&PersonRec> {
        self.par2.as_ref().and_then(|p| p.persons.get(pid))
    }

    /// 名册里的所有人记录（含已吊销）。
    pub fn persons(&self) -> Vec<&PersonRec> {
        self.par2.as_ref().map_or_else(Vec::new, |p| p.persons.values().collect())
    }

    /// 成员所属的人 `pid`（PAR1 返回 `None`）。
    pub fn member_owner(&self, fpr: &Fpr) -> Option<&str> {
        self.par2.as_ref().and_then(|p| p.member_owner.get(fpr).map(String::as_str))
    }

    /// 某 `cid` 历史归属的人 `pid`（防止跨人复用）。
    pub fn cid_owner(&self, cid: &str) -> Option<&str> {
        self.par2.as_ref().and_then(|p| p.cid_owner.get(cid).map(String::as_str))
    }

    /// 节点的信箱 home（含有效 hub_id 退回名册 home 的解析）。
    pub fn member_mailbox_home(&self, fpr: &Fpr) -> Option<&MailboxHome> {
        self.par2.as_ref().and_then(|p| p.member_home.get(fpr))
    }

    /// 解析节点或人的有效信箱 Hub（若记录的 `hub_id` 不在当前清单中，退回名册 home）。
    pub fn effective_mailbox_hub<'a>(&'a self, home: &'a MailboxHome) -> Option<&'a HubRecord> {
        let p = self.par2.as_ref()?;
        if home.hub_id.is_empty() || home.hub_id == p.genesis_home.hub_id {
            return Some(&p.effective_home);
        }
        p.ordinary_hubs.iter().find(|h| h.hub_id == home.hub_id).or(Some(&p.effective_home))
    }

    /// 人的 `d/<pid>` 信箱 home。
    pub fn person_mailbox_home(&self, pid: &str) -> Option<&MailboxHome> {
        self.person(pid).map(|p| &p.home)
    }

    /// 遇到已声明但本机未实现的新 op 时的升级冻结信息。
    pub fn upgrade_required(&self) -> Option<&UpgradeHold> {
        self.par2.as_ref().and_then(|p| p.upgrade_hold.as_ref())
    }

    /// 已由 `upgrade` 声明的非基础操作号集合。
    pub fn declared_ops(&self) -> BTreeSet<u16> {
        self.par2.as_ref().map_or_else(BTreeSet::new, |p| p.declared_ops.keys().copied().collect())
    }

    /// 当前组公钥指纹（PAR2 返回 `kfpr(group_pub)`；PAR1 返回 `recovery_id()`）。
    pub fn group_id(&self) -> [u8; 32] {
        self.par2.as_ref().map_or(self.recovery_id(), |p| p.group_id)
    }

    /// PAR2 中某个 `kfpr` 是否属于当前未吊销的在册人密钥。
    pub(crate) fn is_active_person_key(&self, kfpr_id: &[u8; 32]) -> bool {
        self.par2.as_ref().and_then(|p| p.person_by_kfpr.get(kfpr_id).and_then(|pid| p.persons.get(pid))).is_some_and(|p| !p.is_revoked())
    }

    /// 校验恢复/人密钥是否有权为该名册执行配对/自举（PAR1 验 `rfpr == recovery_id`，PAR2 验在册人密钥 `kfpr`）。
    pub(crate) fn matches_recovery_key(&self, rk: &RecoveryKey) -> bool {
        if self.is_par2() { self.is_active_person_key(&rk.kfpr()) } else { rk.rfpr() == self.recovery_id() }
    }
}

/// 仅供 `Entry` 展示 PAR1/PAR2 统一操作名用。
pub(crate) fn entry_op_name(e: &Entry) -> String {
    match e.par2_body() {
        Some(b) => b.op().to_string(),
        None => e.op().to_string(),
    }
}

/// 兼容 PAR1/PAR2 的占位 `EntryBody`（仅在 `Entry::from_par2` 构造器中填充内部字段，外部用 `par2_body()` 读 PAR2 内容）。
pub(crate) fn placeholder_body() -> EntryBody {
    EntryBody::Recovery { new_pub: [0; 32] }
}

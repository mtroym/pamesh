//! PAR2 条目构造器（创世、M1 基础操作 1–7、M2 人层与组轮换操作 16–19 及原始构造辅助）。

use crate::keys::{Fpr, Identity, KeyError, Kind, Member, RecoveryKey, valid_par2_cid, valid_pid};
use crate::roster::{Entry, FLAG_CASCADE, Head, HeadStatus, Roster, RosterError, Rule};

use super::codec::{Par2Body, Par2Key, build_par2};
use super::records::{HubRecord, MailboxHome, Par2Member, PersonRecord, SetHomeTarget, SigRole};

impl Roster {
    fn next_par2_at(&self, base: Head, body: Par2Body, ts_ms: i64, signers: &[(SigRole, u8, Par2Key<'_>)]) -> Result<Entry, RosterError> {
        if self.check_head(&base) != HeadStatus::Known {
            return Err(RosterError::BaseUnknown);
        }
        let e = build_par2(base.n + 1, base.h, ts_ms, body, signers)?;
        match self.check_par2(&e) {
            Ok(()) => Ok(e),
            Err(RosterError::Dead(r)) => Err(RosterError::Rule(r)),
            Err(err) => Err(err),
        }
    }

    /// PAR2 创世（单人网 `group_key == person_key` 时传入同一把恢复密钥，自动签角色 2 和 3 两块）。
    pub fn par2_genesis(
        pid: &str,
        dev: &Identity,
        group_key: &RecoveryKey,
        person_key: &RecoveryKey,
        home: HubRecord,
        ts_ms: i64,
    ) -> Result<Entry, RosterError> {
        if !valid_pid(pid) {
            return Err(RosterError::Rule(Rule::InvalidPid(pid.to_owned())));
        }
        if !valid_par2_cid(dev.cid()) {
            return Err(RosterError::Rule(Rule::Member(KeyError::BadCid)));
        }
        home.validate().map_err(RosterError::Rule)?;
        let person = PersonRecord { pid: pid.to_owned(), pub_key: person_key.public(), home: MailboxHome::default() };
        let member = Par2Member { member: dev.member(Kind::Device), home: MailboxHome::default() };
        let e = build_par2(
            0,
            [0; 32],
            ts_ms,
            Par2Body::Genesis { person, member, group_pub: group_key.public(), home },
            &[
                (SigRole::Member, 0, Par2Key::Member(dev)),
                (SigRole::Group, 0, Par2Key::Recovery(group_key)),
                (SigRole::Person, 0, Par2Key::Recovery(person_key)),
            ],
        )?;
        let r = Roster::new(e.hash());
        r.check_par2(&e)?;
        Ok(e)
    }

    /// PAR2 `add`：由同人的在册 device（角色 1）或人密钥（角色 3）签。
    pub fn new_par2_add(&self, signer: Par2Key<'_>, member: Member, home: MailboxHome, ts_ms: i64) -> Result<Entry, RosterError> {
        let role = match signer {
            Par2Key::Member(_) => SigRole::Member,
            Par2Key::Recovery(_) => SigRole::Person,
        };
        let base = self.head().ok_or(RosterError::NoGenesis)?;
        self.next_par2_at(base, Par2Body::Add { member: Par2Member { member, home } }, ts_ms, &[(role, 0, signer)])
    }

    /// PAR2 `revoke`：由 device（角色 1）、组密钥（角色 2）或人密钥（角色 3）签。
    pub fn new_par2_revoke(
        &self,
        role: SigRole,
        signer: Par2Key<'_>,
        target: Fpr,
        cascade: bool,
        ts_ms: i64,
    ) -> Result<Entry, RosterError> {
        let base = self.head().ok_or(RosterError::NoGenesis)?;
        self.new_par2_revoke_at(base, role, signer, target, cascade, ts_ms)
    }

    pub fn new_par2_revoke_at(
        &self,
        base: Head,
        role: SigRole,
        signer: Par2Key<'_>,
        target: Fpr,
        cascade: bool,
        ts_ms: i64,
    ) -> Result<Entry, RosterError> {
        let flags = if cascade { FLAG_CASCADE } else { 0 };
        self.next_par2_at(base, Par2Body::Revoke { target, flags }, ts_ms, &[(role, 0, signer)])
    }

    /// PAR2 单人网 `rotate`（一条同时换组、人两个角色）。
    pub fn new_par2_rotate(&self, old: &RecoveryKey, new: &RecoveryKey, ts_ms: i64) -> Result<Entry, RosterError> {
        let base = self.head().ok_or(RosterError::NoGenesis)?;
        self.next_par2_at(
            base,
            Par2Body::Rotate { new_pub: new.public() },
            ts_ms,
            &[(SigRole::Group, 0, Par2Key::Recovery(old)), (SigRole::NewKey, 0, Par2Key::Recovery(new))],
        )
    }

    /// PAR2 `hubs`（组密钥签，整份替换普通 Hub 清单，含与 home 同 `hub_id` 记录时更新 home 路由）。
    pub fn new_par2_hubs(&self, group_key: &RecoveryKey, hubs: Vec<HubRecord>, ts_ms: i64) -> Result<Entry, RosterError> {
        let base = self.head().ok_or(RosterError::NoGenesis)?;
        self.new_par2_hubs_at(base, group_key, hubs, ts_ms)
    }

    pub fn new_par2_hubs_at(&self, base: Head, group_key: &RecoveryKey, hubs: Vec<HubRecord>, ts_ms: i64) -> Result<Entry, RosterError> {
        self.next_par2_at(base, Par2Body::Hubs { hubs }, ts_ms, &[(SigRole::Group, 0, Par2Key::Recovery(group_key))])
    }

    /// PAR2 `set_home`（同人在册 device 或人密钥签；node/web/组不能签）。
    pub fn new_par2_set_home(
        &self,
        signer: Par2Key<'_>,
        target: SetHomeTarget,
        hub_id: String,
        generation: u16,
        ts_ms: i64,
    ) -> Result<Entry, RosterError> {
        let role = match signer {
            Par2Key::Member(_) => SigRole::Member,
            Par2Key::Recovery(_) => SigRole::Person,
        };
        let base = self.head().ok_or(RosterError::NoGenesis)?;
        self.next_par2_at(base, Par2Body::SetHome { target, hub_id, generation }, ts_ms, &[(role, 0, signer)])
    }

    /// PAR2 `upgrade`（组密钥声明非基础 op，不能声明基础集合 1–7）。
    pub fn new_par2_upgrade(
        &self,
        group_key: &RecoveryKey,
        ops: Vec<u16>,
        min_version: String,
        desc: String,
        ts_ms: i64,
    ) -> Result<Entry, RosterError> {
        let base = self.head().ok_or(RosterError::NoGenesis)?;
        self.next_par2_at(base, Par2Body::Upgrade { ops, min_version, desc }, ts_ms, &[(SigRole::Group, 0, Par2Key::Recovery(group_key))])
    }

    /// M2 `person_add`（受 `upgrade` 门控）。
    pub fn new_par2_person_add(&self, group_key: &RecoveryKey, person: PersonRecord, ts_ms: i64) -> Result<Entry, RosterError> {
        let base = self.head().ok_or(RosterError::NoGenesis)?;
        self.next_par2_at(base, Par2Body::PersonAdd { person }, ts_ms, &[(SigRole::Group, 0, Par2Key::Recovery(group_key))])
    }

    /// M2 `person_revoke`（受 `upgrade` 门控，连带吊销其名下全部成员）。
    pub fn new_par2_person_revoke(&self, group_key: &RecoveryKey, pid: String, ts_ms: i64) -> Result<Entry, RosterError> {
        let base = self.head().ok_or(RosterError::NoGenesis)?;
        self.next_par2_at(base, Par2Body::PersonRevoke { pid }, ts_ms, &[(SigRole::Group, 0, Par2Key::Recovery(group_key))])
    }

    /// M2 `person_rotate`（受 `upgrade` 门控，旧人密钥 + 新钥匙签）。
    pub fn new_par2_person_rotate(&self, old: &RecoveryKey, new: &RecoveryKey, ts_ms: i64) -> Result<Entry, RosterError> {
        let base = self.head().ok_or(RosterError::NoGenesis)?;
        self.next_par2_at(
            base,
            Par2Body::PersonRotate { new_pub: new.public() },
            ts_ms,
            &[(SigRole::Person, 0, Par2Key::Recovery(old)), (SigRole::NewKey, 0, Par2Key::Recovery(new))],
        )
    }

    /// M2 `group_rotate`（受 `upgrade` 门控，旧组密钥 + 新钥匙签）。
    pub fn new_par2_group_rotate(&self, old: &RecoveryKey, new: &RecoveryKey, ts_ms: i64) -> Result<Entry, RosterError> {
        let base = self.head().ok_or(RosterError::NoGenesis)?;
        self.next_par2_at(
            base,
            Par2Body::GroupRotate { new_pub: new.public() },
            ts_ms,
            &[(SigRole::Group, 0, Par2Key::Recovery(old)), (SigRole::NewKey, 0, Par2Key::Recovery(new))],
        )
    }

    /// 构造一条任意非基础 op 条目并校验线格式边界（用于测试 `upgrade` 门控与未知 op 行为）。
    pub fn try_build_par2_raw(
        &self,
        base: Head,
        op: u16,
        body: Vec<u8>,
        ts_ms: i64,
        signers: &[(SigRole, u8, Par2Key<'_>)],
    ) -> Result<Entry, RosterError> {
        build_par2(base.n + 1, base.h, ts_ms, Par2Body::Unknown { op, raw: body }, signers)
    }

    /// 构造一条任意非基础 op 条目（供测试构造已知结构合法的原始签名样本）。
    #[doc(hidden)]
    pub fn build_par2_raw(&self, base: Head, op: u16, body: Vec<u8>, ts_ms: i64, signers: &[(SigRole, u8, Par2Key<'_>)]) -> Entry {
        self.try_build_par2_raw(base, op, body, ts_ms, signers).expect("build_par2_raw 测试载荷不合法")
    }
}

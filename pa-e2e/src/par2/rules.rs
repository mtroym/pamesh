//! PAR2 条目验签、两级优先与基准校验、`upgrade` 门控与 M1/M2 操作规则校验（`docs/specs/e2e.md` §2.2、§3.1）。

use std::collections::HashSet;

use crate::keys::{Fpr, KeyError, Kind, check_sig_pub, kfpr, valid_par2_cid, valid_pid};
use crate::roster::{Entry, FLAG_CASCADE, Roster, RosterError, Rule, Stale};

use super::codec::{Par2Body, Par2Data, verify_par2_sig};
use super::records::{Par2Sig, PersonRec, SetHomeTarget, SigRole};
use super::{OP_GENESIS, PAR2_HARD_LIMIT, PAR2_SOFT_LIMIT, Par2State, is_base_op};

#[derive(Clone, Debug)]
enum SignerLevel {
    Member { fpr: Fpr, owner_pid: String },
    Group,
    Person { pid: String },
}

fn check_roles(sigs: &[Par2Sig], want: &[(SigRole, u8)]) -> bool {
    sigs.len() == want.len() && sigs.iter().zip(want).all(|(s, &(r, sl))| s.role == r && s.slot == sl)
}

impl Roster {
    pub(crate) fn check_par2(&self, e: &Entry) -> Result<(), RosterError> {
        let d = e.par2_data().expect("PAR2 条目必含 Par2Data");
        let n = self.len();
        if self.pos_contains(&e.hash()) {
            return Err(RosterError::Stale(Stale::AlreadyApplied));
        }
        if self.is_dead(&e.hash()) {
            return Err(RosterError::Stale(Stale::Dead));
        }
        if n >= PAR2_HARD_LIMIT {
            return Err(RosterError::Rule(Rule::HardLimit));
        }
        if n == 0 {
            if d.op != OP_GENESIS || e.n() != 0 || e.prev() != [0; 32] {
                return Err(RosterError::FirstNotGenesis);
            }
            if e.hash() != self.genesis() {
                return Err(RosterError::NotPinnedGenesis);
            }
            return self.check_par2_genesis(e, d);
        }
        let Some(p2) = &self.par2 else {
            return Err(RosterError::Malformed);
        };
        // 触发升级冻结后停机，不再继续应用任何后续条目（防止与新客户端分叉）
        if let Some(uh) = &p2.upgrade_hold {
            return Err(RosterError::UpgradeRequired(uh.op));
        }
        let prefix = e.signed_bytes();
        // 先核对主签名者与所有签名块的密码学有效性（通用检查）
        let level = self.verify_par2_universal(p2, d, prefix)?;
        // 核对序号、prev、两级基准与优先权
        let priority_eligible = matches!(level, SignerLevel::Group | SignerLevel::Person { .. });
        let baseline = match &level {
            SignerLevel::Member { .. } => n,
            SignerLevel::Group => p2.last_group,
            SignerLevel::Person { pid } => p2.last_group.max(p2.persons[pid].last_pos),
        };
        if e.n() == n {
            if e.prev() != self.acc_at(n - 1).expect("n > 0") {
                return Err(RosterError::PrevMismatch);
            }
        } else if priority_eligible && e.n() > 0 && e.n() < n && self.acc_at(e.n() - 1) == Some(e.prev()) {
            if e.n() <= baseline {
                return Err(RosterError::Dead(Rule::BaseTooEarly));
            }
        } else {
            return Err(RosterError::Stale(Stale::WrongN { got: e.n(), want: n }));
        }
        // 非基础 op 走 upgrade 门控（`docs/specs/e2e.md` §2.2）
        if !is_base_op(d.op) {
            if !p2.declared_ops.contains_key(&d.op) {
                return Err(RosterError::UndeclaredOp(d.op));
            }
            if !p2.supported_ops.contains(&d.op) {
                return Err(RosterError::UpgradeRequired(d.op));
            }
        }
        let rule_res = self.check_par2_rules(p2, e, d, &level);
        rule_res.map_err(|r| if priority_eligible { RosterError::Dead(r) } else { RosterError::Rule(r) })
    }

    fn check_par2_genesis(&self, e: &Entry, d: &Par2Data) -> Result<(), RosterError> {
        let Par2Body::Genesis { person, member, group_pub, home } = &d.body else {
            return Err(RosterError::FirstNotGenesis);
        };
        let r = || -> Result<(), Rule> {
            if !valid_pid(&person.pid) {
                return Err(Rule::InvalidPid(person.pid.clone()));
            }
            check_sig_pub(&person.pub_key).map_err(Rule::RecoveryPub)?;
            check_sig_pub(group_pub).map_err(Rule::RecoveryPub)?;
            if !valid_par2_cid(&member.member.cid) {
                return Err(Rule::Member(KeyError::BadCid));
            }
            member.member.validate().map_err(Rule::Member)?;
            if member.member.kind != Kind::Device {
                return Err(Rule::GenesisNotDevice);
            }
            if !member.home.hub_id.is_empty() || member.home.generation != 0 {
                return Err(Rule::InvalidMailboxHome);
            }
            if (!person.home.hub_id.is_empty() && person.home.hub_id != home.hub_id) || person.home.generation != 0 {
                return Err(Rule::InvalidMailboxHome);
            }
            if member.member.sig_pub == *group_pub || member.member.sig_pub == person.pub_key {
                return Err(Rule::KeyReuse);
            }
            home.validate()?;
            if !check_roles(&d.sigs, &[(SigRole::Member, 0), (SigRole::Group, 0), (SigRole::Person, 0)]) {
                return Err(Rule::GenesisSigs);
            }
            let prefix = e.signed_bytes();
            let s0 = &d.sigs[0];
            let s1 = &d.sigs[1];
            let s2 = &d.sigs[2];
            if s0.fpr != member.member.fpr().0
                || s1.fpr != kfpr(group_pub)
                || s2.fpr != kfpr(&person.pub_key)
                || !verify_par2_sig(prefix, &member.member.sig_pub, s0)
                || !verify_par2_sig(prefix, group_pub, s1)
                || !verify_par2_sig(prefix, &person.pub_key, s2)
            {
                return Err(Rule::GenesisSigs);
            }
            Ok(())
        };
        r().map_err(RosterError::Rule)
    }

    fn verify_par2_universal(&self, p2: &Par2State, d: &Par2Data, prefix: &[u8]) -> Result<SignerLevel, RosterError> {
        let mut primary: Option<SignerLevel> = None;
        for sig in &d.sigs {
            if sig.slot != 0 {
                return Err(RosterError::BadSigner);
            }
            match sig.role {
                SigRole::Member => {
                    let fpr = Fpr(sig.fpr);
                    let rec =
                        self.lookup(&fpr).filter(|r| !r.is_revoked() && r.member.kind == Kind::Device).ok_or(RosterError::BadSigner)?;
                    if !verify_par2_sig(prefix, &rec.member.sig_pub, sig) {
                        return Err(RosterError::BadSignature);
                    }
                    let owner_pid = p2.member_owner.get(&fpr).cloned().ok_or(RosterError::BadSigner)?;
                    if p2.persons.get(&owner_pid).is_none_or(PersonRec::is_revoked) {
                        return Err(RosterError::BadSigner);
                    }
                    if primary.is_none() {
                        primary = Some(SignerLevel::Member { fpr, owner_pid });
                    }
                }
                SigRole::Group => {
                    if sig.fpr != p2.group_id {
                        return Err(RosterError::BadSigner);
                    }
                    if !verify_par2_sig(prefix, &p2.group_pub, sig) {
                        return Err(RosterError::BadSignature);
                    }
                    if primary.is_none() {
                        primary = Some(SignerLevel::Group);
                    }
                }
                SigRole::Person => {
                    let prec = p2.active_person_by_kfpr(&sig.fpr).ok_or(RosterError::BadSigner)?;
                    if !verify_par2_sig(prefix, &prec.pub_key, sig) {
                        return Err(RosterError::BadSignature);
                    }
                    if primary.is_none() {
                        primary = Some(SignerLevel::Person { pid: prec.pid.clone() });
                    }
                }
                SigRole::NewKey => match &d.body {
                    Par2Body::Rotate { new_pub } | Par2Body::PersonRotate { new_pub } | Par2Body::GroupRotate { new_pub } => {
                        if check_sig_pub(new_pub).is_err() || sig.fpr != kfpr(new_pub) {
                            return Err(RosterError::BadSignature);
                        }
                        if !verify_par2_sig(prefix, new_pub, sig) {
                            return Err(RosterError::BadSignature);
                        }
                    }
                    Par2Body::Unknown { .. } => {
                        // 未来带 NewKey 的扩展 op（如新轮换）：旧客户端解不出 body 里的新公钥，
                        // 只要前面已验签通过主签名（Member/Group/Person），此处放行并交由后续 declared_ops / supported_ops 判定
                        // （未声明忽略，已声明冻结，避免新老客户端分叉）。
                        if primary.is_none() {
                            return Err(RosterError::BadSigner);
                        }
                    }
                    _ => return Err(RosterError::BadSigner),
                },
            }
        }
        primary.ok_or(RosterError::BadSigner)
    }

    fn check_par2_rules(&self, p2: &Par2State, e: &Entry, d: &Par2Data, level: &SignerLevel) -> Result<(), Rule> {
        let n = self.len();
        match &d.body {
            Par2Body::Genesis { .. } => Err(Rule::GenesisNotFirst),
            Par2Body::Add { member } => {
                let owner_pid = match level {
                    SignerLevel::Member { fpr, owner_pid } => {
                        if !check_roles(&d.sigs, &[(SigRole::Member, 0)]) {
                            return Err(Rule::BadSigRoles);
                        }
                        if self.lookup(fpr).is_none_or(|r| r.member.kind != Kind::Device) {
                            return Err(Rule::BadSigRoles);
                        }
                        if n >= PAR2_SOFT_LIMIT {
                            return Err(Rule::SoftLimit);
                        }
                        owner_pid.as_str()
                    }
                    SignerLevel::Person { pid } => {
                        if !check_roles(&d.sigs, &[(SigRole::Person, 0)]) {
                            return Err(Rule::BadSigRoles);
                        }
                        pid.as_str()
                    }
                    SignerLevel::Group => return Err(Rule::BadSigRoles),
                };
                if !valid_par2_cid(&member.member.cid) {
                    return Err(Rule::Member(KeyError::BadCid));
                }
                member.member.validate().map_err(Rule::Member)?;
                if member.member.kind == Kind::Node {
                    if member.home.generation != 0 || !p2.has_hub(&member.home.hub_id) {
                        return Err(Rule::InvalidMailboxHome);
                    }
                } else if !member.home.hub_id.is_empty() || member.home.generation != 0 {
                    return Err(Rule::InvalidMailboxHome);
                }
                let f = member.member.fpr();
                if self.lookup(&f).is_some() {
                    return Err(Rule::KeyAdded);
                }
                if p2.used_pubkeys.contains(&member.member.sig_pub) {
                    return Err(Rule::KeyReuse);
                }
                if self.has_kid(&f.kid()) {
                    return Err(Rule::KidCollision);
                }
                if self.has_active_cid(&member.member.cid) {
                    return Err(Rule::CidTaken(member.member.cid.clone()));
                }
                if let Some(prev_owner) = p2.cid_owner.get(&member.member.cid)
                    && prev_owner != owner_pid
                {
                    return Err(Rule::CidOwnedByOther(member.member.cid.clone()));
                }
                Ok(())
            }
            Par2Body::Revoke { target, flags } => {
                let t = self.lookup(target).ok_or(Rule::TargetUnknown)?;
                let target_owner = p2.member_owner.get(target).map(String::as_str);
                let by_priority = match level {
                    SignerLevel::Member { fpr, owner_pid } => {
                        if !check_roles(&d.sigs, &[(SigRole::Member, 0)]) {
                            return Err(Rule::BadSigRoles);
                        }
                        if self.lookup(fpr).is_none_or(|r| r.member.kind != Kind::Device) {
                            return Err(Rule::BadSigRoles);
                        }
                        if *flags != 0 {
                            return Err(Rule::DeviceFlags);
                        }
                        if target_owner != Some(owner_pid.as_str()) {
                            return Err(Rule::CrossPerson);
                        }
                        if t.member.kind == Kind::Device && target != fpr {
                            return Err(Rule::DeviceRevokesDevice);
                        }
                        false
                    }
                    SignerLevel::Person { pid } => {
                        if !check_roles(&d.sigs, &[(SigRole::Person, 0)]) {
                            return Err(Rule::BadSigRoles);
                        }
                        if flags & !FLAG_CASCADE != 0 {
                            return Err(Rule::RecoveryFlags);
                        }
                        if target_owner != Some(pid.as_str()) {
                            return Err(Rule::CrossPerson);
                        }
                        true
                    }
                    SignerLevel::Group => {
                        if !check_roles(&d.sigs, &[(SigRole::Group, 0)]) {
                            return Err(Rule::BadSigRoles);
                        }
                        if flags & !FLAG_CASCADE != 0 {
                            return Err(Rule::RecoveryFlags);
                        }
                        true
                    }
                };
                if t.is_revoked()
                    && !self
                        .also_revoked_pub(e.n(), target, *flags, by_priority)
                        .iter()
                        .any(|f| self.lookup(f).is_some_and(|r| !r.is_revoked()))
                {
                    return Err(Rule::TargetRevoked);
                }
                Ok(())
            }
            Par2Body::Rotate { new_pub } => {
                if !matches!(level, SignerLevel::Group) || !check_roles(&d.sigs, &[(SigRole::Group, 0), (SigRole::NewKey, 0)]) {
                    return Err(Rule::RotateNotRecovery);
                }
                if p2.group_person_pid().is_none() {
                    return Err(Rule::RotateNotSinglePerson);
                }
                check_sig_pub(new_pub).map_err(Rule::RecoveryPub)?;
                if *new_pub == p2.group_pub {
                    return Err(Rule::RotateSame);
                }
                if p2.used_pubkeys.contains(new_pub) {
                    return Err(Rule::KeyReuse);
                }
                Ok(())
            }
            Par2Body::Hubs { hubs } => {
                if !matches!(level, SignerLevel::Group) || !check_roles(&d.sigs, &[(SigRole::Group, 0)]) {
                    return Err(Rule::BadSigRoles);
                }
                let mut seen = HashSet::new();
                for h in hubs {
                    h.validate()?;
                    if !seen.insert(h.hub_id.as_str()) {
                        return Err(Rule::DuplicateHubId(h.hub_id.clone()));
                    }
                }
                Ok(())
            }
            Par2Body::SetHome { target, hub_id, generation } => {
                let signer_pid = match level {
                    SignerLevel::Member { fpr, owner_pid } => {
                        if !check_roles(&d.sigs, &[(SigRole::Member, 0)]) {
                            return Err(Rule::BadSigRoles);
                        }
                        if self.lookup(fpr).is_none_or(|r| r.member.kind != Kind::Device) {
                            return Err(Rule::BadSigRoles);
                        }
                        if n >= PAR2_SOFT_LIMIT {
                            return Err(Rule::SoftLimit);
                        }
                        owner_pid.as_str()
                    }
                    SignerLevel::Person { pid } => {
                        if !check_roles(&d.sigs, &[(SigRole::Person, 0)]) {
                            return Err(Rule::BadSigRoles);
                        }
                        pid.as_str()
                    }
                    SignerLevel::Group => return Err(Rule::BadSigRoles),
                };
                if !p2.has_hub(hub_id) {
                    return Err(Rule::UnknownHub(hub_id.clone()));
                }
                match target {
                    SetHomeTarget::Node(fpr) => {
                        let rec = self.lookup(fpr).ok_or(Rule::TargetUnknown)?;
                        if rec.is_revoked() || rec.member.kind != Kind::Node {
                            return Err(Rule::InvalidMailboxHome);
                        }
                        if p2.member_owner.get(fpr).map(String::as_str) != Some(signer_pid) {
                            return Err(Rule::CrossPerson);
                        }
                        let cur: u16 = p2.member_home.get(fpr).map_or(0, |h| h.generation);
                        let want = cur.checked_add(1).ok_or(Rule::InvalidMailboxHome)?;
                        if *generation != want {
                            return Err(Rule::InvalidMailboxHome);
                        }
                    }
                    SetHomeTarget::Person(pid) => {
                        let prec = p2.persons.get(pid).ok_or(Rule::TargetUnknown)?;
                        if prec.is_revoked() {
                            return Err(Rule::TargetRevoked);
                        }
                        if pid != signer_pid {
                            return Err(Rule::CrossPerson);
                        }
                        let want = prec.home.generation.checked_add(1).ok_or(Rule::InvalidMailboxHome)?;
                        if *generation != want {
                            return Err(Rule::InvalidMailboxHome);
                        }
                    }
                }
                Ok(())
            }
            Par2Body::Upgrade { ops, .. } => {
                if !matches!(level, SignerLevel::Group) || !check_roles(&d.sigs, &[(SigRole::Group, 0)]) {
                    return Err(Rule::BadSigRoles);
                }
                if ops.is_empty() || ops.iter().any(|&op| is_base_op(op)) {
                    return Err(Rule::InvalidUpgrade);
                }
                Ok(())
            }
            Par2Body::PersonAdd { person } => {
                if !matches!(level, SignerLevel::Group) || !check_roles(&d.sigs, &[(SigRole::Group, 0)]) {
                    return Err(Rule::BadSigRoles);
                }
                if !valid_pid(&person.pid) {
                    return Err(Rule::InvalidPid(person.pid.clone()));
                }
                if p2.persons.contains_key(&person.pid) {
                    return Err(Rule::PidTaken(person.pid.clone()));
                }
                check_sig_pub(&person.pub_key).map_err(Rule::RecoveryPub)?;
                if p2.used_pubkeys.contains(&person.pub_key) {
                    return Err(Rule::KeyReuse);
                }
                if person.home.generation != 0 || !p2.has_hub(&person.home.hub_id) {
                    return Err(Rule::InvalidMailboxHome);
                }
                Ok(())
            }
            Par2Body::PersonRevoke { pid } => {
                if !matches!(level, SignerLevel::Group) || !check_roles(&d.sigs, &[(SigRole::Group, 0)]) {
                    return Err(Rule::BadSigRoles);
                }
                let prec = p2.persons.get(pid).ok_or(Rule::TargetUnknown)?;
                if prec.is_revoked() {
                    return Err(Rule::TargetRevoked);
                }
                Ok(())
            }
            Par2Body::PersonRotate { new_pub } => {
                if !matches!(level, SignerLevel::Person { .. }) || !check_roles(&d.sigs, &[(SigRole::Person, 0), (SigRole::NewKey, 0)]) {
                    return Err(Rule::BadSigRoles);
                }
                check_sig_pub(new_pub).map_err(Rule::RecoveryPub)?;
                if p2.used_pubkeys.contains(new_pub) {
                    return Err(Rule::KeyReuse);
                }
                Ok(())
            }
            Par2Body::GroupRotate { new_pub } => {
                if !matches!(level, SignerLevel::Group) || !check_roles(&d.sigs, &[(SigRole::Group, 0), (SigRole::NewKey, 0)]) {
                    return Err(Rule::BadSigRoles);
                }
                check_sig_pub(new_pub).map_err(Rule::RecoveryPub)?;
                if p2.used_pubkeys.contains(new_pub) {
                    return Err(Rule::KeyReuse);
                }
                Ok(())
            }
            Par2Body::Unknown { .. } => Err(Rule::InvalidUpgrade),
        }
    }
}

//! PAR2 状态提交（`commit_par2`）与升级冻结记录（`record_upgrade_hold`）。

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::keys::{Fpr, Kind, kfpr};
use crate::roster::{AddedBy, Change, Entry, Roster};

use super::codec::Par2Body;
use super::records::{MailboxHome, PersonRec, SetHomeTarget, SigRole, UpgradeHold};
use super::{Par2State, m1_ops, m2_ops};

impl Roster {
    pub(crate) fn record_upgrade_hold(&mut self, op: u16) {
        if let Some(p2) = &mut self.par2
            && p2.upgrade_hold.is_none()
            && let Some((min_version, desc)) = p2.declared_ops.get(&op).cloned()
        {
            let why = if desc.is_empty() {
                format!("这张网已升级使用新操作 op={op}，请升级客户端到 {min_version} 以上")
            } else {
                format!("这张网已升级使用新操作 op={op}（{desc}），请升级客户端到 {min_version} 以上")
            };
            p2.upgrade_hold = Some(UpgradeHold { op, min_version, desc, why });
        }
    }

    pub(crate) fn commit_par2(&mut self, e: Entry) -> Change {
        let n = self.len();
        let d = e.par2_data().expect("PAR2 条目必含 Par2Data").clone();
        let mut added = None;
        let mut revoked = Vec::new();
        let primary_sig = d.sigs[0].clone();
        match &d.body {
            Par2Body::Genesis { person, member, group_pub, home } => {
                let rec = self.insert_member_raw(member.member.clone(), AddedBy::Genesis, n);
                let gid = kfpr(group_pub);
                let pkfpr = kfpr(&person.pub_key);
                let mut persons = BTreeMap::new();
                persons.insert(
                    person.pid.clone(),
                    PersonRec {
                        pid: person.pid.clone(),
                        pub_key: person.pub_key,
                        kfpr: pkfpr,
                        home: person.home.clone(),
                        added_at: n,
                        revoked_at: None,
                        last_pos: n,
                    },
                );
                let mut person_by_kfpr = HashMap::new();
                person_by_kfpr.insert(pkfpr, person.pid.clone());
                let mut member_owner = HashMap::new();
                member_owner.insert(rec.fpr, person.pid.clone());
                let mut cid_owner = HashMap::new();
                cid_owner.insert(rec.member.cid.clone(), person.pid.clone());
                let mut used_pubkeys = HashSet::new();
                used_pubkeys.insert(*group_pub);
                used_pubkeys.insert(person.pub_key);
                used_pubkeys.insert(rec.member.sig_pub);
                let supported_ops = if self.enable_m2_ops { m2_ops() } else { m1_ops() };
                self.set_recovery_key(*group_pub, gid);
                self.par2 = Some(Par2State {
                    group_pub: *group_pub,
                    group_id: gid,
                    last_group: n,
                    persons,
                    person_by_kfpr,
                    member_owner,
                    cid_owner,
                    member_home: HashMap::new(),
                    used_pubkeys,
                    genesis_home: home.clone(),
                    effective_home: home.clone(),
                    ordinary_hubs: Vec::new(),
                    declared_ops: BTreeMap::new(),
                    supported_ops,
                    upgrade_hold: None,
                });
                added = Some(rec);
            }
            Par2Body::Add { member } => {
                let (by, owner_pid) = {
                    let p2 = self.par2.as_ref().expect("已有 PAR2 状态");
                    match primary_sig.role {
                        SigRole::Member => {
                            let f = Fpr(primary_sig.fpr);
                            (AddedBy::Member(f), p2.member_owner[&f].clone())
                        }
                        SigRole::Person => {
                            let pid = p2.person_by_kfpr[&primary_sig.fpr].clone();
                            (AddedBy::Recovery(primary_sig.fpr), pid)
                        }
                        _ => unreachable!("已校验过签名角色"),
                    }
                };
                let rec = self.insert_member_raw(member.member.clone(), by, n);
                let p2 = self.par2.as_mut().expect("已有 PAR2 状态");
                p2.used_pubkeys.insert(rec.member.sig_pub);
                p2.member_owner.insert(rec.fpr, owner_pid.clone());
                p2.cid_owner.insert(rec.member.cid.clone(), owner_pid.clone());
                if rec.member.kind == Kind::Node {
                    p2.member_home.insert(rec.fpr, member.home.clone());
                }
                if primary_sig.role == SigRole::Person {
                    p2.persons.get_mut(&owner_pid).expect("人在册").last_pos = n;
                }
                added = Some(rec);
            }
            Par2Body::Revoke { target, flags } => {
                let by_priority = matches!(primary_sig.role, SigRole::Group | SigRole::Person);
                let also = self.also_revoked_pub(e.n(), target, *flags, by_priority);
                for f in std::iter::once(*target).chain(also) {
                    if self.mark_revoked_raw(&f, n) {
                        revoked.push(f);
                    }
                }
                let p2 = self.par2.as_mut().expect("已有 PAR2 状态");
                match primary_sig.role {
                    SigRole::Group => p2.last_group = n,
                    SigRole::Person => {
                        let pid = p2.person_by_kfpr[&primary_sig.fpr].clone();
                        p2.persons.get_mut(&pid).expect("人在册").last_pos = n;
                    }
                    _ => {}
                }
            }
            Par2Body::Rotate { new_pub } => {
                let new_kfpr = kfpr(new_pub);
                self.set_recovery_key(*new_pub, new_kfpr);
                let p2 = self.par2.as_mut().expect("已有 PAR2 状态");
                let pid = p2.group_person_pid().expect("单人网组公钥与人公钥一致");
                let old_kfpr = p2.persons[&pid].kfpr;
                p2.person_by_kfpr.remove(&old_kfpr);
                p2.person_by_kfpr.insert(new_kfpr, pid.clone());
                let prec = p2.persons.get_mut(&pid).expect("人在册");
                prec.pub_key = *new_pub;
                prec.kfpr = new_kfpr;
                prec.last_pos = n;
                p2.group_pub = *new_pub;
                p2.group_id = new_kfpr;
                p2.last_group = n;
                p2.used_pubkeys.insert(*new_pub);
            }
            Par2Body::Hubs { hubs } => {
                let p2 = self.par2.as_mut().expect("已有 PAR2 状态");
                let mut new_home = p2.genesis_home.clone();
                let mut ordinary = Vec::new();
                for h in hubs {
                    if h.hub_id == p2.genesis_home.hub_id {
                        new_home.addrs = h.addrs.clone();
                        new_home.zone = h.zone.clone();
                        new_home.pins = h.pins.clone();
                        new_home.stun = h.stun.clone();
                        new_home.turn = h.turn.clone();
                    } else {
                        ordinary.push(h.clone());
                    }
                }
                p2.effective_home = new_home;
                p2.ordinary_hubs = ordinary;
                p2.last_group = n;
            }
            Par2Body::SetHome { target, hub_id, generation } => {
                let p2 = self.par2.as_mut().expect("已有 PAR2 状态");
                let home = MailboxHome { hub_id: hub_id.clone(), generation: *generation };
                match target {
                    SetHomeTarget::Node(fpr) => {
                        p2.member_home.insert(*fpr, home);
                    }
                    SetHomeTarget::Person(pid) => {
                        p2.persons.get_mut(pid).expect("人在册").home = home;
                    }
                }
                if primary_sig.role == SigRole::Person {
                    let pid = p2.person_by_kfpr[&primary_sig.fpr].clone();
                    p2.persons.get_mut(&pid).expect("人在册").last_pos = n;
                }
            }
            Par2Body::Upgrade { ops, min_version, desc } => {
                let p2 = self.par2.as_mut().expect("已有 PAR2 状态");
                for &op in ops {
                    p2.declared_ops.entry(op).or_insert_with(|| (min_version.clone(), desc.clone()));
                }
                p2.last_group = n;
            }
            Par2Body::PersonAdd { person } => {
                let pkfpr = kfpr(&person.pub_key);
                let p2 = self.par2.as_mut().expect("已有 PAR2 状态");
                p2.persons.insert(
                    person.pid.clone(),
                    PersonRec {
                        pid: person.pid.clone(),
                        pub_key: person.pub_key,
                        kfpr: pkfpr,
                        home: person.home.clone(),
                        added_at: n,
                        revoked_at: None,
                        last_pos: n,
                    },
                );
                p2.person_by_kfpr.insert(pkfpr, person.pid.clone());
                p2.used_pubkeys.insert(person.pub_key);
                p2.last_group = n;
            }
            Par2Body::PersonRevoke { pid } => {
                let targets: Vec<Fpr> = {
                    let p2 = self.par2.as_ref().expect("已有 PAR2 状态");
                    self.all()
                        .filter(|r| !r.is_revoked() && p2.member_owner.get(&r.fpr).map(String::as_str) == Some(pid.as_str()))
                        .map(|r| r.fpr)
                        .collect()
                };
                for f in targets {
                    if self.mark_revoked_raw(&f, n) {
                        revoked.push(f);
                    }
                }
                let p2 = self.par2.as_mut().expect("已有 PAR2 状态");
                p2.persons.get_mut(pid).expect("人在册").revoked_at = Some(n);
                p2.last_group = n;
            }
            Par2Body::PersonRotate { new_pub } => {
                let new_kfpr = kfpr(new_pub);
                let p2 = self.par2.as_mut().expect("已有 PAR2 状态");
                let pid = p2.person_by_kfpr[&primary_sig.fpr].clone();
                let old_kfpr = p2.persons[&pid].kfpr;
                p2.person_by_kfpr.remove(&old_kfpr);
                p2.person_by_kfpr.insert(new_kfpr, pid.clone());
                let prec = p2.persons.get_mut(&pid).expect("人在册");
                prec.pub_key = *new_pub;
                prec.kfpr = new_kfpr;
                prec.last_pos = n;
                p2.used_pubkeys.insert(*new_pub);
            }
            Par2Body::GroupRotate { new_pub } => {
                let new_kfpr = kfpr(new_pub);
                self.set_recovery_key(*new_pub, new_kfpr);
                let p2 = self.par2.as_mut().expect("已有 PAR2 状态");
                p2.group_pub = *new_pub;
                p2.group_id = new_kfpr;
                p2.last_group = n;
                p2.used_pubkeys.insert(*new_pub);
            }
            Par2Body::Unknown { .. } => unreachable!("未知 op 不会进入 commit"),
        }
        self.push_committed_par2(e, n, added, revoked)
    }
}

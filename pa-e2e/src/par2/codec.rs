//! PAR2 操作类型、条目体编解码与容器签名/解析原语（`docs/specs/e2e.md` §2.2）。

use std::fmt;

use crate::keys::{Fpr, Identity, RecoveryKey, valid_pid, verify_sig};
use crate::roster::{Entry, RosterError};
use crate::wire::{Malformed, Reader, Writer, hash_labeled};

use super::records::{HubRecord, Par2Member, Par2Sig, PersonRecord, SetHomeTarget, SigRole};
use super::{
    LABEL_RHASH_V2, LABEL_ROSTER_V2, OP_ADD, OP_GENESIS, OP_GROUP_ROTATE, OP_HUBS, OP_PERSON_ADD, OP_PERSON_REVOKE, OP_PERSON_ROTATE,
    OP_REVOKE, OP_ROTATE, OP_SET_HOME, OP_UPGRADE, PAR2_MAGIC, PAR2_VER,
};

/// PAR2 条目操作类型（用于展示与事件）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Par2Op {
    Genesis,
    Add,
    Revoke,
    Rotate,
    Hubs,
    SetHome,
    Upgrade,
    PersonAdd,
    PersonRevoke,
    PersonRotate,
    GroupRotate,
    Unknown(u16),
}

impl Par2Op {
    pub fn from_u16(op: u16) -> Self {
        match op {
            OP_GENESIS => Self::Genesis,
            OP_ADD => Self::Add,
            OP_REVOKE => Self::Revoke,
            OP_ROTATE => Self::Rotate,
            OP_HUBS => Self::Hubs,
            OP_SET_HOME => Self::SetHome,
            OP_UPGRADE => Self::Upgrade,
            OP_PERSON_ADD => Self::PersonAdd,
            OP_PERSON_REVOKE => Self::PersonRevoke,
            OP_PERSON_ROTATE => Self::PersonRotate,
            OP_GROUP_ROTATE => Self::GroupRotate,
            other => Self::Unknown(other),
        }
    }

    pub fn code(self) -> u16 {
        match self {
            Self::Genesis => OP_GENESIS,
            Self::Add => OP_ADD,
            Self::Revoke => OP_REVOKE,
            Self::Rotate => OP_ROTATE,
            Self::Hubs => OP_HUBS,
            Self::SetHome => OP_SET_HOME,
            Self::Upgrade => OP_UPGRADE,
            Self::PersonAdd => OP_PERSON_ADD,
            Self::PersonRevoke => OP_PERSON_REVOKE,
            Self::PersonRotate => OP_PERSON_ROTATE,
            Self::GroupRotate => OP_GROUP_ROTATE,
            Self::Unknown(x) => x,
        }
    }
}

impl fmt::Display for Par2Op {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Genesis => f.write_str("genesis"),
            Self::Add => f.write_str("add"),
            Self::Revoke => f.write_str("revoke"),
            Self::Rotate => f.write_str("rotate"),
            Self::Hubs => f.write_str("hubs"),
            Self::SetHome => f.write_str("set_home"),
            Self::Upgrade => f.write_str("upgrade"),
            Self::PersonAdd => f.write_str("person_add"),
            Self::PersonRevoke => f.write_str("person_revoke"),
            Self::PersonRotate => f.write_str("person_rotate"),
            Self::GroupRotate => f.write_str("group_rotate"),
            Self::Unknown(x) => write!(f, "op_{x}"),
        }
    }
}

/// PAR2 条目体。
#[derive(Clone, PartialEq, Eq, Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Par2Body {
    Genesis { person: PersonRecord, member: Par2Member, group_pub: [u8; 32], home: HubRecord },
    Add { member: Par2Member },
    Revoke { target: Fpr, flags: u8 },
    Rotate { new_pub: [u8; 32] },
    Hubs { hubs: Vec<HubRecord> },
    SetHome { target: SetHomeTarget, hub_id: String, generation: u16 },
    Upgrade { ops: Vec<u16>, min_version: String, desc: String },
    PersonAdd { person: PersonRecord },
    PersonRevoke { pid: String },
    PersonRotate { new_pub: [u8; 32] },
    GroupRotate { new_pub: [u8; 32] },
    Unknown { op: u16, raw: Vec<u8> },
}

impl Par2Body {
    pub fn op_code(&self) -> u16 {
        match self {
            Self::Genesis { .. } => OP_GENESIS,
            Self::Add { .. } => OP_ADD,
            Self::Revoke { .. } => OP_REVOKE,
            Self::Rotate { .. } => OP_ROTATE,
            Self::Hubs { .. } => OP_HUBS,
            Self::SetHome { .. } => OP_SET_HOME,
            Self::Upgrade { .. } => OP_UPGRADE,
            Self::PersonAdd { .. } => OP_PERSON_ADD,
            Self::PersonRevoke { .. } => OP_PERSON_REVOKE,
            Self::PersonRotate { .. } => OP_PERSON_ROTATE,
            Self::GroupRotate { .. } => OP_GROUP_ROTATE,
            Self::Unknown { op, .. } => *op,
        }
    }

    pub fn op(&self) -> Par2Op {
        Par2Op::from_u16(self.op_code())
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>, Malformed> {
        let mut w = Writer::with_capacity(128);
        match self {
            Self::Genesis { person, member, group_pub, home } => {
                person.encode(&mut w)?;
                member.encode(&mut w)?;
                w.raw(group_pub);
                home.encode(&mut w)?;
            }
            Self::Add { member } => member.encode(&mut w)?,
            Self::Revoke { target, flags } => {
                w.raw(&target.0);
                w.u8(*flags);
            }
            Self::Rotate { new_pub } | Self::PersonRotate { new_pub } | Self::GroupRotate { new_pub } => {
                w.raw(new_pub);
            }
            Self::Hubs { hubs } => {
                if hubs.len() > 64 {
                    return Err(Malformed);
                }
                w.u8(hubs.len() as u8);
                for h in hubs {
                    h.encode(&mut w)?;
                }
            }
            Self::SetHome { target, hub_id, generation } => {
                match target {
                    SetHomeTarget::Node(f) => {
                        w.u8(1);
                        w.raw(&f.0);
                    }
                    SetHomeTarget::Person(pid) => {
                        w.u8(2);
                        w.str8(pid.as_bytes())?;
                    }
                }
                w.str8(hub_id.as_bytes())?;
                w.u16(*generation);
            }
            Self::Upgrade { ops, min_version, desc } => {
                let cnt = u8::try_from(ops.len()).map_err(|_| Malformed)?;
                w.u8(cnt);
                for &op in ops {
                    w.u16(op);
                }
                w.str8(min_version.as_bytes())?;
                w.str16(desc.as_bytes())?;
            }
            Self::PersonAdd { person } => person.encode(&mut w)?,
            Self::PersonRevoke { pid } => w.str8(pid.as_bytes())?,
            Self::Unknown { raw, .. } => w.raw(raw),
        }
        Ok(w.into_vec())
    }

    pub(crate) fn decode(op: u16, bytes: &[u8]) -> Result<Self, Malformed> {
        let mut r = Reader::new(bytes);
        let body = match op {
            OP_GENESIS => {
                let person = PersonRecord::decode(&mut r)?;
                let member = Par2Member::decode(&mut r)?;
                let group_pub = r.arr()?;
                let home = HubRecord::decode(&mut r)?;
                Self::Genesis { person, member, group_pub, home }
            }
            OP_ADD => Self::Add { member: Par2Member::decode(&mut r)? },
            OP_REVOKE => Self::Revoke { target: Fpr(r.arr()?), flags: r.u8()? },
            OP_ROTATE => Self::Rotate { new_pub: r.arr()? },
            OP_HUBS => {
                let cnt = r.u8()? as usize;
                if cnt > 64 {
                    return Err(Malformed);
                }
                let mut hubs = Vec::with_capacity(cnt);
                for _ in 0..cnt {
                    hubs.push(HubRecord::decode(&mut r)?);
                }
                Self::Hubs { hubs }
            }
            OP_SET_HOME => {
                let kind = r.u8()?;
                let target = match kind {
                    1 => SetHomeTarget::Node(Fpr(r.arr()?)),
                    2 => {
                        let pid = std::str::from_utf8(r.str8()?).map_err(|_| Malformed)?.to_owned();
                        if !valid_pid(&pid) {
                            return Err(Malformed);
                        }
                        SetHomeTarget::Person(pid)
                    }
                    _ => return Err(Malformed),
                };
                let hub_id = std::str::from_utf8(r.str8()?).map_err(|_| Malformed)?.to_owned();
                if !hub_id.is_empty() && !pa_proto::auth::is_hub_id(&hub_id) {
                    return Err(Malformed);
                }
                let generation = r.u16()?;
                Self::SetHome { target, hub_id, generation }
            }
            OP_UPGRADE => {
                let cnt = r.u8()? as usize;
                let mut ops = Vec::with_capacity(cnt);
                for _ in 0..cnt {
                    ops.push(r.u16()?);
                }
                let min_version = std::str::from_utf8(r.str8()?).map_err(|_| Malformed)?.to_owned();
                let desc = std::str::from_utf8(r.str16()?).map_err(|_| Malformed)?.to_owned();
                Self::Upgrade { ops, min_version, desc }
            }
            OP_PERSON_ADD => Self::PersonAdd { person: PersonRecord::decode(&mut r)? },
            OP_PERSON_REVOKE => {
                let pid = std::str::from_utf8(r.str8()?).map_err(|_| Malformed)?.to_owned();
                if !valid_pid(&pid) {
                    return Err(Malformed);
                }
                Self::PersonRevoke { pid }
            }
            OP_PERSON_ROTATE => Self::PersonRotate { new_pub: r.arr()? },
            OP_GROUP_ROTATE => Self::GroupRotate { new_pub: r.arr()? },
            other => return Ok(Self::Unknown { op: other, raw: bytes.to_vec() }),
        };
        r.finish()?;
        Ok(body)
    }
}

/// 解析好的 PAR2 载荷（存放在 [`Entry`] 内部）。
#[derive(Clone, Debug)]
pub(crate) struct Par2Data {
    pub(crate) op: u16,
    pub(crate) body: Par2Body,
    pub(crate) body_end: usize,
    pub(crate) sigs: Vec<Par2Sig>,
}

/// 用来给 PAR2 签名块签名的一方。
pub enum Par2Key<'a> {
    Member(&'a Identity),
    Recovery(&'a RecoveryKey),
}

impl<'a> Par2Key<'a> {
    fn fpr(&self) -> [u8; 32] {
        match self {
            Par2Key::Member(id) => id.fpr().0,
            Par2Key::Recovery(rk) => rk.kfpr(),
        }
    }

    fn sign_block(&self, prefix: &[u8], role: SigRole, slot: u8, fpr: &[u8; 32]) -> [u8; 64] {
        let meta = [role as u8, slot];
        match self {
            Par2Key::Member(id) => id.sign(LABEL_ROSTER_V2, &[prefix, &meta, fpr]),
            Par2Key::Recovery(rk) => rk.sign(LABEL_ROSTER_V2, &[prefix, &meta, fpr]),
        }
    }
}

pub(crate) fn parse_par2(b: &[u8]) -> Result<Entry, Malformed> {
    if b.len() > pa_proto::auth::MAX_ROSTER_ENTRY {
        return Err(Malformed);
    }
    let mut r = Reader::new(b);
    if r.take(4)? != PAR2_MAGIC {
        return Err(Malformed);
    }
    let ver = r.u8()?;
    if ver != PAR2_VER {
        return Err(Malformed);
    }
    let n = r.u32()?;
    let prev = r.arr()?;
    let op = r.u16()?;
    let ts_ms = r.i64()?;
    let body_len = r.u32()? as usize;
    let body_bytes = r.take(body_len)?;
    let body_end = r.pos();
    let body = Par2Body::decode(op, body_bytes)?;
    let nsig = r.u8()? as usize;
    if nsig == 0 || nsig > 16 {
        return Err(Malformed);
    }
    let mut sigs = Vec::with_capacity(nsig);
    let mut prev_key: Option<(u8, u8)> = None;
    for _ in 0..nsig {
        let role = SigRole::from_u8(r.u8()?).ok_or(Malformed)?;
        let slot = r.u8()?;
        let cur_key = (role as u8, slot);
        if let Some(pk) = prev_key
            && cur_key <= pk
        {
            return Err(Malformed);
        }
        prev_key = Some(cur_key);
        let fpr = r.arr()?;
        let sig = r.arr()?;
        sigs.push(Par2Sig { role, slot, fpr, sig });
    }
    r.finish()?;
    let by = sigs[0].fpr;
    let hash = hash_labeled(LABEL_RHASH_V2, &[b]);
    Ok(Entry::from_par2(n, prev, ts_ms, by, b.to_vec(), hash, Par2Data { op, body, body_end, sigs }))
}

pub(super) fn build_par2(
    n: u32,
    prev: [u8; 32],
    ts_ms: i64,
    body: Par2Body,
    signers: &[(SigRole, u8, Par2Key<'_>)],
) -> Result<Entry, RosterError> {
    if signers.is_empty() || signers.len() > 16 {
        return Err(RosterError::Malformed);
    }
    let body_bytes = body.encode().map_err(|_| RosterError::Malformed)?;
    let body_len = u32::try_from(body_bytes.len()).map_err(|_| RosterError::Malformed)?;
    let mut w = Writer::with_capacity(64 + body_bytes.len() + signers.len() * 98);
    w.raw(PAR2_MAGIC);
    w.u8(PAR2_VER);
    w.u32(n);
    w.raw(&prev);
    w.u16(body.op_code());
    w.i64(ts_ms);
    w.u32(body_len);
    w.raw(&body_bytes);
    let prefix_len = w.len();
    let mut ordered: Vec<(u8, u8, usize)> = signers.iter().enumerate().map(|(i, (role, slot, _))| (*role as u8, *slot, i)).collect();
    ordered.sort_by_key(|&(r, s, _)| (r, s));
    let prefix = w.as_slice()[..prefix_len].to_vec();
    w.u8(ordered.len() as u8);
    for (_, _, idx) in ordered {
        let (role, slot, ref key) = signers[idx];
        let fpr = key.fpr();
        let sig = key.sign_block(&prefix, role, slot, &fpr);
        w.u8(role as u8);
        w.u8(slot);
        w.raw(&fpr);
        w.raw(&sig);
    }
    Entry::parse(&w.into_vec())
}

pub(super) fn verify_par2_sig(prefix: &[u8], pub_key: &[u8; 32], sig: &Par2Sig) -> bool {
    let meta = [sig.role as u8, sig.slot];
    verify_sig(pub_key, LABEL_ROSTER_V2, &[prefix, &meta, &sig.fpr], &sig.sig)
}

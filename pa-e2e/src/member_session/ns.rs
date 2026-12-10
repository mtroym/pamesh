//! PAR1/PAR2 业务会话命名空间解析、人层发信权限判定与收件人集合计算（`docs/specs/e2e.md` §3.1）。

use crate::envelope::Class;
use crate::keys::{Kind, Member, valid_cid, valid_par2_cid, valid_pid};
use crate::roster::{Rec, Roster};
use crate::session_types::{Error, RejectReason};

/// PAR1 命名空间（保留给单人老名册与既有测试）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Ns<'a> {
    Node(&'a str),
    Device,
    Web,
}

/// PAR1/PAR2 统一解析后的业务会话命名空间（`docs/specs/e2e.md` §3.1）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ConvNs<'a> {
    /// PAR1 `n/<cid>/…` 或 PAR2 `<net_id>/n/<cid>[@g<gen>]/…`
    Node { cid: &'a str, generation: u16 },
    /// PAR1 `d/…`（无 pid）
    LegacyDevice,
    /// PAR1 `w/…`（无 pid）
    LegacyWeb,
    /// PAR2 `<net_id>/d/<pid>[@g<gen>]/…`
    PersonDevice { pid: &'a str, generation: u16 },
    /// PAR2 `<net_id>/g/…`
    Group,
    /// PAR2 `<net_id>/w/<pid>/…`（固定在名册 home，不带代数后缀）
    PersonWeb { pid: &'a str },
}

pub(crate) fn conv_ns(conv: &str) -> Option<Ns<'_>> {
    if let Some(rest) = conv.strip_prefix("n/") {
        let (owner, tail) = rest.split_once('/')?;
        return (valid_cid(owner) && !tail.is_empty()).then_some(Ns::Node(owner));
    }
    if conv.len() > 2 {
        if conv.starts_with("d/") {
            return Some(Ns::Device);
        }
        if conv.starts_with("w/") {
            return Some(Ns::Web);
        }
    }
    None
}

/// 严格解析 `<owner>[@g<gen>]`：`@g0` 与前导 0 均非法（`docs/specs/e2e.md` §3.1）。
fn split_gen(seg: &str) -> Option<(&str, u16)> {
    match seg.split_once('@') {
        None => Some((seg, 0)),
        Some((owner, suffix)) => {
            let digits = suffix.strip_prefix('g')?;
            if digits.is_empty() || digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let generation: u16 = digits.parse().ok()?;
            if generation == 0 {
                return None;
            }
            Some((owner, generation))
        }
    }
}

/// 按名册格式（PAR1 或 PAR2）解析会话命名空间。
pub(crate) fn parse_conv_for_roster<'a>(r: &Roster, conv: &'a str) -> Option<ConvNs<'a>> {
    if !r.is_par2() {
        return match conv_ns(conv)? {
            Ns::Node(cid) => Some(ConvNs::Node { cid, generation: 0 }),
            Ns::Device => Some(ConvNs::LegacyDevice),
            Ns::Web => Some(ConvNs::LegacyWeb),
        };
    }
    let (net_id, rest) = pa_proto::id::parse_net_prefix(conv)?;
    if net_id != r.net_genesis().net_id() {
        return None;
    }
    if let Some(after) = rest.strip_prefix("n/") {
        let (seg, tail) = after.split_once('/')?;
        if tail.is_empty() {
            return None;
        }
        let (cid, generation) = split_gen(seg)?;
        return valid_par2_cid(cid).then_some(ConvNs::Node { cid, generation });
    }
    if let Some(after) = rest.strip_prefix("d/") {
        let (seg, tail) = after.split_once('/')?;
        if tail.is_empty() {
            return None;
        }
        let (pid, generation) = split_gen(seg)?;
        return valid_pid(pid).then_some(ConvNs::PersonDevice { pid, generation });
    }
    if let Some(tail) = rest.strip_prefix("g/") {
        return (!tail.is_empty()).then_some(ConvNs::Group);
    }
    if let Some(after) = rest.strip_prefix("w/") {
        let (pid, tail) = after.split_once('/')?;
        if tail.is_empty() || pid.contains('@') {
            return None;
        }
        return valid_pid(pid).then_some(ConvNs::PersonWeb { pid });
    }
    None
}

/// PAR1 兼容发信权限判定。
pub(crate) fn may_author(conv: &str, kind: Kind, cid: &str, class: Class) -> Result<(), RejectReason> {
    let ns = conv_ns(conv).ok_or(RejectReason::Conv)?;
    match (kind, ns) {
        (Kind::Device, _) => Ok(()),
        (Kind::Node, Ns::Node(owner)) if owner == cid => {
            if class == Class::Data {
                Ok(())
            } else {
                Err(RejectReason::NodeAction)
            }
        }
        _ => Err(RejectReason::Kind),
    }
}

/// PAR1 + PAR2 人层发信权限判定（`docs/specs/e2e.md` §3.1）：
/// - `n/<node>`：node 自己只能发 Data；同人 device 可发 Data/Action；跨人 device 默认拒（`CrossPerson`）；
/// - `d/<pid>`：仅限同人 device；
/// - `g/…`：全体在册 device（仅 Data）；
/// - `w/<pid>`：仅限同人 device。
pub(crate) fn may_author_in<'a>(r: &Roster, conv: &'a str, signer: &Rec, class: Class) -> Result<ConvNs<'a>, RejectReason> {
    let ns = parse_conv_for_roster(r, conv).ok_or(RejectReason::Conv)?;
    if !r.is_par2() {
        may_author(conv, signer.member.kind, &signer.member.cid, class)?;
        return Ok(ns);
    }
    let signer_pid = r.member_owner(&signer.fpr).ok_or(RejectReason::Revoked)?;
    if r.person(signer_pid).is_none_or(|p| p.is_revoked()) {
        return Err(RejectReason::Revoked);
    }
    match (signer.member.kind, ns) {
        (Kind::Device, ConvNs::Node { cid, .. }) => match r.cid_owner(cid) {
            Some(owner_pid) if owner_pid == signer_pid => Ok(ns),
            Some(_) => Err(RejectReason::CrossPerson),
            None => Err(RejectReason::Conv),
        },
        (Kind::Node, ConvNs::Node { cid, .. }) if cid == signer.member.cid => {
            if class == Class::Data {
                Ok(ns)
            } else {
                Err(RejectReason::NodeAction)
            }
        }
        (Kind::Device, ConvNs::PersonDevice { pid, .. }) => {
            if pid == signer_pid {
                Ok(ns)
            } else {
                Err(RejectReason::CrossPerson)
            }
        }
        (Kind::Device, ConvNs::Group) => {
            if class == Class::Data {
                Ok(ns)
            } else {
                Err(RejectReason::Kind)
            }
        }
        (Kind::Device, ConvNs::PersonWeb { pid }) => {
            if pid == signer_pid {
                Ok(ns)
            } else {
                Err(RejectReason::CrossPerson)
            }
        }
        _ => Err(RejectReason::Kind),
    }
}

/// PAR1 + PAR2 收件人集合（`docs/specs/e2e.md` §3.1）：
/// - PAR2 `n/<node>`：仅限该 node + **同人**在册 device；
/// - PAR2 `d/<pid>`：仅限**同人**在册 device；
/// - PAR2 `g/…`：全组在册 device；
/// - PAR2 `w/<pid>`：仅限**同人**在册 device + web。
pub(crate) fn recipients(r: &Roster, conv: &str) -> Result<Vec<Member>, Error> {
    let ns = parse_conv_for_roster(r, conv).ok_or_else(|| Error::BadConv(conv.to_owned()))?;
    if !r.is_par2() {
        let mut to = Vec::new();
        let mut owner_found = !matches!(ns, ConvNs::Node { .. });
        for rec in r.active() {
            let m = &rec.member;
            let take = match (m.kind, ns) {
                (Kind::Device, _) => true,
                (Kind::Web, ConvNs::LegacyWeb) => true,
                (Kind::Node, ConvNs::Node { cid, .. }) if m.cid == cid => {
                    owner_found = true;
                    true
                }
                _ => false,
            };
            if take {
                to.push(m.clone());
            }
        }
        if !owner_found {
            let ConvNs::Node { cid, .. } = ns else { unreachable!() };
            return Err(Error::NodeNotActive(cid.to_owned()));
        }
        return Ok(to);
    }
    match ns {
        ConvNs::Node { cid, .. } => {
            let node = r
                .active()
                .find(|x| x.member.kind == Kind::Node && x.member.cid == cid)
                .ok_or_else(|| Error::NodeNotActive(cid.to_owned()))?;
            let owner_pid = r.member_owner(&node.fpr).ok_or_else(|| Error::NodeNotActive(cid.to_owned()))?;
            let mut to = Vec::new();
            for rec in r.active() {
                if rec.fpr == node.fpr || (rec.member.kind == Kind::Device && r.member_owner(&rec.fpr) == Some(owner_pid)) {
                    to.push(rec.member.clone());
                }
            }
            Ok(to)
        }
        ConvNs::PersonDevice { pid, .. } => {
            if r.person(pid).is_none_or(|p| p.is_revoked()) {
                return Err(Error::BadConv(conv.to_owned()));
            }
            Ok(r.active()
                .filter(|rec| rec.member.kind == Kind::Device && r.member_owner(&rec.fpr) == Some(pid))
                .map(|rec| rec.member.clone())
                .collect())
        }
        ConvNs::Group => Ok(r.active().filter(|rec| rec.member.kind == Kind::Device).map(|rec| rec.member.clone()).collect()),
        ConvNs::PersonWeb { pid } => {
            if r.person(pid).is_none_or(|p| p.is_revoked()) {
                return Err(Error::BadConv(conv.to_owned()));
            }
            Ok(r.active()
                .filter(|rec| matches!(rec.member.kind, Kind::Device | Kind::Web) && r.member_owner(&rec.fpr) == Some(pid))
                .map(|rec| rec.member.clone())
                .collect())
        }
        ConvNs::LegacyDevice | ConvNs::LegacyWeb => Err(Error::BadConv(conv.to_owned())),
    }
}

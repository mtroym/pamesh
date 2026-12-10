//! PAR2 基础记录与签名块数据结构：[`SigRole`]、[`Par2Sig`]、[`MailboxHome`]、[`HubRecord`]、
//! [`PersonRecord`]、[`PersonRec`]、[`Par2Member`]、[`SetHomeTarget`] 与 [`UpgradeHold`]（`docs/specs/e2e.md` §2.2、§3.1）。

use crate::keys::{Fpr, Member, check_sig_pub, valid_pid};
use crate::roster::Rule;
use crate::wire::{Malformed, Reader, Writer};

/// PAR2 签名块角色（`docs/specs/e2e.md` §2.2）。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
#[repr(u8)]
pub enum SigRole {
    Member = 1,
    Group = 2,
    Person = 3,
    NewKey = 4,
}

impl SigRole {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Member),
            2 => Some(Self::Group),
            3 => Some(Self::Person),
            4 => Some(Self::NewKey),
            _ => None,
        }
    }
}

/// PAR2 签名块：`u8 role ‖ u8 slot ‖ [32] signer_fpr ‖ [64] sig`。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Par2Sig {
    pub role: SigRole,
    pub slot: u8,
    pub fpr: [u8; 32],
    pub sig: [u8; 64],
}

/// 信箱 home：`hub_id`（空串表示名册 home）与会话代数 `generation`（`docs/specs/e2e.md` §2.2 的 `set_home`）。
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct MailboxHome {
    pub hub_id: String,
    pub generation: u16,
}

impl MailboxHome {
    pub(crate) fn encode(&self, w: &mut Writer) -> Result<(), Malformed> {
        w.str8(self.hub_id.as_bytes())?;
        w.u16(self.generation);
        Ok(())
    }

    pub(crate) fn decode(r: &mut Reader<'_>) -> Result<Self, Malformed> {
        let hub_id = std::str::from_utf8(r.str8()?).map_err(|_| Malformed)?.to_owned();
        if !hub_id.is_empty() && !pa_proto::auth::is_hub_id(&hub_id) {
            return Err(Malformed);
        }
        let generation = r.u16()?;
        Ok(Self { hub_id, generation })
    }
}

/// Hub 记录（`docs/specs/e2e.md` §2.2 的 `hubs`）：TLV 编码，未知字段号跳过。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct HubRecord {
    pub hub_id: String,
    pub addrs: Vec<String>,
    pub zone: Option<String>,
    pub pins: Vec<[u8; 32]>,
    pub stun: Vec<String>,
    pub turn: Vec<String>,
    pub order_pub: Option<[u8; 32]>,
}

const HUB_F_ID: u8 = 1;
const HUB_F_ADDR: u8 = 2;
const HUB_F_ZONE: u8 = 3;
const HUB_F_PIN: u8 = 4;
const HUB_F_STUN: u8 = 5;
const HUB_F_TURN: u8 = 6;
const HUB_F_ORDER_PUB: u8 = 7;

fn valid_zone(z: &str) -> bool {
    !z.is_empty() && z.len() <= 32 && z.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_wss_addr(a: &str) -> bool {
    a.starts_with("wss://") && a.len() > 6 && a.len() <= 512 && !a.bytes().any(|b| b <= 0x20 || b == 0x7f)
}

fn valid_endpoint(a: &str) -> bool {
    !a.is_empty() && a.len() <= 256 && !a.bytes().any(|b| b <= 0x20 || b == 0x7f)
}

impl HubRecord {
    pub fn validate(&self) -> Result<(), Rule> {
        if !pa_proto::auth::is_hub_id(&self.hub_id) {
            return Err(Rule::InvalidHubRecord("hub_id 不合法".into()));
        }
        if self.addrs.is_empty() || self.addrs.len() > 8 || !self.addrs.iter().all(|a| valid_wss_addr(a)) {
            return Err(Rule::InvalidHubRecord("addrs 需 1–8 条合法 wss:// URL".into()));
        }
        if let Some(z) = &self.zone
            && !valid_zone(z)
        {
            return Err(Rule::InvalidHubRecord("zone 不合法".into()));
        }
        if self.pins.len() > 8 {
            return Err(Rule::InvalidHubRecord("证书钉最多 8 个".into()));
        }
        if self.stun.len() > 4 || !self.stun.iter().all(|s| valid_endpoint(s)) {
            return Err(Rule::InvalidHubRecord("stun 最多 4 条合法地址".into()));
        }
        if self.turn.len() > 4 || !self.turn.iter().all(|s| valid_endpoint(s)) {
            return Err(Rule::InvalidHubRecord("turn 最多 4 条合法地址".into()));
        }
        if let Some(pk) = &self.order_pub
            && check_sig_pub(pk).is_err()
        {
            return Err(Rule::InvalidHubRecord("order_pub 不合法".into()));
        }
        Ok(())
    }

    pub(crate) fn encode(&self, w: &mut Writer) -> Result<(), Malformed> {
        let mut inner = Writer::with_capacity(128);
        let push_tlv = |buf: &mut Writer, tag: u8, val: &[u8]| -> Result<(), Malformed> {
            buf.u8(tag);
            buf.str16(val)
        };
        push_tlv(&mut inner, HUB_F_ID, self.hub_id.as_bytes())?;
        for a in &self.addrs {
            push_tlv(&mut inner, HUB_F_ADDR, a.as_bytes())?;
        }
        if let Some(z) = &self.zone {
            push_tlv(&mut inner, HUB_F_ZONE, z.as_bytes())?;
        }
        for p in &self.pins {
            push_tlv(&mut inner, HUB_F_PIN, p)?;
        }
        for s in &self.stun {
            push_tlv(&mut inner, HUB_F_STUN, s.as_bytes())?;
        }
        for t in &self.turn {
            push_tlv(&mut inner, HUB_F_TURN, t.as_bytes())?;
        }
        if let Some(pk) = &self.order_pub {
            push_tlv(&mut inner, HUB_F_ORDER_PUB, pk)?;
        }
        w.str16(inner.as_slice())
    }

    pub(crate) fn decode(r: &mut Reader<'_>) -> Result<Self, Malformed> {
        let raw = r.str16()?;
        let mut sub = Reader::new(raw);
        let mut hub_id: Option<String> = None;
        let mut addrs = Vec::new();
        let mut zone: Option<String> = None;
        let mut pins = Vec::new();
        let mut stun = Vec::new();
        let mut turn = Vec::new();
        let mut order_pub: Option<[u8; 32]> = None;
        while sub.pos() < raw.len() {
            let tag = sub.u8()?;
            let val = sub.str16()?;
            match tag {
                HUB_F_ID => {
                    if hub_id.is_some() {
                        return Err(Malformed);
                    }
                    hub_id = Some(std::str::from_utf8(val).map_err(|_| Malformed)?.to_owned());
                }
                HUB_F_ADDR => {
                    if addrs.len() >= 8 {
                        return Err(Malformed);
                    }
                    addrs.push(std::str::from_utf8(val).map_err(|_| Malformed)?.to_owned());
                }
                HUB_F_ZONE => {
                    if zone.is_some() {
                        return Err(Malformed);
                    }
                    zone = Some(std::str::from_utf8(val).map_err(|_| Malformed)?.to_owned());
                }
                HUB_F_PIN => {
                    if pins.len() >= 8 || val.len() != 32 {
                        return Err(Malformed);
                    }
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(val);
                    pins.push(arr);
                }
                HUB_F_STUN => {
                    if stun.len() >= 4 {
                        return Err(Malformed);
                    }
                    stun.push(std::str::from_utf8(val).map_err(|_| Malformed)?.to_owned());
                }
                HUB_F_TURN => {
                    if turn.len() >= 4 {
                        return Err(Malformed);
                    }
                    turn.push(std::str::from_utf8(val).map_err(|_| Malformed)?.to_owned());
                }
                HUB_F_ORDER_PUB => {
                    if order_pub.is_some() || val.len() != 32 {
                        return Err(Malformed);
                    }
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(val);
                    order_pub = Some(arr);
                }
                // 未知字段号跳过（保持向前兼容）
                _ => {}
            }
        }
        sub.finish()?;
        let Some(hub_id) = hub_id else {
            return Err(Malformed);
        };
        if addrs.is_empty() {
            return Err(Malformed);
        }
        Ok(HubRecord { hub_id, addrs, zone, pins, stun, turn, order_pub })
    }
}

/// 人记录（线上载体，用在 `genesis` 和 `person_add`）。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PersonRecord {
    pub pid: String,
    pub pub_key: [u8; 32],
    pub home: MailboxHome,
}

impl PersonRecord {
    pub(crate) fn encode(&self, w: &mut Writer) -> Result<(), Malformed> {
        w.str8(self.pid.as_bytes())?;
        w.raw(&self.pub_key);
        self.home.encode(w)
    }

    pub(crate) fn decode(r: &mut Reader<'_>) -> Result<Self, Malformed> {
        let pid = std::str::from_utf8(r.str8()?).map_err(|_| Malformed)?.to_owned();
        if !valid_pid(&pid) {
            return Err(Malformed);
        }
        let pub_key = r.arr()?;
        let home = MailboxHome::decode(r)?;
        Ok(Self { pid, pub_key, home })
    }
}

/// 名册中维护的人记录（含加入/吊销位置与人级基准）。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PersonRec {
    pub pid: String,
    pub pub_key: [u8; 32],
    pub kfpr: [u8; 32],
    pub home: MailboxHome,
    pub added_at: u32,
    pub revoked_at: Option<u32>,
    pub last_pos: u32,
}

impl PersonRec {
    pub fn is_revoked(&self) -> bool {
        self.revoked_at.is_some()
    }
}

/// PAR2 成员记录：基础 [`Member`] + 信箱 home。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Par2Member {
    pub member: Member,
    pub home: MailboxHome,
}

impl Par2Member {
    pub(crate) fn encode(&self, w: &mut Writer) -> Result<(), Malformed> {
        self.member.encode(w)?;
        self.home.encode(w)
    }

    pub(crate) fn decode(r: &mut Reader<'_>) -> Result<Self, Malformed> {
        let member = Member::decode(r)?;
        let home = MailboxHome::decode(r)?;
        Ok(Self { member, home })
    }
}

/// `set_home` 的目标：节点指纹或人 `pid`。
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum SetHomeTarget {
    Node(Fpr),
    Person(String),
}

/// 遇到已声明但本机未实现的新 op 时触发的升级冻结（`docs/specs/e2e.md` §2.2 的 `upgrade`）。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct UpgradeHold {
    pub op: u16,
    pub min_version: String,
    pub desc: String,
    pub why: String,
}

impl UpgradeHold {
    pub fn why(&self) -> &str {
        &self.why
    }
}

//! 接受配对（`pair accept` / `recover add` / `person assign` 配对码模式）sans-IO 状态机（原生支持 PAR1 与 PAR2 M1+M2）。

use crate::keys::{Fpr, Kind, Member, short_hex};
use crate::member_session::MemberSession;
use crate::pair::{PairAck, PairCode, Welcome};
use crate::par2::{MailboxHome, Par2Key};
use crate::roster::{AddedBy, Head, HeadStatus, Rec, Roster, RosterError};
use crate::session_types::{AcceptCancelled, Error, Event, EventSink, Handled, Incoming, ProposalStatus, Step};
use crate::shared::{EventDispatcher, SharedRoster};
use crate::wire::random_bytes;

use super::{ACK_MAGIC, MAX_PAIR_ACKS, PairAcceptSigner, SYNC_MAGIC, adder_name, derive_pair_conv, roster_matches_recovery_key};

#[derive(Clone)]
enum AcceptPhase {
    Subscribe,
    CatchUp,
    Syncing(Vec<u8>),
    Plan,
    Appending([u8; 32]),
    SendWelcome { head: Head, by: [u8; 32] },
    WaitAck,
}

/// 接受配对码的无网络状态机：
/// `SubscribeReplay(pconv)` → 追平并验证签名者 → 发 `PAS1` 同步栅栏排空历史确认并检测 `AckForeignGenesis` →
/// 必要时通过 [`MemberSession::propose`] 追加 PAR1/PAR2 `add` → 发 `Welcome` → 等待新成员有效 [`PairAck`]。
pub struct AcceptMachine {
    code: PairCode,
    member: Member,
    target_fpr: Fpr,
    mhome: MailboxHome,
    allow_other: bool,
    rconv: String,
    pconv: String,
    phase: AcceptPhase,
    sync_seen: bool,
    acks: Vec<PairAck>,
    foreign_ack: bool,
    entry_sent: bool,
    welcome_sent: bool,
    finished: bool,
    events: EventDispatcher,
}

impl AcceptMachine {
    /// 创建一个接受配对状态机（`kind` 由人确认覆盖申请种类；`mhome` 仅 PAR2 节点生效；`allow_other` 对应 `--already-added`）。
    pub fn new(code: &PairCode, kind: Kind, mhome: MailboxHome, allow_other: bool, roster_conv: &str) -> Result<Self, Error> {
        if !crate::pair::valid_roster_conv(roster_conv) {
            return Err(Error::BadRosterConv(roster_conv.to_owned()));
        }
        let mut member = code.member.clone();
        member.kind = kind;
        let target_fpr = member.fpr();
        let pconv = derive_pair_conv(roster_conv, &code.member.cid);
        Ok(Self {
            code: code.clone(),
            member,
            target_fpr,
            mhome,
            allow_other,
            rconv: roster_conv.to_owned(),
            pconv,
            phase: AcceptPhase::Subscribe,
            sync_seen: false,
            acks: Vec::new(),
            foreign_ack: false,
            entry_sent: false,
            welcome_sent: false,
            finished: false,
            events: EventDispatcher::new(None),
        })
    }

    pub fn with_events(mut self, events: Option<EventSink>) -> Self {
        self.events = EventDispatcher::new(events);
        self
    }

    pub fn target_fpr(&self) -> Fpr {
        self.target_fpr
    }

    pub fn target_member(&self) -> &Member {
        &self.member
    }

    pub fn pair_conv(&self) -> &str {
        &self.pconv
    }

    pub fn roster_conv(&self) -> &str {
        &self.rconv
    }

    pub fn entry_sent(&self) -> bool {
        self.entry_sent
    }

    pub fn welcome_sent(&self) -> bool {
        self.welcome_sent
    }

    pub fn is_finished(&self) -> bool {
        self.finished
    }

    pub fn has_foreign_ack(&self, genesis: [u8; 32]) -> bool {
        self.foreign_ack || self.acks.iter().any(|a| a.genesis != genesis)
    }

    fn emit(&self, ev: Event) {
        self.events.dispatch(vec![ev]);
    }

    /// 喂入配对会话（`pconv`）上的消息：识别 `PAS1` 同步标记与 `PAK1` 签名确认（当场验签，检测跨网劫持）。
    pub fn handle_pair(&mut self, m: &Incoming<'_>, genesis: [u8; 32]) {
        if m.conv != self.pconv {
            return;
        }
        let b = m.body;
        if b.starts_with(SYNC_MAGIC) {
            if let AcceptPhase::Syncing(tok) = &self.phase
                && b == tok.as_slice()
            {
                self.sync_seen = true;
            }
            return;
        }
        if b.starts_with(ACK_MAGIC) {
            let Ok(ack) = PairAck::parse(b) else { return };
            if ack.signer != self.target_fpr {
                return;
            }
            if !ack.verify(&self.member) {
                self.emit(Event::AckSkip { seq: m.seq, from: m.from.to_owned() });
                return;
            }
            if ack.genesis != genesis {
                self.foreign_ack = true;
                self.emit(Event::AckForeignGenesis {
                    seq: m.seq,
                    cid: self.member.cid.clone(),
                    fpr: ack.signer,
                    genesis: short_hex(&ack.genesis),
                });
            }
            self.acks.push(ack);
            if self.acks.len() > MAX_PAIR_ACKS {
                self.acks.remove(0);
            }
        }
    }

    /// 统一处理 Hub 入站消息：配对会话交 [`Self::handle_pair`]，其余（名册会话等）交 [`MemberSession::handle`]（严守 `Handled::Retry`）。
    pub fn handle(&mut self, m: &Incoming<'_>, shared: &SharedRoster, member: &MemberSession) -> Handled {
        if m.conv == self.pconv {
            self.handle_pair(m, shared.genesis().0);
            return Handled::Consumed;
        }
        member.handle(m)
    }

    /// 推进 accept 状态机。返回 [`Step::Done`] 或错误后自动结束，后续再次 poll 返回 [`Error::UnknownTask`]。
    pub fn poll(&mut self, shared: &SharedRoster, member: &MemberSession, signer: PairAcceptSigner<'_>) -> Result<Step<Rec>, Error> {
        if self.finished {
            return Err(Error::UnknownTask);
        }
        let res = self.poll_step(shared, member, signer);
        if !matches!(res, Ok(Step::Publish { .. } | Step::SubscribeReplay { .. } | Step::Wait)) {
            self.finish(shared);
        }
        res
    }

    /// 取消未完成的 accept，释放正在观察的名册提案并返回已发送状态。
    pub fn cancel(&mut self, shared: &SharedRoster) -> AcceptCancelled {
        let out = AcceptCancelled { entry_sent: self.entry_sent, welcome_sent: self.welcome_sent };
        self.finish(shared);
        out
    }

    fn finish(&mut self, shared: &SharedRoster) {
        if let AcceptPhase::Appending(h) = self.phase {
            shared.proposal_forget(&h);
        }
        self.finished = true;
    }

    fn poll_step(&mut self, shared: &SharedRoster, member: &MemberSession, signer: PairAcceptSigner<'_>) -> Result<Step<Rec>, Error> {
        let by_rec = matches!(signer, PairAcceptSigner::Recovery(_));
        let genesis = shared.genesis().0;
        loop {
            match self.phase.clone() {
                AcceptPhase::Subscribe => {
                    self.phase = AcceptPhase::CatchUp;
                    return Ok(Step::SubscribeReplay { conv: self.pconv.clone() });
                }
                AcceptPhase::CatchUp => {
                    if shared.is_poisoned() || member.is_poisoned() {
                        return Err(Error::Poisoned);
                    }
                    if let Some(fz) = shared.hard_freeze() {
                        return Err(Error::Frozen(fz));
                    }
                    if !by_rec && let Some(fz) = shared.frozen() {
                        shared.flush_pending_events();
                        return Err(Error::Frozen(fz));
                    }
                    if !shared.caught_up_with(by_rec) {
                        return Ok(Step::Wait);
                    }
                    self.check_signer(shared, member, signer)?;
                    let mut tok = Vec::with_capacity(20);
                    tok.extend_from_slice(SYNC_MAGIC);
                    let mut rnd = [0u8; 16];
                    random_bytes(&mut rnd);
                    tok.extend_from_slice(&rnd);
                    self.sync_seen = false;
                    self.phase = AcceptPhase::Syncing(tok.clone());
                    return Ok(Step::Publish { conv: self.pconv.clone(), body: tok });
                }
                AcceptPhase::Syncing(_) => {
                    if !self.sync_seen {
                        return Ok(Step::Wait);
                    }
                    self.phase = AcceptPhase::Plan;
                }
                AcceptPhase::Plan => {
                    if self.has_foreign_ack(genesis) {
                        return Err(Error::PairHijacked);
                    }
                    if shared.is_poisoned() || member.is_poisoned() {
                        return Err(Error::Poisoned);
                    }
                    if let Some(fz) = shared.hard_freeze() {
                        return Err(Error::Frozen(fz));
                    }
                    if !by_rec && let Some(fz) = shared.frozen() {
                        shared.flush_pending_events();
                        return Err(Error::Frozen(fz));
                    }
                    if !shared.caught_up_with(by_rec) {
                        return Ok(Step::Wait);
                    }
                    self.check_signer(shared, member, signer)?;

                    enum PlanAction {
                        AlreadyConfirmed(Rec),
                        Rewelcome { head: Head, by: [u8; 32] },
                        OldFormatFrozen(String),
                        NeedAppend,
                    }

                    let plan = shared.with_roster(|r| -> Result<PlanAction, Error> {
                        let Some(old) = r.lookup(&self.target_fpr) else {
                            return Ok(PlanAction::NeedAppend);
                        };
                        if old.is_revoked() {
                            return Err(Error::KeyRevoked(self.member.cid.clone()));
                        }
                        if old.member.kind != self.member.kind || old.member.cid != self.member.cid {
                            return Err(Error::KeyMismatch { cid: old.member.cid.clone(), kind: old.member.kind });
                        }
                        let Some(old_by) = old.added_by.id() else {
                            return Err(Error::GenesisMember);
                        };
                        let my_by = signer.signer_id(member.identity(), r.is_par2());
                        let same_adder = old_by == my_by || (by_rec && matches!(old.added_by, AddedBy::Recovery(_)));
                        if !same_adder && !self.allow_other {
                            return Err(Error::AddedByOther { adder: adder_name(r, &old.added_by), at: old.added_at });
                        }
                        // 已在名册里不会写新条目，解不开旧格式冻结
                        if let Some(h) = r.old_format() {
                            return Ok(PlanAction::OldFormatFrozen(h.why().to_owned()));
                        }
                        if self.has_valid_ack(r) {
                            return Ok(PlanAction::AlreadyConfirmed(old.clone()));
                        }
                        let head = r.head().ok_or(Error::Roster(RosterError::NoGenesis))?;
                        Ok(PlanAction::Rewelcome { head, by: old_by })
                    })??;

                    match plan {
                        PlanAction::OldFormatFrozen(fz) => {
                            shared.flush_pending_events();
                            return Err(Error::Frozen(fz));
                        }
                        PlanAction::AlreadyConfirmed(rec) => return Ok(Step::Done(rec)),
                        PlanAction::Rewelcome { head, by } => {
                            if let Some(fz) = shared.frozen() {
                                shared.flush_pending_events();
                                return Err(Error::Frozen(fz));
                            }
                            self.emit(Event::Rewelcome { cid: self.member.cid.clone(), fpr: self.target_fpr });
                            self.phase = AcceptPhase::SendWelcome { head, by };
                        }
                        PlanAction::NeedAppend => {
                            let target_member = self.member.clone();
                            let mhome = self.mhome.clone();
                            let prop = member.propose(|r, now| {
                                if r.is_par2() {
                                    match signer {
                                        PairAcceptSigner::Device => {
                                            r.new_par2_add(Par2Key::Member(member.identity()), target_member, mhome, now)
                                        }
                                        PairAcceptSigner::Recovery(rk) => r.new_par2_add(Par2Key::Recovery(rk), target_member, mhome, now),
                                    }
                                } else {
                                    match signer {
                                        PairAcceptSigner::Device => r.new_add(member.identity(), target_member, now),
                                        PairAcceptSigner::Recovery(rk) => r.new_add(rk, target_member, now),
                                    }
                                }
                            })?;
                            self.entry_sent = true;
                            self.phase = AcceptPhase::Appending(prop.hash());
                            return Ok(Step::Publish { conv: self.rconv.clone(), body: prop.body().to_vec() });
                        }
                    }
                }
                AcceptPhase::Appending(h) => {
                    if self.has_foreign_ack(genesis) {
                        return Err(Error::PairHijacked);
                    }
                    match shared.proposal_status(&h) {
                        ProposalStatus::Pending => return Ok(Step::Wait),
                        ProposalStatus::Applied { pos } => {
                            shared.proposal_forget(&h);
                            let (head, by) = shared.with_roster(|r| {
                                let head = r.head_at(pos).ok_or(Error::Roster(RosterError::NoGenesis))?;
                                let by = signer.signer_id(member.identity(), r.is_par2());
                                Ok::<_, Error>((head, by))
                            })??;
                            self.phase = AcceptPhase::SendWelcome { head, by };
                        }
                        ProposalStatus::LostRace => return Err(Error::LostRace),
                        ProposalStatus::Rejected(e) => return Err(Error::NotApplied(e)),
                        ProposalStatus::Frozen => return Err(Error::Frozen(shared.hard_freeze().unwrap_or_default())),
                    }
                }
                AcceptPhase::SendWelcome { head, by } => {
                    let w = Welcome::new(&self.code, genesis, head, by);
                    self.welcome_sent = true;
                    self.phase = AcceptPhase::WaitAck;
                    return Ok(Step::Publish { conv: self.pconv.clone(), body: w.to_bytes() });
                }
                AcceptPhase::WaitAck => {
                    if self.has_foreign_ack(genesis) {
                        return Err(Error::PairHijacked);
                    }
                    if shared.is_poisoned() || member.is_poisoned() {
                        return Err(Error::Poisoned);
                    }
                    if let Some(fz) = shared.hard_freeze() {
                        return Err(Error::Frozen(fz));
                    }
                    if let Some(rec) = shared.with_roster(|r| {
                        let rec = r.lookup(&self.target_fpr).filter(|x| !x.is_revoked())?;
                        self.has_valid_ack(r).then(|| rec.clone())
                    })? {
                        return Ok(Step::Done(rec));
                    }
                    return Ok(Step::Wait);
                }
            }
        }
    }

    fn check_signer(&self, shared: &SharedRoster, member: &MemberSession, signer: PairAcceptSigner<'_>) -> Result<(), Error> {
        shared.with_roster(|r| {
            if r.is_empty() {
                return Err(Error::Roster(RosterError::NoGenesis));
            }
            match signer {
                PairAcceptSigner::Device => match r.lookup(&member.identity().fpr()) {
                    Some(me) if !me.is_revoked() && me.member.kind == Kind::Device => Ok(()),
                    _ => Err(Error::Roster(RosterError::BadSigner)),
                },
                PairAcceptSigner::Recovery(rk) => {
                    if !roster_matches_recovery_key(r, rk) {
                        return Err(Error::Roster(RosterError::BadSigner));
                    }
                    Ok(())
                }
            }
        })?
    }

    fn has_valid_ack(&self, r: &Roster) -> bool {
        let Some(rec) = r.lookup(&self.target_fpr).filter(|x| !x.is_revoked()) else {
            return false;
        };
        self.acks.iter().any(|a| r.check_head(&a.head) == HeadStatus::Known && a.head.n >= rec.added_at)
    }
}

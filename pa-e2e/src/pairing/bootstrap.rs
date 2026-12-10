//! 全设备丢失恢复自举（`pair bootstrap` / `recover bootstrap`）sans-IO 状态机（原生支持 PAR1 与 PAR2 M1+M2）。

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use crate::keys::{Fpr, Identity, Kind, NetGenesis, RecoveryKey};
use crate::member_session::unix_ms;
use crate::par2::{MailboxHome, Par2Key, SigRole};
use crate::roster::{AddedBy, Entry, Head, Op, Rec, Roster, RosterError};
use crate::session_types::{Clock, DEFAULT_ROSTER_CONV, Error, Event, EventSink, Handled, Incoming, Proposal, ProposalStatus, Step};
use crate::shared::{EventDispatcher, HOME_UNREACHABLE_AFTER, HubLinkEvent, HubLinkLog, SharedInner, SharedRoster};

use super::{adder_name, forward_sink, pin_member_dir_with_high_water, roster_matches_recovery_key};

#[derive(Default)]
struct CandOldEvents {
    pending: Option<(i64, String)>,
    resolved: Vec<Event>,
}

#[derive(Default)]
struct BootstrapCands {
    rosters: HashMap<[u8; 32], Roster>,
    by_prev: HashMap<[u8; 32], [u8; 32]>,
    old_events: HashMap<[u8; 32], CandOldEvents>,
}

#[derive(Clone, Copy)]
enum BootPhase {
    Start,
    Appending([u8; 32]),
}

/// 构造 [`BootstrapMachine`] 的配置。
pub struct BootstrapConfig {
    /// 名册会话（PAR1 如 `sys/roster`，PAR2 如 `<net_id>/sys/roster`）。
    pub roster_conv: String,
    pub clock: Clock,
    pub home_unreachable_after: Duration,
    pub events: Option<EventSink>,
    /// 是否启用 PAR2 M2 操作规则（默认 `true`，同时兼容 PAR1 与 PAR2 M1/M2）。
    pub enable_m2_ops: bool,
}

impl Default for BootstrapConfig {
    fn default() -> Self {
        Self {
            roster_conv: DEFAULT_ROSTER_CONV.to_owned(),
            clock: Arc::new(SystemTime::now),
            home_unreachable_after: HOME_UNREACHABLE_AFTER,
            events: None,
            enable_m2_ops: true,
        }
    }
}

/// 全设备丢失自举的无网络状态机：
/// 1. 在 `rconv` 上以 `O(M)` `prev` 索引重放所有候选名册（不退化为 `O(G·M)`）；
/// 2. 追平后唯一定位匹配恢复/人密钥（PAR1 `rfpr` / PAR2 `kfpr`）的名册，装入 [`SharedRoster`]；
/// 3. 若本机不在册则签发 `add(me, Device)` 等生效；已在册且因旧格式冻结则报 [`Error::BootstrapOldFormatFrozen`]，
///    支持直接在本状态机上调用 [`Self::propose_recovery_revoke`] / [`Self::propose_recovery_rotate`] 解冻后重试；
/// 4. 最终经由 `pin`（或 [`Self::poll_pin_dir`] 先 `roster_high.json` 后 `state.json`）原子钉住并返回 [`Step::Done`]。
pub struct BootstrapMachine {
    id: Identity,
    rk: RecoveryKey,
    rconv: String,
    clock: Clock,
    home_unreachable_after: Duration,
    enable_m2_ops: bool,
    events: Arc<EventDispatcher>,
    cands: Option<BootstrapCands>,
    shared: Option<Arc<SharedRoster>>,
    pre_welcomed: bool,
    pre_roster_target: i64,
    pre_roster_seq: i64,
    /// 共享名册建好之前收到的信箱连接事件（宿主走 [`Self::on_hub_event`] 时才有）；建好时补喂给它。
    link: Option<HubLinkLog>,
    phase: BootPhase,
    changes: u64,
}

impl BootstrapMachine {
    pub fn new(id: Identity, rk: RecoveryKey, cfg: BootstrapConfig) -> Result<Self, Error> {
        if !crate::pair::valid_roster_conv(&cfg.roster_conv) {
            return Err(Error::BadRosterConv(cfg.roster_conv));
        }
        Ok(Self {
            id,
            rk,
            rconv: cfg.roster_conv,
            clock: cfg.clock,
            home_unreachable_after: cfg.home_unreachable_after,
            enable_m2_ops: cfg.enable_m2_ops,
            events: Arc::new(EventDispatcher::new(cfg.events)),
            cands: Some(BootstrapCands::default()),
            shared: None,
            pre_welcomed: false,
            pre_roster_target: 0,
            pre_roster_seq: 0,
            link: None,
            phase: BootPhase::Start,
            changes: 0,
        })
    }

    pub fn identity(&self) -> &Identity {
        &self.id
    }

    pub fn roster_conv(&self) -> &str {
        &self.rconv
    }

    pub fn replay_convs(&self) -> Vec<String> {
        vec![self.rconv.clone()]
    }

    pub fn shared_roster(&self) -> Option<&Arc<SharedRoster>> {
        self.shared.as_ref()
    }

    pub fn into_shared_roster(self) -> Option<Arc<SharedRoster>> {
        self.shared
    }

    pub fn frozen(&self) -> Option<String> {
        self.shared.as_ref().and_then(|s| s.frozen())
    }

    pub fn candidate_count(&self) -> Option<usize> {
        self.cands.as_ref().map(|c| c.rosters.len())
    }

    pub fn changes(&self) -> u64 {
        self.changes + self.shared.as_ref().map_or(0, |s| s.changes())
    }

    pub fn hub_roster_len(&self) -> Option<i64> {
        match &self.shared {
            Some(sh) => sh.hub_roster_len(),
            None => self.pre_welcomed.then_some(self.pre_roster_target),
        }
    }

    pub fn replace_events(&self, sink: Option<EventSink>) -> Result<Option<EventSink>, Error> {
        self.events.replace(sink)
    }

    fn emit(&self, ev: Event) {
        self.events.dispatch(vec![ev]);
    }

    pub fn on_welcome(&mut self, roster_last_seq: Option<i64>) -> Result<(), Error> {
        if let Some(sh) = &self.shared {
            return sh.on_welcome(roster_last_seq);
        }
        let Some(h) = roster_last_seq else {
            self.pre_welcomed = false;
            self.pre_roster_target = 0;
            self.emit(Event::HubNoHeads);
            self.changes += 1;
            return Ok(());
        };
        if h < self.pre_roster_seq {
            self.cands = Some(BootstrapCands::default());
            self.pre_roster_seq = 0;
        }
        self.pre_welcomed = true;
        self.pre_roster_target = h;
        self.changes += 1;
        Ok(())
    }

    /// 信箱连接事件（按会话号，见 [`HubLinkEvent`]）：共享名册建好以后直接交给它；之前记下来（建好时按 [`HubLinkLog`]
    /// 补喂），welcome 和 `cursor_ahead` 同时照旧更新配对前的状态。宿主收到的 pa-client 事件都从这里进。
    pub fn on_hub_event(&mut self, ev: &HubLinkEvent) -> Result<(), Error> {
        if let Some(sh) = &self.shared {
            return sh.on_hub_event(ev);
        }
        self.link.get_or_insert_with(HubLinkLog::new).record(ev);
        match ev {
            HubLinkEvent::Welcome { heads, .. } => {
                let h = heads.as_ref().and_then(|m| m.get(&self.rconv).copied());
                self.on_welcome(h)
            }
            HubLinkEvent::CursorAhead { conv } if *conv == self.rconv => self.on_cursor_ahead(),
            _ => Ok(()),
        }
    }

    pub fn on_home_disconnected(&mut self) -> Result<(), Error> {
        if let Some(sh) = &self.shared {
            return sh.on_home_disconnected();
        }
        Ok(())
    }

    pub fn on_cursor_ahead(&mut self) -> Result<(), Error> {
        if let Some(sh) = &self.shared {
            return sh.on_cursor_ahead();
        }
        self.cands = Some(BootstrapCands::default());
        self.pre_roster_seq = 0;
        self.changes += 1;
        Ok(())
    }

    pub fn poll_timers(&mut self) -> Result<(), Error> {
        if let Some(sh) = &self.shared {
            return sh.poll_timers();
        }
        Ok(())
    }

    /// 喂入名册会话消息；非名册消息返回 [`Handled::Retry`]（待自举完成切换为 [`crate::MemberSession`] 后再处理）。
    pub fn handle(&mut self, m: &Incoming<'_>) -> Handled {
        if m.conv != self.rconv {
            return Handled::Retry;
        }
        if let Some(sh) = &self.shared {
            return match sh.handle_roster(m) {
                Ok(_) => Handled::Consumed,
                Err(_) => Handled::Retry,
            };
        }
        let Some(cands) = self.cands.as_mut() else {
            return Handled::Retry;
        };
        if let Ok(e) = Entry::parse(m.body) {
            if e.n() == 0 && e.prev() == [0; 32] && (e.is_par2() || e.op() == Op::Genesis) {
                let g = e.hash();
                if !cands.rosters.contains_key(&g) {
                    let mut r = if self.enable_m2_ops { Roster::with_m2_ops(g) } else { Roster::new(g) };
                    if r.apply_entry(e).is_ok()
                        && let Some(h) = r.head()
                    {
                        cands.by_prev.entry(h.h).or_insert(g);
                        cands.by_prev.entry(g).or_insert(g);
                        cands.rosters.insert(g, r);
                    }
                }
            } else if let Some(&g) = cands.by_prev.get(&e.prev())
                && let Some(r) = cands.rosters.get_mut(&g)
            {
                let held = r.old_format().is_some();
                let res = r.apply_entry(e);
                let evs = cands.old_events.entry(g).or_default();
                if !held && r.old_format().is_some() {
                    evs.pending = Some((m.seq, m.from.to_owned()));
                }
                if let Ok(c) = res {
                    if let Some(h) = r.head() {
                        cands.by_prev.entry(h.h).or_insert(g);
                    }
                    cands.by_prev.entry(c.entry.hash()).or_insert(g);
                    if let Some(at) = c.old_format_cleared
                        && let Some((hold_seq, _)) = evs.pending.take()
                    {
                        evs.resolved.push(Event::RosterOldFormatResolved { hold_seq, clear_seq: m.seq, at, pos: c.pos });
                    }
                }
            }
        }
        self.pre_roster_seq = self.pre_roster_seq.max(m.seq);
        self.changes += 1;
        Handled::Consumed
    }

    /// 自举已定位目标名册后（如遇到 [`Error::BootstrapOldFormatFrozen`] 需要发恢复提案解冻），直接构造并观察名册提案。
    pub fn propose(&self, build: impl FnOnce(&Roster, i64) -> Result<Entry, RosterError>) -> Result<Proposal, Error> {
        let sh = self.shared.as_ref().ok_or(Error::NotPinned)?;
        sh.propose_entry(unix_ms((self.clock)()), build)
    }

    /// 便捷入口：在自举状态机上用恢复/组密钥发起吊销提案（解冻旧格式冻结等）。
    pub fn propose_recovery_revoke(&self, rk: &RecoveryKey, target: Fpr, cascade: bool, seen: Option<Head>) -> Result<Proposal, Error> {
        self.propose(|r, now| {
            if r.is_par2() {
                match seen {
                    Some(base) => r.new_par2_revoke_at(base, SigRole::Group, Par2Key::Recovery(rk), target, cascade, now),
                    None => r.new_par2_revoke(SigRole::Group, Par2Key::Recovery(rk), target, cascade, now),
                }
            } else {
                match seen {
                    Some(base) => r.new_revoke_at(base, rk, target, cascade, now),
                    None => r.new_revoke(rk, target, cascade, now),
                }
            }
        })
    }

    /// 便捷入口：在自举状态机上用恢复/组密钥发起换钥提案（解冻旧格式冻结等）。
    pub fn propose_recovery_rotate(&self, old: &RecoveryKey, new: &RecoveryKey) -> Result<Proposal, Error> {
        self.propose(|r, now| if r.is_par2() { r.new_par2_rotate(old, new, now) } else { r.new_recovery(old, new, now) })
    }

    pub fn proposal_status(&self, hash: &[u8; 32]) -> ProposalStatus {
        self.shared.as_ref().map_or(ProposalStatus::Pending, |s| s.proposal_status(hash))
    }

    pub fn proposal_forget(&self, hash: &[u8; 32]) {
        if let Some(sh) = &self.shared {
            sh.proposal_forget(hash);
        }
    }

    /// 推进自举状态机：定位唯一名册 → 必要时签发 `add(me, Device)` → 等生效后调用 `pin(genesis, head)` 原子落盘并返回 [`Step::Done`]。
    ///
    /// 若在 `Appending` 阶段遇到 [`Error::LostRace`]，状态自动复位到 `Start`，调用方再次 poll 即可基于最新名册头自动重签。
    pub fn poll_with_pin(&mut self, pin: impl FnOnce([u8; 32], Head) -> Result<(), Error>) -> Result<Step<Rec>, Error> {
        match self.phase {
            BootPhase::Start => {
                if self.shared.is_none() {
                    if !self.pre_welcomed || self.pre_roster_seq < self.pre_roster_target {
                        return Ok(Step::Wait);
                    }
                    let Some(cands) = self.cands.as_mut() else {
                        return Err(Error::BootstrapRosters(0));
                    };
                    let hits: Vec<[u8; 32]> =
                        cands.rosters.iter().filter(|(_, r)| roster_matches_recovery_key(r, &self.rk)).map(|(g, _)| *g).collect();
                    if hits.len() != 1 {
                        return Err(Error::BootstrapRosters(hits.len()));
                    }
                    let g = hits[0];
                    let evs = cands.old_events.remove(&g).unwrap_or_default();
                    let Some(r) = cands.rosters.remove(&g) else {
                        return Err(Error::BootstrapRosters(0));
                    };
                    let has_old_format = r.old_format().is_some();
                    self.cands = None;
                    let mut inner = SharedInner::from_roster(r, self.clock.clone(), self.home_unreachable_after, None);
                    inner.roster_seq = self.pre_roster_seq;
                    let log = self.link.take();
                    if log.is_none() {
                        // 只用过不带会话号的 `on_welcome`（测试、模拟）：照旧按最后那个 welcome
                        inner.roster_target = self.pre_roster_target;
                        inner.welcomed = self.pre_welcomed;
                    }
                    inner.initial_replay_done = true;
                    let sh = Arc::new(SharedRoster::from_inner(NetGenesis(g), self.rconv.clone(), inner, Some(forward_sink(&self.events))));
                    // 宿主按会话号喂的：补喂（不比当初逐个喂的松）
                    for ev in log.iter().flat_map(HubLinkLog::replay) {
                        let _ = sh.on_hub_event(&ev);
                    }
                    self.shared = Some(sh);
                    for ev in evs.resolved {
                        self.emit(ev);
                    }
                    if has_old_format && let Some((seq, from)) = evs.pending {
                        self.emit(Event::RosterOldFormat { seq, from });
                    }
                    self.changes += 1;
                }

                let sh = self.shared.as_ref().ok_or(Error::NotPinned)?;
                if sh.is_poisoned() {
                    return Err(Error::Poisoned);
                }
                if let Some(fz) = sh.hard_freeze() {
                    return Err(Error::Frozen(fz));
                }
                if !sh.caught_up_with(true) {
                    return Ok(Step::Wait);
                }
                let check = sh.with_roster(|r| -> Result<Option<(Rec, Head)>, Error> {
                    match r.lookup(&self.id.fpr()) {
                        Some(old) if old.is_revoked() || old.member.kind != Kind::Device => {
                            Err(Error::BootstrapKeyState { kind: old.member.kind, revoked: old.is_revoked() })
                        }
                        Some(old) if matches!(old.added_by, AddedBy::Member(_)) => {
                            Err(Error::BootstrapAddedByMember(adder_name(r, &old.added_by)))
                        }
                        Some(old) => {
                            if let Some(msg) = bootstrap_old_format_msg(r) {
                                return Err(Error::BootstrapOldFormatFrozen(msg));
                            }
                            let head = r.head().ok_or(Error::Roster(RosterError::NoGenesis))?;
                            Ok(Some((old.clone(), head)))
                        }
                        None => Ok(None),
                    }
                })?;

                match check {
                    Err(e @ Error::BootstrapOldFormatFrozen(_)) => {
                        sh.flush_pending_events();
                        return Err(e);
                    }
                    Err(e) => return Err(e),
                    Ok(Some((rec, head))) => {
                        pin(sh.genesis().0, head)?;
                        return Ok(Step::Done(rec));
                    }
                    Ok(None) => {}
                }

                let prop = sh.propose_entry(unix_ms((self.clock)()), |r, now| {
                    if r.is_par2() {
                        r.new_par2_add(Par2Key::Recovery(&self.rk), self.id.member(Kind::Device), MailboxHome::default(), now)
                    } else {
                        r.new_add(&self.rk, self.id.member(Kind::Device), now)
                    }
                })?;
                self.phase = BootPhase::Appending(prop.hash());
                Ok(Step::Publish { conv: self.rconv.clone(), body: prop.body().to_vec() })
            }
            BootPhase::Appending(h) => {
                let sh = self.shared.as_ref().ok_or(Error::NotPinned)?;
                let status = sh.proposal_status(&h);
                if !matches!(status, ProposalStatus::Pending) {
                    sh.proposal_forget(&h);
                    self.phase = BootPhase::Start;
                }
                match status {
                    ProposalStatus::Pending => Ok(Step::Wait),
                    ProposalStatus::Applied { .. } => {
                        let (rec, head) = sh.with_roster(|r| -> Result<(Rec, Head), Error> {
                            let rec = r.lookup(&self.id.fpr()).cloned().ok_or(Error::NotInRoster)?;
                            let head = r.head().ok_or(Error::Roster(RosterError::NoGenesis))?;
                            Ok((rec, head))
                        })??;
                        pin(sh.genesis().0, head)?;
                        Ok(Step::Done(rec))
                    }
                    ProposalStatus::LostRace => Err(Error::LostRace),
                    ProposalStatus::Rejected(e) => Err(Error::NotApplied(e)),
                    ProposalStatus::Frozen => Err(Error::Frozen(sh.hard_freeze().unwrap_or_default())),
                }
            }
        }
    }

    /// 目录模式便捷推进：完成后严格按 **先 `roster_high.json` 后 `state.json`** 原子钉住 `dir`。
    pub fn poll_pin_dir(&mut self, dir: &Path) -> Result<Step<Rec>, Error> {
        let cid = self.id.cid().to_owned();
        self.poll_with_pin(|genesis, head| {
            let _hw = pin_member_dir_with_high_water(dir, &cid, genesis, head)?;
            Ok(())
        })
    }
}

fn bootstrap_old_format_msg(r: &Roster) -> Option<String> {
    let h = r.old_format()?;
    let next = match r.lookup(&Fpr(h.by)) {
        None => "确认不是 v2.2 名册时，在本自举状态机上调 propose_recovery_rotate 换恢复密钥",
        Some(m) if !m.is_revoked() => "确认不是 v2.2 名册时，在本自举状态机上调 propose_recovery_revoke 连带吊销签这条旧格式条目的 device",
        Some(m) if r.added_by(&m.fpr).iter().any(|x| !x.is_revoked()) => {
            "确认不是 v2.2 名册时，在本自举状态机上调 propose_recovery_revoke 对签名者连带吊销（它的子树里还有在册成员），\
             或调 propose_recovery_rotate 换恢复密钥"
        }
        Some(_) => {
            "确认不是 v2.2 名册时，签名者已经吊销、子树里也没有在册成员（再吊销会失败），在本自举状态机上调 \
             propose_recovery_rotate 换恢复密钥"
        }
    };
    Some(format!("{}。{next}", h.why()))
}

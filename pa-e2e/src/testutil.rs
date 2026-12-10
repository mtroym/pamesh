//! 仅供 `pa-e2e` 内部回归测试使用的单身份包装器 [`TestSession`]：
//! 直接基于生产态 [`SharedRoster::open_single_dir`] / [`SharedRoster::open_single_mem`]、
//! [`MemberSession`] 与 [`crate::pairing`]（[`JoinMachine`] / [`AcceptMachine`] / [`BootstrapMachine`]）组合而成，
//! 确保全部历史会话与配对回归测试直接覆盖真实生产路径。

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use crate::envelope::Class;
use crate::keys::{Fpr, Identity, Kind, Member, RecoveryKey};
use crate::member_session::{MemberConfig, MemberSession};
use crate::pair::PairCode;
use crate::pairing::{AcceptMachine, BootstrapConfig, BootstrapMachine, JoinConfig, JoinMachine, PairAcceptSigner, forward_sink};
use crate::par2::MailboxHome;
use crate::roster::{Entry, Head, HeadStatus, Rec, Roster, RosterError};
use crate::session_types::{
    AcceptBy, AcceptCancelled, AcceptTask, Clock, Config, Error, EventSink, Handled, Incoming, JoinProgress, Joined, Mode, Proposal,
    ProposalStatus, Stats, Status, Step,
};
use crate::shared::{EventDispatcher, SharedRoster, SharedRosterConfig};
use crate::store::{HighWaterStore, State, StateStore, StoreError, open_dir_split};

fn clone_identity(id: &Identity) -> Identity {
    let (seed, kex) = id.secret_bytes();
    Identity::from_secret(id.cid(), &seed, &kex).expect("克隆有效身份")
}

struct ActiveAccept {
    target_fpr: Fpr,
    by: AcceptBy,
    machine: AcceptMachine,
}

pub(crate) struct TestSession {
    id: Identity,
    rconv: String,
    clock: Clock,
    active: Option<(Arc<SharedRoster>, Arc<MemberSession>)>,
    pending_store: Option<Box<dyn StateStore>>,
    pending_state: Option<State>,
    pending_hw: Option<Box<dyn HighWaterStore>>,
    join: Option<JoinMachine>,
    bootstrap: Option<BootstrapMachine>,
    accepts: HashMap<u64, ActiveAccept>,
    next_task: u64,
    events: Arc<EventDispatcher>,
}

impl TestSession {
    pub(crate) fn open_dir(dir: &Path, cfg: Config) -> Result<Self, Error> {
        let events = Arc::new(EventDispatcher::new(cfg.events));
        match cfg.mode {
            Mode::Member => {
                let scfg = SharedRosterConfig {
                    roster_conv: cfg.roster_conv.clone(),
                    clock: cfg.clock.clone(),
                    events: Some(forward_sink(&events)),
                    ..SharedRosterConfig::default()
                };
                let mcfg = MemberConfig { clock: cfg.clock.clone(), events: Some(forward_sink(&events)) };
                let (shared, member) = SharedRoster::open_single_dir(dir, scfg, mcfg)?;
                let id = clone_identity(member.identity());
                Ok(Self {
                    id,
                    rconv: cfg.roster_conv,
                    clock: cfg.clock,
                    active: Some((shared, member)),
                    pending_store: None,
                    pending_state: None,
                    pending_hw: None,
                    join: None,
                    bootstrap: None,
                    accepts: HashMap::new(),
                    next_task: 1,
                    events,
                })
            }
            Mode::Join(code) => {
                let (id, st, store, _hw, hw_file) = open_dir_split(dir)?;
                let jcfg = JoinConfig {
                    roster_conv: cfg.roster_conv.clone(),
                    clock: cfg.clock.clone(),
                    events: Some(forward_sink(&events)),
                    ..JoinConfig::default()
                };
                let jm = JoinMachine::new(clone_identity(&id), code, jcfg)?;
                Ok(Self {
                    id,
                    rconv: cfg.roster_conv,
                    clock: cfg.clock,
                    active: None,
                    pending_store: Some(Box::new(store)),
                    pending_state: Some(st),
                    pending_hw: Some(Box::new(hw_file)),
                    join: Some(jm),
                    bootstrap: None,
                    accepts: HashMap::new(),
                    next_task: 1,
                    events,
                })
            }
            Mode::Bootstrap(rk) => {
                let (id, st, store, _hw, hw_file) = open_dir_split(dir)?;
                let bcfg = BootstrapConfig {
                    roster_conv: cfg.roster_conv.clone(),
                    clock: cfg.clock.clone(),
                    events: Some(forward_sink(&events)),
                    ..BootstrapConfig::default()
                };
                let bm = BootstrapMachine::new(clone_identity(&id), rk, bcfg)?;
                Ok(Self {
                    id,
                    rconv: cfg.roster_conv,
                    clock: cfg.clock,
                    active: None,
                    pending_store: Some(Box::new(store)),
                    pending_state: Some(st),
                    pending_hw: Some(Box::new(hw_file)),
                    join: None,
                    bootstrap: Some(bm),
                    accepts: HashMap::new(),
                    next_task: 1,
                    events,
                })
            }
        }
    }

    pub(crate) fn open(id: Identity, state: Option<&[u8]>, store: Box<dyn StateStore>, cfg: Config) -> Result<Self, Error> {
        Self::open_with_hw(id, state, store, None, cfg)
    }

    pub(crate) fn open_with_hw(
        id: Identity,
        state: Option<&[u8]>,
        store: Box<dyn StateStore>,
        hw_store: Option<Box<dyn HighWaterStore>>,
        cfg: Config,
    ) -> Result<Self, Error> {
        let events = Arc::new(EventDispatcher::new(cfg.events));
        match cfg.mode {
            Mode::Member => {
                let scfg = SharedRosterConfig {
                    roster_conv: cfg.roster_conv.clone(),
                    clock: cfg.clock.clone(),
                    events: Some(forward_sink(&events)),
                    high_store: hw_store,
                    ..SharedRosterConfig::default()
                };
                let mcfg = MemberConfig { clock: cfg.clock.clone(), events: Some(forward_sink(&events)) };
                let (shared, member) = SharedRoster::open_single_mem(clone_identity(&id), state, store, scfg, mcfg)?;
                Ok(Self {
                    id,
                    rconv: cfg.roster_conv,
                    clock: cfg.clock,
                    active: Some((shared, member)),
                    pending_store: None,
                    pending_state: None,
                    pending_hw: None,
                    join: None,
                    bootstrap: None,
                    accepts: HashMap::new(),
                    next_task: 1,
                    events,
                })
            }
            Mode::Join(code) => {
                let st = parse_state(&id, state)?;
                let jcfg = JoinConfig {
                    roster_conv: cfg.roster_conv.clone(),
                    clock: cfg.clock.clone(),
                    events: Some(forward_sink(&events)),
                    ..JoinConfig::default()
                };
                let jm = JoinMachine::new(clone_identity(&id), code, jcfg)?;
                Ok(Self {
                    id,
                    rconv: cfg.roster_conv,
                    clock: cfg.clock,
                    active: None,
                    pending_store: Some(store),
                    pending_state: Some(st),
                    pending_hw: hw_store,
                    join: Some(jm),
                    bootstrap: None,
                    accepts: HashMap::new(),
                    next_task: 1,
                    events,
                })
            }
            Mode::Bootstrap(rk) => {
                let st = parse_state(&id, state)?;
                let bcfg = BootstrapConfig {
                    roster_conv: cfg.roster_conv.clone(),
                    clock: cfg.clock.clone(),
                    events: Some(forward_sink(&events)),
                    ..BootstrapConfig::default()
                };
                let bm = BootstrapMachine::new(clone_identity(&id), rk, bcfg)?;
                Ok(Self {
                    id,
                    rconv: cfg.roster_conv,
                    clock: cfg.clock,
                    active: None,
                    pending_store: Some(store),
                    pending_state: Some(st),
                    pending_hw: hw_store,
                    join: None,
                    bootstrap: Some(bm),
                    accepts: HashMap::new(),
                    next_task: 1,
                    events,
                })
            }
        }
    }

    fn shared(&self) -> Option<&Arc<SharedRoster>> {
        self.active
            .as_ref()
            .map(|(s, _)| s)
            .or_else(|| self.join.as_ref().and_then(JoinMachine::shared_roster))
            .or_else(|| self.bootstrap.as_ref().and_then(BootstrapMachine::shared_roster))
    }

    pub(crate) fn identity(&self) -> &Identity {
        &self.id
    }

    pub(crate) fn roster_conv(&self) -> &str {
        &self.rconv
    }

    pub(crate) fn replay_convs(&self) -> Vec<String> {
        if let Some(jm) = &self.join {
            return jm.replay_convs();
        }
        vec![self.rconv.clone()]
    }

    pub(crate) fn roster(&self) -> Option<Roster> {
        self.shared().and_then(|s| s.with_roster(Clone::clone).ok())
    }

    pub(crate) fn stats(&self) -> Stats {
        self.active.as_ref().and_then(|(_, m)| m.stats().ok()).unwrap_or_default()
    }

    pub(crate) fn frozen(&self) -> Option<String> {
        self.shared().and_then(|s| s.frozen())
    }

    pub(crate) fn changes(&self) -> u64 {
        if let Some((sh, _)) = &self.active {
            sh.changes()
        } else if let Some(jm) = &self.join {
            jm.changes()
        } else if let Some(bm) = &self.bootstrap {
            bm.changes()
        } else {
            0
        }
    }

    pub(crate) fn status(&mut self) -> Status {
        if let Some((_, mem)) = &self.active
            && let Ok(st) = mem.status()
        {
            return st;
        }
        Status {
            cid: self.id.cid().to_owned(),
            fpr: self.id.fpr().short(),
            caught_up: self.caught_up(),
            roster_seq: 0,
            roster_target: self.hub_roster_len().unwrap_or(0),
            welcomed: self.hub_roster_len().is_some(),
            roster_len: self.roster().map(|r| r.len()),
            frozen: self.frozen(),
        }
    }

    pub(crate) fn on_welcome(&mut self, roster_last_seq: Option<i64>) {
        if let Some((sh, _)) = &self.active {
            let _ = sh.on_welcome(roster_last_seq);
        } else if let Some(jm) = self.join.as_mut() {
            let _ = jm.on_welcome(roster_last_seq);
        } else if let Some(bm) = self.bootstrap.as_mut() {
            let _ = bm.on_welcome(roster_last_seq);
        }
    }

    pub(crate) fn hub_roster_len(&self) -> Option<i64> {
        if let Some((sh, _)) = &self.active {
            sh.hub_roster_len()
        } else if let Some(jm) = &self.join {
            jm.hub_roster_len()
        } else if let Some(bm) = &self.bootstrap {
            bm.hub_roster_len()
        } else {
            None
        }
    }

    pub(crate) fn genesis_applied(&self) -> bool {
        self.shared().is_some_and(|s| s.genesis_applied())
    }

    pub(crate) fn caught_up(&mut self) -> bool {
        if let Some((_, mem)) = &self.active {
            let _ = mem.poll_timers();
        }
        self.shared().is_some_and(|s| s.caught_up())
    }

    pub(crate) fn handle(&mut self, m: &Incoming<'_>) -> Handled {
        let rest = pa_proto::id::parse_net_prefix(m.conv).map_or(m.conv, |(_, r)| r);
        if rest.starts_with("sys/pair/") {
            if let Some(jm) = self.join.as_mut()
                && m.conv == jm.pair_conv()
            {
                let _ = jm.handle(m);
            }
            if let Some((sh, _)) = &self.active {
                let g = sh.genesis().0;
                for act in self.accepts.values_mut() {
                    if !act.machine.is_finished() {
                        act.machine.handle_pair(m, g);
                    }
                }
            }
            return Handled::Consumed;
        }
        if let Some((_, mem)) = &self.active {
            return mem.handle(m);
        }
        if let Some(jm) = self.join.as_mut() {
            return jm.handle(m);
        }
        if let Some(bm) = self.bootstrap.as_mut() {
            return bm.handle(m);
        }
        Handled::Retry
    }

    pub(crate) fn note_peer_head(&mut self, signer: &Fpr, head: Head) -> Option<HeadStatus> {
        let (_, mem) = self.active.as_ref()?;
        mem.note_peer_head(signer, head).ok().flatten()
    }

    pub(crate) fn seal(&mut self, conv: &str, class: Class, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let Some((_, mem)) = &self.active else {
            return Err(Error::NotPinned);
        };
        mem.seal(conv, class, plaintext)
    }

    pub(crate) fn propose(&mut self, build: impl FnOnce(&Roster, i64) -> Result<Entry, RosterError>) -> Result<Proposal, Error> {
        if let Some((_, mem)) = &self.active {
            mem.propose(build)
        } else if let Some(bm) = &self.bootstrap {
            bm.propose(build)
        } else {
            Err(Error::NotPinned)
        }
    }

    pub(crate) fn propose_revoke(&mut self, target: Fpr) -> Result<Proposal, Error> {
        let Some((_, mem)) = &self.active else {
            return Err(Error::NotPinned);
        };
        mem.propose_revoke(target)
    }

    pub(crate) fn propose_add_by_me(&mut self, m: Member) -> Result<Proposal, Error> {
        let Some((_, mem)) = &self.active else {
            return Err(Error::NotPinned);
        };
        mem.propose_add_by_me(m)
    }

    pub(crate) fn propose_recovery_revoke(
        &mut self,
        rk: &RecoveryKey,
        target: Fpr,
        cascade: bool,
        seen: Option<Head>,
    ) -> Result<Proposal, Error> {
        if let Some((_, mem)) = &self.active {
            mem.propose_recovery_revoke(rk, target, cascade, seen)
        } else if let Some(bm) = &self.bootstrap {
            bm.propose_recovery_revoke(rk, target, cascade, seen)
        } else {
            Err(Error::NotPinned)
        }
    }

    pub(crate) fn propose_recovery_rotate(&mut self, old: &RecoveryKey, new: &RecoveryKey) -> Result<Proposal, Error> {
        if let Some((_, mem)) = &self.active {
            mem.propose_recovery_rotate(old, new)
        } else if let Some(bm) = &self.bootstrap {
            bm.propose_recovery_rotate(old, new)
        } else {
            Err(Error::NotPinned)
        }
    }

    pub(crate) fn propose_recovery_add(&mut self, rk: &RecoveryKey, m: Member) -> Result<Proposal, Error> {
        let Some((_, mem)) = &self.active else {
            return Err(Error::NotPinned);
        };
        mem.propose_recovery_add(rk, m)
    }

    pub(crate) fn proposal_status(&self, hash: &[u8; 32]) -> ProposalStatus {
        self.shared().map_or(ProposalStatus::Pending, |s| s.proposal_status(hash))
    }

    pub(crate) fn proposal_forget(&mut self, hash: &[u8; 32]) {
        if let Some(sh) = self.shared() {
            sh.proposal_forget(hash);
        }
    }

    pub(crate) fn revoke_preview(&self, f: &Fpr) -> Option<(Head, Vec<Rec>)> {
        self.shared()?.revoke_preview(f)
    }

    pub(crate) fn revoked_by(&self, hash: &[u8; 32]) -> Vec<Rec> {
        self.shared().map_or_else(Vec::new, |s| s.revoked_by(hash))
    }

    pub(crate) fn find(&self, q: &str, with_revoked: bool) -> Result<Rec, Error> {
        let sh = self.shared().ok_or(Error::NotPinned)?;
        sh.find(q, with_revoked)
    }

    pub(crate) fn recovery_id(&self) -> Option<String> {
        self.shared().and_then(|s| s.recovery_id())
    }

    pub(crate) fn second_welcomes(&self) -> u32 {
        self.join.as_ref().map_or(0, JoinMachine::second_welcomes)
    }

    pub(crate) fn join_progress(&self) -> Option<JoinProgress> {
        self.join.as_ref().map(JoinMachine::progress)
    }

    pub(crate) fn join_poll(&mut self) -> Result<Step<Joined>, Error> {
        let Some(jm) = self.join.as_mut() else {
            return Err(Error::WrongMode("配对"));
        };
        let mut pinned_head = None;
        let pending_hw = &mut self.pending_hw;
        let pending_store = &mut self.pending_store;
        let pending_state = &mut self.pending_state;
        let step = jm.poll_with_pin(|genesis, head| {
            if let Some(hs) = pending_hw.as_ref() {
                hs.save(genesis, head).map_err(Error::State)?;
            }
            if let (Some(store), Some(st)) = (pending_store.as_mut(), pending_state.as_mut()) {
                let prev_g = st.genesis;
                st.genesis = Some(genesis);
                st.high = None;
                if let Err(e) = store.save(&st.to_bytes()) {
                    st.genesis = prev_g;
                    return Err(Error::State(e));
                }
            }
            pinned_head = Some(head);
            Ok(())
        })?;
        if let Some(head) = pinned_head
            && let Some(sh) = jm.shared_roster().cloned()
        {
            if let Some(hw) = self.pending_hw.take() {
                sh.mount_high_water_store(Some(head), hw)?;
            } else {
                sh.mount_high_water(head)?;
            }
            if let (Some(store), Some(st)) = (self.pending_store.take(), self.pending_state.take()) {
                let mcfg = MemberConfig { clock: self.clock.clone(), events: Some(forward_sink(&self.events)) };
                let mem = Arc::new(MemberSession::from_parts(clone_identity(&self.id), st, store, sh.clone(), mcfg));
                self.active = Some((sh, mem));
            }
        }
        Ok(step)
    }

    pub(crate) fn accept_start(&mut self, code: &PairCode, kind: Kind, by: AcceptBy, allow_other: bool) -> Result<AcceptTask, Error> {
        if self.active.is_none() {
            return Err(Error::NotPinned);
        }
        let mut member = code.member.clone();
        member.kind = kind;
        let target_fpr = member.fpr();
        if self.accepts.values().any(|a| !a.machine.is_finished() && a.target_fpr == target_fpr) {
            return Err(Error::AlreadyPairing(member.cid));
        }
        let machine =
            AcceptMachine::new(code, kind, MailboxHome::default(), allow_other, &self.rconv)?.with_events(Some(forward_sink(&self.events)));
        let t = self.next_task;
        self.next_task += 1;
        self.accepts.insert(t, ActiveAccept { target_fpr, by, machine });
        Ok(AcceptTask(t))
    }

    pub(crate) fn accept_poll(&mut self, t: AcceptTask) -> Result<Step<Rec>, Error> {
        let Some((sh, mem)) = &self.active else {
            return Err(Error::NotPinned);
        };
        let Some(act) = self.accepts.get_mut(&t.0) else {
            return Err(Error::UnknownTask);
        };
        let signer = PairAcceptSigner::from_accept_by(&act.by);
        let res = act.machine.poll(sh, mem, signer);
        if act.machine.is_finished() {
            self.accepts.remove(&t.0);
        }
        res
    }

    pub(crate) fn accept_cancel(&mut self, t: AcceptTask) -> Option<AcceptCancelled> {
        let mut act = self.accepts.remove(&t.0)?;
        let (sh, _) = self.active.as_ref()?;
        Some(act.machine.cancel(sh))
    }

    pub(crate) fn bootstrap_poll(&mut self) -> Result<Step<Rec>, Error> {
        let Some(bm) = self.bootstrap.as_mut() else {
            return Err(Error::WrongMode("自举"));
        };
        let mut pinned_head = None;
        let pending_hw = &mut self.pending_hw;
        let pending_store = &mut self.pending_store;
        let pending_state = &mut self.pending_state;
        let step = bm.poll_with_pin(|genesis, head| {
            if let Some(hs) = pending_hw.as_ref() {
                hs.save(genesis, head).map_err(Error::State)?;
            }
            if let (Some(store), Some(st)) = (pending_store.as_mut(), pending_state.as_mut()) {
                let prev_g = st.genesis;
                st.genesis = Some(genesis);
                st.high = None;
                if let Err(e) = store.save(&st.to_bytes()) {
                    st.genesis = prev_g;
                    return Err(Error::State(e));
                }
            }
            pinned_head = Some(head);
            Ok(())
        })?;
        if let Some(head) = pinned_head
            && let Some(sh) = bm.shared_roster().cloned()
        {
            if let Some(hw) = self.pending_hw.take() {
                sh.mount_high_water_store(Some(head), hw)?;
            } else {
                sh.mount_high_water(head)?;
            }
            if let (Some(store), Some(st)) = (self.pending_store.take(), self.pending_state.take()) {
                let mcfg = MemberConfig { clock: self.clock.clone(), events: Some(forward_sink(&self.events)) };
                let mem = Arc::new(MemberSession::from_parts(clone_identity(&self.id), st, store, sh.clone(), mcfg));
                self.active = Some((sh, mem));
            }
            self.bootstrap = None;
        }
        Ok(step)
    }

    pub(crate) fn high_water(&self) -> Option<Head> {
        self.shared().and_then(|s| s.high_water())
    }

    pub(crate) fn pinned_genesis(&self) -> Option<[u8; 32]> {
        if let Some((_, mem)) = &self.active { mem.pinned_genesis_for_test() } else { self.pending_state.as_ref().and_then(|s| s.genesis) }
    }

    pub(crate) fn ctr_floor(&self) -> u64 {
        self.active.as_ref().map_or(0, |(_, m)| m.ctr_floor_for_test())
    }

    pub(crate) fn next_ctr_for_test(&mut self) -> u64 {
        self.active.as_ref().expect("已钉住").1.next_ctr_for_test()
    }

    pub(crate) fn set_sent_ctr_for_test(&mut self, conv: String, ctr: u64) {
        self.active.as_ref().expect("已钉住").1.set_sent_ctr_for_test(conv, ctr);
    }

    pub(crate) fn has_known_wait_for_test(&self, head_n: u32, fpr: Fpr) -> bool {
        self.active.as_ref().is_some_and(|(_, m)| m.has_known_wait_for_test(head_n, fpr))
    }

    pub(crate) fn known_wait_is_empty_for_test(&self) -> bool {
        self.active.as_ref().is_none_or(|(_, m)| m.known_wait_is_empty_for_test())
    }

    pub(crate) fn candidate_count(&self) -> Option<usize> {
        self.bootstrap.as_ref().and_then(BootstrapMachine::candidate_count)
    }

    #[allow(dead_code)]
    pub(crate) fn replace_events(&self, sink: Option<EventSink>) -> Result<Option<EventSink>, Error> {
        self.events.replace(sink)
    }
}

fn parse_state(id: &Identity, state: Option<&[u8]>) -> Result<State, Error> {
    let st = match state {
        Some(b) => State::from_bytes(b).map_err(|e| Error::Store(StoreError::StateFormat(e)))?,
        None => State::new(id.cid()),
    };
    if st.cid != id.cid() {
        return Err(Error::Store(StoreError::StateFormat(format!("状态是 {:?} 的，身份是 {:?}", st.cid, id.cid()))));
    }
    Ok(st)
}

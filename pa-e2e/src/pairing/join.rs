//! 新成员配对（`pair join`）sans-IO 状态机（原生支持 PAR1 与 PAR2 M1+M2）。

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use crate::keys::{Fpr, Identity, Kind, NetGenesis, short_hex};
use crate::member_session::unix_ms;
use crate::pair::{PairAck, PairCode, Welcome};
use crate::roster::{Head, HeadStatus, Rec};
use crate::session_types::{Clock, DEFAULT_ROSTER_CONV, Error, Event, EventSink, Handled, Incoming, JoinProgress, Joined, JoinedBy, Step};
use crate::shared::{EventDispatcher, HOME_UNREACHABLE_AFTER, HubLinkEvent, HubLinkLog, SharedRoster, SharedRosterConfig};

use super::{
    MAX_EARLY_ROSTER_BYTES, MAX_EARLY_ROSTER_MSGS, MAX_PAIR_ACKS, WELCOME_MAGIC, derive_pair_conv, forward_sink,
    pin_member_dir_with_high_water,
};

struct EarlyMsg {
    conv: String,
    seq: i64,
    cseq: i64,
    from: String,
    body: Vec<u8>,
}

/// 构造 [`JoinMachine`] 的配置。
pub struct JoinConfig {
    /// 名册会话（PAR1 如 `sys/roster`，PAR2 如 `<net_id>/sys/roster`）。
    pub roster_conv: String,
    pub clock: Clock,
    pub home_unreachable_after: Duration,
    pub events: Option<EventSink>,
    /// 是否启用 PAR2 M2 操作规则（默认 `true`，同时兼容 PAR1 与 PAR2 M1/M2）。
    pub enable_m2_ops: bool,
}

impl Default for JoinConfig {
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

/// 新成员 N 的无网络配对状态机：
/// 1. 收到首条 MAC 校验通过的 `Welcome` 后在内存创建 [`SharedRoster`] 并重放早到名册消息（未确认前绝不写盘）；
/// 2. 名册追平后核对 `r.confirm(w, id)`，区分 `RevokedDuringJoin` 与 `PairCodeLeaked`；
/// 3. 核对通过后调用 `pin`（或 [`JoinMachine::poll_pin_dir`] 严格先 `roster_high.json` 后 `state.json` 落盘），
///    产出 [`Step::Publish`] 发送 [`PairAck`]，下一次 poll 返回 [`Step::Done`]；
/// 4. 完成后仍可继续喂入 `pconv` / `rconv` 支撑 `settle` 观察窗检测 `SecondWelcome`（`rconv` 出错/中毒严守 [`Handled::Retry`]）。
pub struct JoinMachine {
    id: Identity,
    code: PairCode,
    rconv: String,
    pconv: String,
    clock: Clock,
    home_unreachable_after: Duration,
    enable_m2_ops: bool,
    events: Arc<EventDispatcher>,
    shared: Option<Arc<SharedRoster>>,
    pre_welcomed: bool,
    pre_roster_target: i64,
    pre_roster_seq: i64,
    /// 共享名册建好之前收到的信箱连接事件（宿主走 [`Self::on_hub_event`] 时才有）；建好时补喂给它。
    link: Option<HubLinkLog>,
    early_roster: Vec<EarlyMsg>,
    early_bytes: usize,
    welcomes: Vec<Welcome>,
    second: u32,
    last_err: Option<String>,
    done: Option<Joined>,
    changes: u64,
}

impl JoinMachine {
    pub fn new(id: Identity, code: PairCode, cfg: JoinConfig) -> Result<Self, Error> {
        if !crate::pair::valid_roster_conv(&cfg.roster_conv) {
            return Err(Error::BadRosterConv(cfg.roster_conv));
        }
        let pconv = derive_pair_conv(&cfg.roster_conv, id.cid());
        Ok(Self {
            id,
            code,
            rconv: cfg.roster_conv,
            pconv,
            clock: cfg.clock,
            home_unreachable_after: cfg.home_unreachable_after,
            enable_m2_ops: cfg.enable_m2_ops,
            events: Arc::new(EventDispatcher::new(cfg.events)),
            shared: None,
            pre_welcomed: false,
            pre_roster_target: 0,
            pre_roster_seq: 0,
            link: None,
            early_roster: Vec::new(),
            early_bytes: 0,
            welcomes: Vec::new(),
            second: 0,
            last_err: None,
            done: None,
            changes: 0,
        })
    }

    pub fn identity(&self) -> &Identity {
        &self.id
    }

    pub fn code(&self) -> &PairCode {
        &self.code
    }

    pub fn roster_conv(&self) -> &str {
        &self.rconv
    }

    pub fn pair_conv(&self) -> &str {
        &self.pconv
    }

    pub fn replay_convs(&self) -> Vec<String> {
        vec![self.rconv.clone(), self.pconv.clone()]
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

    pub fn second_welcomes(&self) -> u32 {
        self.second
    }

    pub fn is_done(&self) -> bool {
        self.done.is_some()
    }

    pub fn joined(&self) -> Option<&Joined> {
        self.done.as_ref()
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

    pub fn progress(&self) -> JoinProgress {
        let last_err = if self.done.is_none() && self.second == 0 {
            self.frozen().map(|fz| format!("名册已冻结：{fz}")).or_else(|| self.last_err.clone())
        } else {
            self.last_err.clone()
        };
        JoinProgress { welcomes: self.welcomes.len(), second: self.second, last_err }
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
            self.early_roster.clear();
            self.early_bytes = 0;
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
        self.early_roster.clear();
        self.early_bytes = 0;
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

    /// 处理配对会话、名册会话或业务会话上的入站消息。
    /// - 配对会话上的 `Welcome` 在配对完成后仍继续检测不同创世的 `SecondWelcome`（支撑 `settle` 观察窗）；
    /// - 名册会话在 `SharedRoster` 就绪后交其处理，锁中毒/异常返回 [`Handled::Retry`]（绝不盲目 ack）；
    /// - 首条 `Welcome` 到达前的早到名册消息按上限缓冲，满额返回 [`Handled::Retry`]；
    /// - 其他业务会话消息在未钉住前返回 [`Handled::Retry`]。
    pub fn handle(&mut self, m: &Incoming<'_>) -> Handled {
        if m.conv == self.pconv {
            if m.body.starts_with(WELCOME_MAGIC) {
                self.on_welcome_msg(m);
            }
            return Handled::Consumed;
        }
        if m.conv == self.rconv {
            if let Some(sh) = &self.shared {
                return match sh.handle_roster(m) {
                    Ok(_) => Handled::Consumed,
                    Err(_) => Handled::Retry,
                };
            }
            if self.early_roster.len() < MAX_EARLY_ROSTER_MSGS && self.early_bytes.saturating_add(m.body.len()) <= MAX_EARLY_ROSTER_BYTES {
                self.early_bytes += m.body.len();
                self.pre_roster_seq = self.pre_roster_seq.max(m.seq);
                self.early_roster.push(EarlyMsg {
                    conv: m.conv.to_owned(),
                    seq: m.seq,
                    cseq: m.cseq,
                    from: m.from.to_owned(),
                    body: m.body.to_vec(),
                });
                self.changes += 1;
                return Handled::Consumed;
            }
            return Handled::Retry;
        }
        Handled::Retry
    }

    fn on_welcome_msg(&mut self, m: &Incoming<'_>) {
        let now_ms = unix_ms((self.clock)());
        let w = match Welcome::parse(m.body).and_then(|w| w.check(&self.code, now_ms).map(|()| w)) {
            Ok(w) => w,
            Err(e) => {
                self.emit(Event::WelcomeSkip { seq: m.seq, from: m.from.to_owned(), err: e.to_string() });
                return;
            }
        };
        let pinned = self.shared.as_ref().map(|s| s.genesis().0);
        match pinned {
            None if self.done.is_none() => {
                let Ok(sh) = SharedRoster::new(
                    NetGenesis(w.genesis),
                    SharedRosterConfig {
                        roster_conv: self.rconv.clone(),
                        clock: self.clock.clone(),
                        home_unreachable_after: self.home_unreachable_after,
                        events: Some(forward_sink(&self.events)),
                        enable_m2_ops: self.enable_m2_ops,
                        high_store: None,
                        initial_high: None,
                    },
                ) else {
                    return;
                };
                let sh = Arc::new(sh);
                self.emit(Event::Pinned { genesis: short_hex(&w.genesis), by: short_hex(&w.by), from: m.from.to_owned() });
                match self.link.take() {
                    // 宿主按会话号喂的：补喂（不比当初逐个喂的松）
                    Some(log) => {
                        for ev in log.replay() {
                            let _ = sh.on_hub_event(&ev);
                        }
                    }
                    // 只用过不带会话号的 `on_welcome`（测试、模拟）：照旧按最后那个 welcome
                    None if self.pre_welcomed => {
                        let _ = sh.on_welcome(Some(self.pre_roster_target));
                    }
                    None => {}
                }
                for em in self.early_roster.drain(..) {
                    let inc = Incoming { conv: &em.conv, seq: em.seq, cseq: em.cseq, from: &em.from, body: &em.body };
                    let _ = sh.handle_roster(&inc);
                }
                self.early_bytes = 0;
                self.welcomes.push(w);
                self.shared = Some(sh);
            }
            Some(g) if g != w.genesis => {
                self.second += 1;
                self.emit(Event::SecondWelcome { seq: m.seq, from: m.from.to_owned(), genesis: short_hex(&w.genesis) });
            }
            None => {}
            Some(_) if self.done.is_some() => {}
            Some(_) if self.welcomes.len() >= MAX_PAIR_ACKS => {
                self.second += 1;
                self.emit(Event::WelcomeFlood { seq: m.seq, from: m.from.to_owned() });
            }
            Some(_) => {
                self.welcomes.push(w);
            }
        }
        self.changes += 1;
    }

    /// 推进配对：全部收到的欢迎逐一核对，核对通过时先调用 `pin(genesis, head)` 落盘，
    /// 再返回 [`Step::Publish`]（发送 [`PairAck`]）；发出后再次 poll 返回 [`Step::Done`]。
    pub fn poll_with_pin(&mut self, pin: impl FnOnce([u8; 32], Head) -> Result<(), Error>) -> Result<Step<Joined>, Error> {
        if let Some(done) = &self.done {
            return Ok(Step::Done(done.clone()));
        }
        if self.second > 0 {
            return Err(Error::PairCodeLeaked(self.last_err.clone()));
        }
        let Some(sh) = self.shared.as_ref() else {
            return Ok(Step::Wait);
        };
        if sh.is_poisoned() {
            return Err(Error::Poisoned);
        }
        if let Some(fz) = sh.hard_freeze() {
            return Err(Error::Frozen(fz));
        }
        if self.welcomes.is_empty() || !sh.caught_up() {
            return Ok(Step::Wait);
        }

        enum ConfirmOutcome {
            Matched { kind: Kind, welcome: Box<Welcome>, by: JoinedBy, genesis: [u8; 32], save_head: Head },
            Revoked,
            Bad { head_n: u32, by: String, err: String },
            Pending(Option<String>),
        }

        let outcome = sh.with_roster(|r| {
            let mut last_err = None;
            for w in &self.welcomes {
                match r.confirm(w, &self.id) {
                    Ok(kind) => {
                        let by = match r.lookup(&Fpr(w.by)) {
                            Some(rec) => JoinedBy::Member { cid: rec.member.cid.clone(), fpr: rec.fpr },
                            None => JoinedBy::Recovery,
                        };
                        let genesis = r.genesis();
                        let save_head = r.head().unwrap_or(w.head);
                        return ConfirmOutcome::Matched { kind, welcome: Box::new(w.clone()), by, genesis, save_head };
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        last_err = Some(msg.clone());
                        if r.check_head(&w.head) != HeadStatus::Ahead {
                            if r.lookup(&self.id.fpr()).is_some_and(Rec::is_revoked) {
                                return ConfirmOutcome::Revoked;
                            }
                            return ConfirmOutcome::Bad { head_n: w.head.n, by: short_hex(&w.by), err: msg };
                        }
                    }
                }
            }
            ConfirmOutcome::Pending(last_err)
        })?;

        match outcome {
            ConfirmOutcome::Revoked => Err(Error::RevokedDuringJoin),
            ConfirmOutcome::Bad { head_n, by, err } => {
                self.emit(Event::WelcomeBad { head_n, by, err: err.clone() });
                self.last_err = Some(err.clone());
                self.second += 1;
                Err(Error::PairCodeLeaked(Some(err)))
            }
            ConfirmOutcome::Pending(lerr) => {
                self.last_err = lerr;
                Ok(Step::Wait)
            }
            ConfirmOutcome::Matched { kind, welcome, by, genesis, save_head } => {
                pin(genesis, save_head)?;
                let ack = PairAck::create(&self.id, welcome.genesis, welcome.head);
                self.done = Some(Joined { kind, by, roster_id: short_hex(&genesis) });
                self.changes += 1;
                Ok(Step::Publish { conv: self.pconv.clone(), body: ack })
            }
        }
    }

    /// 目录模式便捷推进：核对通过后严格按 **先 `roster_high.json` 后 `state.json`** 原子钉住 `dir`。
    pub fn poll_pin_dir(&mut self, dir: &Path) -> Result<Step<Joined>, Error> {
        let cid = self.id.cid().to_owned();
        self.poll_with_pin(|genesis, head| {
            let _hw = pin_member_dir_with_high_water(dir, &cid, genesis, head)?;
            Ok(())
        })
    }
}

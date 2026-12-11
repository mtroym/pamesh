//! 每个本地身份独占的会话状态机（`docs/specs/e2e.md` §5）与 PAR1/PAR2 人层会话权限规则（同一文件 §3.1）。
//!
//! - [`MemberSession`] 独占单个本地身份的私钥（[`Identity`]）、独立 `0700` 目录（[`crate::DirStore`]）及 `state.json` 单写者；
//! - 多个同机 [`MemberSession`] 挂载到同一份 [`Arc<SharedRoster>`]；
//! - 全 crate 严格遵守单向锁序：**`MemberSession` → `SharedRoster`**（绝不反向加锁）；
//! - `state.json` 落盘、加解密只拿着本身份的锁做，判定用的名册在 `SharedRoster` 的锁里先取好（慢盘不堵 Link 和同机别的身份）；
//! - 任一锁中毒均 fail-closed：拒绝 `seal`、`propose`，`handle` 返回 [`Handled::Retry`] 不交付任何消息。

mod ns;

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::envelope::{Class, EnvError, Envelope, Header, Verified, seal};
use crate::keys::{Fpr, Identity, Kind, Member, RecoveryKey, short_hex};
use crate::par2::{MailboxHome, Par2Key, SetHomeTarget, SigRole};
use crate::roster::{Entry, Head, HeadStatus, Roster, RosterError};
use crate::session_types::{
    ACTION_MAX_SKEW, Clock, Error, Event, EventSink, Handled, Incoming, Message, Proposal, ProposalStatus, ROSTER_WAIT, RejectReason,
    Stats, Status,
};
use crate::shared::{EnvHead, EnvHeadKey, EventDispatcher, SharedInner, SharedRoster, elapsed};
use crate::store::{State, StateStore, StoreError, open_dir_read_only, open_dir_split};

use ns::{ConvNs, may_author_in, parse_conv_for_roster, recipients};

/// 陌生签名者同时在等的不同名册头序号上限。
const MAX_WAIT_CLAIMS: usize = 64;
/// 发送计数器每次往前预留的纳秒跨度：重启、时钟回拨后也不重用。
const CTR_RESERVE_NS: u64 = 10 * 60 * 1_000_000_000;

pub(crate) fn unix_ms(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)
}

pub(crate) fn unix_ns(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64)
}

/// 构造 [`MemberSession`] 的配置。
pub struct MemberConfig {
    pub clock: Clock,
    pub events: Option<EventSink>,
}

impl Default for MemberConfig {
    fn default() -> Self {
        Self { clock: Arc::new(SystemTime::now), events: None }
    }
}

/// 业务信封在 `SharedRoster` 锁里验过签、要放锁以后记 `ctr`、解密、落盘再交付的那一半（[`MemberInner::finish_envelope`]）。
pub(crate) struct EnvCommit {
    env: Verified,
    key: (String, Fpr),
    last: Option<u64>,
    why: Option<RejectReason>,
    cid: String,
    kind: Kind,
}

/// `seal` 在 `SharedRoster` 锁里取好的名册视图：收件人和名册头（加密、签名、落盘放锁以后做）。
pub(crate) struct SealPlan {
    to: Vec<Member>,
    head: Head,
}

/// 单身份独占的内部状态（`state.json` 永不写 `roster_acc`，事件先暂存到 `buffered_events` 放锁后派发）。
pub(crate) struct MemberInner {
    pub(crate) store: Box<dyn StateStore>,
    pub(crate) st: State,
    pub(crate) last_ctr: u64,
    pub(crate) buffered_events: Vec<Event>,
    pub(crate) wait_since: HashMap<u32, SystemTime>,
    pub(crate) stuck_len: Option<u32>,
    pub(crate) known_wait: HashMap<(u32, Fpr), SystemTime>,
    pub(crate) stats: Stats,
}

impl MemberInner {
    pub(crate) fn new(store: Box<dyn StateStore>, st: State) -> Self {
        Self {
            last_ctr: st.ctr_floor,
            store,
            st,
            buffered_events: Vec::new(),
            wait_since: HashMap::new(),
            stuck_len: None,
            known_wait: HashMap::new(),
            stats: Stats::default(),
        }
    }

    pub(crate) fn take_events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.buffered_events)
    }

    pub(crate) fn emit(&mut self, ev: Event) {
        self.buffered_events.push(ev);
    }

    pub(crate) fn save(&mut self) -> io::Result<()> {
        self.st.high = None;
        let b = self.st.to_bytes();
        self.store.save(&b)?;
        if let Some(w) = self.store.take_warning() {
            self.emit(Event::StateError { err: format!("目录 fsync 失败（状态文件已更新）：{w}") });
        }
        Ok(())
    }

    pub(crate) fn reject(&mut self, why: RejectReason, m: &Incoming<'_>, detail: String) -> Handled {
        *self.stats.rejected.entry(why).or_default() += 1;
        self.emit(Event::Reject { why, conv: m.conv.to_owned(), seq: m.seq, from: m.from.to_owned(), detail });
        Handled::Consumed
    }

    pub(crate) fn clamp_waits(&mut self, now: SystemTime) {
        for t in self.wait_since.values_mut() {
            if now < *t {
                *t = now;
            }
        }
        for t in self.known_wait.values_mut() {
            if now < *t {
                *t = now;
            }
        }
    }

    pub(crate) fn clear_waits_below(&mut self, len: u32) {
        self.wait_since.retain(|k, _| *k >= len);
        self.known_wait.retain(|k, _| k.0 >= len);
    }

    pub(crate) fn next_ctr(&mut self, now: SystemTime) -> u64 {
        let c = unix_ns(now).max(self.last_ctr + 1);
        if c > self.st.ctr_floor {
            self.st.ctr_floor = c + CTR_RESERVE_NS;
        }
        self.last_ctr = c;
        c
    }

    fn wait_unknown(&mut self, roster_len: u32, claim: u32, now: SystemTime, m: &Incoming<'_>) -> Handled {
        let first = self.wait_since.get(&claim).copied();
        if self.stuck_len == Some(roster_len) || (first.is_none() && self.wait_since.len() >= MAX_WAIT_CLAIMS) {
            return self.reject(RejectReason::UnknownSigner, m, format!("head_n={claim} stuck"));
        }
        let Some(mut first) = first else {
            self.wait_since.insert(claim, now);
            return Handled::Retry;
        };
        if now < first {
            self.wait_since.insert(claim, now);
            first = now;
        }
        let waited = elapsed(now, first);
        if waited < ROSTER_WAIT {
            return Handled::Retry;
        }
        self.stuck_len = Some(roster_len);
        self.wait_since.clear();
        self.emit(Event::WaitExpired { head_n: claim, local: roster_len, signer: None });
        self.reject(RejectReason::UnknownSigner, m, format!("head_n={claim} waited_s={}", waited.as_secs()))
    }

    fn wait_known(&mut self, roster_len: u32, key: (u32, Fpr), now: SystemTime, m: &Incoming<'_>) -> Handled {
        let Some(mut first) = self.known_wait.get(&key).copied() else {
            self.known_wait.insert(key, now);
            return Handled::Retry;
        };
        if now < first {
            self.known_wait.insert(key, now);
            first = now;
        }
        let waited = elapsed(now, first);
        if waited < ROSTER_WAIT {
            return Handled::Retry;
        }
        self.known_wait.remove(&key);
        self.emit(Event::WaitExpired { head_n: key.0, local: roster_len, signer: Some(key.1) });
        self.reject(RejectReason::HeadAhead, m, format!("head_n={} waited_s={}", key.0, waited.as_secs()))
    }

    /// 处理一条业务信封的前一半（拿着 `SharedRoster` 的锁）：解析、名册与权限、验签、名册头、防重放、动作新鲜度。
    /// 有结论的直接 `Err(结论)`，其余 `Ok(EnvCommit)`，由 [`Self::finish_envelope`] 放锁以后做完。
    pub(crate) fn on_envelope_with(
        &mut self,
        id: &Identity,
        shared: &mut SharedInner,
        now: SystemTime,
        m: &Incoming<'_>,
        emit_shared: &mut dyn FnMut(Event),
    ) -> Result<EnvCommit, Handled> {
        self.clamp_waits(now);
        shared.poll_timers(emit_shared);
        if self.st.genesis.is_none() || !shared.envelope_ready(emit_shared) {
            return Err(Handled::Retry);
        }
        // 1–2. 严格解析；conv 一致且在允许命名空间内
        let Ok(env) = Envelope::parse(m.body) else {
            return Err(self.reject(RejectReason::Format, m, String::new()));
        };
        if env.header().conv != m.conv {
            return Err(self.reject(RejectReason::ConvMismatch, m, format!("env_conv={}", env.header().conv)));
        }
        let Some(ns) = parse_conv_for_roster(&shared.roster, m.conv) else {
            return Err(self.reject(RejectReason::Conv, m, String::new()));
        };
        let head = env.header().head;
        let signer = env.signer();
        let local = shared.roster.len();
        // 3. 签名者
        let Some(rec) = shared.roster.lookup(&signer).cloned() else {
            if !shared.home_connected {
                // 与 home 断开期间需要更新名册才判得了的信封一律稍后重试，不判离谱、不计 2 分钟（`docs/specs/e2e.md` §3.2 第 3、6 步）
                return Err(Handled::Retry);
            }
            if shared.head_bogus(&head) || shared.roster.check_head(&head) != HeadStatus::Ahead {
                return Err(self.reject(RejectReason::UnknownSigner, m, format!("signer={}", signer.short())));
            }
            return Err(self.wait_unknown(local, head.n, now, m));
        };
        if rec.is_revoked() {
            return Err(self.reject(RejectReason::Revoked, m, format!("signer={}/{}", rec.member.cid, rec.fpr.short())));
        }
        if rec.member.cid != m.from {
            return Err(self.reject(RejectReason::FromMismatch, m, format!("signer={}", rec.member.cid)));
        }
        // 4. 验签
        let Ok(env) = env.verify(&rec.member) else {
            return Err(self.reject(RejectReason::BadSig, m, String::new()));
        };
        let h = env.header().clone();
        // 5. 权限（含 PAR2 人层规则，恒先于名册头校验，防止跨人以未知 cid 触发 fork_freeze / head_ahead）
        if shared.roster.is_par2()
            && rec.member.kind == Kind::Device
            && let ConvNs::Node { cid, .. } = ns
            && shared.roster.cid_owner(cid).is_none()
        {
            let Some(signer_pid) = shared.roster.member_owner(&rec.fpr) else {
                return Err(self.reject(RejectReason::Revoked, m, format!("signer={}", rec.member.cid)));
            };
            if shared.roster.person(signer_pid).is_none_or(|p| p.is_revoked()) {
                return Err(self.reject(RejectReason::Revoked, m, format!("signer={}", rec.member.cid)));
            }
            if !shared.home_connected {
                return Err(Handled::Retry);
            }
            if shared.head_bogus(&head) {
                return Err(self.reject(RejectReason::Conv, m, format!("unknown_node signer={} head_n={}", rec.member.cid, head.n)));
            }
            if shared.roster.check_head(&head) == HeadStatus::Ahead {
                // 兼容同人 add(node) 信封先于名册到达：仅暂缓在本地 wait_known，归属未明前不跨人推进全局 shared.head_ahead
                return Err(self.wait_known(local, (head.n, signer), now, m));
            }
            return Err(self.reject(RejectReason::Conv, m, format!("unknown_node signer={}", rec.member.cid)));
        }
        if let Err(why) = may_author_in(&shared.roster, m.conv, &rec, h.class) {
            return Err(self.reject(why, m, format!("signer={} class={}", rec.member.cid, h.class)));
        }
        // 6. 名册头（判离谱、核对、记账都在共享名册那一侧，见 `SharedInner::envelope_head`）。同一封信按（签名者、ctr、名册头）认，
        //    重投只按第一次处理记；防重放在第 7 步、按（会话、签名者）记，回 `Retry` 或拒收的信没推进 ctr
        let key = EnvHeadKey { signer, ctr: h.ctr, head };
        match shared.envelope_head(key, rec.member.kind == Kind::Device, now, m.conv, m.seq, emit_shared) {
            EnvHead::Bogus => {
                return Err(self.reject(RejectReason::HeadBogus, m, format!("signer={} head_n={}", rec.member.cid, head.n)));
            }
            EnvHead::Forked => {
                let ev = format!("conv={} seq={} signer={} head={}/{}", m.conv, m.seq, rec.member.cid, head.n, short_hex(&head.h));
                if rec.member.kind == Kind::Device {
                    shared.fork_freeze(ev, emit_shared);
                    return Err(Handled::Retry);
                }
                emit_shared(Event::ForkClaim { evidence: ev });
                return Err(self.reject(RejectReason::ForkClaim, m, String::new()));
            }
            EnvHead::Ahead => {
                if !shared.home_connected {
                    // 与 home 断开期间不计 2 分钟等待（`docs/specs/e2e.md` §3.2 第 6 步）
                    return Err(Handled::Retry);
                }
                return Err(self.wait_known(local, (head.n, signer), now, m));
            }
            EnvHead::Known => {}
        }
        // 7. 防重放
        let key = (m.conv.to_owned(), signer);
        let last = self.st.recv.get(&key).copied();
        if last.is_some_and(|l| h.ctr <= l) {
            self.stats.dups += 1;
            return Err(Handled::Consumed);
        }
        // 8. 动作：仅目标节点查新鲜度、断链与 HomeUnreachable（`docs/specs/e2e.md` §3.2 第 8 步；名册喂入方停摆同样按 HomeUnreachable）
        let mut why = None;
        let is_own_node = matches!(ns, ConvNs::Node { cid, .. } if cid == id.cid());
        if h.class == Class::Action && is_own_node {
            if shared.home_unreachable || shared.feeder.down {
                why = Some(RejectReason::HomeUnreachable);
            } else {
                let skew = (i128::from(unix_ms(now)) - i128::from(h.ts_ms)).unsigned_abs();
                if skew > ACTION_MAX_SKEW.as_millis() {
                    why = Some(RejectReason::StaleAction);
                } else if h.prev_ctr != last.unwrap_or(0) {
                    why = Some(RejectReason::ActionGap);
                }
            }
        }
        Ok(EnvCommit { env, key, last, why, cid: rec.member.cid, kind: rec.member.kind })
    }

    /// 业务信封的后一半（只拿着本身份的锁）：记 `ctr`、解密、同步落盘 `state.json`，落盘失败退回并稍后重试，成功才交付。
    pub(crate) fn finish_envelope(&mut self, id: &Identity, c: EnvCommit, m: &Incoming<'_>) -> Handled {
        let EnvCommit { env, key, last, mut why, cid, kind } = c;
        let h = env.header().clone();
        // 9. 签名对、有权限的一律记 ctr（含 HomeUnreachable / StaleAction / ActionGap 拒收，确保 prev_ctr 链不断）
        self.st.recv.insert(key.clone(), h.ctr);
        let mut pt = None;
        let mut not_for_me = false;
        if why.is_none() {
            match env.open(id) {
                Ok(b) => pt = Some(b),
                Err(EnvError::NotForMe) => not_for_me = true,
                Err(_) => why = Some(RejectReason::Open),
            }
        }
        // 10. 同步落盘 state.json 后再交付
        if let Err(e) = self.save() {
            match last {
                Some(l) => self.st.recv.insert(key, l),
                None => self.st.recv.remove(&key),
            };
            self.emit(Event::StateError { err: e.to_string() });
            return Handled::Retry;
        }
        if let Some(why) = why {
            let mut d = format!("signer={cid} class={}", h.class);
            if why == RejectReason::ActionGap {
                d.push_str(&format!(" prev_ctr={} last={}", h.prev_ctr, last.unwrap_or(0)));
            }
            return self.reject(why, m, d);
        }
        if not_for_me {
            self.stats.not_for_me += 1;
            return Handled::Consumed;
        }
        self.stats.delivered += 1;
        Handled::Deliver(Message {
            conv: m.conv.to_owned(),
            seq: m.seq,
            cseq: m.cseq,
            from: cid,
            kind,
            class: h.class,
            ts_ms: h.ts_ms,
            body: pt.expect("未拒收且是给自己的就解出了明文"),
        })
    }

    /// `seal` 的前一半（拿着 `SharedRoster` 的锁）：冻结、追平、本身份在册与发信权限，取好收件人和名册头。
    pub(crate) fn seal_check(
        &self,
        id: &Identity,
        shared: &mut SharedInner,
        conv: &str,
        class: Class,
        emit_shared: &mut dyn FnMut(Event),
    ) -> Result<SealPlan, Error> {
        if self.st.genesis.is_none() {
            return Err(Error::NotPinned);
        }
        if let Some(f) = shared.freeze().map(str::to_owned) {
            shared.flush_pending_old_format(emit_shared);
            return Err(Error::Frozen(f));
        }
        if !shared.caught_up_with(false, emit_shared) {
            return Err(Error::RosterBehind);
        }
        let me = shared.roster.lookup(&id.fpr()).filter(|r| !r.is_revoked()).ok_or(Error::NotInRoster)?.clone();
        may_author_in(&shared.roster, conv, &me, class).map_err(|why| Error::Forbidden {
            kind: me.member.kind,
            conv: conv.to_owned(),
            class,
            why,
        })?;
        let to = recipients(&shared.roster, conv)?;
        let head = shared.roster.head().expect("在册就有创世");
        Ok(SealPlan { to, head })
    }

    /// `seal` 的后一半（只拿着本身份的锁）：分配计数器、加密签名、落盘 `state.json`，失败退回计数器。
    pub(crate) fn seal_commit(
        &mut self,
        id: &Identity,
        plan: SealPlan,
        now: SystemTime,
        conv: &str,
        class: Class,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let (prev_floor, prev_last, prev_sent) = (self.st.ctr_floor, self.last_ctr, self.st.sent.get(conv).copied());
        let ctr = self.next_ctr(now);
        let h = Header { conv: conv.to_owned(), class, ctr, prev_ctr: prev_sent.unwrap_or(0), ts_ms: unix_ms(now), head: plan.head };
        let res = match seal(id, &h, &plan.to, plaintext) {
            Ok(s) => {
                self.st.sent.insert(conv.to_owned(), ctr);
                self.save().map(|()| s).map_err(Error::State)
            }
            Err(e) => Err(Error::Seal(e)),
        };
        match res {
            Ok(s) => {
                for m in s.skipped {
                    self.emit(Event::RecipientSkipped { conv: conv.to_owned(), cid: m.cid });
                }
                self.stats.sealed += 1;
                Ok(s.bytes)
            }
            Err(e) => {
                (self.st.ctr_floor, self.last_ctr) = (prev_floor, prev_last);
                match prev_sent {
                    Some(p) => self.st.sent.insert(conv.to_owned(), p),
                    None => self.st.sent.remove(conv),
                };
                Err(e)
            }
        }
    }
}

/// 单个本地身份的线程安全会话（`docs/specs/e2e.md` §5）：
/// - 独占私钥 [`Identity`] 与独立 `state.json` 单写者（[`StateStore`]）；
/// - 共享一份 [`Arc<SharedRoster>`]（按 `NetGenesis` 共享，只读无私钥）；
/// - 全流程严格遵守单向锁序：**`MemberSession.inner` → `SharedRoster.inner`**；
/// - 任一锁中毒立即 fail-closed，绝不调用 `into_inner()`。
pub struct MemberSession {
    id: Identity,
    shared: Arc<SharedRoster>,
    clock: Clock,
    inner: Mutex<MemberInner>,
    events: EventDispatcher,
}

impl fmt::Debug for MemberSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemberSession")
            .field("id", &self.id)
            .field("net_id", &self.shared.genesis().net_id())
            .field("poisoned", &self.is_poisoned())
            .finish_non_exhaustive()
    }
}

impl MemberSession {
    pub(crate) fn from_parts(id: Identity, st: State, store: Box<dyn StateStore>, shared: Arc<SharedRoster>, cfg: MemberConfig) -> Self {
        Self { id, shared, clock: cfg.clock, inner: Mutex::new(MemberInner::new(store, st)), events: EventDispatcher::new(cfg.events) }
    }

    /// 打开该身份专属的 `0700` 成员目录（独立文件锁 + `state.json`），挂载到共享名册 `shared`。
    /// 若目录中存在旧版 `state.json.roster_acc`，先 `fsync` 落盘 `roster_high.json` 再清空 `state.json.roster_acc`，
    /// 并将 `roster_high.json` 写句柄与高水位一并挂载进 `shared` 持久同步落盘。
    pub fn open_dir(dir: &Path, shared: Arc<SharedRoster>, cfg: MemberConfig) -> Result<Self, Error> {
        let (id, st, store, hw, hw_file) = open_dir_split(dir)?;
        if st.genesis != Some(shared.genesis().0) {
            return Err(Error::NotPinned);
        }
        shared.mount_high_water_store(hw, Box::new(hw_file))?;
        Ok(Self::from_parts(id, st, Box::new(store), shared, cfg))
    }

    /// 只读打开成员目录、挂载到 `shared`：和 [`Self::open_dir`] 一样拿目录锁（守护进程开着同一个目录时报
    /// [`StoreError::Locked`]），但不改目录里的任何文件。落盘的高水位（`roster_high.json`，旧版目录还有 `state.json.roster_acc`）
    /// 只经 [`SharedRoster::mount_high_water`] 纳入防回滚核对，不挂写句柄：Hub 给的名册在高水位那一条对不上照样按分叉冻结，
    /// 名册长得再多，落盘的高水位也不动。写 `state.json` 一律报错（处理名册消息不写它）。
    ///
    /// 给只看不改的命令用：反复运行结论不变，也不会把这台机器落盘的防回滚状态推进到 Hub 这次给的名册头。`shared` 自己挂着
    /// 高水位存储（[`crate::SharedRosterConfig::high_store`]、[`SharedRoster::mount_high_water_store`]）的话照样会落盘，
    /// 调用方要给一个没挂存储的。
    pub fn open_dir_read_only(dir: &Path, shared: Arc<SharedRoster>, cfg: MemberConfig) -> Result<Self, Error> {
        let (id, mut st, store, hw) = open_dir_read_only(dir)?;
        if st.genesis != Some(shared.genesis().0) {
            return Err(Error::NotPinned);
        }
        for h in [hw, st.high.take()].into_iter().flatten() {
            shared.mount_high_water(h)?;
        }
        Ok(Self::from_parts(id, st, Box::new(store), shared, cfg))
    }

    /// 用自定义 `StateStore`（仅写该身份 `state.json`，不含 `roster_acc`）打开并挂载到 `shared`。
    pub fn open(
        id: Identity,
        state: Option<&[u8]>,
        store: Box<dyn StateStore>,
        shared: Arc<SharedRoster>,
        cfg: MemberConfig,
    ) -> Result<Self, Error> {
        let mut st = match state {
            Some(b) => State::from_bytes(b).map_err(|e| Error::Store(StoreError::StateFormat(e)))?,
            None => State { genesis: Some(shared.genesis().0), ..State::new(id.cid()) },
        };
        if st.cid != id.cid() {
            return Err(Error::Store(StoreError::StateFormat(format!("状态是 {:?} 的，身份是 {:?}", st.cid, id.cid()))));
        }
        if st.genesis != Some(shared.genesis().0) {
            return Err(Error::NotPinned);
        }
        if let Some(hw) = st.high.take() {
            shared.mount_high_water(hw)?;
        }
        Ok(Self::from_parts(id, st, store, shared, cfg))
    }

    pub fn identity(&self) -> &Identity {
        &self.id
    }

    pub fn shared_roster(&self) -> &Arc<SharedRoster> {
        &self.shared
    }

    pub fn roster_conv(&self) -> &str {
        self.shared.roster_conv()
    }

    pub fn replay_convs(&self) -> Vec<String> {
        vec![self.shared.roster_conv().to_owned()]
    }

    pub fn is_poisoned(&self) -> bool {
        self.inner.is_poisoned() || self.shared.is_poisoned()
    }

    fn lock_member(&self) -> Result<MutexGuard<'_, MemberInner>, Error> {
        self.inner.lock().map_err(|_| Error::Poisoned)
    }

    /// 处理一条 Hub 推来的消息：
    /// - 名册会话转交 `SharedRoster`，生效后同步清理本身份等待表并检查 `SelfRevoked`；推高的高水位放开名册状态锁后落盘，
    ///   落盘做完才返回；
    /// - 业务信封按 **`MemberSession → SharedRoster`** 单向锁序判定，`state.json` 落盘只拿着本身份的锁做；
    /// - 任一锁中毒返回 [`Handled::Retry`]（fail-closed，绝不交付）。
    pub fn handle(&self, m: &Incoming<'_>) -> Handled {
        let now = (self.clock)();
        let mut sh_evs = Vec::new();
        let (res, mem_evs) = {
            let Ok(mut mem) = self.lock_member() else {
                return Handled::Retry;
            };
            if m.conv == self.shared.roster_conv() {
                let (change, len, plan) = {
                    let Ok(mut sh) = self.shared.lock_inner() else {
                        return Handled::Retry;
                    };
                    let change = sh.on_roster(m, &mut |ev| sh_evs.push(ev));
                    let len = sh.roster.len();
                    let plan = sh.pending_high.take();
                    self.shared.sync_changes(&sh);
                    (change, len, plan)
                };
                // 落盘锁中毒（落盘 panic 过）：名册状态锁也已中毒，按 fail-closed 不 ack
                let persisted = plan.is_none_or(|head| self.shared.persist_high(head, &mut sh_evs).is_ok());
                if let Some(c) = change {
                    mem.clear_waits_below(len);
                    if c.revoked.contains(&self.id.fpr()) {
                        mem.emit(Event::SelfRevoked { pos: c.pos });
                    }
                }
                (if persisted { Handled::Consumed } else { Handled::Retry }, mem.take_events())
            } else {
                let check = {
                    let Ok(mut sh) = self.shared.lock_inner() else {
                        return Handled::Retry;
                    };
                    let r = mem.on_envelope_with(&self.id, &mut sh, now, m, &mut |ev| sh_evs.push(ev));
                    self.shared.sync_changes(&sh);
                    r
                };
                let res = match check {
                    Err(h) => h,
                    Ok(c) => self.shared.poison_on_panic(|| mem.finish_envelope(&self.id, c, m)),
                };
                (res, mem.take_events())
            }
        };
        // 放开所有状态锁后再派发外部 EventSink 回调，防止重入死锁
        self.shared.dispatch_events(sh_evs);
        self.events.dispatch(mem_evs);
        res
    }

    /// 加密签名一条业务消息（严格按 **`MemberSession → SharedRoster`** 加锁；任一锁中毒报 [`Error::Poisoned`]）。
    pub fn seal(&self, conv: &str, class: Class, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let now = (self.clock)();
        let mut sh_evs = Vec::new();
        let (res, mem_evs) = {
            let mut mem = self.lock_member()?;
            let mut sh = self.shared.lock_inner()?;
            let plan = mem.seal_check(&self.id, &mut sh, conv, class, &mut |ev| sh_evs.push(ev));
            self.shared.sync_changes(&sh);
            drop(sh);
            let r = match plan {
                Ok(p) => self.shared.poison_on_panic(|| mem.seal_commit(&self.id, p, now, conv, class, plaintext)),
                Err(e) => Err(e),
            };
            (r, mem.take_events())
        };
        self.shared.dispatch_events(sh_evs);
        self.events.dispatch(mem_evs);
        res
    }

    pub fn on_welcome(&self, roster_last_seq: Option<i64>) -> Result<(), Error> {
        self.shared.on_welcome(roster_last_seq)
    }

    pub fn note_peer_head(&self, signer: &Fpr, head: Head) -> Result<Option<HeadStatus>, Error> {
        self.shared.note_peer_head(signer, head)
    }

    pub fn poll_timers(&self) -> Result<(), Error> {
        let now = (self.clock)();
        let mut mem = self.lock_member()?;
        mem.clamp_waits(now);
        drop(mem);
        self.shared.poll_timers()
    }

    fn propose_inner(
        &self,
        old_format_ok: bool,
        build: impl FnOnce(&Roster, i64) -> Result<Entry, RosterError>,
    ) -> Result<Proposal, Error> {
        let now = (self.clock)();
        let mut sh_evs = Vec::new();
        let check = {
            let _mem = self.lock_member()?;
            let mut sh = self.shared.lock_inner()?;
            let check = (|| -> Result<Proposal, Error> {
                if let Some(f) = sh.hard_freeze().map(str::to_owned) {
                    return Err(Error::Frozen(f));
                }
                if !old_format_ok && let Some(f) = sh.freeze().map(str::to_owned) {
                    sh.flush_pending_old_format(&mut |ev| sh_evs.push(ev));
                    return Err(Error::Frozen(f));
                }
                if !sh.caught_up_with(old_format_ok, &mut |ev| sh_evs.push(ev)) {
                    return Err(Error::RosterBehind);
                }
                let e = build(&sh.roster, unix_ms(now)).map_err(Error::Roster)?;
                if (e.by() != sh.roster.recovery_id() || e.n() < 2)
                    && let Some(why) = sh.freeze().map(str::to_owned)
                {
                    sh.flush_pending_old_format(&mut |ev| sh_evs.push(ev));
                    return Err(Error::Frozen(why));
                }
                Ok(sh.watch_entry(e))
            })();
            self.shared.sync_changes(&sh);
            check
        };
        self.shared.dispatch_events(sh_evs);
        check
    }

    /// 在名册追平且未冻结的前提下构造提案并登记观察；锁中毒返回 [`Error::Poisoned`]。
    pub fn propose(&self, build: impl FnOnce(&Roster, i64) -> Result<Entry, RosterError>) -> Result<Proposal, Error> {
        self.propose_inner(true, build)
    }

    /// 用本 device 身份发起吊销提案（自动适配 PAR1 / PAR2）。
    pub fn propose_revoke(&self, target: Fpr) -> Result<Proposal, Error> {
        self.propose_inner(false, |r, now| {
            if r.is_par2() {
                r.new_par2_revoke(SigRole::Member, Par2Key::Member(&self.id), target, false, now)
            } else {
                r.new_revoke(&self.id, target, false, now)
            }
        })
    }

    /// 用本 device 身份发起添加成员提案（PAR1 或默认信箱 home 的 PAR2）。
    pub fn propose_add_by_me(&self, m: Member) -> Result<Proposal, Error> {
        self.propose_inner(false, |r, now| {
            if r.is_par2() {
                r.new_par2_add(Par2Key::Member(&self.id), m, MailboxHome::default(), now)
            } else {
                r.new_add(&self.id, m, now)
            }
        })
    }

    /// PAR2：用本 device 身份发起 `set_home` 提案。
    pub fn propose_set_home(&self, target: SetHomeTarget, hub_id: String, generation: u16) -> Result<Proposal, Error> {
        self.propose_inner(false, |r, now| r.new_par2_set_home(Par2Key::Member(&self.id), target, hub_id, generation, now))
    }

    /// 组/恢复密钥发起吊销提案的便捷入口（自动适配 PAR1 / PAR2）。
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

    /// 组/恢复密钥发起换钥提案的便捷入口（自动适配 PAR1 / PAR2 单人网 `rotate`）。
    pub fn propose_recovery_rotate(&self, old: &RecoveryKey, new: &RecoveryKey) -> Result<Proposal, Error> {
        self.propose(|r, now| if r.is_par2() { r.new_par2_rotate(old, new, now) } else { r.new_recovery(old, new, now) })
    }

    /// 恢复/人密钥发起添加成员提案的便捷入口（自动适配 PAR1 / PAR2 默认信箱 home）。
    pub fn propose_recovery_add(&self, rk: &RecoveryKey, m: Member) -> Result<Proposal, Error> {
        self.propose(|r, now| {
            if r.is_par2() { r.new_par2_add(Par2Key::Recovery(rk), m, MailboxHome::default(), now) } else { r.new_add(rk, m, now) }
        })
    }

    pub fn proposal_status(&self, hash: &[u8; 32]) -> ProposalStatus {
        self.shared.proposal_status(hash)
    }

    pub fn proposal_forget(&self, hash: &[u8; 32]) {
        self.shared.proposal_forget(hash);
    }

    pub fn status(&self) -> Result<Status, Error> {
        let mut sh_evs = Vec::new();
        let st = {
            let _mem = self.lock_member()?;
            let mut sh = self.shared.lock_inner()?;
            let caught_up = sh.caught_up_with(false, &mut |ev| sh_evs.push(ev));
            let st = Status {
                cid: self.id.cid().to_owned(),
                fpr: self.id.fpr().short(),
                caught_up,
                roster_seq: sh.roster_seq,
                roster_target: sh.roster_target,
                welcomed: sh.welcomed,
                roster_len: Some(sh.roster.len()),
                frozen: sh.freeze().map(str::to_owned),
            };
            self.shared.sync_changes(&sh);
            st
        };
        self.shared.dispatch_events(sh_evs);
        Ok(st)
    }

    pub fn stats(&self) -> Result<Stats, Error> {
        Ok(self.lock_member()?.stats.clone())
    }

    pub fn replace_events(&self, sink: Option<EventSink>) -> Result<Option<EventSink>, Error> {
        self.events.replace(sink)
    }

    pub fn flush_pending_events(&self) {
        self.shared.flush_pending_events();
    }

    #[cfg(test)]
    pub(crate) fn ctr_floor_for_test(&self) -> u64 {
        self.inner.lock().expect("test lock").st.ctr_floor
    }

    #[cfg(test)]
    pub(crate) fn pinned_genesis_for_test(&self) -> Option<[u8; 32]> {
        self.inner.lock().expect("test lock").st.genesis
    }

    #[cfg(test)]
    pub(crate) fn next_ctr_for_test(&self) -> u64 {
        let now = (self.clock)();
        self.inner.lock().expect("test lock").next_ctr(now)
    }

    #[cfg(test)]
    pub(crate) fn set_sent_ctr_for_test(&self, conv: String, ctr: u64) {
        self.inner.lock().expect("test lock").st.sent.insert(conv, ctr);
    }

    #[cfg(test)]
    pub(crate) fn has_known_wait_for_test(&self, head_n: u32, fpr: Fpr) -> bool {
        self.inner.lock().expect("test lock").known_wait.contains_key(&(head_n, fpr))
    }

    #[cfg(test)]
    pub(crate) fn known_wait_is_empty_for_test(&self) -> bool {
        self.inner.lock().expect("test lock").known_wait.is_empty()
    }
}

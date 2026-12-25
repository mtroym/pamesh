//! 尝试表（尝试的作用域、生命周期和上限，以及 `docs/specs/link-protocol.md` §6 的退避），纯状态机。
//!
//! - 一次尝试属于（本地身份，对端 FPR，`sess`，`a`）（[`Scope`] + `a`）。表**按 `a` 唯一**：登记时 `a` 被别的尝试占着，
//!   不覆盖（主控方重新随机，应答方忽略这个 `cand`）。用 `a` 找到尝试以后，别的三项都要再核对（不能只按 `a`）。
//! - 每个会话、每一对（本地身份，对端 FPR）同时最多一个尝试；每个 `LinkHost` 主控方 8 个、应答方 8 个。
//! - 每个会话记最近 8 个 `a`（带「挂上过路由」的标记，会话结束时丢掉）：确认时复核查它，查不到当挂过；
//!   应答方收到 `cand` 时在表里的忽略。
//! - 每个（本地身份，对端 FPR）一个 `cand` 令牌桶，容量 3、每 10 秒补 1 个，排在「关掉了直连」前面。
//! - 探测地址集合（对方的候选 ∪ prflx）有「地址 → 尝试个数」的哈希索引；尝试结束后集合再留 5 秒，只给长包头过滤用。
//!
//! 调用方（第 3 步接进 `LinkNode` 的那部分）负责的：会话有活路由、不在结束中才 [`begin`](AttemptTable::begin)；
//! 只在本端是会话响应方时把对方的 `cand` 交给 [`on_cand`](AttemptTable::on_cand)，本端是主控方时交给
//! [`on_reply`](AttemptTable::on_reply)；`cand` / 回复写到路由上时报 `cand_written` / `reply_written`；会话结束、
//! 对方被吊销、名册冻结时调 `end_*`。

mod types;

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::time::Instant;
use zeroize::Zeroizing;

pub use self::types::{Action, Attempt, AttemptCfg, BeginRefused, CandOutcome, EndWhy, Ignore, ReplyOutcome, Scope, Verdict};
use self::types::{Bucket, MATCHED_RESP_BURST, PUNCH_RATE_BURST, SEEN_PUNCH_RING, SessState, peer_looks_symmetric};
use super::cand::clean_peer;
use super::filter::{Filter, canonical};
use super::probe::{self, Keys, Kind};
use super::punch::{self, Fail, Punch};
use crate::crypto;
use crate::transport::udp::SideDrop;
use crate::types::{AttemptId, Fpr, Role};
use crate::wire::json::CandKind;

/// 尝试表（每个 `LinkHost` 一个）。
pub struct AttemptTable {
    cfg: AttemptCfg,
    /// 装箱：一个尝试近 4 KB，直接放在表里的话，一阵并发的尝试过去以后空表还占着上百 KiB。
    by_a: HashMap<[u8; 8], Box<Attempt>>,
    by_pair: HashMap<(String, Fpr), [u8; 8]>,
    n_init: usize,
    n_resp: usize,
    sessions: HashMap<Scope, SessState>,
    buckets: HashMap<(String, Fpr), Bucket>,
    /// 探测地址集合的索引：地址 → 有几个进行中的尝试的集合里有它。
    index: HashMap<SocketAddr, u32>,
    /// 结束了的尝试的集合，留到什么时候（只给长包头过滤）。
    linger: HashMap<SocketAddr, Instant>,
    linger_q: VecDeque<(Instant, SocketAddr)>,
}

impl AttemptTable {
    pub fn new(cfg: AttemptCfg) -> AttemptTable {
        AttemptTable {
            cfg,
            by_a: HashMap::new(),
            by_pair: HashMap::new(),
            n_init: 0,
            n_resp: 0,
            sessions: HashMap::new(),
            buckets: HashMap::new(),
            index: HashMap::new(),
            linger: HashMap::new(),
            linger_q: VecDeque::new(),
        }
    }

    pub fn cfg(&self) -> &AttemptCfg {
        &self.cfg
    }

    pub fn get(&self, a: &AttemptId) -> Option<&Attempt> {
        self.by_a.get(&a.0).map(|at| &**at)
    }

    /// 核对 `(scope, a, role)` 是否仍是当前活跃中的尝试（等候选收集完回锁复核，防发陈旧 `cand`）。
    pub fn is_active(&self, scope: &Scope, a: &AttemptId, role: Role) -> bool {
        self.by_a.get(&a.0).is_some_and(|at| at.scope == *scope && at.role == role)
    }

    /// 分流用：这个 `a` 在不在表里。
    pub fn has_aid(&self, a: &[u8; 8]) -> bool {
        self.by_a.contains_key(a)
    }

    /// 分流时核对打洞包：
    /// - `a` 要在表里，来源要过候选过滤，按 `a` 找到 `hk` 验 HMAC；
    /// - `Probe` 若带的是本端自己发出过的随机数（两个方向共用 `hk`，路径观察者把本端探测反射回来），当场按坏包丢弃；
    /// - `Response` 先核对能不能对上本端一个还没匹配过的探测且来源等于探测目标：对得上的走独立的真回应去重集与令牌桶，
    ///   不被对端来源的 `Probe` 洪泛或不匹配的假回应饿死；对不上的回应若来自已知候选，在 `Punch::on_response` 里本来也无作用，
    ///   直接丢弃、不扣任何桶；
    /// - 其余 `Probe`（及未知来源的不匹配回应）先过固定 128 格 `(kind, nonce)` 重放环，再按已知来源（≤ 24 个）或未知来源共用桶限速。
    pub fn admit_punch(&mut self, a: &[u8; 8], from: SocketAddr, seg: &[u8], f: &Filter, now: Instant) -> Option<SideDrop> {
        let every = (self.cfg.punch.reply_gap / 4).max(Duration::from_millis(1));
        let resp_every = (every / 4).max(Duration::from_millis(1));
        let max_prflx = self.cfg.punch.max_prflx;
        let Some(at) = self.by_a.get_mut(a) else {
            return Some(SideDrop::UnknownAttempt);
        };
        let from = canonical(from);
        if !f.allows(from) {
            return Some(SideDrop::BadPunch);
        }
        let Some(pkt) = probe::decode(&at.keys.hk, seg) else {
            return Some(SideDrop::BadPunch);
        };
        match pkt.kind {
            Kind::Probe => {
                if at.punch.is_own_nonce(pkt.nonce) {
                    return Some(SideDrop::BadPunch);
                }
            }
            Kind::Response => {
                if at.punch.matches_pending_probe(from, pkt.nonce) {
                    if at.admitted_resp.contains(&pkt.nonce) {
                        return Some(SideDrop::PunchRate);
                    }
                    at.resp_rate.refill(now, MATCHED_RESP_BURST, resp_every);
                    if at.resp_rate.tokens == 0 {
                        return Some(SideDrop::PunchRate);
                    }
                    at.resp_rate.tokens -= 1;
                    at.admitted_resp.insert(pkt.nonce);
                    return None;
                }
                if at.punch.contains(from) {
                    return Some(SideDrop::BadPunch);
                }
            }
        }
        let known = at.punch.contains(from);
        if !known && at.punch.prflx().len() >= max_prflx {
            return Some(SideDrop::BadPunch);
        }
        let tag = (pkt.kind as u8, pkt.nonce);
        if at.seen_punch.contains(&Some(tag)) {
            return Some(SideDrop::PunchRate);
        }
        let bucket =
            if known { at.src_rates.entry(from).or_insert(Bucket { tokens: PUNCH_RATE_BURST, at: now }) } else { &mut at.unknown_rate };
        bucket.refill(now, PUNCH_RATE_BURST, every);
        if bucket.tokens == 0 {
            return Some(SideDrop::PunchRate);
        }
        bucket.tokens -= 1;
        at.seen_punch[at.seen_pos] = Some(tag);
        at.seen_pos = (at.seen_pos + 1) % SEEN_PUNCH_RING;
        None
    }

    /// 进行中的尝试个数（主控方，应答方）。
    pub fn counts(&self) -> (usize, usize) {
        (self.n_init, self.n_resp)
    }

    pub fn is_empty(&self) -> bool {
        self.by_a.is_empty()
    }

    /// 有没有挂着等回复的尝试（`srflx` 保活，`docs/specs/link-protocol.md` §6）：主控方从发起到收到回复（还没有 `reply_at`），应答方从
    /// 收到 `cand` 到回复第一次写到路由上（还没有 `written`）。尝试结束（回复到了以后挂上或失败、时限到、放弃）就不算了。
    pub fn awaiting_reply(&self) -> bool {
        self.by_a.values().any(|at| match at.role {
            Role::Initiator => at.reply_at.is_none(),
            Role::Responder => at.written.is_none(),
        })
    }

    /// 记着状态（最近 8 个 `a`、退避）的会话个数（测试用：会话结束以后不留）。
    #[cfg(test)]
    pub fn sessions_len(&self) -> usize {
        self.sessions.len()
    }

    /// 测试模拟路径观察者：取表里第一个尝试的明文 `a` 和 `hk`（用来造同 `a` 错 HMAC 的包，或截获真探测重放）。
    #[cfg(test)]
    pub fn first_aid_and_hk(&self) -> Option<([u8; 8], [u8; 32])> {
        self.by_a.iter().next().map(|(a, at)| (*a, *at.keys.hk))
    }

    /// accept 第 1 步：来源在不在任何进行中尝试的探测地址集合里。
    pub fn in_probe_set(&self, from: SocketAddr) -> bool {
        self.index.contains_key(&canonical(from))
    }

    /// 长包头过滤：来源在进行中尝试的集合里，或者在 5 秒内刚结束的尝试的集合里。
    pub fn long_header_ok(&self, from: SocketAddr, now: Instant) -> bool {
        let a = canonical(from);
        self.index.contains_key(&a) || self.linger.get(&a).is_some_and(|t| now < *t)
    }

    fn index_add(&mut self, addrs: impl IntoIterator<Item = SocketAddr>) {
        for a in addrs {
            *self.index.entry(a).or_default() += 1;
        }
    }

    fn sess(&mut self, scope: &Scope) -> &mut SessState {
        self.sessions.entry(scope.clone()).or_default()
    }

    fn register(&mut self, scope: Scope, role: Role, a: [u8; 8], pk: Zeroizing<[u8; 32]>, now: Instant) {
        let keys = Keys::derive(&pk);
        let punch = Punch::new(self.cfg.punch.clone(), role, a, keys.hk.clone());
        let max_recent = self.cfg.recent;
        let ss = self.sess(&scope);
        ss.recent.push_back((a, false));
        while ss.recent.len() > max_recent {
            ss.recent.pop_front();
        }
        self.by_pair.insert(scope.pair(), a);
        match role {
            Role::Initiator => self.n_init += 1,
            Role::Responder => self.n_resp += 1,
        }
        let at = Box::new(Attempt {
            scope,
            role,
            pk,
            keys,
            punch,
            created: now,
            written: None,
            reply_at: None,
            unattached: 0,
            seen_punch: [None; SEEN_PUNCH_RING],
            seen_pos: 0,
            src_rates: HashMap::new(),
            unknown_rate: Bucket { tokens: PUNCH_RATE_BURST, at: now },
            admitted_resp: HashSet::new(),
            resp_rate: Bucket { tokens: MATCHED_RESP_BURST, at: now },
        });
        self.by_a.insert(a, at);
    }

    /// 结束一个尝试：丢掉随机数、`hk`、`psk`、prflx（整个 `Attempt` drop 掉），探测地址集合再留 5 秒。
    fn finish(&mut self, a: [u8; 8], now: Instant, why: EndWhy, out: &mut Vec<Action>) {
        let Some(at) = self.by_a.remove(&a) else { return };
        self.by_pair.remove(&at.scope.pair());
        match at.role {
            Role::Initiator => self.n_init -= 1,
            Role::Responder => self.n_resp -= 1,
        }
        let until = now + self.cfg.linger;
        for addr in at.punch.addrs() {
            if let Some(n) = self.index.get_mut(&addr) {
                *n -= 1;
                if *n == 0 {
                    self.index.remove(&addr);
                }
            }
            self.linger.insert(addr, until);
            self.linger_q.push_back((until, addr));
        }
        if at.role == Role::Initiator && why.is_failure() {
            let ss = self.sessions.entry(at.scope.clone()).or_default();
            let steps = ss.backoff_steps(&self.cfg).to_vec();
            ss.backoff.fail(now, &steps);
        }
        out.push(Action::Ended { a: AttemptId(a), scope: at.scope, role: at.role, why });
    }

    /// 更新会话的通道活跃态与本端对称 NAT 诊断（有流退避缩短，`docs/specs/link-protocol.md` §6）：
    /// - 通道数 0 → >0 且非双对称 NAT（无端口映射）：若当前退避剩余超过缩短上限（默认 2 分钟），截短到 `now + 2 分钟`；
    /// - 通道数 >0 → 0：回到常规阶梯（保留原 `level`）。
    ///
    /// 返回是否实际改变了状态或缩短了退避，供上层避免无意义唤醒驱动循环。
    pub fn set_session_activity(&mut self, scope: &Scope, active_channels: bool, local_sym_no_pm: bool, now: Instant) -> bool {
        let Some(ss) = self.sessions.get_mut(scope) else { return false };
        let was_short = ss.shorten_backoff();
        let state_changed = ss.active_channels != active_channels || ss.local_sym_no_pm != local_sym_no_pm;
        ss.active_channels = active_channels;
        ss.local_sym_no_pm = local_sym_no_pm;
        let now_short = ss.shorten_backoff();
        let mut shortened = false;
        if !was_short
            && now_short
            && let Some(max_step) = self.cfg.backoff_active.last().copied()
            && let Some(next) = ss.backoff.next
        {
            let cap = now + max_step;
            if next > cap {
                ss.backoff.next = Some(cap);
                shortened = true;
            }
        }
        state_changed || shortened
    }

    /// 测试用：查看会话当前的直连重试退避到期时刻。
    #[cfg(test)]
    pub fn backoff_next(&self, scope: &Scope) -> Option<Instant> {
        self.sessions.get(scope).and_then(|s| s.backoff.next)
    }

    // ───────────── 主控方 ─────────────

    /// 主控方发起：返回尝试 ID 和种子 `pk`（放进 `cand`，释放时自动清零）。`cand` 交给会话层的这一刻算「进重传缓冲」。
    pub fn begin(&mut self, scope: Scope, now: Instant) -> Result<(AttemptId, Zeroizing<[u8; 32]>), BeginRefused> {
        if self.by_pair.contains_key(&scope.pair()) {
            return Err(BeginRefused::Pair);
        }
        let (gap, max) = (self.cfg.initiator_gap, self.cfg.max_initiator);
        let ss = self.sess(&scope);
        if ss.last_start.is_some_and(|t| now < t + gap) {
            return Err(BeginRefused::Gap);
        }
        if !ss.backoff.ready(now) {
            return Err(BeginRefused::Backoff);
        }
        if self.n_init >= max {
            return Err(BeginRefused::Busy);
        }
        // `a` 撞车就重新随机（诚实的撞车概率可以不计，不覆盖）
        let a = loop {
            let a: [u8; 8] = crypto::random();
            if !self.by_a.contains_key(&a) {
                break a;
            }
        };
        let pk = Zeroizing::new(crypto::random::<32>());
        self.sess(&scope).last_start = Some(now);
        self.register(scope, Role::Initiator, a, pk.clone(), now);
        Ok((AttemptId(a), pk))
    }

    /// 主控方的 `cand` 写到路由上了（每写一次调一次：从最后一次写出算 60 秒）。
    pub fn cand_written(&mut self, a: &AttemptId, now: Instant) {
        if let Some(at) = self.by_a.get_mut(&a.0)
            && at.role == Role::Initiator
            && at.reply_at.is_none()
        {
            at.written = Some(now);
        }
    }

    /// 主控方收到回复的 `cand`（同一个 `a`、`pk`）。`why` 是回复里的 `why`（`off` / `none`）。
    #[allow(clippy::too_many_arguments)]
    pub fn on_reply(
        &mut self,
        scope: &Scope,
        a: &AttemptId,
        pk: &[u8; 32],
        cands: &[(CandKind, SocketAddr)],
        why: Option<&str>,
        f: &Filter,
        now: Instant,
        out: &mut Vec<Action>,
    ) -> ReplyOutcome {
        let Some(at) = self.by_a.get_mut(&a.0) else { return ReplyOutcome::Ignored };
        if at.scope != *scope || at.role != Role::Initiator || at.reply_at.is_some() || !crypto::ct_eq(&at.pk[..], pk) {
            return ReplyOutcome::Ignored;
        }
        if let Some(w) = why {
            let why = if w == "off" { EndWhy::PeerOff } else { EndWhy::PeerNone };
            self.finish(a.0, now, why, out);
            return ReplyOutcome::Ended;
        }
        let added = at.punch.set_peer(&clean_peer(cands, f));
        at.reply_at = Some(now);
        at.punch.start_window(now);
        let mut po = Vec::new();
        at.punch.poll(now, &mut po);
        let scope = at.scope.clone();
        self.sess(&scope).peer_sym_nat = peer_looks_symmetric(cands);
        self.index_add(added);
        push_punch(out, a.0, &scope, po);
        ReplyOutcome::Started
    }

    /// 主控方：拨 `addr` 失败了，接着拨下一个。
    pub fn dial_failed(&mut self, a: &AttemptId, addr: SocketAddr, now: Instant, out: &mut Vec<Action>) {
        let Some(at) = self.by_a.get_mut(&a.0) else { return };
        let mut po = Vec::new();
        at.punch.dial_failed(now, addr, &mut po);
        let scope = at.scope.clone();
        push_punch(out, a.0, &scope, po);
        self.check_failed(a.0, now, out);
    }

    fn check_failed(&mut self, a: [u8; 8], now: Instant, out: &mut Vec<Action>) {
        if let Some(f) = self.by_a.get(&a).and_then(|at| at.punch.failed(now)) {
            let why = match f {
                Fail::NoPath => EndWhy::NoPath,
                Fail::DialFailed => EndWhy::DialFailed,
            };
            self.finish(a, now, why, out);
        }
    }

    // ───────────── 应答方 ─────────────

    /// 应答方收到 `cand`（按顺序）。`peer_cid`：对方的 cid（方向相反的会话撞上时比）；
    /// `enabled`：本端开着直连。
    #[allow(clippy::too_many_arguments)]
    pub fn on_cand(
        &mut self,
        scope: &Scope,
        peer_cid: &str,
        a: &AttemptId,
        pk: &[u8; 32],
        cands: &[(CandKind, SocketAddr)],
        enabled: bool,
        f: &Filter,
        now: Instant,
        out: &mut Vec<Action>,
    ) -> CandOutcome {
        if self.sessions.get(scope).is_some_and(|s| s.recent.iter().any(|(x, _)| *x == a.0)) {
            return CandOutcome::Ignored(Ignore::Seen);
        }
        // 1. `cand` 额度（排在「关掉了直连」前面）
        if !self.take_token(&scope.pair(), now) {
            return CandOutcome::Ignored(Ignore::Rate);
        }
        // 2. 本端关掉了直连
        if !enabled {
            return CandOutcome::Off;
        }
        // 3. `a` 撞车：不覆盖
        if self.by_a.contains_key(&a.0) {
            return CandOutcome::Ignored(Ignore::DupA);
        }
        // 4. 这个会话已经有一个进行中的尝试：新的顶掉旧的
        if let Some(old) = self.by_pair.get(&scope.pair()).copied()
            && self.by_a.get(&old).is_some_and(|o| o.scope == *scope)
        {
            self.finish(old, now, EndWhy::Replaced, out);
        }
        // 5. 这一对在别的会话里有进行中的尝试：本端发起的按 cid 比，小的留下；或者应答方的满了
        if let Some(other) = self.by_pair.get(&scope.pair()).copied() {
            let mine = self.by_a.get(&other).is_some_and(|o| o.role == Role::Initiator);
            if mine && peer_cid.as_bytes() < scope.local.as_bytes() {
                self.finish(other, now, EndWhy::Yielded, out);
            } else {
                return CandOutcome::Ignored(Ignore::Collide);
            }
        }
        if self.n_resp >= self.cfg.max_responder {
            return CandOutcome::Ignored(Ignore::Busy);
        }
        // 6. 登记、去重过滤对方的候选
        self.register(scope.clone(), Role::Responder, a.0, Zeroizing::new(*pk), now);
        let added = self.by_a.get_mut(&a.0).map(|at| at.punch.set_peer(&clean_peer(cands, f))).unwrap_or_default();
        self.index_add(added);
        CandOutcome::Accepted
    }

    fn take_token(&mut self, pair: &(String, Fpr), now: Instant) -> bool {
        let (cap, every) = (self.cfg.bucket_cap, self.cfg.bucket_every);
        if !self.buckets.contains_key(pair) && self.buckets.len() >= 1024 {
            // 满了的桶和新建的一样，丢掉不影响结果
            self.buckets.retain(|_, b| {
                b.refill(now, cap, every);
                b.tokens < cap
            });
        }
        let b = self.buckets.entry(pair.clone()).or_insert(Bucket { tokens: cap, at: now });
        b.refill(now, cap, every);
        if b.tokens == 0 {
            return false;
        }
        b.tokens -= 1;
        true
    }

    /// 应答方的回复写到路由上了（每写一次调一次：从最后一次写出算 40 秒；探测的 5 秒只从第一次算）。
    pub fn reply_written(&mut self, a: &AttemptId, now: Instant, out: &mut Vec<Action>) {
        let Some(at) = self.by_a.get_mut(&a.0) else { return };
        if at.role != Role::Responder {
            return;
        }
        at.written = Some(now);
        at.punch.start_window(now);
        let mut po = Vec::new();
        at.punch.poll(now, &mut po);
        let scope = at.scope.clone();
        push_punch(out, a.0, &scope, po);
    }

    /// 应答方收到这个 `a` 的 `route` CTRL（只在同一个会话里认）。
    pub fn on_route_ctrl(&mut self, scope: &Scope, a: &AttemptId, now: Instant, out: &mut Vec<Action>) {
        if self.by_a.get(&a.0).is_some_and(|at| at.scope == *scope && at.role == Role::Responder) {
            self.finish(a.0, now, EndWhy::RouteCtrl, out);
        }
    }

    /// 调用方结束一个尝试（比如应答方没有候选、回了 `none`：`EndWhy::NoCands`）。作用域对不上的不动。
    pub fn end(&mut self, scope: &Scope, a: &AttemptId, why: EndWhy, now: Instant, out: &mut Vec<Action>) {
        if self.by_a.get(&a.0).is_some_and(|at| at.scope == *scope) {
            self.finish(a.0, now, why, out);
        }
    }

    // ───────────── 两端 ─────────────

    /// 收到一个打洞包（分流给打洞的队列里的）：按 `a` 找到 `hk` 验 HMAC，交给那次尝试。
    pub fn on_packet(&mut self, from: SocketAddr, dst_ip: Option<IpAddr>, data: &[u8], f: &Filter, now: Instant, out: &mut Vec<Action>) {
        let Some(a) = probe::attempt_id(data) else { return };
        let Some(at) = self.by_a.get_mut(&a) else { return };
        let Some(p) = probe::decode(&at.keys.hk, data) else { return };
        let mut po = Vec::new();
        let added = match p.kind {
            probe::Kind::Probe => at.punch.on_probe(now, from, dst_ip, p.nonce, f, &mut po),
            probe::Kind::Response => at.punch.on_response(now, from, p.nonce, f),
        };
        at.punch.poll(now, &mut po);
        let scope = at.scope.clone();
        self.index_add(added);
        push_punch(out, a, &scope, po);
        self.check_failed(a, now, out);
    }

    /// QUIC 握手读完第 1 条（握手第 3 步，QUIC accept 第 5 步）：四项都对得上、来源在这个尝试的探测地址集合里、
    /// 这个尝试名下读完第 1 条还没挂上的连接不到 2 条，返回这次尝试的 `psk`，并占一个名额（挂上或者断开时
    /// [`quic_release`](AttemptTable::quic_release)）。
    pub fn quic_admit(&mut self, scope: &Scope, a: &AttemptId, from: SocketAddr) -> Option<Zeroizing<[u8; 32]>> {
        let max = self.cfg.unattached;
        let at = self.by_a.get_mut(&a.0)?;
        if at.scope != *scope || !at.punch.contains(from) || at.unattached >= max {
            return None;
        }
        at.unattached += 1;
        Some(at.keys.psk.clone())
    }

    /// 主控方拨号用的 `psk`（四项都对得上）。
    pub fn psk(&self, scope: &Scope, a: &AttemptId) -> Option<Zeroizing<[u8; 32]>> {
        self.by_a.get(&a.0).filter(|at| at.scope == *scope).map(|at| at.keys.psk.clone())
    }

    pub fn quic_release(&mut self, a: &AttemptId) {
        if let Some(at) = self.by_a.get_mut(&a.0) {
            at.unattached = at.unattached.saturating_sub(1);
        }
    }

    /// 确认时复核（复核表的最后一行）和挂上在同一步做：这个 `a` 在这个会话最近 8 个 `a` 里、还没挂上过，就标成挂过、
    /// 结束尝试（成功），返回 `true`；挂过的、查不到的（当挂过）返回 `false`（回 BYE `busy`）。
    /// 不核对尝试本身还在不在（可能刚好到了时限）。
    pub fn try_attach(&mut self, scope: &Scope, a: &AttemptId, now: Instant, out: &mut Vec<Action>) -> bool {
        let Some(ss) = self.sessions.get_mut(scope) else { return false };
        let Some(e) = ss.recent.iter_mut().find(|(x, _)| *x == a.0) else { return false };
        if e.1 {
            return false;
        }
        e.1 = true;
        if self.by_a.get(&a.0).is_some_and(|at| at.scope == *scope) {
            self.finish(a.0, now, EndWhy::Attached, out);
        }
        true
    }

    /// 只查不改：这个 `a` 挂上过没有（查不到当挂过）。
    pub fn was_attached(&self, scope: &Scope, a: &AttemptId) -> bool {
        self.sessions.get(scope).and_then(|s| s.recent.iter().find(|(x, _)| *x == a.0)).is_none_or(|(_, at)| *at)
    }

    /// 「直连优先」的新直连验证完了（主控方），按 `docs/specs/link-protocol.md` §6 的退避处理。不认识的会话（已经 `end_session` 过）忽略、不新建状态
    /// （结束中验证完的原来在这里重建了状态，以后再没人删）。
    pub fn verdict(&mut self, scope: &Scope, v: Verdict, now: Instant) {
        let Some(ss) = self.sessions.get_mut(scope) else { return };
        let steps = ss.backoff_steps(&self.cfg).to_vec();
        match v {
            Verdict::Ok => ss.backoff.reset(),
            Verdict::NoPing => ss.backoff.fail(now, &steps),
        }
    }

    /// 本机网络变了（「网络变化」的处理）：主控方的尝试全部放弃（不算失败、不发 `route`），所有会话的退避重置；
    /// 「同一个会话两次至少隔 10 秒」照样管。
    pub fn network_changed(&mut self, now: Instant, out: &mut Vec<Action>) {
        let mine: Vec<[u8; 8]> = self.by_a.iter().filter(|(_, at)| at.role == Role::Initiator).map(|(a, _)| *a).collect();
        for a in mine {
            self.finish(a, now, EndWhy::Abandoned, out);
        }
        for s in self.sessions.values_mut() {
            s.backoff.reset();
            s.peer_sym_nat = false;
        }
    }

    /// 主控方收到 `netchg`：每个会话每 10 秒最多处理一个，多的返回 `false`（忽略）。处理的：放弃这个会话的尝试、
    /// 重置退避（调用方另外给直连路由发探测 PING、立即重试）。
    ///
    /// 不认识的会话（还没发起过，或者已经 `end_session` 过）不新建状态，返回 `true`：它没有进行中的尝试、退避是初始的，
    /// 没有要放弃和重置的（结束中晚到的 `netchg` 原来在这里重建了状态，以后再没人删）。
    pub fn peer_netchg(&mut self, scope: &Scope, now: Instant, out: &mut Vec<Action>) -> bool {
        let gap = self.cfg.netchg_gap;
        let Some(ss) = self.sessions.get_mut(scope) else { return true };
        if ss.last_netchg.is_some_and(|t| now < t + gap) {
            return false;
        }
        ss.last_netchg = Some(now);
        ss.backoff.reset();
        ss.peer_sym_nat = false;
        if let Some(a) = self.by_pair.get(&scope.pair()).copied()
            && self.by_a.get(&a).is_some_and(|at| at.scope == *scope && at.role == Role::Initiator)
        {
            self.finish(a, now, EndWhy::Abandoned, out);
        }
        true
    }

    /// 会话进了结束中或者结束了：结束它的尝试，丢掉它的「最近 8 个 `a`」和退避。
    pub fn end_session(&mut self, scope: &Scope, now: Instant, out: &mut Vec<Action>) {
        if let Some(a) = self.by_pair.get(&scope.pair()).copied()
            && self.by_a.get(&a).is_some_and(|at| at.scope == *scope)
        {
            self.finish(a, now, EndWhy::SessionEnded, out);
        }
        self.sessions.remove(scope);
    }

    /// 对方被吊销（`local` 为 `None`：所有本地身份），或者本端名册冻结（`peer` 为 `None`：所有对端）：结束对应的尝试，按会话
    /// 结束算（不算失败、不发 `route`、不动退避）。名册变了由 `node::Node::recheck_roster` 当场调（`local` 是那个本地身份）。
    pub fn end_matching(&mut self, local: Option<&str>, peer: Option<&Fpr>, now: Instant, out: &mut Vec<Action>) {
        let hit: Vec<[u8; 8]> = self
            .by_a
            .iter()
            .filter(|(_, at)| local.is_none_or(|l| at.scope.local == l) && peer.is_none_or(|p| at.scope.peer == *p))
            .map(|(a, _)| *a)
            .collect();
        for a in hit {
            self.finish(a, now, EndWhy::SessionEnded, out);
        }
    }

    /// 到点的事：探测、拨号、失败、时限，过期的「再留 5 秒」。
    pub fn poll(&mut self, now: Instant, out: &mut Vec<Action>) {
        let all: Vec<[u8; 8]> = self.by_a.keys().copied().collect();
        for a in all {
            let Some(at) = self.by_a.get_mut(&a) else { continue };
            let (t, why) = at.deadline(&self.cfg);
            if now >= t {
                self.finish(a, now, why, out);
                continue;
            }
            let mut po = Vec::new();
            at.punch.poll(now, &mut po);
            let scope = at.scope.clone();
            push_punch(out, a, &scope, po);
            self.check_failed(a, now, out);
        }
        while let Some(&(t, addr)) = self.linger_q.front() {
            if t > now {
                break;
            }
            self.linger_q.pop_front();
            if self.linger.get(&addr) == Some(&t) {
                self.linger.remove(&addr);
            }
        }
    }

    /// 下一次该调 [`poll`](AttemptTable::poll) 的时刻。
    pub fn next_wake(&self, now: Instant) -> Option<Instant> {
        let a = self.by_a.values().flat_map(|at| [Some(at.deadline(&self.cfg).0), at.punch.next_wake(now)]).flatten();
        a.chain(self.linger_q.front().map(|(t, _)| *t)).min()
    }

    /// 测试钩子（`LinkNode::inject_attempt`）：直接登记一次「候选交换过、探测通了」的尝试，`peer`
    /// 进探测地址集合（不过候选过滤，测试在 127.0.0.1 上跑）。这一对原来的尝试先结束（`Replaced`）。不开探测窗口、不发包；
    /// 时限当作 `cand` / 回复刚写到路由上（应答方 40 秒，主控方 60 秒），`a` 撞车的不登记。
    #[cfg(any(test, feature = "test-hooks"))]
    #[allow(clippy::too_many_arguments)]
    pub fn inject(&mut self, scope: Scope, role: Role, a: [u8; 8], pk: [u8; 32], peer: SocketAddr, now: Instant, out: &mut Vec<Action>) {
        if let Some(old) = self.by_pair.get(&scope.pair()).copied() {
            self.finish(old, now, EndWhy::Replaced, out);
        }
        if self.by_a.contains_key(&a) {
            return;
        }
        self.register(scope, role, a, Zeroizing::new(pk), now);
        let Some(at) = self.by_a.get_mut(&a) else { return };
        at.written = Some(now);
        let added = at.punch.set_peer(&[(CandKind::Host, canonical(peer))]);
        self.index_add(added);
    }

    /// 探测地址集合的索引里有几个地址（测试、诊断）。
    pub fn indexed(&self) -> usize {
        self.index.len()
    }
}

fn push_punch(out: &mut Vec<Action>, a: [u8; 8], scope: &Scope, po: Vec<punch::Out>) {
    for o in po {
        out.push(match o {
            punch::Out::Send { to, src_ip, data } => Action::Send { to, src_ip, data },
            punch::Out::Dial { addr, via } => Action::Dial { a: AttemptId(a), scope: scope.clone(), addr, via },
        });
    }
}

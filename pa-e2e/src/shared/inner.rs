//! `SharedInner` 无锁名册状态机内核：连接/欢迎/影子重放启动、定时器推进、名册喂入方存活与
//! `CaughtUp` / `Behind` / `HomeUnreachable` / `Frozen` 状态迁移。

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant, SystemTime};

use crate::keys::{Fpr, RosterState, short_hex};
use crate::roster::{Head, HeadStatus, OldFormatHold, Roster, RosterError};
use crate::session_types::{Clock, Event, ROSTER_WAIT};

use super::checkpoint::{SignerChecks, Via};
use super::link::LinkTrack;
use super::{FEEDER_STALL_AFTER, FeederRole, HEAD_SLACK, elapsed};

pub(crate) struct PendingOldFormat {
    pub(crate) seq: i64,
    pub(crate) from: String,
    pub(crate) since: SystemTime,
}

/// 一种喂入方角色（[`FeederRole`]）的存活状态。
#[derive(Clone, Copy)]
pub(crate) struct RoleFeed {
    /// 这个角色拿过存活凭据（没拿过的角色不算数）。
    pub(crate) attached: bool,
    /// 现存的存活凭据个数。
    pub(crate) live: u32,
    /// 最近一次推进的时刻（单调钟，不受墙钟跳变、睡眠影响）。
    pub(crate) last_beat: Instant,
}

/// 名册喂入方的存活状态（按角色分开记）：拿过 [`crate::FeederGuard`] 以后，名册新不新鲜取决于拿过凭据的
/// 每个角色都还在、都没卡住。
pub(crate) struct Feeder {
    /// 按 [`FeederRole`] 下标。
    pub(crate) roles: [RoleFeed; 2],
    /// 超过这么久没推进就算卡住（各角色同一个阈值）。
    pub(crate) stall_after: Duration,
    /// 上一次判出来的「喂入方停了」（翻转时递增 `changes`）。
    pub(crate) down: bool,
}

impl Feeder {
    fn new() -> Self {
        let r = RoleFeed { attached: false, live: 0, last_beat: Instant::now() };
        Self { roles: [r; 2], stall_after: FEEDER_STALL_AFTER, down: false }
    }

    pub(crate) fn role(&mut self, role: FeederRole) -> &mut RoleFeed {
        &mut self.roles[role as usize]
    }

    fn is_down(&self) -> bool {
        self.roles.iter().any(|r| r.attached && (r.live == 0 || r.last_beat.elapsed() > self.stall_after))
    }

    /// 拿过凭据的角色里最久没推进的那个距今多久（都没拿过为 `None`）。
    pub(crate) fn idle(&self) -> Option<Duration> {
        self.roles.iter().filter(|r| r.attached).map(|r| r.last_beat.elapsed()).max()
    }
}

/// 每个签名者最多精确记多少封「超出窗口时记过账、名册头本端还没长到」的信
/// （[`SignerEnvs::far`]）。满了先丢记账时没抬高的，再丢最早的；新来的没抬高、表里又全是抬高过的，就不进表。丢掉的信靠水位
/// 挡住窗口外的重投，只有「落进窗口以后再投」拿不准、按没处理记（见 [`SharedInner::envelope_head_ahead`]）。
pub(crate) const ENV_FAR_PER_SIGNER: usize = 16;

/// 信封收件第 6 步认的「同一封信」：签名者、信封的 `ctr`、信封里的名册头，都在签名里。Hub 定的会话 seq
/// 不算在内（Hub 换一个 seq 重投还是同一封）；只按名册头也不行（device 新发的信要照旧按次计）。诚实 device 的 `ctr` 按身份
/// 全局单调（`MemberInner::next_ctr`：取 `unix_ns` 和上一封 + 1 的大者，上限落盘，跨会话、跨重启都不回退），不会有两封信撞键；
/// 撞键只会出在作恶 device 自己签的两封信上（同一个 `ctr`、同一个名册头），后一封当成前一封的重投。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct EnvHeadKey {
    pub(crate) signer: Fpr,
    pub(crate) ctr: u64,
    pub(crate) head: Head,
}

/// 一个签名者经信封第 6 步报过、超出窗口时记过账的信（[`SharedInner::env_seen`]）。
#[derive(Default)]
pub(crate) struct SignerEnvs {
    /// 水位：超出窗口时记过账的信里最大的 `ctr`。窗口外的信 `ctr` 不超过它、又不在 [`Self::far`] 里的，拿不准是不是被丢掉
    /// 的那几封的重投，按处理过算、不记。
    pub(crate) top: Option<u64>,
    /// 超出窗口时记过账、名册头本端还没长到（`n >= roster.len()`）的信，精确记，最多 [`ENV_FAR_PER_SIGNER`] 封，按记账顺序。
    pub(crate) far: Vec<FarEnv>,
}

/// [`SignerEnvs::far`] 的一项。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct FarEnv {
    pub(crate) ctr: u64,
    pub(crate) head: Head,
    /// 记账那一次抬高了 `ahead_n`（发了 `RosterBehind`）。没抬高的丢了也不会让这封信多一段（见
    /// [`SharedInner::envelope_head_ahead`]），表满时先丢它们。
    pub(crate) raised: bool,
}

/// 信封收件第 6 步在共享名册这一侧的结论（[`SharedInner::envelope_head`]）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum EnvHead {
    /// 连着 home、名册头离谱：拒收，不记。
    Bogus,
    /// 名册头和本端同一位置的哈希不一样（device 的当场冻结由调用方做）。
    Forked,
    /// 比本端新（device 报的已经记过账）。
    Ahead,
    Known,
}

/// [`crate::SharedRoster`] 的核心名册状态（纯同步无锁内核）。
pub(crate) struct SharedInner {
    pub(crate) roster: Roster,
    /// 在线遇 `CursorAhead` / `Welcome` 短于已见序号时的影子重放校验器（绝不清空 `self.roster` 以免丢失已生效吊销）。
    pub(crate) resync: Option<Roster>,
    pub(crate) enable_m2_ops: bool,
    pub(crate) clock: Clock,
    pub(crate) home_unreachable_after: Duration,
    pub(crate) roster_seq: i64,
    pub(crate) roster_target: i64,
    pub(crate) welcomed: bool,
    pub(crate) home_connected: bool,
    pub(crate) ever_caught_up: bool,
    pub(crate) home_lost_since: Option<SystemTime>,
    pub(crate) home_unreachable: bool,
    /// device 报的、还在等的最高名册头声称的条数（`n + 1`，[`Self::head_ahead`]）。只往高处记；放弃时清零，名册（不在影子
    /// 重放时）长到它也清零（名册长到它就算到了）。
    pub(crate) ahead_n: u64,
    pub(crate) ahead_since: SystemTime,
    pub(crate) withheld_n: u64,
    /// 信封第 6 步按签名者记的、超出窗口时记过账的信（[`Self::envelope_head_ahead`]）。项数不超过
    /// 名册里 device 的个数（含已吊销的），每项最多 [`ENV_FAR_PER_SIGNER`] 封信加一个水位。只在内存里，重启清空（重启本来就清掉全部记下的
    /// 名册头）。
    pub(crate) env_seen: HashMap<Fpr, SignerEnvs>,
    /// 对端名册头检查点：在册 device 报的、比本端新的名册头按报头者记下 `(n, h)`，主名册长到第 n 条时核对哈希（见
    /// [`super::checkpoint`]）。每个报头者有上界，只在内存里，重启清空。
    pub(crate) peer_checks: HashMap<Fpr, SignerChecks>,
    pub(crate) frozen: Option<String>,
    pub(crate) watch: HashMap<[u8; 32], Option<RosterError>>,
    pub(crate) rollback_logged: bool,
    pub(crate) initial_replay_done: bool,
    pub(crate) pending_old_format: Option<PendingOldFormat>,
    /// 所有挂载身份联合防回滚检查点集合：`n -> acc_n`。
    pub(crate) high_checkpoints: BTreeMap<u32, [u8; 32]>,
    pub(crate) high: Option<Head>,
    /// 待落盘的高水位：名册推进时在锁里记下，由 `SharedRoster` 放锁以后写进全部 `roster_high.json` 再提交。
    pub(crate) pending_high: Option<Head>,
    pub(crate) feeder: Feeder,
    /// 信箱连接按会话号的跟踪（见 [`super::link`]）。
    pub(crate) link: LinkTrack,
    pub(crate) changes: u64,
}

impl SharedInner {
    /// `stored_hw` 是已挂载的 `roster_high.json` 里读出的高水位（存储本身归 `SharedRoster` 管）。
    pub(crate) fn new(
        genesis: [u8; 32],
        clock: Clock,
        home_unreachable_after: Duration,
        enable_m2_ops: bool,
        stored_hw: Option<Head>,
        initial_high: Option<Head>,
    ) -> (Self, Vec<Event>) {
        let now = (clock)();
        let roster = if enable_m2_ops { Roster::with_m2_ops(genesis) } else { Roster::new(genesis) };
        let mut s = Self {
            roster,
            resync: None,
            enable_m2_ops,
            clock,
            home_unreachable_after,
            roster_seq: 0,
            roster_target: 0,
            welcomed: false,
            home_connected: true,
            ever_caught_up: false,
            home_lost_since: None,
            home_unreachable: false,
            ahead_n: 0,
            ahead_since: now,
            withheld_n: 0,
            env_seen: HashMap::new(),
            peer_checks: HashMap::new(),
            frozen: None,
            watch: HashMap::new(),
            rollback_logged: false,
            initial_replay_done: false,
            pending_old_format: None,
            high_checkpoints: BTreeMap::new(),
            high: None,
            pending_high: None,
            feeder: Feeder::new(),
            link: LinkTrack::default(),
            changes: 0,
        };
        let mut init_evs = Vec::new();
        if let Some(hw) = stored_hw {
            s.mount_high_water(hw, &mut |ev| init_evs.push(ev));
        }
        if let Some(hw) = initial_high {
            s.mount_high_water(hw, &mut |ev| init_evs.push(ev));
        }
        (s, init_evs)
    }

    pub(crate) fn from_roster(roster: Roster, clock: Clock, home_unreachable_after: Duration, initial_high: Option<Head>) -> Self {
        let now = (clock)();
        let mut high_checkpoints = BTreeMap::new();
        if let Some(hw) = initial_high {
            high_checkpoints.insert(hw.n, hw.h);
        }
        let enable_m2_ops = roster.enable_m2_ops;
        Self {
            roster,
            resync: None,
            enable_m2_ops,
            clock,
            home_unreachable_after,
            roster_seq: 0,
            roster_target: 0,
            welcomed: false,
            home_connected: true,
            ever_caught_up: false,
            home_lost_since: None,
            home_unreachable: false,
            ahead_n: 0,
            ahead_since: now,
            withheld_n: 0,
            env_seen: HashMap::new(),
            peer_checks: HashMap::new(),
            frozen: None,
            watch: HashMap::new(),
            rollback_logged: false,
            initial_replay_done: false,
            pending_old_format: None,
            high_checkpoints,
            high: initial_high,
            pending_high: None,
            feeder: Feeder::new(),
            link: LinkTrack::default(),
            changes: 0,
        }
    }

    pub(crate) fn now(&self) -> SystemTime {
        (self.clock)()
    }

    pub(crate) fn old_format_hold(&self) -> Option<&OldFormatHold> {
        self.roster.old_format()
    }

    /// 不可靠 PAR1 恢复条目解除的硬冻结（分叉、PAR2 升级冻结）。
    pub(crate) fn hard_freeze(&self) -> Option<&str> {
        self.frozen.as_deref().or_else(|| self.roster.upgrade_required().map(|h| h.why()))
    }

    /// 全部冻结原因：分叉、PAR2 升级冻结、v2.2 旧格式冻结。
    pub(crate) fn freeze(&self) -> Option<&str> {
        self.hard_freeze().or_else(|| self.old_format_hold().map(|h| h.why()))
    }

    /// 对端报的名册头离谱（`docs/specs/e2e.md` §3.2 第 6 步）：序号 `n ≥ max(Hub 报的条数, 已读到的 seq, 本端已应用的
    /// 条数) + HEAD_SLACK`。只在连着 home 时判（断开时判不了，见 [`Self::head_ahead`]）。
    ///
    /// 基准里有本端已应用的条数：Hub 报的条数、已读到的 seq 都调得低（回滚式 welcome、`CursorAhead` 开影子
    /// 重放时 seq 清零），本端名册 Hub 调不低（重放从不清它）。没有它的话，重放期间报来的真名册头（比如 Hub 扣着的本端 + 1）
    /// 在本端 ≥ 16 条时被当成离谱不理，重放完就确认了。
    pub(crate) fn head_bogus(&self, h: &Head) -> bool {
        let base = self.roster_target.max(self.roster_seq).max(i64::from(self.roster.len()));
        i64::from(h.n) >= base.saturating_add(HEAD_SLACK)
    }

    /// 名册头声称的条数的上限：本端已应用的条数 + `HEAD_SLACK`。本端已应用的条数只增不减、Hub 调不低，
    /// 报来那一刻不超过它的名册头（不变量 1 保护的）封顶以后不变；超过的最多让本端等到名册再长 `HEAD_SLACK` 条（不变量 2）。
    fn head_cap(&self) -> u64 {
        u64::from(self.roster.len()) + HEAD_SLACK.unsigned_abs()
    }

    pub(crate) fn fork_freeze(&mut self, evidence: String, emit: &mut dyn FnMut(Event)) {
        if self.frozen.is_none() {
            self.frozen = Some(evidence.clone());
            emit(Event::RosterFork { evidence });
            self.changes += 1;
        }
    }

    /// 将本地身份的高水位检查点纳入共享防回滚集合；同位置哈希不同则立即分叉冻结。
    pub(crate) fn mount_high_water(&mut self, hw: Head, emit: &mut dyn FnMut(Event)) {
        if let Some(&prev_h) = self.high_checkpoints.get(&hw.n)
            && prev_h != hw.h
        {
            let ev = format!("挂载身份的名册高水位在第 {} 条分叉（已有 {}…，新挂载 {}…）", hw.n, short_hex(&prev_h), short_hex(&hw.h));
            self.fork_freeze(ev, emit);
            return;
        }
        if let Some(cur) = self.roster.head_at(hw.n)
            && cur.h != hw.h
        {
            let ev = format!("名册第 {} 条与挂载身份的高水位不一致（本地 {}…，名册 {}…）", hw.n, short_hex(&hw.h), short_hex(&cur.h));
            self.fork_freeze(ev, emit);
            return;
        }
        self.high_checkpoints.insert(hw.n, hw.h);
        if self.high.is_none_or(|cur| hw.n > cur.n) {
            self.high = Some(hw);
        }
        self.changes += 1;
    }

    pub(crate) fn flush_pending_old_format(&mut self, emit: &mut dyn FnMut(Event)) {
        if self.old_format_hold().is_some()
            && let Some(p) = self.pending_old_format.take()
        {
            emit(Event::RosterOldFormat { seq: p.seq, from: p.from });
            self.changes += 1;
        }
    }

    /// 不带会话号的断线（独立名册连接、收件循环退出）：之后当前会话的 welcome 也不再当场生效，要等下一个 `Up`。
    pub(crate) fn on_home_disconnected(&mut self, emit: &mut dyn FnMut(Event)) {
        self.link.lost();
        self.mark_disconnected(emit);
    }

    pub(crate) fn mark_disconnected(&mut self, emit: &mut dyn FnMut(Event)) {
        let now = self.now();
        self.home_connected = false;
        if self.ever_caught_up && self.home_lost_since.is_none() {
            self.home_lost_since = Some(now);
        }
        self.poll_timers(emit);
        self.changes += 1;
    }

    pub(crate) fn effective_len(&self) -> u32 {
        self.resync.as_ref().map_or(self.roster.len(), Roster::len)
    }

    /// 收到 `CursorAhead` 或 `Welcome` 短于已见序号时启动影子重放校验器（严禁清空内存 `self.roster`）。
    pub(crate) fn begin_resync(&mut self, emit: &mut dyn FnMut(Event)) {
        let now = self.now();
        let genesis = self.roster.genesis();
        if !self.roster.is_empty() {
            self.resync = Some(if self.enable_m2_ops { Roster::with_m2_ops(genesis) } else { Roster::new(genesis) });
        }
        self.roster_seq = 0;
        self.rollback_logged = false;
        if self.ever_caught_up && self.home_lost_since.is_none() {
            self.home_lost_since = Some(now);
        }
        self.poll_timers(emit);
        self.changes += 1;
    }

    pub(crate) fn on_welcome(&mut self, roster_last_seq: Option<i64>, emit: &mut dyn FnMut(Event)) {
        let now = self.now();
        let was_ready = self.home_connected && self.welcomed;
        self.home_connected = true;
        let Some(h) = roster_last_seq else {
            self.welcomed = false;
            self.roster_target = 0;
            self.initial_replay_done = true;
            self.flush_pending_old_format(emit);
            if self.ever_caught_up && self.home_lost_since.is_none() {
                self.home_lost_since = Some(now);
            }
            self.poll_timers(emit);
            emit(Event::HubNoHeads);
            self.changes += 1;
            return;
        };
        if !was_ready {
            self.ahead_since = now;
        }
        if h < self.roster_seq {
            self.begin_resync(emit);
        }
        self.welcomed = true;
        self.roster_target = h;
        if self.roster_seq >= self.roster_target {
            self.initial_replay_done = true;
            self.flush_pending_old_format(emit);
        } else if self.ever_caught_up && self.home_lost_since.is_none() {
            self.home_lost_since = Some(now);
        }
        let _ = self.caught_up_with(false, emit);
        self.changes += 1;
    }

    fn clear_home_unreachable(&mut self, emit: &mut dyn FnMut(Event)) {
        if !self.home_connected {
            return;
        }
        self.home_lost_since = None;
        if self.home_unreachable {
            self.home_unreachable = false;
            emit(Event::HomeRecovered);
            self.changes += 1;
        }
    }

    pub(crate) fn poll_timers(&mut self, emit: &mut dyn FnMut(Event)) {
        let now = self.now();
        let down = self.feeder.is_down();
        if down != self.feeder.down {
            self.feeder.down = down;
            self.changes += 1;
        }
        if now < self.ahead_since {
            self.ahead_since = now;
        }
        if let Some(p) = &mut self.pending_old_format {
            if now < p.since {
                p.since = now;
            }
            if elapsed(now, p.since) >= ROSTER_WAIT {
                self.initial_replay_done = true;
                self.flush_pending_old_format(emit);
            }
        }
        // 名册头被满足（不在影子重放中）就清零：不清的话，之后一次 `CursorAhead` 开影子重放，按很久
        // 以前报头的 `ahead_since` 当场判放弃，误报 `RosterWithheld`。这里只看条数；那个位置的哈希在名册长到它的那一刻已经由
        // 检查点核对过（`verify_checks` 在这之前跑），对不上已经冻结（`docs/specs/e2e.md` §4.1「对端名册头检查点」）。
        if self.resync.is_none() && self.ahead_n > 0 && u64::from(self.roster.len()) >= self.ahead_n {
            self.ahead_n = 0;
        }
        // 与 home 断开或尚未 welcome 期间不计 2 分钟等待（`docs/specs/e2e.md` §3.2 第 6 步）
        let eff_len = self.effective_len();
        if self.home_connected && self.welcomed && (eff_len as u64) < self.ahead_n && elapsed(now, self.ahead_since) > ROSTER_WAIT {
            // 放弃时封顶：Hub 报的条数由 Hub 定，按它判不离谱的名册头可能远超本端；封顶以后拦握手最多到
            // 名册从这一刻再长 HEAD_SLACK 条，不用重启。真名册头（报来时不超过本端 + HEAD_SLACK）不受影响。现在
            // `head_ahead` 记下时已经按同一个上限封顶（本端条数只增），这里的 `min` 不再起作用，留作防线。
            let want = self.ahead_n.min(self.head_cap());
            emit(Event::RosterWithheld { want, have: eff_len });
            self.withheld_n = self.withheld_n.max(want);
            self.ahead_n = 0;
            self.changes += 1;
        }
        if let Some(since) = &mut self.home_lost_since {
            if now < *since {
                *since = now;
            }
            let waited = elapsed(now, *since);
            if self.ever_caught_up && !self.home_unreachable && waited >= self.home_unreachable_after {
                self.home_unreachable = true;
                emit(Event::HomeUnreachable { disconnected_secs: waited.as_secs() });
                self.changes += 1;
            }
        }
    }

    pub(crate) fn caught_up_with(&mut self, old_format_ok: bool, emit: &mut dyn FnMut(Event)) -> bool {
        self.poll_timers(emit);
        let len = self.effective_len();
        if self.welcomed
            && self.frozen.is_none()
            && self.roster_seq >= self.roster_target
            && let Some(hw) = self.high
            && len <= hw.n
        {
            if !self.rollback_logged {
                self.rollback_logged = true;
                emit(Event::RosterRollback { have: len, high: hw.n + 1 });
            }
            return false;
        }
        let frozen = self.hard_freeze().is_some() || (!old_format_ok && self.roster.old_format().is_some());
        let ok = self.welcomed && !frozen && self.roster_seq >= self.roster_target && len as u64 >= self.ahead_n;
        if ok && len > 0 {
            self.ever_caught_up = true;
            if self.home_connected {
                self.clear_home_unreachable(emit);
            }
        }
        ok
    }

    pub(crate) fn roster_state(&mut self, emit: &mut dyn FnMut(Event)) -> RosterState {
        self.poll_timers(emit);
        if self.freeze().is_some() {
            return RosterState::Frozen;
        }
        let caught_up = self.caught_up_with(false, emit);
        // 喂入方退出或卡住：名册不再往前走、吊销进不来，和 home 失联同一状态、同一处理（Link 拒新建会话，
        // 发给本机节点的动作类拒收，`Class::Data` 照常）
        if self.home_unreachable || self.feeder.down {
            return RosterState::HomeUnreachable;
        }
        if !caught_up {
            return RosterState::Behind;
        }
        RosterState::CaughtUp
    }

    /// Link 握手要不要把 `CaughtUp` 当落后处理（「只拦握手」，见
    /// [`crate::SharedRoster::handshake_hold`]）。两种情况，都只在条目真的到了以后解除：
    /// - 等满 `ROSTER_WAIT` 放弃过的对端名册头（`withheld_n`）还没追上。生效的 welcome 不清 `withheld_n`：Hub 扣着条目时
    ///   断一次线不能绕过；
    /// - 影子重放还没追上本端已经应用的条数（Hub 报的名册头比本端低、本端又没有高水位挡着时，重放到 Hub 报的旧头
    ///   `roster_state()` 就报 `CaughtUp`，本端已有、Hub 拿不出的那几条还没重新核对）。
    pub(crate) fn handshake_hold(&mut self, emit: &mut dyn FnMut(Event)) -> bool {
        self.poll_timers(emit);
        let eff = self.effective_len();
        u64::from(eff) < self.withheld_n || eff < self.roster.len()
    }

    /// 名册此刻是不是真正确认过追平（给 Link 的 `resume` 10 分钟计时用，见 [`crate::SharedRoster::confirmed`]）：
    /// - `CaughtUp`：读到了这一段连接 welcome 报的名册头、喂入方在推进、没有等着的对端名册头、没冻结；
    /// - 此刻连着 home：断开以后的前 T 里 `roster_state()` 仍报 `CaughtUp`，但已经确认不了；
    /// - 握手不用按落后处理（[`Self::handshake_hold`]）：放弃过的对端名册头也真的追上了、没在影子重放或者
    ///   重放已经追上本端已有的条数。
    pub(crate) fn confirmed(&mut self, emit: &mut dyn FnMut(Event)) -> bool {
        self.roster_state(emit) == RosterState::CaughtUp && self.home_connected && !self.handshake_hold(emit)
    }

    /// 拿到一份 `role` 角色的喂入方存活凭据。`exclusive`：这个角色已经有活着的凭据时不给（返回 `false`，状态不动）。
    pub(crate) fn feeder_attach(&mut self, role: FeederRole, exclusive: bool, emit: &mut dyn FnMut(Event)) -> bool {
        let r = self.feeder.role(role);
        if exclusive && r.live > 0 {
            return false;
        }
        r.attached = true;
        r.live = r.live.saturating_add(1);
        r.last_beat = Instant::now();
        self.poll_timers(emit);
        self.changes += 1;
        true
    }

    /// `role` 角色的喂入方推进了一次（收件循环每轮都报）。
    pub(crate) fn feeder_beat(&mut self, role: FeederRole, emit: &mut dyn FnMut(Event)) {
        self.feeder.role(role).last_beat = Instant::now();
        self.poll_timers(emit);
    }

    /// 一份 `role` 角色的喂入方存活凭据没了（退出、panic、被 abort）。
    pub(crate) fn feeder_detach(&mut self, role: FeederRole, emit: &mut dyn FnMut(Event)) {
        let r = self.feeder.role(role);
        r.live = r.live.saturating_sub(1);
        self.poll_timers(emit);
        self.changes += 1;
    }

    /// 信封收件开头那一道（`docs/specs/e2e.md` §3.2 第 0 步）：没冻结、追平了才往下走，否则整封信稍后重试，走不到第 6 步。
    pub(crate) fn envelope_ready(&mut self, emit: &mut dyn FnMut(Event)) -> bool {
        self.freeze().is_none() && self.caught_up_with(false, emit)
    }

    /// 信封收件第 6 步（名册头）在共享名册这一侧做的事：连着 home 先判离谱，再按位置核对；device 报的更新的名册头先记检查点
    /// （[`Self::note_check`]，名册长到那里时核对哈希），再记账（[`Self::head_ahead`]）。检查点要在记账之前记：记账有几处提前
    /// 返回（同一封信的重投、窗口外拿不准的信），检查点不能跟着被跳过。这台 device 对同一位置前后报了两个哈希时已经冻结，
    /// 回 `Forked`（调用方稍后重试，信留在信箱里）。`MemberSession` 和枚举都走这里。
    pub(crate) fn envelope_head(
        &mut self,
        key: EnvHeadKey,
        device: bool,
        now: SystemTime,
        conv: &str,
        seq: i64,
        emit: &mut dyn FnMut(Event),
    ) -> EnvHead {
        if self.home_connected && self.head_bogus(&key.head) {
            return EnvHead::Bogus;
        }
        match self.roster.check_head(&key.head) {
            HeadStatus::Forked => EnvHead::Forked,
            HeadStatus::Ahead => {
                if device {
                    if !self.note_check(&key.signer, key.head, Via::Envelope { ctr: key.ctr }, emit) {
                        return EnvHead::Forked;
                    }
                    self.envelope_head_ahead(key, now, conv, seq, emit);
                }
                EnvHead::Ahead
            }
            HeadStatus::Known => EnvHead::Known,
        }
    }

    /// 信封第 6 步给 device 报的更新的名册头记账（「同一封信只按第一次
    /// 处理记」，`docs/specs/e2e.md` §3.2 第 6 步）。
    /// 同一封信（[`EnvHeadKey`]）可以被投很多次：宿主回 `Retry` 时 pa-client 退避以后从 Hub 重新拉，Hub 在拒收
    /// 以后还能再投。规定：不管投多少次、什么时候投，这封信只在第一次处理时记一段（按当时的「本端 + 16」封顶），之后重投
    /// 一律不再记账，名册头落进窗口了也不记。从没处理过的信，名册头在「本端 + 16」以内的一律照常记（不变量 1）。做法：
    /// - 第一次处理时名册头在窗口内的信不用记：再记一次 `claim` 还是 `n + 1`，`ahead_n`、`withheld_n` 之一一直不低于它
    ///   （放弃时进 `withheld_n` 的上限只增），名册长到它以后又不再是 `Ahead`，所以重投抬不高，不会多一段；
    /// - 超出窗口时记过账的信按签名者精确记（[`SignerEnvs::far`]，名册头本端长到了就清掉），表里有的重投一律不记，在不在窗口
    ///   都一样（按上面的规定）；
    /// - 表里没有的：在窗口内照常记（从没处理过，或者第一次就在窗口内记过、再记抬不高，或者被表丢掉了：拿不准，按没处理记，
    ///   保住不变量 1）；超出窗口、`ctr` 不超过水位的拿不准（被表丢掉的重投，或者同一签名者乱序来的、没处理过的信），按处理过
    ///   算、不记，只会少记一段不受不变量 1 保护的头；超出窗口、`ctr` 超过水位的一定没处理过，照常记（按此刻的「本端 + 16」
    ///   封顶）、进表、抬水位。
    ///
    /// 窗口按 `roster.len()`（主名册，影子重放不清它，只增），不按影子重放的条数。只压记账：离谱判定、分叉核对（`check_head`
    /// → `Forked`）在这之前照常做，`wait_known` 和防重放不动。握手入口（`note_peer_head`）和 device 新发的信（`ctr` 不同）照旧
    /// 按次计。
    ///
    /// 一封信多记一段只剩一种情形：同一个签名者有超过 [`ENV_FAR_PER_SIGNER`] 封「超出窗口时记账抬高过」的信同时挂着（每封都
    /// 要在本端名册长度不同的时候第一次处理，也就是名册至少又长了 16 次），表丢掉其中最早的一封，Hub 等它的名册头落进窗口以后
    /// 再投：这封信再记一段，到 `n + 1` 为止，不超过此刻的本端 + 16。记账时没抬高的信被丢掉、以后落进窗口再投照常记，等于 Hub
    /// 把它的第一次投递推迟到那一刻，不多一段。
    pub(crate) fn envelope_head_ahead(&mut self, key: EnvHeadKey, now: SystemTime, conv: &str, seq: i64, emit: &mut dyn FnMut(Event)) {
        let local = self.roster.len();
        let inside = u64::from(key.head.n) < self.head_cap();
        if let Some(seen) = self.env_seen.get_mut(&key.signer) {
            // 名册头本端已经长到的信不会再走到这里（`check_head` 不再报 `Ahead`）
            seen.far.retain(|f| f.head.n >= local);
            if seen.far.iter().any(|f| f.ctr == key.ctr && f.head == key.head) {
                return;
            }
            if !inside && seen.top.is_some_and(|top| key.ctr <= top) {
                return;
            }
        }
        let raised = self.head_ahead(key.head.n, local, now, conv, seq, emit);
        if inside {
            return;
        }
        let seen = self.env_seen.entry(key.signer).or_default();
        seen.top = Some(key.ctr);
        if seen.far.len() >= ENV_FAR_PER_SIGNER {
            match seen.far.iter().position(|f| !f.raised) {
                Some(i) => {
                    seen.far.remove(i);
                }
                None if raised => {
                    seen.far.remove(0);
                }
                None => return,
            }
        }
        seen.far.push(FarEnv { ctr: key.ctr, head: key.head, raised });
    }

    /// device 报了比本地新的名册头（两个入口：Link 握手的 `note_peer_head`、信封第 6 步）。连着 home 时调用方已经判过离谱
    /// （[`Self::head_bogus`]，离谱的不会进来）；断开时判不了（不知道 Hub 现在有多少条）。
    ///
    /// 声称的条数不分连没连着，一律先封顶到 [`Self::head_cap`] 再记：放弃时 `withheld_n` 存的是封顶以后
    /// 的值，记下时不封顶的话，连着 home、基准有余量（Hub 报的条数或已读到的 seq ≥ 本端 + 16，PAR1 下不生效的消息就会推高 seq）时，
    /// 同一个名册头放弃以后再报，没封顶的值比 `withheld_n` 大，又重新落后 2 分钟，次数没有上界。封顶以后：
    /// - 报来那一刻不超过本端 + 16 的真名册头不受影响（不变量 1）；
    /// - 等满放弃过的名册头（以及更低的），从上一次记下起名册没长的，再报不重新等（判据是上一次记下时的本端
    ///   条数，`withheld_n` 存的是那时封顶的值；记下和放弃之间名册长过的，放弃以后再报按新的「本端 + 16」再等一轮）；
    /// - 名册每长一条，经握手、新发的信持续重报的 device 能按新的「本端 + 16」再等一轮、再拦一轮（同一封信重投只按第一次
    ///   处理记，见 [`Self::envelope_head_ahead`]；按次计的代价，协调方定，和一个 16 条以内的假名册头反复报一样）。
    ///
    /// 名册头一律不作废：只记最高的一个，离谱的盖过诚实的也不会把诚实的调低。返回这一次有没有抬高（发了 `RosterBehind`）。
    ///
    /// 这里只记条数（管拦不拦握手），不记哈希；哈希由调用方在这之前另记检查点（[`Self::note_check`]），名册长到那个位置
    /// 时核对。不能把检查点挪进这里：好几种情况走不到这里（同一封信的重投、窗口外拿不准的信、旧格式冻结期间都不记账），
    /// 检查点照样要记。
    pub(crate) fn head_ahead(
        &mut self,
        head_n: u32,
        local: u32,
        now: SystemTime,
        conv: &str,
        seq: i64,
        emit: &mut dyn FnMut(Event),
    ) -> bool {
        let claim = (u64::from(head_n) + 1).min(self.head_cap());
        if claim <= self.ahead_n.max(self.withheld_n) {
            return false;
        }
        if self.ahead_n <= u64::from(local) {
            self.ahead_since = now;
        }
        self.ahead_n = claim;
        emit(Event::RosterBehind { conv: conv.to_owned(), seq, head_n, local });
        self.changes += 1;
        true
    }
}

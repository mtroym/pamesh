//! 按名册成员密钥认证（`docs/specs/hub-protocol.md` §2 第 6、7 步；PAR2 名册连接见同一文件 §5，TURN 的名册查询见同一文件 §8）。
//!
//! 同时支持两种模式（可共存，空间严格隔离）：
//! - **PAR1 兼容模式**（`--roster-conv` + `--roster-genesis`）：运行于 `Space::LegacyToken`，
//!   由 `follow` 异步跟随信箱表中的名册会话，`check` 走 `pa/hub-auth/v1`；
//! - **PAR2 多网模式**（`--net <genesis>`，当前允许 ≤ 1 个网）：运行于 `Space::Net(NetGenesis)`，
//!   名册会话固定为 `<net_id>/sys/roster`，写入口 `POST /hub/roster` 同步推进名册并持久化 `roster_dead`，
//!   `check_par2` 走 `pa/hub-auth/v2`（绑定 `PurposeV2`、`genesis[32]`、`hub_id`）+ 两级来源桶（先 Tier 1 再内存查名册再 Tier 2 再验签）；
//! - **独立 32 槽只读名册池**（`/hub?mode=roster`）：仅允许经 `PurposeV2::HubRoster` 成员认证的连接进入，`ROSTER_PER_FPR = 1`；
//! - **TURN 名册直查**：当开启 `turn` feature 时实现 `turn::server::MemberChecker`，同步直查内存只读名册快照并接驳 `Grant.kick`。

pub(crate) mod rate;
pub(crate) mod roster_http;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use axum::response::Response;
use pa_e2e::{Entry, Fpr, Kind, Roster, verify_hub_auth};
use pa_proto::auth::{self as proto, AUTH_LABEL_V2, CHAL_LEN, CN_LEN, Purpose, PurposeV2};
use pa_proto::id::NetGenesis;
use sha2::{Digest, Sha256};
use tokio::sync::{Notify, Semaphore, watch};
use tokio_util::sync::CancellationToken;

use crate::budget::{ROSTER_SLOTS, sampled_table_bytes};
use crate::events::Events;
use crate::fields;
use crate::ingress::{SourceGuard, Sources, http_error, query_get};
use crate::link::{self, Bucket};
use crate::space::Space;
use crate::store::Store;
use crate::ws::Wire;

/// PAR1 名册上限（创世算一条）；超限冻结。
pub const MAX_ENTRIES: u32 = 1024;
/// 挑战轮换周期（线上 60s，测试可调小）。
pub const CHAL_ROTATE: Duration = Duration::from_secs(60);
/// PAR1 查不到成员且名册会话有未读消息时最多等 `follow` 读多久。
pub const READ_WAIT: Duration = Duration::from_millis(200);
/// 启动开监听前最多花多久预读名册。
pub const PREPARE_WAIT: Duration = Duration::from_secs(2);

/// 成员认证时间常数。
#[derive(Clone, Copy, Debug)]
pub struct Times {
    pub chal_rotate: Duration,
    pub read_wait: Duration,
    pub prepare_wait: Duration,
    #[cfg(test)]
    pub page_delay: Duration,
}

impl Times {
    pub const DEFAULT: Times = Times {
        chal_rotate: CHAL_ROTATE,
        read_wait: READ_WAIT,
        prepare_wait: PREPARE_WAIT,
        #[cfg(test)]
        page_delay: Duration::ZERO,
    };
}

/// 单个挑战周期最多记录的重放项数。
pub const MAX_USED: usize = 4096;
/// 每成员认证速率：1/s、突发 20（仅统计验签通过的请求）。
const AUTH_RATE: f64 = 1.0;
const AUTH_BURST: f64 = 20.0;
/// 纯令牌连接合计信令速率：40/s、突发 80。
const TOKEN_SIG_RATE: f64 = 40.0;
const TOKEN_SIG_BURST: f64 = 80.0;
/// 分类信令队列字节额度。
pub const TOKEN_SIG_BYTES: usize = 1 << 20;
pub const FPR_SIG_BYTES: usize = 1 << 20;
pub const WEB_FPR_SIG_BYTES: usize = FPR_SIG_BYTES / 2;
/// `web` 成员合用信令速率与突发。
pub const WEB_SIG_RATE: f64 = link::RATE / 2.0;
pub const WEB_SIG_BURST: f64 = link::BURST / 2.0;
/// 每成员普通 `/hub` 并发连接上限：`node`/`device` 8 条，`web` 减半 4 条。
pub const FPR_MB: usize = 8;
pub const WEB_FPR_MB: usize = FPR_MB / 2;
/// 吊销/冻结踢人宽限期（500ms 后强杀）。
pub const KICK_GRACE: Duration = Duration::from_millis(500);
/// PAR1 后台兜底读间隔与失败重试间隔。
const FOLLOW_TICK: Duration = Duration::from_secs(30);
const FOLLOW_RETRY: Duration = Duration::from_secs(1);
/// 每次从 SQLite 读名册的页大小。
const PAGE: usize = 100;
const PAGE_BYTES: usize = 256 << 10;
const _: () = assert!(PAGE == 100 && PAGE_BYTES == 256 << 10, "读名册页大小变更：先更新内存预算");
const _: () = assert!(sampled_table_bytes(1024, 32, 16) <= 256 << 10, "来源限流表估算超界");

/// PAR1 兼容来源键（FPR 前 16 字节）。
pub fn fpr_key(f: &Fpr) -> u128 {
    u128::from_be_bytes(f.0[..16].try_into().expect("32 字节取前 16"))
}

/// 按 `(Space, Fpr)` 派生配额键，确保跨网同一指纹配额严格隔离。
pub(crate) fn space_fpr_key(space: Space, f: &Fpr) -> u128 {
    match space {
        Space::LegacyToken => fpr_key(f),
        Space::Net(g) => {
            let mut h = Sha256::new();
            h.update(b"pa/space-fpr/v1\0");
            h.update(g.0);
            h.update(f.0);
            let out = h.finalize();
            u128::from_be_bytes(out[..16].try_into().expect("32 字节取前 16"))
        }
    }
}

/// 验 PAR2 `pa/hub-auth/v2` Ed25519 签名（公钥先过 `pa_e2e::keys::check_sig_pub`，经 `ring::signature::ED25519` 验 RFC 8032 签名）。
pub(crate) fn verify_hub_auth_v2(sig_pub: &[u8; 32], transcript: &[u8], sig: &[u8; 64]) -> bool {
    if pa_e2e::keys::check_sig_pub(sig_pub).is_err() {
        return false;
    }
    let mut msg = Vec::with_capacity(AUTH_LABEL_V2.len() + 1 + transcript.len());
    msg.extend_from_slice(AUTH_LABEL_V2.as_bytes());
    msg.push(0);
    msg.extend_from_slice(transcript);
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, sig_pub).verify(&msg, sig).is_ok()
}

/// 认证通过凭据，随连接生命周期持有。
#[derive(Clone)]
pub struct Grant {
    pub(crate) space: Space,
    pub fpr: Fpr,
    pub kind: Kind,
    pub cid: String,
    pub kick: CancellationToken,
    pub sig: Arc<Mutex<Bucket>>,
    pub sig_bytes: Arc<Semaphore>,
    pub(crate) roster_mode: bool,
}

impl Grant {
    pub fn mb_cap(&self) -> usize {
        if self.kind == Kind::Web { WEB_FPR_MB } else { FPR_MB }
    }
}

impl std::fmt::Debug for Grant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Grant({:?} {} {:?} {} roster={})", self.space, self.cid, self.kind, self.fpr.short(), self.roster_mode)
    }
}

/// 占用的连接份额守卫。
pub enum Share {
    Sem { _p: tokio::sync::OwnedSemaphorePermit },
    Count { _g: SourceGuard },
}

pub(crate) struct Slot {
    pub(crate) kick: CancellationToken,
    auth: Bucket,
    sig: Arc<Mutex<Bucket>>,
    sig_bytes: Arc<Semaphore>,
}

impl Slot {
    fn for_kind(kind: Kind) -> Slot {
        let (sig, bytes) =
            if kind == Kind::Web { (Bucket::with(WEB_SIG_RATE, WEB_SIG_BURST), WEB_FPR_SIG_BYTES) } else { (Bucket::new(), FPR_SIG_BYTES) };
        Slot {
            kick: CancellationToken::new(),
            auth: Bucket::with(AUTH_RATE, AUTH_BURST),
            sig: Arc::new(Mutex::new(sig)),
            sig_bytes: Arc::new(Semaphore::new(bytes)),
        }
    }
}

struct Chal {
    cur: [u8; CHAL_LEN],
    prev: Option<[u8; CHAL_LEN]>,
    at: Instant,
    used: HashSet<[u8; 16]>,
    used_prev: HashSet<[u8; 16]>,
}

impl Chal {
    fn new(now: Instant) -> Chal {
        Chal { cur: rand::random(), prev: None, at: now, used: HashSet::new(), used_prev: HashSet::new() }
    }

    fn roll(&mut self, now: Instant, rotate: Duration) {
        let n = now.saturating_duration_since(self.at).as_nanos() / rotate.as_nanos().max(1);
        if n == 0 {
            return;
        }
        if n == 1 {
            self.prev = Some(self.cur);
            self.used_prev = std::mem::take(&mut self.used);
        } else {
            self.prev = None;
            self.used_prev = HashSet::new();
            self.used = HashSet::new();
        }
        self.cur = rand::random();
        self.at = now;
    }

    fn epoch(&self, c: &[u8; CHAL_LEN]) -> Option<bool> {
        use subtle::ConstantTimeEq;
        if bool::from(c.ct_eq(&self.cur)) {
            return Some(true);
        }
        self.prev.filter(|p| bool::from(c.ct_eq(p))).map(|_| false)
    }
}

struct State {
    roster: Arc<Roster>,
    seq: i64,
    stored: i64,
    ready: bool,
    full: bool,
    store_err: bool,
    frozen: Option<&'static str>,
    chal: Chal,
    slots: HashMap<Fpr, Slot>,
}

impl State {
    fn why_frozen(&self) -> Option<&'static str> {
        if self.roster.old_format().is_some() {
            Some("old_format")
        } else if self.full {
            Some("too_many")
        } else {
            None
        }
    }
}

/// 单张 PAR2 网络的内存名册状态。
pub(crate) struct Par2State {
    pub(crate) roster: Arc<Roster>,
    pub(crate) dead: HashSet<[u8; 32]>,
    pub(crate) dev_growth: HashMap<Fpr, u32>,
    pub(crate) ready: bool,
    pub(crate) store_err: bool,
    pub(crate) frozen: Option<&'static str>,
    chal: Chal,
    pub(crate) slots: HashMap<Fpr, Slot>,
}

/// 单张 PAR2 网络上下文（独立写锁 + 独立只读快照）。
pub(crate) struct Par2Net {
    pub(crate) genesis: NetGenesis,
    pub(crate) net_id: String,
    pub(crate) conv: String,
    /// 仅权威 home 才持久化与检查 `roster_dead`；备 Hub 严禁因乱序优先条目把合法条目锁死。
    pub(crate) is_home: bool,
    pub(crate) st: Mutex<Par2State>,
    pub(crate) write_lock: tokio::sync::Mutex<()>,
}

impl Par2Net {
    fn new(genesis: NetGenesis, is_home: bool) -> Arc<Self> {
        let net_id = genesis.net_id();
        let conv = format!("{net_id}/sys/roster");
        Arc::new(Self {
            genesis,
            net_id,
            conv,
            is_home,
            st: Mutex::new(Par2State {
                roster: Arc::new(Roster::with_m2_ops(genesis.0)),
                dead: HashSet::new(),
                dev_growth: HashMap::new(),
                ready: false,
                store_err: false,
                frozen: None,
                chal: Chal::new(Instant::now()),
                slots: HashMap::new(),
            }),
            write_lock: tokio::sync::Mutex::new(()),
        })
    }
}

pub struct Auth {
    /// PAR1 名册会话（未开 PAR1 时为空串）
    pub conv: String,
    has_legacy: bool,
    hub_id: String,
    times: Times,
    st: Mutex<State>,
    poke: Notify,
    read: watch::Sender<(i64, bool, bool)>,
    sync: tokio::sync::Mutex<()>,
    nets: HashMap<String, Arc<Par2Net>>,
    pub(crate) store: Store,
    pub(crate) ev: Events,
    /// 纯令牌 `/hub` 连接上限
    pub token_mb: Arc<Semaphore>,
    /// 每 `(Space, Fpr)` 普通 `/hub` 连接计数
    pub fpr_mb: Sources,
    /// 独立 32 槽 `/hub?mode=roster` 连接池（仅成员认证可入）
    pub(crate) roster_pool: Arc<Semaphore>,
    /// `/hub?mode=roster` 每 `(Space, Fpr)` 限 1 条
    pub(crate) fpr_roster: Sources,
    /// 纯令牌连接合计信令桶和字节额度
    pub token_sig: Mutex<Bucket>,
    pub token_sig_bytes: Arc<Semaphore>,
    /// `/hub/roster` HTTP 写/读头限速与并发控制
    pub(crate) roster_http: Arc<roster_http::RosterHttp>,
}

/// `--roster-genesis`：64 位 hex。
pub fn parse_genesis(s: &str) -> Option<[u8; 32]> {
    crate::relay::lower_hex(&s.trim().to_ascii_lowercase())
}

/// `--token-max-conns` 默认值：`--max-conns / 4`（至少 1 条）。
pub fn default_token_max_conns(max_conns: i64) -> usize {
    usize::try_from(max_conns / 4).unwrap_or(0).max(1)
}

impl Auth {
    /// PAR1 兼容构造（既有单测与仅开 `--roster-conv` 时调用）。
    #[cfg(test)]
    pub fn new(conv: &str, genesis: [u8; 32], hub_id: &str, times: Times, token_mb: usize, store: Store, ev: Events) -> Arc<Auth> {
        Self::new_multi(Some((conv, genesis)), &[], false, hub_id, times, token_mb, store, ev)
    }

    /// 完整构造：可同时挂载可选 PAR1 兼容网与若干 PAR2 `--net` 网络（当前最多 1 个）。
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_multi(
        legacy: Option<(&str, [u8; 32])>,
        par2_nets: &[NetGenesis],
        par2_is_home: bool,
        hub_id: &str,
        times: Times,
        token_mb: usize,
        store: Store,
        ev: Events,
    ) -> Arc<Auth> {
        let (conv, legacy_gen, has_legacy) = match legacy {
            Some((c, g)) => (c.to_string(), g, true),
            None => (String::new(), [0u8; 32], false),
        };
        let mut nets = HashMap::with_capacity(par2_nets.len());
        for &g in par2_nets {
            let net = Par2Net::new(g, par2_is_home);
            nets.insert(net.net_id.clone(), net);
        }
        Arc::new(Auth {
            conv,
            has_legacy,
            hub_id: hub_id.to_string(),
            times,
            st: Mutex::new(State {
                roster: Arc::new(Roster::new(legacy_gen)),
                seq: 0,
                stored: 0,
                ready: !has_legacy,
                full: false,
                store_err: false,
                frozen: None,
                chal: Chal::new(Instant::now()),
                slots: HashMap::new(),
            }),
            poke: Notify::new(),
            read: watch::Sender::new((0, !has_legacy, false)),
            sync: tokio::sync::Mutex::new(()),
            nets,
            store,
            ev,
            token_mb: Arc::new(Semaphore::new(token_mb)),
            fpr_mb: Sources::default(),
            roster_pool: Arc::new(Semaphore::new(ROSTER_SLOTS)),
            fpr_roster: Sources::default(),
            token_sig: Mutex::new(Bucket::with(TOKEN_SIG_RATE, TOKEN_SIG_BURST)),
            token_sig_bytes: Arc::new(Semaphore::new(TOKEN_SIG_BYTES)),
            roster_http: Arc::new(roster_http::RosterHttp::new()),
        })
    }

    pub(crate) fn has_legacy(&self) -> bool {
        self.has_legacy
    }

    pub(crate) fn legacy_conv(&self) -> Option<&str> {
        self.has_legacy.then_some(self.conv.as_str())
    }

    pub(crate) fn has_par2(&self) -> bool {
        !self.nets.is_empty()
    }

    pub(crate) fn par2_net(&self, net_id: &str) -> Option<&Arc<Par2Net>> {
        self.nets.get(net_id)
    }

    pub(crate) fn sole_par2_net(&self) -> Option<&Arc<Par2Net>> {
        (self.nets.len() == 1).then(|| self.nets.values().next()).flatten()
    }

    pub(crate) fn is_par2_roster_conv(&self, conv: &str) -> bool {
        self.nets.values().any(|n| n.conv == conv)
    }

    pub(crate) fn has_par2_net(&self, net_id: &str) -> bool {
        self.nets.contains_key(net_id)
    }

    /// PAR1 名册会话落库后唤醒 `follow`。
    pub fn poke(&self, seq: i64) {
        if !self.has_legacy {
            return;
        }
        let mut st = self.st.lock().expect("member auth state mutex poisoned (fail-closed)");
        st.stored = st.stored.max(seq);
        drop(st);
        self.poke.notify_one();
    }

    /// 指定 `Space` 下的当前挑战 hex（`welcome` / `pong` 返回）。
    pub(crate) fn chal_hex_in(&self, space: Space) -> String {
        match space {
            Space::LegacyToken => {
                let mut st = self.st.lock().expect("member auth state mutex poisoned (fail-closed)");
                st.chal.roll(Instant::now(), self.times.chal_rotate);
                hex::encode(st.chal.cur)
            }
            Space::Net(g) => match self.nets.get(&g.net_id()) {
                Some(net) => {
                    let mut st = net.st.lock().expect("par2 roster state mutex poisoned (fail-closed)");
                    st.chal.roll(Instant::now(), self.times.chal_rotate);
                    hex::encode(st.chal.cur)
                }
                None => String::new(),
            },
        }
    }

    /// PAR1 被踢原因。
    #[cfg(test)]
    pub fn kick_why(&self, f: &Fpr) -> &'static str {
        self.kick_why_in(Space::LegacyToken, f)
    }

    /// 指定 `Space` 下被踢原因（显式核对 `is_revoked()`）。
    pub(crate) fn kick_why_in(&self, space: Space, f: &Fpr) -> &'static str {
        match space {
            Space::LegacyToken => {
                let st = self.st.lock().expect("member auth state mutex poisoned (fail-closed)");
                match st.roster.lookup(f) {
                    Some(r) if r.is_revoked() => "revoked",
                    _ if st.frozen.is_some() => "frozen",
                    _ => "revoked",
                }
            }
            Space::Net(g) => match self.nets.get(&g.net_id()) {
                Some(net) => {
                    let st = net.st.lock().expect("par2 roster state mutex poisoned (fail-closed)");
                    match st.roster.lookup(f) {
                        Some(r) if r.is_revoked() => "revoked",
                        _ if st.frozen.is_some() => "frozen",
                        _ => "revoked",
                    }
                }
                None => "revoked",
            },
        }
    }

    /// PAR2 名册写/重放出现存储错误后立即唤醒 `follow` 重放恢复。
    pub(crate) fn notify_par2_store_err(&self) {
        self.poke.notify_one();
    }

    /// 启动期重放 PAR1 与所有 PAR2 网络的名册和 `roster_dead`。
    pub(crate) async fn prepare_all(&self) {
        if self.has_legacy {
            self.catch_up().await;
        }
        for net in self.nets.values() {
            self.replay_par2_net(net).await;
        }
    }

    /// 后台跟随 PAR1 名册会话，并在 PAR2 网络出现短暂存储错误时按 `FOLLOW_RETRY` 自动重放恢复。
    pub async fn follow(self: Arc<Self>, stop: CancellationToken) {
        if !self.has_legacy && !self.has_par2() {
            stop.cancelled().await;
            return;
        }
        let mut rx = self.read.subscribe();
        loop {
            let (legacy_need_now, legacy_err) = if self.has_legacy {
                let st = self.st.lock().expect("member auth state mutex poisoned (fail-closed)");
                (!st.ready || st.seq < st.stored, st.store_err)
            } else {
                (false, false)
            };
            let par2_err = self.par2_needs_recovery();
            if !legacy_need_now || legacy_err {
                let tick = if legacy_err || par2_err { FOLLOW_RETRY } else { FOLLOW_TICK };
                tokio::select! {
                    _ = self.poke.notified() => {}
                    _ = rx.wait_for(|&(_, _, err)| err), if self.has_legacy && !legacy_err => continue,
                    _ = tokio::time::sleep(tick) => {}
                    _ = stop.cancelled() => return,
                }
            } else if stop.is_cancelled() {
                return;
            }
            if self.has_legacy {
                self.catch_up().await;
            }
            if self.has_par2() {
                self.recover_par2_nets().await;
            }
        }
    }

    /// PAR1 追平名册会话。
    pub async fn catch_up(&self) {
        if !self.has_legacy {
            return;
        }
        let _one = self.sync.lock().await;
        loop {
            #[cfg(test)]
            if !self.times.page_delay.is_zero() {
                tokio::time::sleep(self.times.page_delay).await;
            }
            let after = self.st.lock().expect("member auth state mutex poisoned (fail-closed)").seq;
            match self.store.after(&self.conv, after, PAGE, PAGE_BYTES).await {
                Ok((msgs, more)) => {
                    let done = !more || msgs.is_empty();
                    self.apply_page(msgs.into_iter().map(|m| (m.seq, m.body)), done);
                    if done {
                        return;
                    }
                }
                Err(e) => {
                    self.ev.log("hub_auth_store_err", fields! {"conv" => self.conv, "err" => e});
                    let mut st = self.st.lock().expect("member auth state mutex poisoned (fail-closed)");
                    st.store_err = true;
                    self.read.send_replace((st.seq, st.ready, true));
                    return;
                }
            }
        }
    }

    fn apply_page(&self, msgs: impl Iterator<Item = (i64, Vec<u8>)>, reached_end: bool) {
        let mut max_seq: Option<i64> = None;
        let mut parsed = Vec::new();
        for (seq, body) in msgs {
            max_seq = Some(max_seq.map_or(seq, |m| m.max(seq)));
            if let Ok(e) = Entry::parse(&body) {
                parsed.push(e);
            }
        }

        let (base, before) = if parsed.is_empty() {
            (None, None)
        } else {
            let st = self.st.lock().expect("member auth state mutex poisoned (fail-closed)");
            ((!st.full).then(|| st.roster.clone()), Some(st.roster.len()))
        };
        let work = base.and_then(|b| {
            let fresh = parsed.iter().any(|e| b.contains(&e.hash()).is_none() && !b.is_dead(&e.hash()));
            fresh.then(|| Roster::clone(&b))
        });

        let mut revoked = Vec::new();
        let mut full = false;
        let next = work.and_then(|mut r| {
            let mut trial = r.len() >= MAX_ENTRIES;
            for e in parsed {
                if r.contains(&e.hash()).is_some() || r.is_dead(&e.hash()) {
                    continue;
                }
                if r.len() < MAX_ENTRIES {
                    if let Ok(c) = r.apply(e.bytes()) {
                        revoked.extend(c.revoked);
                    }
                    continue;
                }
                if !trial {
                    let cur = Arc::new(r);
                    let old =
                        std::mem::replace(&mut self.st.lock().expect("member auth state mutex poisoned (fail-closed)").roster, cur.clone());
                    drop(old);
                    r = Roster::clone(&cur);
                    drop(cur);
                    trial = true;
                }
                match r.apply(e.bytes()) {
                    Ok(_) | Err(pa_e2e::RosterError::OldFormat) => {
                        full = true;
                        break;
                    }
                    Err(_) => {}
                }
            }
            (!full).then(|| Arc::new(r))
        });

        let (kicked_frozen, roster_log, old) = {
            let mut st = self.st.lock().expect("member auth state mutex poisoned (fail-closed)");
            let before = before.unwrap_or(st.roster.len());
            let was = st.frozen;
            if let Some(s) = max_seq {
                st.seq = st.seq.max(s);
            }
            if reached_end {
                st.ready = true;
            }
            st.store_err = false;
            let old = next.map(|r| std::mem::replace(&mut st.roster, r));
            if full {
                st.full = true;
            }
            self.read.send_replace((st.seq, st.ready, false));
            st.frozen = st.why_frozen();
            for f in &revoked {
                if let Some(s) = st.slots.remove(f) {
                    s.kick.cancel();
                }
            }
            let kicked_frozen = match (st.frozen, was) {
                (Some(why), None) => {
                    for s in st.slots.values() {
                        s.kick.cancel();
                    }
                    Some(why)
                }
                _ => None,
            };
            let roster_log = (st.roster.len() != before || st.frozen != was).then(|| (st.roster.len(), st.seq, st.frozen.unwrap_or("")));
            (kicked_frozen, roster_log, old)
        };
        drop(old);

        for f in &revoked {
            self.ev.log("hub_auth_kick", fields! {"fpr" => f.short(), "why" => "revoked"});
        }
        if let Some(why) = kicked_frozen {
            self.ev.log("hub_auth_kick", fields! {"fpr" => "*", "why" => "frozen", "frozen" => why});
        }
        if let Some((n, seq, frozen)) = roster_log {
            self.ev.log("hub_auth_roster", fields! {"conv" => self.conv, "n" => n, "seq" => seq, "frozen" => frozen});
        }
    }

    #[cfg(test)]
    fn apply(&self, msgs: impl Iterator<Item = (i64, Vec<u8>)>, store_err: bool) {
        if store_err {
            let mut st = self.st.lock().expect("member auth state mutex poisoned (fail-closed)");
            st.store_err = true;
            self.read.send_replace((st.seq, st.ready, true));
            return;
        }
        self.apply_page(msgs, true);
    }

    /// PAR1 成员认证（`pa/hub-auth/v1`）：没带 `fpr` 返回 `Ok(None)`（纯令牌）。
    #[allow(clippy::result_large_err, reason = "Err 就是原样回给客户端的错误响应")]
    pub async fn check(&self, q: &str, p: &Purpose<'_>) -> Result<Option<Grant>, Response> {
        let Some(f) = query_get(q, proto::Q_FPR) else { return Ok(None) };
        let (fpr, chal, cn, sig) = parse_auth_params(q, &f)?;
        let (chal, sig_pub, kind, cid) = self.lookup_legacy_member(fpr, chal, matches!(p, Purpose::Relay { .. })).await?;
        if !verify_hub_auth(&sig_pub, &proto::transcript(&self.hub_id, &chal, &cn, &fpr.0, p), &sig) {
            return Err(reject("sig"));
        }
        self.commit(fpr, kind, cid, &chal, &cn, p).map(Some)
    }

    /// PAR1 兼容网上的 `/hub?mode=roster` 认证：强制 `fpr` + `pa/hub-auth/v2`（`PurposeV2::HubRoster`）。
    #[allow(clippy::result_large_err, reason = "同 `check`")]
    pub(crate) async fn check_legacy_roster_mode(&self, q: &str) -> Result<Grant, Response> {
        if !self.has_legacy {
            return Err(reject("member"));
        }
        let Some(f) = query_get(q, proto::Q_FPR) else {
            return Err(reject("member"));
        };
        let (fpr, chal, cn, sig) = parse_auth_params(q, &f)?;
        let (chal, sig_pub, kind, cid) = self.lookup_legacy_member(fpr, chal, false).await?;
        let genesis = NetGenesis(self.st.lock().expect("member auth state mutex poisoned (fail-closed)").roster.genesis());
        let tr = proto::transcript_v2(&genesis, &self.hub_id, &chal, &cn, &fpr.0, &PurposeV2::HubRoster);
        if !verify_hub_auth_v2(&sig_pub, &tr, &sig) {
            return Err(reject("sig"));
        }
        let mut g = self.commit(fpr, kind, cid, &chal, &cn, &Purpose::Hub)?;
        g.roster_mode = true;
        Ok(g)
    }

    #[allow(clippy::result_large_err, reason = "同 `check`")]
    async fn lookup_legacy_member(
        &self,
        fpr: Fpr,
        chal: Option<[u8; CHAL_LEN]>,
        is_relay: bool,
    ) -> Result<([u8; CHAL_LEN], [u8; 32], Kind, String), Response> {
        let mut waited_init = false;
        let mut waited_stored = false;
        loop {
            enum Wait {
                Init,
                Stored(i64),
            }
            let wait = {
                let mut st = self.st.lock().expect("member auth state mutex poisoned (fail-closed)");
                if st.frozen.is_some() {
                    return Err(reject("frozen"));
                }
                if st.store_err {
                    return Err(busy());
                }
                if !st.ready {
                    if waited_init {
                        return Err(busy());
                    }
                    Wait::Init
                } else {
                    st.chal.roll(Instant::now(), self.times.chal_rotate);
                    let Some(c) = chal.filter(|c| st.chal.epoch(c).is_some()) else {
                        return Err(self.need_chal(&st.chal));
                    };
                    match st.roster.lookup(&fpr) {
                        Some(r) if !r.is_revoked() => {
                            if r.member.kind == Kind::Web && is_relay {
                                return Err(reject("web"));
                            }
                            return Ok((c, r.member.sig_pub, r.member.kind, r.member.cid.clone()));
                        }
                        Some(_) => return Err(reject("member")),
                        None if waited_stored || st.seq >= st.stored => return Err(reject("member")),
                        None => Wait::Stored(st.stored),
                    }
                }
            };
            let mut rx = self.read.subscribe();
            let ok = match wait {
                Wait::Init => {
                    waited_init = true;
                    tokio::time::timeout(self.times.read_wait, rx.wait_for(|&(_, ready, err)| ready || err))
                        .await
                        .is_ok_and(|r| r.is_ok_and(|g| g.1 && !g.2))
                }
                Wait::Stored(target) => {
                    waited_stored = true;
                    tokio::time::timeout(self.times.read_wait, rx.wait_for(|&(s, _, err)| err || s >= target))
                        .await
                        .is_ok_and(|r| r.is_ok_and(|g| !g.2))
                }
            };
            if !ok {
                return Err(busy());
            }
        }
    }

    #[allow(clippy::result_large_err, reason = "同 `check`")]
    fn commit(
        &self,
        fpr: Fpr,
        kind: Kind,
        cid: String,
        chal: &[u8; CHAL_LEN],
        cn: &[u8; CN_LEN],
        p: &Purpose<'_>,
    ) -> Result<Grant, Response> {
        if kind == Kind::Web && matches!(p, Purpose::Relay { .. }) {
            return Err(reject("web"));
        }
        let mut guard = self.st.lock().expect("member auth state mutex poisoned (fail-closed)");
        let st = &mut *guard;
        if st.frozen.is_some() {
            return Err(reject("frozen"));
        }
        if !st.ready || st.store_err {
            return Err(busy());
        }
        if st.roster.lookup(&fpr).is_none_or(|r| r.is_revoked()) {
            return Err(reject("member"));
        }
        let now = Instant::now();
        st.chal.roll(now, self.times.chal_rotate);
        let used = match st.chal.epoch(chal) {
            Some(true) => &mut st.chal.used,
            Some(false) => &mut st.chal.used_prev,
            None => return Err(self.need_chal(&st.chal)),
        };
        let key = replay_key(&fpr, cn);
        if used.contains(&key) {
            return Err(reject("replay"));
        }
        if used.len() >= MAX_USED {
            return Err(busy());
        }
        let slot = st.slots.entry(fpr).or_insert_with(|| Slot::for_kind(kind));
        if !slot.auth.take(now) {
            return Err(busy());
        }
        used.insert(key);
        if slot.kick.is_cancelled() {
            slot.kick = CancellationToken::new();
        }
        Ok(Grant {
            space: Space::LegacyToken,
            fpr,
            kind,
            cid,
            kick: slot.kick.clone(),
            sig: slot.sig.clone(),
            sig_bytes: slot.sig_bytes.clone(),
            roster_mode: false,
        })
    }

    fn need_chal(&self, c: &Chal) -> Response {
        http_error(StatusCode::UNAUTHORIZED, &format!("{}{}", proto::CHAL_PREFIX, hex::encode(c.cur)))
    }

    #[cfg(test)]
    fn roster_len(&self) -> u32 {
        self.st.lock().expect("member auth state mutex poisoned (fail-closed)").roster.len()
    }
}

type ParsedAuthParams = (Fpr, Option<[u8; CHAL_LEN]>, [u8; CN_LEN], [u8; 64]);

#[allow(clippy::result_large_err, reason = "同 `check`")]
fn parse_auth_params(q: &str, f: &str) -> Result<ParsedAuthParams, Response> {
    let bad = || http_error(StatusCode::BAD_REQUEST, "bad auth");
    let fpr = Fpr(crate::relay::lower_hex::<32>(f).ok_or_else(bad)?);
    let chal = match query_get(q, proto::Q_CHAL) {
        None => None,
        Some(c) => Some(crate::relay::lower_hex::<CHAL_LEN>(&c).ok_or_else(bad)?),
    };
    let (cn, sig) = match chal {
        None => ([0u8; CN_LEN], [0u8; 64]),
        Some(_) => (
            crate::relay::lower_hex::<CN_LEN>(&query_get(q, proto::Q_CN).unwrap_or_default()).ok_or_else(bad)?,
            crate::relay::lower_hex::<64>(&query_get(q, proto::Q_SIG).unwrap_or_default()).ok_or_else(bad)?,
        ),
    };
    Ok((fpr, chal, cn, sig))
}

fn replay_key(fpr: &Fpr, cn: &[u8; CN_LEN]) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(fpr.0);
    h.update(cn);
    h.finalize()[..16].try_into().expect("32 字节取前 16")
}

/// 403 `auth <why>`。
fn reject(why: &str) -> Response {
    http_error(StatusCode::FORBIDDEN, &format!("{}{why}", proto::REJECT_PREFIX))
}

/// 503 `auth busy`。
fn busy() -> Response {
    http_error(StatusCode::SERVICE_UNAVAILABLE, proto::BUSY)
}

/// 等到这条连接被踢（没认证的永远不会）。
pub async fn kicked(g: Option<&Grant>) {
    match g {
        Some(g) => g.kick.cancelled().await,
        None => std::future::pending().await,
    }
}

/// 踢掉的连接：`KICK_GRACE`（500ms）以后还没关完就硬断。
pub fn reap(wire: &Arc<Wire>) {
    let w = wire.clone();
    tokio::spawn(async move {
        tokio::select! {
            _ = tokio::time::sleep(KICK_GRACE) => w.kill_now(),
            _ = w.kill.cancelled() => {}
        }
    });
}

mod par2;

#[cfg(test)]
mod hubtests;

#[cfg(test)]
mod tests;

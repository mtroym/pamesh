//! 一次尝试的打洞（直连升级第 2、3 步），纯状态机：输入时刻、收到的探测 / 回应、拨号的结果，输出要发的包和要拨的地址。
//!
//! - 向对方的每个候选（过滤、去重过的）每 200ms 发一个探测，窗口 5 秒：主控方从收到回复的 `cand` 起；应答方从回复写到
//!   路由上起，5 秒过完以后才收到对方第一个合法探测的，从那一刻起再探 5 秒，只延一次。
//! - 每个探测一个新的随机数，记（随机数 → 目标、写出时刻），一次尝试最多记 600 个，记满了不再发新的探测。
//! - 收到合法探测：来源先过候选过滤；是已知的候选或 prflx、或者 prflx 还没满 8 个（这时加进 prflx）才回；
//!   回应从探测的目的地址发出（`dst_ip` → `src_ip`），回显随机数，每个来源 200ms 最多一个。
//! - triggered check 只有主控方做：新加的 prflx 探 5 个（200ms 一个），验证了就停；窗口开始之前学到的等窗口开始，
//!   窗口过了以后学到的照样探。
//! - 收到合法回应：随机数对上一个还没匹配过的探测、而且来源等于那个探测的目标，才算数（记验证过、记 RTT、随机数作废）；
//!   不算数的什么都不作废，来源不认识又过得了过滤时当 prflx。
//! - 主控方收到第一个算数的回应以后，等到「之后 200ms」和「所有 host 候选都验证过了」里先到的那个，开始依次拨验证过的
//!   地址：每次取验证过、还没拨过的里 RTT 最低的（相同时 host 优先），开始拨号以后才验证的也算进来。
//! - 探测窗口过完、没有验证过又没拨过的地址、也没有正在拨的，失败。实现口径：窗口过完时还没探完 5 个的 triggered check
//!   （窗口快结束时、或者结束以后才学到的 prflx），等它们探完再判。

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::filter::{Filter, canonical};
use super::probe::{self, Kind};
use crate::crypto;
use crate::transport::udp::PUNCH_LEN;
use crate::types::Role;
use crate::wire::json::CandKind;

/// 打洞的常量。`Default` 就是规范的值。
#[derive(Clone, Debug)]
pub struct PunchCfg {
    pub interval: Duration,
    pub window: Duration,
    pub triggered: u8,
    pub max_prflx: usize,
    pub max_nonces: usize,
    pub dial_wait: Duration,
    pub reply_gap: Duration,
}

impl Default for PunchCfg {
    fn default() -> Self {
        let ms = Duration::from_millis;
        PunchCfg {
            interval: ms(200),
            window: Duration::from_secs(5),
            triggered: 5,
            max_prflx: 8,
            max_nonces: 600,
            dial_wait: ms(200),
            reply_gap: ms(200),
        }
    }
}

/// 地址是怎么来的（`route` CTRL 的 `via`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Via {
    Host,
    Srflx,
    Prflx,
}

impl Via {
    pub fn as_str(self) -> &'static str {
        match self {
            Via::Host => "host",
            Via::Srflx => "srflx",
            Via::Prflx => "prflx",
        }
    }
}

/// 要做的事。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Out {
    /// 发一个打洞包。`src_ip`：从哪个本地地址发（回应填收到探测时的 `dst_ip`；`None` 由内核选）。
    Send { to: SocketAddr, src_ip: Option<IpAddr>, data: [u8; PUNCH_LEN] },
    /// 用 QUIC 拨这个地址（主控方；3 秒握手由调用方管）。
    Dial { addr: SocketAddr, via: Via },
}

/// 失败的原因（直连升级第 3 步）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fail {
    /// 一个验证过的地址都没有。
    NoPath,
    /// 验证过的都拨失败了。
    DialFailed,
}

#[derive(Clone, Debug)]
struct Target {
    addr: SocketAddr,
    via: Via,
    /// 验证过的：最低的 RTT。
    rtt: Option<Duration>,
    /// triggered check 还剩几个、下一个什么时候发（`None` = 等窗口开始）。
    trig_left: u8,
    trig_next: Option<Instant>,
}

/// 记下的探测（随机数 → 目标、写出时刻）。
struct Recorder {
    a: [u8; 8],
    hk: Zeroizing<[u8; 32]>,
    nonces: HashMap<u64, (SocketAddr, Instant)>,
    /// 本端在这次尝试里发出去过的全部探测随机数（匹配消费后也留着，防路径观察者把本端自己的 Probe 反射回来）。
    sent: HashSet<u64>,
    /// 一共记过几个（匹配掉的也算；一次尝试最多记 600 个）。
    recorded: usize,
    max: usize,
}

impl Recorder {
    /// 生成一个探测；记满了返回 `None`。
    fn probe(&mut self, now: Instant, to: SocketAddr) -> Option<Out> {
        if self.recorded >= self.max {
            return None;
        }
        let nonce = loop {
            let n = u64::from_be_bytes(crypto::random());
            if !self.sent.contains(&n) {
                break n;
            }
        };
        self.sent.insert(nonce);
        self.nonces.insert(nonce, (to, now));
        self.recorded += 1;
        Some(Out::Send { to, src_ip: None, data: probe::encode(&self.hk, Kind::Probe, &self.a, nonce) })
    }
}

/// 一次尝试的打洞状态。
pub struct Punch {
    cfg: PunchCfg,
    role: Role,
    rec: Recorder,
    cands: Vec<Target>,
    prflx: Vec<Target>,
    window: Option<(Instant, Instant)>,
    next_round: Option<Instant>,
    extended: bool,
    got_probe: bool,
    replied: HashMap<SocketAddr, Instant>,
    first_ok: Option<Instant>,
    dialing: Option<SocketAddr>,
    dialed: Vec<SocketAddr>,
}

impl Punch {
    /// `role`：主控方（拨号、做 triggered check）还是应答方。
    pub fn new(cfg: PunchCfg, role: Role, a: [u8; 8], hk: Zeroizing<[u8; 32]>) -> Punch {
        let max = cfg.max_nonces;
        Punch {
            cfg,
            role,
            rec: Recorder { a, hk, nonces: HashMap::new(), sent: HashSet::new(), recorded: 0, max },
            cands: Vec::new(),
            prflx: Vec::new(),
            window: None,
            next_round: None,
            extended: false,
            got_probe: false,
            replied: HashMap::new(),
            first_ok: None,
            dialing: None,
            dialed: Vec::new(),
        }
    }

    fn known(&self, a: SocketAddr) -> bool {
        self.cands.iter().chain(&self.prflx).any(|t| t.addr == a)
    }

    fn target_mut(&mut self, a: SocketAddr) -> Option<&mut Target> {
        self.cands.iter_mut().chain(self.prflx.iter_mut()).find(|t| t.addr == a)
    }

    /// 对方的候选（已经去重、过滤过：`cand::clean_peer`）。prflx 里和候选相同的地址从 prflx 里去掉、当候选处理
    /// （验证过的照样算验证过）。返回新进探测地址集合的地址。
    pub fn set_peer(&mut self, cands: &[(CandKind, SocketAddr)]) -> Vec<SocketAddr> {
        let mut added = Vec::new();
        for (k, a) in cands {
            let via = if *k == CandKind::Host { Via::Host } else { Via::Srflx };
            if self.cands.iter().any(|t| t.addr == *a) {
                continue;
            }
            let rtt = match self.prflx.iter().position(|t| t.addr == *a) {
                Some(i) => self.prflx.remove(i).rtt,
                None => {
                    added.push(*a);
                    None
                }
            };
            self.cands.push(Target { addr: *a, via, rtt, trig_left: 0, trig_next: None });
        }
        added
    }

    /// 开始探测窗口（主控方：收到回复；应答方：回复第一次写到路由上）。已经开始过的不重新计时。
    pub fn start_window(&mut self, now: Instant) {
        if self.window.is_some() {
            return;
        }
        self.window = Some((now, now + self.cfg.window));
        self.next_round = Some(now);
        for p in &mut self.prflx {
            if p.trig_left > 0 && p.trig_next.is_none() {
                p.trig_next = Some(now);
            }
        }
    }

    fn window_over(&self, now: Instant) -> bool {
        self.window.is_some_and(|(_, e)| now >= e)
    }

    /// 加一个 prflx（调用方已经查过不认识、过得了过滤）；满了返回 `false`。
    fn add_prflx(&mut self, now: Instant, a: SocketAddr) -> bool {
        if self.prflx.len() >= self.cfg.max_prflx {
            return false;
        }
        // triggered check 只有主控方做；窗口开始之前学到的等窗口开始
        let (left, next) = match self.role {
            Role::Initiator => (self.cfg.triggered, self.window.map(|_| now)),
            Role::Responder => (0, None),
        };
        self.prflx.push(Target { addr: a, via: Via::Prflx, rtt: None, trig_left: left, trig_next: next });
        true
    }

    /// 收到一个合法探测（HMAC 已经验过）。`dst_ip`：收到它的本地地址（`RecvMeta::dst_ip`，拿不到是 `None`）。
    /// 返回新进探测地址集合的地址。
    pub fn on_probe(
        &mut self,
        now: Instant,
        from: SocketAddr,
        dst_ip: Option<IpAddr>,
        nonce: u64,
        f: &Filter,
        out: &mut Vec<Out>,
    ) -> Option<SocketAddr> {
        let from = canonical(from);
        if !f.allows(from) {
            return None;
        }
        let mut added = None;
        if !self.known(from) {
            if !self.add_prflx(now, from) {
                return None;
            }
            added = Some(from);
        }
        if self.role == Role::Responder && !self.got_probe && !self.extended && self.window_over(now) {
            self.window = Some((now, now + self.cfg.window));
            self.next_round = Some(now);
            self.extended = true;
        }
        self.got_probe = true;
        if self.replied.get(&from).is_none_or(|t| now >= *t + self.cfg.reply_gap) {
            self.replied.insert(from, now);
            out.push(Out::Send { to: from, src_ip: dst_ip, data: probe::encode(&self.rec.hk, Kind::Response, &self.rec.a, nonce) });
        }
        added
    }

    /// 收到一个合法回应（HMAC 已经验过）。返回新进探测地址集合的地址（不算数的回应、来源不认识时当 prflx）。
    pub fn on_response(&mut self, now: Instant, from: SocketAddr, nonce: u64, f: &Filter) -> Option<SocketAddr> {
        let from = canonical(from);
        if let Some(&(to, at)) = self.rec.nonces.get(&nonce)
            && to == from
        {
            self.rec.nonces.remove(&nonce);
            let rtt = now.saturating_duration_since(at);
            if let Some(t) = self.target_mut(from) {
                t.rtt = Some(t.rtt.map_or(rtt, |r| r.min(rtt)));
                t.trig_left = 0;
            }
            self.first_ok.get_or_insert(now);
            return None;
        }
        if !self.known(from) && f.allows(from) && self.add_prflx(now, from) {
            return Some(from);
        }
        None
    }

    /// 验证过、还没拨过的里最好的：RTT 最低，相同时 host 优先。
    fn best(&self) -> Option<&Target> {
        self.cands.iter().chain(&self.prflx).filter(|t| t.rtt.is_some() && !self.dialed.contains(&t.addr)).min_by_key(|t| (t.rtt, t.via))
    }

    fn dial_ready_at(&self) -> Option<Instant> {
        if self.role != Role::Initiator || self.dialing.is_some() {
            return None;
        }
        let first = self.first_ok?;
        self.best()?;
        let hosts_done = self.cands.iter().filter(|t| t.via == Via::Host).all(|t| t.rtt.is_some());
        Some(if hosts_done { first } else { first + self.cfg.dial_wait })
    }

    /// 到点的事：探测的轮次、triggered check、拨号。
    pub fn poll(&mut self, now: Instant, out: &mut Vec<Out>) {
        if let (Some((_, end)), Some(t)) = (self.window, self.next_round)
            && t <= now
        {
            if t < end {
                for c in &self.cands {
                    if let Some(o) = self.rec.probe(now, c.addr) {
                        out.push(o);
                    }
                }
                let mut n = t + self.cfg.interval;
                if n <= now {
                    n = now + self.cfg.interval;
                }
                self.next_round = (n < end).then_some(n);
            } else {
                self.next_round = None;
            }
        }
        let gap = self.cfg.interval;
        for p in &mut self.prflx {
            if p.trig_left == 0 || p.rtt.is_some() || p.trig_next.is_none_or(|t| t > now) {
                continue;
            }
            match self.rec.probe(now, p.addr) {
                Some(o) => {
                    out.push(o);
                    p.trig_left -= 1;
                    p.trig_next = (p.trig_left > 0).then_some(now + gap);
                }
                None => p.trig_left = 0,
            }
        }
        if self.dial_ready_at().is_some_and(|t| now >= t)
            && let Some(t) = self.best()
        {
            let (addr, via) = (t.addr, t.via);
            self.dialing = Some(addr);
            self.dialed.push(addr);
            out.push(Out::Dial { addr, via });
        }
    }

    /// 拨 `addr` 失败了（握手没成、或者认证没过）：接着拨下一个。
    pub fn dial_failed(&mut self, now: Instant, addr: SocketAddr, out: &mut Vec<Out>) {
        if self.dialing == Some(canonical(addr)) {
            self.dialing = None;
            self.poll(now, out);
        }
    }

    /// 主控方失败了没有（直连升级第 3 步）。应答方从不在这里失败（它不拨号，靠时限结束）。
    pub fn failed(&self, now: Instant) -> Option<Fail> {
        if self.role != Role::Initiator || self.window.is_none() || self.dialing.is_some() || self.best().is_some() {
            return None;
        }
        let triggered_left = self.prflx.iter().any(|p| p.trig_left > 0 && p.rtt.is_none());
        if !self.window_over(now) || triggered_left {
            return None;
        }
        Some(if self.dialed.is_empty() { Fail::NoPath } else { Fail::DialFailed })
    }

    /// 下一次该调 [`poll`](Punch::poll) 的时刻（`now` 之后、或者已经到点的）。
    pub fn next_wake(&self, now: Instant) -> Option<Instant> {
        let trig = self.prflx.iter().filter(|p| p.trig_left > 0 && p.rtt.is_none()).filter_map(|p| p.trig_next);
        let end = self.window.map(|(_, e)| e).filter(|e| *e > now);
        let dial = self.dial_ready_at();
        self.next_round.into_iter().chain(trig).chain(end).chain(dial).min()
    }

    /// 探测地址集合：对方的候选 ∪ prflx，最多 16 + 8 个。
    pub fn addrs(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.cands.iter().chain(&self.prflx).map(|t| t.addr)
    }

    pub fn contains(&self, a: SocketAddr) -> bool {
        self.known(canonical(a))
    }

    /// 验证过的地址和 RTT（测试、诊断）。
    pub fn verified(&self) -> Vec<(SocketAddr, Via, Duration)> {
        self.cands.iter().chain(&self.prflx).filter_map(|t| t.rtt.map(|r| (t.addr, t.via, r))).collect()
    }

    pub fn prflx(&self) -> Vec<SocketAddr> {
        self.prflx.iter().map(|t| t.addr).collect()
    }

    /// 一共记过几个随机数。
    pub fn recorded(&self) -> usize {
        self.rec.recorded
    }

    /// 记着、还没被匹配过的随机数个数（算数的回应把它的随机数作废）。
    pub fn unmatched(&self) -> usize {
        self.rec.nonces.len()
    }

    /// 探测窗口（开始、结束）。
    pub fn window(&self) -> Option<(Instant, Instant)> {
        self.window
    }

    pub fn dialing(&self) -> Option<SocketAddr> {
        self.dialing
    }

    /// 这个随机数是不是本端自己发出过的探测（分流时拦本端探测被反射回来）。
    pub fn is_own_nonce(&self, nonce: u64) -> bool {
        self.rec.sent.contains(&nonce)
    }

    /// 这个来源和随机数能不能对上本端一个还没匹配过的探测（分流时优先放行真回应、免被 Probe 洪泛饿死）。
    pub fn matches_pending_probe(&self, from: SocketAddr, nonce: u64) -> bool {
        let from = canonical(from);
        self.rec.nonces.get(&nonce).is_some_and(|&(to, _)| to == from)
    }
}

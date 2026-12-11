//! 同一封信被重投时，信封里的名册头怎么记账（「同一封信只按第一次处理记」，`docs/specs/e2e.md` §3.2 第 6 步）。
//!
//! 测试网的搭法照 `tests/roster_freshness.rs`（含 PAR2）。信封入口（收件方第 6 步）报的名册头和 Link
//! 握手入口不同：同一封信可以被投很多次。
//! - **诚实路径**（第 0 步核实）：宿主拿到 `Handled::Retry` 就调 pa-client 的 `Delivery::retry`，pa-client 把这个会话已收到的
//!   位置退回这一条之前、丢掉本地队列，退避（0.5 秒起翻倍，封顶 10 秒）以后向 Hub 重新要，同一条（同一个 seq、同一份信封）
//!   再交一次，次数没有上限（见 pa-client `Delivery` 的文档）。
//! - 落后时信封在开头就回 `Retry`，走不到第 6 步；放弃以后再投，第 6 步的 `wait_known` 从第一次见到这封信起满 `ROSTER_WAIT`
//!   就按 `HeadAhead` 拒收（`Consumed`），宿主 ack，诚实路径上不再重投。
//! - Hub 可以在拒收以后再投同一封（同一个 seq 或换一个 seq，用例见下面）。重投由 Hub 决定，
//!   所以同一封信只按第一次处理记一段，真正的保护来自 device 的下一封新信（`ctr` 不同）和下一次 Link 握手。

#![allow(clippy::unwrap_used)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pa_e2e::*;

const T0_MS: i64 = 1_796_000_000_000;

#[derive(Clone)]
struct FakeClock {
    base: SystemTime,
    off_secs: Arc<AtomicU64>,
}

impl FakeClock {
    fn new() -> Self {
        Self { base: UNIX_EPOCH + Duration::from_millis(T0_MS as u64), off_secs: Arc::new(AtomicU64::new(0)) }
    }
    fn advance(&self, d: Duration) {
        self.off_secs.fetch_add(d.as_secs(), Ordering::SeqCst);
    }
    fn secs(&self) -> u64 {
        self.off_secs.load(Ordering::SeqCst)
    }
    fn now_ms(&self) -> i64 {
        T0_MS + (self.secs() as i64) * 1000
    }
    fn clock(&self) -> Clock {
        let me = self.clone();
        Arc::new(move || me.base + Duration::from_secs(me.off_secs.load(Ordering::SeqCst)))
    }
}

fn inc<'a>(conv: &'a str, seq: i64, from: &'a str, body: &'a [u8]) -> Incoming<'a> {
    Incoming { conv, seq, cseq: seq, from, body }
}

fn clone_id(id: &Identity) -> Identity {
    let (s, k) = id.secret_bytes();
    Identity::from_secret(id.cid(), &s, &k).unwrap()
}

/// 本端节点 node-a 所在的网：创世（device `mac`）、node-a、node-b，后面按需要再加。
struct Net {
    dev: Identity,
    a: Identity,
    b: Identity,
    truth: Roster,
    entries: Vec<Entry>,
    clk: FakeClock,
    par2: bool,
}

impl Net {
    fn with_format(par2: bool) -> Net {
        let clk = FakeClock::new();
        let dev = Identity::generate("mac").unwrap();
        let a = Identity::generate("node-a").unwrap();
        let b = Identity::generate("node-b").unwrap();
        let rk = RecoveryKey::generate();
        let g0 = if par2 {
            let home = HubRecord {
                hub_id: "hub-home".into(),
                addrs: vec!["wss://home.example.com/hub".into()],
                zone: Some("public".into()),
                pins: vec![],
                stun: vec![],
                turn: vec![],
                order_pub: None,
            };
            Roster::par2_genesis("alice", &dev, &rk, &rk, home, clk.now_ms()).unwrap()
        } else {
            Entry::genesis(&dev, &rk, clk.now_ms())
        };
        let mut truth = Roster::new(g0.hash());
        truth.apply(g0.bytes()).unwrap();
        let mut n = Net { dev, a, b, truth, entries: vec![g0], clk, par2 };
        let (ma, mb) = (n.a.member(Kind::Node), n.b.member(Kind::Node));
        n.add(ma);
        n.add(mb);
        assert_eq!(n.truth.is_par2(), par2);
        n
    }
    fn fmt(&self) -> &'static str {
        if self.par2 { "PAR2" } else { "PAR1" }
    }
    fn node_conv(&self) -> String {
        if self.par2 { format!("{}/n/node-a/cmd", NetGenesis(self.entries[0].hash()).net_id()) } else { "n/node-a/cmd".to_owned() }
    }
    fn push(&mut self, e: Entry) -> Entry {
        self.truth.apply(e.bytes()).unwrap();
        self.entries.push(e.clone());
        e
    }
    fn add(&mut self, m: Member) -> Entry {
        let now = self.clk.now_ms();
        let e = if self.par2 {
            self.truth.new_par2_add(Par2Key::Member(&self.dev), m, MailboxHome::default(), now)
        } else {
            self.truth.new_add(&self.dev, m, now)
        };
        self.push(e.unwrap())
    }
    /// 吊销 node-b。
    fn revoke_b(&mut self) -> Entry {
        let now = self.clk.now_ms();
        let f = self.b.fpr();
        let e = if self.par2 {
            self.truth.new_par2_revoke(SigRole::Member, Par2Key::Member(&self.dev), f, false, now)
        } else {
            self.truth.new_revoke(&self.dev, f, false, now)
        };
        self.push(e.unwrap())
    }
    /// 名册再加 `k` 条（加节点）。
    fn grow(&mut self, k: usize) {
        for _ in 0..k {
            let cid = format!("node-x{}", self.entries.len());
            self.add(Identity::generate(&cid).unwrap().member(Kind::Node));
        }
    }
    /// 真名册的前 `k` 条的名册头（第 k - 1 条）。
    fn head_at(&self, k: usize) -> Head {
        let mut r = Roster::new(self.entries[0].hash());
        for e in &self.entries[..k] {
            r.apply(e.bytes()).unwrap();
        }
        r.head().unwrap()
    }
    /// 共享名册，只记 `RosterBehind`、`RosterWithheld`。
    fn shared_logged(&self) -> (Arc<SharedRoster>, Log) {
        let log = Log::default();
        let l = log.0.clone();
        let sink: EventSink = Box::new(move |ev: &Event| {
            if matches!(ev, Event::RosterBehind { .. } | Event::RosterWithheld { .. }) {
                l.lock().unwrap().push(ev.clone());
            }
        });
        let cfg = SharedRosterConfig { clock: self.clk.clock(), events: Some(sink), ..SharedRosterConfig::default() };
        (Arc::new(SharedRoster::new(NetGenesis(self.entries[0].hash()), cfg).unwrap()), log)
    }
    /// 本端节点 node-a 的 `MemberSession`，只记拒收。
    fn node(&self, shared: &Arc<SharedRoster>) -> (Arc<MemberSession>, Log) {
        let log = Log::default();
        let l = log.0.clone();
        let sink: EventSink = Box::new(move |ev: &Event| {
            if matches!(ev, Event::Reject { .. }) {
                l.lock().unwrap().push(ev.clone());
            }
        });
        let cfg = MemberConfig { clock: self.clk.clock(), events: Some(sink) };
        (Arc::new(MemberSession::open(clone_id(&self.a), None, Box::new(MemStore::new()), shared.clone(), cfg).unwrap()), log)
    }
    /// mac 发给 node-a 的一封数据信封，信封头带名册头 `head`。
    fn sealed(&self, ctr: u64, head: Head) -> Vec<u8> {
        self.sealed_in(&self.node_conv(), ctr, head)
    }
    /// mac 在会话 `conv` 里发给 node-a 的一封数据信封。
    fn sealed_in(&self, conv: &str, ctr: u64, head: Head) -> Vec<u8> {
        let hdr = Header { conv: conv.to_owned(), class: Class::Data, ctr, prev_ctr: 0, ts_ms: self.clk.now_ms(), head };
        seal(&self.dev, &hdr, &[self.a.member(Kind::Node)], b"x").unwrap().bytes
    }
    /// 共享名册带一份一直写失败的高水位存储：本端没有高水位挡着，Hub 回滚时走影子重放、重放到旧头就追平（影子重放拦握手的前提）。
    fn shared_no_high_water(&self) -> (Arc<SharedRoster>, Log) {
        let log = Log::default();
        let l = log.0.clone();
        let sink: EventSink = Box::new(move |ev: &Event| {
            if matches!(ev, Event::RosterBehind { .. } | Event::RosterWithheld { .. }) {
                l.lock().unwrap().push(ev.clone());
            }
        });
        let hw = MemHighWaterStore::new();
        hw.set_fail(true);
        let cfg = SharedRosterConfig {
            clock: self.clk.clock(),
            events: Some(sink),
            high_store: Some(Box::new(hw)),
            ..SharedRosterConfig::default()
        };
        (Arc::new(SharedRoster::new(NetGenesis(self.entries[0].hash()), cfg).unwrap()), log)
    }
    /// 本端节点 node-a 的 `MemberSession`，`state.json` 落进给定的存储。
    fn node_in(&self, shared: &Arc<SharedRoster>, store: MemStore) -> Arc<MemberSession> {
        let cfg = MemberConfig { clock: self.clk.clock(), events: None };
        Arc::new(MemberSession::open(clone_id(&self.a), None, Box::new(store), shared.clone(), cfg).unwrap())
    }
}

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<Event>>>);

impl Log {
    fn behinds(&self) -> usize {
        self.0.lock().unwrap().iter().filter(|e| matches!(e, Event::RosterBehind { .. })).count()
    }
    /// 每次放弃要的条数。
    fn withheld(&self) -> Vec<u64> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                Event::RosterWithheld { want, .. } => Some(*want),
                _ => None,
            })
            .collect()
    }
    fn rejects(&self) -> Vec<RejectReason> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                Event::Reject { why, .. } => Some(*why),
                _ => None,
            })
            .collect()
    }
}

fn welcome(session: u64, head: i64) -> HubLinkEvent {
    HubLinkEvent::Welcome { session, heads: Some([(DEFAULT_ROSTER_CONV.to_owned(), head)].into_iter().collect()) }
}

fn up(shared: &SharedRoster, session: u64, h: i64) {
    shared.on_hub_event(&welcome(session, h)).unwrap();
    shared.on_hub_event(&HubLinkEvent::Up { session }).unwrap();
}

fn down(shared: &SharedRoster, session: u64) {
    shared.on_hub_event(&HubLinkEvent::Down { session }).unwrap();
}

/// 名册会话里第 from+1 到第 to 条，seq 从 `seq0` 起（影子重放、名册变长都用它）。
fn feed(shared: &SharedRoster, entries: &[Entry], from: usize, to: usize, seq0: i64) {
    for (j, e) in entries.iter().enumerate().take(to).skip(from) {
        shared.handle_roster(&inc(DEFAULT_ROSTER_CONV, seq0 + (j - from) as i64, "mac", e.bytes())).unwrap();
    }
}

fn open(s: &SharedRoster) -> bool {
    s.roster_state() == RosterState::CaughtUp && !s.handshake_hold()
}

fn snap(s: &SharedRoster) -> (RosterState, bool, bool) {
    (s.roster_state(), s.handshake_hold(), s.confirmed())
}

const BEHIND: (RosterState, bool, bool) = (RosterState::Behind, false, false);
/// 落后，同时还拦着之前放弃过的名册头（`withheld_n` 还没到）。
const BEHIND_HOLD: (RosterState, bool, bool) = (RosterState::Behind, true, false);
const HOLD: (RosterState, bool, bool) = (RosterState::CaughtUp, true, false);
const OPEN: (RosterState, bool, bool) = (RosterState::CaughtUp, false, true);
const WAIT: Duration = Duration::from_secs(ROSTER_WAIT.as_secs() + 1);

/// 连着 home、追平到本端 `local` 条；名册会话里接着有 `junk` 条不生效的消息（重复送 node-a，`RosterSkip`，PAR1 里任何成员都能
/// 往名册会话发、Hub 照收照排），Hub 老实报 `local + junk`。
fn with_junk(net: &Net, local: usize, junk: i64) -> (Arc<SharedRoster>, Log) {
    let (shared, log) = net.shared_logged();
    up(&shared, 1, local as i64 + junk);
    for (i, e) in net.entries.iter().enumerate().take(local) {
        shared.handle_roster(&inc(DEFAULT_ROSTER_CONV, i as i64 + 1, "mac", e.bytes())).unwrap();
    }
    for k in 0..junk {
        shared.handle_roster(&inc(DEFAULT_ROSTER_CONV, local as i64 + 1 + k, "mac", net.entries[1].bytes())).unwrap();
    }
    assert_eq!(shared.with_roster(Roster::is_par2).unwrap(), net.par2);
    assert_eq!(snap(&shared), OPEN, "{}：起点", net.fmt());
    (shared, log)
}

/// 名册（seq 接着 `junk` 往下排）从 `from` 条长到 `to` 条。
fn grow_after(shared: &SharedRoster, entries: &[Entry], junk: i64, from: usize, to: usize) {
    for (i, e) in entries.iter().enumerate().take(to).skip(from) {
        shared.handle_roster(&inc(DEFAULT_ROSTER_CONV, i as i64 + 1 + junk, "mac", e.bytes())).unwrap();
    }
}

/// 照 pa-client 的重投交付同一条（同一个 seq、同一份信封）：回 `Retry` 就退避（0.5 秒起翻倍、封顶 10 秒，假时钟按整秒走：
/// 1、1、2、4、8、10、10…秒）以后再交，直到不是 `Retry`。每次重投之前调 `between(从第一次交付起的秒数)`。返回最后的结果
/// 和交了几次；交 1000 次还是 `Retry` 就当没有终点。
fn honest_retry(net: &Net, node: &MemberSession, conv: &str, seq: i64, env: &[u8], mut between: impl FnMut(u64)) -> (Handled, u32) {
    let t0 = net.clk.secs();
    let mut backoff = 1u64;
    for n in 1..=1000u32 {
        let h = node.handle(&inc(conv, seq, "mac", env));
        if h != Handled::Retry {
            return (h, n);
        }
        net.clk.advance(Duration::from_secs(backoff));
        backoff = if n == 1 { 1 } else { (backoff * 2).min(10) };
        between(net.clk.secs() - t0);
    }
    panic!("{}：重投 1000 次还是 Retry", net.fmt());
}

// ═════════════ 第 0 步：诚实路径上的重投 ═════════════

/// 第 0 步：Hub 和宿主都诚实（照 pa-client 重投），mac 发了一封带远名册头（`n = 本端 + 40`，名册会话里有 30 条不生效的消息，
/// 不判离谱）的信。落后的 2 分钟里重投都在开头回 `Retry`，不走第 6 步；放弃以后再投，`wait_known` 满 `ROSTER_WAIT` 按
/// `HeadAhead` 拒收，宿主 ack，不再重投。等的时候名册长了 1 条（Hub 老实送来一条新条目）。
///
/// PAR1。PAR2 的名册会话 Hub 只存生效的条目（`POST /hub/roster`，`pub` 被拒），诚实 Hub 推不高 seq，连着时这封信按离谱
/// 当场拒收，见 [`honest_par2_far_head_envelope_is_bogus_at_once`]。
#[test]
fn honest_retry_loop_consumes_far_head_envelope() {
    let mut net = Net::with_format(false);
    let local = net.entries.len();
    net.grow(48);
    let junk = 30;
    let (shared, log) = with_junk(&net, local, junk);
    let (node, rejects) = net.node(&shared);
    let conv = net.node_conv();
    let far = net.head_at(local + 41);
    let env = net.sealed(1, far);
    let mut grown = false;
    let mut behind_during_wait = Vec::new();
    let (last, n) = honest_retry(&net, &node, &conv, 1, &env, |t| {
        if t >= 60 && !grown {
            grow_after(&shared, &net.entries, junk, local, local + 1);
            grown = true;
        }
        if t < 120 {
            behind_during_wait.push(log.behinds());
        }
    });
    assert_eq!(last, Handled::Consumed, "放弃以后再投按 HeadAhead 拒收");
    assert_eq!(rejects.rejects(), [RejectReason::HeadAhead]);
    assert!(behind_during_wait.iter().all(|b| *b == 1), "落后的 2 分钟里重投不走第 6 步：{behind_during_wait:?}");
    assert!((15..=30).contains(&n), "约 2 分钟里每 10 秒一次：交了 {n} 次");
    // 修 A 之前：放弃以后那一次再投，名册比第一次处理时长了 1 条，按新的「本端 + 16」又记一次（第 2 段，交了 17 次、2 段）。
    // 修 A 以后：这封信的名册头仍超出本端 + 16（n + 1 = 本端 + 41），重投不再记账，只有第一次那一段
    let rounds = log.behinds();
    assert_eq!(rounds, 1, "诚实路径上同一封信重投、名册头仍超出窗口，不再记账");
    assert_eq!(snap(&shared), HOLD, "拦到放弃时记下的本端 + 16");
    eprintln!("诚实路径：交了 {n} 次，{rounds} 段，最后 {:?}", snap(&shared));
}

/// 第 0 步 PAR2：没有不生效的消息时，连着 home 收到 `n = 本端 + 40` 的信按离谱当场拒收，不记、不重投。
#[test]
fn honest_par2_far_head_envelope_is_bogus_at_once() {
    let mut net = Net::with_format(true);
    let local = net.entries.len();
    net.grow(48);
    let (shared, log) = with_junk(&net, local, 0);
    let (node, rejects) = net.node(&shared);
    let conv = net.node_conv();
    let env = net.sealed(1, net.head_at(local + 41));
    let (last, n) = honest_retry(&net, &node, &conv, 1, &env, |_| {});
    assert_eq!((last, n), (Handled::Consumed, 1));
    assert_eq!(rejects.rejects(), [RejectReason::HeadBogus]);
    assert_eq!((log.behinds(), snap(&shared)), (0, OPEN));
}

// ═════════════ 同一封信只按第一次处理记 ═════════════

/// 换 seq 重投：mac 只发过一封信，名册头 `n = 本端 + 40`（真名册的，名册会话里 30 条不生效的
/// 消息，不判离谱）。Hub 每在名册长一条以后把同一封信换一个 seq 重投一次。只有第一段：第一次处理按当时本端 + 16（19 条）
/// 封顶，落后、放弃、名册长到 19 条解除；之后重投一律不再记账，名册长到这个名册头落进本端 + 16 以内（28 条）以后也不记，
/// 一直放行（要是在 28 条照常记第二段、拦到 44 条，这里会挂：超出了接受的代价）。名册长到 44 条以后再投，
/// 名册头核对上了，信照常交付（防重放没动）。PAR1、PAR2。
#[test]
fn redelivered_far_head_costs_one_round() {
    for par2 in [false, true] {
        let mut net = Net::with_format(par2);
        let local = net.entries.len();
        net.grow(48);
        let fmt = net.fmt();
        let junk = 30;
        let (shared, log) = with_junk(&net, local, junk);
        let (node, _) = net.node(&shared);
        let conv = net.node_conv();
        let far = net.head_at(local + 41);
        let env = net.sealed(1, far);
        let mut seq = 1;
        assert_eq!(node.handle(&inc(&conv, seq, "mac", &env)), Handled::Retry);
        assert_eq!(snap(&shared), BEHIND, "{fmt}");
        net.clk.advance(WAIT);
        assert_eq!(snap(&shared), HOLD, "{fmt}：放弃");
        grow_after(&shared, &net.entries, junk, local, local + 16);
        assert_eq!((snap(&shared), log.behinds()), (OPEN, 1), "{fmt}：第一段到本端 + 16 解除");
        let mut len = local + 16;
        let mut delivered = None;
        while len <= far.n as usize + 1 {
            seq += 1;
            let h = node.handle(&inc(&conv, seq, "mac", &env));
            assert_eq!((snap(&shared), log.behinds()), (OPEN, 1), "{fmt}：{len} 条，重投不再记账（落进本端 + 16 以内也不记）");
            if len > far.n as usize {
                delivered = Some(h);
                break;
            }
            net.clk.advance(WAIT);
            grow_after(&shared, &net.entries, junk, len, len + 1);
            len += 1;
        }
        assert!(matches!(delivered, Some(Handled::Deliver(_))), "{fmt}：追平以后照常交付，没被当成重放：{delivered:?}");
        assert_eq!(node.handle(&inc(&conv, seq + 1, "mac", &env)), Handled::Consumed, "{fmt}：交付过的再投按重放丢掉");
        assert_eq!(log.withheld(), [local as u64 + 16], "{fmt}：只放弃过一次");
    }
}

/// 断开时重投（不靠 seq 余量）：mac 只发过一封名册头 `n = 本端 + 1000` 的信（假的，名册永远长不到那里）。Hub 每次
/// 先断开、断开时重投（断开时判不了离谱，按本端 + 16 封顶）、再老实 welcome 重连，名册每长一条来一遍。只有第一段，名册长到
/// 本端 + 16 以后一直放行。PAR1、PAR2。
#[test]
fn redelivered_far_head_offline_costs_one_round() {
    for par2 in [false, true] {
        let mut net = Net::with_format(par2);
        let local = net.entries.len();
        net.grow(64);
        let fmt = net.fmt();
        let (shared, log) = with_junk(&net, local, 0);
        let (node, _) = net.node(&shared);
        let conv = net.node_conv();
        let env = net.sealed(1, Head { n: local as u32 + 1000, h: [7; 32] });
        let mut len = local;
        for k in 0..60u64 {
            down(&shared, k + 1);
            assert_eq!(node.handle(&inc(&conv, k as i64 + 1, "mac", &env)), Handled::Retry, "{fmt}：断开时稍后重试");
            up(&shared, k + 2, len as i64);
            net.clk.advance(WAIT);
            shared.handle_roster(&inc(DEFAULT_ROSTER_CONV, len as i64 + 1, "mac", net.entries[len].bytes())).unwrap();
            len += 1;
            let want = if len < local + 16 { HOLD } else { OPEN };
            assert_eq!(snap(&shared), want, "{fmt}：第 {k} 轮，名册 {len} 条");
        }
        assert_eq!(log.behinds(), 1, "{fmt}：60 次重投只有第一次记账");
    }
}

/// 「只按第一次处理记」的代价和不变量 1 的边界：真名册头 `n + 1 = 本端 + 20`（最后一条是吊销 node-b）第一次到时超出本端 + 16，
/// 按 19 封顶；Hub 把前面的条目补齐、只扣着吊销，这时重投同一封信，名册头已经落进本端 + 16 以内，也不再记，放行、node-b 仍在册
/// （第一次就超出窗口的名册头本来不受不变量 1 保护；在这里照常记第二段的话这个用例会挂）。对照：mac 新发的一封信（`ctr` 不同、
/// 同一个名册头）从没处理过、名册头在窗口内，照常记，一直拦到吊销真的到。PAR1、PAR2。
#[test]
fn redelivered_true_head_is_not_rerecorded_but_new_envelope_is() {
    for par2 in [false, true] {
        let mut net = Net::with_format(par2);
        let local = net.entries.len();
        net.grow(19);
        net.revoke_b();
        let fmt = net.fmt();
        let truth = net.truth.head().unwrap();
        assert_eq!(truth.n as usize + 1, local + 20);
        let junk = 30;
        let (shared, log) = with_junk(&net, local, junk);
        let (node, _) = net.node(&shared);
        let conv = net.node_conv();
        let env = net.sealed(1, truth);
        assert_eq!(node.handle(&inc(&conv, 1, "mac", &env)), Handled::Retry);
        assert_eq!(snap(&shared), BEHIND, "{fmt}");
        net.clk.advance(WAIT);
        grow_after(&shared, &net.entries, junk, local, local + 16);
        assert_eq!(snap(&shared), OPEN, "{fmt}：第一次被封顶，第一段到本端 + 16 解除");
        grow_after(&shared, &net.entries, junk, local + 16, local + 19);
        assert_eq!(snap(&shared), OPEN, "{fmt}：只扣着吊销");
        let _ = node.handle(&inc(&conv, 2, "mac", &env));
        assert_eq!((snap(&shared), log.behinds()), (OPEN, 1), "{fmt}：同一封信重投，落进本端 + 16 以内也不再记（用户接受的代价）");
        assert!(shared.active_member_by_cid("node-b").is_some());
        // device 的下一封新信：从没处理过，名册头在窗口内，照常记
        let fresh = net.sealed(2, truth);
        assert_eq!(node.handle(&inc(&conv, 3, "mac", &fresh)), Handled::Retry);
        assert_eq!((snap(&shared), log.behinds()), (BEHIND, 2), "{fmt}：新信照常记");
        net.clk.advance(WAIT);
        assert_eq!(snap(&shared), HOLD, "{fmt}：放弃以后拦握手");
        net.clk.advance(Duration::from_secs(86_400));
        assert_eq!(snap(&shared), HOLD, "{fmt}：拨过 1 天仍拦");
        grow_after(&shared, &net.entries, junk, local + 19, local + 20);
        assert!(shared.active_member_by_cid("node-b").is_none());
        assert_eq!(snap(&shared), OPEN, "{fmt}：吊销到了才解除");
        assert!(matches!(node.handle(&inc(&conv, 4, "mac", &env)), Handled::Deliver(_)), "{fmt}：追平以后照常交付");
    }
}

/// 只压记账，检查点照记。mac 的信带着第 `本端 + 17` 条的假哈希，第一次超出窗口被封顶（PAR2 第一次在断开时投，否则按
/// 离谱拒收），检查点照记：名册长到 `本端 + 17` 条时按条数解除，第 `本端 + 17` 条生效的那一刻核对出分叉、冻结，不用等 Hub
/// 重投；冻结以后再投，在第 0 步就稍后重试，走不到第 6 步。重投时第 6 步的核对见 [`redelivered_envelope_still_checked_for_fork`]。
/// PAR1、PAR2。
#[test]
fn far_envelope_checkpoint_freezes_on_arrival() {
    for par2 in [false, true] {
        let mut net = Net::with_format(par2);
        let local = net.entries.len();
        net.grow(24);
        let fmt = net.fmt();
        let junk = if par2 { 0 } else { 30 };
        let (shared, log) = with_junk(&net, local, junk);
        let (node, _) = net.node(&shared);
        let conv = net.node_conv();
        let fake = Head { n: local as u32 + 17, h: [7; 32] };
        let env = net.sealed(1, fake);
        if par2 {
            down(&shared, 1);
            assert_eq!(node.handle(&inc(&conv, 1, "mac", &env)), Handled::Retry);
            up(&shared, 2, local as i64);
        } else {
            assert_eq!(node.handle(&inc(&conv, 1, "mac", &env)), Handled::Retry);
        }
        assert_eq!((snap(&shared), log.behinds()), (BEHIND, 1), "{fmt}");
        net.clk.advance(WAIT);
        grow_after(&shared, &net.entries, junk, local, local + 17);
        assert_eq!(snap(&shared), OPEN, "{fmt}：封顶处按条数解除");
        grow_after(&shared, &net.entries, junk, local + 17, local + 18);
        assert_eq!(shared.roster_state(), RosterState::Frozen, "{fmt}：长到报的位置，同一位置哈希不同就冻结");
        assert!(shared.frozen().is_some_and(|f| f.contains("peer_check")), "{fmt}：{:?}", shared.frozen());
        assert_eq!(node.handle(&inc(&conv, 2, "mac", &env)), Handled::Retry, "{fmt}：冻结以后再投");
        assert_eq!(shared.roster_state(), RosterState::Frozen, "{fmt}");
    }
}

/// 只压记账：同一封信重投时，第 6 步按位置的分叉核对（`check_head` 判 `Forked`）照常做，这一道不靠检查点。mac 的信带着第
/// `本端 + 30` 条的假哈希，第一次处理时超出窗口被封顶、记下检查点（PAR2 在断开时投，否则按离谱拒收）；随后 mac 经 Link 握手
/// 报了 20 个位置更低的真名册头，名额满了只留位置低的，这封信的检查点被挤掉。名册长过第 `本端 + 30` 条也不冻结（没有检查点
/// 对得上），Hub 再投这封信时第 6 步核对出分叉、冻结，冻结原因是信封那一路的，不是 `peer_check`。PAR1、PAR2。
///
/// 这封信在远信表里记着，重投时的去重要是挪到 `check_head` 之前（表里有就直接按处理过返回），这里就不冻结了；上一个用例
/// 照样过（检查点先冻结），挡不住这种改法。
#[test]
fn redelivered_envelope_still_checked_for_fork() {
    for par2 in [false, true] {
        let mut net = Net::with_format(par2);
        let local = net.entries.len();
        net.grow(32);
        let fmt = net.fmt();
        let junk = if par2 { 0 } else { 30 };
        let (shared, log) = with_junk(&net, local, junk);
        let (node, _) = net.node(&shared);
        let conv = net.node_conv();
        let fake = Head { n: local as u32 + 30, h: [7; 32] };
        let env = net.sealed(1, fake);
        // PAR1 要先投信：握手一报更新的名册头，本端就落后，信在第 0 步回 `Retry`、走不到第 6 步
        if par2 {
            down(&shared, 1);
        }
        assert_eq!(node.handle(&inc(&conv, 1, "mac", &env)), Handled::Retry, "{fmt}");
        // PAR2 断开时报：重连以后 Hub 报的是本端条数，本端 + 16 及以上的按离谱不理
        for k in 1..=20 {
            assert_eq!(shared.note_peer_head(&net.dev.fpr(), net.head_at(local + k)).unwrap(), Some(HeadStatus::Ahead), "{fmt}：第 {k} 个");
        }
        if par2 {
            up(&shared, 2, local as i64);
        }
        assert_eq!((snap(&shared), log.behinds()), (BEHIND, 1), "{fmt}");
        net.clk.advance(WAIT);
        grow_after(&shared, &net.entries, junk, local, local + 31);
        assert_eq!(snap(&shared), OPEN, "{fmt}：检查点被挤掉了，长过假名册头的位置也不冻结");
        assert_eq!(node.handle(&inc(&conv, 2, "mac", &env)), Handled::Retry, "{fmt}：重投，第 6 步判分叉");
        assert_eq!(shared.roster_state(), RosterState::Frozen, "{fmt}：重投时照常核对，同一位置哈希不同就冻结");
        let why = shared.frozen().unwrap();
        assert!(why.contains("conv=") && !why.contains("peer_check"), "{fmt}：冻结来自第 6 步，不是检查点：{why}");
    }
}

/// 只压记账：超出窗口时记过账的信，连着 home 再投、名册头按此刻的基准离谱，照常按 `HeadBogus` 拒收。PAR1（先有
/// 30 条不生效的消息，第一次处理不离谱；然后回滚式 welcome 把基准调回本端条数）、PAR2（断开时第一次处理，重连以后离谱）。
#[test]
fn recorded_envelope_still_judged_bogus() {
    for par2 in [false, true] {
        let mut net = Net::with_format(par2);
        let local = net.entries.len();
        net.grow(4);
        let fmt = net.fmt();
        let junk = if par2 { 0 } else { 30 };
        let (shared, log) = with_junk(&net, local, junk);
        let (node, rej) = net.node(&shared);
        let conv = net.node_conv();
        let env = net.sealed(1, Head { n: local as u32 + 40, h: [7; 32] });
        if par2 {
            down(&shared, 1);
            let _ = node.handle(&inc(&conv, 1, "mac", &env));
            up(&shared, 2, local as i64);
        } else {
            let _ = node.handle(&inc(&conv, 1, "mac", &env));
            net.clk.advance(WAIT);
            down(&shared, 1);
            up(&shared, 2, local as i64);
            feed(&shared, &net.entries, 0, local, 1);
        }
        net.clk.advance(WAIT);
        assert_eq!((snap(&shared), log.behinds()), (HOLD, 1), "{fmt}");
        assert_eq!(node.handle(&inc(&conv, 5, "mac", &env)), Handled::Consumed, "{fmt}");
        assert_eq!(rej.rejects().last(), Some(&RejectReason::HeadBogus), "{fmt}：离谱判定没被去重跳过");
        assert_eq!(log.behinds(), 1, "{fmt}");
    }
}

/// 只压记账：超出窗口时记过账的信重投，本地等名册（`wait_known`）照常计时，从第一次在本地等起满 `ROSTER_WAIT` 按 `HeadAhead`
/// 拒收；名册长到名册头（真名册的）以后再投照常交付，再投当重复丢掉。PAR1、PAR2（30 条不生效的消息）。
#[test]
fn recorded_envelope_wait_known_and_replay_check_unchanged() {
    for par2 in [false, true] {
        let mut net = Net::with_format(par2);
        let local = net.entries.len();
        net.grow(30);
        let fmt = net.fmt();
        let junk = 30;
        let (shared, log) = with_junk(&net, local, junk);
        let (node, rej) = net.node(&shared);
        let conv = net.node_conv();
        let env = net.sealed(1, net.head_at(local + 21));
        assert_eq!(node.handle(&inc(&conv, 1, "mac", &env)), Handled::Retry);
        net.clk.advance(WAIT);
        grow_after(&shared, &net.entries, junk, local, local + 1);
        assert_eq!(node.handle(&inc(&conv, 2, "mac", &env)), Handled::Consumed, "{fmt}：从第一次在本地等起满 ROSTER_WAIT");
        assert_eq!(node.handle(&inc(&conv, 3, "mac", &env)), Handled::Retry, "{fmt}：重新开始等");
        net.clk.advance(WAIT);
        assert_eq!(node.handle(&inc(&conv, 4, "mac", &env)), Handled::Consumed, "{fmt}");
        assert_eq!(rej.rejects(), [RejectReason::HeadAhead, RejectReason::HeadAhead], "{fmt}");
        assert_eq!(log.behinds(), 1, "{fmt}：重投不记账");
        grow_after(&shared, &net.entries, junk, local + 1, local + 21);
        assert!(matches!(node.handle(&inc(&conv, 5, "mac", &env)), Handled::Deliver(_)), "{fmt}：名册头已知以后交付");
        assert_eq!(node.handle(&inc(&conv, 6, "mac", &env)), Handled::Consumed, "{fmt}：再投按重复丢掉");
    }
}

/// 只压记账：超出窗口时记过账的信，名册长到它以后投，`state.json` 落盘失败回 `Retry`、不多记账；恢复以后重投交付，再投当重复
/// 丢掉。PAR1、PAR2。
#[test]
fn recorded_envelope_after_state_save_failure() {
    for par2 in [false, true] {
        let mut net = Net::with_format(par2);
        let local = net.entries.len();
        net.grow(30);
        let fmt = net.fmt();
        let (shared, log) = with_junk(&net, local, 0);
        let store = MemStore::new();
        let node = net.node_in(&shared, store.clone());
        let conv = net.node_conv();
        let env = net.sealed(1, net.head_at(local + 21));
        down(&shared, 1);
        assert_eq!(node.handle(&inc(&conv, 1, "mac", &env)), Handled::Retry);
        up(&shared, 2, local as i64);
        net.clk.advance(WAIT);
        feed(&shared, &net.entries, local, local + 21, local as i64 + 1);
        let before = (snap(&shared), log.behinds());
        assert_eq!(before, (OPEN, 1), "{fmt}");
        store.set_fail(true);
        assert_eq!(node.handle(&inc(&conv, 2, "mac", &env)), Handled::Retry, "{fmt}：落盘失败稍后重试");
        assert_eq!((snap(&shared), log.behinds()), before, "{fmt}：不多记账");
        store.set_fail(false);
        assert!(matches!(node.handle(&inc(&conv, 3, "mac", &env)), Handled::Deliver(_)), "{fmt}：恢复以后交付");
        assert_eq!(node.handle(&inc(&conv, 4, "mac", &env)), Handled::Consumed, "{fmt}");
    }
}

/// device 新发的信（`ctr` 不同）和 Link 握手入口照旧按次计（用户接受的代价）：名册长了以后，同一个名册头换一封新信、经握手
/// 再报，都按新的本端 + 16 再记一段。PAR1、PAR2。
#[test]
fn new_envelopes_and_handshake_still_count_per_report() {
    for par2 in [false, true] {
        let mut net = Net::with_format(par2);
        let local = net.entries.len();
        net.grow(48);
        let fmt = net.fmt();
        let junk = 30;
        let (shared, log) = with_junk(&net, local, junk);
        let (node, _) = net.node(&shared);
        let conv = net.node_conv();
        let far = net.head_at(local + 41);
        assert_eq!(node.handle(&inc(&conv, 1, "mac", &net.sealed(1, far))), Handled::Retry);
        net.clk.advance(WAIT);
        grow_after(&shared, &net.entries, junk, local, local + 1);
        let _ = node.handle(&inc(&conv, 2, "mac", &net.sealed(2, far)));
        assert_eq!((snap(&shared), log.behinds()), (BEHIND_HOLD, 2), "{fmt}：名册长了，新发的信再记一段");
        net.clk.advance(WAIT);
        grow_after(&shared, &net.entries, junk, local + 1, local + 2);
        assert_eq!(shared.note_peer_head(&net.dev.fpr(), far).unwrap(), Some(HeadStatus::Ahead));
        assert_eq!((snap(&shared), log.behinds()), (BEHIND_HOLD, 3), "{fmt}：名册长了，握手入口再报再记一段");
    }
}

// ═════════════ 一封信只记一段，内存有界 ═════════════

/// 每次名册长一条都重投的循环：mac 一共签过 65 封名册头远超窗口的信（E0 和 64 封陪跑），Hub 每次名册长一条：先投 E0，等满，再按
/// 顺序投 64 封陪跑，名册长一条。修之前（全体签名者共用一个 64 封、先进先出的表）陪跑把 E0 挤出去，E0 每步都当新的一封再记
/// 一段：25 步 25 段、80 步 80 段，超过 mac 签过的信数，每步都拦握手。现在：E0 只有第一段，陪跑一封都不记（第一次处理时和 E0
/// 同一个本端条数、封顶一样，抬不高；之后重投靠按签名者记的表和水位挡住），RosterBehind 一共 1 次，名册长到本端 + 16 以后
/// 一直放行。25 步的那一遍每步都断言。
///
/// PAR1 连着 home，名册会话里 90 条不生效的消息给 seq 余量，名册头 `n = 本端 + 100`（80 步以后名册仍长不到那里，
/// 不会核对出分叉）；PAR2 断开时投，名册头 `n = 本端 + 1000`。
fn far_envelopes_redelivered_every_growth(par2: bool, steps: usize) {
    let mut net = Net::with_format(par2);
    let local = net.entries.len();
    net.grow(steps + 2);
    let fmt = net.fmt();
    let junk: i64 = if par2 { 0 } else { 90 };
    let (shared, log) = with_junk(&net, local, junk);
    let (node, _) = net.node(&shared);
    let conv = net.node_conv();
    let far = Head { n: local as u32 + if par2 { 1000 } else { 100 }, h: [7; 32] };
    let envs: Vec<Vec<u8>> = (1..=65u64).map(|c| net.sealed(c, far)).collect();
    let (mut sess, mut seq, mut len) = (1u64, 0i64, local);
    let mut e0_rounds = 0;
    for step in 0..steps {
        // PAR2 断开时投（断开时判不了离谱），投完老实 welcome 重连
        let mut deliver = |idx: std::ops::Range<usize>| {
            if par2 {
                down(&shared, sess);
            }
            for i in idx {
                seq += 1;
                let _ = node.handle(&inc(&conv, seq, "mac", &envs[i]));
            }
            if par2 {
                sess += 1;
                up(&shared, sess, len as i64);
            }
        };
        let b0 = log.behinds();
        deliver(0..1);
        if log.behinds() > b0 {
            e0_rounds += 1;
        }
        net.clk.advance(WAIT);
        let _ = snap(&shared);
        let b1 = log.behinds();
        deliver(1..65);
        assert_eq!(log.behinds(), b1, "{fmt} 第 {step} 步：陪跑的信不记账");
        grow_after(&shared, &net.entries, junk, len, len + 1);
        len += 1;
        assert_eq!(open(&shared), len >= local + 16, "{fmt} 第 {step} 步：名册 {len} 条");
    }
    assert_ne!(shared.roster_state(), RosterState::Frozen, "{fmt}");
    assert_eq!((e0_rounds, log.behinds()), (1, 1), "{fmt}：{steps} 步，E0 只有第一段，65 封信一共 1 段");
    assert_eq!(log.withheld(), [local as u64 + 16], "{fmt}");
}

#[test]
fn far_envelopes_redelivered_every_growth_par1() {
    far_envelopes_redelivered_every_growth(false, 80);
}

#[test]
fn far_envelopes_redelivered_every_growth_par2() {
    far_envelopes_redelivered_every_growth(true, 80);
}

/// 每次放行时都重投：一封信，名册头 `n + 1 = 本端 + 32`（真名册的）。第一次处理按本端 + 16 封顶一段，拦到 19 条；
/// Hub 在每一次放行的那一刻重投同一封信（名册长到 19 条以后名册头就落进窗口），都不再记：握手只拦到第一次处理时的
/// 「本端 + 16」，第 19 条到了以后一直放行，只全量落后一次。这就是接受的代价：第一次就超出窗口的名册头本来
/// 不受不变量 1 保护，重投由 Hub 决定，真正的保护来自 device 的新信和 Link 握手（要是在 19 条落进窗口时记第二段、
/// 拦到 35 条，这里会挂）。PAR1（30 条不生效的消息、连着）、PAR2（第一次断开时投）。
#[test]
fn one_envelope_holds_only_to_first_cap() {
    for par2 in [false, true] {
        let mut net = Net::with_format(par2);
        let local = net.entries.len();
        net.grow(40);
        let fmt = net.fmt();
        let junk: i64 = if par2 { 0 } else { 30 };
        let (shared, log) = with_junk(&net, local, junk);
        let (node, _) = net.node(&shared);
        let conv = net.node_conv();
        let env = net.sealed(1, net.head_at(local + 32));
        if par2 {
            down(&shared, 1);
            let _ = node.handle(&inc(&conv, 1, "mac", &env));
            up(&shared, 2, local as i64);
        } else {
            let _ = node.handle(&inc(&conv, 1, "mac", &env));
        }
        assert_eq!(snap(&shared), BEHIND, "{fmt}");
        net.clk.advance(WAIT);
        let (mut open_at, mut len, mut seq) = (Vec::new(), local, 1);
        while len < local + 40 {
            grow_after(&shared, &net.entries, junk, len, len + 1);
            len += 1;
            if open(&shared) {
                open_at.push(len);
                seq += 1;
                let _ = node.handle(&inc(&conv, seq, "mac", &env));
                net.clk.advance(WAIT);
            }
        }
        assert_eq!(open_at, (local + 16..=local + 40).collect::<Vec<_>>(), "{fmt}：第 19 条到了以后一直放行");
        assert_eq!((log.behinds(), log.withheld()), (1, vec![local as u64 + 16]), "{fmt}：只全量落后一次");
    }
}

/// 窗口基准是 `roster.len()`：真名册头（第 `本端 + 17` 条是吊销 node-b，`n + 1 = 本端 + 18`）的信 E（`ctr` 2）
/// 第一次在断开时投、超出窗口按 19 封顶，放弃；Hub 补到 19 条（放行），然后回滚式 welcome（报 3 条）开影子重放、重放到 3 条
/// （本端没有高水位：追平、影子重放拦握手）。此刻 `roster.len() + 16 = 35`，名册头在窗口里；按影子重放的条数算是 19，在窗口外。
/// - 重投 E：同一封信，不再记（用户接受的代价）；重放完（19 条）、再长 1 条都放行，node-b 仍在册；
/// - 投 T：同一个名册头、`ctr` 1 的信（device 先签了 T、后签了 E，Hub 先投 E），从没处理过。按 `roster.len()` 在窗口内，
///   照常记，一直拦到吊销真的到；窗口若按影子重放的条数算，T 在窗口外、`ctr` 又不超过水位，会被当成处理过、不记。
///
/// 有高水位时回滚被判 `RosterRollback`（落后），信在第 0 步就回 `Retry`、走不到第 6 步，不在这里。PAR1、PAR2。
#[test]
fn mid_replay_window_uses_main_roster_len() {
    for par2 in [false, true] {
        for fresh in [false, true] {
            let mut net = Net::with_format(par2);
            let local = net.entries.len();
            net.grow(17);
            net.revoke_b();
            let truth = net.truth.head().unwrap();
            assert_eq!(truth.n as usize, local + 17);
            let fmt = format!("{} {}", net.fmt(), if fresh { "新信 T" } else { "重投 E" });
            let (shared, log) = net.shared_no_high_water();
            up(&shared, 1, local as i64);
            feed(&shared, &net.entries, 0, local, 1);
            let (node, _) = net.node(&shared);
            let conv = net.node_conv();
            let (e, t) = (net.sealed(2, truth), net.sealed(1, truth));
            down(&shared, 1);
            assert_eq!(node.handle(&inc(&conv, 1, "mac", &e)), Handled::Retry);
            up(&shared, 2, local as i64);
            assert_eq!(snap(&shared), BEHIND, "{fmt}");
            net.clk.advance(WAIT);
            assert_eq!(snap(&shared), HOLD, "{fmt}");
            feed(&shared, &net.entries, local, local + 16, local as i64 + 1);
            assert_eq!(snap(&shared), OPEN, "{fmt}：补到 19 条");
            down(&shared, 2);
            up(&shared, 3, local as i64);
            feed(&shared, &net.entries, 0, local, 1);
            assert_eq!(snap(&shared), HOLD, "{fmt}：影子重放到 {local} 条，拦握手");
            let _ = node.handle(&inc(&conv, 2, "mac", if fresh { &t } else { &e }));
            let recorded = log.behinds() == 2;
            assert_eq!(recorded, fresh, "{fmt}：从没处理过的照常记，同一封信重投不记");
            net.clk.advance(WAIT);
            assert_eq!(snap(&shared), HOLD, "{fmt}");
            feed(&shared, &net.entries, local, local + 16, local as i64 + 1);
            assert_eq!(snap(&shared), if fresh { HOLD } else { OPEN }, "{fmt}：重放完，19 条");
            feed(&shared, &net.entries, local + 16, local + 17, local as i64 + 17);
            assert_eq!(snap(&shared), if fresh { HOLD } else { OPEN }, "{fmt}：20 条，吊销还没到");
            assert!(shared.active_member_by_cid("node-b").is_some());
            feed(&shared, &net.entries, local + 17, local + 18, local as i64 + 18);
            assert_eq!(snap(&shared), OPEN, "{fmt}：吊销到了");
            assert!(shared.active_member_by_cid("node-b").is_none());
        }
    }
}

/// 反例（性质 2）：同一签名者乱序投递不能让水位吞掉从没处理过的窗口内的信。device 先签了真信 T（`ctr` 1，名册头
/// `n + 1 = 本端 + 17`，最后一条是吊销 node-b），后签了离谱信 F（`ctr` 2，名册头远超窗口、哈希是假的）。Hub 先投 F：超出
/// 窗口，按本端 + 16 封顶记一段、水位抬到 2，放弃；Hub 把名册补到本端 + 16 条（F 那一段解除，只扣着吊销），再投 T：`ctr` 比
/// 水位低，但名册头在窗口内、从没处理过，照常记，一直拦到吊销真的到。光按水位判的话 T 会被当成重投吞掉，握手当场放行。
/// PAR1（30 条不生效的消息、连着时投 F）、PAR2（断开时投 F）。
#[test]
fn lower_ctr_true_head_after_far_envelope_is_recorded() {
    for par2 in [false, true] {
        let mut net = Net::with_format(par2);
        let local = net.entries.len();
        net.grow(16);
        net.revoke_b();
        let fmt = net.fmt();
        let truth = net.truth.head().unwrap();
        assert_eq!(truth.n as usize + 1, local + 17);
        let junk: i64 = if par2 { 0 } else { 30 };
        let (shared, log) = with_junk(&net, local, junk);
        let (node, _) = net.node(&shared);
        let conv = net.node_conv();
        let t = net.sealed(1, truth);
        let f = net.sealed(2, Head { n: local as u32 + if par2 { 1000 } else { 45 }, h: [7; 32] });
        if par2 {
            down(&shared, 1);
            assert_eq!(node.handle(&inc(&conv, 1, "mac", &f)), Handled::Retry);
            up(&shared, 2, local as i64);
        } else {
            assert_eq!(node.handle(&inc(&conv, 1, "mac", &f)), Handled::Retry);
        }
        assert_eq!((snap(&shared), log.behinds()), (BEHIND, 1), "{fmt}：F 记一段");
        net.clk.advance(WAIT);
        grow_after(&shared, &net.entries, junk, local, local + 16);
        assert_eq!(snap(&shared), OPEN, "{fmt}：F 那一段到本端 + 16 解除，只扣着吊销");
        assert_eq!(node.handle(&inc(&conv, 2, "mac", &t)), Handled::Retry);
        assert_eq!((snap(&shared), log.behinds()), (BEHIND, 2), "{fmt}：T 的 ctr 比水位低，但在窗口内、从没处理过，照常记");
        net.clk.advance(WAIT);
        assert_eq!(snap(&shared), HOLD, "{fmt}");
        net.clk.advance(Duration::from_secs(86_400));
        assert_eq!(snap(&shared), HOLD, "{fmt}：拨过 1 天仍拦");
        assert!(shared.active_member_by_cid("node-b").is_some());
        grow_after(&shared, &net.entries, junk, local + 16, local + 17);
        assert!(shared.active_member_by_cid("node-b").is_none());
        assert_eq!(snap(&shared), OPEN, "{fmt}：吊销到了才解除");
    }
}

/// 作恶（或出错）的 device 在两个会话里用同一个 `ctr`、同一个名册头各签一封（诚实 device 的 `ctr` 按身份
/// 全局单调，不会这样）。后一封按（签名者、`ctr`、名册头）就是同一封信：超出窗口时不记，名册头落进窗口以后也不记
/// （同一封信只按第一次处理记；它报的名册头就是它自己第一次报的那个）。对照：`ctr` 不同的新信照常记。PAR1（30 条不生效的消息）。
#[test]
fn same_ctr_and_head_in_another_conv_is_the_same_envelope() {
    let mut net = Net::with_format(false);
    let local = net.entries.len();
    net.grow(45);
    let junk = 30;
    let (shared, log) = with_junk(&net, local, junk);
    let (node, _) = net.node(&shared);
    let (c1, c2) = ("n/node-a/cmd", "n/node-b/cmd");
    let head = net.head_at(local + 41);
    let (e1, e2, e3) = (net.sealed_in(c1, 7, head), net.sealed_in(c2, 7, head), net.sealed_in(c2, 8, head));
    let _ = node.handle(&inc(c1, 1, "mac", &e1));
    assert_eq!(log.behinds(), 1);
    net.clk.advance(WAIT);
    grow_after(&shared, &net.entries, junk, local, local + 1);
    let _ = node.handle(&inc(c2, 1, "mac", &e2));
    assert_eq!(log.behinds(), 1, "另一个会话里同 ctr、同名册头的那封当成同一封，不记");
    let _ = node.handle(&inc(c2, 2, "mac", &e3));
    assert_eq!(log.behinds(), 2, "ctr 不同的新信照常记");
    net.clk.advance(WAIT);
    grow_after(&shared, &net.entries, junk, local + 1, local + 25);
    let _ = node.handle(&inc(c2, 3, "mac", &e2));
    let _ = node.handle(&inc(c1, 2, "mac", &e1));
    let _ = node.handle(&inc(c2, 4, "mac", &e3));
    assert_eq!((snap(&shared), log.behinds()), (OPEN, 2), "名册头落进窗口以后，三封都是重投，都不记");
}

/// 按签名者记的表（`ENV_FAR_PER_SIGNER` = 16 封）满了先丢记账时没抬高的：mac 的 E1 超出窗口、记账抬高（一段），放弃以后
/// 同一个本端条数上又来 16 封同一个名册头的信（封顶一样，抬不高），表里装不下，丢最早一封没抬高的（c2）、留着 E1。名册长到
/// 名册头落进窗口以后：E1 和留在表里的重投都不记；被丢掉的 c2 拿不准，按没处理记，记一段（它第一次处理时没抬高过，这一段是
/// 它唯一的一段，和 Hub 把它的第一次投递推迟到这一刻一样）。PAR1（30 条不生效的消息）。
#[test]
fn far_table_drops_unraised_envelopes_first() {
    let mut net = Net::with_format(false);
    let local = net.entries.len();
    net.grow(48);
    let junk = 30;
    let (shared, log) = with_junk(&net, local, junk);
    let (node, _) = net.node(&shared);
    let conv = net.node_conv();
    let far = net.head_at(local + 41);
    let envs: Vec<Vec<u8>> = (1..=17u64).map(|c| net.sealed(c, far)).collect();
    let mut seq = 0;
    let mut send = |e: &[u8]| {
        seq += 1;
        node.handle(&inc(&conv, seq, "mac", e))
    };
    let _ = send(&envs[0]);
    net.clk.advance(WAIT);
    for e in &envs[1..] {
        let _ = send(e);
    }
    assert_eq!((snap(&shared), log.behinds()), (HOLD, 1), "同一个本端条数上，新信封顶一样，抬不高");
    grow_after(&shared, &net.entries, junk, local, local + 25);
    assert_eq!(snap(&shared), OPEN);
    let _ = send(&envs[0]);
    let _ = send(&envs[2]);
    let _ = send(&envs[16]);
    assert_eq!((snap(&shared), log.behinds()), (OPEN, 1), "抬高过的 E1 和留在表里的，落进窗口以后重投都不记");
    let _ = send(&envs[1]);
    assert_eq!((snap(&shared), log.behinds()), (BEHIND, 2), "被丢掉的 c2 按没处理记，这是它唯一的一段");
    let _ = send(&envs[1]);
    assert_eq!(log.behinds(), 2, "再投抬不高");
}

/// 一封信多记一段剩下的唯一情形（`docs/specs/e2e.md` §3.2 第 6 步「剩下一种多一段」）：同一个签名者要有超过 16 封「超出窗口时记账抬高过」
/// 的信同时挂着。每封都要在本端名册长度不同的时候第一次处理（同一个长度上第二封封顶一样、抬不高），也就是名册至少又长了
/// 16 次；表满了丢最早的一封抬高过的，Hub 等它的名册头落进窗口以后再投，它再记一段（到 `n + 1`，不超过此刻本端 + 16）。
/// - 16 封：表装得下，落进窗口以后重投都不记；表满时新来一封没抬高的（P），不挤掉抬高过的，只抬水位；P 落进窗口以后按没处理记
///   （它第一次处理时没抬高过）；
/// - 17 封：第 17 封挤掉 E1，E1 落进窗口以后重投再记一段，只多这一段。
///
/// PAR1（30 条不生效的消息）：每一轮投一封新信、等满放弃、名册长一条。
#[test]
fn far_table_overflow_needs_seventeen_raised_envelopes() {
    for count in [16usize, 17] {
        let mut net = Net::with_format(false);
        let local = net.entries.len();
        net.grow(48);
        let junk = 30;
        let (shared, log) = with_junk(&net, local, junk);
        let (node, _) = net.node(&shared);
        let conv = net.node_conv();
        let far = net.head_at(local + 41);
        let mut seq = 0;
        let mut send = |e: &[u8]| {
            seq += 1;
            node.handle(&inc(&conv, seq, "mac", e))
        };
        let envs: Vec<Vec<u8>> = (1..=count as u64).map(|c| net.sealed(c, far)).collect();
        let plain = net.sealed(100, far);
        for (i, e) in envs.iter().enumerate() {
            let _ = send(e);
            assert_eq!(log.behinds(), i + 1, "第 {} 封：本端 {} 条，超出窗口、抬高了", i + 1, local + i);
            net.clk.advance(WAIT);
            if count == 16 && i == 15 {
                let _ = send(&plain);
                assert_eq!(log.behinds(), 16, "P 封顶一样，抬不高");
            }
            grow_after(&shared, &net.entries, junk, local + i, local + i + 1);
        }
        grow_after(&shared, &net.entries, junk, local + count, local + 25);
        assert_eq!(log.withheld().last(), Some(&(local as u64 + count as u64 + 15)), "{count} 封：最后一封按本端 + 16 封顶");
        for e in &envs[1..] {
            let _ = send(e);
        }
        assert_eq!(log.behinds(), count, "{count} 封：留在表里的重投都不记");
        let _ = send(&envs[0]);
        let extra = log.behinds() - count;
        assert_eq!(extra, usize::from(count == 17), "{count} 封：E1 落进窗口以后重投");
        if count == 16 {
            let _ = send(&plain);
            assert_eq!(log.behinds(), 17, "P 按没处理记，这是它唯一的一段");
        }
        let _ = send(&envs[0]);
        assert_eq!(log.behinds(), count + 1, "{count} 封：再投抬不高，最多多一段");
    }
}

/// 剩下的多一段有多少（把「多出来的段数不超过这个签名者抬高过的远信封数减 16」钉成实测）：mac 发 20 封
/// 信，名册头各不相同、逐封递增（第 i 封 `n = 本端 + i + 40`，真名册的），第 i 封在本端 `本端 + i` 条时第一次处理（超出窗口、
/// 抬高、等满放弃、名册长一条），表里只留后 16 封，前 4 封被丢掉。之后 Hub 在名册每长一条时把 20 封全部重投一遍，一直到名册
/// 长过所有名册头：被丢掉的 4 封各在名册头落进窗口时多记一段（名册头逐封递增，每段都抬得高），留在表里的 16 封一次都不再记，
/// 一共 20 + 4 = 24 段；最后再全部重投一遍，不再涨。PAR1（30 条不生效的消息）。
#[test]
fn far_table_overflow_extra_rounds_bounded_by_evicted() {
    const K: usize = 20;
    let mut net = Net::with_format(false);
    let local = net.entries.len();
    net.grow(K + 44);
    let junk = 30;
    let (shared, log) = with_junk(&net, local, junk);
    let (node, _) = net.node(&shared);
    let conv = net.node_conv();
    let envs: Vec<Vec<u8>> = (0..K).map(|i| net.sealed(i as u64 + 1, net.head_at(local + i + 40))).collect();
    let mut seq = 0;
    let mut send = |e: &[u8]| {
        seq += 1;
        let _ = node.handle(&inc(&conv, seq, "mac", e));
    };
    for (i, e) in envs.iter().enumerate() {
        send(e);
        assert_eq!(log.behinds(), i + 1, "第 {} 封第一次处理：本端 {} 条，超出窗口、抬高了", i + 1, local + i);
        net.clk.advance(WAIT);
        grow_after(&shared, &net.entries, junk, local + i, local + i + 1);
    }
    let mut len = local + K;
    let mut per_len = Vec::new();
    while len <= local + K + 40 {
        for e in &envs {
            send(e);
        }
        per_len.push(log.behinds());
        net.clk.advance(WAIT);
        grow_after(&shared, &net.entries, junk, len, len + 1);
        len += 1;
    }
    for e in &envs {
        send(e);
    }
    let extra = log.behinds() - K;
    assert_eq!(extra, K - 16, "多出来的段数等于被丢掉的抬高过的信（{} 封）：{per_len:?}", K - 16);
    assert_eq!(per_len.last(), Some(&(2 * K - 16)), "名册长过所有名册头以后不再涨：{per_len:?}");
}

/// 同时挂着的「超出窗口时抬高过」的信不超过 16 封时，一共抬高过多少封都不多记一段。
/// 靠的是 `envelope_head_ahead` 开头的清表：名册头本端已经长到的项从表里清掉，不占位置。不清的话，名册早就长过的旧项
/// 一直占着位置，累计第 17 封抬高过的远信就把最早的 E_A 挤出表，E_A 落进窗口以后再投多记一段。这正是规范里「17 封以上同时
/// 挂着才多一段」的前提；删掉清表那一行的变异下这条挂在 E_A 落进窗口以后的那次重投上。
///
/// mac 先发 E_A（`n = 本端 + 60`，远信，抬高）；之后每一轮发一封近的远信 N_j（`n = 此刻本端 + 16`，刚超出窗口一条，抬高，
/// 名册再长 17 条就到了）、等满放弃、名册长 2 条，再把发过的信全部重投一遍，每一次重投都不能记账。一共 27 封远信、都抬高过，
/// 同时挂着的最多 10 封。PAR1（50 条不生效的消息，E_A 连着时不判离谱）。
#[test]
fn at_most_16_pending_far_envelopes_cost_no_extra_round() {
    let mut net = Net::with_format(false);
    let local = net.entries.len();
    net.grow(70);
    let junk = 50;
    let (shared, log) = with_junk(&net, local, junk);
    let (node, _) = net.node(&shared);
    let conv = net.node_conv();
    // 真名册前 k 条的名册头。`Net::head_at` 每次从头重放、逐条验签，这里要取 27 次，直接用真名册记下的累积哈希
    let head = |k: usize| net.truth.head_at(k as u32 - 1).unwrap();
    let mut seq = 0;
    let mut send = |e: &[u8]| {
        let before = log.behinds();
        seq += 1;
        let _ = node.handle(&inc(&conv, seq, "mac", e));
        log.behinds() > before
    };
    let ea = head(local + 61);
    let mut envs = vec![(net.sealed(1, ea), ea.n)];
    assert!(send(&envs[0].0), "E_A 第一次处理：超出窗口、抬高了");
    net.clk.advance(WAIT);
    let _ = snap(&shared);
    let mut len = local;
    grow_after(&shared, &net.entries, junk, len, len + 2);
    len += 2;
    let (mut ctr, mut max_pending, mut ea_inside) = (2u64, 0usize, 0usize);
    while len <= ea.n as usize + 1 {
        if len + 17 <= net.entries.len() {
            let h = head(len + 17);
            envs.push((net.sealed(ctr, h), h.n));
            assert!(send(&envs[envs.len() - 1].0), "N_{}（本端 {len} 条）第一次处理：超出窗口、抬高了", ctr - 1);
            ctr += 1;
        }
        max_pending = max_pending.max(envs.iter().filter(|(_, n)| *n as usize >= len).count());
        net.clk.advance(WAIT);
        let _ = snap(&shared);
        grow_after(&shared, &net.entries, junk, len, len + 2);
        len += 2;
        if (ea.n as usize) < len + 16 && ea.n as usize >= len {
            ea_inside += 1;
        }
        for (i, (e, n)) in envs.iter().enumerate() {
            assert!(!send(e), "第 {i} 封（名册头 n = {n}）记过一段，本端 {len} 条时重投又记了一段（同时挂着最多 {max_pending} 封）");
        }
    }
    eprintln!("一共 {} 封抬高过的远信，同时挂着最多 {max_pending} 封，E_A 落进窗口以后重投了 {ea_inside} 轮", envs.len());
    assert!(max_pending <= 16, "构造不对：同时挂着 {max_pending} 封，超过表的 16 封");
    assert!(envs.len() > 17, "构造不对：一共只有 {} 封抬高过的远信", envs.len());
    assert!(ea_inside > 0, "构造不对：E_A 没在落进窗口以后、名册长到它之前重投过");
    assert_eq!(log.behinds(), envs.len(), "每封信只在第一次处理时记一段");
}

// ═════════════ 问题 B：「名册没长」从上一次记下这个名册头算 ═════════════

/// 握手入口：报头（按 3 条封顶到 19）和放弃之间名册长了 1 条，放弃以后再报同一个名册头，从上一次记下
/// （3 条）起名册长过，按 4 + 16 = 20 再记一段（按次计的代价）；再报一次，从上一次记下（4 条）起没长，不重新等；名册长到
/// 20 条解除。PAR1、PAR2。
#[test]
fn rereport_after_growth_since_last_record_waits_once() {
    for par2 in [false, true] {
        let mut net = Net::with_format(par2);
        let local = net.entries.len();
        net.grow(48);
        let fmt = net.fmt();
        let junk = 30;
        let (shared, log) = with_junk(&net, local, junk);
        let dev = net.dev.fpr();
        let far = net.head_at(local + 41);
        assert_eq!(shared.note_peer_head(&dev, far).unwrap(), Some(HeadStatus::Ahead));
        grow_after(&shared, &net.entries, junk, local, local + 1);
        net.clk.advance(WAIT);
        assert_eq!(snap(&shared), HOLD, "{fmt}");
        shared.note_peer_head(&dev, far).unwrap();
        assert_eq!((snap(&shared), log.behinds()), (BEHIND_HOLD, 2), "{fmt}：从上一次记下起名册长过，再等一轮");
        net.clk.advance(WAIT);
        shared.note_peer_head(&dev, far).unwrap();
        assert_eq!((snap(&shared), log.behinds()), (HOLD, 2), "{fmt}：从上一次记下起名册没长，不重新等");
        grow_after(&shared, &net.entries, junk, local + 1, local + 16);
        assert_eq!(snap(&shared), HOLD, "{fmt}：19 条");
        grow_after(&shared, &net.entries, junk, local + 16, local + 17);
        assert_eq!(snap(&shared), OPEN, "{fmt}：20 条解除");
    }
}

/// 断开时报头：断开时报离谱名册头（封顶 19），重连、名册长 1 条、放弃；断开再报，从上一次记下起名册
/// 长过，按 20 再记一段；再断开再报（名册没长），不重新等。PAR1。
#[test]
fn offline_rereport_after_growth_since_last_record_waits_once() {
    let mut net = Net::with_format(false);
    let local = net.entries.len();
    net.grow(20);
    let (shared, log) = with_junk(&net, local, 0);
    let dev = net.dev.fpr();
    let bogus = Head { n: local as u32 + 1000, h: [7; 32] };
    shared.on_hub_event(&HubLinkEvent::Down { session: 1 }).unwrap();
    assert_eq!(shared.note_peer_head(&dev, bogus).unwrap(), Some(HeadStatus::Ahead));
    up(&shared, 2, local as i64);
    grow_after(&shared, &net.entries, 0, local, local + 1);
    net.clk.advance(WAIT);
    assert_eq!(snap(&shared), HOLD);
    shared.on_hub_event(&HubLinkEvent::Down { session: 2 }).unwrap();
    shared.note_peer_head(&dev, bogus).unwrap();
    up(&shared, 3, local as i64 + 1);
    assert_eq!((snap(&shared), log.behinds()), (BEHIND_HOLD, 2), "从上一次记下起名册长过，再等一轮");
    net.clk.advance(WAIT);
    assert_eq!(snap(&shared), HOLD, "连着等满放弃（断开期间不放弃，先读一次状态）");
    shared.on_hub_event(&HubLinkEvent::Down { session: 3 }).unwrap();
    shared.note_peer_head(&dev, bogus).unwrap();
    up(&shared, 4, local as i64 + 1);
    assert_eq!((snap(&shared), log.behinds()), (HOLD, 2), "从上一次记下起名册没长，不重新等");
}

/// 信封入口：第一次处理（按 3 条封顶到 19）和放弃之间名册长了 1 条，放弃以后 Hub 重投同一封信。名册头
/// 仍超出本端 + 16（44 > 20），不再记账，仍拦握手、不重新落后。PAR1、PAR2。
#[test]
fn redelivered_envelope_after_growth_before_give_up_does_not_rewait() {
    for par2 in [false, true] {
        let mut net = Net::with_format(par2);
        let local = net.entries.len();
        net.grow(48);
        let fmt = net.fmt();
        let junk = 30;
        let (shared, log) = with_junk(&net, local, junk);
        let (node, _) = net.node(&shared);
        let conv = net.node_conv();
        let env = net.sealed(1, net.head_at(local + 41));
        assert_eq!(node.handle(&inc(&conv, 1, "mac", &env)), Handled::Retry);
        grow_after(&shared, &net.entries, junk, local, local + 1);
        net.clk.advance(WAIT);
        assert_eq!(snap(&shared), HOLD, "{fmt}");
        let _ = node.handle(&inc(&conv, 2, "mac", &env));
        assert_eq!((snap(&shared), log.behinds()), (HOLD, 1), "{fmt}：重投不再记账");
        grow_after(&shared, &net.entries, junk, local + 1, local + 16);
        assert_eq!(snap(&shared), OPEN, "{fmt}：名册长到第一次处理时的本端 + 16（19 条）解除");
    }
}

// ═════════════ 问题 C：等满 `ROSTER_WAIT` 从第一次记下算 ═════════════

/// 计时起点：报「本端 + 1」，过 61 秒报「本端 + 15」（抬高了，但不重新计时），再过 61 秒（从第一次报头起 122 秒）必须已经
/// 放弃。「每次抬高都重新计时」的变异在这里还落后。PAR1、PAR2。
#[test]
fn give_up_timer_starts_at_first_record() {
    for par2 in [false, true] {
        let mut net = Net::with_format(par2);
        let local = net.entries.len();
        net.grow(16);
        let fmt = net.fmt();
        let (shared, log) = with_junk(&net, local, 0);
        let dev = net.dev.fpr();
        assert_eq!(shared.note_peer_head(&dev, net.head_at(local + 1)).unwrap(), Some(HeadStatus::Ahead));
        net.clk.advance(Duration::from_secs(61));
        assert_eq!(shared.note_peer_head(&dev, net.head_at(local + 15)).unwrap(), Some(HeadStatus::Ahead));
        assert_eq!((snap(&shared), log.behinds()), (BEHIND, 2), "{fmt}：抬高了");
        net.clk.advance(Duration::from_secs(61));
        assert_eq!(snap(&shared), HOLD, "{fmt}：从第一次报头起 122 秒，已经放弃");
    }
}

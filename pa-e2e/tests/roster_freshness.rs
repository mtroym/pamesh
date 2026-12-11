//! 名册新鲜度回归测试：
//! - 落盘（`roster_high.json` 高水位、`state.json` 收发状态）不在 `SharedRoster` 的锁里做，慢盘期间 `roster_state()` 等读不被堵；
//! - 重连后没收到新 welcome（welcome 被丢）不能沿用旧的目标条数报追平；welcome 缺名册会话立即落后；
//! - 名册喂入方（收件循环）退出或卡住，`roster_state()` 立即或在 `FEEDER_STALL_AFTER` 内转 `HomeUnreachable`；
//! - `confirmed()`（「真正确认过追平」，Link 的 `resume` 10 分钟计时据此起算）；
//! - 放弃等待、影子重放没追上都只拦握手，对端名册头的三条不变量（Hub 抹不掉真名册头、离谱名册头的代价有上界）。

#![allow(clippy::unwrap_used)]

use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pa_e2e::*;

const T0_MS: i64 = 1_796_000_000_000;
/// 「没被堵住」的判定：读操作要在这么久之内返回（被堵时会一直等到测试放开落盘）。
const NOT_BLOCKED: Duration = Duration::from_secs(2);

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
    fn now_ms(&self) -> i64 {
        T0_MS + (self.off_secs.load(Ordering::SeqCst) as i64) * 1000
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

/// 落盘闸门：`armed` 以后的每次落盘先报一声「进来了」，再一直等测试放行（最多 30 秒，防测试挂死）。
#[derive(Clone)]
struct Gate {
    armed: Arc<AtomicBool>,
    entered: Arc<Mutex<mpsc::Sender<()>>>,
    release: Arc<Mutex<mpsc::Receiver<()>>>,
}

struct GateCtl {
    armed: Arc<AtomicBool>,
    entered: mpsc::Receiver<()>,
    release: mpsc::Sender<()>,
}

fn gate() -> (Gate, GateCtl) {
    let armed = Arc::new(AtomicBool::new(false));
    let (etx, erx) = mpsc::channel();
    let (rtx, rrx) = mpsc::channel();
    (
        Gate { armed: armed.clone(), entered: Arc::new(Mutex::new(etx)), release: Arc::new(Mutex::new(rrx)) },
        GateCtl { armed, entered: erx, release: rtx },
    )
}

impl Gate {
    fn pass(&self) {
        if self.armed.load(Ordering::SeqCst) {
            let _ = self.entered.lock().unwrap().send(());
            let _ = self.release.lock().unwrap().recv_timeout(Duration::from_secs(30));
        }
    }
}

impl GateCtl {
    fn arm(&self) {
        self.armed.store(true, Ordering::SeqCst);
    }
    /// 等落盘卡进闸门里。
    fn wait_entered(&self) {
        self.entered.recv_timeout(Duration::from_secs(10)).expect("落盘没走到闸门");
    }
    /// 撤闸并放行正在等的那一次。
    fn open(&self) {
        self.armed.store(false, Ordering::SeqCst);
        let _ = self.release.send(());
    }
}

struct GateHighStore(Gate);

impl HighWaterStore for GateHighStore {
    fn load(&self) -> io::Result<Option<Head>> {
        Ok(None)
    }
    fn save(&self, _: [u8; 32], _: Head) -> io::Result<()> {
        self.0.pass();
        Ok(())
    }
}

struct GateStateStore(Gate);

impl StateStore for GateStateStore {
    fn save(&mut self, _: &[u8]) -> io::Result<()> {
        self.0.pass();
        Ok(())
    }
}

/// 在另一个线程里跑 `f`：`NOT_BLOCKED` 之内返回就给结果，被堵住就给 `None`（线程留着，放开闸门后自己结束）。
fn probe<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(NOT_BLOCKED).ok()
}

/// 测试网：device `mac` 签条目（创世 = 第 0 条），`node-a`（第 1 条）、`node-b`（第 2 条）。`rk` 是创世用的恢复密钥。
/// `par2`：PAR2 格式（线上两种格式都在用）。单人 `alice`，组密钥、人密钥都是 `rk`；加人、吊销都由 mac 签
/// （PAR2 的角色 1），条目和 PAR1 网一一对应。
struct Net {
    dev: Identity,
    a: Identity,
    b: Identity,
    rk: RecoveryKey,
    truth: Roster,
    entries: Vec<Entry>,
    clk: FakeClock,
    par2: bool,
}

impl Net {
    fn new() -> Net {
        Net::with_format(false)
    }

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
        let mut n = Net { dev, a, b, rk, truth, entries: vec![g0], clk, par2 };
        let (ma, mb) = (n.a.member(Kind::Node), n.b.member(Kind::Node));
        n.add(ma);
        n.add(mb);
        assert_eq!(n.truth.is_par2(), par2);
        n
    }

    fn fmt(&self) -> &'static str {
        if self.par2 { "PAR2" } else { "PAR1" }
    }

    /// 发给 node-a 的命令会话：PAR1 `n/node-a/cmd`，PAR2 要带网号前缀 `<net_id>/n/node-a/cmd`。
    fn node_conv(&self) -> String {
        if self.par2 { format!("{}/n/node-a/cmd", self.genesis().net_id()) } else { "n/node-a/cmd".to_owned() }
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

    fn revoke(&mut self, f: Fpr) -> Entry {
        let now = self.clk.now_ms();
        let e = if self.par2 {
            self.truth.new_par2_revoke(SigRole::Member, Par2Key::Member(&self.dev), f, false, now)
        } else {
            self.truth.new_revoke(&self.dev, f, false, now)
        };
        self.push(e.unwrap())
    }

    fn genesis(&self) -> NetGenesis {
        NetGenesis(self.entries[0].hash())
    }

    fn shared(&self, high_store: Option<Box<dyn HighWaterStore>>) -> Arc<SharedRoster> {
        let cfg = SharedRosterConfig { clock: self.clk.clock(), high_store, ..SharedRosterConfig::default() };
        Arc::new(SharedRoster::new(self.genesis(), cfg).unwrap())
    }

    /// 带事件记录的共享名册（只记 `RosterBehind`、`RosterWithheld`）。
    fn shared_logged(&self) -> (Arc<SharedRoster>, Arc<Mutex<Vec<Event>>>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        let l = log.clone();
        let sink: EventSink = Box::new(move |ev: &Event| {
            if matches!(ev, Event::RosterBehind { .. } | Event::RosterWithheld { .. }) {
                l.lock().unwrap().push(ev.clone());
            }
        });
        let cfg = SharedRosterConfig { clock: self.clk.clock(), events: Some(sink), ..SharedRosterConfig::default() };
        (Arc::new(SharedRoster::new(self.genesis(), cfg).unwrap()), log)
    }

    fn member(&self, id: &Identity, shared: &Arc<SharedRoster>, store: Box<dyn StateStore>) -> Arc<MemberSession> {
        let cfg = MemberConfig { clock: self.clk.clock(), events: None };
        Arc::new(MemberSession::open(clone_id(id), None, store, shared.clone(), cfg).unwrap())
    }

    /// 把现有条目全部喂进去，再报 welcome：名册会话一共这么多条。
    fn catch_up(&self, shared: &SharedRoster) {
        for (i, e) in self.entries.iter().enumerate() {
            shared.handle_roster(&inc(DEFAULT_ROSTER_CONV, i as i64 + 1, "mac", e.bytes())).unwrap();
        }
        shared.on_welcome(Some(self.entries.len() as i64)).unwrap();
        assert_eq!(shared.roster_state(), RosterState::CaughtUp);
    }

    fn seq_of_last(&self) -> i64 {
        self.entries.len() as i64
    }
}

// ═════════════ 落盘不在 SharedRoster 的锁里 ═════════════

/// 名册条目推高水位时 `roster_high.json` 落盘很慢（这里一直卡着），期间 `roster_state()`、`head()`、成员查询（Link 的
/// `state()` / `member()` 走的就是这些）照常返回；落盘做完之前 `handle_roster` / `MemberSession::handle` 不返回（交付方据此才 ack），
/// 返回时高水位已经记上。
#[test]
fn high_water_save_outside_roster_lock() {
    let mut net = Net::new();
    let (g, ctl) = gate();
    let shared = net.shared(Some(Box::new(GateHighStore(g))));
    net.catch_up(&shared);
    let member = net.member(&net.a, &shared, Box::new(MemStore::new()));
    assert_eq!(shared.high_water().map(|h| h.n), Some(2));

    // 1. SharedRoster::handle_roster 推高水位时卡在落盘里
    ctl.arm();
    let c = Identity::generate("node-c").unwrap();
    let e = net.add(c.member(Kind::Node));
    let seq = net.seq_of_last();
    let sh = shared.clone();
    let feeder = std::thread::spawn(move || sh.handle_roster(&inc(DEFAULT_ROSTER_CONV, seq, "mac", e.bytes())));
    ctl.wait_entered();
    let sh = shared.clone();
    let got = probe(move || (sh.roster_state(), sh.head().map(|h| h.n), sh.active_member_by_cid("node-c").is_some()));
    assert_eq!(got, Some((RosterState::CaughtUp, Some(3), true)), "高水位落盘期间名册的读被堵住了");
    assert!(!feeder.is_finished(), "落盘没做完 handle_roster 就返回了（交付方会提前 ack）");
    ctl.open();
    let change = feeder.join().unwrap().unwrap();
    assert_eq!(change.map(|c| c.pos), Some(3));
    assert_eq!(shared.high_water().map(|h| h.n), Some(3), "返回时高水位已经记上");

    // 2. 生产喂入路径 MemberSession::handle（节点守护进程、网页网关的泵）同样不在锁里落盘
    ctl.arm();
    let e = net.revoke(net.b.fpr());
    let seq = net.seq_of_last();
    let m = member.clone();
    let feeder = std::thread::spawn(move || m.handle(&inc(DEFAULT_ROSTER_CONV, seq, "mac", e.bytes())));
    ctl.wait_entered();
    let sh = shared.clone();
    let got = probe(move || (sh.roster_state(), sh.active_member_by_cid("node-b").is_some()));
    assert_eq!(got, Some((RosterState::CaughtUp, false)), "MemberSession::handle 的高水位落盘堵住了名册的读");
    assert!(!feeder.is_finished());
    ctl.open();
    assert_eq!(feeder.join().unwrap(), Handled::Consumed);
    assert_eq!(shared.high_water().map(|h| h.n), Some(4));
}

/// 本身份 `state.json` 落盘很慢时，`seal` 和业务信封的 `handle` 都卡在落盘里，但不占着 `SharedRoster` 的锁：
/// `roster_state()` 照常返回、同机别的身份照常能 `seal`；落盘做完才返回，结果和以前一样。
#[test]
fn member_state_save_outside_roster_lock() {
    let net = Net::new();
    let shared = net.shared(None);
    net.catch_up(&shared);
    let (g, ctl) = gate();
    let node = net.member(&net.a, &shared, Box::new(GateStateStore(g)));
    let dev = net.member(&net.dev, &shared, Box::new(MemStore::new()));

    // 1. seal 卡在 state.json 落盘
    ctl.arm();
    let n = node.clone();
    let sealer = std::thread::spawn(move || n.seal("n/node-a/out", Class::Data, b"output"));
    ctl.wait_entered();
    let sh = shared.clone();
    assert_eq!(probe(move || sh.roster_state()), Some(RosterState::CaughtUp), "seal 落盘期间 roster_state() 被堵住了");
    let d = dev.clone();
    let other = probe(move || d.seal("n/node-a/cmd", Class::Data, b"cmd").is_ok());
    assert_eq!(other, Some(true), "同机别的身份的 seal 被堵住了");
    ctl.open();
    assert!(sealer.join().unwrap().is_ok());

    // 2. 业务信封的 handle 卡在 state.json 落盘（落盘做完才交付）
    let env = dev.seal("n/node-a/cmd", Class::Data, b"hello").unwrap();
    ctl.arm();
    let n = node.clone();
    let handler = std::thread::spawn(move || n.handle(&inc("n/node-a/cmd", 1, "mac", &env)));
    ctl.wait_entered();
    let sh = shared.clone();
    assert_eq!(probe(move || sh.roster_state()), Some(RosterState::CaughtUp), "信封落盘期间 roster_state() 被堵住了");
    assert!(!handler.is_finished());
    ctl.open();
    assert!(matches!(handler.join().unwrap(), Handled::Deliver(m) if m.body == b"hello"));
    assert_eq!(node.stats().unwrap().delivered, 1);
}

// ═════════════ welcome 缺名册会话 / 丢了 ═════════════

/// welcome 里有 heads 但缺名册会话（`on_welcome(None)`），立即落后，不沿用旧的目标条数。
#[test]
fn welcome_without_roster_head_is_behind_at_once() {
    let mut net = Net::new();
    let shared = net.shared(None);
    net.catch_up(&shared);
    let _revoke = net.revoke(net.b.fpr());
    shared.on_home_disconnected().unwrap();
    shared.on_welcome(None).unwrap();
    assert_eq!(shared.roster_state(), RosterState::Behind, "缺名册会话的 welcome 沿用了旧数");
    assert_eq!(shared.hub_roster_len(), None);
}

fn welcome(session: u64, head: i64) -> HubLinkEvent {
    HubLinkEvent::Welcome { session, heads: Some([(DEFAULT_ROSTER_CONV.to_owned(), head)].into_iter().collect()) }
}

/// 断线重连以后这次的 welcome 丢了（只看到 `Up`），不能按上一次 welcome 的条数报追平：落后，直到新的 welcome
/// 报齐、条目追平；一直等不到 welcome 的，到 10 分钟按 `HomeUnreachable`。正常顺序（同一段会话的 welcome 排在 `Up` 前面）不受影响。
/// 连接事件按会话号走 `on_hub_event`（各种先后的完整用例在 `tests/hub_link.rs`）。
#[test]
fn reconnect_without_welcome_is_behind() {
    let mut net = Net::new();
    let shared = net.shared(None);
    net.catch_up(&shared);

    // 正常顺序：断线 → 新会话的 welcome → 它的 Up，一直是追平
    shared.on_hub_event(&HubLinkEvent::Down { session: 1 }).unwrap();
    shared.on_hub_event(&welcome(2, net.seq_of_last())).unwrap();
    shared.on_hub_event(&HubLinkEvent::Up { session: 2 }).unwrap();
    assert_eq!(shared.roster_state(), RosterState::CaughtUp, "welcome 在 Up 前面到的正常重连被打成了落后");

    // Hub 上多了一条吊销 node-b，重连的 welcome 丢了
    let revoke = net.revoke(net.b.fpr());
    shared.on_hub_event(&HubLinkEvent::Down { session: 2 }).unwrap();
    shared.on_hub_event(&HubLinkEvent::Up { session: 3 }).unwrap();
    assert_eq!(shared.roster_state(), RosterState::Behind, "重连后没有 welcome，仍按旧的目标条数报追平");
    assert!(shared.active_member_by_cid("node-b").is_some(), "吊销还没送到");

    // 一直没有 welcome：从断线起算 10 分钟转 HomeUnreachable（有上限，不会一直落后）
    net.clk.advance(HOME_UNREACHABLE_AFTER - Duration::from_secs(1));
    assert_eq!(shared.roster_state(), RosterState::Behind);
    net.clk.advance(Duration::from_secs(1));
    assert_eq!(shared.roster_state(), RosterState::HomeUnreachable);

    // 这一段的 welcome 报齐、吊销送到才恢复
    shared.on_hub_event(&welcome(3, net.seq_of_last())).unwrap();
    assert_ne!(shared.roster_state(), RosterState::CaughtUp, "条目还没到");
    shared.handle_roster(&inc(DEFAULT_ROSTER_CONV, net.seq_of_last(), "mac", revoke.bytes())).unwrap();
    assert_eq!(shared.roster_state(), RosterState::CaughtUp);
    assert!(shared.active_member_by_cid("node-b").is_none());
}

// ═════════════ 「真正确认过追平」 ═════════════

/// `confirmed()` 只在真正确认过追平时为真：连着 home、读到了这一段连接 welcome 报的名册头、没有等着的
/// 对端名册头。Link 的 `resume` 10 分钟计时从最近一次确认以后第一次「没确认」起算，只有确认才清零。
/// - 断开的那一刻就没确认（`roster_state()` 在前 T 里仍是 `CaughtUp`），`changes()` 当场动；重连读到 welcome 报的名册头才再确认；
/// - 重连只有 `Up`、welcome 丢了：落后，没确认；
/// - device 报了更新的名册头、条目一直不来：等满 2 分钟放弃、回到 `CaughtUp`，但握手仍按落后处理（`handshake_hold`），
///   没确认；条目真的到了才确认。放弃等待的完整用例见 [`withheld_head_holds_handshakes_until_entries_arrive`]。
#[test]
fn confirmed_only_when_truly_caught_up() {
    let mut net = Net::new();
    let shared = net.shared(None);
    net.catch_up(&shared);
    assert!(shared.confirmed());

    // 断开：状态在前 T 里仍是追平，确认当场没了
    let ch = shared.changes();
    shared.on_hub_event(&HubLinkEvent::Down { session: 1 }).unwrap();
    assert!(shared.changes() > ch, "由确认变成没确认要当场递增 changes()");
    assert_eq!(shared.roster_state(), RosterState::CaughtUp, "断开后的前 T 里状态仍是追平");
    assert!(!shared.confirmed(), "断开了还报确认");
    net.clk.advance(HOME_UNREACHABLE_AFTER - Duration::from_secs(1));
    assert_eq!(shared.roster_state(), RosterState::CaughtUp);
    assert!(!shared.confirmed());

    // 重连：这一段的 welcome 报的名册头读到了才确认
    shared.on_hub_event(&welcome(2, net.seq_of_last())).unwrap();
    shared.on_hub_event(&HubLinkEvent::Up { session: 2 }).unwrap();
    assert!(shared.confirmed(), "重连读到了 welcome 报的名册头");

    // 重连的 welcome 丢了：落后，没确认
    shared.on_hub_event(&HubLinkEvent::Down { session: 2 }).unwrap();
    shared.on_hub_event(&HubLinkEvent::Up { session: 3 }).unwrap();
    assert!(!shared.confirmed(), "没有这一段的 welcome");
    shared.on_hub_event(&welcome(3, net.seq_of_last())).unwrap();
    assert!(shared.confirmed());

    // device 报了更新的名册头（真有的下一条），条目一直不来：等满 2 分钟放弃、回到追平，握手仍按落后，没确认
    let c = Identity::generate("node-c").unwrap();
    let e = net.add(c.member(Kind::Node));
    let claim = net.truth.head().unwrap();
    assert_eq!(shared.note_peer_head(&net.dev.fpr(), claim).unwrap(), Some(HeadStatus::Ahead));
    assert_eq!(shared.roster_state(), RosterState::Behind);
    net.clk.advance(ROSTER_WAIT + Duration::from_secs(1));
    assert_eq!(shared.roster_state(), RosterState::CaughtUp, "放弃等它");
    assert!(shared.handshake_hold(), "放弃以后握手仍按落后");
    assert!(!shared.confirmed(), "放弃只是不再等，不算确认");
    // 条目真的到了（Hub 报的名册头也到了这一条）才确认
    shared.handle_roster(&inc(DEFAULT_ROSTER_CONV, net.seq_of_last(), "mac", e.bytes())).unwrap();
    shared.on_hub_event(&welcome(3, net.seq_of_last())).unwrap();
    assert_eq!(shared.roster_state(), RosterState::CaughtUp);
    assert!(!shared.handshake_hold());
    assert!(shared.confirmed(), "放弃过的名册头真的追上了");
}

/// 「只拦握手」：device 报了更新的名册头，Hub 等满 `ROSTER_WAIT`（2 分钟）仍不给那一条。
/// 放弃以后 `roster_state()` 回到 `CaughtUp`（宿主、信封收发、Link 的 `Dial` / Relay 信令 / `idle_end` 照追平处理），但
/// `handshake_hold()` 一直为真、没确认（Link 的 `new` 握手拒，`resume` 握手按 10 分钟上限，计时在 `pa-link`），直到条目真的到达：
/// - 放弃以后：`CaughtUp`、`handshake_hold`、没确认；`caught_up()` 照常成立（放弃的本意：不让一台 device 的名册头卡住收发）；
/// - 连着 home 一直等下去（再过 T）：仍 `CaughtUp` + `handshake_hold`，不转 `HomeUnreachable`；
/// - 同一个名册头再报：不重新记账；
/// - 断线重连，新 welcome 报的条数仍比放弃过的名册头少：仍 `handshake_hold`、没确认（Hub 扣着条目时断一次线不能绕过）；
/// - 条目到了：不再拦握手、确认。
///
/// 放弃以后、重连以后握手都不拦的话，`new` 无限期放行，这里会挂。放弃以后让 `roster_state()` 一直报 `Behind` 也不行（Link 的
/// `Dial`、Relay 信令、宿主的动作类开流都跟着停），影响面太大，所以只拦握手。
#[test]
fn withheld_head_holds_handshakes_until_entries_arrive() {
    let mut net = Net::new();
    let shared = net.shared(None);
    net.catch_up(&shared);
    shared.on_hub_event(&welcome(1, net.seq_of_last())).unwrap();
    shared.on_hub_event(&HubLinkEvent::Up { session: 1 }).unwrap();
    assert!(shared.confirmed() && !shared.handshake_hold());
    let hub_len = net.seq_of_last();

    let c = Identity::generate("node-c").unwrap();
    let e = net.add(c.member(Kind::Node));
    let claim = net.truth.head().unwrap();
    assert_eq!(shared.note_peer_head(&net.dev.fpr(), claim).unwrap(), Some(HeadStatus::Ahead));
    assert_eq!(shared.roster_state(), RosterState::Behind, "等的 2 分钟里是真的落后");
    assert!(!shared.caught_up(), "等的 2 分钟里信封也等");
    let ch = shared.changes();
    net.clk.advance(ROSTER_WAIT + Duration::from_secs(1));
    assert_eq!(shared.roster_state(), RosterState::CaughtUp, "放弃以后宿主照追平处理");
    assert!(shared.changes() > ch, "放弃要递增 changes()，Link 当场重看");
    assert!(shared.handshake_hold(), "放弃以后握手仍按落后");
    assert!(!shared.confirmed());
    assert!(shared.caught_up(), "放弃以后信封收发不再等它");

    net.clk.advance(HOME_UNREACHABLE_AFTER);
    assert_eq!(shared.roster_state(), RosterState::CaughtUp, "连着 home：不转 HomeUnreachable");
    assert!(shared.handshake_hold(), "不随时间解除");
    assert_eq!(shared.note_peer_head(&net.dev.fpr(), claim).unwrap(), Some(HeadStatus::Ahead));
    assert_eq!(shared.roster_state(), RosterState::CaughtUp, "同一个名册头再报不重新等");
    assert!(shared.handshake_hold() && shared.caught_up());

    // 断线重连：Hub 仍扣着那一条，welcome 报的条数比放弃过的名册头少
    shared.on_hub_event(&HubLinkEvent::Down { session: 1 }).unwrap();
    shared.on_hub_event(&welcome(2, hub_len)).unwrap();
    shared.on_hub_event(&HubLinkEvent::Up { session: 2 }).unwrap();
    assert_eq!(shared.hub_session(), Some(2));
    assert_eq!(shared.roster_state(), RosterState::CaughtUp);
    assert!(shared.handshake_hold(), "断一次线、拿一个不含那一条的 welcome 就绕过去了");
    assert!(!shared.confirmed());

    // 条目到了
    shared.handle_roster(&inc(DEFAULT_ROSTER_CONV, net.seq_of_last(), "mac", e.bytes())).unwrap();
    assert!(!shared.handshake_hold(), "条目到了");
    assert_eq!(shared.roster_state(), RosterState::CaughtUp);
    assert!(shared.confirmed());
}

// ═════════════ Hub 抹不掉真名册头，离谱名册头的代价有上界 ═════════════
//
// device 报的名册头一律留着、不作废（`ahead_n` 只记最高的一个）：
// - 连着 home 时判离谱：`n ≥ max(Hub 报的条数, 已读到的 seq, 本端已应用的条数) + HEAD_SLACK`。本端已应用的条数 Hub 调不低
//   （影子重放从不清本端名册），回滚、重放期间基准也不低于它；
// - 断开 home 时判不了离谱；记下时（不分连没连着）封顶到「本端已应用的条数 + HEAD_SLACK」；
// - 等满 `ROSTER_WAIT` 放弃、进 `withheld_n` 时，同样按「本端已应用的条数 + HEAD_SLACK」封顶。
// 三条不变量（`docs/specs/e2e.md` §4.1）：
// 1. Hub 抹不掉真名册头：报来那一刻不超过本端条数 + 16 的，Hub 造出的任何事件序列都不能把它丢掉或调低；到没到按哈希核对
//    （Hub 在被扣的位置送另一条合法条目，名册长到那里时按分叉冻结，用例在 `tests/roster_checkpoint.rs`）；
// 2. 离谱名册头的代价有上界（按每次报头计）：一次报头造成的拦握手最多到名册（从放弃那一刻起）再长 16 条就解除，
//    不用重启；从上一次记下这个名册头起名册没长的，同一个名册头再报不重新等；名册每长一条，经握手、新发的信
//    持续重报的能按新的「本端 + 16」再拦一轮；同一封信被重投只按第一次处理记一段（用例在 `tests/roster_redeliver.rs`）；
// 3. V1：Hub 送来的数据不能清掉或调低已经进了 `withheld_n` 的值。
// 小规模枚举在 `src/shared/head_bound_tests.rs`。

impl Net {
    /// 再加 `k` 个节点。
    fn grow(&mut self, k: usize) {
        for _ in 0..k {
            let cid = format!("node-x{}", self.entries.len());
            self.add(Identity::generate(&cid).unwrap().member(Kind::Node));
        }
    }
}

/// 名册会话第 from+1 到第 to 条（seq 从 1 起）。
fn feed(shared: &SharedRoster, entries: &[Entry], from: usize, to: usize) {
    for (i, e) in entries.iter().enumerate().take(to).skip(from) {
        shared.handle_roster(&inc(DEFAULT_ROSTER_CONV, i as i64 + 1, "mac", e.bytes())).unwrap();
    }
}

/// Link 放行 `new` 握手：`CaughtUp` 且不拦握手。
fn open(shared: &SharedRoster) -> bool {
    shared.roster_state() == RosterState::CaughtUp && !shared.handshake_hold()
}

fn down(shared: &SharedRoster, session: u64) {
    shared.on_hub_event(&HubLinkEvent::Down { session }).unwrap();
}

/// 第 `session` 段会话的 welcome 报 `h` 条，再 `Up`。
fn up(shared: &SharedRoster, session: u64, h: i64) {
    shared.on_hub_event(&welcome(session, h)).unwrap();
    shared.on_hub_event(&HubLinkEvent::Up { session }).unwrap();
}

/// 断开第 `session` 段会话，下一段的 welcome 报 `h` 条，再 `Up`。
fn reconnect(shared: &SharedRoster, session: u64, h: i64) {
    down(shared, session);
    up(shared, session + 1, h);
}

/// 连着 home（第 1 段会话），名册就是 `entries` 这几条、追平。`high`：有没有高水位。没有高水位的做法：第 1 段的 welcome
/// 先报多 2 条（追的时候已读到的 seq 不到 Hub 报的条数，不记高水位），追完同一段会话再来一次 welcome 报实有的条数（welcome
/// 本身不记高水位）。
fn connected(shared: &SharedRoster, entries: &[Entry], high: bool) {
    let n = entries.len() as i64;
    up(shared, 1, if high { n } else { n + 2 });
    feed(shared, entries, 0, entries.len());
    if !high {
        shared.on_hub_event(&welcome(1, n)).unwrap();
    }
    assert_eq!(shared.high_water().is_some(), high);
    assert!(shared.confirmed() && !shared.handshake_hold());
}

/// mac 签给 node-a 的一封数据信封，信封头带名册头 `head`。
fn sealed_with_head(net: &Net, head: Head) -> Vec<u8> {
    let hdr = Header { conv: net.node_conv(), class: Class::Data, ctr: 1, prev_ctr: 0, ts_ms: net.clk.now_ms(), head };
    seal(&net.dev, &hdr, &[net.a.member(Kind::Node)], b"x").unwrap().bytes
}

/// 不变量 1，路径 A 和对照 C：Hub 扣着吊销 node-b 的那一条（本端 + 1），mac 报了真名册头；之后 Hub 断线重连，
/// 发回滚式 welcome（报 0 条），重放本端已有的条目。名册头是断开 home 时报来的（A）还是连着时报来的（C），都不能因为 Hub
/// 报的条数变小就丢：重放完仍落后、不确认，等满 `ROSTER_WAIT` 放弃以后拦握手，拨过 1 天也拦，那一条到了才解除。
/// - 本端 15、16 条，落在 16 条（`HEAD_SLACK`）边界的两侧：补判要是按 `n ≥ Hub 报的条数 + 16` 判离谱，本端 ≥ 16 条
///   时真名册头 `n = 本端条数` 会被丢掉（19 条时实测过），15 条时丢不掉；
/// - 有高水位、没有高水位各一遍：高水位挡不住，重放追过高水位以后回滚检查就过了。
///
/// 修之前A 在本端 16 条时重放完当场确认、不拦握手，被吊销的 node-b 仍在册；C 一直拦（钉住「已经记下的名册头
/// 不被更少的 welcome 重判」这条的变异）。
#[test]
fn rollback_welcome_cannot_erase_true_head() {
    for local in [15usize, 16] {
        let mut net = Net::new();
        net.grow(local - 3);
        let _ = net.revoke(net.b.fpr());
        let truth = net.truth.head().unwrap();
        assert_eq!(truth.n as usize, local);
        for high in [true, false] {
            for offline in [true, false] {
                let name =
                    format!("本端 {local} 条、{}高水位、{}报", if high { "有" } else { "没有" }, if offline { "断开时" } else { "连着时" });
                let shared = net.shared(None);
                connected(&shared, &net.entries[..local], high);
                if offline {
                    down(&shared, 1);
                }
                assert_eq!(shared.note_peer_head(&net.dev.fpr(), truth).unwrap(), Some(HeadStatus::Ahead), "{name}");
                if !offline {
                    down(&shared, 1);
                }
                up(&shared, 2, 0);
                feed(&shared, &net.entries, 0, local);
                assert!(!open(&shared) && !shared.confirmed(), "{name}：重放完，Hub 用回滚式 welcome 抹掉了真名册头");
                net.clk.advance(ROSTER_WAIT + Duration::from_secs(1));
                assert!(shared.handshake_hold() && !shared.confirmed(), "{name}：放弃以后不拦握手");
                net.clk.advance(Duration::from_secs(86_400));
                assert!(shared.handshake_hold(), "{name}：拨过 1 天");
                assert!(shared.active_member_by_cid("node-b").is_some());
                feed(&shared, &net.entries, local, local + 1);
                assert!(open(&shared) && shared.confirmed(), "{name}：那一条到了");
                assert!(shared.active_member_by_cid("node-b").is_none());
            }
        }
    }
}

/// 不变量 1，路径 A′：连着 home 时 Hub 先发 `CursorAhead`（开影子重放、已读到的 seq 清零）再断线；断开时 mac 报真名册头；
/// 重连的 welcome 报 3 条（不比已读到的 0 小，不再开一次重放，但 Hub 报的条数只有 3 了）。本端 19 条。
/// 重放完仍不确认，放弃以后拦握手，那一条到了才解除。修之前补判按 `max(3, 0) + 16 = 19` 把真名册头
/// `n = 19` 当离谱丢掉，重放完当场确认。
#[test]
fn cursor_ahead_then_low_welcome_cannot_erase_true_head() {
    let mut net = Net::new();
    net.grow(16);
    let local = net.entries.len();
    let _ = net.revoke(net.b.fpr());
    let shared = net.shared(None);
    connected(&shared, &net.entries[..local], true);
    shared.on_hub_event(&HubLinkEvent::CursorAhead { conv: DEFAULT_ROSTER_CONV.to_owned() }).unwrap();
    down(&shared, 1);
    assert_eq!(shared.note_peer_head(&net.dev.fpr(), net.truth.head().unwrap()).unwrap(), Some(HeadStatus::Ahead));
    up(&shared, 2, 3);
    feed(&shared, &net.entries, 0, local);
    assert!(!open(&shared) && !shared.confirmed(), "重放完，Hub 借 CursorAhead 加低 welcome 抹掉了真名册头");
    net.clk.advance(ROSTER_WAIT + Duration::from_secs(1));
    assert!(shared.handshake_hold() && !shared.confirmed(), "放弃以后不拦握手");
    feed(&shared, &net.entries, local, local + 1);
    assert!(open(&shared) && shared.confirmed(), "那一条到了");
}

/// 不变量 1，连着 home 时报来的：影子重放期间（回滚式 welcome 报 0 条，已读到的 seq 清零），离谱的基准不能低于本端已应用的
/// 条数（Hub 调不低）。本端 16 条、没有高水位（有高水位时信封在开头就稍后重试，到不了第 6 步）：
/// - 边界：`n = 本端 + 15` 记下，`n = 本端 + 16` 按离谱不理；
/// - Link 握手入口 `note_peer_head`：真名册头（吊销 node-b 的那一条）记下；
/// - 信封第 6 步：带真名册头的信封稍后重试（记下名册头），不按离谱拒收。
///
/// 两个入口都要：重放完仍不确认，放弃以后拦握手，那一条到了才解除。修之前基准是 `max(Hub 报的 0 条, 已读到的 seq)`，两个
/// 入口都把真名册头当离谱（不理 / `HeadBogus`），重放完当场确认；枚举找到的最短一条是本端 1 条、回滚以后报 `n = 本端 + 15`。
#[test]
fn connected_head_during_shadow_replay_judged_against_local_len() {
    let mut net = Net::new();
    net.grow(13);
    let local = net.entries.len();
    let _ = net.revoke(net.b.fpr());
    let truth = net.truth.head().unwrap();
    let dev = net.dev.fpr();
    for (extra, kept) in [(15u32, true), (16, false)] {
        let shared = net.shared(None);
        connected(&shared, &net.entries[..local], false);
        reconnect(&shared, 1, 0);
        let head = Head { n: local as u32 + extra, h: [7; 32] };
        assert_eq!(shared.note_peer_head(&dev, head).unwrap().is_some(), kept, "n = 本端 + {extra}");
    }
    for entry in ["note_peer_head", "信封第 6 步"] {
        let shared = net.shared(None);
        connected(&shared, &net.entries[..local], false);
        let node = net.member(&net.a, &shared, Box::new(MemStore::new()));
        reconnect(&shared, 1, 0);
        if entry == "note_peer_head" {
            assert_eq!(shared.note_peer_head(&dev, truth).unwrap(), Some(HeadStatus::Ahead), "{entry}：影子重放期间真名册头被当成离谱");
        } else {
            let env = sealed_with_head(&net, truth);
            assert_eq!(node.handle(&inc("n/node-a/cmd", 1, "mac", &env)), Handled::Retry, "{entry}");
            assert_eq!(node.stats().unwrap().rejected(RejectReason::HeadBogus), 0, "{entry}：影子重放期间带真名册头的信封按离谱拒收");
        }
        feed(&shared, &net.entries, 0, local);
        assert!(!open(&shared) && !shared.confirmed(), "{entry}：重放完就确认了");
        net.clk.advance(ROSTER_WAIT + Duration::from_secs(1));
        assert!(shared.handshake_hold() && !shared.confirmed(), "{entry}：放弃以后不拦握手");
        feed(&shared, &net.entries, local, local + 1);
        assert!(open(&shared) && shared.confirmed(), "{entry}：那一条到了");
    }
}

/// 不变量 1 和 2，路径 B：恢复密钥吊销 phone-x 的那一条 Hub 扣着（本端 4 条，这一条是第 5 条）。断开 home 时
/// mac 报真名册头，被吊销的 phone-x 本人（本端看来仍在册）也报一个离谱的。名册头只记最高的一个，离谱的盖过诚实的也不能把
/// 诚实的丢掉：重连以后落后，放弃以后拦握手、拨过 1 天也拦；吊销到了仍拦（离谱的记下时封顶到本端 4 条 + 16 = 20 条），名册
/// 长到 20 条解除，不用重启。两种先后（诚实的先报 / 离谱的先报）结果一样；诚实的报在 16 条边界上（`n = 本端 + 15`，声称
/// 20 条，正好受不变量 1 保护）再被离谱的盖过，也要拦到 20 条，19 条仍拦。修之前重连 welcome 补判丢掉离谱的、
/// 退回连着时判过的（没有），诚实的跟着丢了：重连以后当场确认，phone-x 仍在册。
#[test]
fn revoked_device_bogus_head_cannot_override_true_head() {
    let mut net = Net::new();
    let x = Identity::generate("phone-x").unwrap();
    net.add(x.member(Kind::Device));
    let local = net.entries.len();
    let rv = net.truth.new_revoke(&net.rk, x.fpr(), false, net.clk.now_ms()).unwrap();
    net.push(rv);
    let truth = net.truth.head().unwrap();
    net.grow(15);
    assert_eq!(net.entries.len(), local + 16);
    let edge = net.truth.head_at(local as u32 + 15).unwrap();
    let bogus = Head { n: local as u32 + 1000, h: [7; 32] };
    for (name, honest, honest_first) in
        [("诚实的先报", truth, true), ("离谱的先报", truth, false), ("诚实的报在边界、离谱的后报", edge, true)]
    {
        let shared = net.shared(None);
        connected(&shared, &net.entries[..local], true);
        down(&shared, 1);
        let mut reports = [(net.dev.fpr(), honest), (x.fpr(), bogus)];
        if !honest_first {
            reports.reverse();
        }
        for (f, h) in reports {
            assert_eq!(shared.note_peer_head(&f, h).unwrap(), Some(HeadStatus::Ahead), "{name}");
        }
        up(&shared, 2, local as i64);
        assert_eq!(shared.roster_state(), RosterState::Behind, "{name}：重连以后诚实的名册头被丢了");
        assert!(!shared.confirmed(), "{name}");
        net.clk.advance(ROSTER_WAIT + Duration::from_secs(1));
        assert!(shared.handshake_hold() && !shared.confirmed(), "{name}：放弃以后不拦握手");
        net.clk.advance(Duration::from_secs(86_400));
        assert!(shared.handshake_hold(), "{name}：拨过 1 天");
        assert!(shared.active_member_by_cid("phone-x").is_some(), "{name}");
        feed(&shared, &net.entries, local, local + 1);
        assert!(shared.active_member_by_cid("phone-x").is_none(), "{name}：吊销到了");
        assert!(shared.handshake_hold(), "{name}：离谱的那个封顶到 20 条，吊销到了仍拦");
        feed(&shared, &net.entries, local + 1, local + 15);
        assert!(shared.handshake_hold(), "{name}：名册 19 条");
        feed(&shared, &net.entries, local + 15, local + 16);
        assert!(open(&shared) && shared.confirmed(), "{name}：名册长到 20 条（放弃那一刻的 4 条 + 16）解除");
    }
}

/// 不变量 2，以及代价和「连着时一个 16 条以内的假名册头」一样。本端 3 条，三份共享名册：
/// - X：断开 home 时 device 报离谱的名册头（`n = 本端 + 1000`，Link 握手入口 `note_peer_head`），之后重连；
/// - E：同样的离谱名册头，带在断开时收到的信封里（信封第 6 步入口），之后重连；
/// - Y：连着时 device 报一个 16 条以内、Hub 扣着不给的名册头（`n = 本端 + 15`，声称 19 条）。这里用真名册头：哈希是编的话，
///   名册长到那一条时按分叉冻结（`tests/roster_checkpoint.rs` 的 `in_window_fake_head_freezes_on_arrival`），长到之前代价一样。
///
/// 从重连 / 报来那一刻起，三份每一步的 `roster_state()`、`handshake_hold()`、`confirmed()` 都一样（Link 的 `new`、`resume`
/// 握手闸门只看这三样）：
/// - 先落后；期间链路抖几次，每次重连都重新计时；等满 `ROSTER_WAIT` 放弃，拦握手，不随时间解除；
/// - 断开时再报一次（信封再投一次）、再重连：不重新落后（离谱的记下时已经封顶到本端 + 16，不比放弃过的高）；
/// - 名册从放弃那一刻再长 15 条仍拦，第 16 条到了解除；
/// - 另一种先后：放弃之前名册就长了 16 条，三份都当场追平、确认，之后也不拦。
///
/// X、E 从断开起就一直没确认（之后每一步的读数里 `confirmed()` 都为假），所以 Link 的 `resume` 10 分钟从断开那一刻起算、中间
/// 不清零（Link 一侧「落后转拦握手不清零」由 pa-link `hold_after_give_up_counts_from_claim` 钉住），比 Y 更早到上限。
///
/// 修之前X、E 放弃以后一直拦到进程重启；更早的一版在重连时把它们丢掉，代价是 Hub 能借同一条
/// 路径抹掉真名册头。
#[test]
fn offline_bogus_head_costs_like_connected_fake_head() {
    const BEHIND: (RosterState, bool, bool) = (RosterState::Behind, false, false);
    const HOLD: (RosterState, bool, bool) = (RosterState::CaughtUp, true, false);
    const OPEN: (RosterState, bool, bool) = (RosterState::CaughtUp, false, true);
    let mut net = Net::new();
    let local = net.entries.len();
    net.grow(16);
    let dev = net.dev.fpr();
    let bogus = Head { n: local as u32 + 1000, h: [7; 32] };
    let held = net.truth.head_at(local as u32 + 15).unwrap();
    let env = sealed_with_head(&net, bogus);
    for give_up_first in [true, false] {
        let mk = || {
            let s = net.shared(None);
            connected(&s, &net.entries[..local], true);
            s
        };
        let (x, e, y) = (mk(), mk(), mk());
        let node = net.member(&net.a, &e, Box::new(MemStore::new()));
        down(&x, 1);
        assert_eq!(x.note_peer_head(&dev, bogus).unwrap(), Some(HeadStatus::Ahead));
        down(&e, 1);
        assert_eq!(node.handle(&inc("n/node-a/cmd", 1, "mac", &env)), Handled::Retry, "断开时稍后重试");
        assert!(!x.confirmed() && !e.confirmed(), "断开期间确认了");
        up(&x, 2, local as i64);
        up(&e, 2, local as i64);
        assert_eq!(y.note_peer_head(&dev, held).unwrap(), Some(HeadStatus::Ahead));
        let all = [&x, &e, &y];
        let same = |what: &str| {
            let obs: Vec<_> = all.iter().map(|s| (s.roster_state(), s.handshake_hold(), s.confirmed())).collect();
            assert!(obs.iter().all(|o| *o == obs[0]), "{what}：X、E、Y 不一样 {obs:?}");
            obs[0]
        };
        assert_eq!(same("报来以后"), BEHIND);
        if give_up_first {
            for _ in 0..3 {
                net.clk.advance(Duration::from_secs(100));
                for s in all {
                    reconnect(s, s.hub_session().unwrap(), local as i64);
                }
                assert_eq!(same("链路抖了一次"), BEHIND);
            }
            net.clk.advance(ROSTER_WAIT - Duration::from_secs(1));
            assert_eq!(same("从最后一次重连起还不到 ROSTER_WAIT"), BEHIND);
            net.clk.advance(Duration::from_secs(2));
            assert_eq!(same("放弃"), HOLD);
            net.clk.advance(Duration::from_secs(86_400));
            assert_eq!(same("拨过 1 天"), HOLD);
            let cur: Vec<u64> = all.iter().map(|s| s.hub_session().unwrap()).collect();
            for (s, c) in all.iter().zip(&cur) {
                down(s, *c);
            }
            assert_eq!(x.note_peer_head(&dev, bogus).unwrap(), Some(HeadStatus::Ahead));
            assert_eq!(node.handle(&inc("n/node-a/cmd", 1, "mac", &env)), Handled::Retry);
            assert_eq!(y.note_peer_head(&dev, held).unwrap(), Some(HeadStatus::Ahead));
            for (s, c) in all.iter().zip(&cur) {
                up(s, c + 1, local as i64);
            }
            assert_eq!(same("断开时再报一次、重连"), HOLD);
            for s in all {
                feed(s, &net.entries, local, local + 15);
            }
            assert_eq!(same("名册从放弃那一刻再长 15 条"), HOLD);
            for s in all {
                feed(s, &net.entries, local + 15, local + 16);
            }
            assert_eq!(same("再长 16 条"), OPEN);
        } else {
            for s in all {
                feed(s, &net.entries, local, local + 15);
            }
            assert_eq!(same("名册长了 15 条"), BEHIND);
            for s in all {
                feed(s, &net.entries, local + 15, local + 16);
            }
            assert_eq!(same("名册长了 16 条"), OPEN);
            net.clk.advance(ROSTER_WAIT + Duration::from_secs(1));
            assert_eq!(same("之后等满 ROSTER_WAIT"), OPEN);
        }
    }
}

/// 不变量 2，连着时报来的：Hub 报的条数比本端多很多（这里多 30 条）时，连着报来的名册头按 Hub 报的条数判不离谱
/// （`n = 本端 + 40`）；Hub 随后改口（同一段会话再来 welcome，报本端的条数），等满放弃。放弃时按本端已应用的条数 + 16 封顶：
/// 名册再长 15 条仍拦，第 16 条到了解除。修之前放弃时原样记进 `withheld_n`，要名册长到 44 条，Hub 一直不给就一直拦到进程重启
/// （离谱的判据里 Hub 报的条数由 Hub 定，靠它挡不住）。
#[test]
fn withheld_head_capped_at_local_len_plus_slack() {
    let mut net = Net::new();
    let local = net.entries.len();
    net.grow(16);
    let shared = net.shared(None);
    connected(&shared, &net.entries[..local], true);
    shared.on_hub_event(&welcome(1, local as i64 + 30)).unwrap();
    let far = Head { n: local as u32 + 40, h: [7; 32] };
    assert_eq!(shared.note_peer_head(&net.dev.fpr(), far).unwrap(), Some(HeadStatus::Ahead), "按 Hub 报的 33 条判，不离谱");
    shared.on_hub_event(&welcome(1, local as i64)).unwrap();
    assert_eq!(shared.roster_state(), RosterState::Behind);
    net.clk.advance(ROSTER_WAIT + Duration::from_secs(1));
    assert_eq!(shared.roster_state(), RosterState::CaughtUp, "放弃");
    assert!(shared.handshake_hold() && !shared.confirmed());
    feed(&shared, &net.entries, local, local + 15);
    assert!(shared.handshake_hold(), "名册从放弃那一刻再长 15 条");
    feed(&shared, &net.entries, local + 15, local + 16);
    assert!(open(&shared) && shared.confirmed(), "名册从放弃那一刻再长 16 条，解除");
}

/// 不变量 1 和 2 在 16 条边界两侧（断开 home 时报来的名册头，记下时封顶到本端条数 + 16）。本端 3 条，名册头都是真的：
/// - `n = 本端 + 15`（声称 19 条，正好不超过本端 + 16，受不变量 1 保护）：原样留着，放弃以后名册长到 18 条仍拦，19 条解除；
/// - `n = 本端 + 16`（声称 20 条，多一条）：封顶到 19 条，名册长到 19 条就解除（不变量 2 的上界），不等第 20 条。
///
/// 连着时报同样两个名册头：前一个记下，后一个按离谱不理（基准 `max(Hub 报的 3 条, 本端 3 条) + 16`）。修之前
/// 断开时报的后一个在重连时被丢掉，放弃以后不拦。
#[test]
fn offline_head_clamped_at_local_len_plus_slack() {
    let mut net = Net::new();
    let local = net.entries.len();
    net.grow(17);
    let dev = net.dev.fpr();
    for (extra, kept_online) in [(15u32, true), (16, false)] {
        let head = net.truth.head_at(local as u32 + extra).unwrap();
        let on = net.shared(None);
        connected(&on, &net.entries[..local], true);
        assert_eq!(on.note_peer_head(&dev, head).unwrap().is_some(), kept_online, "n = 本端 + {extra}：连着时");
        let off = net.shared(None);
        connected(&off, &net.entries[..local], true);
        down(&off, 1);
        assert_eq!(off.note_peer_head(&dev, head).unwrap(), Some(HeadStatus::Ahead), "n = 本端 + {extra}：断开时先记下");
        up(&off, 2, local as i64);
        net.clk.advance(ROSTER_WAIT + Duration::from_secs(1));
        assert!(off.handshake_hold() && !off.confirmed(), "n = 本端 + {extra}：放弃以后拦握手");
        feed(&off, &net.entries, local, local + 15);
        assert!(off.handshake_hold(), "n = 本端 + {extra}：名册 18 条");
        feed(&off, &net.entries, local + 15, local + 16);
        assert!(open(&off) && off.confirmed(), "n = 本端 + {extra}：名册 19 条");
    }
}

/// 断开 home 期间不计 2 分钟的等待、不放弃（`docs/specs/e2e.md` §3.2 第 6 步），重连以后从 welcome 起重新等满 `ROSTER_WAIT` 才放弃。离谱的
/// （`n = 本端 + 1000`）和不离谱的（Hub 扣着的下一条）都一样：断着超过 `ROSTER_WAIT` 只是落后、不拦握手；重连当场不放弃；
/// 放弃以后拦握手，连着时再报同一个不重新等，重连的 welcome 也不清放弃过的（V1）。下一条到了：不离谱的解除；离谱的记下时封顶
/// 到本端 + 16，仍拦。
#[test]
fn offline_head_not_given_up_while_disconnected() {
    let mut net = Net::new();
    let local = net.entries.len();
    let c = Identity::generate("node-c").unwrap();
    let _ = net.add(c.member(Kind::Node));
    let legit = net.truth.head().unwrap();
    let bogus = Head { n: local as u32 + 1000, h: [7; 32] };
    for (name, head) in [("离谱的", bogus), ("不离谱的", legit)] {
        let shared = net.shared(None);
        connected(&shared, &net.entries[..local], true);
        down(&shared, 1);
        assert_eq!(shared.note_peer_head(&net.dev.fpr(), head).unwrap(), Some(HeadStatus::Ahead), "{name}");
        net.clk.advance(ROSTER_WAIT + Duration::from_secs(1));
        assert_eq!(shared.roster_state(), RosterState::Behind, "{name}：断开期间不放弃");
        assert!(!shared.handshake_hold(), "{name}：断开期间就放弃了");
        up(&shared, 2, local as i64);
        assert_eq!(shared.roster_state(), RosterState::Behind, "{name}：重连当场就放弃了");
        net.clk.advance(ROSTER_WAIT - Duration::from_secs(1));
        assert_eq!(shared.roster_state(), RosterState::Behind, "{name}：从 welcome 起重新等满 2 分钟");
        assert!(!shared.handshake_hold());
        net.clk.advance(Duration::from_secs(2));
        assert_eq!(shared.roster_state(), RosterState::CaughtUp, "{name}：放弃");
        assert!(shared.handshake_hold() && !shared.confirmed(), "{name}：放弃以后握手按落后");
        assert_eq!(shared.note_peer_head(&net.dev.fpr(), legit).unwrap(), Some(HeadStatus::Ahead));
        assert_eq!(shared.roster_state(), RosterState::CaughtUp, "{name}：同一个名册头再报不重新等");
        reconnect(&shared, 2, local as i64);
        assert!(shared.handshake_hold() && !shared.confirmed(), "{name}：重连的 welcome 清了放弃过的名册头");
        feed(&shared, &net.entries, local, local + 1);
        if head == legit {
            assert!(open(&shared) && shared.confirmed(), "{name}：条目到了");
        } else {
            assert!(shared.handshake_hold(), "{name}：封顶到本端 + 16，到了一条仍拦");
        }
    }
}

/// 不变量 1 和 2，断开超过 T（`HOME_UNREACHABLE_AFTER`）再重连（断多久由 Hub 决定）：断开时报来的名册头，真的（Hub 扣着的
/// 吊销 node-b，本端 + 1）和离谱的（`n = 本端 + 1000`）一样，重连以后到等满放弃之前报 `HomeUnreachable`（原有行为：还没追平，
/// 失联标记不清），握手不放行、没确认；等满放弃以后拦握手，拨过 1 天也拦。真的那一条到了解除；离谱的封顶到本端 + 16，名册
/// 再长 15 条仍拦，第 16 条解除。和连着时一个 16 条以内的假名册头比，不一样的只有这 2 分钟里报 `HomeUnreachable` 不报 `Behind`
/// （Link 两者一样；`idle_end` 暂停、宿主拒发给本机节点的动作类，都是更严的一侧）。
#[test]
fn offline_head_survives_disconnect_longer_than_t() {
    let mut net = Net::new();
    let local = net.entries.len();
    let b = net.b.fpr();
    let _ = net.revoke(b);
    let legit = net.truth.head().unwrap();
    net.grow(15);
    let bogus = Head { n: local as u32 + 1000, h: [7; 32] };
    for (name, head) in [("真名册头", legit), ("离谱名册头", bogus)] {
        let shared = net.shared(None);
        connected(&shared, &net.entries[..local], true);
        down(&shared, 1);
        assert_eq!(shared.note_peer_head(&net.dev.fpr(), head).unwrap(), Some(HeadStatus::Ahead), "{name}");
        net.clk.advance(HOME_UNREACHABLE_AFTER + Duration::from_secs(1));
        assert_eq!(shared.roster_state(), RosterState::HomeUnreachable, "{name}：断开超过 T");
        assert!(!shared.confirmed(), "{name}：断开超过 T");
        up(&shared, 2, local as i64);
        assert_eq!(shared.roster_state(), RosterState::HomeUnreachable, "{name}：重连以后还没追平");
        assert!(!open(&shared) && !shared.confirmed() && !shared.handshake_hold(), "{name}：重连以后");
        net.clk.advance(ROSTER_WAIT - Duration::from_secs(1));
        assert_eq!(shared.roster_state(), RosterState::HomeUnreachable, "{name}：从 welcome 起还不到 ROSTER_WAIT");
        net.clk.advance(Duration::from_secs(2));
        assert_eq!(shared.roster_state(), RosterState::CaughtUp, "{name}：等满放弃");
        assert!(shared.handshake_hold() && !shared.confirmed(), "{name}：放弃以后拦握手");
        net.clk.advance(Duration::from_secs(86_400));
        assert!(shared.handshake_hold() && !shared.confirmed(), "{name}：拨过 1 天");
        feed(&shared, &net.entries, local, local + 1);
        if head == legit {
            assert!(open(&shared) && shared.confirmed(), "{name}：吊销那一条到了");
        } else {
            assert!(shared.handshake_hold(), "{name}：吊销那一条到了仍拦");
            feed(&shared, &net.entries, local + 1, local + 15);
            assert!(shared.handshake_hold(), "{name}：名册再长 15 条仍拦");
            feed(&shared, &net.entries, local + 15, local + 16);
            assert!(open(&shared) && shared.confirmed(), "{name}：名册再长 16 条解除");
        }
    }
}

/// 从没在某个名册头上追平过（没有高水位挡着）的名册遇到 Hub 回滚，影子重放到 Hub 报的旧头时 `roster_state()`
/// 照样报 `CaughtUp`（原有行为，宿主照追平处理），但 `confirmed()` 要等重放追上本端已有的条数，这之前 `handshake_hold()`
/// 为真（和等满放弃走同一个「只拦握手」，`new` 握手拒、`resume` 握手按 10 分钟上限）。两种入口：
/// - welcome 报 5 条、本端应用了 3 条（落后、没记高水位），重连 welcome 报 2 条，重放 2 条；
/// - Hub 报的名册头先后两次下降：报 5 条、应用 3 条，下一次报 3 条（追平，但 welcome 不记高水位），再下一次报 2 条。
///
/// 另外 welcome 报 0 条时重连当场就是这样。修之前三处都当场确认，Link 的 `resume` 计时被清零，`new` 也照常放行。
#[test]
fn rollback_without_high_water_not_confirmed_until_replay_catches_up() {
    let mut net = Net::new();
    for cid in ["node-c", "node-d"] {
        net.add(Identity::generate(cid).unwrap().member(Kind::Node));
    }
    let cases: [(&str, &[i64], i64); 3] =
        [("报 5、再报 2", &[5], 2), ("先后两次下降：报 5、报 3、再报 2", &[5, 3], 2), ("报 5、再报 0", &[5], 0)];
    for (name, before, after) in cases {
        let shared = net.shared(None);
        for (s, h) in before.iter().enumerate() {
            shared.on_hub_event(&welcome(s as u64 + 1, *h)).unwrap();
            shared.on_hub_event(&HubLinkEvent::Up { session: s as u64 + 1 }).unwrap();
            if s == 0 {
                feed(&shared, &net.entries, 0, 3);
                assert_eq!(shared.roster_state(), RosterState::Behind, "{name}：Hub 报 5 条，本端 3 条");
            }
        }
        assert_eq!(shared.high_water(), None, "{name}：没有高水位");
        // Hub 回滚到旧备份，重连
        let s = before.len() as u64;
        shared.on_hub_event(&HubLinkEvent::Down { session: s }).unwrap();
        shared.on_hub_event(&welcome(s + 1, after)).unwrap();
        shared.on_hub_event(&HubLinkEvent::Up { session: s + 1 }).unwrap();
        feed(&shared, &net.entries, 0, after as usize);
        assert_eq!(shared.roster_state(), RosterState::CaughtUp, "{name}：原有行为，重放到 Hub 报的旧头就追平");
        assert!(!shared.confirmed(), "{name}：重放还没追上本端已有的 3 条就确认了");
        assert!(shared.handshake_hold(), "{name}：重放还没追上本端，握手按落后");
        assert_eq!(shared.head().map(|h| h.n), Some(2), "{name}：本端已应用的条目还在");
        // Hub 补回本端已有的那几条：重放追上本端，确认
        feed(&shared, &net.entries, after as usize, 3);
        assert_eq!(shared.roster_state(), RosterState::CaughtUp, "{name}");
        assert!(!shared.handshake_hold(), "{name}");
        assert!(shared.confirmed(), "{name}：重放追上本端已有的条数");
    }
}

// ═════════════ 同一个名册头重报、名册头被满足以后、事实核查 ═════════════

/// 事实核查：诚实 device 报的名册头只来自 Hub 推来、本端已生效的条目。两台 device（mac、lap）在同一个
/// 基准上同时提案，Hub 先排其中一台的，另一台的排在后面（不生效）：
/// - 提案以后、Hub 推来之前，两台的名册头都没动（提案不先应用到本地）；
/// - 落选那台按 `LostRace` 判，两台的名册头都和 Hub 采纳的历史一样；
/// - 落选那台此后报的名册头：经 Link 握手入口（`SharedRoster::head` 交给对方 `note_peer_head`）对方核对是 `Known`，经信封
///   （`seal` 取的名册头）对方照常交付，都不冻结。
///
/// 两种先后、PAR1 和 PAR2 各一遍。这说明「名册头和本端同一位置的哈希不一致就冻结」不会在正常的提案竞争里误冻结。
#[test]
fn race_loser_reports_only_hub_adopted_heads() {
    for (par2, mac_wins) in [(false, true), (false, false), (true, true), (true, false)] {
        let mut net = Net::with_format(par2);
        let w = format!("{} mac 先赢={mac_wins}", net.fmt());
        let lap = Identity::generate("lap").unwrap();
        let _ = net.add(lap.member(Kind::Device));
        let local = net.entries.len();
        let base = net.truth.head().unwrap();
        let (sm, sl) = (net.shared(None), net.shared(None));
        connected(&sm, &net.entries, true);
        connected(&sl, &net.entries, true);
        assert_eq!(sm.with_roster(Roster::is_par2).unwrap(), par2, "{w}");
        let mac = net.member(&net.dev, &sm, Box::new(MemStore::new()));
        let lp = net.member(&lap, &sl, Box::new(MemStore::new()));
        let pm = mac.propose_add_by_me(Identity::generate("node-c").unwrap().member(Kind::Node)).unwrap();
        let pl = lp.propose_add_by_me(Identity::generate("node-d").unwrap().member(Kind::Node)).unwrap();
        assert_eq!(Entry::parse(pm.body()).unwrap().is_par2(), par2, "{w}");
        assert_eq!((sm.head(), sl.head()), (Some(base), Some(base)), "{w}：提案就把名册头往前算了");
        let (win, lose) = if mac_wins { (&pm, &pl) } else { (&pl, &pm) };
        let _ = net.push(win.entry.clone());
        let adopted = net.truth.head().unwrap();
        for (seq, p) in [(local + 1, win), (local + 2, lose)] {
            for m in [&mac, &lp] {
                let h = m.handle(&inc(DEFAULT_ROSTER_CONV, seq as i64, "mac", p.body()));
                assert!(matches!(h, Handled::Consumed), "{w}：名册消息 seq={seq}");
            }
        }
        let (loser, loser_cid, loser_id, loser_shared, other_shared) =
            if mac_wins { (&lp, "lap", &lap, &sl, &sm) } else { (&mac, "mac", &net.dev, &sm, &sl) };
        assert_eq!(loser.proposal_status(&lose.hash()), ProposalStatus::LostRace, "{w}");
        assert_eq!((sm.head(), sl.head()), (Some(adopted), Some(adopted)), "{w}：名册头和 Hub 采纳的不一样");
        let reported = loser_shared.head().unwrap();
        assert_eq!(other_shared.note_peer_head(&loser_id.fpr(), reported).unwrap(), Some(HeadStatus::Known), "{w}");
        let node = net.member(&net.a, other_shared, Box::new(MemStore::new()));
        let conv = net.node_conv();
        let env = loser.seal(&conv, Class::Data, b"x").unwrap();
        let got = node.handle(&inc(&conv, 1, loser_cid, &env));
        assert!(matches!(got, Handled::Deliver(_)), "{w}：落选那台的信封没交付");
        assert!(sm.frozen().is_none() && sl.frozen().is_none(), "{w}：正常竞争冻结了");
        assert!(open(other_shared) && other_shared.confirmed(), "{w}");
    }
}

/// 一步以后 Link 握手闸门读的三样：`roster_state()`、`handshake_hold()`、`confirmed()`。
fn snap(s: &SharedRoster) -> (RosterState, bool, bool) {
    (s.roster_state(), s.handshake_hold(), s.confirmed())
}

const BEHIND: (RosterState, bool, bool) = (RosterState::Behind, false, false);
const HOLD: (RosterState, bool, bool) = (RosterState::CaughtUp, true, false);
const OPEN: (RosterState, bool, bool) = (RosterState::CaughtUp, false, true);
/// 比 `ROSTER_WAIT` 多 1 秒。
const WAIT: Duration = Duration::from_secs(ROSTER_WAIT.as_secs() + 1);

/// 「记下时不分连没连着都封顶」回归用例的起点：连着 home、名册是前 `local` 条，名册会话里另有 `junk` 条不生效的消息（重复送的 node-a，`RosterSkip`，
/// 和落选、重复的提案一样推高已读到的 seq），Hub 老实报 `last_seq = local + junk`。之后的条目接着 seq 往下排（[`grow_after`]）。
fn with_junk(net: &Net, local: usize, junk: i64) -> Arc<SharedRoster> {
    let shared = net.shared(None);
    up(&shared, 1, local as i64 + junk);
    feed(&shared, &net.entries, 0, local);
    for k in 0..junk {
        shared.handle_roster(&inc(DEFAULT_ROSTER_CONV, local as i64 + 1 + k, "mac", net.entries[1].bytes())).unwrap();
    }
    assert_eq!(shared.hub_roster_len(), Some(local as i64 + junk));
    assert_eq!(shared.with_roster(Roster::is_par2).unwrap(), net.par2);
    assert!(shared.confirmed() && !shared.handshake_hold(), "{}：起点，{junk} 条不生效的消息以后追平", net.fmt());
    shared
}

/// [`with_junk`] 以后名册长到 `to` 条（名册会话的 seq 接着 `junk` 条不生效的消息往下排）。
fn grow_after(shared: &SharedRoster, entries: &[Entry], junk: i64, from: usize, to: usize) {
    for (i, e) in entries.iter().enumerate().take(to).skip(from) {
        shared.handle_roster(&inc(DEFAULT_ROSTER_CONV, i as i64 + 1 + junk, "mac", e.bytes())).unwrap();
    }
}

/// 基准有余量时（名册会话里有 30 条不生效的消息，Hub 老实报本端 + 30 条），device 连着 home
/// 报 `n = 本端 + 40`，按基准 `max(33, 33, 3) + 16 = 49` 不离谱。记下时声称的条数就按「本端 + 16」封顶（不分连没连着）：
/// - 先落后，等满放弃以后拦握手；同一个名册头经握手入口再报 3 次、经信封第 6 步再投一封，都不重新落后（修之前每次都重新
///   `Behind` 2 分钟：放弃时存的是封顶以后的 19 条，连着时再报拿没封顶的 44 条去比）；
/// - 没有新报头时，名册从放弃那一刻再长 15 条仍拦，第 16 条到了解除、确认；
/// - 按次计的代价（和一个 16 条以内的假名册头反复报一样）：名册长了以后经握手再报同一个，按新的「本端 + 16」再等一轮，
///   放弃以后拦到名册再长 16 条为止，不会更久。「名册再长 16 条以后再报仍放行」照这个口径不成立，是
///   有意的。
///
/// PAR1、PAR2 各一遍。
#[test]
fn far_head_rereported_after_give_up_does_not_rewait() {
    for par2 in [false, true] {
        let mut net = Net::with_format(par2);
        let local = net.entries.len();
        net.grow(32);
        let fmt = net.fmt();
        let junk = 30i64;
        let shared = with_junk(&net, local, junk);
        let node = net.member(&net.a, &shared, Box::new(MemStore::new()));
        let dev = net.dev.fpr();
        let far = Head { n: local as u32 + 40, h: [7; 32] };
        assert_eq!(shared.note_peer_head(&dev, far).unwrap(), Some(HeadStatus::Ahead), "{fmt}：按基准 49 不离谱");
        assert_eq!(snap(&shared), BEHIND, "{fmt}");
        net.clk.advance(WAIT);
        assert_eq!(snap(&shared), HOLD, "{fmt}：放弃");
        for i in 1..=3 {
            assert_eq!(shared.note_peer_head(&dev, far).unwrap(), Some(HeadStatus::Ahead), "{fmt}");
            assert_eq!(snap(&shared), HOLD, "{fmt}：第 {i} 次再报同一个名册头，重新等了");
            net.clk.advance(WAIT);
            assert_eq!(snap(&shared), HOLD, "{fmt}：第 {i} 次再报以后又等满");
        }
        let (env, conv) = (sealed_with_head(&net, far), net.node_conv());
        assert_eq!(node.handle(&inc(&conv, 1, "mac", &env)), Handled::Retry, "{fmt}：信封第 6 步等名册");
        assert_eq!(snap(&shared), HOLD, "{fmt}：信封带着同一个名册头再来，重新等了");
        grow_after(&shared, &net.entries, junk, local, local + 15);
        assert_eq!(snap(&shared), HOLD, "{fmt}：名册从放弃那一刻再长 15 条");
        grow_after(&shared, &net.entries, junk, local + 15, local + 16);
        assert_eq!(snap(&shared), OPEN, "{fmt}：没有新报头，名册长到放弃时记下的 19 条就解除");
        // 按次计的代价：名册长了，再报同一个按新的「本端 + 16」= 35 条再等一轮，放弃以后拦到 35 条
        let grown = local + 16;
        assert_eq!(shared.note_peer_head(&dev, far).unwrap(), Some(HeadStatus::Ahead), "{fmt}");
        assert_eq!(snap(&shared), BEHIND, "{fmt}：名册长了以后再报，再等一轮");
        net.clk.advance(WAIT);
        assert_eq!(snap(&shared), HOLD, "{fmt}：再放弃");
        grow_after(&shared, &net.entries, junk, grown, grown + 15);
        assert_eq!(snap(&shared), HOLD, "{fmt}：从第二次放弃再长 15 条");
        grow_after(&shared, &net.entries, junk, grown + 15, grown + 16);
        assert_eq!(snap(&shared), OPEN, "{fmt}：从第二次放弃再长 16 条解除");
    }
}

/// 「记下时封顶」的对照：名册会话里没有不生效的消息时（基准就是本端 3 条），`n = 本端 + 40` 按离谱不理、状态不动；
/// 16 条以内的假名册头（`n = 本端 + 15`）放弃以后再报不重新等。说明这条规则起作用的前提是「基准 ≥ 本端 + 16」。PAR1、PAR2 各一遍。
#[test]
fn far_head_without_seq_slack_is_bogus() {
    for par2 in [false, true] {
        let net = Net::with_format(par2);
        let fmt = net.fmt();
        let local = net.entries.len();
        let shared = net.shared(None);
        connected(&shared, &net.entries, true);
        assert_eq!(shared.with_roster(Roster::is_par2).unwrap(), par2);
        let dev = net.dev.fpr();
        let far = Head { n: local as u32 + 40, h: [7; 32] };
        assert_eq!(shared.note_peer_head(&dev, far).unwrap(), None, "{fmt}：离谱的不理");
        assert_eq!(snap(&shared), OPEN, "{fmt}");
        let fake = Head { n: local as u32 + 15, h: [7; 32] };
        assert_eq!(shared.note_peer_head(&dev, fake).unwrap(), Some(HeadStatus::Ahead), "{fmt}");
        assert_eq!(snap(&shared), BEHIND, "{fmt}");
        net.clk.advance(WAIT);
        assert_eq!(snap(&shared), HOLD, "{fmt}：放弃");
        assert_eq!(shared.note_peer_head(&dev, fake).unwrap(), Some(HeadStatus::Ahead), "{fmt}");
        assert_eq!(snap(&shared), HOLD, "{fmt}：16 条以内的假名册头放弃以后再报，重新等了");
    }
}

/// 名册头被真条目满足以后 `ahead_n` 清零。不清的话，过很久来一次 `CursorAhead` 开影子重放，
/// 按很久以前报头的时刻当场判放弃，误报 `RosterWithheld`（实测 `want: 4, have: 0`）。状态上看不出差别（影子重放期间本来
/// 就落后、握手也拦，重放完一样放行），所以断言事件：`CursorAhead` 以后到重放完都没有 `RosterWithheld`。有、没有高水位各一遍。
#[test]
fn satisfied_head_not_given_up_on_later_resync() {
    for high in [true, false] {
        let mut net = Net::new();
        let local = net.entries.len();
        let _ = net.add(Identity::generate("node-c").unwrap().member(Kind::Node));
        let head = net.truth.head().unwrap();
        let (shared, log) = net.shared_logged();
        connected(&shared, &net.entries[..local], high);
        assert_eq!(shared.note_peer_head(&net.dev.fpr(), head).unwrap(), Some(HeadStatus::Ahead));
        assert_eq!(snap(&shared), BEHIND, "高水位={high}");
        feed(&shared, &net.entries, local, local + 1);
        assert_eq!(snap(&shared), OPEN, "高水位={high}：名册头被真条目满足");
        net.clk.advance(Duration::from_secs(3600));
        shared.on_hub_event(&HubLinkEvent::CursorAhead { conv: DEFAULT_ROSTER_CONV.to_owned() }).unwrap();
        assert!(shared.handshake_hold() && !shared.confirmed(), "高水位={high}：影子重放期间");
        feed(&shared, &net.entries, 0, local + 1);
        assert_eq!(snap(&shared), OPEN, "高水位={high}：重放完");
        let withheld: Vec<_> = log.lock().unwrap().iter().filter(|e| matches!(e, Event::RosterWithheld { .. })).cloned().collect();
        assert!(withheld.is_empty(), "高水位={high}：已经满足的名册头在影子重放时被当成放弃 {withheld:?}");
    }
}

/// 测试缺口（「`begin_resync` 清 `withheld_n`」的变异以前只有枚举抓得到）：放弃 → `CursorAhead` → 重放完，放弃过的名册头仍拦握手
/// （`begin_resync` 不清 `withheld_n`）。Hub 扣着吊销 node-b 的那一条（本端 + 1）：重放到一半、重放完、拨过 1 天都拦，
/// 那一条到了才解除。有、没有高水位各一遍。
#[test]
fn withheld_head_survives_cursor_ahead_replay() {
    for high in [true, false] {
        let mut net = Net::new();
        let local = net.entries.len();
        let _ = net.revoke(net.b.fpr());
        let truth = net.truth.head().unwrap();
        let shared = net.shared(None);
        connected(&shared, &net.entries[..local], high);
        assert_eq!(shared.note_peer_head(&net.dev.fpr(), truth).unwrap(), Some(HeadStatus::Ahead));
        net.clk.advance(WAIT);
        assert_eq!(snap(&shared), HOLD, "高水位={high}：放弃");
        shared.on_hub_event(&HubLinkEvent::CursorAhead { conv: DEFAULT_ROSTER_CONV.to_owned() }).unwrap();
        feed(&shared, &net.entries, 0, 2);
        assert!(shared.handshake_hold() && !shared.confirmed(), "高水位={high}：重放到一半");
        feed(&shared, &net.entries, 2, local);
        assert_eq!(snap(&shared), HOLD, "高水位={high}：重放完，CursorAhead 清掉了放弃过的名册头");
        net.clk.advance(Duration::from_secs(86_400));
        assert_eq!(snap(&shared), HOLD, "高水位={high}：拨过 1 天");
        assert!(shared.active_member_by_cid("node-b").is_some());
        feed(&shared, &net.entries, local, local + 1);
        assert_eq!(snap(&shared), OPEN, "高水位={high}：那一条到了");
        assert!(shared.active_member_by_cid("node-b").is_none());
    }
}

// ═════════════ 名册喂入方退出或卡住 ═════════════

/// 拿过喂入方存活凭据的网，凭据全没了（收件循环退出、panic、被 abort 时随 future 一起丢掉）当场 `HomeUnreachable`，
/// `changes()` 当场动、状态变化回调当场调；和 home 失联同一处理（发给本机节点的动作类拒收，数据类照常）；
/// Hub 的 welcome 拉不回追平；新的凭据回来恢复底层状态。没拿过凭据的网照旧。
#[test]
fn feeder_exit_is_home_unreachable_at_once() {
    let net = Net::new();
    let shared = net.shared(None);
    net.catch_up(&shared);
    let member = net.member(&net.a, &shared, Box::new(MemStore::new()));
    let dev = net.member(&net.dev, &shared, Box::new(MemStore::new()));
    let wakes = Arc::new(AtomicU64::new(0));
    let w = wakes.clone();
    shared.add_change_listener(Arc::new(move || {
        w.fetch_add(1, Ordering::SeqCst);
        true
    }));
    assert_eq!(shared.feeder_idle(), None, "没拿过凭据");
    assert_eq!(shared.roster_state(), RosterState::CaughtUp, "没拿过凭据的网照旧");

    // 两份凭据：丢一份还在，全丢了当场 HomeUnreachable
    let g1 = shared.feeder_guard().unwrap();
    let g2 = shared.feeder_guard().unwrap();
    assert_eq!(shared.roster_state(), RosterState::CaughtUp);
    drop(g1);
    assert_eq!(shared.roster_state(), RosterState::CaughtUp, "还有一份凭据");
    let (ch, wk) = (shared.changes(), wakes.load(Ordering::SeqCst));
    drop(g2);
    assert!(shared.changes() > ch, "喂入方退出 changes() 要当场动");
    assert!(wakes.load(Ordering::SeqCst) > wk, "喂入方退出要当场通知（不等 Link 的每秒检查）");
    assert_eq!(shared.roster_state(), RosterState::HomeUnreachable, "喂入方退出了还报追平");
    assert!(shared.is_home_unreachable());
    let act = dev.seal("n/node-a/cmd", Class::Action, b"run").unwrap();
    assert!(!matches!(member.handle(&inc("n/node-a/cmd", 1, "mac", &act)), Handled::Deliver(_)), "喂入方停了还交付动作");
    assert_eq!(member.stats().unwrap().rejected(RejectReason::HomeUnreachable), 1);
    let data = dev.seal("n/node-a/cmd", Class::Data, b"hi").unwrap();
    assert!(matches!(member.handle(&inc("n/node-a/cmd", 2, "mac", &data)), Handled::Deliver(m) if m.body == b"hi"), "数据类照常");
    // Hub 连接不归收件循环管（节点守护进程的连接事件泵），照样送 welcome：拉不回追平（以前重连的 welcome 会把失联计时清掉，一直报追平）
    shared.on_welcome(Some(net.seq_of_last())).unwrap();
    assert_eq!(shared.roster_state(), RosterState::HomeUnreachable, "喂入方停了，welcome 不能把状态拉回追平");

    // 新的喂入方起来：恢复
    let g3 = shared.feeder_guard().unwrap();
    assert_eq!(shared.roster_state(), RosterState::CaughtUp);
    assert!(member.seal("n/node-a/out", Class::Data, b"x").is_ok());
    drop(g3);

    // 收件循环 panic：凭据随栈展开归还
    let (tx, rx) = mpsc::channel();
    let sh = shared.clone();
    let t = std::thread::spawn(move || {
        let _g = sh.feeder_guard().unwrap();
        let _ = tx.send(sh.roster_state());
        panic!("收件循环 panic（测试）");
    });
    assert_eq!(rx.recv().unwrap(), RosterState::CaughtUp);
    assert!(t.join().is_err());
    assert_eq!(shared.roster_state(), RosterState::HomeUnreachable, "收件循环 panic 了还报追平");
    assert!(!shared.is_poisoned(), "喂入方 panic 不毒化名册");

    // 冻结永远优先
    let dev_fpr = net.dev.fpr();
    let _g = shared.feeder_guard().unwrap();
    shared.note_peer_head(&dev_fpr, Head { n: 1, h: [7; 32] }).unwrap();
    assert_eq!(shared.roster_state(), RosterState::Frozen);
}

/// 喂入方没退出、但卡住了（比如堵在落盘里）：超过阈值没 `beat` 就 `HomeUnreachable`，再推进一次当场恢复。
/// 阈值按单调钟算，注入的墙钟往前拨不算卡住。
#[test]
fn feeder_stall_is_home_unreachable() {
    let net = Net::new();
    let shared = net.shared(None);
    net.catch_up(&shared);
    let g = shared.feeder_guard().unwrap();
    net.clk.advance(Duration::from_secs(3600));
    assert_eq!(shared.roster_state(), RosterState::CaughtUp, "墙钟往前拨不算卡住");
    assert_eq!(FEEDER_STALL_AFTER, Duration::from_secs(5));

    shared.set_feeder_stall_after(Duration::from_millis(50)).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    let ch = shared.changes();
    assert_eq!(shared.roster_state(), RosterState::HomeUnreachable, "喂入方 200ms 没推进（阈值 50ms）还报追平");
    assert!(shared.changes() > ch, "判出卡住要递增 changes()");
    assert!(shared.feeder_idle().unwrap() >= Duration::from_millis(200));

    shared.set_feeder_stall_after(FEEDER_STALL_AFTER).unwrap();
    g.beat().unwrap();
    assert_eq!(shared.roster_state(), RosterState::CaughtUp, "推进了就恢复");
    assert!(shared.feeder_idle().unwrap() < FEEDER_STALL_AFTER);
}

/// 收件循环（`Inbox`）和连接事件泵（`LinkEvents`）分开记存活和进度，拿过凭据的角色里任何一个停了都报
/// `HomeUnreachable`：一个还活着、还在报进度，替不了另一个。合在一起记的话，节点守护进程的连接事件泵空闲时的定时进度会把收件泵
/// 的退出、卡住盖住（喂入方存活检查等于白做），反过来也一样。
#[test]
fn feeder_roles_are_independent() {
    let net = Net::new();
    let shared = net.shared(None);
    net.catch_up(&shared);
    let inbox = shared.feeder_guard().unwrap();
    let events = shared.link_events_guard().unwrap();
    assert_eq!((inbox.role(), events.role()), (FeederRole::Inbox, FeederRole::LinkEvents));
    assert_eq!(shared.roster_state(), RosterState::CaughtUp);

    // 收件循环退出：连接事件泵还在，照样当场 HomeUnreachable
    drop(inbox);
    assert_eq!(shared.roster_state(), RosterState::HomeUnreachable, "收件循环退出被连接事件泵的凭据盖住了");
    let inbox = shared.feeder_guard().unwrap();
    assert_eq!(shared.roster_state(), RosterState::CaughtUp);
    // 连接事件泵退出：收件循环还在，也当场 HomeUnreachable
    drop(events);
    assert_eq!(shared.roster_state(), RosterState::HomeUnreachable, "连接事件泵退出被收件循环的凭据盖住了");
    let events = shared.link_events_guard().unwrap();
    assert_eq!(shared.roster_state(), RosterState::CaughtUp);

    // 进度也分开记：两个都超过阈值没推进，只有连接事件泵报了进度，收件循环仍算卡住
    shared.set_feeder_stall_after(Duration::from_millis(50)).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    events.beat().unwrap();
    assert_eq!(shared.roster_state(), RosterState::HomeUnreachable, "收件循环卡住被连接事件泵的进度盖住了");
    assert!(shared.feeder_idle().unwrap() >= Duration::from_millis(100), "诊断报最久没推进的那个");
    shared.set_feeder_stall_after(FEEDER_STALL_AFTER).unwrap();
    inbox.beat().unwrap();
    assert_eq!(shared.roster_state(), RosterState::CaughtUp);
}

/// 一份共享名册同一时刻只有一个连接事件喂入方（会话号是各个 pa-client 自己从 1 编的）。第二个拿不到
/// （`FeederTaken`），名册和原来那个都不受影响（不冻结、照常追平）；原来那个没了以后可以再拿。收件循环不受这条限制。
#[test]
fn second_link_events_feeder_refused() {
    let net = Net::new();
    let shared = net.shared(None);
    net.catch_up(&shared);
    let first = shared.link_events_guard().unwrap();
    assert!(matches!(shared.link_events_guard(), Err(Error::FeederTaken)), "第二条连接也拿到了");
    assert_eq!(shared.roster_state(), RosterState::CaughtUp, "拒掉第二个不影响名册");
    first.beat().unwrap();
    let _a = shared.feeder_guard().unwrap();
    let _b = shared.feeder_guard().unwrap();
    drop(first);
    let again = shared.link_events_guard().unwrap();
    assert_eq!(shared.roster_state(), RosterState::CaughtUp);
    drop(again);
}

// ═════════════ fail-closed 路径的测试缺口 ═════════════

/// 放开以后每次落盘都 panic 的 `state.json`。
struct PanicStateStore(Arc<AtomicBool>);

impl StateStore for PanicStateStore {
    fn save(&mut self, _: &[u8]) -> io::Result<()> {
        if self.0.load(Ordering::SeqCst) {
            panic!("state.json 落盘 panic（测试注入）");
        }
        Ok(())
    }
}

/// `state.json` 落盘在名册状态锁外，`seal`（`seal_commit`）、业务信封（`finish_envelope`）落盘时
/// panic，仍要让共享名册中毒（全局 fail-closed，`docs/specs/e2e.md` §5.2 第 3 条）：名册报 `Frozen`，同一个共享名册上别的
/// 身份 `seal` 报 `Poisoned`。只毒化本身份的锁不够。以前没有测试：去掉这两处 `poison_on_panic` 没有测试会挂。
#[test]
fn state_save_panic_poisons_shared_roster() {
    for path in ["seal", "envelope"] {
        let net = Net::new();
        let shared = net.shared(None);
        net.catch_up(&shared);
        let armed = Arc::new(AtomicBool::new(false));
        let node = net.member(&net.a, &shared, Box::new(PanicStateStore(armed.clone())));
        let dev = net.member(&net.dev, &shared, Box::new(MemStore::new()));
        let env = dev.seal("n/node-a/cmd", Class::Data, b"hello").unwrap();
        armed.store(true, Ordering::SeqCst);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if path == "seal" {
                let _ = node.seal("n/node-a/out", Class::Data, b"x");
            } else {
                let _ = node.handle(&inc("n/node-a/cmd", 1, "mac", &env));
            }
        }));
        assert!(r.is_err(), "{path}：落盘的 panic 要传出来");
        assert!(shared.is_poisoned(), "{path}：共享名册要中毒");
        assert_eq!(shared.roster_state(), RosterState::Frozen, "{path}");
        // 锁中毒时 handshake_hold 为真（fail-closed）、没确认
        assert!(shared.handshake_hold(), "{path}：锁中毒以后 handshake_hold 报 false");
        assert!(!shared.confirmed(), "{path}");
        assert!(matches!(dev.seal("n/node-a/cmd", Class::Data, b"y"), Err(Error::Poisoned)), "{path}：同机别的身份也拒");
    }
}

/// `roster_high.json` 写失败，高水位不前进（不提交到防回滚集合），条目本身
/// 照常生效；写恢复以后下一条照常推进。
#[test]
fn high_water_write_failure_does_not_advance() {
    let mut net = Net::new();
    let hw = MemHighWaterStore::new();
    let shared = net.shared(Some(Box::new(hw.clone())));
    net.catch_up(&shared);
    let before = shared.high_water();
    assert!(before.is_some() && before == shared.head() && hw.get() == before, "起点：高水位跟到了名册头");
    let saves = hw.saves();

    hw.set_fail(true);
    let c = Identity::generate("node-c").unwrap();
    let e = net.add(c.member(Kind::Node));
    shared.handle_roster(&inc(DEFAULT_ROSTER_CONV, net.seq_of_last(), "mac", e.bytes())).unwrap();
    assert_ne!(shared.head(), before, "条目照常生效");
    assert_eq!(shared.high_water(), before, "写失败，高水位不前进");
    assert_eq!((hw.get(), hw.saves()), (before, saves), "文件里也没变");

    hw.set_fail(false);
    let d = Identity::generate("node-d").unwrap();
    let e = net.add(d.member(Kind::Node));
    shared.handle_roster(&inc(DEFAULT_ROSTER_CONV, net.seq_of_last(), "mac", e.bytes())).unwrap();
    assert!(shared.head().is_some() && shared.high_water() == shared.head() && hw.get() == shared.head(), "写恢复以后照常推进");
}

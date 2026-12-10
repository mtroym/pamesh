//! 信箱连接事件按会话号喂共享名册。
//!
//! 每种先后都断言两个时刻：当场，以及把时钟拨过失联阈值（`HOME_UNREACHABLE_AFTER`）以后。同一串事件还记进 `HubLinkLog`、
//! 补喂给另一份共享名册（宿主后挂的名册、配对状态机建好名册时都靠它），两个时刻的状态都要和直接喂的一样。
//!
//! 起点：本地有 3 条（创世、`node-a`、`node-b`）。「Hub 多一条」的场景 Hub 上还有第 4 条（吊销 `node-b`），本地没收到，
//! 新会话的 welcome 报 4。

#![allow(clippy::unwrap_used)]

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use pa_e2e::HubLinkEvent::{AllFailed, Down, Up};
use pa_e2e::RosterState::{Behind, CaughtUp, HomeUnreachable};
use pa_e2e::*;

const T0_MS: i64 = 1_796_000_000_000;

#[derive(Clone)]
struct FakeClock(Arc<AtomicU64>);

impl FakeClock {
    fn advance(&self, d: Duration) {
        self.0.fetch_add(d.as_secs(), Ordering::SeqCst);
    }
    fn clock(&self) -> Clock {
        let off = self.0.clone();
        Arc::new(move || UNIX_EPOCH + Duration::from_millis(T0_MS as u64) + Duration::from_secs(off.load(Ordering::SeqCst)))
    }
}

struct Net {
    dev: Identity,
    b: Identity,
    truth: Roster,
    entries: Vec<Entry>,
    clk: FakeClock,
}

impl Net {
    fn new() -> Net {
        let clk = FakeClock(Arc::new(AtomicU64::new(0)));
        let dev = Identity::generate("mac").unwrap();
        let a = Identity::generate("node-a").unwrap();
        let b = Identity::generate("node-b").unwrap();
        let g0 = Entry::genesis(&dev, &RecoveryKey::generate(), T0_MS);
        let mut truth = Roster::new(g0.hash());
        truth.apply(g0.bytes()).unwrap();
        let mut n = Net { dev, b, truth, entries: vec![g0], clk };
        for m in [a.member(Kind::Node), n.b.member(Kind::Node)] {
            let e = n.truth.new_add(&n.dev, m, T0_MS).unwrap();
            n.push(e);
        }
        n
    }

    fn push(&mut self, e: Entry) {
        self.truth.apply(e.bytes()).unwrap();
        self.entries.push(e);
    }

    /// Hub 上多一条（吊销 `node-b`），本地不喂。
    fn hub_has_more(&mut self) {
        let e = self.truth.new_revoke(&self.dev, self.b.fpr(), false, T0_MS).unwrap();
        self.push(e);
    }

    /// 一份共享名册，喂了前 3 条。
    fn shared(&self) -> Arc<SharedRoster> {
        let cfg = SharedRosterConfig { clock: self.clk.clock(), ..SharedRosterConfig::default() };
        let sh = Arc::new(SharedRoster::new(NetGenesis(self.entries[0].hash()), cfg).unwrap());
        for (i, e) in self.entries.iter().take(3).enumerate() {
            let m = Incoming { conv: DEFAULT_ROSTER_CONV, seq: i as i64 + 1, cseq: i as i64 + 1, from: "mac", body: e.bytes() };
            sh.handle_roster(&m).unwrap();
        }
        sh
    }
}

fn w(session: u64, head: i64) -> HubLinkEvent {
    HubLinkEvent::Welcome { session, heads: Some([(DEFAULT_ROSTER_CONV.to_owned(), head)].into_iter().collect()) }
}

fn up(session: u64) -> HubLinkEvent {
    Up { session }
}

fn down(session: u64) -> HubLinkEvent {
    Down { session }
}

/// 直接喂一份、记进 `HubLinkLog` 再补喂另一份，当场和过了失联阈值各比一次。返回直接喂的那份（接着喂后续事件用）。
fn check(name: &str, more: bool, evs: &[HubLinkEvent], now: RosterState, later: RosterState) {
    let mut net = Net::new();
    if more {
        net.hub_has_more();
    }
    let direct = net.shared();
    let replayed = net.shared();
    let mut log = HubLinkLog::new();
    for e in evs {
        direct.on_hub_event(e).unwrap();
        log.record(e);
    }
    for e in log.replay() {
        replayed.on_hub_event(&e).unwrap();
    }
    assert_eq!(direct.roster_state(), now, "{name}：当场");
    assert_eq!(replayed.roster_state(), now, "{name}：补喂的，当场");
    net.clk.advance(HOME_UNREACHABLE_AFTER);
    assert_eq!(direct.roster_state(), later, "{name}：过了失联阈值");
    assert_eq!(replayed.roster_state(), later, "{name}：补喂的，过了失联阈值");
}

/// 正常的先后：首连、重连、切换（先连新再关旧，旧会话的 `Down` 在新 `Up` 之后）、failover（旧 `Down` 夹在新 welcome 和
/// 新 `Up` 之间）、旧会话的 `Down` 晚到再下一次 `Up` 之后，当场和过了阈值都是追平。
/// 修之前：宿主（比如 linkprobe）的 failover 报 `Behind`；不按会话过滤的宿主切换以后旧 `Down`
/// 当断线，过了阈值报 `HomeUnreachable`。
#[test]
fn normal_orders_stay_caught_up() {
    let start = [w(1, 3), up(1)];
    let cases: [(&str, Vec<HubLinkEvent>); 5] = [
        ("首连", vec![]),
        ("正常重连", vec![down(1), w(2, 3), up(2)]),
        ("切换：新 welcome、新 Up、旧 Down", vec![w(2, 3), up(2), down(1)]),
        ("failover：新 welcome、旧 Down、新 Up", vec![w(2, 3), down(1), up(2)]),
        ("旧 Down 晚到下一次 Up 之后", vec![w(2, 3), up(2), w(3, 3), up(3), down(2), down(1)]),
    ];
    for (name, evs) in cases {
        let all: Vec<HubLinkEvent> = start.iter().cloned().chain(evs).collect();
        check(name, false, &all, CaughtUp, CaughtUp);
    }
}

/// 丢了事件（pa-client 积压超过上限时最老的会被丢）：
/// - 丢 welcome（重连、切换各一种）：`Up(2)` 没有 `Welcome(2)`，不按上一段的 welcome 报追平，落后到
///   `Welcome(2)` 来；别的会话的 welcome 不顶替；过了阈值 `HomeUnreachable`；
/// - 丢 `Up`：`Welcome(2)` 报 4 条、本地 3 条，不能按上一段的旧目标（3）报追平：当场落后，过了阈值
///   `HomeUnreachable`；Hub 没多的时候按新 welcome 报的条数是追平，但连接一直当断着，过了阈值 `HomeUnreachable`（可用性的
///   代价，到下一次重连）；
/// - 丢 `Down`：切换里丢了旧 `Down` 没有影响；断了以后重连全失败，`AllFailed` 照样算断线；
/// - 丢了 `Up(s)` 又来 `Down(s)`：`Welcome(s)` 抬过的目标留着，补喂的也一样（修之前补喂
///   忘了这一笔，报 `CaughtUp`）；
/// - 存着的 welcome 超过 8 段、挤掉最老的那段（以前变异检查没抓到的路径）：`w(2, 4)` 没等到 `Up` 就被
///   `w(3, 3)`…`w(10, 3)` 挤掉，它抬过的目标照样留着，补喂的也一样。
#[test]
fn lost_events_fail_closed() {
    let start = [w(1, 3), up(1)];
    let crowd_out: Vec<HubLinkEvent> = std::iter::once(w(2, 4)).chain((3..=10).map(|s| w(s, 3))).collect();
    let cases: [(&str, bool, Vec<HubLinkEvent>, RosterState, RosterState); 12] = [
        ("丢 welcome：重连", false, vec![down(1), up(2)], Behind, HomeUnreachable),
        ("丢 welcome：切换", false, vec![up(2), down(1)], Behind, HomeUnreachable),
        ("丢 welcome：别的会话的 welcome 不顶替", false, vec![down(1), up(2), w(3, 3)], Behind, HomeUnreachable),
        ("丢 Up：重连，Hub 多一条", true, vec![down(1), w(2, 4)], Behind, HomeUnreachable),
        ("丢 Up：切换 / failover，Hub 多一条", true, vec![w(2, 4), down(1)], Behind, HomeUnreachable),
        ("丢 Up：Hub 没多", false, vec![down(1), w(2, 3)], CaughtUp, HomeUnreachable),
        ("丢 Down：切换", false, vec![w(2, 3), up(2)], CaughtUp, CaughtUp),
        ("丢 Down：重连全失败", false, vec![AllFailed], CaughtUp, HomeUnreachable),
        ("丢 Up(2) 又来 Down(2)：断线重连", true, vec![down(1), w(2, 4), down(2)], Behind, HomeUnreachable),
        ("丢 Up(2) 又来 Down(2)，再全失败", true, vec![down(1), w(2, 4), down(2), AllFailed], Behind, HomeUnreachable),
        ("丢 Up(2) 又来 Down(2)：会话 1 一直连着", true, vec![w(2, 4), down(2)], Behind, HomeUnreachable),
        ("存满 8 段挤掉最老的 w(2, 4)：会话 1 一直连着", true, crowd_out, Behind, HomeUnreachable),
    ];
    for (name, more, evs, now, later) in cases {
        let all: Vec<HubLinkEvent> = start.iter().cloned().chain(evs).collect();
        check(name, more, &all, now, later);
    }
}

/// `Up(s)` 没有 `Welcome(s)` 时落后，`Welcome(s)` 一到就追平（不用等下一次重连）；被弃用的拨号报的更低的名册头不会把
/// 目标往下拉。
#[test]
fn welcome_after_up_and_stale_lower_heads() {
    let net = Net::new();
    let sh = net.shared();
    for e in [w(1, 3), up(1), down(1), up(2), w(3, 3)] {
        sh.on_hub_event(&e).unwrap();
    }
    assert_eq!(sh.roster_state(), Behind);
    sh.on_hub_event(&w(2, 3)).unwrap();
    assert_eq!(sh.roster_state(), CaughtUp, "这一段的 welcome 到了");
    sh.on_hub_event(&w(9, 1)).unwrap();
    assert_eq!(sh.roster_state(), CaughtUp, "更低的头只会被忽略");
    let mut net = Net::new();
    net.hub_has_more();
    let sh = net.shared();
    for e in [w(1, 3), up(1), w(9, 4), w(1, 3)] {
        sh.on_hub_event(&e).unwrap();
    }
    assert_eq!(sh.roster_state(), Behind, "当前会话的 welcome 再来一次，别的会话报过的更高的头照样算");
}

/// 重连、failover 时 welcome 和 `Up` 一步生效，状态变化回调里读到的状态一直是追平，中间不出现 `Behind`。
/// 修之前：先报连上（清掉 welcome、通知一次）再报 welcome，回调里读到一次 `Behind`。
#[test]
fn reconnect_and_failover_never_show_behind() {
    for evs in [vec![down(1), w(2, 3), up(2)], vec![w(2, 3), down(1), up(2)]] {
        let net = Net::new();
        let sh = net.shared();
        for e in [w(1, 3), up(1)] {
            sh.on_hub_event(&e).unwrap();
        }
        assert_eq!(sh.roster_state(), CaughtUp);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let busy = Arc::new(AtomicBool::new(false));
        let (weak, seen2, busy2) = (Arc::downgrade(&sh), seen.clone(), busy.clone());
        // 测试里在回调中读状态（模拟 Link 被叫醒后立刻读）；读状态本身可能再触发回调，用 busy 挡掉重入
        sh.add_change_listener(Arc::new(move || {
            if let Some(s) = weak.upgrade()
                && !busy2.swap(true, Ordering::SeqCst)
            {
                seen2.lock().unwrap().push(s.roster_state());
                busy2.store(false, Ordering::SeqCst);
            }
            true
        }));
        for e in &evs {
            sh.on_hub_event(e).unwrap();
        }
        let seen = seen.lock().unwrap().clone();
        assert!(!seen.is_empty(), "{evs:?}：回调没被调过");
        assert!(seen.iter().all(|s| *s == CaughtUp), "{evs:?}：回调里读到 {seen:?}");
        assert_eq!(sh.roster_state(), CaughtUp);
    }
}

/// 配对状态机（这里用自举）建好共享名册之前收到的连接事件记在 `HubLinkLog` 里，建好时按会话号补喂：`Up` 在建好之前到、
/// 在建好之后到、建好之前发生过 failover，最后都能追平、完成自举，当前会话是最后那一段。建好时只有 welcome、还没 `Up`
/// 的，落后到 `Up` 来（这期间不签 `add`，宿主接着喂事件就会等到）。`JoinMachine` 走同一条补喂路径。
#[test]
fn bootstrap_replays_link_events_into_new_roster() {
    use pa_e2e::pairing::{BootstrapConfig, BootstrapMachine};
    let cases: [(&str, Vec<HubLinkEvent>, Vec<HubLinkEvent>, u64); 3] = [
        ("Up 在建好之前", vec![w(1, 3), up(1)], vec![], 1),
        ("Up 在建好之后", vec![w(1, 3)], vec![up(1)], 1),
        ("建好之前 failover", vec![w(1, 3), up(1), w(2, 3), down(1), up(2)], vec![], 2),
    ];
    for (name, before, after, last) in cases {
        let clk = FakeClock(Arc::new(AtomicU64::new(0)));
        let dev = Identity::generate("mac").unwrap();
        let rk = RecoveryKey::generate();
        let g0 = Entry::genesis(&dev, &rk, T0_MS);
        let mut truth = Roster::new(g0.hash());
        truth.apply(g0.bytes()).unwrap();
        let mut entries = vec![g0];
        for cid in ["node-a", "node-b"] {
            let e = truth.new_add(&dev, Identity::generate(cid).unwrap().member(Kind::Node), T0_MS).unwrap();
            truth.apply(e.bytes()).unwrap();
            entries.push(e);
        }
        let cfg = BootstrapConfig { clock: clk.clock(), ..BootstrapConfig::default() };
        let mut boot =
            BootstrapMachine::new(Identity::generate("boot").unwrap(), RecoveryKey::parse_text(&rk.to_text()).unwrap(), cfg).unwrap();
        for e in &before {
            boot.on_hub_event(e).unwrap();
        }
        for (i, e) in entries.iter().enumerate() {
            let m = Incoming { conv: DEFAULT_ROSTER_CONV, seq: i as i64 + 1, cseq: i as i64 + 1, from: "mac", body: e.bytes() };
            assert_eq!(boot.handle(&m), Handled::Consumed, "{name}");
        }
        let mut step = boot.poll_with_pin(|_, _| Ok(())).unwrap();
        let sh = boot.shared_roster().expect("名册条目都到了，共享名册建好").clone();
        if !after.is_empty() {
            assert!(matches!(step, Step::Wait), "{name}：没追平不签 add");
            assert_eq!(sh.roster_state(), Behind, "{name}：建好时只有 welcome，落后到 Up 来");
            for e in &after {
                boot.on_hub_event(e).unwrap();
            }
            step = boot.poll_with_pin(|_, _| Ok(())).unwrap();
        }
        let Step::Publish { body, .. } = step else { panic!("{name}：要签 add") };
        let m = Incoming { conv: DEFAULT_ROSTER_CONV, seq: 4, cseq: 4, from: "boot", body: &body };
        assert_eq!(boot.handle(&m), Handled::Consumed, "{name}");
        assert!(matches!(boot.poll_with_pin(|_, _| Ok(())).unwrap(), Step::Done(_)), "{name}：补喂以后完成自举");
        assert_eq!((sh.roster_state(), sh.hub_session()), (CaughtUp, Some(last)), "{name}");
        clk.advance(HOME_UNREACHABLE_AFTER);
        assert_eq!(sh.roster_state(), CaughtUp, "{name}：过了失联阈值");
    }
}

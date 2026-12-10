//! 热追平泵和共享名册喂入方凭据的接线回归测试：网关的 Link 只看共享名册，泵停了、卡了都要让共享名册自己知道。

#![allow(clippy::unwrap_used)]

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use pa_client::conn::ConnConfig;
use pa_client::mailbox::{Client, Config, Inbox, Msg};
use pa_client::{Path, Token};
use pa_e2e::{
    Entry, Handled, Head, HighWaterStore, Identity, Incoming, MemStore, MemberConfig, MemberSession, RecoveryKey, SharedRoster,
    SharedRosterConfig,
};
use pa_proto::id::{Kind, NetGenesis, RosterState};

use super::{LiveRoster, RosterView, apply_and_beat, log_roster_baseline, note_roster_change, spawn_pump};
use crate::events::{DaemonEvent, DaemonEventBus};
use crate::log_capture::capture_info;

/// 直接喂到 `CaughtUp` 的共享名册和 node 的会话（不连 Hub）。
fn caught_up() -> (Arc<SharedRoster>, Arc<MemberSession>) {
    let (shared, member, _) = caught_up_with_next();
    (shared, member)
}

/// 同 [`caught_up`]，另外给一条还没喂的第 3 条（再加一个 node）。
fn caught_up_with_next() -> (Arc<SharedRoster>, Arc<MemberSession>, Entry) {
    let dev = Identity::generate("dev-pump").unwrap();
    let node = Identity::generate("node-pump").unwrap();
    let rk = RecoveryKey::generate();
    let g0 = Entry::genesis(&dev, &rk, 1_732_800_000_000);
    let mut wire = pa_e2e::Roster::new(g0.hash());
    wire.apply(g0.bytes()).unwrap();
    let e1 = wire.new_add(&dev, node.member(Kind::Node), 1_732_800_000_001).unwrap();
    wire.apply(e1.bytes()).unwrap();
    let other = Identity::generate("node-other").unwrap();
    let e2 = wire.new_add(&dev, other.member(Kind::Node), 1_732_800_000_002).unwrap();
    let shared = Arc::new(SharedRoster::new(NetGenesis(g0.hash()), SharedRosterConfig::default()).unwrap());
    let member = Arc::new(MemberSession::open(node, None, Box::new(MemStore::new()), shared.clone(), MemberConfig::default()).unwrap());
    for (seq, e) in [(1, &g0), (2, &e1)] {
        let inc = Incoming { conv: pa_e2e::DEFAULT_ROSTER_CONV, seq, cseq: seq, from: "dev-pump", body: e.bytes() };
        assert_eq!(member.handle(&inc), Handled::Consumed);
    }
    shared.on_welcome(Some(2)).unwrap();
    assert_eq!(shared.roster_state(), RosterState::CaughtUp);
    (shared, member, e2)
}

/// 高水位落盘：放开闸门以后每次落盘都先报一声「进来了」，再等测试放行。
struct SlowHigh {
    armed: Arc<AtomicBool>,
    entered: Mutex<mpsc::Sender<()>>,
    release: Mutex<mpsc::Receiver<()>>,
}

impl HighWaterStore for SlowHigh {
    fn load(&self) -> io::Result<Option<Head>> {
        Ok(None)
    }
    fn save(&self, _: [u8; 32], _: Head) -> io::Result<()> {
        if self.armed.load(Ordering::SeqCst) {
            let _ = self.entered.lock().unwrap().send(());
            let _ = self.release.lock().unwrap().recv_timeout(Duration::from_secs(30));
        }
        Ok(())
    }
}

/// 一次处理比停摆阈值慢（高水位落盘卡住）：卡着的时候报 `HomeUnreachable`；处理一返回就是 `CaughtUp`。
#[test]
fn slow_apply_reads_caught_up_as_soon_as_it_returns() {
    let (shared, member, next) = caught_up_with_next();
    let armed = Arc::new(AtomicBool::new(false));
    let (etx, erx) = mpsc::channel();
    let (rtx, rrx) = mpsc::channel();
    let slow = SlowHigh { armed: armed.clone(), entered: Mutex::new(etx), release: Mutex::new(rrx) };
    shared.mount_high_water_store(None, Box::new(slow)).unwrap();
    shared.set_feeder_stall_after(Duration::from_millis(50)).unwrap();
    let live = LiveRoster::new(shared.clone(), None);
    let guard = shared.feeder_guard().unwrap();
    let msg = Msg {
        conv: pa_e2e::DEFAULT_ROSTER_CONV.to_owned(),
        seq: 3,
        from: "dev-pump".into(),
        cseq: 3,
        mid: "m3".into(),
        ts: 0,
        body: next.bytes().to_vec(),
    };
    armed.store(true, Ordering::SeqCst);
    let worker = std::thread::spawn(move || (apply_and_beat(&live, &member, &guard, &msg), guard));
    erx.recv_timeout(Duration::from_secs(30)).unwrap();
    let t0 = Instant::now();
    while shared.roster_state() != RosterState::HomeUnreachable {
        assert!(t0.elapsed() < Duration::from_secs(30), "卡住的处理一直没被判成停摆");
        std::thread::sleep(Duration::from_millis(10));
    }
    let released = Instant::now();
    rtx.send(()).unwrap();
    let (ack, _guard) = worker.join().unwrap();
    assert_eq!(ack, Some(true), "条目生效、ack");
    let idle = shared.feeder_idle().unwrap();
    assert!(idle <= released.elapsed(), "处理一返回就报了进度：最近一次进度 {idle:?} 前，放行之后才对");
    shared.set_feeder_stall_after(Duration::from_secs(3600)).unwrap();
    assert_eq!(shared.roster_state(), RosterState::CaughtUp);
}

/// 连不上任何 Hub 的信箱客户端，只为拿一个真的收件端；`close()` 以后收件端关闭。
fn dead_inbox() -> (Client, Inbox) {
    let conn =
        ConnConfig { paths: vec![Path::new("dead", "ws://127.0.0.1:9/hub").unwrap()], token: Token::new("t"), ..ConnConfig::default() };
    let (c, s) = Client::start(Config::new("node-pump", conn)).unwrap();
    (c, s.inbox)
}

/// 泵在跑就按时报进度；泵退出（收件端关闭）或任务被 abort，共享名册当场报 `HomeUnreachable`。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pump_stop_is_home_unreachable_at_once() {
    let (shared, member) = caught_up();
    shared.set_feeder_stall_after(Duration::from_secs(1)).unwrap();
    let live = LiveRoster::new(shared.clone(), None);

    let (client, inbox) = dead_inbox();
    let h = spawn_pump(live.clone(), member.clone(), None, inbox, None, None);
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(shared.roster_state(), RosterState::CaughtUp, "泵在跑、按时报进度，名册照常");
    client.close().await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), h).await.unwrap().unwrap();
    assert!(!live.pump_alive());
    assert_eq!(shared.roster_state(), RosterState::HomeUnreachable, "泵退出要当场让 Link 看到");

    let (_client2, inbox2) = dead_inbox();
    let h2 = spawn_pump(live.clone(), member, None, inbox2, None, None);
    assert_eq!(shared.roster_state(), RosterState::CaughtUp, "新泵接上就恢复");
    h2.abort();
    assert!(h2.await.unwrap_err().is_cancelled());
    assert_eq!(shared.roster_state(), RosterState::HomeUnreachable, "泵被 abort 也要当场让 Link 看到");
}

fn view(state: RosterState, mounted: bool, frozen: Option<&str>, head_n: Option<u32>) -> RosterView {
    RosterView { state, mounted, frozen: frozen.map(str::to_owned), head_n }
}

/// 名册状态、挂载、冻结任一变了记一条 info（没有事件总线也记），没变的不记；起泵时记一次当时的状态。
/// 广播的事件和原来一样：头序号推进发 `RosterApplied`，状态变化发 `StateChanged`。冻结原因里的控制字符不进日志。
#[test]
fn roster_state_change_logged_once_and_events_unchanged() {
    use RosterState::{CaughtUp, Frozen, HomeUnreachable};
    let bus = DaemonEventBus::new();
    let mut rx = bus.subscribe();
    let mut last = view(CaughtUp, false, None, Some(2));
    let lines = capture_info(|| {
        log_roster_baseline("n1", &last);
        note_roster_change(&mut last, view(CaughtUp, false, None, Some(2)), "n1", Some(&bus));
        note_roster_change(&mut last, view(HomeUnreachable, false, None, Some(2)), "n1", None);
        note_roster_change(&mut last, view(HomeUnreachable, false, None, Some(2)), "n1", Some(&bus));
        note_roster_change(&mut last, view(CaughtUp, true, None, Some(3)), "n1", Some(&bus));
        note_roster_change(&mut last, view(CaughtUp, true, None, Some(3)), "n1", Some(&bus));
        note_roster_change(&mut last, view(Frozen, true, Some("fork\n\u{202e}evidence"), Some(3)), "n1", Some(&bus));
    });
    assert_eq!(
        lines,
        [
            "INFO roster pump started net=n1 state=CaughtUp mounted=false head_n=2",
            "INFO roster state changed net=n1 from=CaughtUp to=HomeUnreachable mounted=false head_n=2",
            "INFO roster state changed net=n1 from=HomeUnreachable to=CaughtUp mounted=true head_n=3",
            "INFO roster state changed net=n1 from=CaughtUp to=Frozen mounted=true head_n=3 frozen=forkevidence",
        ]
    );
    let events: Vec<DaemonEvent> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
    let state = |s: &str, frozen: Option<&str>| DaemonEvent::StateChanged {
        roster_state: s.into(),
        mounted: true,
        head_n: Some(3),
        frozen: frozen.map(str::to_owned),
    };
    assert_eq!(
        events,
        [
            DaemonEvent::RosterApplied { head_n: Some(3), roster_state: "CaughtUp".into() },
            state("CaughtUp", None),
            state("Frozen", Some("fork\n\u{202e}evidence")),
        ]
    );
}

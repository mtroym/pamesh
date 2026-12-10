//! 连接事件喂入共享名册、多会话 failover、泵停摆与 `Note::HubLost` 防线回归测试。

#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pa_client::conn::{Cause, Event as ConnEvent, Segment, Why};
use pa_client::mailbox::{ClientEvent, Note, Welcome};
use pa_e2e::{
    Entry, Handled, HubLinkEvent, Identity, Incoming, MemStore, MemberConfig, MemberSession, RecoveryKey, SharedRoster, SharedRosterConfig,
};
use pa_proto::id::{Kind, NetGenesis, RosterState};
use tokio::sync::mpsc;

use super::{
    GuardTx, HubConnection, HubLinkConfig, HubLinkError, HubStatusSnapshot, HubUpDown, OnlinePeerView, PUMP_BEAT_EVERY, PumpIn, RosterFeed,
    RosterHooks, apply_who, attach_roster, feed_rosters, handle_hub_lost, pump_step, run_event_pump, update_status,
};
use crate::log_capture::capture_info;

/// 喂了 2 条名册条目的共享名册（还没 welcome）。停摆阈值调到 1 小时，只测凭据与事件顺序。
fn roster() -> Arc<SharedRoster> {
    let dev = Identity::generate("dev-hook").unwrap();
    let node = Identity::generate("node-hook").unwrap();
    let rk = RecoveryKey::generate();
    let g0 = Entry::genesis(&dev, &rk, 1_732_800_000_000);
    let mut wire = pa_e2e::Roster::new(g0.hash());
    wire.apply(g0.bytes()).unwrap();
    let e1 = wire.new_add(&dev, node.member(Kind::Node), 1_732_800_000_001).unwrap();
    let shared = Arc::new(SharedRoster::new(NetGenesis(g0.hash()), SharedRosterConfig::default()).unwrap());
    let member = MemberSession::open(node, None, Box::new(MemStore::new()), shared.clone(), MemberConfig::default()).unwrap();
    for (seq, e) in [(1, &g0), (2, &e1)] {
        let inc = Incoming { conv: pa_e2e::DEFAULT_ROSTER_CONV, seq, cseq: seq, from: "dev-hook", body: e.bytes() };
        assert_eq!(member.handle(&inc), Handled::Consumed);
    }
    shared.set_feeder_stall_after(Duration::from_secs(3600)).unwrap();
    shared
}

fn w(session: u64, n: i64) -> HubLinkEvent {
    HubLinkEvent::Welcome { session, heads: Some(BTreeMap::from([(pa_e2e::DEFAULT_ROSTER_CONV.to_owned(), n)])) }
}

/// 一直挂着的名册和后挂名册状态完全一致；切换时旧 `Down` 不清当前会话，缺 welcome 自动退回 `Behind`。
#[test]
fn feed_by_session_and_late_attach_replays() {
    let early = roster();
    let hooks: RosterHooks = Arc::new(Mutex::new(RosterFeed::default()));
    let (gtx, _grx) = mpsc::unbounded_channel();
    attach_roster(&hooks, &gtx, early.clone()).unwrap();
    use HubLinkEvent::{AllFailed, Down, Up};
    let steps: Vec<(Vec<HubLinkEvent>, Option<u64>, RosterState)> = vec![
        (vec![w(1, 2), Up { session: 1 }], Some(1), RosterState::CaughtUp),
        (vec![w(2, 2), Up { session: 2 }, Down { session: 1 }], Some(2), RosterState::CaughtUp),
        (vec![w(3, 2), Down { session: 2 }, Up { session: 3 }], Some(3), RosterState::CaughtUp),
        (vec![Down { session: 3 }, Up { session: 4 }], Some(4), RosterState::Behind),
        (vec![w(4, 2)], Some(4), RosterState::CaughtUp),
        (vec![Down { session: 4 }, w(5, 3)], None, RosterState::Behind),
        (vec![AllFailed], None, RosterState::Behind),
    ];
    for (i, (evs, active, want)) in steps.into_iter().enumerate() {
        let mut got = None;
        for e in &evs {
            got = feed_rosters(&hooks, e);
        }
        assert_eq!(got, active, "第 {i} 步的当前会话");
        assert_eq!(early.roster_state(), want, "第 {i} 步：一直挂着的");
        let late = roster();
        attach_roster(&hooks, &gtx, late.clone()).unwrap();
        assert_eq!(late.roster_state(), want, "第 {i} 步：这时才挂上的");
    }
}

fn cw(session: u64) -> ClientEvent {
    let heads = Some(BTreeMap::from([(pa_e2e::DEFAULT_ROSTER_CONV.to_owned(), 2)]));
    ClientEvent::Welcome(Welcome { session, path: format!("p{session}"), last_cseq: 0, heads, caps: None })
}

fn cu(session: u64) -> ClientEvent {
    ClientEvent::Conn(ConnEvent::Up { why: Why::Drop, fallback: false, path: format!("p{session}"), colo: String::new(), session })
}

fn cd(session: u64) -> ClientEvent {
    let segment = Segment {
        session,
        path: format!("p{session}"),
        colo: String::new(),
        start_ms: 0,
        connect_ms: 0.0,
        dur_s: 0.0,
        cause: Cause::Closed,
        err: None,
        close_code: None,
        close_reason: None,
        pings: 0,
        rtt_p50: 0.0,
        rtt_p95: 0.0,
        rtt_max: 0.0,
    };
    ClientEvent::Conn(ConnEvent::Down { session, segment })
}

/// 状态快照的「连着」按当前会话算，旧会话 `Down` 或被弃用拨号的 `welcome` 不错乱状态。
#[test]
fn snapshot_connected_follows_current_session() {
    let hooks: RosterHooks = Arc::new(Mutex::new(RosterFeed::default()));
    let heads = Mutex::new(BTreeMap::new());
    let mut st = snapshot();
    let mut pump = |ev: ClientEvent| {
        let active = pa_gate::hub_link_event(&ev).map(|le| feed_rosters(&hooks, &le));
        update_status(&mut st, ev, active, &heads);
        (st.connected, st.active_path.clone())
    };
    let some = |p: &str| (true, Some(p.to_owned()));
    assert_eq!(pump(cw(1)), (false, None), "首连：welcome 先到，Up 还没到");
    assert_eq!(pump(cu(1)), some("p1"));
    assert_eq!(pump(cd(1)), (false, None));
    assert_eq!(pump(cw(2)), (false, None), "被弃用的拨号的 welcome 不置「连着」");
    assert_eq!(pump(ClientEvent::Conn(ConnEvent::AllFailed)), (false, None));
    assert_eq!(pump(cw(3)), (false, None));
    assert_eq!(pump(cu(3)), some("p3"));
    assert_eq!(pump(cw(4)), some("p3"), "别的会话的 welcome 不换路径");
    assert_eq!(pump(cu(4)), some("p4"));
    assert_eq!(pump(cd(3)), some("p4"), "旧会话补发的 Down 不算断线");
    assert_eq!(heads.lock().unwrap().get(pa_e2e::DEFAULT_ROSTER_CONV), Some(&2));
}

fn snapshot() -> HubStatusSnapshot {
    HubStatusSnapshot {
        hub_id: "h".into(),
        cid: "node-hook".into(),
        kind: "node".into(),
        endpoints: Vec::new(),
        connected: false,
        active_path: None,
        caps: Vec::new(),
        last_event: None,
        online_peers: Vec::new(),
        updated_at_ms: 0,
    }
}

fn spawn_pump(beat_every: Duration) -> (mpsc::Sender<ClientEvent>, RosterHooks, GuardTx, tokio::task::JoinHandle<()>) {
    spawn_pump_with(beat_every, Arc::new(Mutex::new(snapshot())))
}

fn spawn_pump_with(
    beat_every: Duration,
    status: Arc<Mutex<HubStatusSnapshot>>,
) -> (mpsc::Sender<ClientEvent>, RosterHooks, GuardTx, tokio::task::JoinHandle<()>) {
    let (etx, erx) = mpsc::channel(16);
    let (gtx, grx) = mpsc::unbounded_channel();
    let hooks: RosterHooks = Arc::new(Mutex::new(RosterFeed::default()));
    let pin = PumpIn {
        events: erx,
        guards: grx,
        hooks: hooks.clone(),
        status,
        heads: Arc::new(Mutex::new(BTreeMap::new())),
        zone: pa_gate::GateHubZone::Local,
        on_change: None,
    };
    (etx, hooks, gtx, tokio::spawn(run_event_pump(pin, beat_every)))
}

async fn until(what: &str, mut f: impl FnMut() -> bool) {
    let t0 = Instant::now();
    while !f() {
        assert!(t0.elapsed() < Duration::from_secs(30), "一直没等到：{what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn attach_and_connect(etx: &mpsc::Sender<ClientEvent>, hooks: &RosterHooks, gtx: &GuardTx) -> Arc<SharedRoster> {
    let shared = roster();
    attach_roster(hooks, gtx, shared.clone()).unwrap();
    etx.send(cw(1)).await.unwrap();
    etx.send(cu(1)).await.unwrap();
    until("首连追平", || shared.roster_state() == RosterState::CaughtUp).await;
    shared
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn event_pump_stop_is_home_unreachable_at_once() {
    let (etx, hooks, gtx, h) = spawn_pump(PUMP_BEAT_EVERY);
    let shared = attach_and_connect(&etx, &hooks, &gtx).await;
    drop(etx);
    tokio::time::timeout(Duration::from_secs(30), h).await.unwrap().unwrap();
    assert_eq!(shared.roster_state(), RosterState::HomeUnreachable, "事件泵退出了还报追平");

    let late = roster();
    assert!(matches!(attach_roster(&hooks, &gtx, late.clone()), Err(HubLinkError::Attach(_))), "挂到停了的泵上没报错");
    assert_eq!(late.roster_state(), RosterState::HomeUnreachable, "挂到停了的泵上：当场 HomeUnreachable");

    let (etx2, hooks2, gtx2, h2) = spawn_pump(PUMP_BEAT_EVERY);
    let shared2 = attach_and_connect(&etx2, &hooks2, &gtx2).await;
    h2.abort();
    assert!(h2.await.unwrap_err().is_cancelled());
    assert_eq!(shared2.roster_state(), RosterState::HomeUnreachable, "事件泵被 abort 了还报追平");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_event_pump_keeps_beating() {
    assert!(PUMP_BEAT_EVERY * 2 <= pa_e2e::FEEDER_STALL_AFTER, "定时间隔要明显短于停摆阈值");
    let (etx, hooks, gtx, _h) = spawn_pump(Duration::from_millis(20));
    let shared = attach_and_connect(&etx, &hooks, &gtx).await;
    for i in 0..3 {
        let t = Instant::now();
        until(&format!("第 {i} 次空闲报进度"), || shared.feeder_idle().is_some_and(|d| d <= t.elapsed())).await;
        assert_eq!(shared.roster_state(), RosterState::CaughtUp);
    }
    drop(etx);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_event_pump_is_home_unreachable() {
    let status = Arc::new(Mutex::new(snapshot()));
    let (etx, hooks, gtx, _h) = spawn_pump_with(Duration::from_millis(20), status.clone());
    let shared = attach_and_connect(&etx, &hooks, &gtx).await;
    shared.set_feeder_stall_after(Duration::from_secs(1)).unwrap();
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let (release, release_rx) = std::sync::mpsc::channel::<()>();
    let st = status.clone();
    let holder = std::thread::spawn(move || {
        let _held = st.lock().unwrap();
        locked_tx.send(()).unwrap();
        let _ = release_rx.recv_timeout(Duration::from_secs(120));
    });
    locked_rx.recv().unwrap();
    etx.send(cw(1)).await.unwrap();
    until("泵卡住以后转 HomeUnreachable", || shared.roster_state() == RosterState::HomeUnreachable).await;
    drop(release);
    holder.join().unwrap();
    until("放开以后恢复、确认", || shared.roster_state() == RosterState::CaughtUp && shared.confirmed()).await;
}

#[test]
fn who_after_disconnect_keeps_snapshot_down() {
    let hooks: RosterHooks = Arc::new(Mutex::new(RosterFeed::default()));
    let heads = Mutex::new(BTreeMap::new());
    let mut st = snapshot();
    let pump = |st: &mut HubStatusSnapshot, ev: ClientEvent| {
        let active = pa_gate::hub_link_event(&ev).map(|le| feed_rosters(&hooks, &le));
        update_status(st, ev, active, &heads);
    };
    let peers = vec![OnlinePeerView { cid: "dev-x".into(), kind: "device".into(), since_ms: 1 }];
    pump(&mut st, cw(1));
    pump(&mut st, cu(1));
    apply_who(&mut st, &peers, 10);
    assert!(st.connected && st.online_peers == peers, "连着时照常填");
    pump(&mut st, cd(1));
    assert!(!st.connected && st.online_peers.is_empty());
    apply_who(&mut st, &peers, 20);
    assert!(!st.connected, "断线以后才回来的 who 把快照置回了「连着」");
    assert!(st.online_peers.is_empty(), "断线以后才回来的在线列表填回去了");
    assert_eq!(st.updated_at_ms, 20);
}

#[test]
fn same_roster_on_two_connections_refused() {
    let shared = roster();
    let (h1, h2): (RosterHooks, RosterHooks) = Default::default();
    let ((g1, _r1), (g2, _r2)) = (mpsc::unbounded_channel(), mpsc::unbounded_channel());
    attach_roster(&h1, &g1, shared.clone()).unwrap();
    assert!(matches!(attach_roster(&h2, &g2, shared.clone()), Err(HubLinkError::Attach(_))), "第二条连接也挂上了");
    feed_rosters(&h1, &w(1, 2));
    feed_rosters(&h1, &HubLinkEvent::Up { session: 1 });
    assert_eq!(shared.hub_session(), Some(1));
    feed_rosters(&h2, &HubLinkEvent::Down { session: 1 });
    assert_eq!(shared.hub_session(), Some(1), "第二条连接的 Down(1) 断掉了第一条连接的会话");
    assert!(shared.confirmed());
    assert_eq!(shared.roster_state(), RosterState::CaughtUp);
}

fn unreachable_conn() -> HubConnection {
    HubConnection::connect(HubLinkConfig {
        hub_id: "h".into(),
        zone: pa_gate::GateHubZone::Local,
        cid: "node-hook".into(),
        kind: "node".into(),
        urls: vec!["ws://127.0.0.1:9/hub".into()],
        token: pa_client::Token::new("t"),
        spki_pins: Vec::new(),
        state_path: None,
        subs: Vec::new(),
        replay: Vec::new(),
        on_change: None,
    })
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn close_returns_feeder_guard_before_returning() {
    let shared = roster();
    let old = unreachable_conn();
    old.attach_shared_roster(shared.clone()).unwrap();
    old.close().await;
    let new = unreachable_conn();
    if let Err(e) = new.attach_shared_roster(shared.clone()) {
        panic!("close 返回了，凭据还占着：{e}");
    }
    new.close().await;
}

/// `Note::HubLost` 必须触发 `on_cursor_ahead`，同步把共享名册移出 `CaughtUp`。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hub_lost_triggers_cursor_ahead() {
    let (etx, hooks, gtx, _h) = spawn_pump(Duration::from_millis(20));
    let shared = attach_and_connect(&etx, &hooks, &gtx).await;
    assert_eq!(shared.roster_state(), RosterState::CaughtUp);
    etx.send(ClientEvent::Note(Note::HubLost { lost_from: 1, lost_to: 2, n: 2 })).await.unwrap();
    until("HubLost 必须触发 on_cursor_ahead 移出 CaughtUp", || shared.roster_state() != RosterState::CaughtUp).await;

    let shared2 = roster();
    attach_roster(&hooks, &gtx, shared2.clone()).unwrap();
    feed_rosters(&hooks, &w(1, 2));
    feed_rosters(&hooks, &HubLinkEvent::Up { session: 1 });
    assert_eq!(shared2.roster_state(), RosterState::CaughtUp);
    handle_hub_lost(&hooks);
    assert_ne!(shared2.roster_state(), RosterState::CaughtUp);
    drop(etx);
}

fn down_with(session: u64, cause: Cause, close_code: Option<u16>) -> ClientEvent {
    let ClientEvent::Conn(ConnEvent::Down { mut segment, .. }) = cd(session) else { unreachable!() };
    segment.cause = cause;
    segment.close_code = close_code;
    segment.err = Some("err-marker wss://secret.example.com/hub?t=tok-marker".into());
    segment.close_reason = Some("close-reason-marker".into());
    ClientEvent::Conn(ConnEvent::Down { session, segment })
}

/// Hub 上线 / 掉线只在翻转时各记一条 info：同一台 Hub 内的换会话、旧会话补发的 `Down`、每轮重试的 `AllFailed` 都不记；
/// 从没连上过的 Hub 第一次连不上记一次。日志里不出现 URL、对面发来的错误原文和关闭原因。
#[test]
fn hub_up_down_logged_once_per_flip_without_urls() {
    let all_failed = || ClientEvent::Conn(ConnEvent::AllFailed);
    let run = |evs: Vec<ClientEvent>| {
        let hooks: RosterHooks = Arc::new(Mutex::new(RosterFeed::default()));
        let heads = Mutex::new(BTreeMap::new());
        let mut st = snapshot();
        st.endpoints = vec!["wss://endpoint-marker.example.com/hub".into()];
        let status = Mutex::new(st);
        let mut updown = HubUpDown::default();
        capture_info(|| {
            for ev in evs {
                pump_step(ev, &hooks, &status, &heads, pa_gate::GateHubZone::Local, &mut updown).unwrap();
            }
        })
    };

    let lines = run(vec![
        cw(1),
        cu(1),
        cw(2),
        cu(2),
        cd(1),
        down_with(2, Cause::HbTimeout, Some(4001)),
        all_failed(),
        all_failed(),
        cw(3),
        cu(3),
        cu(3),
    ]);
    assert_eq!(
        lines,
        [
            "INFO hub up hub=h zone=local path=p1 reason=Drop",
            "INFO hub down hub=h zone=local reason=HbTimeout close_code=4001",
            "INFO hub up hub=h zone=local path=p3 reason=Drop",
        ]
    );

    let never_up = run(vec![cw(1), all_failed(), all_failed(), down_with(1, Cause::NotReady, None), all_failed()]);
    assert_eq!(never_up, ["INFO hub down hub=h zone=local reason=all_failed"], "从没连上过：第一次连不上记一次，之后不再记");

    for line in lines.iter().chain(&never_up) {
        for marker in ["://", "marker", "tok"] {
            assert!(!line.contains(marker), "日志带出了 {marker:?}：{line}");
        }
    }
}

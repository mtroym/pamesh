//! Link 看到的名册新鲜度（含「同步恢复后尽快追平」）：
//! - 高水位慢落盘期间 Link 的 `state()` / `member()` 不被堵；
//! - 生产上节点守护进程、网页网关直接喂 `SharedRoster`（不经 `E2eRoster`），`changes()` 要当场动，不等每秒一次的后台检查；
//! - 生产泵（tokio 任务）panic，Link 最晚一个后台检查周期收到通知；
//! - 断开名册 home 的那一刻 Link 看到「没确认」（`resume` 10 分钟计时的起点）。

#![allow(clippy::unwrap_used)]

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pa_e2e::{Handled, HighWaterStore, Identity, Incoming, Kind as EKind, MemStore, MemberConfig, SharedRoster, SharedRosterConfig};
use pa_link::RosterState;
use pa_link::traits::Roster;

use super::common::*;
use crate::bridge::roster::E2eRoster;
use crate::link::{GatedRoster, LocalIndex, PolicyStore};
use crate::{DenyAllTickets, Kind, NetGenesis, PolicyTable, SinglePerson, SystemGateClock};

fn clone_id(id: &Identity) -> Identity {
    let (s, k) = id.secret_bytes();
    Identity::from_secret(id.cid(), &s, &k).unwrap()
}

/// `armed` 以后的高水位落盘先报「进来了」，再一直等测试放行（最多 30 秒）。
struct GateHighStore {
    armed: Arc<AtomicBool>,
    entered: Mutex<mpsc::Sender<()>>,
    release: Mutex<mpsc::Receiver<()>>,
}

impl HighWaterStore for GateHighStore {
    fn load(&self) -> io::Result<Option<pa_e2e::Head>> {
        Ok(None)
    }
    fn save(&self, _: [u8; 32], _: pa_e2e::Head) -> io::Result<()> {
        if self.armed.load(Ordering::SeqCst) {
            let _ = self.entered.lock().unwrap().send(());
            let _ = self.release.lock().unwrap().recv_timeout(Duration::from_secs(30));
        }
        Ok(())
    }
}

/// 生产喂入路径（`MemberSession::handle`）推高水位、`roster_high.json` 落盘卡住期间，Link 的 `state()`、`member()`、
/// `head()` 照常返回（以前同一把锁，握手、信令、`recheck_roster` 都跟着等）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn link_reads_not_blocked_by_high_water_save() {
    let mut r = TestRoster::new();
    let ia = Identity::generate("node-a").unwrap();
    r.add(ia.member(EKind::Node));
    let armed = Arc::new(AtomicBool::new(false));
    let (etx, erx) = mpsc::channel();
    let (rtx, rrx) = mpsc::channel();
    let store = GateHighStore { armed: armed.clone(), entered: Mutex::new(etx), release: Mutex::new(rrx) };
    let st = pa_e2e::new_state(ia.cid(), Some(r.genesis()));
    let scfg = SharedRosterConfig { high_store: Some(Box::new(store)), ..SharedRosterConfig::default() };
    let (shared, member) =
        SharedRoster::open_single_mem(clone_id(&ia), Some(&st), Box::new(MemStore::new()), scfg, MemberConfig::default()).unwrap();
    let roster = E2eRoster::from_shared(shared).unwrap();
    feed_local(&roster, &r);
    assert_eq!(roster.state(), RosterState::CaughtUp);

    armed.store(true, Ordering::SeqCst);
    let ic = Identity::generate("node-c").unwrap();
    let e = r.add(ic.member(EKind::Node));
    let seq = r.entries.len() as i64;
    let feeder = std::thread::spawn(move || {
        member.handle(&Incoming { conv: pa_e2e::DEFAULT_ROSTER_CONV, seq, cseq: seq, from: "dev", body: e.bytes() })
    });
    erx.recv_timeout(Duration::from_secs(10)).expect("高水位落盘没走到闸门");
    let (tx, rx) = mpsc::channel();
    let r2 = roster.clone();
    std::thread::spawn(move || {
        let t = Instant::now();
        let got = (r2.state(), r2.member("node-c").is_some(), r2.head().n);
        let _ = tx.send((got, t.elapsed()));
    });
    let got = rx.recv_timeout(Duration::from_secs(2));
    armed.store(false, Ordering::SeqCst);
    let _ = rtx.send(());
    let (got, took) = got.expect("高水位落盘期间 Link 的 state() / member() 被堵住了");
    assert_eq!(got, (RosterState::CaughtUp, true, 2));
    assert!(took < Duration::from_secs(1), "读名册花了 {took:?}");
    assert_eq!(feeder.join().unwrap(), Handled::Consumed);
}

/// 同步恢复以后 Link 当场知道：节点守护进程、网页网关的泵直接喂 `SharedRoster`（welcome、名册条目），`E2eRoster::changes()`
/// 在喂完的那一刻就动了，不等每秒一次的后台检查（Link 靠它重新核对会话、放出排队的信令）。
#[tokio::test]
async fn direct_shared_feed_wakes_link_at_once() {
    let mut r = TestRoster::new();
    let ia = Identity::generate("node-a").unwrap();
    r.add(ia.member(EKind::Node));
    let (shared, member) = r.open_single(clone_id(&ia));
    let roster = E2eRoster::from_shared(shared.clone()).unwrap();
    let mut rx = roster.changes();
    rx.borrow_and_update();
    assert_eq!(roster.state(), RosterState::Behind);
    // 名册条目经 MemberSession::handle（生产泵的做法），welcome 经 SharedRoster::on_welcome（hub_link 的做法）；中间不让出执行权
    for (i, e) in r.entries.iter().enumerate() {
        let seq = i as i64 + 1;
        let inc = Incoming { conv: pa_e2e::DEFAULT_ROSTER_CONV, seq, cseq: seq, from: "dev", body: e.bytes() };
        assert_eq!(member.handle(&inc), Handled::Consumed);
    }
    shared.on_welcome(Some(r.entries.len() as i64)).unwrap();
    assert_eq!(roster.state(), RosterState::CaughtUp);
    assert!(rx.has_changed().unwrap(), "直接喂 SharedRoster 追平了，Link 的 changes() 要当场动");
    rx.borrow_and_update();
    // 断线也一样当场通知
    shared.on_home_disconnected().unwrap();
    assert!(rx.has_changed().unwrap(), "断线要当场通知 Link");
}

/// 收件循环拿着喂入方凭据。循环退出（凭据随之释放）Link 的 `state()` 当场不再是 `CaughtUp`、`changes()` 当场动；
/// 循环卡住超过阈值没报进度也一样；新的循环接上就恢复。以前 Link 要等 10 分钟失联计时，卡住则一直 `CaughtUp`。
#[tokio::test]
async fn feeder_stop_shows_on_link_at_once() {
    let mut r = TestRoster::new();
    let ia = Identity::generate("node-a").unwrap();
    r.add(ia.member(EKind::Node));
    let (shared, member) = r.open_single(clone_id(&ia));
    let roster = E2eRoster::from_shared(shared.clone()).unwrap();
    let g = shared.feeder_guard().unwrap();
    for (i, e) in r.entries.iter().enumerate() {
        let seq = i as i64 + 1;
        let inc = Incoming { conv: pa_e2e::DEFAULT_ROSTER_CONV, seq, cseq: seq, from: "dev", body: e.bytes() };
        assert_eq!(member.handle(&inc), Handled::Consumed);
        g.beat().unwrap();
    }
    shared.on_welcome(Some(r.entries.len() as i64)).unwrap();
    assert_eq!(roster.state(), RosterState::CaughtUp);
    let mut rx = roster.changes();
    rx.borrow_and_update();

    drop(g);
    assert!(rx.has_changed().unwrap(), "收件循环退出要当场通知 Link");
    assert_eq!(roster.state(), RosterState::HomeUnreachable, "收件循环退出了 Link 还看到追平");

    let g = shared.feeder_guard().unwrap();
    assert_eq!(roster.state(), RosterState::CaughtUp, "新的收件循环接上就恢复");
    // 阈值调到 300ms、停 700ms：判出卡住；再推进一次（离下一次判卡住还有 300ms，远程机慢一点也够）当场恢复
    shared.set_feeder_stall_after(Duration::from_millis(300)).unwrap();
    std::thread::sleep(Duration::from_millis(700));
    assert_eq!(roster.state(), RosterState::HomeUnreachable, "收件循环卡住了 Link 还看到追平");
    rx.borrow_and_update();
    g.beat().unwrap();
    assert!(rx.has_changed().unwrap(), "卡住的循环恢复推进要当场通知 Link");
    assert_eq!(roster.state(), RosterState::CaughtUp);
}

/// 生产泵是 tokio 任务，拿着喂入方凭据 panic。凭据在栈展开里归还，这时
/// 不调外部回调（Link 当场没收到通知），由下一次后台检查（`TICK`，1 秒）通知，读到的是 `HomeUnreachable`。用暂停的
/// tokio 时钟，不靠真时间。
#[tokio::test(start_paused = true)]
async fn feeder_panic_in_tokio_task_reaches_link_by_tick() {
    let mut r = TestRoster::new();
    let ia = Identity::generate("node-a").unwrap();
    r.add(ia.member(EKind::Node));
    let (shared, member) = r.open_single(clone_id(&ia));
    let roster = E2eRoster::from_shared(shared.clone()).unwrap();
    let g = shared.feeder_guard().unwrap();
    for (i, e) in r.entries.iter().enumerate() {
        let seq = i as i64 + 1;
        let inc = Incoming { conv: pa_e2e::DEFAULT_ROSTER_CONV, seq, cseq: seq, from: "dev", body: e.bytes() };
        assert_eq!(member.handle(&inc), Handled::Consumed);
    }
    shared.on_welcome(Some(r.entries.len() as i64)).unwrap();
    assert_eq!(roster.state(), RosterState::CaughtUp);
    let mut rx = roster.changes();
    // 先过一个后台检查周期，把 E2eRoster 起步时的那次通知消化掉
    tokio::time::sleep(Duration::from_millis(1100)).await;
    rx.borrow_and_update();

    let t0 = tokio::time::Instant::now();
    let pump = tokio::spawn(async move {
        let _g = g;
        panic!("名册泵 panic（测试注入）");
    });
    assert!(pump.await.unwrap_err().is_panic());
    assert!(!rx.has_changed().unwrap(), "栈展开时不调外部回调，Link 当场还没收到通知");
    tokio::time::timeout(Duration::from_secs(5), rx.changed()).await.expect("Link 一直没收到通知").unwrap();
    assert!(t0.elapsed() <= Duration::from_secs(1), "最晚一个 TICK：{:?}", t0.elapsed());
    assert_eq!(roster.state(), RosterState::HomeUnreachable, "泵 panic 了 Link 还看到追平");
}

/// 生产链路（共享名册 → `E2eRoster` → `GatedRoster`，`Gate::from_shared_roster` 就这么装）上，断开名册 home
/// 的那一刻 Link 看到的 `confirmed()` 当场变 `false`、`changes()` 当场动，`state()` 在断开后的前 T 里仍是 `CaughtUp`；重连读到
/// welcome 报的名册头才再确认。Link 的 `resume` 10 分钟计时据此从断开起算（以前从离开 `CaughtUp` 起算，约 T + 10 分钟）。
/// 两层转发任何一层没交上去（用了 trait 默认的 `state() == CaughtUp`），断开期间就一直报确认。
#[tokio::test]
async fn link_sees_unconfirmed_at_disconnect() {
    let mut r = TestRoster::new();
    let ia = Identity::generate("node-a").unwrap();
    r.add(ia.member(EKind::Node));
    let (shared, member) = r.open_single(clone_id(&ia));
    let e2e = E2eRoster::from_shared(shared.clone()).unwrap();
    let net = NetGenesis(e2e.genesis());
    let locals = LocalIndex::new();
    locals.insert("node-a".into(), ia.fpr(), Kind::Node).unwrap();
    let policy = PolicyStore::new(PolicyTable::default_for_net(net, ia.fpr(), Kind::Node));
    let link: Arc<dyn Roster> =
        GatedRoster::new(net, e2e.clone(), locals, policy, Arc::new(SinglePerson), Arc::new(DenyAllTickets), Arc::new(SystemGateClock));
    for (i, e) in r.entries.iter().enumerate() {
        let seq = i as i64 + 1;
        let inc = Incoming { conv: pa_e2e::DEFAULT_ROSTER_CONV, seq, cseq: seq, from: "dev", body: e.bytes() };
        assert_eq!(member.handle(&inc), Handled::Consumed);
    }
    let n = r.entries.len() as i64;
    shared.on_welcome(Some(n)).unwrap();
    assert_eq!(link.state(), RosterState::CaughtUp);
    assert!(link.confirmed(), "连着、读到了 welcome 报的名册头");

    let mut rx = e2e.changes();
    rx.borrow_and_update();
    shared.on_home_disconnected().unwrap();
    assert!(rx.has_changed().unwrap(), "由确认变成没确认要当场通知 Link");
    assert_eq!(link.state(), RosterState::CaughtUp, "断开后的前 T 里状态仍是追平");
    assert!(!e2e.confirmed(), "E2eRoster 断开了还报确认");
    assert!(!link.confirmed(), "GatedRoster 断开了还报确认");

    shared.on_welcome(Some(n)).unwrap();
    assert!(link.confirmed(), "重连读到 welcome 报的名册头，再确认");
}

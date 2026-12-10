//! 嵌入式宿主名册健康看守（[`RosterWatchState`]）与信箱处理退避/恢复测试。

#![allow(clippy::unwrap_used)]

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use pa_e2e::{
    DEFAULT_ROSTER_CONV, Entry, Handled, Head, HighWaterStore, HubLinkEvent, Identity, Incoming, MemStore, MemberConfig, MemberSession,
    RecoveryKey, SharedRoster, SharedRosterConfig,
};
use pa_gate::{NetGenesis, RosterState};
use pa_proto::id::Kind;

use super::{RosterWatchState, apply_sync_outcome, handle_roster_delivery, sync_watch_health};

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

/// 卡住的处理被判成停摆（`HomeUnreachable`）；处理一返回就报进度、紧接着的健康检查读到追平，WS 取消令牌不动。
#[test]
fn slow_handle_does_not_cut_websockets() {
    let dev = Identity::generate("dev-gw").unwrap();
    let g0 = Entry::genesis(&dev, &RecoveryKey::generate(), 1_732_800_000_000);
    let mut wire = pa_e2e::Roster::new(g0.hash());
    wire.apply(g0.bytes()).unwrap();
    let e1 = wire.new_add(&dev, Identity::generate("node-gw").unwrap().member(Kind::Node), 1_732_800_000_001).unwrap();
    let shared = Arc::new(SharedRoster::new(NetGenesis(g0.hash()), SharedRosterConfig::default()).unwrap());
    let member = Arc::new(MemberSession::open(dev, None, Box::new(MemStore::new()), shared.clone(), MemberConfig::default()).unwrap());
    let inc = Incoming { conv: DEFAULT_ROSTER_CONV, seq: 1, cseq: 1, from: "dev-gw", body: g0.bytes() };
    assert_eq!(member.handle(&inc), Handled::Consumed);
    let heads = Some([(DEFAULT_ROSTER_CONV.to_owned(), 1)].into_iter().collect());
    shared.on_hub_event(&HubLinkEvent::Welcome { session: 1, heads }).unwrap();
    shared.on_hub_event(&HubLinkEvent::Up { session: 1 }).unwrap();
    let watch = RosterWatchState::new();
    sync_watch_health(&member, &watch);
    assert!(!watch.is_stale(), "起点：连着、追平、本机是在册的 device");
    let t0 = watch.token();

    let armed = Arc::new(AtomicBool::new(false));
    let (etx, erx) = mpsc::channel();
    let (rtx, rrx) = mpsc::channel();
    let slow = SlowHigh { armed: armed.clone(), entered: Mutex::new(etx), release: Mutex::new(rrx) };
    shared.mount_high_water_store(None, Box::new(slow)).unwrap();
    shared.set_feeder_stall_after(Duration::from_millis(500)).unwrap();
    let guard = shared.feeder_guard().unwrap();
    armed.store(true, Ordering::SeqCst);
    let (m2, w2, body) = (member.clone(), watch.clone(), e1.bytes().to_vec());
    let worker = std::thread::spawn(move || {
        let inc = Incoming { conv: DEFAULT_ROSTER_CONV, seq: 2, cseq: 2, from: "dev-gw", body: &body };
        let mut synced = 1;
        let ack = handle_roster_delivery(&m2, &guard, &w2, &inc, DEFAULT_ROSTER_CONV, &mut synced);
        (ack, synced, guard)
    });
    erx.recv_timeout(Duration::from_secs(30)).unwrap();
    let t = Instant::now();
    while shared.roster_state() != RosterState::HomeUnreachable {
        assert!(t.elapsed() < Duration::from_secs(30), "卡住的处理一直没被判成停摆");
        std::thread::sleep(Duration::from_millis(10));
    }
    let released = Instant::now();
    rtx.send(()).unwrap();
    let (ack, synced, _guard) = worker.join().unwrap();
    assert_eq!((ack, synced), (Some(true), 2), "条目生效、ack");
    let idle = shared.feeder_idle().unwrap();
    assert!(idle <= released.elapsed(), "处理一返回就报了进度：最近一次进度 {idle:?} 前，放行之后才对");
    assert!(!t0.is_cancelled() && !watch.is_stale(), "健康检查读到的是追平，WS 没被切断");
}

#[test]
fn roster_watch_rotates_token_and_retry_does_not_ack() {
    let w = RosterWatchState::new();
    let t0 = w.token();
    assert!(!w.is_stale() && !t0.is_cancelled());
    w.mark_stale();
    assert!(w.is_stale() && t0.is_cancelled());
    w.mark_healthy();
    assert!(!w.is_stale());
    assert!(t0.is_cancelled(), "旧令牌必须保持已取消，防止旧 WS 复活");
    let t1 = w.token();
    assert!(!t1.is_cancelled());

    let mut synced = 3;
    assert!(!apply_sync_outcome(Handled::Retry, DEFAULT_ROSTER_CONV, DEFAULT_ROSTER_CONV, 4, &mut synced));
    assert_eq!(synced, 3);
    assert!(apply_sync_outcome(Handled::Consumed, DEFAULT_ROSTER_CONV, DEFAULT_ROSTER_CONV, 4, &mut synced));
    assert_eq!(synced, 4);
}

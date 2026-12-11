//! 检查点表的上界（`super::checkpoint`）：每个报头者最多 [`PEER_CHECKS_PER_SIGNER`] 个，满了只留位置低的，别的报头者占不了它的
//! 名额，窗口里的项永远轮不到淘汰。直接读 `SharedInner` 的表（集成测试看不到）。

use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use super::HEAD_SLACK;
use super::checkpoint::{PEER_CHECKS_PER_SIGNER, PEER_FAR_PER_SIGNER};
use super::inner::SharedInner;
use super::link::HubLinkEvent;
use crate::keys::RosterState;
use crate::roster::{Entry, Head, HeadStatus, Roster};
use crate::session_types::{Clock, DEFAULT_ROSTER_CONV, Event, Incoming};
use crate::{Identity, Kind, RecoveryKey};

const SLACK: u32 = HEAD_SLACK.unsigned_abs() as u32;
const T0_MS: i64 = 1_796_000_000_000;

/// 真名册：device `mac` 建网，加 device `phone-x`，再加节点到 `len` 条。返回 mac、phone-x、条目。
fn net(len: usize) -> (Identity, Identity, Vec<Entry>) {
    let mac = Identity::generate("mac").unwrap();
    let x = Identity::generate("phone-x").unwrap();
    let g0 = Entry::genesis(&mac, &RecoveryKey::generate(), T0_MS);
    let mut r = Roster::new(g0.hash());
    r.apply(g0.bytes()).unwrap();
    let mut entries = vec![g0];
    while entries.len() < len {
        let m = if entries.len() == 1 {
            x.member(Kind::Device)
        } else {
            Identity::generate(&format!("node-{}", entries.len())).unwrap().member(Kind::Node)
        };
        let e = r.new_add(&mac, m, T0_MS).unwrap();
        r.apply(e.bytes()).unwrap();
        entries.push(e);
    }
    (mac, x, entries)
}

fn roster_of(entries: &[Entry]) -> Roster {
    let mut r = Roster::new(entries[0].hash());
    for e in entries {
        r.apply(e.bytes()).unwrap();
    }
    r
}

/// 本端是 `entries` 这几条、和 home 断开（判不了离谱，远位置照记）的内核。
fn inner(entries: &[Entry]) -> SharedInner {
    let clock: Clock = Arc::new(|| UNIX_EPOCH + Duration::from_millis(T0_MS as u64));
    let mut s = SharedInner::from_roster(roster_of(entries), clock, Duration::from_secs(600), None);
    s.on_hub_event(&HubLinkEvent::AllFailed, DEFAULT_ROSTER_CONV, &mut |_| {});
    assert!(!s.home_connected);
    s
}

fn checks(s: &SharedInner, who: &Identity) -> Vec<u32> {
    s.peer_checks.get(&who.fpr()).map(|c| c.keys().copied().collect()).unwrap_or_default()
}

/// phone-x 报 1000 个不同的远位置假名册头（由低到高、由高到低各一遍），mac 在它们之前报一个远位置的真名册头：phone-x 的项不超过
/// [`PEER_CHECKS_PER_SIGNER`] 个，留下的是位置最低的；mac 那一项还在（淘汰不分报头者的话，它早被挤掉了）。Hub 在 mac 报的
/// 位置之前换条目、名册长到那里：冻结，证据写着 mac。
#[test]
fn peer_check_bounded_per_reporter() {
    let l = 4usize;
    let (mac, x, entries) = net(l + 3);
    let reported = roster_of(&entries).head().unwrap();
    assert_eq!(reported.n as usize, l + 2);
    // 替换分支：真名册前 l 条，接一条 mac 签的别的加节点，再接两条
    let mut r = roster_of(&entries[..l]);
    let mut sub = entries[..l].to_vec();
    for i in 0..3 {
        let e = r.new_add(&mac, Identity::generate(&format!("node-y{i}")).unwrap().member(Kind::Node), T0_MS).unwrap();
        r.apply(e.bytes()).unwrap();
        sub.push(e);
    }
    for descending in [false, true] {
        let mut s = inner(&entries[..l]);
        let mut emit = |_: Event| {};
        assert_eq!(s.note_peer_head(&mac.fpr(), reported, &mut emit), Some(HeadStatus::Ahead));
        let far: Vec<u32> = (0..1000).map(|i| l as u32 + 100 + i).collect();
        let order: Vec<u32> = if descending { far.iter().rev().copied().collect() } else { far.clone() };
        for n in order {
            assert_eq!(s.note_peer_head(&x.fpr(), Head { n, h: [7; 32] }, &mut emit), Some(HeadStatus::Ahead));
        }
        let kept = checks(&s, &x);
        assert_eq!(kept, far[..PEER_CHECKS_PER_SIGNER].to_vec(), "由高到低={descending}：留下的是位置最低的");
        assert_eq!(checks(&s, &mac), vec![reported.n], "由高到低={descending}：mac 的检查点被别的报头者挤掉了");
        for (i, e) in sub.iter().enumerate().skip(l) {
            let m = Incoming { conv: DEFAULT_ROSTER_CONV, seq: i as i64 + 1, cseq: i as i64 + 1, from: "mac", body: e.bytes() };
            let _ = s.on_roster(&m, &mut emit);
        }
        assert_eq!(s.roster.len() as usize, l + 3);
        assert_eq!(s.roster_state(&mut emit), RosterState::Frozen, "由高到低={descending}");
        let why = s.frozen.clone().unwrap_or_default();
        // 运维按 `reported=`、`local=` 这两个字段逐字比对（`docs/specs/e2e.md` §4.1「处置」），字段名和完整哈希都要在
        let local = roster_of(&sub).head().unwrap();
        assert_eq!(local.n, reported.n);
        let want = format!("peer_check signer=mac n={} reported={} local={}", reported.n, hex::encode(reported.h), hex::encode(local.h));
        assert!(why.contains(&want), "由高到低={descending}：{why}");
        assert_eq!(checks(&s, &x), far[..PEER_CHECKS_PER_SIGNER].to_vec(), "还没长到的留着");
    }
}

/// 窗口（`roster.len() + HEAD_SLACK`）里的项永远轮不到淘汰：phone-x 先把窗口里 16 个位置都报一遍，再由高到低报 1000 个远位置，
/// 留下的是窗口里的全部 16 个加最低的 [`PEER_FAR_PER_SIGNER`] 个远位置。同一个位置同一个哈希再报，不算矛盾、不占名额。
#[test]
fn peer_check_window_never_evicted() {
    let l = 4usize;
    let (_, x, entries) = net(l);
    let mut s = inner(&entries);
    let mut emit = |_: Event| {};
    let window: Vec<u32> = (l as u32..l as u32 + SLACK).collect();
    for &n in &window {
        assert_eq!(s.note_peer_head(&x.fpr(), Head { n, h: [7; 32] }, &mut emit), Some(HeadStatus::Ahead));
    }
    for n in (0..1000u32).rev().map(|i| l as u32 + 100 + i) {
        let _ = s.note_peer_head(&x.fpr(), Head { n, h: [7; 32] }, &mut emit);
    }
    let _ = s.note_peer_head(&x.fpr(), Head { n: l as u32, h: [7; 32] }, &mut emit);
    let mut want = window.clone();
    want.extend((0..PEER_FAR_PER_SIGNER as u32).map(|i| l as u32 + 100 + i));
    assert_eq!(checks(&s, &x), want);
    assert!(s.frozen.is_none());
}

//! 按会话号跟踪信箱连接（[`LinkTrack`]）和补喂（[`HubLinkLog`]）的单元测试；各种先后对共享名册状态的影响在
//! `tests/hub_link.rs`。

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use super::super::SharedInner;
use super::HubLinkEvent::{AllFailed, Down, Up};
use super::{Effect, HubLinkEvent, HubLinkLog, LinkTrack, MAX_DROPPED_KEYS, MAX_PENDING, WelcomeHeads};
use crate::keys::RosterState;
use crate::session_types::{Clock, DEFAULT_ROSTER_CONV};
use crate::{Entry, Identity, Kind, RecoveryKey, Roster};

fn heads(h: i64) -> WelcomeHeads {
    Some(BTreeMap::from([("r".to_owned(), h)]))
}

fn rw(session: u64, h: i64) -> HubLinkEvent {
    HubLinkEvent::Welcome { session, heads: Some(BTreeMap::from([(DEFAULT_ROSTER_CONV.to_owned(), h)])) }
}

fn w(session: u64, h: i64) -> HubLinkEvent {
    HubLinkEvent::Welcome { session, heads: heads(h) }
}

fn feed(t: &mut LinkTrack, evs: &[HubLinkEvent]) -> Vec<Effect> {
    evs.iter().map(|e| t.feed(e)).collect()
}

/// 每种先后的效果：welcome 等到它那一段的 `Up` 一起生效；别的会话的 welcome 只抬目标；旧会话补发的 `Down` 不算断线。
#[test]
fn effects_follow_session_numbers() {
    let mut t = LinkTrack::default();
    // 首连
    assert_eq!(feed(&mut t, &[w(1, 3), Up { session: 1 }]), [Effect::Raise(heads(3)), Effect::Connected(heads(3))]);
    // 切换：新 welcome、新 Up、旧 Down
    assert_eq!(
        feed(&mut t, &[w(2, 4), Up { session: 2 }, Down { session: 1 }]),
        [Effect::Raise(heads(4)), Effect::Connected(heads(4)), Effect::None]
    );
    // failover：新 welcome、旧 Down、新 Up
    assert_eq!(
        feed(&mut t, &[w(3, 5), Down { session: 2 }, Up { session: 3 }]),
        [Effect::Raise(heads(5)), Effect::Disconnected, Effect::Connected(heads(5))]
    );
    // 当前会话又来一次 welcome；重复的 Up
    assert_eq!(feed(&mut t, &[w(3, 6), Up { session: 3 }]), [Effect::Welcome(heads(6)), Effect::None]);
    // 丢了 welcome：Up 没有它那一段的 welcome；别的会话的 welcome 不顶替
    assert_eq!(
        feed(&mut t, &[Down { session: 3 }, Up { session: 4 }, w(5, 7), w(4, 7)]),
        [Effect::Disconnected, Effect::ConnectedUnwelcomed, Effect::Raise(heads(7)), Effect::Welcome(heads(7))]
    );
    // 没有当前会话时任何 Down 都算断线（幂等）；AllFailed 断线
    assert_eq!(feed(&mut t, &[AllFailed, Down { session: 9 }]), [Effect::Disconnected, Effect::Disconnected]);
}

/// 存着的 welcome：`Up(s)` 把比 `s` 老的作废；最多存 [`MAX_PENDING`] 段，多了丢最老的。
#[test]
fn pending_pruned_and_capped() {
    let mut t = LinkTrack::default();
    feed(&mut t, &[w(1, 1), w(2, 2), w(5, 5), Up { session: 3 }]);
    assert_eq!(t.pending.keys().copied().collect::<Vec<_>>(), [5], "比 3 老的作废");
    assert_eq!(t.pending_max("r"), Some(5));
    for s in 10..10 + MAX_PENDING as u64 + 2 {
        t.feed(&w(s, s as i64));
    }
    assert_eq!(t.pending.len(), MAX_PENDING);
    assert_eq!(t.pending.keys().next(), Some(&12), "丢最老的");
    assert_eq!(t.feed(&Up { session: 5 }), Effect::ConnectedUnwelcomed, "被挤掉的 welcome 不再生效");
}

/// 补喂的事件：最近生效的 welcome（以后那一段没等到 welcome 时也要补，名册追平过）、最近一段会话、断没断、存着的 welcome。
#[test]
fn replay_shapes() {
    let replay = |evs: &[HubLinkEvent]| {
        let mut log = HubLinkLog::new();
        for e in evs {
            log.record(e);
        }
        log.replay()
    };
    assert_eq!(replay(&[]), []);
    assert_eq!(replay(&[w(1, 3), Up { session: 1 }]), [w(1, 3), Up { session: 1 }]);
    assert_eq!(replay(&[w(1, 3), Up { session: 1 }, Down { session: 1 }]), [w(1, 3), Up { session: 1 }, AllFailed]);
    assert_eq!(
        replay(&[w(1, 3), Up { session: 1 }, Down { session: 1 }, Up { session: 2 }, w(4, 4)]),
        [w(1, 3), Up { session: 1 }, Up { session: 2 }, w(4, 4)]
    );
    assert_eq!(replay(&[AllFailed, w(2, 2)]), [AllFailed, w(2, 2)]);
    assert_eq!(replay(&[HubLinkEvent::CursorAhead { conv: "r".into() }]), [], "cursor_ahead 不补（新挂的名册没有这段连接上的游标）");
}

/// 本地 3 条的名册（创世、`node-a`、`node-b`）。
fn base_roster() -> Roster {
    let dev = Identity::generate("dev").unwrap();
    let g0 = Entry::genesis(&dev, &RecoveryKey::generate(), 1_796_000_000_000);
    let mut base = Roster::new(g0.hash());
    base.apply(g0.bytes()).unwrap();
    for cid in ["node-a", "node-b"] {
        let e = base.new_add(&dev, Identity::generate(cid).unwrap().member(Kind::Node), 1_796_000_000_000).unwrap();
        base.apply(e.bytes()).unwrap();
    }
    base
}

/// `dropped` 的键来自 Hub 发的 welcome，有上限 [`MAX_DROPPED_KEYS`]（= `pa_proto::MAX_SUBS`，Hub 一次 welcome 最多带的
/// 会话数）。正好这么多照常记，补喂和逐个喂一样；多一个就不再记新键、补喂 fail-closed（不带 welcome，新名册报落后，逐个喂的
/// 是追平：只严不松）；之后一次生效的 welcome 清掉，补喂恢复。出错或作恶的 Hub 每次换一批会话名，也涨不过上限。
/// 修之前没有上限。
#[test]
fn dropped_keys_capped_fail_closed() {
    let base = base_roster();
    let clock: Clock = Arc::new(|| UNIX_EPOCH + Duration::from_secs(1_796_000_000));
    let fresh = || {
        let mut s = SharedInner::from_roster(base.clone(), clock.clone(), Duration::from_secs(600), None);
        s.roster_seq = 3;
        s
    };
    // 第 `session` 段会话的 welcome：名册会话报 3 条，另外 `n - 1` 个这一段独有的会话
    let wide = |session: u64, n: usize| {
        let mut m: BTreeMap<String, i64> = (1..n).map(|i| (format!("sys/s{session}/k{i}"), 1)).collect();
        m.insert(DEFAULT_ROSTER_CONV.to_owned(), 3);
        HubLinkEvent::Welcome { session, heads: Some(m) }
    };
    let state = |s: &mut SharedInner| s.roster_state(&mut |_| {});
    for (n, overflow) in [(MAX_DROPPED_KEYS, false), (MAX_DROPPED_KEYS + 1, true)] {
        let (mut direct, mut log) = (fresh(), HubLinkLog::new());
        for e in [rw(1, 3), Up { session: 1 }, wide(2, n), Down { session: 2 }] {
            direct.on_hub_event(&e, DEFAULT_ROSTER_CONV, &mut |_| {});
            log.record(&e);
        }
        assert_eq!((log.0.dropped.len(), log.0.dropped_overflow), (n.min(MAX_DROPPED_KEYS), overflow), "{n} 个键");
        assert_eq!(direct.link.dropped.len(), n.min(MAX_DROPPED_KEYS), "{n} 个键：共享名册自己那份也有上限");
        let mut replayed = fresh();
        for e in log.replay() {
            replayed.on_hub_event(&e, DEFAULT_ROSTER_CONV, &mut |_| {});
        }
        assert_eq!(state(&mut direct), RosterState::CaughtUp, "{n} 个键");
        let want = if overflow { RosterState::Behind } else { RosterState::CaughtUp };
        assert_eq!(state(&mut replayed), want, "{n} 个键：补喂的");
        // 当前会话的 welcome 又来一次（生效）：清掉，补喂恢复
        let again = rw(1, 3);
        direct.on_hub_event(&again, DEFAULT_ROSTER_CONV, &mut |_| {});
        log.record(&again);
        assert!(log.0.dropped.is_empty() && !log.0.dropped_overflow, "{n} 个键：生效的 welcome 没清掉");
        let mut replayed = fresh();
        for e in log.replay() {
            replayed.on_hub_event(&e, DEFAULT_ROSTER_CONV, &mut |_| {});
        }
        assert_eq!(state(&mut replayed), RosterState::CaughtUp, "{n} 个键：清掉以后补喂的");
    }
    // 漏记的恰好是名册会话（满了以后才来的那个 welcome 报 Hub 多一条）：逐个喂的落后，补喂的也必须落后
    let (mut direct, mut log) = (fresh(), HubLinkLog::new());
    let filler = HubLinkEvent::Welcome { session: 2, heads: Some((0..MAX_DROPPED_KEYS).map(|i| (format!("sys/x{i}"), 1)).collect()) };
    for e in [rw(1, 3), Up { session: 1 }, filler, Down { session: 2 }, rw(3, 4), Down { session: 3 }] {
        direct.on_hub_event(&e, DEFAULT_ROSTER_CONV, &mut |_| {});
        log.record(&e);
    }
    assert!(!log.0.dropped.contains_key(DEFAULT_ROSTER_CONV) && log.0.dropped_overflow, "名册会话没记下");
    let mut replayed = fresh();
    for e in log.replay() {
        replayed.on_hub_event(&e, DEFAULT_ROSTER_CONV, &mut |_| {});
    }
    assert_eq!(state(&mut direct), RosterState::Behind);
    assert_eq!(state(&mut replayed), RosterState::Behind, "漏记了名册会话，补喂的比逐个喂的松");
    // 一直换会话名：涨不过上限
    let mut t = LinkTrack::default();
    feed(&mut t, &[rw(1, 3), Up { session: 1 }]);
    for s in 2..40 {
        feed(&mut t, &[wide(s, MAX_DROPPED_KEYS), Down { session: s }]);
    }
    assert_eq!((t.dropped.len(), t.dropped_overflow), (MAX_DROPPED_KEYS, true));
}

/// 补喂的名册在任何时刻都不比逐个喂的松。穷举 3 段会话上最长 5 个事件的所有序列（每段会话的 welcome 报 3 条
/// 或 4 条、`Up`、`Down`，加 `AllFailed`；本地有 3 条，报 4 条就是 Hub 多一条），当场和过了失联阈值各比一次：补喂的是
/// `CaughtUp` 时，逐个喂的也必须是。不要求相等：补喂的名册没有「追平过」的历史时失联计时不开始，可能比逐个喂的严。
/// 修之前 `w(1, 3) up(1) down(1) w(2, 4) down(2)`（Hub 多一条）逐个喂 `Behind`、补喂 `CaughtUp`，这里会挂。
#[test]
fn replay_never_looser_than_direct_feed() {
    let base = base_roster();
    let off = Arc::new(AtomicU64::new(0));
    let o = off.clone();
    let clock: Clock = Arc::new(move || UNIX_EPOCH + Duration::from_secs(1_796_000_000 + o.load(Ordering::SeqCst)));
    let t = Duration::from_secs(600);
    let fresh = || {
        let mut s = SharedInner::from_roster(base.clone(), clock.clone(), t, None);
        s.roster_seq = 3;
        s
    };
    let mut alphabet = vec![AllFailed];
    for s in 1..=3 {
        alphabet.extend([rw(s, 3), rw(s, 4), Up { session: s }, Down { session: s }]);
    }
    let state = |s: &mut SharedInner| s.roster_state(&mut |_| {});
    let mut checked = 0u32;
    for len in 0..=5u32 {
        for code in 0..alphabet.len().pow(len) {
            let mut c = code;
            let seq: Vec<&HubLinkEvent> = (0..len)
                .map(|_| {
                    let e = &alphabet[c % alphabet.len()];
                    c /= alphabet.len();
                    e
                })
                .collect();
            off.store(0, Ordering::SeqCst);
            let (mut direct, mut replayed, mut log) = (fresh(), fresh(), HubLinkLog::new());
            for e in &seq {
                direct.on_hub_event(e, DEFAULT_ROSTER_CONV, &mut |_| {});
                log.record(e);
            }
            for e in log.replay() {
                replayed.on_hub_event(&e, DEFAULT_ROSTER_CONV, &mut |_| {});
            }
            for when in ["当场", "过了失联阈值"] {
                let (d, r) = (state(&mut direct), state(&mut replayed));
                assert!(r != RosterState::CaughtUp || d == RosterState::CaughtUp, "{seq:?}，{when}：逐个喂 {d:?}，补喂 {r:?}");
                off.store(t.as_secs(), Ordering::SeqCst);
            }
            checked += 1;
        }
    }
    assert_eq!(checked, (0..=5).map(|l| 13u32.pow(l)).sum::<u32>());
}

//! `roster head` 的取值：完整 64 位累积哈希、越界报错、冻结报错不给哈希、这次运行之前落盘的高水位决定算不算覆盖到第 n 条。
//! 只读打开（高水位运行前后不变）由 `pamesh/tests/par2_lifecycle.rs` 走真实命令钉住。

use pa_e2e::{
    DEFAULT_ROSTER_CONV, Entry, Head, Identity, Incoming, Kind, NetGenesis, RecoveryKey, Roster, SharedRoster, SharedRosterConfig,
};

use super::head_report;
use crate::error::PameshError;

/// 共享名册追平到三条（device `mac` 建网，再加两个节点）。返回共享名册、mac、三条的真名册。
fn synced() -> (SharedRoster, Identity, Roster) {
    let mac = Identity::generate("mac").unwrap();
    let g0 = Entry::genesis(&mac, &RecoveryKey::generate(), 1_796_000_000_000);
    let mut truth = Roster::new(g0.hash());
    truth.apply(g0.bytes()).unwrap();
    let mut entries = vec![g0.clone()];
    for i in 1..3 {
        let e = truth.new_add(&mac, Identity::generate(&format!("node-{i}")).unwrap().member(Kind::Node), 1_796_000_000_000).unwrap();
        truth.apply(e.bytes()).unwrap();
        entries.push(e);
    }
    let shared = SharedRoster::new(NetGenesis(g0.hash()), SharedRosterConfig::default()).unwrap();
    shared.on_welcome(Some(3)).unwrap();
    for (i, e) in entries.iter().enumerate() {
        let seq = i as i64 + 1;
        shared.handle_roster(&Incoming { conv: DEFAULT_ROSTER_CONV, seq, cseq: seq, from: "mac", body: e.bytes() }).unwrap();
    }
    (shared, mac, truth)
}

#[test]
fn prints_full_acc_and_high_water() {
    let (shared, _, truth) = synced();
    for n in 0..3u32 {
        let want = truth.head_at(n).unwrap().h;
        let r = head_report(&shared, n, None).unwrap();
        assert_eq!(r.acc, hex::encode(want), "第 {n} 条");
        assert_eq!(r.acc.len(), 64);
        assert_eq!(Some(want), shared.acc_at(n));
        assert_eq!((r.n, r.roster_len, r.roster_state), (n, 3, "CaughtUp"));
        assert_eq!(r.high_water_n, None, "报的是这次运行之前落盘的，不是同步之后内存里的（{:?}）", shared.high_water());
        assert!(!r.covered_by_prior_high_water, "运行之前没有高水位，不算覆盖");
    }
    let prior = truth.head_at(1);
    assert!(head_report(&shared, 1, prior).unwrap().covered_by_prior_high_water, "运行之前的高水位到了第 1 条");
    assert!(head_report(&shared, 0, prior).unwrap().covered_by_prior_high_water, "高水位以下的都算");
    let r = head_report(&shared, 2, prior).unwrap();
    assert_eq!(r.high_water_n, Some(1));
    assert!(!r.covered_by_prior_high_water, "运行之前的高水位还没到第 2 条");
}

#[test]
fn out_of_range_is_an_error() {
    let (shared, _, _) = synced();
    let err = head_report(&shared, 3, None).unwrap_err();
    assert!(matches!(err, PameshError::InvalidArg(ref m) if m.contains("只有 3 条")), "{err}");
}

#[test]
fn frozen_roster_gives_no_hash() {
    let (shared, mac, _) = synced();
    shared.note_peer_head(&mac.fpr(), Head { n: 1, h: [7; 32] }).unwrap();
    let err = head_report(&shared, 1, None).unwrap_err();
    let msg = err.to_string();
    assert!(matches!(err, PameshError::E2e(_)) && msg.contains("名册已冻结"), "{msg}");
    let acc = hex::encode(shared.acc_at(1).unwrap());
    assert!(!msg.contains(&acc), "冻结时不输出哈希：{msg}");
}

//! 尝试表（尝试的作用域、生命周期和上限，`docs/specs/link-protocol.md` §6 的退避）。纯状态机，时刻用暂停的 tokio 钟。

use std::net::SocketAddr;
use std::time::Duration;
use tokio::time::Instant;

use super::sa;
use crate::direct::attempt::{Action, AttemptCfg, AttemptTable, BeginRefused, CandOutcome, EndWhy, Ignore, ReplyOutcome, Scope, Verdict};
use crate::direct::filter::Filter;
use crate::direct::probe::{self, Keys, Kind};
use crate::testkit::if_addr;
use crate::types::{AttemptId, Fpr, SessId};
use crate::wire::json::CandKind;

fn s(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn filt() -> Filter {
    Filter::new(&[if_addr("en0", "192.168.1.2")])
}

/// 本地身份 `local`、对端 `peer`、会话 `sess`。
fn sc(local: &str, peer: u8, sess: u8) -> Scope {
    Scope { local: local.into(), peer: Fpr([peer; 32]), sess: SessId([sess; 16]) }
}

fn table() -> AttemptTable {
    AttemptTable::new(AttemptCfg::default())
}

fn cands(list: &[&str]) -> Vec<(CandKind, SocketAddr)> {
    list.iter().map(|a| (CandKind::Host, sa(a))).collect()
}

fn ended(out: &[Action]) -> Vec<(AttemptId, EndWhy)> {
    out.iter()
        .filter_map(|a| match a {
            Action::Ended { a, why, .. } => Some((*a, *why)),
            _ => None,
        })
        .collect()
}

/// 应答方收到一个 `cand`（开着直连、候选 198.51.100.9:5000）。
fn cand(t: &mut AttemptTable, scope: &Scope, peer_cid: &str, a: [u8; 8], now: Instant, out: &mut Vec<Action>) -> CandOutcome {
    t.on_cand(scope, peer_cid, &AttemptId(a), &[a[0]; 32], &cands(&["198.51.100.9:5000"]), true, &filt(), now, out)
}

#[tokio::test(start_paused = true)]
async fn dup_a_not_overwritten_and_other_fields_checked() {
    // 成员 M 拿 A、B 之间正在进行的尝试的 `a` 发 `cand`：被忽略（记 link_cand_dup_a），原来的尝试照常
    let t0 = Instant::now();
    let mut t = table();
    let mut out = Vec::new();
    let ab = sc("b", 1, 1);
    let a = [0xAA; 8];
    assert_eq!(cand(&mut t, &ab, "a", a, t0, &mut out), CandOutcome::Accepted);
    let mb = sc("b", 2, 9);
    assert_eq!(
        t.on_cand(&mb, "m", &AttemptId(a), &[0xEE; 32], &cands(&["198.51.100.66:5000"]), true, &filt(), t0, &mut out),
        CandOutcome::Ignored(Ignore::DupA)
    );
    // 另一个本地身份收到同一个 `a` 也一样
    assert_eq!(cand(&mut t, &sc("c", 1, 1), "a", a, t0, &mut out), CandOutcome::Ignored(Ignore::DupA));
    assert!(out.is_empty(), "不顶掉原来的");
    let want = Keys::derive(&[0xAA; 32]);
    assert_eq!(*t.psk(&ab, &AttemptId(a)).unwrap(), *want.psk);
    // QUIC 第 1 条里的（本地身份，对端，sess，a）有一项对不上：不认
    let from = sa("198.51.100.9:5000");
    assert!(t.quic_admit(&mb, &AttemptId(a), from).is_none());
    assert!(t.quic_admit(&sc("b", 1, 2), &AttemptId(a), from).is_none());
    assert!(t.quic_admit(&sc("x", 1, 1), &AttemptId(a), from).is_none());
    assert!(t.quic_admit(&sc("b", 3, 1), &AttemptId(a), from).is_none());
    assert!(t.quic_admit(&ab, &AttemptId([0xAB; 8]), from).is_none());
    assert_eq!(*t.quic_admit(&ab, &AttemptId(a), from).unwrap(), *want.psk);
    // 四项都对，但来源不在这个尝试的探测地址集合里（M 的候选只在它那个被忽略的 `cand` 里）：不认
    assert!(t.quic_admit(&ab, &AttemptId(a), sa("198.51.100.66:5000")).is_none());
    // 读完第 1 条、还没挂上的同时最多 2 条：第 3 条不认，放掉一条以后又认
    assert!(t.quic_admit(&ab, &AttemptId(a), from).is_some());
    assert!(t.quic_admit(&ab, &AttemptId(a), from).is_none());
    t.quic_release(&AttemptId(a));
    assert!(t.quic_admit(&ab, &AttemptId(a), from).is_some());
    // `route` CTRL 只在同一个会话里认
    t.on_route_ctrl(&mb, &AttemptId(a), t0, &mut out);
    t.end(&mb, &AttemptId(a), EndWhy::SessionEnded, t0, &mut out);
    assert!(t.has_aid(&a));
    // 主控方：撞上已有的 `a` 不会发生（重新随机），begin 返回的 `a` 都不一样
    let mut seen = std::collections::HashSet::new();
    for i in 0..8u8 {
        let (x, _) = t.begin(sc("a", 10 + i, 1), t0).unwrap();
        assert!(seen.insert(x.0) && x.0 != a);
    }
}

#[tokio::test(start_paused = true)]
async fn cand_token_bucket_before_off() {
    // 连发 4 个，第 4 个被忽略、记 link_cand_rate；关了直连时第 4 个也不回 `off`（桶排在前面）
    let t0 = Instant::now();
    let f = filt();
    let mut t = table();
    let mut out = Vec::new();
    let scope = sc("b", 1, 1);
    let off = |t: &mut AttemptTable, a: u8, now: Instant, out: &mut Vec<Action>| {
        t.on_cand(&scope, "a", &AttemptId([a; 8]), &[a; 32], &[], false, &f, now, out)
    };
    assert_eq!(off(&mut t, 1, t0, &mut out), CandOutcome::Off);
    assert_eq!(off(&mut t, 2, t0, &mut out), CandOutcome::Off);
    assert_eq!(off(&mut t, 3, t0, &mut out), CandOutcome::Off);
    assert_eq!(off(&mut t, 4, t0, &mut out), CandOutcome::Ignored(Ignore::Rate));
    assert_eq!(off(&mut t, 5, t0 + ms(9999), &mut out), CandOutcome::Ignored(Ignore::Rate));
    assert_eq!(off(&mut t, 6, t0 + s(10), &mut out), CandOutcome::Off, "每 10 秒补 1 个");
    assert_eq!(off(&mut t, 7, t0 + s(10), &mut out), CandOutcome::Ignored(Ignore::Rate));
    // 别的（本地身份，对端）有自己的桶
    let other = sc("b", 2, 1);
    assert_eq!(t.on_cand(&other, "x", &AttemptId([8; 8]), &[8; 32], &[], false, &f, t0, &mut out), CandOutcome::Off);
    // 开着直连：前 3 个都登记（新的顶掉旧的），第 4 个被忽略
    let mut t = table();
    let mut out = Vec::new();
    for (i, a) in [11u8, 12, 13].into_iter().enumerate() {
        assert_eq!(cand(&mut t, &scope, "a", [a; 8], t0, &mut out), CandOutcome::Accepted, "第 {i} 个");
    }
    assert_eq!(cand(&mut t, &scope, "a", [14; 8], t0, &mut out), CandOutcome::Ignored(Ignore::Rate));
    assert_eq!(ended(&out), vec![(AttemptId([11; 8]), EndWhy::Replaced), (AttemptId([12; 8]), EndWhy::Replaced)]);
    // 最多攒 3 个
    assert_eq!(cand(&mut t, &scope, "a", [15; 8], t0 + s(100), &mut out), CandOutcome::Accepted);
    assert_eq!(cand(&mut t, &scope, "a", [16; 8], t0 + s(100), &mut out), CandOutcome::Accepted);
    assert_eq!(cand(&mut t, &scope, "a", [17; 8], t0 + s(100), &mut out), CandOutcome::Accepted);
    assert_eq!(cand(&mut t, &scope, "a", [18; 8], t0 + s(100), &mut out), CandOutcome::Ignored(Ignore::Rate));
}

#[tokio::test(start_paused = true)]
async fn seen_a_ignored_before_bucket() {
    // 重复的 `cand`（`a` 在这个会话最近 8 个里）：忽略，不耗令牌
    let t0 = Instant::now();
    let mut t = table();
    let mut out = Vec::new();
    let scope = sc("b", 1, 1);
    assert_eq!(cand(&mut t, &scope, "a", [1; 8], t0, &mut out), CandOutcome::Accepted);
    for _ in 0..5 {
        assert_eq!(cand(&mut t, &scope, "a", [1; 8], t0, &mut out), CandOutcome::Ignored(Ignore::Seen));
    }
    assert_eq!(cand(&mut t, &scope, "a", [2; 8], t0, &mut out), CandOutcome::Accepted);
    assert_eq!(cand(&mut t, &scope, "a", [3; 8], t0, &mut out), CandOutcome::Accepted);
}

#[tokio::test(start_paused = true)]
async fn one_per_pair_and_opposite_directions() {
    let t0 = Instant::now();
    let mut out = Vec::new();
    // 这一对在别的会话里有应答方的尝试：新的被忽略
    let mut t = table();
    assert_eq!(cand(&mut t, &sc("b", 1, 1), "a", [1; 8], t0, &mut out), CandOutcome::Accepted);
    assert_eq!(cand(&mut t, &sc("b", 1, 2), "a", [2; 8], t0, &mut out), CandOutcome::Ignored(Ignore::Collide));
    assert_eq!(t.begin(sc("b", 1, 3), t0), Err(BeginRefused::Pair), "主控方也发起不了");
    // 方向相反的两个会话撞上：发起方 cid 小的那个留下。本端 "b" 在 1 号会话当主控方，对方 "a" 在 2 号会话发来 `cand`：
    // 对方的小，本端放弃自己的（不算失败、不动退避）
    let mut t = table();
    let mine = t.begin(sc("b", 1, 1), t0).unwrap().0;
    assert_eq!(cand(&mut t, &sc("b", 1, 2), "a", [7; 8], t0, &mut out), CandOutcome::Accepted);
    assert_eq!(ended(&out), vec![(mine, EndWhy::Yielded)]);
    assert!(!EndWhy::Yielded.is_failure() && EndWhy::Yielded.route_why().is_none());
    out.clear();
    // 本端的小：忽略对方的 `cand`，自己的照常
    let mut t = table();
    let mine = t.begin(sc("a", 2, 1), t0).unwrap().0;
    assert_eq!(cand(&mut t, &sc("a", 2, 2), "b", [7; 8], t0, &mut out), CandOutcome::Ignored(Ignore::Collide));
    assert!(out.is_empty() && t.has_aid(&mine.0));
}

#[tokio::test(start_paused = true)]
async fn host_wide_caps() {
    let t0 = Instant::now();
    let mut out = Vec::new();
    // 每个 `LinkHost` 第 9 个应答方的尝试被忽略
    let mut t = table();
    for p in 1..=8u8 {
        assert_eq!(cand(&mut t, &sc("b", p, 1), "a", [p; 8], t0, &mut out), CandOutcome::Accepted);
    }
    assert_eq!(cand(&mut t, &sc("b", 9, 1), "a", [9; 8], t0, &mut out), CandOutcome::Ignored(Ignore::Busy));
    assert_eq!(t.counts(), (0, 8));
    // 本端发起的也是 8 个，两种各算各的
    for p in 11..=18u8 {
        assert!(t.begin(sc("b", p, 1), t0).is_ok());
    }
    assert_eq!(t.begin(sc("b", 19, 1), t0), Err(BeginRefused::Busy));
    assert_eq!(t.counts(), (8, 8));
    // 结束一个就空出一个
    t.end_session(&sc("b", 11, 1), t0, &mut out);
    assert!(t.begin(sc("b", 19, 1), t0).is_ok());
}

#[tokio::test(start_paused = true)]
async fn initiator_gap_and_backoff() {
    let t0 = Instant::now();
    let f = filt();
    let mut t = table();
    let mut out = Vec::new();
    let scope = sc("a", 1, 1);
    let (a, pk) = t.begin(scope.clone(), t0).unwrap();
    // 对方回 `off`：失败、按 `docs/specs/link-protocol.md` §6 退避
    assert_eq!(t.on_reply(&scope, &a, &pk, &[], Some("off"), &f, t0 + s(1), &mut out), ReplyOutcome::Ended);
    assert_eq!(ended(&out), vec![(a, EndWhy::PeerOff)]);
    assert_eq!(EndWhy::PeerOff.route_why(), Some("off"));
    // 离上一次发起不到 10 秒
    assert_eq!(t.begin(scope.clone(), t0 + s(9)), Err(BeginRefused::Gap));
    // 退避第一档 30 秒 × 0.8–1.2：24 秒之前一定不到点，37 秒以后一定到点
    assert_eq!(t.begin(scope.clone(), t0 + s(1) + ms(23_900)), Err(BeginRefused::Backoff));
    let (a2, pk2) = t.begin(scope.clone(), t0 + s(1) + ms(36_100)).unwrap();
    let t1 = t0 + s(1) + ms(36_100);
    // 第二档 2 分钟
    t.on_reply(&scope, &a2, &pk2, &[], Some("none"), &f, t1, &mut out);
    assert_eq!(t.begin(scope.clone(), t1 + s(95)), Err(BeginRefused::Backoff));
    // 网络变化重置退避，但「至少隔 10 秒」照样管
    t.network_changed(t1 + s(5), &mut out);
    assert_eq!(t.begin(scope.clone(), t1 + s(6)), Err(BeginRefused::Gap));
    assert!(t.begin(scope.clone(), t1 + s(10)).is_ok());
    // 别的会话不受这个会话的间隔和退避管（但同一对同时只能一个）
    out.clear();
    t.end_session(&scope, t1 + s(10), &mut out);
    assert!(t.begin(sc("a", 1, 2), t1 + s(10)).is_ok());
}

#[tokio::test(start_paused = true)]
async fn backoff_levels_with_jitter() {
    // 30 秒、2 分钟、10 分钟，之后每 10 分钟；每档乘 0.8–1.2
    let t0 = Instant::now();
    let mut t = table();
    let scope = sc("a", 1, 1);
    let mut now = t0;
    let mut gaps = Vec::new();
    t.begin(scope.clone(), now).unwrap();
    for _ in 0..4 {
        // `cand` 进重传缓冲起 60 秒还没写出去：失败
        now += s(60);
        let mut o = Vec::new();
        t.poll(now, &mut o);
        assert!(matches!(ended(&o)[..], [(_, EndWhy::Unwritten)]), "{o:?}");
        let failed = now;
        while t.begin(scope.clone(), now).is_err() {
            now += s(1);
        }
        gaps.push((now - failed).as_secs());
    }
    assert!((24..=37).contains(&gaps[0]), "{gaps:?}");
    assert!((96..=145).contains(&gaps[1]), "{gaps:?}");
    assert!((480..=721).contains(&gaps[2]) && (480..=721).contains(&gaps[3]), "{gaps:?}");
    // 抖动：100 个会话的第一档不全一样
    let f = filt();
    let mut set = std::collections::BTreeSet::new();
    for i in 0..100u8 {
        let mut t = table();
        let scope = sc("a", i, 1);
        let (a, pk) = t.begin(scope.clone(), t0).unwrap();
        let mut out = Vec::new();
        t.on_reply(&scope, &a, &pk, &[], Some("off"), &f, t0, &mut out);
        let mut k = 10;
        while t.begin(scope.clone(), t0 + s(k)).is_err() {
            k += 1;
        }
        set.insert(k);
    }
    assert!(set.len() > 3 && *set.first().unwrap() >= 24 && *set.last().unwrap() <= 37, "{set:?}");
}

#[tokio::test(start_paused = true)]
async fn lifetimes() {
    let t0 = Instant::now();
    let f = filt();
    let mut out = Vec::new();
    let scope = sc("a", 1, 1);
    // 主控方：`cand` 从最后一次写出算 60 秒等回复；重写一次重新计时
    let mut t = table();
    let (a, _) = t.begin(scope.clone(), t0).unwrap();
    t.cand_written(&a, t0 + s(1));
    t.cand_written(&a, t0 + s(30));
    t.poll(t0 + s(89), &mut out);
    assert!(out.is_empty());
    t.poll(t0 + s(90), &mut out);
    assert_eq!(ended(&out), vec![(a, EndWhy::ReplyTimeout)]);
    assert!(EndWhy::ReplyTimeout.is_failure());
    // 收到回复起 25 秒（正在拨的放弃）
    out.clear();
    let mut t = table();
    let (a, pk) = t.begin(scope.clone(), t0).unwrap();
    t.cand_written(&a, t0);
    let peer = sa("198.51.100.9:5000");
    assert_eq!(t.on_reply(&scope, &a, &pk, &cands(&["198.51.100.9:5000"]), None, &f, t0 + s(50), &mut out), ReplyOutcome::Started);
    assert_eq!(t.next_wake(t0 + s(50)), Some(t0 + s(50) + ms(200)), "下一轮探测");
    // 回应第一个探测：验证了、开始拨（拨号由调用方做，这里一直不报结果）
    let hk = Keys::derive(&pk).hk;
    let nonce = out
        .iter()
        .find_map(|x| match x {
            Action::Send { to, data, .. } if *to == peer => probe::decode(&hk, data).map(|p| p.nonce),
            _ => None,
        })
        .unwrap();
    out.clear();
    t.on_packet(peer, None, &probe::encode(&hk, Kind::Response, &a.0, nonce), &f, t0 + s(50) + ms(30), &mut out);
    assert!(out.iter().any(|x| matches!(x, Action::Dial { addr, .. } if *addr == peer)), "{out:?}");
    out.clear();
    t.cand_written(&a, t0 + s(55)); // 收到回复以后再写出不再挪时限
    t.poll(t0 + s(74), &mut out);
    assert!(ended(&out).is_empty());
    t.poll(t0 + s(75), &mut out);
    assert_eq!(ended(&out), vec![(a, EndWhy::Timeout)]);
    // 同一个回复第二次、`pk` 不对、`a` 不是这个会话的：忽略
    out.clear();
    let mut t = table();
    let (a, pk) = t.begin(scope.clone(), t0).unwrap();
    assert_eq!(t.on_reply(&scope, &a, &[0; 32], &[], None, &f, t0, &mut out), ReplyOutcome::Ignored);
    assert_eq!(t.on_reply(&sc("a", 1, 2), &a, &pk, &[], None, &f, t0, &mut out), ReplyOutcome::Ignored);
    assert_eq!(t.on_reply(&scope, &AttemptId([3; 8]), &pk, &[], None, &f, t0, &mut out), ReplyOutcome::Ignored);
    assert_eq!(t.on_reply(&scope, &a, &pk, &[], None, &f, t0, &mut out), ReplyOutcome::Started);
    assert_eq!(t.on_reply(&scope, &a, &pk, &[], None, &f, t0, &mut out), ReplyOutcome::Ignored);
    // 应答方：回复从最后一次写出算 40 秒
    out.clear();
    let mut t = table();
    let rs = sc("b", 1, 1);
    cand(&mut t, &rs, "a", [5; 8], t0, &mut out);
    t.reply_written(&AttemptId([5; 8]), t0 + s(1), &mut out);
    t.reply_written(&AttemptId([5; 8]), t0 + s(21), &mut out);
    t.poll(t0 + s(60), &mut out);
    assert!(ended(&out).is_empty());
    t.poll(t0 + s(61), &mut out);
    assert_eq!(ended(&out), vec![(AttemptId([5; 8]), EndWhy::Timeout)]);
    // 回复进重传缓冲起 60 秒还没写出去
    out.clear();
    let mut t = table();
    cand(&mut t, &rs, "a", [6; 8], t0, &mut out);
    t.poll(t0 + s(60), &mut out);
    assert_eq!(ended(&out), vec![(AttemptId([6; 8]), EndWhy::Unwritten)]);
}

#[tokio::test(start_paused = true)]
async fn ends_by_route_ctrl_session_end_revocation_freeze() {
    let t0 = Instant::now();
    let mut out = Vec::new();
    let mut t = table();
    let rs = sc("b", 1, 1);
    cand(&mut t, &rs, "a", [5; 8], t0, &mut out);
    t.on_route_ctrl(&rs, &AttemptId([5; 8]), t0, &mut out);
    assert_eq!(ended(&out), vec![(AttemptId([5; 8]), EndWhy::RouteCtrl)]);
    // 会话结束：结束它的尝试，丢掉它的「最近 8 个 a」
    out.clear();
    cand(&mut t, &rs, "a", [6; 8], t0 + s(10), &mut out);
    t.end_session(&rs, t0 + s(10), &mut out);
    assert_eq!(ended(&out), vec![(AttemptId([6; 8]), EndWhy::SessionEnded)]);
    assert!(t.was_attached(&rs, &AttemptId([6; 8])), "小表丢了：查不到当挂过");
    // 对方被吊销（所有本地身份）、本端名册冻结（所有对端）
    out.clear();
    let mut t = table();
    cand(&mut t, &sc("b", 1, 1), "a", [1; 8], t0, &mut out);
    cand(&mut t, &sc("c", 1, 1), "a", [2; 8], t0, &mut out);
    cand(&mut t, &sc("b", 2, 1), "x", [3; 8], t0, &mut out);
    t.end_matching(None, Some(&Fpr([1; 32])), t0, &mut out);
    let mut e = ended(&out);
    e.sort_by_key(|x| x.0.0);
    assert_eq!(e, vec![(AttemptId([1; 8]), EndWhy::SessionEnded), (AttemptId([2; 8]), EndWhy::SessionEnded)]);
    t.end_matching(Some("b"), None, t0, &mut out);
    assert!(t.is_empty());
}

/// 给尝试 `a`（钥匙由 `pk` 派生）造一个从 `from` 来的合法探测。
fn probe_from(pk: &[u8; 32], a: [u8; 8], nonce: u64) -> [u8; 38] {
    probe::encode(&Keys::derive(pk).hk, Kind::Probe, &a, nonce)
}

fn sends(out: &[Action]) -> Vec<SocketAddr> {
    out.iter()
        .filter_map(|a| match a {
            Action::Send { to, .. } => Some(*to),
            _ => None,
        })
        .collect()
}

#[tokio::test(start_paused = true)]
async fn after_end_keys_gone_and_set_lingers_5s() {
    let t0 = Instant::now();
    let f = filt();
    let mut out = Vec::new();
    let mut t = table();
    let rs = sc("b", 1, 1);
    let a = [5u8; 8];
    let pk = [5u8; 32];
    let peer = sa("198.51.100.9:5000");
    cand(&mut t, &rs, "a", a, t0, &mut out);
    t.reply_written(&AttemptId(a), t0, &mut out);
    out.clear();
    t.on_packet(peer, None, &probe_from(&pk, a, 1), &f, t0, &mut out);
    assert_eq!(sends(&out), vec![peer], "回了");
    assert!(t.in_probe_set(peer) && t.long_header_ok(peer, t0));
    // 探测 HMAC 不对、尝试 ID 不对：被忽略
    out.clear();
    t.on_packet(peer, None, &probe_from(&[9; 32], a, 2), &f, t0 + s(1), &mut out);
    t.on_packet(peer, None, &probe_from(&pk, [6; 8], 3), &f, t0 + s(1), &mut out);
    assert!(out.is_empty());
    t.on_route_ctrl(&rs, &AttemptId(a), t0 + s(2), &mut out);
    // 结束以后：同一个 `a` 再来的探测、QUIC 握手都不认；集合再留 5 秒，只给长包头过滤
    out.clear();
    t.on_packet(peer, None, &probe_from(&pk, a, 4), &f, t0 + s(3), &mut out);
    assert!(out.is_empty());
    assert!(!t.has_aid(&a));
    assert!(t.quic_admit(&rs, &AttemptId(a), peer).is_none());
    assert!(t.psk(&rs, &AttemptId(a)).is_none());
    assert!(!t.in_probe_set(peer), "accept 第 1 步不再认");
    assert!(t.long_header_ok(peer, t0 + s(2) + ms(4999)));
    assert!(!t.long_header_ok(peer, t0 + s(2) + s(5)));
    t.poll(t0 + s(8), &mut out);
    assert_eq!(t.next_wake(t0 + s(8)), None, "清干净了");
}

#[tokio::test(start_paused = true)]
async fn one_route_per_a_and_recent_8() {
    let t0 = Instant::now();
    let mut out = Vec::new();
    let mut t = table();
    let rs = sc("b", 1, 1);
    // 同一个 `a` 的两条 QUIC 连接：先确认的挂上（尝试结束），后确认的回 BYE `busy`
    cand(&mut t, &rs, "a", [1; 8], t0, &mut out);
    let from = sa("198.51.100.9:5000");
    assert!(t.quic_admit(&rs, &AttemptId([1; 8]), from).is_some());
    assert!(t.quic_admit(&rs, &AttemptId([1; 8]), from).is_some());
    assert!(t.quic_admit(&rs, &AttemptId([1; 8]), from).is_none(), "每个尝试最多 2 条没挂上的");
    t.quic_release(&AttemptId([1; 8]));
    assert!(t.quic_admit(&rs, &AttemptId([1; 8]), from).is_some());
    assert!(t.quic_admit(&rs, &AttemptId([1; 8]), sa("198.51.100.10:5000")).is_none(), "来源不在这个尝试的集合里");
    assert!(!t.was_attached(&rs, &AttemptId([1; 8])));
    assert!(t.try_attach(&rs, &AttemptId([1; 8]), t0, &mut out));
    assert_eq!(ended(&out), vec![(AttemptId([1; 8]), EndWhy::Attached)]);
    assert!(!t.try_attach(&rs, &AttemptId([1; 8]), t0, &mut out), "busy");
    assert!(t.was_attached(&rs, &AttemptId([1; 8])));
    // 再来同一个 `a` 的 `cand`：在表里，忽略
    assert_eq!(cand(&mut t, &rs, "a", [1; 8], t0 + s(10), &mut out), CandOutcome::Ignored(Ignore::Seen));
    // 尝试本身到了时限也不影响挂上（握手已经用 psk 认证过了）
    out.clear();
    cand(&mut t, &rs, "a", [2; 8], t0 + s(10), &mut out);
    t.poll(t0 + s(80), &mut out);
    assert_eq!(ended(&out), vec![(AttemptId([2; 8]), EndWhy::Unwritten)]);
    assert!(t.try_attach(&rs, &AttemptId([2; 8]), t0 + s(80), &mut out));
    // 一个会话里连起 9 个尝试以后，第一个的 `a` 不在表里：复核时当作挂过，`cand` 时当作新的
    let mut t = table();
    let mut now = t0;
    for i in 1..=9u8 {
        assert_eq!(cand(&mut t, &rs, "a", [i; 8], now, &mut out), CandOutcome::Accepted);
        now += s(10);
    }
    assert!(t.was_attached(&rs, &AttemptId([1; 8])));
    assert!(!t.try_attach(&rs, &AttemptId([1; 8]), now, &mut out));
    assert!(!t.was_attached(&rs, &AttemptId([2; 8])));
    assert_eq!(cand(&mut t, &rs, "a", [1; 8], now, &mut out), CandOutcome::Accepted);
    // 别的会话的小表各管各的
    assert!(t.was_attached(&sc("b", 1, 2), &AttemptId([9; 8])));
}

#[tokio::test(start_paused = true)]
async fn forged_sources_cap_the_probe_set() {
    // 截下一个合法探测、用 100 个伪造来源重放：探测地址集合不超过 24 个，长包头过滤只放过这些地址
    let t0 = Instant::now();
    let f = filt();
    let mut out = Vec::new();
    let mut t = table();
    let scope = sc("a", 1, 1);
    let (a, pk) = t.begin(scope.clone(), t0).unwrap();
    let c: Vec<(CandKind, SocketAddr)> = (1..=16).map(|i| (CandKind::Host, sa(&format!("198.51.100.{i}:5000")))).collect();
    t.on_reply(&scope, &a, &pk, &c, None, &f, t0, &mut out);
    let p = probe_from(&pk, a.0, 42);
    let mut replies = 0;
    for i in 0..100u16 {
        out.clear();
        t.on_packet(sa(&format!("203.0.113.7:{}", 10000 + i)), None, &p, &f, t0, &mut out);
        replies += sends(&out).iter().filter(|to| to.ip() == super::ip("203.0.113.7")).count();
    }
    assert_eq!(t.indexed(), 24);
    assert_eq!(replies, 16, "8 个 prflx 各回一个回应、各开始一个 triggered check");
    assert!(t.long_header_ok(sa("203.0.113.7:10007"), t0));
    assert!(!t.long_header_ok(sa("203.0.113.7:10008"), t0));
    assert!(t.in_probe_set(sa("198.51.100.16:5000")));
    // 两个尝试的集合里都有的地址：一个结束了，另一个还在，照样认
    let scope2 = sc("a", 2, 1);
    let (a2, pk2) = t.begin(scope2.clone(), t0).unwrap();
    t.on_reply(&scope2, &a2, &pk2, &c[..1], None, &f, t0, &mut out);
    assert_eq!(t.indexed(), 24);
    t.end_session(&scope, t0, &mut out);
    assert!(t.in_probe_set(sa("198.51.100.1:5000")));
    assert!(!t.in_probe_set(sa("198.51.100.2:5000")));
    assert_eq!(t.indexed(), 1);
}

#[tokio::test(start_paused = true)]
async fn netchg_and_network_change_abandon_without_failure() {
    let t0 = Instant::now();
    let mut out = Vec::new();
    let mut t = table();
    let scope = sc("a", 1, 1);
    let (a, _) = t.begin(scope.clone(), t0).unwrap();
    // 主控方收到 `netchg`：放弃（不算失败、不发 route），每个会话每 10 秒最多处理一个
    assert!(t.peer_netchg(&scope, t0 + s(1), &mut out));
    assert_eq!(ended(&out), vec![(a, EndWhy::Abandoned)]);
    assert!(!EndWhy::Abandoned.is_failure() && EndWhy::Abandoned.route_why().is_none());
    assert!(!t.peer_netchg(&scope, t0 + s(10), &mut out));
    assert!(t.peer_netchg(&scope, t0 + s(11), &mut out));
    // 不动退避，10 秒间隔到了就重新发起
    assert_eq!(t.begin(scope.clone(), t0 + s(9)), Err(BeginRefused::Gap));
    let (a2, _) = t.begin(scope.clone(), t0 + s(10)).unwrap();
    // 本机网络变化：主控方的尝试全部放弃，应答方的不动
    out.clear();
    cand(&mut t, &sc("a", 2, 1), "z", [7; 8], t0 + s(10), &mut out);
    t.network_changed(t0 + s(12), &mut out);
    assert_eq!(ended(&out), vec![(a2, EndWhy::Abandoned)]);
    assert!(t.has_aid(&[7; 8]));
}

/// 从 `from` 起每秒试一次，直到 `begin` 成功（成功的那次登记了一个新尝试）：返回时刻和 `a`。
fn first_begin(t: &mut AttemptTable, scope: &Scope, from: Instant) -> (Instant, AttemptId) {
    let mut now = from;
    loop {
        match t.begin(scope.clone(), now) {
            Ok((a, _)) => return (now, a),
            Err(_) => now += s(1),
        }
    }
}

#[tokio::test(start_paused = true)]
async fn verdicts_drive_backoff() {
    let t0 = Instant::now();
    let scope = sc("a", 1, 1);
    let mut out = Vec::new();
    // `noping` 算失败，一次走一档退避（`docs/specs/link-protocol.md` §6）（30 秒、120 秒，各乘 0.8–1.2）。先发起、挂上：不认识的会话的结论忽略，
    // 见下面 `ended_session_state_not_recreated`
    let mut t = table();
    let (_, a) = first_begin(&mut t, &scope, t0);
    assert!(t.try_attach(&scope, &a, t0, &mut out));
    t.verdict(&scope, Verdict::NoPing, t0 + s(1));
    let (t1, a) = first_begin(&mut t, &scope, t0 + s(1));
    assert!((t0 + s(25)..=t0 + s(38)).contains(&t1), "{:?}", t1 - t0);
    assert!(t.try_attach(&scope, &a, t1, &mut out));
    t.verdict(&scope, Verdict::NoPing, t1);
    let (t2, a) = first_begin(&mut t, &scope, t1);
    assert!((t1 + s(96)..=t1 + s(145)).contains(&t2), "第二档：{:?}", t2 - t1);
    // 验证过一次就清零，只剩 10 秒间隔
    assert!(t.try_attach(&scope, &a, t2, &mut out));
    t.verdict(&scope, Verdict::Ok, t2 + s(1));
    let (t3, _) = first_begin(&mut t, &scope, t2 + s(1));
    assert_eq!(t3, t2 + s(10), "成功清掉了退避，只剩 10 秒间隔");
    // 网络变化也清零
    let mut t = table();
    let (_, a) = first_begin(&mut t, &scope, t0);
    t.try_attach(&scope, &a, t0, &mut out);
    t.verdict(&scope, Verdict::NoPing, t0);
    t.network_changed(t0 + s(2), &mut out);
    let (t1, _) = first_begin(&mut t, &scope, t0 + s(2));
    assert_eq!(t1, t0 + s(10));
}

/// 「结束」：`end_session` 丢掉了会话的状态（最近 8 个 `a`、退避）以后，晚到的 `verdict`、`peer_netchg` 不再给这个
/// 会话新建一份。原来两者经 `entry().or_default()` 重建，`node::direct::tick` 每个会话
/// 只调一次 `end_session`，重建的状态再没人删。应答方收到 `cand` 那条（`on_cand` → `register`）尝试表分不出「结束了的会话」
/// 和「第一次来 `cand` 的新会话」，在 `tick` 那层挡（会话不在 Active 时丢掉对方触发的事），见
/// `tests::vnet_e2e::cand_in_closing_leaves_no_sess_state`。
#[tokio::test(start_paused = true)]
async fn ended_session_state_not_recreated() {
    let t0 = Instant::now();
    let mut t = table();
    let mut out = Vec::new();
    // 主控方：会话 1 进了结束中，tick 调过 end_session；之后才验证完新直连
    let s1 = sc("a", 1, 1);
    t.begin(s1.clone(), t0).unwrap();
    t.end_session(&s1, t0, &mut out);
    assert_eq!(t.sessions_len(), 0);
    t.verdict(&s1, Verdict::NoPing, t0 + s(3));
    // 主控方：会话 2 结束中收到 `netchg`
    let s2 = sc("a", 1, 2);
    t.end_session(&s2, t0, &mut out);
    t.peer_netchg(&s2, t0 + s(3), &mut out);
    t.poll(t0 + s(120), &mut out);
    assert!(t.is_empty());
    assert_eq!(t.sessions_len(), 0, "state of ended sessions recreated and never dropped");
}

/// `docs/specs/link-protocol.md` §6 的有流退避缩短：有活跃通道时缩短直连重试退避阶梯为 [30s, 1m, 2m]，0->活跃截断既有 10m 退避至 <=2m，
/// 活跃->0 恢复原阶梯，双对称 NAT 且无端口映射时禁用缩短。
#[tokio::test(start_paused = true)]
async fn active_channels_shorten_backoff_and_dual_sym_nat_disables() {
    let t0 = Instant::now();
    let scope = sc("a", 1, 1);
    let mut out = Vec::new();
    let mut t = table();

    // 1. 有活跃通道（且非双对称 NAT）：连续 3 次失败后第 3 档退避上限 120s*1.2 = 144s（而非 600s）
    let (_, a1) = first_begin(&mut t, &scope, t0);
    t.set_session_activity(&scope, true, false, t0);
    assert!(t.try_attach(&scope, &a1, t0, &mut out));
    t.verdict(&scope, Verdict::NoPing, t0);
    let (t1, a2) = first_begin(&mut t, &scope, t0);
    assert!((t0 + s(24)..=t0 + s(37)).contains(&t1), "活跃第 1 档 ~30s：{:?}", t1 - t0);

    assert!(t.try_attach(&scope, &a2, t1, &mut out));
    t.verdict(&scope, Verdict::NoPing, t1);
    let (t2, a3) = first_begin(&mut t, &scope, t1);
    assert!((t1 + s(48)..=t1 + s(73)).contains(&t2), "活跃第 2 档 ~60s：{:?}", t2 - t1);

    assert!(t.try_attach(&scope, &a3, t2, &mut out));
    t.verdict(&scope, Verdict::NoPing, t2);
    let (t3, _) = first_begin(&mut t, &scope, t2);
    assert!((t2 + s(96)..=t2 + s(145)).contains(&t3), "活跃第 3 档 ~120s（而非 600s）：{:?}", t3 - t2);

    // 2. 无活跃通道进入第 3 档（~600s）后，从 0 变成有活跃通道：立即截断剩余退避至 <= 120s
    let mut t = table();
    let s2 = sc("a", 2, 1);
    let mut now = t0;
    for _ in 0..3 {
        let (ts, a) = first_begin(&mut t, &s2, now);
        assert!(t.try_attach(&s2, &a, ts, &mut out));
        t.verdict(&s2, Verdict::NoPing, ts);
        now = ts;
    }
    // 刚进入第 3 档（空闲阶梯 480s..=720s）：200s 时还被退避挡着
    assert_eq!(t.begin(s2.clone(), now + s(200)), Err(BeginRefused::Backoff));
    // 现在新开通道（0 -> active）：退避上限立即收紧到 now + 200 + 120s 以内
    t.set_session_activity(&s2, true, false, now + s(200));
    let (resumed, _) = first_begin(&mut t, &s2, now + s(200));
    assert!(resumed <= now + s(321), "0->活跃应截断 10m 退避至 <=2m，实际 {:?}", resumed - (now + s(200)));

    // 3. 双对称 NAT 且无端口映射（本端 local_sym_no_pm=true 且对端回复了多个不同端口 srflx）：禁用有流退避缩短，保持 10m 阶梯
    let mut t = table();
    let s3 = sc("a", 3, 1);
    let f = filt();
    let (a, pk) = t.begin(s3.clone(), t0).unwrap();
    t.on_reply(
        &s3,
        &a,
        &pk,
        &[(CandKind::Srflx, sa("203.0.113.9:40001")), (CandKind::Srflx, sa("203.0.113.9:40002"))],
        None,
        &f,
        t0,
        &mut out,
    );
    t.set_session_activity(&s3, true, true, t0);
    // 连续失败 3 次（含当前正在进行中的这次）
    assert!(t.try_attach(&s3, &a, t0, &mut out));
    t.verdict(&s3, Verdict::NoPing, t0);
    let (t1, a2) = first_begin(&mut t, &s3, t0);
    assert!(t.try_attach(&s3, &a2, t1, &mut out));
    t.verdict(&s3, Verdict::NoPing, t1);
    let (t2, a3) = first_begin(&mut t, &s3, t1);
    assert!(t.try_attach(&s3, &a3, t2, &mut out));
    t.verdict(&s3, Verdict::NoPing, t2);
    let (t3, _) = first_begin(&mut t, &s3, t2);
    assert!(t3 >= t2 + s(479), "双对称 NAT 且无端口映射不得缩短到 2m，实际 {:?}", t3 - t2);
}

#[test]
fn set_session_activity_returns_changed_only_on_delta() {
    let t0 = Instant::now();
    let mut t = table();
    let scope = sc("a", 1, 1);
    // 会话尚未发起时返回 false
    assert!(!t.set_session_activity(&scope, true, false, t0));
    let (_, a1) = first_begin(&mut t, &scope, t0);
    // 从默认 (false, false) 切到 (true, false) 应返回 true
    assert!(t.set_session_activity(&scope, true, false, t0));
    // 稳态重复调用应返回 false（避免 wake 风暴）
    assert!(!t.set_session_activity(&scope, true, false, t0));
    assert!(t.try_attach(&scope, &a1, t0, &mut Vec::new()));
    t.verdict(&scope, Verdict::NoPing, t0);
    assert!(!t.set_session_activity(&scope, true, false, t0));
}

#[tokio::test(start_paused = true)]
async fn awaiting_reply_until_reply_arrives_or_is_written() {
    // `srflx` 保活（`docs/specs/link-protocol.md` §6）看的条件：主控方从发起到收到回复，应答方从收到 `cand` 到回复第一次写到路由上
    let t0 = Instant::now();
    let f = filt();
    let mut out = Vec::new();
    let mut t = table();
    assert!(!t.awaiting_reply());
    let scope = sc("a", 1, 1);
    let (a, pk) = t.begin(scope.clone(), t0).unwrap();
    assert!(t.awaiting_reply(), "主控方发起了（`cand` 还没写出去也算）");
    t.cand_written(&a, t0 + s(1));
    assert!(t.awaiting_reply());
    assert_eq!(t.on_reply(&scope, &a, &pk, &cands(&["198.51.100.9:5000"]), None, &f, t0 + s(40), &mut out), ReplyOutcome::Started);
    assert!(!t.awaiting_reply(), "回复到了");
    // 应答方
    let rs = sc("b", 2, 1);
    assert_eq!(cand(&mut t, &rs, "c", [7; 8], t0 + s(41), &mut out), CandOutcome::Accepted);
    assert!(t.awaiting_reply(), "应答方的回复还没写出去");
    t.reply_written(&AttemptId([7; 8]), t0 + s(50), &mut out);
    assert!(!t.awaiting_reply(), "回复写出去了");
    // 对方一直不回：主控方等满 60 秒算失败、尝试结束，就不算了
    let mut t = table();
    let (a, _) = t.begin(scope.clone(), t0).unwrap();
    t.cand_written(&a, t0);
    t.poll(t0 + s(59), &mut out);
    assert!(t.awaiting_reply());
    t.poll(t0 + s(60), &mut out);
    assert!(!t.awaiting_reply(), "等回复 60 秒到点");
    // 应答方的回复一直写不出去：收到 `cand` 起 60 秒结束
    let mut t = table();
    cand(&mut t, &rs, "c", [8; 8], t0, &mut out);
    t.poll(t0 + s(60), &mut out);
    assert!(!t.awaiting_reply(), "没写出 60 秒到点");
}

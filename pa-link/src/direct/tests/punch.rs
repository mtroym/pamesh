//! 一次尝试的打洞（直连升级第 2、3 步）和打洞包的编解码。纯状态机，时刻用暂停的 tokio 钟。

use std::net::SocketAddr;
use std::time::Duration;
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::sa;
use crate::direct::filter::Filter;
use crate::direct::probe::{self, Kind};
use crate::direct::punch::{Fail, Out, Punch, PunchCfg, Via};
use crate::testkit::if_addr;
use crate::types::Role;
use crate::wire::json::CandKind;

const A: [u8; 8] = [0xA1; 8];
const HK: [u8; 32] = [0x11; 32];

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// 本机 192.168.1.2/24。
fn filt() -> Filter {
    Filter::new(&[if_addr("en0", "192.168.1.2"), if_addr("en0", "2001:db8::2")])
}

fn new(role: Role) -> Punch {
    Punch::new(PunchCfg::default(), role, A, Zeroizing::new(HK))
}

fn host(s: &str) -> (CandKind, SocketAddr) {
    (CandKind::Host, sa(s))
}

fn srflx(s: &str) -> (CandKind, SocketAddr) {
    (CandKind::Srflx, sa(s))
}

/// 发出去的探测：（目标，随机数）。
fn probes(out: &[Out]) -> Vec<(SocketAddr, u64)> {
    out.iter()
        .filter_map(|o| match o {
            Out::Send { to, data, .. } => {
                let p = probe::decode(&HK, data).expect("自己发的包验得过");
                (p.kind == Kind::Probe).then_some((*to, p.nonce))
            }
            _ => None,
        })
        .collect()
}

fn responses(out: &[Out]) -> Vec<(SocketAddr, u64, Option<std::net::IpAddr>)> {
    out.iter()
        .filter_map(|o| match o {
            Out::Send { to, data, src_ip } => {
                let p = probe::decode(&HK, data).unwrap();
                (p.kind == Kind::Response).then_some((*to, p.nonce, *src_ip))
            }
            _ => None,
        })
        .collect()
}

fn dials(out: &[Out]) -> Vec<(SocketAddr, Via)> {
    out.iter()
        .filter_map(|o| match o {
            Out::Dial { addr, via } => Some((*addr, *via)),
            _ => None,
        })
        .collect()
}

/// 推着 `p` 从 `from` 走到 `to`（每 10ms 一步），收集所有输出。
fn run(p: &mut Punch, from: Instant, to: Instant) -> Vec<Out> {
    let mut out = Vec::new();
    let mut t = from;
    while t <= to {
        p.poll(t, &mut out);
        t += ms(10);
    }
    out
}

#[test]
fn probe_codec() {
    let d = probe::encode(&HK, Kind::Probe, &A, 0x0102_0304_0506_0708);
    assert_eq!(d.len(), 38);
    assert_eq!(&d[..6], &[0x1F, b'P', b'A', b'L', 1, 1]);
    assert_eq!(&d[6..14], &A);
    assert_eq!(&d[14..22], &[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(probe::decode(&HK, &d), Some(probe::Packet { kind: Kind::Probe, a: A, nonce: 0x0102_0304_0506_0708 }));
    assert_eq!(probe::attempt_id(&d), Some(A));
    // HMAC 不对（钥匙不对、任何一个字节被改）：丢
    assert_eq!(probe::decode(&[0x12; 32], &d), None);
    for i in 0..38 {
        let mut x = d;
        x[i] ^= 0x01;
        assert_eq!(probe::decode(&HK, &x), None, "第 {i} 字节");
    }
    // 版本、类型不对（就算 HMAC 是按改过的内容算的）
    for (i, v) in [(4usize, 2u8), (5, 0), (5, 3)] {
        let mut x = d;
        x[i] = v;
        let m = crate::crypto::hmac_sha256(&HK, &[&x[..22]]);
        x[22..].copy_from_slice(&m[..16]);
        assert_eq!(probe::decode(&HK, &x), None);
    }
    assert_eq!(probe::attempt_id(&d[..37]), None);
    assert_eq!(probe::decode(&HK, &d[..37]), None);
    let r = probe::encode(&HK, Kind::Response, &A, 9);
    assert_eq!(probe::decode(&HK, &r).map(|p| p.kind), Some(Kind::Response));
}

#[tokio::test(start_paused = true)]
async fn probes_every_200ms_for_5s() {
    let t0 = Instant::now();
    let mut p = new(Role::Initiator);
    p.set_peer(&[host("192.168.1.9:5000"), srflx("203.0.113.9:41000")]);
    assert!(run(&mut p, t0, t0 + ms(500)).is_empty(), "窗口开始之前不探测");
    let t1 = t0 + ms(500);
    p.start_window(t1);
    let out = run(&mut p, t1, t1 + Duration::from_secs(6));
    let pr = probes(&out);
    assert_eq!(pr.len(), 2 * 25, "两个候选、每 200ms 一个、5 秒");
    // 每个探测一个新的随机数
    let mut nonces: Vec<u64> = pr.iter().map(|x| x.1).collect();
    nonces.sort();
    nonces.dedup();
    assert_eq!(nonces.len(), 50);
    assert_eq!(p.recorded(), 50);
    assert_eq!(p.failed(t1 + ms(4990)), None);
    assert_eq!(p.failed(t1 + Duration::from_secs(5)), Some(Fail::NoPath), "窗口过完、一个都没验证");
}

#[tokio::test(start_paused = true)]
async fn response_counts_only_from_target_and_only_once() {
    let t0 = Instant::now();
    let f = filt();
    let mut p = new(Role::Initiator);
    let b = sa("192.168.1.9:5000");
    p.set_peer(&[host("192.168.1.9:5000")]);
    p.start_window(t0);
    let mut out = Vec::new();
    p.poll(t0, &mut out);
    let (to, nonce) = probes(&out)[0];
    assert_eq!(to, b);
    assert_eq!(p.unmatched(), 1);
    // 攻击者从自己的地址 X 重放 B 的回应：来源不等于目标，不算数、不拨 X，X 最多占一个 prflx；随机数不作废
    let x = sa("192.168.1.66:7000");
    assert_eq!(p.on_response(t0 + ms(5), x, nonce, &f), Some(x));
    assert!(p.verified().is_empty());
    assert_eq!(p.prflx(), vec![x]);
    assert_eq!(p.unmatched(), 1);
    // 真的回应：算数、记 RTT、随机数作废
    assert_eq!(p.on_response(t0 + ms(30), b, nonce, &f), None);
    assert_eq!(p.verified(), vec![(b, Via::Host, ms(30))]);
    assert_eq!(p.unmatched(), 0, "只匹配一次");
    // 同一个随机数第二次回应：不算数（RTT 不变）
    p.on_response(t0 + ms(80), b, nonce, &f);
    assert_eq!(p.verified(), vec![(b, Via::Host, ms(30))]);
    // 随机数不认识：不算数
    p.on_response(t0 + ms(90), b, 12345, &f);
    assert_eq!(p.verified(), vec![(b, Via::Host, ms(30))]);
    // 只有验证过的地址才拨，X 从来不拨
    let out = run(&mut p, t0, t0 + Duration::from_secs(6));
    assert_eq!(dials(&out), vec![(b, Via::Host)]);
}

#[tokio::test(start_paused = true)]
async fn ipv4_mapped_sources_are_canonical() {
    let t0 = Instant::now();
    let f = filt();
    let mut p = new(Role::Initiator);
    p.set_peer(&[host("192.168.1.9:5000")]);
    p.start_window(t0);
    let mut out = Vec::new();
    p.poll(t0, &mut out);
    let (_, nonce) = probes(&out)[0];
    p.on_response(t0 + ms(10), sa("[::ffff:192.168.1.9]:5000"), nonce, &f);
    assert_eq!(p.verified().len(), 1);
    assert!(p.contains(sa("[::ffff:192.168.1.9]:5000")));
}

#[tokio::test(start_paused = true)]
async fn prflx_capped_at_8_and_probe_set_at_24() {
    // 截下一个合法探测、用 100 个伪造来源重放：prflx 最多 8 个，探测地址集合不超过 24 个；满了以后不认识的来源不回
    let t0 = Instant::now();
    let f = filt();
    let mut p = new(Role::Initiator);
    let cands: Vec<(CandKind, SocketAddr)> = (1..=16).map(|i| host(&format!("198.51.100.{i}:5000"))).collect();
    p.set_peer(&cands);
    p.start_window(t0);
    let mut out = Vec::new();
    let mut added = 0;
    for i in 0..100u16 {
        if p.on_probe(t0, sa(&format!("203.0.113.7:{}", 10000 + i)), None, 77, &f, &mut out).is_some() {
            added += 1;
        }
    }
    assert_eq!(added, 8);
    assert_eq!(p.prflx().len(), 8);
    assert_eq!(p.addrs().count(), 24);
    assert_eq!(responses(&out).len(), 8, "满了以后不认识的来源不回");
    // 回应带来的 prflx 也算在这 8 个里
    assert_eq!(p.on_response(t0, sa("203.0.113.8:1234"), 1, &f), None);
    assert_eq!(p.addrs().count(), 24);
    // 已知的候选照常回
    let mut out = Vec::new();
    p.on_probe(t0, sa("198.51.100.3:5000"), None, 5, &f, &mut out);
    assert_eq!(responses(&out).len(), 1);
}

#[tokio::test(start_paused = true)]
async fn bad_sources_get_nothing() {
    // 伪造来源是网关的 :53、子网广播、本机网卡地址、100.64/10：不回、不加 prflx、不探测
    let t0 = Instant::now();
    let f = filt();
    for role in [Role::Initiator, Role::Responder] {
        let mut p = new(role);
        p.set_peer(&[host("198.51.100.9:5000")]);
        p.start_window(t0);
        let mut out = Vec::new();
        for s in ["192.168.1.1:53", "192.168.1.255:5000", "192.168.1.2:6000", "[2001:db8::2]:6000", "100.64.1.1:5000", "127.0.0.1:5000"] {
            assert_eq!(p.on_probe(t0, sa(s), None, 1, &f, &mut out), None, "{s}");
            assert_eq!(p.on_response(t0, sa(s), 1, &f), None, "{s}");
        }
        assert!(out.is_empty());
        assert!(p.prflx().is_empty());
        let later = run(&mut p, t0 + ms(10), t0 + Duration::from_secs(6));
        assert!(probes(&later).iter().all(|(to, _)| *to == sa("198.51.100.9:5000")));
    }
}

#[tokio::test(start_paused = true)]
async fn reply_throttled_per_source_and_from_dst_ip() {
    let t0 = Instant::now();
    let f = filt();
    let mut p = new(Role::Responder);
    p.set_peer(&[host("198.51.100.9:5000")]);
    p.start_window(t0);
    let from = sa("198.51.100.9:5000");
    let dst = Some(super::ip("::ffff:192.168.1.2"));
    let mut out = Vec::new();
    p.on_probe(t0, from, dst, 1, &f, &mut out);
    p.on_probe(t0 + ms(100), from, dst, 2, &f, &mut out);
    p.on_probe(t0 + ms(199), from, dst, 3, &f, &mut out);
    p.on_probe(t0 + ms(200), from, dst, 4, &f, &mut out);
    // 每个来源 200ms 最多一个；回显随机数；从探测的目的地址发出去
    assert_eq!(responses(&out), vec![(from, 1, dst), (from, 4, dst)]);
}

#[tokio::test(start_paused = true)]
async fn triggered_check_only_initiator_5_each() {
    let t0 = Instant::now();
    let f = filt();
    let p1 = sa("203.0.113.50:40001");
    // 主控方：新加的 prflx 探 5 个，每 200ms 一个
    let mut p = new(Role::Initiator);
    p.set_peer(&[host("198.51.100.9:5000")]);
    p.start_window(t0);
    let mut out = Vec::new();
    p.on_probe(t0 + ms(50), p1, None, 1, &f, &mut out);
    let out = run(&mut p, t0 + ms(50), t0 + Duration::from_secs(8));
    let to_p1: Vec<_> = probes(&out).into_iter().filter(|(t, _)| *t == p1).collect();
    assert_eq!(to_p1.len(), 5);
    // 应答方：只记 prflx、回应，不探测
    let mut r = new(Role::Responder);
    r.set_peer(&[host("198.51.100.9:5000")]);
    r.start_window(t0);
    let mut out = Vec::new();
    r.on_probe(t0 + ms(50), p1, None, 1, &f, &mut out);
    assert_eq!(responses(&out).len(), 1);
    assert_eq!(r.prflx(), vec![p1]);
    let out = run(&mut r, t0 + ms(50), t0 + Duration::from_secs(8));
    assert!(probes(&out).iter().all(|(t, _)| *t != p1));
    // 回应带来的 prflx 同样只有主控方探测
    let mut r = new(Role::Responder);
    r.start_window(t0);
    r.on_response(t0, p1, 99, &f);
    assert!(probes(&run(&mut r, t0, t0 + Duration::from_secs(8))).is_empty());
}

#[tokio::test(start_paused = true)]
async fn triggered_check_timing() {
    let t0 = Instant::now();
    let f = filt();
    let p1 = sa("203.0.113.50:40001");
    // 回复的 cand 到之前学到的：等窗口开始再探
    let mut p = new(Role::Initiator);
    let mut out = Vec::new();
    p.on_probe(t0, p1, None, 1, &f, &mut out);
    assert!(probes(&run(&mut p, t0, t0 + Duration::from_secs(2))).is_empty());
    let t1 = t0 + Duration::from_secs(2);
    p.set_peer(&[host("198.51.100.9:5000")]);
    p.start_window(t1);
    let out = run(&mut p, t1, t1 + Duration::from_secs(6));
    assert_eq!(probes(&out).iter().filter(|(t, _)| *t == p1).count(), 5);
    // 窗口过了以后才学到的：照样探这 5 个，失败要等它们探完
    let p2 = sa("203.0.113.51:40002");
    let t2 = t1 + Duration::from_secs(6);
    let mut out = Vec::new();
    p.on_probe(t2, p2, None, 2, &f, &mut out);
    assert_eq!(p.failed(t2), None, "triggered check 还没探完");
    let out = run(&mut p, t2, t2 + Duration::from_secs(2));
    assert_eq!(probes(&out).iter().filter(|(t, _)| *t == p2).count(), 5);
    assert_eq!(p.failed(t2 + Duration::from_secs(2)), Some(Fail::NoPath));
    // 验证了就停
    let mut p = new(Role::Initiator);
    p.set_peer(&[host("198.51.100.9:5000")]);
    p.start_window(t0);
    let mut out = Vec::new();
    p.on_probe(t0, p1, None, 1, &f, &mut out);
    let mut out = Vec::new();
    p.poll(t0, &mut out);
    p.poll(t0 + ms(200), &mut out);
    let sent: Vec<_> = probes(&out).into_iter().filter(|(t, _)| *t == p1).collect();
    assert_eq!(sent.len(), 2);
    p.on_response(t0 + ms(210), p1, sent[1].1, &f);
    let out = run(&mut p, t0 + ms(210), t0 + Duration::from_secs(6));
    assert_eq!(probes(&out).iter().filter(|(t, _)| *t == p1).count(), 0);
}

#[tokio::test(start_paused = true)]
async fn prflx_matching_a_candidate_becomes_the_candidate() {
    // 局域网里应答方的探测常常比它回复的 cand 先到：回复到了以后，和候选相同的 prflx 去掉、当候选处理
    let t0 = Instant::now();
    let f = filt();
    let mut p = new(Role::Initiator);
    let b = sa("192.168.1.9:5000");
    let mut out = Vec::new();
    p.on_probe(t0, b, None, 1, &f, &mut out);
    assert_eq!(p.prflx(), vec![b]);
    assert!(p.set_peer(&[host("192.168.1.9:5000"), host("192.168.1.10:5000")]) == vec![sa("192.168.1.10:5000")]);
    assert!(p.prflx().is_empty());
    assert_eq!(p.addrs().count(), 2);
    p.start_window(t0);
    // 它当候选探（每 200ms 一个、5 秒），不再是 triggered check 的 5 个
    let out = run(&mut p, t0, t0 + Duration::from_secs(6));
    assert_eq!(probes(&out).iter().filter(|(t, _)| *t == b).count(), 25);
}

#[tokio::test(start_paused = true)]
async fn nonce_table_capped_at_600() {
    // 应答方 16 个候选：头一个窗口用掉 400 个，延的那一次只剩 200 个、约 2.5 秒
    let t0 = Instant::now();
    let f = filt();
    let mut p = new(Role::Responder);
    let cands: Vec<(CandKind, SocketAddr)> = (1..=16).map(|i| host(&format!("198.51.100.{i}:5000"))).collect();
    p.set_peer(&cands);
    p.start_window(t0);
    let out = run(&mut p, t0, t0 + Duration::from_secs(6));
    assert_eq!(probes(&out).len(), 400);
    let t1 = t0 + Duration::from_secs(10);
    let mut out = Vec::new();
    p.on_probe(t1, sa("198.51.100.1:5000"), None, 1, &f, &mut out);
    assert_eq!(p.window(), Some((t1, t1 + Duration::from_secs(5))), "延了一次");
    // 延期每 200ms 一轮、每轮 16 个：发到第 13 回（2.4 秒）凑满 600，之后不再发
    let mut total = 0;
    let mut last = None;
    let mut t = t1;
    while t <= t1 + Duration::from_secs(6) {
        let mut o = Vec::new();
        p.poll(t, &mut o);
        let k = probes(&o).len();
        if k > 0 {
            total += k;
            last = Some(t - t1);
        }
        t += ms(10);
    }
    assert_eq!(total, 200);
    assert_eq!(last, Some(ms(2400)));
    assert_eq!(p.recorded(), 600);
    // 主控方 16 个候选 + 8 个 prflx：16 × 25 + 8 × 5 = 440，不到 600
    let mut i = new(Role::Initiator);
    i.set_peer(&cands);
    i.start_window(t0);
    let mut out = Vec::new();
    for k in 0..8u16 {
        i.on_probe(t0, sa(&format!("203.0.113.7:{}", 20000 + k)), None, 1, &f, &mut out);
    }
    let out = run(&mut i, t0, t0 + Duration::from_secs(6));
    assert_eq!(probes(&out).len(), 440);
}

#[tokio::test(start_paused = true)]
async fn responder_extends_window_only_once_and_only_if_late() {
    let t0 = Instant::now();
    let f = filt();
    let a = sa("198.51.100.9:5000");
    // 5 秒过完以后才收到对方第一个合法探测：从那一刻起再探 5 秒
    let mut p = new(Role::Responder);
    p.set_peer(&[host("198.51.100.9:5000")]);
    p.start_window(t0);
    run(&mut p, t0, t0 + Duration::from_secs(5));
    let t1 = t0 + Duration::from_secs(37);
    let mut out = Vec::new();
    p.on_probe(t1, a, None, 1, &f, &mut out);
    let out = run(&mut p, t1, t1 + Duration::from_secs(6));
    assert_eq!(probes(&out).len(), 25);
    // 延期过完以后再来的不再延
    let t2 = t1 + Duration::from_secs(10);
    let mut out = Vec::new();
    p.on_probe(t2, a, None, 2, &f, &mut out);
    assert_eq!(responses(&out).len(), 1, "照样回");
    assert!(probes(&run(&mut p, t2, t2 + Duration::from_secs(6))).is_empty());
    // 窗口里已经收到过合法探测的，窗口过完以后不延
    let mut q = new(Role::Responder);
    q.set_peer(&[host("198.51.100.9:5000")]);
    q.start_window(t0);
    let mut out = Vec::new();
    q.on_probe(t0 + ms(300), a, None, 1, &f, &mut out);
    run(&mut q, t0, t0 + Duration::from_secs(5));
    q.on_probe(t0 + Duration::from_secs(20), a, None, 2, &f, &mut out);
    assert!(probes(&run(&mut q, t0 + Duration::from_secs(20), t0 + Duration::from_secs(30))).is_empty());
    // 主控方从不延
    let mut i = new(Role::Initiator);
    i.set_peer(&[host("198.51.100.9:5000")]);
    i.start_window(t0);
    run(&mut i, t0, t0 + Duration::from_secs(5));
    i.on_probe(t0 + Duration::from_secs(20), a, None, 2, &f, &mut out);
    assert!(probes(&run(&mut i, t0 + Duration::from_secs(20), t0 + Duration::from_secs(30))).is_empty());
}

/// 主控方：给 `p` 的第 `i` 个探测目标回一个回应（`at` 时刻）。
fn answer(p: &mut Punch, sent: &[(SocketAddr, u64)], to: SocketAddr, at: Instant) {
    let f = filt();
    let (_, n) = sent.iter().rev().find(|(t, _)| *t == to).copied().expect("探测过");
    p.on_response(at, to, n, &f);
}

#[tokio::test(start_paused = true)]
async fn dial_order_is_dynamic() {
    let t0 = Instant::now();
    let h1 = sa("192.168.1.9:5000");
    let h2 = sa("192.168.1.10:5000");
    let s = sa("203.0.113.9:41000");
    let mut p = new(Role::Initiator);
    p.set_peer(&[host("192.168.1.9:5000"), host("192.168.1.10:5000"), srflx("203.0.113.9:41000")]);
    p.start_window(t0);
    let mut out = Vec::new();
    p.poll(t0, &mut out);
    let sent = probes(&out);
    // srflx 先验证（RTT 50ms）：host 还没都验证，等 200ms
    answer(&mut p, &sent, s, t0 + ms(50));
    let mut out = Vec::new();
    p.poll(t0 + ms(60), &mut out);
    assert!(dials(&out).is_empty());
    // 这期间 h1 验证了（RTT 100ms）：200ms 到点时拨 RTT 最低的——srflx
    answer(&mut p, &sent, h1, t0 + ms(100));
    let out = run(&mut p, t0 + ms(100), t0 + ms(250));
    assert_eq!(dials(&out), vec![(s, Via::Srflx)]);
    assert_eq!(p.dialing(), Some(s));
    // 正在拨的时候不拨第二个（探测照常一轮一轮地发）
    let out = run(&mut p, t0 + ms(260), t0 + ms(400));
    assert!(dials(&out).is_empty());
    // srflx 拨失败；开始拨号以后才验证的 h2（RTT 更低）也算进来
    let sent2 = probes(&out);
    answer(&mut p, &sent2, h2, t0 + ms(405));
    let mut out = Vec::new();
    p.dial_failed(t0 + ms(410), s, &mut out);
    assert_eq!(dials(&out), vec![(h2, Via::Host)]);
    let mut out = Vec::new();
    p.dial_failed(t0 + ms(500), h2, &mut out);
    assert_eq!(dials(&out), vec![(h1, Via::Host)]);
    let mut out = Vec::new();
    p.dial_failed(t0 + ms(600), h1, &mut out);
    assert!(dials(&out).is_empty());
    assert_eq!(p.failed(t0 + ms(600)), None, "窗口还没过完");
    run(&mut p, t0 + ms(600), t0 + Duration::from_secs(5));
    assert_eq!(p.failed(t0 + Duration::from_secs(5)), Some(Fail::DialFailed));
}

#[tokio::test(start_paused = true)]
async fn all_hosts_verified_dials_at_once_and_ties_prefer_host() {
    let t0 = Instant::now();
    let h = sa("192.168.1.9:5000");
    let s = sa("203.0.113.9:41000");
    let mut p = new(Role::Initiator);
    p.set_peer(&[srflx("203.0.113.9:41000"), host("192.168.1.9:5000")]);
    p.start_window(t0);
    let mut out = Vec::new();
    p.poll(t0, &mut out);
    let sent = probes(&out);
    // 两个同样 30ms；host 都验证过了，不等 200ms，当场拨，RTT 相同时 host 优先
    answer(&mut p, &sent, s, t0 + ms(30));
    answer(&mut p, &sent, h, t0 + ms(30));
    let mut out = Vec::new();
    p.poll(t0 + ms(30), &mut out);
    assert_eq!(dials(&out), vec![(h, Via::Host)]);
}

#[tokio::test(start_paused = true)]
async fn responder_never_dials_or_fails() {
    let t0 = Instant::now();
    let mut p = new(Role::Responder);
    p.set_peer(&[host("192.168.1.9:5000")]);
    p.start_window(t0);
    let mut out = Vec::new();
    p.poll(t0, &mut out);
    let sent = probes(&out);
    answer(&mut p, &sent, sa("192.168.1.9:5000"), t0 + ms(10));
    let out = run(&mut p, t0, t0 + Duration::from_secs(10));
    assert!(dials(&out).is_empty());
    assert_eq!(p.failed(t0 + Duration::from_secs(10)), None);
}

#[tokio::test(start_paused = true)]
async fn next_wake_points_at_work() {
    let t0 = Instant::now();
    let mut p = new(Role::Initiator);
    assert_eq!(p.next_wake(t0), None);
    p.set_peer(&[host("192.168.1.9:5000")]);
    p.start_window(t0);
    assert_eq!(p.next_wake(t0), Some(t0));
    let mut out = Vec::new();
    p.poll(t0, &mut out);
    assert_eq!(p.next_wake(t0), Some(t0 + ms(200)));
}

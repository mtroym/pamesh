//! `srflx` 保活（`docs/specs/link-protocol.md` §6）：回复挂着的时候 NAT 映射过期，`cand` 或回复
//! 里的 `srflx` 写出去时已经不对了。两边都在端口受限的 NAT 后面（模拟的 NAT：映射空闲 30 秒过期，过期以后再往外发
//! 换新端口），走生产的 `Direct` 驱动任务（保活由它按尝试表发）、生产的打洞和 QUIC 握手。
//!
//! 修之前这几个用例都打不通：过期的一边换了端口，对方往旧 `srflx` 发的探测没有映射、被丢；它从新端口发的被对方的 NAT
//! 挡掉（端口受限只放发往过的地址和端口），双方都学不到 prflx。

use super::*;

/// 挂多久（「回复最多约 60 秒后才写出」）：取 45 秒，过了映射的 30 秒空闲过期，又在应答方「没写出 60 秒」、
/// 主控方「等回复 60 秒」的时限以内。
const LATE: Duration = Duration::from_secs(45);

/// 映射 2 分钟才过期的端口受限 NAT：用例只看另一边的那一段时，这一边不会先过期。
fn slow_nat() -> NatConfig {
    NatConfig::port_restricted().with_idle_timeout(Duration::from_secs(120))
}

/// b 回复里的 srflx（最近一次查到的，过没过缓存的 60 秒都算：修之前的用例要等应答方 40 秒到点，那时缓存早过期了）。
fn b_srflx(b: &Peer) -> SocketAddr {
    b.direct.gate().stun().results().first().map(|r| r.1).expect("b 查到了 srflx")
}

#[tokio::test(start_paused = true)]
async fn responder_late_reply_keeps_srflx_mapping() {
    // 最初报告的场景：应答方收集候选时查 STUN、建出映射，回复 45 秒后才写到路由上（带载时 Relay 排着队）。修之前这 45 秒
    // 里应答方的套接字什么都不发，映射过期；保活每 15 秒续一次，回复里的 srflx 写出去时还对。主控方的 NAT 2 分钟才过期，
    // 只看应答方这一段
    for plat in PLATS {
        let w = world();
        let mut a = site(&w, 1, Some(slow_nat()), plat);
        let mut b = site(&w, 2, Some(NatConfig::port_restricted()), plat);
        let mut u = upgrade_with(&mut a, &mut b, 1, CTRL_DELAY, LATE).await;
        let what = format!("应答方的回复晚写 {plat:?}");
        let srflx = b_srflx(&b);
        let expired = (w.net.nat_stats(a.zone).expired, w.net.nat_stats(b.zone).expired);
        eprintln!("{what}: {:?}/{:?} took {:?} dials {:?} nat expired (a, b) {expired:?}", u.why, u.b_why, u.took, u.dials);
        assert_ok(&mut u, &a, srflx, Via::Srflx, &what).await;
        assert_eq!(w.net.nat_stats(b.zone).expired, 0, "{what}：应答方的映射没过期");
        // 尝试结束了，不再保活
        let n = w.stun.requests();
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(w.stun.requests(), n, "{what}：尝试结束以后不再发");
    }
}

#[tokio::test(start_paused = true)]
async fn initiator_late_reply_keeps_srflx_mapping() {
    // 同一个道理换到主控方（最初报告里没有的一段）：主控方发 `cand` 之前查了 STUN，`cand` 在路上排了 45 秒，主控方等回复
    // 期间套接字也什么都不发。应答方的 NAT 2 分钟才过期（它收到 `cand` 才查 STUN，本来也不会过期），只看主控方这一段
    for plat in PLATS {
        let w = world();
        let mut a = site(&w, 1, Some(NatConfig::port_restricted()), plat);
        let mut b = site(&w, 2, Some(slow_nat()), plat);
        let mut u = upgrade_with(&mut a, &mut b, 1, LATE, Duration::ZERO).await;
        let what = format!("主控方等回复 45 秒 {plat:?}");
        let srflx = b_srflx(&b);
        let expired = (w.net.nat_stats(a.zone).expired, w.net.nat_stats(b.zone).expired);
        eprintln!("{what}: {:?}/{:?} took {:?} dials {:?} nat expired (a, b) {expired:?}", u.why, u.b_why, u.took, u.dials);
        assert_ok(&mut u, &a, srflx, Via::Srflx, &what).await;
        assert_eq!(w.net.nat_stats(a.zone).expired, 0, "{what}：主控方的映射没过期");
    }
}

#[tokio::test(start_paused = true)]
async fn keepalive_stops_when_the_reply_never_comes() {
    // 上界：对方一直不回，主控方等回复 60 秒到点、算失败、尝试结束，保活跟着停。一个 STUN 服务器在这 60 秒里最多 4 个
    // （第 15、30、45、60 秒），之后不发；下一次尝试按 `docs/specs/link-protocol.md` §6 退避
    let w = world();
    let mut a = site(&w, 1, Some(NatConfig::port_restricted()), Plat::Linux);
    let scope = Scope { local: a.cid.clone(), peer: Fpr([9; 32]), sess: SessId([1; 16]) };
    let (aid, _) = a.direct.table(|t, _, now, _| t.begin(scope.clone(), now)).expect("发起");
    let _ = a.direct.candidates(Purpose::Own).await;
    a.direct.table(|t, _, now, _| t.cand_written(&aid, now));
    let n0 = w.stun.requests();
    let why = loop {
        match a.events.recv().await.expect("事件") {
            Event::Ended { a: x, why, .. } if x == aid => break why,
            _ => {}
        }
    };
    assert_eq!(why, EndWhy::ReplyTimeout);
    let sent = w.stun.requests() - n0;
    eprintln!("keepalives while waiting 60s for a reply that never comes: {sent}");
    assert_eq!(sent, 4, "等回复的 60 秒里每 15 秒一个");
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(w.stun.requests() - n0, sent, "尝试结束以后不再发");
}

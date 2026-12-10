//! `add_node` 同一个 cid 加两次要被拒，以及 `dup` 重试有上限。

use super::*;
use crate::error::LinkError;
use std::sync::atomic::AtomicUsize;

/// `from`（身份 `id`）手工当发起方：发路由开头和第 1 条，等第 2 条（要求成功），返回承载和传输状态（还没确认）。
async fn peer_new(host: &Arc<crate::node::Host>, base: &FakeRoster, id: &FakeId, from: &str, m: &Msg1) -> (Transport, Arc<NoiseTransport>) {
    let (t, tb) = pipe::pair();
    let mut t = t;
    let prologue = header::prologue(&base.genesis(), from, "b");
    let (hs0, msg1) = noise::initiator_msg1(&id.secret, &base.member("b").unwrap().kex_pub, &prologue, None, &m.encode()).unwrap();
    tokio::spawn(hs::respond(host.clone(), tb, Bytes::from(header::encode_route_header(from, "b", &msg1)), RespCtx::Pipe));
    let m2 = timeout(secs(3), Transport::recv(t.stream.as_mut(), &t.closer)).await.unwrap().unwrap();
    let (p2, nt) = noise::initiator_msg2(hs0, &m2).unwrap();
    assert!(matches!(Msg2::parse(&p2).unwrap(), Msg2::Ok { .. }), "msg2 ok");
    (t, nt)
}

fn msg1_new(base: &FakeRoster) -> Msg1 {
    Msg1 {
        mode: Mode::New,
        sess: SessId(crypto::random()),
        inc: Inc(crypto::random()),
        peer_inc: None,
        recv: 0,
        route: RouteKind::Pipe,
        a: None,
        ts: SystemClock.wall_ms(),
        roster: base.head(),
    }
}

/// 读这条路由，直到收到 BYE（返回原因）、断开或者到点（`None`）；中间的 PING 等别的帧跳过。
async fn until_bye(t: &mut Transport, nt: &NoiseTransport, d: Duration) -> Option<Bytes> {
    let end = Instant::now() + d;
    loop {
        let m = timeout(end.saturating_duration_since(Instant::now()), Transport::recv(t.stream.as_mut(), &t.closer)).await.ok()?.ok()?;
        if let Ok(pt) = nt.open(&m)
            && let Ok(RouteFrame::Bye { reason }) = rf::decode(pt)
        {
            return Some(reason);
        }
    }
}

/// 同一个 cid 第二次 `add_node` 报 `DuplicateIdentity`，什么都不改。第一个节点
/// 还在 `Host::nodes` 里：新来的握手照样找到它；名册变化的全量核对管得到它上面的会话（对方被吊销以后被拆：BYE `revoked`、
/// 会话从 b1 上没了）；`LinkHost::close` 也关得到它。
///
/// 原来在吊销以后让 c 在原来的承载上再发一个 OPEN、断言 b1 的处理函数没被调到（`calls == 0`）。那时 c 的会话已经拆了、承载
/// 已经关了，修没修都是 0，起不了作用，删了；起作用的是 BYE `revoked`、d 的握手落到 b1、`close` 后 BYE `lost`。
///
/// 修之前（原来的测试断言的是这些都不成立）：第二次
/// 覆盖了表项，第一个节点从表里消失，c 被吊销 4 秒后会话还活着、c 的 OPEN 调到了处理函数，`host.close()` 以后会话还能收发。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn add_node_twice_is_refused_first_node_stays_under_revocation_and_close() {
    timeout(secs(30), async {
        let base = FakeRoster::new();
        let idb = base.add("b", Kind::Node);
        let idc = base.add("c", Kind::Node);
        let idd = base.add("d", Kind::Node);
        let cfg = HostConfig { timing: fast_timing(), limits: Limits::default(), quic_bind: None, wrap: None, ..HostConfig::default() };
        let host = LinkHost::new(base.clone(), TestClock::new(), cfg).unwrap();
        let b1 = host.add_node(idb.clone(), None).unwrap();
        sleep(ms(100)).await;
        let bh = b1.node().host.clone();
        // c 和 b1 建好会话
        let (mut tc, nc) = peer_new(&bh, &base, &idc, "c", &msg1_new(&base)).await;
        Hs::confirm_ping(&mut tc, &nc).await;
        assert_eq!(b1.sessions().len(), 1);
        // 上层误用：同一个身份再加一次（比如重新加载配置时没先 close 旧的）。报错，什么都不改
        let r = host.add_node(idb.clone(), None);
        assert!(matches!(r, Err(LinkError::DuplicateIdentity)), "{:?}", r.err());
        // 新来的握手（d）还是落到 b1 上
        let (mut td, nd) = peer_new(&bh, &base, &idd, "d", &msg1_new(&base)).await;
        Hs::confirm_ping(&mut td, &nd).await;
        assert_eq!(b1.sessions().len(), 2, "d's handshake reached b1");
        // 吊销 c：名册核对看得到 b1，c 的会话被拆（BYE revoked）
        base.revoke("c");
        assert_eq!(until_bye(&mut tc, &nc, secs(4)).await.as_deref(), Some(&b"revoked"[..]), "c's session torn down on revocation");
        wait_until("c's session gone from b1", secs(3), || b1.sessions().len() == 1).await;
        // 关整个 Host：关得到 b1，d 的会话也结束（BYE lost）
        host.close().await;
        assert_eq!(until_bye(&mut td, &nd, secs(3)).await.as_deref(), Some(&b"lost"[..]), "LinkHost::close closed b1's session");
        wait_until("b1 has no sessions after LinkHost::close", secs(3), || b1.sessions().is_empty()).await;
    })
    .await
    .unwrap();
}

/// 对方每次都回 `err:"dup"`（或者每次都抢先用掉本端选的 `sess`），`create_session` 只换
/// 3 次 `sess`，然后报错、记新建的退避，不会无限重来。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dup_retry_is_bounded_to_three() {
    timeout(secs(30), async {
        let env = Env::new(Carrier::Relay).await;
        let hub = env.hub.clone().unwrap();
        let idc = env.roster.add("c", Kind::Node);
        let sc = hub.client("c");
        let mut rx = sc.incoming();
        let ma = env.roster.member("a").unwrap();
        let g = env.roster.genesis();
        let kab = crypto::k_ab(&idc.secret, &ma.kex_pub, &g, "c", "a").unwrap();
        let attempts = Arc::new(AtomicUsize::new(0));
        let att = attempts.clone();
        let secret = idc.secret.clone();
        tokio::spawn(async move {
            while let Some(m) = rx.recv().await {
                let Ok(body) = SigBody::parse(&m.body) else { continue };
                let j = crypto::relay_j(&kab, &body.rid);
                let Ok(mut conn) = sc.relay(body.rid, RelayRole::Responder { j: *j }).await else { continue };
                let _ = conn.paired().await;
                let mut t = crate::transport::relay::from_conn(conn);
                let Ok(Ok(first)) = timeout(secs(3), Transport::recv(t.stream.as_mut(), &t.closer)).await else { continue };
                let h = header::decode_route_header(&first).unwrap();
                let prologue = header::prologue(&g, h.initiator, h.responder);
                let r = noise::responder_msg1(&secret, &prologue, false, h.msg1).unwrap();
                att.fetch_add(1, Ordering::SeqCst);
                let (m2, _) = r.msg2(None, &Msg2::Err { err: HsErr::Dup, vs: vec![] }.encode()).unwrap();
                let _ = Transport::send(t.sink.as_mut(), &t.closer, Bytes::from(m2)).await;
                tokio::spawn(async move {
                    let _ = timeout(secs(5), Transport::recv(t.stream.as_mut(), &t.closer)).await;
                });
            }
        });
        let r = env.a.dial_timeout("c", "svc", b"", secs(10)).await;
        assert!(r.is_err(), "dial must fail");
        // Dial 返回时三次握手都已经计过数（第 2 条是数完才回的）
        assert_eq!(attempts.load(Ordering::SeqCst), 3, "exactly three sess tries: {:?}", r.err());
        // 退避（测试计时第一档 200ms）：马上再 Dial 一次，直接报错、不再握手
        let r2 = env.a.dial_timeout("c", "svc", b"", secs(2)).await;
        assert!(r2.is_err());
        assert_eq!(attempts.load(Ordering::SeqCst), 3, "backoff holds: {:?}", r2.err());
        // 等它真正跑完（换了 sess 的握手不会再晚到）
        sleep(ms(150)).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
    })
    .await
    .unwrap();
}

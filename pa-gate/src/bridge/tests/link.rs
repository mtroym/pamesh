//! `pa-link` 经内部桥接层接到真的 `pa-hub`（进程内，`pa_hub::embed`）和 `pa-e2e` 的真名册上跑：
//!
//! - 两个在册 node 各连一个信箱客户端，名册从 Hub 的名册会话同步（device 发条目）；A `dial` B 经真的 Relay 建会话、双向收发；
//! - Hub 停机（1001）重启、到 Hub 的 TCP 被掐断以后，会话在恢复窗口内恢复，数据不丢不重不乱；Hub 不可用时 Dial 报不可达；
//! - device 在名册里吊销 B：A 拆掉会话、再也连不上（B 的名册没同步到吊销时，它来连也连不上）；
//! - 老 Hub（welcome 不带 `caps`）：不发 `who` / `sig`、不连 Relay，Dial 报不可达；
//! - `HubSignaling` 直接对真 Hub：`caps` / `who` / `sig` 的各种回复、Relay 的配对和关闭码、关闭句柄打断堵住的写；
//!   `epoch` / `refresh`、信箱连接半开时 `sig` 报停滞。

#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use pa_client::mailbox::{Client, Config};
use pa_e2e::{Identity, Kind as EKind};
use pa_link::traits::{Caps, RelayRecv, RelayRole, Roster as _, SigError, Signaling};
use pa_link::{ChannelReset, DialError, LocalReason, RouteKind};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc::error::TryRecvError;

use super::common::*;
use crate::bridge::roster::{E2eIdentity, E2eRoster};
use crate::bridge::signaling::HubSignaling;

/// 先建好会话（小数据回显一次），返回会话 ID。
async fn connect(p: &Pair) -> pa_link::SessId {
    let got = echo_through(&p.a.node, "node-b", b"hello".to_vec(), 1024, Duration::ZERO).await;
    assert_eq!(got, b"hello");
    let s = p.a.node.sessions();
    assert_eq!(s.len(), 1, "{s:?}");
    assert_eq!(s[0].peer.cid, "node-b");
    s[0].id
}

fn only_session(n: &pa_link::LinkNode) -> Option<pa_link::SessionInfo> {
    let s = n.sessions();
    (s.len() == 1).then(|| s[0].clone())
}

/// A dial B，经真的 Relay 建会话；两个方向同时大块收发（A→B 4 MiB、B→A 1 MiB 的回显），不丢不重不乱；一直是同一个会话、
/// 发送路由是 Relay；Hub 的事件日志里有 `relay_pair`。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_bulk_both_ways() {
    within(60, async {
        let hub = Hub::start().await;
        let p = Pair::start(&hub, None, fast_timing()).await;
        let sess = connect(&p).await;
        let (d1, d2) = (pattern(4 << 20, 1), pattern(1 << 20, 2));
        let (a, b) = (p.a.node.clone(), p.b.node.clone());
        let (c1, c2) = (d1.clone(), d2.clone());
        let t1 = tokio::spawn(async move { echo_through(&a, "node-b", c1, 64 << 10, Duration::ZERO).await });
        let t2 = tokio::spawn(async move { echo_through(&b, "node-a", c2, 16 << 10, Duration::ZERO).await });
        let (g1, g2) = (t1.await.unwrap(), t2.await.unwrap());
        assert_eq!(g1.len(), d1.len());
        assert!(g1 == d1, "A→B 的字节流不丢不重不乱");
        assert!(g2 == d2, "B→A 的字节流不丢不重不乱");
        for n in [&p.a.node, &p.b.node] {
            let s = only_session(n).expect("一直只有一个会话");
            assert_eq!(s.id, sess);
            assert_eq!(s.send_route, Some(RouteKind::Relay));
        }
        assert!(hub.count_ev("relay_pair") >= 1, "{}", hub.events());
        p.close().await;
    })
    .await;
}

/// Hub 不可用时 Dial 报不可达（不等）；Hub 起来以后能建会话。之后传数据的途中 Hub 停机重启（Relay 被 1001 关掉，信箱重连）：
/// 会话在恢复窗口内恢复（还是同一个会话），数据不丢不重不乱。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hub_restart_recovers_session() {
    within(90, async {
        let mut hub = Hub::start().await;
        let p = Pair::start(&hub, None, fast_timing()).await;
        hub.stop().await;
        wait_for("A 看到 Hub 断了", secs(5), || p.a.client.current().is_none()).await;
        let t0 = Instant::now();
        match p.a.node.dial("node-b", "echo", b"").await {
            Err(DialError::Unreachable { why, .. }) => assert!(why.contains("caps"), "{why}"),
            r => panic!("Hub 不可用，应该报不可达：{r:?}"),
        }
        assert!(t0.elapsed() < secs(2), "不白等：{:?}", t0.elapsed());
        hub.start_again().await;
        wait_for("两边都连回 Hub", secs(10), || p.a.client.current().is_some() && p.b.client.current().is_some()).await;
        let end = Instant::now() + secs(10);
        let sess = loop {
            match p.a.node.dial("node-b", "echo", b"").await {
                Ok(ch) => break ch.session(),
                Err(e) if Instant::now() < end => {
                    let _ = e;
                    tokio::time::sleep(ms(100)).await;
                }
                Err(e) => panic!("Hub 起来以后还是建不了会话：{e:?}"),
            }
        };
        let data = pattern(2 << 20, 3);
        let a = p.a.node.clone();
        let d = data.clone();
        let t = tokio::spawn(async move { echo_through(&a, "node-b", d, 32 << 10, ms(30)).await });
        tokio::time::sleep(ms(500)).await;
        let pairs_before = hub.count_ev("relay_pair");
        let t0 = Instant::now();
        hub.stop().await;
        tokio::time::sleep(ms(300)).await;
        hub.start_again().await;
        eprintln!("Hub 停机到重新起来：{:?}", t0.elapsed());
        let got = t.await.unwrap();
        eprintln!("停机到传完：{:?}", t0.elapsed());
        assert_eq!(got.len(), data.len());
        assert!(got == data, "Hub 重启前后字节流不丢不重不乱");
        for n in [&p.a.node, &p.b.node] {
            wait_for("恢复完", secs(10), || only_session(n).is_some_and(|s| s.id == sess && !s.recovering)).await;
        }
        assert!(hub.count_ev("relay_pair") > pairs_before, "重启后经新的 Relay 恢复：{}", hub.events());
        p.close().await;
    })
    .await;
}

/// A 到 Hub 的 TCP（信箱和 Relay 都经代理）被直接掐断、没有关闭帧，连掐两次：会话恢复，数据不丢不重不乱。掐断确实打断了
/// Relay：会话是经新配对的 Relay 恢复的（Hub 上 `relay_pair` 变多）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn network_cut_recovers_session() {
    within(90, async {
        let hub = Hub::start().await;
        let px = Proxy::start(hub.addr).await;
        let p = Pair::start(&hub, Some(vec![px.path()]), fast_timing()).await;
        let sess = connect(&p).await;
        let pairs_before = hub.count_ev("relay_pair");
        let data = pattern(2 << 20, 4);
        let a = p.a.node.clone();
        let d = data.clone();
        let t = tokio::spawn(async move { echo_through(&a, "node-b", d, 32 << 10, ms(30)).await });
        for _ in 0..2 {
            tokio::time::sleep(ms(700)).await;
            px.cut();
        }
        let t0 = Instant::now();
        let got = t.await.unwrap();
        eprintln!("第二次掐断到传完：{:?}", t0.elapsed());
        assert!(got == data, "掐断前后字节流不丢不重不乱");
        for n in [&p.a.node, &p.b.node] {
            wait_for("恢复完", secs(10), || only_session(n).is_some_and(|s| s.id == sess && !s.recovering)).await;
        }
        assert!(hub.count_ev("relay_pair") > pairs_before, "掐断以后经新的 Relay 恢复：{}", hub.events());
        p.close().await;
    })
    .await;
}

/// device 在 Hub 的名册会话里发吊销 B 的条目：A、B 的名册各自同步到以后，A 拆掉会话（开着的通道以本地原因 `revoked` 或 `peer_revoked` 结束），
/// 再 Dial B 报不在册；B 自己也拆掉会话，名册同步到自己被吊销以后连 A 报 `LocalRevoked`，不发信令、不连 Relay。
/// 不卡用时：区分靠错误种类和 `relay_pair` 不变，时间上限只会在机器忙时误报。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoked_peer_is_torn_down() {
    within(60, async {
        let hub = Hub::start().await;
        let mut p = Pair::start(&hub, None, fast_timing()).await;
        connect(&p).await;
        let mut ch = p.a.node.dial("node-b", "echo", b"").await.unwrap();
        ch.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        ch.read_exact(&mut buf).await.unwrap();
        let e = p.roster.revoke(p.fpr_b);
        p.pubr.publish(&[e]).await;
        wait_for("A 拆掉会话", secs(10), || p.a.node.sessions().is_empty()).await;
        wait_for("B 拆掉会话", secs(10), || p.b.node.sessions().is_empty()).await;
        let r = ch.read(&mut buf).await;
        assert!(r.is_err(), "通道跟着会话结束：{r:?}");
        // A 的名册先同步到是 `revoked`；B 先同步到、它的 BYE `revoked` 先到 A 是 `peer_revoked`（对方的说法，和本端名册看到的吊销分开），先到的定
        assert!(
            matches!(ch.reset_reason(), Some(ChannelReset::Local(LocalReason::Revoked | LocalReason::PeerRevoked))),
            "{:?}",
            ch.reset_reason()
        );
        assert!(p.a.roster.member("node-b").is_none());
        assert_eq!(p.a.node.dial("node-b", "echo", b"").await.err(), Some(DialError::NotMember));
        wait_for("B 的名册同步到自己被吊销", secs(10), || p.b.roster.member("node-b").is_none()).await;
        let pairs_before = hub.count_ev("relay_pair");
        let t0 = Instant::now();
        let r = p.b.node.dial("node-a", "echo", b"").await;
        eprintln!("被吊销的 B 连 A：{r:?}，用了 {:?}", t0.elapsed());
        assert_eq!(r.err(), Some(DialError::LocalRevoked), "B 自己被吊销了，也连不了 A");
        assert_eq!(hub.count_ev("relay_pair"), pairs_before, "没连 Relay：{}", hub.events());
        assert!(p.a.node.sessions().is_empty() && p.b.node.sessions().is_empty());
        p.close().await;
    })
    .await;
}

/// B 的名册停在吊销之前（它的同步停了），A 的名册同步到了吊销：A 照样拆掉会话；B 再来连也连不上，A 那边不会再出现会话。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoked_peer_with_stale_roster_cannot_reconnect() {
    within(60, async {
        let hub = Hub::start().await;
        let mut p = Pair::start(&hub, None, fast_timing()).await;
        connect(&p).await;
        p.b.pump.abort();
        wait_for("B 的 pump 停了，名册报落后", secs(5), || p.b.roster.state() == pa_link::RosterState::Behind).await;
        let e = p.roster.revoke(p.fpr_b);
        p.pubr.publish(&[e]).await;
        wait_for("A 拆掉会话", secs(10), || p.a.node.sessions().is_empty()).await;
        assert!(p.b.roster.member("node-b").is_some(), "B 的名册还停在吊销之前");
        wait_for("B 的会话也结束了（A 发了 BYE revoked）", secs(15), || p.b.node.sessions().is_empty()).await;
        let t0 = Instant::now();
        let r = p.b.node.dial_timeout("node-a", "echo", b"", secs(8)).await;
        eprintln!("名册没同步到吊销的 B 再连 A：{r:?}，用了 {:?}", t0.elapsed());
        assert_eq!(r.err(), Some(DialError::RosterNotReady), "被吊销的 B 不能再连上 A");
        assert!(p.a.node.sessions().is_empty(), "A 那边没有会话");
        p.close().await;
    })
    .await;
}

/// B 的名册视图过时、却一直报追平（B 用 `Agent::start_local` 起），A 的名册同步到了吊销：A 拆掉会话；
/// B 自己报追平，照常发信令、建 Relay、握手，被 A 拒，A 那边不会再出现会话。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoked_peer_with_stale_caught_up_roster_is_refused() {
    within(60, async {
        let hub = Hub::start().await;
        let mut r = TestRoster::new();
        let ia = Identity::generate("node-a").unwrap();
        let ib = Identity::generate("node-b").unwrap();
        r.add(ia.member(EKind::Node));
        r.add(ib.member(EKind::Node));
        let fpr_b = ib.fpr();
        let pubr = Publisher::start(vec![hub.path()], &hub.token);
        pubr.publish(&r.entries).await;
        let a = Agent::start(&r, ia, vec![hub.path()], &hub.token, fast_timing()).await;
        let b = Agent::start_local(&r, ib, vec![hub.path()], &hub.token, fast_timing()).await;
        wait_for("B 的信箱连上 Hub", secs(10), || b.client.current().is_some()).await;
        let end = Instant::now() + secs(10);
        let ch = loop {
            match b.node.dial("node-a", "echo", b"").await {
                Ok(ch) => break ch,
                Err(e) => assert!(Instant::now() < end, "吊销之前 B 连不上 A：{e:?}"),
            }
            tokio::time::sleep(ms(100)).await;
        };
        drop(ch);
        wait_for("吊销之前 A、B 之间有会话", secs(5), || a.node.sessions().len() == 1).await;
        let e = r.revoke(fpr_b);
        pubr.publish(&[e]).await;
        wait_for("A 拆掉会话", secs(10), || a.node.sessions().is_empty()).await;
        wait_for("B 的会话也结束了（A 发了 BYE revoked）", secs(15), || b.node.sessions().is_empty()).await;
        assert!(b.roster.member("node-b").is_some(), "B 的名册还停在吊销之前");
        assert_eq!(b.roster.state(), pa_link::RosterState::CaughtUp, "B 没起 pump：一直报追平");
        let t0 = Instant::now();
        let res = b.node.dial_timeout("node-a", "echo", b"", secs(8)).await;
        eprintln!("名册过时、报追平的 B 再连 A：{res:?}，用了 {:?}", t0.elapsed());
        let err = res.err();
        assert!(err.is_some(), "被吊销的 B 不能再连上 A");
        assert!(
            !matches!(err, Some(DialError::RosterNotReady | DialError::NotMember | DialError::LocalRevoked)),
            "B 按自己的名册是可以连的，要测的是 A 拒：{err:?}"
        );
        assert!(a.node.sessions().is_empty(), "A 那边没有会话");
        a.close().await;
        b.close().await;
        let _ = pubr.c.close().await;
    })
    .await;
}

/// 老 Hub（welcome 不带 `caps`）：`caps()` 两个都是 false，Dial 报不可达；客户端不发 `who` / `sig`，不连 `/relay`。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::result_large_err)]
async fn old_hub_without_caps() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    within(30, async {
        let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let s2 = seen.clone();
        tokio::spawn(async move {
            while let Ok((s, _)) = ln.accept().await {
                let seen = s2.clone();
                tokio::spawn(async move {
                    let cb = |req: &tokio_tungstenite::tungstenite::handshake::server::Request, resp| {
                        seen.lock().unwrap().push(format!("GET {}", req.uri().path()));
                        Ok(resp)
                    };
                    let Ok(mut ws) = tokio_tungstenite::accept_hdr_async(s, cb).await else { return };
                    while let Some(Ok(m)) = ws.next().await {
                        let Message::Text(t) = m else { continue };
                        seen.lock().unwrap().push(t.to_string());
                        let v: serde_json::Value = serde_json::from_str(t.as_str()).unwrap_or_default();
                        let out = match v["t"].as_str() {
                            Some("hello") => {
                                serde_json::json!({"t": "welcome", "sid": "x", "colo": "", "path": "cf", "proto": 1, "last_cseq": 0})
                            }
                            Some("ping") => serde_json::json!({"t": "pong", "seq": v["seq"]}),
                            _ => continue,
                        };
                        if ws.send(Message::Text(out.to_string().into())).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        let old = pa_client::Path::new("old", format!("ws://{addr}/hub")).unwrap();
        let mut r = TestRoster::new();
        let ia = Identity::generate("node-a").unwrap();
        let ib = Identity::generate("node-b").unwrap();
        r.add(ia.member(EKind::Node));
        r.add(ib.member(EKind::Node));
        let a = Agent::start_local(&r, ia, vec![old.clone()], "old-hub-token-0123456789", fast_timing()).await;
        let b = Agent::start_local(&r, ib, vec![old], "old-hub-token-0123456789", fast_timing()).await;
        wait_for("连上老 Hub", secs(10), || a.client.current().is_some() && b.client.current().is_some()).await;
        let sig = HubSignaling::new(a.client.clone(), tokio::sync::mpsc::channel(1).1);
        assert_eq!(sig.caps(), Caps::default());
        assert!(matches!(sig.who().await, Err(SigError::Unavailable(_))));
        assert!(matches!(sig.sig("node-b", Bytes::from_static(b"x")).await, Err(SigError::Unavailable(_))));
        let t0 = Instant::now();
        match a.node.dial("node-b", "echo", b"").await {
            Err(DialError::Unreachable { why, .. }) => assert!(why.contains("caps"), "{why}"),
            r => panic!("老 Hub 上应该报不可达：{r:?}"),
        }
        assert!(t0.elapsed() < secs(2), "不白等：{:?}", t0.elapsed());
        let seen = seen.lock().unwrap().clone();
        let t = |f: &str| serde_json::from_str::<serde_json::Value>(f).ok().and_then(|v| v["t"].as_str().map(str::to_owned));
        assert!(
            seen.iter().any(|f| t(f).as_deref() == Some("hello") && f.contains("\"caps\":[\"sig\"]")),
            "hello 照样报自己能收信令：{seen:?}"
        );
        for f in &seen {
            assert!(!matches!(t(f).as_deref(), Some("who" | "sig")), "老 Hub 上不发新帧：{f}");
            assert!(!f.starts_with("GET /relay"), "老 Hub 上不连 Relay：{f}");
        }
        assert!(seen.iter().filter(|f| f.starts_with("GET ")).all(|f| f == "GET /hub"), "{seen:?}");
        a.close().await;
        b.close().await;
    })
    .await;
}

/// 两个只开信令的客户端（`s-a`、`s-b`），直接用 `HubSignaling` 对真 Hub：caps、who、sig；Relay 配对、双向二进制、
/// 64 KiB 上限、关闭句柄、`4409 busy`、`4403 badj`。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signaling_against_real_hub() {
    within(60, async {
        let mut hub = Hub::start().await;
        let start = |cid: &str| {
            let mut c = Config::new(cid, fast_conn(vec![hub.path()], &hub.token));
            c.signals = true;
            let (c, s) = Client::start(c).unwrap();
            (HubSignaling::new(c, s.signals), s.inbox, s.events)
        };
        let (a, _ia, _ea) = start("s-a");
        let (b, _ib, _eb) = start("s-b");
        wait_for("连上", secs(10), || a.caps().relay && b.caps().relay).await;
        assert_eq!(a.caps(), Caps { sig: true, relay: true });
        let online = a.who().await.unwrap();
        let mut cids: Vec<_> = online.0.iter().map(|(c, k, since)| (c.clone(), k.clone(), *since > 0)).collect();
        cids.sort();
        assert_eq!(cids, [("s-a".to_string(), "node".to_string(), true), ("s-b".to_string(), "node".to_string(), true)]);
        assert_eq!(a.sig("s-a", Bytes::from_static(b"x")).await, Err(SigError::SelfTarget));
        assert_eq!(a.sig("nobody", Bytes::from_static(b"x")).await, Ok(0), "不在线：n:0");
        assert_eq!(a.sig("s-b", Bytes::new()).await, Err(SigError::Bad), "body 空的本地就拒");
        let mut inc = b.incoming();
        assert!(matches!(inc.try_recv(), Err(TryRecvError::Empty)), "第一次拿到的是活的");
        let mut inc2 = b.incoming();
        assert!(matches!(inc2.try_recv(), Err(TryRecvError::Empty)), "前一个还在时再要，拿到的也是活的");
        assert_eq!(a.sig("s-b", Bytes::from_static(b"hi")).await, Ok(1));
        let m = tokio::time::timeout(secs(5), inc.recv()).await.unwrap().unwrap();
        assert_eq!((m.from.as_str(), m.to.as_str(), &m.body[..]), ("s-a", "s-b", &b"hi"[..]));
        assert!(m.ts > 0);
        assert!(matches!(inc2.try_recv(), Err(TryRecvError::Empty)), "前一个还在：后来的收不到");
        drop(inc);
        assert_eq!(a.sig("s-b", Bytes::from_static(b"hi2")).await, Ok(1));
        let m = tokio::time::timeout(secs(5), inc2.recv()).await.unwrap().unwrap();
        assert_eq!(&m.body[..], b"hi2", "前一个放了，后来的接上");
        drop(inc2);
        let mut inc = b.incoming();
        assert!(matches!(inc.try_recv(), Err(TryRecvError::Empty)), "前一个丢了，当场能再拿到");
        assert_eq!(a.sig("s-b", Bytes::from_static(b"hi3")).await, Ok(1));
        let m = tokio::time::timeout(secs(5), inc.recv()).await.unwrap().unwrap();
        assert_eq!(&m.body[..], b"hi3");

        let rid: [u8; 16] = *b"0123456789abcdef";
        let j: [u8; 16] = *b"fedcba9876543210";
        let jh = pa_client::proto::relay::jh(&j);
        let mut ci = a.relay(rid, RelayRole::Initiator { jh }).await.unwrap();
        let mut cr = b.relay(rid, RelayRole::Responder { j }).await.unwrap();
        let (pi, pr) = tokio::join!(ci.paired(), cr.paired());
        pi.unwrap();
        pr.unwrap();
        let (mut si, mut ri, ki) = ci.split();
        let (mut sr, mut rr, _kr) = cr.split();
        si.send(Bytes::from_static(b"i->r")).await.unwrap();
        assert_eq!(rr.recv().await, RelayRecv::Binary(Bytes::from_static(b"i->r")));
        let big = Bytes::from(pattern(65535, 9));
        sr.send(big.clone()).await.unwrap();
        assert_eq!(ri.recv().await, RelayRecv::Binary(big));
        let t0 = Instant::now();
        ki.close(pa_link::transport::relay::CLOSE_NORMAL);
        assert_eq!(ri.recv().await, RelayRecv::Closed(None), "关了以后本端立刻读到关");
        assert!(si.send(Bytes::from_static(b"x")).await.is_err(), "关了以后写报错");
        assert!(t0.elapsed() < ms(500));
        assert_eq!(tokio::time::timeout(secs(5), rr.recv()).await.unwrap(), RelayRecv::Closed(Some(4410)), "对端看到 4410 peer");
        drop((si, ri, sr, rr));
        let mut again = a.relay(rid, RelayRole::Initiator { jh }).await.unwrap();
        assert_eq!(again.paired().await, Err(pa_link::traits::RelayError::Closed(Some(4409))));
        let rid2: [u8; 16] = *b"0123456789abcdeg";
        let ci = a.relay(rid2, RelayRole::Initiator { jh }).await.unwrap();
        let mut bad = b.relay(rid2, RelayRole::Responder { j: [7u8; 16] }).await.unwrap();
        assert_eq!(bad.paired().await, Err(pa_link::traits::RelayError::Closed(Some(4403))));
        drop(ci);

        hub.stop().await;
        wait_for("看到 Hub 停了", secs(5), || a.caps() == Caps::default()).await;
        assert!(matches!(a.sig("s-b", Bytes::from_static(b"x")).await, Err(SigError::Unavailable(_))));
        assert!(matches!(a.relay(rid2, RelayRole::Initiator { jh }).await.err(), Some(pa_link::traits::RelayError::Unavailable(_))));
        let _ = a.client().close().await;
        let _ = b.client().close().await;
    })
    .await;
}

/// `HubSignaling` 的 `epoch` / `refresh()` 和 `sig()` 按进度等。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refresh_and_stalled_signal() {
    within(60, async {
        let hub = Hub::start().await;
        let px = Proxy::start(hub.addr).await;
        let mut cc = fast_conn(vec![px.path()], &hub.token);
        cc.hb = secs(30);
        cc.pong_timeout = secs(30);
        let mut c = Config::new("r-a", cc);
        c.signals = true;
        let (client, s) = Client::start(c).unwrap();
        let a = HubSignaling::new(client, s.signals);
        let _keep = (s.inbox, s.events);
        wait_for("连上", secs(10), || a.caps().relay).await;
        let e0 = a.epoch();
        assert!(e0.conn > 0);
        let r = a.relay([5u8; 16], RelayRole::Initiator { jh: [6u8; 32] }).await.unwrap();
        assert!(r.local_addr().is_some_and(|l| l.ip().is_loopback()), "{:?}", r.local_addr());
        drop(r);
        a.refresh();
        wait_for("旧连接还通", secs(6), || a.epoch().checked == e0.checked + 1).await;
        assert_eq!(a.epoch().conn, e0.conn, "旧连接还通：conn 不变");
        px.freeze();
        let t0 = Instant::now();
        assert_eq!(a.sig("nobody", Bytes::from_static(b"x")).await, Err(SigError::Stalled));
        let dt = t0.elapsed();
        assert!(dt >= secs(5) && dt < secs(7), "{dt:?}");
        a.refresh();
        a.refresh();
        wait_for("换上新连接", secs(20), || a.epoch().checked > e0.checked + 1).await;
        tokio::time::sleep(ms(500)).await;
        let e = a.epoch();
        assert!(e.conn > e0.conn, "{e:?}");
        assert_eq!(e.checked, e0.checked + 2, "连调两次合并成一次");
        assert_eq!(a.sig("nobody", Bytes::from_static(b"x")).await, Ok(0));
        let _ = a.client().close().await;
    })
    .await;
}

/// 关闭句柄打断堵住的写。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn close_interrupts_blocked_send() {
    within(60, async {
        let hub = Hub::start().await;
        let start = |cid: &str| {
            let mut c = Config::new(cid, fast_conn(vec![hub.path()], &hub.token));
            c.signals = true;
            let (c, s) = Client::start(c).unwrap();
            (HubSignaling::new(c, s.signals), s.inbox, s.events)
        };
        let (a, _ia, _ea) = start("s-a");
        let (b, _ib, _eb) = start("s-b");
        wait_for("连上", secs(10), || a.caps().relay && b.caps().relay).await;
        let rid: [u8; 16] = *b"close-blocked-01";
        let j = [3u8; 16];
        let mut ci = a.relay(rid, RelayRole::Initiator { jh: pa_client::proto::relay::jh(&j) }).await.unwrap();
        let mut cr = b.relay(rid, RelayRole::Responder { j }).await.unwrap();
        let (pi, pr) = tokio::join!(ci.paired(), cr.paired());
        pi.unwrap();
        pr.unwrap();
        let (mut si, _ri, ki) = ci.split();
        let _held = cr.split();
        let chunk = Bytes::from(pattern(65535, 1));
        let mut sent = 0usize;
        let blocked_at = loop {
            match tokio::time::timeout(ms(300), si.send(chunk.clone())).await {
                Ok(r) => {
                    r.unwrap();
                    sent += chunk.len();
                    assert!(sent < 256 << 20, "写了 {sent} 字节还没堵住");
                }
                Err(_) => break sent,
            }
        };
        let st = Arc::new(tokio::sync::Mutex::new(si));
        let st2 = st.clone();
        let c2 = chunk.clone();
        let w = tokio::spawn(async move { st2.lock().await.send(c2).await });
        tokio::time::sleep(ms(200)).await;
        assert!(!w.is_finished(), "写还挂着（已经写了 {blocked_at} 字节）");
        let t0 = Instant::now();
        ki.close(pa_link::transport::relay::CLOSE_NORMAL);
        let r = tokio::time::timeout(secs(2), w).await.expect("关了以后挂着的写马上返回").unwrap();
        assert!(r.is_err());
        assert!(t0.elapsed() < secs(1), "{:?}", t0.elapsed());
        let _ = a.client().close().await;
        let _ = b.client().close().await;
    })
    .await;
}

/// B 重建 Link 层（`LinkHost::close` 后新建 host、身份重新加回来），沿用同一个 `HubSignaling`。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn readd_node_with_same_signaling_still_receives() {
    within(90, async {
        let hub = Hub::start().await;
        let mut r = TestRoster::new();
        let ia = Identity::generate("node-a").unwrap();
        let ib = Identity::generate("node-b").unwrap();
        r.add(ia.member(EKind::Node));
        r.add(ib.member(EKind::Node));
        let pubr = Publisher::start(vec![hub.path()], &hub.token);
        pubr.publish(&r.entries).await;
        let a = Agent::start(&r, ia, vec![hub.path()], &hub.token, fast_timing()).await;
        let (shared_b, member_b) = r.open_single(ib);
        let roster_b = E2eRoster::from_shared(shared_b).unwrap();
        let mut cfg = Config::new("node-b", fast_conn(vec![hub.path()], &hub.token));
        cfg.signals = true;
        cfg.replay = roster_b.replay_convs();
        let (client_b, s) = Client::start(cfg).unwrap();
        let pump = tokio::spawn(roster_b.clone().pump(s.inbox, s.events));
        wait_for("B 追平", secs(10), || {
            roster_b.state() == pa_link::RosterState::CaughtUp && E2eIdentity::from_member(member_b.clone()).is_ok()
        })
        .await;
        let sig_b = HubSignaling::new(client_b.clone(), s.signals);
        let new_host = || pa_link::LinkHost::new(roster_b.clone(), Arc::new(pa_link::SystemClock), host_cfg(fast_timing())).unwrap();
        let host1 = new_host();
        let node1 = host1.add_node(E2eIdentity::from_member(member_b.clone()).unwrap(), Some(sig_b.clone())).unwrap();
        echo(&node1);
        let got = echo_through(&a.node, "node-b", b"hello".to_vec(), 1024, Duration::ZERO).await;
        assert_eq!(got, b"hello", "第一次：A 能连进 B");
        host1.close().await;
        drop(node1);
        drop(host1);
        wait_for("A 的会话没了", secs(10), || a.node.sessions().is_empty()).await;
        let host2 = new_host();
        let node2 = host2.add_node(E2eIdentity::from_member(member_b.clone()).unwrap(), Some(sig_b.clone())).unwrap();
        echo(&node2);
        let t0 = Instant::now();
        let r1 = a.node.dial_timeout("node-b", "echo", b"", secs(8)).await;
        eprintln!("A -> 新的 B：{:?}（{:?}）", r1.as_ref().err(), t0.elapsed());
        assert!(r1.is_ok(), "A 连不进新的 B：{:?}", r1.err());
        drop(r1);
        let r2 = node2.dial_timeout("node-a", "echo", b"", secs(8)).await;
        assert!(r2.is_ok(), "新的 B 连不出去：{:?}", r2.err());
        drop(r2);
        host2.close().await;
        pump.abort();
        let _ = client_b.close().await;
        a.close().await;
        let _ = pubr.c.close().await;
    })
    .await;
}

/// 不 close、丢掉旧节点马上再 `add_node`，沿用同一个 `HubSignaling`：旧节点丢掉时要放掉信令接收端、还回预留，
/// 新节点才收得到信令、连得进连得出。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn drop_then_readd_same_signaling_still_receives() {
    within(90, async {
        let hub = Hub::start().await;
        let mut r = TestRoster::new();
        let ia = Identity::generate("node-a").unwrap();
        let ib = Identity::generate("node-b").unwrap();
        r.add(ia.member(EKind::Node));
        r.add(ib.member(EKind::Node));
        let pubr = Publisher::start(vec![hub.path()], &hub.token);
        pubr.publish(&r.entries).await;
        let a = Agent::start(&r, ia, vec![hub.path()], &hub.token, fast_timing()).await;
        let (shared_b, member_b) = r.open_single(ib);
        let roster_b = E2eRoster::from_shared(shared_b).unwrap();
        let mut cfg = Config::new("node-b", fast_conn(vec![hub.path()], &hub.token));
        cfg.signals = true;
        cfg.replay = roster_b.replay_convs();
        let (client_b, s) = Client::start(cfg).unwrap();
        let pump = tokio::spawn(roster_b.clone().pump(s.inbox, s.events));
        wait_for("B 追平", secs(10), || {
            roster_b.state() == pa_link::RosterState::CaughtUp && E2eIdentity::from_member(member_b.clone()).is_ok()
        })
        .await;
        let sig_b = HubSignaling::new(client_b.clone(), s.signals);
        let host = pa_link::LinkHost::new(roster_b.clone(), Arc::new(pa_link::SystemClock), host_cfg(fast_timing())).unwrap();
        let node1 = host.add_node(E2eIdentity::from_member(member_b.clone()).unwrap(), Some(sig_b.clone())).unwrap();
        echo(&node1);
        let got = echo_through(&a.node, "node-b", b"hello".to_vec(), 1024, Duration::ZERO).await;
        assert_eq!(got, b"hello", "第一次：A 能连进 B");
        let node2 = {
            let (host, id, sig) = (host.clone(), E2eIdentity::from_member(member_b.clone()).unwrap(), sig_b.clone());
            tokio::spawn(async move {
                drop(node1);
                host.add_node(id, Some(sig))
            })
            .await
            .unwrap()
            .expect("丢掉的节点可以再加")
        };
        echo(&node2);
        wait_for("A 的会话没了", secs(10), || a.node.sessions().is_empty()).await;
        let t0 = Instant::now();
        let r1 = a.node.dial_timeout("node-b", "echo", b"", secs(8)).await;
        eprintln!("A -> 丢掉马上再加的 B：{:?}（{:?}）", r1.as_ref().err(), t0.elapsed());
        assert!(r1.is_ok(), "A 连不进丢掉马上再加的 B：{:?}", r1.err());
        drop(r1);
        let r2 = node2.dial_timeout("node-a", "echo", b"", secs(8)).await;
        assert!(r2.is_ok(), "丢掉马上再加的 B 连不出去：{:?}", r2.err());
        drop(r2);
        host.close().await;
        pump.abort();
        let _ = client_b.close().await;
        a.close().await;
        let _ = pubr.c.close().await;
    })
    .await;
}

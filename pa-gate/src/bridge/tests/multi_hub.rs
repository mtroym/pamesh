//! 内部桥接层的共享名册、多网多 Hub 集成测试：
//! 1. 同机双身份共享同一 `Arc<SharedRoster>`（`E2eRoster::from_shared` + `E2eIdentity::from_member`）：
//!    吊销/分叉实时共享、锁中毒全局 fail-closed（零 `into_inner()`）；
//! 2. 双网 + 双 Hub 动态增删（PAR2 `hubs` → `hub_specs_from_roster` → `ClientSupervisor` → `signalings_from_hubs`）：
//!    保留 `SigIn.hub`、绝不聚合；
//! 3. `HubSignaling::refresh()` 在断开长退避时通过 `kick()` 亚秒级打断退避立即重连；
//! 4. `HomeUnreachable`（`T = 10min`）经 `E2eRoster` 上报 `RosterState::HomeUnreachable` 与恢复；
//! 5. PAR2 `<net>/sys/roster` + `member_auth_v2`（禁 `plain()`）+ `E2eRoster::pump_roster` + SPKI 证书钉透传。

#![allow(clippy::unwrap_used, clippy::result_large_err)]

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use pa_client::mailbox::{Client, Config, Msg};
use pa_client::roster_conn::{RosterConn, RosterConnConfig, RosterCred};
use pa_client::supervisor::{ClientSupervisor, HubSpec};
use pa_client::{Token, tls_with_spki_pins};
use pa_e2e::par2::{HubRecord, MailboxHome, Par2Key};
use pa_e2e::{
    Class, Event, Handled, HighWaterStore, Identity, Incoming, Kind as EKind, MemStore, MemberConfig, MemberSession, NetGenesis,
    RecoveryKey, Roster as E2eWireRoster, SharedRoster, SharedRosterConfig,
};
use pa_link::traits::{LocalIdentity, Roster as LinkRoster, Signaling};
use pa_link::{HubZone, RosterHead, RosterState};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_util::sync::CancellationToken;

use super::common::{Hub, Proxy, fast_conn, ms, now_ms, secs, wait_for, within};
use crate::bridge::hubauth::member_auth_v2;
use crate::bridge::roster::{E2eIdentity, E2eRoster};
use crate::bridge::signaling::{HubSignaling, hub_specs_from_roster, signalings_from_hubs};

fn clone_id(id: &Identity) -> Identity {
    let (s, k) = id.secret_bytes();
    Identity::from_secret(id.cid(), &s, &k).unwrap()
}

#[derive(Clone, Default)]
struct Shift(Arc<AtomicU64>);

impl Shift {
    fn clock(&self) -> pa_e2e::Clock {
        let s = self.0.clone();
        Arc::new(move || SystemTime::now() + Duration::from_secs(s.load(Ordering::SeqCst)))
    }

    fn add(&self, d: Duration) {
        self.0.fetch_add(d.as_secs(), Ordering::SeqCst);
    }
}

struct PanicHighStore(Arc<AtomicBool>);

impl HighWaterStore for PanicHighStore {
    fn load(&self) -> std::io::Result<Option<pa_e2e::Head>> {
        Ok(None)
    }

    fn save(&self, _genesis: [u8; 32], _head: pa_e2e::Head) -> std::io::Result<()> {
        assert!(!self.0.load(Ordering::SeqCst), "SharedRoster 高水位落盘 panic（测试锁中毒）");
        Ok(())
    }
}

/// 1) 同机双身份共享同一 `Arc<SharedRoster>`：`E2eRoster::from_shared` + `E2eIdentity::from_member`、
///    任一身份或 Link 上报的吊销/分叉即时同步给双方、锁中毒全局 fail-closed（零 `into_inner()`）。
#[tokio::test]
async fn shared_roster_dual_identity_and_poison_fail_closed() {
    within(20, async {
        let dev = Identity::generate("dev-mac").unwrap();
        let node = Identity::generate("node-mac").unwrap();
        let peer = Identity::generate("node-peer").unwrap();
        let rk = RecoveryKey::generate();

        let g = pa_e2e::Entry::genesis(&dev, &rk, now_ms());
        let mut wire = E2eWireRoster::new(g.hash());
        wire.apply(g.bytes()).unwrap();
        let e_node = wire.new_add(&dev, node.member(EKind::Node), now_ms()).unwrap();
        wire.apply(e_node.bytes()).unwrap();
        let e_peer = wire.new_add(&dev, peer.member(EKind::Node), now_ms()).unwrap();
        wire.apply(e_peer.bytes()).unwrap();

        let genesis = NetGenesis(g.hash());
        let armed = Arc::new(AtomicBool::new(false));
        let scfg = SharedRosterConfig { high_store: Some(Box::new(PanicHighStore(armed.clone()))), ..SharedRosterConfig::default() };
        let shared = Arc::new(SharedRoster::new(genesis, scfg).unwrap());
        let roster = E2eRoster::from_shared(shared.clone()).unwrap();
        let mut rx = roster.changes();
        rx.borrow_and_update();

        let mem_dev = Arc::new(
            MemberSession::open(clone_id(&dev), None, Box::new(MemStore::new()), shared.clone(), MemberConfig::default()).unwrap(),
        );
        let mem_node = Arc::new(
            MemberSession::open(clone_id(&node), None, Box::new(MemStore::new()), shared.clone(), MemberConfig::default()).unwrap(),
        );

        for (i, e) in [&g, &e_node, &e_peer].iter().enumerate() {
            let seq = i as i64 + 1;
            let inc = Incoming { conv: pa_e2e::DEFAULT_ROSTER_CONV, seq, cseq: seq, from: "dev-mac", body: e.bytes() };
            assert_eq!(mem_dev.handle(&inc), Handled::Consumed);
        }
        roster.on_welcome_seq(Some(3));
        assert_eq!(roster.state(), RosterState::CaughtUp);

        // 两个本地身份均可经 E2eIdentity::from_member 构造
        let id_dev = E2eIdentity::from_member(mem_dev.clone()).unwrap();
        let id_node = E2eIdentity::from_member(mem_node.clone()).unwrap();
        assert_eq!((id_dev.cid(), id_dev.kind()), ("dev-mac", pa_link::Kind::Device));
        assert_eq!((id_node.cid(), id_node.kind()), ("node-mac", pa_link::Kind::Node));

        // 吊销 peer 经 dev 身份喂入后，node 与 E2eRoster 立即同步可见
        let e_rev = wire.new_revoke(&dev, peer.fpr(), false, now_ms()).unwrap();
        wire.apply(e_rev.bytes()).unwrap();
        let rev_msg = Msg {
            conv: pa_e2e::DEFAULT_ROSTER_CONV.into(),
            seq: 4,
            from: "dev-mac".into(),
            cseq: 4,
            mid: "m4".into(),
            ts: now_ms(),
            body: e_rev.bytes().to_vec(),
        };
        assert_eq!(roster.handle(&rev_msg), Handled::Consumed);
        assert!(roster.member("node-peer").is_none());
        assert!(rx.has_changed().unwrap());
        rx.borrow_and_update();

        // 注入高水位落盘 panic 使 SharedRoster 锁中毒 → 全局 fail-closed，双向身份与 Link 同步阻断
        let extra = Identity::generate("node-extra").unwrap();
        let e_extra = wire.new_add(&dev, extra.member(EKind::Node), now_ms()).unwrap();
        armed.store(true, Ordering::SeqCst);
        let r_clone = roster.clone();
        let poison_msg = Msg {
            conv: pa_e2e::DEFAULT_ROSTER_CONV.into(),
            seq: 5,
            from: "dev-mac".into(),
            cseq: 5,
            mid: "m5".into(),
            ts: now_ms(),
            body: e_extra.bytes().to_vec(),
        };
        assert!(std::thread::spawn(move || r_clone.handle(&poison_msg)).join().is_err());

        assert_eq!(roster.state(), RosterState::Frozen);
        assert!(roster.member("node-mac").is_none());
        assert!(roster.kex_clash(&[0u8; 32]), "锁中毒 kex_clash 必须 fail-closed 返回 true");
        assert!(E2eIdentity::from_member(mem_node.clone()).is_err());
        assert!(matches!(mem_dev.seal("n/node-mac/in", Class::Data, b"hi"), Err(pa_e2e::Error::Poisoned)));
        assert!(matches!(mem_node.seal("n/node-mac/out", Class::Data, b"hi"), Err(pa_e2e::Error::Poisoned)));
        assert!(rx.has_changed().unwrap(), "锁中毒必须通知 changes()");
    })
    .await;
}

/// 2) 双网 + 双 Hub 动态增删：`hub_specs_from_roster` + `ClientSupervisor` + `signalings_from_hubs`（绝不聚合，保留 `SigIn.hub`）。
#[tokio::test]
async fn dual_net_dual_hub_dynamic_reconcile_and_sig_hub_tag() {
    within(30, async {
        let hub_home = Hub::start().await;
        let hub_corp = Hub::start().await;

        let dev = Identity::generate("dev1").unwrap();
        let rk = RecoveryKey::generate();
        let fake_pin = [0xab; 32];
        let rec_home = HubRecord {
            hub_id: "hub-home".into(),
            addrs: vec!["wss://hub-home.example/hub".into()],
            zone: Some("public".into()),
            pins: vec![fake_pin],
            stun: vec![],
            turn: vec![],
            order_pub: None,
        };
        let rec_corp = HubRecord {
            hub_id: "hub-corp".into(),
            addrs: vec!["wss://hub-corp.example/hub".into()],
            zone: Some("corp".into()),
            pins: vec![],
            stun: vec![],
            turn: vec![],
            order_pub: None,
        };

        let g1 = E2eWireRoster::par2_genesis("alice", &dev, &rk, &rk, rec_home.clone(), now_ms()).unwrap();
        let mut r1 = E2eWireRoster::new(g1.hash());
        r1.apply(g1.bytes()).unwrap();

        let dev2 = Identity::generate("dev2").unwrap();
        let rk2 = RecoveryKey::generate();
        let g2 = E2eWireRoster::par2_genesis("bob", &dev2, &rk2, &rk2, rec_corp.clone(), now_ms()).unwrap();
        assert_ne!(g1.hash(), g2.hash());
        let s_net1 = Arc::new(
            SharedRoster::new(
                NetGenesis(g1.hash()),
                SharedRosterConfig { roster_conv: format!("{}/sys/roster", NetGenesis(g1.hash()).net_id()), ..Default::default() },
            )
            .unwrap(),
        );
        let s_net2 = Arc::new(
            SharedRoster::new(
                NetGenesis(g2.hash()),
                SharedRosterConfig { roster_conv: format!("{}/sys/roster", NetGenesis(g2.hash()).net_id()), ..Default::default() },
            )
            .unwrap(),
        );
        let er1 = E2eRoster::from_shared(s_net1).unwrap();
        let er2 = E2eRoster::from_shared(s_net2).unwrap();
        assert_ne!(er1.genesis(), er2.genesis());
        assert_ne!(er1.roster_conv(), er2.roster_conv());

        let specs1 = hub_specs_from_roster(&r1).unwrap();
        assert_eq!(specs1.len(), 1);
        assert!(specs1[0].is_home);
        assert_eq!(specs1[0].spki_pins, vec![fake_pin]);
        assert!(tls_with_spki_pins(specs1[0].spki_pins.clone()).is_ok());
        assert!(tls_with_spki_pins(vec![]).is_err());

        let path_home = hub_home.path();
        let path_corp = hub_corp.path();
        let tok_home = hub_home.token.clone();
        let tok_corp = hub_corp.token.clone();
        let make_sup = |cid: &'static str| {
            let ph = path_home.clone();
            let pc = path_corp.clone();
            let th = tok_home.clone();
            let tc = tok_corp.clone();
            ClientSupervisor::new(Box::new(move |spec: &HubSpec| {
                let (p, tok) = if spec.hub_id == "hub-home" { (ph.clone(), &th) } else { (pc.clone(), &tc) };
                let mut ccfg = fast_conn(vec![p], tok);
                ccfg.token = Token::new(tok);
                let mut cfg = Config::new(cid, ccfg);
                cfg.signals = true;
                Client::start(cfg)
            }))
        };

        let mut sup_a = make_sup("node-a");
        let mut sup_b = make_sup("node-b");

        let (rep1, streams_a1) = sup_a.reconcile(&specs1).await.unwrap();
        assert_eq!(rep1.added, vec!["hub-home"]);
        let (_, streams_b1) = sup_b.reconcile(&specs1).await.unwrap();

        let e_h2 = r1.new_par2_hubs(&rk, vec![rec_corp.clone()], now_ms()).unwrap();
        r1.apply(e_h2.bytes()).unwrap();
        let specs2 = hub_specs_from_roster(&r1).unwrap();
        assert_eq!(specs2.len(), 2);

        let (rep2, streams_a2) = sup_a.reconcile(&specs2).await.unwrap();
        assert_eq!(rep2.added, vec!["hub-corp"]);
        assert!(rep2.removed.is_empty() && rep2.restarted.is_empty());
        let (_, streams_b2) = sup_b.reconcile(&specs2).await.unwrap();

        wait_for("两端均连上双 Hub", secs(8), || {
            sup_a.get("hub-home").unwrap().current().is_some()
                && sup_a.get("hub-corp").unwrap().current().is_some()
                && sup_b.get("hub-home").unwrap().current().is_some()
                && sup_b.get("hub-corp").unwrap().current().is_some()
        })
        .await;

        let mut s_map_b: std::collections::HashMap<String, _> = streams_b1.into_iter().chain(streams_b2).collect();
        let sigs_b = signalings_from_hubs(sup_b.clients().into_iter().map(|(spec, client)| {
            let st = s_map_b.remove(&spec.hub_id).unwrap();
            (spec, client, st.signals)
        }));
        assert_eq!(sigs_b.len(), 2);
        assert_eq!(sigs_b[0].hub_meta().hub_id, "hub-home");
        assert_eq!(sigs_b[0].hub_meta().zone, HubZone::Public);
        assert_eq!(sigs_b[1].hub_meta().hub_id, "hub-corp");
        assert_eq!(sigs_b[1].hub_meta().zone, HubZone::Intranet);

        let mut rx_home = sigs_b[0].incoming();
        let mut rx_corp = sigs_b[1].incoming();

        let mut s_map_a: std::collections::HashMap<String, _> = streams_a1.into_iter().chain(streams_a2).collect();
        let sigs_a = signalings_from_hubs(sup_a.clients().into_iter().map(|(spec, client)| {
            let st = s_map_a.remove(&spec.hub_id).unwrap();
            (spec, client, st.signals)
        }));

        let n = sigs_a[1].sig("node-b", Bytes::from_static(b"via-corp")).await.unwrap();
        assert_eq!(n, 1);
        let got = tokio::time::timeout(secs(3), rx_corp.recv()).await.unwrap().unwrap();
        assert_eq!((got.hub.as_str(), got.from.as_str(), &got.body[..]), ("hub-corp", "node-a", &b"via-corp"[..]));
        assert!(rx_home.try_recv().is_err(), "hub-home 不应串收到 hub-corp 的信令");

        let e_h3 = r1.new_par2_hubs(&rk, vec![], now_ms()).unwrap();
        r1.apply(e_h3.bytes()).unwrap();
        let specs3 = hub_specs_from_roster(&r1).unwrap();
        let (rep3, _) = sup_a.reconcile(&specs3).await.unwrap();
        assert_eq!(rep3.removed, vec!["hub-corp"]);
        assert_eq!(sup_a.hub_ids(), vec!["hub-home"]);

        sup_a.close_all().await;
        sup_b.close_all().await;
    })
    .await;
}

/// 3) `HubSignaling::refresh()` 在断开且处于多秒退避时调用 `Client::kick()`，1–2 秒内立即重连并推进 `epoch`。
#[tokio::test]
async fn hub_signaling_refresh_breaks_backoff_via_kick() {
    within(30, async {
        let hub = Hub::start().await;
        let proxy = Proxy::start(hub.addr).await;
        proxy.refuse(true);

        let mut cfg = Config::new("node-refresh", fast_conn(vec![proxy.path()], &hub.token));
        cfg.signals = true;
        let (client, s) = Client::start(cfg).unwrap();
        let sig = HubSignaling::new(client.clone(), s.signals);

        tokio::time::sleep(Duration::from_millis(3400)).await;
        assert!(client.current().is_none());
        let ep0 = sig.epoch();

        proxy.refuse(false);
        let t0 = Instant::now();
        sig.refresh();
        wait_for("refresh 经 kick 打断退避连上并更新 epoch", secs(5), || {
            let ep = sig.epoch();
            ep.checked > ep0.checked && ep.conn > ep0.conn
        })
        .await;
        assert!(t0.elapsed() < Duration::from_secs(2), "refresh() 应经 kick() 立即打断退避重连，实际耗时 {:?}", t0.elapsed());
        let _ = client.close().await;
    })
    .await;
}

/// 4) `HomeUnreachable`（`T = 10min`）：通过 `E2eRoster` 上报 `RosterState::HomeUnreachable`，并验证恢复与事件。
#[tokio::test]
async fn home_unreachable_state_switch_and_recovery() {
    within(20, async {
        let dev = Identity::generate("dev-h").unwrap();
        let node = Identity::generate("node-h").unwrap();
        let rk = RecoveryKey::generate();
        let rec_home = HubRecord {
            hub_id: "hub-home".into(),
            addrs: vec!["wss://hub-home.example/hub".into()],
            zone: Some("public".into()),
            pins: vec![],
            stun: vec![],
            turn: vec![],
            order_pub: None,
        };
        let g = E2eWireRoster::par2_genesis("alice", &dev, &rk, &rk, rec_home, now_ms()).unwrap();
        let mut wire = E2eWireRoster::new(g.hash());
        wire.apply(g.bytes()).unwrap();
        let e_add = wire.new_par2_add(Par2Key::Member(&dev), node.member(EKind::Node), MailboxHome::default(), now_ms()).unwrap();
        wire.apply(e_add.bytes()).unwrap();

        let clock = Shift::default();
        let events = Arc::new(Mutex::new(Vec::<String>::new()));
        let ev2 = events.clone();
        let genesis = NetGenesis(g.hash());
        let rconv = format!("{}/sys/roster", genesis.net_id());
        let shared = Arc::new(
            SharedRoster::new(
                genesis,
                SharedRosterConfig {
                    roster_conv: rconv.clone(),
                    clock: clock.clock(),
                    events: Some(Box::new(move |e: &Event| ev2.lock().unwrap().push(e.name().to_owned()))),
                    ..SharedRosterConfig::default()
                },
            )
            .unwrap(),
        );
        let roster = E2eRoster::from_shared(shared.clone()).unwrap();
        let mut ch = roster.changes();
        ch.borrow_and_update();

        for (i, e) in [&g, &e_add].iter().enumerate() {
            let seq = i as i64 + 1;
            let m = Msg {
                conv: rconv.clone(),
                seq,
                from: "dev-h".into(),
                cseq: seq,
                mid: format!("m{seq}"),
                ts: now_ms(),
                body: e.bytes().to_vec(),
            };
            assert_eq!(roster.handle(&m), Handled::Consumed);
        }
        roster.on_welcome_seq(Some(2));
        assert_eq!(roster.state(), RosterState::CaughtUp);

        roster.on_home_disconnected();
        clock.add(Duration::from_secs(9 * 60 + 59));
        assert_eq!(roster.state(), RosterState::CaughtUp);
        ch.borrow_and_update();

        clock.add(Duration::from_secs(2));
        assert_eq!(roster.state(), RosterState::HomeUnreachable);
        assert!(ch.has_changed().unwrap() || shared.is_home_unreachable());
        assert!(events.lock().unwrap().iter().any(|n| n == "e2e_home_unreachable"));

        roster.on_welcome_seq(Some(2));
        assert_eq!(roster.state(), RosterState::CaughtUp);
        assert!(events.lock().unwrap().iter().any(|n| n == "e2e_home_recovered"));
        let _ = RosterHead { n: roster.head().n, acc: roster.head().acc };
    })
    .await;
}

/// 5) 端到端串联 `member_auth_v2`（PAR2 禁 `plain()`）+ `RosterConn` (`/hub?mode=roster`) + `E2eRoster::pump_roster` 同步 `<net>/sys/roster`。
#[tokio::test]
async fn par2_roster_conn_pump_syncs_namespaced_roster() {
    within(25, async {
        let dev = Identity::generate("dev-v2").unwrap();
        let node = Identity::generate("node-v2").unwrap();
        let rk = RecoveryKey::generate();
        let rec_home = HubRecord {
            hub_id: "hub-v2".into(),
            addrs: vec!["wss://hub-v2.example/hub".into()],
            zone: Some("public".into()),
            pins: vec![],
            stun: vec![],
            turn: vec![],
            order_pub: None,
        };
        let g = E2eWireRoster::par2_genesis("alice", &dev, &rk, &rk, rec_home, now_ms()).unwrap();
        let mut wire = E2eWireRoster::new(g.hash());
        wire.apply(g.bytes()).unwrap();
        let e_add = wire.new_par2_add(Par2Key::Member(&dev), node.member(EKind::Node), MailboxHome::default(), now_ms()).unwrap();
        wire.apply(e_add.bytes()).unwrap();

        let genesis = NetGenesis(g.hash());
        let rconv = format!("{}/sys/roster", genesis.net_id());
        let auth = member_auth_v2("hub-v2", genesis, &node).unwrap();
        assert!(auth.is_par2());

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let stop = CancellationToken::new();
        let saw_plain = Arc::new(AtomicBool::new(false));
        let reqs = Arc::new(AtomicUsize::new(0));
        let chal = [0x19u8; 32];
        let entries = vec![g.bytes().to_vec(), e_add.bytes().to_vec()];
        let rconv_srv = rconv.clone();
        let (stop2, sp2, rq2) = (stop.clone(), saw_plain.clone(), reqs.clone());
        tokio::spawn(async move {
            loop {
                let (tcp, _) = tokio::select! {
                    r = ln.accept() => match r { Ok(v) => v, Err(_) => continue },
                    _ = stop2.cancelled() => return,
                };
                let (sp, rq, conv, ents, sc) = (sp2.clone(), rq2.clone(), rconv_srv.clone(), entries.clone(), stop2.clone());
                tokio::spawn(async move {
                    let ws = tokio_tungstenite::accept_hdr_async(tcp, move |req: &Request, resp: Response| {
                        rq.fetch_add(1, Ordering::SeqCst);
                        let q = req.uri().query().unwrap_or("");
                        if !q.contains("fpr=") {
                            sp.store(true, Ordering::SeqCst);
                            let mut err = ErrorResponse::new(Some("plain forbidden".into()));
                            *err.status_mut() = StatusCode::FORBIDDEN;
                            return Err(err);
                        }
                        if !q.contains("mode=roster") {
                            let mut err = ErrorResponse::new(Some("need mode=roster".into()));
                            *err.status_mut() = StatusCode::BAD_REQUEST;
                            return Err(err);
                        }
                        if !q.contains("sig=") {
                            let body = format!("{}{}", pa_client::proto::auth::CHAL_PREFIX, "19".repeat(32));
                            let mut err = ErrorResponse::new(Some(body));
                            *err.status_mut() = StatusCode::UNAUTHORIZED;
                            return Err(err);
                        }
                        Ok(resp)
                    })
                    .await;
                    let Ok(mut ws) = ws else { return };
                    let _ = ws.next().await;
                    let welcome = serde_json::json!({
                        "t": "welcome",
                        "server_time": now_ms(),
                        "heads": { conv.clone(): ents.len() as i64 },
                        "chal": "19".repeat(32),
                    })
                    .to_string();
                    let _ = ws.send(Message::text(welcome)).await;
                    for (i, body) in ents.iter().enumerate() {
                        let v: serde_json::Value = serde_json::from_str(
                            &pa_client::proto::Up::Pub(pa_client::proto::up::Pub {
                                mid: "m".into(),
                                cseq: 1,
                                conv: conv.clone(),
                                body: body.clone(),
                            })
                            .to_text(),
                        )
                        .unwrap();
                        let b64 = v["body"].as_str().unwrap();
                        let seq = i as i64 + 1;
                        let msg = serde_json::json!({
                            "t": "msg",
                            "conv": conv,
                            "seq": seq,
                            "from": "dev-v2",
                            "cseq": seq,
                            "mid": format!("m{seq}"),
                            "ts": now_ms(),
                            "body": b64,
                        })
                        .to_string();
                        let _ = ws.send(Message::text(msg)).await;
                    }
                    let _ = chal;
                    sc.cancelled().await;
                });
            }
        });

        let shared = Arc::new(SharedRoster::new(genesis, SharedRosterConfig { roster_conv: rconv.clone(), ..Default::default() }).unwrap());
        let roster = E2eRoster::from_shared(shared).unwrap();
        let path = pa_client::Path::new("home", format!("ws://{addr}/hub")).unwrap();
        let (_ptx, prx) = watch::channel(Some(path));
        let (rc, ev_rx) = RosterConn::start(RosterConnConfig::new(rconv, prx, vec![RosterCred { cid: "node-v2".into(), auth }])).unwrap();
        let pump = tokio::spawn(roster.clone().pump_roster(ev_rx));

        wait_for("独立名册连接追平 PAR2 <net>/sys/roster", secs(8), || {
            roster.state() == RosterState::CaughtUp && roster.member("node-v2").is_some()
        })
        .await;
        assert!(!saw_plain.load(Ordering::SeqCst), "PAR2 成员认证绝不能出现无 fpr= 请求");
        assert!(reqs.load(Ordering::SeqCst) >= 2, "至少经历 401 挑战 + 签名握手");

        rc.shutdown().await;
        pump.abort();
        stop.cancel();
        let _ = ms(1);
    })
    .await;
}

/// 6. 三个 crate 联调：真实 `RosterConn` → `E2eRoster::pump_roster` → `SharedRoster` 在线不重启。
#[tokio::test]
async fn roster_conn_cursor_ahead_pump_detects_online_rollback_and_fork() {
    tokio::time::timeout(secs(25), async {
        let dev = Identity::generate("dev-r2").unwrap();
        let node = Identity::generate("node-r2").unwrap();
        let victim = Identity::generate("victim-r2").unwrap();
        let fork_node = Identity::generate("fork-r2").unwrap();
        let rk = RecoveryKey::generate();
        let home = HubRecord {
            hub_id: "hub-home".into(),
            addrs: vec!["wss://home.example.com/hub".into()],
            zone: Some("public".into()),
            pins: vec![],
            stun: vec![],
            turn: vec![],
            order_pub: None,
        };
        let g0 = pa_e2e::Roster::par2_genesis("alice", &dev, &rk, &rk, home, now_ms()).unwrap();
        let genesis = NetGenesis(g0.hash());
        let rconv = format!("{}/sys/roster", genesis.net_id());

        let mut truth = pa_e2e::Roster::new(g0.hash());
        truth.apply(g0.bytes()).unwrap();
        let e1 = truth.new_par2_add(Par2Key::Member(&dev), node.member(EKind::Node), MailboxHome::default(), now_ms()).unwrap();
        truth.apply(e1.bytes()).unwrap();
        let e2 = truth.new_par2_add(Par2Key::Member(&dev), victim.member(EKind::Node), MailboxHome::default(), now_ms()).unwrap();
        truth.apply(e2.bytes()).unwrap();
        let e3 = truth.new_par2_revoke(pa_e2e::SigRole::Member, Par2Key::Member(&dev), victim.fpr(), false, now_ms()).unwrap();
        truth.apply(e3.bytes()).unwrap();

        let mut fork_base = pa_e2e::Roster::new(g0.hash());
        fork_base.apply(g0.bytes()).unwrap();
        let e1_fork =
            fork_base.new_par2_add(Par2Key::Member(&dev), fork_node.member(EKind::Node), MailboxHome::default(), now_ms() + 10).unwrap();

        let auth = member_auth_v2("hub-home", genesis, &node).unwrap();
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let stop = CancellationToken::new();
        let drop_s1 = Arc::new(tokio::sync::Notify::new());
        let send_fork = Arc::new(tokio::sync::Notify::new());
        let session_no = Arc::new(AtomicUsize::new(0));
        let subs_seen = Arc::new(std::sync::Mutex::new(Vec::<i64>::new()));

        let encode_msg = |conv: &str, seq: i64, body: &[u8]| -> String {
            let v: serde_json::Value = serde_json::from_str(
                &pa_client::proto::Up::Pub(pa_client::proto::up::Pub {
                    mid: "m".into(),
                    cseq: 1,
                    conv: conv.to_owned(),
                    body: body.to_vec(),
                })
                .to_text(),
            )
            .unwrap();
            serde_json::json!({
                "t": "msg",
                "conv": conv,
                "seq": seq,
                "from": "dev-r2",
                "cseq": seq,
                "mid": format!("m{seq}"),
                "ts": now_ms(),
                "body": v["body"].as_str().unwrap(),
            })
            .to_string()
        };

        let entries = Arc::new(vec![g0.bytes().to_vec(), e1.bytes().to_vec(), e2.bytes().to_vec(), e3.bytes().to_vec()]);
        let fork_bytes = Arc::new(e1_fork.bytes().to_vec());
        let (stop2, drop2, fork2, sno2, subs2, rconv_srv) =
            (stop.clone(), drop_s1.clone(), send_fork.clone(), session_no.clone(), subs_seen.clone(), rconv.clone());
        tokio::spawn(async move {
            loop {
                let (tcp, _) = tokio::select! {
                    r = ln.accept() => match r { Ok(v) => v, Err(_) => continue },
                    _ = stop2.cancelled() => return,
                };
                let (sc, ds1, sf, sno, subs, conv, ents, fb) = (
                    stop2.clone(),
                    drop2.clone(),
                    fork2.clone(),
                    sno2.clone(),
                    subs2.clone(),
                    rconv_srv.clone(),
                    entries.clone(),
                    fork_bytes.clone(),
                );
                tokio::spawn(async move {
                    let ws = tokio_tungstenite::accept_hdr_async(tcp, move |req: &Request, resp: Response| {
                        let q = req.uri().query().unwrap_or("");
                        if !q.contains("sig=") {
                            let body = format!("{}{}", pa_client::proto::auth::CHAL_PREFIX, "23".repeat(32));
                            let mut err = ErrorResponse::new(Some(body));
                            *err.status_mut() = StatusCode::UNAUTHORIZED;
                            return Err(err);
                        }
                        Ok(resp)
                    })
                    .await;
                    let Ok(mut ws) = ws else { return };
                    let Some(Ok(Message::Text(hello_txt))) = ws.next().await else { return };
                    let hv: serde_json::Value = serde_json::from_str(hello_txt.as_str()).unwrap();
                    let sub_seq = hv["subs"][&conv].as_i64().unwrap_or(-1);
                    subs.lock().unwrap().push(sub_seq);
                    let idx = sno.fetch_add(1, Ordering::SeqCst) + 1;
                    match idx {
                        1 => {
                            let w = serde_json::json!({ "t": "welcome", "server_time": now_ms(), "heads": { conv.clone(): 4 }, "chal": "23".repeat(32) }).to_string();
                            let _ = ws.send(Message::text(w)).await;
                            for (i, b) in ents.iter().enumerate() {
                                let _ = ws.send(Message::text(encode_msg(&conv, i as i64 + 1, b))).await;
                            }
                            tokio::select! {
                                _ = ds1.notified() => { let _ = ws.close(None).await; }
                                _ = sc.cancelled() => {}
                            }
                        }
                        2 => {
                            let w = serde_json::json!({ "t": "welcome", "server_time": now_ms(), "heads": { conv.clone(): 1 }, "chal": "23".repeat(32) }).to_string();
                            let _ = ws.send(Message::text(w)).await;
                            let ca = serde_json::json!({ "t": "cursor_ahead", "conv": conv, "last_seq": 1 }).to_string();
                            let _ = ws.send(Message::text(ca)).await;
                            let _ = tokio::time::timeout(secs(2), ws.next()).await;
                        }
                        _ => {
                            let w = serde_json::json!({ "t": "welcome", "server_time": now_ms(), "heads": { conv.clone(): 1 }, "chal": "23".repeat(32) }).to_string();
                            let _ = ws.send(Message::text(w)).await;
                            let _ = ws.send(Message::text(encode_msg(&conv, 1, &ents[0]))).await;
                            tokio::select! {
                                _ = sf.notified() => {
                                    let _ = ws.send(Message::text(encode_msg(&conv, 2, &fb))).await;
                                    sc.cancelled().await;
                                }
                                _ = sc.cancelled() => {}
                            }
                        }
                    }
                });
            }
        });

        let evs = Arc::new(std::sync::Mutex::new(Vec::<pa_e2e::Event>::new()));
        let evc = evs.clone();
        let shared = Arc::new(
            SharedRoster::new(
                genesis,
                SharedRosterConfig {
                    roster_conv: rconv.clone(),
                    events: Some(Box::new(move |e| evc.lock().unwrap().push(e.clone()))),
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        let roster = E2eRoster::from_shared(shared.clone()).unwrap();
        let path = pa_client::Path::new("home", format!("ws://{addr}/hub")).unwrap();
        let (_ptx, prx) = watch::channel(Some(path));
        let (rc, ev_rx) = RosterConn::start(RosterConnConfig::new(rconv, prx, vec![RosterCred { cid: "node-r2".into(), auth }])).unwrap();
        let pump = tokio::spawn(roster.clone().pump_roster(ev_rx));

        wait_for("阶段 1 追平 4 条", secs(8), || {
            roster.state() == RosterState::CaughtUp && shared.high_water().is_some_and(|h| h.n == 3)
        })
        .await;
        assert!(roster.member("victim-r2").is_none(), "victim 在第 4 条已被吊销");

        drop_s1.notify_one();
        wait_for("收到在线 RosterRollback", secs(8), || {
            evs.lock().unwrap().iter().any(|e| matches!(e, pa_e2e::Event::RosterRollback { have: 1, high: 4 }))
        })
        .await;
        assert_eq!(roster.state(), RosterState::Behind, "回滚后绝不可假报 CaughtUp");
        assert!(roster.member("victim-r2").is_none(), "影子重放期间绝不能恢复已吊销的 victim");
        assert_eq!(&subs_seen.lock().unwrap()[..3], &[0, 4, 0], "续订 4 遇 CursorAhead 后必须归零重订 0");

        send_fork.notify_one();
        wait_for("分叉条目触发 Frozen", secs(8), || {
            roster.state() == RosterState::Frozen && evs.lock().unwrap().iter().any(|e| matches!(e, pa_e2e::Event::RosterFork { .. }))
        })
        .await;

        rc.shutdown().await;
        pump.abort();
        stop.cancel();
    })
    .await
    .unwrap();
}

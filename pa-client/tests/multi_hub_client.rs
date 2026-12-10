//! `pa-client` 多 Hub 相关的集成测试：
//! 1. `Conn::kick()` 与断开态 `Conn::reconnect()` 亚秒级打断退避重连；
//! 2. 独立只读 `/hub?mode=roster`（`RosterConn`）：跟随 `selected_path`、`pa/hub-auth/v2`（`PurposeV2::HubRoster`）验签、`4401 revoked` / `403 auth member` 自动切换存活身份凭据；
//! 3. 单连接 `sys_queue` / `sys_delivering` 高优交付车道纵深防御（业务交付槽被占时 `<net>/sys/roster` 仍立即交付）；
//! 4. PAR2 模式下硬禁静默 `plain()` 回退（含 Probe / 403 / 503）；
//! 5. TLS SPKI SHA-256 证书钉（单钉匹配、双钉轮换、错钉拒绝、无钉拒绝自签证书）；
//! 6. `ClientSupervisor` reconciler 按 `HubSpec` 动态增删与重建单 Hub `Client`。

#![allow(clippy::unwrap_used, clippy::result_large_err)]

mod common;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{Proxy, TOKEN, TestHub, fast_conn, wait_for, within};
use futures_util::{SinkExt, StreamExt};
use pa_client::auth::{MemberAuth, MemberKey};
use pa_client::conn::{Conn, Event as ConnEvent, HelloFn, HelloKind, Incoming};
use pa_client::mailbox::{Client, Config};
use pa_client::proto::{Up, up};
use pa_client::roster_conn::{RosterConn, RosterConnConfig, RosterCred, RosterEvent};
use pa_client::supervisor::{ClientSupervisor, HubSpec};
use pa_client::{Path, Token, cert_spki_sha256};
use pa_e2e::{Identity, Kind, verify_hub_auth_v2};
use pa_proto::auth::{CHAL_PREFIX, PurposeV2, transcript_v2};
use pa_proto::id::NetGenesis;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_util::sync::CancellationToken;

struct E2eKey(Identity);

impl E2eKey {
    fn from_id(id: &Identity) -> Self {
        let (s, k) = id.secret_bytes();
        Self(Identity::from_secret(id.cid(), &s, &k).unwrap())
    }
}

impl MemberKey for E2eKey {
    fn fpr(&self) -> [u8; 32] {
        self.0.fpr().0
    }

    fn sign(&self, transcript: &[u8]) -> [u8; 64] {
        self.0.sign_hub_auth(transcript)
    }

    fn sign_v2(&self, transcript: &[u8]) -> Option<[u8; 64]> {
        Some(self.0.sign_hub_auth_v2(transcript))
    }
}

fn parse_query(q: &str) -> HashMap<String, String> {
    q.split('&')
        .filter_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            Some((k.to_string(), v.to_string()))
        })
        .collect()
}

fn decode_hex_arr<const N: usize>(s: &str) -> Option<[u8; N]> {
    let raw = hex::decode(s).ok()?;
    raw.try_into().ok()
}

fn test_hello(cid: &'static str) -> HelloFn {
    Arc::new(move |_: &Path, k| {
        let h = match k {
            HelloKind::Probe => up::Hello { cid: cid.into(), kind: "probe".into(), proto: 1, ..Default::default() },
            HelloKind::Session => up::Hello {
                cid: cid.into(),
                kind: "test".into(),
                proto: 1,
                hb_ms: Some(300),
                caps: Some(vec!["sig".into()]),
                ..Default::default()
            },
        };
        Up::Hello(h).to_text()
    })
}

/// 1) 断开后进入长退避时，`Conn::kick()` 与 `Conn::reconnect()` 都必须在 1 秒内打断退避立即重连。
#[tokio::test]
async fn kick_and_reconnect_break_backoff_subsecond() {
    within(30, async {
        let hub = TestHub::start().await;
        let proxy = Proxy::start(hub.addr).await;
        proxy.refuse(true);

        let (conn, _rx) = Conn::start(fast_conn(vec![proxy.path("p")]), test_hello("kick-test")).unwrap();
        // 等待进入 ≥4s 退避（第 1 次 1s、第 2 次 2s、第 3 次 4s）
        wait_for("至少 3 次被拒以进入长退避", Duration::from_secs(10), || proxy.accepted() >= 3).await;
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(conn.current().is_none());

        proxy.refuse(false);
        let t0 = Instant::now();
        conn.kick();
        wait_for("kick 打断退避连上 Hub", Duration::from_secs(5), || conn.current().is_some()).await;
        assert!(t0.elapsed() < Duration::from_secs(1), "kick 应在 1 秒内打断退避重连，实际 {:?}", t0.elapsed());

        // 验证断开态下的 reconnect() 同样打断退避（不再是 no-op）
        let before_acc = proxy.accepted();
        proxy.refuse(true);
        proxy.cut();
        wait_for("连接断开", Duration::from_secs(5), || conn.current().is_none()).await;
        wait_for("再次进入 ≥4s 退避", Duration::from_secs(10), || proxy.accepted() >= before_acc + 3).await;
        tokio::time::sleep(Duration::from_millis(120)).await;

        proxy.refuse(false);
        let t1 = Instant::now();
        conn.reconnect();
        wait_for("断开态 reconnect 打断退避连上 Hub", Duration::from_secs(5), || conn.current().is_some()).await;
        assert!(t1.elapsed() < Duration::from_secs(1), "断开态 reconnect 应在 1 秒内打断退避，实际 {:?}", t1.elapsed());

        conn.shutdown().await;
    })
    .await;
}

/// 模拟 `/hub?mode=roster` 服务端，校验 `pa/hub-auth/v2`（`PurposeV2::HubRoster`）并支持按身份注入 403 / 4401。
struct MockRosterServer {
    addr: SocketAddr,
    stop: CancellationToken,
    verified_v2: Arc<Mutex<Vec<String>>>,
}

#[derive(Clone, Copy)]
enum MockAction {
    AcceptAndRevokeAfterMsg(i64),
    AcceptAndHold(i64),
    Reject403Member,
}

impl MockRosterServer {
    async fn start(
        hub_id: &'static str,
        genesis: NetGenesis,
        roster_conv: String,
        pubs: HashMap<[u8; 32], (String, [u8; 32], MockAction)>,
    ) -> Self {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let stop = CancellationToken::new();
        let verified_v2 = Arc::new(Mutex::new(Vec::new()));
        let chal: [u8; 32] = rand::random();

        let (stop2, ver2) = (stop.clone(), verified_v2.clone());
        tokio::spawn(async move {
            loop {
                let (tcp, _) = tokio::select! {
                    r = ln.accept() => match r { Ok(v) => v, Err(_) => continue },
                    _ = stop2.cancelled() => return,
                };
                let pubs = pubs.clone();
                let ver = ver2.clone();
                let conv = roster_conv.clone();
                let stop_conn = stop2.clone();
                tokio::spawn(async move {
                    let chosen: Arc<Mutex<Option<(String, MockAction)>>> = Arc::new(Mutex::new(None));
                    let chosen_cb = chosen.clone();
                    let ws = tokio_tungstenite::accept_hdr_async(tcp, move |req: &Request, resp: Response| {
                        let q = parse_query(req.uri().query().unwrap_or(""));
                        if q.get("mode").map(String::as_str) != Some("roster") {
                            return Err(http_err(StatusCode::BAD_REQUEST, "missing mode=roster"));
                        }
                        let Some(fpr_hex) = q.get("fpr") else {
                            return Err(http_err(StatusCode::FORBIDDEN, "missing fpr"));
                        };
                        let Some(fpr) = decode_hex_arr::<32>(fpr_hex) else {
                            return Err(http_err(StatusCode::BAD_REQUEST, "bad fpr"));
                        };
                        let Some(sig_hex) = q.get("sig") else {
                            let body = format!("{CHAL_PREFIX}{}", hex::encode(chal));
                            return Err(http_err(StatusCode::UNAUTHORIZED, &body));
                        };
                        let Some(c_hex) = q.get("chal") else {
                            return Err(http_err(StatusCode::BAD_REQUEST, "missing chal"));
                        };
                        let Some(cn_hex) = q.get("cn") else {
                            return Err(http_err(StatusCode::BAD_REQUEST, "missing cn"));
                        };
                        let (Some(got_chal), Some(cn), Some(sig)) =
                            (decode_hex_arr::<32>(c_hex), decode_hex_arr::<16>(cn_hex), decode_hex_arr::<64>(sig_hex))
                        else {
                            return Err(http_err(StatusCode::BAD_REQUEST, "bad hex"));
                        };
                        if got_chal != chal {
                            let body = format!("{CHAL_PREFIX}{}", hex::encode(chal));
                            return Err(http_err(StatusCode::UNAUTHORIZED, &body));
                        }
                        let Some((cid, sig_pub, action)) = pubs.get(&fpr) else {
                            return Err(http_err(StatusCode::FORBIDDEN, "auth member"));
                        };
                        let t = transcript_v2(&genesis, hub_id, &got_chal, &cn, &fpr, &PurposeV2::HubRoster);
                        if !verify_hub_auth_v2(sig_pub, &t, &sig) {
                            return Err(http_err(StatusCode::FORBIDDEN, "auth sig"));
                        }
                        if matches!(action, MockAction::Reject403Member) {
                            return Err(http_err(StatusCode::FORBIDDEN, "auth member"));
                        }
                        ver.lock().unwrap().push(cid.clone());
                        *chosen_cb.lock().unwrap() = Some((cid.clone(), *action));
                        Ok(resp)
                    })
                    .await;
                    let Ok(mut ws) = ws else { return };
                    let Some((_cid, action)) = chosen.lock().unwrap().clone() else { return };
                    // 等待 hello
                    let _ = ws.next().await;
                    let seq = match action {
                        MockAction::AcceptAndRevokeAfterMsg(s) | MockAction::AcceptAndHold(s) => s,
                        MockAction::Reject403Member => return,
                    };
                    let welcome = serde_json::json!({
                        "t": "welcome",
                        "server_time": 1000,
                        "heads": { conv.clone(): seq },
                        "chal": hex::encode(chal),
                    })
                    .to_string();
                    let _ = ws.send(Message::text(welcome)).await;
                    let msg = serde_json::json!({
                        "t": "msg",
                        "conv": conv,
                        "seq": seq,
                        "from": "dev",
                        "cseq": seq,
                        "mid": format!("m{seq}"),
                        "ts": 1000,
                        "body": "eA==",
                    })
                    .to_string();
                    let _ = ws.send(Message::text(msg)).await;
                    match action {
                        MockAction::AcceptAndRevokeAfterMsg(_) => {
                            let _ = ws
                                .send(Message::Close(Some(CloseFrame {
                                    code: CloseCode::Library(pa_proto::auth::CLOSE_AUTH),
                                    reason: "revoked".into(),
                                })))
                                .await;
                        }
                        MockAction::AcceptAndHold(_) => loop {
                            tokio::select! {
                                _ = stop_conn.cancelled() => break,
                                item = ws.next() => match item {
                                    None | Some(Err(_)) | Some(Ok(Message::Close(_))) => break,
                                    _ => {}
                                }
                            }
                        },
                        MockAction::Reject403Member => {}
                    }
                });
            }
        });
        Self { addr, stop, verified_v2 }
    }

    fn path(&self, name: &str) -> Path {
        Path::new(name, format!("ws://{}/hub", self.addr)).unwrap()
    }
}

impl Drop for MockRosterServer {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

fn http_err(status: StatusCode, body: &str) -> ErrorResponse {
    let mut r = ErrorResponse::new(Some(body.to_string()));
    *r.status_mut() = status;
    r
}

/// 2) 独立只读 `/hub?mode=roster`：校验 `PurposeV2::HubRoster`、`4401 revoked` 与 `403 auth member` 自动切换凭据、跟随 `selected_path` 切路。
#[tokio::test]
async fn roster_conn_v2_auth_cred_rotation_and_path_follow() {
    within(25, async {
        let genesis = NetGenesis([0x42; 32]);
        let conv = format!("{}/sys/roster", genesis.net_id());
        let id1 = Identity::generate("dev-a").unwrap();
        let id2 = Identity::generate("node-b").unwrap();

        let mut pubs1 = HashMap::new();
        pubs1.insert(id1.fpr().0, ("dev-a".into(), id1.member(Kind::Device).sig_pub, MockAction::AcceptAndRevokeAfterMsg(1)));
        pubs1.insert(id2.fpr().0, ("node-b".into(), id2.member(Kind::Node).sig_pub, MockAction::AcceptAndHold(2)));
        let srv1 = MockRosterServer::start("hub-home", genesis, conv.clone(), pubs1).await;

        let mut pubs2 = HashMap::new();
        pubs2.insert(id1.fpr().0, ("dev-a".into(), id1.member(Kind::Device).sig_pub, MockAction::Reject403Member));
        pubs2.insert(id2.fpr().0, ("node-b".into(), id2.member(Kind::Node).sig_pub, MockAction::AcceptAndHold(3)));
        let srv2 = MockRosterServer::start("hub-home", genesis, conv.clone(), pubs2).await;

        let auth1 = MemberAuth::new_par2("hub-home", genesis, Arc::new(E2eKey::from_id(&id1))).unwrap();
        let auth2 = MemberAuth::new_par2("hub-home", genesis, Arc::new(E2eKey::from_id(&id2))).unwrap();
        let creds = vec![RosterCred { cid: "dev-a".into(), auth: auth1.clone() }, RosterCred { cid: "node-b".into(), auth: auth2.clone() }];

        // 场景 A：4401 revoked 自动切凭据 + 跟随 selected_path 切到 srv2
        let (path_tx, path_rx) = watch::channel(Some(srv1.path("srv1")));
        let mut cfg = RosterConnConfig::new(conv.clone(), path_rx, creds);
        cfg.hb = Duration::from_secs(5);
        cfg.pong_timeout = Duration::from_secs(2);
        let (rc, mut ev_rx) = RosterConn::start(cfg).unwrap();

        let mut saw_msg1 = false;
        let mut saw_switch = false;
        let mut saw_msg2 = false;
        while !(saw_msg1 && saw_switch && saw_msg2) {
            let ev = ev_rx.recv().await.unwrap();
            match ev {
                RosterEvent::Msg(m) if m.seq == 1 => saw_msg1 = true,
                RosterEvent::CredSwitched { from_cid, to_cid, why } => {
                    assert_eq!((from_cid.as_str(), to_cid.as_str()), ("dev-a", "node-b"));
                    assert!(why.contains("4401"), "{why}");
                    saw_switch = true;
                }
                RosterEvent::Msg(m) if m.seq == 2 => saw_msg2 = true,
                _ => {}
            }
        }
        assert_eq!(srv1.verified_v2.lock().unwrap().as_slice(), ["dev-a", "node-b"]);

        // 切换 selected_path 到 srv2，RosterConn 跟随切路并收到 seq 3
        path_tx.send_replace(Some(srv2.path("srv2")));
        let mut saw_srv2_welcome = false;
        let mut saw_msg3 = false;
        while !(saw_srv2_welcome && saw_msg3) {
            let ev = ev_rx.recv().await.unwrap();
            match ev {
                RosterEvent::Welcome { path, cid, .. } if path == "srv2" && cid == "node-b" => saw_srv2_welcome = true,
                RosterEvent::Msg(m) if m.seq == 3 => saw_msg3 = true,
                _ => {}
            }
        }
        assert_eq!(srv2.verified_v2.lock().unwrap().as_slice(), ["node-b"]);
        rc.shutdown().await;

        // 场景 B：直连 srv2 时 id1 被 403 auth member 拒，自动切到 id2 并连上
        let (_tx2, rx2) = watch::channel(Some(srv2.path("srv2")));
        let creds_b = vec![RosterCred { cid: "dev-a".into(), auth: auth1 }, RosterCred { cid: "node-b".into(), auth: auth2 }];
        let (rc_b, mut ev_b) = RosterConn::start(RosterConnConfig::new(conv, rx2, creds_b)).unwrap();
        let mut saw_403_switch = false;
        let mut saw_welcome_b = false;
        while !(saw_403_switch && saw_welcome_b) {
            match ev_b.recv().await.unwrap() {
                RosterEvent::CredSwitched { from_cid, to_cid, why } => {
                    assert_eq!((from_cid.as_str(), to_cid.as_str()), ("dev-a", "node-b"));
                    assert!(why.contains("403"), "{why}");
                    saw_403_switch = true;
                }
                RosterEvent::Welcome { cid, .. } if cid == "node-b" => saw_welcome_b = true,
                _ => {}
            }
        }
        rc_b.shutdown().await;
    })
    .await;
}

/// 3) 单连接 `sys_queue`/`sys_delivering` 高优交付车道：业务消息被拿着未 ack 时，`<net>/sys/roster` 仍立即交付。
#[tokio::test]
async fn single_conn_sys_lane_unblocked_by_held_biz_delivery() {
    within(20, async {
        let hub = TestHub::start().await;
        let net_roster = format!("{}/sys/roster", NetGenesis([0x77; 32]).net_id());

        let (pub_c, _pub_s) = Client::start(Config::new("sender", fast_conn(vec![hub.path("h")]))).unwrap();
        let mut rcfg = Config::new("recv", fast_conn(vec![hub.path("h")]));
        rcfg.subs = vec!["d/biz".into(), net_roster.clone()];
        let (rx_c, mut rx_s) = Client::start(rcfg).unwrap();

        wait_for("两端连上 Hub", Duration::from_secs(5), || pub_c.current().is_some() && rx_c.current().is_some()).await;

        pub_c.publish("d/biz", b"biz-1".to_vec()).await.unwrap();
        let held_biz = rx_s.inbox.recv().await.unwrap();
        assert_eq!(held_biz.msg.conv, "d/biz");
        // 故意不 ack held_biz，验证业务交付槽阻塞时系统车道不受影响
        pub_c.publish(&net_roster, b"roster-entry-1".to_vec()).await.unwrap();
        let sys_del = tokio::time::timeout(Duration::from_secs(3), rx_s.inbox.recv())
            .await
            .expect("sys 车道应绕过未 ack 的业务交付槽立即交付")
            .unwrap();
        assert_eq!(sys_del.msg.conv, net_roster);
        assert_eq!(sys_del.msg.body, b"roster-entry-1");

        sys_del.ack();
        held_biz.ack();
        let _ = rx_c.close().await;
        let _ = pub_c.close().await;
    })
    .await;
}

/// 4) PAR2 模式下硬禁静默 `plain()` 回退：无论探测、403 `auth member` 还是 503 `auth busy`，绝不发出不带 `fpr=` 的纯令牌请求。
#[tokio::test]
async fn par2_forbids_silent_plain_fallback() {
    within(20, async {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let stop = CancellationToken::new();
        let saw_plain = Arc::new(AtomicBool::new(false));
        let total_reqs = Arc::new(AtomicUsize::new(0));
        let return_503 = Arc::new(AtomicBool::new(false));
        let chal: [u8; 32] = rand::random();

        let (stop2, sp2, tr2, r503) = (stop.clone(), saw_plain.clone(), total_reqs.clone(), return_503.clone());
        tokio::spawn(async move {
            loop {
                let (mut tcp, _) = tokio::select! {
                    r = ln.accept() => match r { Ok(v) => v, Err(_) => continue },
                    _ = stop2.cancelled() => return,
                };
                let (sp, tr, r503) = (sp2.clone(), tr2.clone(), r503.clone());
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let Ok(n) = tcp.read(&mut buf).await else { return };
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first = req.lines().next().unwrap_or("");
                    tr.fetch_add(1, Ordering::SeqCst);
                    if !first.contains("fpr=") {
                        sp.store(true, Ordering::SeqCst);
                    }
                    let (code, body) = if !first.contains("sig=") {
                        ("401 Unauthorized", format!("{CHAL_PREFIX}{}", hex::encode(chal)))
                    } else if r503.load(Ordering::SeqCst) {
                        ("503 Service Unavailable", "auth busy".to_string())
                    } else {
                        ("403 Forbidden", "auth member".to_string())
                    };
                    let resp = format!("HTTP/1.1 {code}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    let _ = tcp.write_all(resp.as_bytes()).await;
                });
            }
        });

        let id = Identity::generate("node-par2").unwrap();
        let auth = MemberAuth::new_par2("hub-par2", NetGenesis([0x33; 32]), Arc::new(E2eKey::from_id(&id))).unwrap();
        let p1 = Path::new("p1", format!("ws://{addr}/hub")).unwrap();
        let p2 = Path::new("p2", format!("ws://{addr}/hub")).unwrap();
        let mut cfg = fast_conn(vec![p1, p2]);
        cfg.auth = Some(auth);
        let (conn, _rx) = Conn::start(cfg, test_hello("node-par2")).unwrap();

        wait_for("收到多轮 403 认证尝试", Duration::from_secs(6), || total_reqs.load(Ordering::SeqCst) >= 4).await;
        return_503.store(true, Ordering::SeqCst);
        let after_403 = total_reqs.load(Ordering::SeqCst);
        conn.kick();
        wait_for("收到 503 认证尝试", Duration::from_secs(6), || total_reqs.load(Ordering::SeqCst) >= after_403 + 2).await;

        assert!(!saw_plain.load(Ordering::SeqCst), "PAR2 绝不能发出不含 fpr= 的纯令牌回退请求");
        assert!(conn.current().is_none());
        conn.shutdown().await;
        stop.cancel();
    })
    .await;
}

/// 5) TLS SPKI SHA-256 证书钉：单钉匹配、双钉轮换成功；错钉、无钉（默认系统 CA）均拒绝自签证书。
#[tokio::test]
async fn spki_cert_pinning_match_rotate_and_reject() {
    within(25, async {
        let hub = TestHub::start().await;
        let cert_a = rcgen::generate_simple_self_signed(vec!["corp1.local".into()]).unwrap();
        let cert_b = rcgen::generate_simple_self_signed(vec!["corp1.local".into()]).unwrap();
        let pin_a = cert_spki_sha256(cert_a.cert.der()).unwrap();
        let pin_b = cert_spki_sha256(cert_b.cert.der()).unwrap();
        assert_ne!(pin_a, pin_b);

        let server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert_a.cert.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert_a.key_pair.serialize_der())),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tls_port = ln.local_addr().unwrap().port();
        let stop = CancellationToken::new();
        let tls_failures = Arc::new(AtomicUsize::new(0));

        let (stop2, up_addr, fail2) = (stop.clone(), hub.addr, tls_failures.clone());
        tokio::spawn(async move {
            loop {
                let (tcp, _) = tokio::select! {
                    r = ln.accept() => match r { Ok(v) => v, Err(_) => continue },
                    _ = stop2.cancelled() => return,
                };
                let acc = acceptor.clone();
                let fail = fail2.clone();
                tokio::spawn(async move {
                    let Ok(mut tls_stream) = acc.accept(tcp).await else {
                        fail.fetch_add(1, Ordering::SeqCst);
                        return;
                    };
                    let Ok(mut up) = tokio::net::TcpStream::connect(up_addr).await else { return };
                    let _ = tokio::io::copy_bidirectional(&mut tls_stream, &mut up).await;
                });
            }
        });

        let make_path =
            || Path::new("corp1", format!("wss://corp1.local:{tls_port}/hub")).unwrap().with_connect_ip(IpAddr::V4(Ipv4Addr::LOCALHOST));

        // Case 1：精确单钉命中
        let cfg_ok = fast_conn(vec![make_path()]).with_spki_pins(vec![pin_a]).unwrap();
        let (c_ok, _rx) = Conn::start(cfg_ok, test_hello("pin-ok")).unwrap();
        wait_for("精确单钉应握手成功", Duration::from_secs(5), || c_ok.current().is_some()).await;
        c_ok.shutdown().await;

        // Case 2：双钉轮换命中（旧钉 + 新钉）
        let cfg_rot = fast_conn(vec![make_path()]).with_spki_pins(vec![pin_b, pin_a]).unwrap();
        let (c_rot, _rx) = Conn::start(cfg_rot, test_hello("pin-rot")).unwrap();
        wait_for("双钉轮换应握手成功", Duration::from_secs(5), || c_rot.current().is_some()).await;
        c_rot.shutdown().await;

        // Case 3：错误证书钉必须拒绝
        let before_fail = tls_failures.load(Ordering::SeqCst);
        let cfg_bad = fast_conn(vec![make_path()]).with_spki_pins(vec![pin_b]).unwrap();
        let (c_bad, mut rx_bad) = Conn::start(cfg_bad, test_hello("pin-bad")).unwrap();
        wait_for("错钉触发 TLS 拒绝", Duration::from_secs(5), || tls_failures.load(Ordering::SeqCst) > before_fail).await;
        assert!(c_bad.current().is_none());
        let _ = rx_bad.try_recv();
        c_bad.shutdown().await;

        // Case 4：无钉（仅认系统/webpki CA）必须拒绝自签证书
        let before_unpinned = tls_failures.load(Ordering::SeqCst);
        let cfg_unpinned = fast_conn(vec![make_path()]);
        let (c_unpinned, mut rx_u) = Conn::start(cfg_unpinned, test_hello("pin-none")).unwrap();
        wait_for("无钉拒绝自签证书", Duration::from_secs(5), || tls_failures.load(Ordering::SeqCst) > before_unpinned).await;
        assert!(c_unpinned.current().is_none());
        while let Ok(ev) = rx_u.try_recv() {
            assert!(!matches!(ev, Incoming::Event(ConnEvent::Up { .. })), "无钉不应连上自签 Hub");
        }
        c_unpinned.shutdown().await;

        stop.cancel();
    })
    .await;
}

/// 6) `ClientSupervisor` reconciler：按 `HubSpec` 增删、变更重启、并暴露按 Hub 的 `Client`。
#[tokio::test]
async fn client_supervisor_reconciles_dynamic_hubs() {
    within(25, async {
        let hub_a = TestHub::start().await;
        let hub_b = TestHub::start().await;

        let mut sup = ClientSupervisor::new(Box::new(|spec: &HubSpec| {
            let mut ccfg = fast_conn(spec.paths.clone());
            ccfg.token = Token::new(TOKEN);
            if !spec.spki_pins.is_empty() {
                ccfg = ccfg.with_spki_pins(spec.spki_pins.clone()).expect("spki pins");
            }
            let cfg = Config::new("node-multi", ccfg);
            Client::start(cfg)
        }));

        let spec_a =
            HubSpec { hub_id: "hub-a".into(), paths: vec![hub_a.path("a")], zone: Some("public".into()), spki_pins: vec![], is_home: true };
        let spec_b = HubSpec {
            hub_id: "hub-b".into(),
            paths: vec![hub_b.path("b")],
            zone: Some("intranet".into()),
            spki_pins: vec![],
            is_home: false,
        };

        let (r1, s1) = sup.reconcile(std::slice::from_ref(&spec_a)).await.unwrap();
        assert_eq!(r1.added, vec!["hub-a"]);
        assert!(r1.restarted.is_empty() && r1.removed.is_empty());
        assert_eq!(s1.len(), 1);
        wait_for("hub-a 连上", Duration::from_secs(5), || sup.get("hub-a").unwrap().current().is_some()).await;

        let (r2, s2) = sup.reconcile(&[spec_a.clone(), spec_b.clone()]).await.unwrap();
        assert_eq!(r2.added, vec!["hub-b"]);
        assert!(r2.restarted.is_empty() && r2.removed.is_empty());
        assert_eq!(s2.len(), 1);
        wait_for("hub-b 连上", Duration::from_secs(5), || sup.get("hub-b").unwrap().current().is_some()).await;
        assert_eq!(sup.hub_ids(), vec!["hub-a", "hub-b"]);

        // 幂等 reconcile：无变更
        let (r_noop, s_noop) = sup.reconcile(&[spec_a.clone(), spec_b.clone()]).await.unwrap();
        assert!(r_noop.added.is_empty() && r_noop.restarted.is_empty() && r_noop.removed.is_empty() && s_noop.is_empty());

        // 变更 spec_a 规格：仅重启 hub-a
        let mut spec_a2 = spec_a.clone();
        spec_a2.zone = Some("local".into());
        let (r3, s3) = sup.reconcile(&[spec_a2, spec_b.clone()]).await.unwrap();
        assert_eq!(r3.restarted, vec!["hub-a"]);
        assert_eq!(s3.len(), 1);

        // 移除 hub-a：只剩 hub-b
        let (r4, s4) = sup.reconcile(std::slice::from_ref(&spec_b)).await.unwrap();
        assert_eq!(r4.removed, vec!["hub-a"]);
        assert!(s4.is_empty());
        assert_eq!(sup.hub_ids(), vec!["hub-b"]);
        assert!(sup.get("hub-a").is_none());

        sup.close_all().await;
        assert!(sup.is_empty());
    })
    .await;
}

/// 7) 回归：`RosterConn` 强制 PAR2 凭据、严格 `seq == confirmed_seq + 1`（跳号重连不漏吊销）、
///    断线重连从 `confirmed_seq` 续订不打回 `Behind`。
#[tokio::test]
async fn roster_conn_resumes_confirmed_seq_rejects_gap_and_par1() {
    within(25, async {
        let genesis = NetGenesis([0x66; 32]);
        let conv = format!("{}/sys/roster", genesis.net_id());
        let id = Identity::generate("dev-seq").unwrap();

        // 1) PAR1 凭据必须被 RosterConn::start 与 set_credentials 拒绝
        let auth_v1 = MemberAuth::new("hub-home", Arc::new(E2eKey::from_id(&id))).unwrap();
        let auth_v2 = MemberAuth::new_par2("hub-home", genesis, Arc::new(E2eKey::from_id(&id))).unwrap();
        let (_ptx0, prx0) = watch::channel(None);
        assert!(
            RosterConn::start(RosterConnConfig::new(conv.clone(), prx0, vec![RosterCred { cid: "dev-seq".into(), auth: auth_v1.clone() }]))
                .is_err(),
            "RosterConn 必须拒绝 PAR1 凭据"
        );

        // 2) 模拟服务端记录每次重连 hello.subs[conv]：
        //    第 1 次：发 seq=1 后发跳号 seq=3（漏 2）→ 客户端必须拒收 3 并重连；
        //    第 2 次：检查 hello 续订 after=1，补发 seq=2、seq=3 后正常断连；
        //    第 3 次：检查 hello 续订 after=3（绝不回到 0！），发 welcome heads=3 并保持在线。
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let stop = CancellationToken::new();
        let chal: [u8; 32] = [0x22; 32];
        let seen_after = Arc::new(Mutex::new(Vec::<i64>::new()));
        let conn_no = Arc::new(AtomicUsize::new(0));

        let (stop2, sa2, cn2, conv_srv) = (stop.clone(), seen_after.clone(), conn_no.clone(), conv.clone());
        tokio::spawn(async move {
            loop {
                let (tcp, _) = tokio::select! {
                    r = ln.accept() => match r { Ok(v) => v, Err(_) => continue },
                    _ = stop2.cancelled() => return,
                };
                let (sa, cn, c_name, sc) = (sa2.clone(), cn2.clone(), conv_srv.clone(), stop2.clone());
                tokio::spawn(async move {
                    let ws = tokio_tungstenite::accept_hdr_async(tcp, move |req: &Request, resp: Response| {
                        let q = parse_query(req.uri().query().unwrap_or(""));
                        if !q.contains_key("sig") {
                            let body = format!("{CHAL_PREFIX}{}", hex::encode(chal));
                            return Err(http_err(StatusCode::UNAUTHORIZED, &body));
                        }
                        Ok(resp)
                    })
                    .await;
                    let Ok(mut ws) = ws else { return };
                    let Some(Ok(Message::Text(hello_txt))) = ws.next().await else { return };
                    let v: serde_json::Value = serde_json::from_str(&hello_txt).unwrap();
                    let after = v["subs"][&c_name].as_i64().unwrap_or(-1);
                    sa.lock().unwrap().push(after);
                    let idx = cn.fetch_add(1, Ordering::SeqCst);

                    let send_msg = |seq: i64| {
                        serde_json::json!({
                            "t": "msg",
                            "conv": c_name,
                            "seq": seq,
                            "from": "dev-seq",
                            "cseq": seq,
                            "mid": format!("m{seq}"),
                            "ts": 1000,
                            "body": "eA==",
                        })
                        .to_string()
                    };
                    let welcome = serde_json::json!({
                        "t": "welcome",
                        "server_time": 1000,
                        "heads": { c_name.clone(): 3 },
                        "chal": hex::encode(chal),
                    })
                    .to_string();
                    let _ = ws.send(Message::text(welcome)).await;
                    match idx {
                        0 => {
                            let _ = ws.send(Message::text(send_msg(1))).await;
                            // 故意跳号发 3（漏 2）
                            let _ = ws.send(Message::text(send_msg(3))).await;
                            let _ = ws.next().await;
                        }
                        1 => {
                            let _ = ws.send(Message::text(send_msg(2))).await;
                            let _ = ws.send(Message::text(send_msg(3))).await;
                            let _ = ws.send(Message::Close(None)).await;
                        }
                        _ => {
                            sc.cancelled().await;
                        }
                    }
                });
            }
        });

        let path = Path::new("home", format!("ws://{addr}/hub")).unwrap();
        let (_ptx, prx) = watch::channel(Some(path));
        let (rc, mut ev_rx) =
            RosterConn::start(RosterConnConfig::new(conv, prx, vec![RosterCred { cid: "dev-seq".into(), auth: auth_v2 }])).unwrap();
        assert!(rc.set_credentials(vec![RosterCred { cid: "dev-seq".into(), auth: auth_v1 }]).is_err());

        let mut got_seqs = Vec::new();
        let mut welcomes = 0usize;
        while got_seqs.len() < 3 || welcomes < 3 {
            match ev_rx.recv().await.unwrap() {
                RosterEvent::Msg(m) => got_seqs.push(m.seq),
                RosterEvent::Welcome { .. } => welcomes += 1,
                _ => {}
            }
        }
        assert_eq!(got_seqs, vec![1, 2, 3], "跳号 3 绝不能先于 2 交付，最终严格按 1,2,3 连续交付");
        let afters = seen_after.lock().unwrap().clone();
        assert!(afters.len() >= 3 && afters[0] == 0 && afters[1] == 1 && afters[2] == 3, "重连续订点应为 [0, 1, 3]，实际 {afters:?}");

        rc.shutdown().await;
        stop.cancel();
    })
    .await;
}

/// 8) 回归：`ClientSupervisor` 未调 `close_all().await` 直接 drop 时，即使外部克隆持有 `Client`，
///    `Drop` 仍非阻塞触发停机并关闭底层连接，不残留后台循环。
#[tokio::test]
async fn supervisor_drop_closes_clients_even_with_external_clone() {
    within(15, async {
        let hub = TestHub::start().await;
        let mut sup = ClientSupervisor::new(Box::new(|spec: &HubSpec| {
            let mut ccfg = fast_conn(spec.paths.clone());
            ccfg.token = Token::new(TOKEN);
            Client::start(Config::new("node-drop", ccfg))
        }));
        let spec = HubSpec {
            hub_id: "hub-drop".into(),
            paths: vec![hub.path("d")],
            zone: Some("public".into()),
            spki_pins: vec![],
            is_home: true,
        };
        sup.reconcile(std::slice::from_ref(&spec)).await.unwrap();
        let cloned = sup.get("hub-drop").unwrap().clone();
        wait_for("hub-drop 连上", Duration::from_secs(5), || cloned.current().is_some()).await;

        // 不调 close_all().await 直接丢弃 supervisor，外部仍持有 cloned
        drop(sup);
        wait_for("Drop 触发底层断开", Duration::from_secs(5), || cloned.current().is_none()).await;
        assert_eq!(cloned.publish("d/x", b"hi".to_vec()).await, Err(pa_client::mailbox::PublishError::Closed));
    })
    .await;
}

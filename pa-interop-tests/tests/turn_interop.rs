//! TURN 互操作测试（黑盒经 `pa_hub::embed::Options` 启停 `pa-hub` TURN，不暴露内部 `turn` 模块）：
//! - `rtc-stun` 与 `pa-hub` TURN 双向 `MESSAGE-INTEGRITY` / `FINGERPRINT` 互操作；
//! - `rtc-turn`（webrtc-rs 0.21.1）UDP 双向中继 + Data indication → ChannelData 切换 + Refresh 0 释放；
//! - `rtc-turn` 长会话跨 NONCE 过期续命回归（已有分配 5 元组过期 NONCE 仍放行，0 `e438`、0 `alloc_end`）；
//! - `webrtc` 两个 relay-only `PeerConnection` 经 TURN 建 DataChannel 回显；
//! - headless Chromium（`#[ignore]`，`PA_TURN_CHROME=...`）UDP 与 TCP relay-only 验证。
#![allow(clippy::unwrap_used)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use bytes::BytesMut;
use futures_util::{SinkExt, StreamExt};
use md5::{Digest, Md5};
use pa_hub::embed::{Options, Running, TurnOptions};
use ring::hmac;
use rtc::sansio::Protocol;
use rtc::shared::{TransportContext, TransportMessage, TransportProtocol};
use rtc::turn::client::{Client as RtcClient, ClientConfig, Event as RtcEvent};
use serde_json::{Value, json};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use webrtc::data_channel::{DataChannel, DataChannelEvent};
use webrtc::peer_connection::{
    PeerConnection, PeerConnectionBuilder, PeerConnectionEventHandler, RTCConfigurationBuilder, RTCIceGatheringState, RTCIceServer,
    RTCIceTransportPolicy, RTCPeerConnectionState, RTCSessionDescription,
};

const TOKEN: &str = "interop-turn-token-0123456789";
const SECRET: &[u8] = b"0123456789abcdef-interop-turn-secret";
const REALM: &str = "pa-hub";

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!("{prefix}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Debug)]
struct Cred {
    username: String,
    password: String,
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// 按 TURN REST 规范独立签发临时凭据（`base64(HMAC-SHA1(secret, username))`）。
fn issue_cred(member: &str, ttl: Duration) -> Cred {
    let username = format!("{}:{member}", unix_now() + ttl.as_secs());
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, SECRET);
    let tag = hmac::sign(&key, username.as_bytes());
    let password = base64::engine::general_purpose::STANDARD.encode(tag.as_ref());
    Cred { username, password }
}

fn long_term_key(user: &str, realm: &str, pass: &str) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(user.as_bytes());
    h.update(b":");
    h.update(realm.as_bytes());
    h.update(b":");
    h.update(pass.as_bytes());
    let mut o = [0u8; 16];
    o.copy_from_slice(&h.finalize());
    o
}

/// 黑盒进程内 TURN（经 `pa_hub::embed::start`）。
struct HubTurn {
    dir: TempDir,
    hub: Running,
    udp: SocketAddr,
    ports: (u16, u16),
}

impl HubTurn {
    async fn start(ip: Ipv4Addr, quota: u32, nonce_life: Option<Duration>) -> Self {
        let dir = TempDir::new("pa-interop-turn");
        let secret_file = dir.file("turn-secret");
        std::fs::write(&secret_file, SECRET).unwrap();
        std::fs::set_permissions(&secret_file, std::fs::Permissions::from_mode(0o600)).unwrap();

        let base = 20000 + rand::random_range(0..375u16) * 32;
        let ports = (base, base + 31);
        let mut o = Options::new(TOKEN, dir.file("hub.db"), dir.file("ev.jsonl"));
        o.shutdown_close = Duration::from_millis(300);
        o.conn_exit = Duration::from_millis(300);
        o.shutdown_linger = Duration::from_millis(300);
        o.turn = Some(TurnOptions {
            listen: vec![format!("{ip}:0")],
            relay_ports: format!("{}-{}", ports.0, ports.1),
            public_ip: ip.to_string(),
            realm: REALM.into(),
            secret_file,
            user_quota: quota,
            total_quota: quota,
            nonce_life,
        });
        let hub = pa_hub::embed::start(o).await.unwrap();
        assert_eq!((hub.turn_udp_addrs().len(), hub.turn_tcp_addrs().len()), (1, 1), "TURN 没开起来");
        let udp = hub.turn_udp_addrs()[0];
        assert_eq!(udp, hub.turn_tcp_addrs()[0]);
        Self { dir, hub, udp, ports }
    }

    async fn stop(self, relays: &[SocketAddr]) -> Vec<Value> {
        let HubTurn { dir, hub, udp, .. } = self;
        hub.stop().await.unwrap();
        std::net::UdpSocket::bind(udp).expect("停机以后 TURN 的 UDP 端口还占着");
        std::net::TcpListener::bind(udp).expect("停机以后 TURN 的 TCP 端口还占着");
        for r in relays {
            std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, r.port())).unwrap_or_else(|e| panic!("停机以后中继端口 {r} 还占着：{e}"));
        }
        std::fs::read_to_string(dir.file("ev.jsonl")).unwrap_or_default().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
    }
}

fn turn_event(ev: &[Value]) -> &Value {
    let t: Vec<&Value> = ev.iter().filter(|v| v["ev"] == "turn").collect();
    assert_eq!(t.len(), 1, "{ev:?}");
    t[0]
}

async fn within<T>(what: &str, d: Duration, f: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(d, f).await.unwrap_or_else(|_| panic!("{d:?} 内没等到：{what}"))
}

async fn wait_until(what: &str, max: Duration, mut cond: impl FnMut() -> bool) {
    let end = Instant::now() + max;
    loop {
        if cond() {
            return;
        }
        assert!(Instant::now() < end, "{max:?} 内未满足：{what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// 从 SDP 里抽出全部 `typ relay` 候选的端口号（RFC 5245 §15.1：`<ip> <port> typ relay`）。
fn sdp_relay_ports(sdp: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for line in sdp.lines() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        for w in toks.windows(3) {
            if w[1] == "typ"
                && w[2] == "relay"
                && let Ok(p) = w[0].parse::<u16>()
                && !ports.contains(&p)
            {
                ports.push(p);
            }
        }
    }
    ports
}

// —— rtc-stun 双向 MI / FINGERPRINT 互操作 ——

/// 黑盒验证 `rtc-stun` 与 `pa-hub` TURN 的 `MESSAGE-INTEGRITY` / `FINGERPRINT` 双向互操作：
/// 1. `rtc-stun` 拼未认证 Allocate 请求发给 `pa-hub` TURN，拿回 401 + REALM + NONCE + FINGERPRINT；
/// 2. `rtc-stun` 用长期凭据签名 `MessageIntegrity` + `FINGERPRINT` 发给 `pa-hub` TURN；
/// 3. `pa-hub` 验过并回 Allocate Success（带 `MESSAGE-INTEGRITY` + `FINGERPRINT`），由 `rtc-stun` 解码并双验通过。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rtc_stun_integrity_and_fingerprint_interop() {
    use rtc::stun::attributes::{ATTR_NONCE, ATTR_REALM, ATTR_REQUESTED_TRANSPORT, ATTR_USERNAME};
    use rtc::stun::fingerprint::FINGERPRINT;
    use rtc::stun::integrity::MessageIntegrity;
    use rtc::stun::message::{CLASS_REQUEST, CLASS_SUCCESS_RESPONSE, METHOD_ALLOCATE, Message, MessageType, Setter, TransactionId};
    use rtc::stun::textattrs::{Nonce, Realm, Username};

    struct RawAttr(rtc::stun::attributes::AttrType, Vec<u8>);
    impl Setter for RawAttr {
        fn add_to(&self, m: &mut Message) -> Result<(), rtc::shared::error::Error> {
            m.add(self.0, &self.1);
            Ok(())
        }
    }

    let t = HubTurn::start(Ipv4Addr::LOCALHOST, 4, None).await;
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.connect(t.udp).await.unwrap();
    let provider = rtc::crypto::default_provider().unwrap();
    let crypto = provider.crypto();

    // 1. 不带认证 Allocate -> 401 + REALM + NONCE + FINGERPRINT
    let mut m1 = Message::new();
    let s1: Vec<Box<dyn Setter>> = vec![
        Box::new(TransactionId::new()),
        Box::new(MessageType::new(METHOD_ALLOCATE, CLASS_REQUEST)),
        Box::new(RawAttr(ATTR_REQUESTED_TRANSPORT, vec![17, 0, 0, 0])),
        Box::new(FINGERPRINT),
    ];
    m1.build(&s1).unwrap();
    sock.send(&m1.raw).await.unwrap();
    let mut buf = [0u8; 2048];
    let n = within("401 回应", Duration::from_secs(5), sock.recv(&mut buf)).await.unwrap();
    let mut r1 = Message::new();
    r1.raw = buf[..n].to_vec();
    r1.decode().unwrap();
    FINGERPRINT.check(&r1).unwrap();
    let realm = String::from_utf8(r1.get(ATTR_REALM).unwrap()).unwrap();
    let nonce = String::from_utf8(r1.get(ATTR_NONCE).unwrap()).unwrap();
    assert_eq!(realm, REALM);

    // 2. 带长期凭据 MI + FINGERPRINT -> Allocate Success
    let cred = issue_cred("rtc-stun-check", Duration::from_secs(3600));
    let mi = MessageIntegrity::new_long_term_integrity_with_provider(cred.username.clone(), realm.clone(), cred.password.clone(), crypto)
        .unwrap();
    let mut m2 = Message::new();
    let s2: Vec<Box<dyn Setter>> = vec![
        Box::new(TransactionId::new()),
        Box::new(MessageType::new(METHOD_ALLOCATE, CLASS_REQUEST)),
        Box::new(RawAttr(ATTR_REQUESTED_TRANSPORT, vec![17, 0, 0, 0])),
        Box::new(Username::new(ATTR_USERNAME, cred.username.clone())),
        Box::new(Realm::new(ATTR_REALM, realm.clone())),
        Box::new(Nonce::new(ATTR_NONCE, nonce)),
        Box::new(mi),
        Box::new(FINGERPRINT),
    ];
    m2.build(&s2).unwrap();
    sock.send(&m2.raw).await.unwrap();
    let n = within("Allocate Success", Duration::from_secs(5), sock.recv(&mut buf)).await.unwrap();
    let mut r2 = Message::new();
    r2.raw = buf[..n].to_vec();
    r2.decode().unwrap();
    assert_eq!(r2.typ, MessageType::new(METHOD_ALLOCATE, CLASS_SUCCESS_RESPONSE));
    let key = long_term_key(&cred.username, &realm, &cred.password);
    MessageIntegrity::check(&mut r2, &key, crypto).unwrap();
    FINGERPRINT.check(&r2).unwrap();

    t.stop(&[]).await;
}

// —— rtc-turn ——

struct Rtc {
    sock: UdpSocket,
    c: RtcClient,
    local: SocketAddr,
    buf: Vec<u8>,
    wire: WireReplies,
}

/// 黑盒线缆级 STUN 响应计数（`rtc-turn` 后台 `refresh_permissions`/`refresh_allocation`/`channel_bind` 不推送 `RtcEvent`，
/// 必须直接核对 `pa-hub` 在 UDP 线缆上回传的 STUN 成功/错误响应类型）。
#[derive(Default, Debug)]
struct WireReplies {
    refresh_ok: usize,
    perm_ok: usize,
    chan_ok: usize,
    errors: Vec<u16>,
}

impl WireReplies {
    fn record(&mut self, pkt: &[u8]) {
        if let Ok(h) = pa_proto::stun::parse_header(pkt, 2048) {
            match h.typ {
                0x0104 => self.refresh_ok += 1,
                0x0108 => self.perm_ok += 1,
                0x0109 => self.chan_ok += 1,
                t if t & 0x0110 == 0x0110 => self.errors.push(t),
                _ => {}
            }
        }
    }
}

type Data = (Option<rtc::turn::proto::channum::ChannelNumber>, SocketAddr, BytesMut);

impl Rtc {
    async fn new(server: SocketAddr, cred: Cred) -> Self {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local = sock.local_addr().unwrap();
        let cfg = ClientConfig {
            stun_serv_addr: server.to_string(),
            turn_serv_addr: server.to_string(),
            local_addr: local,
            transport_protocol: TransportProtocol::UDP,
            username: cred.username,
            password: cred.password,
            ..Default::default()
        };
        let c = RtcClient::new(cfg, rtc::crypto::default_provider().unwrap()).unwrap();
        Self { sock, c, local, buf: vec![0; 2048], wire: WireReplies::default() }
    }

    async fn flush(&mut self) {
        while let Some(t) = self.c.poll_write() {
            self.sock.send_to(&t.message, t.transport.peer_addr).await.unwrap();
        }
    }

    async fn step_at(&mut self, d: Duration, now: Instant) -> Vec<RtcEvent> {
        let end = tokio::time::Instant::now() + d;
        let mut evs = Vec::new();
        loop {
            self.flush().await;
            while let Some(e) = self.c.poll_event() {
                evs.push(e);
            }
            if !evs.is_empty() || tokio::time::Instant::now() >= end {
                return evs;
            }
            tokio::select! {
                r = self.sock.recv_from(&mut self.buf) => {
                    let (n, from) = r.unwrap();
                    self.wire.record(&self.buf[..n]);
                    let transport = TransportContext {
                        local_addr: self.local,
                        peer_addr: from,
                        transport_protocol: TransportProtocol::UDP,
                        ecn: None,
                    };
                    let _ = self.c.handle_read(TransportMessage {
                        now,
                        transport,
                        message: BytesMut::from(&self.buf[..n]),
                    });
                }
                _ = tokio::time::sleep_until(end) => {
                    while self.c.poll_timeout().is_some_and(|t| t <= now) {
                        let _ = self.c.handle_timeout(now);
                    }
                }
            }
        }
    }

    /// 排空全部 `poll_timeout() <= now`、待发包与事件，并持续读取回包直至连续 `quiet` 无新事件/回包（上限 2 秒），
    /// 同时由 `self.wire` 统计 `pa-hub` 在线缆上实际返回的 Refresh / CreatePermission / ChannelBind 成功与错误响应。
    async fn drain_at(&mut self, quiet: Duration, now: Instant) -> Vec<RtcEvent> {
        let mut evs = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let mut progressed = true;
            while progressed {
                progressed = false;
                while self.c.poll_timeout().is_some_and(|t| t <= now) {
                    let _ = self.c.handle_timeout(now);
                    progressed = true;
                }
                while let Some(t) = self.c.poll_write() {
                    self.sock.send_to(&t.message, t.transport.peer_addr).await.unwrap();
                    progressed = true;
                }
                while let Some(e) = self.c.poll_event() {
                    evs.push(e);
                    progressed = true;
                }
            }
            let wait_until = (tokio::time::Instant::now() + quiet).min(deadline);
            if wait_until <= tokio::time::Instant::now() {
                return evs;
            }
            tokio::select! {
                r = self.sock.recv_from(&mut self.buf) => {
                    let (n, from) = r.unwrap();
                    self.wire.record(&self.buf[..n]);
                    let transport = TransportContext {
                        local_addr: self.local,
                        peer_addr: from,
                        transport_protocol: TransportProtocol::UDP,
                        ecn: None,
                    };
                    let _ = self.c.handle_read(TransportMessage {
                        now,
                        transport,
                        message: BytesMut::from(&self.buf[..n]),
                    });
                }
                _ = tokio::time::sleep_until(wait_until) => return evs,
            }
        }
    }

    async fn step(&mut self, d: Duration) -> Vec<RtcEvent> {
        let end = tokio::time::Instant::now() + d;
        let mut evs = Vec::new();
        loop {
            self.flush().await;
            while let Some(e) = self.c.poll_event() {
                evs.push(e);
            }
            if !evs.is_empty() || tokio::time::Instant::now() >= end {
                return evs;
            }
            let wake = self.c.poll_timeout().map_or(end, |t| end.min(tokio::time::Instant::from_std(t)));
            tokio::select! {
                r = self.sock.recv_from(&mut self.buf) => {
                    let (n, from) = r.unwrap();
                    let transport = TransportContext {
                        local_addr: self.local,
                        peer_addr: from,
                        transport_protocol: TransportProtocol::UDP,
                        ecn: None,
                    };
                    let _ = self.c.handle_read(TransportMessage {
                        now: Instant::now(),
                        transport,
                        message: BytesMut::from(&self.buf[..n]),
                    });
                }
                _ = tokio::time::sleep_until(wake) => {
                    self.c.handle_timeout(Instant::now()).unwrap();
                }
            }
        }
    }

    async fn wait<T>(&mut self, other: &mut [&mut Rtc], what: &str, mut f: impl FnMut(RtcEvent) -> Option<T>) -> T {
        let end = Instant::now() + Duration::from_secs(5);
        loop {
            assert!(Instant::now() < end, "5 秒内没等到：{what}");
            for o in other.iter_mut() {
                o.step(Duration::from_millis(5)).await;
            }
            for e in self.step(Duration::from_millis(20)).await {
                if let Some(x) = f(e) {
                    return x;
                }
            }
        }
    }

    async fn allocate_at(&mut self, now: Instant) -> SocketAddr {
        self.c.allocate(now).unwrap();
        let end = Instant::now() + Duration::from_secs(5);
        loop {
            assert!(Instant::now() < end, "5 秒内没等到：Allocate");
            for e in self.step_at(Duration::from_millis(20), now).await {
                match e {
                    RtcEvent::AllocateResponse(_, a) => return a,
                    RtcEvent::AllocateError(_, e) => panic!("Allocate 失败：{e}"),
                    _ => {}
                }
            }
        }
    }

    async fn permit_at(&mut self, now: Instant, relayed: SocketAddr, peer: SocketAddr) {
        self.c.relay(relayed).unwrap().create_permission(now, peer).unwrap().expect("已经有权限了");
        let end = Instant::now() + Duration::from_secs(5);
        loop {
            assert!(Instant::now() < end, "5 秒内没等到：CreatePermission");
            for e in self.step_at(Duration::from_millis(20), now).await {
                match e {
                    RtcEvent::CreatePermissionResponse(_, p) if p == peer => return,
                    RtcEvent::CreatePermissionError(_, e) => panic!("CreatePermission 失败：{e}"),
                    _ => {}
                }
            }
        }
    }

    async fn send_at(&mut self, now: Instant, relayed: SocketAddr, peer: SocketAddr, d: &[u8]) {
        self.c.relay(relayed).unwrap().send_to(now, d, peer).unwrap();
        self.flush().await;
    }

    async fn recv_at(&mut self, other: &mut Rtc, now: Instant, what: &str) -> Data {
        let end = Instant::now() + Duration::from_secs(5);
        loop {
            assert!(Instant::now() < end, "5 秒内没等到：{what}");
            other.step_at(Duration::from_millis(5), now).await;
            for e in self.step_at(Duration::from_millis(20), now).await {
                if let RtcEvent::DataIndicationOrChannelData(ch, from, d) = e {
                    return (ch, from, d);
                }
            }
        }
    }

    async fn allocate(&mut self) -> SocketAddr {
        self.c.allocate(Instant::now()).unwrap();
        self.wait(&mut [], "Allocate", |e| match e {
            RtcEvent::AllocateResponse(_, a) => Some(a),
            RtcEvent::AllocateError(_, e) => panic!("Allocate 失败：{e}"),
            _ => None,
        })
        .await
    }

    async fn permit(&mut self, relayed: SocketAddr, peer: SocketAddr) {
        self.c.relay(relayed).unwrap().create_permission(Instant::now(), peer).unwrap().expect("已经有权限了");
        self.wait(&mut [], "CreatePermission", |e| match e {
            RtcEvent::CreatePermissionResponse(_, p) => (p == peer).then_some(()),
            RtcEvent::CreatePermissionError(_, e) => panic!("CreatePermission 失败：{e}"),
            _ => None,
        })
        .await
    }

    async fn send(&mut self, relayed: SocketAddr, peer: SocketAddr, d: &[u8]) {
        self.c.relay(relayed).unwrap().send_to(Instant::now(), d, peer).unwrap();
        self.flush().await;
    }

    async fn recv(&mut self, other: &mut Rtc, what: &str) -> Data {
        self.wait(&mut [other], what, |e| match e {
            RtcEvent::DataIndicationOrChannelData(ch, from, d) => Some((ch, from, d)),
            _ => None,
        })
        .await
    }
}

/// `rtc-turn` 两个客户端走 UDP：分配、互建权限、Data indication 切 ChannelData、Refresh 0 删除分配，核对停机 `turn` 事件计数。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rtc_turn_relays_both_ways() {
    let t = HubTurn::start(Ipv4Addr::LOCALHOST, 4, None).await;
    let mut a = Rtc::new(t.udp, issue_cred("alice", Duration::from_secs(3600))).await;
    let mut b = Rtc::new(t.udp, issue_cred("bob", Duration::from_secs(3600))).await;
    let ra = a.allocate().await;
    let rb = b.allocate().await;
    for r in [ra, rb] {
        assert_eq!(r.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert!((t.ports.0..=t.ports.1).contains(&r.port()), "{r} 不在 {:?}", t.ports);
    }
    assert_ne!(ra, rb);
    a.permit(ra, rb).await;
    b.permit(rb, ra).await;
    let (mut first, mut chan_rounds) = (None, 0);
    for i in 0..20 {
        let (ab, ba) = (format!("a→b {i}"), format!("b→a {i}"));
        a.send(ra, rb, ab.as_bytes()).await;
        let (c1, from, d) = b.recv(&mut a, "A 发的").await;
        assert_eq!((from, &d[..]), (ra, ab.as_bytes()));
        b.send(rb, ra, ba.as_bytes()).await;
        let (c2, from, d) = a.recv(&mut b, "B 发的").await;
        assert_eq!((from, &d[..]), (rb, ba.as_bytes()));
        if first.is_none() {
            first = Some(c1.is_some());
        }
        if c1.is_some() && c2.is_some() {
            chan_rounds += 1;
            if chan_rounds == 3 {
                break;
            }
        }
    }
    assert_eq!(first, Some(false), "B 收到的头一个包应该是 Data indication（B 还没绑通道）");
    assert_eq!(chan_rounds, 3, "ChannelBind 一直没成，全走的 Send / Data indication");
    a.c.relay(ra).unwrap().close(Instant::now()).unwrap();
    a.flush().await;
    let end = Instant::now() + Duration::from_secs(3);
    while std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, ra.port())).is_err() {
        assert!(Instant::now() < end, "3 秒内 A 的中继端口 {ra} 未释放");
        a.step(Duration::from_millis(10)).await;
    }
    let ev = t.stop(&[ra, rb]).await;
    let e = turn_event(&ev);
    assert_eq!((e["alloc_ok"].as_u64(), e["alloc_end"].as_u64(), e["allocs"].as_u64()), (Some(2), Some(1), Some(1)), "{e}");
    assert_eq!(e["e401"].as_u64(), Some(2), "第一次不带认证的 Allocate：{e}");
    assert!(e["up_pkts"].as_u64().unwrap_or(0) >= 8 && e["down_pkts"].as_u64().unwrap_or(0) >= 8, "{e}");
    assert!(e.get("e438").is_none() && e.get("bad_mi").is_none(), "{e}");
}

/// 黑盒回归：真实 `rtc-turn` 客户端在服务端墙上时钟 NONCE 过期（`nonce_life = 2s`）后经历多轮
/// `CreatePermission`（120s）、`Refresh`（300s/600s）与 `ChannelBind` 续命，在线缆层正向验证过期后服务端回传的
/// `CreatePermission Success`（`0x0108`）、`Refresh Success`（`0x0104`）、`ChannelBind Success`（`0x0109`）次数及显式
/// 过期后新增权限的 `RtcEvent::CreatePermissionResponse`，同时断言 `e401 == 2` 且各类错误计数全为空；30 分钟服务端分配/
/// 权限/通道到期与每 200ms `tick()` 闭环由 `pa-hub/src/turn/tests/unit.rs::thirty_min_session_survives_multi_cycle_refresh_and_nonce_expiry`
/// 以同源模拟时钟确定性覆盖。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rtc_turn_session_survives_nonce_expiry() {
    // 服务端 NONCE 有效期缩短至 2 秒，真实等待 > 2 秒让 NONCE 在服务端墙上时钟确实过期
    let t = HubTurn::start(Ipv4Addr::LOCALHOST, 4, Some(Duration::from_secs(2))).await;
    let mut a = Rtc::new(t.udp, issue_cred("alice", Duration::from_secs(24 * 3600))).await;
    let mut b = Rtc::new(t.udp, issue_cred("bob", Duration::from_secs(24 * 3600))).await;
    let mut client_now = Instant::now();
    let ra = a.allocate_at(client_now).await;
    let rb = b.allocate_at(client_now).await;
    a.permit_at(client_now, ra, rb).await;
    b.permit_at(client_now, rb, ra).await;

    // 过期前双向收发通（同时完成首轮 ChannelBind）
    a.send_at(client_now, ra, rb, b"before-expiry").await;
    let (_, from, d) = b.recv_at(&mut a, client_now, "过期前 A->B").await;
    assert_eq!((from, &d[..]), (ra, &b"before-expiry"[..]));
    b.send_at(client_now, rb, ra, b"before-expiry-ba").await;
    let (_, from, d) = a.recv_at(&mut b, client_now, "过期前 B->A").await;
    assert_eq!((from, &d[..]), (rb, &b"before-expiry-ba"[..]));
    let _ = a.drain_at(Duration::from_millis(30), client_now).await;
    let _ = b.drain_at(Duration::from_millis(30), client_now).await;

    // 真实等待 2.5 秒，使服务端 `Nonces::check` 判定 NONCE 已过期（Stale），之后再开始统计过期后线缆响应
    tokio::time::sleep(Duration::from_millis(2500)).await;
    a.wire = WireReplies::default();
    b.wire = WireReplies::default();

    // 过期后先显式新增一个对端权限，正向验证 `RtcEvent::CreatePermissionResponse` 成功
    a.permit_at(client_now, ra, "8.8.8.8:53".parse().unwrap()).await;

    // 推进 `rtc-turn` 客户端逻辑时钟 12 分钟（覆盖 120s CreatePermission、300s Refresh/ChannelBind、600s 对齐刷新），
    // 每步排空全部 `poll_timeout() <= client_now`、回包与事件
    for step in 1..=12u64 {
        client_now += Duration::from_secs(60);
        let ea = a.drain_at(Duration::from_millis(40), client_now).await;
        let eb = b.drain_at(Duration::from_millis(40), client_now).await;
        for ev in ea.into_iter().chain(eb) {
            assert!(!matches!(ev, RtcEvent::AllocateError(..) | RtcEvent::CreatePermissionError(..)), "第 {step} 分钟刷新失败：{ev:?}");
        }
        let ab = format!("after-expiry-ab-{step}");
        let ba = format!("after-expiry-ba-{step}");
        a.send_at(client_now, ra, rb, ab.as_bytes()).await;
        let (_, from, d) = b.recv_at(&mut a, client_now, "过期后 A->B").await;
        assert_eq!((from, &d[..]), (ra, ab.as_bytes()));
        b.send_at(client_now, rb, ra, ba.as_bytes()).await;
        let (_, from, d) = a.recv_at(&mut b, client_now, "过期后 B->A").await;
        assert_eq!((from, &d[..]), (rb, ba.as_bytes()));
        let _ = a.drain_at(Duration::from_millis(20), client_now).await;
        let _ = b.drain_at(Duration::from_millis(20), client_now).await;
    }

    assert!(a.wire.errors.is_empty() && b.wire.errors.is_empty(), "过期后续命出现 STUN 错误：a={:?} b={:?}", a.wire, b.wire);
    assert!(
        a.wire.perm_ok >= 6 && b.wire.perm_ok >= 5,
        "NONCE 过期后 12 分钟应完成多轮 CreatePermission 续期：a={:?} b={:?}",
        a.wire,
        b.wire
    );
    assert!(a.wire.refresh_ok >= 2 && b.wire.refresh_ok >= 2, "NONCE 过期后 12 分钟应完成多轮 Refresh 续期：a={:?} b={:?}", a.wire, b.wire);
    assert!(a.wire.chan_ok >= 1 && b.wire.chan_ok >= 1, "NONCE 过期后 12 分钟应完成 ChannelBind 续期：a={:?} b={:?}", a.wire, b.wire);
    let ev = t.stop(&[ra, rb]).await;
    let e = turn_event(&ev);
    assert_eq!(e["alloc_ok"].as_u64(), Some(2), "{e}");
    assert_eq!(e["e401"].as_u64(), Some(2), "仅初始两次未认证 Allocate 应触发 401：{e}");
    for k in ["e400", "e437", "e438", "e441", "bad_mi", "no_perm", "no_alloc", "alloc_end"] {
        assert!(e.get(k).is_none(), "NONCE 过期续命期间不应出现 {k}：{e}");
    }
}

// —— webrtc-rs ——

struct Pch {
    gathered: mpsc::UnboundedSender<()>,
    connected: mpsc::UnboundedSender<()>,
    dc: mpsc::UnboundedSender<Arc<dyn DataChannel>>,
}

#[async_trait::async_trait]
impl PeerConnectionEventHandler for Pch {
    async fn on_ice_gathering_state_change(&self, s: RTCIceGatheringState) {
        if s == RTCIceGatheringState::Complete {
            let _ = self.gathered.send(());
        }
    }

    async fn on_connection_state_change(&self, s: RTCPeerConnectionState) {
        if s == RTCPeerConnectionState::Connected {
            let _ = self.connected.send(());
        }
    }

    async fn on_data_channel(&self, dc: Arc<dyn DataChannel>) {
        let _ = self.dc.send(dc);
    }
}

struct Peer {
    pc: Arc<dyn PeerConnection>,
    gathered: mpsc::UnboundedReceiver<()>,
    connected: mpsc::UnboundedReceiver<()>,
    dc: mpsc::UnboundedReceiver<Arc<dyn DataChannel>>,
}

async fn relay_peer(server: SocketAddr, cred: &Cred) -> Peer {
    let cfg = RTCConfigurationBuilder::new()
        .with_ice_servers(vec![RTCIceServer {
            urls: vec![format!("turn:{server}?transport=udp")],
            username: cred.username.clone(),
            credential: cred.password.clone(),
        }])
        .with_ice_transport_policy(RTCIceTransportPolicy::Relay)
        .build();
    let (gtx, gathered) = mpsc::unbounded_channel();
    let (ctx, connected) = mpsc::unbounded_channel();
    let (dtx, dc) = mpsc::unbounded_channel();
    let pc = PeerConnectionBuilder::new()
        .with_configuration(cfg)
        .with_handler(Arc::new(Pch { gathered: gtx, connected: ctx, dc: dtx }))
        .with_udp_addrs(vec!["127.0.0.1:0"])
        .build()
        .await
        .unwrap();
    Peer { pc: Arc::new(pc), gathered, connected, dc }
}

/// 两个 webrtc-rs 的 relay-only PeerConnection 经黑盒 `pa-hub` TURN 建 DataChannel 回显，关闭后释放分配。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn webrtc_rs_data_channel_over_relay() {
    let t = HubTurn::start(Ipv4Addr::LOCALHOST, 8, None).await;
    let cred = issue_cred("w1", Duration::from_secs(3600));
    let mut a = relay_peer(t.udp, &cred).await;
    let mut b = relay_peer(t.udp, &cred).await;
    let dc = a.pc.create_data_channel("turn-test", None).await.unwrap();
    let offer = a.pc.create_offer(None).await.unwrap();
    a.pc.set_local_description(offer).await.unwrap();
    within("A 收集完候选", Duration::from_secs(10), a.gathered.recv()).await;
    let offer: RTCSessionDescription = a.pc.local_description().await.unwrap();
    assert!(offer.sdp.contains("typ relay") && !offer.sdp.contains("typ host"), "{}", offer.sdp);
    let mut relay_ports = sdp_relay_ports(&offer.sdp);
    b.pc.set_remote_description(offer).await.unwrap();
    let answer = b.pc.create_answer(None).await.unwrap();
    b.pc.set_local_description(answer).await.unwrap();
    within("B 收集完候选", Duration::from_secs(10), b.gathered.recv()).await;
    let answer_sdp = b.pc.local_description().await.unwrap();
    for p in sdp_relay_ports(&answer_sdp.sdp) {
        if !relay_ports.contains(&p) {
            relay_ports.push(p);
        }
    }
    assert!(relay_ports.len() >= 2, "relay_ports={relay_ports:?} answer={}", answer_sdp.sdp);
    a.pc.set_remote_description(answer_sdp).await.unwrap();
    within("A 连上", Duration::from_secs(20), a.connected.recv()).await;
    within("B 连上", Duration::from_secs(10), b.connected.recv()).await;
    let bdc = within("B 收到 DataChannel", Duration::from_secs(10), b.dc.recv()).await.unwrap();
    tokio::spawn(async move {
        while let Some(ev) = bdc.poll().await {
            match ev {
                DataChannelEvent::OnMessage(m) => {
                    let s = format!("echo:{}", String::from_utf8_lossy(&m.data));
                    if bdc.send_text(&s).await.is_err() {
                        break;
                    }
                }
                DataChannelEvent::OnClose => break,
                _ => {}
            }
        }
    });
    let got = within("A 收到回显", Duration::from_secs(20), async {
        let mut sent = false;
        while let Some(ev) = dc.poll().await {
            match ev {
                DataChannelEvent::OnOpen if !sent => {
                    dc.send_text("hello").await.unwrap();
                    sent = true;
                }
                DataChannelEvent::OnMessage(m) => return String::from_utf8_lossy(&m.data).into_owned(),
                _ => {}
            }
        }
        panic!("DataChannel 关了");
    })
    .await;
    assert_eq!(got, "echo:hello");
    a.pc.close().await.unwrap();
    b.pc.close().await.unwrap();
    wait_until("A/B 中继端口全部释放", Duration::from_secs(5), || {
        relay_ports.iter().all(|&p| std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, p)).is_ok())
    })
    .await;
    let relay_addrs: Vec<SocketAddr> = relay_ports.into_iter().map(|p| SocketAddr::from((Ipv4Addr::LOCALHOST, p))).collect();
    let ev = t.stop(&relay_addrs).await;
    let e = turn_event(&ev);
    assert_eq!((e["alloc_ok"].as_u64(), e["alloc_end"].as_u64(), e["allocs"].as_u64()), (Some(2), Some(2), Some(0)), "{e}");
    assert!(e["up_pkts"].as_u64().unwrap_or(0) > 0 && e["down_pkts"].as_u64().unwrap_or(0) > 0, "{e}");
}

// —— headless Chromium ——

struct Chrome {
    child: tokio::process::Child,
    ws: tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
    session: String,
    id: u64,
    _dir: TempDir,
}

impl Chrome {
    async fn launch(bin: &str) -> Self {
        let dir = TempDir::new("pa-interop-turn-chrome");
        let child = tokio::process::Command::new(bin)
            .args(["--headless", "--no-sandbox", "--disable-gpu", "--no-first-run", "--remote-debugging-port=0"])
            .arg(format!("--user-data-dir={}", dir.path().display()))
            .arg("about:blank")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap_or_else(|e| panic!("起不来 {bin}：{e}"));
        let f = dir.path().join("DevToolsActivePort");
        let end = Instant::now() + Duration::from_secs(20);
        let port_path = loop {
            if let Ok(s) = std::fs::read_to_string(&f)
                && let [port, path, ..] = s.lines().collect::<Vec<_>>()[..]
            {
                break format!("{port}{path}");
            }
            assert!(Instant::now() < end, "20 秒了 Chromium 还没开 DevTools");
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        let (ws, _) = tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{port_path}")).await.unwrap();
        let mut c = Self { child, ws, session: String::new(), id: 0, _dir: dir };
        let r = c.cmd(None, "Target.createTarget", json!({"url": "about:blank"})).await;
        let target = r["targetId"].as_str().unwrap().to_owned();
        let r = c.cmd(None, "Target.attachToTarget", json!({"targetId": target, "flatten": true})).await;
        c.session = r["sessionId"].as_str().unwrap().to_owned();
        c
    }

    async fn cmd(&mut self, session: Option<&str>, method: &str, params: Value) -> Value {
        self.id += 1;
        let id = self.id;
        let mut m = json!({"id": id, "method": method, "params": params});
        if let Some(s) = session {
            m["sessionId"] = json!(s);
        }
        self.ws.send(tokio_tungstenite::tungstenite::Message::Text(m.to_string().into())).await.unwrap();
        loop {
            let msg = within(method, Duration::from_secs(60), self.ws.next()).await.expect("CDP 断了").unwrap();
            let tokio_tungstenite::tungstenite::Message::Text(t) = msg else { continue };
            let v: Value = serde_json::from_str(&t).unwrap();
            if v["id"] == id {
                assert!(v.get("error").is_none(), "CDP {method}：{}", v["error"]);
                return v["result"].clone();
            }
        }
    }

    async fn eval(&mut self, js: &str) -> Value {
        let s = self.session.clone();
        let r = self.cmd(Some(&s), "Runtime.evaluate", json!({"expression": js, "awaitPromise": true, "returnByValue": true})).await;
        assert!(r.get("exceptionDetails").is_none(), "页面里的脚本出错：{}", r["exceptionDetails"]);
        r["result"]["value"].clone()
    }
}

const PAGE_JS: &str = r#"(async () => {
  const cfg = {iceServers: [{urls: '$URL', username: '$USER', credential: '$PASS'}], iceTransportPolicy: 'relay'};
  const a = new RTCPeerConnection(cfg), b = new RTCPeerConnection(cfg);
  const gathered = pc => new Promise(r => {
    if (pc.iceGatheringState === 'complete') return r();
    pc.addEventListener('icegatheringstatechange', () => { if (pc.iceGatheringState === 'complete') r(); });
  });
  b.ondatachannel = e => { const ch = e.channel; ch.onmessage = m => ch.send('echo:' + m.data); };
  const dc = a.createDataChannel('turn-test');
  const got = new Promise((res, rej) => {
    dc.onopen = () => dc.send('hello');
    dc.onmessage = m => res(m.data);
    setTimeout(() => rej(new Error('30 s no echo: ice=' + a.iceConnectionState + '/' + b.iceConnectionState)), 30000);
  });
  await a.setLocalDescription(await a.createOffer());
  await gathered(a);
  await b.setRemoteDescription(a.localDescription);
  await b.setLocalDescription(await b.createAnswer());
  await gathered(b);
  await a.setRemoteDescription(b.localDescription);
  const msg = await got;
  const st = await a.getStats();
  let pair = null;
  st.forEach(s => { if (s.type === 'transport' && s.selectedCandidatePairId) pair = st.get(s.selectedCandidatePairId); });
  if (!pair) st.forEach(s => { if (s.type === 'candidate-pair' && s.nominated && s.state === 'succeeded') pair = s; });
  const cand = id => { const x = id && st.get(id); return x ? {type: x.candidateType, relayProtocol: x.relayProtocol || null, address: x.address, port: x.port} : null; };
  const sdp = a.localDescription.sdp;
  const out = {msg, local: cand(pair && pair.localCandidateId), remote: cand(pair && pair.remoteCandidateId),
               relay: (sdp.match(/typ relay/g) || []).length, host: (sdp.match(/typ host/g) || []).length, ua: navigator.userAgent};
  a.close(); b.close();
  return JSON.stringify(out);
})()"#;

fn lan_ip() -> Ipv4Addr {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    s.connect("192.0.2.1:9").unwrap();
    match s.local_addr().unwrap().ip() {
        IpAddr::V4(ip) => ip,
        ip => panic!("{ip}"),
    }
}

/// 跑法（远端）：`PA_TURN_CHROME=<chrome-headless-shell 路径> cargo test --manifest-path pa-interop-tests/Cargo.toml chromium -- --ignored --nocapture`
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "要 headless Chromium：PA_TURN_CHROME=<chrome 或 chrome-headless-shell 的路径>"]
async fn chromium_relay_only_udp_and_tcp() {
    let bin = std::env::var("PA_TURN_CHROME").expect("PA_TURN_CHROME 没设");
    let ip: Ipv4Addr = std::env::var("PA_TURN_IP").map(|s| s.parse().unwrap()).unwrap_or_else(|_| lan_ip());
    let t = HubTurn::start(ip, 32, None).await;
    let mut br = Chrome::launch(&bin).await;
    for transport in ["udp", "tcp"] {
        let cred = issue_cred("chrome", Duration::from_secs(3600));
        let js = PAGE_JS
            .replace("$URL", &format!("turn:{}?transport={transport}", t.udp))
            .replace("$USER", &cred.username)
            .replace("$PASS", &cred.password);
        let v = br.eval(&js).await;
        eprintln!("Chromium {transport}：{v}");
        let v: Value = serde_json::from_str(v.as_str().unwrap()).unwrap();
        assert_eq!(v["msg"], "echo:hello", "{v}");
        assert_eq!((v["local"]["type"].as_str(), v["remote"]["type"].as_str()), (Some("relay"), Some("relay")), "{v}");
        assert_eq!(v["local"]["relayProtocol"].as_str(), Some(transport), "{v}");
        assert_eq!(v["host"], 0, "{v}");
    }
    let _ = br.child.kill().await;
    let ev = t.stop(&[]).await;
    let e = turn_event(&ev);
    assert!(e["alloc_ok"].as_u64().unwrap_or(0) >= 4 && e["tcp_open"].as_u64().unwrap_or(0) >= 2, "{e}");
    eprintln!("{e}");
}

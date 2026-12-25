use super::*;

#[test]
fn query() {
    let rid = "0123456789abcdef0123456789abcdef";
    let jh = "f".repeat(64);
    let j = "e".repeat(32);
    let ok = |q: &str| parse_req(q).is_some();
    assert!(ok(&format!("k=x&r={rid}&role=i&jh={jh}")));
    assert!(ok(&format!("r={rid}&role=r&j={j}")));
    // 多带的参数忽略：role=i 带的 j、role=r 带的 jh
    assert_eq!(parse_req(&format!("r={rid}&role=i&jh={jh}&j=zz")).unwrap().key, Key::I([0xff; 32]));
    assert_eq!(parse_req(&format!("r={rid}&role=r&j={j}&jh=zz")).unwrap().key, Key::R([0xee; 16]));
    for bad in [
        String::new(),
        format!("role=i&jh={jh}"),
        format!("r=&role=i&jh={jh}"),
        format!("r={}&role=i&jh={jh}", &rid[..31]),
        format!("r={rid}0&role=i&jh={jh}"),
        format!("r={}&role=i&jh={jh}", rid.to_uppercase()),
        format!("r={}&role=i&jh={jh}", "g".repeat(32)),
        format!("r={rid}&jh={jh}"),
        format!("r={rid}&role=&jh={jh}"),
        format!("r={rid}&role=I&jh={jh}"),
        format!("r={rid}&role=ir&jh={jh}"),
        format!("r={rid}&role=i"),
        format!("r={rid}&role=i&j={j}"),
        format!("r={rid}&role=i&jh={}", &jh[..63]),
        format!("r={rid}&role=i&jh={}", "F".repeat(64)),
        format!("r={rid}&role=r"),
        format!("r={rid}&role=r&jh={jh}"),
        format!("r={rid}&role=r&j={}", "E".repeat(32)),
        format!("r={rid}&role=r&j={j}0"),
    ] {
        assert!(!ok(&bad), "{bad}");
    }
}

/// Relay 的常数（pa-hub 自己的总连接数是另加的），对数和总连接数按内存预算定。
#[test]
fn defaults_match_spec() {
    let c = Cfg::default();
    assert_eq!((c.init_wait, c.resp_wait, c.idle), (Duration::from_secs(30), Duration::from_secs(10), Duration::from_secs(120)));
    // 每 5 秒 ping 一次、5 秒内没有 pong（或者 5 秒写不出去）就断；要比响应方的 10 秒等待短，半开的才发现得了
    assert_eq!((c.ping, c.ping_write), (Duration::from_secs(5), Duration::from_secs(5)));
    assert!(c.ping < c.resp_wait);
    assert_eq!((c.write, c.tomb, c.max_tombs), (Duration::from_secs(10), Duration::from_secs(600), 65536));
    assert_eq!((c.max_pairs, c.max_per_src, c.max_wait_r, c.max_conns), (64, 32, 4, 160));
    // 64 对占满以后还剩 32 条给等待中的
    assert_eq!(c.max_conns - 2 * c.max_pairs, 32);
}

/// 写缓冲上限装得下最大的一帧下行（转发 65535 字节：帧头 4 字节），再加几个 pong / 关闭帧；也不多留太多。
#[test]
fn write_limit_fits_one_message() {
    let frame = MAX_MSG + 4;
    assert!(frame + 4 * 127 <= WRITE_LIMIT, "{WRITE_LIMIT}");
    assert!(WRITE_LIMIT - frame <= 8 << 10, "{WRITE_LIMIT}");
}

#[test]
fn jh_is_over_raw_bytes() {
    let j = [7u8; 16];
    let jh: [u8; 32] = Sha256::digest(j).into();
    assert!(j_ok(&j, &jh));
    // 按 hex 文本算的 jh 对不上
    let text: [u8; 32] = Sha256::digest(hex::encode(j).as_bytes()).into();
    assert!(!j_ok(&j, &text));
    let mut other = j;
    other[15] ^= 1;
    assert!(!j_ok(&other, &jh));
}

#[test]
fn tombs_expire_and_evict_oldest() {
    let s = Duration::from_secs(1);
    let mut t = Tombs::new(Duration::from_secs(10), 3);
    let sp = Space::LegacyToken;
    let t0 = t.base;
    let rid = |n: u8| [n; 16];
    t.add(sp, rid(1), t0);
    t.add(sp, rid(2), t0 + s);
    t.add(sp, rid(3), t0 + 2 * s);
    assert_eq!(t.len(), 3);
    // 满了：淘汰最老的（1），不是最新的
    t.add(sp, rid(4), t0 + 3 * s);
    assert!(!t.contains(sp, &rid(1), t0 + 3 * s));
    assert!(t.contains(sp, &rid(2), t0 + 3 * s) && t.contains(sp, &rid(4), t0 + 3 * s));
    assert_eq!(t.len(), 3);
    // 已经在里面的不重复加
    t.add(sp, rid(4), t0 + 4 * s);
    assert_eq!((t.len(), t.q.len()), (3, 3));
    // 不同 Space 同 Rid 隔离
    let net_a = Space::Net(crate::space::NetGenesis([0xaa; 32]));
    assert!(!t.contains(net_a, &rid(4), t0 + 4 * s));
    // 到期：2 在 t0+11s 到期，3 在 t0+12s
    assert!(!t.contains(sp, &rid(2), t0 + 11 * s));
    assert!(t.contains(sp, &rid(3), t0 + 11 * s));
    assert!(!t.contains(sp, &rid(3), t0 + 12 * s));
    assert!(!t.contains(sp, &rid(4), t0 + 13 * s));
    assert_eq!((t.len(), t.q.len()), (0, 0));
    // 不在整 0.1 秒上加的：向上取整，最多多留 0.1 秒，不会少留
    let ms = Duration::from_millis(1);
    let mut t = Tombs::new(Duration::from_millis(1000), 3);
    let t0 = t.base + 50 * ms;
    t.add(sp, rid(9), t0);
    assert!(t.contains(sp, &rid(9), t0 + 999 * ms));
    assert!(!t.contains(sp, &rid(9), t0 + 1050 * ms));
    // 存的是哈希：队列一项 16 字节，满表的大小按 `tomb_bytes` 算（线上 65536 个的上界在编译期检查）。
    // 这里用小上限撑满（不按线上的常量造输入，常量改大也不会变慢），量实际的桶数和队列容量
    assert_eq!(std::mem::size_of::<(u64, u32)>(), 16);
    for cap in [1, 5, 1000, 4096] {
        let mut t = Tombs::new(Duration::from_secs(600), cap);
        let t0 = t.base;
        for i in 0..cap as u32 + 10 {
            let mut r = [0u8; 16];
            r[..4].copy_from_slice(&i.to_le_bytes());
            t.add(sp, r, t0);
        }
        assert_eq!(t.len(), cap);
        let buckets = if t.set.capacity() < 8 { t.set.capacity().max(3) + 1 } else { (t.set.capacity() * 8 / 7).next_power_of_two() };
        let bytes = buckets * 9 + t.q.capacity() * 16;
        assert!(bytes <= tomb_bytes(cap), "{cap} 个墓碑实际约 {bytes} 字节，公式 {}", tomb_bytes(cap));
    }
    assert_eq!(tomb_bytes(MAX_TOMBS), 131072 * 9 + 65536 * 16);
}

// —— 真连接上的用例：按真实时长跑不到的几项（半开、墓碑到期和淘汰）和
// 总连接数上限；另外把空闲计时调小，变异检查不用等两分钟 ——

use axum::Router;
use axum::extract::{Extension, RawQuery};
use axum::http::HeaderMap;
use axum::routing::get;
use futures_util::{SinkExt, StreamExt};
use std::path::PathBuf;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::{self, Message as TMsg, client::IntoClientRequest};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

type Client = WebSocketStream<MaybeTlsStream<TcpStream>>;

struct Hub {
    addr: std::net::SocketAddr,
    relay: Arc<Relay>,
    events: PathBuf,
}

impl Drop for Hub {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.events);
    }
}

async fn start(cfg: Cfg) -> Hub {
    start_on(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(), cfg).await
}

/// 挂在 `run_http` 上（和线上同一条 accept 路径：`Sock`、`Linger`、按进度算的写超时都在）。
async fn start_on(ln: tokio::net::TcpListener, cfg: Cfg) -> Hub {
    start_with(ln, cfg, None).await
}

/// 同 `start_on`；给了 `kick` 时每条发起方连接都带一个测试造的 `Grant`，取消 `kick` 就是这个成员被踢（吊销、冻结）。
/// 不开成员认证（`auth` 是 None）：名额照旧按来源算，被踢的原因记 `revoked`。
async fn start_with(ln: tokio::net::TcpListener, cfg: Cfg, kick: Option<CancellationToken>) -> Hub {
    let events = std::env::temp_dir().join(format!("pa-hub-relay-test-{}.jsonl", crate::ws::rand_hex(8)));
    let relay = Relay::new(Events::open(events.to_str().unwrap()).unwrap(), cfg);
    let r = relay.clone();
    let grant = kick.map(|kick| Grant {
        space: Space::LegacyToken,
        fpr: pa_e2e::Fpr([0x11; 32]),
        kind: pa_e2e::Kind::Node,
        cid: "n1".into(),
        kick,
        sig: Arc::new(Mutex::new(crate::link::Bucket::new())),
        sig_bytes: Arc::new(Semaphore::new(member::FPR_SIG_BYTES)),
        roster_mode: false,
    });
    let app = Router::new().route(
        "/relay",
        get(
            move |Extension(ing): Extension<crate::Ingress>,
                  RawQuery(q): RawQuery,
                  h: HeaderMap,
                  ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>| {
                let (r, grant) = (r.clone(), grant.clone());
                async move {
                    let cf = h.get("cf-connecting-ip").and_then(|v| v.to_str().ok()).unwrap_or("");
                    let src = crate::relay_src(false, ing.peer.ip(), cf);
                    let q = q.as_deref().unwrap_or("");
                    let Some(g) = grant else { return r.handle(q, src, "cf", ws, ing.ctl.clone()) };
                    let Some(req) = parse_req(q) else { return http_error(StatusCode::BAD_REQUEST, "bad request") };
                    let g = matches!(req.key, Key::I(_)).then_some(g);
                    r.handle_as(req, src, "cf", ws, ing.ctl.clone(), g)
                }
            },
        ),
    );
    let addr = ln.local_addr().unwrap();
    // linger 名额每个测试 Hub 各一份（并行跑的单测互不影响）
    let tasks = tokio_util::task::TaskTracker::new();
    let pools = crate::linger_pools(&crate::linger::Pool::authed(), &crate::LOCAL, &tasks);
    tokio::spawn(crate::run_http(ln, app, tokio_util::sync::CancellationToken::new(), None, crate::LOCAL, pools, tasks));
    Hub { addr, relay, events }
}

struct Rv {
    rid: String,
    j: String,
    jh: String,
}

fn rv() -> Rv {
    let j: [u8; 16] = rand::random();
    Rv { rid: crate::ws::rand_hex(16), j: hex::encode(j), jh: hex::encode(Sha256::digest(j)) }
}

impl Rv {
    fn qi(&self) -> String {
        format!("r={}&role=i&jh={}", self.rid, self.jh)
    }
    fn qr(&self) -> String {
        format!("r={}&role=r&j={}", self.rid, self.j)
    }
}

/// 连 /relay：升级了返回连接，否则返回 HTTP 状态码。
async fn dial(h: &Hub, q: &str, src: Option<&str>) -> Result<Client, u16> {
    let mut req = format!("ws://{}/relay?{q}", h.addr).into_client_request().unwrap();
    if let Some(ip) = src {
        req.headers_mut().insert("cf-connecting-ip", ip.parse().unwrap());
    }
    match tokio_tungstenite::connect_async(req).await {
        Ok((c, _)) => Ok(c),
        Err(tungstenite::Error::Http(r)) => Err(r.status().as_u16()),
        Err(e) => panic!("dial: {e}"),
    }
}

async fn up(h: &Hub, q: &str) -> Client {
    dial(h, q, None).await.unwrap_or_else(|c| panic!("/relay?{q}: {c}"))
}

#[derive(Debug, PartialEq)]
enum Got {
    Text(String),
    Bin(Vec<u8>),
    Close(u16, String),
    Eof,
    Timeout,
}

/// 下一件事（ping / pong 跳过；读 ping 时 tungstenite 自动回 pong）。
async fn next(c: &mut Client, d: Duration) -> Got {
    let deadline = TInstant::now() + d;
    loop {
        match timeout_at(deadline, c.next()).await {
            Err(_) => return Got::Timeout,
            Ok(None) | Ok(Some(Err(_))) => return Got::Eof,
            Ok(Some(Ok(m))) => match m {
                TMsg::Text(t) => return Got::Text(t.to_string()),
                TMsg::Binary(b) => return Got::Bin(b.to_vec()),
                TMsg::Close(f) => {
                    return f.map_or(Got::Close(1005, String::new()), |f| Got::Close(f.code.into(), f.reason.to_string()));
                }
                _ => continue,
            },
        }
    }
}

fn close(code: u16, why: &str) -> Got {
    Got::Close(code, why.into())
}

/// 等事件文件里出现 ev、rid 前 8 位对得上、满足 pred 的事件。
async fn wait_ev(h: &Hub, ev: &str, rid: &str, pred: impl Fn(&serde_json::Value) -> bool) -> serde_json::Value {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let text = std::fs::read_to_string(&h.events).unwrap_or_default();
        for l in text.lines() {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            if v["ev"] == ev && v["rid"] == rid[..8] && pred(&v) {
                return v;
            }
        }
        assert!(Instant::now() < deadline, "等不到 {ev} rid={}：\n{text}", &rid[..8]);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn pair_up(h: &Hub) -> (Rv, Client, Client) {
    let v = rv();
    let mut i = up(h, &v.qi()).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut r = up(h, &v.qr()).await;
    assert_eq!(next(&mut i, Duration::from_secs(5)).await, Got::Text(PAIRED.into()));
    assert_eq!(next(&mut r, Duration::from_secs(5)).await, Got::Text(PAIRED.into()));
    (v, i, r)
}

/// 等待中的连接不回 pong：ping 发出后一个间隔就被断开（不是等到 4408）；回 pong 的照常等。
#[tokio::test]
async fn half_open_waiter_is_dropped() {
    let ping = Duration::from_millis(200);
    let h = start(Cfg { ping, init_wait: Duration::from_secs(30), ..Cfg::default() }).await;
    let v = rv();
    let mut dead = up(&h, &v.qi()).await;
    let mut alive = up(&h, &rv().qi()).await;
    // dead 一直不读（tungstenite 只在读的时候回 pong）；alive 一直读
    let t0 = Instant::now();
    assert_eq!(next(&mut alive, ping * 5).await, Got::Timeout, "回 pong 的等待中连接应接着等");
    // 第一个 ping 在 0.2 秒，0.4 秒还没有 pong 就断：到这里（1 秒）早该断了
    let e = wait_ev(&h, "relay_close", &v.rid, |e| e["role"] == "i").await;
    assert_eq!(e["why"], "closed", "{e}");
    assert!(t0.elapsed() < Duration::from_secs(3));
    assert_eq!(next(&mut dead, Duration::from_secs(2)).await, Got::Eof, "半开的连接应被直接断开");
    // 发起方配对前走了：墓碑
    let mut again = up(&h, &v.qi()).await;
    assert_eq!(next(&mut again, Duration::from_secs(2)).await, close(4409, "busy"));
}

/// 两边一直发 WebSocket ping：不转发、不重置空闲计时，空闲照样到点。
#[tokio::test]
async fn pings_do_not_reset_idle() {
    let idle = Duration::from_millis(600);
    let h = start(Cfg { idle, ..Cfg::default() }).await;
    let (v, i, r) = pair_up(&h).await;
    let t0 = Instant::now();
    let mut got = Vec::new();
    for c in [i, r] {
        got.push(tokio::spawn(async move {
            let (mut tx, mut rx) = c.split();
            let mut tick = tokio::time::interval(Duration::from_millis(50));
            loop {
                tokio::select! {
                    _ = tick.tick() => { let _ = tx.send(TMsg::Ping(Bytes::from_static(b"idle?"))).await; }
                    m = rx.next() => match m {
                        Some(Ok(TMsg::Close(f))) => return f.map(|f| (u16::from(f.code), f.reason.to_string())),
                        Some(Ok(TMsg::Ping(_) | TMsg::Pong(_))) => {}
                        other => panic!("空闲之前收到 {other:?}"),
                    },
                }
            }
        }));
    }
    for g in got {
        let r = tokio::time::timeout(idle * 4, g).await.expect("一直发 ping 也应在空闲到点时关").unwrap();
        assert_eq!(r, Some((4411, "idle".into())));
    }
    assert!(t0.elapsed() >= idle * 9 / 10, "{:?} 就 idle 了", t0.elapsed());
    let e = wait_ev(&h, "relay_close", &v.rid, |e| e.get("role").is_none()).await;
    assert_eq!((e["why"].as_str(), e["msgs_ir"].as_u64(), e["msgs_ri"].as_u64()), (Some("idle"), Some(0), Some(0)));
}

/// 回归：一边读得慢、还一直发 ping，pong 把它的写缓冲填满；另一边这时转一条消息过来，
/// 要等到写超时、两边 4412 slow，不能因为写缓冲满了立刻当成对方断开（另一边 4410）。
/// 两边的内核缓冲都设小，慢的那边一个字节都不读。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_reader_pinging_gets_4412() {
    let write = Duration::from_millis(800);
    let h = start_small(Cfg { write, ..Cfg::default() }).await;
    let v = rv();
    let mut i = up_small(&h, &v.qi()).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut r = up(&h, &v.qr()).await;
    assert_eq!(next(&mut i, Duration::from_secs(5)).await, Got::Text(PAIRED.into()));
    assert_eq!(next(&mut r, Duration::from_secs(5)).await, Got::Text(PAIRED.into()));
    // i 灌 ping（原始帧、掩码 0），之后一个字节都不读：Hub 回的 pong 排满 i 的写缓冲
    let mut frame = vec![0x89u8, 0x80 | 125, 0, 0, 0, 0];
    frame.extend_from_slice(&[b'p'; 125]);
    tokio::io::AsyncWriteExt::write_all(i.get_mut(), &frame.repeat(8 << 10)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    // r 往 i 转一条：写不进去，等写超时
    let t0 = Instant::now();
    r.send(TMsg::Binary(Bytes::from(vec![1u8; MAX_MSG]))).await.unwrap();
    let got = next(&mut r, Duration::from_secs(5)).await;
    let e = wait_ev(&h, "relay_close", &v.rid, |e| e.get("role").is_none()).await;
    assert_eq!((got, e["why"].as_str()), (close(4412, "slow"), Some("slow")), "{e}");
    assert!(t0.elapsed() >= write * 9 / 10, "{:?} 就关了：没等写超时", t0.elapsed());
    drop(i);
}

/// 起一个监听 socket 收发缓冲都很小的 Relay：对方不读时内核里攒不了多少。
///
/// Linux 上接受的连接继承这两个值。macOS 上不继承：发送缓冲由 Hub 接受以后补设，接收缓冲仍由系统定；客户端 connect 之前设的
/// 接收缓冲也要先调 `squeeze_peers` 才管用，不然不读的一方能收下三百多 KB，一条消息一下就写完了。
async fn start_small(cfg: Cfg) -> Hub {
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_send_buffer_size(8 << 10).unwrap();
    sock.set_recv_buffer_size(8 << 10).unwrap();
    sock.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let ln = sock.listen(1024).unwrap();
    crate::testutil::squeeze_peers(ln.local_addr().unwrap());
    start_on(ln, cfg).await
}

/// 收发缓冲都很小的客户端（慢读的那一边）。
async fn up_small(h: &Hub, q: &str) -> Client {
    up_rcv(h, q, 8 << 10).await
}

/// 同 `up_small`，接收缓冲设成 `rcvbuf`。
async fn up_rcv(h: &Hub, q: &str, rcvbuf: u32) -> Client {
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_recv_buffer_size(rcvbuf).unwrap();
    sock.set_send_buffer_size(8 << 10).unwrap();
    let tcp = sock.connect(h.addr).await.unwrap();
    let req = format!("ws://{}/relay?{q}", h.addr).into_client_request().unwrap();
    tokio_tungstenite::client_async(req, MaybeTlsStream::Plain(tcp)).await.unwrap().0
}

/// i 接收缓冲 4 KiB、r 正常，配好对。
async fn pair_slow_i(h: &Hub) -> (Rv, Client, Client) {
    let v = rv();
    let mut i = up_rcv(h, &v.qi(), 4096).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut r = up(h, &v.qr()).await;
    assert_eq!(next(&mut i, Duration::from_secs(5)).await, Got::Text(PAIRED.into()));
    assert_eq!(next(&mut r, Duration::from_secs(5)).await, Got::Text(PAIRED.into()));
    (v, i, r)
}

/// 等到转给 i 的那条真的卡在 Hub 手里：Hub 的发送队列不空，两头的队列连着 100 毫秒不变。监听口调过 `squeeze_peers` 以后，
/// macOS 上量到 65535 字节要 200～260 毫秒才到 i，只睡一个固定的时间，机器忙的时候可能还没堵住。
#[cfg(target_os = "macos")]
async fn forward_stuck(h: &Hub, i: &Client) {
    let MaybeTlsStream::Plain(tcp) = i.get_ref() else { unreachable!() };
    let (hub, me) = (h.addr.port(), tcp.local_addr().unwrap().port());
    let (t0, mut last, mut since) = (Instant::now(), None, Instant::now());
    loop {
        let now = crate::sock::queues(hub, me).zip(crate::sock::queues(me, hub)).map(|(hub, me)| (hub.0, me.1));
        if now != last {
            (last, since) = (now, Instant::now());
        }
        if now.is_some_and(|(tx, _)| tx > 0) && since.elapsed() >= Duration::from_millis(100) {
            return;
        }
        assert!(t0.elapsed() < Duration::from_secs(5), "转发一直没堵住：（Hub 发送队列，i 接收队列）{now:?}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// 转发的写超时也按进度算（`ws::stall`）。i 的接收缓冲 4 KiB、每 200 毫秒读空一次（每次内核放进
/// 一个窗口，约 20 KB/s）；r 转一条 65535 字节过来。Hub 这边收发缓冲 8 KiB（`start_small`），内核里放得下的
/// 二十来 KB，`write`（1 秒）里 i 又读走二十来 KB，原来按总时长算一帧 65 KB 写不完、两边 4412。
/// 现在 i 一直在读、一直有进展，整条送到，r 不收到 4412。
///
/// macOS 上每次读空的话，0.4 秒就写完了，谈不上慢；改成每次最多读 4 KiB（`slow_read`），转发约 2 秒写完，仍是 `write` 的两倍，
/// 两次进展之间不到半秒。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_but_reading_relay_gets_whole_message() {
    use tokio::io::AsyncReadExt;
    let write = Duration::from_secs(1);
    let h = start_small(Cfg { write, ..Cfg::default() }).await;
    let (_v, mut i, mut r) = pair_slow_i(&h).await;
    let t0 = Instant::now();
    r.send(TMsg::Binary(Bytes::from(vec![7u8; MAX_MSG]))).await.unwrap();
    // 绕过 tungstenite 直接读：帧头 4 字节（0x82、126、长度 16 位）加 65535 字节
    let want = 4 + MAX_MSG;
    let (mut got, mut buf) = (Vec::new(), vec![0u8; crate::testutil::slow_read(4 << 10)]);
    #[cfg(target_os = "macos")]
    let (mut busy, me) = (Duration::ZERO, {
        let MaybeTlsStream::Plain(tcp) = i.get_ref() else { unreachable!() };
        tcp.local_addr().unwrap().port()
    });
    while got.len() < want {
        let n = tokio::time::timeout(Duration::from_secs(3), i.get_mut().read(&mut buf)).await.expect("3 秒读不到").unwrap();
        assert!(n > 0, "读到 {} 字节时被断开", got.len());
        got.extend_from_slice(&buf[..n]);
        #[cfg(target_os = "macos")]
        if crate::sock::queues(h.addr.port(), me).is_some_and(|(tx, _)| tx > 0) {
            busy = t0.elapsed();
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let took = t0.elapsed();
    // 多读到的只能是 Hub 跟着发来的关闭帧（写超时了、两边 4412）
    assert_eq!(got.len(), want, "整条之后还有：{:?}", String::from_utf8_lossy(&got[want.min(got.len())..]));
    assert!(got[..4] == [0x82, 126, 0xff, 0xff] && got[4..].iter().all(|&b| b == 7), "帧不对");
    assert!(took > write * 2, "{took:?} 就读完了：读得不够慢，测不出按总时长算的写超时");
    // macOS 上一次只读 4 KiB，Hub 早就写完了，读完也要三秒多，`took` 说明不了写得慢，要看 Hub 的发送队列到什么时候还不空
    #[cfg(target_os = "macos")]
    assert!(busy > write * 3 / 2, "Hub 的发送队列 {busy:?} 以后就空了：转发写得不够慢，测不出按总时长算的写超时");
    assert_eq!(next(&mut r, Duration::from_millis(300)).await, Got::Timeout, "一直在读的一边不该被当成 slow");
}

/// 转发写不出去（i 一个字节都不读）：`write` 内没有进展，两边 4412，r 收到关闭帧；
/// i 的关闭帧排在没写完的那条后面、写不出去，所以直接断：Hub 定下 4412 的同时就 RST 掉 i（原来
/// 还要再等关闭帧写超时）。i 收到 RST；Linux 上还查 Hub 的端口上不留攥着数据的孤儿（原来照常关 fd，FIN 排在数据后面，
/// 成了靠零窗口探测活着的 FIN_WAIT1）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deaf_relay_side_gets_rst() {
    let write = Duration::from_secs(1);
    let h = start_small(Cfg { write, ..Cfg::default() }).await;
    let (v, i, mut r) = pair_slow_i(&h).await;
    let t0 = Instant::now();
    r.send(TMsg::Binary(Bytes::from(vec![7u8; MAX_MSG]))).await.unwrap();
    assert_eq!(next(&mut r, Duration::from_secs(5)).await, close(4412, "slow"));
    // 最初内核收下数据、i 确认第一个窗口算进展，之后连着 1 秒没有；每 0.1 秒看一次
    let took = t0.elapsed();
    assert!(took >= write && took < write * 2, "{took:?} 才 4412");
    let e = wait_ev(&h, "relay_close", &v.rid, |e| e.get("role").is_none()).await;
    assert_eq!(e["why"], "slow", "{e}");
    // r 回关闭帧（tungstenite 下一次读的时候才发出去）、读到 Hub 关连接：r 这条正常走完关闭握手，不和下面查孤儿
    // 赶在一起（Hub 发的 FIN 在等 r 的延迟确认时，发送队列里也是 1）
    assert_eq!(next(&mut r, Duration::from_secs(5)).await, Got::Eof);
    // macOS 上没有 /proc，查不了 Hub 的端口上有没有孤儿；i 直接收到 RST 这一点照样要查
    #[cfg(not(target_os = "linux"))]
    {
        let MaybeTlsStream::Plain(tcp) = i.get_ref() else { unreachable!() };
        let t = Instant::now();
        let err = loop {
            if let Some(e) = tcp.take_error().unwrap() {
                break e;
            }
            assert!(t.elapsed() < Duration::from_secs(2), "4412 时读得慢的那一边应直接收到 RST，不再写关闭帧干等");
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert_eq!(err.raw_os_error(), Some(libc::ECONNRESET), "{err}");
    }
    #[cfg(target_os = "linux")]
    {
        let MaybeTlsStream::Plain(tcp) = i.get_ref() else { unreachable!() };
        let t = Instant::now();
        let err = loop {
            if let Some(e) = tcp.take_error().unwrap() {
                break e;
            }
            assert!(t.elapsed() < Duration::from_secs(2), "4412 时读得慢的那一边应直接收到 RST，不再写关闭帧干等");
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert_eq!(err.raw_os_error(), Some(libc::ECONNRESET), "{err}");
        // i 那条 RST 掉就没了；r 那条 Hub 发的 FIN 可能还在等 r 的确认（发送队列里是 1），稍等一下。攥着数据的孤儿
        // 靠零窗口探测能活几分钟，1 秒内不会自己没
        let t = Instant::now();
        while !crate::sock::stuck(h.addr.port()).is_empty() && t.elapsed() < Duration::from_secs(1) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let left = crate::sock::stuck(h.addr.port());
        assert!(left.is_empty(), "Hub 的端口上留下了孤儿：{left:#?}");
    }
    drop(i);
}

/// 转发还在推进（i 一直在读、写有进展）时空闲计时不到点，写完以后从写完那一刻重新算空闲，写完的
/// 这条计进 `msgs_ri` / `bytes_ri`。`idle` 1.5 秒，i 每 200 毫秒读一次（约 20 KB/s），r 转一条 65535 字节：
/// Hub 这边写要两秒多。原来 i 自己的任务在 1.5 秒时按「最后一条数据消息」到点：两边 4411（r 在 1.5 秒收到）、
/// 正在写的那条被丢下不计数（`msgs_ri` 是 0），剩下的多的话 i 还会被截断。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idle_waits_for_forward_in_flight() {
    use tokio::io::AsyncReadExt;
    let (write, idle) = (Duration::from_secs(1), Duration::from_millis(1500));
    let h = start_small(Cfg { write, idle, ..Cfg::default() }).await;
    let (v, mut i, mut r) = pair_slow_i(&h).await;
    let t0 = Instant::now();
    r.send(TMsg::Binary(Bytes::from(vec![7u8; MAX_MSG]))).await.unwrap();
    let rr = tokio::spawn(async move { (next(&mut r, Duration::from_secs(15)).await, t0.elapsed()) });
    let want = 4 + MAX_MSG;
    let (mut got, mut buf) = (Vec::new(), vec![0u8; crate::testutil::slow_read(4 << 10)]);
    while got.len() < want {
        let n = tokio::time::timeout(Duration::from_secs(3), i.get_mut().read(&mut buf)).await.expect("3 秒读不到").unwrap();
        assert!(n > 0, "读到 {} 字节时被断开", got.len());
        got.extend_from_slice(&buf[..n]);
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let read_all = t0.elapsed();
    assert!(got[..4] == [0x82, 126, 0xff, 0xff] && got[4..want].iter().all(|&b| b == 7), "帧不对");
    let (rgot, r_at) = rr.await.unwrap();
    eprintln!("i {read_all:?} 读完整条；r {r_at:?} 收到 {rgot:?}");
    assert_eq!(rgot, close(4411, "idle"));
    // 原来 r 在 `idle`（1.5 秒）时就收到 4411；现在要等转发写完（两秒多）再过 `idle`
    assert!(r_at > idle * 2, "r {r_at:?} 就收到 4411：转发还在写的时候空闲计时到点了");
    assert!(read_all > idle, "{read_all:?} 就读完了：读得不够慢，转发没跨过 idle");
    let e = wait_ev(&h, "relay_close", &v.rid, |e| e.get("role").is_none()).await;
    assert_eq!((e["why"].as_str(), e["msgs_ri"].as_u64(), e["bytes_ri"].as_u64()), (Some("idle"), Some(1), Some(MAX_MSG as u64)), "{e}");
}

/// 写到一半被截断的那一条不计。i 一个字节都不读，r 转一条 65535 字节过来，
/// Hub 写到一半卡着（写超时是默认的 10 秒，还没到）：
/// - 这时 i 走了（直接断 TCP）：这一对按 4410 结束，r 收到 4410，写到一半的那条不计（`msgs_ri`、`bytes_ri` 都是 0）；
/// - 这时停机（`Relay::shutdown`）：两边 1001，那条也不计。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cut_forward_is_not_counted() {
    let h = start_small(Cfg::default()).await;
    let big = || TMsg::Binary(Bytes::from(vec![7u8; MAX_MSG]));
    let (v, i, mut r) = pair_slow_i(&h).await;
    r.send(big()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    #[cfg(target_os = "macos")]
    forward_stuck(&h, &i).await;
    drop(i);
    assert_eq!(next(&mut r, Duration::from_secs(5)).await, close(4410, "peer"));
    let e = wait_ev(&h, "relay_close", &v.rid, |e| e.get("role").is_none()).await;
    assert_eq!((e["why"].as_str(), e["msgs_ri"].as_u64(), e["bytes_ri"].as_u64()), (Some("peer"), Some(0), Some(0)), "{e}");

    let (v, _i, mut r) = pair_slow_i(&h).await;
    r.send(big()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    #[cfg(target_os = "macos")]
    forward_stuck(&h, &_i).await;
    tokio::join!(h.relay.shutdown(Duration::from_secs(3)), async {
        assert_eq!(next(&mut r, Duration::from_secs(5)).await, close(1001, "shutdown"));
    });
    let e = wait_ev(&h, "relay_close", &v.rid, |e| e.get("role").is_none()).await;
    assert_eq!((e["why"].as_str(), e["msgs_ri"].as_u64(), e["bytes_ri"].as_u64()), (Some("shutdown"), Some(0), Some(0)), "{e}");
}

/// 等待中写 ping 卡住（对方灌 ping、一个字节都不读，pong 占满写缓冲和内核缓冲）时照样看等待
/// 到点：响应方 1.5 秒没等到发起方就结束，`why` 是 nopeer（这时 ping 还卡着，按半开 RST、不写 4408；
/// 断开方式也要断言：`relay_close` 在 `serve` 关连接之前就记了，还要核对 `drop(c)` 之前 `serve` 已经退出、
/// Linux 上收到 RST，不然把这支改回写 4408 也要再卡 10 秒才退出，只看事件抓不到）。原来在 tick 里直接 await 写 ping
/// （最多 `ping`，这里 1 秒）：1 秒时发的 ping 卡到 2 秒才超时，按写失败记成 closed，等待到点晚了半秒，配对事件也一样没人看。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stuck_ping_does_not_delay_wait_deadline() {
    let (resp_wait, ping) = (Duration::from_millis(1500), Duration::from_secs(1));
    let h = start_small(Cfg { resp_wait, ping, ..Cfg::default() }).await;
    let v = rv();
    let t0 = Instant::now();
    let mut c = up_small(&h, &v.qr()).await;
    #[cfg(target_os = "linux")]
    let (hub_port, me_port) = {
        let MaybeTlsStream::Plain(tcp) = c.get_ref() else { unreachable!() };
        (h.addr.port(), tcp.local_addr().unwrap().port())
    };
    let mut frame = vec![0x89u8, 0x80 | 125, 0, 0, 0, 0];
    frame.extend_from_slice(&[b'p'; 125]);
    let wrote = tokio::io::AsyncWriteExt::write_all(c.get_mut(), &frame.repeat(8 << 10)).await;
    let e = wait_ev(&h, "relay_close", &v.rid, |e| e["role"] == "r").await;
    let took = t0.elapsed();
    assert_eq!(e["why"], "nopeer", "{e}");
    assert!(took < resp_wait + Duration::from_millis(400), "{took:?} 才结束：等待到点被卡着的 ping 耽误了");
    // 客户端还拿着 `c`（不读也不关）：`serve` 应直接 RST 退出，而不是卡在写 4408 的 10 秒写超时上
    let close_t0 = Instant::now();
    while !h.relay.st.lock().unwrap().live.is_empty() && close_t0.elapsed() < Duration::from_secs(1) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(h.relay.st.lock().unwrap().live.is_empty(), "relay_close 之后 {:?} 连接还没退出：走成了写 4408 等写超时", close_t0.elapsed());
    #[cfg(target_os = "linux")]
    {
        let MaybeTlsStream::Plain(tcp) = c.get_ref() else { unreachable!() };
        let mut err = wrote.err().and_then(|e| e.raw_os_error());
        let rst_t0 = Instant::now();
        while (err.is_none() || crate::sock::queues(hub_port, me_port).is_some()) && rst_t0.elapsed() < Duration::from_secs(1) {
            if err.is_none() {
                err = tcp.take_error().unwrap().and_then(|e| e.raw_os_error());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(err, Some(libc::ECONNRESET), "客户端没看到 RST");
        assert_eq!(crate::sock::queues(hub_port, me_port), None, "Hub 这头的 socket 还在");
    }
    #[cfg(not(target_os = "linux"))]
    let _ = wrote;
    drop(c);
}

/// 等待中的连接灌 ping、一个字节都不读（pong 占满写缓冲和内核），
/// 写 ping 超时也是半开：Hub 每次都 RST（`kill_now`），不进 linger。监听和线上一样（`crate::listen`），客户端接收
/// 缓冲 4 KiB；两种配置各 3 条：
/// - 写 ping 的超时（300 毫秒）短于间隔（600 毫秒）：每次都是写超时先到，原来这条路只按断开记、进 linger，10 秒后
///   linger 到点才 RST；
/// - 线上的比例（写超时等于间隔）：写超时和下一个 tick 几乎同时到期，原来要看谁先，实测 7 次里 2 次走了 linger。
///
/// 断言：3 秒内 Hub 这头的 socket 没了，客户端看到 ECONNRESET。
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn waiting_pong_backlog_gets_rst() {
    let ping = Duration::from_millis(600);
    let mut frame = vec![0x89u8, 0x80 | 125, 0, 0, 0, 0];
    frame.extend_from_slice(&[b'p'; 125]);
    let flood = frame.repeat(8 << 10);
    for (what, cfg) in [
        ("写 ping 超时短于间隔", Cfg { ping, ping_write: Duration::from_millis(300), ..Cfg::default() }),
        ("写 ping 超时等于间隔", Cfg { ping, ..Cfg::default() }),
    ] {
        let h = start_on(crate::listen("127.0.0.1:0").await.unwrap(), cfg).await;
        let mut runs = Vec::new();
        for _ in 0..3 {
            let v = rv();
            let mut c = up_rcv(&h, &v.qi(), 4096).await;
            let (flood, hub) = (flood.clone(), h.addr.port());
            runs.push(tokio::spawn(async move {
                let t0 = Instant::now();
                let MaybeTlsStream::Plain(tcp) = c.get_ref() else { unreachable!() };
                let me = tcp.local_addr().unwrap().port();
                // 绕过 tungstenite 直接写原始帧（掩码 0）；Hub 一直在读（pong 只留最新的一个），很快写完
                let wrote = tokio::time::timeout(Duration::from_secs(2), tokio::io::AsyncWriteExt::write_all(c.get_mut(), &flood)).await;
                let MaybeTlsStream::Plain(tcp) = c.get_ref() else { unreachable!() };
                let mut err = match wrote {
                    Ok(Err(e)) => Some(e),
                    _ => None,
                };
                while t0.elapsed() < Duration::from_secs(3) {
                    if err.is_none() {
                        err = tcp.take_error().unwrap();
                    }
                    if err.is_some() && crate::sock::queues(hub, me).is_none() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                let left = crate::sock::queues(hub, me);
                (v.rid, t0.elapsed(), err.and_then(|e| e.raw_os_error()), left, c)
            }));
        }
        for r in runs {
            let (rid, took, err, left, _c) = r.await.unwrap();
            eprintln!("{what}：{took:?}，客户端 {err:?}，Hub 这头 {left:?}");
            assert_eq!(err, Some(libc::ECONNRESET), "{what}：灌 ping 不读的等待中连接 {took:?} 内没收到 RST（Hub 这头 {left:?}）");
            assert!(left.is_none(), "{what}：Hub 这头的 socket 还在（{left:?}）：进了 linger");
            let e = wait_ev(&h, "relay_close", &rid, |e| e["role"] == "i").await;
            assert_eq!(e["why"], "closed", "{e}");
        }
    }
}

/// 回归：`forward` 给自己写 `paired` 卡住时，这一对先结束了（对方走了，`p.end`）、
/// 或者自己被踢了，都不能取消自己的 `sent`：`paired` 没写出去，对方的 `forward` 不该往这边转二进制消息（它的转发写是
/// `biased`，先看 `sent`）。`427925d` 的写法在这两种情况下也走到 `me.sent.cancel()`。
///
/// 白盒看 `sent`，不看收不收得到对方那一条：发起方等配对时灌 ping、一个字节都不读（同 `waiting_pong_backlog_gets_rst`），
/// Hub 回的 pong 塞满写缓冲，配上以后给它写 `paired` 一定卡在 flush 上，`p.end` 或者被踢一定先到，结果不看调度。
/// `member/hubtests.rs` 的 `revoke_kicks_relay_stuck_on_paired` 抓不到这个回退，跟窗口长短无关：那里 n1 的写缓冲是满的，
/// 就算 `sent` 被错误地取消了，对方那一条也卡在同一个 flush 上，这一对结束时被丢掉，n1 永远收不到。
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pair_end_or_kick_before_paired_keeps_sent() {
    let mut frame = vec![0x89u8, 0x80 | 125, 0, 0, 0, 0];
    frame.extend_from_slice(&[b'p'; 125]);
    let flood = frame.repeat(8 << 10);
    for kicked in [false, true] {
        let what = if kicked { "发起方被踢" } else { "响应方关掉连接" };
        let kick = CancellationToken::new();
        let h = start_with(crate::listen("127.0.0.1:0").await.unwrap(), Cfg::default(), kicked.then(|| kick.clone())).await;
        let v = rv();
        let mut i = up_rcv(&h, &v.qi(), 4096).await;
        // 绕过 tungstenite 直接写原始 ping 帧（掩码 0）：等配对时 Hub 一直在读（pong 只留最新的一个），很快写完
        tokio::time::timeout(Duration::from_secs(3), tokio::io::AsyncWriteExt::write_all(i.get_mut(), &flood))
            .await
            .expect("灌 ping 3 秒没写完")
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut r = up(&h, &v.qr()).await;
        assert_eq!(next(&mut r, Duration::from_secs(5)).await, Got::Text(PAIRED.into()), "{what}");
        let rid = lower_hex::<16>(&v.rid).unwrap();
        let pair = match h.relay.st.lock().unwrap().slots.get(&(Space::LegacyToken, rid)) {
            Some(Slot::Paired { pair, .. }) => pair.clone(),
            _ => panic!("{what}：r 收到 paired 了，这一对应该登记着"),
        };
        // 前提：r 的 `paired` 写完了，给 i 写的卡在写缓冲上
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(pair.r.sent.is_cancelled(), "{what}：r 的 paired 应该写完了");
        assert!(!pair.i.sent.is_cancelled(), "{what}：给 i 写的 paired 应该卡住（灌 ping 没把写缓冲塞满）");
        if kicked {
            kick.cancel();
        } else {
            r.send(TMsg::Close(None)).await.unwrap();
        }
        let t0 = Instant::now();
        while !pair.end.is_cancelled() {
            assert!(t0.elapsed() < Duration::from_secs(2), "{what}：2 秒内这一对没结束");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // 等 i 的任务从写 `paired` 的 `select!` 里出来（原来的写法就在这之后取消 `sent`）
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!pair.i.sent.is_cancelled(), "{what}：给 i 的 paired 没写出去，不该取消 i.sent（i.sent cancelled = true）");
        let e = wait_ev(&h, "relay_close", &v.rid, |e| e.get("role").is_none()).await;
        assert_eq!(e["why"], if kicked { "revoked" } else { "peer" }, "{what}：{e}");
        if kicked {
            assert_eq!(next(&mut r, Duration::from_secs(2)).await, close(4410, "peer"), "{what}");
        }
        drop((i, r));
    }
}

/// 响应方灌 ping、一个字节都不读。线上的比例：`resp_wait` = 2 × `ping`，
/// 写 ping 的超时等于间隔（这里 600 毫秒 / 1.2 秒）。第一个 ping 卡住以后，等待到点和写 ping 超时几乎同时到期，等待到点
/// 在 `biased` 里排在前面。原来走 4408 nopeer、写关闭帧（排在塞满的 pong 后面），再卡满一个 `ws::WRITE_TIMEOUT`
/// （10 秒）才 RST：测试里量到 11.2 秒，线上约 20 秒。现在等待到点时 ping 还没写出去也当半开，不写关闭帧：
/// 约一个 `resp_wait` 就 RST，不进 linger，`why` 还是 nopeer。3 条一起跑。
///
/// 对照：不灌 ping、也不读的响应方，ping 写进了内核、只是没等到 pong（网络慢的正常客户端也是这样），照旧收到 4408。
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn waiting_resp_pong_backlog_gets_rst() {
    let ping = Duration::from_millis(600);
    let resp_wait = ping * 2;
    let mut frame = vec![0x89u8, 0x80 | 125, 0, 0, 0, 0];
    frame.extend_from_slice(&[b'p'; 125]);
    let flood = frame.repeat(8 << 10);
    let h = start_on(crate::listen("127.0.0.1:0").await.unwrap(), Cfg { ping, resp_wait, ..Cfg::default() }).await;
    assert_eq!(h.relay.cfg.ping_write.min(h.relay.cfg.ping), ping, "写 ping 的超时应等于间隔（线上的比例）");
    let hub = h.addr.port();
    // 原来要再卡一个写超时（10 秒）：等到 resp_wait 之后 3 秒就分得清
    let window = resp_wait + Duration::from_secs(3);
    let mut runs = Vec::new();
    for _ in 0..3 {
        let v = rv();
        // 从拨号之前算：Hub 的等待从升级以后才开始，不会早于 t0 + resp_wait 到点
        let t0 = Instant::now();
        let mut c = up_rcv(&h, &v.qr(), 4096).await;
        let flood = flood.clone();
        runs.push(tokio::spawn(async move {
            let MaybeTlsStream::Plain(tcp) = c.get_ref() else { unreachable!() };
            let me = tcp.local_addr().unwrap().port();
            // 绕过 tungstenite 直接写原始帧（掩码 0）；Hub 一直在读（pong 只留最新的一个），很快写完
            let wrote = tokio::time::timeout(Duration::from_secs(2), tokio::io::AsyncWriteExt::write_all(c.get_mut(), &flood)).await;
            let MaybeTlsStream::Plain(tcp) = c.get_ref() else { unreachable!() };
            let mut err = match wrote {
                Ok(Err(e)) => Some(e),
                _ => None,
            };
            while t0.elapsed() < window {
                if err.is_none() {
                    err = tcp.take_error().unwrap();
                }
                if err.is_some() && crate::sock::queues(hub, me).is_none() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let left = crate::sock::queues(hub, me);
            (v.rid, t0.elapsed(), err.and_then(|e| e.raw_os_error()), left, c)
        }));
    }
    // 对照：不灌也不读，等到点以后才读
    let quiet = rv();
    let tq = Instant::now();
    let mut q = up_rcv(&h, &quiet.qr(), 4096).await;
    for r in runs {
        let (rid, took, err, left, _c) = r.await.unwrap();
        eprintln!("响应方灌 ping 不读：{took:?}，客户端 {err:?}，Hub 这头 {left:?}");
        assert_eq!(err, Some(libc::ECONNRESET), "{took:?} 内没收到 RST（Hub 这头 {left:?}）：等待到点以后又去写关闭帧了");
        assert!(left.is_none(), "Hub 这头的 socket 还在（{left:?}）");
        assert!(took >= resp_wait - Duration::from_millis(50), "{took:?} 就断了，比等待到点（{resp_wait:?}）还早");
        assert!(took < resp_wait + Duration::from_millis(1500), "{took:?} 才 RST：不是约一个 resp_wait（{resp_wait:?}）");
        let e = wait_ev(&h, "relay_close", &rid, |e| e["role"] == "r").await;
        assert_eq!(e["why"], "nopeer", "{e}");
    }
    tokio::time::sleep((resp_wait + Duration::from_millis(300)).saturating_sub(tq.elapsed())).await;
    assert_eq!(next(&mut q, Duration::from_secs(3)).await, close(4408, "nopeer"), "ping 写出去了、没等到 pong 的应照常 4408");
    let e = wait_ev(&h, "relay_close", &quiet.rid, |e| e["role"] == "r").await;
    assert_eq!(e["why"], "nopeer", "{e}");
}

/// 墓碑到期后 rid 又能用；满了淘汰最老的。
#[tokio::test]
async fn tombs_on_the_wire() {
    let tomb = Duration::from_millis(800);
    let h = start(Cfg { tomb, max_tombs: 3, ..Cfg::default() }).await;
    let (v, i, mut r) = pair_up(&h).await;
    drop(i);
    assert_eq!(next(&mut r, Duration::from_secs(5)).await, close(4410, "peer"));
    let t0 = Instant::now();
    let mut c = up(&h, &v.qr()).await;
    assert_eq!(next(&mut c, Duration::from_secs(2)).await, close(4409, "busy"));
    tokio::time::sleep((tomb + Duration::from_millis(200)).saturating_sub(t0.elapsed())).await;
    let mut c = up(&h, &v.qi()).await;
    assert_eq!(next(&mut c, Duration::from_millis(300)).await, Got::Timeout, "墓碑到期之后同一个 rid 应能再等");
    drop(c);
    // 再留 4 个墓碑（发起方配对前发数据 → early）：上限 3，最老的被淘汰
    let mut vs = Vec::new();
    for _ in 0..4 {
        let x = rv();
        let mut c = up(&h, &x.qi()).await;
        c.send(TMsg::Binary(Bytes::from_static(b"x"))).await.unwrap();
        assert_eq!(next(&mut c, Duration::from_secs(2)).await, close(4400, "early"));
        vs.push(x);
    }
    assert_eq!(h.relay.st.lock().unwrap().tombs.len(), 3);
    let mut c = up(&h, &vs[0].qi()).await;
    assert_eq!(next(&mut c, Duration::from_millis(300)).await, Got::Timeout, "被淘汰的墓碑");
    let mut c = up(&h, &vs[1].qi()).await;
    assert_eq!(next(&mut c, Duration::from_secs(2)).await, close(4409, "busy"));
}

/// 文本消息不校验 UTF-8：不是合法 UTF-8 的文本 tungstenite 交上来的是错误（`bad_utf8`），
/// 照样按文本处理——配对后发的一边 1003、另一边 4410；配对前 4400 early。
#[tokio::test]
async fn invalid_utf8_text_is_text() {
    use tokio_tungstenite::tungstenite::protocol::frame::Frame;
    use tokio_tungstenite::tungstenite::protocol::frame::coding::{Data, OpCode};
    let bad = || TMsg::Frame(Frame::message(Bytes::from_static(b"ok\xff\xfe"), OpCode::Data(Data::Text), true));
    let h = start(Cfg::default()).await;
    let (v, mut i, mut r) = pair_up(&h).await;
    r.send(bad()).await.unwrap();
    assert!(matches!(next(&mut r, Duration::from_secs(5)).await, Got::Close(1003, _)), "配对后无效 UTF-8 的文本应 1003");
    assert_eq!(next(&mut i, Duration::from_secs(5)).await, close(4410, "peer"));
    let e = wait_ev(&h, "relay_close", &v.rid, |e| e.get("role").is_none()).await;
    assert_eq!(e["why"], "peer");
    // 配对前：发起方、先到的响应方都一样
    for q in [rv().qi(), rv().qr()] {
        let mut c = up(&h, &q).await;
        c.send(bad()).await.unwrap();
        assert_eq!(next(&mut c, Duration::from_secs(2)).await, close(4400, "early"), "{q}");
    }
}

/// pa-hub 自己的总连接数上限：满了 503，走了一条就让出来。
#[tokio::test]
async fn total_conns_cap() {
    let h = start(Cfg { max_conns: 3, ..Cfg::default() }).await;
    let mut cs = Vec::new();
    for k in 0..3 {
        cs.push(dial(&h, &rv().qr(), Some(&format!("192.0.2.{k}"))).await.unwrap());
    }
    assert_eq!(dial(&h, &rv().qr(), Some("192.0.2.9")).await.err(), Some(503));
    drop(cs.pop());
    let t0 = Instant::now();
    while dial(&h, &rv().qr(), Some("192.0.2.9")).await.is_err() {
        assert!(t0.elapsed() < Duration::from_secs(5), "走了一条之后应让出名额");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// 来源按 IPv4-mapped 当 IPv4 计、IPv6 按 /64；配对了就让出来。
#[tokio::test]
async fn per_source() {
    let h = start(Cfg { max_per_src: 2, ..Cfg::default() }).await;
    let a = rv();
    let _c1 = dial(&h, &a.qi(), Some("198.51.100.7")).await.unwrap();
    let _c2 = dial(&h, &rv().qr(), Some("::ffff:198.51.100.7")).await.unwrap();
    assert_eq!(dial(&h, &rv().qi(), Some("198.51.100.7")).await.err(), Some(503));
    assert_eq!(dial(&h, &rv().qi(), Some("::ffff:198.51.100.7")).await.err(), Some(503));
    assert!(dial(&h, &rv().qi(), Some("198.51.100.8")).await.is_ok());
    let _v6 = dial(&h, &rv().qi(), Some("2001:db8:1:2::1")).await.unwrap();
    let _v6b = dial(&h, &rv().qi(), Some("2001:db8:1:2::2")).await.unwrap();
    assert_eq!(dial(&h, &rv().qi(), Some("2001:db8:1:2:ffff::3")).await.err(), Some(503));
    assert!(dial(&h, &rv().qi(), Some("2001:db8:1:3::1")).await.is_ok());
    // a 的发起方配对（响应方从别的来源来）：让出一个
    let mut r = dial(&h, &a.qr(), Some("203.0.113.1")).await.unwrap();
    assert_eq!(next(&mut r, Duration::from_secs(5)).await, Got::Text(PAIRED.into()));
    assert!(dial(&h, &rv().qi(), Some("198.51.100.7")).await.is_ok());
}

/// 配对、转发、文本 1003 / 超长 1009 与另一边 4410、配对后再来 busy、先到的响应方 j 不对 badj。
#[tokio::test]
async fn pair_and_close_codes() {
    let h = start(Cfg::default()).await;
    let (v, mut i, mut r) = pair_up(&h).await;
    i.send(TMsg::Binary(Bytes::from(vec![1u8; MAX_MSG]))).await.unwrap();
    assert_eq!(next(&mut r, Duration::from_secs(5)).await, Got::Bin(vec![1u8; MAX_MSG]));
    r.send(TMsg::Binary(Bytes::from_static(b"yo"))).await.unwrap();
    assert_eq!(next(&mut i, Duration::from_secs(5)).await, Got::Bin(b"yo".to_vec()));
    let mut c = up(&h, &v.qr()).await;
    assert_eq!(next(&mut c, Duration::from_secs(2)).await, close(4409, "busy"));
    r.send(TMsg::Text("x".into())).await.unwrap();
    assert!(matches!(next(&mut r, Duration::from_secs(5)).await, Got::Close(1003, _)));
    assert_eq!(next(&mut i, Duration::from_secs(5)).await, close(4410, "peer"));
    let e = wait_ev(&h, "relay_close", &v.rid, |e| e.get("role").is_none()).await;
    assert_eq!(e["why"], "peer");
    assert_eq!((e["bytes_ir"].as_u64(), e["bytes_ri"].as_u64()), (Some(MAX_MSG as u64), Some(2)));

    let (_, mut i, mut r) = pair_up(&h).await;
    i.send(TMsg::Binary(Bytes::from(vec![0u8; MAX_MSG + 1]))).await.unwrap();
    assert!(matches!(next(&mut i, Duration::from_secs(5)).await, Got::Close(1009, _)));
    assert_eq!(next(&mut r, Duration::from_secs(5)).await, close(4410, "peer"));

    let x = rv();
    let mut bad = up(&h, &format!("r={}&role=r&j={}", x.rid, rv().j)).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut good = up(&h, &x.qr()).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut i = up(&h, &x.qi()).await;
    assert_eq!(next(&mut i, Duration::from_secs(5)).await, Got::Text(PAIRED.into()));
    assert_eq!(next(&mut good, Duration::from_secs(5)).await, Got::Text(PAIRED.into()));
    assert_eq!(next(&mut bad, Duration::from_secs(5)).await, close(4403, "badj"));
}

/// `Space` 隔离回归：两个不同网络（`Space::Net(g1)` vs `Space::Net(g2)`）同时使用完全相同的 `rid` 与 `j`/`jh`，
/// 各自独立配对、独立转发，且一方关闭留下的墓碑不影响另一方。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_spaces_isolate_same_rid() {
    let events = std::env::temp_dir().join(format!("pa-hub-relay-spaces-{}.jsonl", crate::ws::rand_hex(8)));
    let relay = Relay::new(Events::open(events.to_str().unwrap()).unwrap(), Cfg::default());
    let g1 = crate::space::NetGenesis([0x11; 32]);
    let g2 = crate::space::NetGenesis([0x22; 32]);
    let r = relay.clone();
    let app = Router::new().route(
        "/relay",
        get(
            move |Extension(ing): Extension<crate::Ingress>,
                  RawQuery(q): RawQuery,
                  ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>| {
                let r = r.clone();
                async move {
                    let q = q.as_deref().unwrap_or("");
                    let space = match crate::query_get(q, "sp").as_deref() {
                        Some("1") => Space::Net(g1),
                        Some("2") => Space::Net(g2),
                        _ => Space::LegacyToken,
                    };
                    let req = parse_req(q).unwrap();
                    let grant = Grant {
                        space,
                        fpr: pa_e2e::Fpr(match space {
                            Space::Net(g) => g.0,
                            Space::LegacyToken => [0x33; 32],
                        }),
                        kind: pa_e2e::Kind::Node,
                        cid: "n".into(),
                        kick: CancellationToken::new(),
                        sig: Arc::new(Mutex::new(crate::link::Bucket::new())),
                        sig_bytes: Arc::new(Semaphore::new(member::FPR_SIG_BYTES)),
                        roster_mode: false,
                    };
                    r.handle_as(req, ing.peer.ip(), "cf", ws, ing.ctl.clone(), Some(grant))
                }
            },
        ),
    );
    let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let tasks = tokio_util::task::TaskTracker::new();
    let pools = crate::linger_pools(&crate::linger::Pool::authed(), &crate::LOCAL, &tasks);
    tokio::spawn(crate::run_http(ln, app, CancellationToken::new(), None, crate::LOCAL, pools, tasks));
    let h = Hub { addr, relay, events };

    let v = rv();
    let mut i1 = up(&h, &format!("{}&sp=1", v.qi())).await;
    let mut i2 = up(&h, &format!("{}&sp=2", v.qi())).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut r1 = up(&h, &format!("{}&sp=1", v.qr())).await;
    let mut r2 = up(&h, &format!("{}&sp=2", v.qr())).await;
    assert_eq!(next(&mut i1, Duration::from_secs(5)).await, Got::Text(PAIRED.into()));
    assert_eq!(next(&mut r1, Duration::from_secs(5)).await, Got::Text(PAIRED.into()));
    assert_eq!(next(&mut i2, Duration::from_secs(5)).await, Got::Text(PAIRED.into()));
    assert_eq!(next(&mut r2, Duration::from_secs(5)).await, Got::Text(PAIRED.into()));

    i1.send(TMsg::Binary(Bytes::from_static(b"net1"))).await.unwrap();
    i2.send(TMsg::Binary(Bytes::from_static(b"net2"))).await.unwrap();
    assert_eq!(next(&mut r1, Duration::from_secs(5)).await, Got::Bin(b"net1".to_vec()));
    assert_eq!(next(&mut r2, Duration::from_secs(5)).await, Got::Bin(b"net2".to_vec()));

    // net1 关闭留下墓碑后，net2 照常收发，且 LegacyToken 空间用同一 rid 也不撞墓碑
    drop(i1);
    assert_eq!(next(&mut r1, Duration::from_secs(5)).await, close(4410, "peer"));
    r2.send(TMsg::Binary(Bytes::from_static(b"still-up"))).await.unwrap();
    assert_eq!(next(&mut i2, Duration::from_secs(5)).await, Got::Bin(b"still-up".to_vec()));
    let mut leg = up(&h, &v.qi()).await;
    assert_eq!(next(&mut leg, Duration::from_millis(200)).await, Got::Timeout, "net1 墓碑不应拦截 LegacyToken 同 rid");
}

/// `/relay` 独立 500ms `kick`：对端完全不读（发送缓冲写满）时成员被吊销，约 500ms 内硬断而不是拖满 10s 写超时。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_kick_reaps_deaf_peer_within_500ms() {
    let kick = CancellationToken::new();
    let h = start_with(crate::listen("127.0.0.1:0").await.unwrap(), Cfg::default(), Some(kick.clone())).await;
    crate::testutil::squeeze_peers(h.addr);
    let (v, i, mut r) = pair_slow_i(&h).await;
    // r 灌一条大消息把 i 的写缓冲塞满（i 完全不读）
    r.send(TMsg::Binary(Bytes::from(vec![0x5Au8; MAX_MSG]))).await.unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    // macOS 上不这样的话，整条 65 KB 都让 i 的内核收下了：关闭帧一下就写得出去，测不到写不动的时候也断得掉
    #[cfg(target_os = "macos")]
    forward_stuck(&h, &i).await;
    let t0 = Instant::now();
    kick.cancel();
    assert_eq!(next(&mut r, Duration::from_secs(3)).await, close(4410, "peer"));
    drop(r); // 正常对端 r 已收到 4410 并关闭，仅剩聋掉不读的 i 待 500ms reap 收尾
    while !h.relay.st.lock().unwrap().live.is_empty() {
        assert!(t0.elapsed() < Duration::from_secs(2), "kick 超过 2 秒仍未收掉聋掉的 /relay 连接");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let took = t0.elapsed();
    assert!(took < Duration::from_secs(2), "kick 收尾耗时 {took:?}，不应拖到 10s 写超时");
    let e = wait_ev(&h, "relay_close", &v.rid, |e| e.get("role").is_none()).await;
    assert_eq!(e["why"], "revoked", "{e}");
    drop(i);
}

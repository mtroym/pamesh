use super::*;
use pa_proto::bounded::{Short, exact, parse_json_object as parse, trunc};
#[derive(serde::Deserialize, Debug)]
struct F {
    t: Option<String>,
}

#[test]
fn parse_objects_only() {
    assert_eq!(parse::<F>(br#"{"t":"x"}"#).unwrap().t.as_deref(), Some("x"));
    assert_eq!(parse::<F>(b" \r\n\t{\"t\":\"x\"} \n").unwrap().t.as_deref(), Some("x"));
    // 数组会被 serde 按位置当成结构体，必须先挡掉
    for b in [&br#"["x"]"#[..], b"null", b"1", b"\"x\"", b"true", b"", b"  "] {
        assert!(parse::<F>(b).is_err(), "{:?}", String::from_utf8_lossy(b));
    }
    assert!(parse::<F>(br#"{"t":1}"#).unwrap_err().starts_with("bad json: "));
}

#[derive(serde::Deserialize)]
struct S {
    a: Option<Short<4>>,
}

/// 限长字段：截到 N 字节（字符边界），记下截没截；不是字符串照样解不开；转义的照样解。
#[test]
fn short_fields() {
    let a = |j: &str| parse::<S>(j.as_bytes()).map(|s| s.a);
    assert_eq!(a(r#"{"a":"abcd"}"#).unwrap(), Some(Short { s: "abcd".into(), cut: false }));
    assert_eq!(a(r#"{"a":"abcde"}"#).unwrap(), Some(Short { s: "abcd".into(), cut: true }));
    assert_eq!(a(r#"{"a":"\u0061bcdef"}"#).unwrap().unwrap().s, "abcd");
    assert_eq!(a(r#"{"a":"中文"}"#).unwrap(), Some(Short { s: "中".into(), cut: true }));
    assert_eq!(a(r#"{"a":"中文"}"#).unwrap().unwrap().s, trunc("中文", 4));
    assert_eq!(a(r#"{"a":null}"#).unwrap(), None);
    assert_eq!(a(r#"{}"#).unwrap(), None);
    for bad in [r#"{"a":1}"#, r#"{"a":true}"#, r#"{"a":["x"]}"#, r#"{"a":{"x":1}}"#] {
        assert!(a(bad).is_err(), "{bad}");
    }
    assert_eq!(exact(&a(r#"{"a":"ab"}"#).unwrap()), Some("ab"));
    assert_eq!(exact(&a(r#"{"a":"abcde"}"#).unwrap()), None);
}

#[test]
fn log_err_truncates_and_redacts() {
    let big = format!("invalid type: string \"{}?k=SECRET{}\"", "a".repeat(100), "b".repeat(60000));
    let e = log_err(&big);
    assert!(e.len() <= 200, "{}", e.len());
    assert!(!e.contains("SECRET") && e.contains("k=***"), "{e}");
    assert_eq!(log_err("short"), "short");
}

// —— 关闭握手的两个分支：真的 WebSocket，经 `run_http`（`Sock`、`Linger`、按进度算的写超时都在） ——

use crate::sock::{Ctl, How};
use tokio_tungstenite::tungstenite::Message as TMsg;

type Client = tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>;

/// 一条 WebSocket 服务端这头的 `Wire`、读端、`Ctl`。
type Served = (Arc<Wire>, SplitStream<WebSocket>, Ctl);

/// 只有一个 `/t` 的服务：升级成 WebSocket（写缓冲上限 `out`）以后，把服务端这头从通道交出来。
fn ws_app(out: usize) -> (axum::Router, tokio::sync::mpsc::UnboundedReceiver<Served>) {
    use axum::extract::Extension;
    let (tx, got) = tokio::sync::mpsc::unbounded_channel();
    let app = axum::Router::new().route(
        "/t",
        axum::routing::get(move |Extension(ing): Extension<crate::Ingress>, ws: WebSocketUpgrade| {
            let tx = tx.clone();
            async move {
                limits(ws, 1 << 20, out).on_upgrade(move |socket| async move {
                    let (sink, stream) = socket.split();
                    let _ = tx.send((Arc::new(Wire::new(sink, ing.ctl.clone())), stream, ing.ctl));
                })
            }
        }),
    );
    (app, got)
}

/// 连上一条 WebSocket：服务端这头的 `Wire`、读端、`Ctl` 交给测试（升级后的回调什么都不做），客户端接收缓冲设成
/// `rcvbuf`。监听的收发缓冲设小（8 KiB）：对方不读时，写到一半的帧很快就留在 tungstenite 的写缓冲里。
///
/// macOS 上 `rcvbuf` 要靠 `squeeze_peers` 才算数，不然对方不读也先收下三百多 KB，下面的大帧一下就写完了。发送缓冲别改大：
/// 有的用例关连接以后还要对方读全（见 `squeeze_peers`）。
async fn ws_pair(rcvbuf: u32) -> (Arc<Wire>, SplitStream<WebSocket>, Ctl, Client) {
    let (app, mut got) = ws_app(256 << 10);
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_send_buffer_size(8 << 10).unwrap();
    sock.set_recv_buffer_size(8 << 10).unwrap();
    sock.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let ln = sock.listen(16).unwrap();
    let addr = ln.local_addr().unwrap();
    crate::testutil::squeeze_peers(addr);
    let tasks = tokio_util::task::TaskTracker::new();
    let pools = crate::linger_pools(&crate::linger::Pool::authed(), &crate::LOCAL, &tasks);
    tokio::spawn(crate::run_http(ln, app, CancellationToken::new(), None, crate::LOCAL, pools, tasks));
    let c = tokio::net::TcpSocket::new_v4().unwrap();
    c.set_recv_buffer_size(rcvbuf).unwrap();
    let tcp = c.connect(addr).await.unwrap();
    let (client, _) = tokio_tungstenite::client_async(format!("ws://{addr}/t"), tcp).await.unwrap();
    let (wire, stream, ctl) = tokio::time::timeout(Duration::from_secs(5), got.recv()).await.unwrap().unwrap();
    (wire, stream, ctl, client)
}

/// 对方发完关闭帧就不读了，回给它的关闭帧（排在写到一半的一帧后面）连着 `WRITE_TIMEOUT` 写不出去：
/// `ack_close` 定成中止，关 socket 时直接 RST、不 linger（去掉这个 abort 的变异原来没有测试抓得到）。
///
/// 时间从最后一次进展算起（`testutil::SinceProgress`），不从开始等算起。macOS 的内核有时过约 5 秒再替不读的对方多收几个字节，
/// 写超时从那时重新计时，从开始等算起就要 15–16 秒。这里客户端读完握手才开始写大帧，很少碰上（同时连 400 条，一条没有），
/// 但不能当成没有；写满以后再读一次，条条都有。`SinceProgress` 只在调 `elapsed` 时看一眼，所以要边等边调。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ack_close_aborts_when_reply_stalls() {
    let (wire, mut rx, ctl, mut c) = ws_pair(2048).await;
    // 写一帧大的、对方不读：写到一半卡住，300 毫秒没进展就放弃，剩下的留在 tungstenite 的写缓冲里
    let big = Message::Binary(Bytes::from(vec![7u8; 128 << 10]));
    assert_eq!(wire.send(big, Duration::from_millis(300)).await, Err(SendErr::Timeout));
    c.send(TMsg::Close(None)).await.unwrap();
    let mut idle = crate::testutil::SinceProgress::new(c.get_ref());
    let read = read_msg(&mut rx, &wire, Duration::from_secs(30), 1 << 20);
    tokio::pin!(read);
    let r = loop {
        tokio::select! {
            r = &mut read => break r,
            _ = tokio::time::sleep(Duration::from_millis(20)) => idle.elapsed(),
        };
    };
    let took = idle.elapsed();
    let Err(e) = r else { panic!("应读到关闭帧") };
    assert_eq!((e.code(), e.text()), (1005, ReadErr::Closed(1005, String::new()).text()));
    assert_eq!(ctl.how(), How::Abort, "回给对方的关闭帧 {took:?} 写不出去，应定成中止");
    assert!(took >= WRITE_TIMEOUT - Duration::from_millis(500) && took < WRITE_TIMEOUT + Duration::from_secs(3), "{took:?}");
    drop(c);
}

/// 对方的关闭帧读端已经交给了 tungstenite、还没走到 `ack_close`，这时推送任务来写：写失败是因为
/// 在关，不是对方不读，不能定成中止（原来 `abort` 了，回给对方的关闭帧和 FIN 换成了 RST）。之后 `ack_close` 照常走完，
/// 对方收到回给它的关闭帧。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn write_racing_peer_close_does_not_abort() {
    let (wire, mut rx, ctl, mut c) = ws_pair(64 << 10).await;
    c.send(TMsg::Close(None)).await.unwrap();
    match tokio::time::timeout(Duration::from_secs(5), rx.next()).await {
        Ok(Some(Ok(Message::Close(_)))) => {}
        other => panic!("应先读到关闭帧：{other:?}"),
    }
    let r = wire.write(&serde_json::json!({"t": "msg"})).await;
    assert_eq!(r, Err("closed".to_string()));
    // 调用方写失败以后照例 `abort`：关闭握手已经开始，不起作用
    wire.abort();
    assert_ne!(ctl.how(), How::Abort, "在关的时候写失败不该定成中止");
    assert!(!wire.kill.is_cancelled());
    wire.ack_close().await;
    assert_ne!(ctl.how(), How::Abort);
    match tokio::time::timeout(Duration::from_secs(5), c.next()).await {
        Ok(Some(Ok(TMsg::Close(_)))) => {}
        other => panic!("对方应收到回给它的关闭帧：{other:?}"),
    }
}

/// 写关闭帧按进度算。对方很慢、但一直在读（接收缓冲 2 KiB，每 100
/// 毫秒读一小块），关闭帧前面堆着约 100 KB（写缓冲里没写完的一帧）：八秒左右才轮到关闭帧，照样写出去，
/// 对方读完积压、读到关闭码。改回「总共 5 秒」的话 5 秒时关闭帧还没写进去，硬断（RST），对方看不到关闭码。
///
/// 一次读多少按量出来的定：大帧写不动时，两边内核里攒着的（Hub 的发送队列加自己的接收队列）
/// 量一下，剩在 tungstenite 写缓冲里的分 80 次读完，关闭帧约在 8 秒时写进内核，不随内核的缓冲大小变。原来固定每次
/// 1 KB：内核攒得多一些，关闭帧就早一些，余量看内核。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn close_frame_waits_behind_backlog_while_peer_reads() {
    use tokio::io::AsyncReadExt;
    const BACKLOG: usize = 100 << 10;
    let (wire, rx, _ctl, mut c) = ws_pair(2048).await;
    // 写一帧大的、对方还没开始读：300 毫秒没进展就放弃，剩下的留在 tungstenite 的写缓冲里
    let big = Message::Binary(Bytes::from(vec![7u8; BACKLOG]));
    assert_eq!(wire.send(big, Duration::from_millis(300)).await, Err(SendErr::Timeout));
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let chunk = {
        let (me, hub) = (c.get_ref().local_addr().unwrap().port(), c.get_ref().peer_addr().unwrap().port());
        let (tx, _) = crate::sock::queues(hub, me).expect("Hub 这头的连接");
        let (_, rx) = crate::sock::queues(me, hub).expect("客户端这头的连接");
        eprintln!("大帧写不动时内核里攒着：Hub 发送队列 {tx}、客户端接收队列 {rx}");
        ((10 + BACKLOG).saturating_sub(tx + rx) / 80).max(256)
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let chunk = 1024;
    let reader = tokio::spawn(async move {
        let (mut got, mut buf) = (Vec::new(), vec![0u8; chunk]);
        loop {
            match tokio::time::timeout(Duration::from_secs(15), c.get_mut().read(&mut buf)).await {
                Ok(Ok(0)) => return Ok(got),
                Ok(Ok(n)) => got.extend_from_slice(&buf[..n]),
                Ok(Err(e)) => return Err((got.len(), e)),
                Err(_) => return Err((got.len(), std::io::Error::other("15 秒读不到"))),
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    let t0 = TInstant::now();
    wire.close(1000, "bye").await;
    let sent = t0.elapsed();
    // 两半都丢掉：等关闭回复的 5 秒过了，socket 跟着丢（linger 等对方读完内核里剩下的）
    drop((wire, rx));
    let got = reader.await.unwrap().unwrap_or_else(|(n, e)| panic!("读了 {n} 字节时出错（{:?}）：{e}", t0.elapsed()));
    eprintln!("关闭帧前面堆着 {BACKLOG} 字节、每次读 {chunk}：{sent:?} 写出关闭帧，对方 {:?} 读完", t0.elapsed());
    // 大帧（帧头 10 字节）后面跟着关闭帧：0x88、长度 5、1000、"bye"
    let close = [0x88u8, 5, 0x03, 0xe8, b'b', b'y', b'e'];
    assert!(
        got.len() == 10 + BACKLOG + close.len() && got.ends_with(&close),
        "对方没读到关闭码：读了 {} 字节，结尾 {:?}",
        got.len(),
        &got[got.len().saturating_sub(8)..]
    );
    assert!(sent > Duration::from_secs(5), "{sent:?} 就写出了关闭帧：读得不够慢，测不出「总共 5 秒」");
}

/// `Wire` 控制帧优写：推送任务连续写大帧（`write_owned`）时，控制帧（`write`）先于还没轮到的大帧写出，不被饿死。
///
/// 推送的总量远超两头内核装得下的，客户端先不读，等推送卡在某一条上（它拿着写锁），再依次排上控制帧、另一条大帧、控制帧，
/// 然后才读：两个控制帧都要紧跟在卡住的那条后面。
///
/// - 先卡住再排：不能靠睡一会儿再发控制帧，那时大帧可能已经写完，没有东西可以插队；
/// - 排两个控制帧、中间夹一条大帧：写锁先来先得，只看一个控制帧排第几，去掉推送的让步（`wait_for_ctl`）也照过。后到的控制帧
///   越过先到的大帧，靠的只能是让步。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn control_frame_priority_overtakes_bulk_writes() {
    /// 一共推多少条，每条 4 KiB 多：约 1.6 MB，内核装不下。
    const BULK: usize = 400;
    let (wire, _rx, ctl, mut c) = ws_pair(64 << 10).await;
    let msg = |tag: &str| serde_json::json!({"t": tag, "pad": "x".repeat(4096)});
    let done = Arc::new(AtomicUsize::new(0));
    let bulk = {
        let (wire, done, payload) = (wire.clone(), done.clone(), msg("msg"));
        tokio::spawn(async move {
            for _ in 0..BULK {
                wire.write_owned(&payload, 4200).await.unwrap();
                done.fetch_add(1, Ordering::SeqCst);
            }
        })
    };
    // 推送真的卡住了：最近一次写被内核挡着，而且连着 300 毫秒一个字节都没有进展
    let t0 = TInstant::now();
    let (mut seen, mut since) = (ctl.progress(), TInstant::now());
    while !ctl.blocked() || since.elapsed() < Duration::from_millis(300) {
        assert!(t0.elapsed() < Duration::from_secs(10), "推送一直没卡住（写完了 {} 条）", done.load(Ordering::SeqCst));
        tokio::time::sleep(Duration::from_millis(10)).await;
        let now = ctl.progress();
        if now.since(&seen) {
            since = TInstant::now();
        }
        seen = now;
    }
    let stuck = done.load(Ordering::SeqCst);
    assert!(stuck < BULK, "{BULK} 条大帧全写完了，没有东西可以插队");
    // 各轮询一次就按这个先后排上了：控制帧 1 登记并排队等写锁，大帧来了要让步，控制帧 2 再登记
    let (pong1, pong2, late) = (serde_json::json!({"t": "pong", "seq": 1}), serde_json::json!({"t": "pong", "seq": 2}), msg("late"));
    let (first, bulk2, second) = (wire.write(&pong1), wire.write_owned(&late, 4200), wire.write(&pong2));
    tokio::pin!(first, bulk2, second);
    let waiters = || wire.ctl_waiters.load(Ordering::SeqCst);
    assert_eq!(waiters(), 0);
    assert!(futures_util::poll!(first.as_mut()).is_pending(), "写锁应该在卡住的那条大帧手里");
    assert_eq!(waiters(), 1, "控制帧 1 没登记上");
    assert!(futures_util::poll!(bulk2.as_mut()).is_pending());
    assert!(futures_util::poll!(second.as_mut()).is_pending());
    assert_eq!(waiters(), 2, "控制帧 2 没登记上");
    assert!(since.elapsed() < WRITE_TIMEOUT / 4, "卡住以后 {:?} 才开始读，离写超时太近", since.elapsed());
    let read = async {
        let mut order = Vec::new();
        while order.len() < BULK + 3 {
            match tokio::time::timeout(Duration::from_secs(5), c.next()).await.expect("5 秒读不到下一条") {
                Some(Ok(TMsg::Text(t))) => {
                    let v: serde_json::Value = serde_json::from_str(&t).unwrap();
                    order.push((v["t"].as_str().unwrap().to_owned(), v["seq"].as_i64()));
                }
                other => panic!("读了 {} 条以后：{other:?}", order.len()),
            }
        }
        order
    };
    let (r1, r2, r3, order) = tokio::join!(first, bulk2, second, read);
    assert_eq!((r1, r2, r3), (Ok(()), Ok(()), Ok(())));
    bulk.await.unwrap();
    let at = |t: &str, seq: Option<i64>| order.iter().position(|x| x.0 == t && x.1 == seq).expect("少收了一条");
    let (p1, p2, late) = (at("pong", Some(1)), at("pong", Some(2)), at("late", None));
    assert!(p1 < BULK, "控制帧排在全部 {BULK} 条大推送之后（位置 {p1}），未生效优写");
    assert!(p1 < late && p2 < late, "控制帧（位置 {p1}、{p2}）没有越过先排上的大帧（位置 {late}），未生效优写");
    // 位置从 0 数：前面是写完的 `stuck` 条和卡住的那一条
    assert_eq!((p1, p2), (stuck + 1, stuck + 2), "控制帧没有紧跟在卡住的那条大帧后面，未生效优写");
}

// —— 刚刷完，写缓冲又满了 ——

use std::pin::Pin;
use std::task::{Context, Poll, Waker};

/// 服务端那头的 socket，收不收由测试定。真的 TCP 做不到：什么时候正好收满，看内核。
struct Gate {
    io: tokio::io::DuplexStream,
    ctl: Arc<GateCtl>,
}

#[derive(Default)]
struct GateCtl {
    /// 一个字节都不收，和内核发送缓冲满了一样
    shut: AtomicBool,
    writer: futures_util::task::AtomicWaker,
    /// tungstenite 下一次刷到底（写缓冲已经空了）时跑一次，这时写的一方还拿着和读端共用的锁
    on_flush: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl GateCtl {
    fn open(&self) {
        self.shut.store(false, Ordering::SeqCst);
        self.writer.wake();
    }
}

impl tokio::io::AsyncRead for Gate {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for Gate {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        self.ctl.writer.register(cx.waker());
        if self.ctl.shut.load(Ordering::SeqCst) {
            return Poll::Pending;
        }
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let f = self.ctl.on_flush.lock().unwrap().take();
        if let Some(f) = f {
            f();
        }
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// 替读端读的 waker。读端等着和写端共用的锁（`split` 的 `BiLock`）时留下它，写的一方一放锁就调 `wake`，就在写的一方自己的
/// 线程里、它往下走之前。
struct ReadOnUnlock {
    rx: std::sync::Mutex<SplitStream<WebSocket>>,
    pong_stuck: AtomicBool,
}

impl std::task::Wake for ReadOnUnlock {
    fn wake(self: Arc<Self>) {
        let cx = &mut Context::from_waker(Waker::noop());
        let mut rx = self.rx.lock().unwrap();
        // 先读到 ping；再读一次，tungstenite 才把回它的 pong 放进写缓冲，socket 不收，就留在那里
        let ping = matches!(rx.poll_next_unpin(cx), Poll::Ready(Some(Ok(Message::Ping(_)))));
        self.pong_stuck.store(ping && rx.poll_next_unpin(cx).is_pending(), Ordering::SeqCst);
    }
}

/// `send` 刚刷完、还没放进消息，读端就排进一个 pong，写缓冲放不下这条了：等写得出去再放，对方照样收到。当成断开（`Closed`）的话，
/// Relay 的一边只是读得慢，另一边就收到 4410。
///
/// 这一刻在两次拿锁之间，靠两个线程碰运气撞不准，所以摆出来：写端刷到底、锁还没放，socket 从这时起不收，读端来排队等锁；写端
/// 一放锁，读端马上读到对方的 ping（`ReadOnUnlock`）。WebSocket、`split`、`Wire` 都是真的，只有底下的 socket 是 `Gate`。
/// 依赖的库哪天换了放锁或者刷的做法，摆不成了，下面「没有排上」「没有正好卡住」两句会挂，不会白过。
#[tokio::test]
async fn send_retries_when_pong_fills_buffer_after_flush() {
    /// 写缓冲上限。消息整帧 `OUT - 60` 字节，自己放得下，再加一个 pong（内容 100 字节，整帧 102）就放不下。
    const OUT: usize = 1024;
    let (app, mut got) = ws_app(OUT);
    let (c, io) = tokio::io::duplex(64 << 10);
    let gate = Arc::new(GateCtl::default());
    let ing = crate::Ingress { direct: false, peer: "192.0.2.1:1".parse().unwrap(), ctl: Ctl::default() };
    let pools = crate::linger_pools(&crate::linger::Pool::authed(), &crate::LOCAL, &tokio_util::task::TaskTracker::new());
    let io = Gate { io, ctl: gate.clone() };
    tokio::spawn(crate::server::serve_conn(io, ing, app, CancellationToken::new(), crate::LOCAL, pools));
    let (mut c, _) = tokio_tungstenite::client_async("ws://example.com/t", c).await.unwrap();
    let (wire, rx, _ctl) = tokio::time::timeout(Duration::from_secs(5), got.recv()).await.unwrap().unwrap();
    let (ping, body) = (Bytes::from(vec![b'p'; 100]), Bytes::from(vec![7u8; OUT - 64]));
    c.send(TMsg::Ping(ping.clone())).await.unwrap();

    let reader = Arc::new(ReadOnUnlock { rx: std::sync::Mutex::new(rx), pong_stuck: AtomicBool::new(false) });
    let (g, r) = (gate.clone(), reader.clone());
    *gate.on_flush.lock().unwrap() = Some(Box::new(move || {
        g.shut.store(true, Ordering::SeqCst);
        let w = Waker::from(r.clone());
        let queued = r.rx.lock().unwrap().poll_next_unpin(&mut Context::from_waker(&w)).is_pending();
        assert!(queued, "读端没有排上：刷的时候锁应该在写端手里");
    }));

    let send = wire.send(Message::Binary(body.clone()), Duration::from_secs(5));
    tokio::pin!(send);
    let first = futures_util::poll!(send.as_mut());
    assert!(reader.pong_stuck.load(Ordering::SeqCst), "pong 没有正好卡住在刷完以后，这次什么都没测到");
    assert!(first.is_pending(), "写缓冲一时放不下，应该等着再放：{first:?}");
    gate.open();
    assert_eq!(send.await, Ok(()), "写得出去了，应该接着放进去");
    for want in [TMsg::Pong(ping), TMsg::Binary(body)] {
        let m = tokio::time::timeout(Duration::from_secs(5), c.next()).await.expect("5 秒读不到").unwrap().unwrap();
        assert_eq!(m, want);
    }
}

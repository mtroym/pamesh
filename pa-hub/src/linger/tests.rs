use super::*;
use crate::sock::Sock;
use std::time::Instant;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpSocket, TcpStream};

/// 测试用的池子：持令牌的和没令牌的各 `cap` 个、每个来源不限，按 `lim` 等。每个测试自己一份，不和别的测试抢。
fn pools(cap: usize, lim: Lim) -> Pools {
    Pools { authed: Pool::new(cap, cap, lim), plain: Pool::new(cap, cap, lim), tasks: TaskTracker::new() }
}

/// 建一对连接：服务端那头包成 `Sock` 再包成 `Linger`（和 `serve_conn` 一样）。
async fn pair_on(ln: &TcpListener, rcvbuf: Option<u32>, pools: &Pools) -> (Linger<Sock>, Ctl, TcpStream) {
    let sock = TcpSocket::new_v4().unwrap();
    if let Some(n) = rcvbuf {
        sock.set_recv_buffer_size(n).unwrap();
    }
    let c = sock.connect(ln.local_addr().unwrap()).await.unwrap();
    let (s, _) = ln.accept().await.unwrap();
    let s = Sock::new(s);
    let ctl = s.ctl().clone();
    (Linger::new(s, ctl.clone(), pools.clone()), ctl, c)
}

/// 等发送队列清空（回环上的延迟确认最多几十毫秒）。
async fn settle(ctl: &Ctl) {
    let t = Instant::now();
    while ctl.outq().is_some_and(|n| n > 0) && t.elapsed() < Duration::from_secs(2) {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// 服务端丢掉连接之后：客户端还能不能把 4 MiB 写完（写不完说明收到了 RST）、多久读到 EOF。
/// 丢之前客户端先写一点、服务端不读：接收缓冲里有没读的数据，直接关 socket 一定是 RST。
async fn after_drop(armed: bool, pools: &Pools) -> (bool, Vec<u8>, Duration) {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (mut l, ctl, mut c) = pair_on(&ln, None, pools).await;
    c.write_all(b"unread").await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    l.write_all(b"bye").await.unwrap();
    // 没打开开关时测的是「发送队列空、照常直接关」：等 bye 被确认（不然发送队列不空，会去 linger）
    settle(&ctl).await;
    if armed {
        ctl.graceful();
    }
    drop(l);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let t = Instant::now();
    let wrote = c.write_all(&vec![7u8; 4 << 20]).await.is_ok();
    let mut got = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), c.read_to_end(&mut got)).await;
    (wrote, got, t.elapsed())
}

/// hyper 发完 `Connection: close` 的响应自己先关一次写，再把连接丢给 linger：对方仍要收全、读到 EOF，不是 RST。
#[tokio::test]
async fn dropped_after_shutdown_still_ends_with_eof() {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = pools(64, AUTHED_LIM);
    for i in 0..50 {
        let (mut l, _, mut c) = pair_on(&ln, None, &p).await;
        l.write_all(b"bye").await.unwrap();
        l.shutdown().await.unwrap();
        drop(l);
        let mut got = Vec::new();
        let r = tokio::time::timeout(Duration::from_secs(3), c.read_to_end(&mut got)).await.unwrap();
        assert!(r.is_ok() && got == b"bye", "第 {i} 次：{r:?}，收到 {got:?}");
    }
}

#[tokio::test]
async fn linger_semantics() {
    let p = pools(4, AUTHED_LIM);
    // 打开：对方能写完、读到我们之前写的内容，而且很快读到 EOF（先发了 FIN，不是等到点）
    let (wrote, got, took) = after_drop(true, &p).await;
    assert!(wrote, "打开开关后对方应能写完");
    assert_eq!(got, b"bye");
    assert!(took < Duration::from_secs(2), "应很快读到 EOF，实际 {took:?}");

    // 没打开：照常直接关（有没读的数据，对方的大写操作会失败）
    let (wrote, _, _) = after_drop(false, &p).await;
    assert!(!wrote, "没打开开关应直接关");

    // 名额用完：打开了也直接关（这个测试自己的池子，名额是确定的）
    let (wrote, _, _) = after_drop(true, &pools(0, AUTHED_LIM)).await;
    assert!(!wrote, "名额满了应直接关");
    // 第一种情况的 linger 任务在对方关掉之后就结束、归还名额（单测里的连接没出示令牌，用的是没令牌的池子）
    let t = Instant::now();
    while p.authed.available() + p.plain.available() < 8 {
        assert!(t.elapsed() < Duration::from_secs(3), "linger 任务没还名额");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// 池子：总数和每个来源都有上限，名额跟着 `Slot` 走（按来源限额）。
#[test]
fn pool_caps() {
    let p = Pool::new(3, 2, AUTHED_LIM);
    let a = p.enter(1).unwrap();
    let _b = p.enter(1).unwrap();
    assert!(p.enter(1).is_none(), "一个来源最多 2 个");
    let c = p.enter(2).unwrap();
    assert!(p.enter(3).is_none(), "总共最多 3 个");
    drop(a);
    // 还了一个：来源 1 又能占一个（还占着 1 个，上限 2），之后又满了
    let a = p.enter(1).expect("还了一个，来源 1 应又能占");
    assert!(p.enter(3).is_none() && p.enter(1).is_none(), "又满了");
    drop((a, c));
    assert_eq!(p.available(), 2);
    assert!(p.enter(1).is_some(), "来源 1 只剩 _b 占着");
    // 线上的数（内存预算按它算）
    assert_eq!((AUTHED_SLOTS, AUTHED_PER_SOURCE, PLAIN_PER_SOURCE), (52, 16, 2));
    assert_eq!(AUTHED_LIM, Lim { stall: Duration::from_secs(10), max: Duration::from_secs(60) });
    assert_eq!(PLAIN_LIM.max, Duration::from_secs(5));
}

/// 连上、服务端把内核缓冲写满（客户端接收缓冲很小），按 `how` 定关法、丢掉；客户端每 `read` 读一次（None = 一个字节
/// 都不读）。返回客户端多久收到 RST（10 秒内没收到是 None）、一共读到多少字节、服务端端口上留下的孤儿。
#[cfg(target_os = "linux")]
async fn stuck_case(how: How, p: &Pools, read: Option<Duration>) -> (Option<Duration>, usize, Vec<String>) {
    let ln = crate::listen("127.0.0.1:0").await.unwrap();
    let port = ln.local_addr().unwrap().port();
    let (mut l, ctl, mut c) = pair_on(&ln, Some(4096), p).await;
    let big = vec![7u8; 1 << 20];
    let _ = tokio::time::timeout(Duration::from_millis(500), l.write_all(&big)).await;
    assert!(ctl.outq().is_some_and(|n| n > 16 << 10), "发送队列应是满的：{:?}", ctl.outq());
    match how {
        How::Abort => ctl.abort(),
        How::Graceful => ctl.graceful(),
        How::Plain => {}
    }
    let t = Instant::now();
    drop(l);
    let (mut rst, mut got, mut buf) = (None, 0, [0u8; 512]);
    while t.elapsed() < Duration::from_secs(10) {
        if let Ok(Some(e)) = c.take_error() {
            assert_eq!(e.raw_os_error(), Some(libc::ECONNRESET), "{e}");
            rst = Some(t.elapsed());
            break;
        }
        if let Some(every) = read {
            match tokio::time::timeout(Duration::from_millis(20), c.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => got += n,
                Ok(Err(e)) => {
                    assert_eq!(e.raw_os_error(), Some(libc::ECONNRESET), "{e}");
                    rst = Some(t.elapsed());
                    break;
                }
                Err(_) => {}
            }
            tokio::time::sleep(every).await;
        } else {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    (rst, got, crate::sock::stuck(port))
}

/// 对方不读、发送队列满着（零窗口）的连接，不管怎么关都不能留下攥着
/// 发送缓冲的孤儿（FIN_WAIT1 / LAST_ACK，靠零窗口探测能活约 5.5 分钟），对方要收到 RST：
/// - 中止（写超时之类）：马上 RST，不 linger；
/// - 发了关闭帧（graceful）、或者没人管过但发送队列不空：linger，连续 `stall` 没进展再 RST；
/// - 一直在读、但读得太慢：有进展就接着等，到 `max` 也 RST（总时长有上限）；
/// - linger 名额满了：不等，马上 RST。
///
/// 池子和时限是这个测试自己的（stall 2 秒、max 4 秒；在 Linux 6.x loopback 下留出 SWS 窗口更新余量，且 4 秒内
/// `512 B / 100 ms` 仅读约 20 KiB，仍保证撞上 `max` 而非排空发送队列），不和并行的别的测试抢名额，结果是确定的。
/// 改回不设 `SO_LINGER 0` 的话，FIN 排在数据后面发不出去，客户端什么都收不到，服务端端口上留着 FIN_WAIT1。
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stuck_peer_gets_rst() {
    let lim = Lim { stall: Duration::from_secs(2), max: Duration::from_secs(4) };
    let p = pools(8, lim);
    let none = pools(0, lim);
    let slow = Some(Duration::from_millis(100));
    let (abort, graceful, plain, trickle, full) = tokio::join!(
        stuck_case(How::Abort, &p, None),
        stuck_case(How::Graceful, &p, None),
        stuck_case(How::Plain, &p, None),
        stuck_case(How::Graceful, &p, slow),
        stuck_case(How::Graceful, &none, None),
    );
    let ms = |n| Duration::from_millis(n);
    for (name, (rst, _, left), lo, hi) in [
        ("中止", abort, 0, 500),
        ("关闭帧之后对方不读：stall 到点", graceful, 2000, 2600),
        ("没人管过、发送队列不空：stall 到点", plain, 2000, 2600),
        ("一直在读但太慢：max 到点", trickle.clone(), 4000, 4600),
        ("linger 名额满", full, 0, 500),
    ] {
        assert!(rst.is_some_and(|d| d >= ms(lo) && d < ms(hi)), "{name}：对方 {rst:?} 收到 RST，应在 {lo}–{hi} 毫秒");
        assert!(left.is_empty(), "{name}：留下了孤儿 {left:#?}");
    }
    assert!(trickle.1 > 4096, "读得慢的那条一直在读：{} 字节", trickle.1);
    assert_eq!(p.authed.available() + p.plain.available(), 16, "linger 结束后名额都还了");
}

/// 慢但一直在读的对方，linger 等它读完（按进度，原来总共 5 秒就 RST）。时限是线上的
/// （`AUTHED_LIM`），读完、收到 EOF，不收 RST。
///
/// 读速按实测的排队量定：linger 开始时 Hub 的发送队列加对方的接收队列一共 `total` 字节，每 250
/// 毫秒读 `total / 40`，读完约 10 秒，不管内核（`tcp_wmem`、版本）让发送队列攒了多少。原来是固定的 4 KB/s：Linux
/// 5.15 上发送队列 38912 字节、10.5 秒读完；队列只有 20 KB 的内核上不到 5 秒就读完，测不出东西。离 5 秒和 60 秒的
/// 总时长都远；每次读之间只隔 250 毫秒，按进度的 `stall`（10 秒）也碰不到。
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_reader_drains_whole_queue() {
    const READS: usize = 40;
    let p = pools(2, AUTHED_LIM);
    let ln = crate::listen("127.0.0.1:0").await.unwrap();
    let (mut l, ctl, mut c) = pair_on(&ln, Some(4096), &p).await;
    let _ = tokio::time::timeout(Duration::from_millis(500), l.write_all(&vec![7u8; 1 << 20])).await;
    let queued = ctl.outq().unwrap();
    assert!(queued > 16 << 10, "发送队列应是满的：{queued}");
    let (me, hub) = (c.local_addr().unwrap().port(), ln.local_addr().unwrap().port());
    let total = queued + crate::sock::queues(me, hub).map_or(0, |(_, rx)| rx);
    let mut buf = vec![0u8; (total / READS).max(256)];
    ctl.graceful();
    let t = Instant::now();
    drop(l);
    let mut got = 0usize;
    loop {
        match tokio::time::timeout(Duration::from_secs(5), c.read(&mut buf)).await.expect("5 秒读不到") {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) => panic!("读了 {got} 字节（{:?}）时出错：{e}", t.elapsed()),
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    eprintln!("慢读者 {:?} 读完 linger 时排着的 {total} 字节（Hub 发送队列 {queued}，共读 {got}，每次 {}）", t.elapsed(), buf.len());
    assert!(got >= queued, "读到 {got} 字节，linger 开始时发送队列里有 {queued}");
    assert!(t.elapsed() > PLAIN_LIM.max, "{:?} 就读完了：读得不够慢，测不出原来 5 秒的总时限", t.elapsed());
}

/// shutdown 永远做不完的 IO（模拟直连口 TLS 的 shutdown 卡在写 rustls 攒着的记录上：对方不读），其余照转。
#[cfg(target_os = "linux")]
struct StuckShutdown<I>(I);

#[cfg(target_os = "linux")]
impl<I: AsyncRead + Unpin> AsyncRead for StuckShutdown<I> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

#[cfg(target_os = "linux")]
impl<I: AsyncWrite + Unpin> AsyncWrite for StuckShutdown<I> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

/// linger 里 shutdown 卡着的时候照样读掉对方发来的，接收方向不攒。对方往 Hub 灌 1 MiB：Hub 这头
/// 一直在读，2 秒内灌得完，Hub 这头的接收队列也是空的。原来 shutdown 做完之前不读 socket，对方灌满 Hub 的接收缓冲
/// （35–47 KB）和自己的发送缓冲就写不动了。shutdown 一直做不完：按这个测试的 `max`（2 秒）放弃，名额还回来。
/// 对方的发送缓冲在 connect 之前设成 16 KiB：不设的话 Linux 自动调大，对方自己的发送缓冲就吃得下
/// 1 MiB，Hub 不读也「灌得完」，第一条断言区分不了（变异检查里有的变异只死在第二条上）。
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stuck_shutdown_still_drains_peer() {
    let lim = Lim { stall: Duration::from_secs(2), max: Duration::from_secs(2) };
    let p = pools(2, lim);
    let ln = crate::listen("127.0.0.1:0").await.unwrap();
    let cs = TcpSocket::new_v4().unwrap();
    cs.set_send_buffer_size(16 << 10).unwrap();
    let mut c = cs.connect(ln.local_addr().unwrap()).await.unwrap();
    let (s, _) = ln.accept().await.unwrap();
    let (hub_port, me) = (ln.local_addr().unwrap().port(), c.local_addr().unwrap().port());
    let s = Sock::new(s);
    let ctl = s.ctl().clone();
    ctl.graceful();
    drop(Linger::new(StuckShutdown(s), ctl.clone(), p.clone()));
    let t = Instant::now();
    let flood = vec![1u8; 1 << 20];
    let wrote = tokio::time::timeout(Duration::from_secs(2), c.write_all(&flood)).await;
    assert!(matches!(wrote, Ok(Ok(()))), "shutdown 卡着的时候 Hub 没在读：对方 {:?} 还没灌完 1 MiB（{wrote:?}）", t.elapsed());
    tokio::time::sleep(Duration::from_millis(100)).await;
    let rx = crate::sock::queues(hub_port, me).map(|(_, rx)| rx);
    assert!(rx.is_some_and(|n| n < 8 << 10), "Hub 这头的接收队列应读空了：{rx:?}");
    let t = Instant::now();
    while p.authed.available() + p.plain.available() < 4 {
        assert!(t.elapsed() < Duration::from_secs(5), "linger 到 max 应放弃、还名额");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// TLS 的一对（和直连口一样：服务端是 `Sock` 套 rustls，攒着没发的密文最多 16 KiB），客户端接收缓冲 `rcvbuf`。
#[cfg(all(target_os = "linux", feature = "direct-tls"))]
async fn tls_pair(
    ln: &TcpListener,
    rcvbuf: u32,
) -> (tokio_rustls::server::TlsStream<Sock>, Ctl, tokio_rustls::client::TlsStream<TcpStream>) {
    let acc = crate::testutil::tls_acceptor();
    let sock = TcpSocket::new_v4().unwrap();
    sock.set_recv_buffer_size(rcvbuf).unwrap();
    let addr = ln.local_addr().unwrap();
    let (c, (s, ctl)) = tokio::join!(async { crate::testutil::tls_connect(sock.connect(addr).await.unwrap()).await }, async {
        let s = Sock::new(ln.accept().await.unwrap().0);
        let ctl = s.ctl().clone();
        let mut s = acc.accept(s).await.unwrap();
        s.get_mut().1.set_buffer_limit(Some(16 << 10));
        (s, ctl)
    });
    (s, ctl, c)
}

/// 服务端写 `want` 字节明文（写不动了就停：发送缓冲满了），按 graceful 丢掉；200 毫秒后客户端 TCP 半关（不发
/// close_notify），然后每 50 毫秒读 2 KB。返回服务端写进去多少明文、客户端读到多少、最后是不是读到了 close_notify
/// （EOF）而不是出错、服务端丢掉时 shutdown 有没有卡住（发送缓冲满着，close_notify 都写不进去）。
#[cfg(all(target_os = "linux", feature = "direct-tls"))]
async fn half_close_case(want: usize, p: &Pools) -> (usize, usize, Result<(), String>, bool) {
    let ln = crate::listen("127.0.0.1:0").await.unwrap();
    let (mut s, ctl, mut c) = tls_pair(&ln, 4096).await;
    let buf = vec![7u8; 16 << 10];
    let mut wrote = 0;
    while wrote < want {
        match tokio::time::timeout(Duration::from_millis(300), s.write(&buf[..buf.len().min(want - wrote)])).await {
            Ok(Ok(n)) => wrote += n,
            Ok(Err(e)) => panic!("服务端写出错：{e}"),
            Err(_) => break,
        }
    }
    // 写得完的那种：密文都交给内核，shutdown 马上做完（close_notify 也写得进去）
    let stuck = wrote < want || tokio::time::timeout(Duration::from_millis(300), s.flush()).await.is_err();
    ctl.graceful();
    drop(Linger::new(s, ctl.clone(), p.clone()));
    tokio::time::sleep(Duration::from_millis(200)).await;
    socket2::SockRef::from(c.get_ref().0).shutdown(std::net::Shutdown::Write).unwrap();
    let (mut got, mut b) = (0, [0u8; 2048]);
    let end = loop {
        match tokio::time::timeout(Duration::from_secs(5), c.read(&mut b)).await {
            Ok(Ok(0)) => break Ok(()),
            Ok(Ok(n)) => got += n,
            Ok(Err(e)) => break Err(e.to_string()),
            Err(_) => break Err("5 秒读不到".into()),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    (wrote, got, end, stuck)
}

/// 直连口的客户端 TCP 半关、不发 close_notify（rustls 读到 `UnexpectedEof`）以后接着读：Hub 的
/// 发送队列没清空，照样等它读完，最后它读到的是 close_notify，不是 RST。两种时刻各一条：
/// - 发送缓冲满着、shutdown 卡在写 close_notify 上的时候对方半关：在 `shutdown_draining` 里读到；
/// - shutdown 做完了（数据和 close_notify 都在内核里）对方才半关：在读循环里读到。
///
/// 原来两处都当成出错、马上放弃，发送队列不空就 RST，对方读不完。
#[cfg(all(target_os = "linux", feature = "direct-tls"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_half_close_without_close_notify_still_drains() {
    let p = pools(4, AUTHED_LIM);
    let (full, small) = tokio::join!(half_close_case(1 << 20, &p), half_close_case(24 << 10, &p));
    for (name, (wrote, got, end, stuck), want_stuck) in [("shutdown 卡着", full, true), ("shutdown 做完了", small, false)] {
        eprintln!("{name}：写进去 {wrote}，对方半关以后读到 {got}，结尾 {end:?}");
        assert_eq!(stuck, want_stuck, "{name}：没造出这种情形（写进去 {wrote}）");
        assert!(end.is_ok() && got == wrote, "{name}：对方半关以后没读完：写进去 {wrote}、读到 {got}，结尾 {end:?}");
    }
    let t = Instant::now();
    while p.authed.available() + p.plain.available() < 8 {
        assert!(t.elapsed() < Duration::from_secs(3), "linger 名额没还回来");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

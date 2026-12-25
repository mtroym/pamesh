//! 真套接字的纯协议/TCP/UDP 回归测试（零 `rtc`/`webrtc` 依赖，在 `pa-hub` 内直接跑）。
//! 依赖 `rtc-turn`、`webrtc` 和 headless Chromium 的互操作测试位于独立 crate `pa-interop-tests`。

use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::*;
use crate::events::Events;
use crate::testutil::TempDir;
use crate::turn::frame::Deframer;
use crate::turn::net::Shared;
use crate::turn::server::C;

/// 进程内开的一个 TURN。
struct Turn {
    dir: TempDir,
    stop: CancellationToken,
    tasks: TaskTracker,
    udp: SocketAddr,
    tcp: SocketAddr,
    sh: Arc<Shared>,
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

impl Turn {
    /// 监听 `ip:0`、公网 IP 是 `ip`；每个成员、全局都是 `quota` 个分配，别的参数是线上的默认值。
    fn start(ip: Ipv4Addr, quota: u32) -> Turn {
        Turn::start_with(ip, quota, crate::turn::net::NetLimits::PROD)
    }

    fn start_with(ip: Ipv4Addr, quota: u32, net_lim: crate::turn::net::NetLimits) -> Turn {
        let base = 20000 + rand::random_range(0..375u16) * 32;
        let ports = (base, base + 31);
        let core = Cfg {
            realm: REALM.into(),
            policy: Policy { public_ip: ip, ports },
            user_quota: quota,
            total_quota: quota,
            max_bps: crate::turn::MAX_BPS,
            user_bps: crate::turn::USER_BPS,
            bps_capacity: crate::turn::BPS_CAPACITY,
            max_lifetime: crate::turn::MAX_LIFETIME,
            lim: crate::turn::LIMITS,
            tcp_max: crate::turn::TCP_MAX,
            tcp_per_src: crate::turn::TCP_PER_SRC,
            nonce_life: auth::NONCE_LIFE,
            cred_max_ttl: auth::MAX_TTL,
        };
        let dir = TempDir::new("pa-hub-turn-test");
        let ev = Events::open(&dir.file("ev.jsonl")).unwrap();
        let stop = CancellationToken::new();
        let tasks = TaskTracker::new();
        let cfg = crate::turn::Config { listen: vec![SocketAddrV4::new(ip, 0)], core, secret: Secret::new(SECRET) };
        let o = crate::turn::net::open_with(cfg, &stop, &ev, &tasks, net_lim);
        assert_eq!((o.udp.len(), o.tcp.len()), (1, 1), "TURN 没开起来");
        assert_eq!(o.udp[0], o.tcp[0]);
        Turn { udp: o.udp[0], tcp: o.tcp[0], sh: o.shared.unwrap(), dir, stop, tasks }
    }

    fn cred(&self, member: &str) -> auth::Cred {
        // 留 60s 余量，避免 `Turn::start` 与 `cred()` 跨越系统时钟整秒边界时出现 `exp - server_unix == MAX_TTL + 1`
        auth::issue(&Secret::new(SECRET), member, unix_now(), auth::MAX_TTL - Duration::from_secs(60)).unwrap()
    }

    fn core<T>(&self, f: impl FnOnce(&Server) -> T) -> T {
        self.sh.with_core(f)
    }

    /// 等核心的状态满足 `f`（最多 5 秒）。
    async fn until(&self, what: &str, f: impl Fn(&Server) -> bool) {
        let end = Instant::now() + Duration::from_secs(5);
        while !self.sh.with_core(&f) {
            assert!(Instant::now() < end, "5 秒内没等到：{what}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// 停机：任务都要在 3 秒内退出，退出以后没有谁还拿着状态（套接字都关了）：监听的端口、`relays` 这几个中继端口马上能再绑。
    /// 返回事件文件里的行。
    async fn stop(self, relays: &[SocketAddr]) -> Vec<Value> {
        let Turn { dir, stop, tasks, udp, sh, .. } = self;
        stop.cancel();
        tasks.close();
        tokio::time::timeout(Duration::from_secs(3), tasks.wait()).await.expect("停机 3 秒了 TURN 的任务还没退出");
        assert_eq!(Arc::strong_count(&sh), 1, "停机以后还有任务拿着 TURN 的状态");
        drop(sh);
        std::net::UdpSocket::bind(udp).expect("停机以后 TURN 的 UDP 端口还占着");
        std::net::TcpListener::bind(udp).expect("停机以后 TURN 的 TCP 端口还占着");
        for r in relays {
            std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, r.port())).unwrap_or_else(|e| panic!("停机以后中继端口 {r} 还占着：{e}"));
        }
        std::fs::read_to_string(dir.file("ev.jsonl")).unwrap_or_default().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
    }
}

/// 事件里唯一的一行 `turn`（停机时记的增量）。
fn turn_event(ev: &[Value]) -> &Value {
    let t: Vec<&Value> = ev.iter().filter(|v| v["ev"] == "turn").collect();
    assert_eq!(t.len(), 1, "{ev:?}");
    t[0]
}

// —— 自己拼的客户端：TCP 和 UDP ——

fn cli_of(cred: auth::Cred) -> Cli {
    Cli { five: udp(1), user: cred.username, pass: cred.password, realm: REALM.into(), nonce: String::new() }
}

fn chan(n: u16) -> (u16, Vec<u8>) {
    u32a(attr::CHANNEL_NUMBER, (n as u32) << 16)
}

/// 走 TCP 的客户端：收到的字节用和服务端同一个分帧器拆。
struct TcpCli {
    s: TcpStream,
    local: SocketAddr,
    df: Deframer,
    q: VecDeque<Vec<u8>>,
    cli: Cli,
}

impl TcpCli {
    async fn connect(to: SocketAddr, cred: auth::Cred) -> TcpCli {
        TcpCli::connect_with(to, cred, None).await
    }

    /// `rcvbuf`：连接**之前**设的 `SO_RCVBUF`。连接前设才管得住握手时通告的接收窗口；显式设过以后内核也不再自动调大这条连接的
    /// 接收缓冲（Linux 记账按设的值翻倍）。
    async fn connect_with(to: SocketAddr, cred: auth::Cred, rcvbuf: Option<u32>) -> TcpCli {
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        if let Some(n) = rcvbuf {
            sock.set_recv_buffer_size(n).unwrap();
        }
        let s = sock.connect(to).await.unwrap();
        s.set_nodelay(true).unwrap();
        let local = s.local_addr().unwrap();
        TcpCli { s, local, df: Deframer::new(), q: VecDeque::new(), cli: cli_of(cred) }
    }

    /// 下一帧（最多等 5 秒）。
    async fn frame(&mut self) -> Vec<u8> {
        let mut buf = [0u8; 4096];
        loop {
            if let Some(f) = self.q.pop_front() {
                return f;
            }
            let n = tokio::time::timeout(Duration::from_secs(5), self.s.read(&mut buf)).await.expect("5 秒没收到").unwrap();
            assert!(n > 0, "连接断了");
            let q = &mut self.q;
            self.df.feed(&buf[..n], |f| q.push_back(f.to_vec())).unwrap();
        }
    }

    async fn call(&mut self, m: u16, attrs: impl Fn(&TxId) -> Vec<(u16, Vec<u8>)>) -> Resp {
        let t = txid();
        let d = build(m, &t, &attrs(&t), Some(&self.cli), true);
        self.s.write_all(&d).await.unwrap();
        loop {
            let f = self.frame().await;
            if f[0] >> 6 == 0 {
                let r = resp(&f, Some(&self.cli.key()));
                if r.txid == t {
                    return r;
                }
            }
        }
    }

    async fn ok(&mut self, m: u16, attrs: impl Fn(&TxId) -> Vec<(u16, Vec<u8>)>) -> Resp {
        let r = self.call(m, attrs).await;
        assert_eq!((r.class, r.code, r.mi), (Class::Success, None, Some(true)), "{r:?}");
        r
    }

    /// 等服务端断开（最多 3 秒），中间收到的都扔掉。
    async fn closed(&mut self) {
        let mut buf = [0u8; 4096];
        loop {
            match tokio::time::timeout(Duration::from_secs(3), self.s.read(&mut buf)).await.expect("3 秒了连接还没断") {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    }
}

/// 走 UDP 的客户端（`connect` 到服务端）。
struct UdpCli {
    s: UdpSocket,
    cli: Cli,
}

impl UdpCli {
    async fn new(to: SocketAddr, cred: auth::Cred) -> UdpCli {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        s.connect(to).await.unwrap();
        UdpCli { s, cli: cli_of(cred) }
    }

    async fn recv(&mut self) -> Vec<u8> {
        let mut b = vec![0u8; 2048];
        let n = tokio::time::timeout(Duration::from_secs(5), self.s.recv(&mut b)).await.expect("5 秒没收到").unwrap();
        b.truncate(n);
        b
    }

    async fn call(&mut self, m: u16, auth: bool, attrs: impl Fn(&TxId) -> Vec<(u16, Vec<u8>)>) -> Resp {
        let t = txid();
        let d = build(m, &t, &attrs(&t), auth.then_some(&self.cli), false);
        self.s.send(&d).await.unwrap();
        loop {
            let f = self.recv().await;
            if f[0] >> 6 == 0 {
                let r = resp(&f, Some(&self.cli.key()));
                if r.txid == t {
                    return r;
                }
            }
        }
    }

    async fn ok(&mut self, m: u16, attrs: impl Fn(&TxId) -> Vec<(u16, Vec<u8>)>) -> Resp {
        let r = self.call(m, true, attrs).await;
        assert_eq!((r.class, r.code, r.mi), (Class::Success, None, Some(true)), "{r:?}");
        r
    }

    async fn allocate(&mut self) -> SocketAddr {
        let r = self.call(method::ALLOCATE, false, |_| vec![rt(17)]).await;
        assert_eq!(r.code, Some(401));
        self.cli.nonce = String::from_utf8(r.get(attr::NONCE).unwrap().to_vec()).unwrap();
        self.ok(method::ALLOCATE, |_| vec![rt(17)]).await.addr(attr::XOR_RELAYED_ADDRESS)
    }

    async fn send_ind(&self, peer: SocketAddr, d: &[u8]) {
        let t = txid();
        let mut b = Builder::new(method::SEND, Class::Indication, &t);
        b.attr(attr::XOR_PEER_ADDRESS, &msg::encode_xor(peer, &t)).attr(attr::DATA, d);
        self.s.send(&b.finish()).await.unwrap();
    }
}

// —— 把服务端到某个 TCP 客户端的下行写堵住 ——

/// 不读的 TCP 客户端在连接前设的 `SO_RCVBUF`（Linux 记账翻倍成 8 KiB）。服务端这一侧的发送缓冲等于监听上设的 `SOCK_BUF`：Linux 上
/// 接受的连接继承，macOS 上由 `sock::inherit_send_buf` 补设（只补发送缓冲）。
///
/// Linux 上两端都锁定、不自动调大，所以内核一共只能吞下几十 KB（远端 5.15 内核实测约 40 KB），和宿主机的 `tcp_rmem` 无关。
/// macOS 上连接前设的接收缓冲不算数，连上以后又变回三百多 KB，吞下的要多得多。
const MIN_RCVBUF: u32 = 4096;

/// 往中继地址 `ra` 持续灌 1200 字节的媒体，直到 `done` 成立；返回灌了多少个包。每批 8 个、批间 5 ms，名义约 1.9 MB/s，
/// 超过每分配 625 KB/s 带宽上限的部分由服务端按 `BwUser` 丢。最多灌 5 秒、`PUMP_MAX` 个包，到时还没成立就失败，失败信息带上计数。
///
/// 为什么不灌固定的量：要塞满的是「服务端到客户端那条 TCP 两端的内核缓冲 + 服务端 32 帧的下行队列」，但灌进去的量不固定：
/// 下行队列满了服务端就丢（写端任务被饿住时，内核还没满也会丢），负载重时 UDP 路上也可能丢；内核缓冲多大还看内核版本和 sysctl。
/// 固定的量能不能塞满，只是个概率。
async fn pump_until(t: &Turn, b: &UdpCli, ra: SocketAddr, what: &str, mut done: impl FnMut(&Server) -> bool) -> u32 {
    const PUMP_MAX: u32 = 8000;
    let payload = vec![0xA5u8; 1200];
    let end = Instant::now() + Duration::from_secs(5);
    let mut sent = 0u32;
    while !t.core(&mut done) {
        if Instant::now() >= end || sent >= PUMP_MAX {
            let c = t.core(|s| {
                let n = |c| s.n.get(c);
                format!(
                    "DownPkts={} QueueFull={} BwUser={} BwGlobal={} tcp_conns={} allocs={}",
                    n(C::DownPkts),
                    n(C::QueueFull),
                    n(C::BwUser),
                    n(C::BwGlobal),
                    s.tcp_conns(),
                    s.allocs()
                )
            });
            panic!("灌了 {sent} 个包还没等到：{what}（{c}）");
        }
        for _ in 0..8 {
            b.send_ind(ra, &payload).await;
        }
        sent += 8;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    sent
}

/// 中继端口 `port` 在 1 秒内能重新绑上。分配删掉时 `Opener::close` 只取消这个端口的 `relay_loop`，套接字要等这个任务下次被调度、
/// 退出时才关，所以「状态里分配没了」和「端口能绑」之间有一小段窗口，机器忙时可能有几毫秒。
async fn rebind_within(port: u16, what: &str) {
    let end = Instant::now() + Duration::from_secs(1);
    loop {
        match std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)) {
            Ok(_) => return,
            Err(e) if Instant::now() >= end => panic!("{what}：中继端口 {port} 1 秒了还没释放：{e}"),
            Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
        }
    }
}

/// 真的 TCP 上：Binding 一个字节一个字节地写（半包）、一个没认证的 Allocate 和一个 Binding 一次写（粘包）都照常回；
/// TCP 上的分配和 UDP 上的分配互相转，发给 TCP 客户端的 ChannelData 补齐到 4 字节；超长的帧断开连接（上面的分配跟着删）；
/// 不是 TURN 的字节流（HTTP 请求）也断开。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_framing_on_a_real_stream() {
    let t = Turn::start(Ipv4Addr::LOCALHOST, 4);
    let mut a = TcpCli::connect(t.tcp, t.cred("alice")).await;
    let tx = txid();
    for b in pa_proto::stun::encode_binding_request(&tx) {
        a.s.write_all(&[b]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let r = resp(&a.frame().await, None);
    assert_eq!((r.class, r.method, r.txid, r.addr(attr::XOR_MAPPED_ADDRESS)), (Class::Success, method::BINDING, tx, a.local));
    let t1 = txid();
    let both = [build(method::ALLOCATE, &t1, &[rt(17)], None, false), pa_proto::stun::encode_binding_request(&tx).to_vec()].concat();
    a.s.write_all(&both).await.unwrap();
    let r1 = resp(&a.frame().await, None);
    assert_eq!((r1.txid, r1.code), (t1, Some(401)));
    a.cli.nonce = String::from_utf8(r1.get(attr::NONCE).unwrap().to_vec()).unwrap();
    assert_eq!(resp(&a.frame().await, None).txid, tx, "粘在后面的 Binding");
    let ra = a.ok(method::ALLOCATE, |_| vec![rt(17)]).await.addr(attr::XOR_RELAYED_ADDRESS);
    let mut b = UdpCli::new(t.udp, t.cred("bob")).await;
    let rb = b.allocate().await;
    let rbs = rb.to_string();
    let ras = ra.to_string();
    a.ok(method::CHANNEL_BIND, |t| vec![chan(0x4001), xpeer(t, &rbs)]).await;
    b.ok(method::CREATE_PERMISSION, |t| vec![xpeer(t, &ras)]).await;
    // A → B：TCP 上发补齐的 ChannelData，B 收到 Data indication
    a.s.write_all(&msg::chan_frame(0x4001, b"12345", true)).await.unwrap();
    let d = resp(&b.recv().await, None);
    assert_eq!((d.method, d.addr(attr::XOR_PEER_ADDRESS), d.get(attr::DATA)), (method::DATA, ra, Some(&b"12345"[..])));
    // B → A：Send indication；A 有到 B 的通道，收到补齐的 ChannelData
    b.send_ind(ra, b"abcde").await;
    assert_eq!(a.frame().await, [&[0x40, 0x01, 0, 5][..], b"abcde", &[0, 0, 0]].concat());
    assert_eq!(t.core(|s| (s.allocs(), s.tcp_conns())), (2, 1));
    // 超长的 ChannelData（1501 字节）：断开，A 的分配跟着删
    a.s.write_all(&[0x40, 0x01, 0x05, 0xDD]).await.unwrap();
    a.closed().await;
    t.until("TCP 断了，上面的分配删掉", |s| s.allocs() == 1 && s.tcp_conns() == 0).await;
    // HTTP 请求：断开
    let mut c = TcpStream::connect(t.tcp).await.unwrap();
    c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(3), c.read(&mut buf)).await.expect("3 秒了连接还没断");
    assert!(matches!(n, Ok(0) | Err(_)), "{n:?}");
    t.until("HTTP 的连接也断了", |s| s.tcp_conns() == 0).await;
    let ev = t.stop(&[ra, rb]).await;
    let e = turn_event(&ev);
    assert_eq!((e["frame_err"].as_u64(), e["tcp_open"].as_u64(), e["binding"].as_u64()), (Some(2), Some(2), Some(2)), "{e}");
}

/// TCP 客户端慢读、对端媒体灌满服务端发送队列（触发 `QueueFull`）时，客户端在 TCP 上发的 STUN 请求
/// （Binding / Refresh / CreatePermission）回应走独立控制队列不被丢弃，恢复慢读后全部收齐。
///
/// A 连接前设最小接收缓冲（连接后再设，握手时通告的窗口已经收不回来）；B 持续灌到写端确实堵住为止，不灌固定的量。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_slow_reader_keeps_stun_replies() {
    let t = Turn::start(Ipv4Addr::LOCALHOST, 4);
    let mut a = TcpCli::connect_with(t.tcp, t.cred("alice"), Some(MIN_RCVBUF)).await;
    let r1 = a.call(method::ALLOCATE, |_| vec![rt(17)]).await; // 不带 nonce 先拿 401：注意 TcpCli::call 带空 nonce 会拿 438
    assert!(matches!(r1.code, Some(401 | 438)));
    a.cli.nonce = String::from_utf8(r1.get(attr::NONCE).unwrap().to_vec()).unwrap();
    let ra = a.ok(method::ALLOCATE, |_| vec![rt(17)]).await.addr(attr::XOR_RELAYED_ADDRESS);

    let mut b = UdpCli::new(t.udp, t.cred("bob")).await;
    let rb = b.allocate().await;
    let rbs = rb.to_string();
    let ras = ra.to_string();
    a.ok(method::CHANNEL_BIND, |tx| vec![chan(0x4001), xpeer(tx, &rbs)]).await;
    b.ok(method::CREATE_PERMISSION, |tx| vec![xpeer(tx, &ras)]).await;

    // A 暂停读取，B 持续灌到写端确实堵住、媒体队列确实满着：交给写端的帧数（DownPkts − QueueFull）连续 200 ms 没涨，其间又因
    // 队列满被拒了 ≥ 50 帧。只看 QueueFull 不够，写端任务被饿住时内核还没满也会拒。容 1 帧的差：核心在锁里先记 DownPkts，
    // 出了锁才往队列里塞、塞不进再记 QueueFull，中间读到的会多算 1 帧。
    let mut base: Option<(u64, u64, Instant)> = None;
    pump_until(&t, &b, ra, "写端堵住、TCP 下行媒体队列打满", |s| {
        let (down, qf) = (s.n.get(C::DownPkts), s.n.get(C::QueueFull));
        let taken = down.saturating_sub(qf);
        match base {
            Some((taken0, qf0, at)) if taken <= taken0 + 1 => qf >= qf0 + 50 && at.elapsed() >= Duration::from_millis(200),
            _ => {
                base = Some((taken, qf, Instant::now()));
                false
            }
        }
    })
    .await;

    // 从这里起数 `DownPkts` 和 `QueueFull` 各涨了多少（原来先等「`DownPkts` 连续 200 ms 不涨」再记基数，
    // 中继或 UDP 任务恰好被饿 200 ms 以上时，还在路上的媒体会在记基数以后才把 `QueueFull` 加上去，就误报成控制回应被丢）。
    // 还在路上的媒体两个计数都涨（先在锁里记 `DownPkts`，出了锁塞不进队列再记 `QueueFull`），被丢的控制回应只涨
    // `QueueFull`，所以不用等媒体停下来。
    let (down0, qf0) = t.core(|s| (s.n.get(C::DownPkts), s.n.get(C::QueueFull)));

    // 队列满的时候，A 在 TCP 上连发 Binding、Refresh、CreatePermission 三个控制请求
    let tx_bind = txid();
    let tx_ref = txid();
    let tx_perm = txid();
    let reqs = [
        pa_proto::stun::encode_binding_request(&tx_bind).to_vec(),
        build(method::REFRESH, &tx_ref, &[u32a(attr::LIFETIME, 600)], Some(&a.cli), true),
        build(method::CREATE_PERMISSION, &tx_perm, &[xpeer(&tx_perm, &rbs)], Some(&a.cli), true),
    ]
    .concat();
    a.s.write_all(&reqs).await.unwrap();
    t.until("核心处理完前三个控制请求的 Binding", |s| s.n.get(C::Binding) >= 1).await;
    // 再发一个哨兵 Binding：控制回应走每条连接独立的 FIFO 队列（`TCP_CTL_QUEUE`），写端又优先取控制帧，所以
    // 哨兵的回应一到、前面三个还缺，缺的那个必然是被丢了，当场就能判。原来靠「每次 read 最多等 500 ms 读不到就算读空」
    // 判断，服务端写端任务被饿 500 ms 就会误报；现在每次 read 的上限只当兜底（卡住了要报出来，不参与判定）。
    let tx_sentinel = txid();
    a.s.write_all(&pa_proto::stun::encode_binding_request(&tx_sentinel)).await.unwrap();
    t.until("核心处理完哨兵 Binding", |s| s.n.get(C::Binding) >= 2).await;
    // 四个控制回应都已经交给写端了。控制回应走独立的控制队列（16 个的容量放得下这 4 个），`QueueFull` 涨的只能是在途的
    // 媒体，每个也都记过一次 `DownPkts`：ΔQueueFull ≤ ΔDownPkts。容 1 帧：记基数那一刻可能正好有一帧记了 `DownPkts`、
    // 还没记 `QueueFull`。控制回应要是被塞进满着的媒体队列丢掉，`QueueFull` 会多涨、`DownPkts` 不涨，不用等慢读排空就能判。
    let (down1, qf1) = t.core(|s| (s.n.get(C::DownPkts), s.n.get(C::QueueFull)));
    let (d_down, d_qf) = (down1 - down0, qf1 - qf0);
    assert!(
        d_qf <= d_down + 1,
        "媒体队列满着时，STUN 控制回应被丢了（没走独立的控制队列）：QueueFull 涨了 {d_qf}，在途媒体的 DownPkts 只涨了 {d_down}"
    );

    // A 以每次 256 字节慢读排空流，核对三个 STUN 控制回应一个都没丢
    let (mut got_bind, mut got_ref, mut got_perm, mut got_sentinel) = (false, false, false, false);
    let mut small = [0u8; 256];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while !(got_bind && got_ref && got_perm) {
        while let Some(f) = a.q.pop_front() {
            if f[0] >> 6 == 0 {
                let r = resp(&f, Some(&a.cli.key()));
                if r.txid == tx_bind {
                    assert_eq!((r.class, r.method), (Class::Success, method::BINDING));
                    got_bind = true;
                } else if r.txid == tx_ref {
                    assert_eq!((r.class, r.mi), (Class::Success, Some(true)));
                    got_ref = true;
                } else if r.txid == tx_perm {
                    assert_eq!((r.class, r.mi), (Class::Success, Some(true)));
                    got_perm = true;
                } else if r.txid == tx_sentinel {
                    assert_eq!((r.class, r.method), (Class::Success, method::BINDING));
                    got_sentinel = true;
                }
            }
        }
        if got_bind && got_ref && got_perm {
            break;
        }
        assert!(
            !got_sentinel,
            "后发的哨兵回应都收到了，前面的 STUN 控制回应却丢了（被媒体塞满丢掉了）：bind={got_bind} ref={got_ref} perm={got_perm}"
        );
        assert!(
            tokio::time::Instant::now() < deadline,
            "慢读排空 20 秒还没收齐 STUN 控制回应：bind={got_bind} ref={got_ref} perm={got_perm} 哨兵={got_sentinel}"
        );
        let n = tokio::time::timeout(Duration::from_secs(5), a.s.read(&mut small))
            .await
            .expect("兜底：慢读 5 秒一个字节都没读到（服务端写端卡住了）")
            .unwrap();
        assert!(n > 0, "TCP 连接断了");
        let q = &mut a.q;
        a.df.feed(&small[..n], |f| q.push_back(f.to_vec())).unwrap();
    }
    t.stop(&[ra, rb]).await;
}

/// TCP 客户端完全卡死不读、发送缓冲写阻塞超过 `tcp_write_timeout` 时，服务端主动以 RST 断开该连接，并回收
/// 它上面的分配和中继 UDP 端口。
///
/// 原来固定灌 250 个包，指望塞满两端内核缓冲；CI 上偶发 5 秒等不到断开。现在 A 连接前设最小接收缓冲，B 持续灌到断开为止。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_stuck_reader_times_out_and_frees_relay() {
    let lim = crate::turn::net::NetLimits { tcp_write_timeout: Duration::from_millis(250), ..crate::turn::net::NetLimits::PROD };
    let t = Turn::start_with(Ipv4Addr::LOCALHOST, 4, lim);
    let mut a = TcpCli::connect_with(t.tcp, t.cred("alice"), Some(MIN_RCVBUF)).await;
    let r1 = a.call(method::ALLOCATE, |_| vec![rt(17)]).await;
    a.cli.nonce = String::from_utf8(r1.get(attr::NONCE).unwrap().to_vec()).unwrap();
    let ra = a.ok(method::ALLOCATE, |_| vec![rt(17)]).await.addr(attr::XOR_RELAYED_ADDRESS);

    let mut b = UdpCli::new(t.udp, t.cred("bob")).await;
    let rb = b.allocate().await;
    a.ok(method::CHANNEL_BIND, |tx| vec![chan(0x4001), xpeer(tx, &rb.to_string())]).await;
    b.ok(method::CREATE_PERMISSION, |tx| vec![xpeer(tx, &ra.to_string())]).await;

    // A 完全不再读取，B 持续灌到服务端 wr.write_all 超时（250ms）、断开并回收分配为止
    let sent = pump_until(&t, &b, ra, "卡死不读的 TCP 连接超时断开并回收分配", |s| s.tcp_conns() == 0 && s.allocs() == 1).await;
    eprintln!("灌了 {sent} 个包，服务端写超时断开");
    // A 的中继 UDP 端口跟着释放，能重新绑上
    rebind_within(ra.port(), "TCP 写超时断连后").await;
    drop(a);
    t.stop(&[rb]).await;
}

/// 监听 UDP 与中继 UDP 套接字遇到小包洪泛时由无锁 `RecvGate` 按批休眠节流（计 `throttled`），不逐包抢占锁和 CPU，
/// 且节流休眠中收到停机信号立即退出。中继的闸门只对过了权限快照的包计数，所以先给洪泛来源的 IP 建权限。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_flood_triggers_recv_gate_and_stops_promptly() {
    let lim = crate::turn::net::NetLimits {
        listen_recv: stun::RecvLim { rate: 1, burst: 20, batch: 10 },
        relay_recv: stun::RecvLim { rate: 1, burst: 20, batch: 10 },
        relay_unperm_recv: crate::turn::net::RELAY_UNPERM_RECV_LIM,
        tcp_write_timeout: Duration::from_secs(10),
    };
    let t = Turn::start_with(Ipv4Addr::LOCALHOST, 4, lim);
    // 先通过 TCP 建一个分配（不消耗监听 UDP 的 20 个包令牌），测中继 UDP 端口的收包闸门
    let mut a = TcpCli::connect(t.tcp, t.cred("alice")).await;
    let r1 = a.call(method::ALLOCATE, |_| vec![rt(17)]).await;
    a.cli.nonce = String::from_utf8(r1.get(attr::NONCE).unwrap().to_vec()).unwrap();
    let ra = a.ok(method::ALLOCATE, |_| vec![rt(17)]).await.addr(attr::XOR_RELAYED_ADDRESS);
    a.ok(method::CREATE_PERMISSION, |tx| vec![xpeer(tx, "127.0.0.1:1")]).await;

    let flood_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    // 往监听 UDP 灌 60 个畸形短包，往中继 UDP 灌 60 个包：各自在收满 20 个后第 21 个触发 10 秒节流休眠
    for _ in 0..60 {
        flood_sock.send_to(b"bad", t.udp).await.unwrap();
        flood_sock.send_to(b"peer", ra).await.unwrap();
    }
    t.until("监听和中继收包闸门均触发节流", |s| s.n.get(C::Throttled) >= 2).await;
    t.core(|s| {
        assert_eq!(s.n.get(C::Bad), 20, "监听 UDP 应只解析前 20 个包即进入节流");
        assert_eq!(s.n.get(C::Throttled), 2);
    });
    // 两个循环都正睡在 10 秒节流里，停机必须在 500ms 内干净退出
    let t0 = Instant::now();
    let ev = t.stop(&[ra]).await;
    assert!(t0.elapsed() < Duration::from_millis(500), "节流休眠拖慢了停机：{:?}", t0.elapsed());
    assert_eq!(turn_event(&ev)["throttled"].as_u64(), Some(2));
}

/// 无权限闸门的容量在编译期钉住：`turn::net` 里 `RELAY_UNPERM_RECV_LIM` 的注释承诺「50k pps 以下不影响
/// 授权下行」。闸门一旦在 5 万包/秒以下就按批休眠，休眠期间中继套接字的内核收队列（`RELAY_RCVBUF`，小包只放得下百来个）很快
/// 灌满，内核 FIFO 丢包不分有没有权限，有权限的下行跟着丢（变异检查：闸门调低 20 倍，开环 5 万包/秒下有权限下行丢 87%）。
/// 下面的闭环用例按服务端的处理速度灌包，闸门调低以后洪泛跟着变慢，抓不到这一类回归，所以容量单独在这里钉住。
const _: () = assert!(
    crate::turn::net::RELAY_UNPERM_RECV_LIM.rate >= 50_000,
    "无权限闸门低于 5 万包/秒：先核实 net.rs 里「50k pps 以下不影响授权下行」这条承诺还成不成立，再改这里"
);

/// 从没有权限的来源（127.0.0.2）不停往某个中继端口灌小包时，这个分配有权限的对端（另一个分配的中继）发来的下行
/// 一个不少：没权限的包先按这个中继自己的权限 IP 快照丢掉（计 `no_perm`），不消耗收包闸门的令牌、不抢锁，闸门一次都不
/// 触发。实际处理量、速率和下行到达数打到 stderr（碎片引用修前修后的数）。
///
/// 原来按时间开环灌 5 万包/秒、断言总丢包率 ≤ 20%，仿 CI 下偶发不过。灌包线程原来按 `while n < due` 把睡过头的量
/// 补发出去，机器忙时一次连发几百个（实测一批 396 个），而中继套接字的内核收队列只有 `RELAY_RCVBUF`（32 KiB，小包按
/// skb 开销算放得下百来个），一批就灌满，内核 FIFO 丢包不分有没有权限，有权限的下行跟着被丢。现在改成闭环定速：每批
/// `BATCH` 个，等服务端确实处理掉（`no_perm` 涨上来）再灌下一批，内核收队列不堆积，到达数确定。
///
/// 这条用例只管「无权限包不扣已授权闸门的令牌、有权限的下行一个不少」；无权限闸门顶不顶得住固定速率的洪泛（容量）
/// 由上面的编译期断言钉住。
///
/// macOS 上改成先后两段。那里的回环只有 127.0.0.1 一个能用的 IPv4 地址（127.0.0.2 绑不上），而权限只看 IP，所以同一时刻造不出
/// 「有权限」和「没权限」两种来源：A 先不建权限，从 127.0.0.1 灌够、停下、等中继处理完，再给 127.0.0.1 建权限，B 才发那
/// LEGIT 个。没权限的包只要扣过闸门的令牌，照样抓得到：灌的时候 `throttled` 就不是 0，后面的 LEGIT 个也收不齐。
/// 没有查到的是「正在灌的时候，有权限的下行一个不少」，这一点只在 Linux 上查。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_unpermitted_flood_keeps_permitted_downlink() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    /// 有权限的对端发多少个包（每 2 ms 一个）。
    const LEGIT: usize = 400;
    /// 每批灌多少个无权限包：在途最多两批，远小于中继套接字收队列放得下的量。
    const BATCH: u64 = 16;
    /// 要让服务端实际处理掉多少个无权限包。
    const FLOOD_TARGET: u64 = 20_000;
    /// 已授权中继包的闸门用测试参数：突发 500、每秒只补 1 个（线上是 5000/s、突发 500）。有权限的下行一共只有 LEGIT 个，
    /// 小于突发，正确实现下怎么都不会触发；无权限包只要有一百来个进了这个闸门、扣了令牌，就必定触发。补充速率接近 0，
    /// 所以 `throttled == 0` 有没有意义不再取决于机器快慢（原来是 1000/s，靠「处理量 > 3 倍闸门能放过的量」
    /// 撑着，机器越快余量越小）。
    const RELAY_RECV: stun::RecvLim = stun::RecvLim { rate: 1, burst: 500, batch: 10 };
    const _: () = assert!(
        LEGIT < RELAY_RECV.burst as usize && FLOOD_TARGET > 10 * RELAY_RECV.burst as u64,
        "有权限的下行要小于突发、洪泛量要远大于突发"
    );
    /// 边灌边发有权限的下行（要有第二个回环地址），还是先灌完再发，见上面的说明。
    const CONCURRENT: bool = cfg!(target_os = "linux");
    const FLOOD_SRC: Ipv4Addr = if CONCURRENT { Ipv4Addr::new(127, 0, 0, 2) } else { Ipv4Addr::LOCALHOST };
    let relay_recv = RELAY_RECV;
    let lim = crate::turn::net::NetLimits { relay_recv, ..crate::turn::net::NetLimits::PROD };
    let t = Turn::start_with(Ipv4Addr::LOCALHOST, 4, lim);
    let mut a = UdpCli::new(t.udp, t.cred("alice")).await;
    let ra = a.allocate().await;
    let mut b = UdpCli::new(t.udp, t.cred("bob")).await;
    let rb = b.allocate().await;
    let (ras, rbs) = (ra.to_string(), rb.to_string());
    if CONCURRENT {
        a.ok(method::CREATE_PERMISSION, |tx| vec![xpeer(tx, &rbs)]).await;
    }
    b.ok(method::CREATE_PERMISSION, |tx| vec![xpeer(tx, &ras)]).await;
    // 洪泛线程：FLOOD_SRC → A 的中继端口，闭环定速（在途不超过两批）
    let stop = Arc::new(AtomicBool::new(false));
    let sent = Arc::new(AtomicU64::new(0));
    // 最近一次等满 20 ms 时，灌包线程按「丢了」算、不再等的包数（当时在途的减去一批）。等超时就按它重新对齐，免得真丢了包
    // 以后每批都等满 20 ms、最后报成「灌不够」；失败信息里带上它。这些包可能被内核丢了，也可能只是中继
    // 被饿、晚到，晚到的会从 `gone` 里扣回来
    let lost = Arc::new(AtomicU64::new(0));
    /// 测试中途失败时也让洪泛线程停下来，别在同一个测试进程里一直灌。
    struct StopOnDrop(Arc<AtomicBool>);
    impl Drop for StopOnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    let _stop_on_drop = StopOnDrop(stop.clone());
    let mut flood = Some({
        let (stop, sent, lost, sh) = (stop.clone(), sent.clone(), lost.clone(), t.sh.clone());
        std::thread::spawn(move || {
            let dropped = |sh: &Shared| sh.with_core(|s| s.n.get(C::NoPerm));
            let s = std::net::UdpSocket::bind((FLOOD_SRC, 0)).unwrap_or_else(|e| panic!("绑不上 {FLOOD_SRC}：{e}"));
            let t0 = Instant::now();
            let base = dropped(&sh);
            let (mut n, mut gone) = (0u64, 0u64);
            while !stop.load(Ordering::Relaxed) {
                for _ in 0..BATCH {
                    let _ = s.send_to(b"x", ra);
                    n += 1;
                }
                sent.store(n, Ordering::Relaxed);
                // 等服务端处理掉上一批再灌下一批；最多等 20 ms（真被内核丢掉的那一批不能把线程卡死）
                let until = Instant::now() + Duration::from_millis(20);
                loop {
                    let done = dropped(&sh) - base;
                    // 晚到的不算丢：中继只是被饿了一下的话，原来按丢了算的包陆续被处理掉，`gone` 跟着降回来
                    gone = gone.min(n - done);
                    if done + gone + BATCH >= n {
                        break;
                    }
                    if Instant::now() >= until {
                        // 超时以后只多放一批在途：原来把当时所有在途的都记成丢了，中继每停一次，
                        // 在途上限就抬高一截，几次以后超过中继套接字的内核收队列，又把有权限的下行挤掉。真被内核丢了的
                        // 包永远不会被处理，`gone` 降不回来，下一次超时照样再对齐一批
                        gone = (n - done).saturating_sub(BATCH);
                        lost.store(gone, Ordering::Relaxed);
                        break;
                    }
                    std::thread::sleep(Duration::from_micros(50));
                }
            }
            (t0.elapsed(), dropped(&sh) - base)
        })
    });
    // 等灌够、停掉洪泛线程，返回它灌了多久、服务端处理了多少个
    let mut finish_flood = async || {
        // 灌到服务端确实处理够 FLOOD_TARGET 个无权限包为止，判定才有意义。闸门一旦被无权限包触发，这里当场失败
        // （不等灌够：被闸门按批休眠以后就灌不够了，报的要是真正的原因）
        let end = Instant::now() + Duration::from_secs(20);
        loop {
            let (np, th) = t.core(|s| (s.n.get(C::NoPerm), s.n.get(C::Throttled)));
            assert_eq!(th, 0, "没权限的洪泛包不该消耗中继收包闸门的令牌（已处理 {np} 个无权限包）");
            if np >= FLOOD_TARGET {
                break;
            }
            assert!(
                Instant::now() < end,
                "20 秒还没灌够 {FLOOD_TARGET} 个无权限包（只处理了 {np}，灌了 {}；灌包线程最近一次等满 20 ms 时按丢了算 {} 个，\
                 可能被内核丢了，也可能只是中继被饿）",
                sent.load(Ordering::Relaxed),
                lost.load(Ordering::Relaxed)
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        stop.store(true, Ordering::Relaxed);
        flood.take().expect("洪泛只停一次").join().unwrap()
    };
    let flooded = if CONCURRENT {
        None
    } else {
        let r = finish_flood().await;
        // 收队列里剩下的没权限的包要先处理完：等建了权限再处理，它们就成了有权限的，占掉闸门的额度，把后面的 LEGIT 个挤丢。
        // 真被内核丢了的永远不会到，所以半秒不再涨也算完（那时最多剩在途的两批，闸门的余量装得下）
        let sent = sent.load(Ordering::Relaxed);
        let no_perm = || t.core(|s| s.n.get(C::NoPerm));
        let (mut np, mut since) = (no_perm(), Instant::now());
        while np < sent && since.elapsed() < Duration::from_millis(500) {
            tokio::time::sleep(Duration::from_millis(5)).await;
            let now = no_perm();
            if now != np {
                (np, since) = (now, Instant::now());
            }
        }
        let throttled = t.core(|s| s.n.get(C::Throttled));
        assert_eq!(throttled, 0, "没权限的洪泛包不该消耗中继收包闸门的令牌（灌了 {sent} 个，处理了 {np} 个）");
        a.ok(method::CREATE_PERMISSION, |tx| vec![xpeer(tx, &rbs)]).await;
        Some(r)
    };
    // A 边收边数（不等洪泛停了再收：400 个包攒在 A 自己的接收缓冲里会被内核丢掉，量的就不是中继了）。收齐就退出，
    // 没收齐的由下面显式叫停（原来「1 秒收不到包就退出」，B 那边卡 1 秒就会少收、整条用例挂掉）
    let reader_stop = CancellationToken::new();
    let mut reader = {
        let reader_stop = reader_stop.clone();
        tokio::spawn(async move {
            let mut got = std::collections::BTreeSet::new();
            let mut buf = vec![0u8; 2048];
            while got.len() < LEGIT {
                let r = tokio::select! {
                    _ = reader_stop.cancelled() => break,
                    r = a.s.recv(&mut buf) => r,
                };
                let m = resp(&buf[..r.unwrap()], None);
                if m.method == method::DATA
                    && let Some(d) = m.get(attr::DATA)
                    && let Some(i) = d.strip_prefix(&b"legit-"[..]).and_then(|n| std::str::from_utf8(n).ok()?.parse::<usize>().ok())
                {
                    got.insert(i);
                }
            }
            got
        })
    };
    // 先灌后放行的时候这句立刻成立：早就灌够了
    t.until("无权限洪泛打起来了（no_perm 涨上来）", |s| s.n.get(C::NoPerm) >= 8 * BATCH).await;
    // B 每 2ms 往 A 发一个（B 的中继 → A 的中继 → A）。Linux 上这时还在灌，macOS 上已经停了
    for i in 0..LEGIT {
        b.send_ind(ra, format!("legit-{i:04}").as_bytes()).await;
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let (dur, flood_done) = match flooded {
        Some(r) => r,
        None => finish_flood().await,
    };
    // 有权限的 LEGIT 个这时都发完了。收齐了读任务自己退出；10 秒只是兜底：真丢了的包永远不会到，到点叫停
    let got = match tokio::time::timeout(Duration::from_secs(10), &mut reader).await {
        Ok(r) => r.unwrap(),
        Err(_) => {
            reader_stop.cancel();
            reader.await.unwrap()
        }
    };
    let (flood_n, flood_lost) = (sent.load(Ordering::Relaxed), lost.load(Ordering::Relaxed));
    let (no_perm, throttled, down) = t.core(|s| (s.n.get(C::NoPerm), s.n.get(C::Throttled), s.n.get(C::DownPkts)));
    // 这段时间里闸门最多能放过多少个包（突发 + 补充；补充每秒只有 1 个，基本不随机器快慢变）
    let gate_cap = relay_recv.burst as f64 + relay_recv.rate as f64 * dur.as_secs_f64();
    let missing: Vec<usize> = (0..LEGIT).filter(|i| !got.contains(i)).collect();
    eprintln!(
        "无权限来源洪泛：灌 {flood_n} 包、服务端处理 {flood_done} 包（{:.0} 包/秒，{dur:?}，闸门最多放过 {gate_cap:.0} 包，\
         最近一次等满 20 ms 时按丢了算 {flood_lost} 个）；有权限对端的下行转发 {down} 个、A 收到 {}/{LEGIT}；no_perm={no_perm} throttled={throttled}",
        flood_done as f64 / dur.as_secs_f64(),
        got.len(),
    );
    assert_eq!(throttled, 0, "没权限的洪泛包不该消耗中继收包闸门的令牌");
    // 计数上的论证：有权限的 LEGIT 个已经用掉闸门的大部分额度，剩下的（gate_cap − LEGIT，一百来个）远小于处理掉的无权限
    // 包数，所以无权限包只要扣令牌，闸门必定触发，`throttled == 0` 才说明问题
    let spare = gate_cap - LEGIT as f64;
    assert!(
        flood_done as f64 > 10.0 * spare,
        "处理掉的无权限包（{flood_done}）没有远超闸门剩下的额度（{spare:.0}），throttled == 0 说明不了问题"
    );
    assert!(
        missing.is_empty(),
        "无权限来源洪泛下，有权限对端的下行丢了 {} 个（服务端转发 {down} 个；洪泛灌了 {flood_n} 个、服务端处理了 {no_perm} 个，\
         灌包线程最近一次等满 20 ms 时按丢了算 {flood_lost} 个：这些洪泛包可能被中继套接字的内核收队列丢了，也可能只是中继被饿、\
         晚到）：{missing:?}",
        missing.len()
    );
    t.stop(&[ra, rb]).await;
}

/// `Grant.kick` 取消时，`turn::net` 立即删掉被踢成员的分配、关闭其 TURN/TCP 连接，中继 UDP 端口跟着释放
/// （关套接字是异步的，见 `rebind_within`）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kick_revokes_live_tcp_turn_and_frees_relay() {
    use crate::turn::rate::{MemberChecker, MemberStatus};
    use std::sync::atomic::{AtomicBool, Ordering};

    struct KickChecker {
        allowed: AtomicBool,
        kick: CancellationToken,
    }
    impl MemberChecker for KickChecker {
        fn check_turn_member(&self, _member: &str) -> MemberStatus {
            if self.allowed.load(Ordering::SeqCst) { MemberStatus::Allowed } else { MemberStatus::Denied }
        }
        fn turn_kick_token(&self, _member: &str) -> Option<CancellationToken> {
            Some(self.kick.clone())
        }
    }

    let kick = CancellationToken::new();
    let chk = Arc::new(KickChecker { allowed: AtomicBool::new(true), kick: kick.clone() });
    let ip = Ipv4Addr::LOCALHOST;
    let base = 20000 + rand::random_range(0..375u16) * 32;
    let core = Cfg {
        realm: REALM.into(),
        policy: Policy { public_ip: ip, ports: (base, base + 31) },
        user_quota: 4,
        total_quota: 4,
        max_bps: crate::turn::MAX_BPS,
        user_bps: crate::turn::USER_BPS,
        bps_capacity: crate::turn::BPS_CAPACITY,
        max_lifetime: crate::turn::MAX_LIFETIME,
        lim: crate::turn::LIMITS,
        tcp_max: crate::turn::TCP_MAX,
        tcp_per_src: crate::turn::TCP_PER_SRC,
        nonce_life: auth::NONCE_LIFE,
        cred_max_ttl: auth::MAX_TTL,
    };
    let dir = TempDir::new("pa-hub-turn-kick");
    let ev = Events::open(&dir.file("ev.jsonl")).unwrap();
    let stop = CancellationToken::new();
    let tasks = TaskTracker::new();
    let cfg = crate::turn::Config { listen: vec![SocketAddrV4::new(ip, 0)], core, secret: Secret::new(SECRET) };
    let o = crate::turn::net::open_with_checker(cfg, Some(chk.clone()), &stop, &ev, &tasks);
    let t = Turn { udp: o.udp[0], tcp: o.tcp[0], sh: o.shared.unwrap(), dir, stop, tasks };

    let par2_member = format!("{}.{}", "0123456789abcdef", "aa".repeat(32));
    let mut a = TcpCli::connect(t.tcp, t.cred(&par2_member)).await;
    let r1 = a.call(method::ALLOCATE, |_| vec![rt(17)]).await;
    a.cli.nonce = String::from_utf8(r1.get(attr::NONCE).unwrap().to_vec()).unwrap();
    let ra = a.ok(method::ALLOCATE, |_| vec![rt(17)]).await.addr(attr::XOR_RELAYED_ADDRESS);
    assert_eq!(t.core(|s| (s.allocs(), s.tcp_conns())), (1, 1));

    // 吊销并触发 Grant.kick
    chk.allowed.store(false, Ordering::SeqCst);
    kick.cancel();
    a.closed().await;
    t.until("kick 后分配和 TCP 立即回收", |s| s.allocs() == 0 && s.tcp_conns() == 0).await;
    // 中继端口是异步关的（`Opener::close` 只取消 relay_loop，套接字等这个任务退出时才关），所以「状态里分配没了」之后
    // 用 `rebind_within` 等它释放，不要求当场就能绑（真泄漏照样挂，见碎片的变异检查）
    rebind_within(ra.port(), "kick 吊销后").await;
    t.stop(&[]).await;
}

//! accept 进来的每条 TCP 连接都包成 `Sock`（直连口在 TLS 下面，本机口直接给 hyper），它是这条连接的 fd 唯一的主人：
//! - **关的时候发 FIN 还是 RST**：Hub 主动断开一条对方不读的连接时，内核里还排着没发出去的数据。
//!   照常关 fd 的话 FIN 排在这些数据后面发不出去，socket 成了 FIN_WAIT1 / LAST_ACK 的孤儿，靠零窗口探测活着，
//!   在 Linux 上实测每个约 61 KB、能活约 5.5 分钟；cgroup 把它们算进 `MemoryMax`，fd 关了也照算，不在任何名额里，
//!   持令牌的人反复「连上 → 堆积压 → 被断开」就能把 128M 撑爆。现在 `Sock` 被丢掉（fd 真正关掉）之前看一眼：
//!   定成了中止（`Ctl::abort`：写超时、关闭帧发不出去、读超时、半开），或者发送队列里还有没被确认的数据，就先设
//!   `SO_LINGER 0`，close 直接发 RST、内核马上放掉这条连接的缓冲。正常关（对方在读）的给对方留时间读完，
//!   是外面那层 `linger.rs` 的事：它在丢掉 `Sock` 之前等发送队列清空，等不到（对方不读）才轮到这里发 RST。
//!   所以不管从哪条路径关，fd 关掉时发送队列都是空的，或者发的是 RST：Hub 不留带数据的孤儿；
//! - **写进度**：数内核收下了我们多少字节，`ws.rs` 的写超时按进度算要用（`Ctl::progress`）；
//! - **这条连接是谁的**：来源地址（`Ctl::source`，按来源限 linger 用）和算不算持令牌
//!   （`Ctl::authed`）。linger 按它分池：没令牌的人只能占自己那个小池子，碰不到持令牌用户关连接时用的名额。
//!   两样都按这条连接上**最近一个请求**定：linger 等的是最后一个响应的尾巴，它是谁的就算谁的。
//!   升级成 WebSocket 以后一直算持令牌（之后这条连接上没有 HTTP 请求了）；
//! - **写被挡住了没有**：最近一次写是不是因为内核发送缓冲满了在等（`Ctl::blocked`）。未升级的
//!   HTTP 连接按它和写进度定写超时（`lib.rs` 的 `write_stall`）；
//! - **停机时等不等它**：accept 时给每条连接登记一个停机要等的任务（`Ctl::track`，`lib.rs` 的
//!   `finish`），fd 关掉（`Sock` 被丢）、或者交给了 linger 任务（`linger.rs`）时注销（`Ctl::untrack`）。不管连接后来
//!   归谁（hyper、升级以后的 WebSocket、Relay 的另一边还拿着它），停机时都等得到它把自己交出去。
//!
//! `Ctl` 是这条连接的控制柄，跟着请求的扩展（`Ingress`）走到升级以后的 `ws::Wire`。hyper / axum 把升级后的 IO
//! 包在 `Upgraded` 里，拿不到原始 socket；`Ctl` 只存 TcpStream 的 `Weak`：查发送队列时先升级成强引用，
//! 查的这一会儿 fd 一定还开着、不会被别的连接复用（不存裸 fd 号）。真正 close 的是最后一个强引用：
//! `Sock` 的 drop 先把 `SO_LINGER` 设好，再放掉它那一份。

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::task::task_tracker::TaskTrackerToken;

/// 监听 socket 的发送和接收缓冲（`SO_SNDBUF` / `SO_RCVBUF`，32 KiB），在 listen 之前设。Linux 上接受的连接继承这两个值；
/// macOS 上不一定（见 `inherit_send_buf`），所以 accept 之后要把发送缓冲补设一次。
pub(crate) const SOCK_BUF: u32 = 32 << 10;

/// Linux `TCP_USER_TIMEOUT`（90 秒）：给半开连接和零窗口孤儿的寿命兜底。
#[cfg(target_os = "linux")]
pub(crate) const USER_TIMEOUT: Duration = Duration::from_secs(90);

/// 严格按字面量 `SocketAddr` 解析并校验回环（`--listen` / `--admin-listen` 强制调用，禁用 `lookup_host`）。
pub(crate) fn parse_loopback(flag: &str, addr: &str) -> Result<SocketAddr, String> {
    let a: SocketAddr =
        addr.parse().map_err(|_| format!("{flag} 必须是字面量回环地址（如 127.0.0.1:18700 或 [::1]:18700），不接受域名：{addr:?}"))?;
    if !a.ip().is_loopback() {
        return Err(format!("{flag} 必须监听回环地址（127.0.0.0/8 或 ::1），拒绝 {a}"));
    }
    Ok(a)
}

/// 绑定强制回环监听（`--listen` / `--admin-listen`）。
pub(crate) fn listen_loopback(flag: &str, addr: &str) -> Result<TcpListener, String> {
    let a = parse_loopback(flag, addr)?;
    listen_on(a).map_err(|e| format!("listen {addr}: {e}"))
}

/// 监听 `addr`（仅接受字面量 `SocketAddr`，如 `[::]:8443` / `127.0.0.1:0`），先设好 `SOCK_BUF`。
#[cfg(any(test, feature = "direct-tls"))]
pub(crate) fn listen_addr(addr: &str) -> Result<TcpListener, String> {
    let a: SocketAddr = addr.parse().map_err(|_| format!("listen {addr}: 必须是字面量 IP:端口（如 127.0.0.1:18700 或 [::]:8443）"))?;
    listen_on(a).map_err(|e| format!("listen {addr}: {e}"))
}

/// 异步包装，供直连口/测试夹具监听字面量地址。
#[cfg(any(test, feature = "direct-tls"))]
pub(crate) async fn listen(addr: &str) -> Result<TcpListener, String> {
    listen_addr(addr)
}

pub(crate) fn listen_on(a: SocketAddr) -> io::Result<TcpListener> {
    let s = if a.is_ipv4() { tokio::net::TcpSocket::new_v4()? } else { tokio::net::TcpSocket::new_v6()? };
    s.set_reuseaddr(true)?;
    s.set_send_buffer_size(SOCK_BUF)?;
    s.set_recv_buffer_size(SOCK_BUF)?;
    s.bind(a)?;
    s.listen(1024)
}

/// 把监听口的发送缓冲补设到刚接受的连接上（每处 accept 之后都要调）。Linux 上连接本来就继承，不用做。
///
/// macOS 的内核按 MSS 重新算接受的连接的缓冲：本机回环（MSS 16332）上，监听口设 8 KiB 还是 32 KiB，读回来都是发送 65328、
/// 接收 326640。对方不读时 Hub 这头每条连接就多压着一倍以上的数据，`SOCK_BUF` 这个上限等于没有。
/// 值从监听口现读，不写死 `SOCK_BUF`：监听口设成多少，连接就是多少。
///
/// 接收缓冲故意不补设：在 macOS 上接受以后再设 `SO_RCVBUF`，内核收下的反而更多。实测对方一直灌、Hub 不读时，不设收下约 315 KB，
/// 设成 8 KiB 或 32 KiB 收下约 525–550 KB。
#[cfg(not(target_os = "linux"))]
pub(crate) fn inherit_send_buf(ln: &TcpListener, sock: &TcpStream) {
    if let Ok(n) = socket2::SockRef::from(ln).send_buffer_size() {
        let _ = socket2::SockRef::from(sock).set_send_buffer_size(n);
    }
}

/// accept 之后配置 TCP keepalive、TCP_NODELAY 与 Linux `TCP_USER_TIMEOUT`。
pub(crate) fn tune(sock: &TcpStream) {
    let _ = sock.set_nodelay(true);
    let ka = socket2::TcpKeepalive::new().with_time(Duration::from_secs(30)).with_interval(Duration::from_secs(15)).with_retries(4);
    let s = socket2::SockRef::from(sock);
    let _ = s.set_tcp_keepalive(&ka);
    #[cfg(target_os = "linux")]
    let _ = s.set_tcp_user_timeout(Some(USER_TIMEOUT));
}

/// 启动时把 fd 软上限提到硬上限（systemd 默认软上限 1024）。
#[allow(unsafe_code)]
pub(crate) fn raise_nofile() {
    // SAFETY: getrlimit / setrlimit 只读写传进去的栈上结构体
    unsafe {
        let mut r = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut r) != 0 || r.rlim_cur >= r.rlim_max {
            return;
        }
        for want in [r.rlim_max, 10240] {
            if want <= r.rlim_cur || want > r.rlim_max {
                continue;
            }
            let n = libc::rlimit { rlim_cur: want, rlim_max: r.rlim_max };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &n) == 0 {
                return;
            }
        }
        eprintln!("pa-hub: 提不高 fd 上限（现在 {}）", r.rlim_cur);
    }
}

/// 怎么关：只升不降（`fetch_max`）。
const PLAIN: u8 = 0;
/// 我们发了关闭帧（`ws::Wire::close`）：关 socket 走 lingering close（`linger.rs`）
const GRACEFUL: u8 = 1;
/// 中止：对方不读或者已经不在了，关 fd 时直接 RST，不 linger
const ABORT: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum How {
    /// 没人管过：发送队列空就照常关，不空先 linger（`linger.rs`）
    Plain,
    Graceful,
    Abort,
}

#[derive(Default)]
struct Shared {
    how: AtomicU8,
    /// 内核收下了多少字节（写进度）
    wrote: AtomicU64,
    /// 这条连接的 socket。`Ctl::default()`（单测里不经过 accept 的连接）没有
    tcp: Weak<TcpStream>,
    /// 来源的计数键（`crate::source_key`）：先按 TCP 对端，请求进来以后按 `crate::relay_src` 的口径改（本机口信
    /// Cf-Connecting-Ip）
    src: Mutex<u128>,
    /// 算不算持令牌：`NONE` / `REQ_AUTHED`（最近一个请求出示了对的令牌）/ `UPGRADED`（升级成了 WebSocket，不再变）
    authed: AtomicU8,
    /// 最近一次写因为内核发送缓冲满了在等（`poll_write` 返回 Pending），之后还没写进去过
    blocked: AtomicBool,
    /// 停机时要等的登记（`Ctl::track`）：fd 关了、或者交给了 linger 任务就放掉
    task: Mutex<Option<TaskTrackerToken>>,
}

/// `Shared::authed` 的取值。
const NONE: u8 = 0;
const REQ_AUTHED: u8 = 1;
const UPGRADED: u8 = 2;

/// 一条连接的控制柄（见文件开头）。`Default` 的不连着 socket：关闭方式只是记下来，写进度永远不动。
#[derive(Clone, Default)]
pub struct Ctl(Arc<Shared>);

impl Ctl {
    /// 我们发了关闭帧：关 socket 时先 linger（对方在读的话让它读到关闭帧）。
    pub fn graceful(&self) {
        self.0.how.fetch_max(GRACEFUL, Ordering::SeqCst);
    }

    /// 中止：关 fd 时直接 RST。
    pub fn abort(&self) {
        self.0.how.fetch_max(ABORT, Ordering::SeqCst);
    }

    pub fn how(&self) -> How {
        match self.0.how.load(Ordering::SeqCst) {
            PLAIN => How::Plain,
            GRACEFUL => How::Graceful,
            _ => How::Abort,
        }
    }

    /// 发送队列里还有多少字节没被对方确认（含 FIN）。连接已经关了、或者这个系统上查不了，返回 None。
    pub fn outq(&self) -> Option<usize> {
        self.0.tcp.upgrade().and_then(|t| outq(&t))
    }

    /// 写进度的一个快照：比较两次快照就知道这期间有没有进展（`Progress::since`）。
    pub fn progress(&self) -> Progress {
        Progress { wrote: self.0.wrote.load(Ordering::Relaxed), outq: self.outq() }
    }

    /// 这条连接上来了一个请求：来源（计数键）和算不算持令牌都按**这一个请求**定。原来令牌只升不降、
    /// 来源却跟着最后一个请求：cloudflared 的同一条 keep-alive 连接上先过一个持令牌的请求、再过一个没令牌的，这条连接
    /// 就一直算持令牌、又记在没令牌那个人名下，关的时候可能进持令牌的池子。linger 等的是最后一个响应的尾巴，按最后一个
    /// 请求定才对。升级成 WebSocket 的（`trusted`）不再改：之后这条连接上没有 HTTP 请求了，这里只是兜底。
    pub fn seen(&self, src: u128, authed: bool) {
        *self.0.src.lock().expect("sock source mutex poisoned") = src;
        let want = if authed { REQ_AUTHED } else { NONE };
        let mut cur = self.0.authed.load(Ordering::SeqCst);
        while cur != UPGRADED {
            match self.0.authed.compare_exchange(cur, want, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    /// 升级成了 WebSocket（`ws::Wire::new`）：/hub、/ws、/relay 升级之前都查过令牌。之后一直算持令牌。
    pub fn trusted(&self) {
        self.0.authed.store(UPGRADED, Ordering::SeqCst);
    }

    pub fn authed(&self) -> bool {
        self.0.authed.load(Ordering::SeqCst) != NONE
    }

    /// 最近一次写在等内核发送缓冲（还没写进去）。没有 socket 的（`Default`）永远是 false。
    pub fn blocked(&self) -> bool {
        self.0.blocked.load(Ordering::SeqCst)
    }

    pub fn source(&self) -> u128 {
        *self.0.src.lock().expect("sock source mutex poisoned")
    }

    /// 停机时要等这条连接（`lib.rs` 的 `finish`）：accept 时登记，`untrack` 或者 `Sock` 被丢时注销。
    pub fn track(&self, t: TaskTrackerToken) {
        *self.0.task.lock().expect("sock task mutex poisoned") = Some(t);
    }

    /// 不用再等了：fd 关了，或者交给了 linger 任务（那边另有登记）；老探针 `/ws` 升级以后也注销（停机时不主动关它，
    /// 不等它）。可以调多次。
    pub fn untrack(&self) {
        if let Ok(mut g) = self.0.task.lock() {
            g.take();
        }
    }
}

/// 写进度的快照。
#[derive(Clone, Copy, Debug)]
pub struct Progress {
    wrote: u64,
    outq: Option<usize>,
}

impl Progress {
    /// 从 `old` 到现在有没有进展：内核又收下了字节，或者发送队列变短了（对方确认了字节）。
    /// 只看前一种不够：内核等发送缓冲空出约 1/3 才叫醒写的一方（`sk_stream_is_writeable`）。在 Linux 上实测 SOCK_BUF 32 KiB、
    /// 对方接收窗口 4 KB 时：先收下 43 KB，之后对方每确认约 14 KB 才再收 14 KB；对方每 4 秒读空一次（约 1 KB/s），
    /// 两次收下之间隔 8–16 秒，明明在推进，也会被当成卡住。
    /// 写被挡住的时候发送队列只会因为确认变短（别的写者写进去的算前一种），所以变短就是对方在读。
    pub fn since(&self, old: &Progress) -> bool {
        self.wrote != old.wrote || matches!((self.outq, old.outq), (Some(now), Some(then)) if now < then)
    }
}

/// accept 进来的 TCP 连接（见文件开头）。
pub struct Sock {
    tcp: Arc<TcpStream>,
    ctl: Ctl,
}

impl Sock {
    pub fn new(tcp: TcpStream) -> Sock {
        let src = tcp.peer_addr().map(|a| crate::source_key(a.ip())).unwrap_or(0);
        let tcp = Arc::new(tcp);
        let ctl = Ctl(Arc::new(Shared { tcp: Arc::downgrade(&tcp), src: Mutex::new(src), ..Shared::default() }));
        Sock { tcp, ctl }
    }

    pub fn ctl(&self) -> &Ctl {
        &self.ctl
    }
}

impl Drop for Sock {
    /// 中止，或者还有数据没被确认（对方不读：linger 等不到它读完，或者 linger 名额满了没等）：RST，不留孤儿。
    ///
    /// 剩下的一种孤儿管不到：发送队列是空的（数据都确认了）、对方却通告零窗口，这时照常 close
    /// 发出的那个裸 FIN 也要窗口（Linux 的 `tcp_snd_wnd_test`），发不出去，成了只带一个 FIN 的 FIN_WAIT1 孤儿。
    /// 要对方精确地「全部确认、窗口为 0」，一般得用原始套接字，不需要令牌。它不攥数据：每个只有 socket 本身加一个
    /// FIN 的 skb，约 3–4 KB（推算，算进 cgroup）。兜底有两道：
    /// - `TCP_USER_TIMEOUT`（`lib.rs` 的 `USER_TIMEOUT`，90 秒）对孤儿的零窗口探测也生效（单测
    ///   `user_timeout_reaps_zero_window_orphans`），所以每个最多活 90 秒左右；
    /// - 内核的 `tcp_max_orphans`（按内存算，典型的小内存服务器上是几千到几万）：超了新孤儿直接被内核 RST 掉。
    ///
    /// 量级：要一直维持 N 个，攻击者每秒得造 N / 90 个；`tcp_max_orphans` 封顶时最多约 `tcp_max_orphans × 4 KB`，
    /// 取决于服务器内存（几十 MB 量级，推算，没实测）。可以再加一道：drop 时读 `TCP_INFO`，对方窗口为 0 或者在做零窗口
    /// 探测（`tcpi_probes` / `tcpi_backoff` 不为 0）也发 RST；现在没做，先记成残余风险。
    fn drop(&mut self) {
        if self.ctl.how() == How::Abort || outq(&self.tcp).is_some_and(|n| n > 0) {
            let _ = socket2::SockRef::from(&*self.tcp).set_linger(Some(Duration::ZERO));
        }
        // fd 跟着关：停机时不用再等它
        self.ctl.untrack();
    }
}

// TcpStream 在 Arc 里，只能用 `&self` 的就绪 + try_* 接口（tokio 自己按引用拆读写两半也是这么做的）：
// try_* 返回 WouldBlock 时会清掉就绪，下一轮 poll_*_ready 登记 waker。
impl AsyncRead for Sock {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            ready!(self.tcp.poll_read_ready(cx))?;
            match self.tcp.try_read(buf.initialize_unfilled()) {
                Ok(n) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}

impl AsyncWrite for Sock {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.write_with(cx, |t| t.try_write(buf))
    }

    fn poll_write_vectored(self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[io::IoSlice<'_>]) -> Poll<io::Result<usize>> {
        self.write_with(cx, |t| t.try_write_vectored(bufs))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// 和 tokio 的 TcpStream 一样：shutdown(SHUT_WR)，发 FIN；已经关过写的再关也算成功。hyper 发完
    /// `Connection: close` 的响应会先关一次，linger 再关一次，macOS 第二次报 `ENOTCONN`：当成出错的话 linger 就不等了，
    /// `Sock` 看发送队列不空直接 RST，对方收不全响应。
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(match socket2::SockRef::from(&*self.tcp).shutdown(std::net::Shutdown::Write) {
            Err(e) if e.kind() == io::ErrorKind::NotConnected => Ok(()),
            r => r,
        })
    }
}

impl Sock {
    fn write_with(&self, cx: &mut Context<'_>, w: impl Fn(&TcpStream) -> io::Result<usize>) -> Poll<io::Result<usize>> {
        loop {
            if self.tcp.poll_write_ready(cx)?.is_pending() {
                // 内核发送缓冲满了：记下来（`Ctl::blocked`），写进去一次就清掉
                self.ctl.0.blocked.store(true, Ordering::SeqCst);
                return Poll::Pending;
            }
            match w(&self.tcp) {
                Ok(n) => {
                    self.ctl.0.wrote.fetch_add(n as u64, Ordering::Relaxed);
                    self.ctl.0.blocked.store(false, Ordering::SeqCst);
                    return Poll::Ready(Ok(n));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}

/// 发送队列里没被确认的字节数（Linux `SIOCOUTQ`，含已经排进去的 FIN；macOS `SO_NWRITE`）。
/// Linux 上连接已经是 CLOSE（收到了 RST，或者两边的 FIN 都走完了）时内核留着的计数是旧的，当成 0。
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub(crate) fn outq(tcp: &TcpStream) -> Option<usize> {
    use std::os::fd::AsRawFd;
    let fd = tcp.as_raw_fd();
    // tcp_info 的第一个字节是 tcpi_state（内核按给的长度截着拷）；7 = TCP_CLOSE
    let mut info = [0u8; 8];
    let mut len = info.len() as libc::socklen_t;
    // SAFETY:fd 由借来的 `tcp` 持有，这次调用期间一直开着；只写传进去的缓冲
    let r = unsafe { libc::getsockopt(fd, libc::IPPROTO_TCP, libc::TCP_INFO, info.as_mut_ptr().cast(), &mut len) };
    if r == 0 && len >= 1 && info[0] == 7 {
        return Some(0);
    }
    let mut n: libc::c_int = 0;
    // SAFETY:同上；TIOCOUTQ 就是 SIOCOUTQ，往 int 里写
    if unsafe { libc::ioctl(fd, libc::TIOCOUTQ, &mut n) } != 0 {
        return None;
    }
    Some(n.max(0) as usize)
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub(crate) fn outq(tcp: &TcpStream) -> Option<usize> {
    use std::os::fd::AsRawFd;
    let mut n: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY:fd 由借来的 `tcp` 持有，这次调用期间一直开着；只写传进去的 int
    let r = unsafe { libc::getsockopt(tcp.as_raw_fd(), libc::SOL_SOCKET, libc::SO_NWRITE, (&mut n as *mut libc::c_int).cast(), &mut len) };
    (r == 0).then_some(n.max(0) as usize)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn outq(_: &TcpStream) -> Option<usize> {
    None
}

/// 单测用：本机 `lport` → `rport` 那条连接的 (tx_queue, rx_queue)（/proc/net/tcp 的第 5 列）：发送队列里没被确认的、
/// 接收队列里还没被应用读走的字节数。找不到是 None。
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn queues(lport: u16, rport: u16) -> Option<(usize, usize)> {
    let port = |a: &str| a.rsplit(':').next().and_then(|p| u16::from_str_radix(p, 16).ok());
    for f in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(s) = std::fs::read_to_string(f) else { continue };
        for l in s.lines().skip(1) {
            let c: Vec<&str> = l.split_whitespace().collect();
            if c.len() < 5 || port(c[1]) != Some(lport) || port(c[2]) != Some(rport) {
                continue;
            }
            let (tx, rx) = c[4].split_once(':')?;
            return Some((usize::from_str_radix(tx, 16).ok()?, usize::from_str_radix(rx, 16).ok()?));
        }
    }
    None
}

/// 单测用：把本进程开着的 TCP socket 一个个交给 `f`，直到它返回 Some。macOS 没有 /proc/net/tcp；测试和 Hub 在同一个进程里，
/// 两头的 socket 都在 fd 表里，产品代码不用为测试留口子。
#[cfg(all(test, target_os = "macos"))]
#[allow(unsafe_code)]
pub(crate) fn find_sock<T>(mut f: impl FnMut(&socket2::Socket) -> Option<T>) -> Option<T> {
    use std::os::fd::BorrowedFd;
    for e in std::fs::read_dir("/dev/fd").ok()?.flatten() {
        let Some(fd) = e.file_name().to_str().and_then(|n| n.parse().ok()) else { continue };
        // SAFETY:`f` 只拿它调 getsockname / getpeername / getsockopt / setsockopt，先认地址再动。这个号要是刚被别的线程关掉、
        // 或者换成了别的文件，这几个调用只会报错，或者地址对不上，不会读写它
        let s = unsafe { BorrowedFd::borrow_raw(fd) };
        let s = socket2::SockRef::from(&s);
        if s.r#type().ok() == Some(socket2::Type::STREAM)
            && let Some(t) = f(&s)
        {
            return Some(t);
        }
    }
    None
}

/// 单测用：本进程里 `lport` → `rport` 那条还没断的连接，交给 `f`。
#[cfg(all(test, target_os = "macos"))]
fn with_conn<T>(lport: u16, rport: u16, f: impl Fn(&socket2::Socket) -> Option<T>) -> Option<T> {
    let port = |a: io::Result<socket2::SockAddr>| a.ok().and_then(|a| a.as_socket()).map(|a| a.port());
    find_sock(|s| if port(s.local_addr()) == Some(lport) && port(s.peer_addr()) == Some(rport) { f(s) } else { None })
}

/// 同上面 Linux 的 `queues`：`lport` → `rport` 那条连接的（发送队列里没被确认的，接收队列里还没被应用读走的）字节数，
/// 看 `SO_NWRITE` 和 `SO_NREAD`。只找得到本进程里还开着、没断的连接。
#[cfg(all(test, target_os = "macos"))]
#[allow(unsafe_code)]
pub(crate) fn queues(lport: u16, rport: u16) -> Option<(usize, usize)> {
    use std::os::fd::AsRawFd;
    let int = |s: &socket2::Socket, opt| {
        let mut n: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY:fd 由借来的 `s` 持有；只写传进去的 int
        let r = unsafe { libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, opt, (&mut n as *mut libc::c_int).cast(), &mut len) };
        (r == 0).then_some(n.max(0) as usize)
    };
    with_conn(lport, rport, |s| Some((int(s, libc::SO_NWRITE)?, int(s, libc::SO_NREAD)?)))
}

/// 单测用：`lport` → `rport` 那条连接的 (`SO_SNDBUF`, `SO_RCVBUF`)。看的是真的走过 `run_http`、`tcp_accept` 的连接。
#[cfg(all(test, target_os = "macos"))]
pub(crate) fn conn_bufs(lport: u16, rport: u16) -> Option<(usize, usize)> {
    with_conn(lport, rport, |s| Some((s.send_buffer_size().ok()?, s.recv_buffer_size().ok()?)))
}

/// 单测用：本机 `port` 上 fd 已经关了、还攥着没被确认的数据的连接（/proc/net/tcp{,6} 里状态是 FIN_WAIT1、
/// LAST_ACK、CLOSING，tx_queue 不为 0）：上面说的孤儿。
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn stuck(port: u16) -> Vec<String> {
    let mut out = Vec::new();
    for f in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(s) = std::fs::read_to_string(f) else { continue };
        for l in s.lines().skip(1) {
            let c: Vec<&str> = l.split_whitespace().collect();
            if c.len() < 5 {
                continue;
            }
            let lport = c[1].rsplit(':').next().and_then(|p| u16::from_str_radix(p, 16).ok());
            let tx = c[4].split(':').next().and_then(|t| usize::from_str_radix(t, 16).ok()).unwrap_or(0);
            if lport == Some(port) && matches!(c[3], "04" | "09" | "0B") && tx > 0 {
                out.push(l.trim().to_string());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 来源和算不算持令牌都按最近一个请求定，不只升不降；升级以后一直算持令牌。
    #[test]
    fn seen_follows_latest_request() {
        let c = Ctl::default();
        assert!(!c.authed());
        c.seen(1, true);
        assert!(c.authed() && c.source() == 1);
        // 同一条 keep-alive 连接上又来了一个没令牌的请求（别人的）：按它算
        c.seen(2, false);
        assert!(!c.authed() && c.source() == 2, "最后一个请求没令牌，这条连接不该还算持令牌");
        c.seen(3, true);
        assert!(c.authed() && c.source() == 3);
        // 升级以后：不再被请求改回去（之后本来也没有 HTTP 请求）
        c.seen(4, false);
        c.trusted();
        c.seen(5, false);
        assert!(c.authed() && c.source() == 5);
        assert!(!c.blocked(), "没有 socket 的永远不算写被挡住");
    }
}

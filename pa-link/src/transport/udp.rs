//! UDP 套接字和分流包装层：每个 `LinkHost` 一个 UDP 套接字，QUIC、STUN、打洞包都从它收发。
//!
//! 包在 quinn 的 `AsyncUdpSocket` 外面一层：`poll_recv` 先调里面那层，再逐个数据报按签名分流——
//! 打洞包、STUN 拷出来放进各自的有界队列（打洞 256 个、STUN 32 个，满了丢新来的），其余一律留给 QUIC。GRO 下一个
//! `RecvMeta` 可能装着多个数据报，按 `stride` 切开逐段判，把留下的段往前挪、改小 `len`；全挪走了就把 `len` 设成 0
//! （quinn 的接收循环遇到 0 长度直接跳过）。
//!
//! 挂了 [`Gate`]（生产）时另外做（没挂的只分流，给测试用）：
//! - 分流时就丢：`a` 在尝试表里查不到的打洞包；不是在等的服务器、事务 ID 的 STUN；生产构建里回环来源的
//!   打洞包和 STUN；
//! - 长包头过滤：交给 QUIC 的长包头段，来源不在进行中尝试的探测地址集合里、也不在 5 秒内刚结束的尝试的集合里，丢掉；
//! - 发送路径的目的地址过滤：往外发的每个数据报（quinn 的、STUN、打洞）目的地址过候选过滤，
//!   不过的丢掉、按发出去了返回 `Ok(())`、记计数；
//! - 客户端连接的本地 IP：交给 QUIC 的段，来源是本端拨过的远端地址的，按 `RecvMeta::dst_ip` 记。
//!
//! 另有 [`IfBind`]：把套接字绑到一块网卡（真机实测时补的，可选、默认不绑）。

use bytes::Bytes;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::sync::mpsc;

use crate::direct::Gate;
use crate::direct::filter::{canonical, outgoing};

/// 打洞包的长度和魔数。
pub const PUNCH_LEN: usize = 38;
pub const PUNCH_MAGIC: [u8; 4] = [0x1F, b'P', b'A', b'L'];
/// STUN 的 magic cookie（RFC 8489）。
pub const STUN_COOKIE: [u8; 4] = crate::stun::MAGIC_COOKIE;

/// 一个数据报分给谁（三条规则，按顺序判）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Punch,
    Stun,
    Quic,
}

/// 按签名分流（协议规定）。
pub fn classify(d: &[u8]) -> Class {
    if d.len() == PUNCH_LEN && d[..4] == PUNCH_MAGIC {
        return Class::Punch;
    }
    if crate::stun::looks_like_stun(d) {
        return Class::Stun;
    }
    Class::Quic
}

/// 分给 STUN / 打洞的一个包。
#[derive(Debug, Clone)]
pub struct SidePacket {
    /// 来源（还原过 IPv4-mapped）。
    pub from: SocketAddr,
    /// 收到它的本地地址（`RecvMeta::dst_ip`，原样；打洞的回应从这里发出去）。
    pub dst_ip: Option<IpAddr>,
    pub class: Class,
    pub data: Bytes,
}

/// 分给打洞、STUN 的两个队列的接收端。
#[derive(Debug)]
pub struct SideRx {
    pub punch: mpsc::Receiver<SidePacket>,
    pub stun: mpsc::Receiver<SidePacket>,
}

/// 分流时就丢掉的原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SideDrop {
    /// 生产构建里回环来源的打洞包、STUN。
    Loopback,
    /// `a` 在尝试表里查不到的打洞包。
    UnknownAttempt,
    /// `a` 查得到，但打洞包版本 / 类型 / HMAC 不对，或来源过不了候选过滤、prflx 已满。
    BadPunch,
    /// 认证过的打洞包是重复重放的随机数，或超过每来源 / 未知来源速率上限。
    PunchRate,
    /// 来源不是在等回应的服务器、或者事务 ID 不是在等的 STUN。
    UnawaitedStun,
}

/// 分流的计数（测试代替抓包用）。
#[derive(Debug, Default)]
pub struct DemuxStats {
    /// 收到、交给 QUIC 的数据报。
    pub quic_in: AtomicU64,
    /// 其中首字节固定位（0x40）为 0 的（两端都关了 grease 时应该恒为 0 个）。
    pub quic_in_fixed_clear: AtomicU64,
    /// quinn 发出去的数据报，以及其中固定位为 0 的。
    pub quic_out: AtomicU64,
    pub quic_out_fixed_clear: AtomicU64,
    /// 分给 STUN / 打洞的（进了队列或者队列满丢掉的），以及队列满丢掉的。
    pub side_in: AtomicU64,
    pub side_dropped: AtomicU64,
    /// 分流时就丢掉的（挂了 `Gate` 才有）：`a` 查不到的、HMAC / 来源不合法的、限速重放的打洞包，不在等的 STUN，回环来源的。
    pub drop_punch_unknown: AtomicU64,
    pub drop_punch_bad: AtomicU64,
    pub drop_punch_rate: AtomicU64,
    pub drop_stun_unawaited: AtomicU64,
    pub drop_loopback: AtomicU64,
    /// 长包头过滤丢掉的。
    pub drop_long_header: AtomicU64,
    /// 发送路径的目的地址过滤挡掉的数据报。
    pub send_blocked: AtomicU64,
}

fn inc(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

/// 分流包装层。
pub struct DemuxSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    punch: mpsc::Sender<SidePacket>,
    stun: mpsc::Sender<SidePacket>,
    gate: Option<Arc<Gate>>,
    pub stats: Arc<DemuxStats>,
}

impl fmt::Debug for DemuxSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DemuxSocket").finish_non_exhaustive()
    }
}

impl DemuxSocket {
    /// `punch_queue` / `stun_queue`：分给打洞、STUN 的包队列长度（256、32）。`gate`：和直连共享的状态（见模块文档）。
    pub fn new(inner: Arc<dyn AsyncUdpSocket>, punch_queue: usize, stun_queue: usize, gate: Option<Arc<Gate>>) -> (Arc<Self>, SideRx) {
        let (ptx, prx) = mpsc::channel(punch_queue.max(1));
        let (stx, srx) = mpsc::channel(stun_queue.max(1));
        let s = DemuxSocket { inner, punch: ptx, stun: stx, gate, stats: Arc::default() };
        (Arc::new(s), SideRx { punch: prx, stun: srx })
    }

    pub fn gate(&self) -> Option<&Arc<Gate>> {
        self.gate.as_ref()
    }

    fn local_is_v6(&self) -> bool {
        self.inner.local_addr().is_ok_and(|a| a.is_ipv6())
    }

    /// 发送路径的目的地址过滤（挂了 `Gate` 才过）：`true` = 挡掉。
    fn blocked(&self, to: SocketAddr) -> bool {
        self.gate.as_ref().is_some_and(|g| !g.filter().allows(canonical(to)))
    }

    /// 发一个非 QUIC 的包（STUN、打洞；测试也用它往对方套接字塞包），不指定来源地址。见 [`send_side_from`](Self::send_side_from)。
    pub fn send_side(&self, to: SocketAddr, data: &[u8]) -> io::Result<()> {
        self.send_side_from(to, data, None)
    }

    /// 发一个非 QUIC 的包。`src_ip`：从哪个本地地址发（打洞的回应填收到探测时的 `dst_ip`；macOS 上 IPv4 的不生效，
    /// 走退路）。往 IPv4 发时转成 IPv4-mapped。目的地址过不了候选过滤的丢掉、按发出去了返回 `Ok(())`；
    /// `WouldBlock` 就丢掉这一个（探测每 200ms 重发、STUN 会重传）。
    pub fn send_side_from(&self, to: SocketAddr, data: &[u8], src_ip: Option<IpAddr>) -> io::Result<()> {
        if self.blocked(to) {
            inc(&self.stats.send_blocked);
            return Ok(());
        }
        let to = outgoing(canonical(to), self.local_is_v6());
        let t = Transmit { destination: to, ecn: None, contents: data, segment_size: None, src_ip };
        match self.inner.try_send(&t) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
            r => r,
        }
    }

    /// 处理一个 `RecvMeta`：分流、挪段，留给 QUIC 的写回 `meta.len`。
    fn filter(&self, buf: &mut [u8], meta: &mut RecvMeta) {
        let len = meta.len.min(buf.len());
        let stride = if meta.stride == 0 { len } else { meta.stride };
        if len == 0 {
            meta.len = 0;
            return;
        }
        let gate = self.gate.as_deref();
        let now = tokio::time::Instant::now();
        let from = canonical(meta.addr);
        let mut w = 0usize;
        let mut o = 0usize;
        let mut to_quic = false;
        while o < len {
            let l = stride.min(len - o);
            let seg = &buf[o..o + l];
            let class = classify(seg);
            if class == Class::Quic {
                // 长包头过滤：只管长包头（首字节 0x80 位为 1），短包头可能来自已有连接迁移过的新地址
                if let Some(g) = gate
                    && seg[0] & 0x80 != 0
                    && !g.long_header_ok(from, now)
                {
                    inc(&self.stats.drop_long_header);
                    o += l;
                    continue;
                }
                inc(&self.stats.quic_in);
                if seg[0] & 0x40 == 0 {
                    inc(&self.stats.quic_in_fixed_clear);
                }
                if w != o {
                    buf.copy_within(o..o + l, w);
                }
                w += l;
                to_quic = true;
            } else {
                if let Some(g) = gate
                    && let Some(c) = g.side_drop(class, from, seg, now)
                {
                    inc(match c {
                        SideDrop::Loopback => &self.stats.drop_loopback,
                        SideDrop::UnknownAttempt => &self.stats.drop_punch_unknown,
                        SideDrop::BadPunch => &self.stats.drop_punch_bad,
                        SideDrop::PunchRate => &self.stats.drop_punch_rate,
                        SideDrop::UnawaitedStun => &self.stats.drop_stun_unawaited,
                    });
                    o += l;
                    continue;
                }
                inc(&self.stats.side_in);
                let p = SidePacket { from, dst_ip: meta.dst_ip, class, data: Bytes::copy_from_slice(seg) };
                let q = if class == Class::Punch { &self.punch } else { &self.stun };
                if q.try_send(p).is_err() {
                    inc(&self.stats.side_dropped);
                }
            }
            o += l;
        }
        if to_quic && let Some(g) = gate {
            g.client_saw(from, meta.dst_ip);
        }
        // 挪完仍然是「前面的段都等于 stride、只有最后一段可能更短」：只有原来的最后一段可能短，留下的话它还在最后
        meta.len = w;
    }
}

impl AsyncUdpSocket for DemuxSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let seg = transmit.segment_size.unwrap_or(transmit.contents.len()).max(1);
        let blocked = self.blocked(transmit.destination);
        for d in transmit.contents.chunks(seg) {
            if blocked {
                inc(&self.stats.send_blocked);
                continue;
            }
            inc(&self.stats.quic_out);
            if d.first().is_some_and(|b| b & 0x40 == 0) {
                inc(&self.stats.quic_out_fixed_clear);
            }
        }
        if blocked {
            // 按发出去了返回，quinn 照常往下走（比如迁移的路径验证到点失败）
            return Ok(());
        }
        self.inner.try_send(transmit)
    }

    fn poll_recv(&self, cx: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
        let n = match self.inner.poll_recv(cx, bufs, meta) {
            Poll::Ready(Ok(n)) => n,
            other => return other,
        };
        for i in 0..n.min(bufs.len()).min(meta.len()) {
            self.filter(&mut bufs[i], &mut meta[i]);
        }
        // 返回的个数不变：全挪走的那些 len = 0，quinn 跳过
        Poll::Ready(Ok(n))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        // 一定要原样转：quinn 按它分配接收缓冲
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

/// 建 UDP 套接字：绑 `[::]` 时是双栈（关掉 `IPV6_V6ONLY`），IPv6 套接字默认优先选稳定地址当发包源地址
/// （Linux `IPV6_ADDR_PREFERENCES = IPV6_PREFER_SRC_PUBLIC`，macOS `IPV6_PREFER_TEMPADDR = 0`；设不上只记 warn）。
/// 测试绑 `127.0.0.1` / `[::1]`。
pub fn bind(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let domain = if addr.is_ipv6() { Domain::IPV6 } else { Domain::IPV4 };
    let s = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        if addr.ip().is_unspecified() {
            s.set_only_v6(false)?;
        }
        if let Err(e) = set_v6_prefer_stable(&s) {
            tracing::warn!(addr = %addr, err = %e, "link: failed to set IPv6 stable source preference, keeping kernel default");
        }
    }
    s.bind(&addr.into())?;
    Ok(s.into())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(unsafe_code)]
fn set_v6_prefer_stable(s: &socket2::Socket) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let v: libc::c_int = libc::IPV6_PREFER_SRC_PUBLIC;
    // SAFETY: s 是刚建的有效 AF_INET6 套接字，v 是合法的 c_int 选项值
    let r = unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_ADDR_PREFERENCES,
            (&v as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if r == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
#[allow(unsafe_code)]
fn set_v6_prefer_stable(s: &socket2::Socket) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    // `<netinet6/in6.h>`：`IPV6_PREFER_TEMPADDR = 63`（macOS 15 SDK 头文件核对；0 = 关掉临时源地址优先，用稳定地址当来源）
    const IPV6_PREFER_TEMPADDR: libc::c_int = 63;
    let v: libc::c_int = 0;
    // SAFETY: s 是刚建的有效 AF_INET6 套接字，v 是合法的 c_int 选项值
    let r = unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            libc::IPPROTO_IPV6,
            IPV6_PREFER_TEMPADDR,
            (&v as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if r == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios")))]
fn set_v6_prefer_stable(_: &socket2::Socket) -> io::Result<()> {
    Ok(())
}

/// 把 Link 的 UDP 套接字绑到一块网卡（真机实测时补的）：本机开着 TUN 模式的 VPN / 代理时默认路由指向 TUN，
/// 通配绑定的套接字发往公网的包（打洞、QUIC、STUN）都被它接走、换了源地址；绑到物理网卡以后按这块网卡的限定路由走。
///
/// 按套接字的族只设一个选项（socket2 的 `bind_device_by_index_v6` / `_v4`）：`[::]` 双栈套接字设 v6 的（macOS
/// `IPV6_BOUND_IF`，IPv4-mapped 的流量也管，协调者真机验证过；再设 `IP_BOUND_IF` 是 EINVAL），IPv4 套接字设 v4 的（macOS
/// `IP_BOUND_IF`）；Linux 两个都是 `SO_BINDTOIFINDEX`（内核 5.7 起第一次设不要权限，已经绑了再设、哪怕同一个号，
/// 没有 `CAP_NET_RAW` 就是 EPERM）。
///
/// 尽力而为：网卡不在、设不上都只记 warn，套接字照常用。按名字给：每次读网卡时（[`refresh`](IfBind::refresh)）
/// 重新解析网卡号；网卡消失或换号（如 `utun4`→`utun6`）时清除失效绑定或按白名单重解析，绝不保留失效 ifindex（`docs/specs/link-protocol.md` §7 第 3 条）。
pub struct IfBind {
    name: String,
    allowlist: Vec<String>,
    /// 同一个套接字的另一个描述符（`try_clone`），只用来设选项；收发都在 quinn 那份上。
    sock: socket2::Socket,
    v6: bool,
    st: std::sync::Mutex<BindSt>,
}

#[derive(Debug, Default)]
struct BindSt {
    /// 现在绑着的网卡号（设成功了的）；失效时必须清成 `None`。
    index: Option<u32>,
    /// 当前实际绑定的网卡名（命中白名单重解析时可能与初始 `name` 不同，如 `utun4`→`utun6`）。
    active_name: Option<String>,
    /// 上一次试过的网卡号：设失败了的不再试，等解析出来的号变了再试（每 5 秒读一次网卡，同样的失败只记一次）。
    tried: Option<u32>,
    /// 已经报过「网卡没了」。
    missing: bool,
}

/// 一次 [`IfBind::refresh`] 的结果（测试看它；生产只看日志）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BindOutcome {
    /// 和上一次一样，什么都没做：已经绑着这个号，或者这个号上次没设上、或者上次已经报过网卡没了。
    Unchanged,
    /// 设上了（初始目标网卡）。
    Bound { index: u32 },
    /// 原目标网卡消失，按企业隧道白名单重解析并改绑到了替代网卡（如 `utun4`→`utun6`）。
    Rebound { name: String, index: u32 },
    /// 网卡消失，已清除原有失效绑定（绝不保留失效 ifindex）。
    Cleared,
    /// 网卡列表里没有这个名字（且此前未绑定）。
    Missing,
    /// 设不上（网卡号无效、没权限、平台不支持）：记 warn，已清除失效绑定，套接字照常收发。
    Failed(io::ErrorKind),
}

impl fmt::Debug for IfBind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IfBind")
            .field("name", &self.name)
            .field("active_name", &self.active_name())
            .field("index", &self.index())
            .finish_non_exhaustive()
    }
}

impl IfBind {
    /// `sock` 是 [`bind`] 建的套接字（交给 quinn 之前调）。复制描述符失败的记 warn、返回 `None`（不绑）。这里还不设选项，
    /// 等第一次 [`refresh`](IfBind::refresh)。
    pub fn new(name: &str, sock: &std::net::UdpSocket) -> Option<IfBind> {
        Self::with_allowlist(name, sock, &[])
    }

    /// 同 [`IfBind::new`]，附带企业/隧道网卡白名单：目标隧道网卡消失或换号时，尝试按白名单重解析存活替代网卡。
    pub fn with_allowlist(name: &str, sock: &std::net::UdpSocket, allowlist: &[String]) -> Option<IfBind> {
        let r = sock.local_addr().and_then(|a| Ok((a.is_ipv6(), sock.try_clone()?)));
        match r {
            Ok((v6, dup)) => {
                Some(IfBind { name: name.to_owned(), allowlist: allowlist.to_vec(), sock: dup.into(), v6, st: Default::default() })
            }
            Err(e) => {
                tracing::warn!(ifname = %name, err = %e, "link: bind-if: cannot dup socket, not binding");
                None
            }
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// 当前实际绑着的网卡名（若经白名单重解析，返回新的网卡名；未绑定时为 `None`）。
    pub fn active_name(&self) -> Option<String> {
        self.st.lock().ok().and_then(|g| g.active_name.clone())
    }

    /// 现在绑着的网卡号；没绑上是 `None`。
    pub fn index(&self) -> Option<u32> {
        self.st.lock().ok().and_then(|g| g.index)
    }

    /// 按网卡列表（`NetEnv::addrs()`）重新解析网卡号：
    /// - 优先按原名查找；原名缺失且原名本身属于企业白名单时，才允许在白名单内重解析存活替代接口（禁止未入白名单的隧道跨绑到白名单接口）；
    /// - 接口彻底消失或换号后无法绑上时，清除内核失效绑定并清空 `index`（绝不保留失效 ifindex，根治静默黑洞）。
    pub fn refresh(&self, addrs: &[crate::netenv::IfAddr]) -> BindOutcome {
        let exact = addrs.iter().find(|a| a.ifname == self.name && a.index != 0).map(|a| (a.ifname.clone(), a.index));
        let target = exact.or_else(|| {
            if self.allowlist.is_empty() || !crate::direct::filter::allowlisted(&self.name, &self.allowlist) {
                return None;
            }
            addrs
                .iter()
                .filter(|a| a.up && a.index != 0 && crate::direct::filter::allowlisted(&a.ifname, &self.allowlist))
                .max_by_key(|a| (a.running, !a.ip.is_unspecified(), a.index))
                .map(|a| (a.ifname.clone(), a.index))
        });

        let Ok(mut st) = self.st.lock() else {
            return BindOutcome::Unchanged;
        };
        let Some((target_name, want)) = target else {
            if let Some(old_idx) = st.index.take() {
                let old_name = st.active_name.take().unwrap_or_else(|| self.name.clone());
                st.missing = true;
                st.tried = None;
                match set_bound_if(&self.sock, self.v6, 0) {
                    Ok(()) => tracing::warn!(
                        ifname = %self.name,
                        old_name = %old_name,
                        old_index = old_idx,
                        "link: bind-if: interface vanished, cleared stale socket binding"
                    ),
                    Err(e) => tracing::warn!(
                        ifname = %self.name,
                        old_name = %old_name,
                        old_index = old_idx,
                        err = %e,
                        "link: bind-if: interface vanished, cleared cached binding (kernel unbind failed)"
                    ),
                }
                return BindOutcome::Cleared;
            }
            if st.missing {
                return BindOutcome::Unchanged;
            }
            st.missing = true;
            st.tried = None;
            tracing::warn!(ifname = %self.name, "link: bind-if: interface not found, leaving unbound");
            return BindOutcome::Missing;
        };

        st.missing = false;
        // 已经绑着这个号就不再设：Linux 上再设一次（哪怕同一个号）没 CAP_NET_RAW 就是 EPERM
        if st.index == Some(want) {
            let prev_name = st.active_name.replace(target_name.clone());
            st.tried = Some(want);
            if prev_name.as_deref() != Some(target_name.as_str()) && target_name != self.name {
                tracing::info!(
                    wanted = %self.name,
                    rebound = %target_name,
                    prev_name = ?prev_name,
                    index = want,
                    "link: bind-if: active interface switched via corp allowlist"
                );
                return BindOutcome::Rebound { name: target_name, index: want };
            }
            return BindOutcome::Unchanged;
        }
        if st.tried == Some(want) {
            return BindOutcome::Unchanged;
        }
        st.tried = Some(want);
        match set_bound_if(&self.sock, self.v6, want) {
            Ok(()) => {
                let prev = st.index.replace(want);
                let prev_name = st.active_name.replace(target_name.clone());
                if target_name != self.name {
                    tracing::info!(
                        wanted = %self.name,
                        rebound = %target_name,
                        prev_name = ?prev_name,
                        prev_index = ?prev,
                        index = want,
                        "link: bind-if: rebound UDP socket via corp allowlist"
                    );
                    BindOutcome::Rebound { name: target_name, index: want }
                } else {
                    tracing::info!(ifname = %target_name, prev_index = ?prev, index = want, "link: bind-if: UDP socket bound to interface");
                    BindOutcome::Bound { index: want }
                }
            }
            Err(e) => {
                // 目标网卡已换号：若旧 ifindex 已不再属于当前接口，清除内核失效绑定并清空缓存，避免静默黑洞
                if let Some(old_idx) = st.index {
                    let old_still_mine = addrs.iter().any(|a| a.index == old_idx && a.ifname == target_name);
                    if !old_still_mine {
                        st.index = None;
                        st.active_name = None;
                        let unbind = set_bound_if(&self.sock, self.v6, 0);
                        tracing::warn!(
                            ifname = %target_name,
                            want_index = want,
                            stale_index = old_idx,
                            err = %e,
                            unbind_ok = unbind.is_ok(),
                            "link: bind-if: rebind failed, cleared stale binding to avoid blackhole"
                        );
                        return BindOutcome::Failed(e.kind());
                    }
                }
                tracing::warn!(ifname = %target_name, index = want, bound = ?st.index, err = %e, "link: bind-if: failed");
                BindOutcome::Failed(e.kind())
            }
        }
    }
}

/// 按族设一个（见 [`IfBind`]）。Linux、macOS 是同一个 socket2 接口，没有只在一边编的分支。
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios"))]
fn set_bound_if(s: &socket2::Socket, v6: bool, index: u32) -> io::Result<()> {
    let i = std::num::NonZeroU32::new(index);
    if v6 { s.bind_device_by_index_v6(i) } else { s.bind_device_by_index_v4(i) }
}

/// 别的平台：不支持，按设不上处理（记 warn、不绑）。
#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios")))]
fn set_bound_if(_: &socket2::Socket, _: bool, _: u32) -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "binding a socket to an interface is not supported on this platform"))
}

#[cfg(test)]
mod tests;

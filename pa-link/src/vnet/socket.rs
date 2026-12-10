//! `VirtualNet` 上的 UDP 套接字：实现 quinn 0.11 的 `AsyncUdpSocket`（能直接当分流包装层里面那层、给 quinn 用），
//! 另有给测试手工收发的接口（[`VSocket::send_to`]、[`VSocket::recv`]）。
//!
//! - 绑 `[::]:p`（默认关 `IPV6_V6ONLY`）是双栈：收到的 IPv4 来源报成 IPv4-mapped 的 IPv6 地址（和真的双栈套接字一样，
//!   quinn 拿它当连接的远端地址），`dst_ip` 也报 IPv4-mapped（quinn-udp 0.5.16 在 IPv6 套接字上只开 `IPV6_RECVPKTINFO`，
//!   Linux、macOS 实测都是 `::ffff:a.b.c.d`）；往 IPv4-mapped 地址发会先还原成 IPv4。往不带 mapped 的 IPv4 地址发，默认按
//!   macOS 丢掉（[`SockOpts::v4_mapped_only`]）。
//! - 收包时填 `RecvMeta::dst_ip`（包是发到这台机器哪个地址的，回应从目的地址发出去）；发包认 `Transmit::src_ip`
//!   （可以设成 IPv4 不认，模拟 macOS：[`SockOpts::v4_src_ip_ignored`]）。
//! - GRO：`gro_segments > 1` 时，把队列里挨着的、同一来源、同一目的地址、长度一样的几个数据报拼成一个 `RecvMeta`
//!   （`stride` 是第一个的长度，最后一个可以更短），照 Linux GRO 的样子（分流的切段和挪段要测它）。
//! - GSO：`gso_segments > 1` 时 quinn 会发带 `segment_size` 的 `Transmit`，这里按段切开、逐个发。
//! - 只支持一个读者：quinn 和测试不要同时读同一个套接字（只记一个 waker）。

use bytes::Bytes;
use quinn::udp::{EcnCodepoint, RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use std::collections::VecDeque;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};

use super::link::DropReason;
use super::{HostId, Inner};

/// 收到的一个数据报。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Datagram {
    /// 来源（接收方看到的，经过 NAT 改写；IPv4 不报成 IPv4-mapped）。
    pub src: SocketAddr,
    /// 目的地（这台机器的哪个地址、哪个端口）。
    pub dst: SocketAddr,
    pub data: Bytes,
    pub ecn: Option<EcnCodepoint>,
}

/// 套接字选项。
#[derive(Clone, Debug)]
pub struct SockOpts {
    /// 一个 `RecvMeta` 最多拼几个数据报（`max_receive_segments`；1 = 不拼）。
    pub gro_segments: usize,
    /// 一个 `Transmit` 最多几段（`max_transmit_segments`；1 = 不用 GSO）。
    pub gso_segments: usize,
    /// 接收缓冲（字节，按载荷算），满了丢新来的。
    pub rcvbuf: usize,
    /// 绑 `[::]` 时只收发 IPv6（默认 false：双栈）。
    pub v6only: bool,
    /// 收包时填 `dst_ip`（false：模拟拿不到目的地址的平台）。
    pub dst_ip: bool,
    /// 双栈套接字往 IPv4 发只认 IPv4-mapped 的目的地址（默认 true，macOS 的行为）：目的地址是 `SocketAddr::V4` 的包
    /// 丢掉、记 `DropReason::Family`，`try_send` 照样返回 `Ok`（macOS 的 `sendto` 报 `EINVAL`，quinn-udp 0.5.16 只记一条
    /// warn、返回 `Ok`）。false 是 Linux 的行为：照发。默认取严格的：转成 IPv4-mapped 在两个平台都对。
    pub v4_mapped_only: bool,
    /// IPv4 的包不认 `Transmit::src_ip`、按「路由」选来源（目的地址族的第一个网卡地址）：模拟 macOS 上的 quinn-udp 0.5.16，
    /// 它给 IPv4 指定来源用的两种控制消息（`IP_RECVDSTADDR`、带 IPv4-mapped 地址的 `IPV6_PKTINFO`）macOS 都忽略。
    /// 默认 false（Linux 的行为：认）。这一处没有两个平台都对的写法，多宿主的用例本来就要两种都跑，默认值只管没写明的
    /// 用例（几乎都是同族只有一个地址的机器，两种结果一样）；vnet 里包装层自己发的包也只能经 `Transmit::src_ip` 指定来源，
    /// 而真 macOS 上包装层自己带 `IP_PKTINFO` 发是生效的，默认生效和它对得上。IPv6 两个平台都认。
    pub v4_src_ip_ignored: bool,
}

impl Default for SockOpts {
    fn default() -> Self {
        SockOpts {
            gro_segments: 1,
            gso_segments: 1,
            rcvbuf: 4 << 20,
            v6only: false,
            dst_ip: true,
            v4_mapped_only: true,
            v4_src_ip_ignored: false,
        }
    }
}

/// 计数。
#[derive(Debug, Default)]
pub struct SockStats {
    /// 收到的数据报（拼起来的按段数算）。
    pub received: AtomicU64,
    /// 拼了不止一段的 `RecvMeta` 个数。
    pub gro_batches: AtomicU64,
    /// 带 `segment_size` 的 `Transmit` 个数。
    pub gso_sends: AtomicU64,
}

#[derive(Default)]
struct RecvQ {
    dgrams: VecDeque<Datagram>,
    bytes: usize,
    waker: Option<Waker>,
}

impl RecvQ {
    fn pop(&mut self) -> Option<Datagram> {
        let d = self.dgrams.pop_front()?;
        self.bytes -= d.data.len();
        Some(d)
    }
}

/// 套接字两边（网络和用户）共享的东西。
pub(crate) struct SockShared {
    q: Mutex<RecvQ>,
    pub opts: SockOpts,
    pub stats: SockStats,
}

impl SockShared {
    pub fn new(opts: SockOpts) -> SockShared {
        SockShared { q: Mutex::default(), opts, stats: SockStats::default() }
    }

    fn q(&self) -> MutexGuard<'_, RecvQ> {
        self.q.lock().expect("vnet socket recvq 锁已中毒")
    }

    /// 放进接收队列；返回要叫醒的读者。
    pub fn push(&self, d: Datagram) -> Result<Option<Waker>, DropReason> {
        let mut q = self.q();
        if q.bytes + d.data.len() > self.opts.rcvbuf {
            return Err(DropReason::RcvBuf);
        }
        q.bytes += d.data.len();
        q.dgrams.push_back(d);
        Ok(q.waker.take())
    }
}

/// `VirtualNet` 上的一个 UDP 套接字。`Arc<VSocket>` 可以直接当 `Arc<dyn quinn::AsyncUdpSocket>` 用。
/// 丢掉最后一个引用就解绑（端口空出来）。
pub struct VSocket {
    pub(crate) net: Arc<Inner>,
    pub(crate) host: HostId,
    pub(crate) port: u16,
    pub(crate) bind_ip: IpAddr,
    pub(crate) v6only: bool,
    pub(crate) id: u64,
    pub(crate) shared: Arc<SockShared>,
}

impl fmt::Debug for VSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VSocket").field("host", &self.host).field("local", &self.local()).finish_non_exhaustive()
    }
}

impl VSocket {
    fn local(&self) -> SocketAddr {
        SocketAddr::new(self.bind_ip, self.port)
    }

    /// 绑定的地址（`[::]:p`、`0.0.0.0:p` 或者具体地址）。
    pub fn local_addr(&self) -> SocketAddr {
        self.local()
    }

    pub fn host(&self) -> HostId {
        self.host
    }

    /// 发一个数据报，源地址由「路由」选：通配套接字直接取目的地址族的第一个网卡地址（真机内核按路由表选，多宿主用例的结果
    /// 取决于加网卡的顺序）。在发送这一侧就丢了的（族不对、源地址不对、超 MTU、上行黑洞 / 丢包 / 限速）返回原因；
    /// 之后在路上丢的只记在 `VirtualNet::stats` 里。
    pub fn send_to(&self, data: &[u8], to: SocketAddr) -> Result<(), DropReason> {
        self.net.send(self, to, None, data, None)
    }

    /// 同上，但指定源地址（`Transmit::src_ip`；必须是这台机器的地址；开了 `v4_src_ip_ignored` 时 IPv4 不认）。
    pub fn send_from(&self, data: &[u8], to: SocketAddr, src_ip: IpAddr) -> Result<(), DropReason> {
        self.net.send(self, to, Some(src_ip), data, None)
    }

    /// 取一个收到的数据报（不拼 GRO）。
    pub fn try_recv(&self) -> Option<Datagram> {
        let d = self.shared.q().pop()?;
        self.shared.stats.received.fetch_add(1, Ordering::Relaxed);
        Some(d)
    }

    /// 等一个数据报（不拼 GRO）。可以取消：取消时不会丢包。
    pub async fn recv(&self) -> Datagram {
        std::future::poll_fn(|cx| {
            let mut q = self.shared.q();
            match q.pop() {
                Some(d) => {
                    self.shared.stats.received.fetch_add(1, Ordering::Relaxed);
                    Poll::Ready(d)
                }
                None => {
                    q.waker = Some(cx.waker().clone());
                    Poll::Pending
                }
            }
        })
        .await
    }

    /// 把收到的全部取出来。
    pub fn drain(&self) -> Vec<Datagram> {
        std::iter::from_fn(|| self.try_recv()).collect()
    }

    /// 接收队列里还有几个。
    pub fn queued(&self) -> usize {
        self.shared.q().dgrams.len()
    }

    pub fn stats(&self) -> &SockStats {
        &self.shared.stats
    }

    /// 双栈套接字上 IPv4 的来源报成 IPv4-mapped（quinn 拿 `RecvMeta::addr` 当远端地址，发包时也用这个形式）。
    fn quinn_src(&self, a: SocketAddr) -> SocketAddr {
        match (a, self.bind_ip) {
            (SocketAddr::V4(v4), IpAddr::V6(_)) => SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port()),
            _ => a,
        }
    }

    /// 双栈套接字上 IPv4 的目的地址（`RecvMeta::dst_ip`）也报成 IPv4-mapped（Linux、macOS 实测都是这样）。
    fn quinn_dst(&self, ip: IpAddr) -> IpAddr {
        match (ip, self.bind_ip) {
            (IpAddr::V4(v4), IpAddr::V6(_)) => IpAddr::V6(v4.to_ipv6_mapped()),
            _ => ip,
        }
    }
}

impl Drop for VSocket {
    fn drop(&mut self) {
        self.net.unbind(self.host, self.port, self.id);
    }
}

#[derive(Debug)]
struct Writable;

impl UdpPoller for Writable {
    fn poll_writable(self: Pin<&mut Self>, _: &mut Context) -> Poll<io::Result<()>> {
        // 发送从不阻塞（不模拟发送缓冲满）
        Poll::Ready(Ok(()))
    }
}

impl AsyncUdpSocket for VSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable)
    }

    fn try_send(&self, t: &Transmit) -> io::Result<()> {
        if t.segment_size.is_some() {
            self.shared.stats.gso_sends.fetch_add(1, Ordering::Relaxed);
        }
        let seg = t.segment_size.unwrap_or(t.contents.len()).max(1);
        for d in t.contents.chunks(seg) {
            // 和真的 quinn-udp 一样：发送失败（这里是被丢了）不报错，UDP 本来就会丢
            let _ = self.net.send(self, t.destination, t.src_ip, d, t.ecn);
        }
        Ok(())
    }

    fn poll_recv(&self, cx: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
        let mut q = self.shared.q();
        if q.dgrams.is_empty() {
            q.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let gro = self.shared.opts.gro_segments.max(1);
        let mut n = 0;
        while n < bufs.len().min(meta.len()) {
            let Some(first) = q.pop() else { break };
            let buf = &mut bufs[n];
            // 比缓冲长的截断（MSG_TRUNC）；quinn 的缓冲按 MTU 分，正常不会
            let l = first.data.len().min(buf.len());
            buf[..l].copy_from_slice(&first.data[..l]);
            let stride = l;
            let mut len = l;
            let mut segs = 1u64;
            if l == first.data.len() && stride > 0 {
                while (segs as usize) < gro {
                    let Some(next) = q.dgrams.front() else { break };
                    let nl = next.data.len();
                    if next.src != first.src
                        || next.dst.ip() != first.dst.ip()
                        || next.ecn != first.ecn
                        || nl == 0
                        || nl > stride
                        || len + nl > buf.len()
                    {
                        break;
                    }
                    let Some(next) = q.pop() else { break };
                    buf[len..len + nl].copy_from_slice(&next.data);
                    len += nl;
                    segs += 1;
                    if nl < stride {
                        // 短的那段只能是最后一段
                        break;
                    }
                }
            }
            meta[n] = RecvMeta {
                addr: self.quinn_src(first.src),
                len,
                stride,
                ecn: first.ecn,
                dst_ip: self.shared.opts.dst_ip.then(|| self.quinn_dst(first.dst.ip())),
            };
            self.shared.stats.received.fetch_add(segs, Ordering::Relaxed);
            if segs > 1 {
                self.shared.stats.gro_batches.fetch_add(1, Ordering::Relaxed);
            }
            n += 1;
        }
        Poll::Ready(Ok(n))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local())
    }

    fn max_transmit_segments(&self) -> usize {
        self.shared.opts.gso_segments.max(1)
    }

    fn max_receive_segments(&self) -> usize {
        self.shared.opts.gro_segments.max(1)
    }

    fn may_fragment(&self) -> bool {
        false
    }
}

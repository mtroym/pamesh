//! TURN 套接字层（中继 UDP 无权限洪泛有界收包保护 + `Grant.kick` 实时删分配并 `Out::CloseTcp`）。

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::events::Events;
use crate::fields;
use crate::stun;
use crate::turn::frame::Deframer;
use crate::turn::msg;
use crate::turn::server::{C, Five, MemberChecker, Out, Ports, Server, Via};

/// 每条 TCP 连接的媒体下行队列最多几帧。
pub(crate) const TCP_QUEUE: usize = 32;
/// 每条 TCP 连接独立的 STUN 控制回应队列最多几帧。
pub(crate) const TCP_CTL_QUEUE: usize = 16;
/// 单条 STUN 控制回应预算上界。
pub(crate) const MAX_CTL_FRAME: usize = 512;
/// TCP 上写一帧最多等多久。
pub(crate) const TCP_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const TCP_READ: usize = 4096;
pub(crate) const LISTEN_BUF: usize = 64 << 10;
pub(crate) const RELAY_RCVBUF: usize = 32 << 10;
pub(crate) const RELAY_SNDBUF: usize = 16 << 10;
pub(crate) const LISTEN_RECV_LIM: stun::RecvLim = stun::RecvLim::PROD;
/// 已授权中继包收包速率上限（5000 pps）。
pub(crate) const RELAY_RECV_LIM: stun::RecvLim = stun::RecvLim { rate: 5_000, burst: 500, batch: 125 };
/// 未授权中继包有界收包保护：独立于授权包闸门，50k pps 以下不影响授权下行，极端洪泛按批休眠保护 CPU，并每 64 包让出调度。
pub(crate) const RELAY_UNPERM_RECV_LIM: stun::RecvLim = stun::RecvLim { rate: 100_000, burst: 10_000, batch: 1_000 };
const UNPERM_YIELD_EVERY: u32 = 64;
const TICK: Duration = Duration::from_secs(1);
pub(crate) const PERM_SNAP_BYTES: usize = crate::turn::server::MAX_PERMS * std::mem::size_of::<Ipv4Addr>() + 64;

#[derive(Clone, Copy)]
pub(crate) struct NetLimits {
    pub(crate) listen_recv: stun::RecvLim,
    pub(crate) relay_recv: stun::RecvLim,
    pub(crate) relay_unperm_recv: stun::RecvLim,
    pub(crate) tcp_write_timeout: Duration,
}

impl NetLimits {
    pub(crate) const PROD: NetLimits = NetLimits {
        listen_recv: LISTEN_RECV_LIM,
        relay_recv: RELAY_RECV_LIM,
        relay_unperm_recv: RELAY_UNPERM_RECV_LIM,
        tcp_write_timeout: TCP_WRITE_TIMEOUT,
    };
}

pub(crate) struct Shared {
    st: Mutex<State>,
    udp: Vec<Arc<UdpSocket>>,
    tasks: TaskTracker,
    stop: CancellationToken,
    net_lim: NetLimits,
    checker: Option<Arc<dyn MemberChecker>>,
    send_err: AtomicU64,
    queue_full: AtomicU64,
    throttled: AtomicU64,
    relay_noperm: AtomicU64,
}

#[derive(Clone)]
struct TcpTx {
    ctl: mpsc::Sender<Vec<u8>>,
    data: mpsc::Sender<Vec<u8>>,
}

struct State {
    core: Server,
    relays: HashMap<u16, Relay>,
    tcp: HashMap<u64, TcpTx>,
    next_tcp: u64,
    /// 已挂载 `Grant.kick` 监听任务的活跃成员集合（成员全部分配归零时取消并回收）
    kick_watched: HashMap<String, CancellationToken>,
}

struct Relay {
    sock: Arc<UdpSocket>,
    stop: CancellationToken,
    perms: Arc<PermSnap>,
}

struct PermSnap(Mutex<Vec<Ipv4Addr>>);

impl PermSnap {
    fn new() -> PermSnap {
        PermSnap(Mutex::new(Vec::with_capacity(crate::turn::server::MAX_PERMS)))
    }

    fn lock(&self) -> MutexGuard<'_, Vec<Ipv4Addr>> {
        self.0.lock().expect("turn perm snap mutex poisoned (fail-closed)")
    }

    fn allows(&self, from: SocketAddr) -> bool {
        let SocketAddr::V4(a) = from else { return false };
        self.lock().contains(a.ip())
    }

    fn set(&self, perms: &[(Ipv4Addr, Instant)]) {
        let mut g = self.lock();
        g.clear();
        g.extend(perms.iter().map(|p| p.0));
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.st.lock().expect("turn state mutex poisoned (fail-closed)")
    }

    fn flush_atomics(&self, core: &mut Server) {
        let se = self.send_err.swap(0, Ordering::Relaxed);
        if se > 0 {
            core.n.add(C::SendErr, se);
        }
        let qf = self.queue_full.swap(0, Ordering::Relaxed);
        if qf > 0 {
            core.n.add(C::QueueFull, qf);
        }
        let th = self.throttled.swap(0, Ordering::Relaxed);
        if th > 0 {
            core.n.add(C::Throttled, th);
        }
        let np = self.relay_noperm.swap(0, Ordering::Relaxed);
        if np > 0 {
            core.n.add(C::NoPerm, np);
        }
    }

    #[cfg(test)]
    pub(crate) fn with_core<T>(&self, f: impl FnOnce(&Server) -> T) -> T {
        let mut g = self.lock();
        self.flush_atomics(&mut g.core);
        f(&g.core)
    }
}

/// 检查并挂载新分配成员的 `Grant.kick` 实时监听任务（锁内收集成员名、锁外查询并挂载，避免锁序耦合）。
fn ensure_kick_watchers(sh: &Arc<Shared>, newly: Vec<(String, CancellationToken)>) {
    let Some(chk) = &sh.checker else { return };
    for (member, watch_stop) in newly {
        if watch_stop.is_cancelled() {
            continue;
        }
        match chk.turn_kick_token(&member) {
            Some(kick) => {
                let sh2 = sh.clone();
                let mem = member.clone();
                sh.tasks.spawn(async move {
                    tokio::select! {
                        biased;
                        _ = watch_stop.cancelled() => {}
                        _ = kick.cancelled() => {
                            let mut outs = Vec::new();
                            let mut ops = Vec::new();
                            {
                                let mut g = sh2.lock();
                                let st = &mut *g;
                                if let Some(tok) = st.kick_watched.remove(&mem) {
                                    tok.cancel();
                                }
                                st.core.kick_member(Instant::now(), &mem, &mut Opener { relays: &mut st.relays, sh: &sh2 }, &mut outs);
                                collect_sends(&sh2, st, &mut outs, &mut ops);
                            }
                            flush_sends(&sh2, &mut ops);
                        }
                    }
                });
            }
            None => {
                // 极窄窗口内已被吊销/冻结：立即清理分配与 TCP
                let mut outs = Vec::new();
                let mut ops = Vec::new();
                {
                    let mut g = sh.lock();
                    let st = &mut *g;
                    if let Some(tok) = st.kick_watched.remove(&member) {
                        tok.cancel();
                    }
                    st.core.kick_member(Instant::now(), &member, &mut Opener { relays: &mut st.relays, sh }, &mut outs);
                    collect_sends(sh, st, &mut outs, &mut ops);
                }
                flush_sends(sh, &mut ops);
            }
        }
    }
}

fn prune_kick_watched(st: &mut State) {
    if st.kick_watched.is_empty() {
        return;
    }
    let active = st.core.active_members();
    st.kick_watched.retain(|m, cancel| {
        if active.iter().any(|a| a == m) {
            true
        } else {
            cancel.cancel();
            false
        }
    });
}

fn collect_new_kick_members(st: &mut State, stop: &CancellationToken, has_checker: bool) -> Vec<(String, CancellationToken)> {
    if !has_checker {
        return Vec::new();
    }
    let active = st.core.active_members();
    st.kick_watched.retain(|m, cancel| {
        if active.iter().any(|a| a == m) {
            true
        } else {
            cancel.cancel();
            false
        }
    });
    let mut newly = Vec::new();
    for m in active {
        if !st.kick_watched.contains_key(&m) {
            let watch_stop = stop.child_token();
            st.kick_watched.insert(m.clone(), watch_stop.clone());
            newly.push((m, watch_stop));
        }
    }
    newly
}

struct Opener<'a> {
    relays: &'a mut HashMap<u16, Relay>,
    sh: &'a Arc<Shared>,
}

impl Ports for Opener<'_> {
    fn open(&mut self, port: u16) -> bool {
        let Ok(s) = bind_relay(port) else { return false };
        let sock = Arc::new(s);
        let stop = self.sh.stop.child_token();
        let perms = Arc::new(PermSnap::new());
        self.sh.tasks.spawn(relay_loop(self.sh.clone(), port, sock.clone(), perms.clone(), stop.clone()));
        self.relays.insert(port, Relay { sock, stop, perms });
        true
    }

    fn close(&mut self, port: u16) {
        if let Some(r) = self.relays.remove(&port) {
            r.stop.cancel();
        }
    }

    fn perms(&mut self, port: u16, perms: &[(Ipv4Addr, Instant)]) {
        if let Some(r) = self.relays.get(&port) {
            r.perms.set(perms);
        }
    }
}

fn bind_relay(port: u16) -> io::Result<UdpSocket> {
    let s = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    s.set_recv_buffer_size(RELAY_RCVBUF)?;
    s.set_send_buffer_size(RELAY_SNDBUF)?;
    s.set_nonblocking(true)?;
    s.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)).into())?;
    UdpSocket::from_std(s.into())
}

enum SendOp {
    UdpClient { sock: Arc<UdpSocket>, to: SocketAddr, local: Option<stun::Local>, data: Vec<u8> },
    UdpPeer { sock: Arc<UdpSocket>, to: SocketAddrV4, data: Vec<u8> },
    Tcp { tx: mpsc::Sender<Vec<u8>>, data: Vec<u8> },
}

fn collect_sends(sh: &Shared, st: &mut State, outs: &mut Vec<Out>, ops: &mut Vec<SendOp>) {
    for o in outs.drain(..) {
        match o {
            Out::Client { to, data, ctl } => match to.via {
                Via::Udp { sock, dst } => {
                    let Some(s) = sh.udp.get(sock as usize).cloned() else { continue };
                    let local = dst.map(|ip| stun::Local { ip, ifindex: 0 });
                    ops.push(SendOp::UdpClient { sock: s, to: to.from, local, data });
                }
                Via::Tcp(id) => {
                    if let Some(t) = st.tcp.get(&id) {
                        debug_assert!(!ctl || data.len() <= MAX_CTL_FRAME, "控制回应超长：{} > {MAX_CTL_FRAME}", data.len());
                        let tx = if ctl { t.ctl.clone() } else { t.data.clone() };
                        ops.push(SendOp::Tcp { tx, data });
                    }
                }
            },
            Out::Peer { port, to, data } => {
                if let Some(r) = st.relays.get(&port) {
                    ops.push(SendOp::UdpPeer { sock: r.sock.clone(), to, data });
                }
            }
            Out::CloseTcp(id) => {
                st.tcp.remove(&id);
            }
        }
    }
}

fn flush_sends(sh: &Shared, ops: &mut Vec<SendOp>) {
    for op in ops.drain(..) {
        match op {
            SendOp::UdpClient { sock, to, local, data } => {
                if stun::try_send(&sock, &data, to, local).is_err() {
                    sh.send_err.fetch_add(1, Ordering::Relaxed);
                }
            }
            SendOp::UdpPeer { sock, to, data } => {
                if sock.try_send_to(&data, SocketAddr::V4(to)).is_err() {
                    sh.send_err.fetch_add(1, Ordering::Relaxed);
                }
            }
            SendOp::Tcp { tx, data } => {
                if tx.try_send(data).is_err() {
                    sh.queue_full.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
}

async fn pause(stop: &CancellationToken) -> bool {
    tokio::select! {
        _ = stop.cancelled() => false,
        _ = tokio::time::sleep(Duration::from_millis(50)) => true,
    }
}

async fn udp_loop(sh: Arc<Shared>, idx: usize) {
    let Some(sock) = sh.udp.get(idx).cloned() else { return };
    let mut buf = vec![0u8; msg::MAX_MSG + 1];
    let mut outs = Vec::new();
    let mut ops = Vec::new();
    let mut gate = stun::RecvGate::new(sh.net_lim.listen_recv, Instant::now());
    loop {
        let r = tokio::select! {
            _ = sh.stop.cancelled() => return,
            r = stun::recv(&sock, &mut buf) => r,
        };
        let (n, from, local) = match r {
            Ok(x) => x,
            Err(_) => {
                sh.lock().core.n.bump(C::RecvErr);
                if !pause(&sh.stop).await {
                    return;
                }
                continue;
            }
        };
        let now = Instant::now();
        if let Some(wait) = gate.take(now) {
            sh.throttled.fetch_add(1, Ordering::Relaxed);
            tokio::select! {
                _ = sh.stop.cancelled() => return,
                _ = tokio::time::sleep(wait) => continue,
            }
        }
        let newly = {
            let mut g = sh.lock();
            let st = &mut *g;
            if n > msg::MAX_MSG {
                st.core.n.bump(C::TooBig);
                continue;
            }
            let five = Five { via: Via::Udp { sock: idx as u8, dst: local.map(|l| l.ip) }, from };
            st.core.on_client(now, five, &buf[..n], &mut Opener { relays: &mut st.relays, sh: &sh }, &mut outs);
            collect_sends(&sh, st, &mut outs, &mut ops);
            collect_new_kick_members(st, &sh.stop, sh.checker.is_some())
        };
        flush_sends(&sh, &mut ops);
        if !newly.is_empty() {
            ensure_kick_watchers(&sh, newly);
        }
    }
}

async fn relay_loop(sh: Arc<Shared>, port: u16, sock: Arc<UdpSocket>, perms: Arc<PermSnap>, stop: CancellationToken) {
    let mut buf = vec![0u8; msg::MAX_DATA + 1];
    let mut outs = Vec::new();
    let mut ops = Vec::new();
    let t0 = Instant::now();
    let mut gate = stun::RecvGate::new(sh.net_lim.relay_recv, t0);
    let mut unperm_gate = stun::RecvGate::new(sh.net_lim.relay_unperm_recv, t0);
    let mut unperm_streak = 0u32;
    loop {
        let r = tokio::select! {
            _ = stop.cancelled() => return,
            r = sock.recv_from(&mut buf) => r,
        };
        let (n, from) = match r {
            Ok(x) => x,
            Err(_) => {
                sh.lock().core.n.bump(C::RecvErr);
                if !pause(&stop).await {
                    return;
                }
                continue;
            }
        };
        // 无权限包不进授权包闸门（保住授权下行不被挤占），同时过独立有界无权限闸门与周期让步，防无上限 CPU 洪泛
        if !perms.allows(from) {
            sh.relay_noperm.fetch_add(1, Ordering::Relaxed);
            if let Some(wait) = unperm_gate.take(Instant::now()) {
                tokio::select! {
                    _ = stop.cancelled() => return,
                    _ = tokio::time::sleep(wait) => continue,
                }
            }
            unperm_streak = unperm_streak.wrapping_add(1);
            if unperm_streak.is_multiple_of(UNPERM_YIELD_EVERY) {
                tokio::task::yield_now().await;
            }
            continue;
        }
        unperm_streak = 0;
        let now = Instant::now();
        if let Some(wait) = gate.take(now) {
            sh.throttled.fetch_add(1, Ordering::Relaxed);
            tokio::select! {
                _ = stop.cancelled() => return,
                _ = tokio::time::sleep(wait) => continue,
            }
        }
        {
            let mut g = sh.lock();
            let st = &mut *g;
            st.core.on_peer(now, port, from, &buf[..n], &mut outs);
            collect_sends(&sh, st, &mut outs, &mut ops);
        }
        flush_sends(&sh, &mut ops);
    }
}

async fn tcp_accept(sh: Arc<Shared>, ln: TcpListener) {
    let mut outs = Vec::new();
    let mut ops = Vec::new();
    loop {
        let r = tokio::select! {
            _ = sh.stop.cancelled() => return,
            r = ln.accept() => r,
        };
        let (s, from) = match r {
            Ok(x) => x,
            Err(_) => {
                sh.lock().core.n.bump(C::RecvErr);
                if !pause(&sh.stop).await {
                    return;
                }
                continue;
            }
        };
        crate::tune(&s);
        #[cfg(not(target_os = "linux"))]
        crate::sock::inherit_send_buf(&ln, &s);
        let _ = socket2::SockRef::from(&s).set_linger(Some(Duration::ZERO));
        let rx = {
            let mut g = sh.lock();
            let st = &mut *g;
            st.next_tcp += 1;
            let id = st.next_tcp;
            let ok = st.core.tcp_open(Instant::now(), id, from, &mut outs);
            collect_sends(&sh, st, &mut outs, &mut ops);
            if !ok {
                None
            } else {
                let (ctl_tx, ctl_rx) = mpsc::channel(TCP_CTL_QUEUE);
                let (data_tx, data_rx) = mpsc::channel(TCP_QUEUE);
                st.tcp.insert(id, TcpTx { ctl: ctl_tx, data: data_tx });
                Some((id, ctl_rx, data_rx))
            }
        };
        flush_sends(&sh, &mut ops);
        let Some((id, ctl_rx, data_rx)) = rx else { continue };
        sh.tasks.spawn(tcp_conn(sh.clone(), id, s, from, ctl_rx, data_rx));
    }
}

async fn tcp_conn(
    sh: Arc<Shared>,
    id: u64,
    s: TcpStream,
    from: SocketAddr,
    ctl_rx: mpsc::Receiver<Vec<u8>>,
    data_rx: mpsc::Receiver<Vec<u8>>,
) {
    let (rd, wr) = s.into_split();
    serve_stream(&sh, id, from, rd, wr, ctl_rx, data_rx).await;
    let mut g = sh.lock();
    let st = &mut *g;
    st.tcp.remove(&id);
    st.core.tcp_closed(Instant::now(), id, &mut Opener { relays: &mut st.relays, sh: &sh });
    prune_kick_watched(st);
}

async fn serve_stream<R, W>(
    sh: &Arc<Shared>,
    id: u64,
    from: SocketAddr,
    mut rd: R,
    mut wr: W,
    mut ctl_rx: mpsc::Receiver<Vec<u8>>,
    mut data_rx: mpsc::Receiver<Vec<u8>>,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let five = Five { via: Via::Tcp(id), from };
    let wto = sh.net_lim.tcp_write_timeout;
    let writer = async {
        loop {
            let next = match ctl_rx.try_recv() {
                Ok(f) => Some(f),
                Err(_) => tokio::select! {
                    biased;
                    f = ctl_rx.recv() => f,
                    f = data_rx.recv() => f,
                },
            };
            let Some(f) = next else { return };
            match tokio::time::timeout(wto, wr.write_all(&f)).await {
                Ok(Ok(())) => {}
                _ => return,
            }
        }
    };
    let reader = async {
        let mut df = Deframer::new();
        let mut buf = vec![0u8; TCP_READ];
        let mut frames: Vec<Vec<u8>> = Vec::new();
        let mut outs = Vec::new();
        let mut ops = Vec::new();
        loop {
            let n = match rd.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            let r = df.feed(&buf[..n], |frame| frames.push(frame.to_vec()));
            let now = Instant::now();
            for frame in frames.drain(..) {
                let newly = {
                    let mut g = sh.lock();
                    let st = &mut *g;
                    st.core.on_client(now, five, &frame, &mut Opener { relays: &mut st.relays, sh }, &mut outs);
                    collect_sends(sh, st, &mut outs, &mut ops);
                    collect_new_kick_members(st, &sh.stop, sh.checker.is_some())
                };
                flush_sends(sh, &mut ops);
                if !newly.is_empty() {
                    ensure_kick_watchers(sh, newly);
                }
            }
            if r.is_err() {
                sh.lock().core.n.bump(C::FrameErr);
                return;
            }
        }
    };
    tokio::select! {
        _ = writer => {}
        _ = reader => {}
        _ = sh.stop.cancelled() => {}
    }
}

async fn ticker(sh: Arc<Shared>) {
    let mut t = tokio::time::interval(TICK);
    t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut outs = Vec::new();
    let mut ops = Vec::new();
    loop {
        tokio::select! {
            _ = sh.stop.cancelled() => return,
            _ = t.tick() => {}
        }
        {
            let mut g = sh.lock();
            let st = &mut *g;
            st.core.tick(Instant::now(), &mut Opener { relays: &mut st.relays, sh: &sh }, &mut outs);
            prune_kick_watched(st);
            collect_sends(&sh, st, &mut outs, &mut ops);
        }
        flush_sends(&sh, &mut ops);
    }
}

pub(crate) async fn report(sh: Arc<Shared>, ev: Events, every: Duration) {
    let snap = |sh: &Shared| {
        let mut g = sh.lock();
        sh.flush_atomics(&mut g.core);
        (g.core.n.snapshot(), g.core.allocs(), g.core.tcp_conns())
    };
    let mut last: Vec<(String, u64)> = snap(&sh).0.into_iter().map(|(k, _)| (k, 0)).collect();
    let mut since = tokio::time::Instant::now();
    let mut tick = tokio::time::interval_at(since + every, every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let quit = tokio::select! {
            _ = sh.stop.cancelled() => true,
            _ = tick.tick() => false,
        };
        let (cur, allocs, tcp) = snap(&sh);
        if cur != last {
            let mut f = fields! {"allocs" => allocs, "tcp" => tcp, "dur_s" => since.elapsed().as_secs()};
            for ((k, c), (_, l)) in cur.iter().zip(&last) {
                if c != l {
                    f.insert(k.clone(), serde_json::json!(c - l));
                }
            }
            ev.log("turn", f);
            last = cur;
            since = tokio::time::Instant::now();
        }
        if quit {
            return;
        }
    }
}

async fn watch(what: String, h: tokio::task::JoinHandle<()>, stop: CancellationToken, ev: Events) {
    let err = match h.await {
        Ok(()) if stop.is_cancelled() => return,
        Ok(()) => "循环退出了".to_string(),
        Err(e) if e.is_panic() => {
            let p = e.into_panic();
            let msg = p.downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| p.downcast_ref::<String>().cloned()).unwrap_or_default();
            format!("循环 panic：{}", msg.chars().take(200).collect::<String>())
        }
        Err(_) if stop.is_cancelled() => return,
        Err(e) => format!("循环被取消：{e}"),
    };
    eprintln!("pa-hub: TURN {what} 停了：{err}");
    ev.log("turn_err", fields! {"op" => "serve", "addr" => what, "err" => err});
}

#[derive(Default)]
pub(crate) struct Opened {
    pub(crate) udp: Vec<SocketAddr>,
    pub(crate) tcp: Vec<SocketAddr>,
    pub(crate) shared: Option<Arc<Shared>>,
}

fn bind_pair_once(a: SocketAddrV4) -> (io::Result<UdpSocket>, Option<io::Result<TcpListener>>) {
    let udp = stun::bind(SocketAddr::V4(a)).and_then(|s| {
        let r = socket2::SockRef::from(&s);
        r.set_recv_buffer_size(LISTEN_BUF)?;
        r.set_send_buffer_size(LISTEN_BUF)?;
        Ok(s)
    });
    let port = match &udp {
        Ok(s) => s.local_addr().map(|l| l.port()).unwrap_or(a.port()),
        Err(_) => a.port(),
    };
    if port == 0 {
        return (udp, None);
    }
    (udp, Some(crate::listen_on(SocketAddr::V4(SocketAddrV4::new(*a.ip(), port)))))
}

fn bind_pair(a: SocketAddrV4) -> (io::Result<UdpSocket>, Option<io::Result<TcpListener>>) {
    // 监听端口为 0 时，OS 分配的空闲 UDP 临时端口在独立 TCP 命名空间下偶发 EADDRINUSE，重试换端口避免同端口双协议绑定抖动。
    let extra_retries = if a.port() == 0 { 15 } else { 0 };
    let mut attempt = bind_pair_once(a);
    for _ in 0..extra_retries {
        let retryable = attempt.0.is_ok() && matches!(&attempt.1, Some(Err(e)) if e.kind() == io::ErrorKind::AddrInUse);
        if !retryable {
            break;
        }
        attempt = bind_pair_once(a);
    }
    attempt
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn ephemeral_overlap(ports: (u16, u16), range_txt: &str, reserved_txt: &str) -> Option<(u16, u16)> {
    let mut it = range_txt.split_whitespace();
    let (elo, ehi): (u16, u16) = (it.next()?.parse().ok()?, it.next()?.parse().ok()?);
    let (ov_lo, ov_hi) = (ports.0.max(elo), ports.1.min(ehi));
    if ov_lo > ov_hi {
        return None;
    }
    let mut reserved: Vec<(u16, u16)> = Vec::new();
    for item in reserved_txt.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Some((a, b)) = item.split_once('-') {
            if let (Ok(lo), Ok(hi)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>())
                && lo <= hi
            {
                reserved.push((lo, hi));
            }
        } else if let Ok(p) = item.parse::<u16>() {
            reserved.push((p, p));
        }
    }
    let all_covered = (ov_lo..=ov_hi).all(|p| reserved.iter().any(|&(lo, hi)| (lo..=hi).contains(&p)));
    (!all_covered).then_some((elo, ehi))
}

#[cfg(target_os = "linux")]
fn warn_ephemeral_overlap(ports: (u16, u16)) {
    let Ok(range_txt) = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range") else { return };
    let reserved_txt = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_reserved_ports").unwrap_or_default();
    if let Some((elo, ehi)) = ephemeral_overlap(ports, &range_txt, &reserved_txt) {
        eprintln!(
            "pa-hub: 告警：TURN 中继端口段 {}-{} 与 net.ipv4.ip_local_port_range ({elo}-{ehi}) 重叠且未在 \
             ip_local_reserved_ports 中全部预留，本机临时端口可能占走中继端口",
            ports.0, ports.1
        );
    }
}

pub(crate) fn open_with_checker(
    cfg: crate::turn::Config,
    checker: Option<Arc<dyn MemberChecker>>,
    stop: &CancellationToken,
    ev: &Events,
    tasks: &TaskTracker,
) -> Opened {
    open_full(cfg, checker, stop, ev, tasks, NetLimits::PROD)
}

#[cfg(test)]
pub(crate) fn open_with(
    cfg: crate::turn::Config,
    stop: &CancellationToken,
    ev: &Events,
    tasks: &TaskTracker,
    net_lim: NetLimits,
) -> Opened {
    open_full(cfg, None, stop, ev, tasks, net_lim)
}

pub(crate) fn open_full(
    cfg: crate::turn::Config,
    checker: Option<Arc<dyn MemberChecker>>,
    stop: &CancellationToken,
    ev: &Events,
    tasks: &TaskTracker,
    net_lim: NetLimits,
) -> Opened {
    let mut udp = Vec::new();
    let mut tcp = Vec::new();
    let fail = |proto: &str, a: SocketAddrV4, e: io::Error| {
        eprintln!("pa-hub: TURN 没开 {proto} {a}：{e}");
        ev.log("turn_err", fields! {"op" => "bind", "proto" => proto, "addr" => a.to_string(), "err" => e.to_string()});
    };
    for &a in &cfg.listen {
        let (u, t) = bind_pair(a);
        match u {
            Ok(s) => udp.push(s),
            Err(e) => fail("udp", a, e),
        }
        match t {
            Some(Ok(l)) => tcp.push(l),
            Some(Err(e)) => fail("tcp", a, e),
            None => {}
        }
    }
    if udp.is_empty() && tcp.is_empty() {
        return Opened::default();
    }
    #[cfg(target_os = "linux")]
    warn_ephemeral_overlap(cfg.core.policy.ports);
    let unix = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let core = Server::with_checker(cfg.core, cfg.secret, rand::random(), Instant::now(), unix, checker.clone());
    let mut opened = Opened {
        udp: udp.iter().filter_map(|s| s.local_addr().ok()).collect(),
        tcp: tcp.iter().filter_map(|l| l.local_addr().ok()).collect(),
        shared: None,
    };
    let sh = Arc::new(Shared {
        st: Mutex::new(State { core, relays: HashMap::new(), tcp: HashMap::new(), next_tcp: 0, kick_watched: HashMap::new() }),
        udp: udp.into_iter().map(Arc::new).collect(),
        tasks: tasks.clone(),
        stop: stop.clone(),
        net_lim,
        checker,
        send_err: AtomicU64::new(0),
        queue_full: AtomicU64::new(0),
        throttled: AtomicU64::new(0),
        relay_noperm: AtomicU64::new(0),
    });
    for (i, a) in opened.udp.iter().enumerate() {
        let h = tasks.spawn(udp_loop(sh.clone(), i));
        tasks.spawn(watch(format!("udp {a}"), h, stop.clone(), ev.clone()));
    }
    for (l, a) in tcp.into_iter().zip(opened.tcp.clone()) {
        let h = tasks.spawn(tcp_accept(sh.clone(), l));
        tasks.spawn(watch(format!("tcp {a}"), h, stop.clone(), ev.clone()));
    }
    tasks.spawn(ticker(sh.clone()));
    tasks.spawn(report(sh.clone(), ev.clone(), stun::REPORT_EVERY));
    let list: Vec<String> = opened.udp.iter().map(|a| format!("udp {a}")).chain(opened.tcp.iter().map(|a| format!("tcp {a}"))).collect();
    eprintln!("pa-hub turn on {}", list.join(", "));
    opened.shared = Some(sh);
    opened
}

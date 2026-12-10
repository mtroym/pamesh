//! 假 STUN 服务器：在 `VirtualNet` 的公网上，按它看到的来源回 `XOR-MAPPED-ADDRESS`。
//! 能注入：不回、回慢、从别的地址回（应当被丢）、事务 ID 不对、回一个变了 IP 或只变了端口的映射（测「网络变化」）。
//!
//! 另有 [`stun_query`]：用 `crate::stun::Query` 在一个 `VSocket` 上查一次（测试里代替以后的生产驱动）。

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::{HostId, VSocket, VirtualNet};
use crate::stun::{self, Ignored, Output, Query, QueryConfig};

/// 注入的故障。默认什么都不注入（照实回）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StunFault {
    /// 不回。
    pub silent: bool,
    /// 每个回应晚这么久再发。
    pub delay: Duration,
    /// 从备用地址回（建服务器时给了 `alt` 才有用）。
    pub from_alt: bool,
    /// 回应的事务 ID 改掉一位。
    pub wrong_txid: bool,
    /// 回的映射换成这个 IP（端口照实）。
    pub map_ip: Option<IpAddr>,
    /// 回的映射换成这个端口（IP 照实，除非也设了 `map_ip`）。
    pub map_port: Option<u16>,
}

#[derive(Default)]
struct Ctl {
    fault: Mutex<StunFault>,
    requests: AtomicU64,
    replies: AtomicU64,
    sources: Mutex<Vec<SocketAddr>>,
}

/// 一个假 STUN 服务器。丢掉就停。
pub struct FakeStun {
    ctl: Arc<Ctl>,
    task: JoinHandle<()>,
    /// 主地址（客户端查的那个）。
    pub addr: SocketAddr,
    /// 备用地址（`from_alt` 时从这里回）。
    pub alt: Option<SocketAddr>,
}

impl FakeStun {
    /// 在机器 `host` 上起一个：`addr` 是主地址，`alt` 是备用地址（同一台机器的另一个地址或端口）。
    pub fn spawn(net: &VirtualNet, host: HostId, addr: SocketAddr, alt: Option<SocketAddr>) -> io::Result<FakeStun> {
        let main = net.bind(host, addr)?;
        let alt_sock = alt.map(|a| net.bind(host, a)).transpose()?;
        let ctl = Arc::new(Ctl::default());
        let task = tokio::spawn(serve(main.clone(), alt_sock, ctl.clone()));
        Ok(FakeStun { ctl, task, addr: main.local_addr(), alt })
    }

    /// 换注入的故障（之后收到的请求按新的处理）。
    pub fn set(&self, f: StunFault) {
        if let Ok(mut g) = self.ctl.fault.lock() {
            *g = f;
        }
    }

    /// 收到的合法 Binding 请求个数。
    pub fn requests(&self) -> u64 {
        self.ctl.requests.load(Ordering::SeqCst)
    }

    /// 发出去的回应个数。
    pub fn replies(&self) -> u64 {
        self.ctl.replies.load(Ordering::SeqCst)
    }

    /// 看到过的请求来源（按先后）。
    pub fn sources(&self) -> Vec<SocketAddr> {
        self.ctl.sources.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl Drop for FakeStun {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn serve(main: Arc<VSocket>, alt: Option<Arc<VSocket>>, ctl: Arc<Ctl>) {
    loop {
        let d = main.recv().await;
        let Ok(txid) = stun::parse_binding_request(&d.data) else { continue };
        ctl.requests.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut g) = ctl.sources.lock() {
            g.push(d.src);
        }
        let f = ctl.fault.lock().map(|g| g.clone()).unwrap_or_default();
        if f.silent {
            continue;
        }
        let mapped = SocketAddr::new(f.map_ip.unwrap_or(d.src.ip()), f.map_port.unwrap_or(d.src.port()));
        let mut tx = txid;
        if f.wrong_txid {
            tx[11] ^= 0x01;
        }
        let resp = stun::binding_success(&tx, mapped, Some("pa-link fake stun"), true);
        let sock = match (&alt, f.from_alt) {
            (Some(a), true) => a.clone(),
            _ => main.clone(),
        };
        let to = d.src;
        let ctl2 = ctl.clone();
        let send = move || {
            let _ = sock.send_to(&resp, to);
            ctl2.replies.fetch_add(1, Ordering::SeqCst);
        };
        if f.delay.is_zero() {
            send();
        } else {
            let delay = f.delay;
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                send();
            });
        }
    }
}

/// [`stun_query`] 的结果。
#[derive(Clone, Debug)]
pub struct StunOutcome {
    /// 服务器看到的地址；`None` = 超时。
    pub mapped: Option<SocketAddr>,
    /// 发了几次请求。
    pub sent: u32,
    /// 收到、但不算数的包，和原因。
    pub ignored: Vec<(SocketAddr, Ignored)>,
    /// 从开始到结束用了多久。
    pub elapsed: Duration,
}

/// 在 `sock` 上向 `server` 查一次（用生产的 `stun::Query` 状态机驱动）。查的期间 `sock` 上收到的别的包都交给状态机判、
/// 记在 `ignored` 里（不放回去），所以别在同一个套接字上同时干别的。
pub async fn stun_query(sock: &VSocket, server: SocketAddr, cfg: QueryConfig) -> StunOutcome {
    let t0 = Instant::now();
    let mut q = Query::new(server, crate::crypto::random(), cfg);
    let mut ignored = Vec::new();
    let mut out = q.start(t0);
    loop {
        match out.take() {
            Some(Output::Send { to, data, .. }) => {
                // 双栈套接字往 IPv4 发要转成 IPv4-mapped（`Output::Send` 说的「调用方转」），不转的话 vnet 默认按 macOS 丢掉
                let to = match (to, sock.local_addr()) {
                    (SocketAddr::V4(v4), SocketAddr::V6(_)) => SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port()),
                    _ => to,
                };
                let _ = sock.send_to(&data, to);
            }
            Some(Output::TimedOut) => return StunOutcome { mapped: None, sent: q.sent(), ignored, elapsed: t0.elapsed() },
            None => {}
        }
        let Some(deadline) = q.deadline() else {
            return StunOutcome { mapped: None, sent: q.sent(), ignored, elapsed: t0.elapsed() };
        };
        // biased：回应和超时同一时刻到时先看回应（结果不随 select! 的随机顺序变）
        tokio::select! {
            biased;
            d = sock.recv() => match q.on_packet(d.src, &d.data) {
                Ok(a) => return StunOutcome { mapped: Some(a), sent: q.sent(), ignored, elapsed: t0.elapsed() },
                Err(e) => ignored.push((d.src, e)),
            },
            _ = tokio::time::sleep_until(deadline) => out = q.on_timeout(Instant::now()),
        }
    }
}

//! 直连的端到端：`VirtualNet` 上进程内跑完整的候选交换、打洞、QUIC 握手。
//!
//! 每一端是生产的那套：`QuicEp::with_gate`（分流包装层挂上 `Gate`：分流时就丢、长包头过滤、发送路径的目的地址过滤、
//! 客户端连接的本地 IP 表）+ `direct::rt::Direct`（尝试表、STUN 驱动、网卡轮询的驱动任务）。不用 `LinkNode`：
//! - CTRL `cand` 用一个假通道代替（单程 [`CTRL_DELAY`]，比如走 Relay）；
//! - 应答方的 accept 循环照 QUIC accept 的第 1、2、4、5 步做（来源不在任何尝试的探测地址集合里 `ignore`、没验证过的回 Retry、
//!   读完第 1 条按四项找尝试）；第 3 步的每 IP 名额和认证前限流在 `node` 里，这里不做；
//! - 「第 1 条」是测试自己的格式（`a`、`sess`、主控方的 FPR、`psk` 的哈希、应答方的 cid），代替 IKpsk2：
//!   应答方按四项 `quic_admit` 拿到这次尝试的 `psk`、核对哈希，再 `try_attach`；主控方收到 `ok` 也 `try_attach`。
//!
//! NAT 矩阵对照 `vnet/tests/matrix.rs` 的那几格（那里是手写的探测，这里是生产的打洞）：每一格断言最后走了哪个地址、
//! 哪一类（host / srflx / prflx）、用了多久（假时间，从主控方收到回复、探测窗口开始算），打不通的断言没拨过任何地址、
//! 在时限内结束、按 `docs/specs/link-protocol.md` §6 退避。每一格在 Linux 和 macOS 两种 `SockOpts` 下各跑一遍。

use bytes::Bytes;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::Instant;

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};

use super::{ip, sa};
use crate::consts::Limits;
use crate::direct::attempt::{BeginRefused, CandOutcome, EndWhy, ReplyOutcome, Scope};
use crate::direct::filter::canonical;
use crate::direct::punch::Via;
use crate::direct::rt::{Direct, DirectCfg, Event};
use crate::direct::srflx::Purpose;
use crate::traits::NetEnv;
use crate::transport::Transport;
use crate::transport::quic::{QuicEp, transport};
use crate::types::{AttemptId, Fpr, SessId};
use crate::vnet::{DropReason, FakeStun, HostId, LinkCfg, NatConfig, SockOpts, VSocket, VirtualNet, ZoneId, any_v4, any_v6};
use crate::wire::json::CandKind;

/// `srflx` 保活（`docs/specs/link-protocol.md` §6）：回复挂着的时候 NAT 映射过期。
mod keepalive;

const STUN: &str = "198.51.100.200:3478";
/// 每台机器上行的延迟：一个方向 15ms、往返 30ms（同 `vnet/tests/matrix.rs`）。
const ONE_WAY: Duration = Duration::from_millis(15);
/// 假通道（代替 CTRL `cand`）的单程延迟。
const CTRL_DELAY: Duration = Duration::from_millis(40);
/// 打通的格子从探测窗口开始到挂上最多用多久：最慢的一种时序（头一轮探测被对方的 NAT 挡掉、靠下一轮；host 没全验证、
/// 等 200ms 再拨；Retry 多一个 RTT）约 0.55 秒，按「多一轮探测、加一个 RTT」再留余量。
const OK_WITHIN: Duration = Duration::from_millis(1000);

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// 套接字照哪个平台的 quinn-udp 0.5.16 行为（「`VirtualNet`」的两个开关）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Plat {
    /// 双栈套接字往不带 mapped 的 IPv4 照发，IPv4 的 `src_ip` 生效。
    Linux,
    /// 往不带 mapped 的 IPv4 发被丢，IPv4 的 `src_ip` 不生效（按路由选来源）。
    Mac,
}

const PLATS: [Plat; 2] = [Plat::Linux, Plat::Mac];

impl Plat {
    fn opts(self) -> SockOpts {
        let mac = self == Plat::Mac;
        SockOpts { v4_mapped_only: mac, v4_src_ip_ignored: mac, ..SockOpts::default() }
    }
}

struct World {
    net: VirtualNet,
    stun: FakeStun,
}

fn world() -> World {
    let net = VirtualNet::new();
    let h = net.add_host("stun", &[(net.public(), ip("198.51.100.200"))]);
    let stun = FakeStun::spawn(&net, h, sa(STUN), None).unwrap();
    World { net, stun }
}

/// 一端：生产的 `QuicEp`（挂了 `Gate`）+ `Direct`，外加测试的 accept 循环。
struct Peer {
    host: HostId,
    zone: ZoneId,
    cid: String,
    fpr: Fpr,
    /// 这台机器第一个 IPv4 网卡地址（客户端连接的本地 IP 应当是它）。
    lan: IpAddr,
    ep: Arc<QuicEp>,
    direct: Arc<Direct>,
    events: mpsc::UnboundedReceiver<Event>,
    /// accept 循环挂上的连接：服务端的承载、看到的客户端地址。
    served: mpsc::UnboundedReceiver<(Transport, SocketAddr)>,
}

fn peer(w: &World, name: &str, ifaces: &[(ZoneId, &str)], opts: SockOpts) -> Peer {
    peer_with(w, name, ifaces, opts, |s| s)
}

/// 同上，`wrap` 能在包装层「里面」再套一层（测发送路径的目的地址过滤用）。
fn peer_with(
    w: &World,
    name: &str,
    ifaces: &[(ZoneId, &str)],
    opts: SockOpts,
    wrap: impl FnOnce(Arc<VSocket>) -> Arc<dyn AsyncUdpSocket>,
) -> Peer {
    peer_full(w, name, ifaces, opts, vec![sa(STUN)], wrap)
}

/// 同 [`peer`]，STUN 服务器用 `stun`（几个服务器）。
fn peer_stun(w: &World, name: &str, ifaces: &[(ZoneId, &str)], opts: SockOpts, stun: Vec<SocketAddr>) -> Peer {
    peer_full(w, name, ifaces, opts, stun, |s| s)
}

fn peer_full(
    w: &World,
    name: &str,
    ifaces: &[(ZoneId, &str)],
    opts: SockOpts,
    stun: Vec<SocketAddr>,
    wrap: impl FnOnce(Arc<VSocket>) -> Arc<dyn AsyncUdpSocket>,
) -> Peer {
    let list: Vec<(ZoneId, IpAddr)> = ifaces.iter().map(|(z, a)| (*z, ip(a))).collect();
    let host = w.net.add_host(name, &list);
    w.net.set_uplink(host, LinkCfg::delay(ONE_WAY));
    let sock = w.net.bind_with(host, any_v6(5000), opts).unwrap();
    let env = w.net.net_env(host);
    let cfg = DirectCfg { stun_servers: stun, ..DirectCfg::default() };
    let gate = cfg.gate(&env.addrs().unwrap());
    let ep = Arc::new(QuicEp::with_gate(wrap(sock), &Limits::default(), gate.clone(), &cfg).unwrap());
    let side = ep.take_side().expect("两个队列");
    let (direct, events) = Direct::start(gate, ep.socket.clone(), side, env, cfg, None);
    let direct = Arc::new(direct);
    let served = serve(ep.clone(), direct.clone(), name.to_string());
    let lan = list.iter().map(|(_, a)| *a).find(IpAddr::is_ipv4).unwrap_or(list[0].1);
    Peer { host, zone: ifaces[0].0, cid: name.to_string(), fpr: Fpr([name.as_bytes()[0]; 32]), lan, ep, direct, events, served }
}

/// 测试的「第 1 条」：`a`（8）、`sess`（16）、主控方的 FPR（32）、`psk` 的 SHA-256（32）、应答方的 cid。
fn first_msg(a: AttemptId, sess: SessId, from: Fpr, psk: &[u8; 32], to: &str) -> Bytes {
    let mut v = Vec::new();
    v.extend_from_slice(&a.0);
    v.extend_from_slice(&sess.0);
    v.extend_from_slice(&from.0);
    v.extend_from_slice(&crate::crypto::sha256(psk));
    v.extend_from_slice(to.as_bytes());
    Bytes::from(v)
}

struct First {
    a: AttemptId,
    sess: SessId,
    from: Fpr,
    psk_hash: [u8; 32],
    to: String,
}

fn parse_first(b: &[u8]) -> Option<First> {
    if b.len() < 88 {
        return None;
    }
    Some(First {
        a: AttemptId(b[..8].try_into().ok()?),
        sess: SessId(b[8..24].try_into().ok()?),
        from: Fpr(b[24..56].try_into().ok()?),
        psk_hash: b[56..88].try_into().ok()?,
        to: String::from_utf8(b[88..].to_vec()).ok()?,
    })
}

/// 应答方的 accept 循环（QUIC accept 的第 1、2、4、5 步）。
fn serve(ep: Arc<QuicEp>, direct: Arc<Direct>, local: String) -> mpsc::UnboundedReceiver<(Transport, SocketAddr)> {
    let (tx, rx) = mpsc::unbounded_channel();
    let endpoint = ep.endpoint.clone();
    tokio::spawn(async move {
        while let Some(inc) = endpoint.accept().await {
            let from = canonical(inc.remote_address());
            // 1. 来源不在任何进行中尝试的探测地址集合里：什么都不回
            if !direct.gate().table().in_probe_set(from) {
                inc.ignore();
                continue;
            }
            // 2. 地址验证：没验证过的回 Retry；Retry 不了的（带过令牌还没验证过）ignore
            if !inc.remote_address_validated() {
                if let Err(e) = inc.retry() {
                    e.into_incoming().ignore();
                }
                continue;
            }
            tokio::spawn(admit(inc, from, direct.clone(), local.clone(), tx.clone()));
        }
    });
    rx
}

async fn admit(
    inc: quinn::Incoming,
    from: SocketAddr,
    direct: Arc<Direct>,
    local: String,
    tx: mpsc::UnboundedSender<(Transport, SocketAddr)>,
) {
    let Ok(connecting) = inc.accept() else { return };
    let Ok(Ok(conn)) = tokio::time::timeout(Duration::from_secs(3), connecting).await else { return };
    let Ok((send, recv)) = conn.accept_bi().await else { return };
    let mut t = transport(&conn, send, recv);
    let Ok(Ok(first)) = tokio::time::timeout(Duration::from_secs(3), t.stream.recv()).await else { return };
    let Some(m) = parse_first(&first).filter(|m| m.to == local) else {
        conn.close(0u32.into(), b"");
        return;
    };
    // 5. 按（本地身份，对端 FPR，sess，a）找尝试；来源要在这个尝试的集合里、名下没挂上的不到 2 条
    let scope = Scope { local, peer: m.from, sess: m.sess };
    let ok = direct.table(|t, _, now, out| {
        let Some(psk) = t.quic_admit(&scope, &m.a, from) else { return false };
        let good = crate::crypto::sha256(&psk[..]) == m.psk_hash && t.try_attach(&scope, &m.a, now, out);
        t.quic_release(&m.a);
        good
    });
    let _ = t.sink.send(Bytes::from_static(if ok { b"ok" } else { b"no" })).await;
    if ok {
        let _ = tx.send((t, from));
    } else {
        conn.close(0u32.into(), b"");
    }
}

/// 主控方拨一个地址：3 秒握手、写「第 1 条」、等 `ok`。
async fn dial(a: &Peer, to: &Peer, addr: SocketAddr, scope: &Scope, x: AttemptId) -> Option<(Transport, quinn::Connection)> {
    let psk = a.direct.table(|t, _, _, _| t.psk(scope, &x))?;
    let (mut t, conn) = a.ep.connect(addr, Duration::from_secs(3)).await.ok()?;
    t.sink.send(first_msg(x, scope.sess, a.fpr, &psk, &to.cid)).await.ok()?;
    let r = tokio::time::timeout(Duration::from_secs(3), t.stream.recv()).await.ok()?.ok()?;
    (&r[..] == b"ok").then_some((t, conn))
}

/// 打通了的直连。
struct Route {
    addr: SocketAddr,
    via: Via,
    client: Transport,
    server: Transport,
    client_conn: quinn::Connection,
    /// 服务端看到的客户端地址。
    server_saw: SocketAddr,
}

struct Upgrade {
    /// 主控方、应答方的尝试各自怎么结束的。
    why: EndWhy,
    b_why: EndWhy,
    /// 主控方拨过的地址（按顺序）。
    dials: Vec<(SocketAddr, Via)>,
    /// 第一次拨号时主控方验证过的地址。
    verified: Vec<SocketAddr>,
    /// 从主控方收到回复（探测窗口开始）到尝试结束。
    took: Duration,
    /// 主控方的尝试结束的时刻。
    a_end: Instant,
    route: Option<Route>,
    scope: Scope,
}

/// 跑一次完整的升级：`a` 当主控方（QUIC 客户端），`b` 当应答方。
async fn upgrade(a: &mut Peer, b: &mut Peer, sess: u8) -> Upgrade {
    upgrade_with(a, b, sess, CTRL_DELAY, Duration::ZERO).await
}

/// 同 [`upgrade`]，`cand` 在路上走 `cand_delay`；应答方收集完候选、过 `reply_delay` 才把回复写到路由上（带载时 Relay
/// 排着队）。
async fn upgrade_with(a: &mut Peer, b: &mut Peer, sess: u8, cand_delay: Duration, reply_delay: Duration) -> Upgrade {
    let sess = SessId([sess; 16]);
    let sa_ = Scope { local: a.cid.clone(), peer: b.fpr, sess };
    let sb = Scope { local: b.cid.clone(), peer: a.fpr, sess };
    // 主控方发起、收集自己的候选（STUN 没有缓存就现查、最多等 2 秒），`cand` 写到路由上
    let (aid, pk) = a.direct.table(|t, _, now, _| t.begin(sa_.clone(), now)).expect("发起");
    let ca = a.direct.candidates(Purpose::Own).await;
    a.direct.table(|t, _, now, _| t.cand_written(&aid, now));
    tokio::time::sleep(cand_delay).await;
    // 应答方收到 `cand`：登记、收集自己的候选、回复；回复写到路由上起开始探测
    let r = b.direct.table(|t, f, now, out| t.on_cand(&sb, &a.cid, &aid, &pk, &ca, true, f, now, out));
    assert_eq!(r, CandOutcome::Accepted);
    let cb = b.direct.candidates(Purpose::Peer).await;
    if !reply_delay.is_zero() {
        tokio::time::sleep(reply_delay).await;
    }
    b.direct.table(|t, _, now, out| t.reply_written(&aid, now, out));
    tokio::time::sleep(CTRL_DELAY).await;
    // 主控方收到回复：开始探测
    let r = a.direct.table(|t, f, now, out| t.on_reply(&sa_, &aid, &pk, &cb, None, f, now, out));
    assert_eq!(r, ReplyOutcome::Started);
    let t0 = Instant::now();
    let mut dials = Vec::new();
    let mut verified = Vec::new();
    let mut won = None;
    let why = loop {
        match a.events.recv().await.expect("事件") {
            Event::Dial { a: x, scope, addr, via } if x == aid => {
                if dials.is_empty() {
                    verified =
                        a.direct.gate().table().get(&x).map(|at| at.punch().verified().iter().map(|v| v.0).collect()).unwrap_or_default();
                }
                dials.push((addr, via));
                match dial(a, b, addr, &scope, x).await {
                    Some((t, conn)) => {
                        assert!(a.direct.table(|tb, _, now, out| tb.try_attach(&scope, &x, now, out)));
                        won = Some((addr, via, t, conn));
                    }
                    None => a.direct.table(|tb, _, now, out| tb.dial_failed(&x, addr, now, out)),
                }
            }
            Event::Ended { a: x, why, .. } if x == aid => break why,
            _ => {}
        }
    };
    let a_end = Instant::now();
    let took = a_end - t0;
    let route = match won {
        Some((addr, via, client, client_conn)) => {
            let (server, server_saw) = b.served.recv().await.expect("服务端挂上了");
            Some(Route { addr, via, client, server, client_conn, server_saw })
        }
        None => None,
    };
    let b_why = loop {
        match b.events.recv().await.expect("事件") {
            Event::Ended { a: x, why, .. } if x == aid => break why,
            _ => {}
        }
    };
    Upgrade { why, b_why, dials, verified, took, a_end, route, scope: sa_ }
}

/// 两个方向各传几条消息，逐条核对。
async fn exchange(r: &mut Route) {
    for i in 0..4u8 {
        let m = Bytes::from(vec![i; 1000 + i as usize]);
        r.client.sink.send(m.clone()).await.unwrap();
        assert_eq!(r.server.stream.recv().await.unwrap(), m);
        r.server.sink.send(m.clone()).await.unwrap();
        assert_eq!(r.client.stream.recv().await.unwrap(), m);
    }
}

/// 打通了：走的是 `addr`（`via` 那一类），在 [`OK_WITHIN`] 以内；两边的尝试都以挂上结束；数据两个方向都通；
/// 客户端连接的本地 IP 按 `dst_ip` 记到了。
async fn assert_ok(u: &mut Upgrade, a: &Peer, addr: SocketAddr, via: Via, what: &str) {
    assert_eq!(u.why, EndWhy::Attached, "{what}：{:?}", u.dials);
    assert_eq!(u.b_why, EndWhy::Attached, "{what}");
    let r = u.route.as_mut().unwrap();
    assert_eq!((r.addr, r.via), (addr, via), "{what}：拨过 {:?}", u.dials);
    assert!(u.took <= OK_WITHIN, "{what}：{:?} 才通", u.took);
    exchange(r).await;
    let want = if addr.is_ipv4() { a.lan } else { r.client_conn.local_ip().unwrap_or(a.lan) };
    if addr.is_ipv4() {
        assert_eq!(a.ep.client_local_ip(addr), Some(want), "{what}：客户端连接的本地 IP");
    }
}

/// 打不通：没拨过任何地址（没验证过的不拨），探测窗口（5 秒）一过就结束、算失败、按 `docs/specs/link-protocol.md` §6 退避。
fn assert_fail(u: &Upgrade, a: &Peer, what: &str) {
    assert_eq!(u.why, EndWhy::NoPath, "{what}");
    assert!(u.dials.is_empty(), "{what}：{:?}", u.dials);
    assert!(u.route.is_none());
    assert!(u.took <= Duration::from_millis(5100), "{what}：{:?}", u.took);
    assert_eq!(u.b_why, EndWhy::Timeout, "{what}：应答方 40 秒到点");
    // 从主控方结束算 11 秒（应答方要 40 秒才到点，那时第一级退避早过了）
    let refused = a.direct.table(|t, _, _, _| t.begin(u.scope.clone(), u.a_end + Duration::from_secs(11)));
    assert_eq!(refused.err(), Some(BeginRefused::Backoff), "{what}");
}

/// 第 `n` 边（a = 1、b = 2）：`nat` 为 `None` 就在公网上（198.51.100.n），否则在 NAT（外部 203.0.113.n）后面的 192.168.n.2。
fn site(w: &World, n: u8, nat: Option<NatConfig>, plat: Plat) -> Peer {
    let name = if n == 1 { "a" } else { "b" };
    match nat {
        None => peer(w, name, &[(w.net.public(), &format!("198.51.100.{n}"))], plat.opts()),
        Some(c) => {
            let z = w.net.add_nat(w.net.public(), ip(&format!("203.0.113.{n}")), c);
            peer(w, name, &[(z, &format!("192.168.{n}.2"))], plat.opts())
        }
    }
}

/// 一格：a 在 `na` 后面、b 在 `nb` 后面。返回 b 报的 srflx。
async fn cell(na: Option<NatConfig>, nb: Option<NatConfig>, plat: Plat) -> (World, Peer, Peer, Upgrade, Option<SocketAddr>) {
    let w = world();
    let mut a = site(&w, 1, na, plat);
    let mut b = site(&w, 2, nb, plat);
    let u = upgrade(&mut a, &mut b, 1).await;
    let srflx = b.direct.gate().stun().cached(Instant::now()).first().copied();
    (w, a, b, u, srflx)
}

#[tokio::test(start_paused = true)]
async fn no_nat_on_either_side() {
    for plat in PLATS {
        let (_w, a, _b, mut u, _) = cell(None, None, plat).await;
        assert_ok(&mut u, &a, sa("198.51.100.2:5000"), Via::Host, &format!("{plat:?}")).await;
    }
}

#[tokio::test(start_paused = true)]
async fn same_lan_uses_host_candidate() {
    // 两边在同一个 NAT 后面的同一个网段：host 候选直接通（srflx 要回流，这个 NAT 不支持）
    for plat in PLATS {
        let w = world();
        let z = w.net.add_nat(w.net.public(), ip("203.0.113.1"), NatConfig::port_restricted());
        let mut a = peer(&w, "a", &[(z, "192.168.1.2")], plat.opts());
        let mut b = peer(&w, "b", &[(z, "192.168.1.3")], plat.opts());
        let mut u = upgrade(&mut a, &mut b, 1).await;
        assert_ok(&mut u, &a, sa("192.168.1.3:5000"), Via::Host, &format!("{plat:?}")).await;
        assert!(u.took <= ms(400), "host 都验证过了就不等 200ms：{:?}", u.took);
    }
}

#[tokio::test(start_paused = true)]
async fn cone_nats_via_srflx() {
    for plat in PLATS {
        for (na, nb, filtered, what) in [
            (NatConfig::full_cone(), NatConfig::full_cone(), false, "全锥对全锥"),
            (NatConfig::port_restricted(), NatConfig::port_restricted(), true, "端口受限对端口受限"),
            (NatConfig::address_restricted(), NatConfig::address_restricted(), true, "按地址受限对按地址受限"),
        ] {
            let (w, a, _b, mut u, srflx) = cell(Some(na), Some(nb), plat).await;
            let srflx = srflx.expect("b 查到了 srflx");
            assert_eq!(srflx.ip(), ip("203.0.113.2"));
            assert_ok(&mut u, &a, srflx, Via::Srflx, &format!("{what} {plat:?}")).await;
            if filtered {
                assert!(w.net.stats().dropped(DropReason::NatFiltered) > 0, "{what} {plat:?}：应答方先发的探测被主控方受限过滤挡掉");
            } else {
                assert_eq!(w.net.stats().dropped(DropReason::NatFiltered), 0, "{what} {plat:?}");
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn symmetric_initiator_to_full_cone() {
    // 对称 NAT 在主控方（QUIC 客户端）一侧：靠应答方从 srflx 发回的回应验证；应答方把主控方的新映射记成 prflx，
    // QUIC 的 Initial 从同一个映射来，过得了长包头过滤和 accept 第 1 步
    for plat in PLATS {
        let (_w, a, b, mut u, srflx) = cell(Some(NatConfig::symmetric()), Some(NatConfig::full_cone()), plat).await;
        let srflx = srflx.unwrap();
        assert_ok(&mut u, &a, srflx, Via::Srflx, &format!("{plat:?}")).await;
        let saw = u.route.as_ref().unwrap().server_saw;
        let a_srflx = a.direct.gate().stun().cached(Instant::now())[0];
        assert_eq!(saw.ip(), a_srflx.ip());
        assert_ne!(saw, a_srflx, "对称 NAT 往 b 用的是另一个端口：服务端靠 prflx 认它");
        assert!(b.direct.gate().table().long_header_ok(saw, Instant::now()), "结束 5 秒内还认");
    }
}

#[tokio::test(start_paused = true)]
async fn full_cone_initiator_to_symmetric_responder() {
    // 对称 NAT 在应答方（QUIC 服务端）一侧：主控方从应答方的探测学到 prflx，triggered check 验证，然后拨这个 prflx
    for plat in PLATS {
        let (_w, a, _b, mut u, srflx) = cell(Some(NatConfig::full_cone()), Some(NatConfig::symmetric()), plat).await;
        let srflx = srflx.unwrap();
        let addr = u.route.as_ref().map(|r| r.addr).expect("打通了");
        assert_eq!(addr.ip(), srflx.ip());
        assert_ne!(addr, srflx);
        assert_ok(&mut u, &a, addr, Via::Prflx, &format!("{plat:?}")).await;
    }
}

#[tokio::test(start_paused = true)]
async fn symmetric_to_address_restricted() {
    for plat in PLATS {
        let (_w, a, _b, mut u, srflx) = cell(Some(NatConfig::symmetric()), Some(NatConfig::address_restricted()), plat).await;
        assert_ok(&mut u, &a, srflx.unwrap(), Via::Srflx, &format!("{plat:?}")).await;
    }
}

#[tokio::test(start_paused = true)]
async fn symmetric_to_port_restricted_or_symmetric_fails() {
    // 打不通：不拨任何没验证过的地址、在时限内结束、留在 Relay（这里就是没有路由）、按 `docs/specs/link-protocol.md` §6 退避；两个方向都试
    for plat in PLATS {
        for (na, nb, what) in [
            (NatConfig::symmetric(), NatConfig::port_restricted(), "对称对端口受限"),
            (NatConfig::port_restricted(), NatConfig::symmetric(), "端口受限对对称"),
            (NatConfig::symmetric(), NatConfig::symmetric(), "对称对对称"),
        ] {
            let (w, a, _b, u, _) = cell(Some(na), Some(nb), plat).await;
            assert_fail(&u, &a, &format!("{what} {plat:?}"));
            assert!(w.net.stats().dropped(DropReason::NatFiltered) > 0);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn same_nat_srflx_only_needs_hairpin() {
    // 两端在同一个 NAT 后面、host 候选互相不通（企业内网不同网段）、只有 srflx 能互通：回流开着就通、关着打不通
    for plat in PLATS {
        for hairpin in [true, false] {
            let w = world();
            let z = w.net.add_nat(w.net.public(), ip("203.0.113.1"), NatConfig::port_restricted().with_hairpin(hairpin));
            let mut a = peer(&w, "a", &[(z, "10.1.0.2")], plat.opts());
            let mut b = peer(&w, "b", &[(z, "10.2.0.2")], plat.opts());
            w.net.set_path(a.host, ip("10.2.0.2"), Some(LinkCfg::blackholed()));
            w.net.set_path(b.host, ip("10.1.0.2"), Some(LinkCfg::blackholed()));
            let mut u = upgrade(&mut a, &mut b, 1).await;
            let what = format!("回流 {hairpin} {plat:?}");
            if hairpin {
                let srflx = b.direct.gate().stun().cached(Instant::now())[0];
                assert_ok(&mut u, &a, srflx, Via::Srflx, &what).await;
                assert!(w.net.nat_stats(z).hairpinned > 0);
            } else {
                assert_fail(&u, &a, &what);
                assert!(w.net.stats().dropped(DropReason::NoHairpin) > 0);
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn two_level_nat() {
    // a 在自家路由器的 NAT 后面、这层 NAT 又在运营商 NAT 后面（都是端口受限）；b 在全锥后面。a 的候选里没有 100.64/10
    for plat in PLATS {
        let w = world();
        let cgn = w.net.add_nat(w.net.public(), ip("203.0.113.50"), NatConfig::port_restricted().with_ports(40000, 50000));
        let home = w.net.add_nat(cgn, ip("100.64.0.2"), NatConfig::port_restricted());
        let mut a = peer(&w, "a", &[(home, "192.168.1.2")], plat.opts());
        let mut b = site(&w, 2, Some(NatConfig::full_cone()), plat);
        let mut u = upgrade(&mut a, &mut b, 1).await;
        let srflx = b.direct.gate().stun().cached(Instant::now())[0];
        assert_ok(&mut u, &a, srflx, Via::Srflx, &format!("{plat:?}")).await;
        assert_eq!(a.direct.gate().stun().cached(Instant::now())[0].ip(), ip("203.0.113.50"), "STUN 看到的是运营商 NAT 的地址");
        assert_eq!(u.route.as_ref().unwrap().server_saw.ip(), ip("203.0.113.50"));
    }
}

#[tokio::test(start_paused = true)]
async fn dual_stack_prefers_v6_host() {
    // 两边的 IPv4 都在端口受限的 NAT 后面，IPv6 在公网：稳定的全局 IPv6 排最前，RTT 一样时 host 优先
    for plat in PLATS {
        let w = world();
        let z1 = w.net.add_nat(w.net.public(), ip("203.0.113.1"), NatConfig::port_restricted());
        let z2 = w.net.add_nat(w.net.public(), ip("203.0.113.2"), NatConfig::port_restricted());
        let mut a = peer(&w, "a", &[(z1, "192.168.1.2"), (w.net.public(), "2001:db8::1")], plat.opts());
        let mut b = peer(&w, "b", &[(z2, "192.168.2.2"), (w.net.public(), "2001:db8::2")], plat.opts());
        let mut u = upgrade(&mut a, &mut b, 1).await;
        assert_ok(&mut u, &a, sa("[2001:db8::2]:5000"), Via::Host, &format!("{plat:?}")).await;
        // IPv6 的 `src_ip` 两个平台都认：客户端连接的本地 IP 记的是 a 的 IPv6
        assert_eq!(a.ep.client_local_ip(sa("[2001:db8::2]:5000")), Some(ip("2001:db8::1")));
    }
}

#[tokio::test(start_paused = true)]
async fn ipv6_stateful_firewall_both_sides() {
    // 两边的 IPv4 都在对称 NAT 后面（IPv4 打不通），全局 IPv6 各自在 CPE 有状态防火墙（APDF、不改写）后面：
    // 应答方先发的探测被主控方的防火墙挡掉（NatFiltered > 0），双向打洞后按 IPv6 host 候选连通
    for plat in PLATS {
        let w = world();
        let z1 = w.net.add_nat(w.net.public(), ip("203.0.113.1"), NatConfig::symmetric());
        let z2 = w.net.add_nat(w.net.public(), ip("203.0.113.2"), NatConfig::symmetric());
        let fw1 = w.net.add_firewall(w.net.public(), NatConfig::firewall(crate::vnet::Filtering::AddressPortDependent));
        let fw2 = w.net.add_firewall(w.net.public(), NatConfig::firewall(crate::vnet::Filtering::AddressPortDependent));
        let mut a = peer(&w, "a", &[(z1, "192.168.1.2"), (fw1, "2001:db8:1::2")], plat.opts());
        let mut b = peer(&w, "b", &[(z2, "192.168.2.2"), (fw2, "2001:db8:2::2")], plat.opts());
        let mut u = upgrade(&mut a, &mut b, 1).await;
        assert_ok(&mut u, &a, sa("[2001:db8:2::2]:5000"), Via::Host, &format!("IPv6 防火墙 {plat:?}")).await;
        assert!(w.net.stats().dropped(DropReason::NatFiltered) > 0, "{plat:?}：防火墙确实挡掉了未放行的入站包");
        assert_eq!(a.ep.client_local_ip(sa("[2001:db8:2::2]:5000")), Some(ip("2001:db8:1::2")));
    }
}

#[tokio::test(start_paused = true)]
async fn multihomed_reply_from_probe_destination() {
    // 应答方在同一个网段有两个 IPv4（.3、.4，路由默认走 .3），主控方到 .3 不通（比如 VPN 分流路由），只有往 .4 的探测到得了。
    // Linux：回应从探测的目的地址 .4 发出（dst_ip → src_ip），.4 验证得了、拨 .4、QUIC 的回包也从 .4 出去，打通；
    // macOS：IPv4 的 src_ip 不生效，回应从 .3 出去，来源不等于目标、不算数，.4 一直验证不了、不拨，留在 Relay
    // （已知限制）。两个地址都到得了时，同一个来源每 200ms 只回一个，回的是先到的那个，所以这里挡掉 .3
    for plat in PLATS {
        let w = world();
        let z = w.net.add_nat(w.net.public(), ip("203.0.113.1"), NatConfig::port_restricted());
        let mut a = peer(&w, "a", &[(z, "192.168.1.2")], plat.opts());
        let mut b = peer(&w, "b", &[(z, "192.168.1.3"), (z, "192.168.1.4")], plat.opts());
        w.net.set_path(a.host, ip("192.168.1.3"), Some(LinkCfg::blackholed()));
        let mut u = upgrade(&mut a, &mut b, 1).await;
        match plat {
            Plat::Linux => {
                assert_eq!(u.verified, vec![sa("192.168.1.4:5000")]);
                assert_ok(&mut u, &a, sa("192.168.1.4:5000"), Via::Host, "Linux").await;
            }
            Plat::Mac => assert_fail(&u, &a, "macOS"),
        }
        assert!(w.net.stats().dropped(DropReason::Blackhole) > 0);
    }
    // 应答方拿不到 dst_ip（平台不填）：退回默认来源，和 macOS 一样慢一点、照样通；主控方拿不到 dst_ip 时，
    // 客户端连接的本地 IP 记不到（按「拿不到本地 IP」处理）
    let w = world();
    let z = w.net.add_nat(w.net.public(), ip("203.0.113.1"), NatConfig::port_restricted());
    let no_dst = SockOpts { dst_ip: false, ..SockOpts::default() };
    let mut a = peer(&w, "a", &[(z, "192.168.1.2")], no_dst.clone());
    let mut b = peer(&w, "b", &[(z, "192.168.1.3"), (z, "192.168.1.4")], no_dst);
    let mut u = upgrade(&mut a, &mut b, 1).await;
    assert_eq!(u.verified, vec![sa("192.168.1.3:5000")]);
    assert_eq!(u.why, EndWhy::Attached);
    let r = u.route.as_mut().unwrap();
    assert_eq!(r.addr, sa("192.168.1.3:5000"));
    exchange(r).await;
    assert_eq!(a.ep.client_local_ip(r.addr), None);
}

#[tokio::test(start_paused = true)]
async fn flood_of_junk_does_not_block_real_attempt() {
    // 往端口灌 10 万个 `0x1F "PAL"` 开头、`a` 不认识的 38 字节包和 10 万个像 STUN 的包：分流时就丢，同时进行的真尝试
    // 照常打通、STUN 照常拿到 srflx
    let w = world();
    let mut a = site(&w, 1, Some(NatConfig::port_restricted()), Plat::Mac);
    let mut b = site(&w, 2, Some(NatConfig::full_cone()), Plat::Mac);
    // b 先查一次 STUN（建好全锥 NAT 上的映射，攻击者就能往 b 的 srflx 灌）
    b.direct.candidates(Purpose::Own).await;
    let target = b.direct.gate().stun().cached(Instant::now())[0];
    let evil = w.net.add_host("evil", &[(w.net.public(), ip("198.51.100.66"))]);
    let es = w.net.bind(evil, any_v4(7000)).unwrap();
    let flood = tokio::spawn(async move {
        let mut k = 0u64;
        for _ in 0..100 {
            for _ in 0..1000 {
                k += 1;
                let mut p = [0u8; 38];
                p[..4].copy_from_slice(&[0x1F, b'P', b'A', b'L']);
                p[4] = 1;
                p[5] = 1;
                p[6..14].copy_from_slice(&k.to_be_bytes());
                let _ = es.send_to(&p, target);
                let mut s = crate::stun::binding_success(&[k as u8; 12], sa("203.0.113.9:1"), None, false);
                s[8..16].copy_from_slice(&k.to_be_bytes());
                let _ = es.send_to(&s, target);
            }
            tokio::time::sleep(ms(60)).await;
        }
    });
    tokio::time::sleep(ms(500)).await;
    // STUN 照常：作废缓存再现查
    b.direct.gate().stun().invalidate();
    let c = b.direct.candidates(Purpose::Peer).await;
    assert!(c.iter().any(|x| x.0 == CandKind::Srflx), "{c:?}");
    let mut u = upgrade(&mut a, &mut b, 1).await;
    assert_ok(&mut u, &a, target, Via::Srflx, "灌包的时候").await;
    flood.await.unwrap();
    let st = &b.ep.stats;
    let dropped_punch = st.drop_punch_unknown.load(std::sync::atomic::Ordering::Relaxed);
    let dropped_stun = st.drop_stun_unawaited.load(std::sync::atomic::Ordering::Relaxed);
    let got = |r| w.net.stats().dropped(r);
    // vnet 的接收缓冲满了丢掉的不算（那是内核的事，不是分流的）
    assert!(dropped_punch + got(DropReason::RcvBuf) >= 100_000, "{dropped_punch}");
    assert!(dropped_stun >= 90_000, "{dropped_stun}");
    assert!(st.side_dropped.load(std::sync::atomic::Ordering::Relaxed) == 0, "两个队列从没满过");
}

#[tokio::test(start_paused = true)]
async fn flood_with_known_attempt_id_does_not_block_real_attempt() {
    // 路径上的观察者从探测明文包头里看得到尝试 ID `a`，也能截下一个真探测重放。
    // 升级进行中持续灌「`a` 对、HMAC 错」的 38 字节包和真探测重放，打洞队列照样不满，真升级按时打通。
    let w = world();
    let mut a = site(&w, 1, Some(NatConfig::port_restricted()), Plat::Mac);
    let mut b = site(&w, 2, Some(NatConfig::full_cone()), Plat::Mac);
    b.direct.candidates(Purpose::Own).await;
    let target = b.direct.gate().stun().cached(Instant::now())[0];
    let evil = w.net.add_host("evil", &[(w.net.public(), ip("198.51.100.66"))]);
    let es = w.net.bind(evil, any_v4(7000)).unwrap();
    let bg = b.direct.gate().clone();
    let flood = tokio::spawn(async move {
        let mut seq = 0u64;
        for _ in 0..80 {
            if let Some((aid, hk)) = bg.table().first_aid_and_hk() {
                let hk = zeroize::Zeroizing::new(hk);
                let replay = crate::direct::probe::encode(&hk, crate::direct::probe::Kind::Probe, &aid, 777_777);
                for _ in 0..300 {
                    seq += 1;
                    let mut bad = [0u8; 38];
                    bad[..4].copy_from_slice(&[0x1F, b'P', b'A', b'L']);
                    bad[4] = 1;
                    bad[5] = 1;
                    bad[6..14].copy_from_slice(&aid);
                    bad[14..22].copy_from_slice(&seq.to_be_bytes());
                    let _ = es.send_to(&bad, target);
                    let _ = es.send_to(&replay, target);
                }
            }
            tokio::time::sleep(ms(10)).await;
        }
    });
    let mut u = upgrade(&mut a, &mut b, 1).await;
    assert_ok(&mut u, &a, target, Via::Srflx, "已知尝试 ID 灌包时").await;
    flood.await.unwrap();
    let st = &b.ep.stats;
    assert!(st.drop_punch_bad.load(std::sync::atomic::Ordering::Relaxed) >= 5_000);
    assert!(st.drop_punch_rate.load(std::sync::atomic::Ordering::Relaxed) >= 5_000);
    assert_eq!(st.side_dropped.load(std::sync::atomic::Ordering::Relaxed), 0, "打洞队列从没被灌满");
}

/// 包装层「里面」的一层：打开以后把来自 `real` 的包的来源改成 `fake`（模拟持有连接密钥的对端、或者直连路径上能改来源的人，
/// 从伪造的来源发短包头包），并记下交给它发的每个数据报的目的地址（数里面那层收到的 `Transmit`）。
struct Spoof {
    inner: Arc<VSocket>,
    map: Mutex<Option<(SocketAddr, SocketAddr)>>,
    sent: Mutex<Vec<SocketAddr>>,
}

impl fmt::Debug for Spoof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Spoof").finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for Spoof {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }
    fn try_send(&self, t: &Transmit) -> io::Result<()> {
        self.sent.lock().unwrap().push(canonical(t.destination));
        self.inner.try_send(t)
    }
    fn poll_recv(&self, cx: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
        let r = self.inner.poll_recv(cx, bufs, meta);
        if let (Poll::Ready(Ok(n)), Some((real, fake))) = (&r, *self.map.lock().unwrap()) {
            for m in &mut meta[..*n] {
                if canonical(m.addr) == real {
                    m.addr = match fake {
                        SocketAddr::V4(v4) => SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port()),
                        v6 => v6,
                    };
                }
            }
        }
        r
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        AsyncUdpSocket::local_addr(&*self.inner)
    }
    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }
    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[tokio::test(start_paused = true)]
async fn send_path_filter_stops_quinn_migration_packets() {
    // 已有直连上，对方从伪造的来源发短包头包，来源是网关的 :53、本机网卡地址的高端口、100.64/10、
    // 子网广播：本端的 quinn 迁移、往新地址发 PATH_CHALLENGE（和数据），但包装层一个包都不发出去，只记计数
    let w = world();
    let lan = w.net.add_nat(w.net.public(), ip("203.0.113.9"), NatConfig::port_restricted());
    let mut a = peer(&w, "a", &[(w.net.public(), "198.51.100.1")], SockOpts::default());
    let spoof = Arc::new(Mutex::new(None::<Arc<Spoof>>));
    let s2 = spoof.clone();
    let mut b = peer_with(&w, "b", &[(w.net.public(), "198.51.100.2"), (lan, "192.168.2.2")], SockOpts::default(), move |inner| {
        let s = Arc::new(Spoof { inner, map: Mutex::new(None), sent: Mutex::new(Vec::new()) });
        *s2.lock().unwrap() = Some(s.clone());
        s
    });
    let spoof = spoof.lock().unwrap().clone().unwrap();
    let mut u = upgrade(&mut a, &mut b, 1).await;
    assert_ok(&mut u, &a, sa("198.51.100.2:5000"), Via::Host, "直连").await;
    let r = u.route.as_mut().unwrap();
    let real = r.server_saw;
    for fake in ["192.168.2.1:53", "192.168.2.2:6000", "198.51.100.2:7000", "100.64.0.9:7000", "192.168.2.255:7000"] {
        let fake = sa(fake);
        let blocked = b.ep.stats.send_blocked.load(std::sync::atomic::Ordering::Relaxed);
        *spoof.map.lock().unwrap() = Some((real, fake));
        for i in 0..3u8 {
            r.client.sink.send(Bytes::from(vec![i; 500])).await.unwrap();
            assert_eq!(r.server.stream.recv().await.unwrap().len(), 500, "{fake}：服务端照收（quinn 迁移了）");
        }
        tokio::time::sleep(ms(500)).await;
        assert!(!spoof.sent.lock().unwrap().contains(&fake), "{fake}：一个包都不往那里发");
        assert!(b.ep.stats.send_blocked.load(std::sync::atomic::Ordering::Relaxed) > blocked, "{fake}：挡掉的记了数");
        // 恢复：真来源再发，quinn 迁回去，连接照常
        *spoof.map.lock().unwrap() = None;
        exchange(r).await;
    }
}

#[tokio::test(start_paused = true)]
async fn responder_nat_rebinding_breaks_route_then_new_attempt_works() {
    // 应答方一侧的 NAT 重新绑定：服务端不能迁移，这条直连就死了（判可疑、退回 Relay 是会话层的事）；
    // STUN 缓存过期以后的下一次尝试拿到新的 srflx、重新打通
    let w = world();
    let mut a = site(&w, 1, Some(NatConfig::port_restricted()), Plat::Linux);
    let mut b = site(&w, 2, Some(NatConfig::port_restricted()), Plat::Linux);
    let mut u = upgrade(&mut a, &mut b, 1).await;
    let old = b.direct.gate().stun().cached(Instant::now())[0];
    assert_ok(&mut u, &a, old, Via::Srflx, "第一次").await;
    w.net.nat_rebind(b.zone);
    let before = w.net.stats().dropped(DropReason::NatNoMapping);
    let r = u.route.as_mut().unwrap();
    r.client.sink.send(Bytes::from_static(b"after rebind")).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(3), r.server.stream.recv()).await;
    assert!(got.is_err(), "往 b 的旧映射发的被丢");
    assert!(w.net.stats().dropped(DropReason::NatNoMapping) > before);
    tokio::time::sleep(Duration::from_secs(61)).await;
    let mut u2 = upgrade(&mut a, &mut b, 2).await;
    let new = b.direct.gate().stun().cached(Instant::now())[0];
    assert_eq!(new.ip(), old.ip());
    assert_ne!(new.port(), old.port(), "只变了端口");
    assert_ok(&mut u2, &a, new, Via::Srflx, "重新打通").await;
}

#[tokio::test(start_paused = true)]
async fn stun_wait_is_2s_and_query_keeps_running() {
    // 现查 2 秒没结果，`cand` 不带 srflx 先发；查询在后台接着重传，3 秒时拿到的结果进了缓存，下一次直接用、
    // 不再现查；两个 `cand` 同时要现查：只发一次查询
    let w = world();
    let a = site(&w, 1, Some(NatConfig::full_cone()), Plat::Linux);
    w.stun.set(crate::vnet::StunFault { delay: Duration::from_secs(3), ..Default::default() });
    let t0 = Instant::now();
    let (c1, c2) = tokio::join!(a.direct.candidates(Purpose::Own), a.direct.candidates(Purpose::Peer));
    assert_eq!(t0.elapsed(), Duration::from_secs(2));
    assert!(c1.iter().chain(&c2).all(|x| x.0 == CandKind::Host), "{c1:?}");
    // 每 1.5 秒重传一次（同一个事务 ID）：到 2 秒是第一次加一次重传；两个一起要的话只有一个查询，不是 4 个
    assert_eq!(w.stun.requests(), 2, "两个一起要，只查一次");
    // 后台接着重传，3 秒时第一次的回应到了、进缓存
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let cached = a.direct.gate().stun().cached(Instant::now());
    assert_eq!(cached.len(), 1, "3 秒时拿到了");
    let before = w.stun.requests();
    let t1 = Instant::now();
    let c3 = a.direct.candidates(Purpose::Own).await;
    assert_eq!(t1.elapsed(), Duration::ZERO, "有缓存就不等");
    assert!(c3.contains(&(CandKind::Srflx, cached[0])));
    assert_eq!(w.stun.requests(), before, "不再现查");
}

/// 第二个假 STUN（比如 Cloudflare 的；`STUN` 当自建的那个）。
const STUN_CF: &str = "198.51.100.201:3478";
/// a 的 NAT 按目的地换出口时，发往 `STUN_CF` 的走的出口。
const CF_EXIT: &str = "203.0.113.101";

/// 第二个假 STUN，和 a：在端口受限的 NAT（203.0.113.1）后面，这个 NAT 发往 `STUN_CF` 的包走另一个出口 `CF_EXIT`
/// （端口不变，那个出口只认 `STUN_CF` 回的包），STUN 服务器用 `stun`。
fn multi_exit_a(w: &World, plat: Plat, stun: Vec<SocketAddr>) -> (FakeStun, Peer) {
    let h = w.net.add_host("stun-cf", &[(w.net.public(), ip("198.51.100.201"))]);
    let cf = FakeStun::spawn(&w.net, h, sa(STUN_CF), None).unwrap();
    let z = w.net.add_nat(w.net.public(), ip("203.0.113.1"), NatConfig::port_restricted());
    w.net.nat_add_exit(z, ip("198.51.100.201"), ip(CF_EXIT));
    (cf, peer_stun(w, "a", &[(z, "192.168.1.2")], plat.opts(), stun))
}

fn srflx_of(c: &[(CandKind, SocketAddr)]) -> Vec<SocketAddr> {
    c.iter().filter(|x| x.0 == CandKind::Srflx).map(|x| x.1).collect()
}

#[tokio::test(start_paused = true)]
async fn multi_exit_nat_needs_the_second_stun() {
    // 多出口（企业网络里实测过的情形）：按目的地选出口 IP、端口原样保留。a 往「Cloudflare」的 STUN 走另一个出口，那个出口
    // 对端打不到；往对端、往另一个 STUN 走的是同一个出口。两边都在端口受限的 NAT 后面。
    // - a 只查 Cloudflare：srflx 是打不到的那个，b 往它探测全被 a 的 NAT 丢掉，b 的 NAT 也就一直不放 a 的探测：打不通；
    // - 两个都查：两个 srflx 都报、不重复，b 往两个都探测，对的那个打开了两边的 NAT，照样走 srflx 打通
    for plat in PLATS {
        for both in [false, true] {
            let w = world();
            let servers = if both { vec![sa(STUN_CF), sa(STUN)] } else { vec![sa(STUN_CF)] };
            let (_cf, mut a) = multi_exit_a(&w, plat, servers);
            let zb = w.net.add_nat(w.net.public(), ip("203.0.113.2"), NatConfig::port_restricted());
            let mut b = peer_stun(&w, "b", &[(zb, "192.168.2.2")], plat.opts(), vec![sa(STUN_CF), sa(STUN)]);
            let mut u = upgrade(&mut a, &mut b, 1).await;
            let what = format!("两个都查 {both} {plat:?}");
            // 缓存还新鲜：拿到的就是这次 `cand` 报的
            let ca = srflx_of(&a.direct.candidates(Purpose::Own).await);
            let cb = srflx_of(&b.direct.candidates(Purpose::Own).await);
            assert_eq!(cb, vec![sa("203.0.113.2:20000")], "{what}：b 只有一个出口，两个服务器看到的一样，只报一个");
            assert!(w.net.stats().dropped(DropReason::NatWrongExit) > 0, "{what}：b 往打不到的那个出口探测过");
            if both {
                assert_eq!(ca, vec![sa("203.0.113.101:20000"), sa("203.0.113.1:20000")], "{what}");
                assert_ok(&mut u, &a, cb[0], Via::Srflx, &what).await;
                assert_eq!(u.route.as_ref().unwrap().server_saw, ca[1], "{what}：b 看到的是 a 往它走的那个出口");
            } else {
                assert_eq!(ca, vec![sa("203.0.113.101:20000")], "{what}");
                assert_fail(&u, &a, &what);
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn stun_wait_shared_by_servers() {
    // 几个服务器共用「现查最多等 2 秒」：每个都有了结果才不再等（先回的那个不够：它的映射不一定是发往对端的那个）；
    // 有一个不回的，等满 2 秒，带上回了的
    let w = world();
    let (cf, a) = multi_exit_a(&w, Plat::Linux, vec![sa(STUN_CF), sa(STUN)]);
    cf.set(crate::vnet::StunFault { delay: ms(500), ..Default::default() });
    let t0 = Instant::now();
    let c = a.direct.candidates(Purpose::Own).await;
    let took = t0.elapsed();
    assert!(took >= ms(500) && took < ms(600), "等到慢的那个回了：{took:?}");
    assert_eq!(srflx_of(&c), vec![sa("203.0.113.101:20000"), sa("203.0.113.1:20000")]);
    // 作废缓存，慢的那个不回了
    cf.set(crate::vnet::StunFault { silent: true, ..Default::default() });
    a.direct.gate().stun().invalidate();
    let t1 = Instant::now();
    let c = a.direct.candidates(Purpose::Own).await;
    assert_eq!(t1.elapsed(), Duration::from_secs(2));
    assert_eq!(srflx_of(&c), vec![sa("203.0.113.1:20000")]);
}

#[tokio::test(start_paused = true)]
async fn multi_exit_periodic_recheck_is_not_a_net_change() {
    // 「网络变化」按服务器各比各的：有直连路由时每 5 分钟重查，两个服务器一直报不同的 IP（多出口），30 分钟不报网络
    // 变化、也不马上再查；「Cloudflare」那边的出口真换了，连续两次查到同一个新 IP，报一次，之后不再报
    let w = world();
    let (cf, mut a) = multi_exit_a(&w, Plat::Linux, vec![sa(STUN_CF), sa(STUN)]);
    a.direct.candidates(Purpose::Own).await;
    assert_eq!(a.direct.gate().stun().cached(Instant::now()), vec![sa("203.0.113.101:20000"), sa("203.0.113.1:20000")]);
    a.direct.set_direct_routes(1);
    tokio::time::sleep(Duration::from_secs(30 * 60 + 1)).await;
    let mut ev = Vec::new();
    while let Ok(e) = a.events.try_recv() {
        ev.push(e);
    }
    assert!(ev.is_empty(), "{ev:?}");
    assert_eq!((cf.requests(), w.stun.requests()), (7, 7), "第一次 + 6 次定期重查，没有马上再查的");
    cf.set(crate::vnet::StunFault { map_ip: Some(ip("203.0.113.102")), ..Default::default() });
    tokio::time::sleep(Duration::from_secs(5 * 60)).await;
    let mut ev = Vec::new();
    while let Ok(e) = a.events.try_recv() {
        ev.push(e);
    }
    assert_eq!(ev, vec![Event::NetChange]);
    // 换了 IP 的那个马上再查了一次（cf 9、自建 STUN 8）；报网络变化时 `invalidate` 重开一轮预热，两个服务器各在后台再探一次
    // 活不活（各加 1）。预热的结果不进缓存、也不当比较基准，下面「之后不再报」照样成立
    assert_eq!((cf.requests(), w.stun.requests()), (10, 9), "换了 IP 的那个马上再查了一次，网络变化后各预热一次");
    tokio::time::sleep(Duration::from_secs(15 * 60)).await;
    assert!(a.events.try_recv().is_err(), "之后不再报");
    // 两个服务器那边同时换了：各自马上再查，先确认的那个报一次，处理时作废了全部缓存和比较基准，另一个不再报
    cf.set(crate::vnet::StunFault { map_ip: Some(ip("203.0.113.103")), ..Default::default() });
    w.stun.set(crate::vnet::StunFault { map_ip: Some(ip("203.0.113.104")), ..Default::default() });
    tokio::time::sleep(Duration::from_secs(5 * 60)).await;
    let mut ev = Vec::new();
    while let Ok(e) = a.events.try_recv() {
        ev.push(e);
    }
    assert_eq!(ev, vec![Event::NetChange], "同一次变化只报一次");
    tokio::time::sleep(Duration::from_secs(15 * 60)).await;
    assert!(a.events.try_recv().is_err(), "之后不再报");
}

#[tokio::test(start_paused = true)]
async fn multi_exit_waits_for_the_uncached_server() {
    // 一个服务器有新鲜缓存、另一个没有时，要等没有的那个。企业网络那种多出口：上一次 自建 STUN（`STUN`）那次查询没回、
    // 只缓存上了 Cloudflare 的；60 秒以内再发起尝试，Cloudflare 的缓存现成就有，自建 STUN 慢一点（300ms）才回。照样等到
    // 自建 STUN 的，`cand` 里两个 srflx 都在、走 srflx 打通。「有一个缓存就不等」的话，`cand` 里只有打不到的那个，打不通
    for plat in PLATS {
        let w = world();
        let (_cf, mut a) = multi_exit_a(&w, plat, vec![sa(STUN_CF), sa(STUN)]);
        let zb = w.net.add_nat(w.net.public(), ip("203.0.113.2"), NatConfig::port_restricted());
        let mut b = peer_stun(&w, "b", &[(zb, "192.168.2.2")], plat.opts(), vec![sa(STUN_CF), sa(STUN)]);
        w.stun.set(crate::vnet::StunFault { silent: true, ..Default::default() });
        let c = a.direct.candidates(Purpose::Own).await;
        assert_eq!(srflx_of(&c), vec![sa("203.0.113.101:20000")], "{plat:?}：自建 STUN 没回，只有 Cloudflare 的");
        // 自建 STUN 那次查询 4.5 秒超时、结束了；它恢复了，回得比 Cloudflare 慢
        tokio::time::sleep(Duration::from_secs(5)).await;
        w.stun.set(crate::vnet::StunFault { delay: ms(300), ..Default::default() });
        let mut u = upgrade(&mut a, &mut b, 1).await;
        let what = format!("{plat:?}");
        assert_ok(&mut u, &a, sa("203.0.113.2:20000"), Via::Srflx, &what).await;
        assert_eq!(u.route.as_ref().unwrap().server_saw, sa("203.0.113.1:20000"), "{what}");
        let ca = srflx_of(&a.direct.candidates(Purpose::Own).await);
        assert_eq!(ca, vec![sa("203.0.113.101:20000"), sa("203.0.113.1:20000")], "{what}");
    }
}

#[tokio::test(start_paused = true)]
async fn fresh_server_recheck_is_not_waited_for() {
    // 现查只等这次没有新鲜缓存的服务器。自建 STUN（`STUN`）的缓存还新鲜、正在定期重查、重查的
    // 回应要 1.9 秒；Cloudflare 的没有缓存、几十毫秒就回。Cloudflare 一回就走，自建 STUN 的用缓存里的
    let w = world();
    let (cf, a) = multi_exit_a(&w, Plat::Linux, vec![sa(STUN_CF), sa(STUN)]);
    // 0 秒：开始有直连路由（定期重查在 300 秒）
    a.direct.set_direct_routes(1);
    tokio::time::sleep(Duration::from_secs(296)).await;
    // 296 秒：Cloudflare 不回，查一次：自建 STUN 的进缓存（新鲜到 356 秒），Cloudflare 的查询 300.5 秒超时。
    // 端口是 20001：1 秒时的启动预热往两个 STUN 各发过一次，用掉了 NAT 端口 20000，那个映射 31 秒空闲过期；
    // 预热的结果不进缓存，这次现查走的是新映射，报的就是新映射的端口
    cf.set(crate::vnet::StunFault { silent: true, ..Default::default() });
    let cached_vps = srflx_of(&a.direct.candidates(Purpose::Own).await);
    assert_eq!(cached_vps, vec![sa("203.0.113.1:20001")]);
    // 300 秒：定期重查，自建 STUN 的重查回得慢
    w.stun.set(crate::vnet::StunFault { delay: ms(1900), ..Default::default() });
    tokio::time::sleep_until(Instant::now() + Duration::from_secs(2) + ms(600)).await; // 到 300.6 秒
    cf.set(crate::vnet::StunFault::default());
    let t = Instant::now();
    let c = a.direct.candidates(Purpose::Own).await;
    let took = t.elapsed();
    assert!(took < ms(100), "只等 Cloudflare 的：等了 {took:?}");
    assert_eq!(srflx_of(&c), vec![sa("203.0.113.101:20001"), sa("203.0.113.1:20001")], "自建 STUN 的用缓存里的");
}

#[tokio::test(start_paused = true)]
async fn dead_and_unreachable_stun_servers_do_not_stall_every_attempt() {
    // 1. 本机没有 IPv6 时的 IPv6 STUN 地址、以及落在本机网卡上的 STUN 地址（被发送过滤挡掉），第一次现查就跳过等待（< 200ms）；
    // 2. 远端未部署 / 被防火墙静默丢包的 STUN 地址，连续超时进负缓存后，后续现查和直连升级不再每次白等 2 秒（两端合计 4 秒）。
    let w = world();
    let za = w.net.add_nat(w.net.public(), ip("203.0.113.1"), NatConfig::port_restricted());
    let a1 =
        peer_stun(&w, "a1", &[(za, "192.168.1.2")], Plat::Linux.opts(), vec![sa(STUN), sa("[2001:db8::200]:3478"), sa("192.168.1.2:3478")]);
    let t0 = Instant::now();
    let c1 = a1.direct.candidates(Purpose::Own).await;
    assert!(t0.elapsed() < ms(200), "无 IPv6 与本机 IP 的 STUN 槽首次也不应等 2s，实际 {:?}", t0.elapsed());
    assert_eq!(srflx_of(&c1), vec![sa("203.0.113.1:20000")]);

    // 远端静默死 STUN（198.51.100.250:3478）
    let dead = sa("198.51.100.250:3478");
    let zb = w.net.add_nat(w.net.public(), ip("203.0.113.2"), NatConfig::port_restricted());
    let mut a = peer_stun(&w, "a", &[(za, "192.168.1.3")], Plat::Linux.opts(), vec![sa(STUN), dead]);
    let mut b = peer_stun(&w, "b", &[(zb, "192.168.2.2")], Plat::Linux.opts(), vec![sa(STUN), dead]);
    // 经过两轮失败（0s、5s）进入负缓存
    for _ in 0..2 {
        a.direct.candidates(Purpose::Own).await;
        b.direct.candidates(Purpose::Own).await;
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
    let t_cand = Instant::now();
    let ca = a.direct.candidates(Purpose::Own).await;
    assert!(t_cand.elapsed() < ms(50), "进负缓存后现查不应再等 2s，实际 {:?}", t_cand.elapsed());
    assert_eq!(srflx_of(&ca), vec![sa("203.0.113.1:20001")]);
    let t_up = Instant::now();
    let mut u = upgrade(&mut a, &mut b, 1).await;
    assert!(t_up.elapsed() < Duration::from_secs(1), "两端负缓存生效时升级不应被拖慢 4s，实际 {:?}", t_up.elapsed());
    assert_ok(&mut u, &a, sa("203.0.113.2:20000"), Via::Srflx, "带死 STUN 进负缓存后").await;
}

#[tokio::test(start_paused = true)]
async fn vpn_fake_ip_stun_resolved_or_mismatched_still_upgrades_direct() {
    // 分流 VPN 下的复现：a 有宽带默认路由网卡 eth0（192.168.1.2，NAT 203.0.113.1）和分流 VPN 网卡 eth1
    // （10.9.0.2，NAT 203.0.113.99），假 IP 198.18.0.10 / 198.51.100.250 的路由走 eth1，发往对端 b 走默认路由 eth0。
    // - 场景 A（规则 ① ②）：域名解析被假 IP DNS 指到走 eth1 的地址，resolve_stun_with 告警并换用兜底真实 STUN，打洞成功；
    // - 场景 B（规则 ③）：直接配了走 VPN 的 STUN 和走宽带的 STUN，两者 srflx 不一致，Direct::candidates 丢掉走 VPN 的那个，打洞成功。
    let w = world();
    let vpn_stun_1 = w.net.add_host("vpn-stun-1", &[(w.net.public(), ip("198.18.0.10"))]);
    let vpn_stun_2 = w.net.add_host("vpn-stun-2", &[(w.net.public(), ip("198.51.100.250"))]);
    let _vs1 = FakeStun::spawn(&w.net, vpn_stun_1, sa("198.18.0.10:3478"), None).unwrap();
    let _vs2 = FakeStun::spawn(&w.net, vpn_stun_2, sa("198.51.100.250:3478"), None).unwrap();

    let z_home = w.net.add_nat(w.net.public(), ip("203.0.113.1"), NatConfig::port_restricted());
    let z_vpn = w.net.add_nat(w.net.public(), ip("203.0.113.99"), NatConfig::symmetric());
    let zb = w.net.add_nat(w.net.public(), ip("203.0.113.2"), NatConfig::port_restricted());

    // 先准备 a 的拓扑与路由，再用 VnetEnv 解析 STUN 域名（场景 A）
    let tmp = w.net.add_host("probe-env", &[(z_home, ip("192.168.1.99")), (z_vpn, ip("10.9.0.99"))]);
    w.net.add_route(tmp, ip("198.51.100.250"), 32, ip("10.9.0.99"));
    let probe_env = w.net.net_env(tmp);
    let resolved = crate::direct::srflx::resolve_stun_with(&["stun.cloudflare.com:3478"], &*probe_env, &[sa(STUN)], |_| {
        Ok(vec![sa("198.51.100.250:3478")])
    });
    assert_eq!(resolved, vec![sa(STUN)], "解析到走 VPN 网卡的 STUN 地址应换用兜底 IP");

    let mut a = peer_stun(&w, "a", &[(z_home, "192.168.1.2"), (z_vpn, "10.9.0.2")], Plat::Mac.opts(), resolved);
    w.net.add_route(a.host, ip("198.51.100.250"), 32, ip("10.9.0.2"));
    let mut b = peer_stun(&w, "b", &[(zb, "192.168.2.2")], Plat::Mac.opts(), vec![sa(STUN)]);
    let mut u1 = upgrade(&mut a, &mut b, 1).await;
    assert_ok(&mut u1, &a, sa("203.0.113.2:20000"), Via::Srflx, "域名解析假 IP 切换兜底后").await;

    // 场景 B：多个 STUN 服务器同时存在，前一个走 VPN（198.51.100.250 -> eth1 -> 203.0.113.99），后一个走默认路由（STUN -> eth0 -> 203.0.113.1）
    let mut a2 =
        peer_stun(&w, "a2", &[(z_home, "192.168.1.3"), (z_vpn, "10.9.0.3")], Plat::Mac.opts(), vec![sa("198.51.100.250:3478"), sa(STUN)]);
    w.net.add_route(a2.host, ip("198.51.100.250"), 32, ip("10.9.0.3"));
    let ca2 = a2.direct.candidates(Purpose::Own).await;
    assert_eq!(srflx_of(&ca2), vec![sa("203.0.113.1:20001")], "不一致时应丢掉走 VPN 的 203.0.113.99，只留真实宽带 srflx");
    let mut u2 = upgrade(&mut a2, &mut b, 2).await;
    assert_ok(&mut u2, &a2, sa("203.0.113.2:20000"), Via::Srflx, "多 STUN 丢掉 VPN srflx 后").await;
}

#[tokio::test(start_paused = true)]
async fn dead_stun_startup_15s_and_after_70s_quiet() {
    // 两端都在端口受限 NAT 后面，配一个活的 STUN 加一个不回的 198.51.100.250:3478：
    // 1. 节点已启动 10 秒（后台预热已完成）时的第一次升级、15 秒后现查、再安静 70 秒后现查，都不应白等 2 秒 / 4 秒；
    // 2. 哪怕 0ms 冷启动立刻升级，15 秒后现查、以及安静 70 秒后现查也都不应再等 2 秒（负缓存不按 60 秒过期）。
    // 还剩的等待也要锁住：0 秒、3 秒冷启动第一次升级的时长（路径 B、C），网络变化后第 1 次和 60 秒后收集候选
    // 的时长（路径 D）。
    let dead = sa("198.51.100.250:3478");

    // 路径 A：节点起来 11 秒后发起第一次升级（真实宿主进程 / serve 常态：启动 1s 后后台预热 2 次超时约 10s 完成）
    let w1 = world();
    let za1 = w1.net.add_nat(w1.net.public(), ip("203.0.113.1"), NatConfig::port_restricted());
    let zb1 = w1.net.add_nat(w1.net.public(), ip("203.0.113.2"), NatConfig::port_restricted());
    let mut a1 = peer_stun(&w1, "a", &[(za1, "192.168.1.2")], Plat::Linux.opts(), vec![sa(STUN), dead]);
    let mut b1 = peer_stun(&w1, "b", &[(zb1, "192.168.2.2")], Plat::Linux.opts(), vec![sa(STUN), dead]);
    tokio::time::sleep(Duration::from_secs(11)).await;
    let t_up1 = Instant::now();
    let mut u1 = upgrade(&mut a1, &mut b1, 1).await;
    let d_up1 = t_up1.elapsed();
    eprintln!("warm-node: first_upgrade={d_up1:?}");
    assert!(d_up1 < Duration::from_secs(1), "节点启动预热后第一次升级不应等 4s，实际 {d_up1:?}");
    assert_ok(&mut u1, &a1, sa("203.0.113.2:20000"), Via::Srflx, "节点预热后第一次升级").await;

    tokio::time::sleep(Duration::from_secs(15)).await;
    let t_15a = Instant::now();
    let _ = a1.direct.candidates(Purpose::Own).await;
    let d_15a = t_15a.elapsed();
    tokio::time::sleep(Duration::from_secs(70)).await;
    let t_70a = Instant::now();
    let c_70a = a1.direct.candidates(Purpose::Own).await;
    let d_70a = t_70a.elapsed();
    eprintln!("warm-node: after_15s={d_15a:?}, after_70s_quiet={d_70a:?}");
    assert!(d_15a < ms(50), "15 秒后现查不应等 2s，实际 {d_15a:?}");
    assert!(d_70a < ms(100), "安静 70 秒后负缓存不应过期重等 2s，实际 {d_70a:?}");
    assert_eq!(srflx_of(&c_70a).iter().map(SocketAddr::ip).collect::<Vec<_>>(), vec![ip("203.0.113.1")]);

    // 路径 B：0ms 冷启动立刻升级。两端都还没预热：主控方现查等满 2 秒，应答方收到 `cand` 时预热的
    // 第 1 次查询还在途、接着等满 2 秒，合计约 4.4 秒（要锁住的冷启动残留）
    let w2 = world();
    let za2 = w2.net.add_nat(w2.net.public(), ip("203.0.113.1"), NatConfig::port_restricted());
    let zb2 = w2.net.add_nat(w2.net.public(), ip("203.0.113.2"), NatConfig::port_restricted());
    let mut a2 = peer_stun(&w2, "a", &[(za2, "192.168.1.2")], Plat::Linux.opts(), vec![sa(STUN), dead]);
    let mut b2 = peer_stun(&w2, "b", &[(zb2, "192.168.2.2")], Plat::Linux.opts(), vec![sa(STUN), dead]);
    let t_up2 = Instant::now();
    let mut u2 = upgrade(&mut a2, &mut b2, 1).await;
    let d_up2 = t_up2.elapsed();
    eprintln!("cold-0s: up={d_up2:?}");
    assert!(d_up2 >= ms(4300) && d_up2 < ms(4600), "0 秒冷启动第一次升级约 4.4s，实际 {d_up2:?}");
    assert_ok(&mut u2, &a2, sa("203.0.113.2:20000"), Via::Srflx, "0ms 冷启动升级").await;

    tokio::time::sleep(Duration::from_secs(15)).await;
    let t_15b = Instant::now();
    let _ = a2.direct.candidates(Purpose::Own).await;
    let d_15b = t_15b.elapsed();
    tokio::time::sleep(Duration::from_secs(15)).await;
    let t_30b = Instant::now();
    let _ = a2.direct.candidates(Purpose::Own).await;
    let d_30b = t_30b.elapsed();
    tokio::time::sleep(Duration::from_secs(70)).await;
    let t_70b = Instant::now();
    let c_70b = a2.direct.candidates(Purpose::Own).await;
    let d_70b = t_70b.elapsed();
    eprintln!("cold-0s: up={d_up2:?}, +15s={d_15b:?}, +30s={d_30b:?}, +70s_quiet={d_70b:?}");
    assert!(d_15b < ms(50), "冷启动升级 15 秒后现查不应再等 2s，实际 {d_15b:?}");
    assert_eq!(d_30b, Duration::ZERO);
    assert!(d_70b < ms(100), "安静 70 秒后负缓存不应过期重等 2s，实际 {d_70b:?}");
    assert_eq!(srflx_of(&c_70b).iter().map(SocketAddr::ip).collect::<Vec<_>>(), vec![ip("203.0.113.1")]);

    // 路径 C：启动后 3 秒升级（预热的第 1 次查询还在途，要锁住的另一个冷启动数字）。主控方接手在途的预热查询、
    // 等满 2 秒；应答方 5 秒多收到 `cand` 时它那笔预热查询 5.5 秒超时就不再等（之后紧接着发的确认查询是后台预热，不进缓存，
    // 现查不等它）
    let w3 = world();
    let za3 = w3.net.add_nat(w3.net.public(), ip("203.0.113.1"), NatConfig::port_restricted());
    let zb3 = w3.net.add_nat(w3.net.public(), ip("203.0.113.2"), NatConfig::port_restricted());
    let mut a3 = peer_stun(&w3, "a", &[(za3, "192.168.1.2")], Plat::Linux.opts(), vec![sa(STUN), dead]);
    let mut b3 = peer_stun(&w3, "b", &[(zb3, "192.168.2.2")], Plat::Linux.opts(), vec![sa(STUN), dead]);
    tokio::time::sleep(Duration::from_secs(3)).await;
    let t_up3 = Instant::now();
    let mut u3 = upgrade(&mut a3, &mut b3, 1).await;
    let d_up3 = t_up3.elapsed();
    eprintln!("cold-3s: up={d_up3:?}");
    assert!(d_up3 >= ms(2800) && d_up3 < ms(3100), "启动 3 秒时第一次升级约 2.9s，实际 {d_up3:?}");
    assert_ok(&mut u3, &a3, sa("203.0.113.2:20000"), Via::Srflx, "启动 3 秒升级").await;
    tokio::time::sleep(Duration::from_secs(15)).await;
    let t_15c = Instant::now();
    let _ = a3.direct.candidates(Purpose::Own).await;
    let d_15c = t_15c.elapsed();
    eprintln!("cold-3s: +15s={d_15c:?}");
    assert!(d_15c < ms(50), "15 秒后死服务器已进负缓存，不应再等 2s，实际 {d_15c:?}");

    // 路径 D：路径 A 的 a1 接着碰上网络变化（多了一个网卡地址，去抖 1 秒后报 NetChange、负缓存作废）。只有变化后的第 1 次
    // 收集候选要等死服务器 2 秒，确认查询在后台紧接着发（`invalidate` 把预热次数重设成 `neg_after`），60 秒后再收集只等
    // 活服务器一个往返
    w1.net.add_iface(a1.host, za1, ip("192.168.1.50"));
    tokio::time::timeout(Duration::from_secs(10), async { while a1.events.recv().await.expect("事件") != Event::NetChange {} })
        .await
        .expect("网卡地址变了应当报 NetChange");
    let t_nc1 = Instant::now();
    let c_nc1 = a1.direct.candidates(Purpose::Own).await;
    let d_nc1 = t_nc1.elapsed();
    tokio::time::sleep(Duration::from_secs(60)).await;
    let t_nc60 = Instant::now();
    let c_nc60 = a1.direct.candidates(Purpose::Own).await;
    let d_nc60 = t_nc60.elapsed();
    eprintln!("net-change: first={d_nc1:?}, after_60s={d_nc60:?}");
    assert_eq!(d_nc1, Duration::from_secs(2), "网络变化后第 1 次收集候选，死服务器还没确认，等满 2s");
    assert!(d_nc60 < ms(100), "网络变化后确认查询已在后台跑完，60 秒后不应再等死服务器 2s，实际 {d_nc60:?}");
    for c in [&c_nc1, &c_nc60] {
        assert_eq!(srflx_of(c).iter().map(SocketAddr::ip).collect::<Vec<_>>(), vec![ip("203.0.113.1")]);
    }
}

#[tokio::test(start_paused = true)]
async fn warmup_srflx_not_cached_past_nat_expiry() {
    // 两端都在端口受限 NAT（vnet 默认空闲超时 30 秒）后面，只配 1 个活 STUN，节点起来 pre 秒后升级。
    // 1 秒时的启动预热往 STUN 发过一次，NAT 给的映射 31 秒空闲过期；45 秒时往对端发包已经换了新的外部端口。预热查到的
    // srflx 要是进了 60 秒缓存，45 秒时 `cand` 报的还是旧端口，两边的端口受限过滤互相挡掉，NoPath（0 次拨号、应答方
    // 40 秒超时）。预热只判服务器活不活、不写缓存时，45 秒时现查拿到新映射，照样走 srflx 打通
    for pre in [0u64, 20, 45] {
        let w = world();
        let za = w.net.add_nat(w.net.public(), ip("203.0.113.1"), NatConfig::port_restricted());
        let zb = w.net.add_nat(w.net.public(), ip("203.0.113.2"), NatConfig::port_restricted());
        let mut a = peer_stun(&w, "a", &[(za, "192.168.1.2")], Plat::Linux.opts(), vec![sa(STUN)]);
        let mut b = peer_stun(&w, "b", &[(zb, "192.168.2.2")], Plat::Linux.opts(), vec![sa(STUN)]);
        tokio::time::sleep(Duration::from_secs(pre)).await;
        let t0 = Instant::now();
        let mut u = upgrade(&mut a, &mut b, 1).await;
        let took = t0.elapsed();
        eprintln!("warmup-nat-expiry pre={pre}s: a={:?} b={:?} dials={} upgrade={took:?}", u.why, u.b_why, u.dials.len());
        // 20 秒时 1 秒建的映射还活着（端口 20000）；45 秒时那个已经过期，现查新分到 20001
        let port = if pre >= 31 { 20001 } else { 20000 };
        let what = format!("pre={pre}s");
        assert_ok(&mut u, &a, SocketAddr::new(ip("203.0.113.2"), port), Via::Srflx, &what).await;
        assert!(took < Duration::from_secs(1), "{what}：升级用了 {took:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn ipv6_stun_skipped_when_only_ula_or_excluded_iface_has_v6() {
    // 只有 ULA（fd00::/8）或排除名单网卡（utun0、docker0）上有全局 IPv6 时，远端全局 IPv6 STUN 照样不可达，首次现查跳过不等
    let w = world();
    let za = w.net.add_nat(w.net.public(), ip("203.0.113.1"), NatConfig::port_restricted());
    let z_ula = w.net.add_firewall(w.net.public(), NatConfig::firewall(crate::vnet::Filtering::EndpointIndependent));
    let a = peer_stun(&w, "a", &[(za, "192.168.1.2"), (z_ula, "fd00::2")], Plat::Linux.opts(), vec![sa(STUN), sa("[2001:db8::250]:3478")]);
    let t0 = Instant::now();
    let c = a.direct.candidates(Purpose::Own).await;
    assert!(t0.elapsed() < ms(200), "只有 ULA 时不应为全局 IPv6 STUN 白等 2s，实际 {:?}", t0.elapsed());
    assert_eq!(srflx_of(&c), vec![sa("203.0.113.1:20000")]);

    // 排除名单网卡（utun0、docker0）上虽有全局单播 IPv6，普通网卡只有 IPv4：照样跳过远端全局 IPv6 STUN
    let host2 = w.net.add_host("a2", &[(za, ip("192.168.1.3"))]);
    w.net.set_uplink(host2, LinkCfg::delay(ONE_WAY));
    let sock2 = w.net.bind_with(host2, any_v6(5000), Plat::Linux.opts()).unwrap();
    let fake_addrs = vec![
        crate::netenv::IfAddr {
            ifname: "en0".into(),
            index: 1,
            ip: ip("192.168.1.3"),
            prefix_len: 24,
            up: true,
            running: true,
            loopback: false,
            point_to_point: false,
            v6: None,
        },
        crate::netenv::IfAddr {
            ifname: "utun0".into(),
            index: 2,
            ip: ip("2001:db8:9::2"),
            prefix_len: 64,
            up: true,
            running: true,
            loopback: false,
            point_to_point: true,
            v6: Some(crate::netenv::V6Flags::default()),
        },
        crate::netenv::IfAddr {
            ifname: "docker0".into(),
            index: 3,
            ip: ip("2001:db8:8::1"),
            prefix_len: 64,
            up: true,
            running: true,
            loopback: false,
            point_to_point: false,
            v6: Some(crate::netenv::V6Flags::default()),
        },
    ];
    let env2 = crate::testkit::FakeNetEnv::new(fake_addrs.clone());
    let cfg2 = DirectCfg { stun_servers: vec![sa(STUN), sa("[2001:db8::250]:3478")], ..DirectCfg::default() };
    let gate2 = cfg2.gate(&fake_addrs);
    let ep2 = Arc::new(QuicEp::with_gate(sock2, &Limits::default(), gate2.clone(), &cfg2).unwrap());
    let side2 = ep2.take_side().expect("两个队列");
    let (direct2, _ev2) = Direct::start(gate2, ep2.socket.clone(), side2, env2, cfg2, None);
    let t1 = Instant::now();
    let c2 = direct2.candidates(Purpose::Own).await;
    assert!(t1.elapsed() < ms(200), "只有 utun0/docker0 有全局 IPv6 时不应为全局 IPv6 STUN 白等 2s，实际 {:?}", t1.elapsed());
    assert_eq!(srflx_of(&c2), vec![sa("203.0.113.1:20001")]);
}

#[tokio::test(start_paused = true)]
async fn inflight_stun_query_waited_once_not_twice() {
    // 同一次 4.5s 在途 STUN 查询已经让 candidates() 等满过 2s（stun_wait）后，
    // 在它 4.5s 超时之前的 2.5s 时刻再次调 candidates()，不应为同一次在途查询再等第二个 2s。
    let w = world();
    let za = w.net.add_nat(w.net.public(), ip("203.0.113.1"), NatConfig::port_restricted());
    let a = peer_stun(&w, "a", &[(za, "192.168.1.2")], Plat::Linux.opts(), vec![sa(STUN), sa("198.51.100.250:3478")]);
    let t1 = Instant::now();
    let _ = a.direct.candidates(Purpose::Own).await;
    assert_eq!(t1.elapsed(), Duration::from_secs(2));
    tokio::time::sleep(ms(500)).await; // 到 2.5s，死服务器第 1 次查询仍在途（4.5s 才超时）
    let t2 = Instant::now();
    let c2 = a.direct.candidates(Purpose::Peer).await;
    assert!(t2.elapsed() < ms(50), "同一次在途查询已等满 2s 后不应再等，实际 {:?}", t2.elapsed());
    assert_eq!(srflx_of(&c2), vec![sa("203.0.113.1:20000")]);
}

#[tokio::test(start_paused = true)]
async fn on_wake_invalidates_stun_cache_and_emits_net_change() {
    let w = world();
    let za = w.net.add_nat(w.net.public(), ip("203.0.113.1"), NatConfig::port_restricted());
    let mut a = peer_stun(&w, "a", &[(za, "192.168.1.2")], Plat::Linux.opts(), vec![sa(STUN)]);
    let c1 = a.direct.candidates(Purpose::Own).await;
    assert_eq!(srflx_of(&c1), vec![sa("203.0.113.1:20000")]);
    assert_eq!(a.direct.gate().stun().cached(Instant::now()), vec![sa("203.0.113.1:20000")]);

    // 清空队列中的旧事件，模拟睡醒：STUN 缓存立即清空且绕过 30s 间隔发出 Event::NetChange
    while a.events.try_recv().is_ok() {}
    a.direct.on_wake();
    assert!(a.direct.gate().stun().cached(Instant::now()).is_empty(), "睡醒后 STUN 缓存必须立即作废");
    let ev = tokio::time::timeout(Duration::from_secs(2), a.events.recv()).await.expect("应收到 NetChange").expect("通道未关");
    assert_eq!(ev, Event::NetChange);
    assert_eq!(a.direct.snapshot().netchg_reason, Some(crate::direct::cand::NetChangeReason::Wake));
}

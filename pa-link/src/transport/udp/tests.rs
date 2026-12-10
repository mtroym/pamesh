//! 分流包装层的测试。
//!
//! 前三个不挂 [`Gate`]（从 `udp.rs` 里挪过来，按两个队列改了）；后面是挂上 [`Gate`] 以后加的：分流时就丢、长包头过滤、
//! 发送路径的目的地址过滤、客户端连接的本地 IP 表、各个队列打满、乱包不 panic。

use super::*;
use crate::direct::Gate;
use crate::direct::attempt::{AttemptCfg, AttemptTable, Scope};
use crate::direct::filter::Filter;
use crate::direct::rt::DirectCfg;
use crate::direct::srflx::{Purpose, StunCfg, StunDriver};
use crate::testkit::if_addr;
use crate::types::{AttemptId, Fpr, SessId};
use crate::wire::json::CandKind;
use std::sync::Mutex;
use std::time::Duration;
use tokio::time::Instant;

fn stun(len: usize) -> Vec<u8> {
    let mut d = vec![0u8; len];
    d[0] = 0x01;
    d[1] = 0x01;
    d[2..4].copy_from_slice(&((len - 20) as u16).to_be_bytes());
    d[4..8].copy_from_slice(&STUN_COOKIE);
    d
}

fn sa(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

#[test]
fn rules() {
    let mut p = vec![0u8; 38];
    p[..4].copy_from_slice(&PUNCH_MAGIC);
    assert_eq!(classify(&p), Class::Punch);
    // 37 / 39 字节、魔数不对：交给 QUIC
    assert_eq!(classify(&p[..37]), Class::Quic);
    let mut p39 = p.clone();
    p39.push(0);
    assert_eq!(classify(&p39), Class::Quic);
    let mut bad = p.clone();
    bad[3] = b'X';
    assert_eq!(classify(&bad), Class::Quic);
    assert_eq!(classify(&stun(20)), Class::Stun);
    assert_eq!(classify(&stun(32)), Class::Stun);
    // 长度字段不符、不是 4 的倍数、最高两位不是 0、cookie 不对：都交给 QUIC
    let mut s = stun(32);
    s[3] = 4;
    assert_eq!(classify(&s), Class::Quic);
    let mut s = stun(24);
    s.push(0);
    assert_eq!(classify(&s), Class::Quic);
    let mut s = stun(24);
    s[0] = 0x41;
    assert_eq!(classify(&s), Class::Quic);
    let mut s = stun(24);
    s[0] = 0x80;
    assert_eq!(classify(&s), Class::Quic);
    let mut s = stun(24);
    s[7] = 0;
    assert_eq!(classify(&s), Class::Quic);
    assert_eq!(classify(&stun(20)[..19]), Class::Quic);
    // 首字节在 0x00–0x3F 的其他包
    for b in 0u8..0x40 {
        assert_eq!(classify(&[b; 25]), Class::Quic);
    }
    assert_eq!(classify(&[]), Class::Quic);
}

/// 里面那层的替身：不收包，记下所有交给它的 `Transmit`（目的地址、段数）。
#[derive(Debug, Default)]
struct Nop {
    sent: Mutex<Vec<(SocketAddr, usize, Option<IpAddr>)>>,
}

impl Nop {
    fn sent(&self) -> Vec<(SocketAddr, usize, Option<IpAddr>)> {
        self.sent.lock().unwrap().clone()
    }
}

impl AsyncUdpSocket for Nop {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        unreachable!()
    }
    fn try_send(&self, t: &Transmit) -> io::Result<()> {
        let segs = t.contents.len().div_ceil(t.segment_size.unwrap_or(t.contents.len()).max(1));
        self.sent.lock().unwrap().push((t.destination, segs, t.src_ip));
        Ok(())
    }
    fn poll_recv(&self, _: &mut Context, _: &mut [IoSliceMut<'_>], _: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
        Poll::Pending
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok("[::]:5000".parse().unwrap())
    }
}

/// GRO：一个 RecvMeta 里按 stride 切段，非 QUIC 的段挪走，剩下的往前挪。
#[test]
fn gro_split_and_compact() {
    let (sock, mut rx) = DemuxSocket::new(Arc::new(Nop::default()), 256, 32, None);
    let stride = 40;
    let mut punch = vec![0u8; 38];
    punch[..4].copy_from_slice(&PUNCH_MAGIC);
    let mut buf = Vec::new();
    let q1 = vec![0x41u8; 40];
    let q2 = vec![0x42u8; 40];
    let q3 = vec![0x43u8; 17];
    // 段：QUIC(40)、STUN(40)、QUIC(40)、QUIC(17，最后一段可以更短)
    buf.extend_from_slice(&q1);
    buf.extend_from_slice(&stun(40));
    buf.extend_from_slice(&q2);
    buf.extend_from_slice(&q3);
    let mut meta = RecvMeta { addr: "127.0.0.1:9".parse().unwrap(), len: buf.len(), stride, ..RecvMeta::default() };
    sock.filter(&mut buf, &mut meta);
    assert_eq!(meta.len, 97);
    assert_eq!(&buf[..40], &q1[..]);
    assert_eq!(&buf[40..80], &q2[..]);
    assert_eq!(&buf[80..97], &q3[..]);
    let p = rx.stun.try_recv().unwrap();
    assert_eq!(p.class, Class::Stun);
    assert!(rx.stun.try_recv().is_err());

    // 全是非 QUIC：len = 0
    let mut buf2 = punch.clone();
    let mut meta2 = RecvMeta { addr: "[::ffff:127.0.0.1]:9".parse().unwrap(), len: 38, stride: 38, ..RecvMeta::default() };
    sock.filter(&mut buf2, &mut meta2);
    assert_eq!(meta2.len, 0);
    let p = rx.punch.try_recv().unwrap();
    assert_eq!(p.class, Class::Punch);
    // IPv4-mapped 的来源地址还原成 IPv4
    assert_eq!(p.from, "127.0.0.1:9".parse::<SocketAddr>().unwrap());

    // 最后一段短、是 QUIC：保留在最后
    let mut buf3 = Vec::new();
    buf3.extend_from_slice(&stun(40));
    buf3.extend_from_slice(&q1);
    buf3.extend_from_slice(&q3);
    let mut meta3 = RecvMeta { addr: "127.0.0.1:9".parse().unwrap(), len: buf3.len(), stride, ..RecvMeta::default() };
    sock.filter(&mut buf3, &mut meta3);
    assert_eq!(meta3.len, 57);
    assert_eq!(&buf3[..40], &q1[..]);
    assert_eq!(&buf3[40..57], &q3[..]);
    assert_eq!(sock.stats.quic_in.load(Ordering::Relaxed), 5);
    assert_eq!(sock.stats.quic_in_fixed_clear.load(Ordering::Relaxed), 0);
}

#[test]
fn side_queues_bounded_without_gate() {
    // 没挂 Gate：两个队列各自有界，满了丢新来的
    let (sock, _rx) = DemuxSocket::new(Arc::new(Nop::default()), 3, 2, None);
    let mut punch = vec![0u8; 38];
    punch[..4].copy_from_slice(&PUNCH_MAGIC);
    for _ in 0..3 {
        let mut b = stun(20);
        let mut m = RecvMeta { addr: sa("198.51.100.1:9"), len: 20, stride: 20, ..RecvMeta::default() };
        sock.filter(&mut b, &mut m);
        assert_eq!(m.len, 0);
    }
    assert_eq!(sock.stats.side_dropped.load(Ordering::Relaxed), 1, "STUN 队列 2 个");
    for _ in 0..5 {
        let mut b = punch.clone();
        let mut m = RecvMeta { addr: sa("198.51.100.1:9"), len: 38, stride: 38, ..RecvMeta::default() };
        sock.filter(&mut b, &mut m);
    }
    assert_eq!(sock.stats.side_dropped.load(Ordering::Relaxed), 3, "打洞队列 3 个，另外丢了 2 个");
}

// ───────────── 挂上 Gate ─────────────

const STUN_SERVER: &str = "198.51.100.200:3478";

/// 本机：192.168.1.2/24（en0）、2001:db8::2（en0）、10.9.0.2（utun0，不报但也算本机地址）。
fn gate() -> Arc<Gate> {
    let addrs = [if_addr("en0", "192.168.1.2"), if_addr("en0", "2001:db8::2"), if_addr("utun0", "10.9.0.2")];
    Gate::new(AttemptTable::new(AttemptCfg::default()), StunDriver::new(&[sa(STUN_SERVER)], StunCfg::default()), Filter::new(&addrs))
}

fn scope() -> Scope {
    Scope { local: "b".into(), peer: Fpr([7; 32]), sess: SessId([1; 16]) }
}

/// 在 `g` 的尝试表里起一个主控方的尝试，收到回复（对方的候选 `cands`），返回 `a` 和 `pk`。
fn attempt(g: &Gate, cands: &[&str]) -> (AttemptId, [u8; 32]) {
    let now = Instant::now();
    let mut t = g.table();
    let (a, pk) = t.begin(scope(), now).unwrap();
    t.cand_written(&a, now);
    let c: Vec<(CandKind, SocketAddr)> = cands.iter().map(|s| (CandKind::Host, sa(s))).collect();
    let mut out = Vec::new();
    t.on_reply(&scope(), &a, &pk, &c, None, &g.filter(), now, &mut out);
    (a, *pk)
}

fn feed(sock: &DemuxSocket, from: &str, data: &[u8]) -> usize {
    let mut b = data.to_vec();
    let mut m = RecvMeta { addr: sa(from), len: b.len(), stride: b.len(), dst_ip: Some(ip_("::ffff:192.168.1.2")), ..RecvMeta::default() };
    sock.filter(&mut b, &mut m);
    m.len
}

fn ip_(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn punch_pkt(a: &[u8; 8]) -> Vec<u8> {
    let mut p = vec![0u8; 38];
    p[..4].copy_from_slice(&PUNCH_MAGIC);
    p[4] = 1;
    p[5] = 1;
    p[6..14].copy_from_slice(a);
    p
}

fn stun_resp(txid: &[u8; 12]) -> Vec<u8> {
    crate::stun::binding_success(txid, sa("203.0.113.9:4000"), None, false)
}

fn n(c: &AtomicU64) -> u64 {
    c.load(Ordering::Relaxed)
}

#[tokio::test(start_paused = true)]
async fn gate_drops_unknown_attempt_and_unawaited_stun() {
    let g = gate();
    let (sock, mut rx) = DemuxSocket::new(Arc::new(Nop::default()), 256, 32, Some(g.clone()));
    let (a, pk) = attempt(&g, &["192.168.1.9:5000"]);
    let hk = crate::direct::probe::Keys::derive(&pk).hk;
    let good = crate::direct::probe::encode(&hk, crate::direct::probe::Kind::Probe, &a.0, 1);
    // `a` 认识、HMAC 对得上的打洞包进队列；`a` 认识但 HMAC 错的、以及 `a` 不认识的都在分流时就丢
    assert_eq!(feed(&sock, "192.168.1.9:5000", &good), 0);
    assert_eq!(feed(&sock, "192.168.1.9:5000", &punch_pkt(&a.0)), 0);
    assert_eq!(feed(&sock, "192.168.1.9:5000", &punch_pkt(&[9; 8])), 0);
    assert!(rx.punch.try_recv().is_ok());
    assert!(rx.punch.try_recv().is_err());
    assert_eq!(n(&sock.stats.drop_punch_bad), 1);
    assert_eq!(n(&sock.stats.drop_punch_unknown), 1);

    // STUN：没有在等的查询，什么都丢
    let mut txid = [5u8; 12];
    assert_eq!(feed(&sock, STUN_SERVER, &stun_resp(&txid)), 0);
    assert_eq!(n(&sock.stats.drop_stun_unawaited), 1);
    let mut sends = Vec::new();
    g.stun().ensure(Instant::now(), Purpose::Own, &mut sends);
    txid.copy_from_slice(&sends[0].1[8..20]);
    // 在等的：只认服务器地址（IPv4-mapped 的来源也认）、事务 ID 对得上的
    feed(&sock, "198.51.100.201:3478", &stun_resp(&txid));
    let mut other = txid;
    other[0] ^= 1;
    feed(&sock, STUN_SERVER, &stun_resp(&other));
    assert_eq!(n(&sock.stats.drop_stun_unawaited), 3);
    feed(&sock, "[::ffff:198.51.100.200]:3478", &stun_resp(&txid));
    assert_eq!(rx.stun.try_recv().unwrap().from, sa(STUN_SERVER));
    assert!(rx.stun.try_recv().is_err());
    assert_eq!(n(&sock.stats.side_in), 2);
}

#[tokio::test(start_paused = true)]
async fn gate_drops_loopback_sources_in_production_rules() {
    // 生产构建里回环来源的打洞包、STUN 在分流时就丢（测试构建默认也是这样，只有 allow_loopback 打开才放过）
    let g = gate();
    let (sock, mut rx) = DemuxSocket::new(Arc::new(Nop::default()), 256, 32, Some(g.clone()));
    let (a, _) = attempt(&g, &["192.168.1.9:5000"]);
    let mut sends = Vec::new();
    g.stun().ensure(Instant::now(), Purpose::Own, &mut sends);
    let txid: [u8; 12] = sends[0].1[8..20].try_into().unwrap();
    for from in ["127.0.0.1:5000", "[::1]:5000", "[::ffff:127.0.0.1]:5000", "127.9.9.9:5000"] {
        feed(&sock, from, &punch_pkt(&a.0));
        feed(&sock, from, &stun_resp(&txid));
    }
    assert_eq!(n(&sock.stats.drop_loopback), 8);
    assert!(rx.punch.try_recv().is_err() && rx.stun.try_recv().is_err());
}

#[cfg(any(test, feature = "test-hooks"))]
#[tokio::test(start_paused = true)]
async fn allow_loopback_lets_loopback_through() {
    let addrs = [if_addr("lo0", "127.0.0.1"), if_addr("en0", "192.168.1.2")];
    let mut f = Filter::new(&addrs);
    f.allow_loopback = true;
    let g = Gate::new(AttemptTable::new(AttemptCfg::default()), StunDriver::new(&[], StunCfg::default()), f);
    let (sock, mut rx) = DemuxSocket::new(Arc::new(Nop::default()), 256, 32, Some(g.clone()));
    let (a, pk) = attempt(&g, &["127.0.0.1:6000"]);
    let hk = crate::direct::probe::Keys::derive(&pk).hk;
    let good = crate::direct::probe::encode(&hk, crate::direct::probe::Kind::Probe, &a.0, 1);
    feed(&sock, "127.0.0.1:6000", &good);
    assert!(rx.punch.try_recv().is_ok());
    // 回环以外的本机地址照样挡
    assert!(!g.filter().allows(sa("192.168.1.2:6000")));
    assert!(g.filter().allows(sa("127.0.0.1:6000")));
}

/// 一个长包头（Initial 的形状：首字节 0xC0）和一个短包头（0x40）的段。
fn long_hdr() -> Vec<u8> {
    let mut v = vec![0u8; 1200];
    v[0] = 0xC3;
    v[1..5].copy_from_slice(&1u32.to_be_bytes());
    v
}

fn short_hdr() -> Vec<u8> {
    let mut v = vec![0u8; 60];
    v[0] = 0x41;
    v
}

#[tokio::test(start_paused = true)]
async fn long_header_filter_only_for_long_headers() {
    let g = gate();
    let (sock, _rx) = DemuxSocket::new(Arc::new(Nop::default()), 256, 32, Some(g.clone()));
    // 陌生来源：长包头（v1 Initial、不支持的版本、版本协商）丢，短包头照常交给 QUIC（已有连接可能迁移到了新地址）
    assert_eq!(feed(&sock, "198.51.100.66:4444", &long_hdr()), 0);
    let mut vn = long_hdr();
    vn[1..5].copy_from_slice(&0x0a0a_0a0au32.to_be_bytes());
    assert_eq!(feed(&sock, "198.51.100.66:4444", &vn), 0);
    assert_eq!(feed(&sock, "198.51.100.66:4444", &short_hdr()), 60);
    assert_eq!(n(&sock.stats.drop_long_header), 2);
    // 进行中的尝试的集合里的：放过（IPv4-mapped 的来源也认）
    let (a, _) = attempt(&g, &["198.51.100.7:5000"]);
    assert_eq!(feed(&sock, "[::ffff:198.51.100.7]:5000", &long_hdr()), 1200);
    assert_eq!(feed(&sock, "198.51.100.7:5001", &long_hdr()), 0, "端口不同就不是同一个地址");
    // 尝试结束：5 秒内的照常交给 quinn（握手收尾），6 秒后的丢
    let mut out = Vec::new();
    g.table().end(&scope(), &a, crate::direct::attempt::EndWhy::SessionEnded, Instant::now(), &mut out);
    tokio::time::advance(Duration::from_millis(4900)).await;
    assert_eq!(feed(&sock, "198.51.100.7:5000", &long_hdr()), 1200);
    tokio::time::advance(Duration::from_millis(1100)).await;
    g.table().poll(Instant::now(), &mut out);
    assert_eq!(feed(&sock, "198.51.100.7:5000", &long_hdr()), 0);
    assert_eq!(feed(&sock, "198.51.100.7:5000", &short_hdr()), 60);
    // GRO 里夹着的：只丢长包头那段
    let mut buf = long_hdr();
    buf.truncate(60);
    buf.extend_from_slice(&short_hdr());
    let mut m = RecvMeta { addr: sa("198.51.100.66:4444"), len: 120, stride: 60, ..RecvMeta::default() };
    sock.filter(&mut buf, &mut m);
    assert_eq!(m.len, 60);
    assert_eq!(buf[0], 0x41);
}

#[tokio::test(start_paused = true)]
async fn send_path_filter_blocks_every_datagram() {
    // quinn 的包、STUN、打洞包，目的地址过不了候选过滤的一律不交给里面那层，返回 Ok、记计数
    let g = gate();
    let inner = Arc::new(Nop::default());
    let (sock, _rx) = DemuxSocket::new(inner.clone(), 256, 32, Some(g.clone()));
    let bad = [
        "192.168.1.1:53",            // 网关的 :53（端口小于 1024）
        "192.168.1.2:6000",          // 本机网卡地址的高端口
        "[::ffff:192.168.1.2]:6000", // 同上，IPv4-mapped
        "10.9.0.2:6000",             // 本机不报的网卡（VPN）上的地址
        "[2001:db8::2]:6000",        // 本机的 IPv6
        "100.64.1.1:6000",           // CGN
        "192.168.1.255:6000",        // 子网广播
        "255.255.255.255:6000",
        "127.0.0.1:6000",
        "[::1]:6000",
        "224.0.0.251:5353",
        "[ff02::1]:6000",
        "169.254.1.1:6000",
        "[fe80::1]:6000",
        "0.1.2.3:6000",
    ];
    let data = [0x41u8; 100];
    for to in bad {
        let t = Transmit { destination: sa(to), ecn: None, contents: &data, segment_size: None, src_ip: None };
        assert!(sock.try_send(&t).is_ok(), "{to}");
        assert!(sock.send_side(sa(to), &stun(20)).is_ok());
        assert!(sock.send_side_from(sa(to), &punch_pkt(&[1; 8]), Some(ip_("::ffff:192.168.1.2"))).is_ok());
    }
    assert!(inner.sent().is_empty(), "{:?}", inner.sent());
    assert_eq!(n(&sock.stats.send_blocked), 3 * bad.len() as u64);
    // GSO 的一个 Transmit 装着 3 段：按段计数
    let big = [0x41u8; 300];
    let t = Transmit { destination: sa("192.168.1.1:53"), ecn: None, contents: &big, segment_size: Some(100), src_ip: None };
    sock.try_send(&t).unwrap();
    assert_eq!(n(&sock.stats.send_blocked), 3 * bad.len() as u64 + 3);
    // 过得了的照发；往 IPv4 发时 STUN、打洞包转成 IPv4-mapped（本端是双栈套接字），来源地址原样带下去
    for to in ["192.168.1.9:5000", "203.0.113.9:40000", "[2001:db8::9]:5000", "[fd00::9]:5000"] {
        let t = Transmit { destination: sa(to), ecn: None, contents: &data, segment_size: None, src_ip: None };
        sock.try_send(&t).unwrap();
    }
    sock.send_side_from(sa("192.168.1.9:5000"), &punch_pkt(&[1; 8]), Some(ip_("::ffff:192.168.1.2"))).unwrap();
    let sent = inner.sent();
    assert_eq!(sent.len(), 5);
    assert_eq!(sent[4], (sa("[::ffff:192.168.1.9]:5000"), 1, Some(ip_("::ffff:192.168.1.2"))));
    assert_eq!(n(&sock.stats.quic_out), 4);
}

#[test]
fn without_gate_nothing_is_filtered() {
    // 没挂 Gate（回环测试）：发送路径不过滤、长包头不过滤
    let inner = Arc::new(Nop::default());
    let (sock, _rx) = DemuxSocket::new(inner.clone(), 256, 32, None);
    let data = [0x41u8; 100];
    let t = Transmit { destination: sa("127.0.0.1:6000"), ecn: None, contents: &data, segment_size: None, src_ip: None };
    sock.try_send(&t).unwrap();
    assert_eq!(inner.sent().len(), 1);
    let mut b = long_hdr();
    let mut m = RecvMeta { addr: sa("127.0.0.1:9"), len: b.len(), stride: b.len(), ..RecvMeta::default() };
    sock.filter(&mut b, &mut m);
    assert_eq!(m.len, 1200);
}

#[tokio::test(start_paused = true)]
async fn client_local_ip_follows_dst_ip() {
    // 本端拨的远端地址登记一项；交给 QUIC 的段按 `dst_ip`（还原过）记，`dst_ip` 是 None 的不改
    let g = gate();
    let (sock, _rx) = DemuxSocket::new(Arc::new(Nop::default()), 256, 32, Some(g.clone()));
    let remote = sa("[::ffff:198.51.100.7]:5000");
    g.client_register(remote);
    g.client_register(sa("198.51.100.7:5000"));
    assert_eq!(g.client_entries(), 1, "同一个远端地址共用一项");
    assert_eq!(g.client_local_ip(remote), None, "还没收到过");
    let q = |from: &str, dst: Option<&str>| {
        let mut b = short_hdr();
        let mut m = RecvMeta { addr: sa(from), len: 60, stride: 60, dst_ip: dst.map(ip_), ..RecvMeta::default() };
        sock.filter(&mut b, &mut m);
    };
    q("[::ffff:198.51.100.7]:5000", Some("::ffff:192.168.1.2"));
    assert_eq!(g.client_local_ip(sa("198.51.100.7:5000")), Some(ip_("192.168.1.2")));
    q("198.51.100.7:5000", None);
    assert_eq!(g.client_local_ip(remote), Some(ip_("192.168.1.2")), "dst_ip 是 None 的不改");
    q("198.51.100.7:5000", Some("::ffff:192.168.1.3"));
    assert_eq!(g.client_local_ip(remote), Some(ip_("192.168.1.3")), "换了出口：跟着更新");
    // 打洞包、STUN 不算
    let mut b = punch_pkt(&[3; 8]);
    let mut m = RecvMeta { addr: remote, len: 38, stride: 38, dst_ip: Some(ip_("::ffff:10.0.0.1")), ..RecvMeta::default() };
    sock.filter(&mut b, &mut m);
    assert_eq!(g.client_local_ip(remote), Some(ip_("192.168.1.3")));
    // 伪造来源的包加不了新项
    q("198.51.100.99:5000", Some("::ffff:192.168.1.2"));
    assert_eq!(g.client_entries(), 1);
    g.client_unregister(remote);
    assert_eq!(g.client_entries(), 1, "还有一条连接在用");
    g.client_unregister(remote);
    assert_eq!(g.client_entries(), 0);
    assert_eq!(g.client_local_ip(remote), None);
}

#[tokio::test(start_paused = true)]
async fn queues_fill_up_with_gate() {
    // 打洞 256、STUN 32（`DirectCfg` 的默认值，`QuicEp::with_gate` 用它），满了丢新来的
    let g = gate();
    let cfg = DirectCfg::default();
    let (sock, mut rx) = DemuxSocket::new(Arc::new(Nop::default()), cfg.punch_queue, cfg.stun_queue, Some(g.clone()));
    let (a, pk) = attempt(&g, &["192.168.1.9:5000"]);
    let hk = crate::direct::probe::Keys::derive(&pk).hk;
    for i in 0..300u64 {
        if i > 0 && i % 4 == 0 {
            tokio::time::advance(Duration::from_millis(200)).await;
        }
        let pkt = crate::direct::probe::encode(&hk, crate::direct::probe::Kind::Probe, &a.0, i + 1);
        feed(&sock, "192.168.1.9:5000", &pkt);
    }
    assert_eq!(n(&sock.stats.side_dropped), 44);
    let mut sends = Vec::new();
    g.stun().ensure(Instant::now(), Purpose::Own, &mut sends);
    let txid: [u8; 12] = sends[0].1[8..20].try_into().unwrap();
    for _ in 0..40 {
        feed(&sock, STUN_SERVER, &stun_resp(&txid));
    }
    assert_eq!(n(&sock.stats.side_dropped), 44 + 8);
    let mut k = 0;
    while rx.punch.try_recv().is_ok() {
        k += 1;
    }
    assert_eq!(k, 256);
    k = 0;
    while rx.stun.try_recv().is_ok() {
        k += 1;
    }
    assert_eq!(k, 32);
}

#[tokio::test(start_paused = true)]
async fn gate_verifies_punch_hmac_and_rate_limits_replays() {
    // 知道明文 `a` 的路径观察者灌错 HMAC 的 38 字节包、或把截获的真探测重放（同来源或随机伪造来源），
    // 在 poll_recv 分流时就被挡掉，塞不满 256 的打洞队列，真对端随后发的探测照常进队列
    let g = gate();
    let cfg = DirectCfg::default();
    let (sock, mut rx) = DemuxSocket::new(Arc::new(Nop::default()), cfg.punch_queue, cfg.stun_queue, Some(g.clone()));
    let (a, pk) = attempt(&g, &["198.51.100.7:5000"]);
    let hk = crate::direct::probe::Keys::derive(&pk).hk;
    // 1. 300 个 `a` 对、HMAC 错的包：一个都不进队列
    for _ in 0..300 {
        feed(&sock, "198.51.100.7:5000", &punch_pkt(&a.0));
    }
    assert!(rx.punch.try_recv().is_err(), "HMAC 错的打洞包不应当进队列");
    assert_eq!(n(&sock.stats.drop_punch_bad), 300);
    assert_eq!(n(&sock.stats.side_dropped), 0);
    // 2. 截获 1 个合法探测，同来源重放 300 次 + 300 个随机伪造来源重放：都不能塞满队列
    let captured = crate::direct::probe::encode(&hk, crate::direct::probe::Kind::Probe, &a.0, 42);
    for _ in 0..300 {
        feed(&sock, "198.51.100.7:5000", &captured);
    }
    for i in 0..300u16 {
        let fake = format!("203.0.113.{}:{}", (i % 250) + 1, 10000 + i);
        feed(&sock, &fake, &captured);
    }
    // 3. 哪怕对端或攻击者握着 50 个不同 nonce 的真探测同一时刻狂发（已知来源 + 50 个陌生伪造来源），也受令牌桶限制
    for i in 0..50u64 {
        let p1 = crate::direct::probe::encode(&hk, crate::direct::probe::Kind::Probe, &a.0, 1000 + i);
        feed(&sock, "198.51.100.7:5000", &p1);
        let p2 = crate::direct::probe::encode(&hk, crate::direct::probe::Kind::Probe, &a.0, 2000 + i);
        let fake = format!("203.0.113.{}:{}", (i % 200) + 1, 20000 + i);
        feed(&sock, &fake, &p2);
    }
    assert!(n(&sock.stats.drop_punch_rate) >= 600);
    tokio::time::advance(Duration::from_millis(200)).await;
    // 紧接着真对端发来一个新的合法探测（nonce = 99）：队列没满，照常收进队列
    let real_probe = crate::direct::probe::encode(&hk, crate::direct::probe::Kind::Probe, &a.0, 99);
    feed(&sock, "198.51.100.7:5000", &real_probe);
    assert_eq!(n(&sock.stats.side_dropped), 0, "重放和洪泛不应当把打洞队列塞满");
    let mut got_real = false;
    while let Ok(p) = rx.punch.try_recv() {
        if p.data[..] == real_probe[..] {
            got_real = true;
        }
    }
    assert!(got_real, "真对端的探测应当留在打洞队列里");
}

#[tokio::test(start_paused = true)]
async fn gate_blocks_probe_reflection_and_never_starves_matched_responses() {
    // ① 两个方向共用同一把 hk，攻击者把本端自己发出的 Probe 从 8 个伪造来源反射回来，分流时应按本端发过的 nonce 直接拦掉；
    // ② 攻击者冒充对端来源每 10ms 灌 20 个不同 nonce 的合法 Probe（加上不匹配的假 Response），中间夹 10 个真匹配的 Response，
    //    真匹配的 Response 应 10/10 进打洞队列，不被 Probe 限速桶饿死。
    let g = gate();
    let cfg = DirectCfg::default();
    let (sock, mut rx) = DemuxSocket::new(Arc::new(Nop::default()), cfg.punch_queue, cfg.stun_queue, Some(g.clone()));
    let now = Instant::now();
    let (a, pk) = {
        let mut t = g.table();
        let (a, pk) = t.begin(scope(), now).unwrap();
        t.cand_written(&a, now);
        (a, pk)
    };
    let hk = crate::direct::probe::Keys::derive(&pk).hk;
    // 主控方收到回复并持续在 10 轮里发出自己的探测（收集 10 个本端真实发出的 Probe 包）
    let mut own_probes = Vec::new();
    {
        let mut out = Vec::new();
        g.table().on_reply(&scope(), &a, &pk, &[(CandKind::Host, sa("198.51.100.7:5000"))], None, &g.filter(), now, &mut out);
        for act in out {
            if let crate::direct::attempt::Action::Send { data, .. } = act {
                own_probes.push(data);
            }
        }
    }
    for step in 1..10u64 {
        let mut out = Vec::new();
        g.table().poll(now + Duration::from_millis(200 * step), &mut out);
        for act in out {
            if let crate::direct::attempt::Action::Send { data, .. } = act {
                own_probes.push(data);
            }
        }
    }
    assert_eq!(own_probes.len(), 10);

    // 反射本端自己的第一个探测，从 8 个伪造来源灌入：0/8 进队列
    for i in 1..=8u8 {
        feed(&sock, &format!("203.0.113.{i}:9000"), &own_probes[0]);
    }
    assert!(rx.punch.try_recv().is_err(), "本端自己发出的 Probe 被反射回来不应进入打洞队列");

    // 每 10ms 冒充对端来源灌 20 个不同 nonce 的合法 Probe + 5 个假 Response，中间夹 1 个匹配本端探测 nonce 的真 Response
    let mut matched_resps = Vec::new();
    for (round, own_p) in own_probes.iter().enumerate() {
        let own_nonce = crate::direct::probe::decode(&hk, own_p).unwrap().nonce;
        for j in 0..20u64 {
            let flood_probe = crate::direct::probe::encode(&hk, crate::direct::probe::Kind::Probe, &a.0, 50_000 + (round as u64) * 100 + j);
            feed(&sock, "198.51.100.7:5000", &flood_probe);
        }
        for j in 0..5u64 {
            let bogus_resp =
                crate::direct::probe::encode(&hk, crate::direct::probe::Kind::Response, &a.0, 90_000 + (round as u64) * 100 + j);
            feed(&sock, "198.51.100.7:5000", &bogus_resp);
        }
        let real_resp = crate::direct::probe::encode(&hk, crate::direct::probe::Kind::Response, &a.0, own_nonce);
        feed(&sock, "198.51.100.7:5000", &real_resp);
        matched_resps.push(real_resp);
        tokio::time::advance(Duration::from_millis(10)).await;
    }
    let mut got = 0usize;
    while let Ok(p) = rx.punch.try_recv() {
        if matched_resps.iter().any(|r| p.data[..] == r[..]) {
            got += 1;
        }
    }
    assert_eq!(got, 10, "10 个真匹配的回应应当 10/10 进打洞队列，实际 {got}/10");
}

#[tokio::test(start_paused = true)]
async fn gate_blocks_reflection_of_already_matched_own_probe() {
    // 本端某个探测先被对端的真回应匹配掉（随机数从待匹配表里删掉），路径观察者再把这个探测从伪造来源反射回来，
    // 分流时照样当本端自己发出过的探测拦掉（`is_own_nonce` 查的是发出过的全部随机数，不只是还没匹配的）
    let g = gate();
    let cfg = DirectCfg::default();
    let (sock, mut rx) = DemuxSocket::new(Arc::new(Nop::default()), cfg.punch_queue, cfg.stun_queue, Some(g.clone()));
    let now = Instant::now();
    let (a, pk) = {
        let mut t = g.table();
        let (a, pk) = t.begin(scope(), now).unwrap();
        t.cand_written(&a, now);
        (a, pk)
    };
    let hk = crate::direct::probe::Keys::derive(&pk).hk;
    let mut own_probes = Vec::new();
    {
        let mut out = Vec::new();
        g.table().on_reply(&scope(), &a, &pk, &[(CandKind::Host, sa("198.51.100.7:5000"))], None, &g.filter(), now, &mut out);
        for act in out {
            if let crate::direct::attempt::Action::Send { data, .. } = act {
                own_probes.push(data);
            }
        }
    }
    assert_eq!(own_probes.len(), 1);
    let own_nonce = crate::direct::probe::decode(&hk, &own_probes[0]).unwrap().nonce;
    let unmatched = |g: &Gate| g.table().get(&a).unwrap().punch().unmatched();
    assert_eq!(unmatched(&g), 1);

    // 对端的真回应经分流进队列，再像后台任务那样交给 `on_packet`：本端这个探测被匹配掉
    let real_resp = crate::direct::probe::encode(&hk, crate::direct::probe::Kind::Response, &a.0, own_nonce);
    feed(&sock, "198.51.100.7:5000", &real_resp);
    let p = rx.punch.try_recv().expect("真回应进打洞队列");
    assert!(rx.punch.try_recv().is_err());
    {
        let mut out = Vec::new();
        g.table().on_packet(p.from, p.dst_ip, &p.data, &g.filter(), Instant::now(), &mut out);
    }
    assert_eq!(unmatched(&g), 0, "真回应已经把本端的探测从待匹配表里删掉");

    // 反射这个已经匹配掉的探测：从伪造来源、从对端来源都进不了队列，按坏包丢
    let bad_before = n(&sock.stats.drop_punch_bad);
    feed(&sock, "203.0.113.99:9000", &own_probes[0]);
    feed(&sock, "198.51.100.7:5000", &own_probes[0]);
    assert!(rx.punch.try_recv().is_err(), "已经匹配掉的本端探测被反射回来也不应进打洞队列");
    assert_eq!(n(&sock.stats.drop_punch_bad), bad_before + 2);
}

#[tokio::test(start_paused = true)]
async fn replay_ring_and_source_filter_protect_unknown_prflx_bucket() {
    // - ② HMAC 合法但来源过不了候选过滤（低端口、CGN、本机网卡地址）的打洞包，在分流时直接丢弃（不进队列）；
    // - ① 攻击者把截获的单个合法探测从 8 个不同伪造来源重放：若无重放环，8 个陌生来源会把 unknown_rate 的 8 个令牌吃光，
    //   紧接着对称 NAT 对端从新映射端口（prflx）发来的真探测就会被误丢；有重放环时第 2..8 个重放先被环拦下，真 prflx 照进队列。
    let g = gate();
    let cfg = DirectCfg::default();
    let (sock, mut rx) = DemuxSocket::new(Arc::new(Nop::default()), cfg.punch_queue, cfg.stun_queue, Some(g.clone()));
    let (a, pk) = attempt(&g, &["198.51.100.7:5000"]);
    let hk = crate::direct::probe::Keys::derive(&pk).hk;

    for (i, bad_src) in ["198.51.100.7:80", "100.64.1.9:5000", "192.168.1.2:5000"].into_iter().enumerate() {
        let p = crate::direct::probe::encode(&hk, crate::direct::probe::Kind::Probe, &a.0, 500 + i as u64);
        feed(&sock, bad_src, &p);
    }
    assert!(rx.punch.try_recv().is_err(), "来源过不了候选过滤的合法 HMAC 包不应当进打洞队列");
    assert_eq!(n(&sock.stats.drop_punch_bad), 3);

    let captured = crate::direct::probe::encode(&hk, crate::direct::probe::Kind::Probe, &a.0, 888_888);
    for i in 1..=8u8 {
        feed(&sock, &format!("203.0.113.{i}:9100"), &captured);
    }
    // 同一时刻对称 NAT 对端从尚未见过的外部端口 61000 发来真探测（走 unknown_rate）
    let sym_peer_probe = crate::direct::probe::encode(&hk, crate::direct::probe::Kind::Probe, &a.0, 888_889);
    feed(&sock, "198.51.100.7:61000", &sym_peer_probe);
    let mut got_sym = false;
    while let Ok(p) = rx.punch.try_recv() {
        if p.from == sa("198.51.100.7:61000") && p.data[..] == sym_peer_probe[..] {
            got_sym = true;
        }
    }
    assert!(got_sym, "重放环应当护住未知来源令牌桶，让对称 NAT 的 prflx 探测进队列");
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios"))]
#[test]
#[allow(unsafe_code)]
fn bind_v6_socket_prefers_stable_source_address() {
    // IPv6 套接字在 bind() 时默认设上优先用稳定源地址（Linux IPV6_PREFER_SRC_PUBLIC，macOS IPV6_PREFER_TEMPADDR=0）
    use std::os::fd::AsRawFd;
    for addr in ["[::]:0", "[::1]:0"] {
        let s = bind(sa(addr)).unwrap();
        let mut val: libc::c_int = -1;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let opt = libc::IPV6_ADDR_PREFERENCES;
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        let opt: libc::c_int = 63; // IPV6_PREFER_TEMPADDR
        // SAFETY: s 是刚建的有效 AF_INET6 套接字，val 与 len 是有效的输出参数
        let r = unsafe { libc::getsockopt(s.as_raw_fd(), libc::IPPROTO_IPV6, opt, (&mut val as *mut libc::c_int).cast(), &mut len) };
        assert_eq!(r, 0, "{addr}: getsockopt 失败");
        #[cfg(any(target_os = "linux", target_os = "android"))]
        assert_ne!(val & libc::IPV6_PREFER_SRC_PUBLIC, 0, "{addr}: 应当设上 IPV6_PREFER_SRC_PUBLIC，实际 {val:#x}");
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        assert_eq!(val, 0, "{addr}: 应当设上 IPV6_PREFER_TEMPADDR=0，实际 {val}");
    }
}

/// 一个小的确定性随机数（xorshift），乱包测试用。
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

#[tokio::test(start_paused = true)]
async fn garbage_never_panics() {
    // 分流处理的是不可信的网络输入：任何长度、任何内容、任何 stride / len 的组合都不能 panic，
    // 挪完的长度不超过原来的，挪完仍然满足「前面的段都等于 stride、只有最后一段可能更短」
    let g = gate();
    let (a, _) = attempt(&g, &["192.168.1.9:5000"]);
    let mut sends = Vec::new();
    g.stun().ensure(Instant::now(), Purpose::Own, &mut sends);
    let txid: [u8; 12] = sends[0].1[8..20].try_into().unwrap();
    g.client_register(sa("192.168.1.9:5000"));
    for gated in [false, true] {
        let (sock, mut rx) = DemuxSocket::new(Arc::new(Nop::default()), 256, 32, gated.then(|| g.clone()));
        let mut r = Rng(0x9E37_79B9_7F4A_7C15);
        for i in 0..20_000u32 {
            let len = r.below(1500) as usize;
            let mut buf: Vec<u8> = (0..len).map(|_| r.next() as u8).collect();
            // 一部分做成像打洞包 / STUN / 长包头的样子，走得更深
            match i % 6 {
                0 if len >= 38 => {
                    buf.truncate(38);
                    buf[..4].copy_from_slice(&PUNCH_MAGIC);
                    if r.below(2) == 0 {
                        buf[6..14].copy_from_slice(&a.0);
                    }
                }
                1 if len >= 20 => {
                    let l = len & !3;
                    buf.truncate(l);
                    buf[0] &= 0x3F;
                    buf[2..4].copy_from_slice(&((l - 20) as u16).to_be_bytes());
                    buf[4..8].copy_from_slice(&STUN_COOKIE);
                    if r.below(2) == 0 {
                        buf[8..20].copy_from_slice(&txid);
                    }
                }
                2 if len > 0 => buf[0] |= 0x80,
                _ => {}
            }
            let real = buf.len();
            // 缓冲可能比 len 短（不该发生，但不能 panic）
            if r.below(8) == 0 && real > 0 {
                buf.truncate(r.below(real as u64) as usize);
            }
            let stride = match r.below(4) {
                0 => 0,
                1 => real,
                _ => 1 + r.below(real.max(1) as u64) as usize,
            };
            let from = match r.below(4) {
                0 => sa("192.168.1.9:5000"),
                1 => sa(STUN_SERVER),
                2 => sa("[::1]:5000"),
                _ => SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::from(r.next() as u32)), r.next() as u16),
            };
            let dst_ip = (r.below(2) == 0).then(|| ip_("::ffff:192.168.1.2"));
            let mut m = RecvMeta { addr: from, len: real, stride, dst_ip, ..RecvMeta::default() };
            sock.filter(&mut buf, &mut m);
            assert!(m.len <= real.min(buf.len()));
            while rx.punch.try_recv().is_ok() {}
            while rx.stun.try_recv().is_ok() {}
        }
    }
}

// ═════════════ 绑网卡（真机实测时补的）═════════════

/// 真套接字的绑网卡：远端 Linux 上没有 `CAP_NET_RAW`，第一次设成功（内核 5.7 起不要权限）、换绑是 EPERM；macOS 上都能设。
/// 两种结果都接受，断言的是「设不上记 warn（这里看 [`BindOutcome`]）、套接字照常能用、不重复设」。只在有这个接口的平台上编
/// （Linux、macOS 是同一个 socket2 接口）。
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios"))]
mod bind_if {
    use super::*;
    use crate::netenv::IfAddr;

    /// 从它自己往回环（`127.0.0.1:本端端口`，双栈套接字转成 IPv4-mapped）发一个包、收得到。
    fn roundtrip(s: &std::net::UdpSocket) -> bool {
        let local = s.local_addr().unwrap();
        let to = outgoing(SocketAddr::new(ip_("127.0.0.1"), local.port()), local.is_ipv6());
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        if s.send_to(b"pa-bind-if", to).is_err() {
            return false;
        }
        let mut buf = [0u8; 32];
        matches!(s.recv_from(&mut buf), Ok((10, _))) && &buf[..10] == b"pa-bind-if"
    }

    /// 本机真的回环网卡（Linux `lo`、macOS `lo0`）：名字和网卡号。
    fn loopback(all: &[IfAddr]) -> IfAddr {
        all.iter().find(|a| a.loopback && a.ip == ip_("127.0.0.1") && a.index != 0).cloned().expect("回环网卡")
    }

    /// 这台机器上能不能把一个新的同族套接字绑到这个网卡号（直接调 socket2，不经被测的代码）：能的话就严格断言绑上了。
    fn can_bind(v6: bool, index: u32) -> bool {
        let d = if v6 { socket2::Domain::IPV6 } else { socket2::Domain::IPV4 };
        let s = socket2::Socket::new(d, socket2::Type::DGRAM, None).unwrap();
        let i = std::num::NonZeroU32::new(index);
        if v6 { s.bind_device_by_index_v6(i).is_ok() } else { s.bind_device_by_index_v4(i).is_ok() }
    }

    /// 套接字实际绑着的网卡号（直接 getsockopt）。
    fn dev(b: &IfBind) -> Option<u32> {
        let r = if b.v6 { b.sock.device_index_v6() } else { b.sock.device_index_v4() };
        r.unwrap().map(|i| i.get())
    }

    #[test]
    fn bind_if_failure_warns_and_socket_still_works() {
        for addr in ["[::]:0", "127.0.0.1:0"] {
            let s = bind(sa(addr)).unwrap();
            let b = IfBind::new("pa-nope0", &s).unwrap();
            // 网卡列表里没有这个名字：记 warn、不绑；再读一次不重复记
            assert_eq!(b.refresh(&[if_addr("en0", "192.168.1.5")]), BindOutcome::Missing, "{addr}");
            assert_eq!(b.refresh(&[]), BindOutcome::Unchanged);
            assert_eq!((b.index(), dev(&b)), (None, None));
            // 名字在、网卡号设不上：记 warn、不绑；同一个号不再试。用 u32::MAX 是因为两边都拒绝它（Linux 当成负数 EINVAL，
            // macOS 超出网卡号 ENXIO）；Linux 的 SO_BINDTOIFINDEX 不查号存在不存在（999999 这种照样设上），造不出别的失败
            let mut bad = if_addr("pa-nope0", "192.168.9.9");
            bad.index = u32::MAX;
            let r = b.refresh(std::slice::from_ref(&bad));
            assert!(matches!(r, BindOutcome::Failed(_)), "{addr}: {r:?}");
            assert_eq!(b.refresh(&[bad]), BindOutcome::Unchanged);
            assert_eq!((b.index(), dev(&b)), (None, None));
            assert!(roundtrip(&s), "{addr}: 设不上以后套接字照常收发");
        }
    }

    #[test]
    fn bind_if_loopback_then_unchanged_missing_and_rebind() {
        let all = crate::sys::interfaces().unwrap();
        let lo = loopback(&all);
        // 换绑用的另一个号：别的网卡的（没有就拿一个不存在的号，设不上）
        let other = all.iter().find(|a| a.index != lo.index && a.index != 0).map_or(999_999, |a| a.index);
        for addr in ["[::]:0", "127.0.0.1:0"] {
            let s = bind(sa(addr)).unwrap();
            let b = IfBind::new(&lo.ifname, &s).unwrap();
            match b.refresh(&all) {
                BindOutcome::Bound { index } => {
                    assert_eq!(index, lo.index, "{addr}");
                    assert_eq!((b.index(), dev(&b)), (Some(lo.index), Some(lo.index)));
                    assert!(roundtrip(&s), "{addr}: 绑在回环上，回环照常收发");
                    // 已经绑着这个号：不再设（Linux 上再设一次，同一个号也是 EPERM）
                    assert_eq!(b.refresh(&all), BindOutcome::Unchanged);
                    assert_eq!(b.refresh(&all), BindOutcome::Unchanged);
                    // 网卡没了（`docs/specs/link-protocol.md` §7 第 3 条）：清除失效绑定返回 Cleared、缓存 index 清为 None（绝不保留失效 ifindex）；再读一次 Unchanged
                    assert_eq!(b.refresh(&[]), BindOutcome::Cleared);
                    assert_eq!(b.refresh(&[]), BindOutcome::Unchanged);
                    assert_eq!(b.index(), None);
                    // 网卡回来了：尝试重新绑定（macOS 或有权限的 Linux 重绑成功；无 CAP_NET_RAW 且内核不允许解绑/重绑的 Linux 报 Failed 并保持 None）
                    let back = b.refresh(&all);
                    match back {
                        BindOutcome::Bound { index } => {
                            assert_eq!((index, b.index(), dev(&b)), (lo.index, Some(lo.index), Some(lo.index)), "{addr}");
                            assert!(roundtrip(&s));
                            // 网卡号变了（假的列表把回环说成另一个号）：重新设。设上了就换过去；设不上则清掉已失效的旧 index（绝不留静默黑洞）
                            let mut moved = lo.clone();
                            moved.index = other;
                            match b.refresh(std::slice::from_ref(&moved)) {
                                BindOutcome::Bound { index } => {
                                    assert_eq!((index, b.index(), dev(&b)), (other, Some(other), Some(other)), "{addr}");
                                }
                                BindOutcome::Failed(k) => {
                                    if cfg!(any(target_os = "linux", target_os = "android")) && other != 999_999 {
                                        assert_eq!(k, io::ErrorKind::PermissionDenied, "{addr}");
                                    }
                                    eprintln!("{addr}: 换绑设不上（{k:?}），已清除失效绑定");
                                    assert_eq!(b.index(), None, "{addr}: 换绑失败后绝不保留已失效的旧 ifindex");
                                    assert_eq!(b.refresh(&[moved]), BindOutcome::Unchanged);
                                }
                                r => panic!("{addr}: {r:?}"),
                            }
                        }
                        BindOutcome::Failed(k) => {
                            if cfg!(any(target_os = "linux", target_os = "android")) {
                                assert_eq!(k, io::ErrorKind::PermissionDenied, "{addr}");
                            }
                            assert_eq!(b.index(), None, "{addr}: 重绑失败保持未绑定");
                        }
                        r => panic!("{addr}: {r:?}"),
                    }
                }
                BindOutcome::Failed(k) => {
                    // 这台机器上第一次就设不上（老内核、别的限制）：照样不绑、能用
                    assert!(!can_bind(addr.starts_with('['), lo.index), "{addr}: 这台机器绑得上回环，IfBind 却没设上（{k:?}）");
                    eprintln!("{addr}: 绑回环设不上（{k:?}）");
                    assert_eq!((b.index(), dev(&b)), (None, None));
                    assert!(roundtrip(&s));
                }
                r => panic!("{addr}: {r:?}"),
            }
        }
    }

    /// 绑着一个号、网卡换了号又设不上（Linux 没有 `CAP_NET_RAW` 时换号是 EPERM），旧号已经不属于这块
    /// 网卡：清掉缓存的 `index`、`active_name`，返回 `Failed`，候选不再按这个名字收窄。新号用 `u32::MAX`，两个平台都设不上
    /// （Linux 当成负数 EINVAL，macOS 超出网卡号 ENXIO），所以 Linux、macOS 都走得到这条路径。内核里的绑定解没解开（设 0）
    /// 看平台和权限，这里不断言。
    #[test]
    fn bind_if_rebind_failure_on_new_index_clears_stale_state() {
        let all = crate::sys::interfaces().unwrap();
        let lo = loopback(&all);
        for addr in ["[::]:0", "127.0.0.1:0"] {
            if !can_bind(addr.starts_with('['), lo.index) {
                eprintln!("{addr}: 这台机器绑不上回环，跳过");
                continue;
            }
            let s = bind(sa(addr)).unwrap();
            let b = IfBind::new(&lo.ifname, &s).unwrap();
            assert_eq!(b.refresh(&all), BindOutcome::Bound { index: lo.index }, "{addr}");
            assert_eq!((b.index(), b.active_name()), (Some(lo.index), Some(lo.ifname.clone())), "{addr}");
            let mut moved = lo.clone();
            moved.index = u32::MAX;
            let r = b.refresh(std::slice::from_ref(&moved));
            assert!(matches!(r, BindOutcome::Failed(_)), "{addr}: {r:?}");
            assert_eq!((b.index(), b.active_name()), (None, None), "{addr}: 换号设不上、旧号不再属于这块网卡，缓存清掉");
            eprintln!("{addr}: 换号失败以后内核里实际绑着的网卡号：{:?}（只记录，不断言）", dev(&b));
            // 同一个号不再试
            assert_eq!(b.refresh(&[moved]), BindOutcome::Unchanged, "{addr}");
            assert_eq!((b.index(), b.active_name()), (None, None), "{addr}");
            assert!(roundtrip(&s), "{addr}: 套接字照常收发");
        }
    }

    /// 选项要落在 quinn 收发的那个描述符上。上面两个用例的 `dev` 读的是 `IfBind` 自己那份（`b.sock`），
    /// 回环收发不绑也照样通，所以把 `try_clone` 换成新建一个无关的套接字也全过；这里从原来的 `s` 读回网卡号。
    #[test]
    fn bind_if_option_lands_on_original_fd() {
        let all = crate::sys::interfaces().unwrap();
        let lo = loopback(&all);
        for addr in ["[::]:0", "127.0.0.1:0"] {
            let v6 = addr.starts_with('[');
            if !can_bind(v6, lo.index) {
                eprintln!("{addr}: 这台机器绑不上回环，跳过");
                continue;
            }
            let s = bind(sa(addr)).unwrap();
            let b = IfBind::new(&lo.ifname, &s).unwrap();
            assert_eq!(b.refresh(&all), BindOutcome::Bound { index: lo.index }, "{addr}");
            let orig = socket2::SockRef::from(&s);
            let got = if v6 { orig.device_index_v6() } else { orig.device_index_v4() }.unwrap().map(|i| i.get());
            assert_eq!(got, Some(lo.index), "{addr}: quinn 用的那个描述符上要读得到绑着的网卡号");
        }
    }

    /// `docs/specs/link-protocol.md` §7 第 3 条的回归测试：`utun4` 消失换号成 `utun6` 时，带精确白名单的 `IfBind::with_allowlist` 仅在原名亦属白名单时重解析并改绑；
    /// 未在白名单内的隧道（如 `wg0`）消失时必须直接清除绑定，禁止跨隧道重绑到白名单接口。
    #[test]
    fn bind_if_allowlist_rebind_on_tunnel_rename_and_clear_on_disappear() {
        let all = crate::sys::interfaces().unwrap();
        let lo = loopback(&all);
        let s = bind(sa("127.0.0.1:0")).unwrap();
        if !can_bind(false, lo.index) {
            return;
        }
        // 把真实回环的 ifindex 模拟为 utun4 -> 换名 utun6 -> 彻底消失
        let mut utun4 = lo.clone();
        utun4.ifname = "utun4".into();
        let mut utun6 = lo.clone();
        utun6.ifname = "utun6".into();
        let allow = vec!["utun4".to_owned(), "utun6".to_owned()];
        let b = IfBind::with_allowlist("utun4", &s, &allow).unwrap();
        assert_eq!(b.refresh(std::slice::from_ref(&utun4)), BindOutcome::Bound { index: lo.index });
        assert_eq!(b.active_name().as_deref(), Some("utun4"));
        // utun4 换名成 utun6（同号在无 CAP_NET_RAW 的 Linux 上也可测白名单重解析路径；设不上时仍不留失效 index）
        let r = b.refresh(std::slice::from_ref(&utun6));
        match r {
            BindOutcome::Rebound { name, index } => {
                assert_eq!((name.as_str(), index), ("utun6", lo.index));
                assert_eq!(b.active_name().as_deref(), Some("utun6"));
                assert_eq!(b.refresh(&[]), BindOutcome::Cleared);
                assert_eq!((b.index(), b.active_name()), (None, None));
            }
            BindOutcome::Failed(k) => {
                // 无 CAP_NET_RAW 的 Linux 重设失败时同样清掉失效绑定
                assert_eq!(k, io::ErrorKind::PermissionDenied);
                assert_eq!((b.index(), b.active_name()), (None, None));
            }
            other => panic!("unexpected outcome: {other:?}"),
        }

        // 未在白名单中的隧道接口 wg0 消失时，严禁跨隧道重绑到白名单里的 utun6，必须直接 Cleared
        let s2 = bind(sa("127.0.0.1:0")).unwrap();
        let mut wg0 = lo.clone();
        wg0.ifname = "wg0".into();
        let b_wg = IfBind::with_allowlist("wg0", &s2, &allow).unwrap();
        assert_eq!(b_wg.refresh(std::slice::from_ref(&wg0)), BindOutcome::Bound { index: lo.index });
        assert_eq!(b_wg.refresh(std::slice::from_ref(&utun6)), BindOutcome::Cleared, "非白名单隧道 wg0 不得跨绑到白名单 utun6");
        assert_eq!((b_wg.index(), b_wg.active_name()), (None, None));
    }
}

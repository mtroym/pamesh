//! TURN 的单测和纯协议套接字测试（依赖 `rtc`/`webrtc`/Chromium 的互操作测试在仓库根 `pa-interop-tests`）：
//! - `unit`：sans-IO 核心（假时间、假的中继端口），每个方法的正常路径和错误码、认证、配额、生存期、通道规则、带宽、
//!   黑名单逐条、限速、TCP 分帧、满表内存、参数，以及零依赖 RFC 5769 §2.2/2.3 向量核对；
//! - `wire`：真套接字上的纯协议/TCP/UDP 回归（半包/粘包/慢读/写超时/收包闸门/无权限洪泛）。

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use super::auth::{self, Secret};
use super::msg::{self, Builder, Class, TxId, attr, method};
use super::peer::Policy;
use super::server::{Cfg, Five, Out, Ports, Server, Via};
use crate::stun;

mod unit;
mod wire;

pub(super) const SECRET: &[u8] = b"0123456789abcdef-test-secret";
pub(super) const REALM: &str = "pa-hub";
/// 假时间的原点对应的 unix 秒
pub(super) const UNIX0: u64 = 1_700_000_000;
/// sans-IO 测试里的本机公网 IP
pub(super) const PUB: Ipv4Addr = Ipv4Addr::new(1, 2, 3, 4);
pub(super) const PORTS: (u16, u16) = (50000, 50009);

/// sans-IO 测试的参数：配额小（每个成员 2 个、全局 4 个），带宽每个方向 100 KB/s、全局 1 MB/s，限速每个来源 40 个。
pub(super) fn cfg() -> Cfg {
    Cfg {
        realm: REALM.into(),
        policy: Policy { public_ip: PUB, ports: PORTS },
        user_quota: 2,
        total_quota: 4,
        max_bps: 100_000,
        user_bps: 250_000,
        bps_capacity: 1_000_000,
        max_lifetime: 3600,
        lim: stun::Limits { rate: 20, burst: 40, global_rate: 1000, global_burst: 1000, sources: 64 },
        tcp_max: 4,
        tcp_per_src: 2,
        nonce_life: auth::NONCE_LIFE,
        cred_max_ttl: auth::MAX_TTL,
    }
}

/// 假的中继端口：记开着哪些，`busy` 里的开不了（被别的程序占了），`perms` 是每个开着的中继最近一次给的权限 IP 快照。
#[derive(Default)]
pub(super) struct FakePorts {
    pub(super) open: BTreeSet<u16>,
    pub(super) busy: BTreeSet<u16>,
    pub(super) perms: BTreeMap<u16, Vec<Ipv4Addr>>,
}

impl Ports for FakePorts {
    fn open(&mut self, p: u16) -> bool {
        if self.busy.contains(&p) {
            return false;
        }
        assert!(self.open.insert(p), "端口 {p} 开了两次");
        true
    }

    fn close(&mut self, p: u16) {
        assert!(self.open.remove(&p), "关了没开的端口 {p}");
        self.perms.remove(&p);
    }

    fn perms(&mut self, p: u16, perms: &[(Ipv4Addr, Instant)]) {
        assert!(self.open.contains(&p), "给没开的端口 {p} 设权限");
        self.perms.insert(p, perms.iter().map(|(ip, _)| *ip).collect());
    }
}

/// 核心加假时间、假端口。
pub(super) struct H {
    pub(super) s: Server,
    pub(super) p: FakePorts,
    pub(super) now: Instant,
    t0: Instant,
}

impl H {
    pub(super) fn new() -> H {
        H::with(cfg())
    }

    pub(super) fn with(c: Cfg) -> H {
        let t0 = Instant::now();
        H { s: Server::new(c, Secret::new(SECRET), [7; 32], t0, UNIX0), p: FakePorts::default(), now: t0, t0 }
    }

    pub(super) fn wait(&mut self, d: Duration) {
        self.now += d;
    }

    pub(super) fn unix(&self) -> u64 {
        UNIX0 + (self.now - self.t0).as_secs()
    }

    pub(super) fn send(&mut self, five: Five, d: &[u8]) -> Vec<Out> {
        let mut o = Vec::new();
        self.s.on_client(self.now, five, d, &mut self.p, &mut o);
        o
    }

    pub(super) fn peer(&mut self, port: u16, from: &str, d: &[u8]) -> Vec<Out> {
        let mut o = Vec::new();
        self.s.on_peer(self.now, port, from.parse().unwrap(), d, &mut o);
        o
    }

    pub(super) fn tick(&mut self) -> Vec<Out> {
        let mut o = Vec::new();
        self.s.tick(self.now, &mut self.p, &mut o);
        o
    }

    /// 新来一条 TCP 连接：收不收，和要做的事（名额满时淘汰的连接）。
    pub(super) fn tcp_open(&mut self, id: u64, from: SocketAddr) -> (bool, Vec<Out>) {
        let mut o = Vec::new();
        let ok = self.s.tcp_open(self.now, id, from, &mut o);
        (ok, o)
    }
}

/// 第 `n` 个 UDP 客户端（来源 9.9.9.n）。
pub(super) fn udp(n: u8) -> Five {
    Five { via: Via::Udp { sock: 0, dst: None }, from: SocketAddr::from(([9, 9, 9, n], 40000 + n as u16)) }
}

/// 第 `id` 条 TCP 连接（来源 9.9.8.n）。
pub(super) fn tcp(id: u64, n: u8) -> Five {
    Five { via: Via::Tcp(id), from: SocketAddr::from(([9, 9, 8, n], 41000 + n as u16)) }
}

pub(super) fn txid() -> TxId {
    rand::random()
}

pub(super) fn sa(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

/// `XOR-PEER-ADDRESS`（按事务 ID 异或）。
pub(super) fn xpeer(t: &TxId, a: &str) -> (u16, Vec<u8>) {
    (attr::XOR_PEER_ADDRESS, msg::encode_xor(sa(a), t))
}

/// `REQUESTED-TRANSPORT`。
pub(super) fn rt(proto: u8) -> (u16, Vec<u8>) {
    (attr::REQUESTED_TRANSPORT, vec![proto, 0, 0, 0])
}

pub(super) fn u32a(t: u16, v: u32) -> (u16, Vec<u8>) {
    (t, v.to_be_bytes().to_vec())
}

/// 拼一个请求：`auth` 给了就带 USERNAME / REALM / NONCE 和 `MESSAGE-INTEGRITY`，`fp` 时带 `FINGERPRINT`。
pub(super) fn build(m: u16, t: &TxId, attrs: &[(u16, Vec<u8>)], auth: Option<&Cli>, fp: bool) -> Vec<u8> {
    let mut b = Builder::new(m, Class::Request, t);
    for (k, v) in attrs {
        b.attr(*k, v);
    }
    if let Some(c) = auth {
        b.attr(attr::USERNAME, c.user.as_bytes()).attr(attr::REALM, c.realm.as_bytes()).attr(attr::NONCE, c.nonce.as_bytes());
        b.integrity(&c.key());
    }
    if fp {
        b.fingerprint();
    }
    b.finish()
}

/// 解开的回应。
#[derive(Debug)]
pub(super) struct Resp {
    pub(super) class: Class,
    pub(super) method: u16,
    pub(super) txid: TxId,
    pub(super) code: Option<u16>,
    pub(super) attrs: Vec<(u16, Vec<u8>)>,
    /// 带了 `MESSAGE-INTEGRITY`：用给的密钥验过没有
    pub(super) mi: Option<bool>,
    pub(super) fingerprint: bool,
}

impl Resp {
    pub(super) fn get(&self, t: u16) -> Option<&[u8]> {
        self.attrs.iter().find(|(k, _)| *k == t).map(|(_, v)| v.as_slice())
    }

    pub(super) fn addr(&self, t: u16) -> SocketAddr {
        msg::decode_xor(self.get(t).unwrap(), &self.txid).unwrap()
    }

    pub(super) fn lifetime(&self) -> u32 {
        u32::from_be_bytes(self.get(attr::LIFETIME).unwrap().try_into().unwrap())
    }

    pub(super) fn unknown(&self) -> Vec<u16> {
        self.get(attr::UNKNOWN_ATTRIBUTES).unwrap().chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect()
    }
}

/// 解一个回应（`key` 给了就验 `MESSAGE-INTEGRITY`）。
pub(super) fn resp(d: &[u8], key: Option<&[u8; 16]>) -> Resp {
    let m = msg::parse(d).unwrap_or_else(|e| panic!("回应解不开 {e:?}：{d:02x?}"));
    let mut attrs = Vec::new();
    let types: Vec<u16> = m.types().collect();
    for t in types {
        for v in m.all(t) {
            if !attrs.iter().any(|(k, x): &(u16, Vec<u8>)| *k == t && x == v) {
                attrs.push((t, v.to_vec()));
            }
        }
    }
    let code = attrs.iter().find(|(k, _)| *k == attr::ERROR_CODE).map(|(_, v)| v[2] as u16 * 100 + v[3] as u16);
    let mi = m.mi.map(|_| key.is_some_and(|k| msg::check_mi(&m, k)));
    Resp { class: m.class, method: m.method, txid: m.txid, code, attrs, mi, fingerprint: m.fingerprint }
}

/// 只有一个发给 `five` 的包：取出来。
pub(super) fn only(outs: Vec<Out>, five: Five) -> Vec<u8> {
    assert_eq!(outs.len(), 1, "{outs:?}");
    match outs.into_iter().next().unwrap() {
        Out::Client { to, data, .. } => {
            assert_eq!(to, five);
            data
        }
        o => panic!("不是发给客户端的：{o:?}"),
    }
}

/// 一个客户端：凭据、拿到的 NONCE。
pub(super) struct Cli {
    pub(super) five: Five,
    pub(super) user: String,
    pub(super) pass: String,
    pub(super) realm: String,
    pub(super) nonce: String,
}

impl Cli {
    /// 成员 `member` 的客户端，凭据 10 分钟后到期（`auth::MAX_TTL`）。
    pub(super) fn new(h: &H, five: Five, member: &str) -> Cli {
        let c = auth::issue(&Secret::new(SECRET), member, h.unix(), auth::MAX_TTL).unwrap();
        Cli { five, user: c.username, pass: c.password, realm: REALM.into(), nonce: String::new() }
    }

    pub(super) fn key(&self) -> [u8; 16] {
        auth::long_term_key(&self.user, &self.realm, &self.pass)
    }

    /// 发一个带认证的请求，拿回唯一的回应（用自己的密钥验 MI）；回应里有 NONCE 就记下（不重发）。
    pub(super) fn call(&mut self, h: &mut H, m: u16, attrs: impl Fn(&TxId) -> Vec<(u16, Vec<u8>)>) -> Resp {
        let t = txid();
        let d = build(m, &t, &attrs(&t), Some(self), true);
        let r = resp(&only(h.send(self.five, &d), self.five), Some(&self.key()));
        assert_eq!((r.txid, r.method), (t, m));
        if let Some(n) = r.get(attr::NONCE) {
            self.nonce = String::from_utf8(n.to_vec()).unwrap();
        }
        r
    }

    /// 先发一个不带认证的 Allocate 拿 NONCE（401）。
    pub(super) fn hello(&mut self, h: &mut H) {
        let t = txid();
        let r = resp(&only(h.send(self.five, &build(method::ALLOCATE, &t, &[rt(17)], None, false)), self.five), None);
        assert_eq!((r.class, r.code), (Class::Error, Some(401)));
        self.nonce = String::from_utf8(r.get(attr::NONCE).unwrap().to_vec()).unwrap();
    }

    /// Allocate 成功（先拿 NONCE），返回中继端口。
    pub(super) fn allocate(&mut self, h: &mut H) -> u16 {
        self.hello(h);
        let r = self.call(h, method::ALLOCATE, |_| vec![rt(17)]);
        assert_eq!((r.class, r.code, r.mi), (Class::Success, None, Some(true)), "{r:?}");
        r.addr(attr::XOR_RELAYED_ADDRESS).port()
    }

    pub(super) fn ok(&mut self, h: &mut H, m: u16, attrs: impl Fn(&TxId) -> Vec<(u16, Vec<u8>)>) {
        let r = self.call(h, m, attrs);
        assert_eq!((r.class, r.code, r.mi), (Class::Success, None, Some(true)), "{r:?}");
    }

    /// 发请求，要回错误 `code`（带对的 MI）
    pub(super) fn err(&mut self, h: &mut H, m: u16, code: u16, attrs: impl Fn(&TxId) -> Vec<(u16, Vec<u8>)>) -> Resp {
        let r = self.call(h, m, attrs);
        assert_eq!((r.class, r.code), (Class::Error, Some(code)), "{r:?}");
        r
    }

    /// Send indication 发给 `peer`。
    pub(super) fn send_ind(&self, h: &mut H, peer: &str, data: &[u8]) -> Vec<Out> {
        let t = txid();
        let mut b = Builder::new(method::SEND, Class::Indication, &t);
        b.attr(attr::XOR_PEER_ADDRESS, &msg::encode_xor(sa(peer), &t)).attr(attr::DATA, data);
        h.send(self.five, &b.finish())
    }
}

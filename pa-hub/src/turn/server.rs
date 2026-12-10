//! TURN 服务端核心（sans-IO，RFC 8656 + `docs/specs/hub-protocol.md` §8）：
//! - `Allocate` / `Refresh` / `CreatePermission` / `ChannelBind` 全部 4 方法快慢路径同步直查 `MemberChecker`（`member::Auth` 只读快照），
//!   根除重启绕过踢人表；
//! - `al.expires <= al.exp`：分配与续期生存期永不超过凭据到期时刻；
//! - `kick_member`：名册吊销或冻结触发 `Grant.kick` 时立即删分配、关中继端口并发出 `Out::CloseTcp`；中继端口是异步释放的
//!   （端口同步交还空闲表，套接字随这个端口的中继收包任务退出时才关，见 `docs/specs/hub-protocol.md` §8「中继端口的释放」）。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::stun;
use crate::turn::auth::{self, NonceCheck, Nonces, Secret};
use crate::turn::msg::{self, Builder, Class, Msg, attr, method};
use crate::turn::peer::{Deny, Policy};
#[cfg(test)]
pub(crate) use crate::turn::rate::Hashes;
use crate::turn::rate::{BwCaps, KNOWN, MemberState, Rate, TCP_KEY_BIT, UnauthLim, UnauthVerdict, member_state, reason, take_bw};
pub(crate) use crate::turn::rate::{C, Counts, FAIL_SOURCES, MAX_MEMBER_STATES, MemberChecker, MemberStatus, unauth_table_bytes};

/// 分配默认生存期（600 秒，也是无上限截断时的下限）。
pub(crate) const DEFAULT_LIFETIME: u32 = 600;
/// 权限生存期（300 秒）。
pub(crate) const PERM_LIFETIME: Duration = Duration::from_secs(300);
/// 通道生存期与冷却期。
pub(crate) const CHAN_LIFETIME: Duration = Duration::from_secs(600);
pub(crate) const CHAN_COOLDOWN: Duration = Duration::from_secs(300);
/// 每分配最多权限与通道数。
pub(crate) const MAX_PERMS: usize = 32;
pub(crate) const MAX_CHANS: usize = 32;
/// TCP 连接空闲超时（已认证 / 未认证）。
pub(crate) const TCP_IDLE: Duration = Duration::from_secs(30);
pub(crate) const TCP_UNAUTH_IDLE: Duration = Duration::from_secs(5);
const OPEN_TRIES: usize = 8;

/// 核心参数。
#[derive(Clone, Debug)]
pub(crate) struct Cfg {
    pub(crate) realm: String,
    pub(crate) policy: Policy,
    pub(crate) user_quota: u32,
    pub(crate) total_quota: u32,
    pub(crate) max_bps: u32,
    pub(crate) user_bps: u32,
    pub(crate) bps_capacity: u32,
    pub(crate) max_lifetime: u32,
    pub(crate) lim: stun::Limits,
    pub(crate) tcp_max: usize,
    pub(crate) tcp_per_src: usize,
    pub(crate) nonce_life: Duration,
    /// 凭据最大 TTL（默认与线上均为 `auth::MAX_TTL` = 600s；仅无成员认证的 `embed` 互操作测试可覆盖）
    pub(crate) cred_max_ttl: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Via {
    Udp { sock: u8, dst: Option<IpAddr> },
    Tcp(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Five {
    pub(crate) via: Via,
    pub(crate) from: SocketAddr,
}

impl Five {
    fn tcp(&self) -> bool {
        matches!(self.via, Via::Tcp(_))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Out {
    Client { to: Five, data: Vec<u8>, ctl: bool },
    Peer { port: u16, to: SocketAddrV4, data: Vec<u8> },
    CloseTcp(u64),
}

pub(crate) trait Ports {
    fn open(&mut self, port: u16) -> bool;
    fn close(&mut self, port: u16);
    fn perms(&mut self, port: u16, perms: &[(Ipv4Addr, Instant)]);
}

#[derive(Clone, Copy, Debug)]
struct Chan {
    num: u16,
    peer: SocketAddrV4,
    expires: Instant,
}

struct Alloc {
    txid: msg::TxId,
    user: Box<str>,
    exp: u64,
    key: Zeroizing<[u8; 16]>,
    nonce: [u8; 24],
    port: u16,
    lifetime: u32,
    expires: Instant,
    perms: Vec<(Ipv4Addr, Instant)>,
    chans: Vec<Chan>,
    up: Rate,
    down: Rate,
}

impl Alloc {
    fn perm(&self, ip: Ipv4Addr, now: Instant) -> bool {
        self.perms.iter().any(|&(p, e)| p == ip && e > now)
    }

    fn set_perm(&mut self, ip: Ipv4Addr, now: Instant) {
        let exp = now + PERM_LIFETIME;
        match self.perms.iter_mut().find(|(p, _)| *p == ip) {
            Some(p) => p.1 = exp,
            None => self.perms.push((ip, exp)),
        }
    }

    fn purge(&mut self, now: Instant) {
        self.perms.retain(|&(_, e)| e > now);
        self.chans.retain(|c| c.expires + CHAN_COOLDOWN > now);
    }
}

pub(crate) fn member_of(user: &str) -> &str {
    user.split_once(':').map_or(user, |(_, m)| m)
}

struct Tcp {
    key: u128,
    idle_since: Option<Instant>,
    authed: bool,
    opened: Instant,
}

struct Authed {
    user: String,
    exp: u64,
    key: Zeroizing<[u8; 16]>,
    nonce: [u8; 24],
}

enum AuthFail {
    Reply(u16),
    Failed,
    Dropped,
}

enum A {
    Relayed(SocketAddr),
    Mapped(SocketAddr),
    Lifetime(u32),
}

pub(crate) struct Server {
    cfg: Cfg,
    secret: Secret,
    nonces: Nonces,
    checker: Option<Arc<dyn MemberChecker>>,
    t0: Instant,
    unix0: u64,
    lim: UnauthLim,
    fail: UnauthLim,
    allocs: HashMap<Five, Alloc>,
    by_port: HashMap<u16, Five>,
    users: HashMap<Box<str>, MemberState>,
    free: Vec<u16>,
    tcp: HashMap<u64, Tcp>,
    global: Rate,
    pub(crate) n: Counts,
    #[cfg(test)]
    pub(crate) hashes: Hashes,
}

impl Server {
    #[cfg(test)]
    pub(crate) fn new(cfg: Cfg, secret: Secret, nonce_key: [u8; 32], t0: Instant, unix0: u64) -> Server {
        Self::with_checker(cfg, secret, nonce_key, t0, unix0, None)
    }

    pub(crate) fn with_checker(
        cfg: Cfg,
        secret: Secret,
        nonce_key: [u8; 32],
        t0: Instant,
        unix0: u64,
        checker: Option<Arc<dyn MemberChecker>>,
    ) -> Server {
        let total = cfg.total_quota as usize;
        let free: Vec<u16> = (cfg.policy.ports.0..=cfg.policy.ports.1).collect();
        Server {
            nonces: Nonces::new(nonce_key, cfg.nonce_life),
            checker,
            lim: UnauthLim::new(cfg.lim, t0),
            fail: UnauthLim::new(stun::Limits { sources: FAIL_SOURCES.min(cfg.lim.sources), ..cfg.lim }, t0),
            allocs: HashMap::with_capacity(total),
            by_port: HashMap::with_capacity(total),
            users: HashMap::with_capacity(total),
            free,
            tcp: HashMap::with_capacity(cfg.tcp_max),
            global: Rate::new(t0, cfg.bps_capacity),
            n: Counts::new(),
            #[cfg(test)]
            hashes: Hashes::default(),
            secret,
            t0,
            unix0,
            cfg,
        }
    }

    #[cfg(test)]
    pub(crate) fn unauth_len_and_cap(&self) -> (usize, usize) {
        self.lim.len_and_cap()
    }

    #[cfg(test)]
    pub(crate) fn fail_len_and_cap(&self) -> (usize, usize) {
        self.fail.len_and_cap()
    }

    #[cfg(test)]
    pub(crate) fn member_states(&self) -> usize {
        self.users.len()
    }

    pub(crate) fn allocs(&self) -> usize {
        self.allocs.len()
    }

    pub(crate) fn tcp_conns(&self) -> usize {
        self.tcp.len()
    }

    /// 返回当前持有分配的成员列表（供 `turn::net` 挂载 `Grant.kick` 监听）。
    pub(crate) fn active_members(&self) -> Vec<String> {
        let mut out = Vec::new();
        for al in self.allocs.values() {
            let m = member_of(&al.user);
            if !out.iter().any(|x: &String| x == m) {
                out.push(m.to_owned());
            }
        }
        out
    }

    /// 吊销或冻结踢人：删除 `member` 的全部分配、关闭中继端口，并对 TCP 连接发出 `Out::CloseTcp`。关中继端口是异步的：
    /// 端口同步交还空闲表，套接字等这个端口的中继收包任务退出时才关（`docs/specs/hub-protocol.md` §8「中继端口的释放」）。
    pub(crate) fn kick_member(&mut self, now: Instant, member: &str, ports: &mut dyn Ports, out: &mut Vec<Out>) -> usize {
        let victims: Vec<Five> = self.allocs.iter().filter(|(_, a)| member_of(&a.user) == member).map(|(f, _)| *f).collect();
        let n = victims.len();
        for f in victims {
            self.remove(now, f, ports);
            if let Via::Tcp(id) = f.via {
                self.tcp.remove(&id);
                out.push(Out::CloseTcp(id));
            }
        }
        n
    }

    fn unix(&self, now: Instant) -> u64 {
        self.unix0 + now.saturating_duration_since(self.t0).as_secs()
    }

    fn secs(&self, now: Instant) -> u32 {
        now.saturating_duration_since(self.t0).as_secs().min(u32::MAX as u64) as u32
    }

    fn allow_fail(&mut self, now: Instant, from: SocketAddr) -> bool {
        match self.fail.check(crate::source_key(from.ip()), now, false) {
            UnauthVerdict::Ok | UnauthVerdict::Evicted => true,
            UnauthVerdict::Limited | UnauthVerdict::Global => {
                self.n.bump(C::Limited);
                false
            }
        }
    }

    fn allow_unauth(&mut self, now: Instant, five: Five) -> bool {
        let tcp = five.tcp();
        let key = crate::source_key(five.from.ip()) | if tcp { TCP_KEY_BIT } else { 0 };
        match self.lim.check(key, now, !tcp) {
            UnauthVerdict::Ok => true,
            UnauthVerdict::Evicted => {
                self.n.bump(C::Full);
                true
            }
            UnauthVerdict::Limited => {
                self.n.bump(C::Limited);
                false
            }
            UnauthVerdict::Global => {
                self.n.bump(C::Global);
                false
            }
        }
    }

    pub(crate) fn on_client(&mut self, now: Instant, five: Five, d: &[u8], ports: &mut dyn Ports, out: &mut Vec<Out>) {
        match d.first().map(|b| b >> 6) {
            Some(0) => self.stun_msg(now, five, d, ports, out),
            Some(1) => self.chan_from_client(now, five, d, out),
            _ => self.n.bump(C::Bad),
        }
    }

    fn stun_msg(&mut self, now: Instant, five: Five, d: &[u8], ports: &mut dyn Ports, out: &mut Vec<Out>) {
        let Ok(m) = msg::parse(d) else {
            self.n.bump(C::Bad);
            return;
        };
        match (m.class, m.method) {
            (Class::Request, method::BINDING) => self.binding(now, five, &m, out),
            (Class::Request, method::ALLOCATE | method::REFRESH | method::CREATE_PERMISSION | method::CHANNEL_BIND) => {
                self.request(now, five, &m, ports, out)
            }
            (Class::Indication, method::SEND) => self.send_ind(now, five, &m, out),
            _ => self.n.bump(C::Ignored),
        }
    }

    fn binding(&mut self, now: Instant, five: Five, m: &Msg<'_>, out: &mut Vec<Out>) {
        if five.from.port() == 0 {
            self.n.bump(C::Bad);
            return;
        }
        if !self.allow_unauth(now, five) {
            return;
        }
        let mut b = [0u8; stun::MAX_RESP];
        let len = stun::encode_success(&m.txid, five.from, &mut b);
        self.n.bump(C::Binding);
        out.push(Out::Client { to: five, data: b[..len].to_vec(), ctl: true });
    }

    fn reply_unauth(&mut self, now: Instant, five: Five, m: &Msg<'_>, code: u16, out: &mut Vec<Out>) {
        if five.from.port() == 0 || !self.allow_unauth(now, five) {
            return;
        }
        self.push_unauth(now, five, m, code, out);
    }

    fn reply_failed(&mut self, now: Instant, five: Five, m: &Msg<'_>, out: &mut Vec<Out>) {
        if !self.allow_fail(now, five.from) {
            return;
        }
        self.push_unauth(now, five, m, 401, out);
    }

    fn push_unauth(&mut self, now: Instant, five: Five, m: &Msg<'_>, code: u16, out: &mut Vec<Out>) {
        let mut b = Builder::new(m.method, Class::Error, &m.txid);
        b.error(code, reason(code));
        if code != 400 {
            let nonce = self.nonces.make(self.secs(now), five.from);
            b.attr(attr::REALM, self.cfg.realm.as_bytes()).attr(attr::NONCE, nonce.as_bytes());
        }
        if m.fingerprint {
            b.fingerprint();
        }
        self.n.bump(C::of_code(code));
        out.push(Out::Client { to: five, data: b.finish(), ctl: true });
    }

    /// 认证（快慢路径均查凭据到期；通过后在 `request` 对全部 4 方法直查 `MemberChecker`）。
    fn authenticate(&mut self, now: Instant, five: Five, m: &Msg<'_>) -> Result<Authed, AuthFail> {
        if five.from.port() == 0 {
            self.n.bump(C::Bad);
            return Err(AuthFail::Dropped);
        }
        if m.mi.is_none() {
            return Err(AuthFail::Reply(401));
        }
        let (Some(u), Some(r), Some(nonce)) = (m.get(attr::USERNAME), m.get(attr::REALM), m.get(attr::NONCE)) else {
            return Err(AuthFail::Reply(400));
        };
        let unix = self.unix(now);
        let has_alloc = self.allocs.contains_key(&five);
        if let Some(al) = self.allocs.get(&five)
            && u == al.user.as_bytes()
            && r == self.cfg.realm.as_bytes()
            && nonce == al.nonce
        {
            if al.exp <= unix {
                self.n.bump(C::BadUser);
                return Err(AuthFail::Failed);
            }
            let (user, exp, key, cached_nonce) = (al.user.to_string(), al.exp, al.key.clone(), al.nonce);
            if !msg::check_mi(m, &key[..]) {
                self.n.bump(C::BadMi);
                return Err(AuthFail::Failed);
            }
            return Ok(Authed { user, exp, key, nonce: cached_nonce });
        }
        if !self.fail.has_source_quota(crate::source_key(five.from.ip()), now) {
            self.n.bump(C::Limited);
            return Err(AuthFail::Dropped);
        }
        #[cfg(test)]
        {
            self.hashes.nonce += 1;
        }
        match self.nonces.check(nonce, self.secs(now), five.from) {
            NonceCheck::Ok => {}
            NonceCheck::Stale if has_alloc => {}
            _ => return Err(AuthFail::Reply(438)),
        }
        let Ok(nonce_arr): Result<[u8; 24], _> = nonce.try_into() else {
            return Err(AuthFail::Reply(438));
        };
        if r != self.cfg.realm.as_bytes() {
            self.n.bump(C::BadRealm);
            return Err(AuthFail::Failed);
        }
        let max_ttl = self.cfg.cred_max_ttl.as_secs();
        let parsed = std::str::from_utf8(u)
            .ok()
            .and_then(|user| auth::parse_username_with_max_ttl(user, unix, max_ttl).ok().map(|(exp, _)| (user, exp)));
        let Some((user, exp)) = parsed else {
            self.n.bump(C::BadUser);
            return Err(AuthFail::Failed);
        };
        let key = match self.allocs.get(&five) {
            Some(a) if &*a.user == user => a.key.clone(),
            _ => {
                #[cfg(test)]
                {
                    self.hashes.ltk += 1;
                }
                let pw = Zeroizing::new(auth::password(&self.secret, user));
                Zeroizing::new(auth::long_term_key(user, &self.cfg.realm, &pw))
            }
        };
        if !msg::check_mi(m, &key[..]) {
            self.n.bump(C::BadMi);
            return Err(AuthFail::Failed);
        }
        Ok(Authed { user: user.to_owned(), exp, key, nonce: nonce_arr })
    }

    fn request(&mut self, now: Instant, five: Five, m: &Msg<'_>, ports: &mut dyn Ports, out: &mut Vec<Out>) {
        if self.allocs.get(&five).is_some_and(|a| a.expires <= now) {
            self.remove(now, five, ports);
        }
        let a = match self.authenticate(now, five, m) {
            Ok(a) => a,
            Err(AuthFail::Reply(code)) => return self.reply_unauth(now, five, m, code, out),
            Err(AuthFail::Failed) => return self.reply_failed(now, five, m, out),
            Err(AuthFail::Dropped) => return,
        };
        // 全部 4 方法（Allocate / Refresh / CreatePermission / ChannelBind）快慢路径同步直查 `member::Auth` 只读快照
        if let Some(chk) = self.checker.clone() {
            match chk.check_turn_member(member_of(&a.user)) {
                MemberStatus::Allowed => {}
                MemberStatus::Denied => {
                    if self.allocs.contains_key(&five) {
                        self.remove(now, five, ports);
                    }
                    let mut b = Builder::new(m.method, Class::Error, &m.txid);
                    b.error(403, reason(403));
                    self.n.bump(C::E403);
                    b.integrity(&a.key[..]);
                    if m.fingerprint {
                        b.fingerprint();
                    }
                    out.push(Out::Client { to: five, data: b.finish(), ctl: true });
                    if let Via::Tcp(id) = five.via {
                        self.tcp.remove(&id);
                        out.push(Out::CloseTcp(id));
                    }
                    return;
                }
                MemberStatus::Unavailable => {
                    let mut b = Builder::new(m.method, Class::Error, &m.txid);
                    b.error(500, reason(500));
                    self.n.bump(C::E508);
                    b.integrity(&a.key[..]);
                    if m.fingerprint {
                        b.fingerprint();
                    }
                    out.push(Out::Client { to: five, data: b.finish(), ctl: true });
                    return;
                }
            }
        }
        if let Via::Tcp(id) = five.via
            && let Some(t) = self.tcp.get_mut(&id)
        {
            t.authed = true;
        }
        let mut unknown: Vec<u16> = m.types().filter(|t| *t < 0x8000 && !KNOWN.contains(t)).collect();
        unknown.sort_unstable();
        unknown.dedup();
        let r = if !unknown.is_empty() {
            Err(420)
        } else if m.method != method::ALLOCATE && self.allocs.get(&five).is_some_and(|al| member_of(&al.user) != member_of(&a.user)) {
            Err(441)
        } else {
            match m.method {
                method::ALLOCATE => self.allocate(now, five, m, &a, ports),
                method::REFRESH => self.refresh(now, five, m, &a, ports),
                method::CREATE_PERMISSION => self.create_permission(now, five, m, &a),
                _ => self.channel_bind(now, five, m, &a),
            }
        };
        if matches!(m.method, method::CREATE_PERMISSION | method::CHANNEL_BIND) {
            self.sync_perms(five, ports);
        }
        let mut b = match r {
            Ok(attrs) => {
                let mut b = Builder::new(m.method, Class::Success, &m.txid);
                for x in attrs {
                    match x {
                        A::Relayed(r) => b.xor_addr(attr::XOR_RELAYED_ADDRESS, r),
                        A::Mapped(r) => b.xor_addr(attr::XOR_MAPPED_ADDRESS, r),
                        A::Lifetime(s) => b.u32(attr::LIFETIME, s),
                    };
                }
                b
            }
            Err(code) => {
                let mut b = Builder::new(m.method, Class::Error, &m.txid);
                b.error(code, reason(code));
                if code == 420 {
                    b.unknown(&unknown);
                }
                self.n.bump(C::of_code(code));
                b
            }
        };
        b.integrity(&a.key[..]);
        if m.fingerprint {
            b.fingerprint();
        }
        out.push(Out::Client { to: five, data: b.finish(), ctl: true });
    }

    fn rekey(&mut self, five: Five, a: &Authed) {
        if let Some(al) = self.allocs.get_mut(&five) {
            if *al.user != *a.user {
                al.user = a.user.as_str().into();
                al.key = a.key.clone();
            }
            al.exp = a.exp;
            al.nonce = a.nonce;
        }
    }

    fn sync_perms(&self, five: Five, ports: &mut dyn Ports) {
        if let Some(al) = self.allocs.get(&five) {
            ports.perms(al.port, &al.perms);
        }
    }

    fn requested_lifetime(m: &Msg<'_>) -> Result<Option<u32>, u16> {
        match m.get(attr::LIFETIME) {
            None => Ok(None),
            Some(&[a, b, c, d]) => Ok(Some(u32::from_be_bytes([a, b, c, d]))),
            Some(_) => Err(400),
        }
    }

    /// 授予生存期并严格截断至不超过凭据到期时刻（`al.expires <= al.exp`）。
    fn grant_capped(&self, now: Instant, req: Option<u32>, exp: u64) -> Option<u32> {
        let cred_left = exp.saturating_sub(self.unix(now));
        if cred_left == 0 {
            return None;
        }
        let want = req.unwrap_or(DEFAULT_LIFETIME).max(DEFAULT_LIFETIME).min(self.cfg.max_lifetime);
        let cap = u32::try_from(cred_left).unwrap_or(u32::MAX);
        Some(want.min(cap))
    }

    fn allocate(&mut self, now: Instant, five: Five, m: &Msg<'_>, a: &Authed, ports: &mut dyn Ports) -> Result<Vec<A>, u16> {
        if let Some(al) = self.allocs.get(&five) {
            if al.txid == m.txid && *al.user == *a.user {
                return Ok(self.alloc_attrs(five, al.port, al.lifetime));
            }
            return Err(437);
        }
        match m.get(attr::REQUESTED_TRANSPORT) {
            Some(&[17, _, _, _]) => {}
            Some(&[_, _, _, _]) => return Err(442),
            _ => return Err(400),
        }
        let rt = m.has(attr::RESERVATION_TOKEN);
        let ep = m.has(attr::EVEN_PORT);
        let raf = m.get(attr::REQUESTED_ADDRESS_FAMILY);
        let aaf = m.has(attr::ADDITIONAL_ADDRESS_FAMILY);
        if rt {
            return Err(if ep || raf.is_some() || aaf { 400 } else { 508 });
        }
        if raf.is_some() && aaf {
            return Err(400);
        }
        match raf {
            None | Some(&[0x01, _, _, _]) => {}
            Some(&[_, _, _, _]) => return Err(440),
            Some(_) => return Err(400),
        }
        if ep {
            return Err(508);
        }
        let req = Self::requested_lifetime(m)?;
        let Some(lifetime) = self.grant_capped(now, req, a.exp) else {
            return Err(401);
        };
        let member = member_of(&a.user);
        if self.users.get(member).map_or(0, |u| u.allocs) >= self.cfg.user_quota {
            return Err(486);
        }
        if self.allocs.len() >= self.cfg.total_quota as usize {
            return Err(508);
        }
        let Some(port) = self.take_port(ports) else { return Err(508) };
        let al = Alloc {
            txid: m.txid,
            user: a.user.as_str().into(),
            exp: a.exp,
            key: a.key.clone(),
            nonce: a.nonce,
            port,
            lifetime,
            expires: now + Duration::from_secs(lifetime.into()),
            perms: Vec::new(),
            chans: Vec::new(),
            up: Rate::new(now, self.cfg.max_bps),
            down: Rate::new(now, self.cfg.max_bps),
        };
        if !self.users.contains_key(member) && self.users.len() >= MAX_MEMBER_STATES {
            let ubps = self.cfg.user_bps;
            self.users.retain(|_, u| u.allocs > 0 || !u.bw.idle(now, ubps));
            if self.users.len() >= MAX_MEMBER_STATES
                && let Some(evict) = self
                    .users
                    .iter()
                    .filter(|(_, u)| u.allocs == 0)
                    .max_by(|(_, a), (_, b)| a.bw.peek(now, ubps).total_cmp(&b.bw.peek(now, ubps)))
                    .map(|(k, _)| k.clone())
            {
                self.users.remove(&evict);
            }
        }
        let ubps = self.cfg.user_bps;
        self.users.entry(member.into()).or_insert_with(|| MemberState { allocs: 0, bw: Rate::new(now, ubps) }).allocs += 1;
        self.allocs.insert(five, al);
        self.by_port.insert(port, five);
        if let Via::Tcp(id) = five.via
            && let Some(t) = self.tcp.get_mut(&id)
        {
            t.idle_since = None;
        }
        self.n.bump(C::AllocOk);
        Ok(self.alloc_attrs(five, port, lifetime))
    }

    fn alloc_attrs(&self, five: Five, port: u16, lifetime: u32) -> Vec<A> {
        let relayed = SocketAddr::new(IpAddr::V4(self.cfg.policy.public_ip), port);
        vec![A::Relayed(relayed), A::Lifetime(lifetime), A::Mapped(five.from)]
    }

    fn take_port(&mut self, ports: &mut dyn Ports) -> Option<u16> {
        let mut n = self.free.len();
        for _ in 0..OPEN_TRIES.min(n) {
            let i = rand::random_range(0..n);
            n -= 1;
            self.free.swap(i, n);
            let p = self.free[n];
            if ports.open(p) {
                self.free.swap_remove(n);
                return Some(p);
            }
            self.n.bump(C::PortBusy);
        }
        None
    }

    fn remove(&mut self, now: Instant, five: Five, ports: &mut dyn Ports) {
        let Some(a) = self.allocs.remove(&five) else { return };
        ports.close(a.port);
        self.by_port.remove(&a.port);
        self.free.push(a.port);
        let member = member_of(&a.user);
        let ubps = self.cfg.user_bps;
        if let Some(u) = self.users.get_mut(member) {
            u.allocs = u.allocs.saturating_sub(1);
            if u.allocs == 0 && u.bw.idle(now, ubps) {
                self.users.remove(member);
            }
        }
        if let Via::Tcp(id) = five.via
            && let Some(t) = self.tcp.get_mut(&id)
        {
            t.idle_since = Some(now);
        }
        self.n.bump(C::AllocEnd);
    }

    fn refresh(&mut self, now: Instant, five: Five, m: &Msg<'_>, a: &Authed, ports: &mut dyn Ports) -> Result<Vec<A>, u16> {
        if !self.allocs.contains_key(&five) {
            return Err(437);
        }
        match m.get(attr::REQUESTED_ADDRESS_FAMILY) {
            None | Some(&[0x01, _, _, _]) => {}
            Some(&[_, _, _, _]) => return Err(443),
            Some(_) => return Err(400),
        }
        let req = Self::requested_lifetime(m)?;
        if req == Some(0) {
            self.remove(now, five, ports);
            return Ok(vec![A::Lifetime(0)]);
        }
        let Some(lifetime) = self.grant_capped(now, req, a.exp) else {
            self.remove(now, five, ports);
            return Err(401);
        };
        self.rekey(five, a);
        if let Some(al) = self.allocs.get_mut(&five) {
            al.lifetime = lifetime;
            al.expires = now + Duration::from_secs(lifetime.into());
        }
        Ok(vec![A::Lifetime(lifetime)])
    }

    fn check_peer_addr(&self, now: Instant, a: SocketAddr) -> Result<SocketAddrV4, Deny> {
        let v4 = self.cfg.policy.addr(a)?;
        if *v4.ip() == self.cfg.policy.public_ip {
            let active = self.by_port.get(&v4.port()).and_then(|f| self.allocs.get(f)).is_some_and(|al| al.expires > now);
            if !active {
                return Err(Deny::SelfPort);
            }
        }
        Ok(v4)
    }

    fn peer_of(&mut self, now: Instant, m: &Msg<'_>, v: &[u8], with_port: bool) -> Result<SocketAddrV4, u16> {
        let Some(a) = msg::decode_xor(v, &m.txid) else { return Err(400) };
        let r = if with_port { self.check_peer_addr(now, a) } else { self.cfg.policy.ip(a.ip()).map(|ip| SocketAddrV4::new(ip, a.port())) };
        r.map_err(|d| {
            self.n.deny(d);
            if d == Deny::V6 { 443 } else { 403 }
        })
    }

    fn create_permission(&mut self, now: Instant, five: Five, m: &Msg<'_>, a: &Authed) -> Result<Vec<A>, u16> {
        if !self.allocs.contains_key(&five) {
            return Err(437);
        }
        let mut ips: Vec<Ipv4Addr> = Vec::new();
        for v in m.all(attr::XOR_PEER_ADDRESS) {
            let p = self.peer_of(now, m, v, false)?;
            if !ips.contains(p.ip()) {
                ips.push(*p.ip());
            }
        }
        if ips.is_empty() {
            return Err(400);
        }
        self.rekey(five, a);
        let Some(al) = self.allocs.get_mut(&five) else { return Err(437) };
        al.purge(now);
        let new = ips.iter().filter(|ip| !al.perms.iter().any(|(p, _)| p == *ip)).count();
        if al.perms.len() + new > MAX_PERMS {
            return Err(508);
        }
        for ip in ips {
            al.set_perm(ip, now);
        }
        Ok(Vec::new())
    }

    fn channel_bind(&mut self, now: Instant, five: Five, m: &Msg<'_>, a: &Authed) -> Result<Vec<A>, u16> {
        if !self.allocs.contains_key(&five) {
            return Err(437);
        }
        let num = match m.get(attr::CHANNEL_NUMBER) {
            Some(&[x, y, _, _]) => u16::from_be_bytes([x, y]),
            _ => return Err(400),
        };
        if !(msg::CHAN_MIN..=msg::CHAN_MAX).contains(&num) {
            return Err(400);
        }
        let Some(v) = m.get(attr::XOR_PEER_ADDRESS) else { return Err(400) };
        let peer = self.peer_of(now, m, v, true)?;
        self.rekey(five, a);
        let Some(al) = self.allocs.get_mut(&five) else { return Err(437) };
        al.purge(now);
        let by_num = al.chans.iter().position(|c| c.num == num);
        let by_peer = al.chans.iter().position(|c| c.peer == peer);
        let perm_new = !al.perms.iter().any(|(p, _)| p == peer.ip());
        if perm_new && al.perms.len() >= MAX_PERMS {
            return Err(508);
        }
        match (by_num, by_peer) {
            (Some(i), Some(j)) if i == j => al.chans[i].expires = now + CHAN_LIFETIME,
            (None, None) => {
                if al.chans.len() >= MAX_CHANS {
                    return Err(508);
                }
                al.chans.push(Chan { num, peer, expires: now + CHAN_LIFETIME });
            }
            _ => return Err(400),
        }
        al.set_perm(*peer.ip(), now);
        Ok(Vec::new())
    }

    fn send_ind(&mut self, now: Instant, five: Five, m: &Msg<'_>, out: &mut Vec<Out>) {
        if m.has(attr::DONT_FRAGMENT) {
            self.n.bump(C::Df);
            return;
        }
        let (Some(pv), Some(data)) = (m.get(attr::XOR_PEER_ADDRESS), m.get(attr::DATA)) else {
            self.n.bump(C::Bad);
            return;
        };
        let Some(peer) = msg::decode_xor(pv, &m.txid) else {
            self.n.bump(C::Bad);
            return;
        };
        self.relay_up(now, five, peer, data, out);
    }

    fn chan_from_client(&mut self, now: Instant, five: Five, d: &[u8], out: &mut Vec<Out>) {
        let Some((num, data)) = msg::parse_chan(d) else {
            self.n.bump(C::Bad);
            return;
        };
        let Some(al) = self.allocs.get(&five) else {
            self.n.bump(C::NoAlloc);
            return;
        };
        let Some(peer) = al.chans.iter().find(|c| c.num == num && c.expires > now).map(|c| c.peer) else {
            self.n.bump(C::NoChan);
            return;
        };
        self.relay_up(now, five, SocketAddr::V4(peer), data, out);
    }

    fn relay_up(&mut self, now: Instant, five: Five, peer: SocketAddr, data: &[u8], out: &mut Vec<Out>) {
        let peer = match self.check_peer_addr(now, peer) {
            Ok(p) => p,
            Err(d) => {
                self.n.deny(d);
                return;
            }
        };
        if data.len() > msg::MAX_DATA {
            self.n.bump(C::TooBig);
            return;
        }
        let Some(al) = self.allocs.get_mut(&five).filter(|a| a.expires > now) else {
            self.n.bump(C::NoAlloc);
            return;
        };
        if !al.perm(*peer.ip(), now) {
            self.n.bump(C::NoPerm);
            return;
        }
        let Some(ms) = member_state(&mut self.users, member_of(&al.user), now, self.cfg.user_bps) else { return };
        let caps = BwCaps { max_bps: self.cfg.max_bps, user_bps: self.cfg.user_bps, bps_capacity: self.cfg.bps_capacity };
        if let Err(c) = take_bw(&mut al.up, &mut ms.bw, &mut self.global, now, caps, data.len()) {
            self.n.bump(c);
            return;
        }
        self.n.bump(C::UpPkts);
        self.n.add(C::UpBytes, data.len() as u64);
        out.push(Out::Peer { port: al.port, to: peer, data: data.to_vec() });
    }

    pub(crate) fn on_peer(&mut self, now: Instant, port: u16, from: SocketAddr, d: &[u8], out: &mut Vec<Out>) {
        let Some(five) = self.by_port.get(&port).copied() else {
            self.n.bump(C::NoAlloc);
            return;
        };
        let peer = match self.check_peer_addr(now, from) {
            Ok(p) => p,
            Err(x) => {
                self.n.deny(x);
                return;
            }
        };
        if d.len() > msg::MAX_DATA {
            self.n.bump(C::TooBig);
            return;
        }
        let Some(al) = self.allocs.get_mut(&five).filter(|a| a.expires > now) else {
            self.n.bump(C::NoAlloc);
            return;
        };
        if !al.perm(*peer.ip(), now) {
            self.n.bump(C::NoPerm);
            return;
        }
        let Some(ms) = member_state(&mut self.users, member_of(&al.user), now, self.cfg.user_bps) else { return };
        let caps = BwCaps { max_bps: self.cfg.max_bps, user_bps: self.cfg.user_bps, bps_capacity: self.cfg.bps_capacity };
        if let Err(c) = take_bw(&mut al.down, &mut ms.bw, &mut self.global, now, caps, d.len()) {
            self.n.bump(c);
            return;
        }
        let data = match al.chans.iter().find(|c| c.peer == peer && c.expires > now) {
            Some(c) => msg::chan_frame(c.num, d, five.tcp()),
            None => {
                let txid: msg::TxId = rand::random();
                let mut b = Builder::new(method::DATA, Class::Indication, &txid);
                b.xor_addr(attr::XOR_PEER_ADDRESS, SocketAddr::V4(peer)).attr(attr::DATA, d);
                b.finish()
            }
        };
        self.n.bump(C::DownPkts);
        self.n.add(C::DownBytes, d.len() as u64);
        out.push(Out::Client { to: five, data, ctl: false });
    }

    pub(crate) fn tick(&mut self, now: Instant, ports: &mut dyn Ports, out: &mut Vec<Out>) {
        let unix = self.unix(now);
        let dead: Vec<Five> = self.allocs.iter().filter(|(_, a)| a.expires <= now || a.exp <= unix).map(|(f, _)| *f).collect();
        for f in dead {
            self.remove(now, f, ports);
        }
        for a in self.allocs.values_mut() {
            let n = a.perms.len();
            a.purge(now);
            if a.perms.len() != n {
                ports.perms(a.port, &a.perms);
            }
        }
        let ubps = self.cfg.user_bps;
        self.users.retain(|_, u| u.allocs > 0 || !u.bw.idle(now, ubps));
        let idle: Vec<u64> = self
            .tcp
            .iter()
            .filter(|(_, t)| {
                let lim = if t.authed { TCP_IDLE } else { TCP_UNAUTH_IDLE };
                t.idle_since.is_some_and(|s| now >= s + lim)
            })
            .map(|(id, _)| *id)
            .collect();
        for id in idle {
            self.tcp.remove(&id);
            self.n.bump(C::TcpIdle);
            out.push(Out::CloseTcp(id));
        }
    }

    pub(crate) fn tcp_open(&mut self, now: Instant, id: u64, from: SocketAddr, out: &mut Vec<Out>) -> bool {
        let key = crate::source_key(from.ip());
        if self.tcp.values().filter(|t| t.key == key).count() >= self.cfg.tcp_per_src {
            self.n.bump(C::TcpFull);
            return false;
        }
        if self.tcp.len() >= self.cfg.tcp_max {
            let Some(victim) = self.tcp_victim() else {
                self.n.bump(C::TcpFull);
                return false;
            };
            self.tcp.remove(&victim);
            self.n.bump(C::TcpEvict);
            out.push(Out::CloseTcp(victim));
        }
        self.tcp.insert(id, Tcp { key, idle_since: Some(now), authed: false, opened: now });
        self.n.bump(C::TcpOpen);
        true
    }

    fn tcp_victim(&self) -> Option<u64> {
        let unauthed = |k: u128| self.tcp.values().filter(|t| !t.authed && t.key == k).count();
        self.tcp
            .iter()
            .filter(|(_, t)| !t.authed)
            .max_by(|(ia, a), (ib, b)| unauthed(a.key).cmp(&unauthed(b.key)).then(b.opened.cmp(&a.opened)).then(ib.cmp(ia)))
            .map(|(id, _)| *id)
    }

    pub(crate) fn tcp_closed(&mut self, now: Instant, id: u64, ports: &mut dyn Ports) {
        self.tcp.remove(&id);
        let f = self.allocs.keys().find(|f| f.via == Via::Tcp(id)).copied();
        if let Some(f) = f {
            self.remove(now, f, ports);
        }
    }
}

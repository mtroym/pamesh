//! 测试用的假实现：名册、本地身份、时钟、进程内的 Hub（信令 + 配对好的 Relay）。
//! 只在测试和 `test-hooks` 里编，生产构建里没有。

use async_trait::async_trait;
use bytes::Bytes;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::{mpsc, oneshot, watch};
use zeroize::Zeroizing;

use crate::traits::{
    Caps, Clock, Epoch, LocalIdentity, Online, RelayCloser, RelayConn, RelayError, RelayRecv, RelayRole, RelaySink, RelayStream, Roster,
    SigError, SigIn, Signaling,
};
use crate::types::{Fpr, Kind, LinkPeer, RosterHead, RosterState};

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().expect("testkit 状态锁已中毒")
}

// ═════════════ 名册 ═════════════

struct Entry {
    m: LinkPeer,
    revoked: bool,
}

/// 所有视图共用的成员表（吊销对谁都可见）。
#[derive(Default)]
struct Shared {
    members: Mutex<Vec<Entry>>,
    views: Mutex<Vec<watch::Sender<u64>>>,
}

impl Shared {
    fn bump_all(&self) {
        for tx in lock(&self.views).iter() {
            tx.send_modify(|v| *v += 1);
        }
    }
}

struct ViewState {
    head: RosterHead,
    accs: HashMap<u32, [u8; 32]>,
    state: RosterState,
    /// `CaughtUp` 但没确认（[`Roster::confirmed`]）：模拟共享名册断开 home 以后的前 T。
    unconfirmed: bool,
    /// `CaughtUp` 但握手按落后处理（[`Roster::handshake_hold`]）：模拟共享名册等满放弃了对端声称的名册头、影子重放
    /// 还没追上本端已有的条数。为真时也没确认。
    hold: bool,
    newer: Vec<(Fpr, RosterHead)>,
    forks: Vec<(Fpr, RosterHead)>,
}

/// 内存里的名册。一个 `LinkHost` 一个视图（[`FakeRoster::view`]）：成员表共用，名册头、状态各自的，
/// 这样能单独让一端落后、冻结、名册头不同。
pub struct FakeRoster {
    shared: Arc<Shared>,
    genesis: [u8; 32],
    st: Mutex<ViewState>,
    tx: watch::Sender<u64>,
}

impl FakeRoster {
    /// 新名册：genesis 随机，名册头 n = 0、`acc_0 = genesis`。
    pub fn new() -> Arc<FakeRoster> {
        Self::build(Arc::new(Shared::default()), crate::crypto::random())
    }

    fn build(shared: Arc<Shared>, genesis: [u8; 32]) -> Arc<FakeRoster> {
        let (tx, _) = watch::channel(0);
        lock(&shared.views).push(tx.clone());
        let mut accs = HashMap::new();
        accs.insert(0, genesis);
        Arc::new(FakeRoster {
            shared,
            genesis,
            st: Mutex::new(ViewState {
                head: RosterHead { n: 0, acc: genesis },
                accs,
                state: RosterState::CaughtUp,
                unconfirmed: false,
                hold: false,
                newer: vec![],
                forks: vec![],
            }),
            tx,
        })
    }

    /// 同一份成员表、同一个 genesis 的另一个视图（另一个 `LinkHost` 的名册），名册头从当前值拷过去。
    pub fn view(&self) -> Arc<FakeRoster> {
        let v = Self::build(self.shared.clone(), self.genesis);
        {
            let src = lock(&self.st);
            let mut dst = lock(&v.st);
            dst.head = src.head;
            dst.accs = src.accs.clone();
        }
        v
    }

    /// genesis 不同的名册（「名册不同」的用例）。成员表也是新的。
    pub fn other_genesis() -> Arc<FakeRoster> {
        Self::new()
    }

    /// 加一个成员，返回它的身份（私钥随机）。
    pub fn add(&self, cid: &str, kind: Kind) -> Arc<FakeId> {
        let id = FakeId::random(cid, kind);
        self.add_with_key(cid, kind, crate::crypto::x25519_pub(&id.secret));
        id
    }

    /// 加一个成员，KexPub 由调用方给（撞车、公钥对不上的用例）。
    pub fn add_with_key(&self, cid: &str, kind: Kind, kex_pub: [u8; 32]) -> LinkPeer {
        let mut fpr = [0u8; 32];
        fpr.copy_from_slice(&crate::crypto::sha256(&[b"fake-fpr\0".as_slice(), cid.as_bytes(), &kex_pub].concat()));
        let m = LinkPeer { cid: cid.to_owned(), fpr: Fpr(fpr), kind, kex_pub };
        lock(&self.shared.members).push(Entry { m: m.clone(), revoked: false });
        self.shared.bump_all();
        m
    }

    /// 吊销（所有视图都看得到）。
    pub fn revoke(&self, cid: &str) {
        for e in lock(&self.shared.members).iter_mut().filter(|e| e.m.cid == cid) {
            e.revoked = true;
        }
        self.shared.bump_all();
    }

    /// 改成员的种类（所有视图都看得到）：比如改成 `Kind::Web`，测「在册、种类不能建 Link」。
    pub fn set_kind(&self, cid: &str, kind: Kind) {
        for e in lock(&self.shared.members).iter_mut().filter(|e| e.m.cid == cid && !e.revoked) {
            e.m.kind = kind;
        }
        self.shared.bump_all();
    }

    /// 同一个成员（cid、FPR 都不变）换了 KexPub。FakeRoster 的 FPR 是从 cid + KexPub 算的，平时表达不了
    /// 「FPR 不变、KexPub 变了」，`peer_ok` 里核对 KexPub 的那一半就没有测试能碰到。
    pub fn set_kex(&self, cid: &str, kex_pub: [u8; 32]) {
        for e in lock(&self.shared.members).iter_mut().filter(|e| e.m.cid == cid && !e.revoked) {
            e.m.kex_pub = kex_pub;
        }
        self.shared.bump_all();
    }

    /// 改这个视图的状态（落后、冻结、追平）。
    pub fn set_state(&self, s: RosterState) {
        lock(&self.st).state = s;
        self.tx.send_modify(|v| *v += 1);
    }

    /// 报 `CaughtUp` 时是不是「没确认」（[`Roster::confirmed`]，默认确认）；变了递增 `changes()`。
    pub fn set_unconfirmed(&self, u: bool) {
        lock(&self.st).unconfirmed = u;
        self.tx.send_modify(|v| *v += 1);
    }

    /// 报 `CaughtUp` 时握手要不要按落后处理（[`Roster::handshake_hold`]，默认不要）；变了递增 `changes()`。
    pub fn set_hold(&self, h: bool) {
        lock(&self.st).hold = h;
        self.tx.send_modify(|v| *v += 1);
    }

    /// 这个视图追加一条：名册头 n + 1，acc 随机。
    pub fn advance(&self) -> RosterHead {
        let mut st = lock(&self.st);
        let n = st.head.n + 1;
        let acc = crate::crypto::random();
        st.accs.insert(n, acc);
        st.head = RosterHead { n, acc };
        let h = st.head;
        drop(st);
        self.tx.send_modify(|v| *v += 1);
        h
    }

    /// 改这个视图第 `n` 条的累积哈希（造分叉）。
    pub fn set_acc(&self, n: u32, acc: [u8; 32]) {
        let mut st = lock(&self.st);
        st.accs.insert(n, acc);
        if st.head.n == n {
            st.head.acc = acc;
        }
    }

    /// 弄坏这个视图（握手确认之后第 1 条「本端名册自己给不出一致的答案」）：`acc_at(n)` 返回 `None`。
    pub fn forget_acc(&self, n: u32) {
        lock(&self.st).accs.remove(&n);
    }

    /// 弄坏这个视图：只改 `head().acc`，`acc_at(head().n)` 不变，两者对不上。
    pub fn set_head_acc_only(&self, acc: [u8; 32]) {
        lock(&self.st).head.acc = acc;
    }

    pub fn newer_noted(&self) -> Vec<(Fpr, RosterHead)> {
        lock(&self.st).newer.clone()
    }

    pub fn forks_noted(&self) -> Vec<(Fpr, RosterHead)> {
        lock(&self.st).forks.clone()
    }

    fn find(&self, f: impl Fn(&LinkPeer) -> bool) -> Option<LinkPeer> {
        lock(&self.shared.members).iter().find(|e| !e.revoked && f(&e.m)).map(|e| e.m.clone())
    }
}

impl Roster for FakeRoster {
    fn genesis(&self) -> [u8; 32] {
        self.genesis
    }
    fn head(&self) -> RosterHead {
        lock(&self.st).head
    }
    fn acc_at(&self, n: u32) -> Option<[u8; 32]> {
        let st = lock(&self.st);
        if n > st.head.n {
            return None;
        }
        st.accs.get(&n).copied()
    }
    fn state(&self) -> RosterState {
        lock(&self.st).state
    }
    fn confirmed(&self) -> bool {
        let st = lock(&self.st);
        st.state == RosterState::CaughtUp && !st.unconfirmed && !st.hold
    }
    fn handshake_hold(&self) -> bool {
        lock(&self.st).hold
    }
    fn member(&self, cid: &str) -> Option<LinkPeer> {
        self.find(|m| m.cid == cid)
    }
    fn member_by_fpr(&self, fpr: &Fpr) -> Option<LinkPeer> {
        self.find(|m| m.fpr == *fpr)
    }
    fn kex_clash(&self, kex_pub: &[u8; 32]) -> bool {
        lock(&self.shared.members).iter().filter(|e| !e.revoked && e.m.kex_pub == *kex_pub).count() >= 2
    }
    fn note_newer_head(&self, from: &Fpr, head: RosterHead) {
        let mut st = lock(&self.st);
        st.newer.push((*from, head));
        st.state = RosterState::Behind;
        drop(st);
        self.tx.send_modify(|v| *v += 1);
    }
    fn note_fork(&self, from: &Fpr, head: RosterHead) {
        let device = self.member_by_fpr(from).is_some_and(|m| m.kind == Kind::Device);
        let mut st = lock(&self.st);
        st.forks.push((*from, head));
        if device {
            st.state = RosterState::Frozen;
        }
        drop(st);
        self.tx.send_modify(|v| *v += 1);
    }
    fn changes(&self) -> watch::Receiver<u64> {
        self.tx.subscribe()
    }
}

// ═════════════ 本地身份、时钟 ═════════════

pub struct FakeId {
    pub cid: String,
    pub kind: Kind,
    pub secret: Zeroizing<[u8; 32]>,
}

impl FakeId {
    pub fn random(cid: &str, kind: Kind) -> Arc<FakeId> {
        Arc::new(FakeId { cid: cid.to_owned(), kind, secret: Zeroizing::new(crate::crypto::random()) })
    }

    pub fn kex_pub(&self) -> [u8; 32] {
        crate::crypto::x25519_pub(&self.secret)
    }
}

impl LocalIdentity for FakeId {
    fn cid(&self) -> &str {
        &self.cid
    }
    fn kind(&self) -> Kind {
        self.kind
    }
    fn kex_secret(&self) -> Zeroizing<[u8; 32]> {
        self.secret.clone()
    }
}

/// 假时钟：墙钟、含睡眠的钟能分别往前跳。
///
/// - 墙钟 = 系统时间 + `offset_ms`（测 ±120 秒）。它**不跟着** tokio 的暂停时钟走：握手的 `ts` 很多测试直接用
///   `SystemClock` 填，墙钟跟着假时间走的话，推进几分钟以后就全过不了 ±120 秒的窗口。
/// - 含睡眠的钟 = 建钟以来 tokio `Instant`（单调钟）走过的时间 + `boot_offset_ms`：平时和单调钟一起走
///   （`tokio::time::advance`、暂停时钟的自动推进都算），只有 [`sleep`](TestClock::sleep) /
///   [`shift_boot`](TestClock::shift_boot) 让它比单调钟多走。
///
/// 场景：只跳墙钟（NTP 校时，不应当判成睡醒）用 [`shift`](TestClock::shift)；睡醒 `S` 用
/// [`sleep`](TestClock::sleep)（墙钟和含睡眠的钟都多走 `S`，单调钟不动）；平台没有含睡眠的钟（睡眠检测的退路）把
/// `boot_unavailable` 设成 true，`boot_ms` 就返回 `None`。
pub struct TestClock {
    pub offset_ms: AtomicI64,
    pub boot_offset_ms: AtomicI64,
    /// true：`boot_ms` 返回 `None`（默认 false，返回 `Some`）。
    pub boot_unavailable: AtomicBool,
    base: tokio::time::Instant,
}

impl Default for TestClock {
    fn default() -> Self {
        TestClock {
            offset_ms: AtomicI64::new(0),
            boot_offset_ms: AtomicI64::new(0),
            boot_unavailable: AtomicBool::new(false),
            base: tokio::time::Instant::now(),
        }
    }
}

/// 含睡眠的钟的起点（任意，取一个不是 0 的数，免得有人把它当墙钟）。
const BOOT_BASE_MS: i64 = 1_000_000;

impl TestClock {
    pub fn new() -> Arc<TestClock> {
        Arc::new(TestClock::default())
    }
    /// 只跳墙钟（NTP 校时）：含睡眠的钟、单调钟都不动。
    pub fn shift(&self, ms: i64) {
        self.offset_ms.fetch_add(ms, Ordering::SeqCst);
    }
    /// 只跳含睡眠的钟（墙钟、单调钟不动）。
    pub fn shift_boot(&self, ms: i64) {
        self.boot_offset_ms.fetch_add(ms, Ordering::SeqCst);
    }
    /// 机器睡了 `d`：墙钟和含睡眠的钟都往前跳 `d`，单调钟（tokio 的 `Instant`）不动。
    pub fn sleep(&self, d: std::time::Duration) {
        let ms = d.as_millis() as i64;
        self.shift(ms);
        self.shift_boot(ms);
    }
}

impl Clock for TestClock {
    fn wall_ms(&self) -> u64 {
        let now = crate::traits::SystemClock.wall_ms() as i64;
        (now + self.offset_ms.load(Ordering::SeqCst)).max(0) as u64
    }
    fn boot_ms(&self) -> Option<u64> {
        if self.boot_unavailable.load(Ordering::SeqCst) {
            return None;
        }
        let mono = tokio::time::Instant::now().saturating_duration_since(self.base).as_millis() as i64;
        Some((BOOT_BASE_MS + mono + self.boot_offset_ms.load(Ordering::SeqCst)).max(0) as u64)
    }
}

/// 假的 [`NetEnv`]：测试直接给网卡列表，运行中改它、发 `changed()`，也能设假路由表。
pub struct FakeNetEnv {
    addrs: Mutex<std::io::Result<Vec<crate::netenv::IfAddr>>>,
    routes: Mutex<FakeRoutes>,
    tx: watch::Sender<u64>,
    /// `addrs()` 被调了几次（成功、失败都算；测「读失败时不空转」用）。
    calls: std::sync::atomic::AtomicUsize,
}

#[derive(Default)]
struct FakeRoutes {
    default_v4: Option<String>,
    default_v6: Option<String>,
    /// （前缀地址，前缀长度，出口网卡名）。
    entries: Vec<(std::net::IpAddr, u8, String)>,
    /// 接口限定路由（模拟 macOS `RTF_IFSCOPE`）：（限定网卡名，前缀地址，前缀长度，出口网卡名）。
    scoped: Vec<(String, std::net::IpAddr, u8, String)>,
}

impl FakeNetEnv {
    pub fn new(addrs: Vec<crate::netenv::IfAddr>) -> Arc<FakeNetEnv> {
        Arc::new(FakeNetEnv { addrs: Mutex::new(Ok(addrs)), routes: Mutex::default(), tx: watch::channel(0).0, calls: Default::default() })
    }
    /// 设假路由表：默认出口网卡（IPv4 / IPv6）和最长前缀匹配的明细路由（测 STUN 出口路由过滤用），同时发变化通知。
    pub fn set_routes(&self, default_v4: Option<&str>, default_v6: Option<&str>, entries: Vec<(std::net::IpAddr, u8, &str)>) {
        let mut r = lock(&self.routes);
        r.default_v4 = default_v4.map(str::to_owned);
        r.default_v6 = default_v6.map(str::to_owned);
        r.entries = entries.into_iter().map(|(ip, plen, ifn)| (ip.to_canonical(), plen, ifn.to_owned())).collect();
        drop(r);
        self.tx.send_modify(|v| *v += 1);
    }
    /// 设假接口限定路由（模拟 macOS `RTF_IFSCOPE`）。
    pub fn set_scoped_routes(&self, entries: Vec<(&str, std::net::IpAddr, u8, &str)>) {
        let mut r = lock(&self.routes);
        r.scoped = entries.into_iter().map(|(scope, ip, plen, ifn)| (scope.to_owned(), ip.to_canonical(), plen, ifn.to_owned())).collect();
        drop(r);
        self.tx.send_modify(|v| *v += 1);
    }
    /// 主动发一次路由/网卡变更通知（模拟 OS `PF_ROUTE` / `NETLINK_ROUTE` 触发）。
    pub fn notify_route_change(&self) {
        self.tx.send_modify(|v| *v += 1);
    }
    /// 换掉网卡列表并通知（版本号加 1）。
    pub fn set(&self, addrs: Vec<crate::netenv::IfAddr>) {
        *lock(&self.addrs) = Ok(addrs);
        self.tx.send_modify(|v| *v += 1);
    }
    /// 换掉网卡列表，但不通知（模拟没有变化通知、只能靠轮询的平台）。
    pub fn set_silently(&self, addrs: Vec<crate::netenv::IfAddr>) {
        *lock(&self.addrs) = Ok(addrs);
    }
    /// 让之后的 `addrs()` 失败（`getifaddrs` 出错）。
    pub fn fail(&self) {
        *lock(&self.addrs) = Err(std::io::Error::other("fake getifaddrs failure"));
    }
    /// `addrs()` 到现在被调了几次。
    pub fn addrs_calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl crate::traits::NetEnv for FakeNetEnv {
    fn addrs(&self) -> std::io::Result<Vec<crate::netenv::IfAddr>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        match &*lock(&self.addrs) {
            Ok(v) => Ok(v.clone()),
            Err(e) => Err(std::io::Error::new(e.kind(), e.to_string())),
        }
    }
    fn changed(&self) -> watch::Receiver<u64> {
        self.tx.subscribe()
    }
    fn default_iface(&self, ipv6: bool) -> Option<String> {
        let r = lock(&self.routes);
        if ipv6 { r.default_v6.clone() } else { r.default_v4.clone() }
    }
    fn route_iface(&self, dst: std::net::IpAddr) -> Option<String> {
        let dst = dst.to_canonical();
        let r = lock(&self.routes);
        let mut best: Option<(u8, &str)> = None;
        for (net, plen, ifn) in &r.entries {
            let matched = match (dst, *net) {
                (std::net::IpAddr::V4(d), std::net::IpAddr::V4(n)) if *plen <= 32 => {
                    let mask = if *plen == 0 { 0 } else { u32::MAX << (32 - *plen) };
                    (u32::from(d) & mask) == (u32::from(n) & mask)
                }
                (std::net::IpAddr::V6(d), std::net::IpAddr::V6(n)) if *plen <= 128 => {
                    let mask = if *plen == 0 { 0 } else { u128::MAX << (128 - *plen as u32) };
                    (u128::from(d) & mask) == (u128::from(n) & mask)
                }
                _ => false,
            };
            if matched && best.is_none_or(|(bp, _)| *plen > bp) {
                best = Some((*plen, ifn.as_str()));
            }
        }
        if let Some((_, ifn)) = best {
            return Some(ifn.to_owned());
        }
        if dst.is_ipv6() { r.default_v6.clone() } else { r.default_v4.clone() }
    }
    fn route_iface_scoped(&self, dst: std::net::IpAddr, bound_if: Option<&str>) -> Option<String> {
        let Some(scope) = bound_if else { return self.route_iface(dst) };
        let dst = dst.to_canonical();
        let r = lock(&self.routes);
        let mut best: Option<(u8, &str)> = None;
        for (sc, net, plen, ifn) in &r.scoped {
            if sc != scope {
                continue;
            }
            let matched = match (dst, *net) {
                (std::net::IpAddr::V4(d), std::net::IpAddr::V4(n)) if *plen <= 32 => {
                    let mask = if *plen == 0 { 0 } else { u32::MAX << (32 - *plen) };
                    (u32::from(d) & mask) == (u32::from(n) & mask)
                }
                (std::net::IpAddr::V6(d), std::net::IpAddr::V6(n)) if *plen <= 128 => {
                    let mask = if *plen == 0 { 0 } else { u128::MAX << (128 - *plen as u32) };
                    (u128::from(d) & mask) == (u128::from(n) & mask)
                }
                _ => false,
            };
            if matched && best.is_none_or(|(bp, _)| *plen > bp) {
                best = Some((*plen, ifn.as_str()));
            }
        }
        if let Some((_, ifn)) = best {
            return Some(ifn.to_owned());
        }
        drop(r);
        self.route_iface(dst)
    }
}

/// 造一个网卡地址（测试用）。IPv6 默认是稳定地址（标志全 false）；`v6` 想改就直接改字段。
pub fn if_addr(ifname: &str, ip: &str) -> crate::netenv::IfAddr {
    let ip: std::net::IpAddr = ip.parse().expect("ip");
    crate::netenv::IfAddr {
        ifname: ifname.to_owned(),
        index: 1,
        ip,
        prefix_len: if ip.is_ipv4() { 24 } else { 64 },
        up: true,
        running: true,
        loopback: ip.is_loopback(),
        point_to_point: false,
        v6: ip.is_ipv6().then(crate::netenv::V6Flags::default),
    }
}

// ═════════════ 进程内的 Hub：信令 + Relay ═════════════

/// Relay 上一个方向的消息。
enum Frame {
    Binary(Bytes),
}

/// 等配对的 Relay 发起方。
struct Slot {
    jh: [u8; 32],
    pair: oneshot::Sender<RelayEnd>,
}

/// 配对之后一端拿到的东西。
struct RelayEnd {
    tx: mpsc::Sender<Frame>,
    rx: mpsc::Receiver<Frame>,
    /// 这一端关了（对方读到 4410）。
    mine: Arc<CloseFlag>,
    theirs: Arc<CloseFlag>,
}

#[derive(Default)]
struct CloseFlag {
    closed: AtomicBool,
    code: AtomicU32,
    notify: tokio::sync::Notify,
}

impl CloseFlag {
    fn close(&self, code: u16) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            self.code.store(code as u32, Ordering::SeqCst);
            self.notify.notify_waiters();
        }
    }
    async fn wait(&self) {
        loop {
            let n = self.notify.notified();
            if self.closed.load(Ordering::SeqCst) {
                return;
            }
            n.await;
        }
    }
}

#[derive(Default)]
struct HubState {
    subs: HashMap<String, Vec<mpsc::Sender<SigIn>>>,
    slots: HashMap<[u8; 16], Slot>,
    /// 用过的 rid（墓碑：rid 一次性）。
    used: std::collections::HashSet<[u8; 16]>,
}

/// 进程内的 Hub。测试可以：关掉 caps、让信令 `n:0`、重复投递信令、数信令和 Relay 的对数。
pub struct FakeHub {
    st: Mutex<HubState>,
    pub caps: Mutex<Caps>,
    /// 信令一律不投递（`n:0`）。
    pub drop_signals: AtomicBool,
    /// 每条信令投两次（同一条信令经两条信箱连接到两次）。
    pub dup_signals: AtomicBool,
    /// 每个方向的 Relay 消息队列长度（慢读者的背压）。
    pub relay_queue: usize,
    pub signals: AtomicU32,
    pub relays_paired: AtomicU32,
    /// 以 role=r 连 Relay 的次数（响应方处理了几条信令）。
    pub responder_conns: AtomicU32,
    /// `sig()` 模拟写进半开的信箱连接：返回 [`SigError::Stalled`]（真实现是 5 秒，这里等 200 毫秒）。
    pub stall_signals: AtomicBool,
    /// `sig()` 一直不回 `sig_ack`（信箱连接上一直有别的帧、就是没有它）：照常投递（`drop_signals` 时不投），然后 future
    /// 一直挂着，由 `pa-link` 的 35 秒兜底（`paired` 先到了就照常往下走）。
    pub hang_signals: AtomicBool,
    /// `who` 被问了几次。
    pub who_calls: AtomicU32,
    /// `who` 回的每个 cid 的 `since`（没写的按 0）。
    pub since: Mutex<HashMap<String, u64>>,
    /// 以 role=i 连 Relay 的次数。
    pub initiator_conns: AtomicU32,
    /// `role=r` 来的时候发起方还没到：照真 Hub 那样挂着等（`paired()` 不返回，直到 `pa-link` 的兜底到点丢掉它），而不是
    /// 立即 4408。测「同时在等配对的 `role=r`」的上限用。
    pub hold_responders: AtomicBool,
    /// 现在挂着等配对的 `role=r` 有几条（`hold_responders` 时）。
    pub responders_waiting: Arc<AtomicU32>,
    /// 每次 `sig()`：（发送方 cid，时刻）。
    pub signal_log: Mutex<Vec<(String, tokio::time::Instant)>>,
    /// 每次以 role=r 连 Relay 的 rid（按先后）。
    pub responder_rids: Mutex<Vec<[u8; 16]>>,
    /// 强制 `relay(Initiator)` 失败（模拟单台 Hub 的 Relay 不可用，测多 Hub failover）。
    pub fail_relay: AtomicBool,
    /// `who()` 返回 `Unavailable` 错误（模拟单台 Hub `who` 失败，测回退主 Hub）。
    pub fail_who: AtomicBool,
}

impl FakeHub {
    /// `from` 发过几次信令。
    pub fn signals_from(&self, from: &str) -> usize {
        lock(&self.signal_log).iter().filter(|(f, _)| f == from).count()
    }

    /// `from` 每次发信令的时刻。
    pub fn signal_times(&self, from: &str) -> Vec<tokio::time::Instant> {
        lock(&self.signal_log).iter().filter(|(f, _)| f == from).map(|x| x.1).collect()
    }
}

impl FakeHub {
    pub fn new() -> Arc<FakeHub> {
        Arc::new(FakeHub {
            st: Mutex::default(),
            caps: Mutex::new(Caps { sig: true, relay: true }),
            drop_signals: AtomicBool::new(false),
            dup_signals: AtomicBool::new(false),
            relay_queue: 64,
            signals: AtomicU32::new(0),
            relays_paired: AtomicU32::new(0),
            responder_conns: AtomicU32::new(0),
            stall_signals: AtomicBool::new(false),
            hang_signals: AtomicBool::new(false),
            who_calls: AtomicU32::new(0),
            since: Mutex::default(),
            initiator_conns: AtomicU32::new(0),
            hold_responders: AtomicBool::new(false),
            responders_waiting: Arc::new(AtomicU32::new(0)),
            signal_log: Mutex::default(),
            responder_rids: Mutex::default(),
            fail_relay: AtomicBool::new(false),
            fail_who: AtomicBool::new(false),
        })
    }

    /// 某个 cid 的信令和 Relay 客户端（一个本地身份一个；默认空 `HubMeta`）。
    pub fn client(self: &Arc<Self>, cid: &str) -> Arc<FakeSignaling> {
        self.client_with_meta(cid, crate::traits::HubMeta::default())
    }

    /// 带显式 `HubMeta` 的假信令客户端（多 Hub 选路、PAR2 `sig v2` 测试用）。
    pub fn client_with_meta(self: &Arc<Self>, cid: &str, meta: crate::traits::HubMeta) -> Arc<FakeSignaling> {
        let (tx, rx) = mpsc::channel(64);
        lock(&self.st).subs.entry(cid.to_owned()).or_default().push(tx);
        Arc::new(FakeSignaling {
            hub: self.clone(),
            cid: cid.to_owned(),
            meta: Mutex::new(meta),
            rx: Mutex::new(Some(rx)),
            epoch: Mutex::new(Epoch { conn: 1, checked: 0 }),
            refresh_mode: Mutex::new(RefreshMode::Alive),
            refreshes: AtomicU32::new(0),
        })
    }

    /// 测试直接往某个 cid 推一条信令（伪造 `from`、坏的 body……）。
    pub fn inject_signal(&self, m: SigIn) -> u32 {
        let subs = lock(&self.st).subs.get(&m.to).cloned().unwrap_or_default();
        subs.iter().filter(|s| s.try_send(m.clone()).is_ok()).count() as u32
    }
}

pub struct FakeSignaling {
    hub: Arc<FakeHub>,
    cid: String,
    meta: Mutex<crate::traits::HubMeta>,
    rx: Mutex<Option<mpsc::Receiver<SigIn>>>,
    epoch: Mutex<Epoch>,
    /// 下一次 `refresh()` 给什么结论。
    pub refresh_mode: Mutex<RefreshMode>,
    /// `refresh()` 被调了几次。
    pub refreshes: AtomicU32,
}

/// 假信箱的 `refresh()` 给什么结论。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefreshMode {
    /// 旧连接还通：只加 `checked`。
    Alive,
    /// 换上了新连接：`conn`、`checked` 都加。
    NewConn,
    /// 一直不给结论（测 `pa-link` 最多等 10 秒）。
    Never,
}

impl FakeSignaling {
    /// 信箱自己断了又连上（收到新的 welcome）：只加 `conn`。
    pub fn reconnect(&self) {
        lock(&self.epoch).conn += 1;
    }

    pub fn set_refresh(&self, m: RefreshMode) {
        *lock(&self.refresh_mode) = m;
    }

    pub fn set_meta(&self, meta: crate::traits::HubMeta) {
        *lock(&self.meta) = meta;
    }
}

#[async_trait]
impl Signaling for FakeSignaling {
    fn caps(&self) -> Caps {
        *lock(&self.hub.caps)
    }

    async fn sig(&self, to: &str, body: Bytes) -> Result<u32, SigError> {
        if to == self.cid {
            return Err(SigError::SelfTarget);
        }
        self.hub.signals.fetch_add(1, Ordering::SeqCst);
        lock(&self.hub.signal_log).push((self.cid.clone(), tokio::time::Instant::now()));
        if self.hub.stall_signals.load(Ordering::SeqCst) {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            return Err(SigError::Stalled);
        }
        let hang = self.hub.hang_signals.load(Ordering::SeqCst);
        if self.hub.drop_signals.load(Ordering::SeqCst) {
            if hang {
                std::future::pending::<()>().await;
            }
            return Ok(0);
        }
        let hub_id = lock(&self.meta).hub_id.clone();
        let m = SigIn { hub: hub_id, from: self.cid.clone(), to: to.to_owned(), ts: crate::traits::SystemClock.wall_ms(), body };
        let n = self.hub.inject_signal(m.clone());
        if self.hub.dup_signals.load(Ordering::SeqCst) {
            self.hub.inject_signal(m);
        }
        if hang {
            std::future::pending::<()>().await;
        }
        Ok(n)
    }

    fn incoming(&self) -> mpsc::Receiver<SigIn> {
        lock(&self.rx).take().unwrap_or_else(|| mpsc::channel(1).1)
    }

    async fn who(&self) -> Result<Online, SigError> {
        self.hub.who_calls.fetch_add(1, Ordering::SeqCst);
        if self.hub.fail_who.load(Ordering::SeqCst) {
            return Err(SigError::Unavailable("fake who failed".into()));
        }
        let since = lock(&self.hub.since).clone();
        let st = lock(&self.hub.st);
        Ok(Online(st.subs.keys().map(|c| (c.clone(), String::new(), since.get(c).copied().unwrap_or(0))).collect()))
    }

    fn epoch(&self) -> Epoch {
        *lock(&self.epoch)
    }

    fn hub_meta(&self) -> crate::traits::HubMeta {
        lock(&self.meta).clone()
    }

    fn refresh(&self) {
        self.refreshes.fetch_add(1, Ordering::SeqCst);
        let mut e = lock(&self.epoch);
        match *lock(&self.refresh_mode) {
            RefreshMode::Alive => e.checked += 1,
            RefreshMode::NewConn => {
                e.conn += 1;
                e.checked += 1;
            }
            RefreshMode::Never => {}
        }
    }

    async fn relay(&self, rid: [u8; 16], role: RelayRole) -> Result<Box<dyn RelayConn>, RelayError> {
        if self.hub.fail_relay.load(Ordering::SeqCst) {
            return Err(RelayError::Unavailable("fake relay failed".into()));
        }
        let mut st = lock(&self.hub.st);
        match role {
            RelayRole::Initiator { jh } => {
                self.hub.initiator_conns.fetch_add(1, Ordering::SeqCst);
                if st.used.contains(&rid) || st.slots.contains_key(&rid) {
                    return Err(RelayError::Closed(Some(4409)));
                }
                st.used.insert(rid);
                let (tx, rx) = oneshot::channel();
                st.slots.insert(rid, Slot { jh, pair: tx });
                Ok(Box::new(FakeRelayConn { pending: Some(rx), end: None }))
            }
            RelayRole::Responder { j } => {
                self.hub.responder_conns.fetch_add(1, Ordering::SeqCst);
                lock(&self.hub.responder_rids).push(rid);
                let Some(slot) = st.slots.remove(&rid) else {
                    if self.hub.hold_responders.load(Ordering::SeqCst) {
                        return Ok(Box::new(HeldResponder { _wait: WaitCount::new(self.hub.responders_waiting.clone()) }));
                    }
                    return Err(RelayError::Closed(Some(4408)));
                };
                // Hub 把 j 从 hex 解回 16 字节再算 SHA-256，和 jh 对上的响应方才配对
                if crate::crypto::sha256(&j) != slot.jh {
                    st.slots.insert(rid, slot);
                    return Err(RelayError::Closed(Some(4403)));
                }
                let q = self.hub.relay_queue.max(1);
                let (a_tx, b_rx) = mpsc::channel(q);
                let (b_tx, a_rx) = mpsc::channel(q);
                let (fa, fb) = (Arc::new(CloseFlag::default()), Arc::new(CloseFlag::default()));
                let a = RelayEnd { tx: a_tx, rx: a_rx, mine: fa.clone(), theirs: fb.clone() };
                let b = RelayEnd { tx: b_tx, rx: b_rx, mine: fb, theirs: fa };
                if slot.pair.send(a).is_err() {
                    return Err(RelayError::Closed(Some(4410)));
                }
                self.hub.relays_paired.fetch_add(1, Ordering::SeqCst);
                Ok(Box::new(FakeRelayConn { pending: None, end: Some(b) }))
            }
        }
    }
}

struct FakeRelayConn {
    pending: Option<oneshot::Receiver<RelayEnd>>,
    end: Option<RelayEnd>,
}

/// 计数的守卫：活着的时候算一条「挂着等配对」。
struct WaitCount(Arc<AtomicU32>);

impl WaitCount {
    fn new(n: Arc<AtomicU32>) -> WaitCount {
        n.fetch_add(1, Ordering::SeqCst);
        WaitCount(n)
    }
}

impl Drop for WaitCount {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// 挂着等发起方的 `role=r`（[`FakeHub::hold_responders`]）：`paired()` 一直不返回，连接被丢掉时计数减一。
struct HeldResponder {
    _wait: WaitCount,
}

#[async_trait]
impl RelayConn for HeldResponder {
    async fn paired(&mut self) -> Result<(), RelayError> {
        std::future::pending().await
    }

    fn local_addr(&self) -> Option<std::net::SocketAddr> {
        None
    }

    fn split(self: Box<Self>) -> (Box<dyn RelaySink>, Box<dyn RelayStream>, Arc<dyn RelayCloser>) {
        Box::new(FakeRelayConn { pending: None, end: None }).split()
    }
}

#[async_trait]
impl RelayConn for FakeRelayConn {
    async fn paired(&mut self) -> Result<(), RelayError> {
        if let Some(rx) = self.pending.take() {
            self.end = Some(rx.await.map_err(|_| RelayError::Closed(Some(4408)))?);
        }
        if self.end.is_some() { Ok(()) } else { Err(RelayError::Closed(None)) }
    }

    fn local_addr(&self) -> Option<std::net::SocketAddr> {
        None
    }

    fn split(self: Box<Self>) -> (Box<dyn RelaySink>, Box<dyn RelayStream>, Arc<dyn RelayCloser>) {
        let end = match self.end {
            Some(e) => e,
            None => {
                // 没配对就 split：给一对已经关了的
                let (tx, rx) = mpsc::channel(1);
                let f = Arc::new(CloseFlag::default());
                f.close(4408);
                RelayEnd { tx, rx, mine: f.clone(), theirs: f }
            }
        };
        let closer = Arc::new(FakeCloser { mine: end.mine.clone() });
        (
            Box::new(FakeSink { tx: end.tx, mine: end.mine.clone(), theirs: end.theirs.clone() }),
            Box::new(FakeStream { rx: end.rx, mine: end.mine, theirs: end.theirs }),
            closer,
        )
    }
}

struct FakeCloser {
    mine: Arc<CloseFlag>,
}

impl RelayCloser for FakeCloser {
    fn close(&self, code: u16) {
        self.mine.close(code);
    }
}

struct FakeSink {
    tx: mpsc::Sender<Frame>,
    mine: Arc<CloseFlag>,
    theirs: Arc<CloseFlag>,
}

#[async_trait]
impl RelaySink for FakeSink {
    async fn send(&mut self, msg: Bytes) -> Result<(), RelayError> {
        if self.mine.closed.load(Ordering::SeqCst) || self.theirs.closed.load(Ordering::SeqCst) {
            return Err(RelayError::Closed(Some(4410)));
        }
        tokio::select! {
            r = self.tx.send(Frame::Binary(msg)) => r.map_err(|_| RelayError::Closed(Some(4410))),
            _ = self.theirs.wait() => Err(RelayError::Closed(Some(4410))),
            _ = self.mine.wait() => Err(RelayError::Closed(None)),
        }
    }
}

struct FakeStream {
    rx: mpsc::Receiver<Frame>,
    mine: Arc<CloseFlag>,
    theirs: Arc<CloseFlag>,
}

#[async_trait]
impl RelayStream for FakeStream {
    async fn recv(&mut self) -> RelayRecv {
        // 对方关了：先把排着的消息读完（Hub 已经转出来的），再报 4410（一边断开，另一边 4410 peer）
        tokio::select! {
            biased;
            m = self.rx.recv() => match m {
                Some(Frame::Binary(b)) => RelayRecv::Binary(b),
                None => RelayRecv::Closed(Some(4410)),
            },
            _ = self.theirs.wait() => match self.rx.try_recv() {
                Ok(Frame::Binary(b)) => RelayRecv::Binary(b),
                Err(_) => RelayRecv::Closed(Some(4410)),
            },
            _ = self.mine.wait() => RelayRecv::Closed(None),
        }
    }
}

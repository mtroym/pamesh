//! 桥接层集成测试夹具：进程内的真 `pa-hub`（`pa_hub::embed`）、能掐断连接的 TCP 代理、`pa-e2e` 建的测试名册（一台 device
//! 签条目、几个 node）、一个节点宿主（一个 node 身份：信箱客户端 + 共享名册同步 + `LinkHost` / `LinkNode`）。

#![allow(dead_code, clippy::unwrap_used)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pa_client::conn::ConnConfig;
use pa_client::mailbox::{Client, Config, Msg};
use pa_client::{Path, Token};
use pa_e2e::{Entry, Identity, Kind as EKind, MemStore, MemberConfig, MemberSession, RecoveryKey, SharedRoster, SharedRosterConfig};
use pa_hub::embed;
use pa_link::traits::Roster as _;
use pa_link::{HostConfig, LinkHost, LinkNode, OpenRequest, RosterState, SystemClock, Timing};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::bridge::roster::{E2eIdentity, E2eRoster};
use crate::bridge::signaling::HubSignaling;

/// 整个测试的时限：超了直接失败，不挂住。
pub async fn within<F: std::future::Future>(secs: u64, f: F) -> F::Output {
    match tokio::time::timeout(Duration::from_secs(secs), f).await {
        Ok(v) => v,
        Err(_) => panic!("测试超过 {secs} 秒还没跑完"),
    }
}

/// 每 20 毫秒看一次，`d` 之内成立就返回，否则失败。
pub async fn wait_for(what: &str, d: Duration, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + d;
    while !f() {
        assert!(Instant::now() < end, "等了 {d:?} 还没有：{what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

pub fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

pub fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn rand_hex(n: usize) -> String {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let x = format!("{t:x}{:x}{:x}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed));
    let mut out = String::new();
    let mut h: u64 = 0xcbf29ce484222325;
    while out.len() < n {
        for b in x.bytes().chain(out.clone().bytes()) {
            h = (h ^ u64::from(b)).wrapping_mul(0x100000001b3);
        }
        out.push_str(&format!("{h:016x}"));
    }
    out.truncate(n);
    out
}

/// 临时目录，丢掉时删。
pub struct TmpDir(pub PathBuf);

impl TmpDir {
    pub fn new(tag: &str) -> TmpDir {
        let d = std::env::temp_dir().join(format!("pa-gate-bridge-it-{tag}-{}", rand_hex(12)));
        std::fs::create_dir_all(&d).unwrap();
        TmpDir(d)
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ═════════════ Hub ═════════════

/// 进程内的真 Hub。`restart` 用同一个库、同一个地址停了再起（客户端看到 1001 `hub restart`）。
pub struct Hub {
    pub dir: TmpDir,
    pub addr: SocketAddr,
    pub token: String,
    opts: embed::Options,
    running: Option<embed::Running>,
}

impl Hub {
    pub async fn start() -> Hub {
        let dir = TmpDir::new("hub");
        let token = rand_hex(32);
        let mut o = embed::Options::new(token.clone(), dir.0.join("hub.db"), dir.0.join("events.jsonl"));
        o.shutdown_close = ms(300);
        o.conn_exit = ms(300);
        o.shutdown_linger = ms(300);
        let running = embed::start(o.clone()).await.unwrap();
        let addr = running.addr();
        o.listen = addr.to_string();
        Hub { dir, addr, token, opts: o, running: Some(running) }
    }

    pub fn path(&self) -> Path {
        Path::new("h", format!("ws://{}/hub", self.addr)).unwrap()
    }

    pub async fn stop(&mut self) {
        if let Some(r) = self.running.take() {
            r.stop().await.unwrap();
        }
    }

    pub async fn start_again(&mut self) {
        assert!(self.running.is_none());
        let end = Instant::now() + secs(5);
        loop {
            match embed::start(self.opts.clone()).await {
                Ok(r) => {
                    self.running = Some(r);
                    return;
                }
                Err(_) if Instant::now() < end => tokio::time::sleep(ms(20)).await,
                Err(e) => panic!("Hub 起不来：{e}"),
            }
        }
    }

    /// 事件日志里的所有行。
    pub fn events(&self) -> String {
        std::fs::read_to_string(self.dir.0.join("events.jsonl")).unwrap_or_default()
    }

    /// 事件日志里 `"ev":"<name>"` 的行数。
    pub fn count_ev(&self, name: &str) -> usize {
        let pat = format!("\"ev\":\"{name}\"");
        self.events().lines().filter(|l| l.contains(&pat)).count()
    }
}

// ═════════════ 代理 ═════════════

/// 本机的 TCP 代理，当成通往 Hub 的一条路径：`cut` 掐断现有的所有连接（直接关 TCP，没有关闭帧），`freeze` 让现有的所有
/// 连接半开（不再转发、也不关），`refuse` 让新连接一进来就关。
pub struct Proxy {
    pub addr: SocketAddr,
    cut: Arc<Mutex<CancellationToken>>,
    freeze: Arc<Mutex<CancellationToken>>,
    refuse: Arc<AtomicBool>,
    stop: CancellationToken,
}

impl Proxy {
    pub async fn start(upstream: SocketAddr) -> Proxy {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let cut = Arc::new(Mutex::new(CancellationToken::new()));
        let freeze = Arc::new(Mutex::new(CancellationToken::new()));
        let refuse = Arc::new(AtomicBool::new(false));
        let stop = CancellationToken::new();
        let (c2, f2, r2, s2) = (cut.clone(), freeze.clone(), refuse.clone(), stop.clone());
        tokio::spawn(async move {
            loop {
                let s = tokio::select! {
                    r = ln.accept() => match r { Ok((s, _)) => s, Err(_) => continue },
                    _ = s2.cancelled() => return,
                };
                if r2.load(Ordering::SeqCst) {
                    continue;
                }
                let cut = c2.lock().unwrap().clone();
                let frozen = f2.lock().unwrap().clone();
                let stop = s2.clone();
                tokio::spawn(async move {
                    let Ok(up) = TcpStream::connect(upstream).await else { return };
                    let _ = (s.set_nodelay(true), up.set_nodelay(true));
                    let (mut ri, mut wi) = s.into_split();
                    let (mut ru, mut wu) = up.into_split();
                    tokio::select! {
                        _ = tokio::io::copy(&mut ri, &mut wu) => {}
                        _ = tokio::io::copy(&mut ru, &mut wi) => {}
                        _ = cut.cancelled() => {}
                        _ = stop.cancelled() => {}
                        _ = frozen.cancelled() => {
                            tokio::select! {
                                _ = cut.cancelled() => {}
                                _ = stop.cancelled() => {}
                            }
                        }
                    }
                    drop((ri, wi, ru, wu));
                });
            }
        });
        Proxy { addr, cut, freeze, refuse, stop }
    }

    pub fn path(&self) -> Path {
        Path::new("p", format!("ws://{}/hub", self.addr)).unwrap()
    }

    pub fn cut(&self) {
        let old = std::mem::take(&mut *self.cut.lock().unwrap());
        old.cancel();
    }

    pub fn freeze(&self) {
        let old = std::mem::take(&mut *self.freeze.lock().unwrap());
        old.cancel();
    }

    pub fn refuse(&self, on: bool) {
        self.refuse.store(on, Ordering::SeqCst);
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

// ═════════════ 参数 ═════════════

/// 测试用的连接层参数：心跳 300 毫秒，Hub 重启后 300、600 毫秒补探。
pub fn fast_conn(paths: Vec<Path>, token: &str) -> ConnConfig {
    ConnConfig {
        paths,
        token: Token::new(token),
        hb: ms(300),
        pong_timeout: ms(1000),
        dial_timeout: secs(3),
        probe_timeout: secs(3),
        probe_pings: 3,
        ping_timeout: ms(1000),
        probe_gap: ms(20),
        reprobe: secs(60),
        switch_ratio: 0.7,
        switch_min_gain_ms: 150.0,
        switch_confirm: 2,
        degraded_cooldown: secs(1),
        restart_followups: vec![ms(300), ms(600)],
        max_message: 1 << 20,
        tls: None,
        auth: None,
    }
}

/// 调快的 Link 计时：判死 3 秒、恢复窗口 8 / 12 秒。
pub fn fast_timing() -> Timing {
    Timing {
        msg2_wait: secs(3),
        confirm_wait: secs(3),
        ping_interval: ms(500),
        dead_after: secs(3),
        write_timeout: secs(3),
        ack_stall: secs(20),
        recover_initiator: secs(8),
        recover_responder: secs(12),
        end_wait_peer: ms(800),
        end_max: secs(4),
        switch_gap: ms(500),
        extra_route_grace: secs(2),
        resume_backoff: vec![ms(50), ms(200), ms(500), secs(1)],
        new_backoff: vec![ms(200), ms(500), secs(1), secs(2)],
        dial_timeout: secs(10),
        relay_paired_wait: secs(5),
        relay_header_wait: secs(3),
        ..Timing::default()
    }
}

/// `LinkHost` 的参数：计时调快、不开 QUIC（只测 Relay）。
#[allow(clippy::field_reassign_with_default)]
pub fn host_cfg(t: Timing) -> HostConfig {
    let mut c = HostConfig::default();
    c.timing = t;
    c.quic_bind = None;
    c
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64
}

// ═════════════ 测试名册 ═════════════

/// 用 pa-e2e 建的测试名册：一台 device 签所有条目（创世、加 node、吊销）。条目按顺序放在 `entries` 里，发到 Hub 的
/// 名册会话就是真的同步路径；不经 Hub 的测试直接喂给 `E2eRoster::handle`。
pub struct TestRoster {
    pub dev: Identity,
    rk: RecoveryKey,
    local: pa_e2e::Roster,
    pub entries: Vec<Entry>,
}

impl TestRoster {
    pub fn new() -> TestRoster {
        let dev = Identity::generate("dev").unwrap();
        let rk = RecoveryKey::generate();
        let g = Entry::genesis(&dev, &rk, now_ms());
        let mut local = pa_e2e::Roster::new(g.hash());
        local.apply(g.bytes()).unwrap();
        TestRoster { dev, rk, local, entries: vec![g] }
    }

    pub fn genesis(&self) -> &Entry {
        &self.entries[0]
    }

    fn push(&mut self, e: Entry) -> Entry {
        self.local.apply(e.bytes()).unwrap();
        self.entries.push(e.clone());
        e
    }

    /// 加一个成员（device 签）。
    pub fn add(&mut self, m: pa_e2e::Member) -> Entry {
        let e = self.local.new_add(&self.dev, m, now_ms()).unwrap();
        self.push(e)
    }

    /// 吊销一个成员（device 签）。
    pub fn revoke(&mut self, f: pa_e2e::Fpr) -> Entry {
        let e = self.local.new_revoke(&self.dev, f, false, now_ms()).unwrap();
        self.push(e)
    }

    /// 用恢复密钥吊销（device 不能吊销别的 device）。
    pub fn revoke_by_recovery(&mut self, f: pa_e2e::Fpr) -> Entry {
        let e = self.local.new_revoke(&self.rk, f, false, now_ms()).unwrap();
        self.push(e)
    }

    /// 用单身份便捷入口打开共享名册与成员会话（状态里钉住创世、存在内存里）。
    pub fn open_single(&self, id: Identity) -> (Arc<SharedRoster>, Arc<MemberSession>) {
        let st = pa_e2e::new_state(id.cid(), Some(self.genesis()));
        SharedRoster::open_single_mem(id, Some(&st), Box::new(MemStore::new()), SharedRosterConfig::default(), MemberConfig::default())
            .unwrap()
    }
}

/// 名册头 `head` 后面接上条目 `e` 以后的真名册头。device 经 Link 报的更新名册头要先造好条目再算：名册长到那一条时本端核对
/// 累积哈希，编的哈希会被当成分叉冻结（`docs/specs/e2e.md` §4.1「对端名册头检查点」）。
pub fn head_after(head: pa_link::RosterHead, e: &Entry) -> pa_link::RosterHead {
    let h = pa_e2e::roster::next_head(&pa_e2e::Head { n: head.n, h: head.acc }, e);
    pa_link::RosterHead { n: h.n, acc: h.h }
}

/// device 往 Hub 的名册会话发条目（信箱客户端，cid `dev`）。
pub struct Publisher {
    pub c: Client,
    conv: String,
    _streams: pa_client::mailbox::Streams,
}

impl Publisher {
    pub fn start(paths: Vec<Path>, token: &str) -> Publisher {
        let mut cfg = Config::new("dev", fast_conn(paths, token));
        cfg.kind = "device".into();
        let (c, s) = Client::start(cfg).unwrap();
        Publisher { c, conv: pa_e2e::DEFAULT_ROSTER_CONV.into(), _streams: s }
    }

    /// 发出去、等 Hub 收下。
    pub async fn publish(&self, es: &[Entry]) {
        for e in es {
            self.c.publish(&self.conv, e.bytes().to_vec()).await.unwrap();
        }
        wait_for("名册条目进了 Hub", secs(10), || self.c.pending() == 0).await;
    }
}

// ═════════════ 一个节点宿主 ═════════════

/// 回显服务：读到什么写回什么，读到 EOF 后关写方向。
pub fn echo(node: &LinkNode) {
    node.handle("echo", |req: OpenRequest| async move {
        let Ok(mut ch) = req.accept(b"").await else { return };
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match ch.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if ch.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            }
        }
        let _ = ch.shutdown().await;
    })
    .unwrap();
}

/// 一个节点宿主：一个 node 身份、它的信箱客户端（收信令、同步名册）、一份共享名册、`LinkHost` 和 `LinkNode`。
pub struct Agent {
    pub cid: String,
    pub client: Client,
    pub member: Arc<MemberSession>,
    pub roster: Arc<E2eRoster>,
    pub host: LinkHost,
    pub node: LinkNode,
    pub pump: JoinHandle<()>,
}

impl Agent {
    /// 起信箱客户端、等名册同步到「追平、自己在册」，再建 `LinkHost` / `LinkNode`（挂上回显服务）。
    pub async fn start(r: &TestRoster, id: Identity, paths: Vec<Path>, token: &str, t: Timing) -> Agent {
        let cid = id.cid().to_owned();
        let (shared, member) = r.open_single(id);
        let roster = E2eRoster::from_shared(shared).unwrap();
        let mut cfg = Config::new(cid.clone(), fast_conn(paths, token));
        cfg.signals = true;
        cfg.replay = roster.replay_convs();
        let (client, s) = Client::start(cfg).unwrap();
        let pump = tokio::spawn(roster.clone().pump(s.inbox, s.events));
        wait_for(&format!("{cid} 的名册追平、自己在册"), secs(10), || {
            roster.state() == RosterState::CaughtUp && E2eIdentity::from_member(member.clone()).is_ok()
        })
        .await;
        let host = LinkHost::new(roster.clone(), Arc::new(SystemClock), host_cfg(t)).unwrap();
        let node =
            host.add_node(E2eIdentity::from_member(member.clone()).unwrap(), Some(HubSignaling::new(client.clone(), s.signals))).unwrap();
        echo(&node);
        Agent { cid, client, member, roster, host, node, pump }
    }

    /// 名册不经 Hub：把测试名册的条目直接喂给 `E2eRoster`、再报一个「名册会话一共这么多条」的 welcome（老 Hub 的用例）。
    /// 信箱客户端照样起（收信令、建 Relay 要用），只是不同步名册。
    pub async fn start_local(r: &TestRoster, id: Identity, paths: Vec<Path>, token: &str, t: Timing) -> Agent {
        let cid = id.cid().to_owned();
        let (shared, member) = r.open_single(id);
        let roster = E2eRoster::from_shared(shared).unwrap();
        feed_local(&roster, r);
        assert_eq!(roster.state(), RosterState::CaughtUp);
        let mut cfg = Config::new(cid.clone(), fast_conn(paths, token));
        cfg.signals = true;
        let (client, s) = Client::start(cfg).unwrap();
        let (inbox, events, signals) = (s.inbox, s.events, s.signals);
        let pump = tokio::spawn(async move {
            let _keep = (inbox, events);
            std::future::pending::<()>().await
        });
        let host = LinkHost::new(roster.clone(), Arc::new(SystemClock), host_cfg(t)).unwrap();
        let node =
            host.add_node(E2eIdentity::from_member(member.clone()).unwrap(), Some(HubSignaling::new(client.clone(), signals))).unwrap();
        echo(&node);
        Agent { cid, client, member, roster, host, node, pump }
    }

    pub async fn close(self) {
        self.host.close().await;
        self.pump.abort();
        let _ = self.client.close().await;
    }
}

/// 喂给 `E2eRoster` 的一条名册会话的消息（不经 Hub 时）。
pub fn roster_msg(seq: i64, body: &[u8]) -> Msg {
    Msg {
        conv: pa_e2e::DEFAULT_ROSTER_CONV.into(),
        seq,
        from: "dev".into(),
        cseq: seq,
        mid: format!("m{seq}"),
        ts: now_ms(),
        body: body.to_vec(),
    }
}

/// 把测试名册的条目按顺序喂给 `roster`（seq 从 1 起），再报 welcome：名册会话一共这么多条。
pub fn feed_local(roster: &E2eRoster, r: &TestRoster) {
    for (i, e) in r.entries.iter().enumerate() {
        assert_eq!(roster.handle(&roster_msg(i as i64 + 1, e.bytes())), pa_e2e::Handled::Consumed);
    }
    let n = r.entries.len() as i64;
    roster.on_welcome_seq(Some(n));
}

/// 两个在册 node（`node-a`、`node-b`）的测试名册，条目已经发到 Hub；两个节点宿主都连好。`a_paths` 给 A 换路径（经代理）。
pub struct Pair {
    pub roster: TestRoster,
    pub pubr: Publisher,
    pub a: Agent,
    pub b: Agent,
    pub fpr_b: pa_e2e::Fpr,
}

impl Pair {
    pub async fn start(hub: &Hub, a_paths: Option<Vec<Path>>, t: Timing) -> Pair {
        let mut roster = TestRoster::new();
        let ia = Identity::generate("node-a").unwrap();
        let ib = Identity::generate("node-b").unwrap();
        roster.add(ia.member(EKind::Node));
        roster.add(ib.member(EKind::Node));
        let fpr_b = ib.fpr();
        let pubr = Publisher::start(vec![hub.path()], &hub.token);
        pubr.publish(&roster.entries).await;
        let a = Agent::start(&roster, ia, a_paths.unwrap_or_else(|| vec![hub.path()]), &hub.token, t.clone()).await;
        let b = Agent::start(&roster, ib, vec![hub.path()], &hub.token, t).await;
        Pair { roster, pubr, a, b, fpr_b }
    }

    pub async fn close(self) {
        self.a.close().await;
        self.b.close().await;
        let _ = self.pubr.c.close().await;
    }
}

// ═════════════ 数据 ═════════════

pub fn pattern(n: usize, seed: u32) -> Vec<u8> {
    (0..n as u32).map(|i| (i.wrapping_mul(2654435761).wrapping_add(seed) >> 13) as u8).collect()
}

/// 经回显通道送 `data`（一块一块写，每块之后歇 `gap`），边写边读，返回读回来的。
pub async fn echo_through(node: &LinkNode, peer: &str, data: Vec<u8>, chunk: usize, gap: Duration) -> Vec<u8> {
    let ch = node.dial(peer, "echo", b"").await.expect("dial echo");
    let (mut r, mut w) = tokio::io::split(ch);
    let wt = tokio::spawn(async move {
        for c in data.chunks(chunk) {
            w.write_all(c).await.expect("write");
            if !gap.is_zero() {
                tokio::time::sleep(gap).await;
            }
        }
        w.shutdown().await.expect("shutdown");
        w
    });
    let mut got = Vec::new();
    r.read_to_end(&mut got).await.expect("read back");
    let _w = wt.await.unwrap();
    got
}

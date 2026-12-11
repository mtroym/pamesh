//! 名册放弃等待、分叉、信令排队、信令句柄和 Relay 令牌这几处的边界情况，都经真的 `pa-hub`（进程内）或注入时钟：
//!
//! - Link 报的更新名册头一直追不上，满 `ROSTER_WAIT` 放弃只靠每秒一次的后台检查发布；在册 device 在 Link 握手里报
//!   分叉 → 本端冻结，和别人的会话两边都结束（本端 BYE `lost`、通道 RESET `roster`，对方收到 BYE `lost`）；名册落后期间
//!   入站信令排着，追平以后接着处理（第一次就配上，不是等超时以后重发）。
//! - 交给网关的信令句柄拿着 `Client` 的一份强引用，只丢宿主自己那份不放锁，`close().await` 以后才放；换实例时同一个
//!   `hub_id` 要先 `remove_hub` 再 `add_hub`。
//! - 连 Relay 时令牌不对，Hub 回 403，交给 Link 的是 `RelayError::Http(403)`。

#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime};

use async_trait::async_trait;
use bytes::Bytes;
use pa_client::mailbox::{Client, Config};
use pa_e2e::{Entry, Identity, Kind as EKind, MemStore, MemberConfig, MemberSession, SharedRoster, SharedRosterConfig};
use pa_link::traits::{Caps, Epoch, HubMeta, Online, RelayConn, RelayError, RelayRole, Roster as _, SigError, SigIn, Signaling};
use pa_link::{ChannelReset, DialError, Fpr, LinkError, LinkHost, LocalReason, RosterHead, RosterState, SystemClock, Timing};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TryRecvError;

use super::common::*;
use crate::bridge::roster::{E2eIdentity, E2eRoster};
use crate::bridge::signaling::HubSignaling;

// ═════════════ 放弃等待只靠后台检查发布 ═════════════

/// 时钟可拨（系统时间加上 `shift` 秒）的共享名册 + 成员会话（单身份、内存存储）。
fn open_with_clock(r: &TestRoster, id: Identity, shift: &Arc<AtomicU64>) -> (Arc<SharedRoster>, Arc<MemberSession>) {
    let s = shift.clone();
    let clock: pa_e2e::Clock = Arc::new(move || SystemTime::now() + Duration::from_secs(s.load(Ordering::SeqCst)));
    let st = pa_e2e::new_state(id.cid(), Some(r.genesis()));
    let scfg = SharedRosterConfig { clock: clock.clone(), ..SharedRosterConfig::default() };
    let mcfg = MemberConfig { clock, events: None };
    SharedRoster::open_single_mem(id, Some(&st), Box::new(MemStore::new()), scfg, mcfg).unwrap()
}

/// 在册 device 在 Link 握手里报的更新名册头一直追不上：满 `ROSTER_WAIT` 放弃，`changes()` 由每秒一次的后台检查推动（这期间
/// 没人调 `state()`）；放弃过的序号再报不再让本端落后，更大的照常落后。
/// 不真等 120 秒，拨时钟。
#[tokio::test]
async fn newer_head_give_up_is_published_by_tick() {
    within(30, async {
        let mut r = TestRoster::new();
        let me = Identity::generate("node-a").unwrap();
        r.add(me.member(EKind::Node));
        let shift = Arc::new(AtomicU64::new(0));
        let (shared, _member) = open_with_clock(&r, me, &shift);
        let roster = E2eRoster::from_shared(shared).unwrap();
        feed_local(&roster, &r);
        let head = roster.head();
        let dev = Fpr(r.dev.fpr().0);
        roster.note_newer_head(&dev, RosterHead { n: head.n + 1, acc: [9; 32] });
        assert_eq!(roster.state(), RosterState::Behind);
        let mut rx = roster.changes();
        rx.borrow_and_update();
        shift.fetch_add(pa_e2e::ROSTER_WAIT.as_secs() + 1, Ordering::SeqCst);
        // 只等通知，不调 state()：后台检查每秒一次
        // 上限只防挂死：不发布就永远没有通知，区分靠「有没有」，不靠 10 秒
        tokio::time::timeout(secs(10), rx.changed()).await.expect("拨过 ROSTER_WAIT 以后 10 秒内没有通知").unwrap();
        assert_eq!(roster.state(), RosterState::CaughtUp, "放弃等它");
        roster.note_newer_head(&dev, RosterHead { n: head.n + 1, acc: [9; 32] });
        assert_eq!(roster.state(), RosterState::CaughtUp, "放弃过的序号不再让本端落后");
        roster.note_newer_head(&dev, RosterHead { n: head.n + 2, acc: [9; 32] });
        assert_eq!(roster.state(), RosterState::Behind, "更大的照常落后");
    })
    .await;
}

// ═════════════ device 在 Link 握手里报分叉 ═════════════

/// 在测试名册当前的名册头上由 device 另签一条加成员的条目，不进 `r.entries`：之后 `r.add` 的那条和它序号相同、内容不同。
fn fork_add(r: &TestRoster, m: pa_e2e::Member) -> Entry {
    let mut alt = pa_e2e::Roster::new(r.genesis().hash());
    for e in &r.entries {
        alt.apply(e.bytes()).unwrap();
    }
    alt.new_add(&r.dev, m, now_ms()).unwrap()
}

/// 同 `Agent::start_local`，只是名册按 `entries` 喂（可以是分叉的那份）：名册不经 Hub、一直报追平，信箱客户端照样连 Hub
/// （收信令、建 Relay）。
async fn start_with_entries(r: &TestRoster, id: Identity, entries: &[Entry], hub: &Hub) -> Agent {
    let cid = id.cid().to_owned();
    let (shared, member) = r.open_single(id);
    let roster = E2eRoster::from_shared(shared).unwrap();
    for (i, e) in entries.iter().enumerate() {
        assert_eq!(roster.handle(&roster_msg(i as i64 + 1, e.bytes())), pa_e2e::Handled::Consumed);
    }
    roster.on_welcome_seq(Some(entries.len() as i64));
    assert_eq!(roster.state(), RosterState::CaughtUp);
    let mut cfg = Config::new(cid.clone(), fast_conn(vec![hub.path()], &hub.token));
    cfg.signals = true;
    let (client, s) = Client::start(cfg).unwrap();
    let (inbox, events, signals) = (s.inbox, s.events, s.signals);
    let pump = tokio::spawn(async move {
        let _keep = (inbox, events);
        std::future::pending::<()>().await
    });
    let host = LinkHost::new(roster.clone(), Arc::new(SystemClock), host_cfg(fast_timing())).unwrap();
    let node = host.add_node(E2eIdentity::from_member(member.clone()).unwrap(), Some(HubSignaling::new(client.clone(), signals))).unwrap();
    echo(&node);
    Agent { cid, client, member, roster, host, node, pump }
}

/// 通道上回显一次：确认通道是通的。
async fn ping(ch: &mut pa_link::Channel) {
    ch.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    ch.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");
}

/// A、B 之间有会话、两个方向各开着一条通道。A 连在册 device `dev2`，`dev2` 的名册和 A 在同一个序号上分了叉（同一台 device
/// 签了两条不同的条目）：`dev2` 在握手第 2 条里报的名册头就是分叉证据（确认之后第 1 条的名册头检查），
/// A 的名册冻结，A 的 Dial 报名册没就绪。名册冻结时受影响的会话立即结束：A 和 B 的会话两边都结束，A 这边的通道 RESET `roster`，B 收到 BYE `lost`，
/// 它的通道 RESET `lost`；B 当场结束（不是等判死、等恢复窗口到点）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn device_fork_over_link_ends_sessions_both_sides() {
    within(90, async {
        let hub = Hub::start().await;
        let mut p = Pair::start(&hub, None, fast_timing()).await;
        let dev2 = Identity::generate("dev2").unwrap();
        let e = p.roster.add(dev2.member(EKind::Device));
        p.pubr.publish(&[e]).await;
        let mut forked = p.roster.entries.clone();
        forked.push(fork_add(&p.roster, Identity::generate("node-x").unwrap().member(EKind::Node)));
        let e = p.roster.add(Identity::generate("node-c").unwrap().member(EKind::Node));
        p.pubr.publish(&[e]).await;
        let n = (p.roster.entries.len() - 1) as u32;
        for ag in [&p.a, &p.b] {
            wait_for("名册经 Hub 同步到最新", secs(10), || ag.roster.head().n == n && ag.roster.state() == RosterState::CaughtUp).await;
        }
        let mut ch_a = p.a.node.dial("node-b", "echo", b"").await.unwrap();
        let mut ch_b = p.b.node.dial("node-a", "echo", b"").await.unwrap();
        ping(&mut ch_a).await;
        ping(&mut ch_b).await;
        assert_eq!((p.a.node.sessions().len(), p.b.node.sessions().len()), (1, 1));
        let d = start_with_entries(&p.roster, dev2, &forked, &hub).await;
        wait_for("dev2 连上 Hub", secs(10), || d.client.current().is_some_and(|c| c.caps.iter().any(|x| x == "relay"))).await;

        let r = p.a.node.dial_timeout("dev2", "echo", b"", secs(15)).await;
        eprintln!("A 连名册分了叉的 dev2：{:?}", r.as_ref().err());
        assert_eq!(r.err(), Some(DialError::RosterNotReady));
        assert_eq!(p.a.roster.state(), RosterState::Frozen, "在册 device 报的分叉冻结 A");
        let t0 = Instant::now();
        // 6 秒：B 没收到 BYE 时最早要等恢复窗口到点（`recover_initiator` 8 秒、`recover_responder` 12 秒）才结束，
        // 6 秒照样分得开，又给机器忙留了余量
        wait_for("A 的会话结束", secs(6), || p.a.node.sessions().is_empty()).await;
        wait_for("B 收到 BYE lost、会话当场结束", secs(6), || p.b.node.sessions().is_empty()).await;
        eprintln!("A 冻结到两边会话都结束：{:?}", t0.elapsed());
        let mut buf = [0u8; 4];
        assert!(ch_a.read(&mut buf).await.is_err() && ch_b.read(&mut buf).await.is_err(), "通道跟着会话结束");
        assert!(matches!(ch_a.reset_reason(), Some(ChannelReset::Local(LocalReason::Roster))), "{:?}", ch_a.reset_reason());
        assert!(matches!(ch_b.reset_reason(), Some(ChannelReset::Local(LocalReason::Lost))), "{:?}", ch_b.reset_reason());
        assert_eq!(p.a.node.dial("node-b", "echo", b"").await.err(), Some(DialError::RosterNotReady), "冻结期间不建新会话");
        assert_eq!(p.b.roster.state(), RosterState::CaughtUp, "B 的名册不受影响");
        d.close().await;
        p.close().await;
    })
    .await;
}

// ═════════════ 名册落后期间入站信令排队 ═════════════

/// 包一层 `HubSignaling`，数一数交给 Link 的入站信令（`incoming` 转一手）：用来确认信令确实是在名册落后期间到的。
struct Tap {
    inner: Arc<HubSignaling>,
    seen: Arc<AtomicUsize>,
}

#[async_trait]
impl Signaling for Tap {
    fn caps(&self) -> Caps {
        self.inner.caps()
    }

    async fn sig(&self, to: &str, body: Bytes) -> Result<u32, SigError> {
        self.inner.sig(to, body).await
    }

    fn incoming(&self) -> mpsc::Receiver<SigIn> {
        let mut rx = self.inner.incoming();
        let (tx, out) = mpsc::channel(64);
        let seen = self.seen.clone();
        tokio::spawn(async move {
            while let Some(m) = rx.recv().await {
                seen.fetch_add(1, Ordering::SeqCst);
                if tx.send(m).await.is_err() {
                    return;
                }
            }
        });
        out
    }

    async fn who(&self) -> Result<Online, SigError> {
        self.inner.who().await
    }

    async fn relay(&self, rid: [u8; 16], role: RelayRole) -> Result<Box<dyn RelayConn>, RelayError> {
        self.inner.relay(rid, role).await
    }

    fn epoch(&self) -> Epoch {
        self.inner.epoch()
    }

    fn refresh(&self) {
        self.inner.refresh()
    }

    fn hub_meta(&self) -> HubMeta {
        self.inner.hub_meta()
    }
}

/// 同 `Agent::start`（名册经 Hub 同步），只是信令外面包一层 [`Tap`]，返回入站信令的计数。
async fn start_tapped(r: &TestRoster, id: Identity, hub: &Hub) -> (Agent, Arc<AtomicUsize>) {
    let cid = id.cid().to_owned();
    let (shared, member) = r.open_single(id);
    let roster = E2eRoster::from_shared(shared).unwrap();
    let mut cfg = Config::new(cid.clone(), fast_conn(vec![hub.path()], &hub.token));
    cfg.signals = true;
    cfg.replay = roster.replay_convs();
    let (client, s) = Client::start(cfg).unwrap();
    let pump = tokio::spawn(roster.clone().pump(s.inbox, s.events));
    wait_for(&format!("{cid} 的名册追平、自己在册"), secs(10), || {
        roster.state() == RosterState::CaughtUp && E2eIdentity::from_member(member.clone()).is_ok()
    })
    .await;
    let seen = Arc::new(AtomicUsize::new(0));
    let tap: Arc<dyn Signaling> = Arc::new(Tap { inner: HubSignaling::new(client.clone(), s.signals), seen: seen.clone() });
    let host = LinkHost::new(roster.clone(), Arc::new(SystemClock), host_cfg(fast_timing())).unwrap();
    let node = host.add_node(E2eIdentity::from_member(member.clone()).unwrap(), Some(tap)).unwrap();
    echo(&node);
    (Agent { cid, client, member, roster, host, node, pump }, seen)
}

/// A 的名册落后（在册 device 报了更新的名册头）时 B 来连：B 的信令经真 Hub 到了 A，A 排着、不连 Relay；device 把下一条名册
/// 条目发到 Hub、A 同步到追平以后，排着的那条信令接着处理（`docs/specs/link-protocol.md` §3.2「入站 Relay 信令先排队、
/// 追平后才连」）。
/// 第一次就配上：B 的 Dial 在 `relay_paired_wait` 之内成功、A 只收到一条信令、Hub 上只多了一次 `relay_pair`（不是 B 等超时
/// 以后换 rid 重发的）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn behind_queues_signal_until_caught_up() {
    within(90, async {
        let hub = Hub::start().await;
        let mut r = TestRoster::new();
        let ia = Identity::generate("node-a").unwrap();
        let ib = Identity::generate("node-b").unwrap();
        r.add(ia.member(EKind::Node));
        r.add(ib.member(EKind::Node));
        let pubr = Publisher::start(vec![hub.path()], &hub.token);
        pubr.publish(&r.entries).await;
        let (a, seen) = start_tapped(&r, ia, &hub).await;
        // B 等配对、等 Dial 都放长：B 要是等超时换 rid 重发，A 会收到第 2 条信令，Dial 也会超过 15 秒
        let tb = Timing { relay_paired_wait: secs(15), dial_timeout: secs(40), ..fast_timing() };
        let b = Agent::start(&r, ib, vec![hub.path()], &hub.token, tb.clone()).await;
        wait_for("两边都连上 Hub", secs(10), || a.client.current().is_some() && b.client.current().is_some()).await;
        // device 报的是真名册头：下一条（加 node-c）先造好，等信令排上了再发到 Hub
        let e = r.add(Identity::generate("node-c").unwrap().member(EKind::Node));
        a.roster.note_newer_head(&Fpr(r.dev.fpr().0), head_after(a.roster.head(), &e));
        assert_eq!(a.roster.state(), RosterState::Behind, "device 报了更新的名册头：A 落后");

        let pairs_before = hub.count_ev("relay_pair");
        let t0 = Instant::now();
        let bn = b.node.clone();
        let dial = tokio::spawn(async move { bn.dial_timeout("node-a", "echo", b"", secs(40)).await });
        wait_for("B 的信令在 A 落后期间到了 A", secs(5), || seen.load(Ordering::SeqCst) >= 1).await;
        tokio::time::sleep(ms(300)).await;
        assert!(a.node.sessions().is_empty() && !dial.is_finished(), "落后期间信令排着，不连 Relay");
        assert_eq!(hub.count_ev("relay_pair"), pairs_before);
        assert_eq!(a.roster.state(), RosterState::Behind);

        pubr.publish(&[e]).await;
        let mut ch = dial.await.unwrap().expect("A 追平以后接着处理排着的信令，B 连上");
        let dt = t0.elapsed();
        eprintln!("B 发信令到连上：{dt:?}（A 收到 {} 条信令）", seen.load(Ordering::SeqCst));
        assert!(dt < tb.relay_paired_wait, "第一次就配上，不是等超时以后重发的：{dt:?}");
        assert_eq!(seen.load(Ordering::SeqCst), 1, "A 只收到 B 的一条信令，B 没有换 rid 重发");
        assert_eq!(hub.count_ev("relay_pair"), pairs_before + 1, "{}", hub.events());
        assert_eq!(a.roster.state(), RosterState::CaughtUp);
        ping(&mut ch).await;
        drop(ch);
        a.close().await;
        b.close().await;
        let _ = pubr.c.close().await;
    })
    .await;
}

// ═════════════ 信令句柄拿着 Client 的强引用 ═════════════

/// 交给网关的信令句柄拿着 `Client` 的一份强引用：宿主只丢自己手里那份，驱动照跑、状态文件锁不放（同一个状态文件起不来）、
/// 事件流不关；在任意一份克隆上 `close().await` 以后锁当场放掉、事件流到头，这边的信令和 Relay 报不可用
/// （`GateSignaling::mailbox` 文档里的写法）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signaling_keeps_client_until_close() {
    within(30, async {
        let hub = Hub::start().await;
        let dir = TmpDir::new("sig-close");
        let mut cfg = Config::new("s-a", fast_conn(vec![hub.path()], &hub.token));
        cfg.signals = true;
        cfg.state_path = Some(dir.0.join("a.json"));
        let (client, s) = Client::start(cfg.clone()).unwrap();
        let a = HubSignaling::new(client, s.signals);
        let (_inbox, mut events) = (s.inbox, s.events);
        wait_for("连上", secs(10), || a.caps().relay).await;
        tokio::time::sleep(ms(300)).await;
        match Client::start(cfg.clone()) {
            Err(e) => assert!(e.is_locked(), "{e}"),
            Ok(_) => panic!("信令句柄还拿着 Client：同一个状态文件不该起得来"),
        }
        assert!(a.caps().relay, "驱动照跑、连接不断");
        assert!(!matches!(events.try_recv(), Err(TryRecvError::Disconnected)), "宿主那份丢了，事件流不该关");
        a.client().close().await.unwrap();
        let (again, _s2) = Client::start(cfg).expect("close 完锁就放了");
        let drained = tokio::time::timeout(secs(5), async { while events.recv().await.is_some() {} }).await;
        assert!(drained.is_ok(), "close 以后 5 秒内事件流没有到头");
        assert_eq!(a.caps(), Caps::default());
        assert!(matches!(a.sig("s-b", Bytes::from_static(b"x")).await, Err(SigError::Unavailable(_))));
        assert!(matches!(a.relay([7u8; 16], RelayRole::Initiator { jh: [7u8; 32] }).await.err(), Some(RelayError::Unavailable(_))));
        let _ = again.close().await;
    })
    .await;
}

/// 换实例的完整写法（`GateSignaling::mailbox` 文档）：旧的 `Client` close 以后，它的信令句柄还占着节点
/// Hub 表里同一个 `hub_id` 的位置（`close` 不摘），直接 `add_hub` 新的报重复；`remove_hub` 摘掉以后同一个 `hub_id` 挂得上，
/// B 经 A 新的信箱客户端连得上 A。名册不经 Hub（`start_local`），换信箱客户端不影响名册。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remove_hub_then_same_hub_id_added_again() {
    within(60, async {
        let hub = Hub::start().await;
        let mut r = TestRoster::new();
        let ia = Identity::generate("node-a").unwrap();
        let ib = Identity::generate("node-b").unwrap();
        r.add(ia.member(EKind::Node));
        r.add(ib.member(EKind::Node));
        let a = Agent::start_local(&r, ia, vec![hub.path()], &hub.token, fast_timing()).await;
        let b = Agent::start_local(&r, ib, vec![hub.path()], &hub.token, fast_timing()).await;
        wait_for("两边都连上 Hub", secs(10), || a.client.current().is_some() && b.client.current().is_some()).await;

        a.client.close().await.unwrap();
        let mut cfg = Config::new(a.cid.clone(), fast_conn(vec![hub.path()], &hub.token));
        cfg.signals = true;
        let (client, s) = Client::start(cfg).unwrap();
        let _keep = (s.inbox, s.events);
        let fresh = HubSignaling::new(client.clone(), s.signals);
        let hub_id = fresh.hub_meta().hub_id;
        assert_eq!(a.node.hubs().len(), 1);
        assert!(matches!(a.node.add_hub(fresh.clone()), Err(LinkError::DuplicateHub)), "close 不摘：旧的还占着同一个 hub_id");
        assert!(a.node.remove_hub(&hub_id));
        a.node.add_hub(fresh.clone()).expect("摘掉以后同一个 hub_id 挂得上");
        assert_eq!(a.node.hubs().len(), 1);
        wait_for("A 新的信箱客户端连上", secs(10), || fresh.caps().relay).await;
        let mut ch = b.node.dial("node-a", "echo", b"").await.expect("B 经 A 新的信箱客户端连上 A");
        ping(&mut ch).await;
        drop(ch);
        a.close().await;
        b.close().await;
        let _ = client.close().await;
    })
    .await;
}

// ═════════════ Relay 令牌不对 → Http(403) ═════════════

/// 本机 TCP 代理，当成通往 Hub 的一条路径：`/hub` 原样转发；连 `/relay` 的请求把请求行里的令牌 `k=<token>` 换成错的再转给
/// Hub。返回路径和改过几条请求。
async fn bad_relay_token_proxy(upstream: SocketAddr, token: String) -> (pa_client::Path, Arc<AtomicUsize>) {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let rewrote = Arc::new(AtomicUsize::new(0));
    let rw = rewrote.clone();
    tokio::spawn(async move {
        while let Ok((mut down, _)) = ln.accept().await {
            let (token, rw) = (token.clone(), rw.clone());
            tokio::spawn(async move {
                let Ok(mut up) = TcpStream::connect(upstream).await else { return };
                let mut line = Vec::new();
                let mut b = [0u8; 1];
                while !line.ends_with(b"\r\n") {
                    if line.len() > 8192 || down.read_exact(&mut b).await.is_err() {
                        return;
                    }
                    line.push(b[0]);
                }
                let mut line = String::from_utf8_lossy(&line).into_owned();
                let k = format!("k={token}");
                if line.starts_with("GET /relay") && line.contains(&k) {
                    line = line.replace(&k, "k=wrong-token-000000000000");
                    rw.fetch_add(1, Ordering::SeqCst);
                }
                if up.write_all(line.as_bytes()).await.is_ok() {
                    let _ = tokio::io::copy_bidirectional(&mut down, &mut up).await;
                }
            });
        }
    });
    (pa_client::Path::new("bad-relay-k", format!("ws://{addr}/hub")).unwrap(), rewrote)
}

/// `HubSignaling::relay` 连 Relay 时令牌不对：Hub 回 403，交给 Link 的是 `RelayError::Http(403)`，不是笼统的 `Unavailable`
/// （关闭码、HTTP 状态码原样交上去）。代理只改 `/relay` 那条请求的令牌，信箱连接照常。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_with_bad_token_reports_http_403() {
    within(30, async {
        let hub = Hub::start().await;
        let (path, rewrote) = bad_relay_token_proxy(hub.addr, hub.token.clone()).await;
        let mut c = Config::new("s-a", fast_conn(vec![path], &hub.token));
        c.signals = true;
        let (client, s) = Client::start(c).unwrap();
        let a = HubSignaling::new(client.clone(), s.signals);
        let _keep = (s.inbox, s.events);
        wait_for("信箱经代理连上", secs(10), || a.caps().relay).await;
        let r = a.relay(*b"bad-token-relay1", RelayRole::Initiator { jh: [1u8; 32] }).await.err();
        assert_eq!(r, Some(RelayError::Http(403)));
        assert_eq!(rewrote.load(Ordering::SeqCst), 1, "确实是改了令牌的那条 /relay 请求");
        let _ = client.close().await;
    })
    .await;
}

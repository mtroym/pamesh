//! 平滑升级排空（`prepare_upgrade_drain`，`docs/specs/auto-upgrade.md` §6.1）与重启后同身份重连集成测试。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep, timeout};

use crate::consts::{BYE_REASON_UPGRADE, LINK_CRATE_VERSION, LINK_PROTOCOL_VERSION, Limits, MAX_BYE_REASON, Timing};
use crate::error::{ChannelReset, DialError, LinkError, LocalReason};
use crate::node::{HostConfig, LinkHost, LinkNode, OpenRequest, WrapFn};
use crate::testkit::{FakeHub, FakeNetEnv, FakeRoster, TestClock};
use crate::traits::Signaling;
use crate::transport::fault::{self, FaultCtl};
use crate::types::Kind;

fn install_echo(node: &LinkNode) {
    let res = node.handle("echo", |req: OpenRequest| async move {
        let Ok(mut ch) = req.accept(b"").await else { return };
        let mut buf = vec![0u8; 16 * 1024];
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
    });
    assert!(res.is_ok(), "register echo service");
}

fn install_hold(node: &LinkNode) -> mpsc::UnboundedReceiver<Option<ChannelReset>> {
    let (tx, rx) = mpsc::unbounded_channel();
    let res = node.handle("hold", move |req: OpenRequest| {
        let tx = tx.clone();
        async move {
            let Ok(mut ch) = req.accept(b"").await else { return };
            let mut buf = [0u8; 16];
            match ch.read(&mut buf).await {
                Ok(_) => {
                    let _ = tx.send(None);
                }
                Err(e) => {
                    let reset = e.get_ref().and_then(|x| x.downcast_ref::<ChannelReset>()).cloned();
                    let _ = tx.send(reset);
                }
            }
        }
    });
    assert!(res.is_ok(), "register hold service");
    rx
}

async fn roundtrip_echo(caller: &LinkNode, target_cid: &str, payload: &[u8]) {
    let ch = match caller.dial(target_cid, "echo", b"{}").await {
        Ok(c) => c,
        Err(e) => panic!("dial {target_cid}/echo failed: {e:?}"),
    };
    let (mut r, mut w) = tokio::io::split(ch);
    let data = payload.to_vec();
    let writer = tokio::spawn(async move {
        assert!(w.write_all(&data).await.is_ok(), "write echo payload");
        assert!(w.shutdown().await.is_ok(), "shutdown echo write half");
    });
    let mut got = Vec::new();
    assert!(r.read_to_end(&mut got).await.is_ok(), "read echo reply");
    assert!(writer.await.is_ok(), "echo writer task join");
    assert_eq!(got.as_slice(), payload);
}

async fn wait_for(desc: &str, limit: Duration, mut pred: impl FnMut() -> bool) {
    let deadline = Instant::now() + limit;
    while !pred() {
        assert!(Instant::now() < deadline, "timed out waiting for: {desc}");
        sleep(Duration::from_millis(10)).await;
    }
}

#[test]
fn consts_protocol_and_upgrade_reason_invariants() {
    assert_eq!(std::hint::black_box(LINK_PROTOCOL_VERSION), 1);
    assert_eq!(std::hint::black_box(LINK_CRATE_VERSION), env!("CARGO_PKG_VERSION"));
    assert!(!std::hint::black_box(LINK_CRATE_VERSION).is_empty());
    assert_eq!(std::hint::black_box(BYE_REASON_UPGRADE), "upgrade");
    assert!(std::hint::black_box(BYE_REASON_UPGRADE).len() < MAX_BYE_REASON);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_and_host_upgrade_drain_close_peer_promptly_and_reconnect_cleanly() {
    let outer = timeout(Duration::from_secs(30), async {
        let roster = FakeRoster::new();
        let ida = roster.add("peer-a", Kind::Node);
        let idb = roster.add("peer-b", Kind::Node);
        let clock = TestClock::new();
        let hub = FakeHub::new();

        // 故意保留生产默认长超时（dead_after = 45s，recover = 60s/90s），证明对端靠平滑排空立即感知关闭而非等心跳超时。
        let mk_cfg = || HostConfig {
            timing: Timing::default(),
            limits: Limits::default(),
            quic_bind: None,
            direct_enabled: false,
            ..HostConfig::default()
        };

        let Ok(ha) = LinkHost::new(roster.view(), clock.clone(), mk_cfg()) else {
            panic!("create host A");
        };
        let Ok(hb) = LinkHost::new(roster.view(), clock.clone(), mk_cfg()) else {
            panic!("create host B");
        };
        let Ok(a1) = ha.add_node(ida.clone(), Some(hub.client("peer-a") as Arc<dyn Signaling>)) else {
            panic!("add peer-a");
        };
        let Ok(b) = hb.add_node(idb, Some(hub.client("peer-b") as Arc<dyn Signaling>)) else {
            panic!("add peer-b");
        };
        install_echo(&a1);
        install_echo(&b);
        let mut hold_rx = install_hold(&b);

        roundtrip_echo(&a1, "peer-b", b"before-upgrade-1").await;
        let Ok(mut hold_ch) = a1.dial("peer-b", "hold", b"{}").await else {
            panic!("open standing hold channel");
        };
        assert_eq!(a1.sessions().len(), 1);
        assert_eq!(b.sessions().len(), 1);
        let paired_before = hub.relays_paired.load(Ordering::SeqCst);
        assert_eq!(paired_before, 1);

        // 1. 节点级 prepare_upgrade_drain：A 优雅排空，B 立即收到关闭且不进恢复窗口、不等 45s 心跳超时。
        //
        // 原来是「给 2 秒预算、再断言 2 秒内返回」，可排空本身就要等约 2 秒（预算给 8 秒时实测 2.003 s；给 2 秒时
        // 被截在 `routes_deadline` = 预算 − 10 ms），断言只剩 7–10 ms 余量，机器一抖就挂（见过 2.011s，在另一台机器上
        // 全量并发跑 3 次挂 2 次：2.005s、2.000041888s）。现在拆成两条互不相干的判据：
        //   - 真正要保的「对端立即感知关闭、不是等 45 秒心跳判死」：**排空还在跑的时候**就并发量 B 侧，窗口 2 秒对 45 秒；
        //   - 契约里的「全程耗时严格受 timeout 上界约束」：断言不超过预算加 300 ms 的调度余量，不再卡在 10 ms 的边上。
        const DRAIN_BUDGET: Duration = Duration::from_secs(2);
        const PEER_PROMPT: Duration = Duration::from_secs(2);
        const DRAIN_SLACK: Duration = Duration::from_millis(300);
        let t0 = Instant::now();
        let (_, peer_b_chan_end, peer_closed_at) = tokio::join!(
            a1.prepare_upgrade_drain(DRAIN_BUDGET),
            async {
                match timeout(PEER_PROMPT, hold_rx.recv()).await {
                    Ok(Some(v)) => (v, t0.elapsed()),
                    other => panic!("peer B hold channel did not close promptly: {other:?}"),
                }
            },
            async {
                wait_for("peer B session closed promptly without heartbeat wait", PEER_PROMPT, || b.sessions().is_empty()).await;
                t0.elapsed()
            },
        );
        let node_drain = t0.elapsed();
        assert_eq!(peer_b_chan_end.0, Some(ChannelReset::Local(LocalReason::Closing)));
        assert!(
            peer_b_chan_end.1 < PEER_PROMPT && peer_closed_at < PEER_PROMPT,
            "B 感知关闭太慢（像是在等 45 秒心跳判死）：通道 {:?}、会话 {peer_closed_at:?}",
            peer_b_chan_end.1
        );
        assert!(node_drain <= DRAIN_BUDGET + DRAIN_SLACK, "node drain took {node_drain:?}（预算 {DRAIN_BUDGET:?} + 余量 {DRAIN_SLACK:?}）");
        assert!(a1.sessions().is_empty());
        assert_eq!(ha.usage(), (0, 0));
        assert!(matches!(a1.dial("peer-b", "echo", b"").await, Err(DialError::Closed)));
        let local_err = hold_ch.read(&mut [0u8; 4]).await;
        assert!(local_err.is_err());
        assert_eq!(hub.relays_paired.load(Ordering::SeqCst), paired_before, "graceful drain must not trigger relay recovery");

        // 幂等重入：重复调用立即返回、不 panic
        let t_idem = Instant::now();
        a1.prepare_upgrade_drain(DRAIN_BUDGET).await;
        assert!(t_idem.elapsed() < Duration::from_millis(100), "重复调用应立即返回，实际 {:?}", t_idem.elapsed());

        // 2. 在同一宿主上用 A 的原身份重启新 LinkNode：双向建连与数据收发立即可用。
        let Ok(a2) = ha.add_node(ida.clone(), Some(hub.client("peer-a") as Arc<dyn Signaling>)) else {
            panic!("restart peer-a on existing host");
        };
        install_echo(&a2);
        roundtrip_echo(&a2, "peer-b", b"after-node-restart-a-to-b").await;
        roundtrip_echo(&b, "peer-a", b"after-node-restart-b-to-a").await;
        assert_eq!(a2.sessions().len(), 1);
        assert_eq!(b.sessions().len(), 1);

        // 3. 宿主级 prepare_upgrade_drain：整机重启前排空，随后全新 LinkHost + LinkNode 再次用 A 的身份重连 B。
        //    判据同上：B 侧并发量（立即感知关闭），耗时只断言守住上界。
        let t1 = Instant::now();
        let (_, host_peer_closed_at) = tokio::join!(ha.prepare_upgrade_drain(DRAIN_BUDGET), async {
            wait_for("peer B session closed after host drain", PEER_PROMPT, || b.sessions().is_empty()).await;
            t1.elapsed()
        });
        let host_drain = t1.elapsed();
        assert!(host_peer_closed_at < PEER_PROMPT, "宿主排空后 B 感知关闭用了 {host_peer_closed_at:?}");
        assert!(host_drain <= DRAIN_BUDGET + DRAIN_SLACK, "host drain took {host_drain:?}（预算 {DRAIN_BUDGET:?} + 余量 {DRAIN_SLACK:?}）");
        assert!(matches!(ha.add_node(ida.clone(), None), Err(LinkError::HostClosed)));

        let Ok(ha_fresh) = LinkHost::new(roster.view(), clock, mk_cfg()) else {
            panic!("create fresh host A");
        };
        let Ok(a3) = ha_fresh.add_node(ida, Some(hub.client("peer-a") as Arc<dyn Signaling>)) else {
            panic!("add peer-a on fresh host");
        };
        install_echo(&a3);
        roundtrip_echo(&a3, "peer-b", b"after-host-restart-a-to-b").await;
        roundtrip_echo(&b, "peer-a", b"after-host-restart-b-to-a").await;

        ha_fresh.prepare_upgrade_drain(Duration::from_secs(2)).await;
        hb.prepare_upgrade_drain(Duration::from_secs(2)).await;
    })
    .await;
    assert!(outer.is_ok(), "upgrade drain test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_upgrade_drain_bounds_timeout_when_peer_blackholed_and_stops_quic_tasks() {
    let outer = timeout(Duration::from_secs(20), async {
        let roster = FakeRoster::new();
        let ida = roster.add("blackhole-a", Kind::Node);
        let idb = roster.add("blackhole-b", Kind::Node);
        let clock = TestClock::new();
        let hub = FakeHub::new();
        let ctls: Arc<Mutex<Vec<Arc<FaultCtl>>>> = Arc::new(Mutex::new(Vec::new()));
        let ctls_wrap = ctls.clone();
        let wrap: WrapFn = Arc::new(move |_kind, t| {
            let ctl = FaultCtl::new();
            if let Ok(mut list) = ctls_wrap.lock() {
                list.push(ctl.clone());
            }
            fault::wrap(t, ctl)
        });

        let loopback_bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let mut cfg_a = HostConfig {
            quic_bind: Some(loopback_bind),
            direct_enabled: false,
            net_env: Some(FakeNetEnv::new(Vec::new())),
            wrap: Some(wrap),
            ..HostConfig::default()
        };
        cfg_a.direct.allow_loopback = true;
        let cfg_b = HostConfig { quic_bind: None, direct_enabled: false, ..HostConfig::default() };

        let Ok(ha) = LinkHost::new(roster.view(), clock.clone(), cfg_a) else {
            panic!("create host A with QUIC");
        };
        let Ok(hb) = LinkHost::new(roster.view(), clock.clone(), cfg_b) else {
            panic!("create host B");
        };
        let Ok(a) = ha.add_node(ida.clone(), Some(hub.client("blackhole-a") as Arc<dyn Signaling>)) else {
            panic!("add blackhole-a");
        };
        let Ok(b) = hb.add_node(idb, Some(hub.client("blackhole-b") as Arc<dyn Signaling>)) else {
            panic!("add blackhole-b");
        };
        install_echo(&a);
        install_echo(&b);
        roundtrip_echo(&a, "blackhole-b", b"warm-session").await;

        // 模拟对端彻底静默且写阻塞：END 无法收到确认，排空必须在给定 timeout 上界附近兜底收敛。
        if let Ok(list) = ctls.lock() {
            for c in list.iter() {
                c.blackhole(true);
                c.stall(true);
            }
        }

        let drain_budget = Duration::from_millis(250);
        let started = Instant::now();
        ha.prepare_upgrade_drain(drain_budget).await;
        let elapsed = started.elapsed();
        assert!(elapsed < Duration::from_millis(1000), "drain must respect timeout budget, got {elapsed:?}");
        assert!(matches!(ha.add_node(ida.clone(), None), Err(LinkError::HostClosed)));

        // 重启全新宿主后，原身份可立即穿过旧实例残留与 B 重建新会话（B 侧通过新实例号自动淘汰旧会话）。
        let Ok(ha2) = LinkHost::new(roster.view(), clock, HostConfig { quic_bind: None, direct_enabled: false, ..HostConfig::default() })
        else {
            panic!("create replacement host A");
        };
        let Ok(a2) = ha2.add_node(ida, Some(hub.client("blackhole-a") as Arc<dyn Signaling>)) else {
            panic!("add replacement blackhole-a");
        };
        install_echo(&a2);
        roundtrip_echo(&a2, "blackhole-b", b"recovered-after-blackhole-drain").await;

        ha2.prepare_upgrade_drain(Duration::from_secs(1)).await;
        hb.prepare_upgrade_drain(Duration::from_secs(1)).await;
    })
    .await;
    assert!(outer.is_ok(), "blackhole drain test timed out");
}

//! 对外冻结的 API（`docs/specs/link-protocol.md` §4、§5）：按 Hub 拆分的 `Signaling`（`add_node_hubs` / `add_hub` /
//! `remove_hub` 的单 Hub shim）、`PeerInfo.net`、`ConnPolicy` 默认 no-op。
use super::*;
use crate::testkit::{FakeHub, FakeRoster, FakeSignaling, TestClock};
use crate::traits::{
    AllowAllPolicy, Caps, Clock as _, ConnPolicy, Epoch, HubZone, Online, RelayConn, RelayError, RelayRole, Roster as _, SigError, SigIn,
};
use crate::types::{ConnDecision, ConnDir, ConnReq, ConnStage, Kind, PeerInfo};
use async_trait::async_trait;
use tokio::sync::mpsc;

/// 给假信令套上 `hub_id`（其余全部原样转发）。
struct Named {
    inner: Arc<FakeSignaling>,
    meta: HubMeta,
}

fn named(hub: &Arc<FakeHub>, cid: &str, hub_id: &str) -> Arc<dyn Signaling> {
    Arc::new(Named { inner: hub.client(cid), meta: HubMeta { hub_id: hub_id.into(), zone: HubZone::Public, rtt_ms: Some(7) } })
}

#[async_trait]
impl Signaling for Named {
    fn caps(&self) -> Caps {
        self.inner.caps()
    }
    async fn sig(&self, to: &str, body: Bytes) -> Result<u32, SigError> {
        self.inner.sig(to, body).await
    }
    fn incoming(&self) -> mpsc::Receiver<SigIn> {
        self.inner.incoming()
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
        self.meta.clone()
    }
}

fn host(roster: &Arc<FakeRoster>) -> LinkHost {
    LinkHost::new(roster.clone(), TestClock::new(), HostConfig { quic_bind: None, ..Default::default() }).unwrap()
}

fn ids(n: &LinkNode) -> Vec<String> {
    n.hubs().into_iter().map(|m| m.hub_id).collect()
}

#[tokio::test(flavor = "current_thread")]
async fn add_node_hubs_registers_primary_first_and_rejects_duplicates() {
    let roster = FakeRoster::new();
    let idb = roster.add("b", Kind::Node);
    let host = host(&roster);
    let hub = FakeHub::new();
    // 同一组里 hub_id 重复：报错，什么都不改（这个 cid 之后照样能加）
    let r = host.add_node_hubs(idb.clone(), vec![named(&hub, "b", "hub-a"), named(&hub, "b", "hub-a")]);
    assert!(matches!(r, Err(LinkError::DuplicateHub)), "{:?}", r.err());
    assert!(host.inner.node("b").is_none());
    let b = host.add_node_hubs(idb.clone(), vec![named(&hub, "b", "hub-a"), named(&hub, "b", "hub-b")]).unwrap();
    assert_eq!(ids(&b), ["hub-a", "hub-b"], "按登记顺序挂载");
    assert_eq!(b.hubs()[0].zone, HubZone::Public);
    assert_eq!(b.hubs()[0].rtt_ms, Some(7));
    // 每台 Hub 各自启动独立的信令接收协程和 Hub 监控协程
    {
        let hubs = lock(&b.node().hubs);
        assert_eq!(hubs.len(), 2);
        assert!(hubs.iter().all(|h| h.sig_task.is_some() && h.hub_task.is_some()));
    }
    // add_hub：已登记的重复都拒；新的登记并启动后台协程
    assert!(matches!(b.add_hub(named(&hub, "b", "hub-a")), Err(LinkError::DuplicateHub)));
    assert!(matches!(b.add_hub(named(&hub, "b", "hub-b")), Err(LinkError::DuplicateHub)));
    b.add_hub(named(&hub, "b", "hub-c")).unwrap();
    assert_eq!(ids(&b), ["hub-a", "hub-b", "hub-c"]);
    // remove_hub：任意一台（含第一台 hub-a）都可以运行期摘除，摘第二次是 false
    assert!(b.remove_hub("hub-c"));
    assert!(!b.remove_hub("hub-c"));
    assert!(b.remove_hub("hub-a"), "支持动态摘除第一台 Hub");
    assert!(!b.remove_hub("hub-a"));
    assert_eq!(ids(&b), ["hub-b"]);
    assert!(b.remove_hub("hub-b"));
    assert!(ids(&b).is_empty());
    b.close().await;
    assert!(matches!(b.add_hub(named(&hub, "b", "hub-d")), Err(LinkError::NodeClosed)), "关了以后不再登记");
}

#[tokio::test(flavor = "current_thread")]
async fn add_node_is_thin_delegate() {
    let roster = FakeRoster::new();
    let ida = roster.add("a", Kind::Node);
    let idb = roster.add("b", Kind::Node);
    let host = host(&roster);
    let hub = FakeHub::new();
    // 没有 Hub：等价于 add_node(id, None)
    let a = host.add_node_hubs(ida, vec![]).unwrap();
    assert!(a.hubs().is_empty() && lock(&a.node().hubs).is_empty());
    // 单 Hub 的老用法：hub_meta 是默认的空 HubMeta
    let s: Arc<dyn Signaling> = hub.client("b");
    let b = host.add_node(idb, Some(s)).unwrap();
    assert_eq!(b.hubs(), vec![HubMeta::default()]);
    assert!(lock(&b.node().hubs).first().is_some_and(|h| h.sig_task.is_some() && h.hub_task.is_some()));
    host.close().await;
}

#[tokio::test(flavor = "current_thread")]
async fn peer_info_carries_roster_genesis() {
    let roster = FakeRoster::new();
    let ida = roster.add("a", Kind::Node);
    let idb = roster.add("b", Kind::Node);
    let host = host(&roster);
    let a = host.add_node(ida, None).unwrap();
    let b = host.add_node(idb, None).unwrap();
    let (tx, mut rx) = mpsc::channel::<(PeerInfo, Channel)>(1);
    b.handle("svc", move |req: OpenRequest| {
        let tx = tx.clone();
        async move {
            let p = req.peer();
            if let Ok(ch) = req.accept(b"").await {
                let _ = tx.send((p, ch)).await;
            }
        }
    })
    .unwrap();
    let ch = a.dial("b", "svc", b"").await.unwrap();
    let want = NetGenesis(roster.genesis());
    assert_eq!(ch.peer().net, want);
    assert_eq!(ch.peer().cid, "b");
    let (p, _bch) = rx.recv().await.unwrap();
    assert_eq!(p.net, want, "处理函数看到的对端也带着网");
    assert_eq!(p.cid, "a");
    host.close().await;
}

#[test]
fn conn_policy_defaults_are_noop() {
    assert!(HostConfig::default().policy.is_none());
    assert_eq!(ConnDecision::allow_all(), ConnDecision { allow: true, direct: true });
    assert_eq!(ConnDecision::deny(), ConnDecision { allow: false, direct: false });
    let peer = PeerInfo { cid: "b".into(), kind: Kind::Node, fpr: Fpr([1; 32]), net: NetGenesis([2; 32]) };
    for dir in [ConnDir::Outbound, ConnDir::Inbound] {
        for stage in [ConnStage::Dial, ConnStage::CandidateExchange, ConnStage::Relay] {
            let req = ConnReq { net: NetGenesis([2; 32]), local_cid: "a", peer: &peer, dir, stage };
            assert_eq!(AllowAllPolicy.check(&req), ConnDecision::allow_all());
        }
    }
    let sreq = crate::types::ServiceReq { net: NetGenesis([2; 32]), local_cid: "a", peer: &peer, service: "svc", params: b"" };
    assert!(AllowAllPolicy.allow_service(&sreq), "默认服务可见性：一概可见");
    assert_eq!(HubMeta::default(), HubMeta { hub_id: String::new(), zone: HubZone::Unknown, rtt_ms: None });
}

/// 策略全面生效——一概拒的策略在 Dial 阶段直接拒绝，返回 `DialError::Rejected("denied")`。
#[tokio::test(flavor = "current_thread")]
async fn policy_deny_all_blocks_dial() {
    struct DenyAll;
    impl ConnPolicy for DenyAll {
        fn check(&self, _req: &ConnReq<'_>) -> ConnDecision {
            ConnDecision::deny()
        }
    }
    let roster = FakeRoster::new();
    let ida = roster.add("a", Kind::Node);
    let idb = roster.add("b", Kind::Node);
    let cfg = HostConfig { quic_bind: None, policy: Some(Arc::new(DenyAll)), ..Default::default() };
    let host = LinkHost::new(roster.clone(), TestClock::new(), cfg).unwrap();
    let a = host.add_node(ida, None).unwrap();
    let b = host.add_node(idb, None).unwrap();
    b.handle("svc", |req: OpenRequest| async move {
        let _ = req.accept(b"").await;
    })
    .unwrap();
    let err = a.dial("b", "svc", b"").await.unwrap_err();
    assert!(matches!(err, DialError::Rejected(ref r) if r == "denied"), "got {err:?}");
    host.close().await;
}

fn fast_hub_host(roster: &Arc<FakeRoster>, policy: Option<Arc<dyn ConnPolicy>>) -> LinkHost {
    let mut cfg = HostConfig { quic_bind: None, policy, ..Default::default() };
    cfg.timing.hub_poll = Duration::from_millis(20);
    cfg.timing.hub_back_jitter = Duration::ZERO;
    cfg.timing.new_backoff = vec![Duration::from_secs(30)];
    cfg.timing.dial_timeout = Duration::from_secs(5);
    cfg.timing.relay_paired_wait = Duration::from_secs(2);
    cfg.timing.relay_header_wait = Duration::from_secs(2);
    LinkHost::new(roster.clone(), TestClock::new(), cfg).unwrap()
}

fn echo_svc(n: &LinkNode, name: &str) {
    n.handle(name, |req: OpenRequest| async move {
        let Ok(mut ch) = req.accept(b"").await else { return };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut buf = [0u8; 256];
        loop {
            match ch.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(k) => {
                    if ch.write_all(&buf[..k]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = ch.shutdown().await;
    })
    .unwrap();
}

/// 共同 Hub 选路：优先同域/低延迟（Intranet < Public / 低 rtt_ms），首选 Hub 失败时无退避立即 failover 到下一台共同 Hub。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_hub_common_selection_prefers_zone_and_low_rtt_and_fails_over() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let roster = FakeRoster::new();
    let ida = roster.add("a", Kind::Node);
    let idb = roster.add("b", Kind::Node);
    let r_b = roster.view();
    let ha = fast_hub_host(&roster, None);
    let hb = fast_hub_host(&r_b, None);

    let hub_pub = FakeHub::new();
    let hub_lan = FakeHub::new();
    let m_pub = HubMeta { hub_id: "hub-pub".into(), zone: HubZone::Public, rtt_ms: Some(80) };
    let m_lan = HubMeta { hub_id: "hub-lan".into(), zone: HubZone::Intranet, rtt_ms: Some(5) };

    let a =
        ha.add_node_hubs(ida, vec![hub_pub.client_with_meta("a", m_pub.clone()), hub_lan.client_with_meta("a", m_lan.clone())]).unwrap();
    let b =
        hb.add_node_hubs(idb, vec![hub_pub.client_with_meta("b", m_pub.clone()), hub_lan.client_with_meta("b", m_lan.clone())]).unwrap();
    echo_svc(&b, "echo");

    // 两台都在线：应优先选 Intranet + 低延迟的 hub-lan
    let mut ch = a.dial("b", "echo", b"").await.unwrap();
    ch.write_all(b"hi").await.unwrap();
    let mut buf = [0u8; 2];
    ch.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hi");
    assert!(hub_lan.relays_paired.load(Ordering::SeqCst) >= 1, "应优先选 Intranet 低延迟 Hub");
    assert_eq!(hub_pub.relays_paired.load(Ordering::SeqCst), 0, "未失败前不应动用慢 Hub");

    // 结束原会话并让 hub-lan 的 Relay 故障：再拨时必须无退避立即 failover 到 hub-pub 并成功
    let sess = a.sessions()[0].id;
    let peer_fpr = roster.member("b").unwrap().fpr;
    a.end_session(&peer_fpr, sess);
    tokio::time::sleep(Duration::from_millis(120)).await;
    hub_lan.fail_relay.store(true, Ordering::SeqCst);

    let mut ch2 = a.dial("b", "echo", b"").await.unwrap();
    ch2.write_all(b"ok").await.unwrap();
    ch2.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ok");
    assert!(hub_pub.relays_paired.load(Ordering::SeqCst) >= 1, "首选 Hub 失败应立即 failover 到备选共同 Hub");

    ha.close().await;
    hb.close().await;
}

/// `who` 发现共同 Hub：只在双方同时在线的 Hub 上建 Relay，跳过对端未在线的 Hub；动态摘除第一台 Hub 后照常通过第二台互通。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_hub_who_selects_common_and_remove_first_hub_works() {
    let roster = FakeRoster::new();
    let ida = roster.add("a", Kind::Node);
    let idb = roster.add("b", Kind::Node);
    let r_b = roster.view();
    let ha = fast_hub_host(&roster, None);
    let hb = fast_hub_host(&r_b, None);

    let hub_only_a = FakeHub::new();
    let hub_common = FakeHub::new();
    let m1 = HubMeta { hub_id: "hub-1".into(), zone: HubZone::Local, rtt_ms: Some(1) };
    let m2 = HubMeta { hub_id: "hub-2".into(), zone: HubZone::Public, rtt_ms: Some(40) };

    // A 接 hub-1 + hub-2，B 只接 hub-2（hub-1 虽是 Local/1ms 但 B 不在线）
    let a = ha.add_node_hubs(ida, vec![hub_only_a.client_with_meta("a", m1), hub_common.client_with_meta("a", m2.clone())]).unwrap();
    let b = hb.add_node_hubs(idb, vec![hub_common.client_with_meta("b", m2)]).unwrap();
    echo_svc(&b, "echo");

    let ch = a.dial("b", "echo", b"").await.unwrap();
    drop(ch);
    assert_eq!(hub_only_a.signals.load(Ordering::SeqCst), 0, "who 已确认 B 不在 hub-1，不应浪费尝试");
    assert!(hub_common.relays_paired.load(Ordering::SeqCst) >= 1, "应通过共同 Hub hub-2 建路");

    // 摘除第一台 hub-1 后再建新会话，依然走 hub-2 正常工作
    assert!(a.remove_hub("hub-1"));
    assert_eq!(ids(&a), ["hub-2"]);
    let sess = a.sessions()[0].id;
    let peer_fpr = roster.member("b").unwrap().fpr;
    a.end_session(&peer_fpr, sess);
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(a.dial("b", "echo", b"").await.is_ok(), "摘除第一台 Hub 后第二台照常建路");

    ha.close().await;
    hb.close().await;
}

/// `rtt_ms` 都是 `None`（仓库里非测试代码都这么填）时的 Hub 顺序（`docs/specs/link-protocol.md` §4）：
/// 共同 Hub 先按区域（`Local < Intranet < Public < Unknown`）、同区域按登记顺序；对端不在线的回退 Hub 排在所有健康
/// 共同 Hub 后面，彼此只按登记顺序、不看区域。登记顺序故意和区域交错，按登记顺序或只按区域排都对不上。
#[tokio::test(flavor = "current_thread")]
async fn relay_hub_order_without_rtt_is_zone_then_registration() {
    let roster = FakeRoster::new();
    let ida = roster.add("a", Kind::Node);
    let _idb = roster.add("b", Kind::Node);
    let h = fast_hub_host(&roster, None);
    // (hub_id, 区域, b 是否在这台上在线)
    let layout = [
        ("pub-1", HubZone::Public, true),
        ("unk", HubZone::Unknown, true),
        ("lan", HubZone::Intranet, true),
        ("off-pub", HubZone::Public, false),
        ("pub-2", HubZone::Public, true),
        ("local", HubZone::Local, true),
        ("off-local", HubZone::Local, false),
    ];
    let mut sigs: Vec<Arc<dyn Signaling>> = Vec::new();
    // b 在这些 Hub 上的订阅要一直留着，`who` 才看得到它
    let mut b_subs = Vec::new();
    for (id, zone, b_online) in layout {
        let hub = FakeHub::new();
        if b_online {
            b_subs.push(hub.client("b"));
        }
        sigs.push(hub.client_with_meta("a", HubMeta { hub_id: id.into(), zone, rtt_ms: None }));
    }
    let a = h.add_node_hubs(ida, sigs).unwrap();
    assert!(a.hubs().iter().all(|m| m.rtt_ms.is_none()));

    let peer = roster.member("b").unwrap();
    let order: Vec<String> = a.node().select_relay_hubs(&peer).await.unwrap().into_iter().map(|(id, _)| id).collect();
    assert_eq!(order, ["local", "lan", "pub-1", "pub-2", "unk", "off-pub", "off-local"]);
    drop(b_subs);
    h.close().await;
}

/// 按 Hub 退避隔离：Hub A 回来（`HubEvent::Back`）只重置 Hub A 的失败降权与相关对端退避，绝不串台重置 Hub B 的状态与对端退避。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_hub_per_hub_backoff_isolation() {
    let roster = FakeRoster::new();
    let ida = roster.add("a", Kind::Node);
    let _idb = roster.add("b", Kind::Node);
    let _idc = roster.add("c", Kind::Node);
    let h = fast_hub_host(&roster, None);
    let hub_a = FakeHub::new();
    let hub_b = FakeHub::new();
    let sa = hub_a.client_with_meta("a", HubMeta { hub_id: "hub-a".into(), zone: HubZone::Public, rtt_ms: Some(10) });
    let sb = hub_b.client_with_meta("a", HubMeta { hub_id: "hub-b".into(), zone: HubZone::Public, rtt_ms: Some(20) });
    let a = h.add_node_hubs(ida, vec![sa.clone(), sb.clone()]).unwrap();
    // 等各 Hub 的 hub_loop 完成首轮轮询并记录初始 epoch.conn = 1
    tokio::time::sleep(Duration::from_millis(60)).await;

    let fpr_b = roster.member("b").unwrap().fpr;
    let fpr_c = roster.member("c").unwrap().fpr;
    // 对端 B 在 hub-a 失败并进入退避；对端 C 在 hub-b 失败并进入退避
    a.node().note_hub_fail("hub-a", fpr_b, "b");
    let _ = a.node().fail_backoff(fpr_b, DialError::Unreachable { why: "a-down".into(), retry_at: None });
    a.node().note_hub_fail("hub-b", fpr_c, "c");
    let _ = a.node().fail_backoff(fpr_c, DialError::Unreachable { why: "b-down".into(), retry_at: None });

    // 让 hub-a 触发断线再重连（epoch.conn 递增 -> HubEvent::Back）
    sa.reconnect();
    tokio::time::sleep(Duration::from_millis(120)).await;

    {
        let st = a.node().st();
        let hs_a = st.hub_states.get("hub-a").unwrap();
        let hs_b = st.hub_states.get("hub-b").unwrap();
        assert!(hs_a.failed_peers.is_empty() && hs_a.hub_backoff.is_empty(), "hub-a 回来后应清掉 hub-a 自己的失败与退避");
        assert!(!st.backoff.contains_key(&fpr_b), "关联 hub-a 的对端 B 退避应重置");
        assert!(hs_b.failed_peers.contains_key(&fpr_c) && hs_b.hub_backoff.contains_key(&fpr_c), "绝不能串台清掉 hub-b 的状态");
        assert!(st.backoff.contains_key(&fpr_c), "只关联 hub-b 的对端 C 退避不得被 hub-a 回来重置");
    }
    h.close().await;
}

/// PAR2 `sig v2` 将 `hub` 绑入 MAC：同 Hub 放行且响应方严格连回来源 Hub；跨 Hub 重放拒绝；PAR1 `v1` 兼容解码放行。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sig_v2_hub_bound_mac_rejects_cross_hub_replay_and_accepts_v1_compat() {
    use crate::wire::json::SigBody;
    let roster = FakeRoster::new();
    let ida = roster.add("a", Kind::Node);
    let idb = roster.add("b", Kind::Node);
    let r_b = roster.view();
    let ha = fast_hub_host(&roster, None);
    let hb = fast_hub_host(&r_b, None);

    let hub_a = FakeHub::new();
    let hub_b = FakeHub::new();
    let hub_v1 = FakeHub::new();
    let ma = HubMeta { hub_id: "hub-a".into(), zone: HubZone::Public, rtt_ms: Some(10) };
    let mb = HubMeta { hub_id: "hub-b".into(), zone: HubZone::Public, rtt_ms: Some(10) };

    let a = ha.add_node_hubs(ida.clone(), vec![hub_a.client_with_meta("a", ma.clone())]).unwrap();
    let b = hb.add_node_hubs(idb.clone(), vec![hub_a.client_with_meta("b", ma.clone()), hub_b.client_with_meta("b", mb.clone())]).unwrap();
    echo_svc(&b, "echo");

    // 1. 正常 PAR2 v2 经 hub-a 建路成功，且响应方严格连回 hub-a（hub-b responder_conns == 0）
    assert!(a.dial("b", "echo", b"").await.is_ok());
    assert!(hub_a.responder_conns.load(Ordering::SeqCst) >= 1);
    assert_eq!(hub_b.responder_conns.load(Ordering::SeqCst), 0);

    // 2. 跨 Hub 重放攻击：用 hub-a 算出的合法 sig v2 注入 hub-b 的 incoming -> MAC 绑定 hub_id 必须拒绝
    let peer_b = roster.member("b").unwrap();
    let kab = a.node().kab(&peer_b).unwrap();
    let rid = [0x42u8; 16];
    let ts = crate::traits::SystemClock.wall_ms();
    let mac = crate::crypto::sig_mac_v2(&kab, "hub-a", "a", "b", "link", &rid, ts);
    let body = Bytes::from(SigBody::v2("hub-a".into(), rid, ts, mac).encode());
    let n = hub_b.inject_signal(SigIn { hub: "hub-b".into(), from: "a".into(), to: "b".into(), ts, body });
    assert_eq!(n, 1);
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(hub_b.responder_conns.load(Ordering::SeqCst), 0, "跨 Hub 重放 sig v2 必须被拒绝");

    // 2b. 版本降级攻击：向多 Hub 节点或单台命名 Hub 节点注入合法签名的 PAR1 sig v1 -> 必须全部拒绝（绝不泄露明文 j）
    let rid_down = [0x43u8; 16];
    let mac_down = crate::crypto::sig_mac(&kab, "a", "b", "link", &rid_down, ts);
    let body_down = Bytes::from(SigBody::v1(rid_down, ts, mac_down).encode());
    let a_conns_before = hub_a.responder_conns.load(Ordering::SeqCst);
    assert_eq!(hub_a.inject_signal(SigIn { hub: "hub-a".into(), from: "a".into(), to: "b".into(), ts, body: body_down.clone() }), 1);
    assert_eq!(hub_b.inject_signal(SigIn { hub: "hub-b".into(), from: "a".into(), to: "b".into(), ts, body: body_down }), 1);
    let hd = fast_hub_host(&r_b, None);
    let idd = roster.add("d", Kind::Node);
    let hub_solo = FakeHub::new();
    hub_solo.hold_responders.store(true, Ordering::SeqCst);
    let ms = HubMeta { hub_id: "hub-solo".into(), zone: HubZone::Public, rtt_ms: Some(10) };
    let d = hd.add_node_hubs(idd, vec![hub_solo.client_with_meta("d", ms)]).unwrap();
    let peer_d = roster.member("d").unwrap();
    let kab_ad = a.node().kab(&peer_d).unwrap();
    let rid_solo = [0x44u8; 16];
    let mac_solo = crate::crypto::sig_mac(&kab_ad, "a", "d", "link", &rid_solo, ts);
    let body_solo = Bytes::from(SigBody::v1(rid_solo, ts, mac_solo).encode());
    assert_eq!(hub_solo.inject_signal(SigIn { hub: "hub-solo".into(), from: "a".into(), to: "d".into(), ts, body: body_solo }), 1);
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(hub_a.responder_conns.load(Ordering::SeqCst), a_conns_before, "命名/多 Hub 节点必须拒收 sig v1 降级（hub-a）");
    assert_eq!(hub_b.responder_conns.load(Ordering::SeqCst), 0, "命名/多 Hub 节点必须拒收 sig v1 降级（hub-b）");
    assert_eq!(hub_solo.responder_conns.load(Ordering::SeqCst), 0, "单台命名 Hub 节点也必须拒收 sig v1 降级");
    assert_eq!(d.sig_waiting(&roster.member("a").unwrap().fpr), 0);

    // 3. PAR1 sig v1 兼容：仅单台匿名（空 hub_id）Hub 节点允许 v1，并拒绝混入 v2
    let hc = fast_hub_host(&r_b, None);
    let idc = roster.add("c", Kind::Node);
    let c = hc.add_node(idc, Some(hub_v1.client("c"))).unwrap();
    let peer_c = roster.member("c").unwrap();
    let kab_ac = a.node().kab(&peer_c).unwrap();
    let rid_v1 = [0x55u8; 16];
    let mac_v1 = crate::crypto::sig_mac(&kab_ac, "a", "c", "link", &rid_v1, ts);
    let body_v1 = Bytes::from(SigBody::v1(rid_v1, ts, mac_v1).encode());
    hub_v1.hold_responders.store(true, Ordering::SeqCst);
    assert_eq!(hub_v1.inject_signal(SigIn { hub: String::new(), from: "a".into(), to: "c".into(), ts, body: body_v1 }), 1);
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(hub_v1.responder_conns.load(Ordering::SeqCst), 1, "单匿名 PAR1 Hub 收到 sig v1 应连回来源 Hub");
    // 匿名 Hub 收到 sig v2 必须拒绝
    let rid_v2_on_v1 = [0x56u8; 16];
    let mac_v2_on_v1 = crate::crypto::sig_mac_v2(&kab_ac, "hub-a", "a", "c", "link", &rid_v2_on_v1, ts);
    let body_v2_on_v1 = Bytes::from(SigBody::v2("hub-a".into(), rid_v2_on_v1, ts, mac_v2_on_v1).encode());
    assert_eq!(hub_v1.inject_signal(SigIn { hub: String::new(), from: "a".into(), to: "c".into(), ts, body: body_v2_on_v1 }), 1);
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(hub_v1.responder_conns.load(Ordering::SeqCst), 1, "单匿名 PAR1 Hub 不得接受 sig v2");

    drop(c);
    drop(d);
    ha.close().await;
    hb.close().await;
    hc.close().await;
    hd.close().await;
}

/// `ConnPolicy::check`（Relay 入站早于 `SigRx::admit`、`direct == false` 禁止直连）与 `ConnPolicy::allow_service`
/// （早于 `bad` / `limit` 统一回 `nosvc` 根除枚举侧信道）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conn_policy_relay_direct_and_allow_service_anti_enumeration() {
    use crate::session::{Core, CoreInit};
    use crate::wire::route::RouteFrame;
    use crate::wire::sess::{self as sf, FrameKind};

    // 1. 入站 Relay 拒绝早于 SigRx::admit（不消耗 sig_waiting 额度、不发起 responder Relay）
    struct DenyInboundRelay;
    impl ConnPolicy for DenyInboundRelay {
        fn check(&self, req: &ConnReq<'_>) -> ConnDecision {
            if req.dir == ConnDir::Inbound && req.stage == ConnStage::Relay { ConnDecision::deny() } else { ConnDecision::allow_all() }
        }
    }
    let roster = FakeRoster::new();
    let ida = roster.add("a", Kind::Node);
    let idb = roster.add("b", Kind::Node);
    let r_b = roster.view();
    let ha = fast_hub_host(&roster, None);
    let hb = fast_hub_host(&r_b, Some(Arc::new(DenyInboundRelay)));
    let hub = FakeHub::new();
    hub.hold_responders.store(true, Ordering::SeqCst);
    let a = ha.add_node(ida, Some(hub.client("a"))).unwrap();
    let b = hb.add_node(idb, Some(hub.client("b"))).unwrap();
    let peer_b = roster.member("b").unwrap();
    let peer_a = roster.member("a").unwrap();
    let kab = a.node().kab(&peer_b).unwrap();
    let ts = crate::traits::SystemClock.wall_ms();
    let rid = [0x11u8; 16];
    let mac = crate::crypto::sig_mac(&kab, "a", "b", "link", &rid, ts);
    let body = Bytes::from(crate::wire::json::SigBody::v1(rid, ts, mac).encode());
    hub.inject_signal(SigIn { hub: String::new(), from: "a".into(), to: "b".into(), ts, body });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(hub.responder_conns.load(Ordering::SeqCst), 0, "入站 Relay 被策略拒绝不应连 Relay");
    assert_eq!(b.sig_waiting(&peer_a.fpr), 0, "必须在 SigRx::admit 之前拒绝，不消耗额度");
    ha.close().await;
    hb.close().await;

    // 2. RelayOnly（allow=true, direct=false）+ allow_service 拒绝已注册服务 -> 返回 nosvc
    struct RelayOnlyAndNoSecret;
    impl ConnPolicy for RelayOnlyAndNoSecret {
        fn check(&self, _req: &ConnReq<'_>) -> ConnDecision {
            ConnDecision { allow: true, direct: false }
        }
        fn allow_service(&self, req: &crate::types::ServiceReq<'_>) -> bool {
            req.service != "secret"
        }
    }
    let r2 = FakeRoster::new();
    let ida2 = r2.add("a", Kind::Node);
    let idb2 = r2.add("b", Kind::Node);
    let h2 = fast_hub_host(&r2, Some(Arc::new(RelayOnlyAndNoSecret)));
    let a2 = h2.add_node(ida2, None).unwrap();
    let b2 = h2.add_node(idb2, None).unwrap();
    echo_svc(&b2, "public");
    echo_svc(&b2, "secret");
    assert!(a2.dial("b", "public", b"").await.is_ok(), "allow=true, direct=false 放行正常服务");
    let err = a2.dial("b", "secret", b"").await.unwrap_err();
    assert!(matches!(err, DialError::Rejected(ref r) if r == "nosvc"), "被 allow_service 拒绝应统一回 nosvc，实得 {err:?}");
    h2.close().await;

    // 3. 反枚举核心验证（Core::on_open）：被 allow_service 拒绝的服务，即使带非法 JSON 参数或已到通道上限，也必须回 nosvc 而非 bad / limit
    let now = Instant::now();
    let lim = crate::consts::Limits { channels_open: 0, ..Default::default() }; // 已到通道上限：普通服务会回 limit
    let mut core = Core::new(CoreInit {
        sess: SessId([7; 16]),
        role: Role::Responder,
        peer: peer_a,
        local_cid: "b".into(),
        my_inc: Inc([1; 16]),
        peer_inc: Inc([2; 16]),
        timing: Arc::new(crate::consts::Timing::default()),
        limits: Arc::new(lim),
        off_ms: 0,
        now,
    });
    core.svc_known = Some(Arc::new(|svc: &str, _| svc == "allowed"));
    struct Nop;
    impl crate::transport::RawCloser for Nop {
        fn close(&self) {}
    }
    let closer = crate::transport::TransportCloser::new(Box::new(Nop));
    let (route_id, _) = core.attach_route(crate::types::RouteKind::Relay, closer, false, 0, now);

    // 构造针对被拒服务 "secret" 的 OPEN，且 params 是非法 JSON（正常若晚查会回 "bad" 或 "limit"）
    let mut bad_open = vec![6u8];
    bad_open.extend_from_slice(b"secret");
    bad_open.extend_from_slice(b"{not-valid-json");
    let frame = sf::encode(FrameKind::Open, 1, &bad_open);
    core.on_frame(route_id, RouteFrame::Sess { seq: 1, ack: 0, frame }, now);
    let mut replies = Vec::new();
    while let crate::session::WriteOut::Frame { pt, .. } = core.writer_next(route_id, now, 0) {
        if let Ok(RouteFrame::Sess { frame, .. }) = crate::wire::route::decode(pt)
            && let Ok(f) = sf::check_arrival(&frame)
        {
            replies.push((f.kind, String::from_utf8_lossy(&f.content).into_owned()));
        }
    }
    assert_eq!(replies, vec![(FrameKind::Reject, "nosvc".to_owned())], "防枚举：allow_service 拒绝必须早于 bad / limit，只回 nosvc");
}

/// `RosterState::HomeUnreachable`：拒绝新建 `mode:"new"`，保留既有会话（继续收发、开新通道、resume 换路由）并暂停 `idle_end`。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn home_unreachable_blocks_new_keeps_existing_and_pauses_idle_end() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let roster = FakeRoster::new();
    let ida = roster.add("a", Kind::Node);
    let idb = roster.add("b", Kind::Node);
    let _idc = roster.add("c", Kind::Node);
    let r_b = roster.view();
    let mk_cfg = || {
        let mut cfg = HostConfig { quic_bind: None, ..Default::default() };
        cfg.timing.idle_end = Duration::from_millis(120);
        cfg.timing.dial_timeout = Duration::from_secs(5);
        cfg
    };
    let ha = LinkHost::new(roster.clone(), TestClock::new(), mk_cfg()).unwrap();
    let hb = LinkHost::new(r_b.clone(), TestClock::new(), mk_cfg()).unwrap();
    let hub = FakeHub::new();
    let a = ha.add_node(ida, Some(hub.client("a"))).unwrap();
    let b = hb.add_node(idb, Some(hub.client("b"))).unwrap();
    echo_svc(&b, "echo");
    b.handle("hold", |req: OpenRequest| async move {
        let Ok(mut ch) = req.accept(b"").await else { return };
        use tokio::io::AsyncReadExt;
        let mut buf = [0u8; 16];
        let _ = ch.read(&mut buf).await;
    })
    .unwrap();

    // 1. CaughtUp 下先建立会话和持久通道 ch_hold + 回显通道 ch1
    let ch_hold = a.dial("b", "hold", b"").await.unwrap();
    let mut ch1 = a.dial("b", "echo", b"").await.unwrap();
    let sess_id = a.sessions()[0].id;
    let fpr_b = roster.member("b").unwrap().fpr;

    // 2. 切入 HomeUnreachable：名册监控同步把 idle_paused 置 true
    roster.set_state(RosterState::HomeUnreachable);
    r_b.set_state(RosterState::HomeUnreachable);
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(a.with_core(&fpr_b, sess_id, |c| c.idle_paused()), Some(true));

    // 3. 既有会话继续收发 + 可以开新通道 ch2
    ch1.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    ch1.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");
    drop(ch1);
    let mut ch2 = a.dial("b", "echo", b"").await.unwrap();
    ch2.write_all(b"ch2!").await.unwrap();
    ch2.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ch2!");
    drop(ch2);

    // 4. 对无既有会话的新对端 c 发起 mode:"new" -> 必须被拒绝（RosterNotReady）
    let err = a.dial("c", "echo", b"").await.unwrap_err();
    assert!(matches!(err, DialError::RosterNotReady), "HomeUnreachable 下必须拒绝新建 mode:\"new\"，实得 {err:?}");

    // 5. 既有会话在有活跃通道（ch_hold 仍在）时断掉当前 Relay 路由（BYE dead）-> 进入恢复窗口并通过 mode:"resume" 重建 Relay 成功
    a.close_routes(&fpr_b, sess_id, crate::types::RouteKind::Relay, crate::wire::route::ByeReason::Dead);
    let mut ch3 = a.dial("b", "echo", b"").await.unwrap();
    ch3.write_all(b"resm").await.unwrap();
    ch3.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"resm");
    drop(ch3);
    drop(ch_hold);

    // 6. 关掉全部通道后等待超过 idle_end（120ms）：HomeUnreachable 下暂停 idle_end，会话必须保持存活
    tokio::time::sleep(Duration::from_millis(260)).await;
    assert_eq!(a.sessions().len(), 1, "HomeUnreachable 下应暂停 idle_end，不自动拆除既有会话");

    // 7. 回到 CaughtUp：解除 idle_paused，超过 idle_end 后正常拆除空闲会话
    roster.set_state(RosterState::CaughtUp);
    r_b.set_state(RosterState::CaughtUp);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(a.sessions().is_empty(), "回到 CaughtUp 后应恢复 idle_end 计时并正常结束空闲会话");

    ha.close().await;
    hb.close().await;
}

/// `docs/specs/link-protocol.md` §7 第 1 条的端到端：`utun4` 新增（VPN 打开）或默认路由切换经 `DirectRuntime` 触发 `Event::NetChange`，通知所有挂载 Hub 的 `Signaling::refresh()`。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vpn_toggle_triggers_net_change_and_signaling_refresh_on_all_hubs() {
    use crate::testkit::{FakeNetEnv, if_addr};
    let roster = FakeRoster::new();
    let ida = roster.add("a", Kind::Node);
    let en0 = if_addr("en0", "192.168.1.5");
    let mut utun4 = if_addr("utun4", "10.9.0.2");
    utun4.index = 14;
    let net_env = FakeNetEnv::new(vec![en0.clone()]);
    net_env.set_routes(Some("en0"), None, Vec::new());

    let mut cfg = HostConfig { quic_bind: Some("127.0.0.1:0".parse().unwrap()), net_env: Some(net_env.clone()), ..Default::default() };
    cfg.direct.allow_loopback = true;
    cfg.direct.stun_servers.clear();
    let h = LinkHost::new(roster.clone(), TestClock::new(), cfg).unwrap();

    let h1 = FakeHub::new();
    let h2 = FakeHub::new();
    let s1 = h1.client_with_meta("a", HubMeta { hub_id: "hub-1".into(), zone: HubZone::Public, rtt_ms: Some(10) });
    let s2 = h2.client_with_meta("a", HubMeta { hub_id: "hub-2".into(), zone: HubZone::Public, rtt_ms: Some(20) });
    let _a = h.add_node_hubs(ida, vec![s1.clone(), s2.clone()]).unwrap();
    // 等 DirectRuntime 完成初始快照
    tokio::time::sleep(Duration::from_millis(200)).await;
    let r1_before = s1.refreshes.load(Ordering::SeqCst);
    let r2_before = s2.refreshes.load(Ordering::SeqCst);

    // 模拟 VPN 打开：新增 utun4 + 切默认路由到 utun4（物理 en0 地址不变）；NetWatch 1 秒防抖确认后触发 NetChange
    net_env.set(vec![en0, utun4]);
    net_env.set_routes(Some("utun4"), None, Vec::new());
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        if s1.refreshes.load(Ordering::SeqCst) > r1_before && s2.refreshes.load(Ordering::SeqCst) > r2_before {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(s1.refreshes.load(Ordering::SeqCst) > r1_before, "VPN 开关应触发 hub-1 refresh");
    assert!(s2.refreshes.load(Ordering::SeqCst) > r2_before, "VPN 开关应触发 hub-2 refresh");
    let snap = h.direct_snapshot().unwrap();
    assert!(
        matches!(snap.netchg_reason, Some(crate::NetChangeReason::TunnelIface | crate::NetChangeReason::DefaultRoute)),
        "快照应记录 VPN 变更原因：{snap:?}"
    );
    h.close().await;
}

/// `ConnPolicy::check(CandidateExchange)` 返回 `direct: false` 时：入站 `cand` 回复 `why:"off"`，出站跳过直连升级仅走 Relay。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conn_policy_direct_false_skips_direct_upgrade_and_replies_off() {
    use crate::testkit::FakeNetEnv;
    struct RelayOnly;
    impl ConnPolicy for RelayOnly {
        fn check(&self, _req: &ConnReq<'_>) -> ConnDecision {
            ConnDecision { allow: true, direct: false }
        }
    }
    let roster = FakeRoster::new();
    let ida = roster.add("a", Kind::Node);
    let idb = roster.add("b", Kind::Node);
    let r_b = roster.view();

    let mk_host = |r: &Arc<FakeRoster>, pol: Option<Arc<dyn ConnPolicy>>| {
        let mut cfg = HostConfig {
            quic_bind: Some("127.0.0.1:0".parse().unwrap()),
            direct_enabled: true,
            net_env: Some(FakeNetEnv::new(Vec::new())),
            policy: pol,
            ..Default::default()
        };
        cfg.direct.allow_loopback = true;
        cfg.direct.stun_servers.clear();
        LinkHost::new(r.clone(), TestClock::new(), cfg).unwrap()
    };
    let ha = mk_host(&roster, Some(Arc::new(RelayOnly)));
    let hb = mk_host(&r_b, Some(Arc::new(RelayOnly)));
    let hub = FakeHub::new();
    let a = ha.add_node(ida, Some(hub.client("a"))).unwrap();
    let b = hb.add_node(idb, Some(hub.client("b"))).unwrap();
    echo_svc(&b, "echo");

    let _ch = a.dial("b", "echo", b"").await.unwrap();
    // 等几个直连 tick 周期：因为 direct == false，绝不能建出 QUIC 路由，始终保持仅 Relay
    tokio::time::sleep(Duration::from_millis(600)).await;
    let snap = a.snapshot();
    assert_eq!(snap.len(), 1);
    assert_eq!(snap[0].send_route, Some(crate::types::RouteKind::Relay));
    assert!(snap[0].routes.iter().all(|r| r.kind == crate::types::RouteKind::Relay), "direct=false 必须禁止直连升级");

    // 显式往 B 发一条 cand CTRL：B 侧入站策略 direct=false 应直接回复 why:"off" 且不登记尝试
    let fpr_b = roster.member("b").unwrap().fpr;
    let sess = snap[0].id;
    let cand = crate::wire::json::Ctrl::cand_json(crate::types::AttemptId([0x5a; 8]), &[0x11; 32], &[], None);
    assert!(a.send_ctrl(&fpr_b, sess, cand));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let snap_b = b.snapshot();
    assert!(snap_b[0].routes.iter().all(|r| r.kind == crate::types::RouteKind::Relay));

    ha.close().await;
    hb.close().await;
}

/// 回归测试：撒谎/陈旧 `who` 的故障 Hub（`who` 声称对端在线但 `sig` 返回 `n:0`）不得饿死健康的回退 Hub（如 `who` 失败的 `hub-home`）；
/// 同一轮拨号必须立即穿透回退到 `hub-home` 并成功，同时从故障 Hub 的 `who_cache` 驱逐该对端；且被 `remove_hub` 摘除的 Hub 不得进入候选表。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_hub_lying_who_fails_over_to_fallback_home_hub_and_evicts_cache() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let roster = FakeRoster::new();
    let ida = roster.add("a", Kind::Node);
    let idb = roster.add("b", Kind::Node);
    let r_b = roster.view();
    let ha = fast_hub_host(&roster, None);
    let hb = fast_hub_host(&r_b, None);

    // hub-home 的 who 暂时失败（处于 fallback），但 Relay 与信令健康；hub-lie 的 who 声称 B 在线但丢弃所有 sig（n:0）
    let hub_home = FakeHub::new();
    hub_home.fail_who.store(true, Ordering::SeqCst);
    let hub_lie = FakeHub::new();
    hub_lie.drop_signals.store(true, Ordering::SeqCst);
    let m_home = HubMeta { hub_id: "hub-home".into(), zone: HubZone::Public, rtt_ms: Some(50) };
    let m_lie = HubMeta { hub_id: "hub-lie".into(), zone: HubZone::Local, rtt_ms: Some(1) };

    let a =
        ha.add_node_hubs(ida, vec![hub_home.client_with_meta("a", m_home.clone()), hub_lie.client_with_meta("a", m_lie.clone())]).unwrap();
    let b =
        hb.add_node_hubs(idb, vec![hub_home.client_with_meta("b", m_home.clone()), hub_lie.client_with_meta("b", m_lie.clone())]).unwrap();
    echo_svc(&b, "echo");

    // 同一轮 dial：先试 hub-lie（命中 common 但 n:0）-> 驱逐 hub-lie 缓存 -> 立即穿透回退到 hub-home 成功
    let mut ch = a.dial("b", "echo", b"").await.unwrap();
    ch.write_all(b"pass").await.unwrap();
    let mut buf = [0u8; 4];
    ch.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"pass");
    drop(ch);
    assert!(hub_lie.signals.load(Ordering::SeqCst) >= 1, "应先尝试共同 Hub hub-lie");
    assert!(hub_home.relays_paired.load(Ordering::SeqCst) >= 1, "hub-lie 失败后同一轮必须穿透回退到健康 hub-home");

    // 确认 hub-lie 的 who_cache 已驱逐 "b"
    {
        let st = a.node().st();
        let hs_lie = st.hub_states.get("hub-lie").unwrap();
        let still_cached = hs_lie.who_cache.as_ref().is_some_and(|(_, on)| on.0.iter().any(|(c, _, _)| c == "b"));
        assert!(!still_cached, "note_hub_fail 后必须从 hub-lie 的 who_cache 驱逐已失败对端 b");
    }

    // 下一轮新会话（30 秒内）：hub-home 优先于已降权的 hub-lie，不再浪费请求到 hub-lie
    let lie_sigs_before = hub_lie.signals.load(Ordering::SeqCst);
    let sess = a.sessions()[0].id;
    let peer_b = roster.member("b").unwrap();
    a.end_session(&peer_b.fpr, sess);
    tokio::time::sleep(Duration::from_millis(120)).await;
    let ch2 = a.dial("b", "echo", b"").await.unwrap();
    drop(ch2);
    assert_eq!(hub_lie.signals.load(Ordering::SeqCst), lie_sigs_before, "降权且驱逐缓存后应直连健康 hub-home");

    // 摘除 hub-lie 后，select_relay_hubs 只剩 hub-home
    assert!(a.remove_hub("hub-lie"));
    let chosen = a.node().select_relay_hubs(&peer_b).await.unwrap();
    let chosen_ids: Vec<&str> = chosen.iter().map(|(id, _)| id.as_str()).collect();
    assert_eq!(chosen_ids, vec!["hub-home"]);

    ha.close().await;
    hb.close().await;
}

/// 回归测试：运行期收紧 `ConnPolicy`（`allow = false`）时，入站与出站 `Mode::Resume`（含 Relay 与本机管道）均被阻断。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conn_policy_runtime_tightening_blocks_resume_route() {
    struct TogglePolicy(Arc<AtomicBool>);
    impl ConnPolicy for TogglePolicy {
        fn check(&self, _req: &ConnReq<'_>) -> ConnDecision {
            if self.0.load(Ordering::SeqCst) { ConnDecision::allow_all() } else { ConnDecision::deny() }
        }
    }

    // 1. Relay 场景：收紧 B 侧入站策略后，A 断路由触发 Mode::Resume 必须被 B 侧 respond_inner 拒绝
    let roster = FakeRoster::new();
    let ida = roster.add("a", Kind::Node);
    let idb = roster.add("b", Kind::Node);
    let r_b = roster.view();
    let allow_b = Arc::new(AtomicBool::new(true));
    let ha = fast_hub_host(&roster, None);
    let hb = fast_hub_host(&r_b, Some(Arc::new(TogglePolicy(allow_b.clone()))));
    let hub = FakeHub::new();
    let a = ha.add_node(ida, Some(hub.client("a"))).unwrap();
    let b = hb.add_node(idb, Some(hub.client("b"))).unwrap();
    b.handle("hold", |req: OpenRequest| async move {
        let Ok(mut ch) = req.accept(b"").await else { return };
        use tokio::io::AsyncReadExt;
        let mut buf = [0u8; 16];
        let _ = ch.read(&mut buf).await;
    })
    .unwrap();

    let _ch_hold = a.dial("b", "hold", b"").await.unwrap();
    let sess = a.sessions()[0].id;
    let fpr_b = roster.member("b").unwrap().fpr;

    // 收紧 B 侧策略 -> 拆掉当前 Relay 路由 -> 即使重试 Resume，也无法重新挂上路由
    allow_b.store(false, Ordering::SeqCst);
    a.close_routes(&fpr_b, sess, crate::types::RouteKind::Relay, crate::wire::route::ByeReason::Dead);
    tokio::time::sleep(Duration::from_millis(350)).await;
    let snap = a.snapshot();
    assert!(snap.is_empty() || snap[0].routes.is_empty(), "入站策略收紧后 Mode::Resume 不得挂载新 Relay 路由：{snap:?}");
    ha.close().await;
    hb.close().await;

    // 2. 本机管道场景：收紧 A 侧出站策略后，断掉 Pipe 路由的 Mode::Resume 必须被 dial_route 拦截
    let r2 = FakeRoster::new();
    let ida2 = r2.add("a", Kind::Node);
    let idb2 = r2.add("b", Kind::Node);
    let allow_out = Arc::new(AtomicBool::new(true));
    struct ToggleOutDial(Arc<AtomicBool>);
    impl ConnPolicy for ToggleOutDial {
        fn check(&self, req: &ConnReq<'_>) -> ConnDecision {
            if req.dir == ConnDir::Outbound && req.stage == ConnStage::Dial && !self.0.load(Ordering::SeqCst) {
                ConnDecision::deny()
            } else {
                ConnDecision::allow_all()
            }
        }
    }
    let h2 = fast_hub_host(&r2, Some(Arc::new(ToggleOutDial(allow_out.clone()))));
    let a2 = h2.add_node(ida2, None).unwrap();
    let b2 = h2.add_node(idb2, None).unwrap();
    b2.handle("hold", |req: OpenRequest| async move {
        let Ok(mut ch) = req.accept(b"").await else { return };
        use tokio::io::AsyncReadExt;
        let mut buf = [0u8; 16];
        let _ = ch.read(&mut buf).await;
    })
    .unwrap();
    let _ch_pipe = a2.dial("b", "hold", b"").await.unwrap();
    let sess2 = a2.sessions()[0].id;
    let fpr_b2 = r2.member("b").unwrap().fpr;
    allow_out.store(false, Ordering::SeqCst);
    a2.close_routes(&fpr_b2, sess2, crate::types::RouteKind::Pipe, crate::wire::route::ByeReason::Dead);
    tokio::time::sleep(Duration::from_millis(350)).await;
    let snap2 = a2.snapshot();
    assert!(snap2.is_empty() || snap2[0].routes.is_empty(), "出站策略收紧后 Mode::Resume 本机管道建路必须被 dial_route 阻断：{snap2:?}");
    h2.close().await;
}

/// 回归测试：主控方在高优 Hub（Intranet）失联切至低优 Hub（Public）后，当高优 Hub 恢复在线时应有界重试并仅针对高优 Hub 平滑回切（绝不重拨低优 Hub）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn higher_priority_hub_recovery_triggers_relay_failback() {
    let roster = FakeRoster::new();
    let ida = roster.add("a", Kind::Node);
    let idb = roster.add("b", Kind::Node);
    let r_b = roster.view();

    let hub_fast = FakeHub::new();
    let hub_slow = FakeHub::new();
    let fast_meta = HubMeta { hub_id: "hub-fast".into(), zone: HubZone::Intranet, rtt_ms: Some(5) };
    let slow_meta = HubMeta { hub_id: "hub-slow".into(), zone: HubZone::Public, rtt_ms: Some(200) };

    let mut cfg_a = HostConfig { quic_bind: None, ..Default::default() };
    cfg_a.timing.hub_poll = Duration::from_millis(20);
    cfg_a.timing.hub_back_jitter = Duration::ZERO;
    cfg_a.timing.relay_backoff = vec![Duration::from_millis(50), Duration::from_millis(80), Duration::from_millis(120)];
    let mut cfg_b = HostConfig { quic_bind: None, ..Default::default() };
    cfg_b.timing.hub_poll = Duration::from_millis(20);
    cfg_b.timing.hub_back_jitter = Duration::ZERO;
    cfg_b.timing.relay_backoff = vec![Duration::from_millis(50), Duration::from_millis(80), Duration::from_millis(120)];

    let ha = LinkHost::new(roster.clone(), TestClock::new(), cfg_a).unwrap();
    let hb = LinkHost::new(r_b, TestClock::new(), cfg_b).unwrap();

    // 初始仅 slow Hub 在线且 b 尚未重连回 hub-fast（覆盖失联与重连错峰场景）
    *hub_fast.caps.lock().unwrap() = Caps { sig: false, relay: false };
    let fast_a: Arc<dyn Signaling> = hub_fast.client_with_meta("a", fast_meta.clone());
    let slow_a: Arc<dyn Signaling> = hub_slow.client_with_meta("a", slow_meta.clone());
    let fast_b_sig = hub_fast.client_with_meta("b", fast_meta);
    let fast_b: Arc<dyn Signaling> = fast_b_sig.clone();
    let slow_b: Arc<dyn Signaling> = hub_slow.client_with_meta("b", slow_meta);

    let a = ha.add_node_hubs(ida, vec![fast_a, slow_a]).unwrap();
    let b = hb.add_node_hubs(idb, vec![slow_b]).unwrap();
    echo_svc(&b, "echo");

    let mut ch = a.dial("b", "echo", b"").await.unwrap();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    ch.write_all(b"hi").await.unwrap();
    let mut out = [0u8; 2];
    ch.read_exact(&mut out).await.unwrap();
    assert_eq!(&out, b"hi");

    let sess = a.node().sessions()[0].clone();
    let cur_hub = {
        let send_id = sess.lock().send_route().unwrap();
        sess.net().relay_hubs.get(&send_id).cloned()
    };
    assert_eq!(cur_hub.as_deref(), Some("hub-slow"), "初始只能走 hub-slow");
    assert_eq!(hub_slow.relays_paired.load(Ordering::SeqCst), 1);
    // 第一次选上发送路由也报 `Switched`，两端都记下了发送路由所在的 Hub（以后换 Hub 才报得出「旧 → 新」）
    let sess_b = b.node().sessions()[0].clone();
    let settle = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let a_seen = sess.net().send_hub.is_some();
        let b_seen = sess_b.net().send_hub.is_some();
        if (a_seen && b_seen) || tokio::time::Instant::now() >= settle {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(sess.net().send_hub.as_deref(), Some("hub-slow"), "主控方没记下发送路由所在的 Hub");
    assert_eq!(sess_b.net().send_hub.as_deref(), Some("hub-slow"), "响应方没记下发送路由所在的 Hub");

    // 高优 hub-fast 先在 a 侧恢复，此时 b 尚未接入 hub-fast；failback 第 1 次试探只查/只拨 hub-fast，绝不重拨 hub-slow
    tokio::time::sleep(Duration::from_millis(40)).await;
    *hub_fast.caps.lock().unwrap() = Caps { sig: true, relay: true };
    tokio::time::sleep(Duration::from_millis(70)).await;
    assert_eq!(hub_slow.relays_paired.load(Ordering::SeqCst), 1, "failback 不得重拨已在用的低优 hub-slow");

    // 随后 b 也接入 hub-fast，有界重试自动把 hub-fast Relay 挂入同一会话
    b.add_hub(fast_b).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if sess.net().relay_hubs.values().any(|h| h == "hub-fast") {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "hub-fast 在两端恢复后应通过有界 failback 挂入高优 Relay");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(hub_slow.relays_paired.load(Ordering::SeqCst), 1, "整个回切过程仍不得重拨 hub-slow");
    drop(ch);

    ha.close().await;
    hb.close().await;
}

/// 「中继会话换了 Hub」只在发送路由从一台 Hub 的 Relay 换到另一台 Hub 的 Relay 时报：旧 Hub 用记下的（换之前那条路由
/// 可能已经从 `relay_hubs` 里清掉了），第一次选上、同一台 Hub 上重建的、中间换到过直连的都不报。
#[test]
fn send_moved_reports_only_relay_to_relay_hub_changes() {
    let mut net = sess::SessNet::default();
    for (rid, hub) in [(1, "hub-a"), (2, "hub-b"), (4, "hub-b"), (5, "hub-a"), (6, "hub-a")] {
        net.relay_hubs.insert(rid, hub.to_owned());
    }
    let moved = |a: &str, b: &str| Some((a.to_owned(), b.to_owned()));
    assert_eq!(net.send_moved(1), None, "第一次选上");
    net.relay_hubs.remove(&1);
    assert_eq!(net.send_moved(2), moved("hub-a", "hub-b"), "旧路由死了、登记已清掉，照样报 a → b");
    assert_eq!(net.send_moved(4), None, "同一台 Hub 上的另一条 Relay");
    assert_eq!(net.send_moved(5), moved("hub-b", "hub-a"));
    assert_eq!(net.send_moved(3), None, "换到直连（不在 relay_hubs 里）");
    assert_eq!(net.send_moved(2), None, "直连换回 Relay：中间不在任何 Hub 上，不算换 Hub");
    assert_eq!(net.send_moved(6), moved("hub-b", "hub-a"));
}

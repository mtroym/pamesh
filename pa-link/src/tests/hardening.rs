//! 加固用的回归测试：Dial 被撤掉、超长参数、决定之前 RESET 这几处会话层的情形，以及安全方面的检查（`peers_and_signals`：
//! 吊销、冻结、信令、QUIC 尝试和 Debug 不打密钥；`handshake_and_keys`：握手、`K_AB` 缓存、已知答案向量、本地帧长上限）。
//! 会话层（`Core`）能单独测的在 `session::tests` 里，锁顺序的在 `node::tests_node_core` 里。

use super::*;
use crate::error::{ChannelReset, InvalidArg, LinkError, LocalReason};
use std::sync::atomic::{AtomicBool, AtomicUsize};

pub(super) fn reset_of(e: &std::io::Error) -> Option<ChannelReset> {
    e.get_ref().and_then(|x| x.downcast_ref::<ChannelReset>()).cloned()
}

/// 等预算回到「只有会话的预留」（用过的通道的预留在会话的计时协程里异步放），返回这时的字节数。
pub(super) async fn settled_budget(host: &LinkHost) -> u64 {
    let per = Limits::default().session_reserve;
    wait_until("budget settles to session reserves only", secs(3), || {
        let (used, n) = host.usage();
        used == n as u64 * per
    })
    .await;
    host.usage().0
}

/// 处理函数的 future 被 drop（跑完或者被取消）时加一。
struct Gone(Arc<AtomicUsize>);
impl Drop for Gone {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

// ═════════════ 会话层：Dial 被撤掉、超长参数、决定之前 RESET ═════════════

/// Dial 的 future 在 OPEN 分到 `seq` 之后、等回应期间被撤掉（`timeout`）：按超时处理，
/// 分到了 `seq` 就发 RESET。对方的处理函数还没做决定通道就结束了：任务被取消，不会再去 accept。
/// 本端不留僵尸通道、名额和预算都回来，新的 Dial 照常。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelled_dial_resets_and_aborts_undecided_handler() {
    timeout(secs(30), async {
        let l = Limits { channels_open: 4, ..Limits::default() };
        let env = Env::with(Carrier::Pipe, fast_timing(), l);
        let sess = env.connect().await;
        let base = settled_budget(&env.hosts[0]).await;
        let (started, gone, decided) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (s2, g2, d2) = (started.clone(), gone.clone(), decided.clone());
        env.b
            .handle("slow", move |req: OpenRequest| {
                let (s, g, d) = (s2.clone(), g2.clone(), d2.clone());
                async move {
                    let _g = Gone(g);
                    s.fetch_add(1, Ordering::SeqCst);
                    sleep(ms(300)).await;
                    d.fetch_add(1, Ordering::SeqCst);
                    let _ = req.accept(b"").await;
                }
            })
            .unwrap();
        for _ in 0..4 {
            assert!(timeout(ms(100), env.a.dial("b", "slow", b"")).await.is_err());
        }
        wait_until("both sides drop the cancelled channels", secs(3), || {
            env.a.sessions()[0].open_channels == 0 && env.b.with_core(&env.fpr("a"), sess, |c| c.chans_len()) == Some(0)
        })
        .await;
        sleep(ms(500)).await;
        assert!(started.load(Ordering::SeqCst) >= 1, "OPEN never reached b");
        assert_eq!(gone.load(Ordering::SeqCst), started.load(Ordering::SeqCst), "every started handler was dropped");
        assert_eq!(decided.load(Ordering::SeqCst), 0, "aborted handlers never get past the wait");
        assert_eq!(env.hosts[0].usage().0, base, "reservations released");
        let r = timeout(secs(3), env.a.dial("b", "echo", b"")).await;
        assert!(matches!(r, Ok(Ok(_))), "{r:?}");
    })
    .await
    .unwrap();
}

/// Dial 的参数超过 8192 字节（合法 JSON；70 KB 的连一条 Noise 消息都装不下）：本地就报
/// `Invalid(ParamsTooLong)`，不发 OPEN；会话、别的通道照常，也不重建路由。正好 8192 字节的照常发。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oversized_dial_params_fail_locally_and_session_survives() {
    timeout(secs(30), async {
        let env = Env::new(Carrier::Pipe).await;
        let sess = env.connect().await;
        let mut other = env.a.dial("b", "echo", b"").await.unwrap();
        let made = env.routes_made();
        let exact = format!("\"{}\"", "x".repeat(MAX_JSON_BLOB - 2));
        assert_eq!(exact.len(), MAX_JSON_BLOB);
        let ch = env.a.dial("b", "echo", exact.as_bytes()).await;
        assert!(ch.is_ok(), "8192 bytes is allowed: {:?}", ch.err());
        for n in [MAX_JSON_BLOB - 1, 9000, 70_000] {
            let big = format!("\"{}\"", "x".repeat(n));
            let t0 = Instant::now();
            let r = env.a.dial("b", "echo", big.as_bytes()).await;
            assert!(matches!(r, Err(DialError::Invalid(InvalidArg::ParamsTooLong))), "{}: {r:?}", big.len());
            assert!(t0.elapsed() < secs(1), "fails right away");
        }
        other.write_all(b"still here").await.unwrap();
        let mut buf = [0u8; 10];
        timeout(secs(3), other.read_exact(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf, b"still here");
        assert!(env.a.sessions().iter().any(|s| s.id == sess) && env.b.sessions().iter().any(|s| s.id == sess));
        assert_eq!(env.routes_made(), made, "no route was torn down and rebuilt");
    })
    .await
    .unwrap();
}

/// 诚实的对端，Dial 超时比处理函数做决定还短（审批要等用户点确认），每个超时的 Dial 都发
/// RESET。没做决定的处理函数不拿预留（预留在 accept 的第 3 步），通道在决定之前结束就取消任务；句柄 drop 以后表项
/// 删掉。所以接的一方不攒预留、不漏表项，之后放行也没有处理函数再去 accept。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reset_before_decision_holds_no_budget_and_leaks_nothing() {
    timeout(secs(60), async {
        let env = Env::new(Carrier::Relay).await;
        let sess = env.connect().await;
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let accept_tried = Arc::new(AtomicUsize::new(0));
        let (g2, e2) = (gate.clone(), accept_tried.clone());
        env.b
            .handle("approve", move |req: OpenRequest| {
                let (g, e) = (g2.clone(), e2.clone());
                async move {
                    let _p = g.acquire().await;
                    e.fetch_add(1, Ordering::SeqCst);
                    let _ = req.accept(b"").await;
                }
            })
            .unwrap();
        let base = settled_budget(&env.hosts[1]).await;
        const N: usize = 40;
        for _ in 0..N {
            let r = env.a.dial_timeout("b", "approve", b"", ms(50)).await;
            assert!(matches!(r, Err(DialError::Timeout)), "{r:?}");
            assert_eq!(env.hosts[1].usage().0, base, "an undecided handler holds no reservation");
        }
        wait_until("b drops every entry", secs(10), || env.b.with_core(&env.fpr("a"), sess, |c| c.chans_len()) == Some(0)).await;
        gate.add_permits(N);
        sleep(ms(300)).await;
        assert_eq!(accept_tried.load(Ordering::SeqCst), 0, "aborted handlers never resume");
        assert_eq!(env.hosts[1].usage().0, base);
        assert_eq!(env.b.with_core(&env.fpr("a"), sess, |c| (c.chans_len(), c.undecided_handlers())), Some((0, 0)));
        assert_eq!(env.a.sessions()[0].open_channels, 0);
    })
    .await
    .unwrap();
}

// ═════════════ 吊销、冻结、信令、QUIC 尝试与 Debug 输出 ═════════════

mod peers_and_signals {
    use super::*;

    fn hs_on(carrier: Carrier, l: Limits) -> Hs {
        let env = Env::with(carrier, fast_timing(), l);
        let idc = env.roster.add("c", Kind::Node);
        Hs { env, idc }
    }

    /// 对端被吊销，而且它不配合（它发的 BYE revoked 到不了本端）：本端要靠自己的名册核对立即拆掉会话，通道报本地 `revoked`。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn revoked_peer_silent_is_torn_down_locally() {
        timeout(secs(30), async {
            let env = Env::new(Carrier::Relay).await;
            env.connect().await;
            let mut ch = env.a.dial("b", "echo", b"").await.unwrap();
            for c in env.ctls(1, RouteKind::Relay) {
                c.blackhole_out(true);
            }
            env.roster.revoke("b");
            wait_until("a tears down session with revoked b by itself", secs(2), || env.a.sessions().is_empty()).await;
            let mut buf = [0u8; 4];
            let e = ch.read(&mut buf).await.unwrap_err();
            assert_eq!(reset_of(&e), Some(ChannelReset::Local(LocalReason::Revoked)), "{e:?}");
        })
        .await
        .unwrap();
    }

    /// 本端自己被吊销，对端不配合：本端照样立即拆掉自己的会话。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn self_revoked_silent_peer_is_torn_down_locally() {
        timeout(secs(30), async {
            let env = Env::new(Carrier::Relay).await;
            env.connect().await;
            for c in env.ctls(0, RouteKind::Relay) {
                c.blackhole_out(true);
            }
            env.roster.revoke("b");
            wait_until("b (self revoked) tears down by itself", secs(2), || env.b.sessions().is_empty()).await;
        })
        .await
        .unwrap();
    }

    /// 确认时复核：第 2 条发出之后、确认之前，发起方被吊销 / 本端被吊销 / 本端名册落后。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn confirm_time_recheck() {
        timeout(secs(40), async {
            for (what, want) in [("peer revoked", &b"revoked"[..]), ("self revoked", &b"revoked"[..]), ("roster behind", &b"roster"[..])] {
                let h = Hs::new().await;
                let m = h.msg1(Mode::New);
                let HsOut::Ok { mut t, nt, .. } = h.send(h.craft(&m)).await else { panic!("{what}: msg2") };
                match what {
                    "peer revoked" => h.env.roster.revoke("c"),
                    "self revoked" => h.env.roster.revoke("b"),
                    _ => h.env.roster.set_state(RosterState::Behind),
                }
                sleep(ms(100)).await;
                Hs::confirm(&mut t, &nt, rf::encode_ping(1, 0)).await;
                let f = Hs::next(&mut t, &nt).await;
                assert_eq!(f, Some(RouteFrame::Bye { reason: Bytes::copy_from_slice(want) }), "{what}");
                sleep(ms(200)).await;
                assert_eq!(h.b_sessions(), 0, "{what}");
                assert_eq!(h.env.hosts[0].usage().1, 0, "{what}: no session reservation left behind");
            }
        })
        .await
        .unwrap();
    }

    /// QUIC 路由：尝试绑在（本地身份，对端，会话）上；QUIC 上不能 new，哪怕尝试和 PSK 都对。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn quic_attempt_binding_and_no_new() {
        timeout(secs(40), async {
            let h = hs_on(Carrier::Quic, Limits::default());
            let m1 = h.msg1(Mode::New);
            let HsOut::Ok { t: mut t1, nt: n1, inc: binc, .. } = h.send(h.craft(&m1)).await else { panic!("s1") };
            Hs::confirm_ping(&mut t1, &n1).await;
            let mut m2 = h.msg1(Mode::New);
            m2.inc = m1.inc;
            let HsOut::Ok { t: mut t2, nt: n2, .. } = h.send(h.craft(&m2)).await else { panic!("s2") };
            Hs::confirm_ping(&mut t2, &n2).await;
            let aid: [u8; 8] = crypto::random();
            let pk: [u8; 32] = crypto::random();
            h.env.b.inject_attempt(&h.env.fpr("c"), m1.sess, aid, pk, "127.0.0.1:9".parse().unwrap()).await.unwrap();
            let psk = crate::direct::probe::Keys::derive(&pk).psk;
            let quic = |m: &Msg1| {
                let mut c = h.craft(m);
                c.kind = RouteKind::Quic;
                c.ctx = RespCtx::Quic { from: "127.0.0.1:9".parse().unwrap() };
                c.psk = Some(psk.clone());
                c
            };
            let mut r = h.msg1(Mode::Resume);
            r.sess = m1.sess;
            r.inc = m1.inc;
            r.peer_inc = Some(binc);
            r.route = RouteKind::Quic;
            r.a = Some(AttemptId(aid));
            assert!(matches!(h.send(quic(&r)).await, HsOut::Ok { .. }), "control: right attempt, right session");
            let mut r2 = r.clone();
            r2.sess = m2.sess;
            assert!(dropped(&h.send(quic(&r2)).await), "attempt registered for another session");
            let mut n = h.msg1(Mode::New);
            n.sess = m1.sess;
            n.inc = m1.inc;
            n.route = RouteKind::Quic;
            n.a = Some(AttemptId(aid));
            assert!(dropped(&h.send(quic(&n)).await), "quic mode new with a valid attempt");
        })
        .await
        .unwrap();
    }

    /// Relay：路由开头的响应方 cid 必须等于信令的 to（同一个 `LinkHost` 的另一个本地身份不能被拉来握手）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn relay_header_responder_must_match_signal_to() {
        timeout(secs(30), async {
            let h = Hs::new().await;
            let mut m = h.msg1(Mode::New);
            m.route = RouteKind::Relay;
            let mut c = h.craft(&m);
            c.kind = RouteKind::Relay;
            c.ctx = RespCtx::Relay { from: "c".into(), to: "a".into() };
            assert!(dropped(&h.send(c).await), "header to=b but signal was to a");
            let mut c = h.craft(&m);
            c.kind = RouteKind::Relay;
            c.ctx = RespCtx::Relay { from: "c".into(), to: "b".into() };
            assert!(matches!(h.send(c).await, HsOut::Ok { .. }), "control");
        })
        .await
        .unwrap();
    }

    pub(super) fn sig_for(kab: &[u8; 32], from: &str, to: &str, rid: [u8; 16]) -> SigIn {
        let ts = SystemClock.wall_ms();
        let mac = crypto::sig_mac(kab, from, to, "link", &rid, ts);
        SigIn { hub: String::new(), from: from.into(), to: to.into(), ts, body: Bytes::from(SigBody::v1(rid, ts, mac).encode()) }
    }

    /// web 成员（mac 是它自己的 K_AB 算的，合法）发来的信令：b 不去连 Relay。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn signal_from_web_member_ignored() {
        timeout(secs(30), async {
            let env = Env::new(Carrier::Relay).await;
            let hub = env.hub.clone().unwrap();
            let w = env.roster.add("w", Kind::Web);
            let mb = env.roster.member("b").unwrap();
            let kab = crypto::k_ab(&w.secret, &mb.kex_pub, &env.roster.genesis(), "w", "b").unwrap();
            let rid: [u8; 16] = crypto::random();
            hub.inject_signal(sig_for(&kab, "w", "b", rid));
            sleep(ms(500)).await;
            assert_eq!(hub.responder_conns.load(Ordering::SeqCst), 0);
        })
        .await
        .unwrap();
    }

    /// 同一条信令重放（Hub 作恶，或者经两条信箱连接到两次）：b 只连一次 role=r（信令去重）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn signal_replay_connects_once() {
        timeout(secs(30), async {
            let env = Env::new(Carrier::Relay).await;
            let hub = env.hub.clone().unwrap();
            let mb = env.roster.member("b").unwrap();
            let kab = env.a.node().kab(&mb).unwrap();
            let rid: [u8; 16] = crypto::random();
            let s = sig_for(&kab, "a", "b", rid);
            hub.inject_signal(s.clone());
            sleep(ms(300)).await;
            hub.inject_signal(s);
            sleep(ms(300)).await;
            assert_eq!(hub.responder_conns.load(Ordering::SeqCst), 1);
        })
        .await
        .unwrap();
    }

    /// 名册冻结：所有会话立即结束，通道以本地 `roster` 交给上层。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn frozen_tears_down() {
        timeout(secs(30), async {
            let env = Env::new(Carrier::Pipe).await;
            let mut ch = env.a.dial("b", "echo", b"").await.unwrap();
            env.roster.set_state(RosterState::Frozen);
            wait_until("frozen tears down", secs(2), || env.a.sessions().is_empty()).await;
            let mut buf = [0u8; 4];
            let e = ch.read(&mut buf).await.unwrap_err();
            assert_eq!(reset_of(&e), Some(ChannelReset::Local(LocalReason::Roster)), "{e:?}");
        })
        .await
        .unwrap();
    }

    /// 拨号前查 KexPub 撞车。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dial_refuses_kex_clash() {
        timeout(secs(30), async {
            let env = Env::new(Carrier::Pipe).await;
            let kb = env.roster.member("b").unwrap().kex_pub;
            env.roster.add_with_key("d", Kind::Node, kb);
            assert!(matches!(env.a.dial("b", "echo", b"").await, Err(DialError::KexClash)));
        })
        .await
        .unwrap();
    }

    /// QUIC 认证前限流（`docs/specs/link-protocol.md` §8：每个来源地址每分钟 N 次）：超了以后 ignore。只在 127.0.0.1 上收发。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn quic_preauth_limit() {
        timeout(secs(40), async {
            let env = Env::with(Carrier::Quic, fast_timing(), Limits { quic_preauth_per_addr: 2, ..Limits::default() });
            let sess = env.a.dial("b", "echo", b"").await.unwrap().session();
            let stranger = crate::transport::quic::QuicEp::bind("127.0.0.1:0".parse().unwrap(), &Limits::default()).unwrap();
            // 让 stranger 的地址进 b 的探测地址集合
            env.b.inject_attempt(&env.fpr("a"), sess, crypto::random(), crypto::random(), stranger.local_addr().unwrap()).await.unwrap();
            let target = env.hosts[1].quic_addr().unwrap();
            let mut ok = 0;
            for _ in 0..4 {
                if stranger.connect(target, secs(1)).await.is_ok() {
                    ok += 1;
                }
            }
            assert_eq!(ok, 2, "only the first 2 handshakes per minute get past pre-auth");
        })
        .await
        .unwrap();
    }

    /// 对端 RESET 帧里写 `revoked`，上层拿到的是 `ChannelReset::Peer("revoked")`，
    /// 和本地原因 `Local(Revoked)` 分得开；会话照常。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn peer_reset_reason_cannot_pose_as_local() {
        timeout(secs(30), async {
            let env = Env::new(Carrier::Relay).await;
            env.b
                .handle("evil", |req: OpenRequest| async move {
                    let Ok(ch) = req.accept(b"").await else { return };
                    ch.reset("revoked").unwrap();
                    sleep(ms(500)).await;
                })
                .unwrap();
            let mut ch = env.a.dial("b", "evil", b"").await.unwrap();
            let mut buf = [0u8; 4];
            let e = ch.read(&mut buf).await.unwrap_err();
            assert_eq!(reset_of(&e), Some(ChannelReset::Peer("revoked".into())), "{e:?}");
            assert_ne!(reset_of(&e), Some(ChannelReset::Local(LocalReason::Revoked)));
            assert_eq!(ch.reset_reason(), Some(ChannelReset::Peer("revoked".into())));
            assert_eq!(env.a.sessions().len(), 1);
        })
        .await
        .unwrap();
    }

    /// CTRL cand 的 `pk`（升级尝试的种子，psk / hk 都从它派生）不进 Debug。
    #[test]
    fn cand_debug_redacts_pk() {
        let pk = [0xabu8; 32];
        let j = format!(r#"{{"t":"cand","a":"0102030405060708","pk":"{}","c":[],"why":"none"}}"#, hex::encode(pk));
        let c = crate::wire::json::Ctrl::parse(j.as_bytes()).unwrap();
        let s = format!("ctrl ignored: {c:?}");
        assert!(!s.contains("171, 171") && !s.contains("abab") && !s.contains("[171"), "{s}");
        assert!(s.contains("redacted") && s.contains("0102030405060708"), "{s}");
    }

    /// `RelayRole` 的 Debug 不打 `j`（Relay 配对凭据），也不打 `jh`。
    #[test]
    fn relay_role_debug_redacts_j() {
        let j = [0x5au8; 16];
        let s = format!("{:?} {:?}", RelayRole::Responder { j }, RelayRole::Initiator { jh: [0x5au8; 32] });
        assert!(!s.contains("90, 90") && !s.contains("5a5a") && !s.contains("[90"), "{s}");
        assert!(s.contains("Responder") && s.contains("Initiator") && s.contains("redacted"), "{s}");
    }
}

// ═════════════ 握手、密钥缓存、已知答案向量与本地帧长 ═════════════

mod handshake_and_keys {
    use super::peers_and_signals::sig_for;
    use super::*;
    use tokio::sync::watch;

    fn hs_on(carrier: Carrier, l: Limits) -> Hs {
        let env = Env::with(carrier, fast_timing(), l);
        let idc = env.roster.add("c", Kind::Node);
        Hs { env, idc }
    }

    fn bye(r: &'static [u8]) -> Option<RouteFrame> {
        Some(RouteFrame::Bye { reason: Bytes::from_static(r) })
    }

    /// 响应方拒绝「自己连自己」（发起方 cid = 本地身份，握手第 2 步）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn responder_drops_self_initiator() {
        timeout(secs(30), async {
            let h = Hs::new().await;
            let m = h.msg1(Mode::New);
            let mut c = h.craft(&m);
            c.from = "a".into();
            c.to = "a".into();
            c.secret = h.env.ida.secret.clone();
            c.to_pub = h.env.roster.member("a").unwrap().kex_pub;
            assert!(dropped(&h.send(c).await), "a -> a");
        })
        .await
        .unwrap();
    }

    /// 握手额度（每对端每分钟 N 次，握手第 3 步）：只算确认过的；满了在 DH 之前丢掉。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn handshake_quota_counts_confirmed_only() {
        timeout(secs(60), async {
            let h = Hs::with(Limits { handshakes_per_peer: 2, ..Limits::default() }).await;
            for i in 0..3 {
                let m = h.msg1(Mode::New);
                assert!(matches!(h.send(h.craft(&m)).await, HsOut::Ok { .. }), "unconfirmed {i} does not count");
            }
            let first = h.msg1(Mode::New);
            let mut keep = Vec::new();
            for i in 0..2 {
                let mut m = h.msg1(Mode::New);
                m.inc = first.inc;
                let HsOut::Ok { mut t, nt, .. } = h.send(h.craft(&m)).await else { panic!("confirmed {i}") };
                Hs::confirm_ping(&mut t, &nt).await;
                keep.push((t, nt));
            }
            let mut m = h.msg1(Mode::New);
            m.inc = first.inc;
            assert!(dropped(&h.send(h.craft(&m)).await), "3rd confirmed-quota handshake within the window");
        })
        .await
        .unwrap();
    }

    /// 第 1 条的名册头是分叉证据（n 不超过本地、acc 对不上）：确认后 BYE `roster`、交给 note_fork、不建会话，
    /// 确认时做的会话预留当场释放。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fork_evidence_no_session() {
        timeout(secs(30), async {
            let h = Hs::new().await;
            let mut m = h.msg1(Mode::New);
            m.roster = RosterHead { n: m.roster.n, acc: [7u8; 32] };
            let HsOut::Ok { mut t, nt, .. } = h.send(h.craft(&m)).await else { panic!("msg2") };
            Hs::confirm(&mut t, &nt, rf::encode_ping(1, 0)).await;
            assert_eq!(Hs::next(&mut t, &nt).await, bye(b"roster"));
            sleep(ms(200)).await;
            assert_eq!(h.b_sessions(), 0);
            assert_eq!(h.env.roster.forks_noted().len(), 1);
            assert_eq!(h.env.hosts[0].usage().1, 0, "reservation released");
        })
        .await
        .unwrap();
    }

    /// Dial 一个 web 成员：WrongKind。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dial_refuses_web_member() {
        timeout(secs(30), async {
            let env = Env::new(Carrier::Pipe).await;
            env.roster.add("w", Kind::Web);
            assert!(matches!(env.a.dial("w", "echo", b"").await, Err(DialError::WrongKind)));
        })
        .await
        .unwrap();
    }

    /// welcome 的 caps 要 sig 和 relay **都有**才发信令、连 Relay。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn relay_needs_both_caps() {
        timeout(secs(30), async {
            for caps in [Caps { sig: true, relay: false }, Caps { sig: false, relay: true }] {
                let env = Env::new(Carrier::Relay).await;
                let hub = env.hub.clone().unwrap();
                *hub.caps.lock().unwrap() = caps;
                assert!(env.a.dial("b", "echo", b"").await.is_err(), "{caps:?}");
                assert_eq!(hub.signals.load(Ordering::SeqCst), 0, "{caps:?}");
                assert_eq!(hub.responder_conns.load(Ordering::SeqCst), 0, "{caps:?}");
            }
        })
        .await
        .unwrap();
    }

    /// 发送方的 KexPub 和别人撞车：信令不处理。先给一条不撞车的做对照。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn signal_from_kex_clash_member_ignored() {
        timeout(secs(30), async {
            let env = Env::new(Carrier::Relay).await;
            let hub = env.hub.clone().unwrap();
            let c = env.roster.add("c", Kind::Node);
            let mb = env.roster.member("b").unwrap();
            let kab = crypto::k_ab(&c.secret, &mb.kex_pub, &env.roster.genesis(), "c", "b").unwrap();
            hub.inject_signal(sig_for(&kab, "c", "b", crypto::random()));
            wait_until("control signal from c accepted", secs(2), || hub.responder_conns.load(Ordering::SeqCst) == 1).await;
            let kc = env.roster.member("c").unwrap().kex_pub;
            env.roster.add_with_key("d", Kind::Node, kc);
            sleep(ms(100)).await;
            hub.inject_signal(sig_for(&kab, "c", "b", crypto::random()));
            sleep(ms(500)).await;
            assert_eq!(hub.responder_conns.load(Ordering::SeqCst), 1, "signal from a kex-clash member must be ignored");
        })
        .await
        .unwrap();
    }

    /// 确认时复核「本端在册」要核对 KexPub：本端 cid 还在、但名册里的 KexPub 换了（同 cid 重新入册）→ BYE revoked。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn confirm_time_self_kex_replaced() {
        timeout(secs(30), async {
            let h = Hs::new().await;
            let m = h.msg1(Mode::New);
            let HsOut::Ok { mut t, nt, .. } = h.send(h.craft(&m)).await else { panic!("msg2") };
            h.env.roster.revoke("b");
            h.env.roster.add("b", Kind::Node);
            sleep(ms(100)).await;
            Hs::confirm(&mut t, &nt, rf::encode_ping(1, 0)).await;
            assert_eq!(Hs::next(&mut t, &nt).await, bye(b"revoked"));
            sleep(ms(200)).await;
            assert_eq!(h.b_sessions(), 0);
        })
        .await
        .unwrap();
    }

    /// 手工当响应方：读路由开头和第 1 条，返回 Noise 的响应方状态和解出来的 Msg1。
    async fn manual_responder(
        t: &mut Transport,
        genesis: &[u8; 32],
        from: &str,
        to: &str,
        secret: &Zeroizing<[u8; 32]>,
    ) -> (noise::Responder, Msg1) {
        let first = timeout(secs(3), Transport::recv(t.stream.as_mut(), &t.closer)).await.unwrap().unwrap();
        let h = header::decode_route_header(&first).unwrap();
        assert_eq!((h.initiator, h.responder), (from, to));
        let prologue = header::prologue(genesis, from, to);
        let r = noise::responder_msg1(secret, &prologue, false, h.msg1).unwrap();
        let m1 = Msg1::parse(&r.payload).unwrap();
        (r, m1)
    }

    /// 发起方收到第 2 条之后复核吊销：c 在第 2 条之前被吊销 → 不建会话；
    /// 发第 1 条之前做的会话预留当场释放（握手第 1 步，没建成的会话）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn initiator_rechecks_revocation_after_msg2() {
        timeout(secs(30), async {
            let h = Hs::new().await;
            let node_a = h.env.a.node().clone();
            let pc = h.env.roster.member("c").unwrap();
            let (ta, mut tc) = pipe::pair();
            let peer = pc.clone();
            let reserve = node_a.host.reserve_session(&pc.fpr).unwrap();
            assert_eq!(h.env.hosts[0].usage().1, 1);
            let j = tokio::spawn(async move {
                hs::initiate(&node_a, ta, &peer, hs::Want::New(SessId(crypto::random()), reserve), None).await.map(|o| o.is_some())
            });
            let g = h.env.roster.genesis();
            let (r, _m1) = manual_responder(&mut tc, &g, "a", "c", &h.idc.secret).await;
            h.env.roster.revoke("c");
            sleep(ms(100)).await;
            let ok = Msg2::Ok { inc: Inc(crypto::random()), recv: 0, ts: SystemClock.wall_ms(), roster: h.env.roster.head() };
            let (m2, _nt) = r.msg2(None, &ok.encode()).unwrap();
            Transport::send(tc.sink.as_mut(), &tc.closer, Bytes::from(m2)).await.unwrap();
            let res = timeout(secs(5), j).await.unwrap().unwrap();
            assert!(matches!(res, Err(hs::InitErr::Revoked)), "{res:?}");
            sleep(ms(300)).await;
            assert!(h.env.a.sessions().is_empty());
            assert_eq!(h.env.hosts[0].usage().1, 0, "reservation released");
        })
        .await
        .unwrap();
    }

    /// 发起方 resume 时核对第 2 条的 `inc`（= 会话记的对端实例号）和 `recv`（≤ 本端发出过的最大序号）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn initiator_resume_checks_msg2_inc_and_recv() {
        timeout(secs(40), async {
            let h = Hs::new().await;
            // c → a 先建一个会话（a 是响应方），c 留着这条路由
            let m = h.msg1(Mode::New);
            let mut cr = h.craft(&m);
            cr.to = "a".into();
            cr.to_pub = h.env.roster.member("a").unwrap().kex_pub;
            let HsOut::Ok { t: mut t0, nt: n0, .. } = h.send(cr).await else { panic!("new") };
            Hs::confirm_ping(&mut t0, &n0).await;
            let node_a = h.env.a.node().clone();
            let s = node_a.sessions().into_iter().find(|s| s.id == m.sess).unwrap();
            let pc = h.env.roster.member("c").unwrap();
            let g = h.env.roster.genesis();
            for (what, inc, recv, want_ok) in [
                ("wrong inc", Inc(crypto::random()), 0u64, false),
                ("recv beyond max sent", m.inc, 1_000_000, false),
                ("control", m.inc, 0, true),
            ] {
                let (ta, mut tc) = pipe::pair();
                let (node, peer, s2) = (node_a.clone(), pc.clone(), s.clone());
                let j = tokio::spawn(async move { hs::initiate(&node, ta, &peer, hs::Want::Resume(s2), None).await.map(|o| o.is_some()) });
                let (r, m1) = manual_responder(&mut tc, &g, "a", "c", &h.idc.secret).await;
                assert_eq!(m1.mode, Mode::Resume, "{what}");
                let ok = Msg2::Ok { inc, recv, ts: SystemClock.wall_ms(), roster: h.env.roster.head() };
                let (m2, _nt) = r.msg2(None, &ok.encode()).unwrap();
                Transport::send(tc.sink.as_mut(), &tc.closer, Bytes::from(m2)).await.unwrap();
                let res = timeout(secs(5), j).await.unwrap().unwrap();
                if want_ok {
                    assert!(matches!(res, Ok(false)), "{what}: {res:?}");
                } else {
                    assert!(matches!(res, Err(hs::InitErr::Failed(_))), "{what}: {res:?}");
                }
            }
        })
        .await
        .unwrap();
    }

    /// QUIC 路由的客户端必须是会话的主控方：b 是主控方的会话，a 当 QUIC 客户端来 resume → 断开。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn quic_client_must_be_session_initiator() {
        timeout(secs(40), async {
            let h = hs_on(Carrier::Quic, Limits::default());
            let ch = h.env.b.dial("a", "echo", b"").await.unwrap();
            let sess = ch.session();
            let aid: [u8; 8] = crypto::random();
            let pk: [u8; 32] = crypto::random();
            // b 是主控方：钩子登记尝试之后会去拨 127.0.0.1:9（本机回环、拨不通，无所谓），尝试已经登记了
            let _ = h.env.b.inject_attempt(&h.env.fpr("a"), sess, aid, pk, "127.0.0.1:9".parse().unwrap()).await;
            let mut r = h.msg1(Mode::Resume);
            r.sess = sess;
            r.inc = h.env.a.node().inc;
            r.peer_inc = Some(h.env.b.node().inc);
            r.route = RouteKind::Quic;
            r.a = Some(AttemptId(aid));
            let mut c = h.craft(&r);
            c.from = "a".into();
            c.secret = h.env.ida.secret.clone();
            c.kind = RouteKind::Quic;
            c.ctx = RespCtx::Quic { from: "127.0.0.1:9".parse().unwrap() };
            c.psk = Some(crate::direct::probe::Keys::derive(&pk).psk);
            assert!(dropped(&h.send(c).await), "QUIC client is not the session initiator");
            drop(ch);
        })
        .await
        .unwrap();
    }

    /// 已知答案向量：`K_AB`、`mac`（v1、v2）、`j`、`jh`、`psk` / `hk`
    /// 两头对——crate 里的函数、按规范写的算法（`docs/specs/link-protocol.md` §2.2、§2.3）用 hkdf / hmac / sha2 独立拼的，都要等于
    /// 规范里那张「已知答案向量」表（`docs/specs/link-protocol.md` §2.3）。
    /// 光查对称、绑定、长度的话，标签和拼接顺序写错两端照样一致。X25519 的两把私钥取 RFC 7748 §6.1 的，公钥和 DH 结果
    /// 就是那里公布的值；表里别的值是用独立的纯 Python 实现算的（先对过 RFC 7748、RFC 5869 的向量），不是抄 Rust 的输出。
    #[test]
    fn crypto_layouts_match_spec_text() {
        use hkdf::Hkdf;
        use hmac::{Hmac, KeyInit, Mac};
        use sha2::{Digest, Sha256};
        let hm = |k: &[u8], m: &[u8]| -> [u8; 32] {
            let mut h = <Hmac<Sha256> as KeyInit>::new_from_slice(k).unwrap();
            h.update(m);
            h.finalize().into_bytes().into()
        };
        let key = |s: &str| -> [u8; 32] { hex::decode(s).unwrap().try_into().unwrap() };
        // 表的输入：A = alice、B = bob 的 kex 私钥（RFC 7748 §6.1），genesis = 00..1f，rid = a0..af，pk = c0..df，hub = hub-a
        let (a, b) = (key(SK_A), key(SK_B));
        let g: [u8; 32] = std::array::from_fn(|i| i as u8);
        let rid: [u8; 16] = std::array::from_fn(|i| 0xa0 + i as u8);
        let pk: [u8; 32] = std::array::from_fn(|i| 0xc0 + i as u8);
        let ts = 1_763_520_000_000u64;
        // KexPub 和 DH
        assert_eq!(hex::encode(crypto::x25519_pub(&a)), KEX_A, "KexPub A");
        assert_eq!(hex::encode(crypto::x25519_pub(&b)), KEX_B, "KexPub B");
        let dh = x25519_dalek::StaticSecret::from(a).diffie_hellman(&x25519_dalek::PublicKey::from(key(KEX_B)));
        assert_eq!(hex::encode(dh.as_bytes()), DH, "X25519");
        // K_AB = HKDF(salt = genesis, ikm = X25519, info = "pa/link/k/v1" 0 ‖ lo 0 ‖ hi)
        let mut okm = [0u8; 32];
        Hkdf::<Sha256>::new(Some(&g), dh.as_bytes()).expand(b"pa/link/k/v1\0alice\0bob", &mut okm).unwrap();
        assert_eq!(hex::encode(okm), K_AB, "k_ab (spec text)");
        let kab = crypto::k_ab(&a, &key(KEX_B), &g, "alice", "bob").unwrap();
        assert_eq!(hex::encode(*kab), K_AB, "k_ab (crate, A's side)");
        assert_eq!(hex::encode(*crypto::k_ab(&b, &key(KEX_A), &g, "bob", "alice").unwrap()), K_AB, "k_ab (crate, B's side)");
        // mac v1 = HMAC(K_AB, "pa/link/sig/v1" 0 ‖ from 0 ‖ to 0 ‖ op 0 ‖ rid ‖ ts_be)[:16]
        let mut msg = b"pa/link/sig/v1\0alice\0bob\0link\0".to_vec();
        msg.extend_from_slice(&rid);
        msg.extend_from_slice(&ts.to_be_bytes());
        assert_eq!(hex::encode(&hm(&*kab, &msg)[..16]), MAC_V1, "sig mac v1 (spec text)");
        assert_eq!(hex::encode(crypto::sig_mac(&kab, "alice", "bob", "link", &rid, ts)), MAC_V1, "sig mac v1 (crate)");
        // mac v2 = HMAC(K_AB, "pa/link/sig/v2" 0 ‖ hub 0 ‖ from 0 ‖ to 0 ‖ op 0 ‖ rid ‖ ts_be)[:16]
        let mut msg = b"pa/link/sig/v2\0hub-a\0alice\0bob\0link\0".to_vec();
        msg.extend_from_slice(&rid);
        msg.extend_from_slice(&ts.to_be_bytes());
        assert_eq!(hex::encode(&hm(&*kab, &msg)[..16]), MAC_V2, "sig mac v2 (spec text)");
        assert_eq!(hex::encode(crypto::sig_mac_v2(&kab, "hub-a", "alice", "bob", "link", &rid, ts)), MAC_V2, "sig mac v2 (crate)");
        // j = HMAC(K_AB, "pa/link/relay/v1" 0 ‖ rid)[:16]，jh = SHA-256(j 的 16 个原始字节)
        let mut msg = b"pa/link/relay/v1\0".to_vec();
        msg.extend_from_slice(&rid);
        assert_eq!(hex::encode(&hm(&*kab, &msg)[..16]), J, "relay j (spec text)");
        let j = crypto::relay_j(&kab, &rid);
        assert_eq!(hex::encode(*j), J, "relay j (crate)");
        assert_eq!(hex::encode(Sha256::digest(*j)), JH, "relay jh (spec text)");
        assert_eq!(hex::encode(crypto::relay_jh(&j)), JH, "relay jh (crate)");
        // psk / hk = HKDF(salt = 空, ikm = pk, info = "pa/link/psk/v1" / "pa/link/probe/v1")
        let mut psk = [0u8; 32];
        Hkdf::<Sha256>::new(None, &pk).expand(b"pa/link/psk/v1", &mut psk).unwrap();
        let mut hk = [0u8; 32];
        Hkdf::<Sha256>::new(None, &pk).expand(b"pa/link/probe/v1", &mut hk).unwrap();
        assert_eq!((hex::encode(psk), hex::encode(hk)), (PSK.to_owned(), HK.to_owned()), "attempt keys (spec text)");
        let ks = crate::direct::probe::Keys::derive(&pk);
        assert_eq!((hex::encode(*ks.psk), hex::encode(*ks.hk)), (PSK.to_owned(), HK.to_owned()), "attempt keys (crate)");
        // 规范里的表和这里的常量是同一组（改了一边忘了另一边就挂）
        for v in [SK_A, SK_B, KEX_A, KEX_B, DH, K_AB, MAC_V1, MAC_V2, J, JH, PSK, HK] {
            assert!(SPEC_DOC.contains(v), "docs/specs/link-protocol.md 的已知答案向量表里没有 {v}");
        }
    }

    // 已知答案向量：输入、输出都是规范那张表里的值。
    const SK_A: &str = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
    const SK_B: &str = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
    const KEX_A: &str = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
    const KEX_B: &str = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
    const DH: &str = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
    const K_AB: &str = "8d55982912958ee1f81ea5ae0454196bb667243ed0d21fa99378d1dfcd0adb41";
    const MAC_V1: &str = "a2a8c1f01dd1fdcece6435222d9b5647";
    const MAC_V2: &str = "7b18b5be175b2a0fb5c56efc3a7440ff";
    const J: &str = "63a7b2e0aaead538d81b85c30653e627";
    const JH: &str = "abc6da1de28bb0947b0095ef2c9646c175374c7b2f84d6fa37e1a2cd454c158b";
    const PSK: &str = "fd751271e8f4674a5fa308b11af7157ffe9975665b2eeece5920d7bc13c7aa72";
    const HK: &str = "e110b5c2e6a138a58e46aa68d925a7f5b5f1552405579743d55cdea126e78355";
    const SPEC_DOC: &str = include_str!("../../../docs/specs/link-protocol.md");

    /// `valid_json_blob` 查 UTF-8（`docs/specs/link-protocol.md` §3.1：非空必须是合法的 **UTF-8** JSON 值）。
    /// 端到端：a 的 Dial 带这样的参数，本地就报 `Invalid(ParamsNotJson)`，b 的处理函数不会被调。对方发来的同样的 OPEN 回
    /// REJECT `bad` 在 `session::tests::open_params_not_utf8_rejected_bad` 里。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn json_blob_rejects_invalid_utf8() {
        timeout(secs(30), async {
            let bad: &[u8] = std::hint::black_box(b"\"\xff\xfe\"");
            assert!(std::str::from_utf8(bad).is_err());
            assert!(!crate::wire::sess::valid_json_blob(bad), "invalid UTF-8 is not a JSON value");
            assert!(crate::wire::sess::valid_json_blob(b"\"\xc3\xa9\""), "valid UTF-8 inside a string");
            let env = Env::new(Carrier::Pipe).await;
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            env.b
                .handle("p", move |req: OpenRequest| {
                    let tx = tx.clone();
                    async move {
                        let _ = tx.send(req.params().clone());
                        let _ = req.reject("denied");
                    }
                })
                .unwrap();
            let r = env.a.dial("b", "p", bad).await;
            assert!(matches!(r, Err(DialError::Invalid(InvalidArg::ParamsNotJson))), "{r:?}");
            sleep(ms(300)).await;
            assert!(rx.try_recv().is_err(), "handler was never called");
        })
        .await
        .unwrap();
    }

    /// 本端发出去的帧本地先查长度上限（OPEN 参数 ≤ 8192、RESET 原因 ≤ 256）：
    /// 超了返回错误、不发，会话和无关的通道照常。正好 256 字节的原因照常发到对方。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn oversized_local_frames_refused_locally() {
        timeout(secs(40), async {
            let env = Env::new(Carrier::Pipe).await;
            let mut ch1 = env.a.dial("b", "echo", b"").await.unwrap();
            let big = format!("\"{}\"", "x".repeat(9000));
            let r = env.a.dial("b", "echo", big.as_bytes()).await;
            assert!(matches!(r, Err(DialError::Invalid(InvalidArg::ParamsTooLong))), "{r:?}");
            let ch2 = env.a.dial("b", "echo", b"").await.unwrap();
            assert_eq!(ch2.reset(&"r".repeat(MAX_REASON + 1)), Err(LinkError::ReasonTooLong));
            let (tx, rx) = tokio::sync::oneshot::channel();
            let tx = Mutex::new(Some(tx));
            env.b
                .handle("hold", move |req: OpenRequest| {
                    let tx = tx.lock().unwrap().take();
                    async move {
                        let Ok(mut ch) = req.accept(b"").await else { return };
                        let mut buf = [0u8; 4];
                        let e = ch.read(&mut buf).await.unwrap_err();
                        if let Some(tx) = tx {
                            let _ = tx.send(reset_of(&e));
                        }
                    }
                })
                .unwrap();
            let ch3 = env.a.dial("b", "hold", b"").await.unwrap();
            let max = "r".repeat(MAX_REASON);
            ch3.reset(&max).unwrap();
            assert_eq!(timeout(secs(3), rx).await.unwrap().unwrap(), Some(ChannelReset::Peer(max)));
            ch1.write_all(b"ping").await.unwrap();
            let mut buf = [0u8; 4];
            timeout(secs(3), ch1.read_exact(&mut buf)).await.unwrap().unwrap();
            assert_eq!(&buf, b"ping");
            drop(ch2);
            assert_eq!((env.a.sessions().len(), env.b.sessions().len()), (1, 1));
        })
        .await
        .unwrap();
    }

    /// OPEN 参数超过一条 Noise 消息（65519 字节明文）：本地就报错，不会让写协程
    /// seal 失败、反复重建路由；同一会话上无关的通道照常。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn params_beyond_noise_limit_refused_locally() {
        timeout(secs(60), async {
            let env = Env::new(Carrier::Pipe).await;
            let mut ch1 = env.a.dial("b", "echo", b"").await.unwrap();
            let made = env.routes_made();
            let big = format!("\"{}\"", "x".repeat(70_000));
            let r = timeout(secs(1), env.a.dial("b", "echo", big.as_bytes())).await;
            assert!(matches!(r, Ok(Err(DialError::Invalid(InvalidArg::ParamsTooLong)))), "{r:?}");
            ch1.write_all(b"ping").await.unwrap();
            let mut buf = [0u8; 4];
            let rd = timeout(secs(3), ch1.read_exact(&mut buf)).await;
            assert!(matches!(rd, Ok(Ok(_))), "{rd:?}");
            assert_eq!(env.routes_made(), made);
        })
        .await
        .unwrap();
    }

    /// 升级尝试过期之后，同一个尝试的 QUIC resume 不再被接受（握手第 3 步「进行中的尝试」）。尝试由
    /// `direct::attempt::AttemptTable` 管，应答方的时限是回复写到路由上起 40 秒（这里调成 300ms）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn quic_attempt_expires() {
        timeout(secs(40), async {
            let env = Env::with_cfg(Carrier::Quic, fast_timing(), Limits::default(), wrap_fn, |c| c.direct.attempt.responder_ttl = ms(300));
            let idc = env.roster.add("c", Kind::Node);
            let h = Hs { env, idc };
            let m1 = h.msg1(Mode::New);
            let HsOut::Ok { t: mut t1, nt: n1, inc: binc, .. } = h.send(h.craft(&m1)).await else { panic!("new") };
            Hs::confirm_ping(&mut t1, &n1).await;
            let resume = |aid: [u8; 8], pk: [u8; 32]| {
                let mut r = h.msg1(Mode::Resume);
                r.sess = m1.sess;
                r.inc = m1.inc;
                r.peer_inc = Some(binc);
                r.route = RouteKind::Quic;
                r.a = Some(AttemptId(aid));
                let mut c = h.craft(&r);
                c.kind = RouteKind::Quic;
                c.ctx = RespCtx::Quic { from: "127.0.0.1:9".parse().unwrap() };
                c.psk = Some(crate::direct::probe::Keys::derive(&pk).psk);
                c
            };
            let (a1, p1) = (crypto::random(), crypto::random());
            h.env.b.inject_attempt(&h.env.fpr("c"), m1.sess, a1, p1, "127.0.0.1:9".parse().unwrap()).await.unwrap();
            assert!(matches!(h.send(resume(a1, p1)).await, HsOut::Ok { .. }), "control: fresh attempt");
            let (a2, p2) = (crypto::random(), crypto::random());
            h.env.b.inject_attempt(&h.env.fpr("c"), m1.sess, a2, p2, "127.0.0.1:9".parse().unwrap()).await.unwrap();
            sleep(ms(600)).await;
            assert!(dropped(&h.send(resume(a2, p2)).await), "expired attempt");
        })
        .await
        .unwrap();
    }

    /// 会话建好之后名册里出现了和对端 KexPub 撞车的成员（和这两个成员都不建 Link）：和对端的会话立即拆掉。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn kex_clash_after_session_tears_down() {
        timeout(secs(30), async {
            let env = Env::new(Carrier::Pipe).await;
            let _ch = env.a.dial("b", "echo", b"").await.unwrap();
            let kb = env.roster.member("b").unwrap().kex_pub;
            env.roster.add_with_key("d", Kind::Node, kb);
            wait_until("a tears down the session with clashing b", secs(2), || env.a.sessions().is_empty()).await;
        })
        .await
        .unwrap();
    }

    /// 对端的 FPR 不变、KexPub 换了（名册里同一个成员）：本端自己按名册核对拆掉会话（对端的 BYE 到不了）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn peer_kex_changed_same_fpr_tears_down_locally() {
        timeout(secs(30), async {
            let env = Env::new(Carrier::Relay).await;
            env.connect().await;
            for c in env.ctls(1, RouteKind::Relay) {
                c.blackhole_out(true);
            }
            // 也不让 a 的 resume 走通：否则 b 关承载后 a 去 resume，b 回 nosess，a 照样很快结束，测不出 a 自己的核对
            env.hub.as_ref().unwrap().drop_signals.store(true, Ordering::SeqCst);
            env.roster.set_kex("b", crypto::x25519_pub(&crypto::random()));
            wait_until("a tears down by itself", secs(2), || env.a.sessions().is_empty()).await;
        })
        .await
        .unwrap();
    }

    /// 对端 FPR 不变、
    /// KexPub 换了（名册里同一个成员）之后，`kab()` 给的是按新 KexPub 算的值，不再是缓存里的旧值。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn kab_cache_follows_kex_change() {
        timeout(secs(30), async {
            let env = Env::new(Carrier::Relay).await;
            let old = env.a.node().kab(&env.roster.member("b").unwrap()).unwrap();
            let nb = crypto::random::<32>();
            env.roster.set_kex("b", crypto::x25519_pub(&nb));
            let mb = env.roster.member("b").unwrap();
            let want = crypto::k_ab(&env.ida.secret, &mb.kex_pub, &env.roster.genesis(), "a", "b").unwrap();
            let got = env.a.node().kab(&mb).unwrap();
            assert_ne!(*want, *old);
            assert_eq!(*got, *want, "K_AB follows the new KexPub");
        })
        .await
        .unwrap();
    }

    /// 缓存命中要求 KexPub、cid 都和这次问的 `LinkPeer` 一样。名册不动，直接拿改过的 `LinkPeer` 问，
    /// 不经名册核对：上面那条靠 `set_kex` 触发名册核对，清理先跑完时查找这一半写错了也测不出来。
    #[tokio::test]
    async fn kab_cache_hit_requires_same_kex_and_cid() {
        let env = Env::new(Carrier::Pipe).await;
        let (node, g) = (env.a.node(), env.roster.genesis());
        let mb = env.roster.member("b").unwrap();
        let old = node.kab(&mb).unwrap();
        assert!(node.kab_cached(&mb.fpr));
        let nk = crypto::x25519_pub(&crypto::random());
        let other_kex = LinkPeer { kex_pub: nk, ..mb.clone() };
        let want = crypto::k_ab(&env.ida.secret, &nk, &g, "a", "b").unwrap();
        assert_eq!(*node.kab(&other_kex).unwrap(), *want, "same FPR, other KexPub: recomputed");
        assert!(!node.kab_cached(&mb.fpr), "K_AB for a KexPub the roster does not have is not kept");
        let other_cid = LinkPeer { cid: "b2".into(), ..mb.clone() };
        let want = crypto::k_ab(&env.ida.secret, &mb.kex_pub, &g, "a", "b2").unwrap();
        assert_eq!(*node.kab(&other_cid).unwrap(), *want, "same FPR, other cid: recomputed");
        assert_eq!(*node.kab(&mb).unwrap(), *old, "the roster's own member is back to its value");
        assert!(node.kab_cached(&mb.fpr));
    }

    /// 名册核对时清掉和名册对不上的 `K_AB`：吊销的、KexPub 换了的清掉，
    /// 还在册的留着；调用方拿着吊销前查到的 `LinkPeer` 再算一次，也不会留在缓存里；名册冻结时全清。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn kab_cache_pruned_on_roster_change() {
        timeout(secs(30), async {
            let env = Env::new(Carrier::Pipe).await;
            env.roster.add("c", Kind::Node);
            env.roster.add("d", Kind::Node);
            let node = env.a.node();
            let [mb, mc, md] = ["b", "c", "d"].map(|c| env.roster.member(c).unwrap());
            for m in [&mb, &mc, &md] {
                node.kab(m).unwrap();
            }
            env.roster.revoke("c");
            wait_until("revoked member's K_AB dropped", secs(3), || !node.kab_cached(&mc.fpr)).await;
            assert!(node.kab(&mc).is_some(), "a caller holding the old LinkPeer still gets a value");
            assert!(!node.kab_cached(&mc.fpr), "but it is not kept for a revoked member");
            env.roster.set_kex("d", crypto::x25519_pub(&crypto::random()));
            wait_until("K_AB of the old KexPub dropped", secs(3), || !node.kab_cached(&md.fpr)).await;
            assert!(node.kab_cached(&mb.fpr), "b is still in the roster: kept");
            env.roster.set_state(RosterState::Frozen);
            wait_until("frozen roster: K_AB cache cleared", secs(3), || !node.kab_cached(&mb.fpr)).await;
        })
        .await
        .unwrap();
    }

    /// 信令按 `from` 限额（每分钟 N 次）：超了不再去连 Relay。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn signal_quota_per_from() {
        timeout(secs(30), async {
            let env = Env::with(Carrier::Relay, fast_timing(), Limits { sig_per_from: 2, ..Limits::default() });
            let hub = env.hub.clone().unwrap();
            let kab = env.a.node().kab(&env.roster.member("b").unwrap()).unwrap();
            for _ in 0..4 {
                hub.inject_signal(sig_for(&kab, "a", "b", crypto::random()));
                sleep(ms(100)).await;
            }
            sleep(ms(300)).await;
            assert_eq!(hub.responder_conns.load(Ordering::SeqCst), 2);
        })
        .await
        .unwrap();
    }

    /// 路由上来了一条解不开的消息：立即关承载，不是等判死。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn undecryptable_message_closes_route_now() {
        timeout(secs(30), async {
            let h = Hs::new().await;
            let m = h.msg1(Mode::New);
            let HsOut::Ok { mut t, nt, .. } = h.send(h.craft(&m)).await else { panic!("msg2") };
            Hs::confirm_ping(&mut t, &nt).await;
            Transport::send(t.sink.as_mut(), &t.closer, Bytes::from(vec![0x5au8; 64])).await.unwrap();
            let end = Instant::now() + secs(1);
            loop {
                let left = end.saturating_duration_since(Instant::now());
                match timeout(left, Transport::recv(t.stream.as_mut(), &t.closer)).await {
                    Ok(Err(_)) => break,
                    Ok(Ok(_)) => continue,
                    Err(_) => panic!("route still open 1 s after an undecryptable message"),
                }
            }
        })
        .await
        .unwrap();
    }

    /// 名册包一层：armed 时在 `acc_at`（只在 roster_head_ok 里调，确认时复核之后、建会话之前）里吊销 victim，
    /// 再阻塞 300ms（模拟名册实现慢、或者调度不巧），让 roster_watch 在别的线程上先跑完全量核对。
    struct RaceRoster {
        inner: Arc<FakeRoster>,
        arm: AtomicBool,
        victim: String,
    }

    impl Roster for RaceRoster {
        fn genesis(&self) -> [u8; 32] {
            self.inner.genesis()
        }
        fn head(&self) -> RosterHead {
            self.inner.head()
        }
        fn acc_at(&self, n: u32) -> Option<[u8; 32]> {
            if self.arm.swap(false, Ordering::SeqCst) {
                // 吊销从别的线程来（真实的名册更新也不在握手的线程上）
                let (inner, v) = (self.inner.clone(), self.victim.clone());
                std::thread::spawn(move || inner.revoke(&v)).join().unwrap();
                std::thread::sleep(ms(300));
            }
            self.inner.acc_at(n)
        }
        fn state(&self) -> RosterState {
            self.inner.state()
        }
        fn handshake_hold(&self) -> bool {
            self.inner.handshake_hold()
        }
        fn member(&self, cid: &str) -> Option<LinkPeer> {
            self.inner.member(cid)
        }
        fn member_by_fpr(&self, fpr: &Fpr) -> Option<LinkPeer> {
            self.inner.member_by_fpr(fpr)
        }
        fn kex_clash(&self, k: &[u8; 32]) -> bool {
            self.inner.kex_clash(k)
        }
        fn note_newer_head(&self, from: &Fpr, head: RosterHead) {
            self.inner.note_newer_head(from, head)
        }
        fn note_fork(&self, from: &Fpr, head: RosterHead) {
            self.inner.note_fork(from, head)
        }
        fn changes(&self) -> watch::Receiver<u64> {
            self.inner.changes()
        }
    }

    /// 吊销落在「确认时复核」和「登记会话」之间（名册变化的全量核对看不到还没登记的会话）。
    /// 登记以后再核对一次：会话当场结束、回 BYE `revoked`，处理函数不会被调，会话预留释放；不用等下一次名册变化。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn revocation_between_recheck_and_register_is_caught() {
        timeout(secs(40), async {
            let base = FakeRoster::new();
            let idb = base.add("b", Kind::Node);
            let idc = base.add("c", Kind::Node);
            let rr = Arc::new(RaceRoster { inner: base.clone(), arm: AtomicBool::new(false), victim: "c".into() });
            let cfg = HostConfig { timing: fast_timing(), limits: Limits::default(), quic_bind: None, wrap: None, ..HostConfig::default() };
            let host = LinkHost::new(rr.clone(), TestClock::new(), cfg).unwrap();
            let b = host.add_node(idb, None).unwrap();
            let called = Arc::new(AtomicBool::new(false));
            let called2 = called.clone();
            b.handle("svc", move |req: OpenRequest| {
                let called = called2.clone();
                async move {
                    called.store(true, Ordering::SeqCst);
                    let _ = req.reject("denied");
                }
            })
            .unwrap();
            sleep(ms(100)).await;
            let m = Msg1 {
                mode: Mode::New,
                sess: SessId(crypto::random()),
                inc: Inc(crypto::random()),
                peer_inc: None,
                recv: 0,
                route: RouteKind::Pipe,
                a: None,
                ts: SystemClock.wall_ms(),
                roster: base.head(),
            };
            let (mut t, tb) = pipe::pair();
            let prologue = header::prologue(&base.genesis(), "c", "b");
            let (hs0, msg1) = noise::initiator_msg1(&idc.secret, &base.member("b").unwrap().kex_pub, &prologue, None, &m.encode()).unwrap();
            tokio::spawn(hs::respond(b.node().host.clone(), tb, Bytes::from(header::encode_route_header("c", "b", &msg1)), RespCtx::Pipe));
            let m2 = timeout(secs(3), Transport::recv(t.stream.as_mut(), &t.closer)).await.unwrap().unwrap();
            let (_p2, nt) = noise::initiator_msg2(hs0, &m2).unwrap();
            rr.arm.store(true, Ordering::SeqCst);
            Hs::confirm(&mut t, &nt, rf::encode_ping(1, 0)).await;
            assert_eq!(Hs::next(&mut t, &nt).await, bye(b"revoked"), "BYE revoked right after registering");
            assert!(base.member("c").is_none(), "c is revoked");
            // c 照样试着开一个通道（承载已经关了，发不出去也无所谓）
            let open = crate::wire::sess::encode_open(1, "svc", b"");
            if let Ok(ct) = nt.seal(&rf::encode_sess(1, 0, &open)) {
                let _ = Transport::send(t.sink.as_mut(), &t.closer, ct).await;
            }
            wait_until("session with revoked c is gone", secs(2), || b.sessions().is_empty()).await;
            sleep(ms(300)).await;
            assert!(!called.load(Ordering::SeqCst), "revoked c never reaches b's service handler");
            assert_eq!(host.usage().1, 0, "reservation released");
        })
        .await
        .unwrap();
    }
}

//! 结束中、取消、名额和预留的集成用例（真的 node、真的承载）。会话层能单独测的在 `session::tests` 的「额度、取消、
//! 交付检查、本地原因与 END」一节；这里放要经过 node（处理函数的任务、Dial 的守卫、预留、进程退出、握手）的那些。

use super::hardening::reset_of;
use super::*;
use crate::error::{ChannelReset, LocalReason};
use crate::node::{AcceptError, RejectError};
use crate::session::EndKind;
use std::sync::atomic::AtomicUsize;
use tokio::sync::{Notify, mpsc};

/// 处理函数的 future 被 drop（跑完或者被取消）时加一。
struct Gone(Arc<AtomicUsize>);
impl Drop for Gone {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn closing() -> ChannelReset {
    ChannelReset::Local(LocalReason::Closing)
}

/// b 这一端、当前这条路由的故障开关（a 是会话的主控方：管道的两头按 a、b 的先后包装，Relay、QUIC 在 b 的 host 上）。
fn b_ctl(env: &Env) -> Arc<FaultCtl> {
    match env.carrier {
        Carrier::Pipe => env.ctls(0, RouteKind::Pipe).last().unwrap().clone(),
        c => env.ctls(1, c.kind()).last().unwrap().clone(),
    }
}

// ═════════════ 进程退出 ═════════════

/// 「hold」服务：接受以后一直读，读到的结果（RESET 的原因）发回测试。
fn hold_service(node: &LinkNode) -> mpsc::UnboundedReceiver<Result<usize, Option<ChannelReset>>> {
    let (tx, rx) = mpsc::unbounded_channel();
    node.handle("hold", move |req: OpenRequest| {
        let tx = tx.clone();
        async move {
            let Ok(mut ch) = req.accept(b"").await else { return };
            let mut buf = [0u8; 8];
            let _ = tx.send(ch.read(&mut buf).await.map_err(|e| reset_of(&e)));
        }
    })
    .unwrap();
    rx
}

/// 本端退出最多等 2 秒；对方马上结束会话、通道以本地 `lost` 交给上层，不来 resume；本端的通道以 `closing` 交给上层；
/// 之后本端的 Dial 报 `Closed`。
async fn exit_ends_peer_session_now(env: Env) {
    let sess = env.connect().await;
    let mut rx = hold_service(&env.b);
    let mut ch = env.a.dial("b", "hold", b"").await.unwrap();
    let made = env.routes_made();
    let paired = env.hub.as_ref().map(|h| h.relays_paired.load(Ordering::SeqCst));
    let t0 = Instant::now();
    env.a.close().await;
    assert!(t0.elapsed() <= ms(2500), "退出等了 {:?}", t0.elapsed());
    wait_until("b ends the session", secs(2), || env.b.sessions().iter().all(|s| s.id != sess)).await;
    let rb = timeout(secs(2), rx.recv()).await.unwrap().unwrap();
    assert_eq!(rb, Err(Some(ChannelReset::Local(LocalReason::Lost))));
    let ra = ch.read(&mut [0u8; 8]).await.map_err(|e| reset_of(&e));
    assert_eq!(ra, Err(Some(closing())));
    sleep(ms(800)).await;
    assert_eq!(env.routes_made(), made, "对方不来 resume、本端也不建路由");
    assert_eq!(env.hub.as_ref().map(|h| h.relays_paired.load(Ordering::SeqCst)), paired);
    assert!(env.a.sessions().is_empty());
    assert!(matches!(env.a.dial("b", "echo", b"").await, Err(DialError::Closed)));
    // 再关一次不等
    let t1 = Instant::now();
    env.a.close().await;
    assert!(t1.elapsed() < ms(100));
}

/// `LinkHost::close`：所有本地身份一起关。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_close_closes_every_node() {
    run(Carrier::Relay, |env| async move {
        let sess = env.connect().await;
        let mut rx = hold_service(&env.b);
        let _ch = env.a.dial("b", "hold", b"").await.unwrap();
        let t0 = Instant::now();
        env.hosts[0].close().await;
        assert!(t0.elapsed() <= ms(2500));
        wait_until("b ends the session", secs(2), || env.b.sessions().iter().all(|s| s.id != sess)).await;
        assert_eq!(timeout(secs(2), rx.recv()).await.unwrap().unwrap(), Err(Some(ChannelReset::Local(LocalReason::Lost))));
        assert!(matches!(env.a.dial("b", "echo", b"").await, Err(DialError::Closed)));
        // b 的 host 没关：b 还能用（拨 a 连不上，但不是 Closed）
        assert!(!matches!(env.b.dial_timeout("a", "echo", b"", secs(3)).await, Err(DialError::Closed) | Ok(_)));
    })
    .await
}

// ═════════════ 结束中收到 ACCEPT、对方结束中时处理函数没做决定 ═════════════

/// 结束中收到 ACCEPT（对方在进入结束中之前回的）：用测试钩子 `end_session` 让本端在有「OPEN 已发」的通道时发 END；
/// b 的 ACCEPT 分到了 `seq`、卡在 b 写不出去的承载上，a 发了 END 以后才放行。Dial 报「通道被 RESET（closing）」、
/// 不重试；两端照常收尾、不进恢复。
async fn accept_arriving_in_closing_resets_dial(env: Env) {
    let sess = env.connect().await;
    let made = env.routes_made();
    let (started, go) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let (tx, mut rx) = mpsc::unbounded_channel();
    {
        let (s, g) = (started.clone(), go.clone());
        env.b
            .handle("late", move |req: OpenRequest| {
                let (s, g, tx) = (s.clone(), g.clone(), tx.clone());
                async move {
                    s.notify_one();
                    g.notified().await;
                    let _ = tx.send(req.accept(b"").await);
                }
            })
            .unwrap();
    }
    let a = env.a.clone();
    let dial = tokio::spawn(async move { a.dial("b", "late", b"").await });
    timeout(secs(5), started.notified()).await.expect("OPEN delivered");
    let ctl = b_ctl(&env);
    ctl.stall(true);
    go.notify_one();
    let ch_b = timeout(secs(3), rx.recv()).await.unwrap().unwrap().expect("b accepted");
    assert!(env.a.end_session(&env.fpr("b"), sess));
    sleep(ms(100)).await;
    ctl.stall(false);
    let r = timeout(secs(5), dial).await.unwrap().unwrap();
    assert!(matches!(&r, Err(DialError::Reset(c)) if *c == closing()), "{r:?}");
    wait_until("both ended", secs(8), || env.a.sessions().is_empty() && env.b.sessions().is_empty()).await;
    drop(ch_b);
    assert_eq!(env.routes_made(), made, "正常收尾，不进恢复");
}

/// 本端的 OPEN 已经交付、处理函数还没做决定时，对方（测试钩子 `end_session`）发 END：
/// 对方在本地 RESET 这个通道（处理函数被取消）、先收尾、发 BYE close，本端直接结束，Dial 报「通道被 RESET（closing）」、
/// 不重试，不等 30 秒。
async fn peer_closing_with_undecided_handler_resets_dial(env: Env) {
    let sess = env.connect().await;
    let started = Arc::new(Notify::new());
    let gone = Arc::new(AtomicUsize::new(0));
    {
        let (s, g) = (started.clone(), gone.clone());
        env.b
            .handle("wait", move |req: OpenRequest| {
                let (s, g) = (s.clone(), g.clone());
                async move {
                    let _g = Gone(g);
                    s.notify_one();
                    let _req = req;
                    std::future::pending::<()>().await;
                }
            })
            .unwrap();
    }
    let a = env.a.clone();
    let dial = tokio::spawn(async move { a.dial("b", "wait", b"").await });
    timeout(secs(5), started.notified()).await.expect("OPEN delivered");
    let t0 = Instant::now();
    assert!(env.b.end_session(&env.fpr("a"), sess));
    let r = timeout(secs(5), dial).await.unwrap().unwrap();
    assert!(matches!(&r, Err(DialError::Reset(c)) if *c == closing()), "{r:?}");
    assert!(t0.elapsed() < secs(3), "不等 30 秒：{:?}", t0.elapsed());
    wait_until("a ended", secs(3), || env.a.sessions().iter().all(|s| s.id != sess)).await;
    wait_until("handler aborted", secs(2), || gone.load(Ordering::SeqCst) == 1).await;
}

carrier_tests!(exit_ends_peer_session_now, accept_arriving_in_closing_resets_dial, peer_closing_with_undecided_handler_resets_dial);

// ═════════════ Dial 被取消 ═════════════

/// 普通额度满着（a 的承载写不出去、帧都没被确认）：Dial 占了名额、预留了，在等普通额度时超时（future 被 drop）：
/// OPEN 不分 `seq`、不发，名额和预留都放回去；对方从来没收到过这些 OPEN。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dial_cancelled_before_seq_gives_back_slot_and_reserve() {
    timeout(secs(60), async {
        let env = Env::new(Carrier::Pipe).await;
        let sess = env.connect().await;
        let seen = Arc::new(AtomicUsize::new(0));
        {
            let s = seen.clone();
            env.b
                .handle("count", move |req: OpenRequest| {
                    s.fetch_add(1, Ordering::SeqCst);
                    async move {
                        let _ = req.accept(b"").await;
                    }
                })
                .unwrap();
        }
        env.b
            .handle("sink", |req: OpenRequest| async move {
                let Ok(mut ch) = req.accept(b"").await else { return };
                let mut buf = vec![0u8; 64 * 1024];
                while let Ok(n) = ch.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                }
            })
            .unwrap();
        let mut sinks = vec![];
        for _ in 0..17 {
            sinks.push(env.a.dial("b", "sink", b"").await.unwrap());
        }
        let top = env.a.dial("b", "sink", b"").await.unwrap();
        sleep(ms(300)).await;
        let ctl_a = env.ctls(0, RouteKind::Pipe)[0].clone();
        ctl_a.stall(true);
        let mut ws = vec![];
        for mut ch in sinks {
            ws.push(tokio::spawn(async move {
                let _ = ch.write_all(&vec![1u8; 256 * 1024]).await;
                ch
            }));
        }
        // 大块的写停在放不下一整帧的地方（不拆帧），剩下的用 1 字节的 DATA 填满
        wait_until("writers blocked on quota", secs(2), || {
            env.a.with_core(&env.fpr("b"), sess, |c| c.retx_usage().0 + crate::wire::sess::meter(SFRAME_HDR + MAX_DATA) > RETX_NORMAL)
                == Some(true)
        })
        .await;
        env.a.with_core(&env.fpr("b"), sess, |c| {
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            while let std::task::Poll::Ready(r) = c.poll_write(&mut cx, top.id(), &[1]) {
                assert_eq!(r.unwrap(), 1);
            }
            assert!(c.retx_usage().0 + METER_MIN > RETX_NORMAL, "普通额度满了");
        });
        let used = env.hosts[0].usage().0;
        let mut dials = vec![];
        for _ in 0..20 {
            let a = env.a.clone();
            dials.push(tokio::spawn(async move { a.dial_timeout("b", "count", b"", ms(400)).await }));
        }
        // 20 个 Dial 各自被调度到「占名额 / 等名额」才成立：等这个状态，不在固定时刻看。上限留在它们 400ms 的超时之前
        wait_until("16 个占着名额，20 个都在等", ms(350), || {
            env.a.with_core(&env.fpr("b"), sess, |c| c.dial_slots()) == Some((16, 20))
        })
        .await;
        assert_eq!(env.hosts[0].usage().0, used + 16 * Limits::default().channel_reserve);
        for d in dials {
            let r = d.await.unwrap();
            assert!(matches!(r, Err(DialError::Timeout)), "{r:?}");
        }
        assert_eq!(env.a.with_core(&env.fpr("b"), sess, |c| c.dial_slots()), Some((0, 0)), "名额放回去了");
        assert_eq!(env.hosts[0].usage().0, used, "预留放回去了");
        ctl_a.stall(false);
        drop(top);
        for w in ws {
            timeout(secs(10), w).await.unwrap().unwrap();
        }
        sleep(ms(300)).await;
        assert_eq!(seen.load(Ordering::SeqCst), 0, "对方没收到过这些 OPEN");
        let r = timeout(secs(10), env.a.dial("b", "count", b"")).await.unwrap();
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(seen.load(Ordering::SeqCst), 1);
    })
    .await
    .unwrap();
}

/// 本端进入结束中时，在等名额的 Dial（还没分到 `seq`）转到新会话、
/// 成功；对方没收到过它在旧会话上的 OPEN。
///
/// 「对方没收到过」在 b 端的旧会话 s1 上验，但**不能**要求那时 s1 还在 b 的会话表里：b 是回 END 的一方，自己没有「OPEN 已发」
/// 的通道，a 一确认 b 的 END，结束流程第 3 步的三条就都成立，b 当场收尾，`Effect::Ended` 把 s1 从表里摘掉。摘表赶不赶在 s2 的
/// 回显之前，只看 a 的确认延迟（`ack_delay` 100ms）和机器负载，协议不保证（CI 上见过摘早了、`with_core`
/// 拿到 `None`）。所以在 `end_session` 之前先攥住 b 端 s1 的 `Arc<Sess>`，等 s1 在 b 端结束、摘表以后再看：
/// - `next_peer_ch` 没动：b 在 s1 上没再交付过 a 的 OPEN（号码正确的 OPEN 交付时 +2、只增不减，之后回 ACCEPT、回 REJECT
///   `closing` 还是因「超过 16 个等回应」判违规都已加过；号码不对的 OPEN 直接判违规、不 +2，由下面 `ended_kind` 那条抓）。
///   这是协议保证的：在等名额的 Dial 没分到 `seq`，OPEN 从没在 s1 上发出去（自动重试第 2 种）；
/// - s1 是正常结束（END 收尾或者结束中到点），不是被违规拆掉的（16 个 OPEN 等回应时再来一个，是会话级违规）；
/// - 通道表里还是那 16 个（句柄攥在 `held` 里，会话结束以后表项也留着）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dial_waiting_for_slot_moves_to_new_session_when_closing() {
    timeout(secs(30), async {
        let env = Env::new(Carrier::Pipe).await;
        let s1 = env.connect().await;
        let held: Arc<Mutex<Vec<OpenRequest>>> = Default::default();
        {
            let h = held.clone();
            env.b
                .handle("hold", move |req: OpenRequest| {
                    let h = h.clone();
                    async move {
                        h.lock().unwrap().push(req);
                    }
                })
                .unwrap();
        }
        let mut waiting = vec![];
        for _ in 0..16 {
            let a = env.a.clone();
            waiting.push(tokio::spawn(async move { a.dial("b", "hold", b"").await }));
        }
        wait_until("16 OPENs held by b", secs(5), || held.lock().unwrap().len() == 16).await;
        let a = env.a.clone();
        let subject = tokio::spawn(async move { a.dial("b", "echo", b"").await });
        wait_until("17th dial waits for a slot", secs(3), || env.a.with_core(&env.fpr("b"), s1, |c| c.dial_slots()) == Some((0, 1))).await;
        let b_s1 = env.b.node().session(&env.fpr("a"), &s1).expect("b 端的 s1");
        let peer_ch = b_s1.lock().next_peer_ch();
        assert!(env.a.end_session(&env.fpr("b"), s1));
        let mut ch = timeout(secs(10), subject).await.unwrap().unwrap().expect("moved to a new session");
        assert_ne!(ch.session(), s1);
        ch.write_all(b"moved").await.unwrap();
        let mut buf = [0u8; 5];
        timeout(secs(3), ch.read_exact(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf, b"moved");
        // s1 在 b 端一定会结束：END 正常收尾，最晚结束中到点（`end_max`，测试计时下 4 秒）
        wait_until("b ends s1", secs(6), || env.b.sessions().iter().all(|s| s.id != s1)).await;
        {
            let c = b_s1.lock();
            assert_eq!(c.next_peer_ch(), peer_ch, "b 在旧会话上没再收到过 OPEN");
            assert_eq!(c.ended_kind, Some(EndKind::Normal), "s1 正常结束，不是被违规拆掉的");
            assert_eq!(c.chans_len(), 16, "b 在旧会话上只见过那 16 个 OPEN");
        }
        drop(std::mem::take(&mut *held.lock().unwrap()));
        for w in waiting {
            let _ = timeout(secs(10), w).await;
        }
    })
    .await
    .unwrap();
}

// ═════════════ 没做决定的处理函数上限、决定不合规 ═════════════

/// 不理取消、把句柄挪到别处攥着不放的处理函数：没做决定的到 32 个以后，新来的 OPEN 回 REJECT `limit`、不调处理函数，
/// 会话照常；攥着的句柄上 `accept` 返回「通道已经结束」（对方超时 RESET 了）；放掉句柄以后恢复。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn undecided_handlers_capped_at_32() {
    timeout(secs(60), async {
        let env = Env::new(Carrier::Pipe).await;
        let sess = env.connect().await;
        let mut keep = env.a.dial("b", "echo", b"").await.unwrap();
        let held: Arc<Mutex<Vec<OpenRequest>>> = Default::default();
        let calls = Arc::new(AtomicUsize::new(0));
        {
            let (h, c) = (held.clone(), calls.clone());
            env.b
                .handle("hold", move |req: OpenRequest| {
                    let (h, c) = (h.clone(), c.clone());
                    async move {
                        c.fetch_add(1, Ordering::SeqCst);
                        h.lock().unwrap().push(req);
                    }
                })
                .unwrap();
        }
        while held.lock().unwrap().len() < 32 {
            let r = env.a.dial_timeout("b", "hold", b"", ms(100)).await;
            assert!(matches!(&r, Err(DialError::Timeout) | Err(DialError::Rejected(_))), "{r:?}");
        }
        sleep(ms(300)).await;
        assert_eq!(held.lock().unwrap().len(), 32);
        assert_eq!(env.b.with_core(&env.fpr("a"), sess, |c| c.undecided_handlers()), Some(32));
        let r = env.a.dial_timeout("b", "hold", b"", secs(3)).await;
        assert!(matches!(&r, Err(DialError::Rejected(s)) if s == "limit"), "{r:?}");
        sleep(ms(200)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 32, "到上限以后不调处理函数");
        // 会话照常
        keep.write_all(b"still").await.unwrap();
        let mut buf = [0u8; 5];
        timeout(secs(3), keep.read_exact(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf, b"still");
        // 攥着的句柄：通道早就被对方 RESET 了
        let one = held.lock().unwrap().pop().unwrap();
        let r = one.accept(b"").await;
        assert!(matches!(&r, Err(AcceptError::Ended(Some(ChannelReset::Peer(_))))), "{r:?}");
        assert_eq!(env.b.with_core(&env.fpr("a"), sess, |c| c.undecided_handlers()), Some(31));
        let all = std::mem::take(&mut *held.lock().unwrap());
        drop(all);
        assert_eq!(env.b.with_core(&env.fpr("a"), sess, |c| (c.undecided_handlers(), c.chans_len())), Some((0, 1)));
        assert_eq!(echo_through(&env.a, b"back".to_vec()).await, b"back");
        assert!(env.a.sessions().iter().any(|s| s.id == sess));
    })
    .await
    .unwrap();
}

/// 处理函数用保留的词拒、原因超过 256 字节、ACCEPT 结果超过 8192 字节或者不是 JSON：`reject` / `accept`
/// 返回错误、线上什么都不发（对方之后收到的是处理函数最后做的那个决定），句柄还回来；之后 drop 句柄回 `abort`。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handler_reserved_words_and_bad_results_send_nothing() {
    timeout(secs(30), async {
        let env = Env::new(Carrier::Pipe).await;
        env.connect().await;
        let done = Arc::new(AtomicUsize::new(0));
        {
            let d = done.clone();
            env.b
                .handle("picky", move |req: OpenRequest| {
                    let d = d.clone();
                    async move {
                        let mut req = req;
                        let long = "x".repeat(MAX_REASON + 1);
                        for w in ["closing", "limit", "bad", "nosvc", "abort", long.as_str()] {
                            req = match req.reject(w) {
                                Err(RejectError::Invalid(r)) => r,
                                other => panic!("reject {w}: {other:?}"),
                            };
                        }
                        let big = format!("\"{}\"", "x".repeat(MAX_JSON_BLOB - 1));
                        for res in [big.as_bytes(), b"{bad", b"\"\xff\""] {
                            req = match req.accept(res).await {
                                Err(AcceptError::Invalid(r)) => r,
                                other => panic!("accept: {other:?}"),
                            };
                        }
                        d.fetch_add(1, Ordering::SeqCst);
                        if req.params().as_ref() == b"\"deny\"" {
                            req.reject(&"y".repeat(MAX_REASON)).unwrap();
                        }
                    }
                })
                .unwrap();
        }
        let r = env.a.dial("b", "picky", b"\"deny\"").await;
        assert!(matches!(&r, Err(DialError::Rejected(s)) if *s == "y".repeat(MAX_REASON)), "{r:?}");
        let r = env.a.dial("b", "picky", b"").await;
        assert!(matches!(&r, Err(DialError::Rejected(s)) if s == "abort"), "{r:?}");
        assert_eq!(done.load(Ordering::SeqCst), 2, "处理函数没 panic（panic 也会回 abort）");
    })
    .await
    .unwrap();
}

/// 本端自己开的、没结束的通道到上限（这里配成 3 个）时，Dial 本地报「被拒（limit）」、不重试、不发 OPEN；
/// 关掉一个以后照常。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_channel_limit_is_rejected_limit() {
    timeout(secs(30), async {
        let env = Env::with(Carrier::Pipe, fast_timing(), Limits { channels_open: 3, ..Limits::default() });
        env.connect().await;
        wait_until("connect channel gone", secs(3), || env.a.sessions()[0].open_channels == 0).await;
        let mut chs = vec![];
        for _ in 0..3 {
            chs.push(env.a.dial("b", "echo", b"").await.unwrap());
        }
        let t0 = Instant::now();
        let r = env.a.dial("b", "echo", b"").await;
        assert!(matches!(&r, Err(DialError::Rejected(s)) if s == "limit"), "{r:?}");
        assert!(t0.elapsed() < ms(500));
        assert_eq!(env.a.sessions().len(), 1, "不为这个新建会话");
        assert_eq!(env.b.sessions()[0].open_channels, 3, "没发 OPEN");
        drop(chs.pop());
        wait_until("one closed", secs(3), || env.a.sessions()[0].open_channels == 2).await;
        assert!(env.a.dial("b", "echo", b"").await.is_ok());
    })
    .await
    .unwrap();
}

// ═════════════ 作废的 `new` ═════════════

/// 两个 host、各自的名册视图：a 的名册在第 1 条上和 b 的分了叉，b 的名册更新（a 看 b 的名册头只是「更新」，node 报的更新
/// 不算数，照常建会话；b 确认之后第 1 步看到分叉证据，BYE roster 关路由）。
struct Forked {
    roster: Arc<FakeRoster>,
    rb: Arc<FakeRoster>,
    hosts: Vec<LinkHost>,
    a: LinkNode,
    b: LinkNode,
}

fn forked() -> Forked {
    let roster = FakeRoster::new();
    let ida = roster.add("a", Kind::Node);
    let idb = roster.add("b", Kind::Node);
    let (ra, rb) = (roster.view(), roster.view());
    ra.advance();
    rb.advance();
    rb.advance();
    let clock = TestClock::new();
    let cfg = || HostConfig { timing: fast_timing(), limits: Limits::default(), quic_bind: None, wrap: None, ..HostConfig::default() };
    let hub = FakeHub::new();
    let ha = LinkHost::new(ra, clock.clone(), cfg()).unwrap();
    let hb = LinkHost::new(rb.clone(), clock, cfg()).unwrap();
    let a = ha.add_node(ida, Some(hub.client("a") as Arc<dyn Signaling>)).unwrap();
    let b = hb.add_node(idb, Some(hub.client("b") as Arc<dyn Signaling>)).unwrap();
    Forked { roster, rb, hosts: vec![ha, hb], a, b }
}

/// `new` 一成功、Dial 的 OPEN 写出去以后，响应方在确认之后第 1 步回 BYE `roster`：`new` 在被确认之前作废，写出去过的 OPEN
/// 按「对方没交付过」自动重试，碰上新建的退避，报 roster（带重试时刻）；响应方没调过处理函数，两端的会话预留都放了。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_voided_by_bye_roster_retries_into_backoff() {
    timeout(secs(30), async {
        let f = forked();
        let calls = Arc::new(AtomicUsize::new(0));
        {
            let c = calls.clone();
            f.b.handle("svc", move |req: OpenRequest| {
                c.fetch_add(1, Ordering::SeqCst);
                async move {
                    let _ = req.accept(b"").await;
                }
            })
            .unwrap();
        }
        sleep(ms(100)).await;
        let t0 = Instant::now();
        let r = f.a.dial("b", "svc", b"").await;
        match &r {
            Err(DialError::Roster { retry_at: Some(at) }) => assert!(*at > t0, "{at:?}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(f.rb.forks_noted().len(), 1, "b 看到了分叉证据");
        assert!(f.roster.forks_noted().is_empty());
        wait_until("both reservations released", secs(3), || f.hosts[0].usage() == (0, 0) && f.hosts[1].usage() == (0, 0)).await;
        assert!(f.a.sessions().is_empty() && f.b.sessions().is_empty());
        assert_eq!(calls.load(Ordering::SeqCst), 0, "响应方没调过处理函数");
        // 退避期内的 Dial 直接报同样的错
        assert!(matches!(f.a.dial("b", "svc", b"").await, Err(DialError::Roster { retry_at: Some(_) })));
    })
    .await
    .unwrap();
}

/// 响应方建了会话、交付了 OPEN 以后马上判一次会话级违规（发 BYE `lost`）：发起方先收到了 PONG（`new` 确认过了），
/// Dial 报「通道被 RESET（lost）」、不重试，处理函数只执行一次。
async fn violation_after_open_delivery_is_reset_lost(c: Carrier) {
    let env = Env::new(c).await;
    let calls = Arc::new(AtomicUsize::new(0));
    {
        let c = calls.clone();
        env.b
            .handle("boom", move |req: OpenRequest| {
                c.fetch_add(1, Ordering::SeqCst);
                async move {
                    req.sess.lock().violation("test: after OPEN delivery".into(), Instant::now());
                    req.sess.driver.notify_one();
                    sleep(ms(500)).await;
                    drop(req);
                }
            })
            .unwrap();
    }
    let r = timeout(secs(10), env.a.dial("b", "boom", b"")).await.unwrap();
    assert!(matches!(&r, Err(DialError::Reset(ChannelReset::Local(LocalReason::Lost)))), "{r:?}");
    sleep(ms(700)).await;
    assert_eq!(calls.load(Ordering::SeqCst), 1, "不重试，处理函数不会执行第二次");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn violation_after_open_delivery_is_reset_lost_on_pipe() {
    timeout(secs(30), violation_after_open_delivery_is_reset_lost(Carrier::Pipe)).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn violation_after_open_delivery_is_reset_lost_on_relay() {
    timeout(secs(30), violation_after_open_delivery_is_reset_lost(Carrier::Relay)).await.unwrap();
}

// ═════════════ 没建成的会话释放预留（握手第 1 步）═════════════

async fn bye_reason(t: &mut Transport, nt: &NoiseTransport) -> Option<String> {
    loop {
        match Hs::next(t, nt).await? {
            RouteFrame::Bye { reason } => return Some(String::from_utf8_lossy(&reason).into_owned()),
            _ => continue,
        }
    }
}

/// 响应方：在册 node 报分叉的名册头、反复 `new`（每次在确认之后第 1 步被 BYE `roster` 关掉）；device 报更新的名册头；
/// 本端名册自己给不出一致答案的两种（`acc_at(n)` 返回 `None`；`acc_at(head().n)` 和 `head().acc` 对不上，这两种不调
/// `note_fork`）：每次之后本端的预算回到原值，别的成员照常新建。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unbuilt_sessions_release_reservation_on_responder() {
    timeout(secs(60), async {
        let h = &Hs::new().await;
        let host = &h.env.hosts[0];
        let base = host.usage();
        assert_eq!(base, (0, 0));
        let roster = &h.env.roster;
        let round = |what: &'static str, m: Msg1, c: Option<Craft>| {
            let c = c.unwrap_or_else(|| h.craft(&m));
            async move {
                let HsOut::Ok { mut t, nt, .. } = h.send(c).await else { panic!("{what}: msg2") };
                Hs::confirm(&mut t, &nt, rf::encode_ping(1, 0)).await;
                assert_eq!(bye_reason(&mut t, &nt).await.as_deref(), Some("roster"), "{what}");
                wait_until(what, secs(2), || host.usage() == base).await;
                assert_eq!(h.b_sessions(), 0, "{what}");
            }
        };
        for _ in 0..5 {
            let mut m = h.msg1(Mode::New);
            m.roster = RosterHead { n: m.roster.n, acc: [7u8; 32] };
            round("node fork", m, None).await;
        }
        assert_eq!(roster.forks_noted().len(), 5);
        // device 报更新的名册头
        let dev = roster.add("dev", Kind::Device);
        let mut m = h.msg1(Mode::New);
        m.roster = RosterHead { n: roster.head().n + 5, acc: [7; 32] };
        let mut c = h.craft(&m);
        c.from = "dev".into();
        c.secret = dev.secret.clone();
        round("device newer", m, Some(c)).await;
        assert_eq!(roster.newer_noted().len(), 1);
        roster.set_state(RosterState::CaughtUp);
        // 本端名册给不出一致答案：acc_at(0) 没了（本地名册头 n = 1，自己是一致的）
        let genesis = roster.genesis();
        let head1 = roster.advance();
        roster.forget_acc(0);
        let mut m = h.msg1(Mode::New);
        m.roster = RosterHead { n: 0, acc: genesis };
        round("acc_at(n) none", m, None).await;
        roster.set_acc(0, genesis);
        // acc_at(head().n) 和 head().acc 对不上
        roster.set_head_acc_only([9; 32]);
        let mut m = h.msg1(Mode::New);
        m.roster = RosterHead { n: 0, acc: genesis };
        round("head inconsistent", m, None).await;
        roster.set_head_acc_only(head1.acc);
        assert_eq!(roster.forks_noted().len(), 5, "本端名册的问题不调 note_fork");
        // 别的成员照常新建
        assert_eq!(echo_through(&h.env.a, b"x".to_vec()).await, b"x");
    })
    .await
    .unwrap();
}

async fn manual_responder(t: &mut Transport, genesis: &[u8; 32], secret: &Zeroizing<[u8; 32]>) -> noise::Responder {
    let first = timeout(secs(3), Transport::recv(t.stream.as_mut(), &t.closer)).await.unwrap().unwrap();
    let h = header::decode_route_header(&first).unwrap();
    let prologue = header::prologue(genesis, h.initiator, h.responder);
    noise::responder_msg1(secret, &prologue, false, h.msg1).unwrap()
}

/// 发起方：`new` 拿到 `err:"busy"`、等不到第 2 条、第 2 条解不开、本端以 BYE `roster` 关路由、`new` 在被确认之前作废
/// （第一条传输消息是 BYE）以后，预算都回到原值。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unbuilt_sessions_release_reservation_on_initiator() {
    timeout(secs(60), async {
        let h = Hs::new().await;
        let host = &h.env.hosts[0];
        let node_a = h.env.a.node().clone();
        let pc = h.env.roster.member("c").unwrap();
        let g = h.env.roster.genesis();
        let head = h.env.roster.head();
        for what in ["busy", "no msg2", "undecryptable", "own bye roster", "void"] {
            assert_eq!(host.usage(), (0, 0), "{what}");
            let (ta, mut tc) = pipe::pair();
            let (node, peer) = (node_a.clone(), pc.clone());
            let reserve = node.host.reserve_session(&peer.fpr).unwrap();
            assert_eq!(host.usage().1, 1);
            let j = tokio::spawn(async move {
                hs::initiate(&node, ta, &peer, hs::Want::New(SessId(crypto::random()), reserve), None).await.map(|o| o.is_some())
            });
            let r = manual_responder(&mut tc, &g, &h.idc.secret).await;
            let ok = |roster| Msg2::Ok { inc: Inc(crypto::random()), recv: 0, ts: SystemClock.wall_ms(), roster }.encode();
            let mut nt = None;
            let m2 = match what {
                "busy" => Some(r.msg2(None, &Msg2::Err { err: HsErr::Busy, vs: vec![] }.encode()).unwrap().0),
                "no msg2" => None,
                "undecryptable" => Some(vec![0u8; 96]),
                "own bye roster" => Some(r.msg2(None, &ok(RosterHead { n: head.n, acc: [7; 32] })).unwrap().0),
                _ => {
                    let (m2, t) = r.msg2(None, &ok(head)).unwrap();
                    nt = Some(t);
                    Some(m2)
                }
            };
            if let Some(m2) = m2 {
                Transport::send(tc.sink.as_mut(), &tc.closer, Bytes::from(m2)).await.unwrap();
            }
            let res = timeout(secs(6), j).await.unwrap().unwrap();
            match what {
                "busy" => assert!(matches!(res, Err(hs::InitErr::Rejected(HsErr::Busy, _))), "{what}: {res:?}"),
                "no msg2" | "undecryptable" => assert!(matches!(res, Err(hs::InitErr::Failed(_))), "{what}: {res:?}"),
                "own bye roster" => assert!(matches!(res, Err(hs::InitErr::Roster)), "{what}: {res:?}"),
                _ => {
                    assert!(matches!(res, Ok(true)), "{what}: {res:?}");
                    assert_eq!(host.usage().1, 1, "会话建了、还没被确认");
                    let ct = nt.unwrap().seal(&rf::encode_bye("busy")).unwrap();
                    Transport::send(tc.sink.as_mut(), &tc.closer, ct).await.unwrap();
                }
            }
            wait_until(what, secs(3), || host.usage() == (0, 0)).await;
            assert!(h.env.a.sessions().is_empty(), "{what}");
        }
    })
    .await
    .unwrap();
}

/// b 在这个会话上还剩几条路由（读写协程都退出了才从表里删掉）。
fn b_routes(h: &Hs, sess: SessId) -> usize {
    h.env.b.with_core(&h.env.fpr("c"), sess, |c| c.route_kinds().len()).unwrap_or(0)
}

/// 本端发了要等对方关的 BYE（`replaced`），等的时候读到对方的 BYE：马上关，不等满 2 秒。对照：对方不发
/// BYE、也不关，本端等满 2 秒（`bye_wait_peer`）才关。管道上发 BYE 的一端写完 BYE 就关写方向，对方读到的 EOF 不说明它关了
/// 承载，所以这里看 b 的路由什么时候从会话里删掉。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bye_wait_cut_short_by_peer_bye() {
    timeout(secs(30), async {
        for peer_bye in [true, false] {
            let h = Hs::new().await;
            let m = h.msg1(Mode::New);
            let HsOut::Ok { mut t, nt, .. } = h.send(h.craft(&m)).await else { panic!("msg2") };
            Hs::confirm_ping(&mut t, &nt).await;
            assert_eq!(b_routes(&h, m.sess), 1);
            h.env.b.close_routes(&h.env.fpr("c"), m.sess, RouteKind::Pipe, ByeReason::Replaced);
            assert_eq!(bye_reason(&mut t, &nt).await.as_deref(), Some("replaced"));
            let t0 = Instant::now();
            if peer_bye {
                Hs::confirm(&mut t, &nt, rf::encode_bye("replaced")).await;
            }
            wait_until("b closes the route", secs(4), || b_routes(&h, m.sess) == 0).await;
            let took = t0.elapsed();
            if peer_bye {
                assert!(took < ms(500), "读到对方的 BYE 还等了 {took:?}");
            } else {
                assert!(took >= ms(1500), "对方没关就只等了 {took:?}");
            }
            drop(t);
        }
    })
    .await
    .unwrap();
}

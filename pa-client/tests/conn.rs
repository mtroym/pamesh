//! 连接层对着进程内的 pa-hub 跑：几条路径是本机的 TCP 代理（加延迟、黑洞、拒连、掐断），Hub 可以原地重启。几个要按顺序
//! 触发定时器的测试改用脚本化的 Hub（`ScriptHub`）配合拨钟（`jump`），不靠墙钟窗口。

#![allow(clippy::unwrap_used)]

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::time::{Duration, Instant};

use common::*;
use pa_client::conn::{Cause, Conn, ConnConfig, Event, HelloFn, HelloKind, Incoming, SendError, Why};
use pa_client::proto::{Up, up};
use pa_client::{Path, Token};
use tokio::sync::watch;

fn hello(cid: &'static str) -> HelloFn {
    Arc::new(move |_: &Path, k| {
        let h = match k {
            HelloKind::Probe => up::Hello { cid: cid.into(), kind: "probe".into(), proto: 1, ..Default::default() },
            HelloKind::Session => up::Hello {
                cid: cid.into(),
                kind: "test".into(),
                proto: 1,
                hb_ms: Some(300),
                caps: Some(vec!["sig".into()]),
                ..Default::default()
            },
        };
        Up::Hello(h).to_text()
    })
}

fn start(cfg: ConnConfig) -> (Conn, Collector<Incoming>) {
    let (c, rx) = Conn::start(cfg, hello("T")).unwrap();
    (c, Collector::spawn(rx))
}

fn events(c: &Collector<Incoming>) -> Vec<Event> {
    c.snapshot()
        .into_iter()
        .filter_map(|i| match i {
            Incoming::Event(e) => Some(e),
            Incoming::Frame { .. } => None,
        })
        .collect()
}

fn on(c: &Conn, name: &str) -> bool {
    c.current().is_some_and(|x| x.path.name == name)
}

/// `Conn` 先更新 `current()`、再异步把 `Event::Up` 送进 `Incoming`（再由 `Collector` 任务收进快照）。测试接下来要查事件
/// 快照时，必须等当前会话对应的 `Event::Up` 也进了 `inc`，不能只看 `on(&c, name)`。
fn up_on(c: &Conn, inc: &Collector<Incoming>, name: &str) -> bool {
    c.current().is_some_and(|cur| {
        cur.path.name == name && inc.any(|i| matches!(i, Incoming::Event(Event::Up { session, .. }) if *session == cur.session))
    })
}

fn ups(c: &Collector<Incoming>) -> Vec<(Why, String)> {
    events(c)
        .into_iter()
        .filter_map(|e| match e {
            Event::Up { why, path, .. } => Some((why, path)),
            _ => None,
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn picks_faster_path() {
    within(30, async {
        let hub = TestHub::start().await;
        let slow = Proxy::start(hub.addr).await;
        slow.delay(100);
        let fast = Proxy::start(hub.addr).await;
        let (c, inc) = start(fast_conn(vec![slow.path("slow"), fast.path("fast")]));
        wait_for("连上 fast", Duration::from_secs(10), || up_on(&c, &inc, "fast")).await;
        let evs = events(&inc);
        let Some(Event::Probe { why: Why::Start, probes, .. }) = evs.first() else { panic!("第一件事是探测：{evs:?}") };
        assert_eq!(probes[0].path, "fast", "按分数排好：{probes:?}");
        assert!(probes.iter().all(|p| p.ok));
        assert!(probes[1].score > probes[0].score + 150.0, "{probes:?}");
        assert_eq!(ups(&inc), [(Why::Start, "fast".to_string())]);
        // welcome 交给了上层，而且排在 Up 前面
        let first_frame = inc.snapshot().iter().position(|i| matches!(i, Incoming::Frame { text, .. } if text.contains("\"welcome\"")));
        let first_up = inc.snapshot().iter().position(|i| matches!(i, Incoming::Event(Event::Up { .. })));
        assert!(first_frame.unwrap() < first_up.unwrap());
        let cur = c.current().unwrap();
        assert!(cur.caps.contains(&"sig".to_string()) && cur.caps.contains(&"relay".to_string()), "{:?}", cur.caps);
        c.shutdown().await;
    })
    .await;
}

/// 在线时当前路径变差、另一条变好：连续两轮被比下去才切；先连好新的再关旧的（新会话的 Up 在旧会话的 Down 前面）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn periodic_switch_make_before_break() {
    within(40, async {
        let hub = TestHub::start().await;
        let a = Proxy::start(hub.addr).await;
        let b = Proxy::start(hub.addr).await;
        b.delay(100);
        let mut cfg = fast_conn(vec![a.path("a"), b.path("b")]);
        cfg.reprobe = Duration::from_millis(700);
        let (c, inc) = start(cfg);
        wait_for("连上 a", Duration::from_secs(10), || up_on(&c, &inc, "a")).await;
        let first = c.current().unwrap().session;
        a.delay(150);
        b.delay(0);
        wait_for("切到 b", Duration::from_secs(25), || up_on(&c, &inc, "b")).await;
        let all = inc.snapshot();
        let up_b = all.iter().position(|i| matches!(i, Incoming::Event(Event::Up { why: Why::Switch, path, .. }) if path == "b")).unwrap();
        wait_for("旧会话的 Down", Duration::from_secs(5), || {
            inc.any(|i| matches!(i, Incoming::Event(Event::Down { session, .. }) if *session == first))
        })
        .await;
        let all = inc.snapshot();
        let down_a = all.iter().position(|i| matches!(i, Incoming::Event(Event::Down { session, .. }) if *session == first)).unwrap();
        assert!(up_b < down_a, "先连新的再关旧的");
        let Incoming::Event(Event::Down { segment, .. }) = &all[down_a] else { unreachable!() };
        assert_eq!(segment.cause, Cause::Switch);
        // 切之前至少有两轮定期探测被比下去
        let periodic = events(&inc).iter().filter(|e| matches!(e, Event::Probe { why: Why::Periodic, .. })).count();
        assert!(periodic >= 2, "{periodic}");
        c.shutdown().await;
    })
    .await;
}

/// 好得不够多（不到 150 ms）不切。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_switch_when_gain_too_small() {
    within(30, async {
        let hub = TestHub::start().await;
        let a = Proxy::start(hub.addr).await;
        let b = Proxy::start(hub.addr).await;
        b.delay(30);
        let mut cfg = fast_conn(vec![a.path("a"), b.path("b")]);
        cfg.reprobe = Duration::from_millis(300);
        let (c, inc) = start(cfg);
        wait_for("连上 a", Duration::from_secs(10), || on(&c, "a")).await;
        a.delay(30);
        b.delay(0);
        tokio::time::sleep(Duration::from_secs(4)).await;
        let periodic = events(&inc).iter().filter(|e| matches!(e, Event::Probe { why: Why::Periodic, .. })).count();
        assert!(periodic >= 3, "{periodic}");
        assert_eq!(ups(&inc).len(), 1, "{:?}", ups(&inc));
        c.shutdown().await;
    })
    .await;
}

/// 当前路径变成黑洞：连丢两个心跳判断线，换到另一条。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn heartbeat_timeout_fails_over() {
    within(30, async {
        let hub = TestHub::start().await;
        let a = Proxy::start(hub.addr).await;
        let b = Proxy::start(hub.addr).await;
        b.delay(60);
        let (c, inc) = start(fast_conn(vec![a.path("a"), b.path("b")]));
        wait_for("连上 a", Duration::from_secs(10), || up_on(&c, &inc, "a")).await;
        let first = c.current().unwrap().session;
        let b0 = b.accepted();
        a.hole(true);
        wait_for("换到 b", Duration::from_secs(15), || up_on(&c, &inc, "b")).await;
        let seg = events(&inc)
            .into_iter()
            .find_map(|e| match e {
                Event::Down { session, segment } if session == first => Some(segment),
                _ => None,
            })
            .unwrap();
        assert_eq!(seg.cause, Cause::HbTimeout, "{seg:?}");
        // 丢了第一个心跳就提前探测一轮（b 上多一条探测连接）；那一轮还没探完会话就断了，结果不用、不发 Probe 事件。
        // 之后断线重连又是一轮探测加一条正式会话
        // 只数这个代理自己的连接（见 common 的模块文档：别的进程连错端口的连接不算）
        assert_eq!(b.accepted() - b0, 3, "丢心跳先提前探测一轮（另有 {} 条别人的连接被关掉）", b.strays());
        c.shutdown().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn all_paths_down_then_recover() {
    within(30, async {
        let hub = TestHub::start().await;
        let a = Proxy::start(hub.addr).await;
        let b = Proxy::start(hub.addr).await;
        a.refuse(true);
        b.refuse(true);
        let (c, inc) = start(fast_conn(vec![a.path("a"), b.path("b")]));
        wait_for("AllFailed", Duration::from_secs(10), || inc.any(|i| matches!(i, Incoming::Event(Event::AllFailed)))).await;
        assert_eq!(c.send("{}".into()), Err(SendError::NotConnected));
        b.refuse(false);
        wait_for("连上 b", Duration::from_secs(10), || up_on(&c, &inc, "b")).await;
        assert!(ups(&inc).iter().any(|(w, _)| *w == Why::Retry));
        c.shutdown().await;
    })
    .await;
}

/// 线上出过的情况的复现：Hub 重启时直连口正好在新旧进程交替、连不上，经 CF 的那条（边缘等着源站）连上了。
/// 补探一轮就算数：直连恢复以后很快切回去，不用等两轮定期探测（这里定期探测是 60 秒、要连续 3 轮）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hub_restart_returns_to_best_path_quickly() {
    within(40, async {
        let mut hub = TestHub::start().await;
        let direct = Proxy::start(hub.addr).await;
        let cf = Proxy::start(hub.addr).await;
        cf.delay(100);
        let mut cfg = fast_conn(vec![direct.path("direct"), cf.path("cf")]);
        cfg.switch_confirm = 3;
        let (c, inc) = start(cfg);
        wait_for("连上 direct", Duration::from_secs(10), || up_on(&c, &inc, "direct")).await;
        let first = c.current().unwrap().session;
        direct.refuse(true);
        cf.hold(true);
        hub.restart().await;
        cf.hold(false);
        wait_for("退到 cf", Duration::from_secs(10), || up_on(&c, &inc, "cf")).await;
        let t = Instant::now();
        direct.refuse(false);
        wait_for("回到 direct", Duration::from_secs(5), || up_on(&c, &inc, "direct")).await;
        let back = t.elapsed();
        eprintln!("直连恢复后 {back:?} 回到 direct");
        let evs = events(&inc);
        let seg = evs
            .iter()
            .find_map(|e| match e {
                Event::Down { session, segment } if *session == first => Some(segment.clone()),
                _ => None,
            })
            .unwrap();
        assert_eq!((seg.cause, seg.close_code), (Cause::HubRestart, Some(1001)), "{seg:?}");
        assert_eq!(seg.close_reason.as_deref(), Some("hub restart"));
        assert_eq!(ups(&inc), [(Why::Start, "direct".into()), (Why::HubRestart, "cf".into()), (Why::Switch, "direct".into())]);
        assert!(evs.iter().any(|e| matches!(e, Event::Probe { why: Why::RestartFollowup, .. })));
        assert!(back < Duration::from_secs(3), "{back:?}");
        c.shutdown().await;
    })
    .await;
}

/// 对照：不是 Hub 重启的断线（直接掐断 TCP），照旧防抖，不补探，直连恢复以后也不会马上切回去。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plain_drop_keeps_debounce() {
    within(40, async {
        let hub = TestHub::start().await;
        let direct = Proxy::start(hub.addr).await;
        let cf = Proxy::start(hub.addr).await;
        cf.delay(100);
        let mut cfg = fast_conn(vec![direct.path("direct"), cf.path("cf")]);
        cfg.switch_confirm = 3;
        let (c, inc) = start(cfg);
        wait_for("连上 direct", Duration::from_secs(10), || on(&c, "direct")).await;
        direct.refuse(true);
        direct.cut();
        wait_for("退到 cf", Duration::from_secs(10), || on(&c, "cf")).await;
        direct.refuse(false);
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(on(&c, "cf"));
        assert_eq!(ups(&inc), [(Why::Start, "direct".into()), (Why::Drop, "cf".into())]);
        assert!(!events(&inc).iter().any(|e| matches!(e, Event::Probe { why: Why::RestartFollowup, .. })));
        c.shutdown().await;
    })
    .await;
}

/// 探测没过的路径照样能用：探测的单心跳门槛（`ping_timeout`）比会话（`pong_timeout`）严。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fallback_dial_when_probes_too_strict() {
    within(30, async {
        let hub = TestHub::start().await;
        let a = Proxy::start(hub.addr).await;
        a.delay(150);
        let mut cfg = fast_conn(vec![a.path("a")]);
        cfg.ping_timeout = Duration::from_millis(100);
        cfg.pong_timeout = Duration::from_secs(2);
        let (c, inc) = start(cfg);
        wait_for("连上 a", Duration::from_secs(15), || up_on(&c, &inc, "a")).await;
        assert!(events(&inc).iter().any(|e| matches!(e, Event::Up { fallback: true, .. })));
        c.shutdown().await;
    })
    .await;
}

/// 停了以后什么都不留：代理上没有还开着的连接。令牌不出现在任何事件里（也不出现在 Debug 里）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_leaves_nothing_and_token_never_leaks() {
    within(30, async {
        let hub = TestHub::start().await;
        let a = Proxy::start(hub.addr).await;
        let b = Proxy::start(hub.addr).await;
        let dead = Proxy::start(hub.addr).await;
        dead.refuse(true);
        let mut cfg = fast_conn(vec![a.path("a"), b.path("b"), dead.path("dead")]);
        cfg.reprobe = Duration::from_millis(300);
        let (c, inc) = start(cfg);
        wait_for("连上", Duration::from_secs(10), || c.current().is_some()).await;
        tokio::time::sleep(Duration::from_millis(800)).await;
        c.shutdown().await;
        wait_for("代理上的连接都关了", Duration::from_secs(3), || a.active() == 0 && b.active() == 0).await;
        // 令牌不对：错误里也不能带令牌
        let bad = "bad-token-not-shown-anywhere-0123";
        let mut cfg = fast_conn(vec![a.path("a")]);
        cfg.token = Token::new(bad);
        let (c2, inc2) = start(cfg);
        wait_for("连不上", Duration::from_secs(10), || inc2.any(|i| matches!(i, Incoming::Event(Event::AllFailed)))).await;
        c2.shutdown().await;
        for (tok, inc) in [(TOKEN, &inc), (bad, &inc2)] {
            for e in events(inc) {
                let j = serde_json::to_string(&e).unwrap();
                assert!(!j.contains(tok) && !format!("{e:?}").contains(tok), "{j}");
            }
        }
        let fails: Vec<_> = events(&inc2)
            .into_iter()
            .filter_map(|e| match e {
                Event::Probe { probes, .. } => probes[0].err.clone(),
                _ => None,
            })
            .collect();
        assert!(fails.iter().any(|e| e.contains("403")), "{fails:?}");
        assert!(!format!("{:?}", Token::new(TOKEN)).contains(TOKEN));
    })
    .await;
}

/// wss：自己的 CA、证书是 `hub.test` 的，按固定 IP 连（不解析域名）。用 webpki 的根证书就连不上。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_with_custom_ca_and_connect_ip() {
    within(30, async {
        use pa_client::rustls;
        let hub = TestHub::start().await;
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_p.distinguished_name.push(rcgen::DnType::CommonName, "pa-client test CA");
        let ca = ca_p.self_signed(&ca_key).unwrap();
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec!["hub.test".to_string()]).unwrap().signed_by(&leaf_key, &ca, &ca_key).unwrap();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        let mut scfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf.der().clone()], key)
            .unwrap();
        scfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(scfg));
        let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = ln.local_addr().unwrap().port();
        let up = hub.addr;
        tokio::spawn(async move {
            while let Ok((s, _)) = ln.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(s).await else { return };
                    let Ok(mut u) = tokio::net::TcpStream::connect(up).await else { return };
                    let _ = tokio::io::copy_bidirectional(&mut tls, &mut u).await;
                });
            }
        });
        let path = Path::new("tls", format!("wss://hub.test:{port}/hub")).unwrap().with_connect_ip("127.0.0.1".parse().unwrap());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        let mut cfg = fast_conn(vec![path.clone()]);
        cfg.tls = Some(Arc::new(pa_client::tls_with_roots(roots)));
        let (c, _inc) = start(cfg);
        wait_for("wss 连上", Duration::from_secs(10), || on(&c, "tls")).await;
        c.shutdown().await;
        let (c, inc) = start(fast_conn(vec![path]));
        wait_for("证书不认", Duration::from_secs(10), || inc.any(|i| matches!(i, Incoming::Event(Event::AllFailed)))).await;
        let errs: Vec<_> = events(&inc)
            .into_iter()
            .filter_map(|e| match e {
                Event::Probe { probes, .. } => probes[0].err.clone(),
                _ => None,
            })
            .collect();
        assert!(errs.iter().any(|e| e.contains("TLS")), "{errs:?}");
        c.shutdown().await;
    })
    .await;
}

/// 老 Hub（welcome 不带 caps）：`send_cap` 不发；pa-hub 通告了 sig 就发。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn send_cap_checks_session() {
    within(30, async {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message;
        // 假的老 Hub：回 welcome（没有 caps）和 pong
        let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((s, _)) = ln.accept().await {
                tokio::spawn(async move {
                    let Ok(mut ws) = tokio_tungstenite::accept_async(s).await else { return };
                    while let Some(Ok(m)) = ws.next().await {
                        let Message::Text(t) = m else { continue };
                        let v: serde_json::Value = serde_json::from_str(t.as_str()).unwrap();
                        let out = match v["t"].as_str() {
                            Some("hello") => serde_json::json!({"t": "welcome", "sid": "x", "colo": "", "path": "cf", "proto": 1, "last_cseq": 0}),
                            Some("ping") => serde_json::json!({"t": "pong", "seq": v["seq"]}),
                            _ => continue,
                        };
                        if ws.send(Message::Text(out.to_string().into())).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        let old = Path::new("old", format!("ws://{addr}/hub")).unwrap();
        let (c, _inc) = start(fast_conn(vec![old]));
        wait_for("连上老 Hub", Duration::from_secs(10), || c.current().is_some()).await;
        assert!(c.current().unwrap().caps.is_empty());
        assert_eq!(c.send_cap("sig", r#"{"t":"who","rq":"w1"}"#.into()), Err(SendError::NoCap));
        assert!(c.send(r#"{"t":"ping","seq":99,"cts":0}"#.into()).is_ok());
        c.shutdown().await;
        let hub = TestHub::start().await;
        let (c, inc) = start(fast_conn(vec![hub.path("hub")]));
        wait_for("连上 pa-hub", Duration::from_secs(10), || c.current().is_some()).await;
        let s = c.send_cap("sig", r#"{"t":"who","rq":"w1"}"#.into()).unwrap();
        wait_for("who 的回复", Duration::from_secs(5), || {
            inc.any(|i| matches!(i, Incoming::Frame { session, text, .. } if *session == s && text.contains("\"who\"") && text.contains("\"T\"")))
        })
        .await;
        c.shutdown().await;
    })
    .await;
}

fn count(c: &Collector<Incoming>, f: impl Fn(&Event) -> bool) -> usize {
    events(c).iter().filter(|e| f(e)).count()
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// 进程早先连不上过几轮（退避涨到 8 秒），之后一直在线，但没有过「在线 1 分钟以上再断」，退避一直
/// 没清零。Hub 重启时：
/// - 重启窗口里新连接被拒 0.5 秒：按 0.5 秒起的短退避重试，很快连回（原来按旧的 8 秒睡过去）；
/// - 新 Hub 马上能连（代理直接转到另一个起好的 Hub）：不退避、马上连回。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hub_restart_resets_stale_backoff() {
    within(60, async {
        let mut hub = TestHub::start().await;
        let p = Proxy::start(hub.addr).await;
        p.refuse(true);
        let (c, inc) = start(fast_conn(vec![p.path("p")]));
        // 退避 1、2、4 秒，下一次是 8 秒
        wait_for("3 次 AllFailed", Duration::from_secs(30), || count(&inc, |e| matches!(e, Event::AllFailed)) >= 3).await;
        p.refuse(false);
        wait_for("连上", Duration::from_secs(20), || on(&c, "p")).await;
        let first = c.current().unwrap().session;
        tokio::time::sleep(ms(500)).await;
        p.refuse(true);
        hub.restart().await;
        wait_for("断开", Duration::from_secs(5), || c.current().is_none()).await;
        tokio::time::sleep(ms(500)).await;
        p.refuse(false);
        let t = Instant::now();
        wait_for("连回", Duration::from_secs(20), || c.current().is_some_and(|x| x.session != first) && up_on(&c, &inc, "p")).await;
        let back = t.elapsed();
        eprintln!("重启窗口过后 {back:?} 连回");
        assert!(back < Duration::from_secs(3), "Hub 重启后 {back:?} 才连回：沿用了早先的退避");
        // 新 Hub 马上能连：从断开到连回只有一轮探测加建连
        let hub2 = TestHub::start().await;
        p.set_upstream(hub2.addr);
        let second = c.current().unwrap().session;
        hub.stop().await;
        wait_for("断开", Duration::from_secs(5), || c.current().is_none_or(|x| x.session != second)).await;
        let t = Instant::now();
        wait_for("连回", Duration::from_secs(5), || c.current().is_some_and(|x| x.session != second) && up_on(&c, &inc, "p")).await;
        let again = t.elapsed();
        eprintln!("新 Hub 能连时 {again:?} 连回");
        assert!(again < ms(450), "Hub 重启后 {again:?} 才连回：不该先退避");
        wait_for("两段 Down 都收齐", Duration::from_secs(3), || count(&inc, |e| matches!(e, Event::Down { .. })) >= 2).await;
        let downs: Vec<_> = events(&inc)
            .into_iter()
            .filter_map(|e| match e {
                Event::Down { segment, .. } => Some(segment.cause),
                _ => None,
            })
            .collect();
        assert_eq!(downs, [Cause::HubRestart, Cause::HubRestart]);
        c.shutdown().await;
    })
    .await;
}

/// 普通断线、在线不到 1 分钟：先退避再重连，而且越退越久（1 秒、2 秒……），不能每次都清零。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn short_sessions_back_off() {
    within(40, async {
        let hub = TestHub::start().await;
        let p = Proxy::start(hub.addr).await;
        let (c, inc) = start(fast_conn(vec![p.path("p")]));
        // 连上以后还要等 `Up(Start)` 收进来：`Conn::up` 先 `set_cur` 再发 `Event::Up`，`Collector` 是另一个
        // 任务、晚一步才收进去。只等 `on` 的话下面的 `n` 可能读成 0：第一圈 `Up(Start)` 一收进来就算「连回」（量到 15µs），
        // 第二圈量到的其实是第一次断线后的 1 秒退避（1.04s），偶发挂在 `[15µs, 1.04s]`
        wait_for("连上", Duration::from_secs(10), || on(&c, "p") && ups(&inc).len() == 1).await;
        let mut gaps = Vec::new();
        for _ in 0..2 {
            let n = ups(&inc).len();
            p.cut();
            wait_for("断开", Duration::from_secs(5), || c.current().is_none()).await;
            let t = Instant::now();
            wait_for("连回", Duration::from_secs(15), || ups(&inc).len() > n).await;
            gaps.push(t.elapsed());
        }
        eprintln!("两次断线后隔了 {gaps:?} 才连回");
        assert!(gaps[0] >= ms(900), "在线不到 1 分钟就断：要先退避 1 秒：{gaps:?}");
        assert!(gaps[1] >= gaps[0] + ms(700), "第二次要退避 2 秒：{gaps:?}");
        assert_eq!(ups(&inc), [(Why::Start, "p".into()), (Why::Drop, "p".into()), (Why::Drop, "p".into())]);
        c.shutdown().await;
    })
    .await;
}

/// Hub 重启后连回了最好的 direct。补探那一轮 direct 的探测碰巧失败（这里拒绝新连接，正在用的会话
/// 不受影响），会话自己的心跳也只有 1 个（线上心跳 25 秒，5 秒、约 35 秒补探时只有 1–2 个）。当前路径没有探测分数，就拿那
/// 一个心跳比：cf 慢得多，不切。原来「当前路径没分数」算被比下去、补探又只要一轮，立刻切到 cf，一待就是两轮定期探测。
///
/// 改用脚本化 Hub（`ScriptHub`）+ 拨钟（`jump`），避免 2-vCPU CI 负载下墙钟竞态导致错过拒绝窗或误切路径。
#[tokio::test]
async fn followup_ignores_one_failed_probe_of_live_session() {
    let direct = ScriptHub::start("direct", "DIRECT").await;
    let cf = ScriptHub::start("cf", "LAX").await;
    cf.pong_delay(300);
    let mut cfg = fast_conn(vec![direct.path("direct"), cf.path("cf")]);
    cfg.hb = Duration::from_secs(10_000);
    cfg.pong_timeout = Duration::from_secs(30);
    cfg.ping_timeout = Duration::from_secs(30);
    cfg.probe_timeout = Duration::from_secs(60);
    cfg.probe_pings = 2;
    cfg.reprobe = Duration::from_secs(10_000);
    cfg.restart_followups = vec![Duration::from_secs(100), Duration::from_secs(200)];
    let (c, inc) = start(cfg);
    wait_for("连上 direct", Duration::from_secs(10), || up_on(&c, &inc, "direct")).await;
    let first = c.current().unwrap().session;
    direct.kick();
    wait_for("重启后连回 direct", Duration::from_secs(10), || {
        c.current().is_some_and(|x| x.session != first) && up_on(&c, &inc, "direct")
    })
    .await;

    direct.refuse(true);
    jump(Duration::from_secs(105)).await;
    wait_for("第 1 次补探", Duration::from_secs(10), || {
        count(&inc, |e| matches!(e, Event::Probe { why: Why::RestartFollowup, .. })) >= 1
    })
    .await;

    let follow_probes = || -> Vec<(bool, usize)> {
        events(&inc)
            .into_iter()
            .filter_map(|e| match e {
                Event::Probe { why: Why::RestartFollowup, probes, live_n, .. } => {
                    Some((probes.iter().find(|p| p.path == "direct").unwrap().ok, live_n))
                }
                _ => None,
            })
            .collect()
    };
    let follow1 = follow_probes();
    assert_eq!(follow1, [(false, 1)], "第一次补探时 direct 的探测失败、会话只有 1 个心跳：{follow1:?}");
    assert!(on(&c, "direct"), "第一次补探失败不应切走：{:?}", ups(&inc));

    direct.refuse(false);
    jump(Duration::from_secs(205)).await;
    wait_for("第 2 次补探", Duration::from_secs(10), || {
        count(&inc, |e| matches!(e, Event::Probe { why: Why::RestartFollowup, .. })) >= 2
    })
    .await;
    let follow2 = follow_probes();
    assert_eq!(follow2, [(false, 1), (true, 1)], "两次补探状态应依次为失败后恢复：{follow2:?}");
    assert!(on(&c, "direct"), "{:?}", ups(&inc));
    assert_eq!(ups(&inc), [(Why::Start, "direct".into()), (Why::HubRestart, "direct".into())], "没有切走：{:?}", ups(&inc));
    c.shutdown().await;
}

/// Hub 重启后退到了 cf；补探决定切回 direct，但那次建连失败了（直连口又抖了一下）：接着按剩下的间隔补探，
/// 下一次就切回去。原来决定切的那一刻就把剩下的补探清掉了，建连一失败只能等定期探测（线上 10 分钟）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn followup_retries_after_failed_switch() {
    within(40, async {
        let mut hub = TestHub::start().await;
        let direct = Proxy::start(hub.addr).await;
        let cf = Proxy::start(hub.addr).await;
        cf.delay(100);
        let mut cfg = fast_conn(vec![direct.path("direct"), cf.path("cf")]);
        cfg.switch_confirm = 3;
        cfg.restart_followups = vec![ms(300), ms(600), ms(600)];
        let (c, inc) = start(cfg);
        wait_for("连上 direct", Duration::from_secs(10), || on(&c, "direct")).await;
        direct.refuse(true);
        cf.hold(true);
        hub.restart().await;
        cf.hold(false);
        wait_for("退到 cf", Duration::from_secs(10), || on(&c, "cf")).await;
        // 下一条进 direct 的连接（补探的探测）放行，再下一条（切换的建连）拒掉，之后照常
        direct.script(&[Act::Pass, Act::Refuse]);
        direct.refuse(false);
        wait_for("回到 direct", Duration::from_secs(10), || up_on(&c, &inc, "direct")).await;
        assert!(events(&inc).iter().any(|e| matches!(e, Event::SwitchFail { path, .. } if path == "direct")));
        assert_eq!(ups(&inc), [(Why::Start, "direct".into()), (Why::HubRestart, "cf".into()), (Why::Switch, "direct".into())]);
        assert!(count(&inc, |e| matches!(e, Event::Probe { why: Why::RestartFollowup, .. })) >= 2);
        c.shutdown().await;
    })
    .await;
}

/// 补探到点时正在建连（这里是提前探测决定的切换，建连挂着），这一轮补探先欠着，建连失败以后马上
/// 补上。原来到点时正在建连，这一轮就被吞了，只能等定期探测（线上 10 分钟）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn followup_due_during_dial_runs_after_it_fails() {
    within(40, async {
        let mut hub = TestHub::start().await;
        let direct = Proxy::start(hub.addr).await;
        let cf = Proxy::start(hub.addr).await;
        cf.delay(100);
        let mut cfg = fast_conn(vec![direct.path("direct"), cf.path("cf")]);
        cfg.switch_confirm = 1;
        cfg.dial_timeout = Duration::from_secs(10);
        cfg.restart_followups = vec![ms(3000)];
        let (c, inc) = start(cfg);
        wait_for("连上 direct", Duration::from_secs(10), || on(&c, "direct")).await;
        direct.refuse(true);
        cf.hold(true);
        hub.restart().await;
        cf.hold(false);
        wait_for("退到 cf", Duration::from_secs(10), || on(&c, "cf")).await;
        let t_cf = Instant::now();
        // cf 丢一个心跳：提前探测一轮，决定切回 direct，那条建连挂住；补探 3 秒后到点，正好在建连中
        let n0 = direct.accepted();
        direct.script(&[Act::Pass, Act::Hold]);
        direct.refuse(false);
        cf.hole(true);
        tokio::time::sleep(ms(500)).await;
        cf.hole(false);
        wait_for("切换的建连挂住", Duration::from_secs(5), || direct.accepted() >= n0 + 2).await;
        assert!(t_cf.elapsed() < ms(2700), "建连得在补探到点之前挂住，不然测的不是这个情形：{:?}", t_cf.elapsed());
        tokio::time::sleep_until((t_cf + ms(3500)).into()).await;
        let follow = |inc: &Collector<Incoming>| count(inc, |e| matches!(e, Event::Probe { why: Why::RestartFollowup, .. }));
        assert_eq!(follow(&inc), 0, "建连中到点：先不探");
        assert!(on(&c, "cf"));
        direct.cut(); // 挂着的那条建连失败
        wait_for("回到 direct", Duration::from_secs(5), || up_on(&c, &inc, "direct")).await;
        assert!(events(&inc).iter().any(|e| matches!(e, Event::SwitchFail { path, .. } if path == "direct")));
        assert_eq!(follow(&inc), 1, "建连失败以后马上补那一轮");
        assert_eq!(ups(&inc), [(Why::Start, "direct".into()), (Why::HubRestart, "cf".into()), (Why::Switch, "direct".into())]);
        c.shutdown().await;
    })
    .await;
}

/// 切换的新会话还在建（这里让它挂着）的时候又来了一轮探测，也想切：这一轮不判，不再起一条建连（变异检查：前一条的句柄被
/// 顶掉，它建好的会话没人管，停的时候也停不下来）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_second_dial_while_switching() {
    within(40, async {
        let mut hub = TestHub::start().await;
        let direct = Proxy::start(hub.addr).await;
        let cf = Proxy::start(hub.addr).await;
        cf.delay(100);
        let mut cfg = fast_conn(vec![direct.path("direct"), cf.path("cf")]);
        cfg.switch_confirm = 1;
        cfg.dial_timeout = Duration::from_secs(10);
        cfg.restart_followups = vec![ms(300)];
        let (c, inc) = start(cfg);
        wait_for("连上 direct", Duration::from_secs(10), || on(&c, "direct")).await;
        direct.refuse(true);
        cf.hold(true);
        hub.restart().await;
        cf.hold(false);
        wait_for("退到 cf", Duration::from_secs(10), || on(&c, "cf")).await;
        let n0 = direct.accepted();
        direct.script(&[Act::Pass, Act::Hold]);
        direct.refuse(false);
        // 补探决定切回 direct，那条建连挂住
        wait_for("切换的建连挂住", Duration::from_secs(5), || direct.accepted() >= n0 + 2).await;
        // cf 丢一个心跳：提前探测一轮（不是补探），direct 照样好得多
        cf.hole(true);
        tokio::time::sleep(ms(500)).await;
        cf.hole(false);
        wait_for("提前探测的一轮", Duration::from_secs(5), || {
            count(&inc, |e| matches!(e, Event::Probe { why: Why::Degraded, .. })) >= 1
        })
        .await;
        tokio::time::sleep(ms(300)).await;
        assert!(on(&c, "cf"), "建连中不判，还在等那条建连：{:?}", ups(&inc));
        direct.release();
        wait_for("回到 direct", Duration::from_secs(5), || on(&c, "direct")).await;
        tokio::time::sleep(ms(500)).await;
        assert_eq!(ups(&inc), [(Why::Start, "direct".into()), (Why::HubRestart, "cf".into()), (Why::Switch, "direct".into())]);
        // 每段把帧交上来的会话都换上过：没有没人管的会话
        let upped: std::collections::BTreeSet<_> = events(&inc)
            .into_iter()
            .filter_map(|e| match e {
                Event::Up { session, .. } => Some(session),
                _ => None,
            })
            .collect();
        let framed: std::collections::BTreeSet<_> = inc
            .snapshot()
            .into_iter()
            .filter_map(|i| match i {
                Incoming::Frame { session, .. } => Some(session),
                _ => None,
            })
            .collect();
        assert!(framed.is_subset(&upped), "有没人管的会话：交过帧的 {framed:?}，换上过的 {upped:?}");
        c.shutdown().await;
    })
    .await;
}

/// 明文 `ws://` 带凭据时默认只放行回环 IP 字面量（`127.0.0.0/8`、`[::1]`，且若设了 `connect_ip` 也必须是回环）；
/// 主机名（`localhost`）、URL 回环但 `connect_ip` 非回环、非回环地址一律默认拒绝；显式调 `allow_insecure_ws` 后放行。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_with_token_rejected_by_default() {
    struct DummyKey;
    impl pa_client::auth::MemberKey for DummyKey {
        fn fpr(&self) -> [u8; 32] {
            [1; 32]
        }
        fn sign(&self, _: &[u8]) -> [u8; 64] {
            [2; 64]
        }
    }
    let member_auth = || pa_client::auth::MemberAuth::new("hub.test", Arc::new(DummyKey)).unwrap();

    // 1) 回环 IP 字面量（含 127.0.0.0/8 其他地址、[::1]、回环 connect_ip）默认放行
    for p in [
        Path::new("v4", "ws://127.0.0.1:9/hub").unwrap(),
        Path::new("v4b", "ws://127.255.0.2:9/hub").unwrap(),
        Path::new("v6", "ws://[::1]:9/hub").unwrap(),
        Path::new("v4c", "ws://127.0.0.1:9/hub").unwrap().with_connect_ip("127.0.0.2".parse().unwrap()),
    ] {
        assert!(!p.is_insecure_ws());
        let cfg = fast_conn(vec![p.clone()]);
        let (c, _rx) = Conn::start(cfg, hello("T")).expect("回环字面量带令牌默认应当放行");
        c.shutdown().await;

        let mut authed = fast_conn(vec![p]);
        authed.token = Token::default();
        authed.auth = Some(member_auth());
        let (c, _rx) = Conn::start(authed, hello("T")).expect("回环字面量带成员凭据默认应当放行");
        c.shutdown().await;
    }

    // 真实进程内 TestHub（ws://127.0.0.1:<port>/hub）不加 allow_insecure_ws 也能正常连上
    let hub = TestHub::start().await;
    let plain_hub = Path::new("hub", hub.url()).unwrap();
    assert!(!plain_hub.is_insecure_ws());
    let (c, inc) = start(fast_conn(vec![plain_hub]));
    wait_for("回环明文连上 TestHub", Duration::from_secs(5), || up_on(&c, &inc, "hub")).await;
    c.shutdown().await;

    // 2) localhost 主机名（哪怕绑了回环 connect_ip）、3) URL 回环但 connect_ip 非回环、4) 非回环字面量（含 IPv4-mapped IPv6）：默认全拒
    let rejected = [
        Path::new("localhost", "ws://localhost:9/hub").unwrap(),
        Path::new("localhost-ip", "ws://localhost:9/hub").unwrap().with_connect_ip("127.0.0.1".parse().unwrap()),
        Path::new("spoof-ip", "ws://127.0.0.1:9/hub").unwrap().with_connect_ip("192.0.2.1".parse().unwrap()),
        Path::new("spoof-v6", "ws://[::1]:9/hub").unwrap().with_connect_ip("192.0.2.1".parse().unwrap()),
        Path::new("remote", "ws://192.0.2.1:9/hub").unwrap(),
        Path::new("remote-loop-ip", "ws://example.com:9/hub").unwrap().with_connect_ip("127.0.0.1".parse().unwrap()),
        Path::new("v4-mapped", "ws://[::ffff:127.0.0.1]:9/hub").unwrap(),
    ];
    for p in &rejected {
        let cfg = fast_conn(vec![p.clone()]);
        assert!(Conn::start(cfg.clone(), hello("T")).is_err(), "带令牌不该放行：{}", p.name);
        assert!(
            pa_client::mailbox::Client::start(pa_client::mailbox::Config::new("T", cfg)).is_err(),
            "Client::start 不该放行：{}",
            p.name
        );

        let mut authed = fast_conn(vec![p.clone()]);
        authed.token = Token::default();
        authed.auth = Some(member_auth());
        assert!(Conn::start(authed, hello("T")).is_err(), "带成员凭据不该放行：{}", p.name);
    }

    // 5) 显式打开 allow_insecure_ws 后放行
    for p in &rejected {
        let cfg = fast_conn(vec![p.clone()]).allow_insecure_ws();
        let (c, _rx) = Conn::start(cfg, hello("T")).unwrap_or_else(|e| panic!("allow_insecure_ws 后应当放行 {}：{e}", p.name));
        c.shutdown().await;
    }
}

/// 故障或恶意的 Hub 在每次会话就绪后马上发 `1001 hub restart`，客户端不能无退避地狂连。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn malicious_hub_1001_storm_backs_off() {
    within(30, async {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message;
        use tokio_tungstenite::tungstenite::protocol::CloseFrame;
        use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

        let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((s, _)) = ln.accept().await {
                tokio::spawn(async move {
                    let Ok(mut ws) = tokio_tungstenite::accept_async(s).await else { return };
                    let mut probe = false;
                    while let Some(Ok(Message::Text(t))) = ws.next().await {
                        let v: serde_json::Value = serde_json::from_str(t.as_str()).unwrap();
                        match v["t"].as_str() {
                            Some("hello") => {
                                probe = v["kind"].as_str() == Some("probe");
                                let w =
                                    serde_json::json!({"t": "welcome", "sid": "x", "colo": "", "path": "cf", "proto": 1, "last_cseq": 0});
                                if ws.send(Message::Text(w.to_string().into())).await.is_err() {
                                    return;
                                }
                            }
                            Some("ping") => {
                                let p = serde_json::json!({"t": "pong", "seq": v["seq"]});
                                if ws.send(Message::Text(p.to_string().into())).await.is_err() {
                                    return;
                                }
                                if !probe {
                                    tokio::time::sleep(Duration::from_millis(15)).await;
                                    let cf = CloseFrame { code: CloseCode::Away, reason: "hub restart".into() };
                                    let _ = ws.send(Message::Close(Some(cf))).await;
                                    let _ = ws.next().await;
                                    return;
                                }
                            }
                            _ => {}
                        }
                    }
                });
            }
        });
        let p = Path::new("bad", format!("ws://{addr}/hub")).unwrap();
        let mut cfg = fast_conn(vec![p]);
        cfg.token = Token::default();
        let (c, inc) = start(cfg);
        tokio::time::sleep(Duration::from_millis(3200)).await;
        let n = ups(&inc).len();
        c.shutdown().await;
        assert!(n <= 5, "3.2 秒内建了 {n} 个会话：1001 风暴没有退避");
    })
    .await;
}

/// 心跳连续丢 2 个判死（不是 1 个，也不是 3 个）。
/// 用 Tokio 暂停时钟（连上以后 `time::pause()`，按虚拟时间精确推进），完全不依赖共享测试机器的墙钟调度余量。
#[tokio::test]
async fn heartbeat_missed_threshold_is_two() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let blackhole = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let bh = blackhole.clone();
    tokio::spawn(async move {
        while let Ok((s, _)) = ln.accept().await {
            let bh = bh.clone();
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(s).await else { return };
                while let Some(Ok(Message::Text(t))) = ws.next().await {
                    if bh.load(std::sync::atomic::Ordering::SeqCst) {
                        continue;
                    }
                    let v: serde_json::Value = serde_json::from_str(t.as_str()).unwrap();
                    let out = match v["t"].as_str() {
                        Some("hello") => {
                            serde_json::json!({"t": "welcome", "sid": "x", "colo": "", "path": "a", "proto": 1, "last_cseq": 0})
                        }
                        Some("ping") => serde_json::json!({"t": "pong", "seq": v["seq"]}),
                        _ => continue,
                    };
                    if ws.send(Message::Text(out.to_string().into())).await.is_err() {
                        return;
                    }
                }
            });
        }
    });

    let mut cfg = fast_conn(vec![Path::new("a", format!("ws://{addr}/hub")).unwrap()]);
    cfg.hb = Duration::from_secs(10);
    cfg.pong_timeout = Duration::from_secs(4);
    cfg.reprobe = Duration::from_secs(600);
    let (c, inc) = start(cfg);
    wait_for("连上 a", Duration::from_secs(5), || up_on(&c, &inc, "a")).await;
    let first = c.current().unwrap().session;

    // 连上以后切黑洞并暂停时钟：第 1 个周期心跳在 +10s 发出、+15s（check 步长 1s，elapsed > 4s）判丢第 1 个
    blackhole.store(true, std::sync::atomic::Ordering::SeqCst);
    tokio::time::pause();

    tokio::time::advance(Duration::from_millis(10_100)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_millis(5_500)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    // 此时虚拟时间 +15.6s：只丢了 1 个心跳，会话必须还活着（变异检查：`missed >= 2` 改成 `>= 1` 时这里会挂）
    assert_eq!(c.current().map(|x| x.session), Some(first), "只丢 1 个心跳不该断开");

    // 推进到第 2 个周期心跳：+20s 发出、+25s 判丢第 2 个（远早于第 3 个周期心跳的 +30s；变异检查：改成 `missed >= 3` 时下面会挂）
    tokio::time::advance(Duration::from_millis(5_000)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_millis(5_500)).await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert!(
        events(&inc)
            .iter()
            .any(|e| matches!(e, Event::Down { session, segment } if *session == first && segment.cause == Cause::HbTimeout)),
        "虚拟时间 +26.1s 连丢 2 个心跳后必须以 HbTimeout 断开：{:?}",
        events(&inc)
    );

    tokio::time::resume();
    c.shutdown().await;
}

/// Hub 重启后的第 1 轮补探如果所有路径都已经通了，剩下的补探不再跑；同一路径落点机房变了且分数明显更好时按 `Reconnect` 重建。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn followup_stops_when_all_ok_and_same_path_colo_reconnects() {
    within(30, async {
        // 1) 第 1 轮补探全通 → 第 2 轮不跑
        let mut hub = TestHub::start().await;
        let a = Proxy::start(hub.addr).await;
        let b = Proxy::start(hub.addr).await;
        b.delay(80);
        let mut cfg = fast_conn(vec![a.path("a"), b.path("b")]);
        cfg.restart_followups = vec![ms(250), ms(400)];
        let (c, inc) = start(cfg);
        wait_for("连上 a", Duration::from_secs(10), || up_on(&c, &inc, "a")).await;
        let first = c.current().unwrap().session;
        hub.restart().await;
        wait_for("重连上 a", Duration::from_secs(10), || c.current().is_some_and(|x| x.session != first) && up_on(&c, &inc, "a")).await;
        tokio::time::sleep(ms(1200)).await;
        let follow = count(&inc, |e| matches!(e, Event::Probe { why: Why::RestartFollowup, .. }));
        assert_eq!(follow, 1, "第 1 轮补探已经全通，不该再跑第 2 轮：{follow}");
        c.shutdown().await;

        // 2) 同一条路径：会话刚连上时落 LAX 且慢，之后新连接落 NRT 且快 → 同一路径按 Why::Reconnect 重建
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message;
        let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let fast_colo = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fc = fast_colo.clone();
        tokio::spawn(async move {
            while let Ok((s, _)) = ln.accept().await {
                let fast_now = fc.load(std::sync::atomic::Ordering::SeqCst);
                let colo = if fast_now { "NRT" } else { "LAX" };
                tokio::spawn(async move {
                    let Ok(mut ws) = tokio_tungstenite::accept_async(s).await else { return };
                    while let Some(Ok(Message::Text(t))) = ws.next().await {
                        let v: serde_json::Value = serde_json::from_str(t.as_str()).unwrap();
                        if !fast_now {
                            tokio::time::sleep(ms(220)).await;
                        }
                        let out = match v["t"].as_str() {
                            Some("hello") => {
                                serde_json::json!({"t": "welcome", "sid": "x", "colo": colo, "path": "cf", "proto": 1, "last_cseq": 0})
                            }
                            Some("ping") => serde_json::json!({"t": "pong", "seq": v["seq"]}),
                            _ => continue,
                        };
                        if ws.send(Message::Text(out.to_string().into())).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        let p = Path::new("cf", format!("ws://{addr}/hub")).unwrap();
        let mut cfg = fast_conn(vec![p]);
        cfg.hb = ms(150);
        cfg.reprobe = ms(350);
        cfg.switch_confirm = 1;
        let (c, inc) = start(cfg);
        wait_for("连上 LAX", Duration::from_secs(10), || up_on(&c, &inc, "cf")).await;
        // 等攒够 MIN_LIVE=3 个慢心跳后，让新连接落到快的 NRT
        tokio::time::sleep(ms(600)).await;
        fast_colo.store(true, std::sync::atomic::Ordering::SeqCst);
        wait_for("同路径换机房重建到 NRT", Duration::from_secs(10), || {
            c.current().is_some_and(|x| x.colo == "NRT")
                && events(&inc).iter().any(|e| matches!(e, Event::Up { why: Why::Reconnect, colo, .. } if colo == "NRT"))
        })
        .await;
        c.shutdown().await;
    })
    .await;
}

/// 会话心跳不足 `MIN_LIVE`（只有 1 个）、同名路径探测又失败时，拿仅有的那 1 个慢心跳比，别的路确实好得多时照样切。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn followup_switches_off_slow_single_ping_session_when_its_probe_fails() {
    within(40, async {
        let mut hub = TestHub::start().await;
        let direct = Proxy::start(hub.addr).await;
        let cf = Proxy::start(hub.addr).await;
        cf.delay(140); // RTT ~280ms
        let mut cfg = fast_conn(vec![direct.path("direct"), cf.path("cf")]);
        cfg.hb = Duration::from_secs(10); // 补探时会话只有建连那 1 个心跳（live_n = 1）
        cfg.restart_followups = vec![ms(400)];
        let (c, inc) = start(cfg);
        wait_for("连上 direct", Duration::from_secs(10), || up_on(&c, &inc, "direct")).await;
        direct.refuse(true);
        cf.hold(true);
        hub.restart().await;
        cf.hold(false);
        wait_for("退到 cf", Duration::from_secs(10), || up_on(&c, &inc, "cf")).await;
        // 补探时让 cf 的新探测失败（正在用的 cf 会话不断），direct 恢复正常：靠 cf 那 1 个慢心跳比出差距，切回 direct
        cf.refuse(true);
        direct.refuse(false);
        wait_for("靠单心跳比对切回 direct", Duration::from_secs(5), || up_on(&c, &inc, "direct")).await;
        assert_eq!(ups(&inc), [(Why::Start, "direct".into()), (Why::HubRestart, "cf".into()), (Why::Switch, "direct".into())]);
        c.shutdown().await;
    })
    .await;
}

/// 拨钟测试用的脚本化 Hub：不走 pa-hub、不经代理，hello 回 welcome、ping 回 pong；压住 ping、踢掉会话、灌帧、
/// 断开都由测试显式触发，测试按它报的状态（压住了几个 ping、收到几次探测的关闭帧、切换建连就绪没有）一步步推进，不靠固定间隔。
/// URL 带随机的 `via=` 参数，没带的连接（别的进程的客户端连错了端口，见 `common` 的模块文档）握手时就拒掉、不计数。
struct ScriptHub {
    addr: std::net::SocketAddr,
    st: Arc<HubSt>,
}

struct HubSt {
    path: &'static str,
    colo: &'static str,
    tag: String,
    /// 新连接一进来就关（不计数）
    refuse: AtomicBool,
    /// 握手成功的连接数（探测连接和正式会话都算）
    accepted: AtomicU64,
    /// 回 pong 之前等多久（毫秒；用 tokio 的钟，拨钟时跟着走）
    pong_delay_ms: AtomicU64,
    /// 探测连接的 ping 压着不回，等 `release`
    hold_probe: AtomicBool,
    /// 这之后新来的正式会话，第一个 ping 压着不回（切换建连停在「等首个心跳回复」），等 `release`
    hold_dial: AtomicBool,
    /// 压住过几个 ping
    held: AtomicU64,
    release: watch::Sender<u64>,
    /// 收到几次探测连接的关闭帧：客户端那一路探测已经返回了（探测返回以后才在后台发关闭帧）
    probes_done: AtomicU64,
    /// 第一个 ping 被压住的会话后来又发了带 `rtt` 的 ping：客户端已经收到那个 pong，切换建连已经完成
    dial_ready: AtomicBool,
    /// 给当时在线的正式会话发 1001 `hub restart`
    kick: watch::Sender<u64>,
    /// 给当时在线的正式会话灌 n 条客户端不认识的帧（原样交给上层，占 `Incoming` 队列）
    flood: watch::Sender<usize>,
    /// 直接断开当时在线的正式会话
    close: watch::Sender<u64>,
}

impl ScriptHub {
    async fn start(path: &'static str, colo: &'static str) -> ScriptHub {
        let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let st = Arc::new(HubSt {
            path,
            colo,
            tag: hex::encode(rand::random::<[u8; 8]>()),
            refuse: AtomicBool::new(false),
            accepted: AtomicU64::new(0),
            pong_delay_ms: AtomicU64::new(0),
            hold_probe: AtomicBool::new(false),
            hold_dial: AtomicBool::new(false),
            held: AtomicU64::new(0),
            release: watch::channel(0).0,
            probes_done: AtomicU64::new(0),
            dial_ready: AtomicBool::new(false),
            kick: watch::channel(0).0,
            flood: watch::channel(0).0,
            close: watch::channel(0).0,
        });
        let st2 = st.clone();
        tokio::spawn(async move {
            while let Ok((s, _)) = ln.accept().await {
                if st2.refuse.load(SeqCst) {
                    drop(s);
                    continue;
                }
                tokio::spawn(script_conn(st2.clone(), s));
            }
        });
        ScriptHub { addr, st }
    }

    fn path(&self, name: &str) -> Path {
        Path::new(name, format!("ws://{}/hub?via={}", self.addr, self.st.tag)).unwrap()
    }

    fn accepted(&self) -> u64 {
        self.st.accepted.load(SeqCst)
    }

    fn held(&self) -> u64 {
        self.st.held.load(SeqCst)
    }

    fn probes_done(&self) -> u64 {
        self.st.probes_done.load(SeqCst)
    }

    fn dial_ready(&self) -> bool {
        self.st.dial_ready.load(SeqCst)
    }

    fn refuse(&self, on: bool) {
        self.st.refuse.store(on, SeqCst);
    }

    fn hold_probe(&self, on: bool) {
        self.st.hold_probe.store(on, SeqCst);
    }

    fn hold_dial(&self, on: bool) {
        self.st.hold_dial.store(on, SeqCst);
    }

    fn pong_delay(&self, ms: u64) {
        self.st.pong_delay_ms.store(ms, SeqCst);
    }

    /// 放开所有压着的 ping，之后的也不再压。
    fn release(&self) {
        self.hold_probe(false);
        self.hold_dial(false);
        self.st.release.send_modify(|v| *v += 1);
    }

    fn kick(&self) {
        self.st.kick.send_modify(|v| *v += 1);
    }

    fn flood(&self, n: usize) {
        self.st.flood.send_replace(n);
    }

    fn close(&self) {
        self.st.close.send_modify(|v| *v += 1);
    }
}

async fn script_conn(st: Arc<HubSt>, s: tokio::net::TcpStream) {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
    use tokio_tungstenite::tungstenite::http::StatusCode;
    use tokio_tungstenite::tungstenite::protocol::CloseFrame;
    use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

    let want = format!("via={}", st.tag);
    // 返回类型由 tungstenite 的 `Callback` 定死（`ErrorResponse` 不能装箱）
    #[allow(clippy::result_large_err)]
    let check = move |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
        if req.uri().query().is_some_and(|q| q.split('&').any(|kv| kv == want)) {
            return Ok(resp);
        }
        let mut e = ErrorResponse::new(None);
        *e.status_mut() = StatusCode::NOT_FOUND;
        Err(e)
    };
    let Ok(ws) = tokio_tungstenite::accept_hdr_async(s, check).await else { return };
    st.accepted.fetch_add(1, SeqCst);
    let (mut sink, mut stream) = ws.split();
    // 写都经过这个队列（延迟的 pong 在别的任务里发）；所有发送端都没了才关连接
    let (wtx, mut wrx) = tokio::sync::mpsc::unbounded_channel::<Message>();
    tokio::spawn(async move {
        while let Some(m) = wrx.recv().await {
            if sink.send(m).await.is_err() {
                return;
            }
        }
    });
    let text = |v: serde_json::Value| Message::Text(v.to_string().into());
    let pong = |seq: &serde_json::Value| {
        let (wtx, delay) = (wtx.clone(), st.pong_delay_ms.load(SeqCst));
        let p = text(serde_json::json!({"t": "pong", "seq": seq}));
        tokio::spawn(async move {
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            let _ = wtx.send(p);
        });
    };
    // 先订阅再计数：测试看到计数以后才调的 `release` 一定等得到
    let hold = || {
        let mut rel = st.release.subscribe();
        st.held.fetch_add(1, SeqCst);
        async move {
            let _ = rel.changed().await;
        }
    };
    let parse = |t: &str| serde_json::from_str::<serde_json::Value>(t).unwrap_or_default();

    let Some(Ok(Message::Text(t))) = stream.next().await else { return };
    let v = parse(t.as_str());
    if v["t"] != "hello" {
        return;
    }
    let welcome = serde_json::json!({"t": "welcome", "sid": "s", "colo": st.colo, "path": st.path, "proto": 1, "last_cseq": 0});
    let _ = wtx.send(text(welcome));
    if v["kind"] == "probe" {
        while let Some(Ok(m)) = stream.next().await {
            match m {
                Message::Text(t) => {
                    let v = parse(t.as_str());
                    if v["t"] == "ping" {
                        if st.hold_probe.load(SeqCst) {
                            hold().await;
                        }
                        pong(&v["seq"]);
                    }
                }
                Message::Close(_) => {
                    st.probes_done.fetch_add(1, SeqCst);
                    return;
                }
                _ => {}
            }
        }
        return;
    }
    // 正式会话：命令只对订阅之后发的生效（踢掉旧会话不会连带踢掉之后的新会话）
    let (mut kick, mut flood, mut close) = (st.kick.subscribe(), st.flood.subscribe(), st.close.subscribe());
    let mut hold_first = st.hold_dial.load(SeqCst);
    let mut was_held = false;
    loop {
        tokio::select! {
            _ = kick.changed() => {
                let f = CloseFrame { code: CloseCode::Away, reason: "hub restart".into() };
                let _ = wtx.send(Message::Close(Some(f)));
                // 等客户端回关闭帧（或者断开）
                while let Some(Ok(m)) = stream.next().await {
                    if m.is_close() {
                        break;
                    }
                }
                return;
            }
            _ = flood.changed() => {
                let n = *flood.borrow_and_update();
                for _ in 0..n {
                    let _ = wtx.send(Message::Text(r#"{"t":"noop"}"#.into()));
                }
            }
            _ = close.changed() => return,
            m = stream.next() => {
                let Some(Ok(Message::Text(t))) = m else { return };
                let v = parse(t.as_str());
                if v["t"] != "ping" {
                    continue;
                }
                if hold_first {
                    hold_first = false;
                    was_held = true;
                    hold().await;
                } else if was_held && v.get("rtt").is_some() {
                    st.dial_ready.store(true, SeqCst);
                }
                pong(&v["seq"]);
            }
        }
    }
}

/// 拨钟：把 tokio 的钟往前拨 `d`，到点的定时器在这一步里触发、由各自的任务处理，然后接着按墙钟走。只能在
/// current_thread runtime 里用（`#[tokio::test]` 默认就是）。拨钟期间测试任务一直在让出（`yield_now`），runtime 不会因为空闲
/// 自己再往前拨；本机回环上的读写照常进行。
async fn jump(d: Duration) {
    tokio::time::pause();
    tokio::time::advance(d).await;
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
    tokio::time::resume();
}

/// 补探定时器到点时已经有一轮定期探测在跑，不另起第二轮并发探测，而是把正在跑的这一轮升级成
/// `Why::RestartFollowup`（`switch_confirm` 当 1，即使配置 `switch_confirm = 3` 也一轮切回）。
///
/// 原来靠墙钟窗口（补探 350 ms 要正好落在第一轮探测进行中的 132–548 ms 里；下一轮定期探测提前进来，连接数就是
/// 3 不是 2）。现在定期探测（90–110 s）、补探（300 s）都远在墙钟够不着的地方，按顺序拨钟触发：先拨到定期探测、等它起来并且
/// cf 那一路被压住；再拨过补探到点；最后放开 cf。切回 direct 以后下一轮定期探测又在 90 s 以后，连接数不会多出来。
#[tokio::test]
async fn running_probe_upgraded_to_restart_followup() {
    let direct = ScriptHub::start("direct", "DIRECT").await;
    let cf = ScriptHub::start("cf", "LAX").await;
    cf.pong_delay(300);
    let mut cfg = fast_conn(vec![direct.path("direct"), cf.path("cf")]);
    cfg.hb = Duration::from_secs(1000); // 只有建连时那一个心跳，拨钟时没有没回的心跳
    cfg.pong_timeout = Duration::from_secs(30);
    cfg.ping_timeout = Duration::from_secs(3000); // cf 的探测 ping 压着跨过补探到点也不超时
    cfg.probe_timeout = Duration::from_secs(6000);
    cfg.probe_pings = 1;
    cfg.switch_confirm = 3;
    cfg.reprobe = Duration::from_secs(100); // 90..=110 s 起第 1 轮定期探测
    cfg.restart_followups = vec![Duration::from_secs(300)];
    let (c, inc) = start(cfg);
    wait_for("连上 direct", Duration::from_secs(10), || up_on(&c, &inc, "direct")).await;
    direct.refuse(true);
    direct.kick();
    wait_for("退到 cf", Duration::from_secs(10), || up_on(&c, &inc, "cf")).await;
    // 起步那一轮探测的关闭帧都到了（Hub 重启后 direct 的探测被拒，不算）
    wait_for("前两轮探测收尾", Duration::from_secs(10), || direct.probes_done() == 1 && cf.probes_done() == 2).await;
    let d0 = direct.accepted();
    direct.refuse(false);
    cf.hold_probe(true);

    // 1) 拨到第 1 轮定期探测：direct 那一路探完，cf 那一路的 ping 压着，这一轮还在跑
    jump(Duration::from_secs(111)).await;
    wait_for("定期探测在跑（direct 探完、cf 压着）", Duration::from_secs(10), || direct.probes_done() == 2 && cf.held() == 1).await;
    // 2) 拨过补探到点（从连上 cf 起已经 311 s 以上）：这一轮还没完，补探不另起一轮
    jump(Duration::from_secs(200)).await;
    // 3) 放开 cf：这一轮按补探判，一轮就切回 direct
    cf.release();
    wait_for("一轮升级为补探后直接切回 direct", Duration::from_secs(10), || up_on(&c, &inc, "direct")).await;
    assert_eq!(ups(&inc), [(Why::Start, "direct".into()), (Why::HubRestart, "cf".into()), (Why::Switch, "direct".into())]);
    let probes_after_cf: Vec<_> = events(&inc)
        .into_iter()
        .skip_while(|e| !matches!(e, Event::Up { why: Why::HubRestart, .. }))
        .filter_map(|e| match e {
            Event::Probe { why, .. } => Some(why),
            _ => None,
        })
        .collect();
    assert_eq!(probes_after_cf, [Why::RestartFollowup], "正在跑的探测必须升级为 RestartFollowup，且只有这一轮");
    // 只起了 1 次探测连接 + 1 次切换建连 = 2 条连接，没有另起并发探测
    assert_eq!(direct.accepted() - d0, 2, "不该另起第二轮探测：accepted delta = {}", direct.accepted() - d0);
    assert_eq!(cf.held(), 1, "cf 上只该有这一轮的一个探测 ping 被压住");
    c.shutdown().await;
}

/// Hub 重启后第 1 轮补探切回好路，即使当时还有别的坏路未通（`all_ok == false`，`stay` 分支不会清补探），
/// 切换成功后 `rounds.dialed(true, ...)` 也必须清掉剩余补探，不再跑第 2 轮。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn switch_clears_remaining_restart_followups() {
    within(40, async {
        let mut hub = TestHub::start().await;
        let direct = Proxy::start(hub.addr).await;
        let cf = Proxy::start(hub.addr).await;
        let dead = Proxy::start(hub.addr).await;
        cf.delay(85);
        dead.refuse(true); // 始终不通，保证补探结果里 all_ok == false
        let mut cfg = fast_conn(vec![direct.path("direct"), cf.path("cf"), dead.path("dead")]);
        cfg.probe_pings = 1;
        cfg.restart_followups = vec![ms(150), ms(150)];
        let (c, inc) = start(cfg);
        wait_for("连上 direct", Duration::from_secs(10), || up_on(&c, &inc, "direct")).await;
        direct.refuse(true);
        cf.hold(true);
        hub.restart().await;
        cf.hold(false);
        wait_for("退到 cf", Duration::from_secs(10), || up_on(&c, &inc, "cf")).await;
        direct.refuse(false);
        wait_for("第 1 轮补探切回 direct", Duration::from_secs(5), || up_on(&c, &inc, "direct")).await;
        tokio::time::sleep(ms(1000)).await;
        let follow = count(&inc, |e| matches!(e, Event::Probe { why: Why::RestartFollowup, .. }));
        assert_eq!(follow, 1, "切换成功后剩余补探必须清掉，不该再跑第 2 轮：{follow}");
        c.shutdown().await;
    })
    .await;
}

/// 自己收 `Incoming`（不用 `Collector`，测试要能停下来不收）：每 20 毫秒把收到的都存进 `items` 再看条件，10 秒内不成立就失败。
async fn drain_until(
    what: &str,
    rx: &mut tokio::sync::mpsc::Receiver<Incoming>,
    items: &mut Vec<Incoming>,
    mut f: impl FnMut(&[Incoming]) -> bool,
) {
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        while let Ok(x) = rx.try_recv() {
            items.push(x);
        }
        if f(items) {
            return;
        }
        if Instant::now() > end {
            panic!("等了 10 秒还没有：{what}");
        }
        tokio::time::sleep(ms(20)).await;
    }
}

fn evs_of(items: &[Incoming]) -> impl Iterator<Item = &Event> {
    items.iter().filter_map(|i| match i {
        Incoming::Event(e) => Some(e),
        Incoming::Frame { .. } => None,
    })
}

fn ups_of(items: &[Incoming]) -> Vec<(Why, String)> {
    evs_of(items)
        .filter_map(|e| match e {
            Event::Up { why, path, .. } => Some((*why, path.clone())),
            _ => None,
        })
        .collect()
}

fn probes_of(items: &[Incoming]) -> Vec<Why> {
    evs_of(items)
        .filter_map(|e| match e {
            Event::Probe { why, .. } => Some(*why),
            _ => None,
        })
        .collect()
}

/// `up_on` 的自己收版本：当前会话在 `name` 上，并且它的 `Event::Up` 已经收进来了。
fn up_in(c: &Conn, items: &[Incoming], name: &str) -> bool {
    c.current().is_some_and(|cur| {
        cur.path.name == name && evs_of(items).any(|e| matches!(e, Event::Up { session, .. } if *session == cur.session))
    })
}

/// `name` 这条路径上的会话交上来的 welcome 帧数（每段正式会话一条）。
fn welcomes(items: &[Incoming], name: &str) -> usize {
    items
        .iter()
        .filter(|i| match i {
            Incoming::Frame { path, text, .. } => {
                path == name && serde_json::from_str::<serde_json::Value>(text).is_ok_and(|v| v["t"] == "welcome")
            }
            Incoming::Event(_) => false,
        })
        .count()
}

/// 切换建连（`dial`）已经建好时旧会话恰好断开，`serve` 的 `s.ended` 分支直接以
/// `Why::Failover` 接管新会话（不丢掉重连成 `Why::Drop`），并且接管后清掉挂着的 `restart_followups`。
///
/// 原来靠墙钟窗口（补探定时器 1300 ms，Failover 一般 600–800 ms 接管，接着睡 800 ms 再查；机器慢到 Failover 晚于
/// 1300 ms 就误挂）。现在定期探测（9–11 s）、补探（200 s）都靠拨钟触发，每一步都等到对应的信号再走：
/// 1. 退到 cf 以后拨到第 1 轮定期探测：决定切回 direct，切换建连的首个心跳被 direct 压着，这段会话的 welcome 已经交上来了；
/// 2. 不再收 `Incoming`，让 cf 灌帧把队列（1024）正好塞满；拨到第 2 轮定期探测：两路都探完（两边都收到了探测的关闭帧）以后，
///    管理循环停在 `emit(Event::Probe)` 上（建连中这一轮不判，只报事件）；
/// 3. 放开 direct，等切换建连就绪（direct 收到带 `rtt` 的心跳）；再断开 cf，等到 `send` 报 `NotConnected`（旧会话已经结束）；
/// 4. 接着收：管理循环回到 `select!` 时 `s.ended` 和 `dial` 同时就绪。`select!` 从随机的分支起轮询（8 个分支里有 2 个起点先轮到
///    `s.ended`，约 1/4）：先轮到 `dial` 是普通的 `Switch`，这次不算、重来；先轮到 `s.ended` 必须是 `Failover`（「接管切换建连」
///    被撤掉的变异下退化成断线重连 `Drop`，直接挂）；
/// 5. Failover 以后拨过补探到点（200 s），等下一轮探测出结果：不能是 `RestartFollowup`（「Failover 不清补探」的变异下补探还挂着）。
#[tokio::test]
async fn failover_takes_over_ready_switch_and_clears_followups() {
    const ATTEMPTS: usize = 60;
    for attempt in 1..=ATTEMPTS {
        let direct = ScriptHub::start("direct", "DIRECT").await;
        let cf = ScriptHub::start("cf", "LAX").await;
        cf.pong_delay(200);
        let mut cfg = fast_conn(vec![direct.path("direct"), cf.path("cf")]);
        cfg.hb = ms(100); // 切换建连就绪以后很快发下一个（带 rtt 的）心跳，direct 凭它知道建连已经完成
        cfg.pong_timeout = Duration::from_secs(30); // 拨钟 11.5 s：cf 上没回的心跳、压着的切换建连都不超时
        cfg.ping_timeout = Duration::from_secs(30);
        cfg.probe_timeout = Duration::from_secs(60);
        cfg.dial_timeout = Duration::from_secs(5);
        cfg.probe_pings = 1;
        cfg.switch_confirm = 1;
        cfg.reprobe = Duration::from_secs(10); // 9..=11 s 一轮
        cfg.restart_followups = vec![Duration::from_secs(200)];
        let (c, mut rx) = Conn::start(cfg, hello("T")).unwrap();
        let mut items = Vec::new();
        drain_until("连上 direct", &mut rx, &mut items, |it| up_in(&c, it, "direct")).await;
        direct.refuse(true);
        direct.kick();
        drain_until("退到 cf", &mut rx, &mut items, |it| up_in(&c, it, "cf")).await;
        // 起步那一轮探测的关闭帧都到了（Hub 重启后 direct 的探测被拒，不算）
        drain_until("前两轮探测收尾", &mut rx, &mut items, |_| direct.probes_done() == 1 && cf.probes_done() == 2).await;
        direct.refuse(false);
        direct.hold_dial(true);

        // 1) 第 1 轮定期探测：决定切回 direct，切换建连压在首个心跳上，它的 welcome 已经收进来
        jump(Duration::from_millis(11_500)).await;
        drain_until("切换建连压在首个心跳上", &mut rx, &mut items, |it| direct.held() == 1 && welcomes(it, "direct") == 2).await;
        assert_eq!(probes_of(&items), [Why::Start, Why::HubRestart, Why::Periodic]);

        // 2) 不再收：cf 灌帧把队列正好塞满；第 2 轮定期探测探完以后，管理循环停在 emit(Event::Probe)
        cf.flood(rx.max_capacity() - rx.len());
        wait_for("Incoming 队列塞满", Duration::from_secs(10), || rx.len() == rx.max_capacity()).await;
        jump(Duration::from_millis(11_500)).await;
        wait_for("第 2 轮定期探测探完", Duration::from_secs(10), || direct.probes_done() == 3 && cf.probes_done() == 4).await;
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }

        // 3) 放开 direct：切换建连就绪；再断开 cf，等旧会话结束
        direct.release();
        wait_for("切换建连就绪", Duration::from_secs(10), || direct.dial_ready()).await;
        cf.close();
        wait_for("cf 会话结束", Duration::from_secs(10), || match c.current() {
            Some(cur) if cur.path.name == "cf" => matches!(c.send("{}".into()), Err(SendError::NotConnected)),
            _ => true, // 已经不在 cf 上了（管理循环没停住、先切了），交给下面分类
        })
        .await;

        // 4) 接着收：s.ended 和 dial 同时就绪
        drain_until("第 3 次 Up", &mut rx, &mut items, |it| ups_of(it).len() >= 3).await;
        let u = ups_of(&items);
        assert_eq!(u[..2], [(Why::Start, "direct".into()), (Why::HubRestart, "cf".into())]);
        match &u[2] {
            (Why::Switch, p) if p == "direct" => {
                // 先轮到了 dial 分支：普通切换，这次不算
                c.shutdown().await;
                continue;
            }
            (Why::Failover, p) if p == "direct" => {}
            _ => panic!("已就绪的切换建连被丢掉重连了：{u:?}"),
        }

        // 5) 拨过补探到点，下一轮探测不能是补探
        let n0 = probes_of(&items).len();
        jump(Duration::from_secs(250)).await;
        drain_until("Failover 以后的下一轮探测", &mut rx, &mut items, |it| probes_of(it).len() > n0).await;
        let after = probes_of(&items)[n0..].to_vec();
        assert!(!after.contains(&Why::RestartFollowup), "Failover 接管新会话后没有清掉挂着的补探：{after:?}");
        eprintln!("第 {attempt} 次命中 Failover，之后的探测 {after:?}");
        c.shutdown().await;
        return;
    }
    panic!("{ATTEMPTS} 次都先轮到 dial 分支，一次都没命中 s.ended 分支的 Why::Failover");
}

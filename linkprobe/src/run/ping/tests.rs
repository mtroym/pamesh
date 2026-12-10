use std::io::Write;
use std::sync::{Arc, Mutex};

use crate::track::Tracker;

use super::*;

/// 结论的真值表：每个条件单独不满足就不通过。
#[test]
fn verdict_needs_every_condition() {
    // 普通 ping：发满（count）、至少发了一个、没有没回的、没有对不上的
    assert!(verdict(false, "count", 5, 0, 0));
    assert!(!verdict(false, "count", 5, 1, 0), "有没回的");
    assert!(!verdict(false, "count", 5, 0, 1), "有对不上的回应");
    assert!(!verdict(false, "count", 0, 0, 0), "一个都没发");
    for end in ["interrupted", "direct", "broken", "timeout"] {
        assert!(!verdict(false, end, 5, 0, 0), "{end}");
    }
    // --until-direct：只看是不是等到了直连
    assert!(verdict(true, "direct", 3, 2, 1));
    for end in ["count", "interrupted", "timeout", "broken"] {
        assert!(!verdict(true, end, 5, 0, 0), "{end}");
    }
}

/// 把 JSONL 收进内存的 `Out`。
#[derive(Clone, Default)]
struct Mem(Arc<Mutex<Vec<u8>>>);

impl Write for Mem {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn mem_out() -> (Out, Mem) {
    let m = Mem::default();
    (Out(Arc::new(Mutex::new(Box::new(m.clone())))), m)
}

fn rows(m: &Mem) -> Vec<Value> {
    String::from_utf8(m.0.lock().unwrap().clone()).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
}

#[test]
fn frame_round_trip_and_corruption() {
    for seq in [1u64, 2, 255, u64::MAX] {
        assert_eq!(parse_frame(&frame(seq)), Some(seq));
    }
    // 序号、校验位里任何一位翻转都认得出来
    for bit in 0..FRAME * 8 {
        let mut f = frame(7);
        f[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(parse_frame(&f), None, "翻转第 {bit} 位");
    }
}

/// 每个回显一行：往返时间从写之前算起，路由是**发出时**记的那个（不是收到时的）；按序号对上，对不上记 `bad`。
#[test]
fn tally_rtt_and_route_at_send_time() {
    let (out, mem) = mem_out();
    let mut t = Tally::new("lp-a", "lp-b", out);
    let t0 = Instant::now();
    let ms = Duration::from_millis;
    t.on_sent(1, t0, Some(RouteKind::Relay));
    t.on_sent(2, t0 + ms(100), Some(RouteKind::Quic));
    t.on_sent(3, t0 + ms(200), None);
    // 第 2 个的回显比第 1 个回得快，但流是有序的：先回来的是第 1 个
    t.on_reply(Some(1), t0 + ms(40));
    t.on_reply(Some(2), t0 + ms(105));
    // 第 3 个回来的帧内容不对
    t.on_reply(None, t0 + ms(230));
    assert_eq!((t.sent, t.recv, t.bad, t.pending.len()), (3, 2, 1, 0));
    assert_eq!(t.rtts, vec![40.0, 5.0]);
    assert_eq!(t.by_route.iter().map(|(k, v)| (*k, *v)).collect::<Vec<_>>(), vec![("-", 1), ("quic", 1), ("relay", 1)]);
    let r = rows(&mem);
    assert_eq!(r.len(), 3, "{r:?}");
    assert_eq!((r[0]["seq"].as_u64(), r[0]["route"].as_str(), r[0]["rtt_ms"].as_f64()), (Some(1), Some("relay"), Some(40.0)));
    assert_eq!((r[1]["seq"].as_u64(), r[1]["route"].as_str(), r[1]["rtt_ms"].as_f64()), (Some(2), Some("quic"), Some(5.0)));
    assert_eq!((r[2]["seq"].as_u64(), r[2]["route"].as_str(), r[2]["bad"].as_bool()), (Some(3), None, Some(true)));
    assert!(r[2]["rtt_ms"].is_null(), "{}", r[2]);
    // 没有在等的回显却收到了帧
    t.on_reply(Some(9), t0 + ms(300));
    assert_eq!(t.bad, 2);
}

/// 等了 3 秒还没回的报一次（只报一次），回来了再补一行带 `late` 的。
#[test]
fn late_is_reported_once_then_reply_is_marked() {
    let (out, mem) = mem_out();
    let mut t = Tally::new("lp-a", "lp-b", out);
    let t0 = Instant::now();
    t.on_sent(1, t0, Some(RouteKind::Relay));
    t.check_late(t0 + Duration::from_millis(2_900));
    assert_eq!(rows(&mem).len(), 0, "还没到 3 秒");
    t.check_late(t0 + Duration::from_millis(3_100));
    t.check_late(t0 + Duration::from_millis(4_000));
    assert_eq!((t.late, rows(&mem).len()), (1, 1), "只报一次");
    t.on_reply(Some(1), t0 + Duration::from_millis(5_000));
    let r = rows(&mem);
    assert_eq!(r.len(), 2);
    assert!(r[0]["rtt_ms"].is_null() && r[0]["late"] == true, "{}", r[0]);
    assert_eq!((r[1]["rtt_ms"].as_f64(), r[1]["late"].as_bool()), (Some(5_000.0), Some(true)));
}

/// 写方向和读方向对着一个假的回显对端：按序发 5 个、按序回 5 个；对端把帧弄坏时，读方向报的序号是 `None`。
#[tokio::test]
async fn writer_and_reader_over_a_stream() {
    for corrupt in [false, true] {
        let (a, mut b) = tokio::io::duplex(1 << 12);
        tokio::spawn(async move {
            let mut buf = [0u8; FRAME];
            let mut n = 0;
            while b.read_exact(&mut buf).await.is_ok() {
                n += 1;
                if corrupt && n == 3 {
                    buf[15] ^= 0x01;
                }
                if b.write_all(&buf).await.is_err() {
                    return;
                }
            }
            let _ = b.shutdown().await;
        });
        let (rd, wr) = tokio::io::split(a);
        let (tx, mut rx) = unbounded_channel();
        let halt = CancellationToken::new();
        let route = || Some(RouteKind::Quic);
        tokio::spawn(writer(wr, route, Duration::from_millis(5), 5, tx.clone(), halt));
        tokio::spawn(reader(rd, tx));
        let (mut sent, mut replies, mut w_done, mut r_done) = (Vec::new(), Vec::new(), false, false);
        while !(w_done && r_done) {
            match tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.expect("5 秒没有新事件").expect("通道不该先关")
            {
                Ev::Sent { seq, route, .. } => sent.push((seq, route)),
                Ev::Reply { seq, .. } => replies.push(seq),
                Ev::WriterDone(r) => {
                    assert_eq!(r, Ok(()));
                    w_done = true;
                }
                Ev::ReaderDone(r) => {
                    assert_eq!(r, Ok(()), "对端关了写方向，读到 EOF 是正常结束");
                    r_done = true;
                }
            }
        }
        assert_eq!(sent, (1..=5).map(|s| (s, Some(RouteKind::Quic))).collect::<Vec<_>>());
        let want: Vec<Option<u64>> = (1..=5).map(|s| if corrupt && s == 3 { None } else { Some(s) }).collect();
        assert_eq!(replies, want, "corrupt={corrupt}");
    }
}

/// `--interval` 下限 1ms（`1ns`、`999us` 都应在连 Hub 之前直接报错，点名 `--interval`）。
#[tokio::test]
async fn sub_millisecond_interval_is_rejected() {
    let o = NodeOpts::new(
        std::path::PathBuf::from("/nonexistent"),
        "lp-a",
        crate::HubOpts { paths: Vec::new(), token: pa_client::Token::new("0123456789abcdef"), hub_id: None },
        Out::none(),
    );
    for d in [Duration::ZERO, Duration::from_nanos(1), Duration::from_micros(999)] {
        let e = ping(o.clone(), PingOpts { interval: d, ..PingOpts::new("lp-b") }, CancellationToken::new())
            .await
            .expect_err("小于 1ms 应报错");
        assert!(e.contains("--interval"), "{d:?}: {e}");
    }
}

/// `--until-direct` 在 `timeout`、`count`、`interrupted` 等非 `direct` 结局时，
/// 即使 `direct` 参数非空，屏幕上也绝不能同时打出「换上了直连」和「没通过」。
#[test]
fn non_direct_end_never_claims_switched_to_direct() {
    let p = PingOpts { until_direct: true, count: 0, ..PingOpts::new("lp-b") };
    for end in ["timeout", "count", "interrupted", "broken"] {
        let s = json!({
            "ev": "summary", "mode": "ping", "peer": "lp-b", "end": end,
            "until_direct": true, "run_s": 3.0, "sent": 10, "recv": 10, "unanswered": 0, "late": 0, "bad": 0,
            "rtt_ms": {"min": 10.0, "avg": 10.0, "p50": 10.0, "p90": 10.0, "p99": 10.0, "max": 10.0},
            "routes": {"relay": 10}, "direct_after_ms": null, "err": null, "sessions": [], "ok": false,
        });
        let mut buf = Vec::new();
        print_ping_to(&mut buf, &p, &s, Some(Duration::from_millis(50)));
        let txt = String::from_utf8(buf).unwrap();
        assert!(!txt.contains("换上了直连") && txt.contains(&format!("没换上直连（{end}）")), "end={end} 时输出矛盾：{txt}");
    }
}

/// 直接跑 `drive_ping` 的真实 `tokio::select!` 循环，验证：
/// 1) 最后一次 100ms 采样后、`deadline` 前刚换上直连：走到 `deadline` 分支补采后判 `"direct"`（把 deadline 分支改回 `break "timeout"` 必挂）；
/// 2) `--until-direct --count 2`，最后一次 100ms 采样后、`count` 发满收完前刚换上直连：退出前补采判 `"direct"`，
///    而不是判 `"count"`（没通过）却又在 stdout 打出「换上了直连」；
/// 3) `--until-direct --count 2`，`count` 收完时仍是 Relay（哪怕退出循环后才变 Quic）：判 `"count"`（没通过），stdout 打「没换上直连（count）」。
#[tokio::test(start_paused = true)]
async fn drive_ping_catches_last_window_direct_on_deadline_and_count() {
    use pa_link::{Role, RouteSnapshot, SessId, SessSnapshot, SwitchCounts};
    use std::sync::atomic::{AtomicU8, Ordering};

    struct FakeEnv {
        out: Out,
        tracker: Tracker,
        /// 0 = Relay, 1 = Quic, 2 = 下一次 sample_once 后才变 Quic（模拟退出循环后才切）
        state: Arc<AtomicU8>,
    }
    impl FakeEnv {
        fn new(state: Arc<AtomicU8>) -> Self {
            let t0 = Instant::now();
            let out = Out::none();
            let mut tracker = Tracker::new("lp-a", t0);
            tracker.sample(vec![Self::snap(RouteKind::Relay, 1, 0)], t0, &out);
            Self { out, tracker, state }
        }
        fn snap(kind: RouteKind, id: u64, better: u64) -> SessSnapshot {
            SessSnapshot {
                id: SessId([5; 16]),
                role: Role::Initiator,
                peer: "lp-b".into(),
                send_route: Some(kind),
                routes: vec![RouteSnapshot {
                    id,
                    kind,
                    live: true,
                    send: true,
                    suspect: false,
                    srtt: None,
                    rtt_idle: None,
                    peer_addr: None,
                }],
                switches: SwitchCounts { dead: 1, better, ..Default::default() },
                rewritten: 0,
                delivered: 0,
            }
        }
        fn cur_snaps(&self) -> Vec<SessSnapshot> {
            match self.state.load(Ordering::SeqCst) {
                1 => vec![Self::snap(RouteKind::Quic, 2, 1)],
                2 => {
                    self.state.store(1, Ordering::SeqCst);
                    vec![Self::snap(RouteKind::Relay, 1, 0)]
                }
                _ => vec![Self::snap(RouteKind::Relay, 1, 0)],
            }
        }
    }
    impl PingEnv for FakeEnv {
        fn cid(&self) -> &str {
            "lp-a"
        }
        fn out(&self) -> &Out {
            &self.out
        }
        fn on_sample_tick(&mut self) {
            self.tracker.sample(self.cur_snaps(), Instant::now(), &self.out);
        }
        fn sample_once(&mut self) {
            self.tracker.sample(self.cur_snaps(), Instant::now(), &self.out);
        }
        fn direct_after(&self, peer: &str) -> Option<Duration> {
            self.tracker.direct_after(peer)
        }
        fn summary(&self) -> Value {
            self.tracker.summary()
        }
    }

    fn echo_pair() -> (tokio::io::ReadHalf<tokio::io::DuplexStream>, tokio::io::WriteHalf<tokio::io::DuplexStream>) {
        let (a, mut b) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let mut buf = [0u8; FRAME];
            while b.read_exact(&mut buf).await.is_ok() {
                if b.write_all(&buf).await.is_err() {
                    break;
                }
            }
        });
        tokio::io::split(a)
    }

    // 1) 0ms tick 时是 Relay，15ms 切成 Quic，40ms 到 deadline（早于 100ms 的下一次 tick）
    let state = Arc::new(AtomicU8::new(0));
    let st_bg = state.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(15)).await;
        st_bg.store(1, Ordering::SeqCst);
    });
    let mut env = FakeEnv::new(state.clone());
    let (rd, wr) = echo_pair();
    let stdout = Mem::default();
    let p = PingOpts {
        until_direct: true,
        count: 0,
        interval: Duration::from_millis(20),
        timeout: Duration::from_millis(40),
        ..PingOpts::new("lp-b")
    };
    let r = drive_ping(&mut env, rd, wr, || Some(RouteKind::Relay), &p, &CancellationToken::new(), Box::new(stdout.clone())).await.unwrap();
    assert!(r.ok && r.summary["end"] == "direct", "deadline 分支补采后应判 direct：{:#}", r.summary);
    let txt = String::from_utf8(stdout.0.lock().unwrap().clone()).unwrap();
    assert!(txt.contains("direct after"), "{txt}");

    // 2) --until-direct --count 2，第 2 个回显收完前已经切成 Quic（但还没到 100ms tick）
    let state2 = Arc::new(AtomicU8::new(0));
    let st2_bg = state2.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(5)).await;
        st2_bg.store(1, Ordering::SeqCst);
    });
    let mut env2 = FakeEnv::new(state2);
    let (rd2, wr2) = echo_pair();
    let stdout2 = Mem::default();
    let p2 = PingOpts {
        until_direct: true,
        count: 2,
        interval: Duration::from_millis(15),
        timeout: Duration::from_secs(5),
        ..PingOpts::new("lp-b")
    };
    let r2 = drive_ping(&mut env2, rd2, wr2, || Some(RouteKind::Relay), &p2, &CancellationToken::new(), Box::new(stdout2.clone()))
        .await
        .unwrap();
    let txt2 = String::from_utf8(stdout2.0.lock().unwrap().clone()).unwrap();
    assert!(r2.ok && r2.summary["end"] == "direct", "count 退出前补采发现已直连应判 direct：{:#}\nstdout:\n{txt2}", r2.summary);
    assert!(txt2.contains("direct after") && !txt2.contains("没换上直连"), "{txt2}");

    // 3) --until-direct --count 2，count 收完那一刻还是 Relay（state=2：收完补采那次返回 Relay，若收尾再多采一次才会变 Quic）
    let state3 = Arc::new(AtomicU8::new(0));
    let st3_bg = state3.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(5)).await;
        st3_bg.store(2, Ordering::SeqCst);
    });
    let mut env3 = FakeEnv::new(state3);
    let (rd3, wr3) = echo_pair();
    let stdout3 = Mem::default();
    let r3 = drive_ping(&mut env3, rd3, wr3, || Some(RouteKind::Relay), &p2, &CancellationToken::new(), Box::new(stdout3.clone()))
        .await
        .unwrap();
    let txt3 = String::from_utf8(stdout3.0.lock().unwrap().clone()).unwrap();
    assert!(!r3.ok && r3.summary["end"] == "count", "count 收完时未直连应判 count 没通过：{:#}", r3.summary);
    assert!(!txt3.contains("换上了直连") && txt3.contains("没换上直连（count）"), "不能同时报换上直连和没通过：{txt3}");
}

/// stdout 被关（如 `ping … | head -3` 产生 `BrokenPipe`）时，逐行回显、超时提示和最终汇总都不能 panic，
/// `--out` 的 JSONL 仍正常记录。
#[test]
fn broken_stdout_pipe_does_not_panic() {
    struct PipeClosed;
    impl Write for PipeClosed {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }
    }
    let (out, mem) = mem_out();
    let mut t = Tally::with_stdout("lp-a", "lp-b", out, Box::new(PipeClosed));
    let t0 = Instant::now();
    t.on_sent(1, t0, Some(RouteKind::Relay));
    t.check_late(t0 + Duration::from_secs(4));
    t.on_reply(Some(1), t0 + Duration::from_secs(4));
    t.on_sent(2, t0, Some(RouteKind::Quic));
    t.on_reply(None, t0 + Duration::from_millis(5));
    t.on_reply(Some(99), t0 + Duration::from_millis(6));
    assert_eq!(rows(&mem).len(), 3, "stdout 断了不影响 JSONL 落盘");

    let p = PingOpts::new("lp-b");
    let s = json!({
        "ev": "summary", "mode": "ping", "peer": "lp-b", "end": "count",
        "until_direct": false, "run_s": 1.0, "sent": 1, "recv": 1, "unanswered": 0, "late": 0, "bad": 0,
        "rtt_ms": {"min": 5.0, "avg": 5.0, "p50": 5.0, "p90": 5.0, "p99": 5.0, "max": 5.0},
        "routes": {"relay": 1}, "direct_after_ms": null, "err": null, "sessions": [], "ok": true,
    });
    print_ping_to(&mut PipeClosed, &p, &s, None);
}

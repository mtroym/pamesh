//! `udpcheck` 对着假的 STUN 服务器（本机回环上的 UDP 套接字，用 `pa_link::stun` 编解码，不碰任何真网络、不起 Hub）：
//! 丢包数、往返时间、抖动、`srflx` 是不是量得对，发的请求有多大，服务器不回 / 回垃圾 / 回错误时的账，中途 Ctrl-C，参数检查。
//!
//! 假服务器是回环 IPv4（`127.0.0.1`），客户端是 `[::]:0` 双栈套接字、IPv4 走 IPv4-mapped，和真网络上的走法一样。pa-hub 的
//! `embed` 不带 STUN（`stun_listen` 写死是空的），所以这里不用真 pa-hub。

#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use linkprobe::{MAX_DURATION, MAX_TIMEOUT, Out, UdpCheckOpts, UdpCheckResult, udpcheck};
use pa_link::stun::{self, attr};
use serde_json::Value;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// 假服务器收到请求以后怎么办。按它收到的第几个请求（从 0 数）决定。
#[derive(Clone, Copy)]
enum Mode {
    /// 都回，`srflx` 是它看到的来源
    Normal,
    /// 每 `n` 个丢最后一个（第 `n-1`、`2n-1`…个），其余照常回
    DropEvery(u32),
    /// 一个都不回
    Silent,
    /// 回的不是 STUN
    Junk,
    /// 回 STUN 错误响应（420）
    ErrorResp,
    /// 回成功，但报的端口在 40000 和 40001 之间来回变
    PortWalk,
}

struct Fake {
    addr: SocketAddr,
    /// 收到的每个请求的字节数
    lens: Arc<Mutex<Vec<usize>>>,
    /// 收到的每个请求的时刻
    at: Arc<Mutex<Vec<std::time::Instant>>>,
    task: JoinHandle<()>,
}

impl Drop for Fake {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Fake {
    /// `delay`：回应前等多久（固定的，所以往返时间下限是确定的）。
    async fn start(mode: Mode, delay: Duration) -> Fake {
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = sock.local_addr().unwrap();
        let lens = Arc::new(Mutex::new(Vec::new()));
        let l = lens.clone();
        let at = Arc::new(Mutex::new(Vec::new()));
        let a = at.clone();
        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            let mut n = 0u32;
            while let Ok((len, from)) = sock.recv_from(&mut buf).await {
                let Ok(txid) = stun::parse_binding_request(&buf[..len]) else { continue };
                l.lock().unwrap().push(len);
                a.lock().unwrap().push(std::time::Instant::now());
                let i = n;
                n += 1;
                let reply = match mode {
                    Mode::Normal => stun::binding_success(&txid, from, None, true),
                    Mode::DropEvery(k) if i % k == k - 1 => continue,
                    Mode::DropEvery(_) => stun::binding_success(&txid, from, None, true),
                    Mode::Silent => continue,
                    Mode::Junk => b"this is not a stun message".to_vec(),
                    Mode::ErrorResp => {
                        stun::encode(stun::BINDING_ERROR, &txid, &[(attr::ERROR_CODE, &[0, 0, 4, 20, b'n', b'o', b'p', b'e'])], false)
                    }
                    Mode::PortWalk => stun::binding_success(&txid, SocketAddr::new(from.ip(), 40_000 + (i % 2) as u16), None, true),
                };
                let s = sock.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let _ = s.send_to(&reply, from).await;
                });
            }
        });
        Fake { addr, lens, at, task }
    }

    fn lens(&self) -> Vec<usize> {
        self.lens.lock().unwrap().clone()
    }

    /// 相邻两个请求到达的间隔（毫秒）。
    fn gaps_ms(&self) -> Vec<f64> {
        let at = self.at.lock().unwrap();
        at.windows(2).map(|w| w[1].duration_since(w[0]).as_secs_f64() * 1000.0).collect()
    }

    /// 第一个到最后一个请求的跨度（毫秒）。
    fn span_ms(&self) -> f64 {
        let at = self.at.lock().unwrap();
        at.last().zip(at.first()).map_or(0.0, |(l, f)| l.duration_since(*f).as_secs_f64() * 1000.0)
    }
}

struct Tmp(PathBuf);

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tmp() -> Tmp {
    let t = Tmp(std::env::temp_dir().join(format!("linkprobe-udpcheck-{}", hex::encode(rand::random::<[u8; 6]>()))));
    std::fs::create_dir_all(&t.0).unwrap();
    t
}

fn opts(servers: &[&Fake], rate: u32, secs: u64, out: Out) -> UdpCheckOpts {
    UdpCheckOpts {
        rate,
        duration: Duration::from_secs(secs),
        timeout: Duration::from_millis(300),
        ..UdpCheckOpts::new(servers.iter().map(|f| f.addr).collect(), out)
    }
}

async fn run(o: UdpCheckOpts) -> UdpCheckResult {
    tokio::time::timeout(Duration::from_secs(60), udpcheck(o, CancellationToken::new())).await.expect("udpcheck 超过 60 秒").unwrap()
}

fn server<'a>(r: &'a UdpCheckResult, f: &Fake) -> &'a Value {
    let name = f.addr.to_string();
    r.summary["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["server"] == name.as_str())
        .unwrap_or_else(|| panic!("汇总里没有 {name}：{:#}", r.summary))
}

/// 客户端本地的端口（汇总里的 `udp` 是 `[::]:端口`）。
fn local_port(r: &UdpCheckResult) -> u16 {
    r.summary["udp"].as_str().unwrap().parse::<SocketAddr>().unwrap().port()
}

/// 丢包、往返时间、抖动、srflx：一个服务器都回（固定等 20 毫秒），一个每 4 个丢 1 个（40 个里丢 10 个，正好 25%）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn measures_loss_rtt_jitter_and_srflx() {
    let t = tmp();
    let (good, lossy) = (Fake::start(Mode::Normal, Duration::from_millis(20)).await, Fake::start(Mode::DropEvery(4), Duration::ZERO).await);
    let out_path = t.0.join("u.jsonl");
    let r = run(opts(&[&good, &lossy], 20, 2, Out::append(&out_path).unwrap())).await;
    let s = &r.summary;
    assert!(r.ok, "{s:#}");
    assert_eq!(
        (s["end"].as_str(), s["rounds"].as_u64(), s["rounds_done"].as_u64(), s["stray"].as_u64()),
        (Some("duration"), Some(40), Some(40), Some(0))
    );

    let g = server(&r, &good);
    assert_eq!(
        (g["sent"].as_u64(), g["recv"].as_u64(), g["lost"].as_u64(), g["loss_pct"].as_f64()),
        (Some(40), Some(40), Some(0), Some(0.0)),
        "{g}"
    );
    let min = g["rtt_ms"]["min"].as_f64().unwrap();
    assert!(min >= 19.0, "服务器固定等 20 毫秒才回：{g}");
    assert!(g["rtt_ms"]["max"].as_f64().unwrap() < 1000.0 && g["jitter_ms"].as_f64().unwrap() < 200.0, "{g}");
    // 服务器看到的来源就是客户端的 IPv4 回环地址加本地端口（IPv4-mapped 的目的地，服务器那边看到的是 IPv4）
    assert_eq!(g["srflx"], serde_json::json!([format!("127.0.0.1:{}", local_port(&r))]), "{g}");
    assert_eq!(
        (g["srflx_ip_changed"].as_bool(), g["srflx_port_changed"].as_bool(), g["srflx_changes"].as_u64()),
        (Some(false), Some(false), Some(0))
    );

    let l = server(&r, &lossy);
    assert_eq!(
        (l["sent"].as_u64(), l["recv"].as_u64(), l["lost"].as_u64(), l["loss_pct"].as_f64()),
        (Some(40), Some(30), Some(10), Some(25.0)),
        "{l}"
    );
    assert_eq!((l["send_err"].as_u64(), l["err_resp"].as_u64()), (Some(0), Some(0)));
    assert!(l["jitter_ms"].is_number() && l["rtt_ms"]["p50"].is_number(), "{l}");

    // 服务器那边也确实收到了每一个（丢包是它故意丢的，不是路上丢的）
    assert_eq!((good.lens().len(), lossy.lens().len()), (40, 40));

    // JSONL：start、每秒的 tick、最后是汇总
    let lines: Vec<Value> = std::fs::read_to_string(&out_path).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!((lines[0]["ev"].as_str(), lines[0]["mode"].as_str()), (Some("start"), Some("udpcheck")));
    let ticks: Vec<&Value> = lines.iter().filter(|l| l["ev"] == "tick").collect();
    assert!(!ticks.is_empty(), "2 秒以上应该至少有一行 tick");
    assert_eq!(ticks[0]["servers"].as_array().unwrap().len(), 2);
    let last = lines.last().unwrap();
    assert_eq!((last["ev"].as_str(), last["ok"].as_bool()), (Some("summary"), Some(true)));
}

/// `--size`：服务器收到的每个请求恰好是这么多字节（默认是 20），而且 pa-link 的解析认得（假服务器就是用它解析的，认不得就不回）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sends_requests_of_the_asked_size() {
    for size in [20usize, 24, 100, 548] {
        let f = Fake::start(Mode::Normal, Duration::ZERO).await;
        let r = run(UdpCheckOpts { size, ..opts(&[&f], 20, 1, Out::none()) }).await;
        assert!(r.ok, "size={size}：{:#}", r.summary);
        assert_eq!(f.lens(), vec![size; 20], "size={size}");
        assert_eq!(server(&r, &f)["recv"], 20, "size={size}");
    }
}

/// 服务器不回、回垃圾、回错误响应：各自的账，整次没通过；回得好的那个照常。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_junk_and_error_servers_are_counted_and_fail_the_run() {
    let (silent, junk, err, good) = (
        Fake::start(Mode::Silent, Duration::ZERO).await,
        Fake::start(Mode::Junk, Duration::ZERO).await,
        Fake::start(Mode::ErrorResp, Duration::ZERO).await,
        Fake::start(Mode::Normal, Duration::ZERO).await,
    );
    let r = run(opts(&[&silent, &junk, &err, &good], 10, 1, Out::none())).await;
    assert!(!r.ok, "有服务器一个回应都没收到，整次不能报通过：{:#}", r.summary);
    for f in [&silent, &junk, &err] {
        let s = server(&r, f);
        assert_eq!((s["sent"].as_u64(), s["recv"].as_u64(), s["loss_pct"].as_f64()), (Some(10), Some(0), Some(100.0)), "{s}");
        assert!(s["rtt_ms"].is_null() && s["jitter_ms"].is_null() && s["srflx"].as_array().unwrap().is_empty(), "{s}");
    }
    assert_eq!(server(&r, &err)["err_resp"], 10);
    assert_eq!(server(&r, &silent)["err_resp"], 0);
    // 垃圾包不是我们在等的回应：算进 stray，不算收到
    assert_eq!(r.summary["stray"], 10, "{:#}", r.summary);
    let g = server(&r, &good);
    assert_eq!((g["recv"].as_u64(), g["loss_pct"].as_f64()), (Some(10), Some(0.0)), "{g}");
}

/// 同一个服务器报的 `srflx` 端口一直在变：记下来（出现过的、相邻回应变了几次），IP 没变不能报 IP 变了。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn srflx_port_change_is_reported() {
    let f = Fake::start(Mode::PortWalk, Duration::ZERO).await;
    let r = run(opts(&[&f], 10, 1, Out::none())).await;
    assert!(r.ok, "{:#}", r.summary);
    let s = server(&r, &f);
    assert_eq!(s["srflx"], serde_json::json!(["127.0.0.1:40000", "127.0.0.1:40001"]), "{s}");
    assert_eq!(
        (s["srflx_ip_changed"].as_bool(), s["srflx_port_changed"].as_bool(), s["srflx_changes"].as_u64()),
        (Some(false), Some(true), Some(9)),
        "{s}"
    );
}

/// 发送就失败（目的端口 0，Linux 上 `sendto` 当场 EINVAL）：算丢包，记 `send_err` 和原因，不用干等 `timeout`。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_failures_count_as_loss() {
    let dead = Fake::start(Mode::Silent, Duration::ZERO).await;
    let o = UdpCheckOpts {
        servers: vec!["127.0.0.1:0".parse().unwrap()],
        timeout: Duration::from_secs(30),
        ..opts(&[&dead], 10, 1, Out::none())
    };
    let r = run(o).await;
    assert!(!r.ok);
    let s = &r.summary["servers"][0];
    assert_eq!(
        (s["sent"].as_u64(), s["recv"].as_u64(), s["send_err"].as_u64(), s["loss_pct"].as_f64()),
        (Some(10), Some(0), Some(10), Some(100.0)),
        "{s}"
    );
    assert!(s["send_err_last"].as_str().is_some_and(|e| !e.is_empty()), "{s}");
    assert!(r.summary["run_s"].as_f64().unwrap() < 10.0, "每个请求都有了结果，不该再等 30 秒的 timeout：{}", r.summary["run_s"]);
}

/// 跑到一半 Ctrl-C：只统计到那一刻，照样收尾写汇总，但结论是没通过（和 `probe` 同一个规矩）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interrupted_run_is_not_ok() {
    let f = Fake::start(Mode::Normal, Duration::ZERO).await;
    let stop = CancellationToken::new();
    let s2 = stop.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(700)).await;
        s2.cancel();
    });
    let o = opts(&[&f], 10, 30, Out::none());
    let r = tokio::time::timeout(Duration::from_secs(30), udpcheck(o, stop)).await.expect("Ctrl-C 以后没有收尾").unwrap();
    let s = &r.summary;
    assert_eq!(s["end"], "interrupted");
    assert!(!r.ok, "{s:#}");
    assert!(s["run_s"].as_f64().unwrap() < 10.0 && s["rounds_done"].as_u64().unwrap() < 300, "{s:#}");
    assert!(server(&r, &f)["recv"].as_u64().unwrap() >= 3, "中断之前回来的照样算：{s:#}");
}

/// 参数不对直接报错（不发一个包）。
#[tokio::test]
async fn bad_arguments_are_rejected() {
    let f = Fake::start(Mode::Normal, Duration::ZERO).await;
    let base = || opts(&[&f], 10, 1, Out::none());
    let cases: Vec<(&str, UdpCheckOpts)> = vec![
        ("没有服务器", UdpCheckOpts { servers: Vec::new(), ..base() }),
        ("速率 0", UdpCheckOpts { rate: 0, ..base() }),
        ("速率太大", UdpCheckOpts { rate: 201, ..base() }),
        ("时长 0", UdpCheckOpts { duration: Duration::ZERO, ..base() }),
        ("时长超过上限", UdpCheckOpts { duration: MAX_DURATION + Duration::from_secs(1), ..base() }),
        ("时长是天文数字", UdpCheckOpts { duration: Duration::from_secs(1_000_000_000), ..base() }),
        ("判丢窗口 0", UdpCheckOpts { timeout: Duration::ZERO, ..base() }),
        ("判丢窗口超过上限", UdpCheckOpts { timeout: MAX_TIMEOUT + Duration::from_secs(1), ..base() }),
        ("大小不是 4 的倍数", UdpCheckOpts { size: 21, ..base() }),
        ("大小超过 548", UdpCheckOpts { size: 552, ..base() }),
        ("大小在头和 24 之间", UdpCheckOpts { size: 22, ..base() }),
        ("白名单含通配符", UdpCheckOpts { corp_if_allowlist: vec!["utun*".to_owned()], ..base() }),
    ];
    for (why, o) in cases {
        let r = tokio::time::timeout(Duration::from_secs(5), udpcheck(o, CancellationToken::new())).await;
        let e = r.unwrap_or_else(|_| panic!("{why}：没有直接报错，开始发包了")).expect_err(why);
        assert!(!e.is_empty(), "{why}");
    }
    assert!(f.lens().is_empty(), "参数检查没过，不该发出任何包");
}

/// 时长的上限：天文数字的 `--duration` 直接报错、错误里点名 `--duration`（以前按 `rate × duration` 预分配，`31y` 会
/// 把进程撑到 SIGABRT）；上限本身是允许的，而且不按时长预分配（开着上限跑一下、马上中断，几百毫秒内收尾，轮数按 rate × 3600 算）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn duration_is_capped_and_not_preallocated() {
    let f = Fake::start(Mode::Normal, Duration::ZERO).await;
    for d in [Duration::from_secs(1_000_000_000), MAX_DURATION + Duration::from_secs(1), Duration::from_secs(u64::MAX / 1_000_000_000)] {
        let o = UdpCheckOpts { duration: d, ..opts(&[&f], 200, 1, Out::none()) };
        let e = tokio::time::timeout(Duration::from_secs(5), udpcheck(o, CancellationToken::new()))
            .await
            .unwrap_or_else(|_| panic!("{d:?} 的 --duration 没有直接报错，开始发包了"))
            .unwrap_err();
        assert!(e.contains("--duration"), "{d:?}：{e}");
    }
    assert!(f.lens().is_empty(), "参数不对，不该发出任何包");
    let stop = CancellationToken::new();
    let s2 = stop.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        s2.cancel();
    });
    let o = UdpCheckOpts { duration: MAX_DURATION, ..opts(&[&f], 200, 1, Out::none()) };
    let r = tokio::time::timeout(Duration::from_secs(30), udpcheck(o, stop)).await.expect("开着上限跑，Ctrl-C 以后没有收尾").unwrap();
    assert_eq!((r.summary["end"].as_str(), r.summary["rounds"].as_u64()), (Some("interrupted"), Some(200 * 3600)), "{:#}", r.summary);
    assert!(r.summary["rounds_done"].as_u64().unwrap() < 200 * 3600 / 10, "{:#}", r.summary);
}

/// 发包的节奏：每秒 20 个就是每 50 毫秒一个（发送间隔写成一半，丢包率照样量得出来，只有看服务器收到的节奏才抓得到）。
/// 看相邻间隔的中位数和第一个到最后一个的跨度，不看最小值：机器忙的时候个别间隔会被挤成一团。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sends_at_the_asked_pace() {
    let f = Fake::start(Mode::Normal, Duration::ZERO).await;
    let o = UdpCheckOpts { duration: Duration::from_millis(1500), ..opts(&[&f], 20, 1, Out::none()) };
    let r = run(o).await;
    assert_eq!(server(&r, &f)["sent"], 30, "{:#}", r.summary);
    let mut g = f.gaps_ms();
    assert_eq!(g.len(), 29);
    g.sort_by(f64::total_cmp);
    let median = g[g.len() / 2];
    assert!((40.0..70.0).contains(&median), "每秒 20 个，相邻间隔该是 50 毫秒上下，实际中位数 {median}：{g:?}");
    assert!(f.span_ms() >= 1100.0, "30 个请求该铺开 1.45 秒，实际 {} 毫秒", f.span_ms());
}

/// 判丢窗口对每个请求一个样（以前前后的请求按不同的规则判，同样慢 1 秒能算出「35% 对 0%」）：服务器每个都回，只是慢 1 秒。窗口 300 毫秒：全都算丢（不管是
/// 前面的还是后面的请求）、没有往返时间、记成 `late`；窗口 2 秒：一个不丢、往返时间 1 秒上下。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_replies_are_lost_by_the_same_rule_wherever_they_were_sent() {
    let f = Fake::start(Mode::Normal, Duration::from_secs(1)).await;
    let r = run(UdpCheckOpts { timeout: Duration::from_millis(300), ..opts(&[&f], 10, 2, Out::none()) }).await;
    let s = server(&r, &f);
    assert_eq!(
        (s["sent"].as_u64(), s["recv"].as_u64(), s["lost"].as_u64(), s["loss_pct"].as_f64()),
        (Some(20), Some(0), Some(20), Some(100.0)),
        "{s}"
    );
    assert!(
        s["late"].as_u64().unwrap() > 0 && s["rtt_ms"].is_null() && s["srflx"].as_array().unwrap().is_empty(),
        "晚到的不进往返时间和 srflx：{s}"
    );
    assert!(!r.ok, "一个在窗口内的回应都没有：{:#}", r.summary);
    assert_eq!(r.summary["timeout_s"].as_f64(), Some(0.3));
    // 发完以后只多等一个窗口（300 毫秒），不是等到最后一个回应都回来：用时 2 秒多一点
    assert!(r.summary["run_s"].as_f64().unwrap() < 4.0, "{:#}", r.summary);

    let r = run(UdpCheckOpts { timeout: Duration::from_secs(2), ..opts(&[&f], 10, 2, Out::none()) }).await;
    let s = server(&r, &f);
    assert_eq!(
        (s["sent"].as_u64(), s["recv"].as_u64(), s["late"].as_u64(), s["loss_pct"].as_f64()),
        (Some(20), Some(20), Some(0), Some(0.0)),
        "{s}"
    );
    assert!(s["rtt_ms"]["min"].as_f64().unwrap() >= 990.0, "{s}");
    assert!(r.ok, "{:#}", r.summary);
}

/// 每秒 tick 的丢包率不把还在窗口内的请求算丢（以前这种情况会报出 36.4% 的假丢包）：服务器一个不丢，只是慢 300 毫秒，窗口 500 毫秒。每一行的
/// `loss_pct` 只能是 0 或者 null（还没有结果），`in_flight` 单列，汇总丢包 0。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tick_loss_ignores_in_flight() {
    let t = tmp();
    let f = Fake::start(Mode::Normal, Duration::from_millis(300)).await;
    let out_path = t.0.join("u.jsonl");
    let o = UdpCheckOpts { timeout: Duration::from_millis(500), ..opts(&[&f], 10, 3, Out::append(&out_path).unwrap()) };
    let r = run(o).await;
    assert_eq!(server(&r, &f)["loss_pct"].as_f64(), Some(0.0), "{:#}", r.summary);
    let lines: Vec<Value> = std::fs::read_to_string(&out_path).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let ticks: Vec<&Value> = lines.iter().filter(|l| l["ev"] == "tick").collect();
    assert!(ticks.len() >= 2, "3 秒该有 2 行以上 tick：{ticks:?}");
    for t in &ticks {
        let x = &t["servers"][0];
        assert!(x["loss_pct"].is_null() || x["loss_pct"].as_f64() == Some(0.0), "还在路上的不该算丢：{x}");
        assert!(x["in_flight"].is_u64(), "{x}");
    }
    assert!(
        ticks.iter().any(|t| t["servers"][0]["in_flight"].as_u64().unwrap() >= 1),
        "每 100 毫秒一个、慢 300 毫秒，tick 的时候总有在路上的：{ticks:?}"
    );
}

/// 本机没有可用的 IPv6：IPv6 的服务器标成跳过，不发包、不算丢包、不影响结论；有 IPv6 就照常量。全是 IPv6 又没有 IPv6 就报错。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv6_server_is_skipped_without_ipv6() {
    let f = Fake::start(Mode::Normal, Duration::ZERO).await;
    let v6: SocketAddr = "[2001:db8::1]:3478".parse().unwrap();
    let t = tmp();
    let out_path = t.0.join("u.jsonl");
    let mk = |v: Option<bool>, servers: Vec<SocketAddr>, out: Out| UdpCheckOpts { servers, v6: v, ..opts(&[&f], 10, 1, out) };
    let find6 = |r: &UdpCheckResult| {
        r.summary["servers"].as_array().unwrap().iter().find(|s| s["server"] == v6.to_string().as_str()).unwrap().clone()
    };

    let r = run(mk(Some(false), vec![f.addr, v6], Out::append(&out_path).unwrap())).await;
    assert!(r.ok, "跳过的服务器不影响结论：{:#}", r.summary);
    let s6 = find6(&r);
    assert_eq!(
        (s6["skipped"].as_str(), s6["sent"].as_u64(), s6["recv"].as_u64(), s6["loss_pct"].is_null()),
        (Some("no_ipv6"), Some(0), Some(0), true),
        "{s6}"
    );
    assert_eq!(server(&r, &f)["skipped"], Value::Null);
    assert_eq!((server(&r, &f)["sent"].as_u64(), server(&r, &f)["recv"].as_u64()), (Some(10), Some(10)));
    // JSONL：start 里列出跳过的，tick 里没有它
    let lines: Vec<Value> = std::fs::read_to_string(&out_path).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(lines[0]["skipped"], serde_json::json!([v6.to_string()]));
    for t in lines.iter().filter(|l| l["ev"] == "tick") {
        assert_eq!(t["servers"].as_array().unwrap().len(), 1, "{t}");
    }

    // 全是 IPv6、又没有 IPv6：没有可量的，报错（退出码 2）
    let e = udpcheck(mk(Some(false), vec![v6], Out::none()), CancellationToken::new()).await.unwrap_err();
    assert!(e.contains("IPv6"), "{e}");

    // 有 IPv6：不跳过，照常发（这里没有人回：发得出去也好、发不出去也好，都按丢包算，不是 skipped）
    let r = run(mk(Some(true), vec![f.addr, v6], Out::none())).await;
    let s6 = find6(&r);
    assert_eq!((s6["skipped"].is_null(), s6["sent"].as_u64()), (true, Some(10)), "{s6}");
    assert!(!r.ok, "有 IPv6 却一个回应都没有的服务器要算没通过：{:#}", r.summary);
}

/// 速率超过 pa-hub 的限速（每秒 20 个）要标出来：21 标、20 不标，JSONL 的 start 和汇总里都有。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rate_over_the_pa_hub_limit_is_flagged() {
    let f = Fake::start(Mode::Normal, Duration::ZERO).await;
    for (rate, over) in [(20, false), (21, true), (10, false)] {
        let t = tmp();
        let out_path = t.0.join("u.jsonl");
        let r = run(opts(&[&f], rate, 1, Out::append(&out_path).unwrap())).await;
        assert_eq!(r.summary["rate_over_pa_hub_limit"], over, "rate={rate}");
        let start: Value = serde_json::from_str(std::fs::read_to_string(&out_path).unwrap().lines().next().unwrap()).unwrap();
        assert_eq!(start["rate_over_pa_hub_limit"], over, "rate={rate}：{start}");
    }
}

/// `docs/specs/link-protocol.md` §7 第 5 条的回归：JSONL `start` 行包含 `route_iface` / `ifclass` / `corp_if_allowlist` 诊断字段；
/// 不可达目的地址引发发送错误（如 `ENETUNREACH` / `EHOSTUNREACH` / 丢包）时优雅记账、不崩溃。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn start_jsonl_has_iface_diagnostics_and_handles_unreachable_dest() {
    let f = Fake::start(Mode::Normal, Duration::ZERO).await;
    let t = tmp();
    let out_path = t.0.join("diag.jsonl");
    // 附带一个未分配的 IPv6 保留地址，在无公网 IPv6 路由环境会触发 ENETUNREACH（send_err > 0）或丢包，均应优雅收尾
    let unreach: SocketAddr = "[2001:db8:ffff::1]:3478".parse().unwrap();
    let mut o = opts(&[&f], 5, 1, Out::append(&out_path).unwrap());
    o.servers.push(unreach);
    o.v6 = Some(true);
    o.corp_if_allowlist = vec!["utun4".to_owned()];
    let r = run(o).await;
    let start: Value = serde_json::from_str(std::fs::read_to_string(&out_path).unwrap().lines().next().unwrap()).unwrap();
    assert!(start.get("route_iface").is_some(), "start 应含 route_iface 字段：{start}");
    assert!(start.get("ifclass").is_some(), "start 应含 ifclass 字段：{start}");
    assert_eq!(start["corp_if_allowlist"], serde_json::json!(["utun4"]));
    let su = r.summary["servers"].as_array().unwrap().iter().find(|s| s["server"] == unreach.to_string().as_str()).unwrap();
    assert_eq!(su["sent"].as_u64(), Some(5));
    assert_eq!(su["recv"].as_u64(), Some(0));
    assert!(!r.ok, "含完全不可达目标时整次 udpcheck 判不通过");
}

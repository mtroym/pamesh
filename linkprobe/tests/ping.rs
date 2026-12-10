//! `ping` 和 `ping --until-direct`：进程内起真的 pa-hub（`pa_hub::embed`，随机令牌，不碰线上 Hub、不读本机令牌，照 `smoke.rs`），
//! 一端 `serve`、一端 `ping`，走真的 Link 会话和 `lp-echo`。
//!
//! 两端在同一台机器上，候选都是本机地址、会被候选地址过滤去掉，所以默认只走 Relay（不为了测直连放宽生产规则）；要看
//! `--until-direct` 真的换上直连，只有那一个测试通过 `NodeOpts::host_tweak` 打开 `pa-link` 的 `test-hooks` 里的
//! `direct.allow_loopback`（回环地址也算候选），再让 Relay 慢一点（见 `loopback_slow_relay`）。

#![allow(clippy::unwrap_used)]

use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use linkprobe::{HostTweak, HubOpts, NodeOpts, Out, PingOpts, PingResult, roster};
use pa_client::{Path, Token};
use pa_hub::embed;
use pa_link::RouteKind;
use pa_link::transport::fault::{ShapeCfg, ShapeCtl, shape};
use serde_json::Value;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

struct Tmp(PathBuf);

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn rand_hex(n: usize) -> String {
    hex::encode(rand::random::<[u8; 32]>())[..n].to_owned()
}

fn lines(p: &FsPath) -> Vec<Value> {
    std::fs::read_to_string(p).unwrap().lines().map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("不是 JSON：{e}：{l}"))).collect()
}

async fn wait_jsonl_count(path: &FsPath, timeout: Duration, what: &str, mut pred: impl FnMut(&Value) -> bool, want: usize) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Ok(raw) = std::fs::read_to_string(path)
            && raw.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()).filter(&mut pred).count() >= want
        {
            return;
        }
        assert!(tokio::time::Instant::now() < deadline, "等待 {timeout:?} 超时：{what}（{}）", path.display());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// 一个进程内的 Hub、一份测试名册（`lp-a`、`lp-b`）、一个临时目录。
struct Env {
    tmp: Tmp,
    token: String,
    hub: embed::Running,
    hubo: HubOpts,
    dir: PathBuf,
}

impl Env {
    async fn start() -> Env {
        let tmp = Tmp(std::env::temp_dir().join(format!("linkprobe-ping-{}", rand_hex(12))));
        std::fs::create_dir_all(&tmp.0).unwrap();
        let token = rand_hex(32);
        let mut ho = embed::Options::new(token.clone(), tmp.0.join("hub.db"), tmp.0.join("events.jsonl"));
        ho.shutdown_close = Duration::from_millis(300);
        ho.conn_exit = Duration::from_millis(300);
        ho.shutdown_linger = Duration::from_millis(300);
        let hub = embed::start(ho).await.unwrap();
        let hubo =
            HubOpts { paths: vec![Path::new("h", format!("ws://{}/hub", hub.addr())).unwrap()], token: Token::new(&token), hub_id: None };
        let dir = tmp.0.join("roster");
        roster::init(&dir, &["lp-a".to_owned(), "lp-b".to_owned()]).unwrap();
        roster::publish(&dir, &hubo, Duration::from_secs(20)).await.unwrap();
        Env { tmp, token, hub, hubo, dir }
    }

    fn node(&self, cid: &str, out: &str, tweak: Option<HostTweak>) -> NodeOpts {
        let o = NodeOpts::new(self.dir.clone(), cid, self.hubo.clone(), Out::append(&self.tmp.0.join(out)).unwrap());
        match tweak {
            Some(t) => o.with_host_tweak(t),
            None => o,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.tmp.0.join(name)
    }

    /// `lp-b` 上起 `serve`。
    fn serve(&self, tweak: Option<HostTweak>) -> (CancellationToken, JoinHandle<Result<Value, String>>) {
        let stop = CancellationToken::new();
        (stop.clone(), tokio::spawn(linkprobe::serve(self.node("lp-b", "b.jsonl", tweak), stop)))
    }

    async fn stop(self, serve: (CancellationToken, JoinHandle<Result<Value, String>>)) {
        serve.0.cancel();
        let _ = serve.1.await;
        self.hub.stop().await.unwrap();
        // 令牌不进任何 JSONL
        for f in ["a.jsonl", "b.jsonl"] {
            if let Ok(s) = std::fs::read_to_string(self.tmp.0.join(f)) {
                assert!(!s.contains(&self.token), "{f} 里有令牌");
            }
        }
    }
}

/// 回环地址也算候选，Relay 每个方向多等 50 毫秒。后一条是必须的：进程内的 Relay 就在本机，往返约 1 毫秒，比 QUIC 直连还快，
/// 直连会被「直连没比 Relay 好」的判定判成 `Worse` 关掉、永远换不上（`pa-link` 的进程内端到端测试同理，见那里的 `relay_delay`）。
fn loopback_slow_relay() -> Option<HostTweak> {
    let t: HostTweak = Arc::new(|c| {
        c.direct.allow_loopback = true;
        c.wrap = Some(Arc::new(|kind, t| {
            if kind == RouteKind::Relay {
                shape(t, ShapeCtl::new(ShapeCfg { delay: Duration::from_millis(50), ..ShapeCfg::default() }))
            } else {
                t
            }
        }));
    });
    Some(t)
}

async fn ping(env: &Env, p: PingOpts, stop: CancellationToken) -> PingResult {
    tokio::time::timeout(Duration::from_secs(90), linkprobe::ping(env.node("lp-a", "a.jsonl", None), p, stop))
        .await
        .expect("ping 超过 90 秒")
        .unwrap()
}

/// 不带 `--until-direct`：发 5 个、回 5 个，每个一行 `ping`（序号、发出时的路由、往返时间），汇总里路由全是 relay，退出码是通过。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ping_count_over_relay() {
    let env = Env::start().await;
    let serve = env.serve(None);
    let p = PingOpts { count: 5, interval: Duration::from_millis(100), ..PingOpts::new("lp-b") };
    let r = ping(&env, p, CancellationToken::new()).await;
    let s = &r.summary;
    assert!(r.ok, "{s:#}");
    assert_eq!((s["mode"].as_str(), s["end"].as_str(), s["until_direct"].as_bool()), (Some("ping"), Some("count"), Some(false)));
    assert_eq!(
        (s["sent"].as_u64(), s["recv"].as_u64(), s["unanswered"].as_u64(), s["bad"].as_u64(), s["late"].as_u64()),
        (Some(5), Some(5), Some(0), Some(0), Some(0)),
        "{s:#}"
    );
    assert_eq!(s["routes"], serde_json::json!({ "relay": 5 }), "同一台机器上不该换上直连：{s:#}");
    assert!(s["rtt_ms"]["min"].as_f64().unwrap() > 0.0 && s["rtt_ms"]["p50"].is_number() && s["rtt_ms"]["max"].is_number(), "{s:#}");
    assert_eq!(s["direct_after_ms"], Value::Null);
    assert_eq!(s["err"], Value::Null);
    assert_eq!(s["sessions"][0]["peer"], "lp-b");

    let a = lines(&env.path("a.jsonl"));
    assert_eq!((a[0]["ev"].as_str(), a[0]["mode"].as_str()), (Some("start"), Some("ping")));
    let pings: Vec<&Value> = a.iter().filter(|l| l["ev"] == "ping").collect();
    assert_eq!(pings.len(), 5, "每个回显一行");
    for (i, l) in pings.iter().enumerate() {
        assert_eq!((l["seq"].as_u64(), l["route"].as_str(), l["peer"].as_str()), (Some(i as u64 + 1), Some("relay"), Some("lp-b")), "{l}");
        assert!(l["rtt_ms"].as_f64().unwrap() > 0.0, "{l}");
    }
    assert_eq!(a.last().unwrap()["ev"], "summary");
    env.stop(serve).await;
}

/// `--until-direct` 在只有 Relay 的环境里：等满 `--timeout` 就退出，没换上直连，结论是没通过（退出码非 0）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn until_direct_times_out_when_only_relay() {
    let env = Env::start().await;
    let serve = env.serve(None);
    let p = PingOpts {
        until_direct: true,
        count: 0,
        interval: Duration::from_millis(100),
        timeout: Duration::from_secs(3),
        ..PingOpts::new("lp-b")
    };
    let r = ping(&env, p, CancellationToken::new()).await;
    let s = &r.summary;
    assert!(!r.ok, "{s:#}");
    assert_eq!(
        (s["end"].as_str(), s["until_direct"].as_bool(), s["direct_after_ms"].is_null()),
        (Some("timeout"), Some(true), true),
        "{s:#}"
    );
    let run_s = s["run_s"].as_f64().unwrap();
    assert!((2.9..10.0).contains(&run_s), "timeout 是 3 秒：{run_s}");
    assert!(s["sent"].as_u64().unwrap() >= 20, "3 秒、每 100 毫秒一个：{s:#}");
    assert!(s["recv"].as_u64().unwrap() + 2 >= s["sent"].as_u64().unwrap(), "{s:#}");
    assert_eq!(s["routes"].as_object().unwrap().keys().collect::<Vec<_>>(), ["relay"], "{s:#}");
    env.stop(serve).await;
}

/// `--until-direct` 换上了直连：回环地址放开（只有这个测试放开）以后，两端在同一台机器上也能换上 QUIC。结论通过，打印的 `direct after`
/// 和汇总里的 `direct_after_ms` 是同一个数；之后的回显走的是 quic。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn until_direct_succeeds_when_loopback_is_allowed() {
    let env = Env::start().await;
    let serve = env.serve(loopback_slow_relay());
    let p = PingOpts {
        until_direct: true,
        count: 0,
        interval: Duration::from_millis(100),
        timeout: Duration::from_secs(40),
        ..PingOpts::new("lp-b")
    };
    let r = tokio::time::timeout(
        Duration::from_secs(90),
        linkprobe::ping(env.node("lp-a", "a.jsonl", loopback_slow_relay()), p, CancellationToken::new()),
    )
    .await
    .expect("ping 超过 90 秒")
    .unwrap();
    let s = &r.summary;
    if !r.ok {
        // 没换上的话，把两端的会话 / 路由事件一起打出来，好看是直连没起、还是起了又被判没比 Relay 好
        for f in ["a.jsonl", "b.jsonl"] {
            for l in lines(&env.path(f)).iter().filter(|l| matches!(l["ev"].as_str(), Some("session" | "route" | "dial_error"))) {
                eprintln!("{f}: {l}");
            }
        }
    }
    assert!(r.ok, "{s:#}");
    assert_eq!(s["end"], "direct", "{s:#}");
    let d = s["direct_after_ms"].as_f64().unwrap_or_else(|| panic!("没有 direct_after_ms：{s:#}"));
    assert!(d > 0.0 && d < 40_000.0, "{d}");
    assert_eq!(s["sessions"][0]["direct_after_ms"].as_f64(), Some(d), "和 probe 汇总里同一口径：{s:#}");
    assert_eq!(s["sessions"][0]["send_route"], "quic", "{s:#}");
    assert!(s["recv"].as_u64().unwrap() >= 1, "{s:#}");
    env.stop(serve).await;
}

/// 路由标注是「每个回显发出那一刻的路由」，不是拨通那一刻定下来的：不带 `--until-direct` 一直 ping，会话中途从 Relay 换上直连以后，
/// 回显的标注要跟着从 relay 变成 quic（换了就不再回头），汇总的 `routes` 两种都有，标 quic 的往返时间是直连的量级（Relay 单向慢 50 毫秒）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn route_label_follows_the_switch_to_quic() {
    let env = Env::start().await;
    let serve = env.serve(loopback_slow_relay());
    let p = PingOpts { count: 200, interval: Duration::from_millis(50), ..PingOpts::new("lp-b") };
    let r = tokio::time::timeout(
        Duration::from_secs(90),
        linkprobe::ping(env.node("lp-a", "a.jsonl", loopback_slow_relay()), p, CancellationToken::new()),
    )
    .await
    .expect("ping 超过 90 秒")
    .unwrap();
    let a = lines(&env.path("a.jsonl"));
    let pings: Vec<&Value> = a.iter().filter(|l| l["ev"] == "ping" && l["rtt_ms"].is_number()).collect();
    let routes: Vec<&str> = pings.iter().map(|l| l["route"].as_str().unwrap_or("-")).collect();
    let first_quic = routes.iter().position(|r| *r == "quic");
    let s = &r.summary;
    let i = first_quic.unwrap_or_else(|| panic!("10 秒里一个回显都没标 quic：路由标注没跟着换：{s:#}"));
    assert!(routes[..i].iter().all(|r| *r == "relay"), "标 quic 以前的都该是 relay：{routes:?}");
    assert!(routes[i..].iter().all(|r| *r == "quic"), "标 quic 以后又标回 relay：{routes:?}");
    assert!(i > 0, "最开始还没有直连，头几个该标 relay：{routes:?}");
    let q: Vec<f64> = pings[(i + 2).min(pings.len())..].iter().map(|l| l["rtt_ms"].as_f64().unwrap()).collect();
    assert!(!q.is_empty() && q.iter().all(|x| *x < 40.0), "标 quic 的往返时间不像直连：{q:?}");
    let by = s["routes"].as_object().unwrap();
    assert!(by.contains_key("relay") && by.contains_key("quic"), "汇总里两种路由都该有：{s:#}");
    assert!(r.ok, "{s:#}");
    env.stop(serve).await;
}

/// Ctrl-C：照样收尾写汇总，但结论是没通过（不管发出去的都回来了没有）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interrupted_ping_is_not_ok() {
    let env = Env::start().await;
    let serve = env.serve(None);
    let stop = CancellationToken::new();
    let (s2, a_out) = (stop.clone(), env.path("a.jsonl"));
    // 等到实际已经打出至少 4 条 ping 再中断，避免 2-vCPU 调度慢时在建连前误取消
    tokio::spawn(async move {
        wait_jsonl_count(&a_out, Duration::from_secs(45), "至少 4 条 ping", |v| v["ev"] == "ping", 4).await;
        s2.cancel();
    });
    let p = PingOpts { count: 0, interval: Duration::from_millis(100), ..PingOpts::new("lp-b") };
    let r = ping(&env, p, stop).await;
    let s = &r.summary;
    assert_eq!(s["end"], "interrupted", "{s:#}");
    assert!(!r.ok, "没跑完就被中断，结论却是通过：{s:#}");
    assert!(s["sent"].as_u64().unwrap() >= 3, "{s:#}");
    assert_eq!(lines(&env.path("a.jsonl")).last().unwrap()["ev"], "summary");
    env.stop(serve).await;
}

/// 对方（serve）跑到一半下线：会话断了，ping 不能一直等下去，结论是没通过，汇总里有原因。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_going_away_ends_the_ping_not_ok() {
    let env = Env::start().await;
    let serve = env.serve(None);
    let (stop_b, a_out) = (serve.0.clone(), env.path("a.jsonl"));
    tokio::spawn(async move {
        wait_jsonl_count(&a_out, Duration::from_secs(45), "至少 6 条 ping", |v| v["ev"] == "ping", 6).await;
        stop_b.cancel();
    });
    let p = PingOpts { count: 0, interval: Duration::from_millis(100), ..PingOpts::new("lp-b") };
    let t = tokio::time::Instant::now();
    let r = ping(&env, p, CancellationToken::new()).await;
    let s = &r.summary;
    eprintln!("对方中途下线：{s:#}（{:?}）", t.elapsed());
    assert!(!r.ok, "{s:#}");
    assert!(matches!(s["end"].as_str(), Some("broken" | "count")), "对方走了，ping 要自己结束：{s:#}");
    assert!(s["sent"].as_u64().unwrap() >= 5, "{s:#}");
    env.stop(serve).await;
}

/// 拨不了的对象：自己、不在名册里的、间隔 0，都直接报错（不是卡住）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bad_targets_are_errors() {
    let env = Env::start().await;
    let serve = env.serve(None);
    let go = |p: PingOpts| linkprobe::ping(env.node("lp-a", "a.jsonl", None), p, CancellationToken::new());
    let e = go(PingOpts::new("lp-a")).await.expect_err("拨自己");
    assert!(e.contains("自己"), "{e}");
    let e = go(PingOpts { interval: Duration::ZERO, ..PingOpts::new("lp-b") }).await.expect_err("间隔 0");
    assert!(e.contains("--interval"), "{e}");
    let e = tokio::time::timeout(Duration::from_secs(60), go(PingOpts::new("lp-zzz")))
        .await
        .expect("不在名册里要当场报错")
        .expect_err("不在名册");
    assert!(e.contains("lp-zzz") && e.contains("名册"), "{e}");
    env.stop(serve).await;
}

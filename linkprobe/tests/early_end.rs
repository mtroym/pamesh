//! 提前结束时的结论：进程内起真的 pa-hub（随机令牌，照 `smoke.rs`），probe 跑到一半「对方下线」或者「本端被 Ctrl-C」，
//! 都不能报通过（`interrupted_probe_not_ok` 复现的是以前报成通过的情况）。

#![allow(clippy::unwrap_used)]

use std::path::PathBuf;
use std::time::Duration;

use linkprobe::{HubOpts, NodeOpts, Out, ProbeOpts, ProbeResult, roster};
use pa_client::{Path, Token};
use pa_hub::embed;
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

#[derive(Clone, Copy)]
enum Stop {
    Serve,
    Probe,
}

/// 等待 JSONL 文件里出现满足 `pred` 的完整一行（忽略空行或尚未写完的半行）。
async fn wait_jsonl(path: &std::path::Path, timeout: Duration, what: &str, mut pred: impl FnMut(&serde_json::Value) -> bool) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Ok(raw) = std::fs::read_to_string(path)
            && raw.lines().filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok()).any(|v| pred(&v))
        {
            return;
        }
        assert!(tokio::time::Instant::now() < deadline, "等待 {timeout:?} 超时：{what}（{}）", path.display());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// 起 Hub、建名册、起 serve，跑一次 probe（计划 10 秒，只跑回显）；等双方连上并完成至少一次回显后，再过 `after` 按 `who` 叫停一端。
async fn run(who: Stop, after: Duration) -> ProbeResult {
    let tmp = Tmp(std::env::temp_dir().join(format!("linkprobe-early-{}", rand_hex(12))));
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
    let node = |cid: &str, out: &std::path::Path| NodeOpts::new(dir.clone(), cid, hubo.clone(), Out::append(out).unwrap());
    let b_out = tmp.0.join("b.jsonl");
    let a_out = tmp.0.join("a.jsonl");
    let stop_b = CancellationToken::new();
    let serve = tokio::spawn(linkprobe::serve(node("lp-b", &b_out), stop_b.clone()));
    wait_jsonl(&b_out, Duration::from_secs(30), "lp-b 上线", |v| v["ev"] == "start").await;

    let stop_a = CancellationToken::new();
    let p = ProbeOpts { duration: Duration::from_secs(10), echo_every: Duration::from_millis(50), rate: 0, ..ProbeOpts::new("lp-b") };
    let (sa, sb, a_out_c) = (stop_a.clone(), stop_b.clone(), a_out.clone());
    tokio::spawn(async move {
        wait_jsonl(&a_out_c, Duration::from_secs(45), "lp-a 建链并开始回显", |v| {
            v["ev"] == "tick" && v["echo"]["done"].as_u64().is_some_and(|n| n >= 1)
        })
        .await;
        tokio::time::sleep(after).await;
        match who {
            Stop::Serve => sb.cancel(),
            Stop::Probe => sa.cancel(),
        }
    });
    let r = linkprobe::probe(node("lp-a", &a_out), p, stop_a).await.unwrap();
    stop_b.cancel();
    let _ = serve.await;
    hub.stop().await.unwrap();
    r
}

/// 对方（serve）跑到一半被叫停：会话断了，两边读到的是 RESET（不是 EOF），probe 不能报通过（以前也是
/// 没通过，留着防回退）：哈希其实对得上，靠读写都报错判的没通过。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn check_serve_stops_mid_probe_not_ok() {
    let r = tokio::time::timeout(Duration::from_secs(120), run(Stop::Serve, Duration::from_secs(1))).await.unwrap();
    eprintln!("serve 中途停：{}", r.summary);
    assert!(!r.ok, "对方中途下线，probe 却报通过：{:#}", r.summary);
}

/// 本端建链并开始回显后提前被 Ctrl-C（计划 10 秒）：照样收尾、写汇总（字节流核对本身是通过的），但结论是没通过（退出码 1）。要是判成
/// `end = interrupted`、`ok = true`、退出码 0，这里会挂。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interrupted_probe_not_ok() {
    let r = tokio::time::timeout(Duration::from_secs(120), run(Stop::Probe, Duration::from_secs(1))).await.unwrap();
    let s = &r.summary;
    eprintln!("probe 被中断：end={} run_s={} ok={}", s["end"], s["run_s"], r.ok);
    assert_eq!(s["ev"], "summary");
    assert_eq!(s["end"], "interrupted");
    assert!(s["run_s"].as_f64().unwrap() < 9.0, "{s}");
    assert_eq!(s["echo"]["ok"], true, "中断时照常收尾，字节流核对本身是通过的：{s}");
    assert_eq!(s["ok"], r.ok);
    assert!(!r.ok, "只跑了 {} 秒（计划 10 秒）就被中断，结论却是通过", s["run_s"]);
}

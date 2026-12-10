//! 冒烟测试：进程内起真的 pa-hub（`pa_hub::embed`，随机令牌，不碰线上 Hub、不读本机令牌，照 `pa-bridge/tests` 的做法），
//! 走一遍 `init` → `publish` → `serve` + `probe` 的核心逻辑（同一个进程里，不起子进程），跑几秒，核对 JSONL 有内容、两条字节流
//! 的 SHA-256 核对通过。两端在同一台机器上，候选都是本机地址、会被候选地址过滤去掉，所以只走 Relay（不为了测直连放宽生产规则）。

#![allow(clippy::unwrap_used)]

use std::path::PathBuf;
use std::time::Duration;

use linkprobe::{HubOpts, NodeOpts, Out, ProbeOpts, roster};
use pa_client::{Path, Token};
use pa_hub::embed;
use serde_json::Value;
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

fn lines(p: &std::path::Path) -> Vec<Value> {
    std::fs::read_to_string(p).unwrap().lines().map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("不是 JSON：{e}：{l}"))).collect()
}

fn evs<'a>(v: &'a [Value], ev: &str) -> Vec<&'a Value> {
    v.iter().filter(|x| x["ev"] == ev).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_smoke() {
    let tmp = Tmp(std::env::temp_dir().join(format!("linkprobe-smoke-{}", rand_hex(12))));
    std::fs::create_dir_all(&tmp.0).unwrap();
    let token = rand_hex(32);
    let run = async {
        let mut ho = embed::Options::new(token.clone(), tmp.0.join("hub.db"), tmp.0.join("events.jsonl"));
        ho.shutdown_close = Duration::from_millis(300);
        ho.conn_exit = Duration::from_millis(300);
        ho.shutdown_linger = Duration::from_millis(300);
        let hub = embed::start(ho).await.unwrap();
        let hubo =
            HubOpts { paths: vec![Path::new("h", format!("ws://{}/hub", hub.addr())).unwrap()], token: Token::new(&token), hub_id: None };

        // 测试名册：两个测试成员，发到 Hub；再发一次只补缺的（一条都不发）
        let dir = tmp.0.join("roster");
        let rf = roster::init(&dir, &["lp-a".to_owned(), "lp-b".to_owned()]).unwrap();
        let p1 = roster::publish(&dir, &hubo, Duration::from_secs(20)).await.unwrap();
        assert_eq!((p1.already, p1.sent), (0, 3));
        let p2 = roster::publish(&dir, &hubo, Duration::from_secs(20)).await.unwrap();
        assert_eq!((p2.already, p2.sent), (3, 0), "重复 publish 不发重");
        let p3 = roster::publish(&dir, &hubo, Duration::from_secs(20)).await.unwrap();
        assert_eq!(p3.already, 3, "第二次 publish 没有往 Hub 上多发");

        let node = |cid: &str, out: &std::path::Path| NodeOpts::new(dir.clone(), cid, hubo.clone(), Out::append(out).unwrap());
        let (out_a, out_b) = (tmp.0.join("a.jsonl"), tmp.0.join("b.jsonl"));
        // 取一个本机真实非保留网卡 IP 配进 serve 的 STUN：验证 Agent::start 实际调了 sys::interfaces() 把它过滤掉
        let own_ip = pa_link::sys::interfaces()
            .unwrap()
            .into_iter()
            .map(|a| a.ip.to_canonical())
            .find(|ip| !pa_link::direct::filter::special(*ip))
            .expect("测试机应至少有一个非回环/非保留的本机网卡地址");
        let mut node_b = node("lp-b", &out_b);
        node_b.stun = vec![std::net::SocketAddr::new(own_ip, 3478)];
        let stop_b = CancellationToken::new();
        let serve = tokio::spawn(linkprobe::serve(node_b, stop_b.clone()));
        let p = ProbeOpts {
            duration: Duration::from_secs(4),
            echo_every: Duration::from_millis(50),
            echo_size: 32,
            rate: 32 << 10,
            ..ProbeOpts::new("lp-b")
        };
        let r = linkprobe::probe(node("lp-a", &out_a), p, CancellationToken::new()).await.unwrap();
        stop_b.cancel();
        let sb = serve.await.unwrap().unwrap();
        hub.stop().await.unwrap();
        (rf, r, sb, out_a, out_b)
    };
    let (rf, r, sb, out_a, out_b) = tokio::time::timeout(Duration::from_secs(120), run).await.expect("冒烟测试超过 120 秒");

    // probe 的汇总：两条字节流都核对通过，一直是同一个会话、走 Relay
    assert!(r.ok, "{:#}", r.summary);
    let s = &r.summary;
    assert_eq!(s["echo"]["ok"], true);
    assert!(s["echo"]["msgs"].as_u64().unwrap() >= 20, "4 秒、每 50 毫秒一条：{}", s["echo"]);
    assert_eq!(s["echo"]["bytes_sent"], s["echo"]["bytes_recv"]);
    assert_eq!(s["echo"]["sha256_sent"], s["echo"]["sha256_recv"]);
    assert_eq!(s["thru"]["ok"], true);
    assert!(s["thru"]["bytes_sent"].as_u64().unwrap() >= 64 << 10, "{}", s["thru"]);
    assert_eq!(s["thru"]["bytes_sent"], s["thru"]["bytes_peer"]);
    let sess = s["sessions"].as_array().unwrap();
    assert_eq!(sess.len(), 1, "{sess:?}");
    assert_eq!(sess[0]["peer"], "lp-b");
    assert_eq!(sess[0]["role"], "initiator");
    assert_eq!(sess[0]["send_route"], "relay");
    assert_eq!(sess[0]["direct_after_ms"], Value::Null, "同一台机器上不该换上直连");
    assert_eq!(sess[0]["relay_routes_end"], 1);
    assert_eq!(sess[0]["nondead_max_60s"], 0, "一直走 Relay、没换过：{}", sess[0]);
    assert!(sess[0]["relay_added_max_60s"].as_u64().unwrap() <= sess[0]["relay_added"].as_u64().unwrap(), "{}", sess[0]);
    assert!(sess[0]["delivered"].as_u64().unwrap() > s["thru"]["bytes_sent"].as_u64().unwrap());

    // JSONL：start、session、每秒的 tick（带路由、回显、吞吐）、summary 都在，每行都是 JSON
    let a = lines(&out_a);
    if std::env::var("LP_DUMP").is_ok() {
        for l in std::fs::read_to_string(&out_a).unwrap().lines().chain(std::fs::read_to_string(&out_b).unwrap().lines()) {
            eprintln!("{l}");
        }
    }
    assert_eq!(a.first().unwrap()["ev"], "start");
    assert_eq!(a.first().unwrap()["roster_conv"], rf.conv);
    assert_eq!(evs(&a, "session").len(), 1);
    let ticks = evs(&a, "tick");
    assert!(ticks.len() >= 3, "4 秒应该至少 3 行 tick：{}", ticks.len());
    let last = ticks.last().unwrap();
    assert_eq!(last["sessions"][0]["send_route"], "relay");
    assert_eq!(last["sessions"][0]["routes"][0]["kind"], "relay");
    assert!(last["sessions"][0]["routes"][0]["srtt_ms"].is_number(), "{last}");
    assert!(last["echo"]["done"].as_u64().unwrap() > 0, "{last}");
    assert!(last["thru"]["bytes_sent"].as_u64().unwrap() > 0, "{last}");
    assert_eq!(a.last().unwrap()["ev"], "summary");
    assert_eq!(a.last().unwrap()["ok"], true);

    // serve 那一端：也有 tick 和汇总，会话是响应方；本机网卡上的 STUN 地址已被 Agent::start 自动剔除
    let b = lines(&out_b);
    assert_eq!(b.first().unwrap()["stun"], serde_json::json!([]), "本机网卡上的 STUN 地址应被 Agent::start 去掉：{}", b.first().unwrap());
    assert!(!evs(&b, "tick").is_empty());
    assert_eq!(b.last().unwrap()["ev"], "summary");
    assert_eq!(sb["sessions"][0]["role"], "responder");
    assert_eq!(sb["sessions"][0]["peer"], "lp-a");

    // 令牌不进 JSONL
    for p in [&out_a, &out_b] {
        assert!(!std::fs::read_to_string(p).unwrap().contains(&token), "{} 里有令牌", p.display());
    }
}

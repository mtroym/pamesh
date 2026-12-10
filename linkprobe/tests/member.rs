//! 按名册成员密钥认证（`docs/specs/hub-protocol.md` §2 第 7 步）的端到端：进程内的真 pa-hub 开 `--roster-conv`（钉住测试名册的创世），
//! 只有令牌的 Relay 份额设成 0（只有令牌的 Relay 连接一律 503）；两个测试成员带 `--hub-id` 上线，信箱会话是认证过的，
//! Relay 只能靠成员认证建起来，回显和吞吐照常核对通过。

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

const HUB_ID: &str = "hub.lp";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_smoke_member_auth() {
    let tmp = Tmp(std::env::temp_dir().join(format!("linkprobe-member-{}", hex::encode(rand::random::<[u8; 6]>()))));
    std::fs::create_dir_all(&tmp.0).unwrap();
    let token = hex::encode(rand::random::<[u8; 16]>());
    let run = async {
        let dir = tmp.0.join("roster");
        let rf = roster::init(&dir, &["lp-a".to_owned(), "lp-b".to_owned()]).unwrap();
        let mut ho = embed::Options::new(token.clone(), tmp.0.join("hub.db"), tmp.0.join("events.jsonl"));
        ho.shutdown_close = Duration::from_millis(300);
        ho.conn_exit = Duration::from_millis(300);
        ho.shutdown_linger = Duration::from_millis(300);
        ho.roster_conv = rf.conv.clone();
        ho.roster_genesis = rf.genesis.clone();
        ho.hub_id = HUB_ID.into();
        ho.relay.token_conns = 0;
        ho.relay.token_pairs = 0;
        let hub = embed::start(ho).await.unwrap();
        let plain =
            HubOpts { paths: vec![Path::new("h", format!("ws://{}/hub", hub.addr())).unwrap()], token: Token::new(&token), hub_id: None };
        // device 发名册只用令牌
        roster::publish(&dir, &plain, Duration::from_secs(20)).await.unwrap();
        let hubo = HubOpts { hub_id: Some(HUB_ID.into()), ..plain };
        let node = |cid: &str, out: &std::path::Path| NodeOpts::new(dir.clone(), cid, hubo.clone(), Out::append(out).unwrap());
        let stop_b = CancellationToken::new();
        let serve = tokio::spawn(linkprobe::serve(node("lp-b", &tmp.0.join("b.jsonl")), stop_b.clone()));
        let p = ProbeOpts {
            duration: Duration::from_secs(3),
            echo_every: Duration::from_millis(50),
            echo_size: 32,
            rate: 32 << 10,
            ..ProbeOpts::new("lp-b")
        };
        let r = linkprobe::probe(node("lp-a", &tmp.0.join("a.jsonl")), p, CancellationToken::new()).await.unwrap();
        stop_b.cancel();
        serve.await.unwrap().unwrap();
        hub.stop().await.unwrap();
        r
    };
    let r = tokio::time::timeout(Duration::from_secs(120), run).await.expect("超过 120 秒");
    assert!(r.ok, "{:#}", r.summary);
    let s = &r.summary;
    assert_eq!((s["echo"]["ok"].as_bool(), s["thru"]["ok"].as_bool()), (Some(true), Some(true)), "{s:#}");
    assert_eq!(s["sessions"][0]["send_route"], "relay");
    // 两个测试成员的信箱会话都是认证过的（hub_open 带 fpr）
    let ev = std::fs::read_to_string(tmp.0.join("events.jsonl")).unwrap();
    let opens: Vec<Value> = ev
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|v| v["ev"] == "hub_open" && v["fpr"].is_string())
        .collect();
    for cid in ["lp-a", "lp-b"] {
        assert!(opens.iter().any(|v| v["cid"] == cid), "{cid} 没有认证过的 hub_open：{opens:?}");
    }
    assert!(!ev.contains(&token), "事件日志里有令牌");
}

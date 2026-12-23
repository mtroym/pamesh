//! 成员认证（`docs/specs/hub-protocol.md` §2 第 7 步）：pa-client 带名册身份连进程内的 pa-hub（`ConnConfig::auth`）。

#![allow(clippy::unwrap_used)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use pa_client::auth::{MemberAuth, MemberKey};
use pa_client::mailbox::{Client, Config, Streams};
use pa_client::proto::relay::{Role, close};
use pa_client::relay::RelayError;
use pa_e2e::{Entry, Identity, Kind, RecoveryKey, Roster};

const CONV: &str = "sys/roster-c";
const HUB_ID: &str = "hub.test";

struct Key(Identity);

fn member_client(hub: &TestHub, id: Identity) -> (Client, Streams) {
    let cid = id.cid().to_string();
    let mut c = fast_conn(vec![hub.path("h")]);
    c.auth = Some(MemberAuth::new(HUB_ID, Arc::new(Key(id))).unwrap());
    Client::start(Config::new(cid, c)).unwrap()
}

impl MemberKey for Key {
    fn fpr(&self) -> [u8; 32] {
        self.0.fpr().0
    }
    fn sign(&self, t: &[u8]) -> [u8; 64] {
        self.0.sign_hub_auth(t)
    }
}

/// 名册：device `dev` 加两个 node；Hub 开了成员认证。`dev` 是只用令牌的信箱客户端，往名册会话里发条目。
struct Net {
    hub: TestHub,
    dev_id: Identity,
    dev: Client,
    _dev_s: Streams,
    roster: Roster,
}

impl Net {
    async fn start(members: &[&Identity]) -> Net {
        Net::start_with(members, |_| {}).await
    }

    async fn start_with(members: &[&Identity], f: impl FnOnce(&mut pa_hub::embed::Options)) -> Net {
        let dev_id = Identity::generate("dev").unwrap();
        let g = Entry::genesis(&dev_id, &RecoveryKey::generate(), 1);
        let hub = TestHub::start_with(|o| {
            o.roster_conv = CONV.into();
            o.roster_genesis = hex::encode(g.hash());
            o.hub_id = HUB_ID.into();
            f(o);
        })
        .await;
        let (dev, s) = Client::start(Config::new("dev", fast_conn(vec![hub.path("h")]))).unwrap();
        let mut roster = Roster::new(g.hash());
        roster.apply(g.bytes()).unwrap();
        dev.publish(CONV, g.bytes().to_vec()).await.unwrap();
        let mut net = Net { hub, dev_id, dev, _dev_s: s, roster };
        for m in members {
            let e = net.roster.new_add(&net.dev_id, m.member(Kind::Node), 2).unwrap();
            net.push(e).await;
        }
        net
    }

    async fn push(&mut self, e: Entry) {
        self.roster.apply(e.bytes()).unwrap();
        self.dev.publish(CONV, e.bytes().to_vec()).await.unwrap();
    }

    /// 带成员身份的信箱客户端（cid 用名册里的）。
    fn member(&self, id: Identity) -> (Client, Streams) {
        member_client(&self.hub, id)
    }

    /// 等 Hub 读到 `n` 条名册条目（`dev` 的 publish 是排队发的，返回时 Hub 不一定存下了）。
    async fn roster_len(&self, n: u64) {
        wait_for("Hub 读到名册", Duration::from_secs(10), || {
            self.hub
                .events()
                .lines()
                .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
                .any(|v| v["ev"] == "hub_auth_roster" && v["n"] == n)
        })
        .await;
    }

    /// Hub 的事件日志里有没有 `cid` 只用令牌的正式会话（`hub_open` 不带 `fpr`；探测不记 `hub_open`）。
    fn token_open(&self, cid: &str) -> bool {
        self.hub
            .events()
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .any(|v| v["ev"] == "hub_open" && v["cid"] == cid && v["fpr"].is_null())
    }

    /// Hub 的事件日志里有没有这个成员认证过的 hub_open。
    fn authed_open(&self, cid: &str, fpr: &str) -> bool {
        self.hub
            .events()
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .any(|v| v["ev"] == "hub_open" && v["cid"] == cid && v["fpr"] == fpr)
    }
}

/// 带了身份：信箱会话（先 401 要挑战再连）和 Relay 都是认证过的；吊销以后 Relay 4401 revoked，信箱被踢以后退回只用令牌
/// 重连上。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn member_session_relay_and_revoke() {
    within(60, async {
        let (n1, n2) = (Identity::generate("n1").unwrap(), Identity::generate("n2").unwrap());
        let (f1, f2) = (n1.fpr(), n2.fpr());
        let mut net = Net::start(&[&n1, &n2]).await;
        // publish 只保证排队。等创世和两次添加都生效，避免 PAR1 在名册尚空时退回令牌会话并一直保持连接。
        net.roster_len(3).await;
        let (a, _sa) = net.member(n1);
        let (b, _sb) = net.member(n2);
        wait_for("两边都连上", Duration::from_secs(10), || a.current().is_some() && b.current().is_some()).await;
        wait_for("认证过的 hub_open", Duration::from_secs(5), || {
            net.authed_open("n1", &f1.short()) && net.authed_open("n2", &f2.short())
        })
        .await;
        let rid: [u8; 16] = rand::random();
        let j: [u8; 16] = rand::random();
        let wi = a.relay(rid, Role::Initiator, j).await.unwrap();
        let wr = b.relay(rid, Role::Responder, j).await.unwrap();
        let (i, r) = tokio::join!(wi.paired(), wr.paired());
        let (mut i, mut r) = (i.unwrap(), r.unwrap());
        i.send(b"hi".to_vec()).await.unwrap();
        assert_eq!(r.recv().await.unwrap(), b"hi");

        let e = net.roster.new_revoke(&net.dev_id, f1, false, 3).unwrap();
        net.push(e).await;
        let got = tokio::time::timeout(Duration::from_secs(3), i.recv()).await.expect("吊销以后 3 秒内该关");
        assert_eq!(got, Err(RelayError::Closed { code: pa_client::proto::auth::CLOSE_AUTH, reason: "revoked".into() }));
        assert_eq!(r.recv().await, Err(RelayError::Closed { code: close::PEER, reason: "peer".into() }));
        // 信箱被踢（4401），重连时认证被拒，退回只用令牌照样连上
        wait_for("n1 被踢", Duration::from_secs(5), || net.hub.events().contains("kicked: revoked")).await;
        wait_for("n1 只用令牌重连上", Duration::from_secs(10), || a.current().is_some() && net.token_open("n1")).await;
        a.close().await.unwrap();
        b.close().await.unwrap();
        net.dev.close().await.unwrap();
    })
    .await;
}

/// Hub 没开成员认证：带了身份的客户端照常只用令牌连上、Relay 照常配对（参数被忽略，不多一次往返）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plain_hub_ignores_member_auth() {
    within(30, async {
        let hub = TestHub::start().await;
        let (a, _sa) = member_client(&hub, Identity::generate("pa").unwrap());
        let (b, _sb) = member_client(&hub, Identity::generate("pb").unwrap());
        wait_for("两边都连上", Duration::from_secs(10), || a.current().is_some() && b.current().is_some()).await;
        let rid: [u8; 16] = rand::random();
        let j: [u8; 16] = rand::random();
        let wi = a.relay(rid, Role::Initiator, j).await.unwrap();
        let wr = b.relay(rid, Role::Responder, j).await.unwrap();
        let (i, r) = tokio::join!(wi.paired(), wr.paired());
        let (mut i, mut r) = (i.unwrap(), r.unwrap());
        i.send(b"x".to_vec()).await.unwrap();
        assert_eq!(r.recv().await.unwrap(), b"x");
        assert!(!hub.events().contains("hub_auth"), "没开成员认证不该有认证的事件");
        a.close().await.unwrap();
        b.close().await.unwrap();
    })
    .await;
}

/// Hub 一时认证不了（503 `auth busy`，这里是 n1 攒的 20 次认证用完了）：这一次只用令牌照样连上 Relay（原来
/// 直接报错，攒回来之前一直连不上）。Relay 的成员份额调大，25 条都留着不关。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn auth_busy_falls_back_to_token() {
    within(60, async {
        let n1 = Identity::generate("n1").unwrap();
        let net = Net::start_with(&[&n1], |o| {
            o.relay = pa_hub::embed::RelayCfg { fpr_conns: 32, fpr_wait: 32, fpr_pairs: 32, ..pa_hub::embed::RelayCfg::DEFAULT }
        })
        .await;
        net.roster_len(2).await;
        let auth = MemberAuth::new(HUB_ID, Arc::new(Key(n1))).unwrap();
        let (path, token, o) = (net.hub.path("h"), pa_client::Token::new(TOKEN), pa_client::relay::Options::default());
        let mut keep = Vec::new();
        for i in 0..25 {
            let (rid, j) = (rand::random::<[u8; 16]>(), rand::random::<[u8; 16]>());
            let p = pa_client::proto::relay::Pairing::from_j(Role::Initiator, &j);
            let w = pa_client::relay::connect_as(&path, &token, &rid, &p, &o, Some(&auth)).await;
            keep.push(w.unwrap_or_else(|e| panic!("第 {i} 条 Relay：{e:?}")));
        }
        drop(keep);
        net.dev.close().await.unwrap();
    })
    .await;
}

/// hello 的 cid 和名册里这个成员的对不上（配置错）：Hub 用 `4401 cid` 关掉认证过的连接，客户端当作被拒，接下来只用令牌
/// 连上（原来一直带认证重连、一直被关，永远连不上）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cid_mismatch_falls_back_to_token() {
    within(60, async {
        let n1 = Identity::generate("n1").unwrap();
        let net = Net::start(&[&n1]).await;
        net.roster_len(2).await;
        let mut c = fast_conn(vec![net.hub.path("h")]);
        c.auth = Some(MemberAuth::new(HUB_ID, Arc::new(Key(n1))).unwrap());
        let (a, _s) = Client::start(Config::new("wrong", c)).unwrap();
        wait_for("Hub 用 4401 cid 关过认证过的连接", Duration::from_secs(10), || net.hub.events().contains("hub_auth_cid")).await;
        wait_for("只用令牌连上", Duration::from_secs(15), || a.current().is_some() && net.token_open("wrong")).await;
        a.close().await.unwrap();
        net.dev.close().await.unwrap();
    })
    .await;
}

/// 探测连接手上拿着过期的挑战（比如 Hub 重启后换了新挑战）收到 `401 chal <新>` 时，直接拿新挑战签了重拨，
/// 不退回只用令牌去抢 `token_max_conns`（令牌池已被占满时退回令牌会导致所有路径探测全军覆没、选错慢路径）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn probe_re_signs_on_stale_challenge_401() {
    within(60, async {
        let n1 = Identity::generate("n1").unwrap();
        let mut net = Net::start_with(&[&n1], |o| {
            o.max_conns = 12;
            o.token_max_conns = Some(1);
        })
        .await;
        net.roster_len(2).await;
        net.dev.close().await.unwrap();
        wait_for("dev 退出了", Duration::from_secs(5), || net.hub.events().contains("hub_close")).await;

        let auth = MemberAuth::new(HUB_ID, Arc::new(Key(n1))).unwrap();
        // 先连一次拿到旧 Hub 的挑战记在 auth 里，再关掉客户端、重启 Hub（新进程换了随机挑战，旧挑战失效）
        {
            let mut c = fast_conn(vec![net.hub.path("h")]);
            c.auth = Some(auth.clone());
            let (warm, _sw) = Client::start(Config::new("n1", c)).unwrap();
            wait_for("warm 连上并记下挑战", Duration::from_secs(10), || warm.current().is_some()).await;
            warm.close().await.unwrap();
        }
        net.hub.restart().await;

        // 把唯一的令牌连接名额（token_max_conns = 1）占满
        let (tok, _st) = Client::start(Config::new("tok-holder", fast_conn(vec![net.hub.path("h")]))).unwrap();
        wait_for("令牌连接占满唯一名额", Duration::from_secs(10), || tok.current().is_some()).await;

        // 两条路径：排在前面的 slow 加往返延迟，后面的 fast 零延迟；探测若退回令牌撞上 503 全挂，就会漏掉探测打分
        let slow = Proxy::start(net.hub.addr).await;
        slow.delay(60);
        let fast = Proxy::start(net.hub.addr).await;
        let mut c = fast_conn(vec![slow.path("slow"), fast.path("fast")]);
        c.auth = Some(auth);
        let (b, sb) = Client::start(Config::new("n1", c)).unwrap();
        let evs = Collector::spawn(sb.events);
        wait_for("首轮探测完成且连上", Duration::from_secs(15), || {
            b.current().is_some()
                && evs.any(|e| {
                    matches!(
                        e,
                        pa_client::mailbox::ClientEvent::Conn(pa_client::conn::Event::Probe { why: pa_client::conn::Why::Start, .. })
                    )
                })
        })
        .await;

        let start_probes = evs
            .snapshot()
            .into_iter()
            .find_map(|e| match e {
                pa_client::mailbox::ClientEvent::Conn(pa_client::conn::Event::Probe {
                    why: pa_client::conn::Why::Start, probes, ..
                }) => Some(probes),
                _ => None,
            })
            .expect("应该有首轮探测事件");
        assert!(start_probes.iter().all(|p| p.ok), "探测收到 401 后应用新挑战签重拨而非退回占满的令牌池：{start_probes:?}");
        assert_eq!(b.current().unwrap().path.name, "fast", "探测打分都成功时应选出 fast：{start_probes:?}");

        b.close().await.unwrap();
        tok.close().await.unwrap();
    })
    .await;
}

/// 网页成员（`Kind::Web`）拨 `/relay` 收到 `403 auth web`（Hub 不给网页成员 Relay）时，这次 Relay 只用令牌连上，
/// 而且只给 `/relay` 记退避：紧接着用同一份 `MemberAuth` 连 `/hub` 照样带成员身份（原来 `auth web` 也进全局退避，之后 60 秒
/// 连 `/hub` 都只用令牌、挤令牌池）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn web_member_relay_403_does_not_degrade_hub_auth() {
    within(60, async {
        let mut net = Net::start(&[]).await;
        let w1 = Identity::generate("w1").unwrap();
        let fw = w1.fpr();
        let e = net.roster.new_add(&net.dev_id, w1.member(Kind::Web), 2).unwrap();
        net.push(e).await;
        net.roster_len(2).await;

        let auth = MemberAuth::new(HUB_ID, Arc::new(Key(w1))).unwrap();
        let (path, token, o) = (net.hub.path("h"), pa_client::Token::new(TOKEN), pa_client::relay::Options::default());
        let (rid, j) = (rand::random::<[u8; 16]>(), rand::random::<[u8; 16]>());
        let p = pa_client::proto::relay::Pairing::from_j(Role::Initiator, &j);
        let w = pa_client::relay::connect_as(&path, &token, &rid, &p, &o, Some(&auth)).await.expect("auth web 以后只用令牌连 Relay");
        drop(w);

        let mut c = fast_conn(vec![path]);
        c.auth = Some(auth);
        let (cli, _s) = Client::start(Config::new("w1", c)).unwrap();
        wait_for("w1 带成员身份连上 /hub", Duration::from_secs(10), || {
            cli.current().is_some() && net.authed_open("w1", &fw.short())
        })
        .await;
        assert!(!net.token_open("w1"), "403 auth web 不该让 /hub 退回只用令牌");

        cli.close().await.unwrap();
        net.dev.close().await.unwrap();
    })
    .await;
}

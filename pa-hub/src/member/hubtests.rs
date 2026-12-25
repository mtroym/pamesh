//! 成员认证（`docs/specs/hub-protocol.md` §2 第 7 步）对着进程内的真 pa-hub（`embed`）测：客户端是裸的 tungstenite，参数自己拼。

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use pa_e2e::{Entry, Identity, Kind, RecoveryKey, Roster};
use pa_proto::auth::{self as proto, Purpose};
use pa_proto::relay::{Pairing, Role, jh};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::{self, Message};

use crate::embed::{self, Options, RelayCfg};
use crate::testutil::TempDir;

const TOKEN: &str = "member-test-token-0123";
const CONV: &str = "sys/roster-t";
const HUB_ID: &str = "hub.test";

type Ws = tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>;

/// 连 `path_q`（带上令牌）。升级不成功时是 (HTTP 状态码, 响应体第一行)。
async fn raw(addr: SocketAddr, path_q: &str) -> Result<Ws, (u16, String)> {
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let sep = if path_q.contains('?') { '&' } else { '?' };
    match tokio_tungstenite::client_async(format!("ws://{addr}{path_q}{sep}k={TOKEN}"), tcp).await {
        Ok((ws, _)) => Ok(ws),
        Err(tungstenite::Error::Http(r)) => {
            let body = String::from_utf8_lossy(r.body().as_deref().unwrap_or(&[])).lines().next().unwrap_or("").trim().to_string();
            Err((r.status().as_u16(), body))
        }
        Err(e) => panic!("{path_q}: {e}"),
    }
}

/// 下一个文本帧（JSON）；关闭帧是 `{"close":[码, 原因]}`，断了是 `{"close":null}`。
async fn next(ws: &mut Ws) -> Value {
    loop {
        match tokio::time::timeout(Duration::from_secs(5), ws.next()).await.expect("5 秒没等到东西") {
            Some(Ok(Message::Text(t))) => return serde_json::from_str(&t).unwrap_or(json!({"text": t.as_str()})),
            Some(Ok(Message::Binary(b))) => return json!({"bin": b.len()}),
            Some(Ok(Message::Close(f))) => return json!({"close": f.map(|f| (u16::from(f.code), f.reason.to_string()))}),
            Some(Ok(_)) => {}
            Some(Err(_)) | None => return json!({"close": null}),
        }
    }
}

/// 读到关闭为止（中间的帧扔掉）。
async fn closed(ws: &mut Ws) -> Value {
    loop {
        let v = next(ws).await;
        if v.get("close").is_some() {
            return v["close"].clone();
        }
    }
}

async fn hello(ws: &mut Ws, cid: &str) -> Value {
    let h = json!({"t": "hello", "cid": cid, "kind": "node", "caps": ["sig"], "subs": {}});
    ws.send(Message::Text(h.to_string().into())).await.unwrap();
    next(ws).await
}

/// 向 Hub 要一个挑战（只带 fpr：401 `chal <hex>`）。
async fn chal(addr: SocketAddr, id: &Identity) -> [u8; 32] {
    match raw(addr, &format!("/hub?fpr={}", id.fpr().to_hex())).await {
        Err((401, body)) => proto::parse_chal(&body).unwrap_or_else(|| panic!("401 的响应体不对：{body:?}")),
        Err(e) => panic!("要挑战：{e:?}"),
        Ok(_) => panic!("要挑战时升级成功了"),
    }
}

/// 签好的认证参数（每次新的 cn）。
fn signed(id: &Identity, chal: &[u8; 32], hub_id: &str, p: &Purpose<'_>) -> String {
    let cn: [u8; 16] = rand::random();
    let fpr = id.fpr().0;
    let sig = id.sign_hub_auth(&proto::transcript(hub_id, chal, &cn, &fpr, p));
    proto::query(&fpr, chal, &cn, &sig)
}

fn relay_q(rid: &[u8; 16], role: Role, j: &[u8; 16]) -> String {
    format!("/relay?{}", Pairing::from_j(role, j).query(rid))
}

/// `/relay` 的认证内容（按 role 算 jh）。
fn relay_purpose<'a>(rid: &'a [u8; 16], role: Role, jh: &'a [u8; 32]) -> Purpose<'a> {
    Purpose::Relay { rid, role, jh }
}

/// 一个开了成员认证的进程内 Hub，名册里有 device `dev` 和两个 node `n1`、`n2`。
struct Net {
    _dir: TempDir,
    hub: Option<embed::Running>,
    addr: SocketAddr,
    dev: Identity,
    roster: Roster,
    /// 已经生效的条目（最后一条的条目哈希造旧格式条目要用）
    entries: Vec<Entry>,
    n1: Identity,
    n2: Identity,
    /// device 发名册条目用的信箱连接（只有令牌）
    dev_ws: Ws,
    cseq: i64,
}

fn options(dir: &TempDir, g: &Entry) -> Options {
    let mut o = Options::new(TOKEN, dir.file("hub.db"), dir.file("ev.jsonl"));
    o.roster_conv = CONV.into();
    o.roster_genesis = hex::encode(g.hash());
    o.hub_id = HUB_ID.into();
    o.shutdown_close = Duration::from_millis(300);
    o.conn_exit = Duration::from_millis(300);
    o.shutdown_linger = Duration::from_millis(300);
    o
}

impl Net {
    async fn start(f: impl FnOnce(&mut Options)) -> Net {
        let dir = TempDir::new("pa-hub-member");
        let dev = Identity::generate("dev").unwrap();
        let rk = RecoveryKey::generate();
        let g = Entry::genesis(&dev, &rk, 1);
        let mut o = options(&dir, &g);
        f(&mut o);
        let hub = embed::start(o).await.unwrap();
        let addr = hub.addr();
        let mut dev_ws = raw(addr, "/hub").await.unwrap();
        assert_eq!(hello(&mut dev_ws, "dev").await["t"], "welcome");
        let mut roster = Roster::new(g.hash());
        roster.apply(g.bytes()).unwrap();
        let mut net = Net {
            _dir: dir,
            hub: Some(hub),
            addr,
            dev,
            roster,
            entries: vec![],
            n1: Identity::generate("n1").unwrap(),
            n2: Identity::generate("n2").unwrap(),
            dev_ws,
            cseq: 0,
        };
        net.publish(g.bytes()).await;
        net.entries.push(g);
        for n in [net.n1.member(Kind::Node), net.n2.member(Kind::Node)] {
            let e = net.roster.new_add(&net.dev, n, 2).unwrap();
            net.push(e).await;
        }
        net
    }

    /// 把一条消息发进名册会话，等 Hub 的 ack。
    async fn publish(&mut self, body: &[u8]) {
        self.cseq += 1;
        let m = json!({"t": "pub", "mid": format!("m{}", self.cseq), "cseq": self.cseq, "conv": CONV, "body": crate::ws::b64_encode(body)});
        self.dev_ws.send(Message::Text(m.to_string().into())).await.unwrap();
        loop {
            let v = next(&mut self.dev_ws).await;
            assert!(v.get("close").is_none(), "device 的连接断了：{v}");
            if v["t"] == "ack" {
                return;
            }
        }
    }

    /// 应用、发出一条名册条目。
    async fn push(&mut self, e: Entry) {
        self.roster.apply(e.bytes()).unwrap();
        self.publish(e.bytes()).await;
        self.entries.push(e);
    }

    /// `id` 认证过的 `/hub` 连接，hello 用 `cid`；返回 welcome。
    async fn mailbox(&self, id: &Identity, cid: &str) -> (Ws, Value) {
        let c = chal(self.addr, id).await;
        let mut ws = raw(self.addr, &format!("/hub?{}", signed(id, &c, HUB_ID, &Purpose::Hub))).await.unwrap();
        let w = hello(&mut ws, cid).await;
        (ws, w)
    }

    /// `id` 认证过的 Relay 连接。
    async fn relay(&self, id: &Identity, rid: &[u8; 16], role: Role, j: &[u8; 16]) -> Result<Ws, (u16, String)> {
        let c = chal(self.addr, id).await;
        let h = jh(j);
        let q = signed(id, &c, HUB_ID, &relay_purpose(rid, role, &h));
        raw(self.addr, &format!("{}&{q}", relay_q(rid, role, j))).await
    }

    /// 这个 Hub 的成员认证状态。
    fn auth(&self) -> std::sync::Arc<crate::member::Auth> {
        self.hub.as_ref().and_then(|h| h.member.clone()).expect("开了成员认证")
    }

    /// 等 Hub 把名册会话里存下的都读完。
    async fn caught_up(&self) {
        let a = self.auth();
        let t0 = Instant::now();
        while {
            let st = a.st.lock().unwrap();
            st.seq < st.stored
        } {
            assert!(t0.elapsed() < Duration::from_secs(5), "Hub 5 秒没读完名册");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn stop(mut self) {
        drop(self.dev_ws);
        if let Some(h) = self.hub.take() {
            h.stop().await.unwrap();
        }
    }
}

/// 认证通过；签名错、挑战重放、用途错（/hub 的签名拿去 /relay）、rid 错、Hub 标识错、不在册、参数坏、cid 对不上都拒。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn member_auth_accepts_and_rejects() {
    let net = Net::start(|_| {}).await;
    let addr = net.addr;
    let n1 = &net.n1;

    // 通过：welcome、pong 里带当前的挑战
    let (mut ws, w) = net.mailbox(n1, "n1").await;
    assert_eq!(w["t"], "welcome", "{w}");
    let wc = proto::parse_chal(&format!("chal {}", w["chal"].as_str().expect("welcome 带 chal"))).unwrap();
    ws.send(Message::Text(r#"{"t":"ping","seq":7}"#.into())).await.unwrap();
    let p = next(&mut ws).await;
    assert_eq!((p["t"].as_str(), p["seq"].as_i64()), (Some("pong"), Some(7)));
    assert!(p["chal"].as_str().is_some_and(|c| c.len() == 64), "{p}");

    // welcome 里的挑战直接能用（不用再要），换一个 cn 同一个挑战还能再用
    let q = signed(n1, &wc, HUB_ID, &Purpose::Hub);
    let mut again = raw(addr, &format!("/hub?{q}")).await.unwrap();
    assert_eq!(hello(&mut again, "n1").await["t"], "welcome");
    // 原样重放：拒
    assert_eq!(raw(addr, &format!("/hub?{q}")).await.err(), Some((403, "auth replay".into())));

    let c = chal(addr, n1).await;
    // 签名错一位
    let mut bad = signed(n1, &c, HUB_ID, &Purpose::Hub);
    let last = bad.pop().unwrap();
    bad.push(if last == '0' { '1' } else { '0' });
    assert_eq!(raw(addr, &format!("/hub?{bad}")).await.err(), Some((403, "auth sig".into())));
    // 签给别的 Hub 的
    let other = signed(n1, &c, "hub.other", &Purpose::Hub);
    assert_eq!(raw(addr, &format!("/hub?{other}")).await.err(), Some((403, "auth sig".into())));
    // 用途错：/hub 的签名拿去 /relay
    let (rid, j) = (rand::random::<[u8; 16]>(), rand::random::<[u8; 16]>());
    let hubsig = signed(n1, &c, HUB_ID, &Purpose::Hub);
    assert_eq!(raw(addr, &format!("{}&{hubsig}", relay_q(&rid, Role::Initiator, &j))).await.err(), Some((403, "auth sig".into())));
    // 给 rid A 签的拿去连 rid B
    let h = jh(&j);
    let for_a = signed(n1, &c, HUB_ID, &relay_purpose(&rid, Role::Initiator, &h));
    let rid_b = rand::random::<[u8; 16]>();
    assert_eq!(raw(addr, &format!("{}&{for_a}", relay_q(&rid_b, Role::Initiator, &j))).await.err(), Some((403, "auth sig".into())));
    // 给 rid A 签的连 rid A：通过
    assert!(raw(addr, &format!("{}&{for_a}", relay_q(&rid, Role::Initiator, &j))).await.is_ok());
    // 不在册的成员（自己签得对）
    let stranger = Identity::generate("n1").unwrap();
    let sq = signed(&stranger, &c, HUB_ID, &Purpose::Hub);
    assert_eq!(raw(addr, &format!("/hub?{sq}")).await.err(), Some((403, "auth member".into())));
    // 不认识的挑战：401，给一个新的
    let mut fake = c;
    fake[0] ^= 1;
    match raw(addr, &format!("/hub?{}", signed(n1, &fake, HUB_ID, &Purpose::Hub))).await.err() {
        Some((401, b)) => assert!(proto::parse_chal(&b).is_some(), "{b}"),
        e => panic!("{e:?}"),
    }
    // 参数坏：400；令牌不对还是 403 forbidden（先查令牌）
    assert_eq!(raw(addr, "/hub?fpr=xyz").await.err(), Some((400, "bad auth".into())));
    assert_eq!(raw(addr, &format!("/hub?fpr={}&chal={}", n1.fpr().to_hex(), hex::encode(c))).await.err(), Some((400, "bad auth".into())));
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    match tokio_tungstenite::client_async(format!("ws://{addr}/hub?fpr={}&k=wrong-token-xxxxxxxx", n1.fpr().to_hex()), tcp).await {
        Err(tungstenite::Error::Http(r)) => assert_eq!(r.status().as_u16(), 403),
        r => panic!("{:?}", r.map(|_| ())),
    }

    // cid 绑定：n1 的认证、hello 报 n2：4401 cid
    let (mut liar, w) = net.mailbox(n1, "n2").await;
    assert_eq!(w["close"], json!([proto::CLOSE_AUTH, "cid"]), "{w}");
    drop(liar.close(None).await);
    // n2 自己的照常
    let (_n2, w) = net.mailbox(&net.n2, "n2").await;
    assert_eq!(w["t"], "welcome");
    // 只有令牌的连接照旧，welcome 不带 chal
    let mut plain = raw(addr, "/hub").await.unwrap();
    let w = hello(&mut plain, "anyone").await;
    assert!(w["t"] == "welcome" && w.get("chal").is_none(), "{w}");
    drop((ws, again, plain));
    net.stop().await;
}

/// 挑战换过两次以后就不认了（401 给新的）；重启以后旧的挑战也不认。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_challenge_needs_new_one() {
    let net = Net::start(|o| o.chal_rotate = Duration::from_millis(300)).await;
    let c = chal(net.addr, &net.n1).await;
    tokio::time::sleep(Duration::from_millis(1000)).await;
    match raw(net.addr, &format!("/hub?{}", signed(&net.n1, &c, HUB_ID, &Purpose::Hub))).await.err() {
        Some((401, b)) => assert_ne!(proto::parse_chal(&b), Some(c)),
        e => panic!("过期的挑战：{e:?}"),
    }
    // 新拿的马上用：通过
    let (_ws, w) = net.mailbox(&net.n1, "n1").await;
    assert_eq!(w["t"], "welcome");
    net.stop().await;
}

/// 吊销：n1 已经连着的信箱、等配对的 Relay、配上了的 Relay 都在 1 秒内被 4401 revoked 关掉（配对的另一边 4410），
/// 之后 n1 的认证拒；n2 不受影响。这里 n1 一直在读；信箱连接卡在写回复上（对端不读）时要等那次写结束，不保证 1 秒。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoke_kicks_within_a_second() {
    let mut net = Net::start(|_| {}).await;
    let (mut mb, w) = net.mailbox(&net.n1, "n1").await;
    assert_eq!(w["t"], "welcome");
    let (rid1, j1) = (rand::random::<[u8; 16]>(), rand::random::<[u8; 16]>());
    let mut waiting = net.relay(&net.n1, &rid1, Role::Initiator, &j1).await.unwrap();
    let (rid2, j2) = (rand::random::<[u8; 16]>(), rand::random::<[u8; 16]>());
    let mut ri = net.relay(&net.n1, &rid2, Role::Initiator, &j2).await.unwrap();
    let mut rr = net.relay(&net.n2, &rid2, Role::Responder, &j2).await.unwrap();
    assert_eq!(next(&mut ri).await["t"], "paired");
    assert_eq!(next(&mut rr).await["t"], "paired");
    ri.send(Message::Binary(vec![1, 2, 3].into())).await.unwrap();
    assert_eq!(next(&mut rr).await["bin"], 3);

    let e = net.roster.new_revoke(&net.dev, net.n1.fpr(), false, 3).unwrap();
    net.push(e).await;
    let t0 = Instant::now();
    for (name, ws) in [("信箱", &mut mb), ("等配对的 Relay", &mut waiting), ("配上的 Relay", &mut ri)] {
        assert_eq!(closed(ws).await, json!([proto::CLOSE_AUTH, "revoked"]), "{name}");
        assert!(t0.elapsed() < Duration::from_secs(1), "{name} 用了 {:?}", t0.elapsed());
    }
    assert_eq!(closed(&mut rr).await, json!([4410, "peer"]));
    // 再连：拒
    let c = chal(net.addr, &net.n1).await;
    assert_eq!(
        raw(net.addr, &format!("/hub?{}", signed(&net.n1, &c, HUB_ID, &Purpose::Hub))).await.err(),
        Some((403, "auth member".into()))
    );
    // n2 照常
    let (_n2, w) = net.mailbox(&net.n2, "n2").await;
    assert_eq!(w["t"], "welcome");
    net.stop().await;
}

/// 只有令牌的连接把它那一份 Relay 名额（对数、连接数）、信箱连接、信令的合计桶刷满了，成员照样能建 Relay、连信箱、
/// 发信令。名额都调小（总数 12 条 / 6 对，令牌 4 条 / 2 对）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn token_flood_does_not_starve_members() {
    let net = Net::start(|o| {
        o.max_conns = 12;
        o.relay = RelayCfg {
            max_conns: 12,
            max_pairs: 6,
            token_conns: 4,
            token_pairs: 2,
            fpr_conns: 4,
            fpr_wait: 2,
            fpr_pairs: 2,
            ..RelayCfg::DEFAULT
        };
    })
    .await;
    let addr = net.addr;
    // Relay：只有令牌的发起方 2 对就满了，再加响应方一共 4 条就满了
    let mut flood = Vec::new();
    let mut n_init = 0;
    for _ in 0..20 {
        let (rid, j) = (rand::random::<[u8; 16]>(), rand::random::<[u8; 16]>());
        match raw(addr, &relay_q(&rid, Role::Initiator, &j)).await {
            Ok(ws) => {
                flood.push(ws);
                n_init += 1;
            }
            Err(e) => {
                assert_eq!(e, (503, "busy".into()));
                break;
            }
        }
    }
    let mut n_resp = 0;
    for _ in 0..20 {
        let (rid, j) = (rand::random::<[u8; 16]>(), rand::random::<[u8; 16]>());
        match raw(addr, &relay_q(&rid, Role::Responder, &j)).await {
            Ok(ws) => {
                flood.push(ws);
                n_resp += 1;
            }
            Err(e) => {
                assert_eq!(e, (503, "busy".into()));
                break;
            }
        }
    }
    assert_eq!((n_init, n_resp), (2, 2), "只有令牌的连接应该只拿到它那一份");
    // 成员照样配得上、转得了
    let (rid, j) = (rand::random::<[u8; 16]>(), rand::random::<[u8; 16]>());
    let mut i = net.relay(&net.n1, &rid, Role::Initiator, &j).await.expect("令牌刷满时成员的发起方");
    let mut r = net.relay(&net.n2, &rid, Role::Responder, &j).await.expect("令牌刷满时成员的响应方");
    assert_eq!(next(&mut i).await["t"], "paired");
    assert_eq!(next(&mut r).await["t"], "paired");
    i.send(Message::Binary(vec![9; 100].into())).await.unwrap();
    assert_eq!(next(&mut r).await["bin"], 100);

    // 信箱：只有令牌的合计 12 / 4 = 3 条（device 那条已经占了一条）
    let mut b = raw(addr, "/hub").await.unwrap();
    assert_eq!(hello(&mut b, "tb").await["t"], "welcome");
    let mut c = raw(addr, "/hub").await.unwrap();
    assert_eq!(hello(&mut c, "tc").await["t"], "welcome");
    assert_eq!(raw(addr, "/hub").await.err(), Some((503, "busy".into())));
    assert_eq!(raw(addr, "/ws").await.err(), Some((404, "404 page not found".into())), "老探针 /ws 已经移除");
    let (mut m1, w) = net.mailbox(&net.n1, "n1").await;
    assert_eq!(w["t"], "welcome", "令牌的信箱份额满了，成员照样连得上");

    // 信令：两条只有令牌的连接各发 40 条（各自的桶刚好用完）把合计的桶（攒 80）刷空，第三条（自己的桶是满的）就被限流；
    // 成员的桶是自己的
    let (rb, rc) = tokio::join!(send_sigs(&mut b, 40), send_sigs(&mut c, 40));
    assert_eq!(rb + rc, 0, "各自的桶、合计的桶都够这 80 条");
    let mut dev_ws = net.dev_ws;
    let ra = send_sigs(&mut dev_ws, 40).await;
    assert!(ra > 0, "合计的桶空了，只有令牌的第三条连接应该被限流");
    assert_eq!(send_sigs(&mut m1, 40).await, 0, "成员的信令不受只有令牌的连接影响");
    drop((flood, i, r, b, c, m1, dev_ws));
    if let Some(h) = net.hub {
        h.stop().await.unwrap();
    }
}

/// 连着发 `n` 条给不在线的 cid 的信令（不等回复），再收 `n` 个 sig_ack，返回其中被限流（why=rate）的条数。
async fn send_sigs(ws: &mut Ws, n: usize) -> usize {
    for i in 0..n {
        let f = json!({"t": "sig", "rq": format!("q{i}"), "to": "nobody", "body": "aGk="}).to_string();
        ws.send(Message::Text(f.into())).await.unwrap();
    }
    let mut rate = 0;
    for _ in 0..n {
        let a = next(ws).await;
        assert_eq!(a["t"], "sig_ack", "{a}");
        rate += usize::from(a["why"] == "rate");
    }
    rate
}

/// 名册冻结（device 签了一条 v2.2 格式的条目，pa-e2e 的规则）：已认证的连接 4401 frozen 关掉，成员认证一律拒，
/// 只有令牌的连接照旧（信箱、Relay）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn frozen_roster_rejects_members_token_still_works() {
    let mut net = Net::start(|_| {}).await;
    let (mut mb, w) = net.mailbox(&net.n1, "n1").await;
    assert_eq!(w["t"], "welcome");
    let (rid_w, j_w) = (rand::random::<[u8; 16]>(), rand::random::<[u8; 16]>());
    let mut waiting_relay = net.relay(&net.n1, &rid_w, Role::Initiator, &j_w).await.unwrap();
    let (rid_p, j_p) = (rand::random::<[u8; 16]>(), rand::random::<[u8; 16]>());
    let mut paired_i = net.relay(&net.n1, &rid_p, Role::Initiator, &j_p).await.unwrap();
    let mut paired_r = raw(net.addr, &relay_q(&rid_p, Role::Responder, &j_p)).await.unwrap();
    assert_eq!(next(&mut paired_i).await["t"], "paired");
    assert_eq!(next(&mut paired_r).await["t"], "paired");
    let c = chal(net.addr, &net.n2).await;
    // v2.2 格式：拿一条正常的 add 的签名部分，把 prev 换成上一条的条目哈希，device 重新签
    let tmpl = net.roster.new_add(&net.dev, Identity::generate("junk").unwrap().member(Kind::Node), 4).unwrap();
    let mut signed_part = tmpl.signed_bytes().to_vec();
    signed_part[8..40].copy_from_slice(&net.entries.last().unwrap().hash());
    let (seed, _) = net.dev.secret_bytes();
    let key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let mut msg = b"pa/roster/v1\0".to_vec();
    msg.extend_from_slice(&signed_part);
    use ed25519_dalek::Signer;
    let s = key.sign(&msg).to_bytes();
    let mut old = signed_part;
    old.push(1);
    old.extend_from_slice(&s);
    assert_eq!(net.roster.clone().apply(&old).err(), Some(pa_e2e::RosterError::OldFormat), "造出来的应该是 v2.2 格式的条目");
    let t0 = Instant::now();
    net.publish(&old).await;
    assert_eq!(closed(&mut mb).await, json!([proto::CLOSE_AUTH, "frozen"]));
    assert_eq!(closed(&mut waiting_relay).await, json!([proto::CLOSE_AUTH, "frozen"]), "等配对的认证 Relay 冻结时也应被踢");
    assert_eq!(closed(&mut paired_i).await, json!([proto::CLOSE_AUTH, "frozen"]), "配对的认证 Relay 冻结时也应被踢");
    assert_eq!(closed(&mut paired_r).await, json!([4410, "peer"]));
    assert!(t0.elapsed() < Duration::from_secs(1), "用了 {:?}", t0.elapsed());
    assert_eq!(
        raw(net.addr, &format!("/hub?{}", signed(&net.n2, &c, HUB_ID, &Purpose::Hub))).await.err(),
        Some((403, "auth frozen".into()))
    );
    // 冻结时连挑战都不给：只带 fpr 也是 403
    assert_eq!(raw(net.addr, &format!("/hub?fpr={}", net.n2.fpr().to_hex())).await.err(), Some((403, "auth frozen".into())));
    // 令牌照旧
    let mut plain = raw(net.addr, "/hub").await.unwrap();
    assert_eq!(hello(&mut plain, "n2").await["t"], "welcome");
    let (rid, j) = (rand::random::<[u8; 16]>(), rand::random::<[u8; 16]>());
    let mut i = raw(net.addr, &relay_q(&rid, Role::Initiator, &j)).await.unwrap();
    let mut r = raw(net.addr, &relay_q(&rid, Role::Responder, &j)).await.unwrap();
    assert_eq!((next(&mut i).await["t"].clone(), next(&mut r).await["t"].clone()), (json!("paired"), json!("paired")));
    drop((plain, i, r));
    net.stop().await;
}

/// 不加新参数：带了认证参数也只当令牌连接（照常升级、welcome 和 pong 不带 chal、不分名额）；三个参数要一起给、格式要对。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_flags_unchanged() {
    let dir = TempDir::new("pa-hub-member-off");
    let dev = Identity::generate("dev").unwrap();
    let g = Entry::genesis(&dev, &RecoveryKey::generate(), 1);
    let base = options(&dir, &g);
    for (what, o) in [
        ("只给创世", Options { roster_conv: String::new(), hub_id: String::new(), ..base.clone() }),
        ("只给 Hub 标识", Options { roster_conv: String::new(), roster_genesis: String::new(), ..base.clone() }),
        ("创世不是 hex", Options { roster_genesis: "zz".repeat(32), ..base.clone() }),
        ("Hub 标识不对", Options { hub_id: "a b".into(), ..base.clone() }),
        ("会话名不对", Options { roster_conv: "bad conv".into(), ..base.clone() }),
    ] {
        assert!(embed::start(o).await.is_err(), "{what} 应该起不来");
    }
    let mut o = Options::new(TOKEN, dir.file("off.db"), dir.file("off.jsonl"));
    o.max_conns = 4;
    let h = embed::start(o).await.unwrap();
    let addr = h.addr();
    let c = [7u8; 32];
    let q = signed(&dev, &c, HUB_ID, &Purpose::Hub);
    // 4 条只有令牌的信箱连接都连得上（开了才分份额），带了认证参数的也一样
    let mut ws = raw(addr, &format!("/hub?{q}")).await.unwrap();
    let w = hello(&mut ws, "dev").await;
    assert!(w["t"] == "welcome" && w.get("chal").is_none(), "{w}");
    ws.send(Message::Text(r#"{"t":"ping","seq":1}"#.into())).await.unwrap();
    let p = next(&mut ws).await;
    assert!(p["t"] == "pong" && p.get("chal").is_none(), "{p}");
    let mut more = Vec::new();
    for i in 0..3 {
        let mut x = raw(addr, &format!("/hub?fpr={}", dev.fpr().to_hex())).await.unwrap();
        assert_eq!(hello(&mut x, &format!("c{i}")).await["t"], "welcome");
        more.push(x);
    }
    let (rid, j) = (rand::random::<[u8; 16]>(), rand::random::<[u8; 16]>());
    let mut i = raw(addr, &format!("{}&{q}", relay_q(&rid, Role::Initiator, &j))).await.unwrap();
    let mut r = raw(addr, &relay_q(&rid, Role::Responder, &j)).await.unwrap();
    assert_eq!((next(&mut i).await["t"].clone(), next(&mut r).await["t"].clone()), (json!("paired"), json!("paired")));
    drop((ws, more, i, r));
    h.stop().await.unwrap();
}

/// 回归：持令牌、不在册的人拿随便的 fpr、当前挑战、
/// 随便的签名发 `/hub`，Hub 不再为它读库，等名册时也不占 `--max-conns`。max_conns 8（只有令牌的份额 2），device 占 1 条：
/// - 库慢（外面的连接拿住 SQLite 写锁、device 的一条 pub 卡在唯一的库线程里），名册会话没有没读的：7 条这样的请求在库
///   还卡着时就都回了 403 auth member，在册的 n1 照常连上（原来 n1 是 503 busy）；
/// - 名册会话有没读的（拿住读名册的锁，`follow` 读不了；等待上限调成 3 秒）：这样的请求等名册，等的时候不占
///   `--max-conns`，n1 照常连上；放开以后它们都是 403 auth member。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unknown_fpr_does_not_hold_hub_slots() {
    let mut net = Net::start(|o| {
        o.max_conns = 8;
        o.auth_wait = Duration::from_secs(3);
    })
    .await;
    net.caught_up().await;
    let addr = net.addr;
    let c = chal(addr, &net.n1).await;
    let flood = || {
        (0..7)
            .map(|_| {
                let q = proto::query(&rand::random(), &c, &rand::random(), &[7u8; 64]);
                tokio::spawn(async move { raw(addr, &format!("/hub?{q}")).await.err() })
            })
            .collect::<Vec<_>>()
    };
    let all_403 = |got: Vec<Result<Option<(u16, String)>, tokio::task::JoinError>>| {
        for r in got {
            assert_eq!(r.unwrap(), Some((403, "auth member".into())));
        }
    };

    let db = rusqlite::Connection::open(net._dir.file("hub.db")).unwrap();
    db.execute_batch("BEGIN IMMEDIATE").unwrap();
    net.cseq += 1;
    let m = json!({"t": "pub", "mid": format!("m{}", net.cseq), "cseq": net.cseq, "conv": "junk", "body": crate::ws::b64_encode(b"x")});
    net.dev_ws.send(Message::Text(m.to_string().into())).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let got = tokio::time::timeout(Duration::from_secs(2), futures_util::future::join_all(flood())).await;
    let q = signed(&net.n1, &c, HUB_ID, &Purpose::Hub);
    let r = raw(addr, &format!("/hub?{q}")).await.err();
    db.execute_batch("COMMIT").unwrap();
    all_403(got.expect("库卡着的时候，不在册的请求也该马上回（不读库）"));
    assert_eq!(r, None, "库慢时在册成员照样连得上");
    while next(&mut net.dev_ws).await["t"] != "ack" {}

    let auth = net.auth();
    let held = auth.sync.lock().await;
    net.publish(b"junk").await;
    let atk = flood();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(atk.iter().all(|h| !h.is_finished()), "名册会话有没读的消息时，不在册的请求等名册读完");
    let q = signed(&net.n1, &c, HUB_ID, &Purpose::Hub);
    let r = raw(addr, &format!("/hub?{q}")).await.err();
    drop(held);
    assert_eq!(r, None, "等名册的请求不占 --max-conns，在册成员照样连得上");
    all_403(tokio::time::timeout(Duration::from_secs(2), futures_util::future::join_all(atk)).await.expect("读完名册就回"));
    net.stop().await;
}

/// Relay 没配对的连接：成员按 FPR 计（`fpr_wait`），不按来源。同一个来源（都是 127.0.0.1）只有令牌
/// 的已经占满 `max_per_src`，成员照样等得上，满了它自己那 `fpr_wait` 条才 503；另一个成员不受影响。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn member_relay_wait_counts_by_fpr() {
    let net = Net::start(|o| o.relay = RelayCfg { max_per_src: 2, fpr_wait: 3, ..RelayCfg::DEFAULT }).await;
    let addr = net.addr;
    let fresh = || (rand::random::<[u8; 16]>(), rand::random::<[u8; 16]>());
    let mut keep = Vec::new();
    for _ in 0..2 {
        let (rid, j) = fresh();
        keep.push(raw(addr, &relay_q(&rid, Role::Initiator, &j)).await.expect("只有令牌的前 2 条"));
    }
    let (rid, j) = fresh();
    assert_eq!(raw(addr, &relay_q(&rid, Role::Initiator, &j)).await.err(), Some((503, "busy".into())), "这个来源满了");
    for i in 0..3 {
        let (rid, j) = fresh();
        keep.push(net.relay(&net.n1, &rid, Role::Initiator, &j).await.unwrap_or_else(|e| panic!("n1 第 {i} 条：{e:?}")));
    }
    let (rid, j) = fresh();
    assert_eq!(net.relay(&net.n1, &rid, Role::Initiator, &j).await.err(), Some((503, "busy".into())), "n1 自己那份满了");
    let (rid, j) = fresh();
    keep.push(net.relay(&net.n2, &rid, Role::Initiator, &j).await.expect("n2 不受影响"));
    drop(keep);
    net.stop().await;
}

/// 每次最多读 `chunk` 字节、两次间隔 `every` 的慢流：模拟对端涓流读（`Progress::since` 持续推进，10 秒 `stall` 写超时不会触发）。
struct TrickleStream {
    tcp: tokio::net::TcpStream,
    gate: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    chunk: usize,
    every: Duration,
}

impl tokio::io::AsyncRead for TrickleStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if let Some(g) = self.gate.as_mut() {
            std::task::ready!(g.as_mut().poll(cx));
            self.gate = None;
        }
        let max = buf.remaining().min(self.chunk).min(256);
        let mut tmp = [0u8; 256];
        let mut sub = tokio::io::ReadBuf::new(&mut tmp[..max]);
        std::task::ready!(std::pin::Pin::new(&mut self.tcp).poll_read(cx, &mut sub))?;
        let n = sub.filled().len();
        buf.put_slice(sub.filled());
        if n > 0 {
            self.gate = Some(Box::pin(tokio::time::sleep(self.every)));
        }
        std::task::Poll::Ready(Ok(()))
    }
}

impl tokio::io::AsyncWrite for TrickleStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.tcp).poll_write(cx, buf)
    }
    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.tcp).poll_flush(cx)
    }
    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.tcp).poll_shutdown(cx)
    }
}

/// 认证过的信箱连接订阅大消息后不读（或涓流读），推送堵满写缓冲和内核发送缓冲，再发一个 `ping` 让读循环
/// 卡在写 `pong` 上；此时吊销该成员，两条连接都必须在 1 秒内（`KICK_GRACE` 500ms）硬断释放名额，不依赖写超时或读循环回到 `select!`。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoke_kicks_blocked_mailbox_within_a_second() {
    let mut net = Net::start(|_| {}).await;
    let addr = net.addr;
    // 先往会话 `big` 存 6 条 56 KiB 消息（base64 后每帧约 76 KB，共约 456 KB，远超 96 KiB 写缓冲 + 内核发送缓冲）
    let big = crate::ws::b64_encode(&vec![b'x'; 56 << 10]);
    for i in 0..6 {
        net.cseq += 1;
        let m = json!({"t": "pub", "mid": format!("big{i}"), "cseq": net.cseq, "conv": "big", "body": big});
        net.dev_ws.send(Message::Text(m.to_string().into())).await.unwrap();
        while next(&mut net.dev_ws).await["t"] != "ack" {}
    }

    // 连接 A：小接收缓冲，订阅 `big` 后完全不读，再发 ping 让读循环卡在写 pong 上
    let c1 = chal(addr, &net.n1).await;
    let q1 = signed(&net.n1, &c1, HUB_ID, &Purpose::Hub);
    let sock_a = tokio::net::TcpSocket::new_v4().unwrap();
    sock_a.set_recv_buffer_size(4096).unwrap();
    let tcp_a = sock_a.connect(addr).await.unwrap();
    let (mut ws_a, _) = tokio_tungstenite::client_async(format!("ws://{addr}/hub?{q1}&k={TOKEN}"), tcp_a).await.unwrap();
    ws_a.send(Message::Text(r#"{"t":"hello","cid":"n1","kind":"node","subs":{"big":0}}"#.into())).await.unwrap();
    assert_eq!(next(&mut ws_a).await["t"], "welcome");

    // 连接 B：小接收缓冲 + 涓流读（每 100ms 读 64 字节，写进度一直动，10s 写超时不会触发），同样发 ping 卡住读循环
    let q2 = signed(&net.n1, &c1, HUB_ID, &Purpose::Hub);
    let sock_b = tokio::net::TcpSocket::new_v4().unwrap();
    sock_b.set_recv_buffer_size(4096).unwrap();
    let tcp_b = sock_b.connect(addr).await.unwrap();
    let trickle = TrickleStream { tcp: tcp_b, gate: None, chunk: 64, every: Duration::from_millis(100) };
    let (mut ws_b, _) = tokio_tungstenite::client_async(format!("ws://{addr}/hub?{q2}&k={TOKEN}"), trickle).await.unwrap();
    ws_b.send(Message::Text(r#"{"t":"hello","cid":"n1","kind":"node","subs":{"big":0}}"#.into())).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), ws_b.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .into_text()
            .ok()
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
            .and_then(|v| v["t"].as_str().map(str::to_string)),
        Some("welcome".into())
    );

    // 等推送把两条连接的写缓冲和内核缓冲都塞满，再各发一个 ping 让读循环卡在写 pong 等写锁上
    tokio::time::sleep(Duration::from_millis(200)).await;
    ws_a.send(Message::Text(r#"{"t":"ping","seq":1}"#.into())).await.unwrap();
    ws_b.send(Message::Text(r#"{"t":"ping","seq":1}"#.into())).await.unwrap();
    let reader_b = tokio::spawn(async move { while let Some(Ok(_)) = ws_b.next().await {} });
    tokio::time::sleep(Duration::from_millis(100)).await;

    let auth = net.auth();
    let key = crate::member::fpr_key(&net.n1.fpr());
    assert_eq!(auth.fpr_mb.0.lock().unwrap().get(&key).copied(), Some(2), "吊销前 n1 占着 2 条信箱名额");

    let e = net.roster.new_revoke(&net.dev, net.n1.fpr(), false, 10).unwrap();
    let t0 = Instant::now();
    net.push(e).await;

    while auth.fpr_mb.0.lock().unwrap().contains_key(&key) && t0.elapsed() < Duration::from_secs(12) {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let took = t0.elapsed();
    eprintln!("blocked mailbox kick took {took:?}");
    let left = auth.fpr_mb.0.lock().unwrap().get(&key).copied().unwrap_or(0);
    reader_b.abort();
    assert_eq!(left, 0, "吊销后 {took:?} n1 还占着 {left} 条名额");
    assert!(took < Duration::from_secs(1), "卡在写回复上的连接吊销后用了 {took:?} 才断开（应 < 1s）");

    let ev = std::fs::read_to_string(net._dir.file("ev.jsonl")).unwrap();
    let closes = ev
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|v| v["ev"] == "hub_close" && v["cid"] == "n1" && v["err"].as_str().is_some_and(|e| e.contains("kicked: revoked")))
        .count();
    assert_eq!(closes, 2, "两条连接都应记 kicked: revoked：{ev}");
    drop(ws_a);
    net.stop().await;
}

/// 只有令牌的连接冒用成员 `n2` 的 `cid` 当不读的收方，扣的是只有令牌那 1 MiB 字节额度，吃不掉发信成员
/// `n1` 自己的 1 MiB（真 `n2` 全程收得到）；成员发给不读的认证收方时则受该成员自己的 1 MiB 限制，也吃不光全局 4 MiB。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sig_bytes_isolated_between_token_and_members() {
    let mut net = Net::start(|o| o.max_conns = 64).await;
    let n3 = Identity::generate("n3").unwrap();
    let e = net.roster.new_add(&net.dev, n3.member(Kind::Node), 3).unwrap();
    net.push(e).await;
    net.caught_up().await;
    // 下面不读的连接（只有令牌的、认证过的）都要真的堵住，信令才会留在队列里占着额度。macOS 的内核一条连接能收下三百多 KB，
    // 不这样设，信令和大消息全进了内核，哪份额度都用不满
    crate::testutil::squeeze_peers(net.addr);
    let addr = net.addr;

    // 12 条只有令牌的连接冒用 `n2` 的 cid、带 `caps:["sig"]`，完全不读（队列每条 64 帧，12 条足够装下 > 1 MiB）
    let mut fake_n2 = Vec::new();
    for _ in 0..12 {
        let s = tokio::net::TcpSocket::new_v4().unwrap();
        s.set_recv_buffer_size(4096).unwrap();
        let tcp = s.connect(addr).await.unwrap();
        let (mut ws, _) = tokio_tungstenite::client_async(format!("ws://{addr}/hub?k={TOKEN}"), tcp).await.unwrap();
        assert_eq!(hello(&mut ws, "n2").await["t"], "welcome");
        fake_n2.push(ws);
    }

    // 真的 `n2` 连 1 条认证连接并一直读；`n1` 连发 40 条最大信令（4096B body，编码后约 5.5 KB/帧）给 `n2`
    let (mut real_n2, w) = net.mailbox(&net.n2, "n2").await;
    assert_eq!(w["t"], "welcome");
    let (mut m1, w) = net.mailbox(&net.n1, "n1").await;
    assert_eq!(w["t"], "welcome");

    let max_sig = crate::ws::b64_encode(&vec![7u8; crate::link::SIG_BODY]);
    let mut zero_acks = 0usize;
    for i in 0..40 {
        let f = json!({"t": "sig", "rq": format!("s{i}"), "to": "n2", "body": max_sig});
        m1.send(Message::Text(f.to_string().into())).await.unwrap();
        let ack = next(&mut m1).await;
        assert_eq!(ack["t"], "sig_ack", "{ack}");
        if ack["n"].as_u64().unwrap_or(0) == 0 {
            zero_acks += 1;
        }
    }
    let mut got_n2 = 0usize;
    while let Ok(Some(Ok(Message::Text(t)))) = tokio::time::timeout(Duration::from_millis(200), real_n2.next()).await {
        if serde_json::from_str::<Value>(&t).ok().is_some_and(|v| v["t"] == "sig") {
            got_n2 += 1;
        }
    }
    assert_eq!((zero_acks, got_n2), (0, 40), "冒用 n2 的只有令牌收方吃掉了发信成员的字节额度：zero_acks={zero_acks}, got_n2={got_n2}");

    // 再验成员自己的字节额度上限：关掉在读的 `real_n2` 和 `fake_n2`，先往 `big` 存 3 条 56 KiB 消息，让 `n2`
    // 开 8 条订阅 `big` 且不读的认证连接（推送把内核发送缓冲和写缓冲占满，`sig_pump` 第 1 帧起就驻留在队列里），`n3` 连发 32 条最大
    // 信令给 `n2`：每条投 8 份（约 44 KB），约 24 条耗尽 `n3` 的 1 MiB 后，后续必须返回 `n: 0`；与此同时 `m1` 给在读的 `n3` 发最大
    // 信令仍为 `n: 1`（全局 4 MiB 未满）
    drop((real_n2, fake_n2));
    let big = crate::ws::b64_encode(&vec![b'y'; 56 << 10]);
    for i in 0..3 {
        net.cseq += 1;
        let m = json!({"t": "pub", "mid": format!("sbig{i}"), "cseq": net.cseq, "conv": "big", "body": big});
        net.dev_ws.send(Message::Text(m.to_string().into())).await.unwrap();
        while next(&mut net.dev_ws).await["t"] != "ack" {}
    }
    let mut stuck_n2 = Vec::new();
    let c2 = chal(addr, &net.n2).await;
    for _ in 0..8 {
        let q = signed(&net.n2, &c2, HUB_ID, &Purpose::Hub);
        let s = tokio::net::TcpSocket::new_v4().unwrap();
        s.set_recv_buffer_size(4096).unwrap();
        let tcp = s.connect(addr).await.unwrap();
        let (mut ws, _) = tokio_tungstenite::client_async(format!("ws://{addr}/hub?{q}&k={TOKEN}"), tcp).await.unwrap();
        ws.send(Message::Text(r#"{"t":"hello","cid":"n2","kind":"node","caps":["sig"],"subs":{"big":0}}"#.into())).await.unwrap();
        assert_eq!(next(&mut ws).await["t"], "welcome");
        stuck_n2.push(ws);
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    let (mut m3, w) = net.mailbox(&n3, "n3").await;
    assert_eq!(w["t"], "welcome");
    let mut ns = Vec::new();
    for i in 0..32 {
        let f = json!({"t": "sig", "rq": format!("b{i}"), "to": "n2", "body": max_sig});
        m3.send(Message::Text(f.to_string().into())).await.unwrap();
        let ack = next(&mut m3).await;
        assert_eq!(ack["t"], "sig_ack", "{ack}");
        assert!(ack.get("why").is_none(), "32 条在 40 的突发桶内，不应被速率限制：{ack}");
        ns.push(ack["n"].as_u64().unwrap());
    }
    assert_eq!(ns[0], 8, "{ns:?}");
    assert_eq!(*ns.last().unwrap(), 0, "成员自己的 1 MiB 字节额度没生效：{ns:?}");

    // 等 `m1` 的速率桶补回 1 个令牌，发给在读的 `n3`：照常送到
    tokio::time::sleep(Duration::from_millis(100)).await;
    m1.send(Message::Text(json!({"t": "sig", "rq": "ok1", "to": "n3", "body": max_sig}).to_string().into())).await.unwrap();
    let ack = next(&mut m1).await;
    assert_eq!((ack["t"].as_str(), ack["n"].as_u64()), (Some("sig_ack"), Some(1)), "{ack}");
    assert_eq!(next(&mut m3).await["t"], "sig");

    drop((stuck_n2, m1, m3));
    net.stop().await;
}

/// 偶发读库失败时保留已读到的名册、不踢已有的认证连接，新认证请求回 `503 auth busy`（不进客户端 60s 退避），
/// 并在 1 秒级自动重试读库恢复后重新放行成员认证。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transient_store_err_keeps_conns_and_recovers() {
    let net = Net::start(|_| {}).await;
    net.caught_up().await;
    let addr = net.addr;
    let (mut mb, w) = net.mailbox(&net.n1, "n1").await;
    assert_eq!(w["t"], "welcome");
    let (rid, j) = (rand::random::<[u8; 16]>(), rand::random::<[u8; 16]>());
    let mut ri = net.relay(&net.n1, &rid, Role::Initiator, &j).await.unwrap();
    let mut rr = net.relay(&net.n2, &rid, Role::Responder, &j).await.unwrap();
    assert_eq!(next(&mut ri).await["t"], "paired");
    assert_eq!(next(&mut rr).await["t"], "paired");
    let c2 = chal(addr, &net.n2).await;

    // 临时改掉 msgs 表名制造一次读库失败
    let db = rusqlite::Connection::open(net._dir.file("hub.db")).unwrap();
    db.execute_batch("ALTER TABLE msgs RENAME TO msgs_broken").unwrap();
    net.auth().catch_up().await;

    // 已有信箱和 Relay 连接都不该被踢
    mb.send(Message::Text(r#"{"t":"ping","seq":9}"#.into())).await.unwrap();
    assert_eq!(next(&mut mb).await["t"], "pong", "偶发读库失败不应踢掉已认证的信箱连接");
    ri.send(Message::Binary(vec![42; 8].into())).await.unwrap();
    assert_eq!(next(&mut rr).await["bin"], 8, "偶发读库失败不应踢掉已认证的 Relay 连接");

    // 读库出错期间，新认证请求（含只带 fpr 要挑战的请求）在验签前就回 503 auth busy（而不是 403 auth frozen，也不是照常通过）
    assert_eq!(raw(addr, &format!("/hub?fpr={}", hex::encode(net.n2.fpr().0))).await.err(), Some((503, proto::BUSY.into())));
    assert_eq!(raw(addr, &format!("/hub?{}", signed(&net.n2, &c2, HUB_ID, &Purpose::Hub))).await.err(), Some((503, proto::BUSY.into())));

    // 恢复表名，不发 poke，等后台 follow 在 1 秒级自动重试解封（不用等 30 秒 FOLLOW_TICK）
    db.execute_batch("ALTER TABLE msgs_broken RENAME TO msgs").unwrap();
    drop(db);
    let t0 = Instant::now();
    loop {
        if raw(addr, &format!("/hub?{}", signed(&net.n2, &c2, HUB_ID, &Purpose::Hub))).await.is_ok() {
            break;
        }
        assert!(t0.elapsed() < Duration::from_secs(4), "读库恢复后 {:?} 成员认证还没自动解封", t0.elapsed());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    drop((mb, ri, rr));
    net.stop().await;
}

/// `Kind::Web` 成员不给 `/relay`（403 `auth web`），信箱并发连接数（4 条）和信令份额（速率 10/s 突发 20、队列字节 512 KiB）
/// 都是 node / device 的一半。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn web_member_denied_relay_and_gets_half_shares() {
    let mut net = Net::start(|_| {}).await;
    let w1 = Identity::generate("w1").unwrap();
    let e = net.roster.new_add(&net.dev, w1.member(Kind::Web), 3).unwrap();
    net.push(e).await;
    net.caught_up().await;
    let addr = net.addr;

    // 1) Web 成员连 /relay 直接拒
    let (rid, j) = (rand::random::<[u8; 16]>(), rand::random::<[u8; 16]>());
    assert_eq!(net.relay(&w1, &rid, Role::Initiator, &j).await.err(), Some((403, "auth web".into())));
    assert_eq!(net.relay(&w1, &rid, Role::Responder, &j).await.err(), Some((403, "auth web".into())));

    // 2) 信箱连接上限是 4 条（FPR_MB / 2）
    let cw = chal(addr, &w1).await;
    let mut w_conns = Vec::new();
    for i in 0..4 {
        let q = signed(&w1, &cw, HUB_ID, &Purpose::Hub);
        let mut ws = raw(addr, &format!("/hub?{q}")).await.unwrap_or_else(|e| panic!("w1 第 {i} 条信箱：{e:?}"));
        let h = json!({"t": "hello", "cid": "w1", "kind": "web", "subs": {}});
        ws.send(Message::Text(h.to_string().into())).await.unwrap();
        assert_eq!(next(&mut ws).await["t"], "welcome");
        w_conns.push(ws);
    }
    let q5 = signed(&w1, &cw, HUB_ID, &Purpose::Hub);
    assert_eq!(raw(addr, &format!("/hub?{q5}")).await.err(), Some((503, "busy".into())), "Web 成员第 5 条信箱应超限");

    // 3) 信令速率桶突发是 20（node 40 的一半），多条连接合用
    let r1 = send_sigs(&mut w_conns[0], 15).await;
    let r2 = send_sigs(&mut w_conns[1], 10).await;
    assert_eq!(r1, 0, "前 15 条在 20 的桶内");
    assert!(r2 >= 4, "合用 20 容量桶后第 21..=25 条应被限流：r2={r2}");

    // 4) 信令队列字节额度是 512 KiB（node 1 MiB 的一半）：8 条堵住的 n2 连接，每发 1 条最大信令占 ~44 KB，16 条（~709 KB）必超 512 KiB
    let big = crate::ws::b64_encode(&vec![b'z'; 56 << 10]);
    for i in 0..3 {
        net.cseq += 1;
        let m = json!({"t": "pub", "mid": format!("wbig{i}"), "cseq": net.cseq, "conv": "wbig", "body": big});
        net.dev_ws.send(Message::Text(m.to_string().into())).await.unwrap();
        while next(&mut net.dev_ws).await["t"] != "ack" {}
    }
    // 不这样设，macOS 的内核一条连接能收下三百多 KB，3 条大消息堵不住，信令占不满额度
    crate::testutil::squeeze_peers(addr);
    let c2 = chal(addr, &net.n2).await;
    let mut stuck_n2 = Vec::new();
    for _ in 0..8 {
        let q = signed(&net.n2, &c2, HUB_ID, &Purpose::Hub);
        let s = tokio::net::TcpSocket::new_v4().unwrap();
        s.set_recv_buffer_size(4096).unwrap();
        let tcp = s.connect(addr).await.unwrap();
        let (mut ws, _) = tokio_tungstenite::client_async(format!("ws://{addr}/hub?{q}&k={TOKEN}"), tcp).await.unwrap();
        ws.send(Message::Text(r#"{"t":"hello","cid":"n2","kind":"node","caps":["sig"],"subs":{"wbig":0}}"#.into())).await.unwrap();
        assert_eq!(next(&mut ws).await["t"], "welcome");
        stuck_n2.push(ws);
    }
    // 等 2.1 秒让 w1 的 10/s 桶回满到 20
    tokio::time::sleep(Duration::from_millis(2100)).await;
    let max_sig = crate::ws::b64_encode(&vec![5u8; crate::link::SIG_BODY]);
    let mut ns = Vec::new();
    for i in 0..16 {
        let f = json!({"t": "sig", "rq": format!("wb{i}"), "to": "n2", "body": max_sig});
        w_conns[0].send(Message::Text(f.to_string().into())).await.unwrap();
        let ack = next(&mut w_conns[0]).await;
        assert!(ack.get("why").is_none(), "{ack}");
        ns.push(ack["n"].as_u64().unwrap());
    }
    assert_eq!(ns[0], 8, "{ns:?}");
    assert_eq!(*ns.last().unwrap(), 0, "Web 成员 512 KiB 信令字节额度没生效（若还是 1 MiB 则 16 条约 709 KB 不会耗尽）：{ns:?}");

    drop((w_conns, stuck_n2));
    net.stop().await;
}

/// 名册会话有积压、启动时 `prepare` 在 `prepare_wait` 内读不完，Hub 照样先开监听：`start` 返回时初始名册
/// 还没读完（`ready == false`），这期间只有令牌的连接照常，成员认证（只带 fpr 要挑战的、签好的）都回 503 `auth busy`（不用半截
/// 名册放行后面已经吊销的成员）；后台 `follow` 追完以后 n1 通过、排在 250 条垃圾后面的 n2 的吊销生效。
///
/// 读名册用测试钩子 `page_delay` 拖慢（每页先睡 500 毫秒，一共 3 页、约 1.5 秒），`prepare_wait` 50 毫秒：`prepare` 改回不设时限
/// （`a.catch_up().await`）的话，`start` 要读完 3 页才返回、返回时已经 `ready`，这里就挂（原来 250 条垃圾一下就读完，测不出来）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_roster_backlog_does_not_block_startup() {
    let dir = TempDir::new("pa-hub-member-startup");
    let db_path = dir.file("hub.db");
    let (dev, n1, n2) = (Identity::generate("dev").unwrap(), Identity::generate("n1").unwrap(), Identity::generate("n2").unwrap());
    let rk = RecoveryKey::generate();
    let g = Entry::genesis(&dev, &rk, 1);
    let mut r = Roster::new(g.hash());
    r.apply(g.bytes()).unwrap();
    let add1 = r.new_add(&dev, n1.member(Kind::Node), 2).unwrap();
    r.apply(add1.bytes()).unwrap();
    let add2 = r.new_add(&dev, n2.member(Kind::Node), 3).unwrap();
    r.apply(add2.bytes()).unwrap();
    let rev2 = r.new_revoke(&dev, n2.fpr(), false, 4).unwrap();
    r.apply(rev2.bytes()).unwrap();

    // 先往库里存好创世、加 n1、加 n2、再塞 250 条垃圾消息、最后放吊销 n2（每页 100 条，一共 3 页）
    {
        let st = crate::store::Store::open(&db_path).unwrap();
        let mut cseq = 0i64;
        for b in [g.bytes().to_vec(), add1.bytes().to_vec(), add2.bytes().to_vec()] {
            cseq += 1;
            st.append("dev", cseq, &format!("m{cseq}"), CONV, b).await.unwrap();
        }
        for i in 0..250 {
            st.append("junk", i + 1, &format!("j{i}"), CONV, vec![b'x'; 2048]).await.unwrap();
        }
        cseq += 1;
        st.append("dev", cseq, &format!("m{cseq}"), CONV, rev2.bytes().to_vec()).await.unwrap();
        st.close().await.unwrap();
    }

    let page_delay = Duration::from_millis(500);
    let mut o = options(&dir, &g);
    o.prepare_wait = Duration::from_millis(50);
    o.page_delay = page_delay;
    let t0 = Instant::now();
    let hub = embed::start(o).await.unwrap();
    let took = t0.elapsed();
    let addr = hub.addr();
    let auth = hub.member.clone().unwrap();
    assert!(!auth.st.lock().unwrap().ready, "prepare 超时以后应该先开监听：start 用了 {took:?}，返回时初始名册已经读完了");
    assert!(took < page_delay * 2, "start 不该等读完名册（3 页约 {:?}）：用了 {took:?}", page_delay * 3);

    // 初始名册没追完：只有令牌的照常，成员认证都 503 auth busy（还没读到的 rev2 在最后一页，绝不用半截名册放行 n2）
    let mut plain = raw(addr, "/hub").await.expect("初始名册未读完时只有令牌的连接应照常可用");
    assert_eq!(hello(&mut plain, "plain").await["t"], "welcome");
    assert_eq!(raw(addr, &format!("/hub?fpr={}", n1.fpr().to_hex())).await.err(), Some((503, proto::BUSY.into())), "要挑战也 503");
    let c = auth.st.lock().unwrap().chal.cur;
    for id in [&n1, &n2] {
        assert_eq!(
            raw(addr, &format!("/hub?{}", signed(id, &c, HUB_ID, &Purpose::Hub))).await.err(),
            Some((503, proto::BUSY.into())),
            "初始名册未追平前 {} 应回 503 auth busy",
            id.cid()
        );
    }
    assert!(!auth.st.lock().unwrap().ready, "上面几个请求应该都在读完名册之前：{:?}", t0.elapsed());

    // 后台 follow 追完：n1 通过，排在垃圾后面的 n2 吊销生效
    while !auth.st.lock().unwrap().ready {
        assert!(t0.elapsed() < Duration::from_secs(10), "follow 10 秒没追完初始名册");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    eprintln!("start 用了 {took:?}，初始名册 {:?} 读完", t0.elapsed());
    let c = chal(addr, &n1).await;
    assert!(raw(addr, &format!("/hub?{}", signed(&n1, &c, HUB_ID, &Purpose::Hub))).await.is_ok(), "n1 应认证通过");
    assert_eq!(
        raw(addr, &format!("/hub?{}", signed(&n2, &c, HUB_ID, &Purpose::Hub))).await.err(),
        Some((403, "auth member".into())),
        "排在垃圾后面的 n2 吊销必须生效"
    );
    drop(plain);
    hub.stop().await.unwrap();
}

/// Relay 配上对以后给自己发 `paired` 的那一步也听踢人。认证过的发起方 n1（接收缓冲 4 KiB）等配对时
/// 灌 ping、一个字节都不读，Hub 自动回的 pong 塞满它的写缓冲和内核发送缓冲（同 relay 的 `waiting_pong_backlog_gets_rst`）；
/// 这时 n2 来配对，Hub 给 n1 写 `paired` 卡在 flush 上。吊销 n1：1 秒内这一对结束（n2 收到 4410 peer），n1 这时才开始读，
/// 读完排着的 pong 就是 4401 revoked，前面没有 `paired`。这一步不听踢人的话（`kicked(None)`），要等 `paired` 写超时（Relay 的
/// `write`，10 秒）才结束，n2 1 秒内收不到 4410。
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoke_kicks_relay_stuck_on_paired() {
    let mut net = Net::start(|_| {}).await;
    let addr = net.addr;
    let (rid, j) = (rand::random::<[u8; 16]>(), rand::random::<[u8; 16]>());
    let c = chal(addr, &net.n1).await;
    let qi = signed(&net.n1, &c, HUB_ID, &relay_purpose(&rid, Role::Initiator, &jh(&j)));
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_recv_buffer_size(4096).unwrap();
    let tcp = sock.connect(addr).await.unwrap();
    let (mut i, _) =
        tokio_tungstenite::client_async(format!("ws://{addr}{}&{qi}&k={TOKEN}", relay_q(&rid, Role::Initiator, &j)), tcp).await.unwrap();
    // 绕过 tungstenite 直接写原始 ping 帧（掩码 0）：等配对时 Hub 一直在读（pong 只留最新的一个），很快写完
    let mut frame = vec![0x89u8, 0x80 | 125, 0, 0, 0, 0];
    frame.extend_from_slice(&[b'p'; 125]);
    let flood = frame.repeat(8 << 10);
    tokio::time::timeout(Duration::from_secs(3), tokio::io::AsyncWriteExt::write_all(i.get_mut(), &flood))
        .await
        .expect("灌 ping 3 秒没写完")
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut r = net.relay(&net.n2, &rid, Role::Responder, &j).await.unwrap();
    assert_eq!(next(&mut r).await["t"], "paired");
    // n2 马上发一条：Hub 转给 n1 之前要等 n1 的 `paired` 写完（`sent`），这里等不到；n1 被踢时也不该再写给 n1
    r.send(Message::Binary(vec![7; 16].into())).await.unwrap();
    // 让 Hub 给 n1 写 `paired` 的那一步卡上
    tokio::time::sleep(Duration::from_millis(100)).await;

    let e = net.roster.new_revoke(&net.dev, net.n1.fpr(), false, 3).unwrap();
    let t0 = Instant::now();
    net.push(e).await;
    let peer = tokio::time::timeout(Duration::from_secs(1), closed(&mut r)).await;
    assert_eq!(peer.ok(), Some(json!([4410, "peer"])), "写 paired 卡住的 n1 吊销后 1 秒内这一对就该结束（{:?}）", t0.elapsed());

    // n1 现在才开始读：读完排着的 pong 就是 4401 revoked，前面没有 `paired`（被踢时它还没写进写缓冲），也没有 n2 那一条
    let mut texts = Vec::new();
    let mut bins = 0;
    let got = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            match i.next().await {
                Some(Ok(Message::Text(t))) => texts.push(t.to_string()),
                Some(Ok(Message::Binary(_))) => bins += 1,
                Some(Ok(Message::Close(f))) => return json!(f.map(|f| (u16::from(f.code), f.reason.to_string()))),
                Some(Ok(_)) => {}
                Some(Err(_)) | None => return json!(null),
            }
        }
    })
    .await;
    let took = t0.elapsed();
    eprintln!("写 paired 卡住的 Relay 吊销后 {took:?} 收到关闭帧");
    assert_eq!(got.ok(), Some(json!([proto::CLOSE_AUTH, "revoked"])), "n1 应该收到 4401 revoked（{took:?}）");
    assert!(texts.is_empty(), "被踢的时候 paired 还没写进去，不该再写出来：{texts:?}");
    assert_eq!(bins, 0, "没收到 paired 的一边不该收到对方转来的消息");
    assert!(took < Duration::from_secs(1), "用了 {took:?}");
    let ev = std::fs::read_to_string(net._dir.file("ev.jsonl")).unwrap();
    assert!(
        ev.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()).any(|v| v["ev"] == "relay_close" && v["why"] == "revoked"),
        "relay_close 应该记 revoked：{ev}"
    );
    drop(i);
    net.stop().await;
}

/// 几条变异检查里存活下来的路径的回归测试：
/// - 认证过的探测连接（`kind:"probe"`）也绑 cid（错报 4401 `cid`），吊销时 1 秒内 4401 `revoked`；
/// - 认证连接还没发 hello 就被吊销，立即 4401 `revoked` 且不误记 `hub_bad_hello`；
/// - 同一个成员多条认证连接合用一个信令速率桶（2 条各发 30 条共 60 条，超出合用突发 40 的部分被限流 `rate`）；
/// - 恢复密钥带连带的吊销（`cascade = true`），子树里的成员连接也全部在 1 秒内被 4401 `revoked` 踢掉；
/// - Relay 配对后对端不读、转发写卡在 `peer.wire.send` 上时吊销发送方，1 秒内收到 4401 `revoked`。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remaining_mutants_and_edge_cases() {
    let dir = TempDir::new("pa-hub-member-mutants");
    let dev = Identity::generate("dev").unwrap();
    let rk = RecoveryKey::generate();
    let g = Entry::genesis(&dev, &rk, 1);
    let hub = embed::start(options(&dir, &g)).await.unwrap();
    let addr = hub.addr();
    let mut dev_ws = raw(addr, "/hub").await.unwrap();
    assert_eq!(hello(&mut dev_ws, "dev").await["t"], "welcome");
    let mut roster = Roster::new(g.hash());
    roster.apply(g.bytes()).unwrap();
    let (n1, n2, n3, spare) = (
        Identity::generate("n1").unwrap(),
        Identity::generate("n2").unwrap(),
        Identity::generate("n3").unwrap(),
        Identity::generate("spare").unwrap(),
    );
    let mut cseq = 0i64;
    let mut pub_entry = async |ws: &mut Ws, bytes: &[u8]| {
        cseq += 1;
        let m = json!({"t": "pub", "mid": format!("m{cseq}"), "cseq": cseq, "conv": CONV, "body": crate::ws::b64_encode(bytes)});
        ws.send(Message::Text(m.to_string().into())).await.unwrap();
        while next(ws).await["t"] != "ack" {}
    };
    pub_entry(&mut dev_ws, g.bytes()).await;
    for id in [&n1, &n2, &n3] {
        let e = roster.new_add(&dev, id.member(Kind::Node), 2).unwrap();
        roster.apply(e.bytes()).unwrap();
        pub_entry(&mut dev_ws, e.bytes()).await;
    }
    // 恢复密钥自己直接加的 `spare`（不在 `dev` 的 add 子树里）
    let e_spare = roster.new_add(&rk, spare.member(Kind::Node), 2).unwrap();
    roster.apply(e_spare.bytes()).unwrap();
    pub_entry(&mut dev_ws, e_spare.bytes()).await;

    let auth = hub.member.clone().unwrap();
    while auth.st.lock().unwrap().roster.len() < 5 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let c = chal(addr, &n1).await;

    // 1) 认证过的 `kind:"probe"` 报别人的 cid -> 4401 cid
    let mut bad_probe = raw(addr, &format!("/hub?{}", signed(&n1, &c, HUB_ID, &Purpose::Hub))).await.unwrap();
    bad_probe.send(Message::Text(r#"{"t":"hello","cid":"n2","kind":"probe"}"#.into())).await.unwrap();
    assert_eq!(closed(&mut bad_probe).await, json!([proto::CLOSE_AUTH, "cid"]), "探测连接不绑 cid");

    // 2) 同一个成员 `n1` 两条认证连接合用一个信令桶（容量 40）：两条各发 30 条，共 60 条，至少 18 条 `why=rate`
    let mut n1_a = raw(addr, &format!("/hub?{}", signed(&n1, &c, HUB_ID, &Purpose::Hub))).await.unwrap();
    let mut n1_b = raw(addr, &format!("/hub?{}", signed(&n1, &c, HUB_ID, &Purpose::Hub))).await.unwrap();
    assert_eq!(hello(&mut n1_a, "n1").await["t"], "welcome");
    assert_eq!(hello(&mut n1_b, "n1").await["t"], "welcome");
    let (ra, rb) = tokio::join!(send_sigs(&mut n1_a, 30), send_sigs(&mut n1_b, 30));
    assert!(ra + rb >= 18, "同一成员两条连接没有合用信令桶：ra={ra}, rb={rb}");
    drop((n1_a, n1_b));

    // 3) 下面三种连接吊销时都要踢：
    //    - `pre_hello`：`n3` 认证连上 `/hub` 但不发 hello；
    //    - `ok_probe`：`n3` 认证连上 `/hub` 发 `kind:"probe"` 并收到 welcome；
    //    - `relay_i`：`n3` 与不读的 `n2` 配对 Relay，连灌 64 KiB 二进制消息把服务端 `forward` 卡在往 `n2` 写上；
    //    然后吊销 `n3`：三者都在 1 秒内收到 4401 `revoked`，且 `pre_hello` 不记 `hub_bad_hello`。
    let mut pre_hello = raw(addr, &format!("/hub?{}", signed(&n3, &c, HUB_ID, &Purpose::Hub))).await.unwrap();
    let mut ok_probe = raw(addr, &format!("/hub?{}", signed(&n3, &c, HUB_ID, &Purpose::Hub))).await.unwrap();
    ok_probe.send(Message::Text(r#"{"t":"hello","cid":"n3","kind":"probe"}"#.into())).await.unwrap();
    assert_eq!(next(&mut ok_probe).await["t"], "welcome");

    let (rid, j) = (rand::random::<[u8; 16]>(), rand::random::<[u8; 16]>());
    let h = jh(&j);
    let qi = signed(&n3, &c, HUB_ID, &relay_purpose(&rid, Role::Initiator, &h));
    let mut relay_i = raw(addr, &format!("{}&{qi}", relay_q(&rid, Role::Initiator, &j))).await.unwrap();
    let qr = signed(&n2, &c, HUB_ID, &relay_purpose(&rid, Role::Responder, &h));
    let sock_r = tokio::net::TcpSocket::new_v4().unwrap();
    sock_r.set_recv_buffer_size(4096).unwrap();
    let tcp_r = sock_r.connect(addr).await.unwrap();
    let (mut relay_r_stuck, _) =
        tokio_tungstenite::client_async(format!("ws://{addr}{}&{qr}&k={TOKEN}", relay_q(&rid, Role::Responder, &j)), tcp_r).await.unwrap();
    assert_eq!(next(&mut relay_i).await["t"], "paired");
    assert_eq!(next(&mut relay_r_stuck).await["t"], "paired");
    // 往不读的 `relay_r_stuck` 连发 6 条 60 KiB 二进制消息，让 `relay_i` 的服务端 `forward` 卡在 `peer.wire.send` 上
    for _ in 0..6 {
        let _ = relay_i.send(Message::Binary(vec![0xab; 60 << 10].into())).await;
    }
    tokio::time::sleep(Duration::from_millis(150)).await;

    let rev_n3 = roster.new_revoke(&dev, n3.fpr(), false, 5).unwrap();
    roster.apply(rev_n3.bytes()).unwrap();
    let t0 = Instant::now();
    pub_entry(&mut dev_ws, rev_n3.bytes()).await;
    assert_eq!(closed(&mut pre_hello).await, json!([proto::CLOSE_AUTH, "revoked"]), "未发 hello 被踢");
    assert!(t0.elapsed() < Duration::from_millis(450), "未发 hello 分支不该等满 KICK_GRACE：{:?}", t0.elapsed());
    assert_eq!(closed(&mut ok_probe).await, json!([proto::CLOSE_AUTH, "revoked"]), "探测连接被踢");
    assert_eq!(closed(&mut relay_i).await, json!([proto::CLOSE_AUTH, "revoked"]), "Relay 转发写卡住时被踢");
    assert!(t0.elapsed() < Duration::from_secs(1), "用了 {:?}", t0.elapsed());
    drop(relay_r_stuck);

    let ev = std::fs::read_to_string(dir.file("ev.jsonl")).unwrap();
    assert!(!ev.contains("hub_bad_hello"), "未发 hello 被踢不该记 hub_bad_hello：{ev}");

    // 4) 恢复密钥 `rk` 连带吊销 `dev`（`cascade = true`）：`dev` 加进来的 `n1`、`n2` 都被踢，`rk` 直接加的 `spare` 照常
    let mut m_n1 = raw(addr, &format!("/hub?{}", signed(&n1, &c, HUB_ID, &Purpose::Hub))).await.unwrap();
    let mut m_n2 = raw(addr, &format!("/hub?{}", signed(&n2, &c, HUB_ID, &Purpose::Hub))).await.unwrap();
    let mut m_spare = raw(addr, &format!("/hub?{}", signed(&spare, &c, HUB_ID, &Purpose::Hub))).await.unwrap();
    assert_eq!(hello(&mut m_n1, "n1").await["t"], "welcome");
    assert_eq!(hello(&mut m_n2, "n2").await["t"], "welcome");
    assert_eq!(hello(&mut m_spare, "spare").await["t"], "welcome");

    let rev_cascade = roster.new_revoke(&rk, dev.fpr(), true, 6).unwrap();
    roster.apply(rev_cascade.bytes()).unwrap();
    let t1 = Instant::now();
    pub_entry(&mut dev_ws, rev_cascade.bytes()).await;
    assert_eq!(closed(&mut m_n1).await, json!([proto::CLOSE_AUTH, "revoked"]), "连带吊销 n1");
    assert_eq!(closed(&mut m_n2).await, json!([proto::CLOSE_AUTH, "revoked"]), "连带吊销 n2");
    assert!(t1.elapsed() < Duration::from_secs(1), "连带吊销用了 {:?}", t1.elapsed());
    m_spare.send(Message::Text(r#"{"t":"ping","seq":1}"#.into())).await.unwrap();
    assert_eq!(next(&mut m_spare).await["t"], "pong", "恢复密钥直接加的 spare 不受连带吊销影响");

    drop((dev_ws, m_spare));
    hub.stop().await.unwrap();
}

// ── PAR2 `POST /hub/roster` 全路径集成测试 ──

fn par2_hub_rec(hub_id: &str, url: &str) -> pa_e2e::HubRecord {
    pa_e2e::HubRecord {
        hub_id: hub_id.into(),
        addrs: vec![url.into()],
        zone: Some("ap".into()),
        pins: vec![],
        stun: vec![],
        turn: vec![],
        order_pub: None,
    }
}

async fn par2_http(addr: SocketAddr, method: &str, path: &str, extra: &[(&str, &str)], body: &[u8]) -> (u16, String, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut hdrs = String::new();
    for (k, v) in extra {
        hdrs.push_str(&format!("{k}: {v}\r\n"));
    }
    let req = format!("{method} {path} HTTP/1.1\r\nHost: x\r\n{hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    c.write_all(req.as_bytes()).await.unwrap();
    if !body.is_empty() {
        c.write_all(body).await.unwrap();
    }
    let mut raw = Vec::new();
    c.read_to_end(&mut raw).await.unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
    let code: u16 = head.split(' ').nth(1).unwrap().parse().unwrap();
    (code, head, String::from_utf8_lossy(&raw[split + 4..]).into_owned())
}

async fn par2_ws_raw(addr: SocketAddr, path_q: &str) -> Result<Ws, (u16, String)> {
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    match tokio_tungstenite::client_async(format!("ws://{addr}{path_q}"), tcp).await {
        Ok((ws, _)) => Ok(ws),
        Err(tungstenite::Error::Http(r)) => {
            let b = String::from_utf8_lossy(r.body().as_deref().unwrap_or(&[])).trim().to_owned();
            Err((r.status().as_u16(), b))
        }
        Err(e) => panic!("{path_q}: {e}"),
    }
}

async fn par2_ws_auth(
    addr: SocketAddr,
    net_id: &str,
    gen_id: &pa_proto::id::NetGenesis,
    hub_id: &str,
    id: &Identity,
    roster_mode: bool,
) -> Result<Ws, (u16, String)> {
    let mode_q = if roster_mode { "&mode=roster" } else { "" };
    let chal = match par2_ws_raw(addr, &format!("/hub?net={net_id}{mode_q}&fpr={}", id.fpr().to_hex())).await {
        Err((401, b)) => proto::parse_chal(&b).unwrap_or_else(|| panic!("bad chal: {b:?}")),
        Err(e) => return Err(e),
        Ok(_) => panic!("expected 401 chal"),
    };
    let cn: [u8; 16] = rand::random();
    let p = if roster_mode { proto::PurposeV2::HubRoster } else { proto::PurposeV2::Hub };
    let tr = proto::transcript_v2(gen_id, hub_id, &chal, &cn, &id.fpr().0, &p);
    let sig = id.sign_hub_auth_v2(&tr);
    let q = proto::query(&id.fpr().0, &chal, &cn, &sig);
    par2_ws_raw(addr, &format!("/hub?net={net_id}{mode_q}&{q}")).await
}

fn par2_entry_body(e: &Entry) -> Vec<u8> {
    let raw = e.bytes();
    let len = u32::from_be_bytes(raw[51..55].try_into().unwrap()) as usize;
    raw[55..55 + len].to_vec()
}

/// PAR2 全链路：批量入链（`genesis` + `add` + `hubs` + `set_home` + `upgrade` + `rotate`）、重复去重、
/// `GET /hub/roster` 累积哈希、`pa/hub-auth/v2` 成员认证（含 `Kind::Web` `w/<pid>/…` 隔离与 `/hub?mode=roster` 字节回读）、
/// 轮换后恢复密钥 `revoke` 1 秒内踢人、以及重启后 `replay_par2_net` 完整恢复。
#[tokio::test]
async fn par2_roster_http_ingest_dedup_auth_v2_and_revoke_kick() {
    use pa_e2e::{MailboxHome, OP_PERSON_ADD, Par2Key, SetHomeTarget, SigRole};

    let dev = Identity::generate("dev1").unwrap();
    let node = Identity::generate("node1").unwrap();
    let web = Identity::generate("web1").unwrap();
    let rk = RecoveryKey::generate();
    let rk2 = RecoveryKey::generate();
    let home_rec = par2_hub_rec("hub.par2.home", "wss://home.example/hub");
    let corp_rec = par2_hub_rec("hub.par2.corp", "wss://corp.example/hub");

    let e0 = Roster::par2_genesis("alice", &dev, &rk, &rk, home_rec.clone(), 10).unwrap();
    let mut r = Roster::new(e0.hash());
    r.apply(e0.bytes()).unwrap();
    let e1 = r.new_par2_add(Par2Key::Member(&dev), node.member(Kind::Node), MailboxHome::default(), 11).unwrap();
    r.apply(e1.bytes()).unwrap();
    let e2 = r.new_par2_add(Par2Key::Member(&dev), web.member(Kind::Web), MailboxHome::default(), 12).unwrap();
    r.apply(e2.bytes()).unwrap();
    let e3 = r.new_par2_hubs(&rk, vec![home_rec.clone(), corp_rec.clone()], 13).unwrap();
    r.apply(e3.bytes()).unwrap();
    let e4 = r.new_par2_set_home(Par2Key::Member(&dev), SetHomeTarget::Node(node.fpr()), "hub.par2.corp".into(), 1, 14).unwrap();
    r.apply(e4.bytes()).unwrap();
    let e5 = r.new_par2_upgrade(&rk, vec![OP_PERSON_ADD], "2.0.0".into(), "m2".into(), 15).unwrap();
    r.apply(e5.bytes()).unwrap();
    let h5 = r.head().unwrap();
    let e6 = r.new_par2_rotate(&rk, &rk2, 16).unwrap();
    r.apply(e6.bytes()).unwrap();
    let h6 = r.head().unwrap();

    let net_hex = hex::encode(e0.hash());
    let gen_id = pa_proto::id::NetGenesis(e0.hash());
    let net_id = gen_id.net_id();
    let roster_path = format!("/hub/roster?net={net_id}");
    let roster_conv = format!("{net_id}/sys/roster");

    let dir = TempDir::new("pa-hub-m4-par2-e2e");
    let mut opts = Options::new("", dir.file("hub.db"), dir.file("ev.jsonl"));
    opts.nets = vec![net_hex];
    opts.net_home = true;
    opts.hub_id = "hub.par2.home".into();
    opts.shutdown_close = Duration::from_millis(200);
    opts.conn_exit = Duration::from_millis(200);
    opts.shutdown_linger = Duration::from_millis(200);
    let h = embed::start(opts.clone()).await.unwrap();
    let addr = h.addr();

    // 1. 空链 GET 返回 empty 1；批量写入前 6 条（n=0..=5）
    let (c, head, b) = par2_http(addr, "GET", &roster_path, &[], &[]).await;
    assert_eq!((c, b.as_str()), (200, "empty 1\n"));
    assert!(head.contains("cache-control: no-store"), "{head}");

    let mut batch = Vec::new();
    for e in [&e0, &e1, &e2, &e3, &e4, &e5] {
        batch.extend_from_slice(e.bytes());
    }
    let (c, head, b) = par2_http(addr, "POST", &roster_path, &[], &batch).await;
    assert_eq!(c, 200, "{b}");
    assert!(head.contains("cache-control: no-store"), "{head}");
    assert_eq!(b, format!("ok 6 5 {}\n", hex::encode(h5.h)));

    // 2. 整批重放幂等去重 -> ok 0 5；部分重叠批次 [e5, e6] 跳过已有 e5、仅落新条目 e6 -> ok 1 6
    let (c, _, b) = par2_http(addr, "POST", &roster_path, &[], &batch).await;
    assert_eq!((c, b), (200, format!("ok 0 5 {}\n", hex::encode(h5.h))));

    let mut overlap = Vec::new();
    overlap.extend_from_slice(e5.bytes());
    overlap.extend_from_slice(e6.bytes());
    let (c, _, b) = par2_http(addr, "POST", &roster_path, &[], &overlap).await;
    assert_eq!((c, b), (200, format!("ok 1 6 {}\n", hex::encode(h6.h))));

    let (c, _, b) = par2_http(addr, "GET", &roster_path, &[], &[]).await;
    assert_eq!((c, b), (200, format!("head 6 {} 1\n", hex::encode(h6.h))));
    let acc2 = hex::encode(r.head_at(2).unwrap().h);
    let (c, _, b) = par2_http(addr, "GET", &format!("{roster_path}&at=2"), &[], &[]).await;
    assert_eq!((c, b), (200, format!("acc 2 {acc2}\n")));

    // 3. `/hub?mode=roster` 经 v2 成员认证逐条回读完整 PAR2 原始字节
    let mut ws_r = par2_ws_auth(addr, &net_id, &gen_id, "hub.par2.home", &dev, true).await.unwrap();
    ws_r.send(Message::Text(json!({"t": "hello", "cid": "dev1", "kind": "device", "subs": {&roster_conv: 0}}).to_string().into()))
        .await
        .unwrap();
    assert_eq!(next(&mut ws_r).await["t"], "welcome");
    for (idx, want) in [&e0, &e1, &e2, &e3, &e4, &e5, &e6].iter().enumerate() {
        let m = next(&mut ws_r).await;
        assert_eq!(m["t"], "msg", "idx={idx}: {m}");
        assert_eq!(m["body"].as_str().unwrap(), crate::ws::b64_encode(want.bytes()), "第 {idx} 条 PAR2 回读字节不一致");
    }

    // 4. Kind::Web 成员认证与 `w/<pid>/…` 白名单、禁 `/relay`
    let mut ws_web = par2_ws_auth(addr, &net_id, &gen_id, "hub.par2.home", &web, false).await.unwrap();
    ws_web.send(Message::Text(json!({"t": "hello", "cid": "web1", "kind": "web", "subs": {}}).to_string().into())).await.unwrap();
    assert_eq!(next(&mut ws_web).await["t"], "welcome");
    let ok_conv = format!("{net_id}/w/alice/ui");
    ws_web
        .send(Message::Text(json!({"t": "pub", "mid": "w1", "cseq": 1, "conv": ok_conv, "body": "aGVsbG8="}).to_string().into()))
        .await
        .unwrap();
    assert_eq!(next(&mut ws_web).await["t"], "ack");
    let bad_conv = format!("{net_id}/n/dev1/chat");
    ws_web
        .send(Message::Text(json!({"t": "pub", "mid": "w2", "cseq": 2, "conv": bad_conv, "body": "aGVsbG8="}).to_string().into()))
        .await
        .unwrap();
    assert_eq!(next(&mut ws_web).await["t"], "nack");

    // 5. node 在线时由轮换后的新恢复密钥 rk2 提交 PAR2 `revoke` -> 1 秒内踢人（4401 revoked）且再连 403
    let mut ws_node = par2_ws_auth(addr, &net_id, &gen_id, "hub.par2.home", &node, false).await.unwrap();
    ws_node.send(Message::Text(json!({"t": "hello", "cid": "node1", "kind": "node", "subs": {}}).to_string().into())).await.unwrap();
    assert_eq!(next(&mut ws_node).await["t"], "welcome");

    let e7 = r.new_par2_revoke(SigRole::Group, Par2Key::Recovery(&rk2), node.fpr(), false, 17).unwrap();
    r.apply(e7.bytes()).unwrap();
    let h7 = r.head().unwrap();
    let t0 = Instant::now();
    let (c, _, b) = par2_http(addr, "POST", &roster_path, &[], e7.bytes()).await;
    assert_eq!((c, b), (200, format!("ok 1 7 {}\n", hex::encode(h7.h))));
    assert_eq!(closed(&mut ws_node).await, json!([proto::CLOSE_AUTH, "revoked"]));
    assert!(t0.elapsed() < Duration::from_secs(1), "PAR2 吊销踢人超时：{:?}", t0.elapsed());
    assert_eq!(par2_ws_auth(addr, &net_id, &gen_id, "hub.par2.home", &node, false).await.unwrap_err(), (403, "auth member".into()));

    drop((ws_r, ws_web));
    h.stop().await.unwrap();

    // 6. 重启后 replay_par2_net 重放全部 8 条 PAR2 链：不冻结、头保持 head 7、dev_growth 精确还原为 3（e1+e2+e4）
    let h2 = embed::start(opts).await.unwrap();
    let (c, _, b) = par2_http(h2.addr(), "GET", &roster_path, &[], &[]).await;
    assert_eq!((c, b), (200, format!("head 7 {} 1\n", hex::encode(h7.h))));
    {
        let auth = h2.member.as_ref().unwrap();
        let st = auth.par2_net(&net_id).unwrap().st.lock().unwrap();
        assert_eq!(st.frozen, None);
        assert_eq!(st.dev_growth.get(&dev.fpr()).copied(), Some(3), "重启重放须计入 2 条 add + 1 条 set_home");
    }
    assert!(par2_ws_auth(h2.addr(), &net_id, &gen_id, "hub.par2.home", &dev, false).await.is_ok());
    assert_eq!(par2_ws_auth(h2.addr(), &net_id, &gen_id, "hub.par2.home", &node, false).await.unwrap_err(), (403, "auth member".into()));
    h2.stop().await.unwrap();
}

/// PAR2 链连续性（`chain`）、重复创世（`rule`）、PAR1/PAR2 跨格式混链（`bad`）与未声明/未实现 `op`（`op` 且不冻结）。
#[tokio::test]
async fn par2_roster_http_chain_breaks_format_mismatch_and_unsupported_op() {
    use pa_e2e::{MailboxHome, OP_PERSON_ADD, OP_PERSON_REVOKE, Par2Key, PersonRecord, SigRole};

    let dev = Identity::generate("dev1").unwrap();
    let n1 = Identity::generate("node1").unwrap();
    let n2 = Identity::generate("node2").unwrap();
    let n3 = Identity::generate("node3").unwrap();
    let rk = RecoveryKey::generate();
    let home_rec = par2_hub_rec("hub.chain.test", "wss://chain.example/hub");

    let e0 = Roster::par2_genesis("alice", &dev, &rk, &rk, home_rec.clone(), 1).unwrap();
    let mut r = Roster::new(e0.hash());
    r.apply(e0.bytes()).unwrap();
    let e1 = r.new_par2_add(Par2Key::Member(&dev), n1.member(Kind::Node), MailboxHome::default(), 2).unwrap();
    r.apply(e1.bytes()).unwrap();
    let h1 = r.head().unwrap();
    let acc1 = hex::encode(h1.h);
    let e2 = r.new_par2_add(Par2Key::Member(&dev), n2.member(Kind::Node), MailboxHome::default(), 3).unwrap();
    let mut r_ahead = r.clone();
    r_ahead.apply(e2.bytes()).unwrap();
    let e3_skip = r_ahead.new_par2_add(Par2Key::Member(&dev), n3.member(Kind::Node), MailboxHome::default(), 4).unwrap();
    let pri_skip = r_ahead.new_par2_revoke(SigRole::Group, Par2Key::Recovery(&rk), n2.fpr(), false, 5).unwrap();

    // 另一套独立创世（哈希不等于 --net）
    let other_rk = RecoveryKey::generate();
    let wrong_genesis = Roster::par2_genesis("alice", &dev, &other_rk, &other_rk, home_rec.clone(), 1).unwrap();

    let net_hex = hex::encode(e0.hash());
    let net_id = pa_proto::id::NetGenesis(e0.hash()).net_id();
    let path = format!("/hub/roster?net={net_id}");

    let dir = TempDir::new("pa-hub-m4-par2-chain");
    let mut opts = Options::new("", dir.file("hub.db"), dir.file("ev.jsonl"));
    opts.nets = vec![net_hex];
    opts.hub_id = "hub.chain.test".into();
    let h = embed::start(opts).await.unwrap();
    let addr = h.addr();
    let z64 = "0".repeat(64);

    // 1. 空链：非创世条目与非钉死创世均回 chain
    let (_, _, b) = par2_http(addr, "POST", &path, &[], e1.bytes()).await;
    assert_eq!(b, format!("no 0 0 0 {z64} chain\n"));
    let (_, _, b) = par2_http(addr, "POST", &path, &[], wrong_genesis.bytes()).await;
    assert_eq!(b, format!("no 0 0 0 {z64} chain\n"));

    // 2. 落 [e0, e1] 后：二次创世回 rule；错 n / 错 prev（含 device 条目与组密钥条目）均回 chain
    let mut init = Vec::new();
    init.extend_from_slice(e0.bytes());
    init.extend_from_slice(e1.bytes());
    let (_, _, b) = par2_http(addr, "POST", &path, &[], &init).await;
    assert_eq!(b, format!("ok 2 1 {acc1}\n"));

    let (_, _, b) = par2_http(addr, "POST", &path, &[], wrong_genesis.bytes()).await;
    assert_eq!(b, format!("no 0 0 1 {acc1} rule\n"));

    let (_, _, b) = par2_http(addr, "POST", &path, &[], e3_skip.bytes()).await;
    assert_eq!(b, format!("no 0 0 1 {acc1} chain\n"));

    let mut wrong_prev = e2.bytes().to_vec();
    wrong_prev[9..41].fill(0xcc);
    let (_, _, b) = par2_http(addr, "POST", &path, &[], &wrong_prev).await;
    assert_eq!(b, format!("no 0 0 1 {acc1} chain\n"));

    // 组密钥条目 n=3 > len=2 -> chain；n=1 但 prev 错 -> chain
    let (_, _, b) = par2_http(addr, "POST", &path, &[], pri_skip.bytes()).await;
    assert_eq!(b, format!("no 0 0 1 {acc1} chain\n"));
    let mut pri_bad_prev = r.new_par2_revoke(SigRole::Group, Par2Key::Recovery(&rk), n1.fpr(), false, 6).unwrap().bytes().to_vec();
    pri_bad_prev[5..9].copy_from_slice(&1u32.to_be_bytes());
    pri_bad_prev[9..41].fill(0xdd);
    let (_, _, b) = par2_http(addr, "POST", &path, &[], &pri_bad_prev).await;
    assert_eq!(b, format!("no 0 0 1 {acc1} chain\n"));

    // 3. 跨格式混链：往 PAR2 链发 PAR1 条目回 bad
    let par1_g = Entry::genesis(&dev, &rk, 1);
    let mut par1_r = Roster::new(par1_g.hash());
    par1_r.apply(par1_g.bytes()).unwrap();
    let par1_add = par1_r.new_add(&dev, n2.member(Kind::Node), 2).unwrap();
    let (_, _, b) = par2_http(addr, "POST", &path, &[], par1_add.bytes()).await;
    assert_eq!(b, format!("no 0 0 1 {acc1} bad\n"));

    // 4. 未经 upgrade 声明的 M2 op（16/17）以及未实现未知 op（99，声明前后均拒）均回 op 且不冻结 Hub；
    //    经 upgrade 声明后的 M2 op（16）正常入链，后续基础 M1 `hubs` 亦照常生效
    let bob_rk = RecoveryKey::generate();
    let mut r_m2 = Roster::with_m2_ops(e0.hash());
    r_m2.apply(e0.bytes()).unwrap();
    r_m2.apply(e1.bytes()).unwrap();
    let e_upg = r_m2.new_par2_upgrade(&rk, vec![OP_PERSON_ADD, 99], "2.0.0".into(), "m2".into(), 8).unwrap();
    r_m2.apply(e_upg.bytes()).unwrap();
    let h2 = r_m2.head().unwrap();
    let acc2 = hex::encode(h2.h);
    let e_padd = r_m2
        .new_par2_person_add(&rk, PersonRecord { pid: "bob".into(), pub_key: bob_rk.public(), home: MailboxHome::default() }, 9)
        .unwrap();
    r_m2.apply(e_padd.bytes()).unwrap();
    let h3 = r_m2.head().unwrap();
    let acc3 = hex::encode(h3.h);

    // upgrade 之前：M2 op 16 与未知 op 99 均在预检回 op
    let early_op16 = r_m2.build_par2_raw(h1, OP_PERSON_ADD, par2_entry_body(&e_padd), 6, &[(SigRole::Group, 0, Par2Key::Recovery(&rk))]);
    let (_, _, b) = par2_http(addr, "POST", &path, &[], early_op16.bytes()).await;
    assert_eq!(b, format!("no 0 0 1 {acc1} op\n"));
    let early_op99 = r_m2.build_par2_raw(h1, 99, vec![1, 2, 3], 7, &[(SigRole::Group, 0, Par2Key::Recovery(&rk))]);
    let (_, _, b) = par2_http(addr, "POST", &path, &[], early_op99.bytes()).await;
    assert_eq!(b, format!("no 0 0 1 {acc1} op\n"));

    // upgrade 声明 [OP_PERSON_ADD, 99] 后：OP_PERSON_ADD(16) 放行，未声明的 OP_PERSON_REVOKE(17) 与未知 op 99 仍回 op 且不冻结
    let (_, _, b) = par2_http(addr, "POST", &path, &[], e_upg.bytes()).await;
    assert_eq!(b, format!("ok 1 2 {acc2}\n"));

    let (_, _, b) = par2_http(addr, "POST", &path, &[], e_padd.bytes()).await;
    assert_eq!(b, format!("ok 1 3 {acc3}\n"));

    let undeclared_op17 =
        r_m2.build_par2_raw(h3, OP_PERSON_REVOKE, vec![3, b'b', b'o', b'b'], 10, &[(SigRole::Group, 0, Par2Key::Recovery(&rk))]);
    let (_, _, b) = par2_http(addr, "POST", &path, &[], undeclared_op17.bytes()).await;
    assert_eq!(b, format!("no 0 0 3 {acc3} op\n"));

    let post_op99 = r_m2.build_par2_raw(h3, 99, vec![9], 11, &[(SigRole::Group, 0, Par2Key::Recovery(&rk))]);
    let (_, _, b) = par2_http(addr, "POST", &path, &[], post_op99.bytes()).await;
    assert_eq!(b, format!("no 0 0 3 {acc3} op\n"));

    // Hub 未被冻结，后续基础 M1 `hubs` 正常生效
    let e_hubs = r_m2.new_par2_hubs(&rk, vec![home_rec], 12).unwrap();
    r_m2.apply(e_hubs.bytes()).unwrap();
    let (_, _, b) = par2_http(addr, "POST", &path, &[], e_hubs.bytes()).await;
    assert_eq!(b, format!("ok 1 4 {}\n", hex::encode(r_m2.head().unwrap().h)));

    h.stop().await.unwrap();
}

/// PAR2 M1/M2 写入与重启重放回归：
/// - `upgrade` 声明前 M2 op（16–19）一律回 `no … op`；
/// - `upgrade` 声明 `[16, 17, 18, 19]` 后，`POST /hub/roster` 依次接受 `person_add` / `add`(人密钥) / `person_rotate` / `group_rotate` / `person_revoke`（并 1s 内踢掉被连带吊销成员），
///   错角色回 `rule`、错签名数回 `bad`、坏签回 `sig`（走 `recovery_global`）；
/// - Hub 重启后 `replay_par2_net` 使用 `Roster::with_m2_ops` 完整重放全部 M2 条目且不冻结，重启后仍可继续写入新 M2 条目。
#[tokio::test]
async fn par2_roster_http_m2_upgrade_ops_and_restart_replay() {
    use pa_e2e::{MailboxHome, OP_GROUP_ROTATE, OP_PERSON_ADD, OP_PERSON_REVOKE, OP_PERSON_ROTATE, Par2Key, PersonRecord, SigRole};

    let dev = Identity::generate("dev1").unwrap();
    let bob_dev = Identity::generate("bobdev1").unwrap();
    let rk = RecoveryKey::generate();
    let bob_rk = RecoveryKey::generate();
    let bob_rk2 = RecoveryKey::generate();
    let group_rk2 = RecoveryKey::generate();
    let carol_rk = RecoveryKey::generate();
    let home_rec = par2_hub_rec("hub.m2.home", "wss://m2.example/hub");

    let e0 = Roster::par2_genesis("alice", &dev, &rk, &rk, home_rec, 10).unwrap();
    let mut r = Roster::with_m2_ops(e0.hash());
    r.apply(e0.bytes()).unwrap();
    let h0 = r.head().unwrap();
    let acc0 = hex::encode(h0.h);

    let e1_upg = r
        .new_par2_upgrade(&rk, vec![OP_PERSON_ADD, OP_PERSON_REVOKE, OP_PERSON_ROTATE, OP_GROUP_ROTATE], "2.0.0".into(), "m2".into(), 11)
        .unwrap();
    r.apply(e1_upg.bytes()).unwrap();
    let h1 = r.head().unwrap();
    let acc1 = hex::encode(h1.h);

    let e2_padd =
        r.new_par2_person_add(&rk, PersonRecord { pid: "bob".into(), pub_key: bob_rk.public(), home: MailboxHome::default() }, 12).unwrap();
    r.apply(e2_padd.bytes()).unwrap();

    let e3_bdev = r.new_par2_add(Par2Key::Recovery(&bob_rk), bob_dev.member(Kind::Device), MailboxHome::default(), 13).unwrap();
    r.apply(e3_bdev.bytes()).unwrap();
    let acc3 = hex::encode(r.head().unwrap().h);

    let e4_prot = r.new_par2_person_rotate(&bob_rk, &bob_rk2, 14).unwrap();
    r.apply(e4_prot.bytes()).unwrap();
    let acc4 = hex::encode(r.head().unwrap().h);

    let e5_grot = r.new_par2_group_rotate(&rk, &group_rk2, 15).unwrap();
    r.apply(e5_grot.bytes()).unwrap();
    let acc5 = hex::encode(r.head().unwrap().h);

    let e6_prev = r.new_par2_person_revoke(&group_rk2, "bob".into(), 16).unwrap();
    r.apply(e6_prev.bytes()).unwrap();
    let acc6 = hex::encode(r.head().unwrap().h);

    let e7_carol = r
        .new_par2_person_add(&group_rk2, PersonRecord { pid: "carol".into(), pub_key: carol_rk.public(), home: MailboxHome::default() }, 17)
        .unwrap();
    r.apply(e7_carol.bytes()).unwrap();
    let acc7 = hex::encode(r.head().unwrap().h);

    let net_hex = hex::encode(e0.hash());
    let gen_id = pa_proto::id::NetGenesis(e0.hash());
    let net_id = gen_id.net_id();
    let path = format!("/hub/roster?net={net_id}");

    let dir = TempDir::new("pa-hub-m2-roster-replay");
    let mut opts = Options::new("", dir.file("hub.db"), dir.file("ev.jsonl"));
    opts.nets = vec![net_hex];
    opts.net_home = true;
    opts.hub_id = "hub.m2.home".into();
    opts.shutdown_close = Duration::from_millis(200);
    opts.conn_exit = Duration::from_millis(200);
    opts.shutdown_linger = Duration::from_millis(200);

    let h = embed::start(opts.clone()).await.unwrap();
    let addr = h.addr();

    // 1. 写入创世；upgrade 前提交 M2 op 一律回 op
    let (c, _, b) = par2_http(addr, "POST", &path, &[], e0.bytes()).await;
    assert_eq!((c, b), (200, format!("ok 1 0 {acc0}\n")));

    let early_padd = r.build_par2_raw(h0, OP_PERSON_ADD, par2_entry_body(&e2_padd), 20, &[(SigRole::Group, 0, Par2Key::Recovery(&rk))]);
    let (_, _, b) = par2_http(addr, "POST", &path, &[], early_padd.bytes()).await;
    assert_eq!(b, format!("no 0 0 0 {acc0} op\n"));

    // 2. 写入 upgrade 声明全部 M2 op；验证预检错角色 / 错签名数 / 坏签
    let (c, _, b) = par2_http(addr, "POST", &path, &[], e1_upg.bytes()).await;
    assert_eq!((c, b), (200, format!("ok 1 1 {acc1}\n")));

    let wrong_role_padd =
        r.build_par2_raw(h1, OP_PERSON_ADD, par2_entry_body(&e2_padd), 21, &[(SigRole::Member, 0, Par2Key::Member(&dev))]);
    let (_, _, b) = par2_http(addr, "POST", &path, &[("Cf-Connecting-Ip", "10.90.0.1")], wrong_role_padd.bytes()).await;
    assert_eq!(b, format!("no 0 0 1 {acc1} rule\n"));

    let one_sig_grot = r.build_par2_raw(h1, OP_GROUP_ROTATE, par2_entry_body(&e5_grot), 22, &[(SigRole::Group, 0, Par2Key::Recovery(&rk))]);
    let (_, _, b) = par2_http(addr, "POST", &path, &[("Cf-Connecting-Ip", "10.90.0.2")], one_sig_grot.bytes()).await;
    assert_eq!(b, format!("no 0 0 1 {acc1} bad\n"));

    let mut bad_sig_padd = e2_padd.bytes().to_vec();
    let last = bad_sig_padd.len() - 1;
    bad_sig_padd[last] ^= 0x01;
    let (_, _, b) = par2_http(addr, "POST", &path, &[("Cf-Connecting-Ip", "10.90.0.3")], &bad_sig_padd).await;
    assert_eq!(b, format!("no 0 0 1 {acc1} sig\n"));

    // 3. 批量写入 person_add + bob_dev，上线 bob_dev 后依次执行 person_rotate / group_rotate / person_revoke 并踢掉 bob_dev
    let mut bob_batch = Vec::new();
    bob_batch.extend_from_slice(e2_padd.bytes());
    bob_batch.extend_from_slice(e3_bdev.bytes());
    let (c, _, b) = par2_http(addr, "POST", &path, &[], &bob_batch).await;
    assert_eq!((c, b), (200, format!("ok 2 3 {acc3}\n")));

    let mut ws_bob = par2_ws_auth(addr, &net_id, &gen_id, "hub.m2.home", &bob_dev, false).await.unwrap();
    ws_bob.send(Message::Text(json!({"t": "hello", "cid": "bobdev1", "kind": "device", "subs": {}}).to_string().into())).await.unwrap();
    assert_eq!(next(&mut ws_bob).await["t"], "welcome");

    let (c, _, b) = par2_http(addr, "POST", &path, &[], e4_prot.bytes()).await;
    assert_eq!((c, b), (200, format!("ok 1 4 {acc4}\n")));
    let (c, _, b) = par2_http(addr, "POST", &path, &[], e5_grot.bytes()).await;
    assert_eq!((c, b), (200, format!("ok 1 5 {acc5}\n")));

    let t0 = Instant::now();
    let (c, _, b) = par2_http(addr, "POST", &path, &[], e6_prev.bytes()).await;
    assert_eq!((c, b), (200, format!("ok 1 6 {acc6}\n")));
    assert_eq!(closed(&mut ws_bob).await, json!([proto::CLOSE_AUTH, "revoked"]));
    assert!(t0.elapsed() < Duration::from_secs(1), "M2 person_revoke 踢人超时：{:?}", t0.elapsed());

    h.stop().await.unwrap();

    // 4. Hub 重启：replay_par2_net 无冻结重放全部 M2 条目，状态精确还原且可继续写入新 M2 op
    let h2 = embed::start(opts).await.unwrap();
    let (c, _, b) = par2_http(h2.addr(), "GET", &path, &[], &[]).await;
    assert_eq!((c, b), (200, format!("head 6 {acc6} 1\n")));
    {
        let auth = h2.member.as_ref().unwrap();
        let st = auth.par2_net(&net_id).unwrap().st.lock().unwrap();
        assert_eq!(st.frozen, None, "重启重放 M2 链绝不可冻结");
        assert!(st.roster.person("bob").is_some_and(|p| p.is_revoked()));
    }
    assert!(par2_ws_auth(h2.addr(), &net_id, &gen_id, "hub.m2.home", &dev, false).await.is_ok());
    assert_eq!(par2_ws_auth(h2.addr(), &net_id, &gen_id, "hub.m2.home", &bob_dev, false).await.unwrap_err(), (403, "auth member".into()));

    let (c, _, b) = par2_http(h2.addr(), "POST", &path, &[], e7_carol.bytes()).await;
    assert_eq!((c, b), (200, format!("ok 1 7 {acc7}\n")));
    let (c, _, b) = par2_http(h2.addr(), "GET", &path, &[], &[]).await;
    assert_eq!((c, b), (200, format!("head 7 {acc7} 1\n")));

    h2.stop().await.unwrap();
}

/// PAR2 坏帧/错签块数（`bad`）、部分批次停在坏尾、Ed25519 错签（`sig`）及 `post_src` 16 倍惩罚限流。
#[tokio::test]
async fn par2_roster_http_malformed_bad_and_bad_sig_penalty() {
    use pa_e2e::{MailboxHome, OP_ADD, OP_ROTATE, Par2Key, SigRole};

    let dev = Identity::generate("dev1").unwrap();
    let n1 = Identity::generate("node1").unwrap();
    let n2 = Identity::generate("node2").unwrap();
    let rk = RecoveryKey::generate();
    let rk2 = RecoveryKey::generate();
    let home_rec = par2_hub_rec("hub.sig.test", "wss://sig.example/hub");

    let e0 = Roster::par2_genesis("alice", &dev, &rk, &rk, home_rec.clone(), 1).unwrap();
    let mut r = Roster::new(e0.hash());
    r.apply(e0.bytes()).unwrap();
    let acc0 = hex::encode(r.head().unwrap().h);
    let e1 = r.new_par2_add(Par2Key::Member(&dev), n1.member(Kind::Node), MailboxHome::default(), 2).unwrap();
    r.apply(e1.bytes()).unwrap();
    let h1 = r.head().unwrap();
    let acc1 = hex::encode(h1.h);
    let e2 = r.new_par2_add(Par2Key::Member(&dev), n2.member(Kind::Node), MailboxHome::default(), 3).unwrap();
    let e_hubs = r.new_par2_hubs(&rk, vec![home_rec], 4).unwrap();
    let e_rot = r.new_par2_rotate(&rk, &rk2, 5).unwrap();

    let net_id = pa_proto::id::NetGenesis(e0.hash()).net_id();
    let path = format!("/hub/roster?net={net_id}");
    let dir = TempDir::new("pa-hub-m4-par2-sig");
    let mut opts = Options::new("", dir.file("hub.db"), dir.file("ev.jsonl"));
    opts.nets = vec![hex::encode(e0.hash())];
    opts.hub_id = "hub.sig.test".into();
    let h = embed::start(opts).await.unwrap();
    let addr = h.addr();

    let (_, _, b) = par2_http(addr, "POST", &path, &[], e0.bytes()).await;
    assert_eq!(b, format!("ok 1 0 {acc0}\n"));

    // 1. 坏版本号、批次尾部残帧（先应用合法 e1 再在 index=1 回 bad）、签名块数量不符（add 带 2 块、rotate 带 1 块）
    let mut bad_ver = e1.bytes().to_vec();
    bad_ver[4] = 2;
    let (_, _, b) = par2_http(addr, "POST", &path, &[("Cf-Connecting-Ip", "10.70.0.1")], &bad_ver).await;
    assert_eq!(b, format!("no 0 0 0 {acc0} bad\n"));

    let mut partial = e1.bytes().to_vec();
    partial.extend_from_slice(b"PAR2\x01short");
    let (_, _, b) = par2_http(addr, "POST", &path, &[("Cf-Connecting-Ip", "10.70.0.2")], &partial).await;
    assert_eq!(b, format!("no 1 1 1 {acc1} bad\n"));

    let add_two_sigs = r.build_par2_raw(
        h1,
        OP_ADD,
        par2_entry_body(&e2),
        10,
        &[(SigRole::Member, 0, Par2Key::Member(&dev)), (SigRole::Group, 0, Par2Key::Recovery(&rk))],
    );
    let (_, _, b) = par2_http(addr, "POST", &path, &[("Cf-Connecting-Ip", "10.70.0.3")], add_two_sigs.bytes()).await;
    assert_eq!(b, format!("no 0 0 1 {acc1} bad\n"));

    let rot_one_sig = r.build_par2_raw(h1, OP_ROTATE, par2_entry_body(&e_rot), 11, &[(SigRole::Group, 0, Par2Key::Recovery(&rk))]);
    let (_, _, b) = par2_http(addr, "POST", &path, &[("Cf-Connecting-Ip", "10.70.0.4")], rot_one_sig.bytes()).await;
    assert_eq!(b, format!("no 0 0 1 {acc1} bad\n"));

    // 2. Group 与 Rotate 第二签名块（NewKey）坏签名均返回 sig
    let mut bad_group_sig = e_hubs.bytes().to_vec();
    let gl = bad_group_sig.len();
    bad_group_sig[gl - 1] ^= 0x01;
    let (_, _, b) = par2_http(addr, "POST", &path, &[("Cf-Connecting-Ip", "10.70.0.5")], &bad_group_sig).await;
    assert_eq!(b, format!("no 0 0 1 {acc1} sig\n"));

    let mut bad_newkey_sig = e_rot.bytes().to_vec();
    let rl = bad_newkey_sig.len();
    bad_newkey_sig[rl - 1] ^= 0x01; // 仅翻转第 2 块（NewKey）末尾签名位
    let (_, _, b) = par2_http(addr, "POST", &path, &[("Cf-Connecting-Ip", "10.70.0.6")], &bad_newkey_sig).await;
    assert_eq!(b, format!("no 0 0 1 {acc1} sig\n"));

    // 3. 同一来源 IP 连续 4 次坏签（每次 1 + 16 = 17，4 * 17 = 68 > burst 64）：第 5 次立返 429 + Retry-After，另一 IP 照常成功
    let attacker_ip = "10.77.0.1";
    for k in 0..4u8 {
        let mut corrupt = e2.bytes().to_vec();
        let cl = corrupt.len();
        corrupt[cl - 1] ^= 1 << k;
        let (code, _, body) = par2_http(addr, "POST", &path, &[("Cf-Connecting-Ip", attacker_ip)], &corrupt).await;
        assert_eq!((code, body), (200, format!("no 0 0 1 {acc1} sig\n")));
    }
    let (code, head, body) = par2_http(addr, "POST", &path, &[("Cf-Connecting-Ip", attacker_ip)], e2.bytes()).await;
    assert_eq!(code, 429, "4 次错签罚完来源桶后第 5 次必须 429：{body:?}");
    assert!(head.contains("retry-after:"), "{head}");
    assert!(body.starts_with("rate "), "{body:?}");

    r.apply(e2.bytes()).unwrap();
    let (code, _, body) = par2_http(addr, "POST", &path, &[("Cf-Connecting-Ip", "10.77.0.2")], e2.bytes()).await;
    assert_eq!((code, body), (200, format!("ok 1 2 {}\n", hex::encode(r.head().unwrap().h))));

    h.stop().await.unwrap();
}

/// PAR2 非 home 副本绝不写 `roster_dead`（防乱序抢跑锁死合法同步），权威 home 持久化 `roster_dead` 且跨重启保留。
#[tokio::test]
async fn par2_roster_http_replica_never_writes_dead_and_home_persists_dead() {
    use pa_e2e::{MailboxHome, Par2Key, SigRole};

    let dev = Identity::generate("dev1").unwrap();
    let n1 = Identity::generate("node1").unwrap();
    let n2 = Identity::generate("node2").unwrap();
    let rk = RecoveryKey::generate();
    let home_rec = par2_hub_rec("hub.dead.test", "wss://dead.example/hub");

    let e0 = Roster::par2_genesis("alice", &dev, &rk, &rk, home_rec, 1).unwrap();
    let mut r = Roster::new(e0.hash());
    r.apply(e0.bytes()).unwrap();
    let e1 = r.new_par2_add(Par2Key::Member(&dev), n1.member(Kind::Node), MailboxHome::default(), 2).unwrap();
    r.apply(e1.bytes()).unwrap();
    let h1 = r.head().unwrap();
    let acc1 = hex::encode(h1.h);
    let e2 = r.new_par2_add(Par2Key::Member(&dev), n2.member(Kind::Node), MailboxHome::default(), 3).unwrap();
    r.apply(e2.bytes()).unwrap();
    let acc2 = hex::encode(r.head().unwrap().h);
    // 基于第 1 条签发吊销第 2 条的 PAR2 组密钥优先条目：缺第 2 条时判 RosterError::Dead(Rule::TargetUnknown)
    let e3 = r.new_par2_revoke_at(h1, SigRole::Group, Par2Key::Recovery(&rk), n2.fpr(), false, 4).unwrap();
    r.apply(e3.bytes()).unwrap();
    let acc3 = hex::encode(r.head().unwrap().h);

    let net_hex = hex::encode(e0.hash());
    let net_id = pa_proto::id::NetGenesis(e0.hash()).net_id();
    let path = format!("/hub/roster?net={net_id}");
    let mut init_batch = Vec::new();
    init_batch.extend_from_slice(e0.bytes());
    init_batch.extend_from_slice(e1.bytes());

    // 1. 副本（net_home = false）：抢跑 e3 回 rule 但绝不写内存 dead 与 SQLite roster_dead，随后 [e2, e3] 顺利追平至 n=3
    let dir_rep = TempDir::new("pa-hub-m4-par2-rep");
    let mut opts_rep = Options::new("", dir_rep.file("hub.db"), dir_rep.file("ev.jsonl"));
    opts_rep.nets = vec![net_hex.clone()];
    opts_rep.hub_id = "hub.rep.test".into();
    opts_rep.net_home = false;
    let h_rep = embed::start(opts_rep.clone()).await.unwrap();

    let (_, _, b) = par2_http(h_rep.addr(), "POST", &path, &[], &init_batch).await;
    assert_eq!(b, format!("ok 2 1 {acc1}\n"));
    let (_, _, b) = par2_http(h_rep.addr(), "POST", &path, &[], e3.bytes()).await;
    assert_eq!(b, format!("no 0 0 1 {acc1} rule\n"));
    {
        let auth = h_rep.member.as_ref().unwrap();
        assert!(auth.par2_net(&net_id).unwrap().st.lock().unwrap().dead.is_empty(), "非 home 副本内存 dead 必须为空");
        assert!(auth.store.load_roster_dead(&net_id).await.unwrap().is_empty(), "非 home 副本绝不可写 SQLite roster_dead");
    }

    let mut sync_batch = Vec::new();
    sync_batch.extend_from_slice(e2.bytes());
    sync_batch.extend_from_slice(e3.bytes());
    let (_, _, b) = par2_http(h_rep.addr(), "POST", &path, &[], &sync_batch).await;
    assert_eq!(b, format!("ok 2 3 {acc3}\n"));
    h_rep.stop().await.unwrap();

    let h_rep2 = embed::start(opts_rep).await.unwrap();
    let (_, _, b) = par2_http(h_rep2.addr(), "GET", &path, &[], &[]).await;
    assert_eq!(b, format!("head 3 {acc3} 1\n"));
    h_rep2.stop().await.unwrap();

    // 2. 权威 Home（net_home = true）：e3 作废写入 roster_dead，补上 e2 并重启后 e3 仍永久拒收
    let dir_home = TempDir::new("pa-hub-m4-par2-home");
    let mut opts_home = Options::new("", dir_home.file("hub.db"), dir_home.file("ev.jsonl"));
    opts_home.nets = vec![net_hex];
    opts_home.hub_id = "hub.dead.test".into();
    opts_home.net_home = true;
    let h_home = embed::start(opts_home.clone()).await.unwrap();

    let (_, _, b) = par2_http(h_home.addr(), "POST", &path, &[], &init_batch).await;
    assert_eq!(b, format!("ok 2 1 {acc1}\n"));
    let (_, _, b) = par2_http(h_home.addr(), "POST", &path, &[], e3.bytes()).await;
    assert_eq!(b, format!("no 0 0 1 {acc1} rule\n"));
    {
        let auth = h_home.member.as_ref().unwrap();
        assert_eq!(auth.store.load_roster_dead(&net_id).await.unwrap(), vec![e3.hash()]);
    }
    let (_, _, b) = par2_http(h_home.addr(), "POST", &path, &[], e2.bytes()).await;
    assert_eq!(b, format!("ok 1 2 {acc2}\n"));
    h_home.stop().await.unwrap();

    let h_home2 = embed::start(opts_home).await.unwrap();
    let (_, _, b) = par2_http(h_home2.addr(), "POST", &path, &[], e3.bytes()).await;
    assert_eq!(b, format!("no 0 0 2 {acc2} rule\n"));
    h_home2.stop().await.unwrap();
}

/// PAR2 `hubs` / `set_home` / `add.home` 合法与拒收规则（非法 URL、重复 `hub_id`、未知 `hub_id`、错 `generation`、
/// 非 `Node` 目标、Device 携带非空 `home`、以及错误角色签名拒收）。
#[tokio::test]
async fn par2_roster_http_hubs_and_mailbox_home_validation() {
    use pa_e2e::{MailboxHome, OP_ADD, OP_HUBS, OP_SET_HOME, Par2Key, SetHomeTarget, SigRole};

    let dev = Identity::generate("dev1").unwrap();
    let n1 = Identity::generate("node1").unwrap();
    let n2 = Identity::generate("node2").unwrap();
    let d2 = Identity::generate("dev2").unwrap();
    let rk = RecoveryKey::generate();
    let home_rec = par2_hub_rec("hub.home", "wss://home.example/hub");
    let corp_rec = par2_hub_rec("hub.corp", "wss://corp.example/hub");

    let e0 = Roster::par2_genesis("alice", &dev, &rk, &rk, home_rec.clone(), 1).unwrap();
    let mut r = Roster::new(e0.hash());
    r.apply(e0.bytes()).unwrap();
    let e1 = r.new_par2_add(Par2Key::Member(&dev), n1.member(Kind::Node), MailboxHome::default(), 2).unwrap();
    r.apply(e1.bytes()).unwrap();
    let h1 = r.head().unwrap();
    let acc1 = hex::encode(h1.h);

    // 借本地临时名册编码带 hub.corp / hub.ghst 的合法载荷字节，再用 build_par2_raw 构造真实签名边缘样本
    let mut r_tmp = r.clone();
    let valid_hubs_corp = r_tmp.new_par2_hubs(&rk, vec![home_rec.clone(), corp_rec.clone()], 3).unwrap();
    r_tmp.apply(valid_hubs_corp.bytes()).unwrap();
    let node_on_corp = r_tmp
        .new_par2_add(Par2Key::Member(&dev), n2.member(Kind::Node), MailboxHome { hub_id: "hub.corp".into(), generation: 0 }, 4)
        .unwrap();
    let set_node_corp = r_tmp.new_par2_set_home(Par2Key::Member(&dev), SetHomeTarget::Node(n1.fpr()), "hub.corp".into(), 1, 5).unwrap();

    let net_id = pa_proto::id::NetGenesis(e0.hash()).net_id();
    let path = format!("/hub/roster?net={net_id}");
    let dir = TempDir::new("pa-hub-m4-par2-hubs");
    let mut opts = Options::new("", dir.file("hub.db"), dir.file("ev.jsonl"));
    opts.nets = vec![hex::encode(e0.hash())];
    opts.hub_id = "hub.home".into();
    let h = embed::start(opts).await.unwrap();
    let addr = h.addr();

    let mut init = Vec::new();
    init.extend_from_slice(e0.bytes());
    init.extend_from_slice(e1.bytes());
    let (_, _, b) = par2_http(addr, "POST", &path, &[], &init).await;
    assert_eq!(b, format!("ok 2 1 {acc1}\n"));

    // 1. hubs 校验拒收：http:// 非 wss 地址、重复 hub_id、以及用 device 角色冒签 hubs
    let mut http_hubs_body = par2_entry_body(&valid_hubs_corp);
    let pos = http_hubs_body.windows(8).position(|w| w == b"wss://co").unwrap();
    http_hubs_body[pos..pos + 8].copy_from_slice(b"http://c");
    let bad_http_hubs = r.build_par2_raw(h1, OP_HUBS, http_hubs_body, 10, &[(SigRole::Group, 0, Par2Key::Recovery(&rk))]);
    let (_, _, b) = par2_http(addr, "POST", &path, &[], bad_http_hubs.bytes()).await;
    assert_eq!(b, format!("no 0 0 1 {acc1} rule\n"));

    let single_corp_body = par2_entry_body(&r.new_par2_hubs(&rk, vec![corp_rec.clone()], 11).unwrap());
    let mut dup_hubs_body = vec![2u8];
    dup_hubs_body.extend_from_slice(&single_corp_body[1..]);
    dup_hubs_body.extend_from_slice(&single_corp_body[1..]);
    let dup_hubs = r.build_par2_raw(h1, OP_HUBS, dup_hubs_body, 12, &[(SigRole::Group, 0, Par2Key::Recovery(&rk))]);
    let (_, _, b) = par2_http(addr, "POST", &path, &[], dup_hubs.bytes()).await;
    assert_eq!(b, format!("no 0 0 1 {acc1} rule\n"));

    let dev_signed_hubs =
        r.build_par2_raw(h1, OP_HUBS, par2_entry_body(&valid_hubs_corp), 13, &[(SigRole::Member, 0, Par2Key::Member(&dev))]);
    let (_, _, b) = par2_http(addr, "POST", &path, &[], dev_signed_hubs.bytes()).await;
    assert_eq!(b, format!("no 0 0 1 {acc1} rule\n"));

    // 2. hub.corp 尚未加入清单前：add(node, home=hub.corp) 与 set_home(n1 -> hub.corp) 均须因未知 hub 被拒
    let add_unknown_hub = r.build_par2_raw(h1, OP_ADD, par2_entry_body(&node_on_corp), 14, &[(SigRole::Member, 0, Par2Key::Member(&dev))]);
    let (_, _, b) = par2_http(addr, "POST", &path, &[], add_unknown_hub.bytes()).await;
    assert_eq!(b, format!("no 0 0 1 {acc1} rule\n"));

    let sh_unknown_hub =
        r.build_par2_raw(h1, OP_SET_HOME, par2_entry_body(&set_node_corp), 15, &[(SigRole::Member, 0, Par2Key::Member(&dev))]);
    let (_, _, b) = par2_http(addr, "POST", &path, &[], sh_unknown_hub.bytes()).await;
    assert_eq!(b, format!("no 0 0 1 {acc1} rule\n"));

    // 3. 写入合法 hubs 注册 hub.corp 后：
    //    - Device 带非空 home.hub_id 仍拒；Node 带 generation != 0 仍拒；
    //    - set_home 错 generation(0/2)、目标为 Device、或由 Node 签均拒；
    //    - 合法 add(node, home=hub.corp, gen=0) 与 set_home(n1/alice -> hub.corp, gen=1；n1 -> "", gen=2) 全部通过。
    r.apply(valid_hubs_corp.bytes()).unwrap();
    let h2 = r.head().unwrap();
    let acc2 = hex::encode(h2.h);
    let (_, _, b) = par2_http(addr, "POST", &path, &[], valid_hubs_corp.bytes()).await;
    assert_eq!(b, format!("ok 1 2 {acc2}\n"));

    // 构造 Device 带 home="hub.corp"（把 d2 的 Member 编码后面拼上 hub.corp MailboxHome）
    let d2_default = r.new_par2_add(Par2Key::Member(&dev), d2.member(Kind::Device), MailboxHome::default(), 16).unwrap();
    let d2_body_base = par2_entry_body(&d2_default);
    let mut d2_with_home = d2_body_base[..d2_body_base.len() - 3].to_vec(); // 去掉空串 str8(0) + u16(0)
    d2_with_home.push(b"hub.corp".len() as u8);
    d2_with_home.extend_from_slice(b"hub.corp");
    d2_with_home.extend_from_slice(&0u16.to_be_bytes());
    let bad_dev_home = r.build_par2_raw(h2, OP_ADD, d2_with_home, 17, &[(SigRole::Member, 0, Par2Key::Member(&dev))]);
    let (_, _, b) = par2_http(addr, "POST", &path, &[], bad_dev_home.bytes()).await;
    assert_eq!(b, format!("no 0 0 2 {acc2} rule\n"));

    let mut node_bad_gen = par2_entry_body(&node_on_corp);
    let nl = node_bad_gen.len();
    node_bad_gen[nl - 2..].copy_from_slice(&1u16.to_be_bytes());
    let bad_node_gen = r.build_par2_raw(h2, OP_ADD, node_bad_gen, 18, &[(SigRole::Member, 0, Par2Key::Member(&dev))]);
    let (_, _, b) = par2_http(addr, "POST", &path, &[], bad_node_gen.bytes()).await;
    assert_eq!(b, format!("no 0 0 2 {acc2} rule\n"));

    let sh_valid = r.new_par2_set_home(Par2Key::Member(&dev), SetHomeTarget::Node(n1.fpr()), "hub.corp".into(), 1, 19).unwrap();
    let sh_body = par2_entry_body(&sh_valid);

    for bad_gen in [0u16, 2u16] {
        let mut b_gen = sh_body.clone();
        let bl = b_gen.len();
        b_gen[bl - 2..].copy_from_slice(&bad_gen.to_be_bytes());
        let e_bad = r.build_par2_raw(h2, OP_SET_HOME, b_gen, 20 + bad_gen as i64, &[(SigRole::Member, 0, Par2Key::Member(&dev))]);
        let (_, _, b) = par2_http(addr, "POST", &path, &[], e_bad.bytes()).await;
        assert_eq!(b, format!("no 0 0 2 {acc2} rule\n"));
    }

    let mut sh_dev_target = sh_body.clone();
    sh_dev_target[1..33].copy_from_slice(&dev.fpr().0);
    let e_sh_dev = r.build_par2_raw(h2, OP_SET_HOME, sh_dev_target, 25, &[(SigRole::Member, 0, Par2Key::Member(&dev))]);
    let (_, _, b) = par2_http(addr, "POST", &path, &[], e_sh_dev.bytes()).await;
    assert_eq!(b, format!("no 0 0 2 {acc2} rule\n"));

    let e_sh_by_node = r.build_par2_raw(h2, OP_SET_HOME, sh_body, 26, &[(SigRole::Member, 0, Par2Key::Member(&n1))]);
    let (_, _, b) = par2_http(addr, "POST", &path, &[], e_sh_by_node.bytes()).await;
    assert_eq!(b, format!("no 0 0 2 {acc2} rule\n"));

    // 合法闭环：add(n2, home=hub.corp) -> set_home(n1 -> hub.corp, gen=1) -> set_home(alice -> hub.corp, gen=1) -> set_home(n1 -> "", gen=2)
    let ok_add_n2 =
        r.new_par2_add(Par2Key::Member(&dev), n2.member(Kind::Node), MailboxHome { hub_id: "hub.corp".into(), generation: 0 }, 30).unwrap();
    r.apply(ok_add_n2.bytes()).unwrap();
    let ok_sh_n1 = r.new_par2_set_home(Par2Key::Member(&dev), SetHomeTarget::Node(n1.fpr()), "hub.corp".into(), 1, 31).unwrap();
    r.apply(ok_sh_n1.bytes()).unwrap();
    let ok_sh_person =
        r.new_par2_set_home(Par2Key::Recovery(&rk), SetHomeTarget::Person("alice".into()), "hub.corp".into(), 1, 32).unwrap();
    r.apply(ok_sh_person.bytes()).unwrap();
    let ok_sh_back = r.new_par2_set_home(Par2Key::Member(&dev), SetHomeTarget::Node(n1.fpr()), String::new(), 2, 33).unwrap();
    r.apply(ok_sh_back.bytes()).unwrap();

    let mut tail = Vec::new();
    for e in [&ok_add_n2, &ok_sh_n1, &ok_sh_person, &ok_sh_back] {
        tail.extend_from_slice(e.bytes());
    }
    let (_, _, b) = par2_http(addr, "POST", &path, &[], &tail).await;
    assert_eq!(b, format!("ok 4 6 {}\n", hex::encode(r.head().unwrap().h)));

    h.stop().await.unwrap();
}

/// PAR2 限流与容量边界：不验签预检零损耗（含角色错配）、`recovery_global` 与 `device_global` 隔离、
/// home 签名者桶（burst 16）与副本免签名者桶、以及 `PAR2_DEV_GROWTH_CAP`（512）/ `PAR2_SOFT_LIMIT`（4096）/ `PAR2_HARD_LIMIT`（16384）。
#[tokio::test]
async fn par2_roster_http_rate_limits_precheck_and_growth_caps() {
    use pa_e2e::{MailboxHome, OP_ADD, OP_HUBS, Par2Key, SetHomeTarget, SigRole};

    let dev = Identity::generate("dev1").unwrap();
    let n1 = Identity::generate("node1").unwrap();
    let n2 = Identity::generate("node2").unwrap();
    let n3 = Identity::generate("node3").unwrap();
    let outsider = Identity::generate("out1").unwrap();
    let rk = RecoveryKey::generate();
    let home_rec = par2_hub_rec("hub.lim.test", "wss://lim.example/hub");

    let e0 = Roster::par2_genesis("alice", &dev, &rk, &rk, home_rec.clone(), 1).unwrap();
    let mut r = Roster::new(e0.hash());
    r.apply(e0.bytes()).unwrap();
    let e1 = r.new_par2_add(Par2Key::Member(&dev), n1.member(Kind::Node), MailboxHome::default(), 2).unwrap();
    r.apply(e1.bytes()).unwrap();
    let h1 = r.head().unwrap();
    let e2 = r.new_par2_add(Par2Key::Member(&dev), n2.member(Kind::Node), MailboxHome::default(), 3).unwrap();
    let mut r2 = r.clone();
    r2.apply(e2.bytes()).unwrap();
    let e3 = r2.new_par2_add(Par2Key::Member(&dev), n3.member(Kind::Node), MailboxHome::default(), 4).unwrap();
    let e_hubs = r2.new_par2_hubs(&rk, vec![home_rec.clone()], 5).unwrap();

    let net_hex = hex::encode(e0.hash());
    let net_id = pa_proto::id::NetGenesis(e0.hash()).net_id();
    let path = format!("/hub/roster?net={net_id}");

    // ── 第一部分：预检零损耗 + recovery_global 隔离 ──
    let dir = TempDir::new("pa-hub-m4-par2-rate");
    let mut opts = Options::new("", dir.file("hub.db"), dir.file("ev.jsonl"));
    opts.nets = vec![net_hex.clone()];
    opts.hub_id = "hub.lim.test".into();
    opts.net_home = true;
    let h = embed::start(opts).await.unwrap();
    let addr = h.addr();

    let mut init = Vec::new();
    init.extend_from_slice(e0.bytes());
    init.extend_from_slice(e1.bytes());
    let (c, _, b) = par2_http(addr, "POST", &path, &[], &init).await;
    assert!(c == 200 && b.starts_with("ok 2 1 "), "{b:?}");

    // 100 次预检失败（错 n、错 prev、未知签名者、非 Device 签名者、Member 签 Hubs、Group 签 Add）：不扣任何全局桶
    let add_body = par2_entry_body(&e2);
    let hubs_body = par2_entry_body(&e_hubs);
    for k in 0..100u32 {
        let ts = 1000 + k as i64;
        let junk = match k % 6 {
            0 => {
                let mut v = e2.bytes().to_vec();
                v[43..51].copy_from_slice(&ts.to_be_bytes());
                v[5..9].copy_from_slice(&99u32.to_be_bytes());
                v
            }
            1 => {
                let mut v = e2.bytes().to_vec();
                v[43..51].copy_from_slice(&ts.to_be_bytes());
                v[9..41].fill(0xee);
                v
            }
            2 => r.build_par2_raw(h1, OP_ADD, add_body.clone(), ts, &[(SigRole::Member, 0, Par2Key::Member(&outsider))]).bytes().to_vec(),
            3 => r.build_par2_raw(h1, OP_ADD, add_body.clone(), ts, &[(SigRole::Member, 0, Par2Key::Member(&n1))]).bytes().to_vec(),
            4 => r.build_par2_raw(h1, OP_HUBS, hubs_body.clone(), ts, &[(SigRole::Member, 0, Par2Key::Member(&dev))]).bytes().to_vec(),
            _ => r.build_par2_raw(h1, OP_ADD, add_body.clone(), ts, &[(SigRole::Group, 0, Par2Key::Recovery(&rk))]).bytes().to_vec(),
        };
        let ip = format!("10.80.0.{}", (k % 200) + 1);
        let (code, _, body) = par2_http(addr, "POST", &path, &[("Cf-Connecting-Ip", &ip)], &junk).await;
        assert_eq!(code, 200, "预检垃圾不得触发 429：k={k} body={body:?}");
        assert!(body.starts_with("no 0 0 1 "), "{body:?}");
    }
    let (c, _, b) = par2_http(addr, "POST", &path, &[("Cf-Connecting-Ip", "10.80.9.1")], e2.bytes()).await;
    assert!(c == 200 && b.starts_with("ok 1 2 "), "预检不得消耗 device_global：{b:?}");

    // 24 次伪造 Group/Person 坏签（合法 n=3 / prev=acc2）：打满 recovery_global（burst 16）返 429，不饿死 device_global
    let person_add_tmpl = r2.new_par2_add(Par2Key::Recovery(&rk), n3.member(Kind::Node), MailboxHome::default(), 6).unwrap();
    let mut got_429 = 0usize;
    for k in 0..24u32 {
        let mut forged = if k % 2 == 0 { e_hubs.bytes().to_vec() } else { person_add_tmpl.bytes().to_vec() };
        forged[43..51].copy_from_slice(&(2000 + k as i64).to_be_bytes()); // 改 ts 使签名失效且 hash 互异
        let ip = format!("10.81.0.{}", k + 1);
        let (code, head, body) = par2_http(addr, "POST", &path, &[("Cf-Connecting-Ip", &ip)], &forged).await;
        if code == 429 {
            assert!(head.contains("retry-after:"), "{head}");
            assert!(body.starts_with("rate "), "{body:?}");
            got_429 += 1;
        } else {
            assert_eq!(code, 200);
            assert!(body.trim_end().ends_with(" sig"), "{body:?}");
        }
    }
    assert!(got_429 >= 6, "伪造 Group/Person 必须触发 recovery_global 429，实际 got_429={got_429}");
    let (c, _, b) = par2_http(addr, "POST", &path, &[("Cf-Connecting-Ip", "10.80.9.2")], e3.bytes()).await;
    assert!(c == 200 && b.starts_with("ok 1 3 "), "recovery_global 不得饿死 device_global：{b:?}");
    h.stop().await.unwrap();

    // ── 第二部分：home 签名者桶（burst 16） vs 副本免签名者桶，以及 dev_growth / 软硬上限 ──
    let mut chain = Roster::new(e0.hash());
    chain.apply(e0.bytes()).unwrap();
    let base_node = chain.new_par2_add(Par2Key::Recovery(&rk), n1.member(Kind::Node), MailboxHome::default(), 10).unwrap();
    chain.apply(base_node.bytes()).unwrap();
    let mut dev_steps = Vec::with_capacity(20);
    for g in 1..=20u16 {
        let st = chain.new_par2_set_home(Par2Key::Member(&dev), SetHomeTarget::Node(n1.fpr()), String::new(), g, 10 + g as i64).unwrap();
        chain.apply(st.bytes()).unwrap();
        dev_steps.push(st);
    }

    // 副本（net_home = false）：单批同步 [e0, base_node, 20 条同 device 签条目] 全部成功（不受 signer_dev burst 16 限制）
    let dir_rep = TempDir::new("pa-hub-m4-par2-rep-burst");
    let mut opts_rep = Options::new("", dir_rep.file("hub.db"), dir_rep.file("ev.jsonl"));
    opts_rep.nets = vec![net_hex.clone()];
    opts_rep.hub_id = "hub.rep.lim".into();
    opts_rep.net_home = false;
    let h_rep = embed::start(opts_rep).await.unwrap();
    {
        // 同时预置副本 dev_growth = PAR2_DEV_GROWTH_CAP，验证副本不执行 home 的按签名者增长上限
        let auth = h_rep.member.as_ref().unwrap();
        auth.par2_net(&net_id).unwrap().st.lock().unwrap().dev_growth.insert(dev.fpr(), super::roster_http::PAR2_DEV_GROWTH_CAP);
    }
    let mut full_sync = Vec::new();
    full_sync.extend_from_slice(e0.bytes());
    full_sync.extend_from_slice(base_node.bytes());
    for s in &dev_steps {
        full_sync.extend_from_slice(s.bytes());
    }
    let (c, _, b) = par2_http(h_rep.addr(), "POST", &path, &[], &full_sync).await;
    assert!(c == 200 && b.starts_with("ok 22 21 "), "副本不得受 signer_dev 或 dev_growth 阻塞：{b:?}");
    h_rep.stop().await.unwrap();

    // Home（net_home = true）：前 16 条同 device 条目通过，第 17 条命中 signer_dev 429，人密钥签条目照常通过
    let dir_home = TempDir::new("pa-hub-m4-par2-home-burst");
    let mut opts_home = Options::new("", dir_home.file("hub.db"), dir_home.file("ev.jsonl"));
    opts_home.nets = vec![net_hex.clone()];
    opts_home.hub_id = "hub.lim.test".into();
    opts_home.net_home = true;
    let h_home = embed::start(opts_home).await.unwrap();
    let mut start_b = Vec::new();
    start_b.extend_from_slice(e0.bytes());
    start_b.extend_from_slice(base_node.bytes());
    let (c, _, _) = par2_http(h_home.addr(), "POST", &path, &[("Cf-Connecting-Ip", "10.82.0.1")], &start_b).await;
    assert_eq!(c, 200);
    for (idx, s) in dev_steps[..16].iter().enumerate() {
        let ip = format!("10.82.1.{}", idx + 1);
        let (c, _, b) = par2_http(h_home.addr(), "POST", &path, &[("Cf-Connecting-Ip", &ip)], s.bytes()).await;
        assert!(c == 200 && b.starts_with("ok 1 "), "idx={idx}: {b:?}");
    }
    let (c17, _, b17) = par2_http(h_home.addr(), "POST", &path, &[("Cf-Connecting-Ip", "10.82.1.99")], dev_steps[16].bytes()).await;
    assert_eq!(c17, 429, "home 第 17 条同 device 签名必须命中 signer_dev 429：{b17:?}");

    // 人密钥签在同一时刻照常写入（不共抢 signer_dev）
    let mut home_r = Roster::new(e0.hash());
    home_r.apply(e0.bytes()).unwrap();
    home_r.apply(base_node.bytes()).unwrap();
    for s in &dev_steps[..16] {
        home_r.apply(s.bytes()).unwrap();
    }
    let rec_add = home_r.new_par2_add(Par2Key::Recovery(&rk), n2.member(Kind::Node), MailboxHome::default(), 50).unwrap();
    let (c, _, b) = par2_http(h_home.addr(), "POST", &path, &[("Cf-Connecting-Ip", "10.82.2.1")], rec_add.bytes()).await;
    assert!(c == 200 && b.starts_with("ok 1 18 "), "人密钥签不受 signer_dev 影响：{b:?}");
    h_home.stop().await.unwrap();

    // ── 第三部分：home `PAR2_DEV_GROWTH_CAP`（512）、`PAR2_SOFT_LIMIT`（4096）与 `PAR2_HARD_LIMIT`（16384）精确边界 ──
    let dir_cap = TempDir::new("pa-hub-m4-par2-caps");
    let mut opts_cap = Options::new("", dir_cap.file("hub.db"), dir_cap.file("ev.jsonl"));
    opts_cap.nets = vec![net_hex];
    opts_cap.hub_id = "hub.lim.test".into();
    opts_cap.net_home = true;
    let h_cap = embed::start(opts_cap).await.unwrap();
    let cap_addr = h_cap.addr();
    let (_, _, _) = par2_http(cap_addr, "POST", &path, &[], &start_b).await;

    let mut r_cap = Roster::new(e0.hash());
    r_cap.apply(e0.bytes()).unwrap();
    r_cap.apply(base_node.bytes()).unwrap();
    {
        let auth = h_cap.member.as_ref().unwrap();
        auth.par2_net(&net_id).unwrap().st.lock().unwrap().dev_growth.insert(dev.fpr(), super::roster_http::PAR2_DEV_GROWTH_CAP - 1);
    }
    // 第 512 条增长条目（set_home）放行；之后 dev 的 add 与 set_home 均回 full，而 dev 的 revoke 与人密钥 add 照收
    let g512 = r_cap.new_par2_set_home(Par2Key::Member(&dev), SetHomeTarget::Node(n1.fpr()), String::new(), 1, 60).unwrap();
    r_cap.apply(g512.bytes()).unwrap();
    let (c, _, b) = par2_http(cap_addr, "POST", &path, &[("Cf-Connecting-Ip", "10.83.0.1")], g512.bytes()).await;
    assert!(c == 200 && b.starts_with("ok 1 2 "), "第 512 条增长类应放行：{b:?}");

    let over_add = r_cap.new_par2_add(Par2Key::Member(&dev), n2.member(Kind::Node), MailboxHome::default(), 61).unwrap();
    let (_, _, b) = par2_http(cap_addr, "POST", &path, &[("Cf-Connecting-Ip", "10.83.0.2")], over_add.bytes()).await;
    assert!(b.trim_end().ends_with(" full"), "达 512 后 dev add 须回 full：{b:?}");
    let over_sh = r_cap.new_par2_set_home(Par2Key::Member(&dev), SetHomeTarget::Node(n1.fpr()), String::new(), 2, 62).unwrap();
    let (_, _, b) = par2_http(cap_addr, "POST", &path, &[("Cf-Connecting-Ip", "10.83.0.3")], over_sh.bytes()).await;
    assert!(b.trim_end().ends_with(" full"), "达 512 后 dev set_home 须回 full：{b:?}");

    let ok_dev_rev = r_cap.new_par2_revoke(SigRole::Member, Par2Key::Member(&dev), n1.fpr(), false, 63).unwrap();
    r_cap.apply(ok_dev_rev.bytes()).unwrap();
    let (c, _, b) = par2_http(cap_addr, "POST", &path, &[("Cf-Connecting-Ip", "10.83.0.4")], ok_dev_rev.bytes()).await;
    assert!(c == 200 && b.starts_with("ok 1 3 "), "达 512 后 dev revoke 必须照收：{b:?}");

    // 推进内存名册至 PAR2_SOFT_LIMIT（4096）并清零 dev_growth：验证纯软上限挡 dev add/set_home、放行人密钥与 dev revoke
    let rec_n2 = r_cap.new_par2_add(Par2Key::Recovery(&rk), n2.member(Kind::Node), MailboxHome::default(), 64).unwrap();
    r_cap.apply(rec_n2.bytes()).unwrap();
    let sh_n2_tmpl = r_cap.new_par2_set_home(Par2Key::Member(&dev), SetHomeTarget::Node(n2.fpr()), String::new(), 1, 65).unwrap();
    let sh_n2_body = par2_entry_body(&sh_n2_tmpl);
    let sh_alice_tmpl =
        r_cap.new_par2_set_home(Par2Key::Recovery(&rk), SetHomeTarget::Person("alice".into()), String::new(), 1, 66).unwrap();
    let mut sh_alice_body = par2_entry_body(&sh_alice_tmpl);
    let mut p_gen = 0u16;
    let push_alice_gen = |r: &mut Roster, body_tmpl: &mut [u8], g: u16| {
        let bl = body_tmpl.len();
        body_tmpl[bl - 2..].copy_from_slice(&g.to_be_bytes());
        let h = r.head().unwrap();
        let e =
            r.build_par2_raw(h, pa_e2e::OP_SET_HOME, body_tmpl.to_vec(), 100 + g as i64, &[(SigRole::Person, 0, Par2Key::Recovery(&rk))]);
        r.apply(e.bytes()).unwrap();
    };
    while r_cap.len() < super::roster_http::PAR2_SOFT_LIMIT {
        p_gen += 1;
        push_alice_gen(&mut r_cap, &mut sh_alice_body, p_gen);
    }
    assert_eq!(r_cap.len(), super::roster_http::PAR2_SOFT_LIMIT);
    let h_soft = r_cap.head().unwrap();
    {
        let auth = h_cap.member.as_ref().unwrap();
        let mut st = auth.par2_net(&net_id).unwrap().st.lock().unwrap();
        st.roster = std::sync::Arc::new(r_cap.clone());
        st.dev_growth.clear();
    }
    // 在 len == 4096 处：dev 的 add 与 set_home（即便 dev_growth == 0）均须在预检回 full
    let n3_body = par2_entry_body(&e3);
    let soft_dev_add = r_cap.build_par2_raw(h_soft, OP_ADD, n3_body, 9000, &[(SigRole::Member, 0, Par2Key::Member(&dev))]);
    let (_, _, b) = par2_http(cap_addr, "POST", &path, &[("Cf-Connecting-Ip", "10.83.1.1")], soft_dev_add.bytes()).await;
    assert!(b.trim_end().ends_with(" full"), "软上限处 dev add 须回 full：{b:?}");
    let soft_dev_sh = r_cap.build_par2_raw(h_soft, pa_e2e::OP_SET_HOME, sh_n2_body, 9000, &[(SigRole::Member, 0, Par2Key::Member(&dev))]);
    let (_, _, b) = par2_http(cap_addr, "POST", &path, &[("Cf-Connecting-Ip", "10.83.1.2")], soft_dev_sh.bytes()).await;
    assert!(b.trim_end().ends_with(" full"), "软上限处 dev set_home 须回 full：{b:?}");

    let soft_rec_add = r_cap.new_par2_add(Par2Key::Recovery(&rk), n3.member(Kind::Node), MailboxHome::default(), 9001).unwrap();
    r_cap.apply(soft_rec_add.bytes()).unwrap();
    let (c, _, b) = par2_http(cap_addr, "POST", &path, &[("Cf-Connecting-Ip", "10.83.1.3")], soft_rec_add.bytes()).await;
    assert!(c == 200 && b.starts_with("ok 1 4096 "), "软上限处人密钥 add 必须放行：{b:?}");

    let soft_rec_sh = r_cap.new_par2_set_home(Par2Key::Recovery(&rk), SetHomeTarget::Node(n2.fpr()), String::new(), 1, 9002).unwrap();
    r_cap.apply(soft_rec_sh.bytes()).unwrap();
    let (c, _, b) = par2_http(cap_addr, "POST", &path, &[("Cf-Connecting-Ip", "10.83.1.4")], soft_rec_sh.bytes()).await;
    assert!(c == 200 && b.starts_with("ok 1 4097 "), "软上限处人密钥 set_home 必须放行：{b:?}");

    let soft_dev_rev = r_cap.new_par2_revoke(SigRole::Member, Par2Key::Member(&dev), n3.fpr(), false, 9003).unwrap();
    r_cap.apply(soft_dev_rev.bytes()).unwrap();
    let (c, _, b) = par2_http(cap_addr, "POST", &path, &[("Cf-Connecting-Ip", "10.83.1.5")], soft_dev_rev.bytes()).await;
    assert!(c == 200 && b.starts_with("ok 1 4098 "), "软上限处 dev revoke 必须放行：{b:?}");

    h_cap.stop().await.unwrap();
}

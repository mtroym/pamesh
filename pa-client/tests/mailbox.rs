//! 信箱客户端对着进程内的 pa-hub 跑：收发、混沌下不丢不重不乱序、状态文件、陈旧状态、交付重试（含取消、panic、丢掉 Inbox）、
//! 出箱上限、在线和信令。

#![allow(clippy::unwrap_used)]

mod common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use pa_client::Path;
use pa_client::mailbox::{Client, ClientEvent, Config, Delivery, Inbox, LinkError, Msg, Note, PublishError, Published, Sig};

struct Peer {
    c: Client,
    got: Arc<Mutex<Vec<Msg>>>,
    events: Collector<ClientEvent>,
    sigs: Collector<Sig>,
}

impl Peer {
    fn count(&self) -> usize {
        self.got.lock().unwrap().len()
    }

    fn msgs(&self) -> Vec<Msg> {
        self.got.lock().unwrap().clone()
    }

    fn notes(&self) -> Vec<Note> {
        self.events
            .snapshot()
            .into_iter()
            .filter_map(|e| match e {
                ClientEvent::Note(n) => Some(n),
                _ => None,
            })
            .collect()
    }
}

fn cfg(cid: &str, paths: Vec<Path>) -> Config {
    let mut c = Config::new(cid, fast_conn(paths));
    c.retransmit = Duration::from_millis(1500);
    c
}

/// 起一个客户端：收到的消息记下来、马上 ack；`retry_once` 里的 seq 第一次来时要求稍后重试。
fn start_with(cfg: Config, retry_once: Vec<i64>) -> Peer {
    let (c, s) = Client::start(cfg).unwrap();
    let got = Arc::new(Mutex::new(Vec::new()));
    let g = got.clone();
    let mut inbox = s.inbox;
    tokio::spawn(async move {
        let mut retried = std::collections::HashSet::new();
        while let Some(d) = inbox.recv().await {
            g.lock().unwrap().push(d.msg.clone());
            if retry_once.contains(&d.msg.seq) && retried.insert(d.msg.seq) {
                d.retry();
            } else {
                d.ack();
            }
        }
    });
    Peer { c, got, events: Collector::spawn(s.events), sigs: Collector::spawn(s.signals) }
}

fn start(cfg: Config) -> Peer {
    start_with(cfg, Vec::new())
}

async fn online(p: &Peer) {
    wait_for("连上", Duration::from_secs(10), || p.c.current().is_some()).await;
}

/// 下一条交付（10 秒没来就失败）。
async fn next(inbox: &mut Inbox) -> Delivery {
    tokio::time::timeout(Duration::from_secs(10), inbox.recv()).await.expect("10 秒没交付").expect("客户端停了")
}

/// 同一个 conv 收到的：seq 从 `first` 起逐条 +1；每个发送方的消息体按 `<发送方>-<n>` 从 1 起逐条 +1；条数对得上。
fn check_stream(who: &str, m: &[Msg], first: i64, want: &BTreeMap<String, usize>) {
    let mut next: BTreeMap<String, usize> = BTreeMap::new();
    for (i, x) in m.iter().enumerate() {
        assert_eq!(x.seq, first + i as i64, "{who}：第 {i} 条 seq 不对");
        let n = next.entry(x.from.clone()).or_insert(1);
        assert_eq!(String::from_utf8_lossy(&x.body), format!("{}-{n}", x.from), "{who}：{} 的消息乱序 / 丢 / 重", x.from);
        *n += 1;
    }
    let got: BTreeMap<String, usize> = next.into_iter().map(|(k, v)| (k, v - 1)).collect();
    assert_eq!(&got, want, "{who}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn roundtrip_in_order() {
    within(40, async {
        let hub = TestHub::start().await;
        let mut ca = cfg("A", vec![hub.path("h")]);
        ca.subs = vec!["c".into()];
        let a = start(ca);
        let mut cb = cfg("B", vec![hub.path("h")]);
        cb.subs = vec!["c".into()];
        let b = start(cb);
        online(&a).await;
        online(&b).await;
        for i in 1..=20 {
            a.c.publish("c", format!("A-{i}").into_bytes()).await.unwrap();
            if i <= 5 {
                b.c.publish("c", format!("B-{i}").into_bytes()).await.unwrap();
            }
        }
        wait_for("两边都收齐", Duration::from_secs(10), || a.count() == 25 && b.count() == 25).await;
        let want: BTreeMap<String, usize> = [("A".into(), 20), ("B".into(), 5)].into();
        check_stream("A", &a.msgs(), 1, &want);
        check_stream("B", &b.msgs(), 1, &want);
        wait_for("出箱清空", Duration::from_secs(5), || a.c.pending() == 0 && b.c.pending() == 0).await;
        assert_eq!(a.c.cursor("c"), 25);
        let s = a.c.stats();
        assert_eq!((s.published, s.acked, s.delivered), (20, 20, 25));
        let w = a.events.snapshot().into_iter().find_map(|e| match e {
            ClientEvent::Welcome(w) => Some(w),
            _ => None,
        });
        let w = w.unwrap();
        assert_eq!(w.heads, Some([("c".to_string(), 0)].into()), "heads 带上 hello 里的每个 conv（含 0）");
        assert!(w.caps.unwrap().contains(&"sig".to_string()));
        assert_eq!(a.c.publish("a b", vec![]).await, Err(PublishError::BadConv));
        assert!(matches!(a.c.publish("c", vec![0; 64 * 1024 + 1]).await, Err(PublishError::TooBig(_))));
        a.c.close().await.unwrap();
        assert_eq!(a.c.publish("c", vec![]).await, Err(PublishError::Closed));
        b.c.close().await.unwrap();
    })
    .await;
}

/// 两个发送方经两条路径不停地发，路径依次加延迟（要切走）、被掐断、Hub 重启、两条一起黑洞 3 秒；两边收到的每个发送方的
/// 消息都不丢、不重、按序。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chaos_no_loss_no_dup_in_order() {
    within(150, async {
        let mut hub = TestHub::start().await;
        let pa = Proxy::start(hub.addr).await;
        let pb = Proxy::start(hub.addr).await;
        let prox = |name: &str| if name == "a" { &pa } else { &pb };
        let mk = |id: &str| {
            let mut c = cfg(id, vec![pa.path("a"), pb.path("b")]);
            c.subs = vec!["dm".into()];
            c.conn.reprobe = Duration::from_millis(800);
            start(c)
        };
        let a = mk("A");
        let b = mk("B");
        let stop = tokio_util::sync::CancellationToken::new();
        let mut pubs = Vec::new();
        for (p, id) in [(&a, "A"), (&b, "B")] {
            let (c, stop) = (p.c.clone(), stop.clone());
            pubs.push(tokio::spawn(async move {
                let mut n = 0usize;
                while !stop.is_cancelled() {
                    n += 1;
                    c.publish("dm", format!("{id}-{n}").into_bytes()).await.unwrap();
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                n
            }));
        }
        let ups =
            |p: &Peer| p.events.snapshot().iter().filter(|e| matches!(e, ClientEvent::Conn(pa_client::conn::Event::Up { .. }))).count();
        let cur = |p: &Peer| p.c.current().map(|c| c.path.name).unwrap_or_default();
        // 两边都在线，而且受影响的一边在扰动之后重新上线过，再收发一会儿
        let online = |what: &'static str, need_a: usize, need_b: usize| {
            let (a, b) = (&a, &b);
            async move {
                wait_for(what, Duration::from_secs(30), || {
                    a.c.current().is_some() && b.c.current().is_some() && ups(a) >= need_a && ups(b) >= need_b
                })
                .await;
                tokio::time::sleep(Duration::from_millis(400)).await;
            }
        };
        online("开始", 1, 1).await;
        let slow = cur(&a);
        prox(&slow).delay(150);
        wait_for("A 切到另一条路径", Duration::from_secs(20), || !cur(&a).is_empty() && cur(&a) != slow).await;
        online("切走之后", 0, 0).await;
        let a0 = ups(&a);
        prox(&cur(&a)).cut();
        online("掐断之后", a0 + 1, 0).await;
        let (a0, b0) = (ups(&a), ups(&b));
        hub.restart().await;
        online("Hub 重启之后", a0 + 1, b0 + 1).await;
        let (a0, b0) = (ups(&a), ups(&b));
        pa.hole(true);
        pb.hole(true);
        // 比最坏的断线判定（心跳 300 ms、pong 1 秒、连丢 2 个）长
        tokio::time::sleep(Duration::from_secs(3)).await;
        pa.hole(false);
        pb.hole(false);
        online("黑洞之后", a0 + 1, b0 + 1).await;
        prox(&slow).delay(0);
        tokio::time::sleep(Duration::from_millis(500)).await;
        stop.cancel();
        let mut want = BTreeMap::new();
        for (h, id) in pubs.into_iter().zip(["A", "B"]) {
            want.insert(id.to_string(), h.await.unwrap());
        }
        let total: usize = want.values().sum();
        wait_for("两边都收齐、出箱清空", Duration::from_secs(60), || {
            a.count() >= total && b.count() >= total && a.c.pending() == 0 && b.c.pending() == 0
        })
        .await;
        tokio::time::sleep(Duration::from_millis(700)).await;
        check_stream("A", &a.msgs(), 1, &want);
        check_stream("B", &b.msgs(), 1, &want);
        eprintln!("A 发 {}、B 发 {}；A {:?}；B {:?}", want["A"], want["B"], a.c.stats(), b.c.stats());
        for p in [&a, &b] {
            p.c.close().await.unwrap();
        }
    })
    .await;
}

/// 出箱落盘：断网时发的几条，进程停了再起以后照样发出去、不重；游标落盘：重启后只收新的。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn state_persists_across_restart() {
    within(60, async {
        let hub = TestHub::start().await;
        let dir = tmpdir("state");
        let p = Proxy::start(hub.addr).await;
        let mut co = cfg("OBS", vec![hub.path("h")]);
        co.subs = vec!["c".into()];
        let obs = start(co);
        let mut ca = cfg("A", vec![p.path("p")]);
        ca.state_path = Some(dir.join("a.json"));
        let a = start(ca.clone());
        online(&a).await;
        p.refuse(true);
        p.cut();
        wait_for("断开", Duration::from_secs(5), || a.c.current().is_none()).await;
        for i in 1..=5 {
            a.c.publish("c", format!("A-{i}").into_bytes()).await.unwrap();
        }
        assert_eq!(a.c.pending(), 5);
        a.c.close().await.unwrap();
        let mut ca2 = ca.clone();
        ca2.conn.paths = vec![hub.path("h")];
        let a2 = start(ca2.clone());
        wait_for("观察者收到 5 条", Duration::from_secs(10), || obs.count() == 5).await;
        wait_for("出箱清空", Duration::from_secs(5), || a2.c.pending() == 0).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let want: BTreeMap<String, usize> = [("A".into(), 5)].into();
        check_stream("OBS", &obs.msgs(), 1, &want);

        // 游标
        let mut cb = cfg("B", vec![hub.path("h")]);
        cb.subs = vec!["c".into()];
        cb.state_path = Some(dir.join("b.json"));
        let b = start(cb.clone());
        wait_for("B 收到 5 条", Duration::from_secs(10), || b.count() == 5).await;
        wait_for("B 的游标", Duration::from_secs(5), || b.c.cursor("c") == 5).await;
        b.c.close().await.unwrap();
        for i in 6..=7 {
            a2.c.publish("c", format!("A-{i}").into_bytes()).await.unwrap();
        }
        let b2 = start(cb);
        wait_for("B 重启后收到新的 2 条", Duration::from_secs(10), || b2.count() == 2).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let m = b2.msgs();
        assert_eq!(m.iter().map(|x| x.seq).collect::<Vec<_>>(), [6, 7], "只收新的");
        assert_eq!(b2.c.cursor("c"), 7);
        for x in [&a2, &b2, &obs] {
            x.c.close().await.unwrap();
        }
        // 状态文件是这个库自己的格式
        let f: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("b.json")).unwrap()).unwrap();
        assert_eq!((f["v"].as_i64(), f["cid"].as_str(), f["cursors"]["c"].as_i64()), (Some(2), Some("B"), Some(7)));
        // 发完了：A 的消息体目录也清空了
        assert_eq!(std::fs::read_dir(dir.join("a.json.bodies")).unwrap().count(), 0);
        // 换个 cid 用同一个状态文件：拒绝
        let mut wrong = cfg("Z", vec![hub.path("h")]);
        wrong.state_path = Some(dir.join("b.json"));
        assert!(Client::start(wrong).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    })
    .await;
}

/// 没有状态文件重启：接着 Hub 记的 cseq 往下编，不会撞上旧编号。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fresh_restart_does_not_reuse_cseq() {
    within(40, async {
        let hub = TestHub::start().await;
        let mut co = cfg("OBS", vec![hub.path("h")]);
        co.subs = vec!["c".into()];
        let obs = start(co);
        let a = start(cfg("A", vec![hub.path("h")]));
        for i in 1..=3 {
            a.c.publish("c", format!("A-{i}").into_bytes()).await.unwrap();
        }
        wait_for("A 发完", Duration::from_secs(10), || a.c.pending() == 0).await;
        a.c.close().await.unwrap();
        let a2 = start(cfg("A", vec![hub.path("h")]));
        a2.c.publish("c", b"A-4".to_vec()).await.unwrap();
        wait_for("观察者收到 4 条", Duration::from_secs(10), || obs.count() == 4).await;
        let m = obs.msgs();
        assert_eq!(m.iter().map(|x| x.cseq).collect::<Vec<_>>(), [1, 2, 3, 4]);
        check_stream("OBS", &m, 1, &[("A".into(), 4)].into());
        assert_eq!(a2.c.stats().renumbered, 0);
        for x in [&a2, &obs] {
            x.c.close().await.unwrap();
        }
    })
    .await;
}

/// 状态文件是旧备份（Hub 上这个 cid 之后还收过几条）：接着 Hub 的往下编，记一笔 StateBehind。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_state_follows_hub() {
    within(40, async {
        let hub = TestHub::start().await;
        let dir = tmpdir("stale");
        let state = dir.join("a.json");
        let mut co = cfg("OBS", vec![hub.path("h")]);
        co.subs = vec!["c".into()];
        let obs = start(co);
        let mut ca = cfg("A", vec![hub.path("h")]);
        ca.state_path = Some(state.clone());
        let a = start(ca.clone());
        a.c.publish("c", b"A-1".to_vec()).await.unwrap();
        wait_for("A 发完", Duration::from_secs(10), || a.c.pending() == 0).await;
        a.c.close().await.unwrap();
        let backup = std::fs::read(&state).unwrap();
        let a = start(ca.clone());
        for i in 2..=3 {
            a.c.publish("c", format!("A-{i}").into_bytes()).await.unwrap();
        }
        wait_for("A 发完", Duration::from_secs(10), || a.c.pending() == 0).await;
        a.c.close().await.unwrap();
        std::fs::write(&state, backup).unwrap();
        let a = start(ca);
        // 等 welcome 处理完再发：先发的话，按状态文件里的旧编号走的是 conflict 那条路
        wait_for("welcome", Duration::from_secs(10), || a.events.any(|e| matches!(e, ClientEvent::Welcome(_)))).await;
        a.c.publish("c", b"A-4".to_vec()).await.unwrap();
        wait_for("观察者收到 4 条", Duration::from_secs(10), || obs.count() == 4).await;
        let m = obs.msgs();
        assert_eq!(m.iter().map(|x| x.cseq).collect::<Vec<_>>(), [1, 2, 3, 4]);
        check_stream("OBS", &m, 1, &[("A".into(), 4)].into());
        assert!(a.notes().iter().any(|n| matches!(n, Note::StateBehind { next: 2, hub_last_cseq: 3 })), "{:?}", a.notes());
        for x in [&a, &obs] {
            x.c.close().await.unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    })
    .await;
}

/// 状态文件写不进去：publish 返回 `Ok`、`durable` 为假（这条在内存的出箱里），编号没落盘就不发；写得进去以后（1 秒后
/// 重试）照常发出。
///
/// 写不进去的办法：消息体目录的位置上先放一个普通文件（消息体写不进去）。原来用「上一级目录还不在」，状态文件加了锁以后
/// `start` 要先在那里建锁文件，上一级目录不在就起不来（见 `start_needs_state_dir`）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn save_failure_blocks_send_until_saved() {
    within(30, async {
        let hub = TestHub::start().await;
        let dir = tmpdir("savefail");
        let sub = dir.clone();
        let blocker = sub.join("a.json.bodies");
        std::fs::write(&blocker, b"not a dir").unwrap();
        let mut co = cfg("OBS", vec![hub.path("h")]);
        co.subs = vec!["c".into()];
        let obs = start(co);
        let mut ca = cfg("A", vec![hub.path("h")]);
        ca.state_path = Some(sub.join("a.json"));
        let a = start(ca);
        wait_for("welcome", Duration::from_secs(10), || a.events.any(|e| matches!(e, ClientEvent::Welcome(_)))).await;
        match a.c.publish("c", b"A-1".to_vec()).await {
            Ok(Published { durable: false, .. }) => {}
            r => panic!("消息体目录的位置上是个文件，应该写不进去：{r:?}"),
        }
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert_eq!(obs.count(), 0, "编号没落盘，不能发");
        assert_eq!(a.c.pending(), 1);
        let errs = a.c.stats().save_errs;
        assert!(errs >= 2, "1 秒后重试过：{:?}", a.c.stats());
        assert!(errs <= 3, "失败以后隔 1 秒才重试，不能一直重试：{:?}", a.c.stats());
        assert!(a.notes().iter().any(|n| matches!(n, Note::SaveErr { .. })));
        std::fs::remove_file(&blocker).unwrap();
        wait_for("写进去以后发出", Duration::from_secs(5), || obs.count() == 1).await;
        wait_for("出箱清空", Duration::from_secs(5), || a.c.pending() == 0).await;
        assert!(sub.join("a.json").exists());
        for x in [&a, &obs] {
            x.c.close().await.unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    })
    .await;
}

/// 状态文件写不进去时，publish 原来返回 `Err(Unsaved)`，可这条已经进了出箱、照样会发。调用方按常见写法「`Err` 就重发」，
/// 重发的是一条新 mid，Hub 不去重，对方收到两条。现在返回 `Ok`、`durable` 为假，调用方不会重发，对方只收到一条。写得进去
/// 以后再发的是 `durable: true`；没配状态文件的总是 `durable: false`。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unsaved_publish_is_ok_and_delivered_once() {
    within(30, async {
        let hub = TestHub::start().await;
        let dir = tmpdir("unsaved");
        let blocker = dir.join("a.json.bodies");
        std::fs::write(&blocker, b"not a dir").unwrap();
        let mut co = cfg("OBS", vec![hub.path("h")]);
        co.subs = vec!["c".into()];
        let obs = start(co);
        let mut ca = cfg("A", vec![hub.path("h")]);
        ca.state_path = Some(dir.join("a.json"));
        let a = start(ca);
        wait_for("welcome", Duration::from_secs(10), || a.events.any(|e| matches!(e, ClientEvent::Welcome(_)))).await;
        // 调用方的常见写法：`Err` 就重发。第一次失败以后拿掉挡着的文件，重发的那次写得进去
        let mut errs = Vec::new();
        let p = loop {
            match a.c.publish("c", b"A-1".to_vec()).await {
                Ok(p) => break p,
                Err(e) => {
                    errs.push(e);
                    assert!(errs.len() < 3, "{errs:?}");
                    let _ = std::fs::remove_file(&blocker);
                }
            }
        };
        assert!(a.c.stats().save_errs >= 1, "确实写失败过：{:?}", a.c.stats());
        let _ = std::fs::remove_file(&blocker);
        // 哨兵：Hub 按 seq 依次推，哨兵到了，前面的都到了
        let p2 = a.c.publish("c", b"A-2".to_vec()).await.unwrap();
        wait_for("哨兵到了", Duration::from_secs(10), || obs.msgs().iter().any(|m| m.body == b"A-2")).await;
        let m = obs.msgs();
        check_stream("OBS", &m, 1, &[("A".into(), 2)].into());
        assert_eq!(m[0].mid, p.mid);
        assert!(errs.is_empty(), "进了出箱的不能回 Err，调用方会重发：{errs:?}");
        assert!(!p.durable, "状态文件没写成：{p:?}");
        assert!(p2.durable, "写得进去以后：{p2:?}");
        let p3 = obs.c.publish("o", b"x".to_vec()).await.unwrap();
        assert!(!p3.durable, "没配状态文件");
        for x in [&a, &obs] {
            x.c.close().await.unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    })
    .await;
}

/// 连不上的路径（端口刚放掉，没人在听）。
async fn dead_path() -> Path {
    let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = dead.local_addr().unwrap();
    drop(dead);
    Path::new("x", format!("ws://{a}/hub")).unwrap()
}

/// 两个实例共用一个状态文件：A 用状态文件 s 发 X、Hub 还没 ack；B 用同一个 s 起来。原来 B 读进 `{X}`，A 收到 ack
/// 以后删掉 X 的消息体，B 再落盘时元数据写成 `{X, Y}`，下次启动报「X 的消息体读不了」、起不来。现在 B 起不来（锁着），
/// A `close().await` 完以后马上就能起，接着发的和重启都正常。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn state_file_locked_while_in_use() {
    within(60, async {
        let hub = TestHub::start().await;
        let p = Proxy::start(hub.addr).await;
        let dir = tmpdir("lock");
        let state = dir.join("a.json");
        let mut co = cfg("OBS", vec![hub.path("h")]);
        co.subs = vec!["c".into()];
        let obs = start(co);
        let mut ca = cfg("A", vec![p.path("p")]);
        ca.state_path = Some(state.clone());
        let a = start(ca);
        online(&a).await;
        p.hole(true); // X 发出去但收不到 ack
        let mid = a.c.publish("c", b"A-1".to_vec()).await.unwrap().mid;
        let body = dir.join("a.json.bodies").join(&mid);
        assert!(body.exists());
        // 同一个状态文件的第二个实例（同一个进程里）：拿不到锁，起不来，什么都没读
        let mut cb = cfg("A", vec![dead_path().await]);
        cb.state_path = Some(state.clone());
        let err = Client::start(cb.clone()).err().expect("A 还在用，B 不能起");
        assert!(err.is_locked() && err.to_string().contains("另一个 Client"), "{err}");
        p.hole(false); // A 重发 X、收到 ack、落盘时删掉 X 的消息体
        wait_for("观察者收到 X", Duration::from_secs(20), || obs.count() == 1).await;
        wait_for("A 删掉了 X 的消息体", Duration::from_secs(10), || !body.exists()).await;
        assert!(Client::start(cb.clone()).is_err(), "A 没停，照样锁着");
        a.c.close().await.unwrap();
        // close 返回时锁已经放了：马上就能起（本进程里有人正 fork、子进程还没 exec 的那一下，start 会等一会儿），
        // 读到的是 A 最后写的（出箱空了）
        let mut cb2 = cb.clone();
        cb2.conn.paths = vec![hub.path("h")];
        let b = start(cb2.clone());
        assert_eq!(b.c.pending(), 0);
        b.c.publish("c", b"A-2".to_vec()).await.unwrap();
        wait_for("观察者收到 A-2", Duration::from_secs(10), || obs.count() == 2).await;
        b.c.close().await.unwrap();
        let b = start(cb2);
        assert_eq!(b.c.pending(), 0, "重启正常");
        check_stream("OBS", &obs.msgs(), 1, &[("A".into(), 2)].into());
        for x in [&b, &obs] {
            x.c.close().await.unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    })
    .await;
}

/// 共用状态文件的另一条路：同一个进程里 `self.client = Client::start(cfg)?`，旧的句柄丢掉、没等收尾。旧驱动还在关连接、最后落一次
/// 盘，这期间新的起不来；旧驱动收完尾才放锁，之后能起，状态文件是好的（没有引用不存在的消息体）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropped_client_releases_lock_after_driver_ends() {
    within(60, async {
        let hub = TestHub::start().await;
        let p = Proxy::start(hub.addr).await;
        let dir = tmpdir("lockdrop");
        let state = dir.join("a.json");
        let mut ca = cfg("A", vec![p.path("p")]);
        ca.state_path = Some(state.clone());
        let a = start(ca.clone());
        online(&a).await;
        p.hole(true); // 发出去收不到 ack；旧驱动关连接时等不到对面的关闭帧，收尾要一会儿
        for i in 1..=3 {
            a.c.publish("c", format!("A-{i}").into_bytes()).await.unwrap();
        }
        drop(a);
        let mut cb = ca.clone();
        cb.conn.paths = vec![hub.path("h")];
        let err = Client::start(cb.clone()).err().expect("旧驱动还在收尾，锁还没放");
        assert!(err.is_locked() && err.to_string().contains("另一个 Client"), "{err}");
        let t0 = Instant::now();
        let (b, s) = loop {
            match Client::start(cb.clone()) {
                Ok(x) => break x,
                Err(_) if t0.elapsed() < Duration::from_secs(20) => tokio::time::sleep(Duration::from_millis(20)).await,
                Err(e) => panic!("旧驱动收完尾也没放锁：{e}"),
            }
        };
        assert_eq!(b.pending(), 3, "旧驱动最后落的盘：三条都还在出箱里");
        wait_for("新实例把三条发完", Duration::from_secs(10), || b.pending() == 0).await;
        b.close().await.unwrap();
        drop(s);
        let (b, _s) = Client::start(cb).expect("状态文件是好的");
        assert_eq!(b.pending(), 0);
        b.close().await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    })
    .await;
}

/// 状态文件加锁以后：上一级目录不在，`start` 就报错（要在那里建锁文件），不再起来以后每次落盘都失败。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn start_needs_state_dir() {
    within(10, async {
        let dir = tmpdir("nodir");
        let mut c = cfg("A", vec![dead_path().await]);
        c.state_path = Some(dir.join("later").join("a.json"));
        let err = Client::start(c).err().expect("目录不在");
        assert!(!err.is_locked() && err.to_string().contains("打不开"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    })
    .await;
}

/// 交付方要求稍后重试：这个 conv 暂停一会儿，再从这条重来；游标照样只在 ack 后前进。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delivery_retry_redelivers() {
    within(30, async {
        let hub = TestHub::start().await;
        let a = start(cfg("A", vec![hub.path("h")]));
        let mut cb = cfg("B", vec![hub.path("h")]);
        cb.subs = vec!["c".into()];
        let b = start_with(cb, vec![2]);
        online(&b).await;
        for i in 1..=3 {
            a.c.publish("c", format!("A-{i}").into_bytes()).await.unwrap();
        }
        wait_for("B 的游标到 3", Duration::from_secs(10), || b.c.cursor("c") == 3).await;
        assert_eq!(b.msgs().iter().map(|x| x.seq).collect::<Vec<_>>(), [1, 2, 2, 3]);
        assert_eq!(b.c.stats().retries, 1);
        for x in [&a, &b] {
            x.c.close().await.unwrap();
        }
    })
    .await;
}

/// 订阅可以在连上之前、连上之后加。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn subscribe_before_and_after_up() {
    within(30, async {
        let hub = TestHub::start().await;
        let a = start(cfg("A", vec![hub.path("h")]));
        for i in 1..=3 {
            a.c.publish("x", format!("A-{i}").into_bytes()).await.unwrap();
        }
        wait_for("A 发完", Duration::from_secs(10), || a.c.pending() == 0).await;
        let b = start(cfg("B", vec![hub.path("h")]));
        b.c.subscribe("x").await.unwrap();
        wait_for("B 收到 3 条", Duration::from_secs(10), || b.count() == 3).await;
        online(&b).await;
        b.c.subscribe("y").await.unwrap();
        a.c.publish("y", b"A-1".to_vec()).await.unwrap();
        wait_for("B 收到 y", Duration::from_secs(10), || b.count() == 4).await;
        assert_eq!(b.c.subscribe("a b").await, Err(pa_client::mailbox::SubscribeError::BadConv));
        for x in [&a, &b] {
            x.c.close().await.unwrap();
        }
    })
    .await;
}

/// 在线和信令：who 列出带了 `caps:["sig"]` 的连接；信令送到对方；本地能判断的错误不发。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_and_signals() {
    within(30, async {
        let hub = TestHub::start().await;
        let mk = |id: &str, sig: bool| {
            let mut c = cfg(id, vec![hub.path("h")]);
            c.signals = sig;
            start(c)
        };
        let a = mk("A", true);
        let b = mk("B", true);
        let c = mk("C", false);
        for p in [&a, &b, &c] {
            online(p).await;
        }
        let who = a.c.who().await.unwrap();
        assert_eq!(who.keys().cloned().collect::<Vec<_>>(), ["A", "B"], "C 没带 caps，不算在线");
        assert_eq!(who["B"].kind, "node");
        assert_eq!(a.c.signal("B", b"hello".to_vec()).await, Ok(1));
        wait_for("B 收到信令", Duration::from_secs(5), || b.sigs.len() == 1).await;
        let s = &b.sigs.snapshot()[0];
        assert_eq!((s.from.as_str(), s.to.as_str(), s.body.as_slice()), ("A", "B", b"hello".as_slice()));
        assert_eq!(c.c.signal("A", b"x".to_vec()).await, Ok(1), "发送方自己不用带 caps");
        wait_for("A 收到 C 的信令", Duration::from_secs(5), || a.sigs.len() == 1).await;
        assert_eq!(a.c.signal("C", b"x".to_vec()).await, Ok(0), "C 收不了信令");
        assert!(matches!(a.c.signal("A", b"x".to_vec()).await, Err(LinkError::Bad(_))));
        assert!(matches!(a.c.signal("not a cid", b"x".to_vec()).await, Err(LinkError::Bad(_))));
        assert!(matches!(a.c.signal("B", Vec::new()).await, Err(LinkError::Bad(_))));
        assert!(matches!(a.c.signal("B", vec![0; 4097]).await, Err(LinkError::Bad(_))));
        assert_eq!(a.c.stats().sigs, 1, "A 收到了 C 发的那条");
        // 没连上
        let dead = Proxy::start(hub.addr).await;
        dead.refuse(true);
        let mut cd = cfg("D", vec![dead.path("dead")]);
        cd.signals = true;
        let d = start(cd);
        assert_eq!(d.c.who().await, Err(LinkError::NotConnected));
        for x in [&a, &b, &c, &d] {
            x.c.close().await.unwrap();
        }
        assert_eq!(a.c.who().await, Err(LinkError::Closed));
    })
    .await;
}

/// 处理一条消息时收到停机信号，`select!` 丢掉了处理中的 future（连同 `Delivery`）。丢掉不等于 ack：
/// 游标不动、停机时落盘的也不是它，重启后这条照样再交付。原来丢掉等于 ack，这条就永久丢了。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelled_handler_redelivers_after_restart() {
    within(40, async {
        let hub = TestHub::start().await;
        let dir = tmpdir("cancel");
        let mut cb = cfg("B", vec![hub.path("h")]);
        cb.subs = vec!["c".into()];
        cb.state_path = Some(dir.join("b.json"));
        let (b, s) = Client::start(cb.clone()).unwrap();
        let mut inbox = s.inbox;
        let a = start(cfg("A", vec![hub.path("h")]));
        online(&a).await;
        a.c.publish("c", b"A-1".to_vec()).await.unwrap();
        let stop = tokio_util::sync::CancellationToken::new();
        let processed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let got = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (st, pr, g) = (stop.clone(), processed.clone(), got.clone());
        let consumer = tokio::spawn(async move {
            while let Some(d) = inbox.recv().await {
                g.store(true, std::sync::atomic::Ordering::SeqCst);
                let pr = pr.clone();
                tokio::select! {
                    _ = st.cancelled() => break,
                    _ = async move {
                        tokio::time::sleep(Duration::from_secs(2)).await; // 处理要一会儿
                        pr.store(true, std::sync::atomic::Ordering::SeqCst);
                        d.ack();
                    } => {}
                }
            }
        });
        wait_for("交给了处理方", Duration::from_secs(10), || got.load(std::sync::atomic::Ordering::SeqCst)).await;
        stop.cancel(); // 处理到一半停机
        consumer.await.unwrap();
        assert!(!processed.load(std::sync::atomic::Ordering::SeqCst));
        // 丢掉的结果是异步交回去的
        wait_for("记下丢掉的那条", Duration::from_secs(5), || b.stats().dropped == 1).await;
        assert_eq!((b.cursor("c"), b.stats().delivered), (0, 0));
        // 游标没动就不会写状态文件；B 自己发一条，让它写一次，看写下去的游标
        b.publish("x", b"B-1".to_vec()).await.unwrap();
        b.close().await.unwrap();
        let f: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("b.json")).unwrap()).unwrap();
        assert_eq!(f["cursors"].get("c"), None, "落盘的游标不能越过没处理完的那条：{f}");
        let b2 = start(cb);
        wait_for("重启后再交付", Duration::from_secs(10), || b2.count() == 1).await;
        assert_eq!(b2.msgs()[0].seq, 1);
        wait_for("这次 ack 了", Duration::from_secs(5), || b2.c.cursor("c") == 1).await;
        for x in [&a, &b2] {
            x.c.close().await.unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    })
    .await;
}

/// 处理时 panic（`Delivery` 在 unwind 时被丢掉）等于 retry：退避后这条再交付一次；游标只在 ack 之后前进。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn panic_in_handler_is_retried() {
    within(30, async {
        let hub = TestHub::start().await;
        let a = start(cfg("A", vec![hub.path("h")]));
        let mut cb = cfg("B", vec![hub.path("h")]);
        cb.subs = vec!["c".into()];
        let (b, s) = Client::start(cb).unwrap();
        let mut inbox = s.inbox;
        online(&a).await;
        a.c.publish("c", b"A-1".to_vec()).await.unwrap();
        let d = tokio::time::timeout(Duration::from_secs(10), inbox.recv()).await.unwrap().unwrap();
        assert_eq!(d.msg.seq, 1);
        let r = tokio::spawn(async move {
            let _d = d;
            panic!("处理时出错（测试故意的）");
        })
        .await;
        assert!(r.unwrap_err().is_panic());
        assert_eq!(b.cursor("c"), 0);
        let d = tokio::time::timeout(Duration::from_secs(5), inbox.recv()).await.unwrap().unwrap();
        assert_eq!(d.msg.seq, 1, "同一条再交付一次");
        assert_eq!((b.stats().dropped, b.cursor("c")), (1, 0));
        d.ack();
        wait_for("ack 之后游标前进", Duration::from_secs(5), || b.cursor("c") == 1).await;
        a.c.close().await.unwrap();
        b.close().await.unwrap();
    })
    .await;
}

/// `Delivery::attempt` 是这个 `Client` 里第几次交付这一条。同一条 retry、panic（丢掉）以后再来，依次是 1、2、3；ack
/// 以后下一条是 1；没 ack 就重启的，重启以后从 1 重新数（不落盘）。交付方按它决定什么时候跳过（`Delivery` 文档的写法）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delivery_attempt_counts_redeliveries() {
    within(40, async {
        let hub = TestHub::start().await;
        let dir = tmpdir("attempt");
        let a = start(cfg("A", vec![hub.path("h")]));
        let mut cb = cfg("B", vec![hub.path("h")]);
        cb.subs = vec!["c".into()];
        cb.state_path = Some(dir.join("b.json"));
        let (b, s) = Client::start(cb.clone()).unwrap();
        let mut inbox = s.inbox;
        online(&a).await;
        a.c.publish("c", b"A-1".to_vec()).await.unwrap();
        a.c.publish("c", b"A-2".to_vec()).await.unwrap();
        let d = next(&mut inbox).await;
        assert_eq!((d.msg.seq, d.attempt()), (1, 1));
        d.retry();
        let d = next(&mut inbox).await;
        assert_eq!((d.msg.seq, d.attempt()), (1, 2), "retry 以后再来");
        let r = tokio::spawn(async move {
            let _d = d;
            panic!("处理时出错（测试故意的）");
        })
        .await;
        assert!(r.unwrap_err().is_panic());
        let d = next(&mut inbox).await;
        assert_eq!((d.msg.seq, d.attempt()), (1, 3), "panic（丢掉）以后再来");
        d.ack();
        let d = next(&mut inbox).await;
        assert_eq!((d.msg.seq, d.attempt()), (2, 1), "ack 以后下一条从 1 数");
        d.retry();
        let d = next(&mut inbox).await;
        assert_eq!((d.msg.seq, d.attempt()), (2, 2));
        drop(d);
        b.close().await.unwrap();
        let st = b.stats();
        assert_eq!((st.retries, st.dropped, b.cursor("c")), (2, 2, 1), "{st:?}");
        drop(inbox);
        let (b, s) = Client::start(cb).unwrap();
        let mut inbox = s.inbox;
        let d = next(&mut inbox).await;
        assert_eq!((d.msg.seq, d.attempt()), (2, 1), "重启以后从 1 重新数");
        d.ack();
        wait_for("ack 之后游标前进", Duration::from_secs(5), || b.cursor("c") == 2).await;
        a.c.close().await.unwrap();
        b.close().await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    })
    .await;
}

/// 丢掉整个 `Inbox`（消费任务提前退出）以后不再交付、游标不动（原来之后的每一条都自动 ack，丢多少没有上限）；落盘的是 ack
/// 过的位置，不是收到的位置；重启后全部再收到。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropped_inbox_keeps_cursor() {
    within(40, async {
        let hub = TestHub::start().await;
        let dir = tmpdir("noinbox");
        let a = start(cfg("A", vec![hub.path("h")]));
        let mut cb = cfg("B", vec![hub.path("h")]);
        cb.subs = vec!["c".into()];
        cb.state_path = Some(dir.join("b.json"));
        let (b, s) = Client::start(cb.clone()).unwrap();
        drop(s.inbox);
        let ev = Collector::spawn(s.events);
        wait_for("B 连上", Duration::from_secs(10), || b.current().is_some()).await;
        for i in 1..=3 {
            a.c.publish("c", format!("A-{i}").into_bytes()).await.unwrap();
        }
        wait_for("A 发完", Duration::from_secs(10), || a.c.pending() == 0).await;
        tokio::time::sleep(Duration::from_millis(500)).await; // Hub 推给 B
        assert!(ev.any(|e| matches!(e, ClientEvent::Note(Note::InboxClosed))));
        assert_eq!((b.cursor("c"), b.stats().delivered), (0, 0), "没人收：不能替上层 ack");
        // B 自己也发一条（让状态文件写一次）
        b.publish("x", b"B-1".to_vec()).await.unwrap();
        b.close().await.unwrap();
        let f: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("b.json")).unwrap()).unwrap();
        assert_eq!(f["cursors"].get("c"), None, "{f}");
        let b2 = start(cb);
        wait_for("重启后 3 条都收到", Duration::from_secs(10), || b2.count() == 3).await;
        check_stream("B", &b2.msgs(), 1, &[("A".into(), 3)].into());
        for x in [&a, &b2] {
            x.c.close().await.unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    })
    .await;
}

fn median(v: &[Duration]) -> Duration {
    let mut v = v.to_vec();
    v.sort();
    v[v.len() / 2]
}

fn dir_bytes(p: &std::path::Path) -> (usize, u64) {
    let mut n = (0, 0);
    for e in std::fs::read_dir(p).unwrap().flatten() {
        n.0 += 1;
        n.1 += e.metadata().unwrap().len();
    }
    n
}

/// 文件的身份：Unix 上是 inode + 修改时间，别的平台只有修改时间。消息体是「临时文件 + 改名」写的，重写一次就换 inode。
fn file_id(m: &std::fs::Metadata) -> (u64, Option<std::time::SystemTime>) {
    #[cfg(unix)]
    let ino = std::os::unix::fs::MetadataExt::ino(m);
    #[cfg(not(unix))]
    let ino = 0;
    (ino, m.modified().ok())
}

/// Hub 连不上、配了状态文件，一直用 64 KiB 的消息体 publish。
/// - 到了默认的字节上限（32 MiB，正好 512 条）返回 `Full`，出箱不再长；
/// - 每次 publish 只写这一条的消息体和元数据：第一条的消息体文件从写下去到最后，inode 和修改时间都不变（原来每次整份重写，
///   几百条时单次 0.3–1 秒、累计平方级），元数据文件只有几十 KB；单次耗时只打出来，不按耗时判；
/// - 重启后出箱照样在。
///
/// 「落盘时不占着状态机的锁」原来也在这里，靠另一个线程一直调 `stats()`、数等了多久来判，取决于机器快慢（落盘改到锁里
/// 同步做的变异连跑 3 次都抓不到）；现在由 `mailbox::tests::save_does_not_hold_core_lock` 把落盘卡住、
/// 确定性地判。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn outbox_full_and_publish_latency_flat() {
    within(150, async {
        let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = dead.local_addr().unwrap();
        drop(dead);
        let dir = tmpdir("outbox");
        let mut c = Config::new("A", fast_conn(vec![Path::new("x", format!("ws://{addr}/hub")).unwrap().allow_insecure_ws()]));
        c.state_path = Some(dir.join("a.json"));
        let (a, _s) = Client::start(c.clone()).unwrap();
        let bodies = dir.join("a.json.bodies");
        let body = vec![7u8; 64 << 10];
        let mut lat = Vec::new();
        let mut first_body = None;
        let t_all = Instant::now();
        for i in 0..512 {
            let t = Instant::now();
            a.publish("c", body.clone()).await.unwrap();
            lat.push(t.elapsed());
            // publish 返回时这一条已经落了盘。第一条的消息体文件此后一直不该被重写（原来按「尾 50 条的耗时 ≤ 头 50 条
            // × 10 + 50 ms」判，依赖机器快慢，而且真回归（每次整份重写）会先撞上 150 秒的总时限，比例断言来不及报）
            match &first_body {
                None => {
                    let files: Vec<_> = std::fs::read_dir(&bodies)
                        .unwrap()
                        .flatten()
                        .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
                        .map(|e| e.path())
                        .collect();
                    assert_eq!(files.len(), 1, "第一条 publish 以后应该正好一个消息体文件：{files:?}");
                    let id = file_id(&std::fs::symlink_metadata(&files[0]).unwrap());
                    first_body = Some((files[0].clone(), id));
                }
                Some((f, id)) => {
                    let now = file_id(&std::fs::symlink_metadata(f).expect("第一条的消息体文件没了"));
                    assert_eq!(
                        now,
                        *id,
                        "第 {} 条 publish 以后，第一条的消息体文件被重写了（inode / 修改时间变了）：每次 publish 都在重写已经写过的消息体",
                        i + 1
                    );
                }
            }
            if i % 100 == 0 || i == 511 {
                let meta = std::fs::metadata(dir.join("a.json")).unwrap().len();
                let (n, bytes) = dir_bytes(&bodies);
                eprintln!(
                    "出箱 {} 条：这次 publish {:.1} ms，元数据 {:.1} KB，消息体 {n} 个文件 {:.1} MB，累计 {:.1} s",
                    i + 1,
                    lat[i].as_secs_f64() * 1000.0,
                    meta as f64 / 1e3,
                    bytes as f64 / 1e6,
                    t_all.elapsed().as_secs_f64()
                );
            }
        }
        assert_eq!(a.publish("c", body.clone()).await, Err(PublishError::Full));
        assert_eq!((a.pending(), a.stats().published, a.stats().outbox_full), (512, 512, 1));
        eprintln!("单次 publish 中位数：头 50 条 {:?}，最后 50 条 {:?}", median(&lat[..50]), median(&lat[462..]));
        assert!(std::fs::metadata(dir.join("a.json")).unwrap().len() < 200_000, "元数据里不该有消息体");
        assert_eq!(dir_bytes(&bodies), (512, 512 * (64 << 10)));
        a.close().await.unwrap();
        let (a, _s) = Client::start(c).unwrap();
        assert_eq!(a.pending(), 512, "重启后出箱照样在");
        a.close().await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    })
    .await;
}

/// `max_outbox_bytes` 小于单条消息体上限（64 KiB）时，`Client::start` 必须直接拒绝，免得大消息在空出箱上永远报 `Full`。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn start_rejects_max_outbox_bytes_below_max_body() {
    let mut c = cfg("A", vec![dead_path().await]);
    c.max_outbox_bytes = 32 << 10;
    assert!(Client::start(c).is_err(), "max_outbox_bytes < MAX_BODY 必须拒绝启动");
}

/// 一段会话结束的记录（会话号、原因、错误），诊断用。
fn downs(p: &Peer) -> Vec<String> {
    p.events
        .snapshot()
        .into_iter()
        .filter_map(|e| match e {
            ClientEvent::Conn(pa_client::conn::Event::Down { session, segment }) => {
                Some(format!("会话 {session}：{}（{}）", segment.cause.as_str(), segment.err.unwrap_or_default()))
            }
            _ => None,
        })
        .collect()
}

/// 会话写队列满（`SendError::Busy`）时，`sub`、`last` 等控制帧不能被丢掉；队列腾出地方以后必须在**同一段会话**上
/// 照常发出。
///
/// 假服务端对每条正式连接都在收到第一条 `pub` 以后停读（第一条连接上那条是 cseq 1，先 ack 掉），客户端往停读的连接上灌，
/// TCP 两端的缓冲满了以后会话的写队列（256 条）跟着满，`who()` 返回 Busy。灌的过程中会话可能被客户端自己判断线
/// （服务端不读：写阻塞超过 `WRITE_TIMEOUT` 记 `write_fail`，还没阻塞时心跳没回记 `hb_timeout`），重连以后整个出箱
/// 一口气重发，新连接照样停读，很快又灌满，所以灌的阶段容忍重连、把原因打出来（原来只在第一条连接上、
/// 收到 cseq 1 时停读，重连以后永远到不了 Busy，拖到 30 秒超时才报）。
///
/// 从 Busy 那一刻起直到两条控制帧都到，会话不许换：换了会话，`on_up` 会清掉待发的控制帧和在途的 last 查询、重订所有
/// conv，测的就不是「Busy 时控制帧留着」了，所以一换就当场报出来（带上会话结束的原因）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn control_frames_kept_when_session_busy() {
    within(30, async {
        use futures_util::{SinkExt, StreamExt};
        use std::sync::atomic::Ordering::SeqCst;
        use tokio_tungstenite::tungstenite::Message;

        let lsock = tokio::net::TcpSocket::new_v4().unwrap();
        lsock.set_recv_buffer_size(4096).unwrap();
        lsock.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let ln = lsock.listen(128).unwrap();
        let addr = ln.local_addr().unwrap();
        // 放行所有停读的连接（包括已经被客户端放弃的，它们读到断开就退出）
        let resume = tokio_util::sync::CancellationToken::new();
        // 灌到 Busy 以后测试发来的 gap nack：每条停读的连接都转发一次（只有当前那条的客户端还在）
        let (nack_tx, nack_rx) = tokio::sync::watch::channel::<Option<String>>(None);
        let seen_sub = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen_last = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (rs, ss, sl) = (resume.clone(), seen_sub.clone(), seen_last.clone());
        tokio::spawn(async move {
            while let Ok((s, _)) = ln.accept().await {
                let (rs, ss, sl, mut nrx) = (rs.clone(), ss.clone(), sl.clone(), nack_rx.clone());
                tokio::spawn(async move {
                    let Ok(mut ws) = tokio_tungstenite::accept_async(s).await else { return };
                    let mut got_pub = false;
                    let mut paused = false;
                    loop {
                        if got_pub && !paused {
                            paused = true;
                            // 停读：只往外写 gap nack，直到测试放行
                            loop {
                                tokio::select! {
                                    _ = rs.cancelled() => break,
                                    r = nrx.changed() => {
                                        if r.is_err() {
                                            break;
                                        }
                                        let f = nrx.borrow_and_update().clone();
                                        if let Some(f) = f {
                                            let _ = ws.send(Message::Text(f.into())).await;
                                        }
                                    }
                                }
                            }
                        }
                        let Some(Ok(Message::Text(t))) = ws.next().await else { return };
                        // 大帧只可能是带 64 KiB 消息体的 pub：不解析（放行以后要追的积压有几十 MB，逐条解析太慢）
                        if t.len() > 4096 {
                            got_pub = true;
                            continue;
                        }
                        let v: serde_json::Value = serde_json::from_str(t.as_str()).unwrap();
                        match v["t"].as_str() {
                            Some("hello") => {
                                let w = serde_json::json!({
                                    "t": "welcome", "sid": "x", "colo": "", "path": "cf", "proto": 1, "last_cseq": 0, "caps": ["sig", "relay"]
                                });
                                let _ = ws.send(Message::Text(w.to_string().into())).await;
                            }
                            Some("ping") => {
                                let p = serde_json::json!({"t": "pong", "seq": v["seq"]});
                                let _ = ws.send(Message::Text(p.to_string().into())).await;
                            }
                            // 每条连接收到第一条 pub 就停读（探测连接不发 pub）；cseq 1 先 ack 掉，后面的都不 ack
                            Some("pub") if !got_pub => {
                                got_pub = true;
                                if v["cseq"].as_i64() == Some(1) {
                                    let mid = v["mid"].as_str().unwrap();
                                    let a = serde_json::json!({"t": "ack", "mid": mid, "cseq": 1, "seq": 1, "dup": false, "expect": 2});
                                    let _ = ws.send(Message::Text(a.to_string().into())).await;
                                }
                            }
                            Some("sub") if v["conv"].as_str() == Some("late") => ss.store(true, SeqCst),
                            Some("last") => sl.store(true, SeqCst),
                            _ => {}
                        }
                    }
                });
            }
        });

        let mut c = cfg("A", vec![Path::new("h", format!("ws://{addr}/hub")).unwrap()]);
        c.conn.token = pa_client::Token::default();
        c.window = 1000;
        // 灌的时候每一轮都探一次 `who()`：写队列没满时这一探等 `reply_timeout` 超时（假服务端不回 who），满了立刻返回 Busy，
        // 所以超时设短。
        c.reply_timeout = Duration::from_millis(10);
        // 这条测试验的是「写队列满时控制帧不被丢」，和超时重发无关。`cfg()` 把重发设成 1.5 秒，而这里的服务端
        // 故意停着不 ack，于是出箱里几百条 64 KiB 的消息每 1.5 秒被整批重新编码、重新发一遍（实测灌到第 219 条时已经
        // 重发 3844 次），驱动被这件事占满，单次 `publish` 要等一两秒，灌到写队列满之前整条测试就超时了。关掉重发。
        c.retransmit = Duration::from_secs(3600);
        // 灌到写队列真满为止，所以出箱的字节上限要给足（默认 32 MiB 正好只够 512 条 64 KiB）
        c.max_outbox_bytes = 96 << 20;
        let a = start(c);
        online(&a).await;
        let sess = |c: &Client| c.current().map(|x| x.session);
        // 第 1 条触发 ack(1)，服务端随后停读
        a.c.publish("c", b"first".to_vec()).await.unwrap();
        wait_for("第 1 条 ack", Duration::from_secs(5), || a.c.stats().acked == 1).await;
        // 灌到客户端 TCP 发送缓冲 + 会话的 256 条写队列真满、`Conn::send` 返回 Busy 为止（灌多少条才满取决于两端
        // 内核缓冲，所以不按固定条数挑点探）。每轮 1 条 64 KiB 加 7 条 1 字节、再探一次 `who()`：TCP 两端的缓冲按字节满，
        // 写端卡住以后写队列按条数满。写端一卡住，`WRITE_TIMEOUT`（10 秒）就开始算，要在它到之前把 256 条灌满：64 KiB 的
        // 消息每条要编码十来毫秒（测试是 debug 构建），写队列满了以后每次 publish 还要把被 Busy 退回的整批重新编码
        // （`Core::due`，这里不改的生产行为），越灌越慢。加压实测过：原来全灌 64 KiB、隔 40 条探一次，
        // 会话在灌满前被判 `write_fail`（10 秒没写完），重连后老的假服务端不再停读，拖到 30 秒超时。
        // 期间会话换了就打出来，接着灌（见上面的文档注释）。灌的阶段最多 15 秒：断线重连以后单次 publish 会变慢，
        // 到点还没 Busy 就带着会话结束的原因当场报，不拖到外层 30 秒超时（15 秒加上放行以后 10 秒的兜底仍在 30 秒以内）。
        // 这 15 秒是硬的：每次 publish、`who()` 都只等到截止时刻（原来只在每轮末查一次，重连以后
        // 单次 publish 退化到秒级时，一轮就可能越过外层 30 秒）。每轮末那次检查也留着：截止时刻过了以后，`timeout_at`
        // 仍会先 poll 一次，立刻就绪的 publish 照样返回，只靠它停不下来
        const FILL_LIMIT: Duration = Duration::from_secs(15);
        let big = vec![b'x'; 64 << 10];
        let mut m2 = String::new();
        let mut s_busy = None;
        let mut s_prev = sess(&a.c);
        let t_fill = Instant::now();
        let deadline = tokio::time::Instant::from_std(t_fill + FILL_LIMIT);
        // 到点时卡在哪一步（没卡住、是每轮末的检查先到的，就是 None）
        let mut stuck = None;
        let (mut n, mut slowest) = (0, Duration::ZERO);
        for i in 0..500 {
            let t = Instant::now();
            let round = async {
                let p = a.c.publish("c", big.clone()).await.unwrap();
                for _ in 0..7 {
                    a.c.publish("c", b"s".to_vec()).await.unwrap();
                }
                p
            };
            let Ok(p) = tokio::time::timeout_at(deadline, round).await else {
                stuck = Some(format!("第 {} 轮的 publish", i + 1));
                break;
            };
            slowest = slowest.max(t.elapsed());
            n = i + 1;
            if i == 0 {
                m2 = p.mid;
            }
            let s_now = sess(&a.c);
            if s_now != s_prev {
                eprintln!("灌到第 {n} 轮时会话换了：{s_prev:?} → {s_now:?}；结束记录 {:?}", downs(&a));
                s_prev = s_now;
            }
            match tokio::time::timeout_at(deadline, a.c.who()).await {
                Ok(Err(LinkError::Busy)) => {
                    s_busy = sess(&a.c);
                    break;
                }
                Ok(_) => {}
                Err(_) => {
                    stuck = Some(format!("第 {n} 轮末的 who()"));
                    break;
                }
            }
            if t_fill.elapsed() >= FILL_LIMIT {
                break;
            }
        }
        let fill = t_fill.elapsed();
        let s_busy = s_busy.unwrap_or_else(|| {
            panic!(
                "灌了 {n} 轮、{fill:?} 还没把写队列灌满（或者 Busy 那一刻不在线；到点时卡在 {stuck:?}）：当前会话 {:?} \
                 pending={} stats={:?} 会话结束记录 {:?}",
                sess(&a.c),
                a.c.pending(),
                a.c.stats(),
                downs(&a)
            )
        });
        // Busy 那一刻起会话不许换
        let pinned = |what: &str| {
            let s = sess(&a.c);
            assert!(
                s == Some(s_busy),
                "{what}：会话从 Busy 时的 {s_busy} 换成了 {s:?}，控制帧会走重连重订那条路，测的就不是「写队列满时控制帧不被丢」了；会话结束记录 {:?}",
                downs(&a)
            );
        };
        // 在 Busy 期间触发两条控制帧：subscribe("late") 的 sub，以及 gap nack 触发的 last 查询
        a.c.subscribe("late").await.unwrap();
        let nack = serde_json::json!({"t": "nack", "mid": m2, "cseq": 2, "why": "gap", "expect": 1}).to_string();
        nack_tx.send(Some(nack)).unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        pinned("放行服务端读取之前");
        // 恢复服务端读取，之前因 Busy 没发出去的控制帧应该在同一段会话上补发出来。10 秒只是兜底：控制帧真丢了就永远
        // 不会到，放宽只会晚一点报（原来 3 秒，实测用到过 2.27 秒）；会话一换当场就报，不等兜底
        resume.cancel();
        let t_resume = Instant::now();
        while !seen_sub.load(SeqCst) || !seen_last.load(SeqCst) {
            pinned("放行以后、两条控制帧到齐之前");
            assert!(
                t_resume.elapsed() < Duration::from_secs(10),
                "Busy 期间产生的控制帧丢了：seen_sub={}, seen_last={}",
                seen_sub.load(SeqCst),
                seen_last.load(SeqCst)
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        pinned("两条控制帧到齐时");
        eprintln!(
            "灌了 {n} 轮到 Busy（{fill:?}，一轮最长 {slowest:?}，会话 {s_busy}，期间会话结束记录 {:?}）；\
             放行到两条控制帧都到 {:?}",
            downs(&a),
            t_resume.elapsed()
        );
        a.c.close().await.unwrap();
    })
    .await;
}

/// 出箱满（`PublishError::Full`）时，`Client::wait_outbox` 在 Hub ack 腾出空间后立即返回；单条超限返回 `TooBig`，关闭后返回 `Closed`。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn outbox_wait_wakes_when_acked() {
    within(30, async {
        let hub = TestHub::start().await;
        let p = Proxy::start(hub.addr).await;
        p.hole(true);
        let mut c = cfg("A", vec![p.path("p")]);
        c.max_outbox = 2;
        let (a, _s) = Client::start(c).unwrap();
        assert_eq!(a.wait_outbox(pa_client::proto::MAX_BODY + 1).await, Err(PublishError::TooBig(pa_client::proto::MAX_BODY + 1)));
        a.publish("c", b"1".to_vec()).await.unwrap();
        a.publish("c", b"2".to_vec()).await.unwrap();
        assert_eq!(a.publish("c", b"3".to_vec()).await, Err(PublishError::Full));
        let waiter = tokio::spawn({
            let a = a.clone();
            async move {
                a.wait_outbox(1).await.unwrap();
                a.publish("c", b"3".to_vec()).await.unwrap()
            }
        });
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(!waiter.is_finished(), "Hub 还没收下，wait_outbox 不该提前返回");
        p.hole(false);
        tokio::time::timeout(Duration::from_secs(10), waiter).await.expect("Hub ack 后 wait_outbox 没唤醒").unwrap();
        wait_for("全部发完", Duration::from_secs(10), || a.pending() == 0).await;
        a.close().await.unwrap();
        assert_eq!(a.wait_outbox(1).await, Err(PublishError::Closed));
    })
    .await;
}

/// `d.ack()` 之后紧接着 `close().await`（中间不让出、不等 `cursor()`），`shutdown` 也必须先把刚送进 `done`
/// 通道的 `Ack` 记上并写进最后一次状态文件，重启后不会重复交付。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ack_right_before_close_persists_cursor() {
    within(40, async {
        let hub = TestHub::start().await;
        let dir = tmpdir("p1e");
        let a = start(cfg("A", vec![hub.path("h")]));
        online(&a).await;
        for round in 1..=8i64 {
            a.c.publish("c", format!("A-{round}").into_bytes()).await.unwrap();
            let mut cb = cfg("B", vec![hub.path("h")]);
            cb.subs = vec!["c".into()];
            cb.state_path = Some(dir.join("b.json"));
            let (b, mut s) = Client::start(cb).unwrap();
            let d = next(&mut s.inbox).await;
            assert_eq!(d.msg.seq, round, "第 {round} 轮不应收到已 ack 过的旧消息");
            d.ack();
            b.close().await.unwrap();
            drop(s);
            let f: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("b.json")).unwrap()).unwrap();
            assert_eq!(f["cursors"]["c"].as_i64(), Some(round), "第 {round} 轮停机前刚 ack 的游标没落盘：{f}");
        }
        a.c.close().await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    })
    .await;
}

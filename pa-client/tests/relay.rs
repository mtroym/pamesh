//! Relay 拨号对着进程内的 pa-hub 跑（Relay 的等待时间、ping 间隔调小）。

#![allow(clippy::unwrap_used)]

mod common;

use std::time::Duration;

use common::*;
use pa_client::mailbox::{Client, Config};
use pa_client::proto::relay::{Role, close};
use pa_client::relay::{self, Options, RelayError};
use pa_client::{DialError, Token};

async fn hub() -> TestHub {
    TestHub::start_with(|o| {
        o.relay.init_wait = Duration::from_millis(1500);
        o.relay.resp_wait = Duration::from_millis(800);
        o.relay.ping = Duration::from_millis(200);
        o.relay.ping_write = Duration::from_millis(200);
    })
    .await
}

fn closed(r: Result<relay::Paired, RelayError>) -> u16 {
    match r {
        Err(RelayError::Closed { code, .. }) => code,
        Err(e) => panic!("应该是关闭码，实际 {e:?}"),
        Ok(_) => panic!("不该配上"),
    }
}

/// 发起方经信箱客户端的当前路径连 Relay，等一会儿（Hub 期间发了好几个 ping，后台任务要回 pong，否则被当半开断掉），
/// 响应方再连；配上以后两个方向原样转发，超过 65535 字节的不发；一边关了另一边收到 4410。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pair_and_forward() {
    within(30, async {
        let hub = hub().await;
        let (a, _s) = Client::start(Config::new("A", fast_conn(vec![hub.path("h")]))).unwrap();
        wait_for("A 连上", Duration::from_secs(10), || a.current().is_some()).await;
        let rid: [u8; 16] = rand::random();
        let j: [u8; 16] = rand::random();
        let wait_i = a.relay(rid, Role::Initiator, j).await.unwrap();
        tokio::time::sleep(Duration::from_millis(900)).await;
        let o = Options { timeout: Duration::from_secs(3), tls: None, ..Options::default() };
        let wait_r = relay::connect(&hub.path("h"), &Token::new(TOKEN), &rid, Role::Responder, &j, &o).await.unwrap();
        let (i, r) = tokio::join!(wait_i.paired(), wait_r.paired());
        let (mut i, r) = (i.unwrap(), r.unwrap());
        i.send(b"ping".to_vec()).await.unwrap();
        let (mut rtx, mut rrx) = r.split();
        assert_eq!(rrx.recv().await.unwrap(), b"ping");
        let big = vec![7u8; pa_client::proto::relay::MAX_MSG];
        rtx.send(big.clone()).await.unwrap();
        assert_eq!(i.recv().await.unwrap(), big);
        assert_eq!(i.send(vec![0; pa_client::proto::relay::MAX_MSG + 1]).await, Err(RelayError::TooBig(65536)));
        i.send(b"still ok".to_vec()).await.unwrap();
        assert_eq!(rrx.recv().await.unwrap(), b"still ok");
        i.close().await;
        assert_eq!(rrx.recv().await, Err(RelayError::Closed { code: close::PEER, reason: "peer".into() }));
        a.close().await.unwrap();
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_errors() {
    within(30, async {
        let hub = hub().await;
        let path = hub.path("h");
        let tok = Token::new(TOKEN);
        let o = Options { timeout: Duration::from_secs(3), tls: None, ..Options::default() };
        let rid: [u8; 16] = rand::random();
        let j: [u8; 16] = rand::random();
        let i = relay::connect(&path, &tok, &rid, Role::Initiator, &j, &o).await.unwrap();
        // 同一个 rid 第二个发起方：4409 busy
        let i2 = relay::connect(&path, &tok, &rid, Role::Initiator, &j, &o).await.unwrap();
        assert_eq!(closed(i2.paired().await), close::BUSY);
        // 响应方的 j 不对：4403 badj
        let mut bad = j;
        bad[0] ^= 1;
        let r = relay::connect(&path, &tok, &rid, Role::Responder, &bad, &o).await.unwrap();
        assert_eq!(closed(r.paired().await), close::BADJ);
        // 等不到响应方：4408 nopeer（这里调成了 1.5 秒）
        assert_eq!(closed(i.paired().await), close::NOPEER);
        // 用过的 rid 留墓碑：4409
        let again = relay::connect(&path, &tok, &rid, Role::Initiator, &j, &o).await.unwrap();
        assert_eq!(closed(again.paired().await), close::BUSY);
        // 响应方先到、等不到发起方：4408
        let rid2: [u8; 16] = rand::random();
        let r = relay::connect(&path, &tok, &rid2, Role::Responder, &j, &o).await.unwrap();
        assert_eq!(closed(r.paired().await), close::NOPEER);
        // 令牌不对：升级之前 403，令牌不出现在错误里
        let wrong = "wrong-token-0123456789abcdef";
        match relay::connect(&path, &Token::new(wrong), &rand::random(), Role::Initiator, &j, &o).await {
            Err(RelayError::Dial(DialError::Http { status: 403, .. })) => {}
            Err(e) => panic!("{e:?}"),
            Ok(_) => panic!("令牌不对也连上了"),
        }
        // 丢掉在等的：Hub 那边当发起方断开
        let rid3: [u8; 16] = rand::random();
        drop(relay::connect(&path, &tok, &rid3, Role::Initiator, &j, &o).await.unwrap());
        tokio::time::sleep(Duration::from_millis(200)).await;
        let r = relay::connect(&path, &tok, &rid3, Role::Initiator, &j, &o).await.unwrap();
        assert_eq!(closed(r.paired().await), close::BUSY, "发起方配对前断开也留墓碑");
    })
    .await;
}

/// Relay 半开连接等不到 `paired` 时按 `pair_timeout` 超时；对端不读导致写卡住时 `send` 按 `write_timeout` 超时。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_pair_and_send_timeouts() {
    within(15, async {
        use futures_util::SinkExt;
        use tokio_tungstenite::tungstenite::Message;

        let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let send_paired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sp = send_paired.clone();
        let (_hold_tx, mut hold_rx) = tokio::sync::mpsc::channel::<tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>>(4);
        tokio::spawn(async move {
            let mut keep = Vec::new();
            while let Ok((s, _)) = ln.accept().await {
                let Ok(mut ws) = tokio_tungstenite::accept_async(s).await else { continue };
                if sp.load(std::sync::atomic::Ordering::SeqCst) {
                    let _ = ws.send(Message::Text(pa_client::proto::relay::PAIRED.into())).await;
                }
                // 拿着连接既不发也不读，模拟半开 / 对端背压
                keep.push(ws);
                let _ = hold_rx.try_recv();
            }
        });

        let path = pa_client::Path::new("r", format!("ws://{addr}/hub")).unwrap();
        let o = Options {
            timeout: Duration::from_secs(2),
            pair_timeout: Duration::from_millis(250),
            write_timeout: Duration::from_millis(250),
            tls: None,
        };
        let rid: [u8; 16] = rand::random();
        let j: [u8; 16] = rand::random();

        // 1) 半开连接：paired() 必须在 pair_timeout 附近返回错误，不能永远挂住
        let w = relay::connect(&path, &Token::default(), &rid, Role::Initiator, &j, &o).await.unwrap();
        let r = tokio::time::timeout(Duration::from_secs(1), w.paired()).await.expect("paired() 没有超时，挂住了");
        let err = r.err().expect("半开连接不该配对成功");
        assert!(matches!(err, RelayError::Disconnected(_)), "{err:?}");

        // 2) 配对成功但对端不读：持续发大消息把缓冲塞满后，send() 必须在 write_timeout 附近返回错误
        send_paired.store(true, std::sync::atomic::Ordering::SeqCst);
        let w = relay::connect(&path, &Token::default(), &rand::random(), Role::Initiator, &j, &o).await.unwrap();
        let mut p = w.paired().await.unwrap();
        let big = vec![9u8; pa_client::proto::relay::MAX_MSG];
        let r = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Err(e) = p.send(big.clone()).await {
                    return e;
                }
            }
        })
        .await
        .expect("Paired::send 没有写超时，挂住了");
        assert!(matches!(r, RelayError::Disconnected(_)), "{r:?}");
    })
    .await;
}

/// - 明文 `ws://` 默认放行回环 IP 字面量，拒绝主机名（`localhost`）、非回环 `connect_ip`、非回环地址，显式 `allow_insecure_ws` 放行；
/// - 丢掉 `Waiting` 或丢掉 `Waiting::paired()` 的 future（超时取消）后，发起方连接立即关闭，Hub 记墓碑，随后响应方带真 `j`
///   来配对拿到的是 `4409 busy`（变异检查：去掉 `Waiting::drop` 的 `abort` 后发起方还挂在 Hub 上，响应方会配对成功），且不泄漏后台任务。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws_rejected_and_dropped_waiting_or_paired_future_closes_initiator() {
    within(30, async {
        let hub = hub().await;
        let tok = Token::new(TOKEN);
        let o = Options { timeout: Duration::from_secs(3), ..Options::default() };

        // 1) 回环 IP 字面量默认放行
        let loopback = pa_client::Path::new("loop", hub.url()).unwrap();
        let rid0: [u8; 16] = rand::random();
        drop(relay::connect(&loopback, &tok, &rid0, Role::Initiator, &[2; 16], &o).await.expect("回环字面量默认放行"));

        // 2) 主机名 localhost（即使带回环 connect_ip）、URL 回环但 connect_ip 非回环、非回环地址默认都拒绝
        let lh = pa_client::Path::new("lh", format!("ws://localhost:{}/hub", hub.addr.port())).unwrap();
        assert!(matches!(relay::connect(&lh, &tok, &[1; 16], Role::Initiator, &[2; 16], &o).await, Err(RelayError::BadPath(_))));
        let lh_ip = lh.clone().with_connect_ip(hub.addr.ip());
        assert!(matches!(relay::connect(&lh_ip, &tok, &[1; 16], Role::Initiator, &[2; 16], &o).await, Err(RelayError::BadPath(_))));
        let spoof = pa_client::Path::new("spoof", hub.url()).unwrap().with_connect_ip("192.0.2.1".parse().unwrap());
        assert!(matches!(relay::connect(&spoof, &tok, &[1; 16], Role::Initiator, &[2; 16], &o).await, Err(RelayError::BadPath(_))));
        let remote = pa_client::Path::new("rem", "ws://192.0.2.1:9/hub").unwrap();
        assert!(matches!(relay::connect(&remote, &tok, &[1; 16], Role::Initiator, &[2; 16], &o).await, Err(RelayError::BadPath(_))));

        // 3) 打开 allow_insecure_ws 后放行
        let rid_ok: [u8; 16] = rand::random();
        drop(relay::connect(&lh_ip.allow_insecure_ws(), &tok, &rid_ok, Role::Initiator, &[2; 16], &o).await.expect("显式放行后可连"));

        let path = hub.path("h");
        let metrics = tokio::runtime::Handle::current().metrics();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let base_tasks = metrics.num_alive_tasks();

        // 1) paired() 的 future 超时被丢掉 → 响应方来配对拿到 4409（墓碑），而不是配对成功
        let rid1: [u8; 16] = rand::random();
        let j1: [u8; 16] = rand::random();
        let wi = relay::connect(&path, &tok, &rid1, Role::Initiator, &j1, &o).await.unwrap();
        assert!(tokio::time::timeout(Duration::from_millis(80), wi.paired()).await.is_err());
        tokio::time::sleep(Duration::from_millis(150)).await;
        let wr = relay::connect(&path, &tok, &rid1, Role::Responder, &j1, &o).await.unwrap();
        assert_eq!(closed(wr.paired().await), close::BUSY, "paired() 被取消后发起方必须断开留墓碑");

        // 2) 直接丢掉多条 Waiting，确认后台 wait_paired 任务不会泄漏
        for _ in 0..10 {
            let rid: [u8; 16] = rand::random();
            let w = relay::connect(&path, &tok, &rid, Role::Initiator, &j1, &o).await.unwrap();
            drop(w);
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let after_tasks = metrics.num_alive_tasks();
        assert!(after_tasks <= base_tasks + 2, "Waiting 丢掉后后台任务泄漏：base={base_tasks}, after={after_tasks}");
    })
    .await;
}

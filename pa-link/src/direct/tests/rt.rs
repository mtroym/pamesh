//! 直连的驱动任务（`direct::rt`）读网卡失败时：假 `NetEnv`（`FakeNetEnv::fail`）、暂停时钟，数 `addrs()` 被调了
//! 几次，不靠时间窗。

use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::timeout;

use super::ip;
use crate::consts::Limits;
use crate::direct::rt::{Direct, DirectCfg, Event};
use crate::testkit::{FakeNetEnv, if_addr};
use crate::traits::NetEnv;
use crate::transport::quic::QuicEp;
use crate::vnet::{VirtualNet, any_v6};

/// 一端：`VirtualNet` 上的套接字 + 生产的 `QuicEp`、`Direct`，网卡列表用 `env`（不配 STUN）。网和端点要留着，丢了套接字就关了。
struct Side {
    _net: VirtualNet,
    _ep: Arc<QuicEp>,
    direct: Direct,
    events: mpsc::UnboundedReceiver<Event>,
}

fn side(env: Arc<FakeNetEnv>) -> Side {
    let net = VirtualNet::new();
    let h = net.add_host("a", &[(net.public(), ip("198.51.100.5"))]);
    let sock = net.bind(h, any_v6(5000)).unwrap();
    let cfg = DirectCfg::default();
    let gate = cfg.gate(&env.addrs().unwrap_or_default());
    let ep = Arc::new(QuicEp::with_gate(sock, &Limits::default(), gate.clone(), &cfg).unwrap());
    let side = ep.take_side().expect("两个队列");
    let (direct, events) = Direct::start(gate, ep.socket.clone(), side, env, cfg, None);
    Side { _net: net, _ep: ep, direct, events }
}

/// 最多让 1000 次，`f` 成立就停（暂停时钟下让出不会推时间）。
async fn yield_until(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..1000 {
        if f() {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("让了 1000 次还没等到：{what}");
}

#[tokio::test(start_paused = true)]
async fn read_failure_while_rechecking_does_not_spin_the_pump() {
    let env = FakeNetEnv::new(vec![if_addr("en0", "198.51.100.5")]);
    let calls0 = env.addrs_calls();
    let mut a = side(env.clone());
    // 起来先读一次网卡、记下基准
    yield_until("第一次读网卡", || env.addrs_calls() > calls0 + 1).await;
    // 网卡变了：读到以后等 1 秒再比一次
    let before_set = env.addrs_calls();
    env.set(vec![if_addr("en0", "198.51.100.6")]);
    yield_until("变了以后读了一次", || env.addrs_calls() > before_set).await;
    // 之后 getifaddrs 一直失败；时间走过「1 秒后再比一次」的时刻
    env.fail();
    let before = env.addrs_calls();
    tokio::time::advance(Duration::from_millis(1100)).await;
    for _ in 0..200 {
        tokio::task::yield_now().await;
    }
    let n = env.addrs_calls() - before;
    assert!((1..=2).contains(&n), "复核那一刻读失败以后驱动任务不该空转：让出 200 次里读了 {n} 次网卡");
    // 一直失败：每秒复核一次
    let before = env.addrs_calls();
    tokio::time::advance(Duration::from_millis(1000)).await;
    for _ in 0..200 {
        tokio::task::yield_now().await;
    }
    let n = env.addrs_calls() - before;
    assert!((1..=2).contains(&n), "失败期间 1 秒复核一次：读了 {n} 次");
    // 读回来了、还是变过的那个结果：照样报一次网络变化（隔够 1 秒、两次看到同一个结果）
    env.set(vec![if_addr("en0", "198.51.100.6")]);
    let ev = timeout(Duration::from_secs(10), a.events.recv()).await.expect("报网络变化").expect("通道未关");
    assert_eq!(ev, Event::NetChange);
    drop(a.direct);
}

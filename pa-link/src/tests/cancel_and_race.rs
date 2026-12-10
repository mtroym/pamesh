//! 会话层的集成用例：写被取消、两端同时 Dial。

use super::*;
use std::sync::atomic::AtomicUsize;
use tokio::sync::{Notify, mpsc};

/// 写被取消：通道窗口用完以后 `timeout(w.write)` 反复超时，接着重写同一段数据、`shutdown()`：
/// 对方收到的字节不重复、不缺，先收到之前写成功的 DATA、再收到 CLOSE（读到 EOF，不判违规），会话照常可用。
async fn write_cancelled_by_timeout_no_dup_no_violation(env: Env) {
    let sess = env.connect().await;
    let go = Arc::new(Notify::new());
    let (tx, mut rx) = mpsc::unbounded_channel();
    let g2 = go.clone();
    env.b
        .handle("later", move |req: OpenRequest| {
            let (go, tx) = (g2.clone(), tx.clone());
            async move {
                let Ok(mut ch) = req.accept(b"").await else { return };
                go.notified().await;
                let mut got = Vec::new();
                let r = ch.read_to_end(&mut got).await;
                let _ = tx.send((r.map_err(|e| e.to_string()), got));
            }
        })
        .unwrap();
    let mut ch = env.a.dial("b", "later", b"").await.unwrap();
    let data = pattern(700 * 1024, 11);
    let (mut off, mut timeouts) = (0usize, 0usize);
    while off < data.len() && timeouts < 6 {
        match timeout(ms(150), ch.write(&data[off..])).await {
            Ok(Ok(n)) => off += n,
            Ok(Err(e)) => panic!("write failed: {e}"),
            Err(_) => timeouts += 1,
        }
    }
    assert_eq!(timeouts, 6, "窗口应该用完、写超时");
    assert!(off <= 256 * 1024, "写进去的不能超过通道窗口：{off}");
    // 读的一方开始读，接着重写同一段（从上次写成功的地方开始），再关写方向
    go.notify_one();
    timeout(secs(20), ch.write_all(&data[off..])).await.expect("rewrite finishes").unwrap();
    ch.shutdown().await.unwrap();
    let (r, got) = timeout(secs(20), rx.recv()).await.unwrap().unwrap();
    assert!(r.is_ok(), "读到的应是 EOF：{r:?}");
    assert_eq!(got.len(), data.len(), "字节数不对（重复或缺失）");
    assert!(got == data, "内容不一致");
    assert!(env.a.sessions().iter().any(|s| s.id == sess), "会话应该还在（没被判违规）");
    assert_eq!(echo_through(&env.a, pattern(5000, 2)).await, pattern(5000, 2));
}

/// 两端同时 Dial（去重）：两边都没有会话时同时开通道，两个 Dial 都成功、各自的处理函数只执行一次；
/// 通道都关掉以后两端收敛到同一个会话。
async fn simultaneous_dials_both_ends(env: Env) {
    let ca = Arc::new(AtomicUsize::new(0));
    let cb = Arc::new(AtomicUsize::new(0));
    for (node, cnt) in [(&env.a, ca.clone()), (&env.b, cb.clone())] {
        node.handle("cnt", move |req: OpenRequest| {
            let cnt = cnt.clone();
            async move {
                cnt.fetch_add(1, Ordering::SeqCst);
                let Ok(mut ch) = req.accept(b"").await else { return };
                let mut b = [0u8; 1];
                if ch.read_exact(&mut b).await.is_ok() {
                    let _ = ch.write_all(&b).await;
                }
                let _ = ch.shutdown().await;
                let mut rest = Vec::new();
                let _ = ch.read_to_end(&mut rest).await;
            }
        })
        .unwrap();
    }
    for round in 0..5u8 {
        let (ra, rb) = tokio::join!(env.a.dial("b", "cnt", b""), env.b.dial("a", "cnt", b""));
        let (mut xa, mut xb) = (ra.expect("a dial"), rb.expect("b dial"));
        for ch in [&mut xa, &mut xb] {
            ch.write_all(&[round]).await.unwrap();
            let mut b = [0u8; 1];
            ch.read_exact(&mut b).await.unwrap();
            assert_eq!(b[0], round);
            ch.shutdown().await.unwrap();
        }
        drop((xa, xb));
        let r = round as usize + 1;
        wait_until("handlers ran once per dial", secs(5), || ca.load(Ordering::SeqCst) == r && cb.load(Ordering::SeqCst) == r).await;
        sleep(ms(100)).await;
        assert_eq!((ca.load(Ordering::SeqCst), cb.load(Ordering::SeqCst)), (r, r), "处理函数多执行了");
    }
    wait_until("converge to one session", secs(20), || {
        let (sa, sb) = (env.a.sessions(), env.b.sessions());
        sa.len() == 1 && sb.len() == 1 && sa[0].id == sb[0].id
    })
    .await;
}

carrier_tests!(write_cancelled_by_timeout_no_dup_no_violation, simultaneous_dials_both_ends);

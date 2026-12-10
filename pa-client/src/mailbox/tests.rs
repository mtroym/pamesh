use super::*;

/// 驱动任务中途 panic 时，`close()` 不能永久挂起，在等的 `who` / `publish` / `wait_outbox` 也要及时返回错误；
/// 开关按实例隔离，并行单测互不抢占。
#[tokio::test]
async fn driver_panic_does_not_hang_close() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let conn = ConnConfig {
            paths: vec![crate::Path::new("h", "wss://127.0.0.1:9/hub").unwrap()],
            token: crate::Token::new("0123456789abcdef0123456789abcdef"),
            ..Default::default()
        };
        let (c, _s) = Client::start(Config::new("A", conn)).unwrap();
        c.arm_driver_panic();
        assert_eq!(c.publish("c", b"x".to_vec()).await, Err(PublishError::Closed));
        assert_eq!(c.wait_outbox(1).await, Err(PublishError::Closed));
        let closed = tokio::time::timeout(Duration::from_millis(500), c.close()).await;
        assert!(closed.is_ok(), "驱动 panic 后 close() 永久挂住了");
    })
    .await
    .expect("driver_panic_does_not_hang_close 超时");
}

/// `close()` 做最后一次落盘期间，状态文件锁必须一直拿着，直到最后一次落盘写完才放。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn final_save_holds_lock_until_written() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let dir = std::env::temp_dir().join(format!("pa-client-mc2-{}", hex::encode(rand::random::<[u8; 6]>())));
        std::fs::create_dir_all(&dir).unwrap();
        let sp = dir.join("a.json");
        let conn = ConnConfig { paths: vec![crate::Path::new("h", "ws://127.0.0.1:9/hub").unwrap()], ..Default::default() };
        let mut cfg = Config::new("A", conn);
        cfg.state_path = Some(sp.clone());
        let (a, _sa) = Client::start(cfg.clone()).unwrap();
        // 先正常落盘一条
        a.publish("c", b"X".to_vec()).await.unwrap();
        // 往状态机里记一条新游标变更（不触发立即 publish 等待），让 shutdown 走最后那次 snapshot + spawn_save
        {
            let mut core = a.inner.core.lock().unwrap();
            core.on_frame(1, "h", r#"{"t":"welcome","last_cseq":5}"#, std::time::Instant::now());
        }
        let (entered_rx, proceed_tx) = state::test_hooks::pause_next_save(&sp);
        let closing = tokio::spawn({
            let a = a.clone();
            async move { a.close().await }
        });
        tokio::task::spawn_blocking(move || entered_rx.recv_timeout(Duration::from_secs(5)).expect("等进入最后一次 save 超时"))
            .await
            .unwrap();
        // 此刻正在 shutdown 的最后一次 state::save 里：第二个实例必须拿不到锁（变异检查：在最后一次写盘前放锁）
        let err = Client::start(cfg.clone()).err().expect("最后一次落盘还没写完，锁不能提前放掉");
        assert!(err.is_locked(), "{err}");
        let _ = proceed_tx.send(());
        closing.await.unwrap().unwrap();
        // close 返回后锁已放掉，而且读到的是最后一次落盘写进去的 next_cseq = 6（X 在 welcome 时编成 6，next 变 7）
        let (b, _sb) = Client::start(cfg).expect("close 完成后应该能拿到锁");
        assert_eq!(b.pending(), 1);
        b.close().await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    })
    .await
    .expect("final_save_holds_lock_until_written 超时");
}

/// 即使驱动在后台写盘还在跑的时候异常退出（丢掉了 `Driver.lock`），`spawn_save` 自己拿着的那份锁也必须撑到写完才放。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn background_save_holds_lock_if_driver_aborted() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let dir = std::env::temp_dir().join(format!("pa-client-mc4-{}", hex::encode(rand::random::<[u8; 6]>())));
        std::fs::create_dir_all(&dir).unwrap();
        let sp = dir.join("a.json");
        let conn = ConnConfig { paths: vec![crate::Path::new("h", "ws://127.0.0.1:9/hub").unwrap()], ..Default::default() };
        let mut cfg = Config::new("A", conn);
        cfg.state_path = Some(sp.clone());
        let (entered_rx, proceed_tx) = state::test_hooks::pause_next_save(&sp);
        let (a, _sa) = Client::start(cfg).unwrap();
        let pub_task = tokio::spawn({
            let a = a.clone();
            async move { a.publish("c", b"X".to_vec()).await }
        });
        tokio::task::spawn_blocking(move || entered_rx.recv_timeout(Duration::from_secs(5)).expect("等进入后台 save 超时")).await.unwrap();
        // 驱动在后台落盘正卡在 state::save 里时 panic 退出：Driver 自己那份 Arc<File> 已经随栈展开丢掉
        a.arm_driver_panic();
        let _ = a.subscribe("c").await;
        tokio::time::timeout(Duration::from_secs(3), a.inner.done.cancelled()).await.expect("等驱动退出超时");
        // 此时后台写盘线程还在 state::save 里，它手里的那份锁必须还在（变异检查：spawn_save 不拿锁副本）
        let err = state::lock(&sp).expect_err("后台落盘还没结束，锁不能放掉");
        assert!(err.is_locked(), "{err}");
        let _ = proceed_tx.send(());
        let _ = tokio::time::timeout(Duration::from_secs(3), pub_task).await.expect("等 publish 任务结束超时");
        // 等阻塞线程收尾放锁
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        loop {
            match state::lock(&sp) {
                Ok(f) => {
                    drop(f);
                    break;
                }
                Err(_) if std::time::Instant::now() < deadline => tokio::time::sleep(Duration::from_millis(10)).await,
                Err(e) => panic!("后台落盘结束后锁还没放：{e}"),
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    })
    .await
    .expect("background_save_holds_lock_if_driver_aborted 超时");
}

/// 落盘在阻塞线程上做、不占着状态机的锁。落盘卡在 `state::save` 里的时候，状态机的锁照样拿得到。
/// 原来靠集成测试 `outbox_full_and_publish_latency_flat` 里另一个线程一直调 `stats()`、数等了多久来判，取决于机器快慢：
/// 落盘改到锁里同步做（变异检查），快机器上一次落盘只占十几毫秒，照样过。这里把落盘卡住，判据是确定的。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn save_does_not_hold_core_lock() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let dir = std::env::temp_dir().join(format!("pa-client-p22-{}", hex::encode(rand::random::<[u8; 6]>())));
        std::fs::create_dir_all(&dir).unwrap();
        let sp = dir.join("a.json");
        let conn = ConnConfig { paths: vec![crate::Path::new("h", "ws://127.0.0.1:9/hub").unwrap()], ..Default::default() };
        let mut cfg = Config::new("A", conn);
        cfg.state_path = Some(sp.clone());
        let (entered_rx, proceed_tx) = state::test_hooks::pause_next_save(&sp);
        let (a, _sa) = Client::start(cfg).unwrap();
        let pub_task = tokio::spawn({
            let a = a.clone();
            async move { a.publish("c", vec![7u8; 64 << 10]).await }
        });
        // 落盘卡在 state::save 里以后，驱动平时也会短暂拿这把锁（处理命令、定时器），所以在 2 秒里反复试：有一次拿得到
        // 就说明落盘没占着它；落盘占着的话整段时间都拿不到。整段放在阻塞线程上、用线程睡眠，不靠运行时的定时器：落盘占着
        // 这把（std 的）锁时，驱动卡在落盘里、publish 卡在拿锁上，两个工作线程都不转，定时器也就不走，`tokio::time::sleep`
        // 和外层的超时都等不到，用例会一直挂着（第一版就是这样在 M-D 下挂住的）
        let probe = a.clone();
        let free = tokio::task::spawn_blocking(move || {
            entered_rx.recv_timeout(Duration::from_secs(5)).expect("等进入落盘超时");
            let end = std::time::Instant::now() + Duration::from_secs(2);
            let free = loop {
                if probe.inner.core.try_lock().is_ok() {
                    break true;
                }
                if std::time::Instant::now() >= end {
                    break false;
                }
                std::thread::sleep(Duration::from_millis(1));
            };
            let _ = proceed_tx.send(());
            free
        })
        .await
        .unwrap();
        assert!(free, "落盘卡在 state::save 里的 2 秒里，状态机的锁一次都没拿到：落盘占着锁");
        let p = tokio::time::timeout(Duration::from_secs(5), pub_task).await.expect("放行以后 publish 没返回").unwrap().unwrap();
        assert!(p.durable, "放行以后这次落盘应该成功");
        a.close().await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    })
    .await
    .expect("save_does_not_hold_core_lock 超时");
}

/// 文件系统对目录 `fsync` 返回 `EINVAL` / `ENOTSUP` / `ENOSYS` 时，每次 `publish` 都照常 `durable = true`、
/// `save_errs = 0`，而且整个客户端生命周期里只报一次 `Note::DirSyncUnsupported`。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unsupported_dir_sync_saves_and_emits_note_once() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let dir = std::env::temp_dir().join(format!("pa-client-p2-2-{}", hex::encode(rand::random::<[u8; 6]>())));
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        state::test_hooks::fail_sync_dir_under(&dir, std::io::ErrorKind::InvalidInput, Some(22));
        #[cfg(not(unix))]
        state::test_hooks::fail_sync_dir_under(&dir, std::io::ErrorKind::Unsupported, None);

        let sp = dir.join("a.json");
        let conn = ConnConfig { paths: vec![crate::Path::new("h", "ws://127.0.0.1:9/hub").unwrap()], ..Default::default() };
        let mut cfg = Config::new("A", conn);
        cfg.state_path = Some(sp.clone());
        let (a, mut sa) = Client::start(cfg).unwrap();
        for msg in [b"one".as_slice(), b"two".as_slice(), b"three".as_slice()] {
            let pubd = a.publish("c", msg.to_vec()).await.unwrap();
            assert!(pubd.durable, "目录 fsync 不支持时落盘仍应算成功");
        }
        assert_eq!(a.stats().save_errs, 0);
        a.close().await.unwrap();

        let mut unsup = 0usize;
        let mut save_errs = 0usize;
        while let Ok(ev) = sa.events.try_recv() {
            match ev {
                ClientEvent::Note(Note::DirSyncUnsupported { .. }) => unsup += 1,
                ClientEvent::Note(Note::SaveErr { .. }) => save_errs += 1,
                _ => {}
            }
        }
        assert_eq!(unsup, 1, "DirSyncUnsupported 应该只报一次，实际 {unsup}");
        assert_eq!(save_errs, 0, "不该记 SaveErr，实际 {save_errs}");
        let _ = std::fs::remove_dir_all(&dir);
    })
    .await
    .expect("unsupported_dir_sync_saves_and_emits_note_once 超时");
}

/// 恶意 Hub 发来 `welcome last_cseq = MAX_SEQ` 让 `next > MAX_SEQ` 以后，`publish` 和 `wait_outbox` 都返回
/// `PublishError::SeqExhausted`，照「Full → wait_outbox → 再 publish」写的调用方不会死循环忙等；原本卡在 `wait_outbox`
/// 里的调用方也会被立刻唤醒拿到 `SeqExhausted`。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn seq_exhausted_does_not_spin_wait_outbox() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let conn = ConnConfig { paths: vec![crate::Path::new("h", "ws://127.0.0.1:9/hub").unwrap()], ..Default::default() };
        let mut cfg = Config::new("A", conn);
        cfg.max_outbox = 1;
        let (a, _sa) = Client::start(cfg).unwrap();
        // 先在收到 welcome 前塞满 1 条未编号消息，让 wait_outbox 挂起等位置
        a.publish("c", b"pending".to_vec()).await.unwrap();
        assert_eq!(a.publish("c", b"full".to_vec()).await, Err(PublishError::Full));
        let parked = tokio::spawn({
            let a = a.clone();
            async move { a.wait_outbox(1).await }
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(!parked.is_finished());

        // 收到恶意 Hub 的 welcome(last_cseq = MAX_SEQ)，随后把刚才那条清掉模拟进入编号用尽状态
        {
            let mut core = a.inner.core.lock().unwrap();
            core.outbox.clear();
            let w = format!(r#"{{"t":"welcome","last_cseq":{}}}"#, machine::MAX_SEQ);
            core.on_frame(1, "h", &w, std::time::Instant::now());
        }
        // 推一条无害命令让驱动跑一次 flush 消费 core.freed 唤醒 parked
        a.subscribe("c").await.unwrap();

        let r = tokio::time::timeout(Duration::from_secs(2), parked).await.expect("wait_outbox 没唤醒").unwrap();
        assert_eq!(r, Err(PublishError::SeqExhausted));
        assert_eq!(a.publish("c", b"next".to_vec()).await, Err(PublishError::SeqExhausted));
        assert_eq!(a.wait_outbox(1).await, Err(PublishError::SeqExhausted));
        assert_eq!(a.stats().outbox_full, 1, "编号用尽不应再累加 outbox_full");
        a.close().await.unwrap();
    })
    .await
    .expect("seq_exhausted_does_not_spin_wait_outbox 超时");
}

/// 经真的驱动：事件队列只有 2 格、上层一直不读，Hub 重启两次（三段会话）。读的时候每段会话的 welcome、
/// `Up`、`Down` 都在、按先后（welcome 在它的 `Up` 前、`Up` 在它的 `Down` 前），丢的只有探测之类的普通事件。修之前
/// （驱动直接 `try_send`）队列一满，后面两段会话的生命周期事件全丢。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_event_queue_keeps_lifecycle_events() {
    use crate::conn::Event;
    const TOKEN: &str = "0123456789abcdef0123456789abcdef";
    tokio::time::timeout(Duration::from_secs(60), async {
        let dir = std::env::temp_dir().join(format!("pa-client-evq-{}", hex::encode(rand::random::<[u8; 6]>())));
        std::fs::create_dir_all(&dir).unwrap();
        let mut o = pa_hub::embed::Options::new(TOKEN, dir.join("hub.db"), dir.join("events.jsonl"));
        o.shutdown_close = Duration::from_millis(300);
        o.conn_exit = Duration::from_millis(300);
        o.shutdown_linger = Duration::from_millis(300);
        let mut hub = pa_hub::embed::start(o.clone()).await.unwrap();
        o.listen = hub.addr().to_string();
        let conn = ConnConfig {
            paths: vec![crate::Path::new("h", format!("ws://{}/hub", hub.addr())).unwrap()],
            token: crate::Token::new(TOKEN),
            hb: Duration::from_millis(300),
            pong_timeout: Duration::from_millis(1000),
            dial_timeout: Duration::from_secs(3),
            probe_timeout: Duration::from_secs(3),
            probe_pings: 2,
            ping_timeout: Duration::from_millis(1000),
            probe_gap: Duration::from_millis(20),
            restart_followups: Vec::new(),
            ..ConnConfig::default()
        };
        let (c, mut s) = Client::start_with_event_queue(Config::new("A", conn), 2).unwrap();
        let session = |c: &Client| c.current().map(|x| x.session);
        let wait_new = |c: &Client, old: Option<u64>| {
            let c = c.clone();
            async move {
                while session(&c).is_none() || session(&c) == old {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                session(&c)
            }
        };
        let mut last = wait_new(&c, None).await;
        for _ in 0..2 {
            hub.stop().await.unwrap();
            let end = std::time::Instant::now() + Duration::from_secs(5);
            hub = loop {
                match pa_hub::embed::start(o.clone()).await {
                    Ok(h) => break h,
                    Err(e) if std::time::Instant::now() < end => {
                        let _ = e;
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    Err(e) => panic!("Hub 起不来：{e}"),
                }
            };
            last = wait_new(&c, last).await;
        }
        let last = last.unwrap();
        // 现在才开始读：一直读到最后那段会话的 Up
        let mut tags = Vec::new();
        loop {
            let e = tokio::time::timeout(Duration::from_secs(10), s.events.recv()).await.expect("等最后那段会话的 Up").unwrap();
            match e {
                ClientEvent::Welcome(w) => tags.push(('W', w.session)),
                ClientEvent::Conn(Event::Up { session, .. }) => {
                    tags.push(('U', session));
                    if session == last {
                        break;
                    }
                }
                ClientEvent::Conn(Event::Down { session, .. }) => tags.push(('D', session)),
                _ => {}
            }
        }
        let ups: Vec<u64> = tags.iter().filter(|t| t.0 == 'U').map(|t| t.1).collect();
        assert_eq!(ups.len(), 3, "三段会话的 Up 都要送到：{tags:?}");
        let at = |k: char, s: u64| tags.iter().position(|t| *t == (k, s));
        for (i, &s) in ups.iter().enumerate() {
            let w = at('W', s).unwrap_or_else(|| panic!("welcome({s}) 丢了：{tags:?}"));
            let u = at('U', s).unwrap();
            assert!(w < u, "welcome 要在它的 Up 前面：{tags:?}");
            if let Some(&next) = ups.get(i + 1) {
                let d = at('D', s).unwrap_or_else(|| panic!("Down({s}) 丢了：{tags:?}"));
                assert!(u < d && d < at('U', next).unwrap(), "Up({s}) < Down({s}) < Up({next})：{tags:?}");
            }
        }
        assert!(c.stats().event_drops > 0, "队列确实满过（丢了普通事件）");
        c.close().await.unwrap();
        hub.stop().await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    })
    .await
    .expect("full_event_queue_keeps_lifecycle_events 超时");
}

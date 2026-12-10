//! 变异检查时存活下来的那几处变异的回归用例。每个用例的注释写它钉住的行为，有的另外写了它防的变异改了什么
//! （改成那样时这个用例会挂）。

use super::*;

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// 「换到更好的」要新路由比当前低 20% **且**至少低 10ms。每个条件单独满足都不够：低 22.5% 但只低 9ms
/// （变异检查：去掉 10ms 那一条就会切）；低 15ms 但只低 15%（门槛放到 10% 就会切）。
/// `send_route_prefers_pipe_and_needs_20pct_and_10ms` 的反例 40 → 35ms 两个条件都不满足，单独改哪一条它都照过。
#[tokio::test(start_paused = true)]
async fn better_needs_both_20pct_and_10ms() {
    // 边界：正好低 20% 不够（严格小于），正好低 10ms 够
    assert!(!better(ms(80), ms(100)));
    assert!(better(ms(30), ms(40)));
    for (cur, new, want, what) in
        [(40, 31, false, "低 22.5%、只低 9ms"), (100, 85, false, "低 15ms、只低 15%"), (100, 79, true, "低 21%、21ms")]
    {
        let mut d = Duo::new();
        d.run(Duration::from_secs(1), ms(100)).await;
        let relay = d.r[0].0;
        let q = d.add_route(RouteKind::Relay);
        let rq = d.r[q].0;
        set_idle(&mut d.a, relay, ms(cur));
        set_idle(&mut d.a, rq, ms(new));
        tokio::time::advance(Duration::from_secs(6)).await;
        d.a.poll_timers(Instant::now());
        assert_eq!(d.a.send_route() == Some(rq), want, "{cur}ms → {new}ms（{what}）");
    }
}

/// SESS 头里的 `ack`、ACK 帧的上界是「发出过的最大序号」（`max_written`），不是「分到过的最大序号」（`next_seq`）。
/// 分到了 `seq`、还没写到任何路由上的帧，对方不可能收到过；确认它 = 路由级违规，BYE `proto` 关这条路由，本端不能
/// 因此把它从重传缓冲里放掉（放掉就丢了）。现有的 `ack_beyond_max_sent_is_route_proto_only` 只造了 `max_written + 1`，
/// 那时 `next_seq == max_written`，两种上界分不出来。两个检查点（SESS、ACK）各跑一遍。
#[tokio::test(start_paused = true)]
async fn ack_of_assigned_but_unwritten_seq_is_route_proto() {
    for sess in [false, true] {
        let mut d = Duo::new();
        let ch = d.open("rpc");
        d.tick(ms(150)).await;
        // 分到 seq、不让写协程取：`next_seq` 比 `max_written` 大
        assert_eq!(write_some(&mut d.a, ch, b"not written yet"), 15);
        let (max, next, acked) = (d.a.max_written(), d.a.next_seq, d.a.acked());
        assert!(next > max && acked == max, "next {next}, max {max}, acked {acked}");
        let id = d.r[0].0;
        let f = if sess {
            // 重复帧（seq ≤ recv）：上界先查，查过了才轮到它
            RouteFrame::Sess { seq: d.a.recv(), ack: next, frame: sf::encode(FrameKind::Data, ch, b"x") }
        } else {
            RouteFrame::Ack { ack: next }
        };
        assert_eq!(d.a.on_frame(id, f, Instant::now()), ReadOut::Stop, "sess={sess}");
        assert_eq!(d.a.acked(), acked, "sess={sess}: 没写出的帧不算被确认");
        assert_eq!(d.a.retx.back().map(|e| e.seq), Some(next), "sess={sess}: 还在重传缓冲里");
        assert_eq!(d.a.live_routes(), 0, "sess={sess}: 这条路由关了");
        assert!(ended(&d.a).is_none() && d.a.recovery.is_some(), "sess={sess}: 会话照常，进恢复窗口");
        let bye = Duo::drain(&mut d.a, id);
        assert_eq!(rf::decode(bye.last().unwrap().clone()).unwrap(), RouteFrame::Bye { reason: Bytes::from_static(b"proto") });
    }
}

/// 写协程取走了、还没真正写完的 PING（`ping_written` 还没来，`sent` 是 `None`）的 PONG 不算进展（PONG 的 id 得是本端
/// 在这条路由上**发过**的）。对方不可能回一个还没写出去的 PING；算了就能让一条写不出东西的路由一直不判死。写完以后同一个
/// id 的 PONG 才算（对照，免得用例因为别的原因不算进展而空过）。
#[tokio::test(start_paused = true)]
async fn pong_for_ping_not_yet_written_is_not_progress() {
    let (mut c, id) = solo(Role::Initiator);
    tokio::time::advance(Duration::from_secs(16)).await;
    c.poll_timers(Instant::now());
    assert!(c.route(id).unwrap().ping_queued, "周期 PING 排上了");
    let WriteOut::Frame { ping: Some(p), .. } = c.writer_next(id, Instant::now(), 0) else { panic!("写协程取到 PING") };
    let before = c.route(id).unwrap().t_progress;
    tokio::time::advance(Duration::from_secs(1)).await;
    c.on_frame(id, RouteFrame::Pong { id: p, ts_ms: 0 }, Instant::now());
    assert_eq!(c.route(id).unwrap().t_progress, before, "还没写完的 PING 的 PONG：不算进展");
    c.ping_written(id, p, Instant::now());
    tokio::time::advance(Duration::from_secs(1)).await;
    c.on_frame(id, RouteFrame::Pong { id: p, ts_ms: 0 }, Instant::now());
    assert_eq!(c.route(id).unwrap().t_progress, Instant::now(), "写完了：算进展");
}

/// 小帧队列里的 ACK 只留一条、位置不变。写协程来取之前，「32 帧没确认就立即发」触发了好几次，也只写一个 ACK
/// （值在写出时现填最新的 `recv`）。
#[tokio::test(start_paused = true)]
async fn ack_in_small_queue_is_not_duplicated() {
    let (mut c, id) = solo(Role::Responder);
    for seq in 1..=40 {
        assert_eq!(inject(&mut c, id, seq, FrameKind::Ctrl, 0, br#"{"t":"netchg"}"#), ReadOut::Continue);
    }
    let acks: Vec<RouteFrame> =
        Duo::drain(&mut c, id).into_iter().map(|p| rf::decode(p).unwrap()).filter(|f| matches!(f, RouteFrame::Ack { .. })).collect();
    assert_eq!(acks, vec![RouteFrame::Ack { ack: 40 }], "第 32 到第 40 帧各触发一次立即发：只写一个、带最新的 recv");
}

/// 本端是路由响应方时（确认之后才挂上，对方已经在这条路由上证明过自己），挂上就退出恢复窗口，报
/// `Recovered`，不等对方在这条路由上的第一个消息。
#[tokio::test(start_paused = true)]
async fn route_responder_attach_leaves_recovery_at_once() {
    let mut d = Duo::new();
    let (_, rb) = d.r[0];
    d.b.route_failed(rb, "cut", Instant::now());
    assert!(d.b.recovery.is_some(), "唯一的路由断了：进恢复窗口");
    d.b.effects.clear();
    d.b.attach_route(RouteKind::Relay, closer(), false, d.a.recv(), Instant::now());
    assert!(d.b.recovery.is_none(), "挂上就退出恢复窗口");
    assert!(d.b.effects.iter().any(|e| matches!(e, Effect::Recovered)), "{:?}", d.b.effects);
}

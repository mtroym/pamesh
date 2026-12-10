//! 规范写明的几处会话层口径的回归用例：代码早已这样实现，这里把规范写明的口径
//! 钉住，免得以后改代码时悄悄换了口径。两个 `Core` 直接对接，时间用 tokio 的暂停时钟。

use super::*;
use crate::consts::MAX_JSON_BLOB;
use crate::wire::sess::valid_json_blob;

/// 抽 `id` 这条路由的写协程，直到它取走 `seq` 这个会话帧为止。之后不调任何「写完了」的回调：这一帧正卡在写里。
fn take_until(c: &mut Core, id: RouteId, seq: u64) {
    for _ in 0..64 {
        match c.writer_next(id, Instant::now(), 0) {
            WriteOut::Frame { pt, .. } => {
                if let Ok(RouteFrame::Sess { seq: s, .. }) = rf::decode(pt)
                    && s == seq
                {
                    return;
                }
            }
            other => panic!("写协程没取到 seq {seq}：{other:?}"),
        }
    }
    panic!("写协程取了 64 帧还没取到 seq {seq}");
}

fn outcome(rx: &mut oneshot::Receiver<OpenOutcome>, case: &str) -> OpenOutcome {
    match rx.try_recv() {
        Ok(o) => o,
        Err(e) => panic!("{case}: Dial 没拿到结果：{e:?}"),
    }
}

fn bye(reason: &'static [u8]) -> RouteFrame {
    RouteFrame::Bye { reason: Bytes::from_static(reason) }
}

// ═════════════ 自动重试第 3 种的「写到」= 写协程取走 ═════════════

/// 写协程从重传缓冲取走一帧 OPEN 就算写到（`max_written` 在取帧时推进），之后会话因为不是
/// 路由的原因结束（本端判违规、在另一条路由上读到 BYE `newinc`），或者这一帧写失败、会话后来结束，Dial 都报「通道被
/// RESET」、不自动重试；还没被取走的下一帧 OPEN 才算没写到、可以重试。
#[tokio::test(start_paused = true)]
async fn open_taken_by_writer_counts_as_written() {
    // 1. 本端判违规：正在写的那一帧算写到（Reset），排在它后面、还没被取走的算没写到（Unsent）
    let mut d = Duo::new();
    let (ch1, mut rx1) = open_now(&mut d.a);
    let (ch2, mut rx2) = open_now(&mut d.a);
    let (s1, s2) = (d.a.chans[&ch1].open_seq, d.a.chans[&ch2].open_seq);
    assert!(s1 < s2 && s1 > d.a.max_written(), "两个 OPEN 都进了重传缓冲、都还没被取走");
    let send = d.a.send_route().expect("send route");
    take_until(&mut d.a, send, s1);
    assert_eq!(d.a.max_written(), s1, "取走就算写到，不等写成功");
    d.a.violation("test".into(), Instant::now());
    let proto = ChannelReset::Local(LocalReason::Proto);
    assert!(matches!(outcome(&mut rx1, "violation"), OpenOutcome::Reset(r) if r == proto), "正在写的那一帧不重试");
    assert!(matches!(outcome(&mut rx2, "violation"), OpenOutcome::Unsent(r) if r == proto), "还没取走的照旧重试");

    // 2. 发送路由的写协程正卡在 OPEN 上，另一条路由读到对方新实例的 BYE `newinc`（最初报出问题的场景）
    let mut d = Duo::new();
    d.add_route(RouteKind::Relay);
    d.settle();
    let (ch, mut rx) = open_now(&mut d.a);
    let seq = d.a.chans[&ch].open_seq;
    let send = d.a.send_route().expect("send route");
    let other = d.r.iter().map(|r| r.0).find(|id| *id != send).expect("另一条路由");
    take_until(&mut d.a, send, seq);
    assert_eq!(d.a.on_frame(other, bye(b"newinc"), Instant::now()), ReadOut::Stop);
    assert_eq!(ended(&d.a), Some(EndKind::PeerNewInc));
    let want = ChannelReset::Local(LocalReason::PeerNewInc);
    assert!(matches!(outcome(&mut rx, "newinc"), OpenOutcome::Reset(r) if r == want));

    // 3. 取走以后写失败（承载出错），会话进恢复窗口、到点结束：写失败也算写到
    let mut d = Duo::new();
    let (ch, mut rx) = open_now(&mut d.a);
    let seq = d.a.chans[&ch].open_seq;
    let send = d.a.send_route().expect("send route");
    take_until(&mut d.a, send, seq);
    d.a.route_failed(send, "transport error", Instant::now());
    assert!(d.a.recovery.is_some(), "确认过的会话：路由全断进恢复窗口");
    tokio::time::advance(Timing::default().recover_initiator + Duration::from_secs(1)).await;
    d.a.poll_timers(Instant::now());
    assert_eq!(ended(&d.a), Some(EndKind::Lost));
    let want = ChannelReset::Local(LocalReason::Lost);
    assert!(matches!(outcome(&mut rx, "write failed"), OpenOutcome::Reset(r) if r == want));
}

// ═════════════ 结束中又因别的事结束时的本地原因 ═════════════

/// a 有一个「OPEN 已发」的通道（OPEN 被写协程取走了、对方没收到），然后 a 进入结束中（测试钩子 `end_session`）。
fn closing_with_open_sent() -> (Duo, oneshot::Receiver<OpenOutcome>) {
    let mut d = Duo::new();
    let (ch, rx) = open_now(&mut d.a);
    let send = d.a.send_route().expect("send route");
    let _ = Duo::drain(&mut d.a, send);
    assert!(d.a.chans[&ch].open_seq <= d.a.max_written(), "OPEN 写出去了（没喂给 b）");
    d.a.begin_end("idle", Instant::now());
    assert!(d.a.is_closing());
    assert_eq!(d.a.chans[&ch].state, ChanState::OpenSent, "「OPEN 已发」进入结束中时留着等回应");
    (d, rx)
}

/// 会话在结束中又因为别的事结束（收到 BYE `lost` / `revoked` / `newinc`、判违规），「OPEN
/// 已发」的通道报那件事的本地原因（对方 BYE 说的是 `peer_revoked` / `peer_newinc`）；因为结束中本身走完而结束
/// （结束中路由全断、对方收尾的 BYE `close` 关了最后一条路由）的报 `closing`。名册冻结、吊销、对方换实例号、关掉本地身份
/// 这几件事走节点的真实路径，在 `node::tests_node_core::closing_session_ended_by_node_paths_reports_that_reason`；结束中
/// 超时报 `closing` 由 `unanswered_open_in_closing_times_out_after_30s` 钉着。全都不自动重试（OPEN 写出去过）。
#[tokio::test(start_paused = true)]
async fn closing_session_ended_by_other_event_reports_that_reason() {
    let cases: [(&str, EndKind, LocalReason); 6] = [
        ("bye lost", EndKind::Lost, LocalReason::Lost),
        ("bye revoked", EndKind::PeerRevoked, LocalReason::PeerRevoked),
        ("bye newinc", EndKind::PeerNewInc, LocalReason::PeerNewInc),
        ("violation", EndKind::Proto("test".into()), LocalReason::Proto),
        ("last route dead", EndKind::Normal, LocalReason::Closing),
        ("bye close", EndKind::Normal, LocalReason::Closing),
    ];
    for (case, kind, want) in cases {
        let (mut d, mut rx) = closing_with_open_sent();
        let ra = d.r[0].0;
        let now = Instant::now();
        match case {
            "bye lost" => assert_eq!(d.a.on_frame(ra, bye(b"lost"), now), ReadOut::Stop),
            "bye revoked" => assert_eq!(d.a.on_frame(ra, bye(b"revoked"), now), ReadOut::Stop),
            "bye newinc" => assert_eq!(d.a.on_frame(ra, bye(b"newinc"), now), ReadOut::Stop),
            "violation" => d.a.violation("test".into(), now),
            "last route dead" => d.a.route_failed(ra, "cut", now),
            "bye close" => assert_eq!(d.a.on_frame(ra, bye(b"close"), now), ReadOut::Stop),
            _ => unreachable!("{case}"),
        }
        assert_eq!(ended(&d.a), Some(kind), "{case}");
        match outcome(&mut rx, case) {
            OpenOutcome::Reset(r) => assert_eq!(r, ChannelReset::Local(want), "{case}"),
            other => panic!("{case}: OPEN 写出去过，应报 Reset、不重试：{other:?}"),
        }
    }
}

// ═════════════ 对方 BYE 说的吊销、换实例号，本地原因和本端看到的分开 ═════════════

/// a 有两条路由；在 `ra` 上收到对方的 BYE `reason`。返回（结束原因，通道的本地原因，另一条路由上 a 发的 BYE）。
fn peer_bye(reason: &'static [u8]) -> (Option<EndKind>, Option<ChannelReset>, Vec<RouteFrame>) {
    let mut d = Duo::new();
    d.add_route(RouteKind::Relay);
    d.settle();
    let ch = d.open("rpc");
    let (ra, other) = (d.r[0].0, d.r[1].0);
    assert_eq!(d.a.on_frame(ra, bye(reason), Instant::now()), ReadOut::Stop);
    let mut sent = vec![];
    while let WriteOut::Frame { pt, .. } = d.a.writer_next(other, Instant::now(), 0) {
        sent.extend(rf::decode(pt));
    }
    (ended(&d.a), d.a.chan_reset_reason(ch), sent.into_iter().filter(|f| matches!(f, RouteFrame::Bye { .. })).collect())
}

/// 收到对方的 BYE `revoked` / `newinc`，通道交给上层的本地原因是 `peer_revoked` /
/// `peer_newinc`，和本端名册看到的吊销（`revoked`）、本端看到对方换实例号（`replaced`）分开；线上不变：其余路由照样
/// 发 BYE `revoked` / `newinc`。新建的会话在被确认之前收到的也一样（作废）。
#[tokio::test(start_paused = true)]
async fn peer_bye_revoked_and_newinc_are_reported_as_peer_said() {
    let (kind, reset, sent) = peer_bye(b"revoked");
    assert_eq!(kind, Some(EndKind::PeerRevoked));
    assert_eq!(reset, Some(ChannelReset::Local(LocalReason::PeerRevoked)));
    assert_eq!(sent, vec![bye(b"revoked")], "线上照旧");
    let (kind, reset, sent) = peer_bye(b"newinc");
    assert_eq!(kind, Some(EndKind::PeerNewInc));
    assert_eq!(reset, Some(ChannelReset::Local(LocalReason::PeerNewInc)));
    assert_eq!(sent, vec![bye(b"newinc")], "线上照旧");
    assert_eq!(EndKind::Revoked.reset_reason(), LocalReason::Revoked, "本端名册看到的不变");
    assert_eq!(EndKind::NewInc.reset_reason(), LocalReason::Replaced, "本端看到对方换实例号不变");
    // 新建的会话在被确认之前收到：作废，本地原因同样按「对方说的」
    for (reason, want) in [(&b"revoked"[..], LocalReason::PeerRevoked), (b"newinc", LocalReason::PeerNewInc)] {
        let (mut c, id) = solo(Role::Initiator);
        c.confirmed = false;
        let (_ch, mut rx) = open_now(&mut c);
        assert_eq!(c.on_frame(id, RouteFrame::Bye { reason: Bytes::copy_from_slice(reason) }, Instant::now()), ReadOut::Stop);
        assert!(matches!(ended(&c), Some(EndKind::Void(VoidBy::Bye(_)))));
        assert!(matches!(rx.try_recv(), Ok(OpenOutcome::Unsent(r)) if r == ChannelReset::Local(want)), "{want:?}");
    }
}

/// 会话在结束中、OPEN 还没被写协程取走时收到 BYE `revoked`：没写到，自动重试（`Unsent`），本地原因是
/// `peer_revoked`（不是 `revoked`：对方的说法和本端名册看到的吊销分开）。
#[tokio::test(start_paused = true)]
async fn closing_session_bye_revoked_before_open_taken_is_unsent() {
    let mut d = Duo::new();
    let (ch, mut rx) = open_now(&mut d.a);
    assert!(d.a.chans[&ch].open_seq > d.a.max_written(), "OPEN 还在重传缓冲里、没被取走");
    d.a.begin_end("idle", Instant::now());
    assert!(d.a.is_closing());
    let ra = d.r[0].0;
    assert_eq!(d.a.on_frame(ra, bye(b"revoked"), Instant::now()), ReadOut::Stop);
    assert_eq!(ended(&d.a), Some(EndKind::PeerRevoked));
    match outcome(&mut rx, "bye revoked") {
        OpenOutcome::Unsent(r) => assert_eq!(r, ChannelReset::Local(LocalReason::PeerRevoked)),
        other => panic!("没写到的 OPEN 应报 Unsent：{other:?}"),
    }
}

// ═════════════ 交付 OPEN 的第 6 项「不算这一个」、合法 JSON 的口径 ═════════════

/// 「对方开的、没结束的通道已经 64 个」不算正在交付的这一个：第 64 个放行，第 65 个回 REJECT `limit`。
#[tokio::test(start_paused = true)]
async fn peer_channel_limit_does_not_count_the_one_being_delivered() {
    let mut d = Duo::new();
    let max = Limits::default().channels_open;
    assert_eq!(max, 64);
    for i in 0..max {
        let ch = d.open("rpc");
        assert_eq!(ch, 2 * i as u32 + 1, "第 {} 个放行", i + 1);
    }
    assert_eq!(d.b.open_channels(), max);
    let seq = d.a.max_written() + 1;
    inject(&mut d.b, d.r[0].1, seq, FrameKind::Open, 2 * max as u32 + 1, &open_frame("rpc"));
    assert!(ended(&d.b).is_none(), "回 limit，不是违规");
    let rejects: Vec<_> = d.b.retx.iter().filter(|e| e.kind == FrameKind::Reject).map(|e| e.frame.slice(5..)).collect();
    assert_eq!(rejects, vec![Bytes::from_static(b"limit")], "第 65 个回 limit");
}

fn nested(depth: usize) -> String {
    format!("{}{}", "[".repeat(depth), "]".repeat(depth))
}

/// OPEN 参数、ACCEPT 结果的「合法 JSON」= 整体是 UTF-8，并且
/// `serde_json::from_slice::<serde::de::IgnoredAny>` 接受。钉住 `docs/specs/link-protocol.md` §3.1 写明的几条后果：重复的键不算错；嵌套没有
/// 层数上限（`IgnoredAny` 走 serde_json 的 `ignore_value`，不递归，`serde_json::Value` 的 128 层上限管不到这里），
/// 只受 8192 字节限制；正好一个值，前后可以有空白。
#[test]
fn json_blob_rule_is_ignored_any() {
    assert!(valid_json_blob(b""), "空 = 没有");
    assert!(valid_json_blob(br#"{"a":1,"a":2}"#), "重复的键不算错");
    for depth in [127, 128, 129, 1000] {
        assert!(valid_json_blob(nested(depth).as_bytes()), "嵌套 {depth} 层");
    }
    let widest = nested(MAX_JSON_BLOB / 2);
    assert_eq!(widest.len(), MAX_JSON_BLOB);
    assert!(valid_json_blob(widest.as_bytes()), "8192 字节放得下的最深嵌套也算合法");
    assert!(valid_json_blob(b" \n{\"k\":[true,null,-1.5e3]}\t "), "前后可以有空白");
    assert!(valid_json_blob(br#""\ud800""#), "`\\u` 转义不查代理项是否成对");
    for bad in [&b"{} x"[..], b"1 2", b"{\"a\":1,}", b"[1", b"nan", b"'a'", b"\"\xff\""] {
        assert!(!valid_json_blob(bad), "{}", String::from_utf8_lossy(bad));
    }
}

/// 同上，两端口径一致：对方 OPEN 的参数、本端 `accept` 的结果、对方 ACCEPT 的结果都走同一个判断，重复的键、
/// 超过 128 层的嵌套三处都放行（本端 Dial 的参数在 `node/dial.rs` 用的也是 `valid_json_blob`）。
#[tokio::test(start_paused = true)]
async fn json_blob_rule_is_the_same_at_both_ends() {
    let blob = format!(r#"{{"k":1,"k":{}}}"#, nested(200));
    let mut d = Duo::new();
    let (ch, mut rx) = match d.a.poll_open(&mut cx(), "rpc", blob.as_bytes()) {
        Poll::Ready(Ok(v)) => v,
        other => panic!("open: {other:?}"),
    };
    d.settle();
    let params: Vec<Bytes> =
        d.b.effects.drain(..).filter_map(|e| if let Effect::Incoming { params, .. } = e { Some(params) } else { None }).collect();
    assert_eq!(params, vec![Bytes::from(blob.clone())], "对方 OPEN 的参数放行（没回 REJECT `bad`）");
    assert!(matches!(acc(&mut d.b, ch, blob.as_bytes()), Poll::Ready(Ok(()))), "本端 accept 的结果放行");
    d.settle();
    match outcome(&mut rx, "accept") {
        OpenOutcome::Accepted(r) => assert_eq!(r, Bytes::from(blob)),
        other => panic!("对方 ACCEPT 的结果应放行（不 RESET `bad`）：{other:?}"),
    }
}

//! 会话状态机的单测：两个 `Core` 直接对接（不经过承载和 Noise），时间用 tokio 的暂停时钟，确定、快。
//! 测会话层的机制和资源上限；三种承载上的同一套会话测试在 `crate::tests` 里。

use super::chan::{ChanState, OpenOutcome};
use super::select::better;
use super::*;
use crate::transport::{RawCloser, TransportCloser};
use crate::types::{Fpr, Kind};
use crate::wire::route::{self as rf, RouteFrame};
use std::task::{Context, Poll, Waker};
use tokio::sync::oneshot;

/// 变异检查时存活的那几处的回归用例。
mod gaps;
/// `LinkEvent`、`WriteOut` 的 Debug 不打出 `cand` 的 `pk`。
mod redact;
/// 路由的会话层用例（睡眠、存活和换路由、路由记账）。
mod routes;
/// 规范写明的几处会话层口径的回归用例。
mod spec_sync;

struct Nop;
impl RawCloser for Nop {
    fn close(&self) {}
}

fn closer() -> Arc<TransportCloser> {
    TransportCloser::new(Box::new(Nop))
}

fn cx() -> Context<'static> {
    Context::from_waker(Waker::noop())
}

/// 接受（预留总是成功）。
fn acc(c: &mut Core, ch: u32, result: &[u8]) -> Poll<Result<(), AcceptErr>> {
    c.poll_accept(&mut cx(), ch, result, &mut || true)
}

fn loc(r: LocalReason) -> Option<ChannelReset> {
    Some(ChannelReset::Local(r))
}

fn peer_reason(r: &str) -> Option<ChannelReset> {
    Some(ChannelReset::Peer(r.into()))
}

fn member(cid: &str, b: u8) -> LinkPeer {
    LinkPeer { cid: cid.into(), fpr: Fpr([b; 32]), kind: Kind::Node, kex_pub: [b; 32] }
}

fn core(role: Role, t: &Arc<Timing>, l: &Arc<Limits>) -> Core {
    let (peer, me) = if role == Role::Initiator { (member("b", 2), "a") } else { (member("a", 1), "b") };
    Core::new(CoreInit {
        sess: SessId([7; 16]),
        role,
        peer,
        local_cid: me.into(),
        my_inc: Inc([1; 16]),
        peer_inc: Inc([2; 16]),
        timing: t.clone(),
        limits: l.clone(),
        off_ms: 0,
        now: Instant::now(),
    })
}

/// 两个会话（a 是主控方，b 是响应方），中间是若干条「路由」：每条路由每个方向按顺序投递（承载可靠有序），
/// 可以单独黑洞某个方向。
struct Duo {
    a: Core,
    b: Core,
    r: Vec<(RouteId, RouteId)>,
    drop_ab: Vec<bool>,
    drop_ba: Vec<bool>,
    /// 每条路由上 a → b 写出过的明文（看确认走哪条路由）。
    log_ab: Vec<Vec<RouteFrame>>,
    log_ba: Vec<Vec<RouteFrame>>,
}

impl Duo {
    fn new() -> Duo {
        Self::with(Timing::default(), Limits::default())
    }

    fn with(t: Timing, l: Limits) -> Duo {
        let (t, l) = (Arc::new(t), Arc::new(l));
        let mut d = Duo {
            a: core(Role::Initiator, &t, &l),
            b: core(Role::Responder, &t, &l),
            r: vec![],
            drop_ab: vec![],
            drop_ba: vec![],
            log_ab: vec![],
            log_ba: vec![],
        };
        d.add_route(RouteKind::Relay);
        d.settle();
        d
    }

    /// a 是路由发起方。
    fn add_route(&mut self, kind: RouteKind) -> usize {
        let now = Instant::now();
        let (ra, _) = self.a.attach_route(kind, closer(), true, self.b.recv(), now);
        let (rb, _) = self.b.attach_route(kind, closer(), false, self.a.recv(), now);
        self.r.push((ra, rb));
        self.drop_ab.push(false);
        self.drop_ba.push(false);
        self.log_ab.push(vec![]);
        self.log_ba.push(vec![]);
        self.r.len() - 1
    }

    fn drain(c: &mut Core, id: RouteId) -> Vec<Bytes> {
        let mut v = vec![];
        while let WriteOut::Frame { pt, ping, .. } = c.writer_next(id, Instant::now(), 0) {
            if let Some(p) = ping {
                c.ping_written(id, p, Instant::now());
            }
            v.push(pt);
        }
        v
    }

    fn feed(c: &mut Core, id: RouteId, pts: &[Bytes]) {
        for pt in pts {
            if c.on_frame(id, rf::decode(pt.clone()).unwrap(), Instant::now()) == ReadOut::Stop {
                break;
            }
        }
    }

    /// 两个方向都抽干，直到没有新帧。返回一共走了几帧。
    fn settle(&mut self) -> usize {
        let mut total = 0;
        for _ in 0..100_000 {
            let mut n = 0;
            for i in 0..self.r.len() {
                let (ra, rb) = self.r[i];
                let ab = Self::drain(&mut self.a, ra);
                n += ab.len();
                self.log_ab[i].extend(ab.iter().map(|p| rf::decode(p.clone()).unwrap()));
                if !self.drop_ab[i] {
                    Self::feed(&mut self.b, rb, &ab);
                }
                let ba = Self::drain(&mut self.b, rb);
                n += ba.len();
                self.log_ba[i].extend(ba.iter().map(|p| rf::decode(p.clone()).unwrap()));
                if !self.drop_ba[i] {
                    Self::feed(&mut self.a, ra, &ba);
                }
            }
            total += n;
            if n == 0 {
                break;
            }
        }
        total
    }

    /// 推进时间、跑两边的计时，再抽干。
    async fn tick(&mut self, d: Duration) {
        tokio::time::advance(d).await;
        let now = Instant::now();
        self.a.poll_timers(now);
        self.b.poll_timers(now);
        self.settle();
    }

    /// 慢慢推进 `total`，每步 `step`。
    async fn run(&mut self, total: Duration, step: Duration) {
        let mut t = Duration::ZERO;
        while t < total {
            self.tick(step).await;
            t += step;
        }
    }

    /// a 开一个通道，b 接受。返回通道号。
    fn open(&mut self, svc: &str) -> u32 {
        let (ch, mut rx) = match self.a.poll_open(&mut cx(), svc, b"") {
            Poll::Ready(Ok(v)) => v,
            other => panic!("open: {other:?}"),
        };
        self.settle();
        let chs = accept_incoming(&mut self.b);
        assert_eq!(chs, vec![ch]);
        self.settle();
        assert!(matches!(rx.try_recv(), Ok(OpenOutcome::Accepted(_))));
        ch
    }
}

fn accept_incoming(c: &mut Core) -> Vec<u32> {
    let chs: Vec<u32> = c.effects.drain(..).filter_map(|e| if let Effect::Incoming { ch, .. } = e { Some(ch) } else { None }).collect();
    for ch in &chs {
        assert!(matches!(acc(c, *ch, b""), Poll::Ready(Ok(()))));
    }
    chs
}

fn write_some(c: &mut Core, ch: u32, data: &[u8]) -> usize {
    let mut off = 0;
    while off < data.len() {
        match c.poll_write(&mut cx(), ch, &data[off..]) {
            Poll::Ready(Ok(n)) => off += n,
            _ => break,
        }
    }
    off
}

fn read_all(c: &mut Core, ch: u32) -> Vec<u8> {
    let mut out = vec![];
    let mut buf = vec![0u8; 70_000];
    while let Poll::Ready(Ok(n)) = c.poll_read(&mut cx(), ch, &mut buf) {
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    out
}

fn ended(c: &Core) -> Option<EndKind> {
    c.ended_kind.clone()
}

/// 让发送路由的 B（最近 1 秒被确认的计量）看起来很大，DATA 照 32 KiB 一帧分（低速分帧按 `max(4 KiB, B ÷ 4)`）。
/// 只管到时间往前走之前：B 只算最近 1 秒。按 32 KiB 一帧数额度的用例用它。
fn fast_frames(c: &mut Core) {
    let now = Instant::now();
    let id = c.send_route().expect("send route");
    c.route_mut(id).unwrap().b_add(now, 4 * MAX_DATA as u64);
}

/// 把一条路由的 `rtt_idle` 设成 `v`（只留这一个空载样本）。
fn set_idle(c: &mut Core, id: RouteId, v: Duration) {
    c.route_mut(id).unwrap().idle_samples = VecDeque::from([v]);
}

/// 主控方的直连当作已经验证过：不测验证的用例用。
fn verified(c: &mut Core) {
    for r in &mut c.routes {
        r.verify = Verify::Done;
    }
}

/// 单个会话加一条路由，测试直接往里塞对方的帧。
fn solo(role: Role) -> (Core, RouteId) {
    let (t, l) = (Arc::new(Timing::default()), Arc::new(Limits::default()));
    let mut c = core(role, &t, &l);
    let (id, _) = c.attach_route(RouteKind::Relay, closer(), role == Role::Initiator, 0, Instant::now());
    // 让主控方算「被确认过」：对方的 PONG 之类
    c.on_frame(id, RouteFrame::Ping { id: 1, ts_ms: 0 }, Instant::now());
    while let WriteOut::Frame { .. } = c.writer_next(id, Instant::now(), 0) {}
    (c, id)
}

fn inject(c: &mut Core, id: RouteId, seq: u64, kind: FrameKind, ch: u32, content: &[u8]) -> ReadOut {
    c.on_frame(id, RouteFrame::Sess { seq, ack: 0, frame: sf::encode(kind, ch, content) }, Instant::now())
}

fn open_frame(svc: &str) -> Vec<u8> {
    let mut v = vec![svc.len() as u8];
    v.extend_from_slice(svc.as_bytes());
    v
}

// ═════════════ 序号、确认、重传、重排 ═════════════

#[tokio::test(start_paused = true)]
async fn data_roundtrip_both_ways() {
    let mut d = Duo::new();
    let ch = d.open("rpc");
    assert_eq!(ch, 1, "主控方的通道号从 1 起");
    assert_eq!(write_some(&mut d.a, ch, b"hello"), 5);
    d.settle();
    assert_eq!(read_all(&mut d.b, ch), b"hello");
    assert_eq!(write_some(&mut d.b, ch, b"world"), 5);
    d.settle();
    assert_eq!(read_all(&mut d.a, ch), b"world");
    d.tick(Duration::from_millis(150)).await;
    assert_eq!(d.a.acked(), d.a.max_written());
    assert_eq!(d.b.acked(), d.b.max_written());
    assert_eq!(d.a.retx_usage(), (0, 0));
}

#[tokio::test(start_paused = true)]
async fn reorder_and_duplicates_deliver_in_order_once() {
    let (mut c, id) = solo(Role::Responder);
    inject(&mut c, id, 1, FrameKind::Open, 1, &open_frame("rpc"));
    let chs = accept_incoming(&mut c);
    assert_eq!(chs, vec![1]);
    // 重排缓冲里已有的 seq 又来一次：丢掉，不重复计量
    assert_eq!(inject(&mut c, id, 5, FrameKind::Data, 1, b"3"), ReadOut::Continue);
    assert_eq!(inject(&mut c, id, 5, FrameKind::Data, 1, b"3"), ReadOut::Continue);
    assert_eq!(c.reorder_usage(), METER_MIN);
    // seq 2..=11：DATA "0".."9"，乱序、重复投递
    let order = [5u64, 3, 2, 2, 11, 4, 3, 10, 6, 9, 8, 7, 5, 11];
    for s in order {
        let b = [b'0' + (s - 2) as u8];
        assert_eq!(inject(&mut c, id, s, FrameKind::Data, 1, &b), ReadOut::Continue);
    }
    assert_eq!(c.recv(), 11);
    assert_eq!(c.reorder_usage(), 0);
    assert_eq!(read_all(&mut c, 1), b"0123456789");
}

#[tokio::test(start_paused = true)]
async fn reorder_limit_uses_64_byte_floor() {
    // 跳过 recv+1，塞 1 字节的 DATA：每帧按 64 字节计，4 MiB + 64 KiB 正好 66560 帧，再多一帧就违规
    let (mut c, id) = solo(Role::Responder);
    let fit = REORDER_MAX / METER_MIN;
    assert_eq!(fit, 66560);
    for i in 0..fit as u64 {
        assert_eq!(inject(&mut c, id, 3 + i, FrameKind::Data, 1, b"x"), ReadOut::Continue, "第 {i} 帧");
    }
    assert_eq!(c.reorder_usage(), REORDER_MAX);
    assert!(ended(&c).is_none());
    assert_eq!(inject(&mut c, id, 3 + fit as u64, FrameKind::Data, 1, b"x"), ReadOut::Stop);
    assert!(matches!(ended(&c), Some(EndKind::Proto(_))));
}

#[tokio::test(start_paused = true)]
async fn arrival_checks_reject_before_reorder() {
    // 0 字节的 DATA、长度不对的 CREDIT、通道 0 上的 DATA：到达时就判违规，不进重排缓冲
    for (kind, ch, content) in [
        (FrameKind::Data, 1u32, &b""[..]),
        (FrameKind::Credit, 1, &[0, 0, 1][..]),
        (FrameKind::Credit, 1, &[0, 0, 0, 0][..]),
        (FrameKind::Data, 0, &b"x"[..]),
        (FrameKind::End, 3, &b""[..]),
        (FrameKind::Ctrl, 0, &b""[..]),
    ] {
        let (mut c, id) = solo(Role::Responder);
        assert_eq!(inject(&mut c, id, 9, kind, ch, content), ReadOut::Stop, "{kind:?}");
        assert_eq!(c.reorder_usage(), 0);
        assert!(matches!(ended(&c), Some(EndKind::Proto(_))), "{kind:?}");
    }
    // 未知种类
    let (mut c, id) = solo(Role::Responder);
    let f = Bytes::from_static(&[0x0a, 0, 0, 0, 1, 1]);
    assert_eq!(c.on_frame(id, RouteFrame::Sess { seq: 5, ack: 0, frame: f }, Instant::now()), ReadOut::Stop);
    assert!(matches!(ended(&c), Some(EndKind::Proto(_))));
}

#[tokio::test(start_paused = true)]
async fn ack_beyond_max_sent_is_route_proto_only() {
    let mut d = Duo::new();
    let id = d.r[0].0;
    // ACK 大于本端发出过的最大序号：BYE proto 关这条路由，会话照常
    let max = d.a.max_written();
    assert_eq!(d.a.on_frame(id, RouteFrame::Ack { ack: max + 1 }, Instant::now()), ReadOut::Stop);
    assert!(ended(&d.a).is_none());
    assert_eq!(d.a.live_routes(), 0);
    let bye = Duo::drain(&mut d.a, id);
    assert_eq!(rf::decode(bye.last().unwrap().clone()).unwrap(), RouteFrame::Bye { reason: Bytes::from_static(b"proto") });
    // 会话进恢复窗口，不是结束
    assert!(d.a.recovery.is_some());
}

#[tokio::test(start_paused = true)]
async fn acks_are_per_route_and_duplicates_are_acked() {
    let mut d = Duo::new();
    let r2 = d.add_route(RouteKind::Quic);
    d.settle();
    let ch = d.open("rpc");
    let (_, rb2) = d.r[r2];
    // a 经路由 0 发的帧，确认发在路由 0 上（确认按路由走）
    for l in d.log_ba.iter_mut() {
        l.clear();
    }
    write_some(&mut d.a, ch, b"abc");
    d.settle();
    d.tick(Duration::from_millis(120)).await;
    let acks_on = |l: &Vec<RouteFrame>| l.iter().filter(|f| matches!(f, RouteFrame::Ack { .. })).count();
    assert!(acks_on(&d.log_ba[0]) >= 1, "b 在路由 0 上回确认");
    assert_eq!(acks_on(&d.log_ba[r2]), 0, "路由 1 上没收到 SESS，不欠确认");
    // 把 a 已经发过、b 已经收过的帧在路由 1 上重放：全是重复帧，b 也要在路由 1 上回确认（100ms 内）
    let dup: Vec<RouteFrame> = d.log_ab[0].iter().filter(|f| matches!(f, RouteFrame::Sess { .. })).cloned().collect();
    assert!(!dup.is_empty());
    let recv_before = d.b.recv();
    for f in dup.iter().cycle().take(dup.len() * 3) {
        assert_eq!(d.b.on_frame(rb2, f.clone(), Instant::now()), ReadOut::Continue);
    }
    assert_eq!(d.b.recv(), recv_before, "重复帧不交付");
    assert_eq!(read_all(&mut d.b, ch), b"abc");
    d.tick(Duration::from_millis(120)).await;
    let n = acks_on(&d.log_ba[r2]);
    assert_eq!(n, 1, "重复帧也回确认，每条路由每 100ms 最多一个");
}

#[tokio::test(start_paused = true)]
async fn immediate_ack_after_32_frames() {
    let mut d = Duo::new();
    let ch = d.open("rpc");
    d.tick(Duration::from_millis(150)).await;
    for l in d.log_ba.iter_mut() {
        l.clear();
    }
    // 32 帧没确认就立即回（不等 100ms）
    for _ in 0..32 {
        write_some(&mut d.a, ch, b"x");
    }
    d.settle();
    let acks = d.log_ba[0].iter().filter(|f| matches!(f, RouteFrame::Ack { .. })).count();
    assert_eq!(acks, 1);
    assert_eq!(d.a.acked(), d.a.max_written());
}

#[tokio::test(start_paused = true)]
async fn inflight_capped_at_w_plus_one_frame_and_small_frames_still_flow() {
    // 在途上限：在途量（重传缓冲里 seq 小于游标的帧，按计量）`< W` 才写下一帧
    let mut d = Duo::new();
    let ch = d.open("rpc");
    d.tick(Duration::from_millis(150)).await;
    let ra = d.r[0].0;
    // b → a 的确认回不来：a 写出去的都没被确认
    d.drop_ba[0] = true;
    write_some(&mut d.a, ch, &vec![3u8; 200 * 1024]);
    d.log_ab[0].clear();
    d.settle();
    let sess_meter = |l: &Vec<RouteFrame>| -> usize {
        l.iter().filter_map(|f| if let RouteFrame::Sess { frame, .. } = f { Some(sf::meter(frame.len())) } else { None }).sum()
    };
    let frame = sf::meter(SFRAME_HDR + MAX_DATA);
    let wire = sess_meter(&d.log_ab[0]);
    // W 按会话最近 4 秒的送达量：这里只送达过 OPEN，是下限 16 KiB
    let w = d.a.inflight_w(Instant::now());
    assert_eq!(w, 16 * 1024);
    assert!(wire >= w, "写到 W 才停：{wire}");
    assert!(wire < w + frame, "最多超出一帧：{wire}");
    // 被 W 挡住时小帧照写
    d.a.on_frame(ra, RouteFrame::Ping { id: 99, ts_ms: 0 }, Instant::now());
    let out = Duo::drain(&mut d.a, ra);
    assert!(out.iter().any(|p| matches!(rf::decode(p.clone()).unwrap(), RouteFrame::Pong { id: 99, .. })));
    assert!(out.iter().all(|p| !matches!(rf::decode(p.clone()).unwrap(), RouteFrame::Sess { .. })));
    // 1 字节的帧按 64 计量：正好 1024 帧到 W
    let mut d = Duo::new();
    let ch = d.open("rpc");
    d.tick(Duration::from_millis(150)).await;
    d.drop_ba[0] = true;
    for _ in 0..1500 {
        assert!(matches!(d.a.poll_write(&mut cx(), ch, b"x"), Poll::Ready(Ok(1))));
    }
    d.log_ab[0].clear();
    d.settle();
    let n = d.log_ab[0].iter().filter(|f| matches!(f, RouteFrame::Sess { .. })).count();
    assert_eq!(n, d.a.inflight_w(Instant::now()) / METER_MIN);
}

#[tokio::test(start_paused = true)]
async fn inflight_w_follows_session_delivery_and_survives_route_switch() {
    // W = clamp(会话最近 4 秒的送达量, 16 KiB, 64 KiB)，按会话记，换发送路由不回到下限
    let mut d = Duo::new();
    let ch = d.open("rpc");
    d.tick(Duration::from_millis(150)).await;
    assert_eq!(d.a.inflight_w(Instant::now()), 16 * 1024, "刚开始：下限");
    // 一路确认着送 200 KiB：W 小于 64 KiB 时对方等 100ms 才回确认，一窗一窗地涨；最近 4 秒的送达量超过 64 KiB
    // 以后到上限
    write_some(&mut d.a, ch, &vec![5u8; 200 * 1024]);
    let mut ws = vec![];
    let mut got = 0;
    for _ in 0..20 {
        d.settle();
        ws.push(d.a.inflight_w(Instant::now()));
        got += read_all(&mut d.b, ch).len();
        if got == 200 * 1024 && d.a.acked() == d.a.max_written() {
            break;
        }
        d.tick(Duration::from_millis(150)).await;
    }
    assert_eq!((got, d.a.acked()), (200 * 1024, d.a.max_written()), "W {ws:?}");
    assert_eq!(ws[0], 16 * 1024);
    assert!(ws.windows(2).all(|p| p[1] >= p[0]) && ws[1] > ws[0], "一窗一窗地涨：{ws:?}");
    assert_eq!(d.a.inflight_w(Instant::now()), INFLIGHT_W);
    // 换到新路由（旧的关掉）：W 照用
    let r2 = d.add_route(RouteKind::Quic);
    d.a.close_route(d.r[0].0, None, Instant::now());
    d.settle();
    assert_eq!(d.a.send_route(), Some(d.r[r2].0));
    d.drop_ab[r2] = true;
    write_some(&mut d.a, ch, &vec![6u8; 200 * 1024]);
    d.settle();
    let written: usize =
        d.log_ab[r2].iter().filter_map(|f| if let RouteFrame::Sess { frame, .. } = f { Some(sf::meter(frame.len())) } else { None }).sum();
    assert!(written >= INFLIGHT_W, "新路由按会话的 W（64 KiB）写：{written}");
    // 空闲 4 秒以上：回到下限
    d.tick(Duration::from_millis(4600)).await;
    assert_eq!(d.a.inflight_w(Instant::now()), 16 * 1024);
}

#[tokio::test(start_paused = true)]
async fn ack_from_another_route_reopens_the_window() {
    // 确认让在途量变小（不管确认是从哪条路由来的），就接着写
    let mut d = Duo::new();
    let r2 = d.add_route(RouteKind::Quic);
    d.settle();
    let ch = d.open("rpc");
    d.tick(Duration::from_millis(150)).await;
    assert_eq!(d.a.send_route(), Some(d.r[0].0));
    d.drop_ba[0] = true;
    write_some(&mut d.a, ch, &vec![1u8; 200 * 1024]);
    d.settle();
    let top = d.a.max_written();
    assert!(d.a.acked() < top);
    // 把路由 0 上的一帧在路由 1 上重放：重复帧，b 在路由 1 上回确认（100ms 内）
    let dup = d.log_ab[0].iter().rev().find(|f| matches!(f, RouteFrame::Sess { .. })).cloned().unwrap();
    d.b.on_frame(d.r[r2].1, dup, Instant::now());
    d.tick(Duration::from_millis(120)).await;
    assert_eq!(d.a.acked(), top, "确认从路由 1 回来");
    assert!(d.a.max_written() > top, "路由 0 接着写");
}

#[tokio::test(start_paused = true)]
async fn switching_route_resends_from_oldest_unacked_within_w() {
    let mut d = Duo::new();
    // 测的是换路由以后从哪一帧重发，和 W 取多少无关：W 固定在上限 64 KiB（改成自适应之前的默认；W 随会话送达量变、换路由照用
    // 见 `inflight_w_follows_session_delivery_and_survives_route_switch`）
    d.a.pin_w_max();
    d.b.pin_w_max();
    let ch = d.open("rpc");
    d.tick(Duration::from_millis(150)).await;
    // 路由 0 的 a → b 方向黑洞：写进去的都没确认
    d.drop_ab[0] = true;
    let data = vec![7u8; 200 * 1024];
    assert_eq!(write_some(&mut d.a, ch, &data), data.len());
    d.settle();
    assert!(d.a.max_written() > d.a.acked());
    // 挂一条新路由，再把旧路由关掉：发送路由换过去，游标从最早没确认的帧开始，在途量不超过 W 加一帧
    let r2 = d.add_route(RouteKind::Quic);
    d.drop_ab[r2] = true;
    d.a.close_route(d.r[0].0, None, Instant::now());
    d.settle();
    let written: usize =
        d.log_ab[r2].iter().filter_map(|f| if let RouteFrame::Sess { frame, .. } = f { Some(sf::meter(frame.len())) } else { None }).sum();
    assert!(written >= INFLIGHT_W && written < INFLIGHT_W + sf::meter(SFRAME_HDR + MAX_DATA), "{written}");
    let first_seq = d.log_ab[r2].iter().find_map(|f| if let RouteFrame::Sess { seq, .. } = f { Some(*seq) } else { None });
    assert_eq!(first_seq, Some(d.a.acked() + 1), "从最早没确认的帧开始重发");
    // 放开：对方收到就回确认，之后照常写完
    d.drop_ab[r2] = false;
    let pending: Vec<RouteFrame> = d.log_ab[r2].clone();
    for f in pending {
        d.b.on_frame(d.r[r2].1, f, Instant::now());
    }
    d.settle();
    d.tick(Duration::from_millis(150)).await;
    d.tick(Duration::from_millis(150)).await;
    assert_eq!(d.a.acked(), d.a.max_written());
    assert_eq!(read_all(&mut d.b, ch), data);
}

#[tokio::test(start_paused = true)]
async fn cursor_skips_frames_acked_while_resending() {
    // 取下一帧之前先把游标推到 max(游标, 已确认 + 1)，对方已经有的帧不再写
    let mut d = Duo::new();
    let r2 = d.add_route(RouteKind::Quic);
    d.settle();
    let ch = d.open("rpc");
    d.tick(Duration::from_millis(150)).await;
    let (ra2, rb2) = d.r[r2];
    // b → a 在路由 0 上回不来：路由 0 写到 W 停下，这些帧 b 都收到了
    d.drop_ba[0] = true;
    write_some(&mut d.a, ch, &vec![1u8; 4 * 32 * 1024]);
    d.settle();
    let acked = d.a.acked();
    let top = d.a.max_written();
    assert!(top >= acked + 2);
    assert_eq!(d.b.recv(), top);
    // 换到路由 1：从 acked + 1 开始重发。只取第一帧交给 b（重复帧）
    d.a.close_route(d.r[0].0, None, Instant::now());
    let first = loop {
        match d.a.writer_next(ra2, Instant::now(), 0) {
            WriteOut::Frame { pt, .. } => {
                if let Ok(f @ RouteFrame::Sess { .. }) = rf::decode(pt) {
                    break f;
                }
            }
            other => panic!("{other:?}"),
        }
    };
    assert!(matches!(first, RouteFrame::Sess { seq, .. } if seq == acked + 1));
    d.b.on_frame(rb2, first, Instant::now());
    tokio::time::advance(Duration::from_millis(110)).await;
    d.b.poll_timers(Instant::now());
    let back: Vec<Bytes> =
        Duo::drain(&mut d.b, rb2).into_iter().filter(|p| matches!(rf::decode(p.clone()), Ok(RouteFrame::Ack { .. }))).collect();
    assert_eq!(back.len(), 1, "重复帧也回确认");
    Duo::feed(&mut d.a, ra2, &back);
    assert_eq!(d.a.acked(), top);
    // 游标跳过 acked + 2 ..= top：接下来写的是 top + 1
    let next: Vec<u64> = Duo::drain(&mut d.a, ra2)
        .iter()
        .filter_map(|p| if let Ok(RouteFrame::Sess { seq, .. }) = rf::decode(p.clone()) { Some(seq) } else { None })
        .collect();
    assert_eq!(next.first(), Some(&(top + 1)));
}

// ═════════════ 资源：重传缓冲的额度 ═════════════

#[tokio::test(start_paused = true)]
async fn retx_normal_quota_exactly_4mib_blocks_then_frees() {
    let mut d = Duo::new();
    // 和 W 无关：W 固定在上限 64 KiB（改成自适应之前的默认），一窗写完、不等 100ms 的延迟确认
    d.a.pin_w_max();
    d.b.pin_w_max();
    let mut chs = vec![];
    for _ in 0..16 {
        chs.push(d.open("rpc"));
    }
    d.tick(Duration::from_millis(150)).await;
    assert_eq!(d.a.retx_usage().0, 0);
    // 每帧 32763 字节内容 + 5 字节头 = 32768（计量），128 帧正好 4 MiB；每个通道 8 帧 = 262104 字节 < 256 KiB 窗口。
    // 中间不抽写协程，帧都留在重传缓冲里
    fast_frames(&mut d.a);
    let chunk = vec![9u8; 32763];
    for &ch in &chs {
        for _ in 0..8 {
            assert!(matches!(d.a.poll_write(&mut cx(), ch, &chunk), Poll::Ready(Ok(32763))));
        }
    }
    assert_eq!(d.a.retx_usage().0, RETX_NORMAL);
    // 压线之后，再小的 DATA 也要等（Pending，不报错）；OPEN 也等，而且没占号
    assert!(d.a.poll_write(&mut cx(), chs[0], b"x").is_pending());
    assert!(d.a.poll_open(&mut cx(), "rpc", b"").is_pending());
    assert!(d.a.poll_open(&mut cx(), "rpc", b"").is_pending());
    // 控制帧不受普通额度影响：CLOSE 照样进控制额度
    d.a.shutdown(chs[1]).unwrap();
    assert!(d.a.retx_usage().1 > 0);
    d.settle();
    d.tick(Duration::from_millis(150)).await;
    assert_eq!(d.a.retx_usage().0, 0);
    assert!(matches!(d.a.poll_write(&mut cx(), chs[2], b"x"), Poll::Ready(Ok(1))));
    // 等过额度的 OPEN 拿到的是下一个号，没跳号
    match d.a.poll_open(&mut cx(), "rpc", b"") {
        Poll::Ready(Ok((ch, _))) => assert_eq!(ch, 33),
        other => panic!("{other:?}"),
    }
    d.settle();
    assert!(ended(&d.b).is_none());
}

#[tokio::test(start_paused = true)]
async fn session_reject_goes_to_pending_and_never_blocks_delivery() {
    // 会话层回的 REJECT 走待发区和控制额度；普通额度压满时交付照常、ACK 照常处理
    let mut d = Duo::new();
    let mut chs = vec![];
    for _ in 0..16 {
        chs.push(d.open("rpc"));
    }
    d.tick(Duration::from_millis(150)).await;
    // b 的普通额度写满（b → a 黑洞：b 的帧都没被确认）
    d.drop_ba[0] = true;
    fast_frames(&mut d.b);
    let chunk = vec![9u8; 32763];
    for &ch in &chs {
        for _ in 0..8 {
            let _ = d.b.poll_write(&mut cx(), ch, &chunk);
        }
    }
    d.settle();
    assert_eq!(d.b.retx_usage().0, RETX_NORMAL);
    let rb = d.r[0].1;
    // a 连着发 16 个服务名不合规的 OPEN：b 交付时都回 REJECT nosvc，进控制额度，交付不卡
    let mut ch = 33u32;
    for seq in d.a.max_written() + 1..=d.a.max_written() + 16 {
        let r =
            d.b.on_frame(rb, RouteFrame::Sess { seq, ack: 0, frame: sf::encode(FrameKind::Open, ch, &open_frame("RPC")) }, Instant::now());
        assert_eq!(r, ReadOut::Continue, "交付循环没有卡住");
        ch += 2;
    }
    assert!(ended(&d.b).is_none());
    let rejects = d.b.retx.iter().filter(|e| e.kind == FrameKind::Reject).count();
    assert_eq!(rejects, 16);
    assert!(d.b.retx.iter().filter(|e| e.kind == FrameKind::Reject).all(|e| e.control));
    // 之后的确认照常处理，额度照常释放
    let max = d.b.max_written();
    assert_eq!(d.b.on_frame(rb, RouteFrame::Ack { ack: max }, Instant::now()), ReadOut::Continue);
    assert_eq!(d.b.acked(), max);
    assert!(d.b.retx_usage().0 < RETX_NORMAL);
}

#[tokio::test(start_paused = true)]
async fn reject_waits_in_pending_when_control_quota_full() {
    // 控制额度满时回的 REJECT 在待发区等、不丢
    let mut d = Duo::new();
    d.tick(Duration::from_millis(150)).await;
    // b 的控制额度占满（不抽写协程，帧都留在重传缓冲里），压到放不下一个 REJECT
    let big = Bytes::from(format!("{{\"t\":\"x\",\"p\":\"{}\"}}", "y".repeat(8150)));
    for _ in 0..8 {
        assert!(d.b.send_ctrl(big.clone()));
    }
    while d.b.retx_usage().1 + METER_MIN <= RETX_CTRL {
        assert!(d.b.send_ctrl(Bytes::from_static(b"{\"t\":\"x\"}")));
    }
    let before = d.b.pending_len();
    // a 开一个 b 没注册的服务：交付时会话层回 REJECT nosvc（交付检查：服务没注册）
    d.b.svc_known = Some(Arc::new(|s: &str, _: &[u8]| s != "nope"));
    let (_, mut rx) = match d.a.poll_open(&mut cx(), "nope", b"") {
        Poll::Ready(Ok(v)) => v,
        other => panic!("{other:?}"),
    };
    let (ra, rb) = d.r[0];
    let out = Duo::drain(&mut d.a, ra);
    Duo::feed(&mut d.b, rb, &out);
    assert!(ended(&d.b).is_none());
    assert_eq!(d.b.pending_len(), before + 1, "REJECT 进了待发区");
    assert!(!d.b.retx.iter().any(|e| e.kind == FrameKind::Reject));
    // 确认回来、控制额度空出来，REJECT 发出去，a 那边的 Dial 拿到 nosvc
    d.settle();
    d.tick(Duration::from_millis(150)).await;
    d.tick(Duration::from_millis(150)).await;
    assert!(matches!(rx.try_recv(), Ok(OpenOutcome::Rejected { reason: r, .. }) if r == "nosvc"));
    assert_eq!(d.b.pending_len(), 0);
}

// ═════════════ 通道 ═════════════

#[tokio::test(start_paused = true)]
async fn channel_ids_odd_even_and_plus_two() {
    let mut d = Duo::new();
    assert_eq!(d.open("rpc"), 1);
    assert_eq!(d.open("rpc"), 3);
    let (ch, _) = match d.b.poll_open(&mut cx(), "rpc", b"") {
        Poll::Ready(Ok(v)) => v,
        _ => panic!(),
    };
    assert_eq!(ch, 2, "响应方从 2 起");
    d.settle();
    assert_eq!(accept_incoming(&mut d.a), vec![2]);
}

#[tokio::test(start_paused = true)]
async fn open_numbering_violations() {
    // 跳号、本端的奇偶：违规
    for ch in [3u32, 2, 5] {
        let (mut c, id) = solo(Role::Responder);
        assert_eq!(inject(&mut c, id, 1, FrameKind::Open, ch, &open_frame("rpc")), ReadOut::Stop, "OPEN {ch}");
        assert!(matches!(ended(&c), Some(EndKind::Proto(_))));
    }
    // 正好是对方的下一个号：开
    let (mut c, id) = solo(Role::Responder);
    assert_eq!(inject(&mut c, id, 1, FrameKind::Open, 1, &open_frame("rpc")), ReadOut::Continue);
    assert_eq!(inject(&mut c, id, 2, FrameKind::Open, 3, &open_frame("rpc")), ReadOut::Continue);
    assert!(ended(&c).is_none());
}

#[tokio::test(start_paused = true)]
async fn frames_on_ended_and_never_opened_channels() {
    let (mut c, id) = solo(Role::Responder);
    inject(&mut c, id, 1, FrameKind::Open, 1, &open_frame("rpc"));
    accept_incoming(&mut c);
    inject(&mut c, id, 2, FrameKind::Reset, 1, b"bye");
    // 已经结束的号上的帧：丢掉，不算违规
    assert_eq!(inject(&mut c, id, 3, FrameKind::Data, 1, b"late"), ReadOut::Continue);
    assert!(ended(&c).is_none());
    // 从没开过的号（不小于下一个号）：违规
    assert_eq!(inject(&mut c, id, 4, FrameKind::Data, 5, b"x"), ReadOut::Stop);
    assert!(matches!(ended(&c), Some(EndKind::Proto(_))));
    // 本端奇偶、从没开过的号上的帧：违规
    let (mut c, id) = solo(Role::Responder);
    assert_eq!(inject(&mut c, id, 1, FrameKind::Credit, 2, &1u32.to_be_bytes()), ReadOut::Stop);
}

#[tokio::test(start_paused = true)]
async fn state_machine_violations() {
    // ACCEPT 之前到的 DATA / CREDIT / CLOSE：违规
    for kind in [FrameKind::Data, FrameKind::Credit, FrameKind::Close] {
        let mut d = Duo::new();
        let (ch, _) = match d.a.poll_open(&mut cx(), "rpc", b"") {
            Poll::Ready(Ok(v)) => v,
            _ => panic!(),
        };
        let content: &[u8] = if kind == FrameKind::Credit { &[0, 0, 0, 1] } else { b"x" };
        let r = inject(&mut d.a, d.r[0].0, d.b.max_written() + 1, kind, ch, content);
        assert_eq!(r, ReadOut::Stop, "{kind:?}");
        assert!(matches!(ended(&d.a), Some(EndKind::Proto(_))));
    }
    // 对方在自己已经 CLOSE 的方向上又发 DATA / CLOSE：违规
    for kind in [FrameKind::Data, FrameKind::Close] {
        let mut d = Duo::new();
        let ch = d.open("rpc");
        d.b.shutdown(ch).unwrap();
        d.settle();
        let r = inject(&mut d.a, d.r[0].0, d.b.max_written() + 1, kind, ch, b"x");
        assert_eq!(r, ReadOut::Stop, "{kind:?}");
    }
    // 本端已经 CLOSE 了写方向，之后到的 CREDIT 忽略
    let mut d = Duo::new();
    let ch = d.open("rpc");
    d.a.shutdown(ch).unwrap();
    d.settle();
    let r = inject(&mut d.a, d.r[0].0, d.b.max_written() + 1, FrameKind::Credit, ch, &1u32.to_be_bytes());
    assert_eq!(r, ReadOut::Continue);
    assert!(ended(&d.a).is_none());
}

#[tokio::test(start_paused = true)]
async fn half_close_both_ways_ends_channel() {
    let mut d = Duo::new();
    let ch = d.open("rpc");
    write_some(&mut d.a, ch, b"last");
    d.a.shutdown(ch).unwrap();
    d.settle();
    assert_eq!(read_all(&mut d.b, ch), b"last");
    // b 读到 EOF
    assert!(matches!(d.b.poll_read(&mut cx(), ch, &mut [0u8; 8]), Poll::Ready(Ok(0))));
    assert_eq!(d.a.open_channels(), 1);
    d.b.shutdown(ch).unwrap();
    d.settle();
    assert_eq!(d.a.open_channels(), 0);
    assert_eq!(d.b.open_channels(), 0);
    assert_eq!(d.a.chan_reset_reason(ch), None);
}

#[tokio::test(start_paused = true)]
async fn reader_reset_stops_writer() {
    let mut d = Duo::new();
    let ch = d.open("rpc");
    d.b.handle_dropped(ch);
    d.settle();
    assert!(matches!(d.a.poll_write(&mut cx(), ch, b"x"), Poll::Ready(Err(_))));
    assert_eq!(d.a.open_channels(), 0);
}

#[tokio::test(start_paused = true)]
async fn opens_waiting_is_openers_duty() {
    // 等回应的 OPEN 最多 16 个，是开通道一方的义务
    let mut d = Duo::new();
    let mut rxs = vec![];
    for _ in 0..16 {
        match d.a.poll_open(&mut cx(), "rpc", b"") {
            Poll::Ready(Ok(v)) => rxs.push(v),
            other => panic!("{other:?}"),
        }
    }
    // 第 17 个 Dial 等名额，不发 OPEN、不占号
    assert!(d.a.poll_open(&mut cx(), "rpc", b"").is_pending());
    d.settle();
    let incoming: Vec<u32> =
        d.b.effects.drain(..).filter_map(|e| if let Effect::Incoming { ch, .. } = e { Some(ch) } else { None }).collect();
    assert_eq!(incoming.len(), 16);
    // b 回一个 ACCEPT：名额空出来，新的 OPEN 拿到第 17 个号
    assert!(matches!(acc(&mut d.b, incoming[0], b""), Poll::Ready(Ok(()))));
    d.settle();
    match d.a.poll_open(&mut cx(), "rpc", b"") {
        Poll::Ready(Ok((ch, _))) => assert_eq!(ch, 33),
        other => panic!("{other:?}"),
    }
    d.settle();
    assert!(ended(&d.b).is_none(), "诚实的一方不会被判违规");
    // 处理函数回 REJECT 也算回了
    d.b.effects.clear();
    d.b.reject(incoming[1], "denied").unwrap();
    d.settle();
    assert!(matches!(d.a.poll_open(&mut cx(), "rpc", b""), Poll::Ready(Ok((35, _)))));
    d.settle();
    assert!(ended(&d.b).is_none());
}

#[tokio::test(start_paused = true)]
async fn seventeenth_waiting_open_is_violation() {
    let (mut c, id) = solo(Role::Responder);
    let mut ch = 1;
    for seq in 1..=16u64 {
        assert_eq!(inject(&mut c, id, seq, FrameKind::Open, ch, &open_frame("rpc")), ReadOut::Continue);
        ch += 2;
    }
    assert!(ended(&c).is_none());
    assert_eq!(inject(&mut c, id, 17, FrameKind::Open, ch, &open_frame("rpc")), ReadOut::Stop);
    assert!(matches!(ended(&c), Some(EndKind::Proto(_))));
    // 回过的、被对方 RESET 的不算：回掉一个、对方 RESET 一个，再来两个照样收
    let (mut c, id) = solo(Role::Responder);
    let mut ch = 1;
    for seq in 1..=16u64 {
        inject(&mut c, id, seq, FrameKind::Open, ch, &open_frame("rpc"));
        ch += 2;
    }
    c.reject(1, "denied").unwrap();
    inject(&mut c, id, 17, FrameKind::Reset, 3, b"");
    assert_eq!(inject(&mut c, id, 18, FrameKind::Open, ch, &open_frame("rpc")), ReadOut::Continue);
    assert_eq!(inject(&mut c, id, 19, FrameKind::Open, ch + 2, &open_frame("rpc")), ReadOut::Continue);
    assert!(ended(&c).is_none());
    // 会话层自己回掉的（服务名不合规）不占名额
    let (mut c, id) = solo(Role::Responder);
    for i in 0..40u64 {
        assert_eq!(inject(&mut c, id, i + 1, FrameKind::Open, 1 + 2 * i as u32, &open_frame("RPC")), ReadOut::Continue);
    }
    assert!(ended(&c).is_none());
}

#[tokio::test(start_paused = true)]
async fn local_reset_still_pending_counts_as_waiting_and_open() {
    // 本端的 RESET 分到 seq 之前，通道照样算「没结束」，它的 OPEN 照样算「等回应」
    let mut d = Duo::new();
    d.tick(Duration::from_millis(150)).await;
    let mut chs = vec![];
    for _ in 0..16 {
        match d.a.poll_open(&mut cx(), "rpc", b"") {
            Poll::Ready(Ok((ch, _))) => chs.push(ch),
            other => panic!("{other:?}"),
        }
    }
    d.settle();
    // a 的控制额度占满（a → b 黑洞），再 RESET 一个还在等回应的通道：RESET 留在待发区
    d.drop_ab[0] = true;
    let big = Bytes::from(format!("{{\"t\":\"x\",\"p\":\"{}\"}}", "y".repeat(8150)));
    for _ in 0..8 {
        assert!(d.a.send_ctrl(big.clone()));
    }
    while d.a.retx_usage().1 + METER_MIN <= RETX_CTRL {
        assert!(d.a.send_ctrl(Bytes::from_static(b"{\"t\":\"x\"}")));
    }
    d.settle();
    d.a.handle_dropped(chs[0]);
    assert!(d.a.pending_len() >= 1);
    // 还算「等回应」：新的 Dial 等名额
    assert!(d.a.poll_open(&mut cx(), "rpc", b"").is_pending());
    // 放开：控制额度空出来，RESET 分到 seq，名额回来
    d.drop_ab[0] = false;
    let pend: Vec<RouteFrame> = d.log_ab[0].iter().filter(|f| matches!(f, RouteFrame::Sess { .. })).cloned().collect();
    for f in pend {
        d.b.on_frame(d.r[0].1, f, Instant::now());
    }
    d.settle();
    d.tick(Duration::from_millis(150)).await;
    assert_eq!(d.a.pending_len(), 0);
    assert!(matches!(d.a.poll_open(&mut cx(), "rpc", b""), Poll::Ready(Ok((33, _)))));
    d.settle();
    assert!(ended(&d.b).is_none());
    // 通道数（64，本地上限）同样算还在待发区的 RESET
    let lim = Limits { channels_open: 2, ..Limits::default() };
    let mut d = Duo::with(Timing::default(), lim);
    let c1 = d.open("rpc");
    let _c2 = d.open("rpc");
    assert!(matches!(d.a.poll_open(&mut cx(), "rpc", b""), Poll::Ready(Err(OpenErr::Limit))));
    d.drop_ab[0] = true;
    for _ in 0..8 {
        assert!(d.a.send_ctrl(big.clone()));
    }
    while d.a.retx_usage().1 + METER_MIN <= RETX_CTRL {
        assert!(d.a.send_ctrl(Bytes::from_static(b"{\"t\":\"x\"}")));
    }
    d.a.handle_dropped(c1);
    assert_eq!(d.a.open_channels(), 1);
    assert!(matches!(d.a.poll_open(&mut cx(), "rpc", b""), Poll::Ready(Err(OpenErr::Limit))), "RESET 还在待发区：照样算");
}

#[tokio::test(start_paused = true)]
async fn peer_over_channel_limit_gets_reject_limit() {
    let lim = Limits { channels_open: 2, ..Limits::default() };
    let mut d = Duo::with(Timing::default(), lim);
    d.open("rpc");
    d.open("rpc");
    // 对方超了（直接塞第 3 个 OPEN）：REJECT limit（走控制额度）
    let seq = d.a.max_written() + 1;
    inject(&mut d.b, d.r[0].1, seq, FrameKind::Open, 5, &open_frame("rpc"));
    assert!(ended(&d.b).is_none());
    let rejects: Vec<_> = d.b.retx.iter().filter(|e| e.kind == FrameKind::Reject).map(|e| e.frame.slice(5..)).collect();
    assert_eq!(rejects, vec![Bytes::from_static(b"limit")]);
}

#[tokio::test(start_paused = true)]
async fn open_unsent_when_session_dies_is_retryable() {
    // OPEN 进了重传缓冲、还没写到任何路由上会话就没了 → Unsent（Dial 重试一次）；
    // 写出去过的 → Reset（不重试）
    let mut d = Duo::new();
    d.a.route_failed(d.r[0].0, "cut", Instant::now());
    assert!(d.a.recovery.is_some());
    let (_, mut rx) = match d.a.poll_open(&mut cx(), "rpc", b"") {
        Poll::Ready(Ok(v)) => v,
        other => panic!("{other:?}"),
    };
    d.a.end(EndKind::Lost, Instant::now());
    assert!(matches!(rx.try_recv(), Ok(OpenOutcome::Unsent(r)) if r == ChannelReset::Local(LocalReason::Lost)));
    let mut d = Duo::new();
    let (_, mut rx) = match d.a.poll_open(&mut cx(), "rpc", b"") {
        Poll::Ready(Ok(v)) => v,
        other => panic!("{other:?}"),
    };
    let _ = Duo::drain(&mut d.a, d.r[0].0);
    d.a.end(EndKind::Lost, Instant::now());
    assert!(matches!(rx.try_recv(), Ok(OpenOutcome::Reset(r)) if r == ChannelReset::Local(LocalReason::Lost)));
}

#[tokio::test(start_paused = true)]
async fn credit_timing_and_window_violations() {
    let mut d = Duo::new();
    // 和 W 无关：W 固定在上限 64 KiB（改成自适应之前的默认），一窗写完、不等 100ms 的延迟确认
    d.a.pin_w_max();
    d.b.pin_w_max();
    let ch = d.open("rpc");
    d.tick(Duration::from_millis(150)).await;
    // 窗口用完就等
    let data = vec![1u8; 300 * 1024];
    let n = write_some(&mut d.a, ch, &data);
    assert_eq!(n as u64, CHAN_WINDOW);
    assert!(d.a.poll_write(&mut cx(), ch, b"x").is_pending());
    d.settle();
    // 读走 64 KiB：立即发 CREDIT
    let mut buf = vec![0u8; 64 * 1024];
    assert!(matches!(d.b.poll_read(&mut cx(), ch, &mut buf), Poll::Ready(Ok(65536))));
    d.settle();
    assert_eq!(write_some(&mut d.a, ch, &data), 65536);
    // 读 1 字节：250ms 后才发 CREDIT
    let mut one = [0u8; 1];
    assert!(matches!(d.b.poll_read(&mut cx(), ch, &mut one), Poll::Ready(Ok(1))));
    d.settle();
    assert!(d.a.poll_write(&mut cx(), ch, b"x").is_pending());
    d.tick(Duration::from_millis(200)).await;
    assert!(d.a.poll_write(&mut cx(), ch, b"x").is_pending());
    d.tick(Duration::from_millis(60)).await;
    assert!(matches!(d.a.poll_write(&mut cx(), ch, b"xx"), Poll::Ready(Ok(1))));
    // 超出窗口的 DATA：违规
    let (mut c, id) = solo(Role::Responder);
    inject(&mut c, id, 1, FrameKind::Open, 1, &open_frame("rpc"));
    accept_incoming(&mut c);
    let mut seq = 2;
    for _ in 0..8 {
        assert_eq!(inject(&mut c, id, seq, FrameKind::Data, 1, &vec![0u8; 32768]), ReadOut::Continue);
        seq += 1;
    }
    assert_eq!(inject(&mut c, id, seq, FrameKind::Data, 1, b"x"), ReadOut::Stop);
    assert!(matches!(ended(&c), Some(EndKind::Proto(_))));
    // 让窗口超过 256 KiB 的 CREDIT：违规
    let mut d = Duo::new();
    let ch = d.open("rpc");
    let r = inject(&mut d.a, d.r[0].0, d.b.max_written() + 1, FrameKind::Credit, ch, &1u32.to_be_bytes());
    assert_eq!(r, ReadOut::Stop);
    assert!(matches!(ended(&d.a), Some(EndKind::Proto(_))));
}

#[tokio::test(start_paused = true)]
async fn slow_reader_bounds_memory() {
    // 慢读者：发送方停在窗口，接收缓冲不超过 256 KiB，重传缓冲确认后清空
    let mut d = Duo::new();
    let ch = d.open("rpc");
    let data = vec![5u8; 1024 * 1024];
    let mut sent = 0;
    for _ in 0..50 {
        sent += write_some(&mut d.a, ch, &data[sent..]);
        d.tick(Duration::from_millis(150)).await;
    }
    assert_eq!(sent as u64, CHAN_WINDOW);
    assert_eq!(d.b.chans[&ch].buf.len() as u64, CHAN_WINDOW);
    assert_eq!(d.a.retx_usage().0, 0);
}

// ═════════════ 结束 ═════════════

#[tokio::test(start_paused = true)]
async fn end_handshake_then_bye_close_both_sides() {
    let mut d = Duo::new();
    let ch = d.open("rpc");
    d.a.begin_end("bye", Instant::now());
    assert!(d.a.is_closing());
    // 还没结束的通道在本地以 RESET closing 交给上层
    assert_eq!(d.a.chan_reset_reason(ch), loc(LocalReason::Closing));
    d.settle();
    d.tick(Duration::from_millis(150)).await;
    d.tick(Duration::from_millis(150)).await;
    assert_eq!(ended(&d.a), Some(EndKind::Normal));
    assert_eq!(ended(&d.b), Some(EndKind::Normal));
    // 每条路由最后是 BYE close，前面是带当前 recv 的 ACK
    let last_a = d.log_ab[0].last().unwrap();
    assert_eq!(last_a, &RouteFrame::Bye { reason: Bytes::from_static(b"close") });
    // 不进恢复窗口
    assert!(d.a.recovery.is_none() && d.b.recovery.is_none());
    assert!(!d.a.effects.iter().any(|e| matches!(e, Effect::Recovery)));
}

#[tokio::test(start_paused = true)]
async fn simultaneous_end() {
    let mut d = Duo::new();
    d.a.begin_end("x", Instant::now());
    d.b.begin_end("y", Instant::now());
    d.settle();
    d.tick(Duration::from_millis(150)).await;
    d.tick(Duration::from_millis(150)).await;
    assert_eq!(ended(&d.a), Some(EndKind::Normal));
    assert_eq!(ended(&d.b), Some(EndKind::Normal));
}

#[tokio::test(start_paused = true)]
async fn end_waits_5s_for_peer_end_then_finishes() {
    let mut d = Duo::new();
    // b 收到 END 会回 END；这里让 b 的 SESS 都丢掉、只留 ACK：a 的 END 被确认，却等不到 b 的 END
    d.a.begin_end("x", Instant::now());
    let (ra, rb) = d.r[0];
    let out = Duo::drain(&mut d.a, ra);
    Duo::feed(&mut d.b, rb, &out);
    tokio::time::advance(Duration::from_millis(120)).await;
    d.b.poll_timers(Instant::now());
    let back: Vec<Bytes> =
        Duo::drain(&mut d.b, rb).into_iter().filter(|p| matches!(rf::decode(p.clone()), Ok(RouteFrame::Ack { .. }))).collect();
    d.drop_ba[0] = true;
    Duo::feed(&mut d.a, ra, &back);
    assert!(d.a.is_closing());
    d.tick(Duration::from_secs(4)).await;
    assert!(d.a.is_closing(), "还没到 5 秒");
    d.tick(Duration::from_millis(1100)).await;
    assert_eq!(ended(&d.a), Some(EndKind::Normal));
}

#[tokio::test(start_paused = true)]
async fn end_gives_up_after_30s() {
    let mut d = Duo::new();
    d.drop_ab[0] = true;
    d.drop_ba[0] = true;
    d.a.begin_end("x", Instant::now());
    d.run(Duration::from_secs(29), Duration::from_secs(1)).await;
    assert!(d.a.is_closing());
    d.run(Duration::from_secs(2), Duration::from_secs(1)).await;
    assert_eq!(ended(&d.a), Some(EndKind::Normal));
}

#[tokio::test(start_paused = true)]
async fn closing_session_rejects_open_with_closing() {
    let mut d = Duo::new();
    d.b.begin_end("x", Instant::now());
    // b 在结束中：a 的 OPEN（a 还没看到 b 的 END）回 REJECT closing
    let (_, mut rx) = match d.a.poll_open(&mut cx(), "rpc", b"") {
        Poll::Ready(Ok(v)) => v,
        _ => panic!(),
    };
    let (ra, rb) = d.r[0];
    let out = Duo::drain(&mut d.a, ra);
    // 先把 a 的 OPEN 交给 b（b 先看到 OPEN 再发 END 也一样：b 已经在结束中）
    Duo::feed(&mut d.b, rb, &out);
    d.settle();
    // 结束流程第 3 步第 3 条：本端有「OPEN 已发」的通道就不收尾，一定等到这个 REJECT closing，而且交付时本端已经在
    // 结束中（先交付了 b 的 END）：自动重试（第 1 种）
    match rx.try_recv() {
        Ok(OpenOutcome::Rejected { reason, retry }) => {
            assert_eq!(reason, "closing");
            assert!(retry);
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn closing_with_all_routes_gone_ends_without_recovery() {
    let mut d = Duo::new();
    d.a.begin_end("x", Instant::now());
    d.a.route_failed(d.r[0].0, "cut", Instant::now());
    assert_eq!(ended(&d.a), Some(EndKind::Normal));
    assert!(d.a.recovery.is_none());
}

#[tokio::test(start_paused = true)]
async fn idle_end_after_10_minutes() {
    let mut d = Duo::new();
    let ch = d.open("rpc");
    d.run(Duration::from_secs(620), Duration::from_secs(10)).await;
    assert!(ended(&d.a).is_none(), "有打开的通道就不空闲");
    d.a.handle_dropped(ch);
    d.settle();
    d.run(Duration::from_secs(590), Duration::from_secs(10)).await;
    assert!(ended(&d.a).is_none());
    d.run(Duration::from_secs(20), Duration::from_secs(5)).await;
    assert_eq!(ended(&d.a), Some(EndKind::Normal));
}

// ═════════════ 违规的拆除、确认停滞、BYE ═════════════

#[tokio::test(start_paused = true)]
async fn violation_teardown_sends_bye_lost_on_every_route_and_resets_proto() {
    let mut d = Duo::new();
    let r2 = d.add_route(RouteKind::Quic);
    d.settle();
    let ch = d.open("rpc");
    inject(&mut d.b, d.r[0].1, d.a.max_written() + 1, FrameKind::Data, 0, b"x");
    assert!(matches!(ended(&d.b), Some(EndKind::Proto(_))));
    assert_eq!(d.b.chan_reset_reason(ch), loc(LocalReason::Proto));
    assert_eq!(d.b.retx_usage(), (0, 0));
    assert!(d.b.recovery.is_none());
    for i in [0, r2] {
        let out = Duo::drain(&mut d.b, d.r[i].1);
        assert_eq!(rf::decode(out.last().unwrap().clone()).unwrap(), RouteFrame::Bye { reason: Bytes::from_static(b"lost") });
        Duo::feed(&mut d.a, d.r[i].0, &out);
    }
    // 对方收到 BYE lost：直接结束、不来恢复
    assert_eq!(ended(&d.a), Some(EndKind::Lost));
    assert!(d.a.recovery.is_none());
    assert_eq!(d.a.chan_reset_reason(ch), loc(LocalReason::Lost));
}

#[tokio::test(start_paused = true)]
async fn bye_lost_on_one_route_closes_the_others() {
    // 收到 BYE lost / revoked，这个会话的所有路由都关
    // 其余路由发 BYE 再立即关——吊销发 revoked，换实例号发 newinc，其余发 lost；收到 revoked / newinc 通道的
    // 本地原因是 peer_revoked / peer_newinc
    for (reason, want, expect, reset) in [
        (&b"lost"[..], EndKind::Lost, "lost", LocalReason::Lost),
        (&b"revoked"[..], EndKind::PeerRevoked, "revoked", LocalReason::PeerRevoked),
        (&b"newinc"[..], EndKind::PeerNewInc, "newinc", LocalReason::PeerNewInc),
    ] {
        let mut d = Duo::new();
        let r2 = d.add_route(RouteKind::Quic);
        d.settle();
        let ch = d.open("rpc");
        d.a.on_frame(d.r[0].0, RouteFrame::Bye { reason: Bytes::copy_from_slice(reason) }, Instant::now());
        assert_eq!(ended(&d.a), Some(want.clone()));
        assert!(d.a.recovery.is_none());
        assert_eq!(d.a.chan_reset_reason(ch), loc(reset));
        let out = Duo::drain(&mut d.a, d.r[r2].0);
        let bye = rf::decode(out.last().unwrap().clone()).unwrap();
        assert_eq!(bye, RouteFrame::Bye { reason: Bytes::copy_from_slice(expect.as_bytes()) });
        // 收到 BYE 的那条路由不回 BYE
        assert!(Duo::drain(&mut d.a, d.r[0].0).is_empty());
        // 对方马上结束，不等 45 秒判死
        Duo::feed(&mut d.b, d.r[r2].1, &out);
        assert!(ended(&d.b).is_some());
    }
}

#[tokio::test(start_paused = true)]
async fn other_bye_reasons_only_close_the_route() {
    for reason in [&b"close"[..], b"dead", b"proto", b"replaced", b"roster", b"busy", b"", b"what"] {
        let mut d = Duo::new();
        d.a.on_frame(d.r[0].0, RouteFrame::Bye { reason: Bytes::copy_from_slice(reason) }, Instant::now());
        assert!(ended(&d.a).is_none(), "{:?}", String::from_utf8_lossy(reason));
        assert!(d.a.recovery.is_some(), "唯一的路由关了 → 恢复窗口");
    }
}

#[tokio::test(start_paused = true)]
async fn ack_stall_60s_is_violation() {
    let mut d = Duo::new();
    let ch = d.open("rpc");
    d.tick(Duration::from_millis(150)).await;
    // b 只回 PONG、永远不确认：a → b 的 SESS 黑洞，PING / PONG 照走
    write_some(&mut d.a, ch, b"x");
    let (ra, rb) = d.r[0];
    for _ in 0..61 {
        let out: Vec<Bytes> =
            Duo::drain(&mut d.a, ra).into_iter().filter(|p| !matches!(rf::decode(p.clone()), Ok(RouteFrame::Sess { .. }))).collect();
        Duo::feed(&mut d.b, rb, &out);
        let back: Vec<Bytes> = Duo::drain(&mut d.b, rb)
            .into_iter()
            .filter(|p| matches!(rf::decode(p.clone()), Ok(RouteFrame::Pong { .. } | RouteFrame::Ping { .. })))
            .collect();
        Duo::feed(&mut d.a, ra, &back);
        tokio::time::advance(Duration::from_secs(1)).await;
        d.a.poll_timers(Instant::now());
        d.b.poll_timers(Instant::now());
        if ended(&d.a).is_some() {
            break;
        }
    }
    assert!(matches!(ended(&d.a), Some(EndKind::Proto(r)) if r.contains("stall")));
}

// ═════════════ 路由：死亡、PING、选择、保留集合 ═════════════

#[tokio::test(start_paused = true)]
async fn route_dies_after_45s_without_progress_and_session_recovers_window() {
    let mut d = Duo::new();
    d.drop_ab[0] = true;
    d.drop_ba[0] = true;
    d.run(Duration::from_secs(44), Duration::from_secs(1)).await;
    assert_eq!(d.a.live_routes(), 1);
    d.run(Duration::from_secs(2), Duration::from_secs(1)).await;
    assert_eq!(d.a.live_routes(), 0);
    let bye = d.log_ab[0].last().unwrap();
    assert_eq!(bye, &RouteFrame::Bye { reason: Bytes::from_static(b"dead") });
    // 恢复窗口：主控方 60 秒、响应方 90 秒
    let ra = d.a.recovery.unwrap();
    let rb = d.b.recovery.unwrap();
    assert!(rb > ra);
    d.run(Duration::from_secs(61), Duration::from_secs(1)).await;
    assert_eq!(ended(&d.a), Some(EndKind::Lost));
    assert!(ended(&d.b).is_none());
    d.run(Duration::from_secs(30), Duration::from_secs(1)).await;
    assert_eq!(ended(&d.b), Some(EndKind::Lost));
}

#[tokio::test(start_paused = true)]
async fn one_way_cut_is_detected_within_45s() {
    // 只断 A→B：B 收不到 A 的 PING / SESS，A 也收不到 B 对它的反应 → 两端都 45 秒内判死
    let mut d = Duo::new();
    d.drop_ab[0] = true;
    d.run(Duration::from_secs(46), Duration::from_secs(1)).await;
    assert_eq!(d.a.live_routes(), 0);
    assert_eq!(d.b.live_routes(), 0);
}

#[tokio::test(start_paused = true)]
async fn recovery_waits_for_pending_resume_confirmation() {
    let mut d = Duo::new();
    d.b.route_failed(d.r[0].1, "cut", Instant::now());
    let deadline = d.b.recovery.unwrap();
    d.b.pending_resume = 1;
    tokio::time::advance(deadline - Instant::now() + Duration::from_secs(5)).await;
    d.b.poll_timers(Instant::now());
    assert!(ended(&d.b).is_none(), "窗口到点时有 resume 在等确认：等");
    tokio::time::advance(Duration::from_secs(6)).await;
    d.b.poll_timers(Instant::now());
    assert_eq!(ended(&d.b), Some(EndKind::Lost), "最多等 10 秒");
}

#[tokio::test(start_paused = true)]
async fn initial_pings_and_periodic_ping() {
    let mut d = Duo::new();
    // 新挂上的路由连发 3 个 PING（间隔 200ms），之后每 15 秒一个
    d.run(Duration::from_secs(1), Duration::from_millis(100)).await;
    let pings = |l: &Vec<RouteFrame>| l.iter().filter(|f| matches!(f, RouteFrame::Ping { .. })).count();
    assert_eq!(pings(&d.log_ab[0]), 3);
    assert!(d.a.route_srtt(d.r[0].0).is_some());
    d.run(Duration::from_secs(15), Duration::from_millis(500)).await;
    assert_eq!(pings(&d.log_ab[0]), 4);
}

#[tokio::test(start_paused = true)]
async fn pong_queue_cap_and_unknown_pong_ignored() {
    let (mut c, id) = solo(Role::Responder);
    for i in 0..100 {
        c.on_frame(id, RouteFrame::Ping { id: i, ts_ms: 0 }, Instant::now());
    }
    let out = Duo::drain(&mut c, id);
    let pongs = out.iter().filter(|p| matches!(rf::decode((*p).clone()), Ok(RouteFrame::Pong { .. }))).count();
    assert_eq!(pongs, SMALLQ_PONG_MAX, "排队的 PONG 到 60 个时丢掉新来的");
    // 不是本端发过的 PING 的 PONG：不算进展
    let before = c.routes[0].t_progress;
    tokio::time::advance(Duration::from_secs(1)).await;
    c.on_frame(id, RouteFrame::Pong { id: 999, ts_ms: 0 }, Instant::now());
    assert_eq!(c.routes[0].t_progress, before);
}

#[tokio::test(start_paused = true)]
async fn send_route_prefers_pipe_and_needs_20pct_and_10ms() {
    // 比 `rtt_idle`，不比 `srtt`。同一种路由之间比（这里是两条 Relay；直连之间见
    // `direct_preferred_over_relay_and_directs_compared_by_rtt_idle`）
    let mut d = Duo::new();
    d.run(Duration::from_secs(1), Duration::from_millis(100)).await;
    let relay = d.r[0].0;
    assert_eq!(d.a.send_route(), Some(relay));
    // 新路由的 rtt_idle 只低一点：不切
    let q = d.add_route(RouteKind::Relay);
    let rq = d.r[q].0;
    set_idle(&mut d.a, relay, Duration::from_millis(40));
    set_idle(&mut d.a, rq, Duration::from_millis(35));
    // srtt 低得多也不算
    d.a.route_mut(rq).unwrap().srtt = Some(Duration::from_millis(1));
    tokio::time::advance(Duration::from_secs(6)).await;
    d.a.poll_timers(Instant::now());
    assert_eq!(d.a.send_route(), Some(relay), "低 12.5%、5ms：不够");
    set_idle(&mut d.a, rq, Duration::from_millis(20));
    d.a.poll_timers(Instant::now());
    assert_eq!(d.a.send_route(), Some(rq), "低 50%、20ms：切");
    // 两次切换至少隔 5 秒
    let p = d.add_route(RouteKind::Pipe);
    let rp = d.r[p].0;
    d.a.poll_timers(Instant::now());
    assert_eq!(d.a.send_route(), Some(rq));
    tokio::time::advance(Duration::from_secs(5)).await;
    d.a.poll_timers(Instant::now());
    assert_eq!(d.a.send_route(), Some(rp), "本机管道 > 别的");
}

#[tokio::test(start_paused = true)]
async fn direct_preferred_over_relay_and_directs_compared_by_rtt_idle() {
    // 「直连优先」：发送路由是 Relay 时，验证过的直连比 Relay 慢得多也换过去（不比 RTT，算一次「换到更好的」）；直连不因为
    // RTT 换回 Relay；两条直连之间照旧比 `rtt_idle`（低 20% 且至少低 10ms）；当前的死了，验证过的直连也排在 Relay 前面
    let mut d = Duo::new();
    d.run(Duration::from_secs(1), Duration::from_millis(100)).await;
    let relay = d.r[0].0;
    let q1 = d.add_route(RouteKind::Quic);
    let rq1 = d.r[q1].0;
    verified(&mut d.a);
    set_idle(&mut d.a, relay, Duration::from_millis(5));
    set_idle(&mut d.a, rq1, Duration::from_millis(300));
    tokio::time::advance(Duration::from_secs(6)).await;
    d.a.poll_timers(Instant::now());
    assert_eq!(d.a.send_route(), Some(rq1), "直连比 Relay 慢也换");
    assert_eq!(d.a.stats().switches[Cause::Better as usize], 1);
    tokio::time::advance(Duration::from_secs(6)).await;
    d.a.poll_timers(Instant::now());
    assert!(d.a.route(relay).is_some_and(|r| r.live()));
    assert_eq!(d.a.send_route(), Some(rq1), "Relay 的 rtt_idle 低得多也不换回去");
    // 第二条直连：低 16.7%，不切；低 33%、100ms，切
    let q2 = d.add_route(RouteKind::Quic);
    let rq2 = d.r[q2].0;
    verified(&mut d.a);
    set_idle(&mut d.a, rq2, Duration::from_millis(250));
    tokio::time::advance(Duration::from_secs(1)).await;
    d.a.poll_timers(Instant::now());
    assert_eq!(d.a.send_route(), Some(rq1), "直连之间：低 16.7% 不够");
    set_idle(&mut d.a, rq2, Duration::from_millis(200));
    d.a.poll_timers(Instant::now());
    assert_eq!(d.a.send_route(), Some(rq2), "直连之间：低 33%、100ms，切");
    // 当前的死了：验证过的直连（rtt_idle 300ms）排在 Relay（5ms）前面
    let mut d = Duo::new();
    d.run(Duration::from_secs(1), Duration::from_millis(100)).await;
    let relay = d.r[0].0;
    let r2 = d.add_route(RouteKind::Relay);
    let q = d.add_route(RouteKind::Quic);
    let (rr2, rq) = (d.r[r2].0, d.r[q].0);
    verified(&mut d.a);
    d.a.budget.charge(Cause::Better, Instant::now());
    d.a.budget.charge(Cause::Better, Instant::now());
    set_idle(&mut d.a, rr2, Duration::from_millis(5));
    set_idle(&mut d.a, rq, Duration::from_millis(300));
    d.a.poll_timers(Instant::now());
    assert_eq!(d.a.send_route(), Some(relay), "「换到更好的」的预算用完了");
    d.a.route_failed(relay, "cut", Instant::now());
    assert_eq!(d.a.send_route(), Some(rq));
}

#[tokio::test(start_paused = true)]
async fn retention_closes_extra_route_after_10s_unless_active() {
    let mut d = Duo::new();
    let r2 = d.add_route(RouteKind::Relay);
    d.settle();
    d.run(Duration::from_secs(9), Duration::from_secs(1)).await;
    assert_eq!(d.a.live_routes(), 2);
    d.run(Duration::from_secs(5), Duration::from_secs(1)).await;
    assert_eq!(d.a.live_routes(), 1, "集合外的路由挂上 10 秒后关");
    let bye = d.log_ab[r2].last().unwrap();
    assert_eq!(bye, &RouteFrame::Bye { reason: Bytes::from_static(b"replaced") });
    // 带来过进展 / 新数据的先不关：b 一直在路由 3 上发数据
    let mut d = Duo::new();
    let ch = d.open("rpc");
    let r3 = d.add_route(RouteKind::Relay);
    d.settle();
    // 响应方在最近收到主控方 SESS 的那条路由上发：让 b 改在路由 r3 上发数据
    d.b.last_peer_sess_route = Some(d.r[r3].1);
    d.b.choose_send_route(Instant::now());
    for _ in 0..15 {
        write_some(&mut d.b, ch, b"tick");
        d.tick(Duration::from_secs(1)).await;
    }
    assert_eq!(d.a.live_routes(), 2, "对方还在用它发：不关");
}

#[tokio::test(start_paused = true)]
async fn void_new_session_before_confirmation() {
    // 新建的会话在收到对方第一个非 BYE 消息之前唯一的路由被关 → 作废，不进恢复窗口
    let (t, l) = (Arc::new(Timing::default()), Arc::new(Limits::default()));
    let mut c = core(Role::Initiator, &t, &l);
    let (id, _) = c.attach_route(RouteKind::Relay, closer(), true, 0, Instant::now());
    c.on_frame(id, RouteFrame::Bye { reason: Bytes::from_static(b"busy") }, Instant::now());
    assert_eq!(ended(&c), Some(EndKind::Void(VoidBy::Bye(Some(ByeReason::Busy)))));
    assert!(c.recovery.is_none());
    let mut c = core(Role::Initiator, &t, &l);
    let (id, _) = c.attach_route(RouteKind::Relay, closer(), true, 0, Instant::now());
    c.route_failed(id, "cut", Instant::now());
    assert_eq!(ended(&c), Some(EndKind::Void(VoidBy::Route)));
    // 收到过 PONG（确认了）之后再断：进恢复窗口
    let mut c = core(Role::Initiator, &t, &l);
    let (id, _) = c.attach_route(RouteKind::Relay, closer(), true, 0, Instant::now());
    c.on_frame(id, RouteFrame::Ack { ack: 0 }, Instant::now());
    c.route_failed(id, "cut", Instant::now());
    assert!(ended(&c).is_none());
    assert!(c.recovery.is_some());
}

#[tokio::test(start_paused = true)]
async fn data_survives_route_loss_and_new_route() {
    // 随机丢路由：中途断开、挂新路由，字节流不丢、不重、不乱
    let mut d = Duo::new();
    let ch = d.open("rpc");
    let data: Vec<u8> = (0..600_000u32).map(|i| (i * 7 % 251) as u8).collect();
    let mut sent = 0;
    let mut got = vec![];
    let mut rounds = 0;
    while got.len() < data.len() && rounds < 2000 {
        rounds += 1;
        sent += write_some(&mut d.a, ch, &data[sent..]);
        if rounds % 7 == 3 {
            // 断掉当前所有路由的 a → b 方向一会儿，再挂一条新的、关掉旧的
            let old: Vec<RouteId> = d.r.iter().map(|r| r.0).collect();
            for i in 0..d.r.len() {
                d.drop_ab[i] = true;
            }
            d.settle();
            let n = d.add_route(if rounds % 2 == 0 { RouteKind::Quic } else { RouteKind::Relay });
            for id in old {
                d.a.route_failed(id, "cut", Instant::now());
            }
            for (i, rr) in d.r.clone().iter().enumerate() {
                if i != n {
                    d.b.route_failed(rr.1, "cut", Instant::now());
                }
            }
        }
        d.tick(Duration::from_millis(120)).await;
        got.extend(read_all(&mut d.b, ch));
    }
    assert!(ended(&d.a).is_none() && ended(&d.b).is_none());
    assert_eq!(got.len(), data.len());
    assert!(got == data, "字节流不丢、不重、不乱");
}

// ═════════════ 待发区、等回应、ACCEPT 与结束中 ═════════════

/// 重传缓冲里一帧的通道号。
fn retx_ch(e: &RetxEntry) -> u32 {
    u32::from_be_bytes([e.frame[1], e.frame[2], e.frame[3], e.frame[4]])
}

/// 取走 `Incoming`，返回个数（不接受）。
fn accept_incoming_count(c: &mut Core) -> usize {
    c.effects.drain(..).filter(|e| matches!(e, Effect::Incoming { .. })).count()
}

/// 把控制额度压到放不下一个最小的控制帧（中间不抽写协程，帧都留在重传缓冲里）。
fn fill_ctrl(c: &mut Core) {
    let big = Bytes::from(format!("{{\"t\":\"x\",\"p\":\"{}\"}}", "y".repeat(8150)));
    for _ in 0..8 {
        assert!(c.send_ctrl(big.clone()));
    }
    while c.retx_usage().1 + METER_MIN <= RETX_CTRL {
        assert!(c.send_ctrl(Bytes::from_static(b"{\"t\":\"x\"}")));
    }
}

#[tokio::test(start_paused = true)]
async fn pending_rejects_bounded_when_peer_never_acks() {
    // 对方不确认、连着发没注册服务的 OPEN。REJECT 分到 seq 才算回了：控制额度满了以后待发的 REJECT
    // 都算「等回应」，最多 16 个，第 17 个判违规
    let (mut c, id) = solo(Role::Responder);
    let mut seq = 0u64;
    let mut ch = 1u32;
    while c.pending.rejects() < OPENS_WAITING_MAX {
        seq += 1;
        assert_eq!(inject(&mut c, id, seq, FrameKind::Open, ch, &open_frame("RPC")), ReadOut::Continue, "OPEN {seq}");
        ch += 2;
        assert!(seq < 5000);
    }
    let in_retx = c.retx.iter().filter(|e| e.kind == FrameKind::Reject).count();
    assert_eq!(in_retx, RETX_CTRL / METER_MIN, "头 1024 个分到了 seq（算回了）");
    assert_eq!(seq as usize, in_retx + OPENS_WAITING_MAX);
    assert!(ended(&c).is_none());
    seq += 1;
    assert_eq!(inject(&mut c, id, seq, FrameKind::Open, ch, &open_frame("RPC")), ReadOut::Stop);
    assert!(matches!(ended(&c), Some(EndKind::Proto(_))));

    // 涓流确认（每隔一阵确认一个序号）：待发的 REJECT 照样不超过 16 个
    let (mut c, id) = solo(Role::Responder);
    let mut seq = 0u64;
    let mut ch = 1u32;
    let mut acked = 0u64;
    loop {
        seq += 1;
        let r = inject(&mut c, id, seq, FrameKind::Open, ch, &open_frame("RPC"));
        ch += 2;
        assert!(c.pending.rejects() <= OPENS_WAITING_MAX);
        if r == ReadOut::Stop {
            break;
        }
        if seq.is_multiple_of(50) {
            while let WriteOut::Frame { .. } = c.writer_next(id, Instant::now(), 0) {}
            acked += 1;
            assert_eq!(c.on_frame(id, RouteFrame::Ack { ack: acked }, Instant::now()), ReadOut::Continue);
        }
        assert!(seq < 5000);
    }
    assert!(matches!(ended(&c), Some(EndKind::Proto(_))));
    assert!(seq as usize > RETX_CTRL / METER_MIN + OPENS_WAITING_MAX, "确认空出来的额度让更多 REJECT 分到了 seq");
}

#[tokio::test(start_paused = true)]
async fn peer_reset_drops_channel_frames_and_peer_channels_count_until_seq() {
    // 对方开的通道，本端的 RESET / REJECT 分到 seq 才算结束（通道数）；通道一被对方 RESET，
    // 它在待发区里剩下的帧都丢掉
    let lim = Limits { channels_open: 2, ..Limits::default() };
    let mut d = Duo::with(Timing::default(), lim);
    let c1 = d.open("rpc");
    let c2 = d.open("rpc");
    d.tick(Duration::from_millis(150)).await;
    // b → a 黑洞：b 的帧没人确认，b 的控制额度压满之后控制帧都留在待发区
    d.drop_ba[0] = true;
    fill_ctrl(&mut d.b);
    d.b.shutdown(c1).unwrap();
    assert!(d.b.pending.ending_channels().any(|x| x == c1));
    let before = d.b.pending_len();
    // a RESET c1：b 交付时丢掉 c1 在待发区里的 CLOSE
    d.a.local_reset(c1, "x");
    d.settle();
    assert_eq!(d.b.pending_len(), before - 1);
    assert!(!d.b.pending.ending_channels().any(|x| x == c1));
    // b 自己 RESET 对方开的 c2：RESET 留在待发区，c2 在通道数里照样算（还没分到 seq）
    d.b.handle_dropped(c2);
    assert!(d.b.pending.ending_channels().any(|x| x == c2));
    d.b.effects.clear();
    let seq = d.a.max_written() + 1;
    assert_eq!(inject(&mut d.b, d.r[0].1, seq, FrameKind::Open, 5, &open_frame("rpc")), ReadOut::Continue);
    assert_eq!(accept_incoming_count(&mut d.b), 1, "c2 的 RESET（待发）+ 5 = 2 个");
    assert_eq!(inject(&mut d.b, d.r[0].1, seq + 1, FrameKind::Open, 7, &open_frame("rpc")), ReadOut::Continue);
    assert_eq!(accept_incoming_count(&mut d.b), 0, "到了通道数上限：REJECT limit，不交给处理函数");
    assert_eq!(d.b.pending.rejects(), 1);
    // 对方 RESET 了这个已经被本端拒绝的通道：待发的 REJECT 丢掉，不再算「等回应」
    assert_eq!(inject(&mut d.b, d.r[0].1, seq + 2, FrameKind::Reset, 7, b""), ReadOut::Continue);
    assert_eq!(d.b.pending.rejects(), 0);
    assert!(ended(&d.b).is_none());
}

#[tokio::test(start_paused = true)]
async fn many_dials_waiting_for_quota_never_exceed_16_waiting() {
    // Dial 一过名额检查就占一个名额。20 个 Dial 同时等普通额度，额度空出来以后对方不判违规
    let mut d = Duo::new();
    let mut chs = vec![];
    for _ in 0..16 {
        chs.push(d.open("rpc"));
    }
    d.tick(Duration::from_millis(150)).await;
    // a 的普通额度压满（同 retx_normal_quota_exactly_4mib_blocks_then_frees，中间不抽写协程）
    fast_frames(&mut d.a);
    let chunk = vec![9u8; 32763];
    for &ch in &chs {
        for _ in 0..8 {
            assert!(matches!(d.a.poll_write(&mut cx(), ch, &chunk), Poll::Ready(Ok(32763))));
        }
    }
    assert_eq!(d.a.retx_usage().0, RETX_NORMAL);
    let mut slots: Vec<DialSlot> = (0..20).map(|_| DialSlot::default()).collect();
    for s in slots.iter_mut() {
        d.a.dial_begin();
        assert!(d.a.poll_open_slot(&mut cx(), "rpc", b"", s, &mut || true).is_pending());
    }
    assert_eq!(slots.iter().filter(|s| s.slot).count(), OPENS_WAITING_MAX, "前 16 个占了名额，后 4 个在等名额");
    // 确认回来，普通额度空出来
    d.settle();
    d.tick(Duration::from_millis(150)).await;
    let mut opened = 0;
    let mut done = [false; 20];
    for _ in 0..4 {
        for (i, s) in slots.iter_mut().enumerate() {
            if done[i] {
                continue;
            }
            if let Poll::Ready(r) = d.a.poll_open_slot(&mut cx(), "rpc", b"", s, &mut || true) {
                assert!(r.is_ok());
                d.a.dial_end(s.slot);
                done[i] = true;
                opened += 1;
            }
        }
        d.settle();
        assert!(ended(&d.b).is_none(), "对方数到的「等回应」不超过 16 个");
        accept_incoming(&mut d.b);
        d.settle();
    }
    assert_eq!(opened, 20);
    assert!(ended(&d.a).is_none() && ended(&d.b).is_none());
}

#[tokio::test(start_paused = true)]
async fn receiver_answers_only_with_reject_before_accept() {
    // 接的一方在回 ACCEPT 之前只能回 REJECT
    let mut d = Duo::new();
    let (ch, mut rx) = match d.a.poll_open(&mut cx(), "rpc", b"") {
        Poll::Ready(Ok(v)) => v,
        other => panic!("{other:?}"),
    };
    d.settle();
    d.b.effects.clear();
    // 处理函数没做决定就 drop（本地 RESET）：回 REJECT abort，不发 RESET
    d.b.local_reset(ch, "");
    assert!(!d.b.retx.iter().any(|e| e.kind == FrameKind::Reset));
    d.settle();
    assert!(matches!(rx.try_recv(), Ok(OpenOutcome::Rejected { reason: r, .. }) if r == REJECT_UNDECIDED));
    assert!(ended(&d.a).is_none() && ended(&d.b).is_none());
    // 接的一方在 ACCEPT 之前发 RESET：开的一方判会话级违规
    let (ch, _) = match d.a.poll_open(&mut cx(), "rpc", b"") {
        Poll::Ready(Ok(v)) => v,
        other => panic!("{other:?}"),
    };
    d.settle();
    assert_eq!(inject(&mut d.a, d.r[0].0, d.b.max_written() + 1, FrameKind::Reset, ch, b""), ReadOut::Stop);
    assert!(matches!(ended(&d.a), Some(EndKind::Proto(_))));
    // 本端已经 RESET、RESET 还在待发区（还算「等回应」）时对方发 RESET：同样违规
    let mut d = Duo::new();
    d.tick(Duration::from_millis(150)).await;
    let (ch, _) = match d.a.poll_open(&mut cx(), "rpc", b"") {
        Poll::Ready(Ok(v)) => v,
        other => panic!("{other:?}"),
    };
    d.settle();
    d.drop_ab[0] = true;
    fill_ctrl(&mut d.a);
    d.a.handle_dropped(ch);
    assert!(d.a.reset_unanswered.contains(&ch));
    assert_eq!(inject(&mut d.a, d.r[0].0, d.b.max_written() + 1, FrameKind::Reset, ch, b""), ReadOut::Stop);
    assert!(matches!(ended(&d.a), Some(EndKind::Proto(_))));
}

#[tokio::test(start_paused = true)]
async fn closing_resets_undecided_locally_and_open_sent_waits_for_session_end() {
    // 结束流程：
    // - 接的一方进入结束中：还没做决定的通道（含决定了 ACCEPT、ACCEPT 还在等额度的）在本地 RESET closing，不发任何帧，
    //   不替处理函数回 abort；已经决定 REJECT 的照发；
    // - 开的一方的「OPEN 已发」不在本地 RESET：收到了回应按回应办；一直没等到，会话结束时报 RESET closing、不重试
    let mut d = Duo::new();
    let (ch1, mut rx1) = match d.a.poll_open(&mut cx(), "rpc", b"") {
        Poll::Ready(Ok(v)) => v,
        other => panic!("{other:?}"),
    };
    let (ch2, mut rx2) = match d.a.poll_open(&mut cx(), "rpc", b"") {
        Poll::Ready(Ok(v)) => v,
        other => panic!("{other:?}"),
    };
    d.settle();
    assert_eq!(accept_incoming_count(&mut d.b), 2);
    // ch2：b 的控制额度压满（b → a 黑洞），处理函数决定 REJECT，REJECT 留在待发区
    d.drop_ba[0] = true;
    fill_ctrl(&mut d.b);
    d.b.reject(ch2, "denied").unwrap();
    assert_eq!(d.b.pending.rejects(), 1);
    d.b.begin_end("idle", Instant::now());
    assert_eq!(d.b.pending.rejects(), 1, "已经决定 REJECT 的照发");
    assert!(!d.b.pending.ending_channels().any(|c| c == ch1), "没做决定的不回任何东西");
    // 处理函数之后再 accept、或者 drop：通道已经在本地以 closing 结束，什么都不发
    assert!(matches!(acc(&mut d.b, ch1, b""), Poll::Ready(Err(AcceptErr::Ended(Some(ChannelReset::Local(LocalReason::Closing)))))));
    d.b.request_dropped(ch1);
    assert_eq!(d.b.pending.rejects(), 1);
    assert!(!d.b.retx.iter().any(|e| e.kind == FrameKind::Accept || retx_ch(e) == ch1));
    // 放开：a 确认 b 的 CTRL，b 的额度空出来，REJECT denied、END 发给 a；ch1 一直没等到回应
    d.drop_ba[0] = false;
    let (ra, rb) = d.r[0];
    for _ in 0..50 {
        let out = Duo::drain(&mut d.b, rb);
        Duo::feed(&mut d.a, ra, &out);
        if d.a.is_closing() {
            break;
        }
        tokio::time::advance(Duration::from_millis(150)).await;
        d.a.poll_timers(Instant::now());
        d.b.poll_timers(Instant::now());
        let out = Duo::drain(&mut d.a, ra);
        Duo::feed(&mut d.b, rb, &out);
    }
    assert!(matches!(rx2.try_recv(), Ok(OpenOutcome::Rejected { reason: r, .. }) if r == "denied"));
    assert!(d.a.is_closing(), "a 收到了 END");
    assert!(rx1.try_recv().is_err(), "「OPEN 已发」不在本地 RESET");
    d.settle();
    d.tick(Duration::from_millis(150)).await;
    d.tick(Duration::from_secs(6)).await;
    assert_eq!(ended(&d.a), Some(EndKind::Normal));
    assert_eq!(ended(&d.b), Some(EndKind::Normal));
    assert!(
        matches!(rx1.try_recv(), Ok(OpenOutcome::Reset(r)) if r == ChannelReset::Local(LocalReason::Closing)),
        "会话结束时报 RESET closing、不重试"
    );
}

#[tokio::test(start_paused = true)]
async fn accept_is_irrevocable_and_accept_then_reset_is_fine() {
    // 处理函数决定了 ACCEPT 就不能撤回。ACCEPT 还在等普通额度时句柄没了：ACCEPT 照发，
    // 分到 seq 以后 RESET；「本端 ACCEPT 以后立即 RESET」
    let mut d = Duo::new();
    let mut chs = vec![];
    for _ in 0..16 {
        chs.push(d.open("rpc"));
    }
    d.tick(Duration::from_millis(150)).await;
    // b 开一个通道给 a，a 的处理函数决定 ACCEPT，但 a 的普通额度压满了
    let (ch, mut rx) = match d.b.poll_open(&mut cx(), "rpc", b"") {
        Poll::Ready(Ok(v)) => v,
        other => panic!("{other:?}"),
    };
    d.settle();
    assert_eq!(accept_incoming_count(&mut d.a), 1);
    fast_frames(&mut d.a);
    let chunk = vec![9u8; 32763];
    for &c in &chs {
        for _ in 0..8 {
            assert!(matches!(d.a.poll_write(&mut cx(), c, &chunk), Poll::Ready(Ok(32763))));
        }
    }
    assert!(acc(&mut d.a, ch, b"").is_pending());
    // 句柄在等额度时没了：不改回 REJECT
    d.a.request_dropped(ch);
    assert_eq!(d.a.pending.rejects(), 0);
    assert!(!d.a.retx.iter().any(|e| retx_ch(e) == ch));
    // 额度空出来：ACCEPT 先分到 seq，然后 RESET abort
    d.settle();
    d.tick(Duration::from_millis(150)).await;
    let kinds: Vec<FrameKind> = d.log_ab[0]
        .iter()
        .filter_map(|f| match f {
            RouteFrame::Sess { frame, .. } if u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]) == ch => {
                FrameKind::from_u8(frame[0])
            }
            _ => None,
        })
        .collect();
    assert_eq!(kinds, vec![FrameKind::Accept, FrameKind::Reset]);
    assert!(matches!(rx.try_recv(), Ok(OpenOutcome::Accepted(_))));
    assert_eq!(d.b.chan_reset_reason(ch), peer_reason(REJECT_UNDECIDED));
    assert!(ended(&d.a).is_none() && ended(&d.b).is_none());
    // ACCEPT 以后立即 RESET（句柄 drop）：对方照常处理，不算违规
    let c = d.open("rpc");
    d.b.handle_dropped(c);
    d.settle();
    assert!(matches!(d.a.poll_read(&mut cx(), c, &mut [0u8; 4]), Poll::Ready(Err(_))));
    assert!(ended(&d.a).is_none() && ended(&d.b).is_none());
}

/// 「决定 ACCEPT」：ACCEPT 登记了、在等普通额度；额度空出来，ACCEPT 分到了
/// `seq`，`accept` 的 future 还没把通道交出去就被撤掉（处理函数给 `accept` 套了 `timeout`）：RESET `abort`，表项删掉，预留
/// 放回。不然这个通道没有句柄、也不发 RESET，永远占着通道名额和 256 KiB（这是接的一方；发起的一方 Dial 被撤掉另有用例）。
#[tokio::test(start_paused = true)]
async fn accept_future_dropped_after_accept_got_seq_resets_abort() {
    let mut d = Duo::new();
    // 和 W 无关：W 固定在上限 64 KiB（改成自适应之前的默认），一窗写完、不等 100ms 的延迟确认
    d.a.pin_w_max();
    d.b.pin_w_max();
    d.tick(Duration::from_millis(150)).await;
    fill_normal(&mut d);
    let (ra, rb) = d.r[0];
    let (ch, mut rx) = open_now(&mut d.b);
    let out = Duo::drain(&mut d.b, rb);
    Duo::feed(&mut d.a, ra, &out);
    assert_eq!(accept_incoming_count(&mut d.a), 1);
    assert!(acc(&mut d.a, ch, b"").is_pending());
    assert_eq!(d.a.accept_queue.len(), 1, "登记了、在等普通额度");
    // 额度空出来：ACCEPT 分到 seq、对方收到了；accept 的 future 一直没再被 poll
    d.settle();
    d.tick(Duration::from_millis(150)).await;
    assert!(d.a.accept_queue.is_empty(), "ACCEPT 分到了 seq");
    assert!(matches!(rx.try_recv(), Ok(OpenOutcome::Accepted(_))));
    d.a.effects.clear();
    // 这时 future 被撤
    d.a.request_dropped(ch);
    assert!(!d.a.chans.contains_key(&ch), "表项删掉");
    assert_eq!(d.a.effects.iter().filter(|e| matches!(e, Effect::ReleaseChannel)).count(), 1, "预留放回");
    d.settle();
    let kinds: Vec<FrameKind> = d.log_ab[0]
        .iter()
        .filter_map(|f| match f {
            RouteFrame::Sess { frame, .. } if u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]) == ch => {
                FrameKind::from_u8(frame[0])
            }
            _ => None,
        })
        .collect();
    assert_eq!(kinds, vec![FrameKind::Accept, FrameKind::Reset]);
    assert_eq!(d.b.chan_reset_reason(ch), peer_reason(REJECT_UNDECIDED));
    assert!(ended(&d.a).is_none() && ended(&d.b).is_none());
}

#[tokio::test(start_paused = true)]
async fn peer_open_then_reset_then_open() {
    // 「对方 OPEN 之后马上 RESET，再 OPEN」：被对方 RESET 的不算「等回应」、不算通道数，处理函数拿到的请求作废
    let (mut c, id) = solo(Role::Responder);
    let mut seq = 0u64;
    for i in 0..40u32 {
        let ch = 1 + 2 * i;
        seq += 1;
        assert_eq!(inject(&mut c, id, seq, FrameKind::Open, ch, &open_frame("rpc")), ReadOut::Continue);
        seq += 1;
        assert_eq!(inject(&mut c, id, seq, FrameKind::Reset, ch, b""), ReadOut::Continue);
    }
    assert!(ended(&c).is_none());
    // 没做决定的处理函数按「来件句柄还在、还没做决定」数，对方 RESET 了的也算：到 32 个以后新来的 OPEN 回
    // REJECT limit、不调处理函数；对方随后的 RESET 把这个 REJECT 也丢掉
    assert_eq!(accept_incoming_count(&mut c), 32);
    assert_eq!(c.undecided_handlers(), 32);
    assert!(matches!(acc(&mut c, 1, b""), Poll::Ready(Err(AcceptErr::Ended(Some(ChannelReset::Peer(_)))))));
    for ch in (1..64).step_by(2) {
        c.request_dropped(ch);
    }
    assert_eq!(c.undecided_handlers(), 0);
    assert_eq!(c.pending.rejects(), 0, "对方 RESET 过的不再回 REJECT");
    assert_eq!(c.open_channels(), 0);
    assert_eq!(c.chans.len(), 0, "句柄都没了：表项不留");
    // 放掉句柄以后恢复：新的 OPEN 照常交给处理函数
    seq += 1;
    assert_eq!(inject(&mut c, id, seq, FrameKind::Open, 81, &open_frame("rpc")), ReadOut::Continue);
    assert_eq!(accept_incoming_count(&mut c), 1);
}

#[tokio::test(start_paused = true)]
async fn dials_without_seq_leave_on_closing_and_count_for_idle() {
    // 空闲判定的「没有打开的通道」算上在等名额、等额度的 Dial；进入结束中时它们转到别的会话
    let mut d = Duo::new();
    d.a.dial_begin();
    assert!(d.a.has_open_channels());
    d.run(Duration::from_secs(660), Duration::from_secs(10)).await;
    assert!(ended(&d.a).is_none() && !d.a.is_closing(), "有 Dial 在等：不空闲");
    d.a.dial_end(false);
    assert!(!d.a.has_open_channels());
    d.run(Duration::from_secs(610), Duration::from_secs(10)).await;
    assert_eq!(ended(&d.a), Some(EndKind::Normal));
    // 16 个「OPEN 已发」，第 17 个 Dial 等名额；本端进入结束中：它拿到 closing（node 转到别的会话重试）
    let mut d = Duo::new();
    for _ in 0..16 {
        assert!(d.a.poll_open(&mut cx(), "rpc", b"").is_ready());
    }
    let mut slot = DialSlot::default();
    d.a.dial_begin();
    assert!(d.a.poll_open_slot(&mut cx(), "rpc", b"", &mut slot, &mut || true).is_pending());
    assert!(!slot.slot);
    d.a.begin_end("idle", Instant::now());
    assert!(matches!(
        d.a.poll_open_slot(&mut cx(), "rpc", b"", &mut slot, &mut || true),
        Poll::Ready(Err(OpenErr::Unavailable(LocalReason::Closing)))
    ));
    d.a.dial_end(slot.slot);
    assert_eq!(d.a.pending_dials, 0);
    assert_eq!(d.a.open_slots, 0);
}

#[tokio::test(start_paused = true)]
async fn unsampled_route_not_compared_and_dead_route_prefers_sampled() {
    // 没有 `rtt_idle` 的路由不参与「换到更好的」比较（`srtt` 再低也不算）；
    // 当前路由死了，优先换到有 `rtt_idle` 的，其次有 `srtt` 的，都没有按挂上的先后
    let mut d = Duo::new();
    d.run(Duration::from_secs(1), Duration::from_millis(100)).await;
    let relay = d.r[0].0;
    assert_eq!(d.a.send_route(), Some(relay));
    let q = d.add_route(RouteKind::Relay);
    let rq = d.r[q].0;
    set_idle(&mut d.a, relay, Duration::from_millis(300));
    d.a.route_mut(rq).unwrap().srtt = Some(Duration::from_millis(1));
    tokio::time::advance(Duration::from_secs(6)).await;
    d.a.poll_timers(Instant::now());
    assert_eq!(d.a.send_route(), Some(relay), "新路由没有 rtt_idle：不按 0 算，不切");
    // 当前路由没有 rtt_idle：也不比
    d.a.route_mut(relay).unwrap().idle_samples.clear();
    set_idle(&mut d.a, rq, Duration::from_millis(5));
    d.a.poll_timers(Instant::now());
    assert_eq!(d.a.send_route(), Some(relay));
    // 当前路由死了：先挂上的那条只有 srtt，后挂上的有 rtt_idle → 换到有 rtt_idle 的
    let r3 = d.add_route(RouteKind::Relay);
    let rr3 = d.r[r3].0;
    d.a.route_mut(rq).unwrap().idle_samples.clear();
    d.a.route_mut(rq).unwrap().srtt = Some(Duration::from_millis(5));
    set_idle(&mut d.a, rr3, Duration::from_millis(80));
    d.a.route_failed(relay, "cut", Instant::now());
    assert_eq!(d.a.send_route(), Some(rr3));
    // 都没有 rtt_idle：有 srtt 的优先；都没有：按挂上的先后（用 Relay：还在验证的直连只在没有别的能换时才选）
    let mut d = Duo::new();
    let _ = d.add_route(RouteKind::Relay);
    let r2 = d.add_route(RouteKind::Relay);
    for r in d.a.routes.iter_mut() {
        r.srtt = None;
        r.idle_samples.clear();
    }
    d.a.route_mut(d.r[r2].0).unwrap().srtt = Some(Duration::from_millis(50));
    let cur = d.a.send_route().unwrap();
    d.a.route_failed(cur, "cut", Instant::now());
    assert_eq!(d.a.send_route(), Some(d.r[r2].0), "有 srtt 的优先");
    let mut d = Duo::new();
    let r1b = d.add_route(RouteKind::Relay);
    let _ = d.add_route(RouteKind::Quic);
    for r in d.a.routes.iter_mut() {
        r.srtt = None;
        r.idle_samples.clear();
    }
    let cur = d.a.send_route().unwrap();
    d.a.route_failed(cur, "cut", Instant::now());
    assert_eq!(d.a.send_route(), Some(d.r[r1b].0));
}

#[tokio::test(start_paused = true)]
async fn end_waits_until_own_reject_closing_is_acked() {
    // 结束中生成的 REJECT closing 排在 END 后面；自己的 END 被确认、也收到了对方的 END 时，REJECT 可能还没写出去。
    // 本端发过的帧全部被确认才收尾（BYE close 是路由上写的最后一个东西），对方的 Dial 才看得到 REJECT closing、
    // 照 Dial 的规定重试（结束流程第 3 步只要求自己的 END 被确认，这里更保守，报告里列了）
    let mut d = Duo::new();
    d.tick(Duration::from_millis(150)).await;
    let (_, mut rx) = match d.a.poll_open(&mut cx(), "rpc", b"") {
        Poll::Ready(Ok(v)) => v,
        other => panic!("{other:?}"),
    };
    d.b.begin_end("x", Instant::now());
    // 先只走 b → a：a 交付 END，进入结束中（「OPEN 已发」不在本地 RESET），自己的 END 进重传缓冲
    let (ra, rb) = d.r[0];
    let out = Duo::drain(&mut d.b, rb);
    Duo::feed(&mut d.a, ra, &out);
    assert!(d.a.is_closing());
    // 再走 a → b：b 先交付 OPEN（回 REJECT closing），再交付 a 的 END，这时 b 自己的 END 已被确认
    let out = Duo::drain(&mut d.a, ra);
    Duo::feed(&mut d.b, rb, &out);
    assert!(d.b.is_closing() && ended(&d.b).is_none());
    assert!(d.b.retx.iter().any(|e| e.kind == FrameKind::Reject), "REJECT closing 还没被确认：b 不收尾");
    d.settle();
    assert!(matches!(rx.try_recv(), Ok(OpenOutcome::Rejected { reason: r, .. }) if r == "closing"));
    d.tick(Duration::from_millis(150)).await;
    d.tick(Duration::from_secs(6)).await;
    assert_eq!(ended(&d.a), Some(EndKind::Normal));
    assert_eq!(ended(&d.b), Some(EndKind::Normal));
}

#[tokio::test(start_paused = true)]
async fn pending_ending_frame_keeps_channel_table_non_empty() {
    // 本端的 RESET 还在待发区里，这个通道就还没结束，「通道表」不算空，不能开始空闲计时
    let mut d = Duo::new();
    let ch = d.open("rpc");
    d.drop_ab[0] = true;
    fill_ctrl(&mut d.a);
    d.settle();
    assert_eq!(d.a.pending_len(), 0);
    d.a.handle_dropped(ch);
    assert_eq!(d.a.pending_len(), 1, "RESET 留在待发区");
    assert_eq!(d.a.open_channels(), 0, "表项已经删了");
    assert!(d.a.has_open_channels(), "RESET 没分到 seq：通道表不算空");
    assert!(d.a.idle_since.is_none(), "不开始空闲计时");
    // 放开：控制额度空出来，RESET 分到 seq，通道表这才空
    d.drop_ab[0] = false;
    let pend: Vec<RouteFrame> = d.log_ab[0].iter().filter(|f| matches!(f, RouteFrame::Sess { .. })).cloned().collect();
    for f in pend {
        d.b.on_frame(d.r[0].1, f, Instant::now());
    }
    d.settle();
    d.tick(Duration::from_millis(150)).await;
    assert_eq!(d.a.pending_len(), 0);
    assert!(!d.a.has_open_channels());
    assert!(ended(&d.b).is_none());
}

#[tokio::test(start_paused = true)]
async fn both_close_end_drops_pending_credit_but_keeps_close() {
    // 「通道一结束」：两个方向都 CLOSE 了，待发区里这个通道的 CREDIT 不用再发；本端的 CLOSE 照发
    let mut d = Duo::new();
    // 和 W 无关：W 固定在上限 64 KiB（改成自适应之前的默认），一窗写完、不等 100ms 的延迟确认
    d.a.pin_w_max();
    d.b.pin_w_max();
    let ch = d.open("rpc");
    assert_eq!(write_some(&mut d.b, ch, &vec![7u8; 70_000]), 70_000);
    d.settle();
    d.drop_ab[0] = true;
    fill_ctrl(&mut d.a);
    d.settle();
    assert_eq!(d.a.pending_len(), 0);
    assert_eq!(read_all(&mut d.a, ch).len(), 70_000);
    assert_eq!(d.a.pending_len(), 1, "CREDIT 留在待发区");
    d.a.shutdown(ch).unwrap();
    assert_eq!(d.a.pending_len(), 2, "再加一个 CLOSE");
    d.b.shutdown(ch).unwrap();
    d.settle();
    assert_eq!(d.a.open_channels(), 0, "两个方向都 CLOSE 了：结束");
    assert_eq!(d.a.pending_len(), 1, "CREDIT 丢掉，CLOSE 留着");
    assert!(d.a.has_open_channels(), "本端的 CLOSE 没分到 seq：通道还算没结束");
}

#[tokio::test(start_paused = true)]
async fn reject_arriving_while_our_reset_is_pending_drops_the_reset() {
    // 「通道一结束」：本端 RESET 了一个还在等回应的 OPEN，RESET 还在待发区里时对方的 REJECT 到了：
    // 通道由 REJECT 结束，RESET 不用再发，也不再算「等回应」
    let mut d = Duo::new();
    d.tick(Duration::from_millis(150)).await;
    let ch = match d.a.poll_open(&mut cx(), "rpc", b"") {
        Poll::Ready(Ok((ch, _))) => ch,
        other => panic!("{other:?}"),
    };
    d.settle();
    assert_eq!(accept_incoming_count(&mut d.b), 1);
    d.drop_ab[0] = true;
    fill_ctrl(&mut d.a);
    d.settle();
    d.a.handle_dropped(ch);
    assert_eq!(d.a.pending_len(), 1, "RESET 留在待发区");
    assert!(d.a.has_open_channels());
    d.b.reject(ch, "denied").unwrap();
    d.settle();
    assert_eq!(d.a.pending_len(), 0, "REJECT 结束了通道：待发的 RESET 丢掉");
    assert!(!d.a.has_open_channels());
    assert!(ended(&d.a).is_none());
}

// ═════════════ 读到的 RESET、句柄、路由翻动与内存的回归用例 ═════════════

/// 读一次，期望是带 [`ChannelReset`] 的错误，返回它（不带的返回 `None`）。
fn read_reset(c: &mut Core, ch: u32) -> Option<ChannelReset> {
    match c.poll_read(&mut cx(), ch, &mut [0u8; 256]) {
        Poll::Ready(Err(e)) => e.get_ref().and_then(|x| x.downcast_ref::<ChannelReset>()).cloned(),
        other => panic!("read {ch}: {other:?}"),
    }
}

/// 对方 CLOSE 之后又 RESET：没读的数据丢掉了，上层读到的是这个 RESET，不是干净的 EOF。对照：只 CLOSE 的读完是 EOF。
#[tokio::test(start_paused = true)]
async fn reset_after_peer_close_reads_as_error() {
    let mut d = Duo::new();
    let ch = d.open("rpc");
    assert_eq!(write_some(&mut d.b, ch, &[7u8; 100]), 100);
    d.b.shutdown(ch).unwrap();
    d.settle();
    // 接的一方写完、CLOSE，然后 drop 句柄（a 还没 CLOSE，所以是 RESET）
    d.b.handle_dropped(ch);
    d.settle();
    assert_eq!(read_reset(&mut d.a, ch), peer_reason(""));
    assert_eq!(read_reset(&mut d.a, ch), peer_reason(""), "再读还是这个错误");
    let ch = d.open("rpc");
    assert_eq!(write_some(&mut d.b, ch, &[7u8; 100]), 100);
    d.b.shutdown(ch).unwrap();
    d.settle();
    assert_eq!(read_all(&mut d.a, ch).len(), 100);
    assert!(matches!(d.a.poll_read(&mut cx(), ch, &mut [0u8; 4]), Poll::Ready(Ok(0))));
}

/// 同上，换成会话没了（恢复窗口到点 / 违规 / 对方 END）：读到本地原因，不是 EOF。
#[tokio::test(start_paused = true)]
async fn session_lost_after_peer_close_reads_as_error() {
    let mut d = Duo::new();
    let ch = d.open("rpc");
    assert_eq!(write_some(&mut d.b, ch, &[7u8; 100]), 100);
    d.b.shutdown(ch).unwrap();
    d.settle();
    d.a.end(EndKind::Lost, Instant::now());
    assert_eq!(read_reset(&mut d.a, ch), loc(LocalReason::Lost));
}

/// 对方 OPEN 一个服务、紧接着 RESET；node 的 on_effect(Incoming) 晚一步：通道已经结束的不起处理函数、删表项
/// （`incoming_live` → `request_dropped`）。处理函数已经起了的：通道结束时任务被取消，句柄 drop 时删表项。都不漏表项。
#[tokio::test(start_paused = true)]
async fn open_reset_before_node_answer_leaves_no_entries() {
    let (mut c, id) = solo(Role::Responder);
    let mut seq = 0;
    for i in 0..1000u32 {
        let ch = 1 + 2 * i;
        seq += 1;
        inject(&mut c, id, seq, FrameKind::Open, ch, &open_frame("rpc"));
        seq += 1;
        inject(&mut c, id, seq, FrameKind::Reset, ch, b"");
        assert_eq!(accept_incoming_count(&mut c), 1);
        // node 的计时协程这时才处理 Effect::Incoming
        assert!(!c.incoming_live(ch));
        c.request_dropped(ch);
    }
    assert!(!c.is_ended());
    assert_eq!(c.open_channels(), 0);
    assert_eq!(c.chans.len(), 0, "chans 里漏下 {} 个已经结束的表项", c.chans.len());
    assert_eq!(c.undecided_handlers(), 0);
    // 处理函数已经起了：RESET 交付时取消任务；任务的 future 被 drop（OpenRequest drop）时删表项
    seq += 1;
    let ch = 2001;
    inject(&mut c, id, seq, FrameKind::Open, ch, &open_frame("rpc"));
    assert!(c.incoming_live(ch));
    let task = tokio::spawn(std::future::pending::<()>());
    c.set_handler_task(ch, task.abort_handle());
    seq += 1;
    inject(&mut c, id, seq, FrameKind::Reset, ch, b"");
    let r = tokio::time::timeout(Duration::from_secs(1), task).await.expect("没取消：处理函数一直挂着");
    assert!(r.unwrap_err().is_cancelled(), "没做决定的处理函数被取消");
    assert_eq!(c.undecided_handlers(), 1, "句柄 drop 之前照样算在 32 个里");
    c.request_dropped(ch);
    assert_eq!((c.chans.len(), c.undecided_handlers()), (0, 0));
}

/// 主控方换过一次发送路由以后，`poll_timers` 不再每毫秒醒一次（`last_switch + 5s` 过了就不算）。
#[tokio::test(start_paused = true)]
async fn driver_does_not_spin_after_a_switch() {
    let mut d = Duo::new();
    d.add_route(RouteKind::Pipe);
    d.settle();
    d.a.poll_timers(Instant::now());
    assert_eq!(d.a.send_route_kind(), Some(RouteKind::Pipe));
    d.run(Duration::from_secs(20), Duration::from_millis(500)).await;
    let now = Instant::now();
    let next = d.a.poll_timers(now);
    assert!(next >= now + Duration::from_millis(100), "计时协程 {:?} 后又要醒", next - now);
}

/// 随机打乱的多路由压力（路由随时断、在途的帧随之丢掉、随时加新路由、两个方向同时写读），
/// 检查两个方向的字节流不丢、不重、不乱。
#[tokio::test(start_paused = true)]
async fn fuzz_routes_churn_stream_integrity() {
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }
    type Routes = Vec<(RouteId, RouteId, VecDeque<Bytes>, VecDeque<Bytes>, bool)>;
    for seed in 1..=150u64 {
        let mut g = Rng(seed.wrapping_mul(0x9E3779B97F4A7C15) | 1);
        let (t, l) = (Arc::new(Timing::default()), Arc::new(Limits::default()));
        let mut a = core(Role::Initiator, &t, &l);
        let mut b = core(Role::Responder, &t, &l);
        // 每条路由：(a 端 id, b 端 id, a→b 在途, b→a 在途, 活着)
        let mut rs: Routes = vec![];
        let add = |a: &mut Core, b: &mut Core, rs: &mut Routes| {
            let now = Instant::now();
            let (ra, _) = a.attach_route(RouteKind::Relay, closer(), true, b.recv(), now);
            let (rb, _) = b.attach_route(RouteKind::Relay, closer(), false, a.recv(), now);
            rs.push((ra, rb, VecDeque::new(), VecDeque::new(), true));
        };
        add(&mut a, &mut b, &mut rs);
        // 先让 a 被确认、开一个通道
        for _ in 0..4 {
            for r in rs.iter_mut() {
                while let WriteOut::Frame { pt, ping, .. } = a.writer_next(r.0, Instant::now(), 0) {
                    if let Some(p) = ping {
                        a.ping_written(r.0, p, Instant::now());
                    }
                    b.on_frame(r.1, rf::decode(pt).unwrap(), Instant::now());
                }
                while let WriteOut::Frame { pt, ping, .. } = b.writer_next(r.1, Instant::now(), 0) {
                    if let Some(p) = ping {
                        b.ping_written(r.1, p, Instant::now());
                    }
                    a.on_frame(r.0, rf::decode(pt).unwrap(), Instant::now());
                }
            }
            if a.chans.is_empty() {
                let _ = a.poll_open(&mut cx(), "rpc", b"");
            }
            let _ = accept_incoming(&mut b);
        }
        let ch = 1u32;
        assert!(a.chans.get(&ch).is_some_and(|c| c.state == ChanState::Open), "seed {seed}: open");
        let (mut sent_ab, mut sent_ba, mut got_ab, mut got_ba) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let mut ctr: u8 = 0;
        let steps = 2500;
        for step in 0..steps + 400 {
            let finishing = step >= steps;
            let live = rs.iter().filter(|r| r.4).count();
            let op = if finishing { 1 + g.below(4) } else { g.below(12) };
            match op {
                0 if live > 0 && !finishing => {
                    // 断一条路由：在途的帧丢掉
                    let i = g.below(rs.len() as u64) as usize;
                    if rs[i].4 {
                        let now = Instant::now();
                        a.route_failed(rs[i].0, "cut", now);
                        b.route_failed(rs[i].1, "cut", now);
                        rs[i].2.clear();
                        rs[i].3.clear();
                        rs[i].4 = false;
                    }
                }
                1 | 2 => {
                    // 某条路由上 a→b 写出、投递一批
                    let i = g.below(rs.len() as u64) as usize;
                    if rs[i].4 {
                        let k = 1 + g.below(8);
                        for _ in 0..k {
                            match a.writer_next(rs[i].0, Instant::now(), 0) {
                                WriteOut::Frame { pt, ping, .. } => {
                                    if let Some(p) = ping {
                                        a.ping_written(rs[i].0, p, Instant::now());
                                    }
                                    rs[i].2.push_back(pt);
                                }
                                _ => break,
                            }
                        }
                        let k = 1 + g.below(8);
                        for _ in 0..k {
                            let Some(pt) = rs[i].2.pop_front() else { break };
                            if b.on_frame(rs[i].1, rf::decode(pt).unwrap(), Instant::now()) == ReadOut::Stop {
                                break;
                            }
                        }
                    }
                }
                3 | 4 => {
                    let i = g.below(rs.len() as u64) as usize;
                    if rs[i].4 {
                        let k = 1 + g.below(8);
                        for _ in 0..k {
                            match b.writer_next(rs[i].1, Instant::now(), 0) {
                                WriteOut::Frame { pt, ping, .. } => {
                                    if let Some(p) = ping {
                                        b.ping_written(rs[i].1, p, Instant::now());
                                    }
                                    rs[i].3.push_back(pt);
                                }
                                _ => break,
                            }
                        }
                        let k = 1 + g.below(8);
                        for _ in 0..k {
                            let Some(pt) = rs[i].3.pop_front() else { break };
                            if a.on_frame(rs[i].0, rf::decode(pt).unwrap(), Instant::now()) == ReadOut::Stop {
                                break;
                            }
                        }
                    }
                }
                5 | 6 if !finishing => {
                    let n = 1 + g.below(3000) as usize;
                    let data: Vec<u8> = (0..n)
                        .map(|_| {
                            ctr = ctr.wrapping_add(1);
                            ctr
                        })
                        .collect();
                    let w = write_some(&mut a, ch, &data);
                    sent_ab.extend_from_slice(&data[..w]);
                    // 没写进去的「退回」计数器（保证序列连续）
                    ctr = ctr.wrapping_sub((n - w) as u8);
                }
                7 if !finishing => {
                    let n = 1 + g.below(3000) as usize;
                    let data: Vec<u8> = (0..n).map(|i| (i as u8) ^ 0x5a ^ (sent_ba.len() as u8).wrapping_add(i as u8)).collect();
                    let w = write_some(&mut b, ch, &data);
                    sent_ba.extend_from_slice(&data[..w]);
                }
                8 | 9 => {
                    got_ab.extend(read_all(&mut b, ch));
                    got_ba.extend(read_all(&mut a, ch));
                }
                10 if !finishing => {
                    if live < 4 {
                        add(&mut a, &mut b, &mut rs);
                    }
                }
                _ => {
                    tokio::time::advance(Duration::from_millis(20)).await;
                    let now = Instant::now();
                    a.poll_timers(now);
                    b.poll_timers(now);
                }
            }
            if rs.iter().filter(|r| r.4).count() == 0 {
                add(&mut a, &mut b, &mut rs);
            }
            assert!(
                a.ended_kind.is_none() && b.ended_kind.is_none(),
                "seed {seed} step {step}: ended {:?} {:?}",
                a.ended_kind,
                b.ended_kind
            );
            assert!(sent_ab.starts_with(&got_ab), "seed {seed} step {step}: a→b 乱了/重了");
            assert!(sent_ba.starts_with(&got_ba), "seed {seed} step {step}: b→a 乱了/重了");
        }
        // 收尾：抽干
        for _ in 0..200 {
            for r in rs.iter_mut().filter(|r| r.4) {
                while let WriteOut::Frame { pt, ping, .. } = a.writer_next(r.0, Instant::now(), 0) {
                    if let Some(p) = ping {
                        a.ping_written(r.0, p, Instant::now());
                    }
                    r.2.push_back(pt);
                }
                while let Some(pt) = r.2.pop_front() {
                    b.on_frame(r.1, rf::decode(pt).unwrap(), Instant::now());
                }
                while let WriteOut::Frame { pt, ping, .. } = b.writer_next(r.1, Instant::now(), 0) {
                    if let Some(p) = ping {
                        b.ping_written(r.1, p, Instant::now());
                    }
                    r.3.push_back(pt);
                }
                while let Some(pt) = r.3.pop_front() {
                    a.on_frame(r.0, rf::decode(pt).unwrap(), Instant::now());
                }
            }
            got_ab.extend(read_all(&mut b, ch));
            got_ba.extend(read_all(&mut a, ch));
            tokio::time::advance(Duration::from_millis(150)).await;
            let now = Instant::now();
            a.poll_timers(now);
            b.poll_timers(now);
        }
        assert!(a.ended_kind.is_none() && b.ended_kind.is_none(), "seed {seed}: ended");
        assert_eq!(got_ab.len(), sent_ab.len(), "seed {seed}: a→b 丢了");
        assert!(got_ab == sent_ab, "seed {seed}: a→b 内容不对");
        assert_eq!(got_ba.len(), sent_ba.len(), "seed {seed}: b→a 丢了");
        assert!(got_ba == sent_ba, "seed {seed}: b→a 内容不对");
        assert_eq!(a.acked(), a.next_seq, "seed {seed}: a 没被确认完");
        assert_eq!(b.acked(), b.next_seq, "seed {seed}: b 没被确认完");
    }
}

/// 进重排缓冲的会话帧要拷成自己的一块（正好帧长），不能留着解密明文的切片：切片拖着整块解密缓冲
/// （容量是整条 Noise 消息的长度）和 `Bytes` 的共享头，实际内存最坏约是计量的 3.1 倍。按真的解密路径造明文（`noise::open`
/// 按 `ct.len()` 分配、截掉 16 字节标签），存进去的那块不能落在这块明文里。这是不用计数分配器的确定性守卫，平时就跑；
/// 比例本身由下面单独跑的 `mem_reorder_frame_size_sweep` 断言。
#[tokio::test(start_paused = true)]
async fn reorder_stores_own_copy_not_a_slice_of_the_decrypt_buffer() {
    let (mut c, id) = solo(Role::Responder);
    let frame = sf::encode(FrameKind::Data, 1, &[7u8; 59]);
    let pt = rf::encode_sess(3, 0, &frame);
    let mut v = vec![0u8; pt.len() + 16];
    v[..pt.len()].copy_from_slice(&pt);
    v.truncate(pt.len());
    let buf = Bytes::from(v);
    let keep = buf.clone();
    assert_eq!(c.on_frame(id, rf::decode(buf).unwrap(), Instant::now()), ReadOut::Continue);
    let stored = c.reorder.get(&3).expect("seq 3 跳过了 recv + 1，进重排缓冲");
    assert_eq!(stored, &frame);
    let (lo, hi) = (keep.as_ptr() as usize, keep.as_ptr() as usize + keep.len());
    let p = stored.as_ptr() as usize;
    assert!(p < lo || p >= hi, "重排缓冲里存的是解密明文的切片");
}

/// 「用计数的分配器量实际内存和计量之比」。1 字节 DATA 塞满重排缓冲、重传缓冲，打印比例、断言不超过
/// [`MEM_RATIO_MAX`]。计数分配器是全局的，并行跑的别的测试也在分配，所以只能单独跑：
/// `cargo test -p pa-link session::tests::mem_ -- --ignored --test-threads=1 --nocapture`。
#[tokio::test(start_paused = true)]
#[ignore = "全局计数分配器：单独跑，见注释"]
async fn mem_reorder_and_retx_vs_meter() {
    use crate::counting_alloc::{COUNT, LIVE};
    use std::sync::atomic::Ordering::SeqCst;
    // 重排：按真的解密路径造明文（noise::open 分配 ct.len()、截掉 16 字节标签，再切出会话帧）
    let (mut c, id) = solo(Role::Responder);
    let (b0, n0) = (LIVE.load(SeqCst), COUNT.load(SeqCst));
    let mut seq = 2;
    while c.reorder_usage() + 64 <= REORDER_MAX {
        let pt = rf::encode_sess(seq, 0, &sf::encode(FrameKind::Data, 1, &[0u8]));
        let mut v = vec![0u8; pt.len() + 16];
        v[..pt.len()].copy_from_slice(&pt);
        v.truncate(pt.len());
        drop(pt);
        let f = rf::decode(Bytes::from(v)).unwrap();
        assert_eq!(c.on_frame(id, f, Instant::now()), ReadOut::Continue);
        seq += 1;
    }
    let (used, cnt) = (LIVE.load(SeqCst) - b0, COUNT.load(SeqCst) - n0);
    eprintln!(
        "reorder: frames {}, meter {}, heap {} B ({:.2}x), allocations {}",
        seq - 2,
        c.reorder_usage(),
        used,
        used as f64 / c.reorder_usage() as f64,
        cnt
    );
    assert!(used as f64 <= MEM_RATIO_MAX * c.reorder_usage() as f64, "重排缓冲 {used} B，计量 {}", c.reorder_usage());
    // 重传：1 字节 DATA 写满普通额度
    let mut d = Duo::new();
    let ch = d.open("rpc");
    d.drop_ab[0] = true;
    let (b1, n1) = (LIVE.load(SeqCst), COUNT.load(SeqCst));
    let mut k = 0;
    while let Poll::Ready(Ok(1)) = d.a.poll_write(&mut cx(), ch, &[1u8]) {
        k += 1;
    }
    let (used, cnt) = (LIVE.load(SeqCst) - b1, COUNT.load(SeqCst) - n1);
    let (normal, _) = d.a.retx_usage();
    eprintln!("retx: frames {k}, meter {normal}, heap {used} B ({:.2}x), allocations {cnt}", used as f64 / normal as f64);
    assert!(used as f64 <= MEM_RATIO_MAX * normal as f64, "重传缓冲 {used} B，计量 {normal}");
}

/// 计数分配器量出来的实际内存（只按 Layout 计，不含 malloc 的取整和块头）最多是计量的几倍。现在实测最坏是
/// 重排缓冲、帧长正好 64 字节（DATA 内容 59 字节）的 2.22 倍（每帧拷出来的 64 字节加 `BTreeMap` 的槽位约 76 字节）；
/// 修之前同一档 3.11 倍。内存预算按 malloc 的开销再留余量，配机器内存按 2.5 倍。
const MEM_RATIO_MAX: f64 = 2.3;

/// 重排缓冲的实际内存和计量之比，按会话帧大小扫一遍（对方选帧长），每一档都不超过 [`MEM_RATIO_MAX`]（
/// 最坏的是 59 字节那一档）。只能单独跑，同上。
#[tokio::test(start_paused = true)]
#[ignore = "全局计数分配器：单独跑，见 mem_reorder_and_retx_vs_meter 的注释"]
async fn mem_reorder_frame_size_sweep() {
    use crate::counting_alloc::LIVE;
    use std::sync::atomic::Ordering::SeqCst;
    for content in [1usize, 30, 59, 60, 100, 200, 1000, 8000] {
        let (mut c, id) = solo(Role::Responder);
        let b0 = LIVE.load(SeqCst);
        let fl = sf::meter(SFRAME_HDR + content);
        let mut seq = 2;
        while c.reorder_usage() + fl <= REORDER_MAX {
            let pt = rf::encode_sess(seq, 0, &sf::encode(FrameKind::Data, 1, &vec![0u8; content]));
            let mut v = vec![0u8; pt.len() + 16];
            v[..pt.len()].copy_from_slice(&pt);
            v.truncate(pt.len());
            drop(pt);
            let f = rf::decode(Bytes::from(v)).unwrap();
            assert_eq!(c.on_frame(id, f, Instant::now()), ReadOut::Continue);
            seq += 1;
        }
        let used = LIVE.load(SeqCst) - b0;
        eprintln!(
            "reorder DATA content {content:>5} B: frames {:>6}, meter {:>8}, heap {:>9} B ({:.2}x)",
            seq - 2,
            c.reorder_usage(),
            used,
            used as f64 / c.reorder_usage() as f64
        );
        assert!(
            used as f64 <= MEM_RATIO_MAX * c.reorder_usage() as f64,
            "DATA 内容 {content} B：重排缓冲 {used} B，计量 {}",
            c.reorder_usage()
        );
        drop(c);
    }
}

/// 「会话拆了还攥着的句柄」：会话结束了、`Core` 还被句柄拖着（`OpenRequest`、`Channel`
/// 拿着 `Arc<Sess>`）时，堆上还留着多少。修之前 `Core::finish` 用 `VecDeque::clear` 清重传缓冲、不还容量：会话活着时
/// 重传缓冲最多攒过多少帧，结束以后就留着多少个槽位（每个 `size_of::<RetxEntry>()` 字节），攒满普通额度的约 5.5 MiB。
/// 修之后结束时还容量（确定性的回归用例是 `ended_session_returns_capacity_peer_can_grow`），三档应该差不多。
/// 三档：建好就结束；对方不确认、普通额度用 1 字节 DATA 写满（65,536 帧）再结束；再加一个控制帧（65,537 帧）。
/// 打印各档的残留，断言不超过「结束以后的槽位数 × 每个槽位 + 16 KiB」（内存预算按这个估）。只能单独跑，同
/// `mem_reorder_and_retx_vs_meter`：`cargo test -p pa-link session::tests::mem_ -- --ignored --test-threads=1 --nocapture`。
#[tokio::test(start_paused = true)]
#[ignore = "全局计数分配器：单独跑，见 mem_reorder_and_retx_vs_meter 的注释"]
async fn mem_ended_session_residual() {
    use crate::counting_alloc::LIVE;
    use std::sync::atomic::Ordering::SeqCst;
    let slot = size_of::<RetxEntry>();
    eprintln!("size_of: Core {} B，Sess {} B（含 Core），RetxEntry {slot} B", size_of::<Core>(), size_of::<crate::node::sess::Sess>());
    for (fill, ctrl) in [(false, false), (true, false), (true, true)] {
        let (t, l) = (Arc::new(Timing::default()), Arc::new(Limits::default()));
        let mut d = Duo::new();
        let ch = d.open("rpc");
        let ch2 = d.open("rpc");
        d.drop_ab[0] = true;
        if fill {
            while let Poll::Ready(Ok(1)) = d.a.poll_write(&mut cx(), ch, &[1u8]) {}
        }
        if ctrl {
            d.a.local_reset(ch2, "x");
        }
        let (frames, grown) = (d.a.retx.len(), d.a.retx.capacity());
        assert!(grown >= frames);
        d.a.end(EndKind::Lost, Instant::now());
        // 生产上 Effect、事件由计时协程取走，路由在读写协程退出时摘掉（`route_removed`）
        d.a.effects.clear();
        let _ = d.a.take_events();
        for (ra, _) in d.r.clone() {
            d.a.route_removed(ra);
        }
        let spare = core(Role::Initiator, &t, &l);
        let before = LIVE.load(SeqCst);
        let ended = std::mem::replace(&mut d.a, spare);
        let slots = ended.retx.capacity();
        drop(ended);
        let residual = before - LIVE.load(SeqCst);
        eprintln!("重传缓冲攒过 {frames} 帧（{grown} 个槽位）：结束以后留着 {slots} 个槽位，丢掉这个 Core 放掉堆上 {residual} B");
        assert!(residual <= (slots * slot + 16 * 1024) as isize, "攒过 {frames} 帧：残留 {residual} B，槽位 {slots} 个");
    }
}

/// 「会话拆了以后处理函数还攥着的句柄」：会话结束以后 `Core` 还可能被句柄拖着，会话预留已经
/// 放回，活着时被对方撑大的集合要还容量，不能只清内容。修之前 `Core::finish` 用 `retx.clear()`：对方不确认、重传缓冲
/// 攒满普通额度（65,536 帧）以后结束，留着 65,536 个槽位（约 5.5 MiB，见 `mem_ended_session_residual`）。逐个看：
/// 重传缓冲、通道表、接收缓冲（以 RESET 结束的；两边 CLOSE 结束、之后读空的）、路由表、事件队列。
#[tokio::test(start_paused = true)]
async fn ended_session_returns_capacity_peer_can_grow() {
    use crate::types::AttemptId;
    use crate::wire::json::{CandKind, Ctrl};
    let mut d = Duo::new();
    // 和 W 无关：W 固定在上限 64 KiB（改成自适应之前的默认），一窗写完、不等 100ms 的延迟确认
    d.a.pin_w_max();
    d.b.pin_w_max();
    for _ in 0..4 {
        d.add_route(RouteKind::Relay);
    }
    d.settle();
    // 通道表：开 40 个、放掉 20 个（句柄 drop 删掉表项，容量留着）；剩下的 20 个里 18 个在会话结束以后才放
    let chs: Vec<u32> = (0..40).map(|_| d.open("rpc")).collect();
    let (keep, closed) = (chs[0], chs[1]);
    for &ch in &chs[20..] {
        d.a.handle_dropped(ch);
    }
    d.settle();
    // b 的接收缓冲：两个通道上 a 各写 96 KiB；closed 再两边 CLOSE、b 读空，keep 上 b 一直不读
    let data = vec![7u8; 32 * 1024];
    for ch in [keep, closed] {
        let mut sent = 0;
        for _ in 0..1000 {
            if sent == data.len() * 3 {
                break;
            }
            let n = (data.len() * 3 - sent).min(data.len());
            match d.a.poll_write(&mut cx(), ch, &data[..n]) {
                Poll::Ready(Ok(n)) => sent += n,
                Poll::Pending => {
                    d.settle();
                }
                Poll::Ready(Err(e)) => panic!("write: {e}"),
            }
        }
        assert_eq!(sent, 96 * 1024);
    }
    d.a.shutdown(closed).unwrap();
    d.settle();
    d.b.shutdown(closed).unwrap();
    d.settle();
    assert!(d.b.chans[&closed].ended() && d.b.chans[&closed].buf.len() == 96 * 1024, "两边 CLOSE 结束了、还没读");
    let mut out = vec![0u8; 8 * 1024];
    while let Poll::Ready(Ok(n)) = d.b.poll_read(&mut cx(), closed, &mut out) {
        if n == 0 {
            break;
        }
    }
    assert_eq!(d.b.chans[&closed].buf.capacity(), 0, "两边 CLOSE 结束、读空了：接收缓冲还容量");
    assert_eq!(d.b.chans[&keep].buf.len(), 96 * 1024);
    // 事件队列：对方灌 100 个 cand
    for i in 0..100u8 {
        let j = Ctrl::cand_json(AttemptId([i; 8]), &[0x5a; 32], &[(CandKind::Host, "192.0.2.7:4433".parse().unwrap())], None);
        assert!(d.b.send_ctrl(j));
        d.settle();
    }
    // 重传缓冲：对方不确认，1 字节 DATA 写满普通额度
    d.drop_ab.fill(true);
    while let Poll::Ready(Ok(1)) = d.a.poll_write(&mut cx(), keep, &[1u8]) {}
    let grown = (d.a.retx.capacity(), d.a.chans.capacity(), d.a.routes.capacity(), d.a.events.capacity());
    assert!(grown.0 >= 65_536 && grown.1 >= 40 && grown.2 >= 5 && grown.3 >= PEER_CTRL_EVENTS_MAX, "活着时撑大了：{grown:?}");
    d.a.end(EndKind::Lost, Instant::now());
    d.b.end(EndKind::Lost, Instant::now());
    // 生产上计时协程最后一圈取走事件，路由的读写协程退出时摘掉路由
    let _ = d.a.take_events();
    for (ra, rb) in d.r.clone() {
        d.a.route_removed(ra);
        d.b.route_removed(rb);
    }
    assert_eq!(d.a.retx.capacity(), 0, "重传缓冲");
    let (n, cap) = (d.a.chans.len(), d.a.chans.capacity());
    assert!(n == 20 && cap < grown.1, "结束时按还活着的句柄收缩：剩 {n} 个表项，容量 {cap}（结束前 {}）", grown.1);
    // 句柄在会话结束以后陆续 drop（取消是异步的、服务过一会儿才放）：通道表跟着收缩
    for &ch in &chs[2..20] {
        d.a.handle_dropped(ch);
    }
    assert!(d.a.chans.capacity() <= 7, "句柄放了以后：剩 {} 个表项，容量 {}", d.a.chans.len(), d.a.chans.capacity());
    assert_eq!(d.a.routes.capacity(), 0, "路由表");
    assert_eq!(d.a.events.capacity(), 0, "事件队列");
    assert_eq!(d.b.chans[&keep].buf.capacity(), 0, "以 RESET 结束的通道：接收缓冲");
    assert_eq!(d.b.routes.capacity(), 0, "b 的路由表");
}

// ═════════════ 额度、取消、交付检查、本地原因与 END ═════════════

fn solo_with(role: Role, lim: Limits) -> (Core, RouteId) {
    let (t, l) = (Arc::new(Timing::default()), Arc::new(lim));
    let mut c = core(role, &t, &l);
    let (id, _) = c.attach_route(RouteKind::Relay, closer(), role == Role::Initiator, 0, Instant::now());
    c.on_frame(id, RouteFrame::Ping { id: 1, ts_ms: 0 }, Instant::now());
    while let WriteOut::Frame { .. } = c.writer_next(id, Instant::now(), 0) {}
    (c, id)
}

fn open_frame_p(svc: &str, params: &[u8]) -> Vec<u8> {
    let mut v = open_frame(svc);
    v.extend_from_slice(params);
    v
}

/// 重传缓冲里的 REJECT 原因，按 `seq` 的先后。
fn rejects_in_retx(c: &Core) -> Vec<Bytes> {
    c.retx.iter().filter(|e| e.kind == FrameKind::Reject).map(|e| e.frame.slice(5..)).collect()
}

fn open_now(c: &mut Core) -> (u32, oneshot::Receiver<OpenOutcome>) {
    match c.poll_open(&mut cx(), "rpc", b"") {
        Poll::Ready(Ok(v)) => v,
        other => panic!("open: {other:?}"),
    }
}

/// 把 a 的普通额度压满（中间不抽写协程）：16 个通道各写 8 块，再用 1 字节的 DATA 填到放不下最小的一帧。返回这 16 个通道。
fn fill_normal(d: &mut Duo) -> Vec<u32> {
    let chs: Vec<u32> = (0..16).map(|_| d.open("rpc")).collect();
    let chunk = vec![9u8; 32763];
    'fill: for &ch in &chs {
        for _ in 0..8 {
            match d.a.poll_write(&mut cx(), ch, &chunk) {
                Poll::Ready(Ok(_)) => {}
                Poll::Pending => break 'fill,
                other => panic!("{other:?}"),
            }
        }
    }
    let last = *chs.last().unwrap();
    while let Poll::Ready(Ok(1)) = d.a.poll_write(&mut cx(), last, &[1u8]) {}
    assert!(d.a.retx_usage().0 + METER_MIN > RETX_NORMAL, "普通额度满了");
    chs
}

/// 本端普通额度满着，对方循环「OPEN → 本端 ACCEPT →
/// 对方 RESET」：等普通额度的 ACCEPT 不随 OPEN 的个数增长（对方的 RESET 交付时就撤掉，预留同时释放）；额度空出来以后，
/// 也不给这些已经结束的通道补发 ACCEPT、RESET。RESET 正好落在「ACCEPT 等着分 `seq`」的时候。
#[tokio::test(start_paused = true)]
async fn accept_waiting_for_quota_withdrawn_when_peer_resets() {
    let mut d = Duo::new();
    d.tick(Duration::from_millis(150)).await;
    fill_normal(&mut d);
    let (ra, rb) = d.r[0];
    let mut peer_chs = vec![];
    for _ in 0..100 {
        let (ch, _rx) = open_now(&mut d.b);
        peer_chs.push(ch);
        let out = Duo::drain(&mut d.b, rb);
        Duo::feed(&mut d.a, ra, &out);
        assert_eq!(accept_incoming_count(&mut d.a), 1);
        let mut reserved = 0;
        assert!(
            d.a.poll_accept(&mut cx(), ch, b"", &mut || {
                reserved += 1;
                true
            })
            .is_pending()
        );
        assert_eq!((reserved, d.a.accept_queue.len()), (1, 1), "登记了、在等普通额度");
        d.b.local_reset(ch, "timeout");
        let out = Duo::drain(&mut d.b, rb);
        Duo::feed(&mut d.a, ra, &out);
        assert!(d.a.accept_queue.is_empty(), "对方的 RESET 交付时撤掉登记的 ACCEPT");
        assert_eq!(d.a.effects.iter().filter(|e| matches!(e, Effect::ReleaseChannel)).count(), 1, "预留同时释放");
        d.a.effects.clear();
        assert!(matches!(acc(&mut d.a, ch, b""), Poll::Ready(Err(AcceptErr::Ended(Some(ChannelReset::Peer(_)))))));
        d.a.request_dropped(ch);
    }
    assert_eq!(d.a.chans.len(), 16, "只剩本端开的 16 个通道");
    // 额度空出来：不补发
    let before = d.log_ab[0].len();
    d.settle();
    d.tick(Duration::from_millis(150)).await;
    d.tick(Duration::from_millis(150)).await;
    let late: Vec<FrameKind> = d.log_ab[0][before..]
        .iter()
        .filter_map(|f| match f {
            RouteFrame::Sess { frame, .. } if peer_chs.contains(&u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]])) => {
                FrameKind::from_u8(frame[0])
            }
            _ => None,
        })
        .collect();
    assert!(late.is_empty(), "给已经结束的通道补发了 {late:?}");
    assert!(ended(&d.a).is_none() && ended(&d.b).is_none());
}

/// 普通额度满着，写调用等着（Pending）时被取消 = 这一帧不发、不扣 credit、不占 `seq`；
/// 接着 `shutdown()`，额度空出来以后对方先收到之前写成功的 DATA、再收到 CLOSE，不判违规；取消以后重写同一段，对方收到的
/// 字节不重复；反复取消、重写，等普通额度的 DATA 始终是 0 帧，等着的唤醒也只留一个。
#[tokio::test(start_paused = true)]
async fn write_cancelled_before_seq_is_withdrawn() {
    let mut d = Duo::new();
    // 和 W 无关：W 固定在上限 64 KiB（改成自适应之前的默认），一窗写完、不等 100ms 的延迟确认
    d.a.pin_w_max();
    d.b.pin_w_max();
    let t = d.open("rpc");
    let t2 = d.open("rpc");
    d.tick(Duration::from_millis(150)).await;
    assert_eq!(write_some(&mut d.a, t, b"hello"), 5);
    fill_normal(&mut d);
    let (seq0, sent0, retx0) = (d.a.next_seq, d.a.chans[&t].sent_total, d.a.retx.len());
    assert!(d.a.poll_write(&mut cx(), t, b"world").is_pending());
    // `Waker::noop()` 之间 `will_wake` 不一定成立，用一个真的唤醒（同一个任务的唤醒是同一个指针）
    struct Wakes(std::sync::atomic::AtomicU32);
    impl std::task::Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
    let wakes = Arc::new(Wakes(Default::default()));
    let task = Waker::from(wakes.clone());
    let waiting = d.a.quota_waiters.len();
    for _ in 0..10 {
        assert!(d.a.poll_write(&mut Context::from_waker(&task), t2, b"once").is_pending());
    }
    assert_eq!((d.a.next_seq, d.a.chans[&t].sent_total, d.a.retx.len()), (seq0, sent0, retx0), "没分 seq、没扣 credit、没入缓冲");
    assert_eq!(d.a.quota_waiters.len(), waiting + 1, "同一个任务反复 poll 只留一个唤醒");
    d.a.shutdown(t).unwrap();
    d.settle();
    d.tick(Duration::from_millis(150)).await;
    d.settle();
    assert_eq!(wakes.0.load(std::sync::atomic::Ordering::SeqCst), 1, "额度空出来时唤醒一次");
    assert_eq!(read_all(&mut d.b, t), b"hello");
    assert!(matches!(d.b.poll_read(&mut cx(), t, &mut [0u8; 8]), Poll::Ready(Ok(0))), "DATA 之后是 CLOSE");
    assert_eq!(write_some(&mut d.a, t2, b"once"), 4);
    d.settle();
    assert_eq!(read_all(&mut d.b, t2), b"once", "重写的字节只到一次");
    assert!(ended(&d.a).is_none() && ended(&d.b).is_none());
}

/// 给 OPEN 分 `seq` 和本端进入结束中撞在一起：在等普通额度的 Dial 这时不分
/// `seq`、不发 OPEN，拿到 `Unavailable(closing)`（node 在别的会话上重试），名额放掉，预留留在 `st` 里由调用方放。
#[tokio::test(start_paused = true)]
async fn open_seq_not_assigned_once_closing() {
    let mut d = Duo::new();
    d.tick(Duration::from_millis(150)).await;
    fill_normal(&mut d);
    let opens = |c: &Core| c.retx.iter().filter(|e| e.kind == FrameKind::Open).count();
    let before = opens(&d.a);
    let mut st = DialSlot::default();
    d.a.dial_begin();
    let mut reserves = 0;
    assert!(
        d.a.poll_open_slot(&mut cx(), "rpc", b"", &mut st, &mut || {
            reserves += 1;
            true
        })
        .is_pending()
    );
    assert!(st.slot && st.reserved && reserves == 1, "占了名额、预留了，在等普通额度");
    d.a.begin_end("idle", Instant::now());
    let r = d.a.poll_open_slot(&mut cx(), "rpc", b"", &mut st, &mut || panic!("不再预留"));
    assert!(matches!(r, Poll::Ready(Err(OpenErr::Unavailable(LocalReason::Closing)))), "{r:?}");
    assert!(!st.slot && st.reserved);
    assert_eq!(d.a.open_slots, 0);
    d.a.dial_end(false);
    assert_eq!(opens(&d.a), before, "OPEN 没分 seq");
}

/// 交付 OPEN 的检查先后。不在结束中：服务名没注册（或字符不合规）、又撞上通道数上限 →
/// `nosvc`；参数不是 JSON（含非 UTF-8）、又撞上上限 → `bad`；结束中：没注册、撞上上限都回 `closing`。
#[tokio::test(start_paused = true)]
async fn delivery_checks_in_order() {
    let (mut c, id) = solo_with(Role::Responder, Limits { channels_open: 1, ..Limits::default() });
    c.svc_known = Some(Arc::new(|s: &str, _: &[u8]| s == "rpc"));
    let mut seq = 0;
    let mut open = |c: &mut Core, ch: u32, f: Vec<u8>| {
        seq += 1;
        assert_eq!(inject(c, id, seq, FrameKind::Open, ch, &f), ReadOut::Continue, "OPEN {ch}");
    };
    open(&mut c, 1, open_frame("rpc"));
    assert_eq!(accept_incoming_count(&mut c), 1, "到上限了");
    open(&mut c, 3, open_frame("nope"));
    open(&mut c, 5, open_frame_p("rpc", b"{bad"));
    open(&mut c, 7, open_frame_p("rpc", b"\"\xff\xfe\""));
    open(&mut c, 9, open_frame("Rpc"));
    open(&mut c, 11, open_frame("rpc"));
    c.begin_end("idle", Instant::now());
    open(&mut c, 13, open_frame("nope"));
    open(&mut c, 15, open_frame("rpc"));
    assert_eq!(accept_incoming_count(&mut c), 0);
    let want: Vec<Bytes> =
        ["nosvc", "bad", "bad", "nosvc", "limit", "closing", "closing"].iter().map(|s| Bytes::from_static(s.as_bytes())).collect();
    assert_eq!(rejects_in_retx(&c), want);
    assert!(!c.is_ended());
}

/// 对方发来的 OPEN 参数里有非 UTF-8 的字节：回 REJECT `bad`，不交给处理函数，会话照常。
#[tokio::test(start_paused = true)]
async fn open_params_not_utf8_rejected_bad() {
    let (mut c, id) = solo(Role::Responder);
    assert_eq!(inject(&mut c, id, 1, FrameKind::Open, 1, &open_frame_p("rpc", b"\"\xff\xfe\"")), ReadOut::Continue);
    assert_eq!(accept_incoming_count(&mut c), 0);
    assert_eq!(rejects_in_retx(&c), vec![Bytes::from_static(b"bad")]);
    assert_eq!(inject(&mut c, id, 2, FrameKind::Open, 3, &open_frame_p("rpc", "\"é\"".as_bytes())), ReadOut::Continue);
    assert_eq!(accept_incoming_count(&mut c), 1, "合法的 UTF-8 照常交给处理函数");
}

/// 结束中第 17 个等回应的 OPEN 判违规（控制额度满着，REJECT `closing` 都在待发区里等）。
#[tokio::test(start_paused = true)]
async fn closing_17th_waiting_open_is_violation() {
    let (mut c, id) = solo(Role::Responder);
    fill_ctrl(&mut c);
    c.begin_end("idle", Instant::now());
    for i in 0..16u32 {
        assert_eq!(inject(&mut c, id, i as u64 + 1, FrameKind::Open, 1 + 2 * i, &open_frame("rpc")), ReadOut::Continue);
    }
    assert_eq!(c.pending.rejects(), 16);
    assert_eq!(inject(&mut c, id, 17, FrameKind::Open, 33, &open_frame("rpc")), ReadOut::Stop);
    assert!(matches!(ended(&c), Some(EndKind::Proto(_))));
}

/// 本端不在结束中时收到 REJECT `closing`（对方不守规矩：会话层的 `reject` 不查保留词，node 的
/// `OpenRequest::reject` 才查）：报「被拒（closing）」、不重试。对照见 `closing_session_rejects_open_with_closing`。
#[tokio::test(start_paused = true)]
async fn reject_closing_retries_only_when_locally_closing() {
    let mut d = Duo::new();
    let (ch, mut rx) = open_now(&mut d.a);
    d.settle();
    assert_eq!(accept_incoming_count(&mut d.b), 1);
    d.b.reject(ch, "closing").unwrap();
    d.settle();
    match rx.try_recv() {
        Ok(OpenOutcome::Rejected { reason, retry }) => assert!(reason == "closing" && !retry, "{reason} {retry}"),
        other => panic!("{other:?}"),
    }
}

/// 「本地原因」每一行一个用例，上层拿到的是表里那个词；对方 RESET 帧里写 `lost`，上层拿到的是
/// `Peer("lost")`，不和本地的 `lost` 混。
#[tokio::test(start_paused = true)]
async fn local_reason_table_rows() {
    let rows = [
        (EndKind::Lost, LocalReason::Lost),
        (EndKind::Revoked, LocalReason::Revoked),
        (EndKind::NewInc, LocalReason::Replaced),
        (EndKind::PeerRevoked, LocalReason::PeerRevoked),
        (EndKind::PeerNewInc, LocalReason::PeerNewInc),
        (EndKind::Frozen, LocalReason::Roster),
        (EndKind::Proto("x".into()), LocalReason::Proto),
        (EndKind::Normal, LocalReason::Closing),
        (EndKind::Exit, LocalReason::Closing),
        (EndKind::Void(VoidBy::Bye(Some(ByeReason::Revoked))), LocalReason::PeerRevoked),
        (EndKind::Void(VoidBy::Bye(Some(ByeReason::NewInc))), LocalReason::PeerNewInc),
        (EndKind::Void(VoidBy::Bye(Some(ByeReason::Roster))), LocalReason::Roster),
        (EndKind::Void(VoidBy::Bye(Some(ByeReason::Lost))), LocalReason::Lost),
        (EndKind::Void(VoidBy::Bye(Some(ByeReason::Busy))), LocalReason::Lost),
        (EndKind::Void(VoidBy::Bye(None)), LocalReason::Lost),
        (EndKind::Void(VoidBy::Route), LocalReason::Lost),
    ];
    for (kind, want) in rows {
        let mut d = Duo::new();
        let ch = d.open("rpc");
        d.a.end(kind.clone(), Instant::now());
        assert_eq!(read_reset(&mut d.a, ch), loc(want), "{kind:?}");
        assert_eq!(d.a.chan_reset_reason(ch), loc(want), "{kind:?}");
    }
    // closing：会话进入结束中时打开的通道
    let mut d = Duo::new();
    let ch = d.open("rpc");
    d.a.begin_end("idle", Instant::now());
    assert_eq!(read_reset(&mut d.a, ch), loc(LocalReason::Closing));
    // 对方帧里的 lost
    let mut d = Duo::new();
    let ch = d.open("rpc");
    d.b.local_reset(ch, "lost");
    d.settle();
    assert_eq!(read_reset(&mut d.a, ch), peer_reason("lost"));
    // bad：本端开的通道，对方的 ACCEPT 结果格式错，本端发 RESET bad
    let (mut c, id) = solo(Role::Initiator);
    let (ch, mut rx) = open_now(&mut c);
    while let WriteOut::Frame { .. } = c.writer_next(id, Instant::now(), 0) {}
    assert_eq!(inject(&mut c, id, 1, FrameKind::Accept, ch, b"{bad"), ReadOut::Continue);
    assert!(matches!(rx.try_recv(), Ok(OpenOutcome::Reset(r)) if r == ChannelReset::Local(LocalReason::Bad)));
    let resets: Vec<Bytes> = c.retx.iter().filter(|e| e.kind == FrameKind::Reset).map(|e| e.frame.slice(5..)).collect();
    assert_eq!(resets, vec![Bytes::from_static(b"bad")]);
    assert!(!c.is_ended());
}

/// `new` 被确认之前对方的第一个传输消息是 BYE（不管什么原因）：对方没建这个会话、没交付过
/// 任何会话帧，写出去过的 OPEN 也按「对方没交付过」自动重试（Unsent），本地原因按 BYE 映射。路由不是因为收到 BYE 关的
/// （承载断开）：写出去过的 OPEN 报 RESET `lost`、不重试。
#[tokio::test(start_paused = true)]
async fn void_by_bye_makes_written_open_retryable() {
    let (t, l) = (Arc::new(Timing::default()), Arc::new(Limits::default()));
    for (reason, want) in [
        (&b"busy"[..], LocalReason::Lost),
        (b"roster", LocalReason::Roster),
        (b"lost", LocalReason::Lost),
        (b"revoked", LocalReason::PeerRevoked),
        (b"newinc", LocalReason::PeerNewInc),
    ] {
        let mut c = core(Role::Initiator, &t, &l);
        let (id, _) = c.attach_route(RouteKind::Relay, closer(), true, 0, Instant::now());
        let (_, mut rx) = open_now(&mut c);
        while let WriteOut::Frame { .. } = c.writer_next(id, Instant::now(), 0) {}
        assert!(c.max_written() >= 1, "OPEN 写出去了");
        assert_eq!(c.on_frame(id, RouteFrame::Bye { reason: Bytes::copy_from_slice(reason) }, Instant::now()), ReadOut::Stop);
        assert!(matches!(ended(&c), Some(EndKind::Void(VoidBy::Bye(_)))), "{:?}", ended(&c));
        match rx.try_recv() {
            Ok(OpenOutcome::Unsent(r)) => assert_eq!(r, ChannelReset::Local(want), "{}", String::from_utf8_lossy(reason)),
            other => panic!("{}: {other:?}", String::from_utf8_lossy(reason)),
        }
    }
    let mut c = core(Role::Initiator, &t, &l);
    let (id, _) = c.attach_route(RouteKind::Relay, closer(), true, 0, Instant::now());
    let (_, mut rx) = open_now(&mut c);
    while let WriteOut::Frame { .. } = c.writer_next(id, Instant::now(), 0) {}
    c.route_failed(id, "cut", Instant::now());
    assert_eq!(ended(&c), Some(EndKind::Void(VoidBy::Route)));
    assert!(matches!(rx.try_recv(), Ok(OpenOutcome::Reset(r)) if r == ChannelReset::Local(LocalReason::Lost)));
}

/// 结束中收到 ACCEPT（对方在进入结束中之前回的）：Dial 报「通道被 RESET（closing）」、不重试，
/// 会话照常收尾。
#[tokio::test(start_paused = true)]
async fn accept_arriving_in_closing_resets_with_closing() {
    let mut d = Duo::new();
    d.tick(Duration::from_millis(150)).await;
    let (ra, rb) = d.r[0];
    let (ch, mut rx) = open_now(&mut d.a);
    let out = Duo::drain(&mut d.a, ra);
    Duo::feed(&mut d.b, rb, &out);
    assert_eq!(accept_incoming(&mut d.b), vec![ch]);
    // a 进入结束中（node 的测试钩子 end_session 就是这个），之后才交付 b 的 ACCEPT
    d.a.begin_end("x", Instant::now());
    let out = Duo::drain(&mut d.b, rb);
    Duo::feed(&mut d.a, ra, &out);
    assert!(matches!(rx.try_recv(), Ok(OpenOutcome::Reset(r)) if r == ChannelReset::Local(LocalReason::Closing)));
    d.settle();
    d.tick(Duration::from_millis(150)).await;
    d.tick(Duration::from_secs(6)).await;
    assert_eq!(ended(&d.a), Some(EndKind::Normal));
    assert_eq!(ended(&d.b), Some(EndKind::Normal));
}

/// （结束流程第 3 步第 3 条）：主控方 a 的 END `idle` 和响应方 b 的 Dial 撞上，a 一次收到 b 的 OPEN 和
/// END，先写 ACK、再写 REJECT `closing`：b 处理完 ACK 时前两条都成立了，但还有「OPEN 已发」的通道，不收尾；REJECT 交付、
/// Dial 拿到可以重试的 `closing` 以后才收尾。
#[tokio::test(start_paused = true)]
async fn finish_waits_for_answer_to_own_open() {
    let mut d = Duo::new();
    d.tick(Duration::from_millis(150)).await;
    let (ra, rb) = d.r[0];
    d.a.begin_end("idle", Instant::now());
    let (_, mut rx) = open_now(&mut d.b);
    let open = Duo::drain(&mut d.b, rb);
    let end_a = Duo::drain(&mut d.a, ra);
    Duo::feed(&mut d.b, rb, &end_a);
    assert!(d.b.is_closing());
    let end_b = Duo::drain(&mut d.b, rb);
    Duo::feed(&mut d.a, ra, &open);
    Duo::feed(&mut d.a, ra, &end_b);
    assert!(d.a.retx.iter().any(|e| e.kind == FrameKind::Reject), "a 回了 REJECT closing");
    // 先只把 ACK 给 b：b 的帧全被确认、也收到了 a 的 END
    assert_eq!(d.b.on_frame(rb, RouteFrame::Ack { ack: d.a.recv() }, Instant::now()), ReadOut::Continue);
    assert!(d.b.retx.is_empty() && d.b.pending_len() == 0);
    assert!(d.b.is_closing() && ended(&d.b).is_none(), "还有「OPEN 已发」的通道：不收尾");
    assert!(rx.try_recv().is_err());
    // 再交付 REJECT closing：Dial 可以重试，b 收尾
    d.settle();
    match rx.try_recv() {
        Ok(OpenOutcome::Rejected { reason, retry }) => assert!(reason == "closing" && retry),
        other => panic!("{other:?}"),
    }
    d.tick(Duration::from_millis(150)).await;
    d.tick(Duration::from_secs(6)).await;
    assert_eq!(ended(&d.a), Some(EndKind::Normal));
    assert_eq!(ended(&d.b), Some(EndKind::Normal));
}

/// 对方（不守规矩的测试替身）在结束中一直不回本端的 OPEN：进入结束中 30 秒后超时结束，Dial 报
/// 「通道被 RESET（closing）」、不重试。
#[tokio::test(start_paused = true)]
async fn unanswered_open_in_closing_times_out_after_30s() {
    let (mut c, id) = solo(Role::Responder);
    let (_, mut rx) = open_now(&mut c);
    while let WriteOut::Frame { .. } = c.writer_next(id, Instant::now(), 0) {}
    assert_eq!(inject(&mut c, id, 1, FrameKind::End, 0, b"idle"), ReadOut::Continue);
    assert!(c.is_closing());
    while let WriteOut::Frame { .. } = c.writer_next(id, Instant::now(), 0) {}
    assert_eq!(c.on_frame(id, RouteFrame::Ack { ack: c.max_written() }, Instant::now()), ReadOut::Continue);
    for _ in 0..29 {
        tokio::time::advance(Duration::from_secs(1)).await;
        c.poll_timers(Instant::now());
        c.on_frame(id, RouteFrame::Ack { ack: c.max_written() }, Instant::now());
        while let WriteOut::Frame { .. } = c.writer_next(id, Instant::now(), 0) {}
        assert!(!c.is_ended(), "30 秒之前不结束");
    }
    tokio::time::advance(Duration::from_millis(1100)).await;
    c.poll_timers(Instant::now());
    assert_eq!(ended(&c), Some(EndKind::Normal));
    assert!(matches!(rx.try_recv(), Ok(OpenOutcome::Reset(r)) if r == ChannelReset::Local(LocalReason::Closing)));
}

/// 结束中已经分到 `seq`、对方还没收到的帧照常重传：结束中把发送路由断掉，换一条从最早没确认的
/// 重发，END 照常收尾，不等 30 秒的超时。
#[tokio::test(start_paused = true)]
async fn closing_retransmits_on_route_switch() {
    let mut d = Duo::new();
    let ch = d.open("rpc");
    d.add_route(RouteKind::Relay);
    d.settle();
    d.tick(Duration::from_millis(150)).await;
    assert_eq!(d.a.send_route(), Some(d.r[0].0));
    d.drop_ab[0] = true;
    assert_eq!(write_some(&mut d.a, ch, &[5u8; 1000]), 1000);
    d.a.begin_end("idle", Instant::now());
    d.settle();
    assert!(!d.b.is_closing(), "DATA、END 都丢在了 r0 上");
    let t0 = Instant::now();
    d.a.route_failed(d.r[0].0, "cut", Instant::now());
    d.b.route_failed(d.r[0].1, "cut", Instant::now());
    d.settle();
    let resent = d.log_ab[1].iter().any(|f| matches!(f, RouteFrame::Sess { frame, .. } if frame[0] == FrameKind::Data as u8));
    assert!(resent, "DATA 在 r1 上重发了");
    assert!(d.b.is_closing() || ended(&d.b).is_some());
    for _ in 0..10 {
        d.tick(Duration::from_millis(500)).await;
    }
    assert_eq!(ended(&d.a), Some(EndKind::Normal));
    assert_eq!(ended(&d.b), Some(EndKind::Normal));
    assert!(Instant::now() - t0 < Duration::from_secs(10), "不等 30 秒的超时");
}

/// 进入结束中时本端的 END 先进待发区：控制额度满着的时候进入结束中、紧接着交付对方的 OPEN，
/// 本端回的 REJECT `closing` 的 `seq` 比本端的 END 大。
#[tokio::test(start_paused = true)]
async fn end_goes_before_reject_closing_in_pending() {
    let mut d = Duo::new();
    // 和 W 无关：W 固定在上限 64 KiB（改成自适应之前的默认），一窗写完、不等 100ms 的延迟确认
    d.a.pin_w_max();
    d.b.pin_w_max();
    d.tick(Duration::from_millis(150)).await;
    let (ra, rb) = d.r[0];
    fill_ctrl(&mut d.b);
    d.b.begin_end("idle", Instant::now());
    let (_, _rx) = open_now(&mut d.a);
    let out = Duo::drain(&mut d.a, ra);
    Duo::feed(&mut d.b, rb, &out);
    assert_eq!(d.b.pending_len(), 2, "END 和 REJECT closing 都在待发区");
    d.settle();
    d.tick(Duration::from_millis(150)).await;
    let seq_of = |k: FrameKind| {
        d.log_ba[0].iter().find_map(|f| match f {
            RouteFrame::Sess { seq, frame, .. } if frame[0] == k as u8 => Some(*seq),
            _ => None,
        })
    };
    let (end, rej) = (seq_of(FrameKind::End).unwrap(), seq_of(FrameKind::Reject).unwrap());
    assert!(end < rej, "END {end} 应在 REJECT {rej} 前面");
}

/// 两端在同一条路由上都发了要等对方关的 BYE：各自读到对方的 BYE 就关，不等满；
/// 本端在一条路由上发 BYE `dead`（进了恢复窗口）、同时读到对方的 BYE `lost`：会话照样结束、不进恢复窗口。
#[tokio::test(start_paused = true)]
async fn simultaneous_bye_closes_now() {
    let mut d = Duo::new();
    let i = d.add_route(RouteKind::Relay);
    d.settle();
    let (ra, rb) = d.r[i];
    d.a.close_route(ra, Some(ByeReason::Replaced), Instant::now());
    d.b.close_route(rb, Some(ByeReason::Replaced), Instant::now());
    let bye_of = |pts: Vec<Bytes>| pts.into_iter().map(|p| rf::decode(p).unwrap()).find(|f| matches!(f, RouteFrame::Bye { .. })).unwrap();
    let from_a = bye_of(Duo::drain(&mut d.a, ra));
    let from_b = bye_of(Duo::drain(&mut d.b, rb));
    assert_eq!(d.a.on_frame(ra, from_b, Instant::now()), ReadOut::Stop);
    assert_eq!(d.b.on_frame(rb, from_a, Instant::now()), ReadOut::Stop);
    for (c, id) in [(&d.a, ra), (&d.b, rb)] {
        assert_eq!(c.route(id).unwrap().status, RouteStatus::Closing(CloseMode::Silent), "读到对方的 BYE 就关");
    }
    assert!(ended(&d.a).is_none() && ended(&d.b).is_none(), "另一条路由还在");
    // dead + lost
    let mut d = Duo::new();
    let (ra, _) = d.r[0];
    d.a.close_route(ra, Some(ByeReason::Dead), Instant::now());
    assert!(d.a.recovery.is_some());
    assert_eq!(d.a.on_frame(ra, RouteFrame::Bye { reason: Bytes::from_static(b"lost") }, Instant::now()), ReadOut::Stop);
    assert_eq!(ended(&d.a), Some(EndKind::Lost));
    assert!(d.a.recovery.is_none());
}

/// 进程退出：每条路由发 BYE `lost`、不发 END；本端的通道以 `closing` 交给上层；对方收到 BYE `lost`
/// 直接结束、不进恢复窗口，它的通道以本地 `lost` 交给上层。
#[tokio::test(start_paused = true)]
async fn exit_sends_bye_lost_on_every_route() {
    let mut d = Duo::new();
    d.add_route(RouteKind::Pipe);
    d.settle();
    let ch = d.open("rpc");
    d.a.end(EndKind::Exit, Instant::now());
    assert_eq!(read_reset(&mut d.a, ch), loc(LocalReason::Closing));
    let mut byes = 0;
    for i in 0..2 {
        let (ra, rb) = d.r[i];
        for pt in Duo::drain(&mut d.a, ra) {
            let f = rf::decode(pt).unwrap();
            assert!(!matches!(&f, RouteFrame::Sess { frame, .. } if frame[0] == FrameKind::End as u8), "不发 END");
            if f == (RouteFrame::Bye { reason: Bytes::from_static(b"lost") }) {
                byes += 1;
            }
            d.b.on_frame(rb, f, Instant::now());
        }
    }
    assert_eq!(byes, 2, "每条路由一个 BYE lost");
    assert_eq!(ended(&d.b), Some(EndKind::Lost));
    assert!(d.b.recovery.is_none());
    assert_eq!(read_reset(&mut d.b, ch), loc(LocalReason::Lost));
}

/// 「决定 ACCEPT」的四步：结果不合规（不是 JSON、超过 8192 字节）返回错误、不生成帧，仍算没做决定；
/// 预留不到 = 决定了 REJECT `limit`，不发 ACCEPT。
#[tokio::test(start_paused = true)]
async fn accept_steps_invalid_and_no_budget() {
    let (mut c, id) = solo(Role::Responder);
    assert_eq!(inject(&mut c, id, 1, FrameKind::Open, 1, &open_frame("rpc")), ReadOut::Continue);
    let big = format!("\"{}\"", "x".repeat(MAX_JSON_BLOB - 1));
    for bad in [&b"{bad"[..], big.as_bytes(), b"\"\xff\""] {
        let r = c.poll_accept(&mut cx(), 1, bad, &mut || panic!("不合规的结果不预留"));
        assert!(matches!(r, Poll::Ready(Err(AcceptErr::Invalid))), "{r:?}");
        assert_eq!(c.undecided_handlers(), 1, "仍算没做决定");
        assert!(c.retx.iter().all(|e| e.kind != FrameKind::Accept && e.kind != FrameKind::Reject));
    }
    let r = c.poll_accept(&mut cx(), 1, b"", &mut || false);
    assert!(matches!(r, Poll::Ready(Err(AcceptErr::Limit))), "{r:?}");
    assert_eq!(rejects_in_retx(&c), vec![Bytes::from_static(b"limit")]);
    assert!(c.retx.iter().all(|e| e.kind != FrameKind::Accept));
    assert_eq!(c.undecided_handlers(), 0);
    // 正好 8192 字节的结果照常
    assert_eq!(inject(&mut c, id, 2, FrameKind::Open, 3, &open_frame("rpc")), ReadOut::Continue);
    let max = format!("\"{}\"", "x".repeat(MAX_JSON_BLOB - 2));
    assert!(matches!(acc(&mut c, 3, max.as_bytes()), Poll::Ready(Ok(()))));
}

/// 「处理函数」：通道在做决定之前结束就取消处理函数；已经做了决定的不取消（多线程运行时上处理函数可能比
/// `set_handler_task` 先跑到 `accept`）；句柄已经没了、表项删了的也不取消。
#[tokio::test(start_paused = true)]
async fn handler_task_abort_only_when_undecided() {
    let (mut c, id) = solo(Role::Responder);
    assert_eq!(inject(&mut c, id, 1, FrameKind::Open, 1, &open_frame("rpc")), ReadOut::Continue);
    assert!(matches!(acc(&mut c, 1, b""), Poll::Ready(Ok(()))));
    let t1 = tokio::spawn(std::future::pending::<()>());
    c.set_handler_task(1, t1.abort_handle());
    assert_eq!(inject(&mut c, id, 2, FrameKind::Reset, 1, b""), ReadOut::Continue);
    tokio::task::yield_now().await;
    assert!(!t1.is_finished(), "做了决定的处理函数不取消");
    t1.abort();
    // 还没做决定、通道已经结束了（RESET 比 set_handler_task 早）：当场取消
    assert_eq!(inject(&mut c, id, 3, FrameKind::Open, 3, &open_frame("rpc")), ReadOut::Continue);
    assert_eq!(inject(&mut c, id, 4, FrameKind::Reset, 3, b""), ReadOut::Continue);
    let t3 = tokio::spawn(std::future::pending::<()>());
    c.set_handler_task(3, t3.abort_handle());
    let r = tokio::time::timeout(Duration::from_secs(1), t3).await.expect("没取消：处理函数一直挂着");
    assert!(r.unwrap_err().is_cancelled());
    c.request_dropped(3);
    let t5 = tokio::spawn(std::future::pending::<()>());
    c.set_handler_task(3, t5.abort_handle());
    tokio::task::yield_now().await;
    assert!(!t5.is_finished(), "表项没了：不取消");
    t5.abort();
}

/// 本端自己开的、没结束的通道已经 64 个（这里配成 3 个）时，Dial 本地报 `limit`、不发 OPEN。
#[tokio::test(start_paused = true)]
async fn local_channel_limit_fails_dial_with_limit() {
    let mut d = Duo::with(Timing::default(), Limits { channels_open: 3, ..Limits::default() });
    for _ in 0..3 {
        d.open("rpc");
    }
    let before = d.a.next_seq;
    assert!(matches!(d.a.poll_open(&mut cx(), "rpc", b""), Poll::Ready(Err(OpenErr::Limit))));
    assert_eq!(d.a.next_seq, before);
    assert_eq!(d.a.open_slots, 0);
}

/// 进入结束中丢掉待发区里的 CREDIT（结束流程第 1 步：结束中不再发 CREDIT）。控制额度满着，
/// 读走 64 KiB 生成的 CREDIT 在待发区里等；进入结束中以后待发区只剩本端的 END。
#[tokio::test(start_paused = true)]
async fn entering_closing_drops_pending_credit() {
    let (mut c, id) = solo(Role::Responder);
    assert_eq!(inject(&mut c, id, 1, FrameKind::Open, 1, &open_frame("rpc")), ReadOut::Continue);
    assert!(matches!(acc(&mut c, 1, b""), Poll::Ready(Ok(()))));
    fill_ctrl(&mut c);
    let before = c.pending_len();
    for i in 0..2 {
        assert_eq!(inject(&mut c, id, 2 + i, FrameKind::Data, 1, &[7u8; MAX_DATA]), ReadOut::Continue);
    }
    let mut buf = vec![0u8; 2 * MAX_DATA];
    let mut got = 0;
    while got < buf.len() {
        match c.poll_read(&mut cx(), 1, &mut buf[got..]) {
            Poll::Ready(Ok(n)) if n > 0 => got += n,
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(c.pending_len(), before + 1, "CREDIT 在待发区里等控制额度");
    c.begin_end("idle", Instant::now());
    assert_eq!(c.pending_len(), 1, "只剩本端的 END");
}

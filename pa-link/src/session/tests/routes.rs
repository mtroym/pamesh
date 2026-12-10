//! 路由的会话层用例：睡眠；存活（`R_in`、Q、可疑的锁存和两种分类、探测 PING 的 4 种触发）、
//! 换路由的预算、直连优先（新直连的验证）；路由记账（发送游标、`written` / `proven`、进展按路由归属、
//! `rtt_idle`、写超时按进度、响应方跟着主控方）。两个 `Core` 直接对接，时间用 tokio 的暂停时钟。

use super::*;
use crate::testkit::TestClock;

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

// ═════════════ 睡眠 ═════════════

/// 给会话装上睡眠检测，返回假钟：`clock.sleep(d)` = 机器睡了 `d`（含睡眠的钟、墙钟往前跳，单调钟不动）。
fn sleepy(c: &mut Core) -> Arc<TestClock> {
    let clock = TestClock::new();
    c.set_sleep_watch(SleepWatch::new(clock.clone(), Duration::from_secs(5), Instant::now()));
    clock
}

fn suspects(c: &Core) -> Vec<Option<SuspectClass>> {
    c.routes.iter().filter(|r| r.live()).map(|r| r.suspect.map(|s| s.class)).collect()
}

fn probes_queued(c: &Core) -> usize {
    c.routes.iter().filter(|r| r.live() && r.ping_queued && r.queued_probe).count()
}

#[tokio::test(start_paused = true)]
async fn sleep_4s_nothing_5s_and_44s_probe_and_mark() {
    let mut d = Duo::new();
    d.add_route(RouteKind::Quic);
    d.settle();
    let clock = sleepy(&mut d.a);
    // 4 秒：什么都不做
    clock.sleep(Duration::from_secs(4));
    d.a.poll_timers(Instant::now());
    assert_eq!(suspects(&d.a), vec![None, None]);
    assert_eq!(probes_queued(&d.a), 0);
    // 5 秒：所有路由发探测 PING、标可疑（静默）
    d.tick(Duration::from_secs(1)).await;
    clock.sleep(Duration::from_secs(5));
    d.a.poll_timers(Instant::now());
    assert_eq!(suspects(&d.a), vec![Some(SuspectClass::Silent); 2]);
    assert_eq!(probes_queued(&d.a), 2);
    assert_eq!(d.a.live_routes(), 2);
    // 探测 PING 的 PONG 回来：有进展，不再可疑
    d.settle();
    assert_eq!(suspects(&d.a), vec![None, None]);
    // 44 秒（睡前刚有过进展）：同样只标可疑，不判死
    clock.sleep(Duration::from_secs(44));
    d.a.poll_timers(Instant::now());
    assert_eq!(d.a.live_routes(), 2);
    assert_eq!(suspects(&d.a), vec![Some(SuspectClass::Silent); 2]);
    // 之后照常：按挪过的 `t_progress` 45 秒没有进展才判死（这里切断，1 秒后到点）
    d.drop_ab = vec![true, true];
    d.drop_ba = vec![true, true];
    d.tick(Duration::from_millis(900)).await;
    assert_eq!(d.a.live_routes(), 2);
    d.tick(Duration::from_millis(200)).await;
    assert_eq!(d.a.live_routes(), 0);
}

#[tokio::test(start_paused = true)]
async fn sleep_45s_kills_routes_and_10min_ends_initiator_session() {
    let mut d = Duo::new();
    let clock = sleepy(&mut d.a);
    clock.sleep(Duration::from_secs(45));
    let now = Instant::now();
    d.a.poll_timers(now);
    assert_eq!(d.a.live_routes(), 0, "45 秒：当场判死");
    // 判死的时刻 = 挪过的 `t_progress` + 45 秒 = 现在：窗口照常 60 秒
    assert_eq!(d.a.recovery, Some(now + d.a.t.recover_initiator));
    let bye: Vec<_> = Duo::drain(&mut d.a, d.r[0].0).into_iter().map(|p| rf::decode(p).unwrap()).collect();
    assert!(bye.iter().any(|f| matches!(f, RouteFrame::Bye { reason } if reason == "dead")), "{bye:?}");

    let mut d = Duo::new();
    let clock = sleepy(&mut d.a);
    clock.sleep(Duration::from_secs(600));
    d.a.poll_timers(Instant::now());
    assert_eq!(ended(&d.a), Some(EndKind::Lost), "主控方睡了 10 分钟：醒来时窗口已经过了");
}

#[tokio::test(start_paused = true)]
async fn idle_before_sleep_counts() {
    // 睡前已经 14 秒没有进展、睡 40 秒：醒来当场判死，判死的时刻 = 睡着的时刻 + 31 秒（离现在 9 秒）
    let mut d = Duo::new();
    let clock = sleepy(&mut d.b);
    tokio::time::advance(Duration::from_secs(14)).await;
    clock.sleep(Duration::from_secs(40));
    let now = Instant::now();
    d.b.poll_timers(now);
    assert_eq!(d.b.live_routes(), 0);
    assert_eq!(d.b.recovery, Some(now + d.b.t.recover_responder - Duration::from_secs(9)));
}

#[tokio::test(start_paused = true)]
async fn wake_with_disconnect_first_is_handled_as_sleep() {
    // 醒来以后第一个事件是承载断开：先按睡眠规则处理，判死的时刻和断开晚到时一样
    let mut d = Duo::new();
    let clock = sleepy(&mut d.a);
    clock.sleep(Duration::from_secs(60));
    let now = Instant::now();
    d.a.route_failed(d.r[0].0, "rst", now);
    assert_eq!(d.a.recovery, Some(now + d.a.t.recover_initiator - Duration::from_secs(15)));
}

#[tokio::test(start_paused = true)]
async fn pipe_route_ignores_sleep() {
    let mut d = Duo::new();
    d.add_route(RouteKind::Pipe);
    d.settle();
    let relay = d.r[0].0;
    d.a.close_route(relay, Some(ByeReason::Replaced), Instant::now());
    d.settle();
    let clock = sleepy(&mut d.a);
    clock.sleep(Duration::from_secs(60));
    d.a.poll_timers(Instant::now());
    assert_eq!(d.a.live_routes(), 1);
    assert_eq!(suspects(&d.a), vec![None]);
    assert_eq!(probes_queued(&d.a), 0);
    assert!(d.a.recovery.is_none());
}

#[tokio::test(start_paused = true)]
async fn without_boot_clock_only_probe_and_mark() {
    // 退回墙钟：墙钟往前跳 60 秒，只标可疑、发探测，不判死、不挪恢复窗口
    let mut d = Duo::new();
    d.add_route(RouteKind::Quic);
    d.settle();
    let clock = TestClock::new();
    clock.boot_unavailable.store(true, std::sync::atomic::Ordering::SeqCst);
    d.a.set_sleep_watch(SleepWatch::new(clock.clone(), Duration::from_secs(5), Instant::now()));
    clock.shift(60_000);
    d.a.poll_timers(Instant::now());
    assert_eq!(d.a.live_routes(), 2);
    assert_eq!(suspects(&d.a), vec![Some(SuspectClass::Silent); 2]);
    assert_eq!(probes_queued(&d.a), 2);
    // 恢复窗口里墙钟再跳：不挪
    let now = Instant::now();
    d.a.route_failed(d.r[0].0, "cut", now);
    d.a.route_failed(d.r[1].0, "cut", now);
    let deadline = d.a.recovery.unwrap();
    clock.shift(70_000);
    d.a.poll_timers(Instant::now());
    assert_eq!(d.a.recovery, Some(deadline));
    assert!(ended(&d.a).is_none());
}

#[tokio::test(start_paused = true)]
async fn ntp_jump_with_boot_clock_is_not_a_wake() {
    let mut d = Duo::new();
    let clock = sleepy(&mut d.a);
    clock.shift(30_000);
    d.a.poll_timers(Instant::now());
    assert_eq!(suspects(&d.a), vec![None]);
    assert_eq!(probes_queued(&d.a), 0);
}

#[tokio::test(start_paused = true)]
async fn closing_timers_count_sleep() {
    // 结束中的 30 秒按含睡眠的时间算：进入结束中、睡 10 秒还剩 20 秒；醒着过 16 秒还剩 4 秒；
    // 再睡 5 秒，扣完了，醒来当场到点
    let mut d = Duo::new();
    d.drop_ab[0] = true;
    let clock = sleepy(&mut d.a);
    d.a.begin_end("idle", Instant::now());
    d.settle();
    clock.sleep(secs(10));
    d.a.poll_timers(Instant::now());
    assert!(d.a.is_closing());
    tokio::time::advance(secs(16)).await;
    d.a.poll_timers(Instant::now());
    assert!(d.a.is_closing(), "还剩 4 秒");
    clock.sleep(secs(5));
    d.a.poll_timers(Instant::now());
    assert_eq!(ended(&d.a), Some(EndKind::Normal));
    // 对照：不睡，醒着过完同样的时间才到点
    let mut d = Duo::new();
    d.drop_ab[0] = true;
    let _clock = sleepy(&mut d.a);
    d.a.begin_end("idle", Instant::now());
    d.settle();
    tokio::time::advance(secs(29)).await;
    d.a.poll_timers(Instant::now());
    assert!(d.a.is_closing());
    tokio::time::advance(secs(1)).await;
    d.a.poll_timers(Instant::now());
    assert_eq!(ended(&d.a), Some(EndKind::Normal));
}

#[tokio::test(start_paused = true)]
async fn each_sleep_is_handled_once_per_session() {
    let mut d = Duo::new();
    let clock = sleepy(&mut d.a);
    clock.sleep(Duration::from_secs(20));
    d.a.poll_timers(Instant::now());
    assert_eq!(suspects(&d.a), vec![Some(SuspectClass::Silent)]);
    d.settle();
    assert_eq!(suspects(&d.a), vec![None]);
    // 同一段睡眠再比一次：不再标
    d.a.poll_timers(Instant::now());
    d.a.on_frame(d.r[0].0, RouteFrame::Ack { ack: 0 }, Instant::now());
    assert_eq!(suspects(&d.a), vec![None]);
}

// ═════════════ 测试工具 ═════════════

fn rt(c: &Core, id: RouteId) -> &Route {
    c.route(id).expect("route")
}

fn rtm(c: &mut Core, id: RouteId) -> &mut Route {
    c.route_mut(id).expect("route")
}

fn sus(c: &Core, id: RouteId) -> Option<SuspectClass> {
    rt(c, id).suspect.map(|s| s.class)
}

fn is_ping(f: &RouteFrame) -> bool {
    matches!(f, RouteFrame::Ping { .. })
}

fn is_sess(f: &RouteFrame) -> bool {
    matches!(f, RouteFrame::Sess { .. })
}

/// 发送路由换了几次（[`LinkEvent::Switched`]）。
fn switches(ev: &[LinkEvent]) -> Vec<(Option<RouteId>, RouteId, Cause)> {
    ev.iter().filter_map(|e| if let LinkEvent::Switched { from, to, cause } = e { Some((*from, *to, *cause)) } else { None }).collect()
}

/// 对方（b）建的新路由（主控方 a 是路由响应方）。
fn add_by_b(d: &mut Duo, kind: RouteKind) -> usize {
    let now = Instant::now();
    let (ra, _) = d.a.attach_route(kind, closer(), false, d.b.recv(), now);
    let (rb, _) = d.b.attach_route(kind, closer(), true, d.a.recv(), now);
    d.r.push((ra, rb));
    d.drop_ab.push(false);
    d.drop_ba.push(false);
    d.log_ab.push(vec![]);
    d.log_ba.push(vec![]);
    d.r.len() - 1
}

/// 打一个字（1 字节 DATA），返回它的 `seq`。
fn key(c: &mut Core, ch: u32) -> u64 {
    assert!(matches!(c.poll_write(&mut cx(), ch, b"k"), Poll::Ready(Ok(1))));
    c.next_seq
}

/// 一直写到写不进去（终端满载输出）。
fn flood(c: &mut Core, ch: u32) {
    let buf = [7u8; 4096];
    while let Poll::Ready(Ok(_)) = c.poll_write(&mut cx(), ch, &buf) {}
}

/// 一条承载的一个方向，照 Relay（TCP / WebSocket）：可靠、有序；限速时发送方排队，排满了写就挂着（背压，不丢），
/// 也就是「有界 FIFO」。QUIC 的「policer」（超了就丢）要真的 quinn 跑在 `vnet` 上，不在会话层测。
#[derive(Clone, Copy, Debug)]
struct Wire {
    delay: Duration,
    /// 字节每秒，按承载消息「Noise 消息长度 + 2」算；`None` = 不限。
    rate: Option<u64>,
    /// 发送方最多排这么多还没发完的字节，满了写就挂着。排空的时候总能放进一条。
    cap: usize,
    /// 静默断开：写照样成功，对方收不到。
    cut: bool,
    /// 卡住：都在路上排着、没断，放开以后按原来的顺序送到。
    hold: bool,
}

impl Default for Wire {
    fn default() -> Self {
        Wire { delay: Duration::ZERO, rate: None, cap: 256 * 1024, cut: false, hold: false }
    }
}

/// 单向延迟 `d` 毫秒、不限速。
fn wire(d: u64) -> Wire {
    Wire { delay: ms(d), ..Wire::default() }
}

/// 单向延迟 `d` 毫秒、限速 `bps` 比特每秒。
fn slow(d: u64, bps: u64) -> Wire {
    Wire { delay: ms(d), rate: Some(bps / 8), ..Wire::default() }
}

#[derive(Default)]
struct Dir {
    w: Wire,
    busy: Option<Instant>,
    /// 承载收下了、还没发完的：发完的时刻、字节。
    sending: VecDeque<(Instant, usize)>,
    /// 在路上的：送到的时刻、明文。
    air: VecDeque<(Instant, Bytes)>,
    /// 写协程取出来了、承载还没收下（写挂着）。
    held: Option<(Bytes, Option<u64>)>,
    done: bool,
    /// 承载收下的每一条：收下的时刻、帧。
    log: Vec<(Instant, RouteFrame)>,
}

impl Dir {
    fn pump(&mut self, c: &mut Core, id: RouteId, now: Instant) {
        while !self.done {
            while self.sending.front().is_some_and(|(t, _)| *t <= now) {
                self.sending.pop_front();
            }
            let queued: usize = self.sending.iter().map(|x| x.1).sum();
            let room = self.sending.is_empty() || queued < self.w.cap;
            let (pt, ping) = match self.held.take() {
                Some(h) => h,
                None => match c.writer_next(id, now, 0) {
                    WriteOut::Frame { pt, ping, .. } => (pt, ping),
                    WriteOut::Wait => return,
                    WriteOut::Finish(_) => {
                        self.done = true;
                        return;
                    }
                },
            };
            if !room {
                self.held = Some((pt, ping));
                return;
            }
            let len = pt.len() + crate::consts::NOISE_TAG + 2;
            let start = self.busy.map_or(now, |b| b.max(now));
            let fin = match self.w.rate {
                Some(r) => start + Duration::from_nanos((len as u128 * 1_000_000_000 / r.max(1) as u128) as u64),
                None => start,
            };
            self.busy = Some(fin);
            self.sending.push_back((fin, len));
            self.log.push((now, rf::decode(pt.clone()).unwrap()));
            self.air.push_back((fin + self.w.delay, pt));
            if let Some(p) = ping {
                c.ping_written(id, p, now);
            }
        }
    }

    fn deliver(&mut self, c: &mut Core, id: RouteId, now: Instant) {
        if self.w.hold {
            return;
        }
        while self.air.front().is_some_and(|(t, _)| *t <= now) {
            let Some((_, pt)) = self.air.pop_front() else { break };
            if self.w.cut {
                continue;
            }
            if c.on_frame(id, rf::decode(pt).unwrap(), now) == ReadOut::Stop {
                self.air.clear();
                return;
            }
        }
    }
}

/// 两个 `Core`（a 主控方、b 响应方），中间的路由按 [`Wire`] 走，每 `dt` 推进一步：先送到、再跑计时、再写。
struct Net {
    a: Core,
    b: Core,
    r: Vec<(RouteId, RouteId)>,
    ab: Vec<Dir>,
    ba: Vec<Dir>,
    dt: Duration,
    /// b → a 的所有路由共用一条上行（同一个有界 FIFO 按限速出队；每一步轮流先写）。
    share_ba: bool,
    steps: usize,
}

impl Net {
    fn new(t: Timing) -> Net {
        let (t, l) = (Arc::new(t), Arc::new(Limits::default()));
        Net {
            a: core(Role::Initiator, &t, &l),
            b: core(Role::Responder, &t, &l),
            r: vec![],
            ab: vec![],
            ba: vec![],
            dt: ms(5),
            share_ba: false,
            steps: 0,
        }
    }

    /// 挂一条路由，两个方向都按 `w`。`by_a`：a 是路由发起方（否则是 b 建的，对 a 是「对方新挂的路由」）。
    fn add(&mut self, kind: RouteKind, by_a: bool, w: Wire) -> usize {
        let now = Instant::now();
        let (ra, _) = self.a.attach_route(kind, closer(), by_a, self.b.recv(), now);
        let (rb, _) = self.b.attach_route(kind, closer(), !by_a, self.a.recv(), now);
        self.r.push((ra, rb));
        self.ab.push(Dir { w, ..Dir::default() });
        self.ba.push(Dir { w, ..Dir::default() });
        self.r.len() - 1
    }

    fn set(&mut self, i: usize, w: Wire) {
        self.ab[i].w = w;
        self.ba[i].w = w;
    }

    async fn step(&mut self) {
        tokio::time::advance(self.dt).await;
        let now = Instant::now();
        for i in 0..self.r.len() {
            let (ra, rb) = self.r[i];
            self.ab[i].deliver(&mut self.b, rb, now);
            self.ba[i].deliver(&mut self.a, ra, now);
        }
        self.a.poll_timers(now);
        self.b.poll_timers(now);
        let n = self.r.len();
        self.steps += 1;
        for k in 0..n {
            let i = if self.share_ba { (self.steps + k) % n } else { k };
            let (ra, rb) = self.r[i];
            self.ab[i].pump(&mut self.a, ra, now);
            if self.share_ba {
                self.ba[i].busy = self.ba.iter().filter_map(|d| d.busy).max();
            }
            self.ba[i].pump(&mut self.b, rb, now);
        }
    }

    async fn run(&mut self, total: Duration) {
        let end = Instant::now() + total;
        while Instant::now() < end {
            self.step().await;
        }
    }

    /// 跑 `total`，每一步之前调 `f`。
    async fn run_with(&mut self, total: Duration, mut f: impl FnMut(&mut Net)) {
        let end = Instant::now() + total;
        while Instant::now() < end {
            f(self);
            self.step().await;
        }
    }

    /// a 开一个通道，b 接受。
    async fn open(&mut self, svc: &str) -> u32 {
        let (ch, mut rx) = match self.a.poll_open(&mut cx(), svc, b"") {
            Poll::Ready(Ok(v)) => v,
            other => panic!("open: {other:?}"),
        };
        for _ in 0..10_000 {
            self.step().await;
            if !accept_incoming(&mut self.b).is_empty() {
                break;
            }
        }
        for _ in 0..10_000 {
            self.step().await;
            if matches!(rx.try_recv(), Ok(OpenOutcome::Accepted(_))) {
                return ch;
            }
        }
        panic!("open timed out");
    }
}

#[tokio::test(start_paused = true)]
async fn open_recovery_window_counts_sleep() {
    // 睡着之前恢复窗口已经开了的，按含睡眠的时间算：已经过去的部分照扣，扣完就当场到点
    let mut d = Duo::new();
    let _ch = d.open("rpc");
    let clock = sleepy(&mut d.a);
    d.a.route_failed(d.r[0].0, "rst", Instant::now());
    let deadline = d.a.recovery.unwrap();
    assert_eq!(deadline, Instant::now() + d.a.t.recover_initiator);
    tokio::time::advance(secs(10)).await;
    clock.sleep(secs(30));
    d.a.poll_timers(Instant::now());
    assert_eq!(d.a.recovery, Some(deadline - secs(30)));
    assert!(ended(&d.a).is_none());
    clock.sleep(secs(20));
    d.a.poll_timers(Instant::now());
    assert_eq!(ended(&d.a), Some(EndKind::Lost), "窗口扣完：当场到点");
}

#[tokio::test(start_paused = true)]
async fn upper_layer_call_compares_clocks_first() {
    // 「什么时候比」：上层调用（这里是写）之前也先比一次钟，先按睡眠规则处理（睡 50 秒：当场判死），再处理这次写
    let mut d = Duo::new();
    let ch = d.open("rpc");
    let clock = sleepy(&mut d.a);
    clock.sleep(secs(50));
    assert_eq!(d.a.live_routes(), 1);
    assert_eq!(write_some(&mut d.a, ch, b"x"), 1);
    assert_eq!(d.a.live_routes(), 0);
    assert!(d.a.recovery.is_some());
}

// ═════════════ 在途量按字节记账 ═════════════

#[tokio::test(start_paused = true)]
async fn w_block_adds_a_ping_only_when_rewritten_frames_are_in_flight() {
    // 「被 W 挡住时补一个 PING」。两条都是 Relay：路由的种类和这里无关，
    // 验证过的直连会被直连优先当场换上去
    let mut d = Duo::new();
    // 测的是在途量怎么记账，和 W 取多少无关：W 固定在上限 64 KiB（改成自适应之前的默认）
    d.a.pin_w_max();
    d.b.pin_w_max();
    let q = d.add_route(RouteKind::Relay);
    d.settle();
    let ch = d.open("rpc");
    // 挂上时连发的 3 个 PING 先走完（它们写在最后一帧之后也算）
    d.run(secs(1), ms(100)).await;
    let (r0, r1) = (d.r[0].0, d.r[q].0);
    assert_eq!(d.a.send_route(), Some(r0));
    // 普通的大块传输：只有 r0 写过，确认回不来，被 W 挡住：确认本来推得动 proven，不补
    d.drop_ba[0] = true;
    let data = vec![1u8; 200 * 1024];
    write_some(&mut d.a, ch, &data);
    d.log_ab[0].clear();
    d.settle();
    let w = d.a.inflight_w(Instant::now()) as u64;
    assert!(rt(&d.a, r0).inflight() >= w);
    assert!(d.log_ab[0].iter().any(is_sess));
    assert_eq!(d.log_ab[0].iter().filter(|f| is_ping(f)).count(), 0, "{:?}", d.log_ab[0].last());
    // 换到 r1：r1 重写 r0 没被确认的帧（对 b 是重复帧），在 r1 上被确认；r0 的 proven 推不动
    d.a.switch_to(Some(r0), Some(r1), Cause::Better, Instant::now());
    d.settle();
    d.tick(ms(150)).await;
    assert_eq!(d.a.acked(), d.a.max_written());
    assert!(rt(&d.a, r0).inflight() >= w, "别的路由也写过的帧被确认，不推 r0 的 proven");
    assert!(rt(&d.a, r0).multi_end > rt(&d.a, r0).proven);
    // 切回 r0：在途量还没降到 W 以下，不写新的；在途量里有多写的帧、又没有写在最后一帧之后的 PING：补一个，只补一个
    d.a.switch_to(Some(r1), Some(r0), Cause::Better, Instant::now());
    let extra = vec![2u8; 1000];
    assert_eq!(write_some(&mut d.a, ch, &extra), extra.len());
    let mut out = vec![];
    for _ in 0..5 {
        match d.a.writer_next(r0, Instant::now(), 0) {
            WriteOut::Frame { pt, ping, .. } => {
                if let Some(p) = ping {
                    d.a.ping_written(r0, p, Instant::now());
                }
                out.push(rf::decode(pt).unwrap());
            }
            _ => break,
        }
    }
    assert_eq!(out.iter().filter(|f| is_ping(f)).count(), 1, "{out:?}");
    assert!(!out.iter().any(is_sess), "{out:?}");
    // 这个 PING 一回来就证明了全部的 written：接着写
    d.drop_ba[0] = false;
    for f in out {
        d.b.on_frame(d.r[0].1, f, Instant::now());
    }
    d.settle();
    d.tick(ms(150)).await;
    assert_eq!(rt(&d.a, r0).inflight(), 0);
    let got = read_all(&mut d.b, ch);
    assert_eq!(got.len(), data.len() + extra.len());
    assert_eq!(&got[data.len()..], &extra[..]);
}

#[tokio::test(start_paused = true)]
async fn inflight_counts_bytes_only_this_route_proved() {
    // 「在途量按字节记账」：路由 1 写满一窗以后卡住（没断），切到路由 2，路由 2 重写同一段、先送到、
    // 被确认：路由 1 的在途量不降；切回路由 1，路由 1 不写新的、不另补 PING（它被换下之前已经按「探测 PING」第 1 条发过一个写在
    // 最后一帧之后的）；路由 1 恢复、PONG 回来以后在途量才降到 0、接着写。B 按「最后写在这条路由上」算
    // 两条都是 Relay（种类和这里无关，见上一个用例）
    let mut n = Net::new(Timing::default());
    // 测的是在途量怎么记账，和 W 取多少无关：W 固定在上限 64 KiB（改成自适应之前的默认）
    n.a.pin_w_max();
    n.b.pin_w_max();
    n.add(RouteKind::Relay, true, wire(5));
    n.add(RouteKind::Relay, true, wire(5));
    let ch = n.open("rpc").await;
    n.run(ms(500)).await;
    let (r0, r1) = (n.r[0].0, n.r[1].0);
    assert_eq!(n.a.send_route(), Some(r0));
    n.ab[0].w.hold = true;
    let data: Vec<u8> = (0..200 * 1024u32).map(|i| (i % 251) as u8).collect();
    assert_eq!(write_some(&mut n.a, ch, &data), data.len());
    n.run(ms(100)).await;
    let w0 = rt(&n.a, r0).inflight();
    assert!(w0 >= n.a.inflight_w(Instant::now()) as u64, "{w0}");
    let top = n.a.max_written();
    // 约 3 秒可疑（静默：r0 上 2 秒什么都没收到）、换到 r1；r1 重写的那段被确认
    let mut seen = false;
    for _ in 0..1000 {
        n.step().await;
        if n.a.send_route() == Some(r1) && n.a.acked() >= top {
            seen = true;
            break;
        }
    }
    assert!(seen);
    assert_eq!(sus(&n.a, r0), Some(SuspectClass::Silent));
    assert_eq!(rt(&n.a, r0).inflight(), w0, "proven 没动");
    let now = Instant::now();
    assert_eq!(rtm(&mut n.a, r0).b(now), 0, "最后写在 r1 上的不算进 r0 的 B");
    assert!(rtm(&mut n.a, r1).b(now) > 0);
    let last = n.ab[0].log.iter().rposition(|(_, f)| is_sess(f)).unwrap();
    assert_eq!(n.ab[0].log[last..].iter().filter(|(_, f)| is_ping(f)).count(), 1, "探测 PING 写在最后一帧之后");
    // r1 断了：只剩 r0（30 秒不选的例外：别的活路由都死了）。在途量没降到 W 以下：不写新的，也不另补 PING
    n.a.route_failed(r1, "cut", Instant::now());
    n.b.route_failed(n.r[1].1, "cut", Instant::now());
    assert_eq!(n.a.send_route(), Some(r0));
    let extra = vec![9u8; 1000];
    assert_eq!(write_some(&mut n.a, ch, &extra), extra.len());
    let mark = n.ab[0].log.len();
    n.run(ms(300)).await;
    assert!(!n.ab[0].log[mark..].iter().any(|(_, f)| is_sess(f) || is_ping(f)), "{:?}", &n.ab[0].log[mark..]);
    assert_eq!(rt(&n.a, r0).inflight(), w0);
    // 恢复：PONG 回来，在途量降到 0，接着写；字节流不丢、不重、不乱
    n.ab[0].w.hold = false;
    n.run(ms(300)).await;
    assert_eq!(rt(&n.a, r0).inflight(), 0);
    assert!(sus(&n.a, r0).is_none(), "自己的 PONG 回来了，不再可疑");
    let got = read_all(&mut n.b, ch);
    assert_eq!(got.len(), data.len() + extra.len());
    assert!(got[..data.len()] == data[..] && got[data.len()..] == extra[..]);
}

#[tokio::test(start_paused = true)]
async fn detached_route_records_are_not_inherited() {
    // 「路由的位图」：路由摘掉以后，新路由不继承它在重传缓冲里的记录，
    // 旧帧被确认不推新路由的 proven，在途量不下溢
    let mut d = Duo::new();
    // 和 W 无关：W 固定在上限 64 KiB（改成自适应之前的默认），一窗写完、不等 100ms 的延迟确认
    d.a.pin_w_max();
    d.b.pin_w_max();
    let ch = d.open("rpc");
    d.tick(ms(150)).await;
    let (r0, rb0) = d.r[0];
    d.drop_ab[0] = true;
    write_some(&mut d.a, ch, &[4u8; 40 * 1024]);
    d.settle();
    assert!(rt(&d.a, r0).inflight() > 0);
    d.a.route_failed(r0, "cut", Instant::now());
    d.b.route_failed(rb0, "cut", Instant::now());
    let q = d.add_route(RouteKind::Relay);
    let r2 = d.r[q].0;
    d.settle();
    d.tick(ms(150)).await;
    assert_eq!(d.a.acked(), d.a.max_written(), "新路由重写的都被确认了");
    let r = rt(&d.a, r2);
    assert!(r.written > 0);
    assert_eq!(r.proven, 0, "这些帧旧路由也写过：确认推不动新路由的 proven");
    assert_eq!(r.inflight(), r.written);
    // 新路由自己的 PING 回来才证明
    rtm(&mut d.a, r2).queue_ping();
    d.settle();
    assert_eq!(rt(&d.a, r2).inflight(), 0);
    assert_eq!(read_all(&mut d.b, ch).len(), 40 * 1024);
}

// ═════════════ `rtt_idle`、发送路由 ═════════════

#[tokio::test(start_paused = true)]
async fn idle_sample_needs_zero_inflight_and_no_sess_before_pong() {
    let mut d = Duo::new();
    let ch = d.open("rpc");
    d.tick(ms(150)).await;
    let (ra, rb) = d.r[0];
    let idle0 = rt(&d.a, ra).idle_samples.len();
    // 反例 1：PING 写出时在途量不是 0
    d.drop_ba[0] = true;
    write_some(&mut d.a, ch, b"x");
    d.settle();
    d.drop_ba[0] = false;
    assert!(rt(&d.a, ra).inflight() > 0);
    rtm(&mut d.a, ra).queue_ping();
    let out = Duo::drain(&mut d.a, ra);
    tokio::time::advance(ms(30)).await;
    Duo::feed(&mut d.b, rb, &out);
    let back = Duo::drain(&mut d.b, rb);
    Duo::feed(&mut d.a, ra, &back);
    assert!(rt(&d.a, ra).srtt.is_some());
    assert_eq!(rt(&d.a, ra).idle_samples.len(), idle0, "在途量不是 0：不算空载样本");
    d.tick(ms(150)).await;
    assert_eq!(rt(&d.a, ra).inflight(), 0);
    // 反例 2：PING 和 PONG 之间这条路由上收到过 SESS
    rtm(&mut d.a, ra).queue_ping();
    let out = Duo::drain(&mut d.a, ra);
    write_some(&mut d.b, ch, b"y");
    let sess = Duo::drain(&mut d.b, rb);
    assert!(sess.iter().any(|p| is_sess(&rf::decode(p.clone()).unwrap())));
    Duo::feed(&mut d.a, ra, &sess);
    tokio::time::advance(ms(30)).await;
    Duo::feed(&mut d.b, rb, &out);
    let back = Duo::drain(&mut d.b, rb);
    Duo::feed(&mut d.a, ra, &back);
    assert_eq!(rt(&d.a, ra).idle_samples.len(), idle0, "PING 之后收到过 SESS：不算");
    d.tick(ms(150)).await;
    // 正例：两条都满足
    rtm(&mut d.a, ra).queue_ping();
    let out = Duo::drain(&mut d.a, ra);
    tokio::time::advance(ms(30)).await;
    Duo::feed(&mut d.b, rb, &out);
    let back = Duo::drain(&mut d.b, rb);
    Duo::feed(&mut d.a, ra, &back);
    assert_eq!(rt(&d.a, ra).idle_samples.len(), idle0 + 1);
    assert_eq!(rt(&d.a, ra).idle_samples.back(), Some(&ms(30)));
}

#[tokio::test(start_paused = true)]
async fn loaded_route_does_not_flap_and_better_idle_rtt_switches_once() {
    // 「带载不振荡」：路由 1、路由 2 的空载 RTT 一样，路由 1 当发送路由满载 2 分钟：不切到路由 2；路由 2 的空载 RTT 比路由 1 低 30%：
    // 切一次、之后不切回来。两条都是直连（直连之间比 `rtt_idle`），保留集合不关多出来的那条
    let mut n = Net::new(Timing { extra_route_grace: secs(3600), ..Timing::default() });
    let link = Wire { delay: ms(25), rate: Some(1_000_000 / 8), ..Wire::default() };
    n.add(RouteKind::Quic, true, link);
    n.add(RouteKind::Quic, true, link);
    verified(&mut n.a);
    let ch = n.open("rpc").await;
    n.run(secs(1)).await;
    let (r0, r1) = (n.r[0].0, n.r[1].0);
    assert_eq!(n.a.send_route(), Some(r0));
    let i0 = rt(&n.a, r0).rtt_idle().unwrap();
    let i1 = rt(&n.a, r1).rtt_idle().unwrap();
    // 单向 25ms，加上每步 5ms 的量化
    assert!(i0 >= ms(50) && i1 >= ms(50) && i0 <= ms(60) && i1 <= ms(60), "{i0:?} {i1:?}");
    n.a.take_events();
    let mut got = 0usize;
    n.run_with(secs(120), |n| {
        flood(&mut n.a, ch);
        got += read_all(&mut n.b, ch).len();
    })
    .await;
    assert!(got > 10_000_000, "1 Mbps 跑满了：{got}");
    assert!(switches(&n.a.take_events()).is_empty(), "带载不切");
    assert_eq!(n.a.send_route(), Some(r0));
    let r = rt(&n.a, r0);
    assert!(r.srtt.unwrap() > r.rtt_idle().unwrap() * 2, "带载的 srtt 涨了：{:?} / {:?}", r.srtt, r.rtt_idle());
    assert!(r.suspect.is_none());
    // r1 的空载 RTT 降 30%
    n.set(1, Wire { delay: ms(17), ..link });
    n.run_with(secs(60), |n| {
        flood(&mut n.a, ch);
        read_all(&mut n.b, ch);
    })
    .await;
    let sw = switches(&n.a.take_events());
    assert_eq!(sw, vec![(Some(r0), r1, Cause::Better)]);
}

// ═════════════ 进展按路由归属、可疑的锁存 ═════════════

#[tokio::test(start_paused = true)]
async fn progress_goes_to_last_writer_so_blackholed_route_still_dies() {
    // 路由 1 的出方向黑洞、路由 2 好的，路由 2 重写路由 1 没确认的帧、对方确认了：路由 1 拿不到进展，照样可疑、45 秒判死
    let mut d = Duo::new();
    let q = d.add_route(RouteKind::Quic);
    d.settle();
    verified(&mut d.a);
    let ch = d.open("rpc");
    d.tick(ms(150)).await;
    let (r0, r1) = (d.r[0].0, d.r[q].0);
    d.a.switch_to(Some(r0), Some(r1), Cause::Better, Instant::now());
    d.drop_ab[q] = true;
    let data = vec![3u8; 100 * 1024];
    write_some(&mut d.a, ch, &data);
    d.settle();
    let p1 = rt(&d.a, r1).t_progress;
    d.run(secs(5), ms(100)).await;
    assert_eq!(d.a.send_route(), Some(r0), "r1 可疑、换走");
    assert_eq!(sus(&d.a, r1), Some(SuspectClass::Silent));
    assert_eq!(d.a.acked(), d.a.max_written(), "r0 重写的都被确认了");
    assert_eq!(rt(&d.a, r1).t_progress, p1, "这些帧最后写在 r0 上：r1 拿不到进展");
    assert!(rt(&d.a, r1).inflight() > 0, "r1 的 proven 也没动，照样在等");
    assert_eq!(read_all(&mut d.b, ch), data);
    // 锁存：一直可疑，按自己的 t_progress 45 秒判死
    tokio::time::advance(p1 + secs(45) - Instant::now() - ms(50)).await;
    d.a.poll_timers(Instant::now());
    assert!(rt(&d.a, r1).live());
    assert_eq!(sus(&d.a, r1), Some(SuspectClass::Silent));
    tokio::time::advance(ms(100)).await;
    d.a.poll_timers(Instant::now());
    assert!(!rt(&d.a, r1).live(), "45 秒没有进展判死");
}

#[tokio::test(start_paused = true)]
async fn suspect_latches_until_own_pong_then_held_30s() {
    // 「锁存」：直接标上的可疑不会自己消掉，要等这条路由自己的 PONG；因为可疑被换下的，30 秒内不再选它。直连优先：
    // 直连可疑被换到 Relay，30 秒内不换回；之后它有了新鲜的进展、不可疑，自己换回直连，比 Relay 慢也换
    let t = Timing { extra_route_grace: secs(3600), ..Timing::default() };
    let mut d = Duo::with(t, Limits::default());
    let q = d.add_route(RouteKind::Quic);
    d.settle();
    verified(&mut d.a);
    d.tick(ms(150)).await;
    let (r0, r1) = (d.r[0].0, d.r[q].0);
    d.a.switch_to(Some(r0), Some(r1), Cause::Better, Instant::now());
    // r1 的本地 IP 不在了：探测 PING、当场标可疑（静默），换到 r0
    d.drop_ba[q] = true;
    let t0 = Instant::now();
    d.a.on_local_ip_gone(r1, t0);
    assert_eq!(sus(&d.a, r1), Some(SuspectClass::Silent));
    assert_eq!(d.a.send_route(), Some(r0));
    d.run(secs(10), ms(500)).await;
    assert_eq!(sus(&d.a, r1), Some(SuspectClass::Silent), "PONG 没回：一直可疑");
    // 放开：下一个周期 PING 的 PONG 回来就不再可疑
    d.drop_ba[q] = false;
    d.run(secs(10), ms(500)).await;
    assert!(sus(&d.a, r1).is_none());
    assert!(rt(&d.a, r1).live());
    // 因为可疑被换下还不到 30 秒：不选它（直连比 Relay 慢得多，也不管）
    tokio::time::advance(t0 + secs(30) - Instant::now() - ms(100)).await;
    set_idle(&mut d.a, r0, ms(5));
    set_idle(&mut d.a, r1, ms(100));
    d.a.poll_timers(Instant::now());
    assert_eq!(d.a.send_route(), Some(r0));
    assert!(rt(&d.a, r1).live() && sus(&d.a, r1).is_none());
    // 满 30 秒：计时协程这一轮就换回直连（算一次「换到更好的」），不比 RTT
    d.a.take_events();
    tokio::time::advance(ms(200)).await;
    d.a.poll_timers(Instant::now());
    assert_eq!(d.a.send_route(), Some(r1), "满 30 秒，直连优先、自己换回直连");
    assert_eq!(switches(&d.a.take_events()), vec![(Some(r0), r1, Cause::Better)]);
}

// ═════════════ 「换下的时刻」：直连反复因为可疑被换下，冷却翻倍 ═════════════

/// 会话在直连上（`r[q]`），Relay（`r[0]`）留着不关；空闲 END 推到 10 小时（这几个用例要跑半小时以上）。
async fn on_direct_with_relay() -> (Duo, usize) {
    let t = Timing { extra_route_grace: secs(3600), idle_end: secs(36000), ..Timing::default() };
    let mut d = Duo::with(t, Limits::default());
    let q = d.add_route(RouteKind::Quic);
    d.settle();
    verified(&mut d.a);
    d.tick(ms(150)).await;
    let (r0, r1) = (d.r[0].0, d.r[q].0);
    d.a.switch_to(Some(r0), Some(r1), Cause::Better, Instant::now());
    d.tick(ms(500)).await;
    assert_eq!(d.a.send_route(), Some(r1));
    (d, q)
}

/// 直连当发送路由时本地 IP 不在了：当场标可疑、换到 Relay；2 秒后放开，下一个周期 PING（15 秒）的 PONG 回来就不再
/// 可疑。返回换下的时刻。
async fn flap_direct(d: &mut Duo, q: usize) -> Instant {
    let (r0, r1) = (d.r[0].0, d.r[q].0);
    assert_eq!(d.a.send_route(), Some(r1));
    d.drop_ba[q] = true;
    let t0 = Instant::now();
    d.a.on_local_ip_gone(r1, t0);
    assert_eq!(d.a.send_route(), Some(r0), "可疑：换到 Relay");
    d.run(secs(2), ms(500)).await;
    d.drop_ba[q] = false;
    for _ in 0..40 {
        if sus(&d.a, r1).is_none() {
            break;
        }
        d.tick(ms(500)).await;
    }
    assert!(sus(&d.a, r1).is_none() && rt(&d.a, r1).live(), "直连又好了");
    assert!(Instant::now() < t0 + secs(25));
    t0
}

/// 换下以后冷却 `hold` 正好到点才换回直连：差 500ms 还在 Relay，到点这一轮换回。返回换回的时刻。
async fn back_after(d: &mut Duo, q: usize, t0: Instant, hold: Duration) -> Instant {
    let (r0, r1) = (d.r[0].0, d.r[q].0);
    d.run(t0 + hold - ms(500) - Instant::now(), ms(500)).await;
    assert_eq!(Instant::now(), t0 + hold - ms(500));
    assert_eq!(d.a.send_route(), Some(r0), "冷却 {hold:?} 还没到");
    assert!(rt(&d.a, r1).live() && sus(&d.a, r1).is_none());
    d.tick(ms(500)).await;
    assert_eq!(d.a.send_route(), Some(r1), "冷却 {hold:?} 到点，换回直连");
    Instant::now()
}

#[tokio::test(start_paused = true)]
async fn flapping_direct_cooldown_doubles_up_to_10min() {
    // 丢包重的直连反复可疑：每次换回直连以后不到 5 分钟又被换下，冷却 30 秒、60 秒、120 秒……最长 10 分钟
    let (mut d, q) = on_direct_with_relay().await;
    for hold in [30, 60, 120, 240, 480, 600, 600] {
        let t0 = flap_direct(&mut d, q).await;
        back_after(&mut d, q, t0, secs(hold)).await;
    }
    // Relay 被换下的冷却照旧 30 秒，不受直连的次数影响：Relay 当发送路由时可疑，换到直连
    let (r0, r1) = (d.r[0].0, d.r[q].0);
    assert_eq!(rt(&d.a, r1).swapped_hold, secs(600));
    d.run(secs(10), ms(500)).await;
    d.a.switch_to(Some(r1), Some(r0), Cause::Better, Instant::now());
    d.a.on_local_ip_gone(r0, Instant::now());
    assert_eq!(d.a.send_route(), Some(r1));
    assert_eq!(rt(&d.a, r0).swapped_hold, secs(30));
}

#[tokio::test(start_paused = true)]
async fn direct_cooldown_resets_after_5min_on_direct() {
    // 直连当发送路由连续 5 分钟没被换下，n 清零；差一点不到 5 分钟又被换下，照样翻倍
    let (mut d, q) = on_direct_with_relay().await;
    let t0 = flap_direct(&mut d, q).await;
    let back = back_after(&mut d, q, t0, secs(30)).await;
    let t0 = flap_direct(&mut d, q).await;
    assert!(t0 < back + secs(300));
    let back = back_after(&mut d, q, t0, secs(60)).await;
    // 不到 5 分钟（差 500ms）：照样翻倍
    d.run(back + secs(300) - ms(500) - Instant::now(), ms(500)).await;
    let t0 = flap_direct(&mut d, q).await;
    assert_eq!(t0, back + secs(300) - ms(500));
    let back = back_after(&mut d, q, t0, secs(120)).await;
    // 满 5 分钟：清零，回到 30 秒
    d.run(back + secs(300) - Instant::now(), ms(500)).await;
    let t0 = flap_direct(&mut d, q).await;
    back_after(&mut d, q, t0, secs(30)).await;
}

#[tokio::test(start_paused = true)]
async fn direct_cooldown_resets_on_net_change_and_peer_netchg() {
    // 本机网络变化、收到对方的 netchg：n 清零；已经换下的直连，冷却也缩回 30 秒（换了网络就该重新试）
    let netchg = || Bytes::from_static(br#"{"t":"netchg"}"#);
    for peer in [false, true] {
        let (mut d, q) = on_direct_with_relay().await;
        for hold in [30, 60] {
            let t0 = flap_direct(&mut d, q).await;
            back_after(&mut d, q, t0, secs(hold)).await;
        }
        // 第三次本该 120 秒；换下 20 秒时网络变了
        let t0 = flap_direct(&mut d, q).await;
        d.run(t0 + secs(20) - Instant::now(), ms(500)).await;
        if peer {
            assert!(d.b.send_ctrl(netchg()));
            d.settle();
            assert!(d.a.take_events().iter().any(|e| matches!(e, LinkEvent::PeerNetChg)), "主控方处理了 netchg");
        } else {
            d.a.on_net_change(Instant::now());
            d.settle();
        }
        back_after(&mut d, q, t0, secs(30)).await;
        // 之后从 n = 0 算起
        let t0 = flap_direct(&mut d, q).await;
        back_after(&mut d, q, t0, secs(30)).await;
        let t0 = flap_direct(&mut d, q).await;
        back_after(&mut d, q, t0, secs(60)).await;
    }
}

#[tokio::test(start_paused = true)]
async fn direct_in_long_cooldown_still_taken_when_relay_dies() {
    // 冷却再长，别的活路由都死了时照样选它（原来的例外不变）
    let (mut d, q) = on_direct_with_relay().await;
    let (r0, r1) = (d.r[0].0, d.r[q].0);
    for hold in [30, 60, 120] {
        let t0 = flap_direct(&mut d, q).await;
        back_after(&mut d, q, t0, secs(hold)).await;
    }
    let t0 = flap_direct(&mut d, q).await;
    assert_eq!(rt(&d.a, r1).swapped_hold, secs(240));
    d.run(t0 + secs(60) - Instant::now(), ms(500)).await;
    assert_eq!(d.a.send_route(), Some(r0));
    d.a.route_failed(r0, "1001", Instant::now());
    assert_eq!(d.a.send_route(), Some(r1), "Relay 死了：冷却里的直连照样选");
}

// ═════════════ 锁存只认新鲜的进展（真机实测时补的，场景 1 UDP 黑洞）═════════════

/// 每 100ms 打一个字（`linkprobe` 回显的节奏），跑 `total`；返回打了几个。
async fn type_for(n: &mut Net, ch: u32, total: Duration) -> usize {
    let mut i = 0usize;
    n.run_with(total, |n| {
        if i.is_multiple_of(20) {
            key(&mut n.a, ch);
        }
        i += 1;
    })
    .await;
    i.div_ceil(20)
}

/// 真机场景 1 的前半段：会话先在 Relay 上（单向 250ms，约等于经 CF 的 Relay），挂上直连（单向 5ms）、换过去，
/// Relay 被保留集合关掉，只剩直连。主控方每 100ms 打一个字；打一个字、它送到对方以后（对方的确认要等 100ms 才发），
/// 两个方向一起挡上（`hold`：pf 丢 UDP、QUIC 自己重传，对 Link 来说承载卡住了、没断）；照常打字，直到直连被标成可疑。
/// 返回（网，通道，直连在 `n.r` 里的下标，挡上之前送到、确认丢在回程的那个字的 `seq`，打了几个字）。
async fn blocked_direct_marked() -> (Net, u32, usize, u64, usize) {
    let (mut n, ch, q) = relay_then_direct(wire(250), wire(5)).await;
    let rq = n.r[q].0;
    n.run(secs(15)).await;
    assert_eq!(n.a.send_route(), Some(rq));
    assert_eq!(n.a.live_routes(), 1, "Relay 已经被保留集合关掉");
    let mut keys = type_for(&mut n, ch, secs(1)).await;
    let old = key(&mut n.a, ch);
    keys += 1;
    n.step().await;
    n.step().await;
    assert!(n.b.recv() >= old && n.a.acked() < old, "挡上之前送到了，确认还没发");
    n.set(q, Wire { hold: true, ..wire(5) });
    n.a.take_events();
    let t0 = Instant::now();
    let mut i = 0usize;
    while sus(&n.a, rq).is_none() {
        assert!(Instant::now() < t0 + secs(10), "没判可疑");
        if i.is_multiple_of(20) {
            key(&mut n.a, ch);
            keys += 1;
        }
        i += 1;
        n.step().await;
    }
    let at = Instant::now() - t0;
    assert!(at >= ms(2800) && at <= secs(3), "{at:?}");
    assert_eq!(sus(&n.a, rq), Some(SuspectClass::Silent));
    assert!(n.a.acked() < old, "旧帧的确认丢在回程上");
    (n, ch, q, old, keys)
}

#[tokio::test(start_paused = true)]
async fn old_frames_acked_via_new_relay_keep_suspect_and_switch_at_once() {
    // 「锁存」（真机实测时补的，场景 1）：挡上之前经直连送到、确认丢在回程的旧帧，Relay 挂上以后对方经 Relay
    // （握手的 `recv`）补回确认：照样释放重传，但不清可疑，Relay 一挂上就换过去（静默），不再等一轮静默检测
    let (mut n, ch, q, old, mut keys) = blocked_direct_marked().await;
    let rq = n.r[q].0;
    // node 开始建 Relay（扣一次静默的预算）；约 3.6 秒后挂上，这期间照常打字（照样写在直连上）
    assert!(n.a.relay_started(Instant::now()));
    keys += type_for(&mut n, ch, ms(3600)).await;
    assert_eq!(n.a.send_route(), Some(rq));
    let pongs = rt(&n.a, rq).pongs;
    let r2 = n.add(RouteKind::Relay, true, wire(250));
    let r2 = n.r[r2].0;
    assert!(n.a.acked() >= old, "对方经 Relay 确认了挡上之前送到的旧帧");
    assert_eq!(sus(&n.a, rq), Some(SuspectClass::Silent), "旧帧的确认不清可疑");
    assert_eq!(n.a.send_route(), Some(r2), "Relay 一挂上就换过去");
    assert_eq!(switches(&n.a.take_events()), vec![(Some(rq), r2, Cause::Silent)]);
    // 之后：没确认的帧在 Relay 上重写、送到；直连一直没有新鲜的进展，照样可疑
    keys += type_for(&mut n, ch, secs(2)).await;
    n.run(secs(2)).await;
    assert_eq!(n.a.acked(), n.a.next_seq);
    assert_eq!(read_all(&mut n.b, ch).len(), keys);
    assert_eq!((n.a.send_route(), sus(&n.a, rq), rt(&n.a, rq).pongs), (Some(r2), Some(SuspectClass::Silent), pongs));
    assert!(switches(&n.a.take_events()).is_empty());
}

#[tokio::test(start_paused = true)]
async fn suspect_cleared_by_own_pong_or_ack_of_frame_written_after_mark() {
    // 「锁存」（真机实测时补的）：标可疑以后这条路由真的恢复了，照样清掉可疑
    // ① 它自己回了 PONG：两个方向都放开，对方挡着的那个确认（旧帧的）先到、不清；探测 PING 的 PONG 接着到、清掉
    let (mut n, _, q, old, _) = blocked_direct_marked().await;
    let rq = n.r[q].0;
    n.run(ms(500)).await;
    let pongs = rt(&n.a, rq).pongs;
    n.set(q, wire(5));
    n.step().await;
    assert!(n.a.acked() >= old && n.a.acked() < n.a.next_seq, "先到的只是挡上之前那个字的确认");
    assert_eq!(sus(&n.a, rq), Some(SuspectClass::Silent), "旧帧的确认不清可疑");
    n.step().await;
    assert!(rt(&n.a, rq).pongs > pongs);
    assert!(sus(&n.a, rq).is_none(), "自己的 PONG 回来就不再可疑");
    n.run(secs(1)).await;
    assert_eq!((n.a.send_route(), n.a.acked()), (Some(rq), n.a.next_seq));
    assert!(switches(&n.a.take_events()).is_empty());
    // ② 标可疑之后写在它上面的帧被确认：只放开出方向，标可疑之后打的字送到了，对方经新挂的 Relay（握手的 `recv`）
    // 回了确认，直连自己的 PONG 还挡着：清掉可疑，留在直连上（Relay 不换过去）
    let (mut n, ch, q, _, _) = blocked_direct_marked().await;
    let rq = n.r[q].0;
    assert!(n.a.relay_started(Instant::now()));
    n.ab[q].w.hold = false;
    n.run(ms(100)).await;
    let late = key(&mut n.a, ch);
    n.run(ms(100)).await;
    assert!(n.b.recv() >= late && n.a.acked() < late);
    let pongs = rt(&n.a, rq).pongs;
    let r2 = n.add(RouteKind::Relay, true, wire(250));
    let r2 = n.r[r2].0;
    assert!(n.a.acked() >= late);
    assert_eq!(rt(&n.a, rq).pongs, pongs, "直连的 PONG 还挡着");
    assert!(sus(&n.a, rq).is_none(), "标可疑之后写在它上面的帧被确认了：不再可疑");
    assert_eq!(n.a.send_route(), Some(rq));
    // 回程也放开：一直留在直连上
    n.ba[q].w.hold = false;
    type_for(&mut n, ch, secs(2)).await;
    n.run(secs(1)).await;
    assert_eq!((n.a.send_route(), sus(&n.a, rq), n.a.acked()), (Some(rq), None, n.a.next_seq));
    assert!(rt(&n.a, r2).live());
    assert!(switches(&n.a.take_events()).is_empty());
}

#[tokio::test(start_paused = true)]
async fn queue_outcome_ignores_old_frames_acked_via_new_relay() {
    // 「排队的误报和退避」（真机实测时补的）：X 标成排队的可疑、为它建 Relay（排队的动作）以后，标上之前写在 X 上的
    // 帧经新挂的 Relay 被确认：不算 X 有进展，不是误报、`k` 不动，X 照样可疑、换过去；X 自己的 PONG 回来才算误报
    let mut d = grace_1h();
    let ch = d.open("rpc");
    d.run(secs(1), ms(100)).await;
    let x = d.r[0].0;
    // X 上写一个字，对方收到了，确认丢在回程
    d.drop_ba[0] = true;
    let k = key(&mut d.a, ch);
    d.tick(ms(200)).await;
    assert!(d.b.recv() >= k && d.a.acked() < k);
    hear(&mut d, x);
    let t = Instant::now();
    d.a.mark_suspect(x, SuspectClass::Queue, t);
    d.a.choose_send_route(t);
    assert!(d.a.relay_started(t));
    assert_eq!((d.a.budget.k(), d.a.queue_watch), (0, Some(x)));
    d.a.take_events();
    let y = d.add_route(RouteKind::Relay);
    let y = d.r[y].0;
    assert!(d.a.acked() >= k, "对方经新 Relay 确认了那个字");
    assert_eq!(sus(&d.a, x), Some(SuspectClass::Queue));
    assert_eq!((d.a.budget.k(), d.a.queue_watch), (0, Some(x)), "旧帧的确认不算误报");
    assert_eq!(d.a.send_route(), Some(y));
    assert_eq!(switches(&d.a.take_events()), vec![(Some(x), y, Cause::Queue)]);
    // X 的回程好了，它自己的 PONG 回来：误报
    d.drop_ba[0] = false;
    fresh(&mut d, x);
    assert!(sus(&d.a, x).is_none());
    assert_eq!((d.a.budget.k(), d.a.queue_watch), (1, None));
}

#[tokio::test(start_paused = true)]
async fn frame_rewritten_on_suspect_route_but_delivered_by_dead_relay_is_not_fresh() {
    // 直连 D 两个方向都挡着、可疑（静默），换到 Relay 1；Relay 1 送到了一个字 k1、确认还在回程上时 Relay 1 断了
    // （Hub 重启之类）。D 是唯一的活路由，照「别的都死了」当回发送路由，重写 Relay 1 写过的 k1（标可疑以后写在 D 上，可 D
    // 根本送不出去）。新的 Relay 2 挂上，握手的 `recv` 确认了 Relay 1 送到的 k1：最后写它的是 D、写在标可疑之后，照现在的
    // 判法算 D 的新鲜进展、清掉可疑，Relay 2 挂上不换过去，又要等一轮静默门限（和场景 1 同一个症状）
    let (mut n, ch, q, _, _) = blocked_direct_marked().await;
    let rq = n.r[q].0;
    assert!(n.a.relay_started(Instant::now()));
    n.run(ms(500)).await;
    let i1 = n.add(RouteKind::Relay, true, wire(250));
    let (r1, r1b) = n.r[i1];
    assert_eq!(n.a.send_route(), Some(r1));
    n.run(secs(2)).await;
    assert_eq!(n.a.acked(), n.a.next_seq, "Relay 1 上的积压都送完了");
    let k1 = key(&mut n.a, ch);
    n.run(ms(300)).await;
    assert!(n.b.recv() >= k1 && n.a.acked() < k1, "Relay 1 送到了 k1，确认还在回程上");
    // Relay 1 断了
    let now = Instant::now();
    n.ab[i1].w.cut = true;
    n.ba[i1].w.cut = true;
    n.a.route_failed(r1, "rst", now);
    n.b.route_failed(r1b, "rst", now);
    assert_eq!(n.a.send_route(), Some(rq), "只剩 D：别的都死了，例外");
    assert_eq!(sus(&n.a, rq), Some(SuspectClass::Silent));
    // D 重写 Relay 1 写过的 k1（写进挡着的承载）
    n.run(ms(100)).await;
    assert!(n.a.relay_started(Instant::now()), "照样想建 Relay（这次可疑已经扣过）");
    n.run(ms(500)).await;
    let i2 = n.add(RouteKind::Relay, true, wire(250));
    let r2 = n.r[i2].0;
    assert!(n.a.acked() >= k1, "Relay 2 握手的 recv 确认了 Relay 1 送到的 k1");
    assert_eq!(sus(&n.a, rq), Some(SuspectClass::Silent), "D 一帧也没送出去：k1 别的路由也写过，不该算 D 新鲜的进展");
    assert_eq!(n.a.send_route(), Some(r2), "Relay 2 一挂上就该换过去");
}

#[tokio::test(start_paused = true)]
async fn local_ip_gone_on_already_suspect_route_earlier_frames_are_not_fresh() {
    // D 已经可疑（静默）、还是发送路由（没别的路由，Relay 在建）。出方向通了、回程还挡着：标可疑以后打的字
    // 经 D 送到了，确认挡在回程。接着 D 的本地 IP 没了（Wi-Fi 断了，「探测 PING」第 3 条直接标可疑），之后 D 什么都
    // 送不出去。已经可疑的再标不重记 `written`，所以本地 IP 没了以前写的那个字，经新挂的 Relay 2 被确认时照样算新鲜，
    // D 的可疑被清掉、Relay 2 不换过去
    let (mut n, ch, q, _, _) = blocked_direct_marked().await;
    let rq = n.r[q].0;
    assert!(n.a.relay_started(Instant::now()));
    n.ab[q].w.hold = false;
    n.run(ms(100)).await;
    let late = key(&mut n.a, ch);
    n.run(ms(100)).await;
    assert!(n.b.recv() >= late && n.a.acked() < late);
    // D 的本地 IP 没了：之后 D 写的东西都送不到
    n.ab[q].w.cut = true;
    n.a.on_local_ip_gone(rq, Instant::now());
    assert_eq!((n.a.send_route(), sus(&n.a, rq)), (Some(rq), Some(SuspectClass::Silent)));
    n.run(ms(500)).await;
    let i2 = n.add(RouteKind::Relay, true, wire(250));
    let r2 = n.r[i2].0;
    assert!(n.a.acked() >= late, "Relay 2 握手的 recv 确认了本地 IP 没了以前送到的那个字");
    assert_eq!(sus(&n.a, rq), Some(SuspectClass::Silent), "本地 IP 没了以前写的帧被确认，证明不了 D 现在通");
    assert_eq!(n.a.send_route(), Some(r2), "Relay 2 一挂上就该换过去");
}

// ═════════════ 写超时按进度算 ═════════════

#[tokio::test(start_paused = true)]
async fn write_timeout_counts_progress() {
    // 一次写挂了 13 秒、这期间对方一直在确认：不判死；写挂着、也没有进展：10 秒判死
    let mut d = Duo::new();
    // 和 W 无关：W 固定在上限 64 KiB（改成自适应之前的默认），一窗写完、不等 100ms 的延迟确认
    d.a.pin_w_max();
    d.b.pin_w_max();
    let ch = d.open("rpc");
    d.tick(ms(150)).await;
    let (ra, rb) = d.r[0];
    write_some(&mut d.a, ch, &[5u8; 6 * 4096]);
    // 写协程一口气写进去前 5 帧（承载收下了，慢慢往外送），卡在第 6 帧上：之后不再来取
    let mut sent = vec![];
    let mut t_block = None;
    while sent.len() < 6 {
        match d.a.writer_next(ra, Instant::now(), 0) {
            WriteOut::Frame { pt, ping, .. } => {
                assert!(ping.is_none());
                if is_sess(&rf::decode(pt.clone()).unwrap()) {
                    sent.push(pt);
                }
            }
            other => panic!("{other:?}"),
        }
    }
    t_block.get_or_insert(Instant::now());
    let t_block = t_block.unwrap();
    // 前 5 帧每 3 秒送到对方一帧，对方 100ms 内确认：每次都是进展
    for f in sent.iter().take(5) {
        Duo::feed(&mut d.b, rb, std::slice::from_ref(f));
        tokio::time::advance(ms(100)).await;
        d.b.poll_timers(Instant::now());
        let back = Duo::drain(&mut d.b, rb);
        Duo::feed(&mut d.a, ra, &back);
        tokio::time::advance(ms(2900)).await;
        d.a.poll_timers(Instant::now());
        assert!(rt(&d.a, ra).live(), "写挂着，但一直有进展");
    }
    let last = rt(&d.a, ra).t_progress;
    assert!(Instant::now() - t_block >= secs(13) + ms(1000), "这次写已经挂了 15 秒");
    tokio::time::advance(last + secs(10) - Instant::now() - ms(50)).await;
    d.a.poll_timers(Instant::now());
    assert!(rt(&d.a, ra).live());
    tokio::time::advance(ms(100)).await;
    d.a.poll_timers(Instant::now());
    assert!(!rt(&d.a, ra).live(), "最后一次进展以后又挂了 10 秒：写超时");
    assert!(d.a.recovery.is_some(), "写超时 = 路由死亡");
    // 一开始就挂着、没有进展：从开始写算 10 秒
    let mut d = Duo::new();
    let ch = d.open("rpc");
    d.tick(ms(150)).await;
    let ra = d.r[0].0;
    write_some(&mut d.a, ch, b"z");
    assert!(matches!(d.a.writer_next(ra, Instant::now(), 0), WriteOut::Frame { .. }));
    let t0 = Instant::now();
    tokio::time::advance(secs(10) - ms(50)).await;
    d.a.poll_timers(Instant::now());
    assert!(rt(&d.a, ra).live());
    tokio::time::advance(ms(100)).await;
    d.a.poll_timers(Instant::now());
    assert!(!rt(&d.a, ra).live());
    assert!(Instant::now() - t0 < secs(11));
}

// ═════════════ 响应方跟着主控方 ═════════════

#[tokio::test(start_paused = true)]
async fn responder_follows_once_when_old_tail_is_all_duplicates() {
    // 主控方从路由 1 换到路由 2，路由 1 上还有一窗尾巴、路由 1 比路由 2 慢：响应方只切一次；
    // 路由 1 比路由 2 快：响应方先留在路由 1、等路由 2 的新帧再切。两条都是 Relay（种类和这里无关；验证过的直连会被主控方当场换上去）
    let mut d = Duo::new();
    let q = d.add_route(RouteKind::Relay);
    d.settle();
    let ch = d.open("rpc");
    d.tick(ms(150)).await;
    let ((r0, rb0), (r1, rb1)) = (d.r[0], d.r[q]);
    assert_eq!(d.b.send_route(), Some(rb0));
    d.b.take_events();
    // 路由 1 慢：r0 写出去的尾巴还在路上（先扣着），主控方换到 r1、r1 重写的先到
    d.drop_ab[0] = true;
    let mark = d.log_ab[0].len();
    write_some(&mut d.a, ch, &[1u8; 20 * 1024]);
    d.settle();
    d.a.switch_to(Some(r0), Some(r1), Cause::Better, Instant::now());
    d.settle();
    assert_eq!(d.b.send_route(), Some(rb1));
    // r0 的尾巴现在才到：全是重复帧，不让 recv 前进，响应方不被拉回去
    let tail: Vec<RouteFrame> = d.log_ab[0][mark..].to_vec();
    assert!(tail.iter().any(is_sess));
    for f in tail {
        d.b.on_frame(rb0, f, Instant::now());
    }
    d.drop_ab[0] = false;
    d.run(secs(3), ms(100)).await;
    assert_eq!(d.b.send_route(), Some(rb1));
    assert_eq!(switches(&d.b.take_events()).len(), 1);
    // 路由 1 快：r1 的尾巴先到（让 recv 前进），主控方换回 r0、r0 重写的是重复帧：先留在 r1，r0 送来新帧才切
    tokio::time::advance(secs(2)).await;
    write_some(&mut d.a, ch, &[2u8; 8 * 1024]);
    let top = d.a.next_seq;
    let out = Duo::drain(&mut d.a, r1);
    Duo::feed(&mut d.b, rb1, &out);
    assert_eq!(d.b.recv(), top);
    d.a.switch_to(Some(r1), Some(r0), Cause::Better, Instant::now());
    let dup = Duo::drain(&mut d.a, r0);
    assert!(dup.iter().any(|p| is_sess(&rf::decode(p.clone()).unwrap())), "r0 重写了没确认的帧");
    Duo::feed(&mut d.b, rb0, &dup);
    d.b.poll_timers(Instant::now());
    assert_eq!(d.b.send_route(), Some(rb1), "r0 上来的都是重复帧：留在 r1");
    write_some(&mut d.a, ch, b"new");
    d.settle();
    d.b.poll_timers(Instant::now());
    assert_eq!(d.b.send_route(), Some(rb0), "r0 送来了新帧：切过去");
    assert_eq!(switches(&d.b.take_events()).len(), 1);
}

/// 只让 a 在 `to` 上发一个字，交给 b（b 跑计时、回 ACK）。
async fn a_sends_on(d: &mut Duo, ch: u32, to: usize, adv: Duration) {
    let ra = d.r[to].0;
    let cur = d.a.send_route();
    if cur != Some(ra) {
        d.a.switch_to(cur, Some(ra), Cause::Better, Instant::now());
    }
    write_some(&mut d.a, ch, b"k");
    d.settle();
    tokio::time::advance(adv).await;
    d.b.poll_timers(Instant::now());
    d.settle();
}

#[tokio::test(start_paused = true)]
async fn responder_dwell_and_follow_budget() {
    // 两条交替送到同一段：每 `max(1s, 2×rtt)` 最多切一次，60 秒里跟着切不超过 4 次
    let t = Timing { extra_route_grace: secs(3600), ..Timing::default() };
    let mut d = Duo::with(t, Limits::default());
    let q = d.add_route(RouteKind::Relay);
    d.settle();
    let ch = d.open("rpc");
    d.tick(ms(150)).await;
    d.b.take_events();
    let t0 = Instant::now();
    let mut at = vec![];
    let mut cur = d.b.send_route();
    let mut look = |d: &Duo, at: &mut Vec<Duration>| {
        if d.b.send_route() != cur {
            cur = d.b.send_route();
            at.push(Instant::now() - t0);
        }
    };
    for i in 0..600 {
        let ra = d.r[if i % 2 == 0 { q } else { 0 }].0;
        let c = d.a.send_route();
        d.a.switch_to(c, Some(ra), Cause::Better, Instant::now());
        write_some(&mut d.a, ch, b"k");
        d.settle();
        look(&d, &mut at);
        tokio::time::advance(ms(100)).await;
        d.b.poll_timers(Instant::now());
        look(&d, &mut at);
        d.settle();
    }
    let sw = switches(&d.b.take_events());
    assert_eq!(sw.len(), at.len());
    assert!(sw.iter().all(|s| s.2 == Cause::Follow), "{sw:?}");
    assert_eq!(at.iter().filter(|t| **t < secs(60)).count(), 4, "{at:?}");
    assert!(at.windows(2).all(|w| w[1] - w[0] >= secs(1)), "驻留 1 秒：{at:?}");
}

#[tokio::test(start_paused = true)]
async fn responder_reselects_at_dwell_end_without_new_sess() {
    // 驻留到点时最近让 recv 前进的 SESS 来自另一条、之后主控方不再发东西：
    // 到点当场切过去，不等下一个 SESS（计时协程按 poll_timers 返回的时刻醒）
    let mut d = Duo::new();
    let q = d.add_route(RouteKind::Relay);
    d.settle();
    let ch = d.open("rpc");
    d.tick(ms(150)).await;
    let (rb0, rb1) = (d.r[0].1, d.r[q].1);
    a_sends_on(&mut d, ch, q, ms(10)).await;
    assert_eq!(d.b.send_route(), Some(rb1));
    let t_sw = Instant::now() - ms(10);
    a_sends_on(&mut d, ch, 0, ms(300)).await;
    assert_eq!(d.b.send_route(), Some(rb1), "驻留");
    let at = wake_until(&mut d.b, |b| b.send_route() == Some(rb0)).await;
    assert!(at <= t_sw + secs(1) + ms(1), "驻留一到就切：晚了 {:?}", at.saturating_duration_since(t_sw + secs(1)));
    assert!(at >= t_sw + secs(1));
}

/// 只按 `c.poll_timers` 返回的时刻醒（和 node 的计时协程一样），直到 `done`；返回那一刻。
async fn wake_until(c: &mut Core, done: impl Fn(&Core) -> bool) -> Instant {
    for _ in 0..1000 {
        let now = Instant::now();
        let next = c.poll_timers(now);
        if done(c) {
            return now;
        }
        tokio::time::advance(next - now).await;
    }
    panic!("never");
}

#[tokio::test(start_paused = true)]
async fn responder_reselects_when_follow_budget_returns() {
    // 跟着切的预算用完、留在 Relay 上，主控方已经在直连上：预算回来的那一刻当场切到直连
    let t = Timing { extra_route_grace: secs(3600), ..Timing::default() };
    let mut d = Duo::with(t, Limits::default());
    let q = d.add_route(RouteKind::Quic);
    d.settle();
    verified(&mut d.a);
    let ch = d.open("rpc");
    d.tick(ms(150)).await;
    let (rb0, rb1) = (d.r[0].1, d.r[q].1);
    d.b.take_events();
    // 4 次跟着切，每次隔 1.1 秒
    let mut first = None;
    for i in 0..4 {
        a_sends_on(&mut d, ch, if i % 2 == 0 { q } else { 0 }, ms(1100)).await;
        first.get_or_insert(Instant::now() - ms(1100));
    }
    assert_eq!(switches(&d.b.take_events()).len(), 4);
    assert_eq!(d.b.send_route(), Some(rb0));
    // 主控方之后一直在直连上发：预算用完，留在 Relay
    let back = first.unwrap() + WINDOW_60;
    while Instant::now() + ms(500) < back {
        a_sends_on(&mut d, ch, q, ms(500)).await;
        assert_eq!(d.b.send_route(), Some(rb0));
    }
    let at = wake_until(&mut d.b, |b| b.send_route() == Some(rb1)).await;
    assert!(at >= back && at <= back + ms(1), "预算回来的那一刻当场切到直连：{:?}", at.saturating_duration_since(back));
}

const WINDOW_60: Duration = Duration::from_secs(60);

// ═════════════ 存活：可疑、Q、探测 PING ═════════════

#[tokio::test(start_paused = true)]
async fn silent_cut_while_typing_suspect_in_3s_and_want_relay() {
    // 「可疑和建 Relay」第 1 条：路径静默断开（两个方向）、主控方每 200ms 打一个字：R_in 2 秒内降到 0，
    // `max(3s, 3×rtt)` 内判可疑（静默）；只有这一条路由，要并行建 Relay
    let mut n = Net::new(Timing::default());
    n.add(RouteKind::Relay, true, wire(25));
    let ch = n.open("rpc").await;
    n.run(secs(2)).await;
    let r0 = n.r[0].0;
    n.a.take_events();
    n.set(0, Wire { cut: true, ..wire(25) });
    let t0 = Instant::now();
    let (mut zero, mut marked) = (None, None);
    let mut i = 0u32;
    while Instant::now() < t0 + secs(6) {
        if i.is_multiple_of(40) {
            key(&mut n.a, ch);
        }
        i += 1;
        n.step().await;
        let now = Instant::now();
        if zero.is_none() && rtm(&mut n.a, r0).rin.rate(now) == 0.0 {
            zero = Some(now - t0);
        }
        if marked.is_none() && sus(&n.a, r0).is_some() {
            marked = Some(now - t0);
        }
    }
    let (zero, marked) = (zero.unwrap(), marked.unwrap());
    assert!(zero <= secs(2), "{zero:?}");
    // 第一个字写出（第一步）起在等；门限 max(3s, 3 × 50ms) = 3 秒（这时 R_in = 0、Q = 0）
    assert!(marked >= secs(3) && marked <= secs(3) + ms(15), "{marked:?}");
    assert_eq!(sus(&n.a, r0), Some(SuspectClass::Silent));
    let ev = n.a.take_events();
    assert!(ev.contains(&LinkEvent::Suspect { route: r0, class: SuspectClass::Silent }), "{ev:?}");
    assert_eq!(ev.iter().filter(|e| **e == LinkEvent::WantRelay).count(), 1, "从没有变成有的时候报一次：{ev:?}");
    let now = Instant::now();
    let w = n.a.relay_want(now).unwrap();
    assert_eq!((w.route, w.class, w.charged), (r0, SuspectClass::Silent, false));
    let live = n.a.route_live();
    assert_eq!(live.len(), 1);
    assert!(live[0].send && live[0].suspect == Some(SuspectClass::Silent) && live[0].inflight > 0 && live[0].progressed);
    // node 开始建：扣一次静默的预算；失败、按退避重建：不再扣；建成、换过去：和开始建算同一次
    assert!(n.a.relay_started(now));
    assert!(n.a.relay_want(now).unwrap().charged);
    tokio::time::advance(secs(2)).await;
    assert!(n.a.relay_started(Instant::now()));
    let q = n.add(RouteKind::Relay, true, wire(25));
    n.run(ms(200)).await;
    assert_eq!(n.a.send_route(), Some(n.r[q].0));
    assert!(n.a.relay_want(Instant::now()).is_none());
    assert_eq!(switches(&n.a.take_events()), vec![(Some(r0), n.r[q].0, Cause::Silent)]);
    let now = Instant::now();
    n.a.budget.charge(Cause::Silent, now);
    assert!(n.a.budget.allows(Cause::Silent, now), "这一次可疑只扣了一次：1 + 1 < 3");
    // 按键都送到了（新路由从最早没确认的帧补）
    n.run_with(secs(1), |_| {}).await;
    assert_eq!(n.a.acked(), n.a.next_seq);
}

#[tokio::test(start_paused = true)]
async fn one_way_cut_peer_switches_first_then_we_follow() {
    // 只断本端往对方的方向、对方一直在发：对方约 3 秒判可疑（静默）、换走；对方不再在这条路由上发，
    // 本端的 R_in 降到 0，跟着判可疑（静默）。两条都是 Relay（种类和这里无关），保留集合不关多出来的那条
    let mut n = Net::new(Timing { extra_route_grace: secs(3600), ..Timing::default() });
    n.add(RouteKind::Relay, true, wire(10));
    n.add(RouteKind::Relay, true, wire(10));
    let ch = n.open("rpc").await;
    n.run(secs(2)).await;
    let ((r0, rb0), (r1, rb1)) = (n.r[0], n.r[1]);
    assert_eq!((n.a.send_route(), n.b.send_route()), (Some(r0), Some(rb0)));
    n.ab[0].w.cut = true;
    let t0 = Instant::now();
    let (mut bm, mut am) = (None, None);
    let mut i = 0u32;
    let (mut ka, mut kb) = (0, 0);
    while Instant::now() < t0 + secs(10) {
        if i.is_multiple_of(40) {
            key(&mut n.a, ch);
            key(&mut n.b, ch);
            ka += 1;
            kb += 1;
        }
        i += 1;
        n.step().await;
        let el = Instant::now() - t0;
        if bm.is_none() {
            bm = sus(&n.b, rb0).map(|c| (el, c));
        }
        if am.is_none() {
            am = sus(&n.a, r0).map(|c| (el, c));
        }
    }
    let (bt, bc) = bm.unwrap();
    assert_eq!(bc, SuspectClass::Silent);
    assert!(bt >= secs(3) && bt <= secs(3) + ms(50), "{bt:?}");
    assert_eq!(n.b.send_route(), Some(rb1), "对方换走了");
    let (at, ac) = am.unwrap();
    assert_eq!(ac, SuspectClass::Silent, "对方不在 r0 上发了，R_in 降到 0 才标上的");
    assert!(at > bt && at <= bt + secs(2) + ms(600), "{at:?} / {bt:?}");
    assert_eq!(n.a.send_route(), Some(r1));
    n.run(secs(1)).await;
    assert_eq!(read_all(&mut n.b, ch).len(), ka);
    assert_eq!(read_all(&mut n.a, ch).len(), kb);
}

#[tokio::test(start_paused = true)]
async fn thresholds_use_rtt_idle_not_loaded_srtt() {
    // 「带载以后真故障照样快」：门限里的 rtt 有 rtt_idle 取 rtt_idle（带载涨上去的 srtt
    // 不拖长），没有才取 srtt
    for (idle, probe_at, suspect_at) in [(Some(ms(50)), secs(1), secs(3)), (None, secs(4), secs(6))] {
        let mut d = Duo::new();
        let ch = d.open("rpc");
        d.run(secs(1), ms(100)).await;
        let r0 = d.r[0].0;
        d.drop_ab[0] = true;
        d.drop_ba[0] = true;
        let r = rtm(&mut d.a, r0);
        r.srtt = Some(secs(2));
        r.idle_samples = idle.into_iter().collect();
        write_some(&mut d.a, ch, b"x");
        d.settle();
        let t0 = Instant::now();
        let at = |d: &mut Duo, t: Duration| {
            let now = t0 + t;
            d.a.poll_timers(now);
            (rt(&d.a, r0).probe_outstanding(), sus(&d.a, r0))
        };
        tokio::time::advance(probe_at - ms(50)).await;
        assert_eq!(at(&mut d, probe_at - ms(50)), (false, None), "{idle:?}");
        tokio::time::advance(ms(100)).await;
        assert_eq!(at(&mut d, probe_at + ms(50)), (true, None), "{idle:?}：在等满 max(1s, 2×rtt) 发探测 PING");
        tokio::time::advance(suspect_at - probe_at - ms(100)).await;
        assert_eq!(at(&mut d, suspect_at - ms(50)).1, None, "{idle:?}");
        tokio::time::advance(ms(100)).await;
        assert_eq!(at(&mut d, suspect_at + ms(50)).1, Some(SuspectClass::Silent), "{idle:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn queue_class_waits_3s_plus_q_and_latches_to_silent() {
    // 「可疑」「排队余量 Q」「两种可疑」：对方还在这条路由上发（R_in > 0）时门限是 min(40 s, max(3s, 3×rtt) + Q)，
    // 标上的是「排队」；对方停下、R_in 降到 0 改算静默（不另报），之后 R_in 又大于 0 也一直算静默
    let mut d = Duo::new();
    let ch = d.open("rpc");
    d.run(secs(1), ms(100)).await;
    let r0 = d.r[0].0;
    d.a.take_events();
    d.drop_ab[0] = true;
    write_some(&mut d.a, ch, b"x");
    d.settle();
    let t0 = Instant::now();
    // b 每 200ms 打一个字（一条 41 字节）：R_in 约 205 字节/秒，Q = min(30 s, 192 KiB ÷ R_in) = 30 秒，门限 33 秒
    let mut i = 0u32;
    let mut marked = None;
    while Instant::now() < t0 + secs(34) {
        if i.is_multiple_of(2) {
            write_some(&mut d.b, ch, b"y");
        }
        i += 1;
        d.tick(ms(100)).await;
        if marked.is_none() {
            marked = sus(&d.a, r0).map(|c| (Instant::now() - t0, c));
        }
    }
    let (at, class) = marked.unwrap();
    assert_eq!(class, SuspectClass::Queue);
    assert!(at >= secs(33) && at <= secs(33) + ms(100), "{at:?}");
    // 对方停下：R_in 2 秒内降到 0，改算静默
    d.run(secs(3), ms(100)).await;
    assert_eq!(sus(&d.a, r0), Some(SuspectClass::Silent));
    // 对方又发：仍算静默
    for _ in 0..20 {
        write_some(&mut d.b, ch, b"y");
        d.tick(ms(100)).await;
    }
    assert!(rtm(&mut d.a, r0).rin.rate(Instant::now()) > 0.0);
    assert_eq!(sus(&d.a, r0), Some(SuspectClass::Silent));
    let ev = d.a.take_events();
    assert_eq!(ev.iter().filter(|e| matches!(e, LinkEvent::Suspect { .. })).count(), 1, "改算静默不另报：{ev:?}");
    assert!(ev.contains(&LinkEvent::Suspect { route: r0, class: SuspectClass::Queue }));
}

#[tokio::test(start_paused = true)]
async fn probe_rule2_peer_new_route() {
    // 「探测 PING」第 2 条：主控方收到对方新挂的路由，在当前发送路由上发一个探测 PING；`max(1s, 2×rtt) + Q` 内
    // 它没有进展就标成可疑
    let mut d = Duo::new();
    d.run(secs(1), ms(100)).await;
    let r0 = d.r[0].0;
    add_by_b(&mut d, RouteKind::Relay);
    assert!(rt(&d.a, r0).probe_outstanding());
    d.settle();
    d.run(secs(3), ms(100)).await;
    assert!(sus(&d.a, r0).is_none(), "PONG 回来了：不标");
    // 当前发送路由回来的方向断了（R_in 已经是 0，Q = 0）：1 秒到点标可疑（静默），换到对方新挂的那条
    let mut d = Duo::new();
    d.run(secs(1), ms(100)).await;
    let r0 = d.r[0].0;
    d.drop_ba[0] = true;
    d.run(secs(3), ms(100)).await;
    assert_eq!(rtm(&mut d.a, r0).rin.rate(Instant::now()), 0.0);
    assert!(sus(&d.a, r0).is_none());
    let q = add_by_b(&mut d, RouteKind::Relay);
    d.settle();
    let t0 = Instant::now();
    tokio::time::advance(ms(950)).await;
    d.a.poll_timers(Instant::now());
    assert!(sus(&d.a, r0).is_none());
    tokio::time::advance(ms(100)).await;
    d.a.poll_timers(Instant::now());
    assert_eq!(sus(&d.a, r0), Some(SuspectClass::Silent), "{:?}", Instant::now() - t0);
    assert_eq!(d.a.send_route(), Some(d.r[q].0));
}

/// b 挂一条新路由、换过去（照 b 判静默以后建的 Relay），重写的帧对 a 都是重复的；过 10ms 再写一个字（新数据）。返回新路由的下标。
async fn peer_moves(d: &mut Duo, ch: u32, kind: RouteKind) -> usize {
    let q = add_by_b(d, kind);
    let (old, new) = (d.b.send_route(), d.r[q].1);
    d.b.switch_to(old, Some(new), Cause::Silent, Instant::now());
    d.settle();
    tokio::time::advance(ms(10)).await;
    key(&mut d.b, ch);
    d.settle();
    q
}

#[tokio::test(start_paused = true)]
async fn initiator_follows_peer_new_route_when_own_direction_is_cut() {
    // 「探测 PING」第 2 条：只断了 a 往 b 的方向。b 换到自己新挂的路由 N，a 收到对方从 N 来的
    // 新数据、当前的 X 从 N 挂上以来没有进展：当场跟过去，不等 X 判可疑；X 进冷却，「换到更好的」不马上换回去
    let mut d = Duo::new();
    let ch = d.open("rpc");
    d.run(secs(1), ms(100)).await;
    let x = d.r[0].0;
    d.drop_ab[0] = true;
    key(&mut d.b, ch);
    d.settle();
    d.a.take_events();
    let q = add_by_b(&mut d, RouteKind::Relay);
    let n = d.r[q].0;
    assert!(rt(&d.a, x).probe_outstanding(), "第 2 条照旧在 X 上发探测 PING");
    // b 换到 N、重写没确认的帧：对 a 是重复的，`recv` 不前进，不跟
    let (old, new) = (d.b.send_route(), d.r[q].1);
    d.b.switch_to(old, Some(new), Cause::Silent, Instant::now());
    d.settle();
    assert_eq!(d.a.send_route(), Some(x), "只有重复帧：不跟");
    tokio::time::advance(ms(10)).await;
    key(&mut d.b, ch);
    d.settle();
    assert_eq!(d.a.send_route(), Some(n), "新数据从 N 上来、X 没有进展：跟过去");
    assert_eq!(switches(&d.a.take_events()), vec![(Some(x), n, Cause::PeerMoved)]);
    assert_eq!(d.a.stats().switches[Cause::PeerMoved as usize], 1);
    assert!(sus(&d.a, x).is_none(), "X 不标可疑（还没到门限）");
    assert!(rt(&d.a, x).swapped_out_at.is_some(), "X 进冷却");
    // a 在 N 上重写、被确认；之后 X 恢复、比 N 快也不马上换回去（冷却）
    d.drop_ab[0] = false;
    d.run(secs(5), ms(100)).await;
    assert_eq!(d.a.send_route(), Some(n));
    assert_eq!(d.a.acked(), d.a.max_written());
}

#[tokio::test(start_paused = true)]
async fn initiator_does_not_follow_when_own_route_made_progress_or_new_route_unusable() {
    // 「跟到对方新挂的路由」的反面：X 从 N 挂上以来有过进展（探测 PING 的 PONG 回来了）、N 是还没验证的直连：都不跟
    let mut d = Duo::new();
    let ch = d.open("rpc");
    d.run(secs(1), ms(100)).await;
    let x = d.r[0].0;
    let q = add_by_b(&mut d, RouteKind::Relay);
    tokio::time::advance(ms(10)).await;
    d.settle();
    assert!(!rt(&d.a, x).probe_outstanding(), "PONG 回来了");
    let (old, new) = (d.b.send_route(), d.r[q].1);
    d.b.switch_to(old, Some(new), Cause::Silent, Instant::now());
    tokio::time::advance(ms(10)).await;
    key(&mut d.b, ch);
    d.settle();
    assert_eq!(d.a.send_route(), Some(x), "X 有进展：不跟");
    // 对方新挂的是直连（主控方还没验证）：不跟
    let mut d = Duo::new();
    let ch = d.open("rpc");
    d.run(secs(1), ms(100)).await;
    let x = d.r[0].0;
    d.drop_ab[0] = true;
    peer_moves(&mut d, ch, RouteKind::Quic).await;
    assert_eq!(d.a.send_route(), Some(x), "还没验证的直连：不跟");
    assert_eq!(d.a.stats().switches[Cause::PeerMoved as usize], 0);
}

#[tokio::test(start_paused = true)]
async fn follow_peer_new_route_budget_2_per_60s() {
    // 「跟到对方新挂的路由」的预算：最近 60 秒最多 2 次，第 3 次留在当前路由上
    let mut d = Duo::new();
    let ch = d.open("rpc");
    d.run(secs(1), ms(100)).await;
    let mut cur = 0;
    for i in 0..3 {
        d.drop_ab[cur] = true;
        let q = peer_moves(&mut d, ch, RouteKind::Relay).await;
        if i < 2 {
            assert_eq!(d.a.send_route(), Some(d.r[q].0), "第 {} 次跟过去", i + 1);
            cur = q;
            d.run(secs(1), ms(100)).await;
            assert_eq!(d.a.acked(), d.a.max_written(), "在新路由上重写、被确认");
        } else {
            assert_eq!(d.a.send_route(), Some(d.r[cur].0), "60 秒里第 3 次：预算用完，不跟");
        }
    }
    assert_eq!(d.a.stats().switches[Cause::PeerMoved as usize], 2);
}

/// 没有周期 PING（只有挂上时的 3 个和探测 PING）、保留集合不关路由的 Duo，外加第二条 Relay（a 建的）；跑 `warm`。
/// 返回（Duo，通道，第二条的下标）。
async fn two_relays_no_periodic_ping(warm: Duration) -> (Duo, u32, usize) {
    let t = Timing { ping_interval: secs(3600), extra_route_grace: secs(3600), ..Timing::default() };
    let mut d = Duo::with(t, Limits::default());
    let q = d.add_route(RouteKind::Relay);
    let ch = d.open("rpc");
    d.run(warm, ms(100)).await;
    assert_eq!(d.a.send_route(), Some(d.r[0].0));
    (d, ch, q)
}

/// 每 100ms 推进一次，直到 `done`，最多 `limit`；返回用了多久。
async fn tick_until(d: &mut Duo, limit: Duration, done: impl Fn(&Duo) -> bool) -> Option<Duration> {
    let t0 = Instant::now();
    while Instant::now() < t0 + limit {
        d.tick(ms(100)).await;
        if done(d) {
            return Some(Instant::now() - t0);
        }
    }
    None
}

#[tokio::test(start_paused = true)]
async fn silent_send_route_takes_held_route_that_just_answered_a_probe() {
    // 场景 A：r0 静默、换到 r1，r0 在 30 秒冷却里；r0 恢复以后 r1 又静默。r0 最近的 PONG 是 10 秒
    // 前的：先给它发探测 PING（「探测 PING」第 5 条），PONG 回来就不受冷却管、换回 r0，不等冷却到点
    let (mut d, ch, q) = two_relays_no_periodic_ping(secs(1)).await;
    let (r0, r1) = (d.r[0].0, d.r[q].0);
    d.drop_ab[0] = true;
    d.drop_ba[0] = true;
    key(&mut d.a, ch);
    tick_until(&mut d, secs(5), |d| d.a.send_route() == Some(r1)).await.expect("r0 静默、换到 r1");
    let t_out = rt(&d.a, r0).swapped_out_at.expect("r0 换下");
    d.drop_ab[0] = false;
    d.drop_ba[0] = false;
    // 没有周期 PING：r0 断着时发的探测 PING 丢了，恢复以后一直没有新的 PONG（还锁着可疑），最近的 PONG 是挂上时的
    d.run(secs(10), ms(100)).await;
    let pong = rt(&d.a, r0).last_pong.expect("r0 挂上时回过 PONG");
    assert!(Instant::now() - pong > secs(10));
    d.drop_ab[q] = true;
    d.drop_ba[q] = true;
    key(&mut d.a, ch);
    let back = tick_until(&mut d, secs(10), |d| d.a.send_route() == Some(r0)).await.expect("换回 r0");
    assert!(back <= secs(4), "r1 约 3 秒判静默、r0 回了探测的 PONG 就换回去：{back:?}");
    assert!(Instant::now() < t_out + SWAPPED_OUT_HOLD, "r0 还在冷却里");
    assert!(rt(&d.a, r0).last_pong.unwrap() > pong + secs(10), "是探测 PING 新回的 PONG");
    assert!(sus(&d.a, r0).is_none(), "PONG 也清掉了 r0 的可疑");
    assert_eq!(d.a.stats().switches[Cause::Silent as usize], 2, "静默的预算还有，按静默算");
    d.run(secs(1), ms(100)).await;
    assert_eq!(d.a.acked(), d.a.max_written(), "打的字经 r0 送到");
}

#[tokio::test(start_paused = true)]
async fn silent_budget_spent_still_takes_route_with_fresh_pong_once_per_60s() {
    // 场景 B：静默的预算用完了（网络来回闪），发送路由又静默：别的路由刚回过 PONG 就换过去，
    // 这种「静默的预算用完以后」60 秒最多 1 次
    let (mut d, ch, q) = two_relays_no_periodic_ping(secs(2)).await;
    let (r0, r1) = (d.r[0].0, d.r[q].0);
    let now = Instant::now();
    for _ in 0..3 {
        d.a.budget.charge(Cause::Silent, now);
    }
    d.drop_ab[0] = true;
    d.drop_ba[0] = true;
    key(&mut d.a, ch);
    tick_until(&mut d, secs(6), |d| d.a.send_route() == Some(r1)).await.expect("换到刚回过 PONG 的 r1");
    assert_eq!(d.a.stats().switches[Cause::SilentFresh as usize], 1);
    assert_eq!(d.a.stats().switches[Cause::Silent as usize], 0);
    // r0 恢复，r1 又静默：静默的、「静默的预算用完以后」的预算都用完了，留在 r1 上
    d.drop_ab[0] = false;
    d.drop_ba[0] = false;
    d.drop_ab[q] = true;
    d.drop_ba[q] = true;
    key(&mut d.a, ch);
    assert_eq!(tick_until(&mut d, secs(10), |d| d.a.send_route() != Some(r1)).await, None, "60 秒里第 2 次：不换");
    assert!(sus(&d.a, r1).is_some() && sus(&d.a, r0).is_none());
    assert_eq!(d.a.stats().switches[Cause::SilentFresh as usize], 1);
}

#[tokio::test(start_paused = true)]
async fn stale_ack_progress_does_not_exempt_held_route() {
    // 冷却的例外只认 PONG：冷却里的 r1 两个方向都断了，迟到的旧帧确认把它的 `t_progress` 刷新到刚才；发送路由
    // r0 静默时 r1 不算「最近回过 PONG」，不换过去（问它的 PING 回不来）
    let (mut d, ch, q) = two_relays_no_periodic_ping(secs(2)).await;
    let (r0, r1) = (d.r[0].0, d.r[q].0);
    d.drop_ab[q] = true;
    d.drop_ba[q] = true;
    d.drop_ab[0] = true;
    d.drop_ba[0] = true;
    key(&mut d.a, ch);
    d.run(ms(2800), ms(100)).await;
    assert!(sus(&d.a, r0).is_none());
    let now = Instant::now();
    let r = rtm(&mut d.a, r1);
    r.swapped_out_at = Some(now);
    r.swapped_hold = SWAPPED_OUT_HOLD;
    r.t_progress = now;
    assert_eq!(tick_until(&mut d, secs(5), |d| d.a.send_route() != Some(r0)).await, None, "不换到冷却里、没回 PONG 的 r1");
    assert!(sus(&d.a, r0).is_some());
    assert!(rt(&d.a, r1).last_pong.is_some_and(|t| Instant::now() - t > secs(5)), "r1 问了也没回 PONG");
}

#[tokio::test(start_paused = true)]
async fn silent_prefers_route_not_held_over_held_direct_with_fresh_pong() {
    // 端到端用例 `access_alternating_load` 里出过的情形：直连 D 静默、换到 Relay X，D 进 30 秒的冷却；之后 X 也
    // 静默。D 刚回过 PONG，另一条 Relay Y 不在冷却里：先挑 Y，不挑冷却里的 D（冷却的例外只在没有别的能换的时候用）
    let (mut d, q) = on_direct_with_relay().await;
    let i2 = d.add_route(RouteKind::Relay);
    d.settle();
    let ch = d.open("rpc");
    d.run(secs(1), ms(500)).await;
    let (rd, ra, rb) = (d.r[q].0, d.r[0].0, d.r[i2].0);
    assert_eq!(d.a.send_route(), Some(rd));
    let t_out = Instant::now();
    d.a.on_local_ip_gone(rd, t_out);
    let x = d.a.send_route().unwrap();
    assert!(x == ra || x == rb, "D 静默、换到一条 Relay");
    let y = if x == ra { rb } else { ra };
    d.run(secs(5), ms(500)).await;
    fresh(&mut d, rd);
    assert!(sus(&d.a, rd).is_none() && d.a.send_route() == Some(x));
    cut(&mut d, x);
    key(&mut d.a, ch);
    d.run(ms(2500), ms(100)).await;
    fresh(&mut d, rd);
    tick_until(&mut d, secs(3), |d| d.a.send_route() != Some(x)).await.expect("X 静默、换走");
    assert!(d.a.fresh(rt(&d.a, rd), Instant::now()) && Instant::now() < t_out + SWAPPED_OUT_HOLD, "D 刚回过 PONG、还在冷却里");
    assert_eq!(d.a.send_route(), Some(y), "先挑不在冷却里的 Y");
}

#[tokio::test(start_paused = true)]
async fn fresh_window_capped_on_route_without_idle_rtt() {
    // 「最近回过 PONG」的窗口 `max(3s, min(3×rtt, 6s))`。冷却里的 r1 没有空载 RTT、`srtt` 带着排队（4 秒），
    // 两个方向都断了；它最近的 PONG 是 5 秒前的。不封顶的话窗口是 12 秒，r0 约 3 秒后静默时这个 8 秒前的 PONG 还算，
    // 会换到断着的 r1；封顶 6 秒以后不算，问它的 PING 也回不来，留在 r0
    let (mut d, ch, q) = two_relays_no_periodic_ping(secs(2)).await;
    let (r0, r1) = (d.r[0].0, d.r[q].0);
    cut(&mut d, r1);
    let now = Instant::now();
    let r = rtm(&mut d.a, r1);
    r.idle_samples.clear();
    r.srtt = Some(secs(4));
    r.swapped_out_at = Some(now);
    r.swapped_hold = SWAPPED_OUT_HOLD;
    r.last_pong = Some(now - secs(5));
    cut(&mut d, r0);
    key(&mut d.a, ch);
    assert_eq!(tick_until(&mut d, secs(6), |d| d.a.send_route() != Some(r0)).await, None, "不换到断着的 r1");
    assert_eq!(sus(&d.a, r0), Some(SuspectClass::Silent));
    assert_eq!(rt(&d.a, r1).last_pong, Some(now - secs(5)), "问它的 PING 没回");
    assert!(d.a.fresh(rt(&d.a, r1), now), "5 秒前的 PONG：在 6 秒以内");
    assert!(!d.a.fresh(rt(&d.a, r1), now + ms(1100)), "6 秒多以前的：不算了");
}

#[tokio::test(start_paused = true)]
async fn followed_off_direct_held_until_cooldown_then_better_returns() {
    // 跟到对方新挂的路由以后，X 照「因为可疑被换下」进冷却。X 是验证过的直连：恢复以后冷却（30 秒）到点之前，直连优先
    // 不换回 X，到点才换回；直连当发送路由不到 5 分钟又跟走一次，会话级的翻倍次数 n 加 1，冷却 60 秒
    let (mut d, q) = on_direct_with_relay().await;
    let ch = d.open("rpc");
    d.run(secs(1), ms(500)).await;
    let x = d.r[q].0;
    assert_eq!(d.a.send_route(), Some(x));
    d.drop_ab[q] = true;
    let i = peer_moves(&mut d, ch, RouteKind::Relay).await;
    let n = d.r[i].0;
    assert_eq!(d.a.send_route(), Some(n), "跟过去");
    let t0 = Instant::now();
    d.drop_ab[q] = false;
    fresh(&mut d, x);
    d.run(t0 + SWAPPED_OUT_HOLD - ms(500) - Instant::now(), ms(500)).await;
    assert!(rt(&d.a, x).live() && sus(&d.a, x).is_none(), "X 好了");
    assert_eq!(d.a.send_route(), Some(n), "冷却里，直连优先也不换回 X");
    let back = tick_until(&mut d, secs(2), |d| d.a.send_route() == Some(x)).await.expect("冷却到点，换回直连");
    assert!(Instant::now() >= t0 + SWAPPED_OUT_HOLD, "{back:?}");
    assert_eq!(switches(&d.a.take_events()).last().map(|s| s.2), Some(Cause::Better));
    d.drop_ab[q] = true;
    peer_moves(&mut d, ch, RouteKind::Relay).await;
    assert_ne!(d.a.send_route(), Some(x), "又跟走");
    assert_eq!(d.a.stats().switches[Cause::PeerMoved as usize], 2);
    assert_eq!(rt(&d.a, x).swapped_hold, secs(60), "跟走也让直连的翻倍次数 n 加 1");
}

#[tokio::test(start_paused = true)]
async fn queue_suspect_does_not_take_held_route_with_fresh_pong() {
    // 冷却的例外只给静默的可疑。当前的是排队的可疑（对方还在发，`R_in` > 0），冷却里的 r1 刚回过 PONG：不换
    // 过去。对照：同样的情形换成静默的可疑，换到 r1
    for class in [SuspectClass::Queue, SuspectClass::Silent] {
        let mut d = grace_1h();
        let q = d.add_route(RouteKind::Relay);
        d.settle();
        let _ch = d.open("rpc");
        d.run(secs(1), ms(100)).await;
        let (r0, r1) = (d.r[0].0, d.r[q].0);
        assert_eq!(d.a.send_route(), Some(r0));
        let now = Instant::now();
        let r = rtm(&mut d.a, r1);
        r.swapped_out_at = Some(now);
        r.swapped_hold = SWAPPED_OUT_HOLD;
        fresh(&mut d, r1);
        if class == SuspectClass::Queue {
            hear(&mut d, r0);
        }
        d.a.mark_suspect(r0, class, now);
        d.a.choose_send_route(now);
        assert!(d.a.fresh(rt(&d.a, r1), now), "r1 刚回过 PONG、还在冷却里");
        assert_eq!(sus(&d.a, r0), Some(class));
        let want = if class == SuspectClass::Queue { r0 } else { r1 };
        assert_eq!(d.a.send_route(), Some(want), "{class:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn rule5_ping_is_periodic_so_unanswered_route_is_not_suspected() {
    // 「探测 PING」第 5 条给别的路由发的是周期 PING，不是探测 PING：不让它「在等」，PONG 回不来、过了可疑的
    // 门限也不把它标可疑（当探测 PING 发的话，慢链路上这些 PONG 排在积压后面，会把它们也误判成可疑）
    let (mut d, ch, q) = two_relays_no_periodic_ping(secs(2)).await;
    let (r0, r1) = (d.r[0].0, d.r[q].0);
    cut(&mut d, r1);
    let now = Instant::now();
    let r = rtm(&mut d.a, r1);
    r.swapped_out_at = Some(now);
    r.swapped_hold = SWAPPED_OUT_HOLD;
    assert!(r.pings.is_empty());
    cut(&mut d, r0);
    key(&mut d.a, ch);
    tick_until(&mut d, secs(5), |d| sus(&d.a, r0).is_some()).await.expect("r0 静默");
    d.run(ms(200), ms(100)).await;
    let r = rt(&d.a, r1);
    assert!(r.pings.iter().any(|p| p.sent.is_some()), "第 5 条给 r1 发了一个 PING");
    assert!(r.pings.iter().all(|p| !p.probe) && !r.probe_outstanding() && !r.waiting, "当周期 PING 发，r1 不在等");
    d.run(secs(5), ms(100)).await;
    assert!(sus(&d.a, r1).is_none(), "PONG 回不来也不标 r1 可疑");
    assert_eq!(d.a.send_route(), Some(r0));
}

#[tokio::test(start_paused = true)]
async fn probe_rule3_net_change_and_local_ip_gone() {
    // 「探测 PING」第 3 条、「网络变化」：本机网络变化，每条直连各发一个探测 PING、不标可疑；本地 IP 不在了的路由
    // （直连、Relay 都算）另外直接标可疑（静默）；本机管道不算
    let t = Timing { extra_route_grace: secs(3600), ..Timing::default() };
    let mut d = Duo::with(t, Limits::default());
    let q = d.add_route(RouteKind::Quic);
    d.settle();
    verified(&mut d.a);
    // 「换到更好的」的预算先用完：Relay 留在发送路由上（不然直连优先当场换到直连）
    let now = Instant::now();
    d.a.budget.charge(Cause::Better, now);
    d.a.budget.charge(Cause::Better, now);
    d.run(secs(1), ms(100)).await;
    let (r0, r1) = (d.r[0].0, d.r[q].0);
    let (p0, p1) = (d.log_ab[0].len(), d.log_ab[q].len());
    d.a.on_net_change(Instant::now());
    assert!(rt(&d.a, r1).probe_outstanding());
    assert!(!rt(&d.a, r0).probe_outstanding(), "Relay 不发");
    assert!(sus(&d.a, r0).is_none() && sus(&d.a, r1).is_none(), "不标可疑（PONG 回来之前也不是）");
    d.settle();
    assert_eq!(d.log_ab[q][p1..].iter().filter(|f| is_ping(f)).count(), 1);
    assert_eq!(d.log_ab[0][p0..].iter().filter(|f| is_ping(f)).count(), 0);
    assert!(sus(&d.a, r0).is_none() && sus(&d.a, r1).is_none(), "不标可疑");
    assert_eq!(d.a.send_route(), Some(r0));
    // Relay 的本地 IP 不在了：当场发探测、标可疑（静默），换到直连
    d.drop_ba[0] = true;
    d.a.on_local_ip_gone(r0, Instant::now());
    assert_eq!(sus(&d.a, r0), Some(SuspectClass::Silent));
    assert!(rt(&d.a, r0).probe_outstanding());
    assert_eq!(d.a.send_route(), Some(r1));
    // 本机管道：不管
    let mut d = Duo::new();
    let p = d.add_route(RouteKind::Pipe);
    d.settle();
    let rp = d.r[p].0;
    d.a.on_local_ip_gone(rp, Instant::now());
    d.a.on_net_change(Instant::now());
    assert!(sus(&d.a, rp).is_none() && !rt(&d.a, rp).probe_outstanding());
}

#[tokio::test(start_paused = true)]
async fn probe_rule4_peer_netchg_once_per_10s() {
    // 「探测 PING」第 4 条：主控方收到对方的 netchg，每条直连各发一个探测 PING（不标可疑），报给 node；
    // 每个会话每 10 秒最多处理一个
    let mut d = Duo::new();
    let q = d.add_route(RouteKind::Quic);
    d.settle();
    verified(&mut d.a);
    d.run(secs(1), ms(100)).await;
    d.a.take_events();
    let netchg = || Bytes::from_static(br#"{"t":"netchg"}"#);
    let pings = |d: &Duo, i: usize| d.log_ab[i].iter().filter(|f| is_ping(f)).count();
    let (p0, p1) = (pings(&d, 0), pings(&d, q));
    assert!(d.b.send_ctrl(netchg()));
    d.settle();
    assert_eq!(d.a.take_events(), vec![LinkEvent::PeerNetChg]);
    assert_eq!((pings(&d, 0), pings(&d, q)), (p0, p1 + 1));
    assert!(d.a.routes.iter().all(|r| r.suspect.is_none()));
    // 10 秒内第二个：忽略
    tokio::time::advance(secs(9)).await;
    assert!(d.b.send_ctrl(netchg()));
    d.settle();
    assert!(d.a.take_events().is_empty());
    assert_eq!(pings(&d, q), p1 + 1);
    tokio::time::advance(secs(1)).await;
    assert!(d.b.send_ctrl(netchg()));
    d.settle();
    assert_eq!(d.a.take_events(), vec![LinkEvent::PeerNetChg]);
    assert_eq!(pings(&d, q), p1 + 2);
}

#[tokio::test(start_paused = true)]
async fn periodic_ping_counts_as_waiting_only_on_send_route() {
    // 「在等」：两端都闲着、发送路由的出方向静默断了：发送路由上的周期 PING 约 15 + 3 秒判可疑；
    // 别的路由上的周期 PING 不算在等
    let mut d = Duo::new();
    let q = d.add_route(RouteKind::Quic);
    d.settle();
    verified(&mut d.a);
    // 「换到更好的」的预算先用完：Relay 留在发送路由上（同 `probe_rule3_net_change_and_local_ip_gone`）
    let now = Instant::now();
    d.a.budget.charge(Cause::Better, now);
    d.a.budget.charge(Cause::Better, now);
    d.run(secs(1), ms(100)).await;
    let (r0, r1) = (d.r[0].0, d.r[q].0);
    d.drop_ab[0] = true;
    d.drop_ab[q] = true;
    d.run(secs(15), ms(100)).await;
    let sent = rt(&d.a, r0).pings.back().and_then(|p| p.sent).expect("周期 PING 写出了");
    assert!(rt(&d.a, r1).pings.iter().any(|p| !p.probe && p.sent.is_some()));
    assert!(rt(&d.a, r0).waiting, "发送路由上有没回的周期 PING：在等");
    assert!(!rt(&d.a, r1).waiting, "别的路由上的周期 PING 不算");
    tokio::time::advance(sent + secs(3) - Instant::now() - ms(50)).await;
    d.a.poll_timers(Instant::now());
    assert!(sus(&d.a, r0).is_none());
    tokio::time::advance(ms(100)).await;
    d.a.poll_timers(Instant::now());
    assert_eq!(sus(&d.a, r0), Some(SuspectClass::Silent));
    assert!(sus(&d.a, r1).is_none());
}

// ═════════════ 换路由的预算 ═════════════

fn idx(d: &Duo, id: RouteId) -> usize {
    d.r.iter().position(|r| r.0 == id).expect("route index")
}

/// 两个方向都断（静默断开）。
fn cut(d: &mut Duo, id: RouteId) {
    let i = idx(d, id);
    d.drop_ab[i] = true;
    d.drop_ba[i] = true;
}

/// 只断本端往对方的方向。
fn cut_out(d: &mut Duo, id: RouteId) {
    let i = idx(d, id);
    d.drop_ab[i] = true;
}

/// 这条路由两端都刚有过一次进展（各发一个探测 PING、等它的 PONG）。
fn fresh(d: &mut Duo, id: RouteId) {
    let rb = d.r[idx(d, id)].1;
    rtm(&mut d.a, id).queue_probe();
    rtm(&mut d.b, rb).queue_probe();
    d.settle();
    assert!(rt(&d.a, id).t_progress == Instant::now() && rt(&d.b, rb).t_progress == Instant::now());
}

/// 对方一直在这条路由上发、但本端得不到进展（只断了本端往对方的方向，对方的帧都是重复的、不确认新东西）：
/// 照 `on_frame` 的记法记 `R_in` 和最后收到的时刻。
fn hear(d: &mut Duo, id: RouteId) {
    let now = Instant::now();
    if let Some(r) = d.a.route_mut(id) {
        r.rin.add(now, 41);
        r.last_rx = Some(now);
    }
}

/// 每 100ms 一步跑到 `until`，每步之前 `f`；返回这期间换发送路由的事件和时刻。
async fn run_until(d: &mut Duo, until: Instant, mut f: impl FnMut(&mut Duo)) -> Vec<(Instant, Option<RouteId>, RouteId, Cause)> {
    let mut out = vec![];
    while Instant::now() < until {
        f(d);
        d.tick(ms(100)).await;
        let now = Instant::now();
        out.extend(switches(&d.a.take_events()).into_iter().map(|(a, b, c)| (now, a, b, c)));
    }
    out
}

fn grace_1h() -> Duo {
    let t = Timing { extra_route_grace: secs(3600), ..Timing::default() };
    Duo::with(t, Limits::default())
}

#[tokio::test(start_paused = true)]
async fn silent_budget_3_per_60s_then_no_switch_no_relay_until_it_returns() {
    // 「换路由的预算」：静默的可疑最近 60 秒最多换 3 次；用完了不换、不为它建 Relay，留在当前路由上、照旧发探测 PING；
    // 最早那次滑出 60 秒，预算回来
    let mut d = grace_1h();
    for _ in 0..3 {
        d.add_route(RouteKind::Relay);
    }
    d.settle();
    let _ch = d.open("rpc");
    d.run(secs(1), ms(100)).await;
    d.a.take_events();
    let t0 = Instant::now();
    for i in 0..3 {
        let cur = d.a.send_route().unwrap();
        cut(&mut d, cur);
        d.a.on_local_ip_gone(cur, Instant::now());
        let to = d.a.send_route().unwrap();
        assert_ne!(to, cur, "第 {} 次", i + 1);
        assert_eq!(switches(&d.a.take_events()), vec![(Some(cur), to, Cause::Silent)]);
        d.run(secs(1), ms(100)).await;
    }
    // 第 4 次（20 秒时；剩下的三条都可疑、断着）：没有能换的，预算也用完了，不想建 Relay
    run_until(&mut d, t0 + secs(20), |_| {}).await;
    let cur = d.a.send_route().unwrap();
    fresh(&mut d, cur);
    cut(&mut d, cur);
    d.a.on_local_ip_gone(cur, Instant::now());
    assert_eq!(d.a.send_route(), Some(cur));
    assert!(rt(&d.a, cur).probe_outstanding(), "照旧发探测 PING");
    assert!(d.a.relay_want(Instant::now()).is_none());
    let sw = run_until(&mut d, t0 + secs(60) - ms(100), |_| {}).await;
    assert!(sw.is_empty(), "{sw:?}");
    assert_eq!(d.a.live_routes(), 1, "前三条 45 秒没有进展，判死了");
    assert_eq!(d.a.send_route(), Some(cur));
    assert!(!d.a.events.contains(&LinkEvent::WantRelay));
    assert!(d.a.relay_want(Instant::now()).is_none());
    // 第一次滑出 60 秒：想建了
    d.tick(ms(100)).await;
    assert!(d.a.take_events().contains(&LinkEvent::WantRelay));
    assert!(d.a.relay_started(Instant::now()));
    // 建成了，换过去：和开始建算同一次，不再扣
    let q = d.add_route(RouteKind::Relay);
    d.settle();
    assert_eq!(d.a.send_route(), Some(d.r[q].0));
    assert_eq!(switches(&d.a.take_events()), vec![(Some(cur), d.r[q].0, Cause::Silent)]);
    let now = Instant::now();
    assert!(!d.a.budget.allows(Cause::Silent, now), "t0+1、t0+2、现在：60 秒里第 3 次");
    assert!(d.a.budget.allows(Cause::Silent, t0 + secs(61)));
}

#[tokio::test(start_paused = true)]
async fn queue_budget_backoff_and_outcomes() {
    // 「排队的误报和退避」：排队的最近 60 秒最多 1 次；用完了不改算静默（R_in 一直 > 0），45 秒照旧判死；
    // 结局：又有了进展 / 死前 10 秒里还在收 → 误报 k+1；死前静默了 10 秒 → 真的、k 清零；下一次至少隔 min(10 分钟, 60s × 2^k)
    let mut d = grace_1h();
    d.add_route(RouteKind::Relay);
    d.add_route(RouteKind::Relay);
    d.settle();
    let _ch = d.open("rpc");
    d.run(secs(1), ms(100)).await;
    d.a.take_events();
    let t0 = Instant::now();
    let r0 = d.a.send_route().unwrap();
    // ① 排队的动作，之后 X 有了进展：误报
    hear(&mut d, r0);
    d.a.mark_suspect(r0, SuspectClass::Queue, t0);
    d.a.choose_send_route(t0);
    let x1 = d.a.send_route().unwrap();
    assert_ne!(x1, r0);
    assert_eq!(switches(&d.a.take_events()), vec![(Some(r0), x1, Cause::Queue)]);
    assert_eq!(d.a.queue_watch, Some(r0));
    fresh(&mut d, r0);
    assert!(sus(&d.a, r0).is_none());
    assert_eq!((d.a.budget.k(), d.a.queue_watch), (1, None));
    // ② 60 秒里第二次：不换；R_in 一直 > 0，一直算排队，45 秒判死（没做动作，`k` 不动）
    fresh(&mut d, x1);
    let tp = Instant::now();
    cut_out(&mut d, x1);
    hear(&mut d, x1);
    d.a.mark_suspect(x1, SuspectClass::Queue, tp);
    d.a.choose_send_route(tp);
    assert_eq!(d.a.send_route(), Some(x1));
    let sw = run_until(&mut d, tp + secs(45) - ms(100), |d| hear(d, x1)).await;
    assert!(sw.is_empty(), "{sw:?}");
    assert_eq!(sus(&d.a, x1), Some(SuspectClass::Queue), "预算用完了不改算静默");
    let sw = run_until(&mut d, tp + secs(45), |d| hear(d, x1)).await;
    assert!(!rt(&d.a, x1).live());
    assert_eq!(sw.iter().map(|s| (s.1, s.3)).collect::<Vec<_>>(), vec![(None, Cause::Dead)]);
    assert_eq!(d.a.budget.k(), 1);
    // ③ 窗口过了，但误报过一次：离上一次至少 2 分钟（t0 + 120 秒）才换
    let y = d.a.send_route().unwrap();
    run_until(&mut d, t0 + secs(80), |_| {}).await;
    fresh(&mut d, y);
    cut_out(&mut d, y);
    hear(&mut d, y);
    d.a.mark_suspect(y, SuspectClass::Queue, Instant::now());
    let sw = run_until(&mut d, t0 + secs(121), |d| hear(d, y)).await;
    assert_eq!(sw.len(), 1, "{sw:?}");
    let (at, from, z, cause) = sw[0];
    assert_eq!((from, cause), (Some(y), Cause::Queue));
    assert!(at >= t0 + secs(120) && at <= t0 + secs(120) + ms(100), "{:?}", at - t0);
    assert_eq!(d.a.queue_watch, Some(y));
    // ④ X 死了，但死前 10 秒里还在收：误报
    run_until(&mut d, t0 + secs(127), |d| hear(d, y)).await;
    assert!(!rt(&d.a, y).live());
    assert_eq!((d.a.budget.k(), d.a.queue_watch), (2, None));
    // ⑤ 下一次离上一次至少 4 分钟；这次 X 死前静默了 10 秒以上：真的，k 清零
    let w = d.add_route(RouteKind::Relay);
    d.settle();
    let w = d.r[w].0;
    run_until(&mut d, t0 + secs(330), |_| {}).await;
    assert_eq!(d.a.send_route(), Some(z));
    fresh(&mut d, z);
    cut_out(&mut d, z);
    hear(&mut d, z);
    d.a.mark_suspect(z, SuspectClass::Queue, Instant::now());
    let sw = run_until(&mut d, t0 + secs(361), |d| hear(d, z)).await;
    assert_eq!(sw.iter().map(|s| (s.1, s.2, s.3)).collect::<Vec<_>>(), vec![(Some(z), w, Cause::Queue)]);
    assert!(sw[0].0 >= t0 + secs(360) && sw[0].0 <= t0 + secs(360) + ms(100), "{:?}", sw[0].0 - t0);
    cut(&mut d, z);
    run_until(&mut d, t0 + secs(376), |_| {}).await;
    assert!(!rt(&d.a, z).live());
    assert_eq!(sus(&d.a, w), None);
    assert_eq!((d.a.budget.k(), d.a.queue_watch), (0, None));
}

#[tokio::test(start_paused = true)]
async fn queue_exhausted_switches_only_after_rin_drops_to_zero() {
    // 排队的预算用完了不改算静默；只有 R_in 降到 0、改算了静默的，才按静默的预算再看一次
    let mut d = grace_1h();
    d.add_route(RouteKind::Relay);
    d.add_route(RouteKind::Relay);
    d.settle();
    let _ch = d.open("rpc");
    d.run(secs(1), ms(100)).await;
    d.a.take_events();
    let r0 = d.a.send_route().unwrap();
    hear(&mut d, r0);
    d.a.mark_suspect(r0, SuspectClass::Queue, Instant::now());
    d.a.choose_send_route(Instant::now());
    let x = d.a.send_route().unwrap();
    d.a.take_events();
    fresh(&mut d, x);
    cut_out(&mut d, x);
    hear(&mut d, x);
    d.a.mark_suspect(x, SuspectClass::Queue, Instant::now());
    let t1 = Instant::now();
    let sw = run_until(&mut d, t1 + secs(10), |d| hear(d, x)).await;
    assert!(sw.is_empty());
    assert_eq!(sus(&d.a, x), Some(SuspectClass::Queue));
    let sw = run_until(&mut d, t1 + secs(13), |_| {}).await;
    assert_eq!(sus(&d.a, x), Some(SuspectClass::Silent));
    assert_eq!(sw.iter().map(|s| (s.1, s.3)).collect::<Vec<_>>(), vec![(Some(x), Cause::Silent)]);
    assert!(sw[0].0 <= t1 + secs(12) + ms(100), "R_in 约 2 秒降到 0：{:?}", sw[0].0 - t1);
}

#[tokio::test(start_paused = true)]
async fn one_suspicion_charges_once_even_after_queue_turns_silent() {
    // 「一次可疑只扣一次」：开始建 Relay 扣一次；建失败重建、排队改算静默、
    // 建成换过去，都不另扣
    let mut d = Duo::new();
    let _ch = d.open("rpc");
    d.run(secs(1), ms(100)).await;
    let r0 = d.r[0].0;
    let now = Instant::now();
    hear(&mut d, r0);
    d.a.mark_suspect(r0, SuspectClass::Queue, now);
    let w = d.a.relay_want(now).unwrap();
    assert_eq!((w.class, w.charged), (SuspectClass::Queue, false));
    assert!(d.a.relay_started(now));
    assert!(!d.a.budget.allows(Cause::Queue, now));
    assert_eq!(d.a.queue_watch, Some(r0));
    // R_in 降到 0：改算静默；动作已经做过，重建不扣静默的预算
    d.drop_ab[0] = true;
    d.drop_ba[0] = true;
    d.run(secs(3), ms(100)).await;
    assert_eq!(sus(&d.a, r0), Some(SuspectClass::Silent));
    let now = Instant::now();
    let w = d.a.relay_want(now).unwrap();
    assert_eq!((w.class, w.charged), (SuspectClass::Silent, true));
    assert!(d.a.relay_started(now));
    let q = d.add_route(RouteKind::Relay);
    d.settle();
    assert_eq!(d.a.send_route(), Some(d.r[q].0));
    for _ in 0..3 {
        assert!(d.a.budget.allows(Cause::Silent, now), "静默的预算一次没扣");
        d.a.budget.charge(Cause::Silent, now);
    }
}

#[tokio::test(start_paused = true)]
async fn swapped_out_route_held_30s_unless_all_others_die() {
    // 因为可疑被换下的路由 30 秒内不再当发送路由：别的路由可疑时也不换回它（没有能换的，想建 Relay）；别的活路由都死了才例外
    let mut d = grace_1h();
    let q = d.add_route(RouteKind::Relay);
    d.settle();
    let _ch = d.open("rpc");
    d.run(secs(1), ms(100)).await;
    let (r0, r1) = (d.r[0].0, d.r[q].0);
    d.a.on_local_ip_gone(r0, Instant::now());
    assert_eq!(d.a.send_route(), Some(r1));
    d.settle();
    assert!(sus(&d.a, r0).is_none(), "PONG 回来了，不再可疑，只是暂时不选");
    d.run(secs(5), ms(100)).await;
    d.a.on_local_ip_gone(r1, Instant::now());
    assert_eq!(d.a.send_route(), Some(r1), "不换回 r0");
    assert!(d.a.relay_want(Instant::now()).is_some());
    d.a.route_failed(r1, "rst", Instant::now());
    assert_eq!(d.a.send_route(), Some(r0), "别的都死了：例外");
}

#[tokio::test(start_paused = true)]
async fn better_budget_2_per_60s_and_5s_apart() {
    // 换到更好的最近 60 秒最多 2 次、两次至少隔 5 秒；用完了留在当前路由上，预算回来时当场重选
    let mut d = grace_1h();
    d.add_route(RouteKind::Relay);
    d.add_route(RouteKind::Relay);
    d.settle();
    let _ch = d.open("rpc");
    d.run(secs(6), ms(100)).await;
    d.a.take_events();
    let ids: Vec<RouteId> = d.r.iter().map(|r| r.0).collect();
    // 每一步之前：`want` 的空载 RTT 20ms，别的 100ms
    let start = Instant::now();
    let plan = move |now: Instant| {
        let e = now - start;
        if e < secs(3) {
            1
        } else if e < secs(10) {
            2
        } else {
            0
        }
    };
    let ids2 = ids.clone();
    let sw = run_until(&mut d, start + secs(70), move |d| {
        let want = plan(Instant::now());
        for (i, id) in ids2.iter().enumerate() {
            set_idle(&mut d.a, *id, if i == want { ms(20) } else { ms(100) });
        }
    })
    .await;
    let got: Vec<(Duration, RouteId, Cause)> = sw.iter().map(|s| (s.0 - start, s.2, s.3)).collect();
    let t1 = got[0].0;
    assert_eq!(got, vec![(t1, ids[1], Cause::Better), (t1 + secs(5), ids[2], Cause::Better), (t1 + secs(60), ids[0], Cause::Better)]);
}

#[tokio::test(start_paused = true)]
async fn queue_outcome_closed_is_misreport_end_and_sleep_are_not_outcomes() {
    // 「排队的误报和退避」：X 没死就被保留集合以 BYE `replaced` 关掉 → 误报；会话结束、睡醒当场判死 → 不算结局
    let queue_action = |d: &mut Duo| {
        let r0 = d.r[0].0;
        hear(d, r0);
        d.a.mark_suspect(r0, SuspectClass::Queue, Instant::now());
        d.a.choose_send_route(Instant::now());
        assert_ne!(d.a.send_route(), Some(r0));
        assert_eq!(d.a.queue_watch, Some(r0));
        r0
    };
    let mut d = Duo::new();
    d.add_route(RouteKind::Relay);
    d.settle();
    let _ch = d.open("rpc");
    d.run(secs(1), ms(100)).await;
    let r0 = queue_action(&mut d);
    d.drop_ab[0] = true;
    d.run(secs(20), ms(100)).await;
    assert!(!rt(&d.a, r0).live());
    assert!(d.log_ab[0].iter().any(|f| matches!(f, RouteFrame::Bye { reason } if reason == "replaced")));
    assert_eq!((d.a.budget.k(), d.a.queue_watch), (1, None));

    let mut d = Duo::new();
    d.add_route(RouteKind::Relay);
    d.settle();
    d.run(secs(1), ms(100)).await;
    queue_action(&mut d);
    d.a.end(EndKind::Lost, Instant::now());
    assert_eq!((d.a.budget.k(), d.a.queue_watch), (0, None));

    let mut d = Duo::new();
    d.add_route(RouteKind::Relay);
    d.settle();
    let clock = sleepy(&mut d.a);
    d.run(secs(1), ms(100)).await;
    queue_action(&mut d);
    clock.sleep(secs(60));
    d.a.poll_timers(Instant::now());
    assert_eq!(d.a.live_routes(), 0);
    assert_eq!((d.a.budget.k(), d.a.queue_watch), (0, None));
}

// ═════════════ 直连优先（验证过的直连就用；借鉴 Tailscale magicsock）═════════════

fn directs(ev: &[LinkEvent]) -> Vec<(RouteId, DirectVerdict)> {
    ev.iter().filter_map(|e| if let LinkEvent::Direct { route, verdict } = e { Some((*route, *verdict)) } else { None }).collect()
}

fn byes(log: &[(Instant, RouteFrame)]) -> Vec<String> {
    log.iter()
        .filter_map(|(_, f)| if let RouteFrame::Bye { reason } = f { Some(String::from_utf8_lossy(reason).into_owned()) } else { None })
        .collect()
}

/// 会话先在 Relay 上跑 3 秒（Relay 有了 `rtt_idle`），然后主控方挂上一条直连。
async fn relay_then_direct(relay: Wire, direct: Wire) -> (Net, u32, usize) {
    let mut n = Net::new(Timing::default());
    n.add(RouteKind::Relay, true, relay);
    let ch = n.open("rpc").await;
    n.run(secs(3)).await;
    n.a.take_events();
    let q = n.add(RouteKind::Quic, true, direct);
    (n, ch, q)
}

#[tokio::test(start_paused = true)]
async fn direct_not_used_before_verified_then_switches_once() {
    // 「直连优先」第 1、2 条：直连的第一个 PONG 就给了它 `rtt_idle`，验证之前不换过去；3 个 PING 都回了算验证过，`route`
    // 发 `ok:true`，当场换过去（算一次「换到更好的」），之后不换回 Relay、Relay 被保留集合关掉。不比 RTT：直连比 Relay 慢
    // （单向 60 对 15ms）也一样，这是有意的取舍
    for (relay, direct) in [(65, 15), (15, 60)] {
        let (mut n, _ch, q) = relay_then_direct(wire(relay), wire(direct)).await;
        let (r0, rq) = (n.r[0].0, n.r[q].0);
        let rtt = ms(2 * direct);
        let t0 = Instant::now();
        let (mut first, mut switched) = (None, None);
        while Instant::now() < t0 + secs(12) {
            n.step().await;
            let e = Instant::now() - t0;
            if first.is_none() && rt(&n.a, rq).rtt_idle().is_some() {
                first = Some(e);
                assert_eq!(n.a.send_route(), Some(r0), "{relay}/{direct}: 验证之前不当发送路由");
            }
            if switched.is_none() && n.a.send_route() == Some(rq) {
                switched = Some(e);
            }
        }
        let (first, switched) = (first.unwrap(), switched.unwrap());
        assert!(first <= rtt + ms(5), "{relay}/{direct}: {first:?}");
        // 第 3 个 PING 400ms 写出
        assert!(switched >= ms(400) + rtt && switched <= ms(410) + rtt, "{relay}/{direct}: {switched:?}");
        let ev = n.a.take_events();
        assert_eq!(switches(&ev), vec![(Some(r0), rq, Cause::Better)], "{relay}/{direct}");
        let d = directs(&ev);
        assert!(matches!(d[..], [(id, DirectVerdict::Ok { rtt: Some(_) })] if id == rq), "{relay}/{direct}: {d:?}");
        assert!(rt(&n.a, rq).live() && rt(&n.a, rq).verify == Verify::Done);
        assert_eq!(n.a.send_route(), Some(rq));
        assert!(!rt(&n.a, r0).live(), "{relay}/{direct}: 直连可用时不留 Relay");
        assert_eq!(byes(&n.ab[0].log), vec!["replaced".to_string()]);
    }
}

#[tokio::test(start_paused = true)]
async fn direct_noping_only_when_no_pong_in_2s() {
    // 挂上 2 秒、3 个 PING 一个 PONG 都没回：`noping`，关掉
    let (mut n, _ch, q) = relay_then_direct(wire(15), Wire { cut: true, ..wire(15) }).await;
    let rq = n.r[q].0;
    let t0 = Instant::now();
    while Instant::now() < t0 + secs(2) - ms(5) {
        n.step().await;
    }
    assert!(directs(&n.a.events.iter().cloned().collect::<Vec<_>>()).is_empty());
    assert!(rt(&n.a, rq).live());
    n.step().await;
    assert_eq!(directs(&n.a.take_events()), vec![(rq, DirectVerdict::NoPing)]);
    assert!(!rt(&n.a, rq).live());
    assert_eq!(byes(&n.ab[q].log), vec!["replaced".to_string()]);
}

#[tokio::test(start_paused = true)]
async fn direct_verified_at_2s_with_only_one_pong() {
    // 「直连优先」第 1 条：3 个 PING 没都回、挂上满 2 秒回过 1 个 PONG，也算验证过：2 秒到点换过去
    let (mut n, _ch, q) = relay_then_direct(wire(15), wire(15)).await;
    let (r0, rq) = (n.r[0].0, n.r[q].0);
    let t0 = Instant::now();
    n.run(ms(100)).await;
    assert_eq!(rt(&n.a, rq).pongs, 1);
    // 之后的 PONG 回不来（b → a 不通）
    n.ba[q].w.cut = true;
    while Instant::now() < t0 + secs(2) - ms(5) {
        n.step().await;
        assert_eq!(n.a.send_route(), Some(r0), "2 秒之前：没验证过");
    }
    assert!(directs(&n.a.events.iter().cloned().collect::<Vec<_>>()).is_empty());
    n.step().await;
    let ev = n.a.take_events();
    assert!(matches!(directs(&ev)[..], [(id, DirectVerdict::Ok { .. })] if id == rq), "{ev:?}");
    assert_eq!(switches(&ev), vec![(Some(r0), rq, Cause::Better)]);
    assert_eq!(rt(&n.a, rq).initial_answered, 1);
}

#[tokio::test(start_paused = true)]
async fn unverified_direct_taken_when_relay_dead_or_suspect_counts_as_verified() {
    // 「直连优先」第 1 条：验证之前它已经成了发送路由（Relay 死了：Hub 重启、Relay 断开；Relay 可疑）：当场算验证过，
    // `route` 发 `ok:true`，不判 `noping`、不关；会话不进恢复窗口。直连比 Relay 慢也一样
    for dead in [true, false] {
        let (mut n, _ch, q) = relay_then_direct(wire(15), wire(60)).await;
        let (r0, rq) = (n.r[0].0, n.r[q].0);
        if dead {
            n.a.route_failed(r0, "1001", Instant::now());
        } else {
            n.a.on_local_ip_gone(r0, Instant::now());
        }
        assert_eq!(n.a.send_route(), Some(rq), "还没验证的新直连可以选");
        let d = directs(&n.a.take_events());
        assert!(matches!(d[..], [(id, DirectVerdict::Ok { .. })] if id == rq), "{dead}: 当场算验证过：{d:?}");
        n.run(secs(8)).await;
        assert!(directs(&n.a.take_events()).is_empty(), "{dead}: 只验证一次");
        assert!(rt(&n.a, rq).live());
        assert_eq!(n.a.send_route(), Some(rq));
        assert!(n.a.recovery.is_none());
    }
}

/// b 一直满载输出（经 Relay，1 Mbps），a 一直读。
fn b_floods(n: &mut Net, ch: u32) {
    flood(&mut n.b, ch);
    read_all(&mut n.a, ch);
}

/// 会话先在 1 Mbps 的 Relay 上空跑 2 秒（Relay 有了 `rtt_idle`），b 再经 Relay 满载输出 3 秒，然后主控方挂上一条直连。
/// `share`：b → a 的路由共用一条上行（直连的 PONG 排在 Relay 的满载输出后面）。
async fn busy_then_direct(direct: Wire, share: bool) -> (Net, u32, usize) {
    let mut n = Net::new(Timing::default());
    n.share_ba = share;
    n.add(RouteKind::Relay, true, slow(65, 1_000_000));
    let ch = n.open("rpc").await;
    n.run(secs(2)).await;
    assert!(rt(&n.a, n.r[0].0).rtt_idle().is_some());
    n.run_with(secs(3), |n| b_floods(n, ch)).await;
    let q = n.add(RouteKind::Quic, true, direct);
    n.a.take_events();
    (n, ch, q)
}

#[tokio::test(start_paused = true)]
async fn busy_session_direct_verified_and_switched_within_2s() {
    // 「直连优先」（真机场景 2 的形状）：对方经 Relay 一直满载输出，直连挂上：验证过就换过去，不等会话空下来、
    // 不比 RTT。原来换不上去（或者要等 60 秒）的几种：Relay 没有 `rtt_idle`（场景 2：主控方拿不到对方建的 Relay 的空载样本）；
    // b → a 共用一条上行，直连的 PONG 排在 Relay 的满载输出后面，量出来不比 Relay 好。离上次换发送路由不到 5 秒的，等到 5 秒
    for (case, ago) in [("plain", None), ("r0-no-idle", None), ("shared", None), ("gap", Some(secs(1)))] {
        let (mut n, ch, q) = busy_then_direct(wire(15), case == "shared").await;
        let (r0, rq) = (n.r[0].0, n.r[q].0);
        if case == "r0-no-idle" {
            rtm(&mut n.a, r0).idle_samples.clear();
        }
        let t0 = Instant::now();
        if let Some(d) = ago {
            n.a.last_switch = Some(t0 - d);
        }
        let (mut verdict, mut sw, mut shape) = (None, None, None);
        while Instant::now() < t0 + secs(10) {
            b_floods(&mut n, ch);
            n.step().await;
            let e = Instant::now() - t0;
            let ev = n.a.take_events();
            for v in directs(&ev) {
                assert!(verdict.is_none(), "{case}: 只验证一次");
                verdict = Some((e, v));
                shape = Some((rt(&n.a, rq).rtt_idle(), rt(&n.a, r0).rtt_idle()));
            }
            if let Some(s) = switches(&ev).first() {
                sw.get_or_insert((e, *s));
            }
            if sw.is_none() {
                assert_eq!(n.a.send_route(), Some(r0), "{case}: 换之前留在 Relay（{e:?}）");
            }
        }
        let (at, (id, v)) = verdict.unwrap();
        assert!(id == rq && matches!(v, DirectVerdict::Ok { rtt: Some(_) }), "{case}: {v:?}");
        assert!(at <= secs(2), "{case}: 2 秒内验证过：{at:?}");
        let (st, s) = sw.unwrap();
        assert_eq!(s, (Some(r0), rq, Cause::Better), "{case}");
        match ago {
            None => assert_eq!(st, at, "{case}: 验证过当场换"),
            Some(d) => assert_eq!(st, secs(5) - d, "{case}: 等到离上次换满 5 秒"),
        }
        assert_eq!(n.a.send_route(), Some(rq), "{case}");
        let (d, b) = shape.unwrap();
        match case {
            "r0-no-idle" => assert!(b.is_none(), "{case}: {b:?}"),
            "shared" => assert!(!d.zip(b).is_some_and(|(d, b)| better(d, b)), "{case}: 量出来不比 Relay 好：{d:?} / {b:?}"),
            _ => {}
        }
    }
}

#[tokio::test(start_paused = true)]
async fn busy_session_verified_direct_without_better_budget_switches_when_it_returns() {
    // 「直连优先」第 2 条（持续成立的条件）：会话一直忙、直连验证过了，但「换到更好的」的预算用完：先不换，直连留着（不被
    // BYE `replaced` 关）；预算回来时计时协程自己换上
    let (mut n, ch, q) = busy_then_direct(wire(15), false).await;
    let (r0, rq) = (n.r[0].0, n.r[q].0);
    let tc = Instant::now();
    n.a.budget.charge(Cause::Better, tc);
    n.a.budget.charge(Cause::Better, tc);
    let (mut verdict, mut sw) = (None, None);
    while Instant::now() < tc + secs(61) {
        b_floods(&mut n, ch);
        n.step().await;
        let ev = n.a.take_events();
        if let Some(v) = directs(&ev).first() {
            assert!(verdict.is_none(), "只验证一次");
            verdict = Some((Instant::now() - tc, v.1));
        }
        if let Some(s) = switches(&ev).first() {
            sw.get_or_insert((Instant::now() - tc, *s));
        }
        assert!(rt(&n.a, rq).live());
    }
    let (at, v) = verdict.unwrap();
    assert!(matches!(v, DirectVerdict::Ok { .. }) && at >= ms(430) && at <= ms(440), "{at:?} {v:?}");
    assert_eq!(sw, Some((secs(60), (Some(r0), rq, Cause::Better))));
    assert!(byes(&n.ab[q].log).is_empty());
}

#[tokio::test(start_paused = true)]
async fn verified_direct_without_better_budget_stays_and_switches_when_it_returns() {
    // 「直连优先」第 2 条：验证过了、但「换到更好的」的预算用完：先不换，直连留着（不被 BYE `replaced` 关）；
    // 预算回来时自己换上
    let mut n = Net::new(Timing::default());
    n.add(RouteKind::Relay, true, wire(65));
    let _ch = n.open("rpc").await;
    n.run(secs(3)).await;
    let r0 = n.r[0].0;
    let tc = Instant::now();
    n.a.budget.charge(Cause::Better, tc);
    n.a.budget.charge(Cause::Better, tc);
    let q = n.add(RouteKind::Quic, true, wire(15));
    let rq = n.r[q].0;
    n.a.take_events();
    let mut sw = None;
    let mut verdict = None;
    while Instant::now() < tc + secs(61) {
        n.step().await;
        let ev = n.a.take_events();
        if let Some(v) = directs(&ev).first() {
            verdict = Some((Instant::now() - tc, v.1));
        }
        if let Some(s) = switches(&ev).first() {
            sw.get_or_insert((Instant::now() - tc, *s));
        }
        assert!(rt(&n.a, rq).live());
    }
    let (at, v) = verdict.unwrap();
    assert!(matches!(v, DirectVerdict::Ok { .. }) && at <= ms(440), "{at:?} {v:?}");
    assert_eq!(sw, Some((secs(60), (Some(r0), rq, Cause::Better))));
    let live = n.a.route_live();
    let d = live.iter().find(|r| r.id == rq).unwrap();
    assert!(d.send && d.kind == RouteKind::Quic && d.rtt_idle.is_some_and(|v| v <= ms(35)));
}

// ═════════════ 带载以后真故障照样快、Q 的边界 ═════════════

#[tokio::test(start_paused = true)]
async fn after_long_load_real_failure_still_suspected_in_3s() {
    // 300 kbps 的直连满载 2 分钟、停下 30 秒以后静默断开：约 3 秒判可疑（门限用 `rtt_idle`，
    // 不被带载时涨上去的 `srtt` 拖长）
    let mut n = Net::new(Timing::default());
    n.add(RouteKind::Quic, true, slow(25, 300_000));
    let ch = n.open("rpc").await;
    let r0 = n.r[0].0;
    n.run_with(secs(120), |n| {
        flood(&mut n.a, ch);
        read_all(&mut n.b, ch);
    })
    .await;
    n.run_with(secs(30), |n| {
        read_all(&mut n.b, ch);
    })
    .await;
    let srtt = rt(&n.a, r0).srtt.unwrap();
    // W 按送达量以后满载开始时从 16 KiB 涨上去，srtt 比原来（固定 64 KiB）略低一点，照样远大于 rtt_idle
    assert!(srtt >= ms(900), "带载时涨上去的 srtt 还在：{srtt:?}");
    assert!(rt(&n.a, r0).rtt_idle().unwrap() <= ms(60));
    assert!(sus(&n.a, r0).is_none());
    n.set(0, Wire { cut: true, ..slow(25, 300_000) });
    key(&mut n.a, ch);
    let t0 = Instant::now();
    while sus(&n.a, r0).is_none() {
        n.step().await;
        assert!(Instant::now() - t0 < secs(10));
    }
    let e = Instant::now() - t0;
    assert!(e >= secs(3) && e <= secs(3) + ms(10), "{e:?}");
    assert_eq!(sus(&n.a, r0), Some(SuspectClass::Silent));
}

#[tokio::test(start_paused = true)]
async fn q_boundary_loaded_slow_uplinks_are_not_suspected() {
    // 「Q 的边界」：对方上行 1 Mbps、500 kbps、100 kbps、50 kbps、25 kbps（RTT 50 / 300ms），
    // 对方两个终端刚开始满载、本端每 200ms 打一个字：两端都不判可疑、不切换。1 Mbps 下本端每个字从写出到被确认不超过
    // `RTT + 100ms + 96 KiB ÷ 1 Mbps`
    for bps in [1_000_000u64, 500_000, 100_000, 50_000, 25_000] {
        for one_way in [25u64, 150] {
            let mut n = Net::new(Timing::default());
            n.add(RouteKind::Relay, true, slow(one_way, bps));
            let c1 = n.open("t1").await;
            let c2 = n.open("t2").await;
            n.run(secs(1)).await;
            n.a.take_events();
            n.b.take_events();
            let mut keys = VecDeque::new();
            let mut worst = Duration::ZERO;
            let t0 = Instant::now();
            let mut i = 0u32;
            let mut got = 0usize;
            while Instant::now() < t0 + secs(45) {
                flood(&mut n.b, c1);
                flood(&mut n.b, c2);
                got += read_all(&mut n.a, c1).len() + read_all(&mut n.a, c2).len();
                if i.is_multiple_of(40) {
                    keys.push_back((key(&mut n.a, c1), Instant::now()));
                }
                i += 1;
                n.step().await;
                let now = Instant::now();
                while let Some(&(s, t)) = keys.front() {
                    if n.a.acked() < s {
                        break;
                    }
                    worst = worst.max(now - t);
                    keys.pop_front();
                }
            }
            let tag = format!("{} kbps, RTT {} ms", bps / 1000, one_way * 2);
            let ev: Vec<LinkEvent> = n.a.take_events().into_iter().chain(n.b.take_events()).collect();
            assert!(ev.is_empty(), "{tag}: {ev:?}");
            assert!(n.a.routes.iter().chain(n.b.routes.iter()).all(|r| r.suspect.is_none() && r.live()), "{tag}");
            assert!(read_all(&mut n.b, c1).len() + keys.len() >= 225, "{tag}");
            assert!(got as f64 >= 0.7 * bps as f64 / 8.0 * 45.0, "{tag}：链路是满的（{got}）");
            if bps == 1_000_000 {
                let bound = ms(one_way * 2) + ms(100) + Duration::from_secs_f64(96.0 * 1024.0 * 8.0 / bps as f64);
                assert!(worst <= bound + ms(10), "{tag}: {worst:?} > {bound:?}");
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn low_speed_15kbps_shared_uplink_does_not_oscillate() {
    // 「低速不振荡」：对方上行 15 kbps（低于约 18 kbps 的边界）、两条 Relay 共用、
    // 有界 FIFO；对方两个终端满载、本端每 200ms 打一个字，跑 30 分钟。允许误判，断言：主控方不是因为路由死了的切换
    // 每 60 秒不超过 6 次；排队的可疑引起的动作头 10 分钟不超过 3 次、之后每 10 分钟不超过 1 次；后 20 分钟里满载那一端
    // 的重复字节不超过 20%。丢包的那种排队模型要真的 quinn 跑在 `vnet` 上，不在会话层测
    // 两条一直留着（保留集合的 10 秒放宽到 1 小时）：可疑时有路由可换，切换都在这两条之间（node 建 Relay 的那部分不在会话层）
    let t = Timing { extra_route_grace: secs(3600), ..Timing::default() };
    let mut n = Net::new(t);
    n.share_ba = true;
    let w = Wire { delay: ms(25), rate: Some(15_000 / 8), ..Wire::default() };
    for i in 0..2 {
        n.add(RouteKind::Relay, true, w);
        n.ab[i].w = wire(25);
    }
    let c1 = n.open("t1").await;
    let c2 = n.open("t2").await;
    n.a.take_events();
    n.b.take_events();
    let t0 = Instant::now();
    let (mut a_sw, mut queue, mut sus_n) = (vec![], vec![], 0);
    let mut i = 0u32;
    let mut got = 0usize;
    while Instant::now() < t0 + secs(1800) {
        flood(&mut n.b, c1);
        flood(&mut n.b, c2);
        got += read_all(&mut n.a, c1).len() + read_all(&mut n.a, c2).len();
        if i.is_multiple_of(40) {
            key(&mut n.a, c1);
        }
        i += 1;
        n.step().await;
        let e = Instant::now() - t0;
        let ev = n.a.take_events();
        sus_n += ev.iter().filter(|e| matches!(e, LinkEvent::Suspect { .. })).count();
        for s in switches(&ev) {
            if s.2 != Cause::Dead {
                a_sw.push(e);
            }
            if s.2 == Cause::Queue {
                queue.push(e);
            }
        }
        let ev = n.b.take_events();
        sus_n += ev.iter().filter(|e| matches!(e, LinkEvent::Suspect { .. })).count();
        for s in switches(&ev) {
            if s.2 == Cause::Queue {
                queue.push(e);
            }
        }
    }
    queue.sort();
    // 满载那一端（b）写出的会话帧：同一个 `seq` 第二次写出的算重复
    let mut frames: Vec<(Instant, u64, usize)> =
        n.ba.iter()
            .flat_map(|d| d.log.iter())
            .filter_map(|(t, f)| if let RouteFrame::Sess { seq, frame, .. } = f { Some((*t, *seq, frame.len())) } else { None })
            .collect();
    frames.sort();
    let mut seen = std::collections::HashSet::new();
    let (mut total, mut dup) = (0usize, 0usize);
    for (t, seq, len) in frames {
        let again = !seen.insert(seq);
        if t >= t0 + secs(600) {
            total += len;
            if again {
                dup += len;
            }
        }
    }
    let stats = format!("可疑 {sus_n} 次，主控方不是因为死了的切换 {a_sw:?}，排队的动作 {queue:?}，重复 {dup} / {total}");
    for (k, t) in a_sw.iter().enumerate() {
        let in60 = a_sw[k..].iter().take_while(|x| **x < *t + secs(60)).count();
        assert!(in60 <= 6, "{t:?} 起 60 秒里切了 {in60} 次：{stats}");
    }
    assert!(queue.iter().filter(|t| **t < secs(600)).count() <= 3, "{stats}");
    for m in [600u64, 1200] {
        assert!(queue.iter().filter(|t| **t >= secs(m) && **t < secs(m + 600)).count() <= 1, "{stats}");
    }
    assert!(total > 0 && dup * 5 <= total, "{stats}");
    assert!(ended(&n.a).is_none());
    assert!(got as f64 >= 0.5 * 15_000.0 / 8.0 * 1800.0, "链路一直在送：{got}");
}

// ═════════════ 直连冷却的补充用例 ═════════════

#[tokio::test(start_paused = true)]
async fn direct_flap_n_cleared_by_stable_stint_ended_by_death() {
    // 「直连连续当发送路由 5 分钟没因为可疑被换下，n 清零」。直连反复两次（n = 1），之后在直连上稳定 400 秒；然后这条
    // 直连死了（不是因为可疑被换下），会话回到 Relay，再换上一条新直连；新直连第一次因为可疑被换下：n 已经清零，冷却 30 秒
    let (mut d, q) = on_direct_with_relay().await;
    for hold in [30, 60] {
        let t0 = flap_direct(&mut d, q).await;
        back_after(&mut d, q, t0, secs(hold)).await;
    }
    d.run(secs(400), ms(500)).await;
    let (r0, r1) = (d.r[0].0, d.r[q].0);
    assert_eq!(d.a.send_route(), Some(r1), "在直连上稳定了 400 秒");
    d.a.route_failed(r1, "cut", Instant::now());
    d.b.route_failed(d.r[q].1, "cut", Instant::now());
    assert_eq!(d.a.send_route(), Some(r0));
    d.tick(ms(500)).await;
    let q2 = d.add_route(RouteKind::Quic);
    verified(&mut d.a);
    d.tick(ms(500)).await;
    let r2 = d.r[q2].0;
    assert_eq!(d.a.send_route(), Some(r2), "直连优先：换上新直连");
    flap_direct(&mut d, q2).await;
    assert_eq!(rt(&d.a, r2).swapped_hold, secs(30), "上一回直连稳定了 5 分钟以上，n 应该已经清零");
}

#[tokio::test(start_paused = true)]
async fn unverified_direct_not_taken_over_fine_relay_when_current_dies() {
    // 「直连优先」第 1 条：验证之前不当发送路由，例外只有「没有别的能换的」。当前发送路由（验证过的直连）死了，
    // 还有一条不可疑的 Relay 和一条刚挂上、还在验证的新直连（`rtt_idle` 低得多）：选 Relay
    let t = Timing { extra_route_grace: secs(3600), ..Timing::default() };
    let mut d = Duo::with(t, Limits::default());
    let q1 = d.add_route(RouteKind::Quic);
    d.settle();
    verified(&mut d.a);
    d.tick(ms(500)).await;
    let (r0, r1) = (d.r[0].0, d.r[q1].0);
    assert_eq!(d.a.send_route(), Some(r1));
    let q2 = d.add_route(RouteKind::Quic);
    let r2 = d.r[q2].0;
    d.settle();
    assert_eq!(rt(&d.a, r2).verify, Verify::Pending);
    set_idle(&mut d.a, r0, ms(50));
    set_idle(&mut d.a, r2, ms(5));
    d.a.route_failed(r1, "cut", Instant::now());
    assert_eq!(d.a.send_route(), Some(r0), "还有不可疑的 Relay：没验证过的直连不该当发送路由");
}

#[tokio::test(start_paused = true)]
async fn new_direct_waits_for_session_direct_cooldown() {
    // 主控方的直连冷却是会话级的。直连可疑被换到 Relay 以后，新尝试挂上、验证过的直连（旧的已经关了）也要等冷却到点
    // 才当发送路由；反复的时候照样翻倍：30、60、120 秒
    let (mut d, mut q) = on_direct_with_relay().await;
    for hold in [30, 60, 120] {
        let t0 = flap_direct(&mut d, q).await;
        let q2 = d.add_route(RouteKind::Quic);
        d.settle();
        verified(&mut d.a);
        // 保留集合关掉旧直连（这里直接让它断掉）
        let old = d.r[q];
        d.a.route_failed(old.0, "cut", Instant::now());
        d.b.route_failed(old.1, "cut", Instant::now());
        d.settle();
        assert_eq!(d.a.send_route(), Some(d.r[0].0));
        back_after(&mut d, q2, t0, secs(hold)).await;
        q = q2;
    }
}

#[tokio::test(start_paused = true)]
async fn responder_direct_cooldown_stays_30s() {
    // 响应方自己因为可疑换下的直连，冷却照旧 30 秒、只管那一条，反复也不翻倍（它跟着主控方）
    let (mut d, q) = on_direct_with_relay().await;
    let (b0, b1) = (d.r[0].1, d.r[q].1);
    for _ in 0..3 {
        let cur = d.b.send_route();
        d.b.switch_to(cur, Some(b1), Cause::Follow, Instant::now());
        assert_eq!(d.b.send_route(), Some(b1));
        d.b.on_local_ip_gone(b1, Instant::now());
        assert_eq!(d.b.send_route(), Some(b0), "响应方：可疑，换到 Relay");
        assert_eq!(rt(&d.b, b1).swapped_hold, secs(30), "响应方的直连不翻倍");
        d.run(secs(21), ms(500)).await;
        assert!(sus(&d.b, b1).is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn suspect_relay_switches_straight_to_verified_direct() {
    // 当前（Relay）可疑时，主控方先挑验证过的直连，哪怕另一条 Relay 的 `rtt_idle` 低得多：一次换到直连，
    // 不先换到 Relay、再靠直连优先换一次
    let t = Timing { extra_route_grace: secs(3600), ..Timing::default() };
    let mut d = Duo::with(t, Limits::default());
    let i1 = d.add_route(RouteKind::Relay);
    let q = d.add_route(RouteKind::Quic);
    d.settle();
    let now = Instant::now();
    d.a.budget.charge(Cause::Better, now);
    d.a.budget.charge(Cause::Better, now);
    verified(&mut d.a);
    d.tick(ms(500)).await;
    let (r0, r1, rq) = (d.r[0].0, d.r[i1].0, d.r[q].0);
    assert_eq!(d.a.send_route(), Some(r0), "换到更好的预算用完：还在 Relay");
    set_idle(&mut d.a, r1, ms(5));
    set_idle(&mut d.a, rq, ms(300));
    d.a.take_events();
    d.a.on_local_ip_gone(r0, Instant::now());
    assert_eq!(d.a.send_route(), Some(rq));
    assert_eq!(switches(&d.a.take_events()), vec![(Some(r0), rq, Cause::Silent)]);
}

#[tokio::test(start_paused = true)]
async fn direct_stint_spans_switches_between_directs() {
    // 直连之间互换不算中断。反复两次（n = 1）以后，在直连 `r1` 上 200 秒、换到更好的直连 `r2` 上再 150 秒，`r2`
    // 因为可疑被换下：直连已经连续当了 350 秒发送路由，n 清零，冷却 30 秒
    let (mut d, q) = on_direct_with_relay().await;
    for hold in [30, 60] {
        let t0 = flap_direct(&mut d, q).await;
        back_after(&mut d, q, t0, secs(hold)).await;
    }
    let back = Instant::now();
    d.run(secs(200), ms(500)).await;
    let q2 = d.add_route(RouteKind::Quic);
    d.settle();
    verified(&mut d.a);
    let (r1, r2) = (d.r[q].0, d.r[q2].0);
    set_idle(&mut d.a, r1, ms(100));
    set_idle(&mut d.a, r2, ms(5));
    d.a.poll_timers(Instant::now());
    assert_eq!(d.a.send_route(), Some(r2), "换到更好的直连");
    // `r1` 关掉，`r2` 被换下时只能去 Relay
    d.a.route_failed(r1, "cut", Instant::now());
    d.b.route_failed(d.r[q].1, "cut", Instant::now());
    d.run(back + secs(350) - Instant::now(), ms(500)).await;
    assert_eq!(d.a.send_route(), Some(r2));
    let t0 = flap_direct(&mut d, q2).await;
    assert_eq!(rt(&d.a, r2).swapped_hold, secs(30), "直连连续 350 秒：n 清零");
    back_after(&mut d, q2, t0, secs(30)).await;
}

// ═════════════ 计时协程不空转、事件队列不被对方挤掉 ═════════════

/// 本端的 PING 已经在排、写协程一直没来取（卡在承载上），`next_ping_at` 又过了点。
/// 计时协程照它的驱动方式跑（每次睡到 `poll_timers` 返回的时刻），20 秒里不能有一次返回 `now + 1ms`。周期 PING（计时协程
/// 到点排的）和探测 PING（`queue_probe` 排的）两种都过一遍。修之前一过 `next_ping_at` 就每次都返回 `now + 1ms`，
/// 1000 次醒来封顶。
#[tokio::test(start_paused = true)]
async fn queued_ping_past_due_does_not_spin_timer() {
    for probe in [false, true] {
        let mut d = Duo::new();
        d.run(secs(1), ms(100)).await;
        let id = d.r[0].0;
        if probe {
            d.a.route_mut(id).unwrap().queue_probe();
        } else {
            let at = rt(&d.a, id).next_ping_at;
            tokio::time::advance(at.saturating_duration_since(Instant::now())).await;
            d.a.poll_timers(Instant::now());
        }
        assert!(rt(&d.a, id).ping_queued && rt(&d.a, id).queued_probe == probe, "probe={probe}: PING 排上了");
        // 之后不调 settle / tick（它们会抽干写协程）：只跑 a 的计时
        let start = Instant::now();
        let (mut polls, mut spins, mut overdue) = (0u32, 0u32, 0u32);
        while Instant::now() < start + secs(20) && polls < 1000 {
            let now = Instant::now();
            let next = d.a.poll_timers(now);
            polls += 1;
            if next <= now + ms(1) {
                spins += 1;
            }
            let r = rt(&d.a, id);
            if r.ping_queued && now >= r.next_ping_at {
                overdue += 1;
            }
            tokio::time::advance(next.saturating_duration_since(now)).await;
        }
        let r = rt(&d.a, id);
        assert!(r.live() && r.ping_queued, "probe={probe}: 路由还活着、PING 一直在排");
        assert!(overdue > 0, "probe={probe}: 测到了「PING 在排、next_ping_at 已经过了点」这个状态");
        assert_eq!(spins, 0, "probe={probe}: {polls} 次醒来里 {spins} 次返回 now + 1ms");
        assert!(polls <= 40, "probe={probe}: 20 秒醒了 {polls} 次");
        // 写协程终于取走、写出：下一个周期 PING 从写出的时刻算，计时照常
        let pts = Duo::drain(&mut d.a, id);
        assert!(!pts.is_empty());
        let now = Instant::now();
        assert!(rt(&d.a, id).next_ping_at > now);
        assert!(d.a.poll_timers(now) > now + ms(1));
    }
}

/// 对方发来的一个 `cand`（`a` 的 8 个字节都是 `i`）。
fn peer_cand(i: u8) -> Bytes {
    use crate::types::AttemptId;
    use crate::wire::json::{CandKind, Ctrl};
    Ctrl::cand_json(AttemptId([i; 8]), &[0x5a; 32], &[(CandKind::Host, "192.0.2.7:4433".parse().unwrap())], None)
}

fn ctrl_ids(ev: &[LinkEvent]) -> Vec<u8> {
    use crate::wire::json::Ctrl;
    ev.iter().filter_map(|e| if let LinkEvent::Ctrl(Ctrl::Cand { a, .. }) = e { Some(a.0[0]) } else { None }).collect()
}

/// 对方在两次取事件之间灌 100 个 `cand`，本端自己的事件（这里是灌之前和灌之后
/// 各一个 `CtrlWritten`）一个都不能丢；对方触发的只留最早的 [`PEER_CTRL_EVENTS_MAX`] 个（满了丢新来的），内存有上界；
/// 取走以后重新计数。修之前事件队列一共 64 条、满了丢最老的，灌之前那个 `CtrlWritten` 被挤掉。
#[tokio::test(start_paused = true)]
async fn peer_ctrl_flood_does_not_evict_local_events() {
    let mut d = Duo::new();
    d.a.take_events();
    let before = Bytes::from_static(br#"{"t":"netchg"}"#);
    d.a.ctrl_written(before.clone());
    for i in 0..100u8 {
        assert!(d.b.send_ctrl(peer_cand(i)));
        d.settle();
    }
    let after = Bytes::from_static(br#"{"t":"route","a":"0000000000000000","ok":true}"#);
    d.a.ctrl_written(after.clone());
    let ev = d.a.take_events();
    let written: Vec<&Bytes> = ev.iter().filter_map(|e| if let LinkEvent::CtrlWritten(j) = e { Some(j) } else { None }).collect();
    assert_eq!(written, vec![&before, &after], "本端的事件一个不丢");
    let ids = ctrl_ids(&ev);
    assert_eq!(ids, (0..PEER_CTRL_EVENTS_MAX as u8).collect::<Vec<_>>(), "对方的只留最早的 {PEER_CTRL_EVENTS_MAX} 个");
    assert!(matches!(ev.first(), Some(LinkEvent::CtrlWritten(j)) if *j == before), "先后不变");
    assert!(matches!(ev.last(), Some(LinkEvent::CtrlWritten(j)) if *j == after), "先后不变");
    // 取走以后重新计数：再来一个照常报
    assert!(d.b.send_ctrl(peer_cand(200)));
    d.settle();
    assert_eq!(ctrl_ids(&d.a.take_events()), vec![200]);
}

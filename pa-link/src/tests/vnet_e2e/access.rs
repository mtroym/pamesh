//! 接入链路（`vnet::access`）上的端到端用例：两边各在自己家的 NAT 后面，每边的 UDP（直连）和经 Hub 的 Relay 都从
//! 自己的接入链路（宽带上行）出去，共用一个速率、一个队列。复用 `vnet_e2e` 的两边（`FakeHub`、暂停时钟），走完整的生产路径。
//!
//! 这里的负载：[`source`]（对方满载往本端写）、[`watch`]（本端只读、不写，「只看输出」）、[`typing`]（本端打字，一阵一阵或者
//! 一直打）。

use super::*;
use crate::vnet::relay_wrap;
use std::sync::atomic::AtomicU64;

/// b 的「输出」服务：接下来以后一直满载往回写（16 KiB 一块），直到 `stop`，或者到了打开时参数里写的秒数（十进制）、字节数
/// （`b` 加十进制；空 = 不限），然后关写方向。
fn source(node: &LinkNode, stop: Arc<AtomicBool>) {
    node.handle("source", move |req: OpenRequest| {
        let stop = stop.clone();
        // 参数要是 JSON：秒数写成数字，字节数写成字符串 `"b…"`
        let p = std::str::from_utf8(req.params()).unwrap_or("").trim_matches('"').to_owned();
        let bytes = p.strip_prefix('b').and_then(|s| s.parse::<u64>().ok());
        let limit = p.parse::<u64>().ok().map(secs);
        async move {
            let Ok(mut ch) = req.accept(b"").await else { return };
            let t0 = Instant::now();
            let chunk = pattern(16 * 1024, 5);
            let mut sent = 0u64;
            while !stop.load(Ordering::SeqCst) && limit.is_none_or(|l| t0.elapsed() < l) && bytes.is_none_or(|b| sent < b) {
                if ch.write_all(&chunk).await.is_err() {
                    return;
                }
                sent += chunk.len() as u64;
            }
            let _ = ch.shutdown().await;
        }
    })
    .unwrap();
}

/// 收端服务 `tsink`：读到什么都丢掉，记下读到的字节数（打字送到了多少）。
fn counting_sink(node: &LinkNode) -> Arc<AtomicU64> {
    let n = Arc::new(AtomicU64::new(0));
    let n2 = n.clone();
    node.handle("tsink", move |req: OpenRequest| {
        let n = n2.clone();
        async move {
            let Ok(mut ch) = req.accept(b"").await else { return };
            let mut buf = vec![0u8; 64 * 1024];
            while let Ok(k) = ch.read(&mut buf).await {
                if k == 0 {
                    break;
                }
                n.fetch_add(k as u64, Ordering::Relaxed);
            }
        }
    })
    .unwrap();
    n
}

/// 本端打字：往对方的 `tsink` 每 200ms 写 32 字节，一阵 `burst` 这么久、然后停到下一阵（每 `every` 一阵；`every == burst`
/// 就是一直在打）。返回停下的开关。
async fn typing(node: &LinkNode, every: Duration, burst: Duration) -> Arc<AtomicBool> {
    let mut ch = node.dial("b", "tsink", b"").await.expect("dial tsink");
    let stop = Arc::new(AtomicBool::new(false));
    let st = stop.clone();
    tokio::spawn(async move {
        let mut i = 0u32;
        while !st.load(Ordering::SeqCst) {
            let t0 = Instant::now();
            while t0.elapsed() < burst && !st.load(Ordering::SeqCst) {
                if ch.write_all(&pattern(32, i)).await.is_err() {
                    return;
                }
                i += 1;
                sleep(ms(200)).await;
            }
            sleep(every.saturating_sub(t0.elapsed())).await;
        }
        let _ = ch.shutdown().await;
    });
    stop
}

/// 两边各在自己家的 NAT（端口受限锥形）后面；`acc[i]` 是第 i 边的接入链路（`None` = 没有），Relay 经各自的接入链路再过
/// 50ms（`RELAY_ONE_WAY`）。最后按 `tweak(第几边, 配置, 网络, 这边的机器)` 改配置。
fn acc_world(acc: [Option<LinkCfg>; 2], tweak: impl Fn(usize, &mut HostConfig, &VirtualNet, HostId)) -> World {
    let net = VirtualNet::new();
    let za = net.add_nat(net.public(), ip("203.0.113.1"), NatConfig::port_restricted());
    let zb = net.add_nat(net.public(), ip("203.0.113.2"), NatConfig::port_restricted());
    let n2 = net.clone();
    world_cfg(Plat::Linux, net, [vec![(za, ip("192.168.1.2"))], vec![(zb, ip("192.168.2.2"))]], move |i, c| {
        let h = n2.host_id(["a", "b"][i]).expect("host");
        n2.set_access(h, acc[i].clone());
        c.wrap = Some(relay_wrap(n2.clone(), h, RELAY_ONE_WAY));
        tweak(i, c, &n2, h);
    })
}

/// 上行 `kbps`，有界 FIFO 256 KiB（深队列：bufferbloat，积压由发送方的在途上限 W 决定，不是队列）。
fn uplink(kbps: u64) -> LinkCfg {
    LinkCfg::default().fifo_bytes(kbps * 1000, 256 * 1024)
}

/// 建好会话、升到直连，返回一条一直开着、不写的回显通道（会话不会因为没有通道而结束）。
async fn idle_session(w: &World) -> crate::node::Channel {
    let mut ch = w.a.dial("b", "echo", b"").await.expect("dial echo");
    ch.write_all(b"hello").await.unwrap();
    let mut buf = [0u8; 5];
    ch.read_exact(&mut buf).await.unwrap();
    let t0 = Instant::now();
    while t0.elapsed() < secs(120) {
        let (sa_, ra, qa) = state(&w.a);
        let (sb, rb, qb) = state(&w.b);
        if sa_ == Some(RouteKind::Quic) && sb == Some(RouteKind::Quic) && ra == 0 && rb == 0 && qa >= 1 && qb >= 1 {
            return ch;
        }
        sleep(ms(100)).await;
    }
    panic!(
        "not upgraded: a {} attempts {:?}; b {} attempts {:?}",
        routes_line(&snap(&w.a)),
        attempts(&w.a),
        routes_line(&snap(&w.b)),
        attempts(&w.b)
    );
}

/// 本端只读 b 的 `source`（「只看输出」），返回读到的字节数。
async fn watch(node: &LinkNode) -> Arc<AtomicU64> {
    // 满载开始以后对方的应答要排在积压后面，拨号多等一会儿
    let mut ch = node.dial_timeout("b", "source", b"", secs(300)).await.expect("dial source");
    let n = Arc::new(AtomicU64::new(0));
    let n2 = n.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        while let Ok(k) = ch.read(&mut buf).await {
            if k == 0 {
                break;
            }
            n2.fetch_add(k as u64, Ordering::Relaxed);
        }
    });
    n
}

/// 一条路由在时间线里的样子：代号、种类、`*` 发送路由、`!` 可疑、`x` 已经死了。
fn route_tag(r: &crate::node::RouteSnapshot) -> String {
    format!(
        "{}{}{}{}{}",
        r.id,
        if r.kind == RouteKind::Relay { "R" } else { "Q" },
        if r.send { "*" } else { "" },
        if r.suspect { "!" } else { "" },
        if r.live { "" } else { "x" }
    )
}

/// 两次快照之间换路由的计数差。
fn delta(after: crate::node::SwitchCounts, before: crate::node::SwitchCounts) -> crate::node::SwitchCounts {
    crate::node::SwitchCounts {
        dead: after.dead - before.dead,
        silent: after.silent - before.silent,
        queue: after.queue - before.queue,
        better: after.better - before.better,
        follow: after.follow - before.follow,
    }
}

/// 每 100ms 看一次快照，路由或者换路由的计数变了就记一行（相对 `t0` 的时刻）。
fn timeline(node: &LinkNode, t0: Instant) -> Arc<Mutex<Vec<(Duration, String)>>> {
    let log = Arc::new(Mutex::new(Vec::new()));
    let l2 = log.clone();
    let node = node.clone();
    tokio::spawn(async move {
        let mut last = String::new();
        loop {
            if let Some(s) = node.snapshot().into_iter().next() {
                let c = s.switches;
                let line = format!(
                    "{} | dead {} silent {} queue {} better {} follow {}",
                    s.routes.iter().map(route_tag).collect::<Vec<_>>().join(" "),
                    c.dead,
                    c.silent,
                    c.queue,
                    c.better,
                    c.follow
                );
                if line != last {
                    l2.lock().unwrap().push((t0.elapsed(), line.clone()));
                    last = line;
                }
            }
            sleep(ms(100)).await;
        }
    });
    log
}

fn dump(what: &str, log: &Arc<Mutex<Vec<(Duration, String)>>>) -> String {
    let l = log.lock().unwrap();
    let mut s = format!("{what}:\n");
    for (t, line) in l.iter() {
        s += &format!("  {:>7.1}s  {line}\n", t.as_secs_f64());
    }
    s
}

/// 慢上行、只看输出的场景：会话在直连上空着，b 的上行 `kbps`；之后 a 只看 b 的输出（b 满载）`dur` 这么久。返回 a 这段时间里的换路由计数、
/// a 读到的字节、两边路由「45 秒没有进展」判死的次数、a 和 b 的时间线。
async fn watch_only(kbps: u64, dur: Duration) -> (crate::node::SwitchCounts, u64, usize, String) {
    let (cap, _g) = capture();
    let stop = Arc::new(AtomicBool::new(false));
    // 先在快的上行上升到直连（慢上行上的升级见带载升级的用例），再把 b 的上行降下来
    let w = acc_world([None, Some(uplink(1000))], |_, _, _, _| {});
    source(&w.b, stop.clone());
    let _idle = idle_session(&w).await;
    w.net.set_access(w.vh[1], Some(uplink(kbps)));
    sleep(secs(5)).await;
    let before = snap(&w.a).switches;
    let t0 = Instant::now();
    let (la, lb) = (timeline(&w.a, t0), timeline(&w.b, t0));
    let got = watch(&w.a).await;
    sleep(dur).await;
    stop.store(true, Ordering::SeqCst);
    let after = snap(&w.a).switches;
    let d = delta(after, before);
    let lines = dump(&format!("a (watch only, b uplink {kbps} kbps)"), &la) + &dump("b", &lb);
    let deaths = cap.lock().unwrap().iter().filter(|e| e.0 >= t0 && e.1.contains("dead (no progress)")).count();
    (d, got.load(Ordering::Relaxed), deaths, lines)
}

/// 慢链路上只看输出。原来 W 固定 64 KiB：b 的上行 12 kbps 时一窗积压要约 44 秒才排完，a 这条路由 45 秒
/// 没有进展就判死；判死以后建的 Relay 也排在 b 的同一个上行后面，又是一窗积压，又判死，只要 b 满载就一直循环（修前 300 秒里
/// 判死重建 3 次，只收到 6.6 kbps）。W 改成按会话最近 4 秒的送达量（16–64 KiB）以后积压约 20 KiB、十几秒排完：两边都不再
/// 因为没有进展判死。（12 kbps 时还会反复标静默的可疑：4 KiB 的帧要 2.7 秒才收完一条，`R_in` 的 2 秒窗口里会是 0。）
#[tokio::test(start_paused = true)]
async fn access_watch_only_slow() {
    timeout(secs(3600), async {
        for kbps in [12, 15] {
            let (d, got, deaths, lines) = watch_only(kbps, secs(300)).await;
            let rate = got as f64 * 8.0 / 300.0 / 1000.0;
            eprintln!("watch-only {kbps} kbps: deaths {deaths}, a switches {d:?}, got {got} B ({rate:.1} kbps)\n{lines}");
            assert_eq!(deaths, 0, "{kbps} kbps 只看输出：没有路由因为 45 秒没有进展判死\n{lines}");
            assert_eq!(d.dead, 0, "{kbps} kbps：a 的发送路由没死过：{d:?}\n{lines}");
        }
    })
    .await
    .unwrap();
}

/// 从现在起每 20ms 看一次，`f` 第一次成立用了多久（`limit` 内没成立为 `None`）。
async fn time_until(limit: Duration, mut f: impl FnMut() -> bool) -> Option<Duration> {
    let t0 = Instant::now();
    while t0.elapsed() < limit {
        if f() {
            return Some(t0.elapsed());
        }
        sleep(ms(20)).await;
    }
    None
}

/// 只断一个方向的场景：会话在直连上，b 一直满载往 a 写（a 在看），a 一直在打字。`shared`：b 的接入链路 `kbps`（直连和 Relay
/// 共用）；否则只有 b 往 a 的直连这一条路径是 `kbps`（Relay 走别的路，不受限）。稳定 30 秒后只断 a 往 b 的 UDP。
/// 返回 a、b 的发送路由离开直连用了多久，a 打的字从断开起多久重新送到 b，以及时间线。
async fn one_way_cut(kbps: u64, shared: bool) -> (Option<Duration>, Option<Duration>, Option<Duration>, String) {
    let stop = Arc::new(AtomicBool::new(false));
    let w = acc_world([None, Some(uplink(1000))], |_, _, _, _| {});
    source(&w.b, stop.clone());
    let typed = counting_sink(&w.b);
    let _idle = idle_session(&w).await;
    if shared {
        w.net.set_access(w.vh[1], Some(uplink(kbps)));
    } else {
        w.net.set_access(w.vh[1], None);
        w.net.set_path(w.vh[1], ip("203.0.113.1"), Some(uplink(kbps)));
    }
    // 先开打字的通道：满载开始以后，b 的应答要排在积压后面
    let t_stop = typing(&w.a, secs(1), secs(1)).await;
    let _got = watch(&w.a).await;
    sleep(secs(30)).await;
    let t0 = Instant::now();
    let (la, lb) = (timeline(&w.a, t0), timeline(&w.b, t0));
    w.net.set_uplink(w.vh[0], LinkCfg::delay(ONE_WAY).with_blackhole(true));
    let at_cut = typed.load(Ordering::Relaxed);
    let (a, b) = (w.a.clone(), w.b.clone());
    let ta = tokio::spawn(async move { time_until(secs(120), || state(&a).0 == Some(RouteKind::Relay)).await });
    let tb = tokio::spawn(async move { time_until(secs(120), || state(&b).0 == Some(RouteKind::Relay)).await });
    let tt = time_until(secs(120), || typed.load(Ordering::Relaxed) > at_cut).await;
    let (ta, tb) = (ta.await.unwrap(), tb.await.unwrap());
    stop.store(true, Ordering::SeqCst);
    t_stop.store(true, Ordering::SeqCst);
    let mode = if shared { "shared uplink" } else { "direct path only" };
    (ta, tb, tt, dump(&format!("a ({mode} {kbps} kbps, a->b UDP cut at 0)"), &la) + &dump("b", &lb))
}

/// 只断 a 往 b 的方向，b 往 a 满载、a 在打字。b 约 3 秒就判静默、换到自己建的 Relay。原来 a 要等
/// 直连上 b 的旧积压排完、`R_in` 降到 0 再过 3 秒才判出来，速率越低越久（只有直连慢时 20 / 50 / 128 kbps：在途上限按送达量调整之前 27.4 /
/// 14.7 / 6.3 秒，之后 12.4 / 6.0 / 6.1 秒），这期间 a 的保留集合还会把 b 正在用的 Relay 关掉。现在 a 收到 b 从新 Relay
/// 来的新数据、直连从它挂上以来又没有进展，当场跟过去，和速率无关。直连和 Relay 共用 b 的上行时，
/// b 的 Relay 也排在同一个队列后面，a 要等积压排完才收得到它上面的新数据，跟随帮不上，还是靠在途上限按送达量收小来减少积压。
#[tokio::test(start_paused = true)]
async fn access_one_way_cut() {
    timeout(secs(3600), async {
        for (kbps, shared) in [(20, false), (50, false), (128, false), (20, true), (128, true)] {
            let (ta, tb, tt, lines) = one_way_cut(kbps, shared).await;
            eprintln!("one-way cut {kbps} kbps shared={shared}: a off direct {ta:?}, b off direct {tb:?}, typing resumed {tt:?}\n{lines}");
            assert!(ta.is_some() && tb.is_some() && tt.is_some(), "{kbps} kbps shared={shared}: both sides leave the cut direct\n{lines}");
            if !shared {
                // b 换到 Relay 以后 a 当场跟过去：不等直连上的积压排完（没有跟随之前 20 kbps 要 12.4 秒）
                assert!(ta <= tb.map(|t| t + secs(1)), "{kbps} kbps：a 跟着 b 离开直连：{ta:?} vs b {tb:?}\n{lines}");
                assert!(ta <= Some(secs(5)) && tt <= Some(secs(5)), "{kbps} kbps：5 秒内判出、打字恢复：{ta:?} {tt:?}\n{lines}");
            }
        }
    })
    .await
    .unwrap();
}

/// 跟随的代价（会不会误跟）：反过来，a（主控方）的上行慢、a 满载往 b 写（b 在看），b 一直在打字。b 判 a 的直连可疑、
/// 建 Relay、在新 Relay 上发新数据时，a 的直连这期间没有进展，a 就跟过去。返回 a、b 这段时间的换路由计数、b 收到的字节、
/// a 收到的字节、时间线。
async fn slow_initiator_uplink(kbps: u64, dur: Duration) -> (crate::node::SwitchCounts, crate::node::SwitchCounts, u64, u64, String) {
    let stop = Arc::new(AtomicBool::new(false));
    let w = acc_world([Some(uplink(1000)), None], |_, _, _, _| {});
    source(&w.a, stop.clone());
    let typed = counting_sink(&w.a);
    let _idle = idle_session(&w).await;
    w.net.set_access(w.vh[0], Some(uplink(kbps)));
    sleep(secs(5)).await;
    let mut tch = w.b.dial("a", "tsink", b"").await.expect("dial tsink");
    let t_stop = stop.clone();
    tokio::spawn(async move {
        let mut i = 0u32;
        while !t_stop.load(Ordering::SeqCst) && tch.write_all(&pattern(32, i)).await.is_ok() {
            i += 1;
            sleep(ms(200)).await;
        }
    });
    let mut ch = w.b.dial_timeout("a", "source", b"", secs(300)).await.expect("dial source");
    let got = Arc::new(AtomicU64::new(0));
    let g2 = got.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        while let Ok(k) = ch.read(&mut buf).await {
            if k == 0 {
                break;
            }
            g2.fetch_add(k as u64, Ordering::Relaxed);
        }
    });
    let (ba, bb) = (snap(&w.a).switches, snap(&w.b).switches);
    let t0 = Instant::now();
    let (la, lb) = (timeline(&w.a, t0), timeline(&w.b, t0));
    sleep(dur).await;
    stop.store(true, Ordering::SeqCst);
    let (da, db) = (delta(snap(&w.a).switches, ba), delta(snap(&w.b).switches, bb));
    let lines = dump(&format!("a (a uplink {kbps} kbps, a floods, b types)"), &la) + &dump("b", &lb);
    (da, db, got.load(Ordering::Relaxed), typed.load(Ordering::Relaxed), lines)
}

/// 跟随的代价：主控方上行慢、它满载、对方在打字。要是对方误判 a 的直连可疑、建 Relay，主控方跟过去要受「跟到对方新挂的
/// 路由」的预算（60 秒 2 次）管：5 分钟里不超过 10 次，不判死，打的字都送到。实测 12、20、64 kbps 对方都没有误判（a 的 DATA
/// 帧捎带的确认最多约 2.7 秒一个，都是 b 的进展），两边都不换路由；这条用例留着防回归。
#[tokio::test(start_paused = true)]
async fn access_slow_initiator_uplink() {
    timeout(secs(3600), async {
        for kbps in [12, 20, 64] {
            let (da, db, got, typed, lines) = slow_initiator_uplink(kbps, secs(300)).await;
            eprintln!(
                "slow initiator uplink {kbps} kbps: a switches {da:?}, b switches {db:?}, b got {got} B, a got typed {typed} B\n{lines}"
            );
            assert_eq!((da.dead, db.dead), (0, 0), "{kbps} kbps：不判死\n{lines}");
            assert!(da.follow <= 10, "{kbps} kbps：a 跟随有界：{da:?}\n{lines}");
            assert!(typed >= 32 * 5 * 290, "{kbps} kbps：b 打的字都送到：{typed}\n{lines}");
        }
    })
    .await
    .unwrap();
}

/// 每条新建的 Relay 承载照 [`relay_wrap`] 经接入链路，再包上一个故障开关，开关都记在返回的表里。
fn faulty_relays(net: VirtualNet, host: HostId, ctls: Arc<Mutex<Vec<Arc<FaultCtl>>>>) -> WrapFn {
    let relay = relay_wrap(net, host, RELAY_ONE_WAY);
    Arc::new(move |k, t| {
        let t = relay(k, t);
        if k != RouteKind::Relay {
            return t;
        }
        let c = FaultCtl::new();
        ctls.lock().unwrap().push(c.clone());
        fault::wrap(t, c)
    })
}

/// 当前路由静默、另一条在冷却里的场景：直连 X 两个方向黑洞 → a 判静默、建 Relay Y、换上；1 秒后 X 恢复（有 PONG，但在换下的冷却里）；
/// 再过 `gap` Hub 不可用（信令不投递，建不了新的 Relay）、Y 两个方向黑洞。返回 a 的发送路由离开 Y 用了多久、a 打的字
/// 多久重新送到 b，以及时间线。
async fn silent_relay_direct_held(gap: Duration) -> (Option<Duration>, Option<Duration>, String) {
    let ctls = Arc::new(Mutex::new(Vec::new()));
    let c2 = ctls.clone();
    let w = acc_world([Some(uplink(1000)), Some(uplink(1000))], move |_, c, net, h| {
        c.wrap = Some(faulty_relays(net.clone(), h, c2.clone()));
    });
    let typed = counting_sink(&w.b);
    let _idle = idle_session(&w).await;
    let t_stop = typing(&w.a, secs(1), secs(1)).await;
    sleep(secs(10)).await;
    let t0 = Instant::now();
    let (la, lb) = (timeline(&w.a, t0), timeline(&w.b, t0));
    let hole = LinkCfg::delay(ONE_WAY).with_blackhole(true);
    w.net.set_uplink(w.vh[0], hole.clone());
    w.net.set_uplink(w.vh[1], hole);
    wait_until("a on relay Y", secs(30), || state(&w.a).0 == Some(RouteKind::Relay)).await;
    sleep(secs(1)).await;
    w.net.set_uplink(w.vh[0], LinkCfg::delay(ONE_WAY));
    w.net.set_uplink(w.vh[1], LinkCfg::delay(ONE_WAY));
    sleep(gap).await;
    w.hub.drop_signals.store(true, Ordering::SeqCst);
    for c in ctls.lock().unwrap().iter() {
        c.blackhole(true);
    }
    let t1 = Instant::now();
    let at = typed.load(Ordering::Relaxed);
    let a = w.a.clone();
    let tl = tokio::spawn(async move { time_until(secs(120), || state(&a).0 == Some(RouteKind::Quic)).await });
    sleep(ms(500)).await;
    let at = at.max(typed.load(Ordering::Relaxed));
    let tt = time_until(secs(120), || typed.load(Ordering::Relaxed) > at).await.map(|d| d + ms(500));
    let tl = tl.await.unwrap();
    t_stop.store(true, Ordering::SeqCst);
    let _ = t1;
    (tl, tt, dump(&format!("a (relay Y blackholed {gap:?} after X restored; hub down)"), &la) + &dump("b", &lb))
}

/// Relay Y 静默、Hub 不可用，旁边的直连好好的、对方也已经换过去了。原来 a 因为主控方的
/// 直连冷却（换下以后 30 秒）留在静默的 Y 上：X 恢复后 2 / 10 / 20 秒 Y 黑洞，a 要 27.9 / 19.1 / 9.0 秒才离开 Y。现在 Y 判静默时
/// 先给别的路由发探测 PING（「探测 PING」第 5 条），X 回了 PONG 就不受冷却管，约 3 秒换回 X。
#[tokio::test(start_paused = true)]
async fn access_silent_relay_direct_held() {
    timeout(secs(3600), async {
        for gap in [2, 10, 20] {
            let (tl, tt, lines) = silent_relay_direct_held(secs(gap)).await;
            eprintln!("silent relay, direct held, gap {gap}s: a back on direct after {tl:?}, typing resumed {tt:?}\n{lines}");
            assert!(tl <= Some(secs(5)), "gap {gap}s：Y 判静默、X 回了探测的 PONG 就换回 X：{tl:?}\n{lines}");
            assert!(tt <= Some(secs(6)), "gap {gap}s：打字恢复：{tt:?}\n{lines}");
        }
    })
    .await
    .unwrap();
}

/// 共用上行下的排队误判：同一对机器上还有第二对节点 a2、b2，它们的会话（下面叫会话二）一阵一阵满载（b2 往 a2
/// 写 60 秒、停 30 秒），和 a、b 的会话（会话一）共用 b 的上行（`kbps`）。会话一平时空着，每阵满载开始 2 秒后 a 打一下字
/// （32 字节）。返回 a 在会话一上这几轮的换路由计数和时间线。
async fn shared_uplink_other_session(kbps: u64, rounds: u32) -> (crate::node::SwitchCounts, String) {
    let stop = Arc::new(AtomicBool::new(false));
    let w = acc_world([None, Some(uplink(1000))], |_, _, _, _| {});
    let typed = counting_sink(&w.b);
    let a2 = w._hosts[0].add_node(w.roster.add("a2", Kind::Node), Some(w.hub.client("a2") as Arc<dyn Signaling>)).unwrap();
    let b2 = w._hosts[1].add_node(w.roster.add("b2", Kind::Node), Some(w.hub.client("b2") as Arc<dyn Signaling>)).unwrap();
    source(&b2, stop.clone());
    let _idle = idle_session(&w).await;
    let mut ch = w.a.dial("b", "tsink", b"").await.expect("dial tsink");
    // 会话二先建好、升好（空着）
    let mut s2 = a2.dial("b2", "source", b"0").await.expect("dial source");
    let mut buf = vec![0u8; 64 * 1024];
    while s2.read(&mut buf).await.is_ok_and(|n| n > 0) {}
    sleep(secs(20)).await;
    w.net.set_access(w.vh[1], Some(uplink(kbps)));
    let before = snap(&w.a).switches;
    let t0 = Instant::now();
    let la = timeline(&w.a, t0);
    for i in 0..rounds {
        let mut s2 = a2.dial("b2", "source", b"60").await.expect("dial source");
        let drain = tokio::spawn(async move {
            let mut buf = vec![0u8; 64 * 1024];
            while s2.read(&mut buf).await.is_ok_and(|n| n > 0) {}
        });
        sleep(secs(2)).await;
        ch.write_all(&pattern(32, i)).await.unwrap();
        let _ = timeout(secs(120), drain).await;
        sleep(secs(30)).await;
    }
    stop.store(true, Ordering::SeqCst);
    let after = snap(&w.a).switches;
    let d = delta(after, before);
    assert_eq!(typed.load(Ordering::Relaxed), 32 * rounds as u64, "typed bytes all delivered");
    (d, dump(&format!("a, session 1 (session 2 floods b's {kbps} kbps uplink in bursts)"), &la))
}

/// 共用上行的边界（接受）：Q 只看这一条路由的 `R_in`，另一个会话把共用的上行灌满时，这个会话空着的路由
/// 上打一下字会被判成静默、换路由（换到的 Relay 也排在同一个上行后面）。上行够快、积压不到 3 秒时没有。字都送到。
#[tokio::test(start_paused = true)]
async fn access_shared_uplink_other_session() {
    timeout(secs(3600), async {
        let (d, lines) = shared_uplink_other_session(64, 3).await;
        eprintln!("shared uplink, other session floods, 64 kbps: a's session 1 switches {d:?}\n{lines}");
        assert!(d.silent >= 1, "边界：64 kbps 时会话一被误判静默：{d:?}\n{lines}");
        let (d, lines) = shared_uplink_other_session(256, 3).await;
        eprintln!("shared uplink, other session floods, 256 kbps: a's session 1 switches {d:?}\n{lines}");
        assert_eq!(d.silent + d.queue + d.dead, 0, "256 kbps 时积压不到 3 秒：{d:?}\n{lines}");
    })
    .await
    .unwrap();
}

/// 主控方一侧拔网卡：a 有两块网卡（Wi-Fi 在一个 NAT 后面、有线在另一个 NAT 后面），直连走 Wi-Fi；
/// 拔掉 Wi-Fi，返回这条直连标可疑用了多久、发送路由离开它用了多久、之后多久又换上直连（经有线）。
async fn unplug_initiator_nic() -> (Option<Duration>, Option<Duration>, Option<Duration>, String) {
    let net = VirtualNet::new();
    let za = net.add_nat(net.public(), ip("203.0.113.1"), NatConfig::port_restricted());
    let zc = net.add_nat(net.public(), ip("203.0.113.3"), NatConfig::port_restricted());
    let zb = net.add_nat(net.public(), ip("203.0.113.2"), NatConfig::port_restricted());
    let n2 = net.clone();
    let w = world_cfg(
        Plat::Linux,
        net,
        [vec![(za, ip("192.168.1.2")), (zc, ip("192.168.3.2"))], vec![(zb, ip("192.168.2.2"))]],
        move |i, c| {
            let h = n2.host_id(["a", "b"][i]).expect("host");
            n2.set_access(h, Some(uplink(1000)));
            c.wrap = Some(relay_wrap(n2.clone(), h, RELAY_ONE_WAY));
        },
    );
    let f = up(&w, "unplug").await;
    sleep(secs(20)).await;
    let t0 = Instant::now();
    let la = timeline(&w.a, t0);
    w.net.remove_iface(w.vh[0], ip("192.168.1.2"));
    let sus = time_until(secs(60), || w.a.snapshot()[0].routes.iter().any(|r| r.kind == RouteKind::Quic && r.suspect)).await;
    let off = time_until(secs(60), || state(&w.a).0 == Some(RouteKind::Relay)).await.map(|d| d + sus.unwrap_or_default());
    let back = time_until(secs(300), || state(&w.a).0 == Some(RouteKind::Quic)).await.map(|d| d + off.unwrap_or_default());
    f.check("unplug").await;
    (sus, off, back, dump("a (wifi unplugged at 0)", &la))
}

#[tokio::test(start_paused = true)]
async fn access_unplug_initiator_nic() {
    timeout(secs(1200), async {
        let (sus, off, back, lines) = unplug_initiator_nic().await;
        eprintln!("unplug initiator nic: suspect {sus:?}, off direct {off:?}, back on direct {back:?}\n{lines}");
        assert!(sus.is_some_and(|d| d <= ms(1500)), "这块网卡上的直连当场标可疑：{sus:?}\n{lines}");
        assert!(off.is_some_and(|d| d <= secs(4)), "换走（建 Relay）：{off:?}\n{lines}");
        assert!(back.is_some_and(|d| d <= secs(60)), "经另一块网卡回到直连：{back:?}\n{lines}");
    })
    .await
    .unwrap();
}

/// 收 `tracing` 里的几种调试事件，记下（时刻，摘要）：直连尝试结束（`node/direct.rs` 的「link: direct attempt ended」，摘要是
/// `why`），路由被标可疑、45 秒没有进展判死（会话核心的「route N suspect (类)」「route N dead (no progress)」，摘要是整句）。
///
/// 只收调了 [`capture`] 的线程上的（两边的都收；`#[tokio::test]` 是单线程运行时，两边的任务都在这个线程上）。用进程级的
/// 订阅者加线程局部的收件箱，不用 `set_default`：`tracing` 每个打点处按注册时的订阅者缓存「要不要」，线程级的订阅者在并行
/// 跑全部用例时漏过事件（实测漏了「dead (no progress)」）。进程级的这个对所有打点处都说「每次问我」，不受缓存影响。
type Log = Arc<Mutex<Vec<(Instant, String)>>>;

thread_local! {
    static SINK: std::cell::RefCell<Option<Log>> = const { std::cell::RefCell::new(None) };
}

struct Global;

#[derive(Default)]
struct Fields {
    why: Option<String>,
    message: String,
}

impl tracing::field::Visit for Fields {
    fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
        match f.name() {
            "why" => self.why = Some(format!("{v:?}")),
            "message" => self.message = format!("{v:?}"),
            _ => {}
        }
    }
}

impl tracing::Subscriber for Global {
    fn register_callsite(&self, _: &'static tracing::Metadata<'static>) -> tracing::subscriber::Interest {
        tracing::subscriber::Interest::sometimes()
    }
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        SINK.with(|s| s.borrow().is_some())
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, e: &tracing::Event<'_>) {
        let mut v = Fields::default();
        e.record(&mut v);
        let got = match v.why {
            Some(why) if v.message.contains("direct attempt ended") => Some(why),
            _ if v.message.contains(" suspect (") || v.message.contains(" dead (no progress)") => Some(v.message),
            _ => None,
        };
        if let Some(g) = got {
            SINK.with(|s| {
                if let Some(l) = s.borrow().as_ref() {
                    l.lock().unwrap().push((Instant::now(), g));
                }
            });
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// 从现在起收这个线程上的事件，直到返回的守卫被丢掉。
fn capture() -> (Log, impl Drop) {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = tracing::subscriber::set_global_default(Global);
    });
    let log: Log = Arc::default();
    SINK.with(|s| *s.borrow_mut() = Some(log.clone()));
    struct Off;
    impl Drop for Off {
        fn drop(&mut self) {
            SINK.with(|s| *s.borrow_mut() = None);
        }
    }
    (log, Off)
}

/// 带载升级：b 的上行 `kbps`，会话一建好（在 Relay 上）就有两个满载通道 b 往 a 写；看 `limit` 里升没升上直连、
/// 每次尝试怎么结束的（相对开始的时刻、`EndWhy`），收到的字节。
async fn loaded_upgrade(kbps: u64, limit: Duration) -> (Option<Duration>, Vec<(Duration, String)>, u64, String) {
    let (ends, _g) = capture();
    let stop = Arc::new(AtomicBool::new(false));
    let w = acc_world([None, Some(uplink(kbps))], |_, _, _, _| {});
    source(&w.b, stop.clone());
    let t0 = Instant::now();
    let la = timeline(&w.a, t0);
    let g1 = watch(&w.a).await;
    let g2 = watch(&w.a).await;
    let up = time_until(limit, || state(&w.a).0 == Some(RouteKind::Quic)).await;
    stop.store(true, Ordering::SeqCst);
    let got = g1.load(Ordering::Relaxed) + g2.load(Ordering::Relaxed);
    let ends = ends.lock().unwrap().iter().filter(|e| !e.1.starts_with("route ")).map(|(t, w)| (t.duration_since(t0), w.clone())).collect();
    (up, ends, got, dump(&format!("a (loaded upgrade, b uplink {kbps} kbps)"), &la))
}

/// 带载升级：b 的上行 64 kbps，两个满载通道。应答方的 `cand` 回复排在会话里两个通道窗口的 DATA 后面（约 448 KiB），
/// 60 秒写不出去（应答方 `Unwritten`），主控方 60 秒等回复先到点（`ReplyTimeout`）：断言这几次都干净地失败、按 `docs/specs/link-protocol.md` §6 的退避
/// （30 秒、1 分钟）重试，会话一直在 Relay 上、数据照常流。
#[tokio::test(start_paused = true)]
async fn access_loaded_upgrade_fails_cleanly() {
    timeout(secs(1200), async {
        let (up, ends, got, lines) = loaded_upgrade(64, secs(240)).await;
        eprintln!("loaded upgrade 64 kbps: direct after {up:?}, attempt ends {ends:?}, got {got} B\n{lines}");
        assert_eq!(up, None, "64 kbps 带载升不上去\n{lines}");
        let fails: Vec<Duration> = ends.iter().filter(|e| e.1 == "ReplyTimeout").map(|e| e.0).collect();
        assert!(fails.len() >= 2 && ends.iter().all(|e| e.1 != "Attached"), "{ends:?}");
        assert!(fails[0] >= secs(60) && fails[0] <= secs(62), "第一次 60 秒等回复到点：{ends:?}");
        // 下一次在失败后按退避（第一档 30 秒，乘 0.8–1.2 的抖动）再发起，又等 60 秒。退避到点以后要等会话的计时协程下一次
        // 看「该不该发起」（`node/direct.rs` 的 `BEGIN_EVERY`，1 秒；实测发起的时刻落在约 1.1 秒一格的格点上），上界多给 2 秒
        let gap = fails[1] - fails[0];
        assert!(gap >= secs(60 + 24) - ms(500) && gap <= secs(60 + 36 + 2), "按退避重试：{ends:?}");
        assert!(got * 8 >= 64_000 * 240 * 7 / 10, "数据照常流：{got} B\n{lines}");
    })
    .await
    .unwrap();
}

/// 交替满载（低速用例的负载）：b 的上行 `kbps`；b 往 a 满载 2 分钟、停 1 分钟，交替 `cycles` 轮；`typing_on` 时 a
/// 另外每 45 秒打一阵字（每阵 5 秒），否则 a 只看输出。返回 a 的换路由计数、发送路由被标可疑的次数、Hub 配对的 Relay 条数，
/// 每轮建 Relay 的次数（按以 role=i 连 Hub 的次数算：建了，不管配没配上、握手成没成），以及时间线。
async fn alternating(kbps: u64, cycles: u32, typing_on: bool) -> (crate::node::SwitchCounts, usize, Vec<u32>, Vec<u64>, String) {
    let (cap, _g) = capture();
    let w = acc_world([None, Some(uplink(1000))], |_, _, _, _| {});
    source(&w.b, Arc::new(AtomicBool::new(false)));
    let _sink = counting_sink(&w.b);
    let _idle = idle_session(&w).await;
    let t_stop = if typing_on { Some(typing(&w.a, secs(45), secs(5)).await) } else { None };
    w.net.set_access(w.vh[1], Some(uplink(kbps)));
    sleep(secs(5)).await;
    let before = snap(&w.a).switches;
    let t0 = Instant::now();
    let la = timeline(&w.a, t0);
    // 每分钟（固定的 60 秒一格）a 不是因为死了的换路由次数
    let per_min = Arc::new(Mutex::new(Vec::new()));
    let (pm, a2) = (per_min.clone(), w.a.clone());
    let sampler = tokio::spawn(async move {
        let nondead = |c: crate::node::SwitchCounts| c.silent + c.queue + c.better + c.follow;
        let mut last = nondead(snap(&a2).switches);
        loop {
            sleep(secs(60)).await;
            let now = nondead(snap(&a2).switches);
            pm.lock().unwrap().push(now - last);
            last = now;
        }
    });
    let mut builds = Vec::new();
    for _ in 0..cycles {
        let at = w.hub.initiator_conns.load(Ordering::SeqCst);
        // 满 2 分钟：按上行速率算的 2 分钟的量（通道的窗口会先吞下很多，按时间停的话要好几分钟才排完）
        let amount = format!("\"b{}\"", kbps * 1000 / 8 * 120);
        let mut ch = w.a.dial_timeout("b", "source", amount.as_bytes(), secs(300)).await.expect("dial source");
        let mut buf = vec![0u8; 64 * 1024];
        let mut got = 0u64;
        while let Ok(n) = ch.read(&mut buf).await {
            if n == 0 {
                break;
            }
            got += n as u64;
        }
        let want = (kbps * 1000 / 8 * 120).div_ceil(16 * 1024) * 16 * 1024;
        assert_eq!(got, want, "这一阵对方写的都收到了");
        sleep(secs(60)).await;
        builds.push(w.hub.initiator_conns.load(Ordering::SeqCst) - at);
    }
    if let Some(s) = t_stop {
        s.store(true, Ordering::SeqCst);
    }
    sampler.abort();
    let per_min = per_min.lock().unwrap().clone();
    let after = snap(&w.a).switches;
    let d = delta(after, before);
    let suspects = la.lock().unwrap().windows(2).filter(|p| !p[0].1.contains("*!") && p[1].1.contains("*!")).count();
    let classes: Vec<String> = cap.lock().unwrap().iter().map(|(t, m)| format!("{:.1}s {m}", t.duration_since(t0).as_secs_f64())).collect();
    (
        d,
        suspects,
        builds,
        per_min,
        dump(&format!("a (alternating load, b uplink {kbps} kbps, typing {typing_on})"), &la) + &format!("{classes:#?}"),
    )
}

/// 交替满载（对方满载 2 分钟、停 1 分钟；本端只看输出，或者另外每 45 秒打 5 秒字），b 的上行 15 kbps，10 轮。
/// 实测每轮满载开始时直连都被标一次可疑，而且都是**静默**的：4 KiB 的帧在 15 kbps 下要约 2.2 秒才收完一条，`R_in` 的 2 秒
/// 窗口里会出现 0；所以走的是静默的预算（60 秒 3 次，没有退避），每轮都去建一次 Relay（排在同一个上行后面、挂不上），约 30 秒后
/// 直连有了进展、可疑清掉。原本想用这组负载测排队误报的退避，在这个模拟上测不到。这里断言不判死、
/// 对方写的都收到了，每分钟 a 不是因为死了的换路由不超过换路由预算的上界 9 次（换到更好的 2、静默 3、排队 1、跟到
/// 对方新挂的路由 2、静默的预算用完以后 1）；只看输出的版本另外断言每轮最多一次可疑、建 Relay 的次数有界。在途上限按送达量调整以后
/// Relay 建得上了，打字的版本会换路由（静默时改挑路由以后实测 30 分钟里静默 13 次、换到更好的 4 次，每分钟最多见下面打印的）。
#[tokio::test(start_paused = true)]
async fn access_alternating_load() {
    timeout(secs(20000), async {
        for typ in [false, true] {
            let (d, sus, builds, per_min, lines) = alternating(15, 10, typ).await;
            eprintln!(
                "alternating 15 kbps typing={typ}: relay builds per cycle {builds:?}, send-route suspects {sus}, a switches {d:?}, non-dead switches per minute {per_min:?}\n{lines}"
            );
            assert_eq!(d.dead, 0, "不判死：{d:?}\n{lines}");
            assert!(per_min.iter().all(|&n| n <= 9), "每分钟换路由有界：{per_min:?}\n{lines}");
            if !typ {
                assert!(sus <= 10, "每轮最多一次可疑：{sus}\n{lines}");
                assert!(builds.iter().all(|&b| b <= 3), "每轮建 Relay 的次数有界：{builds:?}\n{lines}");
            }
        }
    })
    .await
    .unwrap();
}

/// 在途上限按送达量调整的代价（快链路上空闲以后的第一阵）：两边上行 10 Mbps，会话空闲 10 秒（W 回到下限 16 KiB）以后一口气写 256 KiB，返回
/// 送到对方用了多久（3 次）。W 小于 64 KiB 时对方收满一窗不立即回确认、等 100ms，头几窗慢一点。`relay`：两边之间的
/// UDP 不通，会话一直在 Relay 上（经 Hub 单向 50ms，RTT 约 100ms 多）；否则在直连上（RTT 约 60ms）。
async fn burst_after_idle(relay: bool) -> Vec<Duration> {
    let w = acc_world([Some(uplink(10_000)), Some(uplink(10_000))], |_, _, _, _| {});
    let typed = counting_sink(&w.b);
    let _idle = if relay {
        w.net.set_path(w.vh[0], ip("203.0.113.2"), Some(LinkCfg::blackholed()));
        w.net.set_path(w.vh[1], ip("203.0.113.1"), Some(LinkCfg::blackholed()));
        let mut ch = w.a.dial("b", "echo", b"").await.expect("dial echo");
        ch.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        ch.read_exact(&mut buf).await.unwrap();
        assert_eq!(state(&w.a).0, Some(RouteKind::Relay));
        ch
    } else {
        idle_session(&w).await
    };
    let mut ch = w.a.dial("b", "tsink", b"").await.expect("dial tsink");
    let mut took = Vec::new();
    for i in 0..3u32 {
        sleep(secs(10)).await;
        let base = typed.load(Ordering::Relaxed);
        ch.write_all(&pattern(256 * 1024, i)).await.unwrap();
        took.push(time_until(secs(30), || typed.load(Ordering::Relaxed) >= base + 256 * 1024).await.expect("delivered"));
    }
    if relay {
        assert_eq!(state(&w.a).0, Some(RouteKind::Relay), "一直在 Relay 上");
    }
    took
}

#[tokio::test(start_paused = true)]
async fn access_burst_after_idle() {
    timeout(secs(600), async {
        for relay in [false, true] {
            let took = burst_after_idle(relay).await;
            eprintln!("burst 256 KiB after 10s idle on 10 Mbps, relay={relay}: {took:?}");
            // 链路本身送 256 KiB 约 0.21 秒；W 从 16 KiB 涨上去多花的：直连不超过约 1 秒（事先估的代价），Relay 的 RTT
            // 长一倍、多给 1 秒
            let limit = if relay { ms(2500) } else { ms(1500) };
            assert!(took.iter().all(|t| *t <= limit), "relay={relay}: {took:?}");
        }
    })
    .await
    .unwrap();
}

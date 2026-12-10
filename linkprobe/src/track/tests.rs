use super::*;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

fn sink() -> Out {
    Out(Arc::new(Mutex::new(Box::new(std::io::sink()))))
}

#[derive(Clone, Default)]
struct Mem(Arc<Mutex<Vec<u8>>>);
impl Write for Mem {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
fn mem_out() -> (Out, Mem) {
    let m = Mem::default();
    (Out(Arc::new(Mutex::new(Box::new(m.clone())))), m)
}
fn rows(m: &Mem) -> Vec<Value> {
    String::from_utf8(m.0.lock().unwrap().clone()).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
}

static NEXT_ID: AtomicU64 = AtomicU64::new(10);

fn rt_id(id: u64, kind: RouteKind, send: bool) -> RouteSnapshot {
    RouteSnapshot { id, kind, live: true, send, suspect: false, srtt: None, rtt_idle: None, peer_addr: None }
}

fn rt(kind: RouteKind, send: bool) -> RouteSnapshot {
    let id = if kind == RouteKind::Quic && send { 2 } else { NEXT_ID.fetch_add(1, Ordering::Relaxed) };
    rt_id(id, kind, send)
}

/// 一个走直连的会话：`silent` 次静默可疑的切换（不算 `dead` 的），另挂着 `relays` 条 Relay。
fn snap(silent: u64, relays: usize) -> SessSnapshot {
    let mut routes = vec![rt(RouteKind::Quic, true)];
    routes.extend((0..relays).map(|_| rt(RouteKind::Relay, false)));
    SessSnapshot {
        id: SessId([7; 16]),
        role: Role::Initiator,
        peer: "lp-b".into(),
        send_route: Some(RouteKind::Quic),
        routes,
        switches: SwitchCounts { silent, ..SwitchCounts::default() },
        rewritten: 0,
        delivered: 0,
    }
}

/// 直连换直连（比如 IPv4 换 IPv6，种类没变）、同一个 100ms 里来回换两次，都要写 `route` 事件，并带上原因。
#[test]
fn route_event_on_same_kind_switch_and_includes_causes() {
    let t0 = Instant::now();
    let (out, mem) = mem_out();
    let mut tr = Tracker::new("lp-a", t0);
    let mk = |send_route: Option<RouteKind>, routes: Vec<RouteSnapshot>, switches: SwitchCounts| SessSnapshot {
        id: SessId([9; 16]),
        role: Role::Initiator,
        peer: "lp-b".into(),
        send_route,
        routes,
        switches,
        rewritten: 0,
        delivered: 0,
    };
    // 1) 刚建好：走 Relay(id=1)，只写 session，不写 route
    tr.sample(
        vec![mk(Some(RouteKind::Relay), vec![rt_id(1, RouteKind::Relay, true)], SwitchCounts { dead: 1, ..Default::default() })],
        t0,
        &out,
    );
    // 2) 换上直连 Quic(id=2)，原因 better
    tr.sample(
        vec![mk(
            Some(RouteKind::Quic),
            vec![rt_id(1, RouteKind::Relay, false), rt_id(2, RouteKind::Quic, true)],
            SwitchCounts { dead: 1, better: 1, ..Default::default() },
        )],
        t0 + Duration::from_millis(100),
        &out,
    );
    // 3) 从一条直连 Quic(id=2) 换到另一条直连 Quic(id=3)，原因 better（种类仍是 quic）
    tr.sample(
        vec![mk(Some(RouteKind::Quic), vec![rt_id(3, RouteKind::Quic, true)], SwitchCounts { dead: 1, better: 2, ..Default::default() })],
        t0 + Duration::from_millis(200),
        &out,
    );
    // 4) 同一个 100ms 里先静默切到 Relay 再切回新直连（silent +1、better +1）
    tr.sample(
        vec![mk(
            Some(RouteKind::Quic),
            vec![rt_id(5, RouteKind::Quic, true)],
            SwitchCounts { dead: 1, silent: 1, better: 3, ..Default::default() },
        )],
        t0 + Duration::from_millis(300),
        &out,
    );
    // 5) 直连死了、暂时没有活路由（send_route 变 None，switches 还没加）
    tr.sample(
        vec![mk(None, vec![], SwitchCounts { dead: 1, silent: 1, better: 3, ..Default::default() })],
        t0 + Duration::from_millis(400),
        &out,
    );

    let r: Vec<Value> = rows(&mem).into_iter().filter(|v| v["ev"] == "route").collect();
    assert_eq!(r.len(), 4, "四次路由变化都要有 route 事件：{r:?}");
    assert_eq!((r[0]["from"].as_str(), r[0]["to"].as_str(), r[0]["why"].as_str()), (Some("relay"), Some("quic"), Some("better")));
    assert_eq!(r[0]["switches"], json!({ "better": 1 }));
    assert_eq!((r[1]["from"].as_str(), r[1]["to"].as_str(), r[1]["why"].as_str()), (Some("quic"), Some("quic"), Some("better")));
    assert_eq!((r[1]["from_id"].as_u64(), r[1]["to_id"].as_u64()), (Some(2), Some(3)));
    assert_eq!((r[2]["from"].as_str(), r[2]["to"].as_str(), r[2]["why"].as_str()), (Some("quic"), Some("quic"), Some("multiple")));
    assert_eq!(r[2]["switches"], json!({ "silent": 1, "better": 1 }));
    assert_eq!((r[3]["from"].as_str(), r[3]["to"].is_null(), r[3]["why"].as_str()), (Some("quic"), true, Some("none")));
    assert_eq!(r[3]["switches"], json!({}));
}

/// 同一个 100ms 里旧 Relay 摘掉、新 Relay 挂上，Relay 条数还是 1，按路由 id 仍要数出新加了 1 条。
#[test]
fn relay_replaced_within_one_sample_is_counted() {
    let t0 = Instant::now();
    let (mut tr, out) = (Tracker::new("lp-a", t0), sink());
    let mk = |relay_id: u64| SessSnapshot {
        id: SessId([8; 16]),
        role: Role::Initiator,
        peer: "lp-b".into(),
        send_route: Some(RouteKind::Relay),
        routes: vec![rt_id(relay_id, RouteKind::Relay, true)],
        switches: SwitchCounts { dead: 1, ..Default::default() },
        rewritten: 0,
        delivered: 0,
    };
    // 建会话时的第一条 Relay(id=1) 不算进 relay_added
    tr.sample(vec![mk(1)], t0, &out);
    assert_eq!(tr.summary()[0]["relay_added"], 0);
    // 下一次快照里 id=1 已经摘掉、换成了新挂上的 id=2（条数 1 -> 1）；再下一次快照还是同一条 id=2，不能重复数
    tr.sample(vec![mk(2)], t0 + Duration::from_millis(100), &out);
    tr.sample(vec![mk(2)], t0 + Duration::from_millis(200), &out);
    let s = tr.summary();
    assert_eq!(s[0]["relay_added"], 1, "同一个 100ms 里旧摘新挂要数 1 条且后续快照不重数：{}", s[0]);
    assert_eq!(s[0]["relay_added_max_60s"], 1, "{}", s[0]);
}

/// 不是因为路由死了的切换按「任意 60 秒」取最大值（和 `pa-link` 换路预算「最近 60 秒」一样的滑动窗口）。反例：12 次挤在
/// 54.9–64.8 秒、跨过进程起来的第一个整分钟，按整分钟分格是 [6, 6]、最大值 6，验收门槛「≤ 6」会误报通过；滑动窗口是 12。
#[test]
fn nondead_max_60s_across_minute_boundary() {
    let t0 = Instant::now();
    let (mut tr, out) = (Tracker::new("lp-a", t0), sink());
    tr.sample(vec![snap(0, 0)], t0 + Duration::from_secs(50), &out);
    for i in 1..=12u64 {
        tr.sample(vec![snap(i, 0)], t0 + Duration::from_millis(54_000 + i * 900), &out);
    }
    let s = tr.summary();
    assert_eq!(s[0]["nondead_max_60s"], 12, "10 秒里 12 次：{}", s[0]);
    assert_eq!(s[0]["nondead_per_min"], json!([6, 6]), "按分钟分格的留着当参考：{}", s[0]);
}

/// 新出现的 Relay 也按「任意 60 秒」取最大值。反例：55–63 秒新建了 4 条，按整分钟分格是 [2, 2]、
/// 最大值 2，「≤ 2」会误报通过；滑动窗口是 4。
#[test]
fn relay_added_max_60s_across_minute_boundary() {
    let t0 = Instant::now();
    let (mut tr, out) = (Tracker::new("lp-a", t0), sink());
    tr.sample(vec![snap(0, 0)], t0 + Duration::from_secs(50), &out);
    for (ms, relays) in [(55_000, 1), (56_000, 0), (57_000, 1), (58_000, 0), (61_000, 1), (62_000, 0), (63_000, 1)] {
        tr.sample(vec![snap(0, relays)], t0 + Duration::from_millis(ms), &out);
    }
    let s = tr.summary();
    assert_eq!(s[0]["relay_added"], 4);
    assert_eq!(s[0]["relay_added_max_60s"], 4, "8 秒里新建 4 条：{}", s[0]);
    assert_eq!(s[0]["relay_added_per_min"], json!([2, 2]), "按分钟分格的留着当参考：{}", s[0]);
}

/// 窗口的边界和 `pa-link` 的 `budget.rs` 一样：相隔不到 60 秒的算在同一个窗口里，正好 60 秒的不算。
#[test]
fn max_60s_window_edge() {
    for (gap_ms, want) in [(59_900u64, 2u64), (60_000, 1)] {
        let t0 = Instant::now();
        let (mut tr, out) = (Tracker::new("lp-a", t0), sink());
        tr.sample(vec![snap(0, 0)], t0, &out);
        tr.sample(vec![snap(1, 0)], t0 + Duration::from_secs(1), &out);
        tr.sample(vec![snap(2, 0)], t0 + Duration::from_millis(1_000 + gap_ms), &out);
        assert_eq!(tr.summary()[0]["nondead_max_60s"], want, "两次相隔 {gap_ms} 毫秒");
    }
}

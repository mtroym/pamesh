use super::*;
use pa_link::V6Flags;

#[test]
fn rate_syntax() {
    for (s, n) in [("10", 10), ("50/s", 50), (" 7 /s ", 7), ("1", 1), ("200", 200)] {
        assert_eq!(parse_per_sec(s), Ok(n), "{s:?}");
    }
    for s in ["", "0", "-1", "201", "1.5", "10/m", "/s", "abc"] {
        assert!(parse_per_sec(s).is_err(), "{s:?}");
    }
}

#[test]
fn size_rules() {
    for ok in [20, 24, 100, 548] {
        assert_eq!(check_size(ok), Ok(()), "{ok}");
    }
    for bad in [0, 19, 21, 23, 25, 101, 549, 552, 1500] {
        assert!(check_size(bad).is_err(), "{bad}");
    }
}

/// 时长、判丢窗口的边界：时长 1 秒到 [`MAX_DURATION`]，窗口 1 毫秒到 [`MAX_TIMEOUT`]，两头都含。
#[test]
fn time_rules() {
    let s = Duration::from_secs;
    let ms = Duration::from_millis;
    assert_eq!(check_times(ms(1), ms(1)), Ok(()));
    assert_eq!(check_times(MAX_DURATION, MAX_TIMEOUT), Ok(()));
    assert_eq!(check_times(s(20), DEFAULT_TIMEOUT), Ok(()));
    for d in [Duration::ZERO, MAX_DURATION + ms(1), s(86_400 * 365 * 31), Duration::MAX] {
        assert!(check_times(d, DEFAULT_TIMEOUT).unwrap_err().contains("--duration"), "{d:?}");
    }
    for t in [Duration::ZERO, Duration::from_micros(999), MAX_TIMEOUT + ms(1), Duration::MAX] {
        assert!(check_times(s(20), t).unwrap_err().contains("--timeout"), "{t:?}");
    }
}

/// 请求恰好是要的字节数，而且 `pa-link` 自己的解析（pa-hub 的 `parse_request` 同样只查边界和 FINGERPRINT）认得。
#[test]
fn request_has_exact_size_and_parses() {
    let txid: TxId = [7; 12];
    for size in [20, 24, 28, 100, 548] {
        let r = request(&txid, size);
        assert_eq!(r.len(), size);
        assert_eq!(stun::parse_binding_request(&r), Ok(txid), "size={size}");
    }
    assert_eq!(request(&txid, 20), stun::binding_request(&txid).to_vec(), "20 字节就是 pa-link 发的那个请求");
}

/// 往返时间表的预分配有上限，不随轮数涨（按 `rate × duration` 预分配，`--duration 31y` 一次要几十 GB，直接 SIGABRT）。
#[test]
fn rtt_table_prealloc_is_bounded() {
    let a: SocketAddr = "192.0.2.1:3478".parse().unwrap();
    for rounds in [1, 100, PREALLOC, u32::MAX] {
        let cap = Srv::new(a, rounds).rtts.capacity();
        assert!(cap >= rounds.min(PREALLOC) as usize && cap <= PREALLOC as usize, "rounds={rounds} cap={cap}");
    }
}

#[test]
fn ipv4_goes_out_as_mapped() {
    let v4: SocketAddr = "192.0.2.1:3478".parse().unwrap();
    assert_eq!(target(v4), "[::ffff:192.0.2.1]:3478".parse().unwrap());
    assert_eq!(canonical(target(v4)), v4);
    let v6: SocketAddr = "[2001:db8::1]:3478".parse().unwrap();
    assert_eq!(target(v6), v6);
}

fn ifa(name: &str, ip: &str, up: bool, flags: V6Flags) -> IfAddr {
    let ip: IpAddr = ip.parse().unwrap();
    IfAddr {
        ifname: name.to_owned(),
        index: 1,
        ip,
        prefix_len: 64,
        up,
        running: up,
        loopback: false,
        point_to_point: false,
        v6: ip.is_ipv6().then_some(flags),
    }
}

/// 「本机有没有可用的 IPv6」：全局单播（稳定的、临时的都行）、网卡开着、没弃用、DAD 没挂；回环、链路本地、ULA、IPv4 都不算；
/// 绑了网卡的话只看那块网卡。
#[test]
fn global_v6_detection() {
    let d = V6Flags::default();
    let g = |name: &str, ip: &str, f: V6Flags| ifa(name, ip, true, f);
    assert!(has_global_v6(&[g("en0", "2400:3200::1", d)], None));
    assert!(has_global_v6(&[g("en0", "2400:3200::1", V6Flags { temporary: true, ..d })], None), "只有临时的全局地址也算");
    // 不算的
    for ip in ["::1", "fe80::1", "fd00::1", "192.0.2.1", "::ffff:192.0.2.1", "2001:0:1::1"] {
        assert!(!has_global_v6(&[g("en0", ip, d)], None), "{ip}");
    }
    assert!(!has_global_v6(&[ifa("en0", "2400:3200::1", false, d)], None), "网卡没开");
    assert!(!has_global_v6(&[g("en0", "2400:3200::1", V6Flags { deprecated: true, ..d })], None), "弃用了");
    assert!(!has_global_v6(&[g("en0", "2400:3200::1", V6Flags { tentative: true, ..d })], None), "DAD 还没做完");
    assert!(!has_global_v6(&[g("en0", "2400:3200::1", V6Flags { duplicated: true, ..d })], None), "DAD 失败");
    assert!(!has_global_v6(&[], None));
    // 绑了网卡：只认那块网卡上的
    let two = [g("en0", "192.0.2.7", d), g("en1", "2400:3200::1", d)];
    assert!(has_global_v6(&two, None) && has_global_v6(&two, Some("en1")));
    assert!(!has_global_v6(&two, Some("en0")), "绑在没有 IPv6 的网卡上，别的网卡的 IPv6 用不了");
}

fn reply(txid: &TxId, mapped: &str) -> Vec<u8> {
    stun::binding_success(txid, mapped.parse().unwrap(), None, true)
}

fn new_book(servers: &[&str], timeout: Duration) -> Book {
    Book { srv: servers.iter().map(|s| Srv::new(s.parse().unwrap(), 4)).collect(), pending: HashMap::new(), timeout, stray: 0 }
}

/// 记一个第 `si` 个服务器在 `at` 时刻发出的请求。
fn sent(book: &mut Book, si: usize, at: Instant, id: u8) -> TxId {
    let txid: TxId = [id; 12];
    let seq = book.srv[si].rtts.len();
    book.srv[si].rtts.push(None);
    book.srv[si].sent += 1;
    book.srv[si].tick_sent += 1;
    book.pending.insert(txid, (si, seq, at));
    txid
}

/// 账：回应按事务 ID、来源对上；来源不对、事务 ID 不认识、重复的都算 stray；srflx 变了记下来；错误响应算丢。
#[test]
fn book_matches_replies_and_tracks_srflx() {
    let mut book = new_book(&["192.0.2.1:3478", "[2001:db8::1]:3478"], Duration::from_secs(2));
    let b: SocketAddr = "[2001:db8::1]:3478".parse().unwrap();
    let t0 = Instant::now();
    let ms = Duration::from_millis;
    let (t1, t2, t3, t4) = (
        sent(&mut book, 0, t0, 1),
        sent(&mut book, 0, t0 + ms(100), 2),
        sent(&mut book, 0, t0 + ms(200), 3),
        sent(&mut book, 0, t0 + ms(300), 4),
    );
    let _tb = sent(&mut book, 1, t0, 9);
    // IPv4-mapped 的来源要还原了再比
    let mapped_a: SocketAddr = "[::ffff:192.0.2.1]:3478".parse().unwrap();
    book.on_packet(mapped_a, &reply(&t1, "203.0.113.5:1000"), t0 + ms(12));
    book.on_packet(mapped_a, &reply(&t2, "203.0.113.5:1000"), t0 + ms(130));
    // 同一个服务器后来报的端口变了
    book.on_packet(mapped_a, &reply(&t3, "203.0.113.5:2000"), t0 + ms(215));
    // 重复的回应（第一次已经算过）、事务 ID 不认识的、来源不是这个服务器的、不是 STUN 的：stray
    book.on_packet(mapped_a, &reply(&t3, "203.0.113.5:2000"), t0 + ms(216));
    book.on_packet(mapped_a, &reply(&[0xee; 12], "203.0.113.5:2000"), t0 + ms(217));
    book.on_packet(b, &reply(&t4, "203.0.113.5:3000"), t0 + ms(318));
    book.on_packet(mapped_a, b"not stun", t0 + ms(319));
    assert_eq!(book.stray, 4);
    let s = &book.srv[0];
    assert_eq!((s.sent, s.recv, s.rtts.clone()), (4, 3, vec![Some(12.0), Some(30.0), Some(15.0), None]));
    let j = s.json();
    assert_eq!((j["lost"].as_u64(), j["loss_pct"].as_f64(), j["late"].as_u64()), (Some(1), Some(25.0), Some(0)));
    // 抖动：12→30→15，两个相邻差 18 和 15，平均 16.5；第 4 个没回，不算
    assert_eq!(j["jitter_ms"].as_f64(), Some(16.5));
    assert_eq!(j["srflx"], json!(["203.0.113.5:1000", "203.0.113.5:2000"]));
    assert_eq!(
        (j["srflx_ip_changed"].as_bool(), j["srflx_port_changed"].as_bool(), j["srflx_changes"].as_u64()),
        (Some(false), Some(true), Some(1))
    );
    assert!(!book.pending.contains_key(&t1) && book.pending.contains_key(&t4), "没算数的回应不能把请求从等待表里拿掉");
    // 错误响应：算丢，记 err_resp，也把请求拿出等待表
    let err = stun::encode(stun::BINDING_ERROR, &[9; 12], &[(attr::ERROR_CODE, &[0, 0, 4, 20, b'x', b'x', b'x', b'x'])], false);
    book.on_packet(b, &err, t0 + ms(400));
    let sb = &book.srv[1];
    assert_eq!((sb.sent, sb.recv, sb.err_resp, sb.loss_pct()), (1, 0, 1, Some(100.0)));
    assert!(book.pending.len() == 1, "只剩第一个服务器的第 4 个");
}

/// 判丢窗口对每个请求一个样：窗口之内回来的算收到，窗口之外的算丢、记 `late`、不进往返时间和 srflx，不管它是第几个发的。
#[test]
fn late_replies_are_lost_by_one_rule() {
    let a: SocketAddr = "192.0.2.1:3478".parse().unwrap();
    let mut book = new_book(&["192.0.2.1:3478"], Duration::from_secs(1));
    let t0 = Instant::now();
    let ms = Duration::from_millis;
    // 窗口 1 秒：恰好 1 秒回来的算收到，1 秒零 1 毫秒的算晚
    let on_time = sent(&mut book, 0, t0, 1);
    let late = sent(&mut book, 0, t0 + ms(100), 2);
    let late_too = sent(&mut book, 0, t0 + ms(5_000), 3);
    book.on_packet(a, &reply(&on_time, "203.0.113.5:1000"), t0 + ms(1_000));
    book.on_packet(a, &reply(&late, "203.0.113.5:2000"), t0 + ms(1_101));
    book.on_packet(a, &reply(&late_too, "203.0.113.5:3000"), t0 + ms(6_001));
    let s = &book.srv[0];
    assert_eq!((s.sent, s.recv, s.late, s.rtts.clone()), (3, 1, 2, vec![Some(1000.0), None, None]));
    assert_eq!(s.srflx, vec!["203.0.113.5:1000".parse::<SocketAddr>().unwrap()], "晚到的回应不进 srflx");
    assert_eq!(s.json()["loss_pct"].as_f64(), Some(66.7));
    assert_eq!(book.stray, 0, "晚到的不是 stray，是 late");
    // 晚到的也只算一次；再来一个同样的回应才是 stray
    book.on_packet(a, &reply(&late, "203.0.113.5:2000"), t0 + ms(1_200));
    assert_eq!((book.srv[0].late, book.stray), (2, 1));
}

/// 账里的请求窗口过了 [`KEEP`] 倍以后拿掉：再晚到的回应当 `stray`，账不会一直涨。
#[test]
fn expired_requests_are_dropped_from_the_book() {
    let a: SocketAddr = "192.0.2.1:3478".parse().unwrap();
    let mut book = new_book(&["192.0.2.1:3478"], Duration::from_secs(1));
    let t0 = Instant::now();
    let s = Duration::from_secs;
    let old = sent(&mut book, 0, t0, 1);
    let newer = sent(&mut book, 0, t0 + s(4), 2);
    book.gc(t0 + s(5));
    assert!(book.pending.contains_key(&old) && book.pending.contains_key(&newer), "5 个窗口之内的留着");
    book.gc(t0 + s(5) + Duration::from_millis(1));
    assert!(!book.pending.contains_key(&old) && book.pending.contains_key(&newer));
    book.on_packet(a, &reply(&old, "203.0.113.5:1000"), t0 + s(6));
    assert_eq!((book.srv[0].late, book.srv[0].recv, book.stray), (0, 0, 1));
}

/// 每秒 tick 的丢包率只算窗口已经过完（或者已经回了）的请求，还在窗口内的单列 `in_flight`、不算丢；
/// 跳过的服务器不进 tick。
#[test]
fn tick_loss_ignores_in_flight() {
    let a: SocketAddr = "192.0.2.1:3478".parse().unwrap();
    let mut book = new_book(&["192.0.2.1:3478", "[2001:db8::1]:3478"], Duration::from_secs(1));
    book.srv[1].skipped = Some(NO_IPV6);
    let t0 = Instant::now();
    let ms = Duration::from_millis;
    let answered = sent(&mut book, 0, t0, 1);
    let _expired = sent(&mut book, 0, t0 + ms(100), 2);
    let _flying1 = sent(&mut book, 0, t0 + ms(700), 3);
    let _flying2 = sent(&mut book, 0, t0 + ms(900), 4);
    book.on_packet(a, &reply(&answered, "203.0.113.5:1000"), t0 + ms(20));
    // t0+1.5s：第 2 个已经过了窗口（算丢），后两个还在窗口里
    let t = book.tick(t0 + ms(1_500), 1.5);
    let v = t["servers"].as_array().unwrap();
    assert_eq!(v.len(), 1, "跳过的不进 tick");
    let x = &v[0];
    assert_eq!((x["sent"].as_u64(), x["recv"].as_u64(), x["in_flight"].as_u64()), (Some(4), Some(1), Some(2)));
    assert_eq!(x["loss_pct"].as_f64(), Some(50.0), "已有结果的 2 个里丢了 1 个，不是 4 个里丢 3 个：{x}");
    // 全都还在窗口里：没有结果可算，是 null 不是 100
    let mut b2 = new_book(&["192.0.2.1:3478"], Duration::from_secs(1));
    let _ = sent(&mut b2, 0, t0, 1);
    let x = b2.tick(t0 + ms(500), 0.5);
    assert!(x["servers"][0]["loss_pct"].is_null(), "{x}");
    assert_eq!(x["servers"][0]["in_flight"].as_u64(), Some(1));
    // tick 以后窗口早过了的请求被 gc 掉（5 个窗口）
    let mut b3 = new_book(&["192.0.2.1:3478"], Duration::from_secs(1));
    let _ = sent(&mut b3, 0, t0, 1);
    b3.tick(t0 + Duration::from_secs(6), 6.0);
    assert!(b3.pending.is_empty());
}

#[test]
fn table_flags_the_problems() {
    let s = json!({
        "udp": "[::]:5000", "rate": 50, "rounds": 100, "rounds_done": 100, "size": 20, "run_s": 4.0, "timeout_s": 2.0,
        "rate_over_pa_hub_limit": true, "end": "duration", "stray": 2,
        "servers": [
            {"server": "192.0.2.1:3478", "sent": 100, "recv": 77, "late": 4, "loss_pct": 23.0, "rtt_ms": {"p50": 12.0, "p90": 14.0, "p99": 30.0, "max": 31.0},
             "jitter_ms": 1.5, "srflx": ["203.0.113.5:1000", "203.0.113.5:1001"], "srflx_ip_changed": false, "srflx_port_changed": true,
             "srflx_changes": 3, "send_err": 0, "err_resp": 0},
            {"server": "[2001:db8::1]:3478", "sent": 100, "recv": 0, "late": 0, "loss_pct": 100.0, "rtt_ms": null, "jitter_ms": null, "srflx": [],
             "srflx_ip_changed": false, "srflx_port_changed": false, "srflx_changes": 0, "send_err": 100, "send_err_last": "Network is unreachable", "err_resp": 0},
            {"server": "[2001:db8::2]:3478", "skipped": "no_ipv6", "sent": 0, "recv": 0, "late": 0, "loss_pct": null, "rtt_ms": null, "jitter_ms": null,
             "srflx": [], "srflx_ip_changed": false, "srflx_port_changed": false, "srflx_changes": 0, "send_err": 0, "err_resp": 0},
        ],
    });
    let t = render(&s);
    assert!(t.contains("192.0.2.1:3478") && t.contains("23.0") && t.contains("203.0.113.5:1000, 203.0.113.5:1001"), "{t}");
    assert!(t.contains("一个回应都没收到"), "{t}");
    assert!(t.contains("发送失败 100 次") && t.contains("Network is unreachable"), "{t}");
    assert!(t.contains("端口变了"), "{t}");
    assert!(t.contains("超过 pa-hub 的 STUN 按来源的限速"), "{t}");
    assert!(t.contains("不是我们在等的包"), "{t}");
    assert!(t.contains("4 个回应比 2.0 秒的判丢窗口（--timeout）晚到"), "{t}");
    assert!(t.contains("[2001:db8::2]:3478") && t.contains("跳过：无 IPv6") && t.contains("不算丢包，不影响结论"), "{t}");
    assert_eq!(t.matches("一个回应都没收到").count(), 1, "跳过的服务器不该再报「一个回应都没收到」：{t}");
    // 一切正常时没有「注意」
    let ok = json!({
        "udp": "[::]:5000", "rate": 10, "rounds": 10, "rounds_done": 10, "size": 20, "run_s": 1.0, "timeout_s": 2.0,
        "rate_over_pa_hub_limit": false, "end": "duration", "stray": 0,
        "servers": [{"server": "192.0.2.1:3478", "sent": 10, "recv": 10, "late": 0, "loss_pct": 0.0, "rtt_ms": {"p50": 1.0, "p90": 1.0, "p99": 1.0, "max": 1.0},
             "jitter_ms": 0.0, "srflx": ["203.0.113.5:1000"], "srflx_ip_changed": false, "srflx_port_changed": false, "srflx_changes": 0,
             "send_err": 0, "err_resp": 0}],
    });
    assert!(!render(&ok).contains("注意"), "{}", render(&ok));
}

/// `rate <= 20` 时如果有路上丢包，表格注脚也要提示共享出口（企业 NAT / IPv6 `/64`）或同机并发跑别的 Link / STUN
/// 同样会触发 STUN 限速并表现成丢包。
#[test]
fn table_notes_stun_rate_limit_hint_when_loss_under_20() {
    let s = json!({
        "udp": "[::]:5000", "rate": 10, "rounds": 100, "rounds_done": 100, "size": 20, "run_s": 10.0, "timeout_s": 2.0,
        "rate_over_pa_hub_limit": false, "end": "duration", "stray": 0,
        "servers": [{"server": "203.0.113.186:3478", "sent": 100, "recv": 80, "late": 0, "loss_pct": 20.0,
             "rtt_ms": {"p50": 50.0, "p90": 60.0, "p99": 70.0, "max": 75.0},
             "jitter_ms": 2.0, "srflx": ["203.0.113.5:1000"], "srflx_ip_changed": false, "srflx_port_changed": false,
             "srflx_changes": 0, "send_err": 0, "err_resp": 0}],
    });
    let t = render(&s);
    assert!(t.contains("注意：") && t.contains("限速") && t.contains("/64"), "rate<=20 有丢包时应提示共享出口/并发限速：{t}");
    // 全是本地 sendto 失败（包根本没发上路）：不该误报远端 STUN 限速
    let local_fail = json!({
        "udp": "[::]:5000", "rate": 10, "rounds": 10, "rounds_done": 10, "size": 20, "run_s": 1.0, "timeout_s": 2.0,
        "rate_over_pa_hub_limit": false, "end": "duration", "stray": 0,
        "servers": [{"server": "203.0.113.186:3478", "sent": 10, "recv": 0, "late": 0, "loss_pct": 100.0,
             "rtt_ms": null, "jitter_ms": null, "srflx": [], "srflx_ip_changed": false, "srflx_port_changed": false,
             "srflx_changes": 0, "send_err": 10, "send_err_last": "Network is unreachable", "err_resp": 0}],
    });
    assert!(!render(&local_fail).contains("限速"), "包没发出去时不该提示 STUN 限速：{}", render(&local_fail));
}

/// 走真实的 `handle_recv` 分支交替输入失败与成功，确认 `Ok` 会在函数内部清零 `recv_errs`
/// （删掉 `*recv_errs = 0` 会挂），`ConnectionReset`（Windows 上 ICMP 不可达）不累计，连续 101 次本地读错才中止。
#[test]
fn recv_err_counter_resets_on_ok_and_ignores_icmp_reset() {
    let srv: SocketAddr = "192.0.2.1:3478".parse().unwrap();
    let mut book = Book { srv: vec![Srv::new(srv, 1)], pending: HashMap::new(), timeout: DEFAULT_TIMEOUT, stray: 0 };
    let now = Instant::now();
    let buf = [0u8; 20];
    let mut errs = 0u32;
    for _ in 0..80 {
        handle_recv(Err(std::io::Error::other("transient")), &buf, now, &mut book, &mut errs).unwrap();
    }
    // 收到一次包（哪怕是 stray）必须在 handle_recv 内部把计数清零；否则下一轮第 21 次（累计 101 次）就会返回 Err
    handle_recv(Ok((buf.len(), srv)), &buf, now, &mut book, &mut errs).unwrap();
    for _ in 0..80 {
        handle_recv(Err(std::io::Error::other("transient")), &buf, now, &mut book, &mut errs).unwrap();
    }

    // 单测一个不可达服务器 250 轮，全程没有收到任何 Ok，每次回 ICMP 不可达（ConnectionReset）：不该中止
    let mut icmp_errs = 0u32;
    for _ in 0..250 {
        handle_recv(Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset)), &buf, now, &mut book, &mut icmp_errs).unwrap();
    }
    assert_eq!(icmp_errs, 0);

    // 连续 101 次本地套接字错误：第 101 次中止
    let mut fatal = 0u32;
    for _ in 0..100 {
        handle_recv(Err(std::io::Error::other("ebadf")), &buf, now, &mut book, &mut fatal).unwrap();
    }
    assert!(handle_recv(Err(std::io::Error::other("ebadf")), &buf, now, &mut book, &mut fatal).is_err());
}

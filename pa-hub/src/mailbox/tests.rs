use super::*;
use pa_proto::bounded::b64_decode;

#[test]
fn ids() {
    assert!(is_hub_cid("mac-byte") && is_hub_cid("a.b_c:d@e-f") && !is_hub_cid("") && !is_hub_cid("a/b") && !is_hub_cid(&"x".repeat(65)));
    assert!(is_conv("sys/roster") && is_conv("n/mac/x") && !is_conv("has space") && !is_conv("中文"));
    assert!(is_conv(&"x".repeat(128)) && !is_conv(&"x".repeat(129)));
    assert!(is_mid("9f3c-_A") && !is_mid("a.b") && !is_mid(&"x".repeat(65)));
    assert_eq!((b64_decode("QQ==").as_deref(), b64_decode("").as_deref()), (Some(&b"A"[..]), Some(&b""[..])));
    assert!(b64_decode("QQ").is_none() && b64_decode("Q===").is_none() && b64_decode("QQ\n==").is_none());
}

#[test]
fn sys_first() {
    let mut out: Vec<String> = ["b", "sys/z", "a", "sys/a", "A"].iter().map(|k| k.to_string()).collect();
    sort_convs(&mut out);
    assert_eq!(out, ["sys/a", "sys/z", "A", "a", "b"]);
    // PAR2 `<net_id>/sys/roster` 同样归入系统会话（调 pa_proto::id::is_sys_conv）
    let net_sys = format!("{}/sys/roster", "ab".repeat(8));
    assert!(pa_proto::id::is_sys_conv(&net_sys));
    assert!(!pa_proto::id::is_sys_conv("notanet/sys/roster"));
}

#[test]
fn parse_frames() {
    let (m, _) = parse_in(br#"{"t":"ping","seq":5,"x":1}"#).unwrap();
    assert_eq!((exact(&m.t), m.seq), (Some("ping"), Some(5)));
    let h: ServerHello = parse_json_object(br#"{"t":"hello","cid":"a","hb_ms":10,"subs":{"c":null}}"#).unwrap();
    assert_eq!((exact(&h.cid), h.hb_ms), (Some("a"), Some(10)));
    assert_eq!(h.subs.unwrap().keep.get("c"), Some(&0));
    // 不是对象、类型不对、坏 base64、尾巴上有垃圾：都是格式错
    for bad in [&b"null"[..], br#"["ping",1]"#, b"3", br#"{"t":"ping","seq":"1"}"#, br#"{"t":"pub","body":"QQ"}"#, br#"{"t":"ping"} x"#] {
        assert!(parse_in(bad).is_err(), "{}", String::from_utf8_lossy(bad));
    }
    assert_eq!(parse_in(br#"{"t":"pub","body":"QQ=="}"#).unwrap().1, b"A");
    assert_eq!(parse_in(br#"{"t":"pub","body":null}"#).unwrap().1, b"");
    assert_eq!(parse_in(br#"{"t":"pub"}"#).unwrap().1, b"");
    // 带转义的 base64（`\/` 是合法的 JSON）照样解；body 不是字符串是格式错
    assert_eq!(parse_in(br#"{"t":"pub","body":"\/w=="}"#).unwrap().1, [0xff]);
    for bad in [&br#"{"t":"pub","body":1}"#[..], br#"{"t":"pub","body":["QQ=="]}"#, br#"{"t":"pub","body":"QQ==","body":"QQ=="}"#] {
        assert!(parse_in(bad).is_err(), "{}", String::from_utf8_lossy(bad));
    }
    assert!(parse_in(br#"{"t":"pub","body":"QQ"}"#).err().unwrap().contains("illegal base64"));
}

/// hello 的 subs 边解边收：留下的、游标、丢掉的个数和原来「整张表解成 map、排序、取前 64 个合法的」一样；
/// 类型不对照样整个 hello 解不开（1007）。
#[test]
fn subs_streaming_matches_map() {
    let subs = |j: &str| parse_json_object::<ServerHello>(format!(r#"{{"t":"hello","cid":"a","subs":{j}}}"#).as_bytes()).map(|h| h.subs);
    // 原来的做法：解成 map（重复的键后一个为准）、按名字排序、取前 64 个合法的
    let old = |pairs: &[(String, i64)]| {
        let m: BTreeMap<String, i64> = pairs.iter().cloned().collect();
        let keep: BTreeMap<String, i64> = m.iter().filter(|(k, _)| is_conv(k)).take(MAX_SUBS).map(|(k, v)| (k.clone(), *v)).collect();
        (keep.clone(), m.len() - keep.len())
    };
    let enc = |pairs: &[(String, i64)]| {
        let body: Vec<String> = pairs.iter().map(|(k, v)| format!("{}:{v}", serde_json::to_string(k).unwrap())).collect();
        format!("{{{}}}", body.join(","))
    };
    // 倒序来的 200 个合法 + 一些不合法（空格、129 字节、空串）：留名字最小的 64 个
    let mut pairs: Vec<(String, i64)> = (0..200).rev().map(|i| (format!("c{i:03}"), i)).collect();
    pairs.extend([("bad conv".into(), 1), ("x".repeat(129), 2), (String::new(), 3), ("中文".into(), 4)]);
    // 打乱一下：交错插进去
    pairs.swap(5, 150);
    pairs.swap(0, 199);
    let got = subs(&enc(&pairs)).unwrap().unwrap();
    let (keep, dropped) = old(&pairs);
    assert_eq!(got.keep, keep);
    assert_eq!(got.dropped, dropped);
    assert_eq!(got.keep.len(), MAX_SUBS);
    assert_eq!(got.keep.keys().next().map(String::as_str), Some("c000"));
    // 重复的键：后一个为准（收下的那些）
    let pairs: Vec<(String, i64)> = vec![("b".into(), 1), ("a".into(), 2), ("b".into(), 7)];
    let got = subs(&enc(&pairs)).unwrap().unwrap();
    assert_eq!(got.keep, old(&pairs).0);
    assert_eq!((got.keep["b"], got.dropped), (7, 0));
    // 值是 null 当 0、负数原样（serve 里再 max(0)）
    let got = subs(r#"{"c":null,"d":-5}"#).unwrap().unwrap();
    assert_eq!((got.keep["c"], got.keep["d"]), (0, -5));
    assert!(subs("null").unwrap().is_none());
    // 类型不对：解不开（不合法的键的值也要对）
    for bad in ["[]", r#"{"c":"1"}"#, r#"{"c":1.5}"#, r#"{"bad conv":"x"}"#, r#"{"c":18446744073709551615}"#, "1", r#""x""#] {
        assert!(subs(bad).is_err(), "subs={bad}");
    }
}

/// 最坏的 hello（88 KB 的 kind、1 万多个 subs 键）解完只剩截过的短字段和 64 个订阅；cid 超长算不合法，
/// kind 超长不会等于 probe，t 超长不等于 hello。
#[test]
fn hello_fields_are_bounded() {
    let keys: Vec<String> = (0..11_000).map(|i| format!(r#""s{i}":0"#)).collect();
    let big = format!(r#"{{"t":"hello","cid":"a","kind":"{}","subs":{{{}}}}}"#, "k".repeat(88_000), keys.join(","));
    // 解码期间（含结果）堆上最多多出来多少：64 个订阅（键 ≤ 128 字节）加几个短字段，原来整张表要 1 MB 左右
    let (h, hi) = crate::memtest::peak(|| parse_json_object::<ServerHello>(big.as_bytes()).unwrap());
    eprintln!("hello: {} 字节，解码峰值 {hi} 字节", big.len());
    assert!(hi < 32 << 10, "解一条 {} 字节的 hello 峰值 {hi} 字节", big.len());
    let kind = h.kind.unwrap();
    assert!(kind.cut && kind.s.len() == KIND_MAX && kind.s.capacity() <= 2 * KIND_MAX);
    let subs = h.subs.unwrap();
    assert_eq!((subs.keep.len(), subs.dropped), (MAX_SUBS, 11_000 - MAX_SUBS));
    let h: ServerHello =
        parse_json_object(format!(r#"{{"t":"hello","cid":"{}","kind":"probe{}"}}"#, "c".repeat(65), "x".repeat(20)).as_bytes()).unwrap();
    assert!(exact(&h.cid).is_none() && h.cid.as_ref().unwrap().s.len() == 64);
    assert_ne!(exact(&h.kind), Some("probe"));
    assert_eq!(h.kind.unwrap().s, trunc(&format!("probe{}", "x".repeat(20)), KIND_MAX));
    let h: ServerHello = parse_json_object(br#"{"t":"hello\u0000x","cid":"a","kind":"probe"}"#).unwrap();
    assert_ne!(exact(&h.t), Some("hello"));
    assert_eq!(exact(&h.kind), Some("probe"));
}

#[test]
fn msg_frame_order() {
    let x = Msg { conv: "c".into(), seq: 2, sender: "a".into(), cseq: 3, mid: "m".into(), ts: 9, body: b"A".to_vec() };
    assert_eq!(
        serde_json::to_string(&msg_frame(&x, Space::LegacyToken)).unwrap(),
        r#"{"t":"msg","conv":"c","seq":2,"from":"a","cseq":3,"mid":"m","ts":9,"body":"QQ=="}"#
    );
    let x = Msg { body: Vec::new(), ..x };
    assert!(serde_json::to_string(&msg_frame(&x, Space::LegacyToken)).unwrap().ends_with(r#""ts":9,"body":null}"#));
}

/// 信令队列正好 64 帧：第 65 帧起跳过、不计；同一个 cid 的两条连接拿到的是同一块内存。
/// 隔着真连接的测试钉不住 64（TCP 缓冲能吃下几十帧），这里直接数队列。
#[test]
fn sig_queue_holds_64_shared() {
    let mut r = Registry::default();
    let sp = Space::LegacyToken;
    let (a, mut ra) = SigConn::new("node", false, Vec::new());
    let (b, mut rb) = SigConn::new("node", false, Vec::new());
    r.sigs.entry((sp, "B".into())).or_default().extend([(1, a), (2, b)]);
    let s = link::Sig { rq: "s1".into(), to: "B".into(), body: vec![7u8; link::SIG_BODY] };
    let f: Utf8Bytes = sig_line(&s, "A", 1763520000000).unwrap().into();
    let ns: Vec<usize> = (0..70).map(|_| r.deliver(sp, "B", &f, None, None)).collect();
    assert!(ns[..SIG_QUEUE].iter().all(|&n| n == 2), "{ns:?}");
    assert!(ns[SIG_QUEUE..].iter().all(|&n| n == 0), "{ns:?}");
    assert_eq!(SIG_QUEUE, 64);
    // 合计额度按条算：两条连接各 64 帧，算 128 份（队列满了的第 65 帧起不占额度）
    let used = |r: &Registry| SIG_BYTES - r.sig_budget.0.available_permits();
    assert_eq!(used(&r), 2 * SIG_QUEUE * f.len());
    for rx in [&mut ra, &mut rb] {
        let mut got = 0;
        while let Ok(x) = rx.try_recv() {
            assert_eq!(x.frame.as_ptr(), f.as_ptr(), "队列里应是同一块内存，不是各自一份");
            got += 1;
        }
        assert_eq!(got, 64);
    }
    // 取出来、丢掉之后额度都还回来了
    assert_eq!(used(&r), 0);
    assert_eq!(r.deliver(sp, "nobody", &f, None, None), 0);
}

/// 所有信令队列合计最多 `SIG_BYTES`：用完以后哪条连接都放不进（它自己的队列空着也一样）、不计数；
/// 队列被读空、连接关掉（队列的接收端丢掉）以后额度还回来，又能放了。
#[test]
fn sig_budget_caps_all_queues() {
    assert_eq!(SIG_BYTES, 4 << 20);
    let mut r = Registry::default();
    let sp = Space::LegacyToken;
    let s = link::Sig { rq: "s1".into(), to: "x".into(), body: vec![7u8; link::SIG_BODY] };
    let f: Utf8Bytes = sig_line(&s, "A", 1763520000000).unwrap().into();
    let fits = SIG_BYTES / f.len();
    // 连接数要够把额度用完、还剩几条空队列
    let conns = fits / SIG_QUEUE + 3;
    let cid = |i: usize| format!("c{i}");
    let mut rxs: Vec<Option<mpsc::Receiver<SigItem>>> = (0..conns)
        .map(|i| {
            let (sc, rx) = SigConn::new("node", false, Vec::new());
            r.sigs.entry((sp, cid(i))).or_default().insert(1, sc);
            Some(rx)
        })
        .collect();
    let fill = |r: &Registry, i: usize| (0..SIG_QUEUE + 1).map(|_| r.deliver(sp, &cid(i), &f, None, None)).sum::<usize>();
    let queued = |rx: &mut mpsc::Receiver<SigItem>| std::iter::from_fn(|| rx.try_recv().ok()).count();
    let filled: Vec<usize> = (0..conns).map(|i| fill(&r, i)).collect();
    // 一共正好放进去额度够的那么多帧：前面的队列各 64 帧，有一条放了一半，后面的一帧也放不进
    assert_eq!(filled.iter().sum::<usize>(), fits, "{filled:?}");
    assert!(filled[conns - 1] == 0 && filled[conns - 2] == 0, "{filled:?}");
    assert!(r.sig_budget.0.available_permits() < f.len());
    assert_eq!(queued(rxs[conns - 1].as_mut().unwrap()), 0);

    // 读空第一条连接的队列：腾出来的 64 帧额度，空着的连接能放 64 帧（再多就是它自己的队列满了）
    assert_eq!(queued(rxs[0].as_mut().unwrap()), SIG_QUEUE);
    assert_eq!(fill(&r, conns - 1), SIG_QUEUE);
    assert_eq!(fill(&r, 0), 0, "额度又用完了");

    // 第二条连接关掉（接收端丢掉，队列里的 64 帧跟着丢）：额度还回来，第一条又能放 64 帧
    rxs[1] = None;
    assert_eq!(fill(&r, 1), 0, "关掉的连接不放");
    assert_eq!(fill(&r, 0), SIG_QUEUE);

    // 全部关掉：一个字节都不少地还回来
    rxs.clear();
    assert_eq!(r.sig_budget.0.available_permits(), SIG_BYTES);
}

/// 信令帧按实际长度存（不带编码时倍增出来的余量），内容就是投递给对方的那一行 `sig` 帧。
#[test]
fn sig_frame_exact_size() {
    let s = link::Sig { rq: "s1".into(), to: "B".into(), body: vec![7u8; link::SIG_BODY] };
    let line = sig_line(&s, "A", 1763520000000).unwrap();
    assert_eq!(line.capacity(), line.len());
    assert!(line.ends_with('\n') && !line[..line.len() - 1].contains('\n'));
    let want = json!({"t": "sig", "rq": "s1", "from": "A", "to": "B", "ts": 1763520000000i64, "body": crate::ws::b64_encode(&s.body)});
    // 和 `json!` 编出来的逐字节相同（键按字母序）
    assert_eq!(line, format!("{want}\n"));
    // 一帧最多约 5.6 KB（64 帧的队列约 360 KB）
    assert!(line.len() < 5700, "{}", line.len());
    // rq 要转义、比预留的长：照样是合法的一行、按实际长度存
    let s = link::Sig { rq: "\u{1}".repeat(64), ..s };
    let line = sig_line(&s, "A", i64::MIN).unwrap();
    assert_eq!(line.capacity(), line.len());
    assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["rq"], s.rq.as_str());
}

/// 写缓冲上限装得下最大的一帧下行，也不多留太多（一直发 ping 不读的连接最多占这么多）。
#[test]
fn write_limit_fits_biggest_frame() {
    let x = Msg {
        conv: "c".repeat(128),
        seq: i64::MAX,
        sender: "s".repeat(64),
        cseq: i64::MAX,
        mid: "m".repeat(64),
        ts: i64::MIN,
        body: vec![0xff; MAX_BODY],
    };
    let msg = serde_json::to_string(&msg_frame(&x, Space::LegacyToken)).unwrap().len() + 1;
    // 推送时预留的缓冲够装这一帧、也不多留太多
    let size = msg_frame(&x, Space::LegacyToken).size();
    assert!(msg <= size && size - msg <= 256, "{msg} {size}");
    // 帧头 10 字节，再留几个 pong / 关闭帧（各最多 127 字节）
    assert!(msg + 10 + 4 * 127 <= WRITE_LIMIT, "{msg}");
    assert!(WRITE_LIMIT - msg <= 12 << 10, "{msg}");
    // who：`--max-conns 64` 时最多 64 个在线 cid，kind 最多 16 字节、全是控制字符时转义成 96 字节
    let online: serde_json::Map<String, Value> =
        (0..64).map(|i| (format!("{i:064}"), json!({"kind": "\u{1}".repeat(KIND_MAX), "since": i64::MAX}))).collect();
    let who = json!({"t": "who", "rq": "r".repeat(64), "online": online}).to_string().len() + 1;
    assert!(who * 4 < WRITE_LIMIT, "{who}");
}

/// 推送一批按字节限得紧：网络差的客户端会让推送任务拿着这一批等好几秒。
#[test]
fn push_batch_is_small() {
    assert_eq!((BATCH_MSGS, BATCH_BYTES), (100, 64 << 10));
}

#[test]
fn trunc_secs() {
    assert_eq!(trunc("abcdef", 3), "abc");
    assert_eq!(trunc("ab", 3), "ab");
    assert_eq!(trunc("中文", 4), "中");
}

use super::*;

#[test]
fn ctrl_encoders_roundtrip() {
    let a = AttemptId([7; 8]);
    let pk = Zeroizing::new([9u8; 32]);
    let c = vec![(CandKind::Host, "192.168.1.5:50123".parse().unwrap()), (CandKind::Srflx, "[2001:db8::1]:50123".parse().unwrap())];
    assert_eq!(Ctrl::parse(&Ctrl::cand_json(a, &pk, &c, None)).unwrap(), Ctrl::Cand { a, pk: pk.clone(), c: c.clone(), why: None });
    for w in ["off", "none"] {
        assert_eq!(
            Ctrl::parse(&Ctrl::cand_json(a, &pk, &[], Some(w))).unwrap(),
            Ctrl::Cand { a, pk: pk.clone(), c: vec![], why: Some(w.into()) }
        );
    }
    let ok = Ctrl::route_ok_json(a, "[::ffff:192.168.1.5]:50123".parse().unwrap(), "prflx", 3);
    assert!(std::str::from_utf8(&ok).unwrap().contains(r#""addr":"192.168.1.5:50123""#));
    assert_eq!(Ctrl::parse(&ok).unwrap(), Ctrl::Route { a, ok: true });
    // `worse`：本端不再发，对端发来照样解析（解析比发送宽）
    assert_eq!(Ctrl::parse(&Ctrl::route_fail_json(a, "worse")).unwrap(), Ctrl::Route { a, ok: false });
    assert_eq!(Ctrl::parse(&Ctrl::netchg_json()).unwrap(), Ctrl::NetChg);
}

fn m1() -> Msg1 {
    Msg1 {
        mode: Mode::New,
        sess: SessId([0xab; 16]),
        inc: Inc([0x01; 16]),
        peer_inc: None,
        recv: 0,
        route: RouteKind::Relay,
        a: None,
        ts: 1763520000000,
        roster: RosterHead { n: 12, acc: [0xcd; 32] },
    }
}

fn m1_json() -> serde_json::Value {
    serde_json::from_slice(&m1().encode()).unwrap()
}

fn with(f: impl FnOnce(&mut serde_json::Map<String, serde_json::Value>)) -> Vec<u8> {
    let mut v = m1_json();
    f(v.as_object_mut().unwrap());
    serde_json::to_vec(&v).unwrap()
}

#[test]
fn msg1_roundtrip() {
    let m = m1();
    assert_eq!(Msg1::parse(&m.encode()).unwrap(), m);
    let r = Msg1 { mode: Mode::Resume, peer_inc: Some(Inc([2; 16])), recv: 99, route: RouteKind::Quic, a: Some(AttemptId([7; 8])), ..m1() };
    assert_eq!(Msg1::parse(&r.encode()).unwrap(), r);
}

#[test]
fn msg1_strict_fields() {
    let all = ["v", "mode", "sess", "inc", "peer_inc", "recv", "route", "a", "ts", "roster"];
    for k in all {
        let b = with(|o| {
            o.remove(k);
        });
        assert!(Msg1::parse(&b).is_err(), "缺 {k} 应该是格式错");
    }
    assert!(
        Msg1::parse(&with(|o| {
            o.insert("x".into(), 1.into());
        }))
        .is_err()
    );
    // 类型不对
    assert!(
        Msg1::parse(&with(|o| {
            o.insert("recv".into(), "0".into());
        }))
        .is_err()
    );
    assert!(
        Msg1::parse(&with(|o| {
            o.insert("ts".into(), serde_json::json!(1.5));
        }))
        .is_err()
    );
    assert!(
        Msg1::parse(&with(|o| {
            o.insert("ts".into(), serde_json::json!(-1));
        }))
        .is_err()
    );
    assert!(
        Msg1::parse(&with(|o| {
            o.insert("ts".into(), serde_json::json!(1u64 << 53));
        }))
        .is_err()
    );
    // hex 大写、长度不对
    assert!(
        Msg1::parse(&with(|o| {
            o.insert("sess".into(), "AB".repeat(16).into());
        }))
        .is_err()
    );
    assert!(
        Msg1::parse(&with(|o| {
            o.insert("inc".into(), "ab".repeat(15).into());
        }))
        .is_err()
    );
    // new 的 peer_inc 必须空、recv 必须 0
    assert!(
        Msg1::parse(&with(|o| {
            o.insert("peer_inc".into(), "ab".repeat(16).into());
        }))
        .is_err()
    );
    assert!(
        Msg1::parse(&with(|o| {
            o.insert("recv".into(), 1.into());
        }))
        .is_err()
    );
    // 非 quic 的 a 必须空
    assert!(
        Msg1::parse(&with(|o| {
            o.insert("a".into(), "ab".repeat(8).into());
        }))
        .is_err()
    );
    // roster 多一个字段、n 超 u32
    assert!(
        Msg1::parse(&with(|o| {
            o.insert("roster".into(), serde_json::json!({"n":1,"acc":"cd".repeat(32),"x":1}));
        }))
        .is_err()
    );
    assert!(
        Msg1::parse(&with(|o| {
            o.insert("roster".into(), serde_json::json!({"n":4294967296u64,"acc":"cd".repeat(32)}));
        }))
        .is_err()
    );
}

#[test]
fn msg1_duplicate_key_is_error() {
    let mut s = String::from_utf8(m1().encode()).unwrap();
    s.insert_str(1, "\"v\":1,");
    assert!(Msg1::parse(s.as_bytes()).is_err());
    // peek_version 也拒绝重复的 v
    assert!(peek_version(s.as_bytes()).is_err());
}

#[test]
fn peek_version_lenient_but_requires_integer_v() {
    assert_eq!(peek_version(br#"{"v":2,"whatever":[1,2],"mode":"x"}"#).unwrap(), 2);
    assert!(peek_version(br#"{"v":"1"}"#).is_err());
    assert!(peek_version(br#"{"v":1.0}"#).is_err());
    assert!(peek_version(br#"[1]"#).is_err());
    // 严格解析同样只收对象（serde 的派生实现默认也接受按字段顺序的数组）
    let arr = serde_json::to_vec(&serde_json::Value::Array(vec![serde_json::json!(1)])).unwrap();
    assert!(Msg1::parse(&arr).is_err());
    assert!(Msg2::parse(br#"[1]"#).is_err());
    assert!(peek_version(br#"{}"#).is_err());
    assert!(peek_version(b"\xff").is_err());
}

#[test]
fn msg2_variants() {
    let ok = Msg2::Ok { inc: Inc([3; 16]), recv: 5, ts: 9, roster: RosterHead { n: 1, acc: [1; 32] } };
    assert_eq!(Msg2::parse(&ok.encode()).unwrap(), ok);
    for e in [HsErr::NoSess, HsErr::Dup, HsErr::Busy, HsErr::Roster] {
        let m = Msg2::Err { err: e, vs: vec![] };
        let enc = m.encode();
        assert!(!String::from_utf8_lossy(&enc).contains("vs"));
        assert_eq!(Msg2::parse(&enc).unwrap(), m);
    }
    let v = Msg2::Err { err: HsErr::Version, vs: vec![1] };
    assert_eq!(Msg2::parse(&v.encode()).unwrap(), v);
    assert_eq!(String::from_utf8(v.encode()).unwrap(), r#"{"v":1,"err":"version","vs":[1]}"#);
    // vs 只在 version 时出现，而且这时必填、非空
    assert!(Msg2::parse(br#"{"v":1,"err":"busy","vs":[1]}"#).is_err());
    assert!(Msg2::parse(br#"{"v":1,"err":"version"}"#).is_err());
    assert!(Msg2::parse(br#"{"v":1,"err":"version","vs":[]}"#).is_err());
    assert!(Msg2::parse(br#"{"v":1,"err":"busy","vs":null}"#).is_err());
    assert!(Msg2::parse(br#"{"v":1,"err":"nope"}"#).is_err());
    assert!(Msg2::parse(br#"{"v":1,"err":"busy","x":1}"#).is_err());
    assert!(Msg2::parse(br#"{"v":1,"err":"busy","err":"dup"}"#).is_err());
    assert!(Msg2::parse(br#"{"v":2,"err":"busy"}"#).is_err());
    let mut okj: serde_json::Value = serde_json::from_slice(&ok.encode()).unwrap();
    okj.as_object_mut().unwrap().remove("ts");
    assert!(Msg2::parse(&serde_json::to_vec(&okj).unwrap()).is_err());
}

#[test]
fn sig_body() {
    let s = SigBody::v1([1; 16], 5, [2; 16]);
    assert_eq!(SigBody::parse(&s.encode()).unwrap(), s);
    let s2 = SigBody::v2("hub-corp".into(), [3; 16], 9, [4; 16]);
    assert_eq!(SigBody::parse(&s2.encode()).unwrap(), s2);
    assert!(
        SigBody::parse(
            br#"{"v":2,"op":"link","hub":"","rid":"01010101010101010101010101010101","ts":5,"mac":"02020202020202020202020202020202"}"#
        )
        .is_err()
    );
    assert!(
        SigBody::parse(
            br#"{"v":1,"op":"link","hub":"x","rid":"01010101010101010101010101010101","ts":5,"mac":"02020202020202020202020202020202"}"#
        )
        .is_err()
    );
    assert!(
        SigBody::parse(br#"{"v":1,"op":"other","rid":"01010101010101010101010101010101","ts":5,"mac":"02020202020202020202020202020202"}"#)
            .is_err()
    );
    assert!(SigBody::parse(br#"{"v":1,"op":"link","rid":"01010101010101010101010101010101","ts":5}"#).is_err());
}

#[test]
fn ctrl_parse() {
    let a = "ab".repeat(8);
    let pk = "cd".repeat(32);
    let cand = format!(
        r#"{{"t":"cand","a":"{a}","pk":"{pk}","c":[{{"k":"host","a":"192.168.1.5:50123"}},{{"k":"srflx","a":"[2001:db8::1]:50123"}}]}}"#
    );
    assert!(matches!(Ctrl::parse(cand.as_bytes()).unwrap(), Ctrl::Cand { c, why: None, .. } if c.len() == 2));
    let off = format!(r#"{{"t":"cand","a":"{a}","pk":"{pk}","c":[],"why":"off"}}"#);
    assert!(matches!(Ctrl::parse(off.as_bytes()).unwrap(), Ctrl::Cand { why: Some(_), .. }));
    let nowhy = format!(r#"{{"t":"cand","a":"{a}","pk":"{pk}","c":[]}}"#);
    assert!(Ctrl::parse(nowhy.as_bytes()).is_err());
    let badaddr = format!(r#"{{"t":"cand","a":"{a}","pk":"{pk}","c":[{{"k":"host","a":"[fe80::1%2]:5"}}]}}"#);
    assert!(Ctrl::parse(badaddr.as_bytes()).is_err());
    let route = format!(r#"{{"t":"route","a":"{a}","ok":true,"kind":"quic","addr":"192.168.1.5:50123","via":"host","rtt_ms":3}}"#);
    assert_eq!(Ctrl::parse(route.as_bytes()).unwrap(), Ctrl::Route { a: AttemptId([0xab; 8]), ok: true });
    let routef = format!(r#"{{"t":"route","a":"{a}","ok":false,"why":"timeout"}}"#);
    assert!(Ctrl::parse(routef.as_bytes()).is_ok());
    let routebad = format!(r#"{{"t":"route","a":"{a}","ok":false,"why":"timeout","addr":"1.2.3.4:5"}}"#);
    assert!(Ctrl::parse(routebad.as_bytes()).is_err());
    assert_eq!(Ctrl::parse(br#"{"t":"netchg"}"#).unwrap(), Ctrl::NetChg);
    assert!(Ctrl::parse(br#"{"t":"netchg","x":1}"#).is_err());
    assert_eq!(Ctrl::parse(br#"{"t":"future","x":1}"#).unwrap(), Ctrl::Unknown("future".into()));
    assert!(Ctrl::parse(br#"{"x":1}"#).is_err());
    assert!(Ctrl::parse(br#"[1]"#).is_err());
}

#[test]
fn addr_strings() {
    assert!(parse_addr("1.2.3.4:5").is_ok());
    assert!(parse_addr("[::1]:5").is_ok());
    assert!(parse_addr("1.2.3.4:0").is_err());
    assert!(parse_addr("::1:5").is_err());
    assert!(parse_addr("01.2.3.4:5").is_err());
    let mapped: SocketAddr = "[::ffff:1.2.3.4]:7".parse().unwrap();
    assert_eq!(format_addr(mapped), "1.2.3.4:7");
}

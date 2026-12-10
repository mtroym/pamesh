use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use super::*;

#[derive(serde::Deserialize, Debug)]
struct OnlyT {
    t: Option<String>,
}

#[test]
fn parse_json_object_rejects_non_objects() {
    assert_eq!(parse_json_object::<OnlyT>(br#"{"t":"x"}"#).unwrap().t.as_deref(), Some("x"));
    assert_eq!(parse_json_object::<OnlyT>(b" \r\n\t{\"t\":\"x\"} \n").unwrap().t.as_deref(), Some("x"));
    for b in [&br#"["x"]"#[..], b"null", b"1", b"\"x\"", b"true", b"", b"  "] {
        assert!(parse_json_object::<OnlyT>(b).is_err(), "{:?}", String::from_utf8_lossy(b));
    }
    assert!(parse_json_object::<OnlyT>(br#"{"t":1}"#).unwrap_err().starts_with("bad json: "));
}

#[derive(serde::Deserialize)]
struct ShortBox {
    a: Option<Short<4>>,
}

#[test]
fn short_fields_truncate_at_char_boundary() {
    let a = |j: &str| parse_json_object::<ShortBox>(j.as_bytes()).map(|s| s.a);
    assert_eq!(a(r#"{"a":"abcd"}"#).unwrap(), Some(Short { s: "abcd".into(), cut: false }));
    assert_eq!(a(r#"{"a":"abcde"}"#).unwrap(), Some(Short { s: "abcd".into(), cut: true }));
    assert_eq!(a(r#"{"a":"\u0061bcdef"}"#).unwrap().unwrap().s, "abcd");
    assert_eq!(a(r#"{"a":"中文"}"#).unwrap(), Some(Short { s: "中".into(), cut: true }));
    assert_eq!(a(r#"{"a":"中文"}"#).unwrap().unwrap().s, trunc("中文", 4));
    assert_eq!(a(r#"{"a":null}"#).unwrap(), None);
    assert_eq!(a(r#"{}"#).unwrap(), None);
    for bad in [r#"{"a":1}"#, r#"{"a":true}"#, r#"{"a":["x"]}"#, r#"{"a":{"x":1}}"#] {
        assert!(a(bad).is_err(), "{bad}");
    }
    assert_eq!(exact(&a(r#"{"a":"ab"}"#).unwrap()), Some("ab"));
    assert_eq!(exact(&a(r#"{"a":"abcde"}"#).unwrap()), None);
}

#[test]
fn hello_caps_strict_array_of_known_strings() {
    let parse_caps = |json: &str| parse_json_object::<ServerHello>(json.as_bytes()).map(|h| h.caps.unwrap_or_default().0);
    assert_eq!(parse_caps(r#"{"caps":["sig"]}"#).unwrap(), ["sig"]);
    assert_eq!(parse_caps(r#"{"caps":["x","sig","relay","sig"]}"#).unwrap(), ["sig"]);
    assert!(parse_caps(r#"{"caps":["x"]}"#).unwrap().is_empty());
    assert!(parse_caps(r#"{"caps":[]}"#).unwrap().is_empty());
    assert!(parse_caps(r#"{}"#).unwrap().is_empty());
    assert!(parse_caps(r#"{"caps":null}"#).unwrap().is_empty());
    assert_eq!(parse_caps(r#"{"caps":["\u0073ig"]}"#).unwrap(), ["sig"]);
    for bad in [r#""sig""#, r#"{"sig":true}"#, "1", "true", r#"["sig",1]"#, r#"[["sig"]]"#, r#"[{"sig":1}]"#, "[null]"] {
        assert!(parse_caps(&format!(r#"{{"caps":{bad}}}"#)).is_err(), "caps={bad}");
    }
}

#[test]
fn bounded_subs_keeps_smallest_64_valid_convs() {
    // 超过 MAX_SUBS（64）个合法 conv 与非法键混在一起时，只保留字典序最小的 64 个，重复键取后值，null 当 0
    let mut parts = Vec::new();
    for i in (0..200).rev() {
        parts.push(format!(r#""c{i:03}":{i}"#));
    }
    parts.push(r#""bad conv":9"#.into());
    parts.push(r#""c000":999"#.into());
    parts.push(r#""c001":null"#.into());
    let json = format!(r#"{{"t":"hello","cid":"a","subs":{{{}}}}}"#, parts.join(","));
    let h: ServerHello = parse_json_object(json.as_bytes()).unwrap();
    let subs = h.subs.unwrap();
    assert_eq!(subs.keep.len(), MAX_SUBS);
    assert_eq!(subs.keep["c000"], 999);
    assert_eq!(subs.keep["c001"], 0);
    assert_eq!(subs.keep["c063"], 63);
    assert!(!subs.keep.contains_key("c064"));
    assert_eq!(subs.dropped, 200 - MAX_SUBS + 1);
    // 非整数值仍须报错（1007）
    assert!(parse_json_object::<ServerHello>(br#"{"subs":{"a":"1"}}"#).is_err());
    assert!(parse_json_object::<ServerHello>(br#"{"subs":[1]}"#).is_err());
}

#[test]
fn server_in_frame_and_b64_stream() {
    let f: ServerInFrame = parse_json_object(br#"{"t":"pub","mid":"m1","cseq":3,"conv":"c","body":"aGk="}"#).unwrap();
    assert_eq!(exact(&f.t), Some("pub"));
    assert_eq!(exact(&f.mid), Some("m1"));
    assert_eq!(f.body.as_deref(), Some(&b"hi"[..]));
    let f_null: ServerInFrame = parse_json_object(br#"{"t":"pub","body":null}"#).unwrap();
    assert_eq!(f_null.body, None);
    let f_miss: ServerInFrame = parse_json_object(br#"{"t":"ping","seq":1}"#).unwrap();
    assert_eq!((exact(&f_miss.t), f_miss.seq, f_miss.body), (Some("ping"), Some(1), None));
    assert!(parse_json_object::<ServerInFrame>(br#"{"t":"pub","body":"aGk"}"#).is_err());
    assert!(parse_json_object::<ServerInFrame>(br#"{"t":"pub","body":123}"#).is_err());

    let b = B64(b"hi");
    assert_eq!((b.len(), b.is_empty()), (4, false));
    assert_eq!(serde_json::to_string(&b).unwrap(), r#""aGk=""#);
    assert!(B64(b"").is_empty());
}

#[test]
fn lax_and_link_frame_and_head() {
    let f = parse_link_frame(br#"{"t":"sig","rq":"a","to":5,"body":null,"x":{"y":[1,{"z":null}]}}"#);
    assert_eq!(f.rq.0.as_deref(), Some("a"));
    assert!(f.to.0.is_none() && f.body.0.is_none());
    for v in ["[1,2]", r#"{"a":"b"}"#, "true", "1.5", "-3", "null"] {
        let f = parse_link_frame(format!(r#"{{"t":"who","rq":{v}}}"#).as_bytes());
        assert!(f.rq.0.is_none(), "rq={v}");
    }
    // 重复键不报错，按不合规处理
    let dup = parse_link_frame(br#"{"t":"who","rq":"a","rq":"b"}"#);
    assert!(dup.rq.0.is_none());
    // 非对象（例如 JSON 数组按位置映射结构体）必须拒绝并返回默认空帧
    assert_eq!(parse_link_frame(br#"["rq1","bob","aGk="]"#), ServerLinkFrame::default());
    // 超长字符串不留不分配
    let long = |n: usize| format!(r#"{{"t":"sig","rq":"{}","to":"{}","body":"{}"}}"#, "r".repeat(n), "B".repeat(n), "A".repeat(n));
    let f = parse_link_frame(long(RQ_MAX).as_bytes());
    assert_eq!((f.rq.0.as_deref().map(str::len), f.to.0.as_deref().map(str::len)), (Some(RQ_MAX), Some(RQ_MAX)));
    let f = parse_link_frame(long(RQ_MAX + 1).as_bytes());
    assert!(f.rq.0.is_none() && f.to.0.is_none() && f.body.0.is_some());
    let f = parse_link_frame(long(88_000).as_bytes());
    assert!(f.rq.0.is_none() && f.to.0.is_none() && f.body.0.is_none());

    let b = STANDARD.encode([7u8; MAX_SIG_BODY]);
    assert_eq!(b.len(), SIG_B64_MAX);
    assert_eq!(sig_body(&b).map(|v| v.len()), Some(MAX_SIG_BODY));
    assert!(sig_body(&STANDARD.encode([7u8; MAX_SIG_BODY + 1])).is_none());
    assert!(sig_body("").is_none());

    let h = parse_json_object::<Head>(format!(r#"{{"t":"sig{}"}}"#, "x".repeat(88_000)).as_bytes()).unwrap();
    assert!(h.t.as_ref().is_some_and(|t| t.cut && t.s.len() == 8));
    assert_eq!(exact(&h.t), None);
}

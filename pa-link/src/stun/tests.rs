//! STUN 编解码和查询状态机的单测。测试向量是 RFC 5769 §2.1–2.3（RFC 8489 沿用的那一组），
//! 按 rfc-editor.org 上的原文逐字节抄的，并用 Python 的 zlib.crc32 / hmac-sha1 核对过 FINGERPRINT 和
//! MESSAGE-INTEGRITY（密码 `VOkJxbRl1RmTxUk/WvJxBt`）。

use super::*;
use std::time::Duration;

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

const TXID: TxId = [0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae];

/// RFC 5769 §2.1：带 SOFTWARE、PRIORITY、ICE-CONTROLLED、USERNAME、MESSAGE-INTEGRITY、FINGERPRINT 的请求。
fn rfc5769_request() -> Vec<u8> {
    hex("00 01 00 58 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86 fa 87 df ae
         80 22 00 10 53 54 55 4e 20 74 65 73 74 20 63 6c 69 65 6e 74
         00 24 00 04 6e 00 01 ff
         80 29 00 08 93 2f f9 b1 51 26 3b 36
         00 06 00 09 65 76 74 6a 3a 68 36 76 59 20 20 20
         00 08 00 14 9a ea a7 0c bf d8 cb 56 78 1e f2 b5 b2 d3 f2 49 c1 b5 71 a2
         80 28 00 04 e5 7a 3b cf")
}

/// RFC 5769 §2.2：IPv4 成功回应，映射 192.0.2.1:32853。
fn rfc5769_v4() -> Vec<u8> {
    hex("01 01 00 3c 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86 fa 87 df ae
         80 22 00 0b 74 65 73 74 20 76 65 63 74 6f 72 20
         00 20 00 08 00 01 a1 47 e1 12 a6 43
         00 08 00 14 2b 91 f5 99 fd 9e 90 c3 8c 74 89 f9 2a f9 ba 53 f0 6b e7 d7
         80 28 00 04 c0 7d 4c 96")
}

/// RFC 5769 §2.3：IPv6 成功回应，映射 [2001:db8:1234:5678:11:2233:4455:6677]:32853。
fn rfc5769_v6() -> Vec<u8> {
    hex("01 01 00 48 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86 fa 87 df ae
         80 22 00 0b 74 65 73 74 20 76 65 63 74 6f 72 20
         00 20 00 14 00 02 a1 47 01 13 a9 fa a5 d3 f1 79 bc 25 f4 b5 be d2 b9 d9
         00 08 00 14 a3 82 95 4e 4b e6 7b f1 17 84 c9 7c 82 92 c2 75 bf e3 ed 41
         80 28 00 04 c8 fb 0b 4c")
}

#[test]
fn rfc5769_responses_parse() {
    let (txid, r) = parse_response(&rfc5769_v4()).unwrap();
    assert_eq!(txid, TXID);
    assert_eq!(r, Response::Success("192.0.2.1:32853".parse().unwrap()));
    let (txid, r) = parse_response(&rfc5769_v6()).unwrap();
    assert_eq!(txid, TXID);
    assert_eq!(r, Response::Success("[2001:db8:1234:5678:11:2233:4455:6677]:32853".parse().unwrap()));
}

#[test]
fn rfc5769_request_parses_and_fingerprint_checks() {
    let req = rfc5769_request();
    assert!(looks_like_stun(&req));
    assert_eq!(parse_binding_request(&req).unwrap(), TXID);
    let m = parse(&req).unwrap();
    assert_eq!(m.get(attr::USERNAME).unwrap(), b"evtj:h6vY");
    assert_eq!(m.get(attr::SOFTWARE).unwrap(), b"STUN test client");
    // 请求不是回应
    assert_eq!(parse_response(&req), Err(StunError::Type(BINDING_REQUEST)));
}

#[test]
fn fingerprint_is_verified() {
    // 改 FINGERPRINT 前面任何一个字节（这里改 SOFTWARE 的一个字母，MESSAGE-INTEGRITY 不验），FINGERPRINT 就对不上
    for v in [rfc5769_v4(), rfc5769_v6(), rfc5769_request()] {
        let mut bad = v.clone();
        bad[24] ^= 0x01;
        assert_eq!(parse(&bad).unwrap_err(), StunError::Fingerprint);
        let mut bad = v.clone();
        let n = bad.len();
        bad[n - 1] ^= 0x01;
        assert_eq!(parse(&bad).unwrap_err(), StunError::Fingerprint);
    }
    // 自己编的也验得过
    let m = binding_success(&TXID, "198.51.100.7:4000".parse().unwrap(), Some("x"), true);
    assert!(parse(&m).is_ok());
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926, "CRC-32 的标准校验值");
}

#[test]
fn fingerprint_must_be_last() {
    // FINGERPRINT 后面再接 `after`。头里的长度算上后面那段，CRC 按这个长度、盖住 FINGERPRINT 前面的全部算，是对的：
    // 只有「必须是最后一个」这条规则拒得了它（原来的写法 CRC 本来就对不上，删掉这条规则照样报错）
    let fp_then = |after: &[u8]| {
        let mut b = encode(
            BINDING_SUCCESS,
            &TXID,
            &[(attr::XOR_MAPPED_ADDRESS, &encode_xor_addr("198.51.100.1:1".parse().unwrap(), &TXID))],
            false,
        );
        let l = (b.len() + 8 + after.len() - HEADER_LEN) as u16;
        b[2..4].copy_from_slice(&l.to_be_bytes());
        let crc = crc32(&b) ^ FINGERPRINT_XOR;
        b.extend_from_slice(&attr::FINGERPRINT.to_be_bytes());
        b.extend_from_slice(&4u16.to_be_bytes());
        b.extend_from_slice(&crc.to_be_bytes());
        b.extend_from_slice(after);
        b
    };
    // 对照：后面什么都不接时验得过（这样拼出来的 CRC 是对的）
    assert!(parse(&fp_then(&[])).is_ok());
    // 后面接一个可选属性（SOFTWARE，长度 0）：格式错
    assert_eq!(parse(&fp_then(&[0x80, 0x22, 0x00, 0x00])).unwrap_err(), StunError::Fingerprint);
}

#[test]
fn request_encoding() {
    let r = binding_request(&TXID);
    assert_eq!(r.len(), 20);
    assert_eq!(&r[0..2], &[0x00, 0x01]);
    assert_eq!(&r[2..4], &[0x00, 0x00]);
    assert_eq!(&r[4..8], &MAGIC_COOKIE);
    assert_eq!(&r[8..20], &TXID);
    assert!(looks_like_stun(&r));
    assert_eq!(parse_binding_request(&r).unwrap(), TXID);
}

#[test]
fn xor_address_roundtrip() {
    for a in ["203.0.113.9:1", "198.51.100.200:65535", "[2001:db8::1]:3478", "[2001:db8:ffff::abcd]:0"] {
        let a: SocketAddr = a.parse().unwrap();
        let m = binding_success(&TXID, a, None, false);
        assert_eq!(parse_response(&m).unwrap(), (TXID, Response::Success(a)));
    }
    // IPv4-mapped 的地址编成 IPv4
    let m = binding_success(&TXID, "[::ffff:203.0.113.9]:7".parse().unwrap(), None, false);
    assert_eq!(parse_response(&m).unwrap().1, Response::Success("203.0.113.9:7".parse().unwrap()));
}

#[test]
fn malformed_responses() {
    let xma4 = encode_xor_addr("198.51.100.1:5".parse().unwrap(), &TXID);
    // 没有 XOR-MAPPED-ADDRESS（只有 MAPPED-ADDRESS：不认）
    let m = encode(BINDING_SUCCESS, &TXID, &[(attr::MAPPED_ADDRESS, &[0, 1, 0, 5, 198, 51, 100, 1])], false);
    assert_eq!(parse_response(&m), Err(StunError::NoMappedAddress));
    // 族和长度对不上
    let mut bad = xma4.clone();
    bad[1] = 0x02;
    assert_eq!(parse_response(&encode(BINDING_SUCCESS, &TXID, &[(attr::XOR_MAPPED_ADDRESS, &bad)], false)), Err(StunError::BadAddress));
    let mut bad = xma4.clone();
    bad[1] = 0x03;
    assert_eq!(parse_response(&encode(BINDING_SUCCESS, &TXID, &[(attr::XOR_MAPPED_ADDRESS, &bad)], false)), Err(StunError::BadAddress));
    // 不认识的必须理解的属性：整条作废；不认识的可选属性：跳过
    let m = encode(BINDING_SUCCESS, &TXID, &[(0x7777, b"x"), (attr::XOR_MAPPED_ADDRESS, &xma4)], false);
    assert_eq!(parse_response(&m), Err(StunError::UnknownRequired(0x7777)));
    let m = encode(BINDING_SUCCESS, &TXID, &[(0xC001, b"xyz"), (attr::XOR_MAPPED_ADDRESS, &xma4)], false);
    assert!(matches!(parse_response(&m), Ok((_, Response::Success(_)))));
    // MESSAGE-INTEGRITY 之后的属性忽略：后面的 XOR-MAPPED-ADDRESS 不算，不认识的必须理解属性也不报
    let m =
        encode(BINDING_SUCCESS, &TXID, &[(attr::MESSAGE_INTEGRITY, &[0u8; 20]), (0x7777, b"x"), (attr::XOR_MAPPED_ADDRESS, &xma4)], false);
    assert_eq!(parse_response(&m), Err(StunError::NoMappedAddress));
    // 属性越界：头里的长度对，属性自己的长度超出
    let mut m = encode(BINDING_SUCCESS, &TXID, &[(attr::XOR_MAPPED_ADDRESS, &xma4)], false);
    m[HEADER_LEN + 3] = 12;
    assert_eq!(parse_response(&m), Err(StunError::Truncated));
    // 别的消息类型
    let m = encode(0x0102, &TXID, &[(attr::XOR_MAPPED_ADDRESS, &xma4)], false);
    assert_eq!(parse_response(&m), Err(StunError::Type(0x0102)));
    // 不像 STUN
    assert_eq!(parse_response(&[0u8; 19]), Err(StunError::NotStun));
}

#[test]
fn error_response() {
    // ERROR-CODE：保留 21 位 + 类 3 位 + 号 8 位 + 原因
    let ec = [0u8, 0, 4, 20, b'U', b'n', b'k'];
    let m = encode(BINDING_ERROR, &TXID, &[(attr::ERROR_CODE, &ec)], true);
    assert_eq!(parse_response(&m).unwrap().1, Response::Error { code: 420, reason: "Unk".into() });
    let m = encode(BINDING_ERROR, &TXID, &[], false);
    assert_eq!(parse_response(&m), Err(StunError::BadErrorCode));
}

#[test]
fn looks_like_stun_signature() {
    let ok = binding_request(&TXID);
    assert!(looks_like_stun(&ok));
    // 长度字段不符、不是 4 的倍数、最高两位不是 0、cookie 不对、太短
    let mut b = ok.to_vec();
    b[3] = 4;
    assert!(!looks_like_stun(&b));
    let mut b = ok.to_vec();
    b.push(0);
    assert!(!looks_like_stun(&b));
    for top in [0x40u8, 0x80, 0xC0] {
        let mut b = ok.to_vec();
        b[0] |= top;
        assert!(!looks_like_stun(&b));
    }
    let mut b = ok.to_vec();
    b[7] ^= 1;
    assert!(!looks_like_stun(&b));
    assert!(!looks_like_stun(&ok[..19]));
    // 和分流规则一致
    assert_eq!(crate::transport::udp::classify(&ok), crate::transport::udp::Class::Stun);
}

// ───────────── 查询状态机 ─────────────

const SERVER: &str = "203.0.113.1:3478";

fn server() -> SocketAddr {
    SERVER.parse().unwrap()
}

fn ok_resp(txid: &TxId, mapped: &str) -> Vec<u8> {
    binding_success(txid, mapped.parse().unwrap(), None, true)
}

#[test]
fn query_retries_twice_then_times_out() {
    let t0 = Instant::now();
    let mut q = Query::new(server(), TXID, QueryConfig::default());
    assert_eq!(q.deadline(), None);
    assert_eq!(q.on_timeout(t0), None, "没开始");
    let Some(Output::Send { to, data, nth: 1 }) = q.start(t0) else { panic!() };
    assert_eq!(to, server());
    assert_eq!(data, binding_request(&TXID));
    assert_eq!(q.start(t0), None, "只能开始一次");
    let ms = |n| t0 + Duration::from_millis(n);
    assert_eq!(q.deadline(), Some(ms(1500)));
    assert_eq!(q.on_timeout(ms(1499)), None, "没到点");
    // 1.5 秒：第 2 次（同一个事务 ID）；3 秒：第 3 次；4.5 秒：失败
    assert!(matches!(q.on_timeout(ms(1500)), Some(Output::Send { nth: 2, data, .. }) if data == binding_request(&TXID)));
    assert_eq!(q.deadline(), Some(ms(3000)));
    assert!(matches!(q.on_timeout(ms(3000)), Some(Output::Send { nth: 3, .. })));
    assert_eq!(q.deadline(), Some(ms(4500)));
    assert_eq!(q.on_timeout(ms(4499)), None);
    assert_eq!(q.on_timeout(ms(4500)), Some(Output::TimedOut));
    assert!(q.is_done());
    assert_eq!(q.sent(), 3);
    assert_eq!(q.deadline(), None);
    assert_eq!(q.on_timeout(ms(9000)), None);
    // 结束以后来的回应不算
    assert_eq!(q.on_packet(server(), &ok_resp(&TXID, "198.51.100.9:1")), Err(Ignored::NotActive));
}

#[test]
fn query_accepts_only_matching_success_from_server() {
    let t0 = Instant::now();
    let mut q = Query::new(server(), TXID, QueryConfig::default());
    // 开始之前收到的不算
    assert_eq!(q.on_packet(server(), &ok_resp(&TXID, "198.51.100.9:1")), Err(Ignored::NotActive));
    q.start(t0);
    // 来源不对（同 IP 别的端口、别的 IP）
    assert_eq!(q.on_packet("203.0.113.1:3479".parse().unwrap(), &ok_resp(&TXID, "198.51.100.9:1")), Err(Ignored::WrongSource));
    assert_eq!(q.on_packet("203.0.113.2:3478".parse().unwrap(), &ok_resp(&TXID, "198.51.100.9:1")), Err(Ignored::WrongSource));
    // 事务 ID 不对
    let mut other = TXID;
    other[0] ^= 1;
    assert_eq!(q.on_packet(server(), &ok_resp(&other, "198.51.100.9:1")), Err(Ignored::OtherTxid));
    // 事务 ID 不对的错误回应：不算数、查询照常（对得上的错误回应见 `query_error_response_ends_it`）
    let ec = [0u8, 0, 5, 0];
    assert_eq!(q.on_packet(server(), &encode(BINDING_ERROR, &other, &[(attr::ERROR_CODE, &ec)], false)), Err(Ignored::OtherTxid));
    // 格式错、不是 STUN
    let mut bad = ok_resp(&TXID, "198.51.100.9:1");
    let n = bad.len();
    bad[n - 1] ^= 1;
    assert_eq!(q.on_packet(server(), &bad), Err(Ignored::Malformed(StunError::Fingerprint)));
    assert_eq!(q.on_packet(server(), &[0x41; 40]), Err(Ignored::Malformed(StunError::NotStun)));
    // 请求反射回来（类型不对）
    assert_eq!(q.on_packet(server(), &binding_request(&TXID)), Err(Ignored::Malformed(StunError::Type(BINDING_REQUEST))));
    assert!(!q.is_done());
    // 第 2 次发出以后才收到第 1 次的回应：同一个事务 ID，照样算数；IPv4-mapped 的来源先还原
    q.on_timeout(t0 + Duration::from_millis(1500));
    let from: SocketAddr = "[::ffff:203.0.113.1]:3478".parse().unwrap();
    assert_eq!(q.on_packet(from, &ok_resp(&TXID, "198.51.100.9:40000")), Ok("198.51.100.9:40000".parse().unwrap()));
    assert!(q.is_done());
    assert_eq!(q.deadline(), None);
    // 只成功一次
    assert_eq!(q.on_packet(server(), &ok_resp(&TXID, "198.51.100.9:40001")), Err(Ignored::NotActive));
}

#[test]
fn query_server_given_as_mapped_is_canonicalized() {
    let mut q = Query::new("[::ffff:203.0.113.1]:3478".parse().unwrap(), TXID, QueryConfig::default());
    assert_eq!(q.server(), server());
    let Some(Output::Send { to, .. }) = q.start(Instant::now()) else { panic!() };
    assert_eq!(to, server());
    assert!(q.on_packet(server(), &ok_resp(&TXID, "[2001:db8::5]:9")).is_ok());
}

#[test]
fn query_custom_config() {
    // 测试用短的时间常数：100ms、不重试
    let t0 = Instant::now();
    let mut q = Query::new(server(), TXID, QueryConfig { timeout: Duration::from_millis(100), retries: 0 });
    q.start(t0);
    assert_eq!(q.on_timeout(t0 + Duration::from_millis(100)), Some(Output::TimedOut));
    assert_eq!(q.sent(), 1);
}

#[test]
fn query_huge_timeout_does_not_overflow() {
    // QueryConfig::timeout 设成极大值（Duration::MAX）时 start / on_timeout 不溢出 panic
    let t0 = Instant::now();
    let mut q = Query::new(server(), TXID, QueryConfig { timeout: Duration::MAX, retries: 1 });
    assert!(matches!(q.start(t0), Some(Output::Send { nth: 1, .. })));
    assert!(q.deadline().is_some_and(|d| d > t0));
    assert_eq!(q.on_timeout(t0 + Duration::from_secs(3600)), None);
}

#[test]
fn query_error_response_ends_it() {
    // 事务 ID 对得上、来源是那个服务器的错误回应，让这次查询当场结束、不再重传、不等超时
    let t0 = Instant::now();
    let mut q = Query::new(server(), TXID, QueryConfig::default());
    q.start(t0);
    let ec = [0u8, 0, 4, 20];
    // 别的来源发来的同一个错误回应：不算数
    let err = encode(BINDING_ERROR, &TXID, &[(attr::ERROR_CODE, &ec)], false);
    assert_eq!(q.on_packet("203.0.113.9:3478".parse().unwrap(), &err), Err(Ignored::WrongSource));
    assert!(!q.is_done());
    assert_eq!(q.on_packet(server(), &err), Err(Ignored::ErrorResponse(420)));
    assert!(q.is_done());
    assert_eq!(q.deadline(), None, "不再等");
    assert_eq!(q.on_timeout(t0 + Duration::from_secs(10)), None, "不再重传");
    assert_eq!(q.sent(), 1);
    // 之后的成功回应也不算
    assert_eq!(q.on_packet(server(), &ok_resp(&TXID, "198.51.100.9:1")), Err(Ignored::NotActive));
}

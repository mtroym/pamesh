use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::*;

fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

const TXID: TxId = [0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae];

/// RFC 5769 §2.1 请求向量。
fn rfc5769_request() -> Vec<u8> {
    unhex(
        "00 01 00 58 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86 fa 87 df ae
         80 22 00 10 53 54 55 4e 20 74 65 73 74 20 63 6c 69 65 6e 74
         00 24 00 04 6e 00 01 ff
         80 29 00 08 93 2f f9 b1 51 26 3b 36
         00 06 00 09 65 76 74 6a 3a 68 36 76 59 20 20 20
         00 08 00 14 9a ea a7 0c bf d8 cb 56 78 1e f2 b5 b2 d3 f2 49 c1 b5 71 a2
         80 28 00 04 e5 7a 3b cf",
    )
}

/// RFC 5769 §2.2 IPv4 成功回应（192.0.2.1:32853）。
fn rfc5769_v4() -> Vec<u8> {
    unhex(
        "01 01 00 3c 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86 fa 87 df ae
         80 22 00 0b 74 65 73 74 20 76 65 63 74 6f 72 20
         00 20 00 08 00 01 a1 47 e1 12 a6 43
         00 08 00 14 2b 91 f5 99 fd 9e 90 c3 8c 74 89 f9 2a f9 ba 53 f0 6b e7 d7
         80 28 00 04 c0 7d 4c 96",
    )
}

/// RFC 5769 §2.3 IPv6 成功回应（[2001:db8:1234:5678:11:2233:4455:6677]:32853）。
fn rfc5769_v6() -> Vec<u8> {
    unhex(
        "01 01 00 48 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86 fa 87 df ae
         80 22 00 0b 74 65 73 74 20 76 65 63 74 6f 72 20
         00 20 00 14 00 02 a1 47 01 13 a9 fa a5 d3 f1 79 bc 25 f4 b5 be d2 b9 d9
         00 08 00 14 a3 82 95 4e 4b e6 7b f1 17 84 c9 7c 82 92 c2 75 bf e3 ed 41
         80 28 00 04 c8 fb 0b 4c",
    )
}

#[test]
fn crc32_and_rfc5769_vectors() {
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    assert_eq!(crc32(b""), 0);

    let req = rfc5769_request();
    assert!(looks_like_stun(&req));
    let (h, mut it) = AttrIter::new(&req, 548, 32).unwrap();
    assert_eq!((h.typ, h.txid, h.body_len), (BINDING_REQUEST, TXID, 0x58));
    let attrs: Vec<Attr<'_>> = it.by_ref().collect::<Result<_, _>>().unwrap();
    assert!(it.has_fingerprint());
    assert_eq!(it.mi_offset(), Some(req.len() - 8 - 24));
    assert!(attrs.iter().any(|a| a.typ == attr::USERNAME && a.value == b"evtj:h6vY"));

    for (pkt, want) in [
        (rfc5769_v4(), "192.0.2.1:32853".parse::<SocketAddr>().unwrap()),
        (rfc5769_v6(), "[2001:db8:1234:5678:11:2233:4455:6677]:32853".parse().unwrap()),
    ] {
        let (h, mut it) = AttrIter::new(&pkt, 548, 32).unwrap();
        assert_eq!((h.typ, h.txid), (BINDING_SUCCESS, TXID));
        let mut got = None;
        for a in &mut it {
            let a = a.unwrap();
            if a.typ == attr::XOR_MAPPED_ADDRESS {
                got = decode_xor_addr_raw(a.value, &h.txid);
            }
        }
        assert!(it.has_fingerprint());
        assert!(it.mi_offset().is_some());
        assert_eq!(got, Some(want));
    }
}

#[test]
fn binding_request_and_success_roundtrip() {
    let req = encode_binding_request(&TXID);
    assert_eq!(req.len(), HEADER_LEN);
    assert!(looks_like_stun(&req));
    let (h, mut it) = AttrIter::new(&req, HEADER_LEN, 0).unwrap();
    assert_eq!((h.typ, h.body_len, h.txid), (BINDING_REQUEST, 0, TXID));
    assert!(it.next().is_none());

    for (addr, want_len) in
        [("203.0.113.9:3478".parse::<SocketAddr>().unwrap(), 40usize), ("[2001:db8::1]:443".parse::<SocketAddr>().unwrap(), 52usize)]
    {
        let mut out = [0u8; MAX_RESP];
        let n = encode_binding_success(&TXID, addr, &mut out);
        assert_eq!(n, want_len);
        assert!(looks_like_stun(&out[..n]));
        let (h, mut it) = AttrIter::new(&out[..n], MAX_RESP, 8).unwrap();
        assert_eq!((h.typ, h.txid), (BINDING_SUCCESS, TXID));
        let mut mapped = None;
        for a in &mut it {
            let a = a.unwrap();
            if a.typ == attr::XOR_MAPPED_ADDRESS {
                mapped = decode_xor_addr_raw(a.value, &h.txid);
            }
        }
        assert!(it.has_fingerprint());
        assert_eq!(mapped, Some(addr));
    }
}

/// CVE-2026-27624 回归：IPv4-mapped IPv6 地址（如 `::ffff:127.0.0.1`、`::ffff:169.254.169.254`）
/// 绝不能在 `encode_xor_addr_raw` / `decode_xor_addr_raw` / `encode_binding_success` 中被隐式 `.to_canonical()` 成 IPv4。
#[test]
fn cve_2026_27624_never_canonicalizes_v4_mapped_v6() {
    for raw_addr in [
        SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), 3478),
        SocketAddr::new(IpAddr::V6(Ipv4Addr::new(169, 254, 169, 254).to_ipv6_mapped()), 80),
        SocketAddr::new(IpAddr::V6(Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped()), 8080),
    ] {
        let mut buf = [0u8; 20];
        let n = encode_xor_addr_raw(raw_addr, &TXID, &mut buf);
        assert_eq!(n, 20, "IPv4-mapped IPv6 必须按 IPv6 族 20 字节原样编码");
        assert_eq!(buf[1], 0x02, "族字节必须是 0x02（IPv6），不能被还原成 0x01");

        let decoded = decode_xor_addr_raw(&buf[..n], &TXID).unwrap();
        assert!(decoded.ip().is_ipv6(), "解码不得隐式还原成 IPv4：{decoded}");
        assert_eq!(decoded, raw_addr);

        let mut resp = [0u8; MAX_RESP];
        let rlen = encode_binding_success(&TXID, raw_addr, &mut resp);
        assert_eq!(rlen, 52, "Binding 成功回应也不得隐式还原成 IPv4");
        let (h, mut it) = AttrIter::new(&resp[..rlen], MAX_RESP, 8).unwrap();
        let xma = it.by_ref().find_map(|r| match r {
            Ok(a) if a.typ == attr::XOR_MAPPED_ADDRESS => Some(a.value),
            _ => None,
        });
        let got = decode_xor_addr_raw(xma.unwrap(), &h.txid).unwrap();
        assert!(got.ip().is_ipv6());
        assert_eq!(got, raw_addr);
    }
}

#[test]
fn attr_iter_limits_and_malformed_cases() {
    let req = encode_binding_request(&TXID);
    assert_eq!(parse_header(&req[..19], 548), Err(ParseError::Short));
    assert_eq!(parse_header(&req, 19), Err(ParseError::TooBig));
    let mut bad_top = req;
    bad_top[0] = 0x40;
    assert_eq!(parse_header(&bad_top, 548), Err(ParseError::NotStun));
    let mut bad_cookie = req;
    bad_cookie[4] ^= 1;
    assert_eq!(parse_header(&bad_cookie, 548), Err(ParseError::Cookie));
    let mut bad_len = req;
    bad_len[3] = 4;
    assert_eq!(parse_header(&bad_len, 548), Err(ParseError::Length));

    // 长度 0 的 FINGERPRINT 放最后（24 字节，曾经在这里 panic，留作回归）
    let mut zero_fp = req.to_vec();
    zero_fp[2..4].copy_from_slice(&4u16.to_be_bytes());
    zero_fp.extend_from_slice(&[0x80, 0x28, 0, 0]);
    let (_, mut it) = AttrIter::new(&zero_fp, 548, 32).unwrap();
    assert_eq!(it.next(), Some(Err(ParseError::BadFingerprint)));

    // 属性数量超过 max_attrs
    let mut many = req.to_vec();
    for _ in 0..5 {
        many.extend_from_slice(&[0x80, 0x22, 0, 0]);
    }
    let blen = (many.len() - HEADER_LEN) as u16;
    many[2..4].copy_from_slice(&blen.to_be_bytes());
    let (_, it) = AttrIter::new(&many, 548, 4).unwrap();
    let res: Result<Vec<_>, _> = it.collect();
    assert_eq!(res, Err(ParseError::TooManyAttrs));

    // MI 和 FINGERPRINT 以及 MI 之后的属性不计入 max_attrs
    let v4 = rfc5769_v4();
    let (_, mut it) = AttrIter::new(&v4, 548, 2).unwrap();
    assert!(it.by_ref().all(|r| r.is_ok()));
    assert!(it.has_fingerprint() && it.mi_offset().is_some());
    let (_, it_too_tight) = AttrIter::new(&v4, 548, 1).unwrap();
    assert!(it_too_tight.collect::<Result<Vec<_>, _>>() == Err(ParseError::TooManyAttrs));
}

struct Prng(u64);

impl Prng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }

    fn pick<T: Copy>(&mut self, v: &[T]) -> T {
        v[self.below(v.len())]
    }
}

fn messy_packet(g: &mut Prng) -> Vec<u8> {
    let mut d = Vec::with_capacity(128);
    let rand_typ = (g.next() as u16) & 0x3FFF;
    let typ = g.pick(&[BINDING_REQUEST, BINDING_SUCCESS, BINDING_ERROR, 0x0003, 0x0113, rand_typ]);
    d.extend_from_slice(&typ.to_be_bytes());
    d.extend_from_slice(&[0, 0]);
    d.extend_from_slice(&MAGIC_COOKIE);
    d.extend(g.bytes(12));
    for _ in 0..g.below(6) {
        let rand_attr = g.next() as u16;
        let t = g.pick(&[
            attr::FINGERPRINT,
            attr::FINGERPRINT,
            attr::MESSAGE_INTEGRITY,
            attr::XOR_MAPPED_ADDRESS,
            attr::SOFTWARE,
            attr::USERNAME,
            rand_attr,
        ]);
        let long = g.below(600);
        let l = g.pick(&[0, 1, 2, 3, 4, 4, 5, 8, 12, 20, long]);
        d.extend_from_slice(&t.to_be_bytes());
        d.extend_from_slice(&(l as u16).to_be_bytes());
        let body = match g.below(4) {
            0 => g.below(l + 8),
            _ => l.next_multiple_of(4),
        };
        d.extend(g.bytes(body));
    }
    if g.below(4) != 0 {
        d.truncate(d.len() - (d.len() - HEADER_LEN) % 4);
    }
    let len = if g.below(10) == 0 { g.next() as u16 } else { (d.len() - HEADER_LEN) as u16 };
    d[2..4].copy_from_slice(&len.to_be_bytes());
    d
}

/// 10 万次畸形/随机/截断/篡改包 fuzz：确保 `pa_proto::stun` 全部入口绝不 panic。
#[test]
fn junk_never_panics() {
    let mut g = Prng(0x5354_554e_2026_1128);
    let mut n = 0u32;
    let mut parsed_ok = 0u32;
    let mut out = [0u8; MAX_RESP];

    let mut exercise = |d: &[u8], g: &mut Prng| {
        n += 1;
        let looks = looks_like_stun(d);
        let _ = parse_header(d, 548);
        if let Ok((hdr, mut it)) = AttrIter::new(d, 2048, 32) {
            assert!(looks, "parse_header 成功时 looks_like_stun 必为真");
            let mut ok = true;
            for item in &mut it {
                match item {
                    Ok(a) => {
                        let _ = decode_xor_addr_raw(a.value, &hdr.txid);
                    }
                    Err(_) => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                parsed_ok += 1;
                let ip: IpAddr = match g.below(3) {
                    0 => Ipv4Addr::from(g.next() as u32).into(),
                    1 => Ipv6Addr::from(((g.next() as u128) << 64) | g.next() as u128).into(),
                    _ => Ipv4Addr::from(g.next() as u32).to_ipv6_mapped().into(),
                };
                let sa = SocketAddr::new(ip, g.next() as u16);
                let rlen = encode_binding_success(&hdr.txid, sa, &mut out);
                assert!(rlen == 40 || rlen == 52);
            }
        }
        let _ = decode_xor_addr_raw(d, &TXID);
    };

    // 1) 合法包的全截断与单字节篡改（~40,000 次）
    let seeds = [rfc5769_request(), rfc5769_v4(), rfc5769_v6()];
    for base in &seeds {
        for cut in 0..=base.len() {
            let mut d = base[..cut].to_vec();
            exercise(&d, &mut g);
            if cut >= HEADER_LEN {
                d[2..4].copy_from_slice(&((cut - HEADER_LEN) as u16).to_be_bytes());
                exercise(&d, &mut g);
            }
        }
    }
    for i in 0..40_000usize {
        let mut d = seeds[i % seeds.len()].clone();
        for _ in 0..1 + g.below(4) {
            let at = g.below(d.len());
            d[at] = match g.below(3) {
                0 => g.next() as u8,
                1 => 0,
                _ => d[at] ^ (1 << g.below(8)),
            };
        }
        exercise(&d, &mut g);
    }

    // 2) 头合法、属性乱拼（35,000 次）
    for _ in 0..35_000 {
        let d = messy_packet(&mut g);
        exercise(&d, &mut g);
    }

    // 3) 纯随机字节，含高比例伪造 STUN 头前缀（30,000 次）
    for i in 0..30_000usize {
        let len = g.below(600);
        let mut d = g.bytes(len);
        if i % 2 == 0 && d.len() >= 8 {
            d[0] &= 0x3F;
            d[4..8].copy_from_slice(&MAGIC_COOKIE);
        }
        exercise(&d, &mut g);
    }

    assert!(n >= 100_000, "至少运行 100,000 次，实际 {n}");
    assert!(parsed_ok > 0, "应覆盖成功解析分支");
}

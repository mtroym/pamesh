use std::net::{Ipv4Addr, Ipv6Addr};

use pa_proto::stun::{attr, crc32, encode_binding_request, encode_binding_success, looks_like_stun};

use super::*;
use crate::testutil::{stun_ask as ask, stun_encode_pkt as encode_pkt, stun_parse_resp as parse_binding_resp};

/// 在 `addr` 上起一个应答（`lim` 限速），返回它的地址、共享状态和停它用的令牌。
async fn start(addr: &str, lim: Limits) -> (SocketAddr, Arc<Shared>, CancellationToken) {
    let sock = bind(addr.parse().unwrap()).unwrap();
    let a = sock.local_addr().unwrap();
    let sh = Shared::new(lim);
    let stop = CancellationToken::new();
    tokio::spawn(serve(sock, sh.clone(), stop.clone()));
    (a, sh, stop)
}

fn txid(n: u8) -> TxId {
    [n; 12]
}

#[test]
fn crc32_known_values() {
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    assert_eq!(crc32(b""), 0);
}

/// 格式正确的 Binding 请求都回：不带属性的、带别的属性的（「必须理解」的也不看）、带对的 `FINGERPRINT` 的、正好 `MAX_REQ` 的。
#[test]
fn parse_accepts_binding_requests() {
    let t = txid(7);
    assert_eq!(parse_request(&encode_binding_request(&t)), Ok(t));
    let with = |attrs: &[(u16, &[u8])], fp: bool| encode_pkt(BINDING_REQUEST, &t, attrs, fp);
    assert_eq!(parse_request(&with(&[], true)), Ok(t));
    assert_eq!(parse_request(&with(&[(0x8022, b"chrome")], true)), Ok(t), "SOFTWARE + FINGERPRINT");
    // ICE 连通性检查的那几个（PRIORITY、USE-CANDIDATE、USERNAME、MESSAGE-INTEGRITY）、没人认识的 0x7fff：不看，照回
    let mi = [0u8; 20];
    assert_eq!(parse_request(&with(&[(0x0024, &[0, 0, 0, 1]), (0x0025, &[]), (0x0006, b"a:b"), (0x0008, &mi)], true)), Ok(t));
    assert_eq!(parse_request(&with(&[(0x7fff, b"x")], false)), Ok(t));
    // 正好 548 字节：头 20 + 一个属性 4 + 524
    let pad = vec![0u8; MAX_REQ - HEADER - 4];
    let big = with(&[(0x8000, &pad)], false);
    assert_eq!((big.len(), parse_request(&big)), (MAX_REQ, Ok(t)));
}

#[test]
fn parse_rejects_malformed() {
    let t = txid(9);
    let ok = encode_binding_request(&t).to_vec();
    let set = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut v = ok.clone();
        f(&mut v);
        v
    };
    let set_len = |v: &mut Vec<u8>, l: u16| v[2..4].copy_from_slice(&l.to_be_bytes());
    let mut resp_buf = [0u8; MAX_RESP];
    let resp_n = encode_binding_success(&t, "1.2.3.4:5".parse().unwrap(), &mut resp_buf);
    let cases: Vec<(&str, Vec<u8>, Bad)> = vec![
        ("空包", vec![], Bad::Short),
        ("19 字节", ok[..19].to_vec(), Bad::Short),
        ("超过 548", encode_pkt(BINDING_REQUEST, &t, &[(0x8000, &[0u8; MAX_REQ - HEADER - 4 + 1])], false), Bad::TooBig),
        ("首字节高位是 1（RTP、垃圾）", vec![0xAB; 100], Bad::NotStun),
        ("首字节 0x40", set(&|v| v[0] = 0x40), Bad::NotStun),
        ("indication", set(&|v| v[1] = 0x11), Bad::Type(0x0011)),
        ("成功回应", resp_buf[..resp_n].to_vec(), Bad::Type(0x0101)),
        ("错误回应", set(&|v| v[0..2].copy_from_slice(&[0x01, 0x11])), Bad::Type(0x0111)),
        ("别的方法（Allocate）", set(&|v| v[1] = 0x03), Bad::Type(0x0003)),
        ("DTLS 的 ClientHello", set(&|v| v[0..2].copy_from_slice(&[0x16, 0xfe])), Bad::Type(0x16fe)),
        ("RFC 3489（没有 cookie）", set(&|v| v[4..8].copy_from_slice(&[1, 2, 3, 4])), Bad::Cookie),
        ("长度说 4、实际 0", set(&|v| set_len(v, 4)), Bad::Length),
        ("长度说 0、实际 4", set(&|v| v.extend_from_slice(&[0x80, 0x22, 0, 0])), Bad::Length),
        (
            "长度不是 4 的倍数",
            set(&|v| {
                v.extend_from_slice(&[0x80, 0x22]);
                set_len(v, 2);
            }),
            Bad::Length,
        ),
        (
            "属性的长度越界",
            set(&|v| {
                v.extend_from_slice(&[0x80, 0x22, 0, 8, 1, 2, 3, 4]);
                set_len(v, 8);
            }),
            Bad::Attr,
        ),
        (
            "属性的长度要补齐才越界",
            set(&|v| {
                v.extend_from_slice(&[0x80, 0x22, 0, 1]);
                set_len(v, 4);
            }),
            Bad::Attr,
        ),
        (
            "FINGERPRINT 不对",
            {
                let mut v = encode_pkt(BINDING_REQUEST, &t, &[], true);
                let n = v.len();
                v[n - 1] ^= 1;
                v
            },
            Bad::Fingerprint,
        ),
        (
            "FINGERPRINT 不是最后一个",
            {
                let mut v = encode_pkt(BINDING_REQUEST, &t, &[], true);
                v.extend_from_slice(&[0x80, 0x22, 0, 0]);
                set_len(&mut v, 12);
                v
            },
            Bad::Fingerprint,
        ),
        ("FINGERPRINT 的长度不是 4", encode_pkt(BINDING_REQUEST, &t, &[(attr::FINGERPRINT, &[0; 8])], false), Bad::Fingerprint),
        // 长度 0 的 FINGERPRINT 放在最后，原来先切 4 字节的值再查长度，越界 panic
        ("FINGERPRINT 的长度是 0、在最后", zero_len_fingerprint(), Bad::Fingerprint),
        (
            "FINGERPRINT 的长度是 0、不在最后",
            encode_pkt(BINDING_REQUEST, &t, &[(attr::FINGERPRINT, &[]), (0x8022, b"x")], false),
            Bad::Fingerprint,
        ),
        ("FINGERPRINT 的长度是 1（补齐到 4）", encode_pkt(BINDING_REQUEST, &t, &[(attr::FINGERPRINT, &[0])], false), Bad::Fingerprint),
        ("FINGERPRINT 的长度是 3（补齐到 4）", encode_pkt(BINDING_REQUEST, &t, &[(attr::FINGERPRINT, &[0; 3])], false), Bad::Fingerprint),
    ];
    for (what, d, want) in cases {
        assert_eq!(parse_request(&d), Err(want), "{what}");
    }
}

/// 曾经让解析越界的包：Binding 头（长度写 4）后面只跟一个长度 0 的 `FINGERPRINT`，一共 24 字节。
fn zero_len_fingerprint() -> Vec<u8> {
    let mut d = encode_binding_request(&txid(3)).to_vec();
    d.extend_from_slice(&[0x80, 0x28, 0, 0]);
    d[2..4].copy_from_slice(&4u16.to_be_bytes());
    d
}

/// 回归：原来 `parse_request` 在这 24 字节上越界 panic（`range end index 28 out of range for slice of length 24`）。
#[test]
fn zero_len_fingerprint_is_rejected() {
    let d = zero_len_fingerprint();
    assert_eq!(d.len(), 24);
    assert_eq!(parse_request(&d), Err(Bad::Fingerprint));
}

/// 回归（真套接字）：原来一个这样的包就让收发循环 panic 退出、套接字关掉，之后谁都问不到。
/// 现在发完这个包和 `parse_rejects_malformed` 那一类坏包，监听照常：问得到，坏包只记 `bad`。
#[tokio::test]
async fn bad_packet_does_not_kill_listener() {
    let sock = bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let a = sock.local_addr().unwrap();
    let sh = Shared::new(Limits::PROD);
    let stop = CancellationToken::new();
    let h = tokio::spawn(serve(sock, sh.clone(), stop.clone()));
    let (me, got, _) = ask(a, "127.0.0.1:0".parse().unwrap()).await;
    assert_eq!(got, Ok(me), "发坏包之前问得到");
    let c = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let t = txid(4);
    let junk = [
        zero_len_fingerprint(),
        encode_pkt(BINDING_REQUEST, &t, &[(attr::FINGERPRINT, &[]), (0x8022, b"x")], false),
        encode_pkt(BINDING_REQUEST, &t, &[(attr::FINGERPRINT, &[0; 3])], false),
        encode_pkt(BINDING_REQUEST, &t, &[(0x8022, &[0; 600])], false),
        vec![0, 1, 0, 4, 0x21, 0x12, 0xA4, 0x42],
    ];
    for d in &junk {
        c.send_to(d, a).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!h.is_finished(), "收发循环退出了");
    let (me, got, ignored) = ask(a, "127.0.0.1:0".parse().unwrap()).await;
    let s = sh.n.snapshot();
    stop.cancel();
    assert_eq!(got, Ok(me), "坏包以后正常请求问不到了（ok {}、bad {}）：{ignored:?}", s[0], s[1]);
    assert_eq!((s[0], s[1]), (2, junk.len() as u64), "ok / bad");
    h.await.unwrap();
}

/// 单测里的伪随机数（splitmix64）：种子固定，失败了能照原样重现；不用 `rand` 的 API，免得跟着它的版本变。
struct Prng(u64);

impl Prng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// `0..n`
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }

    /// 长度 `0..n` 的随机字节
    fn junk(&mut self, n: usize) -> Vec<u8> {
        let len = self.below(n);
        self.bytes(len)
    }

    fn pick<T: Copy>(&mut self, v: &[T]) -> T {
        v[self.below(v.len())]
    }
}

/// 一个包走完线上处理的全过程（解析、限速、编码），不许 panic。回了的话：解析拿到的事务 ID 就是包里的，回应交给 `pa_proto::stun`
/// 解得开、地址就是来源（IPv4-mapped 还原成 IPv4）。
fn check_one(sh: &Shared, d: &[u8], from: SocketAddr, now: Instant) -> bool {
    let r = parse_request(d);
    if let Ok(t) = r {
        assert!((HEADER..=MAX_REQ).contains(&d.len()) && d[..8] == [0, 1, d[2], d[3], 0x21, 0x12, 0xA4, 0x42], "{d:02x?}");
        assert_eq!(t[..], d[8..20]);
    }
    let mut out = [0u8; MAX_RESP];
    let Some(n) = sh.handle(d, from, now, &mut out) else { return false };
    assert!(r.is_ok() && from.port() != 0, "不该回的回了：{d:02x?}");
    let (t, mapped) = parse_binding_resp(&out[..n]).unwrap();
    let want = SocketAddr::new(from.ip().to_canonical(), from.port());
    assert_eq!((t, mapped), (r.unwrap(), want));
    true
}

/// 随便一个来源：IPv4、IPv6、IPv4-mapped，偶尔端口是 0。
fn some_source(g: &mut Prng) -> SocketAddr {
    let port = if g.below(50) == 0 { 0 } else { g.next() as u16 };
    let ip: IpAddr = match g.below(3) {
        0 => Ipv4Addr::from(g.next() as u32).into(),
        1 => Ipv6Addr::from(((g.next() as u128) << 64) | g.next() as u128).into(),
        _ => Ipv4Addr::from(g.next() as u32).to_ipv6_mapped().into(),
    };
    SocketAddr::new(ip, port)
}

/// 一个「头是对的、属性乱写」的包：类型 Binding 请求、cookie 对，属性的类型（常偏向 `FINGERPRINT`）、声称的长度、
/// 实际写的字节数各随各的；头里的长度多半写成实际的（这样才走得到属性那一段），偶尔乱写。
fn messy_request(g: &mut Prng) -> Vec<u8> {
    let mut d = vec![0, 1, 0, 0, 0x21, 0x12, 0xA4, 0x42];
    d.extend(g.bytes(12));
    for _ in 0..g.below(5) {
        let any = g.next() as u16;
        let t = g.pick(&[attr::FINGERPRINT, attr::FINGERPRINT, 0x8022, attr::XOR_MAPPED_ADDRESS, 0x0006, 0x0008, any]);
        let long = g.below(600);
        let l = g.pick(&[0, 1, 2, 3, 4, 4, 5, 8, 12, 20, long]);
        d.extend(t.to_be_bytes());
        d.extend((l as u16).to_be_bytes());
        let body = match g.below(4) {
            0 => g.below(l + 8),
            _ => l.next_multiple_of(4),
        };
        d.extend(g.bytes(body));
    }
    if g.below(4) != 0 {
        d.truncate(d.len() - (d.len() - HEADER) % 4);
    }
    let len = if g.below(10) == 0 { g.next() as u16 } else { (d.len() - HEADER) as u16 };
    d[2..4].copy_from_slice(&len.to_be_bytes());
    d
}

/// fuzz 式的「不许 panic」：几万个随机的畸形包走一遍线上处理（`check_one`）。`zero_len_fingerprint` 那个包这里也会随机碰到。
/// - 格式正确的请求（带随机属性、有没有 `FINGERPRINT`）：每一种截断，头里的长度改不改都试；
/// - 合法请求随机改几个字节（改长度字段、属性的长度、`FINGERPRINT` 的值）；
/// - `messy_request`：头对、属性乱写；
/// - 纯随机字节（0 到 600 字节，一半前 8 字节写成 Binding 请求的样子）。
#[test]
fn junk_never_panics() {
    let seed = 0x5354_554e_2026_1123;
    eprintln!("种子 {seed:#x}");
    let mut g = Prng(seed);
    let t0 = Instant::now();
    let sh = Shared::new(lim(1000, 1000, u32::MAX, 64));
    let mut answered = 0u32;
    let mut zero_fp = 0u32;
    let mut n = 0u32;
    let mut run = |d: &[u8], g: &mut Prng| {
        n += 1;
        let from = some_source(g);
        answered += check_one(&sh, d, from, t0 + Duration::from_millis(n as u64)) as u32;
        if d.len() >= HEADER + 4 && d[d.len() - 4..] == [0x80, 0x28, 0, 0] {
            zero_fp += 1;
        }
    };
    // 合法请求的每一种截断
    for i in 0..40u8 {
        let attrs: Vec<(u16, Vec<u8>)> = (0..g.below(4)).map(|_| (g.pick(&[0x8022, 0x0006, 0x0024, 0x7fff]), g.junk(30))).collect();
        let refs: Vec<(u16, &[u8])> = attrs.iter().map(|(t, v)| (*t, &v[..])).collect();
        let ok = encode_pkt(BINDING_REQUEST, &txid(i), &refs, i % 2 == 0);
        assert!(check_one(&sh, &ok, "198.51.100.1:9".parse().unwrap(), t0), "合法请求没回：{ok:02x?}");
        for cut in 0..ok.len() {
            let mut d = ok[..cut].to_vec();
            run(&d, &mut g);
            if cut >= HEADER {
                d[2..4].copy_from_slice(&((cut - HEADER) as u16).to_be_bytes());
                run(&d, &mut g);
            }
        }
    }
    // 合法请求随机改几个字节
    for i in 0..30_000u32 {
        let fp = i % 2 == 0;
        let sw = g.junk(12);
        let mut d = encode_pkt(BINDING_REQUEST, &txid(i as u8), &[(0x8022, &sw)], fp);
        for _ in 0..1 + g.below(3) {
            let at = g.below(d.len());
            d[at] = match g.below(3) {
                0 => g.next() as u8,
                1 => 0,
                _ => d[at] ^ (1 << g.below(8)),
            };
        }
        run(&d, &mut g);
    }
    for _ in 0..40_000 {
        let d = messy_request(&mut g);
        run(&d, &mut g);
    }
    for _ in 0..30_000 {
        let mut d = g.junk(601);
        if d.len() >= 8 && g.below(2) == 0 {
            let len = ((d.len() - HEADER.min(d.len())) as u16).to_be_bytes();
            d[..8].copy_from_slice(&[0, 1, len[0], len[1], 0x21, 0x12, 0xA4, 0x42]);
        }
        run(&d, &mut g);
    }
    eprintln!("{n} 个包，回了 {answered} 个，最后是零长度 FINGERPRINT 的 {zero_fp} 个");
    assert!(n > 100_000 && answered > 1000 && zero_fp > 10, "随机包没覆盖到：{n} 个、回了 {answered}、零长度 FINGERPRINT {zero_fp}");
}

/// 回应交给 `pa_proto::stun` 解码（核对头、属性、`FINGERPRINT`）：地址、事务 ID 对，IPv4-mapped 显式编成 IPv4 族，长度 40 / 52。
#[test]
fn success_decodes_with_pa_proto() {
    let t: TxId = rand::random();
    let mut out = [0u8; MAX_RESP];
    let cases = [
        ("203.0.113.9:3478", "203.0.113.9:3478", 40, 0x01),
        ("[2001:db8::1234]:65535", "[2001:db8::1234]:65535", 52, 0x02),
        ("[::ffff:198.51.100.7]:1", "198.51.100.7:1", 40, 0x01),
        ("0.0.0.1:2", "0.0.0.1:2", 40, 0x01),
    ];
    for (to, want, len, fam) in cases {
        let n = encode_success(&t, to.parse().unwrap(), &mut out);
        assert_eq!((n, out[HEADER + 5]), (len, fam), "{to}");
        assert!(looks_like_stun(&out[..n]));
        let (got_t, mapped) = parse_binding_resp(&out[..n]).unwrap();
        assert_eq!((got_t, mapped), (t, want.parse().unwrap()), "{to}");
        // 带了 FINGERPRINT：最后 8 字节
        assert_eq!(&out[n - 8..n - 4], &[0x80, 0x28, 0, 4]);
    }
    // 放大倍数：回应最多是最短请求（20 字节）的 2.6 倍
    assert!(MAX_RESP * 10 <= 26 * encode_binding_request(&t).len());
}

fn lim(rate: u32, burst: u32, global: u32, sources: usize) -> Limits {
    Limits { rate, burst, global_rate: global, global_burst: global, sources }
}

fn key(s: &str) -> u128 {
    crate::source_key(s.parse().unwrap())
}

/// 每个来源：容量 40 用完就不回，按每秒 20 个补；IPv6 同一个 /64 共用一个桶，IPv4 按地址分。
#[test]
fn per_source_bucket() {
    let t0 = Instant::now();
    let ms = |n: u64| t0 + Duration::from_millis(n);
    let mut l = Limiter::new(Limits::PROD, t0);
    let a = key("198.51.100.7");
    for i in 0..40 {
        assert_eq!(l.check(a, t0), Verdict::Ok, "第 {i} 个");
    }
    assert_eq!(l.check(a, t0), Verdict::Source);
    // 别的来源不受影响
    assert_eq!(l.check(key("198.51.100.8"), t0), Verdict::Ok);
    // 50 毫秒补一个
    assert_eq!(l.check(a, ms(49)), Verdict::Source);
    assert_eq!(l.check(a, ms(50)), Verdict::Ok);
    assert_eq!(l.check(a, ms(50)), Verdict::Source);
    // 一秒 20 个，攒不过 40
    let mut n = 0;
    for _ in 0..100 {
        n += (l.check(a, ms(1050)) == Verdict::Ok) as u32;
    }
    assert_eq!(n, 20);
    let mut n = 0;
    for _ in 0..100 {
        n += (l.check(a, ms(60_000)) == Verdict::Ok) as u32;
    }
    assert_eq!(n, 40);
    // IPv6 按 /64：同一个 /64 的两个地址共用，别的 /64 另算
    let v6 = key("2001:db8:1:2::1");
    for _ in 0..40 {
        assert_eq!(l.check(v6, t0), Verdict::Ok);
    }
    assert_eq!(l.check(key("2001:db8:1:2:ffff::9"), t0), Verdict::Source);
    assert_eq!(l.check(key("2001:db8:1:3::1"), t0), Verdict::Ok);
    // IPv4-mapped 当 IPv4
    assert_eq!(l.check(key("::ffff:198.51.100.7"), ms(60_000)), Verdict::Source);
}

/// 全局：按来源限速之后再扣，用完了谁都不回，按速率补。
#[test]
fn global_bucket() {
    let t0 = Instant::now();
    let mut l = Limiter::new(lim(20, 40, 5, 64), t0);
    let v: Vec<Verdict> = (0..8u32).map(|i| l.check(i as u128, t0)).collect();
    assert_eq!(v[..5], [Verdict::Ok; 5]);
    assert_eq!(v[5..], [Verdict::Global; 3]);
    // 一个来源自己超速的不扣全局
    let mut l = Limiter::new(lim(1, 1, 5, 64), t0);
    assert_eq!(l.check(1, t0), Verdict::Ok);
    for _ in 0..10 {
        assert_eq!(l.check(1, t0), Verdict::Source);
    }
    for k in 2..6 {
        assert_eq!(l.check(k, t0), Verdict::Ok);
    }
    assert_eq!(l.check(6, t0), Verdict::Global);
    // 每秒补 5 个
    assert_eq!(l.check(7, t0 + Duration::from_millis(200)), Verdict::Ok);
    assert_eq!(l.check(8, t0 + Duration::from_millis(200)), Verdict::Global);
}

/// 来源表满了：新来源不回（不扣全局）、表里的照常；令牌回满了的来源在下一次清表时清掉，清表最多每秒一次。
#[test]
fn table_full() {
    let t0 = Instant::now();
    let ms = |n: u64| t0 + Duration::from_millis(n);
    let mut l = Limiter::new(lim(20, 40, 6, 4), t0);
    for k in 0..4 {
        assert_eq!(l.check(k, t0), Verdict::Ok);
    }
    // 第 5 个：清了一遍表，都还没回满，不回；不扣全局（全局还剩 2 个）
    assert_eq!(l.check(4, t0), Verdict::Full);
    assert_eq!(l.len(), 4);
    // 表里的照常回
    assert_eq!(l.check(0, ms(1)), Verdict::Ok);
    // 100 毫秒以后都回满了，但离上次清表不到 1 秒，不清
    assert_eq!(l.check(5, ms(100)), Verdict::Full);
    assert_eq!(l.len(), 4);
    // 满 1 秒再清：4 个都回满了，清掉，新来源进得来
    assert_eq!(l.check(5, ms(1000)), Verdict::Ok);
    assert_eq!(l.len(), 1);
    // 一直在用（没回满）的不清
    let mut l = Limiter::new(lim(20, 40, 10_000, 2), t0);
    for _ in 0..40 {
        assert_eq!(l.check(1, t0), Verdict::Ok);
    }
    assert_eq!(l.check(2, t0), Verdict::Ok);
    assert_eq!(l.check(3, ms(1000)), Verdict::Ok, "2 号一秒前只用了一个，已经回满，清掉");
    assert_eq!(l.len(), 2, "1 号用了 40 个，一秒只补 20 个，还在");
    assert_eq!(l.check(1, ms(1000)), Verdict::Ok);
}

/// 满表的内存不超过 `table_bytes(2 × 上限)`（hashbrown 一次分配好，撑满也不扩表）；线上的按 `table_bytes(TABLE_CAP)` 计入
/// 内存预算。用小上限撑满（不按线上的常量造输入），再核对一次线上的上限也是一次分配。清过表以后再填见下一个。
#[test]
fn table_memory() {
    assert_eq!(std::mem::size_of::<(u128, Bucket)>(), 32);
    for cap in [4, 100, 1000, MAX_SOURCES] {
        let t0 = Instant::now();
        let (l, peak) = crate::memtest::peak(|| {
            let mut l = Limiter::new(lim(20, 40, u32::MAX, cap), t0);
            for k in 0..cap as u128 + 50 {
                l.check(k, t0);
            }
            l
        });
        assert_eq!(l.len(), cap);
        assert!(peak <= table_bytes(2 * cap), "{cap} 个来源实际 {peak} 字节，公式 {}", table_bytes(2 * cap));
    }
    assert_eq!(table_bytes(TABLE_CAP), 8192 * 33 + 16);
}

/// 来源表墓碑的回归：线上参数，既测「整张表清光再填」6 轮，也测「每轮交错留活项、部分清表」500 轮。
/// 原来只跑 6 轮整表清空：容量从 7168 掉到 7000 还没用完 `growth_left`，一次都没触发 hashbrown 的原地整理墓碑（`rehash_in_place`）。
///
/// hashbrown 的 `capacity()` = `items + growth_left` = `init_cap - 墓碑数`：普通插入要么走空槽（容量不变），要么覆写一个墓碑
/// （容量只加 1）；只有 `growth_left` 耗到 0（此时 `before == items <= MAX_SOURCES`）触发 `rehash_in_place` 把几千个
/// 墓碑一次清零，单次 `check` 前后的容量才会从 `<= MAX_SOURCES` 直接跳回 `init_cap`（7168）。500 轮共新进约 100 万项（每两轮把整张
/// 3584 项全部换血一遍；`HashMap` 用随机哈希种子，轮末最低容量和 `rehash_in_place` 次数随种子小幅浮动），验证至少触发 4 次真正的
/// `rehash_in_place`、始终不扩表、峰值不超过一次分配的 `table_bytes(TABLE_CAP)`。`memtest::peak` 里只用栈变量。
#[test]
fn table_does_not_grow_after_sweeps() {
    let t0 = Instant::now();
    let mut caps = [0usize; 7];
    let mut fresh = [0usize; 6];
    let (_l, peak_full) = crate::memtest::peak(|| {
        let mut l = Limiter::new(Limits::PROD, t0);
        caps[0] = l.per.capacity();
        let mut k: u128 = 0;
        for round in 0..6usize {
            let now = t0 + Duration::from_millis(round as u64 * 1000);
            let mut n = 0;
            while l.check(k, now) != Verdict::Full {
                k += 1;
                n += 1;
            }
            fresh[round] = n;
            caps[round + 1] = l.per.capacity();
        }
        l
    });
    assert_eq!(fresh, [MAX_SOURCES; 6], "每轮都清空了表、新进满表那么多（不然没测到清表）");
    assert!(caps.iter().all(|&c| c <= caps[0]), "整表清后再填表扩了：{caps:?}");
    assert!(peak_full <= table_bytes(TABLE_CAP), "整表清峰值 {peak_full} 字节，超过 {}", table_bytes(TABLE_CAP));

    // 500 轮部分清表：新进项里 1/5 在整秒 `t_sweep` 插入（下一秒 `dt = 1000ms` 正好回满被清）、4/5 在 `t_sweep + 999ms` 插入
    // （下一秒 `dt = 1ms` 差一点没回满，多活一轮到下下秒才清），每项只调一次 `check`，两轮就把整张 3584 项全部换血一遍
    let (mut init_cap, mut end_min_cap, mut max_cap, mut compactions, mut total_inserted) = (0usize, usize::MAX, 0usize, 0usize, 0usize);
    let (_l2, peak_partial) = crate::memtest::peak(|| {
        let mut l = Limiter::new(Limits::PROD, t0);
        init_cap = l.per.capacity();
        let mut g = Prng(0x1650_2026_1125);
        for round in 0..500u64 {
            let t_sweep = t0 + Duration::from_millis(round * 1000);
            let t_keep = t_sweep + Duration::from_millis(999);
            let mut inserted = 0usize;
            loop {
                let k = g.next() as u128 | ((round as u128) << 64);
                let at = if inserted.is_multiple_of(5) { t_sweep } else { t_keep };
                let before = l.per.capacity();
                let v = l.check(k, at);
                let after = l.per.capacity();
                if before <= MAX_SOURCES && after == init_cap {
                    compactions += 1;
                }
                max_cap = max_cap.max(after);
                if v == Verdict::Full {
                    break;
                }
                inserted += 1;
            }
            total_inserted += inserted;
            end_min_cap = end_min_cap.min(l.per.capacity());
        }
        l
    });
    eprintln!(
        "部分清表 500 轮：共新进 {total_inserted} 项，容量初值 {init_cap}、轮末最低 {end_min_cap}、最高 {max_cap}，rehash_in_place {compactions} 次，峰值 {peak_partial} 字节"
    );
    assert!(total_inserted > 800_000, "部分清表新进太少：{total_inserted}");
    assert!(end_min_cap <= MAX_SOURCES + 512, "轮末最低容量只到 {end_min_cap}，墓碑没攒到接近 MAX_SOURCES");
    assert!(compactions >= 4, "rehash_in_place 只触发了 {compactions} 次");
    assert!(max_cap <= init_cap, "部分清表后表扩了：初值 {init_cap}，最高 {max_cap}");
    assert!(peak_partial <= table_bytes(TABLE_CAP), "部分清表峰值 {peak_partial} 字节，超过 {}", table_bytes(TABLE_CAP));
}

/// IPv6 的两张表（`/64` + `/48`）内存上界和部分清表不扩表；只开 IPv4（`Shared::for_families(..., true, false)`）时不分配 IPv6 表。
#[test]
fn v6_table_memory_and_sweeps() {
    assert_eq!(std::mem::size_of::<(u64, Bucket)>(), 24);
    assert_eq!(net48_table_bytes(NET48_TABLE_CAP), 8192 * 25 + 16);
    let (_sh_v4_only, v4_peak) = crate::memtest::peak(|| Shared::for_families(Limits::PROD, true, false));
    // Shared 本身加一张 IPv4 表：不能把 IPv6 的 464 KiB 也分配出来
    assert!(v4_peak <= table_bytes(TABLE_CAP) + 512, "只开 IPv4 时分配了 {v4_peak} 字节，超出一张 IPv4 表");

    let t0 = Instant::now();
    let (mut init64, mut init48, mut max64, mut max48, mut comp64, mut comp48) = (0, 0, 0, 0, 0usize, 0usize);
    let (_v6, peak) = crate::memtest::peak(|| {
        let mut l = V6Limiter::new(Limits::PROD, t0);
        init64 = l.per64.capacity();
        init48 = l.per48.capacity();
        let mut g = Prng(0x0159_0165);
        for round in 0..500u64 {
            let t_sweep = t0 + Duration::from_millis(round * 1000);
            let t_keep = t_sweep + Duration::from_millis(999);
            let mut n = 0usize;
            loop {
                let net48 = (g.next() & 0xFFFF_FFFF_FFFF) as u128;
                let sub = (round as u128 * 4096 + n as u128) & 0xFFFF;
                let addr = Ipv6Addr::from((net48 << 80) | (sub << 64) | 1);
                let at = if n.is_multiple_of(5) { t_sweep } else { t_keep };
                let (b64, b48) = (l.per64.capacity(), l.per48.capacity());
                let v = l.check(addr, at);
                let (a64, a48) = (l.per64.capacity(), l.per48.capacity());
                if b64 <= MAX_SOURCES && a64 == init64 {
                    comp64 += 1;
                }
                if b48 <= MAX_NET48 && a48 == init48 {
                    comp48 += 1;
                }
                max64 = max64.max(a64);
                max48 = max48.max(a48);
                if v == Verdict::Full {
                    break;
                }
                n += 1;
            }
        }
        l
    });
    let bound = table_bytes(TABLE_CAP) + net48_table_bytes(NET48_TABLE_CAP);
    eprintln!("IPv6 两张表 500 轮：rehash_in_place /64 {comp64} 次、/48 {comp48} 次，峰值 {peak} 字节");
    assert!(comp64 >= 4 && comp48 >= 4, "IPv6 表 rehash_in_place 次数不足：/64 {comp64}，/48 {comp48}");
    assert!(max64 <= init64 && max48 <= init48, "IPv6 表扩了：{max64}/{init64}，{max48}/{init48}");
    assert!(peak <= bound, "IPv6 两张表峰值 {peak} 字节，超过公式 {bound}");
}

/// 一个 IPv6 /48 下凑几百几千个 /64 灌包（不用伪造来源），不能挤掉 IPv4 用户，也不能挤掉别的 IPv6 /48，
/// 更不能把 `/64` 来源表塞满。
#[test]
fn v6_flood_does_not_starve_v4_or_other_v6() {
    let t0 = Instant::now();
    let req = encode_binding_request(&txid(1));
    let mut out = [0u8; MAX_RESP];
    // 场景 1：一个 /48 里的 500 个 /64 每个每秒发 20 个（合计 1 万/秒），持续 10 秒；
    // 同一时间 IPv4 用户和另一个 /48 的 IPv6 用户各每秒问 4 次（共 40 次），都应全部拿到回应。
    let sh = Shared::new(Limits::PROD);
    let v4_user: SocketAddr = "198.51.100.7:4000".parse().unwrap();
    let v6_other: SocketAddr = "[2001:db8:9999:1::1]:4000".parse().unwrap();
    let (mut v4_ok, mut v6_other_ok, mut atk_ok) = (0u32, 0u32, 0u32);
    for tick_50ms in 0..200u64 {
        let now = t0 + Duration::from_millis(tick_50ms * 50);
        for sub in 0..500u16 {
            let attacker = SocketAddr::new(Ipv6Addr::new(0x2001, 0x0db8, 0xabcd, sub, 0, 0, 0, 1).into(), 5000);
            atk_ok += sh.handle(&req, attacker, now, &mut out).is_some() as u32;
        }
        if tick_50ms % 5 == 0 {
            v4_ok += sh.handle(&req, v4_user, now, &mut out).is_some() as u32;
            v6_other_ok += sh.handle(&req, v6_other, now, &mut out).is_some() as u32;
        }
    }
    assert_eq!(v4_ok, 40, "IPv6 /48 灌包时 IPv4 用户 40 次只回了 {v4_ok} 次");
    assert_eq!(v6_other_ok, 40, "一个 IPv6 /48 灌包时别的 /48 40 次只回了 {v6_other_ok} 次");
    // 攻击者的整个 /48 在 10 秒里最多拿到 80（初始桶）+ 10 × 40 = 480 个回应（最后一跳是 9.95s，最多 478 个）
    assert!((470..=480).contains(&atk_ok), "攻击者的 /48 10 秒拿到了 {atk_ok} 个回应，没按 40/s + 80 限住");

    // 场景 2：一个 /48 里 4000 个不同的 /64 同时发包，第 81 个起就被 /48 桶挡掉、不进 /64 表，
    // 新 IPv4 来源和新的 IPv6 /48 都照常回。
    let sh = Shared::new(Limits::PROD);
    for sub in 0..4000u16 {
        let attacker = SocketAddr::new(Ipv6Addr::new(0x2001, 0x0db8, 0xef01, sub, 0, 0, 0, 1).into(), 5000);
        let _ = sh.handle(&req, attacker, t0, &mut out);
    }
    assert_eq!(sh.v6.as_ref().unwrap().lock().unwrap().per64.len(), V6_NET48_BURST as usize, "/48 桶耗尽以后不该继续往 /64 表里塞新项");
    for i in 0..20u8 {
        let new_v4 = SocketAddr::new(Ipv4Addr::new(203, 0, 113, 10 + i).into(), 4000);
        let new_v6 = SocketAddr::new(Ipv6Addr::new(0x2001, 0x0db8, 0x2200 + i as u16, 1, 0, 0, 0, 1).into(), 4000);
        assert!(sh.handle(&req, new_v4, t0, &mut out).is_some(), "新 IPv4 来源第 {i} 个被拒");
        assert!(sh.handle(&req, new_v6, t0, &mut out).is_some(), "新 IPv6 /48 第 {i} 个被拒");
    }
}

/// `RecvGate` 正常突发内零等待；用完以后按批睡（`batch / rate`），睡够一批又能连收 `batch` 个。
#[test]
fn recv_gate_throttles_in_batches() {
    let t0 = Instant::now();
    let mut g = RecvGate::new(RecvLim::PROD, t0);
    for i in 0..RECV_BURST {
        assert_eq!(g.take(t0), None, "第 {i} 个突发包不该睡");
    }
    let w = g.take(t0).expect("第 2001 个包应该触发按批节流");
    assert_eq!(w, Duration::from_millis(25));
    // 过了 25 毫秒攒回 500 个令牌，连收 500 个都不睡，第 501 个再睡 25 毫秒
    let t1 = t0 + Duration::from_millis(25);
    for i in 0..RECV_BATCH {
        assert_eq!(g.take(t1), None, "睡完一批后的第 {i} 个包不该睡");
    }
    assert_eq!(g.take(t1), Some(Duration::from_millis(25)));
}

/// 真套接字上被灌包（包括全是坏包）时，`serve` 用完突发就按批暂停收包、记 `throttled`，不把一整串全
/// 解析完；正在节流睡眠时收到 `stop`，照样马上退出、不拖停机。速率设成每秒 1 个（补 1 个要满 1 秒），不依赖机器负载下的毫秒级时序。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serve_pauses_on_packet_flood_and_stops_promptly() {
    let sock = bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let a = sock.local_addr().unwrap();
    let sh = Shared::new(Limits::PROD);
    let stop = CancellationToken::new();
    // burst=20、rate=1、batch=10：1 秒内绝不会补出第 21 个令牌，第 21 个包稳定触发一次约 10 秒的睡眠
    let h = tokio::spawn(serve_with(sock, sh.clone(), stop.clone(), RecvLim { rate: 1, burst: 20, batch: 10 }));
    let c = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for _ in 0..80 {
        c.send_to(b"junk-flood", a).await.unwrap();
    }
    let wait_t0 = Instant::now();
    while sh.n.snapshot()[7] == 0 && wait_t0.elapsed() < Duration::from_secs(2) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
    let s = sh.n.snapshot();
    // 前 20 个进了 handle（记 bad），第 21 个触发 throttled 睡约 10s，剩下的 59 个还在内核队列里没被解析
    assert_eq!((s[1], s[7]), (20, 1), "节流后 bad / throttled 不对：{s:?}");
    let stop_t0 = Instant::now();
    stop.cancel();
    tokio::time::timeout(Duration::from_millis(200), h).await.expect("节流睡眠中取消 stop 没及时退出").unwrap();
    assert!(stop_t0.elapsed() < Duration::from_millis(150), "停机等了 {:?}", stop_t0.elapsed());
}

/// 回环自检：进程内 STUN 应答回给客户端的就是它自己的地址（IPv4、IPv6 回环；与 `pa-link` 的交叉核对在 `pa-interop-tests`）。
#[tokio::test]
async fn pa_link_query_gets_own_address() {
    let (a, sh, stop) = start("127.0.0.1:0", Limits::PROD).await;
    let (me, got, ignored) = ask(a, "127.0.0.1:0".parse().unwrap()).await;
    assert_eq!(got, Ok(me), "{ignored:?}");
    stop.cancel();
    assert_eq!(sh.n.ok.load(Ordering::Relaxed), 1);
    match bind("[::1]:0".parse().unwrap()) {
        Ok(s) => {
            let a = s.local_addr().unwrap();
            let sh = Shared::new(Limits::PROD);
            let stop = CancellationToken::new();
            tokio::spawn(serve(s, sh, stop.clone()));
            let (me, got, ignored) = ask(a, "[::1]:0".parse().unwrap()).await;
            assert_eq!(got, Ok(me), "{ignored:?}");
            stop.cancel();
        }
        Err(e) => eprintln!("这台机器没有 IPv6 回环（{e}），只测了 IPv4"),
    }
}

/// `[::]` 设了 `IPV6_V6ONLY`：`0.0.0.0` 能绑同一个端口，IPv4 客户端从 IPv4 的监听拿到 IPv4 族的地址，IPv6 的从 IPv6 的拿。
#[tokio::test]
async fn v6only_lets_v4_share_the_port() {
    let v6 = match bind("[::]:0".parse().unwrap()) {
        Ok(s) => s,
        Err(e) => return eprintln!("这台机器开不了 IPv6 套接字（{e}），跳过"),
    };
    let port = v6.local_addr().unwrap().port();
    let v4 = bind(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), port)).expect("IPV6_V6ONLY 没设上：0.0.0.0 绑不了同一个端口");
    let sh = Shared::new(Limits::PROD);
    let stop = CancellationToken::new();
    tokio::spawn(serve(v6, sh.clone(), stop.clone()));
    tokio::spawn(serve(v4, sh.clone(), stop.clone()));
    let (me, got, _) = ask(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port), "127.0.0.1:0".parse().unwrap()).await;
    assert_eq!(got, Ok(me));
    assert!(me.is_ipv4());
    let (me, got, _) = ask(SocketAddr::new(Ipv6Addr::LOCALHOST.into(), port), "[::1]:0".parse().unwrap()).await;
    assert_eq!(got, Ok(me));
    assert_eq!(sh.n.ok.load(Ordering::Relaxed), 2);
    stop.cancel();
    // 端口被占：报错，不悄悄不开
    let busy = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let e = bind(busy.local_addr().unwrap()).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::AddrInUse);
}

/// 监听通配地址、机器上有好几个地址（Linux 的 127.0.0.0/8 都在 lo 上）：问 127.0.0.2 的，回包的来源也是 127.0.0.2
/// （pktinfo）；不然内核会挑 127.0.0.1，按来源核对的客户端会当成别人的包丢掉（与 `pa-link` 的交叉核对在 `pa-interop-tests`）。
#[cfg(target_os = "linux")]
#[tokio::test]
async fn wildcard_replies_from_the_address_asked() {
    let (a, _sh, stop) = start("0.0.0.0:0", Limits::PROD).await;
    for ip in ["127.0.0.1", "127.0.0.2", "127.1.2.3"] {
        let server = SocketAddr::new(ip.parse().unwrap(), a.port());
        let (me, got, ignored) = ask(server, "127.0.0.1:0".parse().unwrap()).await;
        assert_eq!(got, Ok(me), "问 {server}：{ignored:?}");
        assert!(ignored.is_empty(), "问 {server}：{ignored:?}");
    }
    stop.cancel();
}

/// 真套接字上的限速和丢包：一个来源连发 60 个，只回容量那么多（加上发的这段时间补的）；格式不对的一个都不回。
/// 每发 10 个让一下，让应答把接收队列读空（接收缓冲 `SOCK_BUF`，60 个小包一起排着可能被内核丢掉几个，计数就对不上了）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn burst_and_garbage_over_the_wire() {
    let (a, sh, stop) = start("127.0.0.1:0", Limits::PROD).await;
    let c = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let t0 = std::time::Instant::now();
    for i in 0..60u8 {
        c.send_to(&encode_binding_request(&txid(i)), a).await.unwrap();
        if i % 10 == 9 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
    let sent_ms = t0.elapsed().as_millis() as u32;
    let mut got = std::collections::HashSet::new();
    let mut buf = [0u8; 1500];
    while let Ok(Ok((n, _))) = tokio::time::timeout(Duration::from_millis(300), c.recv_from(&mut buf)).await {
        let (t, mapped) = parse_binding_resp(&buf[..n]).unwrap();
        assert_eq!(mapped, c.local_addr().unwrap());
        got.insert(t);
    }
    let n = got.len() as u32;
    assert!((40..=41 + sent_ms * 20 / 1000).contains(&n), "回了 {n} 个（发用了 {sent_ms} 毫秒）");
    let s = sh.n.snapshot();
    assert_eq!((s[0], s[2]), (n as u64, 60 - n as u64), "ok / limited");
    // 格式不对的：不回、只计数
    let mut resp_buf = [0u8; MAX_RESP];
    let resp_n = encode_binding_success(&txid(1), "1.2.3.4:5".parse().unwrap(), &mut resp_buf);
    let junk: Vec<Vec<u8>> = vec![
        vec![],
        vec![0xAB; 64],
        resp_buf[..resp_n].to_vec(),
        {
            let mut v = encode_binding_request(&txid(2)).to_vec();
            v[4] = 0;
            v
        },
        vec![0u8; MAX_REQ + 100],
    ];
    for d in &junk {
        c.send_to(d, a).await.unwrap();
    }
    assert!(tokio::time::timeout(Duration::from_millis(300), c.recv_from(&mut buf)).await.is_err(), "格式不对的也回了");
    assert_eq!(sh.n.snapshot()[1], junk.len() as u64, "bad");
    stop.cancel();
}

/// 停机：`stop` 一取消，收发循环马上退出、套接字关掉（同一个端口马上能再绑）。
#[tokio::test]
async fn stops_on_cancel() {
    let sock = bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let a = sock.local_addr().unwrap();
    let stop = CancellationToken::new();
    let h = tokio::spawn(serve(sock, Shared::new(Limits::PROD), stop.clone()));
    stop.cancel();
    tokio::time::timeout(Duration::from_secs(1), h).await.expect("取消以后一秒内没退出").unwrap();
    bind(a).expect("退出以后端口还占着");
}

/// 收发循环不是因为停机退出的（panic、自己返回）记一行 `stun_err`（`op` 是 `serve`，带原因）；停机退出的不记。
#[tokio::test]
async fn watch_reports_unexpected_exit() {
    let dir = crate::testutil::TempDir::new("pa-hub-stun-test");
    let path = dir.file("ev.jsonl");
    let ev = Events::open(&path).unwrap();
    let a: SocketAddr = "127.0.0.1:3478".parse().unwrap();
    let stop = CancellationToken::new();
    watch(a, tokio::spawn(async { panic!("测试用的 panic") }), stop.clone(), ev.clone()).await;
    watch(a, tokio::spawn(async {}), stop.clone(), ev.clone()).await;
    // 停机：真的收发循环，`stop` 取消以后退出，不记
    let sock = bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let h = tokio::spawn(serve(sock, Shared::new(Limits::PROD), stop.clone()));
    stop.cancel();
    tokio::time::timeout(Duration::from_secs(1), watch(a, h, stop.clone(), ev.clone())).await.expect("停机以后 watch 没返回");
    let l: Vec<serde_json::Value> = std::fs::read_to_string(&path).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(l.len(), 2, "{l:?}");
    for v in &l {
        assert_eq!((v["ev"].as_str(), v["op"].as_str(), v["addr"].as_str()), (Some("stun_err"), Some("serve"), Some("127.0.0.1:3478")));
    }
    assert_eq!(l[0]["err"], "收发循环 panic：测试用的 panic");
    assert_eq!(l[1]["err"], "收发循环退出了");
}

/// 事件：每个周期记一行增量（没变化不记），停机时把剩下的记掉。
#[tokio::test]
async fn report_logs_deltas() {
    let dir = crate::testutil::TempDir::new("pa-hub-stun-test");
    let path = dir.file("ev.jsonl");
    let ev = Events::open(&path).unwrap();
    let sh = Shared::new(Limits::PROD);
    let stop = CancellationToken::new();
    let h = tokio::spawn(report(sh.clone(), ev, stop.clone(), Duration::from_millis(100)));
    let lines = || -> Vec<serde_json::Value> {
        std::fs::read_to_string(&path).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
    };
    let mut out = [0u8; MAX_RESP];
    let from: SocketAddr = "198.51.100.7:4000".parse().unwrap();
    let now = Instant::now();
    assert!(sh.handle(&encode_binding_request(&txid(1)), from, now, &mut out).is_some());
    assert!(sh.handle(b"junk", from, now, &mut out).is_none());
    assert!(sh.handle(&encode_binding_request(&txid(2)), "198.51.100.7:0".parse().unwrap(), now, &mut out).is_none(), "端口 0");
    bump(&sh.n.ok);
    tokio::time::sleep(Duration::from_millis(350)).await;
    let l = lines();
    assert_eq!(l.len(), 1, "后面两个周期没变化，不该再记：{l:?}");
    assert_eq!(
        (l[0]["ev"].as_str(), l[0]["ok"].as_u64(), l[0]["bad"].as_u64(), l[0]["limited"].as_u64(), l[0]["throttled"].as_u64()),
        (Some("stun"), Some(1), Some(2), Some(0), Some(0))
    );
    bump(&sh.n.ok);
    bump(&sh.n.limited);
    bump(&sh.n.throttled);
    stop.cancel();
    h.await.unwrap();
    let l = lines();
    assert_eq!(l.len(), 2, "{l:?}");
    assert_eq!(
        (l[1]["ok"].as_u64(), l[1]["limited"].as_u64(), l[1]["bad"].as_u64(), l[1]["throttled"].as_u64()),
        (Some(1), Some(1), Some(0), Some(1))
    );
}

#[test]
fn listen_flag() {
    assert_eq!(parse_listen(""), Ok(vec![]));
    assert_eq!(parse_listen(" , "), Ok(vec![]));
    let want: Vec<SocketAddr> = vec!["0.0.0.0:3478".parse().unwrap(), "[::]:3478".parse().unwrap()];
    assert_eq!(parse_listen("0.0.0.0:3478,[::]:3478"), Ok(want.clone()));
    assert_eq!(parse_listen(" 0.0.0.0:3478 , [::]:3478 ,"), Ok(want));
    for bad in ["0.0.0.0", "::", ":::3478", "stun.example.com:3478", "localhost:3478", "0.0.0.0:3478,0.0.0.0:3478", "1.2.3.4:99999"] {
        assert!(parse_listen(bad).is_err(), "{bad}");
    }
}

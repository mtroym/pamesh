//! sans-IO 核心的单测（假时间、假的中继端口）。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use super::*;
use crate::turn::auth::{NonceCheck, Nonces, UserErr};
use crate::turn::frame::{Deframer, FrameErr, MAX_FRAME};
use crate::turn::msg::Bad;
use crate::turn::peer::Deny;
use crate::turn::server::{C, CHAN_COOLDOWN, CHAN_LIFETIME, MAX_CHANS, MAX_PERMS, PERM_LIFETIME, TCP_IDLE};

// —— 编解码 ——

#[test]
fn msg_type_roundtrip() {
    // RFC 8656 §17 / RFC 8489 §5 的几个已知值
    assert_eq!(msg::msg_type(method::BINDING, Class::Request), 0x0001);
    assert_eq!(msg::msg_type(method::BINDING, Class::Success), 0x0101);
    assert_eq!(msg::msg_type(method::ALLOCATE, Class::Request), 0x0003);
    assert_eq!(msg::msg_type(method::ALLOCATE, Class::Error), 0x0113);
    assert_eq!(msg::msg_type(method::SEND, Class::Indication), 0x0016);
    assert_eq!(msg::msg_type(method::DATA, Class::Indication), 0x0017);
    assert_eq!(msg::msg_type(method::CHANNEL_BIND, Class::Success), 0x0109);
    for m in [1u16, 3, 4, 6, 7, 8, 9, 0x0FFF, 0x0ABC] {
        for c in [Class::Request, Class::Indication, Class::Success, Class::Error] {
            let d = Builder::new(m, c, &[1; 12]).finish();
            let p = msg::parse(&d).unwrap();
            assert_eq!((p.method, p.class), (m, c));
        }
    }
}

#[test]
fn parse_rejects_malformed() {
    let t = [5u8; 12];
    let ok = build(method::ALLOCATE, &t, &[rt(17)], None, false);
    assert!(msg::parse(&ok).is_ok());
    let set = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut v = ok.clone();
        f(&mut v);
        v
    };
    let cases: Vec<(&str, Vec<u8>, Bad)> = vec![
        ("19 字节", ok[..19].to_vec(), Bad::Short),
        ("太长", vec![0; msg::MAX_MSG + 1], Bad::TooBig),
        ("首字节高位", set(&|v| v[0] = 0x40), Bad::NotStun),
        ("没有 cookie", set(&|v| v[4] = 0), Bad::Cookie),
        ("长度不对", set(&|v| v[3] = 4), Bad::Length),
        ("长度不是 4 的倍数", set(&|v| v[3] = 9), Bad::Length),
        ("属性越界", set(&|v| v[22..24].copy_from_slice(&[0, 9])), Bad::Attr),
        (
            "MI 不是 20 字节",
            {
                let mut b = Builder::new(method::ALLOCATE, Class::Request, &t);
                b.attr(attr::MESSAGE_INTEGRITY, &[0; 16]);
                b.finish()
            },
            Bad::Integrity,
        ),
        (
            "FINGERPRINT 不对",
            {
                let mut v = build(method::ALLOCATE, &t, &[rt(17)], None, true);
                let n = v.len();
                v[n - 1] ^= 1;
                v
            },
            Bad::Fingerprint,
        ),
        (
            "FINGERPRINT 不是最后一个",
            {
                let mut b = Builder::new(method::ALLOCATE, Class::Request, &t);
                b.fingerprint().attr(0x8022, b"x");
                b.finish()
            },
            Bad::Fingerprint,
        ),
        (
            "属性太多",
            {
                let mut b = Builder::new(method::ALLOCATE, Class::Request, &t);
                for _ in 0..=msg::MAX_ATTRS {
                    b.attr(0x8022, b"");
                }
                b.finish()
            },
            Bad::TooMany,
        ),
    ];
    for (what, d, want) in cases {
        assert_eq!(msg::parse(&d).err(), Some(want), "{what}");
    }
}

/// MI 之后的属性（除了 FINGERPRINT）不看：MI 不盖住它们，改了也不影响验证。
#[test]
fn attrs_after_integrity_are_ignored() {
    let t = txid();
    let key = [3u8; 16];
    let mut b = Builder::new(method::REFRESH, Class::Request, &t);
    b.attr(attr::LIFETIME, &[0, 0, 0, 9]).integrity(&key).attr(attr::LIFETIME, &[0, 0, 0, 0]).attr(attr::DONT_FRAGMENT, &[]);
    let d = b.finish();
    let m = msg::parse(&d).unwrap();
    assert!(msg::check_mi(&m, &key));
    assert_eq!(m.get(attr::LIFETIME), Some(&[0, 0, 0, 9][..]));
    assert!(!m.has(attr::DONT_FRAGMENT));
    assert!(!msg::check_mi(&m, &[4u8; 16]), "错的密钥");
}

/// 零依赖 RFC 5769 §2.2（IPv4）与 §2.3（IPv6）官方测试向量核对 `MESSAGE-INTEGRITY`（`ring::hmac` + 常数时间比较）
/// 与 `FINGERPRINT`（CRC-32），以及 `Builder::integrity` + `Builder::fingerprint` 长期凭据闭环（与 `rtc-stun` 的交叉核对
/// 位于独立 crate `pa-interop-tests`）。
#[test]
fn integrity_and_fingerprint_match_rfc5769_vectors() {
    fn unhex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }
    let key = b"VOkJxbRl1RmTxUk/WvJxBt";
    let txid = [0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae];
    // RFC 5769 §2.2（192.0.2.1:32853）与 §2.3（[2001:db8:1234:5678:11:2233:4455:6677]:32853）
    let vectors = [
        (
            unhex(
                "01 01 00 3c 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86 fa 87 df ae
                 80 22 00 0b 74 65 73 74 20 76 65 63 74 6f 72 20
                 00 20 00 08 00 01 a1 47 e1 12 a6 43
                 00 08 00 14 2b 91 f5 99 fd 9e 90 c3 8c 74 89 f9 2a f9 ba 53 f0 6b e7 d7
                 80 28 00 04 c0 7d 4c 96",
            ),
            sa("192.0.2.1:32853"),
        ),
        (
            unhex(
                "01 01 00 48 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86 fa 87 df ae
                 80 22 00 0b 74 65 73 74 20 76 65 63 74 6f 72 20
                 00 20 00 14 00 02 a1 47 01 13 a9 fa a5 d3 f1 79 bc 25 f4 b5 be d2 b9 d9
                 00 08 00 14 a3 82 95 4e 4b e6 7b f1 17 84 c9 7c 82 92 c2 75 bf e3 ed 41
                 80 28 00 04 c8 fb 0b 4c",
            ),
            sa("[2001:db8:1234:5678:11:2233:4455:6677]:32853"),
        ),
    ];
    for (raw, want_addr) in vectors {
        let p = msg::parse(&raw).unwrap();
        assert_eq!((p.class, p.method, p.txid, p.fingerprint), (Class::Success, method::BINDING, txid, true));
        assert_eq!(msg::decode_xor(p.get(attr::XOR_MAPPED_ADDRESS).unwrap(), &p.txid), Some(want_addr));
        assert!(msg::check_mi(&p, key), "RFC 5769 MI 应通过");
        assert!(!msg::check_mi(&p, b"VOkJxbRl1RmTxUk/WvJxBu"), "差一字节密钥必须失败");
        let mut tampered = raw.clone();
        let mi_pos = p.mi.unwrap() + 4;
        tampered[mi_pos] ^= 0x01;
        // 重算尾部 FINGERPRINT 以便 parse 通过、专门验证 MI 篡改检出
        let fp_pos = tampered.len() - 8;
        let crc = pa_proto::stun::crc32(&tampered[..fp_pos]) ^ pa_proto::stun::FINGERPRINT_XOR;
        tampered[fp_pos + 4..].copy_from_slice(&crc.to_be_bytes());
        let p2 = msg::parse(&tampered).unwrap();
        assert!(!msg::check_mi(&p2, key), "篡改 MI 单比特必须失败");
    }
    // Builder 长期凭据闭环 + 负例
    let ltk = auth::long_term_key("1700003600:alice", REALM, "7j3SUT94IiItgR2zNnbMF0MUJq8=");
    let mut b = Builder::new(method::ALLOCATE, Class::Success, &txid);
    b.xor_addr(attr::XOR_RELAYED_ADDRESS, sa("1.2.3.4:50000")).u32(attr::LIFETIME, 600).integrity(&ltk).fingerprint();
    let built = b.finish();
    let p = msg::parse(&built).unwrap();
    assert!(p.fingerprint && msg::check_mi(&p, &ltk));
    let mut wrong_ltk = ltk;
    wrong_ltk[15] ^= 1;
    assert!(!msg::check_mi(&p, &wrong_ltk));
}

/// TURN REST 的密码和长期凭据的密钥：和 Python 的 hmac / hashlib 算的一样（独立实现的向量）。
#[test]
fn credential_vectors() {
    let s = Secret::new(SECRET);
    assert_eq!(auth::password(&s, "1700003600:alice"), "7j3SUT94IiItgR2zNnbMF0MUJq8=");
    assert_eq!(
        hex::encode(auth::long_term_key("1700003600:alice", REALM, "7j3SUT94IiItgR2zNnbMF0MUJq8=")),
        "b1145123125dc079427cdc229e65a320"
    );
    let c = auth::issue(&s, "alice", 1_700_000_000, auth::MAX_TTL).unwrap();
    assert_eq!(c.username, "1700000600:alice");
    assert_eq!(c.password, auth::password(&s, "1700000600:alice"));
    // PAR2 `<net_id>.<fpr>` 成员名（81 字节）能签发、能解析
    let net_id = "0123456789abcdef";
    let fpr_hex = "ab".repeat(32);
    let par2_member = format!("{net_id}.{fpr_hex}");
    assert_eq!(par2_member.len(), 81);
    let cp = auth::issue(&s, &par2_member, 1_700_000_000, auth::MAX_TTL).unwrap();
    assert_eq!(cp.username, format!("1700000600:{par2_member}"));
    assert_eq!(auth::parse_par2_member(&par2_member), Some((net_id, pa_e2e::Fpr([0xab; 32]))));
    assert_eq!(auth::parse_par2_member("short.ab"), None);
    assert_eq!(auth::parse_par2_member(&format!("{net_id}.{}", "AB".repeat(32))), None);
    assert_eq!(auth::parse_par2_member(&format!("{net_id}.{fpr_hex}.extra")), None);
    assert!(auth::issue(&s, "bad:member", 0, Duration::from_secs(60)).is_err());
    assert!(auth::issue(&s, "", 0, Duration::from_secs(60)).is_err());
    assert!(auth::issue(&s, "a", 0, auth::MAX_TTL + Duration::from_secs(1)).is_err());
    assert!(format!("{s:?}").contains("字节") && !format!("{s:?}").contains("0123"), "Debug 不打印密钥");
}

#[test]
fn username_rules() {
    let now = 1_700_000_000;
    assert_eq!(auth::MAX_TTL, Duration::from_secs(600));
    assert_eq!(auth::MAX_MEMBER, 96);
    assert_eq!(auth::parse_username("1700000060:alice", now), Ok((1700000060, "alice")));
    assert_eq!(auth::parse_username("1700000600:a.b_c-D9", now), Ok((1700000600, "a.b_c-D9")));
    let par2_user = format!("1700000600:{}.{}", "0123456789abcdef", "ff".repeat(32));
    assert!(auth::parse_username(&par2_user, now).is_ok());
    let bad = [
        ("alice", UserErr::Format),
        (":alice", UserErr::Format),
        ("1700000060:", UserErr::Format),
        ("17x0000060:alice", UserErr::Format),
        ("+1700000060:alice", UserErr::Format),
        ("1700000060:al:ice", UserErr::Format),
        ("1700000060:al ice", UserErr::Format),
        ("99999999999999999999999:alice", UserErr::Format),
        ("1700000000:alice", UserErr::Expired),
        ("1699999999:alice", UserErr::Expired),
        ("1700000601:alice", UserErr::TooFar),
    ];
    for (u, e) in bad {
        assert_eq!(auth::parse_username(u, now), Err(e), "{u}");
    }
    let long = format!("1700000060:{}", "a".repeat(auth::MAX_MEMBER + 1));
    assert_eq!(auth::parse_username(&long, now), Err(UserErr::Format));
}

#[test]
fn nonce_rules() {
    let n = Nonces::new([9; 32], auth::NONCE_LIFE);
    let a = sa("9.9.9.9:1000");
    let x = n.make(100, a);
    assert_eq!(x.len(), 24);
    assert_eq!(n.check(x.as_bytes(), 100, a), NonceCheck::Ok);
    assert_eq!(n.check(x.as_bytes(), 699, a), NonceCheck::Ok);
    assert_eq!(n.check(x.as_bytes(), 700, a), NonceCheck::Stale, "600 秒过期");
    assert_eq!(n.check(x.as_bytes(), 100, sa("9.9.9.9:1001")), NonceCheck::Bad, "换了端口");
    assert_eq!(n.check(x.as_bytes(), 100, sa("9.9.9.8:1000")), NonceCheck::Bad, "换了 IP");
    let mut y = x.clone().into_bytes();
    y[23] = if y[23] == b'0' { b'1' } else { b'0' };
    assert_eq!(n.check(&y, 100, a), NonceCheck::Bad, "改了 MAC");
    let mut z = x.clone().into_bytes();
    z[7] = if z[7] == b'0' { b'1' } else { b'0' };
    assert_eq!(n.check(&z, 100, a), NonceCheck::Bad, "改了时刻");
    for junk in [&b""[..], b"zz", "é".repeat(12).as_bytes(), &[0xff; 24]] {
        assert_eq!(n.check(junk, 100, a), NonceCheck::Bad);
    }
    assert_eq!(Nonces::new([8; 32], auth::NONCE_LIFE).check(x.as_bytes(), 100, a), NonceCheck::Bad, "别的密钥（重启以后）");
}

// —— Allocate ——

#[test]
fn allocate_flow() {
    let mut h = H::new();
    let mut c = Cli::new(&h, udp(1), "alice");
    // 不带认证：401，有 REALM 和 NONCE，没有 MI；请求带了 FINGERPRINT 的回应也带
    let t = txid();
    let r = resp(&only(h.send(c.five, &build(method::ALLOCATE, &t, &[rt(17)], None, true)), c.five), None);
    assert_eq!((r.class, r.code, r.mi, r.fingerprint), (Class::Error, Some(401), None, true));
    assert_eq!(r.get(attr::REALM), Some(REALM.as_bytes()));
    c.nonce = String::from_utf8(r.get(attr::NONCE).unwrap().to_vec()).unwrap();
    let r = c.call(&mut h, method::ALLOCATE, |_| vec![rt(17)]);
    assert_eq!((r.class, r.mi), (Class::Success, Some(true)));
    let relayed = r.addr(attr::XOR_RELAYED_ADDRESS);
    assert_eq!(relayed.ip(), IpAddr::V4(PUB));
    assert!((PORTS.0..=PORTS.1).contains(&relayed.port()));
    assert_eq!(r.addr(attr::XOR_MAPPED_ADDRESS), c.five.from);
    assert_eq!(r.lifetime(), 600);
    assert_eq!(h.p.open.iter().copied().collect::<Vec<_>>(), vec![relayed.port()]);
    assert_eq!((h.s.allocs(), h.s.n.get(C::AllocOk), h.s.n.get(C::E401)), (1, 1, 1));
}

#[test]
fn allocate_retransmit_and_mismatch() {
    let mut h = H::new();
    let mut c = Cli::new(&h, udp(1), "alice");
    c.hello(&mut h);
    let t = txid();
    let d = build(method::ALLOCATE, &t, &[rt(17)], Some(&c), false);
    let a = resp(&only(h.send(c.five, &d), c.five), Some(&c.key()));
    // 同一个事务 ID 重发（UDP 丢了回应）：回一样的成功，不多分配
    let b = resp(&only(h.send(c.five, &d), c.five), Some(&c.key()));
    assert_eq!(a.class, Class::Success);
    assert_eq!(a.addr(attr::XOR_RELAYED_ADDRESS), b.addr(attr::XOR_RELAYED_ADDRESS));
    assert_eq!((h.s.allocs(), h.p.open.len()), (1, 1));
    // 新的事务 ID：437
    c.err(&mut h, method::ALLOCATE, 437, |_| vec![rt(17)]);
    assert_eq!(h.s.allocs(), 1);
}

#[test]
fn allocate_errors() {
    let rtok = (attr::RESERVATION_TOKEN, vec![0; 8]);
    let even = (attr::EVEN_PORT, vec![0x80]);
    let raf = |f: u8| (attr::REQUESTED_ADDRESS_FAMILY, vec![f, 0, 0, 0]);
    let aaf = (attr::ADDITIONAL_ADDRESS_FAMILY, vec![2, 0, 0, 0]);
    type Attrs = Vec<(u16, Vec<u8>)>;
    let cases: Vec<(&str, Attrs, u16)> = vec![
        ("没有 REQUESTED-TRANSPORT", vec![], 400),
        ("REQUESTED-TRANSPORT 长度不对", vec![(attr::REQUESTED_TRANSPORT, vec![17])], 400),
        ("TCP 中继（RFC 6062）", vec![rt(6)], 442),
        ("DONT-FRAGMENT", vec![rt(17), (attr::DONT_FRAGMENT, vec![])], 420),
        ("不认识的必须理解属性", vec![rt(17), (0x7001, vec![1])], 420),
        ("RESERVATION-TOKEN", vec![rt(17), rtok.clone()], 508),
        ("RESERVATION-TOKEN + EVEN-PORT", vec![rt(17), rtok.clone(), even.clone()], 400),
        ("RESERVATION-TOKEN + REQUESTED-ADDRESS-FAMILY", vec![rt(17), rtok, raf(1)], 400),
        ("EVEN-PORT", vec![rt(17), even], 508),
        ("REQUESTED-ADDRESS-FAMILY IPv6", vec![rt(17), raf(2)], 440),
        ("REQUESTED-ADDRESS-FAMILY 没这个族", vec![rt(17), raf(9)], 440),
        ("REQUESTED-ADDRESS-FAMILY + ADDITIONAL-ADDRESS-FAMILY", vec![rt(17), raf(1), aaf.clone()], 400),
        ("LIFETIME 长度不对", vec![rt(17), (attr::LIFETIME, vec![0, 1])], 400),
    ];
    for (what, attrs, code) in cases {
        let mut h = H::new();
        let mut c = Cli::new(&h, udp(1), "alice");
        c.hello(&mut h);
        let r = c.err(&mut h, method::ALLOCATE, code, |_| attrs.clone());
        assert_eq!(r.mi, Some(true), "{what}：认证过的错误回应带 MI");
        if code == 420 {
            assert!(r.unknown().iter().all(|t| *t == attr::DONT_FRAGMENT || *t == 0x7001), "{what}: {:?}", r.unknown());
        }
        assert_eq!((h.s.allocs(), h.p.open.len()), (0, 0), "{what}");
    }
    // 能分的：IPv4 的 REQUESTED-ADDRESS-FAMILY、只带 ADDITIONAL-ADDRESS-FAMILY（不理它，照常分 IPv4）、可以不理解的属性
    for attrs in [vec![rt(17), raf(1)], vec![rt(17), aaf], vec![rt(17), (0x8022, b"chrome".to_vec())]] {
        let mut h = H::new();
        let mut c = Cli::new(&h, udp(1), "alice");
        c.hello(&mut h);
        c.ok(&mut h, method::ALLOCATE, |_| attrs.clone());
    }
}

// —— 认证 ——

#[test]
fn auth_failures() {
    let mut h = H::new();
    let mut c = Cli::new(&h, udp(1), "alice");
    c.hello(&mut h);
    let good = c.nonce.clone();
    let send = |h: &mut H, c: &Cli, d: Vec<u8>| resp(&only(h.send(c.five, &d), c.five), Some(&c.key()));
    let unauth = |h: &mut H, c: &Cli, code: u16, what: &str| {
        let r = send(h, c, build(method::ALLOCATE, &txid(), &[rt(17)], Some(c), false));
        assert_eq!((r.class, r.code, r.mi), (Class::Error, Some(code), None), "{what}");
        r
    };
    // 错密码
    let mut w = Cli { pass: "x".repeat(28), ..Cli::new(&h, udp(1), "alice") };
    w.nonce = good.clone();
    unauth(&mut h, &w, 401, "错密码");
    // 过期的用户名（密码按它算是对的）
    let s = Secret::new(SECRET);
    let mut e = Cli::new(&h, udp(1), "alice");
    e.user = format!("{}:alice", h.unix());
    e.pass = auth::password(&s, &e.user);
    e.nonce = good.clone();
    unauth(&mut h, &e, 401, "过期");
    // 到期太远
    e.user = format!("{}:alice", h.unix() + auth::MAX_TTL.as_secs() + 10);
    e.pass = auth::password(&s, &e.user);
    unauth(&mut h, &e, 401, "到期太远");
    // 格式不对
    e.user = "alice".into();
    e.pass = auth::password(&s, &e.user);
    unauth(&mut h, &e, 401, "没有到期时间");
    // 错 realm
    let mut r = Cli::new(&h, udp(1), "alice");
    r.realm = "other".into();
    r.nonce = good.clone();
    unauth(&mut h, &r, 401, "错 realm");
    // 改过的 NONCE：438，带新的 NONCE
    let mut n = Cli::new(&h, udp(1), "alice");
    n.nonce = format!("{}{}", &good[..23], if good.ends_with('0') { '1' } else { '0' });
    let x = unauth(&mut h, &n, 438, "改过的 NONCE");
    assert!(x.get(attr::NONCE).is_some() && x.get(attr::REALM).is_some());
    // 缺 NONCE：400，不带 REALM / NONCE
    let mut b = Builder::new(method::ALLOCATE, Class::Request, &txid());
    b.attr(attr::REQUESTED_TRANSPORT, &[17, 0, 0, 0]).attr(attr::USERNAME, c.user.as_bytes()).attr(attr::REALM, REALM.as_bytes());
    b.integrity(&c.key());
    let x = send(&mut h, &c, b.finish());
    assert_eq!((x.code, x.get(attr::NONCE)), (Some(400), None));
    // 只有 MESSAGE-INTEGRITY-SHA256（我们不支持）：当没认证，401
    let mut b = Builder::new(method::ALLOCATE, Class::Request, &txid());
    b.attr(attr::REQUESTED_TRANSPORT, &[17, 0, 0, 0]).attr(attr::USERNAME, c.user.as_bytes()).attr(attr::REALM, REALM.as_bytes());
    b.attr(attr::NONCE, good.as_bytes()).attr(attr::MESSAGE_INTEGRITY_SHA256, &[0; 32]);
    assert_eq!(send(&mut h, &c, b.finish()).code, Some(401));
    // MI 盖住的内容被改了
    let mut d = build(method::ALLOCATE, &txid(), &[u32a(attr::LIFETIME, 600), rt(17)], Some(&c), false);
    d[27] = 1;
    assert_eq!(send(&mut h, &c, d).code, Some(401));
    assert_eq!(h.s.allocs(), 0);
    assert!(h.s.n.get(C::BadMi) >= 2 && h.s.n.get(C::BadUser) == 3 && h.s.n.get(C::BadRealm) == 1, "{:?}", h.s.n.snapshot());
    // 都没影响正常的
    c.ok(&mut h, method::ALLOCATE, |_| vec![rt(17)]);
}

/// 同一个来源连发大量认证失败的请求（比如拿到真 NONCE 后狂刷错密码），超速以后在算哈希之前直接按限速丢弃，
/// 不再每个包白算 4 次哈希（`BadMi` 停在失败桶的突发上限内；失败桶和未认证桶分开，hello 用的是未认证桶）；同时已有
/// 分配上的合法请求不受单源未认证桶耗尽影响。
#[test]
fn auth_failures_rate_limited_before_hashing() {
    let mut h = H::new();
    let mut w = Cli::new(&h, udp(1), "alice");
    w.hello(&mut h); // 用的是未认证桶，失败桶还是满的 40 个
    w.pass = "wrong-password-0123456789".into();
    let mut replies = 0;
    for _ in 0..100 {
        let d = build(method::ALLOCATE, &txid(), &[rt(17)], Some(&w), false);
        if !h.send(w.five, &d).is_empty() {
            replies += 1;
        }
    }
    assert_eq!(replies, 40, "失败桶容量 40，错密码最多回 40 个 401");
    assert_eq!(h.s.n.get(C::BadMi), 40, "超速后的 60 个错密码请求应在算哈希前被限速拦下，不应再进 BadMi");
    assert_eq!(h.s.hashes.nonce, 40, "超速后的请求连 NONCE 的 MAC 都不算");
    assert_eq!(h.s.n.get(C::Limited), 60);

    // 已有分配的客户端即使单源未认证桶被伪造 Binding 打空，合法的 Refresh / CreatePermission 照样不限速通过
    let mut good = Cli::new(&h, udp(2), "bob");
    good.allocate(&mut h);
    let bind = build(method::BINDING, &txid(), &[], None, false);
    for _ in 0..80 {
        h.send(good.five, &bind);
    }
    for _ in 0..50 {
        good.ok(&mut h, method::REFRESH, |_| vec![]);
    }
}

/// 测跨 NONCE 过期（需要凭据比 NONCE 活得久）时用的测试辅助：放宽本用例的 `cred_max_ttl`。
fn long_cred_cli(h: &H, five: Five, member: &str, ttl: Duration) -> Cli {
    let s = Secret::new(SECRET);
    let user = format!("{}:{member}", h.unix() + ttl.as_secs());
    let pass = auth::password(&s, &user);
    Cli { five, user, pass, realm: REALM.into(), nonce: String::new() }
}

/// NONCE 过期：438 带新的，换上就过；截下来的请求从别的来源重放：438（NONCE 绑着来源），不分配。
#[test]
fn stale_nonce_and_replay() {
    let mut g = cfg();
    g.cred_max_ttl = Duration::from_secs(3600);
    let mut h = H::with(g);
    let mut c = long_cred_cli(&h, udp(1), "alice", Duration::from_secs(3600));
    c.hello(&mut h);
    let d = build(method::ALLOCATE, &txid(), &[rt(17)], Some(&c), false);
    // 别的来源重放
    for other in [udp(2), Five { from: sa("9.9.9.1:40002"), ..udp(1) }, tcp(1, 1)] {
        let r = resp(&only(h.send(other, &d), other), None);
        assert_eq!(r.code, Some(438), "{other:?}");
    }
    assert_eq!(h.s.allocs(), 0);
    // 过期
    h.wait(auth::NONCE_LIFE);
    let r = resp(&only(h.send(c.five, &d), c.five), None);
    assert_eq!((r.code, r.mi), (Some(438), None));
    c.nonce = String::from_utf8(r.get(attr::NONCE).unwrap().to_vec()).unwrap();
    c.ok(&mut h, method::ALLOCATE, |_| vec![rt(17), u32a(attr::LIFETIME, 3600)]);
    // 分配以后 NONCE 过期：这个 5 元组上有分配，照样认（rtc-turn 收到 Refresh 的 438 不重发，见 `Server::authenticate`），
    // MESSAGE-INTEGRITY 还是要对
    h.wait(auth::NONCE_LIFE);
    c.ok(&mut h, method::REFRESH, |_| vec![]);
    c.ok(&mut h, method::CREATE_PERMISSION, |t| vec![xpeer(t, "8.8.8.8:1")]);
    let mut bad = long_cred_cli(&h, udp(1), "alice", Duration::from_secs(3600));
    bad.nonce = c.nonce.clone();
    bad.pass = "wrong".into();
    bad.err(&mut h, method::REFRESH, 401, |_| vec![]);
    // 别的来源拿这个过期的 NONCE：MAC 对不上来源，438
    let mut other = long_cred_cli(&h, udp(2), "alice", Duration::from_secs(3600));
    other.nonce = c.nonce.clone();
    other.err(&mut h, method::ALLOCATE, 438, |_| vec![rt(17)]);
    // 分配删掉以后，过期的 NONCE 又是 438
    c.ok(&mut h, method::REFRESH, |_| vec![u32a(attr::LIFETIME, 0)]);
    c.err(&mut h, method::REFRESH, 438, |_| vec![]);
}

/// 30 分钟（1800s）同源模拟时钟多周期 `tick()` 续命回归（补足无 `rtc` 依赖的确定性全周期服务端闭环，与
/// `pa-interop-tests` 中真实 `rtc-turn` 黑盒跨 NONCE 过期测试互补）：
/// - 每 200ms 推进时钟并执行 `Server::tick()`，全程复用初始 NONCE（不重取新 NONCE），跨越 3×600s 分配/通道/NONCE
///   过期与 6×300s 权限生命周期；
/// - 模拟 `rtc-turn` 节拍每 120s 续 `CreatePermission`、每 300s 续 `Refresh` 与 `ChannelBind`（在第 600/1200/1800s
///   与 NONCE 过期对齐），每步收发双向数据（交替验证 `ChannelData` 与 `Send indication`），断言双向零丢包及
///   `alloc_end`/`e438`/`e437`/`e400`/`e441`/`bad_mi`/`no_perm`/`no_alloc` 全为 0。
#[test]
fn thirty_min_session_survives_multi_cycle_refresh_and_nonce_expiry() {
    let mut g = cfg();
    g.cred_max_ttl = Duration::from_secs(24 * 3600);
    let mut h = H::with(g);
    let mut c = long_cred_cli(&h, udp(1), "alice", Duration::from_secs(24 * 3600));
    let port = c.allocate(&mut h);
    let initial_nonce = c.nonce.clone();
    let peer_str = "8.8.8.8:5000";
    let peer_addr: std::net::SocketAddrV4 = peer_str.parse().unwrap();
    c.ok(&mut h, method::CREATE_PERMISSION, |t| vec![xpeer(t, peer_str)]);
    c.ok(&mut h, method::CHANNEL_BIND, |t| vec![chan(0x4000), xpeer(t, peer_str)]);

    let (mut perm_refreshes, mut alloc_refreshes, mut chan_refreshes) = (0usize, 0usize, 0usize);
    let (mut up_ok, mut down_ok) = (0usize, 0usize);
    let down_frame = msg::chan_frame(0x4000, b"down", false);
    let up_chan = msg::chan_frame(0x4000, b"up", true);

    for step in 1..=(30 * 60 * 5) {
        h.wait(Duration::from_millis(200));
        assert!(h.tick().is_empty(), "第 {step} 步 tick 不应回收存活分配");
        if step % (120 * 5) == 0 {
            c.ok(&mut h, method::CREATE_PERMISSION, |t| vec![xpeer(t, peer_str)]);
            perm_refreshes += 1;
        }
        if step % (300 * 5) == 0 {
            let r = c.call(&mut h, method::REFRESH, |_| vec![]);
            assert_eq!((r.class, r.code, r.mi, r.lifetime()), (Class::Success, None, Some(true), 600), "第 {step} 步 Refresh");
            alloc_refreshes += 1;
            c.ok(&mut h, method::CHANNEL_BIND, |t| vec![chan(0x4000), xpeer(t, peer_str)]);
            chan_refreshes += 1;
        }
        // 上行：每 10 步测一次 Send indication，其余走 ChannelData
        let up_outs = if step % 10 == 0 { c.send_ind(&mut h, peer_str, b"up") } else { h.send(c.five, &up_chan) };
        assert_eq!(up_outs, vec![Out::Peer { port, to: peer_addr, data: b"up".to_vec() }], "第 {step} 步上行丢失");
        up_ok += 1;
        // 下行：绑定了通道，服务端应以 ChannelData 原样回传
        let got_down = only(h.peer(port, peer_str, b"down"), c.five);
        assert_eq!(got_down, down_frame, "第 {step} 步下行丢失或退化");
        down_ok += 1;
    }

    assert_eq!(c.nonce, initial_nonce, "全程应复用初始 NONCE，不该被 438 替换");
    assert_eq!((perm_refreshes, alloc_refreshes, chan_refreshes), (15, 6, 6));
    assert_eq!((up_ok, down_ok), (9000, 9000));
    assert_eq!(h.s.allocs(), 1);
    assert_eq!(h.s.n.get(C::E401), 1, "仅初始 hello 应触发一次 401");
    for k in [C::AllocEnd, C::E438, C::E437, C::E400, C::E441, C::BadMi, C::NoPerm, C::NoAlloc] {
        assert_eq!(h.s.n.get(k), 0, "30 分钟续命期间 {:?} 必须为 0：{:?}", k, h.s.n.snapshot());
    }
}

/// 分配上的请求换了凭据：同一个成员的新凭据（续签）认，分配换成新的；别的成员 441。
#[test]
fn credential_rotation_and_441() {
    let mut h = H::new();
    let mut c = Cli::new(&h, udp(1), "alice");
    c.allocate(&mut h);
    h.wait(Duration::from_secs(60));
    let mut c2 = Cli::new(&h, udp(1), "alice");
    assert_ne!(c2.user, c.user);
    c2.nonce = c.nonce.clone();
    c2.ok(&mut h, method::REFRESH, |_| vec![]);
    c2.ok(&mut h, method::CREATE_PERMISSION, |t| vec![xpeer(t, "8.8.8.8:1")]);
    let mut b = Cli::new(&h, udp(1), "bob");
    b.nonce = c.nonce.clone();
    for m in [method::REFRESH, method::CREATE_PERMISSION, method::CHANNEL_BIND] {
        b.err(&mut h, m, 441, |t| vec![xpeer(t, "8.8.8.8:1"), u32a(attr::CHANNEL_NUMBER, 0x4000_0000)]);
    }
    // Allocate 的话是 437（这个 5 元组已经有分配）
    b.err(&mut h, method::ALLOCATE, 437, |_| vec![rt(17)]);
}

/// 回归：已有分配、用户名 / realm / NONCE 都和缓存一样（走快路径）时，凭据一过期，Refresh / CreatePermission /
/// ChannelBind 都回 401（计 `bad_user`），不能靠快路径无限续命；换上 401 里的新 NONCE（慢路径）也是 401。
/// 且按 `al.expires <= al.exp`（`docs/specs/hub-protocol.md` §8），凭据过期后分配自身已同步到期（不能被旧分配上的 Refresh 复活），到期前续签的新凭据可无缝接力。
#[test]
fn expired_credential_on_cached_alloc_gets_401() {
    let mut h = H::new();
    // 在整秒中点（+500ms）建分配，使 al.expires = t0 + 600.5s 而 al.exp = UNIX0 + 600，验证亚秒尾窗内快路径也按到期直拒
    h.wait(Duration::from_millis(500));
    let mut c = Cli::new(&h, udp(1), "alice"); // 凭据 600 秒后到期（UNIX0 + 600）
    c.hello(&mut h);
    c.ok(&mut h, method::ALLOCATE, |_| vec![rt(17), u32a(attr::LIFETIME, 3600)]);
    let cached = c.nonce.clone();
    // 到期前：同一个 NONCE 的 Refresh 走快路径（不算 NONCE 的 MAC、不算长期凭据密钥），且截断至剩余凭据 TTL（300s）
    h.wait(Duration::from_secs(300));
    let before = h.s.hashes;
    let r = c.call(&mut h, method::REFRESH, |_| vec![u32a(attr::LIFETIME, 3600)]);
    assert_eq!((r.class, r.lifetime()), (Class::Success, 300));
    assert_eq!(h.s.hashes, before, "到期前同 NONCE 的 Refresh 应走快路径");
    // 推进到 unix == al.exp（t0 + 600.1s，al.expires 尚剩 400ms）：三种请求带缓存 NONCE 都在快路径上按到期直接 401
    h.wait(Duration::from_millis(299_600));
    for m in [method::REFRESH, method::CREATE_PERMISSION, method::CHANNEL_BIND] {
        c.nonce = cached.clone();
        let bad_user = h.s.n.get(C::BadUser);
        let r = c.call(&mut h, m, |t| match m {
            method::REFRESH => vec![],
            method::CREATE_PERMISSION => vec![xpeer(t, "8.8.8.8:1")],
            _ => vec![chan(0x4000), xpeer(t, "8.8.8.8:1")],
        });
        assert_eq!((r.class, r.code, r.mi), (Class::Error, Some(401), None), "方法 {m:#06x}：{r:?}");
        assert_eq!(h.s.n.get(C::BadUser), bad_user + 1, "方法 {m:#06x}");
    }
    assert_eq!(h.s.hashes, before, "这三个请求应在快路径上就按到期拒掉");
    // 越过 al.expires（t0 + 601.1s）：分配已到期清理；换上 401 里的新 NONCE（慢路径 `parse_username` 查到期）：照样 401
    h.wait(Duration::from_secs(1));
    assert_ne!(c.nonce, cached);
    c.err(&mut h, method::REFRESH, 401, |_| vec![]);
    assert_eq!(h.s.n.get(C::BadUser), 4);
    // 凭据过期后分配本身已到期（al.expires <= al.exp），同 5 元组拿新凭据 Refresh 回 437、Allocate 立即重开成功
    let mut c2 = Cli::new(&h, udp(1), "alice");
    c2.nonce = c.nonce.clone();
    c2.err(&mut h, method::REFRESH, 437, |_| vec![]);
    c2.ok(&mut h, method::ALLOCATE, |_| vec![rt(17)]);
    assert_eq!(h.s.allocs(), 1);
}

/// 快路径：已有分配同用户名、同 realm、同 NONCE 的请求只验 1 次 MI——不算 NONCE 的 MAC、不算长期凭据
/// 密钥（`Server::hashes` 是只在单测里编的计数）；MI 不对照样 401；NONCE 变了、用户名变了都回到慢路径，验过以后缓存换成新的，
/// 下一次又走快路径。
#[test]
fn auth_fast_path_hits_cache_and_falls_back() {
    use crate::turn::server::Hashes;
    let mut h = H::new();
    let mut c = Cli::new(&h, udp(1), "alice");
    c.allocate(&mut h);
    let h0 = h.s.hashes;
    assert_eq!(h0, Hashes { nonce: 1, ltk: 1 }, "Allocate 走慢路径：各算 1 次");
    for _ in 0..10 {
        c.ok(&mut h, method::REFRESH, |_| vec![]);
    }
    c.ok(&mut h, method::CREATE_PERMISSION, |t| vec![xpeer(t, "8.8.8.8:1")]);
    c.ok(&mut h, method::CHANNEL_BIND, |t| vec![chan(0x4000), xpeer(t, "8.8.8.8:1")]);
    assert_eq!(h.s.hashes, h0, "命中缓存不该再算 NONCE 的 MAC 和长期凭据密钥");
    // MI 不对（同用户名、同 NONCE、错密码）：快路径上照样 401
    let mut w = Cli { pass: "wrong-password".into(), ..Cli::new(&h, udp(1), "alice") };
    assert_eq!(w.user, c.user);
    w.nonce = c.nonce.clone();
    let bad_mi = h.s.n.get(C::BadMi);
    let r = w.call(&mut h, method::REFRESH, |_| vec![]);
    assert_eq!((r.class, r.code, r.mi), (Class::Error, Some(401), None));
    assert_eq!((h.s.n.get(C::BadMi), h.s.hashes), (bad_mi + 1, h0));
    // NONCE 变了（过 1 秒，401 里拿新的）：慢路径算 1 次 NONCE 的 MAC；用户名没变，密钥用分配上缓存的
    h.wait(Duration::from_secs(1));
    let old = c.nonce.clone();
    let r = resp(&only(h.send(c.five, &build(method::REFRESH, &txid(), &[], None, false)), c.five), None);
    c.nonce = String::from_utf8(r.get(attr::NONCE).unwrap().to_vec()).unwrap();
    assert_ne!(c.nonce, old);
    c.ok(&mut h, method::REFRESH, |_| vec![]);
    assert_eq!(h.s.hashes, Hashes { nonce: h0.nonce + 1, ltk: h0.ltk });
    c.ok(&mut h, method::REFRESH, |_| vec![]);
    assert_eq!(h.s.hashes, Hashes { nonce: h0.nonce + 1, ltk: h0.ltk }, "缓存换成新 NONCE 以后又走快路径");
    // 用户名变了（同一个成员续签的新凭据）：慢路径，NONCE 的 MAC 和长期凭据密钥各算 1 次
    let mut c2 = Cli::new(&h, udp(1), "alice");
    assert_ne!(c2.user, c.user);
    c2.nonce = c.nonce.clone();
    c2.ok(&mut h, method::REFRESH, |_| vec![]);
    assert_eq!(h.s.hashes, Hashes { nonce: h0.nonce + 2, ltk: h0.ltk + 1 });
    c2.ok(&mut h, method::REFRESH, |_| vec![]);
    assert_eq!(h.s.hashes, Hashes { nonce: h0.nonce + 2, ltk: h0.ltk + 1 }, "缓存换成新用户名以后又走快路径");
    // 再拿旧用户名来：不命中缓存，又是慢路径
    c.ok(&mut h, method::REFRESH, |_| vec![]);
    assert_eq!(h.s.hashes, Hashes { nonce: h0.nonce + 3, ltk: h0.ltk + 2 });
}

/// 有人伪造某个 IP、每秒 20 个 Binding（外加伪造 NONCE 的 Allocate）把这个 IP 的未认证桶一直打空时，这个 IP 上已经
/// 拿到 NONCE 的客户端带正确凭据的 Allocate 照样成功：算哈希前的预检看的是单独的「NONCE 有效但凭据不对」失败桶，伪造来源
/// 拿不到 NONCE、耗不尽它；带有效 NONCE 的请求也不扣未认证桶。没拿到 NONCE 的（要 401 的）在 UDP 上仍会被饿住，这是已知限制。
#[test]
fn spoofed_bindings_do_not_block_valid_nonce_allocate() {
    let mut h = H::new();
    let mut v = Cli::new(&h, udp(1), "alice");
    v.hello(&mut h);
    let spoof = Five { from: sa("9.9.9.1:5555"), ..udp(1) };
    let bind = build(method::BINDING, &txid(), &[], None, false);
    let mut forged = Cli::new(&h, spoof, "alice");
    forged.nonce = "0".repeat(24); // 格式对、MAC 不对
    for _ in 0..40 {
        h.send(spoof, &bind);
    }
    // 5 秒：每 50ms 一个 Binding（每秒 20 个）和一个伪造 NONCE 的 Allocate（回 438 也要过未认证桶）
    for _ in 0..100 {
        h.wait(Duration::from_millis(50));
        h.send(spoof, &bind);
        h.send(spoof, &build(method::ALLOCATE, &txid(), &[rt(17)], Some(&forged), false));
    }
    let unauth = build(method::ALLOCATE, &txid(), &[rt(17)], None, false);
    assert!(h.send(v.five, &unauth).is_empty(), "这个 IP 的未认证桶应该被打空了");
    let limited = h.s.n.get(C::Limited);
    // 带有效 NONCE 和正确凭据：照样成功，不算未认证限速
    v.ok(&mut h, method::ALLOCATE, |_| vec![rt(17)]);
    v.ok(&mut h, method::CREATE_PERMISSION, |t| vec![xpeer(t, "8.8.8.8:1")]);
    assert_eq!(h.s.n.get(C::Limited), limited);
    assert_eq!(h.s.allocs(), 1);
}

/// 已有分配的 5 元组上走慢路径的失败也过失败桶的预检。建了分配的人在 TURN/TCP 上（TCP 监听没有收包闸门）连发
/// 「分配上缓存的有效 NONCE + 伪造的用户名（格式对、没过期）+ 错 MI」：用户名和缓存的不一样，每帧都走慢路径。原来这个 5 元组
/// 豁免预检，100 帧算满 100 次 NONCE 的 MAC 和长期凭据密钥（失败桶只限 401 回不回）；现在用完失败桶的 40 个以后，在算哈希之前
/// 就丢。快路径不看失败桶：这条分配自己的请求照常。
#[test]
fn cached_alloc_slow_path_failures_limited_before_hashing() {
    use crate::turn::server::Hashes;
    let mut h = H::new();
    let five = tcp(1, 1);
    assert!(h.tcp_open(1, five.from).0);
    let mut c = Cli::new(&h, five, "alice");
    c.allocate(&mut h);
    let h0 = h.s.hashes;
    let mut forged = Cli::new(&h, five, "alice");
    forged.user = format!("{}:alice", h.unix() + 300);
    forged.pass = "wrong-password".into();
    forged.nonce = c.nonce.clone();
    assert_ne!(forged.user, c.user);
    let mut replies = 0;
    for _ in 0..100 {
        if !h.send(five, &build(method::REFRESH, &txid(), &[], Some(&forged), false)).is_empty() {
            replies += 1;
        }
    }
    assert_eq!(replies, 40, "失败桶容量 40，最多回 40 个 401");
    assert_eq!(h.s.n.get(C::BadMi), 40, "用完失败桶以后的 60 帧不该再算 MI");
    let capped = Hashes { nonce: h0.nonce + 40, ltk: h0.ltk + 40 };
    assert_eq!(h.s.hashes, capped, "用完失败桶以后连 NONCE 的 MAC 和长期凭据密钥都不算");
    assert_eq!(h.s.n.get(C::Limited), 60);
    // 快路径不看失败桶：同用户名、同 NONCE 的请求照常，也不算哈希
    for _ in 0..5 {
        c.ok(&mut h, method::REFRESH, |_| vec![]);
    }
    c.ok(&mut h, method::CREATE_PERMISSION, |t| vec![xpeer(t, "8.8.8.8:1")]);
    assert_eq!(h.s.hashes, capped);
}

/// 已有分配的慢路径不再豁免失败桶的预检（见上一个测试）以后，合法成员不被失败桶误伤：
/// - 凭据刚过期：分配上的 5 个刷新事务（Refresh、2 个 CreatePermission、2 个 ChannelBind）带缓存的 NONCE 各回 401，各自换上
///   401 里的新 NONCE 再试一次（慢路径）也是 401，一共 10 次失败，用不完失败桶的 40 个；随后换上续签的新凭据，Refresh 立刻
///   成功，后面的请求回到快路径；
/// - 同一个 IP（同一个 NAT）后面的另一台机器拿真 NONCE 刷错密码，把这个 IP 的失败桶打空：这条分配同用户名、同 NONCE 的请求走
///   快路径，照常；换凭据的那次走慢路径，失败桶空着时在算哈希之前被丢（不回），等回过来 1 个令牌（每 50ms 一个）就过。这是
///   接受的代价，和这个 IP 上没有分配的客户端一样。
#[test]
fn fail_bucket_precheck_spares_expired_and_rotated_member() {
    let mut h = H::new();
    // 用 300s 短期凭据（< NONCE_LIFE 600s），使凭据到期后缓存 NONCE 仍有效，直接验证失败桶放行到期重试与续签
    let cred = auth::issue(&Secret::new(SECRET), "alice", h.unix(), Duration::from_secs(300)).unwrap();
    let mut c = Cli { five: udp(1), user: cred.username, pass: cred.password, realm: REALM.into(), nonce: String::new() };
    c.hello(&mut h);
    c.ok(&mut h, method::ALLOCATE, |_| vec![rt(17), u32a(attr::LIFETIME, 600)]);
    // 凭据过期 10 秒后：10 次到期失败均拿到 401 且用不完失败桶的 40 个
    h.wait(Duration::from_secs(310));
    let cached = c.nonce.clone();
    let attrs = |m: u16, k: u16, t: &TxId| match m {
        method::REFRESH => vec![],
        method::CREATE_PERMISSION => vec![xpeer(t, &format!("8.8.8.{}:1", k + 1))],
        _ => vec![chan(0x4000 + k), xpeer(t, &format!("8.8.8.{}:1", k + 1))],
    };
    let txs = [
        (method::REFRESH, 0),
        (method::CREATE_PERMISSION, 0),
        (method::CREATE_PERMISSION, 1),
        (method::CHANNEL_BIND, 0),
        (method::CHANNEL_BIND, 1),
    ];
    for (m, k) in txs {
        c.nonce = cached.clone();
        c.err(&mut h, m, 401, |t| attrs(m, k, t)); // 快路径按到期拒，401 里带新的 NONCE
        c.err(&mut h, m, 401, |t| attrs(m, k, t)); // 换上新 NONCE 再试（慢路径）：也是 401
    }
    assert_eq!((h.s.n.get(C::BadUser), h.s.n.get(C::Limited)), (10, 0));
    // 续签的新凭据重新 Allocate（原分配随凭据到期一起结束），之后回到快路径
    let mut c2 = Cli::new(&h, udp(1), "alice");
    assert_ne!(c2.user, c.user);
    c2.nonce = c.nonce.clone();
    c2.ok(&mut h, method::ALLOCATE, |_| vec![rt(17)]);
    let h1 = h.s.hashes;
    c2.ok(&mut h, method::CREATE_PERMISSION, |t| vec![xpeer(t, "8.8.8.8:1")]);
    assert_eq!(h.s.hashes, h1, "重开分配以后回到快路径");

    // 同一个 IP 的另一个端口拿到真 NONCE，连发 60 个错密码，把 9.9.9.1 的失败桶打空
    h.wait(Duration::from_secs(1));
    let mut c3 = Cli::new(&h, udp(1), "alice");
    assert_ne!(c3.user, c2.user);
    c3.nonce = c2.nonce.clone();
    let mut nb = Cli::new(&h, Five { from: sa("9.9.9.1:50001"), ..udp(1) }, "bob");
    nb.hello(&mut h);
    nb.pass = "wrong-password".into();
    for _ in 0..60 {
        h.send(nb.five, &build(method::ALLOCATE, &txid(), &[rt(17)], Some(&nb), false));
    }
    let limited = h.s.n.get(C::Limited);
    assert_eq!(limited, 20, "失败桶 40 个用完，后 20 个在算哈希之前丢");
    // 快路径不看失败桶：这条分配同用户名、同 NONCE 的请求照常
    c2.ok(&mut h, method::REFRESH, |_| vec![]);
    c2.ok(&mut h, method::CHANNEL_BIND, |t| vec![chan(0x4002), xpeer(t, "8.8.8.8:1")]);
    // 换凭据（慢路径）：失败桶空着，在算哈希之前就丢；等回过来 1 个令牌就过
    let before = h.s.hashes;
    assert!(h.send(c3.five, &build(method::REFRESH, &txid(), &[], Some(&c3), false)).is_empty());
    assert_eq!((h.s.n.get(C::Limited), h.s.hashes), (limited + 1, before));
    h.wait(Duration::from_millis(60));
    c3.ok(&mut h, method::REFRESH, |_| vec![]);
    assert_eq!(h.s.allocs(), 1);
}

// —— 配额 ——

#[test]
fn quotas() {
    let mut h = H::new();
    let mut a1 = Cli::new(&h, udp(1), "alice");
    let mut a2 = Cli::new(&h, udp(2), "alice");
    let mut a3 = Cli::new(&h, udp(3), "alice");
    a1.allocate(&mut h);
    a2.allocate(&mut h);
    a3.hello(&mut h);
    a3.err(&mut h, method::ALLOCATE, 486, |_| vec![rt(17)]);
    let mut b1 = Cli::new(&h, udp(4), "bob");
    let mut c1 = Cli::new(&h, udp(5), "carol");
    b1.allocate(&mut h);
    c1.allocate(&mut h);
    let mut d1 = Cli::new(&h, udp(6), "dave");
    d1.hello(&mut h);
    d1.err(&mut h, method::ALLOCATE, 508, |_| vec![rt(17)]);
    assert_eq!((h.s.allocs(), h.p.open.len()), (4, 4));
    // 删一个 alice 的：alice 能再分、全局也空出一个
    a1.ok(&mut h, method::REFRESH, |_| vec![u32a(attr::LIFETIME, 0)]);
    assert_eq!((h.s.allocs(), h.p.open.len()), (3, 3));
    a3.ok(&mut h, method::ALLOCATE, |_| vec![rt(17)]);
    d1.err(&mut h, method::ALLOCATE, 508, |_| vec![rt(17)]);
    assert_eq!((h.s.n.get(C::E486), h.s.n.get(C::E508)), (1, 2));
}

/// 中继端口被别的程序占了：换一个（每次分配最多试 8 个不同的）；全被占了 508。端口段只有 4 个，试得完，结果是确定的。
#[test]
fn busy_ports() {
    let mut g = cfg();
    g.policy.ports = (50000, 50003);
    let mut h = H::with(g.clone());
    h.p.busy = (50000..50003).collect();
    let mut c = Cli::new(&h, udp(1), "alice");
    assert_eq!(c.allocate(&mut h), 50003);
    assert!(h.s.n.get(C::PortBusy) <= 3);
    let mut h = H::with(g);
    h.p.busy = (50000..=50003).collect();
    let mut c = Cli::new(&h, udp(1), "alice");
    c.hello(&mut h);
    c.err(&mut h, method::ALLOCATE, 508, |_| vec![rt(17)]);
    assert_eq!(h.s.n.get(C::PortBusy), 4);
    // 被占的端口还在空闲表里：放开以后能分到
    h.p.busy.clear();
    c.ok(&mut h, method::ALLOCATE, |_| vec![rt(17)]);
}

// —— 生存期 ——

#[test]
fn lifetimes() {
    let mut g = cfg();
    g.cred_max_ttl = Duration::from_secs(3600);
    let mut h = H::with(g);
    let mut c = long_cred_cli(&h, udp(1), "alice", Duration::from_secs(3600));
    c.hello(&mut h);
    let r = c.call(&mut h, method::ALLOCATE, |_| vec![rt(17), u32a(attr::LIFETIME, 100)]);
    assert_eq!(r.lifetime(), 600, "比默认短的按默认");
    let port = r.addr(attr::XOR_RELAYED_ADDRESS).port();
    let r = c.call(&mut h, method::REFRESH, |_| vec![u32a(attr::LIFETIME, 99999)]);
    assert_eq!(r.lifetime(), 3600, "比最长的长按最长的（且不超过凭据剩余 TTL）");
    let r = c.call(&mut h, method::REFRESH, |_| vec![]);
    assert_eq!(r.lifetime(), 600);
    c.err(&mut h, method::REFRESH, 443, |_| vec![(attr::REQUESTED_ADDRESS_FAMILY, vec![2, 0, 0, 0])]);
    // 到点前还在，到点收掉：端口关了、配额还了
    h.wait(Duration::from_secs(599));
    assert!(h.tick().is_empty());
    assert_eq!(h.s.allocs(), 1);
    h.wait(Duration::from_secs(1));
    h.tick();
    assert_eq!((h.s.allocs(), h.p.open.contains(&port)), (0, false));
    c.hello(&mut h); // NONCE 也过期了（600 秒），换一个
    c.err(&mut h, method::REFRESH, 437, |_| vec![]);
    c.ok(&mut h, method::ALLOCATE, |_| vec![rt(17)]);
    // Refresh 0：删掉
    c.ok(&mut h, method::REFRESH, |_| vec![u32a(attr::LIFETIME, 0)]);
    assert_eq!((h.s.allocs(), h.p.open.len()), (0, 0));
    assert_eq!(h.s.n.get(C::AllocEnd), 2);
}

#[test]
fn expired_before_tick() {
    let mut g = cfg();
    g.cred_max_ttl = Duration::from_secs(3600);
    let mut h = H::with(g);
    let mut c = long_cred_cli(&h, udp(1), "alice", Duration::from_secs(3600));
    let port = c.allocate(&mut h);
    c.ok(&mut h, method::CHANNEL_BIND, |t| vec![chan(0x4000), xpeer(t, "8.8.8.8:53")]);
    c.ok(&mut h, method::CREATE_PERMISSION, |t| vec![xpeer(t, "8.8.4.4:1")]);
    // 400 秒时只续权限和通道（分别活到 700s、1000s），不续分配本身（仍在 600s 到期）
    h.wait(Duration::from_secs(400));
    c.ok(&mut h, method::CHANNEL_BIND, |t| vec![chan(0x4000), xpeer(t, "8.8.8.8:53")]);
    c.ok(&mut h, method::CREATE_PERMISSION, |t| vec![xpeer(t, "8.8.4.4:1")]);
    h.wait(Duration::from_secs(200));
    assert_eq!(h.s.allocs(), 1, "还没跑 tick");
    assert!(c.send_ind(&mut h, "8.8.4.4:53", b"x").is_empty(), "到期分配上行 Send 不该转");
    assert!(h.send(c.five, &msg::chan_frame(0x4000, b"x", true)).is_empty(), "到期分配上行 ChannelData 不该转");
    assert!(h.peer(port, "8.8.8.8:53", b"x").is_empty(), "到期分配下行（有通道）不该转");
    assert!(h.peer(port, "8.8.4.4:53", b"x").is_empty(), "到期分配下行（Data indication）不该转");
    assert_eq!((h.s.n.get(C::NoAlloc), h.s.n.get(C::NoPerm), h.s.n.get(C::NoChan)), (4, 0, 0), "必须由分配到期拦截而非权限/通道");
    c.hello(&mut h); // NONCE 也过期了（600 秒）；这个请求前如果走 request 才收，hello 是不带认证 Allocate，下面 Refresh 先收掉
    c.err(&mut h, method::REFRESH, 437, |_| vec![]);
    assert_eq!((h.s.allocs(), h.p.open.len()), (0, 0));
    c.ok(&mut h, method::ALLOCATE, |_| vec![rt(17)]);
    assert_eq!((h.s.allocs(), h.p.open.len()), (1, 1));
}

// —— 权限和收发 ——

#[test]
fn permissions_and_data() {
    let mut h = H::new();
    let mut c = Cli::new(&h, udp(1), "alice");
    let port = c.allocate(&mut h);
    // 没权限：不转
    assert!(c.send_ind(&mut h, "8.8.8.8:53", b"hi").is_empty());
    assert!(h.peer(port, "8.8.8.8:53", b"hi").is_empty());
    assert_eq!(h.s.n.get(C::NoPerm), 2);
    // 一次给两个，端口不看
    c.ok(&mut h, method::CREATE_PERMISSION, |t| vec![xpeer(t, "8.8.8.8:1"), xpeer(t, "8.8.4.4:2")]);
    let o = c.send_ind(&mut h, "8.8.8.8:53", b"hi");
    assert_eq!(o, vec![Out::Peer { port, to: "8.8.8.8:53".parse().unwrap(), data: b"hi".to_vec() }]);
    // 对端回：Data indication，带 XOR-PEER-ADDRESS 和 DATA
    let d = only(h.peer(port, "8.8.4.4:5353", b"yo"), c.five);
    let r = resp(&d, None);
    assert_eq!((r.class, r.method), (Class::Indication, method::DATA));
    assert_eq!((r.addr(attr::XOR_PEER_ADDRESS), r.get(attr::DATA)), (sa("8.8.4.4:5353"), Some(&b"yo"[..])));
    // 不在权限里的 IP
    assert!(h.peer(port, "1.1.1.1:53", b"yo").is_empty());
    assert!(c.send_ind(&mut h, "1.1.1.1:53", b"hi").is_empty());
    // 别的 5 元组（没分配）发 Send：丢
    let other = Cli::new(&h, udp(2), "alice");
    assert!(other.send_ind(&mut h, "8.8.8.8:53", b"hi").is_empty());
    // 带 DONT-FRAGMENT 的 Send：丢
    let t = txid();
    let mut b = Builder::new(method::SEND, Class::Indication, &t);
    b.attr(attr::XOR_PEER_ADDRESS, &msg::encode_xor(sa("8.8.8.8:53"), &t)).attr(attr::DATA, b"x").attr(attr::DONT_FRAGMENT, &[]);
    assert!(h.send(c.five, &b.finish()).is_empty());
    // 太大：丢
    assert!(c.send_ind(&mut h, "8.8.8.8:53", &[0; msg::MAX_DATA + 1]).is_empty());
    assert!(h.peer(port, "8.8.8.8:53", &[0; msg::MAX_DATA + 1]).is_empty());
    assert_eq!(c.send_ind(&mut h, "8.8.8.8:53", &[0; msg::MAX_DATA]).len(), 1);
    // 300 秒到期
    h.wait(PERM_LIFETIME);
    assert!(c.send_ind(&mut h, "8.8.8.8:53", b"hi").is_empty());
    assert!(h.peer(port, "8.8.4.4:5353", b"yo").is_empty());
    c.ok(&mut h, method::REFRESH, |_| vec![]);
    c.ok(&mut h, method::CREATE_PERMISSION, |t| vec![xpeer(t, "8.8.8.8:1")]);
    assert_eq!(c.send_ind(&mut h, "8.8.8.8:53", b"hi").len(), 1);
    // 没有 XOR-PEER-ADDRESS：400
    c.err(&mut h, method::CREATE_PERMISSION, 400, |_| vec![]);
    // 一个不行就都不装
    c.err(&mut h, method::CREATE_PERMISSION, 403, |t| vec![xpeer(t, "9.9.9.9:1"), xpeer(t, "10.0.0.1:1")]);
    assert!(c.send_ind(&mut h, "9.9.9.9:1", b"x").is_empty());
    assert_eq!((h.s.n.get(C::UpPkts), h.s.n.get(C::DownPkts)), (3, 1));
    // 没分配：437
    let mut o = Cli::new(&h, udp(3), "bob");
    o.hello(&mut h);
    o.err(&mut h, method::CREATE_PERMISSION, 437, |t| vec![xpeer(t, "8.8.8.8:1")]);
}

#[test]
fn permission_table_full() {
    let mut h = H::new();
    let mut c = Cli::new(&h, udp(1), "alice");
    c.allocate(&mut h);
    for i in 0..MAX_PERMS {
        c.ok(&mut h, method::CREATE_PERMISSION, |t| vec![xpeer(t, &format!("8.8.{}.{}:1", i / 200, i % 200 + 1))]);
    }
    c.err(&mut h, method::CREATE_PERMISSION, 508, |t| vec![xpeer(t, "9.9.9.9:1")]);
    // 已有的续期照常
    c.ok(&mut h, method::CREATE_PERMISSION, |t| vec![xpeer(t, "8.8.0.1:1")]);
    // 到期清掉以后又有地方了
    h.wait(PERM_LIFETIME);
    c.ok(&mut h, method::REFRESH, |_| vec![]);
    c.ok(&mut h, method::CREATE_PERMISSION, |t| vec![xpeer(t, "9.9.9.9:1")]);
}

/// 每个中继端口的权限 IP 快照（`Ports::perms`；线上是中继收包循环在收包闸门之前查的那份，没权限的包不进闸门）跟着
/// 核心走：CreatePermission、ChannelBind 以后有新 IP，权限到期后的那次 tick 去掉，分配删了快照跟着中继端口一起没了。
#[test]
fn relay_perm_snapshot_follows_core() {
    let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
    let mut h = H::new();
    let mut c = Cli::new(&h, udp(1), "alice");
    let port = c.allocate(&mut h);
    assert_eq!(h.p.perms.get(&port), None, "刚开的中继没有权限");
    c.ok(&mut h, method::CREATE_PERMISSION, |t| vec![xpeer(t, "8.8.8.8:1")]);
    assert_eq!(h.p.perms[&port], vec![ip("8.8.8.8")]);
    c.ok(&mut h, method::CHANNEL_BIND, |t| vec![chan(0x4000), xpeer(t, "8.8.4.4:53")]);
    assert_eq!(h.p.perms[&port], vec![ip("8.8.8.8"), ip("8.8.4.4")]);
    // 装不下（508）、黑名单（403）的不进快照
    c.err(&mut h, method::CREATE_PERMISSION, 403, |t| vec![xpeer(t, "10.0.0.1:1")]);
    assert_eq!(h.p.perms[&port], vec![ip("8.8.8.8"), ip("8.8.4.4")]);
    // 200 秒时续 8.8.8.8；300 秒时 8.8.4.4 的权限到期，那次 tick 把它从快照里去掉
    h.wait(Duration::from_secs(200));
    c.ok(&mut h, method::CREATE_PERMISSION, |t| vec![xpeer(t, "8.8.8.8:1")]);
    h.wait(Duration::from_secs(100));
    assert!(h.tick().is_empty());
    assert_eq!(h.p.perms[&port], vec![ip("8.8.8.8")]);
    // 删分配：快照跟着中继端口一起没了
    c.ok(&mut h, method::REFRESH, |_| vec![u32a(attr::LIFETIME, 0)]);
    assert_eq!(h.p.perms.get(&port), None);
}

// —— ChannelBind ——

fn chan(n: u16) -> (u16, Vec<u8>) {
    u32a(attr::CHANNEL_NUMBER, (n as u32) << 16)
}

#[test]
fn channel_bind_rules() {
    let mut g = cfg();
    g.cred_max_ttl = Duration::from_secs(3600);
    let mut h = H::with(g);
    let mut c = long_cred_cli(&h, udp(1), "alice", Duration::from_secs(3600));
    let port = c.allocate(&mut h);
    c.ok(&mut h, method::REFRESH, |_| vec![u32a(attr::LIFETIME, 3600)]);
    for bad in [0x0000, 0x3FFF, 0x5000, 0x7FFF, 0xFFFF] {
        c.err(&mut h, method::CHANNEL_BIND, 400, |t| vec![chan(bad), xpeer(t, "8.8.8.8:53")]);
    }
    c.err(&mut h, method::CHANNEL_BIND, 400, |t| vec![xpeer(t, "8.8.8.8:53")]);
    c.err(&mut h, method::CHANNEL_BIND, 400, |_| vec![chan(0x4000)]);
    c.err(&mut h, method::CHANNEL_BIND, 400, |t| vec![(attr::CHANNEL_NUMBER, vec![0x40, 0]), xpeer(t, "8.8.8.8:53")]);
    c.ok(&mut h, method::CHANNEL_BIND, |t| vec![chan(0x4000), xpeer(t, "8.8.8.8:53")]);
    // ChannelData 两个方向（UDP 上不补齐）；ChannelBind 顺带装了权限
    let o = h.send(c.five, &msg::chan_frame(0x4000, b"abc", true));
    assert_eq!(o, vec![Out::Peer { port, to: "8.8.8.8:53".parse().unwrap(), data: b"abc".to_vec() }]);
    assert_eq!(only(h.peer(port, "8.8.8.8:53", b"xyz"), c.five), msg::chan_frame(0x4000, b"xyz", false));
    // 同一个 IP 的别的端口没有通道：Data indication
    assert_eq!(resp(&only(h.peer(port, "8.8.8.8:54", b"q"), c.five), None).method, method::DATA);
    // 没绑的号：丢
    assert!(h.send(c.five, &msg::chan_frame(0x4001, b"abc", true)).is_empty());
    // 号已经绑给了别的对端、对端已经绑了别的号：400；同一对：续期
    c.err(&mut h, method::CHANNEL_BIND, 400, |t| vec![chan(0x4000), xpeer(t, "8.8.8.8:54")]);
    c.err(&mut h, method::CHANNEL_BIND, 400, |t| vec![chan(0x4001), xpeer(t, "8.8.8.8:53")]);
    c.ok(&mut h, method::CHANNEL_BIND, |t| vec![chan(0x4000), xpeer(t, "8.8.8.8:53")]);
    // 到期：ChannelData 不转；冷却的 300 秒里号和地址都不能改绑；冷却完可以
    h.wait(CHAN_LIFETIME);
    c.hello(&mut h); // NONCE 过期了（600 秒）
    c.ok(&mut h, method::CREATE_PERMISSION, |t| vec![xpeer(t, "8.8.8.8:1")]);
    assert!(h.send(c.five, &msg::chan_frame(0x4000, b"abc", true)).is_empty());
    assert_eq!(resp(&only(h.peer(port, "8.8.8.8:53", b"q"), c.five), None).method, method::DATA, "通道到期以后回 Data indication");
    c.err(&mut h, method::CHANNEL_BIND, 400, |t| vec![chan(0x4000), xpeer(t, "8.8.8.8:54")]);
    c.err(&mut h, method::CHANNEL_BIND, 400, |t| vec![chan(0x4001), xpeer(t, "8.8.8.8:53")]);
    h.wait(CHAN_COOLDOWN);
    c.ok(&mut h, method::REFRESH, |_| vec![]);
    c.ok(&mut h, method::CHANNEL_BIND, |t| vec![chan(0x4000), xpeer(t, "8.8.8.8:54")]);
    c.ok(&mut h, method::CHANNEL_BIND, |t| vec![chan(0x4001), xpeer(t, "8.8.8.8:53")]);
    // 没分配：437
    let mut o = Cli::new(&h, udp(3), "bob");
    o.hello(&mut h);
    o.err(&mut h, method::CHANNEL_BIND, 437, |t| vec![chan(0x4000), xpeer(t, "8.8.8.8:53")]);
}

#[test]
fn channel_table_full() {
    let mut h = H::new();
    let mut c = Cli::new(&h, udp(1), "alice");
    c.allocate(&mut h);
    for i in 0..MAX_CHANS as u16 {
        c.ok(&mut h, method::CHANNEL_BIND, |t| vec![chan(0x4000 + i), xpeer(t, &format!("8.8.8.8:{}", 1000 + i))]);
    }
    c.err(&mut h, method::CHANNEL_BIND, 508, |t| vec![chan(0x4FFF), xpeer(t, "8.8.8.8:999")]);
}

/// TCP 上发给客户端的 ChannelData 补齐到 4 的倍数（RFC 8656 §12.5）。
#[test]
fn tcp_channel_data_is_padded() {
    let mut h = H::new();
    assert!(h.tcp_open(1, tcp(1, 1).from).0);
    let mut c = Cli::new(&h, tcp(1, 1), "alice");
    let port = c.allocate(&mut h);
    c.ok(&mut h, method::CHANNEL_BIND, |t| vec![chan(0x4ABC), xpeer(t, "8.8.8.8:53")]);
    let d = only(h.peer(port, "8.8.8.8:53", b"12345"), c.five);
    assert_eq!(d, [&[0x4A, 0xBC, 0, 5][..], b"12345", &[0, 0, 0]].concat());
}

// —— 带宽 ——

#[test]
fn bandwidth_limits() {
    let mut h = H::new();
    let mut c = Cli::new(&h, udp(1), "alice");
    let port = c.allocate(&mut h);
    c.ok(&mut h, method::CHANNEL_BIND, |t| vec![chan(0x4000), xpeer(t, "8.8.8.8:53")]);
    let up = |h: &mut H, n: usize| (0..n).filter(|_| !h.send(c.five, &msg::chan_frame(0x4000, &[0; 1000], true)).is_empty()).count();
    // 每个方向 100 KB/s，桶里一开始是满的（1 秒的量）
    assert_eq!(up(&mut h, 150), 100);
    assert_eq!(h.s.n.get(C::BwUser), 50);
    // 下行另算
    let down = |h: &mut H, n: usize| (0..n).filter(|_| !h.peer(port, "8.8.8.8:53", &[0; 1000]).is_empty()).count();
    assert_eq!(down(&mut h, 120), 100);
    // 0.5 秒补回一半
    h.wait(Duration::from_millis(500));
    assert_eq!(up(&mut h, 100), 50);
    assert_eq!(down(&mut h, 100), 50);
    assert_eq!((h.s.n.get(C::UpBytes), h.s.n.get(C::DownBytes)), (150_000, 150_000));
    // 全局：两个方向、所有分配合计
    let mut g = cfg();
    g.max_bps = 100_000;
    g.bps_capacity = 150_000;
    let mut h = H::with(g);
    let mut a = Cli::new(&h, udp(1), "alice");
    let mut b = Cli::new(&h, udp(2), "bob");
    a.allocate(&mut h);
    b.allocate(&mut h);
    for x in [&mut a, &mut b] {
        x.ok(&mut h, method::CHANNEL_BIND, |t| vec![chan(0x4000), xpeer(t, "8.8.8.8:53")]);
    }
    let n =
        |h: &mut H, c: &Cli, k: usize| (0..k).filter(|_| !h.send(c.five, &msg::chan_frame(0x4000, &[0; 1000], true)).is_empty()).count();
    assert_eq!(n(&mut h, &a, 100), 100);
    assert_eq!(n(&mut h, &b, 100), 50);
    assert_eq!(h.s.n.get(C::BwGlobal), 50);
}

/// 按成员（用户名里的成员标识）限总带宽，一个成员开多个分配（含续签换新凭据）也吃不满全局 10 Mbps，且删光分配
/// 立即重开不能洗白成员带宽桶。
#[test]
fn member_bandwidth_limit_across_allocs() {
    let dir = crate::testutil::TempDir::new("pa-hub-turn-bw");
    let f = secret_file(&dir, "s", SECRET, 0o600);
    let mut c =
        parse(&["--turn-listen", "0.0.0.0:3479", "--turn-public-ip", "1.2.3.4", "--turn-secret-file", &f]).config().unwrap().unwrap().core;
    c.policy.ports = (40000, 40099);
    let mut h = H::with(c);

    // alice 开两个分配（第二个晚 10 秒签发，用户名不同但成员同为 alice），全局默认 1_250_000 B/s，单成员默认 625_000 B/s
    let mut a1 = Cli::new(&h, udp(1), "alice");
    a1.allocate(&mut h);
    a1.ok(&mut h, method::CHANNEL_BIND, |t| vec![chan(0x4000), xpeer(t, "8.8.8.8:53")]);
    let c2 = auth::issue(&Secret::new(SECRET), "alice", h.unix(), Duration::from_secs(590)).unwrap();
    let mut a2 = Cli { five: udp(2), user: c2.username, pass: c2.password, realm: REALM.into(), nonce: String::new() };
    assert_ne!(a1.user, a2.user);
    a2.allocate(&mut h);
    a2.ok(&mut h, method::CHANNEL_BIND, |t| vec![chan(0x4000), xpeer(t, "8.8.8.8:53")]);

    let mut bob = Cli::new(&h, udp(3), "bob");
    bob.allocate(&mut h);
    bob.ok(&mut h, method::CHANNEL_BIND, |t| vec![chan(0x4000), xpeer(t, "8.8.8.8:53")]);

    let send_kb = |h: &mut H, cli: &Cli, k: usize| {
        (0..k).filter(|_| !h.send(cli.five, &msg::chan_frame(0x4000, &[0; 1000], true)).is_empty()).count()
    };
    let sent_a1 = send_kb(&mut h, &a1, 625);
    let sent_a2 = send_kb(&mut h, &a2, 625);
    assert_eq!(sent_a1 + sent_a2, 625, "alice 两个分配合计最多跑 625 KB（约 5 Mbps），不能吃满全局 1250 KB");
    assert_eq!(h.s.n.get(C::BwGlobal), 0, "alice 应撞成员上限 BwUser 而非 BwGlobal");
    assert_eq!(h.s.n.get(C::BwUser), 625);

    // 在全局桶还剩一半（625 KB）时，alice 把两个分配全删掉再立刻重开新分配，同一时刻成员桶仍为空，不能白拿突发
    a1.ok(&mut h, method::REFRESH, |_| vec![u32a(attr::LIFETIME, 0)]);
    a2.ok(&mut h, method::REFRESH, |_| vec![u32a(attr::LIFETIME, 0)]);
    let mut a3 = Cli::new(&h, udp(4), "alice");
    a3.allocate(&mut h);
    a3.ok(&mut h, method::CHANNEL_BIND, |t| vec![chan(0x4000), xpeer(t, "8.8.8.8:53")]);
    assert_eq!(send_kb(&mut h, &a3, 10), 0, "删光分配重开不能重置成员带宽桶");
    assert_eq!(h.s.n.get(C::BwGlobal), 0);

    // bob 完全不受影响，能跑满自己的 625 KB
    assert_eq!(send_kb(&mut h, &bob, 625), 625);
}

// —— 黑名单 ——

#[test]
fn blacklist_table() {
    let p = Policy { public_ip: PUB, ports: PORTS };
    let deny: &[(&str, Deny)] = &[
        ("0.0.0.0:80", Deny::ThisNet),
        ("0.1.2.3:80", Deny::ThisNet),
        ("127.0.0.1:80", Deny::Loopback),
        ("127.255.255.254:80", Deny::Loopback),
        ("10.0.0.0:80", Deny::Private),
        ("10.255.255.255:80", Deny::Private),
        ("172.16.0.1:80", Deny::Private),
        ("172.31.255.255:80", Deny::Private),
        ("192.168.1.1:80", Deny::Private),
        ("100.64.0.0:80", Deny::Cgn),
        ("100.127.255.255:80", Deny::Cgn),
        ("169.254.169.254:80", Deny::LinkLocal),
        ("192.0.0.1:80", Deny::Special),
        ("192.88.99.1:80", Deny::Special),
        ("198.18.0.1:80", Deny::Special),
        ("198.19.255.255:80", Deny::Special),
        ("192.0.2.1:80", Deny::Doc),
        ("198.51.100.7:80", Deny::Doc),
        ("203.0.113.255:80", Deny::Doc),
        ("224.0.0.1:80", Deny::Multicast),
        ("239.255.255.250:1900", Deny::Multicast),
        ("255.255.255.255:80", Deny::Broadcast),
        ("240.0.0.1:80", Deny::Reserved),
        ("254.1.1.1:80", Deny::Reserved),
        ("8.8.8.8:0", Deny::Port0),
        // IPv6：伪装的 IPv4 单独认（不还原成 IPv4 放过去），别的按族不对
        ("[::ffff:8.8.8.8]:80", Deny::Mapped),
        ("[::ffff:127.0.0.1]:80", Deny::Mapped),
        ("[::ffff:1.2.3.4]:50000", Deny::Mapped),
        ("[64:ff9b::808:808]:80", Deny::Nat64),
        ("[64:ff9b::7f00:1]:80", Deny::Nat64),
        ("[64:ff9b:1::1]:80", Deny::Nat64),
        ("[2002:808:808::1]:80", Deny::SixToFour),
        ("[2002:7f00:1::1]:80", Deny::SixToFour),
        ("[2001:0:4136:e378::1]:80", Deny::Teredo),
        ("[2001:db8::1]:80", Deny::V6),
        ("[::1]:80", Deny::V6),
        ("[::]:80", Deny::V6),
        ("[::127.0.0.1]:80", Deny::V6),
        ("[fe80::1]:80", Deny::V6),
        ("[fc00::1]:80", Deny::V6),
        ("[2606:4700::1111]:443", Deny::V6),
        // 本机公网 IP：只放中继端口段
        ("1.2.3.4:3478", Deny::SelfPort),
        ("1.2.3.4:22", Deny::SelfPort),
        ("1.2.3.4:49999", Deny::SelfPort),
        ("1.2.3.4:50010", Deny::SelfPort),
    ];
    for (a, d) in deny {
        assert_eq!(p.addr(sa(a)), Err(*d), "{a}");
    }
    let allow = [
        "8.8.8.8:53",
        "1.1.1.1:443",
        "172.15.255.255:80",
        "172.32.0.0:80",
        "100.63.255.255:80",
        "100.128.0.0:80",
        "1.2.3.4:50000",
        "1.2.3.4:50009",
        "223.255.255.255:9",
        "11.0.0.1:1",
    ];
    for a in allow {
        assert_eq!(p.addr(sa(a)).map(SocketAddr::V4), Ok(sa(a)), "{a}");
    }
    // 只看 IP（建权限）：本机公网 IP 本身可以，端口到发包时查；本机公网 IP 在私网里也一样（单测用 127.0.0.1）
    assert_eq!(p.ip(IpAddr::V4(PUB)), Ok(PUB));
    let lo = Policy { public_ip: Ipv4Addr::LOCALHOST, ports: PORTS };
    assert!(lo.addr(sa("127.0.0.1:50001")).is_ok());
    assert_eq!(lo.addr(sa("127.0.0.1:3478")), Err(Deny::SelfPort));
    assert_eq!(lo.addr(sa("127.0.0.2:50001")), Err(Deny::Loopback));
}

/// 黑名单在协议上：建权限 403 / 443（IPv6 族不对），ChannelBind 连端口查，发和收都再查一遍；按原因计数。
#[test]
fn blacklist_protocol() {
    let mut h = H::new();
    let mut c = Cli::new(&h, udp(1), "alice");
    let port = c.allocate(&mut h);
    for a in ["127.0.0.1:1", "10.1.2.3:1", "169.254.169.254:80", "100.64.1.1:1", "224.0.0.251:5353", "255.255.255.255:1", "0.0.0.0:1"] {
        c.err(&mut h, method::CREATE_PERMISSION, 403, |t| vec![xpeer(t, a)]);
    }
    for a in ["[::ffff:127.0.0.1]:1", "[64:ff9b::a00:1]:1", "[2002:a00:1::]:1", "[2001::1]:1"] {
        c.err(&mut h, method::CREATE_PERMISSION, 403, |t| vec![xpeer(t, a)]);
        c.err(&mut h, method::CHANNEL_BIND, 403, |t| vec![chan(0x4000), xpeer(t, a)]);
    }
    c.err(&mut h, method::CREATE_PERMISSION, 443, |t| vec![xpeer(t, "[2001:db8::1]:1")]);
    c.err(&mut h, method::CHANNEL_BIND, 443, |t| vec![chan(0x4000), xpeer(t, "[2001:db8::1]:1")]);
    // 本机公网 IP：权限可以建，只有当前在用的中继端口能发能收，别的端口（STUN 的 3478、段内未分配端口）不行
    let mut c2 = Cli::new(&h, udp(2), "bob");
    let port2 = c2.allocate(&mut h);
    let active_self = format!("1.2.3.4:{port2}");
    c.ok(&mut h, method::CREATE_PERMISSION, |t| vec![xpeer(t, "1.2.3.4:3478")]);
    c.err(&mut h, method::CHANNEL_BIND, 403, |t| vec![chan(0x4000), xpeer(t, "1.2.3.4:3478")]);
    assert!(c.send_ind(&mut h, "1.2.3.4:3478", b"x").is_empty());
    assert!(h.peer(port, "1.2.3.4:3478", b"x").is_empty());
    let o = c.send_ind(&mut h, &active_self, b"x");
    assert_eq!(o, vec![Out::Peer { port, to: active_self.parse().unwrap(), data: b"x".to_vec() }]);
    assert_eq!(h.peer(port, &active_self, b"x").len(), 1);
    c.ok(&mut h, method::CHANNEL_BIND, |t| vec![chan(0x4000), xpeer(t, &active_self)]);
    // Send 给黑名单里的地址（没有权限也先被黑名单拦下）
    assert!(c.send_ind(&mut h, "[::ffff:8.8.8.8]:53", b"x").is_empty());
    assert!(c.send_ind(&mut h, "127.0.0.1:53", b"x").is_empty());
    let n = &h.s.n;
    assert_eq!(n.denied(Deny::SelfPort), 3);
    assert_eq!((n.denied(Deny::Mapped), n.denied(Deny::Loopback), n.denied(Deny::V6)), (3, 2, 2));
    assert_eq!((n.denied(Deny::Nat64), n.denied(Deny::SixToFour), n.denied(Deny::Teredo)), (2, 2, 2));
}

/// 对端是本机公网 IP 时，只放行当前有未到期分配在用的中继端口；中继端口段里没分配、已释放、或已到期尚未 tick
/// 回收的端口（在 Linux 默认临时端口段内可能被本机别的程序随机拿到）一律按 `SelfPort` 拒掉。
#[test]
fn public_ip_rejects_unallocated_or_freed_relay_ports() {
    let mut g = cfg();
    g.cred_max_ttl = Duration::from_secs(3600);
    let mut h = H::with(g);
    let mut a = long_cred_cli(&h, udp(1), "alice", Duration::from_secs(3600));
    let pa = a.allocate(&mut h);
    a.ok(&mut h, method::REFRESH, |_| vec![u32a(attr::LIFETIME, 1200)]);
    a.ok(&mut h, method::CREATE_PERMISSION, |t| vec![xpeer(t, "1.2.3.4:1")]);

    let unalloc = (PORTS.0..=PORTS.1).find(|&p| p != pa).unwrap();
    let ua = format!("1.2.3.4:{unalloc}");
    a.err(&mut h, method::CHANNEL_BIND, 403, |t| vec![chan(0x4000), xpeer(t, &ua)]);
    assert!(a.send_ind(&mut h, &ua, b"probe").is_empty(), "未分配的中继端口不能打过去");
    assert!(h.peer(pa, &ua, b"probe").is_empty(), "未分配的中继端口发来的包不能转进来");
    assert_eq!(h.s.n.denied(Deny::SelfPort), 3);

    // 第二个分配起来以后，它的中继端口放行
    let mut b = Cli::new(&h, udp(2), "bob");
    let pb = b.allocate(&mut h);
    let ba = format!("1.2.3.4:{pb}");
    a.ok(&mut h, method::CHANNEL_BIND, |t| vec![chan(0x4000), xpeer(t, &ba)]);
    assert_eq!(a.send_ind(&mut h, &ba, b"ok").len(), 1);
    assert_eq!(h.send(a.five, &msg::chan_frame(0x4000, b"ok", true)).len(), 1);
    assert_eq!(h.peer(pa, &ba, b"ok").len(), 1);

    // B 到期（600 秒）但还没跑 tick，A 在 400 秒续过权限、通道（活到 1000 秒）和自己的分配：B 的端口已经不算在用了，连绑好的通道也拒
    h.wait(Duration::from_secs(400));
    a.ok(&mut h, method::CHANNEL_BIND, |t| vec![chan(0x4000), xpeer(t, &ba)]);
    h.wait(Duration::from_secs(200));
    assert_eq!(h.s.allocs(), 2, "还没 tick 回收 B");
    assert!(a.send_ind(&mut h, &ba, b"late").is_empty(), "对端分配已到期不该再放行");
    assert!(h.send(a.five, &msg::chan_frame(0x4000, b"late", true)).is_empty(), "已绑通道发往到期端口也要拦");
    assert!(h.peer(pa, &ba, b"late").is_empty());
    a.err(&mut h, method::CHANNEL_BIND, 403, |t| vec![chan(0x4001), xpeer(t, &ba)]);

    // B 重新分配拿到不同于 pb 的 pc，再主动 Refresh 0 释放后同样立即拒掉（此时已过 600s，B 换新凭据）
    h.tick();
    h.p.busy.insert(pb);
    let mut b = Cli::new(&h, udp(2), "bob");
    b.hello(&mut h);
    let pc = b.allocate(&mut h);
    assert_ne!(pc, pb);
    let ca = format!("1.2.3.4:{pc}");
    a.ok(&mut h, method::CREATE_PERMISSION, |t| vec![xpeer(t, &ca)]);
    a.ok(&mut h, method::CHANNEL_BIND, |t| vec![chan(0x4002), xpeer(t, &ca)]);
    assert_eq!(h.send(a.five, &msg::chan_frame(0x4002, b"live", true)).len(), 1);
    b.ok(&mut h, method::REFRESH, |_| vec![u32a(attr::LIFETIME, 0)]);
    assert!(h.send(a.five, &msg::chan_frame(0x4002, b"freed", true)).is_empty());
    assert!(a.send_ind(&mut h, &ca, b"freed").is_empty());
    assert_eq!(h.s.n.denied(Deny::SelfPort), 9);
}

// —— 限速 ——

/// 不认识的人拿得到的回应（401、Binding）按来源限速（每个来源容量 40）；认证过的不限。
#[test]
fn unauth_rate_limit() {
    let mut h = H::new();
    let a = udp(1);
    let n = (0..100).filter(|_| !h.send(a, &build(method::ALLOCATE, &txid(), &[rt(17)], None, false)).is_empty()).count();
    assert_eq!(n, 40);
    let b: Vec<u8> = build(method::BINDING, &txid(), &[], None, false);
    assert!(h.send(a, &b).is_empty(), "Binding 也算");
    assert!(!h.send(udp(2), &b).is_empty(), "别的来源照常");
    assert_eq!(h.s.n.get(C::Limited), 61);
    // 一秒补 20 个
    h.wait(Duration::from_secs(1));
    let n = (0..100).filter(|_| !h.send(a, &b).is_empty()).count();
    assert_eq!(n, 20);
    // 认证过的不限
    let mut c = Cli::new(&h, udp(3), "alice");
    c.allocate(&mut h);
    for _ in 0..100 {
        c.ok(&mut h, method::REFRESH, |_| vec![]);
    }
}

/// 伪造来源塞满 1024 项未认证限速表后，新客户端照样拿得到 401、带过期 NONCE 的客户端照样拿得到 438；同时随机抽样
/// 淘汰最闲项，正在被高频伪造攻击的单一受害者不会被淘汰洗白突破单源速率上限。
#[test]
fn spoofed_sources_do_not_starve_401_or_438() {
    let mut g = cfg();
    g.lim = crate::turn::LIMITS;
    let mut h = H::with(g);

    // 先拿一个合法 NONCE，推进到过期（没有分配，再来 Allocate 需要 438 换新 NONCE）
    let stale_five = Five { via: Via::Udp { sock: 0, dst: None }, from: sa("9.9.1.1:40001") };
    let mut stale = Cli::new(&h, stale_five, "alice");
    stale.hello(&mut h);
    h.wait(auth::NONCE_LIFE);
    // 重新签发一份未过期的凭据、但保留已过期的 NONCE（验证表满时 438 换新 NONCE）
    let fresh_cred = auth::issue(&Secret::new(SECRET), "alice", h.unix(), auth::MAX_TTL).unwrap();
    stale.user = fresh_cred.username;
    stale.pass = fresh_cred.password;

    // 在 50ms 回满窗口内用超过 1024 个伪造来源塞满限速表并触发一次 sweep，再等 200ms 补回 200 个全局令牌（未满 1s 清表间隔）
    let unauth_req = build(method::ALLOCATE, &txid(), &[rt(17)], None, false);
    for i in 0..1100u32 {
        if i == 800 {
            h.wait(Duration::from_millis(30));
        }
        let spoof = Five { via: Via::Udp { sock: 0, dst: None }, from: SocketAddr::from((Ipv4Addr::from(0x1400_0001 + i), 10000)) };
        h.send(spoof, &unauth_req);
    }
    h.wait(Duration::from_millis(200));

    // 新客户端拿得到 401 并完成 Allocate
    let fresh_five = Five { via: Via::Udp { sock: 0, dst: None }, from: sa("9.9.2.2:40002") };
    let mut fresh = Cli::new(&h, fresh_five, "bob");
    fresh.allocate(&mut h);

    // 带过期 NONCE 的新分配请求拿得到 438，换上新 NONCE 完成 Allocate
    let d = build(method::ALLOCATE, &txid(), &[rt(17)], Some(&stale), false);
    let out = h.send(stale.five, &d);
    assert_eq!(out.len(), 1, "来源表满时过期 NONCE 没拿到 438");
    let r = resp(&only(out, stale.five), None);
    assert_eq!(r.code, Some(438));
    stale.nonce = String::from_utf8(r.get(attr::NONCE).unwrap().to_vec()).unwrap();
    stale.ok(&mut h, method::ALLOCATE, |_| vec![rt(17)]);
    assert_eq!(h.s.allocs(), 2);

    // 对抗单源反射洗白：放宽全局桶专门检验表满淘汰策略——256 槽位填满后 50ms 内连续触发 500 次淘汰，低令牌的 victim 不应被淘汰重置突发
    let mut g2 = cfg();
    g2.lim = stun::Limits { rate: 20, burst: 40, global_rate: 50_000, global_burst: 50_000, sources: 256 };
    let mut h2 = H::with(g2);
    let victim = Five { via: Via::Udp { sock: 0, dst: None }, from: sa("198.51.100.9:5000") };
    let mut victim_replies = 0usize;
    for _ in 0..60 {
        if !h2.send(victim, &unauth_req).is_empty() {
            victim_replies += 1;
        }
    }
    assert_eq!(victim_replies, 40);
    for i in 0..255u32 {
        let f = Five { via: Via::Udp { sock: 0, dst: None }, from: SocketAddr::from((Ipv4Addr::from(0x2800_0001 + i), 12345)) };
        h2.send(f, &unauth_req);
        h2.send(f, &unauth_req); // 剩 38 个令牌，50ms 内不会回满成 40
    }
    for step in 0..50u32 {
        h2.wait(Duration::from_millis(1));
        for j in 0..10u32 {
            let spoof = Five {
                via: Via::Udp { sock: 0, dst: None },
                from: SocketAddr::from((Ipv4Addr::from(0x2900_0001 + step * 100 + j), 12345)),
            };
            h2.send(spoof, &unauth_req);
            if !h2.send(victim, &unauth_req).is_empty() {
                victim_replies += 1;
            }
        }
    }
    assert_eq!(h2.s.n.get(C::Full), 500, "应精确触发 500 次表满淘汰");
    // 50ms 最多正常补 1 个令牌（40 + 1 = 41）；若 victim 被淘汰洗白，重入一次就多拿 40 个
    assert!(victim_replies <= 42, "高频受攻击来源被淘汰洗白了：50ms 内共回了 {victim_replies} 次");
}

/// 1 毫秒的伪造洪泛：`per_ms` 个新来源（`next` 起递增的 IPv4）各发一个 `spoof`，`extra` 插在随机位置；返回 `extra` 的回应。
fn flood_ms(h: &mut H, spoof: &[u8], per_ms: usize, next: &mut u32, extra: Option<(Five, &[u8])>) -> Vec<Out> {
    let pos = rand::random_range(0..=per_ms);
    let mut got = Vec::new();
    for i in 0..=per_ms {
        if i == pos
            && let Some((f, d)) = extra
        {
            got = h.send(f, d);
        }
        if i < per_ms {
            let f = Five { via: Via::Udp { sock: 0, dst: None }, from: SocketAddr::from((Ipv4Addr::from(*next), 10000)) };
            *next += 1;
            h.send(f, spoof);
        }
    }
    h.wait(Duration::from_millis(1));
    got
}

/// UDP 上持续伪造新来源洪泛（不停）时，全局未认证桶一直见底，UDP 的合法新来源只是「有概率」拿到 401（比例打到
/// stderr）；TURN/TCP 的新来源不扣全局桶（三次握手过了，回包放大不了），照样拿到 401 并在洪泛中完成
/// Allocate。另外伪造 UDP 来源冒充 TCP 客户端的 IP、把这个 IP 的 UDP 按来源桶打空，TCP 上照样拿到 401（两种传输分开记）。
#[test]
fn udp_spoof_flood_does_not_block_tcp_401() {
    let unauth = build(method::ALLOCATE, &txid(), &[rt(17)], None, false);
    for rate in [1000usize, 2000, 5000, 20000] {
        let mut g = cfg();
        g.lim = crate::turn::LIMITS;
        g.policy.ports = (40000, 40063);
        g.total_quota = 64;
        g.user_quota = 64;
        g.tcp_max = 64;
        let mut h = H::with(g);
        let per_ms = rate / 1000;
        let mut next = 0x1400_0001u32;
        // 先洪泛 1.1 秒：全局桶的 1000 个突发耗光，进入稳态（之后一直不停）
        for _ in 0..1100 {
            flood_ms(&mut h, &unauth, per_ms, &mut next, None);
        }
        let (mut udp_ok, mut tcp_ok) = (0, 0);
        for k in 0..30u8 {
            let uf = Five { via: Via::Udp { sock: 0, dst: None }, from: SocketAddr::from(([9, 10, 1, k], 40000)) };
            let id = 1000 + k as u64;
            let tf = Five { via: Via::Tcp(id), from: SocketAddr::from(([9, 10, 2, k], 40000)) };
            assert!(h.tcp_open(id, tf.from).0);
            for _ in 0..3 {
                flood_ms(&mut h, &unauth, per_ms, &mut next, None);
            }
            if !flood_ms(&mut h, &unauth, per_ms, &mut next, Some((uf, &unauth))).is_empty() {
                udp_ok += 1;
            }
            let out = flood_ms(&mut h, &unauth, per_ms, &mut next, Some((tf, &unauth)));
            if out.is_empty() {
                continue;
            }
            tcp_ok += 1;
            let r = resp(&only(out, tf), None);
            assert_eq!(r.code, Some(401));
            let mut c = Cli::new(&h, tf, "alice");
            c.nonce = String::from_utf8(r.get(attr::NONCE).unwrap().to_vec()).unwrap();
            let t = txid();
            let d = build(method::ALLOCATE, &t, &[rt(17)], Some(&c), true);
            let out = flood_ms(&mut h, &unauth, per_ms, &mut next, Some((tf, &d)));
            let r = resp(&only(out, tf), Some(&c.key()));
            assert_eq!((r.txid, r.class, r.mi), (t, Class::Success, Some(true)), "洪泛中 TCP 的 Allocate 没成：{r:?}");
            for _ in 0..5 {
                flood_ms(&mut h, &unauth, per_ms, &mut next, None);
            }
        }
        eprintln!("持续伪造洪泛 {rate} 包/秒：UDP 新来源拿到 401 {udp_ok}/30，TCP 新来源拿到 401 并建好分配 {tcp_ok}/30");
        assert_eq!(tcp_ok, 30, "{rate} 包/秒的 UDP 伪造洪泛饿住了 TCP 新来源");
        if rate <= 1000 {
            assert_eq!(udp_ok, 30, "洪泛不超过全局速率时 UDP 新来源应该都拿得到 401");
        }
    }
    // 伪造 UDP 来源冒充 TCP 客户端的 IP，把这个 IP 的 UDP 按来源桶打空：TCP 上照样拿到 401
    let mut h = H::new();
    let uf = Five { via: Via::Udp { sock: 0, dst: None }, from: sa("9.10.3.1:5000") };
    for _ in 0..60 {
        h.send(uf, &unauth);
    }
    assert!(h.send(uf, &unauth).is_empty(), "这个 IP 的 UDP 按来源桶应该空了");
    let tf = Five { via: Via::Tcp(1), from: sa("9.10.3.1:5001") };
    assert!(h.tcp_open(1, tf.from).0);
    assert_eq!(resp(&only(h.send(tf, &unauth), tf), None).code, Some(401));
}

/// 未认证限速表在反复填满、部分回满清表、表满抽样淘汰几十万次以后，容量和堆峰值恒等于初始预分配（不扩容），
/// 且墓碑攒满 `growth_left` 时由 hashbrown `rehash_in_place` 原地清零。
#[test]
fn unauth_table_sweeps_and_never_grows() {
    use crate::turn::LIMITS;
    let bind = pa_proto::stun::encode_binding_request(&[3u8; 12]);
    // (1) 线上 LIMITS（sources=1024，4096 桶）：跑 300 轮清表与淘汰，容量和堆峰值恒为初始单次分配
    let ((init_cap, max_cap, evicted), peak) = crate::memtest::peak(|| {
        let mut g = cfg();
        g.lim = LIMITS;
        let mut h = H::with(g);
        let init_cap = h.s.unauth_len_and_cap().1;
        let mut max_cap = init_cap;
        let mut next_ip = 0x3000_0001u32;
        for _ in 0..300 {
            h.wait(Duration::from_millis(975));
            for _ in 0..300 {
                let f = Five { via: Via::Udp { sock: 0, dst: None }, from: SocketAddr::from((Ipv4Addr::from(next_ip), 9000)) };
                next_ip += 1;
                let mut o = Vec::new();
                h.s.on_client(h.now, f, &bind, &mut h.p, &mut o);
                max_cap = max_cap.max(h.s.unauth_len_and_cap().1);
            }
            h.wait(Duration::from_millis(30));
            for _ in 0..800 {
                let f = Five { via: Via::Udp { sock: 0, dst: None }, from: SocketAddr::from((Ipv4Addr::from(next_ip), 9000)) };
                next_ip += 1;
                let mut o = Vec::new();
                h.s.on_client(h.now, f, &bind, &mut h.p, &mut o);
                max_cap = max_cap.max(h.s.unauth_len_and_cap().1);
            }
        }
        assert!(h.s.unauth_len_and_cap().0 <= LIMITS.sources);
        let evicted = h.s.n.get(C::Full);
        drop(h);
        (init_cap, max_cap, evicted)
    });
    assert_eq!(max_cap, init_cap, "线上参数未认证限速表扩容了：{init_cap} -> {max_cap}");
    assert!(evicted > 10_000, "evicted={evicted}");
    assert!(peak <= crate::turn::HEAP_BOUND / 2, "peak={peak}");

    // (2) 精确半载桶对齐（sources=448 -> 2*448=896 -> 1024 桶，init_cap=896）：验证墓碑耗尽 growth_left 时原地整理不扩容
    let mut g2 = cfg();
    g2.lim = stun::Limits { sources: 448, ..LIMITS };
    let mut h2 = H::with(g2);
    let init2 = h2.s.unauth_len_and_cap().1;
    assert_eq!(init2, 896);
    let mut rehashed = 0usize;
    let mut next_ip = 0x5000_0001u32;
    for _ in 0..400 {
        h2.wait(Duration::from_millis(975));
        for _ in 0..224 {
            let before = h2.s.unauth_len_and_cap().1;
            let f = Five { via: Via::Udp { sock: 0, dst: None }, from: SocketAddr::from((Ipv4Addr::from(next_ip), 9000)) };
            next_ip += 1;
            let mut o = Vec::new();
            h2.s.on_client(h2.now, f, &bind, &mut h2.p, &mut o);
            let after = h2.s.unauth_len_and_cap().1;
            assert!(after <= init2, "扩容了：{init2} -> {after}");
            if before <= 448 && after == init2 {
                rehashed += 1;
            }
        }
        h2.wait(Duration::from_millis(30));
        for _ in 0..300 {
            let before = h2.s.unauth_len_and_cap().1;
            let f = Five { via: Via::Udp { sock: 0, dst: None }, from: SocketAddr::from((Ipv4Addr::from(next_ip), 9000)) };
            next_ip += 1;
            let mut o = Vec::new();
            h2.s.on_client(h2.now, f, &bind, &mut h2.p, &mut o);
            let after = h2.s.unauth_len_and_cap().1;
            assert!(after <= init2, "扩容了：{init2} -> {after}");
            if before <= 448 && after == init2 {
                rehashed += 1;
            }
        }
    }
    assert!(rehashed >= 3, "rehash_in_place 触发次数偏少：{rehashed}");
}

/// Binding 回 `XOR-MAPPED-ADDRESS`：`pa_proto::stun` 解得开，地址就是来源。
#[test]
fn binding_is_answered() {
    let mut h = H::new();
    let t: [u8; 12] = txid();
    let d = only(h.send(udp(7), &pa_proto::stun::encode_binding_request(&t)), udp(7));
    let r = resp(&d, None);
    assert_eq!(
        (r.class, r.method, r.txid, r.fingerprint, r.addr(attr::XOR_MAPPED_ADDRESS)),
        (Class::Success, method::BINDING, t, true, udp(7).from)
    );
    assert_eq!(d.len(), 40);
    // TCP 上也回
    let d = only(h.send(tcp(1, 1), &pa_proto::stun::encode_binding_request(&t)), tcp(1, 1));
    let r = resp(&d, None);
    assert_eq!((r.class, r.method, r.addr(attr::XOR_MAPPED_ADDRESS)), (Class::Success, method::BINDING, tcp(1, 1).from));
}

/// 不回的：垃圾、回应、别的方法、别的 indication。
#[test]
fn ignored_packets() {
    let mut h = H::new();
    let t = txid();
    let junk: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x80; 40],
        vec![0xC0; 40],
        vec![0x40, 0, 0, 4, 1, 2, 3, 4],
        Builder::new(method::ALLOCATE, Class::Success, &t).finish(),
        Builder::new(method::ALLOCATE, Class::Error, &t).finish(),
        Builder::new(method::BINDING, Class::Indication, &t).finish(),
        Builder::new(method::DATA, Class::Indication, &t).finish(),
        Builder::new(0x00A, Class::Request, &t).finish(),
        Builder::new(method::SEND, Class::Indication, &t).finish(),
    ];
    for d in &junk {
        assert!(h.send(udp(1), d).is_empty(), "{d:02x?}");
    }
    assert!(h.peer(PORTS.0, "8.8.8.8:1", b"x").is_empty(), "没分配的中继端口");
}

/// 单测里的伪随机数（splitmix64，种子固定，失败了能照原样重现）。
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
        (self.next() % n as u64) as usize
    }
}

/// 十万多个畸形包走完线上处理的全过程（客户端来的、对端来的、TCP 分帧），不许 panic。拿正常的请求、ChannelData
/// 随机改字节、截断、加长，也有纯随机的。
#[test]
fn junk_never_panics() {
    let mut h = H::new();
    let mut c = Cli::new(&h, udp(1), "alice");
    let port = c.allocate(&mut h);
    c.ok(&mut h, method::CHANNEL_BIND, |t| vec![chan(0x4000), xpeer(t, "8.8.8.8:53")]);
    let t = txid();
    let seeds: Vec<Vec<u8>> = vec![
        build(method::ALLOCATE, &t, &[rt(17)], Some(&c), true),
        build(method::CREATE_PERMISSION, &t, &[xpeer(&t, "8.8.8.8:1"), xpeer(&t, "[::ffff:1.2.3.4]:1")], Some(&c), true),
        build(method::CHANNEL_BIND, &t, &[chan(0x4001), xpeer(&t, "8.8.4.4:9")], Some(&c), false),
        build(method::REFRESH, &t, &[u32a(attr::LIFETIME, 700)], Some(&c), true),
        msg::chan_frame(0x4000, b"hello world", true),
        pa_proto::stun::encode_binding_request(&t).to_vec(),
    ];
    let mut g = Prng(0x7475_726e);
    let mut df = Deframer::new();
    for i in 0..120_000 {
        let mut d = seeds[g.below(seeds.len())].clone();
        match g.below(5) {
            0 => {
                for _ in 0..1 + g.below(4) {
                    let k = g.below(d.len());
                    d[k] = g.next() as u8;
                }
            }
            1 => d.truncate(g.below(d.len() + 1)),
            2 => d.extend((0..g.below(64)).map(|_| g.next() as u8)),
            3 => d = (0..g.below(200)).map(|_| g.next() as u8).collect(),
            _ => {
                // 改长度字段
                if d.len() >= 4 {
                    d[2] = g.next() as u8;
                    d[3] = g.next() as u8;
                }
            }
        }
        let five = if i % 3 == 0 { udp(1) } else { udp((i % 7) as u8 + 2) };
        h.send(five, &d);
        h.peer(port, "8.8.8.8:53", &d);
        if df
            .feed(&d, |f| {
                let _ = msg::parse(f);
            })
            .is_err()
        {
            df = Deframer::new();
        }
        if i % 1000 == 0 {
            h.wait(Duration::from_millis(50));
            h.tick();
        }
    }
}

// —— TCP ——

#[test]
fn deframer() {
    let t = txid();
    let a = build(method::ALLOCATE, &t, &[rt(17)], None, true);
    let b = msg::chan_frame(0x4000, b"hello", true);
    let c = pa_proto::stun::encode_binding_request(&t).to_vec();
    let stream = [a.clone(), b.clone(), c.clone()].concat();
    // 粘在一起
    let mut got = Vec::new();
    Deframer::new().feed(&stream, |f| got.push(f.to_vec())).unwrap();
    assert_eq!(got, vec![a.clone(), b.clone(), c.clone()]);
    // 一个字节一个字节、随便切
    for step in [1, 2, 3, 7, 19, 64] {
        let mut df = Deframer::new();
        let mut got = Vec::new();
        for ch in stream.chunks(step) {
            df.feed(ch, |f| got.push(f.to_vec())).unwrap();
        }
        assert_eq!(got, vec![a.clone(), b.clone(), c.clone()], "每次 {step} 字节");
    }
    // 半帧：先不交
    let mut df = Deframer::new();
    let mut got = Vec::new();
    df.feed(&a[..a.len() - 1], |f| got.push(f.to_vec())).unwrap();
    assert!(got.is_empty());
    df.feed(&a[a.len() - 1..], |f| got.push(f.to_vec())).unwrap();
    assert_eq!(got, vec![a.clone()]);
    // 最长的一帧正好放得下；ChannelData 的补齐算在帧里
    let big = msg::chan_frame(0x4000, &[7; msg::MAX_DATA], true);
    let mut got = Vec::new();
    Deframer::new().feed(&[big.clone(), big.clone()].concat(), |f| got.push(f.len())).unwrap();
    assert_eq!(got, vec![big.len(), big.len()]);
    assert!(big.len() <= MAX_FRAME);
    let mut odd = Vec::new();
    Deframer::new().feed(&msg::chan_frame(0x4000, b"x", true), |f| odd.push(f.to_vec())).unwrap();
    assert_eq!(odd, vec![vec![0x40, 0, 0, 1, b'x', 0, 0, 0]]);
    // 断开的
    let bad: Vec<(&str, Vec<u8>, FrameErr)> = vec![
        ("头两位 10", vec![0x80], FrameErr::NotTurn),
        ("头两位 11", vec![0xC0, 0, 0, 0], FrameErr::NotTurn),
        ("保留的通道号", vec![0x50, 0, 0, 4], FrameErr::Channel),
        ("ChannelData 太长", [&[0x40, 0][..], &((msg::MAX_DATA + 1) as u16).to_be_bytes()].concat(), FrameErr::TooLong),
        ("STUN 太长", [&[0, 3][..], &((msg::MAX_MSG - 20 + 4) as u16).to_be_bytes()].concat(), FrameErr::TooLong),
        ("STUN 长度不是 4 的倍数", vec![0, 3, 0, 5], FrameErr::Length),
    ];
    for (what, d, e) in bad {
        // 前面有一帧好的：先交出去，再报错
        let mut got = 0;
        assert_eq!(Deframer::new().feed(&[c.clone(), d].concat(), |_| got += 1), Err(e), "{what}");
        assert_eq!(got, 1, "{what}");
    }
}

#[test]
fn tcp_admission_and_idle() {
    use crate::turn::server::TCP_UNAUTH_IDLE;
    let mut h = H::new();
    let src = |n: u8| SocketAddr::from(([9, 9, 8, n], 1000));
    assert!(h.tcp_open(1, src(1)).0);
    assert!(h.tcp_open(2, src(1)).0);
    assert!(!h.tcp_open(3, src(1)).0, "每个来源 2 条");
    assert!(h.tcp_open(4, src(2)).0);
    // 连接 1 上分配：认证过，不算空闲
    let mut c = Cli::new(&h, Five { via: Via::Tcp(1), from: src(1) }, "alice");
    c.allocate(&mut h);
    assert!(h.tcp_open(5, src(3)).0);
    // 一共 4 条满了：新来的不拒，淘汰未认证条数最多的来源里最老的未认证连接（各来源都只剩 1 条未认证，一样老取编号小的 2），
    // 认证过的 1 不动
    assert_eq!(h.tcp_open(6, src(4)), (true, vec![Out::CloseTcp(2)]));
    // 别的没认证过，5 秒（`TCP_UNAUTH_IDLE`）就断
    h.wait(TCP_UNAUTH_IDLE - Duration::from_secs(1));
    assert!(h.tick().is_empty());
    h.wait(Duration::from_secs(1));
    let mut closed: Vec<u64> = h.tick().into_iter().map(|o| if let Out::CloseTcp(id) = o { id } else { panic!("{o:?}") }).collect();
    closed.sort();
    assert_eq!(closed, vec![4, 5, 6]);
    assert_eq!(h.s.tcp_conns(), 1);
    // 已认证连接分配删了以后 30 秒（`TCP_IDLE`）断
    c.ok(&mut h, method::REFRESH, |_| vec![u32a(attr::LIFETIME, 0)]);
    h.wait(TCP_IDLE - Duration::from_secs(1));
    assert!(h.tick().is_empty());
    h.wait(Duration::from_secs(1));
    assert_eq!(h.tick(), vec![Out::CloseTcp(1)]);
    // 连接断了，上面的分配跟着删
    assert!(h.tcp_open(7, src(5)).0);
    let mut d = Cli::new(&h, Five { via: Via::Tcp(7), from: src(5) }, "alice");
    d.allocate(&mut h);
    assert_eq!(h.s.allocs(), 1);
    h.s.tcp_closed(h.now, 7, &mut h.p);
    assert_eq!((h.s.allocs(), h.p.open.len(), h.s.tcp_conns()), (0, 0, 0));
}

/// 线上配额下每来源 IP 最多 4 条 TCP 连接（两个 IP 占不满 16 条），且未通过任何认证的连接（含什么都不发、只发
/// Binding、发错密码）5 秒就按空闲断开，不让攻击者白占 30 秒。
#[test]
fn tcp_slots_per_ip_and_unauthed_short_idle() {
    let mut c = cfg();
    c.tcp_max = crate::turn::TCP_MAX;
    c.tcp_per_src = crate::turn::TCP_PER_SRC;
    let mut h = H::with(c);
    let src = |ip: u8, port: u16| SocketAddr::from(([9, 9, 7, ip], port));

    // 两个攻击 IP 各试 8 条：每个 IP 最多收 4 条，一共只占 8 条，第 3 个 IP 的正常客户端照常连上并分配
    let mut opened_a = 0;
    let mut opened_b = 0;
    for i in 0..8u16 {
        if h.tcp_open(1 + i as u64, src(1, 2000 + i)).0 {
            opened_a += 1;
        }
        if h.tcp_open(101 + i as u64, src(2, 3000 + i)).0 {
            opened_b += 1;
        }
    }
    assert_eq!((opened_a, opened_b), (4, 4), "两个 IP 不该占超过 8 条");
    assert_eq!(h.s.tcp_conns(), 8);
    assert!(h.tcp_open(500, src(3, 4000)).0);
    let mut normal = Cli::new(&h, Five { via: Via::Tcp(500), from: src(3, 4000) }, "alice");
    normal.allocate(&mut h);

    // 再从另外两个 IP 把剩下的 7 个名额占满到 16 条；期间发 Binding 或错密码请求也不算认证通过
    for i in 0..4u16 {
        assert!(h.tcp_open(201 + i as u64, src(4, 5000 + i)).0);
    }
    for i in 0..3u16 {
        assert!(h.tcp_open(301 + i as u64, src(5, 6000 + i)).0);
    }
    assert_eq!(h.s.tcp_conns(), 16);
    // 16 条满了：新 IP 不拒，淘汰未认证条数最多的 IP（1、2、4 并列 4 条）里最老的（一样老取编号小的 1），见
    // `tcp_full_evicts_unauthed_from_busiest_ip`
    assert_eq!(h.tcp_open(999, src(6, 7000)), (true, vec![Out::CloseTcp(1)]));

    h.wait(Duration::from_secs(3));
    let f_bind = Five { via: Via::Tcp(2), from: src(1, 2001) };
    assert_eq!(h.send(f_bind, &pa_proto::stun::encode_binding_request(&txid())).len(), 1);
    let mut bad_cli = Cli::new(&h, Five { via: Via::Tcp(101), from: src(2, 3000) }, "bob");
    bad_cli.hello(&mut h);
    bad_cli.pass = "wrong-password".into();
    let bad_req = build(method::ALLOCATE, &txid(), &[rt(17)], Some(&bad_cli), false);
    assert_eq!(h.send(bad_cli.five, &bad_req).len(), 1);

    // 4 秒还没到 5 秒：未认证连接还在；到 5 秒：15 条未认证连接全部断开，只剩连接 500
    h.wait(Duration::from_secs(1));
    assert!(h.tick().is_empty());
    h.wait(Duration::from_secs(1));
    let closed = h.tick();
    assert_eq!(closed.len(), 15, "未认证的 15 条连接应在 5 秒全部断开：{closed:?}");
    assert_eq!(h.s.tcp_conns(), 1);
    assert!(h.tcp_open(1000, src(6, 7001)).0, "名额已空出");

    // 已经通过认证的连接（500 删掉分配后）：5 秒不断，满 30 秒才断
    normal.ok(&mut h, method::REFRESH, |_| vec![u32a(attr::LIFETIME, 0)]);
    h.wait(Duration::from_secs(5));
    let closed_5s = h.tick();
    assert_eq!(closed_5s, vec![Out::CloseTcp(1000)], "只有新开的未认证连接 1000 在 5 秒断，500 不断");
    h.wait(TCP_IDLE - Duration::from_secs(5));
    assert_eq!(h.tick(), vec![Out::CloseTcp(500)]);
}

/// TCP 名额满时不拒新连接，而是淘汰「未认证条数最多的那个 IP」里最老的未认证连接（计 `tcp_evict`）：4 个 IP 各开 4 条
/// 未认证连接占满 16 个名额、被淘汰就马上重连，新 IP 的连接照样进得来，并在攻击方不停重连中完成认证；已认证的连接不淘汰，
/// 全都认证过才拒（`tcp_full`）；每个 IP 4 条的上限不变。
#[test]
fn tcp_full_evicts_unauthed_from_busiest_ip() {
    use crate::turn::server::TCP_UNAUTH_IDLE;
    let mut c = cfg();
    c.tcp_max = crate::turn::TCP_MAX;
    c.tcp_per_src = crate::turn::TCP_PER_SRC;
    let mut h = H::with(c);
    let src = |ip: u8, port: u16| SocketAddr::from(([9, 9, 6, ip], port));
    let mut ip_of: HashMap<u64, u8> = HashMap::new();
    let mut id = 0u64;
    for ip in 1..=4u8 {
        for _ in 0..4 {
            id += 1;
            assert!(h.tcp_open(id, src(ip, 1000 + id as u16)).0);
            ip_of.insert(id, ip);
            h.wait(Duration::from_millis(1));
        }
    }
    assert_eq!(h.s.tcp_conns(), 16);
    // 每个 IP 4 条的上限不变：这个 IP 满了再连直接拒，不淘汰别人
    assert_eq!(h.tcp_open(99, src(1, 999)), (false, vec![]));
    // 新 IP：4 个 IP 并列 4 条未认证，淘汰其中最老的一条（连接 1）
    let legit = Five { via: Via::Tcp(100), from: src(5, 5000) };
    assert_eq!(h.tcp_open(100, legit.from), (true, vec![Out::CloseTcp(1)]));
    let mut lost = ip_of[&1];
    // 攻击方被淘汰就从那个 IP 马上重连：每次淘汰的都是还有 4 条的攻击 IP 里最老的，轮不到新 IP 那 1 条；新 IP 在这期间
    // 拿 401、再带凭据 Allocate
    let mut e = Cli::new(&h, legit, "alice");
    for round in 0..40u16 {
        h.wait(Duration::from_millis(5));
        id += 1;
        let (ok, out) = h.tcp_open(id, src(lost, 2000 + round));
        assert!(ok, "第 {round} 次重连被拒");
        ip_of.insert(id, lost);
        let [Out::CloseTcp(v)] = out[..] else { panic!("第 {round} 次重连：{out:?}") };
        assert_ne!(v, 100, "第 {round} 次重连挤掉了新 IP 的连接");
        lost = ip_of[&v];
        if round == 10 {
            e.hello(&mut h);
        }
        if round == 20 {
            e.ok(&mut h, method::ALLOCATE, |_| vec![rt(17)]);
        }
    }
    assert_eq!((h.s.tcp_conns(), h.s.n.get(C::TcpEvict)), (16, 41));
    // 未认证的 5 秒断：只剩新 IP 那条（认证过、有分配）
    h.wait(TCP_UNAUTH_IDLE);
    assert_eq!(h.tick().len(), 15);
    assert_eq!(h.s.tcp_conns(), 1);
    // 已认证的不淘汰：再开 15 条并各自认证一次（没分配的 Refresh 回 437 也算认证过），名额满了而且全认证过，新连接拒
    for k in 0..15u8 {
        let f = Five { via: Via::Tcp(200 + k as u64), from: SocketAddr::from(([9, 9, 5, k], 3000)) };
        assert_eq!(h.tcp_open(200 + k as u64, f.from), (true, vec![]));
        let mut a = Cli::new(&h, f, "bob");
        a.hello(&mut h);
        a.err(&mut h, method::REFRESH, 437, |_| vec![]);
    }
    let full = h.s.n.get(C::TcpFull);
    assert_eq!(h.tcp_open(300, src(6, 6000)), (false, vec![]));
    assert_eq!((h.s.n.get(C::TcpFull), h.s.tcp_conns()), (full + 1, 16));
}

/// 名额满时按每个 IP 的**未认证**条数挑淘汰对象，不按总条数。同一个 NAT（一个公网 IP）后面 3 条认证过的连接，加
/// 1 条最老、还没认证的；3 个攻击 IP 各 4 条未认证，正好占满 16 个名额。新 IP 连进来：按未认证条数，攻击 IP 各 4 条、NAT 只有
/// 1 条，淘汰攻击方最老的那条；按总条数的话 4 个 IP 并列 4 条，按最老会挤掉 NAT 那条。之后攻击方被淘汰就马上重连，NAT 那条和
/// 新 IP 那条都一直不被挤掉，NAT 那条在这期间完成认证、建好分配。
#[test]
fn tcp_full_picks_ip_by_unauthed_count_not_total() {
    let mut c = cfg();
    c.tcp_max = crate::turn::TCP_MAX;
    c.tcp_per_src = crate::turn::TCP_PER_SRC;
    let mut h = H::with(c);
    let src = |ip: u8, port: u16| SocketAddr::from(([9, 9, 4, ip], port));
    // NAT：最老的连接 1 先连上、一直没认证；连接 2–4 各认证一次（没分配的 Refresh 回 437 也算认证过）
    let pending = Five { via: Via::Tcp(1), from: src(1, 1001) };
    assert!(h.tcp_open(1, pending.from).0);
    for id in 2..=4u64 {
        h.wait(Duration::from_millis(1));
        let f = Five { via: Via::Tcp(id), from: src(1, 1000 + id as u16) };
        assert!(h.tcp_open(id, f.from).0);
        let mut a = Cli::new(&h, f, "bob");
        a.hello(&mut h);
        a.err(&mut h, method::REFRESH, 437, |_| vec![]);
    }
    // 3 个攻击 IP 各 4 条未认证
    let mut ip_of: HashMap<u64, u8> = HashMap::new();
    let mut id = 10u64;
    for ip in 2..=4u8 {
        for _ in 0..4 {
            h.wait(Duration::from_millis(1));
            id += 1;
            assert!(h.tcp_open(id, src(ip, 2000 + id as u16)).0);
            ip_of.insert(id, ip);
        }
    }
    assert_eq!(h.s.tcp_conns(), 16);
    // 新 IP：淘汰攻击方最老的（连接 11），不是 NAT 那条更老的连接 1
    assert_eq!(h.tcp_open(100, src(5, 5000)), (true, vec![Out::CloseTcp(11)]), "按总条数挑会挤掉 NAT 后面还没认证的连接 1");
    let mut lost = ip_of[&11];
    let mut nat = Cli::new(&h, pending, "alice");
    for round in 0..20u16 {
        h.wait(Duration::from_millis(5));
        id += 1;
        let (ok, out) = h.tcp_open(id, src(lost, 3000 + round));
        assert!(ok, "第 {round} 次重连被拒");
        ip_of.insert(id, lost);
        let [Out::CloseTcp(v)] = out[..] else { panic!("第 {round} 次重连：{out:?}") };
        assert!(v != 1 && v != 100, "第 {round} 次重连挤掉了只有 1 条未认证连接的 IP 的连接 {v}");
        lost = ip_of[&v];
        if round == 5 {
            nat.hello(&mut h);
        }
        if round == 10 {
            nat.ok(&mut h, method::ALLOCATE, |_| vec![rt(17)]);
        }
    }
    assert_eq!((h.s.tcp_conns(), h.s.allocs(), h.s.n.get(C::TcpEvict)), (16, 1, 21));
}

// —— 满表的内存 ——

/// 线上的上限（`MAX_ALLOCS` 个分配，每个 `MAX_PERMS` 个权限、`MAX_CHANS` 个通道，每个分配一个成员；成员状态表
/// `MAX_MEMBER_STATES` 项，多出来的是删光分配、带宽桶还没回满的冷却项；未认证限速和失败桶的来源表满；TCP 表满）把核心的表
/// 都撑满，量本线程堆上的峰值（`memtest`，含过程中的临时分配），要在 `HEAP_BOUND` 以内。
#[test]
fn full_table_memory() {
    use crate::turn::server::{FAIL_SOURCES, MAX_MEMBER_STATES};
    use crate::turn::{HEAP_BOUND, LIMITS, MAX_ALLOCS, TCP_MAX, TCP_PER_SRC};
    let mut c = cfg();
    c.policy.ports = (40000, 40000 + crate::turn::MAX_PORT_RANGE as u16 - 1);
    c.total_quota = MAX_ALLOCS;
    c.user_quota = MAX_ALLOCS;
    c.lim = LIMITS;
    c.tcp_max = TCP_MAX;
    c.tcp_per_src = TCP_PER_SRC;
    let ((), peak) = crate::memtest::peak(|| {
        let mut h = H::with(c);
        // 成员状态表的冷却项：开分配、转一个包吃掉成员带宽、删掉，没回满的带宽桶留在表里（走 TCP 的 5 元组，不扣全局未认证桶）
        for j in 0..(MAX_MEMBER_STATES - MAX_ALLOCS as usize) as u16 {
            let five = Five { via: Via::Tcp(10_000 + j as u64), from: SocketAddr::from(([9, 7, (j >> 8) as u8, j as u8], 5000)) };
            let mut cl = Cli::new(&h, five, &format!("m{:0>95}", j));
            cl.allocate(&mut h);
            cl.ok(&mut h, method::CREATE_PERMISSION, |t| vec![xpeer(t, "8.8.8.8:1")]);
            assert_eq!(cl.send_ind(&mut h, "8.8.8.8:53", &[0; 1000]).len(), 1);
            cl.ok(&mut h, method::REFRESH, |_| vec![u32a(attr::LIFETIME, 0)]);
        }
        for i in 0..MAX_ALLOCS as u16 {
            let five = Five { via: Via::Udp { sock: 0, dst: None }, from: SocketAddr::from(([9, 9, (i >> 8) as u8, i as u8], 5000)) };
            // 成员标识取最长的（`MAX_MEMBER = 96` 字节）
            let mut cl = Cli::new(&h, five, &format!("{:0>96}", i));
            cl.allocate(&mut h);
            for k in 0..MAX_PERMS as u16 {
                cl.ok(&mut h, method::CHANNEL_BIND, |t| {
                    vec![chan(0x4000 + k), xpeer(t, &format!("8.8.{}.{}:{}", k / 200, k % 200 + 1, 1000 + k))]
                });
            }
        }
        // 失败桶的来源表撑满：拿到 NONCE 以后发错密码（走 TCP 的 5 元组，不扣全局未认证桶）
        for j in 0..FAIL_SOURCES as u16 + 10 {
            let five = Five { via: Via::Tcp(20_000 + j as u64), from: SocketAddr::from(([9, 6, (j >> 8) as u8, j as u8], 5000)) };
            let mut cl = Cli::new(&h, five, "f");
            cl.hello(&mut h);
            cl.pass = "wrong-password".into();
            cl.err(&mut h, method::ALLOCATE, 401, |_| vec![rt(17)]);
        }
        // 限速的来源表撑满（中间等 30ms 补回 30 个全局令牌，不超过 50ms 回满窗口）
        for i in 0..LIMITS.sources as u32 + 10 {
            if i == 800 {
                h.wait(Duration::from_millis(30));
            }
            let f = Five { via: Via::Udp { sock: 0, dst: None }, from: SocketAddr::from((Ipv4Addr::from(0x0b00_0000 + i), 1)) };
            h.send(f, &build(method::ALLOCATE, &txid(), &[rt(17)], None, false));
        }
        for i in 0..TCP_MAX as u64 {
            assert!(h.tcp_open(100 + i, SocketAddr::from(([9, 8, 7, i as u8], 1))).0);
        }
        assert_eq!(h.s.allocs(), MAX_ALLOCS as usize);
        assert_eq!(h.s.tcp_conns(), TCP_MAX);
        assert_eq!(h.s.unauth_len_and_cap().0, LIMITS.sources, "来源表没满");
        assert!(h.s.n.get(C::Full) > 0, "来源表没触发淘汰");
        assert_eq!(h.s.fail_len_and_cap().0, FAIL_SOURCES, "失败桶的来源表没满");
        assert_eq!(h.s.member_states(), MAX_MEMBER_STATES, "成员状态表没满");
        // 整个状态在这里还活着：峰值包括它
        drop(h);
    });
    eprintln!("TURN 核心满表的堆峰值 {peak} 字节（上界 {HEAP_BOUND}）");
    assert!(peak <= HEAP_BOUND, "满表 {peak} 字节，超过 HEAP_BOUND {HEAP_BOUND}");
    // 下界：至少有两张限速来源表那么大（量对了东西）
    let tables = crate::turn::server::unauth_table_bytes(LIMITS.sources) + crate::turn::server::unauth_table_bytes(FAIL_SOURCES);
    assert!(peak >= tables, "{peak}");
}

// —— 计数和参数 ——

#[test]
fn counter_names() {
    assert_eq!(C::NAMES.len(), C::N);
    let mut names: Vec<String> = crate::turn::server::Counts::snapshot(&H::new().s.n).into_iter().map(|(k, _)| k).collect();
    let n = names.len();
    names.sort();
    names.dedup();
    assert_eq!(names.len(), n, "计数的名字重复了");
    assert!(names.contains(&"deny_mapped".to_string()) && names.contains(&"e486".to_string()));
}

/// `pa-hub serve` 的命令行里的 TURN 参数（和线上同一个解析器）。
fn parse(extra: &[&str]) -> crate::turn::TurnArgs {
    let mut v = vec!["pa-hub", "serve", "--token", "0123456789abcdef0123"];
    v.extend_from_slice(extra);
    let cli = <crate::Cli as clap::Parser>::try_parse_from(v).unwrap_or_else(|e| panic!("{e}"));
    let a = crate::Cmd::into_serve(cli.cmd);
    a.turn
}

fn secret_file(dir: &crate::testutil::TempDir, name: &str, body: &[u8], mode: u32) -> String {
    use std::os::unix::fs::PermissionsExt;
    let p = dir.file(name);
    std::fs::write(&p, body).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    p
}

/// 不写 `--turn-listen` 就不开，别的参数写成什么都不看（不影响现在的部署）；写了就全查一遍，密钥文件在这里读（去掉首尾空白）。
#[test]
fn config_defaults_and_off() {
    assert!(parse(&[]).config().unwrap().is_none());
    assert!(parse(&["--turn-public-ip", "garbage", "--turn-relay-ports", "x"]).config().unwrap().is_none());
    let dir = crate::testutil::TempDir::new("pa-hub-turn-test");
    let f = secret_file(&dir, "s", b"  0123456789abcdef-secret \n", 0o600);
    let c =
        parse(&["--turn-listen", "0.0.0.0:3479", "--turn-public-ip", "203.0.113.9", "--turn-secret-file", &f]).config().unwrap().unwrap();
    assert_eq!(c.listen, vec!["0.0.0.0:3479".parse::<std::net::SocketAddrV4>().unwrap()]);
    let k = &c.core;
    assert_eq!((k.policy.public_ip, k.policy.ports, k.realm.as_str()), (Ipv4Addr::new(203, 0, 113, 9), (49160, 49259), "pa-hub"));
    assert_eq!(
        (k.user_quota, k.total_quota, k.max_bps, k.user_bps, k.bps_capacity, k.max_lifetime),
        (20, 60, 625_000, 625_000, 1_250_000, 3600)
    );
    assert_eq!((k.lim.sources, k.tcp_max, k.tcp_per_src), (1024, 16, 4));
    assert_eq!(auth::password(&c.secret, "u"), auth::password(&Secret::new(b"0123456789abcdef-secret"), "u"), "密钥去掉首尾空白");
    let three = ["--turn-listen", "127.0.0.1:3479, 127.0.0.2:3479", "--turn-listen", "127.0.0.3:3479", "--turn-public-ip", "1.2.3.4"];
    let e = parse(&three).config().map(|_| ()).unwrap_err();
    assert!(e.contains("--turn-secret-file"), "{e}");
    let with_secret: Vec<&str> = three.iter().copied().chain(["--turn-secret-file", f.as_str()]).collect();
    assert_eq!(parse(&with_secret).config().unwrap().unwrap().listen.len(), 3, "可以写几次、也可以逗号分隔");
}

#[test]
fn ephemeral_port_overlap_check() {
    use crate::turn::net::ephemeral_overlap;
    assert_eq!(ephemeral_overlap((20000, 20031), "32768\t60999\n", ""), None, "在临时端口段外");
    assert_eq!(ephemeral_overlap((49160, 49259), "32768\t60999\n", "\n"), Some((32768, 60999)), "默认端口段落在临时端口段内且未预留");
    assert_eq!(ephemeral_overlap((49160, 49259), "32768 60999", "49160-49258\n"), Some((32768, 60999)), "少预留了一个端口");
    assert_eq!(ephemeral_overlap((49160, 49259), "32768\t60999\n", "49160-49259\n"), None, "完整预留");
    assert_eq!(ephemeral_overlap((49160, 49162), "32768 60999", "49160-49161, 49162\n"), None, "分段加单端口完整预留");
    assert_eq!(ephemeral_overlap((32760, 32770), "32768 60999", "32768-32770"), None, "只预留交集那一段也够");
}

/// 每个参数的错：起不来，错误信息说清是哪个参数；错误信息里不带密钥文件的内容。
#[test]
fn config_errors() {
    let dir = crate::testutil::TempDir::new("pa-hub-turn-test");
    let f = secret_file(&dir, "s", b"0123456789abcdef-secret", 0o600);
    let open = secret_file(&dir, "open", b"0123456789abcdef-secret", 0o644);
    let short = secret_file(&dir, "short", b"  0123456789abcde \n", 0o600);
    let big = secret_file(&dir, "big", &[b'x'; 4097], 0o600);
    let d = dir.path().to_string_lossy().into_owned();
    let r33 = "r".repeat(33);
    let run = |over: &[(&str, &str)]| -> String {
        let mut m: Vec<(&str, &str)> =
            vec![("--turn-listen", "0.0.0.0:3479"), ("--turn-public-ip", "203.0.113.9"), ("--turn-secret-file", f.as_str())];
        for &(k, v) in over {
            match m.iter_mut().find(|(a, _)| *a == k) {
                Some(x) => x.1 = v,
                None => m.push((k, v)),
            }
        }
        let v: Vec<&str> = m.iter().flat_map(|&(k, v)| [k, v]).collect();
        parse(&v).config().map(|_| ()).unwrap_err()
    };
    let cases: Vec<(Vec<(&str, &str)>, &str)> = vec![
        (vec![("--turn-listen", "[::]:3479")], "IPv4"),
        (vec![("--turn-listen", "turn.example.com:3479")], "--turn-listen"),
        (vec![("--turn-listen", "0.0.0.0:3479,0.0.0.0:3479")], "两次"),
        (vec![("--turn-listen", "127.0.0.1:1,127.0.0.1:2,127.0.0.1:3,127.0.0.1:4,127.0.0.1:5")], "最多 4"),
        (vec![("--turn-listen", "0.0.0.0:49200")], "中继端口段里"),
        (vec![("--turn-relay-ports", "49260-49160")], "--turn-relay-ports"),
        (vec![("--turn-relay-ports", "80-90")], "--turn-relay-ports"),
        (vec![("--turn-relay-ports", "20000-21024")], "最多 1024"),
        (vec![("--turn-relay-ports", "49160")], "--turn-relay-ports"),
        (vec![("--turn-public-ip", "")], "--turn-public-ip"),
        (vec![("--turn-public-ip", "::1")], "--turn-public-ip"),
        (vec![("--turn-public-ip", "0.0.0.0")], "不能当中继地址"),
        (vec![("--turn-public-ip", "224.0.0.1")], "不能当中继地址"),
        (vec![("--turn-realm", "")], "--turn-realm"),
        (vec![("--turn-realm", "pa hub")], "--turn-realm"),
        (vec![("--turn-realm", r33.as_str())], "--turn-realm"),
        (vec![("--turn-total-quota", "0")], "--turn-total-quota"),
        (vec![("--turn-total-quota", "65")], "--turn-total-quota"),
        (vec![("--turn-relay-ports", "49160-49169")], "--turn-total-quota"),
        (vec![("--turn-user-quota", "0")], "--turn-user-quota"),
        (vec![("--turn-user-quota", "61")], "--turn-user-quota"),
        (vec![("--turn-max-bps", "2999")], "--turn-max-bps"),
        (vec![("--turn-user-bps", "2999")], "--turn-user-bps"),
        (vec![("--turn-bps-capacity", "2999")], "--turn-bps-capacity"),
        (vec![("--turn-max-lifetime", "599")], "--turn-max-lifetime"),
        (vec![("--turn-max-lifetime", "86401")], "--turn-max-lifetime"),
        (vec![("--turn-secret-file", "")], "--turn-secret-file"),
        (vec![("--turn-secret-file", "/nonexistent/pa-hub-turn-secret")], "--turn-secret-file"),
        (vec![("--turn-secret-file", open.as_str())], "chmod 600"),
        (vec![("--turn-secret-file", short.as_str())], "太短"),
        (vec![("--turn-secret-file", big.as_str())], "4096"),
        (vec![("--turn-secret-file", d.as_str())], "不是普通文件"),
    ];
    for (over, want) in cases {
        let e = run(&over);
        assert!(e.contains(want), "{over:?}：{e}");
        assert!(!e.contains("0123456789abcdef"), "错误信息里有密钥：{e}");
    }
}

/// `al.expires <= al.exp`：不论请求多大 LIFETIME，Allocate 与 Refresh 的生存期都截断到凭据剩余秒数，绝不超期存活。
#[test]
fn alloc_lifetime_capped_by_cred_exp() {
    let mut h = H::new();
    let s = Secret::new(SECRET);
    let par2_member = format!("{}.{}", "0123456789abcdef", "aa".repeat(32));
    let cred = auth::issue(&s, &par2_member, h.unix(), Duration::from_secs(240)).unwrap();
    let mut c = Cli { five: udp(1), user: cred.username, pass: cred.password, realm: REALM.into(), nonce: String::new() };
    c.hello(&mut h);
    let r = c.call(&mut h, method::ALLOCATE, |_| vec![rt(17), u32a(attr::LIFETIME, 3600)]);
    assert_eq!((r.class, r.lifetime()), (Class::Success, 240), "Allocate 生存期必须受凭据到期时刻截断");
    h.wait(Duration::from_secs(100));
    let r = c.call(&mut h, method::REFRESH, |_| vec![u32a(attr::LIFETIME, 3600)]);
    assert_eq!((r.class, r.lifetime()), (Class::Success, 140), "Refresh 生存期必须受凭据到期时刻截断");
    h.wait(Duration::from_secs(140));
    h.tick();
    assert_eq!((h.s.allocs(), h.p.open.len()), (0, 0), "到达凭据到期时刻必须立即回收分配与中继端口");
}

/// 全部 4 个 TURN 方法（Allocate / Refresh / CreatePermission / ChannelBind）快慢路径同步直查 `MemberChecker`：
/// - `Denied`：Allocate 直接 403；已有分配的 Refresh / CreatePermission / ChannelBind（含命中缓存的快路径与换 NONCE 的慢路径）
///   均回 403（带 MI）、当场删分配并关端口，TCP 额外发出 `Out::CloseTcp`；
/// - `Unavailable`：回 500，不误删已有分配。
#[test]
fn live_member_checker_all_four_methods_fast_and_slow() {
    use crate::turn::rate::{MemberChecker, MemberStatus};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU8, Ordering};

    struct FakeChecker(AtomicU8);
    impl FakeChecker {
        fn set(&self, st: MemberStatus) {
            let v = match st {
                MemberStatus::Allowed => 0,
                MemberStatus::Denied => 1,
                MemberStatus::Unavailable => 2,
            };
            self.0.store(v, Ordering::SeqCst);
        }
    }
    impl MemberChecker for FakeChecker {
        fn check_turn_member(&self, _member: &str) -> MemberStatus {
            match self.0.load(Ordering::SeqCst) {
                0 => MemberStatus::Allowed,
                1 => MemberStatus::Denied,
                _ => MemberStatus::Unavailable,
            }
        }
        fn turn_kick_token(&self, _member: &str) -> Option<tokio_util::sync::CancellationToken> {
            None
        }
    }

    let chk = Arc::new(FakeChecker(AtomicU8::new(1))); // 初始 Denied
    let t0 = Instant::now();
    let mut h = H {
        s: Server::with_checker(cfg(), Secret::new(SECRET), [7; 32], t0, UNIX0, Some(chk.clone())),
        p: FakePorts::default(),
        now: t0,
        t0,
    };
    let member = format!("{}.{}", "0123456789abcdef", "11".repeat(32));
    // 1. Allocate 在 Denied 时直接 403，不建分配
    let mut c = Cli::new(&h, udp(1), &member);
    c.hello(&mut h);
    let r = c.err(&mut h, method::ALLOCATE, 403, |_| vec![rt(17)]);
    assert_eq!(r.mi, Some(true));
    assert_eq!(h.s.allocs(), 0);

    // 2. 切 Allowed 后，分别测试 Refresh / CreatePermission / ChannelBind 在快路径和慢路径上被吊销（Denied）
    for (idx, (method_id, slow_path)) in [
        (method::REFRESH, false),
        (method::CREATE_PERMISSION, false),
        (method::CHANNEL_BIND, false),
        (method::REFRESH, true),
        (method::CREATE_PERMISSION, true),
        (method::CHANNEL_BIND, true),
    ]
    .into_iter()
    .enumerate()
    {
        chk.set(MemberStatus::Allowed);
        let id = 10 + idx as u64;
        let five = tcp(id, 1 + idx as u8);
        assert!(h.tcp_open(id, five.from).0);
        let mut cli = Cli::new(&h, five, &member);
        cli.allocate(&mut h);
        assert_eq!(h.s.allocs(), 1);

        // Unavailable 先回 500 且不删分配
        chk.set(MemberStatus::Unavailable);
        let r500 = cli.call(&mut h, method_id, |t| match method_id {
            method::REFRESH => vec![],
            method::CREATE_PERMISSION => vec![xpeer(t, "8.8.8.8:1")],
            _ => vec![chan(0x4000), xpeer(t, "8.8.8.8:1")],
        });
        assert_eq!((r500.class, r500.code), (Class::Error, Some(500)));
        assert_eq!(h.s.allocs(), 1, "Unavailable 不能误删已有分配");

        if slow_path {
            // 换新 NONCE 迫使走慢路径
            h.wait(Duration::from_secs(1));
            let r401 = resp(&only(h.send(five, &build(method::REFRESH, &txid(), &[], None, false)), five), None);
            cli.nonce = String::from_utf8(r401.get(attr::NONCE).unwrap().to_vec()).unwrap();
        }
        chk.set(MemberStatus::Denied);
        let t = txid();
        let attrs = match method_id {
            method::REFRESH => vec![],
            method::CREATE_PERMISSION => vec![xpeer(&t, "8.8.8.8:1")],
            _ => vec![chan(0x4000), xpeer(&t, "8.8.8.8:1")],
        };
        let outs = h.send(five, &build(method_id, &t, &attrs, Some(&cli), true));
        assert!(outs.iter().any(|o| matches!(o, Out::CloseTcp(x) if *x == id)), "TCP 被吊销必须发 CloseTcp：{outs:?}");
        let reply_data = outs
            .iter()
            .find_map(|o| match o {
                Out::Client { to, data, .. } if *to == five => Some(data.as_slice()),
                _ => None,
            })
            .expect("应回 403");
        let r = resp(reply_data, Some(&cli.key()));
        assert_eq!((r.class, r.code, r.mi), (Class::Error, Some(403), Some(true)), "method={method_id:#x} slow={slow_path}");
        assert_eq!((h.s.allocs(), h.p.open.len(), h.s.tcp_conns()), (0, 0, 0), "吊销后必须当场删分配关端口断 TCP");
    }
}

/// `Server::kick_member` 精确删除被踢成员的 UDP/TCP 分配并关闭其 TCP 连接，不影响其他成员。
#[test]
fn kick_member_deletes_alloc_and_closes_tcp() {
    let mut h = H::new();
    let victim = format!("{}.{}", "0123456789abcdef", "22".repeat(32));
    let bystander = format!("{}.{}", "0123456789abcdef", "33".repeat(32));
    assert!(h.tcp_open(42, tcp(42, 1).from).0);
    let mut v_tcp = Cli::new(&h, tcp(42, 1), &victim);
    let p1 = v_tcp.allocate(&mut h);
    let mut v_udp = Cli::new(&h, udp(2), &victim);
    let p2 = v_udp.allocate(&mut h);
    let mut ok = Cli::new(&h, udp(3), &bystander);
    let p3 = ok.allocate(&mut h);
    assert_eq!((h.s.allocs(), h.p.open.len()), (3, 3));

    let mut out = Vec::new();
    let kicked = h.s.kick_member(h.now, &victim, &mut h.p, &mut out);
    assert_eq!(kicked, 2);
    assert_eq!(out, vec![Out::CloseTcp(42)]);
    assert_eq!((h.s.allocs(), h.s.tcp_conns()), (1, 0));
    assert!(!h.p.open.contains(&p1) && !h.p.open.contains(&p2) && h.p.open.contains(&p3));
}

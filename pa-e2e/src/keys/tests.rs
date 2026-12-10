use super::*;

fn unhex(s: &str) -> [u8; 32] {
    hex::decode(s).unwrap().try_into().unwrap()
}

/// 32 字节：第 0 字节 b、第 31 字节 last，中间全 ff（拼 p 附近的数）。
fn pfx(b: u8, last: u8) -> [u8; 32] {
    let mut x = [0xffu8; 32];
    x[0] = b;
    x[31] = last;
    x
}

#[test]
fn kind_and_cid() {
    assert_eq!("device".parse::<Kind>(), Ok(Kind::Device));
    assert_eq!("web".parse::<Kind>(), Ok(Kind::Web));
    assert!("admin".parse::<Kind>().is_err());
    assert_eq!(Kind::from_u8(0), None);
    assert_eq!(Kind::from_u8(4), None);
    for ok in ["a", "mac", "A.b_c:d@e-f", &"x".repeat(64)] {
        assert!(valid_cid(ok), "{ok}");
    }
    for bad in ["", "a b", "a/b", "é", &"x".repeat(65)] {
        assert!(!valid_cid(bad), "{bad}");
    }
    assert!(Identity::generate("bad cid").is_err());
}

/// 小阶、非规范、不在曲线上的签名公钥都要拒绝。十六进制向量是 libsodium 黑名单里的 8 阶点。
#[test]
fn check_sig_pub_vectors() {
    let id = Identity::generate("mac").unwrap();
    assert_eq!(check_sig_pub(&id.member(Kind::Device).sig_pub), Ok(()));
    let mut one = [0u8; 32];
    one[0] = 1;
    let mut neg_zero = one;
    neg_zero[31] = 0x80; // x=0 却带符号位
    let bad: Vec<(&str, [u8; 32])> = vec![
        ("y=0（4 阶）", [0u8; 32]),
        ("单位元", one),
        ("y=p-1（2 阶）", pfx(0xec, 0x7f)),
        ("8 阶 a", unhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05")),
        ("8 阶 b", unhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")),
        ("8 阶 a 另一符号", unhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85")),
        ("非规范 y=p（=0）", pfx(0xed, 0x7f)),
        ("非规范 y=p+1（=1）", pfx(0xee, 0x7f)),
        ("x=0 带符号位", neg_zero),
    ];
    for (name, b) in &bad {
        assert!(check_sig_pub(b).is_err(), "{name} 应被拒绝");
    }
    assert_eq!(check_sig_pub(&one), Err(KeyError::SigSmallOrder));
    assert_eq!(check_sig_pub(&neg_zero), Err(KeyError::SigNonCanonical));
    // 非规范编码的大阶点：y ∈ [p+2, p+18]（= 2..18）里在曲线上的那些；只有规范编码检查能拦住
    let mut non_canon = 0;
    for i in 2u8..=18 {
        let b = pfx(0xed + i, 0x7f);
        let r = check_sig_pub(&b);
        assert!(r.is_err(), "y=p+{i} 应被拒绝");
        if r == Err(KeyError::SigNonCanonical) {
            non_canon += 1;
        }
    }
    assert!(non_canon > 0, "没测到非规范编码的大阶点");
    let off = (2u8..255).filter(|&i| {
        let mut b = [0u8; 32];
        b[0] = i;
        check_sig_pub(&b) == Err(KeyError::SigNotOnCurve)
    });
    assert!(off.count() > 0, "没测到不在曲线上的编码");
}

/// X25519 公钥的边界：小阶点（u = 0、1、两个 8 阶点、p-1）和非规范编码（u ≥ p、最高位为 1）都拒，u = p-2 照收。
#[test]
fn check_kex_pub_vectors() {
    let id = Identity::generate("mac").unwrap();
    let good = id.member(Kind::Device).kex_pub;
    assert_eq!(check_kex_pub(&good), Ok(()));
    let mut top = good;
    top[31] |= 0x80;
    let mut one = [0u8; 32];
    one[0] = 1;
    let bad: Vec<(&str, [u8; 32], KeyError)> = vec![
        ("u=0", [0u8; 32], KeyError::KexSmallOrder),
        ("u=1", one, KeyError::KexSmallOrder),
        ("8 阶 a", unhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"), KeyError::KexSmallOrder),
        ("8 阶 b", unhex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"), KeyError::KexSmallOrder),
        ("u=p-1", pfx(0xec, 0x7f), KeyError::KexSmallOrder),
        ("非规范 u=p", pfx(0xed, 0x7f), KeyError::KexNonCanonical),
        ("非规范 u=p+1", pfx(0xee, 0x7f), KeyError::KexNonCanonical),
        ("最高位", top, KeyError::KexNonCanonical),
    ];
    for (name, b, want) in &bad {
        assert_eq!(check_kex_pub(b), Err(*want), "{name}");
    }
    // 只差一点不到 p 的大阶点是规范的（u = p-2 = 2^255-21）
    assert_eq!(check_kex_pub(&pfx(0xeb, 0x7f)), Ok(()));
}

#[test]
fn identity_roundtrip_and_fpr_layout() {
    let id = Identity::generate("mac").unwrap();
    let (seed, kex) = id.secret_bytes();
    let id2 = Identity::from_secret("mac", &seed, &kex).unwrap();
    assert_eq!(id2.fpr(), id.fpr());
    let m = id.member(Kind::Web);
    // fpr = SHA-256("pa/fpr/v1" ‖ 0x00 ‖ 签名公钥 ‖ 收信公钥)，和种类、cid 无关
    let mut raw = b"pa/fpr/v1\0".to_vec();
    raw.extend_from_slice(&m.sig_pub);
    raw.extend_from_slice(&m.kex_pub);
    assert_eq!(m.fpr().0, sha256(&raw));
    assert_eq!(id.member(Kind::Device).fpr(), m.fpr());
    assert_eq!(m.fpr().kid().0, m.fpr().0[..8]);
    let s = m.fpr().short();
    assert_eq!(s.len(), 19);
    assert_eq!(&s[..4], &hex::encode(&m.fpr().0[..2]));
    // 成员记录：str8 cid ‖ u8 kind ‖ [32] ‖ [32]
    let mut w = Writer::default();
    m.encode(&mut w).unwrap();
    let b = w.into_vec();
    assert_eq!(b[0], 3);
    assert_eq!(&b[1..4], b"mac");
    assert_eq!(b[4], Kind::Web as u8);
    assert_eq!(&b[5..37], &m.sig_pub);
    assert_eq!(&b[37..69], &m.kex_pub);
    let mut r = Reader::new(&b);
    assert_eq!(Member::decode(&mut r).unwrap(), m);
    r.finish().unwrap();
    // 种类 0 或 4、cid 有空格：格式错
    for (i, v) in [(4usize, 0u8), (4, 4), (2, b' ')] {
        let mut x = b.clone();
        x[i] = v;
        assert!(Member::decode(&mut Reader::new(&x)).is_err());
    }
    // 私钥不出现在 Debug 里
    assert!(!format!("{id:?}").contains(&hex::encode(&seed[..])));
}

/// 单位元当公钥、R 也是单位元、S = 0 的「万能签名」对任何消息都成立：只比 R 字节的验签会认，
/// 所以 verify_sig 先查公钥（check_sig_pub 拒绝小阶点）。
#[test]
fn verify_rejects_weak_key_signature() {
    let mut ident = [0u8; 32];
    ident[0] = 1;
    let mut sig = [0u8; 64];
    sig[0] = 1;
    assert!(!verify_sig(&ident, "pa/test/v1", &[b"anything"], &sig));
}

#[test]
fn signature_domain_separation() {
    let id = Identity::generate("mac").unwrap();
    let pk = id.member(Kind::Device).sig_pub;
    let sig = id.sign("pa/roster/v1", &[b"same bytes"]);
    assert!(verify_sig(&pk, "pa/roster/v1", &[b"same bytes"], &sig));
    for other in ["pa/env/v2", "pa/pair-ack/v1"] {
        assert!(!verify_sig(&pk, other, &[b"same bytes"], &sig), "名册签名不能当 {other} 的签名用");
    }
    // 分段方式不影响：标签 ‖ 0 ‖ 内容 按字节拼起来
    assert!(verify_sig(&pk, "pa/roster/v1", &[b"same ", b"bytes"], &sig));
}

#[test]
fn hub_auth_signature_is_separate() {
    let id = Identity::generate("mac").unwrap();
    let pk = id.member(Kind::Device).sig_pub;
    let sig = id.sign_hub_auth(b"transcript");
    assert!(verify_hub_auth(&pk, b"transcript", &sig));
    assert!(!verify_hub_auth(&pk, b"transcripT", &sig));
    // 名册签名拿不来当 Hub 认证，反过来也不行
    assert!(!verify_sig(&pk, "pa/roster/v1", &[b"transcript"], &sig));
    assert!(!verify_hub_auth(&pk, b"transcript", &id.sign("pa/roster/v1", &[b"transcript"])));
    let other = Identity::generate("pc").unwrap();
    assert!(!verify_hub_auth(&other.member(Kind::Node).sig_pub, b"transcript", &sig));
}

#[test]
fn pair_pop_signature_roundtrip_and_tamper_rejected() {
    let id = Identity::generate("mac-01").unwrap();
    let m = id.member(Kind::Node);
    let ts_ms = 1_764_374_400_123u64;
    let nonce = [0x42u8; 16];
    let sig = id.sign_pair_pop(&m.kex_pub, ts_ms, &nonce);

    assert!(verify_pair_pop_sig(&m.sig_pub, "mac-01", &m.kex_pub, ts_ms, &nonce, &sig));
    assert!(!verify_pair_pop_sig(&m.sig_pub, "mac-02", &m.kex_pub, ts_ms, &nonce, &sig));
    let mut bad_kex = m.kex_pub;
    bad_kex[0] ^= 1;
    assert!(!verify_pair_pop_sig(&m.sig_pub, "mac-01", &bad_kex, ts_ms, &nonce, &sig));
    assert!(!verify_pair_pop_sig(&m.sig_pub, "mac-01", &m.kex_pub, ts_ms + 1, &nonce, &sig));
    let mut bad_nonce = nonce;
    bad_nonce[15] ^= 1;
    assert!(!verify_pair_pop_sig(&m.sig_pub, "mac-01", &m.kex_pub, ts_ms, &bad_nonce, &sig));
    let mut bad_sig = sig;
    bad_sig[0] ^= 1;
    assert!(!verify_pair_pop_sig(&m.sig_pub, "mac-01", &m.kex_pub, ts_ms, &nonce, &bad_sig));
    // 域分离：不能拿 hub auth 或名册签名冒充配对 PoP
    assert!(!verify_hub_auth(&m.sig_pub, b"mac-01", &sig));
    let other = Identity::generate("mac-01").unwrap();
    assert!(!verify_pair_pop_sig(&other.member(Kind::Node).sig_pub, "mac-01", &m.kex_pub, ts_ms, &nonce, &sig));
}

#[test]
fn recovery_key_text() {
    let k = RecoveryKey::generate();
    let s = k.to_text();
    assert!(s.starts_with(RECOVERY_PREFIX));
    // 小写、加空白和换行也能读
    let messy = format!(" {}\n{} ", s[..20].to_lowercase(), &s[20..]);
    assert_eq!(RecoveryKey::parse_text(&messy).unwrap().public(), k.public());
    // 抄错一个字符：校验和发现
    let mut b = s.as_bytes().to_vec();
    let i = RECOVERY_PREFIX.len() + 5;
    b[i] = if b[i] == b'A' { b'B' } else { b'A' };
    assert!(RecoveryKey::parse_text(std::str::from_utf8(&b).unwrap()).is_err());
    assert_eq!(RecoveryKey::parse_text(&format!("PA1-{}", &s[RECOVERY_PREFIX.len()..])).unwrap_err(), RecoveryTextError::Prefix);
    assert_eq!(RecoveryKey::parse_text("PAK1-AAAA").unwrap_err(), RecoveryTextError::Format);
    assert_eq!(RecoveryKey::parse_text("PAK1-!").unwrap_err(), RecoveryTextError::Format);
    assert_eq!(rfpr(&k.public()), k.rfpr());
    assert_ne!(k.rfpr(), Member { cid: "x".into(), kind: Kind::Device, sig_pub: k.public(), kex_pub: [9; 32] }.fpr().0);
    assert!(!format!("{k:?}").contains(&s[RECOVERY_PREFIX.len()..RECOVERY_PREFIX.len() + 10]));
}

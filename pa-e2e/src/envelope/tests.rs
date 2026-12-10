use super::*;
use crate::keys::Kind;

pub(crate) fn hdr(conv: &str, ctr: u64) -> Header {
    let mut h = [0u8; 32];
    h[..3].copy_from_slice(&[1, 2, 3]);
    Header { conv: conv.into(), class: Class::Data, ctr, prev_ctr: ctr - 1, ts_ms: 1_795_000_000_000, head: Head { n: 3, h } }
}

fn id(cid: &str) -> Identity {
    Identity::generate(cid).unwrap()
}

fn open_as(env: &[u8], signer: &Member, me: &Identity) -> Result<Vec<u8>, EnvError> {
    Envelope::parse(env)?.verify(signer)?.open(me)
}

fn must_seal(id: &Identity, h: &Header, to: &[Member], pt: &[u8]) -> Vec<u8> {
    let s = seal(id, h, to, pt).unwrap();
    assert!(s.skipped.is_empty());
    s.bytes
}

#[test]
fn seal_open_roundtrip() {
    let (a, b, c) = (id("mac"), id("vps"), id("phone"));
    let (am, bm) = (a.member(Kind::Device), b.member(Kind::Node));
    let mut h = hdr("n/vps/chat", 7);
    h.class = Class::Action;
    let env = must_seal(&a, &h, &[am.clone(), bm.clone(), am.clone()], b"hello");
    let e = Envelope::parse(&env).unwrap();
    assert_eq!(e.header(), &h);
    assert_eq!(e.signer(), a.fpr());
    assert_eq!(e.recips.len(), 2, "重复的收件人只封一份");
    for me in [&a, &b] {
        assert_eq!(open_as(&env, &am, me).unwrap(), b"hello");
    }
    assert_eq!(open_as(&env, &am, &c), Err(EnvError::NotForMe));
    // 空明文也行
    let env2 = must_seal(&a, &hdr("c", 1), std::slice::from_ref(&bm), b"");
    assert_eq!(open_as(&env2, &am, &b).unwrap(), b"");
}

/// 线上格式逐段核对（`docs/specs/e2e.md` §3.2）：各字段的位置和长度。
#[test]
fn wire_layout() {
    let (a, b) = (id("mac"), id("vps"));
    let h = hdr("d/x", 0x0102_0304_0506_0708);
    let env = must_seal(&a, &h, &[b.member(Kind::Node)], b"hi");
    let o = std::cell::Cell::new(0);
    let next = |n: usize| {
        let s = &env[o.get()..o.get() + n];
        o.set(o.get() + n);
        s
    };
    assert_eq!(next(4), b"PAE2");
    assert_eq!(next(2), &[0, 1]);
    assert_eq!(next(2), &[0, 3]);
    assert_eq!(next(3), b"d/x");
    assert_eq!(next(1), &[1]);
    assert_eq!(next(8), &h.ctr.to_be_bytes());
    assert_eq!(next(8), &h.prev_ctr.to_be_bytes());
    assert_eq!(next(8), &h.ts_ms.to_be_bytes());
    assert_eq!(next(4), &3u32.to_be_bytes());
    assert_eq!(next(32), &h.head.h);
    assert_eq!(next(32), &a.fpr().0);
    let commit = next(32).to_vec();
    assert_eq!(next(1), &[1]);
    assert_eq!(next(8), &b.fpr().kid().0);
    let enc_wrapped = next(80).to_vec();
    let nonce = next(12).to_vec();
    let aad_end = o.get();
    assert_eq!(next(4), &(64u32 + 16).to_be_bytes(), "2 字节明文补到 64 字节档，加 16 字节 tag");
    let ct = next(80).to_vec();
    let signed_end = o.get();
    let sig: [u8; 64] = next(64).try_into().unwrap();
    assert_eq!(o.get(), env.len());
    // 签名：Ed25519("pa/env/v2" ‖ 0x00 ‖ 魔数到 ct)
    assert!(verify_sig(&a.member(Kind::Device).sig_pub, "pa/env/v2", &[&env[..signed_end]], &sig));
    // 用 HPKE 拆出 K，按文档独立推一遍：commit、内容密钥、aad
    let sk = <Kem as hpke::Kem>::PrivateKey::from_bytes(b.kex_secret().as_bytes()).unwrap();
    let enc = <Kem as hpke::Kem>::EncappedKey::from_bytes(&enc_wrapped[..32]).unwrap();
    let k = hpke::single_shot_open::<AesGcm256, HkdfSha256, Kem>(&OpModeR::Base, &sk, &enc, b"pa/e2e/v2 wrap", &enc_wrapped[32..], &[])
        .unwrap();
    let mut okm = [0u8; 64];
    Hkdf::<Sha256>::new(None, &k).expand(b"pa/e2e/v2 keys", &mut okm).unwrap();
    assert_eq!(&okm[32..], &commit[..]);
    let gcm = Aes256Gcm::new_from_slice(&okm[..32]).unwrap();
    let nonce: [u8; 12] = nonce.try_into().unwrap();
    let padded = gcm.decrypt(&Nonce::from(nonce), Payload { msg: &ct, aad: &env[..aad_end] }).unwrap();
    let mut want = vec![0u8; 64];
    want[..6].copy_from_slice(&[0, 0, 0, 2, b'h', b'i']);
    assert_eq!(padded, want);
}

/// Hub 改信封里任何一个字节，都必须过不了解析、验签或解密。
#[test]
fn every_byte_is_authenticated() {
    let (a, b) = (id("mac"), id("vps"));
    let am = a.member(Kind::Device);
    let env = must_seal(&a, &hdr("n/vps/chat", 9), &[am.clone(), b.member(Kind::Node)], b"approve 3");
    for i in 0..env.len() {
        let mut x = env.clone();
        x[i] ^= 0x01;
        assert!(open_as(&x, &am, &b).is_err(), "第 {i} 字节被改了还能解开");
    }
    let mut longer = env.clone();
    longer.push(0);
    for x in [&env[..env.len() - 1], &longer[..], &[][..], &b"PAE2"[..]] {
        assert!(Envelope::parse(x).is_err(), "长度不对必须解析失败");
    }
}

#[test]
fn strict_structure() {
    let a = id("mac");
    let me = [a.member(Kind::Device)];
    let env = must_seal(&a, &hdr("c", 1), &me, b"x");
    // 套件 2、类别 3、收件人 0、conv 不是 UTF-8、ct 比 tag 短：都是格式错
    let mut suite = env.clone();
    suite[5] = 2;
    assert_eq!(Envelope::parse(&suite).unwrap_err(), EnvError::Format);
    let class_at = 4 + 2 + 2 + 1;
    let mut class = env.clone();
    class[class_at] = 3;
    assert_eq!(Envelope::parse(&class).unwrap_err(), EnvError::Format);
    let mut conv = env.clone();
    conv[8] = 0xff;
    assert_eq!(Envelope::parse(&conv).unwrap_err(), EnvError::Format);
    // 手工拼：没有收件人
    let nrecip_at = class_at + 1 + 8 + 8 + 8 + 4 + 32 + 32 + 32;
    assert_eq!(env[nrecip_at], 1);
    let mut none = env[..nrecip_at].to_vec();
    none.push(0);
    none.extend_from_slice(&env[nrecip_at + 1 + RECIP_LEN..]);
    assert_eq!(Envelope::parse(&none).unwrap_err(), EnvError::Format);
    // ct 长度 8（< tag）
    let ct_len_at = nrecip_at + 1 + RECIP_LEN + NONCE_LEN;
    let mut short = env[..ct_len_at].to_vec();
    short.extend_from_slice(&8u32.to_be_bytes());
    short.extend_from_slice(&[0u8; 8]);
    short.extend_from_slice(&[0u8; 64]);
    assert_eq!(Envelope::parse(&short).unwrap_err(), EnvError::Format);
    // 超过上限
    assert_eq!(Envelope::parse(&vec![0u8; MAX_ENVELOPE + 1]).unwrap_err(), EnvError::Format);
}

#[test]
fn wrong_signer() {
    let (a, b, evil) = (id("mac"), id("vps"), id("mac"));
    let env = must_seal(&a, &hdr("c", 1), &[b.member(Kind::Node)], b"x");
    let e = Envelope::parse(&env).unwrap();
    assert_eq!(e.clone().verify(&evil.member(Kind::Device)).unwrap_err(), EnvError::BadSig, "同名不同钥的成员不能当签名者");
    let mut twin = a.member(Kind::Device);
    twin.kex_pub = b.member(Kind::Node).kex_pub;
    assert_eq!(e.clone().verify(&twin).unwrap_err(), EnvError::BadSig, "签名公钥相同、指纹不同的成员不能当签名者");
    // 冒名者自己签的信封：签名者指纹是它自己，按 a 的公钥验不过
    let forged = must_seal(&evil, &hdr("c", 2), &[b.member(Kind::Node)], b"rm -rf");
    assert_eq!(open_as(&forged, &a.member(Kind::Device), &b), Err(EnvError::BadSig));
    // 没验签就解密：类型上就做不到（只有 Verified 有 open）
}

#[test]
fn seal_limits() {
    let a = id("mac");
    let me = vec![a.member(Kind::Device)];
    assert!(matches!(seal(&a, &hdr("c", 1), &me, &vec![0u8; MAX_ENVELOPE]), Err(SealError::TooLarge(_))));
    assert_eq!(seal(&a, &hdr("c", 1), &[], b"x").unwrap_err(), SealError::Recipients(0));
    assert_eq!(seal(&a, &hdr("", 1), &me, b"x").unwrap_err(), SealError::ConvLength);
    // 收信公钥坏了的收件人跳过，其他人照常
    let mut broken = id("vps").member(Kind::Node);
    broken.kex_pub = [0; 32];
    let s = seal(&a, &hdr("c", 1), &[me[0].clone(), broken], b"x").unwrap();
    assert_eq!(s.skipped.len(), 1);
    assert_eq!(s.skipped[0].cid, "vps");
    assert_eq!(open_as(&s.bytes, &me[0], &a).unwrap(), b"x");
    // 只有坏的收件人：报错
    let mut only = id("w").member(Kind::Web);
    only.kex_pub = [0; 32];
    assert_eq!(seal(&a, &hdr("c", 1), &[only], b"x").unwrap_err(), SealError::Recipients(0));
    // 最大能装多少：16384 的倍数里最大、加上开销不超过 64KiB 的那档
    assert!(seal(&a, &hdr("c", 1), &me, &vec![0u8; 3 * 16384 - 4]).is_ok(), "48KiB 档应该装得下");
    // 255 个收件人可以，256 个不行
    let many: Vec<Member> = (0..256).map(|i| id(&format!("m{i}")).member(Kind::Device)).collect();
    assert!(seal(&a, &hdr("c", 1), &many[..255], b"x").is_ok());
    assert_eq!(seal(&a, &hdr("c", 1), &many, b"x").unwrap_err(), SealError::Recipients(256));
    // 解析端也查上限：手工拼的超大信封（结构完整、签名对）不收
    let big = forge(&a, &hdr("c", 1), &me, &[[1u8; 32]], &[1u8; 32], &vec![0u8; 4 * 16384]);
    assert!(big.len() > MAX_ENVELOPE);
    assert_eq!(Envelope::parse(&big).unwrap_err(), EnvError::Format);
}

/// 长度分档：同一档里的明文封出来一样长（从长度认不出按键）。
#[test]
fn padding_buckets() {
    let a = id("mac");
    let me = [a.member(Kind::Device)];
    let size = |n: usize| must_seal(&a, &hdr("c", 1), &me, &vec![0u8; n]).len();
    assert!(size(0) == size(1) && size(1) == size(60), "64 字节档内长度应该一样");
    assert!(size(61) != size(60) && size(61) == size(252) && size(253) != size(252), "档位边界不对");
    assert_eq!(size(20000), size(16384 * 2 - 4), "大于 16KiB 按 16KiB 的倍数");
    for n in [0, 1, 60, 61, 252, 253, 16380, 16381, 40000] {
        assert_eq!(unpad(&pad(&vec![7u8; n])).unwrap().len(), n);
    }
    let mut p = pad(b"abc");
    p[10] = 1;
    assert!(unpad(&p).is_err(), "填充必须全 0");
    let mut longer = pad(b"abc").to_vec();
    longer.extend_from_slice(&[0u8; 64]);
    assert!(unpad(&longer).is_err(), "填充长度必须正好是那一档");
    let mut lie = pad(b"abc");
    lie[3] = 61; // 声称 61 字节：应在 256 档
    assert!(unpad(&lie).is_err());
    assert!(unpad(&[0, 0, 0]).is_err());
}

/// 按格式手工拼一个由 id 签名、但每个收件人包的密钥由调用方指定的信封（恶意发送方）。
pub(crate) fn forge(id: &Identity, h: &Header, rs: &[Member], keys: &[[u8; 32]], ct_key: &[u8; 32], pt: &[u8]) -> Vec<u8> {
    let kids: Vec<Kid> = rs.iter().map(|m| m.fpr().kid()).collect();
    forge_kids(id, h, rs, &kids, keys, ct_key, pt)
}

/// 同 [`forge`]，每份写的 kid 由调用方给（造 kid 相撞的信封）。
pub(crate) fn forge_kids(
    id: &Identity,
    h: &Header,
    rs: &[Member],
    kids: &[Kid],
    keys: &[[u8; 32]],
    ct_key: &[u8; 32],
    pt: &[u8],
) -> Vec<u8> {
    let (ck, commit) = derive_keys(ct_key);
    let mut w = Writer::default();
    w.raw(MAGIC);
    w.u16(SUITE_X25519);
    w.str16(h.conv.as_bytes()).unwrap();
    w.u8(h.class as u8);
    w.u64(h.ctr);
    w.u64(h.prev_ctr);
    w.i64(h.ts_ms);
    w.u32(h.head.n);
    w.raw(&h.head.h);
    w.raw(&id.fpr().0);
    w.raw(&commit);
    w.u8(rs.len() as u8);
    for ((m, k), kid) in rs.iter().zip(keys).zip(kids) {
        let pk = <Kem as hpke::Kem>::PublicKey::from_bytes(&m.kex_pub).unwrap();
        let (enc, wr) = hpke::single_shot_seal::<AesGcm256, HkdfSha256, Kem>(&OpModeS::Base, &pk, INFO_WRAP, k, &[]).unwrap();
        w.raw(&kid.0);
        w.raw(&enc.to_bytes());
        w.raw(&wr);
    }
    w.raw(&[0u8; 12]);
    let ct =
        Aes256Gcm::new_from_slice(&ck[..]).unwrap().encrypt(&Nonce::from([0u8; 12]), Payload { msg: &pad(pt), aad: w.as_slice() }).unwrap();
    w.u32(ct.len() as u32);
    w.raw(&ct);
    let sig = id.sign(LABEL_ENV, &[w.as_slice()]);
    w.raw(&sig);
    w.into_vec()
}

/// 恶意发送方给不同收件人包不同的消息密钥（想让两人看到不同内容）：密钥承诺对不上，拒收。
#[test]
fn key_commitment() {
    let (a, b, c) = (id("mac"), id("vps"), id("phone"));
    let am = a.member(Kind::Device);
    let (mut k1, mut k2) = ([0u8; 32], [0u8; 32]);
    random_bytes(&mut k1);
    random_bytes(&mut k2);
    let env = forge(&a, &hdr("n/vps/chat", 5), &[b.member(Kind::Node), c.member(Kind::Device)], &[k1, k2], &k1, b"approve");
    assert_eq!(open_as(&env, &am, &b).unwrap(), b"approve", "拿到真密钥的收件人应能解开");
    assert_eq!(open_as(&env, &am, &c), Err(EnvError::Commit), "拿到另一把密钥的收件人必须发现");
}

/// kid 撞了：同一个 kid 下有两份，第一份是别人的（用我的私钥解不开），要接着试第二份。
#[test]
fn kid_collision_tries_each() {
    let (a, b, other) = (id("mac"), id("vps"), id("x"));
    let mut k = [0u8; 32];
    random_bytes(&mut k);
    // 「别人」那份的 kid 和 b 的一样（用 other 的公钥包），排在 b 那份前面
    let rs = [other.member(Kind::Node), b.member(Kind::Node)];
    let env = forge_kids(&a, &hdr("c", 1), &rs, &[b.fpr().kid(), b.fpr().kid()], &[k, k], &k, b"x");
    assert_eq!(open_as(&env, &a.member(Kind::Device), &b).unwrap(), b"x");
    // other 的 kid 不在信封里：不是给它的
    assert_eq!(open_as(&env, &a.member(Kind::Device), &other), Err(EnvError::NotForMe));
    // 只有一份、kid 是 b 的、却是用 other 的公钥包的：b 解不开，报格式错（不是「不是给我的」）
    let env1 = forge_kids(&a, &hdr("c", 1), &rs[..1], &[b.fpr().kid()], &[k], &k, b"x");
    assert_eq!(open_as(&env1, &a.member(Kind::Device), &b), Err(EnvError::Format));
}

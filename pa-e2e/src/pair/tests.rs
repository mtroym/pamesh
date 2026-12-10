use super::*;
use crate::keys::RecoveryKey;
use crate::roster::Entry;

const T0: i64 = 1_795_000_000_000;
const MIN: i64 = 60_000;

fn id(cid: &str) -> Identity {
    Identity::generate(cid).unwrap()
}

fn world(first: &Identity) -> (RecoveryKey, Roster) {
    let rk = RecoveryKey::generate();
    let g = Entry::genesis(first, &rk, T0);
    let mut r = Roster::new(g.hash());
    r.apply(g.bytes()).unwrap();
    (rk, r)
}

fn push(r: &mut Roster, e: Entry) {
    r.apply(e.bytes()).unwrap();
}

/// 完整配对：N 出码 → T 校验、由人把种类定为 node、追加 add(N) → 欢迎 → N 核对 → 签名确认。
#[test]
fn pair_flow() {
    let (mac, n) = (id("mac"), id("vps"));
    let (_rk, mut r) = world(&mac);
    let code = PairCode::new(&n, Kind::Device, DEFAULT_CODE_TTL, T0).unwrap(); // 申请 device，T 改成 node
    let text = code.to_text();
    assert!(text.starts_with("PA1-"));
    // T：解析（小写、带换行也行）
    let got = PairCode::parse(&format!("{}\n{}", text[..30].to_lowercase(), &text[30..]), T0 + MIN).unwrap();
    assert_eq!(got.member, code.member);
    assert_eq!(got.member.kind, Kind::Device);
    let mut m = got.member.clone();
    m.kind = Kind::Node;
    let e = r.new_add(&mac, m, T0).unwrap();
    push(&mut r, e);
    let head = r.head().unwrap();
    let wb = Welcome::new(&got, r.genesis(), head, mac.fpr().0).to_bytes();
    // N：核对欢迎、从 0 重建名册、确认
    let wel = Welcome::parse(&wb).unwrap();
    wel.check(&code, T0 + 2 * MIN).unwrap();
    assert_eq!(r.confirm(&wel, &n), Ok(Kind::Node));
    let ack = PairAck::create(&n, wel.genesis, wel.head);
    let a = PairAck::parse(&ack).unwrap();
    assert!(a.verify(&got.member));
    assert_eq!((a.genesis, a.head), (r.genesis(), head));
    // 确认被改一个字节、或换人签：不认
    for i in 0..ack.len() {
        let mut x = ack.clone();
        x[i] ^= 1;
        if let Ok(a) = PairAck::parse(&x) {
            assert!(!a.verify(&got.member), "第 {i} 字节被改了确认还有效");
        }
    }
    assert!(!a.verify(&mac.member(Kind::Device)), "别人的钥匙验不过");
}

/// 线上格式：配对码、欢迎、确认逐段核对。
#[test]
fn wire_layout() {
    let n = id("vps");
    let code = PairCode::new(&n, Kind::Web, DEFAULT_CODE_TTL, T0).unwrap();
    let b = BASE32_NOPAD.decode(code.to_text()[4..].as_bytes()).unwrap();
    assert_eq!(b.len(), 1 + 1 + 3 + 1 + 32 + 32 + 16 + 8 + 4);
    assert_eq!(&b[..6], &[1, 3, b'v', b'p', b's', 3]);
    assert_eq!(&b[6..38], &code.member.sig_pub);
    assert_eq!(&b[38..70], &code.member.kex_pub);
    assert_eq!(&b[70..86], &code.secret());
    assert_eq!(&b[86..94], &(T0 + 600_000).to_be_bytes());
    assert_eq!(&b[94..], &sha256(&b[..94])[..4]);

    let head = Head { n: 7, h: [3; 32] };
    let w = Welcome::new(&code, [1; 32], head, [2; 32]);
    let wb = w.to_bytes();
    assert_eq!(&wb[..4], b"PAW1");
    assert_eq!(&wb[4..36], &[1; 32]);
    assert_eq!(&wb[36..40], &7u32.to_be_bytes());
    assert_eq!(&wb[40..72], &[3; 32]);
    assert_eq!(&wb[72..104], &[2; 32]);
    assert_eq!(&wb[104..112], &code.expiry_ms.to_be_bytes());
    // mac = HMAC-SHA256(secret, "pa/pair/v1" ‖ 0 ‖ N.fpr ‖ genesis ‖ n ‖ acc ‖ by ‖ expiry)，按文档独立算一遍
    let mut msg = b"pa/pair/v1\0".to_vec();
    msg.extend_from_slice(&n.fpr().0);
    msg.extend_from_slice(&[1; 32]);
    msg.extend_from_slice(&7u32.to_be_bytes());
    msg.extend_from_slice(&[3; 32]);
    msg.extend_from_slice(&[2; 32]);
    msg.extend_from_slice(&code.expiry_ms.to_be_bytes());
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&code.secret()).unwrap();
    mac.update(&msg);
    assert_eq!(&wb[112..], &mac.finalize().into_bytes()[..]);
    assert_eq!(wb.len(), 144);

    let ack = PairAck::create(&n, [1; 32], head);
    assert_eq!(&ack[..4], b"PAK1");
    assert_eq!(&ack[4..36], &[1; 32]);
    assert_eq!(&ack[36..40], &7u32.to_be_bytes());
    assert_eq!(&ack[40..72], &[3; 32]);
    assert_eq!(&ack[72..104], &n.fpr().0);
    let sig: [u8; 64] = ack[104..].try_into().unwrap();
    assert!(verify_sig(&n.member(Kind::Node).sig_pub, "pa/pair-ack/v1", &[&ack[4..104]], &sig), "魔数不在被签的内容里");
}

#[test]
fn pair_code_checks() {
    let n = id("vps");
    let code = PairCode::new(&n, Kind::Node, DEFAULT_CODE_TTL, T0).unwrap();
    let text = code.to_text();
    assert_eq!(PairCode::parse(&text, T0 + DEFAULT_CODE_TTL.as_millis() as i64 + 1000).unwrap_err(), PairCodeError::Expired);
    let mut b = text.as_bytes().to_vec();
    let i = CODE_PREFIX.len() + 7;
    b[i] = if b[i] == b'A' { b'B' } else { b'A' };
    assert_eq!(PairCode::parse(std::str::from_utf8(&b).unwrap(), T0).unwrap_err(), PairCodeError::Checksum, "抄错要由校验和发现");
    // 公钥不合法的配对码（失守的机器可以随便编）：本地编码先拦下，手造校验和对但含弱公钥的线帧也必须被 parse 拦下
    let mut bad = code.clone();
    bad.member.sig_pub = [0; 32];
    bad.member.sig_pub[0] = 1;
    assert_eq!(bad.try_to_text().unwrap_err(), PairCodeError::Key(KeyError::SigSmallOrder));
    let mut bad_raw = BASE32_NOPAD.decode(text[4..].as_bytes()).unwrap();
    // 布局：version(1) || u8 cid_len(1) || cid("vps"=3) || kind(1) || sig_pub(32) || ...
    let sig_off = 1 + 1 + "vps".len() + 1;
    bad_raw[sig_off..sig_off + 32].copy_from_slice(&bad.member.sig_pub);
    let bad_sum = sha256(&bad_raw[..bad_raw.len() - 4]);
    let bl = bad_raw.len();
    bad_raw[bl - 4..].copy_from_slice(&bad_sum[..4]);
    assert_eq!(
        PairCode::parse(&format!("PA1-{}", BASE32_NOPAD.encode(&bad_raw)), T0).unwrap_err(),
        PairCodeError::Key(KeyError::SigSmallOrder)
    );
    assert_eq!(PairCode::parse(&format!("PAK1-{}", &text[4..]), T0).unwrap_err(), PairCodeError::Prefix);
    let c2 = PairCode::new(&n, Kind::Node, DEFAULT_CODE_TTL, T0).unwrap();
    assert_ne!(c2.secret(), code.secret(), "每次的 secret 要不同");
    // 校验和对、版本不对
    let mut raw = BASE32_NOPAD.decode(text[4..].as_bytes()).unwrap();
    raw[0] = 2;
    let sum = sha256(&raw[..raw.len() - 4]);
    let l = raw.len();
    raw[l - 4..].copy_from_slice(&sum[..4]);
    assert_eq!(PairCode::parse(&format!("PA1-{}", BASE32_NOPAD.encode(&raw)), T0).unwrap_err(), PairCodeError::Version(2));
    // 不暴露 secret
    assert!(!format!("{code:?}").contains(&hex::encode(code.secret())));
    // 64 字节最长 cid 也不触发 Writer 扩容
    let long_id = id(&"x".repeat(64));
    let long_code = PairCode::new(&long_id, Kind::Device, DEFAULT_CODE_TTL, T0).unwrap();
    let long_txt = long_code.to_text();
    assert_eq!(PairCode::parse(&format!("  {}\n ", long_txt.to_lowercase()), T0).unwrap().member, long_code.member);
    assert_eq!(PairCode::parse("PA1-AA", T0).unwrap_err(), PairCodeError::Format);
}

/// 确认的签名者必须正好是登记的那个成员：签名公钥相同、收信公钥不同（指纹不同）的不算。
#[test]
fn ack_verify_needs_exact_member() {
    let (n, other) = (id("vps"), id("box"));
    let a = PairAck::parse(&PairAck::create(&n, [1; 32], Head { n: 1, h: [2; 32] })).unwrap();
    assert!(a.verify(&n.member(Kind::Node)));
    let mut twin = n.member(Kind::Node);
    twin.kex_pub = other.member(Kind::Node).kex_pub;
    assert!(!a.verify(&twin), "签名公钥相同、指纹不同的成员不算");
    assert!(!a.verify(&other.member(Kind::Node)));
}

/// 没有 secret 的人（Hub）伪造不了欢迎；改任何一个字节都过不了；过期太久的欢迎不收。
#[test]
fn welcome_checks() {
    let (mac, n) = (id("mac"), id("vps"));
    let (_rk, mut r) = world(&mac);
    let code = PairCode::new(&n, Kind::Node, DEFAULT_CODE_TTL, T0).unwrap();
    let e = r.new_add(&mac, code.member.clone(), T0).unwrap();
    push(&mut r, e);
    let good = Welcome::new(&code, r.genesis(), r.head().unwrap(), mac.fpr().0);
    let wb = good.to_bytes();
    for i in 0..wb.len() {
        let mut x = wb.clone();
        x[i] ^= 1;
        if let Ok(w) = Welcome::parse(&x) {
            assert!(w.check(&code, T0).is_err(), "第 {i} 字节被改了欢迎还有效");
        }
    }
    let mut longer = wb.clone();
    longer.push(0);
    assert!(Welcome::parse(&longer).is_err());
    // Hub 不知道 secret：拿一个猜的 secret 算 MAC，把 N 拉进自己的名册
    let evil = id("evil");
    let (_erk, er) = world(&evil);
    let guess = code.with_secret([1; 16]);
    assert_eq!(Welcome::new(&guess, er.genesis(), Head::default(), evil.fpr().0).check(&code, T0), Err(WelcomeError::Mac));
    let grace = WELCOME_GRACE.as_millis() as i64;
    assert_eq!(good.check(&code, code.expiry_ms + grace + 1000), Err(WelcomeError::TooLate));
    assert_eq!(good.check(&code, code.expiry_ms + grace - 1000), Ok(()), "过期不久的欢迎要收");
    let mut other_expiry = good.clone();
    other_expiry.expiry_ms += 1;
    assert_eq!(other_expiry.check(&code, T0), Err(WelcomeError::ExpiryMismatch));
}

/// N 重建名册后必须核对：追到了欢迎里的头、add(自己) 是欢迎发送方签的、cid 一致。
#[test]
fn confirm_checks() {
    let (mac, phone, n) = (id("mac"), id("phone"), id("vps"));
    let (rk, mut r) = world(&mac);
    let e = r.new_add(&mac, phone.member(Kind::Device), T0).unwrap();
    push(&mut r, e);
    let code = PairCode::new(&n, Kind::Node, DEFAULT_CODE_TTL, T0).unwrap();
    let h1 = r.head().unwrap();
    // 欢迎在 add(N) 之前发出（T 的 bug）：名册里没有自己
    assert_eq!(r.confirm(&Welcome::new(&code, r.genesis(), h1, mac.fpr().0), &n), Err(ConfirmError::NotInRoster));
    // add(N) 是 phone 签的，欢迎却说是 mac
    let e = r.new_add(&phone, code.member.clone(), T0).unwrap();
    push(&mut r, e);
    let h2 = r.head().unwrap();
    assert_eq!(r.confirm(&Welcome::new(&code, r.genesis(), h2, mac.fpr().0), &n), Err(ConfirmError::WrongAdder));
    assert_eq!(r.confirm(&Welcome::new(&code, r.genesis(), h2, phone.fpr().0), &n), Ok(Kind::Node));
    // 欢迎里的头比名册旧也行（名册在 add 之后又长了）
    assert_eq!(r.confirm(&Welcome::new(&code, r.genesis(), h1, phone.fpr().0), &n), Ok(Kind::Node));
    // 名册还没追到欢迎里的头
    let ahead = Head { n: h2.n + 1, h: [0; 32] };
    assert_eq!(r.confirm(&Welcome::new(&code, r.genesis(), ahead, phone.fpr().0), &n), Err(ConfirmError::NotCaughtUp));
    // 头分叉
    let forked = Head { n: h2.n, h: [7; 32] };
    assert_eq!(r.confirm(&Welcome::new(&code, r.genesis(), forked, phone.fpr().0), &n), Err(ConfirmError::Forked));
    // 钉住的创世和欢迎里的不一样
    assert_eq!(r.confirm(&Welcome::new(&code, [1; 32], h2, phone.fpr().0), &n), Err(ConfirmError::GenesisMismatch));
    // 同 cid 的另一把钥匙
    assert_eq!(r.confirm(&Welcome::new(&code, r.genesis(), h2, phone.fpr().0), &id("vps")), Err(ConfirmError::NotInRoster));
    // 同一把钥匙（fpr 相同、签 add 的人也对），但名册里登记的 cid 和自己不一致（抓「不核对 cid」的变异）
    let (_, mut r_cid) = world(&mac);
    let e = r_cid.new_add(&mac, phone.member(Kind::Device), T0).unwrap();
    push(&mut r_cid, e);
    let mut wrong_cid = code.member.clone();
    wrong_cid.cid = "other-vps".to_owned();
    let e = r_cid.new_add(&phone, wrong_cid, T0).unwrap();
    push(&mut r_cid, e);
    assert_eq!(
        r_cid.confirm(&Welcome::new(&code, r_cid.genesis(), r_cid.head().unwrap(), phone.fpr().0), &n),
        Err(ConfirmError::WrongAdder)
    );
    // 被吊销了
    let e = r.new_revoke(&phone, n.fpr(), false, T0).unwrap();
    push(&mut r, e);
    let h3 = r.head().unwrap();
    assert_eq!(r.confirm(&Welcome::new(&code, r.genesis(), h3, phone.fpr().0), &n), Err(ConfirmError::Revoked));
    // 创世成员：没有签 add 的一方，by 写全 0 也对不上
    assert_eq!(r.confirm(&Welcome::new(&code, r.genesis(), h3, [0; 32]), &mac), Err(ConfirmError::WrongAdder));
    // 恢复密钥加的：by 是 rfpr
    let x = id("x");
    let e = r.new_add(&rk, x.member(Kind::Node), T0).unwrap();
    push(&mut r, e);
    assert_eq!(r.confirm(&Welcome::new(&code, r.genesis(), r.head().unwrap(), rk.rfpr()), &x), Ok(Kind::Node));
}

/// 恢复密钥加的成员，在它确认之前恢复密钥换过：欢迎里的 by 是旧 rfpr，照样核对得过。
#[test]
fn confirm_after_recovery_rotate() {
    let (mac, phone) = (id("mac"), id("phone"));
    let (rk, mut r) = world(&mac);
    let code = PairCode::new(&phone, Kind::Device, DEFAULT_CODE_TTL, T0).unwrap();
    let by = r.recovery_id();
    let e = r.new_add(&rk, code.member.clone(), T0).unwrap();
    push(&mut r, e);
    let nk = RecoveryKey::generate();
    let e = r.new_recovery(&rk, &nk, T0).unwrap();
    push(&mut r, e);
    assert_eq!(r.confirm(&Welcome::new(&code, r.genesis(), r.head().unwrap(), by), &phone), Ok(Kind::Device));
}

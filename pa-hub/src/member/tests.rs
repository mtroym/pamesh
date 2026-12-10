use super::*;
use pa_e2e::{Identity, RecoveryKey};

#[test]
fn chal_roll() {
    let t0 = Instant::now();
    let r = Duration::from_secs(60);
    let mut c = Chal::new(t0);
    let a = c.cur;
    c.roll(t0 + Duration::from_secs(59), r);
    assert_eq!(c.cur, a);
    c.used.insert([1; 16]);
    c.roll(t0 + Duration::from_secs(61), r);
    assert_eq!((c.epoch(&a), c.used_prev.len(), c.used.len()), (Some(false), 1, 0));
    let b = c.cur;
    assert_eq!(c.epoch(&b), Some(true));
    // 又过了一个周期：a 作废，b 变成上一个
    c.roll(t0 + Duration::from_secs(122), r);
    assert_eq!((c.epoch(&a), c.epoch(&b)), (None, Some(false)));
    // 很久没人用：两个都作废
    c.roll(t0 + Duration::from_secs(600), r);
    assert_eq!((c.epoch(&b), c.prev), (None, None));
    assert!(c.used.is_empty() && c.used_prev.is_empty());
}

/// 内存预算里成员认证那一项：
/// 1. 常驻：满的名册（`MAX_ENTRIES` 条）、两份用满的重放记录、每个成员一个 `Slot`。名册先建到 `MAX_ENTRIES - 1` 条（不计），
///    量的时候克隆一份再应用第 `MAX_ENTRIES` 条：线上 `apply_page` 每页都是克隆旧名册再应用，常驻的就是这样一份；
/// 2. 满名册上 `apply_page` 一页 100 条（`PAGE`）验不过签的新条目（持令牌的人往名册会话里塞的）的峰值；
/// 3. 跨过 `MAX_ENTRIES` 的那一页：名册 `MAX_ENTRIES - 1` 条，一页是合法的第 `MAX_ENTRIES` 条加 99 条验不过签的。
///
/// 2、3 量的是 `apply_page` 在常驻状态之外临时多占的（页正文也在里面现建）；debug 版验签慢，名册只建一遍。
#[test]
fn full_state_memory() {
    let dev = Identity::generate("dev").unwrap();
    let rk = RecoveryKey::generate();
    let g = Entry::genesis(&dev, &rk, 1);
    let mut base = Roster::new(g.hash());
    base.apply(g.bytes()).unwrap();
    while base.len() < MAX_ENTRIES - 1 {
        let n = Identity::generate(&format!("n{:061}", base.len())).unwrap();
        let e = base.new_add(&dev, n.member(Kind::Node), 2).unwrap();
        base.apply(e.bytes()).unwrap();
    }
    let last = base.new_add(&dev, Identity::generate(&format!("n{:061}", base.len())).unwrap().member(Kind::Node), 2).unwrap();

    let (st, hi) = crate::memtest::peak(|| {
        let mut r = base.clone();
        r.apply(last.bytes()).unwrap();
        let slots: HashMap<Fpr, Slot> = r.all().map(|m| (m.fpr, Slot::for_kind(m.member.kind))).collect();
        let mut c = Chal::new(Instant::now());
        for i in 0..MAX_USED as u32 {
            let mut k = [0u8; 16];
            k[..4].copy_from_slice(&i.to_be_bytes());
            c.used.insert(k);
            k[4] = 1;
            c.used_prev.insert(k);
        }
        (r, c, slots)
    });
    assert_eq!((st.0.len(), st.2.len()), (MAX_ENTRIES, MAX_ENTRIES as usize));

    // 第 MAX_ENTRIES + 1 条的变体：一条合法的 add 把签名改坏一位（能解析、条目哈希各不相同、都验不过签）
    let over = st.0.new_add(&dev, Identity::generate("extra").unwrap().member(Kind::Node), 3).unwrap();
    let bad = |k: usize| -> Vec<Vec<u8>> {
        (0..k)
            .map(|i| {
                let mut b = over.bytes().to_vec();
                let at = b.len() - 1 - i / 8;
                b[at] ^= 1 << (i % 8);
                b
            })
            .collect()
    };
    let dir = crate::testutil::TempDir::new("pa-hub-member-mem");
    let auth = |r: Roster| {
        let store = Store::open(&dir.file(&format!("{}.db", r.len()))).unwrap();
        let ev = Events::open(&dir.file("ev.jsonl")).unwrap();
        let a = Auth::new(CONV, g.hash(), HUB, Times::DEFAULT, 16, store, ev);
        a.st.lock().unwrap().roster = r.into();
        a
    };
    let page = |bodies: Vec<Vec<u8>>| bodies.into_iter().enumerate().map(|(i, b)| (i as i64 + 10, b));

    let a = auth(st.0.clone());
    let ((), steady) = crate::memtest::peak(|| a.apply(page(bad(PAGE)), false));
    assert_eq!((a.roster_len(), a.st.lock().unwrap().frozen), (MAX_ENTRIES, None));

    let a = auth(base);
    let ((), cross) = crate::memtest::peak(|| {
        let mut b = vec![last.bytes().to_vec()];
        b.extend(bad(PAGE - 1));
        a.apply(page(b), false)
    });
    assert_eq!((a.roster_len(), a.st.lock().unwrap().frozen), (MAX_ENTRIES, None));

    eprintln!(
        "成员认证满表：常驻 {hi} 字节；满名册上一页验不过签的新条目另加 {steady} 字节，跨过 {MAX_ENTRIES} 条的那一页另加 {cross} 字节"
    );
    assert!(hi <= AUTH_BUDGET, "成员认证的状态满表 {hi} 字节，超过内存预算的 {AUTH_BUDGET}");
    let top = hi + steady.max(cross);
    assert!(top <= AUTH_PEAK_BUDGET, "成员认证满表读一页名册的峰值 {top} 字节，超过内存预算的 {AUTH_PEAK_BUDGET}");
}

/// 成员认证内存的上界：常驻（满表，实测 1878286 字节）、满表时读一页名册的峰值（实测 3058244 字节；
/// 原来每页多克隆一份、满了以后每条新条目再克隆一份，峰值 4044914 字节，过不了）。
const AUTH_BUDGET: usize = 2 << 20;
const AUTH_PEAK_BUDGET: usize = 7 << 19;

const CONV: &str = "sys/roster-t";
const HUB: &str = "hub.test";

/// 库里的名册会话有创世（device `dev`）、`Auth` 已经读完；`store_entry` 只存不读（相当于 `follow` 还没读到）。
struct Fx {
    _dir: crate::testutil::TempDir,
    store: Store,
    a: Arc<Auth>,
    dev: Identity,
    roster: Roster,
    cseq: i64,
}

impl Fx {
    async fn new(read_wait: Duration) -> Fx {
        let dir = crate::testutil::TempDir::new("pa-hub-member-fx");
        let store = Store::open(&dir.file("hub.db")).unwrap();
        let ev = Events::open(&dir.file("ev.jsonl")).unwrap();
        let dev = Identity::generate("dev").unwrap();
        let g = Entry::genesis(&dev, &RecoveryKey::generate(), 1);
        let times = Times { read_wait, ..Times::DEFAULT };
        let a = Auth::new(CONV, g.hash(), HUB, times, default_token_max_conns(64), store.clone(), ev);
        let mut roster = Roster::new(g.hash());
        roster.apply(g.bytes()).unwrap();
        store.append("dev", 1, "m1", CONV, g.bytes().to_vec()).await.unwrap();
        a.catch_up().await;
        Fx { _dir: dir, store, a, dev, roster, cseq: 1 }
    }

    /// 把条目存进名册会话（不读），返回它的 seq。
    async fn store_entry(&mut self, e: &Entry) -> i64 {
        self.roster.apply(e.bytes()).unwrap();
        self.cseq += 1;
        self.store.append("dev", self.cseq, &format!("m{}", self.cseq), CONV, e.bytes().to_vec()).await.unwrap().seq
    }

    async fn add(&mut self, id: &Identity) -> i64 {
        let e = self.roster.new_add(&self.dev, id.member(Kind::Node), 2).unwrap();
        self.store_entry(&e).await
    }

    fn chal(&self) -> [u8; CHAL_LEN] {
        self.a.st.lock().unwrap().chal.cur
    }

    fn q(&self, id: &Identity) -> String {
        let (c, cn) = (self.chal(), rand::random::<[u8; CN_LEN]>());
        let sig = id.sign_hub_auth(&proto::transcript(HUB, &c, &cn, &id.fpr().0, &Purpose::Hub));
        proto::query(&id.fpr().0, &c, &cn, &sig)
    }

    /// 不在册的 fpr、当前挑战、全 0 的 cn 和签名（不用私钥就造得出来）。
    fn forged(&self, i: u32) -> String {
        let mut f = [0xeeu8; 32];
        f[..4].copy_from_slice(&i.to_be_bytes());
        proto::query(&f, &self.chal(), &[0; CN_LEN], &[0; 64])
    }
}

/// 错误响应的 (状态码, 响应体)；通过是 None。
async fn code<T>(r: Result<T, Response>) -> Option<(u16, String)> {
    let r = r.err()?;
    let st = r.status().as_u16();
    let b = axum::body::to_bytes(r.into_body(), 1024).await.unwrap();
    Some((st, String::from_utf8_lossy(&b).trim().to_string()))
}

fn member_err(w: &str) -> Option<(u16, String)> {
    Some((403, format!("auth {w}")))
}

/// 认证的请求不读库。拿着读名册的锁（相当于 `follow` 排在慢的库后面）：
/// - 名册会话没有没读的：不在册的 fpr 马上 403 member（原来 32 个请求都挂在锁上）；
/// - 名册会话有刚存下、还没读的：在册的照常马上验签（对的通过、错的 403 sig），吊销了的马上 403 member，不在册的
///   等 `read_wait` 以后 503 auth busy，不会一直挂着；
/// - 刚加进名册、Hub 还没读到的成员：等到这次读完就通过。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn check_never_reads_store() {
    let wait = Duration::from_millis(500);
    let mut fx = Fx::new(wait).await;
    let (n1, n2, n3) = (Identity::generate("n1").unwrap(), Identity::generate("n2").unwrap(), Identity::generate("n3").unwrap());
    fx.add(&n1).await;
    fx.add(&n3).await;
    let e = fx.roster.new_revoke(&fx.dev, n3.fpr(), false, 3).unwrap();
    fx.store_entry(&e).await;
    fx.a.catch_up().await;
    assert_eq!(fx.a.roster_len(), 4);
    let a = fx.a.clone();
    let held = a.sync.lock().await;

    let hs: Vec<_> = (0..32)
        .map(|i| {
            let (a, q) = (fx.a.clone(), fx.forged(i));
            tokio::spawn(async move { code(a.check(&q, &Purpose::Hub).await).await })
        })
        .collect();
    let all = tokio::time::timeout(Duration::from_secs(2), futures_util::future::join_all(hs)).await.expect("不在册的请求不该等读名册的锁");
    assert!(all.into_iter().all(|r| r.unwrap() == member_err("member")));

    // 名册会话存下了一条加 n2 的、还没读（follow 卡在锁上）
    let seq = fx.add(&n2).await;
    fx.a.poke(seq);
    let t0 = Instant::now();
    assert_eq!(code(fx.a.check(&fx.q(&n1), &Purpose::Hub).await).await, None, "在册的不等");
    let mut bad = fx.q(&n1);
    let last = bad.pop().unwrap();
    bad.push(if last == '0' { '1' } else { '0' });
    assert_eq!(code(fx.a.check(&bad, &Purpose::Hub).await).await, member_err("sig"), "在册的签名错马上拒");
    assert_eq!(code(fx.a.check(&fx.q(&n3), &Purpose::Hub).await).await, member_err("member"), "吊销了的马上拒");
    assert!(t0.elapsed() < wait / 2, "在册、吊销了的都不该等名册：{:?}", t0.elapsed());
    let t1 = Instant::now();
    let r = tokio::time::timeout(Duration::from_secs(3), fx.a.check(&fx.forged(99), &Purpose::Hub)).await.expect("等名册要有上限");
    assert_eq!(code(r).await, Some((503, proto::BUSY.into())));
    assert!(t1.elapsed() >= wait - Duration::from_millis(50), "不在册的应该等过 read_wait：{:?}", t1.elapsed());

    // 刚加的 n2：等这次读完就通过
    let (a, q) = (fx.a.clone(), fx.q(&n2));
    let h = tokio::spawn(async move { a.check(&q, &Purpose::Hub).await.map(|g| g.map(|g| g.cid)) });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!h.is_finished(), "名册里有没读的消息时，刚加的成员应该等这次读完");
    drop(held);
    fx.a.catch_up().await;
    assert_eq!(h.await.unwrap().ok(), Some(Some("n2".to_string())));
}

/// 验签通过以后的那一步（`commit`）：再看一次吊销、读库出错、冻结（验签时没拿锁，这段时间里可能变了），每个成员认证每秒 1 次、
/// 攒 20 次，这个周期的重放记录满了 503 auth busy。
#[tokio::test]
async fn commit_rechecks_and_limits() {
    let mut fx = Fx::new(READ_WAIT).await;
    let (n1, n2) = (Identity::generate("n1").unwrap(), Identity::generate("n2").unwrap());
    fx.add(&n1).await;
    fx.add(&n2).await;
    fx.a.catch_up().await;
    let (a, c) = (fx.a.clone(), fx.chal());
    #[allow(clippy::result_large_err, reason = "同 `commit`")]
    let commit = |id: &Identity, kind: Kind| a.commit(id.fpr(), kind, id.cid().to_string(), &c, &rand::random(), &Purpose::Hub);
    for i in 0..AUTH_BURST as usize {
        assert!(commit(&n1, Kind::Node).is_ok(), "第 {i} 次");
    }
    assert_eq!(code(commit(&n1, Kind::Node)).await, Some((503, proto::BUSY.into())), "攒的 20 次用完了");
    let cn = rand::random();
    let g2 = a.commit(n2.fpr(), Kind::Node, "n2".into(), &c, &cn, &Purpose::Hub).unwrap();
    assert_eq!(code(a.commit(n2.fpr(), Kind::Node, "n2".into(), &c, &cn, &Purpose::Hub)).await, member_err("replay"));
    let g_dev = commit(&fx.dev, Kind::Device).unwrap();
    // 验签之后、commit 之前 n2 被吊销了
    let e = fx.roster.new_revoke(&fx.dev, n2.fpr(), false, 3).unwrap();
    fx.store_entry(&e).await;
    fx.a.catch_up().await;
    assert!(g2.kick.is_cancelled());
    assert_eq!(code(commit(&n2, Kind::Node)).await, member_err("member"));
    // 读库出错：不踢已有连接，新认证回 503 auth busy
    a.apply(std::iter::empty(), true);
    assert!(!g_dev.kick.is_cancelled(), "读库出错不该踢已有连接");
    assert_eq!(code(commit(&fx.dev, Kind::Device)).await, Some((503, proto::BUSY.into())));
    a.apply(std::iter::empty(), false);
    // 这个周期的重放记录满了
    {
        let mut st = a.st.lock().unwrap();
        let used = &mut st.chal.used;
        for i in used.len()..MAX_USED {
            let mut k = [0xffu8; 16];
            k[..8].copy_from_slice(&(i as u64).to_be_bytes());
            used.insert(k);
        }
    }
    assert_eq!(code(commit(&fx.dev, Kind::Device)).await, Some((503, proto::BUSY.into())), "重放记录满了");
    // 验签之后名册冻结了（超过 MAX_ENTRIES）
    {
        let mut st = a.st.lock().unwrap();
        st.full = true;
        st.frozen = st.why_frozen();
    }
    assert_eq!(code(commit(&fx.dev, Kind::Device)).await, member_err("frozen"));
}

#[tokio::test]
async fn follow_store_roster() {
    let dir = crate::testutil::TempDir::new("pa-hub-member-test");
    let store = Store::open(&dir.file("hub.db")).unwrap();
    let ev = Events::open(&dir.file("ev.jsonl")).unwrap();
    let dev = Identity::generate("dev").unwrap();
    let rk = RecoveryKey::generate();
    let g = Entry::genesis(&dev, &rk, 1);
    let a = Auth::new(CONV, g.hash(), HUB, Times::DEFAULT, default_token_max_conns(64), store.clone(), ev);
    // 别人往名册会话里塞的垃圾跳过；创世之后加一个成员
    store.append("x", 1, "m1", "sys/roster-t", b"junk".to_vec()).await.unwrap();
    store.append("dev", 1, "m2", "sys/roster-t", g.bytes().to_vec()).await.unwrap();
    a.catch_up().await;
    assert_eq!(a.roster_len(), 1);
    let mut r = Roster::new(g.hash());
    r.apply(g.bytes()).unwrap();
    let n = Identity::generate("node").unwrap();
    let e = r.new_add(&dev, n.member(Kind::Node), 2).unwrap();
    store.append("dev", 2, "m3", "sys/roster-t", e.bytes().to_vec()).await.unwrap();
    a.catch_up().await;
    assert_eq!(a.roster_len(), 2);
    assert!(a.st.lock().unwrap().frozen.is_none());
}

/// 名册满 `MAX_ENTRIES`（1024 条）后，垃圾、重放的旧真条目、签名不对的条目都不能把成员认证冻住；
/// 只有当前在册 device 或恢复密钥真签的合法第 1025 条（或旧格式条目）才触发 `too_many` 冻结并踢掉已有连接。
#[tokio::test]
async fn max_entries_ignores_unverified_and_freezes_on_valid() {
    let mut fx = Fx::new(READ_WAIT).await;
    let mut entries = Vec::new();
    let mut first_node = None;
    while fx.roster.len() < MAX_ENTRIES {
        let n = Identity::generate(&format!("n{}", fx.roster.len())).unwrap();
        let e = fx.roster.new_add(&fx.dev, n.member(Kind::Node), 2).unwrap();
        fx.roster.apply(e.bytes()).unwrap();
        if first_node.is_none() {
            first_node = Some(n);
        }
        entries.push((fx.roster.len() as i64, e.bytes().to_vec()));
    }
    let n1 = first_node.unwrap();
    let replay_raw = entries[0].1.clone();
    fx.a.apply(entries.into_iter(), false);
    assert_eq!(fx.a.roster_len(), MAX_ENTRIES);
    assert_eq!(fx.a.st.lock().unwrap().frozen, None);

    // 先给 n1 建一个已认证的 Slot，后面验证真满溢时会踢掉它
    let c = fx.chal();
    let grant = fx.a.commit(n1.fpr(), Kind::Node, n1.cid().to_string(), &c, &rand::random(), &Purpose::Hub).unwrap();
    assert!(!grant.kick.is_cancelled());

    // 造一条 n=1024、prev=当前头、by=dev 但签名改坏 1 字节的条目，以及一条不在册者签的条目
    let extra = Identity::generate("extra").unwrap();
    let valid_1025 = fx.roster.new_add(&fx.dev, extra.member(Kind::Node), 3).unwrap();
    let mut bad_sig = valid_1025.bytes().to_vec();
    let last_idx = bad_sig.len() - 1;
    bad_sig[last_idx] ^= 1;
    let stranger = Identity::generate("stranger").unwrap();
    let mut bad_signer = valid_1025.bytes().to_vec();
    let by_off = valid_1025.signed_bytes().len() - 32;
    bad_signer[by_off..by_off + 32].copy_from_slice(&stranger.fpr().0);

    fx.a.apply(vec![(1025, b"not-an-entry".to_vec()), (1026, replay_raw), (1027, bad_signer), (1028, bad_sig)].into_iter(), false);
    assert_eq!(fx.a.st.lock().unwrap().frozen, None, "未通过验签或重放的条目不该把满 1024 条的名册冻住");
    assert!(!grant.kick.is_cancelled());

    // 真正的第 1025 条合法条目：触发 too_many 冻结并踢掉已有连接，常驻名册停在 MAX_ENTRIES
    fx.a.apply(std::iter::once((1029, valid_1025.bytes().to_vec())), false);
    assert_eq!(fx.a.st.lock().unwrap().frozen, Some("too_many"));
    assert_eq!(fx.a.roster_len(), MAX_ENTRIES);
    assert!(grant.kick.is_cancelled());
}

/// v2.2 格式的条目：拿 `r` 上一条正常的 add 的签名部分，把 prev 换成上一条的条目哈希 `last`，device `dev` 重新签
/// （同 `hubtests.rs` 的 `frozen_roster_rejects_members_token_still_works`）。
fn old_format_entry(r: &Roster, dev: &Identity, last: [u8; 32]) -> Vec<u8> {
    use ed25519_dalek::Signer;
    let tmpl = r.new_add(dev, Identity::generate("junk").unwrap().member(Kind::Node), 4).unwrap();
    let mut old = tmpl.signed_bytes().to_vec();
    old[8..40].copy_from_slice(&last);
    let (seed, _) = dev.secret_bytes();
    let key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let mut msg = b"pa/roster/v1\0".to_vec();
    msg.extend_from_slice(&old);
    let s = key.sign(&msg).to_bytes();
    old.push(1);
    old.extend_from_slice(&s);
    old
}

/// `apply_page` 跨过 `MAX_ENTRIES` 和满了以后试条目的三条路径。名册先建到 `MAX_ENTRIES - 1` 条（直接放进
/// `Auth`，不重放），每种情况各起一个 `Auth`、喂一页：
/// 1. 第 `MAX_ENTRIES` 条加一条合法签名的 v2.2 旧格式条目：试条目分支里的 `Err(OldFormat)` 按溢出冻结（`too_many`），名册
///    停在 `MAX_ENTRIES` 条、不带旧格式的冻结记录。去掉这一支的话，旧格式条目被当成验不过的，试过的那份克隆带着旧格式的
///    冻结记录换上，冻结原因变成 `old_format`；
/// 2. 吊销 n1 的第 `MAX_ENTRIES` 条加合法的第 `MAX_ENTRIES + 1` 条：先把应用到第 `MAX_ENTRIES` 条的名册换进去再试，名册
///    `MAX_ENTRIES` 条，n1 的 `kick` 取消、原因 `revoked`，n2 按冻结踢（`frozen`）。不先换进去的话名册停在 `MAX_ENTRIES - 1`
///    条，n1 的原因报成 `frozen`；
/// 3. 名册满了以后来一条作废的恢复密钥条目（基于第 `MAX_ENTRIES - 1` 条签的 add，cid 被第 `MAX_ENTRIES` 条先占了）：照常记进
///    名册的 `dead`，不冻结。试过的那份克隆丢掉的话就记不下，同一条每来一次都要再克隆、再验签。
#[test]
fn apply_page_crossing_and_full_paths() {
    let dev = Identity::generate("dev").unwrap();
    let rk = RecoveryKey::generate();
    let g = Entry::genesis(&dev, &rk, 1);
    let mut base = Roster::new(g.hash());
    base.apply(g.bytes()).unwrap();
    let (n1, n2) = (Identity::generate("n1").unwrap(), Identity::generate("n2").unwrap());
    for id in [&n1, &n2] {
        base.apply(base.new_add(&dev, id.member(Kind::Node), 2).unwrap().bytes()).unwrap();
    }
    while base.len() < MAX_ENTRIES - 1 {
        let n = Identity::generate(&format!("n{}", base.len())).unwrap();
        base.apply(base.new_add(&dev, n.member(Kind::Node), 2).unwrap().bytes()).unwrap();
    }
    let dir = crate::testutil::TempDir::new("pa-hub-member-full");
    let auth = |name: &str| {
        let store = Store::open(&dir.file(&format!("{name}.db"))).unwrap();
        let ev = Events::open(&dir.file("ev.jsonl")).unwrap();
        let a = Auth::new(CONV, g.hash(), HUB, Times::DEFAULT, 16, store, ev);
        a.st.lock().unwrap().roster = base.clone().into();
        // 当作启动时已经读完了（`commit` 要 `ready`）
        a.apply(std::iter::empty(), false);
        assert_eq!((a.roster_len(), a.st.lock().unwrap().frozen), (MAX_ENTRIES - 1, None));
        a
    };
    let page = |bodies: &[&[u8]]| bodies.iter().enumerate().map(|(i, b)| (i as i64 + 10, b.to_vec())).collect::<Vec<_>>().into_iter();
    let node = |cid: &str| Identity::generate(cid).unwrap().member(Kind::Node);

    // 1. 第 MAX_ENTRIES 条 + 合法签名的 v2.2 旧格式条目
    let last = base.new_add(&dev, node("c1"), 3).unwrap();
    let mut at_max = base.clone();
    at_max.apply(last.bytes()).unwrap();
    let old = old_format_entry(&at_max, &dev, last.hash());
    assert_eq!(at_max.clone().apply(&old).err(), Some(pa_e2e::RosterError::OldFormat), "造出来的应该是 v2.2 格式的条目");
    let a = auth("old");
    a.apply(page(&[last.bytes(), old.as_slice()]), false);
    {
        let st = a.st.lock().unwrap();
        assert_eq!(
            (st.roster.len(), st.full, st.frozen),
            (MAX_ENTRIES, true, Some("too_many")),
            "跨过 {MAX_ENTRIES} 条那一页的合法签名旧格式条目应按溢出冻结"
        );
        assert!(st.roster.old_format().is_none(), "试过的那份克隆不该换上：名册带上了旧格式的冻结记录");
    }

    // 2. 吊销 n1 的第 MAX_ENTRIES 条 + 合法的第 MAX_ENTRIES + 1 条
    let rev = base.new_revoke(&dev, n1.fpr(), false, 3).unwrap();
    let mut at_max = base.clone();
    at_max.apply(rev.bytes()).unwrap();
    let over = at_max.new_add(&dev, node("c2"), 4).unwrap();
    let a = auth("revoke");
    let c = a.st.lock().unwrap().chal.cur;
    let grant = |id: &Identity| a.commit(id.fpr(), Kind::Node, id.cid().to_string(), &c, &rand::random(), &Purpose::Hub).unwrap();
    let (g1, g2) = (grant(&n1), grant(&n2));
    a.apply(page(&[rev.bytes(), over.bytes()]), false);
    assert_eq!(
        (a.roster_len(), a.st.lock().unwrap().frozen),
        (MAX_ENTRIES, Some("too_many")),
        "名册应停在 {MAX_ENTRIES} 条（含这一页的吊销）"
    );
    assert!(a.st.lock().unwrap().roster.lookup(&n1.fpr()).is_some_and(|r| r.is_revoked()), "这一页里的吊销应该已经生效");
    assert!(g1.kick.is_cancelled() && g2.kick.is_cancelled(), "吊销的、冻结的都要踢");
    assert_eq!((a.kick_why(&n1.fpr()), a.kick_why(&n2.fpr())), ("revoked", "frozen"));

    // 3. 满了以后：作废的恢复密钥条目照样记下
    let dead = base.new_add(&rk, node("dup"), 5).unwrap();
    let taken = base.new_add(&dev, node("dup"), 6).unwrap();
    let mut full = base.clone();
    full.apply(taken.bytes()).unwrap();
    assert!(matches!(full.apply(dead.bytes()), Err(pa_e2e::RosterError::Dead(_))), "造出来的应该是作废的恢复密钥条目");
    let a = auth("dead");
    a.apply(page(&[taken.bytes()]), false);
    assert_eq!((a.roster_len(), a.st.lock().unwrap().frozen), (MAX_ENTRIES, None));
    a.apply(page(&[dead.bytes()]), false);
    let st = a.st.lock().unwrap();
    assert!(st.roster.is_dead(&dead.hash()), "名册满了以后作废的恢复密钥条目也要记进 dead");
    assert_eq!((st.roster.len(), st.full, st.frozen), (MAX_ENTRIES, false, None), "作废的条目不该冻结");
}

/// 回归：PAR2 名册写盘或重放遇短暂 `store_err` 时先 fail-closed（503），
/// 随后由 `follow` 后台重放恢复内存快照、清除 `store_err` 并在名册吊销生效时踢掉旧连接。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn par2_store_err_recovers_via_follow() {
    use pa_e2e::{HubRecord, MailboxHome, Par2Key};

    let dir = crate::testutil::TempDir::new("pa-hub-par2-store-err");
    let store = Store::open(&dir.file("hub.db")).unwrap();
    let ev = Events::open(&dir.file("ev.jsonl")).unwrap();

    let dev = Identity::generate("dev1").unwrap();
    let node = Identity::generate("node1").unwrap();
    let rk = RecoveryKey::generate();
    let home = HubRecord {
        hub_id: "hub.home".into(),
        addrs: vec!["wss://home.example/hub".into()],
        zone: None,
        pins: vec![],
        stun: vec![],
        turn: vec![],
        order_pub: None,
    };
    let g = Roster::par2_genesis("alice", &dev, &rk, &rk, home, 1).unwrap();
    let mut r = Roster::with_m2_ops(g.hash());
    r.apply(g.bytes()).unwrap();
    let e1 = r.new_par2_add(Par2Key::Member(&dev), node.member(Kind::Node), MailboxHome::default(), 2).unwrap();

    let genesis = NetGenesis(g.hash());
    let space = Space::Net(genesis);
    let sender = space.roster_store_sender();
    let auth = Auth::new_multi(None, &[genesis], true, "hub.home", Times::DEFAULT, 16, store.clone(), ev);
    let net = auth.par2_net(&genesis.net_id()).unwrap().clone();

    store.append_roster(&sender, &hex::encode(g.hash()), &net.conv, g.bytes().to_vec()).await.unwrap();
    auth.prepare_all().await;
    assert_eq!(roster_http::handle_get(&auth, Some(&net.net_id), None, 1).status(), StatusCode::OK);

    // 1. 模拟写盘出现短暂存储错误：立即 fail-closed（503），且在数据库可写后经 notify_par2_store_err 迅速重放恢复
    let stop = CancellationToken::new();
    let task = tokio::spawn(auth.clone().follow(stop.clone()));
    {
        let mut st = net.st.lock().unwrap();
        st.store_err = true;
    }
    assert_eq!(
        roster_http::handle_get(&auth, Some(&net.net_id), None, 2).status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "store_err 期间必须保持 fail-closed"
    );
    store.append_roster(&sender, &hex::encode(e1.hash()), &net.conv, e1.bytes().to_vec()).await.unwrap();
    auth.notify_par2_store_err();

    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let ok = {
            let st = net.st.lock().unwrap();
            st.ready && !st.store_err && st.roster.len() == 2
        };
        if ok {
            break;
        }
        assert!(Instant::now() < deadline, "PAR2 store_err 未在 3s 内通过 follow 恢复");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(roster_http::handle_get(&auth, Some(&net.net_id), None, 3).status(), StatusCode::OK);
    stop.cancel();
    task.await.unwrap();

    // 2. 启动即处于 store_err（未手动 poke）：follow 应按 FOLLOW_RETRY 自动重放恢复
    {
        let mut st = net.st.lock().unwrap();
        st.ready = false;
        st.store_err = true;
    }
    let stop2 = CancellationToken::new();
    let task2 = tokio::spawn(auth.clone().follow(stop2.clone()));
    let deadline2 = Instant::now() + Duration::from_secs(3);
    loop {
        let ok = {
            let st = net.st.lock().unwrap();
            st.ready && !st.store_err && st.roster.len() == 2
        };
        if ok {
            break;
        }
        assert!(Instant::now() < deadline2, "启动期 PAR2 store_err 未按 FOLLOW_RETRY 自动恢复");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    stop2.cancel();
    task2.await.unwrap();
}

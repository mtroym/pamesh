use super::*;

impl Roster {
    pub(crate) fn accs(&self) -> &[[u8; 32]] {
        &self.accs
    }

    pub(crate) fn inject_kid(&mut self, k: Kid, f: Fpr) {
        self.kids.insert(k, f);
    }

    pub(crate) fn remove_kid(&mut self, k: &Kid) {
        self.kids.remove(k);
    }
}

pub(crate) const T0: i64 = 1_795_000_000_000;

pub(crate) fn id(cid: &str) -> Identity {
    Identity::generate(cid).unwrap()
}

/// 测试用的名册环境：`log` = Hub 上名册会话的全部消息体（按 seq 顺序）。
pub(crate) struct World {
    pub rk: RecoveryKey,
    pub g0: Entry,
    pub r: Roster,
    pub log: Vec<Vec<u8>>,
}

impl World {
    pub(crate) fn new(first: &Identity) -> World {
        let rk = RecoveryKey::generate();
        let g0 = Entry::genesis(first, &rk, T0);
        let mut w = World { rk, r: Roster::new(g0.hash()), g0: g0.clone(), log: Vec::new() };
        w.push(g0.bytes()).unwrap();
        w
    }

    /// 模拟「发到名册会话、本地按顺序应用」：不满足规则的返回错误，但照样留在日志里（Hub 上确实有这条）。
    pub(crate) fn push(&mut self, b: &[u8]) -> Result<Change, RosterError> {
        self.log.push(b.to_vec());
        self.r.apply(b)
    }

    pub(crate) fn must(&mut self, e: Result<Entry, RosterError>) -> Change {
        let e = e.expect("生成条目");
        self.push(e.bytes()).expect("条目应生效")
    }

    /// 用一个新名册从第 0 条重放全部日志（每次启动都这么做），结果必须和增量应用的一样。
    pub(crate) fn replay(&self) -> Roster {
        let mut r = Roster::new(self.g0.hash());
        for b in &self.log {
            let _ = r.apply(b);
        }
        assert_eq!(r.head(), self.r.head(), "重放结果和增量应用不一致");
        assert_eq!(active(&r), active(&self.r), "重放结果和增量应用不一致");
        r
    }
}

pub(crate) fn cids<'a>(rs: impl IntoIterator<Item = &'a Rec>) -> Vec<String> {
    rs.into_iter().map(|r| format!("{}:{}", r.member.cid, r.member.kind)).collect()
}

pub(crate) fn active(r: &Roster) -> String {
    cids(r.active()).join(" ")
}

fn small_order_point() -> [u8; 32] {
    let mut p = [0u8; 32];
    p[0] = 1;
    p
}

#[test]
fn genesis_and_add() {
    let (mac, vps, phone) = (id("mac"), id("vps"), id("phone"));
    let mut w = World::new(&mac);
    assert_eq!(w.r.head(), Some(Head { n: 0, h: w.g0.hash() }), "acc_0 = h_0");
    let c = w.must(w.r.new_add(&mac, vps.member(Kind::Node), T0));
    let added = c.added.unwrap();
    assert_eq!((added.member.cid.as_str(), added.added_by), ("vps", AddedBy::Member(mac.fpr())));
    w.must(w.r.new_add(&mac, phone.member(Kind::Device), T0));
    assert_eq!(active(&w.r), "mac:device vps:node phone:device");
    w.replay();
    // node 不能加成员
    let stranger = id("x");
    assert_eq!(w.r.new_add(&vps, stranger.member(Kind::Node), T0).unwrap_err(), RosterError::BadSigner);
    // 恢复密钥能加；加的成员 added_by 是 rfpr
    w.must(w.r.new_add(&w.rk, stranger.member(Kind::Device), T0));
    assert_eq!(w.r.lookup(&stranger.fpr()).unwrap().added_by, AddedBy::Recovery(w.rk.rfpr()));
    // next_head 和名册里的累积哈希一致
    let h2 = w.r.head_at(2).unwrap();
    assert_eq!(next_head(&w.r.head_at(1).unwrap(), &Entry::parse(&w.log[2]).unwrap()), h2);
}

#[test]
fn rejects_foreign_genesis() {
    let (mac, evil) = (id("mac"), id("mac"));
    let w = World::new(&mac);
    let rk2 = RecoveryKey::generate();
    let other = Entry::genesis(&evil, &rk2, T0);
    // Hub 在钉住的创世前面塞了别的创世和垃圾：第一条有效的必须是钉住的那个
    let mut r = Roster::new(w.g0.hash());
    assert_eq!(r.apply(b"junk").unwrap_err(), RosterError::Malformed);
    assert_eq!(r.apply(other.bytes()).unwrap_err(), RosterError::NotPinnedGenesis);
    r.apply(w.g0.bytes()).unwrap();
    assert!(r.apply(other.bytes()).is_err());
    assert_eq!((r.len(), r.head().unwrap().h), (1, w.g0.hash()));
    // 第 0 条不是创世
    let add = Entry::build(0, [0; 32], T0, EntryBody::Add { member: id("v").member(Kind::Node) }, mac.fpr().0, &[&mac]).unwrap();
    assert_eq!(Roster::new(add.hash()).apply(add.bytes()).unwrap_err(), RosterError::FirstNotGenesis);
    let add1 = w.r.new_add(&mac, id("v").member(Kind::Node), T0).unwrap();
    assert!(Roster::new(add1.hash()).apply(add1.bytes()).unwrap_err().is_stale(), "空名册只收第 0 条");
    // 创世成员必须是 device
    let node = id("vps");
    let body = EntryBody::Genesis { member: node.member(Kind::Node), recovery_pub: rk2.public() };
    let g = Entry::build(0, [0; 32], T0, body, node.fpr().0, &[&node, &rk2]).unwrap();
    assert_eq!(Roster::new(g.hash()).apply(g.bytes()).unwrap_err(), RosterError::Rule(Rule::GenesisNotDevice));
    // 只有设备签、没有恢复密钥签
    let g = Entry::genesis(&mac, &rk2, T0);
    let g2 = g.with_sigs(vec![g.sigs()[0]]);
    assert!(matches!(Roster::new(g2.hash()).apply(g2.bytes()), Err(RosterError::SigCount { need: 2, got: 1, .. })));
    // 恢复密钥那个签名换成设备自己签两次
    let g3 = Entry::build(0, [0; 32], T0, g.body().clone(), g.by(), &[&mac, &mac]).unwrap();
    assert_eq!(Roster::new(g3.hash()).apply(g3.bytes()).unwrap_err(), RosterError::Rule(Rule::GenesisSigs));
    // 设备那个签名不对
    let g3b = Entry::build(0, [0; 32], T0, g.body().clone(), g.by(), &[&rk2, &rk2]).unwrap();
    assert_eq!(Roster::new(g3b.hash()).apply(g3b.bytes()).unwrap_err(), RosterError::Rule(Rule::GenesisSigs));
    // by 不是创世成员
    let g4 = Entry::build(0, [0; 32], T0, g.body().clone(), evil.fpr().0, &[&mac, &rk2]).unwrap();
    assert_eq!(Roster::new(g4.hash()).apply(g4.bytes()).unwrap_err(), RosterError::Rule(Rule::GenesisBy));
    // 恢复公钥不合法（小阶点）
    let body = EntryBody::Genesis { member: mac.member(Kind::Device), recovery_pub: small_order_point() };
    let g5 = Entry::build(0, [0; 32], T0, body, mac.fpr().0, &[&mac, &rk2]).unwrap();
    assert!(matches!(Roster::new(g5.hash()).apply(g5.bytes()), Err(RosterError::Rule(Rule::RecoveryPub(_)))));
    // 创世成员的公钥不合法
    let mut bad = mac.member(Kind::Device);
    bad.kex_pub = [0; 32];
    let body = EntryBody::Genesis { member: bad, recovery_pub: rk2.public() };
    let g5b = Entry::build(0, [0; 32], T0, body, mac.fpr().0, &[&mac, &rk2]).unwrap();
    assert!(matches!(Roster::new(g5b.hash()).apply(g5b.bytes()), Err(RosterError::Rule(Rule::Member(_)))));
    // 第 0 条的 prev 必须全 0
    let g6 = Entry::build(0, [1; 32], T0, g.body().clone(), g.by(), &[&mac, &rk2]).unwrap();
    assert_eq!(Roster::new(g6.hash()).apply(g6.bytes()).unwrap_err(), RosterError::FirstNotGenesis);
    // 创世只能在第 0 条
    let mut w = World::new(&mac);
    let g7 = Entry::build(1, w.r.head().unwrap().h, T0, g.body().clone(), mac.fpr().0, &[&mac, &w.rk]).unwrap();
    assert!(w.push(g7.bytes()).is_err());
}

/// 名册条目任何一个字节被改（Hub 作恶），都不能生效；冒充签名者也不行。
#[test]
fn every_byte_is_authenticated() {
    let (mac, vps) = (id("mac"), id("vps"));
    let mut w = World::new(&mac);
    let e = w.r.new_add(&mac, vps.member(Kind::Node), T0).unwrap();
    let b = e.bytes().to_vec();
    for i in 0..b.len() {
        let mut x = b.clone();
        x[i] ^= 1;
        assert!(w.r.apply(&x).is_err(), "第 {i} 字节被改了还能生效");
    }
    let mut longer = b.clone();
    longer.push(0);
    assert_eq!(w.r.apply(&longer).unwrap_err(), RosterError::Malformed, "多一个字节");
    assert_eq!(w.r.apply(&b[..b.len() - 1]).unwrap_err(), RosterError::Malformed, "少一个字节");
    assert_eq!(w.r.len(), 1, "不应有条目生效");
    w.push(&b).unwrap();
    // 冒充：by 写 mac 的指纹，但用别的钥匙签
    let evil = id("evil");
    let f = Entry::build(2, w.r.accs()[1], T0, EntryBody::Add { member: evil.member(Kind::Device) }, mac.fpr().0, &[&evil]).unwrap();
    assert_eq!(w.r.apply(f.bytes()).unwrap_err(), RosterError::BadSignature);
    // 签名数不对
    let ok = w.r.new_add(&mac, evil.member(Kind::Device), T0).unwrap();
    assert!(matches!(w.r.apply(ok.with_sigs(vec![]).bytes()), Err(RosterError::SigCount { need: 1, got: 0, .. })));
    assert!(matches!(w.r.apply(ok.with_sigs(vec![ok.sigs()[0]; 2]).bytes()), Err(RosterError::SigCount { need: 1, got: 2, .. })));
    // by 是 node：签名者不是在册 device
    let f2 = Entry::build(2, w.r.accs()[1], T0, EntryBody::Add { member: evil.member(Kind::Device) }, vps.fpr().0, &[&vps]).unwrap();
    assert_eq!(w.r.apply(f2.bytes()).unwrap_err(), RosterError::BadSigner);
    w.push(ok.bytes()).unwrap();
    w.replay();
}

#[test]
fn uniqueness() {
    let (mac, vps) = (id("mac"), id("vps"));
    let mut w = World::new(&mac);
    w.must(w.r.new_add(&mac, vps.member(Kind::Node), T0));
    // 同一把钥匙再加（换个 cid、换个种类也不行）
    let mut m = vps.member(Kind::Web);
    m.cid = "vps2".into();
    assert_eq!(w.r.new_add(&mac, m, T0).unwrap_err(), RosterError::Rule(Rule::KeyAdded));
    // cid 已被在册成员占用
    let vps_b = id("vps");
    assert_eq!(w.r.new_add(&mac, vps_b.member(Kind::Node), T0).unwrap_err(), RosterError::Rule(Rule::CidTaken("vps".into())));
    // 吊销后：cid 可以给新钥匙用，旧钥匙永远不能再加
    w.must(w.r.new_revoke(&mac, vps.fpr(), false, T0));
    w.must(w.r.new_add(&mac, vps_b.member(Kind::Node), T0));
    assert_eq!(w.r.new_add(&mac, vps.member(Kind::Node), T0).unwrap_err(), RosterError::Rule(Rule::KeyAdded));
    assert_eq!(active(&w.r), "mac:device vps:node");
    // kid 撞了（8 字节，正常碰不到，这里直接塞一个假的已加成员）
    let other = id("other");
    w.r.inject_kid(other.fpr().kid(), Fpr([1; 32]));
    assert_eq!(w.r.new_add(&mac, other.member(Kind::Node), T0).unwrap_err(), RosterError::Rule(Rule::KidCollision));
    w.r.remove_kid(&other.fpr().kid());
    assert!(w.r.lookup(&vps.fpr()).unwrap().is_revoked());
    // 再吊销一次已吊销的；吊销不存在的
    assert_eq!(w.r.new_revoke(&mac, vps.fpr(), false, T0).unwrap_err(), RosterError::Rule(Rule::TargetRevoked));
    assert_eq!(w.r.new_revoke(&mac, Fpr([9; 32]), false, T0).unwrap_err(), RosterError::Rule(Rule::TargetUnknown));
    // 成员记录不合法（签名公钥是小阶点）
    let mut bad = id("bad").member(Kind::Node);
    bad.sig_pub = small_order_point();
    assert!(matches!(w.r.new_add(&mac, bad, T0), Err(RosterError::Rule(Rule::Member(_)))));
    w.replay();
}

#[test]
fn revoke_rules() {
    let (mac, phone, vps, web) = (id("mac"), id("phone"), id("vps"), id("web"));
    let mut w = World::new(&mac);
    w.must(w.r.new_add(&mac, phone.member(Kind::Device), T0));
    w.must(w.r.new_add(&mac, vps.member(Kind::Node), T0));
    w.must(w.r.new_add(&phone, web.member(Kind::Web), T0));
    // device 之间不能互相吊销（偷了手机的人不能把 Mac 踢掉）
    assert_eq!(w.r.new_revoke(&phone, mac.fpr(), false, T0).unwrap_err(), RosterError::Rule(Rule::DeviceRevokesDevice));
    // device 不能连带
    assert_eq!(w.r.new_revoke(&phone, vps.fpr(), true, T0).unwrap_err(), RosterError::Rule(Rule::DeviceFlags));
    // node、web 不能吊销
    assert_eq!(w.r.new_revoke(&vps, web.fpr(), false, T0).unwrap_err(), RosterError::BadSigner);
    assert_eq!(w.r.new_revoke(&web, vps.fpr(), false, T0).unwrap_err(), RosterError::BadSigner);
    // 恢复密钥的 flags 只能有连带那一位
    let body = EntryBody::Revoke { target: vps.fpr(), flags: 2 };
    let e = Entry::build(w.r.len(), w.r.head().unwrap().h, T0, body, w.rk.rfpr(), &[&w.rk]).unwrap();
    assert_eq!(w.r.clone().apply(e.bytes()).unwrap_err(), RosterError::Dead(Rule::RecoveryFlags));
    // device 能吊销 node、web、自己
    w.must(w.r.new_revoke(&phone, web.fpr(), false, T0));
    w.must(w.r.new_revoke(&phone, phone.fpr(), false, T0));
    // 吊销了的 device 不能再签
    assert_eq!(w.r.new_revoke(&phone, vps.fpr(), false, T0).unwrap_err(), RosterError::BadSigner);
    w.must(w.r.new_revoke(&mac, vps.fpr(), false, T0));
    assert_eq!(active(&w.r), "mac:device");
    w.replay();
}

/// 恢复密钥吊销丢失的设备：可选连带吊销它加进来的成员（递归），恢复密钥自己加的不受影响。
#[test]
fn recovery_cascade() {
    for cascade in [false, true] {
        let (mac, thief_dev, thief_node, vps, spare) = (id("mac"), id("thief"), id("tnode"), id("vps"), id("spare"));
        let mut w = World::new(&mac);
        w.must(w.r.new_add(&mac, vps.member(Kind::Node), T0));
        w.must(w.r.new_add(&w.rk, spare.member(Kind::Device), T0));
        // mac 被偷：小偷用它加了自己的 device，再用那台加了个 node
        w.must(w.r.new_add(&mac, thief_dev.member(Kind::Device), T0));
        w.must(w.r.new_add(&thief_dev, thief_node.member(Kind::Node), T0));
        assert_eq!(cids(w.r.added_by(&mac.fpr())), ["vps:node", "thief:device", "tnode:node"], "吊销前给人看的连带列表");
        assert_eq!(w.r.new_revoke(&spare, mac.fpr(), false, T0).unwrap_err(), RosterError::Rule(Rule::DeviceRevokesDevice));
        let c = w.must(w.r.new_revoke(&w.rk, mac.fpr(), cascade, T0));
        let (want, n) = if cascade { ("spare:device", 4) } else { ("vps:node spare:device thief:device tnode:node", 1) };
        assert_eq!((active(&w.r).as_str(), c.revoked.len(), c.revoked[0]), (want, n, mac.fpr()), "cascade={cascade}");
        w.replay();
        if cascade {
            // 被连带吊销的钥匙不能再加；要新身份
            assert_eq!(w.r.new_add(&spare, vps.member(Kind::Node), T0).unwrap_err(), RosterError::Rule(Rule::KeyAdded));
            w.must(w.r.new_add(&spare, id("vps").member(Kind::Node), T0));
        }
    }
}

#[test]
fn recovery_rotate() {
    let (mac, vps) = (id("mac"), id("vps"));
    let mut w = World::new(&mac);
    w.must(w.r.new_add(&mac, vps.member(Kind::Node), T0));
    let nk = RecoveryKey::generate();
    let (n, prev) = (w.r.len(), w.r.head().unwrap().h);
    let body = EntryBody::Recovery { new_pub: nk.public() };
    // device 不能换恢复密钥
    let e = Entry::build(n, prev, T0, body.clone(), mac.fpr().0, &[&mac, &nk]).unwrap();
    assert_eq!(w.r.apply(e.bytes()).unwrap_err(), RosterError::Rule(Rule::RotateNotRecovery));
    // 只有旧钥匙签、新钥匙没签
    let e2 = Entry::build(n, prev, T0, body.clone(), w.rk.rfpr(), &[&w.rk]).unwrap();
    assert!(matches!(w.r.apply(e2.bytes()), Err(RosterError::SigCount { need: 2, got: 1, .. })));
    // 第二个签名不是新钥匙签的（旧钥匙签两次）：验签通过的恢复条目不成立，作废
    let e3 = Entry::build(n, prev, T0, body.clone(), w.rk.rfpr(), &[&w.rk, &w.rk]).unwrap();
    assert_eq!(w.r.apply(e3.bytes()).unwrap_err(), RosterError::Dead(Rule::RotateNewSig));
    assert!(w.r.is_dead(&e3.hash()));
    assert_eq!(w.r.new_recovery(&w.rk, &w.rk, T0).unwrap_err(), RosterError::Rule(Rule::RotateSame));
    // 新恢复公钥不合法
    let e4 = Entry::build(n, prev, T0, EntryBody::Recovery { new_pub: small_order_point() }, w.rk.rfpr(), &[&w.rk, &nk]).unwrap();
    assert!(matches!(w.r.clone().apply(e4.bytes()), Err(RosterError::Dead(Rule::RecoveryPub(_)))));
    // 旧钥匙那个签名不对
    let e5 = Entry::build(n, prev, T0, body, w.rk.rfpr(), &[&nk, &nk]).unwrap();
    assert_eq!(w.r.apply(e5.bytes()).unwrap_err(), RosterError::BadSignature);
    w.must(w.r.new_recovery(&w.rk, &nk, T0));
    assert_eq!(w.r.recovery_id(), nk.rfpr(), "恢复密钥没换");
    // 旧恢复密钥作废：它签的条目当成「不在册的签名者」
    assert_eq!(w.r.new_revoke(&w.rk, vps.fpr(), false, T0).unwrap_err(), RosterError::BadSigner);
    w.must(w.r.new_revoke(&nk, mac.fpr(), false, T0));
    w.replay();
}

/// 两台设备同时追加：先被 Hub 收下的生效，另一条序号不对被忽略；所有人重放结果一致。
#[test]
fn concurrent_append() {
    let (mac, phone, a, b) = (id("mac"), id("phone"), id("a"), id("b"));
    let mut w = World::new(&mac);
    w.must(w.r.new_add(&mac, phone.member(Kind::Device), T0));
    let ea = w.r.new_add(&mac, a.member(Kind::Node), T0).unwrap();
    let eb = w.r.new_add(&phone, b.member(Kind::Node), T0).unwrap();
    w.push(ea.bytes()).unwrap();
    assert_eq!(w.push(eb.bytes()).unwrap_err(), RosterError::Stale(Stale::WrongN { got: 2, want: 3 }), "输掉的那条是 stale");
    assert_eq!(active(&w.r), "mac:device phone:device a:node");
    // 输的一方不看新状态、接着自己那条往下签（分叉）：序号对得上，prev 对不上
    let fork_prev = next_head(&w.r.head_at(1).unwrap(), &eb).h;
    let fork = Entry::build(3, fork_prev, T0, EntryBody::Add { member: b.member(Kind::Node) }, phone.fpr().0, &[&phone]).unwrap();
    assert_eq!(w.push(fork.bytes()).unwrap_err(), RosterError::PrevMismatch);
    // 按新状态重新生成再发
    w.must(w.r.new_add(&phone, b.member(Kind::Node), T0));
    // Hub 重放旧条目：已生效过
    assert_eq!(w.push(ea.bytes()).unwrap_err(), RosterError::Stale(Stale::AlreadyApplied));
    w.replay();
}

#[test]
fn head_check() {
    let (mac, vps) = (id("mac"), id("vps"));
    let mut w = World::new(&mac);
    let h0 = w.r.head().unwrap();
    w.must(w.r.new_add(&mac, vps.member(Kind::Node), T0));
    let h1 = w.r.head().unwrap();
    assert_eq!((w.r.check_head(&h0), w.r.check_head(&h1)), (HeadStatus::Known, HeadStatus::Known));
    assert_eq!(w.r.check_head(&Head { n: 2, h: [0; 32] }), HeadStatus::Ahead);
    assert_eq!(w.r.check_head(&Head { n: u32::MAX, h: [0; 32] }), HeadStatus::Ahead);
    assert_eq!(w.r.check_head(&Head { n: 1, h: [9; 32] }), HeadStatus::Forked, "同序号不同哈希是分叉");
    assert_eq!(w.r.check_head(&Head { n: 0, h: h1.h }), HeadStatus::Forked);
    assert_eq!(Roster::new([0; 32]).check_head(&h0), HeadStatus::Ahead, "空名册");
}

/// 已经吊销的目标：只有恢复密钥连带吊销、而且它的子树里还有在册成员时才行。
#[test]
fn revoke_revoked_target() {
    let (mac, e, f) = (id("mac"), id("e"), id("f"));
    let mut w = World::new(&mac);
    w.must(w.r.new_add(&mac, e.member(Kind::Device), T0));
    w.must(w.r.new_add(&e, f.member(Kind::Node), T0));
    w.must(w.r.new_revoke(&e, e.fpr(), false, T0));
    assert_eq!(w.r.new_revoke(&w.rk, e.fpr(), false, T0).unwrap_err(), RosterError::Rule(Rule::TargetRevoked), "不连带时不能再吊销");
    assert_eq!(w.r.new_revoke(&mac, e.fpr(), false, T0).unwrap_err(), RosterError::Rule(Rule::TargetRevoked));
    let c = w.must(w.r.new_revoke(&w.rk, e.fpr(), true, T0));
    assert_eq!(c.revoked, [f.fpr()], "已吊销的目标不重复列");
    assert!(!active(&w.r).contains("f:node"));
    assert_eq!(w.r.new_revoke(&w.rk, e.fpr(), true, T0).unwrap_err(), RosterError::Rule(Rule::TargetRevoked), "子树里没有在册成员了");
    w.replay();
}

/// 恢复密钥签的条目基于旧的头也能接在末尾生效（被偷的 device 抢先追加挤不掉它）；同一条不能生效两次；
/// 别人签的旧条目、prev 对不上的恢复条目仍然不收。
#[test]
fn recovery_entry_priority() {
    let (mac, phone, x, y) = (id("mac"), id("phone"), id("x"), id("y"));
    let mut w = World::new(&mac);
    w.must(w.r.new_add(&mac, phone.member(Kind::Device), T0));
    let old = w.replay();
    let rev = old.new_revoke(&w.rk, phone.fpr(), true, T0).unwrap();
    let dev_add = old.new_add(&mac, y.member(Kind::Node), T0).unwrap();
    w.must(w.r.new_add(&phone, x.member(Kind::Web), T0)); // 小偷抢先追加
    assert!(w.push(dev_add.bytes()).unwrap_err().is_stale(), "device 签的旧条目应该输掉");
    // prev 不是第 n-1 条的名册头：不收
    let bad = old.new_revoke(&w.rk, mac.fpr(), false, T0).unwrap();
    let mut prev = bad.prev();
    prev[0] ^= 1;
    let bad = Entry::build(bad.n(), prev, bad.ts_ms(), bad.body().clone(), bad.by(), &[&w.rk]).unwrap();
    assert!(w.push(bad.bytes()).is_err(), "prev 对不上的恢复条目不该生效");
    // 序号超前的恢复条目也不收
    let ahead = Entry::build(w.r.len() + 1, w.r.head().unwrap().h, T0, rev.body().clone(), rev.by(), &[&w.rk]).unwrap();
    assert!(w.push(ahead.bytes()).unwrap_err().is_stale());
    let c = w.push(rev.bytes()).expect("恢复密钥的条目应该接在末尾生效");
    let pos = w.r.contains(&rev.hash()).unwrap();
    assert_eq!((pos, c.pos), (w.r.len() - 1, w.r.len() - 1));
    assert_ne!(rev.n(), pos);
    assert_eq!(c.revoked, [phone.fpr(), x.fpr()], "应连带吊销 phone 和它加的 x");
    assert_eq!(w.push(rev.bytes()).unwrap_err(), RosterError::Stale(Stale::AlreadyApplied), "同一条不能生效两次");
    w.replay();
}

/// 恢复密钥不连带吊销：条目基于人看预览时的名册头（seen）生成。之后才加进目标 add 树的（人没看过）一起吊销，
/// 预览时就在、人选择保留的不动，别人加的也不动。device 签的条目不能基于旧的名册头。
#[test]
fn recovery_revoke_at_seen_head() {
    let (mac, phone, e, v) = (id("mac"), id("phone"), id("e"), id("v"));
    let mut w = World::new(&mac);
    w.must(w.r.new_add(&mac, phone.member(Kind::Device), T0));
    w.must(w.r.new_add(&phone, id("old").member(Kind::Node), T0)); // 预览时就在
    let seen = w.r.head().unwrap();
    w.must(w.r.new_add(&phone, e.member(Kind::Device), T0)); // 预览之后小偷加的
    w.must(w.r.new_add(&mac, v.member(Kind::Node), T0)); // 别人加的
    assert!(w.r.new_revoke_at(seen, &mac, v.fpr(), false, T0).unwrap_err().is_stale(), "device 签的条目不能基于旧的名册头");
    assert_eq!(w.r.new_revoke_at(Head { n: 1, h: [7; 32] }, &w.rk, phone.fpr(), false, T0).unwrap_err(), RosterError::BaseUnknown);
    let c = w.must(w.r.new_revoke_at(seen, &w.rk, phone.fpr(), false, T0));
    assert_eq!(active(&w.r), "mac:device old:node v:node", "吊销了 {} 个", c.revoked.len());
    w.replay();
}

/// 名册头是累积哈希：同一位置条目相同、之前的历史不同，名册头也不同。
#[test]
fn head_commits_to_history() {
    let (mac, a, b) = (id("mac"), id("a"), id("b"));
    let w = World::new(&mac);
    let base = w.replay();
    let x = base.new_add(&mac, a.member(Kind::Node), T0).unwrap();
    let y = base.new_add(&mac, b.member(Kind::Node), T0).unwrap();
    let (mut ra, mut rb) = (w.replay(), w.replay());
    ra.apply(x.bytes()).unwrap();
    rb.apply(y.bytes()).unwrap();
    let nk = RecoveryKey::generate();
    let rot = base.new_recovery(&w.rk, &nk, T0).unwrap(); // 基于分叉之前的头：两边都能接上
    ra.apply(rot.bytes()).unwrap();
    rb.apply(rot.bytes()).unwrap();
    let (ha, hb) = (ra.head().unwrap(), rb.head().unwrap());
    assert_eq!(ha.n, hb.n);
    assert_ne!(ha, hb, "两边历史不同，名册头应不同");
    assert_eq!(ra.check_head(&hb), HeadStatus::Forked);
    assert_eq!(ra.head_at(0).unwrap().h, w.g0.hash(), "第 0 条的名册头就是创世的哈希");
    // 按文档独立算一遍：acc_n = SHA-256("pa/racc/v1" ‖ 0 ‖ acc_{n-1} ‖ h_n)
    let mut msg = b"pa/racc/v1\0".to_vec();
    msg.extend_from_slice(&w.g0.hash());
    msg.extend_from_slice(&x.hash());
    assert_eq!(ra.head_at(1).unwrap().h, crate::wire::sha256(&msg));
    // 条目哈希 = SHA-256("pa/rhash/v1" ‖ 0 ‖ 整条)
    let mut msg = b"pa/rhash/v1\0".to_vec();
    msg.extend_from_slice(x.bytes());
    assert_eq!(x.hash(), crate::wire::sha256(&msg));
}

/// 恢复密钥签的条目验签通过、按当时的状态不成立就作废：之后状态变了，原样再来也不生效。
#[test]
fn dead_recovery_entry() {
    let (mac, nd, sq) = (id("mac"), id("mac2"), id("mac2"));
    let mut w = World::new(&mac);
    let add = w.replay().new_add(&w.rk, nd.member(Kind::Device), T0).unwrap(); // 用户：pa recover add mac2
    w.must(w.r.new_add(&mac, sq.member(Kind::Web), T0)); // cid mac2 先被占了
    assert_eq!(w.push(add.bytes()).unwrap_err(), RosterError::Dead(Rule::CidTaken("mac2".into())), "cid 冲突：应作废");
    w.must(w.r.new_revoke(&mac, sq.fpr(), false, T0)); // cid 空出来了
    assert_eq!(w.push(add.bytes()).unwrap_err(), RosterError::Stale(Stale::Dead), "作废的恢复条目又生效了");
    w.replay();
}

/// 线上格式逐段核对（`docs/specs/e2e.md` §2）。
#[test]
fn wire_layout() {
    let mac = id("mac");
    let w = World::new(&mac);
    let g = w.g0.bytes();
    assert_eq!(&g[..4], b"PAR1");
    assert_eq!(&g[4..8], &[0; 4]);
    assert_eq!(&g[8..40], &[0; 32]);
    assert_eq!(g[40], 1);
    assert_eq!(&g[41..49], &T0.to_be_bytes());
    // 成员记录：str8 cid ‖ u8 kind ‖ [32] 签名公钥 ‖ [32] 收信公钥
    assert_eq!(&g[49..54], &[3, b'm', b'a', b'c', 1]);
    assert_eq!(&g[54..86], &mac.member(Kind::Device).sig_pub);
    assert_eq!(&g[86..118], &mac.member(Kind::Device).kex_pub);
    assert_eq!(&g[118..150], &w.rk.public());
    assert_eq!(&g[150..182], &mac.fpr().0);
    assert_eq!(g[182], 2);
    assert_eq!(g.len(), 183 + 128);
    // 签名覆盖 "pa/roster/v1" ‖ 0 ‖ 魔数到 by；两个签名分别是创世成员和恢复密钥的
    let s0: [u8; 64] = g[183..247].try_into().unwrap();
    let s1: [u8; 64] = g[247..].try_into().unwrap();
    assert!(verify_sig(&mac.member(Kind::Device).sig_pub, "pa/roster/v1", &[&g[..182]], &s0));
    assert!(verify_sig(&w.rk.public(), "pa/roster/v1", &[&g[..182]], &s1));
    // revoke：[32] 目标 ‖ u8 flags
    let e = w.r.new_revoke(&w.rk, mac.fpr(), true, T0).unwrap();
    let b = e.bytes();
    assert_eq!(&b[4..8], &1u32.to_be_bytes());
    assert_eq!(&b[8..40], &w.g0.hash());
    assert_eq!(b[40], 3);
    assert_eq!(&b[49..81], &mac.fpr().0);
    assert_eq!(b[81], FLAG_CASCADE);
    assert_eq!(&b[82..114], &w.rk.rfpr());
    assert_eq!((b[114], b.len()), (1, 115 + 64));
    // recovery：[32] 新恢复公钥
    let nk = RecoveryKey::generate();
    let e = w.r.new_recovery(&w.rk, &nk, T0).unwrap();
    assert_eq!((e.bytes()[40], &e.bytes()[49..81]), (4, &nk.public()[..]));
}

// —— 安全问题的回归测试 ——

/// 被偷的 device 先加一台中间 device E，E 再加 G、F，然后 E 自吊销：连带吊销照样沿 add 树走到 G、F，预览里也有它们。
#[test]
fn cascade_through_self_revoked_intermediate() {
    let (mac, e, g, f) = (id("mac"), id("e"), id("g"), id("f"));
    let mut w = World::new(&mac);
    w.must(w.r.new_add(&mac, e.member(Kind::Device), T0));
    w.must(w.r.new_add(&e, g.member(Kind::Device), T0));
    w.must(w.r.new_add(&e, f.member(Kind::Node), T0));
    w.must(w.r.new_revoke(&e, e.fpr(), false, T0));
    assert_eq!(cids(w.r.added_by(&mac.fpr())), ["e:device", "g:device", "f:node"], "预览");
    w.must(w.r.new_revoke(&w.rk, mac.fpr(), true, T0));
    assert_eq!(active(&w.r), "", "连带吊销被绕过");
    w.replay();
}

/// 被偷的 device 加了自己的 device E 后自吊销：恢复密钥仍能对它做连带吊销。
#[test]
fn cascade_on_self_revoked_target() {
    let (mac, e, keep) = (id("mac"), id("e"), id("keep"));
    let mut w = World::new(&mac);
    w.must(w.r.new_add(&w.rk, keep.member(Kind::Device), T0));
    w.must(w.r.new_add(&mac, e.member(Kind::Device), T0));
    w.must(w.r.new_revoke(&mac, mac.fpr(), false, T0));
    let c = w.must(w.r.new_revoke(&w.rk, mac.fpr(), true, T0));
    assert_eq!(c.revoked, [e.fpr()]);
    assert_eq!(active(&w.r), "keep:device");
}

/// 两份在第 3 条不同的名册，各自接上同一条「基于第 2 条构造」的恢复条目之后，名册头不同（累积哈希），
/// 基于一边的头追加的条目在另一边接不上。
#[test]
fn priority_entry_does_not_merge_fork() {
    let (mac, vps, phone, wb, q) = (id("mac"), id("vps"), id("phone"), id("w"), id("q"));
    let mut wd = World::new(&mac);
    wd.must(wd.r.new_add(&mac, vps.member(Kind::Node), T0));
    wd.must(wd.r.new_add(&mac, phone.member(Kind::Device), T0));
    let base = wd.replay();
    let rec = base.new_revoke(&wd.rk, phone.fpr(), true, T0).unwrap();
    let x = base.new_revoke(&mac, vps.fpr(), false, T0).unwrap();
    let y = base.new_add(&phone, wb.member(Kind::Web), T0).unwrap();
    let build = |es: &[&Entry]| {
        let mut r = wd.replay();
        for e in es {
            r.apply(e.bytes()).unwrap();
        }
        r
    };
    let (mut a, mut b) = (build(&[&x, &rec]), build(&[&y, &rec]));
    let z = a.new_add(&mac, q.member(Kind::Node), T0).unwrap();
    a.apply(z.bytes()).unwrap();
    assert_eq!(b.apply(z.bytes()).unwrap_err(), RosterError::PrevMismatch, "基于 A 的头追加的条目在 B 上接不上");
    assert_eq!(b.check_head(&a.head_at(4).unwrap()), HeadStatus::Forked);
    assert_eq!(a.check_head(&b.head().unwrap()), HeadStatus::Forked);
}

/// 上一条的加重形：「先吊销、再换钥」两条都基于同一个头构造：吊销生效之后换钥就作废（基准早于上一条恢复条目），
/// B 组那份（小偷签的一条 + 换钥）和 A 组的名册头、恢复密钥都不同。
#[test]
fn merged_fork_cannot_hide_recovery_revoke() {
    let (mac, d, wb) = (id("mac"), id("phone"), id("w"));
    let mut wd = World::new(&mac);
    wd.must(wd.r.new_add(&mac, d.member(Kind::Device), T0));
    let base = wd.replay();
    let r1 = base.new_revoke(&wd.rk, d.fpr(), true, T0).unwrap();
    let nk = RecoveryKey::generate();
    let r2 = base.new_recovery(&wd.rk, &nk, T0).unwrap();
    let y = base.new_add(&d, wb.member(Kind::Web), T0).unwrap();
    let mut a = wd.replay();
    a.apply(r1.bytes()).unwrap();
    assert!(a.apply(r2.bytes()).unwrap_err().is_stale(), "基准早于上一条生效的恢复条目");
    let mut b = wd.replay();
    b.apply(y.bytes()).unwrap();
    b.apply(r2.bytes()).unwrap();
    assert_ne!(a.recovery_id(), b.recovery_id());
    assert_eq!(a.check_head(&b.head().unwrap()), HeadStatus::Ahead);
    assert_eq!(b.check_head(&a.head().unwrap()), HeadStatus::Forked);
}

/// 按生效时的状态不成立的恢复条目作废：状态变了之后被原样再发一次，也不生效。
#[test]
fn rejected_recovery_entry_stays_dead() {
    let (mac, phone, nd, sq) = (id("mac"), id("phone"), id("mac2"), id("mac2"));
    let mut w = World::new(&mac);
    w.must(w.r.new_add(&mac, phone.member(Kind::Device), T0));
    let add = w.r.new_add(&w.rk, nd.member(Kind::Device), T0).unwrap();
    w.must(w.r.new_add(&phone, sq.member(Kind::Web), T0)); // 小偷抢先占了 cid mac2
    assert!(matches!(w.push(add.bytes()), Err(RosterError::Dead(_))));
    w.must(w.r.new_revoke(&w.rk, phone.fpr(), true, T0)); // 连带吊销被偷的 phone（占位的 web 一起）
    assert!(w.push(add.bytes()).is_err(), "已经判定没生效的恢复条目，事后被重放又生效了：{}", active(&w.r));
    w.replay();
}

/// 被 Hub 扣下的换钥条目，在同一把恢复密钥之后签过、生效过别的恢复条目后，就不能再生效。
#[test]
fn withheld_rotation_expires() {
    let (mac, phone, v) = (id("mac"), id("phone"), id("v"));
    let mut w = World::new(&mac);
    w.must(w.r.new_add(&mac, phone.member(Kind::Device), T0));
    let nk = RecoveryKey::generate();
    let rot = w.r.new_recovery(&w.rk, &nk, T0).unwrap(); // Hub 扣着
    w.must(w.r.new_revoke(&w.rk, phone.fpr(), true, T0));
    w.must(w.r.new_add(&mac, v.member(Kind::Node), T0));
    assert!(w.push(rot.bytes()).is_err(), "扣下的旧换钥条目还能生效");
    assert_eq!(w.r.recovery_id(), w.rk.rfpr());
    w.replay();
}

/// 不连带的恢复吊销按预览时的名册确认；预览之后、生效之前小偷用被偷的 device 加的成员一起吊销。
#[test]
fn non_cascade_revoke_takes_unreviewed() {
    let (mac, phone, e) = (id("mac"), id("phone"), id("e"));
    let mut w = World::new(&mac);
    w.must(w.r.new_add(&mac, phone.member(Kind::Device), T0));
    assert!(w.r.added_by(&phone.fpr()).is_empty()); // 预览：phone 没加过任何人 → 用户选不连带
    let rev = w.r.new_revoke(&w.rk, phone.fpr(), false, T0).unwrap();
    w.must(w.r.new_add(&phone, e.member(Kind::Device), T0)); // 预览之后：小偷加了自己的 device e
    let c = w.push(rev.bytes()).expect("恢复条目按优先权生效");
    assert_eq!(c.revoked, [phone.fpr(), e.fpr()]);
    assert_eq!(active(&w.r), "mac:device");
    w.replay();
}

/// v2.2 的名册（prev 是上一条的条目哈希），签名对：报 OldFormat（会话层见到就冻结），不当普通坏条目静默忽略。
/// 签名不对的这种条目只当普通坏条目（不然谁都能塞一条让成员冻结）。
#[test]
fn v22_format_detected() {
    let (mac, vps) = (id("mac"), id("vps"));
    let mut w = World::new(&mac);
    let add = Entry::build(1, w.g0.hash(), T0, EntryBody::Add { member: vps.member(Kind::Node) }, mac.fpr().0, &[&mac]).unwrap();
    w.push(add.bytes()).expect("第 1 条：acc_0 = h_0，v2.2 的第 1 条照样接得上");
    let rev = Entry::build(2, add.hash(), T0, EntryBody::Revoke { target: vps.fpr(), flags: 0 }, mac.fpr().0, &[&mac]).unwrap();
    let forged = rev.with_sigs(vec![[0; 64]]);
    assert_eq!(w.r.apply(forged.bytes()).unwrap_err(), RosterError::BadSignature, "签名不对的先按签名报");
    assert_eq!(w.push(rev.bytes()).unwrap_err(), RosterError::OldFormat);
    assert!(!w.r.lookup(&vps.fpr()).unwrap().is_revoked());
}

/// v2.2 格式的条目：要接的序号 = 名册长度，prev = 上一条的条目哈希（不是累积哈希），由 signer 签。
fn old_format_entry(r: &Roster, signer: &Identity, body: EntryBody) -> Entry {
    let n = r.len();
    Entry::build(n, r.hashes[n as usize - 1], T0, body, signer.fpr().0, &[signer]).unwrap()
}

fn junk_add(cid: &str) -> EntryBody {
    EntryBody::Add { member: id(cid).member(Kind::Node) }
}

/// 被偷的 device 签一条 v2.2 格式的条目，名册记下冻结；恢复密钥的吊销紧跟在后面生效，名册越过那一条，解除。
/// 同一处的多条旧格式条目只记第一条、一起越过；吊销了的签名者再签不算；另一台被偷的 device 在新位置再签，就再冻结一次。
/// 重放（每次启动）的结果和增量应用的一样。
#[test]
fn old_format_hold_cleared_when_roster_passes_it() {
    let (mac, thief, thief2) = (id("mac"), id("thief"), id("thief2"));
    let mut w = World::new(&mac);
    w.must(w.r.new_add(&mac, thief.member(Kind::Device), T0));
    w.must(w.r.new_add(&mac, thief2.member(Kind::Device), T0));
    let o1 = old_format_entry(&w.r, &thief, junk_add("j1"));
    assert_eq!(w.push(o1.bytes()).unwrap_err(), RosterError::OldFormat);
    let hold = w.r.old_format().cloned().expect("记下冻结");
    assert_eq!((hold.at, hold.entry, hold.by), (3, o1.hash(), thief.fpr().0));
    assert!(hold.why().contains("thief") && hold.why().contains("第 3 条"), "{}", hold.why());
    // 同一处再来两条（另一台被偷的 device；同一台换个内容）：还是记第一条
    let o2 = old_format_entry(&w.r, &thief2, junk_add("j2"));
    assert_eq!(w.push(o2.bytes()).unwrap_err(), RosterError::OldFormat);
    let o3 = old_format_entry(&w.r, &thief, EntryBody::Revoke { target: thief.fpr(), flags: 0 });
    assert_eq!(w.push(o3.bytes()).unwrap_err(), RosterError::OldFormat);
    assert_eq!(w.r.old_format(), Some(&hold));
    assert_eq!(w.replay().old_format(), Some(&hold), "重放：同样冻结在第 3 条");
    // 恢复密钥吊销 thief：名册长过第 3 条，解除
    let c = w.must(w.r.new_revoke(&w.rk, thief.fpr(), true, T0));
    assert_eq!((c.pos, c.old_format_cleared), (3, Some(3)));
    assert_eq!(w.r.old_format(), None);
    assert_eq!(w.replay().old_format(), None, "重放：冻结又解除");
    // 吊销了的 thief 再签：签名者不对，不冻结
    let o4 = old_format_entry(&w.r, &thief, junk_add("j4"));
    assert_eq!(w.push(o4.bytes()).unwrap_err(), RosterError::BadSigner);
    assert_eq!(w.r.old_format(), None);
    // thief2 在新位置再签：再冻结一次，再吊销、再解除
    let o5 = old_format_entry(&w.r, &thief2, junk_add("j5"));
    assert_eq!(w.push(o5.bytes()).unwrap_err(), RosterError::OldFormat);
    assert_eq!(w.r.old_format().map(|h| h.at), Some(4));
    assert_eq!(w.replay().old_format(), w.r.old_format());
    let c = w.must(w.r.new_revoke(&w.rk, thief2.fpr(), true, T0));
    assert_eq!(c.old_format_cleared, Some(4));
    assert_eq!(w.replay().old_format(), None);
    assert_eq!(active(&w.r), "mac:device");
}

/// 真正的 v2.2 名册：第 2 条起都是旧格式，后面的条目序号接不上，冻结不会解除。
/// v2.2 里基于创世的恢复密钥条目（n = 1、prev = h_0，两种格式写出来一样）按优先权接在末尾生效，但不算越过：
/// 不然第 2 条起的吊销（这里是吊销 vps）会被悄悄丢掉。只有当前恢复密钥签的、v2.3 格式、自己写的 n ≥ 2 的条目才解除（要人用恢复密钥有意去做）。
#[test]
fn v22_roster_stays_frozen() {
    let (mac, vps) = (id("mac"), id("vps"));
    let mut w = World::new(&mac);
    let add = Entry::build(1, w.g0.hash(), T0, EntryBody::Add { member: vps.member(Kind::Node) }, mac.fpr().0, &[&mac]).unwrap();
    w.push(add.bytes()).unwrap();
    let rev = Entry::build(2, add.hash(), T0, EntryBody::Revoke { target: vps.fpr(), flags: 0 }, mac.fpr().0, &[&mac]).unwrap();
    assert_eq!(w.push(rev.bytes()).unwrap_err(), RosterError::OldFormat);
    let add3 = Entry::build(3, rev.hash(), T0, junk_add("web"), mac.fpr().0, &[&mac]).unwrap();
    assert!(w.push(add3.bytes()).unwrap_err().is_stale(), "v2.2 后面的条目序号接不上");
    let rec = Entry::build(1, w.g0.hash(), T0, junk_add("box"), w.rk.rfpr(), &[&w.rk]).unwrap();
    let c = w.push(rec.bytes()).expect("基于创世的恢复密钥条目按优先权接在末尾生效");
    assert_eq!((c.pos, c.old_format_cleared), (2, None), "n = 1 的条目不算越过");
    assert_eq!(w.r.old_format().map(|h| h.at), Some(2));
    // v2.2 接在它后面的条目（prev = 它的条目哈希）又是旧格式：冻结还在第 2 条
    let next = Entry::build(3, rec.hash(), T0, junk_add("web2"), mac.fpr().0, &[&mac]).unwrap();
    assert_eq!(w.push(next.bytes()).unwrap_err(), RosterError::OldFormat);
    assert_eq!(w.r.old_format().map(|h| h.at), Some(2));
    assert_eq!(w.replay().old_format().map(|h| h.at), Some(2), "重放：还冻结着");
    // v2.3 格式的恢复密钥条目（n = 3）：解除
    let c = w.must(w.r.new_revoke(&w.rk, vps.fpr(), false, T0));
    assert_eq!(c.old_format_cleared, Some(2));
}

/// 恢复密钥的吊销基于人看预览时的名册头生成（按优先权接在末尾，自己写的 n = 2 比冻结的位置 3 小）：照样解除。
/// 小偷自己补一条合法条目：照常生效（按名册规则这一条合法），但不解除；之后恢复密钥的吊销
/// 生效在冻结位置的后面一条，照样解除（解除看签名者，不看是不是冻结之后的第一条）。
#[test]
fn old_format_hold_priority_and_thief_entries() {
    let (mac, thief, j1) = (id("mac"), id("thief"), id("j1"));
    let mut w = World::new(&mac);
    w.must(w.r.new_add(&mac, thief.member(Kind::Device), T0));
    let seen = w.r.head().unwrap();
    w.must(w.r.new_add(&thief, j1.member(Kind::Node), T0)); // 小偷抢先追加
    let before = w.r.clone();
    let o = old_format_entry(&w.r, &thief, junk_add("j2"));
    assert_eq!(w.push(o.bytes()).unwrap_err(), RosterError::OldFormat);
    let rev = w.r.new_revoke_at(seen, &w.rk, thief.fpr(), true, T0).unwrap();
    assert_eq!(rev.n(), 2);
    let c = w.push(rev.bytes()).unwrap();
    assert_eq!((c.pos, c.old_format_cleared), (3, Some(3)));
    assert_eq!(c.revoked, [thief.fpr(), j1.fpr()]);
    w.replay();
    // 另一条线：小偷自己补一条合法条目，生效但不解除
    let mut r = before;
    assert_eq!(r.apply(o.bytes()).unwrap_err(), RosterError::OldFormat);
    let j3 = id("j3");
    let e = r.new_add(&thief, j3.member(Kind::Node), T0).unwrap();
    let c = r.apply(e.bytes()).expect("小偷签的合法条目照常生效");
    assert_eq!((c.pos, c.old_format_cleared), (3, None), "小偷自己补一条不解除");
    assert_eq!(r.old_format().map(|h| h.at), Some(3));
    let rev = r.new_revoke(&w.rk, thief.fpr(), true, T0).unwrap();
    let c = r.apply(rev.bytes()).unwrap();
    assert_eq!((c.pos, c.old_format_cleared), (4, Some(3)), "恢复密钥的吊销生效在第 4 条，解除第 3 条那次冻结");
    assert_eq!(c.revoked, [thief.fpr(), j1.fpr(), j3.fpr()]);
    assert_eq!(r.old_format(), None);
}

/// 解除条件：只有当前恢复密钥签的、自己写的 n ≥ 2 的条目生效才解除，不比较位置。
/// - 冻结期间诚实的 device、失守的 device 签的合法条目都照常生效，都不解除；
/// - 换恢复密钥的条目是当时的恢复密钥签的，生效就解除（判断用的是应用之前的恢复密钥）；
/// - 换掉之后，旧恢复密钥签的条目按签名者不对拒绝，不生效也不解除；新恢复密钥签的才解除。
#[test]
fn old_format_lift_needs_current_recovery_key() {
    let (mac, thief, pad, evil) = (id("mac"), id("thief"), id("pad"), id("evil"));
    let mut w = World::new(&mac);
    w.must(w.r.new_add(&mac, thief.member(Kind::Device), T0));
    let o = old_format_entry(&w.r, &thief, junk_add("j1"));
    assert_eq!(w.push(o.bytes()).unwrap_err(), RosterError::OldFormat);
    for (signer, m) in [(&mac, &pad), (&thief, &evil)] {
        let c = w.must(w.r.new_add(signer, m.member(Kind::Device), T0));
        assert_eq!(c.old_format_cleared, None, "{} 签的条目不解除", signer.cid());
    }
    assert_eq!(w.r.old_format().map(|h| h.at), Some(2));
    assert_eq!(w.replay().old_format().map(|h| h.at), Some(2), "重放：还冻结在第 2 条");
    // 换恢复密钥：当时的恢复密钥签的，生效在第 4 条，解除
    let rk2 = RecoveryKey::generate();
    let c = w.must(w.r.new_recovery(&w.rk, &rk2, T0));
    assert_eq!((c.pos, c.old_format_cleared), (4, Some(2)));
    assert_eq!(w.r.recovery_id(), rk2.rfpr());
    assert_eq!(w.replay().old_format(), None, "重放：同样解除");
    // 小偷在新位置再冻结一次。旧恢复密钥已经换掉：它签的吊销不生效、不解除；新恢复密钥的才解除
    let o2 = old_format_entry(&w.r, &thief, junk_add("j2"));
    assert_eq!(w.push(o2.bytes()).unwrap_err(), RosterError::OldFormat);
    assert_eq!(w.r.old_format().map(|h| h.at), Some(5));
    let head = w.r.head().unwrap();
    let body = EntryBody::Revoke { target: thief.fpr(), flags: FLAG_CASCADE };
    let stale = Entry::build(head.n + 1, head.h, T0, body, w.rk.rfpr(), &[&w.rk]).unwrap();
    assert_eq!(w.push(stale.bytes()).unwrap_err(), RosterError::BadSigner, "换掉的恢复密钥不再是签名者");
    assert_eq!(w.r.old_format().map(|h| h.at), Some(5));
    let c = w.must(w.r.new_revoke(&rk2, thief.fpr(), true, T0));
    assert_eq!((c.pos, c.old_format_cleared), (5, Some(5)));
    assert_eq!(c.revoked, [thief.fpr(), evil.fpr()]);
    assert_eq!(w.replay().old_format(), None);
    assert_eq!(active(&w.r), "mac:device pad:device");
}

/// 固定向量：创世 mac，再由 mac 签 add(evil: device)，签名的 R 是单位元（01 00…00）、
/// s = k·a mod L（k = SHA-512(R ‖ A ‖ 被签的内容) mod L，a 是 mac 的私钥标量）：[s]B − [k]A = 单位元 = R。
/// RFC 8032 不带余因子的验签（Go 的 crypto/ed25519.Verify、dalek 的非 strict verify）认，verify_strict 不认。
/// 名册规则要求所有成员按同一口径（不带余因子）判断，所以这种条目必须接受，不然口径不一的成员之间名册分叉。
/// 生成时用的是临时钥匙，私钥已经丢掉，这里只有公开的条目字节。
const IDENTITY_R_G0: &str = "5041523100000000000000000000000000000000000000000000000000000000000000000000000001000001a1ee565e00036d61630196d86ada61fdd3d92ae7493be8275f00adc727d0c156460b7e70cdcd17cb8253e66ef8f41414537956f7e794288b692e7552cfa5e678c5c6ec2cac5c88aa947bf1d79d4791c5fbd8ede7dde089c327bf341a65eb92e7009bf74b2e231f441084141ee3e3c64a94593c466ef9a93486474db020a85723b5fe0ae31e773c8a4d050294685a994465c3e37de002263f069c3dc809ebc4a84e1fdcf82e6c955d7eb8e396fc03f53f8fe29fd1c825590bbc49fedb631b504876ed0e680e5dcdb8a3a50d2e52d5aab466f9bbb91e00671b633010e8e54f8920a3c0bbdd5a7fae302d0c4404700341b78c2b7d9fbedb7833d32123b20dba40052a4b3d9f68c0b872d13b05";
const IDENTITY_R_ADD: &str = "5041523100000001a247ae68e6234ac7cd930fc7e5a2acbe82dc0ccff7cfd3f205109fdfba34be2e02000001a1ee565e01046576696c01d709cd29f24ea4e8eb1b303dd4b49144a80a400360428837fb5bc87894c22add6a60c0c4876fcf8f7b984fd3b55273db1bcd8c6669f6843fab9779ca2160b378141ee3e3c64a94593c466ef9a93486474db020a85723b5fe0ae31e773c8a4d05010100000000000000000000000000000000000000000000000000000000000000b28231194db29c6e800d7502bb26ab6addd5dd6762b7032a310c1887849f860e";

#[test]
fn identity_r_signature_accepted_cofactorless() {
    use crate::wire::labeled;
    use ed25519_dalek::{Signature, VerifyingKey};
    let (g0, add) = (hex::decode(IDENTITY_R_G0).unwrap(), hex::decode(IDENTITY_R_ADD).unwrap());
    let ge = Entry::parse(&g0).unwrap();
    let EntryBody::Genesis { member: mac, .. } = ge.body().clone() else { panic!("第 0 条不是创世") };
    let e = Entry::parse(&add).unwrap();
    let sig = e.sigs()[0];
    let mut identity = [0u8; 32];
    identity[0] = 1;
    assert_eq!(sig[..32], identity, "向量的 R 必须是单位元");
    // 向量确实落在两种口径的差别上：strict 不认、我们的验签认
    let vk = VerifyingKey::from_bytes(&mac.sig_pub).unwrap();
    let msg = labeled(LABEL_ROSTER, &[e.signed_bytes()]);
    assert!(vk.verify_strict(&msg, &Signature::from_bytes(&sig)).is_err(), "verify_strict 应该拒绝 R 是小阶点的签名");
    assert!(verify_sig(&mac.sig_pub, LABEL_ROSTER, &[e.signed_bytes()], &sig));
    // 名册接受：按 RFC 8032 不带余因子的口径
    let mut r = Roster::new(ge.hash());
    r.apply(&g0).unwrap();
    let c = r.apply(&add).expect("R 是单位元的 add 应该生效（不带余因子的验签认）");
    let evil = c.added.expect("add 加了成员");
    assert_eq!((evil.member.cid.as_str(), evil.member.kind), ("evil", Kind::Device));
    assert_eq!(r.len(), 2);
    // 改一个字节就不认了（不是什么都收）
    let mut bad = add.clone();
    let i = bad.len() - 1;
    bad[i] ^= 1;
    let mut r2 = Roster::new(ge.hash());
    r2.apply(&g0).unwrap();
    assert_eq!(r2.apply(&bad).unwrap_err(), RosterError::BadSignature);
}

#[test]
fn builders_reject_invalid_and_oversized_inputs_without_panicking() {
    use crate::par2::{HubRecord, MailboxHome, Par2Key, PersonRecord, SetHomeTarget};

    let (mac, vps) = (id("mac"), id("vps"));
    let w = World::new(&mac);

    // 1. PAR1 new_add：非法或 >255 字节的 cid 返回 Err 而非 panic/截断
    for bad_cid in ["", "a/b", "a b", &"x".repeat(300)] {
        let mut m = vps.member(Kind::Node);
        m.cid = bad_cid.to_owned();
        assert!(w.r.new_add(&mac, m, T0).is_err(), "bad cid {bad_cid:?} must return Err");
    }

    // 2. PAR2 par2_genesis 与 new_par2_*：非法 pid、cid、hub_id、>8 addrs、>64 hubs、单条 >16 KiB 均返回 Err
    let rk = RecoveryKey::generate();
    let valid_home = HubRecord {
        hub_id: "hub-home".into(),
        addrs: vec!["wss://home.example.com/hub".into()],
        zone: Some("public".into()),
        pins: vec![[0x11; 32]],
        stun: vec![],
        turn: vec![],
        order_pub: None,
    };
    assert!(matches!(Roster::par2_genesis("BAD/PID", &mac, &rk, &rk, valid_home.clone(), T0), Err(RosterError::Rule(Rule::InvalidPid(_)))));
    assert!(matches!(
        Roster::par2_genesis(&"p".repeat(300), &mac, &rk, &rk, valid_home.clone(), T0),
        Err(RosterError::Rule(Rule::InvalidPid(_)))
    ));
    let mut nine_addrs_home = valid_home.clone();
    nine_addrs_home.addrs = vec!["wss://home.example.com/hub".into(); 9];
    assert!(matches!(
        Roster::par2_genesis("alice", &mac, &rk, &rk, nine_addrs_home, T0),
        Err(RosterError::Rule(Rule::InvalidHubRecord(_)))
    ));

    let g_p2 = Roster::par2_genesis("alice", &mac, &rk, &rk, valid_home.clone(), T0).unwrap();
    let mut r_p2 = Roster::new(g_p2.hash());
    r_p2.apply(g_p2.bytes()).unwrap();

    // >64 个 Hub 记录
    let many_hubs: Vec<HubRecord> = (0..65).map(|i| HubRecord { hub_id: format!("hub-{i}"), ..valid_home.clone() }).collect();
    assert_eq!(r_p2.new_par2_hubs(&rk, many_hubs, T0).unwrap_err(), RosterError::Malformed);

    // 单条超过 16 KiB（例如 upgrade desc 20 KiB，或 40 个各带大地址表的 HubRecord）
    assert_eq!(r_p2.new_par2_upgrade(&rk, vec![16], "1.0.0".into(), "d".repeat(20_000), T0).unwrap_err(), RosterError::Malformed);
    assert_eq!(r_p2.new_par2_upgrade(&rk, (16..300).collect(), "1.0.0".into(), "ok".into(), T0).unwrap_err(), RosterError::Malformed);
    assert_eq!(r_p2.new_par2_upgrade(&rk, vec![16], "v".repeat(300), "ok".into(), T0).unwrap_err(), RosterError::Malformed);

    // 非法 hub_id / pid 在 new_par2_add / set_home / person_add / person_revoke 上均返回 Err
    assert_eq!(
        r_p2.new_par2_add(Par2Key::Member(&mac), vps.member(Kind::Node), MailboxHome { hub_id: "bad/hub".into(), generation: 0 }, T0)
            .unwrap_err(),
        RosterError::Malformed
    );
    assert_eq!(
        r_p2.new_par2_set_home(Par2Key::Member(&mac), SetHomeTarget::Person("BAD".into()), "hub-home".into(), 1, T0).unwrap_err(),
        RosterError::Malformed
    );
    assert_eq!(
        r_p2.new_par2_person_add(&rk, PersonRecord { pid: "BAD".into(), pub_key: [0x22; 32], home: MailboxHome::default() }, T0)
            .unwrap_err(),
        RosterError::Malformed
    );
    assert_eq!(r_p2.new_par2_person_revoke(&rk, "BAD".into(), T0).unwrap_err(), RosterError::Malformed);
}

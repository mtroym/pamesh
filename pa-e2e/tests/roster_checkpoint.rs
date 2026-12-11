//! 对端名册头检查点（`docs/specs/e2e.md` §4.1「对端名册头检查点」）：在册 device 报来的、比本端新的名册头 `(n, h)` 按报头者
//! 记下，本端名册长到第 n 条时核对累积哈希，对不上按分叉冻结。
//!
//! 要堵的攻击：Hub 扣着被报头的那一条（比如恢复密钥吊销小偷的那条），在同一个位置（或者更早的位置）送另一条签名合法的
//! 条目。只按条数判到达的话，条数一到就解除拦握手、报已确认，被扣的吊销其实没到。两个入口（Link 握手、业务信封）都要记。
//!
//! 测试网的搭法照 `tests/roster_freshness.rs`（含 PAR2）。

#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pa_e2e::*;

const T0_MS: i64 = 1_796_000_000_000;
const WAIT: Duration = Duration::from_secs(ROSTER_WAIT.as_secs() + 1);

#[derive(Clone)]
struct FakeClock {
    base: SystemTime,
    off_secs: Arc<AtomicU64>,
}

impl FakeClock {
    fn new() -> Self {
        Self { base: UNIX_EPOCH + Duration::from_millis(T0_MS as u64), off_secs: Arc::new(AtomicU64::new(0)) }
    }
    fn advance(&self, d: Duration) {
        self.off_secs.fetch_add(d.as_secs(), Ordering::SeqCst);
    }
    fn now_ms(&self) -> i64 {
        T0_MS + (self.off_secs.load(Ordering::SeqCst) as i64) * 1000
    }
    fn clock(&self) -> Clock {
        let me = self.clone();
        Arc::new(move || me.base + Duration::from_secs(me.off_secs.load(Ordering::SeqCst)))
    }
}

fn inc<'a>(conv: &'a str, seq: i64, from: &'a str, body: &'a [u8]) -> Incoming<'a> {
    Incoming { conv, seq, cseq: seq, from, body }
}

fn clone_id(id: &Identity) -> Identity {
    let (s, k) = id.secret_bytes();
    Identity::from_secret(id.cid(), &s, &k).unwrap()
}

/// 测试网：device `mac` 建网（第 0 条），依次加 node-a、node-b、device `phone-x`、device `lap`（第 1–4 条），共 5 条。
/// `rk` 是创世的恢复密钥（PAR2 下组密钥、人密钥都是它）。PAR2 时都属于单人 `alice`，加人由 mac 签。
struct Net {
    dev: Identity,
    a: Identity,
    x: Identity,
    lap: Identity,
    rk: RecoveryKey,
    truth: Roster,
    entries: Vec<Entry>,
    clk: FakeClock,
    par2: bool,
}

impl Net {
    fn with_format(par2: bool) -> Net {
        let clk = FakeClock::new();
        let dev = Identity::generate("mac").unwrap();
        let rk = RecoveryKey::generate();
        let g0 = if par2 {
            let home = HubRecord {
                hub_id: "hub-home".into(),
                addrs: vec!["wss://home.example.com/hub".into()],
                zone: Some("public".into()),
                pins: vec![],
                stun: vec![],
                turn: vec![],
                order_pub: None,
            };
            Roster::par2_genesis("alice", &dev, &rk, &rk, home, clk.now_ms()).unwrap()
        } else {
            Entry::genesis(&dev, &rk, clk.now_ms())
        };
        let mut truth = Roster::new(g0.hash());
        truth.apply(g0.bytes()).unwrap();
        let a = Identity::generate("node-a").unwrap();
        let b = Identity::generate("node-b").unwrap();
        let x = Identity::generate("phone-x").unwrap();
        let lap = Identity::generate("lap").unwrap();
        let mut n = Net { dev, a, x, lap, rk, truth, entries: vec![g0], clk, par2 };
        let members = [n.a.member(Kind::Node), b.member(Kind::Node), n.x.member(Kind::Device), n.lap.member(Kind::Device)];
        for m in members {
            let e = n.add_on(&n.truth, &n.dev, m);
            n.push(e);
        }
        assert_eq!(n.truth.is_par2(), par2);
        n
    }

    fn fmt(&self) -> &'static str {
        if self.par2 { "PAR2" } else { "PAR1" }
    }

    fn genesis(&self) -> NetGenesis {
        NetGenesis(self.entries[0].hash())
    }

    fn node_conv(&self) -> String {
        if self.par2 { format!("{}/n/node-a/cmd", self.genesis().net_id()) } else { "n/node-a/cmd".to_owned() }
    }

    fn push(&mut self, e: Entry) -> Entry {
        self.truth.apply(e.bytes()).unwrap();
        self.entries.push(e.clone());
        e
    }

    /// 在名册 `r` 后面接一条 `signer`（在册 device）签的 add。
    fn add_on(&self, r: &Roster, signer: &Identity, m: Member) -> Entry {
        let now = self.clk.now_ms();
        if self.par2 { r.new_par2_add(Par2Key::Member(signer), m, MailboxHome::default(), now) } else { r.new_add(signer, m, now) }.unwrap()
    }

    /// 在名册 `r` 后面接一条恢复密钥（PAR2 组密钥）吊销 `target` 的条目。
    fn revoke_by_rk_on(&self, r: &Roster, target: Fpr) -> Entry {
        let now = self.clk.now_ms();
        if self.par2 {
            r.new_par2_revoke(SigRole::Group, Par2Key::Recovery(&self.rk), target, false, now)
        } else {
            r.new_revoke(&self.rk, target, false, now)
        }
        .unwrap()
    }

    /// 真名册再加 `k` 个节点（mac 签）。
    fn grow(&mut self, k: usize) {
        for _ in 0..k {
            let cid = format!("node-x{}", self.entries.len());
            let e = self.add_on(&self.truth, &self.dev, Identity::generate(&cid).unwrap().member(Kind::Node));
            self.push(e);
        }
    }

    /// 真名册前 `k` 条（重新逐条验过）。
    fn prefix(&self, k: usize) -> Roster {
        let mut r = Roster::new(self.entries[0].hash());
        for e in &self.entries[..k] {
            r.apply(e.bytes()).unwrap();
        }
        r
    }

    /// 替换分支：真名册前 `at` 条，接一条 `first`，再接 `more` 条 mac 签的加节点。返回整条分支的条目。
    fn branch(&self, at: usize, first: Entry, more: usize) -> Vec<Entry> {
        let mut r = self.prefix(at);
        let mut out = self.entries[..at].to_vec();
        r.apply(first.bytes()).unwrap();
        out.push(first);
        for i in 0..more {
            let e = self.add_on(&r, &self.dev, Identity::generate(&format!("node-y{i}")).unwrap().member(Kind::Node));
            r.apply(e.bytes()).unwrap();
            out.push(e);
        }
        out
    }

    /// 在真名册前 `at` 条后面接一条 `signer` 签的加节点（签名合法、和真名册第 `at` 条不同的条目）。
    fn substitute(&self, at: usize, signer: &Identity) -> Entry {
        let r = self.prefix(at);
        self.add_on(&r, signer, Identity::generate("node-sub").unwrap().member(Kind::Node))
    }

    fn shared(&self) -> Arc<SharedRoster> {
        let cfg = SharedRosterConfig { clock: self.clk.clock(), ..SharedRosterConfig::default() };
        Arc::new(SharedRoster::new(self.genesis(), cfg).unwrap())
    }

    fn member(&self, id: &Identity, shared: &Arc<SharedRoster>) -> Arc<MemberSession> {
        let cfg = MemberConfig { clock: self.clk.clock(), events: None };
        Arc::new(MemberSession::open(clone_id(id), None, Box::new(MemStore::new()), shared.clone(), cfg).unwrap())
    }

    /// mac 签给 node-a 的一封数据信封，信封头带名册头 `head`。
    fn sealed(&self, ctr: u64, head: Head) -> Vec<u8> {
        self.seal_by(&self.dev, &self.node_conv(), Class::Data, ctr, head)
    }

    /// `signer` 签、发给 node-a 的一封信（会话 `conv`、类别 `class`），信封头带名册头 `head`。
    fn seal_by(&self, signer: &Identity, conv: &str, class: Class, ctr: u64, head: Head) -> Vec<u8> {
        let hdr = Header { conv: conv.to_owned(), class, ctr, prev_ctr: 0, ts_ms: self.clk.now_ms(), head };
        seal(signer, &hdr, &[self.a.member(Kind::Node)], b"x").unwrap().bytes
    }
}

/// 条目 `entries` 的第 n 条生效以后的名册头（重新逐条验过）。
fn head_on(entries: &[Entry], n: usize) -> Head {
    let mut r = Roster::new(entries[0].hash());
    for e in &entries[..=n] {
        r.apply(e.bytes()).unwrap();
    }
    r.head().unwrap()
}

fn welcome(session: u64, head: i64) -> HubLinkEvent {
    HubLinkEvent::Welcome { session, heads: Some([(DEFAULT_ROSTER_CONV.to_owned(), head)].into_iter().collect()) }
}

fn up(shared: &SharedRoster, session: u64, h: i64) {
    shared.on_hub_event(&welcome(session, h)).unwrap();
    shared.on_hub_event(&HubLinkEvent::Up { session }).unwrap();
}

fn down(shared: &SharedRoster, session: u64) {
    shared.on_hub_event(&HubLinkEvent::Down { session }).unwrap();
}

/// 名册会话第 from+1 到第 to 条（seq 从 1 起，`entries` 是 Hub 这一次送的那条分支）。
fn feed(shared: &SharedRoster, entries: &[Entry], from: usize, to: usize) {
    for (i, e) in entries.iter().enumerate().take(to).skip(from) {
        shared.handle_roster(&inc(DEFAULT_ROSTER_CONV, i as i64 + 1, "mac", e.bytes())).unwrap();
    }
}

/// 连着 home（第 1 段会话），名册就是 `entries` 这几条、追平、有高水位。
fn connected(shared: &SharedRoster, entries: &[Entry]) {
    up(shared, 1, entries.len() as i64);
    feed(shared, entries, 0, entries.len());
    assert!(shared.confirmed() && !shared.handshake_hold());
}

fn open(s: &SharedRoster) -> bool {
    s.roster_state() == RosterState::CaughtUp && !s.handshake_hold()
}

fn snap(s: &SharedRoster) -> (RosterState, bool, bool) {
    (s.roster_state(), s.handshake_hold(), s.confirmed())
}

const BEHIND: (RosterState, bool, bool) = (RosterState::Behind, false, false);
const HOLD: (RosterState, bool, bool) = (RosterState::CaughtUp, true, false);

/// 冻结、没确认，冻结证据是检查点核对出来的、写着报头者。
fn assert_check_frozen(s: &SharedRoster, by: &str, what: &str) {
    assert_eq!(s.roster_state(), RosterState::Frozen, "{what}：换进来的条目当成到达了");
    assert!(!s.confirmed(), "{what}");
    let why = s.frozen().unwrap_or_default();
    assert!(why.contains("peer_check") && why.contains(&format!("signer={by}")), "{what}：冻结证据 {why}");
}

// ═════════════ 同一位置换条目 ═════════════

/// 替换条目的三种来源：mac 在同一位置签的另一条（落选的提案）；phone-x 本人签的一条（它在本端看来仍在册）；本端放弃以后
/// 本机 device lap 自己提的案。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    Mac,
    Thief,
    Own,
}

/// 握手入口换条目：本端 L 条，真名册第 L 条是恢复密钥吊销 phone-x，mac 经 Link 握手报了真名册头（`n = L`）。Hub 扣着吊销，在
/// 第 L 条送一条别的签名合法的条目。放弃之前、放弃以后各一遍，三种来源各一遍，PAR1、PAR2 各一遍。
///
/// 送到的那一刻按分叉冻结；冻结证据写着报头者；高水位没推进到换进来的这一条（核对在记高水位之前）。修之前：条数一到就
/// 解除拦握手、报已确认，phone-x 仍在册。
#[test]
fn same_n_substitute_after_link_head_freezes() {
    for par2 in [false, true] {
        for give_up in [false, true] {
            for src in [Source::Mac, Source::Thief, Source::Own] {
                if src == Source::Own && !give_up {
                    continue; // 落后时本端提不了案
                }
                let mut net = Net::with_format(par2);
                let local = net.entries.len();
                let rv = net.revoke_by_rk_on(&net.truth, net.x.fpr());
                net.push(rv);
                let truth = net.truth.head().unwrap();
                let what = format!("{} 放弃={give_up} 来源={src:?}", net.fmt());
                let shared = net.shared();
                connected(&shared, &net.entries[..local]);
                let lap = net.member(&net.lap, &shared);
                assert_eq!(shared.note_peer_head(&net.dev.fpr(), truth).unwrap(), Some(HeadStatus::Ahead), "{what}");
                assert_eq!(snap(&shared), BEHIND, "{what}");
                if give_up {
                    net.clk.advance(WAIT);
                    assert_eq!(snap(&shared), HOLD, "{what}");
                }
                let y = match src {
                    Source::Mac => net.substitute(local, &net.dev),
                    Source::Thief => net.substitute(local, &net.x),
                    Source::Own => lap.propose_add_by_me(Identity::generate("node-own").unwrap().member(Kind::Node)).unwrap().entry,
                };
                feed(&shared, &[net.entries[..local].to_vec(), vec![y]].concat(), local, local + 1);
                assert_eq!(shared.head().map(|h| h.n), Some(local as u32), "{what}：换进来的条目生效了");
                assert_check_frozen(&shared, "mac", &what);
                assert_eq!(shared.high_water().map(|h| h.n), Some(local as u32 - 1), "{what}：高水位推进到了换进来的名册头");
            }
        }
    }
}

/// 信封入口换条目：布置同上，mac 的名册头带在发给 node-a 的信里，node-a 收一次（回 `Retry`），此后 Hub 不再投这封信。
/// 三个时刻换都要冻结：2 分钟之内；`wait_known` 等满按 `HeadAhead` 拒收以后（这封信被消费了）；放弃以后。PAR1、PAR2。
///
/// 修之前：信封的核对只在 Hub 再投这封信时才有，这里 Hub 不再投，换进来的条目当场解除拦握手。
#[test]
fn same_n_substitute_after_envelope_head_freezes() {
    for par2 in [false, true] {
        for when in ["2 分钟之内", "HeadAhead 拒收以后", "放弃以后"] {
            let mut net = Net::with_format(par2);
            let local = net.entries.len();
            let rv = net.revoke_by_rk_on(&net.truth, net.x.fpr());
            net.push(rv);
            let truth = net.truth.head().unwrap();
            let what = format!("{} {when}", net.fmt());
            let shared = net.shared();
            connected(&shared, &net.entries[..local]);
            let node = net.member(&net.a, &shared);
            let conv = net.node_conv();
            let env = net.sealed(1, truth);
            assert_eq!(node.handle(&inc(&conv, 1, "mac", &env)), Handled::Retry, "{what}");
            assert_eq!(snap(&shared), BEHIND, "{what}");
            match when {
                "HeadAhead 拒收以后" => {
                    net.clk.advance(WAIT);
                    assert_eq!(node.handle(&inc(&conv, 2, "mac", &env)), Handled::Consumed, "{what}：等满拒收");
                    assert_eq!(node.stats().unwrap().rejected(RejectReason::HeadAhead), 1, "{what}");
                }
                "放弃以后" => {
                    net.clk.advance(WAIT);
                    assert_eq!(snap(&shared), HOLD, "{what}");
                }
                _ => {}
            }
            let y = net.substitute(local, &net.dev);
            feed(&shared, &[net.entries[..local].to_vec(), vec![y]].concat(), local, local + 1);
            assert_check_frozen(&shared, "mac", &what);
        }
    }
}

/// 信封入口：名册头在窗口外、`ctr` 不超过水位的信走的是「拿不准、按处理过算」那一支，不做条数记账，但检查点照样记。
/// 断开 home 时（判不了离谱）mac 先投一封 `ctr` 5、名册头远超窗口的信（记账、抬水位），重连等满放弃（回到追平，信封才走得到
/// 第 6 步）；再断开，投一封 `ctr` 1、带真名册第 L + 20 条名册头的信：不记账（不再落后）。重连以后 Hub 在第 L 条换条目、沿替换
/// 分支长到第 L + 20 条：不冻结；再长一条（第 L + 20 条生效）：冻结。PAR1、PAR2。
#[test]
fn unaccounted_far_envelope_head_still_checked() {
    for par2 in [false, true] {
        let mut net = Net::with_format(par2);
        let local = net.entries.len();
        let rv = net.revoke_by_rk_on(&net.truth, net.x.fpr());
        net.push(rv);
        net.grow(20);
        let far_true = net.truth.head_at(local as u32 + 20).unwrap();
        let what = net.fmt();
        let shared = net.shared();
        connected(&shared, &net.entries[..local]);
        let node = net.member(&net.a, &shared);
        let conv = net.node_conv();
        down(&shared, 1);
        let lift = net.sealed(5, Head { n: local as u32 + 1000, h: [7; 32] });
        assert_eq!(node.handle(&inc(&conv, 1, "mac", &lift)), Handled::Retry, "{what}");
        assert_eq!(shared.roster_state(), RosterState::Behind, "{what}：抬水位的那封记了账");
        up(&shared, 2, local as i64);
        net.clk.advance(WAIT);
        assert_eq!(snap(&shared), HOLD, "{what}：放弃");
        down(&shared, 2);
        let env = net.sealed(1, far_true);
        assert_eq!(node.handle(&inc(&conv, 2, "mac", &env)), Handled::Retry, "{what}");
        assert_eq!(shared.roster_state(), RosterState::CaughtUp, "{what}：窗口外、ctr 不超过水位，不记账");
        up(&shared, 3, local as i64);
        let sub = net.branch(local, net.substitute(local, &net.dev), 20);
        feed(&shared, &sub, local, local + 20);
        assert!(open(&shared) && shared.confirmed(), "{what}：还没长到报的位置，拦握手按条数解除");
        feed(&shared, &sub, local + 20, local + 21);
        assert_check_frozen(&shared, "mac", what);
    }
}

// ═════════════ 在报头位置之前换、Hub 的事件、被封顶的名册头 ═════════════

/// 在报头位置之前换：mac 报真名册第 L + 2 条的名册头，Hub 在第 L 条换（真名册第 L 条是吊销 phone-x），在替换分支上接第 L + 1、
/// L + 2 条。长到 L + 1、L + 2 条都不冻结（还没长到报的位置，不能提前误判）；第 L + 2 条生效（L + 3 条）的那一刻冻结。
///
/// 冻结那一刻高水位是替换分支的第 L + 1 条：第 L、L + 1 条生效时还没有对得上的检查点，已经落成防回滚高水位；核对排在记高水位
/// 之前，只管得到第 L + 2 条本身。落盘的前提是已读到的 seq 不低于 Hub 报的条数，这里按正常在线推送喂，前提成立。PAR1、PAR2。
#[test]
fn substitute_before_reported_position_detected_at_n() {
    for par2 in [false, true] {
        let mut net = Net::with_format(par2);
        let local = net.entries.len();
        let rv = net.revoke_by_rk_on(&net.truth, net.x.fpr());
        net.push(rv);
        net.grow(2);
        let reported = net.truth.head_at(local as u32 + 2).unwrap();
        let what = net.fmt();
        let shared = net.shared();
        connected(&shared, &net.entries[..local]);
        assert_eq!(shared.note_peer_head(&net.dev.fpr(), reported).unwrap(), Some(HeadStatus::Ahead), "{what}");
        let sub = net.branch(local, net.substitute(local, &net.dev), 2);
        for k in [local + 1, local + 2] {
            feed(&shared, &sub, k - 1, k);
            assert_eq!(snap(&shared), BEHIND, "{what}：名册 {k} 条，还没长到报的位置");
        }
        feed(&shared, &sub, local + 2, local + 3);
        assert_check_frozen(&shared, "mac", what);
        assert_eq!(shared.high_water(), Some(head_on(&sub, local + 1)), "{what}：第 L、L + 1 条已经落成高水位");
    }
}

/// Hub 的事件清不掉检查点：mac 经握手报了真名册头（真名册第 L 条吊销 phone-x）以后，依次来断线、回滚式 welcome（报 0 条）加
/// 影子重放、`CursorAhead` 加影子重放、别的会话存着的 welcome、喂入方先停再起、老实重连、等满放弃，最后 Hub 在第 L 条送替换
/// 条目：冻结。
///
/// 对照：新建一个共享名册（相当于重启，没挂高水位），喂同样的条目，不冻结、照常追平。检查点只在内存里，重启就没了（已知
/// 边界；带着落盘的高水位重启见 `restart_with_persisted_high_water_after_check_freeze`）。PAR1、PAR2。
#[test]
fn peer_check_survives_hub_events() {
    for par2 in [false, true] {
        let mut net = Net::with_format(par2);
        let local = net.entries.len();
        let rv = net.revoke_by_rk_on(&net.truth, net.x.fpr());
        net.push(rv);
        let truth = net.truth.head().unwrap();
        let what = net.fmt();
        let sub = [net.entries[..local].to_vec(), vec![net.substitute(local, &net.dev)]].concat();
        let shared = net.shared();
        connected(&shared, &net.entries[..local]);
        assert_eq!(shared.note_peer_head(&net.dev.fpr(), truth).unwrap(), Some(HeadStatus::Ahead), "{what}");
        down(&shared, 1);
        up(&shared, 2, 0);
        assert!(shared.handshake_hold(), "{what}：回滚以后影子重放");
        feed(&shared, &net.entries, 0, local);
        shared.on_hub_event(&HubLinkEvent::CursorAhead { conv: DEFAULT_ROSTER_CONV.to_owned() }).unwrap();
        feed(&shared, &net.entries, 0, local);
        shared.on_hub_event(&welcome(99, local as i64 + 20)).unwrap();
        shared.on_hub_event(&HubLinkEvent::Down { session: 99 }).unwrap();
        let g = shared.feeder_guard().unwrap();
        drop(g);
        assert_eq!(shared.roster_state(), RosterState::HomeUnreachable, "{what}：喂入方停了");
        let _g = shared.feeder_guard().unwrap();
        down(&shared, 2);
        up(&shared, 3, local as i64);
        net.clk.advance(WAIT);
        assert_eq!(snap(&shared), HOLD, "{what}：放弃");
        feed(&shared, &sub, local, local + 1);
        assert_check_frozen(&shared, "mac", what);

        let fresh = net.shared();
        connected(&fresh, &sub);
        assert!(open(&fresh), "{what}：重启以后检查点没了，换进来的条目照常接受");
    }
}

/// 被封顶的名册头事后核对（已知限制「被封顶的名册头只能事后核对」）：welcome 报本端 + 30 条，mac 报真名册第 L + 40 条的名册头
/// （按 Hub 报的条数判不离谱，记账封顶到本端 + 16），Hub 随后改口报本端条数，等满放弃。Hub 在第 L 条换（真名册第 L 条是吊销
/// phone-x），替换分支接到 L + 16 条：按条数解除、确认，phone-x 仍在册——这就是已知限制；接到 L + 40 条仍放行；第 L + 40 条
/// 生效（L + 41 条）的那一刻冻结，高水位是替换分支的第 L + 39 条。对照：真条目一路长到 L + 41 条，不冻结。PAR1、PAR2。
#[test]
fn capped_head_checked_when_reached() {
    for par2 in [false, true] {
        let mut net = Net::with_format(par2);
        let local = net.entries.len();
        let rv = net.revoke_by_rk_on(&net.truth, net.x.fpr());
        net.push(rv);
        net.grow(40);
        let far = net.truth.head_at(local as u32 + 40).unwrap();
        let sub = net.branch(local, net.substitute(local, &net.dev), 40);
        for (branch, subbed) in [(&sub, true), (&net.entries, false)] {
            let what = format!("{} 换了={subbed}", net.fmt());
            let shared = net.shared();
            connected(&shared, &net.entries[..local]);
            shared.on_hub_event(&welcome(1, local as i64 + 30)).unwrap();
            assert_eq!(shared.note_peer_head(&net.dev.fpr(), far).unwrap(), Some(HeadStatus::Ahead), "{what}：按 Hub 报的条数判不离谱");
            shared.on_hub_event(&welcome(1, local as i64)).unwrap();
            net.clk.advance(WAIT);
            assert_eq!(snap(&shared), HOLD, "{what}：放弃");
            feed(&shared, branch, local, local + 16);
            assert!(open(&shared) && shared.confirmed(), "{what}：封顶处按条数解除");
            assert_eq!(shared.active_member_by_cid("phone-x").is_some(), subbed, "{what}：换了的话，被扣的吊销没到（已知限制）");
            feed(&shared, branch, local + 16, local + 40);
            assert!(open(&shared), "{what}：还没长到报的位置");
            feed(&shared, branch, local + 40, local + 41);
            if subbed {
                assert_check_frozen(&shared, "mac", &what);
                assert_eq!(shared.high_water(), Some(head_on(branch, local + 39)), "{what}");
            } else {
                assert!(open(&shared) && shared.confirmed(), "{what}");
            }
        }
    }
}

/// 窗口内的假哈希到达即冻结：连着 home 时 mac 报 `n = L + 15`、哈希是编的；真名册长到 L + 15 条仍落后、不冻结，第 L + 15 条
/// 生效（L + 16 条）的那一刻冻结。同时钉住：断开时报的离谱名册头（`n = L + 1000`）放弃以后拦握手到名册长到 L + 16 条就解除、
/// 不冻结（检查点还留着，只是位置到不了）。PAR1、PAR2。
#[test]
fn in_window_fake_head_freezes_on_arrival() {
    for par2 in [false, true] {
        let mut net = Net::with_format(par2);
        let local = net.entries.len();
        net.grow(16);
        let what = net.fmt();
        let fake = net.shared();
        connected(&fake, &net.entries[..local]);
        let head = Head { n: local as u32 + 15, h: [7; 32] };
        assert_eq!(fake.note_peer_head(&net.dev.fpr(), head).unwrap(), Some(HeadStatus::Ahead), "{what}");
        feed(&fake, &net.entries, local, local + 15);
        assert_eq!(snap(&fake), BEHIND, "{what}：还没长到报的位置");
        feed(&fake, &net.entries, local + 15, local + 16);
        assert_check_frozen(&fake, "mac", what);

        let bogus = net.shared();
        connected(&bogus, &net.entries[..local]);
        down(&bogus, 1);
        let head = Head { n: local as u32 + 1000, h: [7; 32] };
        assert_eq!(bogus.note_peer_head(&net.dev.fpr(), head).unwrap(), Some(HeadStatus::Ahead), "{what}");
        up(&bogus, 2, local as i64);
        net.clk.advance(WAIT);
        assert_eq!(snap(&bogus), HOLD, "{what}：离谱的放弃以后拦握手");
        feed(&bogus, &net.entries, local, local + 16);
        assert!(open(&bogus) && bogus.confirmed(), "{what}：离谱的到本端 + 16 解除、不冻结");
    }
}

// ═════════════ 记哪些、不记哪些 ═════════════

/// 同一台 device 对同一个未来位置前后报了两个哈希：自相矛盾，当场按分叉冻结，不等名册长到那里。三种入口组合：握手两次；
/// 信封两封（第一封记下以后等满放弃、回到追平，第二封才走得到第 6 步：稍后重试，信留在信箱里）；先握手后信封。冻结证据写着
/// 前后两个哈希。
///
/// 两台不同的 device 对同一个位置报的不一样：不当场冻结（分不出谁对），名册长到那里时对不上的那一台冻结。PAR1、PAR2。
#[test]
fn same_reporter_contradiction_freezes() {
    for par2 in [false, true] {
        let mut net = Net::with_format(par2);
        let local = net.entries.len();
        net.grow(4);
        let truth = net.truth.head_at(local as u32 + 3).unwrap();
        let lie = Head { n: truth.n, h: [7; 32] };
        let conv = net.node_conv();
        for case in ["握手两次", "信封两封", "先握手后信封"] {
            let what = format!("{} {case}", net.fmt());
            let shared = net.shared();
            connected(&shared, &net.entries[..local]);
            let node = net.member(&net.a, &shared);
            if case == "信封两封" {
                assert_eq!(node.handle(&inc(&conv, 1, "mac", &net.sealed(1, truth))), Handled::Retry, "{what}");
            } else {
                assert_eq!(shared.note_peer_head(&net.dev.fpr(), truth).unwrap(), Some(HeadStatus::Ahead), "{what}");
            }
            assert_eq!(snap(&shared), BEHIND, "{what}");
            if case == "握手两次" {
                // 和信封入口一样回 `Forked`：pa-gate、linkprobe 按返回值记日志，回 `Ahead` 会被记成「报了更新的名册头」
                let st = shared.note_peer_head(&net.dev.fpr(), lie).unwrap();
                assert_eq!(st, Some(HeadStatus::Forked), "{what}：自相矛盾当场冻结，按分叉报");
            } else {
                net.clk.advance(WAIT);
                assert_eq!(snap(&shared), HOLD, "{what}：放弃以后信封才走得到第 6 步");
                assert_eq!(node.handle(&inc(&conv, 2, "mac", &net.sealed(2, lie))), Handled::Retry, "{what}：信留在信箱里");
            }
            assert_check_frozen(&shared, "mac", &what);
            let why = shared.frozen().unwrap();
            assert!(why.contains(&hex::encode(truth.h)) && why.contains(&hex::encode(lie.h)), "{what}：{why}");
            // 运维按这句字面分辨冻结的种类、选处置办法（`docs/specs/e2e.md` §4.1「处置」第 4 条），改了要同步改文档
            assert!(why.contains(&format!("n={} 同一位置前后报了两个哈希", truth.n)), "{what}：{why}");
        }

        let what = format!("{} 两台 device", net.fmt());
        let shared = net.shared();
        connected(&shared, &net.entries[..local]);
        assert_eq!(shared.note_peer_head(&net.dev.fpr(), truth).unwrap(), Some(HeadStatus::Ahead), "{what}");
        assert_eq!(shared.note_peer_head(&net.lap.fpr(), lie).unwrap(), Some(HeadStatus::Ahead), "{what}");
        assert_eq!(snap(&shared), BEHIND, "{what}：不当场冻结");
        feed(&shared, &net.entries, local, local + 4);
        assert_check_frozen(&shared, "lap", &what);
    }
}

/// 不该记的不记：下面这些报来的假名册头，名册长过那些位置都不冻结、照常追平（PAR1、PAR2）：
/// - node-a（`Kind::Node`）经握手报的；
/// - 不在册的签名者发的信（第 3 步就停了）；
/// - PAR2：在册 device 发往还没有归属的节点会话的信（第 5 步，只在本地等，不跨人推进）；
/// - PAR2：`may_author` 没过的信（device 往组会话发动作类）；
/// - 连着 home 时判离谱的名册头（握手不理、信封拒收）。
#[test]
fn unrecorded_paths_do_not_freeze() {
    for par2 in [false, true] {
        let mut net = Net::with_format(par2);
        let local = net.entries.len();
        net.grow(17);
        let what = net.fmt();
        let shared = net.shared();
        connected(&shared, &net.entries[..local]);
        let node = net.member(&net.a, &shared);
        let conv = net.node_conv();
        let near = Head { n: local as u32 + 2, h: [7; 32] };
        assert_eq!(shared.note_peer_head(&net.a.fpr(), near).unwrap(), Some(HeadStatus::Ahead), "{what}：node 报的照报比对结果");
        let stranger = Identity::generate("stranger").unwrap();
        let env = net.seal_by(&stranger, &conv, Class::Data, 1, near);
        assert_eq!(node.handle(&inc(&conv, 1, "stranger", &env)), Handled::Retry, "{what}：不在册的签名者，等名册");
        if par2 {
            let unowned = format!("{}/n/node-zz/cmd", net.genesis().net_id());
            let env = net.seal_by(&net.dev, &unowned, Class::Data, 1, near);
            assert_eq!(node.handle(&inc(&unowned, 1, "mac", &env)), Handled::Retry, "{what}：没有归属的节点会话，只在本地等");
            let group = format!("{}/g/chat", net.genesis().net_id());
            let env = net.seal_by(&net.dev, &group, Class::Action, 1, near);
            assert_eq!(node.handle(&inc(&group, 1, "mac", &env)), Handled::Consumed, "{what}：may_author 没过，拒收");
            assert_eq!(node.stats().unwrap().rejected(RejectReason::Kind), 1, "{what}");
        }
        let bogus = Head { n: local as u32 + 16, h: [7; 32] };
        assert_eq!(shared.note_peer_head(&net.dev.fpr(), bogus).unwrap(), None, "{what}：离谱的不理");
        assert_eq!(node.handle(&inc(&conv, 2, "mac", &net.sealed(2, bogus))), Handled::Consumed, "{what}：离谱的拒收");
        assert_eq!(node.stats().unwrap().rejected(RejectReason::HeadBogus), 1, "{what}");
        assert_eq!(snap(&shared), (RosterState::CaughtUp, false, true), "{what}：都没记账");
        feed(&shared, &net.entries, local, local + 17);
        assert!(open(&shared) && shared.confirmed(), "{what}：名册长过这些位置，不冻结");
    }
}

// ═════════════ 报头者在核对之前被吊销 ═════════════

/// 报头者在核对之前被吊销，照样核对（埋假名册头）：phone-x 在册时经握手报 `n = L + 5`、哈希是编的；真名册第 L 条是恢复密钥
/// 吊销 phone-x，长到 L + 6 条。第 L + 5 条生效的那一刻冻结，证据里写着报头者此后在第 L 条被吊销。
///
/// 为什么不丢：吊销它的那一条落在第 n 条及以前，就在受审的这段历史里，不能拿受审的历史去否定它的证人（见下一个用例）。代价是
/// 被偷又被吊销的 device 埋下的假名册头会冻结一次，处置见 `docs/specs/e2e.md` §4.1「对端名册头检查点」。PAR1、PAR2。
#[test]
fn revoked_reporter_planted_fake_head_still_checked() {
    for par2 in [false, true] {
        let mut net = Net::with_format(par2);
        let local = net.entries.len();
        let rv = net.revoke_by_rk_on(&net.truth, net.x.fpr());
        net.push(rv);
        net.grow(5);
        let what = net.fmt();
        let shared = net.shared();
        connected(&shared, &net.entries[..local]);
        let planted = Head { n: local as u32 + 5, h: [7; 32] };
        assert_eq!(shared.note_peer_head(&net.x.fpr(), planted).unwrap(), Some(HeadStatus::Ahead), "{what}");
        feed(&shared, &net.entries, local, local + 5);
        assert!(shared.active_member_by_cid("phone-x").is_none(), "{what}：phone-x 已经被吊销");
        assert_ne!(shared.roster_state(), RosterState::Frozen, "{what}：还没长到报的位置");
        feed(&shared, &net.entries, local + 5, local + 6);
        assert_check_frozen(&shared, "phone-x", what);
        let why = shared.frozen().unwrap();
        assert!(why.contains(&format!("此后在第 {local} 条被吊销")), "{what}：{why}");
    }
}

/// 报头者在核对之前被吊销，照样核对（洗证据）：真名册第 L 条是 mac 加的节点，第 L + 1 条是恢复密钥吊销 node-a，mac 报了真名册
/// 第 L + 1 条的名册头。Hub 在第 L 条放一条落选的「恢复密钥吊销 mac」，第 L + 1 条放一条 phone-x 签的加节点：名册长到 L + 2 条
/// 时冻结（证据写着 mac 此后在第 L 条被吊销）。要是跳过被吊销的报头者，这里放行，node-a 仍在册。PAR1、PAR2。
#[test]
fn revoked_reporter_cannot_wash_evidence() {
    for par2 in [false, true] {
        let mut net = Net::with_format(par2);
        let local = net.entries.len();
        net.grow(1);
        let rv = net.revoke_by_rk_on(&net.truth, net.a.fpr());
        net.push(rv);
        let truth = net.truth.head().unwrap();
        let what = net.fmt();
        let mut r = net.prefix(local);
        let first = net.revoke_by_rk_on(&r, net.dev.fpr());
        r.apply(first.bytes()).unwrap();
        let second = net.add_on(&r, &net.x, Identity::generate("node-w").unwrap().member(Kind::Node));
        let sub = [net.entries[..local].to_vec(), vec![first, second]].concat();
        let shared = net.shared();
        connected(&shared, &net.entries[..local]);
        assert_eq!(shared.note_peer_head(&net.dev.fpr(), truth).unwrap(), Some(HeadStatus::Ahead), "{what}");
        feed(&shared, &sub, local, local + 2);
        assert_check_frozen(&shared, "mac", what);
        let why = shared.frozen().unwrap();
        assert!(why.contains(&format!("此后在第 {local} 条被吊销")), "{what}：{why}");
    }
}

// ═════════════ 带着落盘的高水位重启 ═════════════

/// 冻结以后带着落盘的高水位重启（新建共享名册、挂上冻结那一刻的高水位，相当于带着 `roster_high.json` 重启）。检查点只在
/// 内存里，重启就没了；三种情况的后果不同，这是「真分叉不要重启」的依据（`docs/specs/e2e.md` §4.1「对端名册头检查点」）：
/// - 埋的假名册头（布置同 `revoked_reporter_planted_fake_head_still_checked`，没换条目）：高水位停在真名册第 n − 1 条，重启
///   以后喂真名册，不冻结、追平——假名册头的处置能恢复；
/// - 在报头位置之前换（布置同 `substitute_before_reported_position_detected_at_n`）：高水位停在替换分支第 n − 1 条，重启以后喂
///   替换分支照常接受；改喂真名册，在高水位核对处冻结；
/// - 在报头位置换（布置同 `same_n_substitute_after_link_head_freezes`）：高水位停在两条分支共有的第 n − 1 条，重启以后两条分支
///   都接受——重启丢掉的就是唯一的证据。
///
/// PAR1、PAR2。
#[test]
fn restart_with_persisted_high_water_after_check_freeze() {
    for par2 in [false, true] {
        let fmt = if par2 { "PAR2" } else { "PAR1" };
        let restart = |net: &Net, hw: Head, entries: &[Entry]| {
            let s = net.shared();
            s.mount_high_water(hw).unwrap();
            up(&s, 1, entries.len() as i64);
            feed(&s, entries, 0, entries.len());
            s
        };

        // 埋的假名册头
        let mut net = Net::with_format(par2);
        let local = net.entries.len();
        let rv = net.revoke_by_rk_on(&net.truth, net.x.fpr());
        net.push(rv);
        net.grow(5);
        let shared = net.shared();
        connected(&shared, &net.entries[..local]);
        shared.note_peer_head(&net.x.fpr(), Head { n: local as u32 + 5, h: [7; 32] }).unwrap();
        feed(&shared, &net.entries, local, local + 6);
        assert_check_frozen(&shared, "phone-x", fmt);
        let hw = shared.high_water().unwrap();
        assert_eq!(hw, net.truth.head_at(local as u32 + 4).unwrap(), "{fmt} 埋假头");
        let s = restart(&net, hw, &net.entries);
        assert!(open(&s) && s.confirmed(), "{fmt} 埋假头：重启以后喂真名册，追平");

        // 在报头位置之前换
        let mut net = Net::with_format(par2);
        let local = net.entries.len();
        let rv = net.revoke_by_rk_on(&net.truth, net.x.fpr());
        net.push(rv);
        net.grow(2);
        let sub = net.branch(local, net.substitute(local, &net.dev), 2);
        let shared = net.shared();
        connected(&shared, &net.entries[..local]);
        shared.note_peer_head(&net.dev.fpr(), net.truth.head().unwrap()).unwrap();
        feed(&shared, &sub, local, local + 3);
        assert_check_frozen(&shared, "mac", fmt);
        let hw = shared.high_water().unwrap();
        assert_eq!(hw, head_on(&sub, local + 1), "{fmt} 之前换");
        let s = restart(&net, hw, &sub);
        assert!(open(&s) && s.confirmed(), "{fmt} 之前换：重启以后替换分支照常接受");
        let s = restart(&net, hw, &net.entries);
        assert_eq!(s.roster_state(), RosterState::Frozen, "{fmt} 之前换：重启以后真名册在高水位核对处冻结");
        assert!(!s.frozen().unwrap_or_default().contains("peer_check"), "{fmt}");

        // 在报头位置换
        let mut net = Net::with_format(par2);
        let local = net.entries.len();
        let rv = net.revoke_by_rk_on(&net.truth, net.x.fpr());
        net.push(rv);
        let sub = [net.entries[..local].to_vec(), vec![net.substitute(local, &net.dev)]].concat();
        let shared = net.shared();
        connected(&shared, &net.entries[..local]);
        shared.note_peer_head(&net.dev.fpr(), net.truth.head().unwrap()).unwrap();
        feed(&shared, &sub, local, local + 1);
        assert_check_frozen(&shared, "mac", fmt);
        let hw = shared.high_water().unwrap();
        assert_eq!(hw.n, local as u32 - 1, "{fmt} 同位置换：高水位停在两条分支共有的部分");
        for (entries, which) in [(&sub, "替换分支"), (&net.entries, "真名册")] {
            let s = restart(&net, hw, entries);
            assert!(open(&s) && s.confirmed(), "{fmt} 同位置换：重启以后{which}照常接受");
        }
    }
}

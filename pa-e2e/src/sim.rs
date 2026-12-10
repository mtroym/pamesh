//! 测试用的模拟 Hub 和客户端（不碰网络、单线程、确定性）。
//!
//! - Hub：每个会话一个按 seq 排好的消息列表，谁都能往任何会话发（模拟共用令牌、失守的 Hub）；
//! - 客户端：照客户端库该有的样子驱动 [`TestSession`]——每个订阅的会话按游标读，`Retry` 时游标不动、这一轮不再推这个会话；
//!   连上时给 welcome（名册会话的最后一条）；重放会话每次启动都从第 1 条读；
//! - 每一轮按 Hub v2.4 的顺序：`sys/` 会话排在前面，每个会话推一批。
//!
//! 「等到超时」在这里用「再推也没有进展」表示（[`Net::drive`] 返回时任务还没结束）。

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::testutil::TestSession;
use crate::*;

const BATCH: usize = 64;

/// Hub 上的一条消息。
#[derive(Clone, Debug)]
pub(crate) struct Stored {
    pub conv: String,
    pub seq: i64,
    pub cseq: i64,
    pub from: String,
    pub body: Vec<u8>,
}

impl Stored {
    pub(crate) fn incoming(&self) -> Incoming<'_> {
        Incoming { conv: &self.conv, seq: self.seq, cseq: self.cseq, from: &self.from, body: &self.body }
    }
}

#[derive(Default)]
pub(crate) struct Hub {
    convs: BTreeMap<String, Vec<Stored>>,
    cseq: HashMap<String, i64>,
}

impl Hub {
    pub(crate) fn publish(&mut self, from: &str, conv: &str, body: &[u8]) -> i64 {
        let cs = self.cseq.entry(from.to_owned()).or_default();
        *cs += 1;
        let v = self.convs.entry(conv.to_owned()).or_default();
        let seq = v.len() as i64 + 1;
        v.push(Stored { conv: conv.to_owned(), seq, cseq: *cs, from: from.to_owned(), body: body.to_vec() });
        seq
    }

    pub(crate) fn msgs(&self, conv: &str) -> &[Stored] {
        self.convs.get(conv).map_or(&[], |v| &v[..])
    }

    pub(crate) fn last(&self, conv: &str) -> Stored {
        self.msgs(conv).last().cloned().expect("会话里没有消息")
    }

    pub(crate) fn last_seq(&self, conv: &str) -> i64 {
        self.msgs(conv).len() as i64
    }

    /// 以 magic 开头的消息条数。
    pub(crate) fn count(&self, conv: &str, magic: &[u8]) -> usize {
        self.msgs(conv).iter().filter(|m| m.body.starts_with(magic)).count()
    }
}

/// 可调的时钟：每个成员一个偏移。
#[derive(Clone)]
pub(crate) struct TestClock {
    base: SystemTime,
    off_ms: Arc<AtomicI64>,
}

impl TestClock {
    pub(crate) fn new(base: SystemTime) -> TestClock {
        TestClock { base, off_ms: Arc::new(AtomicI64::new(0)) }
    }
    pub(crate) fn shift(&self, d: Duration) {
        self.off_ms.fetch_add(d.as_millis() as i64, Ordering::SeqCst);
    }
    pub(crate) fn back(&self, d: Duration) {
        self.off_ms.fetch_sub(d.as_millis() as i64, Ordering::SeqCst);
    }
    pub(crate) fn now(&self) -> SystemTime {
        let off = self.off_ms.load(Ordering::SeqCst);
        if off >= 0 { self.base + Duration::from_millis(off as u64) } else { self.base - Duration::from_millis((-off) as u64) }
    }
    pub(crate) fn now_ms(&self) -> i64 {
        self.now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64
    }
    pub(crate) fn clock(&self) -> Clock {
        let c = self.clone();
        Arc::new(move || c.now())
    }
}

pub(crate) fn clone_id(id: &Identity) -> Identity {
    let (seed, kex) = id.secret_bytes();
    Identity::from_secret(id.cid(), &seed, &kex).unwrap()
}

pub(crate) fn clone_rk(rk: &RecoveryKey) -> RecoveryKey {
    RecoveryKey::parse_text(&rk.to_text()).unwrap()
}

/// 一个成员的客户端。
pub(crate) struct Client {
    pub s: TestSession,
    pub cid: String,
    pub subs: BTreeSet<String>,
    cursors: HashMap<String, i64>,
    pub got: Vec<Message>,
    pub events: Arc<Mutex<Vec<Event>>>,
    pub retries: u64,
    pub clock: TestClock,
    pub store: MemStore,
    pub hw_store: MemHighWaterStore,
    /// 停掉的成员不推。
    pub stopped: bool,
}

pub(crate) struct Open {
    pub mode: Mode,
    pub roster_conv: String,
    pub subs: Vec<String>,
}

impl Open {
    pub(crate) fn member(subs: &[&str]) -> Open {
        Open { mode: Mode::Member, roster_conv: DEFAULT_ROSTER_CONV.to_owned(), subs: subs.iter().map(|s| s.to_string()).collect() }
    }
    pub(crate) fn join(code: PairCode, subs: &[&str]) -> Open {
        Open { mode: Mode::Join(code), ..Open::member(subs) }
    }
    pub(crate) fn bootstrap(rk: RecoveryKey, subs: &[&str]) -> Open {
        Open { mode: Mode::Bootstrap(rk), ..Open::member(subs) }
    }
    /// 换一个名册会话（模拟 Hub 给它看另一份名册）。
    pub(crate) fn conv(self, rc: &str) -> Open {
        Open { roster_conv: rc.to_owned(), ..self }
    }
}

impl Client {
    fn session(
        id: Identity,
        state: Option<Vec<u8>>,
        store: &MemStore,
        hw_store: &MemHighWaterStore,
        o: Open,
        clock: &TestClock,
        events: &Arc<Mutex<Vec<Event>>>,
    ) -> Result<TestSession, Error> {
        let ev = events.clone();
        let cfg = Config {
            roster_conv: o.roster_conv,
            mode: o.mode,
            clock: clock.clock(),
            events: Some(Box::new(move |e: &Event| ev.lock().unwrap().push(e.clone()))),
        };
        TestSession::open_with_hw(id, state.as_deref(), Box::new(store.clone()), Some(Box::new(hw_store.clone())), cfg)
    }

    pub(crate) fn open(hub: &Hub, id: Identity, state: Option<Vec<u8>>, o: Open, clock: TestClock) -> Result<Client, Error> {
        let store = MemStore::new();
        let hw_store = MemHighWaterStore::new();
        if let Some(st) = &state {
            let mut s = store.clone();
            s.save(st).unwrap();
        }
        let events = Arc::new(Mutex::new(Vec::new()));
        let subs: BTreeSet<String> = o.subs.iter().cloned().collect();
        let cid = id.cid().to_owned();
        let s = Self::session(id, state, &store, &hw_store, o, &clock, &events)?;
        let mut c =
            Client { s, cid, subs, cursors: HashMap::new(), got: Vec::new(), events, retries: 0, clock, store, hw_store, stopped: false };
        c.connect(hub);
        Ok(c)
    }

    /// 连上 Hub：重放会话从第 1 条读，给 welcome。
    fn connect(&mut self, hub: &Hub) {
        for c in self.s.replay_convs() {
            self.cursors.insert(c.clone(), 0);
            self.subs.insert(c);
        }
        let rc = self.s.roster_conv().to_owned();
        self.s.on_welcome(Some(hub.last_seq(&rc)));
    }

    /// 重启（同一份本地状态，业务会话的游标照旧）。
    pub(crate) fn reopen(&mut self, hub: &Hub, o: Open) -> Result<(), Error> {
        let id = clone_id(self.s.identity());
        for s in &o.subs {
            self.subs.insert(s.clone());
        }
        let st = self.store.get();
        let old_rc = self.s.roster_conv().to_owned();
        self.s = Self::session(id, st, &self.store, &self.hw_store, o, &self.clock, &self.events)?;
        if old_rc != self.s.roster_conv() {
            self.subs.remove(&old_rc);
        }
        self.stopped = false;
        self.connect(hub);
        Ok(())
    }

    pub(crate) fn subscribe_replay(&mut self, conv: &str) {
        self.subs.insert(conv.to_owned());
        self.cursors.insert(conv.to_owned(), 0);
    }

    /// 推一轮：sys/ 会话在前，每个会话推一批，`Retry` 就停在这个会话。返回是否有进展。
    pub(crate) fn pump(&mut self, hub: &Hub) -> bool {
        if self.stopped {
            return false;
        }
        let mut convs: Vec<String> = self.subs.iter().cloned().collect();
        convs.sort_by_key(|c| (!c.starts_with("sys/"), c.clone()));
        let mut progress = false;
        for conv in convs {
            let cur = self.cursors.get(&conv).copied().unwrap_or(0);
            for m in hub.msgs(&conv).iter().filter(|m| m.seq > cur).take(BATCH) {
                match self.s.handle(&m.incoming()) {
                    Handled::Consumed => {}
                    Handled::Deliver(msg) => self.got.push(msg),
                    Handled::Retry => {
                        self.retries += 1;
                        break;
                    }
                }
                self.cursors.insert(conv.clone(), m.seq);
                progress = true;
            }
        }
        progress
    }

    /// 交给应用的消息：`from:class:body`。
    pub(crate) fn bodies(&self) -> Vec<String> {
        self.got.iter().map(|m| format!("{}:{}:{}", m.from, m.class, String::from_utf8_lossy(&m.body))).collect()
    }

    pub(crate) fn logged(&self, name: &str) -> usize {
        self.events.lock().unwrap().iter().filter(|e| e.name() == name).count()
    }

    pub(crate) fn last_event(&self, name: &str) -> Option<Event> {
        self.events.lock().unwrap().iter().rev().find(|e| e.name() == name).cloned()
    }

    pub(crate) fn rejected(&self, why: RejectReason) -> u64 {
        self.s.stats().rejected(why)
    }

    pub(crate) fn id(&self) -> &Identity {
        self.s.identity()
    }

    pub(crate) fn head(&self) -> Head {
        self.s.roster().and_then(|r| r.head()).expect("有名册")
    }

    /// 本地状态里是否钉住了创世。
    pub(crate) fn pinned(&self) -> bool {
        self.store.get().is_some_and(|b| crate::store::State::from_bytes(&b).unwrap().genesis.is_some())
    }
}

/// 多步流程（在 [`Net::drive`] 里一起推进）。
pub(crate) enum JobKind {
    Join,
    Accept(AcceptTask),
    Bootstrap,
}

pub(crate) enum Out {
    Joined(Joined),
    Rec(Rec),
}

impl Out {
    pub(crate) fn rec(self) -> Rec {
        match self {
            Out::Rec(r) => r,
            Out::Joined(j) => panic!("不是 Rec：{j:?}"),
        }
    }
    pub(crate) fn joined(self) -> Joined {
        match self {
            Out::Joined(j) => j,
            Out::Rec(r) => panic!("不是 Joined：{r:?}"),
        }
    }
}

pub(crate) struct Job {
    pub who: String,
    pub kind: JobKind,
    /// `None` = 推不动了还没结束（相当于等待超时）。
    pub out: Option<Result<Out, Error>>,
}

impl Job {
    pub(crate) fn join(who: &str) -> Job {
        Job { who: who.into(), kind: JobKind::Join, out: None }
    }
    pub(crate) fn accept(who: &str, t: AcceptTask) -> Job {
        Job { who: who.into(), kind: JobKind::Accept(t), out: None }
    }
    pub(crate) fn bootstrap(who: &str) -> Job {
        Job { who: who.into(), kind: JobKind::Bootstrap, out: None }
    }
    pub(crate) fn ok(self) -> Out {
        match self.out {
            Some(Ok(o)) => o,
            Some(Err(e)) => panic!("{} 失败：{e}", self.who),
            None => panic!("{} 卡住了", self.who),
        }
    }
    pub(crate) fn err(self) -> Option<Error> {
        match self.out {
            Some(Err(e)) => Some(e),
            Some(Ok(_)) => panic!("{} 不该成功", self.who),
            None => None,
        }
    }
}

fn map_step<T, U>(s: Step<T>, f: impl FnOnce(T) -> U) -> Step<U> {
    match s {
        Step::Publish { conv, body } => Step::Publish { conv, body },
        Step::SubscribeReplay { conv } => Step::SubscribeReplay { conv },
        Step::Wait => Step::Wait,
        Step::Done(x) => Step::Done(f(x)),
    }
}

pub(crate) struct Net {
    pub hub: Hub,
    pub cs: BTreeMap<String, Client>,
    pub base: SystemTime,
}

impl Net {
    pub(crate) fn new() -> Net {
        Net { hub: Hub::default(), cs: BTreeMap::new(), base: SystemTime::now() }
    }

    pub(crate) fn clock(&self) -> TestClock {
        TestClock::new(self.base)
    }

    pub(crate) fn now_ms(&self) -> i64 {
        self.clock().now_ms()
    }

    pub(crate) fn c(&mut self, name: &str) -> &mut Client {
        self.cs.get_mut(name).unwrap_or_else(|| panic!("没有成员 {name}"))
    }

    pub(crate) fn open(&mut self, name: &str, id: Identity, state: Option<Vec<u8>>, o: Open) -> Result<(), Error> {
        let c = Client::open(&self.hub, id, state, o, self.clock())?;
        self.cs.insert(name.to_owned(), c);
        Ok(())
    }

    pub(crate) fn reopen(&mut self, name: &str, o: Open) -> Result<(), Error> {
        let Net { hub, cs, .. } = self;
        cs.get_mut(name).unwrap().reopen(hub, o)
    }

    /// 所有成员推一轮。
    pub(crate) fn round(&mut self) -> bool {
        let Net { hub, cs, .. } = self;
        let mut p = false;
        for c in cs.values_mut() {
            p |= c.pump(hub);
        }
        p
    }

    /// 推到没有进展为止。
    pub(crate) fn settle(&mut self) {
        for _ in 0..100_000 {
            if !self.round() {
                return;
            }
        }
        panic!("推了十万轮还没停下");
    }

    pub(crate) fn publish(&mut self, from: &str, conv: &str, body: &[u8]) -> i64 {
        self.hub.publish(from, conv, body)
    }

    /// 由 name 封装、发出。
    pub(crate) fn send(&mut self, name: &str, conv: &str, class: Class, body: &str) -> Result<(), Error> {
        let Net { hub, cs, .. } = self;
        let c = cs.get_mut(name).unwrap();
        let b = c.s.seal(conv, class, body.as_bytes())?;
        hub.publish(&c.cid, conv, &b);
        Ok(())
    }

    /// 生成名册条目、发到名册会话、推到没有进展，返回它的状态。
    pub(crate) fn append(
        &mut self,
        name: &str,
        f: impl FnOnce(&mut TestSession) -> Result<Proposal, Error>,
    ) -> Result<ProposalStatus, Error> {
        let (cid, rc, p) = {
            let c = self.c(name);
            let p = f(&mut c.s)?;
            (c.cid.clone(), c.s.roster_conv().to_owned(), p)
        };
        self.hub.publish(&cid, &rc, p.body());
        self.settle();
        let c = self.c(name);
        let st = c.s.proposal_status(&p.hash());
        c.s.proposal_forget(&p.hash());
        Ok(st)
    }

    pub(crate) fn append_ok(&mut self, name: &str, f: impl FnOnce(&mut TestSession) -> Result<Proposal, Error>) -> u32 {
        match self.append(name, f) {
            Ok(ProposalStatus::Applied { pos }) => pos,
            other => panic!("{name} 追加名册条目没生效：{other:?}"),
        }
    }

    /// 一起推进几个多步流程，直到都结束或者推不动。
    pub(crate) fn drive(&mut self, jobs: &mut [Job]) {
        loop {
            let mut progress = false;
            for j in jobs.iter_mut().filter(|j| j.out.is_none()) {
                loop {
                    let Net { hub, cs, .. } = &mut *self;
                    let c = cs.get_mut(&j.who).unwrap();
                    let step = match j.kind {
                        JobKind::Join => c.s.join_poll().map(|s| map_step(s, Out::Joined)),
                        JobKind::Accept(t) => c.s.accept_poll(t).map(|s| map_step(s, Out::Rec)),
                        JobKind::Bootstrap => c.s.bootstrap_poll().map(|s| map_step(s, Out::Rec)),
                    };
                    match step {
                        Err(e) => j.out = Some(Err(e)),
                        Ok(Step::Done(x)) => j.out = Some(Ok(x)),
                        Ok(Step::Publish { conv, body }) => {
                            hub.publish(&c.cid, &conv, &body);
                            progress = true;
                            continue;
                        }
                        Ok(Step::SubscribeReplay { conv }) => {
                            c.subscribe_replay(&conv);
                            progress = true;
                            continue;
                        }
                        Ok(Step::Wait) => break,
                    }
                    progress = true;
                    break;
                }
            }
            if jobs.iter().all(|j| j.out.is_some()) {
                return;
            }
            if self.round() {
                progress = true;
            }
            if !progress {
                return;
            }
        }
    }

    pub(crate) fn run(&mut self, job: Job) -> Job {
        let mut jobs = [job];
        self.drive(&mut jobs);
        let [j] = jobs;
        j
    }
}

pub(crate) const MAC_SUBS: &[&str] = &["n/vps/chat", "d/notes"];

/// mac 初始化名册（init），vps 作为 node 配对加入。
pub(crate) fn setup() -> (Net, RecoveryKey) {
    let mut net = Net::new();
    let rk = setup_first(&mut net, "mac", MAC_SUBS);
    let _ = pair_new(&mut net, "mac", "vps", Kind::Node, &["n/vps/chat"]);
    (net, rk)
}

/// 第一台 device：生成身份、恢复密钥、创世，Hub 上名册会话为空时发创世。
pub(crate) fn setup_first(net: &mut Net, cid: &str, subs: &[&str]) -> RecoveryKey {
    let id = Identity::generate(cid).unwrap();
    let rk = RecoveryKey::generate();
    let g = Entry::genesis(&id, &rk, net.now_ms());
    net.open(cid, id, Some(new_state(cid, Some(&g))), Open::member(subs)).unwrap();
    assert_eq!(net.c(cid).s.hub_roster_len(), Some(0), "空 Hub");
    net.publish(cid, DEFAULT_ROSTER_CONV, g.bytes());
    net.settle();
    assert!(net.c(cid).s.genesis_applied());
    rk
}

/// 新成员 cid（新身份）用配对码由 by 以 kind 加进来。
pub(crate) fn pair_new(net: &mut Net, by: &str, cid: &str, kind: Kind, subs: &[&str]) -> PairCode {
    let id = Identity::generate(cid).unwrap();
    let code = PairCode::new(&id, kind, DEFAULT_CODE_TTL, net.now_ms()).unwrap();
    net.open(cid, id, None, Open::join(code.clone(), subs)).unwrap();
    let parsed = PairCode::parse(&code.to_text(), net.now_ms()).unwrap();
    let t = net.c(by).s.accept_start(&parsed, kind, AcceptBy::Me, false).unwrap();
    let mut jobs = [Job::join(cid), Job::accept(by, t)];
    net.drive(&mut jobs);
    let [j, a] = jobs;
    let joined = j.ok().joined();
    let rec = a.ok().rec();
    let by_cid = net.c(by).cid.clone();
    assert_eq!(joined.kind, kind);
    assert!(matches!(&joined.by, JoinedBy::Member { cid: c, .. } if *c == by_cid), "{:?}", joined.by);
    assert_eq!(rec.member.cid, cid);
    assert!(net.c(cid).pinned());
    net.settle();
    code
}

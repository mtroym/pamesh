//! 诊断探针专用的薄适配层：把 `pa-e2e`（[`SharedRoster`] / [`MemberSession`]）与 `pa-client`（[`Client`]）
//! 接到 `pa-link` 的 [`Roster`]、[`LocalIdentity`] 与 [`Signaling`] trait。
//!
//! - 启用 `#![forbid(unsafe_code)]`，严禁任何 `.into_inner()`；名册锁中毒时 fail-closed 上报 [`RosterState::Frozen`]。
//! - 只保留 `linkprobe` 单 Hub 探针所需能力，不承载生产多 Hub 调度逻辑。

#![forbid(unsafe_code)]

use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use pa_client::mailbox::{Client, ClientEvent, Inbox, LinkError, Sig};
use pa_client::proto::relay::Pairing;
use pa_client::relay::{Paired, PairedReceiver, PairedSender, RelayError as CRelayError, Waiting};
use pa_e2e::{HeadStatus, Incoming, MemberSession, SharedRoster};
use pa_link::traits::{
    Caps, Epoch, HubMeta, LocalIdentity, Online, RelayCloser, RelayConn, RelayError, RelayRecv, RelayRole, RelaySink, RelayStream, Roster,
    SigError, SigIn, Signaling,
};
use pa_link::types::{Fpr, Kind, LinkPeer, RosterHead, RosterState};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

const TICK: Duration = Duration::from_secs(1);
const SIG_QUEUE: usize = 64;
const STALL: Duration = Duration::from_secs(5);
const STALL_POLL: Duration = Duration::from_millis(250);
const REFRESH_ASK: Duration = Duration::from_millis(2500);
const REFRESH_RECONNECT: Duration = Duration::from_secs(7);
const CLOSE_WRITE: Duration = Duration::from_secs(2);

fn to_peer(r: &pa_e2e::Rec) -> LinkPeer {
    LinkPeer { cid: r.member.cid.clone(), fpr: r.fpr, kind: r.member.kind, kex_pub: r.member.kex_pub }
}

struct Track {
    seen: u64,
    last: Option<RosterState>,
}

/// 基于 [`SharedRoster`] 的 `pa-link` [`Roster`] 薄适配器。
pub struct ProbeRoster {
    genesis: [u8; 32],
    rconv: String,
    shared: Arc<SharedRoster>,
    track: Mutex<Track>,
    tx: watch::Sender<u64>,
    pumps: AtomicUsize,
    pumped: AtomicBool,
    poison_notified: AtomicBool,
}

impl ProbeRoster {
    /// 包装已钉住创世的 [`SharedRoster`]；须在 tokio runtime 中调用。
    pub fn from_shared(shared: Arc<SharedRoster>) -> Result<Arc<ProbeRoster>, String> {
        if shared.is_poisoned() {
            return Err("SharedRoster 锁已中毒（fail-closed）".into());
        }
        let genesis = shared.genesis().0;
        let rconv = shared.roster_conv().to_owned();
        let seen = shared.changes();
        let (tx, _) = watch::channel(0);
        let r = Arc::new(ProbeRoster {
            genesis,
            rconv,
            shared,
            track: Mutex::new(Track { seen, last: None }),
            tx,
            pumps: AtomicUsize::new(0),
            pumped: AtomicBool::new(false),
            poison_notified: AtomicBool::new(false),
        });
        tokio::spawn(tick(Arc::downgrade(&r)));
        Ok(r)
    }

    pub fn replay_convs(&self) -> Vec<String> {
        vec![self.rconv.clone()]
    }

    fn notify_poisoned(&self) {
        if !self.poison_notified.swap(true, Ordering::SeqCst) {
            tracing::error!("linkprobe: roster lock poisoned (fail-closed), reporting frozen");
            self.tx.send_modify(|v| *v = v.wrapping_add(1));
        }
    }

    fn pump_stopped(&self) -> bool {
        self.pumped.load(Ordering::SeqCst) && self.pumps.load(Ordering::SeqCst) == 0
    }

    fn apply_pump_state(&self, st: RosterState) -> RosterState {
        match st {
            RosterState::CaughtUp if self.pump_stopped() => RosterState::Behind,
            other => other,
        }
    }

    fn publish_locked(&self, tr: &mut Track) {
        let st = self.apply_pump_state(self.shared.roster_state());
        let ch = self.shared.changes();
        if ch != tr.seen || tr.last != Some(st) {
            tr.seen = ch;
            tr.last = Some(st);
            self.tx.send_modify(|v| *v = v.wrapping_add(1));
        }
    }

    fn publish(&self) {
        if self.shared.is_poisoned() {
            self.notify_poisoned();
            return;
        }
        match self.track.lock() {
            Ok(mut tr) => self.publish_locked(&mut tr),
            Err(_) => self.notify_poisoned(),
        }
    }

    fn publish_try(&self) {
        if self.shared.is_poisoned() {
            self.notify_poisoned();
        } else if let Ok(mut tr) = self.track.try_lock() {
            self.publish_locked(&mut tr);
        } else if self.track.is_poisoned() {
            self.notify_poisoned();
        }
    }

    fn apply_res(&self, res: Result<(), pa_e2e::Error>) {
        if res.is_err() {
            self.notify_poisoned();
        } else {
            self.publish();
        }
    }

    fn note_head(&self, from: &Fpr, head: RosterHead) {
        let who = self.shared.active_member_by_fpr(from).map(|r| (r.member.cid, r.member.kind));
        match self.shared.note_peer_head(from, pa_e2e::Head { n: head.n, h: head.acc }) {
            Ok(res) => {
                let (cid, device) = match who.as_ref() {
                    Some((c, k)) => (c.as_str(), *k == pa_e2e::Kind::Device),
                    None => ("?", false),
                };
                match res {
                    Some(HeadStatus::Forked) if device => {
                        tracing::error!(from = %cid, n = head.n, "linkprobe: device reported roster fork, frozen");
                    }
                    Some(HeadStatus::Forked) => {
                        tracing::warn!(from = %cid, n = head.n, "linkprobe: non-device reported roster fork");
                    }
                    Some(HeadStatus::Ahead) if device => {
                        tracing::info!(from = %cid, n = head.n, "linkprobe: device reported newer roster head");
                    }
                    Some(_) => {}
                    None => tracing::warn!(from = %cid, n = head.n, "linkprobe: peer roster head ignored"),
                }
                self.publish();
            }
            Err(_) => self.notify_poisoned(),
        }
    }

    /// 把单连接信箱的事件与名册消息持续泵进 [`SharedRoster`]。
    pub fn pump(self: Arc<Self>, mut inbox: Inbox, mut events: mpsc::Receiver<ClientEvent>) -> impl Future<Output = ()> + Send + 'static {
        let alive = PumpAlive::new(self);
        async move {
            let r = &alive.0;
            let (mut inbox_open, mut events_open) = (true, true);
            while inbox_open || events_open {
                tokio::select! {
                    d = inbox.recv(), if inbox_open => match d {
                        Some(d) => {
                            if d.msg.conv != r.rconv {
                                d.ack();
                                continue;
                            }
                            let inc = Incoming {
                                conv: &d.msg.conv,
                                seq: d.msg.seq,
                                cseq: d.msg.cseq,
                                from: &d.msg.from,
                                body: &d.msg.body,
                            };
                            match r.shared.handle_roster(&inc) {
                                Ok(_) => {
                                    r.publish();
                                    d.ack();
                                }
                                Err(_) => {
                                    r.notify_poisoned();
                                    d.retry();
                                }
                            }
                        }
                        None => inbox_open = false,
                    },
                    // 连接事件按会话号走所有宿主共用的适配层，这里不判断 welcome、`Up`、`Down` 的先后
                    e = events.recv(), if events_open => match e {
                        Some(ev) => {
                            if let Some(le) = pa_gate::hub_link_event(&ev) {
                                r.apply_res(r.shared.on_hub_event(&le));
                            }
                        }
                        None => events_open = false,
                    },
                }
            }
        }
    }
}

struct PumpAlive(Arc<ProbeRoster>);

impl PumpAlive {
    fn new(r: Arc<ProbeRoster>) -> PumpAlive {
        r.pumps.fetch_add(1, Ordering::SeqCst);
        r.pumped.store(true, Ordering::SeqCst);
        let a = PumpAlive(r);
        a.0.publish_try();
        a
    }
}

impl Drop for PumpAlive {
    fn drop(&mut self) {
        if self.0.pumps.fetch_sub(1, Ordering::SeqCst) == 1 {
            tracing::warn!("linkprobe: roster pump stopped, reporting roster behind");
        }
        self.0.publish_try();
    }
}

async fn tick(r: Weak<ProbeRoster>) {
    loop {
        tokio::time::sleep(TICK).await;
        let Some(r) = r.upgrade() else { return };
        r.publish();
    }
}

impl Roster for ProbeRoster {
    fn genesis(&self) -> [u8; 32] {
        self.genesis
    }

    fn head(&self) -> RosterHead {
        match self.shared.head() {
            Some(h) => RosterHead { n: h.n, acc: h.h },
            None => RosterHead { n: 0, acc: self.genesis },
        }
    }

    fn acc_at(&self, n: u32) -> Option<[u8; 32]> {
        self.shared
            .with_roster(|r| if let Some(h) = r.head_at(n) { Some(h.h) } else { (n == 0 && r.head().is_none()).then_some(self.genesis) })
            .ok()
            .flatten()
    }

    fn state(&self) -> RosterState {
        if self.shared.is_poisoned() {
            self.notify_poisoned();
            RosterState::Frozen
        } else {
            self.apply_pump_state(self.shared.roster_state())
        }
    }

    /// 共享名册「真正确认过追平」：断开 home 以后状态还是 `CaughtUp`，这里当场是 `false`，Link 的 `resume` 10 分钟
    /// 计时从这时开始。收件泵停了的时候 `state()` 已经不是 `CaughtUp`。
    fn confirmed(&self) -> bool {
        self.state() == RosterState::CaughtUp && self.shared.confirmed()
    }

    /// 只拦 Link 握手：等满放弃了对端声称的名册头、条目还没到，或者影子重放还没追上本端。
    fn handshake_hold(&self) -> bool {
        self.shared.handshake_hold()
    }

    fn member(&self, cid: &str) -> Option<LinkPeer> {
        self.shared.active_member_by_cid(cid).as_ref().map(to_peer)
    }

    fn member_by_fpr(&self, fpr: &Fpr) -> Option<LinkPeer> {
        self.shared.active_member_by_fpr(fpr).as_ref().map(to_peer)
    }

    fn kex_clash(&self, kex_pub: &[u8; 32]) -> bool {
        self.shared.with_roster(|r| r.active().filter(|x| x.member.kex_pub == *kex_pub).count() >= 2).unwrap_or(true)
    }

    fn note_newer_head(&self, from: &Fpr, head: RosterHead) {
        self.note_head(from, head);
    }

    fn note_fork(&self, from: &Fpr, head: RosterHead) {
        self.note_head(from, head);
    }

    fn changes(&self) -> watch::Receiver<u64> {
        self.tx.subscribe()
    }
}

/// 本机测试成员到 `pa-link` [`LocalIdentity`] 的薄适配（私钥 drop 时清零）。
pub struct ProbeIdentity {
    cid: String,
    kind: Kind,
    kex: Zeroizing<[u8; 32]>,
}

impl ProbeIdentity {
    pub fn from_member(member: &MemberSession) -> Result<Arc<ProbeIdentity>, String> {
        if member.is_poisoned() {
            return Err("MemberSession 或 SharedRoster 锁已中毒（fail-closed）".into());
        }
        let id = member.identity();
        let rec =
            member.shared_roster().active_member_by_fpr(&id.fpr()).ok_or_else(|| format!("{} 不在名册里（或者已经吊销）", id.cid()))?;
        let (_sig, kex) = id.secret_bytes();
        Ok(Arc::new(ProbeIdentity { cid: id.cid().to_owned(), kind: rec.member.kind, kex }))
    }
}

impl LocalIdentity for ProbeIdentity {
    fn cid(&self) -> &str {
        &self.cid
    }

    fn kind(&self) -> Kind {
        self.kind
    }

    fn kex_secret(&self) -> Zeroizing<[u8; 32]> {
        self.kex.clone()
    }
}

#[derive(Default)]
struct EpochState {
    conn: AtomicU64,
    checked: AtomicU64,
    refreshing: AtomicBool,
}

impl EpochState {
    fn conn(&self, client: &Client) -> u64 {
        match client.current() {
            Some(c) => self.conn.fetch_max(c.session, Ordering::SeqCst).max(c.session),
            None => self.conn.load(Ordering::SeqCst),
        }
    }
}

/// 基于 `pa-client` [`Client`] 的 `pa-link` [`Signaling`] 薄适配器。
pub struct ProbeSignaling {
    client: Client,
    signals: Mutex<Option<mpsc::Receiver<Sig>>>,
    target: Arc<Mutex<Vec<mpsc::Sender<SigIn>>>>,
    st: Arc<EpochState>,
    meta: HubMeta,
}

impl ProbeSignaling {
    pub fn new(client: Client, signals: mpsc::Receiver<Sig>) -> Arc<ProbeSignaling> {
        Self::with_meta(client, signals, HubMeta::default())
    }

    pub fn with_meta(client: Client, signals: mpsc::Receiver<Sig>, meta: HubMeta) -> Arc<ProbeSignaling> {
        let st = Arc::new(EpochState::default());
        st.conn(&client);
        Arc::new(ProbeSignaling { client, signals: Mutex::new(Some(signals)), target: Arc::default(), st, meta })
    }
}

fn caps_of(caps: &[String]) -> Caps {
    let has = |c: &str| caps.iter().any(|x| x == c);
    Caps { sig: has(pa_client::proto::CAP_SIG), relay: has(pa_client::proto::CAP_RELAY) }
}

fn sig_err(e: LinkError) -> SigError {
    match e {
        LinkError::Rate => SigError::Rate,
        LinkError::Bad(_) => SigError::Bad,
        LinkError::Rejected(w) => match w.as_str() {
            "self" => SigError::SelfTarget,
            "rate" => SigError::Rate,
            _ => SigError::Bad,
        },
        e @ (LinkError::NotConnected | LinkError::NoCap | LinkError::Busy | LinkError::Timeout | LinkError::Closed) => {
            SigError::Unavailable(e.to_string())
        }
    }
}

#[async_trait]
impl Signaling for ProbeSignaling {
    fn caps(&self) -> Caps {
        self.client.current().map(|c| caps_of(&c.caps)).unwrap_or_default()
    }

    async fn sig(&self, to: &str, body: Bytes) -> Result<u32, SigError> {
        if to == self.client.cid() {
            return Err(SigError::SelfTarget);
        }
        let send = self.client.signal(to, body.to_vec());
        tokio::pin!(send);
        let mut seen = self.client.received();
        let mut quiet = Instant::now();
        let mut tick = tokio::time::interval(STALL_POLL);
        loop {
            tokio::select! {
                r = &mut send => {
                    let n = r.map_err(sig_err)?;
                    return Ok(u32::try_from(n.max(0)).unwrap_or(u32::MAX));
                }
                _ = tick.tick() => {
                    let now = self.client.received();
                    if now != seen {
                        seen = now;
                        quiet = Instant::now();
                    } else if quiet.elapsed() >= STALL {
                        return Err(SigError::Stalled);
                    }
                }
            }
        }
    }

    fn incoming(&self) -> mpsc::Receiver<SigIn> {
        let (tx, out) = mpsc::channel(SIG_QUEUE);
        let Ok(mut target) = self.target.lock() else {
            return out;
        };
        target.retain(|t| !t.is_closed());
        if !target.is_empty() {
            tracing::warn!(cid = %self.client.cid(), "linkprobe: incoming called while another LinkNode holds signals");
        }
        target.push(tx);
        drop(target);
        if let Ok(mut slot) = self.signals.lock()
            && let Some(rx) = slot.take()
        {
            tokio::spawn(forward(rx, Arc::downgrade(&self.target), self.meta.hub_id.clone()));
        }
        out
    }

    async fn who(&self) -> Result<Online, SigError> {
        let m = self.client.who().await.map_err(sig_err)?;
        Ok(Online(m.into_iter().map(|(cid, p)| (cid, p.kind, u64::try_from(p.since).unwrap_or(0))).collect()))
    }

    async fn relay(&self, rid: [u8; 16], role: RelayRole) -> Result<Box<dyn RelayConn>, RelayError> {
        let pairing = match role {
            RelayRole::Initiator { jh } => Pairing::Initiator { jh },
            RelayRole::Responder { j } => Pairing::Responder { j },
        };
        let w = self.client.relay_with(rid, pairing).await.map_err(map_relay_err)?;
        Ok(Box::new(ProbeRelayConn::new(w)))
    }

    fn epoch(&self) -> Epoch {
        Epoch { conn: self.st.conn(&self.client), checked: self.st.checked.load(Ordering::SeqCst) }
    }

    fn hub_meta(&self) -> HubMeta {
        self.meta.clone()
    }

    fn refresh(&self) {
        if self.st.refreshing.swap(true, Ordering::SeqCst) {
            return;
        }
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            self.st.refreshing.store(false, Ordering::SeqCst);
            return;
        };
        let (client, st) = (self.client.clone(), self.st.clone());
        rt.spawn(async move {
            if refresh_once(&client, &st).await {
                st.checked.fetch_add(1, Ordering::SeqCst);
            }
            st.refreshing.store(false, Ordering::SeqCst);
        });
    }
}

async fn forward(mut rx: mpsc::Receiver<Sig>, target: Weak<Mutex<Vec<mpsc::Sender<SigIn>>>>, hub: String) {
    while let Some(s) = rx.recv().await {
        let Some(target) = target.upgrade() else { return };
        let tx = {
            let Ok(mut t) = target.lock() else { return };
            t.retain(|t| !t.is_closed());
            t.first().cloned()
        };
        drop(target);
        let Some(tx) = tx else { continue };
        let m = SigIn { hub: hub.clone(), from: s.from, to: s.to, ts: u64::try_from(s.ts).unwrap_or(0), body: Bytes::from(s.body) };
        let _ = tx.send(m).await;
    }
}

async fn refresh_once(client: &Client, st: &EpochState) -> bool {
    let before = client.current().map(|c| c.session);
    if before.is_some() {
        match tokio::time::timeout(REFRESH_ASK, client.who()).await {
            Ok(Ok(_) | Err(LinkError::NoCap)) => return true,
            _ => client.reconnect(),
        }
    } else {
        client.kick();
    }
    let deadline = Instant::now() + REFRESH_RECONNECT;
    while Instant::now() < deadline {
        if let Some(c) = client.current()
            && Some(c.session) != before
        {
            st.conn(client);
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

fn map_relay_err(e: CRelayError) -> RelayError {
    match e {
        CRelayError::Dial(pa_client::DialError::Http { status, .. }) => RelayError::Http(status),
        CRelayError::Closed { code, .. } => RelayError::Closed(Some(code)),
        CRelayError::Disconnected(_) => RelayError::Closed(None),
        e @ (CRelayError::NotConnected
        | CRelayError::NoCap
        | CRelayError::BadPath(_)
        | CRelayError::Dial(_)
        | CRelayError::TooBig(_)
        | CRelayError::Protocol(_)) => RelayError::Unavailable(e.to_string()),
    }
}

struct ProbeRelayConn {
    waiting: Option<Waiting>,
    paired: Option<Paired>,
    local: Option<std::net::SocketAddr>,
}

impl ProbeRelayConn {
    fn new(w: Waiting) -> ProbeRelayConn {
        let local = w.local_addr();
        ProbeRelayConn { waiting: Some(w), paired: None, local }
    }
}

#[async_trait]
impl RelayConn for ProbeRelayConn {
    async fn paired(&mut self) -> Result<(), RelayError> {
        if self.paired.is_some() {
            return Ok(());
        }
        let w = self.waiting.take().ok_or(RelayError::Closed(None))?;
        self.paired = Some(w.paired().await.map_err(map_relay_err)?);
        Ok(())
    }

    fn local_addr(&self) -> Option<std::net::SocketAddr> {
        self.local
    }

    fn split(self: Box<Self>) -> (Box<dyn RelaySink>, Box<dyn RelayStream>, Arc<dyn RelayCloser>) {
        let stop = CancellationToken::new();
        let (tx, rx) = match self.paired {
            Some(p) => {
                let (tx, rx) = p.split();
                (Some(tx), Some(rx))
            }
            None => {
                stop.cancel();
                (None, None)
            }
        };
        let sh = Arc::new(RelayShared { stop, tx: tokio::sync::Mutex::new(tx) });
        (
            Box::new(ProbeRelaySink { sh: sh.clone() }),
            Box::new(ProbeRelayStream { sh: sh.clone(), rx }),
            Arc::new(ProbeRelayCloser { sh, closing: AtomicBool::new(false) }),
        )
    }
}

struct RelayShared {
    stop: CancellationToken,
    tx: tokio::sync::Mutex<Option<PairedSender>>,
}

struct ProbeRelaySink {
    sh: Arc<RelayShared>,
}

#[async_trait]
impl RelaySink for ProbeRelaySink {
    async fn send(&mut self, msg: Bytes) -> Result<(), RelayError> {
        let stop = self.sh.stop.clone();
        tokio::select! {
            biased;
            _ = stop.cancelled() => Err(RelayError::Closed(None)),
            r = async {
                let mut g = self.sh.tx.lock().await;
                match g.as_mut() {
                    Some(tx) => tx.send(msg.to_vec()).await.map_err(map_relay_err),
                    None => Err(RelayError::Closed(None)),
                }
            } => r,
        }
    }
}

struct ProbeRelayStream {
    sh: Arc<RelayShared>,
    rx: Option<PairedReceiver>,
}

#[async_trait]
impl RelayStream for ProbeRelayStream {
    async fn recv(&mut self) -> RelayRecv {
        let Some(rx) = self.rx.as_mut() else { return RelayRecv::Closed(None) };
        let stop = self.sh.stop.clone();
        tokio::select! {
            biased;
            _ = stop.cancelled() => RelayRecv::Closed(None),
            r = rx.recv() => match r {
                Ok(b) => RelayRecv::Binary(Bytes::from(b)),
                Err(CRelayError::Closed { code, .. }) => RelayRecv::Closed(Some(code)),
                Err(CRelayError::Protocol(_)) => RelayRecv::Text,
                Err(_) => RelayRecv::Closed(None),
            },
        }
    }
}

struct ProbeRelayCloser {
    sh: Arc<RelayShared>,
    closing: AtomicBool,
}

impl RelayCloser for ProbeRelayCloser {
    fn close(&self, code: u16) {
        if self.closing.swap(true, Ordering::SeqCst) {
            return;
        }
        if code != pa_link::transport::relay::CLOSE_NORMAL {
            tracing::debug!(code, "linkprobe: relay close code other than 1000 is sent as 1000");
        }
        self.sh.stop.cancel();
        let sh = self.sh.clone();
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let tx = tokio::time::timeout(CLOSE_WRITE, sh.tx.lock()).await.ok().and_then(|mut g| g.take());
                if let Some(tx) = tx {
                    let _ = tokio::time::timeout(CLOSE_WRITE, tx.close()).await;
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    //! 探针把共享名册的「真正确认过追平」交给 Link（断开 home 的那一刻就没确认，`resume` 的 10 分钟计时从这时
    //! 起算），不用 trait 默认的 `state() == CaughtUp`。

    #![allow(clippy::unwrap_used)]

    use super::*;
    use pa_e2e::{Entry, Identity, NetGenesis, RecoveryKey, SharedRosterConfig};
    use std::time::{SystemTime, UNIX_EPOCH};

    #[tokio::test]
    async fn confirmed_follows_shared_roster() {
        let dev = Identity::generate("dev").unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64;
        let g = Entry::genesis(&dev, &RecoveryKey::generate(), now);
        let shared = Arc::new(SharedRoster::new(NetGenesis(g.hash()), SharedRosterConfig::default()).unwrap());
        let conv = shared.roster_conv().to_owned();
        shared.handle_roster(&Incoming { conv: &conv, seq: 1, cseq: 1, from: "dev", body: g.bytes() }).unwrap();
        shared.on_welcome(Some(1)).unwrap();
        let r = ProbeRoster::from_shared(shared.clone()).unwrap();
        assert_eq!(r.state(), RosterState::CaughtUp);
        assert!(r.confirmed());
        shared.on_home_disconnected().unwrap();
        assert_eq!(r.state(), RosterState::CaughtUp, "断开后的前 T 里状态仍是追平");
        assert!(!r.confirmed(), "断开了还报确认");
        shared.on_welcome(Some(1)).unwrap();
        assert!(r.confirmed(), "重连读到 welcome 报的名册头，再确认");
    }

    /// 探针把共享名册的「只拦握手」交给 Link（`Roster::handshake_hold`，trait 里没有默认实现，这里写成别的就是没转交）：device
    /// 报的名册头等满 `ROSTER_WAIT` 放弃以后 `state()` 回到追平、握手仍拦，条目到了才解除。
    #[tokio::test]
    async fn handshake_hold_follows_shared_roster() {
        let dev = Identity::generate("dev").unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64;
        let g = Entry::genesis(&dev, &RecoveryKey::generate(), now);
        let mut wire = pa_e2e::Roster::new(g.hash());
        wire.apply(g.bytes()).unwrap();
        let e1 = wire.new_add(&dev, Identity::generate("node").unwrap().member(pa_e2e::Kind::Node), now + 1).unwrap();
        wire.apply(e1.bytes()).unwrap();
        let skew = Arc::new(AtomicU64::new(0));
        let sk = skew.clone();
        let clock: pa_e2e::Clock = Arc::new(move || SystemTime::now() + Duration::from_secs(sk.load(Ordering::SeqCst)));
        let shared =
            Arc::new(SharedRoster::new(NetGenesis(g.hash()), SharedRosterConfig { clock, ..SharedRosterConfig::default() }).unwrap());
        let conv = shared.roster_conv().to_owned();
        shared.handle_roster(&Incoming { conv: &conv, seq: 1, cseq: 1, from: "dev", body: g.bytes() }).unwrap();
        shared.on_welcome(Some(1)).unwrap();
        let r = ProbeRoster::from_shared(shared.clone()).unwrap();
        assert!(!r.handshake_hold());
        assert_eq!(shared.note_peer_head(&dev.fpr(), wire.head().unwrap()).unwrap(), Some(HeadStatus::Ahead));
        skew.store(pa_e2e::ROSTER_WAIT.as_secs() + 1, Ordering::SeqCst);
        assert_eq!(r.state(), RosterState::CaughtUp, "放弃以后照追平");
        assert!(r.handshake_hold() && !r.confirmed(), "放弃以后握手仍按落后");
        shared.handle_roster(&Incoming { conv: &conv, seq: 2, cseq: 2, from: "dev", body: e1.bytes() }).unwrap();
        assert!(!r.handshake_hold() && r.confirmed(), "条目到了");
    }
}

//! 信令和 Relay（`docs/specs/link-protocol.md` §2.2、`docs/specs/hub-protocol.md` §7）：用 `pa-client` 的信箱客户端实现 `pa-link` 的 [`Signaling`]。
//!
//! 每个本地身份一个（它用自己的信箱连接收信令）。Link 客户端一侧的规定大多在 `pa-link` 里（`caps` 里有 `sig` 和
//! `relay` 才建 Relay 路由、`n:0` 立即失败、等 `paired` 的兜底、响应方核对路由开头……），这里只负责如实报：
//!
//! - `caps`：当前会话的 welcome 里的 `caps`；没连上 Hub 时两个都是 false（现网的老 Hub 不带 `caps`，也是两个 false）。
//! - `sig`：`sig_ack` 的 `n` 原样交上去（`n:0` 由 `pa-link` 判失败）；带 `why` 的 `n:0` 按 `why` 映射成错误；
//!   没连上、Hub 没通告 `sig`、写队列满、等回复超时都是 `Unavailable`。
//! - `relay`：用当前会话的路径连 `/relay`；发起方只带 `jh`（`pa-link` 只给它，`j` 不出 Link 层）。
//! - `sig` 按进度等 `sig_ack`：发出以后每 250 毫秒看一眼信箱连接收到的帧数（含 pong），连续 5 秒
//!   一帧都没收到报 `Stalled`；收到过就接着等，直到 `pa-client` 自己的等回复超时（`Config::reply_timeout`，默认 10 秒，
//!   报 `Unavailable`，`pa-link` 按普通失败）。
//! - `epoch`：`conn` 是最近一段连上的信箱会话的编号（`pa-client` 递增的会话号；断着的时候保持上一个，不算换了连接），
//!   `checked` 是 `refresh()` 的结论数。
//! - `refresh`（不阻塞，在后台查；上一次还没结论时又调的合并）：在当前连接上问一次 `who`，2.5 秒内回了 = 旧连接还通；
//!   没回（或者没连上）就关掉当前会话、让 `pa-client` 重连，7 秒内换上了新连接 = 结论，没换上就不给结论
//!   （`pa-link` 最多等 10 秒）。Hub 没通告 `sig`（`who` 用不了）的直接算旧连接还通：这时 `pa-link` 本来就不经 Hub 建路由。
//!
//! 信箱客户端要打开 `Config::signals`（hello 带 `caps:["sig"]`），不然别人发来的信令收不到（自己照样能发、能当发起方）。
//!
//! **一个 `HubSignaling` = 一台 Hub**（`docs/specs/link-protocol.md` §4）：`hub_meta` 按连接配（[`HubSignaling::with_meta`]），
//! 收到的每条信令在 `SigIn.hub` 里带上这台 Hub 的 `hub_id`。多 Hub 时每台 Hub 一个 `HubSignaling`，
//! 交给 `LinkHost::add_node_hubs`；**不做**把几台 Hub 聚合成一个 `Signaling` 的 `MultiHubSignaling`（聚合会丢来源 Hub、
//! 单个 `epoch` / `caps` 让退避串台）。

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use pa_client::mailbox::{Client, LinkError, Sig};
use pa_client::proto::relay::Pairing;
#[cfg(test)]
use pa_client::{HubSpec, Path};
use pa_link::traits::{Caps, Epoch, HubMeta, Online, RelayConn, RelayError, RelayRole, SigError, SigIn, Signaling};
#[cfg(test)]
use pa_proto::hub::HubZone;
use tokio::sync::mpsc;
use tokio::time::Instant;

/// 交给 `pa-link` 的信令队列长度（`pa-client` 自己那边还有 256 条，满了丢、计数）。
const SIG_QUEUE: usize = 64;
/// `sig_ack` 按进度等：信箱连接上连续这么久什么都没收到，算半开。
const STALL: Duration = Duration::from_secs(5);
/// 多久看一眼收到的帧数。
const STALL_POLL: Duration = Duration::from_millis(250);
/// `refresh()`：在旧连接上问 `who`，这么久没回就重连（总预算控制在 `pa-link` `REFRESH_WAIT = 10s` 以内）。
const REFRESH_ASK: Duration = Duration::from_millis(2500);
/// `refresh()` 重连以后最多等新连接这么久（与 `REFRESH_ASK` 合计 9.5s < 10s）。
const REFRESH_RECONNECT: Duration = Duration::from_secs(7);

/// 一个本地身份的信令和 Relay（`pa-link` 的 [`Signaling`]）。
///
/// **同一时间只交给一个 `LinkNode` 收**：每次 [`incoming`](Signaling::incoming) 都交出一个活的接收端，收到的
/// 每条信令只送给最早拿到、接收端还没丢的那一个。重建 Link 层（`LinkHost::close` 后新建、身份重新加回来）可以沿用同一个
/// `HubSignaling`：先把旧的 `LinkNode` `close().await` 完再 `add_node`，新的当场就收得到。旧的接收端还在时又调 `incoming`
/// （没 close 就丢掉旧节点、马上再加：收信令的协程要等被调度到才放掉接收端；或者真的同时挂了两个），记一条 warn，信令照样
/// 先给旧的，旧的一放新的就接上。
///
/// **拿着信箱客户端的一份强引用**：只要还挂在某个 `pa-link` 节点上（节点的 Hub 表一直留着它，`close` 也不摘，
/// 只有 `remove_hub` 摘），宿主只丢掉自己的 `Client` 不会停驱动、不会放状态文件锁；要停一律 `close().await`（任意一份
/// 克隆都行），之后这里的 `caps` 两个都是 false，`sig` / `who` / `relay` 报不可用。公开入口 `GateSignaling::mailbox` 的
/// 文档写了正确写法。
pub(crate) struct HubSignaling {
    client: Client,
    /// `pa-client` 的信令接收端：第一次 `incoming` 时交给转发任务，之后一直由它拿着。
    signals: Mutex<Option<mpsc::Receiver<Sig>>>,
    /// 转发任务往哪儿送：交出去的接收端对应的发送端，按交出的先后。每条信令送给第一个接收端还在（不 `is_closed`）的。
    target: Arc<Mutex<Vec<mpsc::Sender<SigIn>>>>,
    st: Arc<EpochState>,
    /// 这台 Hub 的元数据（按连接配，不是全局单例）；`hub_id` 也填进每条 `SigIn.hub`。
    meta: HubMeta,
}

/// [`Epoch`] 的两个计数和「`refresh()` 在查」的标记（后台任务也要改，放在 `Arc` 里）。
#[derive(Default)]
struct EpochState {
    /// 最近一段连上的信箱会话的编号（断着的时候保持上一个）。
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

impl HubSignaling {
    /// 带上这台 Hub 的元数据（`hub_id` 和 `pa/hub-auth/v2` 里绑定的同一个；网络域；往返时延）。
    pub(crate) fn with_meta(client: Client, signals: mpsc::Receiver<Sig>, meta: HubMeta) -> Arc<HubSignaling> {
        let st = Arc::new(EpochState::default());
        st.conn(&client);
        Arc::new(HubSignaling { client, signals: Mutex::new(Some(signals)), target: Arc::default(), st, meta })
    }

    #[cfg(test)]
    pub(crate) fn new(client: Client, signals: mpsc::Receiver<Sig>) -> Arc<HubSignaling> {
        Self::with_meta(client, signals, HubMeta::default())
    }

    #[cfg(test)]
    pub(crate) fn client(&self) -> &Client {
        &self.client
    }
}

/// 将名册 `HubRecord::zone` 字符串映射为 `pa-proto` 的 [`HubZone`]（覆盖名册标准标签 `"public"` / `"corp"` / `"home"` 及别名）。
#[cfg(test)]
pub(crate) fn hub_zone_from_str(zone: Option<&str>) -> HubZone {
    pa_proto::hub::hub_zone_or_unknown(zone)
}

/// 由 [`HubSpec`] 构造 `pa-link` 所需的单 Hub 元数据（`hub_id` + `zone`）。
#[cfg(test)]
pub(crate) fn hub_meta_from_spec(spec: &HubSpec) -> HubMeta {
    HubMeta { hub_id: spec.hub_id.clone(), zone: hub_zone_from_str(spec.zone.as_deref()), rtt_ms: None }
}

/// 将 `pa-e2e::Roster` 的 `home` 与普通 `hubs` 映射为供 `ClientSupervisor::reconcile` 使用的 `Vec<HubSpec>`（home 在前）。
#[cfg(test)]
pub(crate) fn hub_specs_from_roster(roster: &pa_e2e::Roster) -> Result<Vec<HubSpec>, String> {
    let mut specs = Vec::new();
    let to_spec = |rec: &pa_e2e::HubRecord, is_home: bool| -> Result<HubSpec, String> {
        let mut paths = Vec::with_capacity(rec.addrs.len());
        for (idx, addr) in rec.addrs.iter().enumerate() {
            let name = format!("{}-{}", rec.hub_id, idx);
            let p = Path::new(name, addr).map_err(|e| format!("Hub {:?} 地址 {:?} 非法：{e}", rec.hub_id, addr))?;
            paths.push(p);
        }
        Ok(HubSpec { hub_id: rec.hub_id.clone(), paths, zone: rec.zone.clone(), spki_pins: rec.pins.clone(), is_home })
    };
    if let Some(home) = roster.home() {
        specs.push(to_spec(home, true)?);
    }
    for rec in roster.ordinary_hubs() {
        specs.push(to_spec(rec, false)?);
    }
    Ok(specs)
}

/// 为每台 Hub 的 `(HubSpec, Client, Receiver<Sig>)` 构造独立的 [`HubSignaling`]（home Hub 排前），
/// 保留各自的 `SigIn.hub` / `epoch` / `caps`，**绝不聚合** `MultiHubSignaling`。
#[cfg(test)]
pub(crate) fn signalings_from_hubs(hubs: impl IntoIterator<Item = (HubSpec, Client, mpsc::Receiver<Sig>)>) -> Vec<Arc<dyn Signaling>> {
    let mut home_first = Vec::new();
    let mut others = Vec::new();
    for (spec, client, sigs) in hubs {
        let is_home = spec.is_home;
        let sig: Arc<dyn Signaling> = HubSignaling::with_meta(client, sigs, hub_meta_from_spec(&spec));
        if is_home {
            home_first.push(sig);
        } else {
            others.push(sig);
        }
    }
    home_first.extend(others);
    home_first
}

/// 当前会话的 welcome 里的 `caps`（未知的名字忽略）。
pub(crate) fn caps_of(caps: &[String]) -> Caps {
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
impl Signaling for HubSignaling {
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
            tracing::error!(cid = %self.client.cid(), "pa-gate::bridge: HubSignaling target lock poisoned (fail-closed)");
            return out;
        };
        target.retain(|t| !t.is_closed());
        if !target.is_empty() {
            // 信令正交给另一个 LinkNode（它的接收端还在）：同一时间只交给一个收。新的先排着，旧的一放就接上
            tracing::warn!(
                cid = %self.client.cid(),
                "pa-gate::bridge: HubSignaling::incoming called while another LinkNode still holds the signals; \
                 this one gets signals only after the earlier one lets go (close the old LinkNode first)"
            );
        }
        target.push(tx);
        drop(target);
        match self.signals.lock() {
            Ok(mut guard) => {
                if let Some(rx) = guard.take() {
                    tokio::spawn(forward(rx, Arc::downgrade(&self.target), self.meta.hub_id.clone()));
                }
            }
            Err(_) => {
                tracing::error!(cid = %self.client.cid(), "pa-gate::bridge: HubSignaling signals lock poisoned (fail-closed)");
            }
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
        let w = self.client.relay_with(rid, pairing).await.map_err(super::relay::map_err)?;
        Ok(Box::new(super::relay::Conn::new(w)))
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

/// 转发任务（第一次 `incoming` 时起，pa-client 那边停了、`HubSignaling` 丢了才结束）：每条信令先去掉接收端已经丢了的，
/// 再送给最早的那个还在的 `LinkNode`（`target`），`SigIn.hub` 填这台 Hub 的 `hub_id`。
async fn forward(mut rx: mpsc::Receiver<Sig>, target: std::sync::Weak<Mutex<Vec<mpsc::Sender<SigIn>>>>, hub: String) {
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

/// 查一次信箱连接（[`Signaling::refresh`]）：有没有结论。
async fn refresh_once(client: &Client, st: &EpochState) -> bool {
    let before = client.current().map(|c| c.session);
    if before.is_some() {
        match tokio::time::timeout(REFRESH_ASK, client.who()).await {
            Ok(Ok(_) | Err(LinkError::NoCap)) => return true,
            _ => client.reconnect(),
        }
    } else {
        // 断开态可能正卡在指数退避（最高 30s）：立即 kick 打断退避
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caps_and_errors_map() {
        assert_eq!(caps_of(&["sig".into(), "relay".into(), "x".into()]), Caps { sig: true, relay: true });
        assert_eq!(caps_of(&["sig".into()]), Caps { sig: true, relay: false });
        assert_eq!(caps_of(&[]), Caps::default());
        assert_eq!(sig_err(LinkError::Rejected("self".into())), SigError::SelfTarget);
        assert_eq!(sig_err(LinkError::Rejected("bad".into())), SigError::Bad);
        assert_eq!(sig_err(LinkError::Rejected("whatever".into())), SigError::Bad);
        assert_eq!(sig_err(LinkError::Rate), SigError::Rate);
        assert_eq!(sig_err(LinkError::Bad("x")), SigError::Bad);
        for e in [LinkError::NotConnected, LinkError::NoCap, LinkError::Busy, LinkError::Timeout, LinkError::Closed] {
            assert!(matches!(sig_err(e), SigError::Unavailable(_)));
        }
        assert_eq!(hub_zone_from_str(Some("public")), HubZone::Public);
        assert_eq!(hub_zone_from_str(Some("corp")), HubZone::Intranet);
        assert_eq!(hub_zone_from_str(Some("intranet")), HubZone::Intranet);
        assert_eq!(hub_zone_from_str(Some("home")), HubZone::Local);
        assert_eq!(hub_zone_from_str(Some("local")), HubZone::Local);
        assert_eq!(hub_zone_from_str(Some("other")), HubZone::Unknown);
        assert_eq!(hub_zone_from_str(None), HubZone::Unknown);
    }

    /// 每条信令带上来源 Hub 的 `hub_id`（多 Hub 时回包要走同一台）。
    #[tokio::test]
    async fn forward_tags_source_hub() {
        let (in_tx, in_rx) = mpsc::channel(4);
        let (out_tx, mut out_rx) = mpsc::channel(4);
        let target = Arc::new(Mutex::new(vec![out_tx]));
        let task = tokio::spawn(forward(in_rx, Arc::downgrade(&target), "hub-corp".into()));
        in_tx.send(Sig { rq: String::new(), from: "a".into(), to: "b".into(), ts: 5, body: b"x".to_vec() }).await.unwrap();
        let m = out_rx.recv().await.unwrap();
        assert_eq!((m.hub.as_str(), m.from.as_str(), m.to.as_str(), m.ts), ("hub-corp", "a", "b", 5));
        assert_eq!(&m.body[..], b"x");
        drop(in_tx);
        task.await.unwrap();
    }
}

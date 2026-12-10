//! Multi-Hub 管理、监测循环（`hub_loop`）、共同 Hub 选路与按 Hub 独立退避（`docs/specs/link-protocol.md` §4）。

use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::Instant;

use super::accept;
use super::hs;
use super::hubgate::{HubEvent, HubGate, WhoPacer};
use super::sess::Sess;
use super::{Node, lock};
use crate::consts::Timing;
use crate::error::LinkError;
use crate::traits::{HubZone, Online, Signaling};
use crate::types::{Fpr, LinkPeer};

/// 多 Hub `who` 缓存有效期（30 秒，`docs/specs/link-protocol.md` §4）。
const WHO_CACHE_TTL: Duration = Duration::from_secs(30);
/// 某台 Hub 连某个对端失败后的降权窗口（10 分钟内排在共同 Hub 候选最后，`docs/specs/link-protocol.md` §4）。
const HUB_FAIL_WINDOW: Duration = Duration::from_secs(600);

/// 单台 Hub 的后台任务句柄与叫停通道（存放在 `Node::hubs` 叶子锁里）。
pub(crate) struct HubSlot {
    pub hub_id: String,
    pub sig: Arc<dyn Signaling>,
    /// 发送 `true` 或丢弃即叫停这台 Hub 的 `signal_loop` 与 `hub_loop`。
    pub stop: Option<watch::Sender<bool>>,
    pub sig_task: Option<tokio::task::JoinHandle<()>>,
    pub hub_task: Option<tokio::task::JoinHandle<()>>,
}

/// 单台 Hub 的独立运行态（存放在 `NodeState::hub_states`，绝不与其他 Hub 串台）。
pub(crate) struct HubState {
    pub gate: HubGate,
    pub who: WhoPacer,
    /// `who` 结果缓存（30 秒有效，用于共同 Hub 选路）。
    pub who_cache: Option<(Instant, Online)>,
    /// 最近在这个 Hub 上连过某对端失败的时刻（10 分钟内降权到候选表最后）。
    pub failed_peers: HashMap<Fpr, Instant>,
    /// 按 Hub 独立的对端退避（一台 Hub 回来只清该 Hub 的退避，不碰其他 Hub）。
    pub hub_backoff: HashMap<Fpr, HubBackoff>,
}

impl HubState {
    pub(super) fn new(t: &Timing) -> HubState {
        HubState {
            gate: HubGate::new(t),
            who: WhoPacer::new(t),
            who_cache: None,
            failed_peers: HashMap::new(),
            hub_backoff: HashMap::new(),
        }
    }

    fn recently_failed(&self, peer: &Fpr, now: Instant) -> bool {
        self.failed_peers.get(peer).is_some_and(|t| now.saturating_duration_since(*t) < HUB_FAIL_WINDOW)
    }

    fn backed_off(&self, peer: &Fpr, now: Instant) -> bool {
        self.hub_backoff.get(peer).is_some_and(|b| b.until > now)
    }
}

#[derive(Clone, Debug)]
pub(crate) struct HubBackoff {
    pub step: usize,
    pub until: Instant,
}

fn zone_rank(z: HubZone) -> u8 {
    match z {
        HubZone::Local => 0,
        HubZone::Intranet => 1,
        HubZone::Public => 2,
        HubZone::Unknown => 3,
    }
}

/// 共同 Hub 选路和回切判高低用的优先级键：区域（`Local < Intranet < Public < Unknown`）→ `rtt_ms`（没有的排在有的后面）→ 登记顺序。
///
/// `rtt_ms` 是预留位：`Signaling` 实现都不量往返时延，只交出调用方给的值，仓库里非测试代码都填 `None`，所以实际就是
/// 先按区域、再按登记顺序。只有嵌入方自己在 `HubMeta` 里填了值，同区域内才会按它排。以后要是接上对 Hub 往返时延的测量，
/// 选路和回切的顺序都会跟着变，要连同 `docs/specs/link-protocol.md` §4 一起改。
fn hub_sort_key(meta: &crate::traits::HubMeta, idx: usize) -> (u8, u32, usize) {
    (zone_rank(meta.zone), meta.rtt_ms.unwrap_or(u32::MAX), idx)
}

/// 每台 Hub 各自独立的监测循环（`docs/specs/link-protocol.md` §4）：
/// - 每 `hub_poll`（500ms）检查本 Hub 的 `caps()` 和 `epoch()`，判「本 Hub 回来」（只重置本 Hub 相关退避，绝不串台）；
/// - 仅在本 Hub 可用且有恢复/退避需求时，按本 Hub 独立的 `WhoPacer` 问 `who` 并更新本 Hub 30s 缓存。
async fn hub_loop(node: Weak<Node>, hub_id: String, sig: Arc<dyn Signaling>, mut stop: watch::Receiver<bool>) {
    let poll = match node.upgrade() {
        Some(n) => n.host.t.hub_poll,
        None => return,
    };
    loop {
        tokio::select! {
            biased;
            r = stop.changed() => {
                if r.is_err() || *stop.borrow() {
                    return;
                }
            }
            _ = tokio::time::sleep(poll) => {}
        }
        if *stop.borrow() {
            return;
        }
        let Some(n) = node.upgrade() else { return };
        if n.closed.load(Ordering::SeqCst) {
            return;
        }
        let now = Instant::now();
        let caps = sig.caps();
        let ep = sig.epoch();
        let caps_ok = caps.sig && caps.relay;
        let (ev, available) = {
            let mut st = n.st();
            let Some(hs) = st.hub_states.get_mut(&hub_id) else { return };
            let ev = hs.gate.poll(now, caps_ok, ep);
            let avail = hs.gate.available(now, caps_ok, ep);
            (ev, avail)
        };
        if let HubEvent::Back { jitter } = ev {
            tracing::debug!(cid = %n.cid, hub = %hub_id, jitter, "link: hub back, resetting per-hub backoff");
            n.on_hub_back(&hub_id, jitter, now);
        }
        let needed = available && n.who_needed(now);
        let should_ask = {
            let mut st = n.st();
            st.hub_states.get_mut(&hub_id).is_some_and(|hs| hs.who.ask(now, needed))
        };
        if !should_ask {
            continue;
        }
        let t = n.host.t.write_timeout;
        drop(n);
        let Ok(Ok(online)) = tokio::time::timeout(t, sig.who()).await else { continue };
        let Some(n) = node.upgrade() else { return };
        if *stop.borrow() || n.closed.load(Ordering::SeqCst) {
            return;
        }
        // 名册在 Node::st 外面查
        let fprs: HashMap<String, Fpr> =
            online.0.iter().filter_map(|(c, _, _)| n.host.roster.member(c).map(|m| (c.clone(), m.fpr))).collect();
        let now = Instant::now();
        let peers = {
            let mut st = n.st();
            let Some(hs) = st.hub_states.get_mut(&hub_id) else { return };
            hs.who_cache = Some((now, online.clone()));
            hs.who.on_reply(now, &online, |c| fprs.get(c).copied())
        };
        for f in peers {
            n.advance_peer(&f, now);
        }
    }
}

/// 现在到现在 + `max` 之间随机挑一个时刻（「Hub 回来」重置以后的第一次重试）。
fn jitter_at(now: Instant, max: Duration) -> Instant {
    let r = u64::from_le_bytes(crate::crypto::random());
    let ms = max.as_millis() as u64;
    now + Duration::from_millis(if ms == 0 { 0 } else { r % (ms + 1) })
}

impl Node {
    /// 内部挂载一台已去重的 Hub：初始化其独立 `HubState`，启动 `signal_loop` 和 `hub_loop`。
    pub(crate) fn attach_hub(self: &Arc<Self>, hub_id: String, sig: Arc<dyn Signaling>) {
        {
            let mut st = self.st();
            st.hub_states.entry(hub_id.clone()).or_insert_with(|| HubState::new(&self.host.t));
        }
        let (stop_tx, stop_rx1) = watch::channel(false);
        let stop_rx2 = stop_tx.subscribe();
        let sig_task = tokio::spawn(accept::signal_loop(Arc::downgrade(self), hub_id.clone(), sig.incoming(), stop_rx1));
        let hub_task = tokio::spawn(hub_loop(Arc::downgrade(self), hub_id.clone(), sig.clone(), stop_rx2));
        lock(&self.hubs).push(HubSlot { hub_id, sig, stop: Some(stop_tx), sig_task: Some(sig_task), hub_task: Some(hub_task) });
    }

    /// 运行期新增一台 Hub（去重、检查 `closed`）。
    pub(crate) fn add_hub_runtime(self: &Arc<Self>, sig: Arc<dyn Signaling>) -> Result<(), LinkError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(LinkError::NodeClosed);
        }
        let hub_id = sig.hub_meta().hub_id;
        let (stop_tx, stop_rx1) = watch::channel(false);
        let stop_rx2 = stop_tx.subscribe();
        // 先持锁完成闭节点检查、去重并占槽，释放 `Node::st` 与 `Node::hubs` 锁后再调外部回调 `sig.incoming()`（防持锁死锁）
        {
            let mut st = self.st();
            if self.closed.load(Ordering::SeqCst) {
                return Err(LinkError::NodeClosed);
            }
            let mut hubs = lock(&self.hubs);
            if hubs.iter().any(|h| h.hub_id == hub_id) {
                return Err(LinkError::DuplicateHub);
            }
            st.hub_states.insert(hub_id.clone(), HubState::new(&self.host.t));
            hubs.push(HubSlot { hub_id: hub_id.clone(), sig: sig.clone(), stop: Some(stop_tx), sig_task: None, hub_task: None });
        }
        let incoming = sig.incoming();
        let mut hubs = lock(&self.hubs);
        if self.closed.load(Ordering::SeqCst) {
            drop(incoming);
            return Err(LinkError::NodeClosed);
        }
        let Some(slot) = hubs.iter_mut().find(|h| h.hub_id == hub_id && h.stop.is_some()) else {
            drop(incoming);
            return Ok(());
        };
        slot.sig_task = Some(tokio::spawn(accept::signal_loop(Arc::downgrade(self), hub_id.clone(), incoming, stop_rx1)));
        slot.hub_task = Some(tokio::spawn(hub_loop(Arc::downgrade(self), hub_id, sig, stop_rx2)));
        Ok(())
    }

    /// 运行期摘除任意一台 Hub（含第一台），立即停掉其 `signal_loop` 和 `hub_loop` 并清理独立状态。
    pub(crate) fn remove_hub_runtime(&self, hub_id: &str) -> bool {
        let removed = {
            let mut st = self.st();
            let mut hubs = lock(&self.hubs);
            let Some(pos) = hubs.iter().position(|h| h.hub_id == hub_id) else { return false };
            let slot = hubs.remove(pos);
            st.hub_states.remove(hub_id);
            slot
        };
        if let Some(tx) = removed.stop {
            let _ = tx.send(true);
        }
        true
    }

    /// 快照所有当前挂载的 `(hub_id, Signaling)`（保持登记顺序）。
    pub(crate) fn hubs_snapshot(&self) -> Vec<(String, Arc<dyn Signaling>)> {
        lock(&self.hubs).iter().map(|h| (h.hub_id.clone(), h.sig.clone())).collect()
    }

    /// 当前挂载的 Hub 数量（供入站信令判断是否为单台匿名 PAR1 Hub）。
    pub(crate) fn hub_count(&self) -> usize {
        lock(&self.hubs).len()
    }

    /// 按 `hub_id` 找对应的 `Signaling`（响应方严格连回信令来源 Hub 用）。
    pub(crate) fn hub_sig(&self, hub_id: &str) -> Option<Arc<dyn Signaling>> {
        let hubs = lock(&self.hubs);
        hubs.iter().find(|h| h.hub_id == hub_id).map(|h| h.sig.clone()).or_else(|| {
            // PAR1 单 Hub 兼容：仅当信令来源为空串且节点只有一台空 hub_id 的 Hub 时回退
            (hub_id.is_empty() && hubs.len() == 1 && hubs[0].hub_id.is_empty()).then(|| hubs[0].sig.clone())
        })
    }

    // ═════════════ 多 Hub 选路、按 Hub 退避与重试节奏（docs/specs/link-protocol.md §4）═════════════

    /// 叫醒（或者起）这个会话的建 Relay 协程（`hs::relay_builder`）。
    pub(super) fn kick(self: &Arc<Self>, s: &Arc<Sess>) {
        if s.building.swap(true, Ordering::SeqCst) {
            s.plan_wake.notify_one();
        } else {
            tokio::spawn(hs::relay_builder(self.clone(), s.clone()));
        }
    }

    /// **可疑触发的 Relay**。
    pub(crate) fn want_relay(self: &Arc<Self>, s: &Arc<Sess>, suspect_since: Instant) {
        s.plan().want(suspect_since);
        self.kick(s);
    }

    /// 不再可疑了：还没开始建的不建了，在建的照样建完。
    pub(crate) fn unwant_relay(&self, s: &Arc<Sess>) {
        s.plan().unwant();
    }

    /// 刷新这个本地身份挂载的所有 Hub（睡醒、网络变化时调）：每台 Hub 各自更新自己的 `HubGate` 并调 `Signaling::refresh()`。
    pub(crate) fn hub_refresh(&self) {
        let hubs = self.hubs_snapshot();
        let now = Instant::now();
        for (hub_id, sig) in hubs {
            let ep = sig.epoch();
            if let Some(hs) = self.st().hub_states.get_mut(&hub_id) {
                hs.gate.refresh_called(now, ep);
            }
            sig.refresh();
        }
    }

    /// 仅刷新指定的一台 Hub（`SigError::Stalled` 时调，不影响其他 Hub 的 `HubGate`）。
    pub(crate) fn hub_refresh_one(&self, hub_id: &str) {
        let Some(sig) = self.hub_sig(hub_id) else { return };
        let ep = sig.epoch();
        if let Some(hs) = self.st().hub_states.get_mut(hub_id) {
            hs.gate.refresh_called(Instant::now(), ep);
        }
        sig.refresh();
    }

    /// 检查某台 Hub 当前是否可用（`caps` 齐且不在该 Hub 的 `refresh()` 等待窗口里）。
    pub(crate) fn hub_available_one(&self, hub_id: &str, sig: &dyn Signaling) -> bool {
        let caps = sig.caps();
        let ep = sig.epoch();
        let now = Instant::now();
        self.st().hub_states.get(hub_id).is_some_and(|hs| hs.gate.available(now, caps.sig && caps.relay, ep))
    }

    /// 至少有一台 Hub 可用即可经 Hub 发信令、建 Relay。
    #[cfg(test)]
    pub(crate) fn hub_available(&self) -> bool {
        let hubs = self.hubs_snapshot();
        hubs.iter().any(|(id, sig)| self.hub_available_one(id, sig.as_ref()))
    }

    /// 共同 Hub 选路（`docs/specs/link-protocol.md` §4）：
    /// - 只有一台可用 Hub 时直接返回它（零额外 `who` 开销）；
    /// - 多台时对 `who` 缓存缺失或满 30 秒的可用 Hub 并行查 `who`，对端在线的算共同 Hub，其余算回退 Hub；
    /// - 顺序：健康共同 Hub > 健康回退 Hub > 近期失败或退避的共同 Hub > 近期失败或退避的回退 Hub（健康 = 10 分钟内没在这台上
    ///   连这个对端失败过、也不在这台的按 Hub 退避里），回退 Hub 不因为共同 Hub 非空就被丢掉；
    /// - 共同 Hub 之间按 `hub_sort_key` 排（区域 → `rtt_ms` → 登记顺序；`rtt_ms` 在非测试代码里都是 `None`，实际就是先区域、
    ///   再登记顺序），回退 Hub 之间只按登记顺序。
    pub(crate) async fn select_relay_hubs(&self, peer: &LinkPeer) -> Result<Vec<(String, Arc<dyn Signaling>)>, String> {
        let all = self.hubs_snapshot();
        if all.is_empty() {
            return Err("no hub for this identity".into());
        }
        let avail: Vec<(usize, String, Arc<dyn Signaling>)> = all
            .into_iter()
            .enumerate()
            .filter_map(|(i, (id, sig))| self.hub_available_one(&id, sig.as_ref()).then_some((i, id, sig)))
            .collect();
        if avail.is_empty() {
            return Err("hub unavailable (no sig/relay caps, or waiting for refresh)".into());
        }
        if avail.len() == 1 {
            return Ok(avail.into_iter().map(|(_, id, sig)| (id, sig)).collect());
        }

        // 多 Hub：并行补齐缺失或超 30s 的 `who` 缓存
        let now = Instant::now();
        let need_who: Vec<(String, Arc<dyn Signaling>)> = {
            let st = self.st();
            avail
                .iter()
                .filter(|(_, id, _)| {
                    st.hub_states
                        .get(id)
                        .and_then(|hs| hs.who_cache.as_ref())
                        .is_none_or(|(at, _)| now.saturating_duration_since(*at) >= WHO_CACHE_TTL)
                })
                .map(|(_, id, sig)| (id.clone(), sig.clone()))
                .collect()
        };
        if !need_who.is_empty() {
            let wait = self.host.t.write_timeout.min(Duration::from_secs(3));
            let mut set = tokio::task::JoinSet::new();
            for (id, sig) in need_who {
                set.spawn(async move {
                    let r = tokio::time::timeout(wait, sig.who()).await;
                    (id, r.ok().and_then(Result::ok))
                });
            }
            let mut results = Vec::new();
            while let Some(res) = set.join_next().await {
                if let Ok(item) = res {
                    results.push(item);
                }
            }
            let fetched_at = Instant::now();
            let mut st = self.st();
            for (id, online) in results {
                if let (Some(online), Some(hs)) = (online, st.hub_states.get_mut(&id)) {
                    hs.who_cache = Some((fetched_at, online));
                }
            }
        }

        let now = Instant::now();
        let mut common = Vec::new();
        let mut fallback = Vec::new();
        {
            let st = self.st();
            for (idx, id, sig) in avail {
                let Some(hs) = st.hub_states.get(&id) else {
                    // 并发 `who()` 期间该 Hub 已被 `remove_hub` 摘除，跳过
                    continue;
                };
                let meta = sig.hub_meta();
                let failed = hs.recently_failed(&peer.fpr, now);
                let backed_off = hs.backed_off(&peer.fpr, now);
                let peer_online = hs.who_cache.as_ref().is_some_and(|(_, on)| on.0.iter().any(|(c, _, _)| c == &peer.cid));
                if peer_online {
                    let (zr, rtt, i) = hub_sort_key(&meta, idx);
                    common.push(((failed, backed_off, zr, rtt, i), id, sig));
                } else {
                    // 未命中共同 who 的回退候选：主 Hub（登记在前的）优先，失败/退避过的排后
                    fallback.push(((failed, backed_off, idx), id, sig));
                }
            }
        }
        common.sort_by_key(|(k, _, _)| *k);
        fallback.sort_by_key(|(k, _, _)| *k);
        // 统一排序：健康共同 Hub > 健康回退 Hub（含主 Hub）> 失败/退避的共同 Hub > 失败/退避的回退 Hub，
        // 避免“陈旧/说谎 who 的故障 Hub”饿死健康的回退 Hub（如 who 失败或刚上线的 hub-home）
        let (common_ok, common_bad): (Vec<_>, Vec<_>) =
            common.into_iter().partition(|((failed, backed_off, _, _, _), _, _)| !failed && !backed_off);
        let (fallback_ok, fallback_bad): (Vec<_>, Vec<_>) =
            fallback.into_iter().partition(|((failed, backed_off, _), _, _)| !failed && !backed_off);
        let ordered: Vec<(String, Arc<dyn Signaling>)> = common_ok
            .into_iter()
            .map(|(_, id, sig)| (id, sig))
            .chain(fallback_ok.into_iter().map(|(_, id, sig)| (id, sig)))
            .chain(common_bad.into_iter().map(|(_, id, sig)| (id, sig)))
            .chain(fallback_bad.into_iter().map(|(_, id, sig)| (id, sig)))
            .collect();
        if ordered.is_empty() {
            return Err("no hub for this identity".into());
        }
        Ok(ordered)
    }

    /// 记录在指定 Hub 上连某对端失败（只更新该 Hub 的 10 分钟降权、按 Hub 退避并从该 Hub 的 `who` 缓存驱逐该对端，绝不影响其他 Hub）。
    pub(crate) fn note_hub_fail(&self, hub_id: &str, peer: Fpr, peer_cid: &str) {
        let now = Instant::now();
        let sched = &self.host.t.new_backoff;
        let mut st = self.st();
        st.peer_last_hub.insert(peer, hub_id.to_owned());
        if let Some(hs) = st.hub_states.get_mut(hub_id) {
            hs.failed_peers.insert(peer, now);
            let step = hs.hub_backoff.get(&peer).map(|b| b.step + 1).unwrap_or(0);
            let d = sched.get(step).or(sched.last()).copied().unwrap_or(Duration::from_secs(2));
            hs.hub_backoff.insert(peer, HubBackoff { step, until: now + d });
            if let Some((_, on)) = hs.who_cache.as_mut() {
                on.0.retain(|(c, _, _)| c != peer_cid);
            }
        }
    }

    /// 记录在指定 Hub 上连某对端成功：清除该 Hub 对该对端的失败降权与按 Hub 退避。
    pub(crate) fn note_hub_ok(&self, hub_id: &str, peer: Fpr) {
        let mut st = self.st();
        st.peer_last_hub.insert(peer, hub_id.to_owned());
        if let Some(hs) = st.hub_states.get_mut(hub_id) {
            hs.failed_peers.remove(&peer);
            hs.hub_backoff.remove(&peer);
        }
    }

    /// 某台 Hub 回来了（`HubEvent::Back`）：**只重置该 Hub 自己的失败降权、按 Hub 退避，以及与之相关的对端退避/恢复计划**，
    /// 绝不串台重置其他 Hub 的状态或只属于其他 Hub 的退避。
    fn on_hub_back(self: &Arc<Self>, hub_id: &str, jitter: bool, now: Instant) {
        let max_jitter = self.host.t.hub_back_jitter;
        let single_hub = lock(&self.hubs).len() <= 1;
        if single_hub {
            {
                let mut st = self.st();
                if let Some(hs) = st.hub_states.get_mut(hub_id) {
                    hs.failed_peers.clear();
                    hs.hub_backoff.clear();
                    hs.who_cache = None;
                }
            }
            self.reset_all(|| if jitter { jitter_at(now, max_jitter) } else { now });
            return;
        }
        // 多 Hub：只清本 Hub 自己的状态，并找出受本 Hub 影响的对端（在本 Hub 上失败过 / 最近走过本 Hub / 在本 Hub `who` 缓存里）
        let affected_peers: HashSet<Fpr> = {
            let mut st = self.st();
            let mut affected = HashSet::new();
            let online_cids: Vec<String> = if let Some(hs) = st.hub_states.get_mut(hub_id) {
                affected.extend(hs.failed_peers.drain().map(|(f, _)| f));
                affected.extend(hs.hub_backoff.drain().map(|(f, _)| f));
                hs.who_cache.take().map(|(_, on)| on.0.into_iter().map(|(c, _, _)| c).collect()).unwrap_or_default()
            } else {
                Vec::new()
            };
            for (fpr, last) in &st.peer_last_hub {
                if last == hub_id {
                    affected.insert(*fpr);
                }
            }
            // 名册查找在锁外做更安全，先放锁
            drop(st);
            for cid in online_cids {
                if let Some(m) = self.host.roster.member(&cid) {
                    affected.insert(m.fpr);
                }
            }
            let mut st = self.st();
            for fpr in &affected {
                st.backoff.remove(fpr);
            }
            affected
        };
        for s in self.sessions() {
            if affected_peers.contains(&s.peer.fpr) {
                let at = if jitter { jitter_at(now, max_jitter) } else { now };
                s.plan().reset(at);
                s.plan_wake.notify_one();
            }
        }
        self.maybe_request_failback(hub_id, jitter, now);
    }

    /// 某台 Hub 回来（`HubEvent::Back`）时，给发送路由仍停在更低优 Hub 的 Relay 上的主控方活跃会话预约一次受控 Relay 回切
    /// （高低按 `hub_sort_key` 比，一次预约最多试 `FAILBACK_MAX_TRIES` 次）。
    ///
    /// 回切只在这一刻预约：`HubEvent::Back` 只在这台 Hub 换上新连接、或 `caps` 从不齐变齐时才有，Hub 卡顿但连接一直没断时
    /// 不会有，会话就一直留在低优 Relay 上，要等这条连接被判死（心跳连丢，或信令判半开后 `refresh()` 换上新连接）、重连上以后
    /// 才回切（`docs/specs/link-protocol.md` §4 末尾的已知限制）。
    fn maybe_request_failback(self: &Arc<Self>, hub_id: &str, jitter: bool, now: Instant) {
        if !self.host.roster_allows(crate::wire::json::Mode::Resume) {
            return;
        }
        let hub_ranks: HashMap<String, (u8, u32, usize)> =
            self.hubs_snapshot().into_iter().enumerate().map(|(i, (id, sig))| (id, hub_sort_key(&sig.hub_meta(), i))).collect();
        let Some(&rec_rank) = hub_ranks.get(hub_id) else { return };
        let max_jitter = self.host.t.hub_back_jitter;
        let base_wait = if jitter { now + Duration::from_secs(2).min(max_jitter) } else { now };

        for s in self.sessions() {
            if s.role != crate::types::Role::Initiator {
                continue;
            }
            let (active, send_id, send_kind, route_count, max_routes) = {
                let c = s.lock();
                (c.phase == crate::session::Phase::Active, c.send_route(), c.send_route_kind(), c.route_count(), c.lim.routes_per_session)
            };
            if !active || send_kind != Some(crate::types::RouteKind::Relay) || route_count >= max_routes {
                continue;
            }
            let Some(cur_id) = send_id else { continue };
            let should_failback = {
                let net = s.net();
                let already_on_recovered = net.relay_hubs.values().any(|h| h == hub_id);
                let cur_rank = net.relay_hubs.get(&cur_id).and_then(|h| hub_ranks.get(h));
                !already_on_recovered && cur_rank.is_some_and(|r| rec_rank < *r)
            };
            if should_failback {
                let at = if jitter { jitter_at(base_wait, max_jitter) } else { now };
                s.plan().request_failback(at);
                self.kick(&s);
            }
        }
    }

    /// 为 `Why::Failback` 筛选严格更高优先级且尚未挂载到该会话的候选 Hub（绝不重拨当前 Hub）。
    pub(crate) async fn select_failback_hubs(&self, s: &Sess) -> Result<Vec<(String, Arc<dyn Signaling>)>, String> {
        if s.role != crate::types::Role::Initiator || !self.host.roster_allows(crate::wire::json::Mode::Resume) {
            return Ok(Vec::new());
        }
        let cur_id = {
            let c = s.lock();
            if c.phase != crate::session::Phase::Active
                || c.send_route_kind() != Some(crate::types::RouteKind::Relay)
                || c.route_count() >= c.lim.routes_per_session
            {
                return Ok(Vec::new());
            }
            c.send_route()
        };
        let Some(cur_id) = cur_id else { return Ok(Vec::new()) };
        let hub_ranks: HashMap<String, (u8, u32, usize)> =
            self.hubs_snapshot().into_iter().enumerate().map(|(i, (id, sig))| (id, hub_sort_key(&sig.hub_meta(), i))).collect();
        let (attached_hubs, cur_rank) = {
            let net = s.net();
            let cur_rank = net.relay_hubs.get(&cur_id).and_then(|h| hub_ranks.get(h).copied());
            let attached: HashSet<String> = net.relay_hubs.values().cloned().collect();
            (attached, cur_rank)
        };
        let Some(cur_rank) = cur_rank else { return Ok(Vec::new()) };
        let cands = self.select_relay_hubs(&s.peer).await?;
        let attached_now: HashSet<String> = s.net().relay_hubs.values().cloned().collect();
        Ok(cands
            .into_iter()
            .filter(|(id, _)| !attached_hubs.contains(id) && !attached_now.contains(id) && hub_ranks.get(id).is_some_and(|r| *r < cur_rank))
            .collect())
    }

    /// 重置这个本地身份所有的退避（名册追上、单 Hub 回来）。
    pub(super) fn reset_all(self: &Arc<Self>, at: impl Fn() -> Instant) {
        {
            let mut st = self.st();
            st.backoff.clear();
            for hs in st.hub_states.values_mut() {
                hs.failed_peers.clear();
                hs.hub_backoff.clear();
            }
        }
        for s in self.sessions() {
            s.plan().reset(at());
            s.plan_wake.notify_one();
        }
    }

    /// 收到这个对端认证过的信令：重置该对端的退避和来源 Hub 的失败记录、立即重试。
    pub(crate) fn reset_peer(&self, peer: &Fpr, source_hub: &str, now: Instant) {
        {
            let mut st = self.st();
            st.backoff.remove(peer);
            if let Some(hs) = st.hub_states.get_mut(source_hub) {
                hs.failed_peers.remove(peer);
                hs.hub_backoff.remove(peer);
            }
        }
        for s in self.sessions().into_iter().filter(|s| &s.peer.fpr == peer) {
            s.plan().reset(now);
            s.plan_wake.notify_one();
        }
    }

    /// `who` 里这个对端回来了、`since` 变了：下一次重试提前到现在，不动级别。
    fn advance_peer(&self, peer: &Fpr, now: Instant) {
        if let Some(b) = self.st().backoff.get_mut(peer)
            && b.until > now
        {
            b.until = now;
        }
        for s in self.sessions().into_iter().filter(|s| &s.peer.fpr == peer) {
            s.plan().advance(now);
            s.plan_wake.notify_one();
        }
    }

    /// 要不要问 `who`：有会话在恢复窗口里，或者有对端在新建的退避里。
    fn who_needed(&self, now: Instant) -> bool {
        let recovering = self.sessions().iter().any(|s| {
            let c = s.lock();
            c.recovery.is_some() && c.phase == crate::session::Phase::Active
        });
        recovering || self.st().backoff.values().any(|b| b.until > now)
    }
}

//! 入站循环：按 Hub 拆分的信令接收循环（`signal_loop` / `on_signal` / `relay_answer` / `drain_sig_queue`）
//! 与 QUIC 服务端接收循环（`quic_accept_loop` / `quic_serve`）。

use std::net::SocketAddr;
use std::sync::{Arc, Weak};
use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, timeout};
use zeroize::Zeroizing;

use super::host::{Host, PreFirst};
use super::hs::{self, RespCtx};
use super::sigrx::Admit;
use super::{Node, canonical};
use crate::consts::TS_WINDOW_MS;
use crate::crypto;
use crate::traits::{RelayRole, SigIn};
use crate::transport::{Transport, quic, relay};
use crate::types::{ConnDir, ConnStage, Fpr, LinkPeer, RosterState};
use crate::wire::json::SigBody;

// ═════════════ 信令（docs/specs/link-protocol.md §2.2）═════════════

/// 每台 Hub 一个收信令循环。`stop` 置 `true` 或丢弃（`remove_hub` / `close` / 节点析构）时立刻退出并释放 `rx`。
pub(crate) async fn signal_loop(node: Weak<Node>, hub_id: String, mut rx: mpsc::Receiver<SigIn>, mut stop: watch::Receiver<bool>) {
    loop {
        if *stop.borrow() {
            return;
        }
        let m = tokio::select! {
            biased;
            r = stop.changed() => {
                if r.is_err() || *stop.borrow() {
                    return;
                }
                continue;
            }
            m = rx.recv() => m,
        };
        let Some(m) = m else { return };
        let Some(n) = node.upgrade() else { return };
        on_signal(&n, &hub_id, m);
    }
}

/// 信令的接收方（`docs/specs/link-protocol.md` §2.2、§5）：
/// - 严格版本隔离：命名 Hub（`hub_id` 非空）或多 Hub 节点强制要求 PAR2 `sig v2`（`body.hub` 必须匹配来源 Hub，
///   `mac` 按 `sig_mac_v2` 校验，阻断跨 Hub 重放与 `v1` 降级泄漏 `j`）；仅单台匿名 PAR1 Hub 允许 `v:1` 兼容解码；
/// - 验过 `mac` + `ts` 后、`SigRx::admit` 之前强制查 `ConnPolicy::check(Inbound, Relay)`，被拒不占额度、不触发 `reset_peer`。
fn on_signal(node: &Arc<Node>, source_hub: &str, mut m: SigIn) {
    let host = &node.host;
    if m.to != node.cid || !node.self_in_roster() || host.roster.state() == RosterState::Frozen {
        return;
    }
    // 校验信令来源 Hub 与 `SigIn.hub` 一致性：若 `m.hub` 非空，必须与本通道绑定的 `source_hub` 一致
    if !m.hub.is_empty() && m.hub != source_hub {
        tracing::debug!(from = %m.from, expected = %source_hub, got = %m.hub, "link: signal source hub mismatch");
        return;
    }
    let effective_hub = source_hub;
    let Ok(body) = SigBody::parse(&m.body) else { return };
    let Some(peer) = signal_peer(node, &m.from) else { return };
    let Some(kab) = node.kab(&peer) else { return };
    // 第 2 步：MAC 校验（命名 Hub 或多 Hub 节点严格要求 sig v2，拒收 v1 降级；单匿名 Hub 仅接受 sig v1）
    let hub_count = node.hub_count();
    let allow_v1 = effective_hub.is_empty() && hub_count == 1;
    let want = match &body.hub {
        Some(body_hub) => {
            if effective_hub.is_empty() || body_hub != effective_hub {
                tracing::debug!(from = %m.from, body_hub = %body_hub, src_hub = %effective_hub, "link: sig v2 hub mismatch");
                return;
            }
            crypto::sig_mac_v2(&kab, body_hub, &m.from, &node.cid, "link", &body.rid, body.ts)
        }
        None => {
            if !allow_v1 {
                tracing::debug!(
                    from = %m.from,
                    hub = %effective_hub,
                    hub_count,
                    "link: sig v1 rejected on named or multi-hub node"
                );
                return;
            }
            crypto::sig_mac(&kab, &m.from, &node.cid, "link", &body.rid, body.ts)
        }
    };
    if !crypto::ct_eq(&want, &body.mac) {
        tracing::debug!(from = %m.from, hub = %effective_hub, "link: signal mac mismatch");
        return;
    }
    // 第 3 步：时间戳窗口
    if host.clock.wall_ms().abs_diff(body.ts) > TS_WINDOW_MS {
        tracing::debug!(from = %m.from, hub = %effective_hub, "link: signal ts out of window");
        return;
    }
    // ConnPolicy 入站 Relay 检查（早于 admit_signal，被拒不占 SigRx 额度/去重表、不触发 reset_peer）
    let pi = node.peer_info(&peer);
    if !host.conn_check(&node.cid, &pi, ConnDir::Inbound, ConnStage::Relay).allow {
        tracing::debug!(from = %m.from, hub = %effective_hub, "link: inbound relay signal denied by ConnPolicy");
        return;
    }
    // 确保入队或回拨时都明确记录来源 Hub
    m.hub = effective_hub.to_owned();
    admit_signal(node, peer, body.rid, body.ts, &m);
}

/// 第 4–7 步（[`SigRx::admit`]）；通过后严格在来源 Hub（`m.hub`）上连 `role=r`。
fn admit_signal(node: &Arc<Node>, peer: LinkPeer, rid: [u8; 16], ts: u64, m: &SigIn) {
    let now = Instant::now();
    // CaughtUp 或 HomeUnreachable 下允许接通 Relay（HomeUnreachable 时 `mode:"new"` 会在握手第 4 步被拒，`mode:"resume"` 放行）
    let accept_now = matches!(node.host.roster.state(), RosterState::CaughtUp | RosterState::HomeUnreachable);
    let a = node.st().sigrx.admit(now, peer.fpr, rid, ts, accept_now, m);
    match a {
        Admit::Connect => {
            node.reset_peer(&peer.fpr, &m.hub, now);
            let Some(kab) = node.kab(&peer) else {
                node.st().sigrx.waiting_done(&peer.fpr);
                return;
            };
            let j = crypto::relay_j(&kab, &rid);
            let w = WaitingSlot { node: node.clone(), fpr: peer.fpr };
            tokio::spawn(relay_answer(node.clone(), m.hub.clone(), peer, rid, j, w));
        }
        Admit::WaitingFull => {
            tracing::debug!(from = %peer.cid, "link: two role=r already waiting for this member, signal dropped");
            node.reset_peer(&peer.fpr, &m.hub, now);
        }
        Admit::Quota => tracing::debug!(from = %peer.cid, "link: signal quota exceeded"),
        Admit::Dup | Admit::Queued | Admit::QueueDrop => {}
    }
}

fn signal_peer(node: &Arc<Node>, from: &str) -> Option<LinkPeer> {
    let peer = node.host.roster.member(from)?;
    (peer.kind.can_link() && peer.cid != node.cid && !node.host.roster.kex_clash(&peer.kex_pub)).then_some(peer)
}

struct WaitingSlot {
    node: Arc<Node>,
    fpr: Fpr,
}

impl Drop for WaitingSlot {
    fn drop(&mut self) {
        if let Some(mut st) = self.node.try_st() {
            st.sigrx.waiting_done(&self.fpr);
        }
    }
}

/// Relay 路由的响应方（`docs/specs/link-protocol.md` §2.2「响应方严格原路回连」）：严格在信令来源 Hub（`hub_id`）上连 `role=r`。
async fn relay_answer(node: Arc<Node>, hub_id: String, peer: LinkPeer, rid: [u8; 16], j: Zeroizing<[u8; 16]>, w: WaitingSlot) {
    let Some(sig) = node.hub_sig(&hub_id) else {
        tracing::debug!(peer = %peer.cid, hub = %hub_id, "link: source hub removed before relay_answer");
        return;
    };
    let host = node.host.clone();
    let tm = host.t.clone();
    let mut conn = match timeout(tm.write_timeout, sig.relay(rid, RelayRole::Responder { j: *j })).await {
        Ok(Ok(c)) => c,
        _ => return,
    };
    let paired = matches!(timeout(tm.relay_paired_wait, conn.paired()).await, Ok(Ok(())));
    drop(w);
    if !paired {
        return;
    }
    let mut t = host.wrap(relay::from_conn(conn));
    t.relay_hub = Some(hub_id);
    match hs::recv_msg(&mut t, tm.relay_header_wait).await {
        Ok(first) => hs::respond(host, t, first, RespCtx::Relay { from: peer.cid.clone(), to: node.cid.clone() }).await,
        Err(_) => t.closer.close(),
    }
}

/// 名册追平（或切至 `HomeUnreachable`）：出队此前排队的信令，复核成员状态与 `ConnPolicy::check(Inbound, Relay)`。
pub(crate) fn drain_sig_queue(node: &Arc<Node>) {
    let items = node.st().sigrx.take_queue(Instant::now());
    for q in items {
        if q.m.to != node.cid || !node.self_in_roster() || node.host.roster.state() == RosterState::Frozen {
            continue;
        }
        let Some(peer) = signal_peer(node, &q.m.from) else { continue };
        if peer.fpr != q.fpr {
            continue;
        }
        let pi = node.peer_info(&peer);
        if !node.host.conn_check(&node.cid, &pi, ConnDir::Inbound, ConnStage::Relay).allow {
            continue;
        }
        admit_signal(node, peer, q.rid, q.ts, &q.m);
    }
}

// ═════════════ QUIC ═════════════

/// QUIC 的 accept 循环（每个 `LinkHost` 一个，QUIC accept 的第 1–3 步）。
pub(crate) async fn quic_accept_loop(host: Weak<Host>) {
    let (ep, direct) = match host.upgrade().and_then(|h| Some((h.quic.as_ref()?.endpoint.clone(), h.direct.clone()?))) {
        Some(x) => x,
        None => return,
    };
    while let Some(inc) = ep.accept().await {
        let Some(h) = host.upgrade() else { return };
        let addr = canonical(inc.remote_address());
        if !direct.gate().table().in_probe_set(addr) {
            inc.ignore();
            continue;
        }
        if !inc.remote_address_validated() {
            if let Err(e) = inc.retry() {
                e.into_incoming().ignore();
            }
            continue;
        }
        let Some(slot) = h.prefirst_claim(addr.ip()) else {
            tracing::debug!(%addr, "link: quic: 2 connections from this IP before their first message");
            inc.ignore();
            continue;
        };
        if !h.preauth_ok(addr.ip()) {
            tracing::debug!(%addr, "link: quic pre-auth rate limit");
            inc.ignore();
            continue;
        }
        tokio::spawn(quic_serve(h, inc, addr, slot));
    }
}

async fn quic_serve(host: Arc<Host>, inc: quinn::Incoming, addr: SocketAddr, slot: PreFirst) {
    let tm = host.t.clone();
    let Ok(connecting) = inc.accept() else { return };
    let conn = match timeout(tm.quic_handshake, connecting).await {
        Ok(Ok(c)) => c,
        _ => return,
    };
    if quic::check_alpn(&conn).is_err() {
        conn.close(0u32.into(), b"");
        return;
    }
    let header = async {
        let (send, recv) = conn.accept_bi().await.ok()?;
        let mut t = host.wrap(quic::transport(&conn, send, recv));
        quic::watch_violations(conn.clone(), t.closer.clone());
        let first = Transport::recv(t.stream.as_mut(), &t.closer).await.ok()?;
        Some((t, first))
    };
    let r = timeout(tm.quic_header_wait, header).await;
    drop(slot);
    match r {
        Ok(Some((t, first))) => hs::respond(host, t, first, RespCtx::Quic { from: addr }).await,
        _ => conn.close(0u32.into(), b""),
    }
}

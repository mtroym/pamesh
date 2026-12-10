//! 直连接进 `LinkNode`：CTRL `cand` / `route` / `netchg` 的收发、尝试和会话的绑定、
//! `direct::rt::Direct` 报的事（拨 QUIC、发 `route`、网络变化）、「本地 IP 不在了」。
//!
//! 尝试表、打洞、STUN 都在 `direct` 里（纯状态机加一个驱动任务）；这里只做要碰会话、握手的那部分。锁照 `node/sess.rs`
//! 开头：`Direct::table` 的闭包里不拿 Link 的锁，拿着 Link 的锁时不调 `Direct::table`。

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::Node;
use super::host::Host;
use super::hs::{self, Want};
use super::sess::Sess;
use crate::direct::attempt::{CandOutcome, EndWhy, Ignore, Scope, Verdict};
use crate::direct::natcheck::Verdict as NatVerdict;
use crate::direct::punch::Via;
use crate::direct::rt::{Direct, Event};
use crate::direct::srflx::Purpose;
use crate::session::{DirectVerdict, LinkEvent, Phase, RouteId};
use crate::types::{AttemptId, ConnDir, ConnStage, Role, RouteKind};
use crate::wire::json::{CandKind, Ctrl, Mode};

/// 主控方多久看一次「该不该发起直连」（尝试表自己管 10 秒间隔、退避；这里只是免得每转一圈都去拿尝试表的锁）。
const BEGIN_EVERY: Duration = Duration::from_secs(1);

fn scope_of(node: &Node, s: &Sess) -> Scope {
    Scope { local: node.cid.clone(), peer: s.peer.fpr, sess: s.id }
}

/// 会话的计时协程每转一圈调一次（不拿着任何锁）：处理会话层报的事，按可疑要不要建 Relay，主控方该不该发起直连，
/// 会话进了结束中就结束它的尝试。
pub(crate) fn tick(node: &Arc<Node>, s: &Arc<Sess>, events: Vec<LinkEvent>) {
    let d = node.host.direct.clone();
    // 会话不在 Active 时，对方触发的事（CTRL `cand` / `route`、`netchg`、新直连的验证结论）不再交给尝试表：结束中照收 CTRL、
    // 照验证直连，交过去会给下面 `end_session` 过的会话重建按会话记的状态（以后再没人删），应答方还会为它登记一次尝试。
    // 阶段在处理事件之前看：阶段只往后走，从第一次看到不在 Active 的这一圈起（下面调 `end_session`）
    // 每一圈都丢；这一圈之前登记的、建的，由那次 `end_session` 收掉。
    let active = s.lock().phase == Phase::Active;
    for e in events {
        if !active && matches!(e, LinkEvent::Ctrl(_) | LinkEvent::PeerNetChg | LinkEvent::Direct { .. }) {
            continue;
        }
        on_link_event(node, s, d.as_ref(), e);
    }
    relay(node, s);
    let Some(d) = d else { return };
    let now = Instant::now();
    let (active, live, skip, has_open_chans) = {
        let c = s.lock();
        // 不可疑的活直连、本机管道（同一个 `LinkHost` 里的两个本地身份，本机管道优先于别的）在，就不用发起
        let skip =
            c.route_live().iter().any(|r| r.live && (r.kind == RouteKind::Pipe || (r.kind == RouteKind::Quic && r.suspect.is_none())));
        (c.phase == Phase::Active, c.has_live_route(), skip, c.open_channels() > 0)
    };
    if !active {
        // 「结束」：会话进了结束中或者结束了（对方被吊销、本端名册冻结都让会话结束）
        if !std::mem::replace(&mut s.net().ended, true) {
            let scope = scope_of(node, s);
            d.table(|t, _, now, out| t.end_session(&scope, now, out));
        }
        return;
    }
    // 有流退避缩短（`docs/specs/link-protocol.md` §6）：仅在通道开关变化或每 5 秒同步一次会话活跃态与对称 NAT 诊断，避免每个数据包都锁 `Direct` 制造 wake 风暴
    if s.role == Role::Initiator {
        let due = {
            let net = s.net();
            net.last_activity.is_none_or(|(prev_chans, _)| prev_chans != has_open_chans) || net.next_activity_sync.is_none_or(|t| now >= t)
        };
        if due {
            let scope = scope_of(node, s);
            let snap = d.snapshot();
            let local_sym = matches!(snap.nat.v4, NatVerdict::Varies { .. });
            let has_pm = snap.portmap.as_ref().is_some_and(|p| p.mapping.as_ref().is_some_and(|m| m.usable()));
            let local_sym_no_pm = local_sym && !has_pm;
            let changed = d.table_quiet(|t, _, now, _| t.set_session_activity(&scope, has_open_chans, local_sym_no_pm, now));
            if changed {
                d.wake_pump();
            }
            let mut net = s.net();
            net.last_activity = Some((has_open_chans, local_sym_no_pm));
            net.next_activity_sync = Some(now + Duration::from_secs(5));
        }
    }
    // 「主控方发起」：先过 ConnPolicy::check(Outbound, CandidateExchange)（direct == false 时跳过直连、仅走 Relay）；
    // 还没读到过网卡的不发起（候选过滤里没有本机地址集合）；名册状态不放行 `resume` 的不发起
    // （不在 CaughtUp、超过 `roster_resume_limit` 没确认过追平，或冻结：两端握手都会拒，打洞、拨号只是白白失败、记退避）
    if s.role != Role::Initiator
        || !node.host.direct_on
        || !live
        || skip
        || !d.gate().local_known()
        || !node.host.roster_allows(Mode::Resume)
    {
        return;
    }
    let dec = node.host.conn_check(&node.cid, &s.peer_info(), ConnDir::Outbound, ConnStage::CandidateExchange);
    if !dec.allow || !dec.direct {
        return;
    }
    {
        let mut net = s.net();
        if net.next_begin.is_some_and(|t| now < t) {
            return;
        }
        net.next_begin = Some(now + BEGIN_EVERY);
    }
    let scope = scope_of(node, s);
    if let Ok((a, pk)) = d.table(|t, _, now, _| t.begin(scope.clone(), now)) {
        {
            let mut net = s.net();
            net.last_activity = None;
            net.next_activity_sync = None;
        }
        tracing::debug!(sess = %s.id.short(), peer = %s.peer.cid, a = %hex::encode(&a.0[..4]), "link: direct attempt begins");
        tokio::spawn(send_cand(s.clone(), d, scope, a, pk));
    }
}

/// 可疑触发的 Relay：会话层说想建（[`Core::relay_want`](crate::session::Core::relay_want)），就交给
/// B 线的建 Relay 计划；从想建变成不想建时撤掉还没开始建的。
fn relay(node: &Arc<Node>, s: &Arc<Sess>) {
    let w = s.lock().relay_want(Instant::now());
    let was = std::mem::replace(&mut s.net().relay_wanted, w.is_some());
    match w {
        Some(w) => node.want_relay(s, w.since),
        None if was => node.unwant_relay(s),
        None => {}
    }
}

fn on_link_event(node: &Arc<Node>, s: &Arc<Sess>, d: Option<&Arc<Direct>>, e: LinkEvent) {
    #[cfg(test)]
    if let LinkEvent::Ctrl(Ctrl::Route { a, ok }) = &e {
        node.host.route_ctrls.lock().expect("route_ctrls").push((*a, *ok));
    }
    match e {
        LinkEvent::Ctrl(Ctrl::Cand { a, pk, c, why }) => on_cand(node, s, d, a, pk, c, why),
        LinkEvent::Ctrl(Ctrl::Route { a, .. }) => {
            // 应答方收到这个 `a` 的 `route`：结束这次尝试（只在同一个会话里认）
            if let Some(d) = d
                && s.role == Role::Responder
            {
                let scope = scope_of(node, s);
                d.table(|t, _, now, out| t.on_route_ctrl(&scope, &a, now, out));
            }
        }
        LinkEvent::Ctrl(_) => {}
        LinkEvent::CtrlWritten(j) => {
            // `cand` 写到路由上了：主控方的从这时等回复，应答方的从这时开始探测、计 40 秒
            if let (Some(d), Ok(Ctrl::Cand { a, .. })) = (d, Ctrl::parse(&j)) {
                match s.role {
                    Role::Initiator => d.table(|t, _, now, _| t.cand_written(&a, now)),
                    Role::Responder => d.table(|t, _, now, out| t.reply_written(&a, now, out)),
                }
            }
        }
        LinkEvent::Direct { route, verdict } => on_verdict(node, s, d, route, verdict),
        LinkEvent::PeerNetChg => {
            // 主控方收到 `netchg`：放弃进行中的、重置退避，下一圈就重新发起（10 秒间隔照样管）
            if let Some(d) = d {
                let scope = scope_of(node, s);
                if d.table(|t, _, now, out| t.peer_netchg(&scope, now, out)) {
                    s.net().next_begin = None;
                }
            }
        }
        LinkEvent::Switched { from, to, cause } => {
            tracing::debug!(sess = %s.id.short(), peer = %s.peer.cid, ?from, to, ?cause, "link: send route switched");
            // 换发送路由有切换间隔和预算，不在每包路径上；换 Hub 的才记 info，宿主不开 debug 也看得到会话改走了哪台 Hub
            let moved = s.net().send_moved(to);
            if let Some((from_hub, to_hub)) = moved {
                tracing::info!(
                    local = %node.cid,
                    peer = %s.peer.cid,
                    sess = %s.id.short(),
                    from_hub = %from_hub,
                    to_hub = %to_hub,
                    ?cause,
                    "link: relay session moved to another hub"
                );
            }
        }
        LinkEvent::Suspect { .. } | LinkEvent::WantRelay => {}
    }
}

/// 收到 `cand`：主控方收到的是回复，应答方收到的是请求。
fn on_cand(
    node: &Arc<Node>,
    s: &Arc<Sess>,
    d: Option<&Arc<Direct>>,
    a: AttemptId,
    pk: Zeroizing<[u8; 32]>,
    c: Vec<(CandKind, SocketAddr)>,
    why: Option<String>,
) {
    #[cfg(test)]
    if node.host.ignore_cand.load(std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let scope = scope_of(node, s);
    let Some(d) = d else {
        // 没有 QUIC（这个 `LinkHost` 不支持直连）：应答方回 `off`
        if s.role == Role::Responder {
            s.lock().send_ctrl(Ctrl::cand_json(a, &pk, &[], Some("off")));
        }
        return;
    };
    if s.role == Role::Initiator {
        let dec = node.host.conn_check(&node.cid, &s.peer_info(), ConnDir::Outbound, ConnStage::CandidateExchange);
        if !dec.allow || !dec.direct {
            d.table(|t, _, now, out| t.end(&scope, &a, EndWhy::Abandoned, now, out));
            return;
        }
        d.table(|t, f, now, out| t.on_reply(&scope, &a, &pk, &c, why.as_deref(), f, now, out));
        return;
    }
    let dec = node.host.conn_check(&node.cid, &s.peer_info(), ConnDir::Inbound, ConnStage::CandidateExchange);
    // 还没读到过网卡的当关着直连处理、回 `off`（令牌桶照样排在前面）：过滤挡不住对方报来的本机地址。名册状态
    // 不放行 `resume` 的也一样：本端握手会拒，接了只是白白探测、等对方拨号失败
    let enabled = node.host.direct_on && dec.allow && dec.direct && d.gate().local_known() && node.host.roster_allows(Mode::Resume);
    let peer_cid = s.peer.cid.clone();
    match d.table(|t, f, now, out| t.on_cand(&scope, &peer_cid, &a, &pk, &c, enabled, f, now, out)) {
        CandOutcome::Accepted => {
            tokio::spawn(reply_cand(s.clone(), d.clone(), scope, a, pk));
        }
        CandOutcome::Off => {
            s.lock().send_ctrl(Ctrl::cand_json(a, &pk, &[], Some("off")));
        }
        CandOutcome::Ignored(Ignore::Rate) => tracing::warn!(local = %node.cid, peer = %s.peer.cid, "link_cand_rate"),
        CandOutcome::Ignored(Ignore::DupA) => {
            tracing::warn!(local = %node.cid, peer = %s.peer.cid, a = %hex::encode(&a.0[..4]), "link_cand_dup_a")
        }
        CandOutcome::Ignored(why) => tracing::debug!(local = %node.cid, peer = %s.peer.cid, ?why, "link: cand ignored"),
    }
}

/// 主控方：收集自己的候选，发 `cand`。
async fn send_cand(s: Arc<Sess>, d: Arc<Direct>, scope: Scope, a: AttemptId, pk: Zeroizing<[u8; 32]>) {
    let c = d.candidates(Purpose::Own).await;
    // 等候选收集期间网络可能变化、会话可能结束或尝试被替换；发 `cand` 前复核该尝试仍是当前活跃尝试
    if c.is_empty() {
        // 实现口径：主控方自己一个候选都没有时不发 `cand`（格式上 `c` 空的要带 `why`，那是回复用的），按 `nopath` 失败退避
        d.table(|t, _, now, out| {
            if t.is_active(&scope, &a, Role::Initiator) {
                t.end(&scope, &a, EndWhy::NoPath, now, out);
            }
        });
        return;
    }
    if !d.table_quiet(|t, _, _, _| t.is_active(&scope, &a, Role::Initiator)) {
        return;
    }
    if !s.lock().send_ctrl(Ctrl::cand_json(a, &pk, &c, None)) {
        d.table(|t, _, now, out| t.end(&scope, &a, EndWhy::Unwritten, now, out));
    }
}

/// 应答方第 6 步：收集自己的候选（STUN 有缓存就用，没有就现查、最多等 2 秒），回 `cand`；没有候选回 `none`、结束。
async fn reply_cand(s: Arc<Sess>, d: Arc<Direct>, scope: Scope, a: AttemptId, pk: Zeroizing<[u8; 32]>) {
    let c = d.candidates(Purpose::Peer).await;
    // 等候选收集期间尝试可能被更新的 `cand` 顶掉或会话结束；已失效时不再发陈旧回复
    if c.is_empty() {
        let ended = d.table(|t, _, now, out| {
            if !t.is_active(&scope, &a, Role::Responder) {
                return false;
            }
            t.end(&scope, &a, EndWhy::NoCands, now, out);
            true
        });
        if ended {
            s.lock().send_ctrl(Ctrl::cand_json(a, &pk, &[], Some("none")));
        }
        return;
    }
    if !d.table_quiet(|t, _, _, _| t.is_active(&scope, &a, Role::Responder)) {
        return;
    }
    if !s.lock().send_ctrl(Ctrl::cand_json(a, &pk, &c, None)) {
        d.table(|t, _, now, out| t.end(&scope, &a, EndWhy::Unwritten, now, out));
    }
}

/// 主控方验证完了一条新直连（「直连优先」）：发 `route`，按 `docs/specs/link-protocol.md` §6 记退避。
fn on_verdict(node: &Arc<Node>, s: &Arc<Sess>, d: Option<&Arc<Direct>>, route: RouteId, v: DirectVerdict) {
    let Some(d) = d else { return };
    let Some((a, addr, via)) = s.net().quic.get(&route).copied() else { return };
    let (json, v) = match v {
        DirectVerdict::Ok { rtt } => (Ctrl::route_ok_json(a, addr, via.as_str(), rtt.map_or(0, |r| r.as_millis() as u64)), Verdict::Ok),
        DirectVerdict::NoPing => (Ctrl::route_fail_json(a, "noping"), Verdict::NoPing),
    };
    s.lock().send_ctrl(json);
    let scope = scope_of(node, s);
    d.table(|t, _, now, _| t.verdict(&scope, v, now));
}

fn find(h: &Host, scope: &Scope) -> Option<(Arc<Node>, Arc<Sess>)> {
    let n = h.node(&scope.local)?;
    let s = n.session(&scope.peer, &scope.sess)?;
    Some((n, s))
}

/// 每个 `LinkHost` 一个：处理 [`Direct`] 报的事。
pub(crate) async fn events(host: Weak<Host>, mut rx: mpsc::UnboundedReceiver<Event>) {
    while let Some(ev) = rx.recv().await {
        let Some(h) = host.upgrade() else { return };
        let Some(d) = h.direct.clone() else { return };
        match ev {
            Event::Dial { a, scope, addr, via } => match find(&h, &scope) {
                Some((n, s)) => {
                    tokio::spawn(async move {
                        if let Err(e) = dial(&n, &s, &scope, a, addr, via).await {
                            #[cfg(test)]
                            n.host.dial_errs.lock().expect("dial_errs").push(e.clone());
                            tracing::debug!(sess = %s.id.short(), peer = %s.peer.cid, %addr, err = %e, "link: direct dial failed");
                            d.table(|t, _, now, out| t.dial_failed(&a, addr, now, out));
                        }
                    });
                }
                None => d.table(|t, _, now, out| t.dial_failed(&a, addr, now, out)),
            },
            Event::Ended { a, scope, role, why } => {
                tracing::debug!(local = %scope.local, sess = %scope.sess.short(), a = %hex::encode(&a.0[..4]), ?role, ?why, "link: direct attempt ended");
                // 主控方：失败的发 `route` `ok:false`（成功的等新直连验证过再发，「直连优先」；网络变化放弃的、让给对方的不发）
                if role == Role::Initiator
                    && let Some(w) = why.route_why()
                    && let Some((_, s)) = find(&h, &scope)
                {
                    s.lock().send_ctrl(Ctrl::route_fail_json(a, w));
                }
            }
            Event::NetChange => net_change(&h),
        }
    }
}

/// 本机网络变了（「网络变化」的处理；`Direct` 已经按项去抖、过了令牌桶，作废了 STUN 缓存，放弃了主控方的尝试、重置了退避）：
/// 所有直连路由发探测 PING（不标可疑），调一次 `Signaling::refresh()`，会话响应方有活路由的发 `netchg`，主控方下一圈重新发起。
fn net_change(h: &Arc<Host>) {
    let now = Instant::now();
    for n in h.all_nodes() {
        n.hub_refresh();
        for s in n.sessions() {
            {
                let mut c = s.lock();
                c.on_net_change(now);
                if s.role == Role::Responder && c.phase == Phase::Active && c.has_live_route() {
                    c.send_ctrl(Ctrl::netchg_json());
                }
            }
            let mut net = s.net();
            net.next_begin = None;
            net.last_activity = None;
            net.next_activity_sync = None;
        }
    }
}

/// 主控方拨一个地址（直连升级第 3、4 步）：3 秒握手，照常握手（IKpsk2，`mode:"resume"`、`route:"quic"`、`a`）。握手完、
/// 挂上之前在尝试表里核对这次尝试还在进行并标成挂过（`try_attach`），挂上的同时记下这条直连的尝试、地址、种类（`route` CTRL
/// 用）；尝试已经结束了的以 BYE `replaced` 关掉、不挂（`hs::initiate_rid`）。失败返回原因。
///
/// 尝试结束时不去取消正在拨的协程：取消只在 `.await` 处生效，握手返回以后到挂上之间没有 `.await`，挡不住「先结束、后挂上」；
/// 挂上之前在尝试表的锁里核对才挡得住。
pub(crate) async fn dial(
    node: &Arc<Node>,
    s: &Arc<Sess>,
    scope: &Scope,
    a: AttemptId,
    addr: SocketAddr,
    via: Via,
) -> Result<RouteId, String> {
    let host = &node.host;
    let dec = host.conn_check(&node.cid, &s.peer_info(), ConnDir::Outbound, ConnStage::CandidateExchange);
    if !dec.allow || !dec.direct {
        return Err("direct denied by ConnPolicy".into());
    }
    let (Some(q), Some(d)) = (host.quic.clone(), host.direct.clone()) else { return Err("no quic".into()) };
    let psk = d.table(|t, _, _, _| t.psk(scope, &a)).ok_or("attempt gone")?;
    let (t, _conn) = q.connect(addr, host.t.quic_handshake).await.map_err(|e| format!("quic connect: {e}"))?;
    let mut t = host.wrap(t);
    // 客户端连接的本地 IP 由包装层按收包的 `dst_ip` 记（quinn 对客户端不报）
    t.local_ip = q.client_local_ip(addr);
    let qd = hs::QuicDial { scope: scope.clone(), a, psk, addr, via };
    match hs::initiate_rid(node, t, &s.peer, Want::Resume(s.clone()), Some(qd)).await {
        Ok((_, Some(rid))) => {
            #[cfg(test)]
            test_dial_pause(node).await;
            Ok(rid)
        }
        Ok((_, None)) => Err("route not attached".into()),
        Err(e) => Err(format!("quic handshake: {e:?}")),
    }
}

/// 测试（[`Host::dial_pause`]）：路由挂上以后拨号协程先停在这里，等测试放行。
#[cfg(test)]
async fn test_dial_pause(node: &Node) {
    let p = node.host.dial_pause.lock().expect("dial_pause").clone();
    if let Some(p) = p {
        let _ = p.acquire().await;
    }
}

/// 每个有 QUIC 的 `LinkHost` 一个：网卡变了（`NetEnv::changed()`）或者每 `every` 看一次，路由的本地 IP
/// 不在本机任何网卡上了，当场标可疑（不去抖、不过网络变化的令牌桶）；顺带把直连路由数报给 `Direct`（STUN 每 5 分钟重查）。
pub(crate) async fn local_ips(host: Weak<Host>, every: Duration) {
    let Some(mut rx) = host.upgrade().and_then(|h| h.env.as_ref().map(|e| e.changed())) else { return };
    let mut live = true;
    loop {
        tokio::select! {
            r = rx.changed(), if live => if r.is_err() { live = false },
            _ = tokio::time::sleep(every) => {}
        }
        let Some(h) = host.upgrade() else { return };
        check_local_ips(&h);
    }
}

fn check_local_ips(h: &Arc<Host>) {
    let (Some(env), Some(d)) = (h.env.as_ref(), h.direct.as_ref()) else { return };
    // 读失败的这一次跳过（不当成地址全没了）
    let Ok(addrs) = env.addrs() else { return };
    let ips: HashSet<IpAddr> = addrs.iter().map(|a| a.ip.to_canonical()).collect();
    let now = Instant::now();
    let mut directs = 0;
    for n in h.all_nodes() {
        for s in n.sessions() {
            let gone: Vec<RouteId> = {
                let mut net = s.net();
                let now_gone: HashSet<RouteId> =
                    net.local.iter().filter(|(_, ip)| !ips.contains(&ip.to_canonical())).map(|(r, _)| *r).collect();
                // 只报一次；IP 回来了的清掉，之后再没了再报
                net.ip_gone.retain(|r| now_gone.contains(r));
                now_gone.into_iter().filter(|r| net.ip_gone.insert(*r)).collect()
            };
            let mut c = s.lock();
            for r in gone {
                tracing::debug!(sess = %s.id.short(), peer = %s.peer.cid, route = r, "link: local ip of route gone");
                c.on_local_ip_gone(r, now);
            }
            directs += c.route_live().iter().filter(|r| r.kind == RouteKind::Quic && r.live).count();
        }
    }
    d.set_direct_routes(directs);
}

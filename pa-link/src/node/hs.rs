//! 握手核心与建路由：本机管道、多 Hub 共同选路 Relay（`docs/specs/link-protocol.md` §4）、
//! 恢复/可疑触发的 `relay_builder`、测试钩子 `inject_attempt`；入站循环（信令与 QUIC accept）在 `accept.rs`。

use bytes::Bytes;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::time::{Instant, sleep, sleep_until, timeout, timeout_at};
use zeroize::Zeroizing;

#[cfg(any(test, feature = "test-hooks"))]
use super::canonical;
use super::host::{AttemptHold, Host, RegErr, SessReserve};
use super::relay_plan::{Next, Why};
use super::sess::{Sess, bye_for};
use super::{Node, window_count};
use crate::consts::{MAX_HS_PAYLOAD, TS_WINDOW_MS, Timing};
use crate::crypto;
use crate::direct::attempt::Scope;
use crate::direct::punch::Via;
#[cfg(any(test, feature = "test-hooks"))]
use crate::error::LinkError;
use crate::error::{ChannelReset, DialError, LocalReason};
use crate::noise::{self, NoiseTransport};
use crate::session::{EndKind, Phase, RouteId};
use crate::traits::{RelayRole, SigError, Signaling};
use crate::transport::{Transport, pipe, relay};
use crate::types::{AttemptId, ConnDir, ConnStage, Fpr, Kind, LinkPeer, Role, RosterHead, RouteKind, SessId};
use crate::wire::header;
use crate::wire::json::{Ctrl, HsErr, Mode, Msg1, Msg2, SigBody, peek_version};
use crate::wire::route::{self as rf, ByeReason, RouteFrame};

// ═════════════ 小工具 ═════════════

pub(super) async fn send_msg(t: &mut Transport, msg: Bytes, limit: Duration) -> Result<(), String> {
    match timeout(limit, Transport::send(t.sink.as_mut(), &t.closer, msg)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(format!("send: {e}")),
        Err(_) => Err("send timeout".into()),
    }
}

pub(super) async fn recv_msg(t: &mut Transport, limit: Duration) -> Result<Bytes, String> {
    match timeout(limit, Transport::recv(t.stream.as_mut(), &t.closer)).await {
        Ok(Ok(m)) => Ok(m),
        Ok(Err(e)) => Err(format!("recv: {e:?}")),
        Err(_) => Err("recv timeout".into()),
    }
}

/// 还没挂进会话的路由上发 BYE、按 BYE 的原因关承载。在后台做，不拖住调用方。
fn bye_close(mut t: Transport, nt: Arc<NoiseTransport>, reason: ByeReason, tm: Arc<Timing>) {
    tokio::spawn(async move {
        if let Ok(ct) = nt.seal(&rf::encode_bye(reason.as_str())) {
            let wait = reason.waits_for_peer();
            let limit = if wait { tm.write_timeout } else { tm.bye_flush };
            let d = if wait { tm.bye_wait_peer } else { tm.bye_flush };
            if send_msg(&mut t, ct, limit).await.is_ok() {
                let _ = timeout(tm.bye_flush, t.sink.finish()).await;
                let Transport { sink, stream, closer, .. } = &mut t;
                let read_until_bye = async {
                    while let Ok(ct) = Transport::recv(stream.as_mut(), closer).await {
                        if let Ok(pt) = nt.open(&ct)
                            && matches!(rf::decode(pt), Ok(RouteFrame::Bye { .. }))
                        {
                            return;
                        }
                    }
                };
                let _ = timeout(d, async {
                    tokio::select! {
                        _ = sink.peer_closed() => {}
                        _ = read_until_bye => {}
                    }
                })
                .await;
            }
        }
        t.closer.close();
    });
}

/// 名册头的规则（握手确认之后第 1 条，发起方同一条）。`true` = 照常继续；`false` = 以 BYE `roster` 关这条路由。
fn roster_head_ok(host: &Host, peer: &LinkPeer, head: RosterHead) -> bool {
    let r = &host.roster;
    let local = r.head();
    if head.n <= local.n {
        if r.acc_at(local.n) != Some(local.acc) {
            tracing::warn!(peer = %peer.cid, n = local.n, "link: local roster inconsistent (acc_at(head.n) != head.acc)");
            return false;
        }
        match r.acc_at(head.n) {
            Some(acc) if acc == head.acc => true,
            Some(_) => {
                tracing::warn!(peer = %peer.cid, n = head.n, "link: roster fork evidence");
                r.note_fork(&peer.fpr, head);
                false
            }
            None => {
                tracing::warn!(peer = %peer.cid, n = head.n, "link: roster has no acc_at(n) for n <= head");
                false
            }
        }
    } else if peer.kind == Kind::Device {
        r.note_newer_head(&peer.fpr, head);
        false
    } else {
        true
    }
}

// ═════════════ 路由发起方 ═════════════

/// 路由发起方要建什么。
pub(crate) enum Want {
    /// 新建会话（`mode:"new"`，只能在管道或 Relay 上），带着发第 1 条之前做的会话预留（没建成就在 drop 时释放）。
    New(SessId, SessReserve),
    /// 给已有会话加一条路由（`mode:"resume"`）。
    Resume(Arc<Sess>),
}

/// 主控方拨直连（直连升级第 3、4 步）：这次尝试（作用域、`a`、`psk`），拨的地址和候选种类。
pub(crate) struct QuicDial {
    pub scope: Scope,
    pub a: AttemptId,
    pub psk: Zeroizing<[u8; 32]>,
    pub addr: SocketAddr,
    pub via: Via,
}

/// 主控方的直连挂上之前：这次尝试还在进行，才标成挂过、结束它（成功；收到回复起 25 秒，正在拨的放弃）。
/// 两件事在尝试表的同一把锁里做，和「尝试结束 → 发 `route` `ok:false`」二者只成其一。不能只看
/// `try_attach`：它只查会话最近 8 个 `a`，尝试已经到点结束了也返回 `true`（响应方确认时复核要的就是这个口径）。
fn direct_attach(host: &Host, q: &QuicDial) -> bool {
    let Some(d) = &host.direct else { return false };
    d.table(|t, _, now, out| t.is_active(&q.scope, &q.a, Role::Initiator) && t.try_attach(&q.scope, &q.a, now, out))
}

/// 路由发起方握手的结果（失败时承载已经关了）。
#[derive(Debug)]
pub(crate) enum InitErr {
    Failed(String),
    Rejected(HsErr, Vec<u64>),
    Roster,
    Revoked,
    Gone,
}

impl InitErr {
    /// 新建失败时报给 Dial 的错。
    fn into_dial(self) -> DialError {
        match self {
            InitErr::Failed(why) => DialError::Unreachable { why, retry_at: None },
            InitErr::Rejected(HsErr::Busy, _) => DialError::Busy { retry_at: None },
            InitErr::Rejected(HsErr::Roster, _) => DialError::Roster { retry_at: None },
            InitErr::Rejected(HsErr::Version, vs) => DialError::Version(vs),
            InitErr::Rejected(e, _) => DialError::Unreachable { why: format!("peer rejected: {}", e.as_str()), retry_at: None },
            InitErr::Roster => DialError::RosterNotReady,
            InitErr::Revoked => DialError::NotMember,
            InitErr::Gone => DialError::Unreachable { why: "session gone".into(), retry_at: None },
        }
    }
}

/// 路由发起方的握手。`attempt`：主控方拨直连（只和 [`Want::Resume`] 一起用）。
pub(crate) async fn initiate(
    node: &Arc<Node>,
    t: Transport,
    peer: &LinkPeer,
    want: Want,
    attempt: Option<QuicDial>,
) -> Result<Option<Arc<Sess>>, InitErr> {
    initiate_rid(node, t, peer, want, attempt).await.map(|(s, _)| s)
}

/// 同 [`initiate`]，另外返回挂上的路由（建 Relay 的协程要看它有没有进展）。
pub(crate) async fn initiate_rid(
    node: &Arc<Node>,
    mut t: Transport,
    peer: &LinkPeer,
    want: Want,
    attempt: Option<QuicDial>,
) -> Result<(Option<Arc<Sess>>, Option<RouteId>), InitErr> {
    let host = node.host.clone();
    let tm = host.t.clone();
    let roster = host.roster.clone();
    let fail = |t: &Transport, why: String| {
        t.closer.close();
        InitErr::Failed(why)
    };
    let (mode, sess, peer_inc, recv) = match &want {
        Want::New(id, _) => (Mode::New, *id, None, 0),
        Want::Resume(s) => {
            let c = s.lock();
            if c.phase != Phase::Active || c.route_count() >= c.lim.routes_per_session {
                t.closer.close();
                return Err(InitErr::Gone);
            }
            (Mode::Resume, s.id, Some(s.peer_inc), c.recv())
        }
    };
    // `mode:"new"` 必须 CaughtUp；`mode:"resume"` 在名册落后、HomeUnreachable（docs/specs/link-protocol.md §3.2）时也能继续换路由，
    // 但超过 `roster_resume_limit` 没确认过追平就拒（见 `roster_gate`）
    if !host.roster_allows(mode) {
        t.closer.close();
        return Err(InitErr::Roster);
    }
    let m1 = Msg1 {
        mode,
        sess,
        inc: node.inc,
        peer_inc,
        recv,
        route: t.kind,
        a: attempt.as_ref().map(|q| q.a),
        ts: host.clock.wall_ms(),
        roster: roster.head(),
    };
    let payload = m1.encode();
    let prologue = header::prologue(&roster.genesis(), &node.cid, &peer.cid);
    let secret = node.id.kex_secret();
    let (hs, msg1) = noise::initiator_msg1(&secret, &peer.kex_pub, &prologue, attempt.as_ref().map(|q| &q.psk), &payload)
        .map_err(|e| fail(&t, e.to_string()))?;
    drop(secret);
    let first = header::encode_route_header(&node.cid, &peer.cid, &msg1);
    send_msg(&mut t, Bytes::from(first), tm.write_timeout).await.map_err(|e| fail(&t, e))?;
    let msg2 = recv_msg(&mut t, tm.msg2_wait).await.map_err(|e| fail(&t, e))?;
    let wall_recv = host.clock.wall_ms();
    let (p2, nt) = noise::initiator_msg2(hs, &msg2).map_err(|e| fail(&t, format!("msg2: {e}")))?;
    if p2.len() > MAX_HS_PAYLOAD {
        return Err(fail(&t, "msg2 payload too long".into()));
    }
    let m2 = Msg2::parse(&p2).map_err(|e| fail(&t, format!("msg2 payload: {e}")))?;
    let (inc, peer_recv, ts, head) = match m2 {
        Msg2::Err { err, vs } => {
            t.closer.close();
            return Err(InitErr::Rejected(err, vs));
        }
        Msg2::Ok { inc, recv, ts, roster } => (inc, recv, ts, roster),
    };
    if let Want::Resume(s) = &want {
        if inc != s.peer_inc {
            return Err(fail(&t, "msg2 inc mismatch".into()));
        }
        if peer_recv > s.lock().max_written() {
            tracing::warn!(peer = %peer.cid, sess = %s.id.short(), "link_proto: msg2 recv beyond max sent");
            return Err(fail(&t, "msg2 recv beyond max sent".into()));
        }
    }
    if !node.peer_ok(peer) || !node.self_in_roster() {
        t.closer.close();
        return Err(InitErr::Revoked);
    }
    // 收到第 2 条时再按握手第 4 步复核本端名册（和响应方「确认时复核」对称）：发第 1 条到收到第 2 条之间
    // （最长 `msg2_wait`）名册可能冻结了、`new` 不再追平、`resume` 跨过了 10 分钟上限
    if !host.roster_allows(mode) {
        bye_close(t, nt, ByeReason::Roster, tm);
        return Err(InitErr::Roster);
    }
    if !roster_head_ok(&host, peer, head) {
        bye_close(t, nt, ByeReason::Roster, tm);
        return Err(InitErr::Roster);
    }
    let off_ms = wall_recv as i64 - ts as i64;
    match want {
        Want::New(id, reserve) => {
            node.note_peer_inc(peer, inc);
            let s = node.new_sess(id, Role::Initiator, peer.clone(), inc, off_ms);
            match node.register(s.clone(), reserve, None) {
                Ok(()) => {}
                Err(RegErr::Refused(r)) => {
                    bye_close(t, nt, r, tm);
                    return Err(InitErr::Rejected(HsErr::Dup, Vec::new()));
                }
                Err(RegErr::Ended(k)) => {
                    bye_close(t, nt, bye_for(&k), tm);
                    return Err(match k {
                        EndKind::Frozen => InitErr::Roster,
                        EndKind::Exit => InitErr::Gone,
                        _ => InitErr::Revoked,
                    });
                }
            }
            // 在挂入首条路由、可能立刻收到对端 BYE 作废之前清旧退避，避免 create_session 返回时反冲掉新记录的 BYE 退避。
            // 下面挂不上时返回错，`new_session` 照新建失败处理（`Gone` 报「连不上」、从第一级起重新记退避），这里不用补。
            node.reset_backoff(&peer.fpr);
            match s.attach(t, nt.clone(), true, 0, None, None) {
                Ok(id) => Ok((Some(s), Some(id))),
                Err(err) => {
                    let (t, r) = *err;
                    // 能走到这里时会话一定已经结束了：刚登记的会话没有路由，路由满了走不到；`begin_end`
                    // （去重、空闲）在没有活路由时直接结束，到不了「结束中」。这一句只是兜底，没有测试覆盖得到。
                    s.lock().end(EndKind::Lost, Instant::now());
                    s.driver.notify_one();
                    bye_close(t, nt, r, tm);
                    // `new` 没成功（路由挂进会话才算成功），按会话结束的原因报新建失败（原来报
                    // `Ok(Some(已结束的会话))`，`create_session` 当成功、不记退避，Dial 落到 `Reset(Local(Lost))`）。
                    let kind = s.lock().ended_kind.clone();
                    Err(match kind {
                        Some(EndKind::Frozen) => InitErr::Roster,
                        Some(EndKind::Revoked) => InitErr::Revoked,
                        _ => InitErr::Gone,
                    })
                }
            }
        }
        Want::Resume(s) => {
            // 主控方的直连：尝试已经结束了（到点、网络变化放弃、会话结束，或者这个 `a` 已经挂过）就不挂，以 BYE `replaced`
            // 关掉；挂上的同时登记（尝试，地址，种类）
            if let Some(q) = &attempt
                && !direct_attach(&host, q)
            {
                bye_close(t, nt, ByeReason::Replaced, tm);
                return Err(InitErr::Failed("direct attempt already ended".into()));
            }
            let a = attempt.as_ref().map(|q| q.a);
            match s.attach(t, nt.clone(), true, peer_recv, None, attempt.map(|q| (q.a, q.addr, q.via))) {
                Ok(id) => {
                    s.off_sample_at(wall_recv, ts);
                    Ok((None, Some(id)))
                }
                Err(err) => {
                    let (t, r) = *err;
                    // 直连核对过了（尝试已经按挂上结束、不会再发 `route`）却挂不上：路由满了、会话还在 Active（BYE `busy`）时
                    // 补发 `route` `ok:false`（`handshake`），对方的尝试当场结束、不用等它自己的 40 秒；不动本端退避。会话在
                    // 结束中、结束了的不发，对方的尝试随会话一起结束
                    if let Some(a) = a
                        && r == ByeReason::Busy
                    {
                        s.lock().send_ctrl(Ctrl::route_fail_json(a, "handshake"));
                    }
                    bye_close(t, nt, r, tm);
                    Err(InitErr::Gone)
                }
            }
        }
    }
}

// ═════════════ 路由响应方 ═════════════

/// 路由响应方的上下文（承载特有的检查）。
#[derive(Debug, Clone)]
pub(crate) enum RespCtx {
    Pipe,
    /// Relay：路由开头的发起方 cid 必须等于信令的 `from`、响应方 cid 必须等于信令的 `to`。
    Relay {
        from: String,
        to: String,
    },
    /// QUIC：连接的来源地址（第 3 步要它在尝试的探测地址集合里）。
    Quic {
        from: SocketAddr,
    },
}

struct PendingResume(Arc<Sess>);

impl PendingResume {
    fn new(s: &Arc<Sess>) -> Self {
        s.lock().pending_resume += 1;
        PendingResume(s.clone())
    }
}

impl Drop for PendingResume {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.try_lock() {
            c.pending_resume = c.pending_resume.saturating_sub(1);
        }
        self.0.driver.notify_one();
    }
}

/// 路由响应方：`first` 是路由上的第一条承载消息（路由开头 + Noise 第 1 条）。失败都在里面关承载、记日志。
pub(crate) async fn respond(host: Arc<Host>, t: Transport, first: Bytes, ctx: RespCtx) {
    let closer = t.closer.clone();
    if let Err(why) = respond_inner(&host, t, first, &ctx).await {
        tracing::debug!(?ctx, why, "link: inbound route refused");
        closer.close();
    }
}

async fn respond_inner(host: &Arc<Host>, mut t: Transport, first: Bytes, ctx: &RespCtx) -> Result<(), String> {
    let tm = host.t.clone();
    let lim = host.lim.clone();
    let h = header::decode_route_header(&first).ok_or("route header")?;
    let node = host.node(h.responder).ok_or("responder cid is not a local identity")?;
    if !node.self_in_roster() {
        return Err("responder identity not in roster".into());
    }
    if let RespCtx::Relay { from, to } = ctx
        && (h.initiator != from || h.responder != to)
    {
        return Err("relay: header cids differ from signal from/to".into());
    }
    let initiator = h.initiator.to_owned();
    // ── 第 1 步：发起方在册、没吊销、种类是 device / node ──
    let peer = host.roster.member(&initiator).ok_or("initiator not a member")?;
    if !peer.kind.can_link() {
        return Err("initiator kind cannot link".into());
    }
    if peer.cid == node.cid {
        return Err("initiator is this identity".into());
    }
    if node.hs_quota_full(&peer.fpr) {
        return Err("handshake quota".into());
    }
    let psk_mode = t.kind == RouteKind::Quic;
    let prologue = header::prologue(&host.roster.genesis(), &initiator, &node.cid);
    let secret = node.id.kex_secret();
    let r = noise::responder_msg1(&secret, &prologue, psk_mode, h.msg1).map_err(|e| format!("msg1: {e}"))?;
    drop(secret);
    let eph = r.remote_ephemeral;
    if !crypto::ct_eq(&r.remote_static, &peer.kex_pub) {
        return Err("static key mismatch".into());
    }
    if host.roster.kex_clash(&peer.kex_pub) {
        tracing::warn!(peer = %peer.cid, "link: kex pub clash");
        return Err("kex clash".into());
    }
    let pending = node.hs_pending_begin(&peer).ok_or("pending handshakes full")?;
    // ── 第 2 步：先只读 v ──
    if r.payload.len() > MAX_HS_PAYLOAD {
        return Err("msg1 payload too long".into());
    }
    let v = peek_version(&r.payload).map_err(|e| format!("msg1 v: {e}"))?;
    if v != 1 {
        if psk_mode {
            return Err("version mismatch on quic".into());
        }
        let (m2, _) = r.msg2(None, &Msg2::Err { err: HsErr::Version, vs: vec![1] }.encode()).map_err(|e| e.to_string())?;
        let _ = send_msg(&mut t, Bytes::from(m2), tm.write_timeout).await;
        t.closer.close();
        return Ok(());
    }
    let m1 = Msg1::parse(&r.payload).map_err(|e| format!("msg1 payload: {e}"))?;
    let wall = host.clock.wall_ms();
    if wall.abs_diff(m1.ts) > TS_WINDOW_MS {
        tracing::warn!(peer = %peer.cid, skew_ms = wall as i64 - m1.ts as i64, "link_clock_skew");
        return Err("ts out of window".into());
    }
    if host.eph_seen(&eph) {
        return Err("msg1 ephemeral replayed".into());
    }
    // ── ConnPolicy 入站检查（Dial / CandidateExchange，New 与 Resume 均强制执行、尽早拦截不泄状态）──
    let peer_info = node.peer_info(&peer);
    if !host.conn_check(&node.cid, &peer_info, ConnDir::Inbound, ConnStage::Dial).allow {
        return Err("denied by ConnPolicy (inbound dial)".into());
    }
    if psk_mode {
        let dec = host.conn_check(&node.cid, &peer_info, ConnDir::Inbound, ConnStage::CandidateExchange);
        if !dec.allow || !dec.direct {
            return Err("direct denied by ConnPolicy".into());
        }
    }
    // ── 第 3 步：route 和承载一致；QUIC 只能 resume ──
    if m1.route != t.kind {
        return Err("route kind mismatch".into());
    }
    let scope = Scope { local: node.cid.clone(), peer: peer.fpr, sess: m1.sess };
    let (psk, _hold) = if psk_mode {
        if m1.mode != Mode::Resume {
            return Err("quic: mode new".into());
        }
        let a = m1.a.ok_or("quic: no attempt id")?;
        let RespCtx::Quic { from } = ctx else { return Err("quic route without a source address".into()) };
        let direct = host.direct.clone().ok_or("quic without direct")?;
        let psk = direct.table(|t, _, _, _| t.quic_admit(&scope, &a, *from)).ok_or("quic: no attempt admits this connection")?;
        (Some(psk), Some(AttemptHold { direct, a }))
    } else {
        (None, None)
    };
    macro_rules! reject {
        ($e:expr) => {{
            let (m2, _) = r.msg2(psk.as_ref(), &Msg2::Err { err: $e, vs: vec![] }.encode()).map_err(|e| e.to_string())?;
            let _ = send_msg(&mut t, Bytes::from(m2), tm.write_timeout).await;
            t.closer.close();
            return Ok(());
        }};
    }
    // ── 第 4 步：本端名册状态检查（New 需 CaughtUp；Resume 冻结时拒，落后、HomeUnreachable 放行，超过
    //    `roster_resume_limit` 没确认过追平也拒，见 `roster_gate`）──
    if !host.roster_allows(m1.mode) {
        reject!(HsErr::Roster);
    }
    // ── 第 5、6 步 ──
    let target = match m1.mode {
        Mode::Resume => {
            let Some(s) = node.find_resume(&peer.fpr, &m1) else { reject!(HsErr::NoSess) };
            if psk_mode && s.role != Role::Responder {
                return Err("quic: route initiator is not the session initiator".into());
            }
            if m1.recv > s.lock().max_written() {
                tracing::warn!(peer = %peer.cid, sess = %s.id.short(), "link_proto: msg1 recv beyond max sent");
                return Err("msg1 recv beyond max sent".into());
            }
            Some(s)
        }
        Mode::New => {
            if node.has_sess(&peer.fpr, &m1.sess) {
                reject!(HsErr::Dup);
            }
            if node.pair_count(&peer.fpr, &m1.inc) >= lim.sessions_per_pair || !node.new_session_fits(&peer.fpr, &m1.inc) {
                reject!(HsErr::Busy);
            }
            None
        }
    };
    let my_recv = target.as_ref().map(|s| s.lock().recv()).unwrap_or(0);
    let ok = Msg2::Ok { inc: node.inc, recv: my_recv, ts: host.clock.wall_ms(), roster: host.roster.head() };
    let (m2, nt) = r.msg2(psk.as_ref(), &ok.encode()).map_err(|e| e.to_string())?;
    send_msg(&mut t, Bytes::from(m2), tm.write_timeout).await?;

    // ── 待确认──
    let _pending = target.as_ref().map(PendingResume::new);
    let ct = recv_msg(&mut t, tm.confirm_wait).await.map_err(|e| format!("confirm: {e}"))?;
    let pt = nt.open(&ct).map_err(|_| "confirm: undecryptable")?;
    let f = rf::decode(pt).map_err(|e| format!("confirm: bad route frame {e:?}"))?;
    if matches!(f, RouteFrame::Bye { .. }) {
        return Err("confirm: first transport message is BYE".into());
    }
    drop(pending);

    // ── 确认时复核 ──
    let bye = |t: Transport, reason: ByeReason| {
        bye_close(t, nt.clone(), reason, tm.clone());
    };
    if !node.peer_ok(&peer) || !node.self_in_roster() {
        bye(t, ByeReason::Revoked);
        return Ok(());
    }
    if !host.roster_allows(m1.mode) {
        bye(t, ByeReason::Roster);
        return Ok(());
    }
    let mut reserved: Option<SessReserve> = None;
    match &target {
        Some(_) => {
            let Some(s) = node.find_resume(&peer.fpr, &m1).filter(|s| s.lock().phase == Phase::Active) else {
                bye(t, ByeReason::Lost);
                return Ok(());
            };
            if s.lock().route_count() >= lim.routes_per_session {
                bye(t, ByeReason::Busy);
                return Ok(());
            }
            if let Some(a) = m1.a.filter(|_| psk_mode)
                && let Some(d) = &host.direct
                && !d.table(|tb, _, now, out| tb.try_attach(&scope, &a, now, out))
            {
                bye(t, ByeReason::Busy);
                return Ok(());
            }
        }
        None => {
            if node.has_sess(&peer.fpr, &m1.sess) {
                bye(t, ByeReason::Lost);
                return Ok(());
            }
            if node.pair_count(&peer.fpr, &m1.inc) >= lim.sessions_per_pair {
                bye(t, ByeReason::Busy);
                return Ok(());
            }
            let Some(r) = node.reserve_new_session(&peer.fpr, &m1.inc) else {
                bye(t, ByeReason::Busy);
                return Ok(());
            };
            reserved = Some(r);
        }
    }

    // ── 确认之后 ──
    host.eph_insert(eph);
    node.count_handshake(&peer.fpr);
    if !roster_head_ok(host, &peer, m1.roster) {
        drop(reserved);
        bye(t, ByeReason::Roster);
        return Ok(());
    }
    let off_ms = wall as i64 - m1.ts as i64;
    match target {
        None => {
            let Some(reserve) = reserved.take() else { return Err("new: no session reserve".into()) };
            let s = node.new_sess(m1.sess, Role::Responder, peer.clone(), m1.inc, off_ms);
            match node.register(s.clone(), reserve, Some(lim.sessions_per_pair)) {
                Ok(()) => {}
                Err(RegErr::Refused(r)) => {
                    bye(t, r);
                    return Ok(());
                }
                Err(RegErr::Ended(k)) => {
                    bye(t, bye_for(&k));
                    return Ok(());
                }
            }
            if let Err(err) = s.attach(t, nt.clone(), false, 0, Some(f), None) {
                let (t, r) = *err;
                // 能走到这里时会话一定已经结束了：刚登记的会话没有路由，路由满了走不到；`begin_end`（空闲）
                // 在没有活路由时直接结束，到不了「结束中」。这一句只是兜底，没有测试覆盖得到。
                s.lock().end(EndKind::Lost, Instant::now());
                s.driver.notify_one();
                bye(t, r);
                // 会话没建成：和上面 `RegErr` 两条路一样直接返回，不做确认之后第 4 条（原来照走
                // `note_peer_inc`，按这个没建成的会话的实例号结束对方旧实例的会话）
                return Ok(());
            }
        }
        Some(s) => {
            if let Err(err) = s.attach(t, nt.clone(), false, m1.recv, Some(f), None) {
                let (t, r) = *err;
                bye(t, r);
                return Ok(());
            }
            s.off_sample_at(wall, m1.ts);
        }
    }
    node.note_peer_inc(&peer, m1.inc);
    Ok(())
}

// ═════════════ 建路由：本机管道、多 Hub 共同选路 Relay ═════════════

/// 本机管道：对端是同一个 `LinkHost` 的另一个本地身份。
fn pipe_route(node: &Arc<Node>, peer: &LinkPeer) -> Option<Transport> {
    let host = node.host.clone();
    host.node(&peer.cid)?;
    let (a, b) = pipe::pair();
    let (a, mut b) = (host.wrap(a), host.wrap(b));
    tokio::spawn(async move {
        match recv_msg(&mut b, host.t.msg2_wait).await {
            Ok(first) => respond(host, b, first, RespCtx::Pipe).await,
            Err(_) => b.closer.close(),
        }
    });
    Some(a)
}

/// 在指定的一台 Hub 上发起一次 Relay 配对（Relay 严格连向当前选中的 Hub；非空 `hub_id` 走 PAR2 `sig v2` 绑定 `hub` 入 `mac`）。
async fn relay_route_on_hub(
    node: &Arc<Node>,
    peer: &LinkPeer,
    hub_id: &str,
    sig: &Arc<dyn Signaling>,
    kab: &[u8; 32],
) -> Result<Transport, String> {
    let host = &node.host;
    let tm = &host.t;
    let rid: [u8; 16] = crypto::random();
    let j = crypto::relay_j(kab, &rid);
    let jh = crypto::relay_jh(&j);
    let mut conn = match timeout(tm.write_timeout, sig.relay(rid, RelayRole::Initiator { jh })).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => return Err(format!("relay connect ({hub_id}): {e}")),
        Err(_) => return Err(format!("relay connect timeout ({hub_id})")),
    };
    let ts = host.clock.wall_ms();
    let body = if hub_id.is_empty() {
        let mac = crypto::sig_mac(kab, &node.cid, &peer.cid, "link", &rid, ts);
        SigBody::v1(rid, ts, mac).encode()
    } else {
        let mac = crypto::sig_mac_v2(kab, hub_id, &node.cid, &peer.cid, "link", &rid, ts);
        SigBody::v2(hub_id.to_owned(), rid, ts, mac).encode()
    };
    let deadline = Instant::now() + tm.relay_paired_wait;
    let r = {
        let send = sig.sig(&peer.cid, Bytes::from(body));
        let paired = conn.paired();
        tokio::pin!(send, paired);
        timeout_at(deadline, async {
            let mut acked = false;
            loop {
                tokio::select! {
                    r = &mut send, if !acked => match r {
                        Ok(n) if n > 0 => acked = true,
                        Ok(_) => return Err("signal not delivered (n:0)".to_string()),
                        Err(SigError::Stalled) => {
                            node.hub_refresh_one(hub_id);
                            return Err("signal: sig_ack stalled, mailbox refreshed".to_string());
                        }
                        Err(e) => return Err(format!("signal: {e}")),
                    },
                    r = &mut paired => return r.map_err(|e| format!("relay pairing: {e}")),
                }
            }
        })
        .await
    };
    match r {
        Ok(Ok(())) => {
            let mut t = host.wrap(relay::from_conn(conn));
            t.relay_hub = Some(hub_id.to_owned());
            Ok(t)
        }
        Ok(Err(e)) => Err(e),
        Err(_) => Err("relay pairing timeout".into()),
    }
}

/// 在指定候选 Hub 列表上按序尝试 Relay 建路；`record_fail` 为 `false` 时（如高优回切试探）不污染 Hub 失败降权表。
pub(crate) async fn relay_route_candidates(
    node: &Arc<Node>,
    peer: &LinkPeer,
    mode: Mode,
    candidates: Vec<(String, Arc<dyn Signaling>)>,
    record_fail: bool,
) -> Result<Transport, String> {
    let host = &node.host;
    if !node.self_in_roster() {
        return Err("local identity not in roster".into());
    }
    if !node.peer_ok(peer) {
        return Err("peer not in roster".into());
    }
    if !host.roster_allows(mode) {
        return Err("roster not caught up".into());
    }
    let pi = node.peer_info(peer);
    if !host.conn_check(&node.cid, &pi, ConnDir::Outbound, ConnStage::Relay).allow {
        return Err("denied by ConnPolicy (relay)".into());
    }
    let kab = node.kab(peer).ok_or("k_ab: low-order peer key")?;
    let mut last_err = String::from("no candidate hub");
    for (hub_id, sig) in candidates {
        match relay_route_on_hub(node, peer, &hub_id, &sig, &kab).await {
            Ok(t) => {
                node.note_hub_ok(&hub_id, peer.fpr);
                return Ok(t);
            }
            Err(e) => {
                tracing::debug!(peer = %peer.cid, hub = %hub_id, err = %e, "link: relay attempt on hub failed, trying next");
                if record_fail {
                    node.note_hub_fail(&hub_id, peer.fpr, &peer.cid);
                }
                last_err = e;
            }
        }
    }
    Err(last_err)
}

/// Relay 路由的发起方（`docs/specs/link-protocol.md` §4）：
/// 1. 检查本地/对端在册、名册状态（`New` 需 `CaughtUp`，`Resume` 允许 `Behind`、`HomeUnreachable`）与 `ConnPolicy::check(Outbound, Relay)`；
/// 2. 经 `select_relay_hubs` 按 `who` 选候选 Hub：健康的在前、共同 Hub 先于回退 Hub（细则见该函数文档），共同 Hub 之间按
///    `hub_sort_key` 排（实际是先区域、再登记顺序，`rtt_ms` 是预留字段，见 `docs/specs/link-protocol.md` §4）；
/// 3. 按序尝试，Hub 相关失败立即无退避换下一台候选 Hub，全部耗尽才返回错误触发退避。
pub(crate) async fn relay_route(node: &Arc<Node>, peer: &LinkPeer, mode: Mode) -> Result<Transport, String> {
    let candidates = node.select_relay_hubs(peer).await?;
    relay_route_candidates(node, peer, mode, candidates, true).await
}

/// 给对端建一条能新建 / 恢复会话的路由：先查 `ConnPolicy::check(Outbound, Dial)`，对端是本机的另一个本地身份就走管道，否则走 Relay。
async fn dial_route(node: &Arc<Node>, peer: &LinkPeer, mode: Mode) -> Result<Transport, String> {
    let pi = node.peer_info(peer);
    if !node.host.conn_check(&node.cid, &pi, ConnDir::Outbound, ConnStage::Dial).allow {
        return Err("denied by ConnPolicy (outbound dial)".into());
    }
    match pipe_route(node, peer) {
        Some(t) => Ok(t),
        None => relay_route(node, peer, mode).await,
    }
}

/// 新建会话（没有可用会话才新建）。预留在发第 1 条之前。
pub(crate) async fn create_session(node: &Arc<Node>, peer: &LinkPeer) -> Result<Arc<Sess>, DialError> {
    for _ in 0..3 {
        let Some(reserve) = node.host.reserve_session(&peer.fpr) else { return Err(DialError::Busy { retry_at: None }) };
        let t = match dial_route(node, peer, Mode::New).await {
            Ok(t) => t,
            Err(why) => return Err(DialError::Unreachable { why, retry_at: None }),
        };
        match initiate(node, t, peer, Want::New(SessId(crypto::random()), reserve), None).await {
            Ok(Some(s)) => return Ok(s),
            Ok(None) => return Err(DialError::Reset(ChannelReset::Local(LocalReason::Lost))),
            Err(InitErr::Rejected(HsErr::Dup, _)) => continue,
            Err(other) => return Err(other.into_dial()),
        }
    }
    Err(DialError::Unreachable { why: "sess collided 3 times".into(), retry_at: None })
}

// ═════════════ 建 Relay 路由 ═════════════

pub(crate) async fn relay_builder(node: Arc<Node>, s: Arc<Sess>) {
    let lived_after = s.plan().lived_after();
    let mut lived: Option<(RouteId, Instant)> = None;
    loop {
        let wake = s.plan_wake.notified();
        tokio::pin!(wake);
        wake.as_mut().enable();
        let (ended, active) = {
            let c = s.lock();
            (c.is_ended(), c.phase == Phase::Active)
        };
        if ended || !active {
            s.building.store(false, Ordering::SeqCst);
            return;
        }
        let now = Instant::now();
        if let Some((rid, at)) = lived
            && now >= at + lived_after
        {
            lived = None;
            let alive = s.lock().route_state(rid).is_some_and(|(live, _, _)| live);
            if alive {
                s.plan().lived();
            }
        }
        let lived_at = lived.map(|(_, at)| at + lived_after);
        let next = s.plan().next(now);
        match next {
            Next::Start(why) => {
                if why == Why::Suspect {
                    let from_core = s.net().relay_wanted;
                    if !s.lock().relay_started(now) && from_core {
                        s.plan().unwant();
                        s.net().relay_wanted = false;
                        continue;
                    }
                }
                s.plan().started(why, now);
                match build_one(&node, &s, why).await {
                    Built::Ok(rid, at) => {
                        let now = Instant::now();
                        s.plan().built(why, now);
                        if why == Why::Suspect {
                            lived = Some((rid, at));
                        }
                    }
                    Built::Skip => {
                        s.plan().failback_skipped();
                    }
                    Built::Failed(e) => {
                        tracing::debug!(sess = %s.id.short(), peer = %s.peer.cid, ?why, err = %e, "link: relay route attempt failed");
                        s.plan().failed(Instant::now());
                    }
                    Built::NoSess => {
                        tracing::debug!(sess = %s.id.short(), peer = %s.peer.cid, "link: resume got nosess, session voided");
                        s.lock().end(EndKind::Lost, Instant::now());
                        s.driver.notify_one();
                    }
                }
            }
            Next::Wait(at) => {
                let at = lived_at.map_or(at, |l| l.min(at));
                tokio::select! {
                    _ = sleep_until(at) => {}
                    _ = &mut wake => {}
                }
            }
            Next::Idle => {
                if let Some(at) = lived_at {
                    tokio::select! {
                        _ = sleep_until(at) => {}
                        _ = &mut wake => {}
                    }
                    continue;
                }
                s.building.store(false, Ordering::SeqCst);
                if matches!(s.plan().next(Instant::now()), Next::Idle) || s.building.swap(true, Ordering::SeqCst) {
                    return;
                }
            }
        }
    }
}

enum Built {
    Ok(RouteId, Instant),
    Skip,
    Failed(String),
    NoSess,
}

async fn build_one(node: &Arc<Node>, s: &Arc<Sess>, why: Why) -> Built {
    let t = if why == Why::Failback {
        let pi = node.peer_info(&s.peer);
        if !node.host.conn_check(&node.cid, &pi, ConnDir::Outbound, ConnStage::Dial).allow {
            return Built::Failed("denied by ConnPolicy (outbound dial)".into());
        }
        let cands = match node.select_failback_hubs(s).await {
            Ok(c) if c.is_empty() => return Built::Skip,
            Ok(c) => c,
            Err(e) => return Built::Failed(e),
        };
        match relay_route_candidates(node, &s.peer, Mode::Resume, cands, false).await {
            Ok(t) => t,
            Err(e) => return Built::Failed(e),
        }
    } else {
        match dial_route(node, &s.peer, Mode::Resume).await {
            Ok(t) => t,
            Err(e) => return Built::Failed(e),
        }
    };
    let rid = match initiate_rid(node, t, &s.peer, Want::Resume(s.clone()), None).await {
        Ok((_, Some(rid))) => rid,
        Ok((_, None)) => return Built::Failed("route not attached".into()),
        Err(InitErr::Rejected(HsErr::NoSess, _)) => return Built::NoSess,
        Err(e) => return Built::Failed(format!("{e:?}")),
    };
    loop {
        let st = {
            let c = s.lock();
            if c.is_ended() {
                return Built::Failed("session ended".into());
            }
            c.route_state(rid)
        };
        match st {
            Some((true, at, true)) => return Built::Ok(rid, at),
            Some((true, _, false)) => sleep(Duration::from_millis(20)).await,
            _ => return Built::Failed("route died before its first progress".into()),
        }
    }
}

/// 测试钩子：两端各登记一次尝试，主控方直连拨号。
#[cfg(any(test, feature = "test-hooks"))]
pub(crate) async fn inject_attempt(
    node: &Arc<Node>,
    peer: &Fpr,
    sess: SessId,
    a: [u8; 8],
    pk: [u8; 32],
    peer_addr: SocketAddr,
) -> Result<(), LinkError> {
    let host = node.host.clone();
    let direct = host.direct.clone().ok_or(LinkError::NoQuic)?;
    let s = node.session(peer, &sess).ok_or(LinkError::NoSession)?;
    let scope = Scope { local: node.cid.clone(), peer: s.peer.fpr, sess };
    direct.table(|t, _, now, out| t.inject(scope.clone(), s.role, a, pk, peer_addr, now, out));
    if s.role != Role::Initiator {
        return Ok(());
    }
    super::direct::dial(node, &s, &scope, AttemptId(a), canonical(peer_addr), crate::direct::punch::Via::Host)
        .await
        .map(|_| ())
        .map_err(LinkError::Failed)
}

// ═════════════ Node 上握手要用的查询 ═════════════

impl Node {
    /// 握手额度满了没有（每（本地身份，对端）每分钟 20 次）。
    pub(crate) fn hs_quota_full(&self, peer: &Fpr) -> bool {
        let now = Instant::now();
        let mut st = self.st();
        let q = st.hs_quota.entry(*peer).or_default();
        window_count(q, now, self.host.t.rate_window) >= self.host.lim.handshakes_per_peer
    }

    pub(crate) fn count_handshake(&self, peer: &Fpr) {
        self.st().hs_quota.entry(*peer).or_default().push_back(Instant::now());
    }

    /// 开始一个「等确认的握手」。
    pub(crate) fn hs_pending_begin(self: &Arc<Self>, peer: &LinkPeer) -> Option<super::host::HsPending> {
        let lim = &self.host.lim;
        let mut st = self.st();
        if st.hs_pending.get(&peer.fpr).copied().unwrap_or(0) >= lim.hs_pending_per_peer {
            tracing::warn!(peer = %peer.cid, limit = "per_peer", "link_hs_pending_full");
            return None;
        }
        let mut hst = self.host.st();
        if hst.hs_pending >= lim.hs_pending_total {
            tracing::warn!(peer = %peer.cid, limit = "per_host", "link_hs_pending_full");
            return None;
        }
        hst.hs_pending += 1;
        drop(hst);
        *st.hs_pending.entry(peer.fpr).or_default() += 1;
        Some(super::host::HsPending { node: self.clone(), peer: peer.fpr })
    }

    /// resume 找会话（握手第 5 步）。
    pub(crate) fn find_resume(&self, peer: &Fpr, m1: &Msg1) -> Option<Arc<Sess>> {
        let s = self.st().sessions.get(&(*peer, m1.sess)).cloned()?;
        (s.peer_inc == m1.inc && m1.peer_inc == Some(self.inc) && !s.lock().is_ended()).then_some(s)
    }

    pub(crate) fn has_sess(&self, peer: &Fpr, sess: &SessId) -> bool {
        self.st().sessions.contains_key(&(*peer, *sess))
    }

    pub(crate) fn pair_count(&self, peer: &Fpr, inc: &crate::types::Inc) -> usize {
        super::pair_count_in(&self.st(), peer, inc)
    }
}

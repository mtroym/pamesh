//! 出站拨号（`dial`）、会话复用选择（`pick`）、单飞新建会话与通道打开守卫（`ConnPolicy`、`HomeUnreachable`）。

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::{oneshot, watch};
use tokio::time::{Instant, timeout_at};

use super::hs;
use super::sess::{Channel, Sess};
use super::{Backoff, Node};
use crate::consts::MAX_JSON_BLOB;
use crate::error::{ChannelReset, DialError, InvalidArg, LocalReason};
use crate::session::chan::OpenOutcome;
use crate::session::{DialSlot, EndKind, OpenErr, VoidBy};
use crate::types::{ConnDir, ConnStage, Fpr, LinkPeer, RosterState};
use crate::wire::json::Mode;
use crate::wire::route::ByeReason;

impl Node {
    pub(super) fn fail_backoff(&self, peer: Fpr, err: DialError) -> DialError {
        let now = Instant::now();
        let sched = &self.host.t.new_backoff;
        let mut st = self.st();
        let step = st.backoff.get(&peer).map(|b| b.step + 1).unwrap_or(0);
        let d = sched.get(step).or(sched.last()).copied().unwrap_or(Duration::from_secs(2));
        let err = err.with_retry_at(now + d);
        st.backoff.insert(peer, Backoff { step, until: now + d, err: err.clone() });
        err
    }

    pub(super) fn reset_backoff(&self, peer: &Fpr) {
        self.st().backoff.remove(peer);
    }

    /// 选会话：没在结束中的、有活路由或在恢复窗口里的；有活路由的优先，再按主控方 cid、`sess` 的字节序。
    fn pick(&self, peer: &Fpr) -> Option<Arc<Sess>> {
        let st = self.st();
        type Pick = (bool, Vec<u8>, [u8; 16], Arc<Sess>);
        let mut best: Option<Pick> = None;
        for s in st.sessions.values().filter(|s| &s.peer.fpr == peer) {
            let (avail, live) = {
                let c = s.lock();
                (c.available(), c.has_live_route())
            };
            if !avail {
                continue;
            }
            let key = (!live, s.ctl_cid.as_bytes().to_vec(), s.id.0);
            if best.as_ref().is_none_or(|b| (b.0, &b.1, &b.2) > (key.0, &key.1, &key.2)) {
                best = Some((key.0, key.1, key.2, s.clone()));
            }
        }
        best.map(|b| b.3)
    }

    // ═════════════ Dial（ConnPolicy、HomeUnreachable）═════════════

    /// 拨号之前的基础成员、策略与名册状态检查（`HomeUnreachable` 下允许复用已有会话，但拒绝新建 `mode:"new"`）。
    fn pre_dial(&self, peer_cid: &str) -> Result<(LinkPeer, RosterState), DialError> {
        let peer = self.host.roster.member(peer_cid).ok_or(DialError::NotMember)?;
        if !peer.kind.can_link() {
            return Err(DialError::WrongKind);
        }
        if peer.cid == self.cid {
            return Err(DialError::SelfDial);
        }
        if self.host.roster.kex_clash(&peer.kex_pub) {
            return Err(DialError::KexClash);
        }
        if !self.self_in_roster() {
            return Err(DialError::LocalRevoked);
        }
        let state = self.host.roster.state();
        if matches!(state, RosterState::Behind | RosterState::Frozen) {
            return Err(DialError::RosterNotReady);
        }
        // ConnPolicy::check（出站 Dial 强制生效；拒则返回 Rejected("denied")，pa-gate 映射为 GateError::Denied）
        let pi = self.peer_info(&peer);
        if !self.host.conn_check(&self.cid, &pi, ConnDir::Outbound, ConnStage::Dial).allow {
            return Err(DialError::Rejected("denied".into()));
        }
        Ok((peer, state))
    }

    pub(super) async fn dial(
        self: &Arc<Self>,
        peer_cid: &str,
        service: &str,
        params: &[u8],
        dial_timeout: Duration,
    ) -> Result<Channel, DialError> {
        let deadline = Instant::now() + dial_timeout;
        if !crate::wire::sess::valid_service_name(service.as_bytes()) {
            return Err(DialError::Invalid(InvalidArg::ServiceName));
        }
        if params.len() > MAX_JSON_BLOB {
            return Err(DialError::Invalid(InvalidArg::ParamsTooLong));
        }
        if !crate::wire::sess::valid_json_blob(params) {
            return Err(DialError::Invalid(InvalidArg::ParamsNotJson));
        }
        let mut retried = false;
        loop {
            if self.closed.load(Ordering::SeqCst) {
                return Err(DialError::Closed);
            }
            let (peer, state) = self.pre_dial(peer_cid)?;
            let s = match self.pick(&peer.fpr) {
                Some(s) => s,
                None => {
                    // 要新建就是要发 mode:"new" 的握手，按握手闸门判（HomeUnreachable、名册报 CaughtUp 但要求拦握手
                    // 的那两种都拒，见 `docs/specs/link-protocol.md` §3.2「只拦握手」；不白问 Hub、建 Relay）；已有会话在上面直接复用开新通道，不经过这里
                    if state != RosterState::CaughtUp || !self.host.roster_allows(Mode::New) {
                        return Err(DialError::RosterNotReady);
                    }
                    let r = self.new_session(&peer, deadline).await;
                    match self.pick(&peer.fpr) {
                        Some(s) => s,
                        None => {
                            return Err(match r {
                                Err(e) => e,
                                Ok(created) => {
                                    // 若新建会话在 pick 前即被对端 BYE 作废，先幂等补记退避，避免 driver 的 Effect::Ended 尚未执行导致误退回 Reset(Lost)
                                    self.note_void(&created);
                                    match self.pre_dial(peer_cid) {
                                        Err(e) => e,
                                        Ok((_, RosterState::HomeUnreachable)) => DialError::RosterNotReady,
                                        Ok(_) => {
                                            let now = Instant::now();
                                            if let Some(b) = self.st().backoff.get(&peer.fpr)
                                                && b.until > now
                                            {
                                                b.err.clone()
                                            } else {
                                                DialError::Reset(ChannelReset::Local(LocalReason::Lost))
                                            }
                                        }
                                    }
                                }
                            });
                        }
                    }
                }
            };
            match self.open_on(&s, service, params, deadline).await {
                Ok(ch) => return Ok(ch),
                Err(OpenFail::Final(e)) => return Err(e),
                Err(OpenFail::Retry(e)) => {
                    if self.closed.load(Ordering::SeqCst) {
                        return Err(DialError::Closed);
                    }
                    if retried {
                        return Err(e);
                    }
                    retried = true;
                }
            }
        }
    }

    /// 等新建（同一对端同一时间一个，别的 Dial 等它的结果）。
    async fn new_session(self: &Arc<Self>, peer: &LinkPeer, deadline: Instant) -> Result<Arc<Sess>, DialError> {
        let mut rx = {
            let mut st = self.st();
            if let Some(rx) = st.new_inflight.get(&peer.fpr) {
                rx.clone()
            } else {
                if let Some(b) = st.backoff.get(&peer.fpr)
                    && b.until > Instant::now()
                {
                    return Err(b.err.clone());
                }
                let (tx, rx) = watch::channel(None);
                st.new_inflight.insert(peer.fpr, rx.clone());
                let n = self.clone();
                let p = peer.clone();
                tokio::spawn(async move {
                    let r = hs::create_session(&n, &p).await;
                    let r = match r {
                        Ok(s) => Ok(s),
                        Err(e) if matches!(e, DialError::Busy { .. } | DialError::Roster { .. } | DialError::Unreachable { .. }) => {
                            Err(n.fail_backoff(p.fpr, e))
                        }
                        Err(e) => Err(e),
                    };
                    n.st().new_inflight.remove(&p.fpr);
                    let _ = tx.send(Some(r));
                });
                rx
            }
        };
        let wait = async {
            loop {
                if let Some(r) = rx.borrow_and_update().clone() {
                    return r;
                }
                if rx.changed().await.is_err() {
                    return Err(DialError::Closed);
                }
            }
        };
        timeout_at(deadline, wait).await.map_err(|_| DialError::Timeout)?
    }

    async fn open_on(self: &Arc<Self>, s: &Arc<Sess>, service: &str, params: &[u8], deadline: Instant) -> Result<Channel, OpenFail> {
        use OpenFail::{Final, Retry};
        let host = self.host.clone();
        let peer = s.peer.fpr;
        let mut guard = OpenGuard::new(self, s);
        let open = std::future::poll_fn(|cx| {
            let g = &mut guard;
            let mut reserve = || host.reserve(&peer, host.lim.channel_reserve);
            g.s.lock().poll_open_slot(cx, service, params, &mut g.st, &mut reserve)
        });
        let r = timeout_at(deadline, open).await;
        let (ch, rx): (u32, oneshot::Receiver<OpenOutcome>) = match r {
            Err(_) => return Err(Final(DialError::Timeout)),
            Ok(Err(e)) => {
                drop(guard);
                return Err(match e {
                    OpenErr::Limit => Final(DialError::Rejected("limit".into())),
                    OpenErr::Busy => Final(DialError::Busy { retry_at: None }),
                    OpenErr::Invalid => Final(DialError::Invalid(InvalidArg::ParamsTooLong)),
                    OpenErr::Unavailable(r) => {
                        self.note_void(s);
                        Retry(DialError::Reset(ChannelReset::Local(r)))
                    }
                });
            }
            Ok(Ok(v)) => v,
        };
        drop(guard);
        let mut cg = ChanGuard { s, ch, armed: true };
        let out = timeout_at(deadline, rx).await;
        match out {
            Err(_) => Err(Final(DialError::Timeout)),
            Ok(Err(_)) => Err(Final(DialError::Reset(ChannelReset::Local(LocalReason::Lost)))),
            Ok(Ok(OpenOutcome::Accepted(result))) => {
                cg.armed = false;
                Ok(Channel::new(s.clone(), ch, service.to_owned(), result))
            }
            Ok(Ok(OpenOutcome::Rejected { reason, retry })) => {
                Err(if retry { Retry(DialError::Rejected(reason)) } else { Final(DialError::Rejected(reason)) })
            }
            Ok(Ok(OpenOutcome::Reset(r))) => Err(Final(DialError::Reset(r))),
            Ok(Ok(OpenOutcome::Unsent(r))) => {
                self.note_void(s);
                Err(Retry(DialError::Reset(r)))
            }
        }
    }

    pub(super) fn note_void(&self, s: &Sess) {
        let kind = s.lock().ended_kind.clone();
        let Some(EndKind::Void(by)) = kind else { return };
        if s.void_noted.swap(true, Ordering::SeqCst) {
            return;
        }
        let err = match by {
            VoidBy::Bye(Some(ByeReason::Busy)) => DialError::Busy { retry_at: None },
            VoidBy::Bye(Some(ByeReason::Roster)) => DialError::Roster { retry_at: None },
            other => DialError::Unreachable { why: format!("new session voided before confirmation ({other:?})"), retry_at: None },
        };
        self.fail_backoff(s.peer.fpr, err);
    }
}

struct OpenGuard<'a> {
    node: &'a Node,
    s: &'a Arc<Sess>,
    st: DialSlot,
}

impl<'a> OpenGuard<'a> {
    fn new(node: &'a Node, s: &'a Arc<Sess>) -> Self {
        s.lock().dial_begin();
        OpenGuard { node, s, st: DialSlot::default() }
    }
}

impl Drop for OpenGuard<'_> {
    fn drop(&mut self) {
        if self.st.reserved {
            self.node.host.release(&self.s.peer.fpr, self.node.host.lim.channel_reserve);
        }
        if let Some(mut c) = self.s.try_lock() {
            c.dial_end(self.st.slot);
        }
        self.s.driver.notify_one();
    }
}

struct ChanGuard<'a> {
    s: &'a Arc<Sess>,
    ch: u32,
    armed: bool,
}

impl Drop for ChanGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            if let Some(mut c) = self.s.try_lock() {
                c.local_reset(self.ch, "");
                c.handle_dropped(self.ch);
            }
            self.s.driver.notify_one();
        }
    }
}

enum OpenFail {
    Retry(DialError),
    Final(DialError),
}

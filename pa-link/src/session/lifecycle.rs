//! 路由挂接/关闭、会话恢复、结束流程与系统睡眠恢复。

use bytes::Bytes;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;

use super::chan::{ChanState, EndCause};
use super::live::{probe_after, q_margin};
use super::pending::Pending;
use super::route::{CloseMode, Route, RouteId, RouteStatus, Small, Verify};
use super::sleep::SleepWatch;
use super::{Closing, Core, Effect, EndKind, Gone, Loss, Phase, QUEUE_REAL_SILENCE, VoidBy, truncate_utf8};
use crate::consts::*;
use crate::error::LocalReason;
use crate::transport::TransportCloser;
use crate::types::{Role, RouteKind};
use crate::wire::route::ByeReason;

impl Core {
    // ═════════════ 路由 ═════════════

    /// 挂上一条路由（握手确认之后第 2 步）。`peer_recv` 是对方握手载荷里的 `recv`，当作一次确认
    /// （调用方已经查过 `peer_recv <= max_written()`）。
    pub fn attach_route(
        &mut self,
        kind: RouteKind,
        closer: Arc<TransportCloser>,
        we_initiated: bool,
        peer_recv: u64,
        now: Instant,
    ) -> (RouteId, Arc<Notify>) {
        self.sleep_sync(now);
        let id = self.next_route_id;
        self.next_route_id += 1;
        let notify = Arc::new(Notify::new());
        let mut r = Route::new(id, kind, notify.clone(), closer, we_initiated, now);
        // 发送游标从 max(recv, 已确认) + 1 开始（握手确认之后第 2 步）
        r.cursor = peer_recv.max(self.acked) + 1;
        // 新挂上的路由连发 3 个 PING。第一个直接排进小帧队列：路由发起方的这一个就是密钥确认的 PING，
        // 它是这条路由上的第一条传输消息。之后两个由 ping_written 按 200ms 排。
        r.queue_ping();
        r.initial_pings_left = INITIAL_PINGS - 1;
        r.next_ping_at = now + self.t.ping_interval;
        // 主控方的新直连：验证之前不当发送路由、不参加「换到更好的」
        if self.role == Role::Initiator && kind == RouteKind::Quic {
            r.verify = Verify::Pending;
        }
        let r0 = self.send_route.filter(|s| self.route(*s).is_some_and(|x| x.live()));
        let was_live = self.has_live_route();
        self.routes.push(r);
        self.on_ack(peer_recv, now, true);
        if !was_live {
            // 停滞计时从有活路由重新算
            self.stall_ref = now;
        }
        // 本端是路由响应方：确认之后才挂上，对方已经证明在这条路由上；本端是路由发起方：等对方的第一个非 BYE 消息
        if !we_initiated {
            self.leave_recovery();
        }
        // 「探测 PING」第 2 条：主控方收到对方新挂的路由，在当前发送路由上发一个；
        // `max(1s, 2×rtt) + Q` 内它没有进展就标成可疑
        if self.role == Role::Initiator
            && !we_initiated
            && let Some(sr) = r0
            && let Some(x) = self.route_mut(sr)
        {
            x.queue_probe();
            let q = q_margin(x.rin.rate(now));
            x.probe_mark = Some(now + probe_after(x.rtt_thr()) + q);
            // 对方的新数据先从它上来、当前的这期间又没有进展，就跟过去
            self.peer_new = Some((id, sr, now));
        }
        self.choose_send_route(now);
        if self.role == Role::Initiator {
            self.verify_directs(now);
        }
        self.update_waits(now);
        self.wake_routes();
        self.driver.notify_one();
        (id, notify)
    }

    pub(super) fn leave_recovery(&mut self) {
        if self.recovery.take().is_some() {
            self.effects.push(Effect::Recovered);
        }
    }

    /// 收到 BYE。
    pub(super) fn on_bye(&mut self, id: RouteId, reason: Option<ByeReason>, now: Instant) {
        // 本端也正要在这条路由上发 BYE 就不发了，直接关
        if let Some(r) = self.route_mut(id) {
            r.smallq.retain(|s| !matches!(s, Small::Bye(_)));
            if !r.live() {
                r.status = RouteStatus::Closing(CloseMode::Silent);
                r.closer.close();
            }
        }
        let end = match reason {
            // lost / revoked / newinc：结束这个会话，不进恢复窗口
            Some(ByeReason::Lost) => Some(EndKind::Lost),
            // 对方说的，本地原因和本端名册看到的分开
            Some(ByeReason::Revoked) => Some(EndKind::PeerRevoked),
            Some(ByeReason::NewInc) => {
                // 对方（`peer`）报告本端的身份（`local`）另有一个实例连上了它。只是对方的说法：
                // 可能是这个身份被拷到了别的机器上，也可能是对方乱说。消息照旧是裸事件名（和 `link_proto`、`link_inc_flap`
                // 一样，外部按消息匹配），来源放在字段 `source` 里。本端自己看到对方换实例号（`Node::note_peer_inc`）不记
                // `link_newinc`，那条路径只在频繁换号时记 `link_inc_flap`
                tracing::warn!(peer = %self.peer.cid, local = %self.local_cid, sess = %self.sess.short(), source = "peer", "link_newinc");
                Some(EndKind::PeerNewInc)
            }
            _ => None,
        };
        match end {
            Some(kind) => {
                // 这条路由不发 BYE、立即关；会话的其余路由由 end() 各发 BYE `lost` / `revoked` / `newinc`、立即关
                // （BYE 原因的通则）。
                // 不走 after_route_loss：不进恢复窗口，也不算作废。
                if let Some(r) = self.route_mut(id) {
                    r.status = RouteStatus::Closing(CloseMode::Silent);
                    r.closer.close();
                    r.notify.notify_one();
                }
                if self.send_route == Some(id) {
                    self.send_route = None;
                }
                let kind = if self.role == Role::Initiator && !self.confirmed {
                    // 新建的会话还没被确认就收到 lost / revoked / newinc：作废，本地原因按收到的 BYE 定
                    EndKind::Void(VoidBy::Bye(reason))
                } else {
                    kind
                };
                self.end(kind, now);
            }
            // 别的原因（包括未知的）只关这条路由；新建的会话在被确认之前唯一的路由被关，作废。
            // 收到 BYE `dead` 算这条路由死了，别的算没死就被关掉了（排队动作的结局）
            None => {
                let gone = if reason == Some(ByeReason::Dead) { Gone::Dead } else { Gone::Closed };
                self.close_route_inner(id, None, now, Loss { void: VoidBy::Bye(reason), gone, ago: Duration::ZERO })
            }
        }
    }

    /// 关一条路由：`bye` 为 `None` 不发 BYE。路由一关就从会话里摘掉（不再当发送路由、不再算活路由）。
    /// 发 BYE `dead` 的算这条路由死了，别的算没死就被关掉了（排队动作的结局）。
    pub fn close_route(&mut self, id: RouteId, bye: Option<ByeReason>, now: Instant) {
        let gone = if bye == Some(ByeReason::Dead) { Gone::Dead } else { Gone::Closed };
        self.close_route_inner(id, bye, now, Loss { void: VoidBy::Route, gone, ago: Duration::ZERO });
    }

    /// `loss.void`：这次关路由要是让一个还没被确认的新建会话没了路由，它为什么作废。
    pub(super) fn close_route_inner(&mut self, id: RouteId, bye: Option<ByeReason>, now: Instant, loss: Loss) {
        let Some(r) = self.route_mut(id) else { return };
        if !r.live() {
            return;
        }
        let silent_10s = r.last_rx.is_none_or(|t| now.saturating_duration_since(t) >= QUEUE_REAL_SILENCE);
        let mode = match bye {
            Some(b) => {
                r.queue_bye(b);
                if b.waits_for_peer() { CloseMode::WaitPeer } else { CloseMode::Flush }
            }
            None => CloseMode::Silent,
        };
        r.status = RouteStatus::Closing(mode);
        if mode == CloseMode::Silent {
            r.closer.close();
        }
        r.notify.notify_one();
        if self.send_route == Some(id) {
            self.send_route = None;
        }
        if self.last_peer_sess_route == Some(id) {
            self.last_peer_sess_route = None;
        }
        if self.queue_watch == Some(id) {
            // 排队动作的结局：X 死了、死前至少 10 秒什么都没收到 → 真的；死前还在收、
            // 没死就被关掉了 → 误报；睡醒当场判死的不算
            self.queue_watch = None;
            match loss.gone {
                Gone::Dead => self.budget.queue_outcome(silent_10s),
                Gone::Closed => self.budget.queue_outcome(false),
                Gone::Sleep => {}
            }
        }
        self.after_route_loss(now, loss);
    }

    /// 承载断了、写超时、Noise 解不开（路由死亡，不发 BYE）。
    pub fn route_failed(&mut self, id: RouteId, why: &str, now: Instant) {
        // 醒来以后先到的往往是断开事件：先按睡眠规则处理
        self.sleep_sync(now);
        if self.route(id).is_some_and(|r| r.live()) {
            self.log(&format!("route {id} failed: {why}"));
            self.close_route_inner(id, None, now, Loss { void: VoidBy::Route, gone: Gone::Dead, ago: Duration::ZERO });
        }
    }

    /// 路由的读写协程都退出了：从表里删掉。会话结束了、路由都摘掉了，路由表还掉容量（同 `finish`）。
    pub fn route_removed(&mut self, id: RouteId) {
        self.routes.retain(|r| r.id != id);
        if self.phase == Phase::Ended && self.routes.is_empty() {
            self.routes = Vec::new();
        }
        self.driver.notify_one();
    }

    /// 少了一条活路由之后：重新选发送路由；全死了就进恢复窗口、结束中就直接结束。
    fn after_route_loss(&mut self, now: Instant, loss: Loss) {
        if self.phase == Phase::Ended {
            return;
        }
        if self.has_live_route() {
            self.choose_send_route(now);
            return;
        }
        match self.phase {
            // 结束中所有路由都断了：直接结束，不进恢复窗口（结束流程第 5 步）
            Phase::Closing(_) => self.end(EndKind::Normal, now),
            Phase::Active => {
                if self.role == Role::Initiator && !self.confirmed {
                    // 新建的会话在被对方确认之前唯一的路由被关：作废，不进恢复窗口
                    self.end(EndKind::Void(loss.void), now);
                    return;
                }
                if self.recovery.is_none() {
                    // 窗口从最后一条路由判死时算起。本端建的 resume 路由还没被对方证明过就又关了，窗口不重新算。
                    // 睡醒当场判死的，判死时刻可能落在睡着的时候，窗口已经过去的部分照扣
                    let w = if self.role == Role::Initiator { self.t.recover_initiator } else { self.t.recover_responder };
                    self.recovery = Some(now + w.saturating_sub(loss.ago));
                    self.stall_ref = now;
                    self.effects.push(Effect::Recovery);
                }
            }
            Phase::Ended => {}
        }
    }

    // ═════════════ 结束 ═════════════

    /// 本端开始结束这个会话：发 END，进入结束中。END 只有 `idle`、`dup` 两个来源，另外就是测试钩子
    /// `LinkNode::end_session`。原因最多 256 字节，超了截断。
    pub fn begin_end(&mut self, reason: &str, now: Instant) {
        if self.phase != Phase::Active {
            return;
        }
        self.enter_closing(Bytes::copy_from_slice(truncate_utf8(reason, MAX_REASON).as_bytes()), now);
        self.wake_routes();
        if !self.has_live_route() {
            // 结束中所有路由都断了：直接结束（结束流程第 5 步）
            self.end(EndKind::Normal, now);
        }
    }

    /// 进入结束中，END 进待发区。END 排在这时生成的 REJECT `closing` 前面：对方先交付 END、自己也进入结束中，
    /// 收到 REJECT `closing` 重试时就不会再选这个会话。
    fn enter_closing(&mut self, end_reason: Bytes, now: Instant) {
        self.phase = Phase::Closing(Closing { since: now, my_end_seq: None, my_end_acked_at: None, peer_end: false, peer_first: false });
        self.pending.drop_for_closing();
        self.pending.end(end_reason);
        // 还没结束的通道在本地以 RESET `closing` 交给上层（不发 RESET 帧）。
        // 本端开的、还在等回应的（OPEN 已发）不算：它们还没交给上层（Dial 在等），而且 OPEN 已经分了 seq、收不回来。
        // 对方的回应一定会按序到（ACCEPT、或者对方在结束中回的 REJECT `closing`），等它：收到 REJECT `closing` 时
        // Dial 才能在别的会话上重试一次。按字面在这里一起 RESET 的话，对方的 END 总排在它回的 REJECT `closing`
        // 前面，Dial 永远看不到 REJECT `closing`（规范的这处不一致报告里列了）。
        // 结束流程照这个定了：「OPEN 已发」的通道等收到 REJECT `closing`（重试）、ACCEPT（本地
        // RESET `closing`）或者会话结束（报错）。
        //
        // 对方开的、还没回 ACCEPT 的（处理函数还在决定，或者决定了 ACCEPT、ACCEPT 还没分到 `seq`）：同样在本地以
        // RESET `closing` 结束，不发 RESET 帧，等着的 ACCEPT 撤掉，也不替处理函数回 REJECT `abort`。
        // 已经决定 REJECT 的照发（REJECT 在待发区里，`drop_for_closing` 留着它）。
        // 这一步不生成帧；END 已经先进了待发区（结束流程第 1 步）。通道一结束就清干净：登记了的 ACCEPT 撤掉、没做决定的
        // 处理函数取消（end_chan）。
        let chs: Vec<u32> =
            self.chans.iter().filter(|(_, c)| !(c.ended() || c.local && c.state == ChanState::OpenSent)).map(|(k, _)| *k).collect();
        for ch in chs {
            self.end_chan(ch, Some(EndCause::Local(LocalReason::Closing)), None);
        }
        self.promote_pending();
        // 在等名额、等普通额度、还没分到 `seq` 的 Dial：叫醒，它们看到结束中就转到别的会话
        self.wake_waiters();
        self.driver.notify_one();
    }

    pub(super) fn on_peer_end(&mut self, reason: &str, now: Instant) {
        self.log(&format!("peer END: {reason}"));
        let first = self.phase == Phase::Active;
        if first {
            // 自己还没发过就回一个 END（结束流程第 1 步）
            self.enter_closing(Bytes::new(), now);
        }
        if let Phase::Closing(c) = &mut self.phase {
            c.peer_end = true;
            c.peer_first |= first;
        }
        self.check_end_progress(now);
    }

    /// 结束流程第 3 步：三条都成立以后（确认先发出去），每条路由 BYE `close`：
    /// 1. 本端发出的帧都被确认了：重传缓冲空了、待发区也空了（本端的 END 自然也在里面）；
    /// 2. 收到并确认了对方的 END；
    /// 3. 本端没有「OPEN 已发」的通道（它等的是对方结束中回的 REJECT `closing`，`seq` 在对方的 END 后面）。
    ///
    /// 每处理完一个 SESS（它的 `ack` 和会话帧都处理了）、一个 ACK 判一次。
    pub(super) fn check_end_progress(&mut self, now: Instant) {
        let Phase::Closing(c) = &self.phase else { return };
        if self.acked < self.next_seq || !self.pending.is_empty() {
            return;
        }
        if self.chans.values().any(|c| c.local && c.state == ChanState::OpenSent) {
            return;
        }
        if c.my_end_acked_at.is_some() && c.peer_end {
            self.finish_end(now);
        }
    }

    /// 结束中走完：每条路由先排一个 ACK（带当前 recv，确认对方的 END），再 BYE `close`，等对方关。
    fn finish_end(&mut self, now: Instant) {
        let ids: Vec<RouteId> = self.routes.iter().filter(|r| r.live()).map(|r| r.id).collect();
        for id in &ids {
            if let Some(r) = self.route_mut(*id) {
                r.queue_ack();
            }
        }
        self.phase = Phase::Ended;
        for id in ids {
            self.close_route_final(id, Some(ByeReason::Close));
        }
        self.finish(EndKind::Normal, now);
    }

    /// 会话结束时关路由：不再触发 after_route_loss。
    fn close_route_final(&mut self, id: RouteId, bye: Option<ByeReason>) {
        if let Some(r) = self.route_mut(id)
            && r.live()
        {
            match bye {
                Some(b) => {
                    r.queue_bye(b);
                    r.status = RouteStatus::Closing(if b.waits_for_peer() { CloseMode::WaitPeer } else { CloseMode::Flush });
                }
                None => {
                    r.status = RouteStatus::Closing(CloseMode::Silent);
                    r.closer.close();
                }
            }
            r.notify.notify_one();
        }
    }

    /// 结束会话（不走 END）：各条路由按原因发 BYE，通道以对应原因 RESET 交给上层。
    pub fn end(&mut self, kind: EndKind, now: Instant) {
        if self.phase == Phase::Ended {
            return;
        }
        let bye = match &kind {
            EndKind::Normal => Some(ByeReason::Close),
            // 冻结用 lost：会话在本端已经没了，对方不要来恢复；违规的拆除也用 lost
            EndKind::Lost | EndKind::Frozen | EndKind::Proto(_) => Some(ByeReason::Lost),
            EndKind::Revoked | EndKind::PeerRevoked => Some(ByeReason::Revoked),
            EndKind::NewInc | EndKind::PeerNewInc => Some(ByeReason::NewInc),
            // 进程退出：BYE `lost`、立即关，对方直接结束、不来恢复
            EndKind::Exit => Some(ByeReason::Lost),
            // 作废时一般已经没有活路由；万一还有，按通则发：吊销 revoked、换实例号 newinc、其余 lost
            EndKind::Void(VoidBy::Bye(Some(ByeReason::Revoked))) => Some(ByeReason::Revoked),
            EndKind::Void(VoidBy::Bye(Some(ByeReason::NewInc))) => Some(ByeReason::NewInc),
            EndKind::Void(_) => Some(ByeReason::Lost),
        };
        self.phase = Phase::Ended;
        let ids: Vec<RouteId> = self.routes.iter().filter(|r| r.live()).map(|r| r.id).collect();
        for id in ids {
            self.close_route_final(id, bye);
        }
        self.finish(kind, now);
    }

    /// 会话级违规的拆除：通道 RESET `proto`（不发 RESET 帧）、丢缓冲、每条路由 BYE `lost`、不进恢复窗口。
    pub fn violation(&mut self, rule: String, now: Instant) {
        tracing::warn!(peer = %self.peer.cid, sess = %self.sess.short(), rule = %rule, "link_proto");
        self.end(EndKind::Proto(rule), now);
    }

    fn finish(&mut self, kind: EndKind, _now: Instant) {
        // 先记下原因：end_chan 要按它判「收到 BYE 作废」
        self.ended_kind = Some(kind.clone());
        let reason = kind.reset_reason();
        let chs: Vec<u32> = self.chans.keys().copied().collect();
        for ch in chs {
            self.end_chan(ch, Some(EndCause::Local(reason)), None);
        }
        // 还容量，不只清内容：会话结束以后 `Core` 还可能被句柄拖着（`OpenRequest`、`Channel`
        // 拿着会话的引用），会话预留已经放回，留着的容量就漏在预算外。`clear` 不还容量：重传缓冲对方不确认就能攒到普通
        // 额度的 65,536 帧，结束以后留着约 5.5 MiB 的槽位（再多一帧翻倍到约 11 MiB）。重排缓冲是 `BTreeMap`，`clear`
        // 连节点一起放掉；待发区整个换掉。通道表只剩句柄还活着的表项（句柄没了的上面 `end_chan` 删了），按剩下的收缩
        self.accept_queue = Default::default();
        self.retx = Default::default();
        self.normal_used = 0;
        self.ctrl_used = 0;
        self.reorder.clear();
        self.reorder_used = 0;
        self.pending = Pending::default();
        self.reset_unanswered = Default::default();
        self.chans.shrink_to_fit();
        self.recovery = None;
        // 会话结束了：排队动作的结局不算，`k` 跟着会话一起丢掉
        self.queue_watch = None;
        self.wake_waiters();
        self.effects.push(Effect::Ended(kind));
        self.wake_routes();
        self.driver.notify_one();
    }

    // ═════════════ 睡眠 ═════════════

    /// 装上睡眠检测（node 的 `sleep_detector` 看到这个会话时）。从装上的那一刻算起，之前检测到的睡眠不补。
    pub fn set_sleep_watch(&mut self, w: Arc<SleepWatch>) {
        if self.sleep.as_ref().is_some_and(|x| Arc::ptr_eq(x, &w)) {
            return;
        }
        self.sleep_seen = w.mark();
        self.sleep = Some(w);
    }

    /// 处理任何事件之前先比一次钟，把这个会话还没处理过的睡眠按睡眠检测的规则处理掉。
    /// 每段睡眠每个会话只处理一次（[`SleepMark`] 是累计的）。
    pub fn sleep_sync(&mut self, now: Instant) {
        let Some(w) = self.sleep.clone() else { return };
        let m = w.check(now);
        let seen = std::mem::replace(&mut self.sleep_seen, m);
        if self.phase == Phase::Ended {
            return;
        }
        let slept = m.slept.saturating_sub(seen.slept);
        if !slept.is_zero() {
            self.on_wake(slept, now);
        } else if m.wall_jumps > seen.wall_jumps {
            self.on_wall_wake(now);
        }
    }

    /// 睡醒了、睡了 `s`（按顺序）。本机管道不受睡眠规则管。
    fn on_wake(&mut self, s: Duration, now: Instant) {
        self.log(&format!("woke from sleep: {}ms", s.as_millis()));
        let dead = self.t.dead_after;
        // 第 2 条（先记下睡前就有的计时）：恢复窗口、结束中的计时按含睡眠的时间算，已经过去的部分照扣，扣完就当场到点。
        // 本机管道的会话不挪（对方在同一个进程里，一起睡）
        let pipe = self.routes.iter().any(|r| r.kind == RouteKind::Pipe);
        if !pipe {
            if let Some(d) = self.recovery {
                self.recovery = Some(d.checked_sub(s).filter(|d| *d > now).unwrap_or(now));
            }
            let mut expired = false;
            if let Phase::Closing(c) = &mut self.phase {
                match c.since.checked_sub(s) {
                    Some(t) => c.since = t,
                    None => expired = true,
                }
                if let Some(a) = c.my_end_acked_at {
                    match a.checked_sub(s) {
                        Some(t) => c.my_end_acked_at = Some(t),
                        None => expired = true,
                    }
                }
            }
            if expired {
                self.end_timeout(now);
                return;
            }
        }
        // 第 1 条：睡着的时间算作没有进展。`t_progress` 往前挪 `s`，挪完满 45 秒的当场判死；判死的时刻是「挪过的
        // `t_progress` + 45 秒」，按离现在多久记（先判死的先关，恢复窗口从最后一条的判死时刻算）
        let mut deaths: Vec<(Duration, RouteId)> = Vec::new();
        let mut alive: Vec<RouteId> = Vec::new();
        for r in self.routes.iter_mut().filter(|r| r.live() && r.kind != RouteKind::Pipe) {
            let idle = now.saturating_duration_since(r.t_progress) + s;
            if idle >= dead {
                deaths.push((idle - dead, r.id));
            } else {
                // 挪不动（单调钟减不出那么早的时刻）就不挪：只会晚判死
                r.t_progress = now.checked_sub(idle).unwrap_or(r.t_progress);
                alive.push(r.id);
            }
        }
        deaths.sort_by(|a, b| b.cmp(a));
        for (ago, id) in deaths {
            self.log(&format!("route {id} dead after sleep"));
            self.close_route_inner(id, Some(ByeReason::Dead), now, Loss { void: VoidBy::Route, gone: Gone::Sleep, ago });
            if self.phase == Phase::Ended {
                return;
            }
        }
        // 第 3 条：没判死的立即发探测 PING、直接标成可疑（静默）
        for id in alive {
            self.probe_and_mark(id, now);
        }
        self.choose_send_route(now);
        self.update_waits(now);
        self.driver.notify_one();
    }

    /// 退路（平台没有含睡眠的钟，墙钟跳了）：只做第 3 条，不挪计时、不判死。
    fn on_wall_wake(&mut self, now: Instant) {
        self.log("wall clock jumped (no boot clock): probe and mark suspect only");
        let ids: Vec<RouteId> = self.routes.iter().filter(|r| r.live() && r.kind != RouteKind::Pipe).map(|r| r.id).collect();
        for id in ids {
            self.probe_and_mark(id, now);
        }
        self.choose_send_route(now);
        self.update_waits(now);
        self.driver.notify_one();
    }

    fn probe_and_mark(&mut self, id: RouteId, now: Instant) {
        if let Some(r) = self.route_mut(id) {
            r.queue_probe();
            r.notify.notify_one();
        }
        self.mark_suspect_direct(id, now);
    }

    /// 结束中的超时（结束流程第 4 步）：直接结束，每条路由 BYE `close`。
    pub(super) fn end_timeout(&mut self, now: Instant) {
        self.log("END timeout");
        let ids: Vec<RouteId> = self.routes.iter().filter(|r| r.live()).map(|r| r.id).collect();
        self.phase = Phase::Ended;
        for id in ids {
            self.close_route_final(id, Some(ByeReason::Close));
        }
        self.finish(EndKind::Normal, now);
    }
}

//! 会话计时、存活探测与低速分帧。

use std::time::Duration;
use tokio::time::Instant;

use super::chan::ChanState;
use super::live::{Suspect, SuspectClass, probe_after, q_margin, suspect_after};
use super::route::RouteId;
use super::{Core, EndKind, Gone, LinkEvent, Loss, Phase, SLOW_FRAME_MIN, VoidBy};
use crate::consts::MAX_DATA;
use crate::types::Role;
use crate::wire::route::ByeReason;

impl Core {
    /// 处理到点的计时，返回下一次要醒的时刻。
    pub fn poll_timers(&mut self, now: Instant) -> Instant {
        // 处理任何事件之前先比一次钟
        self.sleep_sync(now);
        let t = self.t.clone();
        let mut next = now + t.max_tick;
        if self.phase == Phase::Ended {
            return next;
        }
        self.update_waits(now);
        // ── 每条路由：写超时、判死、探测 PING、可疑、PING、欠确认 ──
        let ids: Vec<RouteId> = self.routes.iter().filter(|r| r.live()).map(|r| r.id).collect();
        for id in ids {
            let Some(r) = self.route_mut(id) else { continue };
            // 写超时按进度算：一次写连续 10 秒没写完、这 10 秒里这条路由也没有进展。
            // 承载自己报的部分写进度不算（实现自定）：pa-link 拿不到
            if let Some(ws) = r.writing_since {
                let due = ws.max(r.t_progress) + t.write_timeout;
                if now >= due {
                    self.log(&format!("route {id} write timeout (no progress)"));
                    self.close_route_inner(id, None, now, Loss { void: VoidBy::Route, gone: Gone::Dead, ago: Duration::ZERO });
                    if self.phase == Phase::Ended {
                        return now + t.max_tick;
                    }
                    continue;
                }
                next = next.min(due);
            }
            if now.saturating_duration_since(r.t_progress) >= t.dead_after {
                // 判死：45 秒没有进展。发 BYE `dead`（尽力），立即关承载
                self.log(&format!("route {id} dead (no progress)"));
                self.close_route(id, Some(ByeReason::Dead), now);
                if self.phase == Phase::Ended {
                    return now + t.max_tick;
                }
                continue;
            }
            let mut woke = false;
            // ── 存活 ──
            let rin = r.rin.rate(now);
            // 排队的可疑期间 `R_in` 降到 0：改算静默，之后一直算静默，直到有进展
            if let Some(sus) = r.suspect.as_mut()
                && sus.class == SuspectClass::Queue
                && rin == 0.0
            {
                sus.class = SuspectClass::Silent;
            }
            let mut mark = None;
            // 「探测 PING」第 2 条到点：这期间发送路由没有进展，标可疑（按 `R_in` 分）
            if let Some(d) = r.probe_mark {
                if now >= d {
                    r.probe_mark = None;
                    mark = Some(SuspectClass::by_rin(rin));
                } else {
                    next = next.min(d);
                }
            }
            if r.waiting {
                let base = r.t_progress.max(r.t_wait.unwrap_or(r.t_progress));
                let rtt = r.rtt_thr();
                // 「探测 PING」第 1 条：在等，`now − max(t_progress, t_wait) ≥ max(1s, 2×rtt)`，还没有在等的探测 PING
                let pa = base + probe_after(rtt);
                if now < pa {
                    next = next.min(pa);
                } else if !r.probe_outstanding() {
                    r.queue_probe();
                    woke = true;
                }
                // 可疑：在等，`now − max(t_progress, t_wait) ≥ min(40 s, max(3s, 3×rtt) + Q)`
                let sa = base + suspect_after(rtt, q_margin(rin));
                if now < sa {
                    next = next.min(sa);
                } else if r.suspect.is_none() && mark.is_none() {
                    mark = Some(SuspectClass::by_rin(rin));
                }
            }
            if now >= r.next_ping_at && !r.ping_queued {
                r.queue_ping();
                r.initial_pings_left = r.initial_pings_left.saturating_sub(1);
                // 真正写出之后由 ping_written 定下一个
                r.next_ping_at = now + t.ping_interval;
                woke = true;
            }
            if let Some(since) = r.owed_since {
                // 欠确认的路由 100ms 内必须发出一个带当前 recv 的帧
                let due = since + t.ack_delay;
                if now >= due {
                    r.queue_ack();
                    r.owed_since = None;
                    woke = true;
                } else {
                    next = next.min(due);
                }
            }
            next = next.min(r.t_progress + t.dead_after);
            // 本端的 PING 在排（写协程还没取走，比如卡在承载上）：不按 `next_ping_at` 醒，到点了也排不了第二个。它可能已经
            // 过了点，算进去会让最后的 `next.max(now + 1ms)` 每毫秒醒一次。排着的 PING
            // 写出时 `ping_written` 定下一个、叫醒计时协程
            if !r.ping_queued {
                next = next.min(r.next_ping_at);
            }
            if woke {
                r.notify.notify_one();
            }
            if let Some(c) = mark {
                self.mark_suspect(id, c, now);
            }
        }
        // ── CREDIT 的 250ms──
        let mut credits = Vec::new();
        for c in self.chans.values_mut() {
            if let Some(since) = c.unreported_since {
                if now >= since + t.credit_delay {
                    if c.unreported > 0 && c.state == ChanState::Open && !c.rd_closed {
                        credits.push((c.id, c.unreported as u32));
                        c.given_total += c.unreported;
                    }
                    c.unreported = 0;
                    c.unreported_since = None;
                } else {
                    next = next.min(since + t.credit_delay);
                }
            }
        }
        if self.phase == Phase::Active && !credits.is_empty() {
            for (ch, n) in credits {
                self.pending.credit(ch, n);
            }
            self.promote_pending();
        }
        // ── 确认停滞──
        if !self.retx.is_empty() && self.has_live_route() && self.recovery.is_none() {
            let due = self.stall_ref + t.ack_stall;
            if now >= due {
                self.violation("ack stall".into(), now);
                return now + t.max_tick;
            }
            next = next.min(due);
        }
        // ── 恢复窗口──
        if let Some(deadline) = self.recovery {
            if now >= deadline {
                if self.pending_resume > 0 && now < deadline + t.confirm_wait {
                    // 窗口到点时有 resume 路由在等确认：等确认的结果，最多 10 秒
                    next = next.min(deadline + t.confirm_wait);
                } else {
                    self.log("recovery window expired");
                    self.end(EndKind::Lost, now);
                    return now + t.max_tick;
                }
            } else {
                next = next.min(deadline);
            }
        }
        // ── 结束中（结束流程第 4 步）──
        if let Phase::Closing(c) = &self.phase {
            let mut due = c.since + t.end_max;
            if let Some(a) = c.my_end_acked_at
                && !c.peer_end
            {
                due = due.min(a + t.end_wait_peer);
            }
            // 对方先发的 END：10 秒内本端回的 END 还没被确认就直接结束（结束流程第 4 步）
            if c.peer_first && c.my_end_acked_at.is_none() {
                due = due.min(c.since + t.end_reply_max);
            }
            if now >= due {
                self.end_timeout(now);
                return now + t.max_tick;
            }
            next = next.min(due);
        }
        // ── 空闲 END（主控方；HomeUnreachable 期间暂停，`docs/specs/link-protocol.md` §3.2；去重时先不发）──
        if self.role == Role::Initiator && self.phase == Phase::Active {
            if self.has_open_channels() || self.idle_paused || self.idle_held {
                self.idle_since = None;
            } else {
                let s = *self.idle_since.get_or_insert(now);
                if now >= s + t.idle_end {
                    self.begin_end("idle", now);
                } else {
                    next = next.min(s + t.idle_end);
                }
            }
        }
        // ── 选路（两端）；验证新直连（主控方，验证过了当场再选一次）、保留集合（主控方）──
        if self.phase != Phase::Ended {
            self.choose_send_route(now);
            if self.role == Role::Initiator
                && let Some(d) = self.verify_directs(now)
            {
                next = next.min(d);
            }
            if let Some(d) = self.reselect_at.filter(|d| *d > now) {
                next = next.min(d);
            }
        }
        if self.role == Role::Initiator && self.phase != Phase::Ended {
            if let Some(d) = self.retention(now) {
                next = next.min(d);
            }
            // 两次切换至少隔 5 秒：只在这 5 秒还没过完时按它醒一次。过完了的时刻不算进去，否则 `next.max(now + 1ms)`
            // 会让计时协程每毫秒醒一次
            if let Some(t0) = self.last_switch
                && now < t0 + t.switch_gap
            {
                next = next.min(t0 + t.switch_gap);
            }
        }
        if self.phase != Phase::Ended {
            // 想并行建 Relay：从没有变成有的时候报一次
            let want = self.relay_want(now).is_some();
            if want && !self.want_reported {
                self.push_event(LinkEvent::WantRelay);
            }
            self.want_reported = want;
            self.update_waits(now);
        }
        next.max(now + Duration::from_millis(1))
    }

    // ═════════════ 存活 ═════════════

    /// 「在等」：在途量 > 0，或者有一个还没回的探测 PING，或者它是本端的发送路由、上面有一个还没回的周期 PING
    /// （写协程取走了就算发出）。从「不在等」变成「在等」时记 `t_wait`。处理完每个事件都调一次。
    pub(super) fn update_waits(&mut self, now: Instant) {
        let send = self.send_route;
        for r in self.routes.iter_mut().filter(|r| r.live()) {
            let is_send = send == Some(r.id);
            let w = r.inflight() > 0 || r.pings.iter().any(|p| p.probe || is_send);
            if w && !r.waiting {
                r.t_wait = Some(now);
            }
            r.waiting = w;
        }
    }

    /// 标成可疑。已经可疑的不重新标（锁存，`since` 不变）；直接标的（「探测 PING」第 3 条，算静默）
    /// 把排队的改算静默。
    pub(super) fn mark_suspect(&mut self, id: RouteId, class: SuspectClass, now: Instant) {
        let Some(r) = self.route_mut(id).filter(|r| r.live()) else { return };
        if let Some(s) = r.suspect.as_mut() {
            if class == SuspectClass::Silent {
                s.class = SuspectClass::Silent;
            }
            return;
        }
        r.suspect = Some(Suspect { class, since: now, charged: false, written: r.written, probed: false });
        r.probe_mark = None;
        if class == SuspectClass::Queue {
            self.budget.note_queue_suspect(now);
        }
        self.log(&format!("route {id} suspect ({class:?})"));
        self.push_event(LinkEvent::Suspect { route: id, class });
        self.driver.notify_one();
    }

    /// 「探测 PING」第 3 条直接标（本地 IP 不在了、睡醒、墙钟退路）：算静默。已经可疑的照锁存不重新标（`since`、`charged`
    /// 不动），但把 `written` 重记成现在的：这一刻以前写在它上面的帧被确认，都不算新鲜的进展。
    pub(super) fn mark_suspect_direct(&mut self, id: RouteId, now: Instant) {
        if let Some(r) = self.route_mut(id).filter(|r| r.live()) {
            let w = r.written;
            if let Some(s) = r.suspect.as_mut() {
                s.written = w;
            }
        }
        self.mark_suspect(id, SuspectClass::Silent, now);
    }

    /// 低速分帧（实现自定、默认这样做）：DATA 每帧最多 `max(4 KiB, B ÷ 4)`，不超过 32 KiB；
    /// B 是当时发送路由的 B。
    pub(super) fn frame_cap(&mut self, now: Instant) -> usize {
        let b = self.send_route.and_then(|id| self.route_mut(id)).map_or(0, |r| r.b(now)) as usize;
        (b / 4).clamp(SLOW_FRAME_MIN, MAX_DATA)
    }
}

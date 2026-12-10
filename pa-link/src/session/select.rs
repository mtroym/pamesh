//! 路由选择、保留集合、并行 Relay 判定与网络变化。

use std::time::Duration;
use tokio::time::Instant;

use super::budget::Cause;
use super::live::{SuspectClass, probe_after};
use super::route::{Route, RouteId, Verify};
use super::{
    Core, DIRECT_STABLE, DIRECT_SWAPPED_OUT_HOLD_MAX, DIRECT_VERIFY_WAIT, DirectVerdict, LinkEvent, NETCHG_GAP, PONG_FRESH_MAX, Phase,
    RelayWant, SWAPPED_OUT_HOLD,
};
use crate::consts::INITIAL_PINGS;
use crate::types::{Role, RouteKind};
use crate::wire::route::ByeReason;

impl Core {
    /// 选发送路由：主控方按「发送路由由主控方决定」，响应方按「响应方跟着主控方」；当前的死了不限，
    /// 可疑引起的、换到更好的、跟着主控方的受「换路由的预算」管。
    pub(super) fn choose_send_route(&mut self, now: Instant) {
        self.reselect_at = None;
        if self.phase == Phase::Ended {
            return;
        }
        let cur = self.send_route.filter(|id| self.route(*id).is_some_and(|r| r.live()));
        let (pick, cause) = match self.role {
            Role::Initiator => self.pick_initiator(cur, now),
            Role::Responder => self.pick_responder(cur, now),
        };
        self.switch_to(cur, pick, cause, now);
    }

    /// 换发送路由（`pick` 就是当前的 = 不换）：记账、扣预算、报 [`LinkEvent::Switched`]。`cur` 是当前活着的发送路由。
    /// 切换发送路由并记账（`choose_send_route` 与 `session/tests` 共用）。
    pub(super) fn switch_to(&mut self, cur: Option<RouteId>, pick: Option<RouteId>, cause: Cause, now: Instant) {
        if pick == self.send_route {
            return;
        }
        if let Some(old) = self.send_route
            && let Some(r) = self.route_mut(old)
        {
            r.last_send_at = Some(now);
        }
        if cur.is_some() && pick.is_some() {
            self.last_switch = Some(now);
        }
        // 因为可疑换走：记「换下的时刻」和冷却（30 秒；主控方的直连是会话级的，反复被换下就翻倍）。跟到对方新挂的路由
        // 时当前的这条也没有进展，一样处理，免得「换到更好的」、直连优先马上换回去
        let suspect_out = matches!(cause, Cause::Silent | Cause::Queue | Cause::SilentFresh | Cause::PeerMoved);
        let hold = match cur.and_then(|c| self.route(c)) {
            Some(r) if suspect_out && self.direct_cooldown(r) => {
                let h = self.direct_swap_hold(now);
                self.direct_since = None;
                h
            }
            _ => SWAPPED_OUT_HOLD,
        };
        // 直连连续当发送路由的这一回：换上直连时开始（已经在这一回里就接着算），换到 Relay / 本机管道时结束
        match pick.and_then(|id| self.route(id)).map(|r| r.kind) {
            Some(RouteKind::Quic) => {
                self.direct_since.get_or_insert(now);
            }
            Some(_) => self.end_direct_stint(now),
            None => {}
        }
        match cause {
            Cause::Silent | Cause::Queue | Cause::SilentFresh => {
                // 一次可疑只扣一次
                if let Some(c) = cur
                    && let Some(r) = self.route_mut(c)
                {
                    r.swapped_out_at = Some(now);
                    r.swapped_hold = hold;
                    if let Some(sus) = r.suspect.as_mut()
                        && !sus.charged
                    {
                        sus.charged = true;
                        self.budget.charge(cause, now);
                        if cause == Cause::Queue {
                            self.queue_watch = Some(c);
                        }
                    }
                }
            }
            Cause::PeerMoved => {
                if let Some(c) = cur
                    && let Some(r) = self.route_mut(c)
                {
                    r.swapped_out_at = Some(now);
                    r.swapped_hold = hold;
                }
                self.budget.charge(cause, now);
            }
            Cause::Better | Cause::Follow => self.budget.charge(cause, now),
            Cause::Dead => {}
        }
        self.send_route = pick;
        let mut verified = None;
        if let Some(id) = pick
            && let Some(r) = self.route_mut(id)
        {
            // 换发送路由 = 新的发送路由从它自己的发送游标接着写（游标不往回退）；B 从 0 算起。W 按会话的送达量算，
            // 换路由不变
            r.last_send_at = None;
            r.b_acked.clear();
            // 还没验证的新直连成了发送路由（别的活路由都死了或可疑）：当场算验证过
            if r.verify == Verify::Pending {
                verified = Some(DirectVerdict::Ok { rtt: r.rtt_idle().or(r.srtt) });
            }
            self.stats.switches[cause as usize] += 1;
            self.push_event(LinkEvent::Switched { from: cur, to: id, cause });
        }
        if let (Some(id), Some(v)) = (pick, verified) {
            self.direct_verdict(id, v, now);
        }
        self.wake_routes();
    }

    /// 「因为可疑被换下、冷却还没过」：看这条路由自己的；主控方的直连还要看会话级的冷却（新挂上的
    /// 直连也管）。
    fn excluded(&self, r: &Route, now: Instant) -> bool {
        let within = |(t, hold): (Instant, Duration)| now.saturating_duration_since(t) < hold;
        let own = r.swapped_out_at.is_some_and(|t| within((t, r.swapped_hold)));
        own || (self.direct_cooldown(r) && self.direct_hold.is_some_and(within))
    }

    /// 冷却是会话级的、反复被换下就翻倍的路由：主控方的直连。响应方跟着主控方，它自己换下的照旧
    /// 30 秒、只管那一条。
    fn direct_cooldown(&self, r: &Route) -> bool {
        self.role == Role::Initiator && r.kind == RouteKind::Quic
    }

    /// 主控方的直连因为可疑被换下：这一回直连当发送路由不到 5 分钟，n 加 1，否则从 0 算起；冷却 =
    /// min(10 分钟, 30 秒 × 2^n)，记成会话级的。
    fn direct_swap_hold(&mut self, now: Instant) -> Duration {
        let quick = self.direct_since.is_some_and(|t| now.saturating_duration_since(t) < DIRECT_STABLE);
        let n = match self.direct_flap {
            Some(k) if quick => k.saturating_add(1),
            _ => 0,
        };
        self.direct_flap = Some(n);
        let hold = SWAPPED_OUT_HOLD.saturating_mul(1 << n.min(5)).min(DIRECT_SWAPPED_OUT_HOLD_MAX);
        self.direct_hold = Some((now, hold));
        hold
    }

    /// 发送路由离开直连（换到 Relay / 本机管道，不是因为可疑被换下，比如直连死了）：这一回满 5 分钟就清零 n。
    fn end_direct_stint(&mut self, now: Instant) {
        if let Some(t) = self.direct_since.take()
            && now.saturating_duration_since(t) >= DIRECT_STABLE
        {
            self.direct_flap = None;
        }
    }

    /// 网络变化（本机的、对方的 `netchg`）：直连的冷却清零，换了网络就该重新试：n 清零、会话级的
    /// 冷却取消（新挂上的直连不用等），已经换下的那条照旧最多 30 秒（从换下的时刻算）。
    fn reset_direct_flap(&mut self) {
        self.direct_flap = None;
        self.direct_hold = None;
        for r in self.routes.iter_mut().filter(|r| r.kind == RouteKind::Quic) {
            r.swapped_hold = r.swapped_hold.min(SWAPPED_OUT_HOLD);
        }
    }

    /// 当前的可疑时能换去的：不可疑的活路由，不在可疑换下的冷却里；主控方先挑验证过的直连，再挑别的验证过的，还没验证的
    /// 新直连只在没有别的能换的时候选。`prefer` 合格就选它。
    ///
    /// 当前的是静默的可疑、不在冷却里的挑不到时，再在冷却里、最近回过 PONG 的路由（[`Core::fresh`]）里挑（
    /// 分两遍挑：一遍挑的话，冷却里回过 PONG 的直连排在不在冷却里的 Relay 前面，直连翻倍的冷却就不管用了）。
    pub(super) fn suspect_target(&self, cur: RouteId, prefer: Option<RouteId>, now: Instant) -> Option<RouteId> {
        self.suspect_target_in(cur, prefer, now, false)
    }

    /// `only_fresh`：只要最近回过 PONG 的（静默的预算用完以后）。也分两遍：先不在冷却里的，再冷却里的。
    fn suspect_target_in(&self, cur: RouteId, prefer: Option<RouteId>, now: Instant, only_fresh: bool) -> Option<RouteId> {
        let silent = self.route(cur).and_then(|r| r.suspect).is_some_and(|s| s.class == SuspectClass::Silent);
        if only_fresh && !silent {
            return None;
        }
        let base = |r: &Route| r.live() && r.id != cur && r.suspect.is_none() && (!only_fresh || self.fresh(r, now));
        self.target_among(prefer, |r| base(r) && !self.excluded(r, now))
            .or_else(|| if silent { self.target_among(prefer, |r| base(r) && self.fresh(r, now)) } else { None })
    }

    /// 在 `ok` 的路由里挑：`prefer` 合格就选它；主控方先挑验证过的直连，再挑别的验证过的，还没验证的最后。
    fn target_among(&self, prefer: Option<RouteId>, ok: impl Fn(&Route) -> bool) -> Option<RouteId> {
        if let Some(p) = prefer.and_then(|p| self.route(p)).filter(|r| ok(r)) {
            return Some(p.id);
        }
        let done = |r: &Route| ok(r) && r.verify == Verify::Done;
        self.direct_first(self.routes.iter().filter(|r| ok(r)))
            .or_else(|| best_of(self.routes.iter().filter(|r| done(r))))
            .or_else(|| best_of(self.routes.iter().filter(|r| ok(r))))
    }

    /// 这条路由最近 `max(3s, min(3×rtt, 6s))` 里回过本端 PING 的 PONG（6 秒的上限是
    /// [`PONG_FRESH_MAX`]）。只看 PONG，不看 `t_progress`：迟到的旧帧确认也会刷新 `t_progress`，证明
    /// 不了它现在两个方向都通。
    pub(super) fn fresh(&self, r: &Route, now: Instant) -> bool {
        let win = (r.rtt_thr() * 3).min(PONG_FRESH_MAX).max(Duration::from_secs(3));
        r.last_pong.is_some_and(|t| now.saturating_duration_since(t) <= win)
    }

    /// 发送路由是静默的可疑（「探测 PING」第 5 条）：别的活路由（本机管道除外）最近没回过 PONG 的，
    /// 各发一个 PING；一次可疑只发一次。闲着的路由上一个 PONG 可能是 15 秒前的周期 PING，不问一下就不知道它现在通不通。
    /// 当周期 PING 发（不是探测 PING）：只为拿一个新的 PONG，不让这些路由「在等」，免得慢链路上 PONG 排在积压后面、把它们
    /// 也误判成可疑（实测 15 kbps 交替满载时多建了 Relay）。已经有一个没回的 PING 也照发：那一个可能是它断着的时候发的、丢了。
    fn probe_others(&mut self, cur: RouteId, now: Instant) {
        let Some(sus) = self.route_mut(cur).and_then(|r| r.suspect.as_mut()) else { return };
        if sus.class != SuspectClass::Silent || sus.probed {
            return;
        }
        sus.probed = true;
        let ids: Vec<RouteId> = self
            .routes
            .iter()
            .filter(|r| r.live() && r.id != cur && r.kind != RouteKind::Pipe && !self.fresh(r, now))
            .map(|r| r.id)
            .collect();
        for id in &ids {
            if let Some(r) = self.route_mut(*id) {
                r.queue_ping();
            }
        }
        if !ids.is_empty() {
            self.wake_routes();
        }
    }

    /// 当前的可疑、能换去的路由有，但这一类的预算用完了：静默的再看有没有最近回过 PONG 的路由，「静默的预算用完以后」的
    /// 预算（60 秒 1 次）还有就换过去，原因记 [`Cause::SilentFresh`]。
    fn fresh_fallback(&mut self, cur: RouteId, prefer: Option<RouteId>, cause: Cause, now: Instant) -> Option<RouteId> {
        if cause != Cause::Silent || !self.budget.allows(Cause::SilentFresh, now) {
            return None;
        }
        self.suspect_target_in(cur, prefer, now, true)
    }

    /// 主控方的优先级（本机管道 > 验证过的直连 > Relay）：候选里有验证过的直连，就在它们里面挑
    /// （[`best_of`]）。响应方跟着主控方，不用这一条。
    fn direct_first<'a>(&self, it: impl Iterator<Item = &'a Route> + Clone) -> Option<RouteId> {
        if self.role != Role::Initiator {
            return None;
        }
        best_of(it.filter(|r| r.kind == RouteKind::Quic && r.verify == Verify::Done))
    }

    /// 当前的死了（或者还没有发送路由）时换哪条：本机管道 > 别的；不可疑的活路由里（主控方先挑验证过的直连，再挑
    /// 别的验证过的，还没验证的新直连只在没有别的时候选），有 `rtt_idle` 的取最低的，都没有取 `srtt` 最低的，都没有取最早
    /// 挂上的；因为可疑被换下、冷却还没过的不选，别的活路由都没了才例外；都可疑就换 `t_progress` 最近的那条。`prefer`
    /// （响应方跟着的那条）合格就选它。
    fn fallback_pick(&self, prefer: Option<RouteId>, now: Instant) -> Option<RouteId> {
        let live: Vec<&Route> = self.routes.iter().filter(|r| r.live()).collect();
        if let Some(p) = live.iter().find(|r| r.kind == RouteKind::Pipe) {
            return Some(p.id);
        }
        let mut pool: Vec<&Route> = live.iter().copied().filter(|r| !self.excluded(r, now)).collect();
        if pool.is_empty() {
            pool = live;
        }
        if let Some(p) = prefer.and_then(|p| pool.iter().find(|r| r.id == p && r.suspect.is_none())) {
            return Some(p.id);
        }
        let fine = pool.iter().copied().filter(|r| r.suspect.is_none());
        self.direct_first(fine.clone())
            .or_else(|| best_of(fine.clone().filter(|r| r.verify == Verify::Done)))
            .or_else(|| best_of(fine))
            .or_else(|| pool.iter().max_by_key(|r| (r.t_progress, std::cmp::Reverse(r.id))).map(|r| r.id))
    }

    /// 主控方（发送路由由主控方决定）。返回（选中的，原因）；选中的就是当前的 = 不换。
    fn pick_initiator(&mut self, cur: Option<RouteId>, now: Instant) -> (Option<RouteId>, Cause) {
        let Some(cr) = cur.and_then(|c| self.route(c)) else { return (self.fallback_pick(None, now), Cause::Dead) };
        let c = cr.id;
        if cr.kind == RouteKind::Pipe {
            return (Some(c), Cause::Dead);
        }
        let gap_ok = self.last_switch.is_none_or(|t| now.saturating_duration_since(t) >= self.t.switch_gap);
        if let Some(sus) = cr.suspect {
            // 当前的可疑：换到不可疑的活路由；没有能换的、或者这次可疑的预算用完了，留在当前这条。静默的先问一下别的
            // 路由
            let cause = class_cause(sus.class);
            self.probe_others(c, now);
            return match self.suspect_target(c, None, now) {
                Some(t) if sus.charged || self.budget.allows(cause, now) => (Some(t), cause),
                Some(_) => match self.fresh_fallback(c, None, cause, now) {
                    Some(t) => (Some(t), Cause::SilentFresh),
                    None => {
                        self.reselect_at = self.budget.next_return(now);
                        (Some(c), cause)
                    }
                },
                None => (Some(c), cause),
            };
        }
        // 本机管道 > 别的（两次切换至少隔 5 秒，同「换到更好的」）
        if let Some(p) = self.routes.iter().find(|r| r.live() && r.kind == RouteKind::Pipe).map(|r| r.id) {
            return if gap_ok && self.budget.allows(Cause::Better, now) { (Some(p), Cause::Better) } else { (Some(c), Cause::Better) };
        }
        // 换到更好的：还没验证的新直连、可疑的、可疑换下还在冷却里的不参加
        let ok = |r: &Route| r.live() && r.id != c && r.suspect.is_none() && r.verify == Verify::Done && !self.excluded(r, now);
        // 直连优先：发送路由是 Relay、有能换的直连就换过去，不比 RTT。每次选路都看（计时协程每轮），预算回来、冷却到点时
        // 自己换上
        let direct = if cr.kind == RouteKind::Relay { self.direct_first(self.routes.iter().filter(|r| ok(r))) } else { None };
        // 同一种之间比 `rtt_idle`（两条都要有），低 20% 且至少低 10ms 才换：直连不因为 RTT 换回 Relay
        let best = direct.or_else(|| {
            let cidle = cr.rtt_idle()?;
            self.routes
                .iter()
                .filter(|r| ok(r) && r.kind == cr.kind)
                .filter_map(|r| r.rtt_idle().map(|v| (v, r.id)))
                .min()
                .filter(|(v, _)| better(*v, cidle))
                .map(|(_, id)| id)
        });
        match best {
            Some(b) => {
                if !gap_ok {
                    (Some(c), Cause::Better)
                } else if self.budget.allows(Cause::Better, now) {
                    (Some(b), Cause::Better)
                } else {
                    self.reselect_at = self.budget.next_return(now);
                    (Some(c), Cause::Better)
                }
            }
            _ => (Some(c), Cause::Dead),
        }
    }

    /// 响应方：在「最近一个让 `recv` 前进的主控方 SESS 来自的那条路由」上发；那条死了或可疑就换任意一条
    /// 不可疑的活路由。除非当前的死了或可疑，两次切换至少隔 `max(1s, 2×rtt)`，到点当场重选；跟着换的预算用完了留在当前这条，
    /// 预算回来时当场重选。
    fn pick_responder(&mut self, cur: Option<RouteId>, now: Instant) -> (Option<RouteId>, Cause) {
        let follow = self.last_peer_sess_route.filter(|id| self.route(*id).is_some_and(|r| r.live()));
        let Some(cr) = cur.and_then(|c| self.route(c)) else { return (self.fallback_pick(follow, now), Cause::Dead) };
        let c = cr.id;
        if let Some(sus) = cr.suspect {
            let cause = class_cause(sus.class);
            self.probe_others(c, now);
            return match self.suspect_target(c, follow, now) {
                Some(t) if sus.charged || self.budget.allows(cause, now) => (Some(t), cause),
                Some(_) => match self.fresh_fallback(c, follow, cause, now) {
                    Some(t) => (Some(t), Cause::SilentFresh),
                    None => {
                        self.reselect_at = self.budget.next_return(now);
                        (Some(c), cause)
                    }
                },
                None => (Some(c), cause),
            };
        }
        let dwell = probe_after(cr.rtt_thr());
        let Some(fr) = follow.filter(|f| *f != c).and_then(|f| self.route(f)) else { return (Some(c), Cause::Dead) };
        let f = fr.id;
        if fr.suspect.is_some() || self.excluded(fr, now) {
            return (Some(c), Cause::Dead);
        }
        if let Some(t) = self.last_switch
            && now < t + dwell
        {
            self.reselect_at = Some(t + dwell);
            return (Some(c), Cause::Follow);
        }
        if !self.budget.allows(Cause::Follow, now) {
            self.reselect_at = self.budget.next_return(now);
            return (Some(c), Cause::Follow);
        }
        (Some(f), Cause::Follow)
    }

    /// 主控方跟到对方新挂的路由：第 2 条触发以后（[`Core::attach_route`] 记下
    /// 新路由 N、当时的发送路由 X、挂上的时刻），对方让 `recv` 前进的 SESS 从 N 上来（`id` 就是收到它的路由），X 还是发送路由、
    /// 从 N 挂上以来没有进展，N 活着、不可疑、不是还没验证的直连、不在冷却里，「跟到对方新挂的路由」的预算（60 秒 2 次）
    /// 也还有：当场换到 N。只断了本端往对方的方向时，对方约 3 秒判静默、换到新路由，本端不用等 X 上对方的旧积压送完再判。
    ///
    /// 进展按 `t_progress` 看：迟到的旧帧确认也会刷新它，只会让这里不跟（回到原来按可疑判的路），不会误跟。
    pub(super) fn follow_peer_new(&mut self, id: RouteId, now: Instant) {
        let Some((n, x, at)) = self.peer_new.filter(|p| p.0 == id) else { return };
        if self.phase == Phase::Ended || self.send_route != Some(x) {
            self.peer_new = None;
            return;
        }
        let x_quiet = self.route(x).is_some_and(|r| r.live() && r.t_progress <= at);
        let n_ok = self.route(n).is_some_and(|r| r.live() && r.suspect.is_none() && r.verify != Verify::Pending && !self.excluded(r, now));
        if !x_quiet || !n_ok {
            self.peer_new = None;
            return;
        }
        if !self.budget.allows(Cause::PeerMoved, now) {
            return;
        }
        self.peer_new = None;
        self.log(&format!("route {x} no progress since peer attached route {n}, which brings new data: follow"));
        self.switch_to(Some(x), Some(n), Cause::PeerMoved, now);
    }

    /// 保留集合（主控方）：不在集合里的路由挂上（或换下来）10 秒后以 BYE `replaced` 关掉；
    /// 但最近 `max(3s, 3×rtt)` 里带来过进展或新数据就先不关（门限里的 `rtt`）。返回下一次要看的时刻。
    pub(super) fn retention(&mut self, now: Instant) -> Option<Instant> {
        let send = self.send_route?;
        let send_kind = self.route(send)?.kind;
        let mut keep = vec![send];
        if send_kind == RouteKind::Relay {
            // 发送路由是 Relay 时，最多再留一条正在试的直连（最近挂上的那条）
            if let Some(q) = self.routes.iter().filter(|r| r.live() && r.kind == RouteKind::Quic).max_by_key(|r| r.attached_at) {
                keep.push(q.id);
            }
        }
        let grace = self.t.extra_route_grace;
        let mut next: Option<Instant> = None;
        let mut close = Vec::new();
        for r in self.routes.iter().filter(|r| r.live() && !keep.contains(&r.id)) {
            let since = r.last_send_at.unwrap_or(r.attached_at).max(r.attached_at);
            let due = since + grace;
            if now < due {
                next = Some(next.map_or(due, |n| n.min(due)));
                continue;
            }
            let quiet = (r.rtt_thr() * 3).max(Duration::from_secs(3));
            let busy_until = r.last_activity + quiet;
            if now < busy_until {
                next = Some(next.map_or(busy_until, |n| n.min(busy_until)));
                continue;
            }
            close.push(r.id);
        }
        for id in close {
            self.log(&format!("route {id} not in retention set, replaced"));
            self.close_route(id, Some(ByeReason::Replaced), now);
        }
        next
    }

    /// 想不想并行建一条 Relay（「并行建 Relay」的条件）：发送路由可疑、没有别的能换的活路由（不可疑、不在
    /// 「因为可疑被换下的冷却」里），而且这次可疑已经扣过预算、或者预算还有。名额、建失败的退避、频率上限、
    /// 响应方的 30 秒间隔（和连续可疑 15 秒的例外，看 [`RelayWant::since`]）都是 node 的。
    pub fn relay_want(&mut self, now: Instant) -> Option<RelayWant> {
        if self.phase == Phase::Ended {
            return None;
        }
        let r = self.send_route.and_then(|id| self.route(id)).filter(|r| r.live())?;
        let (id, sus) = (r.id, r.suspect?);
        if self.suspect_target(id, None, now).is_some() {
            return None;
        }
        if !sus.charged && !self.budget.allows(class_cause(sus.class), now) {
            return None;
        }
        Some(RelayWant { route: id, class: sus.class, since: sus.since, charged: sus.charged })
    }

    /// node 真的开始为发送路由的可疑建一条 Relay 了：这次可疑还没扣过就扣一次，排队的从这时起
    /// 看结局；建失败、按退避重建的不再扣。返回 `false` = 条件已经不成立，不该建。
    pub fn relay_started(&mut self, now: Instant) -> bool {
        let Some(w) = self.relay_want(now) else { return false };
        if !w.charged {
            let cause = class_cause(w.class);
            self.budget.charge(cause, now);
            if let Some(s) = self.route_mut(w.route).and_then(|r| r.suspect.as_mut()) {
                s.charged = true;
            }
            if cause == Cause::Queue {
                self.queue_watch = Some(w.route);
            }
        }
        true
    }

    /// 本机网络变化（node 去抖、按 30 秒的间隔处理以后调）：每条直连路由各发一个探测 PING，不标可疑。
    pub fn on_net_change(&mut self, now: Instant) {
        self.sleep_sync(now);
        self.reset_direct_flap();
        for r in self.routes.iter_mut().filter(|r| r.live() && r.kind == RouteKind::Quic) {
            r.queue_probe();
            r.notify.notify_one();
        }
        self.driver.notify_one();
    }

    /// 一条路由的本地 IP 不在了（直连、Relay 都算，本机管道不算）：当场发探测 PING、标成可疑（静默）。
    pub fn on_local_ip_gone(&mut self, id: RouteId, now: Instant) {
        self.sleep_sync(now);
        let Some(r) = self.route_mut(id).filter(|r| r.live() && r.kind != RouteKind::Pipe) else { return };
        r.queue_probe();
        r.notify.notify_one();
        self.mark_suspect_direct(id, now);
        self.choose_send_route(now);
        self.update_waits(now);
    }

    /// 主控方收到对方的 `netchg`：每个会话每 10 秒最多处理一个；直连路由各发一个探测 PING
    /// （「探测 PING」第 4 条，不标可疑），再报给 node（立即重试直连）。
    pub(super) fn on_peer_netchg(&mut self, now: Instant) {
        if self.last_netchg.is_some_and(|t| now.saturating_duration_since(t) < NETCHG_GAP) {
            self.log("netchg ignored (10s)");
            return;
        }
        self.last_netchg = Some(now);
        self.reset_direct_flap();
        for r in self.routes.iter_mut().filter(|r| r.live() && r.kind == RouteKind::Quic) {
            r.queue_probe();
            r.notify.notify_one();
        }
        self.push_event(LinkEvent::PeerNetChg);
    }

    /// 验证新直连（主控方）：挂上时连发的 3 个 PING 都回了 PONG，或者挂上满 2 秒、至少回过 1 个 PONG，
    /// 算验证过（`route` 发 `ok:true`），当场再选一次发送路由；挂上 2 秒一个 PONG 都没回算 `noping`、关掉。成了发送路由的
    /// 在 [`Core::switch_to`] 里当场算验证过。返回下一次要看的时刻。
    pub(super) fn verify_directs(&mut self, now: Instant) -> Option<Instant> {
        let mut next: Option<Instant> = None;
        let mut passed = false;
        let pending: Vec<RouteId> = self.routes.iter().filter(|r| r.live() && r.verify == Verify::Pending).map(|r| r.id).collect();
        for id in pending {
            if self.phase == Phase::Ended {
                break;
            }
            // 前面关掉一条时重选，可能已经把它换成了发送路由、当场算验证过
            let Some(r) = self.route(id).filter(|r| r.live() && r.verify == Verify::Pending) else { continue };
            let due = r.attached_at + DIRECT_VERIFY_WAIT;
            if r.initial_answered >= INITIAL_PINGS || (now >= due && r.pongs > 0) {
                let ok = DirectVerdict::Ok { rtt: r.rtt_idle().or(r.srtt) };
                self.direct_verdict(id, ok, now);
                passed = true;
            } else if now >= due {
                self.direct_verdict(id, DirectVerdict::NoPing, now);
            } else {
                next = Some(next.map_or(due, |n| n.min(due)));
            }
        }
        if passed && self.phase != Phase::Ended {
            self.choose_send_route(now);
        }
        next
    }

    /// 验证完了：报给 node；`noping` 以 BYE `replaced` 关掉这条直连（规范只写了「关掉」，实现口径）。
    fn direct_verdict(&mut self, id: RouteId, v: DirectVerdict, now: Instant) {
        if let Some(r) = self.route_mut(id) {
            r.verify = Verify::Done;
        }
        self.log(&format!("direct route {id}: {v:?}"));
        self.push_event(LinkEvent::Direct { route: id, verdict: v });
        if v == DirectVerdict::NoPing {
            self.close_route(id, Some(ByeReason::Replaced), now);
        }
    }
}

/// 新路由要比当前低 20% 且至少低 10ms 才切。
pub(super) fn better(new: Duration, cur: Duration) -> bool {
    new * 5 < cur * 4 && cur.saturating_sub(new) >= Duration::from_millis(10)
}

/// 一组候选里选哪条（当前路由死了或可疑时）：有 `rtt_idle` 的取最低的；都没有，有 `srtt` 的取最低的；都没有取最早挂上的。
fn best_of<'a>(it: impl Iterator<Item = &'a Route> + Clone) -> Option<RouteId> {
    it.clone()
        .filter_map(|r| r.rtt_idle().map(|v| (v, r.id)))
        .min()
        .or_else(|| it.clone().filter_map(|r| r.srtt.map(|v| (v, r.id))).min())
        .map(|(_, id)| id)
        .or_else(|| it.min_by_key(|r| r.id).map(|r| r.id))
}

/// 可疑的哪一种扣哪一类的预算。
pub(super) fn class_cause(c: SuspectClass) -> Cause {
    match c {
        SuspectClass::Silent => Cause::Silent,
        SuspectClass::Queue => Cause::Queue,
    }
}

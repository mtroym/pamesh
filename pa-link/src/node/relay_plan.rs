//! 「并行建 Relay」和「重试节奏」里每个会话一端的那部分：什么时候可以开始建下一条 Relay 路由（名额、退避、
//! 频率，「活过 30 秒才回第一级」、响应方的 15 秒例外）。
//!
//! 纯状态机：不碰 IO、不拿别的锁，时刻都由调用方给。真的建路由在 `hs::relay_builder` 里，它每次问 [`RelayPlan::next`]，
//! 开始建、建成、失败时回报。
//!
//! - **名额**：同一时间最多一条在建（`building`），不管为什么建的。在建 = 从开始建，到判出「建成」或「失败」为止
//!   （挂上以后等第一次进展的那一段也算在建）。
//! - **两套退避**：恢复窗口里（所有路由都死了）按 `resume_backoff`（1 / 3 / 10 / 30 秒），不受 30 秒间隔和频率
//!   上限管；平时（可疑触发，由会话层路由选择给的 `want`）按 `relay_backoff`（2 / 10 / 30 秒）。进恢复窗口时可疑的那套作废
//!   （「从恢复节奏的第一级数起」）。两套都是**从失败的时刻**算。
//! - **建成以后**：不等退避（下一次受频率上限管），退避的级别留着；建成的这条活过 30 秒（从挂上算）才回到第一级
//!   （[`RelayPlan::lived`]）。
//! - **响应方**（不是主控方）：两次可疑触发的开始建至少隔 30 秒；发送路由已经连续可疑 15 秒以上的不受这 30 秒管。
//! - **频率上限**：可疑触发、建成了的，最近 60 秒最多 2 条。

use std::collections::VecDeque;
use std::time::Duration;
use tokio::time::Instant;

use crate::consts::{Limits, Timing};

/// 为什么建这一条。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Why {
    /// 恢复窗口里（所有路由都死了）。
    Recover,
    /// 发送路由可疑、又没有别的能换的活路由（会话层的路由选择判）。
    Suspect,
    /// 高优 Hub 回来（`HubEvent::Back`）后，主控方在比当前发送 Relay 所在 Hub 更优先、还没挂进会话的 Hub 里，按选路顺序
    /// 经第一台连得上的建一条 Relay（不一定是回来的那台）；挂进会话以后发送路由切不切，仍由路由选择按延迟门槛判。
    Failback,
}

/// 高优 Hub 恢复后的有界 Relay 回切最多尝试次数（应对两端重连错峰，不退避无限重试）。
const FAILBACK_MAX_TRIES: u8 = 3;

/// [`RelayPlan::next`] 的回答。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Next {
    /// 现在可以开始建。
    Start(Why),
    /// 要建，但要等到这个时刻（退避、30 秒间隔、频率上限）。
    Wait(Instant),
    /// 不用建（没在恢复窗口里、也没有可疑触发），或者已经有一条在建。
    Idle,
}

/// 计时参数（从 [`Timing`] / [`Limits`] 取）。
#[derive(Clone, Debug)]
pub(crate) struct PlanCfg {
    pub recover: Vec<Duration>,
    pub suspect: Vec<Duration>,
    pub lived: Duration,
    pub gap: Duration,
    pub exempt: Duration,
    pub rate_window: Duration,
    pub rate_max: usize,
}

impl PlanCfg {
    pub fn new(t: &Timing, l: &Limits) -> PlanCfg {
        PlanCfg {
            recover: t.resume_backoff.clone(),
            suspect: t.relay_backoff.clone(),
            lived: t.relay_lived,
            gap: t.relay_responder_gap,
            exempt: t.relay_responder_exempt,
            rate_window: t.relay_rate_window,
            rate_max: l.relay_built_max,
        }
    }
}

fn delay(sched: &[Duration], step: usize) -> Duration {
    sched.get(step).or(sched.last()).copied().unwrap_or(Duration::from_secs(1))
}

/// 一个会话一端的建 Relay 计划。
#[derive(Debug)]
pub(crate) struct RelayPlan {
    cfg: PlanCfg,
    /// 本端是会话响应方（不是主控方）：可疑触发的受 30 秒间隔管。
    responder: bool,
    /// 名额：有一条在建。
    building: bool,
    /// 本次在建对应的触发原因（供失败时区分是否推进退避级别）。
    building_why: Option<Why>,
    /// 在恢复窗口里。
    recovering: bool,
    /// 可疑触发：发送路由从什么时候起连续可疑（会话层的路由选择给）。`None` = 现在不要。
    want: Option<Instant>,
    /// 有界 Relay 回切触发状态：`(下次尝试时刻, 含本次在内的剩余次数, 已失败次数)`。
    failback: Option<(Instant, u8, usize)>,
    /// 本次 `Why::Failback` 在建失败后剩余的回切次数与已失败次数。
    failback_rem: Option<(u8, usize)>,
    rec_step: usize,
    sus_step: usize,
    /// 退避：这之前不开始（失败的时刻 + 这一级的间隔）。
    not_before: Option<Instant>,
    /// 响应方：上一次可疑触发的开始建。
    last_suspect_start: Option<Instant>,
    /// 可疑触发、建成了的时刻（频率上限）。
    built: VecDeque<Instant>,
}

impl RelayPlan {
    pub fn new(cfg: PlanCfg, responder: bool) -> RelayPlan {
        RelayPlan {
            cfg,
            responder,
            building: false,
            building_why: None,
            recovering: false,
            want: None,
            failback: None,
            failback_rem: None,
            rec_step: 0,
            sus_step: 0,
            not_before: None,
            last_suspect_start: None,
            built: VecDeque::new(),
        }
    }

    /// 现在该不该开始建一条。
    pub fn next(&mut self, now: Instant) -> Next {
        if self.building {
            return Next::Idle;
        }
        let backoff = self.not_before.filter(|t| *t > now);
        if self.recovering {
            return backoff.map_or(Next::Start(Why::Recover), Next::Wait);
        }
        while self.built.front().is_some_and(|t| now.saturating_duration_since(*t) >= self.cfg.rate_window) {
            self.built.pop_front();
        }
        let rate_wait = if self.built.len() >= self.cfg.rate_max { self.built.front().map(|t| *t + self.cfg.rate_window) } else { None };
        if let Some(since) = self.want {
            let mut at = backoff.unwrap_or(now);
            if self.responder
                && let Some(t) = self.last_suspect_start
                && now.saturating_duration_since(since) < self.cfg.exempt
            {
                // 例外到点时（连续可疑满 15 秒）也就不用再等 30 秒了
                at = at.max((t + self.cfg.gap).min(since + self.cfg.exempt));
            }
            if let Some(rw) = rate_wait {
                at = at.max(rw);
            }
            return if at > now { Next::Wait(at) } else { Next::Start(Why::Suspect) };
        }
        if let Some((fb, _, _)) = self.failback {
            let mut at = backoff.unwrap_or(now).max(fb);
            if let Some(rw) = rate_wait {
                at = at.max(rw);
            }
            return if at > now { Next::Wait(at) } else { Next::Start(Why::Failback) };
        }
        Next::Idle
    }

    /// 开始建（占名额）。
    pub fn started(&mut self, why: Why, now: Instant) {
        self.building = true;
        self.building_why = Some(why);
        match why {
            Why::Suspect => {
                self.last_suspect_start = Some(now);
                self.failback_rem = None;
            }
            Why::Failback => {
                let taken = self.failback.take();
                self.failback_rem = taken.map(|(_, left, tried)| (left.saturating_sub(1), tried));
            }
            Why::Recover => {
                self.failback_rem = None;
            }
        }
    }

    /// 这一条失败了（信令被拒、连不上、配对超时、第 2 条超时、`err`、挂上以后第一次进展之前就死了）：放名额，退避从现在算。
    /// 按现在在哪套节奏里算：建的过程中进了恢复窗口的，按恢复节奏（从第一级数起）；有界回切失败按固定间隔重排剩余次数且不抬高常规退避级别。
    pub fn failed(&mut self, now: Instant) {
        self.building = false;
        if self.building_why.take() == Some(Why::Failback) {
            if let Some((rem, tried)) = self.failback_rem.take()
                && rem > 0
                && !self.recovering
                && self.failback.is_none()
            {
                let d = delay(&self.cfg.suspect, tried + 1);
                self.failback = Some((now + d, rem, tried + 1));
            }
            return;
        }
        self.failback_rem = None;
        let d = if self.recovering {
            let d = delay(&self.cfg.recover, self.rec_step);
            self.rec_step += 1;
            d
        } else {
            let d = delay(&self.cfg.suspect, self.sus_step);
            self.sus_step += 1;
            d
        };
        self.not_before = Some(now + d);
    }

    /// 这一条建成了（挂进了会话、挂上以后有过一次进展）。可疑触发或回切计入频率上限、清掉这次触发（还要的话再给）。
    /// 退避的级别不动（活过 30 秒才回第一级，[`lived`](Self::lived)）。
    pub fn built(&mut self, why: Why, now: Instant) {
        self.building = false;
        self.building_why = None;
        self.not_before = None;
        match why {
            Why::Suspect => {
                self.built.push_back(now);
                self.want = None;
            }
            Why::Failback => {
                self.built.push_back(now);
                self.failback_rem = None;
            }
            Why::Recover => {}
        }
    }

    /// 建成的那条活过了 30 秒：可疑的退避回到第一级。
    pub fn lived(&mut self) {
        self.sus_step = 0;
    }

    /// 活过多久才算（[`lived`](Self::lived)）。
    pub fn lived_after(&self) -> Duration {
        self.cfg.lived
    }

    /// 可疑触发（A 线）：发送路由从 `since` 起连续可疑、没有别的能换的活路由、换路由的预算还有。重复调只更新 `since`
    /// （取最早的）。恢复窗口里忽略。
    pub fn want(&mut self, since: Instant) {
        if self.recovering {
            return;
        }
        self.want = Some(self.want.map_or(since, |w| w.min(since)));
    }

    /// 不再可疑了（A 线）：没开始的不建了；在建的照样建完。
    pub fn unwant(&mut self) {
        self.want = None;
    }

    /// 进了恢复窗口：恢复节奏从第一级数起、立刻可以建；可疑与回切的那套触发作废。
    pub fn enter_recovery(&mut self) {
        self.recovering = true;
        self.rec_step = 0;
        self.sus_step = 0;
        self.not_before = None;
        self.want = None;
        self.failback = None;
        self.failback_rem = None;
    }

    /// 请求在指定时刻触发高优 Hub Relay 回切（仅在未进恢复窗口时登记，最多尝试 [`FAILBACK_MAX_TRIES`] 次）。
    pub fn request_failback(&mut self, at: Instant) {
        if !self.recovering {
            let next_at = self.failback.map_or(at, |(prev, _, _)| prev.min(at));
            self.failback = Some((next_at, FAILBACK_MAX_TRIES, 0));
        }
    }

    /// 在建的 `Why::Failback` 试探无需继续（条件不再成立或已无需回切）时收尾并保留期间新排队的回切请求。
    pub fn failback_skipped(&mut self) {
        if self.building_why == Some(Why::Failback) {
            self.building = false;
            self.building_why = None;
            self.failback_rem = None;
        }
    }

    /// 出了恢复窗口（有活路由了）。
    pub fn leave_recovery(&mut self) {
        if self.recovering {
            self.recovering = false;
            self.rec_step = 0;
            self.not_before = None;
        }
    }

    /// 重置退避、立即重试（本机名册追上、收到对方认证过的信令、Hub 回来）。`at`：Hub 回来时给的抖动
    /// （第一次重试挑在 0–5 秒里），其余是现在。30 秒间隔和频率上限不受影响。
    pub fn reset(&mut self, at: Instant) {
        self.rec_step = 0;
        self.sus_step = 0;
        self.not_before = Some(at);
    }

    /// 把下一次重试提前到现在、不动级别（`who` 里对方回来了、`since` 变了）。只管恢复节奏：`who` 只在有会话在恢复
    /// 窗口里、或者有对端在新建的退避里时才问。
    pub fn advance(&mut self, now: Instant) {
        if self.recovering && self.not_before.is_some_and(|t| t > now) {
            self.not_before = Some(now);
        }
    }
}

#[cfg(test)]
mod tests;

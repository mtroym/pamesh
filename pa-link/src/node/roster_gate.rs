//! 握手对本端名册状态的检查（握手第 4 步和确认时复核、发起方发第 1 条之前和收到第 2 条时、Relay 发起前），以及
//! 「名册多久没确认过追平了」的计时。
//!
//! - `mode:"new"` 只在 `CaughtUp` 时放行；
//! - `mode:"resume"`：`Frozen` 一律拒；`CaughtUp` 放行；`Behind`、`HomeUnreachable`（含名册喂入方停摆）放行，但名册从
//!   最近一次确认追平以后、第一次确认不了算起超过 [`Timing::roster_resume_limit`]（默认 10 分钟）就拒（`err:"roster"` /
//!   BYE `roster`）。落后期间放行 `resume`、收件停摆当场转 `HomeUnreachable` 以后，名册一直确认不了时，
//!   已吊销、本端还不知道的成员断了路由也能一直 `resume`；这条给它一个上限。已经在跑、没断路由的会话不受影响。
//!
//! 起点：「确认」看 [`crate::Roster::confirmed`]，不看 `state()`。要是从名册离开 `CaughtUp` 起算，断开 home 以后
//! 共享名册要先在 `CaughtUp` 上停 T（默认 10 分钟）才转 `HomeUnreachable`，实际要约 T + 10 分钟才拒；现在断开的那一刻名册
//! 就报「没确认」，计时从这时开始。名册报 `CaughtUp` 但没确认的这段（断开后的前 T），`resume` 照样放行（和 `new` 一样，
//! `resume` 不比 `new` 严），计时也不清零；名册离开 `CaughtUp` 的那一刻已经超过上限就当场拒。所以从断开算，拒 `resume`
//! 的时刻是 max(T, 上限)，两个默认都是 10 分钟；两者用的钟不同（T 按共享名册注入的墙钟，上限按这里的单调钟）。
//!
//! 只拦握手：名册报 `CaughtUp` 但 [`crate::Roster::handshake_hold`] 为真（共享名册等满放弃了
//! 对端声称的名册头、条目还没到，或者影子重放还没追上本端已有的条数）时，这里把它当 `Behind`：`new` 拒，`resume` 按上限。
//! 计时照旧从第一次确认不了算：对端报头那一刻名册就落后、没确认，放弃不是确认，不清零，所以放弃以后 `resume` 只剩
//! 「离报头 10 分钟」减去等的 2 分钟。Dial 在已有会话上开新通道、入站 Relay 信令、`idle_end` 看的是 `state()`，不经过这里，
//! 照 `CaughtUp` 处理。
//!
//! 计时放在 `pa-link`：所有名册实现（`pa-gate` 的 `E2eRoster`、linkprobe、测试名册）共用一份；用 tokio 的单调钟（测试里
//! 可暂停）。名册只报「此刻确认没确认」这个事实（[`crate::Roster::confirmed`]，默认 = `CaughtUp`），不报时刻，免得两边的钟
//! 混用。名册监视（`changes()` 每变一次）和每次握手检查都观察一次：第一次看到没确认时记下时刻，看到确认清零。两次观察之间
//! 「没确认 → 确认 → 又没确认」看不见，计时从第一次算，偏长（fail-closed）；名册实现按 trait 约定在变成没确认时递增
//! `changes()`，所以起点最多晚一次通知。

use std::sync::Mutex;
use std::time::Duration;
use tokio::time::Instant;

use super::host::Host;
use crate::consts::Timing;
use crate::types::RosterState;
use crate::wire::json::Mode;

/// 名册最近一次确认追平以后、第一次确认不了的时刻（单调钟）；确认着的时候为 `None`。
#[derive(Default)]
pub(crate) struct RosterAge {
    since: Mutex<Option<Instant>>,
}

impl RosterAge {
    /// 看一眼名册确认没确认：没确认时记下 `now`（已经记过就不动），确认了清零。返回已经多久没确认（确认着为 `None`）。
    /// 锁中毒按「已经很久」处理（fail-closed）。
    pub(crate) fn observe(&self, confirmed: bool, now: Instant) -> Option<Duration> {
        let Ok(mut since) = self.since.lock() else {
            return (!confirmed).then_some(Duration::MAX);
        };
        if confirmed {
            *since = None;
            return None;
        }
        Some(now.saturating_duration_since(*since.get_or_insert(now)))
    }
}

/// 名册状态是否允许这个模式（`behind_for`：已经多久没确认追平，见 [`RosterAge::observe`]）。
/// 吊销不归这里管：对方、本端在不在册由握手第 1 步和确认时复核（`peer_ok` / `self_in_roster`）照旧查。
pub(crate) fn allows(state: RosterState, mode: Mode, behind_for: Option<Duration>, limit: Duration) -> bool {
    match (mode, state) {
        (Mode::New, s) => s == RosterState::CaughtUp,
        (Mode::Resume, RosterState::CaughtUp) => true,
        (Mode::Resume, RosterState::Behind | RosterState::HomeUnreachable) => behind_for.is_none_or(|d| d <= limit),
        (Mode::Resume, RosterState::Frozen) => false,
    }
}

impl Host {
    /// 握手各处共用的名册状态检查（握手第 4 步和确认时复核、发起方、Relay 发起前）：读一次状态、记一次计时、按
    /// [`allows`] 判。
    pub(crate) fn roster_allows(&self, mode: Mode) -> bool {
        let (state, confirmed) = self.roster_confirmed();
        let behind_for = self.roster_age.observe(confirmed, Instant::now());
        allows(state, mode, behind_for, roster_resume_limit(&self.t))
    }

    /// 名册监视看到一次变化：记一次计时（不等下一次握手才发现名册没确认了）。
    pub(crate) fn observe_roster_age(&self) {
        let (_, confirmed) = self.roster_confirmed();
        let _ = self.roster_age.observe(confirmed, Instant::now());
    }

    /// 握手看的名册状态和「确认没确认」。名册报 `CaughtUp` 但要求拦握手（[`crate::Roster::handshake_hold`]）时当
    /// `Behind`；不在 `CaughtUp` 的一律当没确认（实现报得不一致时偏严）。
    fn roster_confirmed(&self) -> (RosterState, bool) {
        let state = match self.roster.state() {
            RosterState::CaughtUp if self.roster.handshake_hold() => RosterState::Behind,
            s => s,
        };
        (state, state == RosterState::CaughtUp && self.roster.confirmed())
    }
}

fn roster_resume_limit(t: &Timing) -> Duration {
    t.roster_resume_limit
}

#[cfg(test)]
#[path = "tests/roster_gate.rs"]
mod tests;

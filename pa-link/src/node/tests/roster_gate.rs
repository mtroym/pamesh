//! 名册多久没确认追平的计时和放行规则，用暂停的 tokio 时钟（「确认」看
//! `Roster::confirmed`，默认等于 `CaughtUp`）。握手各处接线的用例在 `crate::tests::roster_limit`。

use std::time::Duration;
use tokio::time::{Instant, advance};

use super::{RosterAge, allows};
use crate::types::RosterState::{self, Behind, CaughtUp, Frozen, HomeUnreachable};
use crate::wire::json::Mode::{self, New, Resume};

const LIMIT: Duration = Duration::from_secs(600);

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// 看一眼再判（宿主每次握手检查都是这么做的）；名册报 `CaughtUp` 就算确认（`Roster::confirmed` 的默认实现）。
fn check(age: &RosterAge, s: RosterState, m: Mode) -> bool {
    check_c(age, s, s == CaughtUp, m)
}

/// 同 [`check`]，「确认没确认」单独给。
fn check_c(age: &RosterAge, s: RosterState, confirmed: bool, m: Mode) -> bool {
    allows(s, m, age.observe(confirmed, Instant::now()), LIMIT)
}

/// 计时从「第一次确认不了」起算，名册报 `CaughtUp` 但没确认的这段（断开 home 后的前 T）
/// `resume`、`new` 照样放行，但计时不清零：断开 10 分 01 秒后名册转 `HomeUnreachable`，当场拒 `resume`。修之前
/// 从离开 `CaughtUp` 起算，这时才开始计，要再过 10 分钟。只有真正确认才清零。
#[tokio::test(start_paused = true)]
async fn unconfirmed_caught_up_keeps_counting() {
    let age = RosterAge::default();
    assert!(check_c(&age, CaughtUp, false, Resume) && check_c(&age, CaughtUp, false, New), "断开当场：CaughtUp 照样放行");
    advance(secs(601)).await;
    assert!(check_c(&age, CaughtUp, false, Resume), "还报 CaughtUp 就放行（resume 不比 new 严）");
    assert!(!check_c(&age, HomeUnreachable, false, Resume), "离开 CaughtUp 时已经 10 分 01 秒没确认：当场拒");
    assert!(check_c(&age, CaughtUp, true, Resume), "确认了");
    assert!(check_c(&age, Behind, false, Resume), "确认过以后重新计时");
    advance(secs(300)).await;
    assert!(check_c(&age, CaughtUp, false, Resume), "回到 CaughtUp，但没确认");
    advance(secs(240)).await;
    assert!(check_c(&age, Behind, false, Resume), "又落后：离第一次确认不了 9 分钟");
    advance(secs(61)).await;
    assert!(!check_c(&age, Behind, false, Resume), "10 分 01 秒：中间那段 CaughtUp 没清零");
}

/// `Behind`、`HomeUnreachable`：9 分 59 秒放行 `resume`，10 分 01 秒拒；`new` 一直拒。修之前`resume` 一直放行。
#[tokio::test(start_paused = true)]
async fn behind_or_unreachable_resume_allowed_until_limit() {
    for s in [Behind, HomeUnreachable] {
        let age = RosterAge::default();
        assert!(check(&age, s, Resume), "{s:?}：刚离开 CaughtUp");
        assert!(!check(&age, s, New), "{s:?}：new 照旧拒");
        advance(secs(599)).await;
        assert!(check(&age, s, Resume), "{s:?}：9 分 59 秒放行");
        advance(secs(2)).await;
        assert!(!check(&age, s, Resume), "{s:?}：10 分 01 秒拒");
        assert!(!check(&age, s, New), "{s:?}：new 照旧拒");
    }
}

/// 「持续不在 `CaughtUp`」不分哪种：`Behind` 5 分钟后转 `HomeUnreachable`（比如收件停摆），不重新计时。
#[tokio::test(start_paused = true)]
async fn switching_between_non_caught_up_states_keeps_counting() {
    let age = RosterAge::default();
    assert!(check(&age, Behind, Resume));
    advance(secs(300)).await;
    assert!(check(&age, HomeUnreachable, Resume));
    advance(secs(301)).await;
    assert!(!check(&age, HomeUnreachable, Resume), "从第一次离开 CaughtUp 算，共 10 分 01 秒");
    assert!(!check(&age, Behind, Resume));
}

/// 回到 `CaughtUp` 清零：从**最近一次**离开算。9 分钟落后、追平、再落后 9 分钟（离第一次离开 18 分钟）照样放行，
/// 再过 1 分 01 秒才拒。
#[tokio::test(start_paused = true)]
async fn caught_up_resets_the_clock() {
    let age = RosterAge::default();
    assert!(check(&age, Behind, Resume));
    advance(secs(540)).await;
    assert!(check(&age, CaughtUp, Resume) && check(&age, CaughtUp, New), "追平以后两种都放行");
    assert!(check(&age, Behind, Resume), "又落后了，重新计时");
    advance(secs(540)).await;
    assert!(check(&age, Behind, Resume), "离最近一次离开 9 分钟");
    advance(secs(61)).await;
    assert!(!check(&age, Behind, Resume), "离最近一次离开 10 分 01 秒");
    assert!(check(&age, CaughtUp, Resume), "追平就放行");
}

/// 表本身：`Frozen` 一律拒；`new` 只看 `CaughtUp`，和计时无关；`CaughtUp` 一律放行。
#[test]
fn frozen_always_refused_new_needs_caught_up() {
    for d in [None, Some(Duration::ZERO), Some(LIMIT), Some(Duration::MAX)] {
        assert!(!allows(Frozen, Resume, d, LIMIT), "{d:?}");
        assert!(!allows(Frozen, New, d, LIMIT), "{d:?}");
        assert!(!allows(Behind, New, d, LIMIT), "{d:?}");
        assert!(!allows(HomeUnreachable, New, d, LIMIT), "{d:?}");
        assert!(allows(CaughtUp, New, d, LIMIT) && allows(CaughtUp, Resume, d, LIMIT), "{d:?}");
    }
    assert!(allows(Behind, Resume, Some(LIMIT), LIMIT), "正好 10 分钟还放行（超过才拒）");
    assert!(!allows(Behind, Resume, Some(LIMIT + Duration::from_millis(1)), LIMIT));
}

/// 计时的锁中毒了：没确认一律当作「已经很久」（fail-closed），`CaughtUp` 照常放行。
#[tokio::test(start_paused = true)]
async fn poisoned_age_lock_is_fail_closed() {
    let age = RosterAge::default();
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _g = age.since.lock().unwrap();
        panic!("poison");
    }));
    assert!(age.since.is_poisoned());
    assert!(!check(&age, Behind, Resume));
    assert!(!check(&age, HomeUnreachable, Resume));
    assert!(check(&age, CaughtUp, Resume) && check(&age, CaughtUp, New));
    assert!(!check_c(&age, HomeUnreachable, false, Resume));
}

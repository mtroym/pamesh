use super::*;

fn s(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn cfg() -> PlanCfg {
    PlanCfg::new(&Timing::default(), &Limits::default())
}

fn plan(responder: bool) -> (RelayPlan, Instant) {
    (RelayPlan::new(cfg(), responder), Instant::now())
}

/// 主控方：可疑触发立刻建；失败按 2 / 10 / 30 秒、之后每 30 秒，从失败的时刻算（不是从开始建算）。
#[test]
fn suspect_backoff_from_failure_time() {
    let (mut p, t0) = plan(false);
    assert_eq!(p.next(t0), Next::Idle, "没触发不建");
    p.want(t0);
    assert_eq!(p.next(t0), Next::Start(Why::Suspect));
    p.started(Why::Suspect, t0);
    assert_eq!(p.next(t0), Next::Idle, "名额：一条在建");
    // 35 秒的配对超时以后才失败：退避从失败算，不是马上又建
    let f1 = t0 + s(35);
    p.failed(f1);
    assert_eq!(p.next(f1), Next::Wait(f1 + s(2)));
    let mut t = f1 + s(2);
    for d in [10, 30, 30, 30] {
        assert_eq!(p.next(t), Next::Start(Why::Suspect));
        p.started(Why::Suspect, t);
        t += s(1);
        p.failed(t);
        assert_eq!(p.next(t), Next::Wait(t + s(d)));
        t += s(d);
    }
}

/// 建成就清零的话，挂上就死的 Relay 每次都把退避清掉：活过 30 秒才回第一级。建成以后下一次不等退避。
#[test]
fn level_resets_only_after_lived() {
    let (mut p, t0) = plan(false);
    p.want(t0);
    p.started(Why::Suspect, t0);
    p.failed(t0 + s(1)); // 下一级 10 秒
    p.want(t0);
    let t = t0 + s(3);
    p.started(Why::Suspect, t);
    p.built(Why::Suspect, t + s(1));
    assert_eq!(p.next(t + s(1)), Next::Idle, "建成清掉了这次触发");
    // 建成的那条马上就死了，又可疑：不等退避，立刻建
    p.want(t + s(2));
    assert_eq!(p.next(t + s(2)), Next::Start(Why::Suspect));
    p.started(Why::Suspect, t + s(2));
    p.failed(t + s(3));
    assert_eq!(p.next(t + s(3)), Next::Wait(t + s(13)), "级别没回第一级：10 秒");
    // 活过 30 秒：回第一级
    p.lived();
    p.started(Why::Suspect, t + s(13));
    p.failed(t + s(14));
    assert_eq!(p.next(t + s(14)), Next::Wait(t + s(16)));
}

/// 频率上限：可疑触发、建成了的，最近 60 秒（滑动）最多 2 条，到了上限等最早那条滑出去。
#[test]
fn rate_limit_two_per_minute() {
    let (mut p, t0) = plan(false);
    for i in 0..2 {
        let t = t0 + s(i * 5);
        p.want(t);
        assert_eq!(p.next(t), Next::Start(Why::Suspect));
        p.started(Why::Suspect, t);
        p.built(Why::Suspect, t + s(1));
    }
    let t = t0 + s(20);
    p.want(t);
    assert_eq!(p.next(t), Next::Wait(t0 + s(61)), "第 3 条要等第 1 条滑出 60 秒");
    assert_eq!(p.next(t0 + s(61)), Next::Start(Why::Suspect));
    // 失败的不计入频率上限
    let (mut p, t0) = plan(false);
    for i in 0..5 {
        let t = t0 + s(i * 100);
        p.want(t);
        assert_eq!(p.next(t), Next::Start(Why::Suspect), "第 {i} 次");
        p.started(Why::Suspect, t);
        p.failed(t);
    }
}

/// 会话响应方：两次可疑触发的开始建至少隔 30 秒（成败都算）；连续可疑 15 秒以上的不受这 30 秒管。
#[test]
fn responder_gap_and_exemption() {
    let (mut p, t0) = plan(true);
    p.want(t0);
    assert_eq!(p.next(t0), Next::Start(Why::Suspect), "第一次不用等");
    p.started(Why::Suspect, t0);
    p.built(Why::Suspect, t0 + s(1));
    // 误报建的 Relay 被关了，3 秒后又可疑：等到「上次开始 + 30 秒」和「连续可疑满 15 秒」里早的那个
    let since = t0 + s(3);
    p.want(since);
    assert_eq!(p.next(since), Next::Wait(since + s(15)));
    assert_eq!(p.next(since + s(15)), Next::Start(Why::Suspect), "连续可疑 15 秒：例外");
    // 开始得晚的触发：30 秒间隔先到
    let (mut p, t0) = plan(true);
    p.want(t0);
    p.started(Why::Suspect, t0);
    p.failed(t0 + s(20)); // 退避 2 秒
    // 那次可疑结束了（A 线 unwant）；25 秒时又一次新的可疑（同一次可疑的 `since` 取最早的，不会被重设）
    p.unwant();
    let since = t0 + s(25);
    p.want(since);
    assert_eq!(p.next(since), Next::Wait(t0 + s(30)));
    // 主控方不受这 30 秒管
    let (mut p, t0) = plan(false);
    p.want(t0);
    p.started(Why::Suspect, t0);
    p.built(Why::Suspect, t0 + s(1));
    p.want(t0 + s(3));
    assert_eq!(p.next(t0 + s(3)), Next::Start(Why::Suspect));
}

/// 恢复窗口：按 1 / 3 / 10 / 30 秒、之后每 30 秒；不受 30 秒间隔、频率上限管，但仍占名额；进窗口时可疑的退避作废。
#[test]
fn recovery_rhythm_and_slot() {
    let (mut p, t0) = plan(true);
    // 先把频率上限用满、响应方的间隔也占上
    for i in 0..2 {
        let t = t0 + s(i * 31);
        p.want(t);
        p.started(Why::Suspect, t);
        p.built(Why::Suspect, t);
    }
    p.want(t0 + s(40));
    p.started(Why::Suspect, t0 + s(62));
    // 建的过程中所有路由都死了
    p.enter_recovery();
    assert_eq!(p.next(t0 + s(62)), Next::Idle, "名额：那一条还在建");
    p.failed(t0 + s(63));
    assert_eq!(p.next(t0 + s(63)), Next::Wait(t0 + s(64)), "按恢复节奏的第一级（1 秒）");
    let mut t = t0 + s(64);
    for d in [3, 10, 30, 30] {
        assert_eq!(p.next(t), Next::Start(Why::Recover), "不受间隔和频率上限管");
        p.started(Why::Recover, t);
        p.failed(t);
        assert_eq!(p.next(t), Next::Wait(t + s(d)));
        t += s(d);
    }
    p.want(t);
    assert_eq!(p.next(t), Next::Start(Why::Recover), "恢复窗口里忽略可疑触发");
    p.leave_recovery();
    assert_eq!(p.next(t), Next::Idle);
}

/// 重置：级别回第一级、到 `at` 就可以建；提前：只把恢复节奏的下一次挪到现在、级别不动。
#[test]
fn reset_and_advance() {
    let (mut p, t0) = plan(false);
    p.enter_recovery();
    for _ in 0..3 {
        p.started(Why::Recover, t0);
        p.failed(t0);
    }
    assert_eq!(p.next(t0), Next::Wait(t0 + s(10)));
    p.advance(t0 + s(1));
    assert_eq!(p.next(t0 + s(1)), Next::Start(Why::Recover));
    p.started(Why::Recover, t0 + s(1));
    p.failed(t0 + s(1));
    assert_eq!(p.next(t0 + s(1)), Next::Wait(t0 + s(31)), "提前不动级别：30 秒");
    p.reset(t0 + s(4));
    assert_eq!(p.next(t0 + s(2)), Next::Wait(t0 + s(4)), "抖动");
    p.started(Why::Recover, t0 + s(4));
    p.failed(t0 + s(4));
    assert_eq!(p.next(t0 + s(4)), Next::Wait(t0 + s(5)), "回到第一级");
}

/// 高优 Hub 回切（Failback）：最多有界重试 3 次、失败不抬升退避级数、支持取消、受频率上限约束、进恢复窗口时作废。
#[test]
fn failback_is_bounded_and_does_not_escalate_backoff() {
    let (mut p, t0) = plan(false);
    p.want(t0);
    p.started(Why::Suspect, t0);
    p.failed(t0 + s(1)); // sus_step=1, not_before = t0 + 3s
    p.unwant();

    // 在可疑退避窗到期前安排 failback，必须等到 not_before，并支持最多 3 次有界重试
    p.request_failback(t0 + s(2));
    assert_eq!(p.next(t0 + s(2)), Next::Wait(t0 + s(3)));
    assert_eq!(p.next(t0 + s(3)), Next::Start(Why::Failback));
    p.started(Why::Failback, t0 + s(3));
    p.failed(t0 + s(4));
    assert_eq!(p.next(t0 + s(4)), Next::Wait(t0 + s(14)), "第 1 次 failback 失败后按 10 秒重试");

    assert_eq!(p.next(t0 + s(14)), Next::Start(Why::Failback));
    p.started(Why::Failback, t0 + s(14));
    p.failed(t0 + s(15));
    assert_eq!(p.next(t0 + s(15)), Next::Wait(t0 + s(45)), "第 2 次 failback 失败后按 30 秒重试");

    assert_eq!(p.next(t0 + s(45)), Next::Start(Why::Failback));
    p.started(Why::Failback, t0 + s(45));
    p.failed(t0 + s(46));
    assert_eq!(p.next(t0 + s(46)), Next::Idle, "用尽 3 次后停止回切重试");

    // 常规 Suspect 仍保留此前仅到第 1 级的退避（10s）
    p.want(t0 + s(46));
    assert_eq!(p.next(t0 + s(46)), Next::Start(Why::Suspect));
    p.started(Why::Suspect, t0 + s(46));
    p.failed(t0 + s(47));
    assert_eq!(p.next(t0 + s(47)), Next::Wait(t0 + s(57)), "仍停在第 2 级 10 秒而非被 failback 抬高");

    // failback_skipped 仅收尾当前在建试探，且保留期间新到的回切请求
    p.unwant();
    p.request_failback(t0 + s(60));
    p.started(Why::Failback, t0 + s(60));
    p.failback_skipped();
    assert_eq!(p.next(t0 + s(61)), Next::Idle);

    // 在建期间并发涌入更高优 Hub 的 request_failback 时，built / failed / failback_skipped 均不得吞掉新请求
    p.request_failback(t0 + s(70));
    p.started(Why::Failback, t0 + s(70));
    p.request_failback(t0 + s(71));
    p.built(Why::Failback, t0 + s(71));
    assert_eq!(p.next(t0 + s(71)), Next::Start(Why::Failback));

    p.started(Why::Failback, t0 + s(71));
    p.request_failback(t0 + s(72));
    p.failed(t0 + s(72));
    assert_eq!(p.next(t0 + s(72)), Next::Start(Why::Failback), "并发新回切不得被旧失败的 10s 重试覆盖");

    p.started(Why::Failback, t0 + s(72));
    p.request_failback(t0 + s(73));
    p.failback_skipped();
    assert_eq!(p.next(t0 + s(73)), Next::Start(Why::Failback), "并发新回切不得被 failback_skipped 清空");
    p.started(Why::Failback, t0 + s(73));
    p.built(Why::Failback, t0 + s(74));
    assert_eq!(p.next(t0 + s(74)), Next::Idle);

    // 进入恢复窗口时清除待执行的 failback
    p.request_failback(t0 + s(80));
    p.enter_recovery();
    p.leave_recovery();
    assert_eq!(p.next(t0 + s(80)), Next::Idle);
}

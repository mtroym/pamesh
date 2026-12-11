//! `pamesh roster head <N>`：输出本端名册第 N 条的完整累积哈希。只读：不推进落盘的高水位，不改成员目录里的任何文件。
//!
//! 用处：名册因对端名册头核对不上而冻结（`docs/specs/e2e.md` §4.1「对端名册头检查点」）时，冻结证据里有报头者报的哈希
//! （`reported=`）和本端的（`local=`），都是完整的 64 位十六进制；要分清是 Hub 换了条目还是报头的 device 编了假名册头，得到
//! 别的 device 上（先是报头的那台）看第 N 条的累积哈希。`roster show` 只给名册头的短指纹，比不了。同一台 device 对同一位置
//! 前后报了两个哈希而冻结时，证据里是前后两个完整哈希，没有 `local=`（本端还没有第 N 条），同样拿到报头的那台和别的 device
//! 上比（`docs/specs/e2e.md` §4.1「处置」第 4 条）。
//!
//! 为什么只读：这条命令和 `roster show` 一样先从 Hub 同步名册，Hub 给什么就算出什么。本目录落盘的高水位（`roster_high.json`）
//! 不低于 N 时，第 N 条是这个目录以前就钉住的那段历史上的，Hub 这次给了别的会被高水位核对出来、按冻结报错；低于 N 时，结果
//! 只是 Hub 这次给的。照常打开的话，同步会把高水位推进到 Hub 这次给的名册头：再跑一次，上一次 Hub 喂的那一段也算「钉住的」了，
//! 这台机器的防回滚状态也被钉到 Hub 现在给的分支上。所以用 [`DirAccess::ReadOnly`] 打开，高水位只核对、不推进，反复运行结论
//! 不变。高水位不低于 N 也只说明这个哈希不是这次同步才拿到的，不说明它独立于 Hub：当初落盘时 Hub 给的就可能是替换分支。
//!
//! 照样拿成员目录的锁：守护进程开着同一个身份目录时报「已经有进程在用」，要先停掉它（默认布局里守护进程用 `<state_dir>/node`，
//! 命令默认用 `<state_dir>/device`，不冲突）。
//!
//! 只输出名册里的公开数据（累积哈希、条数、状态、高水位位置），不碰私钥、恢复密钥和令牌。名册冻结时报错，不输出哈希（冻结的
//! 那台自己的哈希在冻结证据里）。

use pa_e2e::{Head, HighWaterFile, HighWaterStore, RosterState, SharedRoster};
use serde::Serialize;

use crate::cli_mgmt::{CommonOpts, IdentityRole, RosterHeadArgs};
use crate::error::{PameshError, PameshResult};
use crate::mgmt::fs_io::{CliIo, read_pinned_genesis};
use crate::mgmt::hub_io::{DirAccess, open_member_allow_unsettled, require_caught_up};
use crate::mgmt::meta::{load_meta, resolve_roster_conv};

/// `roster head` 的输出（`--json` 原样序列化）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct HeadReport {
    /// 名册位置（从 0 数）。
    pub n: u32,
    /// 第 n 条的累积哈希，完整 64 位小写十六进制。
    pub acc: String,
    /// 本端名册条数。
    pub roster_len: u32,
    pub roster_state: &'static str,
    /// 本目录落盘的高水位位置（没有为 `None`）。这条命令不推进它，运行前后一样。
    pub high_water_n: Option<u32>,
    /// 本次运行之前落盘的高水位已不低于 n：第 n 条是这个目录以前就钉住的那段历史上的，这次同步 Hub 换不掉（换了按冻结报错）。
    /// 只说明不是这次同步才拿到的，不说明独立于 Hub。
    pub covered_by_prior_high_water: bool,
}

/// 从已同步的共享名册取第 `n` 条的累积哈希。`prior` 是这次运行之前落盘的高水位。冻结时报错、不给哈希；`n` 超出本端条数时报错。
pub(crate) fn head_report(shared: &SharedRoster, n: u32, prior: Option<Head>) -> PameshResult<HeadReport> {
    let state = shared.roster_state();
    if state == RosterState::Frozen {
        return Err(PameshError::E2e(format!("名册已冻结: {}", shared.frozen().unwrap_or_default())));
    }
    let roster_len = shared.with_roster(|r| r.len())?;
    let acc = shared.acc_at(n).ok_or_else(|| {
        PameshError::InvalidArg(format!("本端名册只有 {roster_len} 条（第 0 到第 {} 条），没有第 {n} 条", roster_len.saturating_sub(1)))
    })?;
    let prior_n = prior.map(|h| h.n);
    Ok(HeadReport {
        n,
        acc: hex::encode(acc),
        roster_len,
        roster_state: state_label(state),
        high_water_n: prior_n,
        covered_by_prior_high_water: prior_n.is_some_and(|p| p >= n),
    })
}

fn state_label(st: RosterState) -> &'static str {
    match st {
        RosterState::CaughtUp => "CaughtUp",
        RosterState::Behind => "Behind",
        RosterState::HomeUnreachable => "HomeUnreachable",
        RosterState::Frozen => "Frozen",
    }
}

/// `pamesh roster head <N>`：只读打开成员目录、同步名册（要求追平），输出第 N 条的完整累积哈希和落盘的高水位。
pub async fn run_roster_head(common: &CommonOpts, args: RosterHeadArgs, io: &mut CliIo<'_>) -> PameshResult<()> {
    let (dir, cfg) = common.resolve_dir_and_config(IdentityRole::Device)?;
    let meta = load_meta(&dir)?;
    let pinned_gen = read_pinned_genesis(&dir)?.ok_or_else(|| PameshError::E2e("本目录尚未钉住创世".into()))?;
    let par2 = meta.as_ref().is_none_or(|m| m.par2);
    let rconv = resolve_roster_conv(common.roster.as_deref(), common.net_id.as_deref(), meta.as_ref(), Some(pinned_gen), !par2)?;
    let timeout = common.timeout_duration()?;
    // 只读打开，落盘的高水位运行前后一样，在哪里读都行；旧版目录还没迁移出来的 `state.json.roster_acc` 不算（只会少报覆盖）
    let prior = HighWaterFile::new(dir.join(pa_e2e::FILE_ROSTER_HIGH), Some(pinned_gen))
        .load()
        .map_err(|source| PameshError::Io { context: "读取名册高水位".into(), source })?;

    let (shared, member, hub, state) = open_member_allow_unsettled(
        &dir,
        DirAccess::ReadOnly,
        &rconv,
        meta.as_ref(),
        cfg.as_ref(),
        &common.merged_hub_specs(),
        common.token_file.as_deref(),
        &common.spki_pin,
        common.member_auth,
        common.auth_hub_id.as_deref(),
        par2,
        timeout,
        common.verbose,
        io,
    )
    .await?;
    let (_member, hub) = require_caught_up(&shared, member, hub, state, io).await?;
    let report = head_report(&shared, args.n, prior);
    hub.flush_and_close(io).await;
    let report = report?;

    if common.json {
        writeln!(io.stdout, "{}", serde_json::to_string_pretty(&report)?)?;
        return Ok(());
    }
    writeln!(io.stdout, "名册第 {} 条的累积哈希：{}", report.n, report.acc)?;
    let hw = report.high_water_n.map_or_else(|| "无".to_owned(), |n| format!("第 {n} 条"));
    writeln!(io.stdout, "本端 {} 条，状态 {}；落盘的高水位：{hw}（这条命令只读，不推进它）。", report.roster_len, report.roster_state)?;
    if report.covered_by_prior_high_water {
        writeln!(
            io.stdout,
            "这次运行之前落盘的高水位已经不低于第 {} 条：这个哈希是本目录以前就钉住的那段历史上的，不是这次同步才拿到的（Hub 这次换了会报冻结）；\
             当初钉住时 Hub 给的也可能是替换分支，最好多比几台 device。",
            report.n
        )?;
    } else {
        writeln!(
            io.stdout,
            "注意：落盘的高水位低于第 {} 条，这个哈希是照 Hub 这次给的名册算的，Hub 给什么就是什么，不能单凭它决定重启。",
            report.n
        )?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "cmd_roster_head_tests.rs"]
mod tests;

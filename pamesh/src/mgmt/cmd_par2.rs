//! PAR2 M1/M2 运维子命令：`hubs`、`upgrade`（`show`/`declare`）与 `person`。

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use pa_e2e::{
    HubRecord, Kind, MemberSession, OP_GROUP_ROTATE, OP_PERSON_ADD, OP_PERSON_REVOKE, OP_PERSON_ROTATE, RecoveryKey, Roster, SharedRoster,
};
use serde::Serialize;

use crate::cli_mgmt::{CommonOpts, IdentityRole, UpgradeDeclareArgs};
use crate::error::{PameshError, PameshResult};
use crate::mgmt::fs_io::{CliIo, read_pinned_genesis, read_recovery_secret, sanitize_display};
use crate::mgmt::hub_io::{LiveHub, open_synced_member, publish_and_wait_proposal};
use crate::mgmt::meta::{CliMeta, load_meta, resolve_roster_conv};

mod hubs;
mod person;

pub use hubs::{run_hubs_add, run_hubs_list, run_hubs_remove, run_hubs_set_addr, run_hubs_set_home};
pub use person::{run_person_add, run_person_assign, run_person_list, run_person_revoke};

fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn parse_kind(raw: &str) -> PameshResult<Kind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "device" => Ok(Kind::Device),
        "node" => Ok(Kind::Node),
        "web" => Ok(Kind::Web),
        other => Err(PameshError::InvalidArg(format!("kind 仅支持 device、node 或 web，收到: {other}"))),
    }
}

fn op_label(op: u16) -> String {
    match op {
        OP_PERSON_ADD => "person_add".into(),
        OP_PERSON_REVOKE => "person_revoke".into(),
        OP_PERSON_ROTATE => "person_rotate".into(),
        OP_GROUP_ROTATE => "group_rotate".into(),
        other => format!("op_{other}"),
    }
}

/// 统一 M2 全集判定：ops 16..=19 均已声明时 `m2_enabled == true`。
fn is_m2_fully_declared(r: &Roster) -> bool {
    let ops = r.declared_ops();
    [OP_PERSON_ADD, OP_PERSON_REVOKE, OP_PERSON_ROTATE, OP_GROUP_ROTATE].iter().all(|op| ops.contains(op))
}

async fn open_par2_member(
    common: &CommonOpts,
    io: &mut CliIo<'_>,
) -> PameshResult<(Arc<SharedRoster>, MemberSession, LiveHub, Option<CliMeta>, String, PathBuf)> {
    let (dir, cfg) = common.resolve_dir_and_config(IdentityRole::Device)?;
    let timeout = common.timeout_duration()?;
    let meta = load_meta(&dir)?;
    let pinned = read_pinned_genesis(&dir)?;
    let roster_conv = resolve_roster_conv(common.roster.as_deref(), common.net_id.as_deref(), meta.as_ref(), pinned, false)?;

    let (shared, member, hub) = open_synced_member(
        &dir,
        &roster_conv,
        meta.as_ref(),
        cfg.as_ref(),
        &common.merged_hub_specs(),
        common.token_file.as_deref(),
        &common.spki_pin,
        common.member_auth,
        common.auth_hub_id.as_deref(),
        true,
        timeout,
        common.verbose,
        io,
    )
    .await?;

    let is_par2 = shared.with_roster(|r| r.is_par2())?;
    if !is_par2 {
        hub.flush_and_close(io).await;
        return Err(PameshError::Roster("该子命令仅支持 PAR2 名册（当前目录为 PAR1）".into()));
    }
    Ok((shared, member, hub, meta, roster_conv, dir))
}

fn read_verified_group_key(common: &CommonOpts, shared: &SharedRoster, io: &mut CliIo<'_>) -> PameshResult<RecoveryKey> {
    let raw = read_recovery_secret(common.recovery_key_file.as_deref(), io, "输入组密钥（PAR2 单人网即恢复密钥）：")?;
    let rk = RecoveryKey::parse_text(&raw)?;
    let expected = shared.with_roster(|r| r.group_id())?;
    if rk.kfpr() != expected {
        return Err(PameshError::Roster("这把密钥不是当前名册的组密钥".into()));
    }
    Ok(rk)
}

#[derive(Serialize)]
struct HubItemView {
    hub_id: String,
    is_home: bool,
    addrs: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    zone: Option<String>,
    pins: Vec<String>,
    stun: Vec<String>,
    turn: Vec<String>,
}

#[derive(Serialize)]
struct MailboxHomeView {
    kind: &'static str,
    target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    fpr: Option<String>,
    hub_id: String,
    effective_hub_id: String,
    generation: u16,
}

fn hub_record_view(h: &HubRecord, is_home: bool) -> HubItemView {
    HubItemView {
        hub_id: h.hub_id.clone(),
        is_home,
        addrs: h.addrs.clone(),
        zone: h.zone.clone(),
        pins: h.pins.iter().map(hex::encode).collect(),
        stun: h.stun.clone(),
        turn: h.turn.clone(),
    }
}

/// `pamesh upgrade show`
pub async fn run_upgrade_show(common: &CommonOpts, io: &mut CliIo<'_>) -> PameshResult<()> {
    let (shared, _member, hub, _meta, roster_conv, _dir) = open_par2_member(common, io).await?;
    let (ops, m2_ready, hold, head_n) = shared.with_roster(|r| {
        let ops: Vec<u16> = r.declared_ops().into_iter().collect();
        let m2 = is_m2_fully_declared(r);
        let hold = r.upgrade_required().map(|u| (u.op, u.min_version.clone(), u.desc.clone(), u.why.clone()));
        (ops, m2, hold, r.head().map(|h| h.n))
    })?;
    hub.flush_and_close(io).await;

    let named: Vec<serde_json::Value> = ops.iter().map(|&op| serde_json::json!({"op": op, "name": op_label(op)})).collect();

    if common.json {
        let out = serde_json::json!({
            "roster_conv": roster_conv,
            "head": head_n,
            "m2_enabled": m2_ready,
            "declared_ops": named,
            "upgrade_required": hold.as_ref().map(|(op, mv, desc, why)| serde_json::json!({
                "op": op, "min_version": mv, "desc": desc, "why": why
            })),
        });
        writeln!(io.stdout, "{}", serde_json::to_string_pretty(&out)?)?;
    } else {
        writeln!(
            io.stdout,
            "名册扩展能力（{}，M2 人层={}）：",
            sanitize_display(&roster_conv),
            if m2_ready { "已启用" } else { "未启用" }
        )?;
        if ops.is_empty() {
            writeln!(io.stdout, "  尚未声明任何扩展 op（当前仅 M1 基础集合 1–7）")?;
        } else {
            for op in &ops {
                writeln!(io.stdout, "  op {op}: {}", op_label(*op))?;
            }
        }
        if let Some((op, mv, _desc, why)) = hold {
            writeln!(io.stdout, "升级冻结：op={op} min_version={mv} ({})", sanitize_display(&why))?;
        }
    }
    Ok(())
}

/// `pamesh upgrade declare`
pub async fn run_upgrade_declare(common: &CommonOpts, args: UpgradeDeclareArgs, io: &mut CliIo<'_>) -> PameshResult<()> {
    let mut ops_set: BTreeSet<u16> = args.op.into_iter().collect();
    if args.m2 {
        ops_set.extend([OP_PERSON_ADD, OP_PERSON_REVOKE, OP_PERSON_ROTATE, OP_GROUP_ROTATE]);
    }
    if ops_set.is_empty() {
        return Err(PameshError::InvalidArg("请指定 --m2 或至少一个 --op <号>".into()));
    }
    if let Some(&bad) = ops_set.iter().find(|&&op| (1..=7).contains(&op)) {
        return Err(PameshError::InvalidArg(format!("基础 op {bad}（1–7）不可通过 upgrade 重复声明")));
    }
    let ops: Vec<u16> = ops_set.into_iter().collect();

    let timeout = common.timeout_duration()?;
    let (shared, member, mut hub, _meta, _rconv, _dir) = open_par2_member(common, io).await?;
    let group_key = match read_verified_group_key(common, &shared, io) {
        Ok(k) => k,
        Err(e) => {
            hub.flush_and_close(io).await;
            return Err(e);
        }
    };
    let ops_text: Vec<String> = ops.iter().map(|&op| format!("{op}({})", op_label(op))).collect();
    if let Err(e) = io.confirm(
        &format!("声明启用扩展操作 [{}]（min_version={}）？", ops_text.join(", "), sanitize_display(&args.min_version)),
        common.yes,
    ) {
        hub.flush_and_close(io).await;
        return Err(e);
    }

    let proposal =
        match member.propose(|r, now| r.new_par2_upgrade(&group_key, ops.clone(), args.min_version.clone(), args.desc.clone(), now)) {
            Ok(p) => p,
            Err(e) => {
                hub.flush_and_close(io).await;
                return Err(e.into());
            }
        };
    let pos = publish_and_wait_proposal(&shared, &member, &mut hub, proposal, timeout, io).await?;
    hub.flush_and_close(io).await;

    if common.json {
        let out = serde_json::json!({
            "action": "upgrade_declared",
            "pos": pos,
            "ops": ops,
            "min_version": args.min_version,
            "desc": args.desc,
        });
        writeln!(io.stdout, "{}", serde_json::to_string_pretty(&out)?)?;
    } else {
        writeln!(io.stdout, "已声明升级扩展 op [{}]（pos=#{pos}）", ops_text.join(", "))?;
    }
    Ok(())
}

//! 名册查看、只读快照导出、成员吊销、状态检查与恢复密钥轮换命令（`roster` / `recover`）。
//!
//! 统一使用 `SharedRoster` 与 `MemberSession` 读取和提交提案；离线状态检查绝不假报 `CaughtUp`。

use std::collections::HashMap;
use std::sync::Arc;

use pa_e2e::{
    AddedBy, Fpr, HighWaterFile, HighWaterStore, Kind, OP_GROUP_ROTATE, OP_PERSON_ROTATE, Par2Key, RecoveryKey, Roster, RosterState,
    SigRole,
};
use pa_proto::id::{NetGenesis, short_hex};
use serde::Serialize;
use serde_json::json;

use crate::cli_mgmt::{
    CommonOpts, IdentityRole, RecoverRevokeArgs, RecoverRotateArgs, RosterExportArgs, RosterRevokeArgs, RosterStatusArgs,
};
use crate::error::{PameshError, PameshResult};
use crate::mgmt::fs_io::{
    CliIo, emit_or_write_recovery_key, load_identity_strict, precheck_recovery_out_path, read_pinned_genesis, read_recovery_secret,
    sanitize_display, verify_existing_dir_permissions, write_file_0600_atomic,
};
use crate::mgmt::hub_io::{DirAccess, find_member_in_roster, open_member_allow_unsettled, open_synced_member, publish_and_wait_proposal};
use crate::mgmt::meta::{load_meta, resolve_roster_conv};

/// 只读名册快照（供 `roster show --json` 与 `roster export` 复用，绝不含私钥、恢复密钥或令牌）。
#[derive(Clone, Debug, Serialize)]
pub struct RosterSnapshot {
    pub format: String,
    pub net_name: String,
    pub genesis: String,
    pub net_id: String,
    pub roster_id: String,
    pub roster_conv: String,
    pub roster_state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frozen_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head_n: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head_short: Option<String>,
    pub group_key_id: String,
    pub declared_ops: Vec<u16>,
    pub persons: Vec<PersonSnapshot>,
    pub members: Vec<MemberSnapshot>,
    pub hubs: Vec<HubSnapshot>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PersonSnapshot {
    pub pid: String,
    pub kfpr_short: String,
    pub active: bool,
    pub added_at: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<u32>,
    pub home_hub: String,
    pub home_generation: u16,
}

#[derive(Clone, Debug, Serialize)]
pub struct MemberSnapshot {
    pub cid: String,
    pub kind: String,
    pub fpr: String,
    pub fpr_short: String,
    pub active: bool,
    pub added_at: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<u32>,
    pub added_by: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub person: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mailbox_home: Option<String>,
    pub is_me: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct HubSnapshot {
    pub hub_id: String,
    pub is_home: bool,
    pub addrs: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    pub pins: Vec<String>,
    pub stun: Vec<String>,
    pub turn: Vec<String>,
}

fn roster_state_label(st: RosterState) -> &'static str {
    match st {
        RosterState::CaughtUp => "CaughtUp",
        RosterState::Behind => "Behind",
        RosterState::HomeUnreachable => "HomeUnreachable",
        RosterState::Frozen => "Frozen",
    }
}

fn build_snapshot(
    r: &Roster,
    net_name: &str,
    rconv: &str,
    state: RosterState,
    frozen_reason: Option<String>,
    me_fpr: Fpr,
) -> RosterSnapshot {
    let ng = NetGenesis(r.genesis());
    let names: HashMap<Fpr, String> = r.all().map(|m| (m.fpr, m.member.cid.clone())).collect();
    let home_id = r.home().map(|h| h.hub_id.clone());

    let persons = r
        .persons()
        .into_iter()
        .map(|p| PersonSnapshot {
            pid: p.pid.clone(),
            kfpr_short: short_hex(&p.kfpr),
            active: !p.is_revoked(),
            added_at: p.added_at,
            revoked_at: p.revoked_at,
            home_hub: p.home.hub_id.clone(),
            home_generation: p.home.generation,
        })
        .collect();

    let members = r
        .all()
        .map(|m| {
            let is_me = m.fpr == me_fpr;
            let added_by = match m.added_by {
                AddedBy::Genesis => "创世".into(),
                AddedBy::Member(f) => names.get(&f).cloned().unwrap_or_else(|| f.short()),
                AddedBy::Recovery(_) => "恢复/人密钥".into(),
            };
            let mailbox_home = r.member_mailbox_home(&m.fpr).map(|mh| {
                let h = if mh.hub_id.is_empty() { "<home>" } else { mh.hub_id.as_str() };
                format!("{h}@g{}", mh.generation)
            });
            MemberSnapshot {
                cid: m.member.cid.clone(),
                kind: m.member.kind.as_str().to_owned(),
                fpr: m.fpr.to_hex(),
                fpr_short: m.fpr.short(),
                active: !m.is_revoked(),
                added_at: m.added_at,
                revoked_at: m.revoked_at,
                added_by,
                person: r.member_owner(&m.fpr).map(str::to_owned),
                mailbox_home,
                is_me,
            }
        })
        .collect();

    let hubs = r
        .hubs()
        .into_iter()
        .map(|h| HubSnapshot {
            is_home: home_id.as_deref() == Some(h.hub_id.as_str()),
            hub_id: h.hub_id,
            addrs: h.addrs,
            zone: h.zone,
            pins: h.pins.iter().map(hex::encode).collect(),
            stun: h.stun,
            turn: h.turn,
        })
        .collect();

    RosterSnapshot {
        format: if r.is_par2() { "PAR2".into() } else { "PAR1".into() },
        net_name: net_name.to_owned(),
        genesis: ng.to_hex(),
        net_id: ng.net_id(),
        roster_id: ng.short(),
        roster_conv: rconv.to_owned(),
        roster_state: roster_state_label(state).to_owned(),
        frozen_reason,
        head_n: r.head().map(|h| h.n),
        head_short: r.head().map(|h| short_hex(&h.h)),
        group_key_id: short_hex(&r.group_id()),
        declared_ops: r.declared_ops().into_iter().collect(),
        persons,
        members,
        hubs,
    }
}

/// `pamesh roster show`：在线重放名册并展示成员、人层归属、Hub 清单与 `RosterState`。
pub async fn run_roster_show(common: &CommonOpts, io: &mut CliIo<'_>) -> PameshResult<()> {
    let (dir, cfg) = common.resolve_dir_and_config(IdentityRole::Device)?;
    let meta = load_meta(&dir)?;
    let pinned_gen = read_pinned_genesis(&dir)?.ok_or_else(|| PameshError::E2e("本目录尚未钉住创世".into()))?;
    let par2 = meta.as_ref().is_none_or(|m| m.par2);
    let rconv = resolve_roster_conv(common.roster.as_deref(), common.net_id.as_deref(), meta.as_ref(), Some(pinned_gen), !par2)?;
    let timeout = common.timeout_duration()?;

    let (shared, member, hub) = open_synced_member(
        &dir,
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

    let state = shared.roster_state();
    let frozen = shared.frozen();
    let net_name = meta.as_ref().and_then(|m| m.net_name.clone()).unwrap_or_else(|| "default".into());
    let snap = shared.with_roster(|r| {
        if r.is_empty() {
            return Err(PameshError::Roster(format!("Hub 上 {rconv} 还没有创世条目")));
        }
        Ok(build_snapshot(r, &net_name, &rconv, state, frozen.clone(), member.identity().fpr()))
    })??;
    hub.flush_and_close(io).await;

    if common.json {
        writeln!(io.stdout, "{}", serde_json::to_string_pretty(&snap)?)?;
        return Ok(());
    }

    writeln!(
        io.stdout,
        "名册 ID {}（{}，{}，net_id={}）：状态 {}，头 {}/{}，组/恢复密钥 {}",
        snap.roster_id,
        snap.format,
        snap.roster_conv,
        snap.net_id,
        snap.roster_state,
        snap.head_n.map_or_else(|| "-".into(), |n| n.to_string()),
        snap.head_short.as_deref().unwrap_or("-"),
        snap.group_key_id
    )?;
    if let Some(why) = &snap.frozen_reason {
        writeln!(io.stdout, "冻结原因：{}", sanitize_display(why))?;
    }
    if !snap.declared_ops.is_empty() {
        writeln!(io.stdout, "已声明扩展 ops：{:?}", snap.declared_ops)?;
    }
    writeln!(io.stdout, "成员（{}）：", snap.members.len())?;
    for m in &snap.members {
        let st = match m.revoked_at {
            Some(at) => format!("已吊销(第{at}条)"),
            None => "在册".into(),
        };
        let person = m.person.as_deref().unwrap_or("-");
        let mh = m.mailbox_home.as_deref().unwrap_or("-");
        let me = if m.is_me { "  <- 这台" } else { "" };
        writeln!(
            io.stdout,
            "  {:<18} {:<7} {}  {:<14} person={:<10} home={:<12} by={}(#{}) {}",
            sanitize_display(&m.cid),
            m.kind,
            m.fpr_short,
            st,
            sanitize_display(person),
            sanitize_display(mh),
            sanitize_display(&m.added_by),
            m.added_at,
            me
        )?;
    }
    if !snap.persons.is_empty() {
        writeln!(io.stdout, "人层（{}）：", snap.persons.len())?;
        for p in &snap.persons {
            let st = if p.active { "在册" } else { "已吊销" };
            let hh = if p.home_hub.is_empty() { "<home>" } else { p.home_hub.as_str() };
            writeln!(io.stdout, "  {:<16} kfpr={}  {}  home={hh}@g{}", sanitize_display(&p.pid), p.kfpr_short, st, p.home_generation)?;
        }
    }
    if !snap.hubs.is_empty() {
        writeln!(io.stdout, "Hub 列表（{}）：", snap.hubs.len())?;
        for h in &snap.hubs {
            let role = if h.is_home { "home" } else { "ordinary" };
            let zone = h.zone.as_deref().unwrap_or("-");
            let sanitized_addrs: Vec<String> = h.addrs.iter().map(|a| sanitize_display(a)).collect();
            writeln!(
                io.stdout,
                "  {:<18} [{:<8}] zone={:<8} pins={} addrs={}",
                sanitize_display(&h.hub_id),
                role,
                sanitize_display(zone),
                h.pins.len(),
                sanitized_addrs.join(", ")
            )?;
        }
    }
    Ok(())
}

/// `pamesh roster export`：导出只读名册快照 JSON（stdout 或 `--out` 0600 原子文件）。
pub async fn run_roster_export(common: &CommonOpts, args: RosterExportArgs, io: &mut CliIo<'_>) -> PameshResult<()> {
    let (dir, cfg) = common.resolve_dir_and_config(IdentityRole::Device)?;
    let meta = load_meta(&dir)?;
    let pinned_gen = read_pinned_genesis(&dir)?.ok_or_else(|| PameshError::E2e("本目录尚未钉住创世".into()))?;
    let par2 = meta.as_ref().is_none_or(|m| m.par2);
    let rconv = resolve_roster_conv(common.roster.as_deref(), common.net_id.as_deref(), meta.as_ref(), Some(pinned_gen), !par2)?;
    let timeout = common.timeout_duration()?;

    let (shared, member, hub) = open_synced_member(
        &dir,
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

    let state = shared.roster_state();
    let frozen = shared.frozen();
    let net_name = meta.as_ref().and_then(|m| m.net_name.clone()).unwrap_or_else(|| "default".into());
    let snap = shared.with_roster(|r| build_snapshot(r, &net_name, &rconv, state, frozen.clone(), member.identity().fpr()))?;
    hub.flush_and_close(io).await;

    let json_bytes = serde_json::to_vec_pretty(&snap)?;
    if let Some(out_path) = &args.out {
        write_file_0600_atomic(out_path, &json_bytes)?;
        writeln!(io.stdout, "已导出只读名册快照至 {}（0600，{} 字节）。", out_path.display(), json_bytes.len())?;
    } else {
        writeln!(io.stdout, "{}", String::from_utf8_lossy(&json_bytes))?;
    }
    Ok(())
}

/// `pamesh roster status`：检查当前 `RosterState` 与目录权限健康（离线时绝不假报 `CaughtUp`）。
pub async fn run_roster_status(common: &CommonOpts, args: RosterStatusArgs, io: &mut CliIo<'_>) -> PameshResult<()> {
    let (dir, cfg) = common.resolve_dir_and_config(IdentityRole::Device)?;
    let perm_warnings = verify_existing_dir_permissions(&dir)?;
    let id = load_identity_strict(&dir)?;
    let meta = load_meta(&dir)?;
    let pinned_gen = read_pinned_genesis(&dir)?;
    let par2 = meta.as_ref().is_none_or(|m| m.par2);
    let rconv = resolve_roster_conv(common.roster.as_deref(), common.net_id.as_deref(), meta.as_ref(), pinned_gen, !par2)?;

    if args.offline {
        let hw = HighWaterFile::new(dir.join(pa_e2e::FILE_ROSTER_HIGH), pinned_gen).load().ok().flatten();
        let state = if pinned_gen.is_some() { RosterState::HomeUnreachable } else { RosterState::Behind };
        let out = json!({
            "mode": "offline",
            "dir": dir.display().to_string(),
            "cid": id.cid(),
            "fpr": id.fpr().short(),
            "pinned": pinned_gen.is_some(),
            "genesis": pinned_gen.map(hex::encode),
            "roster_conv": rconv,
            "roster_state": roster_state_label(state),
            "high_water_n": hw.map(|h| h.n),
            "permission_warnings": perm_warnings,
        });
        if common.json {
            writeln!(io.stdout, "{}", serde_json::to_string_pretty(&out)?)?;
        } else {
            writeln!(
                io.stdout,
                "离线状态：cid={}（{}），名册会话 {}，状态 {}（离线不报 CaughtUp），高水位={:?}。",
                id.cid(),
                id.fpr().short(),
                rconv,
                roster_state_label(state),
                hw.map(|h| h.n)
            )?;
        }
        return Ok(());
    }

    let timeout = common.timeout_duration()?;
    let (shared, member, hub, state) = open_member_allow_unsettled(
        &dir,
        DirAccess::ReadWrite,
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

    let status = member.status()?;
    let hw = shared.high_water();
    let (my_active, my_kind, upgrade_req) = shared.with_roster(|r| {
        let rec = r.lookup(&id.fpr());
        let active = rec.is_some_and(|x| !x.is_revoked());
        let kind = rec.map(|x| x.member.kind.as_str().to_owned());
        let upg = r.upgrade_required().map(|u| u.why().to_owned());
        (active, kind, upg)
    })?;
    hub.flush_and_close(io).await;

    let out = json!({
        "mode": "online",
        "cid": status.cid,
        "fpr": status.fpr,
        "kind": my_kind,
        "active": my_active,
        "roster_conv": rconv,
        "roster_state": roster_state_label(state),
        "caught_up": status.caught_up,
        "welcomed": status.welcomed,
        "roster_seq": status.roster_seq,
        "roster_target": status.roster_target,
        "roster_len": status.roster_len,
        "high_water_n": hw.map(|h| h.n),
        "frozen": status.frozen,
        "upgrade_required": upgrade_req,
        "permission_warnings": perm_warnings,
    });
    if common.json {
        writeln!(io.stdout, "{}", serde_json::to_string_pretty(&out)?)?;
    } else {
        writeln!(
            io.stdout,
            "名册状态：{}（cid={}，fpr={}，在册={}，seq={}/{}，高水位={:?}）",
            roster_state_label(state),
            status.cid,
            status.fpr,
            my_active,
            status.roster_seq,
            status.roster_target,
            hw.map(|h| h.n)
        )?;
        if let Some(fz) = &status.frozen {
            writeln!(io.stdout, "冻结原因：{}", sanitize_display(fz))?;
        }
    }
    Ok(())
}

/// `pamesh roster revoke` / `pamesh revoke`：本机 device 吊销同人 node、web 或自己。
pub async fn run_roster_revoke(common: &CommonOpts, args: RosterRevokeArgs, io: &mut CliIo<'_>) -> PameshResult<()> {
    let (dir, cfg) = common.resolve_dir_and_config(IdentityRole::Device)?;
    let meta = load_meta(&dir)?;
    let pinned_gen = read_pinned_genesis(&dir)?.ok_or_else(|| PameshError::E2e("本目录尚未钉住创世".into()))?;
    let par2 = meta.as_ref().is_none_or(|m| m.par2);
    let rconv = resolve_roster_conv(common.roster.as_deref(), common.net_id.as_deref(), meta.as_ref(), Some(pinned_gen), !par2)?;
    let timeout = common.timeout_duration()?;

    let (shared, member, mut hub) = open_synced_member(
        &dir,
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

    let (rec, tree_active) = shared.with_roster(|r| {
        let rec = find_member_in_roster(r, &args.target, false)?;
        let tree: Vec<String> = r
            .added_by(&rec.fpr)
            .into_iter()
            .filter(|x| !x.is_revoked())
            .map(|x| format!("{}（{}，{}）", x.member.cid, x.member.kind, x.fpr.short()))
            .collect();
        Ok::<_, PameshError>((rec, tree))
    })??;

    let mut q = format!("吊销 {}（{}，{}）？", rec.member.cid, rec.member.kind, rec.fpr.short());
    if !tree_active.is_empty() {
        q.push_str(&format!(
            "\n它加进来的这些成员会保留（如需连带吊销请用 `pamesh recover revoke --cascade`）：{}",
            tree_active.join("、")
        ));
    }
    io.confirm(&q, common.yes)?;

    let prop = member.propose_revoke(rec.fpr)?;
    let pos = publish_and_wait_proposal(&shared, &member, &mut hub, prop, timeout, io).await?;
    let revoked_list = collect_revoked_at(&shared, pos)?;
    hub.flush_and_close(io).await;

    emit_revoke_output(common, pos, &revoked_list, rec.member.kind == Kind::Device && rec.fpr != member.identity().fpr(), io)
}

/// `pamesh recover revoke`：使用恢复/组/人密钥吊销任意成员（含失守 device 与 `--cascade` 连带子树）。
pub async fn run_recover_revoke(common: &CommonOpts, args: RecoverRevokeArgs, io: &mut CliIo<'_>) -> PameshResult<()> {
    let (dir, cfg) = common.resolve_dir_and_config(IdentityRole::Device)?;
    let meta = load_meta(&dir)?;
    let pinned_gen = read_pinned_genesis(&dir)?.ok_or_else(|| PameshError::E2e("本目录尚未钉住创世".into()))?;
    let par2 = meta.as_ref().is_none_or(|m| m.par2);
    let rconv = resolve_roster_conv(common.roster.as_deref(), common.net_id.as_deref(), meta.as_ref(), Some(pinned_gen), !par2)?;
    let timeout = common.timeout_duration()?;

    let secret = read_recovery_secret(common.recovery_key_file.as_deref(), io, "恢复/组/人密钥：")?;
    let rk = RecoveryKey::parse_text(&secret)?;

    let (shared, member, mut hub) = open_synced_member(
        &dir,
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

    let precheck = shared.with_roster(|r| {
        if r.is_par2() {
            if args.as_person {
                let Some(prec) = r.persons().into_iter().find(|p| !p.is_revoked() && p.kfpr == rk.kfpr()) else {
                    return Err(PameshError::Roster("输入的密钥不匹配名册中任何未吊销的人密钥".into()));
                };
                let rec = find_member_in_roster(r, &args.target, true)?;
                if r.member_owner(&rec.fpr) != Some(prec.pid.as_str()) {
                    return Err(PameshError::Roster(format!("人密钥（pid={}）不能跨人吊销成员 {}", prec.pid, rec.member.cid)));
                }
            } else if r.group_id() != rk.kfpr() {
                return Err(PameshError::Roster("输入的密钥不是当前名册组密钥（若使用的是人密钥，请加 --as-person）".into()));
            }
        } else if r.recovery_id() != rk.rfpr() {
            return Err(PameshError::Roster("输入的密钥不是当前名册恢复密钥".into()));
        }
        let rec = find_member_in_roster(r, &args.target, true)?;
        let seen = r.head().ok_or_else(|| PameshError::Roster("名册尚未有创世条目".into()))?;
        let tree: Vec<String> = r
            .added_by(&rec.fpr)
            .into_iter()
            .filter(|x| !x.is_revoked())
            .map(|x| format!("{}（{}，{}）", x.member.cid, x.member.kind, x.fpr.short()))
            .collect();
        Ok::<_, PameshError>((rec, seen, tree))
    })?;
    let (rec, seen_head, tree_active) = match precheck {
        Ok(v) => v,
        Err(e) => {
            hub.flush_and_close(io).await;
            return Err(e);
        }
    };

    if rec.is_revoked() && !args.cascade {
        hub.flush_and_close(io).await;
        return Err(PameshError::Roster(format!("{} 已吊销；如需连带吊销其子树请加 --cascade", rec.member.cid)));
    }
    if rec.is_revoked() && tree_active.is_empty() {
        hub.flush_and_close(io).await;
        return Err(PameshError::Roster("目标及其 add 子树均已不在册，无需再次吊销".into()));
    }

    let mut q = if rec.is_revoked() {
        format!("{}（{}，{}）已吊销，连带吊销其子树成员？", rec.member.cid, rec.member.kind, rec.fpr.short())
    } else {
        format!("用恢复密钥吊销 {}（{}，{}）？", rec.member.cid, rec.member.kind, rec.fpr.short())
    };
    if !tree_active.is_empty() {
        if args.cascade {
            q.push_str(&format!("\n会连带吊销：{}", tree_active.join("、")));
        } else {
            q.push_str(&format!("\n其子树成员将保留（加 --cascade 可连带吊销）：{}", tree_active.join("、")));
        }
    }
    io.confirm(&q, common.yes)?;

    let role = if args.as_person { SigRole::Person } else { SigRole::Group };
    let prop = member.propose(|r, now| {
        if r.is_par2() {
            r.new_par2_revoke_at(seen_head, role, Par2Key::Recovery(&rk), rec.fpr, args.cascade, now)
        } else {
            r.new_revoke_at(seen_head, &rk, rec.fpr, args.cascade, now)
        }
    })?;

    let pos = publish_and_wait_proposal(&shared, &member, &mut hub, prop, timeout, io).await?;
    let revoked_list = collect_revoked_at(&shared, pos)?;
    hub.flush_and_close(io).await;

    emit_revoke_output(common, pos, &revoked_list, rec.member.kind == Kind::Device && rec.fpr != member.identity().fpr(), io)
}

/// `pamesh recover rotate`：轮换离线恢复密钥（PAR1 / PAR2 单人网 / PAR2 M2 组密钥或人密钥）。
pub async fn run_recover_rotate(common: &CommonOpts, args: RecoverRotateArgs, io: &mut CliIo<'_>) -> PameshResult<()> {
    let (dir, cfg) = common.resolve_dir_and_config(IdentityRole::Device)?;
    let meta = load_meta(&dir)?;
    let pinned_gen = read_pinned_genesis(&dir)?.ok_or_else(|| PameshError::E2e("本目录尚未钉住创世".into()))?;
    let par2 = meta.as_ref().is_none_or(|m| m.par2);
    let rconv = resolve_roster_conv(common.roster.as_deref(), common.net_id.as_deref(), meta.as_ref(), Some(pinned_gen), !par2)?;
    let timeout = common.timeout_duration()?;

    if let Some(out) = &args.recovery_key_out {
        precheck_recovery_out_path(out)?;
    }
    let old_secret = read_recovery_secret(common.recovery_key_file.as_deref(), io, "当前恢复/组/人密钥：")?;
    let old_rk = RecoveryKey::parse_text(&old_secret)?;

    let (shared, member, mut hub) = open_synced_member(
        &dir,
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

    let precheck = shared.with_roster(|r| {
        if r.is_par2() {
            if args.person_only {
                if !r.declared_ops().contains(&OP_PERSON_ROTATE) {
                    return Err(PameshError::Roster("名册尚未通过 upgrade 声明 op 18 (person_rotate)".into()));
                }
                let matched = r.persons().into_iter().any(|p| !p.is_revoked() && p.kfpr == old_rk.kfpr());
                if !matched {
                    return Err(PameshError::Roster("输入的密钥不匹配名册中任何在册人密钥".into()));
                }
            } else {
                if args.group_only && !r.declared_ops().contains(&OP_GROUP_ROTATE) {
                    return Err(PameshError::Roster("名册尚未通过 upgrade 声明 op 19 (group_rotate)".into()));
                }
                if r.group_id() != old_rk.kfpr() {
                    return Err(PameshError::Roster(format!(
                        "输入的不是当前名册组密钥（当前 {}，输入 {}）",
                        short_hex(&r.group_id()),
                        short_hex(&old_rk.kfpr())
                    )));
                }
                if !args.group_only {
                    let single_person_ok = r.persons().into_iter().any(|p| !p.is_revoked() && p.kfpr == r.group_id());
                    if !single_person_ok {
                        return Err(PameshError::Roster(
                            "当前名册的组密钥与人密钥已分离（多人网或独立人密钥），请先声明 M2 后使用 --group-only 或 --person-only 独立轮换".into(),
                        ));
                    }
                }
            }
            Ok(true)
        } else {
            if args.group_only || args.person_only {
                return Err(PameshError::InvalidArg("PAR1 名册不支持 --group-only / --person-only".into()));
            }
            if r.recovery_id() != old_rk.rfpr() {
                return Err(PameshError::Roster(format!(
                    "输入的不是当前名册恢复密钥（当前 {}，输入 {}）",
                    short_hex(&r.recovery_id()),
                    short_hex(&old_rk.rfpr())
                )));
            }
            Ok(false)
        }
    })?;
    let is_par2_roster = match precheck {
        Ok(v) => v,
        Err(e) => {
            hub.flush_and_close(io).await;
            return Err(e);
        }
    };

    let new_rk = RecoveryKey::generate();
    let new_id_short = if is_par2_roster { short_hex(&new_rk.kfpr()) } else { short_hex(&new_rk.rfpr()) };
    if let Err(e) = emit_or_write_recovery_key(
        args.recovery_key_out.as_deref(),
        "新离线恢复/组/人密钥",
        &new_id_short,
        &new_rk,
        "新密钥已抄录保存（确认生效前请先同时保留新旧两把）？",
        io,
    ) {
        hub.flush_and_close(io).await;
        return Err(e);
    }

    let prop = match member.propose(|r, now| {
        if r.is_par2() {
            if args.group_only {
                r.new_par2_group_rotate(&old_rk, &new_rk, now)
            } else if args.person_only {
                r.new_par2_person_rotate(&old_rk, &new_rk, now)
            } else {
                r.new_par2_rotate(&old_rk, &new_rk, now)
            }
        } else {
            r.new_recovery(&old_rk, &new_rk, now)
        }
    }) {
        Ok(p) => p,
        Err(e) => {
            hub.flush_and_close(io).await;
            return Err(e.into());
        }
    };

    let pos = publish_and_wait_proposal(&shared, &member, &mut hub, prop, timeout, io).await?;
    let (old_still_person, old_still_group) = shared.with_roster(|r| {
        if !r.is_par2() {
            return (false, false);
        }
        let sp = r.persons().into_iter().any(|p| !p.is_revoked() && p.kfpr == old_rk.kfpr());
        let sg = r.group_id() == old_rk.kfpr();
        (sp, sg)
    })?;
    hub.flush_and_close(io).await;

    if common.json {
        writeln!(
            io.stdout,
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "pos": pos,
                "new_key_id": new_id_short,
                "old_key_still_active_as_person": old_still_person,
                "old_key_still_active_as_group": old_still_group,
            }))?
        )?;
    } else if args.group_only {
        if old_still_person {
            writeln!(
                io.stdout,
                "已轮换组密钥至 {new_id_short}（名册第 {pos} 条）；注意：原密钥仍作为在册人密钥有效，若需停用请继续执行 `--person-only` 轮换。"
            )?;
        } else {
            writeln!(io.stdout, "已轮换组密钥至 {new_id_short}（名册第 {pos} 条），原组密钥已作废。")?;
        }
    } else if args.person_only {
        if old_still_group {
            writeln!(
                io.stdout,
                "已轮换人密钥至 {new_id_short}（名册第 {pos} 条）；注意：原密钥仍作为组密钥有效，若需停用请继续执行 `--group-only` 轮换。"
            )?;
        } else {
            writeln!(io.stdout, "已轮换人密钥至 {new_id_short}（名册第 {pos} 条），原人密钥已作废。")?;
        }
    } else {
        writeln!(io.stdout, "已轮换恢复密钥至 {new_id_short}（名册第 {pos} 条），旧密钥作废。")?;
    }
    Ok(())
}

fn collect_revoked_at(shared: &Arc<pa_e2e::SharedRoster>, pos: u32) -> PameshResult<Vec<(String, String, String)>> {
    shared
        .with_roster(|r| {
            r.all()
                .filter(|x| x.revoked_at == Some(pos))
                .map(|x| (x.member.cid.clone(), x.member.kind.as_str().to_owned(), x.fpr.short()))
                .collect()
        })
        .map_err(Into::into)
}

fn emit_revoke_output(
    common: &CommonOpts,
    pos: u32,
    revoked: &[(String, String, String)],
    other_device: bool,
    io: &mut CliIo<'_>,
) -> PameshResult<()> {
    if common.json {
        let items: Vec<_> = revoked.iter().map(|(c, k, f)| json!({ "cid": c, "kind": k, "fpr": f })).collect();
        writeln!(io.stdout, "{}", serde_json::to_string_pretty(&json!({ "ok": true, "pos": pos, "revoked": items }))?)?;
    } else {
        let desc: Vec<String> = revoked.iter().map(|(c, k, f)| format!("{c}（{k}，{f}）")).collect();
        writeln!(io.stdout, "已吊销（名册第 {pos} 条）：{}。", desc.join("、"))?;
        if other_device {
            writeln!(io.stdout, "提醒：被吊销的 device 可能仍持有旧 Hub 令牌，请尽快轮换 Hub 令牌。")?;
        }
    }
    Ok(())
}

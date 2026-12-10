//! `pamesh hubs` 子命令：`list`/`add`/`remove`/`set-addr`/`set-home`。

use pa_e2e::{HubRecord, Kind, Par2Key, RecoveryKey, SetHomeTarget};
use pa_proto::auth::is_hub_id;

use crate::cli_mgmt::{CommonOpts, HubsAddArgs, HubsRemoveArgs, HubsSetAddrArgs, HubsSetHomeArgs};
use crate::error::{PameshError, PameshResult};
use crate::mgmt::fs_io::{CliIo, read_recovery_secret, sanitize_display};
use crate::mgmt::hub_io::{find_member_in_roster, publish_and_wait_proposal};
use crate::mgmt::meta::{load_meta, normalize_par2_declared_addrs, parse_spki_pins, save_meta, validate_zone};

use super::*;

/// `pamesh hubs list`
pub async fn run_hubs_list(common: &CommonOpts, io: &mut CliIo<'_>) -> PameshResult<()> {
    let (shared, _member, hub, _meta, roster_conv, _dir) = open_par2_member(common, io).await?;
    let (hubs_views, homes_views, head_n) = shared.with_roster(|r| {
        let mut hviews = Vec::new();
        if let Some(home) = r.home() {
            hviews.push(hub_record_view(home, true));
        }
        for h in r.ordinary_hubs() {
            hviews.push(hub_record_view(h, false));
        }

        let mut mviews = Vec::new();
        for p in r.persons() {
            let eff = r.effective_mailbox_hub(&p.home).map_or_else(String::new, |h| h.hub_id.clone());
            mviews.push(MailboxHomeView {
                kind: "person",
                target: p.pid.clone(),
                fpr: None,
                hub_id: p.home.hub_id.clone(),
                effective_hub_id: eff,
                generation: p.home.generation,
            });
        }
        for rec in r.all() {
            if rec.member.kind == Kind::Node && !rec.is_revoked() {
                let mh = r.member_mailbox_home(&rec.fpr).cloned().unwrap_or_default();
                let eff = r.effective_mailbox_hub(&mh).map_or_else(String::new, |h| h.hub_id.clone());
                mviews.push(MailboxHomeView {
                    kind: "node",
                    target: rec.member.cid.clone(),
                    fpr: Some(rec.fpr.short()),
                    hub_id: mh.hub_id,
                    effective_hub_id: eff,
                    generation: mh.generation,
                });
            }
        }
        (hviews, mviews, r.head().map(|h| h.n))
    })?;
    hub.flush_and_close(io).await;

    if common.json {
        let out = serde_json::json!({
            "roster_conv": roster_conv,
            "head": head_n,
            "hubs": hubs_views,
            "mailbox_homes": homes_views,
        });
        writeln!(io.stdout, "{}", serde_json::to_string_pretty(&out)?)?;
    } else {
        writeln!(io.stdout, "Hub 清单（{}，共 {} 台）：", sanitize_display(&roster_conv), hubs_views.len())?;
        for h in &hubs_views {
            let role = if h.is_home { "home" } else { "ordinary" };
            let zone = h.zone.as_deref().unwrap_or("-");
            writeln!(
                io.stdout,
                "  {:<24} [{role:<8}] zone={zone:<8} pins={} addrs={}",
                sanitize_display(&h.hub_id),
                h.pins.len(),
                sanitize_display(&h.addrs.join(","))
            )?;
        }
        if !homes_views.is_empty() {
            writeln!(io.stdout, "信箱归属（mailbox home）：")?;
            for m in &homes_views {
                let declared = if m.hub_id.is_empty() { "(home)" } else { m.hub_id.as_str() };
                writeln!(
                    io.stdout,
                    "  {:<6} {:<20} declared={:<20} effective={:<20} gen={}",
                    m.kind,
                    sanitize_display(&m.target),
                    sanitize_display(declared),
                    sanitize_display(&m.effective_hub_id),
                    m.generation
                )?;
            }
        }
    }
    Ok(())
}

/// `pamesh hubs add`
pub async fn run_hubs_add(common: &CommonOpts, args: HubsAddArgs, io: &mut CliIo<'_>) -> PameshResult<()> {
    if !is_hub_id(&args.hub_id) {
        return Err(PameshError::InvalidArg(format!("非法 --hub-id: {}", args.hub_id)));
    }
    let zone = validate_zone(&args.zone)?;
    let addrs = normalize_par2_declared_addrs(&args.addr, &args.hub_id)?;
    let pins = parse_spki_pins(&args.pin)?;
    let new_rec =
        HubRecord { hub_id: args.hub_id.clone(), addrs, zone: Some(zone), pins, stun: args.stun, turn: args.turn, order_pub: None };
    new_rec.validate()?;

    let timeout = common.timeout_duration()?;
    let (shared, member, mut hub, _meta, _rconv, _dir) = open_par2_member(common, io).await?;
    let dup = shared.with_roster(|r| r.hubs().iter().any(|h| h.hub_id == new_rec.hub_id))?;
    if dup {
        hub.flush_and_close(io).await;
        return Err(PameshError::Roster(format!("Hub {} 已存在（如需修改地址请使用 `pamesh hubs set-addr`）", new_rec.hub_id)));
    }

    let group_key = match read_verified_group_key(common, &shared, io) {
        Ok(k) => k,
        Err(e) => {
            hub.flush_and_close(io).await;
            return Err(e);
        }
    };
    if let Err(e) = io.confirm(
        &format!("添加普通 Hub {} ({}) 到名册？", sanitize_display(&new_rec.hub_id), sanitize_display(&new_rec.addrs.join(", "))),
        common.yes,
    ) {
        hub.flush_and_close(io).await;
        return Err(e);
    }

    let mut updated = shared.with_roster(|r| r.hubs())?;
    updated.push(new_rec.clone());
    let proposal = match member.propose(|r, now| r.new_par2_hubs(&group_key, updated.clone(), now)) {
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
            "action": "hub_added",
            "pos": pos,
            "hub": hub_record_view(&new_rec, false),
        });
        writeln!(io.stdout, "{}", serde_json::to_string_pretty(&out)?)?;
    } else {
        writeln!(io.stdout, "已添加普通 Hub {}（pos=#{pos}）", sanitize_display(&new_rec.hub_id))?;
    }
    Ok(())
}

/// `pamesh hubs remove`
pub async fn run_hubs_remove(common: &CommonOpts, args: HubsRemoveArgs, io: &mut CliIo<'_>) -> PameshResult<()> {
    let timeout = common.timeout_duration()?;
    let (shared, member, mut hub, _meta, _rconv, _dir) = open_par2_member(common, io).await?;

    let check = shared.with_roster(|r| -> PameshResult<()> {
        if r.home().is_some_and(|h| h.hub_id == args.hub_id) {
            return Err(PameshError::Roster(format!("禁止移除名册创世 home Hub: {}", args.hub_id)));
        }
        if !r.ordinary_hubs().iter().any(|h| h.hub_id == args.hub_id) {
            return Err(PameshError::Roster(format!("名册中不存在普通 Hub: {}", args.hub_id)));
        }
        Ok(())
    })?;
    if let Err(e) = check {
        hub.flush_and_close(io).await;
        return Err(e);
    }

    let group_key = match read_verified_group_key(common, &shared, io) {
        Ok(k) => k,
        Err(e) => {
            hub.flush_and_close(io).await;
            return Err(e);
        }
    };
    if let Err(e) = io.confirm(&format!("从名册移除普通 Hub {}？", sanitize_display(&args.hub_id)), common.yes) {
        hub.flush_and_close(io).await;
        return Err(e);
    }

    let updated: Vec<HubRecord> = shared.with_roster(|r| r.hubs().into_iter().filter(|h| h.hub_id != args.hub_id).collect())?;
    let proposal = match member.propose(|r, now| r.new_par2_hubs(&group_key, updated.clone(), now)) {
        Ok(p) => p,
        Err(e) => {
            hub.flush_and_close(io).await;
            return Err(e.into());
        }
    };
    let pos = publish_and_wait_proposal(&shared, &member, &mut hub, proposal, timeout, io).await?;
    hub.flush_and_close(io).await;

    if common.json {
        writeln!(
            io.stdout,
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({"action": "hub_removed", "pos": pos, "hub_id": args.hub_id}))?
        )?;
    } else {
        writeln!(io.stdout, "已移除普通 Hub {}（pos=#{pos}）", sanitize_display(&args.hub_id))?;
    }
    Ok(())
}

/// `pamesh hubs set-addr`
pub async fn run_hubs_set_addr(common: &CommonOpts, args: HubsSetAddrArgs, io: &mut CliIo<'_>) -> PameshResult<()> {
    let addrs = normalize_par2_declared_addrs(&args.addr, &args.hub_id)?;
    let zone = args.zone.as_deref().map(validate_zone).transpose()?;
    let pins = parse_spki_pins(&args.pin)?;

    let timeout = common.timeout_duration()?;
    let (shared, member, mut hub, _meta, _rconv, dir) = open_par2_member(common, io).await?;

    let updated_res = shared.with_roster(|r| -> PameshResult<(Vec<HubRecord>, HubRecord, bool)> {
        let home_id = r.home().map(|h| h.hub_id.clone()).unwrap_or_default();
        let mut all = r.hubs();
        let mut target_copy: Option<HubRecord> = None;
        for h in &mut all {
            if h.hub_id == args.hub_id {
                h.addrs = addrs.clone();
                if let Some(z) = &zone {
                    h.zone = Some(z.clone());
                }
                if args.clear_pins {
                    h.pins.clear();
                } else if !pins.is_empty() {
                    h.pins = pins.clone();
                }
                if !args.stun.is_empty() {
                    h.stun = args.stun.clone();
                }
                if !args.turn.is_empty() {
                    h.turn = args.turn.clone();
                }
                h.validate()?;
                target_copy = Some(h.clone());
                break;
            }
        }
        let Some(rec) = target_copy else {
            return Err(PameshError::Roster(format!("名册中不存在 Hub: {}", args.hub_id)));
        };
        let is_home = rec.hub_id == home_id;
        Ok((all, rec, is_home))
    })?;
    let (updated, target_rec, is_home) = match updated_res {
        Ok(v) => v,
        Err(e) => {
            hub.flush_and_close(io).await;
            return Err(e);
        }
    };

    let group_key = match read_verified_group_key(common, &shared, io) {
        Ok(k) => k,
        Err(e) => {
            hub.flush_and_close(io).await;
            return Err(e);
        }
    };
    if let Err(e) = io.confirm(
        &format!("更新 Hub {} 地址为 {}？", sanitize_display(&target_rec.hub_id), sanitize_display(&target_rec.addrs.join(", "))),
        common.yes,
    ) {
        hub.flush_and_close(io).await;
        return Err(e);
    }

    let proposal = match member.propose(|r, now| r.new_par2_hubs(&group_key, updated.clone(), now)) {
        Ok(p) => p,
        Err(e) => {
            hub.flush_and_close(io).await;
            return Err(e.into());
        }
    };
    let pos = publish_and_wait_proposal(&shared, &member, &mut hub, proposal, timeout, io).await?;
    hub.flush_and_close(io).await;

    // 若更新的是 home Hub 且本机存在 cli-meta.json，则同步刷新本地缓存的拨号 URL、zone 与证书钉。
    if is_home && let Some(mut local_meta) = load_meta(&dir)? {
        local_meta.hub_urls = args.addr.clone();
        local_meta.hub_zone = target_rec.zone.clone();
        local_meta.hub_pins = target_rec.pins.iter().map(hex::encode).collect();
        save_meta(&dir, &local_meta)?;
    }

    if common.json {
        let out = serde_json::json!({
            "action": "hub_updated",
            "pos": pos,
            "hub": hub_record_view(&target_rec, is_home),
        });
        writeln!(io.stdout, "{}", serde_json::to_string_pretty(&out)?)?;
    } else {
        writeln!(io.stdout, "已更新 Hub {}（pos=#{pos}）", sanitize_display(&target_rec.hub_id))?;
    }
    Ok(())
}

/// `pamesh hubs set-home`
pub async fn run_hubs_set_home(common: &CommonOpts, args: HubsSetHomeArgs, io: &mut CliIo<'_>) -> PameshResult<()> {
    if args.node.is_none() && args.person.is_none() {
        return Err(PameshError::InvalidArg("请指定 --node <cid|fpr> 或 --person <pid>".into()));
    }
    if !args.hub_id.is_empty() && !is_hub_id(&args.hub_id) {
        return Err(PameshError::InvalidArg(format!("非法 --hub-id: {}", args.hub_id)));
    }

    let timeout = common.timeout_duration()?;
    let (shared, member, mut hub, _meta, _rconv, _dir) = open_par2_member(common, io).await?;

    let target_res = shared.with_roster(|r| -> PameshResult<(SetHomeTarget, String, u16)> {
        if !args.hub_id.is_empty() && !r.hubs().iter().any(|h| h.hub_id == args.hub_id) {
            return Err(PameshError::Roster(format!("目标 Hub {} 不在名册清单中", args.hub_id)));
        }
        if let Some(node_q) = &args.node {
            let rec = find_member_in_roster(r, node_q, false)?;
            if rec.member.kind != Kind::Node {
                return Err(PameshError::Roster(format!("成员 {} 不是 node（仅 node 或 person 支持 set-home）", rec.member.cid)));
            }
            let cur = r.member_mailbox_home(&rec.fpr).map_or(0, |h| h.generation);
            let next = cur.checked_add(1).ok_or_else(|| PameshError::Roster("信箱 generation 已达 u16 上限".into()))?;
            Ok((SetHomeTarget::Node(rec.fpr), format!("node:{}", rec.member.cid), next))
        } else if let Some(pid) = &args.person {
            let prec = r.person(pid).ok_or_else(|| PameshError::Roster(format!("未找到人记录: {pid}")))?;
            if prec.is_revoked() {
                return Err(PameshError::Roster(format!("人记录 {pid} 已被吊销")));
            }
            let next = prec.home.generation.checked_add(1).ok_or_else(|| PameshError::Roster("信箱 generation 已达 u16 上限".into()))?;
            Ok((SetHomeTarget::Person(pid.clone()), format!("person:{pid}"), next))
        } else {
            Err(PameshError::InvalidArg("缺少 --node 或 --person".into()))
        }
    })?;
    let (target, target_label, next_gen) = match target_res {
        Ok(v) => v,
        Err(e) => {
            hub.flush_and_close(io).await;
            return Err(e);
        }
    };

    let person_key = if args.by_person {
        let raw = match read_recovery_secret(common.recovery_key_file.as_deref(), io, "输入人密钥（PAR2 单人网即恢复密钥）：")
        {
            Ok(s) => s,
            Err(e) => {
                hub.flush_and_close(io).await;
                return Err(e);
            }
        };
        match RecoveryKey::parse_text(&raw) {
            Ok(k) => Some(k),
            Err(e) => {
                hub.flush_and_close(io).await;
                return Err(e.into());
            }
        }
    } else {
        None
    };

    let dst_label = if args.hub_id.is_empty() { "(名册 home)" } else { args.hub_id.as_str() };
    if let Err(e) = io.confirm(
        &format!("将 {} 的业务信箱迁至 {}（generation={next_gen}）？", sanitize_display(&target_label), sanitize_display(dst_label)),
        common.yes,
    ) {
        hub.flush_and_close(io).await;
        return Err(e);
    }

    let proposal = member.propose(|r, now| match &person_key {
        Some(pk) => r.new_par2_set_home(Par2Key::Recovery(pk), target.clone(), args.hub_id.clone(), next_gen, now),
        None => r.new_par2_set_home(Par2Key::Member(member.identity()), target.clone(), args.hub_id.clone(), next_gen, now),
    });
    let proposal = match proposal {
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
            "action": "set_home",
            "pos": pos,
            "target": target_label,
            "hub_id": args.hub_id,
            "generation": next_gen,
        });
        writeln!(io.stdout, "{}", serde_json::to_string_pretty(&out)?)?;
    } else {
        writeln!(
            io.stdout,
            "已切换 {} 信箱 home -> {}（gen={next_gen}，pos=#{pos}）",
            sanitize_display(&target_label),
            sanitize_display(dst_label)
        )?;
    }
    Ok(())
}

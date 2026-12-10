//! `pamesh person` 子命令：`list`/`add`/`assign`/`revoke`（受 M2 `upgrade` 门控）。

use std::path::Path;

use pa_e2e::pairing::PairAcceptSigner;
use pa_e2e::{
    Head, HighWaterFile, HighWaterStore, Kind, MailboxHome, OP_PERSON_ADD, OP_PERSON_REVOKE, PairCode, Par2Key, PersonRecord, RecoveryKey,
    kfpr, valid_par2_cid, valid_pid,
};
use pa_proto::auth::is_hub_id;
use pa_proto::id::{NetGenesis, short_hex};

use crate::cli_mgmt::{CommonOpts, PersonAddArgs, PersonAssignArgs, PersonRevokeArgs};
use crate::error::{PameshError, PameshResult};
use crate::mgmt::fs_io::{
    CliIo, emit_or_write_recovery_key, load_identity_strict, precheck_recovery_out_path, read_pinned_genesis, read_recovery_secret,
    sanitize_display, verify_existing_dir_permissions, write_file_0600_atomic,
};
use crate::mgmt::hub_io::{drive_pair_accept, publish_and_wait_proposal};
use crate::mgmt::meta::{CliMeta, load_meta, save_meta};

use super::*;

/// `pamesh person list`
pub async fn run_person_list(common: &CommonOpts, io: &mut CliIo<'_>) -> PameshResult<()> {
    let (shared, _member, hub, _meta, roster_conv, _dir) = open_par2_member(common, io).await?;
    let (m2_enabled, persons_json) = shared.with_roster(|r| {
        let m2 = is_m2_fully_declared(r);
        let list: Vec<serde_json::Value> = r
            .persons()
            .into_iter()
            .map(|p| {
                let owned: Vec<serde_json::Value> = r
                    .all()
                    .filter(|m| r.member_owner(&m.fpr) == Some(p.pid.as_str()))
                    .map(|m| {
                        serde_json::json!({
                            "cid": m.member.cid,
                            "kind": m.member.kind.to_string(),
                            "fpr": m.fpr.short(),
                            "revoked": m.is_revoked(),
                        })
                    })
                    .collect();
                let eff_hub = r.effective_mailbox_hub(&p.home).map_or_else(String::new, |h| h.hub_id.clone());
                serde_json::json!({
                    "pid": p.pid,
                    "kfpr": hex::encode(&p.kfpr[..8]),
                    "added_at": p.added_at,
                    "revoked_at": p.revoked_at,
                    "home_hub": p.home.hub_id,
                    "effective_home_hub": eff_hub,
                    "generation": p.home.generation,
                    "members": owned,
                })
            })
            .collect();
        (m2, list)
    })?;
    hub.flush_and_close(io).await;

    if common.json {
        writeln!(
            io.stdout,
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "roster_conv": roster_conv,
                "m2_enabled": m2_enabled,
                "persons": persons_json,
            }))?
        )?;
    } else {
        writeln!(
            io.stdout,
            "人层成员（{}，M2={}，共 {} 人）：",
            sanitize_display(&roster_conv),
            if m2_enabled { "已启用" } else { "未启用" },
            persons_json.len()
        )?;
        for p in &persons_json {
            let pid = p["pid"].as_str().unwrap_or("");
            let kfpr_s = p["kfpr"].as_str().unwrap_or("");
            let rev = p["revoked_at"].as_u64().map_or_else(|| "active".into(), |n| format!("revoked@#{n}"));
            let eff = p["effective_home_hub"].as_str().unwrap_or("");
            let home_gen = p["generation"].as_u64().unwrap_or(0);
            let mcount = p["members"].as_array().map_or(0, Vec::len);
            writeln!(
                io.stdout,
                "  {:<18} kfpr={kfpr_s} {:<12} home={}(g={home_gen}) members={mcount}",
                sanitize_display(pid),
                rev,
                sanitize_display(eff)
            )?;
        }
    }
    Ok(())
}

/// `pamesh person add`（受 M2 `upgrade` 声明 op 16 门控）。
pub async fn run_person_add(common: &CommonOpts, args: PersonAddArgs, io: &mut CliIo<'_>) -> PameshResult<()> {
    if !valid_pid(&args.pid) {
        return Err(PameshError::InvalidArg(format!("非法 --pid（须 1–24 字节 [a-z0-9._-]）: {}", args.pid)));
    }
    if !args.home_hub.is_empty() && !is_hub_id(&args.home_hub) {
        return Err(PameshError::InvalidArg(format!("非法 --home-hub: {}", args.home_hub)));
    }
    if let Some(out) = &args.recovery_key_out {
        if args.pub_hex.is_some() {
            return Err(PameshError::InvalidArg("传入 --pub-hex 时不会生成新密钥，无需 --recovery-key-out".into()));
        }
        precheck_recovery_out_path(out)?;
    }

    let timeout = common.timeout_duration()?;
    let (shared, member, mut hub, _meta, _rconv, _dir) = open_par2_member(common, io).await?;
    let gate_res = shared.with_roster(|r| -> PameshResult<()> {
        if !r.declared_ops().contains(&OP_PERSON_ADD) {
            return Err(PameshError::Roster(
                "当前名册尚未通过 upgrade 声明 op 16 (person_add)，请先执行 `pamesh upgrade declare --m2`".into(),
            ));
        }
        if r.person(&args.pid).is_some() {
            return Err(PameshError::Roster(format!("人标识 {} 已存在", args.pid)));
        }
        if !args.home_hub.is_empty() && !r.hubs().iter().any(|h| h.hub_id == args.home_hub) {
            return Err(PameshError::Roster(format!("目标 --home-hub {} 不在名册中", args.home_hub)));
        }
        Ok(())
    })?;
    if let Err(e) = gate_res {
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

    let (pub_key, generated_key) = if let Some(pub_hex) = &args.pub_hex {
        let mut arr = [0u8; 32];
        hex::decode_to_slice(pub_hex.trim(), &mut arr).map_err(|_| PameshError::InvalidArg("--pub-hex 须为 64 位 hex".into()))?;
        if let Err(e) = io.confirm(&format!("添加人记录 {} 到名册？", sanitize_display(&args.pid)), common.yes) {
            hub.flush_and_close(io).await;
            return Err(e);
        }
        (arr, None)
    } else {
        let pk = RecoveryKey::generate();
        let kfpr_short = hex::encode(&pk.kfpr()[..8]);
        if let Err(e) = emit_or_write_recovery_key(
            args.recovery_key_out.as_deref(),
            &format!("人密钥（pid={}）", sanitize_display(&args.pid)),
            &kfpr_short,
            &pk,
            "确认已安全抄录该人密钥？",
            io,
        ) {
            hub.flush_and_close(io).await;
            return Err(e);
        }
        let pub_arr = pk.public();
        (pub_arr, Some(pk))
    };
    drop(generated_key);

    let person_rec = PersonRecord { pid: args.pid.clone(), pub_key, home: MailboxHome { hub_id: args.home_hub.clone(), generation: 0 } };
    let kfpr_short = hex::encode(&kfpr(&pub_key)[..8]);
    let proposal = match member.propose(|r, now| r.new_par2_person_add(&group_key, person_rec.clone(), now)) {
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
            serde_json::to_string_pretty(&serde_json::json!({
                "action": "person_added",
                "pos": pos,
                "pid": args.pid,
                "kfpr": kfpr_short,
                "home_hub": args.home_hub,
            }))?
        )?;
    } else {
        writeln!(io.stdout, "已添加人记录 {}（kfpr={kfpr_short}，pos=#{pos}）", sanitize_display(&args.pid))?;
    }
    Ok(())
}

/// `pamesh person assign`：按指定 `pid` 归属将成员加入名册（支持 `--member-dir` 或配对码模式）。
pub async fn run_person_assign(common: &CommonOpts, args: PersonAssignArgs, io: &mut CliIo<'_>) -> PameshResult<()> {
    if !valid_pid(&args.pid) {
        return Err(PameshError::InvalidArg(format!("非法 --pid: {}", args.pid)));
    }
    let kind = parse_kind(&args.as_kind)?;
    if !args.home_hub.is_empty() {
        if kind != Kind::Node {
            return Err(PameshError::InvalidArg("仅 --as node 允许指定非空 --home-hub".into()));
        }
        if !is_hub_id(&args.home_hub) {
            return Err(PameshError::InvalidArg(format!("非法 --home-hub: {}", args.home_hub)));
        }
    }

    let timeout = common.timeout_duration()?;
    let (shared, member, mut hub, meta, rconv, _dir) = open_par2_member(common, io).await?;

    let precheck = shared.with_roster(|r| -> PameshResult<([u8; 32], [u8; 32])> {
        if !r.declared_ops().contains(&OP_PERSON_ADD) {
            return Err(PameshError::Roster(
                "当前名册尚未通过 upgrade 声明 M2 人层操作（op 16），请先执行 `pamesh upgrade declare --m2`".into(),
            ));
        }
        let prec = r.person(&args.pid).ok_or_else(|| PameshError::Roster(format!("名册中不存在人记录: {}", args.pid)))?;
        if prec.is_revoked() {
            return Err(PameshError::Roster(format!("人记录 {} 已被吊销", args.pid)));
        }
        if !args.home_hub.is_empty() && !r.hubs().iter().any(|h| h.hub_id == args.home_hub) {
            return Err(PameshError::Roster(format!("目标 --home-hub {} 不在名册中", args.home_hub)));
        }
        if args.by_device {
            let my_owner = r.member_owner(&member.identity().fpr());
            if my_owner != Some(args.pid.as_str()) {
                return Err(PameshError::Roster(format!(
                    "本机 device 归属 {}，不能代 {} 签发成员加入（请省略 --by-device 并用目标人密钥签名）",
                    my_owner.unwrap_or("(未知)"),
                    args.pid
                )));
            }
        }
        Ok((r.genesis(), prec.kfpr))
    })?;
    let (current_genesis, expected_person_kfpr) = match precheck {
        Ok(v) => v,
        Err(e) => {
            hub.flush_and_close(io).await;
            return Err(e);
        }
    };

    let person_key = if args.by_device {
        None
    } else {
        let raw = match read_recovery_secret(
            common.recovery_key_file.as_deref(),
            io,
            &format!("输入 {} 的人密钥：", sanitize_display(&args.pid)),
        ) {
            Ok(s) => s,
            Err(e) => {
                hub.flush_and_close(io).await;
                return Err(e);
            }
        };
        let pk = match RecoveryKey::parse_text(&raw) {
            Ok(k) => k,
            Err(e) => {
                hub.flush_and_close(io).await;
                return Err(e.into());
            }
        };
        if pk.kfpr() != expected_person_kfpr {
            hub.flush_and_close(io).await;
            return Err(PameshError::Roster(format!("输入的密钥不属于人记录 {}", args.pid)));
        }
        Some(pk)
    };

    let mhome = MailboxHome { hub_id: if kind == Kind::Node { args.home_hub.clone() } else { String::new() }, generation: 0 };

    // 分支 A：--member-dir（预检跨网污染、持目录排他锁并先写 roster_high.json 再写 state.json / cli-meta.json）
    if let Some(mdir) = &args.member_dir {
        let mdir_prep = (|| -> PameshResult<(pa_e2e::Member, Option<[u8; 32]>, HighWaterFile)> {
            verify_existing_dir_permissions(mdir)?;
            let existing_pinned = read_pinned_genesis(mdir)?;
            if let Some(other_gen) = existing_pinned
                && other_gen != current_genesis
            {
                return Err(PameshError::E2e(format!(
                    "拒绝跨网身份污染：--member-dir {} 已钉住另一张网（{}），不能归属到当前网（{}）",
                    mdir.display(),
                    short_hex(&other_gen),
                    short_hex(&current_genesis)
                )));
            }
            let hw_lock = HighWaterFile::open_dir(mdir, Some(current_genesis))?;
            let _ = hw_lock.load()?;
            let id = load_identity_strict(mdir)?;
            let m = id.member(kind);
            if !valid_par2_cid(&m.cid) {
                return Err(PameshError::InvalidArg(format!("成员 cid {} 不符合 PAR2 规范", m.cid)));
            }
            Ok((m, existing_pinned, hw_lock))
        })();
        let (target_member, existing_pinned, hw_lock) = match mdir_prep {
            Ok(v) => v,
            Err(e) => {
                hub.flush_and_close(io).await;
                return Err(e);
            }
        };

        if let Err(e) = io.confirm(
            &format!(
                "将成员 {}（{}，{}）归属到人 {}？",
                sanitize_display(&target_member.cid),
                kind,
                target_member.fpr().short(),
                sanitize_display(&args.pid)
            ),
            common.yes,
        ) {
            drop(hw_lock);
            hub.flush_and_close(io).await;
            return Err(e);
        }

        let proposal = member.propose(|r, now| match &person_key {
            Some(pk) => r.new_par2_add(Par2Key::Recovery(pk), target_member.clone(), mhome.clone(), now),
            None => r.new_par2_add(Par2Key::Member(member.identity()), target_member.clone(), mhome.clone(), now),
        });
        let proposal = match proposal {
            Ok(p) => p,
            Err(e) => {
                drop(hw_lock);
                hub.flush_and_close(io).await;
                return Err(e.into());
            }
        };
        let pos_res = publish_and_wait_proposal(&shared, &member, &mut hub, proposal, timeout, io).await;
        let pos = match pos_res {
            Ok(p) => p,
            Err(e) => {
                drop(hw_lock);
                hub.flush_and_close(io).await;
                return Err(e);
            }
        };
        let (head_opt, actual_owner) = shared.with_roster(|r| (r.head(), r.member_owner(&target_member.fpr()).map(str::to_owned)))?;
        hub.flush_and_close(io).await;

        let save_head = head_opt.unwrap_or(Head { n: pos, h: current_genesis });
        pin_assigned_member_dir_locked(
            mdir,
            &hw_lock,
            existing_pinned.is_some(),
            &target_member.cid,
            kind,
            &args.pid,
            current_genesis,
            save_head,
            &rconv,
            meta.as_ref(),
        )?;
        drop(hw_lock);

        return emit_person_assigned(
            common,
            pos,
            actual_owner.as_deref().unwrap_or(args.pid.as_str()),
            &target_member.cid,
            kind,
            &target_member.fpr().short(),
            io,
        );
    }

    // 分支 B：配对码模式（PAS1 同步栅栏 -> add -> Welcome -> PairAck 验签）
    let raw = match io.read_secret("粘贴待归属成员的配对码：") {
        Ok(s) => s,
        Err(e) => {
            hub.flush_and_close(io).await;
            return Err(e);
        }
    };
    let code = match PairCode::parse(&raw, now_ms()) {
        Ok(c) => c,
        Err(e) => {
            hub.flush_and_close(io).await;
            return Err(e.into());
        }
    };
    if !valid_par2_cid(&code.member.cid) {
        hub.flush_and_close(io).await;
        return Err(PameshError::InvalidArg(format!("成员 cid {} 不符合 PAR2 规范", code.member.cid)));
    }
    if let Err(e) = io.confirm(
        &format!(
            "将配对成员 {}（{}，{}）归属到人 {}？",
            sanitize_display(&code.member.cid),
            kind,
            code.fpr().short(),
            sanitize_display(&args.pid)
        ),
        common.yes,
    ) {
        hub.flush_and_close(io).await;
        return Err(e);
    }

    let signer = match &person_key {
        Some(pk) => PairAcceptSigner::Recovery(pk),
        None => PairAcceptSigner::Device,
    };
    let rec_res = drive_pair_accept(&shared, &member, &mut hub, &code, kind, mhome, signer, false, timeout, common.verbose, io).await;
    let actual_owner = shared.with_roster(|r| r.member_owner(&code.fpr()).map(str::to_owned))?;
    hub.flush_and_close(io).await;
    let rec = rec_res?;

    emit_person_assigned(
        common,
        rec.added_at,
        actual_owner.as_deref().unwrap_or(args.pid.as_str()),
        &rec.member.cid,
        rec.member.kind,
        &rec.fpr.short(),
        io,
    )
}

#[allow(clippy::too_many_arguments)]
fn pin_assigned_member_dir_locked(
    mdir: &Path,
    hw_lock: &HighWaterFile,
    already_pinned_same_net: bool,
    cid: &str,
    kind: Kind,
    pid: &str,
    genesis: [u8; 32],
    head: Head,
    roster_conv: &str,
    parent_meta: Option<&CliMeta>,
) -> PameshResult<()> {
    // 先落盘 roster_high.json，再写 state.json 与 cli-meta.json
    let existing_hw = hw_lock.load()?;
    if existing_hw.is_none_or(|eh| head.n > eh.n || (head.n == eh.n && head.h == eh.h)) {
        hw_lock.save(genesis, head)?;
    }
    if !already_pinned_same_net {
        let st_json = serde_json::json!({
            "v": 2,
            "cid": cid,
            "genesis": hex::encode(genesis),
            "ctr_floor": 0,
            "sent": {},
            "recv": {},
        });
        let raw = serde_json::to_vec(&st_json)?;
        write_file_0600_atomic(&mdir.join("state.json"), &raw)?;
    }
    let mut m = load_meta(mdir)?.unwrap_or_else(CliMeta::new_v1);
    m.par2 = true;
    m.genesis = Some(hex::encode(genesis));
    m.net_id = Some(NetGenesis(genesis).net_id());
    m.roster_conv = Some(roster_conv.to_owned());
    m.kind = Some(kind.to_string());
    m.person = Some(pid.to_owned());
    if m.hub_urls.is_empty()
        && let Some(pm) = parent_meta
    {
        m.hub_urls = pm.hub_urls.clone();
        m.hub_id = pm.hub_id.clone();
        m.hub_zone = pm.hub_zone.clone();
        m.hub_pins = pm.hub_pins.clone();
    }
    save_meta(mdir, &m)
}

fn emit_person_assigned(
    common: &CommonOpts,
    pos: u32,
    pid: &str,
    cid: &str,
    kind: Kind,
    fpr_short: &str,
    io: &mut CliIo<'_>,
) -> PameshResult<()> {
    if common.json {
        writeln!(
            io.stdout,
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "action": "person_assigned",
                "pos": pos,
                "pid": pid,
                "cid": cid,
                "kind": kind.to_string(),
                "fpr": fpr_short,
            }))?
        )?;
    } else {
        writeln!(io.stdout, "已将成员 {}（{fpr_short}）归属至 {}（pos=#{pos}）", sanitize_display(cid), sanitize_display(pid))?;
    }
    Ok(())
}

/// `pamesh person revoke`（受 M2 `upgrade` 声明 op 17 门控）。
pub async fn run_person_revoke(common: &CommonOpts, args: PersonRevokeArgs, io: &mut CliIo<'_>) -> PameshResult<()> {
    if !valid_pid(&args.pid) {
        return Err(PameshError::InvalidArg(format!("非法 --pid: {}", args.pid)));
    }
    let timeout = common.timeout_duration()?;
    let (shared, member, mut hub, _meta, _rconv, _dir) = open_par2_member(common, io).await?;
    let check = shared.with_roster(|r| -> PameshResult<()> {
        if !r.declared_ops().contains(&OP_PERSON_REVOKE) {
            return Err(PameshError::Roster(
                "当前名册尚未通过 upgrade 声明 op 17 (person_revoke)，请先执行 `pamesh upgrade declare --m2`".into(),
            ));
        }
        let prec = r.person(&args.pid).ok_or_else(|| PameshError::Roster(format!("未找到人记录: {}", args.pid)))?;
        if prec.is_revoked() {
            return Err(PameshError::Roster(format!("人记录 {} 已被吊销", args.pid)));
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
    if let Err(e) = io.confirm(&format!("吊销人记录 {} 及其名下全部成员？", sanitize_display(&args.pid)), common.yes) {
        hub.flush_and_close(io).await;
        return Err(e);
    }

    let proposal = match member.propose(|r, now| r.new_par2_person_revoke(&group_key, args.pid.clone(), now)) {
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
            serde_json::to_string_pretty(&serde_json::json!({"action": "person_revoked", "pos": pos, "pid": args.pid}))?
        )?;
    } else {
        writeln!(io.stdout, "已吊销人记录 {} 及其名下全部成员（pos=#{pos}）", sanitize_display(&args.pid))?;
    }
    Ok(())
}

//! 网络初始化与成员配对命令：`init`、`join-info`、`pair`（`join` / `accept` / `bootstrap`）。
//!
//! - 默认创建并操作 PAR2 网络（`<net_id>/sys/roster` + `<net_id>/sys/pair/<cid>` + `kfpr` 验签），并保留 `--par1` 兼容；
//! - `init` 同步写入初始 `roster_high.json`，`--offline` 时暂存 `genesis.bin` 供后续首次连空 Hub 自动补发；
//! - 恢复密钥仅通过 `io.emit_recovery_key_once` 输出一次，强制 `confirm_always` 不可被 `--yes` 跳过；
//! - 仅回环监听的 home Hub 在名册 `HubRecord.addrs` 中记录 `wss://<hub_id>.invalid/hub` 占位域，真实地址留在本机 `cli-meta.json`。

use std::fs;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use pa_e2e::pairing::{PairAcceptSigner, derive_pair_conv};
use pa_e2e::{
    DEFAULT_ROSTER_CONV, FILE_ROSTER_HIGH, Handled, Head, HighWaterFile, HighWaterStore, HubRecord, Identity, Incoming, JoinedBy, Kind,
    MailboxHome, MemberConfig, MemberSession, NetGenesis, PairCode, RecoveryKey, Roster, SharedRoster, SharedRosterConfig,
    create_first_device_with_warnings, create_member_with_warnings, new_state, pinned, valid_par2_cid, valid_pid,
};
use pa_proto::id::short_hex;
use serde_json::json;

use crate::cli_mgmt::{CommonOpts, IdentityRole, InitArgs, JoinInfoArgs, PairAcceptArgs, PairBootstrapArgs, PairJoinArgs};
use crate::error::{PameshError, PameshResult};
use crate::mgmt::fs_io::{
    CliIo, FILE_PENDING_GENESIS, cleanup_init_artifacts, emit_or_write_recovery_key, ensure_dir_0700, load_identity_strict,
    precheck_recovery_out_path, read_pinned_genesis, read_recovery_secret, sanitize_display, verify_identity_file_0600,
    write_file_0600_atomic,
};
use crate::mgmt::hub_io::{
    HubConnectOpts, LiveHub, drive_bootstrap, drive_pair_accept, drive_pair_join, handle_hub_event_for_shared, open_synced_member,
    resolve_hub_token, resolve_spki_pins,
};
use crate::mgmt::meta::{
    CliMeta, default_hub_id, load_meta, normalize_par2_declared_addrs, resolve_hub_paths, resolve_roster_conv, save_meta, validate_zone,
};

fn now_unix_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// `pamesh init`：创建 PAR2（默认）或 PAR1（`--par1`）网创世并发布到 Hub（或 `--offline` 暂存 `genesis.bin`）。
pub async fn run_init(common: &CommonOpts, args: InitArgs, io: &mut CliIo<'_>) -> PameshResult<()> {
    let (dir, cfg) = common.resolve_dir_and_config(IdentityRole::Device)?;
    let kind = Kind::from_str(&args.kind).map_err(|_| PameshError::InvalidArg(format!("不支持的 --kind: {}", args.kind)))?;
    if kind != Kind::Device {
        return Err(PameshError::InvalidArg(
            "创世首台成员按安全协议必须为 device（node 请先 init device 后用 `pamesh pair join --kind node` 加入）".into(),
        ));
    }
    if args.par1 {
        if !pa_e2e::keys::valid_cid(&args.cid) {
            return Err(PameshError::InvalidArg(format!("PAR1 cid 不合法: {}", args.cid)));
        }
    } else {
        if !valid_par2_cid(&args.cid) {
            return Err(PameshError::InvalidArg(format!("PAR2 cid 须为 1–48 字节 [A-Za-z0-9._-]（禁 @ 与 :），收到: {}", args.cid)));
        }
        if !valid_pid(&args.person) {
            return Err(PameshError::InvalidArg(format!("PAR2 person pid 须为 [a-z0-9._-]{{1,24}}，收到: {}", args.person)));
        }
    }

    if fs::symlink_metadata(pa_e2e::store::identity_path(&dir)).is_ok() {
        return Err(PameshError::E2e(format!(
            "{} 里已经有身份了；若上次 init 未发出创世，请先检查 `pamesh roster status` 或清理该目录再重试",
            dir.display()
        )));
    }
    if let Some(out) = &args.recovery_key_out {
        if args.separate_person_key {
            return Err(PameshError::InvalidArg("同时启用 --separate-person-key 会产生两把密钥，暂不支持单文件 --recovery-key-out".into()));
        }
        precheck_recovery_out_path(out)?;
    }

    let cli_specs = common.merged_hub_specs();
    let hub_paths = resolve_hub_paths(&cli_specs, None, cfg.as_ref())?;
    let zone = validate_zone(&args.zone)?;
    let pins_raw = if !args.pin.is_empty() { &args.pin } else { &common.spki_pin };
    let timeout = common.timeout_duration()?;

    // PAR2 先预检并构建去重后的 HubRecord（失败时不污染磁盘）
    let mut par2_home_id: Option<String> = None;
    let par2_home_hub = if args.par1 {
        None
    } else {
        let hub_id = args.hub_id.clone().unwrap_or_else(|| default_hub_id().to_owned());
        par2_home_id = Some(hub_id.clone());
        let declared_addrs: Vec<String> = if !args.hub_addr.is_empty() {
            normalize_par2_declared_addrs(&args.hub_addr, &hub_id)?
        } else {
            let raw_urls: Vec<String> = hub_paths.iter().map(|p| p.url.clone()).collect();
            normalize_par2_declared_addrs(&raw_urls, &hub_id)?
        };
        let pins = resolve_spki_pins(pins_raw, None, cfg.as_ref(), Some(&hub_id))?;
        let hr = HubRecord {
            hub_id,
            addrs: declared_addrs,
            zone: Some(zone.clone()),
            pins,
            stun: args.stun.clone(),
            turn: args.turn.clone(),
            order_pub: None,
        };
        hr.validate()?;
        Some(hr)
    };
    let pins = resolve_spki_pins(pins_raw, None, cfg.as_ref(), par2_home_id.as_deref())?;

    let checked_dir = ensure_dir_0700(&dir)?;
    let now_ms = now_unix_ms();

    let (id, group_key, separate_person_key, genesis_entry, warnings) = if args.par1 {
        let created = create_first_device_with_warnings(&checked_dir, &args.cid, now_ms)?;
        let (id, rk, g0) = created.value;
        (id, rk, None, g0, created.warnings)
    } else {
        let created = create_member_with_warnings(&checked_dir, &args.cid)?;
        let id = created.value;
        let group_key = RecoveryKey::generate();
        let sep_person = if args.separate_person_key { Some(RecoveryKey::generate()) } else { None };
        let person_ref = sep_person.as_ref().unwrap_or(&group_key);
        let hr = par2_home_hub.as_ref().ok_or_else(|| PameshError::InvalidArg("缺少 PAR2 home Hub 记录".into()))?;
        let g0 = match Roster::par2_genesis(&args.person, &id, &group_key, person_ref, hr.clone(), now_ms) {
            Ok(e) => e,
            Err(e) => {
                cleanup_init_artifacts(&checked_dir);
                return Err(e.into());
            }
        };
        let st_bytes = new_state(&args.cid, Some(&g0));
        if let Err(e) = write_file_0600_atomic(&checked_dir.join("state.json"), &st_bytes) {
            cleanup_init_artifacts(&checked_dir);
            return Err(e);
        }
        (id, group_key, sep_person, g0, created.warnings)
    };

    // 同步落盘初始防回滚高水位 `roster_high.json`（Head { n: 0, h: genesis }）
    let genesis_hash = genesis_entry.hash();
    if let Err(e) =
        HighWaterFile::new(checked_dir.join(FILE_ROSTER_HIGH), Some(genesis_hash)).save(genesis_hash, Head { n: 0, h: genesis_hash })
    {
        cleanup_init_artifacts(&checked_dir);
        return Err(e.into());
    }

    for w in warnings {
        let _ = writeln!(io.stderr, "pamesh init 落盘告警: {w}");
    }

    let genesis = NetGenesis(genesis_hash);
    let net_id = genesis.net_id();
    let roster_conv = match &common.roster {
        Some(rc) => rc.clone(),
        None if args.par1 => DEFAULT_ROSTER_CONV.to_owned(),
        None => format!("{net_id}/sys/roster"),
    };

    // 创世确认前若取消或预检失败，自动回滚本次新建文件
    let mut committed = false;
    let init_res: PameshResult<()> = async {
        let mut live_hub = if args.offline {
            None
        } else {
            let token = resolve_hub_token(common.token_file.as_deref(), false, cfg.as_ref(), par2_home_id.as_deref())?;
            let mut hub = LiveHub::start(
                HubConnectOpts {
                    cid: id.cid().to_owned(),
                    kind: "device".into(),
                    paths: hub_paths.clone(),
                    token,
                    replay: vec![roster_conv.clone()],
                    subs: Vec::new(),
                    signals: false,
                    spki_pins: pins.clone(),
                    auth: None,
                    timeout,
                },
                common.verbose,
            )?;
            let welcome = hub.wait_welcome(timeout, io).await?;
            let existing_n = welcome.heads.as_ref().and_then(|h| h.get(&roster_conv).copied()).unwrap_or(0);
            if existing_n > 0 {
                if !args.new_roster {
                    hub.flush_and_close(io).await;
                    return Err(PameshError::Hub(format!(
                        "Hub 上的 {roster_conv} 已有 {existing_n} 条记录：网络已初始化；新设备请用 `pamesh pair join`，全丢请用 `pamesh recover bootstrap`"
                    )));
                }
                let _ = writeln!(
                    io.stderr,
                    "注意：{roster_conv} 已有 {existing_n} 条记录，本次将另起互不相认的新名册。"
                );
            }
            Some(hub)
        };

        let key_id_short = if args.par1 { short_hex(&group_key.rfpr()) } else { short_hex(&group_key.kfpr()) };
        if let Some(pk) = &separate_person_key {
            io.emit_recovery_key_once("离线组/恢复密钥", &key_id_short, &group_key)?;
            io.emit_recovery_key_once(&format!("人密钥（pid={}）", args.person), &short_hex(&pk.kfpr()), pk)?;
            io.confirm_always("恢复密钥已抄录并妥善保存？")?;
        } else {
            emit_or_write_recovery_key(
                args.recovery_key_out.as_deref(),
                "离线组/恢复密钥",
                &key_id_short,
                &group_key,
                "恢复密钥已抄录并妥善保存？",
                io,
            )?;
        }

        write_file_0600_atomic(&checked_dir.join(FILE_PENDING_GENESIS), genesis_entry.bytes())?;
        committed = true;

        let persisted_urls = if !cli_specs.is_empty() {
            cli_specs.clone()
        } else {
            hub_paths.iter().map(|p| p.url.clone()).collect()
        };
        let meta = CliMeta {
            v: 1,
            net_name: args.net_name.clone().or_else(|| Some("default".into())),
            par2: !args.par1,
            genesis: Some(genesis.to_hex()),
            net_id: Some(net_id.clone()),
            roster_conv: Some(roster_conv.clone()),
            kind: Some("device".into()),
            person: if args.par1 { None } else { Some(args.person.clone()) },
            hub_id: par2_home_hub.as_ref().map(|h| h.hub_id.clone()),
            hub_urls: persisted_urls,
            hub_zone: Some(zone.clone()),
            hub_pins: pins.iter().map(hex::encode).collect(),
        };
        save_meta(&checked_dir, &meta)?;

        if let Some(mut hub) = live_hub.take() {
            let shared = Arc::new(SharedRoster::new(
                genesis,
                SharedRosterConfig { roster_conv: roster_conv.clone(), enable_m2_ops: !args.par1, ..SharedRosterConfig::default() },
            )?);
            let member = MemberSession::open_dir(&checked_dir, shared.clone(), MemberConfig::default())?;
            if let Some(w) = hub.last_welcome.as_ref() {
                shared.on_hub_event(&pa_gate::hub_welcome_event(w))?;
            }
            hub.client
                .publish(&roster_conv, genesis_entry.bytes().to_vec())
                .await
                .map_err(|e| PameshError::Hub(format!("发布创世条目失败: {e}")))?;
            let deadline = tokio::time::Instant::now() + timeout;
            loop {
                if shared.with_roster(|r| r.contains(&genesis.0).is_some())? {
                    let _ = fs::remove_file(checked_dir.join(FILE_PENDING_GENESIS));
                    break;
                }
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    hub.flush_and_close(io).await;
                    return Err(PameshError::Timeout(format!(
                        "等待创世条目在 Hub 上生效超时；身份与 genesis.bin 已保留在 {}，稍后可用 `pamesh roster show` 自动补发确认",
                        checked_dir.display()
                    )));
                }
                let rem = deadline - now;
                tokio::select! {
                    ev = hub.events.recv() => {
                        match ev {
                            Some(ev) => handle_hub_event_for_shared(&shared, ev, common.verbose, io)?,
                            None => return Err(PameshError::Hub("等待创世生效时 Hub 事件流关闭".into())),
                        }
                    }
                    deliv = hub.inbox.recv() => {
                        let Some(d) = deliv else {
                            return Err(PameshError::Hub("等待创世生效时 Hub 收件箱关闭".into()));
                        };
                        if d.msg.conv == roster_conv {
                            let inc = Incoming {
                                conv: &d.msg.conv,
                                seq: d.msg.seq,
                                cseq: d.msg.cseq,
                                from: &d.msg.from,
                                body: &d.msg.body,
                            };
                            match member.handle(&inc) {
                                Handled::Retry => d.retry(),
                                _ => d.ack(),
                            }
                        } else {
                            d.ack();
                        }
                    }
                    _ = tokio::time::sleep(rem) => {}
                }
            }
            hub.flush_and_close(io).await;
        }

        if common.json {
            let out = json!({
                "ok": true,
                "format": if args.par1 { "PAR1" } else { "PAR2" },
                "net_name": args.net_name.as_deref().unwrap_or("default"),
                "cid": id.cid(),
                "kind": "device",
                "fpr": id.fpr().short(),
                "genesis": genesis.to_hex(),
                "net_id": net_id,
                "roster_id": genesis.short(),
                "roster_conv": roster_conv,
                "key_id": key_id_short,
                "dir": checked_dir.display().to_string(),
                "offline": args.offline,
            });
            writeln!(io.stdout, "{}", serde_json::to_string_pretty(&out)?)?;
        } else {
            writeln!(
                io.stdout,
                "名册已创建（{}）：net_id={}，名册 ID {}，会话 {}，首台设备 {}（{}）。",
                if args.par1 { "PAR1" } else { "PAR2" },
                net_id,
                genesis.short(),
                roster_conv,
                id.cid(),
                id.fpr().short()
            )?;
            writeln!(io.stdout, "身份目录 {}（0700），请勿让非信任进程读取。", checked_dir.display())?;
            if let Some(hr) = &par2_home_hub {
                writeln!(
                    io.stdout,
                    "重要提示：home Hub（{}）承载该网络的创世与名册主链，不可静默迁移地址；请将其部署在长期在线主机，并定期备份 Hub 数据目录（hub.db）。",
                    hr.hub_id
                )?;
            }
        }
        Ok(())
    }
    .await;

    if let Err(e) = init_res {
        if !committed {
            cleanup_init_artifacts(&checked_dir);
        }
        return Err(e);
    }
    Ok(())
}

/// `pamesh join-info`：输出加入当前网络所需的公开引导信息（绝不含恢复密钥或 Hub 令牌）。
pub async fn run_join_info(common: &CommonOpts, args: JoinInfoArgs, io: &mut CliIo<'_>) -> PameshResult<()> {
    let (dir, cfg) = common.resolve_dir_and_config(IdentityRole::Device)?;
    verify_identity_file_0600(&dir)?;
    let meta = load_meta(&dir)?;
    let pinned_gen = read_pinned_genesis(&dir)?
        .ok_or_else(|| PameshError::E2e("当前目录尚未钉住创世，请先运行 `pamesh init` 或 `pamesh pair join`".into()))?;
    let genesis = NetGenesis(pinned_gen);
    let par2 = meta.as_ref().is_none_or(|m| m.par2);
    let rconv = resolve_roster_conv(common.roster.as_deref(), common.net_id.as_deref(), meta.as_ref(), Some(pinned_gen), !par2)?;

    let mut online_hubs = Vec::new();
    let mut head_str: Option<String> = None;
    let mut group_id_short: Option<String> = None;
    let mut roster_state_str = if args.offline { "Offline".to_owned() } else { "LocalCached".to_owned() };

    let cfg_home_id = meta.as_ref().and_then(|m| m.hub_id.as_deref());
    let env_has_token = std::env::var("PAMESH_TOKEN").is_ok_and(|s| !s.trim().is_empty());
    let cfg_has_token = cfg.as_ref().is_some_and(|c| {
        let matched = match cfg_home_id {
            Some(hid) => c.hub.iter().find(|h| h.id == hid),
            None if c.hub.len() == 1 => c.hub.first(),
            None => c.hub.iter().find(|h| h.token_file.is_some()),
        };
        matched.and_then(|h| h.token_file.as_deref()).is_some()
    });
    let has_token_source = common.token_file.is_some() || env_has_token || cfg_has_token;
    let has_explicit_hub = !common.merged_hub_specs().is_empty();

    if !args.offline && (has_token_source || has_explicit_hub) {
        let timeout = common.timeout_duration()?;
        let (shared, _member, hub) = open_synced_member(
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
        roster_state_str = format!("{:?}", shared.roster_state());
        shared.with_roster(|r| {
            if let Some(h) = r.head() {
                head_str = Some(format!("{}/{}", h.n, short_hex(&h.h)));
            }
            group_id_short = Some(short_hex(&r.group_id()));
            for h in r.hubs() {
                online_hubs.push(json!({
                    "hub_id": h.hub_id,
                    "addrs": h.addrs,
                    "zone": h.zone,
                    "pins": h.pins.iter().map(hex::encode).collect::<Vec<_>>(),
                }));
            }
        })?;
        hub.flush_and_close(io).await;
    } else {
        if !args.offline {
            let _ = writeln!(
                io.stderr,
                "提示：未提供 Hub 令牌，仅展示本地已持久化元数据与高水位摘要（如需向 Hub 核对最新名册请传 --token-file）。"
            );
        }
        if let Some(h) = HighWaterFile::new(dir.join(FILE_ROSTER_HIGH), Some(pinned_gen)).load()? {
            head_str = Some(format!("{}/{}", h.n, short_hex(&h.h)));
        }
        let mut idx_by_hub: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        if let Some(m) = meta.as_ref()
            && (!m.hub_urls.is_empty() || m.hub_id.is_some())
        {
            let hid = m.hub_id.clone().unwrap_or_else(|| default_hub_id().to_owned());
            idx_by_hub.insert(hid.clone(), online_hubs.len());
            online_hubs.push(json!({
                "hub_id": hid,
                "addrs": m.hub_urls,
                "zone": m.hub_zone,
                "pins": m.hub_pins,
            }));
        }
        if let Some(c) = cfg.as_ref() {
            for h in &c.hub {
                let addrs: Vec<String> = h.route.iter().map(|r| r.url.clone()).collect();
                if let Some(&idx) = idx_by_hub.get(&h.id) {
                    if let Some(obj) = online_hubs.get_mut(idx).and_then(|v| v.as_object_mut()) {
                        let empty_addrs = obj.get("addrs").and_then(|v| v.as_array()).is_none_or(Vec::is_empty);
                        if empty_addrs && !addrs.is_empty() {
                            obj.insert("addrs".into(), json!(addrs));
                        }
                        if obj.get("zone").is_none_or(serde_json::Value::is_null) && h.zone.is_some() {
                            obj.insert("zone".into(), json!(h.zone));
                        }
                        let empty_pins = obj.get("pins").and_then(|v| v.as_array()).is_none_or(Vec::is_empty);
                        if empty_pins && !h.pins.is_empty() {
                            obj.insert("pins".into(), json!(h.pins));
                        }
                    }
                    continue;
                }
                idx_by_hub.insert(h.id.clone(), online_hubs.len());
                online_hubs.push(json!({
                    "hub_id": h.id,
                    "addrs": addrs,
                    "zone": h.zone,
                    "pins": h.pins,
                }));
            }
        }
    }

    let net_name = meta.as_ref().and_then(|m| m.net_name.clone()).unwrap_or_else(|| "default".into());
    let join_hint = if par2 {
        format!("pamesh pair join --cid <新成员名> --kind node --net-id {} --hub <Hub地址> --token-file <0600令牌>", genesis.net_id())
    } else {
        format!("pamesh pair join --cid <新成员名> --kind node --roster {rconv} --hub <Hub地址> --token-file <0600令牌>")
    };

    if common.json {
        let out = json!({
            "format": if par2 { "PAR2" } else { "PAR1" },
            "net_name": net_name,
            "genesis": genesis.to_hex(),
            "net_id": genesis.net_id(),
            "roster_id": genesis.short(),
            "roster_conv": rconv,
            "roster_state": roster_state_str,
            "head": head_str,
            "key_id": group_id_short,
            "hubs": online_hubs,
            "hub_urls": meta.as_ref().map(|m| m.hub_urls.clone()).unwrap_or_default(),
            "join_command": join_hint,
        });
        writeln!(io.stdout, "{}", serde_json::to_string_pretty(&out)?)?;
    } else {
        writeln!(io.stdout, "网络：{}（{}）", sanitize_display(&net_name), if par2 { "PAR2" } else { "PAR1" })?;
        writeln!(io.stdout, "net_id：{}", genesis.net_id())?;
        writeln!(io.stdout, "名册 ID：{}（完整 genesis {}）", genesis.short(), genesis.to_hex())?;
        writeln!(io.stdout, "名册会话：{rconv}（状态：{roster_state_str}）")?;
        if let Some(h) = &head_str {
            writeln!(io.stdout, "当前名册头：{h}")?;
        }
        if let Some(k) = &group_id_short {
            writeln!(io.stdout, "恢复/组密钥指纹：{k}")?;
        }
        writeln!(io.stdout, "新成员加入命令：{join_hint}")?;
    }
    Ok(())
}

/// 生成或复用未钉住创世的身份目录。
fn ensure_unpinned_member_identity(
    dir: &Path,
    cid_opt: Option<&str>,
    require_par2_cid: bool,
    io: &mut CliIo<'_>,
) -> PameshResult<Identity> {
    let checked_dir = ensure_dir_0700(dir)?;
    match pinned(&checked_dir) {
        Err(pa_e2e::StoreError::StateLost(_)) | Err(pa_e2e::StoreError::NoIdentity(_)) => {
            let cid = cid_opt.ok_or_else(|| PameshError::InvalidArg("--cid 必填".into()))?;
            if require_par2_cid && !valid_par2_cid(cid) {
                return Err(PameshError::InvalidArg(format!("PAR2 cid 须为 1–48 字节 [A-Za-z0-9._-]，收到: {cid}")));
            }
            let created = create_member_with_warnings(&checked_dir, cid)?;
            for w in created.warnings {
                let _ = writeln!(io.stderr, "pamesh: 落盘告警: {w}");
            }
            Ok(created.value)
        }
        Ok(true) => Err(PameshError::E2e(format!("{} 已经配对/初始化过了", checked_dir.display()))),
        Ok(false) => {
            let id = load_identity_strict(&checked_dir)?;
            if let Some(want) = cid_opt
                && want != id.cid()
            {
                return Err(PameshError::InvalidArg(format!(
                    "{} 里已有未完成身份 {}，与 --cid {want} 不一致",
                    checked_dir.display(),
                    id.cid()
                )));
            }
            Ok(id)
        }
        Err(e) => Err(e.into()),
    }
}

/// `pamesh pair join`：生成一次性配对码并完成 M1/M2 配对。
pub async fn run_pair_join(common: &CommonOpts, args: PairJoinArgs, io: &mut CliIo<'_>) -> PameshResult<()> {
    let kind = Kind::from_str(&args.kind).map_err(|_| PameshError::InvalidArg(format!("不支持的 --kind: {}", args.kind)))?;
    // 未显式传 --dir / --role 时，node 身份自动存入 `<state_dir>/node`，避免与本机 CLI 的 `<state_dir>/device` 独占锁冲突。
    let default_role = if kind == Kind::Node { IdentityRole::Node } else { IdentityRole::Device };
    let (dir, cfg) = common.resolve_dir_and_config(default_role)?;
    let ttl = humantime::parse_duration(&args.ttl).map_err(|e| PameshError::InvalidArg(format!("非法 --ttl: {e}")))?;
    let settle = humantime::parse_duration(&args.settle).map_err(|e| PameshError::InvalidArg(format!("非法 --settle: {e}")))?;
    let timeout = common.timeout_duration()?;

    let existing_meta = load_meta(&dir)?;
    let rconv = resolve_roster_conv(common.roster.as_deref(), common.net_id.as_deref(), existing_meta.as_ref(), None, false)?;
    let is_par2_conv = pa_proto::id::parse_net_prefix(&rconv).is_some();

    let id = ensure_unpinned_member_identity(&dir, args.cid.as_deref(), is_par2_conv, io)?;
    let cid = id.cid().to_owned();
    let fpr = id.fpr();
    let code = PairCode::new(&id, kind, ttl, now_unix_ms())?;
    let code_text = code.to_text();
    let pconv = derive_pair_conv(&rconv, &cid);

    let cli_specs = common.merged_hub_specs();
    let paths = resolve_hub_paths(&cli_specs, existing_meta.as_ref(), cfg.as_ref())?;
    let spki_pins = resolve_spki_pins(&common.spki_pin, existing_meta.as_ref(), cfg.as_ref(), None)?;
    let token = resolve_hub_token(common.token_file.as_deref(), false, cfg.as_ref(), None)?;

    let mut hub = LiveHub::start(
        HubConnectOpts {
            cid: cid.clone(),
            kind: kind.as_str().to_owned(),
            paths: paths.clone(),
            token,
            replay: vec![rconv.clone(), pconv],
            subs: Vec::new(),
            signals: false,
            spki_pins,
            auth: None,
            timeout,
        },
        common.verbose,
    )?;

    let welcome = hub.wait_welcome(timeout, io).await?;

    io.emit_pair_code_once(&args.ttl, &code_text, &fpr.short(), &cid, &kind.to_string())?;
    let _ = writeln!(io.stderr, "正在等待已配对设备接受并下发欢迎消息（cid={cid}）…");
    let _ = io.stderr.flush();
    drop(code_text);

    let join_res = drive_pair_join(&dir, id, code, &rconv, &mut hub, &welcome, ttl, settle, timeout, common.verbose, io).await;
    let (joined, shared, sec) = match join_res {
        Ok(v) => v,
        Err(e) => {
            hub.flush_and_close(io).await;
            return Err(e);
        }
    };

    let meta = shared.with_roster(|r| {
        let ng = NetGenesis(r.genesis());
        CliMeta {
            v: 1,
            net_name: existing_meta.as_ref().and_then(|m| m.net_name.clone()),
            par2: r.is_par2(),
            genesis: Some(ng.to_hex()),
            net_id: Some(ng.net_id()),
            roster_conv: Some(rconv.clone()),
            kind: Some(joined.kind.as_str().to_owned()),
            person: r.member_owner(&fpr).map(str::to_owned),
            hub_id: r.home().map(|h| h.hub_id.clone()),
            hub_urls: if !cli_specs.is_empty() { cli_specs } else { paths.iter().map(|p| p.url.clone()).collect() },
            hub_zone: r.home().and_then(|h| h.zone.clone()),
            hub_pins: r.home().map(|h| h.pins.iter().map(hex::encode).collect()).unwrap_or_default(),
        }
    })?;
    save_meta(&dir, &meta)?;

    hub.flush_and_close(io).await;

    if sec > 0 {
        return Err(PameshError::E2e(format!(
            "警告：收到 {sec} 个来自其他名册的欢迎消息，配对码可能已泄露！请核对名册 ID 或删除 {} 重做配对",
            dir.display()
        )));
    }

    let by_desc = match &joined.by {
        JoinedBy::Member { cid, fpr } => format!("{cid}（{}）", fpr.short()),
        JoinedBy::Recovery => "恢复/人密钥".into(),
    };
    if common.json {
        writeln!(
            io.stdout,
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "cid": cid,
                "fpr": fpr.short(),
                "kind": joined.kind.as_str(),
                "added_by": by_desc,
                "roster_id": joined.roster_id,
                "roster_conv": rconv,
            }))?
        )?;
    } else {
        writeln!(
            io.stdout,
            "配对完成：{} 以 {} 身份由 {} 加入；名册 ID {}（请与接受设备核对一致）。",
            cid, joined.kind, by_desc, joined.roster_id
        )?;
    }
    Ok(())
}

/// `pamesh pair accept` / `pamesh recover add`：接受新成员一次性配对码并完成 `PairAck` 验签。
pub async fn run_pair_accept(common: &CommonOpts, args: PairAcceptArgs, io: &mut CliIo<'_>) -> PameshResult<()> {
    let (dir, cfg) = common.resolve_dir_and_config(IdentityRole::Device)?;
    verify_identity_file_0600(&dir)?;
    let meta = load_meta(&dir)?;
    let pinned_gen = read_pinned_genesis(&dir)?.ok_or_else(|| PameshError::E2e("本目录尚未钉住创世".into()))?;
    let par2 = meta.as_ref().is_none_or(|m| m.par2);
    let rconv = resolve_roster_conv(common.roster.as_deref(), common.net_id.as_deref(), meta.as_ref(), Some(pinned_gen), !par2)?;
    let timeout = common.timeout_duration()?;

    let rk = if args.recovery {
        let secret = read_recovery_secret(common.recovery_key_file.as_deref(), io, "恢复/人密钥：")?;
        Some(RecoveryKey::parse_text(&secret)?)
    } else {
        None
    };

    let code_raw = io.read_secret("粘贴配对码：")?;
    let code = PairCode::parse(&code_raw, now_unix_ms())?;

    let mut final_kind = if code.member.kind == Kind::Web { Kind::Web } else { Kind::Node };
    if let Some(as_str) = &args.as_kind {
        final_kind = Kind::from_str(as_str).map_err(|_| PameshError::InvalidArg(format!("不支持的 --as: {as_str}")))?;
    } else if code.member.kind == Kind::Device {
        let _ = writeln!(io.stderr, "注意：对方申请的是 device，默认按最小权限 node 加入；确认是自有设备请加 --as device。");
    }

    let _ = writeln!(
        io.stderr,
        "新成员：{}，指纹 {}（请与对方终端核对），申请 {}，将以 {} 加入。",
        sanitize_display(&code.member.cid),
        code.fpr().short(),
        code.member.kind,
        final_kind
    );
    io.confirm("确认接受该成员加入名册？", common.yes)?;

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

    let signer = match &rk {
        Some(k) => PairAcceptSigner::Recovery(k),
        None => PairAcceptSigner::Device,
    };
    let rec_res = drive_pair_accept(
        &shared,
        &member,
        &mut hub,
        &code,
        final_kind,
        MailboxHome::default(),
        signer,
        args.already_added,
        timeout,
        common.verbose,
        io,
    )
    .await;
    let roster_id = short_hex(&shared.genesis().0);
    hub.flush_and_close(io).await;
    let rec = rec_res?;

    if common.json {
        writeln!(
            io.stdout,
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "cid": rec.member.cid,
                "kind": rec.member.kind.as_str(),
                "fpr": rec.fpr.short(),
                "added_at": rec.added_at,
                "roster_id": roster_id,
            }))?
        )?;
    } else {
        writeln!(
            io.stdout,
            "已加入并确认：{}（{}，{}，第 {} 条）；名册 ID {}。",
            rec.member.cid,
            rec.member.kind,
            rec.fpr.short(),
            rec.added_at,
            roster_id
        )?;
    }
    Ok(())
}

/// `pamesh pair bootstrap` / `pamesh recover bootstrap`：用恢复/人密钥找回名册并将本机自举为 device。
pub async fn run_pair_bootstrap(common: &CommonOpts, args: PairBootstrapArgs, io: &mut CliIo<'_>) -> PameshResult<()> {
    let (dir, cfg) = common.resolve_dir_and_config(IdentityRole::Device)?;
    let timeout = common.timeout_duration()?;
    let existing_meta = load_meta(&dir)?;
    let rconv = resolve_roster_conv(common.roster.as_deref(), common.net_id.as_deref(), existing_meta.as_ref(), None, false)?;
    let is_par2_conv = pa_proto::id::parse_net_prefix(&rconv).is_some();

    let id = ensure_unpinned_member_identity(&dir, args.cid.as_deref(), is_par2_conv, io)?;
    let cid = id.cid().to_owned();
    let fpr = id.fpr();
    let secret = read_recovery_secret(common.recovery_key_file.as_deref(), io, "恢复/人密钥：")?;
    let rk = RecoveryKey::parse_text(&secret)?;

    io.confirm(&format!("用恢复密钥把本机 {cid}（{}）自举加入为 device？", fpr.short()), common.yes)?;

    let cli_specs = common.merged_hub_specs();
    let paths = resolve_hub_paths(&cli_specs, existing_meta.as_ref(), cfg.as_ref())?;
    let spki_pins = resolve_spki_pins(&common.spki_pin, existing_meta.as_ref(), cfg.as_ref(), None)?;
    let token = resolve_hub_token(common.token_file.as_deref(), false, cfg.as_ref(), None)?;

    let mut hub = LiveHub::start(
        HubConnectOpts {
            cid,
            kind: "device".into(),
            paths: paths.clone(),
            token,
            replay: vec![rconv.clone()],
            subs: Vec::new(),
            signals: false,
            spki_pins,
            auth: None,
            timeout,
        },
        common.verbose,
    )?;

    let welcome = hub.wait_welcome(timeout, io).await?;

    let boot_res = drive_bootstrap(&dir, id, rk, &rconv, &mut hub, &welcome, timeout, common.verbose, io).await;
    let (rec, shared) = match boot_res {
        Ok(v) => v,
        Err(e) => {
            hub.flush_and_close(io).await;
            return Err(e);
        }
    };

    let meta = shared.with_roster(|r| {
        let ng = NetGenesis(r.genesis());
        CliMeta {
            v: 1,
            net_name: existing_meta.as_ref().and_then(|m| m.net_name.clone()),
            par2: r.is_par2(),
            genesis: Some(ng.to_hex()),
            net_id: Some(ng.net_id()),
            roster_conv: Some(rconv.clone()),
            kind: Some("device".into()),
            person: r.member_owner(&fpr).map(str::to_owned),
            hub_id: r.home().map(|h| h.hub_id.clone()),
            hub_urls: if !cli_specs.is_empty() { cli_specs } else { paths.iter().map(|p| p.url.clone()).collect() },
            hub_zone: r.home().and_then(|h| h.zone.clone()),
            hub_pins: r.home().map(|h| h.pins.iter().map(hex::encode).collect()).unwrap_or_default(),
        }
    })?;
    save_meta(&dir, &meta)?;
    hub.flush_and_close(io).await;

    if common.json {
        writeln!(
            io.stdout,
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "cid": rec.member.cid,
                "kind": rec.member.kind.as_str(),
                "fpr": rec.fpr.short(),
                "added_at": rec.added_at,
                "roster_conv": rconv,
            }))?
        )?;
    } else {
        writeln!(
            io.stdout,
            "自举完成：已用恢复密钥将 {}（{}）加入为 device。建议立即用 `pamesh roster show` 核对名册、吊销失守设备并 `pamesh recover rotate` 轮换恢复密钥。",
            rec.member.cid,
            rec.fpr.short()
        )?;
    }
    Ok(())
}

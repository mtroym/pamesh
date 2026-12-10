//! `pamesh upgrade` 运行时自升级、回滚与发布清单离线签名/验签子命令（同时保留 PAR2 `show`/`declare`）。

use std::fs;
use std::path::{Path, PathBuf};

use pa_updater::cli_support::{
    TrustedKeys, derive_upgrade_state_dir, fallback_version_from_state, probe_binary_version, resolve_artifact_key, resolve_trusted_keys,
    validate_channel, validate_component,
};
use pa_updater::{
    ApplyOutcome, CheckOutcome, HttpClientConfig, MAX_MANIFEST_BYTES, ReleaseManifest, RollbackOptions, SemVer, UPGRADE_STATE_FILE,
    UpdateConfig, UpdateCoordinator, UpdateError, build_version, decode_signature_bytes, decode_signing_seed_bytes,
    encode_seed_hex_line_zeroizing, encode_signature_base64, encode_signature_hex, generate_keypair, record_rollback_outcome,
    rollback_executable, sign_manifest_bytes,
};
use zeroize::Zeroizing;

use crate::cli_mgmt::{
    CommonOpts, SignatureFormat, UpgradeApplyArgs, UpgradeCheckArgs, UpgradeCmd, UpgradeKeygenArgs, UpgradeRollbackArgs,
    UpgradeSignManifestArgs, UpgradeVerifyManifestArgs,
};
use crate::error::{PameshError, PameshResult};
use crate::mgmt::fs_io::{CliIo, sanitize_display};
use crate::paths::{default_state_dir, upgrade_dir};

/// 默认自升级目标组件名。
pub const DEFAULT_COMPONENT: &str = "pamesh";
/// alpha 阶段默认升级渠道。
pub const DEFAULT_UPGRADE_CHANNEL: &str = "alpha";
const DEFAULT_SIGNING_KEY_ENV: &str = "PAMESH_RELEASE_SIGNING_KEY";
const PUBKEY_ENV: &str = "PAMESH_RELEASE_PUBLIC_KEY";
const MAX_SIG_FILE_BYTES: u64 = 4096;
const MAX_KEY_FILE_BYTES: u64 = 4096;

/// 分派 `pamesh upgrade` 二进制自升级与发布签名子命令（`Show` / `Declare` 由外层路由至 `cmd_par2`）。
pub async fn run_upgrade(common: &CommonOpts, cmd: UpgradeCmd, io: &mut CliIo<'_>) -> PameshResult<()> {
    match cmd {
        UpgradeCmd::Check(args) => run_check(common, args, io).await,
        UpgradeCmd::Apply(args) => run_apply(common, args, io).await,
        UpgradeCmd::Rollback(args) => run_rollback(common, args, io).await,
        UpgradeCmd::Keygen(args) => run_keygen(common, args, io),
        UpgradeCmd::SignManifest(args) => run_sign_manifest(common, args, io),
        UpgradeCmd::VerifyManifest(args) => run_verify_manifest(common, args, io),
        UpgradeCmd::Show | UpgradeCmd::Declare(_) => Err(PameshError::InvalidArg("PAR2 upgrade 子命令应路由至 cmd_par2".into())),
    }
}

async fn run_check(common: &CommonOpts, args: UpgradeCheckArgs, io: &mut CliIo<'_>) -> PameshResult<()> {
    let component = validate_component(&args.component).map_err(map_update_err)?;
    let channel = validate_channel(&args.channel).map_err(map_update_err)?;
    let trusted = load_trusted_keys(args.pubkey.as_deref(), args.pubkey_file.as_deref())?;
    let state_dir = resolve_state_dir(common, args.state_dir, &component)?;
    let explicit_exe = match args.exe {
        Some(p) if !p.as_os_str().is_empty() => Some(p),
        Some(_) => return Err(PameshError::InvalidArg("--exe 不能为空".into())),
        None => None,
    };
    let current_ver =
        resolve_target_version(&component, explicit_exe.as_deref(), args.current_version.as_deref(), args.no_smoke, &state_dir).await?;
    let target_exe_placeholder = match explicit_exe {
        Some(p) => p,
        None => std::env::current_exe()?,
    };
    let target_key = resolve_artifact_key(&component, args.target.as_deref()).map_err(map_update_err)?;

    let mut cfg = UpdateConfig::new(current_ver, &args.manifest_url, trusted, target_exe_placeholder, state_dir);
    cfg.target_triple = Some(target_key.clone());
    cfg.expected_channel = Some(channel);
    cfg.supported_protocol_version = Some(pa_gate::link_protocol_version());
    cfg.auto_apply = false;
    cfg.verify_smoke = !args.no_smoke;
    cfg.http = HttpClientConfig { allow_insecure_loopback_http: args.allow_insecure_loopback_http, ..HttpClientConfig::default() };

    let coord = UpdateCoordinator::new(cfg).map_err(map_update_err)?;
    match coord.check_once().await.map_err(map_update_err)? {
        CheckOutcome::UpToDate { current, latest } => {
            if common.json {
                let out = serde_json::json!({
                    "status": "up_to_date",
                    "component": component,
                    "target": target_key,
                    "current_version": current.to_string(),
                    "latest_version": latest.to_string(),
                });
                writeln!(io.stdout, "{}", serde_json::to_string_pretty(&out)?)?;
            } else {
                writeln!(io.stdout, "{} 已是最新版本：{current}（远端：{latest}）", sanitize_display(&component))?;
            }
        }
        CheckOutcome::UpdateAvailable { current, latest, manifest, artifact } => {
            if common.json {
                let out = serde_json::json!({
                    "status": "update_available",
                    "component": component,
                    "target": target_key,
                    "current_version": current.to_string(),
                    "latest_version": latest.to_string(),
                    "channel": manifest.channel,
                    "published_at": manifest.published_at,
                    "artifact_size": artifact.size,
                    "artifact_sha256": artifact.sha256,
                });
                writeln!(io.stdout, "{}", serde_json::to_string_pretty(&out)?)?;
            } else {
                writeln!(
                    io.stdout,
                    "发现可用更新（{} / {}）：{current} -> {latest}（{} 字节）",
                    sanitize_display(&component),
                    sanitize_display(&target_key),
                    artifact.size
                )?;
            }
        }
    }
    Ok(())
}

async fn run_apply(common: &CommonOpts, args: UpgradeApplyArgs, io: &mut CliIo<'_>) -> PameshResult<()> {
    let component = validate_component(&args.component).map_err(map_update_err)?;
    let channel = validate_channel(&args.channel).map_err(map_update_err)?;
    let trusted = load_trusted_keys(args.pubkey.as_deref(), args.pubkey_file.as_deref())?;
    let state_dir = resolve_state_dir(common, args.state_dir, &component)?;
    let exe = resolve_target_exe_for_mutation(&component, args.exe)?;
    let current_ver = resolve_target_version(&component, Some(&exe), args.current_version.as_deref(), args.no_smoke, &state_dir).await?;
    let target_key = resolve_artifact_key(&component, args.target.as_deref()).map_err(map_update_err)?;

    let mut cfg = UpdateConfig::new(current_ver, &args.manifest_url, trusted, exe.clone(), state_dir);
    cfg.target_triple = Some(target_key.clone());
    cfg.expected_channel = Some(channel);
    cfg.supported_protocol_version = Some(pa_gate::link_protocol_version());
    cfg.verify_smoke = !args.no_smoke;
    cfg.auto_apply = !args.force;
    cfg.http = HttpClientConfig { allow_insecure_loopback_http: args.allow_insecure_loopback_http, ..HttpClientConfig::default() };

    let coord = UpdateCoordinator::new(cfg).map_err(map_update_err)?;
    let (status_str, previous, new_version, backup) = match coord.check_and_apply(None).await.map_err(map_update_err)? {
        ApplyOutcome::UpToDate { current, latest } => ("up_to_date", current, latest, None),
        ApplyOutcome::Applied { previous, new_version, install } => ("applied", previous, new_version, install.backup_exe),
    };

    if common.json {
        let out = serde_json::json!({
            "status": status_str,
            "component": component,
            "target": target_key,
            "previous_version": previous.to_string(),
            "new_version": new_version.to_string(),
            "target_exe": exe.display().to_string(),
            "backup_exe": backup.as_ref().map(|p| p.display().to_string()),
        });
        writeln!(io.stdout, "{}", serde_json::to_string_pretty(&out)?)?;
    } else if status_str == "up_to_date" {
        writeln!(io.stdout, "{} 已是最新版本：{previous}（远端：{new_version}）", sanitize_display(&component))?;
    } else {
        writeln!(io.stdout, "{} 升级完成：{previous} -> {new_version}（{}）", sanitize_display(&component), exe.display())?;
    }
    Ok(())
}

async fn run_rollback(common: &CommonOpts, args: UpgradeRollbackArgs, io: &mut CliIo<'_>) -> PameshResult<()> {
    let component = validate_component(&args.component).map_err(map_update_err)?;
    let exe = resolve_target_exe_for_mutation(&component, args.exe)?;
    let state_dir = resolve_state_dir(common, args.state_dir, &component)?;
    let rolled_back_from = detect_pre_rollback_version(&component, &exe, args.no_smoke).await;

    let opts = RollbackOptions { verify_smoke: !args.no_smoke, ..RollbackOptions::default() };
    let outcome = rollback_executable(&exe, &opts).await.map_err(map_update_err)?;
    let state = record_rollback_outcome(&state_dir, outcome.smoke_output.as_deref(), rolled_back_from.as_ref()).map_err(map_update_err)?;

    if common.json {
        let out = serde_json::json!({
            "status": "rolled_back",
            "component": component,
            "target_exe": outcome.target_exe.display().to_string(),
            "backup_exe": outcome.backup_exe.display().to_string(),
            "active_version": state.active_version,
            "rolled_back_from": state.rolled_back_from,
            "highest_seen_version": state.highest_seen_version,
        });
        writeln!(io.stdout, "{}", serde_json::to_string_pretty(&out)?)?;
    } else {
        writeln!(
            io.stdout,
            "{} 已从 {} 回滚至 {}",
            sanitize_display(&component),
            outcome.backup_exe.display(),
            outcome.target_exe.display()
        )?;
    }
    Ok(())
}

fn run_keygen(common: &CommonOpts, args: UpgradeKeygenArgs, io: &mut CliIo<'_>) -> PameshResult<()> {
    if !args.force && fs::symlink_metadata(&args.out_key).is_ok() {
        return Err(PameshError::InvalidArg(format!("私钥文件已存在（如需覆盖请显式加 --force）：{}", args.out_key.display())));
    }
    let kp = generate_keypair().map_err(map_update_err)?;
    let seed_hex_line = encode_seed_hex_line_zeroizing(kp.seed());
    pa_fs_sec::atomic_write_0600(&args.out_key, &seed_hex_line[..])?;
    drop(seed_hex_line);

    let pub_hex = kp.public_key_hex();
    if common.json {
        let out = serde_json::json!({
            "public_key": pub_hex,
            "key_file": args.out_key.display().to_string(),
        });
        writeln!(io.stdout, "{}", serde_json::to_string_pretty(&out)?)?;
    } else {
        writeln!(io.stdout, "{pub_hex}")?;
    }
    Ok(())
}

fn run_sign_manifest(common: &CommonOpts, args: UpgradeSignManifestArgs, io: &mut CliIo<'_>) -> PameshResult<()> {
    let manifest_bytes = read_regular_bounded(&args.manifest, MAX_MANIFEST_BYTES, "--manifest")?;
    let parsed = ReleaseManifest::parse_and_validate(&manifest_bytes, args.allow_insecure_loopback_http).map_err(map_update_err)?;

    let seed = load_signing_seed_with_env(args.signing_key_file.as_deref(), args.signing_key_env.as_deref(), |env_name| {
        std::env::var(env_name).ok().map(Zeroizing::new)
    })?;
    let sig = sign_manifest_bytes(&seed, &manifest_bytes);
    let sig_out_path = args.out.unwrap_or_else(|| default_sig_path(&args.manifest));
    let encoded: Vec<u8> = match args.format {
        SignatureFormat::Base64 => format!("{}\n", encode_signature_base64(&sig)).into_bytes(),
        SignatureFormat::Hex => format!("{}\n", encode_signature_hex(&sig)).into_bytes(),
        SignatureFormat::Raw => sig.to_vec(),
    };
    write_public_file_atomic(&sig_out_path, &encoded)?;

    if common.json {
        let out = serde_json::json!({
            "status": "signed",
            "version": parsed.version,
            "channel": parsed.channel,
            "artifacts": parsed.artifacts.len(),
            "signature_file": sig_out_path.display().to_string(),
        });
        writeln!(io.stdout, "{}", serde_json::to_string_pretty(&out)?)?;
    } else {
        writeln!(
            io.stdout,
            "已签发清单 {}（v{}，{} 个产物）-> {}",
            args.manifest.display(),
            parsed.version,
            parsed.artifacts.len(),
            sig_out_path.display()
        )?;
    }
    Ok(())
}

fn run_verify_manifest(common: &CommonOpts, args: UpgradeVerifyManifestArgs, io: &mut CliIo<'_>) -> PameshResult<()> {
    let sig_path = args.sig.unwrap_or_else(|| default_sig_path(&args.manifest));
    let manifest_bytes = read_regular_bounded(&args.manifest, MAX_MANIFEST_BYTES, "--manifest")?;
    let sig_bytes = read_regular_bounded(&sig_path, MAX_SIG_FILE_BYTES, "--sig")?;
    let sig = decode_signature_bytes(&sig_bytes).map_err(map_update_err)?;
    let trusted = load_trusted_keys(args.pubkey.as_deref(), args.pubkey_file.as_deref())?;
    let parsed =
        ReleaseManifest::parse_verified(&manifest_bytes, &sig, &trusted, args.allow_insecure_loopback_http).map_err(map_update_err)?;

    if common.json {
        let out = serde_json::json!({
            "status": "verified",
            "version": parsed.version,
            "channel": parsed.channel,
            "published_at": parsed.published_at,
            "artifacts": parsed.artifacts.len(),
        });
        writeln!(io.stdout, "{}", serde_json::to_string_pretty(&out)?)?;
    } else {
        writeln!(
            io.stdout,
            "验签通过：v{}（channel={}，{} 个产物）",
            parsed.version,
            sanitize_display(&parsed.channel),
            parsed.artifacts.len()
        )?;
    }
    Ok(())
}

fn load_signing_seed_with_env<F>(key_file: Option<&Path>, key_env: Option<&str>, lookup_env: F) -> PameshResult<Zeroizing<[u8; 32]>>
where
    F: FnOnce(&str) -> Option<Zeroizing<String>>,
{
    if let Some(path) = key_file {
        let raw = pa_fs_sec::read_secret_bytes_0600(path, MAX_KEY_FILE_BYTES)?;
        return decode_signing_seed_bytes(&raw[..]).map_err(map_update_err);
    }
    let env_name = key_env.map(str::trim).filter(|s| !s.is_empty()).unwrap_or(DEFAULT_SIGNING_KEY_ENV);
    let val = lookup_env(env_name)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| PameshError::InvalidArg(format!("未找到发布签名私钥（请设置环境变量 {env_name} 或指定 --signing-key-file）")))?;
    decode_signing_seed_bytes(val.as_bytes()).map_err(map_update_err)
}

fn load_trusted_keys(inline_hex: Option<&str>, file_path: Option<&Path>) -> PameshResult<TrustedKeys> {
    resolve_trusted_keys(inline_hex, file_path, Some(PUBKEY_ENV), "--pubkey", "--pubkey-file").map_err(map_update_err)
}

fn read_regular_bounded(path: &Path, max_bytes: u64, flag: &str) -> PameshResult<Vec<u8>> {
    pa_fs_sec::read_regular_bytes_bounded(path, max_bytes).map_err(|e| match e {
        pa_fs_sec::FsSecError::TooLarge { .. } => PameshError::InvalidArg(format!("{flag} 超过 {max_bytes} 字节上限：{}", path.display())),
        other => PameshError::from(other),
    })
}

fn write_public_file_atomic(path: &Path, data: &[u8]) -> PameshResult<()> {
    pa_fs_sec::atomic_write_with_mode(path, data, 0o644).map_err(PameshError::from)
}

fn resolve_target_exe_for_mutation(component: &str, explicit_exe: Option<PathBuf>) -> PameshResult<PathBuf> {
    match explicit_exe {
        Some(p) if !p.as_os_str().is_empty() => Ok(p),
        Some(_) => Err(PameshError::InvalidArg("--exe 不能为空".into())),
        None if component == DEFAULT_COMPONENT => Ok(std::env::current_exe()?),
        None => Err(PameshError::InvalidArg(format!("对非自身组件 `{component}` 执行升级或回滚时必须显式提供 --exe"))),
    }
}

fn is_self_executable(component: &str, exe: &Path) -> bool {
    component == DEFAULT_COMPONENT && std::env::current_exe().ok().as_deref() == Some(exe)
}

async fn resolve_target_version(
    component: &str,
    exe: Option<&Path>,
    explicit_current: Option<&str>,
    no_smoke: bool,
    state_dir: &Path,
) -> PameshResult<String> {
    if let Some(raw) = explicit_current {
        let trimmed = raw.trim();
        let clean = trimmed.strip_prefix('v').unwrap_or(trimmed);
        let parsed = SemVer::parse(clean).map_err(map_update_err)?;
        return Ok(parsed.to_string());
    }
    let Some(target_exe) = exe else {
        return if component == DEFAULT_COMPONENT && !no_smoke {
            Ok(self_build_semver())
        } else {
            fallback_version_from_state(state_dir).map_err(map_update_err)
        };
    };
    if !no_smoke && is_self_executable(component, target_exe) {
        return Ok(self_build_semver());
    }
    if no_smoke {
        return fallback_version_from_state(state_dir).map_err(map_update_err);
    }
    probe_binary_version(target_exe, &["--version"], Some(state_dir)).await.map_err(map_update_err)
}

async fn detect_pre_rollback_version(component: &str, exe: &Path, no_smoke: bool) -> Option<SemVer> {
    if !no_smoke {
        if let Ok(v) = probe_binary_version(exe, &["--version"], None).await
            && let Ok(parsed) = SemVer::parse(&v)
        {
            return Some(parsed);
        }
        if is_self_executable(component, exe) {
            return SemVer::parse(&self_build_semver()).ok();
        }
    }
    None
}

fn self_build_semver() -> String {
    let raw = build_version!();
    raw.strip_prefix('v').unwrap_or(raw).to_owned()
}

fn default_sig_path(manifest: &Path) -> PathBuf {
    let mut os = manifest.as_os_str().to_os_string();
    os.push(".sig");
    PathBuf::from(os)
}

fn resolve_state_dir(common: &CommonOpts, explicit: Option<PathBuf>, component: &str) -> PameshResult<PathBuf> {
    if let Some(s) = explicit {
        if s.as_os_str().is_empty() {
            return Err(PameshError::InvalidArg("--state-dir 不能为空".into()));
        }
        let looks_like_identity_dir = !s.join(UPGRADE_STATE_FILE).is_file()
            && (s.join("upgrade").join(UPGRADE_STATE_FILE).is_file()
                || s.join("identity.json").is_file()
                || s.join("state.json").is_file());
        if looks_like_identity_dir {
            return derive_upgrade_state_dir(Some(&s), None, component).map_err(map_update_err);
        }
        return Ok(s);
    }
    if let Some(ref base) = common.dir {
        if component == DEFAULT_COMPONENT {
            return Ok(upgrade_dir(base));
        }
        return derive_upgrade_state_dir(None, Some(base), component).map_err(map_update_err);
    }
    let base_root = if let Some(cfg) = common.load_optional_config()? { cfg.resolved_state_dir()? } else { default_state_dir()? };
    if component == DEFAULT_COMPONENT {
        Ok(upgrade_dir(&base_root))
    } else {
        derive_upgrade_state_dir(None, Some(&base_root), component).map_err(map_update_err)
    }
}

fn map_update_err(err: UpdateError) -> PameshError {
    match err {
        UpdateError::InvalidConfig(m) | UpdateError::InvalidKey(m) | UpdateError::InvalidVersion(m) | UpdateError::InvalidUrl(m) => {
            PameshError::InvalidArg(m)
        }
        UpdateError::FsSec(e) => PameshError::from(e),
        UpdateError::Io { source, .. } => PameshError::from(source),
        other => PameshError::Upgrade(other.to_string()),
    }
}

#[cfg(test)]
#[path = "cmd_upgrade_tests.rs"]
mod tests;

//! 自升级 CLI / 守护进程共享配置校验与版本探测辅助模块。
//!
//! 把各个组件（`pa-hub`、守护进程、命令行）都要做的自升级参数校验、
//! 公钥加载、产物键名解析、状态目录推导与跨组件二进制版本探测收口为单一权威实现（SSOT）。

use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::process::Command;

use crate::installer::{DEFAULT_SMOKE_TIMEOUT, spawn_fresh_executable};
use crate::sign::TrustedReleaseKeys;
use crate::state::{UpgradeState, extract_semver_from_version_output, zero_semver};
use crate::{UpdateError, current_target_triple};

/// 官方发布矩阵支持的 4 个目标平台三元组。
pub const OFFICIAL_TRIPLES: [&str; 4] =
    ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu", "aarch64-apple-darwin", "x86_64-apple-darwin"];

/// 默认发布渠道名。
pub const DEFAULT_CHANNEL: &str = "stable";

/// 默认后台检查间隔字符串。
pub const DEFAULT_CHECK_INTERVAL_STR: &str = "6h";

/// 生产模式最小后台检查间隔（秒）。
pub const MIN_PROD_INTERVAL_SECS: u64 = 60;

/// 测试模式（显式允许回环明文 HTTP）最小后台检查间隔（毫秒）。
pub const MIN_TEST_INTERVAL_MS: u64 = 10;

/// 受信任发布公钥文件读取大小上限（8 KiB）。
pub const MAX_PUBKEY_FILE_BYTES: u64 = 8 * 1024;

/// [`TrustedReleaseKeys`] 的便捷别名（支持通过 `TrustedKeys::from_pubkey_file` 直接加载公钥文件）。
pub type TrustedKeys = TrustedReleaseKeys;

/// 校验组件名（1–32 位小写字母、数字、`_` 或 `-`）。
pub fn validate_component(component: &str) -> Result<String, UpdateError> {
    let trimmed = component.trim();
    if trimmed.is_empty() || trimmed.len() > 32 || !trimmed.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-')) {
        return Err(UpdateError::InvalidConfig(format!("非法组件名：{trimmed:?}（仅允许 1–32 位小写字母、数字或 _-）")));
    }
    Ok(trimmed.to_owned())
}

/// 解析 `<component>-<triple>` 规范产物键（绝不静默回退裸 `<triple>`）。
///
/// - `explicit == None`：使用当前编译目标平台构造 `{component}-{triple}`；
/// - `explicit == Some(t)` 且 `t` 在 [`OFFICIAL_TRIPLES`] 内：自动补全为 `{component}-{t}`；
/// - `explicit == Some(t)` 为其他非空合法键名：校验字符集后原样返回。
pub fn resolve_artifact_key(component: &str, explicit: Option<&str>) -> Result<String, UpdateError> {
    let comp = validate_component(component)?;
    let key = match explicit.map(str::trim) {
        Some("") => return Err(UpdateError::InvalidConfig("--target 不能为空字符串".into())),
        Some(t) if OFFICIAL_TRIPLES.contains(&t) => format!("{comp}-{t}"),
        Some(t) => t.to_owned(),
        None => {
            let triple = current_target_triple()?;
            format!("{comp}-{triple}")
        }
    };
    if key.is_empty() || key.len() > 64 || !key.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-')) {
        return Err(UpdateError::InvalidConfig(format!("目标产物键名非法：{key:?}")));
    }
    Ok(key)
}

/// 校验并归一化发布渠道名（1–32 位小写字母、数字或 `._-`）。
pub fn validate_channel(raw: &str) -> Result<String, UpdateError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 32 || !trimmed.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-')) {
        return Err(UpdateError::InvalidConfig(format!("channel 非法（{trimmed:?}）：仅允许 1–32 位小写字母、数字或 ._-")));
    }
    Ok(trimmed.to_owned())
}

/// 解析并加载受信任发布公钥集合（支持内联 hex、公钥文件及可选环境变量回退，拒绝互斥参数同传）。
pub fn resolve_trusted_keys(
    inline_hex: Option<&str>,
    file_path: Option<&Path>,
    fallback_env: Option<&str>,
    inline_flag: &str,
    file_flag: &str,
) -> Result<TrustedKeys, UpdateError> {
    let inline_clean = inline_hex.map(str::trim).filter(|s| !s.is_empty());
    let file_clean = file_path.filter(|p| !p.as_os_str().is_empty());
    match (inline_clean, file_clean) {
        (Some(_), Some(_)) => Err(UpdateError::InvalidConfig(format!("{inline_flag} 与 {file_flag} 互斥，只能二选一"))),
        (Some(spec), None) => TrustedKeys::parse_hex_list(spec),
        (None, Some(path)) => TrustedKeys::from_pubkey_file(path),
        (None, None) => {
            if let Some(env_name) = fallback_env {
                let env_val = std::env::var(env_name).ok();
                if let Some(spec) = env_val.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    return TrustedKeys::parse_hex_list(spec);
                }
                return Err(UpdateError::InvalidConfig(format!(
                    "缺少受信任发布公钥（请提供 {inline_flag}、{file_flag} 或环境变量 {env_name}）"
                )));
            }
            Err(UpdateError::InvalidConfig(format!("必须提供 {inline_flag} 或 {file_flag}")))
        }
    }
}

/// 解析后台升级轮询间隔字符串并校验最小下界：
/// - 支持 `ns`/`us`/`µs`/`ms`/`s`/`m`/`h`/`d`/`w` 及其全称与复合段（如 `"6h"`、`"1h30m"`、`"1h 30m"`、`"250ms"`）；
/// - 生产模式（`allow_insecure_loopback_http == false`）下界为 [`MIN_PROD_INTERVAL_SECS`] 秒；
/// - 测试模式（`allow_insecure_loopback_http == true`）下界为 [`MIN_TEST_INTERVAL_MS`] 毫秒。
pub fn parse_check_interval(raw: &str, allow_insecure_loopback_http: bool) -> Result<Duration, UpdateError> {
    let d = parse_duration_str(raw)?;
    let min = if allow_insecure_loopback_http {
        Duration::from_millis(MIN_TEST_INTERVAL_MS)
    } else {
        Duration::from_secs(MIN_PROD_INTERVAL_SECS)
    };
    if d < min {
        return Err(UpdateError::InvalidConfig(format!("检查间隔不能小于 {min:?}（当前 {d:?}）")));
    }
    Ok(d)
}

/// 统一推导组件的自升级状态目录，消除守护进程与 CLI 子命令之间的状态目录分裂：
/// - 若传入 `node_state_dir = Some(d)`：当 `d` 末段已是 `"upgrade"` 时原样返回，否则返回 `<d>/upgrade`；
/// - 否则若传入 `default_base = Some(base)`：返回 `<base>/upgrade/<component>`；
/// - 否则基于 `$HOME` 返回 `~/.config/pamesh/upgrade/<component>`。
pub fn derive_upgrade_state_dir(
    node_state_dir: Option<&Path>,
    default_base: Option<&Path>,
    component: &str,
) -> Result<PathBuf, UpdateError> {
    let comp = validate_component(component)?;
    if let Some(dir) = node_state_dir {
        if dir.as_os_str().is_empty() {
            return Err(UpdateError::InvalidConfig("state_dir 不能为空".into()));
        }
        if dir.file_name() == Some(OsStr::new("upgrade")) {
            return Ok(dir.to_path_buf());
        }
        return Ok(dir.join("upgrade"));
    }
    if let Some(base) = default_base {
        if base.as_os_str().is_empty() {
            return Err(UpdateError::InvalidConfig("default_base 不能为空".into()));
        }
        return Ok(base.join("upgrade").join(comp));
    }
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .ok_or_else(|| UpdateError::InvalidConfig("未设置 HOME 环境变量，请显式指定状态目录".into()))?;
    Ok(PathBuf::from(home).join(".config").join("pamesh").join("upgrade").join(comp))
}

/// 从已持久化状态目录读取 `active_version`；若目录或状态文件尚不存在则返回 `"0.0.0"`。
///
/// 适用于 `--no-smoke` 跨平台安装或目标二进制尚未落盘的首次安装场景；若状态目录或状态文件存在
/// 符号链接、权限过宽或 JSON 损坏，按 fail-closed 原则直接报错。
pub fn fallback_version_from_state(state_dir: &Path) -> Result<String, UpdateError> {
    match fs::symlink_metadata(state_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok("0.0.0".to_owned()),
        Err(e) => return Err(crate::io_err(format!("检查状态目录 {}", state_dir.display()), e)),
        Ok(_) => {}
    }
    let zero = zero_semver();
    let state = UpgradeState::load_or_init(state_dir, &zero)?;
    Ok(state.active_version)
}

/// 探测目标可执行文件的实际 SemVer 版本号（绝不静默回退到其他组件的 `build_version!()`）。
///
/// - 若 `exe` 不存在：仅当 `allow_missing_fallback_state = Some(state_dir)` 时从持久化状态回退读取
///   `active_version`（无记录时为 `"0.0.0"`）；若为 `None` 则 fail-closed 返回错误；
/// - 若 `exe` 存在：先校验非符号链接常规文件，再在空环境（`env_clear()`）下执行 `probe_args`
///   （为空时默认 `["--version"]`），剥离前导 `'v'` 提取合法 SemVer；任何执行或解析失败均返回错误。
pub async fn probe_binary_version(
    exe: &Path,
    probe_args: &[&str],
    allow_missing_fallback_state: Option<&Path>,
) -> Result<String, UpdateError> {
    match pa_fs_sec::check_regular_no_symlink(exe) {
        Ok(()) => {}
        Err(e) if e.is_not_found() => {
            if let Some(state_dir) = allow_missing_fallback_state {
                return fallback_version_from_state(state_dir);
            }
            return Err(UpdateError::SmokeCheckFailed(format!("目标二进制不存在，无法探测版本：{}", exe.display())));
        }
        Err(e) => return Err(UpdateError::FsSec(e)),
    }

    let args = if probe_args.is_empty() { &["--version"][..] } else { probe_args };
    let mut cmd = Command::new(exe);
    cmd.args(args).env_clear().stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);

    let child = spawn_fresh_executable(&mut cmd)
        .await
        .map_err(|e| UpdateError::SmokeCheckFailed(format!("无法启动目标二进制 {}：{e}", exe.display())))?;
    let output = tokio::time::timeout(DEFAULT_SMOKE_TIMEOUT, child.wait_with_output())
        .await
        .map_err(|_| UpdateError::SmokeCheckFailed(format!("版本探测超时（>{}ms）：{}", DEFAULT_SMOKE_TIMEOUT.as_millis(), exe.display())))?
        .map_err(|e| UpdateError::SmokeCheckFailed(format!("等待目标二进制退出失败：{e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(UpdateError::SmokeCheckFailed(format!("目标二进制版本探测退出异常（{:?}）：{}", output.status.code(), stderr.trim())));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    extract_semver_from_version_output(&stdout)
        .ok_or_else(|| UpdateError::SmokeCheckFailed(format!("无法从 {} 的版本输出提取合法 SemVer：{:?}", exe.display(), stdout.trim())))
}

fn parse_duration_str(raw: &str) -> Result<Duration, UpdateError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(UpdateError::InvalidConfig("检查间隔不能为空".into()));
    }
    let mut rest = s;
    let mut total = Duration::ZERO;
    while !rest.is_empty() {
        let num_end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
        if num_end == 0 {
            return Err(UpdateError::InvalidConfig(format!("检查间隔格式非法（{s:?}）：缺少数字")));
        }
        let value: u64 = rest[..num_end].parse().map_err(|_| UpdateError::InvalidConfig(format!("检查间隔数值溢出（{s:?}）")))?;
        rest = rest[num_end..].trim_start();
        let unit_end = rest.find(|c: char| c.is_ascii_digit() || c.is_ascii_whitespace()).unwrap_or(rest.len());
        if unit_end == 0 {
            return Err(UpdateError::InvalidConfig(format!("检查间隔格式非法（{s:?}）：缺少时间单位")));
        }
        let unit = &rest[..unit_end];
        rest = rest[unit_end..].trim_start();
        let part = duration_part(value, unit, s)?;
        total = total.checked_add(part).ok_or_else(|| UpdateError::InvalidConfig(format!("检查间隔溢出（{s:?}）")))?;
    }
    Ok(total)
}

fn duration_part(value: u64, unit: &str, full: &str) -> Result<Duration, UpdateError> {
    match unit {
        "ns" | "nsec" | "nsecs" | "nanosecond" | "nanoseconds" => Ok(Duration::from_nanos(value)),
        "us" | "usec" | "usecs" | "microsecond" | "microseconds" | "µs" | "μs" => Ok(Duration::from_micros(value)),
        "ms" | "msec" | "msecs" | "millisecond" | "milliseconds" => Ok(Duration::from_millis(value)),
        "s" | "sec" | "secs" | "second" | "seconds" => Ok(Duration::from_secs(value)),
        "m" | "min" | "mins" | "minute" | "minutes" => {
            value.checked_mul(60).map(Duration::from_secs).ok_or_else(|| UpdateError::InvalidConfig(format!("检查间隔溢出（{full:?}）")))
        }
        "h" | "hr" | "hrs" | "hour" | "hours" => {
            value.checked_mul(3600).map(Duration::from_secs).ok_or_else(|| UpdateError::InvalidConfig(format!("检查间隔溢出（{full:?}）")))
        }
        "d" | "day" | "days" => value
            .checked_mul(86_400)
            .map(Duration::from_secs)
            .ok_or_else(|| UpdateError::InvalidConfig(format!("检查间隔溢出（{full:?}）"))),
        "w" | "week" | "weeks" => value
            .checked_mul(7 * 86_400)
            .map(Duration::from_secs)
            .ok_or_else(|| UpdateError::InvalidConfig(format!("检查间隔溢出（{full:?}）"))),
        _ => Err(UpdateError::InvalidConfig(format!("检查间隔包含不支持的时间单位 {unit:?}（{full:?}）"))),
    }
}

//! 自升级防降级状态持久化模块（`upgrade-state.json`）。
//!
//! 安全不变量：
//! - 状态目录通过 [`pa_fs_sec::ensure_dir_0700`] 强校并收紧为 `0700`；
//! - 状态文件通过 [`pa_fs_sec::read_secret_bytes_0600`] 与 [`pa_fs_sec::atomic_write_0600`] 读写，
//!   免疫符号链接、FIFO 阻塞、权限过宽与部分落盘损坏；
//! - `highest_seen_version` 单调不减，任何满足 `manifest_ver <= current_ver` 或 `manifest_ver < highest_seen_ver`
//!   的升级候选均被 [`UpgradeState::check_anti_rollback`] 拒绝。

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::UpdateError;
use crate::semver::SemVer;

/// 升级状态持久化文件名。
pub const UPGRADE_STATE_FILE: &str = "upgrade-state.json";

const MAX_STATE_FILE_BYTES: u64 = 64 * 1024;

/// 持久化于 `upgrade-state.json` 的防降级与轮询状态。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeState {
    /// 历史见过的最高已验签版本号（单调不减）。
    pub highest_seen_version: String,
    /// 当前运行或最近一次成功替换激活的版本号。
    pub active_version: String,
    /// 最近一次升级前的旧版本号（供状态展示与回滚参考）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_version: Option<String>,
    /// 最近一次回滚放弃的版本号；存在时后台 `auto_apply` 检查将跳过该版本，防止“回滚 ↔ 自动升级”死循环。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rolled_back_from: Option<String>,
    /// 最近一次升级检查或操作的 Unix 秒时间戳。
    #[serde(default)]
    pub last_check_unix: u64,
    /// 连续检查/下载/安装失败次数（供指数退避）。
    #[serde(default)]
    pub consecutive_failures: u32,
}

impl UpgradeState {
    /// 基于当前运行版本号构造初始状态。
    pub fn new_initial(current_version: &SemVer) -> Self {
        let v = current_version.to_string();
        Self {
            highest_seen_version: v.clone(),
            active_version: v,
            previous_version: None,
            rolled_back_from: None,
            last_check_unix: 0,
            consecutive_failures: 0,
        }
    }

    /// 从受保护的 `0700` 状态目录读取 `upgrade-state.json`；文件不存在时返回初始状态。
    ///
    /// 若磁盘记录损坏、权限过宽或为符号链接，按 fail-closed 原则返回错误；
    /// 若当前运行版本高于磁盘 `highest_seen_version`，会在内存中抬升 `highest_seen_version` 下界。
    pub fn load_or_init(state_dir: &Path, current_version: &SemVer) -> Result<Self, UpdateError> {
        let safe_dir = pa_fs_sec::ensure_dir_0700(state_dir)?;
        let path = safe_dir.join(UPGRADE_STATE_FILE);
        match pa_fs_sec::read_secret_bytes_0600(&path, MAX_STATE_FILE_BYTES) {
            Ok(raw) => {
                let mut state: Self = serde_json::from_slice(&raw[..])
                    .map_err(|e| UpdateError::InvalidManifest(format!("解析 upgrade-state.json 失败：{e}")))?;
                state.validate()?;
                let stored_highest = SemVer::parse(&state.highest_seen_version)?;
                if current_version > &stored_highest {
                    state.highest_seen_version = current_version.to_string();
                }
                Ok(state)
            }
            Err(e) if e.is_not_found() => Ok(Self::new_initial(current_version)),
            Err(e) => Err(UpdateError::FsSec(e)),
        }
    }

    /// 校验全部字段版本号合法后，通过 `pa-fs-sec` 原子写入 `0600` 文件 `upgrade-state.json`。
    pub fn save(&self, state_dir: &Path) -> Result<(), UpdateError> {
        self.validate()?;
        let safe_dir = pa_fs_sec::ensure_dir_0700(state_dir)?;
        let path = safe_dir.join(UPGRADE_STATE_FILE);
        let bytes =
            serde_json::to_vec_pretty(self).map_err(|e| UpdateError::InvalidManifest(format!("序列化 upgrade-state.json 失败：{e}")))?;
        pa_fs_sec::atomic_write_0600(&path, &bytes)?;
        Ok(())
    }

    /// 校验状态内的全部版本号均为合法 SemVer。
    pub fn validate(&self) -> Result<(), UpdateError> {
        let _ = SemVer::parse(&self.highest_seen_version)?;
        let _ = SemVer::parse(&self.active_version)?;
        if let Some(prev) = &self.previous_version {
            let _ = SemVer::parse(prev)?;
        }
        if let Some(rb) = &self.rolled_back_from {
            let _ = SemVer::parse(rb)?;
        }
        Ok(())
    }

    /// 解析并返回 `highest_seen_version`。
    pub fn highest_seen(&self) -> Result<SemVer, UpdateError> {
        SemVer::parse(&self.highest_seen_version)
    }

    /// 判断候选版本是否与最近一次回滚放弃的版本一致。
    pub fn is_rolled_back_version(&self, candidate: &SemVer) -> bool {
        self.rolled_back_from.as_deref().and_then(|s| SemVer::parse(s).ok()).is_some_and(|rb| &rb == candidate)
    }

    /// 显式清除 `rolled_back_from` 标记（供运维人工确认后重新放行原回滚版本）。
    pub fn clear_rolled_back_from(&mut self) {
        self.rolled_back_from = None;
    }

    /// 防降级与防回放强检：拒绝任何 `manifest_ver <= current_ver` 或 `manifest_ver < highest_seen_ver` 的升级候选。
    pub fn check_anti_rollback(&self, current_ver: &SemVer, manifest_ver: &SemVer) -> Result<(), UpdateError> {
        let highest = self.highest_seen()?;
        if manifest_ver <= current_ver || manifest_ver < &highest {
            return Err(UpdateError::RollbackRejected {
                current: current_ver.to_string(),
                highest_seen: highest.to_string(),
                candidate: manifest_ver.to_string(),
            });
        }
        Ok(())
    }

    /// 记录一次成功验签的检查结果：单调抬升 `highest_seen_version`，重置 `consecutive_failures`。
    pub fn record_check_success(&mut self, seen_ver: &SemVer, now_unix: u64) -> Result<(), UpdateError> {
        let highest = self.highest_seen()?;
        if seen_ver > &highest {
            self.highest_seen_version = seen_ver.to_string();
        }
        self.last_check_unix = now_unix;
        self.consecutive_failures = 0;
        Ok(())
    }

    /// 记录一次成功的二进制替换：更新 `previous_version`、`active_version`，保持 `highest_seen_version` 单调不减，
    /// 且仅当新版本严格高于 `rolled_back_from` 时清除回滚标记。
    pub fn record_applied(&mut self, previous_ver: &SemVer, new_ver: &SemVer, now_unix: u64) -> Result<(), UpdateError> {
        let highest = self.highest_seen()?;
        if new_ver > &highest {
            self.highest_seen_version = new_ver.to_string();
        }
        if self.rolled_back_from.as_deref().and_then(|s| SemVer::parse(s).ok()).is_some_and(|rb_ver| new_ver > &rb_ver) {
            self.rolled_back_from = None;
        }
        self.previous_version = Some(previous_ver.to_string());
        self.active_version = new_ver.to_string();
        self.last_check_unix = now_unix;
        self.consecutive_failures = 0;
        Ok(())
    }

    /// 记录一次回滚操作（向后兼容入口）：自动将回滚前的 `active_version` 记入 `rolled_back_from`，
    /// 并保持 `highest_seen_version` 绝不回退。
    pub fn record_rollback(&mut self, rolled_back_to: Option<&SemVer>, now_unix: u64) {
        self.record_rollback_with_from(rolled_back_to, None, now_unix);
    }

    /// 记录一次带显式来源版本的回滚操作：设置 `rolled_back_from`（若未传则从回滚前 `active_version` 推导），
    /// 更新 `active_version` 为恢复后的版本，并保持 `highest_seen_version` 绝不回退。
    pub fn record_rollback_with_from(&mut self, rolled_back_to: Option<&SemVer>, rolled_back_from: Option<&SemVer>, now_unix: u64) {
        let zero = zero_semver();
        let inferred_from = match rolled_back_from {
            Some(v) => Some(v.clone()),
            None => SemVer::parse(&self.active_version).ok().filter(|active| match rolled_back_to {
                Some(target) => active != target,
                None => *active != zero,
            }),
        };
        if let Some(from) = inferred_from {
            if let Ok(highest) = self.highest_seen()
                && from > highest
            {
                self.highest_seen_version = from.to_string();
            }
            if rolled_back_to != Some(&from) && from != zero {
                self.rolled_back_from = Some(from.to_string());
            }
        }
        if let Some(v) = rolled_back_to {
            self.active_version = v.to_string();
        }
        self.last_check_unix = now_unix;
        self.consecutive_failures = 0;
    }

    /// 记录一次失败尝试并递增连续失败计数。
    pub fn record_failure(&mut self, now_unix: u64) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.last_check_unix = now_unix;
    }
}

/// 从二进制 `--version` 标准输出中提取首个合法 SemVer（自动剥离外围标点与前导 `'v'`）。
pub fn extract_semver_from_version_output(output: &str) -> Option<String> {
    for tok in output.split_whitespace() {
        let cleaned = tok.trim_matches(|c| matches!(c, '(' | ')' | '[' | ']' | ',' | ';' | '"' | '\''));
        let candidate = cleaned.strip_prefix('v').unwrap_or(cleaned);
        if SemVer::parse(candidate).is_ok() {
            return Some(candidate.to_owned());
        }
    }
    None
}

/// 统一持久化一次原子回滚的结果至 `upgrade-state.json` 并返回最新状态：
/// - 优先从 `smoke_output` 提取恢复后的版本，缺失或不可解析时回退至既有状态的 `previous_version`；
/// - 将 `rolled_back_from_version` 与既有 `state.active_version` 中的较高者记为 `rolled_back_from`（若与恢复版本不同）；
/// - 绝不降低 `highest_seen_version`。
pub fn record_rollback_outcome(
    state_dir: &Path,
    smoke_output: Option<&str>,
    rolled_back_from_version: Option<&SemVer>,
) -> Result<UpgradeState, UpdateError> {
    let restored_from_smoke = smoke_output.and_then(extract_semver_from_version_output).and_then(|s| SemVer::parse(&s).ok());
    let init_ver = rolled_back_from_version.cloned().or_else(|| restored_from_smoke.clone()).unwrap_or_else(zero_semver);
    let mut state = UpgradeState::load_or_init(state_dir, &init_ver)?;

    let restored_ver = restored_from_smoke.or_else(|| state.previous_version.as_deref().and_then(|s| SemVer::parse(s).ok()));
    let active_before = SemVer::parse(&state.active_version).ok();
    let candidate_from = match (rolled_back_from_version, active_before.as_ref()) {
        (Some(a), Some(b)) => Some(if a >= b { a.clone() } else { b.clone() }),
        (Some(a), None) => Some(a.clone()),
        (None, Some(b)) => Some(b.clone()),
        (None, None) => None,
    };
    let zero = zero_semver();
    let effective_from = candidate_from.filter(|from| match restored_ver.as_ref() {
        Some(restored) => from != restored,
        None => *from != zero,
    });

    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    state.record_rollback_with_from(restored_ver.as_ref(), effective_from.as_ref(), now);
    state.save(state_dir)?;
    Ok(state)
}

pub(crate) fn zero_semver() -> SemVer {
    SemVer { major: 0, minor: 0, patch: 0, prerelease: Vec::new(), build: None }
}

//! 标准目录布局、路径展开与防重叠检查。
//!
//! 同机既跑节点守护进程又用 CLI 管理名册时，两者分目录存放成员身份：
//! `<state_dir>/device` 归命令行，`state_dir/node` 归守护进程，避免独占目录锁冲突；
//! Hub 角色的数据目录 `<state_dir>/hub` 与成员身份目录严格隔离。

use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::error::PameshError;

/// Hub 角色回环监听默认端口（避开旧部署常用端口，防止过渡期同机端口冲突）。
pub const DEFAULT_HUB_LISTEN: &str = "127.0.0.1:18800";

/// 成员管理身份子目录（CLI 使用 `Kind::Device`）。
pub const SUBDIR_DEVICE: &str = "device";
/// 守护进程节点身份子目录（daemon 使用 `Kind::Node`）。
pub const SUBDIR_NODE: &str = "node";
/// Hub 角色数据目录（SQLite、事件日志与 ACME 缓存）。
pub const SUBDIR_HUB: &str = "hub";
/// 自签/静态 TLS 证书与私钥默认存放子目录。
pub const SUBDIR_TLS: &str = "tls";
/// 运行时升级防降级状态子目录。
pub const SUBDIR_UPGRADE: &str = "upgrade";

/// 展开路径开头的 `~` 或 `~/` 为 `$HOME`。
pub fn expand_tilde(raw: &str) -> Result<PathBuf, PameshError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(PameshError::Config("路径不能为空".into()));
    }
    if trimmed == "~" {
        return home_dir();
    }
    if let Some(rest) = trimmed.strip_prefix("~/") {
        return Ok(home_dir()?.join(rest));
    }
    Ok(PathBuf::from(trimmed))
}

fn home_dir() -> Result<PathBuf, PameshError> {
    let home = env::var_os("HOME").filter(|v| !v.is_empty()).ok_or_else(|| PameshError::Config("未设置 HOME 环境变量".into()))?;
    Ok(PathBuf::from(home))
}

/// 默认 TOML 配置文件路径：`$XDG_CONFIG_HOME/pamesh/config.toml` 或 `~/.config/pamesh/config.toml`。
pub fn default_config_path() -> Result<PathBuf, PameshError> {
    if let Some(xdg) = env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(xdg).join("pamesh").join("config.toml"));
    }
    Ok(home_dir()?.join(".config").join("pamesh").join("config.toml"))
}

/// 默认状态根目录：`$XDG_DATA_HOME/pamesh`，macOS 回落 `~/Library/Application Support/pamesh`，Linux 回落 `~/.local/share/pamesh`。
pub fn default_state_dir() -> Result<PathBuf, PameshError> {
    if let Some(xdg) = env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(xdg).join("pamesh"));
    }
    if cfg!(target_os = "macos") {
        return Ok(home_dir()?.join("Library").join("Application Support").join("pamesh"));
    }
    Ok(home_dir()?.join(".local").join("share").join("pamesh"))
}

/// 默认本机 API Unix 域套接字路径：优先 `$XDG_RUNTIME_DIR/pamesh/api.sock`，否则 `<state_dir>/api.sock`。
pub fn default_api_socket_path(state_dir: &Path) -> PathBuf {
    if let Some(rt) = env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(rt).join("pamesh").join("api.sock");
    }
    state_dir.join("api.sock")
}

/// 成员 CLI 身份目录（`<state_dir>/device`）。
pub fn device_dir(state_dir: &Path) -> PathBuf {
    state_dir.join(SUBDIR_DEVICE)
}

/// 守护进程节点身份目录（`<state_dir>/node`）。
pub fn node_dir(state_dir: &Path) -> PathBuf {
    state_dir.join(SUBDIR_NODE)
}

/// Hub 角色数据目录（`<state_dir>/hub`）。
pub fn hub_dir(state_dir: &Path) -> PathBuf {
    state_dir.join(SUBDIR_HUB)
}

/// TLS 证书默认存放目录（`<state_dir>/tls`）。
pub fn tls_dir(state_dir: &Path) -> PathBuf {
    state_dir.join(SUBDIR_TLS)
}

/// 升级防降级状态目录（`<state_dir>/upgrade`）。
pub fn upgrade_dir(state_dir: &Path) -> PathBuf {
    state_dir.join(SUBDIR_UPGRADE)
}

/// 词法归一化路径（去掉冗余 `.` 与可消去的 `..`），用于尚未落盘的路径比较。
pub fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !matches!(out.components().next_back(), None | Some(Component::RootDir | Component::Prefix(_))) {
                    if matches!(out.components().next_back(), Some(Component::ParentDir)) {
                        out.push("..");
                    } else {
                        out.pop();
                    }
                }
            }
            c => out.push(c.as_os_str()),
        }
    }
    out
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    let abs =
        if path.is_absolute() { path.to_path_buf() } else { env::current_dir().map_or_else(|_| path.to_path_buf(), |cwd| cwd.join(path)) };
    let mut cur = abs.as_path();
    let mut tail: Vec<&std::ffi::OsStr> = Vec::new();
    while !cur.exists() {
        let Some(name) = cur.file_name() else {
            return normalize_lexical(&abs);
        };
        tail.push(name);
        let Some(parent) = cur.parent() else {
            return normalize_lexical(&abs);
        };
        cur = parent;
    }
    let mut resolved = fs::canonicalize(cur).unwrap_or_else(|_| normalize_lexical(cur));
    for name in tail.into_iter().rev() {
        resolved.push(name);
    }
    normalize_lexical(&resolved)
}

/// 判断两个目录是否存在包含或相等的重叠关系（防止 Hub 数据目录与成员身份目录共用）。
pub fn paths_overlap(a: &Path, b: &Path) -> bool {
    let na = canonicalize_best_effort(a);
    let nb = canonicalize_best_effort(b);
    na.starts_with(&nb) || nb.starts_with(&na)
}

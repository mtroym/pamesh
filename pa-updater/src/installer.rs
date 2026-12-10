//! macOS AMFI 安全与 Linux `ETXTBSY` 安全的原子二进制安装与回滚模块。
//!
//! 安全与平台不变量：
//! - 严禁就地覆盖正在运行的可执行文件 inode；
//! - 安装流程始终在目标文件同目录新建 staging 文件（`.<name>.staging.<pid>.<rand>`，`0755` + `fsync` + 关闭写句柄），
//!   执行 `--version` 空环境自检（`env_clear()`，默认 5 秒超时），随后将旧二进制原子备份为 `<exe>.prev`
//!   （经 `<name>.prev.tmp.<pid>.<rand>` 中转、`0755` + `fsync` + `rename`），最后 `rename(staged, <exe>)` + 父目录 `fsync`；
//! - 回滚流程（[`rollback_executable`]）验证 `<exe>.prev` 为非符号链接常规文件后，同样复制到全新 staging inode
//!   （`0755` + `fsync`），按需执行 `--version` 自检，再原子 `rename` 覆盖目标路径并 `fsync` 父目录。
//! - 执行刚写出的 staging 二进制（`--version` 自检、版本探测）遇到 Linux `ETXTBSY` 时，在
//!   [`EXEC_BUSY_RETRY_BUDGET`] 内有界退避重试（论证见 `spawn_fresh_executable` 的文档注释），超时仍忙才判自检失败。

use std::fs::{self, OpenOptions, Permissions};
use std::io;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::process::{Child, Command};

use crate::{UpdateError, io_err};

/// 默认新二进制 `--version` 自检超时。
pub const DEFAULT_SMOKE_TIMEOUT: Duration = Duration::from_secs(5);

/// 执行刚写出的可执行文件撞上 `ETXTBSY` 时，退避重试的总时长上限（不计入自检超时）。
pub const EXEC_BUSY_RETRY_BUDGET: Duration = Duration::from_secs(2);
/// `ETXTBSY` 退避的首次间隔，之后每次翻倍、封顶 [`EXEC_BUSY_MAX_DELAY`]。
const EXEC_BUSY_FIRST_DELAY: Duration = Duration::from_millis(5);
const EXEC_BUSY_MAX_DELAY: Duration = Duration::from_millis(200);

/// 启动本进程刚写出的可执行文件；`spawn` 报 `ETXTBSY`（`Text file busy`）时在 [`EXEC_BUSY_RETRY_BUDGET`] 内有界退避重试。
///
/// 为什么会撞上：Linux 上 `execve` 发现目标 inode 还有任何进程持有写句柄就返回 `ETXTBSY`。本进程写 staging 文件时，
/// 别的线程（同进程里拉起 sidecar、CLI 等的任务）恰好 fork 出子进程，子进程会继承这个写句柄的副本；写句柄虽带
/// `O_CLOEXEC`（std 打开文件默认带），也要等子进程 exec 或退出才关。本进程自己的句柄在复制函数返回前就关了，
/// 可子进程停在 fork 和 exec 之间的这一小段，正好撞上我们的自检，就会失败。`O_CLOEXEC` 挡不住这段窗口，
/// 进程内又无法让所有 fork 都避开写文件的窗口（别的 crate、别的任务都会起子进程）。
///
/// 为什么有界重试就够：
/// - 写句柄只可能在写文件那段时间里被 fork 继承；本进程的句柄关掉以后，之后的 fork 不会再拿到它，持有者只减不增；
/// - 每个继承者都是正常 fork 出来、马上 exec（或 exec 失败就退出）的子进程，exec 时 `O_CLOEXEC` 句柄随之关闭，
///   所以占用是暂时的，正常在微秒到毫秒级结束；机器负载重时子进程被调度得慢，才需要退避多等一会儿；
/// - 一旦有一次 exec 成功，说明那一刻已没有写者，以后也不会再有，后续对同一文件的执行（`rename` 到目标路径后的拉起）
///   不会再撞上；
/// - 超过预算仍忙，说明有进程长期持有写句柄（异常或被篡改），按原错误返回，由调用方判自检失败（fail-closed）。
pub(crate) async fn spawn_fresh_executable(cmd: &mut Command) -> io::Result<Child> {
    let deadline = tokio::time::Instant::now() + EXEC_BUSY_RETRY_BUDGET;
    let mut delay = EXEC_BUSY_FIRST_DELAY;
    loop {
        match cmd.spawn() {
            Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) && tokio::time::Instant::now() + delay <= deadline => {
                tracing::debug!(delay_ms = delay.as_millis() as u64, "启动刚写出的可执行文件遇到 ETXTBSY，退避后重试");
                tokio::time::sleep(delay).await;
                delay = delay.saturating_mul(2).min(EXEC_BUSY_MAX_DELAY);
            }
            other => return other,
        }
    }
}

/// 原子安装选项配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallOptions {
    /// 是否在原子替换前对新 staging 二进制执行 `--version` 空环境自检（默认 `true`）。
    pub verify_smoke: bool,
    /// 可选期望二进制名称（非空且 `verify_smoke == true` 时，校验 `--version` 输出包含该名称）。
    pub expected_binary_name: Option<String>,
}

impl Default for InstallOptions {
    fn default() -> Self {
        Self { verify_smoke: true, expected_binary_name: None }
    }
}

/// 原子安装完成后的结果信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallOutcome {
    pub target_exe: PathBuf,
    pub backup_exe: Option<PathBuf>,
    pub smoke_output: String,
}

/// 回滚选项配置。
#[derive(Debug, Clone)]
pub struct RollbackOptions {
    /// 是否在原子替换前对恢复自 `.prev` 的新 staging 二进制执行 `--version` 自检。
    pub verify_smoke: bool,
    /// 可选期望版本子串（为空或 `None` 时仅校验退出码为 0）。
    pub expected_version: Option<String>,
    /// `--version` 自检超时。
    pub smoke_timeout: Duration,
}

impl Default for RollbackOptions {
    fn default() -> Self {
        Self { verify_smoke: true, expected_version: None, smoke_timeout: DEFAULT_SMOKE_TIMEOUT }
    }
}

/// 回滚完成后的结果信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackOutcome {
    pub target_exe: PathBuf,
    pub backup_exe: PathBuf,
    pub smoke_output: Option<String>,
}

/// 计算目标可执行文件对应的备份路径（`<exe>.prev`）。
pub fn backup_path_for(target_exe: &Path) -> Result<PathBuf, UpdateError> {
    let (parent, mut prev_name) = split_target_exe(target_exe)?;
    prev_name.push(".prev");
    Ok(parent.join(prev_name))
}

/// 在干净空环境（`env_clear()`）下运行候选二进制的 `--version` 自检，校验退出码 0 及输出包含期望版本。
/// 启动时遇到 `ETXTBSY` 先有界退避重试（`spawn_fresh_executable`），重试预算不计入 `timeout`。
pub async fn run_version_smoke(binary: &Path, expected_version: &str, timeout: Duration) -> Result<String, UpdateError> {
    pa_fs_sec::check_regular_no_symlink(binary)?;
    let mut cmd = Command::new(binary);
    cmd.arg("--version").env_clear().stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);

    let child = spawn_fresh_executable(&mut cmd)
        .await
        .map_err(|e| UpdateError::SmokeCheckFailed(format!("无法启动候选二进制 {}：{e}", binary.display())))?;
    let output = tokio::time::timeout(timeout, child.wait_with_output())
        .await
        .map_err(|_| UpdateError::SmokeCheckFailed(format!("--version 自检超时（>{}ms）", timeout.as_millis())))?
        .map_err(|e| UpdateError::SmokeCheckFailed(format!("等待候选二进制退出失败：{e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(UpdateError::SmokeCheckFailed(format!("--version 退出状态异常（{:?}）：{}", output.status.code(), stderr.trim())));
    }
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if !expected_version.is_empty() && !contains_version_token(&stdout, expected_version) {
        return Err(UpdateError::SmokeCheckFailed(format!("--version 输出未包含期望版本 `{expected_version}`（实际输出：{stdout:?}）")));
    }
    Ok(stdout)
}

fn contains_version_token(stdout: &str, expected: &str) -> bool {
    stdout.split_whitespace().any(|tok| {
        let cleaned = tok.trim_matches(|c| matches!(c, '(' | ')' | ',' | ';' | '"' | '\''));
        cleaned == expected || cleaned.strip_prefix('v') == Some(expected)
    })
}

fn contains_binary_name_token(stdout: &str, expected: &str) -> bool {
    stdout.split_whitespace().any(|tok| {
        let cleaned = tok.trim_matches(|c| matches!(c, '(' | ')' | ',' | ';' | '"' | '\''));
        cleaned == expected
    })
}

/// 执行完整的 AMFI / `ETXTBSY` 安全原子替换（默认启用 `--version` 空环境自检）。
pub async fn install_binary(
    verified_download: &Path,
    target_exe: &Path,
    expected_version: &str,
    smoke_timeout: Duration,
) -> Result<InstallOutcome, UpdateError> {
    install_binary_with_options(verified_download, target_exe, expected_version, smoke_timeout, &InstallOptions::default()).await
}

/// 执行完整的 AMFI / `ETXTBSY` 安全原子替换（支持自定义 [`InstallOptions`]，如跨平台离线安装时关闭自检）：
/// 1. 复制已校验下载文件至同目录全新 staging inode（`O_NOFOLLOW` + CSPRNG 命名 + `0755` + `fsync` + 关闭句柄）；
/// 2. 当 `opts.verify_smoke == true` 时执行 `--version` 空环境自检（含可选二进制名核验）；
/// 3. 将原 `<exe>` 以 `O_NOFOLLOW | O_NONBLOCK` 复制至全新临时文件并原子重命名为 `<exe>.prev` + 父目录 `fsync`；
/// 4. 原子 `rename(staged, <exe>)` 并 `fsync` 父目录。
pub async fn install_binary_with_options(
    verified_download: &Path,
    target_exe: &Path,
    expected_version: &str,
    smoke_timeout: Duration,
    opts: &InstallOptions,
) -> Result<InstallOutcome, UpdateError> {
    pa_fs_sec::check_regular_no_symlink(verified_download)?;
    let (parent, name) = split_target_exe(target_exe)?;
    verify_target_slot_not_symlink(target_exe)?;

    let staged_path = make_sibling_temp_path(&parent, &name, "staging")?;
    let mut staged_guard = TempPathGuard::new(staged_path.clone());
    let inner_guard = staged_guard.child_for_blocking();
    let src_owned = verified_download.to_path_buf();
    let staged_owned = staged_path.clone();
    tokio::task::spawn_blocking(move || {
        let mut guard = inner_guard;
        copy_to_fresh_exec_inode(&src_owned, &staged_owned)?;
        guard.handoff_to_parent();
        Ok::<(), UpdateError>(())
    })
    .await
    .map_err(|e| io_err("staging 复制任务异常中止", io::Error::other(e.to_string())))??;

    let smoke_output = if opts.verify_smoke {
        let out = run_version_smoke(&staged_path, expected_version, smoke_timeout).await?;
        if let Some(expected_bin) = opts.expected_binary_name.as_deref().filter(|s| !s.is_empty())
            && !contains_binary_name_token(&out, expected_bin)
        {
            return Err(UpdateError::SmokeCheckFailed(format!("--version 输出未包含期望二进制名 `{expected_bin}`（实际输出：{out:?}）")));
        }
        out
    } else {
        String::new()
    };

    let target_owned = target_exe.to_path_buf();
    let backup_exe = tokio::task::spawn_blocking(move || -> Result<Option<PathBuf>, UpdateError> {
        let backup_path = backup_path_for(&target_owned)?;
        verify_target_slot_not_symlink(&backup_path)?;

        let backed_up = if target_exists_regular(&target_owned)? {
            let backup_tmp = make_sibling_temp_path(&parent, &name, "prev.tmp")?;
            let mut backup_guard = TempPathGuard::new(backup_tmp.clone());
            copy_to_fresh_exec_inode(&target_owned, &backup_tmp)?;
            fs::rename(&backup_tmp, &backup_path).map_err(|e| io_err(format!("原子重命名备份文件 {}", backup_path.display()), e))?;
            backup_guard.defuse();
            pa_fs_sec::sync_parent_dir(&parent)?;
            Some(backup_path)
        } else {
            None
        };

        fs::rename(&staged_path, &target_owned).map_err(|e| io_err(format!("原子替换目标二进制 {}", target_owned.display()), e))?;
        pa_fs_sec::sync_parent_dir(&parent)?;
        Ok(backed_up)
    })
    .await
    .map_err(|e| io_err("原子替换任务异常中止", io::Error::other(e.to_string())))??;

    staged_guard.defuse();
    tracing::info!(target = %target_exe.display(), verify_smoke = opts.verify_smoke, "新版本二进制原子替换完成");
    Ok(InstallOutcome { target_exe: target_exe.to_path_buf(), backup_exe, smoke_output })
}

/// 从 `<exe>.prev` 安全回滚：校验 `.prev` 为非符号链接常规文件，复制到全新 staging inode，
/// 按需执行 `--version` 自检后原子替换 `<exe>` 并 `fsync` 父目录。
pub async fn rollback_executable(target_exe: &Path, opts: &RollbackOptions) -> Result<RollbackOutcome, UpdateError> {
    let (parent, name) = split_target_exe(target_exe)?;
    verify_target_slot_not_symlink(target_exe)?;
    let backup_path = backup_path_for(target_exe)?;

    match pa_fs_sec::check_regular_no_symlink(&backup_path) {
        Ok(()) => {}
        Err(e) if e.is_not_found() => {
            return Err(UpdateError::RollbackUnavailable(format!("未找到备份文件 {}", backup_path.display())));
        }
        Err(e) => return Err(UpdateError::FsSec(e)),
    }

    let staged_path = make_sibling_temp_path(&parent, &name, "rollback")?;
    let mut staged_guard = TempPathGuard::new(staged_path.clone());
    let inner_guard = staged_guard.child_for_blocking();
    let backup_owned = backup_path.clone();
    let staged_owned = staged_path.clone();
    tokio::task::spawn_blocking(move || {
        let mut guard = inner_guard;
        copy_to_fresh_exec_inode(&backup_owned, &staged_owned)?;
        guard.handoff_to_parent();
        Ok::<(), UpdateError>(())
    })
    .await
    .map_err(|e| io_err("回滚 staging 复制任务异常中止", io::Error::other(e.to_string())))??;

    let smoke_output = if opts.verify_smoke {
        let expected = opts.expected_version.as_deref().unwrap_or("");
        Some(run_version_smoke(&staged_path, expected, opts.smoke_timeout).await?)
    } else {
        None
    };

    let target_owned = target_exe.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<(), UpdateError> {
        fs::rename(&staged_path, &target_owned).map_err(|e| io_err(format!("回滚原子替换目标二进制 {}", target_owned.display()), e))?;
        pa_fs_sec::sync_parent_dir(&parent)?;
        Ok(())
    })
    .await
    .map_err(|e| io_err("回滚原子替换任务异常中止", io::Error::other(e.to_string())))??;

    staged_guard.defuse();
    tracing::info!(target = %target_exe.display(), backup = %backup_path.display(), "已从备份原子回滚可执行文件");
    Ok(RollbackOutcome { target_exe: target_exe.to_path_buf(), backup_exe: backup_path, smoke_output })
}

fn split_target_exe(target_exe: &Path) -> Result<(PathBuf, std::ffi::OsString), UpdateError> {
    if target_exe.as_os_str().is_empty() {
        return Err(UpdateError::InvalidConfig("目标可执行文件路径不能为空".into()));
    }
    let name = target_exe
        .file_name()
        .ok_or_else(|| UpdateError::InvalidConfig(format!("目标可执行文件路径缺少文件名：{}", target_exe.display())))?
        .to_os_string();
    let parent = target_exe.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new(".")).to_path_buf();
    let parent_meta = fs::symlink_metadata(&parent).map_err(|e| io_err(format!("检查父目录 {}", parent.display()), e))?;
    if parent_meta.file_type().is_symlink() {
        return Err(UpdateError::FsSec(pa_fs_sec::FsSecError::Symlink(parent)));
    }
    if !parent_meta.file_type().is_dir() {
        return Err(UpdateError::FsSec(pa_fs_sec::FsSecError::NotDirectory(parent)));
    }
    Ok((parent, name))
}

fn verify_target_slot_not_symlink(path: &Path) -> Result<(), UpdateError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(UpdateError::FsSec(pa_fs_sec::FsSecError::Symlink(path.to_path_buf())));
            }
            if !meta.file_type().is_file() {
                return Err(UpdateError::FsSec(pa_fs_sec::FsSecError::NotRegularFile(path.to_path_buf())));
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_err(format!("检查目标路径元数据 {}", path.display()), e)),
    }
}

fn target_exists_regular(path: &Path) -> Result<bool, UpdateError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(UpdateError::FsSec(pa_fs_sec::FsSecError::Symlink(path.to_path_buf())));
            }
            if !meta.file_type().is_file() {
                return Err(UpdateError::FsSec(pa_fs_sec::FsSecError::NotRegularFile(path.to_path_buf())));
            }
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io_err(format!("检查现有可执行文件 {}", path.display()), e)),
    }
}

fn make_sibling_temp_path(parent: &Path, name: &std::ffi::OsStr, tag: &str) -> Result<PathBuf, UpdateError> {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|e| UpdateError::Rng(e.to_string()))?;
    Ok(parent.join(format!(".{}.{tag}.{}.{}", name.to_string_lossy(), std::process::id(), hex::encode(rnd))))
}

fn copy_to_fresh_exec_inode(src: &Path, dst: &Path) -> Result<(), UpdateError> {
    let mut src_file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(src).map_err(|e| {
        if e.raw_os_error() == Some(libc::ELOOP) {
            UpdateError::FsSec(pa_fs_sec::FsSecError::Symlink(src.to_path_buf()))
        } else {
            io_err(format!("打开源文件 {}", src.display()), e)
        }
    })?;
    let src_meta = src_file.metadata().map_err(|e| io_err(format!("读取源文件元数据 {}", src.display()), e))?;
    if !src_meta.file_type().is_file() {
        return Err(UpdateError::FsSec(pa_fs_sec::FsSecError::NotRegularFile(src.to_path_buf())));
    }

    let mut dst_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o755)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dst)
        .map_err(|e| io_err(format!("创建新 inode 目标文件 {}", dst.display()), e))?;

    let res = (|| -> io::Result<()> {
        io::copy(&mut src_file, &mut dst_file)?;
        dst_file.set_permissions(Permissions::from_mode(0o755))?;
        dst_file.sync_all()?;
        Ok(())
    })();
    drop(dst_file);
    if let Err(e) = res {
        let _ = fs::remove_file(dst);
        return Err(io_err(format!("写入并同步可执行文件 {}", dst.display()), e));
    }
    Ok(())
}

struct TempPathGuard {
    path: Option<PathBuf>,
    cancelled: Arc<AtomicBool>,
}

struct BlockingTempGuard {
    path: Option<PathBuf>,
    cancelled: Arc<AtomicBool>,
}

impl TempPathGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path), cancelled: Arc::new(AtomicBool::new(false)) }
    }

    fn child_for_blocking(&self) -> BlockingTempGuard {
        BlockingTempGuard { path: self.path.clone(), cancelled: Arc::clone(&self.cancelled) }
    }

    fn defuse(&mut self) {
        self.path = None;
    }
}

impl Drop for TempPathGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            self.cancelled.store(true, Ordering::SeqCst);
            let _ = fs::remove_file(p);
        }
    }
}

impl BlockingTempGuard {
    fn handoff_to_parent(&mut self) {
        // 仅在外层异步任务未被取消时转交清理权，避免取消窗口内阻塞复制完成后遗留临时文件。
        if !self.cancelled.load(Ordering::SeqCst) {
            self.path = None;
        }
    }
}

impl Drop for BlockingTempGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = fs::remove_file(p);
        }
    }
}

//! `pa-fs-sec`：Unix 文件系统安全原语库（零 `unsafe`）。
//!
//! # 职责边界与非目标
//! - **管什么**：各 crate 和上层守护进程、命令行共享的 Unix 文件系统安全基元——
//!   `0700` 目录创建与权限收紧（[`ensure_dir_0700`]）、严格 `0700` 目录校验（[`check_dir_0700`]）、
//!   非符号链接常规文件校验（[`check_regular_no_symlink`]）、`O_NOFOLLOW | O_NONBLOCK` + `fstat` 零 TOCTOU
//!   敏感文件打开与有界 `Zeroizing` 读取（[`open_strict_0600`]、[`read_secret_bytes_0600`]、[`read_secret_file_0600`]），
//!   以及同目录 CSPRNG 临时文件 `0600` + `fsync` + `rename` + 父目录 `fsync` 原子写入（[`atomic_write_0600`]、[`sync_parent_dir`]）。
//!   另有只给测试用的 `test_support`（`test-support` 特性，生产构建不编）：写 mock 可执行文件时本进程不持有写句柄，
//!   避开 Linux 并发 fork 继承写句柄导致的 `ETXTBSY`。
//! - **不管什么**：仅面向 Unix（Linux / macOS）；不处理业务逻辑、序列化格式或密钥派生。
//!
//! # 核心不变量与安全公理
//! - **零不安全代码**：全 crate 启用 `#![forbid(unsafe_code)]`，所有系统标志通过 `std::os::unix::fs` 与 `libc` 常量传递。
//! - **消除 TOCTOU 与符号链接攻击**：敏感读取先以 `O_NOFOLLOW | O_NONBLOCK` 打开句柄，再对已打开 fd 执行 `fstat`
//!   核验常规文件与无 group/other 权限位（`mode & 0o077 == 0`），避免符号链接劫持与 FIFO 阻塞。
//! - **敏感内存零残留**：敏感内容按 `fstat` 大小预分配 [`Zeroizing`] 缓冲，有界读取避免扩容副本残留，UTF-8 校验失败亦先清零再释放。
//! - **原子持久化**：先校验目标非符号链接且非常规文件以外类型，再在同目录以 CSPRNG 命名 + `create_new(true)` +
//!   `O_NOFOLLOW` + `0600` 创建临时文件，完成 `fchmod(0600)`、`write_all`、`fsync`、`rename` 与父目录 `fsync`，任一步失败自动清理临时文件。

#![forbid(unsafe_code)]

#[cfg(feature = "test-support")]
pub mod test_support;

use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

/// Unix 文件系统安全校验与持久化错误。
#[derive(Debug, thiserror::Error)]
pub enum FsSecError {
    #[error("路径不能为空")]
    EmptyPath,
    #[error("拒绝符号链接: {}", .0.display())]
    Symlink(PathBuf),
    #[error("路径不是目录: {}", .0.display())]
    NotDirectory(PathBuf),
    #[error("路径不是常规文件: {}", .0.display())]
    NotRegularFile(PathBuf),
    #[error("路径 {} 权限不合规（须 {:04o}，当前 {:04o}）", path.display(), expected, actual)]
    PermissionsTooWide { path: PathBuf, expected: u32, actual: u32 },
    #[error("文件 {} 超过安全大小上限（{} 字节）", path.display(), max_bytes)]
    TooLarge { path: PathBuf, max_bytes: u64 },
    #[error("文件 {} 包含非 UTF-8 字节", .0.display())]
    InvalidUtf8(PathBuf),
    #[error("CSPRNG 生成随机文件名失败: {0}")]
    Rng(String),
    #[error("文件系统操作失败（{}）: {}", path.display(), source)]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

impl FsSecError {
    /// 是否为目标不存在（`ErrorKind::NotFound`）。
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::Io { source, .. } if source.kind() == io::ErrorKind::NotFound)
    }

    /// 是否为安全策略拒绝（空路径、符号链接、类型不符、权限过宽、超限或非法 UTF-8）。
    pub fn is_insecure(&self) -> bool {
        matches!(
            self,
            Self::EmptyPath
                | Self::Symlink(_)
                | Self::NotDirectory(_)
                | Self::NotRegularFile(_)
                | Self::PermissionsTooWide { .. }
                | Self::TooLarge { .. }
                | Self::InvalidUtf8(_)
        )
    }
}

fn io_err(path: &Path, source: io::Error) -> FsSecError {
    FsSecError::Io { path: path.to_path_buf(), source }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn map_nofollow_open_err(path: &Path, e: io::Error) -> FsSecError {
    if e.raw_os_error() == Some(libc::ELOOP) {
        return FsSecError::Symlink(path.to_path_buf());
    }
    if matches!(e.raw_os_error(), Some(libc::ENXIO | libc::EOPNOTSUPP))
        && fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && !m.file_type().is_file())
    {
        return FsSecError::NotRegularFile(path.to_path_buf());
    }
    io_err(path, e)
}

fn normalize_dir_path(dir: &Path) -> Result<PathBuf, FsSecError> {
    let mut b = dir.as_os_str().as_bytes();
    if b.is_empty() {
        return Err(FsSecError::EmptyPath);
    }
    loop {
        while b.len() > 1 && b.ends_with(b"/") {
            b = &b[..b.len() - 1];
        }
        if b.ends_with(b"/.") {
            b = &b[..b.len() - 2];
            if b.is_empty() {
                b = b"/";
            }
            continue;
        }
        break;
    }
    if b == b"." || b == b".." || b.ends_with(b"/..") {
        return Err(io_err(dir, io::Error::new(io::ErrorKind::InvalidInput, "refusing '.' or '..' trailing directory component")));
    }
    Ok(PathBuf::from(OsStr::from_bytes(b)))
}

fn open_dir_nofollow(path: &Path) -> Result<File, FsSecError> {
    let file =
        OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path).map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) => FsSecError::Symlink(path.to_path_buf()),
            Some(libc::ENOTDIR) if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) => {
                FsSecError::Symlink(path.to_path_buf())
            }
            Some(libc::ENOTDIR | libc::ENXIO | libc::EOPNOTSUPP) => FsSecError::NotDirectory(path.to_path_buf()),
            _ => io_err(path, e),
        })?;
    let meta = file.metadata().map_err(|e| io_err(path, e))?;
    if !meta.file_type().is_dir() {
        return Err(FsSecError::NotDirectory(path.to_path_buf()));
    }
    Ok(file)
}

/// 校验并创建 `0700` 状态目录（拒绝符号链接与非目录；若已存在且含 group/other 位则通过 fd 原子收紧至 `0700` 并复核）。
pub fn ensure_dir_0700(dir: &Path) -> Result<PathBuf, FsSecError> {
    let norm = normalize_dir_path(dir)?;
    let file = match open_dir_nofollow(&norm) {
        Ok(file) => {
            let mode = file.metadata().map_err(|e| io_err(&norm, e))?.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                file.set_permissions(Permissions::from_mode(0o700)).map_err(|e| io_err(&norm, e))?;
            }
            file
        }
        Err(e) if e.is_not_found() => {
            DirBuilder::new().recursive(true).mode(0o700).create(&norm).map_err(|e| io_err(&norm, e))?;
            let file = open_dir_nofollow(&norm)?;
            file.set_permissions(Permissions::from_mode(0o700)).map_err(|e| io_err(&norm, e))?;
            file
        }
        Err(e) => return Err(e),
    };
    let final_mode = file.metadata().map_err(|e| io_err(&norm, e))?.permissions().mode() & 0o777;
    if final_mode & 0o077 != 0 {
        return Err(FsSecError::PermissionsTooWide { path: norm, expected: 0o700, actual: final_mode });
    }
    Ok(norm)
}

/// 严格校验目录为非符号链接实体目录且权限精确等于 `0700`：
/// - `create == false`：只检不改，不存在返回 `NotFound`，权限非 `0700` 直接拒绝；
/// - `create == true`：不存在时递归按 `0700` 创建，已存在且权限非 `0700` 时通过 fd 原子收紧至 `0700` 并复核。
pub fn check_dir_0700(dir: &Path, create: bool) -> Result<(), FsSecError> {
    let norm = normalize_dir_path(dir)?;
    let file = match open_dir_nofollow(&norm) {
        Ok(file) => {
            let mode = file.metadata().map_err(|e| io_err(&norm, e))?.permissions().mode() & 0o777;
            if create && mode != 0o700 {
                file.set_permissions(Permissions::from_mode(0o700)).map_err(|e| io_err(&norm, e))?;
            }
            file
        }
        Err(e) if create && e.is_not_found() => {
            DirBuilder::new().recursive(true).mode(0o700).create(&norm).map_err(|e| io_err(&norm, e))?;
            let file = open_dir_nofollow(&norm)?;
            file.set_permissions(Permissions::from_mode(0o700)).map_err(|e| io_err(&norm, e))?;
            file
        }
        Err(e) => return Err(e),
    };
    let final_mode = file.metadata().map_err(|e| io_err(&norm, e))?.permissions().mode() & 0o777;
    if final_mode != 0o700 {
        return Err(FsSecError::PermissionsTooWide { path: norm, expected: 0o700, actual: final_mode });
    }
    Ok(())
}

/// 校验路径指向已存在的常规文件且非符号链接（拒绝符号链接、目录、FIFO、Unix 套接字与设备节点）。
pub fn check_regular_no_symlink(path: &Path) -> Result<(), FsSecError> {
    if path.as_os_str().is_empty() {
        return Err(FsSecError::EmptyPath);
    }
    let meta = fs::symlink_metadata(path).map_err(|e| io_err(path, e))?;
    if meta.file_type().is_symlink() {
        return Err(FsSecError::Symlink(path.to_path_buf()));
    }
    if !meta.file_type().is_file() {
        return Err(FsSecError::NotRegularFile(path.to_path_buf()));
    }
    Ok(())
}

/// 使用 `O_NOFOLLOW | O_NONBLOCK` 打开常规文件并 `fstat` 核验其确为常规文件（不限制权限位，适合读入清单/签名/公钥等非私密文件）。
pub fn open_regular_nofollow(path: &Path) -> Result<File, FsSecError> {
    if path.as_os_str().is_empty() {
        return Err(FsSecError::EmptyPath);
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| map_nofollow_open_err(path, e))?;
    let meta = file.metadata().map_err(|e| io_err(path, e))?;
    if !meta.file_type().is_file() {
        return Err(FsSecError::NotRegularFile(path.to_path_buf()));
    }
    Ok(file)
}

/// 以 `O_NOFOLLOW | O_NONBLOCK` + `fstat` 常规文件校验有界读取文件字节（上限 `max_bytes`）。
pub fn read_regular_bytes_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, FsSecError> {
    let file = open_regular_nofollow(path)?;
    let fsize = file.metadata().map_err(|e| io_err(path, e))?.len();
    if fsize > max_bytes {
        return Err(FsSecError::TooLarge { path: path.to_path_buf(), max_bytes });
    }
    let cap = usize::try_from(fsize).unwrap_or(0).saturating_add(1).max(32);
    let mut raw = Vec::with_capacity(cap);
    file.take(max_bytes.saturating_add(1)).read_to_end(&mut raw).map_err(|e| io_err(path, e))?;
    if raw.len() as u64 > max_bytes {
        return Err(FsSecError::TooLarge { path: path.to_path_buf(), max_bytes });
    }
    Ok(raw)
}

/// 使用 `O_NOFOLLOW | O_NONBLOCK` 打开敏感文件，并对已打开 fd 执行 `fstat` 强校常规文件与无 group/other 位（`mode & 0o077 == 0`）。
pub fn open_strict_0600(path: &Path) -> Result<File, FsSecError> {
    let file = open_regular_nofollow(path)?;
    let meta = file.metadata().map_err(|e| io_err(path, e))?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(FsSecError::PermissionsTooWide { path: path.to_path_buf(), expected: 0o600, actual: mode });
    }
    Ok(file)
}

/// 以 `O_NOFOLLOW | O_NONBLOCK` + `fstat` 常规文件 + `0600` 强校有界读取敏感字节至预分配容量的 `Zeroizing<Vec<u8>>`。
pub fn read_secret_bytes_0600(path: &Path, max_bytes: u64) -> Result<Zeroizing<Vec<u8>>, FsSecError> {
    let file = open_strict_0600(path)?;
    let fsize = file.metadata().map_err(|e| io_err(path, e))?.len();
    if fsize > max_bytes {
        return Err(FsSecError::TooLarge { path: path.to_path_buf(), max_bytes });
    }
    let cap = usize::try_from(fsize).unwrap_or(0).saturating_add(1).max(32);
    let mut raw = Zeroizing::new(Vec::<u8>::with_capacity(cap));
    file.take(max_bytes.saturating_add(1)).read_to_end(&mut raw).map_err(|e| io_err(path, e))?;
    if raw.len() as u64 > max_bytes {
        return Err(FsSecError::TooLarge { path: path.to_path_buf(), max_bytes });
    }
    Ok(raw)
}

/// 以 `O_NOFOLLOW | O_NONBLOCK` + `fstat` 常规文件 + `0600` 强校有界读取敏感文本至 `Zeroizing<String>`（零多余副本与零扩容残留）。
pub fn read_secret_file_0600(path: &Path, max_bytes: u64) -> Result<Zeroizing<String>, FsSecError> {
    let mut raw = read_secret_bytes_0600(path, max_bytes)?;
    match String::from_utf8(std::mem::take(&mut *raw)) {
        Ok(s) => Ok(Zeroizing::new(s)),
        Err(e) => {
            drop(Zeroizing::new(e.into_bytes()));
            Err(FsSecError::InvalidUtf8(path.to_path_buf()))
        }
    }
}

/// 拒绝符号链接与非文件目标，使用同目录 CSPRNG 临时文件（`0600` + `O_NOFOLLOW` + `create_new`）完成
/// `fchmod(0600)` + `write_all` + `fsync` + 原子 `rename` + 父目录 `fsync`。
pub fn atomic_write_0600(path: &Path, bytes: &[u8]) -> Result<(), FsSecError> {
    atomic_write_with_mode(path, bytes, 0o600)
}

/// 拒绝符号链接与非文件目标，使用同目录 CSPRNG 临时文件（`O_NOFOLLOW` + `create_new`）以指定 `mode` 完成原子写入与目录落盘同步。
pub fn atomic_write_with_mode(path: &Path, bytes: &[u8], mode: u32) -> Result<(), FsSecError> {
    if path.as_os_str().is_empty() {
        return Err(FsSecError::EmptyPath);
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(FsSecError::Symlink(path.to_path_buf()));
            }
            if !meta.file_type().is_file() {
                return Err(FsSecError::NotRegularFile(path.to_path_buf()));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_err(path, e)),
    }
    let Some(fname) = path.file_name() else {
        return Err(FsSecError::NotRegularFile(path.to_path_buf()));
    };
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    if matches!(fs::symlink_metadata(parent), Err(ref e) if e.kind() == io::ErrorKind::NotFound) {
        DirBuilder::new().recursive(true).mode(0o700).create(parent).map_err(|e| io_err(parent, e))?;
    }

    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|e| FsSecError::Rng(e.to_string()))?;
    let tmp = parent.join(format!(".{}.tmp.{}", fname.to_string_lossy(), hex_lower(&rnd)));

    let file_mode = mode & 0o777;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(file_mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
        .map_err(|e| io_err(path, e))?;
    let write_res = (|| -> io::Result<()> {
        f.set_permissions(Permissions::from_mode(file_mode))?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(io_err(path, e));
    }
    sync_parent_dir(parent)
}

/// 对父目录执行 `fsync`，容忍不支持目录 `fsync` 的文件系统（`ENOTSUP` / `EOPNOTSUPP` / `EINVAL`）。
pub fn sync_parent_dir(parent: &Path) -> Result<(), FsSecError> {
    let dir = File::open(parent).map_err(|e| io_err(parent, e))?;
    match dir.sync_all() {
        Ok(()) => Ok(()),
        Err(e)
            if matches!(e.kind(), io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput)
                || e.raw_os_error().is_some_and(|c| c == libc::ENOTSUP || c == libc::EOPNOTSUPP || c == libc::EINVAL) =>
        {
            Ok(())
        }
        Err(e) => Err(io_err(parent, e)),
    }
}

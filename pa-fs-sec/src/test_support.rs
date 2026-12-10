//! 测试辅助（`test-support` 特性）：只给各 crate 的测试用，生产构建不打开这个特性，也就不编这里的代码。

use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

/// 写一个权限为 `mode` 的可执行文件（脚本、mock 二进制），保证本进程从头到尾不持有它的写句柄。
///
/// 为什么不能直接 `fs::write` 再 `chmod`：Linux 上 exec 一个还有进程持有写句柄的文件会报 `ETXTBSY`（`Text file busy`）。
/// 测试进程里多个用例并发跑，本用例写文件的那一刻，别的用例线程正好 fork 子进程，子进程就继承了写句柄的副本；
/// 句柄带 `O_CLOEXEC` 也要等子进程 exec 才关，在这之前执行这个文件（不管是测试自己执行，还是交给被测的生产代码去拉起）
/// 就会失败。CI 上 `pa-updater` 等的测试撞上过。
///
/// 做法：内容先写到同目录一个不会被执行的临时源文件，再起 `cp` 子进程拷成新文件。写目标 inode 的只有 `cp`，它不 fork，
/// 退出时句柄全关；本进程对目标只做 `chmod`（按路径，不开句柄）和 `rename`。返回时目标 inode 没有任何写者，之后也不会再有，
/// 所以不管谁、什么时候去执行它都不会 `ETXTBSY`，不用在每个执行点各写一遍重试。临时源文件的写句柄被并发 fork 继承也无妨：
/// 它只被 `cp` 读，从不执行。
pub fn write_executable(path: &Path, contents: impl AsRef<[u8]>, mode: u32) -> io::Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let name = path.file_name().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("缺少文件名：{}", path.display())))?;
    let tag = format!("{}.{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed));
    let src = parent.join(format!(".{}.src.{tag}", name.to_string_lossy()));
    let staged = parent.join(format!(".{}.exe.{tag}", name.to_string_lossy()));

    let res = (|| {
        fs::write(&src, contents.as_ref())?;
        let status = Command::new("cp")
            .arg("--")
            .arg(&src)
            .arg(&staged)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .status()?;
        if !status.success() {
            return Err(io::Error::other(format!("cp {} -> {} 失败：{status}", src.display(), staged.display())));
        }
        fs::set_permissions(&staged, Permissions::from_mode(mode))?;
        fs::rename(&staged, path)
    })();
    let _ = fs::remove_file(&src);
    if res.is_err() {
        let _ = fs::remove_file(&staged);
    }
    res
}

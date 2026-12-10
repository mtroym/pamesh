//! 状态文件：出箱（含 mid）、下一个 cseq、各 conv 已交付的游标。
//!
//! - **元数据**是一个 JSON 文件（`state_path`），每次落盘整份重写：先写临时文件（0600）、fsync，再改名、fsync 目录。出箱里
//!   每条只记 key、mid、cseq、conv 和长度，几千条也只有几百 KB：单次落盘耗时与消息体大小无关，随出箱条数线性增长。
//! - **消息体**一条一个文件，放在旁边的目录里（`<state_path>.bodies/<key>`，目录 0700、文件 0600），只在这条第一次落盘时
//!   写一次（临时文件、fsync、改名，再 fsync 目录），之后重新编号、换 mid 都不重写。先写消息体、再写引用它的元数据；
//!   元数据落了盘才删已经不在出箱里的消息体。中途崩溃留下的孤儿文件下次启动时清掉。
//! - **锁**：`<state_path>.lock`，`Client::start` 读状态文件之前加非阻塞的排他锁，驱动结束（含停机时最后那次
//!   落盘）才放。备份、迁移要连 `<state_path>.bodies/` 一起带走（锁文件不用）。
//! - 格式是这个库自己的（`"v":2`；`"v":1` 是消息体内联在 JSON 里的旧格式，没有发布过，不认），不和别的实现的状态文件
//!   兼容。
//!
//! 为什么不整份重写：消息体内联时，出箱 500 条 64 KiB 的消息，每次 publish 都要把 44 MB 的 JSON 重新
//! 编码、写盘、fsync，单次 publish 要 0.3 秒以上，累计是平方级。

use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::StartError;

/// 状态文件的格式版本。
pub(crate) const VERSION: u32 = 2;
/// 状态元数据 JSON 的最大读取字节数（防超大/特殊文件导致 OOM 或阻塞）。
const MAX_META_BYTES: u64 = 16 * 1024 * 1024;

#[cfg(unix)]
fn fs_sec_to_io(err: pa_fs_sec::FsSecError) -> std::io::Error {
    match err {
        pa_fs_sec::FsSecError::Io { source, .. } => source,
        pa_fs_sec::FsSecError::TooLarge { .. } | pa_fs_sec::FsSecError::InvalidUtf8(_) => {
            std::io::Error::new(std::io::ErrorKind::InvalidData, err.to_string())
        }
        pa_fs_sec::FsSecError::PermissionsTooWide { .. } => std::io::Error::new(std::io::ErrorKind::PermissionDenied, err.to_string()),
        other => std::io::Error::new(std::io::ErrorKind::InvalidInput, other.to_string()),
    }
}

/// 零 TOCTOU 有界读取普通文件：Unix 上复用 `pa_fs_sec::read_regular_bytes_bounded`（`O_NOFOLLOW | O_NONBLOCK` + `fstat`）。
fn read_regular_file(path: &Path, max_bytes: u64) -> std::io::Result<Vec<u8>> {
    #[cfg(unix)]
    {
        pa_fs_sec::read_regular_bytes_bounded(path, max_bytes).map_err(fs_sec_to_io)
    }
    #[cfg(not(unix))]
    {
        use std::io::Read;
        let m = std::fs::symlink_metadata(path)?;
        if !m.file_type().is_file() {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("{} 不是普通文件", path.display())));
        }
        let f = std::fs::File::open(path)?;
        let mut buf = Vec::new();
        f.take(max_bytes.saturating_add(1)).read_to_end(&mut buf)?;
        if buf.len() as u64 > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("{} 超过大小上限（{max_bytes} 字节）", path.display()),
            ));
        }
        Ok(buf)
    }
}

/// 读出来的出箱里的一条（消息体已经读进内存）。
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct FileEntry {
    /// 消息体的文件名：publish 时的 mid，之后换了 mid（`idclash`）也不变
    pub key: String,
    pub mid: String,
    /// 0 = 还没编号（第一次 welcome 之前、或者前面还有没编号的）
    pub cseq: i64,
    pub conv: String,
    pub body: Vec<u8>,
}

/// 读出来的状态。
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct File {
    pub next_cseq: i64,
    pub outbox: Vec<FileEntry>,
    /// 已经交付（`Delivery::ack`）的最后一条 seq
    pub cursors: BTreeMap<String, i64>,
}

/// 元数据里出箱的一条。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct MetaEntry {
    pub key: String,
    pub mid: String,
    pub cseq: i64,
    pub conv: String,
    /// 消息体的字节数（读的时候核对）
    pub len: usize,
}

/// 元数据文件的内容。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Meta {
    pub v: u32,
    pub cid: String,
    pub next_cseq: i64,
    pub outbox: Vec<MetaEntry>,
    pub cursors: BTreeMap<String, i64>,
}

/// 一次落盘要做的事。在状态机的锁里取（只拷元数据，消息体只拿还没写过的那几条的引用），在阻塞线程上做。
pub(crate) struct Save {
    /// 这次写的是哪个状态版本
    pub ver: u64,
    pub meta: Meta,
    /// 还没写过的消息体：(key, 内容)
    pub bodies: Vec<(String, Arc<[u8]>)>,
    /// 元数据落盘以后可以删的消息体
    pub garbage: Vec<String>,
}

/// 消息体所在的目录：`<state_path>.bodies`。
pub(crate) fn bodies_dir(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".bodies");
    PathBuf::from(s)
}

/// 状态文件的锁：`<state_path>.lock`。
pub(crate) fn lock_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".lock");
    PathBuf::from(s)
}

/// 拿不到锁时最多等多久、隔多久试一次。
pub(crate) const LOCK_WAIT: Duration = Duration::from_millis(200);
const LOCK_POLL: Duration = Duration::from_millis(5);

/// 打开 `<state_path>.lock`（不存在就建）：Unix 上新建的是 `0600`，并带 `libc::O_NOFOLLOW`，最后一级是符号链接时内核直接拒绝
/// （Linux / macOS 返回 `ELOOP`），不跟过去在目标上建文件或加锁。常量取自 `libc`，不再手写：手写的值在 OpenBSD、
/// Linux powerpc / m68k 上是别的标志，android、solaris 等平台上没定义。
fn open_lock_file(lp: &Path) -> std::io::Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    o.open(lp)
}

/// 拿状态文件的锁：对 `<state_path>.lock` 加非阻塞的排他锁（Unix 上是 `flock`）。拿不到的话在 [`LOCK_WAIT`]
/// 里每 [`LOCK_POLL`] 再试一次（阻塞调用线程），还拿不到就报错（[`StartError::is_locked`]）。
///
/// 同一个状态文件同时只能给一个实例用：两个实例重叠时，一个 ack 以后删掉的消息体，另一个的元数据还引用着，下次启动就起不来。
/// 锁跟着打开的文件走：同一个进程里两次 `Client::start` 也互斥；进程崩溃时内核替它放掉。调用方要一直
/// 拿着返回的文件，驱动结束（含停机时最后那次落盘）以后才丢。锁文件本身不删：删了再建，别的实例可能锁在旧的那个上。
/// 上一级目录要已经在（和状态文件一样，不替调用方建）。防符号链接有三层：打开前用 `symlink_metadata` 拒绝非普通
/// 文件（非 Unix 上只有这一层）、打开时带 `libc::O_NOFOLLOW`（见 [`open_lock_file`]，堵住检查和打开之间被换成符号链接）、打开后
/// 再核对是普通文件。
///
/// 为什么要等一会儿：flock 记在「打开的文件描述」上，本进程里别的线程 fork 出来的子进程在 exec 之前共享这份描述
/// （`O_CLOEXEC` 到 exec 才关）。旧实例 `close` 关掉自己的 fd 以后，锁还挂在没 exec 的子进程身上，亚毫秒到毫秒级。换成
/// 别的锁也躲不开：POSIX `fcntl` 锁不随 fork 继承，但同一进程里不互斥、关任何一个 fd 都会放锁；OFD 锁和 flock 一样随 fork 继承。
pub(crate) fn lock(path: &Path) -> Result<std::fs::File, StartError> {
    let lp = lock_path(path);
    match std::fs::symlink_metadata(&lp) {
        Ok(m) if !m.file_type().is_file() => {
            return Err(StartError::new(format!("状态文件的锁 {} 不是普通文件（可能是符号链接）", lp.display())));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(StartError::new(format!("状态文件的锁 {} 查不了：{e}", lp.display()))),
    }
    let f = open_lock_file(&lp).map_err(|e| StartError::new(format!("状态文件的锁 {} 打不开：{e}", lp.display())))?;
    let m = f.metadata().map_err(|e| StartError::new(format!("状态文件的锁 {} 查不了：{e}", lp.display())))?;
    if !m.file_type().is_file() {
        return Err(StartError::new(format!("状态文件的锁 {} 不是普通文件", lp.display())));
    }
    let until = Instant::now() + LOCK_WAIT;
    loop {
        match f.try_lock() {
            Ok(()) => return Ok(f),
            Err(std::fs::TryLockError::WouldBlock) if Instant::now() < until => std::thread::sleep(LOCK_POLL),
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(StartError::locked(format!(
                    "状态文件 {} 正被另一个 Client 用着（{} 锁着，等了 {} 毫秒）：同一时刻只能有一个实例；可能是暂时的（旧实例还在收尾、\
                     本进程刚起的子进程还没 exec），过一会儿重试；丢掉旧句柄的要先 close().await 完再起新的",
                    path.display(),
                    lp.display(),
                    LOCK_WAIT.as_millis()
                )));
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(StartError::new(format!("状态文件的锁 {} 加不上：{e}", lp.display()))),
        }
    }
}

/// 消息体的文件名：24 个小写十六进制字符（`machine::new_mid` 生成的）。只认这种名字，读写和清理都碰不到别的路径。
pub(crate) fn is_key(k: &str) -> bool {
    k.len() == 24 && k.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// 读状态文件；没有这个文件时返回 `None`。内容不对（版本、cid、出箱的编号顺序、字段、消息体文件缺了或者长度不对）一律报错，
/// 不猜。读完顺手清掉消息体目录里没被引用的文件（上次中途崩溃留下的）。
pub(crate) fn load(path: &Path, cid: &str) -> Result<Option<File>, String> {
    let dir = bodies_dir(path);
    let b = match read_regular_file(path, MAX_META_BYTES) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // 第一次落盘时消息体写了、元数据还没写就崩溃了：若消息体目录是合规的真目录，清掉里面没人引用的残留文件
            if check_bodies_dir(&dir).is_ok() {
                gc(&dir, &HashSet::new());
            }
            return Ok(None);
        }
        Err(e) => return Err(format!("状态文件 {} 读不了：{e}", path.display())),
    };
    match std::fs::symlink_metadata(&dir) {
        Ok(_) => check_bodies_dir(&dir).map_err(|e| format!("消息体目录 {} 不安全或不合规：{e}", dir.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("消息体目录 {} 查不了：{e}", dir.display())),
    }
    let m: Meta = serde_json::from_slice(&b).map_err(|e| format!("状态文件 {} 解不开：{e}", path.display()))?;
    if m.v != VERSION {
        return Err(format!("状态文件 {} 的版本是 {}，这个程序要 {VERSION}", path.display(), m.v));
    }
    if m.cid != cid {
        return Err(format!("状态文件是 {:?} 的，不是 {cid:?} 的", m.cid));
    }
    if !(0..=super::machine::MAX_SEQ + 1).contains(&m.next_cseq) {
        return Err(format!("状态文件 {} 的 next_cseq 不合规：{}", path.display(), m.next_cseq));
    }
    let mut prev = 0;
    let mut unnumbered = false;
    let mut keys = HashSet::new();
    for e in &m.outbox {
        if !is_key(&e.key)
            || !keys.insert(e.key.as_str())
            || !pa_proto::is_mid(&e.mid)
            || !pa_proto::is_conv(&e.conv)
            || e.len > pa_proto::MAX_BODY
            || !(0..=super::machine::MAX_SEQ).contains(&e.cseq)
        {
            return Err(format!("状态文件 {} 的出箱里有不合规的条目（mid {:?}）", path.display(), e.mid));
        }
        // 已编号的都在前面、逐条 +1
        if e.cseq == 0 {
            unnumbered = true;
        } else if unnumbered || (prev != 0 && e.cseq != prev + 1) {
            return Err(format!("状态文件 {} 的出箱编号乱了（{prev} 之后是 {}）", path.display(), e.cseq));
        } else {
            prev = e.cseq;
        }
    }
    for (conv, &c) in &m.cursors {
        if !pa_proto::is_conv(conv) || !(0..=super::machine::MAX_SEQ).contains(&c) {
            return Err(format!("状态文件 {} 的游标不合规：{conv:?}={c}", path.display()));
        }
    }
    let mut outbox = Vec::with_capacity(m.outbox.len());
    for e in m.outbox {
        let p = dir.join(&e.key);
        let body = read_regular_file(&p, pa_proto::MAX_BODY as u64)
            .map_err(|err| format!("出箱里 {} 的消息体 {} 读不了：{err}", e.mid, p.display()))?;
        if body.len() != e.len {
            return Err(format!("出箱里 {} 的消息体 {} 是 {} 字节，元数据里记的是 {}", e.mid, p.display(), body.len(), e.len));
        }
        outbox.push(FileEntry { key: e.key, mid: e.mid, cseq: e.cseq, conv: e.conv, body });
    }
    let keep: HashSet<&str> = outbox.iter().map(|e| e.key.as_str()).collect();
    gc(&dir, &keep);
    Ok(Some(File { next_cseq: m.next_cseq, outbox, cursors: m.cursors }))
}

/// 删掉消息体目录里没被引用的文件和临时文件（兼容新格式 `.<key>.tmp.<hex>` 与旧格式 `<key>.tmp`，只删按 `is_key` 命名的）。出错不管：下次启动再清。
fn gc(dir: &Path, keep: &HashSet<&str>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let name = e.file_name();
        let Some(n) = name.to_str() else { continue };
        let (stem, tmp) = if let Some(rest) = n.strip_prefix('.')
            && let Some((s, suffix)) = rest.split_once(".tmp.")
            && !suffix.is_empty()
            && suffix.bytes().all(|b| b.is_ascii_hexdigit())
        {
            (s, true)
        } else if let Some(s) = n.strip_suffix(".tmp") {
            (s, true)
        } else {
            (n, false)
        };
        if is_key(stem) && (tmp || !keep.contains(stem)) {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// 落一次盘：新的消息体 → 元数据 → 删不再引用的消息体。前两步（含目录 fsync）任何一步出错都返回错误（消息体没写成的，下次
/// 照样当新的写；消息体目录 fsync 失败时绝不接着写引用它的元数据；不支持目录 fsync 的文件系统如 EINVAL / ENOTSUP / ENOSYS
/// 返回 `Ok(Some(原因))`，由驱动报一次 `Note::DirSyncUnsupported` 后照常放行）；删除出错不管（下次启动时清）。
pub(crate) fn save(path: &Path, s: &Save) -> std::io::Result<Option<String>> {
    #[cfg(test)]
    test_hooks::wait_if_paused(path);
    let dir = bodies_dir(path);
    let mut unsupported_sync = None;
    if !s.bodies.is_empty() {
        let created = make_dir(&dir)?;
        for (k, b) in &s.bodies {
            write_file(&dir.join(k), b)?;
        }
        if let Some(w) = sync_dir(&dir)? {
            unsupported_sync.get_or_insert(w);
        }
        if created && let Some(w) = sync_dir(parent(path))? {
            unsupported_sync.get_or_insert(w);
        }
    } else if !s.garbage.is_empty() {
        // 只删垃圾的那次落盘，要在改写元数据之前先核对 `.bodies` 目录，免得 `.bodies` 被篡改时元数据已落盘却一直报 SaveErr
        match std::fs::symlink_metadata(&dir) {
            Ok(_) => check_bodies_dir(&dir)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    let b = serde_json::to_vec(&s.meta).expect("状态总能编码");
    if let Some(w) = write_atomic(path, &b)? {
        unsupported_sync.get_or_insert(w);
    }
    if !s.garbage.is_empty() {
        for k in &s.garbage {
            let _ = std::fs::remove_file(dir.join(k));
        }
    }
    Ok(unsupported_sync)
}

/// 核对已存在的消息体目录：必须是真实目录（不是符号链接）；Unix 上属主必须是当前有效用户、权限必须是 0700。
fn check_bodies_dir(dir: &Path) -> std::io::Result<()> {
    let m = std::fs::symlink_metadata(dir)?;
    if !m.file_type().is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("消息体目录 {} 不是普通目录（可能是符号链接）", dir.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        #[allow(unsafe_code)]
        // SAFETY: `libc::geteuid` 无前置条件、无指针参数且线程安全，返回当前进程有效 UID。
        let euid: u32 = unsafe { libc::geteuid() };
        if m.uid() != euid {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("消息体目录 {} 的属主（{}）不是当前用户（{euid}）", dir.display(), m.uid()),
            ));
        }
        let mode = m.mode() & 0o777;
        if mode != 0o700 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("消息体目录 {} 的权限是 {mode:04o}，要求 0700", dir.display()),
            ));
        }
    }
    Ok(())
}

/// 建消息体目录（0700）；已经有了就核对类型、属主和权限后返回 `false`。上一级目录必须已经在（不替调用方建）。
fn make_dir(dir: &Path) -> std::io::Result<bool> {
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    match b.create(dir) {
        Ok(()) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
            }
            check_bodies_dir(dir)?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            check_bodies_dir(dir)?;
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

fn parent(path: &Path) -> &Path {
    match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    }
}

/// 目录本身不支持 `fsync` 的错误码（部分 FUSE / SMB 返回 `EINVAL`、`ENOTSUP` / `EOPNOTSUPP`、`ENOSYS`）：标准库把
/// `ENOTSUP` / `EOPNOTSUPP` / `ENOSYS` 映射成 `Unsupported`，把 `EINVAL` 映射成 `InvalidInput`，同时核对原始 errno 兜底。
fn is_sync_dir_unsupported(e: &std::io::Error) -> bool {
    if matches!(e.kind(), std::io::ErrorKind::Unsupported | std::io::ErrorKind::InvalidInput) {
        return true;
    }
    #[cfg(unix)]
    #[allow(unreachable_patterns)] // macOS 上 ENOTSUP 与 EOPNOTSUPP 值不同，Linux 上二者相同
    if e.raw_os_error().is_some_and(|c| matches!(c, libc::ENOTSUP | libc::EOPNOTSUPP | libc::EINVAL | libc::ENOSYS)) {
        return true;
    }
    false
}

/// fsync 一个目录，让里面的新建、改名落盘；文件系统不支持目录 fsync 时返回 `Ok(Some(原因))`，别的错误原样返回。
fn sync_dir(dir: &Path) -> std::io::Result<Option<String>> {
    match do_sync_dir(dir) {
        Ok(()) => Ok(None),
        Err(e) if is_sync_dir_unsupported(&e) => Ok(Some(format!("{}：{e}", dir.display()))),
        Err(e) => Err(e),
    }
}

fn do_sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    if let Some(e) = test_hooks::check_sync_dir(dir) {
        return Err(e);
    }
    std::fs::File::open(dir)?.sync_all()
}

#[cfg(test)]
pub(crate) mod test_hooks;

/// 拒绝符号链接与非普通文件目标，使用同目录 CSPRNG 临时文件（`0600` + `create_new` + `O_NOFOLLOW`）写完 fsync 再改名；
/// 任一步失败自动清理临时文件。不创建父目录、不 fsync 目录。
fn write_file(path: &Path, b: &[u8]) -> std::io::Result<()> {
    #[cfg(test)]
    if let Some(e) = test_hooks::check_write_file(path) {
        return Err(e);
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("{} 不是普通文件（可能是符号链接或目录）", path.display()),
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let fname =
        path.file_name().ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("无效文件名：{}", path.display())))?;
    let rnd: [u8; 8] = rand::random();
    let tmp = parent(path).join(format!(".{}.tmp.{}", fname.to_string_lossy(), hex::encode(rnd)));
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = o.open(&tmp)?;
    let res = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(b)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)
    })();
    if let Err(e) = res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// 原子地写：临时文件（0600）写完 fsync，改名，再 fsync 目录。
pub(crate) fn write_atomic(path: &Path, b: &[u8]) -> std::io::Result<Option<String>> {
    write_file(path, b)?;
    sync_dir(parent(path))
}

#[cfg(test)]
mod tests;

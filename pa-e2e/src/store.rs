//! 本地状态（落盘规则见 `docs/specs/e2e.md` §5.2 第 4 条）：钉住的创世、名册高水位、发送计数器上限、各会话发送的上一条 ctr、
//! 各 `(conv, 签名者 fpr)` 收到的最大 ctr。格式是本库自己的，不和别的实现的本地数据兼容。
//!
//! 成员目录里有三个文件：`identity.json`（私钥，0600，用 link 创建、不覆盖）、`state.json`（0600，随机名临时文件 +
//! fsync + rename）、`lock`（文件锁：同一身份同时只能一个进程）。客户端库自己的文件（游标、出箱）也可以放在同一个目录。

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use pa_fs_sec::{FsSecError, read_regular_bytes_bounded, read_secret_bytes_0600};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::keys::{Fpr, Identity, KeyError, RecoveryKey, valid_cid};
use crate::roster::{Entry, Head};
use crate::wire::random_bytes;

const FILE_IDENTITY: &str = "identity.json";
const FILE_STATE: &str = "state.json";
pub const FILE_ROSTER_HIGH: &str = "roster_high.json";
const FILE_LOCK: &str = "lock";
const VERSION: u32 = 2;

/// 状态落盘的地方。会话在把消息交给应用之前同步调用 `save`。
pub trait StateStore: Send {
    /// 同步、原子地写入整份状态（崩溃后读到的要么是旧的、要么是新的）。返回错误时会话把内存里的改动退回去，这条消息稍后重来。
    fn save(&mut self, state: &[u8]) -> io::Result<()>;

    /// 最近一次 `save` 虽已原子替换完成（磁盘已是新状态、内存不应回滚），但事后目录 `fsync` 失败留下的告警。
    fn take_warning(&mut self) -> Option<io::Error> {
        None
    }
}

/// 本地文件、锁出错。
#[derive(Debug)]
pub enum StoreError {
    Io(io::Error),
    BadCid,
    /// 目录被别的进程锁着（同一身份同时只能一个进程）。
    Locked(PathBuf),
    /// 已经有身份了。
    IdentityExists(PathBuf),
    /// 状态已经钉住了名册、身份文件却不在了：换一个目录（只有 init 能覆盖）。
    PinnedWithoutIdentity(PathBuf),
    NoIdentity(PathBuf),
    /// 身份还在、状态文件丢了：只能重新配对（防止重放保护失效）。
    StateLost(PathBuf),
    IdentityFormat(String),
    StateFormat(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Io(e) => write!(f, "{e}"),
            StoreError::BadCid => f.write_str("cid 不合法"),
            StoreError::Locked(d) => write!(f, "{} 已经有进程在用", d.display()),
            StoreError::IdentityExists(d) => write!(f, "{} 里已经有身份了", d.display()),
            StoreError::PinnedWithoutIdentity(d) => write!(f, "{} 的状态已经钉住了名册、身份文件却不在了：换一个目录", d.display()),
            StoreError::NoIdentity(d) => write!(f, "{} 里没有身份", d.display()),
            StoreError::StateLost(d) => write!(f, "{} 的身份还在、状态文件丢了：只能重新配对（防止重放保护失效）", d.display()),
            StoreError::IdentityFormat(e) => write!(f, "身份文件格式不对：{e}"),
            StoreError::StateFormat(e) => write!(f, "状态文件格式不对或不是这个身份的：{e}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<io::Error> for StoreError {
    fn from(e: io::Error) -> StoreError {
        StoreError::Io(e)
    }
}

/// 内存里的状态。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct State {
    pub(crate) cid: String,
    /// 钉住的创世；`None` = 还没钉住（配对中、自举中）。
    pub(crate) genesis: Option<[u8; 32]>,
    /// 发送计数器预留上限：用过的 ctr 都不超过它，重启后从它往上走。
    pub(crate) ctr_floor: u64,
    /// conv → 上一条发出的 ctr。
    pub(crate) sent: HashMap<String, u64>,
    /// (conv, 签名者) → 收到的最大 ctr。不清理（成员和会话都不多）。
    pub(crate) recv: HashMap<(String, Fpr), u64>,
    /// 本地见过的名册高水位（只记名册头，不缓存名册）。
    pub(crate) high: Option<Head>,
}

#[derive(Serialize, Deserialize)]
struct StateFile {
    v: u32,
    cid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    genesis: Option<String>,
    #[serde(default)]
    ctr_floor: u64,
    #[serde(default)]
    sent: BTreeMap<String, u64>,
    /// conv → 签名者 fpr（hex）→ 最大 ctr。
    #[serde(default)]
    recv: BTreeMap<String, BTreeMap<String, u64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    roster_acc: Option<HighFile>,
}

#[derive(Serialize, Deserialize)]
struct HighFile {
    n: u32,
    h: String,
}

fn hex32(s: &str) -> Result<[u8; 32], String> {
    let mut b = [0u8; 32];
    hex::decode_to_slice(s, &mut b).map_err(|e| format!("{s:?}：{e}"))?;
    Ok(b)
}

impl State {
    pub(crate) fn new(cid: &str) -> State {
        State { cid: cid.to_owned(), ..State::default() }
    }

    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut recv: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
        for ((conv, f), ctr) in &self.recv {
            recv.entry(conv.clone()).or_default().insert(f.to_hex(), *ctr);
        }
        let f = StateFile {
            v: VERSION,
            cid: self.cid.clone(),
            genesis: self.genesis.map(hex::encode),
            ctr_floor: self.ctr_floor,
            sent: self.sent.iter().map(|(k, v)| (k.clone(), *v)).collect(),
            recv,
            roster_acc: self.high.map(|h| HighFile { n: h.n, h: hex::encode(h.h) }),
        };
        serde_json::to_vec(&f).expect("状态一定能编成 JSON")
    }

    pub(crate) fn from_bytes(b: &[u8]) -> Result<State, String> {
        let f: StateFile = serde_json::from_slice(b).map_err(|e| e.to_string())?;
        if f.v != VERSION {
            return Err(format!("状态文件版本 {} 和当前支持的 {VERSION} 不一致，不读：较旧的要重新配对，较新的请升级 pamesh", f.v));
        }
        let mut recv = HashMap::new();
        for (conv, m) in f.recv {
            for (fpr, ctr) in m {
                recv.insert((conv.clone(), Fpr(hex32(&fpr)?)), ctr);
            }
        }
        Ok(State {
            cid: f.cid,
            genesis: f.genesis.as_deref().map(hex32).transpose()?,
            ctr_floor: f.ctr_floor,
            sent: f.sent.into_iter().collect(),
            recv,
            high: f.roster_acc.map(|h| hex32(&h.h).map(|x| Head { n: h.n, h: x })).transpose()?,
        })
    }
}

/// 只在内存里的状态（测试、浏览器端、调用方自己管落盘时用）。克隆出来的句柄共享同一份数据。
#[derive(Clone, Default)]
pub struct MemStore(Arc<Mutex<MemInner>>);

#[derive(Default)]
struct MemInner {
    state: Option<Vec<u8>>,
    fail: bool,
    saves: u64,
}

impl MemStore {
    pub fn new() -> MemStore {
        MemStore::default()
    }
    /// 最近一次保存的内容。
    pub fn get(&self) -> Option<Vec<u8>> {
        self.0.lock().expect("MemStore 锁").state.clone()
    }
    /// 让之后的 `save` 都失败（测试落盘出错的路径）。
    pub fn set_fail(&self, fail: bool) {
        self.0.lock().expect("MemStore 锁").fail = fail;
    }
    /// 成功保存的次数（看落盘有多频繁）。
    pub fn saves(&self) -> u64 {
        self.0.lock().expect("MemStore 锁").saves
    }
}

impl StateStore for MemStore {
    fn save(&mut self, state: &[u8]) -> io::Result<()> {
        let mut g = self.0.lock().expect("MemStore 锁");
        if g.fail {
            return Err(io::Error::other("MemStore：设成了失败"));
        }
        g.state = Some(state.to_vec());
        g.saves += 1;
        Ok(())
    }
}

#[cfg(test)]
type SyncDirErr = (fn() -> io::Error, Option<&'static str>);

#[cfg(test)]
std::thread_local! {
    /// 测试注入目录 fsync 的错误：第二项给了文件名，就只在写这个文件之后注入；`None` 每次都注入。
    static TEST_SYNC_DIR_ERR: std::cell::Cell<Option<SyncDirErr>> = const { std::cell::Cell::new(None) };
    /// 测试注入 link 身份文件之后删临时文件的错误：注入时不删，临时文件留在目录里（和真删不掉一样）。
    static TEST_REMOVE_TMP_ERR: std::cell::Cell<Option<fn() -> io::Error>> = const { std::cell::Cell::new(None) };
}

/// 之后每次目录 fsync 都报 `f()`；`None` 撤掉。
#[cfg(test)]
pub(crate) fn set_test_sync_dir_err(f: Option<fn() -> io::Error>) {
    TEST_SYNC_DIR_ERR.set(f.map(|f| (f, None)));
}

/// 只在写 `file`（`state.json` / `identity.json`）之后的目录 fsync 报 `f()`；用 `set_test_sync_dir_err(None)` 撤掉。
#[cfg(test)]
pub(crate) fn set_test_sync_dir_err_after(file: &'static str, f: fn() -> io::Error) {
    TEST_SYNC_DIR_ERR.set(Some((f, Some(file))));
}

#[cfg(test)]
pub(crate) fn set_test_remove_tmp_err(f: Option<fn() -> io::Error>) {
    TEST_REMOVE_TMP_ERR.set(f);
}

/// fsync 目录，让刚 rename / link 出来的 `written` 的目录项落盘。
fn sync_dir(dir: &Path, #[cfg_attr(not(test), allow(unused_variables))] written: &Path) -> io::Result<()> {
    #[cfg(test)]
    if let Some((mk, only)) = TEST_SYNC_DIR_ERR.get()
        && only.is_none_or(|n| written.file_name() == Some(std::ffi::OsStr::new(n)))
    {
        return Err(mk());
    }
    File::open(dir)?.sync_all()
}

/// 删掉 link 之后的临时文件。已经不在了不算错。
fn remove_tmp(tmp: &Path) -> io::Result<()> {
    #[cfg(test)]
    if let Some(mk) = TEST_REMOVE_TMP_ERR.get() {
        return Err(mk());
    }
    match fs::remove_file(tmp) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}

/// 目录 fsync 报的是「文件系统不支持」，不是真出错。按 `io::ErrorKind` 判：EINVAL 是 `InvalidInput`、ENOSYS 是
/// `Unsupported`。ENOTSUP / EOPNOTSUPP 标准库不一定映射成 `Unsupported`（macOS 上两者的值不同，ENOTSUP 映射成 `Uncategorized`；
/// 老一些的标准库连 EOPNOTSUPP 也不映射），这两个用 `libc` 常量按本平台的值比，不手写 errno 数字（各平台的数字不一样）。
fn is_dir_sync_unsupported(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput)
        || e.raw_os_error().is_some_and(|c| c == libc::ENOTSUP || c == libc::EOPNOTSUPP)
}

/// 建身份（[`create_member_with_warnings`]、[`create_first_device_with_warnings`]）的结果，带着建好之后的落盘告警。
///
/// `warnings` 不空时身份和状态都已经建好、照常能用（恢复密钥照常交给用户），只是事后的落盘出了问题，要让人知道：
/// - link 身份文件之后删临时文件失败：目录里多一份私钥（`identity.json` 的硬链接，0600），下次拿目录锁时清掉；
/// - link 身份文件之后目录 fsync 失败：断电可能丢掉 `identity.json` 的目录项（之后打开会报没有身份，要重建）；
/// - 文件系统不支持目录 fsync（只报一次）。
#[derive(Debug)]
#[non_exhaustive]
pub struct Created<T> {
    pub value: T,
    pub warnings: Vec<io::Error>,
}

/// 单独存储名册高水位（`roster_high.json`）的持久层抽象，由 [`crate::SharedRoster`] 独占单写。
pub trait HighWaterStore: Send + Sync {
    fn load(&self) -> io::Result<Option<Head>>;
    fn save(&self, genesis: [u8; 32], head: Head) -> io::Result<()>;
    fn take_warning(&self) -> Option<io::Error> {
        None
    }
}

#[derive(Serialize, Deserialize)]
struct RosterHighFile {
    v: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    genesis: Option<String>,
    n: u32,
    h: String,
}

impl RosterHighFile {
    fn to_bytes(genesis: [u8; 32], head: Head) -> Vec<u8> {
        let f = RosterHighFile { v: VERSION, genesis: Some(hex::encode(genesis)), n: head.n, h: hex::encode(head.h) };
        serde_json::to_vec(&f).expect("高水位一定能编成 JSON")
    }

    fn parse(b: &[u8], expect_genesis: Option<[u8; 32]>) -> Result<Head, String> {
        let f: RosterHighFile = serde_json::from_slice(b).map_err(|e| e.to_string())?;
        if f.v != VERSION {
            return Err(format!("roster_high 版本 {}（期望 {VERSION}）", f.v));
        }
        if let (Some(exp), Some(got_s)) = (expect_genesis, f.genesis.as_deref()) {
            let got = hex32(got_s)?;
            if got != exp {
                return Err("roster_high.json 的 genesis 与当前名册不一致".into());
            }
        }
        Ok(Head { n: f.n, h: hex32(&f.h)? })
    }
}

/// 内存版高水位存储（测试与纯内存共享名册使用）。
#[derive(Clone, Default)]
pub struct MemHighWaterStore(Arc<Mutex<MemHighInner>>);

#[derive(Default)]
struct MemHighInner {
    head: Option<Head>,
    genesis: Option<[u8; 32]>,
    fail: bool,
    saves: u64,
}

impl MemHighWaterStore {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_head(head: Head) -> Self {
        let s = Self::new();
        s.0.lock().expect("MemHighWaterStore 锁").head = Some(head);
        s
    }
    pub fn get(&self) -> Option<Head> {
        self.0.lock().expect("MemHighWaterStore 锁").head
    }
    pub fn set_fail(&self, fail: bool) {
        self.0.lock().expect("MemHighWaterStore 锁").fail = fail;
    }
    pub fn saves(&self) -> u64 {
        self.0.lock().expect("MemHighWaterStore 锁").saves
    }
}

impl HighWaterStore for MemHighWaterStore {
    fn load(&self) -> io::Result<Option<Head>> {
        Ok(self.0.lock().expect("MemHighWaterStore 锁").head)
    }

    fn save(&self, genesis: [u8; 32], head: Head) -> io::Result<()> {
        let mut g = self.0.lock().expect("MemHighWaterStore 锁");
        if g.fail {
            return Err(io::Error::other("MemHighWaterStore：设成了失败"));
        }
        g.genesis = Some(genesis);
        g.head = Some(head);
        g.saves += 1;
        Ok(())
    }
}

/// 文件版高水位单写者（`roster_high.json`，0600 + `O_NOFOLLOW` + temp/fsync/rename）。
pub struct HighWaterFile {
    path: PathBuf,
    expect_genesis: Option<[u8; 32]>,
    _lock: Option<File>,
    warn: Mutex<(bool, Option<io::Error>)>,
}

impl HighWaterFile {
    /// 绑定指定 `roster_high.json` 路径（外层已持锁或单写者持有）。
    pub fn new(path: PathBuf, expect_genesis: Option<[u8; 32]>) -> Self {
        Self { path, expect_genesis, _lock: None, warn: Mutex::new((false, None)) }
    }

    /// 在独立共享目录里打开 `roster_high.json`（创建 0700 目录并持有独占目录锁，防多进程并发写）。
    pub fn open_dir(dir: &Path, expect_genesis: Option<[u8; 32]>) -> Result<Self, StoreError> {
        mkdir(dir)?;
        let lock = lock_dir(dir)?;
        clean_tmp(dir)?;
        Ok(Self { path: dir.join(FILE_ROSTER_HIGH), expect_genesis, _lock: Some(lock), warn: Mutex::new((false, None)) })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl HighWaterFile {
    pub(crate) fn save_strict(&self, genesis: [u8; 32], head: Head) -> io::Result<()> {
        let data = RosterHighFile::to_bytes(genesis, head);
        write_file(&self.path, &data, false)?.dir_sync.filter(|e| !is_dir_sync_unsupported(e)).map_or(Ok(()), Err)
    }
}

impl HighWaterStore for HighWaterFile {
    fn load(&self) -> io::Result<Option<Head>> {
        let Some(b) = read_opt_io(&self.path)? else { return Ok(None) };
        let h = RosterHighFile::parse(&b, self.expect_genesis).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok(Some(h))
    }

    fn save(&self, genesis: [u8; 32], head: Head) -> io::Result<()> {
        let data = RosterHighFile::to_bytes(genesis, head);
        if let Some(e) = write_file(&self.path, &data, false)?.dir_sync {
            let mut g = self.warn.lock().expect("HighWaterFile 告警锁");
            if is_dir_sync_unsupported(&e) {
                if !g.0 {
                    g.0 = true;
                    g.1 = Some(io::Error::new(e.kind(), format!("文件系统不支持目录 fsync（只报一次）：{e}")));
                }
            } else {
                g.1 = Some(e);
            }
        }
        Ok(())
    }

    fn take_warning(&self) -> Option<io::Error> {
        self.warn.lock().expect("HighWaterFile 告警锁").1.take()
    }
}

/// 成员目录：拿着目录锁，状态写 `state.json`。drop 时放锁。
pub struct DirStore {
    dir: PathBuf,
    _lock: File,
    dir_sync_unsupported_logged: bool,
    pending_warn: Option<io::Error>,
}

impl StateStore for DirStore {
    fn save(&mut self, state: &[u8]) -> io::Result<()> {
        // rename 成功后磁盘已是新状态：目录 fsync 失败只记告警（交给 MemberSession 发 StateError），不当失败回滚内存
        if let Some(e) = write_file(&self.dir.join(FILE_STATE), state, false)?.dir_sync {
            if is_dir_sync_unsupported(&e) {
                if !self.dir_sync_unsupported_logged {
                    self.dir_sync_unsupported_logged = true;
                    self.pending_warn = Some(io::Error::new(e.kind(), format!("文件系统不支持目录 fsync（只报一次）：{e}")));
                }
            } else {
                self.pending_warn = Some(e);
            }
        }
        Ok(())
    }

    fn take_warning(&mut self) -> Option<io::Error> {
        self.pending_warn.take()
    }
}

pub fn identity_path(dir: &Path) -> PathBuf {
    dir.join(FILE_IDENTITY)
}

fn lock_dir(dir: &Path) -> Result<File, StoreError> {
    let f = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dir.join(FILE_LOCK))?;
    match f.try_lock() {
        Ok(()) => Ok(f),
        Err(fs::TryLockError::WouldBlock) => Err(StoreError::Locked(dir.to_owned())),
        Err(fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

fn mkdir(dir: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(dir)
}

fn is_our_tmp(name: &str) -> bool {
    let id_pfx = format!(".{FILE_IDENTITY}.tmp");
    let st_pfx = format!(".{FILE_STATE}.tmp");
    let hw_pfx = format!(".{FILE_ROSTER_HIGH}.tmp");
    let tail = name.strip_prefix(&id_pfx).or_else(|| name.strip_prefix(&st_pfx)).or_else(|| name.strip_prefix(&hw_pfx));
    tail.is_some_and(|h| h.len() == 16 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// 清掉上次进程崩溃残留的 `.identity.json.tmp<16位hex>`、`.state.json.tmp<16位hex>`（必须在持有目录锁后调用）。
/// 同目录里别的客户端文件（游标、出箱等）及非普通文件不动。
fn clean_tmp(dir: &Path) -> io::Result<()> {
    for ent in fs::read_dir(dir)? {
        let ent = ent?;
        let name = ent.file_name();
        if name.to_str().is_some_and(is_our_tmp) && ent.file_type().is_ok_and(|t| !t.is_dir()) {
            match fs::remove_file(ent.path()) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

/// [`write_file`] 的 rename / link 已经成功之后出的错：这时目标文件已经就位，由调用方按所在的步骤决定报错还是告警。
#[derive(Debug)]
struct Written {
    /// link 之后删临时文件失败（只有 `no_clobber`）：临时文件是目标的硬链接，下次拿目录锁时 `clean_tmp` 删掉。
    tmp_left: Option<io::Error>,
    /// 目录 fsync 失败：rename / link 的目录项可能还没落盘。
    dir_sync: Option<io::Error>,
}

/// 写到同目录的随机名临时文件（0600）、fsync，再 rename 过去；`no_clobber` 时改用 hard link：目标已存在就失败。
/// rename / link 失败返回 `Err`（临时文件删掉）；成功之后删临时文件、fsync 目录出的错放在 [`Written`] 里返回。
fn write_file(path: &Path, data: &[u8], no_clobber: bool) -> io::Result<Written> {
    if !no_clobber
        && let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "拒绝覆盖符号链接"));
    }
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    mkdir(dir)?;
    let mut rnd = [0u8; 8];
    random_bytes(&mut rnd);
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let tmp = dir.join(format!(".{name}.tmp{}", hex::encode(rnd)));
    let res = (|| {
        let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        if no_clobber { fs::hard_link(&tmp, path) } else { fs::rename(&tmp, path) }
    })();
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    let tmp_left = if no_clobber {
        remove_tmp(&tmp)
            .err()
            .map(|e| io::Error::new(e.kind(), format!("删不掉临时文件 {}（它是 {name} 的硬链接，下次拿目录锁时清掉）：{e}", tmp.display())))
    } else {
        None
    };
    Ok(Written { tmp_left, dir_sync: sync_dir(dir, path).err() })
}

/// 原子写 0600 文件（`O_NOFOLLOW` + 同目录随机临时文件 + `fsync` + `rename` + 目录 `fsync`）。
pub(crate) fn write_0600_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    write_file(path, data, false)?.dir_sync.filter(|e| !is_dir_sync_unsupported(e)).map_or(Ok(()), Err)
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct IdentityFile {
    #[zeroize(skip)]
    v: u32,
    cid: String,
    sig_seed: String,
    kex_secret: String,
}

/// `identity.json` 最长不超过 ~260 字节（64 字节 cid + 两段 64 字节 hex），预留 512 字节避免 `serde_json::to_vec` 从 128 扩容留下私钥旧副本。
const IDENTITY_JSON_CAP: usize = 512;
/// `identity.json` 安全只读大小上限（4 KiB）。
const IDENTITY_MAX_BYTES: u64 = 4096;
/// `state.json` / `roster_high.json` 安全只读大小上限（16 MiB）。
const STATE_MAX_BYTES: u64 = 16 * 1024 * 1024;

fn save_identity(path: &Path, id: &Identity) -> Result<Written, StoreError> {
    let (seed, kex) = id.secret_bytes();
    let f = IdentityFile { v: VERSION, cid: id.cid().to_owned(), sig_seed: hex::encode(&seed[..]), kex_secret: hex::encode(&kex[..]) };
    let mut b = Zeroizing::new(Vec::with_capacity(IDENTITY_JSON_CAP));
    serde_json::to_writer(&mut *b, &f).expect("身份一定能编成 JSON");
    debug_assert_eq!(b.capacity(), IDENTITY_JSON_CAP);
    match write_file(path, &b, true) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(StoreError::IdentityExists(path.to_owned())),
        Err(e) => Err(e.into()),
        Ok(w) => Ok(w),
    }
}

fn fs_sec_to_io(err: FsSecError) -> io::Error {
    match err {
        FsSecError::Io { source, .. } => source,
        FsSecError::PermissionsTooWide { .. } => io::Error::new(io::ErrorKind::PermissionDenied, err.to_string()),
        other => io::Error::new(io::ErrorKind::InvalidInput, other.to_string()),
    }
}

fn load_identity(path: &Path) -> Result<Identity, StoreError> {
    let b = match read_secret_bytes_0600(path, IDENTITY_MAX_BYTES) {
        Ok(b) => b,
        Err(e) if e.is_not_found() => return Err(StoreError::NoIdentity(path.to_owned())),
        Err(e) => return Err(StoreError::Io(fs_sec_to_io(e))),
    };
    let f: IdentityFile = serde_json::from_slice(&b).map_err(|e| StoreError::IdentityFormat(e.to_string()))?;
    if f.v != VERSION {
        return Err(StoreError::IdentityFormat(format!("版本 {}（当前是 {VERSION}）", f.v)));
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    let mut kex = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(&f.sig_seed, &mut seed[..]).map_err(|_| StoreError::IdentityFormat("sig_seed".into()))?;
    hex::decode_to_slice(&f.kex_secret, &mut kex[..]).map_err(|_| StoreError::IdentityFormat("kex_secret".into()))?;
    Identity::from_secret(&f.cid, &seed, &kex).map_err(|e: KeyError| StoreError::IdentityFormat(e.to_string()))
}

fn read_opt_io(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match read_regular_bytes_bounded(path, STATE_MAX_BYTES) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.is_not_found() => Ok(None),
        Err(e) => Err(fs_sec_to_io(e)),
    }
}

pub(crate) fn read_opt(path: &Path) -> Result<Option<Vec<u8>>, StoreError> {
    read_opt_io(path).map_err(Into::into)
}

/// 在 dir 里生成身份：拿着目录锁，**先写状态、再写身份**（身份用 link 创建、不覆盖）。
/// 崩在中间只会留下「有状态、没身份」，下次能重来；不会留下「有身份、没状态」（那被当成状态丢失）。
/// 已有身份不动；已经钉住了创世的状态（身份却不在了）只有 init（`overwrite_pinned`）才覆盖。
///
/// 目录 fsync 失败分两步处理：
/// - 写状态之后：除了「不支持」，照旧报错中止。这时身份还没 link、恢复密钥还没交出去，中止是安全的，重跑能覆盖；
///   不中止就去 link 身份的话，断电可能只留下身份文件、状态文件的目录项丢了，下次打开报 StateLost。
/// - link 身份之后：身份已经在磁盘上，报错会让调用方丢掉恢复密钥、重跑又报 IdentityExists，所以不回滚；
///   目录 fsync 失败和删临时文件失败都放进 [`Created::warnings`] 交给调用方（不再悄悄吞掉）。
fn create_in(
    dir: &Path,
    cid: &str,
    overwrite_pinned: bool,
    mk_state: impl FnOnce(&Identity) -> State,
) -> Result<Created<Identity>, StoreError> {
    if !valid_cid(cid) {
        return Err(StoreError::BadCid);
    }
    mkdir(dir)?;
    let _lock = lock_dir(dir)?;
    clean_tmp(dir)?;
    match fs::symlink_metadata(identity_path(dir)) {
        Ok(_) => return Err(StoreError::IdentityExists(dir.to_owned())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    if !overwrite_pinned && let Some(b) = read_opt(&dir.join(FILE_STATE))? {
        // 读不懂的状态也不覆盖（可能是别的版本钉住过名册的）：要人来决定
        match State::from_bytes(&b) {
            Ok(st) if st.genesis.is_none() => {}
            Ok(_) => return Err(StoreError::PinnedWithoutIdentity(dir.to_owned())),
            Err(e) => return Err(StoreError::StateFormat(e)),
        }
    }
    let id = Identity::generate(cid).map_err(|_| StoreError::BadCid)?;
    let mut warnings = Vec::new();
    let unsupported = |e: io::Error| io::Error::new(e.kind(), format!("文件系统不支持目录 fsync（只报一次）：{e}"));
    let st = write_file(&dir.join(FILE_STATE), &mk_state(&id).to_bytes(), false)?;
    let mut unsupported_noted = false;
    if let Some(e) = st.dir_sync {
        if !is_dir_sync_unsupported(&e) {
            return Err(e.into());
        }
        unsupported_noted = true;
        warnings.push(unsupported(e));
    }
    let w = save_identity(&identity_path(dir), &id)?;
    warnings.extend(w.tmp_left);
    if let Some(e) = w.dir_sync {
        if !is_dir_sync_unsupported(&e) {
            warnings.push(io::Error::new(e.kind(), format!("身份文件 link 之后目录 fsync 失败（身份已经建好、不回滚）：{e}")));
        } else if !unsupported_noted {
            warnings.push(unsupported(e));
        }
    }
    Ok(Created { value: id, warnings })
}

/// 在 dir 里生成新身份和空状态（还没钉住创世），给配对（join）或自举用。dir 里已有身份就报错。
/// 建好之后的落盘告警（见 [`Created`]）在返回值里，调用方要给人看。
pub fn create_member_with_warnings(dir: &Path, cid: &str) -> Result<Created<Identity>, StoreError> {
    create_in(dir, cid, false, |_| State::new(cid))
}

/// 同 [`create_member_with_warnings`]，但不要建好之后的落盘告警（丢掉）。要让人知道这些告警的调用方用前者。
pub fn create_member(dir: &Path, cid: &str) -> Result<Identity, StoreError> {
    create_member_with_warnings(dir, cid).map(|c| c.value)
}

/// 在 dir 里生成第一台 device 的身份、恢复密钥和创世，并把创世钉住（还没发到 Hub）。
/// 恢复密钥只在返回值里：调用方先给用户看、等用户确认存好再发创世，任何时候都不写进文件或日志。
/// 建好之后的落盘告警（见 [`Created`]）也在返回值里：有告警时身份照样建好了，恢复密钥照常交给用户。
pub fn create_first_device_with_warnings(
    dir: &Path,
    cid: &str,
    now_ms: i64,
) -> Result<Created<(Identity, RecoveryKey, Entry)>, StoreError> {
    let rk = RecoveryKey::generate();
    let mut g = None;
    let c = create_in(dir, cid, true, |id| {
        let e = Entry::genesis(id, &rk, now_ms);
        let st = State { genesis: Some(e.hash()), ..State::new(cid) };
        g = Some(e);
        st
    })?;
    Ok(Created { value: (c.value, rk, g.expect("create_in 成功时一定调过 mk_state")), warnings: c.warnings })
}

/// 同 [`create_first_device_with_warnings`]，但不要建好之后的落盘告警（丢掉）。要让人知道这些告警的调用方用前者。
pub fn create_first_device(dir: &Path, cid: &str, now_ms: i64) -> Result<(Identity, RecoveryKey, Entry), StoreError> {
    create_first_device_with_warnings(dir, cid, now_ms).map(|c| c.value)
}

/// 打开成员目录：拿锁、读身份和状态（不自动拆分迁移，供低层测试用）。
pub(crate) fn open_dir(dir: &Path) -> Result<(Identity, State, DirStore), StoreError> {
    let lock = lock_dir(dir)?;
    clean_tmp(dir)?;
    let (id, st) = load_member(dir)?;
    Ok((id, st, DirStore { dir: dir.to_owned(), _lock: lock, dir_sync_unsupported_logged: false, pending_warn: None }))
}

/// 读身份和状态（调用方已持目录锁）。
fn load_member(dir: &Path) -> Result<(Identity, State), StoreError> {
    let id = load_identity(&identity_path(dir))?;
    let b = read_opt(&dir.join(FILE_STATE))?.ok_or_else(|| StoreError::StateLost(dir.to_owned()))?;
    let st = State::from_bytes(&b).map_err(StoreError::StateFormat)?;
    if st.cid != id.cid() {
        return Err(StoreError::StateFormat(format!("状态是 {:?} 的，身份是 {:?}", st.cid, id.cid())));
    }
    Ok((id, st))
}

fn load_high(hw_file: &HighWaterFile) -> Result<Option<Head>, StoreError> {
    hw_file.load().map_err(|e| match e.kind() {
        io::ErrorKind::InvalidData => StoreError::StateFormat(e.to_string()),
        _ => StoreError::Io(e),
    })
}

/// 只读打开的成员目录拿着的状态存储：持目录锁，写状态一律报错。处理名册消息不写 `state.json`；要写它的是收信封和发信，
/// 只读打开时按落盘失败处理（信封稍后重来、不交付，发信报错），不会悄悄丢掉改动。
pub(crate) struct ReadOnlyStore {
    _lock: File,
}

impl StateStore for ReadOnlyStore {
    fn save(&mut self, _state: &[u8]) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::PermissionDenied, "成员目录是只读打开的，不写 state.json"))
    }
}

/// 只读打开成员目录：照样拿目录锁（同一身份同时只能一个进程：守护进程开着这个目录时报 [`StoreError::Locked`]），读身份、
/// 状态和 `roster_high.json`，但不改目录里的任何文件（锁文件不在时照常建一个空的）：不清临时文件，旧版
/// `state.json.roster_acc` 不迁移（留在返回的状态里，由调用方只核对不落盘）。
pub(crate) fn open_dir_read_only(dir: &Path) -> Result<(Identity, State, ReadOnlyStore, Option<Head>), StoreError> {
    let lock = lock_dir(dir)?;
    let (id, st) = load_member(dir)?;
    let hw = load_high(&HighWaterFile::new(dir.join(FILE_ROSTER_HIGH), st.genesis))?;
    Ok((id, st, ReadOnlyStore { _lock: lock }, hw))
}

/// 打开成员目录并完成物理分文件迁移（`state.json` 归 `MemberSession`，`roster_high.json` 归 `SharedRoster`）：
/// 若旧 `state.json` 仍含 `roster_acc`，**先**原子写并 `fsync` `roster_high.json`，再清空 `state.json.roster_acc` 单向迁移。
pub(crate) fn open_dir_split(dir: &Path) -> Result<(Identity, State, DirStore, Option<Head>, HighWaterFile), StoreError> {
    let (id, mut st, mut store) = open_dir(dir)?;
    let hw_file = HighWaterFile::new(dir.join(FILE_ROSTER_HIGH), st.genesis);
    let file_hw = load_high(&hw_file)?;
    let effective_hw = match (st.high.take(), file_hw) {
        (Some(legacy), None) => {
            if let Some(g) = st.genesis {
                // 先严格校验并连同父目录 fsync 落盘 roster_high.json，成功后再清空 state.json.roster_acc
                hw_file.save_strict(g, legacy)?;
                store.save(&st.to_bytes())?;
            }
            Some(legacy)
        }
        (Some(legacy), Some(existing)) => {
            if legacy.n == existing.n && legacy.h != existing.h {
                return Err(StoreError::StateFormat("state.json.roster_acc 与 roster_high.json 在同位置哈希不一致（分叉）".into()));
            }
            let best = if legacy.n > existing.n {
                if let Some(g) = st.genesis {
                    hw_file.save_strict(g, legacy)?;
                }
                legacy
            } else {
                existing
            };
            store.save(&st.to_bytes())?;
            Some(best)
        }
        (None, existing) => existing,
    };
    Ok((id, st, store, effective_hw, hw_file))
}

/// 不用成员目录、调用方自己管落盘时的初始状态（交给 [`crate::SharedRoster::open_single_mem`] 或 [`crate::MemberSession::open`]）：
/// 第一台 device 给 init 生成的创世（钉住它），配对或自举的新成员给 `None`。
pub fn new_state(cid: &str, genesis: Option<&Entry>) -> Vec<u8> {
    State { genesis: genesis.map(Entry::hash), ..State::new(cid) }.to_bytes()
}

/// dir 里的成员是否已经钉住了创世（配对完成或 init 过）。
pub fn pinned(dir: &Path) -> Result<bool, StoreError> {
    let b = read_opt(&dir.join(FILE_STATE))?.ok_or_else(|| StoreError::StateLost(dir.to_owned()))?;
    Ok(State::from_bytes(&b).map_err(StoreError::StateFormat)?.genesis.is_some())
}

/// 在已有成员目录 `dir` 里钉住创世（配对完成写回创世；持有目录锁，0600 + fsync 原子写）。
/// 若已钉住相同创世则幂等返回 `Ok(())`；若已钉住不同创世则报 [`StoreError::StateFormat`] 拒绝覆盖。
pub fn pin_genesis_in_dir(dir: &Path, genesis: [u8; 32]) -> Result<(), StoreError> {
    let (_id, mut st, mut store) = open_dir(dir)?;
    if let Some(existing) = st.genesis {
        if existing == genesis {
            return Ok(());
        }
        return Err(StoreError::StateFormat(format!("{} 已钉住不同的创世，拒绝覆盖", dir.display())));
    }
    st.genesis = Some(genesis);
    store.save(&st.to_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod pin_genesis_tests {
    use super::*;

    #[test]
    fn pin_genesis_idempotent_and_rejects_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        create_member(dir.path(), "node-pin").unwrap();
        assert!(!pinned(dir.path()).unwrap());

        let g1 = [0x11u8; 32];
        let g2 = [0x22u8; 32];
        pin_genesis_in_dir(dir.path(), g1).unwrap();
        assert!(pinned(dir.path()).unwrap());

        // 相同创世幂等通过
        pin_genesis_in_dir(dir.path(), g1).unwrap();

        // 不同创世拒绝覆盖
        let err = pin_genesis_in_dir(dir.path(), g2).unwrap_err();
        assert!(matches!(err, StoreError::StateFormat(_)));

        let (_id, st, _store) = open_dir(dir.path()).unwrap();
        assert_eq!(st.genesis, Some(g1));
    }
}

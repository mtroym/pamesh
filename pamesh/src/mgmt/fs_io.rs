//! 文件系统安全原语与受控 CLI 输入输出封装。
//!
//! 目录 `0700`、敏感文件 `O_NOFOLLOW | O_NONBLOCK` + `fstat` `0600` 校验及原子写入全部委托 [`pa_fs_sec`]；
//! 恢复密钥与一次性配对码仅通过 `CliIo::secret_out` 输出，绝不落盘或写入日志。

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use pa_client::Token;
use pa_e2e::{Entry, Identity, RecoveryKey};
use pa_proto::cli_meta::FILE_CLI_META;
use zeroize::Zeroizing;

use crate::error::{PameshError, PameshResult};

/// 令牌与敏感单行输入最大字节数（4 KiB，固定预分配防扩容残留）。
pub const MAX_SECRET_FILE_BYTES: u64 = 4096;
/// 常规 JSON 元数据/状态文件读取上限（256 KiB）。
pub const MAX_META_FILE_BYTES: u64 = 256 << 10;
/// 离线 `init --offline` 暂存的公开无密创世条目文件名（连上空 Hub 后自动补发并清理）。
pub const FILE_PENDING_GENESIS: &str = "genesis.bin";

/// TTY 无回显 RAII 守卫：经 `/dev/tty` 调用 `stty -echo`，退出作用域时恢复回显并补换行。
struct TtyNoEchoGuard<'a> {
    active: bool,
    stderr: &'a mut (dyn Write + Send),
}

impl<'a> TtyNoEchoGuard<'a> {
    fn acquire(is_tty: bool, stderr: &'a mut (dyn Write + Send)) -> Self {
        let active = is_tty && set_tty_echo(false);
        Self { active, stderr }
    }
}

impl Drop for TtyNoEchoGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let _ = set_tty_echo(true);
            let _ = writeln!(self.stderr);
            let _ = self.stderr.flush();
        }
    }
}

fn set_tty_echo(enable: bool) -> bool {
    let Ok(tty) = OpenOptions::new().read(true).write(true).open("/dev/tty") else {
        return false;
    };
    let flag = if enable { "echo" } else { "-echo" };
    for bin in ["/bin/stty", "/usr/bin/stty"] {
        if let Ok(tty_dup) = tty.try_clone()
            && Command::new(bin)
                .env_clear()
                .arg(flag)
                .stdin(tty_dup)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        {
            return true;
        }
    }
    false
}

/// 受控 CLI I/O 句柄：显式隔离普通输出、诊断日志与一次性恢复密钥输出流。
pub struct CliIo<'a> {
    pub stdin: &'a mut (dyn Read + Send),
    pub stdout: &'a mut (dyn Write + Send),
    pub stderr: &'a mut (dyn Write + Send),
    /// 恢复密钥的唯一输出通道（终端走 stdout，测试可单独注入以验证零落盘、零日志泄露）。
    pub secret_out: &'a mut (dyn Write + Send),
    pub stdin_is_tty: bool,
    pub stdout_is_tty: bool,
}

impl<'a> CliIo<'a> {
    /// 读取一行普通输入（逐字节有界读取 ≤ 4096B，去除首尾空白）。
    pub fn read_line(&mut self, prompt: &str) -> PameshResult<String> {
        if self.stdin_is_tty && !prompt.is_empty() {
            let _ = write!(self.stderr, "{prompt}");
            let _ = self.stderr.flush();
        }
        let max_cap = MAX_SECRET_FILE_BYTES as usize;
        let mut buf = Vec::with_capacity(128);
        let mut byte = [0u8; 1];
        let mut saw_any = false;
        loop {
            let n = self.stdin.read(&mut byte).map_err(|e| PameshError::Input(format!("标准输入读不到: {e}")))?;
            if n == 0 {
                if !saw_any {
                    return Err(PameshError::Input("标准输入已结束（EOF）".into()));
                }
                break;
            }
            saw_any = true;
            if byte[0] == b'\n' {
                break;
            }
            if byte[0] == b'\r' {
                continue;
            }
            if buf.len() >= max_cap {
                return Err(PameshError::Input(format!("单行输入超过 {max_cap} 字节安全上限")));
            }
            buf.push(byte[0]);
        }
        let s = std::str::from_utf8(&buf).map_err(|_| PameshError::Input("输入包含非 UTF-8 字节".into()))?;
        Ok(s.trim().to_owned())
    }

    /// 读取一行敏感输入（恢复密钥或配对码）：固定预分配上限 4096B，TTY 下自动关闭回显。
    pub fn read_secret(&mut self, prompt: &str) -> PameshResult<Zeroizing<String>> {
        if self.stdin_is_tty && !prompt.is_empty() {
            let _ = write!(self.stderr, "{prompt}");
            let _ = self.stderr.flush();
        }
        let max_cap = MAX_SECRET_FILE_BYTES as usize;
        let mut raw = Zeroizing::new(Vec::<u8>::with_capacity(max_cap));
        let mut byte = Zeroizing::new([0u8; 1]);
        let mut saw_any = false;
        {
            let _no_echo = TtyNoEchoGuard::acquire(self.stdin_is_tty, self.stderr);
            loop {
                let n = self.stdin.read(&mut byte[..]).map_err(|e| PameshError::Input(format!("标准输入读不到: {e}")))?;
                if n == 0 {
                    if !saw_any {
                        return Err(PameshError::Input("标准输入已结束（EOF）".into()));
                    }
                    break;
                }
                saw_any = true;
                if byte[0] == b'\n' {
                    break;
                }
                if byte[0] == b'\r' {
                    continue;
                }
                if raw.len() >= max_cap {
                    return Err(PameshError::Input(format!("敏感输入超过 {max_cap} 字节安全上限")));
                }
                raw.push(byte[0]);
            }
        }
        let text = std::str::from_utf8(&raw).map_err(|_| PameshError::Input("敏感输入包含非 UTF-8 字节".into()))?;
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(PameshError::Input("输入为空".into()));
        }
        let mut out = Zeroizing::new(String::with_capacity(trimmed.len()));
        out.push_str(trimmed);
        Ok(out)
    }

    /// 普通交互确认；`auto_yes == true` 时跳过提示。
    pub fn confirm(&mut self, question: &str, auto_yes: bool) -> PameshResult<()> {
        if auto_yes {
            return Ok(());
        }
        self.confirm_always(question)
    }

    /// 不可由 `--yes` 跳过的强确认（用于确认用户已保存离线恢复密钥）。
    pub fn confirm_always(&mut self, question: &str) -> PameshResult<()> {
        let prompt = format!("{question} 输入 yes 确认：");
        let ans = self.read_line(&prompt)?;
        if ans != "yes" {
            return Err(PameshError::Cancelled("没有确认，什么都没改".into()));
        }
        Ok(())
    }

    /// 受控输出一次恢复密钥到 `secret_out`（绝不写入日志、stderr 或文件）。
    pub fn emit_recovery_key_once(&mut self, label: &str, key_id: &str, rk: &RecoveryKey) -> PameshResult<()> {
        let text = rk.to_text();
        writeln!(
            self.secret_out,
            "{label}（指纹 {key_id}，只显示这一次；请抄录或存进离线密码管理器，切勿落盘或写进日志）：\n\n    {}\n",
            *text
        )?;
        self.secret_out.flush()?;
        if !self.stdout_is_tty {
            let _ = writeln!(self.stderr, "注意：输出目标不是终端，密钥已写入重定向流（文件/管道）。妥善保存后请立即清除副本。");
        }
        Ok(())
    }

    /// 受控输出一次性配对码到 `secret_out`（绝不混入 `--json` stdout 或写入日志）。
    pub fn emit_pair_code_once(&mut self, ttl: &str, code_text: &str, fpr_short: &str, cid: &str, kind: &str) -> PameshResult<()> {
        writeln!(
            self.secret_out,
            "请在已配对设备上运行 `pamesh pair accept` 并粘贴以下一次性配对码（有效期 {ttl}，勿发到聊天群）：\n\n{code_text}\n\n本机指纹：{fpr_short}（cid={cid}，申请={kind}）。"
        )?;
        self.secret_out.flush()?;
        if !self.stdout_is_tty {
            let _ = writeln!(self.stderr, "注意：配对码已输出至隔离流，正在等待已配对设备确认加入…");
        }
        Ok(())
    }
}

/// 优先从 `--recovery-key-file`（严格 `0600` 常规文件，拒符号链接）读取恢复/组/人密钥，否则从 `stdin` 读。
pub fn read_recovery_secret(file_opt: Option<&Path>, io: &mut CliIo<'_>, prompt: &str) -> PameshResult<Zeroizing<String>> {
    if let Some(path) = file_opt {
        let raw = read_secret_file_0600(path, MAX_SECRET_FILE_BYTES)?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(PameshError::InvalidArg(format!("密钥文件 {} 为空", path.display())));
        }
        let mut out = Zeroizing::new(String::with_capacity(trimmed.len()));
        out.push_str(trimmed);
        return Ok(out);
    }
    io.read_secret(prompt)
}

/// 预检 `--recovery-key-out` 目标路径：拒绝空路径、`.`/`..`、符号链接与已存在文件（防止静默覆盖既有密钥）。
pub fn precheck_recovery_out_path(path: &Path) -> PameshResult<()> {
    if path.as_os_str().is_empty() || path.file_name().is_none() {
        return Err(PameshError::InvalidArg("--recovery-key-out 须指定具体文件名路径".into()));
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        match fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(PameshError::InsecureFile(format!("拒绝向符号链接父目录写入密钥：{}", parent.display())));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(PameshError::io(format!("检查父目录 {}", parent.display()), e)),
        }
    }
    match fs::symlink_metadata(path) {
        Ok(_) => Err(PameshError::InsecureFile(format!("拒绝覆盖已存在的恢复密钥文件：{}", path.display()))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(PameshError::io(format!("检查目标路径 {}", path.display()), e)),
    }
}

/// 以 `O_CREAT | O_EXCL | 0600` 原子新建恢复密钥文件（绝不覆盖或跟随符号链接）。
pub fn write_recovery_key_0600_new(path: &Path, rk: &RecoveryKey) -> PameshResult<()> {
    precheck_recovery_out_path(path)?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty() && *p != Path::new("."))
        && let Err(e) = fs::symlink_metadata(parent)
        && e.kind() == io::ErrorKind::NotFound
    {
        let _ = pa_fs_sec::ensure_dir_0700(parent)?;
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| PameshError::io(format!("新建 0600 密钥文件 {}", path.display()), e))?;
    let write_res: PameshResult<()> = (|| {
        let text = rk.to_text();
        f.write_all(text.as_bytes()).map_err(|e| PameshError::io(format!("写入密钥文件 {}", path.display()), e))?;
        f.write_all(b"\n").map_err(|e| PameshError::io(format!("写入密钥文件 {}", path.display()), e))?;
        f.sync_all().map_err(|e| PameshError::io(format!("刷盘密钥文件 {}", path.display()), e))?;
        Ok(())
    })();
    if let Err(e) = write_res {
        drop(f);
        let _ = fs::remove_file(path);
        return Err(e);
    }
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    pa_fs_sec::sync_parent_dir(parent)?;
    Ok(())
}

/// 根据是否指定 `--recovery-key-out` 安全落盘 `0600` 文件或输出到终端并要求强确认。
pub fn emit_or_write_recovery_key(
    out_path: Option<&Path>,
    label: &str,
    key_id: &str,
    rk: &RecoveryKey,
    confirm_msg: &str,
    io: &mut CliIo<'_>,
) -> PameshResult<()> {
    if let Some(path) = out_path {
        write_recovery_key_0600_new(path, rk)?;
        let _ = writeln!(io.stderr, "{label}（指纹 {key_id}）已写入 0600 文件：{}", path.display());
        return Ok(());
    }
    io.emit_recovery_key_once(label, key_id, rk)?;
    io.confirm_always(confirm_msg)
}

/// 校验并创建 `0700` 状态目录（拒绝符号链接，已存在时收紧至 `0700`）。
pub fn ensure_dir_0700(dir: &Path) -> PameshResult<PathBuf> {
    pa_fs_sec::ensure_dir_0700(dir).map_err(Into::into)
}

/// 校验路径指向已存在的常规文件且非符号链接。
pub fn check_regular_no_symlink(path: &Path) -> PameshResult<()> {
    pa_fs_sec::check_regular_no_symlink(path).map_err(Into::into)
}

/// 校验已有状态目录及其关键文件权限（不自动放宽，仅检查，返回告警列表）。
pub fn verify_existing_dir_permissions(dir: &Path) -> PameshResult<Vec<String>> {
    pa_fs_sec::check_dir_0700(dir, false)?;
    let mut warnings = Vec::new();
    for name in ["identity.json", "state.json", pa_e2e::FILE_ROSTER_HIGH, FILE_CLI_META, FILE_PENDING_GENESIS] {
        let p = dir.join(name);
        match open_strict_0600_file(&p) {
            Ok(_) => {}
            Err(e) if e.io_kind() == Some(io::ErrorKind::NotFound) => {}
            Err(e) if e.is_insecure_file() => {
                let msg = e.to_string();
                if name == "identity.json" {
                    return Err(PameshError::InsecureFile(msg));
                }
                warnings.push(msg);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(warnings)
}

/// 使用 `O_NOFOLLOW | O_NONBLOCK` 打开敏感文件并按已打开 fd 的 `fstat` 强校常规文件与 `0600` 权限。
pub fn open_strict_0600_file(path: &Path) -> PameshResult<File> {
    pa_fs_sec::open_strict_0600(path).map_err(Into::into)
}

/// 读取敏感文本文件至 `Zeroizing<String>`（`O_NOFOLLOW | O_NONBLOCK` + `0600`）。
pub fn read_secret_file_0600(path: &Path, max_bytes: u64) -> PameshResult<Zeroizing<String>> {
    pa_fs_sec::read_secret_file_0600(path, max_bytes).map_err(Into::into)
}

/// 读取 Hub 令牌文件（强制 `O_NOFOLLOW` + 常规文件 + `0600` + 长度 ≥ 16）。
pub fn load_token_file(path: &Path) -> PameshResult<Token> {
    let raw = read_secret_file_0600(path, MAX_SECRET_FILE_BYTES)?;
    let trimmed = raw.trim();
    if trimmed.len() < 16 {
        return Err(PameshError::InvalidArg("Hub 令牌长度不足 16 字符".into()));
    }
    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(PameshError::InvalidArg("Hub 令牌含非法空白或控制字符".into()));
    }
    Ok(Token::new(trimmed))
}

/// 读取可选暂存的离线创世条目 `genesis.bin`（`0600` + `O_NOFOLLOW` + 校验条目哈希等于已钉住的 `expected_hash`）。
pub fn read_pending_genesis_bytes(dir: &Path, expected_hash: [u8; 32]) -> PameshResult<Option<Vec<u8>>> {
    let p = dir.join(FILE_PENDING_GENESIS);
    let file = match open_strict_0600_file(&p) {
        Ok(f) => f,
        Err(e) if e.io_kind() == Some(io::ErrorKind::NotFound) => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut bytes = Vec::new();
    file.take(MAX_META_FILE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_META_FILE_BYTES {
        return Err(PameshError::InsecureFile("genesis.bin 超过大小上限".into()));
    }
    let parsed = Entry::parse(&bytes)?;
    if parsed.n() != 0 || parsed.hash() != expected_hash {
        return Err(PameshError::E2e("本地 genesis.bin 与 state.json 钉住的创世哈希不一致".into()));
    }
    Ok(Some(bytes))
}

/// 严格按 `O_NOFOLLOW` + `0600` 校验并原子写入文件，拒绝覆盖符号链接。
pub fn write_file_0600_atomic(path: &Path, data: &[u8]) -> PameshResult<()> {
    pa_fs_sec::atomic_write_0600(path, data).map_err(Into::into)
}

/// 严格校验目录内 `identity.json` 权限为 `0600` 且非符号链接。
pub fn verify_identity_file_0600(dir: &Path) -> PameshResult<()> {
    let id_path = pa_e2e::store::identity_path(dir);
    let _ = open_strict_0600_file(&id_path)?;
    Ok(())
}

/// 严格校验 `0600` + `O_NOFOLLOW` 后从目录加载成员 `Identity`。
pub fn load_identity_strict(dir: &Path) -> PameshResult<Identity> {
    let id_path = pa_e2e::store::identity_path(dir);
    let raw = read_secret_file_0600(&id_path, MAX_SECRET_FILE_BYTES)?;
    #[derive(serde::Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
    struct IdJson {
        #[zeroize(skip)]
        v: u32,
        cid: String,
        sig_seed: String,
        kex_secret: String,
    }
    let parsed: IdJson = serde_json::from_str(&raw).map_err(|e| PameshError::E2e(format!("解析 identity.json 失败: {e}")))?;
    if parsed.v != 2 {
        return Err(PameshError::E2e(format!("不支持的 identity.json 版本: {}", parsed.v)));
    }
    let mut sig_seed = Zeroizing::new([0u8; 32]);
    let mut kex_sec = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(&parsed.sig_seed, &mut *sig_seed).map_err(|_| PameshError::E2e("identity.json sig_seed 格式错误".into()))?;
    hex::decode_to_slice(&parsed.kex_secret, &mut *kex_sec).map_err(|_| PameshError::E2e("identity.json kex_secret 格式错误".into()))?;
    Ok(Identity::from_secret(&parsed.cid, &sig_seed, &kex_sec)?)
}

/// 从已有成员目录读取 `state.json` 里已钉住的 `genesis`。
pub fn read_pinned_genesis(dir: &Path) -> PameshResult<Option<[u8; 32]>> {
    let st_path = dir.join("state.json");
    let raw = match open_strict_0600_file(&st_path) {
        Ok(f) => {
            let mut s = String::new();
            f.take(MAX_META_FILE_BYTES + 1).read_to_string(&mut s)?;
            if s.len() as u64 > MAX_META_FILE_BYTES {
                return Err(PameshError::InsecureFile("state.json 超过大小上限".into()));
            }
            s
        }
        Err(e) if e.io_kind() == Some(io::ErrorKind::NotFound) => return Ok(None),
        Err(e) => return Err(e),
    };
    #[derive(serde::Deserialize)]
    struct StLite {
        #[serde(default)]
        genesis: Option<String>,
    }
    let parsed: StLite = serde_json::from_str(&raw).map_err(|e| PameshError::E2e(format!("解析 state.json 失败: {e}")))?;
    match parsed.genesis {
        Some(h) => {
            let mut out = [0u8; 32];
            hex::decode_to_slice(&h, &mut out).map_err(|_| PameshError::E2e("state.json genesis hex 非法".into()))?;
            Ok(Some(out))
        }
        None => Ok(None),
    }
}

/// 安全移除可能由中断的 `init` 生成的文件，不碰其他无关文件。
pub fn cleanup_init_artifacts(dir: &Path) {
    for name in ["identity.json", "state.json", pa_e2e::FILE_ROSTER_HIGH, FILE_CLI_META, FILE_PENDING_GENESIS, "lock"] {
        let _ = fs::remove_file(dir.join(name));
    }
}

/// 清理终端展示字符串中的控制字符、双向格式字符与行分隔符（防止远端异常内容注入 ANSI 或 Bidi 欺骗序列）。
pub fn sanitize_display(raw: &str) -> String {
    raw.chars()
        .filter(|&c| {
            c == '\t'
                || (!c.is_control()
                    && !matches!(
                        c,
                        '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}' | '\u{2066}'..='\u{2069}' | '\u{feff}'
                    ))
        })
        .collect()
}

//! CLI 秘密输入/输出回归测试：用伪终端和内存合成标记验证恢复密钥、配对码不会进入管道、日志或错误回显。
//! 不在测试里使用真实名册或真实密钥；所有恢复密钥由临时 `init --offline` 现场生成在临时目录中。

#![cfg(feature = "hub")]
#![allow(clippy::unwrap_used)]
#![allow(unsafe_code)]

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tempfile::TempDir;

const TEST_TOKEN: &str = "pamesh-cli-secret-test-token-0123456789";
const SYNTHETIC_CODE: &str = "PA1-SYNTHETIC-SECRET-MARKER-DO-NOT-ECHO-0123456789";
const DOC_HUB: &str = "wss://hub.example.com/hub@198.51.100.1";

struct Pty {
    master: File,
    slave: File,
}

impl Pty {
    fn open() -> Self {
        let mut master: libc::c_int = -1;
        let mut slave: libc::c_int = -1;
        // SAFETY: openpty 在系统调用边界写入两个有效 fd；termios/winsize 传空使用默认设置。
        let rc = unsafe { libc::openpty(&mut master, &mut slave, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) };
        assert_eq!(rc, 0, "openpty 失败：{}", io::Error::last_os_error());
        // SAFETY: 成功的 openpty 返回两个归本函数所有的 fd，交由 File 负责关闭。
        let master = unsafe { File::from_raw_fd(master) };
        // SAFETY: 同上。
        let slave = unsafe { File::from_raw_fd(slave) };
        set_cloexec(master.as_raw_fd());
        set_cloexec(slave.as_raw_fd());
        set_nonblocking(master.as_raw_fd());
        Self { master, slave }
    }

    fn slave_fd(&self) -> RawFd {
        self.slave.as_raw_fd()
    }

    fn drain(&mut self, out: &mut Vec<u8>) {
        let mut buf = [0u8; 1024];
        loop {
            match self.master.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    }

    fn write_input(&mut self, data: &[u8]) {
        let mut off = 0;
        while off < data.len() {
            match self.master.write(&data[off..]) {
                Ok(0) => panic!("pty master 写 0 字节"),
                Ok(n) => off += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(10)),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => panic!("pty master 写入失败：{e}"),
            }
        }
    }
}

fn set_cloexec(fd: RawFd) {
    // SAFETY: fd 来自 openpty 或 stdin；fcntl 仅读写 fd 标志。
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    assert!(flags >= 0, "fcntl F_GETFD 失败：{}", io::Error::last_os_error());
    // SAFETY: 同上。
    let rc = unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
    assert!(rc >= 0, "fcntl F_SETFD 失败：{}", io::Error::last_os_error());
}

fn set_nonblocking(fd: RawFd) {
    // SAFETY: fd 来自 openpty；fcntl 只操作文件状态标志。
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    assert!(flags >= 0, "fcntl F_GETFL 失败：{}", io::Error::last_os_error());
    // SAFETY: 同上。
    let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    assert!(rc >= 0, "fcntl F_SETFL 失败：{}", io::Error::last_os_error());
}

fn termios_of(fd: RawFd) -> libc::termios {
    // SAFETY: termios 是普通 C 结构，零初始化后由 tcgetattr 填充。
    let mut term = unsafe { std::mem::zeroed::<libc::termios>() };
    // SAFETY: fd 是有效的 pty slave；tcgetattr 写入 term。
    let rc = unsafe { libc::tcgetattr(fd, &mut term) };
    assert_eq!(rc, 0, "tcgetattr 失败：{}", io::Error::last_os_error());
    term
}

fn echo_enabled(fd: RawFd) -> bool {
    termios_of(fd).c_lflag & libc::ECHO != 0
}

fn set_echo(fd: RawFd, enable: bool) {
    let mut term = termios_of(fd);
    if enable {
        term.c_lflag |= libc::ECHO;
    } else {
        term.c_lflag &= !libc::ECHO;
    }
    // SAFETY: fd 是有效的 pty slave；tcsetattr 立即应用 term。
    let rc = unsafe { libc::tcsetattr(fd, libc::TCSANOW, &term) };
    assert_eq!(rc, 0, "tcsetattr 失败：{}", io::Error::last_os_error());
}

fn lflag_of(fd: RawFd) -> libc::tcflag_t {
    termios_of(fd).c_lflag
}

fn set_controlling_tty(cmd: &mut Command, ctty_slave_fd: Option<RawFd>) {
    // SAFETY: pre_exec 只在 fork 后 exec 前运行；闭包仅调用异步信号安全的 setsid/ioctl，不分配或加锁。
    unsafe {
        cmd.pre_exec(move || {
            // SAFETY: setsid 在 fork 后的子进程中创建新会话。
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            if let Some(fd) = ctty_slave_fd {
                // SAFETY: fd 是父进程持有的 pty slave，fork 后仍有效；为新会话设置控制终端。
                if libc::ioctl(fd, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
}

fn pamesh_cmd(home: &Path, args: &[String]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_pamesh"));
    cmd.env_clear()
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_DATA_HOME", home.join("data"))
        .env("TMPDIR", home)
        .env("PAMESH_LOG", "trace")
        .args(args);
    cmd
}

fn run_with_input(mut cmd: Command, input: &str) -> std::process::Output {
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input.as_bytes()).unwrap();
    }
    child.wait_with_output().unwrap()
}

fn spawn_pipe_reader<R: Read + Send + 'static>(mut reader: R) -> (Arc<Mutex<Vec<u8>>>, JoinHandle<()>) {
    let buf = Arc::new(Mutex::new(Vec::new()));
    let sink = buf.clone();
    let handle = thread::spawn(move || {
        let mut chunk = [0u8; 1024];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => sink.lock().unwrap().extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    });
    (buf, handle)
}

fn finish_pipe(buf: Arc<Mutex<Vec<u8>>>, handle: JoinHandle<()>) -> String {
    let _ = handle.join();
    String::from_utf8_lossy(&buf.lock().unwrap()).into_owned()
}

fn buf_contains(buf: &Arc<Mutex<Vec<u8>>>, needle: &str) -> bool {
    String::from_utf8_lossy(&buf.lock().unwrap()).contains(needle)
}

fn wait_until(timeout: Duration, what: &str, mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !check() {
        if Instant::now() >= deadline {
            panic!("等待超时：{what}");
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn wait_exit(child: &mut Child, timeout: Duration) -> ExitStatus {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("子进程退出等待超时");
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn wait_exit_draining_pty(child: &mut Child, pty: &mut Pty, tty_out: &mut Vec<u8>, timeout: Duration) -> ExitStatus {
    wait_exit_draining_ptys(child, &mut [(pty, tty_out)], timeout)
}

/// 等子进程退出，同时一直读走这几个终端的输出。macOS 上会话首进程退出时，内核要等控制终端里的输出被读完才放它走：
/// 不读的话它一直停在退出的半路上，KILL 也杀不掉。所以超时以后也是边读边等它走，不能直接 `wait`。
fn wait_exit_draining_ptys(child: &mut Child, ptys: &mut [(&mut Pty, &mut Vec<u8>)], timeout: Duration) -> ExitStatus {
    let mut poll = |child: &mut Child, until: Instant| loop {
        ptys.iter_mut().for_each(|(pty, out)| pty.drain(out));
        if let Some(status) = child.try_wait().unwrap() {
            ptys.iter_mut().for_each(|(pty, out)| pty.drain(out));
            return Some(status);
        }
        if Instant::now() >= until {
            return None;
        }
        thread::sleep(Duration::from_millis(10));
    };
    if let Some(status) = poll(child, Instant::now() + timeout) {
        return status;
    }
    let _ = child.kill();
    let reaped = poll(child, Instant::now() + Duration::from_secs(5)).is_some();
    panic!("子进程退出等待超时（KILL 以后{}）", if reaped { "已退出" } else { "5 秒内还没退出" });
}

/// 会话首进程退出以后，从哪个 fd 读终端设置。macOS 这时已经把控制终端从 slave 那头收回，`tcgetattr` 报 ENOTTY；
/// master 读到的是同一份设置，子进程没恢复回显的话照样看得出来。不能重新打开 slave 来读：那会把设置重置成默认值，
/// 没恢复也显得恢复了。
fn fd_after_exit(pty: &Pty) -> RawFd {
    if cfg!(target_os = "linux") { pty.slave_fd() } else { pty.master.as_raw_fd() }
}

fn token_with_prefix(text: &str, prefix: &str) -> String {
    text.split_whitespace().find(|w| w.starts_with(prefix)).unwrap_or_else(|| panic!("输出中未找到 {prefix} 前缀的合成秘密")).to_owned()
}

fn dir_string(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn init_offline_args(dir: &Path, cid: &str, extra: &[&str]) -> Vec<String> {
    let mut args = vec![
        "--dir".into(),
        dir_string(dir),
        "--hub".into(),
        DOC_HUB.into(),
        "init".into(),
        "--cid".into(),
        cid.into(),
        "--offline".into(),
    ];
    args.extend(extra.iter().map(|s| (*s).to_owned()));
    args
}

/// 用显式 `--recovery-key-out` 在无交互终端下准备一个临时成员目录。
fn prepare_device(home: &Path, cid: &str) -> PathBuf {
    let dir = home.join(format!("device-{cid}"));
    let key_path = home.join(format!("key-{cid}.key"));
    let key_s = dir_string(&key_path);
    let extra = ["--recovery-key-out", key_s.as_str()];
    let mut cmd = pamesh_cmd(home, &init_offline_args(&dir, cid, &extra));
    set_controlling_tty(&mut cmd, None);
    let out = run_with_input(cmd, "");
    assert!(out.status.success(), "无终端显式导出 init 应成功");
    dir
}

fn spawn_accept_with_pty(home: &Path, dir: &Path, stdin_pty: &Pty, ctty_pty: Option<&Pty>) -> Child {
    let args = vec!["--dir".to_owned(), dir_string(dir), "pair".to_owned(), "accept".to_owned(), "--as".to_owned(), "node".to_owned()];
    let mut cmd = pamesh_cmd(home, &args);
    cmd.stdin(Stdio::from(stdin_pty.slave.try_clone().unwrap())).stdout(Stdio::piped()).stderr(Stdio::piped());
    set_controlling_tty(&mut cmd, ctty_pty.map(Pty::slave_fd));
    cmd.spawn().unwrap()
}

#[test]
fn no_tty_refuses_implicit_secret_output_before_identity_creation() {
    for (mode, json) in [("text", false), ("json", true)] {
        let tmp = TempDir::new().unwrap();
        let init_dir = tmp.path().join(format!("init-{mode}"));
        let mut args = init_offline_args(&init_dir, "synth-no-tty", &[]);
        if json {
            args.insert(0, "--json".into());
        }
        let mut cmd = pamesh_cmd(tmp.path(), &args);
        set_controlling_tty(&mut cmd, None);
        let out = run_with_input(cmd, "yes\n");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{mode}: 无终端时 init 隐式输出秘密必须拒绝");
        assert!(stderr.contains("交互终端") && stderr.contains("--recovery-key-out"), "{mode}: 错误提示应说明终止原因和显式导出方式");
        assert!(stdout.is_empty(), "{mode}: 拒绝时 stdout 不得有输出");
        assert!(!stderr.contains("PAK1-"), "{mode}: 拒绝错误不得输出秘密");
        assert!(!init_dir.exists(), "{mode}: 必须在创建身份目录前拒绝");

        // pair join 隐式输出配对码，无终端同样在创建身份前拒绝。
        let join_dir = tmp.path().join(format!("join-{mode}"));
        let mut join_args = vec![
            "--dir".into(),
            dir_string(&join_dir),
            "--hub".into(),
            DOC_HUB.into(),
            "pair".into(),
            "join".into(),
            "--cid".into(),
            "synth-join".into(),
            "--kind".into(),
            "node".into(),
        ];
        if json {
            join_args.insert(0, "--json".into());
        }
        let mut join_cmd = pamesh_cmd(tmp.path(), &join_args);
        set_controlling_tty(&mut join_cmd, None);
        let join_out = run_with_input(join_cmd, "");
        let join_stderr = String::from_utf8_lossy(&join_out.stderr);
        assert!(!join_out.status.success(), "{mode}: 无终端时 pair join 必须拒绝");
        assert!(join_stderr.contains("交互终端"), "{mode}: pair join 错误提示应说明需要交互终端");
        assert!(!join_stderr.contains("PA1-"), "{mode}: pair join 错误不得含配对码");
        assert!(!join_dir.exists(), "{mode}: pair join 必须在创建身份前拒绝");
    }
}

#[test]
fn explicit_recovery_key_out_works_without_tty_and_keeps_secret_in_0600_file() {
    for (mode, json) in [("text", false), ("json", true)] {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join(format!("dev-{mode}"));
        let key_path = tmp.path().join(format!("recovery-{mode}.key"));
        let key_s = dir_string(&key_path);
        let extra = ["--recovery-key-out", key_s.as_str()];
        let mut args = init_offline_args(&dir, "synth-key-out", &extra);
        if json {
            args.insert(0, "--json".into());
        }
        let mut cmd = pamesh_cmd(tmp.path(), &args);
        set_controlling_tty(&mut cmd, None);
        let out = run_with_input(cmd, "");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{mode}: 显式 --recovery-key-out 在无终端时应成功");
        let key_text = fs::read_to_string(&key_path).unwrap();
        let key = token_with_prefix(&key_text, "PAK1-");
        assert_eq!(fs::metadata(&key_path).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(!stdout.contains(&key), "{mode}: 秘密不得进入 stdout");
        assert!(!stderr.contains(&key), "{mode}: 秘密不得进入 stderr/日志");
        if json {
            let v: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|_| panic!("JSON 模式 stdout 必须可解析"));
            assert!(v["ok"] == true, "JSON 应报告成功");
        } else {
            assert!(stdout.contains("名册已创建"), "{mode}: 文本模式仍输出普通摘要");
        }
    }
}

#[test]
fn init_text_and_json_with_controlling_tty_sends_secret_only_to_tty() {
    for (mode, json) in [("text", false), ("json", true)] {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join(format!("dev-{mode}"));
        let mut pty = Pty::open();
        let mut args = init_offline_args(&dir, "synth-tty", &[]);
        if json {
            args.insert(0, "--json".into());
        }
        let mut cmd = pamesh_cmd(tmp.path(), &args);
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        set_controlling_tty(&mut cmd, Some(pty.slave_fd()));
        let mut child = cmd.spawn().unwrap();
        child.stdin.take().unwrap().write_all(b"yes\n").unwrap();
        let stdout_buf = spawn_pipe_reader(child.stdout.take().unwrap());
        let stderr_buf = spawn_pipe_reader(child.stderr.take().unwrap());
        let mut tty_bytes = Vec::new();
        let status = wait_exit_draining_pty(&mut child, &mut pty, &mut tty_bytes, Duration::from_secs(10));
        let stdout = finish_pipe(stdout_buf.0, stdout_buf.1);
        let stderr = finish_pipe(stderr_buf.0, stderr_buf.1);
        let tty = String::from_utf8_lossy(&tty_bytes);
        assert!(status.success(), "{mode}: 有交互终端时 init 应成功");
        let key = token_with_prefix(&tty, "PAK1-");
        assert!(!stdout.contains(&key), "{mode}: 恢复密钥不得进入重定向 stdout");
        assert!(!stderr.contains(&key), "{mode}: 恢复密钥不得进入 stderr/日志");
        if json {
            let v: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|_| panic!("--json stdout 必须是纯 JSON"));
            assert!(v["ok"] == true, "JSON 应报告成功");
        } else {
            assert!(stdout.contains("名册已创建"));
        }
    }
}

#[test]
fn init_confirmation_cancel_keeps_secret_off_redirected_streams_and_cleans_up() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("dev-cancel");
    let mut pty = Pty::open();
    let mut cmd = pamesh_cmd(tmp.path(), &init_offline_args(&dir, "synth-cancel", &[]));
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    set_controlling_tty(&mut cmd, Some(pty.slave_fd()));
    let mut child = cmd.spawn().unwrap();
    child.stdin.take().unwrap().write_all(b"no\n").unwrap();
    let stdout_buf = spawn_pipe_reader(child.stdout.take().unwrap());
    let stderr_buf = spawn_pipe_reader(child.stderr.take().unwrap());
    let mut tty_bytes = Vec::new();
    let status = wait_exit_draining_pty(&mut child, &mut pty, &mut tty_bytes, Duration::from_secs(10));
    let stdout = finish_pipe(stdout_buf.0, stdout_buf.1);
    let stderr = finish_pipe(stderr_buf.0, stderr_buf.1);
    let tty = String::from_utf8_lossy(&tty_bytes);
    assert!(!status.success(), "取消确认应失败");
    assert!(stderr.contains("取消"), "应报告取消");
    let key = token_with_prefix(&tty, "PAK1-");
    assert!(!stdout.contains(&key));
    assert!(!stderr.contains(&key));
    assert!(!dir.join("identity.json").exists(), "取消后应回滚新建身份");
    assert!(!dir.join("state.json").exists(), "取消后应回滚状态文件");
}

#[test]
fn recover_rotate_without_tty_refuses_before_changing_identity() {
    let tmp = TempDir::new().unwrap();
    let dir = prepare_device(tmp.path(), "rotate-no-tty");
    let identity_before = fs::read(dir.join("identity.json")).unwrap();
    let state_before = fs::read(dir.join("state.json")).unwrap();
    let args = vec!["--dir".to_owned(), dir_string(&dir), "recover".to_owned(), "rotate".to_owned()];
    let mut cmd = pamesh_cmd(tmp.path(), &args);
    set_controlling_tty(&mut cmd, None);
    let out = run_with_input(cmd, "");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "无终端时未指定 --recovery-key-out 的 rotate 必须拒绝");
    assert!(stderr.contains("交互终端") && stderr.contains("--recovery-key-out"), "错误提示应可操作");
    assert!(!stdout.contains("PAK1-") && !stderr.contains("PAK1-"), "不得输出新/旧密钥");
    assert!(fs::read(dir.join("identity.json")).unwrap() == identity_before, "拒绝操作后 identity 文件必须保持原样");
    assert!(fs::read(dir.join("state.json")).unwrap() == state_before, "拒绝操作后 state 文件必须保持原样");
}

#[test]
fn pair_accept_disables_echo_on_stdin_tty_without_controlling_tty_and_restores() {
    let tmp = TempDir::new().unwrap();
    let dir = prepare_device(tmp.path(), "accept-no-ctty");
    let mut pty = Pty::open();
    let initial_lflag = lflag_of(pty.slave_fd());
    assert!(echo_enabled(pty.slave_fd()));

    let mut child = spawn_accept_with_pty(tmp.path(), &dir, &pty, None);
    let stdout_buf = spawn_pipe_reader(child.stdout.take().unwrap());
    let stderr_buf = spawn_pipe_reader(child.stderr.take().unwrap());
    wait_until(Duration::from_secs(5), "pair accept 提示出现", || buf_contains(&stderr_buf.0, "粘贴配对码"));
    wait_until(Duration::from_secs(2), "stdin 终端回显关闭", || !echo_enabled(pty.slave_fd()));

    let mut echoed = Vec::new();
    pty.write_input(SYNTHETIC_CODE.as_bytes());
    thread::sleep(Duration::from_millis(80));
    pty.drain(&mut echoed);
    assert!(!String::from_utf8_lossy(&echoed).contains(SYNTHETIC_CODE), "实际输入终端未关闭回显，粘贴的秘密被回显了");

    pty.write_input(b"\n");
    let status = wait_exit(&mut child, Duration::from_secs(5));
    let stdout = finish_pipe(stdout_buf.0, stdout_buf.1);
    let stderr = finish_pipe(stderr_buf.0, stderr_buf.1);
    pty.drain(&mut echoed);
    assert!(!status.success(), "合成配对码格式非法，应在读取后报错退出");
    assert!(!stdout.contains(SYNTHETIC_CODE), "秘密不得进入 stdout");
    assert!(!stderr.contains(SYNTHETIC_CODE), "秘密不得进入 stderr/日志");
    assert!(!String::from_utf8_lossy(&echoed).contains(SYNTHETIC_CODE), "退出后缓冲输出不得含秘密");
    assert!(echo_enabled(pty.slave_fd()), "退出后必须恢复回显");
    assert_eq!(lflag_of(pty.slave_fd()), initial_lflag, "退出后应恢复完整终端状态");
}

#[test]
fn pair_accept_uses_stdin_tty_not_controlling_tty() {
    let tmp = TempDir::new().unwrap();
    let dir = prepare_device(tmp.path(), "accept-two-tty");
    let mut ctty = Pty::open();
    let mut input = Pty::open();
    let initial_ctty = lflag_of(ctty.slave_fd());
    let initial_input = lflag_of(input.slave_fd());
    assert!(echo_enabled(ctty.slave_fd()));
    assert!(echo_enabled(input.slave_fd()));

    let mut child = spawn_accept_with_pty(tmp.path(), &dir, &input, Some(&ctty));
    let stdout_buf = spawn_pipe_reader(child.stdout.take().unwrap());
    let stderr_buf = spawn_pipe_reader(child.stderr.take().unwrap());
    wait_until(Duration::from_secs(5), "pair accept 提示出现", || buf_contains(&stderr_buf.0, "粘贴配对码"));
    wait_until(Duration::from_secs(2), "stdin 终端回显关闭", || !echo_enabled(input.slave_fd()));
    assert!(echo_enabled(ctty.slave_fd()), "控制终端的回显不应被改动");
    assert_eq!(lflag_of(ctty.slave_fd()), initial_ctty, "控制终端状态不应变化");

    let mut echoed = Vec::new();
    input.write_input(SYNTHETIC_CODE.as_bytes());
    thread::sleep(Duration::from_millis(80));
    input.drain(&mut echoed);
    assert!(!String::from_utf8_lossy(&echoed).contains(SYNTHETIC_CODE));
    let mut ctty_out = Vec::new();
    ctty.drain(&mut ctty_out);
    assert!(!String::from_utf8_lossy(&ctty_out).contains(SYNTHETIC_CODE));

    input.write_input(b"\n");
    let status = wait_exit(&mut child, Duration::from_secs(5));
    let stdout = finish_pipe(stdout_buf.0, stdout_buf.1);
    let stderr = finish_pipe(stderr_buf.0, stderr_buf.1);
    assert!(!status.success());
    assert!(!stdout.contains(SYNTHETIC_CODE) && !stderr.contains(SYNTHETIC_CODE));
    assert!(echo_enabled(input.slave_fd()), "stdin 终端回显必须恢复");
    assert_eq!(lflag_of(input.slave_fd()), initial_input, "stdin 终端完整状态应恢复");
}

#[test]
fn pair_accept_preserves_initial_no_echo_terminal_state() {
    let tmp = TempDir::new().unwrap();
    let dir = prepare_device(tmp.path(), "accept-initial-noecho");
    let mut input = Pty::open();
    set_echo(input.slave_fd(), false);
    let initial_lflag = lflag_of(input.slave_fd());
    assert!(!echo_enabled(input.slave_fd()));

    let mut child = spawn_accept_with_pty(tmp.path(), &dir, &input, None);
    let stdout_buf = spawn_pipe_reader(child.stdout.take().unwrap());
    let stderr_buf = spawn_pipe_reader(child.stderr.take().unwrap());
    wait_until(Duration::from_secs(5), "pair accept 提示出现", || buf_contains(&stderr_buf.0, "粘贴配对码"));
    assert!(!echo_enabled(input.slave_fd()));

    input.write_input(format!("{SYNTHETIC_CODE}\n").as_bytes());
    let status = wait_exit(&mut child, Duration::from_secs(5));
    let stdout = finish_pipe(stdout_buf.0, stdout_buf.1);
    let stderr = finish_pipe(stderr_buf.0, stderr_buf.1);
    let mut echoed = Vec::new();
    input.drain(&mut echoed);
    assert!(!status.success());
    assert!(!stdout.contains(SYNTHETIC_CODE) && !stderr.contains(SYNTHETIC_CODE));
    assert!(!String::from_utf8_lossy(&echoed).contains(SYNTHETIC_CODE), "初始无回显时也不得回显输入");
    assert!(!echo_enabled(input.slave_fd()), "初始无回显时退出后不得误开回显");
    assert_eq!(lflag_of(input.slave_fd()), initial_lflag, "完整终端状态应保持不变");
}

fn check_ctrl_c(separate: bool, echo: bool) {
    let tmp = TempDir::new().unwrap();
    let dir = prepare_device(tmp.path(), "accept-interrupt");
    let mut input = Pty::open();
    let mut other = Pty::open();
    set_echo(input.slave_fd(), echo);
    let before = termios_of(input.slave_fd());
    let other_before = termios_of(other.slave_fd());
    let mut child = spawn_accept_with_pty(tmp.path(), &dir, &input, Some(if separate { &other } else { &input }));
    let stdout_buf = spawn_pipe_reader(child.stdout.take().unwrap());
    let stderr_buf = spawn_pipe_reader(child.stderr.take().unwrap());
    wait_until(Duration::from_secs(5), "pair accept 提示出现", || buf_contains(&stderr_buf.0, "粘贴配对码"));
    assert!(!echo_enabled(input.slave_fd()));
    // 不送换行，保证子进程阻塞在读取中。只有控制终端能给前台进程组发 SIGINT。
    input.write_input(SYNTHETIC_CODE.as_bytes());
    let ctty = if separate { &mut other } else { &mut input };
    ctty.write_input(&[0x03]);
    // 等它退出时读走的输出也要查有没有秘密，不能丢掉
    let (mut input_out, mut other_out) = (Vec::new(), Vec::new());
    let mut ptys = [(&mut input, &mut input_out), (&mut other, &mut other_out)];
    let status = wait_exit_draining_ptys(&mut child, &mut ptys, Duration::from_secs(5));
    assert_eq!(status.signal(), Some(libc::SIGINT), "应按 SIGINT 退出");
    for ((pty, echoed), original) in ptys.into_iter().zip([before, other_before]) {
        let after = termios_of(fd_after_exit(pty));
        assert!(
            original.c_lflag == after.c_lflag
                && original.c_iflag == after.c_iflag
                && original.c_oflag == after.c_oflag
                && original.c_cflag == after.c_cflag
                && original.c_cc == after.c_cc,
            "中断后必须恢复原终端状态"
        );
        pty.drain(echoed);
        assert!(!String::from_utf8_lossy(echoed).contains(SYNTHETIC_CODE), "中断不得回显秘密");
    }
    assert!(!finish_pipe(stdout_buf.0, stdout_buf.1).contains(SYNTHETIC_CODE));
    assert!(!finish_pipe(stderr_buf.0, stderr_buf.1).contains(SYNTHETIC_CODE));
}

#[test]
fn pair_accept_ctrl_c_restores_stdin() {
    check_ctrl_c(false, true);
}

#[test]
fn pair_accept_ctrl_c_restores_separate_stdin() {
    check_ctrl_c(true, true);
    check_ctrl_c(true, false);
}

#[test]
fn pair_accept_input_eof_restores_echo() {
    let tmp = TempDir::new().unwrap();
    let dir = prepare_device(tmp.path(), "accept-eof");
    let mut input = Pty::open();
    let initial_lflag = lflag_of(input.slave_fd());

    let mut child = spawn_accept_with_pty(tmp.path(), &dir, &input, None);
    let stdout_buf = spawn_pipe_reader(child.stdout.take().unwrap());
    let stderr_buf = spawn_pipe_reader(child.stderr.take().unwrap());
    wait_until(Duration::from_secs(5), "pair accept 提示出现", || buf_contains(&stderr_buf.0, "粘贴配对码"));
    wait_until(Duration::from_secs(2), "stdin 终端回显关闭", || !echo_enabled(input.slave_fd()));

    // 行首 Ctrl-D 让终端读返回 EOF，模拟输入中断。
    input.write_input(&[0x04]);
    let status = wait_exit(&mut child, Duration::from_secs(5));
    let stdout = finish_pipe(stdout_buf.0, stdout_buf.1);
    let stderr = finish_pipe(stderr_buf.0, stderr_buf.1);
    assert!(!status.success());
    assert!(stderr.contains("EOF") || stderr.contains("标准输入已结束"), "应报告输入结束");
    assert!(!stdout.contains(SYNTHETIC_CODE) && !stderr.contains(SYNTHETIC_CODE));
    assert!(echo_enabled(input.slave_fd()), "输入中断后必须恢复回显");
    assert_eq!(lflag_of(input.slave_fd()), initial_lflag);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pair_join_with_tty_sends_pair_code_only_to_tty() {
    let tmp = TempDir::new().unwrap();
    let tok_path = tmp.path().join("hub.token");
    pamesh::mgmt::fs_io::write_file_0600_atomic(&tok_path, format!("{TEST_TOKEN}\n").as_bytes()).unwrap();
    let mut opts = pa_hub::embed::Options::new(TEST_TOKEN, tmp.path().join("hub.db"), tmp.path().join("events.jsonl"));
    opts.shutdown_close = Duration::from_millis(150);
    opts.conn_exit = Duration::from_millis(150);
    opts.shutdown_linger = Duration::from_millis(150);
    let hub = pa_hub::embed::start(opts).await.unwrap();
    let ws_url = format!("ws://{}/hub", hub.addr());

    let root = tmp.path().to_path_buf();
    let tok_s = dir_string(&tok_path);
    let (found_tty, stdout, stderr) = tokio::task::spawn_blocking(move || {
        let admin_dir = root.join("admin");
        let admin_key = root.join("admin.key");
        let admin_key_s = dir_string(&admin_key);
        let init_args = vec![
            "--dir".to_owned(),
            dir_string(&admin_dir),
            "--hub".to_owned(),
            ws_url.clone(),
            "--token-file".to_owned(),
            tok_s.clone(),
            "--timeout".to_owned(),
            "5s".to_owned(),
            "--json".to_owned(),
            "init".to_owned(),
            "--cid".to_owned(),
            "synth-admin".to_owned(),
            "--recovery-key-out".to_owned(),
            admin_key_s,
        ];
        let mut init_cmd = pamesh_cmd(&root, &init_args);
        set_controlling_tty(&mut init_cmd, None);
        let init_out = run_with_input(init_cmd, "");
        assert!(init_out.status.success(), "准备网络 init 应成功");
        let net_id = serde_json::from_slice::<serde_json::Value>(&init_out.stdout).unwrap_or_else(|_| panic!("init 应输出 JSON"))["net_id"]
            .as_str()
            .unwrap()
            .to_owned();

        let join_dir = root.join("joiner");
        let mut pty = Pty::open();
        let join_args = vec![
            "--dir".to_owned(),
            dir_string(&join_dir),
            "--hub".to_owned(),
            ws_url,
            "--token-file".to_owned(),
            tok_s,
            "--net-id".to_owned(),
            net_id,
            "--timeout".to_owned(),
            "5s".to_owned(),
            "pair".to_owned(),
            "join".to_owned(),
            "--cid".to_owned(),
            "synth-joiner".to_owned(),
            "--kind".to_owned(),
            "node".to_owned(),
            "--settle".to_owned(),
            "100ms".to_owned(),
        ];
        let mut cmd = pamesh_cmd(&root, &join_args);
        cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        set_controlling_tty(&mut cmd, Some(pty.slave_fd()));
        let mut child = cmd.spawn().unwrap();
        let stdout_buf = spawn_pipe_reader(child.stdout.take().unwrap());
        let stderr_buf = spawn_pipe_reader(child.stderr.take().unwrap());
        let mut tty_bytes = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(8);
        let mut saw_tty_code = false;
        loop {
            pty.drain(&mut tty_bytes);
            if String::from_utf8_lossy(&tty_bytes).contains("PA1-") {
                saw_tty_code = true;
                break;
            }
            if child.try_wait().unwrap().is_some() {
                pty.drain(&mut tty_bytes);
                break;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("pair join 未在超时内把配对码输出到交互终端");
            }
            thread::sleep(Duration::from_millis(20));
        }
        if child.try_wait().unwrap().is_none() {
            let _ = child.kill();
        }
        let _ = child.wait();
        let stdout = finish_pipe(stdout_buf.0, stdout_buf.1);
        let stderr = finish_pipe(stderr_buf.0, stderr_buf.1);
        let tty = String::from_utf8_lossy(&tty_bytes).into_owned();
        (saw_tty_code.then_some(tty), stdout, stderr)
    })
    .await
    .unwrap();

    hub.stop().await.unwrap();
    let tty = found_tty.expect("配对码应输出到 /dev/tty");
    let code = token_with_prefix(&tty, "PA1-");
    assert!(!stdout.contains(&code), "配对码不得进入重定向 stdout");
    assert!(!stdout.contains("PA1-"), "stdout 不得出现配对码片段");
    assert!(!stderr.contains(&code), "配对码不得进入 stderr/日志");
    assert!(!stderr.contains("PA1-"), "stderr 不得出现配对码片段");
}

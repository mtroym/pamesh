use std::io::{self, Cursor, Read};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use pa_e2e::RecoveryKey;

use super::*;

const SYNTHETIC_SECRET: &str = "PA1-SYNTHETIC-MARKER-DO-NOT-LEAK-0123456789";

struct FakeEcho {
    initial_echo: bool,
    echo_state: Arc<AtomicBool>,
    disable_calls: usize,
    restore_calls: usize,
    fail_disable: bool,
    fail_restore: bool,
}

impl FakeEcho {
    fn new(initial_echo: bool) -> Self {
        Self {
            initial_echo,
            echo_state: Arc::new(AtomicBool::new(initial_echo)),
            disable_calls: 0,
            restore_calls: 0,
            fail_disable: false,
            fail_restore: false,
        }
    }
}

impl TtyEchoControl for FakeEcho {
    fn disable(&mut self) -> PameshResult<()> {
        self.disable_calls += 1;
        if self.fail_disable {
            return Err(PameshError::Input("合成：无法关闭回显".into()));
        }
        self.echo_state.store(false, Ordering::SeqCst);
        Ok(())
    }

    fn restore(&mut self) -> PameshResult<()> {
        self.restore_calls += 1;
        if self.fail_restore {
            return Err(PameshError::Input("合成：无法恢复回显".into()));
        }
        self.echo_state.store(self.initial_echo, Ordering::SeqCst);
        Ok(())
    }
}

struct ObservingReader {
    data: Vec<u8>,
    pos: usize,
    echo_state: Arc<AtomicBool>,
    observed_echo_off: Arc<AtomicBool>,
    fail_interrupted: bool,
}

impl ObservingReader {
    fn new(data: impl Into<Vec<u8>>, echo_state: Arc<AtomicBool>) -> Self {
        Self { data: data.into(), pos: 0, echo_state, observed_echo_off: Arc::new(AtomicBool::new(false)), fail_interrupted: false }
    }
}

impl Read for ObservingReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.fail_interrupted {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "合成：输入中断"));
        }
        if !self.echo_state.load(Ordering::SeqCst) {
            self.observed_echo_off.store(true, Ordering::SeqCst);
        }
        if self.pos >= self.data.len() {
            return Ok(0);
        }
        let n = buf.len().min(1);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

#[test]
fn secret_read_disables_echo_on_read_terminal_and_restores_after_success() {
    let mut echo = FakeEcho::new(true);
    let state = echo.echo_state.clone();
    let mut reader = ObservingReader::new(format!("{SYNTHETIC_SECRET}\n"), state);
    let observed = reader.observed_echo_off.clone();
    let mut stderr = Vec::new();

    let Ok(got) = read_secret_with(&mut reader, &mut stderr, true, "粘贴配对码：", &mut echo) else {
        panic!("敏感读取应成功")
    };

    assert!(got.as_str() == SYNTHETIC_SECRET, "读取的秘密应与合成输入一致");
    assert!(observed.load(Ordering::SeqCst), "读取时实际输入终端必须已关闭回显");
    assert!(echo.echo_state.load(Ordering::SeqCst), "退出后必须恢复原有回显状态");
    assert_eq!(echo.disable_calls, 1);
    assert_eq!(echo.restore_calls, 1);
    let stderr = String::from_utf8_lossy(&stderr);
    assert!(stderr.contains("粘贴配对码："));
    assert!(!stderr.contains(SYNTHETIC_SECRET), "秘密不得出现在提示/诊断输出");
}

#[test]
fn secret_read_keeps_initial_no_echo_state() {
    let mut echo = FakeEcho::new(false);
    let state = echo.echo_state.clone();
    let mut reader = ObservingReader::new(format!("{SYNTHETIC_SECRET}\n"), state);
    let observed = reader.observed_echo_off.clone();
    let mut stderr = Vec::new();

    let Ok(got) = read_secret_with(&mut reader, &mut stderr, true, "", &mut echo) else { panic!("敏感读取应成功") };

    assert!(got.as_str() == SYNTHETIC_SECRET, "读取的秘密应与合成输入一致");
    assert!(observed.load(Ordering::SeqCst), "读取时实际输入终端必须已关闭回显");
    assert!(!echo.echo_state.load(Ordering::SeqCst), "初始已无回显时退出不得误开回显");
    assert_eq!(echo.disable_calls, 1);
    assert_eq!(echo.restore_calls, 1);
    assert!(stderr == b"\n", "无提示时仅补一个换行");
}

#[test]
fn secret_read_echo_disable_failure_does_not_consume_input_or_print_prompt() {
    let mut echo = FakeEcho::new(true);
    echo.fail_disable = true;
    let mut stdin = Cursor::new(format!("{SYNTHETIC_SECRET}\n").into_bytes());
    let mut stderr = Vec::new();

    let Err(err) = read_secret_with(&mut stdin, &mut stderr, true, "粘贴配对码：", &mut echo) else {
        panic!("敏感读取应失败")
    };

    assert!(err.to_string().contains("无法关闭回显"));
    assert_eq!(stdin.position(), 0, "关闭回显失败时不得从 stdin 读走秘密");
    assert!(stderr.is_empty(), "失败时不得写出包含输入内容或提示的输出");
    assert!(echo.echo_state.load(Ordering::SeqCst), "失败退出也不能改变终端原状态");
    assert_eq!(echo.restore_calls, 1, "部分改变后必须尝试恢复");
}

#[test]
fn secret_read_errors_always_restore_echo_and_never_echo_secret() {
    let cases: Vec<(&str, Vec<u8>, bool)> = vec![
        ("EOF", Vec::new(), false),
        ("空行", b"\n".to_vec(), false),
        ("非 UTF-8", vec![0xff, b'\n'], false),
        ("过长", vec![b'x'; MAX_SECRET_FILE_BYTES as usize + 1], false),
        ("读中断", format!("{SYNTHETIC_SECRET}\n").into_bytes(), true),
    ];
    for (name, data, interrupted) in cases {
        let mut echo = FakeEcho::new(true);
        let state = echo.echo_state.clone();
        let mut reader = ObservingReader::new(data, state);
        reader.fail_interrupted = interrupted;
        let mut stderr = Vec::new();
        let Err(err) = read_secret_with(&mut reader, &mut stderr, true, "输入秘密：", &mut echo) else {
            panic!("敏感读取应失败")
        };
        assert!(!err.to_string().contains(SYNTHETIC_SECRET), "{name}: 错误不得带秘密");
        assert!(echo.echo_state.load(Ordering::SeqCst), "{name}: 出错后必须恢复回显");
        assert_eq!(echo.restore_calls, 1, "{name}: 必须恢复一次");
        assert!(!String::from_utf8_lossy(&stderr).contains(SYNTHETIC_SECRET), "{name}: stderr 不得含秘密");
    }
}

#[test]
fn secret_read_restore_failure_is_reported_without_returning_secret() {
    let mut echo = FakeEcho::new(true);
    echo.fail_restore = true;
    let mut reader = ObservingReader::new(format!("{SYNTHETIC_SECRET}\n"), echo.echo_state.clone());
    let mut stderr = Vec::new();

    let Err(err) = read_secret_with(&mut reader, &mut stderr, true, "", &mut echo) else { panic!("敏感读取应失败") };

    assert!(err.to_string().contains("无法恢复"));
    assert_eq!(echo.restore_calls, 1);
    assert!(!String::from_utf8_lossy(&stderr).contains(SYNTHETIC_SECRET));
}

#[test]
fn non_tty_secret_input_reads_pipe_without_echo_control() {
    let mut stdin = Cursor::new(format!("{SYNTHETIC_SECRET}\n").into_bytes());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut secret_out = Vec::new();
    let mut io = CliIo {
        stdin: &mut stdin,
        stdout: &mut stdout,
        stderr: &mut stderr,
        secret_out: &mut secret_out,
        stdin_is_tty: false,
        stdout_is_tty: false,
    };

    let Ok(got) = io.read_secret("不应显示在非终端输入上的提示：") else { panic!("敏感读取应成功") };

    assert!(got.as_str() == SYNTHETIC_SECRET, "读取的秘密应与合成输入一致");
    assert!(stdout.is_empty());
    assert!(stderr.is_empty());
    assert!(secret_out.is_empty());
}

#[test]
fn secret_emitters_only_write_to_secret_out() {
    let mut stdin = Cursor::new(Vec::<u8>::new());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut secret_out = Vec::new();
    let mut io = CliIo {
        stdin: &mut stdin,
        stdout: &mut stdout,
        stderr: &mut stderr,
        secret_out: &mut secret_out,
        stdin_is_tty: false,
        stdout_is_tty: false,
    };

    io.emit_pair_code_once("10m", SYNTHETIC_SECRET, "0123456789abcdef", "node-synthetic", "node").unwrap();
    let rk = RecoveryKey::generate();
    let rk_text = rk.to_text();
    io.emit_recovery_key_once("合成离线恢复密钥", "0123456789abcdef", &rk).unwrap();

    let secret = String::from_utf8_lossy(&secret_out);
    assert!(secret.contains(SYNTHETIC_SECRET));
    assert!(secret.contains(&*rk_text));
    assert!(stdout.is_empty(), "秘密输出不得混入 stdout");
    assert!(stderr.is_empty(), "秘密输出不得混入 stderr/日志提示");
}

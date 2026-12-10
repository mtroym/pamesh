//! Linux `ETXTBSY`（`Text file busy`）回归：刚写出的可执行文件还被别的进程持有写句柄时，`--version` 自检与版本探测
//! 要有界退避重试，写者一走就成功；写者一直不走，就在重试预算之后按自检失败返回，不能挂住。
//!
//! 确定性复现：本进程写好脚本后，把唯一的写句柄交给一个 `sleep` 子进程当 stdout 持有（模拟别的线程 fork 出来、
//! 还没 exec 的子进程继承了写句柄），本进程自己的句柄全部关掉。此时直接 exec 这个文件必然返回 `ETXTBSY`，
//! 每条用例先断言这个前提，避免空转。macOS 的 exec 不查写句柄，不会有这个错误，所以只在 Linux 上编。
//!
//! 另有一条反向用例：别的启动错误（`EACCES`）不重试，马上失败。
#![cfg(target_os = "linux")]

use std::fs::OpenOptions;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use pa_updater::{EXEC_BUSY_RETRY_BUDGET, UpdateError, probe_binary_version, run_version_smoke};

fn version_script(version: &str) -> Vec<u8> {
    format!("#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  printf 'pa-test {version}\\n'\n  exit 0\nfi\nexit 1\n").into_bytes()
}

/// 写好可执行脚本，把唯一的写句柄交给一个 `sleep` 子进程持有，返回（路径，持有者）。
fn write_and_hand_writer_to_child(dir: &Path, name: &str, body: &[u8]) -> (PathBuf, Child) {
    let path = dir.join(name);
    let mut f = OpenOptions::new().write(true).create_new(true).mode(0o755).open(&path).expect("创建脚本");
    f.write_all(body).expect("写脚本");
    // `Stdio::from(f)` 把句柄移进 Command；语句结束时临时 Command 析构，本进程这一份随之关闭，只剩子进程的 stdout
    let holder = Command::new("sleep")
        .arg("30")
        .stdin(Stdio::null())
        .stdout(Stdio::from(f))
        .stderr(Stdio::null())
        .spawn()
        .expect("起持有写句柄的子进程");
    let err = Command::new(&path).arg("--version").output().expect_err("持有者活着时直接执行应失败");
    assert_eq!(err.raw_os_error(), Some(libc::ETXTBSY), "前提不成立，应为 ETXTBSY：{err}");
    (path, holder)
}

/// `after` 之后杀掉持有者（写句柄随进程退出关闭），模拟继承了句柄的子进程 exec 或退出。
fn release_after(mut holder: Child, after: Duration) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        std::thread::sleep(after);
        let _ = holder.kill();
        let _ = holder.wait();
    })
}

#[tokio::test]
async fn version_smoke_waits_out_transient_writer_then_succeeds() {
    let tmp = tempfile::tempdir().expect("临时目录");
    let (bin, holder) = write_and_hand_writer_to_child(tmp.path(), "candidate", &version_script("0.2.0"));
    let releaser = release_after(holder, Duration::from_millis(400));

    let out = run_version_smoke(&bin, "0.2.0", Duration::from_secs(5)).await.expect("写者退出后自检应成功");
    assert_eq!(out, "pa-test 0.2.0");
    releaser.join().expect("释放线程");
}

#[tokio::test]
async fn probe_binary_version_waits_out_transient_writer_then_succeeds() {
    let tmp = tempfile::tempdir().expect("临时目录");
    let (bin, holder) = write_and_hand_writer_to_child(tmp.path(), "installed", &version_script("0.3.0"));
    let releaser = release_after(holder, Duration::from_millis(400));

    let v = probe_binary_version(&bin, &[], None).await.expect("写者退出后版本探测应成功");
    assert_eq!(v, "0.3.0");
    releaser.join().expect("释放线程");
}

/// 别的启动错误不属于 `ETXTBSY`，不重试：这里是没有执行权限的 0644 文件（`EACCES`），要马上按自检失败返回，
/// 不能白等重试预算。
#[tokio::test]
async fn version_smoke_fails_fast_on_other_spawn_errors() {
    let tmp = tempfile::tempdir().expect("临时目录");
    let bin = tmp.path().join("not-executable");
    let mut f = OpenOptions::new().write(true).create_new(true).mode(0o644).open(&bin).expect("创建脚本");
    f.write_all(&version_script("0.2.0")).expect("写脚本");
    drop(f);
    let err = Command::new(&bin).arg("--version").output().expect_err("0644 文件直接执行应失败");
    assert_eq!(err.raw_os_error(), Some(libc::EACCES), "前提不成立，应为 EACCES：{err}");

    let t0 = Instant::now();
    let res = run_version_smoke(&bin, "0.2.0", Duration::from_secs(5)).await;
    let elapsed = t0.elapsed();
    match res {
        Err(UpdateError::SmokeCheckFailed(msg)) => assert!(msg.contains("Permission denied"), "应带出 EACCES 原因：{msg}"),
        other => panic!("期望 SmokeCheckFailed（EACCES），实际：{other:?}"),
    }
    assert!(elapsed < Duration::from_millis(500), "非 ETXTBSY 的错误不该退避重试，用时 {elapsed:?}（预算 {EXEC_BUSY_RETRY_BUDGET:?}）");
}

#[tokio::test]
async fn version_smoke_gives_up_after_budget_when_writer_never_leaves() {
    let tmp = tempfile::tempdir().expect("临时目录");
    let (bin, mut holder) = write_and_hand_writer_to_child(tmp.path(), "stuck", &version_script("0.2.0"));

    let t0 = Instant::now();
    let res =
        tokio::time::timeout(EXEC_BUSY_RETRY_BUDGET + Duration::from_secs(5), run_version_smoke(&bin, "0.2.0", Duration::from_secs(5)))
            .await
            .expect("写者一直不走时也必须在重试预算后返回，不能挂住");
    let elapsed = t0.elapsed();
    let _ = holder.kill();
    let _ = holder.wait();

    match res {
        Err(UpdateError::SmokeCheckFailed(msg)) => assert!(msg.contains("Text file busy"), "应带出 ETXTBSY 原因：{msg}"),
        other => panic!("期望 SmokeCheckFailed（ETXTBSY），实际：{other:?}"),
    }
    // 真的退避重试过：放弃前至少等过预算减去最后一次退避（200ms）
    assert!(elapsed >= EXEC_BUSY_RETRY_BUDGET - Duration::from_millis(300), "放弃得太早，没按预算重试：{elapsed:?}");
}

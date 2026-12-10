//! `test_support::write_executable` 回归：内容与权限正确、能直接执行、不留临时文件；Linux 上同进程别的线程不停 fork
//! 子进程时，写完马上执行也从不 `ETXTBSY`（本进程不持有目标的写句柄，fork 继承不到）。
//! 只在打开 `test-support` 特性时编（`cargo test --workspace` 会经各 crate 的 dev-dependencies 打开）。
#![cfg(feature = "test-support")]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::process::Command;

use pa_fs_sec::test_support::write_executable;

#[test]
fn write_executable_sets_mode_and_content_runs_and_leaves_no_temp_files() {
    let tmp = tempfile::tempdir().unwrap();
    let bin = tmp.path().join("mock-tool");
    write_executable(&bin, b"#!/bin/sh\necho \"MOCK:$*\"\n", 0o700).unwrap();
    assert_eq!(fs::metadata(&bin).unwrap().permissions().mode() & 0o777, 0o700);
    let out = Command::new(&bin).arg("hi").output().unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout), "MOCK:hi\n");

    // 覆盖已有文件：换成新 inode，内容与权限都按新的来
    let old_ino = fs::metadata(&bin).unwrap().ino();
    write_executable(&bin, b"#!/bin/sh\necho v2\n", 0o755).unwrap();
    assert_ne!(fs::metadata(&bin).unwrap().ino(), old_ino);
    assert_eq!(fs::metadata(&bin).unwrap().permissions().mode() & 0o777, 0o755);
    assert_eq!(String::from_utf8_lossy(&Command::new(&bin).output().unwrap().stdout), "v2\n");

    let names: Vec<String> = fs::read_dir(tmp.path()).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    assert_eq!(names, vec!["mock-tool".to_owned()], "临时源文件 / 中转文件应已清理");
}

/// 同进程另有线程不停起子进程（每次 fork 都复制一份当时的文件描述符表），本线程反复「写 mock → 马上执行」。
/// 直接 `fs::write` 的写法在这种压力下会撞上 `ETXTBSY`；`write_executable` 不在本进程打开目标的写句柄，一次都不该撞上。
#[cfg(target_os = "linux")]
#[test]
fn write_then_exec_never_hits_etxtbsy_while_other_threads_fork() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let stop = Arc::new(AtomicBool::new(false));
    let storms: Vec<_> = (0..2)
        .map(|_| {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let mut n = 0u64;
                while !stop.load(Ordering::Relaxed) {
                    let _ = Command::new("true").status();
                    n += 1;
                }
                n
            })
        })
        .collect();

    let tmp = tempfile::tempdir().unwrap();
    let mut failures = Vec::new();
    for i in 0..500 {
        let bin = tmp.path().join(format!("mock-{i}"));
        write_executable(&bin, b"#!/bin/sh\nexit 0\n", 0o700).unwrap();
        match Command::new(&bin).status() {
            Ok(st) if st.success() => {}
            other => failures.push(format!("{i}: {other:?}")),
        }
    }
    stop.store(true, Ordering::Relaxed);
    let forks: u64 = storms.into_iter().map(|h| h.join().unwrap()).sum();
    assert!(forks > 0, "压力线程没有起过子进程，用例空转");
    assert!(failures.is_empty(), "写完马上执行失败（并发 fork 期间 {forks} 次）：{failures:?}");
}

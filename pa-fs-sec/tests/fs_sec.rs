//! `pa-fs-sec` 集成测试：覆盖符号链接拒绝、权限过宽拒绝、`0700` 目录校验与收紧、`0600` 原子读写闭环与 `max_bytes` 边界。

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::Path;

use pa_fs_sec::{
    FsSecError, atomic_write_0600, check_dir_0700, check_regular_no_symlink, ensure_dir_0700, open_strict_0600, read_secret_bytes_0600,
    read_secret_file_0600, sync_parent_dir,
};
use tempfile::tempdir;

#[test]
fn atomic_write_and_read_secret_0600_roundtrip() {
    let td = tempdir().unwrap();
    let nested = td.path().join("nested/sub/secret.tok");
    let secret = "super-secret-token-value-123456\n";

    atomic_write_0600(&nested, secret.as_bytes()).unwrap();
    let meta = fs::symlink_metadata(&nested).unwrap();
    assert!(meta.file_type().is_file());
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);

    let got = read_secret_file_0600(&nested, 4096).unwrap();
    assert_eq!(&*got, secret);

    // 覆盖已有文件：原子替换且不遗留临时文件
    let updated = "rotated-secret-value-987654";
    atomic_write_0600(&nested, updated.as_bytes()).unwrap();
    let got2 = read_secret_file_0600(&nested, 4096).unwrap();
    assert_eq!(&*got2, updated);

    let entries: Vec<_> = fs::read_dir(nested.parent().unwrap()).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(entries.len(), 1, "临时文件必须已原子重命名或清理: {entries:?}");

    // 0400 只读属主文件也应允许读取（mode & 0o077 == 0）
    fs::set_permissions(&nested, Permissions::from_mode(0o400)).unwrap();
    let ro = read_secret_file_0600(&nested, 4096).unwrap();
    assert_eq!(&*ro, updated);
    fs::set_permissions(&nested, Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn symlink_rejected_across_all_file_and_dir_helpers() {
    let td = tempdir().unwrap();
    let real_file = td.path().join("real.sec");
    atomic_write_0600(&real_file, b"original-secret").unwrap();

    let live_link = td.path().join("live.link");
    symlink(&real_file, &live_link).unwrap();

    let dangling_link = td.path().join("dangling.link");
    symlink(td.path().join("nonexistent-target"), &dangling_link).unwrap();

    for link in [&live_link, &dangling_link] {
        assert!(matches!(check_regular_no_symlink(link), Err(FsSecError::Symlink(_))));
        assert!(matches!(open_strict_0600(link), Err(FsSecError::Symlink(_))));
        assert!(matches!(read_secret_file_0600(link, 4096), Err(FsSecError::Symlink(_))));
        assert!(matches!(atomic_write_0600(link, b"overwrite"), Err(FsSecError::Symlink(_))));
    }
    // 确认原子写拒绝符号链接后未篡改指向的真实文件
    assert_eq!(&*read_secret_file_0600(&real_file, 4096).unwrap(), "original-secret");

    let real_dir = td.path().join("real_dir");
    ensure_dir_0700(&real_dir).unwrap();
    let dir_link = td.path().join("dir.link");
    symlink(&real_dir, &dir_link).unwrap();

    assert!(matches!(ensure_dir_0700(&dir_link), Err(FsSecError::Symlink(_))));
    assert!(matches!(check_dir_0700(&dir_link, false), Err(FsSecError::Symlink(_))));
    assert!(matches!(check_dir_0700(&dir_link, true), Err(FsSecError::Symlink(_))));
    assert!(matches!(ensure_dir_0700(&dangling_link), Err(FsSecError::Symlink(_))));
    assert!(matches!(check_dir_0700(&dangling_link, true), Err(FsSecError::Symlink(_))));

    // 尾部斜杠 / "/." 不得绕过符号链接检测并篡改真实目标目录权限
    fs::set_permissions(&real_dir, Permissions::from_mode(0o755)).unwrap();
    for suffix in ["/", "///", "/.", "/./"] {
        let link_with_slash = format!("{}{suffix}", dir_link.display());
        assert!(matches!(ensure_dir_0700(Path::new(&link_with_slash)), Err(FsSecError::Symlink(_))), "suffix {suffix:?}");
        assert!(matches!(check_dir_0700(Path::new(&link_with_slash), false), Err(FsSecError::Symlink(_))), "suffix {suffix:?}");
        assert!(matches!(check_dir_0700(Path::new(&link_with_slash), true), Err(FsSecError::Symlink(_))), "suffix {suffix:?}");
    }
    assert_eq!(fs::symlink_metadata(&real_dir).unwrap().permissions().mode() & 0o777, 0o755);

    // 真实目录带尾部斜杠应成功归一化并收紧权限；尾随 ".." 拒绝
    let real_with_slash = format!("{}/", real_dir.display());
    ensure_dir_0700(Path::new(&real_with_slash)).unwrap();
    assert_eq!(fs::symlink_metadata(&real_dir).unwrap().permissions().mode() & 0o777, 0o700);
    assert!(ensure_dir_0700(&real_dir.join("..")).is_err());
    assert!(check_dir_0700(&real_dir.join(".."), false).is_err());
}

#[test]
fn wide_permissions_rejected_for_files_and_dirs() {
    let td = tempdir().unwrap();
    let secret = td.path().join("wide.sec");
    atomic_write_0600(&secret, b"top-secret").unwrap();

    for bad_mode in [0o644, 0o640, 0o604, 0o660, 0o601, 0o755] {
        fs::set_permissions(&secret, Permissions::from_mode(bad_mode)).unwrap();
        let err = read_secret_file_0600(&secret, 4096).unwrap_err();
        assert!(err.is_insecure());
        assert!(
            matches!(err, FsSecError::PermissionsTooWide { expected: 0o600, actual, .. } if actual == bad_mode),
            "mode {bad_mode:o}: got {err:?}"
        );
    }

    let wide_dir = td.path().join("wide_dir");
    fs::create_dir(&wide_dir).unwrap();
    fs::set_permissions(&wide_dir, Permissions::from_mode(0o755)).unwrap();

    let err = check_dir_0700(&wide_dir, false).unwrap_err();
    assert!(matches!(err, FsSecError::PermissionsTooWide { expected: 0o700, actual: 0o755, .. }));

    // ensure_dir_0700 与 check_dir_0700(_, true) 自动收紧已有过宽目录至 0700
    ensure_dir_0700(&wide_dir).unwrap();
    assert_eq!(fs::symlink_metadata(&wide_dir).unwrap().permissions().mode() & 0o777, 0o700);
    check_dir_0700(&wide_dir, false).unwrap();

    fs::set_permissions(&wide_dir, Permissions::from_mode(0o750)).unwrap();
    check_dir_0700(&wide_dir, true).unwrap();
    assert_eq!(fs::symlink_metadata(&wide_dir).unwrap().permissions().mode() & 0o777, 0o700);
}

#[test]
fn max_bytes_boundary_and_utf8_validation() {
    let td = tempdir().unwrap();
    let p = td.path().join("bound.sec");

    atomic_write_0600(&p, b"0123456789").unwrap();
    assert_eq!(&*read_secret_file_0600(&p, 10).unwrap(), "0123456789");
    let err = read_secret_file_0600(&p, 9).unwrap_err();
    assert!(matches!(err, FsSecError::TooLarge { max_bytes: 9, .. }));
    assert!(err.is_insecure());

    // max_bytes == 0 边界：空文件通过，1 字节拒绝
    let empty = td.path().join("empty.sec");
    atomic_write_0600(&empty, b"").unwrap();
    assert_eq!(&*read_secret_file_0600(&empty, 0).unwrap(), "");
    assert!(matches!(read_secret_file_0600(&p, 0), Err(FsSecError::TooLarge { max_bytes: 0, .. })));

    // 非 UTF-8 字节：read_secret_bytes_0600 可读，read_secret_file_0600 拒绝
    let bin = td.path().join("binary.sec");
    atomic_write_0600(&bin, &[0xff, 0xfe, 0x00, 0x80]).unwrap();
    assert_eq!(read_secret_bytes_0600(&bin, 16).unwrap().as_slice(), &[0xffu8, 0xfe, 0x00, 0x80][..]);
    assert!(matches!(read_secret_file_0600(&bin, 16), Err(FsSecError::InvalidUtf8(_))));
}

#[test]
fn non_regular_files_not_found_and_empty_paths() {
    let td = tempdir().unwrap();
    let dir = td.path().join("subdir");
    ensure_dir_0700(&dir).unwrap();

    // 目录当作文件处理应全部拒绝
    assert!(matches!(check_regular_no_symlink(&dir), Err(FsSecError::NotRegularFile(_))));
    assert!(matches!(read_secret_file_0600(&dir, 4096), Err(FsSecError::NotRegularFile(_))));
    assert!(matches!(atomic_write_0600(&dir, b"x"), Err(FsSecError::NotRegularFile(_))));

    // 常规文件当作目录处理应拒绝
    let reg = td.path().join("regular.txt");
    atomic_write_0600(&reg, b"ok").unwrap();
    check_regular_no_symlink(&reg).unwrap();
    assert!(matches!(ensure_dir_0700(&reg), Err(FsSecError::NotDirectory(_))));
    assert!(matches!(check_dir_0700(&reg, false), Err(FsSecError::NotDirectory(_))));
    assert!(matches!(check_dir_0700(&reg, true), Err(FsSecError::NotDirectory(_))));

    // Unix 域套接字当作常规文件应拒绝
    let sock_path = td.path().join("test.sock");
    let _listener = UnixListener::bind(&sock_path).unwrap();
    assert!(matches!(check_regular_no_symlink(&sock_path), Err(FsSecError::NotRegularFile(_))));
    assert!(matches!(read_secret_file_0600(&sock_path, 4096), Err(FsSecError::NotRegularFile(_))));
    assert!(matches!(atomic_write_0600(&sock_path, b"x"), Err(FsSecError::NotRegularFile(_))));

    // 不存在的路径与空路径
    let missing = td.path().join("does-not-exist");
    let nf = read_secret_file_0600(&missing, 4096).unwrap_err();
    assert!(nf.is_not_found() && !nf.is_insecure());
    assert!(check_dir_0700(&missing, false).unwrap_err().is_not_found());
    assert!(check_regular_no_symlink(&missing).unwrap_err().is_not_found());

    let empty = Path::new("");
    assert!(matches!(ensure_dir_0700(empty), Err(FsSecError::EmptyPath)));
    assert!(matches!(check_dir_0700(empty, false), Err(FsSecError::EmptyPath)));
    assert!(matches!(check_regular_no_symlink(empty), Err(FsSecError::EmptyPath)));
    assert!(matches!(read_secret_file_0600(empty, 16), Err(FsSecError::EmptyPath)));
    assert!(matches!(atomic_write_0600(empty, b"x"), Err(FsSecError::EmptyPath)));

    // sync_parent_dir：正常目录成功，不存在路径返回 NotFound
    sync_parent_dir(&dir).unwrap();
    assert!(sync_parent_dir(&missing).unwrap_err().is_not_found());
}

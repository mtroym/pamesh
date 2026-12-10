use super::*;
use std::os::unix::fs::PermissionsExt;

fn perm(p: &Path) -> u32 {
    fs::metadata(p).unwrap().permissions().mode() & 0o777
}

#[test]
fn state_roundtrip() {
    let mut st = State::new("mac");
    st.genesis = Some([7; 32]);
    st.ctr_floor = 42;
    st.sent.insert("d/x".into(), 9);
    st.recv.insert(("d/x".into(), Fpr([1; 32])), 5);
    st.recv.insert(("n/a b".into(), Fpr([2; 32])), 6); // 会话名里有空格也不会和 fpr 混在一起
    st.high = Some(Head { n: 3, h: [4; 32] });
    let b = st.to_bytes();
    assert_eq!(State::from_bytes(&b).unwrap(), st);
    assert!(State::from_bytes(br#"{"v":1,"cid":"mac","recv":{"d/x 00":1}}"#).is_err(), "v1 的状态不读");
    assert!(State::from_bytes(br#"{"v":2,"cid":"mac","genesis":"zz"}"#).is_err());
}

#[test]
fn identity_file_and_permissions() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("sub").join("mac");
    let id = create_member(&dir, "mac").unwrap();
    assert!(matches!(create_member(&dir, "mac"), Err(StoreError::IdentityExists(_))), "不能覆盖已有身份");
    let (id2, st, _store) = open_dir(&dir).unwrap();
    assert_eq!(id2.fpr(), id.fpr());
    assert_eq!(id2.cid(), "mac");
    assert_eq!(st.genesis, None);
    assert_eq!(perm(&identity_path(&dir)), 0o600);
    assert_eq!(perm(&dir.join(FILE_STATE)), 0o600);
    assert_eq!(perm(&dir), 0o700);
    assert!(!pinned(&dir).unwrap());
    assert!(matches!(create_member(&tmp.path().join("x"), "bad cid"), Err(StoreError::BadCid)));
    // 64 字节最长 cid 的身份文件读写也不扩容
    let long_dir = tmp.path().join("long");
    let long_cid = "m".repeat(64);
    let long_id = create_member(&long_dir, &long_cid).unwrap();
    let (long_id2, _, _) = open_dir(&long_dir).unwrap();
    assert_eq!(long_id2.fpr(), long_id.fpr());
}

/// 同时创建：只有一个成功，不留临时文件。
#[test]
fn concurrent_create() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("race");
    let ok: usize = std::thread::scope(|s| {
        let hs: Vec<_> = (0..16).map(|_| s.spawn(|| create_member(&dir, "mac").is_ok())).collect();
        hs.into_iter().map(|h| h.join().unwrap() as usize).sum()
    });
    assert_eq!(ok, 1, "同时创建成功了 {ok} 个");
    let mut names: Vec<String> = fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    assert_eq!(names, ["identity.json", "lock", "state.json"], "留下了临时文件");
}

/// 先写状态、再写身份：崩在中间（有状态、没身份）能重来；已经钉住名册的状态不被 create_member 覆盖。
#[test]
fn create_crash_consistency() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("a");
    mkdir(&dir).unwrap();
    write_file(&dir.join(FILE_STATE), &State::new("x").to_bytes(), false).unwrap(); // 上次崩在写身份之前
    create_member(&dir, "phone").expect("有状态、没身份：应能重来");
    assert!(create_member(&dir, "phone").is_err(), "已有身份不能再生成");

    let dir2 = tmp.path().join("b");
    mkdir(&dir2).unwrap();
    let st = State { genesis: Some([0xab; 32]), ..State::new("x") };
    write_file(&dir2.join(FILE_STATE), &st.to_bytes(), false).unwrap();
    assert!(matches!(create_member(&dir2, "phone"), Err(StoreError::PinnedWithoutIdentity(_))), "钉住了名册的状态不能被覆盖");
    let (id, _rk, g) = create_first_device(&dir2, "mac", 1).expect("init 可以覆盖（身份不在的）残留状态");
    assert!(pinned(&dir2).unwrap());
    let (_, st, _) = open_dir(&dir2).unwrap();
    assert_eq!(st.genesis, Some(g.hash()));
    assert_eq!(st.cid, id.cid());

    // 读不懂的状态：不覆盖
    let dir3 = tmp.path().join("c");
    mkdir(&dir3).unwrap();
    fs::write(dir3.join(FILE_STATE), b"{not json").unwrap();
    assert!(matches!(create_member(&dir3, "phone"), Err(StoreError::StateFormat(_))));

    // 目录被别的进程锁着时不能生成、不能打开
    let dir4 = tmp.path().join("d");
    create_member(&dir4, "vps").unwrap();
    let held = open_dir(&dir4).unwrap();
    assert!(matches!(open_dir(&dir4), Err(StoreError::Locked(_))), "同一身份同时只能一个进程");
    assert!(matches!(create_member(&dir4, "x"), Err(StoreError::Locked(_))));
    drop(held);
    assert!(open_dir(&dir4).is_ok(), "锁随 DirStore 一起放掉");
    // 身份还在、状态丢了
    fs::remove_file(dir4.join(FILE_STATE)).unwrap();
    assert!(matches!(open_dir(&dir4), Err(StoreError::StateLost(_))));
}

#[test]
fn dir_store_saves_atomically() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("m");
    create_member(&dir, "m").unwrap();
    let (_id, mut st, mut store) = open_dir(&dir).unwrap();
    st.ctr_floor = 77;
    store.save(&st.to_bytes()).unwrap();
    drop(store);
    let (_id, st2, _) = open_dir(&dir).unwrap();
    assert_eq!(st2.ctr_floor, 77);
    assert_eq!(perm(&dir.join(FILE_STATE)), 0o600);
    let mut m = MemStore::new();
    m.save(b"x").unwrap();
    m.set_fail(true);
    assert!(m.save(b"y").is_err());
    assert_eq!(m.get().unwrap(), b"x");
}

/// 崩溃残留的 `.identity.json.tmp*`、`.state.json.tmp*` 在下次 `create_member` / `open_dir` 拿锁后清掉，
/// 同目录里别的客户端文件（如游标、出箱临时文件）不动。
#[test]
fn leftover_tmp_files_cleaned() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("clean");
    mkdir(&dir).unwrap();
    fs::write(dir.join(".identity.json.tmp0102030405060708"), b"secret1").unwrap();
    fs::write(dir.join(".state.json.tmpaabbccddeeff0011"), b"state1").unwrap();
    fs::write(dir.join("cursor.json"), b"{}").unwrap();
    fs::write(dir.join(".other.tmp1234"), b"keep").unwrap();

    create_member(&dir, "mac").unwrap();
    assert!(!dir.join(".identity.json.tmp0102030405060708").exists());
    assert!(!dir.join(".state.json.tmpaabbccddeeff0011").exists());
    assert!(dir.join("cursor.json").exists());
    assert!(dir.join(".other.tmp1234").exists());

    fs::write(dir.join(".identity.json.tmp1111111111111111"), b"secret2").unwrap();
    fs::write(dir.join(".state.json.tmp2222222222222222"), b"state2").unwrap();
    // 同前缀目录或后缀非 16 位小写 hex 的文件不动，也不让 open_dir 报错
    fs::create_dir(dir.join(".state.json.tmp0102030405060708")).unwrap();
    fs::write(dir.join(".state.json.tmp_keep"), b"keep2").unwrap();
    let (_id, _st, _store) = open_dir(&dir).unwrap();
    assert!(!dir.join(".identity.json.tmp1111111111111111").exists());
    assert!(!dir.join(".state.json.tmp2222222222222222").exists());
    assert!(dir.join(".state.json.tmp0102030405060708").is_dir());
    assert!(dir.join(".state.json.tmp_keep").exists());
    assert!(dir.join("cursor.json").exists());
    assert!(dir.join(".other.tmp1234").exists());

    // identity.json 是悬空软链接时 create_first_device 仍必须提前报 IdentityExists，不先改写已有 state.json
    #[cfg(unix)]
    {
        let dir_sym = tmp.path().join("dangling_sym");
        mkdir(&dir_sym).unwrap();
        let orig_state = State { ctr_floor: 999, ..State::new("old") }.to_bytes();
        fs::write(dir_sym.join(FILE_STATE), &orig_state).unwrap();
        std::os::unix::fs::symlink("/nonexistent/target", identity_path(&dir_sym)).unwrap();
        assert!(matches!(create_first_device(&dir_sym, "mac", 1), Err(StoreError::IdentityExists(_))));
        assert_eq!(fs::read(dir_sym.join(FILE_STATE)).unwrap(), orig_state, "悬空软链接身份下也不能先改写 state.json");
    }
}

/// 补齐 store 变异检查里存活下来的路径：
/// - `save_identity` 直接写已有身份文件报 `IdentityExists`，不改原身份；
/// - 已有身份时 `create_member` / `create_first_device` 提前拦住，绝不先改写 `state.json`；
/// - 写 `state.json` 失败时（如目标是目录），不会留下已创建的 `identity.json`；
/// - `open_dir` 发现 `state.json` 和 `identity.json` 的 cid 不一致时报 `StateFormat`；
/// - 合法 v2 JSON 结构但版本号是 1 或 3，状态和身份都拒绝。
#[test]
fn surviving_mutations_store_guards() {
    let tmp = tempfile::tempdir().unwrap();

    // 已有身份时不覆盖身份，也不破坏已有状态
    let dir1 = tmp.path().join("s1_s2");
    let orig = create_member(&dir1, "mac").unwrap();
    let other = Identity::generate("other").unwrap();
    assert!(matches!(save_identity(&identity_path(&dir1), &other), Err(StoreError::IdentityExists(_))));
    assert_eq!(load_identity(&identity_path(&dir1)).unwrap().fpr(), orig.fpr());

    let mut custom_st = State::new("mac");
    custom_st.ctr_floor = 999;
    custom_st.genesis = Some([0x55; 32]);
    let st_bytes = custom_st.to_bytes();
    write_file(&dir1.join(FILE_STATE), &st_bytes, false).unwrap();
    assert!(matches!(create_member(&dir1, "phone"), Err(StoreError::IdentityExists(_))));
    assert_eq!(fs::read(dir1.join(FILE_STATE)).unwrap(), st_bytes, "create_member 不得先改写已有状态");
    assert!(matches!(create_first_device(&dir1, "phone", 1), Err(StoreError::IdentityExists(_))));
    assert_eq!(fs::read(dir1.join(FILE_STATE)).unwrap(), st_bytes, "create_first_device 不得先改写已有状态");

    // 先写状态、再写身份；写状态失败时身份文件不能出现
    let dir3 = tmp.path().join("s3");
    mkdir(&dir3).unwrap();
    fs::create_dir(dir3.join(FILE_STATE)).unwrap();
    assert!(matches!(create_member(&dir3, "mac"), Err(StoreError::Io(_))));
    assert!(!identity_path(&dir3).exists(), "写状态失败不能先落盘身份");
    assert!(matches!(create_first_device(&dir3, "mac", 1), Err(StoreError::Io(_))));
    assert!(!identity_path(&dir3).exists(), "init 写状态失败也不能先落盘身份");

    // open_dir 核对 cid
    let dir4 = tmp.path().join("s4");
    create_member(&dir4, "mac").unwrap();
    write_file(&dir4.join(FILE_STATE), &State::new("other").to_bytes(), false).unwrap();
    assert!(matches!(open_dir(&dir4), Err(StoreError::StateFormat(_))));

    // 合法 v2 字段结构、版本号改成 1 或 3，状态与身份都必须拒绝
    let valid_st = String::from_utf8(State::new("mac").to_bytes()).unwrap();
    for bad_v in [1u32, 3u32] {
        let bad = valid_st.replacen("\"v\":2", &format!("\"v\":{bad_v}"), 1);
        assert_ne!(bad, valid_st);
        assert!(State::from_bytes(bad.as_bytes()).is_err(), "State v={bad_v} 应拒绝");
    }
    let dir5 = tmp.path().join("s5_s6");
    create_member(&dir5, "mac").unwrap();
    let valid_id = fs::read_to_string(identity_path(&dir5)).unwrap();
    for bad_v in [1u32, 3u32] {
        let bad = valid_id.replacen("\"v\":2", &format!("\"v\":{bad_v}"), 1);
        assert_ne!(bad, valid_id);
        fs::write(identity_path(&dir5), bad.as_bytes()).unwrap();
        assert!(matches!(open_dir(&dir5), Err(StoreError::IdentityFormat(_))), "Identity v={bad_v} 应拒绝");
    }
}

/// 「不支持目录 fsync」按 `io::ErrorKind`（`Unsupported` / `InvalidInput`）和本平台的 `libc::ENOTSUP` / `EOPNOTSUPP` 判，
/// EIO 之类的真错误不算。原来手写的 errno 列表 22 / 38 / 45 / 78 / 95 / 102 里，只有本平台的 EINVAL / ENOSYS / ENOTSUP / EOPNOTSUPP
/// 还算（Linux 上 45 / 78 / 102 是 EL2NSYNC / EREMCHG / ENETRESET，macOS 上 38 / 95 是 ENOTSOCK / EMULTIHOP）。
#[test]
fn dir_sync_unsupported_by_kind_and_platform_errno() {
    let raw = io::Error::from_raw_os_error;
    let yes = [
        io::Error::new(io::ErrorKind::Unsupported, "u"),
        io::Error::new(io::ErrorKind::InvalidInput, "i"),
        raw(libc::EINVAL),
        raw(libc::ENOSYS),
        raw(libc::ENOTSUP),
        raw(libc::EOPNOTSUPP),
    ];
    for e in yes {
        assert!(is_dir_sync_unsupported(&e), "{e:?} 应算「不支持」");
    }
    for e in [raw(libc::EIO), raw(libc::ENOSPC), raw(libc::EROFS), raw(libc::EACCES), io::Error::other("eio")] {
        assert!(!is_dir_sync_unsupported(&e), "{e:?} 是真错误，不能当「不支持」只报一次");
    }
    let unsupported = [libc::EINVAL, libc::ENOSYS, libc::ENOTSUP, libc::EOPNOTSUPP];
    for c in [22, 38, 45, 78, 95, 102] {
        assert_eq!(is_dir_sync_unsupported(&raw(c)), unsupported.contains(&c), "errno {c}（{}）", raw(c));
    }
}

/// 建身份时目录 fsync 失败分两步处理，link 身份之后的问题不悄悄吞掉。
/// - 写状态之后报 EIO：返回错误、不 link 身份（恢复密钥还没交出去），撤掉注入后重跑能建好；
/// - 报「不支持」（ENOTSUP 或 `InvalidInput`）：照常建好，告警只有一条；
/// - link 身份之后报 EIO、删临时文件失败：照常建好、恢复密钥照常返回，两条都在 `warnings` 里；残留的临时文件下次拿锁时清掉。
#[test]
fn create_dir_fsync_failure_policy() {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            set_test_sync_dir_err(None);
            set_test_remove_tmp_err(None);
        }
    }
    let _reset = Reset;
    fn eio() -> io::Error {
        io::Error::from_raw_os_error(libc::EIO)
    }
    fn enotsup() -> io::Error {
        io::Error::from_raw_os_error(libc::ENOTSUP)
    }
    fn einval_kind() -> io::Error {
        io::Error::new(io::ErrorKind::InvalidInput, "EINVAL")
    }
    fn unlink_denied() -> io::Error {
        io::Error::new(io::ErrorKind::PermissionDenied, "unlink 被拒")
    }
    let is_eio = |r: &Result<(), StoreError>| matches!(r, Err(StoreError::Io(e)) if e.raw_os_error() == Some(libc::EIO));
    let tmp = tempfile::tempdir().unwrap();

    // 写状态之后目录 fsync 报 EIO → 报错中止，没有身份文件
    let d_init = tmp.path().join("state_eio_init");
    set_test_sync_dir_err_after(FILE_STATE, eio);
    assert!(is_eio(&create_first_device_with_warnings(&d_init, "mac", 1).map(|_| ())), "状态那一步的 EIO 要报错");
    assert!(!identity_path(&d_init).exists(), "状态的目录项没落盘就不能去 link 身份");
    let d_member = tmp.path().join("state_eio_member");
    assert!(is_eio(&create_member_with_warnings(&d_member, "phone").map(|_| ())));
    assert!(!identity_path(&d_member).exists());
    // 中止是安全的：撤掉注入后重跑都能建好（init 能覆盖钉住了创世、没身份的状态）
    set_test_sync_dir_err(None);
    let c = create_first_device_with_warnings(&d_init, "mac", 1).expect("有状态、没身份：init 重跑能建好");
    assert!(c.warnings.is_empty(), "{:?}", c.warnings);
    assert!(create_member_with_warnings(&d_member, "phone").expect("重跑能建好").warnings.is_empty());

    // 「不支持」：两步都报，照常建好、告警只有一条
    for (i, mk) in [enotsup as fn() -> io::Error, einval_kind].into_iter().enumerate() {
        let d = tmp.path().join(format!("unsupported{i}"));
        set_test_sync_dir_err(Some(mk));
        let c = create_first_device_with_warnings(&d, "mac", 1).expect("不支持目录 fsync 时照常建好");
        set_test_sync_dir_err(None);
        assert_eq!(c.warnings.len(), 1, "{:?}", c.warnings);
        assert!(c.warnings[0].to_string().contains("不支持目录 fsync"), "{}", c.warnings[0]);
        assert!(pinned(&d).unwrap());
        open_dir(&d).expect("建好的身份能打开");
    }

    // link 身份之后目录 fsync 报 EIO、删临时文件也失败 → 照常建好、恢复密钥照常返回，两条告警都带出来
    let d_post = tmp.path().join("post_link");
    set_test_sync_dir_err_after(FILE_IDENTITY, eio);
    set_test_remove_tmp_err(Some(unlink_denied));
    let c = create_first_device_with_warnings(&d_post, "mac", 1).expect("身份已经 link，不能报错丢掉恢复密钥");
    set_test_sync_dir_err(None);
    set_test_remove_tmp_err(None);
    let msgs: Vec<String> = c.warnings.iter().map(|e| e.to_string()).collect();
    assert_eq!(msgs.len(), 2, "删临时文件失败、link 之后目录 fsync 失败都要带出来：{msgs:?}");
    assert!(msgs[0].contains("删不掉临时文件") && c.warnings[0].kind() == io::ErrorKind::PermissionDenied, "{msgs:?}");
    assert!(msgs[1].contains("link 之后目录 fsync 失败"), "{msgs:?}");
    let (id_post, _rk, g_post) = c.value;
    let left: Vec<String> =
        fs::read_dir(&d_post).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).filter(|n| is_our_tmp(n)).collect();
    assert_eq!(left.len(), 1, "删不掉的临时文件留在目录里：{left:?}");
    assert!(left[0].starts_with(".identity.json.tmp"), "{left:?}");
    let (id2, st2, _store) = open_dir(&d_post).unwrap();
    assert_eq!(id2.fpr(), id_post.fpr());
    assert_eq!(st2.genesis, Some(g_post.hash()));
    assert!(!d_post.join(&left[0]).exists(), "下次拿目录锁时清掉残留的私钥硬链接");

    // create_member 也一样带出告警
    let d_post_m = tmp.path().join("post_link_member");
    set_test_sync_dir_err_after(FILE_IDENTITY, eio);
    let c = create_member_with_warnings(&d_post_m, "vps").expect("身份已经 link，不报错");
    set_test_sync_dir_err(None);
    assert_eq!(c.warnings.len(), 1, "{:?}", c.warnings);
    assert!(c.warnings[0].to_string().contains("link 之后目录 fsync 失败"), "{}", c.warnings[0]);
    open_dir(&d_post_m).expect("建好的身份能打开");
}

#[test]
fn open_dir_split_strict_fsync_and_identity_0600_guard() {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            set_test_sync_dir_err(None);
        }
    }
    let _reset = Reset;
    let tmp = tempfile::tempdir().unwrap();

    // 1. 迁移 state.json.roster_acc -> roster_high.json 时若父目录 fsync 失败（EIO），
    //    必须立刻报错中止，绝不能把原 state.json.roster_acc 清空
    let d_mig = tmp.path().join("split_mig");
    let (_id, _rk, g0) = create_first_device(&d_mig, "mac", 1).unwrap();
    let legacy_hw = Head { n: 5, h: [0x77; 32] };
    let legacy_state = State { genesis: Some(g0.hash()), high: Some(legacy_hw), ..State::new("mac") };
    write_file(&d_mig.join(FILE_STATE), &legacy_state.to_bytes(), false).unwrap();

    set_test_sync_dir_err_after(FILE_ROSTER_HIGH, || io::Error::from_raw_os_error(libc::EIO));
    assert!(
        matches!(open_dir_split(&d_mig), Err(StoreError::Io(e)) if e.raw_os_error() == Some(libc::EIO)),
        "roster_high.json 父目录 fsync 失败必须中止迁移"
    );
    let saved_after_fail = State::from_bytes(&fs::read(d_mig.join(FILE_STATE)).unwrap()).unwrap();
    assert_eq!(saved_after_fail.high, Some(legacy_hw), "迁移失败时不得提前擦除 state.json.roster_acc");

    // 撤掉故障后重试：平滑迁移至 roster_high.json 并清空旧字段
    set_test_sync_dir_err(None);
    let (_id2, st_ok, _store, eff_hw, hw_file) = open_dir_split(&d_mig).unwrap();
    assert_eq!(eff_hw, Some(legacy_hw));
    assert_eq!(st_ok.high, None);
    assert_eq!(hw_file.load().unwrap(), Some(legacy_hw));
    let saved_after_ok = State::from_bytes(&fs::read(d_mig.join(FILE_STATE)).unwrap()).unwrap();
    assert_eq!(saved_after_ok.high, None);

    // 2. identity.json 权限含 group/other 位（如 0644）、符号链接或超大小上限均被拒绝
    let d_perm = tmp.path().join("perm_check");
    create_member(&d_perm, "node-a").unwrap();
    fs::set_permissions(identity_path(&d_perm), fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        matches!(open_dir(&d_perm), Err(StoreError::Io(e)) if e.kind() == io::ErrorKind::PermissionDenied),
        "0644 identity.json 必须被拒绝"
    );
    fs::set_permissions(identity_path(&d_perm), fs::Permissions::from_mode(0o600)).unwrap();
    assert!(open_dir(&d_perm).is_ok());

    let d_big = tmp.path().join("big_id");
    create_member(&d_big, "node-b").unwrap();
    fs::write(identity_path(&d_big), vec![b' '; 8192]).unwrap();
    assert!(matches!(open_dir(&d_big), Err(StoreError::Io(e)) if e.kind() == io::ErrorKind::InvalidInput));
}

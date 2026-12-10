use super::*;

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pa-client-state-{tag}-{}", hex::encode(rand::random::<[u8; 6]>())));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn key(n: u8) -> String {
    format!("{n:024x}")
}

fn meta(outbox: Vec<MetaEntry>) -> Meta {
    Meta { v: VERSION, cid: "a".into(), next_cseq: 4, outbox, cursors: [("c".into(), 7)].into() }
}

fn me(n: u8, cseq: i64, len: usize) -> MetaEntry {
    MetaEntry { key: key(n), mid: format!("m{n}"), cseq, conv: "c".into(), len }
}

fn files(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    v.sort();
    v
}

/// 写一遍、读回来：消息体单独成文件、权限 0600 / 0700；元数据不含消息体；不再引用的消息体在元数据落盘后删掉。
#[test]
fn save_load_roundtrip() {
    let d = tmpdir("rt");
    let p = d.join("hub.json");
    assert_eq!(load(&p, "a").unwrap(), None);
    let body = |n: u8| -> Arc<[u8]> { vec![n; 1000].into() };
    let s = Save {
        ver: 1,
        meta: meta(vec![me(1, 2, 1000), me(2, 3, 1000), me(3, 0, 1000)]),
        bodies: vec![(key(1), body(1)), (key(2), body(2)), (key(3), body(3))],
        garbage: vec![],
    };
    save(&p, &s).unwrap();
    let f = load(&p, "a").unwrap().unwrap();
    assert_eq!(f.next_cseq, 4);
    assert_eq!(f.cursors, [("c".to_string(), 7)].into());
    assert_eq!(
        f.outbox.iter().map(|e| (e.key.clone(), e.cseq, e.body.clone())).collect::<Vec<_>>(),
        [(key(1), 2, vec![1; 1000]), (key(2), 3, vec![2; 1000]), (key(3), 0, vec![3; 1000])]
    );
    assert!(std::fs::metadata(&p).unwrap().len() < 1000, "元数据里没有消息体");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&p), 0o600);
        assert_eq!(mode(&bodies_dir(&p)), 0o700);
        assert_eq!(mode(&bodies_dir(&p).join(key(1))), 0o600);
    }
    // 第 1 条 ack 了：只写元数据，元数据落了盘再删它的消息体
    let s = Save { ver: 2, meta: meta(vec![me(2, 3, 1000), me(3, 0, 1000)]), bodies: vec![], garbage: vec![key(1)] };
    save(&p, &s).unwrap();
    assert_eq!(files(&bodies_dir(&p)), [key(2), key(3)]);
    assert_eq!(load(&p, "a").unwrap().unwrap().outbox.len(), 2);
    assert!(load(&p, "b").unwrap_err().contains("不是"));
    std::fs::remove_dir_all(&d).unwrap();
}

/// 锁是排他的；同一个进程里两次打开也互斥；放掉以后能再拿；锁文件 0600、不删；上一级目录不在就报错。
/// 拿不到时报的是 `is_locked()`，别的错不是。
#[test]
fn lock_is_exclusive_until_dropped() {
    let d = tmpdir("lock");
    let p = d.join("hub.json");
    let l = lock(&p).unwrap();
    let e = lock(&p).unwrap_err();
    assert!(e.is_locked() && e.to_string().contains("另一个 Client"), "{e}");
    drop(l);
    let l = lock(&p).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(lock_path(&p)).unwrap().permissions().mode() & 0o777, 0o600);
    }
    drop(l);
    assert!(lock_path(&p).exists(), "锁文件不删");
    let e = lock(&d.join("nope").join("hub.json")).unwrap_err();
    assert!(!e.is_locked() && e.to_string().contains("打不开"), "{e}");
    std::fs::remove_dir_all(&d).unwrap();
}

/// 锁只被占了一小会儿（旧实例刚放、子进程还没 exec 的那一下），`lock` 等一等就拿到，不报错。修之前不等，当场报错。
#[test]
fn lock_waits_out_a_short_hold() {
    let d = tmpdir("lockwait");
    let p = d.join("hub.json");
    let held = lock(&p).unwrap();
    let t = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        drop(held);
    });
    let t0 = Instant::now();
    let l = lock(&p).expect("50 毫秒以后放了，应该等到");
    assert!(t0.elapsed() >= Duration::from_millis(40), "{:?}", t0.elapsed());
    t.join().unwrap();
    drop(l);
    std::fs::remove_dir_all(&d).unwrap();
}

/// 一直被占着，等满 `LOCK_WAIT` 就报 `is_locked()`，不会一直等下去。
#[test]
fn lock_wait_is_bounded() {
    let d = tmpdir("lockbound");
    let p = d.join("hub.json");
    let held = lock(&p).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let p2 = p.clone();
    std::thread::spawn(move || {
        let t0 = Instant::now();
        let r = lock(&p2).map(drop);
        let _ = tx.send((r, t0.elapsed()));
    });
    let (r, took) = rx.recv_timeout(Duration::from_secs(5)).expect("5 秒还没返回：等锁没有上限");
    let e = r.unwrap_err();
    assert!(e.is_locked(), "{e}");
    assert!(took >= LOCK_WAIT && took < LOCK_WAIT * 5, "{took:?}");
    drop(held);
    std::fs::remove_dir_all(&d).unwrap();
}

/// 读到不对的一律拒绝：版本、编号顺序、不合规的条目（含 key）、重复的 key、游标、消息体缺了或者长度不对。
#[test]
fn load_rejects_bad_state() {
    let d = tmpdir("bad");
    let p = d.join("hub.json");
    save(&p, &Save { ver: 1, meta: meta(vec![]), bodies: vec![(key(1), vec![1u8; 3].into())], garbage: vec![] }).unwrap();
    let bad = |m: Meta| {
        write_atomic(&p, &serde_json::to_vec(&m).unwrap()).unwrap();
        load(&p, "a").unwrap_err()
    };
    assert!(bad(Meta { v: 1, ..meta(vec![]) }).contains("版本"));
    assert!(bad(meta(vec![me(1, 2, 3), me(2, 4, 3)])).contains("乱了"));
    assert!(bad(meta(vec![me(1, 0, 3), me(2, 4, 3)])).contains("乱了"));
    assert!(bad(meta(vec![MetaEntry { mid: "m.1".into(), ..me(1, 1, 3) }])).contains("不合规"));
    assert!(bad(meta(vec![MetaEntry { key: "../x".into(), ..me(1, 1, 3) }])).contains("不合规"));
    assert!(bad(meta(vec![me(1, 1, 3), MetaEntry { mid: "m9".into(), ..me(1, 2, 3) }])).contains("不合规"), "key 重复");
    assert!(bad(Meta { cursors: [("a b".into(), 1)].into(), ..meta(vec![]) }).contains("不合规"));
    assert!(bad(meta(vec![me(1, 1, 4)])).contains("字节"), "长度和元数据对不上");
    std::fs::remove_file(bodies_dir(&p).join(key(1))).unwrap();
    assert!(bad(meta(vec![me(1, 1, 3)])).contains("读不了"), "消息体文件不见了");
    std::fs::write(&p, b"{").unwrap();
    assert!(load(&p, "a").unwrap_err().contains("解不开"));
    // 73607fb 的格式（v1，消息体内联）不认
    std::fs::write(&p, br#"{"v":1,"cid":"a","next_cseq":1,"outbox":[],"cursors":{}}"#).unwrap();
    assert!(load(&p, "a").unwrap_err().contains("版本"));
    std::fs::remove_dir_all(&d).unwrap();
}

/// 启动时清掉没被引用的消息体和临时文件（中途崩溃留下的），别的名字的文件不碰；元数据还没有时全是孤儿。
#[test]
fn load_collects_orphans() {
    let d = tmpdir("gc");
    let p = d.join("hub.json");
    let bd = bodies_dir(&p);
    make_dir(&bd).unwrap();
    std::fs::write(bd.join(key(9)), b"x").unwrap();
    std::fs::write(bd.join("README"), b"x").unwrap();
    assert_eq!(load(&p, "a").unwrap(), None);
    assert_eq!(files(&bd), ["README"]);
    save(&p, &Save { ver: 1, meta: meta(vec![me(1, 1, 1)]), bodies: vec![(key(1), vec![1u8].into())], garbage: vec![] }).unwrap();
    std::fs::write(bd.join(key(2)), b"x").unwrap();
    std::fs::write(bd.join(format!("{}.tmp", key(1))), b"x").unwrap();
    std::fs::write(bd.join(format!(".{}.tmp.0123456789abcdef", key(1))), b"x").unwrap();
    assert_eq!(load(&p, "a").unwrap().unwrap().outbox.len(), 1);
    assert_eq!(files(&bd), [key(1), "README".into()]);
    std::fs::remove_dir_all(&d).unwrap();
}

/// 上一级目录不在：写不进去，报错（不替调用方建目录）。
#[test]
fn save_fails_without_parent_dir() {
    let d = tmpdir("noparent");
    let p = d.join("later").join("hub.json");
    let s = Save { ver: 1, meta: meta(vec![me(1, 1, 1)]), bodies: vec![(key(1), vec![1u8].into())], garbage: vec![] };
    assert!(save(&p, &s).is_err());
    let s = Save { ver: 1, meta: meta(vec![]), bodies: vec![], garbage: vec![] };
    assert!(save(&p, &s).is_err());
    std::fs::remove_dir_all(&d).unwrap();
}

/// 消息体目录或父目录的 `sync_dir` 失败时，`save` 必须把错误传出来；消息体目录 fsync 失败时还不能接着写元数据。
#[test]
fn save_propagates_dir_sync_errors() {
    let d = tmpdir("syncerr");
    let p = d.join("hub.json");
    let bd = bodies_dir(&p);
    test_hooks::fail_next_sync_dir(&bd);
    let s = Save { ver: 1, meta: meta(vec![me(1, 1, 3)]), bodies: vec![(key(1), vec![1u8; 3].into())], garbage: vec![] };
    assert!(save(&p, &s).is_err(), "消息体目录 fsync 失败必须报错");
    assert!(!p.exists(), "消息体目录 fsync 失败时不能接着把元数据写出去");

    test_hooks::fail_next_sync_dir(&d);
    let s2 = Save { ver: 1, meta: meta(vec![]), bodies: vec![], garbage: vec![] };
    assert!(save(&p, &s2).is_err(), "父目录 fsync 失败必须报错");
    std::fs::remove_dir_all(&d).unwrap();
}

/// 预先放置的 `.bodies`（符号链接、权限不是 0700）在 `save` / `load` 时都要拒绝；预先放置的 `.tmp` 符号链接不能被跟随
/// 截断目标文件，预先放置的 0666 `.tmp` 普通文件不能让改名后的状态文件继承宽松权限。
#[cfg(unix)]
#[test]
fn bodies_dir_and_tmp_reject_symlinks_and_bad_perms() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let d = tmpdir("sec");
    let p = d.join("hub.json");
    let bd = bodies_dir(&p);
    let other = d.join("other");
    std::fs::create_dir(&other).unwrap();
    std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o700)).unwrap();

    // 1) .bodies 是符号链接：save 和 load 都拒绝
    symlink(&other, &bd).unwrap();
    let s = Save { ver: 1, meta: meta(vec![me(1, 1, 3)]), bodies: vec![(key(1), vec![1u8; 3].into())], garbage: vec![] };
    assert!(save(&p, &s).is_err(), ".bodies 是符号链接时 save 必须拒绝");
    std::fs::remove_file(&bd).unwrap();

    // 2) .bodies 权限是 0777：save 和 load 都拒绝
    std::fs::create_dir(&bd).unwrap();
    std::fs::set_permissions(&bd, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(save(&p, &s).is_err(), ".bodies 是 0777 时 save 必须拒绝");
    write_atomic(&p, &serde_json::to_vec(&meta(vec![])).unwrap()).unwrap();
    assert!(load(&p, "a").is_err(), ".bodies 是 0777 时 load 必须拒绝");
    std::fs::remove_dir_all(&bd).unwrap();
    std::fs::remove_file(&p).unwrap();

    // 3) <state>.tmp 是指向旁处文件的符号链接：使用 CSPRNG 临时文件，不能截断或改写目标文件
    let victim = d.join("victim.txt");
    std::fs::write(&victim, b"keep-me-intact").unwrap();
    let meta_tmp = PathBuf::from(format!("{}.tmp", p.display()));
    symlink(&victim, &meta_tmp).unwrap();
    save(&p, &s).unwrap();
    assert_eq!(std::fs::read(&victim).unwrap(), b"keep-me-intact", "不能跟随 .tmp 符号链接改写目标文件");
    let _ = std::fs::remove_file(&meta_tmp);

    // 4) <state>.tmp 是预先放好的 0666 普通文件：落盘后 hub.json 权限仍必须是 0600
    std::fs::write(&meta_tmp, b"old").unwrap();
    std::fs::set_permissions(&meta_tmp, std::fs::Permissions::from_mode(0o666)).unwrap();
    let s2 = Save { ver: 2, meta: meta(vec![me(1, 1, 3)]), bodies: vec![], garbage: vec![] };
    save(&p, &s2).unwrap();
    assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600, "不能继承旧 .tmp 的 0666 权限");

    // 5) 状态文件本身被替换成符号链接：save 和 load 都必须拒绝且不改写目标
    std::fs::remove_file(&p).unwrap();
    symlink(&victim, &p).unwrap();
    assert!(save(&p, &s2).is_err(), "状态文件是符号链接时 save 必须拒绝");
    assert!(load(&p, "a").is_err(), "状态文件是符号链接时 load 必须拒绝");
    assert_eq!(std::fs::read(&victim).unwrap(), b"keep-me-intact");

    std::fs::remove_dir_all(&d).unwrap();
}

/// 落盘严格遵守「先写消息体、再写元数据、最后删旧消息体」：
/// - 写新消息体失败时，旧的元数据文件完好无损，`load` 仍能正常读回旧状态；
/// - 写元数据失败时，本来要删的旧消息体文件不能提前删掉，`load` 仍能正常读回旧状态。
#[test]
fn save_order_bodies_then_meta_then_garbage() {
    let d = tmpdir("order");
    let p = d.join("hub.json");
    let bd = bodies_dir(&p);
    // 先正常落盘第 1 条
    let s1 = Save { ver: 1, meta: meta(vec![me(1, 1, 3)]), bodies: vec![(key(1), vec![1u8; 3].into())], garbage: vec![] };
    save(&p, &s1).unwrap();

    // 注入第 2 条消息体写入失败；元数据不能被先改成引用第 2 条
    test_hooks::fail_next_write_file(&bd.join(key(2)));
    let s2 = Save { ver: 2, meta: meta(vec![me(1, 1, 3), me(2, 2, 3)]), bodies: vec![(key(2), vec![2u8; 3].into())], garbage: vec![] };
    assert!(save(&p, &s2).is_err());
    let f = load(&p, "a").expect("写消息体失败后旧状态必须还能读回来").unwrap();
    assert_eq!(f.outbox.len(), 1);
    assert_eq!(f.outbox[0].key, key(1));

    // 第 1 条已经 ack（进了 garbage），同时注入元数据写入失败；第 1 条的消息体不能被先删掉
    test_hooks::fail_next_write_file(&p);
    let s3 = Save { ver: 3, meta: meta(vec![]), bodies: vec![], garbage: vec![key(1)] };
    assert!(save(&p, &s3).is_err());
    assert!(bd.join(key(1)).exists(), "元数据没写成时不能先把旧消息体删了");
    let f = load(&p, "a").expect("写元数据失败后旧状态必须还能读回来").unwrap();
    assert_eq!(f.outbox.len(), 1);

    std::fs::remove_dir_all(&d).unwrap();
}

/// 目录 `fsync` 返回 `EINVAL` / `ENOTSUP` / `ENOSYS` 时当成文件系统不支持目录同步，返回 `Ok(Some(_))` 并完成写盘；
/// `EIO` 等真正的 I/O 错误照旧返回 `Err` 且不接着写元数据。
#[test]
fn save_tolerates_unsupported_dir_sync_and_propagates_other_errors() {
    let d = tmpdir("sync-unsup");
    let p = d.join("hub.json");
    let bd = bodies_dir(&p);

    #[cfg(unix)]
    let mut unsupported_errs = vec![
        std::io::Error::from_raw_os_error(22), // EINVAL
        std::io::Error::new(std::io::ErrorKind::Unsupported, "ENOTSUP"),
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "EINVAL"),
    ];
    #[cfg(target_os = "linux")]
    {
        unsupported_errs.push(std::io::Error::from_raw_os_error(95)); // ENOTSUP / EOPNOTSUPP
        unsupported_errs.push(std::io::Error::from_raw_os_error(38)); // ENOSYS
    }
    #[cfg(target_os = "macos")]
    {
        unsupported_errs.push(std::io::Error::from_raw_os_error(45)); // ENOTSUP
        unsupported_errs.push(std::io::Error::from_raw_os_error(78)); // ENOSYS
    }
    #[cfg(not(unix))]
    let unsupported_errs = vec![
        std::io::Error::new(std::io::ErrorKind::Unsupported, "ENOTSUP"),
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "EINVAL"),
    ];

    for (idx, err) in unsupported_errs.into_iter().enumerate() {
        let n = (idx + 1) as u8;
        test_hooks::fail_next_sync_dir_with(&bd, err);
        let s = Save { ver: n as u64, meta: meta(vec![me(n, n as i64, 2)]), bodies: vec![(key(n), vec![n; 2].into())], garbage: vec![] };
        let warn = save(&p, &s).expect("不支持目录 fsync 不该让 save 失败");
        assert!(warn.is_some(), "应该返回不支持说明，方便上层记一次 Note");
        assert_eq!(load(&p, "a").unwrap().unwrap().outbox.len(), 1);
    }

    // 真正的磁盘错误（如 EIO = 5）照旧失败，而且消息体目录同步失败时不覆盖旧元数据
    #[cfg(unix)]
    let io_err = std::io::Error::from_raw_os_error(5);
    #[cfg(not(unix))]
    let io_err = std::io::Error::other("EIO");
    test_hooks::fail_next_sync_dir_with(&bd, io_err);
    let s_bad = Save { ver: 99, meta: meta(vec![me(9, 9, 2)]), bodies: vec![(key(9), vec![9; 2].into())], garbage: vec![] };
    assert!(save(&p, &s_bad).is_err(), "EIO 必须原样报错");
    let f = load(&p, "a").unwrap().unwrap();
    assert_ne!(f.outbox[0].key, key(9), "消息体目录 EIO 时不能把新元数据写进去");

    std::fs::remove_dir_all(&d).unwrap();
}

/// 只删 `garbage`（没有新 `bodies`）的那次落盘，必须在 `write_atomic` 改写元数据**之前**检查 `.bodies` 目录，
/// 否则 `.bodies` 权限异常或被换成符号链接时，元数据已经改成空出箱、函数却返回 `Err`。
#[cfg(unix)]
#[test]
fn garbage_only_save_checks_bodies_dir_before_writing_meta() {
    use std::os::unix::fs::PermissionsExt;

    let d = tmpdir("p2-6");
    let p = d.join("hub.json");
    let bd = bodies_dir(&p);
    let s1 = Save { ver: 1, meta: meta(vec![me(1, 1, 3)]), bodies: vec![(key(1), vec![7u8; 3].into())], garbage: vec![] };
    save(&p, &s1).unwrap();
    let before = std::fs::read(&p).unwrap();

    // 把 .bodies 改成不合规的 0777，再执行「出箱清空、只删 garbage」的落盘
    std::fs::set_permissions(&bd, std::fs::Permissions::from_mode(0o777)).unwrap();
    let s2 = Save { ver: 2, meta: meta(vec![]), bodies: vec![], garbage: vec![key(1)] };
    assert!(save(&p, &s2).is_err(), ".bodies 权限异常时只删垃圾的 save 也必须报错");
    let after = std::fs::read(&p).unwrap();
    assert_eq!(after, before, "检查失败必须在写元数据之前返回，不能先把空出箱元数据写进去");

    // 恢复 0700 后旧状态仍能完整读回，重试落盘也能把垃圾删干净
    std::fs::set_permissions(&bd, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(load(&p, "a").unwrap().unwrap().outbox.len(), 1);
    save(&p, &s2).unwrap();
    assert!(load(&p, "a").unwrap().unwrap().outbox.is_empty());
    assert!(files(&bd).is_empty());

    std::fs::remove_dir_all(&d).unwrap();
}

/// `<state>.lock` 不能跟随符号链接（无论指向已有文件还是悬空目标），也不能接受目录等非普通文件。
#[cfg(unix)]
#[test]
fn lock_rejects_symlink_and_non_regular_file() {
    use std::os::unix::fs::symlink;

    let d = tmpdir("p2-7");
    let p = d.join("hub.json");
    let lp = lock_path(&p);

    // 1) 指向已有普通文件的符号链接：拒绝，而且不能锁住目标文件
    let victim = d.join("victim");
    std::fs::write(&victim, b"keep").unwrap();
    symlink(&victim, &lp).unwrap();
    let err = lock(&p).expect_err(".lock 是符号链接时必须拒绝");
    assert!(!err.is_locked(), "{err}");
    let vf = std::fs::OpenOptions::new().read(true).write(true).open(&victim).unwrap();
    vf.try_lock().expect("不能跟随符号链接给目标文件加锁");
    drop(vf);
    std::fs::remove_file(&lp).unwrap();

    // 2) 悬空符号链接（测 create(true) + O_NOFOLLOW）：拒绝，且不能在悬空目标处新建文件
    let missing = d.join("should-not-be-created");
    symlink(&missing, &lp).unwrap();
    assert!(lock(&p).is_err(), ".lock 是悬空符号链接时必须拒绝");
    assert!(!missing.exists(), "不能跟随悬空符号链接创建目标文件");
    std::fs::remove_file(&lp).unwrap();

    // 3) .lock 是目录：拒绝
    std::fs::create_dir(&lp).unwrap();
    assert!(lock(&p).is_err(), ".lock 是目录时必须拒绝");
    std::fs::remove_dir(&lp).unwrap();

    // 4) 正常情况：自动创建 0600 普通文件并加锁成功
    let f = lock(&p).expect("正常路径应该能建锁文件并加锁");
    drop(f);
    std::fs::remove_dir_all(&d).unwrap();
}

/// 绕过 `lock` 里打开前的那层检查，直接用 `open_lock_file` 打开符号链接（指向已有文件、悬空两种），内核必须
/// 因为 `O_NOFOLLOW` 拒绝（Linux / macOS 上是 `ELOOP`），目标文件不被建出来、也没被打开。上面那个测试有打开前检查兜着，
/// 单独去掉 `O_NOFOLLOW` 抓不到，这个能。
#[cfg(unix)]
#[test]
fn open_lock_file_refuses_symlink_with_eloop() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let d = tmpdir("nofollow");
    let victim = d.join("victim");
    std::fs::write(&victim, b"keep").unwrap();
    let missing = d.join("should-not-be-created");
    for (name, target) in [("existing.lock", &victim), ("dangling.lock", &missing)] {
        let link = d.join(name);
        symlink(target, &link).unwrap();
        let err = open_lock_file(&link).expect_err("带 O_NOFOLLOW 打开符号链接必须失败");
        // FreeBSD 回 EMLINK、NetBSD 回 EFTYPE；这里只在跑测试的 Linux / macOS 上核对错误码
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios"))]
        assert_eq!(err.raw_os_error(), Some(libc::ELOOP), "{name}：{err:?}");
        #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios")))]
        let _ = (name, err);
    }
    assert!(!missing.exists(), "不能跟随悬空符号链接创建目标文件");
    assert_eq!(std::fs::read(&victim).unwrap(), b"keep");

    // 不是符号链接时照常新建，权限 0600
    let lp = d.join("plain.lock");
    drop(open_lock_file(&lp).expect("普通路径应该能打开"));
    assert_eq!(std::fs::metadata(&lp).unwrap().permissions().mode() & 0o777, 0o600);
    std::fs::remove_dir_all(&d).unwrap();
}

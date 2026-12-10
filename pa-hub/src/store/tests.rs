use super::*;

fn tmp() -> (tempdir::Dir, Store) {
    let d = tempdir::Dir::new();
    let s = Store::open(&d.path("hub.db")).unwrap();
    (d, s)
}

mod tempdir {
    pub struct Dir(std::path::PathBuf);
    impl Dir {
        pub fn new() -> Dir {
            let p = std::env::temp_dir().join(format!("pa-hub-test-{}", hex::encode(rand::random::<[u8; 8]>())));
            std::fs::create_dir_all(&p).unwrap();
            Dir(p)
        }
        pub fn path(&self, f: &str) -> String {
            self.0.join(f).to_string_lossy().into_owned()
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

#[tokio::test]
async fn append_rules() {
    let (_d, s) = tmp();
    let r = s.append("a", 1, "m1", "c", b"x".to_vec()).await.unwrap();
    assert_eq!((r.status, r.seq, r.cseq, r.expect), (Status::Stored, 1, 1, 2));
    // 同一个 mid 再来：不管 cseq 是几都是 dup，带当初的 cseq / seq
    let r = s.append("a", 9, "m1", "c", b"x".to_vec()).await.unwrap();
    assert_eq!((r.status, r.seq, r.cseq, r.expect), (Status::Dup, 1, 1, 2));
    // 同一个 mid 内容不一样：idclash
    let r = s.append("a", 2, "m1", "c", b"y".to_vec()).await.unwrap();
    assert_eq!((r.status, r.expect), (Status::IdClash, 2));
    let r = s.append("a", 2, "m1", "d", b"x".to_vec()).await.unwrap();
    assert_eq!(r.status, Status::IdClash);
    // 跳号：gap；旧号：conflict
    let r = s.append("a", 3, "m3", "c", b"z".to_vec()).await.unwrap();
    assert_eq!((r.status, r.expect), (Status::Gap, 2));
    let r = s.append("a", 1, "m0", "c", b"z".to_vec()).await.unwrap();
    assert_eq!((r.status, r.expect), (Status::Conflict, 2));
    // 别的发送方各自编号，seq 按 conv 递增
    let r = s.append("b", 1, "m1", "c", b"w".to_vec()).await.unwrap();
    assert_eq!((r.status, r.seq), (Status::Stored, 2));
    assert!(s.append("a", 0, "m", "c", vec![]).await.is_err());
    assert!(s.append("a", 2, "", "c", vec![]).await.is_err());
    assert_eq!(s.last_cseq("a").await.unwrap(), 1);
    assert_eq!(s.last_cseq("zz").await.unwrap(), 0);
    assert_eq!(s.last_seq("c").await.unwrap(), 2);
}

#[tokio::test]
async fn after_limits() {
    let (_d, s) = tmp();
    for i in 1..=5 {
        s.append("a", i, &format!("m{i}"), "c", vec![0u8; 10]).await.unwrap();
    }
    let (m, more) = s.after("c", 0, 3, 1000).await.unwrap();
    assert_eq!((m.len(), more), (3, true));
    let (m, more) = s.after("c", 3, 3, 1000).await.unwrap();
    assert_eq!((m.len(), more, m[0].seq), (2, false, 4));
    // 字节上限：至少一条；超了就停、more = true
    let (m, more) = s.after("c", 0, 100, 25).await.unwrap();
    assert_eq!((m.len(), more), (2, true));
    let (m, more) = s.after("c", 0, 100, 5).await.unwrap();
    assert_eq!((m.len(), more), (1, true));
}

#[tokio::test]
async fn reopen_and_version() {
    let d = tempdir::Dir::new();
    let p = d.path("hub.db");
    {
        let s = Store::open(&p).unwrap();
        s.append("a", 1, "m1", "c", b"x".to_vec()).await.unwrap();
    }
    // 等存储线程关库
    tokio::time::sleep(Duration::from_millis(50)).await;
    let s = Store::open(&p).unwrap();
    assert_eq!(s.last_seq("c").await.unwrap(), 1);
    assert_eq!(s.page(Table::Convs, None).await.unwrap(), [("c".to_string(), 1)]);
    assert_eq!(s.page(Table::Senders, None).await.unwrap(), [("a".to_string(), 1)]);
    drop(s);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let c = Connection::open(&p).unwrap();
    c.execute_batch("PRAGMA user_version = 1").unwrap();
    drop(c);
    let err = Store::open(&p).err().unwrap();
    assert!(err.contains("版本是 1"), "{err}");
}

#[tokio::test]
async fn close_checkpoints() {
    let d = tempdir::Dir::new();
    let p = d.path("hub.db");
    let s = Store::open(&p).unwrap();
    s.append("a", 1, "m1", "c", vec![7u8; 4096]).await.unwrap();
    assert!(std::path::Path::new(&format!("{p}-wal")).exists());
    s.close().await.unwrap();
    // 关库后只剩 hub.db，消息在主文件里
    assert!(!std::path::Path::new(&format!("{p}-wal")).exists());
    assert!(!std::path::Path::new(&format!("{p}-shm")).exists());
    assert!(s.last_seq("c").await.is_err());
    assert!(s.close().await.is_err());
    let c = Connection::open(&p).unwrap();
    let n: i64 = c.query_row("SELECT count(*) FROM msgs", [], |r| r.get(0)).unwrap();
    assert_eq!(n, 1);
}

/// 翻页：按字节序、每行一次、不足一页就到头；`after` 之后的才返回。
#[tokio::test]
async fn pages_in_byte_order() {
    let d = tempdir::Dir::new();
    let p = d.path("hub.db");
    let s = Store::open(&p).unwrap();
    // 直接往表里灌（一条一条 append 要 fsync，太慢）
    let mut want: Vec<(String, i64)> = (0..PAGE_ROWS * 2 + 7).map(|i| (format!("c{:05}", (i * 7919) % 100_000), i as i64)).collect();
    want.extend([("Z".into(), 1), ("_".into(), 2), ("a".into(), 3), ("sys/x".into(), 4), ("@".into(), 5)]);
    {
        let mut c = Connection::open(&p).unwrap();
        let tx = c.transaction().unwrap();
        for (k, v) in &want {
            tx.execute("INSERT INTO convs (conv, last_seq) VALUES (?1, ?2)", params![k, v]).unwrap();
        }
        tx.commit().unwrap();
    }
    want.sort();
    let mut got = Vec::new();
    let mut after = None;
    let mut pages = 0;
    loop {
        let pg = s.page(Table::Convs, after.clone()).await.unwrap();
        pages += 1;
        assert!(pg.len() <= PAGE_ROWS);
        let end = pg.len() < PAGE_ROWS;
        after = pg.last().map(|(k, _)| k.clone());
        got.extend(pg);
        if end {
            break;
        }
    }
    assert_eq!(got, want);
    assert_eq!(pages, want.len() / PAGE_ROWS + 1);
    assert!(s.page(Table::Senders, None).await.unwrap().is_empty());
    s.close().await.unwrap();
}

/// 页缓存有上限：扫过远多于 1 MiB 的表页之后，SQLite 自己的页缓存不超过 `CACHE_KIB`（加页头）。消息体用小的：
/// 大的消息体放在溢出页里，SQLite 直接从文件读、不经过页缓存（SQLITE_DIRECT_OVERFLOW_READ），量不出上限。
/// 同一个扫描在默认设置（2000 KiB）的连接上先量一次，确认扫描确实把页缓存用满了，免得量的根本没进页缓存。
#[tokio::test]
async fn cache_is_capped() {
    const ROWS: i64 = 32768;
    const BODY: usize = 160;
    let d = tempdir::Dir::new();
    let p = d.path("hub.db");
    {
        let s = Store::open(&p).unwrap();
        let mut c = Connection::open(&p).unwrap();
        let tx = c.transaction().unwrap();
        for i in 1..=ROWS {
            tx.execute(
                "INSERT INTO msgs (conv, seq, sender, cseq, mid, ts, hash, body) VALUES ('c', ?1, 'a', ?1, ?2, 0, x'00', ?3)",
                params![i, format!("m{i}"), vec![7u8; BODY]],
            )
            .unwrap();
        }
        tx.commit().unwrap();
        drop(c);
        s.close().await.unwrap();
    }
    // 扫一遍整张 msgs（约 7 MB 的表页），返回扫完时页缓存占的字节数
    let used = |conn: &Connection| {
        let n: i64 = conn.query_row("SELECT sum(length(body)) FROM msgs", [], |r| r.get(0)).unwrap();
        assert_eq!(n, ROWS * BODY as i64);
        let (mut cur, mut hi) = (0i32, 0i32);
        // SAFETY:handle 在 conn 活着时有效；只读一个状态计数
        #[allow(unsafe_code)]
        let rc =
            unsafe { rusqlite::ffi::sqlite3_db_status(conn.handle(), rusqlite::ffi::SQLITE_DBSTATUS_CACHE_USED, &mut cur, &mut hi, 0) };
        assert_eq!(rc, rusqlite::ffi::SQLITE_OK);
        cur as i64
    };
    let plain = used(&Connection::open(&p).unwrap());
    assert!(plain > CACHE_KIB * 1024 * 3 / 2, "默认设置的连接只用了 {plain} 字节：扫描没把页缓存用满，量不出上限");
    let capped = used(&open_conn(&p).unwrap());
    assert!(capped <= CACHE_KIB * 1024 * 11 / 10 + (64 << 10), "页缓存用了 {capped} 字节（默认设置 {plain}）");
}

#[tokio::test]
async fn append_waits_for_lock() {
    let d = tempdir::Dir::new();
    let p = d.path("hub.db");
    let s = Store::open(&p).unwrap();
    s.append("a", 1, "m1", "c", b"x".to_vec()).await.unwrap();
    // 另一条连接占着写锁 300ms：IMMEDIATE 事务按 busy_timeout 等，而不是立刻报 BUSY
    let other = Connection::open(&p).unwrap();
    other.execute_batch("BEGIN IMMEDIATE; INSERT INTO senders (sender, last_cseq) VALUES ('z', 9)").unwrap();
    let h = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        other.execute_batch("COMMIT").unwrap();
    });
    let t = std::time::Instant::now();
    let r = s.append("a", 2, "m2", "c", b"y".to_vec()).await.unwrap();
    assert_eq!(r.status, Status::Stored);
    assert!(t.elapsed() >= Duration::from_millis(250), "{:?}", t.elapsed());
    h.join().unwrap();
    assert_eq!(s.last_cseq("z").await.unwrap(), 9);
}

/// SQLite v2 → v3 幂等迁移回归：保留已有 v2 历史数据（零重写 `msgs`），建出 `roster_dead` 并升 `user_version = 3`；
/// 重复打开幂等，未知未来版本（如 v4）fail-closed 拒绝打开。
#[tokio::test]
async fn v2_to_v3_migration_is_idempotent_and_preserves_data() {
    let d = tempdir::Dir::new();
    let p = d.path("legacy-v2.db");
    {
        let c = Connection::open(&p).unwrap();
        c.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;").unwrap();
        c.execute_batch(SCHEMA).unwrap();
        c.execute_batch("PRAGMA user_version = 2;").unwrap();
        c.execute(
            "INSERT INTO msgs (conv, seq, sender, cseq, mid, ts, hash, body) VALUES ('sys/roster', 1, 'dev', 1, 'm1', 100, x'01', x'deadbeef')",
            [],
        )
        .unwrap();
        c.execute("INSERT INTO convs (conv, last_seq) VALUES ('sys/roster', 1)", []).unwrap();
        c.execute("INSERT INTO senders (sender, last_cseq) VALUES ('dev', 1)", []).unwrap();
    }

    // 首次打开：自动从 v2 迁移到 v3，保留原数据
    let s = Store::open(&p).unwrap();
    assert_eq!(s.last_seq("sys/roster").await.unwrap(), 1);
    assert_eq!(s.last_cseq("dev").await.unwrap(), 1);
    let (msgs, more) = s.after("sys/roster", 0, 10, 1024).await.unwrap();
    assert!(!more && msgs.len() == 1 && msgs[0].body == [0xde, 0xad, 0xbe, 0xef]);

    // `roster_dead` 与 `append_roster` 均可用且幂等
    let h = [0x42u8; 32];
    s.insert_roster_dead("0123456789abcdef", h).await.unwrap();
    s.insert_roster_dead("0123456789abcdef", h).await.unwrap();
    assert_eq!(s.load_roster_dead("0123456789abcdef").await.unwrap(), vec![h]);
    let r1 = s.append_roster("0123456789abcdef/~roster", "e1", "0123456789abcdef/sys/roster", b"entry1".to_vec()).await.unwrap();
    assert_eq!((r1.status, r1.seq), (Status::Stored, 1));
    let r2 = s.append_roster("0123456789abcdef/~roster", "e1", "0123456789abcdef/sys/roster", b"entry1".to_vec()).await.unwrap();
    assert_eq!((r2.status, r2.seq), (Status::Dup, 1));
    s.close().await.unwrap();

    // 校验 user_version 已升级为 3，再次打开幂等
    {
        let c = Connection::open(&p).unwrap();
        let ver: i64 = c.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
        assert_eq!(ver, 3);
    }
    let s2 = Store::open(&p).unwrap();
    assert_eq!(s2.load_roster_dead("0123456789abcdef").await.unwrap(), vec![h]);
    assert_eq!(s2.last_seq("0123456789abcdef/sys/roster").await.unwrap(), 1);
    s2.close().await.unwrap();

    // 未来版本 v4：拒绝打开（fail-closed）
    {
        let c = Connection::open(&p).unwrap();
        c.execute_batch("PRAGMA user_version = 4;").unwrap();
    }
    let err = Store::open(&p).err().unwrap();
    assert!(err.contains("版本是 4"), "{err}");
}

//! Hub 的消息库：判定顺序见 `docs/specs/hub-protocol.md` §4.3，表结构见 §9，库文件按那里的 schema 读写。
//!
//! SQLite 连接只有一条，放在单独的线程里；异步代码经通道发请求、等回复。写入天然串行
//! （cseq 校验、分配 seq、写入在同一个事务里），读也走这条连接（相当于连接池上限设成 1）。

use std::sync::mpsc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use sha2::{Digest, Sha256};
use tokio::sync::oneshot;

/// 核心表结构（v2 兼容，零全表重写）：
/// - `Space::LegacyToken` 的 `sender` 为裸 `<cid>`；
/// - `Space::Net(g)` 的 `sender` 为 `<net_id>/<cid>`（`is_hub_cid` 禁 `/`），天然按空间隔离 `cseq` 与 `(sender, mid)` 去重；
/// - v3 新增 `roster_dead` 持久化 PAR2 home 上作废的优先/恢复密钥条目哈希。
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS msgs (
  conv   TEXT    NOT NULL,
  seq    INTEGER NOT NULL,
  sender TEXT    NOT NULL,
  cseq   INTEGER NOT NULL,
  mid    TEXT    NOT NULL,
  ts     INTEGER NOT NULL,
  hash   BLOB    NOT NULL,
  body   BLOB    NOT NULL,
  PRIMARY KEY (conv, seq)
) WITHOUT ROWID;
CREATE UNIQUE INDEX IF NOT EXISTS msgs_sender ON msgs(sender, cseq);
CREATE UNIQUE INDEX IF NOT EXISTS msgs_mid ON msgs(sender, mid);
CREATE TABLE IF NOT EXISTS convs   (conv   TEXT PRIMARY KEY, last_seq  INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS senders (sender TEXT PRIMARY KEY, last_cseq INTEGER NOT NULL) WITHOUT ROWID;
";

/// v3 增量表：持久化作废的优先/恢复密钥名册条目哈希（按 `net_id` 隔离，O(1) 迁移，不重写历史 `msgs`）。
const SCHEMA_V3_DELTA: &str = "
CREATE TABLE IF NOT EXISTS roster_dead (
  net  TEXT NOT NULL,
  hash BLOB NOT NULL,
  PRIMARY KEY (net, hash)
) WITHOUT ROWID;
";

/// 写在 `PRAGMA user_version` 里；仅允许空库新建、v2→v3 幂等迁移、或 v3 原样打开，其余版本 fail-closed。
pub(crate) const SCHEMA_VERSION: i64 = 3;

/// Append 的结果（字符串直接用作 nack 的 `why`，是线上格式，不能随意改）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Stored,
    Dup,
    Gap,
    Conflict,
    IdClash,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Stored => "ok",
            Status::Dup => "dup",
            Status::Gap => "gap",
            Status::Conflict => "conflict",
            Status::IdClash => "idclash",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct AppendResult {
    pub status: Status,
    /// Stored / Dup 时有效
    pub seq: i64,
    /// Stored / Dup 时：这条消息在 Hub 上的 cseq（Dup 时可能和这次带的不一样）
    pub cseq: i64,
    /// Hub 期望这个发送方的下一条 cseq
    pub expect: i64,
}

#[derive(Debug, Clone)]
pub struct Msg {
    pub conv: String,
    pub seq: i64,
    pub sender: String,
    pub cseq: i64,
    pub mid: String,
    pub ts: i64,
    pub body: Vec<u8>,
}

pub type Result<T> = std::result::Result<T, String>;

/// `/hub/stats` 列的两张表。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Table {
    Convs,
    Senders,
}

/// `/hub/stats` 一次从库里取多少行（`Store::page`）。conv 最长 128 字节：一页的行约 256 × 160 字节 ≈ 41 KB，
/// 编成 JSON 也差不多大。一页一个请求，翻页之间别的请求（落库、推送）照常插进来，不会被一张大表堵住。
pub const PAGE_ROWS: usize = 256;

/// SQLite 的页缓存上限（`PRAGMA cache_size`，负数是 KiB）。默认 2000 KiB；它是不可回收的匿名内存，
/// 算进 cgroup 的 MemoryMax。我们的热数据很小（convs / senders 两张小表、msgs 的索引和最近几批消息），
/// 没命中的从内核的文件页缓存读（那部分内存可回收），1 MiB 够用。单测 `cache_is_capped` 量实际用了多少。
pub(crate) const CACHE_KIB: i64 = 1024;

enum Req {
    Append { sender: String, cseq: i64, mid: String, conv: String, body: Vec<u8>, tx: oneshot::Sender<Result<AppendResult>> },
    AppendRoster { sender: String, mid: String, conv: String, body: Vec<u8>, tx: oneshot::Sender<Result<AppendResult>> },
    After { conv: String, after: i64, limit: usize, max_bytes: usize, tx: oneshot::Sender<Result<(Vec<Msg>, bool)>> },
    LastCseq { sender: String, tx: oneshot::Sender<Result<i64>> },
    LastSeq { conv: String, tx: oneshot::Sender<Result<i64>> },
    Page { table: Table, after: Option<String>, tx: oneshot::Sender<Result<Vec<(String, i64)>>> },
    LoadDead { net: String, tx: oneshot::Sender<Result<Vec<[u8; 32]>>> },
    InsertDead { net: String, hash: [u8; 32], tx: oneshot::Sender<Result<()>> },
    Close { tx: oneshot::Sender<Result<()>> },
}

/// 存储线程的句柄。克隆便宜。退出前要调 [`Store::close`]：进程退出时存储线程来不及自己关库，
/// 消息会全留在 `-wal` 里（数据不丢，但只拷 `hub.db` 做备份就丢了）。
#[derive(Clone)]
pub struct Store {
    tx: mpsc::Sender<Req>,
}

impl Store {
    /// 打开（或新建）库。WAL + synchronous=FULL：ack 发出前消息已经落盘。
    pub fn open(path: &str) -> Result<Store> {
        let conn = open_conn(path)?;
        let (tx, rx) = mpsc::channel::<Req>();
        thread::Builder::new().name("store".into()).spawn(move || serve(conn, rx)).map_err(|e| e.to_string())?;
        Ok(Store { tx })
    }

    pub async fn append(&self, sender: &str, cseq: i64, mid: &str, conv: &str, body: Vec<u8>) -> Result<AppendResult> {
        let (tx, rx) = oneshot::channel();
        self.send(Req::Append { sender: sender.into(), cseq, mid: mid.into(), conv: conv.into(), body, tx })?;
        rx.await.map_err(|_| "store gone".to_string())?
    }

    /// `POST /hub/roster` 写入名册条目：按固定发送方 `<net_id>/~roster` 自动递增内部序号并按 `mid = hex(hash)` 幂等去重，
    /// 不占用任何成员 `cid` 的 `cseq`。
    pub async fn append_roster(&self, sender: &str, mid: &str, conv: &str, body: Vec<u8>) -> Result<AppendResult> {
        let (tx, rx) = oneshot::channel();
        self.send(Req::AppendRoster { sender: sender.into(), mid: mid.into(), conv: conv.into(), body, tx })?;
        rx.await.map_err(|_| "store gone".to_string())?
    }

    /// 读取某张 PAR2 网持久化的作废名册条目哈希集合（`roster_dead`）。
    pub async fn load_roster_dead(&self, net: &str) -> Result<Vec<[u8; 32]>> {
        let (tx, rx) = oneshot::channel();
        self.send(Req::LoadDead { net: net.into(), tx })?;
        rx.await.map_err(|_| "store gone".to_string())?
    }

    /// 持久化一条作废的优先/恢复密钥名册条目哈希（幂等）。
    pub async fn insert_roster_dead(&self, net: &str, hash: [u8; 32]) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.send(Req::InsertDead { net: net.into(), hash, tx })?;
        rx.await.map_err(|_| "store gone".to_string())?
    }

    /// 按序返回 conv 里 seq > after 的消息，最多 limit 条、累计 body 不超过 max_bytes（至少一条）。
    /// 第二个返回值 = 可能还有没取完的。
    pub async fn after(&self, conv: &str, after: i64, limit: usize, max_bytes: usize) -> Result<(Vec<Msg>, bool)> {
        let (tx, rx) = oneshot::channel();
        self.send(Req::After { conv: conv.into(), after, limit, max_bytes, tx })?;
        rx.await.map_err(|_| "store gone".to_string())?
    }

    pub async fn last_cseq(&self, sender: &str) -> Result<i64> {
        let (tx, rx) = oneshot::channel();
        self.send(Req::LastCseq { sender: sender.into(), tx })?;
        rx.await.map_err(|_| "store gone".to_string())?
    }

    pub async fn last_seq(&self, conv: &str) -> Result<i64> {
        let (tx, rx) = oneshot::channel();
        self.send(Req::LastSeq { conv: conv.into(), tx })?;
        rx.await.map_err(|_| "store gone".to_string())?
    }

    /// `table` 里键大于 `after`（None：从头）的最多 `PAGE_ROWS` 行，按键的字节序（BINARY 排序规则 = memcmp，
    /// 和 Rust 的字符串比较一样，也就是原来 `BTreeMap` 编码出来的键序）。返回不足一页就是到头了。
    /// 两次翻页之间表可能变：每一行出现一次，值是读到这一页时的（last_seq / last_cseq 只增不减，键只增不删）。
    pub async fn page(&self, table: Table, after: Option<String>) -> Result<Vec<(String, i64)>> {
        let (tx, rx) = oneshot::channel();
        self.send(Req::Page { table, after, tx })?;
        rx.await.map_err(|_| "store gone".to_string())?
    }

    /// 关库：最后一条连接关闭时 SQLite 会做 checkpoint、删掉 `-wal` 和 `-shm`，停机后只剩 `hub.db`。
    /// 之后所有请求都返回错误。
    pub async fn close(&self) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.send(Req::Close { tx })?;
        rx.await.map_err(|_| "store gone".to_string())?
    }

    fn send(&self, r: Req) -> Result<()> {
        self.tx.send(r).map_err(|_| "store closed".to_string())
    }
}

fn open_conn(path: &str) -> Result<Connection> {
    let mut conn = Connection::open(path).map_err(|e| e.to_string())?;
    let e = |e: rusqlite::Error| e.to_string();
    // pragma 按这个顺序设：journal_mode(WAL)、synchronous(FULL)、busy_timeout(5000)、foreign_keys(ON)
    let mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0)).map_err(e)?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(format!("journal_mode 设不成 WAL（是 {mode}）"));
    }
    conn.execute_batch("PRAGMA synchronous = FULL").map_err(e)?;
    conn.busy_timeout(Duration::from_millis(5000)).map_err(e)?;
    conn.execute_batch("PRAGMA foreign_keys = ON").map_err(e)?;
    conn.execute_batch(&format!("PRAGMA cache_size = -{CACHE_KIB}")).map_err(e)?;
    let ver: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).map_err(e)?;
    let tables: i64 =
        conn.query_row("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'msgs'", [], |r| r.get(0)).map_err(e)?;
    if tables == 0 {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(e)?;
        tx.execute_batch(SCHEMA).map_err(|err| format!("建表：{err}"))?;
        tx.execute_batch(SCHEMA_V3_DELTA).map_err(|err| format!("建 v3 表：{err}"))?;
        tx.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION}")).map_err(e)?;
        tx.commit().map_err(e)?;
    } else if ver == 2 {
        // v2 → v3 幂等事务迁移：仅新增 `roster_dead` 小表，零重写 76.6 MB 历史 `msgs` 表
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(e)?;
        tx.execute_batch(SCHEMA_V3_DELTA).map_err(|err| format!("v2→v3 迁移失败：{err}"))?;
        tx.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION}")).map_err(e)?;
        tx.commit().map_err(e)?;
    } else if ver == SCHEMA_VERSION {
        // 幂等兜底：确保 v3 新增表存在
        conn.execute_batch(SCHEMA_V3_DELTA).map_err(|err| format!("校验 v3 表：{err}"))?;
    } else {
        return Err(format!("库 {path} 的版本是 {ver}，这个程序要 {SCHEMA_VERSION}（仅支持 v2→v3 自动迁移）：换一个新库或手动迁移"));
    }
    Ok(conn)
}

fn serve(mut conn: Connection, rx: mpsc::Receiver<Req>) {
    let closer = loop {
        let Ok(r) = rx.recv() else { break None };
        match r {
            Req::Append { sender, cseq, mid, conv, body, tx } => {
                let _ = tx.send(append(&mut conn, &sender, cseq, &mid, &conv, &body));
            }
            Req::AppendRoster { sender, mid, conv, body, tx } => {
                let _ = tx.send(append_roster(&mut conn, &sender, &mid, &conv, &body));
            }
            Req::After { conv, after, limit, max_bytes, tx } => {
                let _ = tx.send(after_q(&conn, &conv, after, limit, max_bytes).map_err(|e| e.to_string()));
            }
            Req::LastCseq { sender, tx } => {
                let _ = tx.send(one(&conn, "SELECT last_cseq FROM senders WHERE sender = ?1", &sender));
            }
            Req::LastSeq { conv, tx } => {
                let _ = tx.send(one(&conn, "SELECT last_seq FROM convs WHERE conv = ?1", &conv));
            }
            Req::Page { table, after, tx } => {
                let _ = tx.send(page_q(&conn, table, after.as_deref(), PAGE_ROWS).map_err(|e| e.to_string()));
            }
            Req::LoadDead { net, tx } => {
                let _ = tx.send(load_dead_q(&conn, &net).map_err(|e| e.to_string()));
            }
            Req::InsertDead { net, hash, tx } => {
                let _ = tx.send(insert_dead_q(&mut conn, &net, &hash).map_err(|e| e.to_string()));
            }
            Req::Close { tx } => break Some(tx),
        }
    };
    // 先关掉接收端：之后的请求立即报 store closed，不会卡在通道里
    drop(rx);
    let r = conn.close().map_err(|(_, e)| format!("关库：{e}"));
    if let Some(tx) = closer {
        let _ = tx.send(r);
    }
}

fn digest(conv: &str, body: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(conv.as_bytes());
    h.update([0u8]);
    h.update(body);
    h.finalize().to_vec()
}

fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

fn one(conn: &Connection, q: &str, arg: &str) -> Result<i64> {
    conn.query_row(q, params![arg], |r| r.get::<_, i64>(0)).optional().map(|v| v.unwrap_or(0)).map_err(|e| e.to_string())
}

fn scalar(tx: &Transaction, q: &str, arg: &str) -> rusqlite::Result<i64> {
    Ok(tx.query_row(q, params![arg], |r| r.get::<_, i64>(0)).optional()?.unwrap_or(0))
}

/// 判定顺序：先看 mid（dup / idclash），再看 cseq（conflict / gap），最后写入。
fn append(conn: &mut Connection, sender: &str, cseq: i64, mid: &str, conv: &str, body: &[u8]) -> Result<AppendResult> {
    if cseq <= 0 {
        return Err("cseq 必须从 1 开始".into());
    }
    if mid.is_empty() {
        return Err("mid 必填".into());
    }
    let h = digest(conv, body);
    let e = |e: rusqlite::Error| e.to_string();
    // IMMEDIATE：一开始就拿写锁，别的进程（比如测试夹具、误开的另一个 Hub）占着写锁时按 busy_timeout 等，
    // 不像 DEFERRED 那样读完再升级时直接报 BUSY
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(e)?;
    let last = scalar(&tx, "SELECT last_cseq FROM senders WHERE sender = ?1", sender).map_err(e)?;
    let prev: Option<(String, i64, i64, Vec<u8>)> = tx
        .query_row("SELECT conv, seq, cseq, hash FROM msgs WHERE sender = ?1 AND mid = ?2", params![sender, mid], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .optional()
        .map_err(e)?;
    if let Some((c, seq, old, hash)) = prev {
        if c == conv && hash == h {
            return Ok(AppendResult { status: Status::Dup, seq, cseq: old, expect: last + 1 });
        }
        return Ok(AppendResult { status: Status::IdClash, seq: 0, cseq: 0, expect: last + 1 });
    }
    if cseq <= last {
        return Ok(AppendResult { status: Status::Conflict, seq: 0, cseq: 0, expect: last + 1 });
    }
    if cseq > last + 1 {
        return Ok(AppendResult { status: Status::Gap, seq: 0, cseq: 0, expect: last + 1 });
    }
    let seq = scalar(&tx, "SELECT last_seq FROM convs WHERE conv = ?1", conv).map_err(e)? + 1;
    tx.execute(
        "INSERT INTO msgs (conv, seq, sender, cseq, mid, ts, hash, body) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![conv, seq, sender, cseq, mid, now_ms(), h, body],
    )
    .map_err(e)?;
    tx.execute(
        "INSERT INTO convs (conv, last_seq) VALUES (?1, ?2) ON CONFLICT(conv) DO UPDATE SET last_seq = excluded.last_seq",
        params![conv, seq],
    )
    .map_err(e)?;
    tx.execute(
        "INSERT INTO senders (sender, last_cseq) VALUES (?1, ?2) ON CONFLICT(sender) DO UPDATE SET last_cseq = excluded.last_cseq",
        params![sender, cseq],
    )
    .map_err(e)?;
    tx.commit().map_err(e)?;
    Ok(AppendResult { status: Status::Stored, seq, cseq, expect: cseq + 1 })
}

/// 名册写入口专用落库：先按 `(sender, mid)` 去重，新条目按 `last_cseq + 1` 自动分配序号写入。
fn append_roster(conn: &mut Connection, sender: &str, mid: &str, conv: &str, body: &[u8]) -> Result<AppendResult> {
    if mid.is_empty() {
        return Err("mid 必填".into());
    }
    let h = digest(conv, body);
    let e = |e: rusqlite::Error| e.to_string();
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(e)?;
    let last = scalar(&tx, "SELECT last_cseq FROM senders WHERE sender = ?1", sender).map_err(e)?;
    let prev: Option<(String, i64, i64, Vec<u8>)> = tx
        .query_row("SELECT conv, seq, cseq, hash FROM msgs WHERE sender = ?1 AND mid = ?2", params![sender, mid], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .optional()
        .map_err(e)?;
    if let Some((c, seq, old, hash)) = prev {
        if c == conv && hash == h {
            return Ok(AppendResult { status: Status::Dup, seq, cseq: old, expect: last + 1 });
        }
        return Ok(AppendResult { status: Status::IdClash, seq: 0, cseq: 0, expect: last + 1 });
    }
    let cseq = last + 1;
    let seq = scalar(&tx, "SELECT last_seq FROM convs WHERE conv = ?1", conv).map_err(e)? + 1;
    tx.execute(
        "INSERT INTO msgs (conv, seq, sender, cseq, mid, ts, hash, body) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![conv, seq, sender, cseq, mid, now_ms(), h, body],
    )
    .map_err(e)?;
    tx.execute(
        "INSERT INTO convs (conv, last_seq) VALUES (?1, ?2) ON CONFLICT(conv) DO UPDATE SET last_seq = excluded.last_seq",
        params![conv, seq],
    )
    .map_err(e)?;
    tx.execute(
        "INSERT INTO senders (sender, last_cseq) VALUES (?1, ?2) ON CONFLICT(sender) DO UPDATE SET last_cseq = excluded.last_cseq",
        params![sender, cseq],
    )
    .map_err(e)?;
    tx.commit().map_err(e)?;
    Ok(AppendResult { status: Status::Stored, seq, cseq, expect: cseq + 1 })
}

fn load_dead_q(conn: &Connection, net: &str) -> rusqlite::Result<Vec<[u8; 32]>> {
    let mut st = conn.prepare_cached("SELECT hash FROM roster_dead WHERE net = ?1")?;
    let rows = st.query_map(params![net], |r| r.get::<_, Vec<u8>>(0))?;
    let mut out = Vec::new();
    for b in rows {
        let b = b?;
        if let Ok(arr) = <[u8; 32]>::try_from(b.as_slice()) {
            out.push(arr);
        }
    }
    Ok(out)
}

fn insert_dead_q(conn: &mut Connection, net: &str, hash: &[u8; 32]) -> rusqlite::Result<()> {
    conn.execute("INSERT OR IGNORE INTO roster_dead (net, hash) VALUES (?1, ?2)", params![net, hash.as_slice()])?;
    Ok(())
}

fn after_q(conn: &Connection, conv: &str, after: i64, limit: usize, max_bytes: usize) -> rusqlite::Result<(Vec<Msg>, bool)> {
    let mut st =
        conn.prepare_cached("SELECT seq, sender, cseq, mid, ts, body FROM msgs WHERE conv = ?1 AND seq > ?2 ORDER BY seq LIMIT ?3")?;
    let mut rows = st.query(params![conv, after, limit as i64])?;
    let mut msgs = Vec::new();
    let mut size = 0usize;
    while let Some(r) = rows.next()? {
        let m = Msg {
            conv: conv.to_string(),
            seq: r.get(0)?,
            sender: r.get(1)?,
            cseq: r.get(2)?,
            mid: r.get(3)?,
            ts: r.get(4)?,
            body: r.get(5)?,
        };
        if !msgs.is_empty() && size + m.body.len() > max_bytes {
            return Ok((msgs, true));
        }
        size += m.body.len();
        msgs.push(m);
    }
    let more = msgs.len() == limit;
    Ok((msgs, more))
}

fn page_q(conn: &Connection, table: Table, after: Option<&str>, limit: usize) -> rusqlite::Result<Vec<(String, i64)>> {
    let q = match (table, after.is_some()) {
        (Table::Convs, false) => "SELECT conv, last_seq FROM convs ORDER BY conv LIMIT ?1",
        (Table::Convs, true) => "SELECT conv, last_seq FROM convs WHERE conv > ?2 ORDER BY conv LIMIT ?1",
        (Table::Senders, false) => "SELECT sender, last_cseq FROM senders ORDER BY sender LIMIT ?1",
        (Table::Senders, true) => "SELECT sender, last_cseq FROM senders WHERE sender > ?2 ORDER BY sender LIMIT ?1",
    };
    fn row(r: &rusqlite::Row) -> rusqlite::Result<(String, i64)> {
        Ok((r.get(0)?, r.get(1)?))
    }
    let mut st = conn.prepare_cached(q)?;
    let rows = match after {
        Some(a) => st.query_map(params![limit as i64, a], row)?,
        None => st.query_map(params![limit as i64], row)?,
    };
    rows.collect()
}

#[cfg(test)]
mod tests;

//! 只给测试用的名册（真网络验收用测试身份，不用正式成员）。
//!
//! `init` 在一个本地目录里（仓库外、由调用者给出）一次建好：
//! - 每个测试成员一个子目录 `<dir>/<cid>/`，用 `pa_e2e::create_member` 建（`identity.json` 是私钥、0600、不覆盖；`state.json`；
//!   `lock` 是目录锁，同一个身份同时只能一个进程用）。`create_member` 写的状态还没钉住创世（它是给配对用的），这里换成钉住
//!   这份名册创世的（`pa_e2e::new_state`，内容和格式都是 `pa-e2e` 自己生成的），之后 `SharedRoster::open_single_dir` 照常打开；
//! - `<dir>/roster.json`：Hub 上的名册会话名、创世哈希、成员表、签好的条目（都是公开的数据）。
//!
//! 签条目的 device（`lp-dev`）私钥和恢复密钥只在 `init` 的内存里用一次，**不落盘**：这份名册以后不能加人、不能吊销，要变就
//! 重新 `init` 一份（会换一个新的名册会话）。测试成员都是 node。不走配对：所有身份在同一台机器上生成，再把各自的子目录拷过去
//! （一份测试名册不值得走 `pa join` / `pa accept` 那一套）。
//!
//! cid 必须以 `lp-` 开头：Hub 只认令牌、cid 是 hello 里自报的，测试身份要是用了正式成员的 cid，会收到发给
//! 它的信令、挪动 Hub 给那个 cid 记的 cseq。名册会话带随机后缀（`sys/roster-lp-<8 位 hex>`），不碰正式的 `sys/roster`。

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use pa_client::mailbox::{Client, ClientEvent, Config, Streams};
use pa_e2e::{Entry, Identity, Kind, MemberConfig, MemberSession, RecoveryKey, SharedRoster, SharedRosterConfig};
use serde::{Deserialize, Serialize};

use crate::HubOpts;

/// 测试目录里的名册文件。
pub const ROSTER_FILE: &str = "roster.json";
/// 测试成员 cid 的前缀。
pub const CID_PREFIX: &str = "lp-";
/// 测试名册会话名的前缀（后面是 8 位随机 hex），不碰正式的 `sys/roster`。
pub const CONV_PREFIX: &str = "sys/roster-lp-";
/// 签条目的 device 的 cid（只在 init 的内存里有私钥；`publish` 用这个 cid 连 Hub）。
pub const DEVICE_CID: &str = "lp-dev";
/// `pa-e2e` 成员目录里的状态文件（见 `pa_e2e::store` 的模块文档）。
const STATE_FILE: &str = "state.json";

/// `<dir>/roster.json`：都是公开的数据（条目是签过名的，私钥不在里面）。
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct RosterFile {
    pub v: u32,
    /// Hub 上的名册会话
    pub conv: String,
    /// 创世条目的哈希（hex）：打开成员目录时核对钉住的是不是它
    pub genesis: String,
    /// 签条目的 device
    pub device: String,
    pub members: Vec<MemberRec>,
    /// 签好的名册条目（hex），按顺序：创世、每个成员一条 add
    pub entries: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct MemberRec {
    pub cid: String,
    /// 指纹（hex）
    pub fpr: String,
}

impl RosterFile {
    fn entry_bytes(&self) -> Result<Vec<Vec<u8>>, String> {
        self.entries.iter().map(|h| hex::decode(h).map_err(|_| format!("{ROSTER_FILE} 里的条目不是 hex"))).collect()
    }
}

fn now_ms() -> i64 {
    crate::now_ms() as i64
}

/// 新建一个 0600 的文件（已经有了就失败）。
fn write_new(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    f.write_all(data)?;
    f.sync_all()
}

/// 把成员目录的状态换成钉住 `g` 的（临时文件 + rename，0600）。
fn pin(mdir: &Path, cid: &str, g: &Entry) -> Result<(), String> {
    let tmp = mdir.join(".state.json.linkprobe");
    let _ = fs::remove_file(&tmp);
    write_new(&tmp, &pa_e2e::new_state(cid, Some(g)))
        .and_then(|_| fs::rename(&tmp, mdir.join(STATE_FILE)))
        .map_err(|e| format!("写 {cid} 的状态：{e}"))?;
    match pa_e2e::pinned(mdir) {
        Ok(true) => Ok(()),
        Ok(false) => Err(format!("{cid} 的状态没钉住创世")),
        Err(e) => Err(format!("读 {cid} 的状态：{e}")),
    }
}

/// 是测试身份的 cid：以 `lp-` 开头、后面还有东西。
fn test_cid(c: &str) -> bool {
    c.starts_with(CID_PREFIX) && c.len() > CID_PREFIX.len()
}

fn check_members(members: &[String]) -> Result<(), String> {
    if members.len() < 2 {
        return Err("至少要两个测试成员（两端各一个）".into());
    }
    for (i, c) in members.iter().enumerate() {
        if !test_cid(c) || !pa_e2e::keys::valid_cid(c) {
            return Err(format!("测试成员的 cid 要以 {CID_PREFIX} 开头、只用 [A-Za-z0-9._:@-]：{c:?}"));
        }
        if c == DEVICE_CID {
            return Err(format!("{DEVICE_CID} 留给签条目的 device"));
        }
        if members[..i].contains(c) {
            return Err(format!("cid 重复：{c}"));
        }
    }
    Ok(())
}

/// 在 `dir` 里建一份测试名册和每个成员的身份。`dir` 里已经有 `roster.json` 就失败（不覆盖）；新建或空的目录收紧为 `0700`，
/// 已存在、非空且权限比 `0700` 宽的目录拒绝并提示用户自己 `chmod 700`（防止误改 `~`、`/tmp` 等已有目录或清掉 sticky/setgid 位）。
pub fn init(dir: &Path, members: &[String]) -> Result<RosterFile, String> {
    check_members(members)?;
    let rpath = dir.join(ROSTER_FILE);
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if !meta.is_dir() {
                return Err(format!("{} 不是目录", dir.display()));
            }
            if rpath.exists() {
                return Err(format!("{} 已经有一份测试名册了（要重建就换个目录，或者先删掉它）", dir.display()));
            }
            let empty = fs::read_dir(dir).map_err(|e| format!("读目录 {}：{e}", dir.display()))?.next().is_none();
            let mode = meta.permissions().mode();
            if empty {
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                    .map_err(|e| format!("设目录 {} 权限为 0700：{e}", dir.display()))?;
            } else if mode & 0o077 != 0 {
                return Err(format!(
                    "目录 {} 非空且权限是 {:04o}（组或其他人可访问），不自动改权限以免误改已有目录；请换一个新目录，或自己执行：chmod 700 {}",
                    dir.display(),
                    mode & 0o7777,
                    dir.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|e| format!("建目录 {}：{e}", dir.display()))?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("设目录 {} 权限为 0700：{e}", dir.display()))?;
        }
        Err(e) => return Err(format!("查目录 {}：{e}", dir.display())),
    }
    let dev = Identity::generate(DEVICE_CID).map_err(|e| e.to_string())?;
    let rk = RecoveryKey::generate();
    let g = Entry::genesis(&dev, &rk, now_ms());
    let mut local = pa_e2e::Roster::new(g.hash());
    local.apply(g.bytes()).map_err(|e| format!("创世：{e}"))?;
    let mut entries = vec![hex::encode(g.bytes())];
    let mut recs = Vec::new();
    for cid in members {
        let mdir = dir.join(cid);
        let created = pa_e2e::create_member_with_warnings(&mdir, cid).map_err(|e| format!("建 {cid} 的身份：{e}"))?;
        for w in &created.warnings {
            eprintln!("linkprobe: 建 {cid} 的身份：{w}（身份已经建好，接着往下做）");
        }
        let id = created.value;
        pin(&mdir, cid, &g)?;
        let e = local.new_add(&dev, id.member(Kind::Node), now_ms()).map_err(|e| format!("加 {cid}：{e}"))?;
        local.apply(e.bytes()).map_err(|e| format!("加 {cid}：{e}"))?;
        entries.push(hex::encode(e.bytes()));
        recs.push(MemberRec { cid: cid.clone(), fpr: id.fpr().to_hex() });
    }
    // device 私钥和恢复密钥到这里就不要了（drop 时清零），不落盘
    drop((dev, rk));
    let rf = RosterFile {
        v: 1,
        conv: format!("{CONV_PREFIX}{}", hex::encode(rand::random::<[u8; 4]>())),
        genesis: hex::encode(g.hash()),
        device: DEVICE_CID.into(),
        members: recs,
        entries,
    };
    let body = serde_json::to_vec_pretty(&rf).map_err(|e| e.to_string())?;
    write_new(&rpath, &body).map_err(|e| format!("写 {}：{e}", rpath.display()))?;
    Ok(rf)
}

/// 读 `<dir>/roster.json`，核对它确实是测试名册：名册会话是 `sys/roster-lp-*`，device 和每个成员的 cid 都以 `lp-` 开头。
/// 手改过或者拷错了的就拒绝：`publish` 用 `device` 这个 cid 往 `conv` 里写，`open` 只开成员表里的 cid，不能碰正式名册和
/// 正式成员的 cid。
pub fn load(dir: &Path) -> Result<RosterFile, String> {
    let p = dir.join(ROSTER_FILE);
    let b = fs::read(&p).map_err(|e| format!("读 {}：{e}（先 linkprobe init，或者把它从建名册的机器拷过来）", p.display()))?;
    let rf: RosterFile = serde_json::from_slice(&b).map_err(|e| format!("{} 的格式不对：{e}", p.display()))?;
    if rf.v != 1 {
        return Err(format!("{} 的版本是 {}，这个 linkprobe 只认 1", p.display(), rf.v));
    }
    let bad = |what: String| Err(format!("{} 不是测试名册：{what}（手改过，还是拷错了？）", p.display()));
    if !(rf.conv.starts_with(CONV_PREFIX) && rf.conv.len() > CONV_PREFIX.len()) {
        return bad(format!("名册会话 {:?} 不是 {CONV_PREFIX}…", rf.conv));
    }
    if !test_cid(&rf.device) {
        return bad(format!("device {:?} 不以 {CID_PREFIX} 开头", rf.device));
    }
    if let Some(m) = rf.members.iter().find(|m| !test_cid(&m.cid)) {
        return bad(format!("成员 {:?} 不以 {CID_PREFIX} 开头", m.cid));
    }
    Ok(rf)
}

/// 打开一个测试成员的身份目录（拿目录锁，同一个身份同时只能一个进程），核对钉住的是这份名册的创世。
pub fn open(dir: &Path, cid: &str) -> Result<(Arc<MemberSession>, RosterFile), String> {
    let rf = load(dir)?;
    if !rf.members.iter().any(|m| m.cid == cid) {
        let all: Vec<&str> = rf.members.iter().map(|m| m.cid.as_str()).collect();
        return Err(format!("{cid} 不在这份测试名册里（成员：{}）", all.join("、")));
    }
    let cfg = SharedRosterConfig { roster_conv: rf.conv.clone(), ..SharedRosterConfig::default() };
    let (shared, member) =
        SharedRoster::open_single_dir(&dir.join(cid), cfg, MemberConfig::default()).map_err(|e| format!("打开 {cid} 的身份目录：{e}"))?;
    if hex::encode(shared.genesis().0) == rf.genesis {
        Ok((member, rf))
    } else {
        Err(format!("{cid} 的身份目录钉住的创世和 {ROSTER_FILE} 对不上（拷错了目录？）"))
    }
}

/// `publish` 的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Published {
    /// Hub 上本来就有的条数
    pub already: usize,
    /// 这次发的条数
    pub sent: usize,
}

/// 把条目发到 Hub 的名册会话：先看 welcome 报的这个会话已经有几条（名册会话名是这份名册独有的，只有它往里写），只补后面
/// 的，重复跑不会发重。`wait`：等 welcome、等 Hub 收下各自最多多久。
pub async fn publish(dir: &Path, hub: &HubOpts, wait: Duration) -> Result<Published, String> {
    let rf = load(dir)?;
    let entries = rf.entry_bytes()?;
    let mut cfg = Config::new(rf.device.clone(), hub.conn());
    cfg.kind = "device".into();
    cfg.replay = vec![rf.conv.clone()];
    let (c, s) = Client::start(cfg).map_err(|e| format!("信箱客户端起不来：{e}"))?;
    let Streams { mut inbox, mut events, signals: _signals } = s;
    // 名册会话里已有的条目会推过来：这里只看 welcome 报的条数，收到的 ack 掉
    let drain = tokio::spawn(async move {
        while let Some(d) = inbox.recv().await {
            d.ack();
        }
    });
    let r = async {
        let welcome = async {
            while let Some(e) = events.recv().await {
                if let ClientEvent::Welcome(w) = e {
                    return Some(w.heads.map(|h| h.get(&rf.conv).copied().unwrap_or(0)));
                }
            }
            None
        };
        let n = tokio::time::timeout(wait, welcome)
            .await
            .map_err(|_| format!("等了 {wait:?} 没等到 Hub 的 welcome（地址、令牌对吗？）"))?
            .ok_or("信箱客户端停了")?
            .ok_or("Hub 没报名册会话的条数（老 Hub？）")?;
        let n = usize::try_from(n).map_err(|_| format!("Hub 报的条数不对：{n}"))?;
        if n > entries.len() {
            return Err(format!("名册会话 {} 在 Hub 上已经有 {n} 条，比 {ROSTER_FILE} 的 {} 条多：不是这份名册？", rf.conv, entries.len()));
        }
        let mut sent = 0;
        for e in &entries[n..] {
            c.publish(&rf.conv, e.clone()).await.map_err(|e| format!("发条目：{e}"))?;
            sent += 1;
        }
        let end = tokio::time::Instant::now() + wait;
        while c.pending() > 0 {
            if tokio::time::Instant::now() >= end {
                return Err(format!("等了 {wait:?} Hub 还没收下全部条目"));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Ok(Published { already: n, sent })
    }
    .await;
    let _ = c.close().await;
    drain.abort();
    drop(events);
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    struct Tmp(std::path::PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn tmp(tag: &str) -> Tmp {
        Tmp(std::env::temp_dir().join(format!("linkprobe-ut-{tag}-{}", hex::encode(rand::random::<[u8; 8]>()))))
    }
    fn perm(p: &Path) -> u32 {
        fs::metadata(p).unwrap().permissions().mode() & 0o777
    }
    fn cids(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    /// init 建出来的东西：权限、名册会话名、每个成员都能打开（钉住的是这份名册的创世）；不覆盖已有的；cid 的规则。
    #[test]
    fn init_and_open() {
        let t = tmp("init");
        let dir = t.0.join("roster");
        let rf = init(&dir, &cids(&["lp-a", "lp-b", "lp-c"])).unwrap();
        assert_eq!(rf.entries.len(), 4, "创世 + 3 条 add");
        assert!(rf.conv.starts_with("sys/roster-lp-") && rf.conv.len() == "sys/roster-lp-".len() + 8, "{}", rf.conv);
        assert_eq!(load(&dir).unwrap(), rf);
        assert_eq!(perm(&dir), 0o700);
        assert_eq!(perm(&dir.join(ROSTER_FILE)), 0o600);
        for c in ["lp-a", "lp-b", "lp-c"] {
            assert_eq!(perm(&dir.join(c).join("identity.json")), 0o600);
            assert_eq!(perm(&dir.join(c).join(STATE_FILE)), 0o600);
            let (s, _) = open(&dir, c).unwrap();
            assert_eq!(s.identity().cid(), c);
            assert_eq!(s.identity().fpr().to_hex(), rf.members.iter().find(|m| m.cid == c).unwrap().fpr);
            assert!(matches!(open(&dir, c), Err(e) if e.contains("打开")), "同一个身份同时只能打开一次");
        }
        assert!(open(&dir, "lp-x").is_err(), "不在名册里");
        assert!(init(&dir, &cids(&["lp-a", "lp-b"])).is_err(), "不覆盖已有的名册");
        // 私钥只在成员目录里：roster.json 里没有
        let text = fs::read_to_string(dir.join(ROSTER_FILE)).unwrap();
        assert!(!text.contains("sig_seed") && !text.contains("kex_secret"));

        // 成员目录和 roster.json 不是同一份名册的（拷错了）：打不开
        let other = t.0.join("other");
        init(&other, &cids(&["lp-a", "lp-b"])).unwrap();
        fs::copy(other.join(ROSTER_FILE), dir.join(ROSTER_FILE)).unwrap();
        assert!(matches!(open(&dir, "lp-a"), Err(e) if e.contains("对不上")));

        for bad in [&["lp-a"][..], &["lp-a", "mac-byte"], &["lp-a", "lp-a"], &["lp-a", "lp-dev"], &["lp-a", "lp-"], &["lp-a", "lp-b c"]] {
            assert!(check_members(&cids(bad)).is_err(), "{bad:?}");
        }
    }

    /// - 新建目录或事先存在的**空**目录（哪怕原本是 0755）：收紧成 0700；
    /// - 事先存在的**非空**目录且权限比 0700 宽（如 0755，或带 sticky 位的 01777）：报错提示手动 `chmod 700`，绝不擅自改权限、也不清掉 sticky 位；
    /// - 事先存在的**非空**目录但已经是 0700（如先放了 `token`）：正常放行。
    #[test]
    fn init_dir_permissions_empty_vs_nonempty() {
        let t = tmp("preexisting");
        // 1) 已存在的空目录（0755）：收紧成 0700
        let empty_wide = t.0.join("empty_wide");
        fs::create_dir_all(&empty_wide).unwrap();
        fs::set_permissions(&empty_wide, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(perm(&empty_wide), 0o755);
        init(&empty_wide, &cids(&["lp-a", "lp-b"])).unwrap();
        assert_eq!(perm(&empty_wide), 0o700, "空目录在 init 后应被收紧为 0700");

        // 2) 已存在的非空目录且权限比 0700 宽（含 sticky 位 01777，模拟 /tmp 或 ~）：报错并保留原权限
        let shared = t.0.join("shared_tmp");
        fs::create_dir_all(&shared).unwrap();
        fs::write(shared.join("other_file"), b"keep").unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o1777)).unwrap();
        let mode_before = fs::metadata(&shared).unwrap().permissions().mode() & 0o7777;
        let err = init(&shared, &cids(&["lp-a", "lp-b"])).expect_err("非空且权限过宽的目录必须拒绝");
        assert!(err.contains("chmod 700"), "报错应给出 chmod 命令：{err}");
        let mode_after = fs::metadata(&shared).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode_after, mode_before, "不能改动已有非空目录的权限或清掉 sticky 位：{mode_after:04o}");
        assert!(!shared.join(ROSTER_FILE).exists());

        // 3) 已存在的非空目录但权限已经是 0700（例如先生成了 0600 的 token 文件）：正常建名册
        let prepared = t.0.join("prepared");
        fs::create_dir_all(&prepared).unwrap();
        fs::set_permissions(&prepared, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(prepared.join("token"), b"0123456789abcdef\n").unwrap();
        init(&prepared, &cids(&["lp-a", "lp-b"])).unwrap();
        assert_eq!(perm(&prepared), 0o700);
    }

    /// roster.json 被手改或者拷错了（名册会话不是 `sys/roster-lp-*`，device 或成员的 cid 不以 `lp-` 开头）：`load` 拒绝，
    /// `publish` 连 Hub 之前就停下（它用 `device` 这个 cid 往 `conv` 里写）。以前 `load` 不核对，
    /// 改成正式的 `sys/roster`、device 换成正式成员的 cid 照样读进来，`publish` 就会冒用那个 cid 往正式名册里补条目。
    #[tokio::test]
    async fn load_rejects_non_test_roster() {
        let t = tmp("load");
        let dir = t.0.join("roster");
        let rf = init(&dir, &cids(&["lp-a", "lp-b"])).unwrap();
        type Bad = (&'static str, fn(&mut RosterFile));
        let bad: [Bad; 7] = [
            ("正式名册会话", |r| r.conv = "sys/roster".into()),
            ("不是 lp 的名册会话", |r| r.conv = "sys/roster-abcdef12".into()),
            ("别的会话", |r| r.conv = "inbox/lp-a".into()),
            ("会话名只有前缀", |r| r.conv = "sys/roster-lp-".into()),
            ("正式成员当 device", |r| r.device = "mac-byte".into()),
            ("正式成员混进成员表", |r| r.members[1].cid = "mac-byte".into()),
            ("cid 只有前缀", |r| r.members[0].cid = "lp-".into()),
        ];
        let hub = HubOpts {
            paths: vec![pa_client::Path::new("h", "ws://127.0.0.1:9/hub").unwrap()],
            token: pa_client::Token::new("0123456789abcdef"),
            hub_id: None,
        };
        for (what, f) in bad {
            let mut x = rf.clone();
            f(&mut x);
            fs::write(dir.join(ROSTER_FILE), serde_json::to_vec(&x).unwrap()).unwrap();
            assert!(load(&dir).is_err(), "{what}：load 却照收");
            let p = publish(&dir, &hub, Duration::from_millis(300)).await;
            assert!(matches!(&p, Err(e) if e.contains("不是测试名册")), "{what}：publish 没在连 Hub 之前停下：{p:?}");
        }
        // 原样写回去就又能读、能打开
        fs::write(dir.join(ROSTER_FILE), serde_json::to_vec(&rf).unwrap()).unwrap();
        assert_eq!(load(&dir).unwrap(), rf);
        assert!(open(&dir, "lp-a").is_ok());
    }
}

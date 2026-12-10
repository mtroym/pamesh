//! 无网络（sans-IO）配对与恢复自举状态机（原生支持 PAR1 与 PAR2 M1+M2）。
//!
//! 统一收拢：
//! - 新成员配对 [`JoinMachine`]（`Welcome` 验 MAC、早到名册缓冲、`SecondWelcome` / `WelcomeFlood` 泄露检测、
//!   `settle` 观察窗、先 `roster_high.json` 后 `state.json` 原子钉住与 `PairAck` 签发）；
//! - 既有设备/恢复密钥接受配对 [`AcceptMachine`]（`PAS1` 同步栅栏、`AckForeignGenesis` / `PairHijacked` 劫持检测、
//!   `MemberSession::propose` 追加 `add`、`Welcome` 与 `PairAck` 验签）；
//! - 全设备丢失自举 [`BootstrapMachine`]（按 `prev` 索引 `O(M)` 重放候选名册、支持 PAR2 M2 与 `kfpr` 匹配、
//!   旧格式冻结提示与恢复解冻、原子钉住）。
//!
//! 本模块不触碰任何网络 I/O；外层（如命令行工具或测试模拟 Hub）按 [`crate::Step`] 驱动发布、重放订阅与重试。

mod accept;
mod bootstrap;
mod join;

use std::path::Path;
use std::sync::Arc;

use crate::keys::{Identity, RecoveryKey};
use crate::roster::{AddedBy, Head, Roster};
use crate::session_types::{AcceptBy, Error, Event, EventSink};
use crate::shared::EventDispatcher;
use crate::store::{HighWaterFile, HighWaterStore, State, StoreError};

pub use accept::AcceptMachine;
pub use bootstrap::{BootstrapConfig, BootstrapMachine};
pub use join::{JoinConfig, JoinMachine};

/// accept 的同步标记：自己发、自己收到，说明 Hub 在它之前投的消息都已经处理过了。
pub const SYNC_MAGIC: &[u8; 4] = b"PAS1";
/// 配对欢迎消息魔数（与 [`crate::Welcome`] 一致）。
pub const WELCOME_MAGIC: &[u8; 4] = crate::pair::WELCOME_MAGIC;
/// 配对签名确认消息魔数（与 [`crate::PairAck`] 一致）。
pub const ACK_MAGIC: &[u8; 4] = crate::pair::ACK_MAGIC;
/// 每个配对成员保留的验签通过确认上限；join 接收同创世欢迎的上限也是它。
pub const MAX_PAIR_ACKS: usize = 8;
/// `JoinMachine` 在首条 `Welcome` 到达前允许缓冲的早到名册消息条数上限。
pub const MAX_EARLY_ROSTER_MSGS: usize = 4096;
/// `JoinMachine` 在首条 `Welcome` 到达前允许缓冲的早到名册消息总字节上限。
pub const MAX_EARLY_ROSTER_BYTES: usize = 4 << 20;

/// 按 `roster_conv` 推导配对会话名（PAR2 为 `<net_id>/sys/pair/<cid>`，PAR1 为 `sys/pair/<cid>`）。
pub fn derive_pair_conv(roster_conv: &str, cid: &str) -> String {
    match pa_proto::id::parse_net_prefix(roster_conv) {
        Some((net, _)) => format!("{net}/{}", crate::pair::pair_conv(cid)),
        None => crate::pair::pair_conv(cid),
    }
}

/// 判定给定恢复/人密钥是否匹配候选名册（PAR2 查未吊销在册人密钥 `kfpr`，PAR1 查 `recovery_id == rfpr`）。
pub fn roster_matches_recovery_key(r: &Roster, rk: &RecoveryKey) -> bool {
    !r.is_empty() && r.matches_recovery_key(rk)
}

fn check_high_water_advance(label: &str, prev: Head, next: Head) -> Result<(), Error> {
    if prev.n == next.n && prev.h != next.h {
        return Err(Error::Store(StoreError::StateFormat(format!("{label} 与待钉住名册头在同位置哈希不一致（分叉）"))));
    }
    if prev.n > next.n {
        return Err(Error::Store(StoreError::StateFormat(format!("{label} 高水位 {} 高于待钉住名册头 {}（回滚拒绝）", prev.n, next.n))));
    }
    Ok(())
}

/// 持有成员目录排他锁（`dir/lock`），严格按 **先校验 `state.json` 与防回滚/分叉，再持久化 `roster_high.json`、后落盘 `state.json`** 顺序原子钉住创世与高水位。
///
/// - 校验 `state.json`（若存在）所属 `cid` 与 `genesis` 一致后才写入磁盘，绝不在拒绝跨网/错身份时污染 `roster_high.json`；
/// - 同时校验 `roster_high.json` 与历史遗留 `state.json.roster_acc`：同位置 `head.n` 哈希不同按分叉拒绝、`head.n < prev.n` 按回滚拒绝；
/// - `roster_high.json` 严格经 `O_NOFOLLOW` + 临时文件 + `fsync` + `rename` + 父目录 `fsync`（不吞真实 `dir_sync` 错误）持久化后再更新 `state.json`；
/// - `state.json` 绝不写入 `roster_acc`，严守物理分文件单写者不变量。
pub fn pin_member_dir_with_high_water(dir: &Path, cid: &str, genesis: [u8; 32], head: Head) -> Result<HighWaterFile, Error> {
    let hw = HighWaterFile::open_dir(dir, Some(genesis))?;
    let state_path = dir.join("state.json");
    let mut st = match crate::store::read_opt(&state_path)? {
        Some(raw) => {
            let existing = State::from_bytes(&raw).map_err(|e| Error::Store(StoreError::StateFormat(e)))?;
            if existing.cid != cid {
                return Err(Error::Store(StoreError::StateFormat(format!("状态是 {:?} 的，身份是 {:?}", existing.cid, cid))));
            }
            if let Some(other) = existing.genesis
                && other != genesis
            {
                return Err(Error::Store(StoreError::StateFormat(format!("{} 已钉住不同的创世，拒绝覆盖", dir.display()))));
            }
            existing
        }
        None => State::new(cid),
    };
    let existing_hw = hw.load().map_err(Error::State)?;
    if let Some(eh) = existing_hw {
        check_high_water_advance("roster_high.json", eh, head)?;
    }
    if let Some(legacy_hw) = st.high {
        check_high_water_advance("state.json.roster_acc", legacy_hw, head)?;
    }
    if existing_hw.is_none_or(|eh| head.n > eh.n) {
        hw.save_strict(genesis, head).map_err(Error::State)?;
    }
    st.genesis = Some(genesis);
    st.high = None;
    crate::store::write_0600_atomic(&state_path, &st.to_bytes()).map_err(Error::State)?;
    Ok(hw)
}

/// 接受配对码时的签名方式（借用式，不复制恢复密钥内存）。
#[derive(Clone, Copy)]
pub enum PairAcceptSigner<'a> {
    /// 本机在册 `Kind::Device` 身份。
    Device,
    /// 恢复密钥（PAR1）或人密钥（PAR2）。
    Recovery(&'a RecoveryKey),
}

impl<'a> PairAcceptSigner<'a> {
    /// 从拥有式 [`AcceptBy`] 借用转换。
    pub fn from_accept_by(by: &'a AcceptBy) -> Self {
        match by {
            AcceptBy::Me => PairAcceptSigner::Device,
            AcceptBy::Recovery(rk) => PairAcceptSigner::Recovery(rk),
        }
    }

    /// 该签名方在名册条目 `by` 与 `Welcome::by` 中使用的 32 字节标识（PAR2 用 `kfpr`，PAR1 用 `rfpr`）。
    pub fn signer_id(&self, me: &Identity, is_par2: bool) -> [u8; 32] {
        match self {
            PairAcceptSigner::Device => me.fpr().0,
            PairAcceptSigner::Recovery(rk) => {
                if is_par2 {
                    rk.kfpr()
                } else {
                    rk.rfpr()
                }
            }
        }
    }
}

pub(crate) fn adder_name(r: &Roster, by: &AddedBy) -> String {
    match by {
        AddedBy::Genesis => "创世".to_owned(),
        AddedBy::Member(f) => match r.lookup(f) {
            Some(x) => format!("{}（{}）", x.member.cid, f.short()),
            None => f.short(),
        },
        AddedBy::Recovery(_) => "恢复密钥".to_owned(),
    }
}

pub(crate) fn forward_sink(disp: &Arc<EventDispatcher>) -> EventSink {
    let d = Arc::clone(disp);
    Box::new(move |ev: &Event| d.dispatch(vec![ev.clone()]))
}

//! `pa-e2e` — 设备与节点之间的无网络（sans-IO）端到端加密与名册信任内核。
//!
//! # 职责边界
//! - 维护线上名册（PAR1 兼容与 PAR2 M1/M2 容器 / `hubs` / `set_home` / `upgrade` 门控 / 人层归属），不触碰任何网络 I/O；
//! - 实现同机多身份物理隔离（`docs/specs/e2e.md` §5）：按 [`NetGenesis`] 共享零私钥 [`SharedRoster`]，每个本地身份独占 [`MemberSession`]，
//!   并提供单身份便捷入口 [`SharedRoster::open_single_dir`] / [`SharedRoster::open_single_mem`]；
//! - 封装信封加解密（HPKE + 密钥承诺 + AES-256-GCM + Ed25519）、配对码/欢迎/确认、M1+M2 无网络配对与自举状态机（[`pairing`]）及单写者防回滚落盘。
//!
//! # 核心不变量与安全公理
//! - **零不安全代码**：全 crate 启用 `#![forbid(unsafe_code)]`，私钥与恢复密钥落入 `ZeroizeOnDrop` 内存；
//! - **单向锁序与 fail-closed**：全 crate 强制 **`MemberSession` → `SharedRoster`** 单向锁序，严禁信任/名册锁 `into_inner()`，
//!   锁中毒全局 fail-closed 并阻断全部挂载身份的 `seal`/`handle`/`propose` 与 Link；
//! - **物理分文件单写者**：`state.json` 归 [`MemberSession`] 独占，`roster_high.json` 归 [`SharedRoster`] 单写，
//!   均采用 `0600` + `O_NOFOLLOW` + temp/`fsync`/`rename`，旧 `state.json.roster_acc` 先 `fsync` 新文件再单向迁移；只看不改的
//!   调用方用 [`MemberSession::open_dir_read_only`]：照样拿目录锁，高水位只核对、不落盘，不改目录里的任何文件；
//! - **仅 Device 触发冻结/落后**：`frozen` 与 `ahead` 仅由密码学验签的 `Kind::Device` 触发，node/web 仅产生 `ForkClaim` 告警；
//! - **一份共享名册只由一条信箱连接喂**：连接事件按会话号走 [`SharedRoster::on_hub_event`]，会话号是各个 pa-client 自己
//!   从 1 编的，两条连接喂同一份名册会互相干扰；能把多条连接挂到同一份名册的宿主用 [`SharedRoster::link_events_guard`]
//!   占住（同一时刻只给一个）。喂入方按角色（[`FeederRole`]）分开记存活，任何一个停了名册都报 `HomeUnreachable`；
//! - **放弃等待只拦 Link 握手**：device 报的更新名册头等满 [`ROSTER_WAIT`] 以后，信封收发
//!   （[`SharedRoster::caught_up`]）和 [`SharedRoster::roster_state`] 都回到追平；条目到达之前 [`SharedRoster::handshake_hold`]
//!   为真（重连的 welcome 不清），影子重放没追上本端已有的条数时也为真，Link 据此拒 `new` 握手、`resume` 按
//!   10 分钟上限，别的照追平处理。对端名册头一律不作废：离谱的基准含本端已应用的条数（Hub 调不低），记下时（不分连没连着
//!   home）、放弃时都按「本端已应用的条数 + 16」封顶，Hub 抹不掉报来时不超过这个数的真名册头，一次报头最多拦到名册再长
//!   16 条；从上一次记下起名册没长的，同一个名册头再报不重新等，名册每长一条，经握手、新发的信持续重报的能
//!   再拦一轮；同一封信不管被投多少次只按第一次处理记一段（按签名者记超出窗口记过账的信和 `ctr`
//!   水位，每个签名者最多 16 封）；连接事件里漏看的会话键数有上限，超了补喂时 fail-closed；
//! - **到达按哈希核对**：device 报的更新名册头 `(n, h)` 按报头者记成检查点（每个报头者最多 20 个），名册长到第 n 条时核对
//!   累积哈希，对不上按分叉冻结；报头者在核对之前被吊销也照样核对。Hub 在被扣的位置（或更早）换一条签名合法的条目，
//!   条数到了也解除不了：到达那一刻就冻结。被封顶的名册头在封顶处按条数解除拦握手，哈希要等名册长到它报的位置才核对；
//! - **人层默认拒绝跨人**：PAR2 模式下 `n/<node>`、`d/<pid>`、`w/<pid>` 严格按人隔离，跨人动作默认拒收。
//!
//! # 权威契约
//! - 线上格式与安全公理见 `docs/specs/e2e.md`。
//!
//! # 模块导航
//! - [`keys`]：成员身份、恢复密钥、公钥校验、PAR2 `kfpr` 与 `pa/hub-auth/v2` 签名；
//! - [`roster`] / [`par2`]：PAR1/PAR2 名册重放、两级优先与基准、Hub 清单、`set_home` 与 `upgrade` 门控；
//! - [`shared`] / [`member_session`] / [`session_types`]：共享只读名册、单身份独占会话与共享会话类型；
//! - [`pairing`] / [`pair`] / [`envelope`] / [`store`]：M1+M2 无网络配对/自举状态机、配对帧、信封与单写者原子落盘。

#![forbid(unsafe_code)]

pub mod envelope;
pub mod keys;
pub mod member_session;
pub mod pair;
pub mod pairing;
pub mod par2;
pub mod roster;
pub mod session_types;
pub mod shared;
pub mod store;
mod wire;

#[cfg(test)]
mod session_tests;
#[cfg(test)]
mod sim;
#[cfg(test)]
mod testutil;

pub use envelope::{Class, EnvError, Envelope, Header, MAX_ENVELOPE, SealError, Sealed, Verified, seal};
pub use keys::{
    Fpr, Identity, KeyError, Kid, Kind, LABEL_HUB_AUTH, LABEL_HUB_AUTH_V2, LABEL_PAIR_INIT, Member, NetGenesis, PersonId, RecoveryKey,
    RecoveryTextError, RosterHead, RosterState, kfpr, valid_par2_cid, valid_pid, verify_hub_auth, verify_hub_auth_v2, verify_pair_pop_sig,
};
pub use member_session::{MemberConfig, MemberSession};
pub use pair::{ConfirmError, DEFAULT_CODE_TTL, PairAck, PairCode, PairCodeError, WELCOME_GRACE, Welcome, WelcomeError, pair_conv};
pub use par2::{
    HubRecord, MailboxHome, OP_ADD, OP_GENESIS, OP_GROUP_ROTATE, OP_HUBS, OP_PERSON_ADD, OP_PERSON_REVOKE, OP_PERSON_ROTATE, OP_REVOKE,
    OP_ROTATE, OP_SET_HOME, OP_UPGRADE, PAR2_HARD_LIMIT, PAR2_SOFT_LIMIT, Par2Body, Par2Key, Par2Member, Par2Op, Par2Sig, PersonRec,
    PersonRecord, SetHomeTarget, SigRole, UpgradeHold,
};
pub use roster::{
    AddedBy, Change, Entry, EntryBody, Head, HeadStatus, OldFormatHold, Op, Rec, Roster, RosterError, RosterSigner, Rule, Stale,
};
pub use session_types::{
    ACTION_MAX_SKEW, AcceptBy, AcceptCancelled, Clock, DEFAULT_ROSTER_CONV, Error, Event, EventSink, Handled, Incoming, JoinProgress,
    Joined, JoinedBy, Message, Proposal, ProposalStatus, ROSTER_WAIT, RejectReason, Stats, Status, Step,
};
#[cfg(test)]
pub(crate) use session_types::{AcceptTask, Config, Mode};
pub use shared::{
    ChangeListener, FEEDER_STALL_AFTER, FeederGuard, FeederRole, HOME_UNREACHABLE_AFTER, HubLinkEvent, HubLinkLog, SharedRoster,
    SharedRosterConfig, WelcomeHeads,
};
pub use store::{
    Created, DirStore, FILE_ROSTER_HIGH, HighWaterFile, HighWaterStore, MemHighWaterStore, MemStore, StateStore, StoreError,
    create_first_device, create_first_device_with_warnings, create_member, create_member_with_warnings, new_state, pin_genesis_in_dir,
    pinned,
};

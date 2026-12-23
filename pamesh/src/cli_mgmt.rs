//! 名册管理、配对、Hub/人层运维与自升级子命令参数定义。

use std::path::PathBuf;
use std::time::Duration;

use clap::{Args, Subcommand, ValueEnum};

use crate::config::PameshConfig;
use crate::error::{PameshError, PameshResult};
use crate::mgmt::cmd_upgrade::{DEFAULT_COMPONENT, DEFAULT_UPGRADE_CHANNEL};
use crate::mgmt::hub_io::MemberAuthMode;
use crate::paths::{default_config_path, default_state_dir, device_dir, node_dir};

/// 默认本地身份子目录角色（同机 CLI 用 `device`、守护进程用 `node`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum IdentityRole {
    Device,
    Node,
}

/// 公共全局参数（可在任意子命令前后传入）。
#[derive(Clone, Debug, Args)]
pub struct CommonOpts {
    /// 成员身份和状态目录（强制 0700；省略时按 --role 使用 <state_dir>/device 或 node）
    #[arg(long, env = "PAMESH_DIR", global = true)]
    pub dir: Option<PathBuf>,
    /// TOML 配置文件路径（默认 $XDG_CONFIG_HOME/pamesh/config.toml 或 ~/.config/pamesh/config.toml）
    #[arg(long, env = "PAMESH_CONFIG", global = true)]
    pub config: Option<PathBuf>,
    /// 身份目录角色覆盖（默认按命令语义选择 device 或 node）
    #[arg(long, value_enum, global = true)]
    pub role: Option<IdentityRole>,
    /// Hub 候选路径（`name=wss://host/hub[@IP]` 或裸 `ws(s)://...`，可重复）
    #[arg(long = "path", global = true)]
    pub path: Vec<String>,
    /// Hub 地址（`--path` 便捷别名，可重复）
    #[arg(long = "hub", global = true)]
    pub hub: Vec<String>,
    /// Hub 访问令牌文件（须 0600 常规文件且拒绝符号链接）
    #[arg(long = "token-file", env = "PAMESH_TOKEN_FILE", global = true)]
    pub token_file: Option<PathBuf>,
    /// 离线恢复/组/人密钥文件（须 0600 常规文件且拒绝符号链接；省略时从 stdin 读，TTY 下自动关闭并恢复回显）
    #[arg(long = "recovery-key-file", global = true)]
    pub recovery_key_file: Option<PathBuf>,
    /// 名册会话（PAR2 默认 `<net_id>/sys/roster`，PAR1 默认 `sys/roster`）
    #[arg(long, global = true)]
    pub roster: Option<String>,
    /// PAR2 16 位小写 hex `net_id`（推导 `<net_id>/sys/roster` 与 `<net_id>/sys/pair/<cid>`）
    #[arg(long = "net-id", global = true)]
    pub net_id: Option<String>,
    /// 启用成员认证时使用的 Hub ID（`--member-auth v1|v2`）
    #[arg(long = "auth-hub-id", global = true)]
    pub auth_hub_id: Option<String>,
    /// 可选 SPKI SHA-256 证书钉（64 位 hex，可重复）
    #[arg(long = "spki-pin", global = true)]
    pub spki_pin: Vec<String>,
    /// Hub 成员认证模式（none / v1 / v2）
    #[arg(long = "member-auth", value_enum, default_value_t = MemberAuthMode::None, global = true)]
    pub member_auth: MemberAuthMode,
    /// 单步等待 Hub 或对端的超时（默认 2m，`netcheck` 判丢窗口默认 2s；支持 30s / 2m 等格式）
    #[arg(long, global = true)]
    pub timeout: Option<String>,
    /// 将详细事件打到 stderr（绝不含恢复密钥或令牌）
    #[arg(short = 'v', long, global = true)]
    pub verbose: bool,
    /// 跳过普通交互确认（不跳过恢复密钥保存确认）
    #[arg(long, global = true)]
    pub yes: bool,
    /// 全局输出 JSON（面向脚本）
    #[arg(long, global = true)]
    pub json: bool,
}

impl CommonOpts {
    /// 合并 `--hub` 与 `--path` 为统一的路径规格列表。
    pub fn merged_hub_specs(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(self.hub.len() + self.path.len());
        out.extend(self.hub.iter().cloned());
        out.extend(self.path.iter().cloned());
        out
    }

    /// 解析超时参数（默认 2 分钟）。
    pub fn timeout_duration(&self) -> PameshResult<Duration> {
        self.timeout_duration_or(Duration::from_secs(120))
    }

    /// 解析超时参数；未显式提供 `--timeout` 时使用调用方指定默认值。
    pub fn timeout_duration_or(&self, default: Duration) -> PameshResult<Duration> {
        match self.timeout.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => humantime::parse_duration(raw).map_err(|e| PameshError::InvalidArg(format!("非法 --timeout {raw}: {e}"))),
            None => Ok(default),
        }
    }

    /// 加载配置文件：显式 `--config` 缺失直接报错，默认路径不存在则返回 `Ok(None)`。
    pub fn load_optional_config(&self) -> PameshResult<Option<PameshConfig>> {
        if let Some(ref p) = self.config {
            return PameshConfig::load_file(p).map(Some);
        }
        let default_path = default_config_path()?;
        match std::fs::symlink_metadata(&default_path) {
            Ok(_) => PameshConfig::load_file(&default_path).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(PameshError::io(format!("检查配置路径 {}", default_path.display()), e)),
        }
    }

    /// 解析最终身份目录与可选已加载配置。
    pub fn resolve_dir_and_config(&self, default_role: IdentityRole) -> PameshResult<(PathBuf, Option<PameshConfig>)> {
        let cfg = self.load_optional_config()?;
        if let Some(ref explicit_dir) = self.dir {
            return Ok((explicit_dir.clone(), cfg));
        }
        let role = self.role.unwrap_or(default_role);
        let dir = match (cfg.as_ref(), role) {
            (Some(c), IdentityRole::Device) => c.resolved_device_dir()?,
            (Some(c), IdentityRole::Node) => c.resolved_identity_dir()?,
            (None, IdentityRole::Device) => device_dir(&default_state_dir()?),
            (None, IdentityRole::Node) => node_dir(&default_state_dir()?),
        };
        Ok((dir, cfg))
    }
}

/// `pamesh init` 参数。
#[derive(Clone, Debug, Args)]
pub struct InitArgs {
    /// 首个成员的 cid（PAR2 须 1–48 字节 `[A-Za-z0-9._-]`）
    #[arg(long)]
    pub cid: String,
    /// 成员种类（创世首台成员按协议必须为 device）
    #[arg(long, default_value = "device")]
    pub kind: String,
    /// 可选网络别名（仅本地元数据显示）
    #[arg(long = "net-name")]
    pub net_name: Option<String>,
    /// PAR2 名册 home Hub 标识（未传时默认为 `home`）
    #[arg(long = "hub-id")]
    pub hub_id: Option<String>,
    /// 写入 PAR2 创世记录的 Hub `wss://` 地址（可重复；回环 `ws://` 自动映射 `.invalid`）
    #[arg(long = "hub-addr")]
    pub hub_addr: Vec<String>,
    /// PAR2 home Hub 区域标签（public / intranet|corp / local|home）
    #[arg(long, default_value = "public")]
    pub zone: String,
    /// 写入 PAR2 home Hub 记录的 SPKI SHA-256 证书钉（64 位 hex，可重复）
    #[arg(long = "pin")]
    pub pin: Vec<String>,
    /// 写入 PAR2 home Hub 记录的 STUN 地址（可重复）
    #[arg(long = "stun")]
    pub stun: Vec<String>,
    /// 写入 PAR2 home Hub 记录的 TURN 地址（可重复）
    #[arg(long = "turn")]
    pub turn: Vec<String>,
    /// PAR2 创世人标识 `pid`（`[a-z0-9._-]{1,24}`，默认 owner）
    #[arg(long, default_value = "owner")]
    pub person: String,
    /// 生成独立的人密钥（默认单人网组密钥与人密钥合一）
    #[arg(long = "separate-person-key")]
    pub separate_person_key: bool,
    /// 兼容模式：创建 PAR1 名册而非 PAR2
    #[arg(long)]
    pub par1: bool,
    /// Hub 上名册会话已有条目时允许另起新名册
    #[arg(long = "new-roster")]
    pub new_roster: bool,
    /// 仅本地生成创世与密钥目录，不立即连接 Hub 发布
    #[arg(long)]
    pub offline: bool,
    /// 将新生成的恢复/组密钥写入尚未存在的 0600 文件（自动化或无可交互终端时显式指定，秘密不进入输出流）
    #[arg(long = "recovery-key-out")]
    pub recovery_key_out: Option<PathBuf>,
}

/// `pamesh join-info` 参数。
#[derive(Clone, Debug, Args)]
pub struct JoinInfoArgs {
    /// 仅读取本地目录元数据，不连接 Hub 拉取最新名册头
    #[arg(long)]
    pub offline: bool,
}

/// `pamesh pair` 子命令。
#[derive(Clone, Debug, Subcommand)]
pub enum PairCmd {
    /// 新成员生成身份、经交互终端（/dev/tty）输出一次性配对码并等待在册 device 接受
    Join(PairJoinArgs),
    /// 在册 device（或 --recovery 恢复密钥）从 stdin 读取配对码并完成加成员与欢迎确认（TTY 下关闭并恢复回显）
    Accept(PairAcceptArgs),
    /// 所有 device 失联时，在新目录中用恢复密钥自举为 device
    Bootstrap(PairBootstrapArgs),
}

/// `pamesh pair join` 参数。
#[derive(Clone, Debug, Args)]
pub struct PairJoinArgs {
    /// 新成员 cid（首次必填；上次未完成重跑时沿用目录已有身份）
    #[arg(long)]
    pub cid: Option<String>,
    /// 申请的成员种类（node / device / web，最终由接受方决定）
    #[arg(long, default_value = "node")]
    pub kind: String,
    /// 配对码有效期（默认 10m）
    #[arg(long, default_value = "10m")]
    pub ttl: String,
    /// 配对完成后额外观察泄露欢迎的窗口（默认 15s）
    #[arg(long, default_value = "15s")]
    pub settle: String,
}

/// `pamesh pair accept` 参数。
#[derive(Clone, Debug, Args)]
pub struct PairAcceptArgs {
    /// 确认加入的成员种类（node / device / web；默认 web 按 web，其余按 node）
    #[arg(long = "as")]
    pub as_kind: Option<String>,
    /// 该密钥已由另一台自己的设备加进名册，仅重发欢迎
    #[arg(long = "already-added")]
    pub already_added: bool,
    /// 使用离线恢复/人密钥（stdin 或全局 `--recovery-key-file`）代替本机 device 签发 add
    #[arg(long)]
    pub recovery: bool,
}

/// `pamesh pair bootstrap` / `pamesh recover bootstrap` 参数。
#[derive(Clone, Debug, Args)]
pub struct PairBootstrapArgs {
    /// 新设备 cid（首次必填；上次未完成重跑时沿用目录已有身份）
    #[arg(long)]
    pub cid: Option<String>,
}

/// `pamesh roster` 子命令。
#[derive(Clone, Debug, Subcommand)]
pub enum RosterCmd {
    /// 展示名册概览、成员、人层归属与 Hub 列表
    Show,
    /// 导出只读名册快照 JSON（stdout 或 --out 0600 文件）
    Export(RosterExportArgs),
    /// 本机 device 吊销同人 node、web 或自己
    Revoke(RosterRevokeArgs),
    /// 查看当前 RosterState（CaughtUp/Behind/HomeUnreachable/Frozen）与目录权限健康
    Status(RosterStatusArgs),
    /// 输出名册第 N 条的完整累积哈希和落盘的高水位（核对冻结证据用）。只读：同步名册但不推进落盘的高水位；
    /// 要拿目录锁，守护进程开着同一个身份目录时先停掉它
    Head(RosterHeadArgs),
}

#[derive(Clone, Debug, Args)]
pub struct RosterExportArgs {
    /// 可选导出文件路径（拒绝符号链接，以 0600 原子写入；省略则写 stdout）
    #[arg(long)]
    pub out: Option<PathBuf>,
}

#[derive(Clone, Debug, Args)]
pub struct RosterRevokeArgs {
    /// 目标成员 cid 或短指纹前缀
    pub target: String,
}

#[derive(Clone, Debug, Args)]
pub struct RosterStatusArgs {
    /// 离线检查本地状态目录与高水位，不连接 Hub（如实报告 HomeUnreachable）
    #[arg(long)]
    pub offline: bool,
}

#[derive(Clone, Debug, Args)]
pub struct RosterHeadArgs {
    /// 名册位置（从 0 数，第 0 条是创世），即冻结证据里的 `n=`
    pub n: u32,
}

/// `pamesh recover` 子命令。
#[derive(Clone, Debug, Subcommand)]
pub enum RecoverCmd {
    /// 用恢复/组/人密钥吊销任意成员（支持 --cascade 连带吊销整棵 add 子树）
    Revoke(RecoverRevokeArgs),
    /// 用恢复/人密钥接受配对码加入新成员
    Add(RecoverAddArgs),
    /// 所有 device 丢了：用恢复密钥将本机自举加成 device
    Bootstrap(PairBootstrapArgs),
    /// 轮换离线恢复密钥（支持单人网全换或 M2 独立轮换组/人密钥；未传 --recovery-key-out 时新密钥只输出到交互终端）
    Rotate(RecoverRotateArgs),
}

#[derive(Clone, Debug, Args)]
pub struct RecoverRevokeArgs {
    /// 目标成员 cid 或短指纹前缀
    pub target: String,
    /// 连带吊销目标直接或间接加入的全部成员
    #[arg(long)]
    pub cascade: bool,
    /// PAR2 中以人密钥角色（SigRole::Person）而非组密钥角色签发
    #[arg(long = "as-person")]
    pub as_person: bool,
}

#[derive(Clone, Debug, Args)]
pub struct RecoverAddArgs {
    /// 确认加入的成员种类（node / device / web）
    #[arg(long = "as")]
    pub as_kind: Option<String>,
    /// 该密钥已由别的设备加进名册，仅重发欢迎
    #[arg(long = "already-added")]
    pub already_added: bool,
}

#[derive(Clone, Debug, Args)]
pub struct RecoverRotateArgs {
    /// M2 多人网仅轮换组密钥（op 19 `group_rotate`，需已通过 upgrade 启用）
    #[arg(long = "group-only", conflicts_with = "person_only")]
    pub group_only: bool,
    /// M2 多人网仅轮换人密钥（op 18 `person_rotate`，需已通过 upgrade 启用）
    #[arg(long = "person-only", conflicts_with = "group_only")]
    pub person_only: bool,
    /// 将轮换后的新恢复/组/人密钥写入尚未存在的 0600 文件（自动化或无可交互终端时显式指定，秘密不进入输出流）
    #[arg(long = "recovery-key-out")]
    pub recovery_key_out: Option<PathBuf>,
}

/// `pamesh hubs` 子命令（PAR2 M1）。
#[derive(Clone, Debug, Subcommand)]
pub enum HubsCmd {
    /// 列出名册 home Hub、普通 Hub 及各成员/人信箱 home
    List,
    /// 添加一台普通 Hub 到名册（需通过 stdin 或 `--recovery-key-file` 提供组密钥签发 `op 5 hubs`）
    Add(HubsAddArgs),
    /// 从名册移除一台普通 Hub（需通过 stdin 或 `--recovery-key-file` 提供组密钥，禁止移除创世 home Hub）
    Remove(HubsRemoveArgs),
    /// 更新名册内指定 Hub（含 home Hub）的地址、zone 或 SPKI 证书钉（需通过 stdin 或 `--recovery-key-file` 提供组密钥）
    SetAddr(HubsSetAddrArgs),
    /// 切换指定节点或人的业务信箱 home（递增 generation，签 `op 6 set_home`）
    SetHome(HubsSetHomeArgs),
}

#[derive(Clone, Debug, Args)]
pub struct HubsAddArgs {
    #[arg(long = "hub-id")]
    pub hub_id: String,
    #[arg(long = "addr", required = true)]
    pub addr: Vec<String>,
    #[arg(long, default_value = "public")]
    pub zone: String,
    #[arg(long = "pin")]
    pub pin: Vec<String>,
    #[arg(long = "stun")]
    pub stun: Vec<String>,
    #[arg(long = "turn")]
    pub turn: Vec<String>,
}

#[derive(Clone, Debug, Args)]
pub struct HubsRemoveArgs {
    #[arg(long = "hub-id")]
    pub hub_id: String,
}

#[derive(Clone, Debug, Args)]
pub struct HubsSetAddrArgs {
    #[arg(long = "hub-id")]
    pub hub_id: String,
    #[arg(long = "addr", required = true)]
    pub addr: Vec<String>,
    #[arg(long)]
    pub zone: Option<String>,
    #[arg(long = "pin")]
    pub pin: Vec<String>,
    /// 清空该 Hub 的 SPKI 证书钉（回退仅信系统 CA）
    #[arg(long = "clear-pins")]
    pub clear_pins: bool,
    #[arg(long = "stun")]
    pub stun: Vec<String>,
    #[arg(long = "turn")]
    pub turn: Vec<String>,
}

#[derive(Clone, Debug, Args)]
pub struct HubsSetHomeArgs {
    /// 目标节点 cid 或短指纹前缀（与 --person 二选一）
    #[arg(long = "node", alias = "target-node", conflicts_with = "person")]
    pub node: Option<String>,
    /// 目标人标识 `pid`（与 --node 二选一）
    #[arg(long = "person", alias = "target-person", conflicts_with = "node")]
    pub person: Option<String>,
    /// 目标信箱 Hub ID（留空字符串表示迁回名册 home Hub）
    #[arg(long = "hub-id")]
    pub hub_id: String,
    /// 使用人密钥（stdin 或全局 `--recovery-key-file`）而非本机 device 签发 `set_home`
    #[arg(long = "by-person")]
    pub by_person: bool,
}

/// `pamesh upgrade` 子命令集合（包含 PAR2 名册升级声明与二进制自升级/发布签名工具）。
#[derive(Clone, Debug, Subcommand)]
pub enum UpgradeCmd {
    /// 查看名册当前已声明的扩展 op 与升级冻结状态
    Show,
    /// 由组密钥签发 PAR2 `upgrade` 声明（需通过 stdin 或 `--recovery-key-file` 提供组密钥）
    Declare(UpgradeDeclareArgs),
    /// 检查签名发布清单是否存在更高版本（不下载二进制）
    Check(UpgradeCheckArgs),
    /// 拉取并校验签名发布清单与二进制，执行原子替换升级
    Apply(UpgradeApplyArgs),
    /// 从 `<exe>.prev` 安全回滚至上一版本（不降低 `highest_seen_version`）
    Rollback(UpgradeRollbackArgs),
    /// 生成新的 Ed25519 发布签名密钥对（`0600` 原子落盘私钥，stdout 仅输出 64-hex 公钥）
    Keygen(UpgradeKeygenArgs),
    /// 对 `release-manifest.json` 原始字节执行域分离 Ed25519 签名（供 CI / 离线发布使用）
    SignManifest(UpgradeSignManifestArgs),
    /// 使用受信任发布公钥严格校验清单签名与结构合法性
    VerifyManifest(UpgradeVerifyManifestArgs),
}

/// `pamesh upgrade declare` 参数。
#[derive(Clone, Debug, Args)]
pub struct UpgradeDeclareArgs {
    /// 快捷启用全部 M2 人层操作（16 person_add, 17 person_revoke, 18 person_rotate, 19 group_rotate）
    #[arg(long)]
    pub m2: bool,
    /// 显式声明的扩展 op 号（可重复，不可含基础 1–7）
    #[arg(long = "op")]
    pub op: Vec<u16>,
    /// 声明所需最低客户端版本（默认 2.0.0）
    #[arg(long = "min-version", default_value = "2.0.0")]
    pub min_version: String,
    /// 升级说明文案
    #[arg(long, default_value = "启用 PAR2 M2 人层操作")]
    pub desc: String,
}

/// `pamesh upgrade check` 参数。
#[derive(Clone, Debug, Args)]
pub struct UpgradeCheckArgs {
    /// 签名发布清单 URL（默认强制 `https://`）
    #[arg(long = "manifest-url")]
    pub manifest_url: String,
    /// 受信任发布公钥（64 位 hex，多个以逗号分隔；未指定时回退 `PAMESH_RELEASE_PUBLIC_KEY`）
    #[arg(long = "pubkey", conflicts_with = "pubkey_file")]
    pub pubkey: Option<String>,
    /// 受信任发布公钥文件路径（拒绝符号链接）
    #[arg(long = "pubkey-file", conflicts_with = "pubkey")]
    pub pubkey_file: Option<PathBuf>,
    /// 自升级防降级状态目录（自动收紧为 `0700`）
    #[arg(long = "state-dir")]
    pub state_dir: Option<PathBuf>,
    /// 目标可执行文件路径（默认当前 `pamesh` 可执行文件）
    #[arg(long = "exe")]
    pub exe: Option<PathBuf>,
    /// 期望接收的发布渠道（默认 `alpha`，可选 `beta` / `stable` / `nightly`）
    #[arg(long = "channel", default_value = DEFAULT_UPGRADE_CHANNEL)]
    pub channel: String,
    /// 目标组件名（默认 `pamesh`，可选 `pa-hub` / `linkprobe`）
    #[arg(long = "component", default_value = DEFAULT_COMPONENT)]
    pub component: String,
    /// 可选覆盖目标平台三元组或完整产物键名（默认 `<component>-<current-triple>`）
    #[arg(long = "target")]
    pub target: Option<String>,
    /// 显式声明目标二进制当前版本（离线/跨平台场景覆盖探测结果）
    #[arg(long = "current-version")]
    pub current_version: Option<String>,
    /// 跳过目标二进制 `--version` 探测
    #[arg(long = "no-smoke", default_value_t = false)]
    pub no_smoke: bool,
    /// 仅测试用：放行字面回环 `127.0.0.1` / `[::1]` 明文 HTTP
    #[arg(long = "allow-insecure-loopback-http", default_value_t = false, hide = true)]
    pub allow_insecure_loopback_http: bool,
}

/// `pamesh upgrade apply` 参数。
#[derive(Clone, Debug, Args)]
pub struct UpgradeApplyArgs {
    /// 签名发布清单 URL（默认强制 `https://`）
    #[arg(long = "manifest-url")]
    pub manifest_url: String,
    /// 受信任发布公钥（64 位 hex，多个以逗号分隔；未指定时回退 `PAMESH_RELEASE_PUBLIC_KEY`）
    #[arg(long = "pubkey", conflicts_with = "pubkey_file")]
    pub pubkey: Option<String>,
    /// 受信任发布公钥文件路径（拒绝符号链接）
    #[arg(long = "pubkey-file", conflicts_with = "pubkey")]
    pub pubkey_file: Option<PathBuf>,
    /// 自升级防降级状态目录（自动收紧为 `0700`）
    #[arg(long = "state-dir")]
    pub state_dir: Option<PathBuf>,
    /// 目标可执行文件路径（默认当前 `pamesh` 可执行文件；跨组件升级必填）
    #[arg(long = "exe")]
    pub exe: Option<PathBuf>,
    /// 期望接收的发布渠道（默认 `alpha`）
    #[arg(long = "channel", default_value = DEFAULT_UPGRADE_CHANNEL)]
    pub channel: String,
    /// 目标组件名（默认 `pamesh`）
    #[arg(long = "component", default_value = DEFAULT_COMPONENT)]
    pub component: String,
    /// 可选覆盖目标平台三元组或完整产物键名（默认 `<component>-<current-triple>`）
    #[arg(long = "target")]
    pub target: Option<String>,
    /// 显式声明目标二进制当前版本
    #[arg(long = "current-version")]
    pub current_version: Option<String>,
    /// 跳过新二进制 `--version` 自检（仅用于跨平台离线安装）
    #[arg(long = "no-smoke", default_value_t = false)]
    pub no_smoke: bool,
    /// 强制重新应用曾被本地回滚标记的同版本清单
    #[arg(long = "force", default_value_t = false)]
    pub force: bool,
    /// 仅测试用：放行字面回环 `127.0.0.1` / `[::1]` 明文 HTTP
    #[arg(long = "allow-insecure-loopback-http", default_value_t = false, hide = true)]
    pub allow_insecure_loopback_http: bool,
}

/// `pamesh upgrade rollback` 参数。
#[derive(Clone, Debug, Args)]
pub struct UpgradeRollbackArgs {
    /// 目标可执行文件路径（默认当前 `pamesh` 可执行文件）
    #[arg(long = "exe")]
    pub exe: Option<PathBuf>,
    /// 自升级防降级状态目录（自动收紧为 `0700`）
    #[arg(long = "state-dir")]
    pub state_dir: Option<PathBuf>,
    /// 目标组件名（默认 `pamesh`）
    #[arg(long = "component", default_value = DEFAULT_COMPONENT)]
    pub component: String,
    /// 跳过回滚二进制的 `--version` 自检
    #[arg(long = "no-smoke", default_value_t = false)]
    pub no_smoke: bool,
}

/// `pamesh upgrade keygen` 参数。
#[derive(Clone, Debug, Args)]
pub struct UpgradeKeygenArgs {
    /// 私钥种子输出路径（`0600` 原子写入，拒绝符号链接）
    #[arg(long = "out-key")]
    pub out_key: PathBuf,
    /// 允许覆盖已存在的密钥文件
    #[arg(long = "force", default_value_t = false)]
    pub force: bool,
}

/// 签名输出编码格式。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum SignatureFormat {
    #[default]
    Base64,
    Hex,
    Raw,
}

/// `pamesh upgrade sign-manifest` 参数。
#[derive(Clone, Debug, Args)]
pub struct UpgradeSignManifestArgs {
    /// 待签名的 `release-manifest.json` 文件路径
    #[arg(long = "manifest")]
    pub manifest: PathBuf,
    /// 读取发布私钥种子的环境变量名（与 `--signing-key-file` 互斥；默认 `PAMESH_RELEASE_SIGNING_KEY`）
    #[arg(long = "signing-key-env", conflicts_with = "signing_key_file")]
    pub signing_key_env: Option<String>,
    /// `0600` 发布私钥种子文件路径
    #[arg(long = "signing-key-file", conflicts_with = "signing_key_env")]
    pub signing_key_file: Option<PathBuf>,
    /// 签名输出路径（默认 `<manifest>.sig`）
    #[arg(long = "out")]
    pub out: Option<PathBuf>,
    /// 签名输出编码格式（默认 `base64`）
    #[arg(long = "format", value_enum, default_value_t = SignatureFormat::Base64)]
    pub format: SignatureFormat,
    /// 仅测试用：允许清单内包含字面回环 HTTP URL
    #[arg(long = "allow-insecure-loopback-http", default_value_t = false, hide = true)]
    pub allow_insecure_loopback_http: bool,
}

/// `pamesh upgrade verify-manifest` 参数。
#[derive(Clone, Debug, Args)]
pub struct UpgradeVerifyManifestArgs {
    /// 待验签的 `release-manifest.json` 文件路径
    #[arg(long = "manifest")]
    pub manifest: PathBuf,
    /// 签名文件路径（默认 `<manifest>.sig`）
    #[arg(long = "sig")]
    pub sig: Option<PathBuf>,
    /// 受信任发布公钥（64 位 hex，多个以逗号分隔；未指定时回退 `PAMESH_RELEASE_PUBLIC_KEY`）
    #[arg(long = "pubkey", conflicts_with = "pubkey_file")]
    pub pubkey: Option<String>,
    /// 受信任发布公钥文件路径（拒绝符号链接）
    #[arg(long = "pubkey-file", conflicts_with = "pubkey")]
    pub pubkey_file: Option<PathBuf>,
    /// 仅测试用：允许清单内包含字面回环 HTTP URL
    #[arg(long = "allow-insecure-loopback-http", default_value_t = false, hide = true)]
    pub allow_insecure_loopback_http: bool,
}

/// `pamesh person` 子命令（PAR2 M2，受 `upgrade` 门控）。
#[derive(Clone, Debug, Subcommand)]
pub enum PersonCmd {
    /// 列出名册中所有人记录及各自名下成员
    List,
    /// 新增一个人记录（需已声明 op 16 `person_add`，通过 stdin 或 `--recovery-key-file` 提供组密钥；未传 --recovery-key-out 时新人密钥只输出到交互终端）
    Add(PersonAddArgs),
    /// 将新成员以指定 `PersonId` 归属加入名册（受 M2 门控，默认通过 stdin 或 `--recovery-key-file` 读人密钥）
    Assign(PersonAssignArgs),
    /// 吊销一个人及其名下全部成员（需已声明 op 17 `person_revoke`，通过 stdin 或 `--recovery-key-file` 提供组密钥）
    Revoke(PersonRevokeArgs),
}

#[derive(Clone, Debug, Args)]
pub struct PersonAddArgs {
    /// 人标识 `[a-z0-9._-]{1,24}`
    #[arg(long)]
    pub pid: String,
    /// 可选已有 Ed25519 公钥（64 位 hex）；省略时现场生成新的人密钥并受控输出一次
    #[arg(long = "pub-hex")]
    pub pub_hex: Option<String>,
    /// 可选初始信箱 home Hub ID（留空使用名册 home）
    #[arg(long = "home-hub", default_value = "")]
    pub home_hub: String,
    /// 将现场生成的人密钥写入尚未存在的 0600 文件（自动化或无可交互终端时显式指定，秘密不进入输出流）
    #[arg(long = "recovery-key-out")]
    pub recovery_key_out: Option<PathBuf>,
}

#[derive(Clone, Debug, Args)]
pub struct PersonAssignArgs {
    /// 目标人标识 `pid`
    #[arg(long)]
    pub pid: String,
    /// 加入后的成员种类（node / device / web，默认 node）
    #[arg(long = "as", default_value = "node")]
    pub as_kind: String,
    /// 节点的初始信箱 home Hub ID（仅 node 生效，留空使用名册 home）
    #[arg(long = "home-hub", default_value = "")]
    pub home_hub: String,
    /// 用本机同人 device 签名（默认从 stdin 或全局 `--recovery-key-file` 读目标人密钥以 SigRole::Person 签名）
    #[arg(long = "by-device")]
    pub by_device: bool,
    /// 可选从已有未钉住本地成员目录读取公钥（省略时从 stdin 读配对码）
    #[arg(long = "member-dir")]
    pub member_dir: Option<PathBuf>,
}

#[derive(Clone, Debug, Args)]
pub struct PersonRevokeArgs {
    #[arg(long)]
    pub pid: String,
}

/// `pamesh status` 参数（查询本机守护进程 UDS 状态）。
#[derive(Clone, Debug, Args)]
pub struct StatusArgs {
    /// 覆盖本机 API Unix 域套接字路径
    #[arg(long)]
    pub socket: Option<PathBuf>,
}

/// `pamesh ping` 参数（经本机守护进程探测对端连通性、当前路由与延迟）。
#[derive(Clone, Debug, Args)]
pub struct PingArgs {
    /// 对端成员 cid
    pub peer: String,
    /// 发送探测帧总数（未传时：普通模式默认 10，`--until-direct` 默认 0 表示持续探测直至切入直连或 `--timeout`）
    #[arg(long)]
    pub count: Option<u64>,
    /// 发送间隔（如 200ms / 1s）
    #[arg(long, default_value = "200ms", value_parser = humantime::parse_duration)]
    pub interval: Duration,
    /// 观察路由切入直连（lan_direct / p2p_direct / local_pipe）即成功退出
    #[arg(long = "until-direct")]
    pub until_direct: bool,
    /// 覆盖本机 API Unix 域套接字路径
    #[arg(long)]
    pub socket: Option<PathBuf>,
}

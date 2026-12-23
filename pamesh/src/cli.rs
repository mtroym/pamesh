//! `pamesh` 命令行参数总入口。

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};

pub use crate::cli_mgmt::{
    CommonOpts, HubsCmd, IdentityRole, InitArgs, JoinInfoArgs, PairAcceptArgs, PairCmd, PairJoinArgs, PersonCmd, PingArgs, RecoverCmd,
    RosterCmd, RosterRevokeArgs, StatusArgs, UpgradeCmd,
};
use crate::netcheck::parse_per_sec;

#[derive(Clone, Debug, Parser)]
#[command(
    name = "pamesh",
    version = crate::VERSION,
    about = "pamesh 单一二进制：节点守护进程、Hub 角色、名册管理与网络诊断"
)]
pub struct Cli {
    #[command(flatten)]
    pub common: CommonOpts,

    #[command(subcommand)]
    pub cmd: Cmd,
}

#[derive(Clone, Debug, Subcommand)]
pub enum Cmd {
    /// 创建 PAR2（或 --par1 兼容）网创世与首个成员目录（0700）；未显式 --recovery-key-out 时恢复密钥只输出到交互终端
    Init(InitArgs),
    /// 显示加入当前网络所需的公开引导信息（绝不含恢复密钥或令牌）
    JoinInfo(JoinInfoArgs),
    /// 配对子命令（join / accept / bootstrap）
    Pair {
        #[command(subcommand)]
        cmd: PairCmd,
    },
    /// `pamesh pair join` 快捷入口
    Join(PairJoinArgs),
    /// `pamesh pair accept` 快捷入口
    Accept(PairAcceptArgs),
    /// 运行节点与/或 Hub 守护进程（阻塞直到收到终止信号）
    Daemon,
    /// 查看本机守护进程运行状态、Hub 连接与对端链路分类
    Status(StatusArgs),
    /// 经本机守护进程向对端发送往返探测（显示 relay/直连路径与 RTT）
    Ping(PingArgs),
    /// 查看、导出、吊销或检查名册状态（默认 show）
    Roster {
        #[command(subcommand)]
        cmd: Option<RosterCmd>,
    },
    /// `pamesh roster revoke` 快捷入口
    Revoke(RosterRevokeArgs),
    /// 离线恢复密钥运维（revoke / add / bootstrap / rotate）
    Recover {
        #[command(subcommand)]
        cmd: RecoverCmd,
    },
    /// PAR2 M1 名册内 Hub 与信箱 home 管理（list / add / remove / set-addr / set-home）
    Hubs {
        #[command(subcommand)]
        cmd: HubsCmd,
    },
    /// PAR2 扩展能力声明与签名自升级/发布签名工具
    Upgrade {
        #[command(subcommand)]
        cmd: UpgradeCmd,
    },
    /// PAR2 M2 多人网人层管理（list / add / assign / revoke；受 upgrade 门控）
    Person {
        #[command(subcommand)]
        cmd: PersonCmd,
    },
    /// 自签 TLS 证书生成与 SPKI SHA-256 指纹提取
    Cert {
        #[command(subcommand)]
        cmd: CertCmd,
    },
    /// TOML 配置文件生成与校验
    Config {
        #[command(subcommand)]
        cmd: ConfigCmd,
    },
    /// 测量 UDP/STUN 路径丢包、往返时间、抖动与公网映射（srflx）
    Netcheck(NetcheckArgs),
    /// 内部 Hub 子进程入口（由守护进程启动，透传 pa-hub 参数）
    #[command(hide = true)]
    HubWorker {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<OsString>,
    },
}

#[derive(Clone, Debug, Subcommand)]
pub enum CertCmd {
    /// 生成自签服务端证书与 0600 私钥并打印 SPKI SHA-256 证书钉
    Gen(CertGenArgs),
    /// 从现有 PEM 证书提取 SPKI SHA-256 证书钉
    Pin(CertPinArgs),
}

#[derive(Clone, Debug, Args)]
pub struct CertGenArgs {
    /// 输出证书 PEM 路径
    #[arg(long = "out-cert")]
    pub out_cert: PathBuf,
    /// 输出私钥 PEM 路径（写为 0600）
    #[arg(long = "out-key")]
    pub out_key: PathBuf,
    /// SAN 列表（可重复或逗号分隔，支持域名与 IPv4/IPv6 字面量）
    #[arg(long = "san", value_delimiter = ',')]
    pub sans: Vec<String>,
    /// 证书有效期天数（1..=3650）
    #[arg(long, default_value_t = 365)]
    pub days: u32,
    /// 允许覆盖已有常规文件（拒绝符号链接）
    #[arg(long)]
    pub force: bool,
}

#[derive(Clone, Debug, Args)]
pub struct CertPinArgs {
    /// 证书 PEM 文件路径
    #[arg(long)]
    pub cert: PathBuf,
}

#[derive(Clone, Debug, Subcommand)]
pub enum ConfigCmd {
    /// 生成带注释的初始 TOML 配置文件
    Init(ConfigInitArgs),
    /// 校验 TOML 配置文件语法与全部安全约束
    Validate(ConfigValidateArgs),
}

#[derive(Clone, Debug, Args)]
pub struct ConfigInitArgs {
    /// 输出路径（默认 $XDG_CONFIG_HOME/pamesh/config.toml 或 ~/.config/pamesh/config.toml）
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// 覆盖已有常规配置文件（拒绝符号链接）
    #[arg(long)]
    pub force: bool,
}

#[derive(Clone, Debug, Args)]
pub struct ConfigValidateArgs {
    /// 配置文件路径（也可使用全局 `--config`）
    #[arg(id = "config_file", value_name = "FILE")]
    pub path: Option<PathBuf>,
}

#[derive(Clone, Debug, Args)]
pub struct NetcheckArgs {
    /// STUN 服务器 host:port（支持逗号分隔或重复指定）
    #[arg(long = "stun", value_delimiter = ',')]
    pub stun: Vec<String>,
    /// 每个服务器每秒发包数（1..=200，可写 50/s）
    #[arg(long, default_value = "10", value_parser = parse_per_sec)]
    pub rate: u32,
    /// 探测总时长（最长 1h）
    #[arg(long, default_value = "10s", value_parser = humantime::parse_duration)]
    pub duration: Duration,
    /// 请求报文字节数（20 或 24..=548 且为 4 的倍数）
    #[arg(long, default_value_t = 20)]
    pub size: usize,
    /// 绑定指定网卡（或 auto）
    #[arg(long)]
    pub bind_if: Option<String>,
    /// 企业/隧道接口精确白名单（逗号分隔或重复传）
    #[arg(long, value_delimiter = ',')]
    pub corp_if_allowlist: Vec<String>,
    /// 追加写 JSONL 探测记录
    #[arg(long)]
    pub out: Option<PathBuf>,
}

#[cfg(test)]
#[path = "cli_tests.rs"]
mod tests;

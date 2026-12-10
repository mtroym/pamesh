//! `pa-hub` 命令行参数定义与启动期强校验。
//!
//! 强校验红线：
//! - `--listen` 与 `--admin-listen` 强制字面量 `SocketAddr::is_loopback()`（禁域名解析）；
//! - `--admin-listen` 启用时必须提供 ≥ 16 字节运维令牌（`--admin-token` / `--admin-token-file` / `ADMIN_TOKEN`）；
//! - `--net` 可重复但当前仅允许 ≤ 1 个值，且须配合合法 `--hub-id`；
//! - `--direct-listen` 在提供成对 `--tls-cert-file` + `--tls-key-file` 时不要求 `--acme-host`（两者互斥）。

use std::path::Path;

use clap::{Args, Parser, Subcommand};
use pa_proto::id::NetGenesis;
use zeroize::Zeroizing;

use crate::budget::MAX_CONNS;
use crate::sock;

#[derive(Parser)]
#[command(name = "pa-hub", version = crate::HUB_VERSION, about = "pamesh Hub（消息信箱 + Relay + STUN/TURN）")]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) cmd: Cmd,
}

#[derive(Subcommand)]
pub(crate) enum Cmd {
    /// 启动 Hub 服务
    Serve(Box<ServeArgs>),
    /// 检查、应用或回滚签名自升级
    #[cfg(feature = "auto-upgrade")]
    Upgrade(crate::upgrade::HubUpgradeArgs),
}

#[cfg(test)]
impl Cmd {
    pub(crate) fn into_serve(self) -> ServeArgs {
        match self {
            Self::Serve(a) => *a,
            #[cfg(feature = "auto-upgrade")]
            Self::Upgrade(_) => panic!("expected Cmd::Serve"),
        }
    }
}

#[derive(Args, Clone)]
pub(crate) struct ServeArgs {
    /// 只监听回环地址，由 cloudflared 反代对外（强制字面量 `127.0.0.0/8` 或 `[::1]`）
    #[arg(long, default_value = "127.0.0.1:18700")]
    pub(crate) listen: String,
    /// 独立运维管理口（强制字面量回环，默认关闭）；仅挂 `/hub/stats`（`Authorization: Bearer` 鉴权）
    #[arg(long = "admin-listen", default_value = "")]
    pub(crate) admin_listen: String,
    /// 运维管理口令牌（至少 16 字节，建议用 `--admin-token-file` 或 `ADMIN_TOKEN` 环境变量）
    #[arg(long = "admin-token", env = "ADMIN_TOKEN", default_value = "", hide_env_values = true, hide_default_value = true)]
    pub(crate) admin_token: String,
    /// 运维管理口令牌文件（如 systemd `LoadCredential=admin-token:...` 注入的 `%d/admin-token`）
    #[arg(long = "admin-token-file", default_value = "")]
    pub(crate) admin_token_file: String,
    /// 访问令牌（PAR1 / 双模使用，至少 16 字节；纯 `--net` PAR2 模式可省略）
    #[arg(long, env = "WSPROBE_TOKEN", default_value = "", hide_env_values = true, hide_default_value = true)]
    pub(crate) token: String,
    /// 访问令牌文件（优先级高于 `--token` / `WSPROBE_TOKEN`）
    #[arg(long = "token-file", default_value = "")]
    pub(crate) token_file: String,
    /// 事件日志（JSONL，追加写）
    #[arg(long, default_value = "events.jsonl")]
    pub(crate) events: String,
    /// 允许的 Origin，逗号分隔（同 Host 且安全协议时允许，其余按线性 glob 匹配；`/relay` 拒一切 Origin）。
    /// 默认空：放行没有 Origin 头的请求（原生客户端）和同源请求，同源靠 Host 头判断；要放行别的域名下的网页前端时，把它的主机名
    /// （如 `app.example.com`，或带协议的 `https://*.example.com`）写进来
    #[arg(long, default_value = "")]
    pub(crate) origins: String,
    /// 普通 `/hub` 并发连接上限
    #[arg(long = "max-conns", default_value_t = MAX_CONNS)]
    pub(crate) max_conns: i64,
    /// 直连入口（TLS），如 `[::]:8443`；空 = 不开。须配 `--acme-host` 或 `--tls-cert-file` + `--tls-key-file`
    #[cfg(feature = "direct-tls")]
    #[arg(long = "direct-listen", default_value = "")]
    pub(crate) direct_listen: String,
    /// 静态 TLS 证书链 PEM 文件（与 `--tls-key-file` 成对使用，支持 SIGHUP/mtime 热重载，与 `--acme-host` 互斥）
    #[cfg(feature = "direct-tls")]
    #[arg(long = "tls-cert-file", default_value = "")]
    pub(crate) tls_cert_file: String,
    /// 静态 TLS 私钥 PEM 文件（与 `--tls-cert-file` 成对使用）
    #[cfg(feature = "direct-tls")]
    #[arg(long = "tls-key-file", default_value = "")]
    pub(crate) tls_key_file: String,
    /// 直连入口的域名（Let's Encrypt HTTP-01 证书）
    #[cfg(feature = "direct-tls")]
    #[arg(long = "acme-host", default_value = "")]
    pub(crate) acme_host: String,
    /// HTTP-01 验证用的监听地址（只回 ACME 验证，其余 404）
    #[cfg(feature = "direct-tls")]
    #[arg(long = "acme-http", default_value = "[::]:80")]
    pub(crate) acme_http: String,
    /// 证书和 ACME 账号的缓存目录
    #[cfg(feature = "direct-tls")]
    #[arg(long = "acme-cache", default_value = "acme")]
    pub(crate) acme_cache: String,
    /// ACME 目录地址（测试时换成 Let's Encrypt staging）
    #[cfg(feature = "direct-tls")]
    #[arg(long = "acme-directory", default_value = crate::direct::LETS_ENCRYPT, hide = true)]
    pub(crate) acme_directory: String,
    /// Hub 消息库（SQLite），必填
    #[arg(long = "hub-db", default_value = "")]
    pub(crate) hub_db: String,
    /// STUN 应答（RFC 8489 Binding，UDP），逗号分隔的 `IP:端口`；空 = 不开
    #[cfg(feature = "stun")]
    #[arg(long = "stun-listen", default_value = "")]
    pub(crate) stun_listen: String,
    /// PAR2 网络创世哈希（64 位小写 hex）；可重复，当前仅允许 ≤ 1 个值，须配 `--hub-id`
    #[arg(long = "net")]
    pub(crate) nets: Vec<String>,
    /// 本 Hub 是所配 `--net` 的权威 home（仅 home 持久化 `roster_dead`；普通/备 Hub 默认关闭，防止未认证抢跑锁死副本同步）
    #[arg(long = "net-home")]
    pub(crate) net_home: bool,
    /// PAR1 按名册成员密钥认证：名册会话（如 `sys/roster`）；空 = 不开 PAR1 成员认证
    #[arg(long = "roster-conv", default_value = "")]
    pub(crate) roster_conv: String,
    /// PAR1 名册创世条目哈希（64 位 hex）
    #[arg(long = "roster-genesis", default_value = "")]
    pub(crate) roster_genesis: String,
    /// 本 Hub 标识（1–64 个 `[A-Za-z0-9._:-]`），开成员认证或 `--net` 时必填
    #[arg(long = "hub-id", default_value = "")]
    pub(crate) hub_id: String,
    /// 开了成员认证时，纯令牌 `/hub` 并发连接上限
    #[arg(long = "token-max-conns")]
    pub(crate) token_max_conns: Option<usize>,
    /// 开了成员认证时，纯令牌 `/relay` 并发连接上限
    #[arg(long = "relay-token-conns")]
    pub(crate) relay_token_conns: Option<usize>,
    /// 开了成员认证时，纯令牌 `/relay` 配对数上限
    #[arg(long = "relay-token-pairs")]
    pub(crate) relay_token_pairs: Option<usize>,
    /// TURN 服务端（`--turn-*`），默认不开
    #[cfg(feature = "turn")]
    #[command(flatten)]
    pub(crate) turn: crate::turn::TurnArgs,
    /// 运行期后台签名自升级（`--auto-upgrade-*`），默认关闭
    #[cfg(feature = "auto-upgrade")]
    #[command(flatten)]
    pub(crate) auto_upgrade: crate::upgrade::AutoUpgradeArgs,
}

/// 令牌文件最大读取字节数（4 KiB）。
const MAX_TOKEN_FILE_BYTES: u64 = 4096;

/// 以 `O_NOFOLLOW | O_NONBLOCK` 与 `0600`/`0400` 强校验有界读取令牌文件并裁掉首尾空白，错误信息不泄漏内容。
pub(crate) fn read_token_file(flag: &str, path: &str) -> Result<Zeroizing<String>, String> {
    let raw =
        pa_fs_sec::read_secret_file_0600(Path::new(path), MAX_TOKEN_FILE_BYTES).map_err(|e| format!("{flag} 读不到 {path:?}：{e}"))?;
    Ok(Zeroizing::new(raw.trim().to_string()))
}

impl ServeArgs {
    /// 解析访问令牌（`--token-file` 优先于 `--token` / `WSPROBE_TOKEN`）。
    /// PAR2 纯 `--net` 模式下允许为空（返回 `Ok(None)`）；提供了令牌时必须 ≥ 16 字节。
    pub(crate) fn resolve_token(&self) -> Result<Option<Zeroizing<String>>, String> {
        let raw = if !self.token_file.is_empty() {
            read_token_file("--token-file", &self.token_file)?
        } else {
            Zeroizing::new(self.token.clone())
        };
        if raw.is_empty() {
            if self.nets.is_empty() {
                return Err("token 至少 16 个字符（--token / --token-file / WSPROBE_TOKEN），或配置 --net 启用 PAR2 模式".into());
            }
            return Ok(None);
        }
        if raw.len() < 16 {
            return Err("token 至少 16 个字符（--token / --token-file / WSPROBE_TOKEN）".into());
        }
        Ok(Some(raw))
    }

    /// 解析独立管理口运维令牌（`--admin-listen` 与运维令牌须配套提供；未开 `--admin-listen` 时拒绝静默忽略运维令牌）。
    pub(crate) fn resolve_admin_token(&self) -> Result<Option<Zeroizing<String>>, String> {
        let has_listen = !self.admin_listen.is_empty();
        if has_listen {
            sock::parse_loopback("--admin-listen", &self.admin_listen)?;
        }
        let has_token_arg = !self.admin_token_file.is_empty() || !self.admin_token.is_empty();
        if !has_listen {
            if has_token_arg {
                return Err("--admin-token / --admin-token-file / ADMIN_TOKEN 需要配合 --admin-listen 使用".into());
            }
            return Ok(None);
        }
        let raw = if !self.admin_token_file.is_empty() {
            read_token_file("--admin-token-file", &self.admin_token_file)?
        } else {
            Zeroizing::new(self.admin_token.clone())
        };
        if raw.len() < 16 {
            return Err("--admin-listen 需要至少 16 个字符的运维令牌（--admin-token / --admin-token-file / ADMIN_TOKEN）".into());
        }
        Ok(Some(raw))
    }

    /// 解析并校验 `--net` 参数（当前仅允许 ≤ 1 个值，且不得出现 `net_id` 碰撞）。
    pub(crate) fn parse_nets(&self) -> Result<Vec<NetGenesis>, String> {
        if self.nets.len() > 1 {
            return Err(format!("当前最多允许指定 1 个 --net（指定了 {} 个），多网请使用 pa-hub@.service 多实例部署", self.nets.len()));
        }
        let mut out = Vec::with_capacity(self.nets.len());
        for raw in &self.nets {
            let g = NetGenesis::from_hex(raw).ok_or_else(|| format!("--net 必须是 64 位小写 hex（名册创世哈希）：{raw:?}"))?;
            if out.iter().any(|x: &NetGenesis| x.net_id() == g.net_id()) {
                return Err(format!("--net 存在重复的 net_id：{}", g.net_id()));
            }
            out.push(g);
        }
        Ok(out)
    }

    /// 校验直连口 TLS 参数（静态证书与 ACME 互斥；提供静态证书+私钥时不强求 `--acme-host`）。
    #[cfg(feature = "direct-tls")]
    pub(crate) fn validate_direct_tls(&self) -> Result<(), String> {
        let has_cert = !self.tls_cert_file.is_empty();
        let has_key = !self.tls_key_file.is_empty();
        if has_cert != has_key {
            return Err("--tls-cert-file 和 --tls-key-file 必须成对指定".into());
        }
        let has_static = has_cert && has_key;
        if self.direct_listen.is_empty() {
            if has_static {
                return Err("--tls-cert-file / --tls-key-file 需要配合 --direct-listen 使用".into());
            }
            return Ok(());
        }
        if has_static && !self.acme_host.is_empty() {
            return Err("--tls-cert-file/--tls-key-file 与 --acme-host 互斥，只能二选一".into());
        }
        if !has_static && self.acme_host.is_empty() {
            return Err("--direct-listen 需要 --acme-host 或 --tls-cert-file + --tls-key-file".into());
        }
        Ok(())
    }

    /// 是否采用静态 PEM 证书启动直连口。
    #[cfg(feature = "direct-tls")]
    pub(crate) fn uses_static_tls(&self) -> bool {
        !self.tls_cert_file.is_empty() && !self.tls_key_file.is_empty()
    }

    /// 启动前的完整参数校验。
    pub(crate) fn validate(&self) -> Result<(), String> {
        sock::parse_loopback("--listen", &self.listen)?;
        let _ = self.resolve_admin_token()?;
        let _ = self.resolve_token()?;
        let nets = self.parse_nets()?;
        if self.net_home && nets.is_empty() {
            return Err("--net-home 需要配合 --net 使用".into());
        }
        if (!nets.is_empty() || !self.roster_conv.is_empty()) && !pa_proto::auth::is_hub_id(&self.hub_id) {
            return Err("--hub-id 要 1–64 个 [A-Za-z0-9._:-]".into());
        }
        if self.hub_db.is_empty() {
            return Err("--hub-db 必填".into());
        }
        #[cfg(feature = "direct-tls")]
        self.validate_direct_tls()?;
        #[cfg(feature = "stun")]
        crate::stun::parse_listen(&self.stun_listen)?;
        #[cfg(feature = "turn")]
        let _ = self.turn.config()?;
        #[cfg(feature = "auto-upgrade")]
        let _ = self.auto_upgrade.resolve_config(&self.hub_db, None, None)?;
        Ok(())
    }
}

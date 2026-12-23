//! `pamesh` TOML 配置文件解析、强校验与 STUN 解析链。
//!
//! 配置文件里的默认值只含协议常量与中性兜底，不含任何私人或特定基础设施地址。

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use pa_client::Path as HubClientPath;
use pa_gate::ServiceId;
use pa_proto::auth::is_hub_id;
use pa_proto::hub::{DEFAULT_STUN_SERVERS, parse_hub_zone};
use pa_proto::id::Fpr;
use serde::{Deserialize, Serialize};

use crate::error::PameshError;
use crate::paths::{DEFAULT_HUB_LISTEN, default_state_dir, device_dir, expand_tilde, hub_dir, node_dir, paths_overlap};

const MAX_CONFIG_FILE_BYTES: u64 = 256 * 1024;
const MAX_POLICY_ALLOW_ENTRIES: usize = 64;

/// 守护进程角色。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Member,
    Hub,
}

/// 节点全局配置（`[node]`）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NodeConfig {
    /// 统一状态根目录（CLI 默认走 `<state_dir>/device`，daemon 默认走 `<state_dir>/node`，Hub 走 `<state_dir>/hub`）。
    pub state_dir: Option<String>,
    /// 显式覆盖守护进程成员身份目录；留空时使用 `<state_dir>/node`。
    pub identity_dir: Option<String>,
    /// 启用的角色列表。
    pub roles: Vec<Role>,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self { state_dir: None, identity_dir: None, roles: vec![Role::Member] }
    }
}

/// 一台要连接的 Hub（`[[hub]]`）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubConfig {
    pub id: String,
    #[serde(default)]
    pub token_file: Option<String>,
    #[serde(default)]
    pub zone: Option<String>,
    #[serde(default)]
    pub pins: Vec<String>,
    /// 经 SSH 隧道或 overlay 接入的 Hub 可设为 `true`，跳过其名册自带 STUN。
    #[serde(default)]
    pub disable_stun: bool,
    #[serde(default)]
    pub route: Vec<HubRouteConfig>,
}

/// 到 Hub 的一条候选连接路由（`[[hub.route]]`）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubRouteConfig {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub connect_ip: Option<IpAddr>,
}

/// 本机 Hub 角色配置（`[hub_role]`）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HubRoleConfig {
    pub hub_id: String,
    pub listen: String,
    pub token_file: String,
    pub data_dir: Option<String>,
    pub direct_listen: Option<String>,
    pub tls_cert_file: Option<String>,
    pub tls_key_file: Option<String>,
    pub acme_host: Option<String>,
    pub acme_http: Option<String>,
    pub acme_cache: Option<String>,
    pub stun_listen: Option<String>,
    pub origins: Vec<String>,
    pub max_conns: Option<i64>,
}

impl Default for HubRoleConfig {
    fn default() -> Self {
        Self {
            hub_id: "home".to_owned(),
            listen: DEFAULT_HUB_LISTEN.to_owned(),
            token_file: String::new(),
            data_dir: None,
            direct_listen: None,
            tls_cert_file: None,
            tls_key_file: None,
            acme_host: None,
            acme_http: None,
            acme_cache: None,
            stun_listen: None,
            origins: Vec::new(),
            max_conns: None,
        }
    }
}

/// 数据面直连与候选配置（`[link]`）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LinkConfig {
    pub direct_enabled: bool,
    pub quic_bind: String,
    pub bind_if: Option<String>,
    pub stun: Vec<String>,
    pub excluded_ifaces: Vec<String>,
    pub corp_if_allowlist: Vec<String>,
    pub portmap_enabled: bool,
}

impl Default for LinkConfig {
    fn default() -> Self {
        Self {
            direct_enabled: true,
            quic_bind: "[::]:0".to_owned(),
            bind_if: None,
            stun: Vec::new(),
            excluded_ifaces: Vec::new(),
            corp_if_allowlist: Vec::new(),
            portmap_enabled: false,
        }
    }
}

/// 本机 Unix 域套接字接口配置（`[api]`）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ApiConfig {
    /// `"default"` 表示使用标准运行时套接字路径；空字符串禁用本机 API。
    pub socket: Option<String>,
    /// 本机 UDS 接口并发连接上限（16..=4096，默认 512）。
    #[serde(default = "default_api_max_connections")]
    pub max_connections: usize,
}

fn default_api_max_connections() -> usize {
    512
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self { socket: Some("default".to_owned()), max_connections: default_api_max_connections() }
    }
}

/// 服务策略方向。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServiceDirection {
    Inbound,
    Outbound,
    #[default]
    Both,
}

/// 一条本机应用服务策略配置（`[[service]]`）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceConfig {
    pub name: String,
    #[serde(default)]
    pub direction: ServiceDirection,
    #[serde(default)]
    pub allow: Vec<String>,
    /// 服务类别：`"data"`（默认）或 `"action"`。`"action"` 只能用于内置动作类服务（`ServiceId::is_action`）：
    /// 网关只按内置服务名执行动作类约束，自定义名写 `"action"` 加载即拒。
    #[serde(default = "default_service_class")]
    pub class: String,
    /// 通用名册新鲜度开关：为 `true` 时，仅在 `RosterState::CaughtUp` 放行打开与持续保活；
    /// `class = "action"` 或内置动作类服务自动视为 `true`。
    #[serde(default)]
    pub require_fresh_roster: bool,
}

impl ServiceConfig {
    /// 生效的「要求名册实时追平」标记。
    pub fn effective_require_fresh_roster(&self) -> bool {
        self.require_fresh_roster || self.class.trim() == "action" || ServiceId::new(self.name.trim()).is_ok_and(|s| s.is_action())
    }
}

fn default_service_class() -> String {
    "data".to_owned()
}

/// 自升级配置（`[upgrade]`）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UpgradeConfig {
    pub channel: String,
    pub manifest_url: Option<String>,
    pub pubkey: Option<String>,
    pub pubkey_file: Option<String>,
    pub interval: String,
    /// alpha 阶段默认关闭自动应用，仅检查并提示升级。
    pub auto_apply: bool,
}

impl Default for UpgradeConfig {
    fn default() -> Self {
        Self {
            channel: "alpha".to_owned(),
            manifest_url: None,
            pubkey: None,
            pubkey_file: None,
            interval: "6h".to_owned(),
            auto_apply: false,
        }
    }
}

/// `pamesh` 完整配置。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PameshConfig {
    pub node: NodeConfig,
    pub hub: Vec<HubConfig>,
    pub hub_role: Option<HubRoleConfig>,
    pub link: LinkConfig,
    pub api: ApiConfig,
    pub service: Vec<ServiceConfig>,
    pub upgrade: UpgradeConfig,
}

impl PameshConfig {
    /// 从 TOML 文本解析并校验配置。
    pub fn from_toml_str(raw: &str) -> Result<Self, PameshError> {
        let cfg: Self = toml::from_str(raw).map_err(|e| PameshError::Config(format!("TOML 解析失败：{e}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// 安全读取本地常规 TOML 配置文件并校验（拒绝符号链接与超限文件）。
    pub fn load_file(path: &Path) -> Result<Self, PameshError> {
        let bytes = pa_fs_sec::read_regular_bytes_bounded(path, MAX_CONFIG_FILE_BYTES)?;
        let raw = std::str::from_utf8(&bytes).map_err(|_| PameshError::Config(format!("配置文件 {} 不是合法 UTF-8", path.display())))?;
        Self::from_toml_str(raw)
    }

    /// 解析后的状态根目录。
    pub fn resolved_state_dir(&self) -> Result<PathBuf, PameshError> {
        match &self.node.state_dir {
            Some(raw) => expand_tilde(raw),
            None => default_state_dir(),
        }
    }

    /// 解析后的守护进程成员身份目录。
    pub fn resolved_identity_dir(&self) -> Result<PathBuf, PameshError> {
        match &self.node.identity_dir {
            Some(raw) => expand_tilde(raw),
            None => Ok(node_dir(&self.resolved_state_dir()?)),
        }
    }

    /// 解析后的 CLI 设备身份目录。
    pub fn resolved_device_dir(&self) -> Result<PathBuf, PameshError> {
        Ok(device_dir(&self.resolved_state_dir()?))
    }

    /// 解析后的 Hub 数据目录（未启用 `[hub_role]` 时返回默认 `<state_dir>/hub`）。
    pub fn resolved_hub_data_dir(&self) -> Result<PathBuf, PameshError> {
        if let Some(hr) = &self.hub_role
            && let Some(raw) = &hr.data_dir
        {
            return expand_tilde(raw);
        }
        Ok(hub_dir(&self.resolved_state_dir()?))
    }

    /// 启动前与命令校验用的完整语义核验。
    pub fn validate(&self) -> Result<(), PameshError> {
        if self.node.roles.is_empty() {
            return Err(PameshError::Config("[node].roles 不能为空（至少包含 member 或 hub）".into()));
        }
        let mut seen_roles = HashSet::new();
        for role in &self.node.roles {
            if !seen_roles.insert(*role) {
                return Err(PameshError::Config(format!("[node].roles 存在重复角色：{role:?}")));
            }
        }

        let state_dir = self.resolved_state_dir()?;
        let id_dir = self.resolved_identity_dir()?;
        let dev_dir = device_dir(&state_dir);

        let mut hub_ids = HashSet::new();
        for h in &self.hub {
            validate_hub_entry(h, &mut hub_ids)?;
        }

        let has_member = self.node.roles.contains(&Role::Member);
        let has_hub = self.node.roles.contains(&Role::Hub);

        if has_hub {
            let hr = self.hub_role.as_ref().ok_or_else(|| PameshError::Config("[node].roles 含 hub 时必须提供 [hub_role]".into()))?;
            validate_hub_role(hr)?;
            let hub_data_dir = self.resolved_hub_data_dir()?;
            if paths_overlap(&hub_data_dir, &id_dir) {
                return Err(PameshError::Config(format!(
                    "[hub_role].data_dir ({}) 不能与成员身份目录 ({}) 重叠",
                    hub_data_dir.display(),
                    id_dir.display()
                )));
            }
            if paths_overlap(&hub_data_dir, &dev_dir) {
                return Err(PameshError::Config(format!(
                    "[hub_role].data_dir ({}) 不能与 CLI 身份目录 ({}) 重叠",
                    hub_data_dir.display(),
                    dev_dir.display()
                )));
            }
            if has_member && !self.hub.is_empty() && !self.hub.iter().any(|h| h.id == hr.hub_id) {
                return Err(PameshError::Config(format!(
                    "同时开启 member 与 hub 角色时，[[hub]] 中必须有一项的 id 等于 [hub_role].hub_id ({:?})，避免令牌模式下 hub_id 静默错配",
                    hr.hub_id
                )));
            }
        }

        validate_link_config(&self.link)?;
        validate_api_config(&self.api)?;
        for svc in &self.service {
            validate_service_config(svc)?;
        }
        validate_upgrade_config(&self.upgrade)?;
        Ok(())
    }

    /// 生成可直接编辑的 TOML 配置模板（全部示例地址均为文档测试段）。
    pub fn starter_template() -> String {
        format!(
            r#"# pamesh 配置文件（TOML）
# 成员 CLI 与守护进程共用 state_dir，但各自使用 <state_dir>/device 与 <state_dir>/node，互不抢锁。

[node]
# state_dir = "~/.local/share/pamesh"
roles = ["member"]

# ---- 成员角色：怎么到达 Hub（可按顺序配置多条候选路由）----
[[hub]]
id = "home"
token_file = "~/.config/pamesh/hub.token"
zone = "public"
# pins = ["<64 位 hex SPKI SHA-256>"]
# disable_stun = false

[[hub.route]]
name = "direct"
url = "wss://hub.example.com:8443/hub"
# connect_ip = "203.0.113.10"

# 若此主机同时兼任 Hub 角色，可把 [node].roles 改为 ["member", "hub"] 并取消下方注释：
# [hub_role]
# hub_id = "home"
# listen = "{DEFAULT_HUB_LISTEN}"
# token_file = "~/.config/pamesh/hub.token"
# direct_listen = "[::]:8443"
# tls_cert_file = "~/.local/share/pamesh/tls/hub.crt.pem"
# tls_key_file = "~/.local/share/pamesh/tls/hub.key.pem"
# stun_listen = "0.0.0.0:3478"
# origins = []

[link]
direct_enabled = true
quic_bind = "[::]:0"
# stun = []                     # 空 = 非隧道名册 Hub STUN + 内置 Cloudflare 兜底（默认意图，解析超时保留兜底）；自定义 = 合格的名册 Hub STUN + 自建项（不追加公共兜底）；["none"] = 禁用 STUN
# excluded_ifaces = []
# corp_if_allowlist = []
portmap_enabled = false

[api]
socket = "default"
max_connections = 512

# ---- 本机应用服务白名单（默认全拒）----
# [[service]]
# name = "myapp.sync"
# direction = "both"
# class = "data"
# require_fresh_roster = false
# allow = ["same-person"]

[upgrade]
channel = "alpha"
interval = "6h"
auto_apply = false
"#
        )
    }
}

fn validate_hub_entry(h: &HubConfig, seen_ids: &mut HashSet<String>) -> Result<(), PameshError> {
    if !is_hub_id(&h.id) {
        return Err(PameshError::Config(format!("无效的 [[hub]].id：{:?}（需 1–64 个 [A-Za-z0-9._:-]）", h.id)));
    }
    if !seen_ids.insert(h.id.clone()) {
        return Err(PameshError::Config(format!("[[hub]].id 重复：{:?}", h.id)));
    }
    if let Some(z) = &h.zone
        && parse_hub_zone(z).is_none()
    {
        return Err(PameshError::Config(format!("[[hub]] {:?} 的 zone 无效：{z:?}", h.id)));
    }
    for pin in &h.pins {
        let _ = parse_spki_pin_hex(pin)?;
    }
    if h.route.is_empty() {
        return Err(PameshError::Config(format!("[[hub]] {:?} 至少需要一条 [[hub.route]]", h.id)));
    }
    let mut seen_routes = HashSet::new();
    for r in &h.route {
        if !seen_routes.insert(r.name.clone()) {
            return Err(PameshError::Config(format!("[[hub]] {:?} 下存在重复的路由名 {:?}", h.id, r.name)));
        }
        let mut path = HubClientPath::new(r.name.clone(), r.url.clone())
            .map_err(|e| PameshError::Config(format!("[[hub]] {:?} 路由 {:?} 无效：{e}", h.id, r.name)))?;
        if let Some(ip) = r.connect_ip {
            path = path.with_connect_ip(ip);
        }
        if !path.url.starts_with("wss://") && !is_loopback_ws_route(&path.url, path.connect_ip) {
            return Err(PameshError::Config(format!(
                "[[hub]] {:?} 路由 {:?} 禁止非回环明文 ws://（请改用 wss:// 或仅限 127.0.0.0/8 / [::1]）：{}",
                h.id, r.name, path.url
            )));
        }
    }
    Ok(())
}

fn is_loopback_ws_route(url: &str, connect_ip: Option<IpAddr>) -> bool {
    let Some(rest) = url.strip_prefix("ws://") else {
        return false;
    };
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    let host_is_loopback = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((v6, _)) = after_open.split_once(']') else {
            return false;
        };
        v6.parse::<std::net::Ipv6Addr>().is_ok_and(|ip| ip.is_loopback())
    } else {
        let host = authority.split(':').next().unwrap_or("");
        host.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| ip.is_loopback())
    };
    host_is_loopback && connect_ip.is_none_or(|ip| ip.is_loopback())
}

fn validate_hub_role(hr: &HubRoleConfig) -> Result<(), PameshError> {
    if !is_hub_id(&hr.hub_id) {
        return Err(PameshError::Config(format!("无效的 [hub_role].hub_id：{:?}", hr.hub_id)));
    }
    let listen: SocketAddr =
        hr.listen.parse().map_err(|e| PameshError::Config(format!("[hub_role].listen {:?} 不是合法 SocketAddr：{e}", hr.listen)))?;
    if !listen.ip().is_loopback() {
        return Err(PameshError::Config(format!("[hub_role].listen 必须是字面量回环地址（当前 {}）", hr.listen)));
    }
    if hr.token_file.trim().is_empty() {
        return Err(PameshError::Config("v0.0.1 令牌模式下 [hub_role].token_file 不能为空".into()));
    }
    let has_cert = hr.tls_cert_file.as_deref().is_some_and(|s| !s.trim().is_empty());
    let has_key = hr.tls_key_file.as_deref().is_some_and(|s| !s.trim().is_empty());
    if has_cert != has_key {
        return Err(PameshError::Config("[hub_role].tls_cert_file 与 tls_key_file 必须成对配置".into()));
    }
    let has_acme = hr.acme_host.as_deref().is_some_and(|s| !s.trim().is_empty());
    let has_direct = hr.direct_listen.as_deref().is_some_and(|s| !s.trim().is_empty());
    if has_direct {
        let dl = hr.direct_listen.as_deref().unwrap_or("");
        let _: SocketAddr = dl.parse().map_err(|e| PameshError::Config(format!("[hub_role].direct_listen {dl:?} 不是合法地址：{e}")))?;
        if has_cert && has_acme {
            return Err(PameshError::Config("[hub_role] 的静态 TLS 证书与 acme_host 互斥，只能二选一".into()));
        }
        if !has_cert && !has_acme {
            return Err(PameshError::Config("[hub_role].direct_listen 需要同时配置 tls_cert_file+tls_key_file 或 acme_host".into()));
        }
    } else if has_cert {
        return Err(PameshError::Config("[hub_role].tls_cert_file / tls_key_file 需要配合 direct_listen 使用".into()));
    }
    if let Some(stun) = hr.stun_listen.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        for item in stun.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let _: SocketAddr =
                item.parse().map_err(|e| PameshError::Config(format!("[hub_role].stun_listen 中的 {item:?} 不是合法地址：{e}")))?;
        }
    }
    if let Some(max_conns) = hr.max_conns
        && max_conns <= 0
    {
        return Err(PameshError::Config("[hub_role].max_conns 必须大于 0".into()));
    }
    Ok(())
}

fn validate_link_config(link: &LinkConfig) -> Result<(), PameshError> {
    if link.direct_enabled {
        let _: SocketAddr = link
            .quic_bind
            .parse()
            .map_err(|e| PameshError::Config(format!("[link].quic_bind {:?} 不是合法 SocketAddr：{e}", link.quic_bind)))?;
    }
    pa_netenv::validate_corp_if_allowlist(&link.corp_if_allowlist)
        .map_err(|e| PameshError::Config(format!("[link].corp_if_allowlist 无效：{e}")))?;
    Ok(())
}

fn validate_api_config(api: &ApiConfig) -> Result<(), PameshError> {
    if !(16..=4096).contains(&api.max_connections) {
        return Err(PameshError::Config(format!("[api].max_connections 必须在 16..=4096 之间（当前 {}）", api.max_connections)));
    }
    Ok(())
}

fn validate_service_config(svc: &ServiceConfig) -> Result<(), PameshError> {
    let sid = ServiceId::new(svc.name.trim()).map_err(|e| PameshError::Config(format!("[[service]].name {:?} 无效：{e}", svc.name)))?;
    if sid == pa_gate::SVC_FWD_TCP {
        return Err(PameshError::Config("v0.0.1 暂不支持 fwd.tcp 服务".into()));
    }
    if sid.as_str() == crate::daemon::policy::SVC_PAMESH_PING {
        return Err(PameshError::Config("pamesh.ping 为内部诊断保留服务，不能配置在 [[service]] 中".into()));
    }
    let class = svc.class.trim();
    if class != "data" && class != "action" {
        return Err(PameshError::Config(format!("[[service]].class 仅支持 \"data\" 或 \"action\"（收到 {:?}）", svc.class)));
    }
    if sid.is_action() && class != "action" {
        return Err(PameshError::Config(format!("[[service]] {:?} 为内置动作类服务，必须显式设置 class = \"action\"", svc.name)));
    }
    // 和 UDS `serve` 同一条规矩：网关只按内置服务名执行动作类约束，自定义名标成 action 挡不住节点。
    if !sid.is_action() && class == "action" {
        return Err(PameshError::Config(format!("[[service]] {}", crate::daemon::policy::custom_action_class_msg(sid.as_str()))));
    }
    if svc.allow.len() > MAX_POLICY_ALLOW_ENTRIES {
        return Err(PameshError::Config(format!("[[service]] {:?} 的 allow 条目不能超过 {MAX_POLICY_ALLOW_ENTRIES} 条", svc.name)));
    }
    for rule in &svc.allow {
        validate_allow_selector(rule, &svc.name)?;
    }
    Ok(())
}

fn validate_allow_selector(rule: &str, svc_name: &str) -> Result<(), PameshError> {
    let trimmed = rule.trim();
    match trimmed {
        "same-person" | "same-person:device" | "same-person:node" => Ok(()),
        "cross-person" => Err(PameshError::Config(format!("[[service]] {svc_name:?} 的 allow 暂不支持 cross-person（v0.0.1 仅支持同人）"))),
        _ if trimmed.starts_with("member:") => {
            let hex_fpr = trimmed.trim_start_matches("member:");
            let _ = parse_fpr_hex(hex_fpr)
                .map_err(|e| PameshError::Config(format!("[[service]] {svc_name:?} 的 member 指纹 {hex_fpr:?} 无效：{e}")))?;
            Ok(())
        }
        other => Err(PameshError::Config(format!(
            "[[service]] {svc_name:?} 的 allow 选择器 {other:?} 无效（支持 same-person / same-person:device / same-person:node / member:<64位hex>）"
        ))),
    }
}

fn validate_upgrade_config(up: &UpgradeConfig) -> Result<(), PameshError> {
    pa_updater::validate_channel(&up.channel).map_err(|e| PameshError::Config(format!("[upgrade].channel 无效：{e}")))?;
    let _ =
        pa_updater::parse_check_interval(&up.interval, false).map_err(|e| PameshError::Config(format!("[upgrade].interval 无效：{e}")))?;
    if let Some(url) = &up.manifest_url {
        let _ = pa_updater::parse_http_url(url, false).map_err(|e| PameshError::Config(format!("[upgrade].manifest_url 无效：{e}")))?;
    }
    if up.pubkey.as_deref().is_some_and(|s| !s.trim().is_empty()) && up.pubkey_file.as_deref().is_some_and(|s| !s.trim().is_empty()) {
        return Err(PameshError::Config("[upgrade].pubkey 与 pubkey_file 互斥".into()));
    }
    Ok(())
}

/// 解析 64 位 hex SPKI SHA-256 证书钉（允许可选的 `sha256:` 前缀）。
pub fn parse_spki_pin_hex(raw: &str) -> Result<[u8; 32], PameshError> {
    let cleaned = raw.trim().strip_prefix("sha256:").unwrap_or(raw.trim());
    let bytes = hex::decode(cleaned).map_err(|e| PameshError::Config(format!("SPKI 证书钉不是合法 hex：{e}")))?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| PameshError::Config("SPKI 证书钉必须是 32 字节（64 位 hex）".into()))?;
    Ok(arr)
}

/// 解析 64 位 hex 成员指纹 `Fpr`。
pub fn parse_fpr_hex(raw: &str) -> Result<Fpr, PameshError> {
    let bytes = hex::decode(raw.trim()).map_err(|e| PameshError::Config(format!("不是合法 hex：{e}")))?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| PameshError::Config("成员指纹必须是 32 字节（64 位 hex）".into()))?;
    Ok(Fpr(arr))
}

/// 按 STUN 优先链组装守护进程要交给 `pa-gate` 的规格列表（与 `StunListIntent::from_specs(&config_stun)` 一起交给
/// `pa_gate::resolve_stun_servers_for_intent`，不能用组装后的列表反推用户意图）：
/// - `[link].stun` 只含 `"none"` 时返回 `["none"]`（不探测任何 STUN，意图 Disabled）；
/// - `[link].stun` 显式非空时返回「非隧道名册 Hub STUN + 本机配置」去重并集（不追加 Cloudflare 兜底；意图 Explicit，
///   `pa-gate` 禁止公共回退）；
/// - `[link].stun` 为空时返回「非隧道名册 Hub STUN + 内置 Cloudflare 兜底」去重并集；意图仍是 Default，
///   `pa-gate` 在整次解析 4 秒超时或空结果时保留内置默认兜底。
pub fn resolve_effective_stun_specs(roster_hub_stuns: &[String], config_stun: &[String]) -> Vec<String> {
    let cleaned_cfg: Vec<String> = config_stun.iter().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).collect();
    if !cleaned_cfg.is_empty() && cleaned_cfg.iter().all(|s| s.eq_ignore_ascii_case("none")) {
        return vec!["none".to_owned()];
    }
    let filtered_cfg: Vec<String> = cleaned_cfg.into_iter().filter(|s| !s.eq_ignore_ascii_case("none")).collect();

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut push_unique = |item: String| {
        let key = item.to_ascii_lowercase();
        if seen.insert(key) {
            out.push(item);
        }
    };

    for s in roster_hub_stuns.iter().map(|s| s.trim()).filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none")) {
        push_unique(s.to_owned());
    }
    if !filtered_cfg.is_empty() {
        for s in filtered_cfg {
            push_unique(s);
        }
    } else {
        for s in DEFAULT_STUN_SERVERS {
            push_unique((*s).to_owned());
        }
    }
    out
}

#[cfg(test)]
#[path = "config_tests.rs"]
mod tests;

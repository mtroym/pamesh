//! 非敏感本地网络元数据（`cli-meta.json`）权威线格式 SSOT（命令行和守护进程共用）。
//!
//! 仅保存公开网络参数、名册会话名、候选 Hub 地址与证书钉，**绝不存储私钥、恢复密钥或 Hub 访问令牌**。
//! 向后兼容命令行写的完整元数据和守护进程写的最小字段子集（缺失 `v` / `par2` 时安全取默认值）。

use serde::{Deserialize, Serialize};

use crate::hub::{HubZone, parse_hub_zone};
use crate::id::NetGenesis;

/// 元数据文件名（与 `identity.json` / `state.json` 同放于 `0700` 目录，权限 `0600`）。
pub const FILE_CLI_META: &str = "cli-meta.json";

/// 当前 `cli-meta.json` 线格式版本号。
pub const CLI_META_VERSION: u32 = 1;

fn default_version() -> u32 {
    CLI_META_VERSION
}

fn default_true() -> bool {
    true
}

/// 检查 URL 字符串中是否误带了 `?k=` / `&k=` 访问令牌（忽略 `#fragment` 部分）。
pub fn contains_query_token(raw: &str) -> bool {
    let without_frag = raw.split('#').next().unwrap_or(raw);
    without_frag
        .split_once('?')
        .is_some_and(|(_, q)| q.split('&').any(|kv| kv.eq_ignore_ascii_case("k") || kv.to_ascii_lowercase().starts_with("k=")))
}

/// `cli-meta.json` 中单台 Hub 接入点的结构化视图（与 [`CliMeta`] 顶层扁平字段 `hub_id` / `hub_urls` / `hub_zone` / `hub_pins` 对齐）。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliMetaHub {
    /// Hub 标识（须满足 `pa_proto::auth::is_hub_id`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub_id: Option<String>,
    /// 候选 Hub 地址（仅存 `name=ws(s)://...` 或 `ws(s)://...`，严禁包含 `?k=` 令牌）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hub_urls: Vec<String>,
    /// Hub 区域标签（`public` / `intranet` / `local`，兼容旧 `corp` / `home`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub_zone: Option<String>,
    /// SPKI SHA-256 证书钉（64 位小写 hex 列表）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hub_pins: Vec<String>,
}

impl CliMetaHub {
    /// 解析该 Hub 的网络域；空串或缺失返回 `Ok(None)`，合法值返回 `Ok(Some(HubZone))`，非法值返回 `Err(原始字符串)`。
    pub fn parsed_zone(&self) -> Result<Option<HubZone>, &str> {
        let Some(raw) = self.hub_zone.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        parse_hub_zone(raw).map(Some).ok_or(raw)
    }

    /// 检查候选 Hub 地址列表是否误含 `?k=` / `&k=` 令牌。
    pub fn has_query_token(&self) -> bool {
        self.hub_urls.iter().any(|u| contains_query_token(u))
    }
}

/// 持久化在成员目录中的非敏感网络元数据（`cli-meta.json`）。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliMeta {
    /// 格式版本号（当前为 `1`；反序列化缺省为 `1`）。
    #[serde(default = "default_version")]
    pub v: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net_name: Option<String>,
    /// 是否为 PAR2 网络（默认 `true`；`--par1` 兼容模式为 `false`）。
    #[serde(default = "default_true")]
    pub par2: bool,
    /// 64 位小写 hex 创世哈希（公开）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub genesis: Option<String>,
    /// 16 位小写 hex `net_id`（公开）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net_id: Option<String>,
    /// 名册会话名（PAR2 为 `<net_id>/sys/roster`，PAR1 为 `sys/roster`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roster_conv: Option<String>,
    /// 成员种类（`device` / `node` / `web`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// PAR2 所属人标识（`pid`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<String>,
    /// 默认名册 home Hub 标识。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub_id: Option<String>,
    /// 候选 Hub 地址（仅存 `name=ws(s)://...` 或 `ws(s)://...`，严禁包含 `?k=` 令牌）。
    #[serde(default)]
    pub hub_urls: Vec<String>,
    /// Hub 区域标签（`public` / `intranet` / `local`，兼容旧 `corp` / `home`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub_zone: Option<String>,
    /// SPKI SHA-256 证书钉（64 位小写 hex 列表）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hub_pins: Vec<String>,
}

impl CliMeta {
    /// 构造默认 PAR2 v1 元数据。
    pub fn new_v1() -> Self {
        Self { v: CLI_META_VERSION, par2: true, ..Self::default() }
    }

    /// 解析 `genesis` 字段为 32 字节 [`NetGenesis`]；缺失返回 `Ok(None)`，非法 hex 返回 `Err(原始字符串)`。
    pub fn parse_genesis(&self) -> Result<Option<NetGenesis>, &str> {
        match self.genesis.as_deref() {
            Some(h) => NetGenesis::from_hex(h).map(Some).ok_or(h),
            None => Ok(None),
        }
    }

    /// 解析 `hub_zone` 为 [`HubZone`]；空串或缺失返回 `Ok(None)`，合法值返回 `Ok(Some(HubZone))`，非法值返回 `Err(原始字符串)`。
    pub fn parsed_hub_zone(&self) -> Result<Option<HubZone>, &str> {
        let Some(raw) = self.hub_zone.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        parse_hub_zone(raw).map(Some).ok_or(raw)
    }

    /// 提取顶层扁平 Hub 字段为结构化 [`CliMetaHub`]。
    pub fn primary_hub(&self) -> CliMetaHub {
        CliMetaHub {
            hub_id: self.hub_id.clone(),
            hub_urls: self.hub_urls.clone(),
            hub_zone: self.hub_zone.clone(),
            hub_pins: self.hub_pins.clone(),
        }
    }

    /// 用 [`CliMetaHub`] 覆盖顶层扁平 Hub 字段。
    pub fn with_primary_hub(mut self, hub: CliMetaHub) -> Self {
        self.hub_id = hub.hub_id;
        self.hub_urls = hub.hub_urls;
        self.hub_zone = hub.hub_zone;
        self.hub_pins = hub.hub_pins;
        self
    }

    /// 检查 `hub_urls` 中是否误含 `?k=` / `&k=` 访问令牌。
    pub fn has_query_token(&self) -> bool {
        self.hub_urls.iter().any(|u| contains_query_token(u))
    }
}

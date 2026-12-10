//! Hub 网络域（[`HubZone`]）与生产默认 STUN 服务器列表 SSOT。
//!
//! 供 `pa-gate`、`pa-link` 和上层守护进程、命令行共用，
//! 统一消除各处对 `public`/`intranet`/`local`（及旧别名 `corp` / `home`）与默认 STUN 列表的重复定义。

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// 解析 [`HubZone`] 失败。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseHubZoneError;

impl fmt::Display for ParseHubZoneError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("hub zone must be one of public, intranet (alias corp), or local (alias home)")
    }
}

impl std::error::Error for ParseHubZoneError {}

/// Hub 所在的网络域（公网 / 内网 / 本机 / 未配置）：用于选路偏好、策略门控与界面展示。
///
/// 线格式为小写 `public` / `intranet` / `local` / `unknown`；
/// 反序列化与 [`parse_hub_zone`] 向后兼容旧别名 `"corp"` → [`HubZone::Intranet`]、`"home"` → [`HubZone::Local`]。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HubZone {
    /// 公网 Hub（经 CF 隧道或公网直连口）。
    Public,
    /// 内网 Hub（企业网或 VPN 可达；反序列化兼容旧别名 `"corp"`）。
    #[serde(alias = "corp")]
    Intranet,
    /// 本机或同局域网 Hub（反序列化兼容旧别名 `"home"`）。
    #[serde(alias = "home")]
    Local,
    /// 未知或未配置（名册 `HubRecord.zone` 默认回退值；配置反序列化默认拒绝 `"unknown"`）。
    #[default]
    #[serde(skip_deserializing)]
    Unknown,
}

impl HubZone {
    /// 稳定小写线格式字符串（`"public"` / `"intranet"` / `"local"` / `"unknown"`）。
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Intranet => "intranet",
            Self::Local => "local",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for HubZone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HubZone {
    type Err = ParseHubZoneError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_hub_zone(s).ok_or(ParseHubZoneError)
    }
}

/// 严格解析 Hub 网络域配置字符串（忽略首尾空白与 ASCII 大小写，兼容 `"corp"` → [`HubZone::Intranet`]、
/// `"home"` → [`HubZone::Local`]；拒绝空串与 `"unknown"`）。
pub fn parse_hub_zone(raw: &str) -> Option<HubZone> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "public" => Some(HubZone::Public),
        "intranet" | "corp" => Some(HubZone::Intranet),
        "local" | "home" => Some(HubZone::Local),
        _ => None,
    }
}

/// 宽容映射运行时 PAR2 名册或元数据中的网络域标签：未知/缺失时安全回退为 [`HubZone::Unknown`]。
pub fn hub_zone_or_unknown(raw: Option<&str>) -> HubZone {
    raw.and_then(parse_hub_zone).unwrap_or(HubZone::Unknown)
}

/// 内置兜底的默认 STUN 服务器：Cloudflare 公共 STUN（`stun.cloudflare.com`）的 IPv4、IPv6 字面量各一个，
/// 和 `pa-link` 的 `direct::srflx::FALLBACK_STUN_SERVERS` 一致（`pa-gate` 的测试钉着这一点）。
///
/// 节点用哪些 STUN 服务器按这条链取：名册里 Hub 自带的 STUN（`HubRecord::stun`）→ 本机配置 → 这份内置兜底。
/// 前两级由上层的网络 daemon 读名册和配置文件实现，这里只放最后一级。兜底不指向任何私人服务，也不指向某一地区
/// 企业的服务；要用别的 STUN（自建的、在当地通的公共 STUN）写进本机配置。直接写 IP、不写域名：开着 VPN 或
/// fake-ip 的代理时，域名会被解析成假地址。
///
/// 裸 `host:port` 格式；浏览器 WebRTC `RTCIceServer.urls` 用 [`DEFAULT_STUN_URIS`]。
pub const DEFAULT_STUN_SERVERS: [&str; 2] = ["162.159.207.0:3478", "[2606:4700:49::]:3478"];

/// 浏览器 WebRTC `RTCIceServer.urls` 格式的默认 STUN URI 列表（与 [`DEFAULT_STUN_SERVERS`] 一一对应，加 `stun:` 前缀）。
pub const DEFAULT_STUN_URIS: [&str; 2] = ["stun:162.159.207.0:3478", "stun:[2606:4700:49::]:3478"];

/// 逗号分隔的默认 STUN 列表（给命令行参数当默认值用），与 [`DEFAULT_STUN_SERVERS`] 一致。
pub const DEFAULT_STUN_SERVERS_CSV: &str = "162.159.207.0:3478,[2606:4700:49::]:3478";

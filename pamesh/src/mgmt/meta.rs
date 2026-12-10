//! 本地非敏感网络元数据（`cli-meta.json`）读写、路径解析与 `.invalid` 占位域名转换。
//!
//! 绝不硬编码任何私有或特定运营方 Hub 地址；仅有回环 `ws://`（如本机监听或 SSH 隧道）时，
//! 名册中的 `HubRecord.addrs` 使用 RFC 2606 保留域名 `wss://<hub_id>.invalid/hub` 占位，
//! 实际拨号地址保留在本机 `cli-meta.json` 或 TOML 配置的 `[[hub.route]]` 中。

use std::io::{self, Read};
use std::path::Path;

use pa_client::Path as HubPath;
use pa_e2e::DEFAULT_ROSTER_CONV;
pub use pa_proto::cli_meta::{CliMeta, CliMetaHub, FILE_CLI_META, contains_query_token};
pub use pa_proto::hub::{HubZone, parse_hub_zone};
use pa_proto::id::{NetGenesis, is_net_id};

use crate::config::PameshConfig;
use crate::error::{PameshError, PameshResult};
use crate::mgmt::fs_io::{MAX_META_FILE_BYTES, open_strict_0600_file, write_file_0600_atomic};

/// 默认本地/家庭 Hub 标识（回环部署或 `init` 未显式传 `--hub-id` 时使用）。
pub const DEFAULT_HOME_HUB_ID: &str = "home";

/// 返回默认 home Hub ID。
pub fn default_hub_id() -> &'static str {
    DEFAULT_HOME_HUB_ID
}

/// 解析 [`CliMeta::genesis`] 为 32 字节 [`NetGenesis`]。
pub fn parse_meta_genesis(meta: &CliMeta) -> PameshResult<Option<NetGenesis>> {
    meta.parse_genesis().map_err(|_| PameshError::InvalidArg("cli-meta.json 中 genesis 不是合法 64 位小写 hex".into()))
}

/// 从 `0700` 目录读取 `cli-meta.json`（`O_NOFOLLOW` + 常规文件 + `0600`；不存在返回 `Ok(None)`）。
pub fn load_meta(dir: &Path) -> PameshResult<Option<CliMeta>> {
    let path = dir.join(FILE_CLI_META);
    let file = match open_strict_0600_file(&path) {
        Ok(f) => f,
        Err(e) if e.io_kind() == Some(io::ErrorKind::NotFound) => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut raw = String::new();
    file.take(MAX_META_FILE_BYTES + 1).read_to_string(&mut raw)?;
    if raw.len() as u64 > MAX_META_FILE_BYTES {
        return Err(PameshError::InsecureFile("cli-meta.json 超过大小上限".into()));
    }
    let meta: CliMeta = serde_json::from_str(&raw)?;
    Ok(Some(meta))
}

/// 原子写入非敏感 `cli-meta.json`（拒绝任何 `?k=` 令牌泄露）。
pub fn save_meta(dir: &Path, meta: &CliMeta) -> PameshResult<()> {
    if meta.has_query_token() {
        return Err(PameshError::InsecureFile("拒绝把含 ?k= 令牌的 URL 写入 cli-meta.json".into()));
    }
    let bytes = serde_json::to_vec_pretty(meta)?;
    write_file_0600_atomic(&dir.join(FILE_CLI_META), &bytes)
}

/// 解析 64 位小写 hex SPKI SHA-256 证书钉列表。
pub fn parse_spki_pins(raw: &[String]) -> PameshResult<Vec<[u8; 32]>> {
    let mut out = Vec::with_capacity(raw.len());
    for s in raw {
        let clean = s.trim().strip_prefix("sha256:").unwrap_or(s.trim()).to_ascii_lowercase();
        if clean.len() != 64 || !clean.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(PameshError::InvalidArg(format!("非法 SPKI 证书钉（须 64 位 hex）: {s}")));
        }
        let mut arr = [0u8; 32];
        hex::decode_to_slice(&clean, &mut arr).map_err(|_| PameshError::InvalidArg(format!("无法解码 SPKI 证书钉: {s}")))?;
        out.push(arr);
    }
    Ok(out)
}

/// 校验 Hub `zone` 标签。
pub fn validate_zone(zone: &str) -> PameshResult<String> {
    let z = zone.trim().to_ascii_lowercase();
    if parse_hub_zone(&z).is_some() {
        Ok(z)
    } else {
        Err(PameshError::InvalidArg(format!("zone 仅支持 public、intranet（别名 corp）或 local（别名 home），收到: {zone}")))
    }
}

/// 解析名册会话名：显式 `--roster` > `--net-id` > `cli-meta.json` > 已知 `genesis`（PAR2） > `sys/roster`。
pub fn resolve_roster_conv(
    explicit_roster: Option<&str>,
    explicit_net_id: Option<&str>,
    meta: Option<&CliMeta>,
    pinned_genesis: Option<[u8; 32]>,
    force_par1: bool,
) -> PameshResult<String> {
    if let Some(r) = explicit_roster {
        let trimmed = r.trim();
        if trimmed.is_empty() {
            return Err(PameshError::InvalidArg("--roster 不能为空".into()));
        }
        return Ok(trimmed.to_owned());
    }
    if let Some(nid) = explicit_net_id {
        let clean = nid.trim().to_ascii_lowercase();
        if !is_net_id(&clean) {
            return Err(PameshError::InvalidArg(format!("--net-id 须为 16 位小写 hex，收到: {nid}")));
        }
        return Ok(format!("{clean}/sys/roster"));
    }
    if let Some(m) = meta {
        if let Some(rc) = &m.roster_conv {
            return Ok(rc.clone());
        }
        if m.par2
            && let Some(nid) = &m.net_id
            && is_net_id(nid)
        {
            return Ok(format!("{nid}/sys/roster"));
        }
    }
    if !force_par1
        && meta.is_none_or(|m| m.par2)
        && let Some(g) = pinned_genesis
    {
        return Ok(format!("{}/sys/roster", NetGenesis(g).net_id()));
    }
    Ok(DEFAULT_ROSTER_CONV.to_owned())
}

/// 解析单条路径规格（支持 `name=ws(s)://host/hub[@IP]` 或裸 `ws(s)://host/hub[@IP]`）。
pub fn parse_hub_path(idx: usize, raw: &str) -> PameshResult<HubPath> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(PameshError::InvalidArg("Hub 地址不能为空".into()));
    }
    if trimmed.starts_with("ws://") || trimmed.starts_with("wss://") {
        HubPath::parse(&format!("hub-{idx}={trimmed}")).map_err(|e| PameshError::InvalidArg(e.to_string()))
    } else {
        HubPath::parse(trimmed).map_err(|e| PameshError::InvalidArg(e.to_string()))
    }
}

/// 按优先级解析待连接 Hub 路径：显式 `--hub` > `cli-meta.json` > 配置文件 `[[hub.route]]`。
pub fn resolve_hub_paths(cli_specs: &[String], meta: Option<&CliMeta>, cfg: Option<&PameshConfig>) -> PameshResult<Vec<HubPath>> {
    let raw_list: Vec<String> = if !cli_specs.is_empty() {
        cli_specs.to_vec()
    } else if let Some(m) = meta.filter(|m| !m.hub_urls.is_empty()) {
        m.hub_urls.clone()
    } else if let Some(c) = cfg {
        let from_cfg: Vec<String> = c
            .hub
            .iter()
            .flat_map(|h| {
                h.route.iter().map(|r| match r.connect_ip {
                    Some(ip) => format!("{}={}@{ip}", r.name, r.url),
                    None => format!("{}={}", r.name, r.url),
                })
            })
            .collect();
        if from_cfg.is_empty() {
            return Err(PameshError::InvalidArg("未指定 Hub 地址（请传 --hub，或先执行 `pamesh init` / 在配置填写 [[hub.route]]）".into()));
        }
        from_cfg
    } else {
        return Err(PameshError::InvalidArg("未指定 Hub 地址（请传 --hub，或先执行 `pamesh init` / `pamesh pair join`）".into()));
    };
    raw_list.iter().enumerate().map(|(i, s)| parse_hub_path(i, s)).collect()
}

/// 判断 Hub URL 是否是仅限本机回环的明文 `ws://`（含 `127.0.0.1`、`[::1]`、`localhost`）。
pub fn is_loopback_ws_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("ws://") else {
        return false;
    };
    rest.starts_with("127.0.0.1:")
        || rest.starts_with("127.0.0.1/")
        || rest.starts_with("[::1]:")
        || rest.starts_with("[::1]/")
        || rest.starts_with("localhost:")
        || rest.starts_with("localhost/")
}

/// 为“仅回环/SSH 隧道接入、无公网域名”的 Hub 生成符合 RFC 2606 的占位宣言 URL：`wss://<hub_id>.invalid/hub`。
pub fn placeholder_addr_for_hub(hub_id: &str) -> String {
    let mut label = String::with_capacity(hub_id.len());
    let mut prev_dash = false;
    for ch in hub_id.trim().chars() {
        let mapped = if ch.is_ascii_alphanumeric() || ch == '.' {
            prev_dash = false;
            ch.to_ascii_lowercase()
        } else if matches!(ch, '-' | '_' | ':') && !prev_dash {
            prev_dash = true;
            '-'
        } else {
            continue;
        };
        label.push(mapped);
    }
    let clean = label.trim_matches(|c| c == '-' || c == '.');
    let host_prefix = if clean.is_empty() { DEFAULT_HOME_HUB_ID } else { clean };
    format!("wss://{host_prefix}.invalid/hub")
}

/// 判断地址主机名是否落在 RFC 2606 `.invalid` 占位域中。
pub fn is_placeholder_addr(addr: &str) -> bool {
    let lower = addr.trim().to_ascii_lowercase();
    let rest = lower.strip_prefix("wss://").or_else(|| lower.strip_prefix("ws://")).unwrap_or(&lower);
    let authority = rest.split('/').next().unwrap_or("");
    let host = authority.split('@').next().unwrap_or("");
    let host_no_port =
        if let Some(b) = host.strip_prefix('[') { b.split(']').next().unwrap_or("") } else { host.split(':').next().unwrap_or("") };
    host_no_port == "invalid" || host_no_port.ends_with(".invalid")
}

/// 将单条 Hub 地址规范化为写入 PAR2 `HubRecord.addrs` 的 `wss://` 宣言 URL：
/// - `wss://...` 原样保留（剥离可选 `@IP`）；
/// - 回环明文 `ws://`（如本机服务或 SSH 隧道端点）映射为 `wss://<hub_id>.invalid/hub` 占位 URL；
/// - 非回环明文 `ws://` 严格拒绝。
pub fn normalize_par2_declared_addr(raw: &str, hub_id: &str) -> PameshResult<String> {
    let trimmed = raw.trim();
    if contains_query_token(trimmed) {
        return Err(PameshError::InvalidArg("Hub 地址中禁止携带 ?k= 令牌".into()));
    }
    let hp = parse_hub_path(0, trimmed)?;
    let url = hp.url.as_str();
    if url.starts_with("wss://") {
        return Ok(url.to_owned());
    }
    if is_loopback_ws_url(url) {
        return Ok(placeholder_addr_for_hub(hub_id));
    }
    Err(PameshError::InvalidArg(format!("PAR2 名册中的 Hub 地址必须使用 wss://（收到: {raw}）")))
}

/// 批量规范化 PAR2 `HubRecord.addrs` 并按出现顺序去重。
pub fn normalize_par2_declared_addrs(raw_list: &[String], hub_id: &str) -> PameshResult<Vec<String>> {
    let mut out = Vec::with_capacity(raw_list.len());
    for raw in raw_list {
        let u = normalize_par2_declared_addr(raw, hub_id)?;
        if !out.contains(&u) {
            out.push(u);
        }
    }
    Ok(out)
}

#[cfg(test)]
#[path = "meta_tests.rs"]
mod tests;

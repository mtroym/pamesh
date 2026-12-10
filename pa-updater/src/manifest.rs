//! 发布清单（`manifest.json`）数据结构与规范性校验模块。
//!
//! 安全不变量：
//! - 签名始终绑定于原始网络字节（`MANIFEST_SIGN_DOMAIN || raw_manifest_bytes`），
//!   [`ReleaseManifest::parse_verified`] 先验签再解析 JSON，杜绝未验签输入进入反序列化器；
//! - 严格校验 `schema_version == 1`、规范 SemVer 版本号（无 `+build` 歧义）、64 位小写 hex `sha256`、
//!   `0 < size <= MAX_BINARY_BYTES` 与合法传输 URL。

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::UpdateError;
use crate::http::{MAX_BINARY_BYTES, MAX_MANIFEST_BYTES, parse_http_url};
use crate::semver::SemVer;
use crate::sign::{TrustedReleaseKeys, verify_manifest_bytes};

/// 当前唯一支持的发布清单模式版本号。
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;

/// 产物分发格式（当前阶段仅支持裸可执行二进制 `"raw"`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArtifactFormat {
    Raw,
}

/// 单个目标平台的二进制产物描述。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactEntry {
    pub url: String,
    pub sha256: String,
    pub size: u64,
    pub format: ArtifactFormat,
}

impl ArtifactEntry {
    /// 校验单个产物条目的 URL、64 位小写 hex SHA-256 与文件大小边界。
    pub fn validate(&self, allow_insecure_loopback_http: bool) -> Result<(), UpdateError> {
        parse_http_url(&self.url, allow_insecure_loopback_http)?;
        if !is_strict_lower_sha256_hex(&self.sha256) {
            return Err(UpdateError::InvalidManifest("产物 sha256 必须为 64 位小写十六进制字符串".into()));
        }
        if self.size == 0 || self.size > MAX_BINARY_BYTES {
            return Err(UpdateError::InvalidManifest(format!("产物大小 {} 越界（允许范围 1..={MAX_BINARY_BYTES} 字节）", self.size)));
        }
        Ok(())
    }

    /// 将规范的 64 位小写 hex `sha256` 解码为 32 字节摘要。
    pub fn sha256_bytes(&self) -> Result<[u8; 32], UpdateError> {
        if !is_strict_lower_sha256_hex(&self.sha256) {
            return Err(UpdateError::InvalidManifest("产物 sha256 必须为 64 位小写十六进制字符串".into()));
        }
        let mut out = [0u8; 32];
        hex::decode_to_slice(&self.sha256, &mut out).map_err(|_| UpdateError::InvalidManifest("产物 sha256 十六进制解码失败".into()))?;
        Ok(out)
    }
}

/// 已签名发布清单结构。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub schema_version: u32,
    pub version: String,
    pub min_protocol_version: u32,
    pub published_at: String,
    pub channel: String,
    pub artifacts: BTreeMap<String, ArtifactEntry>,
}

impl ReleaseManifest {
    /// 先对原始清单字节执行严格 Ed25519 验签，通过后再解析并校验清单内容。
    pub fn parse_verified(
        raw_bytes: &[u8],
        sig: &[u8; 64],
        trusted_keys: &TrustedReleaseKeys,
        allow_insecure_loopback_http: bool,
    ) -> Result<Self, UpdateError> {
        if raw_bytes.len() as u64 > MAX_MANIFEST_BYTES {
            return Err(UpdateError::ResponseTooLarge { limit: MAX_MANIFEST_BYTES });
        }
        verify_manifest_bytes(trusted_keys, raw_bytes, sig)?;
        Self::parse_and_validate(raw_bytes, allow_insecure_loopback_http)
    }

    /// 仅解析并校验清单 JSON（供离线生成工具校验或验签完成后调用）。
    pub fn parse_and_validate(raw_bytes: &[u8], allow_insecure_loopback_http: bool) -> Result<Self, UpdateError> {
        if raw_bytes.len() as u64 > MAX_MANIFEST_BYTES {
            return Err(UpdateError::ResponseTooLarge { limit: MAX_MANIFEST_BYTES });
        }
        let manifest: Self =
            serde_json::from_slice(raw_bytes).map_err(|e| UpdateError::InvalidManifest(format!("清单 JSON 解析失败：{e}")))?;
        manifest.validate(allow_insecure_loopback_http)?;
        Ok(manifest)
    }

    /// 对已解析的清单执行全字段规范校验。
    pub fn validate(&self, allow_insecure_loopback_http: bool) -> Result<(), UpdateError> {
        if self.schema_version != MANIFEST_SCHEMA_VERSION {
            return Err(UpdateError::InvalidManifest(format!(
                "不支持的 schema_version={}（仅支持 {MANIFEST_SCHEMA_VERSION}）",
                self.schema_version
            )));
        }
        let ver = SemVer::parse(&self.version)?;
        if ver.has_build_metadata() {
            return Err(UpdateError::InvalidManifest("发布清单版本号禁止包含 +build 元数据".into()));
        }
        if self.published_at.is_empty() || self.published_at.len() > 64 || !self.published_at.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
            return Err(UpdateError::InvalidManifest("published_at 字段为空或包含非法字符".into()));
        }
        if self.channel != self.channel.trim() || crate::cli_support::validate_channel(&self.channel).is_err() {
            return Err(UpdateError::InvalidManifest("channel 字段非法（仅允许小写字母、数字、._-）".into()));
        }
        if self.artifacts.is_empty() {
            return Err(UpdateError::InvalidManifest("artifacts 列表不能为空".into()));
        }
        for (target, entry) in &self.artifacts {
            if target.is_empty() || target.len() > 64 || !target.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-')) {
                return Err(UpdateError::InvalidManifest(format!("目标平台标识非法：{target:?}")));
            }
            entry.validate(allow_insecure_loopback_http)?;
        }
        Ok(())
    }

    /// 解析并返回清单的 [`SemVer`] 版本号。
    pub fn parsed_version(&self) -> Result<SemVer, UpdateError> {
        SemVer::parse(&self.version)
    }

    /// 查询指定目标三元组对应的产物条目。
    pub fn artifact_for(&self, target_triple: &str) -> Result<&ArtifactEntry, UpdateError> {
        self.artifacts.get(target_triple).ok_or_else(|| UpdateError::MissingArtifact(target_triple.to_owned()))
    }

    /// 序列化为确定性紧凑 JSON 字节（`artifacts` 使用 `BTreeMap`，字段顺序固定），用于离线签发清单。
    pub fn to_canonical_json_bytes(&self) -> Result<Vec<u8>, UpdateError> {
        serde_json::to_vec(self).map_err(|e| UpdateError::InvalidManifest(format!("序列化发布清单失败：{e}")))
    }
}

fn is_strict_lower_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

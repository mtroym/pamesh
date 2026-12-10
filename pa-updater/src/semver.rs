//! 零外部依赖的严格 SemVer 2.0.0 解析与全序比较模块。
//!
//! 规则：
//! - 核心版本必须为 `MAJOR.MINOR.PATCH`，每段仅允许 ASCII 十进制数字且禁止前导零（`"0"` 本身合法）；
//! - 预发布段（`-PRERELEASE`）不可为空，点分每段仅允许 `[0-9A-Za-z-]+`，纯数字段禁止前导零；
//! - 若存在 `+BUILD` 构建元数据，点分每段必须非空且仅允许 `[0-9A-Za-z-]+`，禁止重复 `+` 或空段；
//! - 优先级比较与等价关系（[`Ord`] / [`PartialEq`] / [`Hash`]）严格遵循 SemVer 2.0.0 §11：
//!   同核心版本下预发布版恒小于正式版；构建元数据不参与版本优先级判定。

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;

use crate::UpdateError;

/// SemVer 2.0.0 预发布标识段。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PrereleaseId {
    /// 纯数字标识（无前导零；按数值大小排序，且恒小于字母数字标识）。
    Numeric(u64),
    /// 含非数字字符的标识（`[0-9A-Za-z-]+`；按 ASCII 字典序排序）。
    AlphaNum(String),
}

impl Ord for PrereleaseId {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            (Self::Numeric(_), Self::AlphaNum(_)) => Ordering::Less,
            (Self::AlphaNum(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::AlphaNum(a), Self::AlphaNum(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PrereleaseId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for PrereleaseId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Numeric(n) => write!(f, "{n}"),
            Self::AlphaNum(s) => f.write_str(s),
        }
    }
}

/// 严格 SemVer 2.0.0 版本号（`MAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]`）。
#[derive(Debug, Clone)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Vec<PrereleaseId>,
    pub build: Option<String>,
}

impl SemVer {
    /// 严格解析 SemVer 字符串（不接受前后空白、`v` 前缀、前导零、空段或非法 `+build`）。
    pub fn parse(raw: &str) -> Result<Self, UpdateError> {
        if raw.is_empty() || raw.len() > 128 {
            return Err(UpdateError::InvalidVersion(format!("长度无效：{raw:?}")));
        }
        if !raw.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+')) {
            return Err(UpdateError::InvalidVersion(format!("包含非法字符：{raw:?}")));
        }

        let (without_build, build) = match raw.split_once('+') {
            Some((head, tail)) => {
                validate_build_metadata(tail, raw)?;
                (head, Some(tail.to_owned()))
            }
            None => (raw, None),
        };

        let (core, pre_opt) = match without_build.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (without_build, None),
        };

        let mut core_parts = core.split('.');
        let major_s = core_parts.next().ok_or_else(|| UpdateError::InvalidVersion(raw.to_owned()))?;
        let minor_s = core_parts.next().ok_or_else(|| UpdateError::InvalidVersion(raw.to_owned()))?;
        let patch_s = core_parts.next().ok_or_else(|| UpdateError::InvalidVersion(raw.to_owned()))?;
        if core_parts.next().is_some() {
            return Err(UpdateError::InvalidVersion(format!("核心版本号段数超过 3 段：{raw:?}")));
        }

        let major = parse_strict_u64(major_s, raw)?;
        let minor = parse_strict_u64(minor_s, raw)?;
        let patch = parse_strict_u64(patch_s, raw)?;

        let prerelease = match pre_opt {
            Some(pre) => parse_prerelease(pre, raw)?,
            None => Vec::new(),
        };

        Ok(Self { major, minor, patch, prerelease, build })
    }

    /// 是否为预发布版本（含 `-PRERELEASE` 段）。
    pub fn is_prerelease(&self) -> bool {
        !self.prerelease.is_empty()
    }

    /// 是否带有 `+BUILD` 构建元数据。
    pub fn has_build_metadata(&self) -> bool {
        self.build.is_some()
    }
}

fn parse_strict_u64(segment: &str, full: &str) -> Result<u64, UpdateError> {
    if segment.is_empty() || !segment.bytes().all(|b| b.is_ascii_digit()) {
        return Err(UpdateError::InvalidVersion(format!("数字段非法：{full:?}")));
    }
    if segment.len() > 1 && segment.starts_with('0') {
        return Err(UpdateError::InvalidVersion(format!("数字段禁止前导零：{full:?}")));
    }
    segment.parse::<u64>().map_err(|_| UpdateError::InvalidVersion(format!("数字段溢出：{full:?}")))
}

fn parse_prerelease(pre: &str, full: &str) -> Result<Vec<PrereleaseId>, UpdateError> {
    if pre.is_empty() {
        return Err(UpdateError::InvalidVersion(format!("预发布段不能为空：{full:?}")));
    }
    let mut ids = Vec::new();
    for seg in pre.split('.') {
        if seg.is_empty() {
            return Err(UpdateError::InvalidVersion(format!("预发布标识存在空段：{full:?}")));
        }
        if !seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(UpdateError::InvalidVersion(format!("预发布标识包含非法字符：{full:?}")));
        }
        if seg.bytes().all(|b| b.is_ascii_digit()) {
            let num = parse_strict_u64(seg, full)?;
            ids.push(PrereleaseId::Numeric(num));
        } else {
            ids.push(PrereleaseId::AlphaNum(seg.to_owned()));
        }
    }
    Ok(ids)
}

fn validate_build_metadata(meta: &str, full: &str) -> Result<(), UpdateError> {
    if meta.is_empty() || meta.contains('+') {
        return Err(UpdateError::InvalidVersion(format!("构建元数据为空或包含多余 '+'：{full:?}")));
    }
    for seg in meta.split('.') {
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(UpdateError::InvalidVersion(format!("构建元数据包含空段或非法字符：{full:?}")));
        }
    }
    Ok(())
}

impl PartialEq for SemVer {
    fn eq(&self, other: &Self) -> bool {
        self.major == other.major && self.minor == other.minor && self.patch == other.patch && self.prerelease == other.prerelease
    }
}

impl Eq for SemVer {}

impl Hash for SemVer {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.major.hash(state);
        self.minor.hash(state);
        self.patch.hash(state);
        self.prerelease.hash(state);
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major.cmp(&other.major).then_with(|| self.minor.cmp(&other.minor)).then_with(|| self.patch.cmp(&other.patch)).then_with(|| {
            match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.prerelease.cmp(&other.prerelease),
            }
        })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if !self.prerelease.is_empty() {
            f.write_str("-")?;
            for (idx, id) in self.prerelease.iter().enumerate() {
                if idx > 0 {
                    f.write_str(".")?;
                }
                write!(f, "{id}")?;
            }
        }
        if let Some(build) = &self.build {
            write!(f, "+{build}")?;
        }
        Ok(())
    }
}

impl FromStr for SemVer {
    type Err = UpdateError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

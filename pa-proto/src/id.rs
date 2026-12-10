//! 全局同构的身份、网络、名册与标识符原语（`docs/specs/e2e.md` §1.1、§3.1、§4.1）。
//!
//! 本模块只放无业务耦合的纯数据原语与校验函数，由 `pa-e2e`、`pa-link`、`pa-hub`、`pa-client`、`pa-gate`
//! 和上层应用共用，消除跨 crate 重复定义。

use std::fmt;
use std::str::FromStr;

/// PAR2 网络前缀长度：`net_id` 取创世哈希前 8 字节，编码为 16 位小写 hex。
pub const NET_ID_LEN: usize = 16;

/// PAR2 人标识（`pid`）最大字节长度。
pub const MAX_PID_LEN: usize = 24;

/// `subagent_id` 允许的最大字节长度（应用层的子代理标识，这里只管格式）。
pub const MAX_SUBAGENT_ID_LEN: usize = 128;

/// 子 Agent 嵌套递归解析的最大跳数（支持 `child:grandchild:leaf`，最多 3 级）。
pub const MAX_SUBAGENT_DEPTH: usize = 3;

/// 成员指纹：`SHA-256("pa/fpr/v1" ‖ 0x00 ‖ 签名公钥 ‖ 收信公钥)`。
///
/// `Debug` 仅打印短指纹（[`Self::short`]），避免日志中直接堆砌完整 64 位 hex。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Fpr(pub [u8; 32]);

/// 指纹前 8 字节，用于在信封收件人列表中索引自己的一份。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Debug)]
pub struct Kid(pub [u8; 8]);

/// 32 字节短指纹格式：前 8 字节小写 hex，4 位一组用 `-` 分隔。
pub fn short_hex(b: &[u8; 32]) -> String {
    let h = hex::encode(&b[..8]);
    format!("{}-{}-{}-{}", &h[0..4], &h[4..8], &h[8..12], &h[12..16])
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn decode_hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !is_lower_hex(s) {
        return None;
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).ok()?;
    Some(out)
}

impl Fpr {
    /// 取前 8 字节作为 [`Kid`]。
    pub fn kid(&self) -> Kid {
        let mut k = [0u8; 8];
        k.copy_from_slice(&self.0[..8]);
        Kid(k)
    }

    /// 供人核对与日志展示的短指纹（前 8 字节 hex，4 个一组）。
    pub fn short(&self) -> String {
        short_hex(&self.0)
    }

    /// 64 位小写 hex。
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// 从 64 位小写 hex 解析；长度不对或含大写/非 hex 字符返回 `None`。
    pub fn from_hex(s: &str) -> Option<Fpr> {
        decode_hex32(s).map(Fpr)
    }
}

impl fmt::Debug for Fpr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fpr({})", self.short())
    }
}

/// 一张网的完整名册创世哈希（32 字节）。
///
/// 凡涉及密码学绑定网络的协议字段一律使用完整 32 字节 `NetGenesis`；
/// [`Self::net_id`]（前 8 字节 16 位小写 hex）仅用于会话名前缀和路由索引（`docs/specs/e2e.md` §1.1）。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct NetGenesis(pub [u8; 32]);

impl NetGenesis {
    /// 前 8 字节编码为 16 位小写 hex。
    pub fn net_id(&self) -> String {
        hex::encode(&self.0[..8])
    }

    /// 供展示的短前缀（前 8 字节 4 位一组）。
    pub fn short(&self) -> String {
        short_hex(&self.0)
    }

    /// 完整 64 位小写 hex。
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// 从 64 位小写 hex 解析；长度不对或含大写/非 hex 字符返回 `None`。
    pub fn from_hex(s: &str) -> Option<NetGenesis> {
        decode_hex32(s).map(NetGenesis)
    }
}

impl fmt::Debug for NetGenesis {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NetGenesis({})", self.net_id())
    }
}

/// 解析 [`Kind`] 失败。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseKindError;

impl fmt::Display for ParseKindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("成员种类不合法")
    }
}

impl std::error::Error for ParseKindError {}

/// 成员种类（`docs/specs/e2e.md` §1.1）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    /// 收发一切、能改名册、可建 Link。
    Device = 1,
    /// 发自己名下会话数据、可建 Link。
    Node = 2,
    /// 从 Hub 加载的网页：只收 `w/…`，不能建 Link。
    Web = 3,
}

impl Kind {
    pub fn from_u8(v: u8) -> Option<Kind> {
        match v {
            1 => Some(Kind::Device),
            2 => Some(Kind::Node),
            3 => Some(Kind::Web),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Device => "device",
            Kind::Node => "node",
            Kind::Web => "web",
        }
    }

    /// 能不能建 Link：web 成员不能（它的私钥在 Hub 失守时保不住，`docs/specs/gate-policy.md` §2 第 2 条）。
    pub fn can_link(self) -> bool {
        matches!(self, Kind::Device | Kind::Node)
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Kind {
    type Err = ParseKindError;

    fn from_str(s: &str) -> Result<Kind, ParseKindError> {
        match s {
            "device" => Ok(Kind::Device),
            "node" => Ok(Kind::Node),
            "web" => Ok(Kind::Web),
            _ => Err(ParseKindError),
        }
    }
}

/// 名册头 `(n, acc_n)`（第 `n` 条起算的累积哈希）。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct RosterHead {
    pub n: u32,
    pub acc: [u8; 32],
}

/// 本端名册的同步与健康状态（`docs/specs/e2e.md` §4.1、`docs/specs/link-protocol.md` §3.2）。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum RosterState {
    /// 已追平名册 home。
    CaughtUp,
    /// 名册落后（`docs/specs/e2e.md` §3.2 第 6 步）。
    Behind,
    /// 分叉或不可恢复状态冻结。
    Frozen,
    /// 连续超过 T 连不上名册 home Hub 或未能追平（`docs/specs/e2e.md` §4.1）：
    /// 拒新建 Link 会话（`mode:"new"`）与动作类信封；已有会话与 `resume` 照常。
    HomeUnreachable,
}

fn chars_ok(s: &str, max: usize, extra: &[u8]) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
}

/// Hub / PAR1 `cid`：1–64 个 `[A-Za-z0-9._:@-]`。
pub fn is_hub_cid(s: &str) -> bool {
    chars_ok(s, 64, b"._:@-")
}

/// PAR2 `cid`：1–48 个 `[A-Za-z0-9._-]`，禁用 `@` 与 `:`（为 `@g<gen>` 代数后缀留出无歧义语法，见 `docs/specs/e2e.md` §3.1）。
pub fn is_par2_cid(s: &str) -> bool {
    chars_ok(s, 48, b"._-")
}

/// PAR2 人标识（`pid`）：1–24 个 `[a-z0-9._-]`（禁用大写字母、`/`、`@`、`:`，供 `pa-e2e` 与 `pa-hub` 统一复用）。
pub fn is_valid_pid(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_PID_LEN
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

/// 严格校验 `subagent_id` 参数格式（格式的单一事实源，供上层应用和节点端共用）。
///
/// 规则：
/// - 总长度 `1..=MAX_SUBAGENT_ID_LEN`（128 字节）；
/// - 允许用 `:` 表示嵌套子 Agent 跳数，最多 `MAX_SUBAGENT_DEPTH`（3）跳；
/// - 每一跳非空、不含 `..`、首字节必须是 ASCII 字母或数字，其余字节仅允许 `[A-Za-z0-9._-]`；
/// - 严禁 `/`、`\`、`\0`、`%`、空白字符与控制字符，彻底阻断路径穿越与编码逃逸。
pub fn is_safe_subagent_id(id: &str) -> bool {
    if id.is_empty() || id.len() > MAX_SUBAGENT_ID_LEN {
        return false;
    }
    let mut hops = 0usize;
    for seg in id.split(':') {
        hops += 1;
        if hops > MAX_SUBAGENT_DEPTH
            || seg.is_empty()
            || seg.contains("..")
            || !seg.as_bytes()[0].is_ascii_alphanumeric()
            || !seg.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return false;
        }
    }
    hops >= 1
}

/// `conv`：1–128 个 `[A-Za-z0-9._:@/-]`。
pub fn is_conv(s: &str) -> bool {
    chars_ok(s, 128, b"._:@/-")
}

/// `mid`：1–64 个 `[A-Za-z0-9_-]`（比 Hub cid 少 `.` `:` `@`）。
pub fn is_mid(s: &str) -> bool {
    chars_ok(s, 64, b"_-")
}

/// `who` / `sig` 的 `rq`（请求号，Hub 在回复里原样带回）：1–64 个 `[A-Za-z0-9_-]`。
pub fn is_rq(s: &str) -> bool {
    chars_ok(s, 64, b"_-")
}

/// 是否为合法的 16 位小写 hex `net_id`。
pub fn is_net_id(s: &str) -> bool {
    s.len() == NET_ID_LEN && is_lower_hex(s)
}

/// 返回 PAR2 会话名前缀 `<16-hex-net_id>/`（17 字节，`docs/specs/e2e.md` §3.1）。
pub fn conv_prefix(genesis: &NetGenesis) -> String {
    format!("{}/", genesis.net_id())
}

/// 解析 PAR2 会话名前缀 `<16-hex-net_id>/<rest>`；要求 `net_id` 为 16 位小写 hex 且 `<rest>` 非空。
pub fn parse_net_prefix(conv: &str) -> Option<(&str, &str)> {
    let (prefix, rest) = conv.split_once('/')?;
    (is_net_id(prefix) && !rest.is_empty()).then_some((prefix, rest))
}

fn has_sys_tail(s: &str) -> bool {
    s.strip_prefix("sys/").is_some_and(|tail| !tail.is_empty())
}

/// 判断是否为系统会话：同时识别 PAR1 `sys/<non-empty>` 与 PAR2 `<16-hex-net_id>/sys/<non-empty>`。
pub fn is_sys_conv(conv: &str) -> bool {
    has_sys_tail(conv) || parse_net_prefix(conv).is_some_and(|(_, rest)| has_sys_tail(rest))
}

#[cfg(test)]
mod tests;

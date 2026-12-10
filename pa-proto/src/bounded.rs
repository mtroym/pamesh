//! 服务端公网入站零 AST 有界流式解码原语。
//!
//! 本模块收口原 `pa-hub/src/{ws,link,mailbox}.rs` 中经多轮审计的抗 OOM 流式解码器：
//! - 绝不经由 `serde_json::Value` 或 `#[serde(tag = "t")]` 建无界 AST；
//! - 字段超长时在 `Visitor` 内即时截断（[`Short`]）或直接丢弃（[`Lax`] / [`Caps`] / [`BoundedSubs`]），
//!   不让 88 KB 脏字段或 11k `subs` 键驻留堆内存。

use std::collections::BTreeMap;
use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::de::{self, DeserializeOwned, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

use crate::{CAP_RELAY, CAP_SIG, MAX_SIG_BODY, MAX_SUBS, is_conv};

/// Hub welcome 通告的能力（`docs/specs/hub-protocol.md` §4）。
pub const HUB_CAPS: [&str; 2] = [CAP_SIG, CAP_RELAY];
/// hello 的 `caps` 里 Hub 认得的名字；其余忽略不分配。
pub const KNOWN_CAPS: [&str; 1] = [CAP_SIG];
/// `who` 与日志里 `kind` 截断上限（字节）。
pub const KIND_MAX: usize = 16;
/// `rq`、`to` 合规最大长度（字节）。
pub const RQ_MAX: usize = 64;
/// `sig` 的 `body` 最大 base64 字符数（4096 字节编码后 5464 字符）。
pub const SIG_B64_MAX: usize = MAX_SIG_BODY.div_ceil(3) * 4;

/// 按最多 `n` 字节截断字符串，自动回退到合法 UTF-8 字符边界。
pub fn trunc(s: &str, n: usize) -> String {
    if s.len() <= n {
        return s.to_string();
    }
    let mut i = n;
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    s[..i].to_string()
}

/// 标准 base64（带补齐、无空白、规范尾比特）。
pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    STANDARD.decode(s).ok()
}

/// 把字节按标准 base64 直接写进 JSON 输出（不先分配中间 `String`）。
pub struct B64<'a>(pub &'a [u8]);

impl B64<'_> {
    /// 编码后的字符长度（带填充）。
    pub fn len(&self) -> usize {
        self.0.len().div_ceil(3) * 4
    }

    /// 源切片是否为空。
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Serialize for B64<'_> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&base64::display::Base64Display::new(self.0, &STANDARD))
    }
}

/// 反序列化时直接解 base64 字段：借用原文切片直接解码，不先拷一份。
/// `null` 和字段缺失均为 `None`；非字符串或非法 base64 报错。
pub fn de_b64<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
    struct V;
    impl<'de> Visitor<'de> for V {
        type Value = Option<Vec<u8>>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a base64 string")
        }
        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
            d.deserialize_str(self)
        }
        fn visit_str<E: de::Error>(self, s: &str) -> Result<Self::Value, E> {
            b64_decode(s).map(Some).ok_or_else(|| E::custom("illegal base64 in body"))
        }
    }
    d.deserialize_option(V)
}

/// 解一帧 JSON 对象：先检查首个非空白字节必须为 `{`（挡掉 serde 把数组按位置解成结构体），
/// 再直接流式反序列化成目标结构体（不经过 `serde_json::Value`）。
pub fn parse_json_object<T: DeserializeOwned>(b: &[u8]) -> Result<T, String> {
    if b.iter().find(|c| !matches!(c, b' ' | b'\t' | b'\n' | b'\r')) != Some(&b'{') {
        return Err("bad json: not an object".into());
    }
    serde_json::from_slice(b).map_err(|e| format!("bad json: {e}"))
}

/// 限长的字符串字段：解码时只留前 `N` 字节（退到字符边界）并记录是否截断。
/// 非字符串照样解码失败；`null` 与缺失由外层 `Option` 处理。
#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct Short<const N: usize> {
    /// 截到 `N` 字节的值（与 `trunc(原文, N)` 一致）。
    pub s: String,
    /// 原文是否长于 `N` 字节。
    pub cut: bool,
}

impl<const N: usize> Short<N> {
    /// 未截断时返回原文；已截断返回 `None`（校验时视为不等于任何 ≤ `N` 字节的合法值）。
    pub fn exact(&self) -> Option<&str> {
        (!self.cut).then_some(self.s.as_str())
    }
}

impl<'de, const N: usize> Deserialize<'de> for Short<N> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<const N: usize>;
        impl<'de, const N: usize> Visitor<'de> for V<N> {
            type Value = Short<N>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Short<N>, E> {
                Ok(Short { s: trunc(v, N), cut: v.len() > N })
            }
        }
        d.deserialize_str(V::<N>)
    }
}

/// 取 `Option<Short<N>>` 未截断时的原文；缺失、`null` 或被截断均返回 `None`。
pub fn exact<const N: usize>(f: &Option<Short<N>>) -> Option<&str> {
    f.as_ref().and_then(Short::exact)
}

/// `who` / `sig` 等新帧的宽松限长字段：是不超过 `N` 字节的字符串则保留，
/// 超长字符串或任意非字符串 JSON 类型（数字、布尔、null、数组、对象）一律静默跳过并返回 `None`（不报错、不建 AST）。
#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct Lax<const N: usize>(pub Option<String>);

impl<'de, const N: usize> Deserialize<'de> for Lax<N> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<const N: usize>;
        impl<'de, const N: usize> Visitor<'de> for V<N> {
            type Value = Lax<N>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<Lax<N>, E> {
                Ok(Lax((s.len() <= N).then(|| s.to_owned())))
            }
            fn visit_string<E: de::Error>(self, s: String) -> Result<Lax<N>, E> {
                Ok(Lax((s.len() <= N).then_some(s)))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Lax<N>, E> {
                Ok(Lax(None))
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Lax<N>, E> {
                Ok(Lax(None))
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Lax<N>, E> {
                Ok(Lax(None))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Lax<N>, E> {
                Ok(Lax(None))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Lax<N>, E> {
                Ok(Lax(None))
            }
            fn visit_none<E: de::Error>(self) -> Result<Lax<N>, E> {
                Ok(Lax(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Lax<N>, A::Error> {
                while a.next_element::<IgnoredAny>()?.is_some() {}
                Ok(Lax(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Lax<N>, A::Error> {
                while a.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(Lax(None))
            }
        }
        d.deserialize_any(V::<N>)
    }
}

/// hello 的 `caps`：必须是字符串数组（否则整个 hello 解码失败，1007）；仅保留认得的静态能力名，去重保序，未知项不分配。
#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct Caps(pub Vec<&'static str>);

impl Caps {
    pub fn has(&self, c: &str) -> bool {
        self.0.contains(&c)
    }
}

impl<'de> Deserialize<'de> for Caps {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Caps;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an array of strings")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Caps, A::Error> {
                let mut out = Vec::new();
                while let Some(CapName(c)) = a.next_element()? {
                    if let Some(c) = c
                        && !out.contains(&c)
                    {
                        out.push(c);
                    }
                }
                Ok(Caps(out))
            }
        }
        d.deserialize_seq(V)
    }
}

struct CapName(Option<&'static str>);

impl<'de> Deserialize<'de> for CapName {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = CapName;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string")
            }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<CapName, E> {
                Ok(CapName(KNOWN_CAPS.iter().copied().find(|k| *k == s)))
            }
        }
        d.deserialize_str(V)
    }
}

/// hello 的 `subs` 流式有界解码器：边解边保留按字节序最小的前 [`MAX_SUBS`] 个合法 `conv`，
/// 其余计数进 `dropped`，避免超大 JSON 键表瞬间膨胀内存。
#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct BoundedSubs {
    pub keep: BTreeMap<String, i64>,
    pub dropped: usize,
}

impl BoundedSubs {
    fn offer(&mut self, conv: Option<String>, after: i64) {
        let Some(conv) = conv else {
            self.dropped += 1;
            return;
        };
        if let Some(a) = self.keep.get_mut(&conv) {
            *a = after;
            return;
        }
        if self.keep.len() < MAX_SUBS {
            self.keep.insert(conv, after);
            return;
        }
        self.dropped += 1;
        if self.keep.last_key_value().is_some_and(|(max, _)| conv < *max) {
            self.keep.pop_last();
            self.keep.insert(conv, after);
        }
    }
}

impl<'de> Deserialize<'de> for BoundedSubs {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<BoundedSubs, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = BoundedSubs;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a map of conv to cursor")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<BoundedSubs, A::Error> {
                let mut s = BoundedSubs::default();
                while let Some(ConvKey(conv)) = m.next_key()? {
                    let after: Option<i64> = m.next_value()?;
                    s.offer(conv, after.unwrap_or(0));
                }
                Ok(s)
            }
        }
        d.deserialize_map(V)
    }
}

struct ConvKey(Option<String>);

impl<'de> Deserialize<'de> for ConvKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<ConvKey, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = ConvKey;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string")
            }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<ConvKey, E> {
                Ok(ConvKey(is_conv(s).then(|| s.to_owned())))
            }
        }
        d.deserialize_str(V)
    }
}

/// 仅预窥帧类型 `t`（其余字段流式跳过）；用于区分旧帧（严格 1007）与新帧（`who`/`sig` 回 `why:"bad"`），
/// 以及客户端在转发给状态机前先辨认 `welcome`/`pong`。
#[derive(Deserialize, Default, Debug, Clone, PartialEq, Eq)]
pub struct Head {
    pub t: Option<Short<8>>,
}

/// 服务端 `hello` 帧（全字段有界）。
#[derive(Deserialize, Default, Debug, Clone, PartialEq, Eq)]
pub struct ServerHello {
    pub t: Option<Short<8>>,
    /// 合法 Hub `cid` 最多 64 字节；截断即不合法（1008）。
    pub cid: Option<Short<64>>,
    /// 日志和 `who` 里截到 [`KIND_MAX`] 字节；截断不会等于 `"probe"`。
    pub kind: Option<Short<KIND_MAX>>,
    pub hb_ms: Option<i64>,
    pub subs: Option<BoundedSubs>,
    /// 必须为字符串数组，否则 1007。
    pub caps: Option<Caps>,
}

/// 服务端在 `hello` 之后收到的旧协议入站帧（`ping`/`pub`/`sub`/`last`）。
#[derive(Deserialize, Default, Debug, Clone, PartialEq, Eq)]
pub struct ServerInFrame {
    pub t: Option<Short<8>>,
    pub seq: Option<i64>,
    pub cts: Option<i64>,
    pub cseq: Option<i64>,
    /// 合法 `mid` 最多 64 字节。
    pub mid: Option<Short<64>>,
    /// 合法 `conv` 最多 128 字节。
    pub conv: Option<Short<128>>,
    /// 解帧时流式解码 base64（非法 base64 视同坏 JSON）。
    #[serde(default, deserialize_with = "de_b64")]
    pub body: Option<Vec<u8>>,
    pub after: Option<i64>,
    pub id: Option<i64>,
}

/// 服务端 `who` / `sig` 帧（宽松限长字段；`t` 与未知字段跳过）。
#[derive(Deserialize, Default, Debug, Clone, PartialEq, Eq)]
#[serde(default)]
pub struct ServerLinkFrame {
    pub rq: Lax<RQ_MAX>,
    pub to: Lax<RQ_MAX>,
    pub body: Lax<SIG_B64_MAX>,
}

/// 流式解码 `who` / `sig` 字段；非 JSON 对象或解不开（如重复键）均返回默认空帧（按 `why:"bad"` 处理，不断连接）。
pub fn parse_link_frame(b: &[u8]) -> ServerLinkFrame {
    parse_json_object(b).unwrap_or_default()
}

/// 校验并解码 `sig` 的 `body`：标准 base64，解码后 1–[`MAX_SIG_BODY`] 字节。
pub fn sig_body(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || s.len() > SIG_B64_MAX {
        return None;
    }
    let b = b64_decode(s)?;
    (1..=MAX_SIG_BODY).contains(&b.len()).then_some(b)
}

#[cfg(test)]
mod tests;

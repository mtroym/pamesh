//! 到 Hub 的候选路径和访问令牌。
//!
//! 令牌不放进 URL：`Path` 只有地址，令牌单独是一个 [`Token`]，拨号时才拼进查询参数 `k`。两个类型的 `Debug` / `Display`
//! 都不会带出令牌；URL 里自己写了 `k=` 的直接拒绝，免得它跟着路径名一起进日志。

use std::fmt;
use std::net::IpAddr;

use zeroize::Zeroizing;

/// Hub 的访问令牌（URL 参数 `k`）。打印出来是 `***`，释放时自动清零。
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Token(Zeroizing<String>);

impl Token {
    /// 前后的空白去掉（令牌多半是从文件里读的，末尾带换行）。
    pub fn new(s: impl AsRef<str>) -> Token {
        Token(Zeroizing::new(s.as_ref().trim().to_string()))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(***)")
    }
}

/// 一条到 Hub 的候选路径：CF 默认解析、CF 固定边缘 IP、IPv6 直连……
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Path {
    /// 唯一，给人看：`cf` / `sjc` / `direct` …
    pub name: String,
    /// `wss://host/hub`（信箱）；不带令牌
    pub url: String,
    /// 有的话 TCP 直接连这个 IP，TLS 的 SNI 和 Host 仍用 URL 里的域名（CF 边缘 IP 优选）
    pub connect_ip: Option<IpAddr>,
    /// 显式允许在非回环的明文 `ws://` 上带令牌、成员凭据或连 Relay（只给测试用，默认关）
    insecure_ws: bool,
}

/// 路径写错了。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathError(pub String);

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PathError {}

/// 拨号要的东西，从 URL 拆出来。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Target {
    pub tls: bool,
    /// 显式放行明文 `ws://` 带凭据（来自 [`Path::allow_insecure_ws`]）
    pub allow_insecure_ws: bool,
    /// 不带方括号（IPv6 字面量也是）：DNS 解析、TLS 的 SNI 用它
    pub host: String,
    pub port: u16,
    /// URL 里 `://` 后面到路径之前的那段，原样：Host 头、请求 URI 用它
    pub authority: String,
    /// `/hub`，可能带 `?…`（不含令牌）
    pub path_query: String,
}

impl Target {
    /// URL 主机是不是本机回环的 IP 字面量（`127.0.0.0/8` 或 `[::1]`；不认 `localhost` 这类主机名，也不认 IPv4 映射的 `::ffff:127.0.0.1`）。
    pub fn is_loopback_literal(&self) -> bool {
        if self.authority.starts_with('[') {
            self.host.parse::<std::net::Ipv6Addr>().is_ok_and(|ip| ip.is_loopback())
        } else {
            self.host.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| ip.is_loopback())
        }
    }

    /// 这条连接上能不能带令牌、成员凭据或连 Relay：`wss://`、显式开了 [`Path::allow_insecure_ws`]、或者「URL 主机是回环 IP
    /// 字面量且 `connect_ip`（若设了）也是回环」。
    pub fn allows_credentials(&self, connect_ip: Option<IpAddr>) -> bool {
        self.tls || self.allow_insecure_ws || (self.is_loopback_literal() && connect_ip.is_none_or(|ip| ip.is_loopback()))
    }
}

impl Path {
    /// `name` 不能空；`url` 要是 `ws://` 或 `wss://`，不能带用户信息、不能自己带 `k=`。
    /// 非回环的明文 `ws://` 默认不允许带令牌或成员凭据（默认只放行 `127.0.0.0/8` 和 `[::1]` 字面量且 `connect_ip` 也不能指向非回环），
    /// 其他 `ws://` 测试需再调 [`Path::allow_insecure_ws`]。
    pub fn new(name: impl Into<String>, url: impl Into<String>) -> Result<Path, PathError> {
        let p = Path { name: name.into(), url: url.into(), connect_ip: None, insecure_ws: false };
        if p.name.is_empty() {
            return Err(PathError("路径名不能为空".into()));
        }
        p.target()?;
        Ok(p)
    }

    pub(crate) fn empty(name: &str) -> Path {
        Path { name: name.into(), url: String::new(), connect_ip: None, insecure_ws: false }
    }

    /// TCP 固定连 `ip`。
    pub fn with_connect_ip(mut self, ip: IpAddr) -> Path {
        self.connect_ip = Some(ip);
        self
    }

    /// 显式允许在这条非回环的明文 `ws://` 路径上带令牌、成员凭据和连 Relay（**仅限测试**；线上必须走 `wss://`，回环 IP 字面量默认已放行）。
    pub fn allow_insecure_ws(mut self) -> Path {
        self.insecure_ws = true;
        self
    }

    /// 是否显式放行了明文 `ws://` 带凭据。
    pub fn is_insecure_ws(&self) -> bool {
        self.insecure_ws
    }

    /// 解析 `name=wss://host/hub` 或 `name=wss://host/hub@1.2.3.4`（`@` 后面是固定的边缘 IP）。
    pub fn parse(s: &str) -> Result<Path, PathError> {
        let Some((name, rest)) = s.split_once('=') else {
            return Err(PathError(format!("路径格式是 name=wss://host/hub[@IP]：{s:?}")));
        };
        if rest.is_empty() {
            return Err(PathError(format!("路径格式是 name=wss://host/hub[@IP]：{s:?}")));
        }
        let (url, ip) = match rest.rsplit_once('@') {
            Some((u, ip)) => match ip.parse::<IpAddr>() {
                Ok(ip) => (u, Some(ip)),
                Err(_) => (rest, None),
            },
            None => (rest, None),
        };
        let mut p = Path::new(name, url)?;
        p.connect_ip = ip;
        Ok(p)
    }

    pub(crate) fn target(&self) -> Result<Target, PathError> {
        let bad = |why: &str| PathError(format!("路径 {} 的地址{why}", self.name));
        let (tls, rest) = if let Some(r) = self.url.strip_prefix("wss://") {
            (true, r)
        } else if let Some(r) = self.url.strip_prefix("ws://") {
            (false, r)
        } else {
            return Err(bad("不是 ws(s):// URL"));
        };
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(end);
        if authority.is_empty() || authority.contains('@') {
            return Err(bad("没有主机名，或者带了用户信息"));
        }
        let (host, port) = if let Some(r) = authority.strip_prefix('[') {
            let Some((h, after)) = r.split_once(']') else { return Err(bad("的 IPv6 少了 ]")) };
            let port = match after.strip_prefix(':') {
                Some(p) => Some(p),
                None if after.is_empty() => None,
                None => return Err(bad("的端口不对")),
            };
            (h, port)
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (authority, None),
            }
        };
        let port = match port {
            Some(p) => p.parse::<u16>().map_err(|_| bad("的端口不对"))?,
            None if tls => 443,
            None => 80,
        };
        if host.is_empty() {
            return Err(bad("没有主机名"));
        }
        let path_query = match tail {
            "" => "/".to_string(),
            t if t.starts_with('?') => format!("/{t}"),
            t => t.to_string(),
        };
        if pa_proto::cli_meta::contains_query_token(&path_query) {
            return Err(bad("里不要写令牌（k=），令牌单独给"));
        }
        Ok(Target { tls, allow_insecure_ws: self.insecure_ws, host: host.to_string(), port, authority: authority.to_string(), path_query })
    }

    /// 同一个 Hub 上的另一个路径（比如 `/relay`）：协议、主机、端口、固定 IP 不变，路径和查询换成 `path_query`。
    pub(crate) fn sibling(&self, path_query: &str) -> Result<Target, PathError> {
        let mut t = self.target()?;
        t.path_query = path_query.to_string();
        Ok(t)
    }
}

impl fmt::Display for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.name, self.url)?;
        if let Some(ip) = self.connect_ip {
            write!(f, " @{ip}")?;
        }
        Ok(())
    }
}

/// 要遮掉值的查询参数：令牌 `k`，Relay 的配对凭据 `j`（响应方）、`jh`（发起方，算法见 `docs/specs/link-protocol.md` §2.3）。
const SECRET_PARAMS: [&str; 3] = ["k=", "j=", "jh="];

/// 把字符串里 `k=` / `j=` / `jh=` 的值换成 `***`（错误串里万一带了完整的请求 URL）。只认参数开头（串首、`?`、`&` 后面），
/// 值到 `&`、`"`、空白或串尾为止；键名里只是带了这几个字母的（`kk=`、`bjh=`）不动。
pub(crate) fn redact(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while let Some(c) = s[i..].chars().next() {
        let boundary = i == 0 || matches!(s.as_bytes()[i - 1], b'?' | b'&');
        if boundary && let Some(key) = SECRET_PARAMS.iter().find(|k| s[i..].starts_with(**k)) {
            out.push_str(key);
            i += key.len();
            let end = s[i..].find(|c: char| c == '&' || c == '"' || c.is_whitespace()).map_or(s.len(), |e| i + e);
            if end > i {
                out.push_str("***");
            }
            i = end;
        } else {
            out.push(c);
            i += c.len_utf8();
        }
    }
    out
}

/// 查询参数里的值：除了 RFC 3986 的非保留字符都按 `%XX` 编码。
pub(crate) fn query_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_paths() {
        let p = Path::parse("cf=wss://hub.example.com/hub").unwrap();
        assert_eq!((p.name.as_str(), p.url.as_str(), p.connect_ip), ("cf", "wss://hub.example.com/hub", None));
        let t = p.target().unwrap();
        assert_eq!((t.tls, t.host.as_str(), t.port, t.path_query.as_str()), (true, "hub.example.com", 443, "/hub"));
        let p = Path::parse("sjc=wss://hub.example.com/hub@192.0.2.10").unwrap();
        assert_eq!((p.url.as_str(), p.connect_ip), ("wss://hub.example.com/hub", Some("192.0.2.10".parse().unwrap())));
        let p = Path::parse("v6=wss://hub-v6.example.com:8443/hub@2001:db8::10").unwrap();
        assert_eq!(p.connect_ip, Some("2001:db8::10".parse().unwrap()));
        assert_eq!(p.target().unwrap().port, 8443);
        let t = Path::parse("l=ws://[::1]:9/hub?x=1").unwrap().target().unwrap();
        assert_eq!((t.tls, t.host.as_str(), t.port, t.authority.as_str(), t.path_query.as_str()), (false, "::1", 9, "[::1]:9", "/hub?x=1"));
        assert_eq!(Path::parse("l=ws://h").unwrap().target().unwrap().path_query, "/");
        // @ 后面不是 IP：当成 URL 的一部分（这里因为在主机名里，被拒）
        assert!(Path::parse("x=wss://user@host/hub").is_err());
        for bad in [
            "",
            "cf",
            "=wss://h/hub",
            "cf=",
            "cf=https://h/hub",
            "cf=wss:///hub",
            "cf=wss://h:x/hub",
            "cf=wss://h/hub?k=abc",
            "cf=wss://h/hub?a=1&k=z",
        ] {
            assert!(Path::parse(bad).is_err(), "{bad}");
        }
        assert!(Path::parse("cf=wss://h/hub?kk=1").is_ok());
    }

    #[test]
    fn token_never_printed() {
        let t = Token::new(" secret-token-123\n");
        assert_eq!(t.expose(), "secret-token-123");
        assert_eq!(format!("{t:?}"), "Token(***)");
        assert_eq!(redact("GET ws://h/hub?k=secret-token-123&x=1 failed"), "GET ws://h/hub?k=***&x=1 failed");
        assert_eq!(redact("ws://h/relay?r=1&k=abc"), "ws://h/relay?r=1&k=***");
        assert_eq!(redact("kk=1 bk=2"), "kk=1 bk=2");
        assert_eq!(query_escape("a+b/c d~"), "a%2Bb%2Fc%20d~");
    }

    /// Relay 的 URL 里还有配对凭据 `j=`（响应方）/ `jh=`（发起方），和令牌 `k=` 一起遮；别的参数、键名里只是带了
    /// `j` / `jh` 的不动。
    #[test]
    fn redact_relay_pairing() {
        assert_eq!(
            redact("GET ws://h/relay?r=00ff&role=i&jh=0123abcd&k=tok HTTP/1.1"),
            "GET ws://h/relay?r=00ff&role=i&jh=***&k=*** HTTP/1.1"
        );
        assert_eq!(redact("ws://h/relay?r=00ff&role=r&j=fedc\"x"), "ws://h/relay?r=00ff&role=r&j=***\"x");
        assert_eq!(redact("j=1&jh=2"), "j=***&jh=***");
        assert_eq!(redact("kj=1 bjh=2 x&jj=3 role=r r=1"), "kj=1 bjh=2 x&jj=3 role=r r=1");
        assert_eq!(redact("?j=&jh="), "?j=&jh=");
        assert_eq!(redact("ws://h/中文?j=值&k=钥 尾"), "ws://h/中文?j=***&k=*** 尾");
    }

    /// 明文 `ws://` 默认只放行回环 IP 字面量（`127.0.0.0/8`、`[::1]`），且若指定了 `connect_ip` 也必须是回环；
    /// `localhost` 等主机名、非回环 IP、URL 回环配非回环 `connect_ip` 默认一律拒绝，开 `allow_insecure_ws` 才放行。
    #[test]
    fn ws_loopback_and_insecure_rules() {
        let ok = |s: &str| {
            let p = Path::parse(s).unwrap();
            p.target().unwrap().allows_credentials(p.connect_ip)
        };
        assert!(ok("a=ws://127.0.0.1:18700/hub"));
        assert!(ok("a=ws://127.0.0.2:18700/hub"));
        assert!(ok("a=ws://127.255.255.254/hub"));
        assert!(ok("a=ws://[::1]:18700/hub"));
        assert!(ok("a=ws://127.0.0.1:18700/hub@127.0.0.2"));
        assert!(ok("a=ws://[::1]:18700/hub@::1"));
        assert!(ok("a=wss://hub.example.com/hub@192.0.2.10"));

        assert!(!ok("a=ws://localhost:18700/hub"));
        assert!(!ok("a=ws://localhost/hub@127.0.0.1"));
        assert!(!ok("a=ws://hub.example.com/hub@127.0.0.1"));
        assert!(!ok("a=ws://127.0.0.1:18700/hub@192.0.2.1"));
        assert!(!ok("a=ws://[::1]:18700/hub@2001:db8::1"));
        assert!(!ok("a=ws://192.0.2.1:18700/hub"));
        assert!(!ok("a=ws://[2001:db8::1]:18700/hub"));
        assert!(!ok("a=ws://[::ffff:127.0.0.1]:18700/hub"));

        for s in ["a=ws://localhost:18700/hub", "a=ws://127.0.0.1:18700/hub@192.0.2.1", "a=ws://192.0.2.1:18700/hub"] {
            let p = Path::parse(s).unwrap().allow_insecure_ws();
            assert!(p.is_insecure_ws());
            assert!(p.target().unwrap().allows_credentials(p.connect_ip), "{s}");
        }
    }
}

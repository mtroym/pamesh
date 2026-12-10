//! Origin 检查：
//! - `/relay` 拒绝一切非空 `Origin` 头（不开放给浏览器跨站直连，响应体不以 `"auth "` 开头）；
//! - 其余路由没有 `Origin` 头的（原生 Rust / CLI 客户端）一律放行；
//! - HTTPS / CF 安全入口上拒绝 `http://` scheme，除非 `--origins` 里某条规则显式以 `http://` 开头并匹配；
//! - 非安全入口且 `Origin` 主机与请求 `Host` 相同时放行（HTTPS/CF 入口仅当 `Origin` 为 `https://` 时同源放行）；
//! - 模式匹配采用线性时间迭代 glob（`path.Match` 子集：`*` 不跨 `/`、`?`、`\` 转义、`[...]` 字符类），杜绝递归指数回溯。
//!
//! `--origins` 默认空。空列表时放行没有 `Origin` 头的请求（原生客户端）和同源请求，同源靠 `Host` 头判断（`Origin` 主机
//! 等于 `Host`；安全入口上还要求 `https://`）；其余带 `Origin` 的一律拒绝。要放行别的域名下的网页前端，把它写进 `--origins`。

/// 检查 `/relay` 的 `Origin`：出现任何 `Origin` 头（哪怕为空字符串）一律拒绝。
pub(crate) fn reject_relay_origin(has_origin: bool) -> Result<(), &'static str> {
    if has_origin { Err("forbidden origin") } else { Ok(()) }
}

/// 校验 HTTP/WS 升级请求的 `Origin`。
/// `secure_ingress` 为 true 表示请求经 TLS 直连口或 Cloudflare/HTTPS 反代进入。
pub(crate) fn authenticate(host: &str, origin: &str, patterns: &[String], secure_ingress: bool) -> Result<(), String> {
    if origin.is_empty() {
        return Ok(());
    }
    let (scheme, ohost) = split_origin(origin);
    if ohost.is_empty() {
        return Err(format!("request Origin {origin:?} is not a valid URL with a host"));
    }
    let is_http = scheme.eq_ignore_ascii_case("http");
    // 同源放行：HTTPS/CF 安全入口拒绝 http:// 同源降级（除非下方显式匹配 http:// 模式）
    if host.eq_ignore_ascii_case(ohost) && !(secure_ingress && is_http) {
        return Ok(());
    }
    let lower_scheme = scheme.to_ascii_lowercase();
    let lower_host = ohost.to_ascii_lowercase();
    let lower_full = format!("{lower_scheme}://{lower_host}");
    for p in patterns {
        let lp = p.to_ascii_lowercase();
        let explicit_scheme = lp.contains("://");
        if secure_ingress && is_http && !lp.starts_with("http://") {
            continue;
        }
        let target = if explicit_scheme { &lower_full } else { &lower_host };
        match glob(&lp, target) {
            Some(true) => return Ok(()),
            Some(false) => {}
            None => return Err("Forbidden".into()),
        }
    }
    Err(format!("request Origin {ohost:?} is not authorized for Host {host:?}"))
}

/// 粗略地按 URL 规则取 scheme 和 Host（host:port，不含 userinfo）。
fn split_origin(origin: &str) -> (&str, &str) {
    let Some(i) = origin.find("://") else { return ("", "") };
    let scheme = &origin[..i];
    let rest = &origin[i + 3..];
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let auth = &rest[..end];
    let host = auth.rsplit_once('@').map_or(auth, |(_, h)| h);
    (scheme, host)
}

/// 词法化后的单个 glob 词元，消除重复解析并保证线性时间匹配。
#[derive(Clone, Debug)]
enum Token {
    Star,
    Any,
    Lit(char),
    Class { neg: bool, ranges: Vec<(char, char)> },
}

fn compile_glob(p: &str) -> Option<Vec<Token>> {
    let cs: Vec<char> = p.chars().collect();
    let mut out = Vec::with_capacity(cs.len());
    let mut i = 0;
    while i < cs.len() {
        match cs[i] {
            '*' => {
                // 连续多个 `*` 归并为一个
                if !matches!(out.last(), Some(Token::Star)) {
                    out.push(Token::Star);
                }
                i += 1;
            }
            '?' => {
                out.push(Token::Any);
                i += 1;
            }
            '\\' => {
                let &e = cs.get(i + 1)?;
                out.push(Token::Lit(e));
                i += 2;
            }
            '[' => {
                let (tok, n) = parse_class(&cs[i + 1..])?;
                out.push(tok);
                i += 1 + n;
            }
            c => {
                out.push(Token::Lit(c));
                i += 1;
            }
        }
    }
    Some(out)
}

fn parse_class(p: &[char]) -> Option<(Token, usize)> {
    let mut i = 0;
    let neg = p.first() == Some(&'^');
    if neg {
        i += 1;
    }
    let mut ranges = Vec::new();
    let mut first = true;
    loop {
        let &x = p.get(i)?;
        if x == ']' && !first {
            i += 1;
            break;
        }
        first = false;
        let lo = if x == '\\' {
            i += 1;
            *p.get(i)?
        } else {
            x
        };
        i += 1;
        let mut hi = lo;
        if p.get(i) == Some(&'-') && p.get(i + 1).is_some_and(|&y| y != ']') {
            i += 1;
            hi = if p[i] == '\\' {
                i += 1;
                *p.get(i)?
            } else {
                p[i]
            };
            i += 1;
        }
        ranges.push((lo, hi));
    }
    Some((Token::Class { neg, ranges }, i))
}

fn token_matches(tok: &Token, c: char) -> bool {
    match tok {
        Token::Star => false,
        Token::Any => c != '/',
        Token::Lit(x) => *x == c,
        Token::Class { neg, ranges } => {
            if c == '/' {
                return false;
            }
            let hit = ranges.iter().any(|&(lo, hi)| lo <= c && c <= hi);
            hit != *neg
        }
    }
}

/// 线性时间 glob（双指针回溯，`*` 不跨 `/`）：先编译校验整条模式，最坏 O(P + S) 无指数回溯。
pub(crate) fn glob(p: &str, s: &str) -> Option<bool> {
    let toks = compile_glob(p)?;
    let sc: Vec<char> = s.chars().collect();
    let (mut pi, mut si) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_si: usize = 0;
    while si < sc.len() {
        if pi < toks.len() && matches!(toks[pi], Token::Star) {
            star_pi = Some(pi);
            star_si = si;
            pi += 1;
        } else if pi < toks.len() && token_matches(&toks[pi], sc[si]) {
            pi += 1;
            si += 1;
        } else if let Some(sp) = star_pi
            && sc[star_si] != '/'
        {
            star_si += 1;
            si = star_si;
            pi = sp + 1;
        } else {
            return Some(false);
        }
    }
    while pi < toks.len() && matches!(toks[pi], Token::Star) {
        pi += 1;
    }
    Some(pi == toks.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins_and_secure_ingress() {
        let pats = vec!["hub.example.com".to_string()];
        assert!(authenticate("x", "", &pats, true).is_ok());
        assert!(authenticate("hub.example.com", "https://HUB.example.com", &pats, true).is_ok());
        assert!(authenticate("127.0.0.1:1", "https://hub.example.com", &pats, true).is_ok());
        assert!(authenticate("127.0.0.1:1", "https://evil.example", &pats, true).is_err());
        assert!(authenticate("127.0.0.1:1", "null", &pats, true).is_err());
        assert!(authenticate("h", "https://a.example", &["*.example".into()], true).is_ok());
        assert!(authenticate("h", "https://a.b.example", &["*.example".into()], true).is_ok());
        assert!(authenticate("h", "http://a.example", &["https://*.example".into()], false).is_err());
        assert!(authenticate("h", "https://a.example", &["https://*.example".into()], true).is_ok());

        // HTTPS/CF 安全入口默认拒绝 http://（含同源与无 scheme 模式），除非显式配置 http:// 模式
        assert!(authenticate("hub.example.com", "http://hub.example.com", &pats, true).is_err());
        assert!(authenticate("h", "http://a.example", &["*.example".into()], true).is_err());
        assert!(authenticate("h", "http://a.example", &["http://*.example".into()], true).is_ok());
        assert!(authenticate("hub.example.com", "http://hub.example.com", &pats, false).is_ok());

        // /relay 拒绝一切 Origin
        assert!(reject_relay_origin(false).is_ok());
        let err = reject_relay_origin(true).unwrap_err();
        assert!(!err.starts_with("auth "), "Origin 错误体不得以 auth 开头：{err}");
    }

    /// `--origins` 默认空时的行为：放行没有 Origin 头的请求和同源请求，同源靠 Host 头判断（安全入口上同源还要是 https），
    /// 别的 Origin（包括 `null`、没有主机的）一律拒绝。
    #[test]
    fn empty_origins_allow_only_no_origin_and_same_origin() {
        let none: Vec<String> = Vec::new();
        // 不带 Origin（原生客户端）：两种入口都放行
        assert!(authenticate("hub.example.com", "", &none, true).is_ok());
        assert!(authenticate("127.0.0.1:18700", "", &none, false).is_ok());
        // 同源：https 在安全入口放行（含端口、主机名大小写不同）；非安全入口上 http 同源也放行
        assert!(authenticate("hub.example.com", "https://hub.example.com", &none, true).is_ok());
        assert!(authenticate("hub.example.com:8443", "https://HUB.example.com:8443/app", &none, true).is_ok());
        assert!(authenticate("127.0.0.1:18700", "http://127.0.0.1:18700", &none, false).is_ok());
        // 安全入口上的 http 同源降级：拒
        assert!(authenticate("hub.example.com", "http://hub.example.com", &none, true).is_err());
        // 别的域名、同主机不同端口、null、没有主机：拒
        assert!(authenticate("hub.example.com", "https://app.example.com", &none, true).is_err());
        assert!(authenticate("hub.example.com", "https://app.example.com", &none, false).is_err());
        assert!(authenticate("hub.example.com:8443", "https://hub.example.com", &none, true).is_err());
        assert!(authenticate("hub.example.com", "null", &none, true).is_err());
        assert!(authenticate("hub.example.com", "https://", &none, true).is_err());
        // 命令行和 embed 的默认值都是空，解析出来是空列表
        assert_eq!(crate::embed::Options::new("t", "db", "ev").origins, "");
    }

    #[test]
    fn linear_glob_and_redos_resistance() {
        assert_eq!(glob("a*c", "abbc"), Some(true));
        assert_eq!(glob("a*c", "ab/c"), Some(false));
        assert_eq!(glob("a?c", "abc"), Some(true));
        assert_eq!(glob("[a-c]x", "bx"), Some(true));
        assert_eq!(glob("[^a-c]x", "bx"), Some(false));
        assert_eq!(glob("[a-c", "b"), None);
        assert_eq!(glob("a\\*", "a*"), Some(true));
        // 病态多 `*` 模式（旧递归实现会指数卡死）：线性实现微秒级完成
        let pat = "*a".repeat(40);
        let text = format!("{}b", "a".repeat(200));
        assert_eq!(glob(&pat, &text), Some(false));
    }
}

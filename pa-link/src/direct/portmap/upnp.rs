//! UPnP-IGD（IGDv1、IGDv2 都认）：SSDP 发现、设备描述、SOAP 的 `GetExternalIPAddress`、`AddPortMapping` /
//! `AddAnyPortMapping`（IGDv2）、`DeletePortMapping`、`GetSpecificPortMappingEntry`（续约前的只读检查、续约冲突时看旧端口是不是本机的）。编解码是纯函数；HTTP 是自己写的最小客户端（HTTP/1.1、`Connection: close`、
//! 认 `Content-Length` 和 chunked，不跟重定向），经 [`PmNet::tcp`] 连。
//!
//! 安全：M-SEARCH 只单播给默认网关、只收网关 IP 发回来的；LOCATION、`URLBase`、`controlURL` 只接受
//! `http://` 加 IPv4 字面地址、而且就是网关（[`Gw::url_ok`](super::Gw::url_ok)）；响应大小和每次请求的总时长有上限。

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use super::{Gw, PmNet, PmUdp, PortmapCfg};

pub const IGD_V1: &str = "urn:schemas-upnp-org:device:InternetGatewayDevice:1";
pub const IGD_V2: &str = "urn:schemas-upnp-org:device:InternetGatewayDevice:2";
/// 认的服务，按优先的顺序。
pub const SERVICES: [&str; 3] = [
    "urn:schemas-upnp-org:service:WANIPConnection:2",
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
];
/// SSDP 回应最多多少字节（再长的丢掉）。
pub const SSDP_MAX: usize = 2048;
/// 设备描述最多多少字节。
pub const DESC_MAX: usize = 64 * 1024;
/// SOAP 响应最多多少字节。
pub const SOAP_MAX: usize = 16 * 1024;
/// 映射的描述（路由器的管理页上看得到）。
pub const DESCRIPTION: &str = "pa-link";

/// UPnP 的错误码（`<errorCode>`）：没有这条映射、冲突、要求内外端口一样、只支持永久租期；IGDv2 的动作不认。
pub const E_INVALID_ACTION: u16 = 401;
pub const E_NOT_IMPLEMENTED: u16 = 602;
pub const E_NO_SUCH_ENTRY: u16 = 714;
pub const E_CONFLICT: u16 = 718;
pub const E_SAME_PORT: u16 = 724;
pub const E_PERMANENT_ONLY: u16 = 725;

/// 单播的 M-SEARCH（目的是网关的 1900，`HOST` 头照规范写组播地址）。
pub fn msearch(st: &str) -> Vec<u8> {
    format!("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: {st}\r\n\r\n").into_bytes()
}

/// SSDP 回应里的 LOCATION（`HTTP/1.x 200`、头名不分大小写）。
pub fn parse_ssdp(d: &[u8]) -> Option<&str> {
    if d.len() > SSDP_MAX {
        return None;
    }
    let s = std::str::from_utf8(d).ok()?;
    let mut lines = s.split("\r\n");
    let status = lines.next()?;
    if !(status.starts_with("HTTP/1.1 200") || status.starts_with("HTTP/1.0 200")) {
        return None;
    }
    lines.find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case("location").then(|| v.trim())
    })
}

/// 只认的 URL：`http://IPv4[:端口]/路径`。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Url {
    pub ip: Ipv4Addr,
    pub port: u16,
    pub path: String,
}

impl Url {
    pub fn addr(&self) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(self.ip, self.port))
    }
}

fn path_ok(p: &str) -> bool {
    p.starts_with('/') && p.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

fn strip_http(s: &str) -> Option<&str> {
    let p = s.get(..7)?;
    p.eq_ignore_ascii_case("http://").then(|| &s[7..])
}

/// 解 `http://` 的绝对 URL。主机名、IPv6、`https`、带用户名的、端口 0、路径里有空白或控制字符的，都不认。
pub fn parse_url(s: &str) -> Option<Url> {
    let rest = strip_http(s.trim())?;
    let (auth, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if auth.contains('@') {
        return None;
    }
    let (host, port) = match auth.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().ok().filter(|p| *p != 0)?),
        None => (auth, 80),
    };
    let ip: Ipv4Addr = host.parse().ok()?;
    path_ok(path).then_some(Url { ip, port, path: path.to_owned() })
}

/// 按 `base` 解析描述里的 URL（`controlURL`）：绝对的照 [`parse_url`]，`/` 开头的换路径，别的接在 `base` 的目录后面。
/// 没有协议的 `//host/…` 不认。
pub fn resolve(base: &Url, r: &str) -> Option<Url> {
    let r = r.trim();
    if strip_http(r).is_some() {
        return parse_url(r);
    }
    if r.starts_with("//") {
        return None;
    }
    let path = if r.starts_with('/') {
        r.to_owned()
    } else {
        let dir = &base.path[..base.path.rfind('/').map_or(0, |i| i + 1)];
        format!("{}{r}", if dir.is_empty() { "/" } else { dir })
    };
    path_ok(&path).then_some(Url { ip: base.ip, port: base.port, path })
}

/// XML 里第一个 `<name>…</name>`（或者带前缀的 `<x:name>`、不带属性）的文本，去掉首尾空白。
pub fn xml_text<'a>(body: &'a str, name: &str) -> Option<&'a str> {
    let mut from = 0;
    while let Some(i) = body[from..].find(name) {
        let s = from + i;
        let e = s + name.len();
        from = e;
        if body.as_bytes().get(e) != Some(&b'>') {
            continue;
        }
        let pre = &body[..s];
        let open = pre.ends_with('<')
            || pre.strip_suffix(':').is_some_and(|p| {
                let t = p.trim_end_matches(|c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-');
                t.len() < p.len() && t.ends_with('<')
            });
        if !open {
            continue;
        }
        let rest = &body[e + 1..];
        return Some(rest[..rest.find('<').unwrap_or(rest.len())].trim());
    }
    None
}

/// 设备描述里认的服务（[`SERVICES`] 的顺序）和它的 `controlURL`（还没解析）。
pub fn find_service(desc: &str) -> Option<(&'static str, &str)> {
    let mut found: Vec<(&str, &str)> = Vec::new();
    let mut rest = desc;
    while let Some(i) = rest.find("<service>") {
        let blk = &rest[i + 9..];
        let end = blk.find("</service>").unwrap_or(blk.len());
        let b = &blk[..end];
        if let (Some(st), Some(cu)) = (xml_text(b, "serviceType"), xml_text(b, "controlURL")) {
            found.push((st, cu));
        }
        rest = &blk[end..];
    }
    SERVICES.iter().find_map(|want| found.iter().find(|(st, _)| st == want).map(|(_, cu)| (*want, *cu)))
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// GET 请求。
pub fn get_request(u: &Url) -> Vec<u8> {
    format!("GET {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\n\r\n", u.path, u.ip, u.port).into_bytes()
}

/// SOAP 请求（整个 HTTP POST）。
pub fn soap_request(ctl: &Url, service: &str, action: &str, args: &[(&str, String)]) -> Vec<u8> {
    let a: String = args.iter().map(|(k, v)| format!("<{k}>{}</{k}>", esc(v))).collect();
    let body = format!(
        "<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:{action} xmlns:u=\"{service}\">{a}</u:{action}>\
         </s:Body></s:Envelope>\r\n"
    );
    format!(
        "POST {} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"{service}#{action}\"\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        ctl.path,
        ctl.ip,
        ctl.port,
        body.len()
    )
    .into_bytes()
}

/// HTTP 响应格式不对、或者连接关了还没收全。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadHttp;

/// 解 chunked 的 body：`Ok(None)` = 还没收全。
fn dechunk(b: &[u8]) -> Result<Option<Vec<u8>>, BadHttp> {
    let mut out = Vec::new();
    let mut p = 0;
    loop {
        let Some(i) = b[p..].windows(2).position(|w| w == b"\r\n") else { return Ok(None) };
        let line = std::str::from_utf8(&b[p..p + i]).map_err(|_| BadHttp)?;
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16).map_err(|_| BadHttp)?;
        p += i + 2;
        if size == 0 {
            return Ok(Some(out));
        }
        // 块长是对端写的：`p + size` 和后面的 `+ 2` 都可能溢出
        let end = p.checked_add(size).ok_or(BadHttp)?;
        let next = end.checked_add(2).ok_or(BadHttp)?;
        if b.len() < next {
            return Ok(None);
        }
        if &b[end..next] != b"\r\n" {
            return Err(BadHttp);
        }
        out.extend_from_slice(&b[p..end]);
        p = next;
    }
}

/// 解 HTTP 响应：`Ok(Some((状态码, body)))`；`Ok(None)` = 还没收全（`eof` 时不会返回它）；`Err` = 格式不对、收不全。
pub fn parse_http(buf: &[u8], eof: bool) -> Result<Option<(u16, Vec<u8>)>, BadHttp> {
    let Some(h) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if eof { Err(BadHttp) } else { Ok(None) };
    };
    let head = std::str::from_utf8(&buf[..h]).map_err(|_| BadHttp)?;
    let mut lines = head.split("\r\n");
    let status = lines.next().ok_or(BadHttp)?;
    let mut sp = status.split(' ');
    if !sp.next().is_some_and(|v| v.starts_with("HTTP/1.")) {
        return Err(BadHttp);
    }
    let code: u16 = sp.next().and_then(|c| c.parse().ok()).ok_or(BadHttp)?;
    let (mut len, mut chunked) = (None, false);
    for l in lines {
        let Some((k, v)) = l.split_once(':') else { continue };
        let (k, v) = (k.trim(), v.trim());
        if k.eq_ignore_ascii_case("content-length") {
            len = Some(v.parse::<usize>().map_err(|_| BadHttp)?);
        } else if k.eq_ignore_ascii_case("transfer-encoding") && v.eq_ignore_ascii_case("chunked") {
            chunked = true;
        }
    }
    let body = &buf[h + 4..];
    let r = if chunked {
        dechunk(body)?
    } else if let Some(n) = len {
        (body.len() >= n).then(|| body[..n].to_vec())
    } else if eof {
        Some(body.to_vec())
    } else {
        None
    };
    match r {
        Some(b) => Ok(Some((code, b))),
        None if eof => Err(BadHttp),
        None => Ok(None),
    }
}

/// 一次 HTTP 请求：连、写、读到收全（或者对方关掉），响应超过 `max` 字节就放弃。总时长由调用方用超时包住。
pub async fn http(net: &dyn PmNet, u: &Url, req: &[u8], max: usize) -> Result<(u16, Vec<u8>), String> {
    let mut s = net.tcp(u.addr()).await.map_err(|e| format!("connect {}: {e}", u.addr()))?;
    s.write_all(req).await.map_err(|e| format!("write: {e}"))?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = s.read(&mut chunk).await.map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            return parse_http(&buf, true).map_err(|_| "malformed or truncated response".to_owned())?.ok_or_else(|| "truncated".into());
        }
        if buf.len() + n > max {
            return Err(format!("response over {max} bytes"));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(r) = parse_http(&buf, false).map_err(|_| "malformed response".to_owned())? {
            return Ok(r);
        }
    }
}

/// 一个 IGD 的控制点（找到的服务和它的 `controlURL`）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Control {
    pub url: Url,
    pub service: &'static str,
}

/// SOAP 调用的错误。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SoapErr {
    /// 连不上、超时、响应太大、格式不对。
    Io(String),
    /// UPnP 的错误码（HTTP 500 里的 `<errorCode>`）。
    Upnp(u16),
    /// 别的 HTTP 状态码。
    Http(u16),
}

/// SSDP：给网关的 `ssdp_port` 发 IGDv1、IGDv2 两个 M-SEARCH（`rto` 以后再发一遍），等 `ssdp_wait`：只收网关 IP 发回来的，
/// LOCATION 过 [`parse_url`] 和 [`Gw::url_ok`](super::Gw::url_ok)，不过的记一次丢弃、接着等。
pub async fn discover(udp: &dyn PmUdp, g: &Gw, cfg: &PortmapCfg, dropped: &mut u64) -> Option<Url> {
    let to = SocketAddr::V4(SocketAddrV4::new(g.ip, cfg.ssdp_port));
    let end = Instant::now() + cfg.ssdp_wait;
    let mut resend = Some(Instant::now() + cfg.rto);
    let reqs = [msearch(IGD_V1), msearch(IGD_V2)];
    for r in &reqs {
        udp.send_to(r, to).await.ok()?;
    }
    let mut buf = vec![0u8; SSDP_MAX + 1];
    loop {
        let wake = resend.map_or(end, |t| t.min(end));
        match tokio::time::timeout_at(wake, udp.recv_from(&mut buf)).await {
            Err(_) if Instant::now() >= end => return None,
            Err(_) => {
                resend = None;
                for r in &reqs {
                    let _ = udp.send_to(r, to).await;
                }
            }
            Ok(Err(_)) => return None,
            Ok(Ok((n, from))) => {
                let loc = (from.ip() == std::net::IpAddr::V4(g.ip)).then(|| parse_ssdp(&buf[..n.min(buf.len())])).flatten();
                match loc.and_then(parse_url).filter(|u| g.url_ok(u.ip)) {
                    Some(u) => return Some(u),
                    None => {
                        *dropped += 1;
                        tracing::debug!(%from, len = n, "portmap: ssdp reply dropped (wrong source, malformed, or LOCATION not the gateway)");
                    }
                }
            }
        }
    }
}

/// 取设备描述，找认的服务：`URLBase`（有的话）和 `controlURL` 同样要过 [`Gw::url_ok`](super::Gw::url_ok)。
pub async fn control(net: &dyn PmNet, loc: &Url, g: &Gw, cfg: &PortmapCfg) -> Option<Control> {
    let (code, body) = match tokio::time::timeout(cfg.http_timeout, http(net, loc, &get_request(loc), DESC_MAX)).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            tracing::debug!(url = ?loc, err = %e, "portmap: upnp description failed");
            return None;
        }
        Err(_) => {
            tracing::debug!(url = ?loc, "portmap: upnp description timed out");
            return None;
        }
    };
    if code != 200 {
        return None;
    }
    let desc = String::from_utf8_lossy(&body);
    let base = match xml_text(&desc, "URLBase").filter(|s| !s.is_empty()) {
        Some(b) => parse_url(b).filter(|u| g.url_ok(u.ip))?,
        None => loc.clone(),
    };
    let (service, cu) = find_service(&desc)?;
    let url = resolve(&base, cu).filter(|u| g.url_ok(u.ip));
    if url.is_none() {
        tracing::debug!(control_url = cu, "portmap: upnp controlURL is not the gateway, ignored");
    }
    Some(Control { url: url?, service })
}

/// 调一个 SOAP 动作，成功返回响应的 body。
pub async fn soap(net: &dyn PmNet, c: &Control, action: &str, args: &[(&str, String)], timeout: Duration) -> Result<String, SoapErr> {
    let req = soap_request(&c.url, c.service, action, args);
    let (code, body) = match tokio::time::timeout(timeout, http(net, &c.url, &req, SOAP_MAX)).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => return Err(SoapErr::Io(e)),
        Err(_) => return Err(SoapErr::Io("timed out".into())),
    };
    let body = String::from_utf8_lossy(&body).into_owned();
    match code {
        200 => Ok(body),
        500 => Err(xml_text(&body, "errorCode").and_then(|c| c.parse().ok()).map_or(SoapErr::Http(500), SoapErr::Upnp)),
        c => Err(SoapErr::Http(c)),
    }
}

/// `GetExternalIPAddress`。
pub async fn external_ip(net: &dyn PmNet, c: &Control, timeout: Duration) -> Result<Ipv4Addr, SoapErr> {
    let b = soap(net, c, "GetExternalIPAddress", &[], timeout).await?;
    xml_text(&b, "NewExternalIPAddress").and_then(|s| s.parse().ok()).ok_or_else(|| SoapErr::Io("no NewExternalIPAddress".into()))
}

fn map_args(ext: u16, internal: SocketAddrV4, lease: u32) -> Vec<(&'static str, String)> {
    vec![
        ("NewRemoteHost", String::new()),
        ("NewExternalPort", ext.to_string()),
        ("NewProtocol", "UDP".into()),
        ("NewInternalPort", internal.port().to_string()),
        ("NewInternalClient", internal.ip().to_string()),
        ("NewEnabled", "1".into()),
        ("NewPortMappingDescription", DESCRIPTION.into()),
        ("NewLeaseDuration", lease.to_string()),
    ]
}

/// 加一条映射，返回拿到的外部端口。IGDv2 先试 `AddAnyPortMapping`（网关可以换一个端口给），它不认就退回 `AddPortMapping`。
pub async fn add(net: &dyn PmNet, c: &Control, ext: u16, internal: SocketAddrV4, lease: u32, timeout: Duration) -> Result<u16, SoapErr> {
    let args = map_args(ext, internal, lease);
    if c.service == SERVICES[0] {
        match soap(net, c, "AddAnyPortMapping", &args, timeout).await {
            Ok(b) => {
                return xml_text(&b, "NewReservedPort")
                    .and_then(|s| s.parse::<u16>().ok())
                    .filter(|p| *p != 0)
                    .ok_or_else(|| SoapErr::Io("no NewReservedPort".into()));
            }
            Err(SoapErr::Upnp(E_INVALID_ACTION | E_NOT_IMPLEMENTED)) => {}
            Err(e) => return Err(e),
        }
    }
    soap(net, c, "AddPortMapping", &args, timeout).await.map(|_| ext)
}

/// `GetSpecificPortMappingEntry`：外部端口 `ext` 上那条 UDP 映射记在谁名下（内部地址和端口）。路由器说没有这条（714）是
/// `Ok(None)`；出错、超时、不支持、回应里缺字段或者解析不了都是 `Err`（调用方拿不准是谁的，不能当成本机的去删）。
pub async fn entry(net: &dyn PmNet, c: &Control, ext: u16, timeout: Duration) -> Result<Option<SocketAddrV4>, SoapErr> {
    let args = [("NewRemoteHost", String::new()), ("NewExternalPort", ext.to_string()), ("NewProtocol", "UDP".into())];
    let b = match soap(net, c, "GetSpecificPortMappingEntry", &args, timeout).await {
        Ok(b) => b,
        Err(SoapErr::Upnp(E_NO_SUCH_ENTRY)) => return Ok(None),
        Err(e) => return Err(e),
    };
    let client = xml_text(&b, "NewInternalClient").and_then(|s| s.parse::<Ipv4Addr>().ok());
    let port = xml_text(&b, "NewInternalPort").and_then(|s| s.parse::<u16>().ok());
    match (client, port) {
        (Some(ip), Some(p)) => Ok(Some(SocketAddrV4::new(ip, p))),
        _ => Err(SoapErr::Io("no NewInternalClient / NewInternalPort".into())),
    }
}

/// `DeletePortMapping`。
pub async fn delete(net: &dyn PmNet, c: &Control, ext: u16, timeout: Duration) -> Result<(), SoapErr> {
    let args = [("NewRemoteHost", String::new()), ("NewExternalPort", ext.to_string()), ("NewProtocol", "UDP".into())];
    soap(net, c, "DeletePortMapping", &args, timeout).await.map(|_| ())
}

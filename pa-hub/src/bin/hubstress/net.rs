//! `hubstress` 传输层与拨号环境：TCP/TLS 封装、WebSocket 握手、`Held` 原始连接、源地址轮询与重试辅助。

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, BufReader, ReadBuf};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls;
use tokio_util::sync::CancellationToken;

use crate::wire::{Live, OP_TEXT, Rv, Ws, WsRead, WsWrite, put, sleep_or};

pub(crate) enum Stream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for Stream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_write(cx, b),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, b),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_flush(cx),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

pub(crate) struct Env {
    /// 连哪里（host:port），也是 Host 头
    pub(crate) host: String,
    /// 路径前缀（不带结尾的 /）
    pub(crate) base: String,
    pub(crate) tls: Option<(TlsConnector, rustls::pki_types::ServerName<'static>)>,
    pub(crate) token: String,
    /// 管理口（host:port）与 Bearer 令牌（给 `stats` 场景用）
    pub(crate) admin_host: String,
    pub(crate) admin_base: String,
    pub(crate) admin_token: String,
    srcs: Vec<IpAddr>,
    src_n: AtomicUsize,
    /// 每条连接的 SO_SNDBUF（None = 系统默认）
    sndbuf: Option<u32>,
    dial_sem: Semaphore,
    fake_ip: AtomicU32,
    pub(crate) up: AtomicI64,
    dials: AtomicI64,
    fails: AtomicI64,
    rejects: AtomicI64,
    pub(crate) closes: AtomicI64,
    errs: Mutex<HashMap<String, usize>>,
}

impl Env {
    pub(crate) fn new(url: &str, token: String, insecure: bool, src: &str, conc: usize, sndbuf: u32) -> Result<Arc<Env>, String> {
        let (tls, rest) = if let Some(r) = url.strip_prefix("ws://") {
            (false, r)
        } else if let Some(r) = url.strip_prefix("wss://") {
            (true, r)
        } else {
            return Err(format!("--url 要以 ws:// 或 wss:// 开头：{url:?}"));
        };
        let (host, base) = rest.split_once('/').map_or((rest, ""), |(h, p)| (h, p));
        let hostname = match host.rsplit_once(':') {
            Some((h, port)) if !port.is_empty() && port.bytes().all(|c| c.is_ascii_digit()) => {
                h.trim_start_matches('[').trim_end_matches(']')
            }
            _ => return Err(format!("--url 要带端口：{url:?}")),
        };
        let tls = if tls {
            let name = rustls::pki_types::ServerName::try_from(hostname.to_string()).map_err(|e| format!("--url 的主机名：{e}"))?;
            Some((TlsConnector::from(Arc::new(tls_config(insecure)?)), name))
        } else {
            None
        };
        Ok(Arc::new(Env {
            host: host.to_string(),
            base: if base.is_empty() { String::new() } else { format!("/{}", base.trim_end_matches('/')) },
            tls,
            token,
            admin_host: "127.0.0.1:18792".into(),
            admin_base: String::new(),
            admin_token: String::new(),
            srcs: if src.is_empty() { Vec::new() } else { parse_srcs(src)? },
            src_n: AtomicUsize::new(0),
            sndbuf: (sndbuf > 0).then_some(sndbuf),
            dial_sem: Semaphore::new(conc.max(1)),
            fake_ip: AtomicU32::new(0),
            up: AtomicI64::new(0),
            dials: AtomicI64::new(0),
            fails: AtomicI64::new(0),
            rejects: AtomicI64::new(0),
            closes: AtomicI64::new(0),
            errs: Mutex::new(HashMap::new()),
        }))
    }

    pub(crate) fn set_admin(&mut self, url: &str, token: String) -> Result<(), String> {
        let rest = url.strip_prefix("http://").ok_or_else(|| format!("--admin-url 只支持本机回环 http://：{url:?}"))?;
        let (host, base) = rest.split_once('/').map_or((rest, ""), |(h, p)| (h, p));
        match host.rsplit_once(':') {
            Some((_, port)) if !port.is_empty() && port.bytes().all(|c| c.is_ascii_digit()) => {}
            _ => return Err(format!("--admin-url 要带端口：{url:?}")),
        }
        self.admin_host = host.to_string();
        self.admin_base = if base.is_empty() { String::new() } else { format!("/{}", base.trim_end_matches('/')) };
        self.admin_token = token;
        Ok(())
    }

    pub(crate) async fn admin_tcp(&self, rcvbuf: Option<u32>) -> io::Result<Stream> {
        let _permit = self.dial_sem.acquire().await.map_err(io::Error::other)?;
        self.dials.fetch_add(1, Ordering::Relaxed);
        let r = async {
            let addr = tokio::net::lookup_host(&self.admin_host)
                .await?
                .next()
                .ok_or_else(|| io::Error::other(format!("{} 解析不出地址", self.admin_host)))?;
            let sock = if addr.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
            if let Some(n) = rcvbuf {
                sock.set_recv_buffer_size(n)?;
            }
            if let Some(n) = self.sndbuf {
                sock.set_send_buffer_size(n)?;
            }
            let tcp = timeout(Duration::from_secs(10), sock.connect(addr)).await.map_err(|_| io::Error::other("connect timeout"))??;
            let _ = tcp.set_nodelay(true);
            Ok(Stream::Plain(tcp))
        }
        .await;
        if r.is_err() {
            self.fails.fetch_add(1, Ordering::Relaxed);
        }
        r
    }

    pub(crate) fn log(&self, msg: &str) {
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
        eprintln!("{:>6}.{:03} {msg}", t.as_secs() % 86400, t.subsec_millis());
    }

    /// 同样的错误只打前三次，免得几百条连接一起刷屏。
    pub(crate) fn note(&self, what: &str, e: &dyn std::fmt::Display) {
        let k = format!("{what}: {e}");
        let n = {
            let mut m = self.errs.lock().expect("errs mutex poisoned");
            let n = m.entry(k.clone()).or_insert(0);
            *n += 1;
            *n
        };
        if n <= 3 {
            self.log(&format!("{k}（第 {n} 次）"));
        }
    }

    pub(crate) fn counts(&self) -> String {
        let l = |a: &AtomicI64| a.load(Ordering::Relaxed);
        format!(
            "连接：活着 {}，拨号 {}（失败 {}、被拒 {}），断开 {}",
            l(&self.up),
            l(&self.dials),
            l(&self.fails),
            l(&self.rejects),
            l(&self.closes)
        )
    }

    /// Relay 的连接每条一个 Cf-Connecting-Ip（198.18.0.0/15，基准测试用的保留段）。
    pub(crate) fn fake_ip(&self) -> String {
        let n = self.fake_ip.fetch_add(1, Ordering::Relaxed) + 1;
        format!("198.{}.{}.{}", 18 + ((n >> 16) & 1), (n >> 8) & 255, n & 255)
    }

    /// 拨一条 TCP（wss 时再做 TLS 握手），按 --src 轮流选本机地址。`rcvbuf`：连接前设接收缓冲（慢读的客户端）。
    pub(crate) async fn tcp(&self, rcvbuf: Option<u32>) -> io::Result<Stream> {
        let _permit = self.dial_sem.acquire().await.map_err(io::Error::other)?;
        self.dials.fetch_add(1, Ordering::Relaxed);
        let r = self.tcp_inner(rcvbuf).await;
        if r.is_err() {
            self.fails.fetch_add(1, Ordering::Relaxed);
        }
        r
    }

    async fn tcp_inner(&self, rcvbuf: Option<u32>) -> io::Result<Stream> {
        let src = (!self.srcs.is_empty()).then(|| self.srcs[self.src_n.fetch_add(1, Ordering::Relaxed) % self.srcs.len()]);
        let addr = tokio::net::lookup_host(&self.host)
            .await?
            .find(|a| src.is_none_or(|s| s.is_ipv4() == a.is_ipv4()))
            .ok_or_else(|| io::Error::other(format!("{} 解析不出和 --src 同一族的地址", self.host)))?;
        let sock = if addr.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
        if let Some(n) = rcvbuf {
            sock.set_recv_buffer_size(n)?;
        }
        if let Some(n) = self.sndbuf {
            sock.set_send_buffer_size(n)?;
        }
        if let Some(s) = src {
            sock.bind(SocketAddr::new(s, 0))?;
        }
        let tcp = timeout(Duration::from_secs(10), sock.connect(addr)).await.map_err(|_| io::Error::other("connect timeout"))??;
        let _ = tcp.set_nodelay(true);
        let Some((c, name)) = &self.tls else { return Ok(Stream::Plain(tcp)) };
        let s = timeout(Duration::from_secs(15), c.connect(name.clone(), tcp)).await.map_err(|_| io::Error::other("tls timeout"))??;
        Ok(Stream::Tls(Box::new(s)))
    }

    /// WebSocket 握手的请求头。`q` 是除令牌以外的查询参数。
    fn upgrade_req(&self, path: &str, q: &[(&str, &str)], hdr: &[(&str, &str)]) -> String {
        let qs = {
            let mut qs = form_urlencoded::Serializer::new(String::new());
            for (k, v) in q {
                qs.append_pair(k, v);
            }
            qs.append_pair("k", &self.token).finish()
        };
        let key: [u8; 16] = rand::random();
        let mut req = format!(
            "GET {}{path}?{} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\n\
             Sec-WebSocket-Version: 13\r\nUser-Agent: hubstress\r\n",
            self.base,
            qs,
            self.host,
            base64::engine::general_purpose::STANDARD.encode(key)
        );
        for (k, v) in hdr {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        req
    }

    /// 连 `path`（如 "/relay"）、做 WebSocket 握手。`q` 是除令牌以外的查询参数。
    pub(crate) async fn dial(
        self: &Arc<Self>,
        path: &str,
        q: &[(&str, &str)],
        rcvbuf: Option<u32>,
        hdr: &[(&str, &str)],
    ) -> Result<Ws, DialErr> {
        let req = self.upgrade_req(path, q, hdr);
        let mut s = self.tcp(rcvbuf).await.map_err(DialErr::Io)?;
        let fail = |e: io::Error| {
            self.fails.fetch_add(1, Ordering::Relaxed);
            DialErr::Io(e)
        };
        timeout(Duration::from_secs(15), put(&mut s, req.as_bytes()))
            .await
            .map_err(|_| fail(io::Error::other("timeout")))
            .and_then(|r| r.map_err(fail))?;
        let (rd, wr) = tokio::io::split(s);
        let mut rd = BufReader::with_capacity(4096, rd);
        let code = timeout(Duration::from_secs(15), read_status(&mut rd))
            .await
            .map_err(|_| fail(io::Error::other("timeout")))
            .and_then(|r| r.map_err(fail))?;
        if code != 101 {
            self.rejects.fetch_add(1, Ordering::Relaxed);
            return Err(DialErr::Status(code));
        }
        self.up.fetch_add(1, Ordering::Relaxed);
        let live = Arc::new(Live(self.clone()));
        let wr = Arc::new(tokio::sync::Mutex::new(wr));
        Ok(Ws { rd: WsRead { rd, wr: wr.clone(), _live: live.clone() }, wr: WsWrite { wr, _live: live } })
    }

    /// 同 `dial`，但不拆读写两半、不套 BufReader（`orphan` 要拿着 TcpStream 看有没有收到 RST）：响应头一个字节一个字节地读，
    /// 不多读走后面的帧。
    pub(crate) async fn upgrade(
        self: &Arc<Self>,
        path: &str,
        q: &[(&str, &str)],
        rcvbuf: Option<u32>,
        hdr: &[(&str, &str)],
    ) -> Result<Held, DialErr> {
        let req = self.upgrade_req(path, q, hdr);
        let mut s = self.tcp(rcvbuf).await.map_err(DialErr::Io)?;
        let fail = |e: io::Error| {
            self.fails.fetch_add(1, Ordering::Relaxed);
            DialErr::Io(e)
        };
        timeout(Duration::from_secs(15), put(&mut s, req.as_bytes()))
            .await
            .map_err(|_| fail(io::Error::other("timeout")))
            .and_then(|r| r.map_err(fail))?;
        let code = timeout(Duration::from_secs(15), read_head(&mut s))
            .await
            .map_err(|_| fail(io::Error::other("timeout")))
            .and_then(|r| r.map_err(fail))?;
        if code != 101 {
            self.rejects.fetch_add(1, Ordering::Relaxed);
            return Err(DialErr::Status(code));
        }
        self.up.fetch_add(1, Ordering::Relaxed);
        Ok(Held { s, reset: false, _live: Live(self.clone()) })
    }

    pub(crate) async fn relay(self: &Arc<Self>, rv: &Rv, role: &str, rcvbuf: Option<u32>) -> Result<Ws, DialErr> {
        let ip = self.fake_ip();
        let (k, v) = if role == "i" { ("jh", rv.jh.as_str()) } else { ("j", rv.j.as_str()) };
        self.dial("/relay", &[("r", &rv.rid), ("role", role), (k, v)], rcvbuf, &[("Cf-Connecting-Ip", &ip)]).await
    }

    /// 连 /hub、发 hello、读到 welcome。返回连接和 welcome 的 last_cseq。
    pub(crate) async fn hub(self: &Arc<Self>, cid: &str, caps: bool, subs: Option<&str>, rcvbuf: Option<u32>) -> Result<(Ws, i64), String> {
        let mut c = self.dial("/hub", &[], rcvbuf, &[]).await.map_err(|e| e.to_string())?;
        // hb_ms 给大：读超时 = 3·hb + 15 秒，封顶 300 秒，挂着不用发心跳
        let mut h = serde_json::json!({"t": "hello", "cid": cid, "kind": "stress", "hb_ms": 100000});
        if caps {
            h["caps"] = serde_json::json!(["sig"]);
        }
        if let Some(conv) = subs {
            h["subs"] = serde_json::json!({ conv: 0 });
        }
        c.wr.send(OP_TEXT, h.to_string().as_bytes()).await.map_err(|e| e.to_string())?;
        let (op, b) =
            timeout(Duration::from_secs(15), c.rd.next()).await.map_err(|_| "等 welcome 超时".to_string())?.map_err(|e| e.to_string())?;
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap_or_default();
        if op != OP_TEXT || v["t"] != "welcome" {
            return Err(format!("等 welcome，收到 op={op} {:.80}", String::from_utf8_lossy(&b)));
        }
        Ok((c, v["last_cseq"].as_i64().unwrap_or(0)))
    }
}

/// 读 HTTP 响应头，返回状态码。
async fn read_status<R: AsyncBufReadExt + Unpin>(rd: &mut R) -> io::Result<u16> {
    let mut line = String::new();
    rd.read_line(&mut line).await?;
    let code = line.split_whitespace().nth(1).and_then(|c| c.parse().ok()).ok_or_else(|| io::Error::other(format!("响应行：{line:?}")))?;
    loop {
        line.clear();
        if rd.read_line(&mut line).await? == 0 {
            return Err(io::Error::other("响应头没收完"));
        }
        if line == "\r\n" || line == "\n" {
            return Ok(code);
        }
    }
}

/// 一个字节一个字节地读 HTTP 响应头（到空行为止，最多 16 KiB），返回状态码；后面的字节留在流里。
pub(crate) async fn read_head<R: AsyncRead + Unpin>(rd: &mut R) -> io::Result<u16> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= 16 << 10 {
            return Err(io::Error::other("响应头超过 16 KiB"));
        }
        head.push(rd.read_u8().await?);
    }
    let line = String::from_utf8_lossy(&head[..head.iter().position(|&c| c == b'\n').unwrap_or(head.len())]).into_owned();
    line.split_whitespace().nth(1).and_then(|c| c.parse().ok()).ok_or_else(|| io::Error::other(format!("响应行：{line:?}")))
}

/// `orphan` 留着的一条连接：整条流（不拆两半），记着收没收到过 RST。
pub(crate) struct Held {
    pub(crate) s: Stream,
    pub(crate) reset: bool,
    pub(crate) _live: Live,
}

impl Held {
    pub(crate) fn tcp(&self) -> &TcpStream {
        match &self.s {
            Stream::Plain(t) => t,
            Stream::Tls(t) => t.get_ref().0,
        }
    }

    /// 收到过 RST 没有：socket 上有了错误（`SO_ERROR`）就算断了，不是 ECONNRESET 的另外记一笔。
    pub(crate) fn reset(&mut self, env: &Env) -> bool {
        if !self.reset
            && let Ok(Some(e)) = self.tcp().take_error()
        {
            if e.kind() != io::ErrorKind::ConnectionReset {
                env.note("orphan：socket 上的错误不是 RST", &e);
            }
            self.reset = true;
        }
        self.reset
    }
}

#[derive(Debug)]
pub(crate) enum DialErr {
    Io(io::Error),
    /// 握手被拒（HTTP 状态码）
    Status(u16),
}

impl std::fmt::Display for DialErr {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            DialErr::Io(e) => write!(f, "{e}"),
            DialErr::Status(c) => write!(f, "握手被拒：HTTP {c}"),
        }
    }
}

fn tls_config(insecure: bool) -> Result<rustls::ClientConfig, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let b =
        rustls::ClientConfig::builder_with_provider(provider.clone()).with_safe_default_protocol_versions().map_err(|e| e.to_string())?;
    let mut c = if insecure {
        b.dangerous().with_custom_certificate_verifier(Arc::new(NoVerify(provider))).with_no_client_auth()
    } else {
        let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        b.with_root_certificates(roots).with_no_client_auth()
    };
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(c)
}

/// `--insecure`：证书一律接受（签名还是按算法验）。只给连 staging 的自签证书用。
#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// "127.0.0.2-127.0.0.9,::1" → 地址列表（区间只支持同一个 /24 里的 IPv4）。
pub(crate) fn parse_srcs(s: &str) -> Result<Vec<IpAddr>, String> {
    let mut out = Vec::new();
    for part in s.split(',').map(str::trim) {
        match part.split_once('-') {
            None => out.push(part.parse().map_err(|_| format!("--src：{part:?} 不是 IP"))?),
            Some((a, b)) => {
                let (lo, hi): (Ipv4Addr, Ipv4Addr) = match (a.parse(), b.parse()) {
                    (Ok(lo), Ok(hi)) => (lo, hi),
                    _ => return Err(format!("--src：区间 {part:?} 只支持 IPv4")),
                };
                let (l, h) = (lo.octets(), hi.octets());
                if l[..3] != h[..3] || l[3] > h[3] {
                    return Err(format!("--src：区间 {part:?} 要在同一个 /24 里、从小到大"));
                }
                out.extend((l[3]..=h[3]).map(|x| IpAddr::V4(Ipv4Addr::new(l[0], l[1], l[2], x))));
            }
        }
    }
    Ok(out)
}

/// 拨号失败之后歇一秒再来（或者 stop 了就不来了）。
pub(crate) async fn retry(env: &Env, what: &str, e: &(dyn std::fmt::Display + Sync), stop: &CancellationToken) -> bool {
    env.note(what, e);
    sleep_or(Duration::from_secs(1), stop).await
}

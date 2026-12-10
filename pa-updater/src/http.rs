//! 加固 HTTP/1.1 + TLS（`rustls` + `ring` + `webpki-roots`）客户端与流式 SHA-256 校验下载模块。
//!
//! 显式绑定 `ring` `CryptoProvider` + `webpki-roots`；强制 `https://`（测试仅放行字面 `127.0.0.1`/`[::1]` 明文 HTTP）；
//! 最多 5 次 3xx 重定向且禁 `https -> http` 降级与 `@` userinfo；强制建连/总超时与大小上限，支持定长与 `chunked` 流式下载校验。

use std::fs::{self, OpenOptions, Permissions};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::{UpdateError, io_err};

/// 发布清单（`manifest.json`）最大允许字节数（256 KiB）。
pub const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
/// 二进制产物最大允许字节数（128 MiB）。
pub const MAX_BINARY_BYTES: u64 = 128 * 1024 * 1024;
/// 默认单跳建连超时（TCP + TLS 握手）。
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// 默认单次请求总超时（含全部重定向与响应体传输）。
pub const DEFAULT_TOTAL_TIMEOUT: Duration = Duration::from_secs(120);
/// 默认最大 3xx 重定向跟随次数。
pub const MAX_REDIRECTS: usize = 5;

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 128;
const MAX_TRAILER_BYTES: usize = 4096;
const MAX_URL_BYTES: usize = 4096;
const STREAM_BUF_BYTES: usize = 16 * 1024;

/// 已校验通过的 HTTP/HTTPS URL 解析结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpUrl {
    pub is_tls: bool,
    pub connect_host: String,
    pub port: u16,
    pub host_header: String,
    pub path_and_query: String,
}

/// HTTP 客户端安全配置。
#[derive(Debug, Clone)]
pub struct HttpClientConfig {
    /// 仅用于集成测试：允许连接字面 `127.0.0.1` 或 `[::1]` 的明文 `http://` 服务。
    pub allow_insecure_loopback_http: bool,
    pub connect_timeout: Duration,
    pub total_timeout: Duration,
    pub max_redirects: usize,
    pub user_agent: String,
}

impl Default for HttpClientConfig {
    fn default() -> Self {
        Self {
            allow_insecure_loopback_http: false,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            total_timeout: DEFAULT_TOTAL_TIMEOUT,
            max_redirects: MAX_REDIRECTS,
            user_agent: format!("pa-updater/{}", env!("CARGO_PKG_VERSION")),
        }
    }
}

/// 已完成大小与 SHA-256 校验的临时下载文件句柄（未通过 `into_path` 转交时 drop 自动删除）。
#[derive(Debug)]
pub struct VerifiedDownload {
    path: PathBuf,
    size: u64,
    sha256: [u8; 32],
    keep: bool,
}

impl VerifiedDownload {
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn size(&self) -> u64 {
        self.size
    }
    pub fn sha256(&self) -> [u8; 32] {
        self.sha256
    }
    /// 解除 drop 自动清理并转交临时文件路径所有权。
    pub fn into_path(mut self) -> PathBuf {
        self.keep = true;
        std::mem::take(&mut self.path)
    }
}

impl Drop for VerifiedDownload {
    fn drop(&mut self) {
        if !self.keep && !self.path.as_os_str().is_empty() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// 严格解析并校验 HTTP/HTTPS URL：拒绝空白/控制字符、`#fragment` 与 userinfo（`@`），
/// 默认强制 `https://`，仅在 `allow_insecure_loopback_http == true` 且为字面 `127.0.0.1` / `[::1]` 时放行 `http://`。
pub fn parse_http_url(raw: &str, allow_insecure_loopback_http: bool) -> Result<ParsedHttpUrl, UpdateError> {
    check_url(
        !raw.is_empty() && raw.len() <= MAX_URL_BYTES && raw.bytes().all(|b| (0x21..=0x7e).contains(&b)),
        "URL 为空、过长或包含非法字符",
    )?;
    let (scheme, rest) = raw.split_once("://").ok_or_else(|| url_err("URL 缺少 scheme://"))?;
    let (is_tls, default_port) = match scheme.to_ascii_lowercase().as_str() {
        "https" => (true, 443u16),
        "http" => (false, 80u16),
        _ => return Err(UpdateError::InvalidUrl(format!("不支持的协议头：{scheme}"))),
    };
    let (authority, path_and_query) = match rest.find(['/', '?']) {
        Some(idx) if rest.as_bytes()[idx] == b'?' => (&rest[..idx], format!("/{}", &rest[idx..])),
        Some(idx) => (&rest[..idx], rest[idx..].to_owned()),
        None => (rest, "/".to_owned()),
    };
    check_url(!path_and_query.contains('#') && path_and_query.starts_with('/'), "URL 路径非法或包含 #fragment")?;
    check_url(!authority.contains('@'), "URL 禁止包含 userinfo（@）")?;
    let (host_lc, connect_host, port_opt, is_loopback) = parse_authority(authority)?;
    check_url(is_tls || allow_insecure_loopback_http, "明文 HTTP 已被禁止，仅允许 HTTPS")?;
    check_url(is_tls || is_loopback, "测试明文 HTTP 仅允许字面回环地址 127.0.0.1 或 [::1]")?;
    let port = port_opt.unwrap_or(default_port);
    let host_header = if let Some(p) = port_opt { format!("{host_lc}:{p}") } else { host_lc };
    Ok(ParsedHttpUrl { is_tls, connect_host, port, host_header, path_and_query })
}

/// 解析并校验 HTTP 3xx `Location` 目标，严格禁止 `https -> http` 降级与非法 URL。
pub fn resolve_redirect_url(current: &ParsedHttpUrl, location: &str, allow_loopback: bool) -> Result<ParsedHttpUrl, UpdateError> {
    let loc = trim_ows(location);
    check_url(!loc.is_empty() && loc.len() <= MAX_URL_BYTES && loc.bytes().all(|b| (0x21..=0x7e).contains(&b)), "Location 非法")?;
    let scheme = if current.is_tls { "https" } else { "http" };
    let head = loc.split(['?', '#']).next().unwrap_or(loc);
    let base = current.path_and_query.split('?').next().unwrap_or("/");
    let candidate = if loc.starts_with("//") {
        format!("{scheme}:{loc}")
    } else if loc.starts_with('/') {
        format!("{scheme}://{}{loc}", current.host_header)
    } else if loc.starts_with('?') {
        format!("{scheme}://{}{base}{loc}", current.host_header)
    } else if let Some((loc_scheme, _)) = head.split_once(':')
        && is_rfc3986_scheme(loc_scheme)
    {
        check_url(!(current.is_tls && loc_scheme.eq_ignore_ascii_case("http")), "拒绝从 HTTPS 重定向降级到明文 HTTP")?;
        loc.to_owned()
    } else {
        let dir = base.rfind('/').map_or("/", |idx| &base[..=idx]);
        format!("{scheme}://{}{dir}{loc}", current.host_header)
    };
    parse_http_url(&candidate, allow_loopback)
}

/// 加固 HTTP/1.1 + `rustls`（`ring` + `webpki-roots`）客户端。
#[derive(Clone)]
pub struct HttpClient {
    config: HttpClientConfig,
    tls: TlsConnector,
}

impl HttpClient {
    /// 构造客户端并显式绑定 `rustls::crypto::ring::default_provider()` 与 `webpki-roots`。
    pub fn new(config: HttpClientConfig) -> Result<Self, UpdateError> {
        if config.user_agent.is_empty() || !config.user_agent.bytes().all(|b| (0x21..=0x7e).contains(&b) || matches!(b, b' ' | b'\t')) {
            return Err(UpdateError::InvalidConfig("HTTP User-Agent 包含非法头字符".into()));
        }
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| UpdateError::Http(format!("初始化 rustls TLS 协议版本失败：{e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self { config, tls: TlsConnector::from(Arc::new(tls_cfg)) })
    }

    pub fn config(&self) -> &HttpClientConfig {
        &self.config
    }

    /// GET 小体积响应至内存（如发布清单与签名文件），严格执行 `max_bytes` 字节上限。
    pub async fn get_bytes(&self, url: &str, max_bytes: u64) -> Result<Vec<u8>, UpdateError> {
        let initial = parse_http_url(url, self.config.allow_insecure_loopback_http)?;
        let mut sink = BodySink::Memory(Vec::new());
        let limit = SizeLimit { hard_max: max_bytes, expected: None };
        tokio::time::timeout(self.config.total_timeout, self.fetch_with_redirects(initial, &mut sink, limit))
            .await
            .map_err(|_| http_err("HTTP 请求总超时"))??;
        let BodySink::Memory(buf) = sink else { return Err(http_err("内部下载状态异常")) };
        Ok(buf)
    }

    /// 流式下载产物至 `0700` 目录下的 `0600` 临时文件并边写边算 SHA-256，
    /// 严格核验精确字节数与恒定时间 SHA-256 摘要，任一步失败自动删除临时文件。
    pub async fn download_verified_temp_file(
        &self,
        url: &str,
        temp_dir: &Path,
        expected_size: u64,
        expected_sha256: &[u8; 32],
    ) -> Result<VerifiedDownload, UpdateError> {
        if expected_size == 0 || expected_size > MAX_BINARY_BYTES {
            return Err(UpdateError::InvalidManifest(format!("期望下载大小 {expected_size} 越界（允许 1..={MAX_BINARY_BYTES} 字节）")));
        }
        let initial = parse_http_url(url, self.config.allow_insecure_loopback_http)?;
        let safe_dir = pa_fs_sec::ensure_dir_0700(temp_dir)?;
        let mut rnd = [0u8; 12];
        getrandom::fill(&mut rnd).map_err(|e| UpdateError::Rng(e.to_string()))?;
        let tmp_path = safe_dir.join(format!(".pa-download.{}.{}", std::process::id(), hex::encode(rnd)));

        let std_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp_path)
            .map_err(|e| io_err(format!("创建下载临时文件 {}", tmp_path.display()), e))?;
        // 声明在 sink 之前：任何提前错误返回时先关闭文件句柄，再由 VerifiedDownload::drop 清理临时文件。
        let mut dl = VerifiedDownload { path: tmp_path, size: 0, sha256: [0u8; 32], keep: false };
        std_file
            .set_permissions(Permissions::from_mode(0o600))
            .map_err(|e| io_err(format!("收紧下载临时文件权限 {}", dl.path.display()), e))?;

        let mut sink = BodySink::TempFile { file: tokio::fs::File::from_std(std_file), hasher: Sha256::new() };
        let limit = SizeLimit { hard_max: MAX_BINARY_BYTES, expected: Some(expected_size) };
        let written = tokio::time::timeout(self.config.total_timeout, self.fetch_with_redirects(initial, &mut sink, limit))
            .await
            .map_err(|_| http_err("二进制下载总超时"))??;

        let BodySink::TempFile { file, hasher } = sink else { return Err(http_err("内部下载状态异常")) };
        file.sync_all().await.map_err(|e| io_err(format!("落盘同步下载文件 {}", dl.path.display()), e))?;
        drop(file);

        if written != expected_size {
            return Err(UpdateError::SizeMismatch { expected: expected_size, actual: written });
        }
        let actual_hash: [u8; 32] = hasher.finalize().into();
        if !bool::from(actual_hash.ct_eq(expected_sha256)) {
            return Err(UpdateError::ChecksumMismatch);
        }
        dl.size = written;
        dl.sha256 = actual_hash;
        Ok(dl)
    }

    async fn fetch_with_redirects(&self, mut current: ParsedHttpUrl, sink: &mut BodySink, limit: SizeLimit) -> Result<u64, UpdateError> {
        let mut redirects = 0usize;
        loop {
            let outcome = if current.is_tls {
                let (host, port, tls) = (current.connect_host.clone(), current.port, self.tls.clone());
                let stream = tokio::time::timeout(self.config.connect_timeout, async move {
                    let tcp = TcpStream::connect((host.as_str(), port))
                        .await
                        .map_err(|e| UpdateError::Http(format!("TCP 建连失败（{host}:{port}）：{e}")))?;
                    let _ = tcp.set_nodelay(true);
                    let sni = ServerName::try_from(host.clone()).map_err(|e| UpdateError::InvalidUrl(format!("非法 TLS SNI：{e}")))?;
                    tls.connect(sni, tcp).await.map_err(|e| UpdateError::Http(format!("TLS 握手失败（{host}:{port}）：{e}")))
                })
                .await
                .map_err(|_| UpdateError::Http(format!("HTTPS 建连超时（{}:{}）", current.connect_host, current.port)))??;
                self.execute_one_hop(stream, &current, sink, limit).await?
            } else {
                let ip: IpAddr = current.connect_host.parse().map_err(|_| url_err("明文 HTTP 主机必须是字面回环 IP"))?;
                check_url(ip.is_loopback(), "明文 HTTP 仅允许回环地址")?;
                let addr = SocketAddr::new(ip, current.port);
                let tcp = tokio::time::timeout(self.config.connect_timeout, TcpStream::connect(addr))
                    .await
                    .map_err(|_| UpdateError::Http(format!("回环 HTTP 建连超时（{addr}）")))?
                    .map_err(|e| UpdateError::Http(format!("回环 HTTP 建连失败（{addr}）：{e}")))?;
                let _ = tcp.set_nodelay(true);
                self.execute_one_hop(tcp, &current, sink, limit).await?
            };
            match outcome {
                HopOutcome::Done(written) => return Ok(written),
                HopOutcome::Redirect(loc) => {
                    check_http(redirects < self.config.max_redirects, "重定向次数超过上限")?;
                    redirects += 1;
                    current = resolve_redirect_url(&current, &loc, self.config.allow_insecure_loopback_http)?;
                    tracing::debug!(redirects, host = %current.connect_host, path = %current.path_and_query, "跟随自升级重定向");
                }
            }
        }
    }

    async fn execute_one_hop<I: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut io: I,
        target: &ParsedHttpUrl,
        sink: &mut BodySink,
        limit: SizeLimit,
    ) -> Result<HopOutcome, UpdateError> {
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
            target.path_and_query, target.host_header, self.config.user_agent
        );
        io.write_all(req.as_bytes()).await.map_err(|e| UpdateError::Http(format!("发送 HTTP 请求失败：{e}")))?;
        io.flush().await.map_err(|e| UpdateError::Http(format!("刷新 HTTP 请求失败：{e}")))?;

        let mut head_buf = Vec::with_capacity(4096);
        let header_end = loop {
            if let Some(pos) = head_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            check_http(head_buf.len() < MAX_HEADER_BYTES, "HTTP 响应头超过 16 KiB 上限")?;
            let mut tmp = [0u8; 4096];
            let cap = (MAX_HEADER_BYTES - head_buf.len()).min(tmp.len());
            let n = io.read(&mut tmp[..cap]).await.map_err(|e| UpdateError::Http(format!("读取 HTTP 响应头失败：{e}")))?;
            check_http(n > 0, "读取 HTTP 响应头时连接提前关闭")?;
            head_buf.extend_from_slice(&tmp[..n]);
        };

        let parsed = parse_response_head(&head_buf[..header_end])?;
        let res = match parsed.status {
            301 | 302 | 303 | 307 | 308 => {
                Ok(HopOutcome::Redirect(parsed.location.ok_or_else(|| UpdateError::Http(format!("HTTP {} 缺少 Location", parsed.status)))?))
            }
            200 => {
                let leftover = head_buf.split_off(header_end + 4);
                let written = if parsed.is_chunked {
                    read_chunked_body(&mut io, leftover, sink, limit).await?
                } else {
                    read_plain_body(&mut io, leftover, parsed.content_length, sink, limit).await?
                };
                Ok(HopOutcome::Done(written))
            }
            status => Err(UpdateError::Http(format!("非预期 HTTP 状态码：{status}"))),
        };
        let _ = io.shutdown().await;
        res
    }
}

enum HopOutcome {
    Done(u64),
    Redirect(String),
}

#[derive(Clone, Copy)]
struct SizeLimit {
    hard_max: u64,
    expected: Option<u64>,
}

impl SizeLimit {
    fn check(self, len: u64, require_exact: bool) -> Result<(), UpdateError> {
        if len > self.hard_max {
            return Err(UpdateError::ResponseTooLarge { limit: self.hard_max });
        }
        if let Some(expected) = self.expected
            && (len > expected || (require_exact && len != expected))
        {
            return Err(UpdateError::SizeMismatch { expected, actual: len });
        }
        Ok(())
    }
}

enum BodySink {
    Memory(Vec<u8>),
    TempFile { file: tokio::fs::File, hasher: Sha256 },
}

impl BodySink {
    async fn write_chunk(&mut self, data: &[u8]) -> Result<(), UpdateError> {
        match self {
            Self::Memory(buf) => {
                buf.extend_from_slice(data);
                Ok(())
            }
            Self::TempFile { file, hasher } => {
                hasher.update(data);
                file.write_all(data).await.map_err(|e| io_err("写入下载临时文件", e))
            }
        }
    }
}

struct ResponseHead {
    status: u16,
    is_chunked: bool,
    content_length: Option<u64>,
    location: Option<String>,
}

fn parse_response_head(head_bytes: &[u8]) -> Result<ResponseHead, UpdateError> {
    let head_str = std::str::from_utf8(head_bytes).map_err(|_| http_err("HTTP 响应头非 UTF-8"))?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().ok_or_else(|| http_err("缺少 HTTP 状态行"))?;
    let after_ver = status_line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.0 "))
        .ok_or_else(|| http_err("不支持的 HTTP 版本"))?;
    let ok_status = !status_line.contains(['\r', '\n'])
        && after_ver.len() >= 3
        && after_ver.as_bytes()[..3].iter().all(u8::is_ascii_digit)
        && after_ver.as_bytes().get(3).is_none_or(|&b| b == b' ');
    check_http(ok_status, "HTTP 状态行或状态码非法")?;
    let status: u16 = after_ver[..3].parse().map_err(|_| http_err("HTTP 状态码解析失败"))?;

    let (mut is_chunked, mut content_length, mut location) = (false, None, None);
    for line in lines {
        check_http(!line.contains(['\r', '\n']), "HTTP 响应头含裸换行")?;
        let (name, val) = line.split_once(':').ok_or_else(|| http_err("HTTP 响应头缺冒号"))?;
        check_http(is_http_token(name), "HTTP 响应头字段名非法")?;
        let v = trim_ows(val);
        if name.eq_ignore_ascii_case("transfer-encoding") {
            check_http(!is_chunked && v.eq_ignore_ascii_case("chunked"), "Transfer-Encoding 重复或非 chunked")?;
            is_chunked = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            check_http(content_length.is_none() && !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()), "Content-Length 重复或非法")?;
            content_length = Some(v.parse::<u64>().map_err(|_| http_err("Content-Length 溢出"))?);
        } else if name.eq_ignore_ascii_case("location") {
            check_http(location.is_none(), "重复的 Location 响应头")?;
            location = Some(v.to_owned());
        }
    }
    check_http(!(is_chunked && content_length.is_some()), "同时包含 Transfer-Encoding 与 Content-Length")?;
    Ok(ResponseHead { status, is_chunked, content_length, location })
}

async fn read_plain_body<I: AsyncRead + Unpin>(
    io: &mut I,
    mut leftover: Vec<u8>,
    content_length: Option<u64>,
    sink: &mut BodySink,
    limit: SizeLimit,
) -> Result<u64, UpdateError> {
    if let Some(cl) = content_length {
        limit.check(cl, true)?;
        check_http(leftover.len() as u64 <= cl, "响应体超出 Content-Length")?;
        stream_exact(io, &mut leftover, cl, sink).await?;
        return Ok(cl);
    }
    let mut written = leftover.len() as u64;
    limit.check(written, false)?;
    sink.write_chunk(&leftover).await?;
    let mut buf = [0u8; STREAM_BUF_BYTES];
    loop {
        let n = io.read(&mut buf).await.map_err(|e| UpdateError::Http(format!("读取响应体失败：{e}")))?;
        if n == 0 {
            break;
        }
        written = written.checked_add(n as u64).ok_or(UpdateError::ResponseTooLarge { limit: limit.hard_max })?;
        limit.check(written, false)?;
        sink.write_chunk(&buf[..n]).await?;
    }
    limit.check(written, true)?;
    Ok(written)
}

async fn read_chunked_body<I: AsyncRead + Unpin>(
    io: &mut I,
    mut buf: Vec<u8>,
    sink: &mut BodySink,
    limit: SizeLimit,
) -> Result<u64, UpdateError> {
    let mut written = 0u64;
    loop {
        let size_line = read_crlf_line(io, &mut buf, MAX_CHUNK_LINE_BYTES).await?;
        let (size_part, ext_part) = size_line.split_once(';').map_or((size_line.as_str(), None), |(s, e)| (s, Some(e)));
        let ext_ok = ext_part.is_none_or(|ext| ext.bytes().all(|b| (0x21..=0x7e).contains(&b) || matches!(b, b' ' | b'\t')));
        check_http(ext_ok, "分块扩展含非法字符")?;
        let size_hex = trim_ows(size_part);
        check_http(!size_hex.is_empty() && size_hex.len() <= 16 && size_hex.bytes().all(|b| b.is_ascii_hexdigit()), "分块长度非法")?;
        let chunk_len = u64::from_str_radix(size_hex, 16).map_err(|_| http_err("分块长度解析失败"))?;
        if chunk_len == 0 {
            let mut trailer_bytes = 0usize;
            loop {
                let line = read_crlf_line(io, &mut buf, MAX_TRAILER_BYTES.saturating_sub(trailer_bytes)).await?;
                if line.is_empty() {
                    break;
                }
                let (name, _) = line.split_once(':').ok_or_else(|| http_err("分块 trailer 缺冒号"))?;
                check_http(is_http_token(name), "分块 trailer 字段名非法")?;
                trailer_bytes = trailer_bytes.saturating_add(line.len() + 2);
            }
            break;
        }
        written = written.checked_add(chunk_len).ok_or(UpdateError::ResponseTooLarge { limit: limit.hard_max })?;
        limit.check(written, false)?;
        stream_exact(io, &mut buf, chunk_len, sink).await?;
        let _ = read_crlf_line(io, &mut buf, 0).await?;
    }
    limit.check(written, true)?;
    Ok(written)
}

async fn stream_exact<I: AsyncRead + Unpin>(io: &mut I, buf: &mut Vec<u8>, mut rem: u64, sink: &mut BodySink) -> Result<(), UpdateError> {
    if !buf.is_empty() {
        let take = (buf.len() as u64).min(rem) as usize;
        sink.write_chunk(&buf[..take]).await?;
        buf.drain(..take);
        rem -= take as u64;
    }
    let mut read_buf = [0u8; STREAM_BUF_BYTES];
    while rem > 0 {
        let cap = rem.min(read_buf.len() as u64) as usize;
        let n = io.read(&mut read_buf[..cap]).await.map_err(|e| UpdateError::Http(format!("读取响应体失败：{e}")))?;
        check_http(n > 0, "响应体提前结束")?;
        sink.write_chunk(&read_buf[..n]).await?;
        rem -= n as u64;
    }
    Ok(())
}

async fn read_crlf_line<I: AsyncRead + Unpin>(io: &mut I, buf: &mut Vec<u8>, max_line: usize) -> Result<String, UpdateError> {
    loop {
        if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
            check_http(pos <= max_line, "分块控制行超限")?;
            let line = std::str::from_utf8(&buf[..pos]).map_err(|_| http_err("分块控制行非 UTF-8"))?.to_owned();
            check_http(!line.contains(['\r', '\n']), "分块控制行含裸换行")?;
            buf.drain(..pos + 2);
            return Ok(line);
        }
        check_http(buf.len() <= max_line + 1, "分块控制行超限")?;
        let mut tmp = [0u8; 256];
        let n = io.read(&mut tmp).await.map_err(|e| UpdateError::Http(format!("读取分块控制行失败：{e}")))?;
        check_http(n > 0, "分块控制行提前结束")?;
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn parse_authority(authority: &str) -> Result<(String, String, Option<u16>, bool), UpdateError> {
    let bad = authority.is_empty() || authority.bytes().any(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\'));
    check_url(!bad, "URL authority 非法")?;
    if let Some(after_open) = authority.strip_prefix('[') {
        let (v6_raw, tail) = after_open.split_once(']').ok_or_else(|| url_err("IPv6 缺少闭合 ']'"))?;
        check_url(!v6_raw.contains('%'), "IPv6 禁止包含 zone")?;
        let v6: Ipv6Addr = v6_raw.parse().map_err(|_| url_err("非法 IPv6 地址"))?;
        let port = match tail.strip_prefix(':') {
            Some(p) => Some(parse_port(p)?),
            None if tail.is_empty() => None,
            None => return Err(url_err("IPv6 端口分隔符非法")),
        };
        return Ok((format!("[{v6}]"), v6.to_string(), port, v6_raw == "::1"));
    }
    check_url(!authority.contains(['[', ']']), "非 IPv6 主机名禁含方括号")?;
    let (host_raw, port) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(parse_port(p)?)),
        None => (authority, None),
    };
    let host_lc = host_raw.to_ascii_lowercase();
    check_url(is_valid_dns_or_ipv4(&host_lc), "URL 主机名非法")?;
    let is_loopback = host_lc == "127.0.0.1";
    Ok((host_lc.clone(), host_lc, port, is_loopback))
}

fn parse_port(s: &str) -> Result<u16, UpdateError> {
    check_url(!s.is_empty() && s.len() <= 5 && !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit()), "URL 端口非法")?;
    s.parse::<u16>().ok().filter(|&p| p >= 1).ok_or_else(|| url_err("URL 端口越界"))
}

fn is_valid_dns_or_ipv4(host: &str) -> bool {
    let ch = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    let ok = |l: &str| (1..=63).contains(&l.len()) && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(ch);
    host.parse::<Ipv4Addr>().is_ok()
        || ((1..=253).contains(&host.len())
            && !host.starts_with('.')
            && !host.ends_with('.')
            && host.split('.').all(ok)
            && !host.rsplit('.').next().is_some_and(|t| t.bytes().all(|b| b.is_ascii_digit())))
}

fn is_rfc3986_scheme(s: &str) -> bool {
    let mut b = s.bytes();
    b.next().is_some_and(|c| c.is_ascii_alphabetic()) && b.all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
}

fn trim_ows(s: &str) -> &str {
    s.trim_matches(|c| matches!(c, ' ' | '\t'))
}

fn is_http_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn url_err(msg: &str) -> UpdateError {
    UpdateError::InvalidUrl(msg.into())
}

fn http_err(msg: &str) -> UpdateError {
    UpdateError::Http(msg.into())
}

fn check_url(ok: bool, msg: &str) -> Result<(), UpdateError> {
    if ok { Ok(()) } else { Err(url_err(msg)) }
}

fn check_http(ok: bool, msg: &str) -> Result<(), UpdateError> {
    if ok { Ok(()) } else { Err(http_err(msg)) }
}

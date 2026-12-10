//! 直连入口（不经 Cloudflare）：支持两种 TLS 证书来源：
//! 1. **静态 PEM 证书 + 热重载**（`--tls-cert-file` + `--tls-key-file`）：
//!    经 `ResolvesServerCert` 提供当前证书；后台监听 `SIGHUP` 与文件 `mtime`/尺寸/inode 变化，
//!    重新读取、解析并校验公私钥匹配（`CertifiedKey::keys_match`）后原子切换；新文件损坏或半写时保留旧证书不中断服务。
//! 2. **Let's Encrypt ACME HTTP-01**（`--acme-host` + `--acme-cache` + `--acme-http`）：
//!    目录 0700、文件 0600 原子缓存；每日检查证书剩余有效期，快过期且重启能续时请求退出交由 systemd 重启。

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use axum::Router;
use axum::http::StatusCode;
use base64::Engine;
use futures_util::StreamExt;
use pa_fs_sec::{FsSecError, atomic_write_0600, ensure_dir_0700, read_regular_bytes_bounded, read_secret_bytes_0600};
use rustls_acme::{AccountCache, AcmeConfig, CertCache, UseChallenge};
use sha2::{Digest, Sha256};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer};
use tokio_rustls::rustls::server::{ClientHello, ResolvesServerCert};
use tokio_rustls::rustls::sign::CertifiedKey;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::events::{Events, now_ms};
use crate::fields;

pub const LETS_ENCRYPT: &str = rustls_acme::acme::LETS_ENCRYPT_PRODUCTION_DIRECTORY;

/// 静态证书热重载默认轮询间隔（配合 SIGHUP 即时重载）。
pub const STATIC_RELOAD_POLL: Duration = Duration::from_secs(30);
/// 静态 TLS 证书链 PEM 上限（256 KiB）与私钥 PEM 上限（64 KiB），拒绝超大文件或设备文件。
const STATIC_CERT_MAX: u64 = 256 << 10;
const STATIC_KEY_MAX: u64 = 64 << 10;
/// ACME 缓存文件上限（私钥 PEM + 证书链 PEM 或账号 JSON，共 320 KiB）。
const ACME_CACHE_MAX: u64 = STATIC_CERT_MAX + STATIC_KEY_MAX;

/// 第一次检查在启动后 10 分钟（给第一次签发留时间），之后每天一次。
const FIRST_CHECK: Duration = Duration::from_secs(600);
const CHECK_EVERY: Duration = Duration::from_secs(24 * 3600);
/// 进程至少跑了这么久才因为证书快过期而退出：重启后的第一次检查不会马上又退，最多 6 小时重启一次。
const MIN_UPTIME_FOR_RESTART: Duration = Duration::from_secs(6 * 3600);

/// 证书靠什么续期。
pub enum Renew {
    /// ACME 在跑（`--acme-http` 绑上了）
    Acme,
    /// 只用缓存里的证书；`probe` 是 `--acme-http` 的地址（空 = 设成了不开）
    CachedOnly { probe: String },
}

pub struct Direct {
    /// 直连入口的 TLS
    pub tls: TlsAcceptor,
    /// `--acme-http` 上跑的路由：只有 HTTP-01 验证。静态证书或只用缓存证书时没有
    pub challenge: Option<Router>,
}

/// 静态 PEM 证书的热重载解析器：锁中毒时按 fail-closed 返回 `None` 拒绝对端握手，绝不 `into_inner()`。
#[derive(Debug)]
struct StaticResolver {
    current: RwLock<Arc<CertifiedKey>>,
}

impl StaticResolver {
    fn new(ck: CertifiedKey) -> Arc<Self> {
        Arc::new(Self { current: RwLock::new(Arc::new(ck)) })
    }

    fn swap(&self, ck: CertifiedKey) {
        if let Ok(mut g) = self.current.write() {
            *g = Arc::new(ck);
        }
    }
}

impl ResolvesServerCert for StaticResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.current.read().ok().map(|g| g.clone())
    }
}

/// 文件指纹（mtime + 长度 + inode），用于判断磁盘证书/私钥文件是否被原子替换或覆盖。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct FileStamp {
    mtime: Option<SystemTime>,
    len: u64,
    #[cfg(unix)]
    ino: u64,
}

fn file_stamp(path: &Path) -> Option<FileStamp> {
    let m = std::fs::symlink_metadata(path).ok()?;
    #[cfg(unix)]
    let ino = {
        use std::os::unix::fs::MetadataExt;
        m.ino()
    };
    Some(FileStamp {
        mtime: m.modified().ok(),
        len: m.len(),
        #[cfg(unix)]
        ino,
    })
}

fn fs_sec_to_io(err: FsSecError) -> io::Error {
    match err {
        FsSecError::Io { source, .. } => source,
        FsSecError::PermissionsTooWide { .. } => io::Error::new(io::ErrorKind::PermissionDenied, err.to_string()),
        other => io::Error::new(io::ErrorKind::InvalidInput, other.to_string()),
    }
}

/// 从独立的证书链 PEM 文件和私钥 PEM 文件加载并校验 `CertifiedKey`，顺便返回首张证书的 `not_after`。
fn load_static_pair(cert_file: &Path, key_file: &Path) -> Result<(CertifiedKey, i64), String> {
    let cert_bytes =
        read_regular_bytes_bounded(cert_file, STATIC_CERT_MAX).map_err(|e| format!("读取静态证书 {} 失败：{e}", cert_file.display()))?;
    let key_bytes =
        read_secret_bytes_0600(key_file, STATIC_KEY_MAX).map_err(|e| format!("读取静态私钥 {} 失败：{e}", key_file.display()))?;
    parse_static_pair(&cert_bytes, &key_bytes)
}

fn parse_static_pair(cert_bytes: &[u8], key_bytes: &[u8]) -> Result<(CertifiedKey, i64), String> {
    let cert_pems = pem::parse_many(cert_bytes).map_err(|e| format!("解析证书 PEM 失败：{e}"))?;
    let chain: Vec<CertificateDer<'static>> =
        cert_pems.iter().filter(|p| p.tag() == "CERTIFICATE").map(|p| CertificateDer::from(p.contents().to_vec())).collect();
    if chain.is_empty() {
        return Err("证书文件里没有 CERTIFICATE 块".into());
    }
    let (_, leaf) = x509_parser::parse_x509_certificate(chain[0].as_ref()).map_err(|e| format!("解析 X.509 证书失败：{e}"))?;
    let not_after = leaf.validity().not_after.timestamp();

    let key_pems = pem::parse_many(key_bytes).map_err(|e| format!("解析私钥 PEM 失败：{e}"))?;
    let mut key_der: Option<PrivateKeyDer<'static>> = None;
    for p in key_pems {
        if key_der.is_none() {
            match p.tag() {
                "PRIVATE KEY" => {
                    key_der = Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(p.into_contents())));
                    continue;
                }
                "RSA PRIVATE KEY" => {
                    key_der = Some(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(p.into_contents())));
                    continue;
                }
                "EC PRIVATE KEY" => {
                    key_der = Some(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(p.into_contents())));
                    continue;
                }
                _ => {}
            }
        }
        let _leftover = Zeroizing::new(p.into_contents());
    }
    let key_der =
        key_der.ok_or_else(|| "私钥文件里没有受支持的 PEM 私钥块（PRIVATE KEY / EC PRIVATE KEY / RSA PRIVATE KEY）".to_string())?;

    let signing_key = tokio_rustls::rustls::crypto::ring::sign::any_supported_type(&key_der).map_err(|e| format!("私钥不受支持：{e}"))?;
    let ck = CertifiedKey::new(chain, signing_key);
    ck.keys_match().map_err(|e| format!("证书公钥与私钥不匹配：{e}"))?;
    Ok((ck, not_after))
}

/// 静态证书 + 热重载入口：启动时同步验证并加载，后台按 `SIGHUP` 与 `poll` 间隔检查 `mtime`/inode 原子热换。
pub fn setup_static(cert_file: PathBuf, key_file: PathBuf, ev: Events, stop: CancellationToken, poll: Duration) -> Result<Direct, String> {
    let (ck, not_after) = load_static_pair(&cert_file, &key_file)?;
    let resolver = StaticResolver::new(ck);
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls: {e}"))?
        .with_no_client_auth()
        .with_cert_resolver(resolver.clone());
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

    ev.log("tls_reload", fields! {"mode" => "static", "ok" => true, "init" => true, "not_after" => not_after});
    let init_stamp = (file_stamp(&cert_file), file_stamp(&key_file));
    tokio::spawn(watch_static_reload(cert_file, key_file, resolver, ev, stop, poll.max(Duration::from_millis(20)), init_stamp));
    Ok(Direct { tls: TlsAcceptor::from(Arc::new(cfg)), challenge: None })
}

async fn watch_static_reload(
    cert_file: PathBuf,
    key_file: PathBuf,
    resolver: Arc<StaticResolver>,
    ev: Events,
    stop: CancellationToken,
    poll: Duration,
    mut last_stamp: (Option<FileStamp>, Option<FileStamp>),
) {
    let mut tick = tokio::time::interval(poll);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick.tick().await; // 跳过启动即触发的首拍

    #[cfg(unix)]
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();

    loop {
        let forced = {
            #[cfg(unix)]
            {
                tokio::select! {
                    _ = stop.cancelled() => return,
                    _ = tick.tick() => false,
                    _ = async {
                        if let Some(s) = sighup.as_mut() {
                            s.recv().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => true,
                }
            }
            #[cfg(not(unix))]
            {
                tokio::select! {
                    _ = stop.cancelled() => return,
                    _ = tick.tick() => false,
                }
            }
        };

        let cur_stamp = (file_stamp(&cert_file), file_stamp(&key_file));
        if !forced && cur_stamp == last_stamp {
            continue;
        }
        let (cf, kf) = (cert_file.clone(), key_file.clone());
        let res = tokio::task::spawn_blocking(move || load_static_pair(&cf, &kf))
            .await
            .unwrap_or_else(|e| Err(format!("reload task failed: {e}")));
        match res {
            Ok((ck, not_after)) => {
                resolver.swap(ck);
                last_stamp = cur_stamp;
                ev.log("tls_reload", fields! {"mode" => "static", "ok" => true, "sighup" => forced, "not_after" => not_after});
            }
            Err(e) => {
                // 解析失败或证书/私钥暂时不匹配：保留旧证书继续服务，不更新 last_stamp 以便下次轮询重试
                eprintln!("pa-hub: tls hot-reload 失败（保留旧证书）：{e}");
                ev.log("tls_reload", fields! {"mode" => "static", "ok" => false, "sighup" => forced, "err" => e});
            }
        }
    }
}

/// `Renew::Acme`：起 ACME 后台任务（加载缓存的证书、按需签发和续期，事件记进日志），返回 TLS 配置和验证路由。
/// `Renew::CachedOnly`（没有 :80）：只用缓存里的证书。两种都起证书到期检查；快过期、重启又能续上时取消 `restart`。
pub fn setup(host: &str, cache: &str, directory: &str, ev: Events, renew: Renew, restart: CancellationToken) -> Result<Direct, String> {
    let cache = Cache { dir: PathBuf::from(cache) };
    let cert_file = cache.cert_path(&[host.to_string()], directory);
    if let Renew::CachedOnly { .. } = renew {
        let cfg = static_config(&cert_file)?;
        tokio::spawn(watch_expiry(host.to_string(), cert_file, ev, renew, restart));
        return Ok(Direct { tls: TlsAcceptor::from(Arc::new(cfg)), challenge: None });
    }
    let mut state = AcmeConfig::new([host]).cache(cache).directory(directory).challenge_type(UseChallenge::Http01).state();
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls: {e}"))?
        .with_no_client_auth()
        .with_cert_resolver(state.resolver());
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let challenge = Router::new()
        .route_service("/.well-known/acme-challenge/{token}", state.http01_challenge_tower_service())
        .fallback(|| async { (StatusCode::NOT_FOUND, "404 page not found\n") });
    let h = host.to_string();
    let ev2 = ev.clone();
    tokio::spawn(async move {
        while let Some(r) = state.next().await {
            match r {
                Ok(ok) => ev2.log("acme", fields! {"host" => h, "ok" => format!("{ok:?}")}),
                Err(e) => {
                    eprintln!("pa-hub: acme: {e}");
                    ev2.log("acme", fields! {"host" => h, "err" => e.to_string()});
                }
            }
        }
    });
    tokio::spawn(watch_expiry(host.to_string(), cert_file, ev, renew, restart));
    Ok(Direct { tls: TlsAcceptor::from(Arc::new(cfg)), challenge: Some(challenge) })
}

/// 只用缓存里的证书（私钥 PEM 在前、证书链在后，rustls-acme 的格式）。
fn static_config(file: &Path) -> Result<ServerConfig, String> {
    let b = read_secret_bytes_0600(file, ACME_CACHE_MAX).map_err(|e| format!("没有 ACME 口、读不到缓存的证书 {}：{e}", file.display()))?;
    let (ck, _) = parse_static_pair(&b, &b)?;
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls: {e}"))?
        .with_no_client_auth()
        .with_cert_resolver(StaticResolver::new(ck));
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

/// 每天看一次缓存里的证书还剩多少。
async fn watch_expiry(host: String, file: PathBuf, ev: Events, renew: Renew, restart: CancellationToken) {
    let started = std::time::Instant::now();
    tokio::time::sleep(FIRST_CHECK).await;
    loop {
        let r = tokio::task::spawn_blocking({
            let f = file.clone();
            move || cert_validity(&f)
        })
        .await
        .unwrap_or_else(|e| Err(e.to_string()));
        let now = now_ms() / 1000;
        match r {
            Ok((not_before, not_after)) => {
                let v = verdict(not_before, not_after, now);
                let days = (not_after - now).div_euclid(86400);
                ev.log("acme_cert", fields! {"host" => host, "not_after" => not_after, "days_left" => days, "warn" => v != Verdict::Ok});
                if v != Verdict::Ok {
                    eprintln!("pa-hub: acme: {host} 的证书还剩 {days} 天，续期可能卡住了，检查 acme 事件");
                }
                if v == Verdict::Restart && started.elapsed() >= MIN_UPTIME_FOR_RESTART {
                    if restart_helps(&renew).await {
                        eprintln!("pa-hub: acme: 证书快过期又续不上，退出让 systemd 重启");
                        ev.log("acme_cert", fields! {"host" => host, "restart" => true});
                        restart.cancel();
                        return;
                    }
                    eprintln!("pa-hub: acme: 只用缓存里的证书、ACME 口还是开不了，重启也续不了，不重启；腾出 :80 后手动重启");
                    ev.log("acme_cert", fields! {"host" => host, "restart" => false, "why" => "no acme port"});
                }
            }
            Err(e) => {
                eprintln!("pa-hub: acme: {host} 还没有可用的证书：{e}");
                ev.log("acme_cert", fields! {"host" => host, "err" => e, "warn" => true});
            }
        }
        tokio::time::sleep(CHECK_EVERY).await;
    }
}

/// 重启能不能续上证书：ACME 在跑就能（重新建一份 ACME 状态）；只用缓存证书时，要 ACME 口现在绑得上才行
/// （试着绑一下马上放开），不然重启之后还是只有缓存证书，白断一遍所有连接。
async fn restart_helps(renew: &Renew) -> bool {
    match renew {
        Renew::Acme => true,
        Renew::CachedOnly { probe } => !probe.is_empty() && tokio::net::TcpListener::bind(probe.as_str()).await.is_ok(),
    }
}

#[derive(Debug, PartialEq)]
enum Verdict {
    Ok,
    /// 剩余不到有效期的 1/4：rustls-acme 在剩 1/3 时续期，过了这么久还没换说明续期出了问题
    Warn,
    /// 剩余不到 1/8：重启试试
    Restart,
}

fn verdict(not_before: i64, not_after: i64, now: i64) -> Verdict {
    let total = (not_after - not_before).max(1);
    let left = not_after - now;
    if left * 8 < total {
        Verdict::Restart
    } else if left * 4 < total {
        Verdict::Warn
    } else {
        Verdict::Ok
    }
}

/// 缓存文件（私钥 PEM 在前、证书链在后）里第一张证书的有效期（Unix 秒：起、止）。
fn cert_validity(file: &Path) -> Result<(i64, i64), String> {
    let b = read_secret_bytes_0600(file, ACME_CACHE_MAX).map_err(|e| e.to_string())?;
    let pems = pem::parse_many(&b).map_err(|e| e.to_string())?;
    let mut validity = None;
    for p in pems {
        if validity.is_none() && p.tag() == "CERTIFICATE" {
            let (_, c) = x509_parser::parse_x509_certificate(p.contents()).map_err(|e| e.to_string())?;
            validity = Some((c.validity().not_before.timestamp(), c.validity().not_after.timestamp()));
        } else {
            let _secret = Zeroizing::new(p.into_contents());
        }
    }
    validity.ok_or_else(|| "no certificate in cache file".to_string())
}

/// rustls-acme 的证书 / 账号缓存。文件名规则照 `DirCache`（换回它也认得），写法更稳：
/// 目录 0700、文件 0600，先写同目录的临时文件、fsync，再 rename（写到一半崩掉不会留下半个证书）。
pub struct Cache {
    dir: PathBuf,
}

impl Cache {
    fn name(prefix: &str, items: &[String], directory_url: &str) -> String {
        let mut h = Sha256::new();
        for x in items {
            h.update(x.as_bytes());
            h.update([0u8]);
        }
        h.update(directory_url.as_bytes());
        format!("{prefix}{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(h.finalize()))
    }

    fn cert_path(&self, domains: &[String], directory_url: &str) -> PathBuf {
        self.dir.join(Self::name("cached_cert_", domains, directory_url))
    }

    fn account_path(&self, contact: &[String], directory_url: &str) -> PathBuf {
        self.dir.join(Self::name("cached_account_", contact, directory_url))
    }

    async fn read(path: PathBuf) -> io::Result<Option<Vec<u8>>> {
        let r = tokio::task::spawn_blocking(move || match read_secret_bytes_0600(&path, ACME_CACHE_MAX) {
            Ok(mut b) => Ok(Some(std::mem::take(&mut *b))),
            Err(e) if e.is_not_found() => Ok(None),
            Err(e) => Err(fs_sec_to_io(e)),
        });
        r.await.map_err(io::Error::other)?
    }

    async fn write(path: PathBuf, data: Vec<u8>) -> io::Result<()> {
        let data = Zeroizing::new(data);
        tokio::task::spawn_blocking(move || write_private(&path, &data)).await.map_err(io::Error::other)?
    }
}

/// 原子地写一个只有自己能读的文件。目录已经存在时也收紧到 0700；使用 `pa-fs-sec` 的 CSPRNG 临时文件、
/// `O_NOFOLLOW`、`create_new`、`0600`、`fsync`、`rename` 与容忍 `ENOTSUP` 的父目录 `fsync`。
fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).ok_or_else(|| io::Error::other("no parent dir"))?;
    ensure_dir_0700(dir).map_err(fs_sec_to_io)?;
    atomic_write_0600(path, data).map_err(fs_sec_to_io)
}

#[async_trait]
impl CertCache for Cache {
    type EC = io::Error;
    async fn load_cert(&self, domains: &[String], directory_url: &str) -> Result<Option<Vec<u8>>, io::Error> {
        Self::read(self.cert_path(domains, directory_url)).await
    }
    async fn store_cert(&self, domains: &[String], directory_url: &str, cert: &[u8]) -> Result<(), io::Error> {
        Self::write(self.cert_path(domains, directory_url), cert.to_vec()).await
    }
}

#[async_trait]
impl AccountCache for Cache {
    type EA = io::Error;
    async fn load_account(&self, contact: &[String], directory_url: &str) -> Result<Option<Vec<u8>>, io::Error> {
        Self::read(self.account_path(contact, directory_url)).await
    }
    async fn store_account(&self, contact: &[String], directory_url: &str, account: &[u8]) -> Result<(), io::Error> {
        Self::write(self.account_path(contact, directory_url), account.to_vec()).await
    }
}

#[cfg(test)]
mod tests;

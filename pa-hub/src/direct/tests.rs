use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::testutil::TempDir;

/// 和 rustls-acme 自己的 DirCache 写出来的文件名对拍（换回它也认得同一份缓存）。
#[tokio::test]
async fn cache_names_match_dircache() {
    let d = std::env::temp_dir().join(format!("pa-hub-dc-{}", crate::ws::rand_hex(6)));
    let dc = rustls_acme::caches::DirCache::new(d.clone());
    let doms = ["a.example".to_string(), "b.example".to_string()];
    let contact = ["mailto:x@example".to_string()];
    dc.store_cert(&doms, "https://dir/x", b"c").await.unwrap();
    dc.store_account(&contact, "https://dir/x", b"a").await.unwrap();
    let mut names: Vec<String> = std::fs::read_dir(&d).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    names.sort();
    let ours = Cache { dir: d.clone() };
    let mut want = vec![
        ours.account_path(&contact, "https://dir/x").file_name().unwrap().to_str().unwrap().to_string(),
        ours.cert_path(&doms, "https://dir/x").file_name().unwrap().to_str().unwrap().to_string(),
    ];
    want.sort();
    assert_eq!(names, want);
    std::fs::remove_dir_all(&d).unwrap();
}

/// 只用缓存证书时：ACME 口设成空、或者还被占着，快过期也不重启；占着的进程走了才重启。ACME 在跑的照常重启。
#[tokio::test]
async fn restart_only_if_it_can_renew() {
    assert!(restart_helps(&Renew::Acme).await);
    assert!(!restart_helps(&Renew::CachedOnly { probe: String::new() }).await);
    let busy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = busy.local_addr().unwrap().to_string();
    assert!(!restart_helps(&Renew::CachedOnly { probe: addr.clone() }).await, "ACME 口被占着：重启也续不了");
    drop(busy);
    assert!(restart_helps(&Renew::CachedOnly { probe: addr }).await, "ACME 口腾出来了：重启能续");
}

#[test]
fn expiry_verdict() {
    let day = 86400;
    assert_eq!(verdict(0, 90 * day, 60 * day), Verdict::Ok);
    assert_eq!(verdict(0, 90 * day, 68 * day), Verdict::Warn);
    assert_eq!(verdict(0, 90 * day, 79 * day), Verdict::Restart);
    assert_eq!(verdict(0, 90 * day, 91 * day), Verdict::Restart);
    assert_eq!(verdict(0, 6 * day, 4 * day), Verdict::Ok);
    assert_eq!(verdict(0, 6 * day, 5 * day), Verdict::Warn);
}

#[tokio::test]
async fn cache_writes_private_atomically() {
    let d = std::env::temp_dir().join(format!("pa-hub-cache-{}", crate::ws::rand_hex(6)));
    let c = Cache { dir: d.join("acme") };
    let doms = ["h.example".to_string()];
    assert!(c.load_cert(&doms, "u").await.unwrap().is_none());
    c.store_cert(&doms, "u", b"one").await.unwrap();
    c.store_cert(&doms, "u", b"two").await.unwrap();
    assert_eq!(c.load_cert(&doms, "u").await.unwrap().as_deref(), Some(&b"two"[..]));
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&d.join("acme")), 0o700);
    std::fs::set_permissions(d.join("acme"), std::fs::Permissions::from_mode(0o755)).unwrap();
    c.store_cert(&doms, "u", b"three").await.unwrap();
    assert_eq!(mode(&d.join("acme")), 0o700);
    assert_eq!(mode(&c.cert_path(&doms, "u")), 0o600);
    let names: Vec<_> = std::fs::read_dir(d.join("acme")).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(names.len(), 1, "{names:?}");
    c.store_account(&["mailto:x".into()], "u", b"k").await.unwrap();
    assert_eq!(c.load_account(&["mailto:x".into()], "u").await.unwrap().as_deref(), Some(&b"k"[..]));
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn not_after_from_cache_file() {
    let d = TempDir::new("pa-hub-cert");
    let f = d.path().join("c");
    let mut p = rcgen::CertificateParams::new(vec!["h.example".to_string()]).unwrap();
    p.not_after = rcgen::date_time_ymd(2031, 1, 2);
    let k = rcgen::KeyPair::generate().unwrap();
    let cert = p.self_signed(&k).unwrap();
    std::fs::write(&f, format!("{}{}", k.serialize_pem(), cert.pem())).unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(cert_validity(&f).unwrap().1, 1925078400);
    assert!(static_config(&f).is_ok());
    std::fs::write(&f, k.serialize_pem()).unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(cert_validity(&f).is_err());
    assert!(static_config(&f).is_err());
}

fn gen_self_signed(san: &str, cn: &str) -> (String, String, Vec<u8>) {
    let mut params = rcgen::CertificateParams::new(vec![san.to_string()]).unwrap();
    params.distinguished_name.push(rcgen::DnType::CommonName, cn);
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    (cert.pem(), key.serialize_pem(), cert.der().to_vec())
}

/// 静态证书公私钥不匹配时启动直接报错（fail-closed）；正确配对可启动并在磁盘原子换证后热重载，不中断已有/后续连接。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn static_tls_startup_and_disk_hot_reload() {
    let dir = TempDir::new("pa-hub-static-tls");
    let cert_path = dir.path().join("server.crt");
    let key_path = dir.path().join("server.key");
    let ev = Events::open(&dir.file("ev.jsonl")).unwrap();
    let stop = CancellationToken::new();

    let (cert1_pem, key1_pem, cert1_der) = gen_self_signed("localhost", "cert-v1");
    let (cert2_pem, key2_pem, cert2_der) = gen_self_signed("localhost", "cert-v2");
    assert_ne!(cert1_der, cert2_der);

    // 1. 证书与私钥不匹配：拒绝启动（私钥权限设为 0600）
    std::fs::write(&cert_path, &cert1_pem).unwrap();
    std::fs::write(&key_path, &key2_pem).unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(setup_static(cert_path.clone(), key_path.clone(), ev.clone(), stop.clone(), Duration::from_millis(50)).is_err());

    // 2. 正常配对启动，握手拿到 cert-v1
    std::fs::write(&key_path, &key1_pem).unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let direct = setup_static(cert_path.clone(), key_path.clone(), ev.clone(), stop.clone(), Duration::from_millis(50)).unwrap();
    assert!(direct.challenge.is_none());

    let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let tls = direct.tls.clone();
    let srv_stop = stop.clone();
    let srv = tokio::spawn(async move {
        loop {
            let (tcp, _) = tokio::select! {
                _ = srv_stop.cancelled() => return,
                r = ln.accept() => match r { Ok(x) => x, Err(_) => return },
            };
            let tls = tls.clone();
            tokio::spawn(async move {
                if let Ok(mut s) = tls.accept(tcp).await {
                    let _ = s.write_all(b"ok").await;
                    let _ = s.shutdown().await;
                }
            });
        }
    });

    let peer_cert = || async {
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut s = crate::testutil::tls_connect(tcp).await;
        let der = s.get_ref().1.peer_certificates().unwrap()[0].as_ref().to_vec();
        let mut b = [0u8; 8];
        let n = s.read(&mut b).await.unwrap();
        assert_eq!(&b[..n], b"ok");
        der
    };

    assert_eq!(peer_cert().await, cert1_der, "初始握手应拿到 cert-v1");

    // 3. 模拟半写损坏（只换 cert 不换 key）：热重载失败但保留 cert-v1 继续服务
    let tmp_c = dir.path().join("server.crt.tmp");
    std::fs::write(&tmp_c, &cert2_pem).unwrap();
    std::fs::rename(&tmp_c, &cert_path).unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(peer_cert().await, cert1_der, "公私钥暂不匹配时必须保留旧证书");

    // 4. 补换匹配的 key2（0600 原子替换）：磁盘换证自动热重载生效，后续握手拿到 cert-v2
    let tmp_k = dir.path().join("server.key.tmp");
    std::fs::write(&tmp_k, &key2_pem).unwrap();
    std::fs::set_permissions(&tmp_k, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::rename(&tmp_k, &key_path).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        if peer_cert().await == cert2_der {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "磁盘换证 3 秒内未热重载到 cert-v2");
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    stop.cancel();
    let _ = srv.await;
}

/// 静态 TLS 文件读取安全护栏回归：拒绝符号链接、私钥权限过宽（0644/0640）与超限大文件，放行 0600/0400 普通文件。
#[test]
fn static_tls_rejects_symlink_wide_mode_and_oversize() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new("pa-hub-static-tls-guard");
    let cert_path = dir.path().join("server.crt");
    let key_path = dir.path().join("server.key");
    let (cert_pem, key_pem, _) = gen_self_signed("localhost", "guard");
    std::fs::write(&cert_path, &cert_pem).unwrap();
    std::fs::write(&key_path, &key_pem).unwrap();

    // 1. 私钥权限 0644 / 0640 必须拒绝
    for mode in [0o644, 0o640, 0o604] {
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(mode)).unwrap();
        assert!(load_static_pair(&cert_path, &key_path).is_err(), "权限 {mode:04o} 必须拒绝");
    }
    // 0600 / 0400 放行
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(load_static_pair(&cert_path, &key_path).is_ok());
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o400)).unwrap();
    assert!(load_static_pair(&cert_path, &key_path).is_ok());
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    // 2. 符号链接证书或私钥必须拒绝（O_NOFOLLOW）
    let cert_link = dir.path().join("cert.link");
    let key_link = dir.path().join("key.link");
    symlink(&cert_path, &cert_link).unwrap();
    symlink(&key_path, &key_link).unwrap();
    assert!(load_static_pair(&cert_link, &key_path).is_err(), "符号链接证书必须拒绝");
    assert!(load_static_pair(&cert_path, &key_link).is_err(), "符号链接私钥必须拒绝");

    // 3. 超限证书（> 256 KiB）与超限私钥（> 64 KiB）必须拒绝
    let big_cert = dir.path().join("big.crt");
    std::fs::write(&big_cert, vec![b'A'; (STATIC_CERT_MAX as usize) + 1]).unwrap();
    assert!(load_static_pair(&big_cert, &key_path).is_err(), "超过 256 KiB 的证书必须拒绝");

    let big_key = dir.path().join("big.key");
    std::fs::write(&big_key, vec![b'B'; (STATIC_KEY_MAX as usize) + 1]).unwrap();
    std::fs::set_permissions(&big_key, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(load_static_pair(&cert_path, &big_key).is_err(), "超过 64 KiB 的私钥必须拒绝");
}

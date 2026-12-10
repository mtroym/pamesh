//! `pa-hub` ↔ `pa-link` STUN 互操作交叉测试（黑盒经 `pa_hub::embed::Options` 启停，不依赖内部模块）。
#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use pa_hub::embed::{Options, TurnOptions};
use pa_link::stun as client;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TOKEN: &str = "interop-stun-token-0123456789";

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!("{prefix}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fast_opts(dir: &TempDir) -> Options {
    let mut o = Options::new(TOKEN, dir.path("hub.db"), dir.path("ev.jsonl"));
    o.shutdown_close = Duration::from_millis(200);
    o.conn_exit = Duration::from_millis(200);
    o.shutdown_linger = Duration::from_millis(200);
    o
}

/// 用 `pa-link` 的 STUN 客户端（`Query`，严格核对来源地址和事务 ID）向 `server` 发 Binding 请求。
async fn ask_via_pa_link(server: SocketAddr, bind: SocketAddr) -> (SocketAddr, Result<SocketAddr, String>, Vec<client::Ignored>) {
    let c = tokio::net::UdpSocket::bind(bind).await.unwrap();
    let me = c.local_addr().unwrap();
    let cfg = client::QueryConfig { timeout: Duration::from_millis(300), retries: 4 };
    let mut q = client::Query::new(server, rand::random(), cfg);
    let mut out = q.start(tokio::time::Instant::now());
    let mut ignored = Vec::new();
    let mut buf = [0u8; 1500];
    loop {
        match out.take() {
            Some(client::Output::Send { to, data, .. }) => {
                c.send_to(&data, to).await.unwrap();
            }
            Some(client::Output::TimedOut) => return (me, Err("timed out".into()), ignored),
            None => {}
        }
        let Some(dl) = q.deadline() else {
            return (me, Err("not waiting".into()), ignored);
        };
        match tokio::time::timeout_at(dl, c.recv_from(&mut buf)).await {
            Ok(Ok((n, from))) => match q.on_packet(from, &buf[..n]) {
                Ok(a) => return (me, Ok(a), ignored),
                Err(client::Ignored::ErrorResponse(code)) => return (me, Err(format!("error response {code}")), ignored),
                Err(e) => ignored.push(e),
            },
            Ok(Err(e)) => return (me, Err(e.to_string()), ignored),
            Err(_) => out = q.on_timeout(tokio::time::Instant::now()),
        }
    }
}

/// 交叉核对：`pa-link` 的 `crc32` 与 `pa-proto` 一致；`pa-proto` 编码的 Binding 成功回应 `pa-link` 原样解开。
#[test]
fn pa_proto_and_pa_link_stun_cross_check() {
    let all_bytes: Vec<u8> = (0..=255).collect();
    assert_eq!(pa_proto::stun::crc32(&all_bytes), client::crc32(&all_bytes));

    let txid: [u8; 12] = rand::random();
    assert_eq!(pa_proto::stun::encode_binding_request(&txid), client::binding_request(&txid));

    let mut out = [0u8; pa_proto::stun::MAX_RESP];
    for addr_s in ["203.0.113.9:3478", "[2001:db8::1234]:65535"] {
        let addr: SocketAddr = addr_s.parse().unwrap();
        let n = pa_proto::stun::encode_binding_success(&txid, addr, &mut out);
        assert!(client::looks_like_stun(&out[..n]));
        assert_eq!(client::parse_response(&out[..n]).unwrap(), (txid, client::Response::Success(addr)));
    }
}

/// 交叉核对：`pa-link` 的 STUN 客户端问进程内 `pa-hub::embed` 起的 STUN 应答，IPv4 和 IPv6 回环都能拿到自己的地址。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pa_link_query_gets_own_address_from_hub_stun() {
    let dir = TempDir::new("pa-interop-stun");
    let mut o = fast_opts(&dir);
    let has_v6 = std::net::UdpSocket::bind("[::1]:0").is_ok();
    o.stun_listen = if has_v6 { "127.0.0.1:0,[::1]:0".into() } else { "127.0.0.1:0".into() };
    let hub = pa_hub::embed::start(o).await.unwrap();
    let v4 = hub.stun_addrs().iter().copied().find(|a| a.is_ipv4()).expect("IPv4 STUN 没开");
    let (me, got, ignored) = ask_via_pa_link(v4, "127.0.0.1:0".parse().unwrap()).await;
    assert_eq!(got, Ok(me), "IPv4：{ignored:?}");
    assert!(ignored.is_empty(), "IPv4：{ignored:?}");

    if let Some(v6) = hub.stun_addrs().iter().copied().find(|a| a.is_ipv6()) {
        let (me, got, ignored) = ask_via_pa_link(v6, "[::1]:0".parse().unwrap()).await;
        assert_eq!(got, Ok(me), "IPv6：{ignored:?}");
        assert!(ignored.is_empty(), "IPv6：{ignored:?}");
    }
    hub.stop().await.unwrap();
}

/// Linux `IP_PKTINFO` 交叉核对：监听 `0.0.0.0:0` 时，问 `127.0.0.1`/`127.0.0.2`/`127.1.2.3`，
/// 回包来源地址与请求目的地址一致，`pa-link::stun::Query` 不触发 `WrongSource`。
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wildcard_stun_replies_from_address_asked() {
    let dir = TempDir::new("pa-interop-stun-pktinfo");
    let mut o = fast_opts(&dir);
    o.stun_listen = "0.0.0.0:0".into();
    let hub = pa_hub::embed::start(o).await.unwrap();
    let port = hub.stun_addrs()[0].port();
    for ip in ["127.0.0.1", "127.0.0.2", "127.1.2.3"] {
        let server = SocketAddr::new(ip.parse().unwrap(), port);
        let (me, got, ignored) = ask_via_pa_link(server, "127.0.0.1:0".parse().unwrap()).await;
        assert_eq!(got, Ok(me), "问 {server}：{ignored:?}");
        assert!(ignored.is_empty(), "问 {server}：{ignored:?}");
    }
    hub.stop().await.unwrap();
}

/// `pa-link` 的 STUN 编解码对着黑盒 `pa-hub` TURN 监听的 UDP 与 TCP 端口发 Binding，两端均回合法 `XOR-MAPPED-ADDRESS`。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pa_link_stun_parses_hub_turn_udp_and_tcp_binding() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("pa-interop-turn-binding");
    let secret_file = dir.path("turn-secret");
    std::fs::write(&secret_file, "0123456789abcdef-interop-secret\n").unwrap();
    std::fs::set_permissions(&secret_file, std::fs::Permissions::from_mode(0o600)).unwrap();

    let base = 20000 + rand::random_range(0..375u16) * 32;
    let mut o = fast_opts(&dir);
    o.turn = Some(TurnOptions {
        listen: vec!["127.0.0.1:0".into()],
        relay_ports: format!("{base}-{}", base + 31),
        public_ip: "127.0.0.1".into(),
        realm: "pa-hub".into(),
        secret_file,
        user_quota: 4,
        total_quota: 4,
        nonce_life: None,
    });
    let hub = pa_hub::embed::start(o).await.unwrap();
    let udp_addr = hub.turn_udp_addrs()[0];
    let tcp_addr = hub.turn_tcp_addrs()[0];

    // UDP Binding
    let (me, got, ignored) = ask_via_pa_link(udp_addr, "127.0.0.1:0".parse().unwrap()).await;
    assert_eq!(got, Ok(me), "TURN UDP Binding：{ignored:?}");
    assert!(ignored.is_empty());

    // TCP Binding
    let mut s = tokio::net::TcpStream::connect(tcp_addr).await.unwrap();
    let tx: [u8; 12] = rand::random();
    s.write_all(&client::binding_request(&tx)).await.unwrap();
    let mut r = [0u8; 40];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut r)).await.unwrap().unwrap();
    assert_eq!(client::parse_response(&r).unwrap(), (tx, client::Response::Success(s.local_addr().unwrap())));
    drop(s);

    hub.stop().await.unwrap();
}

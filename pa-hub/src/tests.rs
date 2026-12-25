use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use clap::Parser;
#[cfg(any(target_os = "linux", feature = "direct-tls"))]
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::*;
#[cfg(feature = "turn")]
use crate::app::start_event_fields;
use crate::app::{App, Tasks, Tuning, build, build_tuned, finish};
#[cfg(any(target_os = "linux", feature = "direct-tls"))]
use crate::budget::PUBLIC;
use crate::budget::{ADMIN, CONN_EXIT, LOCAL, ListenCfg, MAX_CONNS, REPORTS_AT_ONCE, TIMEOUT_STOP};
use crate::cli::{Cli, Cmd, ServeArgs};
use crate::ingress::{Sources, admin_router, relay_src, source_key};
#[cfg(any(feature = "stun", feature = "turn"))]
use crate::server::serve;
#[cfg(feature = "turn")]
use crate::server::serve_on_ready;
use crate::server::{OptTls, linger_pools, run_http, serve_on};
use crate::sock::{SOCK_BUF, listen};
use crate::store::PAGE_ROWS;
#[cfg(target_os = "linux")]
use crate::{
    budget::{SHUTDOWN_CLOSE, SHUTDOWN_LINGER},
    server::run_to_exit,
    sock::{USER_TIMEOUT, tune},
};

/// 内存预算是按这些上限量、按这些上限算的：上限本身在编译期查（`ListenCfg` 下面那组 `const _`）；这里只查命令行的默认值确实接到了 `MAX_CONNS` 上（clap 的属性在运行时才解析）。
#[test]
fn memory_budget_limits() {
    let a = Cmd::into_serve(Cli::try_parse_from(["pa-hub", "serve"]).expect("parse serve").cmd);
    assert_eq!(a.max_conns, MAX_CONNS);
    assert_eq!((a.token_max_conns, a.relay_token_conns, a.relay_token_pairs), (None, None, None));
}

/// `--origins` 默认空（不写死任何域名）：放行没有 Origin 头的请求和同源请求，同源靠 Host 头判断，行为见 `origin` 模块的测试。
#[test]
fn origins_default_empty() {
    let a = Cmd::into_serve(Cli::try_parse_from(["pa-hub", "serve"]).expect("parse serve").cmd);
    assert_eq!(a.origins, "");
}

/// 命令行可调只有令牌的信箱和 Relay 份额，默认值不变；越界或没配 `--roster-conv` 单独给时拒绝启动。
#[test]
fn cli_token_share_flags() {
    let dir = crate::testutil::TempDir::new("pa-hub-cli-shares");
    let g = "11".repeat(32);
    let parse = |extra: &[&str]| {
        let mut argv = vec!["pa-hub", "serve", "--token", "cli-test-token-0123", "--hub-db"];
        let db = dir.file("hub.db");
        let ev = dir.file("ev.jsonl");
        argv.extend([db.as_str(), "--events", ev.as_str()]);
        argv.extend_from_slice(extra);
        let a = Cmd::into_serve(Cli::try_parse_from(argv).expect("parse serve argv").cmd);
        build(&a).map(|(app, _)| app)
    };
    // 没配 --roster-conv 时给份额参数：报错
    assert!(parse(&["--token-max-conns", "10"]).is_err());
    assert!(parse(&["--relay-token-conns", "20"]).is_err());
    assert!(parse(&["--relay-token-pairs", "8"]).is_err());

    // 默认值不变：max_conns 64 -> token_mb 16；Relay 40 / 16
    let app = parse(&["--roster-conv", "sys/roster", "--roster-genesis", &g, "--hub-id", "hub.example"]).unwrap();
    assert_eq!(app.member.as_ref().unwrap().token_mb.available_permits(), 16);
    assert_eq!((app.tuning.relay.token_conns, app.tuning.relay.token_pairs), (40, 16));

    // 显式指定（包括 0）生效
    let app = parse(&[
        "--roster-conv",
        "sys/roster",
        "--roster-genesis",
        &g,
        "--hub-id",
        "hub.example",
        "--max-conns",
        "80",
        "--token-max-conns",
        "48",
        "--relay-token-conns",
        "80",
        "--relay-token-pairs",
        "32",
    ])
    .unwrap();
    assert_eq!(app.member.as_ref().unwrap().token_mb.available_permits(), 48);
    assert_eq!((app.tuning.relay.token_conns, app.tuning.relay.token_pairs), (80, 32));

    let app0 = parse(&[
        "--roster-conv",
        "sys/roster",
        "--roster-genesis",
        &g,
        "--hub-id",
        "hub.example",
        "--token-max-conns",
        "0",
        "--relay-token-conns",
        "0",
        "--relay-token-pairs",
        "0",
    ])
    .unwrap();
    assert_eq!(app0.member.as_ref().unwrap().token_mb.available_permits(), 0);

    // 越界：报错
    for bad in [
        &["--token-max-conns", "65"][..],
        &["--relay-token-conns", "161"],
        &["--relay-token-pairs", "65"],
        &["--relay-token-conns", "10", "--relay-token-pairs", "12"],
    ] {
        let mut args = vec!["--roster-conv", "sys/roster", "--roster-genesis", &g, "--hub-id", "hub.example"];
        args.extend_from_slice(bad);
        assert!(parse(&args).is_err(), "{bad:?} 应该拒绝启动");
    }
}

/// `TIMEOUT_STOP` 是部署 unit 里停机超时的抄本，编译期断言（停机总时长比它少 5 秒以上）只管得到这份抄本。这里读仓库里的
/// `deploy/pa-hub@.service`（`include_str!`，改了就重编），按 systemd unit 规则解析 `[Service]` 节里的 `TimeoutStopSec` 和
/// `TimeoutSec`（`TimeoutSec` 同时改启动和停机超时，两者以最后一个为准；`=` 两边允许空白，忽略 `#` / `;` 注释行和其他节，
/// 处理行尾 `\` 续行，空值重置或 `infinity` 等都报错）。注意：只能查仓库里这一份 unit，部署时另放的 drop-in 管不到。
#[test]
fn timeout_stop_matches_deploy() {
    const UNIT: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../deploy/pa-hub@.service"));
    fn deploy_stop_timeout(conf: &str) -> Result<Duration, String> {
        let parse = |v: &str| match v {
            "" | "infinity" => None,
            _ => match v.parse::<u64>() {
                Ok(s) => Some(Duration::from_secs(s)),
                Err(_) => humantime::parse_duration(v).ok(),
            },
        };
        let mut merged = Vec::new();
        let mut cur = String::new();
        for raw in conf.lines() {
            let t = raw.trim_start();
            // systemd 里注释行不续行，夹在续行中间也跳过注释本身
            if t.starts_with('#') || t.starts_with(';') {
                continue;
            }
            let trimmed = raw.trim_end();
            if let Some(stem) = trimmed.strip_suffix('\\') {
                cur.push_str(stem);
                cur.push(' ');
            } else {
                cur.push_str(trimmed);
                merged.push(std::mem::take(&mut cur));
            }
        }
        if !cur.is_empty() {
            merged.push(cur);
        }
        let mut in_service = false;
        let mut last = None;
        for line in &merged {
            let l = line.trim();
            if l.is_empty() {
                continue;
            }
            if l.starts_with('[') && l.ends_with(']') {
                in_service = l == "[Service]";
                continue;
            }
            if !in_service {
                continue;
            }
            let Some((k, v)) = l.split_once('=') else { continue };
            let (k, v) = (k.trim(), v.trim());
            if k == "TimeoutStopSec" || k == "TimeoutSec" {
                let d = parse(v).ok_or_else(|| format!("{k}={v:?} 解析不了（空值会重置回 systemd 默认值）"))?;
                last = Some(d);
            }
        }
        last.ok_or_else(|| "unit 的 [Service] 里没有 TimeoutStopSec 或 TimeoutSec".into())
    }
    assert_eq!(deploy_stop_timeout(UNIT), Ok(TIMEOUT_STOP));
    assert!(UNIT.contains("--admin-listen") && UNIT.contains("LoadCredential=admin-token:") && UNIT.contains("StateDirectory=pa-hub-%i"));
    assert_eq!(
        deploy_stop_timeout(&format!("{UNIT}\n[Service]\nTimeoutSec=5\n")),
        Ok(Duration::from_secs(5)),
        "末尾追加 TimeoutSec=5 应覆盖前面的 TimeoutStopSec"
    );
    assert_eq!(
        deploy_stop_timeout(&format!("{UNIT}\n[Service]\nTimeoutSec = 5\nTimeoutStopSec = 20s\n")),
        Ok(Duration::from_secs(20)),
        "后面的 TimeoutStopSec 应再覆盖前面的 TimeoutSec"
    );
    assert_eq!(
        deploy_stop_timeout(&UNIT.replace("TimeoutStopSec=15", "TimeoutStopSec = 1min 30s")),
        Ok(Duration::from_secs(90)),
        "= 两边有空白和复合单位是合法的 systemd 写法"
    );
    assert_eq!(
        deploy_stop_timeout(&format!(
            "[Unit]\nTimeoutSec=3\n{UNIT}\n[Service]\n# TimeoutSec=5\n; TimeoutStopSec=6\n[Install]\nTimeoutSec=7\n"
        )),
        Ok(TIMEOUT_STOP),
        "注释行和别的节不该影响 [Service]"
    );
    assert!(deploy_stop_timeout("[Service]\nTimeoutStopSec=15\nTimeoutStopSec=\n").is_err(), "空值重置必须挡下");
    assert!(deploy_stop_timeout("[Service]\nTimeoutStopSec=infinity\n").is_err(), "infinity 必须挡下");
    assert!(deploy_stop_timeout("[Service]\nExecStart=/bin/true\n").is_err(), "缺了停机超时必须挡下");
}

/// 部署 unit 里的 `--stun-listen` 解析得了，模板只开 IPv4 的通配地址（写错了部署起不来，这里先挡下；代码里已经按地址族
/// 隔离了限速表、加了收包上限，要 IPv6 时改模板即可）。
#[cfg(feature = "stun")]
#[test]
fn deploy_stun_listen_parses() {
    const UNIT: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../deploy/pa-hub@.service"));
    let v: Vec<&str> = UNIT.split_whitespace().skip_while(|w| *w != "--stun-listen").take(2).collect();
    assert_eq!(v.len(), 2, "unit 里没有 --stun-listen");
    let a = stun::parse_listen(v[1]).unwrap();
    assert_eq!(a, ["0.0.0.0:3478".parse::<SocketAddr>().unwrap()]);
}

#[test]
fn source_keys() {
    let k = |s: &str| source_key(s.parse().unwrap());
    assert_eq!(k("1.2.3.4"), k("::ffff:1.2.3.4"));
    assert_ne!(k("1.2.3.4"), k("1.2.3.5"));
    assert_eq!(k("2001:db8:1:2::1"), k("2001:db8:1:2:ffff::9"));
    assert_ne!(k("2001:db8:1:2::1"), k("2001:db8:1:3::1"));
    // IPv6 的前 64 位和某个 IPv4 数值相同也不撞
    assert_ne!(k("::1.2.3.4"), k("1.2.3.4"));
    assert_ne!(k("0:0:0:0102:0304::"), k("1.2.3.4"));
}

#[test]
fn relay_sources() {
    let peer: IpAddr = "127.0.0.1".parse().unwrap();
    let k = |direct, cf: &str| source_key(relay_src(direct, peer, cf));
    // 本机监听：信 Cf-Connecting-Ip；IPv4-mapped 当 IPv4
    assert_eq!(k(false, "198.51.100.7"), k(false, "::ffff:198.51.100.7"));
    assert_eq!(k(false, " 198.51.100.7 "), source_key("198.51.100.7".parse().unwrap()));
    assert_ne!(k(false, "198.51.100.7"), k(false, "198.51.100.8"));
    assert_eq!(k(false, "2001:db8:1:2::1"), k(false, "2001:db8:1:2:ffff::9"));
    // 没有、或者不是 IP：用 TCP 对端
    assert_eq!(k(false, ""), source_key(peer));
    assert_eq!(k(false, "not-an-ip"), source_key(peer));
    // 直连入口：只看 TCP 对端
    assert_eq!(k(true, "198.51.100.7"), source_key(peer));
}

// —— 真路由上的用例：`build` 出来的路由挂在 `run_http` 上，和线上同一条路径（升级配置就在路由里） ——

use futures_util::StreamExt;
use tokio::io::AsyncWriteExt;
use tokio_tungstenite::tungstenite::Message as TMsg;

const TOKEN: &str = "test-token-0123456789";
const ADMIN_TOKEN: &str = "admin-token-0123456789";

struct TestHub {
    addr: SocketAddr,
    admin_addr: SocketAddr,
    app: Arc<App>,
    stop: CancellationToken,
    /// 这个 Hub 的 linger 名额（各个 TestHub 各一份）
    pools: linger::Pools,
    dir: crate::testutil::TempDir,
}

impl TestHub {
    /// 起一个 Hub。监听 socket 的收发缓冲都设小（接受的连接跟着小，见 `sock::SOCK_BUF`）：对方不读时内核里攒不了多少下行，
    /// 对方灌数据时也攒不了多少上行（不然灌完了 Hub 还没读到，读的时候 pong 又能一个个及时发出去），
    /// 测得出 Hub 自己的写缓冲。
    async fn start() -> TestHub {
        TestHub::start_on(small_listener()).await
    }

    /// 监听和线上一样（`listen`：收发缓冲 `SOCK_BUF`）。
    async fn start_prod() -> TestHub {
        TestHub::start_on(listen("127.0.0.1:0").await.unwrap()).await
    }

    async fn start_on(ln: tokio::net::TcpListener) -> TestHub {
        TestHub::start_cfg(ln, LOCAL).await
    }

    /// 监听的限额按 `cfg`（不带 TLS：`direct` 是假，来源看 TCP 对端）。
    async fn start_cfg(ln: tokio::net::TcpListener, cfg: ListenCfg) -> TestHub {
        TestHub::start_with(ln, cfg, None).await
    }

    /// 同 `start_cfg`，`tls` 给了就是直连口（先做 TLS 握手，`direct` 是真）。
    async fn start_with(ln: tokio::net::TcpListener, cfg: ListenCfg, tls: OptTls) -> TestHub {
        TestHub::start_with_extra(ln, cfg, tls, axum::Router::new()).await
    }

    /// 同 `start_with`，支持挂载 `#[cfg(test)]` 专属慢/大响应测试路由（不进生产路由表：生产路由只留规范里列出的那些）。
    async fn start_with_extra(ln: tokio::net::TcpListener, cfg: ListenCfg, tls: OptTls, extra: axum::Router) -> TestHub {
        let dir = crate::testutil::TempDir::new("pa-hub-main-test");
        let a = test_args(&dir);
        let (app, _router) = build(&a).unwrap();
        let router = crate::ingress::router_with_extra(app.clone(), extra);
        let addr = ln.local_addr().unwrap();
        let admin_ln = small_listener();
        let admin_addr = admin_ln.local_addr().unwrap();
        let stop = CancellationToken::new();
        let shared_authed = linger::Pool::authed();
        let pools = linger_pools(&shared_authed, &cfg, &TaskTracker::new());
        let admin_pools = linger_pools(&shared_authed, &ADMIN, &TaskTracker::new());
        let admin_cfg = ListenCfg { write_timeout: cfg.write_timeout, ..ADMIN };
        tokio::spawn(run_http(ln, router, stop.clone(), tls, cfg, pools.clone(), TaskTracker::new()));
        tokio::spawn(run_http(admin_ln, admin_router(app.clone()), stop.clone(), None, admin_cfg, admin_pools, TaskTracker::new()));
        TestHub { addr, admin_addr, app, stop, pools, dir }
    }

    /// 停掉；临时目录跟着 `dir` 丢掉时删（测试中途 panic 了也删）。
    async fn stop(self) {
        self.stop.cancel();
        let _ = self.app.hub.store().close().await;
    }

    /// 连 `path_q`（不带令牌的路径和查询）。收发缓冲也设小：`write_all` 返回时灌的数据差不多都已经被 Hub 读走，
    /// 不会还有几 MB 的 ping 攒在本机的发送缓冲里、等开始读了才到 Hub。
    async fn dial(&self, path_q: &str) -> tokio_tungstenite::WebSocketStream<tokio::net::TcpStream> {
        self.dial_rcv(path_q, 8 << 10).await
    }

    /// 同 `dial`，接收缓冲设成 `rcvbuf`。
    async fn dial_rcv(&self, path_q: &str, rcvbuf: u32) -> tokio_tungstenite::WebSocketStream<tokio::net::TcpStream> {
        ws_dial(self.addr, path_q, rcvbuf).await
    }
}

/// `TestHub::start` 的监听：收发缓冲都是 8 KiB，对方不读就堵得住（`squeeze_peers`）。
fn small_listener() -> tokio::net::TcpListener {
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_send_buffer_size(8 << 10).unwrap();
    sock.set_recv_buffer_size(8 << 10).unwrap();
    sock.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let ln = sock.listen(1024).unwrap();
    crate::testutil::squeeze_peers(ln.local_addr().unwrap());
    ln
}

/// `testutil::squeeze_peers` 在这台机器的 macOS 上还管用。别的测试都靠它让「对方不读」堵住写的一方，系统升级以后要是
/// 变了，先在这里挂，不用从那些超时里倒推。两种监听（8 KiB、`SOCK_BUF`）、对方接收缓冲 4 KiB：
/// - 对方不读：写到写不动，一共不超过 Hub 的发送缓冲加 24 KiB，Hub 的发送队列里压着没发出去的；再等 7 秒也不多收。等这么久
///   是因为不管用的时候，内核在五六秒时会再多收几 KB，按进度算的写超时就从头计时，只等一秒看不出来；
/// - 对方每次读 4 KiB：最多读三次，Hub 就看得到一次进展（发送队列变短，或者又写得进去）。
#[cfg(target_os = "macos")]
#[tokio::test]
async fn squeezed_peer_blocks_writer() {
    use tokio::io::AsyncReadExt;
    async fn check(ln: tokio::net::TcpListener, snd: usize) {
        let c = tokio::net::TcpSocket::new_v4().unwrap();
        c.set_recv_buffer_size(4096).unwrap();
        let mut c = c.connect(ln.local_addr().unwrap()).await.unwrap();
        let (s, _) = ln.accept().await.unwrap();
        sock::inherit_send_buf(&ln, &s);
        let (hub, me) = (ln.local_addr().unwrap().port(), c.local_addr().unwrap().port());
        // 一直写，写到连着 `idle` 都写不进去，返回写进去多少
        let fill = async |idle: Duration| {
            let mut n = 0;
            while let Ok(r) = tokio::time::timeout(idle, s.writable()).await {
                r.unwrap();
                n += s.try_write(&[7u8; 4096]).unwrap_or(0);
            }
            n
        };
        // （Hub 的发送队列，对方的接收队列）
        let held = || (sock::queues(hub, me).unwrap().0, sock::queues(me, hub).unwrap().1);
        let total = fill(Duration::from_millis(300)).await;
        let (tx, rx) = held();
        eprintln!("发送缓冲 {snd}：对方不读，内核一共收下 {total}（发送队列 {tx}、接收队列 {rx}）");
        assert_eq!(tx + rx, total, "写进去的都应在两头的内核里：发送队列 {tx}、接收队列 {rx}");
        assert!(tx > 0 && total <= snd + (24 << 10), "对方不读，内核收下了 {total} 字节（发送队列 {tx}）");
        assert_eq!((fill(Duration::from_secs(7)).await, held()), (0, (tx, rx)), "堵住以后又收下了");
        let mut dry = 0;
        for _ in 0..12 {
            let before = held().0;
            c.read_exact(&mut vec![0u8; crate::testutil::slow_read(4 << 10)]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            let shrunk = held().0 < before;
            dry = if fill(Duration::from_millis(20)).await > 0 || shrunk { 0 } else { dry + 1 };
            assert!(dry < 3, "对方连着读了 {dry} 次 4 KiB，Hub 还看不到进展");
        }
    }
    let prod = listen("127.0.0.1:0").await.unwrap();
    crate::testutil::squeeze_peers(prod.local_addr().unwrap());
    tokio::join!(check(small_listener(), 8 << 10), check(prod, SOCK_BUF as usize));
}

/// 测试用的 `serve` 参数：令牌是 `TOKEN`，管理令牌是 `ADMIN_TOKEN`，事件日志和库都在 `dir` 里。
fn test_args(dir: &crate::testutil::TempDir) -> ServeArgs {
    let cli = Cli::try_parse_from([
        "pa-hub",
        "serve",
        "--token",
        TOKEN,
        "--admin-listen",
        "127.0.0.1:0",
        "--admin-token",
        ADMIN_TOKEN,
        "--events",
        &dir.file("ev.jsonl"),
        "--hub-db",
        &dir.file("hub.db"),
    ])
    .unwrap();
    Cmd::into_serve(cli.cmd)
}

/// 连 `addr` 上的 `path_q`（不带令牌的路径和查询），接收缓冲设成 `rcvbuf`、发送缓冲 8 KiB（见 `TestHub::dial`）。
async fn ws_dial(addr: SocketAddr, path_q: &str, rcvbuf: u32) -> tokio_tungstenite::WebSocketStream<tokio::net::TcpStream> {
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_recv_buffer_size(rcvbuf).unwrap();
    sock.set_send_buffer_size(8 << 10).unwrap();
    let tcp = sock.connect(addr).await.unwrap();
    let sep = if path_q.contains('?') { '&' } else { '?' };
    let url = format!("ws://{addr}{path_q}{sep}k={TOKEN}");
    tokio_tungstenite::client_async(url, tcp).await.unwrap_or_else(|e| panic!("{path_q}: {e}")).0
}

/// `testutil::SinceProgress`：`new` 以前就收下的不算进展，不然第一次看得晚（机器卡了一下），量出来就偏短，下限误挂；
/// `new` 以后对方的内核又收下字节，从那时重新算。
#[cfg(target_os = "macos")]
#[tokio::test]
async fn since_progress_counts_from_new() {
    let ln = small_listener();
    let c = tokio::net::TcpStream::connect(ln.local_addr().unwrap()).await.unwrap();
    let (mut s, _) = ln.accept().await.unwrap();
    let (hub, me) = (ln.local_addr().unwrap().port(), c.local_addr().unwrap().port());
    // 写 100 字节，等对方的内核收下，一共 `held`
    let mut feed = async |held: usize| {
        s.write_all(&[7u8; 100]).await.unwrap();
        let t = std::time::Instant::now();
        while sock::queues(me, hub).unwrap().1 < held {
            assert!(t.elapsed() < Duration::from_secs(5), "对方的内核没收下");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    feed(100).await;
    let mut quiet = crate::testutil::SinceProgress::new(&c);
    let wait = Duration::from_millis(300);
    tokio::time::sleep(wait).await;
    let first = quiet.elapsed();
    assert!(first >= wait, "`new` 以前收下的被当成了进展：过了 {wait:?}，量出来 {first:?}");
    feed(200).await;
    let again = quiet.elapsed();
    assert!(again < wait, "又收下了字节，应从这时重新算：量出来 {again:?}");
}

/// 回归：客户端一直发 ping、一个字节都不读。每个 ping 都要回 pong，tungstenite 默认不限写缓冲，
/// pong 全排在 Hub 的内存里（实测一条连接 2 秒 122 MB）。/hub、/ws、/relay 三处升级都要设写缓冲上限：
/// 灌 N 个 ping 之后开始读，收到的 pong 只能是上限加内核缓冲那么多，不能是 N 个。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ping_flood_does_not_grow_write_buffer() {
    const PINGS: usize = 64 << 10;
    const PAYLOAD: usize = 125;
    let h = TestHub::start().await;
    let rid = ws::rand_hex(16);
    let jh = "0".repeat(64);
    let mut frame = vec![0x89u8, 0x80 | PAYLOAD as u8, 0, 0, 0, 0];
    frame.extend_from_slice(&[b'p'; PAYLOAD]);
    let flood = frame.repeat(PINGS);
    let mut runs = Vec::new();
    for path in ["/hub".to_string(), format!("/relay?r={rid}&role=i&jh={jh}")] {
        let mut c = h.dial(&path).await;
        let flood = flood.clone();
        runs.push(tokio::spawn(async move {
            // 绕过 tungstenite 直接写原始帧（掩码 0），快
            c.get_mut().write_all(&flood).await.unwrap();
            let mut pongs = 0usize;
            loop {
                match tokio::time::timeout(Duration::from_millis(800), c.next()).await {
                    Ok(Some(Ok(TMsg::Pong(_)))) => pongs += 1,
                    Ok(Some(Ok(_))) => {}
                    Ok(Some(Err(_)) | None) | Err(_) => break,
                }
            }
            (path, pongs)
        }));
    }
    let mut bad = Vec::new();
    for r in runs {
        let (path, pongs) = r.await.unwrap();
        // 上限 + 两边的内核缓冲（都设成了 8 KiB）也就一千来个 pong；不设上限的话是全部 65536 个
        if pongs == 0 || pongs * (PAYLOAD + 2) >= 1 << 20 {
            bad.push(format!("{path}：灌了 {PINGS} 个 ping，收到 {pongs} 个 pong"));
        }
    }
    h.stop().await;
    assert!(bad.is_empty(), "写缓冲没有上限（或者一个 pong 都没回）：{bad:#?}");
}

/// 监听 socket 上设了收发缓冲（Linux 上 getsockopt 返回设的两倍，macOS 原样）。不设的话是系统默认
/// （macOS 128 KiB，Linux 发送 16 KiB、接收 128 KiB），对不上。接受的连接也要是这个大小：
/// - Linux 的内核让连接继承，直接 accept 一条来看；
/// - macOS 的内核按 MSS 重新算，靠 `sock::inherit_send_buf` 补设，所以要看真的走过 `run_http` 的连接（TURN 的 TCP 口在
///   `turn_listen_follows_serve` 里看）。两种大小的监听都看：写死 `SOCK_BUF` 的话 8 KiB 那个对不上。只查发送缓冲：
///   接收缓冲补设以后内核收下的反而更多，故意没设，读回来是内核自己定的约 320 KB，等不了监听的值。
#[tokio::test]
async fn listeners_set_socket_buffers() {
    let ln = listen("127.0.0.1:0").await.unwrap();
    let sizes = |s: socket2::SockRef| (s.send_buffer_size().unwrap(), s.recv_buffer_size().unwrap());
    let (snd, rcv) = sizes(socket2::SockRef::from(&ln));
    let ok = |n: usize| n == SOCK_BUF as usize || n == 2 * SOCK_BUF as usize;
    assert!(ok(snd) && ok(rcv), "监听：发送 {snd}、接收 {rcv}");
    #[cfg(target_os = "linux")]
    {
        let _c = tokio::net::TcpStream::connect(ln.local_addr().unwrap()).await.unwrap();
        let (a, _) = ln.accept().await.unwrap();
        assert_eq!(sizes(socket2::SockRef::from(&a)), (snd, rcv), "接受的连接应继承监听的缓冲");
    }
    #[cfg(target_os = "macos")]
    for (h, want) in [(TestHub::start_prod().await, SOCK_BUF as usize), (TestHub::start().await, 8 << 10)] {
        // 握手的响应回来了，Hub 一定已经走过 accept 之后的那几步
        let c = h.dial("/hub").await;
        let (snd, _) = sock::conn_bufs(h.addr.port(), c.get_ref().local_addr().unwrap().port()).expect("Hub 手上的连接");
        assert_eq!(snd, want, "Hub 手上的连接的发送缓冲应等于监听的");
        drop(c);
        h.stop().await;
    }
    // IPv6 也走同一条路（本机没有 IPv6 回环就算了）
    if let Ok(l6) = listen("[::1]:0").await {
        let (snd, rcv) = sizes(socket2::SockRef::from(&l6));
        assert!(ok(snd) && ok(rcv), "IPv6 监听：发送 {snd}、接收 {rcv}");
    }
    assert!(listen("256.0.0.1:0").await.is_err());
}

/// 发一个 HTTP/1.1 请求（Connection: close），读到对方关：状态码、响应头、响应体按 chunked 解开后的各块。
async fn http_get(addr: SocketAddr, path_q: &str) -> (u16, String, Vec<Vec<u8>>) {
    http_get_with(addr, path_q, &[]).await
}

/// 同 `http_get`，可附带额外请求头（例如 `Authorization: Bearer ...`）。
async fn http_get_with(addr: SocketAddr, path_q: &str, hdrs: &[(&str, &str)]) -> (u16, String, Vec<Vec<u8>>) {
    use tokio::io::AsyncReadExt;
    let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut req = format!("GET {path_q} HTTP/1.1\r\nHost: x\r\n");
    for (k, v) in hdrs {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("Connection: close\r\n\r\n");
    c.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    c.read_to_end(&mut raw).await.unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").expect("响应头没完");
    let head = String::from_utf8(raw[..split].to_vec()).unwrap();
    let code: u16 = head.split(' ').nth(1).unwrap().parse().unwrap();
    let mut body = &raw[split + 4..];
    if !head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        return (code, head, vec![body.to_vec()]);
    }
    let mut chunks = Vec::new();
    loop {
        let eol = body.windows(2).position(|w| w == b"\r\n").unwrap();
        let n = usize::from_str_radix(std::str::from_utf8(&body[..eol]).unwrap().trim(), 16).unwrap();
        body = &body[eol + 2..];
        if n == 0 {
            break;
        }
        chunks.push(body[..n].to_vec());
        body = &body[n + 2..];
    }
    (code, head, chunks)
}

fn admin_auth_hdr() -> [(&'static str, String); 1] {
    [("Authorization", format!("Bearer {ADMIN_TOKEN}"))]
}

async fn admin_get(addr: SocketAddr, path_q: &str) -> (u16, String, Vec<Vec<u8>>) {
    let hdr = admin_auth_hdr();
    http_get_with(addr, path_q, &[(hdr[0].0, hdr[0].1.as_str())]).await
}

/// 往 TestHub 的库里直接灌 conv 和 sender（一条条 append 要 fsync，太慢）。
fn fill_db(h: &TestHub, convs: usize, senders: usize) {
    let mut c = rusqlite::Connection::open(h.dir.path().join("hub.db")).unwrap();
    let tx = c.transaction().unwrap();
    for i in 0..convs {
        // 最长的合法 conv（128 字节），一页的块最大
        tx.execute("INSERT INTO convs (conv, last_seq) VALUES (?1, ?2)", rusqlite::params![format!("{i:0128}"), i as i64]).unwrap();
    }
    for i in 0..senders {
        tx.execute("INSERT INTO senders (sender, last_cseq) VALUES (?1, ?2)", rusqlite::params![format!("s{i}"), i as i64 * 3]).unwrap();
    }
    tx.commit().unwrap();
}

/// /hub/stats 仅挂在独立管理口（Authorization: Bearer，禁 URL ?k=），流式输出且一块最多一页（`PAGE_ROWS` 行）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hub_stats_streams_same_bytes() {
    let h = TestHub::start().await;
    // 主监听口不再挂 /hub/stats（404）；管理口禁 URL ?k=（403）
    assert_eq!(http_get(h.addr, &format!("/hub/stats?k={TOKEN}")).await.0, 404);
    assert_eq!(http_get(h.admin_addr, &format!("/hub/stats?k={ADMIN_TOKEN}")).await.0, 403);
    let (code, head, chunks) = admin_get(h.admin_addr, "/hub/stats").await;
    assert_eq!((code, chunks.concat()), (200, br#"{"conns":0,"convs":{},"senders":{}}"#.iter().chain(b"\n").copied().collect()));
    assert!(head.contains("content-type: application/json") && head.contains("cache-control: no-store"), "{head}");
    const CONVS: usize = 50_000;
    fill_db(&h, CONVS, PAGE_ROWS * 2);
    let (code, _, chunks) = admin_get(h.admin_addr, "/hub/stats").await;
    assert_eq!(code, 200);
    let convs: std::collections::BTreeMap<String, i64> = (0..CONVS).map(|i| (format!("{i:0128}"), i as i64)).collect();
    let senders: std::collections::BTreeMap<String, i64> = (0..PAGE_ROWS * 2).map(|i| (format!("s{i}"), i as i64 * 3)).collect();
    let want = format!("{}\n", serde_json::json!({"conns": 0, "convs": convs, "senders": senders}));
    let got = chunks.concat();
    assert!(got == want.as_bytes(), "和原来的编码不一样（{} 对 {} 字节）", got.len(), want.len());
    // 一块最多一页：256 行 × （128 字节的键 + 引号、冒号、逗号 + 数字）加上开头那段
    let max = chunks.iter().map(Vec::len).max().unwrap();
    assert!(max <= PAGE_ROWS * (128 + 4 + 20) + 64, "最大的一块 {max} 字节");
    assert!(chunks.len() >= CONVS / PAGE_ROWS, "{} 块", chunks.len());
    h.stop().await;
}

/// 页面第一次 welcome 以后发 `sub after=<heads>`，不让 Hub 把这个会话的历史整个推一遍。核对的是 Rust
/// 实现（`mailbox.rs`）：`sub` 走 `Conn::reset`（已订阅的：位置挪到 after、`generation + 1`，然后 `poke`）；推送任务
/// （`pump`）正在推的那一批照样推完，`advance` 看到代数变了就不前进、`more = true`，从新位置重查。所以旧消息最多再到
/// 一两批（这里消息体 64 KiB，一批一条），之后的新消息照收。对照：同样的 hello 不发 sub，旧消息一条不少地推一遍。
/// Hub 的监听和客户端的收发缓冲都设小（`TestHub::start`、`dial`）：客户端读完 welcome 不再读，推送任务写满缓冲就停住，
/// sub 一定在旧消息推完之前到。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sub_after_heads_skips_backlog() {
    use futures_util::SinkExt;
    const OLD: usize = 10;
    const CONV: &str = "w1/0123abcd";
    async fn next(c: &mut tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>) -> serde_json::Value {
        loop {
            let m = tokio::time::timeout(Duration::from_secs(10), c.next()).await.expect("等下行超时").unwrap().unwrap();
            if let TMsg::Text(t) = m {
                return serde_json::from_str(&t).unwrap();
            }
        }
    }
    let h = TestHub::start().await;
    fill_conv(&h, CONV, OLD).await;
    let mut seen = Vec::new();
    for sub in [false, true] {
        let mut c = h.dial("/hub").await;
        let hello = serde_json::json!({"t": "hello", "cid": format!("w1-web-{sub}"), "hb_ms": 100000, "subs": {CONV: 0}});
        c.send(TMsg::Text(hello.to_string().into())).await.unwrap();
        let w = next(&mut c).await;
        assert_eq!(w["t"], "welcome", "{w}");
        let heads = w["heads"][CONV].as_i64().unwrap();
        assert!(heads >= OLD as i64, "{w}");
        if sub {
            c.send(TMsg::Text(serde_json::json!({"t": "sub", "conv": CONV, "after": heads}).to_string().into())).await.unwrap();
        }
        // 一条新消息（自己发的也推回来）
        let f = serde_json::json!({"t": "pub", "mid": "new", "conv": CONV, "cseq": 1, "body": ws::b64_encode(b"new")});
        c.send(TMsg::Text(f.to_string().into())).await.unwrap();
        let mut old = Vec::new();
        loop {
            let f = next(&mut c).await;
            if f["t"] == "msg" {
                let seq = f["seq"].as_i64().unwrap();
                if seq > heads {
                    assert_eq!((seq, f["from"].as_str()), (heads + 1, Some(format!("w1-web-{sub}").as_str())), "{f}");
                    break;
                }
                old.push(seq);
            }
        }
        seen.push((sub, heads, old));
        let _ = c.close(None).await;
    }
    h.stop().await;
    eprintln!("（发没发 sub、heads、收到的旧消息 seq）：{seen:?}");
    let (_, heads, old) = &seen[0];
    assert_eq!(*old, (1..=*heads).collect::<Vec<_>>(), "不发 sub：旧消息应全部按顺序推一遍");
    let (_, heads, old) = &seen[1];
    assert!(old.len() <= 4 && (old.len() as i64) < *heads, "发了 sub after={heads}：旧消息只应再到一两批，到了 {old:?}");
}

/// 11-22 21:23 线上：新页面第一条信箱连接 `pushed` 2.2–2.7k，两个信箱的历史整段推了一遍。原因是冷启动 hello 的游标是 0，
/// 泵在 welcome 之后马上从头推，页面的 `sub after=<heads>` 要晚一个来回才到；线上经 Cloudflare 隧道写给本机的
/// cloudflared，没有背压（上面 `sub_after_heads_skips_backlog` 靠小缓冲让泵停住，线上停不住），一个来回里整段历史就写完了。
/// 这里照线上：监听和线上一样、客户端接收缓冲 1 MiB 并且一直在读，sub 在 welcome 之后 `RTT` 才发。
/// - 对照（原来的页面）：hello 游标 0，sub 到之前旧消息已经全推了；
/// - 现在的页面（`w1.html` 的 `COLD_CURSOR`）：hello 游标 2^53−1，Hub 回 `cursor_ahead`（last_seq、after 照实），
///   一条旧消息都不推；sub 以后 welcome 到 sub 之间发的那条、之后的新消息按顺序照推。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cold_hello_cursor_ahead_pushes_no_backlog() {
    use futures_util::SinkExt;
    const OLD: usize = 1000;
    const CONV: &str = "w1/0123abcd";
    const COLD: i64 = 9007199254740991; // JS 的 Number.MAX_SAFE_INTEGER
    const RTT: Duration = Duration::from_millis(500);
    assert_eq!(COLD, (1i64 << 53) - 1);
    type C = tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>;
    async fn next(c: &mut C, until: tokio::time::Instant) -> Option<serde_json::Value> {
        loop {
            let m = tokio::time::timeout_at(until, c.next()).await.ok()?.unwrap().unwrap();
            if let TMsg::Text(t) = m {
                return Some(serde_json::from_str(&t).unwrap());
            }
        }
    }
    async fn pub_(c: &mut C, mid: &str, cseq: i64) {
        let f = serde_json::json!({"t": "pub", "mid": mid, "conv": CONV, "cseq": cseq, "body": ws::b64_encode(mid.as_bytes())});
        c.send(TMsg::Text(f.to_string().into())).await.unwrap();
    }
    let h = TestHub::start_prod().await;
    fill_conv_at(h.addr, CONV, OLD, 200).await;
    let mut seen = Vec::new();
    for (k, cursor) in [0, COLD].into_iter().enumerate() {
        let cid = format!("w1-web-cold{k}");
        let mut c = h.dial_rcv("/hub", 1 << 20).await;
        let hello = serde_json::json!({"t": "hello", "cid": cid, "kind": "w1web", "proto": 1, "hb_ms": 100000, "subs": {CONV: cursor}});
        c.send(TMsg::Text(hello.to_string().into())).await.unwrap();
        let far = || tokio::time::Instant::now() + Duration::from_secs(10);
        let w = next(&mut c, far()).await.expect("等 welcome 超时");
        assert_eq!(w["t"], "welcome", "{w}");
        let heads = w["heads"][CONV].as_i64().unwrap();
        let ls = OLD as i64 + 2 * k as i64; // 对照那一轮自己发了两条
        assert_eq!(heads, ls, "{w}");
        // welcome 到 sub 之间：自己发一条（线上是 Mac 或别的页面发的），一直在读
        pub_(&mut c, "in-window", 1).await;
        let (mut frames, until) = (Vec::new(), tokio::time::Instant::now() + RTT);
        while let Some(f) = next(&mut c, until).await {
            frames.push(f);
        }
        c.send(TMsg::Text(serde_json::json!({"t": "sub", "conv": CONV, "after": heads}).to_string().into())).await.unwrap();
        pub_(&mut c, "after-sub", 2).await;
        let mut after = Vec::new();
        while let Some(f) = next(&mut c, far()).await {
            let done = f["t"] == "msg" && f["seq"] == heads + 2;
            frames.push(f);
            if done {
                break;
            }
        }
        for f in &frames {
            if f["t"] == "msg" && f["seq"].as_i64().unwrap() > heads {
                after.push((f["seq"].as_i64().unwrap(), f["from"].as_str().unwrap().to_owned()));
            }
        }
        let old = frames.iter().filter(|f| f["t"] == "msg" && f["seq"].as_i64().unwrap() <= heads).count();
        let ahead: Vec<_> = frames.iter().filter(|f| f["t"] == "cursor_ahead").cloned().collect();
        // 对照那一轮窗口里那条会到两次：sub 之前推过一次，sub 把位置挪回 heads 又推一次（页面按 seq 跳过）
        after.dedup();
        assert_eq!(
            after,
            [(heads + 1, cid.clone()), (heads + 2, cid.clone())],
            "heads 之后的两条（窗口里那条、sub 以后那条）按顺序到，游标 {cursor}"
        );
        seen.push((cursor, heads, old, ahead));
        let _ = c.close(None).await;
    }
    h.stop().await;
    eprintln!("（hello 游标、heads、sub 之前之后一共收到的旧消息、cursor_ahead）：{seen:?}");
    let (_, heads, old, ahead) = &seen[0];
    assert_eq!((*old as i64, ahead.len()), (*heads, 0), "对照：hello 游标 0，sub 晚到 {RTT:?}，这期间泵已经把旧消息全推完了");
    let (_, heads, old, ahead) = &seen[1];
    assert_eq!(*old, 0, "hello 游标 2^53−1：一条旧消息都不该推");
    assert_eq!(ahead.len(), 1, "{ahead:?}");
    assert_eq!(ahead[0], serde_json::json!({"t": "cursor_ahead", "conv": CONV, "last_seq": heads, "after": COLD}));
}

/// /hub/stats（仅在独立管理口，Authorization: Bearer）同时只处理一个请求，第二个 503 busy；
/// 鉴权在前（缺令牌或走 URL ?k= 照样 403）。名额跟着响应体：读得慢的客户端占着，它断开以后才让出来。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reports_one_at_a_time() {
    use tokio::io::AsyncReadExt;
    let h = TestHub::start().await;
    fill_db(&h, 20_000, 0);
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_recv_buffer_size(4 << 10).unwrap();
    let mut slow = sock.connect(h.admin_addr).await.unwrap();
    slow.write_all(format!("GET /hub/stats HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {ADMIN_TOKEN}\r\n\r\n").as_bytes()).await.unwrap();
    let mut b = [0u8; 512];
    let n = slow.read(&mut b).await.unwrap();
    assert!(b[..n].starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&b[..n]));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (code, _, body) = admin_get(h.admin_addr, "/hub/stats").await;
    assert_eq!((code, body.concat()), (503, b"busy\n".to_vec()), "读得慢的那个还没读完，第二个应 503");
    assert_eq!(http_get(h.admin_addr, "/hub/stats").await.0, 403);
    assert_eq!(http_get(h.admin_addr, &format!("/hub/stats?k={ADMIN_TOKEN}")).await.0, 403);
    // 慢的断开：名额让出来
    drop(slow);
    let t0 = std::time::Instant::now();
    loop {
        let (code, _, _) = admin_get(h.admin_addr, "/hub/stats").await;
        if code == 200 {
            break;
        }
        assert!(t0.elapsed() < Duration::from_secs(5), "慢的客户端断开以后名额应让出来（{code}）");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    h.stop().await;
}

#[test]
fn sources_cap_and_release() {
    let s = Sources::default();
    let a = s.enter(1, 2).unwrap();
    let _b = s.enter(1, 2).unwrap();
    assert!(s.enter(1, 2).is_none());
    assert!(s.enter(2, 2).is_some());
    drop(a);
    assert!(s.enter(1, 2).is_some());
    drop(_b);
    assert!(s.0.lock().unwrap().is_empty(), "计数归零后删掉键");
}

/// 用一条信箱连接往 `conv` 里发 `n` 条消息体 64 KiB 的消息（每条等到 ack），然后关掉。
async fn fill_conv(h: &TestHub, conv: &str, n: usize) {
    fill_conv_at(h.addr, conv, n, mailbox::MAX_BODY).await
}

/// 同 `fill_conv`，Hub 在 `addr`，消息体 `body_len` 字节。
async fn fill_conv_at(addr: SocketAddr, conv: &str, n: usize, body_len: usize) {
    use futures_util::SinkExt;
    let mut p = ws_dial(addr, "/hub", 8 << 10).await;
    let hello = serde_json::json!({"t": "hello", "cid": format!("pub-{}", ws::rand_hex(3)), "hb_ms": 100000});
    p.send(TMsg::Text(hello.to_string().into())).await.unwrap();
    let body = ws::b64_encode(&vec![0x5a; body_len]);
    let mut want = "welcome";
    for k in 0..=n {
        loop {
            let m = tokio::time::timeout(Duration::from_secs(10), p.next()).await.expect("等回复超时").unwrap().unwrap();
            if let TMsg::Text(t) = m
                && t.contains(&format!(r#""t":"{want}""#))
            {
                break;
            }
        }
        if k == n {
            break;
        }
        let f = serde_json::json!({"t": "pub", "mid": format!("m{k}"), "conv": conv, "cseq": k + 1, "body": body});
        p.send(TMsg::Text(f.to_string().into())).await.unwrap();
        want = "ack";
    }
    let _ = p.close(None).await;
}

/// 信箱推送的写超时按进度算（`ws::stall`）。监听和线上一样（`SOCK_BUF`），同一个有积压
/// （6 条 64 KiB）的 conv 两个订阅者，接收缓冲都是 4 KiB：
/// - 慢的每 4 秒把接收缓冲读空一次：每次内核放进一个窗口（约 4 KB），约 1 KB/s，一帧推送 87 KB 要写一分多钟。
///   原来按总时长算，一帧要在 10 秒内整个写进内核，10 秒多就断；只看「内核又收下了字节」也不够：对方窗口这么小时
///   内核先收下 43 KB，之后对方每确认约 14 KB 才再收（`sock::Progress::since`），两次之间隔 8–16 秒（实测），
///   第二次就超过 10 秒、被当成卡住。按确认算，每 4 秒都有进展。`HOLD`（22 秒）时 Hub 上应该还登记着它；
/// - 聋的一个字节都不读：10 秒没有进展就断开（不会早于 10 秒；最初一秒内核收下数据、对方确认第一个窗口算进展，
///   加上每秒看一次的粒度，最晚约 12 秒）。Linux 上它收到 RST，Hub 的端口上不留攥着数据的孤儿。
///
/// 慢的每次都读空（一次读 64 KiB）：每次读完内核都通告整个窗口，Hub 马上发出一个窗口、对方确认，进展每 4 秒一次，
/// 不靠零窗口探测（它的间隔按指数退避）。macOS 上窗口再小也有约 18 KB，一次读空就不慢了：一次只读 8 KiB，正好每次都让
/// Hub 看到一次进展（`testutil::squeeze_peers`、`slow_read`）；头 10 秒读走 24 KB，加上内核压着的约 53 KB，仍然不到一帧。
///
/// 慢的连接一直攥在手里，查完连接数才关：关早了 Hub 马上看到 RST、摘掉它，连接数就少了一条（之前这里先让读的任务结束、
/// 丢掉了连接再数，和 Hub 处理 RST 赛跑，时过时挂）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn push_write_timeout_counts_progress() {
    use futures_util::SinkExt;
    use tokio::io::AsyncReadExt;
    const HOLD: Duration = Duration::from_secs(22);
    let ln = listen("127.0.0.1:0").await.unwrap();
    crate::testutil::squeeze_peers(ln.local_addr().unwrap());
    let h = TestHub::start_on(ln).await;
    fill_conv(&h, "r6/backlog", 6).await;
    // 发布者的连接先走完，下面数连接数才只数两个订阅者
    let t = std::time::Instant::now();
    while h.app.hub.conns() > 0 {
        assert!(t.elapsed() < Duration::from_secs(5), "发布者的连接没走");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let hello = |cid: &str| serde_json::json!({"t": "hello", "cid": cid, "hb_ms": 100000, "subs": {"r6/backlog": 0}}).to_string();
    let mut slow = h.dial_rcv("/hub", 4096).await;
    let mut deaf = h.dial_rcv("/hub", 4096).await;
    let t0 = std::time::Instant::now();
    let mut quiet = crate::testutil::SinceProgress::new(deaf.get_ref());
    slow.send(TMsg::Text(hello("r6-slow").into())).await.unwrap();
    deaf.send(TMsg::Text(hello("r6-deaf").into())).await.unwrap();
    let reader = tokio::spawn(async move {
        // 绕过 tungstenite 直接读 socket：每 4 秒读空一次接收缓冲。连接还给调用方，由它决定什么时候关
        let (mut got, mut buf) = (0usize, vec![0u8; crate::testutil::slow_read(8 << 10)]);
        while t0.elapsed() < HOLD {
            match tokio::time::timeout(Duration::from_secs(3), slow.get_mut().read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) => return (got, false, slow),
                Ok(Ok(n)) => got += n,
                Err(_) => {}
            }
            tokio::time::sleep(Duration::from_secs(4)).await;
        }
        (got, true, slow)
    });
    let deadline = t0 + Duration::from_secs(5);
    while h.app.hub.conns() < 2 {
        assert!(std::time::Instant::now() < deadline, "两条订阅没登记上");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // 聋的那条什么时候被断（连接数从 2 降到 1）、那时离最后一次进展多久、什么时候收到 RST
    let mut cut = None;
    #[cfg(target_os = "linux")]
    let mut rst = None;
    while t0.elapsed() < HOLD {
        let idle = quiet.elapsed();
        if cut.is_none() && h.app.hub.conns() < 2 {
            cut = Some((t0.elapsed(), idle));
        }
        #[cfg(target_os = "linux")]
        if rst.is_none()
            && let Some(e) = deaf.get_ref().take_error().unwrap()
        {
            rst = Some((t0.elapsed(), e));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (got, alive, slow) = reader.await.unwrap();
    let conns = h.app.hub.conns();
    eprintln!("慢的 {HOLD:?} 读了 {got} 字节；聋的 {cut:?} 被断开");
    assert!(alive && conns == 1, "慢但一直在读的订阅者不该被断（读到 {got} 字节，读的一边 alive={alive}，连接数 {conns}）");
    // 下限：一直读得到推送；上限：确实慢（`HOLD` 里读了不到一帧：原来按总时长算第一帧 10 秒都写不完，就断）
    assert!((8 << 10..80 << 10).contains(&got), "慢的 {HOLD:?} 读了 {got} 字节，应在 8 KiB 到 80 KiB 之间");
    let (cut, idle) = cut.expect("一个字节都不读的订阅者应在 10 秒左右被断开");
    // 下限是语义要求（不早于 10 秒）；上限理论值约 12 秒，放宽到 15 秒给负载高的机器留余量。上限从最后一次进展算：macOS 的内核
    // 过约 5 秒要是替它再收下一点零头，10 秒从那时重新计时，从头算就要 16 秒（`testutil::squeeze_peers`）
    assert!(
        cut >= Duration::from_secs(10) && idle < Duration::from_secs(15),
        "聋的 {cut:?} 被断开，离最后一次进展 {idle:?}，应在 10–12 秒"
    );
    #[cfg(target_os = "linux")]
    {
        let (at, e) = rst.expect("聋的应收到 RST");
        assert_eq!(e.raw_os_error(), Some(libc::ECONNRESET), "聋的应收到 RST：{e}");
        // 写超时是中止：断开时直接 RST，不先 linger 5 秒（linger 等不到一个不读的对方读完）
        assert!(at < cut + Duration::from_secs(1), "聋的 {cut:?} 被断开，{at:?} 才收到 RST");
        let left = sock::stuck(h.addr.port());
        assert!(left.is_empty(), "Hub 的端口上留下了孤儿：{left:#?}");
    }
    drop((slow, deaf));
    h.stop().await;
}

/// 测试专用固定 12 KiB 响应体（替代已删老探针 `page.html`，用于验证 linger / 慢读 / 持令牌池隔离，零生产路由占用）。
const TEST_PAGE_LEN: usize = 12 << 10;

fn test_page_bytes() -> Vec<u8> {
    let mut b = vec![b'P'; TEST_PAGE_LEN];
    b[TEST_PAGE_LEN - 8..].copy_from_slice(b"ENDPAGE\n");
    b
}

/// 挂载测试专用 `/_test/page`（12 KiB 固定正文）和 `/_test/big`（120 KiB 分块流），仅存在 `#[cfg(test)]`。
fn test_big_routes() -> axum::Router {
    use axum::body::Body;
    use axum::routing::get;
    axum::Router::new().route("/_test/page", get(|| async { (axum::http::StatusCode::OK, test_page_bytes()) })).route(
        "/_test/big",
        get(|| async {
            let s = futures_util::stream::iter((0..30).map(|_| Ok::<_, std::io::Error>(axum::body::Bytes::from(vec![b'B'; 4096]))));
            axum::response::Response::builder().status(200).body(Body::from_stream(s)).unwrap()
        }),
    )
}

/// /hub/stats（独立管理口）最后一页连着名额（`held(out, &self.slot)`）。库里只有不到一页（255 个最长的
/// conv，一块约 35 KB）：名额还的时候 hyper 手上不该还剩字节。
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hub_stats_slot_follows_last_page() {
    let h = TestHub::start().await;
    fill_db(&h, PAGE_ROWS - 1, 0);
    let (code, _, body) = admin_get(h.admin_addr, "/hub/stats").await;
    let size = body.concat().len();
    assert!(code == 200 && size > 30_000, "{code}，响应体 {size} 字节");
    slot_follows_memory(h.admin_addr, "/hub/stats", &h.app.hub_stats_slot, size).await;
    h.stop().await;
}

/// 报表的名额跟着那块内存走：请求者（接收缓冲很小）慢慢读 `target`，读到五分之一时同一个接口的第二个请求应 503；
/// 名额（`slot`）一还就停下不读，等两边的内核队列稳住（延迟 ACK），看字节都在哪儿。
#[cfg(target_os = "linux")]
async fn slot_follows_memory(addr: SocketAddr, target: &str, slot: &Arc<Semaphore>, size: usize) {
    use tokio::io::AsyncReadExt;
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_recv_buffer_size(4 << 10).unwrap();
    let mut c = sock.connect(addr).await.unwrap();
    let me = c.local_addr().unwrap().port();
    c.write_all(format!("GET {target} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {ADMIN_TOKEN}\r\n\r\n").as_bytes()).await.unwrap();
    let (mut raw, mut b, mut checked) = (Vec::new(), vec![0u8; 1024], false);
    let t0 = std::time::Instant::now();
    while slot.available_permits() == REPORTS_AT_ONCE {
        assert!(t0.elapsed() < Duration::from_secs(5), "{target} 没拿名额");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    while slot.available_permits() < REPORTS_AT_ONCE {
        assert!(t0.elapsed() < Duration::from_secs(20), "读了 {} 字节，名额还没还", raw.len());
        if raw.len() > size / 5 && !checked {
            let (code, _, body) = admin_get(addr, target).await;
            assert_eq!((code, body.concat()), (503, b"busy\n".to_vec()), "才读了 {} 字节，第二个应 503", raw.len());
            checked = true;
        }
        match tokio::time::timeout(Duration::from_millis(20), c.read(&mut b)).await {
            Ok(Ok(0)) => panic!("被关了"),
            Ok(Ok(n)) => raw.extend_from_slice(&b[..n]),
            Ok(Err(e)) => panic!("{e}"),
            Err(_) => {}
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert!(checked && raw.len() < size, "名额还的时候读了 {} 字节（响应体 {size}），测不出", raw.len());
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (tx, _) = sock::queues(addr.port(), me).expect("Hub 这头的连接");
    let (_, rx) = sock::queues(me, addr.port()).expect("客户端这头的连接");
    let got = raw.len();
    while !raw.ends_with(b"\r\n0\r\n\r\n") {
        assert!(t0.elapsed() < Duration::from_secs(30), "响应没读完：{} 字节", raw.len());
        match tokio::time::timeout(Duration::from_secs(5), c.read(&mut b)).await {
            Ok(Ok(n)) if n > 0 => raw.extend_from_slice(&b[..n]),
            r => panic!("响应没读完就断了：{r:?}"),
        }
    }
    let rest = raw.len() as i64 - (got + rx + tx) as i64;
    eprintln!("{target}：名额还时已读 {got}、接收队列 {rx}、Hub 发送队列 {tx}，整个响应 {}，还在 hyper 手上 {rest}", raw.len());
    assert!(rest <= 16, "名额还的时候 hyper 手上还攥着 {rest} 字节没交给内核");
    drop(c);
    let (code, _, _) = admin_get(addr, target).await;
    assert_eq!(code, 200);
}

/// 管理口 `/hub/stats` 的响应体按进度有写超时。请求者读完响应头就不读了：连着
/// `ws::WRITE_TIMEOUT` 没有进展，Hub 断开（RST），名额回来，大约 10–12 秒，从最后一次进展算起（`testutil::SinceProgress`）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stalled_report_reader_loses_slot() {
    use tokio::io::AsyncReadExt;
    let h = TestHub::start().await;
    fill_db(&h, 20_000, 0);
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_recv_buffer_size(4 << 10).unwrap();
    let mut c = sock.connect(h.admin_addr).await.unwrap();
    c.write_all(format!("GET /hub/stats HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {ADMIN_TOKEN}\r\n\r\n").as_bytes()).await.unwrap();
    let mut b = [0u8; 512];
    let n = c.read(&mut b).await.unwrap();
    assert!(b[..n].starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&b[..n]));
    let mut t = crate::testutil::SinceProgress::new(&c);
    while h.app.hub_stats_slot.available_permits() < REPORTS_AT_ONCE {
        assert!(t.elapsed() < ws::WRITE_TIMEOUT + Duration::from_secs(4), "/hub/stats：不读的请求者 {:?} 还占着名额", t.elapsed());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let took = t.elapsed();
    tokio::time::sleep(Duration::from_millis(100)).await;
    #[cfg(target_os = "linux")]
    {
        let e = c.take_error().unwrap();
        assert_eq!(e.as_ref().and_then(|e| e.raw_os_error()), Some(libc::ECONNRESET), "/hub/stats：应收到 RST：{e:?}");
    }
    drop(c);
    eprintln!("读完响应头就不读：/hub/stats {took:?} 后名额回来");
    assert!(took >= ws::WRITE_TIMEOUT - Duration::from_millis(200), "/hub/stats：{took:?} 就断了，不到写超时");
    assert_eq!(admin_get(h.admin_addr, "/hub/stats").await.0, 200);
    h.stop().await;
}

/// 下面几个「写卡住」的用例把还没升级的连接的写超时调小成这个（线上是 `ws::WRITE_TIMEOUT`），省时间。
const SHORT_WRITE: Duration = Duration::from_millis(1000);

/// `cfg`，写超时换成 `SHORT_WRITE`。
fn short_write(cfg: ListenCfg) -> ListenCfg {
    ListenCfg { write_timeout: SHORT_WRITE, ..cfg }
}

/// 抓「`write_stall` 不看 `blocked`」的变异（用 `#[cfg(test)]` 的受控慢路由 `/_test/slow`，断言一条不少）：
/// 处理得慢、一直没写的请求不算写卡住。卡在受控 `Notify` 上过三个写超时都不能被断；放开以后照常 200。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_handler_is_not_a_write_stall() {
    use tokio::io::AsyncReadExt;
    let entered = Arc::new(tokio::sync::Notify::new());
    let gate = Arc::new(tokio::sync::Notify::new());
    let (e2, g2) = (entered.clone(), gate.clone());
    let extra = axum::Router::new().route(
        "/_test/slow",
        axum::routing::get(move || {
            let (e, g) = (e2.clone(), g2.clone());
            async move {
                e.notify_one();
                g.notified().await;
                (axum::http::StatusCode::OK, "slow-ok\n")
            }
        }),
    );
    let h = TestHub::start_with_extra(listen("127.0.0.1:0").await.unwrap(), short_write(LOCAL), None, extra).await;
    let mut c = tokio::net::TcpStream::connect(h.addr).await.unwrap();
    c.write_all(b"GET /_test/slow HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").await.unwrap();
    let t0 = std::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(5), entered.notified()).await.expect("慢路由未进入 handler");
    tokio::time::sleep(SHORT_WRITE * 3).await;
    assert!(c.take_error().unwrap().is_none(), "处理了 {:?}、一直没写的请求被断了", t0.elapsed());
    gate.notify_one();
    let mut raw = Vec::new();
    let r = tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut raw)).await.expect("响应没回");
    assert!(
        r.is_ok() && raw.starts_with(b"HTTP/1.1 200") && raw.ends_with(b"slow-ok\n"),
        "处理 {:?} 以后：{r:?}，{}",
        t0.elapsed(),
        String::from_utf8_lossy(&raw)
    );
    h.stop().await;
}

/// 抓「写成功时不清 `blocked`」的变异（用 `#[cfg(test)]` 的 `/_test/big`）：
/// keep-alive 连接上一个大响应卡过（接收缓冲很小，先不读），再读完，之后空闲两个多写超时再发请求，不能被断。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idle_keep_alive_after_stall_is_not_cut() {
    use tokio::io::AsyncReadExt;
    let h = TestHub::start_with_extra(small_listener(), short_write(LOCAL), None, test_big_routes()).await;
    let size = 30 * 4096;
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_recv_buffer_size(4 << 10).unwrap();
    let mut c = sock.connect(h.addr).await.unwrap();
    c.write_all(b"GET /_test/big HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
    // 先不读：Hub 写满内核、等着（`blocked`），不到一个写超时
    tokio::time::sleep(SHORT_WRITE / 2).await;
    let (mut raw, mut b) = (Vec::new(), vec![0u8; 64 << 10]);
    while !raw.ends_with(b"\r\n0\r\n\r\n") {
        match tokio::time::timeout(Duration::from_secs(5), c.read(&mut b)).await {
            Ok(Ok(n)) if n > 0 => raw.extend_from_slice(&b[..n]),
            r => panic!("大响应读了 {} 字节就断了：{r:?}", raw.len()),
        }
    }
    assert!(raw.starts_with(b"HTTP/1.1 200") && raw.len() > size, "响应 {} 字节", raw.len());
    tokio::time::sleep(SHORT_WRITE * 5 / 2).await;
    assert!(c.take_error().unwrap().is_none(), "卡过一次的 keep-alive 连接空闲 {:?} 被断了", SHORT_WRITE * 5 / 2);
    c.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut raw = Vec::new();
    let r = tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut raw)).await.expect("第二个请求没回");
    assert!(r.is_ok() && raw.starts_with(b"HTTP/1.1 200") && raw.ends_with(b"ok\n"), "{r:?}，{}", String::from_utf8_lossy(&raw));
    h.stop().await;
}

/// 直连口（TLS）版本的 `write_stall`（用 `#[cfg(test)]` 持有名额的慢响应路由，断言一条不少）：
/// TLS 的写超时看的还是底下 TCP 的进展（`Sock`），rustls 自己攒着的记录不算：读完响应头就不读的请求者，一个写超时以后 RST、名额回来。
#[cfg(feature = "direct-tls")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stalled_report_reader_loses_slot_tls() {
    use axum::body::Body;
    use tokio::io::AsyncReadExt;
    let slot = Arc::new(Semaphore::new(REPORTS_AT_ONCE));
    let slot_r = slot.clone();
    let extra = axum::Router::new().route(
        "/_test/slotbig",
        axum::routing::get(move || {
            let slot = slot_r.clone();
            async move {
                let Ok(permit) = slot.try_acquire_owned() else {
                    return crate::ingress::http_error(axum::http::StatusCode::SERVICE_UNAVAILABLE, "busy");
                };
                let s = futures_util::stream::unfold((0usize, Some(permit)), |(k, p)| async move {
                    if k < 60 {
                        Some((Ok::<_, std::io::Error>(axum::body::Bytes::from(vec![b'T'; 4096])), (k + 1, p)))
                    } else {
                        drop(p);
                        None
                    }
                });
                axum::response::Response::builder().status(200).body(Body::from_stream(s)).unwrap()
            }
        }),
    );
    let h = TestHub::start_with_extra(small_listener(), short_write(PUBLIC), Some(crate::testutil::tls_acceptor()), extra).await;
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_recv_buffer_size(4 << 10).unwrap();
    let tcp = sock.connect(h.addr).await.unwrap();
    let mut c = crate::testutil::tls_connect(tcp).await;
    c.write_all(b"GET /_test/slotbig HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
    c.flush().await.unwrap();
    let mut b = [0u8; 512];
    let n = c.read(&mut b).await.unwrap();
    assert!(b[..n].starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&b[..n]));
    let t = std::time::Instant::now();
    while slot.available_permits() < REPORTS_AT_ONCE {
        assert!(t.elapsed() < SHORT_WRITE + Duration::from_secs(4), "TLS 不读的请求者 {:?} 还占着名额", t.elapsed());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let took = t.elapsed();
    tokio::time::sleep(Duration::from_millis(100)).await;
    #[cfg(target_os = "linux")]
    {
        let e = c.get_ref().0.take_error().unwrap();
        assert_eq!(e.as_ref().and_then(|e| e.raw_os_error()), Some(libc::ECONNRESET), "TLS：应收到 RST：{e:?}");
    }
    eprintln!("直连口读完响应头就不读：{took:?} 后名额回来");
    assert!(took >= SHORT_WRITE / 2, "TLS：{took:?} 就断了，不到写超时");
    drop(c);
    h.stop().await;
}

/// 流水线发 `n` 个 `GET /nope`（最后一个 `Connection: close`），每个请求带 `Cf-Connecting-Ip: ip(i)`（None = 不带）；
/// 接收缓冲很小、一个字节都不读。返回连接（留给调用方丢）。
#[cfg(target_os = "linux")]
async fn plain_flood(addr: SocketAddr, conns: usize, ip: impl Fn(usize) -> Option<String>) -> Vec<tokio::net::TcpStream> {
    let mut out = Vec::new();
    for i in 0..conns {
        let cf = ip(i).map(|ip| format!("Cf-Connecting-Ip: {ip}\r\n")).unwrap_or_default();
        let mut req = format!("GET /nope HTTP/1.1\r\nHost: x\r\n{cf}\r\n").repeat(40);
        req.push_str(&format!("GET /nope HTTP/1.1\r\nHost: x\r\n{cf}Connection: close\r\n\r\n"));
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        sock.set_recv_buffer_size(2048).unwrap();
        let mut c = sock.connect(addr).await.unwrap();
        c.write_all(req.as_bytes()).await.unwrap();
        out.push(c);
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    out
}

/// 本机口（cloudflared）上所有连接的 TCP 对端都是 127.0.0.1，没令牌的小池「每个来源
/// 2 条」只能按 `Cf-Connecting-Ip` 分（`mark` → `Ctl::seen`）。同一个 TCP 源、8 个不同的 `Cf-Connecting-Ip`：小池
/// （4 个）照样被占满；8 条都是同一个 `Cf-Connecting-Ip`：只占 2 个。持令牌的池子都不受影响。
/// 原来的 flood 测试用的是直连的口径（来源不同的回环地址），`seen` 不改来源也测不出来。
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_port_sources_follow_cf_connecting_ip() {
    let (many, one) = tokio::join!(TestHub::start_prod(), TestHub::start_prod());
    let (a, b) = tokio::join!(
        plain_flood(many.addr, 8, |i| Some(format!("198.51.100.{}", 1 + i))),
        plain_flood(one.addr, 8, |_| Some("198.51.100.9".into())),
    );
    let left = |h: &TestHub| (h.pools.plain.available(), h.pools.authed.available());
    let (l_many, l_one) = (left(&many), left(&one));
    eprintln!("8 个来源：小池剩 {}；1 个来源：小池剩 {}", l_many.0, l_one.0);
    assert_eq!(l_many, (0, linger::AUTHED_SLOTS), "不同的 Cf-Connecting-Ip 是不同的来源：小池应被占满");
    assert_eq!(l_one, (LOCAL.linger - linger::PLAIN_PER_SOURCE, linger::AUTHED_SLOTS), "同一个 Cf-Connecting-Ip 只能占 2 个");
    drop((a, b));
    many.stop().await;
    one.stop().await;
}

/// 一条 keep-alive 连接上算不算持令牌按最后一个请求定。接收缓冲很小、不读：
/// - 先一个持令牌的（11 KB 的网页）、再一个没令牌的 `Connection: close`：最后一个响应是没令牌的，进没令牌的小池；
/// - 反过来：进持令牌的池子。
///
/// 原来只升不降：第一种也进持令牌的池子，还记在没令牌那个请求的来源名下。
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn last_request_decides_linger_pool() {
    let h = TestHub::start_with_extra(listen("127.0.0.1:0").await.unwrap(), LOCAL, None, test_big_routes()).await;
    let mut conns = Vec::new();
    for reqs in [
        [
            format!("GET /_test/page?k={TOKEN} HTTP/1.1\r\nHost: x\r\n\r\n"),
            "GET /nope HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".into(),
        ],
        [
            "GET /nope HTTP/1.1\r\nHost: x\r\n\r\n".into(),
            format!("GET /_test/page?k={TOKEN} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"),
        ],
    ] {
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        sock.set_recv_buffer_size(2048).unwrap();
        let mut c = sock.connect(h.addr).await.unwrap();
        c.write_all(reqs.concat().as_bytes()).await.unwrap();
        conns.push(c);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (plain, authed) = (h.pools.plain.available(), h.pools.authed.available());
    assert_eq!(
        (plain, authed),
        (LOCAL.linger - 1, linger::AUTHED_SLOTS - 1),
        "两条各进一个池子：最后一个请求没令牌的进小池，有令牌的进持令牌的池子"
    );
    drop(conns);
    h.stop().await;
}

/// 没令牌的人灌满的只是没令牌的小池（用 `#[cfg(test)]` 的 `/_test/page`，断言一条不少）。
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unauthed_flood_does_not_starve_authed_linger() {
    use tokio::io::AsyncReadExt;
    let h = TestHub::start_with_extra(listen("127.0.0.1:0").await.unwrap(), PUBLIC, None, test_big_routes()).await;
    let mut req = "GET /nope HTTP/1.1\r\nHost: x\r\n\r\n".repeat(40);
    req.push_str("GET /nope HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    let mut flood = Vec::new();
    for i in 0..80 {
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        sock.bind(format!("127.0.0.{}:0", 2 + i % 4).parse().unwrap()).unwrap();
        sock.set_recv_buffer_size(2048).unwrap();
        let mut c = sock.connect(h.addr).await.unwrap();
        c.write_all(req.as_bytes()).await.unwrap();
        flood.push(c);
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (plain, authed) = (h.pools.plain.available(), h.pools.authed.available());
    let page = test_page_bytes();
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_recv_buffer_size(2048).unwrap();
    let mut c = sock.connect(h.addr).await.unwrap();
    c.write_all(format!("GET /_test/page?k={TOKEN} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    // 等 Hub 写完、关掉（发送队列不空）再读
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mine = h.pools.authed.available();
    let (mut raw, mut b) = (Vec::new(), vec![0u8; 1024]);
    loop {
        match tokio::time::timeout(Duration::from_secs(5), c.read(&mut b)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => raw.extend_from_slice(&b[..n]),
            r => panic!("持令牌用户读了 {} 字节就断了：{r:?}", raw.len()),
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(raw.starts_with(b"HTTP/1.1 200") && raw.ends_with(&page), "响应 {} 字节，不完整", raw.len());
    eprintln!("灌完以后没令牌的小池剩 {plain}、持令牌的剩 {authed}；持令牌用户关的时候剩 {mine}");
    assert_eq!((plain, authed, mine), (0, linger::AUTHED_SLOTS, linger::AUTHED_SLOTS - 1), "没令牌的应只占满自己的小池");
    drop((c, flood));
    let t0 = std::time::Instant::now();
    while h.pools.authed.available() < linger::AUTHED_SLOTS || h.pools.plain.available() < PUBLIC.linger {
        assert!(t0.elapsed() < Duration::from_secs(8), "名额没还回来");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    h.stop().await;
}

/// linger 按进度等，不是总共 5 秒（用 `#[cfg(test)]` 的 `/_test/page`，断言一条不少）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_reader_gets_whole_response() {
    use tokio::io::AsyncReadExt;
    let h = TestHub::start_with_extra(listen("127.0.0.1:0").await.unwrap(), LOCAL, None, test_big_routes()).await;
    let page = test_page_bytes();
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_recv_buffer_size(2048).unwrap();
    let mut c = sock.connect(h.addr).await.unwrap();
    let t0 = std::time::Instant::now();
    c.write_all(format!("GET /_test/page?k={TOKEN} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    let (mut raw, mut b) = (Vec::new(), vec![0u8; 1024]);
    loop {
        tokio::time::sleep(Duration::from_millis(600)).await;
        match tokio::time::timeout(Duration::from_secs(15), c.read(&mut b)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => raw.extend_from_slice(&b[..n]),
            r => panic!("读了 {} 字节（{:?}）就断了：{r:?}", raw.len(), t0.elapsed()),
        }
    }
    let took = t0.elapsed();
    eprintln!("读得慢的客户端 {took:?} 读完 {} 字节", raw.len());
    assert!(raw.starts_with(b"HTTP/1.1 200") && raw.ends_with(&page), "响应 {} 字节，不完整", raw.len());
    assert!(took > Duration::from_secs(5), "{took:?} 就读完了：测不出 linger 超过 5 秒");
    drop(c);
    let t = std::time::Instant::now();
    while h.pools.authed.available() < linger::AUTHED_SLOTS {
        assert!(t.elapsed() < Duration::from_secs(8), "linger 名额没还回来");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    h.stop().await;
}

/// accept 之后设了 TCP_USER_TIMEOUT（`USER_TIMEOUT`）。
#[cfg(target_os = "linux")]
#[tokio::test]
async fn accepted_sockets_get_user_timeout() {
    let ln = listen("127.0.0.1:0").await.unwrap();
    let _c = tokio::net::TcpStream::connect(ln.local_addr().unwrap()).await.unwrap();
    let (a, _) = ln.accept().await.unwrap();
    tune(&a);
    assert_eq!(socket2::SockRef::from(&a).tcp_user_timeout().unwrap(), Some(USER_TIMEOUT));
    assert_eq!(USER_TIMEOUT, Duration::from_secs(30 + 4 * 15), "要落在 keepalive 原来判死的那一刻");
}

/// TCP_USER_TIMEOUT 管不管零窗口探测、管不管孤儿，以内核为准（Linux 上实测；6.1 内核是同一套代码，按此推断行为一致）：
/// 两条连接都把发送缓冲写满（客户端接收缓冲很小、不读），然后照常关 fd（不 RST），都成了攥着数据的 FIN_WAIT1 孤儿。
/// 设了 1 秒 user timeout 的几秒内被内核回收；没设的还在（靠零窗口探测活着，实测约 5.5 分钟；测完关掉客户端，
/// 它收到客户端的 RST 就没了）。
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn user_timeout_reaps_zero_window_orphans() {
    async fn orphan(user_timeout: Option<Duration>) -> (u16, tokio::net::TcpStream) {
        let ln = listen("127.0.0.1:0").await.unwrap();
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        sock.set_recv_buffer_size(4096).unwrap();
        let c = sock.connect(ln.local_addr().unwrap()).await.unwrap();
        let (mut a, _) = ln.accept().await.unwrap();
        socket2::SockRef::from(&a).set_tcp_user_timeout(user_timeout).unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(500), a.write_all(&vec![7u8; 1 << 20])).await;
        drop(a);
        (ln.local_addr().unwrap().port(), c)
    }
    let ((with, _c1), (without, _c2)) = tokio::join!(orphan(Some(Duration::from_secs(1))), orphan(None));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!sock::stuck(with).is_empty() && !sock::stuck(without).is_empty(), "两条都应先成孤儿");
    let t0 = std::time::Instant::now();
    while !sock::stuck(with).is_empty() {
        assert!(t0.elapsed() < Duration::from_secs(6), "设了 1 秒 user timeout 的孤儿 6 秒还在：{:#?}", sock::stuck(with));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    eprintln!("设了 1 秒 user timeout 的孤儿 {:?} 后被回收", t0.elapsed());
    assert!(!sock::stuck(without).is_empty(), "没设的孤儿应还在（对照）");
}

/// 同上，fd 还开着的活连接：对方不读、窗口一直是 0，设了 1 秒 user timeout 的几秒内被内核 abort，
/// socket 上的错误是 ETIMEDOUT（`USER_TIMEOUT` 的注释说的另一半）。
#[cfg(target_os = "linux")]
#[tokio::test]
async fn user_timeout_aborts_live_zero_window() {
    let ln = listen("127.0.0.1:0").await.unwrap();
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_recv_buffer_size(4096).unwrap();
    let _c = sock.connect(ln.local_addr().unwrap()).await.unwrap();
    let (mut a, _) = ln.accept().await.unwrap();
    socket2::SockRef::from(&a).set_tcp_user_timeout(Some(Duration::from_secs(1))).unwrap();
    let _ = tokio::time::timeout(Duration::from_millis(500), a.write_all(&vec![7u8; 1 << 20])).await;
    let t0 = std::time::Instant::now();
    let e = loop {
        if let Some(e) = a.take_error().unwrap() {
            break e;
        }
        assert!(t0.elapsed() < Duration::from_secs(10), "设了 1 秒 user timeout、窗口一直是 0，10 秒还没 abort");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    eprintln!("设了 1 秒 user timeout 的活连接 {:?} 后被 abort：{e}", t0.elapsed());
    assert_eq!(e.raw_os_error(), Some(libc::ETIMEDOUT), "{e}");
}

// —— 停机——

/// `finish` 的顺序：先等连接任务都退出，再关库，再等 linger 任务。连接任务退出前才起的 linger 任务也等得到；
/// 原来（`wait_idle`）只看名额，那一刻还没进 linger 的看不到。两步各自有期限，到点不等。
#[tokio::test]
async fn finish_waits_for_late_lingers() {
    use std::sync::atomic::AtomicUsize;
    let tasks = Tasks::default();
    // 按顺序走到：1 = 连接任务退出了，2 = 关了库，3 = linger 任务做完了；顺序不对就停在前一步
    let step = Arc::new(AtomicUsize::new(0));
    let next = |st: &AtomicUsize, from: usize| {
        let _ = st.compare_exchange(from, from + 1, Ordering::SeqCst, Ordering::SeqCst);
    };
    let (lingers, st) = (tasks.lingers.clone(), step.clone());
    tasks.conns.spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let st2 = st.clone();
        // 交给 linger 任务（`Linger::drop`）：先起它、再退出
        lingers.spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            next(&st2, 2);
        });
        next(&st, 0);
    });
    let t0 = std::time::Instant::now();
    let st = step.clone();
    let r = finish(&tasks, (Duration::from_secs(2), Duration::from_secs(2)), async move { next(&st, 1) }).await;
    let took = t0.elapsed();
    assert_eq!((r, step.load(Ordering::SeqCst)), ((true, true), 3), "连接任务退出前起的 linger 任务没等到（{took:?}）");
    assert!(took >= Duration::from_millis(480) && took < Duration::from_millis(1500), "{took:?}");
    // 到点不等：两步各等满期限
    let tasks = Tasks::default();
    tasks.conns.spawn(std::future::pending::<()>());
    tasks.lingers.spawn(std::future::pending::<()>());
    let t0 = std::time::Instant::now();
    let r = finish(&tasks, (Duration::from_millis(300), Duration::from_millis(300)), async {}).await;
    let took = t0.elapsed();
    assert_eq!(r, (false, false));
    assert!(took >= Duration::from_millis(580) && took < Duration::from_millis(1500), "{took:?}");
}

/// 停机要等的连接是怎么登记的。每条连接 accept 时登记进 `conns`（`Ctl::track`），fd 关了、或者交给
/// linger 任务（登记进 `lingers`）就放掉。`finish` 等得全靠这几处。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connections_are_tracked_until_handed_off() {
    use tokio::io::AsyncReadExt;
    let dir = crate::testutil::TempDir::new("pa-hub-main-test");
    let (app, _router) = build(&test_args(&dir)).unwrap();
    let extra = test_big_routes();
    #[cfg(target_os = "macos")]
    let extra = extra.route("/_test/page22", axum::routing::get(|| async { vec![b'P'; 22 << 10] }));
    let router = crate::ingress::router_with_extra(app.clone(), extra);
    let ln = if cfg!(target_os = "macos") { small_listener() } else { listen("127.0.0.1:0").await.unwrap() };
    let addr = ln.local_addr().unwrap();
    let tasks = Tasks::default();
    let pools = linger_pools(&linger::Pool::authed(), &LOCAL, &tasks.lingers);
    let stop = CancellationToken::new();
    tasks.conns.spawn(run_http(ln, router, stop.clone(), None, LOCAL, pools, tasks.conns.clone()));
    let settle = |want: (usize, usize), what: &'static str| {
        let tasks = tasks.clone();
        async move {
            let t = std::time::Instant::now();
            while (tasks.conns.len(), tasks.lingers.len()) != want {
                assert!(
                    t.elapsed() < Duration::from_secs(3),
                    "{what}：登记的（连接，linger）是 {:?}，应是 {want:?}",
                    (tasks.conns.len(), tasks.lingers.len())
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    };
    // accept 循环自己算一个
    settle((1, 0), "刚起来").await;
    let idle = tokio::net::TcpStream::connect(addr).await.unwrap();
    settle((2, 0), "一条还没发请求的连接").await;
    let hub = ws_dial(addr, "/hub", 8 << 10).await;
    settle((3, 0), "再加一条 /hub").await;
    drop(idle);
    settle((2, 0), "没发请求的那条关了").await;
    // 12 KiB 测试页、Connection: close，接收缓冲很小、不读：Hub 关的时候发送队列不空，交给 linger 任务。
    // macOS 上对方不读，它的内核也会先收下 18 KiB（`small_listener` 里的 `squeeze_peers`），12 KiB 一下就全确认了：Hub 关得
    // 稍晚一点，发送队列已经空了，照常直接关，不进 linger。所以换成 22 KiB：比 18 KiB 多，发送队列不管等多久都不空；比 18 KiB
    // 加上 Hub 的 8 KiB 发送缓冲少，响应写得完，走得到关。监听口用 8 KiB 的：设了 `TCP_NOOPT`、发送缓冲又是 32 KiB 时，
    // 发送队列不空就关写，内核会提前发 FIN，对方少读几 KB，Hub 那头一直等不到确认
    let page = if cfg!(target_os = "macos") { "/_test/page22" } else { "/_test/page" };
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_recv_buffer_size(2048).unwrap();
    let mut slow = sock.connect(addr).await.unwrap();
    slow.write_all(format!("GET {page}?k={TOKEN} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    settle((2, 1), "交给 linger 的那条").await;
    let mut sink = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), slow.read_to_end(&mut sink)).await;
    drop(slow);
    settle((2, 0), "linger 做完了").await;
    drop(hub);
    settle((1, 0), "/hub 断开了").await;
    stop.cancel();
    settle((0, 0), "停了").await;
    let _ = app.hub.store().close().await;
}

/// `slow_subscriber` 看到的。
#[cfg(target_os = "linux")]
#[derive(Debug)]
struct SlowSeen {
    /// 让 Hub 停机的那一刻
    quit: std::time::Instant,
    /// 那一刻 Hub 发送队列加自己接收队列里的字节
    queued: usize,
    /// 读到 1001 关闭帧的那一刻
    close: Option<std::time::Instant>,
    read: usize,
    /// 读出错（RST 是 ECONNRESET）、读到 EOF、读超时
    err: Option<String>,
    eof: bool,
}

/// 慢读的信箱订阅者：先往 `conv` 里灌 40 条 2 KiB 的消息，订阅它（接收缓冲 4 KiB），一个字节都不读，等 Hub 写不动了
/// （发送队列不再变），量一下两边内核里攒着的字节数 Q，然后让 Hub 停机（`quit`），每 100 毫秒读一块：头 1 秒读掉
/// Q 的一半，剩下的（加 4 KiB 余量）分 35 次读，直到读到 EOF、出错或者 20 秒。
///
/// 1001 排在这些积压和 tungstenite 手上那一帧的后面：Hub 的内核腾出约三分之一才叫醒写的一方，头 1 秒里就写得进去，
/// 离 `SHUTDOWN_CLOSE`（到点没写进去就 RST）还有约 2 秒；读到它要 4.5 秒左右，晚于 `hub.shutdown` 到点（3 秒），
/// 这时连接已经交给 linger 任务，靠 `finish` 等它。读多快按量出来的 Q 定，不随内核的缓冲大小变。
#[cfg(target_os = "linux")]
async fn slow_subscriber(addr: SocketAddr, quit: tokio::sync::oneshot::Sender<()>) -> SlowSeen {
    use futures_util::SinkExt;
    use tokio::io::AsyncReadExt;
    const CLOSE: &[u8] = b"\x88\x0d\x03\xe9hub restart";
    fill_conv_at(addr, "r9/shutdown", 40, 2 << 10).await;
    let mut c = ws_dial(addr, "/hub", 4096).await;
    let me = c.get_ref().local_addr().unwrap().port();
    let hello = serde_json::json!({"t": "hello", "cid": "r9-slow", "hb_ms": 100000, "subs": {"r9/shutdown": 0}});
    c.send(TMsg::Text(hello.to_string().into())).await.unwrap();
    let t = std::time::Instant::now();
    let (mut last, mut since) = (usize::MAX, std::time::Instant::now());
    let queued = loop {
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(t.elapsed() < Duration::from_secs(10), "Hub 一直在写（发送队列 {last}）");
        let (tx, _) = sock::queues(addr.port(), me).unwrap_or_default();
        let (_, rx) = sock::queues(me, addr.port()).unwrap_or_default();
        if tx != last {
            (last, since) = (tx, std::time::Instant::now());
        } else if tx > 16 << 10 && since.elapsed() >= Duration::from_millis(300) {
            break tx + rx;
        }
    };
    let (fast, slow) = ((queued / 20).max(256), ((queued / 2 + (4 << 10)) / 35).max(256));
    let mut seen = SlowSeen { quit: std::time::Instant::now(), queued, close: None, read: 0, err: None, eof: false };
    quit.send(()).unwrap();
    let (mut raw, mut b) = (Vec::new(), vec![0u8; fast.max(slow)]);
    let tcp = c.get_mut();
    for k in 0.. {
        if seen.quit.elapsed() >= Duration::from_secs(20) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let chunk = if k < 10 { fast } else { slow };
        match tokio::time::timeout(Duration::from_secs(5), tcp.read(&mut b[..chunk])).await {
            Ok(Ok(0)) => {
                seen.eof = true;
                break;
            }
            Ok(Ok(n)) => raw.extend_from_slice(&b[..n]),
            Ok(Err(e)) => {
                seen.err = Some(e.to_string());
                break;
            }
            Err(_) => {
                seen.err = Some("5 秒没读到东西".into());
                break;
            }
        }
        if seen.close.is_none() && raw.windows(CLOSE.len()).any(|w| w == CLOSE) {
            seen.close = Some(std::time::Instant::now());
        }
    }
    seen.read = raw.len();
    // 读完了：关掉（FIN），Hub 那头的 linger 读到 EOF 就结束
    drop(c);
    seen
}

/// 起整个 `serve_on`（和线上的 `serve` 一样，只是监听、退出信号由测试给，跑在 `run_to_exit` 里），
/// 一个慢读的 `/hub` 订阅者（`slow_subscriber`，跑在另一个线程的 runtime 上）：停机以后它照样读到排在积压后面的
/// 1001、没有 RST；读到时已经过了 `SHUTDOWN_CLOSE`（那时连接在 linger，等它的是 `finish` 的第 3 步）；`serve_on` 等它
/// 读完、关掉才返回，一共不超过停机的总时长。
///
/// `finish` 不等 linger 任务的话，`serve_on` 关完库就返回，`run_to_exit` 0.2 秒后丢掉 linger 任务、发送队列不空，
/// RST，它读不到 1001。
#[cfg(target_os = "linux")]
#[test]
fn shutdown_delivers_1001_behind_backlog() {
    let dir = crate::testutil::TempDir::new("pa-hub-main-test");
    let a = test_args(&dir);
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let (app, router, ln) = rt.block_on(async {
        let (app, router) = build(&a).unwrap();
        (app, router, listen("127.0.0.1:0").await.unwrap())
    });
    let addr = ln.local_addr().unwrap();
    let (quit_tx, quit_rx) = tokio::sync::oneshot::channel::<()>();
    let client = std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(slow_subscriber(addr, quit_tx))
    });
    let r = run_to_exit(rt, async {
        let r = serve_on(&a, app, router, ln, async {
            let _ = quit_rx.await;
        })
        .await;
        (r, std::time::Instant::now())
    });
    let (r, returned) = r;
    let seen = client.join().unwrap();
    let at = |t: Option<std::time::Instant>| t.map(|t| t.duration_since(seen.quit));
    let took = returned.duration_since(seen.quit);
    eprintln!("停机：积压 {} 字节；{:?} 读到 1001，serve_on {took:?} 返回；{seen:?}", seen.queued, at(seen.close));
    assert!(r.is_ok(), "{r:?}");
    assert!(seen.err.is_none() && seen.eof, "慢读的订阅者没读完就断了（读了 {} 字节）：{:?}", seen.read, seen.err);
    let close = at(seen.close).expect("慢读的订阅者没读到 1001");
    assert!(close > SHUTDOWN_CLOSE + Duration::from_millis(300), "{close:?} 就读到了 1001：测不出停机时等 linger");
    assert!(returned >= seen.close.unwrap(), "serve_on 在订阅者读到 1001 之前就返回了");
    assert!(took < SHUTDOWN_CLOSE + CONN_EXIT + SHUTDOWN_LINGER + Duration::from_secs(1), "停机用了 {took:?}");
}

/// 停机时还没发 hello 的 `/hub`。它不在 `reg.conns` 里，`hub.shutdown` 关不到：原来要等满
/// 15 秒的 hello 超时，`finish` 第 1 步白等满 `CONN_EXIT`（3 秒）。现在它等 hello 时也看停机，马上收到 1001。
///
/// 客户端收到 1001 以后过 0.8 秒才回关闭帧：`serve_on` 要等到它回了、连接交给 linger、linger 做完才返回。回关闭帧之前
/// 这条连接只靠 accept 时的登记（`Ctl::track`）挂在 `finish` 第 1 步上（`hub.shutdown` 不等它，也还没进 linger），所以
/// 「accept 时不登记」的变异在端到端测试里也抓得到：`serve_on` 不等它就返回。原来只有单元测试
/// `connections_are_tracked_until_handed_off` 守着（`shutdown_delivers_1001_behind_backlog` 抓不到：那条连接在
/// `finish` 第 3 步之前就进了 linger）。
///
/// 「刚 accept、还没发请求的连接」分不出登记没登记：`stop` 一取消它就关（发送队列是空的，不 linger），
/// 登记不登记都一样快，所以用这一条。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_closes_hub_before_hello() {
    use tokio::io::AsyncReadExt;
    const CLOSE: &[u8] = b"\x88\x13\x03\xe9hub shutting down";
    let dir = crate::testutil::TempDir::new("pa-hub-main-test");
    let a = test_args(&dir);
    let (app, router) = build(&a).unwrap();
    let ln = listen("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let (quit_tx, quit_rx) = tokio::sync::oneshot::channel::<()>();
    let run = tokio::spawn(async move {
        let r = serve_on(&a, app, router, ln, async {
            let _ = quit_rx.await;
        })
        .await;
        (r, std::time::Instant::now())
    });
    let mut c = ws_dial(addr, "/hub", 8 << 10).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let t0 = std::time::Instant::now();
    quit_tx.send(()).unwrap();
    // 绕过 tungstenite 读写：它读到关闭帧就会回，测不出 `serve_on` 等不等这条连接
    let tcp = c.get_mut();
    let (mut raw, mut b) = (Vec::new(), [0u8; 256]);
    while !raw.ends_with(CLOSE) {
        let left = Duration::from_secs(2).saturating_sub(t0.elapsed());
        let n = tokio::time::timeout(left, tcp.read(&mut b))
            .await
            .unwrap_or_else(|_| panic!("停机 {:?} 了还没收到 1001：等 hello 的连接没被关", t0.elapsed()))
            .unwrap();
        assert!(n > 0, "没收到 1001 就断了：{raw:?}");
        raw.extend_from_slice(&b[..n]);
    }
    let got = t0.elapsed();
    tokio::time::sleep(Duration::from_millis(800)).await;
    // 回关闭帧（掩码 0），读到 Hub 的 FIN 以后自己也关
    let replied = std::time::Instant::now();
    tcp.write_all(&[0x88, 0x82, 0, 0, 0, 0, 0x03, 0xe9]).await.unwrap();
    let mut rest = Vec::new();
    let r = tokio::time::timeout(Duration::from_secs(3), tcp.read_to_end(&mut rest)).await;
    assert!(matches!(r, Ok(Ok(_))), "回了关闭帧以后 Hub 应关连接（FIN）：{r:?}");
    drop(c);
    let (r, returned) = tokio::time::timeout(Duration::from_secs(10), run).await.unwrap().unwrap();
    let took = returned.duration_since(t0);
    eprintln!("没发 hello 的 /hub：{got:?} 收到 1001，serve_on {took:?} 返回");
    assert!(r.is_ok(), "{r:?}");
    assert!(got < Duration::from_secs(1), "停机 {got:?} 才收到 1001");
    assert!(returned >= replied, "serve_on 在这条连接回关闭帧之前就返回了：停机时没等它（accept 时没登记？）");
    assert!(took < CONN_EXIT, "停机用了 {took:?}：白等了 CONN_EXIT");
}

/// `/hub` 的 `kind:"probe"` 探测连接不在 `reg.conns` 里，停机时不发 1001（探测连接只量延迟，不登记），
/// 但看到停机应直接返回断开，不让 `finish` 第 1 步白等满 `CONN_EXIT`（3 秒）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_closes_hub_probe_without_waiting() {
    use futures_util::SinkExt;
    let dir = crate::testutil::TempDir::new("pa-hub-main-test");
    let a = test_args(&dir);
    let (app, router) = build(&a).unwrap();
    let ln = listen("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let (quit_tx, quit_rx) = tokio::sync::oneshot::channel::<()>();
    let run = tokio::spawn(async move {
        let r = serve_on(&a, app, router, ln, async {
            let _ = quit_rx.await;
        })
        .await;
        (r, std::time::Instant::now())
    });
    let mut c = ws_dial(addr, "/hub", 8 << 10).await;
    c.send(TMsg::Text(r#"{"t":"hello","cid":"p1","kind":"probe","proto":1}"#.into())).await.unwrap();
    let Some(Ok(TMsg::Text(w))) = tokio::time::timeout(Duration::from_secs(3), c.next()).await.unwrap() else {
        panic!("没收到 probe welcome");
    };
    assert_eq!(serde_json::from_str::<serde_json::Value>(&w).unwrap()["t"], "welcome");
    c.send(TMsg::Text(r#"{"t":"ping","seq":1,"cts":100}"#.into())).await.unwrap();
    let Some(Ok(TMsg::Text(p))) = tokio::time::timeout(Duration::from_secs(3), c.next()).await.unwrap() else {
        panic!("没收到 probe pong");
    };
    assert_eq!(serde_json::from_str::<serde_json::Value>(&p).unwrap()["t"], "pong");
    let t0 = std::time::Instant::now();
    quit_tx.send(()).unwrap();
    // 不发 1001 关闭帧，直接断开（EOF / ResetWithoutClosingHandshake）
    match tokio::time::timeout(Duration::from_secs(5), c.next()).await.expect("probe 连接没被断开") {
        None | Some(Err(_)) => {}
        Some(Ok(m)) => panic!("停机时 probe 连接不该收到帧（含 1001）：{m:?}"),
    }
    drop(c);
    let (r, returned) = tokio::time::timeout(Duration::from_secs(10), run).await.unwrap().unwrap();
    let took = returned.duration_since(t0);
    assert!(r.is_ok(), "{r:?}");
    assert!(took < Duration::from_secs(1), "连着一条 /hub probe，停机用了 {took:?}：白等了 CONN_EXIT");
}

/// 等 hello 时客户端先灌 ping 把内核发送缓冲和 tungstenite 的 96 KiB 写缓冲都填满、紧接着发关闭帧或
/// 超限帧（`read_msg` 进 `wire.ack_close()` 或 `wire.close(1009)` 卡在写上），这时停机：
/// - (1a) 对方先发了 `Close(1000, "bye")`、过了 `CLOSE_WAIT`（5 秒）才开始读：照样能读到排好的关闭帧回复（旧代码走 `drain`
///   只等 5 秒就放弃、把写缓冲里的回复丢掉）；
/// - (1b) 对方先发了 `Close(1000, "bye")` 后一直不读：按 `WRITE_TIMEOUT`（10 秒）判写卡死并 `ctl.abort()` 直接发 RST，不进
///   `linger`（旧代码 5 秒退出 `drain` 后没 `abort`、进 `linger` 再等满 `shutdown_linger`，总耗时约 8 秒 < 9.5 秒；漏调
///   `ctl.abort()` 则约 13 秒）；
/// - (2) 对方发了超限帧头（`> READ_LIMIT`）：把排好的 `1009` 关闭帧刷出去。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_flushes_pre_hello_close_reply() {
    use tokio::io::AsyncReadExt;
    const REPLY: &[u8] = b"\x88\x05\x03\xe8bye";
    let mut ping = vec![0x89u8, 0x80 | 125, 0, 0, 0, 0];
    ping.extend_from_slice(&[b'p'; 125]);
    // 2048 个 ping（约 260 KB > 96 KiB 写缓冲 + 内核发送缓冲）：确保 pong 把内核缓冲和写缓冲都塞满，后面的 flush 一定挂起
    let flood = ping.repeat(2048);
    let (f1a, f1b, f2) = (flood.clone(), flood.clone(), flood);

    let case_1a = async move {
        let dir = crate::testutil::TempDir::new("pa-hub-main-test");
        let a = test_args(&dir);
        let tuning = Tuning { conn_exit: Duration::from_secs(8), ..Tuning::DEFAULT };
        let (app, router) = build_tuned(&a, tuning).unwrap();
        let ln = small_listener();
        let addr = ln.local_addr().unwrap();
        let (quit_tx, quit_rx) = tokio::sync::oneshot::channel::<()>();
        let run = tokio::spawn(async move {
            let r = serve_on(&a, app, router, ln, async {
                let _ = quit_rx.await;
            })
            .await;
            (r, std::time::Instant::now())
        });
        let mut c = ws_dial(addr, "/hub", 2048).await;
        let tcp = c.get_mut();
        let mut payload = f1a;
        payload.extend_from_slice(&[0x88, 0x85, 0, 0, 0, 0, 0x03, 0xe8, b'b', b'y', b'e']);
        tcp.write_all(&payload).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let t0 = std::time::Instant::now();
        quit_tx.send(()).unwrap();
        // 故意等过 CLOSE_WAIT（5s）再开始读：旧代码 drain 在 5s 超时就会丢掉写缓冲里的关闭回复
        tokio::time::sleep(Duration::from_millis(5400)).await;
        let mut raw = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut raw)).await.expect("1a 读不到 EOF").unwrap();
        drop(c);
        let (r, returned) = tokio::time::timeout(Duration::from_secs(5), run).await.unwrap().unwrap();
        let took = returned.duration_since(t0);
        assert!(r.is_ok(), "{r:?}");
        assert!(
            raw.ends_with(REPLY),
            "慢读（5.4s 后才读）没收到关闭帧回复（读了 {} 字节，结尾 {:?}）",
            raw.len(),
            &raw[raw.len().saturating_sub(16)..]
        );
        assert!(took < Duration::from_millis(7000), "1a 停机用了 {took:?}：读完以后还白等了 drain");
    };

    let case_1b = async move {
        let dir = crate::testutil::TempDir::new("pa-hub-main-test");
        let a = test_args(&dir);
        // macOS 上内核过约 5 秒可能替不读的一方再收下一点零头，写超时从那时重新计时（`testutil::squeeze_peers`）。现在碰不到，但碰不
        // 碰得到要看握手的应答有多长，测试管不住。碰上了 12 秒的期限会先到，停机照样 12.0 秒返回，漏了 abort 也看不出来，所以放长；
        // 停机用了多久从最后一次进展算，上下限不变
        let conn_exit = Duration::from_secs(if cfg!(target_os = "macos") { 25 } else { 12 });
        let tuning = Tuning { conn_exit, shutdown_linger: Duration::from_secs(3), ..Tuning::DEFAULT };
        let (app, router) = build_tuned(&a, tuning).unwrap();
        let ln = small_listener();
        let addr = ln.local_addr().unwrap();
        let (quit_tx, quit_rx) = tokio::sync::oneshot::channel::<()>();
        let mut run = tokio::spawn(async move {
            let r = serve_on(&a, app, router, ln, async {
                let _ = quit_rx.await;
            })
            .await;
            (r, std::time::Instant::now())
        });
        let mut c = ws_dial(addr, "/hub", 2048).await;
        let mut payload = f1b;
        payload.extend_from_slice(&[0x88, 0x85, 0, 0, 0, 0, 0x03, 0xe8, b'b', b'y', b'e']);
        c.get_mut().write_all(&payload).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut quiet = crate::testutil::SinceProgress::new(c.get_ref());
        quit_tx.send(()).unwrap();
        // 一直不读也不关：应等 WRITE_TIMEOUT（10s）后 ctl.abort() 直接发 RST、不进 3s 的 shutdown_linger
        let (r, returned) = loop {
            assert!(quiet.elapsed() < Duration::from_secs(16), "1b 停机没返回");
            if let Ok(r) = tokio::time::timeout(Duration::from_millis(20), &mut run).await {
                break r.unwrap();
            }
        };
        let took = quiet.elapsed() - returned.elapsed();
        assert!(r.is_ok(), "{r:?}");
        assert!(
            (Duration::from_millis(9500)..Duration::from_millis(12200)).contains(&took),
            "1b 对方一直不读时停机耗时 {took:?}（期望约 10s：旧代码 5s+3s≈8s，漏 ctl.abort 约 13s）"
        );
        #[cfg(target_os = "linux")]
        {
            let mut err = None;
            for _ in 0..20 {
                err = c.get_ref().take_error().unwrap().and_then(|e| e.raw_os_error());
                if err.is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(err, Some(libc::ECONNRESET), "1b 对方一直不读应收到 RST");
        }
        drop(c);
    };

    let case_2 = async move {
        let dir2 = crate::testutil::TempDir::new("pa-hub-main-test");
        let a2 = test_args(&dir2);
        let (app2, router2) = build(&a2).unwrap();
        let ln2 = small_listener();
        let addr2 = ln2.local_addr().unwrap();
        let (quit_tx2, quit_rx2) = tokio::sync::oneshot::channel::<()>();
        let run2 = tokio::spawn(async move {
            serve_on(&a2, app2, router2, ln2, async {
                let _ = quit_rx2.await;
            })
            .await
        });
        let mut c2 = ws_dial(addr2, "/hub", 2048).await;
        let tcp2 = c2.get_mut();
        let mut payload2 = f2;
        let over = (mailbox::READ_LIMIT + 100) as u64;
        payload2.extend_from_slice(&[0x81, 0xFF]);
        payload2.extend_from_slice(&over.to_be_bytes());
        payload2.extend_from_slice(&[0, 0, 0, 0]);
        tcp2.write_all(&payload2).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        quit_tx2.send(()).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut raw2 = Vec::new();
        tokio::time::timeout(Duration::from_secs(6), tcp2.read_to_end(&mut raw2)).await.expect("1009 分支读不到 EOF").unwrap();
        drop(c2);
        let r2 = tokio::time::timeout(Duration::from_secs(10), run2).await.unwrap().unwrap();
        assert!(r2.is_ok(), "{r2:?}");
        // 结尾必须是原先排下的 1009 关闭帧（0x88 开头，状态码 1009 = 0x03,0xf1）
        assert!(
            raw2.windows(4).rev().take(64).any(|w| w[0] == 0x88 && w[2..4] == [0x03, 0xf1]),
            "超限帧撞上停机时对方没收到 1009 关闭帧（读了 {} 字节，结尾 {:?}）",
            raw2.len(),
            &raw2[raw2.len().saturating_sub(32)..]
        );
    };

    tokio::join!(case_1a, case_1b, case_2);
}

/// `/hub` 的 `kind:"probe"` 探测连接停机时不新发 1001，但如果停机前已经开始发 `1009`、`1007` 或回对方的关闭帧
/// （卡在被 pong 塞满的写缓冲上），停机时要把排好的关闭帧刷出去、不能直接丢掉。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_flushes_probe_started_close() {
    use futures_util::SinkExt;
    use tokio::io::AsyncReadExt;
    let mut ping = vec![0x89u8, 0x80 | 125, 0, 0, 0, 0];
    ping.extend_from_slice(&[b'p'; 125]);
    let flood = ping.repeat(2048);

    async fn run_one(mut tail: Vec<u8>, want_code: [u8; 2], flood: Vec<u8>) {
        let dir = crate::testutil::TempDir::new("pa-hub-main-test");
        let a = test_args(&dir);
        let (app, router) = build(&a).unwrap();
        let ln = small_listener();
        let addr = ln.local_addr().unwrap();
        let (quit_tx, quit_rx) = tokio::sync::oneshot::channel::<()>();
        let run = tokio::spawn(async move {
            serve_on(&a, app, router, ln, async {
                let _ = quit_rx.await;
            })
            .await
        });
        let mut c = ws_dial(addr, "/hub", 2048).await;
        c.send(TMsg::Text(r#"{"t":"hello","cid":"p1","kind":"probe","proto":1}"#.into())).await.unwrap();
        let Some(Ok(TMsg::Text(w))) = tokio::time::timeout(Duration::from_secs(3), c.next()).await.unwrap() else {
            panic!("没收到 probe welcome");
        };
        assert_eq!(serde_json::from_str::<serde_json::Value>(&w).unwrap()["t"], "welcome");
        let tcp = c.get_mut();
        let mut payload = flood;
        payload.append(&mut tail);
        tcp.write_all(&payload).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        quit_tx.send(()).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut raw = Vec::new();
        tokio::time::timeout(Duration::from_secs(6), tcp.read_to_end(&mut raw)).await.expect("probe 读不到 EOF").unwrap();
        drop(c);
        let r = tokio::time::timeout(Duration::from_secs(10), run).await.unwrap().unwrap();
        assert!(r.is_ok(), "{r:?}");
        assert!(
            raw.windows(4).rev().take(64).any(|w| w[0] == 0x88 && w[2..4] == want_code),
            "probe 撞上停机丢了排好的关闭帧 {:02x?}（读了 {} 字节，结尾 {:?}）",
            want_code,
            raw.len(),
            &raw[raw.len().saturating_sub(32)..]
        );
    }

    // (a) 对方发了 Close(1000, "bye") -> 0x03, 0xe8
    let peer_close = vec![0x88, 0x85, 0, 0, 0, 0, 0x03, 0xe8, b'b', b'y', b'e'];
    // (b) 超限帧头 -> 1009 (0x03, 0xf1)
    let mut over_frame = vec![0x81, 0xFF];
    over_frame.extend_from_slice(&((mailbox::READ_LIMIT + 100) as u64).to_be_bytes());
    over_frame.extend_from_slice(&[0, 0, 0, 0]);
    // (c) 非法 JSON 文本帧 "bad" -> 1007 (0x03, 0xef)
    let bad_json = vec![0x81, 0x83, 0, 0, 0, 0, b'b', b'a', b'd'];

    tokio::join!(
        run_one(peer_close, [0x03, 0xe8], flood.clone()),
        run_one(over_frame, [0x03, 0xf1], flood.clone()),
        run_one(bad_json, [0x03, 0xef], flood),
    );
}

/// `--stun-listen` 走 `serve_on`（和线上同一条路）：开了的地址问得到；被占的那个只记 `stun_err`、Hub 照常
/// （信箱照常握手）；停机时 STUN 跟着停、不多等（套接字关了，端口马上能再绑），剩下的计数记成一行 `stun`。
#[cfg(feature = "stun")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stun_listen_follows_serve() {
    let dir = crate::testutil::TempDir::new("pa-hub-main-test");
    let free = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let taken = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let busy = taken.local_addr().unwrap();
    let mut a = test_args(&dir);
    a.stun_listen = format!("{free}, {busy}");
    let (app, router) = build(&a).unwrap();
    let ln = listen("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let (quit_tx, quit_rx) = tokio::sync::oneshot::channel::<()>();
    let run = tokio::spawn(async move {
        serve_on(&a, app, router, ln, async {
            let _ = quit_rx.await;
        })
        .await
    });
    let (me, got, ignored) = crate::testutil::stun_ask(free, "127.0.0.1:0".parse().unwrap()).await;
    assert_eq!(got, Ok(me), "{ignored:?}");
    // 被占的那个没开，Hub 照常
    use futures_util::SinkExt;
    let mut c = ws_dial(addr, "/hub", 64 << 10).await;
    c.send(TMsg::Text(r#"{"t":"hello","cid":"stun-test","kind":"node","subs":{}}"#.into())).await.unwrap();
    let w = loop {
        if let TMsg::Text(t) = c.next().await.unwrap().unwrap() {
            break serde_json::from_str::<serde_json::Value>(&t).unwrap();
        }
    };
    assert_eq!(w["t"], "welcome");
    drop(c);
    let events = || std::fs::read_to_string(dir.file("ev.jsonl")).unwrap();
    let err: Vec<serde_json::Value> =
        events().lines().map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()).filter(|v| v["ev"] == "stun_err").collect();
    assert_eq!(err.len(), 1, "{err:?}");
    assert_eq!((&err[0]["op"], &err[0]["addr"]), (&serde_json::json!("bind"), &serde_json::json!(busy.to_string())));
    let t0 = std::time::Instant::now();
    quit_tx.send(()).unwrap();
    let r = tokio::time::timeout(Duration::from_secs(10), run).await.unwrap().unwrap();
    assert!(r.is_ok(), "{r:?}");
    assert!(t0.elapsed() < CONN_EXIT, "停机用了 {:?}：STUN 拖住了停机", t0.elapsed());
    std::net::UdpSocket::bind(free).expect("停机以后 STUN 的端口还占着");
    let last: Vec<serde_json::Value> =
        events().lines().map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()).filter(|v| v["ev"] == "stun").collect();
    assert_eq!(last.len(), 1, "{last:?}");
    assert_eq!(last[0]["ok"], 1);
    // 停机退出的收发循环不记 `stun_err`（`stun::watch`）：还是绑不上的那一行
    let n_err = events().lines().filter(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["ev"] == "stun_err").count();
    assert_eq!(n_err, 1, "{}", events());
    drop(taken);
}

/// `--stun-listen` 写错了起不来（和 `--direct-listen` 少了 `--acme-host` 一样，配置错要马上看到）。
#[cfg(feature = "stun")]
#[tokio::test]
async fn bad_stun_listen_fails_start() {
    let dir = crate::testutil::TempDir::new("pa-hub-main-test");
    let mut a = test_args(&dir);
    a.stun_listen = "stun.example.com:3478".into();
    let e = serve(a).await.unwrap_err();
    assert!(e.contains("--stun-listen"), "{e}");
    assert!(!std::path::Path::new(&dir.file("hub.db")).exists(), "参数错了不该先打开库");
}

/// 同号 TCP 端口空不空：TURN 的监听是同一个端口上 UDP 和 TCP 一起开（`turn::net::bind_pair`，开监听走
/// `listen_on`），只确认 UDP 空闲不够。常用的 Linux 构建机和 CI 托管机的 `ip_local_port_range` 都和 UDP 临时端口完全重叠，
/// 同号的 TCP 端口可能正被别的测试的出站连接占作本地临时端口；这时 TURN 的 TCP 监听绑不上，按设计只记一行 `turn_err`
/// 并继续，测试里对这个端口 `TcpStream::connect` 就会被拒（12-06 门禁挂过一次）。
#[cfg(feature = "turn")]
fn tcp_same_port_free(a: std::net::SocketAddr) -> bool {
    crate::listen_on(a).is_ok()
}

/// 取一个 UDP 和同号 TCP 都空闲的 `127.0.0.1` 地址：先要一个 UDP 临时端口，再用 TURN 开监听的同一个函数试同号的 TCP，
/// 两边都绑得上才用它。返回时 **UDP 套接字还攥在手里**（调用方要么一直占着它，要么自己丢掉再让服务端绑），TCP 那一侧
/// 没法在不占着它的前提下预留，所以还剩一段窗口：从探针释放，到调用方 `build()`、起服务、TURN 绑上这个 TCP 端口为止，
/// 量级是毫秒。这期间同号 TCP 又被别人的出站连接占走的概率很小（占着 16000 个临时端口时实测 50 轮、100 轮都全过）。
#[cfg(feature = "turn")]
fn free_udp_tcp_addr() -> (std::net::UdpSocket, std::net::SocketAddr) {
    for _ in 0..64 {
        let u = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let a = u.local_addr().unwrap();
        if tcp_same_port_free(a) {
            return (u, a);
        }
    }
    panic!("64 次都没取到 UDP 和同号 TCP 都空闲的端口");
}

/// 机制和修法：同号的 TCP 端口被别人的出站连接占作本地端口时，TURN 开 TCP 监听用的 `listen_on` 绑不上，
/// 而同号的 UDP 端口照样空着——只探 UDP 的老写法会挑中这种端口，TURN 的 TCP 监听按设计静默跳过，测试连过去就被拒。
/// `free_udp_tcp_addr` 两边都探，不会挑中它。
///
/// 上面说的是 Linux。macOS 上带 `SO_REUSEADDR` 的监听（`listen_on`）和那条出站连接可以共用一个端口，TURN 的 TCP 监听照开。
/// 那就要确认开出来的监听是真的能用：出站连接还活着的时候，别的客户端连得进来、收发都通，那条出站连接也不受影响。
/// 不成立的话 TURN 就是开着一个连不进去的口，还不报错。
#[cfg(feature = "turn")]
#[tokio::test]
async fn turn_listen_port_pick_checks_tcp_too() {
    let ln = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = ln.local_addr().unwrap();
    // 造一个「UDP 绑得上、同号 TCP 被一条出站连接占着」的端口。TCP 那一侧要自己占住，而它也可能早被别人占了
    // （本测试要防的就是这件事），所以这里也得换端口重试，不能只探 UDP 就直接用。
    let (probe, a, _out) = (0..64)
        .find_map(|_| {
            let probe = std::net::UdpSocket::bind("127.0.0.1:0").ok()?;
            let a = probe.local_addr().ok()?;
            // 不设 `SO_REUSEADDR`，和内核分的临时端口一样
            let out = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, Some(socket2::Protocol::TCP)).ok()?;
            out.bind(&a.into()).ok()?;
            out.connect(&peer.into()).ok()?;
            Some((probe, a, out))
        })
        .expect("64 次都没造出「UDP 绑得上、同号 TCP 占着」的端口");
    let _accepted = ln.accept().unwrap();
    // UDP 那一侧刚刚就绑上了（`probe` 一直攥着），所以只探 UDP 的老写法会把这个端口挑出来
    assert_eq!(probe.local_addr().unwrap(), a);
    // 可 TURN 开 TCP 监听用的 `listen_on` 绑不上（按设计只记一行 `turn_err` 并继续）
    #[cfg(target_os = "linux")]
    {
        let e = crate::listen_on(a).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::AddrInUse, "{e}");
        assert!(!tcp_same_port_free(a));
    }
    #[cfg(target_os = "macos")]
    {
        use std::io::{Read, Write};
        use tokio::io::AsyncReadExt;
        let turn = crate::listen_on(a).expect("同号 TCP 被出站连接占着，TURN 的 TCP 监听应照样开得起来");
        for _ in 0..8 {
            let mut c = tokio::net::TcpStream::connect(a).await.expect("出站连接占着同一个端口时，客户端应连得进 TURN 的监听");
            let (mut s, from) = tokio::time::timeout(Duration::from_secs(5), turn.accept()).await.expect("连上了却没交给监听").unwrap();
            assert_eq!(from, c.local_addr().unwrap());
            let mut b = [0u8; 4];
            c.write_all(b"ping").await.unwrap();
            s.read_exact(&mut b).await.unwrap();
            assert_eq!(&b, b"ping");
            s.write_all(b"pong").await.unwrap();
            c.read_exact(&mut b).await.unwrap();
            assert_eq!(&b, b"pong");
        }
        // 那条出站连接还通，收到的只有自己那条的数据
        let (mut out, mut far) = (&_out, &_accepted.0);
        out.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        far.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut b = [0u8; 4];
        out.write_all(b"out!").unwrap();
        far.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"out!");
        far.write_all(b"far!").unwrap();
        out.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"far!");
    }
    // 新写法：取到的端口 UDP 一直攥在手里、同号 TCP 也绑得上
    let (held, good) = free_udp_tcp_addr();
    assert_ne!(good.port(), a.port());
    assert_eq!(held.local_addr().unwrap(), good);
    assert!(tcp_same_port_free(good));
}

/// `--turn-listen` 走 `serve_on`（和线上同一条路）：开了的端口上 UDP、TCP 都回 Binding；
/// UDP 被占的那个地址只记 `turn_err`（`op` 是 `bind`、`proto` 是 `udp`），同一个端口的 TCP 照开，Hub 照常；停机时 TURN
/// 跟着停、不多等（端口马上能再绑），剩下的计数记成一行 `turn`。
///
/// 开着的那个监听改成让 `--turn-listen` 自己取端口（`127.0.0.1:0`）、从 `BoundAddrs` 读回实际绑到哪，不再由测试
/// 先探一个 UDP 端口再写进参数——`bind_pair` 在端口为 0 时本来就会在同号 TCP 被占时换端口重试，根本不会撞；被占 UDP 的
/// 那个地址取不到 0 号端口（要的就是「UDP 被占、TCP 照开」），所以仍用探针确认同号 TCP 空闲，见 `free_udp_tcp_addr`。
#[cfg(feature = "turn")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn turn_listen_follows_serve() {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let dir = crate::testutil::TempDir::new("pa-hub-main-test");
    let secret = dir.file("turn-secret");
    std::fs::write(&secret, "0123456789abcdef-turn-test\n").unwrap();
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
    // UDP 一直被这个套接字占着（要的就是「UDP 被占、TCP 照开」），不存在「探完再绑」的窗口
    let (taken, busy) = free_udp_tcp_addr();
    let mut a = test_args(&dir);
    a.turn.listen = vec![format!("127.0.0.1:0, {busy}")];
    a.turn.public_ip = "127.0.0.1".into();
    a.turn.relay_ports = "20000-20063".into();
    a.turn.secret_file = secret;
    let (app, router) = build(&a).unwrap();
    let ln = listen("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let (quit_tx, quit_rx) = tokio::sync::oneshot::channel::<()>();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<embed::BoundAddrs>();
    let run = tokio::spawn(async move {
        serve_on_ready(
            &a,
            app,
            router,
            ln,
            async {
                let _ = quit_rx.await;
            },
            Some(ready_tx),
        )
        .await
    });
    let bound = ready_rx.await.unwrap();
    // 取到端口的那个监听：UDP 和同号 TCP 都开着（被占的那个只开了 TCP）
    assert_eq!(bound.turn_udp.len(), 1, "{:?}", bound.turn_udp);
    let free = bound.turn_udp[0];
    assert_eq!(bound.turn_tcp, vec![free, busy], "同号 TCP 都该开着");
    let (me, got, ignored) = crate::testutil::stun_ask(free, "127.0.0.1:0".parse().unwrap()).await;
    assert_eq!(got, Ok(me), "{ignored:?}");
    let mut s = tokio::net::TcpStream::connect(free).await.unwrap();
    let tx = [7u8; 12];
    s.write_all(&pa_proto::stun::encode_binding_request(&tx)).await.unwrap();
    let mut r = [0u8; 40];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut r)).await.unwrap().unwrap();
    assert_eq!(crate::testutil::stun_parse_resp(&r), Some((tx, s.local_addr().unwrap())));
    // TURN 的 TCP 口接受的连接，发送缓冲也要等于监听的（`listeners_set_socket_buffers` 看的是 HTTP 那条路）
    #[cfg(target_os = "macos")]
    {
        let (snd, _) = sock::conn_bufs(free.port(), s.local_addr().unwrap().port()).expect("TURN 手上的连接");
        assert_eq!(snd, SOCK_BUF as usize, "TURN 手上的 TCP 连接的发送缓冲应等于监听的");
    }
    drop(s);
    // 被占的那个只是 UDP 没开，Hub 照常
    use futures_util::SinkExt;
    let mut c = ws_dial(addr, "/hub", 64 << 10).await;
    c.send(TMsg::Text(r#"{"t":"hello","cid":"turn-test","kind":"node","subs":{}}"#.into())).await.unwrap();
    let w = loop {
        if let TMsg::Text(t) = c.next().await.unwrap().unwrap() {
            break serde_json::from_str::<serde_json::Value>(&t).unwrap();
        }
    };
    assert_eq!(w["t"], "welcome");
    drop(c);
    let events = || -> Vec<serde_json::Value> {
        std::fs::read_to_string(dir.file("ev.jsonl")).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
    };
    let err: Vec<serde_json::Value> = events().into_iter().filter(|v| v["ev"] == "turn_err").collect();
    assert_eq!(err.len(), 1, "{err:?}");
    assert_eq!(
        (&err[0]["op"], &err[0]["proto"], &err[0]["addr"]),
        (&serde_json::json!("bind"), &serde_json::json!("udp"), &serde_json::json!(busy.to_string()))
    );
    let t0 = std::time::Instant::now();
    quit_tx.send(()).unwrap();
    let r = tokio::time::timeout(Duration::from_secs(10), run).await.unwrap().unwrap();
    assert!(r.is_ok(), "{r:?}");
    assert!(t0.elapsed() < CONN_EXIT, "停机用了 {:?}：TURN 拖住了停机", t0.elapsed());
    std::net::UdpSocket::bind(free).expect("停机以后 TURN 的 UDP 端口还占着");
    std::net::TcpListener::bind(free).expect("停机以后 TURN 的 TCP 端口还占着");
    std::net::TcpListener::bind(busy).expect("停机以后 TURN 的 TCP 端口还占着");
    let last: Vec<serde_json::Value> = events().into_iter().filter(|v| v["ev"] == "turn").collect();
    assert_eq!(last.len(), 1, "{last:?}");
    assert!(last[0]["binding"].as_u64() >= Some(2) && last[0]["tcp_open"] == 1, "{}", last[0]);
    let n_err = events().iter().filter(|v| v["ev"] == "turn_err").count();
    assert_eq!(n_err, 1, "停机退出的循环不该记 turn_err");
    drop(taken);
}

/// TURN 的参数写错了起不来（不先开库）：开了 `--turn-listen` 却没给公网 IP、密钥文件。
#[cfg(feature = "turn")]
#[tokio::test]
async fn bad_turn_args_fail_start() {
    let dir = crate::testutil::TempDir::new("pa-hub-main-test");
    let mut a = test_args(&dir);
    a.turn.listen = vec!["127.0.0.1:3479".into()];
    let e = serve(a).await.unwrap_err();
    assert!(e.contains("--turn-public-ip"), "{e}");
    assert!(!std::path::Path::new(&dir.file("hub.db")).exists(), "参数错了不该先打开库");
    let mut a = test_args(&dir);
    a.turn.listen = vec!["127.0.0.1:3479".into()];
    a.turn.public_ip = "203.0.113.9".into();
    let e = serve(a).await.unwrap_err();
    assert!(e.contains("--turn-secret-file"), "{e}");
    assert!(!std::path::Path::new(&dir.file("hub.db")).exists(), "参数错了不该先打开库");
}

/// 默认关（含 `--turn-listen ""`）时 `start` 事件不带空 `turn` 字段；开启时才带监听地址。
#[cfg(feature = "turn")]
#[test]
fn start_event_omits_turn_when_off() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::testutil::TempDir::new("pa-hub-main-test");
    let a = test_args(&dir);
    let tc = a.turn.config().unwrap();
    let f = start_event_fields(&a, tc.as_ref());
    assert!(!f.contains_key("turn"), "默认关时不该有 turn 字段：{f:?}");
    let mut keys: Vec<&str> = f.keys().map(String::as_str).collect();
    keys.sort();
    assert_eq!(keys, vec!["admin", "direct", "hub", "impl", "listen", "stun"]);
    let mut no_admin = test_args(&dir);
    no_admin.admin_listen.clear();
    no_admin.admin_token.clear();
    let f_no_admin = start_event_fields(&no_admin, tc.as_ref());
    assert!(!f_no_admin.contains_key("admin"), "未开 --admin-listen 时不该写 admin 字段：{f_no_admin:?}");

    let mut blank = test_args(&dir);
    blank.turn.listen = vec!["".into(), " , ".into()];
    let tc = blank.turn.config().unwrap();
    assert!(tc.is_none());
    assert!(!start_event_fields(&blank, tc.as_ref()).contains_key("turn"), "空字符串也不该写 turn 字段");

    let secret = dir.file("turn-secret");
    std::fs::write(&secret, "0123456789abcdef-turn-test\n").unwrap();
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut on = test_args(&dir);
    on.turn.listen = vec!["127.0.0.1:3479, 127.0.0.2:3479".into()];
    on.turn.public_ip = "203.0.113.9".into();
    on.turn.secret_file = secret;
    let tc = on.turn.config().unwrap();
    assert!(tc.is_some());
    let f_on = start_event_fields(&on, tc.as_ref());
    assert_eq!(f_on.get("turn").and_then(|v| v.as_str()), Some("127.0.0.1:3479,127.0.0.2:3479"));
}

// —— 入口、名册写入口和 PAR2 空间的回归测试 ——

/// `--net`：命令行强制字面量回环校验、`--admin-listen` 令牌必配、`--net` 最多 1 个、静态 TLS 与 ACME 互斥。
#[test]
fn cli_loopback_net_and_tls_validation() {
    let dir = crate::testutil::TempDir::new("pa-hub-cli-validate");
    let g1 = "11".repeat(32);
    let g2 = "22".repeat(32);
    let ev = dir.file("ev.jsonl");
    let db = dir.file("hub.db");
    let run = |extra: &[&str]| {
        let mut argv = vec!["pa-hub", "serve", "--events", ev.as_str(), "--hub-db", db.as_str()];
        argv.extend_from_slice(extra);
        let a = Cmd::into_serve(Cli::try_parse_from(argv).expect("parse serve argv").cmd);
        a.validate()
    };
    // --listen / --admin-listen 强制字面量 SocketAddr::is_loopback()，禁 0.0.0.0 与主机名
    assert!(run(&["--token", TOKEN, "--listen", "0.0.0.0:18700"]).is_err());
    assert!(run(&["--token", TOKEN, "--listen", "localhost:18700"]).is_err());
    assert!(run(&["--token", TOKEN, "--listen", "127.0.0.1:18700"]).is_ok());
    assert!(run(&["--token", TOKEN, "--listen", "[::1]:18700"]).is_ok());
    assert!(run(&["--token", TOKEN, "--admin-listen", "0.0.0.0:18701", "--admin-token", ADMIN_TOKEN]).is_err());
    assert!(run(&["--token", TOKEN, "--admin-listen", "localhost:18701", "--admin-token", ADMIN_TOKEN]).is_err());
    assert!(run(&["--token", TOKEN, "--admin-listen", "127.0.0.1:18701"]).is_err(), "开了 --admin-listen 必须配 admin token");
    assert!(run(&["--token", TOKEN, "--admin-token", ADMIN_TOKEN]).is_err(), "未开 --admin-listen 时提供 --admin-token 必须报错");
    assert!(run(&["--token", TOKEN, "--admin-listen", "127.0.0.1:18701", "--admin-token", ADMIN_TOKEN]).is_ok());

    // --net：当前最多 1 个、必须配 --hub-id、无需强制 --token；--net-home 必须配 --net
    assert!(run(&["--net", &g1]).is_err(), "缺 --hub-id");
    assert!(run(&["--token", TOKEN, "--net-home"]).is_err(), "--net-home 无 --net 必须报错");
    assert!(run(&["--net", &g1, "--hub-id", "hub.test"]).is_ok(), "纯 PAR2 可无令牌启动");
    assert!(run(&["--net", &g1, "--net-home", "--hub-id", "hub.test"]).is_ok(), "--net-home 配 --net 放行");
    assert!(run(&["--net", &g1, "--net", &g2, "--hub-id", "hub.test"]).is_err(), "当前仅允许 ≤1 个 --net");

    // 静态 TLS：成对提供、放宽 --direct-listen 不要求 --acme-host、与 --acme-host 互斥
    #[cfg(feature = "direct-tls")]
    {
        assert!(run(&["--token", TOKEN, "--tls-cert-file", "/tmp/c.pem"]).is_err(), "单边 cert 必须拒");
        assert!(run(&["--token", TOKEN, "--tls-key-file", "/tmp/k.pem"]).is_err(), "单边 key 必须拒");
        assert!(
            run(&["--token", TOKEN, "--direct-listen", "[::]:8443", "--tls-cert-file", "/tmp/c.pem", "--tls-key-file", "/tmp/k.pem"])
                .is_ok(),
            "静态证书应放宽 --direct-listen 不再要求 --acme-host"
        );
        assert!(
            run(&[
                "--token",
                TOKEN,
                "--direct-listen",
                "[::]:8443",
                "--acme-host",
                "example.com",
                "--tls-cert-file",
                "/tmp/c.pem",
                "--tls-key-file",
                "/tmp/k.pem"
            ])
            .is_err(),
            "静态证书与 ACME 必须互斥"
        );
    }
}

/// 统一入口护栏——老探针与未知路由/非法方法一律 404（无 Allow）；`/relay` 拒一切 Origin 且响应体不以 `"auth "` 开头；
/// HTTPS/CF 拒 `Origin: http://`；`/hub/stats` 物理隔离在 `--admin-listen` 且仅认 `Authorization: Bearer`。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ingress_admin_isolation_origin_and_404() {
    let dir = crate::testutil::TempDir::new("pa-hub-ingress");
    let cli = Cli::try_parse_from([
        "pa-hub",
        "serve",
        "--token",
        TOKEN,
        "--admin-listen",
        "127.0.0.1:0",
        "--admin-token",
        ADMIN_TOKEN,
        "--origins",
        "*.example.com,example.com",
        "--events",
        &dir.file("ev.jsonl"),
        "--hub-db",
        &dir.file("hub.db"),
    ])
    .unwrap();
    let a = Cmd::into_serve(cli.cmd);
    let (app, router) = build(&a).unwrap();
    let ln = listen("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let admin_ln = listen("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_ln.local_addr().unwrap();
    let stop = CancellationToken::new();
    let shared_authed = linger::Pool::authed();
    tokio::spawn(run_http(
        ln,
        router,
        stop.clone(),
        None,
        LOCAL,
        linger_pools(&shared_authed, &LOCAL, &TaskTracker::new()),
        TaskTracker::new(),
    ));
    tokio::spawn(run_http(
        admin_ln,
        admin_router(app.clone()),
        stop.clone(),
        None,
        ADMIN,
        linger_pools(&shared_authed, &ADMIN, &TaskTracker::new()),
        TaskTracker::new(),
    ));

    async fn raw_req(target: SocketAddr, method: &str, path: &str, hdrs: &[(&str, &str)]) -> (u16, String, String) {
        use tokio::io::AsyncReadExt;
        let mut c = tokio::net::TcpStream::connect(target).await.unwrap();
        let mut s = format!("{method} {path} HTTP/1.1\r\nHost: hub.example.com\r\n");
        for (k, v) in hdrs {
            s.push_str(&format!("{k}: {v}\r\n"));
        }
        s.push_str("Connection: close\r\n\r\n");
        c.write_all(s.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        c.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        let code: u16 = head.split(' ').nth(1).unwrap().parse().unwrap();
        (code, head.to_ascii_lowercase(), body.to_owned())
    }

    // 1. 老探针 `/ws`、`/stats`、`/` 与主口 `/hub/stats`、未知路径、非法方法统一 404 且无 Allow
    for (m, p) in [
        ("GET", "/"),
        ("GET", "/ws"),
        ("GET", "/stats"),
        ("GET", "/hub/stats"),
        ("GET", "/nope"),
        ("POST", "/hub"),
        ("PUT", "/healthz"),
        ("DELETE", "/relay"),
        ("POST", "/hub/stats"),
    ] {
        let (code, head, _) = raw_req(addr, m, p, &[]).await;
        assert_eq!(code, 404, "{m} {p} 应回 404");
        assert!(!head.contains("\r\nallow:"), "{m} {p} 不得暴露 Allow 头：{head}");
    }
    // 管理口同样对未知路径和非法方法回 404
    for (m, p) in [("GET", "/healthz"), ("POST", "/hub/stats"), ("PUT", "/hub/stats")] {
        let (code, head, _) = raw_req(admin_addr, m, p, &[("Authorization", &format!("Bearer {ADMIN_TOKEN}"))]).await;
        assert_eq!(code, 404, "admin {m} {p}");
        assert!(!head.contains("\r\nallow:"), "admin {m} {p}：{head}");
    }
    // 管理口禁 URL ?k=，仅认 Authorization: Bearer
    let (code, head, _) = raw_req(admin_addr, "GET", &format!("/hub/stats?k={ADMIN_TOKEN}"), &[]).await;
    assert_eq!(code, 403);
    assert!(head.contains("cache-control: no-store"), "{head}");
    let (code, head, _) = raw_req(admin_addr, "GET", "/hub/stats", &[("Authorization", &format!("Bearer {ADMIN_TOKEN}"))]).await;
    assert_eq!(code, 200);
    assert!(head.contains("cache-control: no-store"), "{head}");

    // 2. `/relay` 拒绝一切 Origin（即便在白名单里），且响应体不以 "auth " 开头
    let (code, _, body) = raw_req(addr, "GET", "/relay", &[("Origin", "https://app.example.com")]).await;
    assert_eq!(code, 403);
    assert!(!body.starts_with("auth "), "/relay Origin 拒绝不得以 auth 开头：{body:?}");

    // 3. HTTPS/CF 入口拒绝 http:// Origin，允许 https:// + 线性 glob
    let (code, _, _) = raw_req(addr, "GET", &format!("/hub?k={TOKEN}"), &[("Cf-Ray", "1-NRT"), ("Origin", "http://app.example.com")]).await;
    assert_eq!(code, 403, "CF 入口必须拒绝 http:// Origin");
    // 合法 https:// Origin 通过 Origin 检查后走到 WebSocket 升级参数校验（400/426，不再是 403）
    let (code, _, _) =
        raw_req(addr, "GET", &format!("/hub?k={TOKEN}"), &[("Cf-Ray", "1-NRT"), ("Origin", "https://app.example.com")]).await;
    assert_ne!(code, 403, "合法 https:// glob Origin 不应被 403 拒绝");

    stop.cancel();
    let _ = app.hub.store().close().await;
}

/// PAR2 全闭环——`POST/GET /hub/roster?net=`、两级来源桶、v2 成员认证、`Space` 隔离、
/// `Kind::Web` 白名单与禁 `/relay`、`pub` 写 `<net>/sys/roster` 被拒、32 槽独立 `/hub?mode=roster` 与超大历史行 `body: null`。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn par2_roster_http_space_and_roster_mode() {
    use futures_util::SinkExt;
    use pa_e2e::{Entry, Identity, Kind, RecoveryKey, Roster};
    use pa_proto::auth::{self as proto, PurposeV2};
    use tokio::io::AsyncReadExt;

    let dir = crate::testutil::TempDir::new("pa-hub-par2");
    let dev = Identity::generate("dev1").unwrap();
    let node = Identity::generate("node1").unwrap();
    let web = Identity::generate("web1").unwrap();
    let outsider = Identity::generate("out1").unwrap();
    let rk = RecoveryKey::generate();
    let genesis = Entry::genesis(&dev, &rk, 1);
    let mut r = Roster::new(genesis.hash());
    r.apply(genesis.bytes()).unwrap();
    let add_node = r.new_add(&dev, node.member(Kind::Node), 2).unwrap();
    r.apply(add_node.bytes()).unwrap();
    let add_web = r.new_add(&dev, web.member(Kind::Web), 3).unwrap();
    r.apply(add_web.bytes()).unwrap();

    let net_hex = hex::encode(genesis.hash());
    let net_id = crate::space::NetGenesis(genesis.hash()).net_id();
    let roster_conv = format!("{net_id}/sys/roster");

    let mut opts = embed::Options::new("", dir.file("hub.db"), dir.file("ev.jsonl"));
    opts.nets = vec![net_hex.clone()];
    opts.hub_id = "hub.par2.test".into();
    opts.max_conns = 2; // 故意设很小，用来证明 mode=roster 走独立 32 槽池
    let h = embed::start(opts).await.unwrap();

    // HTTP POST / GET 辅助
    let addr = h.addr();
    let http_call = |method: &str, path: &str, body: &[u8]| {
        let method = method.to_owned();
        let path = path.to_owned();
        let body = body.to_vec();
        async move {
            let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
            let req = format!("{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
            c.write_all(req.as_bytes()).await.unwrap();
            if !body.is_empty() {
                c.write_all(&body).await.unwrap();
            }
            let mut raw = Vec::new();
            c.read_to_end(&mut raw).await.unwrap();
            let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
            let code: u16 = head.split(' ').nth(1).unwrap().parse().unwrap();
            (code, head, raw[split + 4..].to_vec())
        }
    };

    // 1. POST /hub/roster?net=<id> 批量写入创世 + node + web；Cache-Control: no-store；重放去重（文本格式见 docs/specs/hub-protocol.md §6，n 从 0 计）
    let mut batch = Vec::new();
    batch.extend_from_slice(genesis.bytes());
    batch.extend_from_slice(add_node.bytes());
    batch.extend_from_slice(add_web.bytes());
    let (code, head, resp_body) = http_call("POST", &format!("/hub/roster?net={net_id}"), &batch).await;
    let resp_txt = String::from_utf8_lossy(&resp_body);
    assert_eq!(code, 200, "{resp_txt}");
    assert!(head.contains("cache-control: no-store"), "{head}");
    assert!(resp_txt.starts_with("ok 3 2 "), "批量写入应返回 ok 3 2 <acc>：{resp_txt:?}");
    let (code, _, dup_body) = http_call("POST", &format!("/hub/roster?net={net_id}"), &batch).await;
    let dup_txt = String::from_utf8_lossy(&dup_body);
    assert_eq!(code, 200);
    assert!(dup_txt.starts_with("ok 0 2 "), "重复条目必须幂等去重返回 ok 0 2 <acc>：{dup_txt:?}");

    // 单条/整包超限 -> 413
    let (code, _, _) = http_call("POST", &format!("/hub/roster?net={net_id}"), &vec![0u8; 65 << 10]).await;
    assert_eq!(code, 413);

    // GET /hub/roster?net=<id> 返回头哈希与 ops 版本；&at=1 返回第 1 条累积哈希
    let (code, head, get_body) = http_call("GET", &format!("/hub/roster?net={net_id}"), &[]).await;
    let get_txt = String::from_utf8_lossy(&get_body);
    assert_eq!(code, 200);
    assert!(head.contains("cache-control: no-store"), "{head}");
    assert!(get_txt.starts_with("head 2 ") && get_txt.trim_end().ends_with(" 1"), "应返回 head 2 <acc> 1：{get_txt:?}");
    let (code, _, at_body) = http_call("GET", &format!("/hub/roster?net={net_id}&at=1"), &[]).await;
    let at_txt = String::from_utf8_lossy(&at_body);
    assert_eq!(code, 200);
    assert!(at_txt.starts_with("acc 1 "), "应返回 acc 1 <hash>：{at_txt:?}");

    // 2. PAR2 认证辅助：缺 fpr -> 403；未知 fpr -> 403 且不占 Tier 2；合法成员按 AUTH_LABEL_V2 握手
    async fn dial_raw(
        addr: SocketAddr,
        path_q: String,
    ) -> Result<tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>, (u16, String)> {
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        match tokio_tungstenite::client_async(format!("ws://{addr}{path_q}"), tcp).await {
            Ok((ws, _)) => Ok(ws),
            Err(tokio_tungstenite::tungstenite::Error::Http(r)) => {
                let b = String::from_utf8_lossy(r.body().as_deref().unwrap_or(&[])).trim().to_owned();
                Err((r.status().as_u16(), b))
            }
            Err(e) => panic!("{path_q}: {e}"),
        }
    }
    assert_eq!(dial_raw(addr, format!("/hub?net={net_id}")).await.unwrap_err().0, 403, "PAR2 缺 fpr 必须 403");
    let chal_out = match dial_raw(addr, format!("/hub?net={net_id}&fpr={}", outsider.fpr().to_hex())).await {
        Err((401, b)) => proto::parse_chal(&b).unwrap(),
        other => panic!("取挑战失败：{other:?}"),
    };
    let cn: [u8; 16] = rand::random();
    let bad_q = format!("/hub?net={net_id}&{}", proto::query(&outsider.fpr().0, &chal_out, &cn, &[0u8; 64]));
    assert_eq!(dial_raw(addr, bad_q).await.unwrap_err(), (403, "auth member".into()));

    let gen_id = pa_proto::id::NetGenesis(genesis.hash());
    let sign_v2 = |id: &Identity, chal: &[u8; 32], p: &PurposeV2<'_>| -> String {
        let cn: [u8; 16] = rand::random();
        let tr = proto::transcript_v2(&gen_id, "hub.par2.test", chal, &cn, &id.fpr().0, p);
        let sig = sign_ed25519_v2(id, &tr);
        proto::query(&id.fpr().0, chal, &cn, &sig)
    };
    async fn auth_hub(
        addr: SocketAddr,
        net_id: &str,
        gen_id: &pa_proto::id::NetGenesis,
        id: &Identity,
        roster_mode: bool,
    ) -> Result<tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>, (u16, String)> {
        let mode_q = if roster_mode { "&mode=roster" } else { "" };
        let chal = match dial_raw(addr, format!("/hub?net={net_id}{mode_q}&fpr={}", id.fpr().to_hex())).await {
            Err((401, b)) => proto::parse_chal(&b).unwrap(),
            other => panic!("取挑战：{other:?}"),
        };
        let p = if roster_mode { PurposeV2::HubRoster } else { PurposeV2::Hub };
        let cn: [u8; 16] = rand::random();
        let tr = proto::transcript_v2(gen_id, "hub.par2.test", &chal, &cn, &id.fpr().0, &p);
        let sig = sign_ed25519_v2(id, &tr);
        let q = proto::query(&id.fpr().0, &chal, &cn, &sig);
        dial_raw(addr, format!("/hub?net={net_id}{mode_q}&{q}")).await
    }

    // 3. dev & node 连满 max_conns=2；welcome 带 "net" 和 "par2ops:1"；pub 到 <net>/sys/roster 被拒（nack bad）
    let mut c_dev = auth_hub(addr, &net_id, &gen_id, &dev, false).await.unwrap();
    c_dev.send(TMsg::Text(r#"{"t":"hello","cid":"dev1","kind":"device","caps":["sig"],"subs":{}}"#.into())).await.unwrap();
    let w_dev = next_json(&mut c_dev).await;
    assert_eq!(w_dev["t"], "welcome");
    let caps = w_dev["caps"].as_array().unwrap();
    assert!(caps.iter().any(|c| c == "net") && caps.iter().any(|c| c == "par2ops:1"), "{w_dev}");

    // PAR2 禁止经 /hub pub 写入 <net>/sys/roster
    c_dev
        .send(TMsg::Text(serde_json::json!({"t": "pub", "mid": "m1", "conv": roster_conv, "cseq": 1, "body": "QQ=="}).to_string().into()))
        .await
        .unwrap();
    let nack = next_json(&mut c_dev).await;
    assert_eq!((nack["t"].as_str(), nack["why"].as_str()), (Some("nack"), Some("bad")), "{nack}");

    // 4. Kind::Web：/relay 被 403 auth web 拒；/hub 允许 <net>/w/<pid>/... 但拒 <net>/n/...
    let rid = [0x55u8; 16];
    let j = [0x66u8; 16];
    let jh = pa_proto::relay::jh(&j);
    let chal_w = match dial_raw(addr, format!("/hub?net={net_id}&fpr={}", web.fpr().to_hex())).await {
        Err((401, b)) => proto::parse_chal(&b).unwrap(),
        other => panic!("取挑战：{other:?}"),
    };
    let relay_sig = sign_v2(&web, &chal_w, &PurposeV2::Relay { rid: &rid, role: pa_proto::relay::Role::Initiator, jh: &jh });
    let relay_path = format!("/relay?net={net_id}&r={}&role=i&jh={}&{relay_sig}", hex::encode(rid), hex::encode(jh));
    assert_eq!(dial_raw(addr, relay_path).await.unwrap_err(), (403, "auth web".into()));

    let mut c_web = auth_hub(addr, &net_id, &gen_id, &web, false).await.unwrap();
    c_web.send(TMsg::Text(r#"{"t":"hello","cid":"web1","kind":"web","caps":["sig"],"subs":{}}"#.into())).await.unwrap();
    let _ = next_json(&mut c_web).await;
    // web 发合法 <net>/w/<pid>/chat -> ack；发 <net>/n/bad -> nack bad
    let ok_conv = format!("{net_id}/w/0123456789abcdef/chat");
    c_web
        .send(TMsg::Text(serde_json::json!({"t": "pub", "mid": "w1", "conv": ok_conv, "cseq": 1, "body": "QQ=="}).to_string().into()))
        .await
        .unwrap();
    assert_eq!(next_json(&mut c_web).await["t"], "ack");
    let bad_conv = format!("{net_id}/n/other");
    c_web
        .send(TMsg::Text(serde_json::json!({"t": "pub", "mid": "w2", "conv": bad_conv, "cseq": 2, "body": "QQ=="}).to_string().into()))
        .await
        .unwrap();
    let w_nack = next_json(&mut c_web).await;
    assert_eq!((w_nack["t"].as_str(), w_nack["why"].as_str()), (Some("nack"), Some("bad")), "{w_nack}");

    // 5. 此时普通 --max-conns (2) 已满，普通 /hub 应 503 busy，但独立 32 槽 /hub?mode=roster 仍可连上！
    assert_eq!(auth_hub(addr, &net_id, &gen_id, &node, false).await.unwrap_err().0, 503, "普通池已满应 503");

    // 预先往 SQLite 的 <net>/sys/roster 插入一条超 16 KiB 的历史脏行，验证 mode=roster 推送时以 body: null 占位
    {
        let conn = rusqlite::Connection::open(dir.file("hub.db")).unwrap();
        let big = vec![0x99u8; 20 << 10];
        conn.execute(
            "INSERT INTO msgs (conv, seq, sender, cseq, mid, ts, hash, body) VALUES (?1, 99, 'legacy', 99, 'oversize', 1, ?2, ?3)",
            rusqlite::params![roster_conv, &[0x99u8; 32][..], big],
        )
        .unwrap();
        conn.execute("UPDATE convs SET last_seq = 99 WHERE conv = ?1", rusqlite::params![roster_conv]).unwrap();
    }

    let mut c_roster = auth_hub(addr, &net_id, &gen_id, &node, true).await.unwrap();
    // 同一 (Space, Fpr) 第二条 mode=roster -> 503 busy fpr
    assert_eq!(auth_hub(addr, &net_id, &gen_id, &node, true).await.unwrap_err(), (503, "busy fpr".into()));

    c_roster
        .send(TMsg::Text(
            serde_json::json!({"t": "hello", "cid": "node1", "kind": "node", "subs": {roster_conv.clone(): 0}}).to_string().into(),
        ))
        .await
        .unwrap();
    let w_r = next_json(&mut c_roster).await;
    assert_eq!(w_r["t"], "welcome");

    // 读到历史推送：前 3 条有 body，第 4 条（seq=99 超大行）为 body: null
    let mut saw_oversized_null = false;
    for _ in 0..4 {
        let m = next_json(&mut c_roster).await;
        if m["t"] == "msg" && m["seq"] == 99 {
            assert!(m["body"].is_null(), "超大历史行必须以 body: null 占位：{m}");
            saw_oversized_null = true;
        }
    }
    assert!(saw_oversized_null, "未收到 seq=99 的 body: null 占位帧");

    // mode=roster 不出现在 who 名单中
    c_dev.send(TMsg::Text(r#"{"t":"who","rq":"w1"}"#.into())).await.unwrap();
    let who = next_json(&mut c_dev).await;
    assert!(who["online"].get("node1").is_none(), "mode=roster 连接绝不能出现在 who：{who}");
    assert!(who["online"].get("dev1").is_some() && who["online"].get("web1").is_some(), "{who}");

    // mode=roster 发禁止指令（pub）-> 1008 关闭
    c_roster
        .send(TMsg::Text(serde_json::json!({"t": "pub", "mid": "x", "conv": ok_conv, "cseq": 1, "body": "QQ=="}).to_string().into()))
        .await
        .unwrap();
    let mut got_1008 = false;
    while let Some(Ok(m)) = tokio::time::timeout(Duration::from_secs(3), c_roster.next()).await.unwrap() {
        if let TMsg::Close(Some(cf)) = m {
            assert_eq!(u16::from(cf.code), 1008);
            got_1008 = true;
            break;
        }
    }
    assert!(got_1008, "mode=roster 收到 pub 必须以 1008 关闭");

    drop((c_dev, c_web, c_roster));
    h.stop().await.unwrap();
}

/// TURN 名册查询（`docs/specs/hub-protocol.md` §8）与纯令牌空间隔离的回归：
/// - `member::Auth` 作为 TURN `MemberChecker` 放行 `Kind::Device` 与 `Kind::Node` 并签发 `kick`，严拒 `Kind::Web` 与外部指纹；
/// - 双模（`--token` + `--net`）下纯令牌连接仅可订阅 `<net>/sys/roster` 与读写 `<net>/sys/pair/…`，严禁越权读写 `<net>/n/…`。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn turn_checker_kinds_and_legacy_token_par2_isolation() {
    use futures_util::SinkExt;
    use pa_e2e::{Entry, Identity, Kind, RecoveryKey, Roster};
    use tokio::io::AsyncReadExt;

    let dir = crate::testutil::TempDir::new("pa-hub-token-iso");
    let dev = Identity::generate("dev1").unwrap();
    let node = Identity::generate("node1").unwrap();
    let web = Identity::generate("web1").unwrap();
    #[cfg(feature = "turn")]
    let outsider = Identity::generate("out1").unwrap();
    let rk = RecoveryKey::generate();
    let genesis = Entry::genesis(&dev, &rk, 1);
    let mut r = Roster::new(genesis.hash());
    r.apply(genesis.bytes()).unwrap();
    let add_node = r.new_add(&dev, node.member(Kind::Node), 2).unwrap();
    r.apply(add_node.bytes()).unwrap();
    let add_web = r.new_add(&dev, web.member(Kind::Web), 3).unwrap();
    r.apply(add_web.bytes()).unwrap();

    let net_hex = hex::encode(genesis.hash());
    let net_id = crate::space::NetGenesis(genesis.hash()).net_id();

    let cli = Cli::try_parse_from([
        "pa-hub",
        "serve",
        "--token",
        TOKEN,
        "--net",
        &net_hex,
        "--hub-id",
        "hub.iso.test",
        "--events",
        &dir.file("ev.jsonl"),
        "--hub-db",
        &dir.file("hub.db"),
    ])
    .unwrap();
    let a = Cmd::into_serve(cli.cmd);
    let (app, router) = build(&a).unwrap();
    app.member.as_ref().unwrap().prepare_all().await;
    let ln = listen("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let stop = CancellationToken::new();
    let shared_authed = linger::Pool::authed();
    tokio::spawn(run_http(
        ln,
        router,
        stop.clone(),
        None,
        LOCAL,
        linger_pools(&shared_authed, &LOCAL, &TaskTracker::new()),
        TaskTracker::new(),
    ));

    // POST 写入创世 + node + web
    let mut batch = Vec::new();
    batch.extend_from_slice(genesis.bytes());
    batch.extend_from_slice(add_node.bytes());
    batch.extend_from_slice(add_web.bytes());
    {
        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req =
            format!("POST /hub/roster?net={net_id} HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", batch.len());
        c.write_all(req.as_bytes()).await.unwrap();
        c.write_all(&batch).await.unwrap();
        let mut raw = Vec::new();
        c.read_to_end(&mut raw).await.unwrap();
        assert!(String::from_utf8_lossy(&raw).contains("ok 3 2 "));
    }

    // 1. TURN MemberChecker：Device 与 Node 放行且有 kick，Web 与外部人拒绝
    #[cfg(feature = "turn")]
    {
        use crate::turn::{MemberChecker, MemberStatus};
        let auth = app.member.as_ref().unwrap();
        let dev_u = format!("{net_id}.{}", dev.fpr().to_hex());
        let node_u = format!("{net_id}.{}", node.fpr().to_hex());
        let web_u = format!("{net_id}.{}", web.fpr().to_hex());
        let out_u = format!("{net_id}.{}", outsider.fpr().to_hex());
        assert_eq!(auth.check_turn_member(&dev_u), MemberStatus::Allowed);
        assert_eq!(auth.check_turn_member(&node_u), MemberStatus::Allowed);
        assert_eq!(auth.check_turn_member(&web_u), MemberStatus::Denied);
        assert_eq!(auth.check_turn_member(&out_u), MemberStatus::Denied);
        assert!(auth.turn_kick_token(&dev_u).is_some());
        assert!(auth.turn_kick_token(&node_u).is_some());
        assert!(auth.turn_kick_token(&web_u).is_none());
    }

    // 2. 纯令牌连接（Space::LegacyToken）：可订 <net>/sys/roster 并读写 <net>/sys/pair/p1；严禁读写 <net>/n/node1/chat
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut tok_ws, _) = tokio_tungstenite::client_async(format!("ws://{addr}/hub?k={TOKEN}"), tcp).await.unwrap();
    let roster_conv = format!("{net_id}/sys/roster");
    let pair_conv = format!("{net_id}/sys/pair/p1");
    let biz_conv = format!("{net_id}/n/node1/chat");
    tok_ws
        .send(TMsg::Text(
            serde_json::json!({"t": "hello", "cid": "joiner", "kind": "device", "subs": {roster_conv.clone(): 0, pair_conv.clone(): 0}})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    assert_eq!(next_json(&mut tok_ws).await["t"], "welcome");
    // 跳过 3 条历史名册推送
    for _ in 0..3 {
        let _ = next_json(&mut tok_ws).await;
    }
    // 写 <net>/sys/pair/p1 -> ack
    tok_ws
        .send(TMsg::Text(serde_json::json!({"t": "pub", "mid": "p1", "conv": pair_conv, "cseq": 1, "body": "QQ=="}).to_string().into()))
        .await
        .unwrap();
    assert_eq!(next_json(&mut tok_ws).await["t"], "ack");
    // 写 <net>/n/node1/chat -> nack bad
    tok_ws
        .send(TMsg::Text(serde_json::json!({"t": "pub", "mid": "b1", "conv": biz_conv, "cseq": 2, "body": "QQ=="}).to_string().into()))
        .await
        .unwrap();
    let mut got_nack = false;
    for _ in 0..4 {
        let v = next_json(&mut tok_ws).await;
        if v["t"] == "nack" {
            assert_eq!(v["why"], "bad");
            got_nack = true;
            break;
        }
    }
    assert!(got_nack, "纯令牌写 PAR2 业务会话必须 nack bad");
    // 订阅 <net>/n/node1/chat -> 1008 bad conv 关闭
    tok_ws.send(TMsg::Text(serde_json::json!({"t": "sub", "conv": biz_conv, "after": 0}).to_string().into())).await.unwrap();
    let mut got_1008 = false;
    while let Some(Ok(m)) = tokio::time::timeout(Duration::from_secs(3), tok_ws.next()).await.unwrap() {
        if let TMsg::Close(Some(cf)) = m {
            assert_eq!(u16::from(cf.code), 1008);
            got_1008 = true;
            break;
        }
    }
    assert!(got_1008, "纯令牌订阅 PAR2 业务会话必须 1008 关闭");

    drop(tok_ws);
    stop.cancel();
    let _ = app.hub.store().close().await;
}

/// 测试辅助：使用 `pa_e2e::Identity` 对 `pa/hub-auth/v2` 原文签名（与 `pa-hub` 验签口径一致：`AUTH_LABEL_V2 || 0x00 || transcript`）。
fn sign_ed25519_v2(id: &pa_e2e::Identity, tr: &[u8]) -> [u8; 64] {
    use ed25519_dalek::{Signer, SigningKey};
    let (sig_seed, _) = id.secret_bytes();
    let key = SigningKey::from_bytes(&sig_seed);
    let mut msg = Vec::with_capacity(pa_proto::auth::AUTH_LABEL_V2.len() + 1 + tr.len());
    msg.extend_from_slice(pa_proto::auth::AUTH_LABEL_V2.as_bytes());
    msg.push(0);
    msg.extend_from_slice(tr);
    key.sign(&msg).to_bytes()
}

async fn next_json(ws: &mut tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>) -> serde_json::Value {
    loop {
        match tokio::time::timeout(Duration::from_secs(5), ws.next()).await.expect("5 秒未收到下行") {
            Some(Ok(TMsg::Text(t))) => return serde_json::from_str(&t).unwrap(),
            Some(Ok(TMsg::Ping(_) | TMsg::Pong(_))) => continue,
            other => panic!("期望文本帧，收到 {other:?}"),
        }
    }
}

/// 辅助：发一次带可选头的 HTTP/1.1 请求（`Connection: close`），返回 `(status, lower_headers, body_text)`。
async fn http1_call(addr: SocketAddr, method: &str, path: &str, hdrs: &[(&str, &str)], body: &[u8]) -> (u16, String, String) {
    use tokio::io::AsyncReadExt;
    let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n", body.len());
    for (k, v) in hdrs {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("Connection: close\r\n\r\n");
    c.write_all(req.as_bytes()).await.unwrap();
    if !body.is_empty() {
        c.write_all(body).await.unwrap();
    }
    let mut raw = Vec::new();
    c.read_to_end(&mut raw).await.unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
    let code: u16 = head.split(' ').nth(1).unwrap().parse().unwrap();
    (code, head, String::from_utf8_lossy(&raw[split + 4..]).into_owned())
}

/// 回归：非 home 备 Hub 收到未认证抢跑的优先恢复条目绝不写 `roster_dead`（不锁死后续第 2、3 条的合法同步）；
/// 权威 home（`--net-home`）按预期持久化 `roster_dead` 并在重启后继续拒收已作废的恢复条目。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replica_priority_dead_does_not_brick_sync_and_home_persists_dead() {
    use pa_e2e::{Entry, Identity, Kind, RecoveryKey, Roster};

    let dev = Identity::generate("dev1").unwrap();
    let n1 = Identity::generate("node1").unwrap();
    let n2 = Identity::generate("node2").unwrap();
    let rk = RecoveryKey::generate();
    let e0 = Entry::genesis(&dev, &rk, 1);
    let mut r = Roster::new(e0.hash());
    r.apply(e0.bytes()).unwrap();
    let e1 = r.new_add(&dev, n1.member(Kind::Node), 2).unwrap();
    r.apply(e1.bytes()).unwrap();
    let h1 = r.head().unwrap();
    let e2 = r.new_add(&dev, n2.member(Kind::Node), 3).unwrap();
    r.apply(e2.bytes()).unwrap();
    // 基于第 1 条的名册头签发吊销第 2 条的优先恢复条目（在第 0–2 条上合法，在缺第 2 条的第 0–1 条上触发 RosterError::Dead(NotFound)）
    let e3 = r.new_revoke_at(h1, &rk, n2.fpr(), false, 4).unwrap();
    r.apply(e3.bytes()).unwrap();

    let net_hex = hex::encode(e0.hash());
    let net_id = crate::space::NetGenesis(e0.hash()).net_id();
    let post_path = format!("/hub/roster?net={net_id}");

    // 1. 备 Hub（默认 net_home = false）：先落第 0、1 条，攻击者抢跑 POST 第 3 条，随后正常同步第 2、3 条必须全部成功
    let dir_rep = crate::testutil::TempDir::new("pa-hub-replica");
    let mut opts_rep = embed::Options::new("", dir_rep.file("hub.db"), dir_rep.file("ev.jsonl"));
    opts_rep.nets = vec![net_hex.clone()];
    opts_rep.hub_id = "hub.replica.test".into();
    opts_rep.net_home = false;
    let h_rep = embed::start(opts_rep.clone()).await.unwrap();

    let mut init_batch = Vec::new();
    init_batch.extend_from_slice(e0.bytes());
    init_batch.extend_from_slice(e1.bytes());
    let (c, _, b) = http1_call(h_rep.addr(), "POST", &post_path, &[], &init_batch).await;
    assert_eq!(c, 200);
    assert!(b.starts_with("ok 2 1 "), "{b:?}");

    // 抢跑第 3 条：返回 no 0 0 1 <acc_1> rule，但绝不写入 roster_dead 或污染内存快照
    let (c, _, b) = http1_call(h_rep.addr(), "POST", &post_path, &[], e3.bytes()).await;
    assert_eq!(c, 200);
    assert!(b.starts_with("no 0 0 1 ") && b.trim_end().ends_with(" rule"), "抢跑应拒收：{b:?}");

    // 正常同步第 2、3 条：备 Hub 必须完整追平到 n=3
    let mut sync_batch = Vec::new();
    sync_batch.extend_from_slice(e2.bytes());
    sync_batch.extend_from_slice(e3.bytes());
    let (c, _, b) = http1_call(h_rep.addr(), "POST", &post_path, &[], &sync_batch).await;
    assert_eq!(c, 200);
    assert!(b.starts_with("ok 2 3 "), "备 Hub 合法同步第 2、3 条不得被抢跑锁死：{b:?}");
    h_rep.stop().await.unwrap();

    // 备 Hub 重启重放后头仍是 n=3
    let h_rep2 = embed::start(opts_rep).await.unwrap();
    let (c, _, b) = http1_call(h_rep2.addr(), "GET", &post_path, &[], &[]).await;
    assert_eq!(c, 200);
    assert!(b.starts_with("head 3 "), "备 Hub 重启后应保持 head 3：{b:?}");
    h_rep2.stop().await.unwrap();

    // 2. 权威 Home（net_home = true）：收到第 3 条时尚无第 2 条，判作废并落盘 roster_dead，后续补了第 2 条且重启后第 3 条仍永久拒收
    let dir_home = crate::testutil::TempDir::new("pa-hub-home");
    let mut opts_home = embed::Options::new("", dir_home.file("hub.db"), dir_home.file("ev.jsonl"));
    opts_home.nets = vec![net_hex];
    opts_home.hub_id = "hub.home.test".into();
    opts_home.net_home = true;
    let h_home = embed::start(opts_home.clone()).await.unwrap();

    let (c, _, b) = http1_call(h_home.addr(), "POST", &post_path, &[], &init_batch).await;
    assert!(c == 200 && b.starts_with("ok 2 1 "), "{b:?}");
    let (c, _, b) = http1_call(h_home.addr(), "POST", &post_path, &[], e3.bytes()).await;
    assert!(c == 200 && b.trim_end().ends_with(" rule"), "{b:?}");
    let (c, _, b) = http1_call(h_home.addr(), "POST", &post_path, &[], e2.bytes()).await;
    assert!(c == 200 && b.starts_with("ok 1 2 "), "{b:?}");
    h_home.stop().await.unwrap();

    let h_home2 = embed::start(opts_home).await.unwrap();
    let (c, _, b) = http1_call(h_home2.addr(), "POST", &post_path, &[], e3.bytes()).await;
    assert_eq!(c, 200);
    assert!(b.starts_with("no 0 0 2 ") && b.trim_end().ends_with(" rule"), "home 重启后应记得作废条目：{b:?}");
    h_home2.stop().await.unwrap();
}

/// 回归：`POST /hub/roster` 的不验签预检（错 `n`/错 `prev`/未知或非 Device 签名者）不消耗 `device_global`；
/// 伪造 `by = recovery_id` 触发独立 `recovery_global` `429` 且不饿死 `device_global`。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn roster_http_precheck_and_recovery_global_isolation() {
    use pa_e2e::{Entry, Identity, Kind, RecoveryKey, Roster};

    let dev = Identity::generate("dev1").unwrap();
    let n1 = Identity::generate("node1").unwrap();
    let n2 = Identity::generate("node2").unwrap();
    let n3 = Identity::generate("node3").unwrap();
    let outsider = Identity::generate("out1").unwrap();
    let rk = RecoveryKey::generate();
    let e0 = Entry::genesis(&dev, &rk, 1);
    let mut r = Roster::new(e0.hash());
    r.apply(e0.bytes()).unwrap();
    let e1 = r.new_add(&dev, n1.member(Kind::Node), 2).unwrap();
    r.apply(e1.bytes()).unwrap();
    let e2 = r.new_add(&dev, n2.member(Kind::Node), 3).unwrap();
    let mut r2 = r.clone();
    r2.apply(e2.bytes()).unwrap();
    let e3 = r2.new_add(&dev, n3.member(Kind::Node), 4).unwrap();

    let net_hex = hex::encode(e0.hash());
    let net_id = crate::space::NetGenesis(e0.hash()).net_id();
    let post_path = format!("/hub/roster?net={net_id}");

    let dir = crate::testutil::TempDir::new("pa-hub-roster-rate");
    let mut opts = embed::Options::new("", dir.file("hub.db"), dir.file("ev.jsonl"));
    opts.nets = vec![net_hex];
    opts.hub_id = "hub.rate.test".into();
    let h = embed::start(opts).await.unwrap();

    let mut init_batch = Vec::new();
    init_batch.extend_from_slice(e0.bytes());
    init_batch.extend_from_slice(e1.bytes());
    let (c, _, b) = http1_call(h.addr(), "POST", &post_path, &[], &init_batch).await;
    assert!(c == 200 && b.starts_with("ok 2 1 "), "{b:?}");

    // 1. 发 100 个不同来源的无效条目（超过 device_global 突发 80）：错 n、错 prev、未知/非 Device 签名者均须在预检被拒，不耗 device_global
    let template = e2.bytes().to_vec();
    let tlen = template.len();
    for k in 0..100u32 {
        let mut junk = template.clone();
        // 改 ts 保证不同 hash
        junk[41..49].copy_from_slice(&(1000i64 + k as i64).to_be_bytes());
        match k % 4 {
            0 => junk[4..8].copy_from_slice(&99u32.to_be_bytes()),              // 错 n
            1 => junk[8..40].fill(0xaa),                                        // 错 prev
            2 => junk[tlen - 97..tlen - 65].copy_from_slice(&outsider.fpr().0), // 未知签名者
            _ => junk[tlen - 97..tlen - 65].copy_from_slice(&n1.fpr().0),       // 非 Device 签名者
        }
        let ip = format!("10.0.0.{}", (k % 200) + 1);
        let (code, _, body) = http1_call(h.addr(), "POST", &post_path, &[("Cf-Connecting-Ip", &ip)], &junk).await;
        assert_eq!(code, 200, "预检失败不应扣光 device_global 返回 429：k={k} body={body:?}");
        assert!(body.starts_with("no 0 0 1 "), "{body:?}");
    }
    // 立刻用合法 device 条目 e2 提交，必须直接成功（证明 device_global 丝毫未损）
    let (c, _, b) = http1_call(h.addr(), "POST", &post_path, &[("Cf-Connecting-Ip", "10.0.9.1")], e2.bytes()).await;
    assert_eq!(c, 200, "{b:?}");
    assert!(b.starts_with("ok 1 2 "), "预检垃圾不得消耗 device_global：{b:?}");

    // 2. 伪造 24 个 by = recovery_id（合法 n=3 / prev=acc_2，坏签名）：受独立 recovery_global（burst 16）限流返回 429 + Retry-After
    let rec_id = r2.recovery_id();
    let t3 = e3.bytes().to_vec();
    let t3len = t3.len();
    let mut got_429 = 0usize;
    for k in 0..24u32 {
        let mut forged = t3.clone();
        forged[41..49].copy_from_slice(&(2000i64 + k as i64).to_be_bytes());
        forged[t3len - 97..t3len - 65].copy_from_slice(&rec_id);
        let ip = format!("10.0.1.{}", k + 1);
        let (code, head, body) = http1_call(h.addr(), "POST", &post_path, &[("Cf-Connecting-Ip", &ip)], &forged).await;
        if code == 429 {
            assert!(head.contains("retry-after:"), "429 应带 Retry-After：{head}");
            assert!(body.starts_with("rate "), "{body:?}");
            got_429 += 1;
        } else {
            assert_eq!(code, 200, "{body:?}");
            assert!(body.trim_end().ends_with(" sig"), "{body:?}");
        }
    }
    assert!(got_429 >= 6, "伪造 recovery_id 条目必须触发 recovery_global 429，实际 got_429={got_429}");

    // recovery_global 打满后，合法 device 条目 e3 仍不受影响
    let (c, _, b) = http1_call(h.addr(), "POST", &post_path, &[("Cf-Connecting-Ip", "10.0.9.2")], e3.bytes()).await;
    assert_eq!(c, 200, "{b:?}");
    assert!(b.starts_with("ok 1 3 "), "recovery_global 不得饿死 device_global：{b:?}");
    h.stop().await.unwrap();
}

/// 回归：HTTP/1.1 Keep-Alive 连接上先发一条已认证但未升级的 PAR2 `/relay` 或 `/hub` 请求（缺 `Upgrade` 回 400/426），
/// 随后同一 TCP 连接上的未认证请求绝不可继承 `ctl.authed() == true`（升级前绝不调用 `ctl.trusted()`）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keepalive_non_upgraded_par2_never_sticks_trusted() {
    use axum::extract::Extension;
    use axum::routing::get;
    use pa_e2e::{Entry, Identity, RecoveryKey};
    use pa_proto::auth::{self as proto, PurposeV2};
    use tokio::io::AsyncReadExt;

    let dir = crate::testutil::TempDir::new("pa-hub-keepalive");
    let dev = Identity::generate("dev1").unwrap();
    let rk = RecoveryKey::generate();
    let e0 = Entry::genesis(&dev, &rk, 1);
    let net_hex = hex::encode(e0.hash());
    let gen_id = pa_proto::id::NetGenesis(e0.hash());
    let net_id = gen_id.net_id();

    let cli = Cli::try_parse_from([
        "pa-hub",
        "serve",
        "--net",
        &net_hex,
        "--hub-id",
        "hub.ka.test",
        "--events",
        &dir.file("ev.jsonl"),
        "--hub-db",
        &dir.file("hub.db"),
    ])
    .unwrap();
    let a = Cmd::into_serve(cli.cmd);
    let (app, _) = build(&a).unwrap();
    app.member.as_ref().unwrap().prepare_all().await;

    let extra = axum::Router::new().route(
        "/_test/authed",
        get(|Extension(ing): Extension<ingress::Ingress>| async move { if ing.ctl.authed() { "true" } else { "false" } }),
    );
    let router = ingress::router_with_extra(app.clone(), extra);
    let ln = listen("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let stop = CancellationToken::new();
    let shared_authed = linger::Pool::authed();
    tokio::spawn(run_http(
        ln,
        router,
        stop.clone(),
        None,
        LOCAL,
        linger_pools(&shared_authed, &LOCAL, &TaskTracker::new()),
        TaskTracker::new(),
    ));

    // 先写入创世名册
    let (c, _, b) = http1_call(addr, "POST", &format!("/hub/roster?net={net_id}"), &[], e0.bytes()).await;
    assert!(c == 200 && b.starts_with("ok 1 0 "), "{b:?}");

    // 取挑战
    let (c, _, b) = http1_call(addr, "GET", &format!("/hub?net={net_id}&fpr={}", dev.fpr().to_hex()), &[], &[]).await;
    assert_eq!(c, 401, "{b:?}");
    let chal = proto::parse_chal(b.trim()).unwrap();

    // 构造合法签名但不带 Upgrade: websocket 头的 /relay 与 /hub 请求，在同一 Keep-Alive TCP 连接上紧接未认证 /_test/authed
    let rid = [0x33u8; 16];
    let jh = pa_proto::relay::jh(&[0x44u8; 16]);
    let cn1: [u8; 16] = rand::random();
    let tr1 = proto::transcript_v2(
        &gen_id,
        "hub.ka.test",
        &chal,
        &cn1,
        &dev.fpr().0,
        &PurposeV2::Relay { rid: &rid, role: pa_proto::relay::Role::Initiator, jh: &jh },
    );
    let q1 = proto::query(&dev.fpr().0, &chal, &cn1, &sign_ed25519_v2(&dev, &tr1));
    let relay_path = format!("/relay?net={net_id}&r={}&role=i&jh={}&{q1}", hex::encode(rid), hex::encode(jh));

    let cn2: [u8; 16] = rand::random();
    let tr2 = proto::transcript_v2(&gen_id, "hub.ka.test", &chal, &cn2, &dev.fpr().0, &PurposeV2::Hub);
    let q2 = proto::query(&dev.fpr().0, &chal, &cn2, &sign_ed25519_v2(&dev, &tr2));
    let hub_path = format!("/hub?net={net_id}&{q2}");

    for auth_path in [relay_path, hub_path] {
        let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req1 = format!("GET {auth_path} HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n");
        tcp.write_all(req1.as_bytes()).await.unwrap();
        // 读第一条 HTTP 响应（未带 Upgrade -> 400/426，保留 Keep-Alive）
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(3), tcp.read(&mut buf)).await.unwrap().unwrap();
        let r1 = String::from_utf8_lossy(&buf[..n]);
        assert!(r1.starts_with("HTTP/1.1 400 ") || r1.starts_with("HTTP/1.1 426 "), "应走完鉴权后在升级阶段拒收：{r1:?}");

        // 同一 Keep-Alive TCP 连接紧跟一条未认证请求：ctl.authed() 必须回落为 false
        let req2 = "GET /_test/authed HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
        tcp.write_all(req2.as_bytes()).await.unwrap();
        let mut raw2 = Vec::new();
        tcp.read_to_end(&mut raw2).await.unwrap();
        let text2 = String::from_utf8_lossy(&raw2);
        let (_, body2) = text2.split_once("\r\n\r\n").unwrap();
        assert_eq!(body2, "false", "Keep-Alive 下未认证请求绝不可继承前一条已认证非升级请求的 trusted 状态：{auth_path}");
    }

    stop.cancel();
    let _ = app.hub.store().close().await;
}

/// 回归：
/// - 未知 `?net=` 在 `/hub` 和 `/relay` 上先于第 4 步参数校验直接返回 `403 forbidden`（不泄漏 `400`）；
/// - PAR2 `/relay` 无参数时先走 Tier 1 来源桶（超限 `503 rate`）并返回 `403 auth member`（不泄漏 `400`）；
/// - 双模（`--token` + `--net`，无 `--roster-conv`）带 `k=...&fpr=...` 路由至唯一 PAR2 网完成 v2 认证，绝不静默降级为纯令牌。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ingress_order_and_dual_mode_fpr_routing() {
    use futures_util::SinkExt;
    use pa_e2e::{Entry, Identity, RecoveryKey};
    use pa_proto::auth::{self as proto, PurposeV2};

    let dir = crate::testutil::TempDir::new("pa-hub-ingress-order");
    let dev = Identity::generate("dev1").unwrap();
    let rk = RecoveryKey::generate();
    let e0 = Entry::genesis(&dev, &rk, 1);
    let net_hex = hex::encode(e0.hash());
    let gen_id = pa_proto::id::NetGenesis(e0.hash());
    let net_id = gen_id.net_id();

    let mut opts = embed::Options::new(TOKEN, dir.file("hub.db"), dir.file("ev.jsonl"));
    opts.nets = vec![net_hex];
    opts.hub_id = "hub.dual.test".into();
    let h = embed::start(opts).await.unwrap();
    let addr = h.addr();

    let (c, _, b) = http1_call(addr, "POST", &format!("/hub/roster?net={net_id}"), &[], e0.bytes()).await;
    assert!(c == 200 && b.starts_with("ok 1 0 "), "{b:?}");

    // 1. 未知 ?net= 在 /hub（带坏 mode）与 /relay（缺 r/role）上都必须先返回 403 forbidden，而非 400
    let (c, _, _) = http1_call(addr, "GET", "/hub?net=deadbeef00000000&mode=bad", &[], &[]).await;
    assert_eq!(c, 403, "未知 net 必须先于参数 400 回 403");
    let (c, _, _) = http1_call(addr, "GET", "/relay?net=deadbeef00000000", &[], &[]).await;
    assert_eq!(c, 403, "未知 net 在 /relay 必须先于参数 400 回 403");

    // 2. PAR2 /relay 无参数（未带 k= 且未带 fpr=）：必须过 Tier 1 来源桶（60 突发后 503 rate）且先回 403 auth member，不回 400
    let mut got_403 = 0usize;
    let mut got_503_rate = 0usize;
    for _ in 0..70 {
        let (c, _, b) = http1_call(addr, "GET", "/relay", &[("Cf-Connecting-Ip", "10.9.8.7")], &[]).await;
        match c {
            403 => {
                assert_eq!(b.trim(), "auth member");
                got_403 += 1;
            }
            503 => {
                assert_eq!(b.trim(), "rate");
                got_503_rate += 1;
            }
            other => panic!("PAR2 /relay 无参数不应回 {other}（{b:?}）"),
        }
    }
    assert!(got_403 >= 50 && got_503_rate >= 5, "应先回 403 auth member 再触发 Tier 1 503 rate：{got_403}/{got_503_rate}");

    // 3. 双模（--token + --net，无 --roster-conv）带 k=<TOKEN>&fpr=<dev>（无 net=）：须路由进 PAR2 v2 认证，而非静默降级纯令牌
    let (c, _, b) = http1_call(addr, "GET", &format!("/hub?k={TOKEN}&fpr={}", dev.fpr().to_hex()), &[], &[]).await;
    assert_eq!(c, 401, "双模 k=&fpr= 应进 PAR2 挑战 401：{b:?}");
    let chal = proto::parse_chal(b.trim()).unwrap();

    let cn: [u8; 16] = rand::random();
    let tr = proto::transcript_v2(&gen_id, "hub.dual.test", &chal, &cn, &dev.fpr().0, &PurposeV2::Hub);
    let q = proto::query(&dev.fpr().0, &chal, &cn, &sign_ed25519_v2(&dev, &tr));
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut ws, _) = tokio_tungstenite::client_async(format!("ws://{addr}/hub?k={TOKEN}&{q}"), tcp).await.unwrap();
    let biz_conv = format!("{net_id}/n/dev1/chat");
    ws.send(TMsg::Text(
        serde_json::json!({"t": "hello", "cid": "dev1", "kind": "device", "subs": {biz_conv.clone(): 0}}).to_string().into(),
    ))
    .await
    .unwrap();
    let w = next_json(&mut ws).await;
    assert_eq!(w["t"], "welcome", "双模 k=&fpr= 认证通过后应落入 Space::Net 并允许订阅业务会话：{w}");

    // 双模 k=<TOKEN>&mode=roster&fpr=<dev> 同样应通过 PurposeV2::HubRoster 进入独立 32 槽池
    let cn_r: [u8; 16] = rand::random();
    let tr_r = proto::transcript_v2(&gen_id, "hub.dual.test", &chal, &cn_r, &dev.fpr().0, &PurposeV2::HubRoster);
    let q_r = proto::query(&dev.fpr().0, &chal, &cn_r, &sign_ed25519_v2(&dev, &tr_r));
    let tcp_r = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut ws_r, _) = tokio_tungstenite::client_async(format!("ws://{addr}/hub?k={TOKEN}&mode=roster&{q_r}"), tcp_r).await.unwrap();
    let roster_conv = format!("{net_id}/sys/roster");
    ws_r.send(TMsg::Text(serde_json::json!({"t": "hello", "cid": "dev1", "kind": "device", "subs": {roster_conv: 0}}).to_string().into()))
        .await
        .unwrap();
    assert_eq!(next_json(&mut ws_r).await["t"], "welcome");

    drop((ws, ws_r));
    h.stop().await.unwrap();
}

#[test]
fn run_from_args_handles_version_and_invalid_args() {
    assert_eq!(crate::run_from_args(["pa-hub", "--version"]), std::process::ExitCode::SUCCESS);
    assert_ne!(crate::run_from_args(["pa-hub", "serve", "--listen", "not-an-addr"]), std::process::ExitCode::SUCCESS);
}

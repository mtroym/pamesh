//! 进程内起一个 pa-hub，给别的 crate 的测试用（比如客户端库对着真的 Hub 跑）。
//!
//! 和 `pa-hub serve` 走同一条路：`app::build_tuned` 建 App 和路由，`server::serve_on_ready` 跑监听、停机。
//! 保持公共 API 完全向下兼容，同时可选启用 `--admin-listen`、`--net`、静态 TLS 热重载与黑盒 STUN/TURN。

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::task::JoinHandle;

pub use crate::relay::Cfg as RelayCfg;

/// 进程内 Hub 的黑盒自升级选项（供集成测试验证后台自升级、管理口 `/hub/upgrade` 与优雅 `1001` 停机）。
#[cfg(feature = "auto-upgrade")]
#[derive(Clone, Debug)]
pub struct AutoUpgradeOptions {
    pub manifest_url: String,
    pub pubkey_hex: String,
    pub state_dir: PathBuf,
    pub target_exe: Option<PathBuf>,
    pub target_triple: Option<String>,
    pub check_interval: Duration,
    pub allow_insecure_loopback_http: bool,
}

/// 进程内 Hub 的黑盒 TURN 启停选项（仅供 `pa-interop-tests` 等外部黑盒测试使用，不暴露内部 `turn` 模块）。
#[cfg(feature = "turn")]
#[derive(Clone, Debug)]
pub struct TurnOptions {
    /// 监听地址（`IPv4:端口`，支持 `:0` 分配随机端口）
    pub listen: Vec<String>,
    /// 中继端口段（UDP 闭区间），如 `"20000-20031"`
    pub relay_ports: String,
    /// 本机公网 IPv4（写进 `XOR-RELAYED-ADDRESS`）
    pub public_ip: String,
    /// TURN realm（默认 `"pa-hub"`）
    pub realm: String,
    /// 共享密钥文件路径（权限 0600，去掉空白后 ≥ 16 字节）
    pub secret_file: PathBuf,
    /// 每个成员并发分配上限
    pub user_quota: u32,
    /// 全局并发分配上限
    pub total_quota: u32,
    /// 可选覆盖 NONCE 有效期（`None` 用线上默认 600 秒）
    pub nonce_life: Option<Duration>,
}

/// 进程内 Hub 启动后绑定的可选子服务地址（管理口 / 直连 TLS / STUN / TURN）。
pub(crate) struct BoundAddrs {
    pub(crate) admin: Option<SocketAddr>,
    #[cfg(feature = "direct-tls")]
    pub(crate) direct: Option<SocketAddr>,
    #[cfg(feature = "stun")]
    pub(crate) stun: Vec<SocketAddr>,
    #[cfg(feature = "turn")]
    pub(crate) turn_udp: Vec<SocketAddr>,
    #[cfg(feature = "turn")]
    pub(crate) turn_tcp: Vec<SocketAddr>,
}

/// 进程内 Hub 的参数。`new` 给的都是线上的默认值，测试按需改。
#[derive(Clone)]
pub struct Options {
    /// 访问令牌（URL 参数 `k`），至少 16 个字符（纯 `--net` PAR2 模式可为空）
    pub token: String,
    /// 消息库（SQLite）；同一个库停了再起，就是「Hub 重启」
    pub hub_db: PathBuf,
    /// 事件日志（JSONL，追加写）
    pub events: PathBuf,
    /// 监听地址，默认 `127.0.0.1:0`（强制回环字面量）
    pub listen: String,
    /// 独立管理口地址（强制回环字面量，默认空 = 不开）；开启时须填 `admin_token`
    pub admin_listen: String,
    /// 独立管理口运维令牌（≥ 16 字节，`Authorization: Bearer`）
    pub admin_token: String,
    /// `--max-conns`
    pub max_conns: i64,
    /// `--origins`（逗号分隔；默认空：放行没有 Origin 头的请求和同源请求，同源靠 Host 头判断）
    pub origins: String,
    /// 停机时 1001 握手最多等多久（线上 3 秒）
    pub shutdown_close: Duration,
    /// 之后等连接都退出最多多久（线上 3 秒）
    pub conn_exit: Duration,
    /// 关库以后等 linger 最多多久（线上 3 秒）
    pub shutdown_linger: Duration,
    /// Relay 的时间常数和名额（线上是 `RelayCfg::DEFAULT`）
    pub relay: RelayCfg,
    /// PAR1 成员认证参数（默认空 = 不开）
    pub roster_conv: String,
    pub roster_genesis: String,
    pub hub_id: String,
    /// PAR2 网络创世哈希列表（当前最多 1 个，需配合 `hub_id`）
    pub nets: Vec<String>,
    /// 是否作为 `--net` 权威 home（仅 home 持久化 `roster_dead`，默认 false 即普通/备 Hub）
    pub net_home: bool,
    /// 开了成员认证时，纯令牌 `/hub` 连接上限（`--token-max-conns`）
    pub token_max_conns: Option<usize>,
    /// 成员认证的挑战轮换周期（线上 60 秒）
    pub chal_rotate: Duration,
    /// PAR1 查不到成员时最多等多久（线上 200 毫秒）
    pub auth_wait: Duration,
    /// 启动开监听前最多花多久预读名册（线上 2 秒）
    pub prepare_wait: Duration,
    /// 可选静态 TLS 直连口（默认空 = 不开）
    #[cfg(feature = "direct-tls")]
    pub direct_listen: String,
    #[cfg(feature = "direct-tls")]
    pub tls_cert_file: Option<PathBuf>,
    #[cfg(feature = "direct-tls")]
    pub tls_key_file: Option<PathBuf>,
    #[cfg(feature = "direct-tls")]
    pub tls_reload_poll: Duration,
    /// STUN 监听地址（逗号分隔 `IP:端口`，默认空 = 不开）
    #[cfg(feature = "stun")]
    pub stun_listen: String,
    /// 黑盒 TURN 选项（默认 `None` = 不开）
    #[cfg(feature = "turn")]
    pub turn: Option<TurnOptions>,
    /// 可选后台签名自升级配置（默认 `None` = 不开）
    #[cfg(feature = "auto-upgrade")]
    pub auto_upgrade: Option<AutoUpgradeOptions>,
    /// 单测钩子：读名册每页之前睡多久
    #[cfg(test)]
    pub(crate) page_delay: Duration,
}

impl Options {
    pub fn new(token: impl Into<String>, hub_db: impl Into<PathBuf>, events: impl Into<PathBuf>) -> Options {
        let t = crate::app::Tuning::DEFAULT;
        Options {
            token: token.into(),
            hub_db: hub_db.into(),
            events: events.into(),
            listen: "127.0.0.1:0".into(),
            admin_listen: String::new(),
            admin_token: String::new(),
            max_conns: crate::budget::MAX_CONNS,
            origins: String::new(),
            shutdown_close: t.shutdown_close,
            conn_exit: t.conn_exit,
            shutdown_linger: t.shutdown_linger,
            relay: t.relay,
            roster_conv: String::new(),
            roster_genesis: String::new(),
            hub_id: String::new(),
            nets: Vec::new(),
            net_home: false,
            token_max_conns: None,
            chal_rotate: t.member.chal_rotate,
            auth_wait: t.member.read_wait,
            prepare_wait: t.member.prepare_wait,
            #[cfg(feature = "direct-tls")]
            direct_listen: String::new(),
            #[cfg(feature = "direct-tls")]
            tls_cert_file: None,
            #[cfg(feature = "direct-tls")]
            tls_key_file: None,
            #[cfg(feature = "direct-tls")]
            tls_reload_poll: crate::direct::STATIC_RELOAD_POLL,
            #[cfg(feature = "stun")]
            stun_listen: String::new(),
            #[cfg(feature = "turn")]
            turn: None,
            #[cfg(feature = "auto-upgrade")]
            auto_upgrade: None,
            #[cfg(test)]
            page_delay: t.member.page_delay,
        }
    }
}

impl std::fmt::Debug for Options {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Options {
            token: _,
            hub_db,
            events,
            listen,
            admin_listen,
            admin_token: _,
            max_conns,
            origins,
            shutdown_close,
            conn_exit,
            shutdown_linger,
            relay,
            roster_conv,
            roster_genesis,
            hub_id,
            nets,
            net_home,
            token_max_conns,
            chal_rotate,
            auth_wait,
            prepare_wait,
            #[cfg(feature = "direct-tls")]
            direct_listen,
            #[cfg(feature = "direct-tls")]
            tls_cert_file,
            #[cfg(feature = "direct-tls")]
            tls_key_file,
            #[cfg(feature = "direct-tls")]
            tls_reload_poll,
            #[cfg(feature = "stun")]
            stun_listen,
            #[cfg(feature = "turn")]
            turn,
            #[cfg(feature = "auto-upgrade")]
            auto_upgrade,
            #[cfg(test)]
                page_delay: _,
        } = self;
        let mut ds = f.debug_struct("Options");
        ds.field("token", &"***")
            .field("admin_token", &"***")
            .field("hub_db", hub_db)
            .field("events", events)
            .field("listen", listen)
            .field("admin_listen", admin_listen)
            .field("max_conns", max_conns)
            .field("origins", origins)
            .field("shutdown_close", shutdown_close)
            .field("conn_exit", conn_exit)
            .field("shutdown_linger", shutdown_linger)
            .field("relay", relay)
            .field("roster_conv", roster_conv)
            .field("roster_genesis", roster_genesis)
            .field("hub_id", hub_id)
            .field("nets", nets)
            .field("net_home", net_home)
            .field("token_max_conns", token_max_conns)
            .field("chal_rotate", chal_rotate)
            .field("auth_wait", auth_wait)
            .field("prepare_wait", prepare_wait);
        #[cfg(feature = "direct-tls")]
        ds.field("direct_listen", direct_listen)
            .field("tls_cert_file", tls_cert_file)
            .field("tls_key_file", tls_key_file)
            .field("tls_reload_poll", tls_reload_poll);
        #[cfg(feature = "stun")]
        ds.field("stun_listen", stun_listen);
        #[cfg(feature = "turn")]
        ds.field("turn", turn);
        #[cfg(feature = "auto-upgrade")]
        ds.field("auto_upgrade", auto_upgrade);
        ds.finish()
    }
}

/// 一个在跑的进程内 Hub。丢掉时也会停（在后台，不等）。
pub struct Running {
    addr: SocketAddr,
    admin_addr: Option<SocketAddr>,
    #[cfg(feature = "direct-tls")]
    direct_addr: Option<SocketAddr>,
    #[cfg(feature = "stun")]
    stun_addrs: Vec<SocketAddr>,
    #[cfg(feature = "turn")]
    turn_udp_addrs: Vec<SocketAddr>,
    #[cfg(feature = "turn")]
    turn_tcp_addrs: Vec<SocketAddr>,
    quit: Option<oneshot::Sender<()>>,
    done: Option<JoinHandle<Result<(), String>>>,
    #[cfg(test)]
    pub(crate) member: Option<std::sync::Arc<crate::member::Auth>>,
}

impl Running {
    /// 本机监听的地址：客户端连 `ws://<addr>/hub?k=<令牌>`。
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// 独立管理口实际绑定的地址（开启 `admin_listen` 时非 `None`）。
    pub fn admin_addr(&self) -> Option<SocketAddr> {
        self.admin_addr
    }

    /// 直连 TLS 入口实际绑定的地址（开启 `direct_listen` 时非 `None`）。
    #[cfg(feature = "direct-tls")]
    pub fn direct_addr(&self) -> Option<SocketAddr> {
        self.direct_addr
    }

    /// 实际绑定的 STUN 监听地址列表。
    #[cfg(feature = "stun")]
    pub fn stun_addrs(&self) -> &[SocketAddr] {
        &self.stun_addrs
    }

    /// 实际绑定的 TURN UDP 监听地址列表。
    #[cfg(feature = "turn")]
    pub fn turn_udp_addrs(&self) -> &[SocketAddr] {
        &self.turn_udp_addrs
    }

    /// 实际绑定的 TURN TCP 监听地址列表。
    #[cfg(feature = "turn")]
    pub fn turn_tcp_addrs(&self) -> &[SocketAddr] {
        &self.turn_tcp_addrs
    }

    /// 停机，和线上收到 SIGTERM 一样，等它做完（库已经关了）才返回。
    pub async fn stop(mut self) -> Result<(), String> {
        if let Some(q) = self.quit.take() {
            let _ = q.send(());
        }
        match self.done.take() {
            Some(h) => h.await.map_err(|e| format!("pa-hub 任务：{e}"))?,
            None => Ok(()),
        }
    }

    /// 等待进程内 Hub 自行优雅退出（如自升级触发重启），期间保持外部停机通道不提前触发。
    pub async fn wait_exit(mut self) -> Result<(), String> {
        let _keep_quit = self.quit.take();
        match self.done.take() {
            Some(h) => h.await.map_err(|e| format!("pa-hub 任务：{e}"))?,
            None => Ok(()),
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(q) = self.quit.take() {
            let _ = q.send(());
        }
    }
}

/// 在当前的 tokio runtime 上起一个 Hub：打开库和事件日志、绑好监听才返回（返回时已经能连）。
pub async fn start(o: Options) -> Result<Running, String> {
    #[cfg(feature = "turn")]
    let (turn_args, turn_nonce_life) = match o.turn {
        Some(t) => (
            crate::turn::TurnArgs {
                listen: t.listen,
                relay_ports: t.relay_ports,
                public_ip: t.public_ip,
                realm: t.realm,
                secret_file: t.secret_file.to_string_lossy().into_owned(),
                user_quota: t.user_quota,
                total_quota: t.total_quota,
                max_bps: crate::turn::MAX_BPS,
                user_bps: crate::turn::USER_BPS,
                bps_capacity: crate::turn::BPS_CAPACITY,
                max_lifetime: crate::turn::MAX_LIFETIME,
            },
            t.nonce_life,
        ),
        None => (crate::turn::TurnArgs::default(), None),
    };
    #[cfg(feature = "turn")]
    let turn_cred_max_ttl = (o.roster_conv.is_empty() && o.nets.is_empty()).then_some(Duration::from_secs(48 * 3600));
    #[cfg(feature = "auto-upgrade")]
    let (auto_upgrade_args, upgrade_target_exe, upgrade_target_triple) = match o.auto_upgrade {
        Some(u) => (
            crate::upgrade::AutoUpgradeArgs {
                auto_upgrade_manifest: Some(u.manifest_url),
                auto_upgrade_pubkey: Some(u.pubkey_hex),
                auto_upgrade_pubkey_file: None,
                auto_upgrade_channel: None,
                auto_upgrade_interval: humantime::format_duration(u.check_interval).to_string(),
                auto_upgrade_state_dir: Some(u.state_dir),
                auto_upgrade_allow_insecure_http: u.allow_insecure_loopback_http,
            },
            u.target_exe,
            u.target_triple,
        ),
        None => (crate::upgrade::AutoUpgradeArgs::default(), None, None),
    };
    let a = crate::cli::ServeArgs {
        listen: o.listen.clone(),
        admin_listen: o.admin_listen,
        admin_token: o.admin_token,
        admin_token_file: String::new(),
        token: o.token,
        token_file: String::new(),
        events: o.events.to_string_lossy().into_owned(),
        origins: o.origins,
        max_conns: o.max_conns,
        #[cfg(feature = "direct-tls")]
        direct_listen: o.direct_listen,
        #[cfg(feature = "direct-tls")]
        tls_cert_file: o.tls_cert_file.map(|p| p.to_string_lossy().into_owned()).unwrap_or_default(),
        #[cfg(feature = "direct-tls")]
        tls_key_file: o.tls_key_file.map(|p| p.to_string_lossy().into_owned()).unwrap_or_default(),
        #[cfg(feature = "direct-tls")]
        acme_host: String::new(),
        #[cfg(feature = "direct-tls")]
        acme_http: String::new(),
        #[cfg(feature = "direct-tls")]
        acme_cache: String::new(),
        #[cfg(feature = "direct-tls")]
        acme_directory: String::new(),
        hub_db: o.hub_db.to_string_lossy().into_owned(),
        #[cfg(feature = "stun")]
        stun_listen: o.stun_listen,
        nets: o.nets,
        net_home: o.net_home,
        roster_conv: o.roster_conv,
        roster_genesis: o.roster_genesis,
        hub_id: o.hub_id,
        token_max_conns: o.token_max_conns,
        relay_token_conns: None,
        relay_token_pairs: None,
        #[cfg(feature = "turn")]
        turn: turn_args,
        #[cfg(feature = "auto-upgrade")]
        auto_upgrade: auto_upgrade_args,
    };
    a.validate()?;
    let tuning = crate::app::Tuning {
        shutdown_close: o.shutdown_close,
        conn_exit: o.conn_exit,
        shutdown_linger: o.shutdown_linger,
        relay: o.relay,
        member: crate::member::Times {
            chal_rotate: o.chal_rotate,
            read_wait: o.auth_wait,
            prepare_wait: o.prepare_wait,
            #[cfg(test)]
            page_delay: o.page_delay,
        },
        #[cfg(feature = "turn")]
        turn_nonce_life,
        #[cfg(feature = "turn")]
        turn_cred_max_ttl,
        #[cfg(feature = "direct-tls")]
        tls_reload_poll: o.tls_reload_poll,
        #[cfg(feature = "auto-upgrade")]
        upgrade_target_exe,
        #[cfg(feature = "auto-upgrade")]
        upgrade_target_triple,
    };
    let (app, router) = crate::app::build_tuned(&a, tuning)?;
    crate::app::prepare(&app).await;
    #[cfg(test)]
    let member = app.member.clone();
    let ln = crate::sock::listen_loopback("--listen", &a.listen)?;
    let addr = ln.local_addr().map_err(|e| e.to_string())?;
    let (quit, rx) = oneshot::channel::<()>();
    let (ready_tx, ready_rx) = oneshot::channel::<BoundAddrs>();
    let done = tokio::spawn(async move {
        crate::server::serve_on_ready(
            &a,
            app,
            router,
            ln,
            async {
                let _ = rx.await;
            },
            Some(ready_tx),
        )
        .await
    });
    let bound = match ready_rx.await {
        Ok(b) => b,
        Err(_) => {
            return match done.await {
                Ok(Err(e)) => Err(e),
                Ok(Ok(())) => Err("pa-hub 未就绪即退出".into()),
                Err(e) => Err(format!("pa-hub 任务：{e}")),
            };
        }
    };
    Ok(Running {
        addr,
        admin_addr: bound.admin,
        #[cfg(feature = "direct-tls")]
        direct_addr: bound.direct,
        #[cfg(feature = "stun")]
        stun_addrs: bound.stun,
        #[cfg(feature = "turn")]
        turn_udp_addrs: bound.turn_udp,
        #[cfg(feature = "turn")]
        turn_tcp_addrs: bound.turn_tcp,
        quit: Some(quit),
        done: Some(done),
        #[cfg(test)]
        member,
    })
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    use super::*;

    const TOKEN: &str = "embed-test-token-0123";

    type Ws = tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>;

    async fn hello(addr: SocketAddr) -> Ws {
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut c, _) = tokio_tungstenite::client_async(format!("ws://{addr}/hub?k={TOKEN}"), tcp).await.unwrap();
        c.send(Message::Text(r#"{"t":"hello","cid":"embed","kind":"node","subs":{"c":0}}"#.into())).await.unwrap();
        c
    }

    async fn next_json(c: &mut Ws) -> serde_json::Value {
        loop {
            match tokio::time::timeout(Duration::from_secs(5), c.next()).await.unwrap().unwrap().unwrap() {
                Message::Text(t) => return serde_json::from_str(&t).unwrap(),
                Message::Close(f) => return serde_json::json!({"close": f.map(|f| (u16::from(f.code), f.reason.to_string()))}),
                _ => {}
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn start_stop_restart_same_addr() {
        let dir = crate::testutil::TempDir::new("pa-hub-embed-test");
        let mut o = Options::new(TOKEN, dir.file("hub.db"), dir.file("ev.jsonl"));
        o.shutdown_close = Duration::from_millis(300);
        o.conn_exit = Duration::from_millis(300);
        o.shutdown_linger = Duration::from_millis(300);
        assert!(start(Options { token: "short".into(), ..o.clone() }).await.is_err(), "短令牌应该起不来");
        let h = start(o.clone()).await.unwrap();
        let addr = h.addr();
        let mut c = hello(addr).await;
        assert_eq!(next_json(&mut c).await["t"], "welcome");
        c.send(Message::Text(r#"{"t":"pub","mid":"m1","cseq":1,"conv":"c","body":"aGk="}"#.into())).await.unwrap();
        while next_json(&mut c).await["t"] != "ack" {}
        let t0 = Instant::now();
        let stopping = tokio::spawn(h.stop());
        let mut got = next_json(&mut c).await;
        while got["t"] == "msg" {
            got = next_json(&mut c).await;
        }
        assert_eq!(got["close"], serde_json::json!([1001, "hub restart"]));
        drop(c);
        stopping.await.unwrap().unwrap();
        assert!(t0.elapsed() < Duration::from_secs(2), "停机用了 {:?}", t0.elapsed());
        let h = start(Options { listen: addr.to_string(), ..o }).await.unwrap();
        assert_eq!(h.addr(), addr);
        let mut c = hello(addr).await;
        let w = next_json(&mut c).await;
        assert_eq!((w["t"].as_str(), w["last_cseq"].as_i64(), w["heads"]["c"].as_i64()), (Some("welcome"), Some(1), Some(1)));
        drop(c);
        h.stop().await.unwrap();
    }

    #[test]
    fn options_debug_redacts_token() {
        let mut o = Options::new(TOKEN, "/tmp/hub.db", "/tmp/ev.jsonl");
        o.admin_token = "admin-secret-token-9876".into();
        for s in [format!("{o:?}"), format!("{o:#?}")] {
            assert!(!s.contains(TOKEN), "Debug 打出了令牌明文：{s}");
            assert!(!s.contains("admin-secret-token-9876"), "Debug 打出了运维令牌明文：{s}");
            assert!(s.contains("***") && s.contains("hub.db"), "{s}");
        }
    }
}

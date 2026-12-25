//! 监听调度、HTTP/1.1 连接循环、写停滞看守、直连 TLS（静态热重载 / ACME）与独立管理口启动。

use std::future::Future;
#[cfg(feature = "direct-tls")]
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::Request;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tower::ServiceExt;

#[cfg(feature = "direct-tls")]
use crate::budget::{ACME, PUBLIC, TLS_SEND_BUF};
use crate::budget::{ADMIN, HEADER_TIMEOUT, LOCAL, ListenCfg, MAX_HTTP_BUF, MAX_UNUPGRADED_LIFE, RT_DROP};
use crate::cli::ServeArgs;
use crate::embed::BoundAddrs;
#[cfg(feature = "direct-tls")]
use crate::events::Events;
#[cfg(feature = "direct-tls")]
use crate::fields;
use crate::ingress::{self, Ingress, Sources, source_key};
use crate::{app, linger, sock};

#[cfg(feature = "direct-tls")]
pub(crate) type OptTls = Option<tokio_rustls::TlsAcceptor>;
#[cfg(not(feature = "direct-tls"))]
pub(crate) type OptTls = Option<()>;

pub(crate) async fn wait_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).expect("SIGTERM");
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}

/// `pa-hub serve` 顶层入口：校验参数、构建 `App`、预读名册、绑定强制回环监听并运行到退出。
pub(crate) async fn serve(a: ServeArgs) -> Result<(), String> {
    a.validate()?;
    #[cfg(feature = "turn")]
    let turn_cfg = a.turn.config()?;
    let (app_st, router) = app::build(&a)?;
    app::prepare(&app_st).await;
    app_st.ev.log(
        "start",
        app::start_event_fields(
            &a,
            #[cfg(feature = "turn")]
            turn_cfg.as_ref(),
        ),
    );
    let ln = sock::listen_loopback("--listen", &a.listen)?;
    serve_on(&a, app_st, router, ln, wait_signal()).await
}

pub(crate) async fn serve_on(
    a: &ServeArgs,
    app_st: Arc<app::App>,
    router: Router,
    ln: tokio::net::TcpListener,
    quit: impl Future<Output = ()>,
) -> Result<(), String> {
    serve_on_ready(a, app_st, router, ln, quit, None).await
}

pub(crate) async fn serve_on_ready(
    a: &ServeArgs,
    app_st: Arc<app::App>,
    router: Router,
    ln: tokio::net::TcpListener,
    quit: impl Future<Output = ()>,
    ready: Option<tokio::sync::oneshot::Sender<BoundAddrs>>,
) -> Result<(), String> {
    #[cfg(feature = "stun")]
    let stun_addrs = crate::stun::parse_listen(&a.stun_listen)?;
    #[cfg(feature = "turn")]
    let mut turn_cfg = a.turn.config()?;
    #[cfg(feature = "turn")]
    if let Some(c) = turn_cfg.as_mut() {
        if let Some(life) = app_st.tuning.turn_nonce_life {
            c.core.nonce_life = life;
        }
        if let Some(ttl) = app_st.tuning.turn_cred_max_ttl {
            c.core.cred_max_ttl = ttl;
        }
    }
    #[cfg(any(feature = "direct-tls", feature = "stun", feature = "turn"))]
    let ev = app_st.ev.clone();
    let stop = CancellationToken::new();
    let restart = CancellationToken::new();
    let tasks = app::Tasks::default();
    let authed = linger::Pool::authed();

    // 独立回环管理口（`--admin-listen`），仅挂 `/hub/stats`、`/hub/version`、`/hub/upgrade`
    let admin_addr = if !a.admin_listen.is_empty() {
        let aln = sock::listen_loopback("--admin-listen", &a.admin_listen)?;
        let bound = aln.local_addr().map_err(|e| e.to_string())?;
        let admin_rt = ingress::admin_router(app_st.clone());
        let admin_pools = linger_pools(&authed, &ADMIN, &tasks.lingers);
        tasks.conns.spawn(run_http(aln, admin_rt, stop.clone(), None, ADMIN, admin_pools, tasks.conns.clone()));
        eprintln!("pa-hub admin ingress on {bound} (/hub/stats, /hub/version, /hub/upgrade)");
        Some(bound)
    } else {
        None
    };

    #[cfg(feature = "auto-upgrade")]
    let upgrade_restart = CancellationToken::new();
    #[cfg(feature = "auto-upgrade")]
    let upgrade_task = app_st.upgrade.start_background(stop.clone(), upgrade_restart.clone());

    #[cfg(feature = "direct-tls")]
    let direct_addr = if !a.direct_listen.is_empty() {
        let bind = |addr: String| async move { sock::listen(&addr).await };
        open_direct(a, &bind, &router, &stop, &restart, &ev, &authed, &tasks, app_st.tuning.tls_reload_poll).await
    } else {
        None
    };

    #[cfg(feature = "stun")]
    let stun_bound = crate::stun::open(&stun_addrs, &stop, &ev, &tasks.conns);

    if let Some(m) = &app_st.member {
        tasks.conns.spawn(m.clone().follow(stop.clone()));
    }

    #[cfg(feature = "turn")]
    let (turn_udp, turn_tcp) = turn_cfg.map_or_else(Default::default, |c| {
        let checker = app_st.member.clone().map(|m| m as Arc<dyn crate::turn::MemberChecker>);
        let o = crate::turn::open_with_checker(c, checker, &stop, &ev, &tasks.conns);
        (o.udp, o.tcp)
    });

    eprintln!("pa-hub serve on {}, events → {}", a.listen, a.events);
    let local = linger_pools(&authed, &LOCAL, &tasks.lingers);
    tasks.conns.spawn(run_http(ln, router, stop.clone(), None, LOCAL, local, tasks.conns.clone()));

    if let Some(tx) = ready {
        let _ = tx.send(BoundAddrs {
            admin: admin_addr,
            #[cfg(feature = "direct-tls")]
            direct: direct_addr,
            #[cfg(feature = "stun")]
            stun: stun_bound,
            #[cfg(feature = "turn")]
            turn_udp,
            #[cfg(feature = "turn")]
            turn_tcp,
        });
    }

    #[cfg(feature = "auto-upgrade")]
    let quit = async {
        tokio::select! {
            _ = quit => {}
            _ = upgrade_restart.cancelled() => {}
        }
    };
    app::shutdown(&app_st, &restart, quit).await;
    stop.cancel();
    #[cfg(feature = "auto-upgrade")]
    if let Some(handle) = upgrade_task {
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }
    app::finish(&tasks, (app_st.tuning.conn_exit, app_st.tuning.shutdown_linger), async {
        if let Err(e) = app_st.hub.store().close().await {
            eprintln!("pa-hub: {e}");
        }
    })
    .await;
    if restart.is_cancelled() {
        return Err("证书快过期又续不上，退出让 systemd 重启".into());
    }
    Ok(())
}

/// 自己 accept、自己起 hyper HTTP/1.1 连接，配 `HEADER_TIMEOUT`、`MAX_HTTP_BUF`、`write_stall` 与 `linger`。
pub(crate) async fn run_http(
    ln: tokio::net::TcpListener,
    router: Router,
    stop: CancellationToken,
    tls: OptTls,
    cfg: ListenCfg,
    pools: linger::Pools,
    conns: TaskTracker,
) {
    let pending = cfg.pending;
    let slots = Arc::new(Semaphore::new(pending));
    let sources = Sources::default();
    let mut backoff = Duration::ZERO;
    let mut full_logged: Option<std::time::Instant> = None;
    loop {
        let sock_pair = tokio::select! {
            r = ln.accept() => match r {
                Ok(x) => {
                    backoff = Duration::ZERO;
                    x
                }
                Err(e) => {
                    backoff = if backoff.is_zero() { Duration::from_millis(5) } else { (backoff * 2).min(Duration::from_secs(1)) };
                    eprintln!("pa-hub: accept: {e}; retrying in {backoff:?}");
                    tokio::select! {
                        _ = tokio::time::sleep(backoff) => continue,
                        _ = stop.cancelled() => return,
                    }
                }
            },
            _ = stop.cancelled() => return,
        };
        let (tcp, peer) = sock_pair;
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            if full_logged.is_none_or(|t| t.elapsed() >= Duration::from_secs(10)) {
                eprintln!(
                    "pa-hub: {} 上未升级的连接已满 {pending} 条，新连接直接关闭",
                    ln.local_addr().map(|a| a.to_string()).unwrap_or_default()
                );
                full_logged = Some(std::time::Instant::now());
            }
            continue;
        };
        let src = match cfg.per_source {
            Some(cap) => match sources.enter(source_key(peer.ip()), cap) {
                Some(g) => Some(g),
                None => continue,
            },
            None => None,
        };
        sock::tune(&tcp);
        #[cfg(not(target_os = "linux"))]
        sock::inherit_send_buf(&ln, &tcp);
        let tcp = sock::Sock::new(tcp);
        tcp.ctl().track(conns.token());
        let ing = Ingress { direct: tls.is_some(), peer, ctl: tcp.ctl().clone() };
        let (router, stop, pools) = (router.clone(), stop.clone(), pools.clone());
        #[cfg(feature = "direct-tls")]
        let tls = tls.clone();
        tokio::spawn(async move {
            let _slot = (slot, src);
            #[cfg(feature = "direct-tls")]
            if let Some(acc) = tls {
                let hs = tokio::select! {
                    r = tokio::time::timeout(HEADER_TIMEOUT, acc.accept(tcp)) => r,
                    _ = stop.cancelled() => return,
                };
                if let Ok(Ok(mut s)) = hs {
                    s.get_mut().1.set_buffer_limit(Some(TLS_SEND_BUF));
                    serve_conn(s, ing, router, stop, cfg, pools).await;
                }
                return;
            }
            #[cfg(not(feature = "direct-tls"))]
            let _ = tls;
            serve_conn(tcp, ing, router, stop, cfg, pools).await;
        });
    }
}

pub(crate) async fn serve_conn<I>(io: I, ing: Ingress, router: Router, stop: CancellationToken, cfg: ListenCfg, pools: linger::Pools)
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let ctl = ing.ctl.clone();
    let io = linger::Linger::new(io, ing.ctl.clone(), pools);
    let svc = hyper::service::service_fn(move |mut req: Request<hyper::body::Incoming>| {
        req.extensions_mut().insert(ing.clone());
        router.clone().oneshot(req)
    });
    let mut b = hyper::server::conn::http1::Builder::new();
    b.timer(TokioTimer::new()).header_read_timeout(HEADER_TIMEOUT).max_buf_size(MAX_HTTP_BUF).keep_alive(cfg.keep_alive);
    let conn = b.serve_connection(TokioIo::new(io), svc).with_upgrades();
    tokio::pin!(conn);
    let stall = write_stall(&ctl, cfg.write_timeout);
    tokio::pin!(stall);
    tokio::select! {
        _ = conn.as_mut() => return,
        _ = stop.cancelled() => return,
        _ = &mut stall => return ctl.abort(),
        _ = tokio::time::sleep(MAX_UNUPGRADED_LIFE) => {}
    }
    conn.as_mut().graceful_shutdown();
    tokio::select! {
        _ = conn => {}
        _ = stop.cancelled() => {}
        _ = &mut stall => ctl.abort(),
        _ = tokio::time::sleep(HEADER_TIMEOUT) => {}
    }
}

/// 未升级 HTTP 连接的写停滞检测：仅在 `ctl.blocked()` 为真且连续 `d` 无发送进度时触发中止。
pub(crate) async fn write_stall(ctl: &sock::Ctl, d: Duration) {
    let step = d / 10;
    let mut seen = ctl.progress();
    let mut last = tokio::time::Instant::now();
    let mut tick = tokio::time::interval_at(last + step, step);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let now = ctl.progress();
        if now.since(&seen) || !ctl.blocked() {
            last = tokio::time::Instant::now();
        }
        seen = now;
        if last.elapsed() >= d {
            return;
        }
    }
}

pub(crate) fn linger_pools(authed: &Arc<linger::Pool>, cfg: &ListenCfg, tasks: &TaskTracker) -> linger::Pools {
    linger::Pools { authed: authed.clone(), plain: linger::Pool::plain(cfg.linger), tasks: tasks.clone() }
}

pub(crate) fn run_to_exit<T>(rt: tokio::runtime::Runtime, f: impl Future<Output = T>) -> T {
    let r = rt.block_on(f);
    rt.shutdown_timeout(RT_DROP);
    r
}

/// 直连 TLS 入口：支持静态 PEM 热重载（`--tls-cert-file` + `--tls-key-file`）与 Let's Encrypt ACME HTTP-01。
#[cfg(feature = "direct-tls")]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn open_direct<B, F>(
    a: &ServeArgs,
    bind: &B,
    router: &Router,
    stop: &CancellationToken,
    restart: &CancellationToken,
    ev: &Events,
    authed: &Arc<linger::Pool>,
    tasks: &app::Tasks,
    tls_reload_poll: Duration,
) -> Option<SocketAddr>
where
    B: Fn(String) -> F,
    F: std::future::Future<Output = Result<tokio::net::TcpListener, String>>,
{
    let fail = |e: String| {
        eprintln!("pa-hub: 直连入口没开：{e}");
        ev.log("direct_err", fields! {"err" => e});
    };
    let dln = match bind(a.direct_listen.clone()).await {
        Ok(l) => l,
        Err(e) => {
            fail(e);
            return None;
        }
    };
    let bound = dln.local_addr().ok();
    if a.uses_static_tls() {
        let d = match crate::direct::setup_static(
            a.tls_cert_file.clone().into(),
            a.tls_key_file.clone().into(),
            ev.clone(),
            stop.clone(),
            tls_reload_poll,
        ) {
            Ok(d) => d,
            Err(e) => {
                fail(e);
                return None;
            }
        };
        let public = linger_pools(authed, &PUBLIC, &tasks.lingers);
        tasks.conns.spawn(run_http(dln, router.clone(), stop.clone(), Some(d.tls), PUBLIC, public, tasks.conns.clone()));
        eprintln!("pa-hub direct ingress on {} (static tls: {})", a.direct_listen, a.tls_cert_file);
        return bound;
    }

    let hln = if a.acme_http.is_empty() {
        None
    } else {
        match bind(a.acme_http.clone()).await {
            Ok(l) => Some(l),
            Err(e) => {
                eprintln!("pa-hub: ACME 口没开，直连只用缓存里的证书、不续期：{e}");
                ev.log("direct_err", fields! {"err" => e, "acme" => false});
                None
            }
        }
    };
    let renew = if hln.is_some() { crate::direct::Renew::Acme } else { crate::direct::Renew::CachedOnly { probe: a.acme_http.clone() } };
    let d = match crate::direct::setup(&a.acme_host, &a.acme_cache, &a.acme_directory, ev.clone(), renew, restart.clone()) {
        Ok(d) => d,
        Err(e) => {
            fail(e);
            return None;
        }
    };
    let public = linger_pools(authed, &PUBLIC, &tasks.lingers);
    tasks.conns.spawn(run_http(dln, router.clone(), stop.clone(), Some(d.tls), PUBLIC, public, tasks.conns.clone()));
    if let (Some(hln), Some(ch)) = (hln, d.challenge) {
        let acme = linger_pools(authed, &ACME, &tasks.lingers);
        tasks.conns.spawn(run_http(hln, ch, stop.clone(), None, ACME, acme, tasks.conns.clone()));
    }
    eprintln!("pa-hub direct ingress on {} ({}), acme http on {}", a.direct_listen, a.acme_host, a.acme_http);
    bound
}

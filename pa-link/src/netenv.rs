//! 本机网卡地址与路由变化的生产实现（`NetEnv`）：[`SystemNetEnv`]。
//!
//! - `addrs()` 每次现查（`getifaddrs`，加上各平台的 IPv6 标志，见 [`crate::sys`]），只给原始数据；
//! - `changed()` 结合 OS 实时事件与兜底轮询（`docs/specs/link-protocol.md` §7 第 1 条）：
//!   - 生产（[`SystemNetEnv::new`]）优先打开 OS 路由/网卡通知套接字（macOS `PF_ROUTE` / Linux `NETLINK_ROUTE`），
//!     通过 `tokio::io::unix::AsyncFd` 异步监听链路增删（含 `utun*`）、地址变化、默认路由变更，事件到来立即刷新；
//!   - 若受限容器/非 unix 平台打不开监听套接字，自动降级为 `POLL_EVERY`（默认 5 秒）周期轮询，同时保留周期轮询作为安全网；
//!   - 每次比较同时覆盖网卡列表与默认路由出口网卡（v4/v6），任一变化即递增版本号通知订阅方。

use std::io;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::{mpsc, watch};

pub use crate::sys::{IfAddr, V6Flags};
use crate::traits::NetEnv;

/// 默认的轮询间隔（`docs/specs/link-protocol.md` §7 第 1 条：没有变化通知时每 5 秒比一次，同时作为 OS 监听的兜底安全网）。
pub const POLL_EVERY: Duration = Duration::from_secs(5);

type Source = Box<dyn Fn() -> io::Result<Vec<IfAddr>> + Send + Sync>;
type DefaultRouteFn = Box<dyn Fn(bool) -> Option<String> + Send + Sync>;
type RouteLookupFn = Box<dyn Fn(std::net::IpAddr) -> Option<String> + Send + Sync>;
type ScopedRouteLookupFn = Box<dyn Fn(std::net::IpAddr, Option<&str>) -> Option<String> + Send + Sync>;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Snapshot {
    addrs: Vec<IfAddr>,
    default_v4: Option<String>,
    default_v6: Option<String>,
    routes_known: bool,
}

/// 生产用的 [`NetEnv`]：查本机网卡与系统路由表，监听 OS 路由/网卡事件并带周期轮询兜底。
pub struct SystemNetEnv {
    source: Source,
    default_route: DefaultRouteFn,
    route_lookup: RouteLookupFn,
    scoped_route_lookup: ScopedRouteLookupFn,
    tx: watch::Sender<u64>,
    last: Mutex<Option<Snapshot>>,
}

impl std::fmt::Debug for SystemNetEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemNetEnv").field("version", &*self.tx.borrow()).finish_non_exhaustive()
    }
}

impl SystemNetEnv {
    /// 查本机网卡与系统路由表，开启 OS 路由/网卡变化监听（失败自动降级），并以 `every` 作为兜底轮询（生产用 [`POLL_EVERY`]）。
    /// 要在 tokio 运行时里调；后台任务只拿弱引用，`SystemNetEnv` 没了它就退出。
    pub fn new(every: Duration) -> Arc<SystemNetEnv> {
        let env = Arc::new(SystemNetEnv {
            source: Box::new(crate::sys::interfaces),
            default_route: Box::new(crate::sys::default_iface),
            route_lookup: Box::new(crate::sys::route_iface),
            scoped_route_lookup: Box::new(crate::sys::route_iface_scoped),
            tx: watch::channel(0).0,
            last: Mutex::new(None),
        });
        env.poll_now();
        tokio::spawn(poller_os(Arc::downgrade(&env), every));
        env
    }

    /// 同上，但地址从 `source` 拿（测试轮询和比较的逻辑用；路由查询默认返回 `None`，不打开真实 OS 路由套接字）。
    pub fn with_source(source: Source, every: Duration) -> Arc<SystemNetEnv> {
        Self::with_routes(source, Box::new(|_| None), Box::new(|_| None), every)
    }

    /// 同上，地址列表和路由查询都由调用方注入（测试里给系统路由查询换假实现用，不打开真实 OS 路由套接字）。
    /// 初始快照只读 `source`，不预先触发 `default_route` 调用，保持按需查询语义。
    pub fn with_routes(source: Source, default_route: DefaultRouteFn, route_lookup: RouteLookupFn, every: Duration) -> Arc<SystemNetEnv> {
        let init = (source)().ok().map(|mut addrs| {
            addrs.sort();
            Snapshot { addrs, default_v4: None, default_v6: None, routes_known: false }
        });
        let env = Arc::new(SystemNetEnv {
            source,
            default_route,
            route_lookup,
            scoped_route_lookup: Box::new(|_, _| None),
            tx: watch::channel(0).0,
            last: Mutex::new(init),
        });
        tokio::spawn(poller_only(Arc::downgrade(&env), every, None));
        env
    }

    /// 注入自定义 OS 路由事件源（单测验证事件驱动立即唤醒与 `utun` 开关，无需真实内核特权）。
    pub fn with_event_source(
        source: Source,
        default_route: DefaultRouteFn,
        route_lookup: RouteLookupFn,
        every: Duration,
        events: mpsc::UnboundedReceiver<()>,
    ) -> Arc<SystemNetEnv> {
        let env = Arc::new(SystemNetEnv {
            source,
            default_route,
            route_lookup,
            scoped_route_lookup: Box::new(|_, _| None),
            tx: watch::channel(0).0,
            last: Mutex::new(None),
        });
        env.poll_now();
        tokio::spawn(poller_only(Arc::downgrade(&env), every, Some(events)));
        env
    }

    /// 主动注入一次外部路由/网卡变更通知：立即刷新快照，若有变动则通知订阅者。
    pub fn notify_route_change(&self) -> bool {
        self.poll_now()
    }

    /// 现在查一次、和上一次比（同时比网卡列表与默认路由网卡）；变了就把版本号加 1 并返回 `true`。
    /// 第一次查只记下来、不算变化；查失败返回 `false`。
    pub fn poll_now(&self) -> bool {
        let Ok(mut addrs) = (self.source)() else { return false };
        addrs.sort();
        let snap = Snapshot { addrs, default_v4: (self.default_route)(false), default_v6: (self.default_route)(true), routes_known: true };
        let Ok(mut last) = self.last.lock() else {
            return false;
        };
        let changed = last.as_ref().is_some_and(|l| {
            l.addrs != snap.addrs || (l.routes_known && (l.default_v4 != snap.default_v4 || l.default_v6 != snap.default_v6))
        });
        *last = Some(snap);
        drop(last);
        if changed {
            self.tx.send_modify(|v| *v += 1);
        }
        changed
    }
}

async fn poller_only(env: Weak<SystemNetEnv>, every: Duration, mut events: Option<mpsc::UnboundedReceiver<()>>) {
    let mut tick = tokio::time::interval(every.max(Duration::from_millis(1)));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick.tick().await;
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            ev = async {
                match events.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                if ev.is_none() {
                    events = None;
                    continue;
                }
            }
        }
        let Some(env) = env.upgrade() else { return };
        env.poll_now();
    }
}

/// OS 路由/网卡通知事件爆发时的微批去抖窗口（VPN 切路由时内核一次可能推送数十条消息，合并成一次 `poll_now`）。
#[cfg(unix)]
const OS_EVENT_COALESCE: Duration = Duration::from_millis(35);

#[cfg(unix)]
async fn poller_os(env: Weak<SystemNetEnv>, every: Duration) {
    use std::os::fd::AsFd;
    use tokio::io::unix::AsyncFd;

    let mut async_fd = match crate::sys::open_route_socket() {
        Ok(fd) => {
            #[allow(unsafe_code)]
            // SAFETY: `fd` 是 `open_route_socket()` 独占返回的已设为非阻塞的 `OwnedFd`，所有权整体移交
            // `AsyncFd` 托管直至 `AsyncFd` 析构时先从 reactor 注销再关闭描述符，不会出现悬垂或重复关闭。
            let reg = unsafe { AsyncFd::register_with_interest(fd, tokio::io::Interest::READABLE) };
            match reg {
                Ok(afd) => Some(afd),
                Err(e) => {
                    tracing::debug!(err = %e, "link: netenv: AsyncFd init failed, falling back to polling");
                    None
                }
            }
        }
        Err(e) => {
            tracing::debug!(err = %e, "link: netenv: OS route watch socket unavailable, falling back to polling");
            None
        }
    };

    let mut tick = tokio::time::interval(every.max(Duration::from_millis(1)));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick.tick().await;
    let mut pending_os_event = false;
    let mut coalesce_deadline: Option<tokio::time::Instant> = None;

    loop {
        let run_poll = tokio::select! {
            _ = tick.tick() => {
                coalesce_deadline = None;
                true
            }
            _ = async {
                match coalesce_deadline {
                    Some(dl) => tokio::time::sleep_until(dl).await,
                    None => std::future::pending().await,
                }
            } => {
                coalesce_deadline = None;
                true
            }
            ready = async {
                match async_fd.as_ref() {
                    Some(afd) => Some(afd.readable().await),
                    None => std::future::pending().await,
                }
            } => {
                if let Some(Ok(mut guard)) = ready {
                    let fd = guard.get_inner().as_fd();
                    match crate::sys::drain_route_socket(fd) {
                        Ok(res) => {
                            if res.ev.any() {
                                pending_os_event = true;
                                coalesce_deadline.get_or_insert_with(|| tokio::time::Instant::now() + OS_EVENT_COALESCE);
                            }
                            if res.eof {
                                tracing::debug!("link: netenv: OS route watch socket reached EOF, falling back to polling");
                                drop(guard);
                                async_fd = None;
                            } else if res.would_block {
                                // 仅在读到 WouldBlock 确认内核缓冲区排空后才 clear_ready，避免边缘触发漏掉第 65+ 条消息
                                guard.clear_ready();
                            }
                        }
                        Err(e) => {
                            tracing::debug!(err = %e, "link: netenv: OS route watch read failed, disabling socket");
                            drop(guard);
                            async_fd = None;
                        }
                    }
                } else {
                    async_fd = None;
                }
                false
            }
        };
        if !run_poll {
            if env.strong_count() == 0 {
                return;
            }
            continue;
        }
        let Some(env) = env.upgrade() else { return };
        let had_os_event = std::mem::take(&mut pending_os_event);
        let changed = env.poll_now();
        // OS 明确推了路由/网卡事件但本轮快照对比恰好未体现（如仅非默认明细路由变动），仍通知上层复检
        if !changed && had_os_event {
            env.tx.send_modify(|v| *v += 1);
        }
    }
}

#[cfg(not(unix))]
async fn poller_os(env: Weak<SystemNetEnv>, every: Duration) {
    poller_only(env, every, None).await;
}

impl NetEnv for SystemNetEnv {
    fn addrs(&self) -> io::Result<Vec<IfAddr>> {
        (self.source)()
    }

    fn changed(&self) -> watch::Receiver<u64> {
        self.tx.subscribe()
    }

    fn default_iface(&self, ipv6: bool) -> Option<String> {
        (self.default_route)(ipv6)
    }

    fn route_iface(&self, dst: std::net::IpAddr) -> Option<String> {
        (self.route_lookup)(dst)
    }

    fn route_iface_scoped(&self, dst: std::net::IpAddr, bound_if: Option<&str>) -> Option<String> {
        if bound_if.is_none() {
            return (self.route_lookup)(dst);
        }
        (self.scoped_route_lookup)(dst, bound_if).or_else(|| (self.route_lookup)(dst))
    }
}

#[cfg(test)]
mod tests;

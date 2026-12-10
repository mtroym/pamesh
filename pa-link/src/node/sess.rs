//! 会话的运行时：每条路由的读、写协程，会话的计时协程，以及给上层的 [`Channel`]、[`OpenRequest`]。
//!
//! 状态都在 [`Core`] 里（同步、不碰 IO），这里只是在锁里调它、在锁外做 IO。
//!
//! **锁的先后**（逐处核对、整理过；改加锁的地方先看这里）：
//! `Node::st` → `Host::st` → `Sess::core` → 叶子锁（`Host::budget`、`Node::services`）。
//! - 拿着 `core` 的锁时不去拿 `Node::st`、`Host::st`；叶子锁可以在任何锁里拿，拿着叶子锁时不再拿任何锁。
//!   `accept` 的四步要在会话的锁里预留预算，Dial 占到名额以后也在会话的锁里预留，所以预算是叶子锁；
//!   交付 OPEN 时在会话的锁里查服务注册了没有（交付检查的一项），所以服务表是叶子锁。
//! - **`match` / `if let` / `while let` 的判别式里不要直接写 `x.lock()`**：判别式里的临时 guard 活到整个 `match` 结束
//!   （Rust 2024 只改了 `if let` 和块的尾表达式），分支里再去拿别的锁就反了顺序。先 `let v = x.lock().field.clone();`
//!   单独一句，再 `match v`。
//! - 拿着 `core` 的锁时会调 [`TransportCloser::close`]（关承载）：它必须不阻塞、不回调 Link（见 `RawCloser`）。
//! - `Sess::plan`（建 Relay 的计划）、`Sess::off`（时钟偏差）、`Sess::net`（直连的记录）也是叶子锁：拿着它们时不拿别的锁。
//! - 直连的尝试表、STUN（`direct::Gate` 的锁，经 `Direct::table` 拿）是叶子锁：不在拿着 Link 的任何锁时调
//!   `Direct::table`（它在锁外还要发包、报事），传给它的闭包里也不拿别的锁。
//! - `Channel`、`OpenRequest` 的 `Drop` 要拿 `core` 的锁：不要在拿着任何 Link 的锁时 drop 它们。
//!   `AbortHandle::abort` 在 `core` 的锁里调，它只是标记、由运行时之后再 drop 任务（任务的 drop 才会去拿锁），不会自锁。

use bytes::Bytes;
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
use tokio::time::{Instant, sleep_until, timeout};

use super::off::OffEstimator;
use super::relay_plan::RelayPlan;
use super::{Host, Node};
use crate::consts::{MAX_JSON_BLOB, MAX_REASON, RESERVED_REJECT};
use crate::direct::punch::Via;
use crate::error::{ChannelReset, LinkError};
use crate::noise::NoiseTransport;
use crate::session::{AcceptErr, CloseMode, Core, Effect, EndKind, Phase, ReadOut, RouteId, WriteOut};
use crate::transport::{MsgSink, MsgStream, RecvEnd, Transport, TransportCloser};
use crate::types::{AttemptId, Inc, LinkPeer, NetGenesis, PeerInfo, Role, SessId};
use crate::wire::route::{self as rf, ByeReason};

/// 一个会话。
pub(crate) struct Sess {
    pub id: SessId,
    pub role: Role,
    pub peer: LinkPeer,
    /// 主控方的 cid（选会话、去重用）。
    pub ctl_cid: String,
    /// 会话记的对端实例号（不变）。
    pub peer_inc: Inc,
    pub core: Mutex<Core>,
    pub driver: Arc<Notify>,
    pub node: Weak<Node>,
    /// 节点没了以后计时协程放回预留用（[`drive`]）：上层没 `close` 就丢掉 `LinkNode`，会话还在，Host 还在。
    pub host: Weak<Host>,
    /// 建 Relay 的协程（`hs::relay_builder`）在跑。
    pub building: AtomicBool,
    /// 建 Relay 的计划（「并行建 Relay」、恢复的重试节奏）。叶子锁。
    pub plan: Mutex<RelayPlan>,
    /// 叫醒建 Relay 的协程（计划变了：触发、重置、提前、进出恢复窗口、会话结束）。
    pub plan_wake: Notify,
    /// 时钟偏差 `off`。叶子锁。
    pub off: Mutex<OffEstimator>,
    /// `new` 在被确认之前作废、已经按新建的退避记过一次了（作废的 Effect 和等它的 Dial 谁先到谁记）。
    pub void_noted: AtomicBool,
    /// 会话预留在这个会话身上（`register` 登记时交过来，[`super::SessReserve::hand_over`]）：`Effect::Ended` 时放回，
    /// 只放一次。不按「会话表里删没删到」判断，表里的那一项可能是别的会话。
    pub reserved: AtomicBool,
    /// 直连在这个会话上的记录。叶子锁。
    pub net: Mutex<SessNet>,
    /// 本端名册钉住的创世（建会话时取，[`PeerInfo::net`]）。
    pub genesis: NetGenesis,
}

/// 直连在一个会话上的记录（[`Sess::net`]，`node/direct.rs` 用）。
#[derive(Default)]
pub(crate) struct SessNet {
    /// 主控方拨上的直连：路由 → （尝试，拨的地址，候选种类），`route` CTRL 用（直连升级第 5 步）。
    pub quic: HashMap<RouteId, (AttemptId, SocketAddr, Via)>,
    /// 路由的本地 IP（拿不到的不记）。
    pub local: HashMap<RouteId, IpAddr>,
    /// 路由的远端地址（仅 `RouteKind::Quic` 记录，`Relay` / `Pipe` 为 `None`）。
    pub peer_addrs: HashMap<RouteId, SocketAddr>,
    /// 每条 Hub Relay 路由所属的 `hub_id`（用于高优 Hub 恢复后按需回切）。
    pub relay_hubs: HashMap<RouteId, String>,
    /// 已经按「本地 IP 不在了」报过的路由（只报一次）。
    pub ip_gone: HashSet<RouteId>,
    /// 上一圈会话层想并行建 Relay（从想变成不想时撤掉）。
    pub relay_wanted: bool,
    /// 主控方下一次看「该不该发起直连」的时刻。
    pub next_begin: Option<Instant>,
    /// 会话不在 Active 了，尝试表里它的尝试已经结束过。
    pub ended: bool,
    /// 最近一次同步到 `AttemptTable` 的 `(has_open_chans, local_sym_no_pm)`，用于抑制稳态锁竞争。
    pub last_activity: Option<(bool, bool)>,
    /// 下次周期性重同步对称 NAT / 端口映射状态的时刻。
    pub next_activity_sync: Option<Instant>,
    /// 当前发送路由所在的 Hub（发送路由是 Relay 时；换到直连、管道时清掉）。只给「中继会话换了 Hub」的日志用。
    pub send_hub: Option<String>,
}

impl SessNet {
    /// 发送路由换成了 `to`（`LinkEvent::Switched`）：记下它所在的 Hub，从一台 Hub 的 Relay 换到另一台 Hub 的 Relay 时
    /// 返回（旧 Hub，新 Hub）。
    ///
    /// 旧 Hub 用这里记下的，不按 `Switched::from` 查：发送路由死了才换的，`from` 是 `None`，那条路由在 `relay_hubs` 里的
    /// 登记也可能已经被读写协程清掉了。中间换到过直连、管道的不算换 Hub：那时发送路由不在任何 Hub 上。
    pub(crate) fn send_moved(&mut self, to: RouteId) -> Option<(String, String)> {
        let new = self.relay_hubs.get(&to).cloned();
        match (std::mem::replace(&mut self.send_hub, new.clone()), new) {
            (Some(old), Some(new)) if old != new => Some((old, new)),
            _ => None,
        }
    }
}

impl Sess {
    pub fn lock(&self) -> MutexGuard<'_, Core> {
        self.core.lock().expect("Sess::core 状态锁已中毒（fail-closed）")
    }

    pub fn try_lock(&self) -> Option<MutexGuard<'_, Core>> {
        self.core.lock().ok()
    }

    pub fn plan(&self) -> MutexGuard<'_, RelayPlan> {
        self.plan.lock().expect("Sess::plan 锁已中毒（fail-closed）")
    }

    pub fn net(&self) -> MutexGuard<'_, SessNet> {
        self.net.lock().expect("Sess::net 锁已中毒（fail-closed）")
    }

    /// 收到对方的一个墙钟时刻（握手的 `ts`、PING 的 `ts_ms`），记一个 `off` 的样本。
    pub fn off_sample(&self, peer_wall_ms: u64) {
        let Some(node) = self.node.upgrade() else { return };
        let wall = node.host.clock.wall_ms();
        self.off_sample_at(wall, peer_wall_ms);
    }

    /// 同 [`off_sample`](Self::off_sample)，本地收到时的墙钟由调用方给（握手：收到第 1 / 2 条的那一刻）。
    pub fn off_sample_at(&self, wall_ms: u64, peer_wall_ms: u64) {
        if let Ok(mut g) = self.off.lock() {
            g.sample(Instant::now(), wall_ms, peer_wall_ms);
        }
    }

    /// 现在的 `off`（毫秒，本地墙钟 − 对方墙钟；本端墙钟刚跳过、还没有新样本时为 `None`）。
    pub fn off_ms(&self) -> Option<i64> {
        let node = self.node.upgrade()?;
        let wall = node.host.clock.wall_ms();
        self.off.lock().ok().and_then(|mut g| g.get(Instant::now(), wall))
    }

    pub fn peer_info(&self) -> PeerInfo {
        PeerInfo { cid: self.peer.cid.clone(), kind: self.peer.kind, fpr: self.peer.fpr, net: self.genesis }
    }

    /// 把一条握手完成的承载挂进会话，起读写协程。`first`：响应方确认时收到的那一帧（通常是密钥确认的 PING）。
    ///
    /// 挂不上（握手里的复核过了，到这一步会话已经结束 / 在结束中 / 路由满了）：承载原样还回来，带上这条没挂上的路由上该发的
    /// BYE，调用方发 BYE、按 BYE 的原因关承载（原来直接关、不发 BYE）。原因照确认时复核的表：会话结束了 →
    /// [`bye_for`] 它结束的原因（吊销 → `revoked`，其余 → `lost`）；在结束中 → `lost`；路由满了 → `busy`。判断和挂上在同一把
    /// 会话锁里。
    ///
    /// 这张表只对吊销特殊处理，和会话结束时 `Core::end` 在挂着的路由上发的那张（通则）不完全一样：吊销结束的
    /// 两边都是 `revoked`；因对端换了实例号（`NewInc`）结束的，挂着的路由上发 `newinc`，这里发 `lost`。有意照确认时复核的表：
    /// 窗口更宽的确认时复核（会话已经不在了）本来就回 `lost`，两处口径一致；对方收到 `lost` 一样结束会话、不来恢复，差别只是
    /// 本地原因是 `lost` 而不是 `replaced`、少记一次 `link_newinc`。
    ///
    /// `quic`：主控方拨上的直连的（尝试，拨的地址，候选种类），`route` CTRL 用（直连升级第 5 步）。在挂上的同一把会话锁里登记进
    /// [`SessNet::quic`]（`net` 是叶子锁）：会话层挂上时就可能当场判过这条直连（成了发送路由），计时协程拿到会话锁、看到这条
    /// 路由时一定查得到它；路由马上死掉的，读写协程的清理也一定在登记之后（原来拨号协程在挂上以后才登记）。
    pub fn attach(
        self: &Arc<Self>,
        t: Transport,
        noise: Arc<NoiseTransport>,
        we_initiated: bool,
        peer_recv: u64,
        first: Option<rf::RouteFrame>,
        quic: Option<(AttemptId, SocketAddr, Via)>,
    ) -> Result<RouteId, Box<(Transport, ByeReason)>> {
        let now = Instant::now();
        if let Some(rf::RouteFrame::Ping { ts_ms, .. }) = &first {
            self.off_sample(*ts_ms);
        }
        let Transport { sink, stream, closer, local_ip, peer_addr, relay_hub, kind: t_kind, .. } = t;
        let (id, notify) = {
            let mut c = self.lock();
            let refuse = match c.phase {
                Phase::Ended => Some(c.ended_kind.as_ref().map_or(ByeReason::Lost, bye_for)),
                Phase::Closing(_) => Some(ByeReason::Lost),
                Phase::Active if c.route_count() >= c.lim.routes_per_session => Some(ByeReason::Busy),
                Phase::Active => None,
            };
            if let Some(r) = refuse {
                return Err(Box::new((Transport { kind: t_kind, sink, stream, closer, local_ip, peer_addr, relay_hub }, r)));
            }
            let (id, notify) = c.attach_route(t_kind, closer.clone(), we_initiated, peer_recv, now);
            // 必须在 `attach_route` 的同一把会话锁（`c`）里登记，不能挪到放锁、起读写协程之后：新直连的判定
            // （`LinkEvent::Direct`）只会在会话锁里、`attach_route` 之后产生，计时协程也在会话锁里取事件再交给 `on_verdict`，
            // 锁里登记才保证 `on_verdict` 一定查得到；`relay_hubs` 亦同锁写入，避免与并发 `maybe_request_failback` 错位。
            {
                let mut net = self.net();
                if let Some(q) = quic {
                    net.quic.insert(id, q);
                }
                if let Some(ip) = local_ip {
                    net.local.insert(id, ip);
                }
                if t_kind == crate::types::RouteKind::Quic
                    && let Some(pa) = peer_addr
                {
                    net.peer_addrs.insert(id, pa);
                }
                if let Some(hub) = relay_hub {
                    net.relay_hubs.insert(id, hub);
                }
            }
            if let Some(f) = first {
                let _ = c.on_frame(id, f, now);
            }
            (id, notify)
        };
        let s = self.clone();
        tokio::spawn(async move {
            let w = writer(s.clone(), id, sink, closer.clone(), noise.clone(), notify);
            let r = reader(s.clone(), id, stream, closer.clone(), noise);
            tokio::join!(w, r);
            closer.close();
            s.lock().route_removed(id);
            let mut net = s.net();
            net.quic.remove(&id);
            net.local.remove(&id);
            net.peer_addrs.remove(&id);
            net.relay_hubs.remove(&id);
            net.ip_gone.remove(&id);
        });
        self.driver.notify_one();
        Ok(id)
    }
}

/// 会话结束了，还没挂进它的路由上发什么 BYE（[`Sess::attach`] 挂不上、登记以后复核不过）：吊销（本端名册
/// 看到的、对方 BYE 说的都算）→ `revoked`，其余 → `lost`（会话在本端已经没了，对方不要来恢复）。照确认时复核的表，`NewInc` 也回 `lost`，和 `Core::end` 不同是
/// 有意的，见 [`Sess::attach`]。
pub(crate) fn bye_for(k: &EndKind) -> ByeReason {
    match k {
        EndKind::Revoked | EndKind::PeerRevoked => ByeReason::Revoked,
        _ => ByeReason::Lost,
    }
}

async fn writer(
    s: Arc<Sess>,
    id: RouteId,
    mut sink: Box<dyn MsgSink>,
    closer: Arc<TransportCloser>,
    noise: Arc<NoiseTransport>,
    notify: Arc<Notify>,
) {
    let Some(node) = s.node.upgrade() else { return };
    let t = node.host.t.clone();
    let clock = node.host.clock.clone();
    drop(node);
    loop {
        let (out, closing) = {
            let mut c = s.lock();
            let o = c.writer_next(id, Instant::now(), clock.wall_ms());
            (o, c.route_closing(id))
        };
        match out {
            WriteOut::Frame { pt, ping, ctrl } => {
                let Ok(ct) = noise.seal(&pt) else {
                    s.lock().route_failed(id, "seal", Instant::now());
                    break;
                };
                // 关路由时 BYE 最多等 1 秒写出去。平时不限总时长：写超时按进度算，由计时协程判
                // （`Core::poll_timers`：连续 10 秒没写完、也没有进展），判了就关承载，这里的写随之返回错误
                let r = if closing {
                    timeout(t.bye_flush, Transport::send(sink.as_mut(), &closer, ct))
                        .await
                        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
                } else {
                    Transport::send(sink.as_mut(), &closer, ct).await
                };
                match r {
                    Ok(()) => {
                        if let Some(p) = ping {
                            s.lock().ping_written(id, p, Instant::now());
                        }
                        if let Some(j) = ctrl {
                            s.lock().ctrl_written(j);
                        }
                    }
                    Err(_) => {
                        if !closing {
                            s.lock().route_failed(id, "transport error", Instant::now());
                        }
                        closer.close();
                        break;
                    }
                }
            }
            WriteOut::Wait => notify.notified().await,
            WriteOut::Finish(mode) => {
                // 写完 BYE 不再写；QUIC finish、管道关写方向；等对方关：「等对方关」那一组最多 2 秒，「立即关」那一组
                // 最多 1 秒，到点自己关（Relay 这时才发关闭帧 1000）
                let wait = match mode {
                    CloseMode::WaitPeer => Some(t.bye_wait_peer),
                    CloseMode::Flush => Some(t.bye_flush),
                    CloseMode::Silent => None,
                };
                if let Some(d) = wait {
                    let _ = timeout(t.bye_flush, sink.finish()).await;
                    let _ = timeout(d, async {
                        tokio::select! {
                            _ = sink.peer_closed() => {}
                            _ = closer.closed() => {}
                        }
                    })
                    .await;
                }
                closer.close();
                break;
            }
        }
    }
}

async fn reader(s: Arc<Sess>, id: RouteId, mut stream: Box<dyn MsgStream>, closer: Arc<TransportCloser>, noise: Arc<NoiseTransport>) {
    loop {
        let r = Transport::recv(stream.as_mut(), &closer).await;
        let now = Instant::now();
        match r {
            Ok(ct) => {
                let Ok(pt) = noise.open(&ct) else {
                    // 解不开：立即关承载，不发 BYE
                    s.lock().route_failed(id, "noise", now);
                    closer.close();
                    break;
                };
                match rf::decode(pt) {
                    Ok(f) => {
                        // PING 的 ts_ms 只拿来更新 off
                        if let rf::RouteFrame::Ping { ts_ms, .. } = &f {
                            s.off_sample(*ts_ms);
                        }
                        if s.lock().on_frame(id, f, now) == ReadOut::Stop {
                            break;
                        }
                    }
                    Err(e) => {
                        // 未知的路由帧类型、长度不对：BYE proto 关这条路由
                        tracing::warn!(peer = %s.peer.cid, sess = %s.id.short(), rule = ?e, "link_proto (route)");
                        s.lock().close_route(id, Some(ByeReason::Proto), now);
                        break;
                    }
                }
            }
            Err(RecvEnd::Text) => {
                // Relay 配对后收到文本消息：BYE proto
                s.lock().close_route(id, Some(ByeReason::Proto), now);
                break;
            }
            Err(_) => {
                s.lock().route_failed(id, "transport closed", now);
                closer.close();
                break;
            }
        }
    }
}

/// 会话的计时协程：处理到点的计时和 `Effect`。
pub(crate) async fn drive(s: Arc<Sess>) {
    loop {
        let notified = s.driver.notified();
        // 去重时先不发 END `idle`：要拿 Node::st 和别的会话的锁，在拿本会话的锁之前算；只在空闲计时会走到时算
        let idle = s.role == Role::Initiator && s.lock().idle_counting();
        let held = idle && s.node.upgrade().is_some_and(|n| n.idle_held(&s));
        let (next, effects, ended, events) = {
            let mut c = s.lock();
            c.set_idle_held(held);
            let next = c.poll_timers(Instant::now());
            (next, std::mem::take(&mut c.effects), c.is_ended(), c.take_events())
        };
        let Some(node) = s.node.upgrade() else {
            // 节点没了（上层没 `close` 就丢掉了 `LinkNode`，或者 `close` 完马上丢、这里还没来得及处理 `Ended`）：照样以 `Lost`
            // 结束，已经取出来的和结束时产生的 Effect 里，预留照常放回（原来直接返回，会话预留、通道预留永远不还）
            let rest = {
                let mut c = s.lock();
                c.end(EndKind::Lost, Instant::now());
                std::mem::take(&mut c.effects)
            };
            release_orphaned(&s, effects.into_iter().chain(rest));
            return;
        };
        for e in effects {
            node.on_effect(&s, e);
        }
        // 会话层报的事、可疑触发的 Relay、直连的发起
        super::direct::tick(&node, &s, events);
        if ended {
            return;
        }
        node.check_dup(&s);
        drop(node);
        tokio::select! {
            _ = sleep_until(next) => {}
            _ = notified => {}
        }
    }
}

/// 节点已经没了的会话剩下的 Effect：只做和 `Host` 有关的——放回会话预留（看 [`Sess::reserved`]，只放一次），
/// 再做「结束」：Host 级尝试表里这个会话的状态收掉（正常路径由 `direct::tick` 做，孤儿分支
/// 不调它）。节点表项不用管（节点已经没了），交付 OPEN、恢复不再做（会话已经结束）。通道预留不经过这里：`Core::chan_release`
/// 拿 `Weak<Host>` 直接放，`Effect::ReleaseChannel` 生产路径不再产生。
fn release_orphaned(s: &Sess, effects: impl IntoIterator<Item = Effect>) {
    let Some(host) = s.host.upgrade() else { return };
    for e in effects {
        match e {
            Effect::Ended(_) => {
                if s.reserved.swap(false, Ordering::SeqCst) {
                    host.release_session(&s.peer.fpr);
                }
            }
            // 生产路径不会产生（见 `Effect::ReleaseChannel`）；万一来了照放
            Effect::ReleaseChannel => host.release(&s.peer.fpr, host.lim.channel_reserve),
            Effect::Incoming { .. } | Effect::Recovery | Effect::Recovered => {}
        }
    }
    let Some(d) = &host.direct else { return };
    if !std::mem::replace(&mut s.net().ended, true) {
        let scope = crate::direct::attempt::Scope { local: s.lock().local_cid.clone(), peer: s.peer.fpr, sess: s.id };
        d.table(|t, _, now, out| t.end_session(&scope, now, out));
    }
}

// ═════════════ 通道 ═════════════

/// 一个打开的通道：双向字节流。drop 时没结束的发 RESET。
impl std::fmt::Debug for Channel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Channel")
            .field("ch", &self.ch)
            .field("service", &self.service)
            .field("peer", &self.peer.cid)
            .finish_non_exhaustive()
    }
}

/// 一个通道。实现 `AsyncRead` / `AsyncWrite`；`poll_shutdown` = CLOSE（关写方向），drop = RESET（没结束的话）。
/// 写和 CLOSE 都要 `&mut`：同一个通道的写和 CLOSE 不会被并发调用（见 `Core::poll_write`）。
pub struct Channel {
    pub(crate) sess: Arc<Sess>,
    pub(crate) ch: u32,
    service: String,
    peer: PeerInfo,
    /// 开通道的一方：ACCEPT 的结果；接的一方：OPEN 的参数。
    data: Bytes,
}

impl Channel {
    pub(crate) fn new(sess: Arc<Sess>, ch: u32, service: String, data: Bytes) -> Self {
        let peer = sess.peer_info();
        Channel { sess, ch, service, peer, data }
    }

    pub fn id(&self) -> u32 {
        self.ch
    }

    pub fn service(&self) -> &str {
        &self.service
    }

    pub fn peer(&self) -> &PeerInfo {
        &self.peer
    }

    /// 开通道的一方：ACCEPT 带的结果；接的一方：OPEN 带的参数。
    pub fn data(&self) -> &Bytes {
        &self.data
    }

    /// 会话 ID（诊断用；当作秘密，别打全）。
    pub fn session(&self) -> SessId {
        self.sess.id
    }

    /// 放弃这个通道（RESET，进待发区，不阻塞）。原因最多 256 字节：超了返回错误、什么都不发（对方在到达时会判
    /// 违规、拆掉整个会话）。
    pub fn reset(&self, reason: &str) -> Result<(), LinkError> {
        if reason.len() > MAX_REASON {
            return Err(LinkError::ReasonTooLong);
        }
        self.sess.lock().local_reset(self.ch, reason);
        Ok(())
    }

    /// 这个会话现在估的时钟偏差（`off`，毫秒）：本地墙钟 − 对方墙钟，给按键新鲜度用。最近 30 秒的样本取最小值；
    /// 本端墙钟刚跳过、还没有新样本时为 `None`。
    pub fn peer_clock_offset_ms(&self) -> Option<i64> {
        self.sess.off_ms()
    }

    /// 通道被 RESET 的原因：对方的、本地的（没结束、正常结束、本端自己 RESET 的为 `None`）。
    pub fn reset_reason(&self) -> Option<ChannelReset> {
        self.sess.lock().chan_reset_reason(self.ch)
    }
}

impl AsyncRead for Channel {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let dst = buf.initialize_unfilled();
        if dst.is_empty() {
            return Poll::Ready(Ok(()));
        }
        let r = this.sess.lock().poll_read(cx, this.ch, dst);
        r.map_ok(|n| buf.advance(n))
    }
}

impl AsyncWrite for Channel {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.sess.lock().poll_write(cx, this.ch, data)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // 写进重传缓冲就算交出去了；送达靠会话层
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let r = this.sess.lock().shutdown(this.ch);
        Poll::Ready(r)
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        if let Some(mut c) = self.sess.try_lock() {
            c.handle_dropped(self.ch);
        }
    }
}

/// 对方开过来的通道（来件句柄），交给服务处理函数决定接不接。决定只能做一次：`accept` 或者
/// `reject`，都拿走句柄；不合规的决定（保留词、超长的原因、超长或不是 JSON 的结果）不发，把句柄还回来，仍算没做决定。
/// drop 掉不决定 = 会话层替它回 REJECT `abort`（接的一方在它的 ACCEPT 分到 `seq` 之前只能回 REJECT）。
///
/// 处理函数由会话层起任务跑，通道在做决定之前结束（对方 RESET、会话进入结束中或者结束）就被取消（abort）；做决定之前
/// 不要把活放进 `spawn_blocking`（取消不了），要等人的事放到 ACCEPT 以后在通道上做。
pub struct OpenRequest {
    pub(crate) sess: Arc<Sess>,
    pub(crate) ch: u32,
    service: String,
    params: Bytes,
    /// 做了决定（`accept` 登记成功、`reject` 发了、预留不到算 REJECT `limit`）：drop 时不用再替它回 `abort`。
    decided: bool,
}

impl std::fmt::Debug for OpenRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenRequest")
            .field("ch", &self.ch)
            .field("service", &self.service)
            .field("peer", &self.sess.peer.cid)
            .finish_non_exhaustive()
    }
}

/// [`OpenRequest::accept`] 没成。
#[derive(Debug, thiserror::Error)]
pub enum AcceptError {
    /// 结果不合规（要空、或者合法的 UTF-8 JSON，最多 8192 字节，`docs/specs/link-protocol.md` §3.1）：什么都没发，句柄还回来，仍算没做决定。
    #[error("accept result must be empty or UTF-8 JSON of at most 8192 bytes")]
    Invalid(OpenRequest),
    /// 通道在做决定之前结束了（对方 RESET、会话进入结束中或者结束）：什么都没发。带 RESET 的原因（知道的话）。
    #[error("channel ended before the decision: {0:?}")]
    Ended(Option<ChannelReset>),
    /// 预留不到这个通道的 256 KiB：会话层回了 REJECT `limit`。
    #[error("no budget for the channel, rejected with limit")]
    Limit,
}

/// [`OpenRequest::reject`] 没成。
#[derive(Debug, thiserror::Error)]
pub enum RejectError {
    /// 原因是 Link 保留的词（`limit` `nosvc` `bad` `abort` `closing`），或者超过 256 字节：什么都没发，句柄还回来。
    #[error("reject reason is reserved by Link or longer than 256 bytes")]
    Invalid(OpenRequest),
    /// 通道在做决定之前结束了：什么都没发。
    #[error("channel ended before the decision: {0:?}")]
    Ended(Option<ChannelReset>),
}

impl From<AcceptError> for io::Error {
    fn from(e: AcceptError) -> io::Error {
        match e {
            AcceptError::Ended(Some(r)) => io::Error::new(io::ErrorKind::ConnectionReset, r),
            e => io::Error::other(e.to_string()),
        }
    }
}

impl OpenRequest {
    pub(crate) fn new(sess: Arc<Sess>, ch: u32, service: String, params: Bytes) -> Self {
        OpenRequest { sess, ch, service, params, decided: false }
    }

    pub fn service(&self) -> &str {
        &self.service
    }

    pub fn params(&self) -> &Bytes {
        &self.params
    }

    pub fn peer(&self) -> PeerInfo {
        self.sess.peer_info()
    }

    /// 接受：在会话的锁里做接受的四步（通道没结束 → 结果合规 → 预留 256 KiB → 登记 ACCEPT），登记以后等
    /// ACCEPT 分到 `seq`（普通额度满时等）。登记之前 future 被撤掉 = 没做决定（回 `abort`）；登记之后被撤掉 = 决定了
    /// ACCEPT，照发，分到 `seq` 以后 RESET `abort`。
    pub async fn accept(mut self, result: &[u8]) -> Result<Channel, AcceptError> {
        if result.len() > MAX_JSON_BLOB || !crate::wire::sess::valid_json_blob(result) {
            return Err(AcceptError::Invalid(self));
        }
        let Some(node) = self.sess.node.upgrade() else { return Err(AcceptError::Ended(None)) };
        let host = node.host.clone();
        drop(node);
        let ch = self.ch;
        let sess = self.sess.clone();
        let r = std::future::poll_fn(|cx| {
            // 预算是叶子锁，可以在会话的锁里拿（见模块文档的锁顺序）
            let mut reserve = || host.reserve(&sess.peer.fpr, host.lim.channel_reserve);
            sess.lock().poll_accept(cx, ch, result, &mut reserve)
        })
        .await;
        match r {
            Ok(()) => {
                // 预留在第 3 步交给了会话里的这个通道：通道结束、接收缓冲读空或者句柄 drop 以后由 `Core::chan_release` 放
                self.decided = true;
                Ok(Channel::new(self.sess.clone(), ch, self.service.clone(), self.params.clone()))
            }
            Err(AcceptErr::Invalid) => Err(AcceptError::Invalid(self)),
            Err(AcceptErr::Limit) => {
                self.decided = true;
                Err(AcceptError::Limit)
            }
            // 句柄在这里 drop：通道已经结束了，request_dropped 只删表项、不发东西
            Err(AcceptErr::Ended(r)) => Err(AcceptError::Ended(r)),
        }
    }

    /// 拒绝（REJECT 带原因，不阻塞）。原因不能是 Link 保留的词，最多 256 字节，用 `denied` 或者服务自己的词。
    pub fn reject(mut self, reason: &str) -> Result<(), RejectError> {
        if RESERVED_REJECT.contains(&reason) || reason.len() > MAX_REASON {
            return Err(RejectError::Invalid(self));
        }
        let r = self.sess.lock().reject(self.ch, reason);
        match r {
            Ok(()) => {
                self.decided = true;
                Ok(())
            }
            Err(AcceptErr::Ended(r)) => Err(RejectError::Ended(r)),
            Err(_) => Err(RejectError::Ended(None)),
        }
    }
}

impl Drop for OpenRequest {
    fn drop(&mut self) {
        if !self.decided
            && let Some(mut c) = self.sess.try_lock()
        {
            // 没做决定：REJECT `abort`；登记了 ACCEPT 以后被撤掉：ACCEPT 照发、再 RESET；通道已经结束了：只删表项
            c.request_dropped(self.ch);
        }
    }
}

/// 一个会话的诊断信息（测试、dashboard 用）。
#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub id: SessId,
    pub role: Role,
    pub peer: PeerInfo,
    /// （承载种类，是不是活的，srtt）。
    pub routes: Vec<(crate::types::RouteKind, bool, Option<std::time::Duration>)>,
    pub send_route: Option<crate::types::RouteKind>,
    pub open_channels: usize,
    pub recovering: bool,
    pub closing: bool,
    pub recv: u64,
    pub acked: u64,
    /// 时钟偏差 `off`（毫秒）。
    pub off_ms: Option<i64>,
}

/// 一个会话的诊断快照（[`LinkNode::snapshot`](super::LinkNode::snapshot)；第 4 步的 `linkprobe` 读它）。
#[derive(Debug, Clone)]
pub struct SessSnapshot {
    pub id: SessId,
    pub role: Role,
    /// 对端的 cid。
    pub peer: String,
    /// 现在的发送路由是哪种。
    pub send_route: Option<crate::types::RouteKind>,
    /// 每条路由（摘掉了的不在里面）。
    pub routes: Vec<RouteSnapshot>,
    /// 换发送路由的次数，按原因。
    pub switches: SwitchCounts,
    /// 重写的会话帧字节（这一帧之前已经有路由写过）。
    pub rewritten: u64,
    /// 对方确认了的会话帧字节（送达量）。
    pub delivered: u64,
}

/// 一条路由的诊断（[`SessSnapshot::routes`]）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteSnapshot {
    /// 会话内的路由代号（从 1 起递增、不复用）。
    pub id: u64,
    pub kind: crate::types::RouteKind,
    pub live: bool,
    /// 是发送路由。
    pub send: bool,
    /// 被判成可疑。
    pub suspect: bool,
    pub srtt: Option<std::time::Duration>,
    pub rtt_idle: Option<std::time::Duration>,
    /// 底层承载远端地址（仅 `RouteKind::Quic` 有值，`Relay` / `Pipe` 为 `None`）。
    pub peer_addr: Option<SocketAddr>,
}

/// 换发送路由的次数（「换路由的预算」的五类原因）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SwitchCounts {
    /// 当前的死了、被关了（含还没有发送路由时第一次选上）。
    pub dead: u64,
    /// 当前的可疑（静默）；含静默的预算用完以后、换到最近回过 PONG 的路由的。
    pub silent: u64,
    /// 当前的可疑（排队）。
    pub queue: u64,
    /// 换到更好的（含直连优先换到直连的）。
    pub better: u64,
    /// 跟着对方：响应方跟着主控方；主控方跟到对方新挂的路由也记在这里。
    pub follow: u64,
}

impl Sess {
    pub fn snapshot(&self) -> SessSnapshot {
        let peer_addrs = self.net().peer_addrs.clone();
        let c = self.lock();
        let st = c.stats();
        // 主控方跟到对方新挂的路由也算「跟着」，静默的预算用完以后换到最近回过 PONG 的路由也算「静默」：
        // 不加公开字段
        let [dead, silent, queue, better, follow, peer_moved, silent_fresh] = st.switches;
        SessSnapshot {
            id: self.id,
            role: self.role,
            peer: self.peer.cid.clone(),
            send_route: c.send_route_kind(),
            routes: c
                .route_live()
                .into_iter()
                .map(|r| RouteSnapshot {
                    id: r.id,
                    kind: r.kind,
                    live: r.live,
                    send: r.send,
                    suspect: r.suspect.is_some(),
                    srtt: r.srtt,
                    rtt_idle: r.rtt_idle,
                    peer_addr: (r.kind == crate::types::RouteKind::Quic).then(|| peer_addrs.get(&r.id).copied()).flatten(),
                })
                .collect(),
            switches: SwitchCounts { dead, silent: silent + silent_fresh, queue, better, follow: follow + peer_moved },
            rewritten: st.rewritten,
            delivered: st.delivered,
        }
    }

    pub fn info(&self) -> SessionInfo {
        let off_ms = self.off_ms();
        let c = self.lock();
        SessionInfo {
            id: self.id,
            role: self.role,
            peer: self.peer_info(),
            routes: c.route_kinds().into_iter().map(|(id, k, live)| (k, live, c.route_srtt(id))).collect(),
            send_route: c.send_route_kind(),
            open_channels: c.open_channels(),
            recovering: c.recovery.is_some(),
            closing: c.is_closing(),
            recv: c.recv(),
            acked: c.acked(),
            off_ms,
        }
    }
}

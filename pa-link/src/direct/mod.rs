//! 升级到直连（`docs/specs/link-protocol.md` §6、§7）：候选、打洞、尝试表、STUN 驱动，和分流包装层共享的状态。
//!
//! - 纯状态机（不碰网络、不起任务，输入事件和时刻、输出动作）：
//!   - [`filter`]：候选过滤（发送路径的目的地址过滤也用它）和 host 候选的选法；
//!   - [`cand`]：本端候选的收集和截断、对方候选的去重和过滤、网络变化的比较（[`cand::NetWatch`]）；
//!   - [`probe`]：38 字节的打洞包；
//!   - [`punch`]：一次尝试的探测表、验证、prflx、回探测的节流、triggered check、拨号的顺序（直连升级第 2、3 步）；
//!   - [`attempt`]：尝试表（作用域、撞车、生命周期、各种上限、`cand` 令牌桶、每个会话最近 8 个 `a`、探测地址集合的哈希
//!     索引、`docs/specs/link-protocol.md` §6 的退避）；
//!   - [`srflx`]：STUN 驱动（缓存、单飞、定期重查、IP 变化去抖）；
//!   - [`natcheck`]：映射随不随目的地变（几个 STUN 服务器看到的一样不一样；IPv4 的判断用于有流退避缩短的双对称 NAT 保护）。
//! - [`portmap`]：端口映射（PCP / NAT-PMP / UPnP-IGD 向默认网关要外部端口，默认关），自己一个后台任务。
//! - [`Gate`]：分流包装层（`transport::udp::DemuxSocket`）和上面这些共享的状态：尝试表、STUN 驱动、候选过滤、
//!   客户端连接的本地 IP 表。包装层在 `poll_recv` / `try_send` 里查它。
//! - [`rt::Direct`]：把它们和套接字接起来的驱动任务（收打洞 / STUN 队列、定时、轮询网卡、发包），对外报
//!   [`rt::Event`]（拨号、尝试结束、网络变化）。接进 `LinkNode` 的时候用它。

pub mod attempt;
pub mod cand;
pub mod natcheck;
pub mod portmap;
pub mod probe;
pub mod punch;
pub mod rt;
pub mod srflx;

pub use pa_netenv::filter;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::transport::udp::{Class, SideDrop};
use attempt::AttemptTable;
use pa_netenv::filter::{Filter, canonical};
use srflx::StunDriver;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().expect("direct::Gate 状态锁已中毒（fail-closed）")
}

/// 客户端连接的本地 IP 表的一项。
#[derive(Clone, Copy, Debug, Default)]
struct ClientIp {
    /// 同一个远端地址上的连接共用一项：几条连接在用它。
    refs: usize,
    /// 最近一次交给 QUIC 的段的 `dst_ip`（还原过）。
    ip: Option<IpAddr>,
}

/// 包装层和直连逻辑共享的状态（每个 `LinkHost` 一个）。锁都是叶子锁、各管各的，不嵌套：`poll_recv` 里分别短暂地拿。
pub struct Gate {
    pub table: Mutex<AttemptTable>,
    pub stun: Mutex<StunDriver>,
    filter: RwLock<Arc<Filter>>,
    /// 候选过滤里有本机地址集合（读到过网卡）。启动时读网卡失败的是 `false`，到第一次读成功（[`set_filter`](Gate::set_filter)）
    /// 为止。
    local_known: AtomicBool,
    clients: Mutex<HashMap<SocketAddr, ClientIp>>,
    /// 调用方改了尝试表、STUN（新的尝试、回复写出去了……）：叫醒驱动任务重新算下一次的定时。
    pub(crate) wake: Notify,
}

impl Gate {
    pub fn new(table: AttemptTable, stun: StunDriver, filter: Filter) -> Arc<Gate> {
        Arc::new(Gate {
            table: Mutex::new(table),
            stun: Mutex::new(stun),
            filter: RwLock::new(Arc::new(filter)),
            local_known: AtomicBool::new(true),
            clients: Mutex::default(),
            wake: Notify::new(),
        })
    }

    pub fn table(&self) -> MutexGuard<'_, AttemptTable> {
        lock(&self.table)
    }

    pub fn stun(&self) -> MutexGuard<'_, StunDriver> {
        lock(&self.stun)
    }

    /// 当前的候选过滤（网卡变了会换）。
    pub fn filter(&self) -> Arc<Filter> {
        self.filter.read().expect("direct::Gate filter 锁已中毒（fail-closed）").clone()
    }

    /// 换候选过滤（重新读过网卡以后）。`allow_loopback` 沿用原来的。之后 [`local_known`](Gate::local_known) 是 `true`。
    pub fn set_filter(&self, f: Filter) {
        let mut g = self.filter.write().expect("direct::Gate filter 锁已中毒（fail-closed）");
        #[cfg(any(test, feature = "test-hooks"))]
        let f = {
            let mut f = f;
            f.allow_loopback = g.allow_loopback;
            f
        };
        *g = Arc::new(f);
        self.local_known.store(true, Ordering::Release);
    }

    /// 建的时候没读到网卡（`NetEnv::addrs()` 失败，过滤是按空列表建的）：在 [`set_filter`](Gate::set_filter) 之前，
    /// 过滤挡不住对方报来的本机地址。要在起驱动任务之前调。
    pub(crate) fn mark_local_unknown(&self) {
        self.local_known.store(false, Ordering::Release);
    }

    /// 候选过滤里有本机地址集合：建的时候读到了网卡，或者之后读成功过一次。`false` 的时候不发起尝试、对方的 `cand` 回 `off`。
    pub fn local_known(&self) -> bool {
        self.local_known.load(Ordering::Acquire)
    }

    /// 长包头过滤。
    pub fn long_header_ok(&self, from: SocketAddr, now: Instant) -> bool {
        self.table().long_header_ok(from, now)
    }

    /// 分流时就丢掉的。`seg` 已经按签名判成 `class`（打洞或 STUN）。
    pub fn side_drop(&self, class: Class, from: SocketAddr, seg: &[u8], now: Instant) -> Option<SideDrop> {
        let f = self.filter();
        if f.drop_loopback_source(from.ip()) {
            return Some(SideDrop::Loopback);
        }
        match class {
            Class::Punch => {
                let Some(a) = probe::attempt_id(seg) else {
                    return Some(SideDrop::BadPunch);
                };
                self.table().admit_punch(&a, from, seg, &f, now)
            }
            Class::Stun => {
                let txid: [u8; 12] = seg.get(8..20)?.try_into().ok()?;
                (!self.stun().awaited(from, &txid)).then_some(SideDrop::UnawaitedStun)
            }
            Class::Quic => None,
        }
    }

    /// 本端拨一条 QUIC 连接：登记远端地址（连接关了调 [`client_unregister`](Gate::client_unregister)）。
    pub fn client_register(&self, remote: SocketAddr) {
        lock(&self.clients).entry(canonical(remote)).or_default().refs += 1;
    }

    pub fn client_unregister(&self, remote: SocketAddr) {
        let Ok(mut c) = self.clients.lock() else { return };
        let k = canonical(remote);
        if let Some(e) = c.get_mut(&k) {
            e.refs -= 1;
            if e.refs == 0 {
                c.remove(&k);
            }
        }
    }

    /// 交给 QUIC 的段：来源在表里的，记下 `dst_ip`（还原过）；`dst_ip` 是 `None` 的不改。
    pub fn client_saw(&self, from: SocketAddr, dst_ip: Option<IpAddr>) {
        let Some(ip) = dst_ip else { return };
        if let Some(e) = lock(&self.clients).get_mut(&canonical(from)) {
            e.ip = Some(ip.to_canonical());
        }
    }

    /// 本端当客户端的、拨到 `remote` 的连接的本地 IP（「本地 IP 不在了」用）。还没记到的是 `None`（按「拿不到本地 IP」处理）。
    pub fn client_local_ip(&self, remote: SocketAddr) -> Option<IpAddr> {
        lock(&self.clients).get(&canonical(remote)).and_then(|e| e.ip)
    }

    /// 表里有几项（测试用）。
    pub fn client_entries(&self) -> usize {
        lock(&self.clients).len()
    }
}

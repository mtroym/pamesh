//! 信箱连接表、会话游标、信令队列与合计字节额度管理。

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};

use axum::extract::ws::Utf8Bytes;
use pa_proto::bounded::{KIND_MAX, trunc};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc};

use super::frame::sort_convs;
use super::{MAX_SUBS, SIG_BYTES};
use crate::link::SIG_QUEUE;
use crate::member::Grant;
use crate::space::Space;
use crate::ws::Wire;

// —— 连接与订阅 ——

pub(super) struct Cursor {
    pub(super) seq: i64,
    /// 每次 sub 重置加 1：推送途中被重置的话，推完不能用旧位置覆盖
    pub(super) generation: u64,
}

pub(super) struct Conn {
    pub(super) id: u64,
    /// 注册序号（注册时在锁里定）：同一个 cid 多条连接时 who 取最早注册的那条
    pub(super) reg: AtomicU64,
    pub(super) space: Space,
    pub(super) cid: String,
    pub(super) roster_mode: bool,
    /// 允许 `mode=roster` 订阅的唯一名册会话
    pub(super) roster_conv: Option<String>,
    pub(super) wake: Notify,
    pub(super) wire: Arc<Wire>,
    pub(super) pos: Mutex<HashMap<String, Cursor>>,
    /// 成员认证过的（`docs/specs/hub-protocol.md` §2 第 7 步）：cid 就是名册里的，信令按这个成员计
    pub(super) grant: Option<Grant>,
}

impl Conn {
    pub(super) fn poke(&self) {
        self.wake.notify_one();
    }

    /// sys/ 开头的（名册、配对）每轮排在前面；只是每轮的先后，不是无限优先。
    pub(super) fn convs(&self) -> Vec<String> {
        let mut out: Vec<String> = self.pos.lock().expect("conn cursor mutex poisoned").keys().cloned().collect();
        sort_convs(&mut out);
        out
    }

    pub(super) fn at(&self, conv: &str) -> (i64, u64) {
        let p = self.pos.lock().expect("conn cursor mutex poisoned");
        p.get(conv).map(|c| (c.seq, c.generation)).unwrap_or((0, 0))
    }

    /// 推完一批后前进；期间被 sub 重置过就不动，返回 false 让推送任务从新位置再推。
    pub(super) fn advance(&self, conv: &str, generation: u64, seq: i64) -> bool {
        let mut p = self.pos.lock().expect("conn cursor mutex poisoned");
        match p.get_mut(conv) {
            Some(c) if c.generation == generation => {
                c.seq = seq;
                true
            }
            _ => false,
        }
    }

    /// 处理 sub：没订阅过就加上（不超过上限），订阅过就把位置挪到 after。返回是否新加。
    pub(super) fn reset(&self, conv: &str, after: i64) -> bool {
        let mut p = self.pos.lock().expect("conn cursor mutex poisoned");
        if let Some(c) = p.get_mut(conv) {
            c.seq = after;
            c.generation += 1;
            return false;
        }
        if p.len() >= MAX_SUBS {
            return false;
        }
        p.insert(conv.to_string(), Cursor { seq: after, generation: 0 });
        true
    }
}

/// 信令队列里的一项：编好的一帧，连同它占的那份合计额度（`SIG_BYTES`，按帧长）。额度跟着这一项走：
/// 写出去（写完才放）、连接关掉时队列里剩下的被丢，都随它一起 drop，自动还回去。
pub(super) struct SigItem {
    pub(super) frame: Utf8Bytes,
    pub(super) budget: OwnedSemaphorePermit,
    /// 开了成员认证时的分类额度：收方是只有令牌的连接时扣 `token_sig_bytes`，收方是认证过的连接时扣发送方那一份
    /// （成员自己的 `sig_bytes`，或只有令牌发送方的 `token_sig_bytes`）
    pub(super) _class: Option<OwnedSemaphorePermit>,
}

/// 所有信令队列共用的字节额度。
pub(super) struct SigBudget(pub(super) Arc<Semaphore>);

impl Default for SigBudget {
    fn default() -> SigBudget {
        SigBudget(Arc::new(Semaphore::new(SIG_BYTES)))
    }
}

/// 一条带了 `caps:["sig"]` 的正式连接（算在线、能收信令）。
pub(super) struct SigConn {
    /// hello 里自报的，截到 16 字节
    pub(super) kind: String,
    /// 注册时刻（Hub 墙钟毫秒）
    pub(super) since: i64,
    /// hello 里自报的认得的能力列表（`who` 透出给同空间对端）
    pub(super) caps: Vec<&'static str>,
    /// 这条收方连接是否经过成员认证（没认证的收方连接积压记在只有令牌的字节额度上，不吃发信成员自己的额度）
    pub(super) authed: bool,
    /// 信令发送队列（`SIG_QUEUE` 帧），帧是编好的文本
    pub(super) tx: mpsc::Sender<SigItem>,
}

impl SigConn {
    /// 新建，连同它的信令队列（`SIG_QUEUE` 帧）的接收端。
    pub(super) fn new(kind: &str, authed: bool, caps: Vec<&'static str>) -> (SigConn, mpsc::Receiver<SigItem>) {
        let (tx, rx) = mpsc::channel(SIG_QUEUE);
        (SigConn { kind: trunc(kind, KIND_MAX), since: crate::events::now_ms(), caps, authed, tx }, rx)
    }
}

#[derive(Default)]
pub(super) struct Registry {
    pub(super) conns: HashMap<u64, Arc<Conn>>,
    pub(super) by_conv: HashMap<String, HashSet<u64>>,
    /// `(Space, cid)` → 注册序号 → 带了 sig 的连接（BTreeMap：第一条就是最早注册的），按 Space 严格隔离
    pub(super) sigs: HashMap<(Space, String), BTreeMap<u64, SigConn>>,
    /// 所有信令队列合计的字节额度
    pub(super) sig_budget: SigBudget,
    pub(super) reg_n: u64,
    pub(super) closing: bool,
}

impl Registry {
    /// 把一条信令放进同一 `Space` 下 `to` 的每条带 sig 的连接的队列：满了（或者那条连接正在退出）、合计额度不够，都跳过、不计，从不等。
    /// 各个队列里放的是同一块内存（`Utf8Bytes` 的 clone 只加引用计数），额度按条各算一次（偏保守）。返回放进了几条。
    /// 开了成员认证时按收方连接选分类额度：收方认证过就扣 `sender_class`，收方只有令牌就扣 `token_class`。
    pub(super) fn deliver(
        &self,
        space: Space,
        to: &str,
        f: &Utf8Bytes,
        sender_class: Option<&Arc<Semaphore>>,
        token_class: Option<&Arc<Semaphore>>,
    ) -> usize {
        let Some(m) = self.sigs.get(&(space, to.to_owned())) else { return 0 };
        // 帧最多约 5.6 KB；真有超过 u32 的也只会拿不到额度
        let cost = u32::try_from(f.len()).unwrap_or(u32::MAX);
        let mut n = 0;
        for sc in m.values() {
            // 先占队列里的位置，再占额度：队列满的连接不去动额度；拿不到额度时占到的位置随 `slot` 丢掉还回去
            let Ok(slot) = sc.tx.try_reserve() else { continue };
            let Ok(budget) = self.sig_budget.0.clone().try_acquire_many_owned(cost) else { continue };
            let which = if sc.authed { sender_class } else { token_class };
            let class = match which {
                Some(c) => match c.clone().try_acquire_many_owned(cost) {
                    Ok(p) => Some(p),
                    Err(_) => continue,
                },
                None => None,
            };
            slot.send(SigItem { frame: f.clone(), budget, _class: class });
            n += 1;
        }
        n
    }
}

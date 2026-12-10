//! 信箱连接事件 → 共享名册的适配层。所有宿主共用这一份：把 pa-client
//! 的事件翻成 [`HubLinkEvent`]（`pa-gate` 的 `hub_link_event`），交给 [`crate::SharedRoster::on_hub_event`]；共享名册还没
//! 建好时记进 [`HubLinkLog`]，建好以后重放。宿主自己不再判断 welcome、`Up`、`Down` 的先后。
//!
//! pa-client 的事件按会话号（每段信箱会话一个，单调递增）交错到达，宿主必须按会话号处理：
//! - 首连、正常重连：`Welcome(s)`、`Up(s)`（旧会话的 `Down(s-1)` 在前）；
//! - 切换（先连新、再关旧）：`Welcome(新)`、`Up(新)`，旧会话的 `Down(旧)` 在后面，可能晚到下一次 `Up` 之后；
//! - failover：`Welcome(新)`、`Down(旧)`、`Up(新)`；
//! - 被弃用的拨号：可能只有 `Welcome(x)`，没有 `Up` / `Down`。
//!
//! 规则：
//! - `Welcome(s)`：`s` 是当前会话就当场生效；否则先存着（最多 [`MAX_PENDING`] 段），并当场把目标条数**只往高处**抬
//!   （新的 Hub 名册头只会让本端更严：丢了 `Up(s)` 时不会按上一段的旧目标报追平）；
//! - `Up(s)`：有 `Welcome(s)` 就连上和 welcome 一步生效（中间不出现 `Behind`）；没有就报落后，直到 `Welcome(s)` 到；
//!   比 `s` 老的存着的 welcome 作废；
//! - `Down(s)`：只认当前会话（或者当前没有会话）；切走的旧会话补发的 `Down` 不算断线；
//! - `AllFailed`：断线。

use std::collections::BTreeMap;

use super::SharedInner;
use crate::session_types::Event;

/// welcome 带的各会话名册头（`conv → last_seq`）；Hub 没带为 `None`。
pub type WelcomeHeads = Option<BTreeMap<String, i64>>;

/// 信箱连接的生命周期事件（按信箱会话号）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HubLinkEvent {
    /// 第 `session` 段信箱会话的 welcome。
    Welcome { session: u64, heads: WelcomeHeads },
    /// 第 `session` 段会话成了当前会话。
    Up { session: u64 },
    /// 第 `session` 段会话断了。
    Down { session: u64 },
    /// 这一轮所有路径都连不上（没有当前会话）。
    AllFailed,
    /// Hub 上这个会话短于本地游标（只认名册会话）。
    CursorAhead { conv: String },
}

/// 最多存几段还没等到 `Up` 的会话的 welcome（被弃用的拨号也会发 welcome，不会有 `Up` / `Down`）。
pub(crate) const MAX_PENDING: usize = 8;

/// [`LinkTrack`] 最多记这么多个会话「丢掉的 welcome 报过的名册头」。键来自 Hub 发的 welcome，pa-client 不过滤；
/// 不设上限的话，出错或作恶的 Hub 让切换用的拨号拿到 welcome 就关（不发 `Up` / `Down`），每次换一批会话名，挤出 8 段以后
/// 就一直涨。取 Hub 一次 welcome 最多带的会话数（`pa_proto::MAX_SUBS`）：诚实的 Hub 只报这个客户端订阅的那几个会话，到不了。
/// 超了不再记新键，补喂按 fail-closed 处理（见 [`LinkTrack::replay`]）。不按「只记名册会话那种 `sys/` 前缀」过滤：作恶的 Hub
/// 编 `sys/` 下的会话名一样能一直涨，挡不住。
pub(crate) const MAX_DROPPED_KEYS: usize = pa_proto::MAX_SUBS;

/// 补喂「已经丢掉、但抬过目标条数」的 welcome 时用的会话号：`Welcome(这个号)` 再跟一个 `Down(这个号)`，
/// 新名册只抬目标、不留存着的 welcome，也不碰当前会话。pa-client 的会话号从 1 起递增，到不了这个值。
const REPLAY_RAISE_SESSION: u64 = u64::MAX;

/// 一个事件对共享名册的效果（[`LinkTrack::feed`] 判，`SharedInner` 执行）。
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Effect {
    /// 当前会话连上了，带着它的 welcome，一步生效。
    Connected(WelcomeHeads),
    /// 当前会话连上了，还没有它的 welcome：落后到它的 welcome 来。
    ConnectedUnwelcomed,
    /// 当前会话的 welcome（`Up` 之后才到，或者又来了一次）。
    Welcome(WelcomeHeads),
    /// 别的会话的 welcome：只把目标条数往高处抬。
    Raise(WelcomeHeads),
    /// 当前会话断了、或者全部连不上。
    Disconnected,
    CursorAhead(String),
    None,
}

/// 按会话号跟踪信箱连接（共享名册里一份，[`HubLinkLog`] 里一份）。
#[derive(Clone, Debug, Default)]
pub(crate) struct LinkTrack {
    /// 当前会话（`Up` 过、还没 `Down`）。
    active: Option<u64>,
    /// 最近一段 `Up` 过的会话和它收到的 welcome（断了以后也留着，重放用）。
    last: Option<(u64, Option<WelcomeHeads>)>,
    /// 最近一次生效的 welcome 是哪一段会话的（重放用：之后那一段没等到 welcome 时，名册「追平过」这件事也要补上）。
    applied: Option<(u64, WelcomeHeads)>,
    /// 还没等到 `Up` 的各段会话的 welcome。
    pending: BTreeMap<u64, WelcomeHeads>,
    /// 最近一次生效的 welcome 之后，没等到 `Up` 就丢掉的 welcome（`Down` 了、存满了被挤掉、比后来 `Up` 的会话老）报过的
    /// 各会话最高名册头。它们当时抬过的目标条数，直接喂的名册一直留着（到下一次生效的 welcome 才按那一段重置），补喂要
    /// 照样抬（修之前补喂忘了这一笔，丢了 `Up(s)` 又来 `Down(s)` 时比逐个喂松）。
    dropped: BTreeMap<String, i64>,
    /// `dropped` 记满了 [`MAX_DROPPED_KEYS`] 个会话、又来了没记下的：漏记的里可能有名册会话，补喂 fail-closed。
    /// 和 `dropped` 一起在生效的 welcome 时清掉。
    dropped_overflow: bool,
    /// 断着（当前会话 `Down` 了、`AllFailed`），还没有新的 `Up`。
    down: bool,
}

impl LinkTrack {
    pub(crate) fn feed(&mut self, ev: &HubLinkEvent) -> Effect {
        match ev {
            HubLinkEvent::Welcome { session, heads } => {
                if self.active == Some(*session) {
                    self.last = Some((*session, Some(heads.clone())));
                    self.applied = Some((*session, heads.clone()));
                    self.clear_dropped();
                    return Effect::Welcome(heads.clone());
                }
                // 同一段会话的 welcome 又来一次（pa-client 不会这样发，补喂要经得起）：被顶掉的那次也抬过目标
                if let Some(old) = self.pending.insert(*session, heads.clone()) {
                    self.note_dropped(&old);
                }
                while self.pending.len() > MAX_PENDING {
                    if let Some((_, h)) = self.pending.pop_first() {
                        self.note_dropped(&h);
                    }
                }
                Effect::Raise(heads.clone())
            }
            HubLinkEvent::Up { session } => {
                if self.active == Some(*session) {
                    return Effect::None;
                }
                let w = self.pending.remove(session);
                let older: Vec<u64> = self.pending.range(..*session).map(|(s, _)| *s).collect();
                for s in older {
                    if let Some(h) = self.pending.remove(&s) {
                        self.note_dropped(&h);
                    }
                }
                self.active = Some(*session);
                self.down = false;
                self.last = Some((*session, w.clone()));
                match w {
                    Some(h) => {
                        self.applied = Some((*session, h.clone()));
                        self.clear_dropped();
                        Effect::Connected(h)
                    }
                    None => Effect::ConnectedUnwelcomed,
                }
            }
            HubLinkEvent::Down { session } => {
                if let Some(h) = self.pending.remove(session) {
                    self.note_dropped(&h);
                }
                if self.active.is_some_and(|a| a != *session) {
                    return Effect::None;
                }
                self.lost();
                Effect::Disconnected
            }
            HubLinkEvent::AllFailed => {
                self.lost();
                Effect::Disconnected
            }
            HubLinkEvent::CursorAhead { conv } => Effect::CursorAhead(conv.clone()),
        }
    }

    /// 一个没等到 `Up` 就丢掉的 welcome：记下它报过的名册头（只往高处记）；记满 [`MAX_DROPPED_KEYS`] 个会话以后新的会话不再记，
    /// 标成记不全。
    fn note_dropped(&mut self, heads: &WelcomeHeads) {
        for (conv, h) in heads.iter().flatten() {
            if let Some(e) = self.dropped.get_mut(conv) {
                *e = (*e).max(*h);
            } else if self.dropped.len() < MAX_DROPPED_KEYS {
                self.dropped.insert(conv.clone(), *h);
            } else {
                self.dropped_overflow = true;
            }
        }
    }

    /// 一次 welcome 生效了（逐个喂的名册按它重置目标）：之前丢掉的 welcome 抬过的都不再算。
    fn clear_dropped(&mut self) {
        self.dropped.clear();
        self.dropped_overflow = false;
    }

    /// 断线（也给不带会话号的 `on_home_disconnected` 用：之后同一段会话的 welcome 不再当成当前会话的）。
    pub(crate) fn lost(&mut self) {
        self.active = None;
        self.down = true;
    }

    /// 当前会话（`Up` 过、还没断）。
    pub(crate) fn active(&self) -> Option<u64> {
        self.active
    }

    /// 还没等到 `Up` 的 welcome 里报的最高名册头（当前会话的 welcome 生效以后，照样按它们往高处抬）。
    pub(crate) fn pending_max(&self, conv: &str) -> Option<i64> {
        self.pending.values().filter_map(|h| head_of(h, conv)).max()
    }

    /// 一串等价的事件：喂给一份新的共享名册，效果和当初逐个喂的一样、不会更松（`CursorAhead` 不记）。
    ///
    /// 丢掉的 welcome 报过的会话记不全时（`dropped_overflow`），不知道漏记的里有没有名册会话、抬过多高，补喂不带
    /// 任何生效的 welcome：新名册连上了但没有这一段的 welcome，报落后，直到下一次生效的 welcome（只会比逐个喂的严）。
    fn replay(&self) -> Vec<HubLinkEvent> {
        let mut out = Vec::new();
        let complete = !self.dropped_overflow;
        if complete
            && let Some((p, h)) = &self.applied
            && self.last.as_ref().is_none_or(|(s, _)| s != p)
        {
            out.push(HubLinkEvent::Welcome { session: *p, heads: h.clone() });
            out.push(HubLinkEvent::Up { session: *p });
        }
        if let Some((s, w)) = &self.last {
            if complete && let Some(h) = w {
                out.push(HubLinkEvent::Welcome { session: *s, heads: h.clone() });
            }
            out.push(HubLinkEvent::Up { session: *s });
        }
        if self.down {
            out.push(HubLinkEvent::AllFailed);
        }
        if !self.dropped.is_empty() {
            // 丢掉的 welcome 抬过的目标：只抬、不留（`Down` 掉这个号），和当初逐个喂时一样
            out.push(HubLinkEvent::Welcome { session: REPLAY_RAISE_SESSION, heads: Some(self.dropped.clone()) });
            out.push(HubLinkEvent::Down { session: REPLAY_RAISE_SESSION });
        }
        out.extend(self.pending.iter().map(|(s, h)| HubLinkEvent::Welcome { session: *s, heads: h.clone() }));
        out
    }
}

/// 这个名册会话在 welcome 里的名册头。
pub(crate) fn head_of(heads: &WelcomeHeads, conv: &str) -> Option<i64> {
    heads.as_ref().and_then(|m| m.get(conv).copied())
}

/// 共享名册还没建好（或者以后才挂上）时，宿主把连接事件记在这里，挂上时用 [`HubLinkLog::replay`] 补喂。
/// 只记跟踪会话要用的那一点状态（当前 / 最近一段会话和它的 welcome、存着的 welcome、丢掉的 welcome 抬过的名册头、
/// 断没断），不记整串事件。补喂的名册在任何时刻都不比逐个喂的松：逐个喂不是追平时，补喂的也不是（`link_tests.rs` 穷举
/// 比对）；反过来不一定相等（比如补喂的名册没有逐个喂时「追平过」的那段历史，失联计时可能不开始）。占的内存有上限：存着的
/// welcome 最多 8 段，丢掉的 welcome 报过的名册头最多记 64 个会话（`pa_proto::MAX_SUBS`），超了补喂按落后处理。
#[derive(Clone, Debug, Default)]
pub struct HubLinkLog(LinkTrack);

impl HubLinkLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&mut self, ev: &HubLinkEvent) {
        let _ = self.0.feed(ev);
    }

    /// 补喂给新挂上的共享名册的事件（按这个顺序逐个 [`crate::SharedRoster::on_hub_event`]）。
    pub fn replay(&self) -> Vec<HubLinkEvent> {
        self.0.replay()
    }

    /// 当前会话（`Up` 过、还没断）；宿主据此显示连没连着，不要自己再按会话号判断一遍。
    pub fn active(&self) -> Option<u64> {
        self.0.active()
    }
}

impl SharedInner {
    /// 一个信箱连接事件（规则见模块说明）。
    pub(crate) fn on_hub_event(&mut self, ev: &HubLinkEvent, rconv: &str, emit: &mut dyn FnMut(Event)) {
        match self.link.feed(ev) {
            Effect::Connected(h) | Effect::Welcome(h) => {
                self.on_welcome(head_of(&h, rconv), emit);
                // 还没 `Up` 的会话报过更高的名册头：当前会话的 welcome 生效以后照样只往高处抬（先后不影响结果）
                if let Some(p) = self.link.pending_max(rconv) {
                    self.raise_target(p, emit);
                }
            }
            Effect::ConnectedUnwelcomed => self.connected_unwelcomed(emit),
            Effect::Raise(h) => {
                if let Some(t) = head_of(&h, rconv) {
                    self.raise_target(t, emit);
                }
            }
            Effect::Disconnected => self.mark_disconnected(emit),
            Effect::CursorAhead(conv) => {
                if conv == rconv {
                    self.begin_resync(emit);
                }
            }
            Effect::None => {}
        }
    }

    /// 别的会话的 welcome 报的名册头：只往高处抬目标条数，不动连没连上、有没有 welcome。和 `on_welcome` 一样，
    /// 抬了以后没追平就开始失联计时（连着却一直没追平也算）。
    fn raise_target(&mut self, h: i64, emit: &mut dyn FnMut(Event)) {
        if h <= self.roster_target {
            return;
        }
        self.roster_target = h;
        if self.roster_seq < h && self.ever_caught_up && self.home_lost_since.is_none() {
            self.home_lost_since = Some(self.now());
        }
        self.poll_timers(emit);
        self.changes += 1;
    }

    /// `Up(s)` 时还没有 `Welcome(s)`：连上了，但上一段的 welcome 不算数，落后到这一段的 welcome 来；
    /// 失联计时照走（10 分钟转 `HomeUnreachable`）。
    fn connected_unwelcomed(&mut self, emit: &mut dyn FnMut(Event)) {
        let now = self.now();
        if !self.home_connected {
            // 断联期间不计入 ROSTER_WAIT，重连时重置计时起点防止离线时长瞬时误消 ahead_n
            self.ahead_since = now;
        }
        self.home_connected = true;
        self.welcomed = false;
        if self.ever_caught_up && self.home_lost_since.is_none() {
            self.home_lost_since = Some(now);
        }
        self.poll_timers(emit);
        self.changes += 1;
    }
}

#[cfg(test)]
#[path = "link_tests.rs"]
mod tests;

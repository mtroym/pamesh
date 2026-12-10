//! 通道交付与读写操作：OPEN / ACCEPT / REJECT / DATA / CREDIT / CLOSE / RESET。

use bytes::Bytes;
use std::io;
use std::task::{Context, Poll};
use tokio::sync::oneshot;
use tokio::time::Instant;

use super::chan::{Chan, ChanState, EndCause, HandlerSlot, OpenOutcome};
use super::{AcceptErr, Core, DialSlot, Effect, EndKind, LinkEvent, OpenErr, Phase, VoidBy, chan_err, truncate_utf8};
use crate::consts::*;
use crate::error::{ChannelReset, LocalReason};
use crate::types::Role;
use crate::wire::json::Ctrl;
use crate::wire::sess::{self as sf, FrameKind, SFrame};

impl Core {
    // ═════════════ 接收：交付 ═════════════

    pub(super) fn deliver(&mut self, f: SFrame, now: Instant) {
        if f.ch == 0 {
            match f.kind {
                FrameKind::Ctrl => match Ctrl::parse(&f.content) {
                    // 主控方收到对方的 netchg：直连路由发探测 PING
                    Ok(Ctrl::NetChg) if self.role == Role::Initiator => self.on_peer_netchg(now),
                    // cand / route 是升级尝试的，尝试表在 node 那层；响应方收到的 netchg、未知的 t 忽略
                    Ok(c @ (Ctrl::Cand { .. } | Ctrl::Route { .. })) => self.push_event(LinkEvent::Ctrl(c)),
                    Ok(c) => self.log(&format!("ctrl ignored: {c:?}")),
                    Err(e) => self.log(&format!("ctrl format error, ignored: {e}")),
                },
                FrameKind::End => {
                    let (reason, ok) = sf::reason_text(&f.content);
                    if !ok {
                        self.log("END reason not utf-8, treated as empty");
                    }
                    self.on_peer_end(&reason, now);
                }
                // 到达时查过：通道 0 上只有 CTRL / END
                _ => {}
            }
            return;
        }
        let ch = f.ch;
        let ours = (ch % 2 == 1) == (self.role == Role::Initiator);
        if f.kind == FrameKind::Open {
            // OPEN：号必须正好是对方的下一个号；本端的奇偶、跳号都是违规
            if ours || ch as u64 != self.next_peer_ch {
                self.violation(format!("OPEN on channel {ch} (want {})", self.next_peer_ch), now);
                return;
            }
            self.next_peer_ch += 2;
            self.on_open(ch, &f.content, now);
            return;
        }
        let active = self.chans.get(&ch).is_some_and(|c| !c.ended());
        if !active {
            let next = if ours { self.next_local_ch } else { self.next_peer_ch };
            if (ch as u64) < next {
                // 开过、已经结束了：丢掉（在途的，不算违规）。顺带记账：
                // - 本端 RESET 过、还没等到回应的 OPEN 等到了 ACCEPT / REJECT，不再算「等回应」；
                // - 对方 RESET 了：这个通道在待发区里剩下的帧（REJECT、RESET、CREDIT、CLOSE）都丢掉。
                //   本端开的、还没等到回应的通道上对方发 RESET = 接的一方在回 ACCEPT 之前 RESET，
                //   会话级违规。
                match f.kind {
                    FrameKind::Reject if ours && self.reset_unanswered.remove(&ch) => {
                        // 对方的 REJECT 结束了这个通道：本端还没发出去的 RESET 不用发了（通道一结束就不用发）
                        self.pending.drop_channel(ch);
                        self.wake_waiters();
                    }
                    FrameKind::Accept if ours && self.reset_unanswered.remove(&ch) => self.wake_waiters(),
                    FrameKind::Reset if ours && self.reset_unanswered.contains(&ch) => {
                        self.violation(format!("RESET before ACCEPT on {ch}"), now);
                    }
                    FrameKind::Reset => self.pending.drop_channel(ch),
                    _ => {}
                }
                return;
            }
            self.violation(format!("{:?} on never-opened channel {ch}", f.kind), now);
            return;
        }
        if let Err(why) = self.on_chan_frame(ch, f.kind, f.content) {
            self.violation(why, now);
        }
    }

    fn on_open(&mut self, ch: u32, content: &[u8], now: Instant) {
        let (svc, params) = sf::split_open(content);
        // 等回应的 OPEN 是开通道一方的义务：数「交付过、本端还没回 ACCEPT / REJECT、
        // 也没被对方 RESET 的 OPEN」，算上这一个，超过 16 个 = 会话级违规。诚实的一方不会被冤枉。
        // 「回了」按 ACCEPT / REJECT **分到 `seq`** 算：还在等处理函数的、ACCEPT 在等
        // 普通额度的（状态还是 AwaitDecision），加上待发区里的 REJECT。ACCEPT 规范允许在处理函数做决定时就算，这里也按
        // 分到 `seq` 算：只会数得更多，论证同上，诚实的一方照样不会被冤枉；待发的 REJECT 因此最多 16 个。
        // 这一条放在最前面：不管这个 OPEN 会被怎么回，交付它的这一刻它都在「等回应」。
        let waiting = self.chans.values().filter(|c| !c.local && c.state == ChanState::AwaitDecision).count() + self.pending.rejects();
        if waiting + 1 > OPENS_WAITING_MAX {
            self.violation(format!("OPEN {ch}: more than {OPENS_WAITING_MAX} OPENs waiting for an answer"), now);
            return;
        }
        // 其余按 `docs/specs/link-protocol.md` §3.1 的校验先后及防枚举要求：
        // 结束中 → closing；服务名字符不合规、没注册或被 `ConnPolicy::allow_service` 拒 → nosvc（早于 bad / limit，
        // 根除 bad/limit 侧信道）；参数 → bad；通道数或者没做决定的处理函数到上限 → limit；都过了才调处理函数
        if self.is_closing() {
            self.auto_reject(ch, "closing", now);
            return;
        }
        let service = String::from_utf8_lossy(svc).into_owned();
        if !sf::valid_service_name(svc) || self.svc_known.as_ref().is_some_and(|known| !known(&service, params)) {
            self.auto_reject(ch, "nosvc", now);
            return;
        }
        if !sf::valid_json_blob(params) {
            self.auto_reject(ch, "bad", now);
            return;
        }
        // 对方开的、没结束的通道：本端的 RESET / REJECT / CLOSE 还在待发区里的也算没结束（
        // 分到 `seq` 才算结束），和 `poll_open` 数本端开的通道同一个口径
        let peer_odd = self.role == Role::Responder;
        let peer_open = self.chans.values().filter(|c| !c.local && !c.ended()).count()
            + self.pending.ending_channels().filter(|ch| (ch % 2 == 1) == peer_odd && self.chans.get(ch).is_none_or(|c| c.ended())).count();
        if peer_open >= self.lim.channels_open || self.undecided_handlers() >= self.lim.handlers_undecided {
            self.auto_reject(ch, "limit", now);
            return;
        }
        // 这个对端（同一个本地身份上所有和它的会话合起来，会话拆了、句柄还攥着的也算）没做决定的处理函数到上限：也回 `limit`。
        // 放在最后：前面哪一项回了 REJECT 都不占名额
        let Some(slot) = HandlerSlot::claim(&self.peer_handlers, self.lim.handlers_undecided_per_peer) else {
            self.auto_reject(ch, "limit", now);
            return;
        };
        let mut c = Chan::new(ch, false, ChanState::AwaitDecision, service.clone());
        c.undecided = Some(slot);
        self.chans.insert(ch, c);
        self.idle_since = None;
        // node 起任务跑处理函数（Effect 在会话的计时协程里处理，这时可能已经晚了一步：通道已经结束的，node 不再起）
        self.effects.push(Effect::Incoming { ch, service, params: Bytes::copy_from_slice(params) });
    }

    fn on_chan_frame(&mut self, ch: u32, kind: FrameKind, content: Bytes) -> Result<(), String> {
        enum After {
            Nothing,
            End(EndCause),
            PeerReset(String),
            EndByClose,
            ResetBad,
        }
        let closing = self.is_closing();
        let c = self.chans.get_mut(&ch).ok_or("no chan")?;
        let after = match (kind, c.state) {
            (FrameKind::Reset, ChanState::OpenSent) => {
                // 接的一方在回 ACCEPT / REJECT 之前只能回 REJECT；它的 RESET 出现在 ACCEPT 之前 = 会话级违规
                return Err(format!("RESET before ACCEPT on {ch}"));
            }
            (FrameKind::Accept, ChanState::OpenSent) if closing => {
                // 本端在结束中、对方接受了：通道在本地以 RESET closing 交给上层（结束流程第 2 步），不重试
                c.state = ChanState::Open;
                After::End(EndCause::Local(LocalReason::Closing))
            }
            (FrameKind::Reset, _) => {
                // 原因不是合法 UTF-8 当空串处理
                let (reason, _) = sf::reason_text(&content);
                After::PeerReset(reason)
            }
            (FrameKind::Accept, ChanState::OpenSent) => {
                c.state = ChanState::Open;
                c.start_windows();
                // 等到回应了：空出一个「等回应」的名额
                for w in self.quota_waiters.drain(..) {
                    w.wake();
                }
                if sf::valid_json_blob(&content) {
                    if let Some(tx) = c.open_tx.take() {
                        let _ = tx.send(OpenOutcome::Accepted(content));
                    }
                    After::Nothing
                } else {
                    // ACCEPT 结果不合规：开通道的一方 RESET `bad`
                    After::ResetBad
                }
            }
            (FrameKind::Reject, ChanState::OpenSent) => {
                let (reason, _) = sf::reason_text(&content);
                // REJECT `closing` 只在本端已经进入结束中时自动重试（第 1 种）：在交付它的这一刻判
                let retry = closing && reason == "closing";
                if let Some(tx) = c.open_tx.take() {
                    let _ = tx.send(OpenOutcome::Rejected { reason: reason.clone(), retry });
                }
                After::PeerReset(reason)
            }
            (FrameKind::Data, ChanState::Open) => {
                if c.rd_closed {
                    return Err(format!("DATA after CLOSE on {ch}"));
                }
                // 接收方记「给出的总额度」和「收到的 DATA 总字节」：收到的超过给出的 = 违规
                c.recv_total += content.len() as u64;
                if c.recv_total > c.given_total {
                    return Err(format!("DATA beyond window on {ch}"));
                }
                c.buf.extend_from_slice(&content);
                if let Some(w) = c.read_waker.take() {
                    w.wake();
                }
                After::Nothing
            }
            (FrameKind::Credit, ChanState::Open) => {
                if c.wr_closed {
                    // 本端已经 CLOSE 了写方向，之后到的 CREDIT 忽略
                    return Ok(());
                }
                let n = u32::from_be_bytes([content[0], content[1], content[2], content[3]]) as u64;
                c.credit_total += n;
                // 发送方算的窗口超过 256 KiB = 违规
                if c.window() > CHAN_WINDOW {
                    return Err(format!("CREDIT makes window > 256 KiB on {ch}"));
                }
                if let Some(w) = c.write_waker.take() {
                    w.wake();
                }
                After::Nothing
            }
            (FrameKind::Close, ChanState::Open) => {
                if c.rd_closed {
                    return Err(format!("second CLOSE on {ch}"));
                }
                c.rd_closed = true;
                if let Some(w) = c.read_waker.take() {
                    w.wake();
                }
                // 两个方向都 CLOSE 了 = 结束：待发区里剩下的 CREDIT 丢掉。本端的 CLOSE 要是还在
                // 待发区里，照发：它分到 `seq` 之前这个通道还算没结束，见 `Pending::ending_channels`
                if c.wr_closed { After::EndByClose } else { After::Nothing }
            }
            (k, s) => return Err(format!("{k:?} in state {s:?} on {ch}")),
        };
        match after {
            After::Nothing => {}
            After::End(r) => self.end_chan(ch, Some(r), None),
            After::PeerReset(r) => {
                self.end_chan(ch, Some(EndCause::Peer(r)), None);
                // 通道被对方的 RESET / REJECT 结束：丢掉它在待发区里剩下的所有帧
                self.pending.drop_channel(ch);
            }
            After::EndByClose => {
                self.end_chan(ch, None, None);
                self.pending.drop_credit(ch);
            }
            After::ResetBad => {
                if let Some(c) = self.chans.get_mut(&ch)
                    && let Some(tx) = c.open_tx.take()
                {
                    let _ = tx.send(OpenOutcome::Reset(ChannelReset::Local(LocalReason::Bad)));
                }
                self.reset_chan(ch, EndCause::Local(LocalReason::Bad), b"bad");
            }
        }
        Ok(())
    }

    /// 通道在协议上结束：叫醒句柄；预留读空或句柄 drop 才放（以 RESET 结束、接收缓冲已经读空、读端句柄已经没了的当场放，
    /// 两边 CLOSE 结束、还有没读走的数据的等 `poll_read` 读空或 `handle_dropped` / `request_dropped`）。
    /// 按「通道一结束就清干净」：撤掉它登记了、在等普通额度的
    /// ACCEPT（等着的 `accept` 返回错误），取消还没做决定的处理函数；在等普通额度的 DATA 被叫醒后看到通道结束、返回错误。
    /// `cause` 为 `Some` = 以 RESET 结束（丢掉没读的数据）；`send`：本端要发的 RESET 帧的原因（进待发区）。
    pub(super) fn end_chan(&mut self, ch: u32, cause: Option<EndCause>, send: Option<&[u8]>) {
        let void_by_bye = matches!(self.ended_kind, Some(EndKind::Void(VoidBy::Bye(_))));
        let Some(c) = self.chans.get_mut(&ch) else { return };
        if c.ended() {
            return;
        }
        if send.is_some() && c.local && c.state == ChanState::OpenSent {
            // OPEN 还没等到回应就由本端 RESET：RESET 分到 seq 之前照样算「等回应」
            self.reset_unanswered.insert(ch);
        }
        c.state = ChanState::Ended;
        if c.reset.is_none() {
            c.reset = cause.clone();
        }
        // RESET：两个方向立即结束，丢掉没读的数据。读的一方之后读到的是这个 RESET，不是 EOF。
        // 以 RESET 结束的、两边 CLOSE 结束时已经读空了的，接收缓冲连容量一起还：活着时读走的部分 `advance` 不还容量，
        // 最多一个窗口 256 KiB，下面预留当场放，句柄还在的话这块就漏在预算外。没读空的等读空再还（`poll_read`）
        if cause.is_some() || c.buf.is_empty() {
            c.buf = Default::default();
        }
        if let Some(tx) = c.open_tx.take() {
            let r = cause.as_ref().and_then(EndCause::channel_reset).unwrap_or(ChannelReset::Local(LocalReason::Lost));
            // 自动重试第 3 种：OPEN 还没写到任何一条路由上（seq 大于发出过的最大序号），或者 `new` 在被确认之前因为收到
            // 对方的 BYE 作废（对方没交付过它）。写出去过的不重试：对方可能已经收到、处理函数可能已经开始。
            let unsent = c.local && (c.open_seq > self.max_written || void_by_bye);
            let _ = tx.send(if unsent { OpenOutcome::Unsent(r) } else { OpenOutcome::Reset(r) });
        }
        if c.undecided.is_some()
            && let Some(t) = c.task.take()
        {
            // 通道在做决定之前结束：取消处理函数。取消是异步的：句柄 drop 之前它照样算在 32 个里
            t.abort();
        }
        // 登记了、还没分到 `seq` 的 ACCEPT 撤掉，之后也不补发它和它后面的 RESET
        let had_accept = c.accept_result.take().is_some();
        c.wake_all();
        // 预留什么时候放：以 RESET 结束的（上面已经丢掉了没读的数据）、接收缓冲已经读空的、读端
        // 句柄已经没了的，当场放；两边 CLOSE 结束、接收缓冲里还有没读走的数据的，等读空（`poll_read`）或者句柄 drop
        // （`handle_dropped`）再放：那些数据还在内存里
        let release = c.reserved && (c.buf.is_empty() || !c.handle_alive);
        if release {
            c.reserved = false;
        }
        let drop_entry = !c.handle_alive;
        if had_accept {
            self.accept_queue.retain(|x| *x != ch);
        }
        if release {
            self.release_chan_reserve();
        }
        if let Some(reason) = send {
            self.pending.reset(ch, Bytes::copy_from_slice(reason));
            self.promote_pending();
        }
        if drop_entry {
            self.chans.remove(&ch);
        }
        if !self.has_open_channels() && !self.idle_paused && self.idle_since.is_none() {
            self.idle_since = Some(Instant::now());
        }
        self.wake_waiters();
        self.driver.notify_one();
    }

    /// 放掉一个通道的预留，见 [`Core::chan_release`]。
    pub(super) fn release_chan_reserve(&mut self) {
        match &self.chan_release {
            Some(f) => f(),
            None => self.effects.push(Effect::ReleaseChannel),
        }
    }

    /// 删掉一个已经结束、句柄也没了的通道表项。预留还没放的（两边 CLOSE 结束时接收缓冲里还有没读的）这时放。
    /// 会话结束以后句柄才陆续 drop 的（取消是异步的、服务过一会儿才放 `Channel`），通道表跟着收缩：`finish` 只能按那时
    /// 还活着的句柄收缩，最后一个句柄放掉之前 `Core` 一直在。
    fn remove_chan(&mut self, ch: u32) {
        if self.chans.remove(&ch).is_some_and(|c| c.reserved) {
            self.release_chan_reserve();
        }
        if self.phase == Phase::Ended {
            self.chans.shrink_to_fit();
        }
    }

    /// 本端 RESET 一个通道（句柄 drop、显式 reset、Dial 超时）：发 RESET 帧（进待发区，不阻塞）。
    /// 会话已结束时不发（通道已经在本地结束了）。
    pub fn local_reset(&mut self, ch: u32, reason: &str) {
        self.reset_chan(ch, EndCause::Own, reason.as_bytes());
    }

    fn reset_chan(&mut self, ch: u32, cause: EndCause, reason: &[u8]) {
        if self.chans.get(&ch).is_some_and(|c| !c.local && c.state == ChanState::AwaitDecision) {
            // 接的一方在它的 ACCEPT 分到 `seq` 之前只能回 REJECT
            self.request_dropped(ch);
            return;
        }
        // 原因最多 256 字节：调用方查过，这里兜底截断，免得对方在到达时判违规
        let reason = &reason[..reason.len().min(MAX_REASON)];
        let send = (self.phase == Phase::Active || self.is_closing()).then_some(reason);
        self.end_chan(ch, Some(cause), send);
    }

    // ═════════════ 通道操作（给 Channel 句柄和 Dial 用）═════════════

    /// 一个 Dial 开始在这个会话上开通道（[`Core::poll_open_slot`] 之前调）。和 [`Core::dial_end`] 成对。
    pub fn dial_begin(&mut self) {
        self.pending_dials += 1;
        self.idle_since = None;
    }

    /// 这个 Dial 不再在这个会话上等了（OPEN 分到了 `seq`、出错、超时、被撤掉）：`slot` 为 true = 它还占着「等回应」
    /// 的名额（还没分到 `seq`），放掉。
    pub fn dial_end(&mut self, slot: bool) {
        self.pending_dials = self.pending_dials.saturating_sub(1);
        if slot {
            self.open_slots = self.open_slots.saturating_sub(1);
            self.wake_waiters();
        }
        if !self.has_open_channels() && !self.idle_paused && self.idle_since.is_none() {
            self.idle_since = Some(Instant::now());
        }
    }

    /// 测试用：一次 Dial（预留总是成功，`Pending` 时放掉占的名额，像是 Dial 撤掉了）。
    #[cfg(test)]
    pub fn poll_open(
        &mut self,
        cx: &mut Context<'_>,
        service: &str,
        params: &[u8],
    ) -> Poll<Result<(u32, oneshot::Receiver<OpenOutcome>), OpenErr>> {
        let mut st = DialSlot::default();
        self.dial_begin();
        let r = self.poll_open_slot(cx, service, params, &mut st, &mut || true);
        self.dial_end(st.slot);
        r
    }

    /// Dial：开一个通道。依次：查会话可用 → 本端通道数 → 占「等回应」的名额（占不到登记 waker 返回
    /// `Pending`）→ 预留 256 KiB（`reserve`，叶子锁；预留不到报 busy）→ 等普通额度 → 分 `seq`、分通道号。
    /// `st` 由调用方保存、每次原样传进来；返回 `Ready` 时名额一定已经放掉（成了「OPEN 已发」的通道，或者出错放掉了），
    /// 成功时预留交给了通道（`st.reserved` 清掉），出错时预留还在 `st` 里，由调用方放。
    pub fn poll_open_slot(
        &mut self,
        cx: &mut Context<'_>,
        service: &str,
        params: &[u8],
        st: &mut DialSlot,
        reserve: &mut dyn FnMut() -> bool,
    ) -> Poll<Result<(u32, oneshot::Receiver<OpenOutcome>), OpenErr>> {
        // 上层调用之前也先比一次钟
        self.sleep_sync(Instant::now());
        let r = self.poll_open_inner(cx, service, params, st, reserve);
        if r.is_ready() && st.slot {
            st.slot = false;
            self.open_slots = self.open_slots.saturating_sub(1);
            // 成功时名额转给了这个「OPEN 已发」的通道，不用叫醒别人；出错时空出了一个
            if matches!(r, Poll::Ready(Err(_))) {
                self.wake_waiters();
            }
        }
        r
    }

    fn poll_open_inner(
        &mut self,
        cx: &mut Context<'_>,
        service: &str,
        params: &[u8],
        st: &mut DialSlot,
        reserve: &mut dyn FnMut() -> bool,
    ) -> Poll<Result<(u32, oneshot::Receiver<OpenOutcome>), OpenErr>> {
        // 给 OPEN 分 `seq` 之前查会话没进结束中、没结束：不可用就不分，Dial 照第 2 种从头再来。
        // 「这个 Dial 还在这个会话上」由调用方保证：超时、被取消、转走的 Dial 不会再 poll 到这里。
        match self.phase {
            Phase::Active => {}
            Phase::Closing(_) => return Poll::Ready(Err(OpenErr::Unavailable(LocalReason::Closing))),
            Phase::Ended => {
                let r = self.ended_kind.as_ref().map_or(LocalReason::Lost, EndKind::reset_reason);
                return Poll::Ready(Err(OpenErr::Unavailable(r)));
            }
        }
        if self.next_local_ch > u32::MAX as u64 {
            // 号用完就不在这个会话上开新通道，Dial 换新会话
            return Poll::Ready(Err(OpenErr::Unavailable(LocalReason::Lost)));
        }
        if !sf::valid_service_name(service.as_bytes()) || params.len() > MAX_JSON_BLOB {
            return Poll::Ready(Err(OpenErr::Invalid));
        }
        // 自己开的、没结束的通道：CLOSE / RESET 还在待发区里的也算没结束（对方还没收到）
        let local_odd = self.role == Role::Initiator;
        let mine_open = self.chans.values().filter(|c| c.local && !c.ended()).count()
            + self
                .pending
                .ending_channels()
                .filter(|ch| (ch % 2 == 1) == local_odd && self.chans.get(ch).is_none_or(|c| c.ended()))
                .count();
        if mine_open >= self.lim.channels_open {
            // 本端自己到通道数上限：Dial 直接报「被拒（limit）」、不重试（实现自定的那一种）
            return Poll::Ready(Err(OpenErr::Limit));
        }
        // 等回应的 OPEN 到 16 个：等名额，不发 OPEN（开通道一方的义务）。本端 RESET 了、RESET 还在待发区的
        // 也算。等名额算在 Dial 超时里；这时还没有通道号，撤掉不跳号。
        // 一过名额检查就占一个名额：检查和分 `seq` 之间还要等普通额度，不占的话几个
        // Dial 同时过了检查、先后分到 `seq`，就会超过 16 个，对方判违规。
        if !st.slot {
            let mine_waiting = self.chans.values().filter(|c| c.local && c.state == ChanState::OpenSent).count()
                + self.reset_unanswered.len()
                + self.open_slots;
            if mine_waiting >= OPENS_WAITING_MAX {
                self.wait_quota(cx);
                return Poll::Pending;
            }
            st.slot = true;
            self.open_slots += 1;
        }
        // 先占到名额再预留
        if !st.reserved {
            if !reserve() {
                return Poll::Ready(Err(OpenErr::Busy));
            }
            st.reserved = true;
        }
        let len = SFRAME_HDR + 1 + service.len() + params.len();
        if !self.normal_fits(len) {
            self.wait_quota(cx);
            return Poll::Pending;
        }
        // 通道号在 OPEN 进重传缓冲的这一刻才分配：等额度的 Dial 超时撤掉不会跳号
        let ch = self.next_local_ch as u32;
        self.next_local_ch += 2;
        let mut content = Vec::with_capacity(1 + service.len() + params.len());
        content.push(service.len() as u8);
        content.extend_from_slice(service.as_bytes());
        content.extend_from_slice(params);
        let seq = self.assign(FrameKind::Open, ch, &content, Instant::now());
        let (tx, rx) = oneshot::channel();
        let mut c = Chan::new(ch, true, ChanState::OpenSent, service.to_owned());
        c.open_seq = seq;
        c.open_tx = Some(tx);
        // 预留交给这个通道：通道结束、接收缓冲读空或者句柄 drop 以后放（`end_chan`）
        c.reserved = true;
        st.reserved = false;
        self.chans.insert(ch, c);
        self.idle_since = None;
        self.wake_routes();
        Poll::Ready(Ok((ch, rx)))
    }

    /// 接受对方开的通道。第一次调用时在这一把锁里依次做四步：
    /// 1. 通道还没结束（对方没 RESET，会话没进结束中、没结束），结束了返回错误、什么帧都不生成；
    /// 2. 结果合规（空或 UTF-8 JSON，≤ 8192 字节），不合规返回错误、不生成帧，仍算没做决定；
    /// 3. 预留 256 KiB（`reserve`，叶子锁），预留不到算决定了 REJECT `limit`；
    /// 4. 把 ACCEPT 登记进会话：额度够就当场分到 `seq`，不够就按登记的先后等普通额度、由会话层分。从这一刻起不能撤回。
    ///
    /// 之后的调用只看登记的 ACCEPT 分到 `seq` 没有。
    pub fn poll_accept(
        &mut self,
        cx: &mut Context<'_>,
        ch: u32,
        result: &[u8],
        reserve: &mut dyn FnMut() -> bool,
    ) -> Poll<Result<(), AcceptErr>> {
        let active = self.phase == Phase::Active;
        let Some(c) = self.chans.get_mut(&ch) else { return Poll::Ready(Err(AcceptErr::Ended(None))) };
        match c.state {
            ChanState::Open if !c.local => return Poll::Ready(Ok(())),
            ChanState::AwaitDecision if c.accept_result.is_some() => {
                c.accept_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            ChanState::AwaitDecision if active => {}
            _ => return Poll::Ready(Err(AcceptErr::Ended(c.reset.as_ref().and_then(EndCause::channel_reset)))),
        }
        if result.len() > MAX_JSON_BLOB || !sf::valid_json_blob(result) {
            return Poll::Ready(Err(AcceptErr::Invalid));
        }
        if !reserve() {
            let _ = self.reject(ch, "limit");
            return Poll::Ready(Err(AcceptErr::Limit));
        }
        let Some(c) = self.chans.get_mut(&ch) else { return Poll::Ready(Err(AcceptErr::Ended(None))) };
        c.undecided = None;
        // 做了决定：处理函数接着跑这个通道，之后不再因为通道结束而取消它
        c.task = None;
        c.reserved = true;
        c.accept_result = Some(Bytes::copy_from_slice(result));
        c.accept_waker = Some(cx.waker().clone());
        self.accept_queue.push_back(ch);
        self.flush_accepts();
        match self.chans.get(&ch) {
            Some(c) if c.state == ChanState::Open => Poll::Ready(Ok(())),
            Some(c) if c.state == ChanState::AwaitDecision => Poll::Pending,
            c => Poll::Ready(Err(AcceptErr::Ended(c.and_then(|c| c.reset.as_ref()).and_then(EndCause::channel_reset)))),
        }
    }

    /// 接的一方的来件句柄没了（处理函数 panic、提前返回、drop 了句柄、被取消，或者 `accept` 的 future 被撤掉）：
    /// - 通道已经结束了：什么都不发，删掉表项；
    /// - 还没做决定：会话层替它回 REJECT `abort`；
    /// - 登记了 ACCEPT、还在等普通额度：不能撤回，照发，分到 `seq` 以后 RESET `abort`；
    /// - ACCEPT 已经分到了 `seq`、`accept` 还没把通道交出去（future 在这之间被撤掉）：RESET `abort`。
    pub fn request_dropped(&mut self, ch: u32) {
        let Some(c) = self.chans.get_mut(&ch) else { return };
        c.undecided = None;
        c.task = None;
        if c.ended() {
            self.remove_chan(ch);
            return;
        }
        match c.state {
            ChanState::AwaitDecision if c.accept_result.is_some() => {
                c.handle_alive = false;
                self.flush_accepts();
            }
            ChanState::AwaitDecision => {
                let _ = self.reject(ch, REJECT_UNDECIDED);
            }
            ChanState::Open if !c.local => {
                c.handle_alive = false;
                self.reset_chan(ch, EndCause::Own, REJECT_UNDECIDED.as_bytes());
            }
            _ => {}
        }
    }

    /// 给登记了的 ACCEPT 分 `seq`（见 [`Core::poll_accept`]）：按登记的先后，普通额度够就分。分之前查通道还没结束、会话没进
    /// 结束中（结束了就不分、直接丢）。句柄在登记以后没了的，分到 `seq` 以后 RESET `abort`。
    pub(super) fn flush_accepts(&mut self) {
        let now = Instant::now();
        while let Some(&ch) = self.accept_queue.front() {
            let result = match self.chans.get(&ch) {
                Some(c) if c.state == ChanState::AwaitDecision && self.phase == Phase::Active => c.accept_result.clone(),
                _ => None,
            };
            let Some(result) = result else {
                self.accept_queue.pop_front();
                continue;
            };
            if !self.normal_fits(SFRAME_HDR + result.len()) {
                break;
            }
            self.accept_queue.pop_front();
            self.assign(FrameKind::Accept, ch, &result, now);
            let mut abandoned = false;
            if let Some(c) = self.chans.get_mut(&ch) {
                c.state = ChanState::Open;
                c.accept_result = None;
                // 接的一方从发出 ACCEPT 开始算窗口
                c.start_windows();
                if let Some(w) = c.accept_waker.take() {
                    w.wake();
                }
                abandoned = !c.handle_alive;
            }
            if abandoned {
                self.end_chan(ch, Some(EndCause::Own), Some(REJECT_UNDECIDED.as_bytes()));
            }
            self.wake_routes();
        }
    }

    /// 拒绝对方开的通道：发 REJECT（进待发区、走控制额度，不阻塞）。原因由调用方查过（处理函数给的不能是保留词）。
    /// 通道已经结束了、或者已经登记了 ACCEPT：返回错误，什么都不发。
    pub fn reject(&mut self, ch: u32, reason: &str) -> Result<(), AcceptErr> {
        let now = Instant::now();
        let Some(c) = self.chans.get_mut(&ch) else { return Err(AcceptErr::Ended(None)) };
        if c.state != ChanState::AwaitDecision || c.accept_result.is_some() || self.phase == Phase::Ended {
            return Err(AcceptErr::Ended(c.reset.as_ref().and_then(EndCause::channel_reset)));
        }
        c.handle_alive = false;
        c.undecided = None;
        c.task = None;
        self.end_chan(ch, Some(EndCause::Own), None);
        self.auto_reject(ch, truncate_utf8(reason, MAX_REASON), now);
        Ok(())
    }

    /// 读：上层读走之后累计已读字节，满 64 KiB 立即发 CREDIT，否则 250ms 后发。
    /// 缓冲读空以后：以 RESET 结束的报这个 RESET（对方 CLOSE 过也一样：RESET 丢掉了没读的数据，
    /// 上层必须知道），对方 CLOSE 了、或者正常结束报 EOF。
    pub fn poll_read(&mut self, cx: &mut Context<'_>, ch: u32, out: &mut [u8]) -> Poll<io::Result<usize>> {
        let now = Instant::now();
        self.sleep_sync(now);
        let active = self.phase == Phase::Active;
        let Some(c) = self.chans.get_mut(&ch) else { return Poll::Ready(Err(chan_err(None, "channel gone"))) };
        if !c.buf.is_empty() {
            let n = c.take_bytes(out);
            // 结束了的通道读空了：这时才放预留（见 `end_chan`），接收缓冲连容量一起还（`advance` 不还）
            let drained = c.ended() && c.buf.is_empty();
            if drained {
                c.buf = Default::default();
            }
            let late = drained && std::mem::take(&mut c.reserved);
            let mut credit = None;
            if c.state == ChanState::Open && !c.rd_closed && n > 0 {
                c.unreported += n as u64;
                if c.unreported >= CREDIT_BATCH {
                    credit = Some(c.unreported as u32);
                    c.given_total += c.unreported;
                    c.unreported = 0;
                    c.unreported_since = None;
                } else if c.unreported_since.is_none() {
                    c.unreported_since = Some(now);
                    self.driver.notify_one();
                }
            }
            if let Some(n) = credit
                && active
            {
                self.pending.credit(ch, n);
                self.promote_pending();
            }
            if late {
                self.release_chan_reserve();
            }
            return Poll::Ready(Ok(n));
        }
        if c.reset.is_some() {
            return Poll::Ready(Err(chan_err(c.reset.as_ref(), "channel reset")));
        }
        if c.rd_closed || c.ended() {
            return Poll::Ready(Ok(0));
        }
        c.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    /// 写：发送方窗口用完就等；普通额度不够也等。返回写进去的字节数（≤ 32 KiB）。
    ///
    /// 写被取消：DATA 的 `seq` 就在这一步里分，分到了就在同一步返回 `Ready`，中间没有 `.await`；返回
    /// `Pending` 时什么都没收下（不排队，醒来后由调用方重试）。所以取消只会落在分到 `seq` 之前，这一帧不发、不扣 credit、
    /// 不占 `seq`。同一个通道的写和 CLOSE 也就不会乱序：CLOSE 之前收下的 DATA 都已经分到了 `seq`，CLOSE 之后的写直接
    /// 报错（`Channel` 的 `poll_write` / `poll_shutdown` 都要 `Pin<&mut Self>`，不会被两个任务同时调）。
    pub fn poll_write(&mut self, cx: &mut Context<'_>, ch: u32, data: &[u8]) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.sleep_sync(Instant::now());
        let closing = self.is_closing();
        let Some(c) = self.chans.get_mut(&ch) else { return Poll::Ready(Err(chan_err(None, "channel gone"))) };
        // 分 `seq` 之前查通道还没结束
        if c.ended() {
            return Poll::Ready(Err(chan_err(c.reset.as_ref(), "channel closed")));
        }
        if c.wr_closed {
            return Poll::Ready(Err(chan_err(None, "write side closed")));
        }
        if closing {
            return Poll::Ready(Err(chan_err(Some(&EndCause::Local(LocalReason::Closing)), "")));
        }
        let win = c.window();
        if win == 0 {
            c.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        // 低速分帧（实现自定、默认这样做）：一帧最多 `max(4 KiB, B ÷ 4)`，B 是当时发送路由的 B
        let n = data.len().min(self.frame_cap(Instant::now())).min(win as usize);
        if !self.normal_fits(SFRAME_HDR + n) {
            self.wait_quota(cx);
            return Poll::Pending;
        }
        // credit 在 DATA 第一次入重传缓冲时扣，重传不再扣
        if let Some(c) = self.chans.get_mut(&ch) {
            c.sent_total += n as u64;
        }
        self.assign(FrameKind::Data, ch, &data[..n], Instant::now());
        self.wake_routes();
        Poll::Ready(Ok(n))
    }

    /// 关写方向（CLOSE，进待发区）。
    pub fn shutdown(&mut self, ch: u32) -> io::Result<()> {
        if self.is_closing() {
            return Err(chan_err(Some(&EndCause::Local(LocalReason::Closing)), ""));
        }
        let Some(c) = self.chans.get_mut(&ch) else { return Err(chan_err(None, "channel gone")) };
        if c.ended() {
            return Err(chan_err(c.reset.as_ref(), "channel closed"));
        }
        if c.wr_closed {
            return Ok(());
        }
        c.wr_closed = true;
        if let Some(w) = c.write_waker.take() {
            w.wake();
        }
        let both = c.rd_closed;
        self.pending.close(ch, Bytes::new());
        self.promote_pending();
        if both {
            self.end_chan(ch, None, None);
        }
        Ok(())
    }

    /// 句柄没了：没结束的发 RESET（本端不再读某个通道时必须发 RESET），然后删掉表项。
    pub fn handle_dropped(&mut self, ch: u32) {
        let Some(c) = self.chans.get_mut(&ch) else { return };
        c.handle_alive = false;
        if c.ended() {
            self.remove_chan(ch);
            return;
        }
        self.local_reset(ch, "");
    }
}

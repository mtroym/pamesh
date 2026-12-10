//! 会话收发与重传缓冲：`writer_next`、`on_frame`、`on_ack`、`on_sess`、`assign`、`promote_pending`。

use bytes::Bytes;
use tokio::time::Instant;

use super::live::rin_bytes;
use super::route::{CloseMode, PingRec, RouteId, RouteStatus, Small};
use super::{Core, Phase, ReadOut, RetxEntry, WriteOut};
use crate::consts::*;
use crate::types::Role;
use crate::wire::route::{self as rf, ByeReason, RouteFrame};
use crate::wire::sess::{self as sf, FrameKind};

impl Core {
    /// 写协程：取下一个要写的东西。`wall` 是墙钟毫秒（PING 的 `ts_ms`）。
    ///
    /// 返回 `Frame` 时记下「这一帧从现在开始写」，下一次来取（写完了）时清掉：写超时按进度算，
    /// 由计时协程判（[`Core::poll_timers`]）。
    pub fn writer_next(&mut self, id: RouteId, now: Instant, wall: u64) -> WriteOut {
        let out = self.writer_next_inner(id, now, wall);
        if let Some(r) = self.route_mut(id) {
            r.writing_since = matches!(out, WriteOut::Frame { .. }).then_some(now);
        }
        if matches!(out, WriteOut::Frame { .. }) {
            self.update_waits(now);
        }
        out
    }

    fn writer_next_inner(&mut self, id: RouteId, now: Instant, wall: u64) -> WriteOut {
        let recv = self.recv;
        let is_send = self.send_route == Some(id);
        let acked = self.acked;
        let Some(idx) = self.routes.iter().position(|r| r.id == id) else { return WriteOut::Finish(CloseMode::Silent) };
        if let RouteStatus::Closing(mode) = self.routes[idx].status {
            if mode == CloseMode::Silent || self.routes[idx].bye_sent {
                return WriteOut::Finish(mode);
            }
            // BYE 前面的小帧照常写完，写完 BYE 就不再写任何东西
            return match self.routes[idx].smallq.pop_front() {
                Some(s) => {
                    if matches!(s, Small::Bye(_)) {
                        self.routes[idx].bye_sent = true;
                    }
                    let ping = if let Small::Ping(p) = s { Some(p) } else { None };
                    WriteOut::Frame { pt: self.encode_small(idx, s, recv, wall), ping, ctrl: None }
                }
                None => WriteOut::Finish(mode),
            };
        }
        // 先小帧
        if let Some(s) = self.routes[idx].smallq.pop_front() {
            let ping = if let Small::Ping(p) = s { Some(p) } else { None };
            return WriteOut::Frame { pt: self.encode_small(idx, s, recv, wall), ping, ctrl: None };
        }
        // 只有发送路由的写协程取会话帧
        if !is_send {
            return WriteOut::Wait;
        }
        // 会话帧：游标先推到 max(游标, 已确认 + 1)；游标从不往回退
        let first_seq = self.retx.front().map(|e| e.seq).unwrap_or(self.next_seq + 1);
        let r = &mut self.routes[idx];
        r.cursor = r.cursor.max(acked + 1);
        if r.cursor > self.next_seq || r.cursor < first_seq {
            return WriteOut::Wait;
        }
        // 在途上限：在途量 = `written − proven`，`< W` 才写下一帧，所以最多超出一帧。W 按会话最近约 4 秒的
        // 送达量取，16–64 KiB
        let w = self.inflight_limit(now);
        let r = &mut self.routes[idx];
        if r.inflight() >= w {
            // 被 W 挡住、在途量里有别的路由也写过的帧（确认推不动 `proven`），而且这条路由上没有一个写在它最后一帧会话帧
            // 之后、还没回的 PING：补一个，当周期 PING。排着的那个 PING 写出时
            // 前面已经没有会话帧了，也算
            let after_last = r.ping_queued || r.pings.iter().any(|p| p.written_at == r.written);
            if r.multi_end > r.proven && !after_last && r.queue_ping() {
                let Some(s) = r.smallq.pop_front() else { return WriteOut::Wait };
                let ping = if let Small::Ping(p) = s { Some(p) } else { None };
                return WriteOut::Frame { pt: self.encode_small(idx, s, recv, wall), ping, ctrl: None };
            }
            return WriteOut::Wait;
        }
        let below = (r.cursor - first_seq) as usize;
        let Some(e) = self.retx.get_mut(below) else { return WriteOut::Wait };
        let seq = e.seq;
        let pt = rf::encode_sess(seq, recv, &e.frame);
        let ctrl = (e.kind == FrameKind::Ctrl).then(|| e.frame.slice(SFRAME_HDR..));
        // 诊断：重写的字节（这一帧之前已经有路由写过）
        if e.first_writer != 0 {
            self.stats.rewritten += e.frame.len() as u64;
        }
        // 记账：这条路由的 `written`；这一帧谁写过、最后是谁写的、第一次写完时的 `written`
        r.written += e.meter as u64;
        let mut multi_of: Option<(RouteId, u64)> = None;
        if e.first_writer == 0 {
            e.first_writer = id;
            e.first_written = r.written;
        } else if e.first_writer != id {
            if !e.multi {
                // 第一个写它的那条路由的在途量里也就有了一帧别的路由也写过的
                multi_of = Some((e.first_writer, e.first_written));
            }
            e.multi = true;
            r.multi_end = r.written;
        }
        e.last_writer = id;
        e.last_written = r.written;
        r.cursor += 1;
        // SESS 带着当前的 recv：这条路由欠的确认顺带发了
        r.ack_carried(recv);
        self.max_written = self.max_written.max(seq);
        if let Some((w, at)) = multi_of
            && let Some(x) = self.route_mut(w)
        {
            x.multi_end = x.multi_end.max(at);
        }
        WriteOut::Frame { pt, ping: None, ctrl }
    }

    fn encode_small(&mut self, idx: usize, s: Small, recv: u64, wall: u64) -> Bytes {
        let r = &mut self.routes[idx];
        match s {
            Small::Ack => {
                r.ack_carried(recv);
                rf::encode_ack(recv)
            }
            Small::Ping(id) => {
                r.ping_queued = false;
                let probe = std::mem::take(&mut r.queued_probe);
                // 在途 PING 最多 8 个，更早的忘掉
                if r.pings.len() >= PING_INFLIGHT_MAX {
                    r.pings.pop_front();
                }
                r.pings.push_back(PingRec { id, sent: None, written_at: r.written, probe, idle: r.inflight() == 0, sess_rx_at: r.sess_rx });
                // ts_ms 是发送方的墙钟，接收方不解读
                rf::encode_ping(id, wall)
            }
            Small::Pong(id, ts) => {
                r.pongs_queued = r.pongs_queued.saturating_sub(1);
                rf::encode_pong(id, ts)
            }
            Small::Bye(reason) => rf::encode_bye(reason.as_str()),
        }
    }

    /// 写协程：一个 PING 真正写出去了（RTT 按本端记下的写出时刻算）。
    pub fn ping_written(&mut self, id: RouteId, ping: u64, now: Instant) {
        let gap = self.t.initial_ping_gap;
        let interval = self.t.ping_interval;
        if let Some(r) = self.route_mut(id) {
            if let Some(e) = r.pings.iter_mut().find(|e| e.id == ping) {
                e.sent = Some(now);
            }
            // 周期 PING 从最近一个 PING 真正写出时算；新路由的头 3 个间隔 200ms
            r.next_ping_at = now + if r.initial_pings_left > 0 { gap } else { interval };
        }
        self.driver.notify_one();
    }

    /// 读协程：处理一帧。
    pub fn on_frame(&mut self, id: RouteId, f: RouteFrame, now: Instant) -> ReadOut {
        // 处理任何事件之前先比一次钟
        self.sleep_sync(now);
        let Some(idx) = self.routes.iter().position(|r| r.id == id) else { return ReadOut::Stop };
        // `R_in`：收到、解得开的传输消息，按「Noise 消息长度 + 2」算
        {
            let r = &mut self.routes[idx];
            r.rin.add(now, rin_bytes(route_frame_len(&f)));
            r.last_rx = Some(now);
        }
        let status = self.routes[idx].status;
        if status != RouteStatus::Live
            && let RouteFrame::Bye { reason } = &f
        {
            // 等对方关的时候读到对方的 BYE（不管哪一组、什么原因）：就当对方关了，立即关承载；原因照 BYE 原因的通则生效。
            // 会话已经在本端结束的，on_bye 里只关承载。
            self.on_bye(id, ByeReason::parse(reason), now);
            return ReadOut::Stop;
        }
        match status {
            // 等对方关的那 2 秒里只读不写，读到的帧照常处理
            RouteStatus::Live => {}
            RouteStatus::Closing(CloseMode::WaitPeer) if self.phase != Phase::Ended => {}
            // 「立即关」那一组、会话已经结束的：读到的东西丢掉，接着读，等对方的 BYE 或者承载关掉
            RouteStatus::Closing(CloseMode::WaitPeer | CloseMode::Flush) => return ReadOut::Continue,
            _ => return ReadOut::Stop,
        }
        if self.phase == Phase::Ended {
            return ReadOut::Stop;
        }
        if !matches!(f, RouteFrame::Bye { .. }) {
            let r = &mut self.routes[idx];
            let first = !r.peer_heard && r.live();
            r.peer_heard = true;
            if first {
                self.leave_recovery();
            }
            self.confirmed = true;
        }
        let out = match f {
            RouteFrame::Sess { seq, ack, frame } => {
                if ack > self.max_written {
                    self.route_proto(id, "ack beyond max sent", now);
                    return ReadOut::Stop;
                }
                // 空载样本的第二个条件：PING 写出以后这条路由上收到过 SESS
                if let Some(r) = self.route_mut(id) {
                    r.sess_rx += 1;
                }
                // 收尾的判断放到交付之后：这个帧本身（比如对方的 REJECT `closing`）要先交付，不能因为它带的确认让
                // 本端的 END 收尾、把它丢掉
                self.on_ack(ack, now, false);
                if self.phase == Phase::Ended {
                    ReadOut::Stop
                } else {
                    let r = self.on_sess(id, seq, frame, now);
                    // 结束中等的回应可能刚到（check_end_progress 里等 OPEN 的回应）
                    self.check_end_progress(now);
                    if self.phase == Phase::Ended { ReadOut::Stop } else { r }
                }
            }
            RouteFrame::Ack { ack } => {
                if ack > self.max_written {
                    self.route_proto(id, "ack beyond max sent", now);
                    return ReadOut::Stop;
                }
                self.on_ack(ack, now, true);
                ReadOut::Continue
            }
            RouteFrame::Ping { id: pid, ts_ms } => {
                if let Some(r) = self.route_mut(id)
                    && r.live()
                {
                    r.queue_pong(pid, ts_ms);
                }
                ReadOut::Continue
            }
            RouteFrame::Pong { id: pid, .. } => {
                self.on_pong(id, pid, now);
                ReadOut::Continue
            }
            RouteFrame::Bye { reason } => {
                self.on_bye(id, ByeReason::parse(&reason), now);
                return ReadOut::Stop;
            }
        };
        if self.phase != Phase::Ended {
            // 进展、可疑的变化、新的空载样本都可能改变选择；新直连回了 PONG 可能刚验证过
            self.choose_send_route(now);
            if self.role == Role::Initiator {
                self.verify_directs(now);
            }
        }
        self.update_waits(now);
        self.wake_routes();
        self.driver.notify_one();
        out
    }

    /// 收到本端某个 PING 的 PONG。
    fn on_pong(&mut self, id: RouteId, pid: u64, now: Instant) {
        let Some(r) = self.route_mut(id) else { return };
        // PONG 的 id 不是本端在这条路由上发过、还没回过的：忽略，不算进展
        let Some(pos) = r.pings.iter().position(|e| e.id == pid && e.sent.is_some()) else { return };
        let p = r.pings[pos];
        // 承载有序、对方按序回：比它早写的 PING 不会再回了（对方丢了 PONG），一起忘掉，免得「在等」一直挂着
        r.pings.drain(..=pos);
        r.pongs += 1;
        r.last_pong = Some(now);
        if pid <= INITIAL_PINGS as u64 {
            r.initial_answered += 1;
        }
        if let Some(sent) = p.sent {
            let rtt = now.saturating_duration_since(sent);
            r.rtt_sample(rtt);
            // 空载样本：写出时在途量 0，到 PONG 之前这条路由上没收到过 SESS
            if p.idle && r.sess_rx == p.sess_rx_at {
                r.idle_sample(rtt);
            }
        }
        // 对方读到这个 PING 才回 PONG，它前面写的会话帧都送到了（`proven` 的第 1 种）
        r.prove(p.written_at);
        self.route_progress(id, true, now);
    }

    /// 这条路由有进展：PONG，或者新确认的帧里有最后写在它上面的。`fresh` = 新鲜的进展：PONG，或者新确认的
    /// 帧里有标可疑那一刻以后才写在它上面的（没可疑的路由都算）。
    fn route_progress(&mut self, id: RouteId, fresh: bool, now: Instant) {
        let Some(r) = self.route_mut(id) else { return };
        r.t_progress = now;
        r.last_activity = now;
        r.progressed = true;
        r.probe_mark = None;
        // 锁存（真机实测时补的）：标上以后一直可疑，直到这条路由有新鲜的进展。标可疑之前写的帧（挡上那一刻已经送到、
        // 确认被挡在回程上）的确认可能经别的路由补回来，证明不了它现在通，不清可疑，也不算排队的误报。上面的 `t_progress`
        // 照旧记：那些帧确实是它送到的。代价是判死晚一点；所有路由都可疑时 `fallback_pick` 按 `t_progress` 挑，这条也会排到前面
        // （有限次，这是一条已知限制）
        if !fresh {
            return;
        }
        r.suspect = None;
        if self.queue_watch == Some(id) {
            // 排队的动作之后 X 又有了进展：误报
            self.queue_watch = None;
            self.budget.queue_outcome(false);
        }
    }

    /// 处理一个确认（SESS 里带的、ACK、握手载荷的 `recv`）。不管确认是从哪条路由来的，新确认的帧里有最后写在哪条路由
    /// 上的，哪条路由就有进展；可疑的路由只有标可疑以后写在它上面的帧被确认才是新鲜的进展、清掉
    /// 可疑（真机实测时补的）；只在一条路由上写过的帧推那条路由的 `proven`。
    pub(super) fn on_ack(&mut self, ack: u64, now: Instant, end_check: bool) {
        if ack <= self.acked {
            return;
        }
        let ack = ack.min(self.next_seq);
        self.acked = ack;
        self.stall_ref = now;
        let mut freed_normal = false;
        // （路由，有没有新鲜的进展）
        let mut progressed: Vec<(RouteId, bool)> = Vec::new();
        while self.retx.front().is_some_and(|e| e.seq <= ack) {
            let Some(e) = self.retx.pop_front() else { break };
            self.stats.delivered += e.frame.len() as u64;
            self.delivered_w.add(now, e.meter as u64);
            if e.control {
                self.ctrl_used -= e.meter;
            } else {
                self.normal_used -= e.meter;
                freed_normal = true;
            }
            if e.kind == FrameKind::End
                && let Phase::Closing(c) = &mut self.phase
                && c.my_end_seq == Some(e.seq)
            {
                c.my_end_acked_at = Some(now);
            }
            if e.last_writer != 0
                && let Some(r) = self.routes.iter_mut().find(|r| r.id == e.last_writer)
            {
                // B：被确认的、最后写在这条路由上的帧
                r.b_add(now, e.meter as u64);
                // 新鲜：这条路由没可疑，或者这一帧只在它上面写过（同 `proven` 第 2 种：别的路由也写过的，可能是那条送到
                // 的），而且是标可疑以后才写的
                let fresh = r.suspect.is_none_or(|s| !e.multi && e.last_written > s.written);
                match progressed.iter_mut().find(|p| p.0 == r.id) {
                    Some(p) => p.1 |= fresh,
                    None => progressed.push((r.id, fresh)),
                }
            }
            if !e.multi
                && e.first_writer != 0
                && let Some(r) = self.routes.iter_mut().find(|r| r.id == e.first_writer)
            {
                // 只在这条路由上写过：它只可能是经这条路由送到的，它前面的字节也都送到了（`proven` 的第 2 种）
                r.prove(e.first_written);
            }
        }
        // 各条路由的写游标推到 max(游标, ack + 1)
        for r in &mut self.routes {
            r.cursor = r.cursor.max(ack + 1);
        }
        for (id, fresh) in progressed {
            self.route_progress(id, fresh, now);
        }
        self.promote_pending();
        if freed_normal {
            self.flush_accepts();
            self.wake_waiters();
        }
        if end_check {
            self.check_end_progress(now);
        }
        self.driver.notify_one();
    }

    /// 收到 SESS 的会话帧。
    fn on_sess(&mut self, id: RouteId, seq: u64, frame: Bytes, now: Instant) -> ReadOut {
        // 到达时就查种类、通道 0 的规则和长度，不合规直接按失败处理的规则处理，不进重排缓冲
        let sfr = match sf::check_arrival(&frame) {
            Ok(f) => f,
            Err(e) => {
                self.violation(format!("arrival: {e:?}"), now);
                return ReadOut::Stop;
            }
        };
        let m = sf::meter(frame.len());
        if seq <= self.recv || self.reorder.contains_key(&seq) {
            // 重复：丢掉，但也欠一个确认（重复帧也回确认；100ms 的期限让每条路由每 100ms 最多一个）
            if let Some(r) = self.route_mut(id) {
                r.owe_ack(now, None);
            }
            return ReadOut::Continue;
        }
        if seq == self.recv + 1 {
            self.recv = seq;
            self.deliver(sfr, now);
            // 再把重排缓冲里接得上的交上去
            while self.phase != Phase::Ended {
                let next = self.recv + 1;
                let Some(fr) = self.reorder.remove(&next) else { break };
                self.reorder_used -= sf::meter(fr.len());
                self.recv = next;
                if let Ok(f) = sf::check_arrival(&fr) {
                    self.deliver(f, now);
                }
            }
            if self.phase == Phase::Ended {
                return ReadOut::Stop;
            }
            if let Some(r) = self.route_mut(id) {
                // 对方的新数据（保留集合用）
                r.last_activity = now;
            }
            if self.role == Role::Responder {
                self.last_peer_sess_route = Some(id);
                self.choose_send_route(now);
            } else {
                self.follow_peer_new(id, now);
            }
        } else {
            // 重排缓冲：同一口径，上限 4 MiB + 64 KiB，超了 = 对方违规
            if self.reorder_used + m > REORDER_MAX {
                self.violation("reorder buffer over limit".into(), now);
                return ReadOut::Stop;
            }
            self.reorder_used += m;
            // 拷成正好帧长的一块再存：`frame` 是解密明文的切片，留着它就留着整条 Noise 消息长的解密缓冲和
            // `Bytes` 的共享头，对方选 64 字节的帧时实际内存约是计量的 3.1 倍；拷了以后约 2.2 倍。按序到的帧不进这里，
            // 不多拷
            self.reorder.insert(seq, Bytes::copy_from_slice(&frame));
        }
        if let Some(r) = self.route_mut(id) {
            r.owe_ack(now, Some(m));
            // 这条路由上累计 32 帧或 64 KiB 没确认时立即发
            if r.unacked_frames >= ACK_IMMEDIATE_FRAMES || r.unacked_bytes >= ACK_IMMEDIATE_BYTES {
                r.queue_ack();
            }
        }
        ReadOut::Continue
    }

    /// 路由级违规：BYE `proto` 关这条路由，会话照常。
    fn route_proto(&mut self, id: RouteId, why: &str, now: Instant) {
        self.log(&format!("route proto: {why}"));
        self.close_route(id, Some(ByeReason::Proto), now);
    }

    // ═════════════ 发送：重传缓冲、待发区 ═════════════

    pub(super) fn assign(&mut self, kind: FrameKind, ch: u32, content: &[u8], now: Instant) -> u64 {
        let frame = sf::encode(kind, ch, content);
        let meter = sf::meter(frame.len());
        let control = kind.is_control();
        self.next_seq += 1;
        let seq = self.next_seq;
        if control {
            self.ctrl_used += meter;
        } else {
            self.normal_used += meter;
        }
        if self.retx.is_empty() {
            // 停滞从「有未确认的帧」开始算
            self.stall_ref = now;
        }
        self.retx.push_back(RetxEntry {
            seq,
            frame,
            meter,
            control,
            kind,
            first_writer: 0,
            last_writer: 0,
            multi: false,
            first_written: 0,
            last_written: 0,
        });
        seq
    }

    /// 待发区按先后排进控制额度。
    pub(super) fn promote_pending(&mut self) {
        let now = Instant::now();
        let mut any = false;
        let mut woke = false;
        while let Some(front) = self.pending.front() {
            let m = sf::meter(SFRAME_HDR + front.content.len());
            if self.ctrl_used + m > RETX_CTRL {
                break;
            }
            let Some(o) = self.pending.pop() else { break };
            let seq = self.assign(o.kind, o.ch, &o.content, now);
            if o.kind == FrameKind::Reset && self.reset_unanswered.remove(&o.ch) {
                // 本端的 RESET 分到了 seq：这个 OPEN 不再算「等回应」
                woke = true;
            }
            // 本端回的 REJECT、对方开的通道上本端的 RESET 分到了 seq：接的一方这才算「回了」、这个通道这才算结束。
            // 它们不在待发区里了，`on_open` 的两个计数自然就不再算它们。
            if o.kind == FrameKind::End
                && let Phase::Closing(c) = &mut self.phase
            {
                c.my_end_seq = Some(seq);
            }
            any = true;
        }
        if any {
            self.wake_routes();
        }
        if woke {
            self.wake_waiters();
        }
    }

    /// 回 REJECT（会话层自己回的 nosvc / bad / limit / closing，以及服务处理函数的拒绝）：进待发区、走控制额度，
    /// 每个通道最多一个，不丢、不合并、不等（交付循环里不能等额度）。
    /// 待发的 REJECT 有界：REJECT 分到 `seq` 才算回了，待发的都算在「等回应」里，
    /// 超过 16 个在交付 OPEN 时就判违规（`on_open`），所以待发的 REJECT 最多 16 个。
    pub(super) fn auto_reject(&mut self, ch: u32, reason: &str, _now: Instant) {
        self.pending.reject(ch, Bytes::copy_from_slice(reason.as_bytes()));
        self.promote_pending();
    }

    /// 发一个 CTRL（测试和直连升级用）：进待发区；CTRL 满了丢新的（记日志）。内容 1–8192 字节，不合规不发
    /// （对方在到达时就判会话级违规）。
    pub fn send_ctrl(&mut self, json: Bytes) -> bool {
        if self.phase != Phase::Active || json.is_empty() || json.len() > MAX_JSON_BLOB {
            return false;
        }
        let ok = self.pending.ctrl(json);
        if !ok {
            self.log("ctrl pending full, dropped");
        }
        self.promote_pending();
        ok
    }
}

/// 一个路由帧的明文长度（`R_in` 按 Noise 消息长度算：明文 + 16）。
fn route_frame_len(f: &RouteFrame) -> usize {
    match f {
        RouteFrame::Sess { frame, .. } => SESS_HDR + frame.len(),
        RouteFrame::Ack { .. } => 9,
        RouteFrame::Ping { .. } | RouteFrame::Pong { .. } => 17,
        RouteFrame::Bye { reason } => 1 + reason.len(),
    }
}

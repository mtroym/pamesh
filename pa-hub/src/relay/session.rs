//! Relay 单连接会话循环：配对前等待保活（`wait`）与配对后双向二进制消息转发（`forward`）。

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use axum::body::Bytes;
use axum::extract::ws::{Message, Utf8Bytes, WebSocket};
use futures_util::StreamExt;
use futures_util::stream::SplitStream;
use tokio::sync::oneshot;
use tokio::time::{Instant as TInstant, MissedTickBehavior, interval_at, sleep_until};

use super::state::{End, Ev, In, Key, Pair, Rid, Side, Slot};
use super::{PAIRED, PING, Relay};
use crate::member;
use crate::ws::SendErr;

/// 等待中正在写的 ping（`Wire::send` 的 future，见 `wait`）。
type Sending<'a> = Pin<Box<dyn Future<Output = Result<(), SendErr>> + Send + 'a>>;

impl Relay {
    /// 等待中：等配对（ev）、等待超时、定时 ping、看有没有早到的数据或断开。配上了返回这一对
    /// （和等待中读到、还没处理的那件事）；否则返回 None，关闭码已经定好。
    pub(super) async fn wait(
        &self,
        me: &Arc<Side>,
        rid: &Rid,
        rx: &mut SplitStream<WebSocket>,
        mut ev: oneshot::Receiver<Ev>,
    ) -> Option<(Arc<Pair>, Option<In>)> {
        let limit = match me.key {
            Key::I(_) => self.cfg.init_wait,
            Key::R(_) => self.cfg.resp_wait,
        };
        let deadline = TInstant::from_std(me.start) + limit;
        let mut tick = interval_at(TInstant::now() + self.cfg.ping, self.cfg.ping);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut want_pong = false;
        // 正在写的 ping。和别的事一起等，不在这里 await 它：对方不读、写缓冲被它自己灌的 ping 的 pong 占满时，写 ping
        // 会卡住，原来这一卡最多 5 秒不看配对事件、也不看等待到点。写超时（`ping_write`，线上和间隔
        // 一样是 5 秒）先到、到下一个 ping 时刻它还没写完、等待到点时它还没写完，都和「发了没等到 pong」一样当半开
        let mut ping: Option<Sending<'_>> = None;
        let ping_write = self.cfg.ping_write.min(self.cfg.ping);
        let mut half_open = false;
        let (code, why, carry) = loop {
            tokio::select! {
                biased;
                e = &mut ev => return self.on_ev(me, rid, e.ok(), None),
                _ = me.wire.kill.cancelled() => break (0, "closed", None),
                _ = member::kicked(me.grant.as_ref()) => break (pa_proto::auth::CLOSE_AUTH, self.kick_why(me), None),
                _ = sleep_until(deadline) => {
                    // 到点时 ping 还没写出去：对方不读，pong 塞满了发送方向，关闭帧排在后面也写不出去。和写 ping 超时一样
                    // 当半开，不写关闭帧、直接 RST。线上响应方等 10 秒、每 5 秒一个 ping：5 秒时的 ping
                    // 卡住以后，等待到点和写 ping 超时几乎同时到期，`biased` 先看这一支，原来照常写 4408，又卡满一个写超时
                    // （10 秒）才 RST，一共约 20 秒。ping 写出去了、只是还没等到 pong 的（网络慢的正常客户端）照常 4408
                    if ping.is_some() {
                        half_open = true;
                        break (0, "nopeer", None);
                    }
                    break (4408, "nopeer", None);
                }
                r = async { match ping.as_mut() { Some(f) => f.await, None => std::future::pending().await } } => {
                    ping = None;
                    match r {
                        Ok(()) => {}
                        // 写不出去：和下一个 tick 时还没写完一样当半开。两件事几乎同时到期（线上都是
                        // 5 秒），`biased` 先看这一支：原来这里只按断开记、不 RST，丢 socket 时发送队列里攒着 pong，进 linger
                        // 多挂 10 秒
                        Err(SendErr::Timeout) => {
                            half_open = true;
                            break (0, "closed", None);
                        }
                        Err(SendErr::Closed) => break (0, "closed", None),
                    }
                }
                _ = tick.tick() => {
                    // 上一个 ping 发出后一个间隔还没等到 pong（或者一个间隔都没写出去）：当半开，直接断
                    if want_pong {
                        half_open = true;
                        break (0, "closed", None);
                    }
                    ping = Some(Box::pin(me.wire.send(Message::Ping(Bytes::from_static(PING)), ping_write)));
                    want_pong = true;
                }
                m = rx.next() => {
                    // 对方发了关闭帧：回关闭帧要拿写锁，卡着的 ping 拿着它，先放掉（它在这个循环里才会被推进）
                    if matches!(m, Some(Ok(Message::Close(_)))) {
                        ping = None;
                    }
                    match In::of(m, &me.wire).await {
                        In::Pong => want_pong = false,
                        // 对方的 ping 由 tungstenite 回 pong，不算数据消息
                        In::Ping => {}
                        // 配对前收到任何数据消息（包括超长的）
                        x @ (In::Bin(_) | In::Text | In::TooBig) => break (4400, "early", Some(x)),
                        x @ (In::Closed | In::Gone) => break (0, "closed", Some(x)),
                    }
                }
            }
        };
        // 卡着的 ping 拿着写锁：关闭帧、配对消息都要它
        drop(ping);
        if self.try_finish(me, rid, code, why) {
            if half_open {
                // 对方不回 pong、或者 ping 都写不出去：不读或者已经不在了，关 fd 时 RST（关闭码是 0，`serve` 不写关闭帧）
                me.wire.kill_now();
            }
            self.log_unpaired(me, rid);
            return None;
        }
        // 同时已经被别人配上或者结束了：结果在 ev 里。配上了的话刚才读到的那件事按配对后的规则处理
        let e = ev.await.ok();
        self.on_ev(me, rid, e, carry)
    }

    fn on_ev(&self, me: &Side, rid: &Rid, e: Option<Ev>, carry: Option<In>) -> Option<(Arc<Pair>, Option<In>)> {
        match e {
            Some(Ev::Paired(p)) => Some((p, carry)),
            // badj、停机：关闭码已经定好（发送端没发就丢了的话按直接断）
            _ => {
                self.log_unpaired(me, rid);
                None
            }
        }
    }

    /// 等待中的连接自己结束：还登记着就摘掉（发起方留墓碑）、定下关闭码，返回 true；
    /// 已经被别人配上或者结束了，返回 false。
    fn try_finish(&self, me: &Side, rid: &Rid, code: u16, why: &'static str) -> bool {
        let mut guard = self.st.lock().expect("relay state mutex poisoned (fail-closed)");
        let st = &mut *guard;
        let sk = (me.space, *rid);
        let hit = match st.slots.get_mut(&sk) {
            Some(Slot::Init(w)) if w.side.id == me.id => Some(true),
            Some(Slot::Resp(ws)) => ws.iter().position(|w| w.side.id == me.id).map(|k| {
                ws.remove(k);
                ws.is_empty()
            }),
            _ => None,
        };
        let Some(empty) = hit else { return false };
        if empty {
            st.slots.remove(&sk);
        }
        // 墓碑只留给有过发起方的 (Space, rid)：只有响应方来过的不留
        if let Key::I(_) = me.key {
            st.tombs.add(me.space, *rid, Instant::now());
        }
        me.set_fate(code, why);
        true
    }

    /// 配对之后：先给自己发配对消息，再把读到的二进制消息一条条转给对方。返回时这一对已经结束（关闭码定好了）。
    pub(super) async fn forward(&self, me: &Arc<Side>, p: &Arc<Pair>, rx: &mut SplitStream<WebSocket>, mut first: Option<In>) {
        let (peer, dir) = if me.id == p.i.id { (&p.r, 0) } else { (&p.i, 1) };
        // 写配对消息时也听踢人：对方不读、写卡在 flush 上时照样马上结束这一对。这一对结束了、或者被踢了，就不再
        // 取消 `sent`：`paired` 没写出去，对方的 `forward` 不该往这边转二进制消息，它在 `p.end` 上退出
        let r = tokio::select! {
            r = me.wire.send(Message::Text(Utf8Bytes::from_static(PAIRED)), self.cfg.write) => r,
            _ = p.end.cancelled() => return,
            _ = member::kicked(me.grant.as_ref()) => {
                return self.end_pair(p, End::Kicked { who: me.id, why: self.kick_why(me) });
            }
        };
        me.sent.cancel();
        match r {
            Ok(()) => {}
            Err(SendErr::Timeout) => return self.end_pair(p, End::Slow { slow: me.id }),
            Err(SendErr::Closed) => return self.end_pair(p, End::Peer { leaver: me.id, code: 0 }),
        }
        loop {
            let item = match first.take() {
                Some(x) => x,
                None => tokio::select! {
                    _ = p.end.cancelled() => return,
                    _ = me.wire.kill.cancelled() => In::Gone,
                    _ = member::kicked(me.grant.as_ref()) => {
                        return self.end_pair(p, End::Kicked { who: me.id, why: self.kick_why(me) });
                    }
                    _ = p.idle(self.cfg.idle) => return self.end_pair(p, End::Idle),
                    m = rx.next() => In::of(m, &me.wire).await,
                },
            };
            match item {
                // WebSocket 的 ping / pong 不转发、不算消息、不重置空闲计时
                In::Ping | In::Pong => {}
                // 转给对方、等写完的这段时间手上只有这一条（`b`，写进对方的写缓冲以后就丢）。原来担心分片发来的
                // 会多攥一块 64 KB，核实下来没有：不分片的 `b` 是从 tungstenite 的读缓冲里切出来的（`Bytes` 共享读缓冲
                // 那块内存，读缓冲下次另起一块）；分片的是 tungstenite 把各分片拷进去拼成的一块 Vec，分片本身拷完就丢、
                // 读缓冲照常复用。两种都是一条消息一块。实测（macOS debug 版，64 对先转 65534 再转 65535 字节 + 32 条
                // 等待）分片 8 个的峰值 32.6 MB，不分片的 41.7 MB
                In::Bin(b) => {
                    p.touch();
                    let n = b.len() as u64;
                    p.inflight.fetch_add(1, Ordering::SeqCst);
                    // 写完和这一对被别处结束同时发生时算写完（`biased`）：写完的那条要计数
                    let mut kicked = false;
                    let r = tokio::select! {
                        biased;
                        r = async {
                            peer.sent.cancelled().await;
                            peer.wire.send(Message::Binary(b), self.cfg.write).await
                        } => Some(r),
                        _ = p.end.cancelled() => None,
                        // 对方读得慢、这一条一直写不完的时候也要踢得掉
                        _ = member::kicked(me.grant.as_ref()) => {
                            kicked = true;
                            None
                        }
                    };
                    if let Some(Ok(())) = r {
                        p.bytes[dir].fetch_add(n, Ordering::Relaxed);
                        p.msgs[dir].fetch_add(1, Ordering::Relaxed);
                    }
                    // 写完（或者不写了）：这一刻算一次活动，空闲从这里重新算
                    p.touch();
                    p.inflight.fetch_sub(1, Ordering::SeqCst);
                    p.done.notify_waiters();
                    match r {
                        None if kicked => return self.end_pair(p, End::Kicked { who: me.id, why: self.kick_why(me) }),
                        None => return,
                        Some(Ok(())) => {}
                        Some(Err(SendErr::Timeout)) => return self.end_pair(p, End::Slow { slow: peer.id }),
                        Some(Err(SendErr::Closed)) => return self.end_pair(p, End::Peer { leaver: peer.id, code: 0 }),
                    }
                }
                In::Text => return self.end_pair(p, End::Peer { leaver: me.id, code: 1003 }),
                In::TooBig => return self.end_pair(p, End::Peer { leaver: me.id, code: 1009 }),
                In::Closed | In::Gone => return self.end_pair(p, End::Peer { leaver: me.id, code: 0 }),
            }
        }
    }
}

//! 一条服务端 WebSocket 的公共部分：升级时的 tungstenite 配置（`limits`，/hub、/ws、/relay 共用）、
//! 写端加锁共享、关闭握手（发关闭帧后最多等 5 秒）、读上限（超了回 1009）、对方先关时回关闭帧、JSON 帧的解析。
//! 信箱（`mailbox`）、老探针（`probe`）和 Relay（`relay`）共用。

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::WebSocketUpgrade;
use axum::extract::ws::{CloseFrame, Message, Utf8Bytes, WebSocket};
#[cfg(test)]
use base64::Engine;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use pa_proto::bounded::trunc;
use serde::Serialize;
use tokio::sync::Notify;
use tokio::time::{Instant as TInstant, timeout_at};
use tokio_util::sync::CancellationToken;

/// 写超时：连着这么久没有任何进展（`stall`）才算，不是一帧要在这么久里写完。关闭帧（我们发的、回给对方的）也按它算。
pub(crate) const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// 发了关闭帧以后等对方回关闭帧最多多久（之后断开，剩下没送完的交给 `linger.rs` 按进度等）。
const CLOSE_WAIT: Duration = Duration::from_secs(5);

/// 每条 WebSocket 的读缓冲，也是每次从 socket 读多少（tungstenite 默认 128 KiB，每条连接预先分配、每次读之前整段填零）。
/// 大消息照样收：读到帧头时 tungstenite 按声明的长度一次预留，再按这个大小分几次读。
pub const READ_BUF: usize = 4 << 10;

/// 升级时的 tungstenite 配置，/hub、/ws、/relay 三处都走这里（`lib.rs`、`relay.rs`），别处不要再单独设。
/// - `limit`：单条消息、单帧的上限。超过的在读帧头时就拒（不读内容，也不按声明的长度预留），调用方回 1009；
/// - `out`：写缓冲上限，必须大于这条连接上最大的一帧下行（加上几个 pong / 关闭帧）。tungstenite 默认不设上限：
///   对方一直发 ping、一个字节都不读时，每个 ping 自动回的 pong 都排进写缓冲，我们自己的 10 秒写超时管不到它，
///   读超时也不看 ping，一条连接几秒就能涨到几百 MB。设了上限以后，排不下的 pong 只留最新的一个
///   （tungstenite 的行为，RFC 6455 允许），我们自己再写就报错、断开这条连接；
/// - 写缓冲阈值设成 0：每帧马上往 socket 写（我们每次发送本来就 flush），上限只需要比单帧大一点。
///
/// 读缓冲和写缓冲只涨不缩：一条连接的常驻内存约等于它见过的最大上行帧加最大下行帧。
pub fn limits(ws: WebSocketUpgrade, limit: usize, out: usize) -> WebSocketUpgrade {
    ws.read_buffer_size(READ_BUF).write_buffer_size(0).max_write_buffer_size(out).max_message_size(limit).max_frame_size(limit)
}

#[cfg(test)]
pub fn b64_encode(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// 编成一行 JSON（带换行），输出直接写进按 `cap` 预留的缓冲：大帧不按倍增长（87 KB 的推送帧不占 128 KiB），
/// `cap` 估小了也只是多涨一次。`exact`：按实际长度收缩（要排队存着的帧）。
pub fn encode_line<T: Serialize + ?Sized>(v: &T, cap: usize, exact: bool) -> Result<String, String> {
    let mut w = Vec::with_capacity(cap);
    serde_json::to_writer(&mut w, v).map_err(|e| e.to_string())?;
    w.push(b'\n');
    if exact {
        w.shrink_to_fit();
    }
    String::from_utf8(w).map_err(|e| e.to_string())
}

/// 去掉文本里 URL 带的令牌：`?k=…` / `&k=…` 换成 `k=***`（错误串可能带完整 URL）。
pub fn redact(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find("k=") {
        let hit = i > 0 && matches!(rest.as_bytes()[i - 1], b'?' | b'&');
        out.push_str(&rest[..i + 2]);
        rest = &rest[i + 2..];
        if hit {
            let end = rest.find(|c: char| c == '"' || c == '&' || c.is_whitespace()).unwrap_or(rest.len());
            if end > 0 {
                out.push_str("***");
                rest = &rest[end..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// 写进事件日志的错误串：先打码再截到 200 字节。serde 的错误会带原始值（比如一个 60 KB 的字符串），
/// 不截的话持令牌的人能往日志里灌大行，值里碰巧有令牌也会明文落盘。
pub fn log_err(s: &str) -> String {
    trunc(&redact(s), 200)
}

// —— 写端 ——

/// `Wire::close_step` 的取值：记录关闭帧在 tungstenite 写端走到了哪一步（`read_msg` 里正在写 1009 或回关闭帧时被
/// `select!` 的停机 / 踢人分支打断，外层靠它把排好的关闭帧接着刷出去，不再当成空操作丢掉）。
const STEP_NONE: u8 = 0;
/// 我们的关闭帧已经 `feed` 进 tungstenite，正在 `flush` 到内核
const STEP_OUR_QUEUED: u8 = 1;
/// 我们的关闭帧已经写进内核、起了 `CLOSE_WAIT` 定时器
const STEP_OUR_FLUSHED: u8 = 2;
/// 对方先发了关闭帧（tungstenite 已经把回复排进写缓冲）
const STEP_PEER_CLOSE: u8 = 3;

/// 写端加锁共享（读循环回 ack / pong / who / sig_ack，信令任务写 sig，推送任务写 msg），`kill` 是强制断开令牌。
/// 控制帧优写：`write` / `write_text` / `close` 登记在 `ctl_waiters` 上，批量推送（`write_owned`）
/// 在取写锁前主动让步，防止大批离线消息饿死心跳 `pong`、`who` 与 `sig`。
pub struct Wire {
    sink: tokio::sync::Mutex<SplitSink<WebSocket, Message>>,
    /// 正在等待或执行控制帧写的计数；>0 时普通数据帧推送先让步。
    ctl_waiters: AtomicUsize,
    ctl_done: Notify,
    pub kill: CancellationToken,
    /// 这条连接的 socket（`sock.rs`）：我们主动发关闭帧时定成 graceful，关 socket 走 lingering close（`linger.rs`）；
    /// 写超时、关闭帧发不出去、读超时这类「对方不读或者不在了」的断开定成中止，关 fd 时直接 RST、不留孤儿。
    /// 写超时也按它的写进度算
    ctl: crate::sock::Ctl,
    /// 关闭握手已经开始（关闭帧发了或正在发）。之后写失败不再硬断：等对方回关闭帧（读循环拿到它的
    /// 关闭码）或者 5 秒到期；这期间 `abort` 不起作用（`kill_now` 照样硬断）。
    closing: AtomicBool,
    close_step: AtomicU8,
    /// 我们主动要发的关闭帧：在置 `closing = true` 的同一把锁里记下，哪怕 `close(1009)` / `close(1007)` 卡在冲积压上还没
    /// `feed` 就被停机取消，`flush_started_close` / `finish_close` 也知道原先要发的是哪一帧。
    our_close: std::sync::Mutex<Option<CloseFrame>>,
}

struct CtlGuard<'a>(&'a Wire);

impl Drop for CtlGuard<'_> {
    fn drop(&mut self) {
        if self.0.ctl_waiters.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.ctl_done.notify_waiters();
        }
    }
}

impl Wire {
    pub fn new(sink: SplitSink<WebSocket, Message>, ctl: crate::sock::Ctl) -> Wire {
        // 升级之前都查过令牌或成员签名：关的时候用已认证 linger 池（`linger.rs`）
        ctl.trusted();
        Wire {
            sink: tokio::sync::Mutex::new(sink),
            ctl_waiters: AtomicUsize::new(0),
            ctl_done: Notify::new(),
            kill: CancellationToken::new(),
            ctl,
            closing: AtomicBool::new(false),
            close_step: AtomicU8::new(STEP_NONE),
            our_close: std::sync::Mutex::new(None),
        }
    }

    fn enter_ctl(&self) -> CtlGuard<'_> {
        self.ctl_waiters.fetch_add(1, Ordering::AcqRel);
        CtlGuard(self)
    }

    /// 推送数据帧前等待所有排队的控制帧写完（避免大批历史消息饿死 `pong` / `who` / `sig`）。
    async fn wait_for_ctl(&self) {
        while self.ctl_waiters.load(Ordering::Acquire) > 0 {
            let notified = self.ctl_done.notified();
            if self.ctl_waiters.load(Ordering::Acquire) == 0 {
                break;
            }
            tokio::select! {
                _ = notified => {}
                _ = self.kill.cancelled() => break,
            }
        }
    }

    /// 写出错、写超时时硬断（RST），除非关闭握手已经在进行（那边自己会关）。
    pub fn abort(&self) {
        if !self.closing.load(Ordering::SeqCst) {
            self.ctl.abort();
            self.kill.cancel();
        }
    }

    /// 不管关闭握手，马上硬断（RST）：读超时（对方一直不出声）、Relay 等待中的半开连接。
    pub fn kill_now(&self) {
        self.ctl.abort();
        self.kill.cancel();
    }

    /// 写一帧控制 JSON（`welcome`/`pong`/`ack`/`nack`/`who`/`sig_ack`/`last`/`cursor_ahead`，优写插队）。
    pub async fn write<T: Serialize + ?Sized>(&self, v: &T) -> Result<(), String> {
        self.write_with(true, || encode_line(v, 256, false).map(Utf8Bytes::from)).await
    }

    /// 推送的大数据帧（`msg`）：按 `cap` 预留编码缓冲；遇到控制帧等待时主动让步；`v` 编完码就丢掉。
    pub async fn write_owned<T: Serialize>(&self, v: T, cap: usize) -> Result<(), String> {
        self.write_with(false, move || {
            let line = encode_line(&v, cap, false);
            drop(v);
            line.map(Utf8Bytes::from)
        })
        .await
    }

    /// 写一条已经编好的高优先级文本消息（信令 `sig`：同一帧推给几条连接，只编一次）。失败、超时同 `write`。
    pub async fn write_text(&self, t: Utf8Bytes) -> Result<(), String> {
        self.write_with(true, || Ok(t)).await
    }

    async fn write_with(&self, priority: bool, frame: impl FnOnce() -> Result<Utf8Bytes, String>) -> Result<(), String> {
        if self.closing.load(Ordering::SeqCst) {
            return Err("closed".into());
        }
        let _ctl_guard = priority.then(|| self.enter_ctl());
        // 写超时按进度算（`stall`），等写锁的时间也算在里面（别的写者在推进的话也是这条连接在推进）
        let r = tokio::select! {
            r = stall(&self.ctl, WRITE_TIMEOUT, async {
                if !priority {
                    self.wait_for_ctl().await;
                }
                let mut sink = self.sink.lock().await;
                // 写缓冲是 0：flush 完，上一帧就整个交给内核了，这一帧拷进写缓冲以后编好的这份马上就丢
                sink.flush().await?;
                match frame() {
                    Ok(t) => sink.send(Message::Text(t)).await.map(|()| None),
                    Err(e) => Ok(Some(e)),
                }
            }) => r,
            _ = self.kill.cancelled() => return Err("closed".into()),
        };
        if !priority && self.ctl_waiters.load(Ordering::Acquire) > 0 {
            tokio::task::yield_now().await;
        }
        match r {
            Ok(Ok(None)) => Ok(()),
            Ok(Ok(Some(e))) => Err(e),
            // 对方的关闭帧读循环已经交给了 tungstenite、还没走到 `ack_close`：这时写是在关，不是对方不读。
            // 照常把 `closing` 定上（调用方接着调 `abort` 也不再硬断），回关闭帧、关连接由读循环的 `ack_close` 走完
            Ok(Err(e)) if closing_err(&e) => {
                let _g = self.our_close.lock().expect("ws close state mutex poisoned");
                let _ = self.close_step.compare_exchange(STEP_NONE, STEP_PEER_CLOSE, Ordering::SeqCst, Ordering::SeqCst);
                self.closing.store(true, Ordering::SeqCst);
                Err("closed".into())
            }
            Ok(Err(e)) => {
                self.abort();
                Err(e.to_string())
            }
            Err(_) => {
                self.abort();
                Err("write timeout".into())
            }
        }
    }

    /// 发一条消息（Relay 的转发、配对消息、ping）。写超时和 `write` 一样按进度算：连着 `d` 没有进展才超时，
    /// 等写锁的时间也算在里面。和 `write` 不同，超时不断连接：Relay 写超时要先把这一对定成 slow、两边都发 4412，
    /// 由调用方决定怎么关。
    ///
    /// 先 flush 再放这一条（和 `write` 一样）：对方读得慢、又一直发 ping 时，tungstenite 自动回的 pong 会把写缓冲
    /// 填满（上限 `limits` 的 `out`），这时直接放会立刻报 `WriteBufferFull`，被当成对方断开——另一边收到 4410，
    /// 而 Relay 要的是写不出去就等到写超时、两边 4412。flush 完到放进去之间，读这条连接的任务
    /// 还可能又排进几个 pong：再满就再 flush 一次重放（`Message` 的 clone 只加引用计数），直到 `d` 到期。
    pub async fn send(&self, m: Message, d: Duration) -> Result<(), SendErr> {
        if self.closing.load(Ordering::SeqCst) {
            return Err(SendErr::Closed);
        }
        let r = tokio::select! {
            r = stall(&self.ctl, d, async {
                let mut sink = self.sink.lock().await;
                loop {
                    sink.flush().await?;
                    match sink.send(m.clone()).await {
                        Err(e) if write_buffer_full(&e) => tokio::task::yield_now().await,
                        r => return r,
                    }
                }
            }) => r,
            _ = self.kill.cancelled() => return Err(SendErr::Closed),
        };
        match r {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(SendErr::Closed),
            Err(_) => Err(SendErr::Timeout),
        }
    }

    /// 发关闭帧，之后最多等 5 秒让对方回关闭帧（读循环会看到），再断开；
    /// 断开时还没送完的（关闭帧和它前面的数据）由 `linger.rs` 按进度等对方读完。只有第一次调用发关闭帧。
    ///
    /// 写关闭帧和写超时一样按进度算（`stall`）：关闭帧前面可能还堆着几十 KB（写缓冲里没写完的一帧、
    /// 内核发送缓冲），原来要在 5 秒内整个写进内核，网络差、但一直在读的客户端会被 RST、看不到关闭码。现在连续
    /// `WRITE_TIMEOUT` 没有进展（对方不读）才硬断；等写锁（别的写者卡在同一个不读的对方上）的时间也算在里面。
    pub async fn close(self: &Arc<Self>, code: u16, reason: &str) {
        {
            let mut g = self.our_close.lock().expect("ws close state mutex poisoned");
            if self.closing.load(Ordering::SeqCst) {
                return;
            }
            *g = Some(CloseFrame { code, reason: reason.to_string().into() });
            self.closing.store(true, Ordering::SeqCst);
        }
        self.flush_close().await;
    }

    /// 读循环（`read_msg`）被 `select!` 的停机 / 踢人分支取消以后收尾：
    /// - 还没开始关：记下 `code` / `reason`，发出去并刷进内核，成功返回 `true`（调用方接着 `drain` 等对方回关闭帧）；
    /// - 上一次 `close(1009)` 已经开始（不管卡在冲积压还是卡在 `flush`）：把原先记下的那帧接着刷进内核，成功返回 `true`；
    /// - 对方已经先发了关闭帧、`ack_close` 卡在 `flush` 上被取消了（`STEP_PEER_CLOSE`）：把排好的回复刷进内核（写超时就
    ///   `ctl.abort()`），返回 `false`（对方已经发过关闭帧了，不再 `drain` 白等 5 秒）。
    pub async fn finish_close(self: &Arc<Self>, code: u16, reason: &str) -> bool {
        {
            let mut g = self.our_close.lock().expect("ws close state mutex poisoned");
            if !self.closing.load(Ordering::SeqCst) {
                *g = Some(CloseFrame { code, reason: reason.to_string().into() });
                self.closing.store(true, Ordering::SeqCst);
            }
        }
        self.flush_close().await
    }

    /// `probe` 连接停机收尾：按协议不新发 1001，但如果关闭已经开始（`close(1009)`、`close(1007)` 或 `ack_close`
    /// 被停机打断），把排好的那一帧接着刷进内核。
    pub async fn flush_started_close(self: &Arc<Self>) -> bool {
        if !self.closing.load(Ordering::SeqCst) {
            return false;
        }
        self.flush_close().await
    }

    async fn flush_close(self: &Arc<Self>) -> bool {
        let _ctl_guard = self.enter_ctl();
        let r = tokio::select! {
            r = stall(&self.ctl, WRITE_TIMEOUT, async {
                let mut sink = self.sink.lock().await;
                match self.close_step.load(Ordering::SeqCst) {
                    STEP_OUR_FLUSHED => return Ok((true, false)),
                    STEP_PEER_CLOSE => {
                        return match sink.flush().await {
                            Ok(()) => Ok((false, false)),
                            Err(e) if closing_err(&e) => Ok((false, false)),
                            Err(e) => Err(e),
                        };
                    }
                    STEP_OUR_QUEUED => {}
                    _ => {
                        let Some(cf) = self.our_close.lock().expect("ws close state mutex poisoned").clone() else {
                            return match sink.flush().await {
                                Ok(()) => Ok((false, false)),
                                Err(e) if closing_err(&e) => Ok((false, false)),
                                Err(e) => Err(e),
                            };
                        };
                        let frame = Message::Close(Some(cf));
                        // 对方这时可能还在写（比如一条超限的消息写到一半）：直接关 socket 内核会回 RST、对方看不到关闭码
                        self.ctl.graceful();
                        loop {
                            sink.flush().await?;
                            match sink.feed(frame.clone()).await {
                                Err(e) if write_buffer_full(&e) => tokio::task::yield_now().await,
                                r => {
                                    r?;
                                    break;
                                }
                            }
                        }
                        self.close_step.store(STEP_OUR_QUEUED, Ordering::SeqCst);
                    }
                }
                match sink.flush().await {
                    Ok(()) => {
                        let first = self.close_step.swap(STEP_OUR_FLUSHED, Ordering::SeqCst) != STEP_OUR_FLUSHED;
                        Ok((true, first))
                    }
                    Err(e) if closing_err(&e) => {
                        let first = self.close_step.swap(STEP_OUR_FLUSHED, Ordering::SeqCst) != STEP_OUR_FLUSHED;
                        Ok((true, first))
                    }
                    Err(e) => Err(e),
                }
            }) => r,
            _ = self.kill.cancelled() => return false,
        };
        match r {
            Ok(Ok((our_close, spawn_wait))) => {
                if spawn_wait {
                    // 连接提前结束（kill）时定时器跟着退出：它拿着写端，不退出的话 socket 要多挂 5 秒
                    let w = self.clone();
                    tokio::spawn(async move {
                        tokio::select! {
                            _ = tokio::time::sleep(CLOSE_WAIT) => w.kill.cancel(),
                            _ = w.kill.cancelled() => {}
                        }
                    });
                }
                our_close
            }
            Ok(Err(_)) | Err(Stalled) => {
                if self.close_step.load(Ordering::SeqCst) == STEP_PEER_CLOSE {
                    self.ctl.abort();
                } else {
                    // 连着 10 秒连关闭帧都写不进去：对方不读，直接 RST（不 linger，不留孤儿）
                    self.kill_now();
                }
                false
            }
        }
    }

    /// 对方先发了关闭帧：tungstenite 已经把回给它的关闭帧排好，flush 一下发出去
    /// （RFC 6455 §5.5.1：收到关闭帧要回一个，对方的关闭握手才能正常结束）。
    /// 和 `close` 一样按进度写：连着 `WRITE_TIMEOUT` 写不出去（对方发完关闭帧就不读了）就定成中止，之后关 socket
    /// 直接 RST、不 linger。写出去了的照常关：发送队列不空时 `linger.rs` 等对方读完。
    pub async fn ack_close(&self) {
        let _ctl_guard = self.enter_ctl();
        {
            let _g = self.our_close.lock().expect("ws close state mutex poisoned");
            let _ = self.close_step.compare_exchange(STEP_NONE, STEP_PEER_CLOSE, Ordering::SeqCst, Ordering::SeqCst);
            self.closing.store(true, Ordering::SeqCst);
        }
        let ok = tokio::select! {
            r = stall(&self.ctl, WRITE_TIMEOUT, async {
                let mut sink = self.sink.lock().await;
                sink.flush().await
            }) => match r {
                Ok(Ok(())) => true,
                // 回复写完了（服务端写完回复 tungstenite 就报 ConnectionClosed），或者早就关过了
                Ok(Err(e)) => closing_err(&e),
                Err(Stalled) => false,
            },
            _ = self.kill.cancelled() => true,
        };
        if !ok {
            self.ctl.abort();
        }
    }
}

/// 按进度算的超时：`fut` 没做完、连着 `d` 没有任何写进展才算超时（`Err(Stalled)`）。
/// 进展 = 内核收下了这条连接上的字节，或者对方确认了字节（`sock::Progress::since`）；每 `d / 10` 看一次。
///
/// 原来是 `timeout(d, …)`：一帧要在 10 秒内整个写进内核。`SOCK_BUF` 设小以后内核里最多攒约 80 KB（对方窗口小的话
/// 更少，Linux 上实测对方窗口 4 KB 时是 43 KB），积压的推送、转发一帧接一帧时，下一帧（推送 87 KB、转发 64 KB）要在
/// 10 秒里差不多整个发给对方，等于要求对方持续 7–9 KB/s，网络差的直连客户端一次丢包退避就可能被断
///。现在只要对方还在读，慢也不断；一个字节都不读的照样 10 秒没进展就断。
///
/// 内存照样有上界：按进度算只改「连接能活多久」，不改「一条连接能攥多少」。手上最多是写缓冲（`limits` 的上限）里
/// 的一帧加内核的发送缓冲（`SOCK_BUF`），推送任务一次最多拿一批（`BATCH_BYTES`），信令队列有总额度，
/// 连接数有 `--max-conns` 和 Relay 的名额；对方读得再慢（一个字节一个字节地读）也只是占着这些、占着一个名额。
/// 关掉的时候 `sock.rs` 不留孤儿。没有 socket 的 `Ctl`（单测里不经过 accept 的连接）永远没进展，就是按总时长算。
pub(crate) async fn stall<F: std::future::Future>(ctl: &crate::sock::Ctl, d: Duration, fut: F) -> Result<F::Output, Stalled> {
    tokio::pin!(fut);
    let step = (d / 10).max(Duration::from_millis(10));
    let mut seen = ctl.progress();
    let mut last = TInstant::now();
    let mut tick = tokio::time::interval_at(last + step, step);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            r = &mut fut => return Ok(r),
            _ = tick.tick() => {
                let now = ctl.progress();
                if now.since(&seen) {
                    last = TInstant::now();
                }
                seen = now;
                if last.elapsed() >= d {
                    return Err(Stalled);
                }
            }
        }
    }
}

/// `stall` 超时了。
#[derive(Debug)]
pub(crate) struct Stalled;

/// `Wire::send` 的失败：写超时，或者连接已经断了 / 在关。
#[derive(Debug, PartialEq, Eq)]
pub enum SendErr {
    Timeout,
    Closed,
}

pub enum ReadErr {
    Timeout,
    Eof,
    Killed,
    Ws(String),
    /// 对方发来的关闭帧（code 没有时是 1005，即 RFC 6455 的 No Status Rcvd）
    Closed(u16, String),
    /// 消息超过上限（值是上限）
    TooBig(usize),
}

impl ReadErr {
    pub fn code(&self) -> i64 {
        match self {
            ReadErr::Closed(c, _) => *c as i64,
            _ => -1,
        }
    }
    pub fn text(&self) -> String {
        match self {
            ReadErr::Timeout => "read timeout".into(),
            ReadErr::Eof => "EOF".into(),
            ReadErr::Killed => "killed".into(),
            ReadErr::Ws(e) => e.clone(),
            ReadErr::Closed(c, r) => format!("peer closed: code {c}, reason {r:?}"),
            ReadErr::TooBig(n) => format!("read limited at {} bytes", n + 1),
        }
    }
}

/// 读一条数据消息（文本或二进制都按 JSON 处理）；控制帧不算，超时从调用时算起。
/// `limit` 是单条消息的字节上限，升级时也要按它设 tungstenite 的上限（超过的在读帧头时就被拒）。
/// 返回的是 tungstenite 读缓冲里那一段（不复制）；调用方处理完、读下一条之前丢掉它，读缓冲才能接着用同一块内存。
pub async fn read_msg(rx: &mut SplitStream<WebSocket>, wire: &Arc<Wire>, d: Duration, limit: usize) -> Result<Bytes, ReadErr> {
    // 调用方传进来的时长可能很大（老探针的 hb 由客户端给），加不上就当成一年
    let deadline = TInstant::now().checked_add(d).unwrap_or_else(|| TInstant::now() + Duration::from_secs(365 * 24 * 3600));
    loop {
        let next = tokio::select! {
            r = timeout_at(deadline, rx.next()) => r,
            _ = wire.kill.cancelled() => return Err(ReadErr::Killed),
        };
        let m = match next {
            Err(_) => {
                // 读超时直接断开连接，不发关闭帧：对方一直不出声，RST
                wire.kill_now();
                return Err(ReadErr::Timeout);
            }
            Ok(None) => return Err(ReadErr::Eof),
            Ok(Some(Err(e))) => {
                // 超过上限的消息由 tungstenite 在读帧头时就拒掉（不读内容），这里补发 1009（Message Too Big）
                if too_big(&e) {
                    wire.close(1009, &format!("read limited at {} bytes", limit + 1)).await;
                    return Err(ReadErr::TooBig(limit));
                }
                return Err(ReadErr::Ws(e.to_string()));
            }
            Ok(Some(Ok(m))) => m,
        };
        let b = match m {
            Message::Text(t) => Bytes::from(t),
            Message::Binary(b) => b,
            Message::Ping(_) | Message::Pong(_) => continue,
            Message::Close(f) => {
                wire.ack_close().await;
                let (c, r) = f.map(|f| (f.code, f.reason.to_string())).unwrap_or((1005, String::new()));
                return Err(ReadErr::Closed(c, r));
            }
        };
        if b.len() > limit {
            wire.close(1009, &format!("read limited at {} bytes", limit + 1)).await;
            return Err(ReadErr::TooBig(limit));
        }
        return Ok(b);
    }
}

fn tung(e: &axum::Error) -> Option<&tungstenite::Error> {
    use std::error::Error as _;
    e.source().and_then(|s| s.downcast_ref::<tungstenite::Error>())
}

/// 消息或帧超过了升级时设的上限（tungstenite 在读帧头时就拒掉）。
pub fn too_big(e: &axum::Error) -> bool {
    matches!(tung(e), Some(tungstenite::Error::Capacity(_)))
}

/// 关闭握手已经开始或者走完了：对方的关闭帧 tungstenite 处理过了（之后再写是 `SendAfterClosing`，flush 会把回复写出去、
/// 报 `ConnectionClosed`），或者连接已经关掉（`AlreadyClosed`）。写不了是因为在关，不是对方不读。
fn closing_err(e: &axum::Error) -> bool {
    use tungstenite::error::{Error as E, ProtocolError};
    matches!(tung(e), Some(E::AlreadyClosed | E::ConnectionClosed | E::Protocol(ProtocolError::SendAfterClosing)))
}

/// 写缓冲放不下这一帧（`limits` 的 `out`）。
fn write_buffer_full(e: &axum::Error) -> bool {
    matches!(tung(e), Some(tungstenite::Error::WriteBufferFull(_)))
}

/// 文本消息不是合法的 UTF-8（tungstenite 解不开，交上来的是错误而不是消息）。
pub fn bad_utf8(e: &axum::Error) -> bool {
    matches!(tung(e), Some(tungstenite::Error::Utf8(_)))
}

/// 发完关闭帧之后接着读，直到对方回关闭帧、断开或者超时（让关闭握手走完）。
pub async fn drain(rx: &mut SplitStream<WebSocket>, wire: &Arc<Wire>) {
    let deadline = TInstant::now() + CLOSE_WAIT;
    loop {
        tokio::select! {
            r = timeout_at(deadline, rx.next()) => match r {
                Ok(Some(Ok(Message::Close(_)))) | Ok(None) | Ok(Some(Err(_))) | Err(_) => break,
                Ok(Some(Ok(_))) => continue,
            },
            _ = wire.kill.cancelled() => break,
        }
    }
    wire.kill.cancel();
}

pub fn rand_hex(n: usize) -> String {
    let b: Vec<u8> = (0..n).map(|_| rand::random::<u8>()).collect();
    hex::encode(b)
}

#[cfg(test)]
mod tests;

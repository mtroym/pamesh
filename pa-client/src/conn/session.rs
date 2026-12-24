//! 一条正式会话：发 hello、立刻发一个心跳（收到回复才算可用）、之后每 `hb` 一个心跳；`pong_timeout` 内没回记丢一个
//! （提醒管理循环提前重探），连丢 2 个判断线。
//!
//! 两个任务：读任务只读（pong 交给主任务配对，welcome 记下落点和能力，其余文本帧原样交给上层）；主任务管写（上层要发
//! 的帧、心跳）、计时和关闭。主动关闭时先发关闭帧、再等读任务读到对面的回复，免得对面看到的是异常断开。

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde::Serialize;
use tokio::sync::{Notify, mpsc};
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_util::sync::CancellationToken;

use super::{Incoming, SessionId, ms, now_ms, round1};
use crate::dial::Ws;
use crate::path::{Path, redact};

/// 一段会话为什么结束。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Cause {
    /// 对面关了、或者连接断了
    Closed,
    /// Hub 停机（1001 `hub restart` / `hub shutting down`）：过一小段时间要再探测一次（`ConnConfig::restart_followups`）
    HubRestart,
    /// 连着 2 个心跳没回
    HbTimeout,
    /// 写不出去（`WRITE_TIMEOUT` 内没写完，或者出错）
    WriteFail,
    /// hello 没发出去
    HelloFail,
    /// 建好了，但第一个心跳 `pong_timeout` 内没回
    NotReady,
    /// 我们切到了别的路径
    Switch,
    /// 停了
    Shutdown,
    /// 同时建了几条，用的不是它
    Abandon,
    /// 上层查出这条连接不通、要求重连（[`Conn::reconnect`](super::Conn::reconnect)，`pa-link` 的 `Signaling::refresh`）
    Refresh,
}

impl Cause {
    /// 是路断了（算断线），还是我们自己关的。
    pub fn dropped(self) -> bool {
        !matches!(self, Cause::Switch | Cause::Shutdown | Cause::Abandon)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Cause::Closed => "closed",
            Cause::HubRestart => "hub_restart",
            Cause::HbTimeout => "hb_timeout",
            Cause::WriteFail => "write_fail",
            Cause::HelloFail => "hello_fail",
            Cause::NotReady => "not_ready",
            Cause::Switch => "switch",
            Cause::Shutdown => "shutdown",
            Cause::Abandon => "abandon",
            Cause::Refresh => "refresh",
        }
    }
}

/// 一段会话的总结：从连上到断开或被切走。
#[derive(Clone, Debug, Serialize)]
pub struct Segment {
    pub session: SessionId,
    pub path: String,
    pub colo: String,
    /// 开始建连的墙钟毫秒
    pub start_ms: i64,
    /// TCP + TLS + WebSocket 升级
    pub connect_ms: f64,
    pub dur_s: f64,
    pub cause: Cause,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub err: Option<String>,
    /// 对面发来的关闭帧
    #[serde(skip_serializing_if = "Option::is_none")]
    pub close_code: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub close_reason: Option<String>,
    /// 这段会话一共量到几个心跳；下面三个数只按最近 512 个算
    pub pings: usize,
    pub rtt_p50: f64,
    pub rtt_p95: f64,
    pub rtt_max: f64,
}

/// 写一帧最多等多久，超了这段会话算 `WriteFail`。
pub(crate) const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// 主动关闭时，关闭帧写出去、再等对面回关闭帧，各最多这么久。
pub(crate) const CLOSE_WAIT: Duration = Duration::from_secs(3);
/// 上层要发的帧最多排多少条（发不进去 `send` 返回 `Busy`，上层过一会儿重发）。
const OUT_QUEUE: usize = 256;
/// 留给切换判定的最近心跳个数。
const LIVE_WINDOW: usize = 8;
/// 留给这段会话总结的心跳样本个数：满了覆盖最老的。会话可以挂几个星期，样本不能跟着一直攒。
const MAX_RTTS: usize = 512;

#[derive(Clone)]
pub(crate) struct SessCfg {
    pub hb: Duration,
    pub pong_timeout: Duration,
    /// 探测时单个心跳的超时；会话里丢的心跳按它的 2 倍计入最近样本（和探测同一口径）
    pub ping_timeout: Duration,
    /// 成员认证：welcome、pong 里的挑战记到这里（`crate::auth`）
    pub auth: Option<crate::auth::MemberAuth>,
}

#[derive(Default)]
struct State {
    colo: String,
    caps: Vec<String>,
    /// 最近 `MAX_RTTS` 个心跳的往返时间
    rtts: Vec<f64>,
    /// 一共记过几个
    pings: usize,
    /// 最近 `LIVE_WINDOW` 个心跳（超时的记惩罚值），给切换判定用
    recent: VecDeque<f64>,
    segment: Option<Segment>,
    close_reason: Option<Cause>,
}

impl State {
    fn push_rtt(&mut self, rtt: f64) {
        if self.rtts.len() < MAX_RTTS {
            self.rtts.push(rtt);
        } else {
            self.rtts[self.pings % MAX_RTTS] = rtt;
        }
        self.pings += 1;
    }
}

pub(crate) struct Session {
    pub id: SessionId,
    pub path: Arc<Path>,
    pub connect_ms: f64,
    start: Instant,
    start_ms: i64,
    out: mpsc::Sender<String>,
    close_req: CancellationToken,
    /// 第一个心跳收到回复：这条路端到端是通的
    pub ready: CancellationToken,
    /// 会话结束，`segment` 已填好
    pub ended: CancellationToken,
    /// 丢了一个心跳：提醒管理循环提前重探
    pub degraded: Notify,
    /// 从连上起这条连接上收到的帧数（含 pong；[`Conn::received`](super::Conn::received)）
    rx: AtomicU64,
    st: Mutex<State>,
}

/// 读任务结束时的情况。
#[derive(Default)]
struct ReadEnd {
    err: Option<String>,
    close: Option<(u16, String)>,
}

impl Session {
    /// 在 `ws` 上起一段会话（hello 是 `hello`），返回时任务已经在跑；等 `ready` / `ended` 看它通没通。
    #[allow(clippy::too_many_arguments)]
    pub fn spawn(
        id: SessionId,
        path: Arc<Path>,
        ws: Ws,
        connect_ms: f64,
        start: Instant,
        hello: String,
        inc: mpsc::Sender<Incoming>,
        cfg: SessCfg,
        tasks: &tokio_util::task::TaskTracker,
    ) -> Arc<Session> {
        let (out, out_rx) = mpsc::channel(OUT_QUEUE);
        let start_ms = now_ms() - start.elapsed().as_millis() as i64;
        let s = Arc::new(Session {
            id,
            path,
            connect_ms,
            start,
            start_ms,
            out,
            close_req: CancellationToken::new(),
            ready: CancellationToken::new(),
            ended: CancellationToken::new(),
            degraded: Notify::new(),
            rx: AtomicU64::new(0),
            st: Mutex::new(State::default()),
        });
        tasks.spawn(run(s.clone(), ws, hello, out_rx, inc, cfg));
        s
    }

    /// 请求结束（不等）；等 `ended`。第一次请求的原因算数。
    pub fn close(&self, why: Cause) {
        if let Ok(mut st) = self.st.lock() {
            st.close_reason.get_or_insert(why);
        }
        self.close_req.cancel();
    }

    /// 从连上起收到的帧数。
    pub fn received(&self) -> u64 {
        self.rx.load(Ordering::Relaxed)
    }

    pub fn alive(&self) -> bool {
        !self.ended.is_cancelled()
    }

    /// 上层的一帧排进写队列；满了或者会话已经结束就返回原样的帧。
    pub fn send(&self, text: String) -> Result<(), mpsc::error::TrySendError<String>> {
        if !self.alive() {
            return Err(mpsc::error::TrySendError::Closed(text));
        }
        self.out.try_send(text)
    }

    pub fn colo(&self) -> String {
        self.st.lock().map(|st| st.colo.clone()).unwrap_or_default()
    }

    pub fn caps(&self) -> Vec<String> {
        self.st.lock().map(|st| st.caps.clone()).unwrap_or_default()
    }

    pub fn has_cap(&self, cap: &str) -> bool {
        self.st.lock().is_ok_and(|st| st.caps.iter().any(|c| c == cap))
    }

    /// 按探测同一口径打的分（含这段会话自己的建连耗时）和用了几个心跳。
    pub fn live(&self) -> (f64, usize) {
        let Ok(st) = self.st.lock() else {
            return (f64::INFINITY, 0);
        };
        let v: Vec<f64> = st.recent.iter().copied().collect();
        (super::score::score(&v, self.connect_ms), v.len())
    }

    /// 结束以后才有。
    pub fn segment(&self) -> Option<Segment> {
        self.st.lock().ok().and_then(|st| st.segment.clone())
    }

    fn push_recent(&self, v: f64) {
        if let Ok(mut st) = self.st.lock() {
            st.recent.push_back(v);
            while st.recent.len() > LIVE_WINDOW {
                st.recent.pop_front();
            }
        }
    }

    fn end(&self, cause: Cause, err: Option<String>, close: Option<(u16, String)>) {
        if let Ok(mut st) = self.st.lock() {
            let (p50, p95, pmax) = super::score::pct(&st.rtts);
            st.segment = Some(Segment {
                session: self.id,
                path: self.path.name.clone(),
                colo: st.colo.clone(),
                start_ms: self.start_ms,
                connect_ms: self.connect_ms,
                dur_s: round1(self.start.elapsed().as_secs_f64()),
                cause,
                err: err.map(|e| redact(&e)),
                close_code: close.as_ref().map(|c| c.0),
                close_reason: close.map(|c| c.1),
                pings: st.pings,
                rtt_p50: p50,
                rtt_p95: p95,
                rtt_max: pmax,
            });
        }
        self.ended.cancel();
    }
}

type Sink = futures_util::stream::SplitSink<Ws, Message>;
type Stream = futures_util::stream::SplitStream<Ws>;

async fn write(sink: &mut Sink, m: Message) -> Result<(), String> {
    match tokio::time::timeout(WRITE_TIMEOUT, sink.send(m)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err(format!("{WRITE_TIMEOUT:?} 没写完")),
    }
}

/// 读到结束为止。读到关闭帧以后接着读一会儿（tungstenite 在读的时候把回给对面的关闭帧写出去），等对面关掉连接。
async fn read_loop(
    mut rd: Stream,
    s: Arc<Session>,
    pong: mpsc::Sender<i64>,
    inc: mpsc::Sender<Incoming>,
    auth: Option<crate::auth::MemberAuth>,
) -> ReadEnd {
    let mut end = ReadEnd::default();
    loop {
        let m = if end.close.is_some() {
            match tokio::time::timeout(CLOSE_WAIT, rd.next()).await {
                Ok(m) => m,
                Err(_) => return end,
            }
        } else {
            rd.next().await
        };
        if let Some(Ok(_)) = &m {
            s.rx.fetch_add(1, Ordering::Relaxed);
        }
        match m {
            None => {
                end.err.get_or_insert_with(|| "连接断开".into());
                return end;
            }
            Some(Err(e)) => {
                if end.close.is_none() {
                    end.err = Some(e.to_string());
                }
                return end;
            }
            Some(Ok(Message::Text(t))) => {
                if let Ok(h) = pa_proto::bounded::parse_json_object::<pa_proto::bounded::Head>(t.as_bytes()) {
                    match pa_proto::bounded::exact(&h.t) {
                        Some("pong") => {
                            if let Ok(p) = serde_json::from_str::<pa_proto::down::Pong>(t.as_str()) {
                                if let (Some(a), Some(c)) = (&auth, p.chal.as_deref()) {
                                    a.note_hex(c);
                                }
                                let _ = pong.try_send(p.seq);
                            }
                            continue;
                        }
                        Some("welcome") => {
                            if let Ok(w) = serde_json::from_str::<pa_proto::down::Welcome>(t.as_str()) {
                                if let (Some(a), Some(c)) = (&auth, w.chal.as_deref()) {
                                    a.note_hex(c);
                                }
                                if let Ok(mut st) = s.st.lock() {
                                    st.colo = w.colo;
                                    st.caps = w.caps.unwrap_or_default();
                                }
                            }
                        }
                        _ => {}
                    }
                }
                // 上层不收了（停了）也接着读：心跳还要靠它
                let _ = inc.send(Incoming::Frame { session: s.id, path: s.path.name.clone(), text: t.as_str().to_string() }).await;
            }
            Some(Ok(Message::Close(f))) => {
                let (code, reason) = f.map(|f| (u16::from(f.code), f.reason.as_str().to_string())).unwrap_or((1005, String::new()));
                end.err = Some(format!("对面关闭：{code} {reason}"));
                end.close = Some((code, reason));
            }
            Some(Ok(_)) => {} // Hub 只发文本帧；ping 由 tungstenite 自己回
        }
    }
}

async fn run(s: Arc<Session>, ws: Ws, hello: String, mut out: mpsc::Receiver<String>, inc: mpsc::Sender<Incoming>, cfg: SessCfg) {
    struct EndGuard(Arc<Session>);
    impl Drop for EndGuard {
        fn drop(&mut self) {
            if !self.0.ended.is_cancelled() {
                self.0.end(Cause::Closed, Some("会话任务异常退出".into()), None);
            }
        }
    }
    let _guard = EndGuard(s.clone());
    let (mut sink, rd) = ws.split();
    let (pong_tx, mut pong_rx) = mpsc::channel::<i64>(16);
    let mut reader = tokio::spawn(read_loop(rd, s.clone(), pong_tx, inc, cfg.auth.clone()));
    let finish = |s: &Session, cause: Cause, r: ReadEnd| {
        // 成员认证过的连接被 Hub 用 4401 关了（cid 对不上、吊销、冻结）：下次先只用令牌（`crate::auth`）
        if let (Some(a), Some((code, reason))) = (&cfg.auth, &r.close)
            && *code == pa_proto::auth::CLOSE_AUTH
        {
            a.kicked(reason);
        }
        let cause = match (cause, &r.close) {
            (Cause::Closed, Some((code, reason))) if pa_proto::is_hub_restart(*code, reason) => Cause::HubRestart,
            _ => cause,
        };
        s.end(cause, r.err, r.close);
    };
    // 不读也不写了：停掉读任务（等它真的停了，免得它在 `Down` 之后还往上交帧），丢掉连接
    async fn abort(reader: tokio::task::JoinHandle<ReadEnd>) {
        reader.abort();
        let _ = reader.await;
    }

    if let Err(e) = write(&mut sink, Message::text(hello)).await {
        abort(reader).await;
        return s.end(Cause::HelloFail, Some(e), None);
    }
    let mut seq: i64 = 0;
    let mut wait: Option<(i64, Instant)> = None;
    let mut last_rtt: Option<f64> = None;
    let mut missed = 0;
    let ping = |seq: &mut i64, wait: &mut Option<(i64, Instant)>, last_rtt: &mut Option<f64>| {
        *seq = seq.wrapping_add(1);
        let p = pa_proto::up::Ping { seq: *seq, cts: now_ms(), rtt: last_rtt.take(), probe: None };
        if wait.is_none() {
            *wait = Some((*seq, Instant::now()));
        }
        Message::text(pa_proto::Up::Ping(p).to_text())
    };
    // 第一个心跳立刻发，用来确认这条路端到端是通的
    let first = ping(&mut seq, &mut wait, &mut last_rtt);
    if let Err(e) = write(&mut sink, first).await {
        abort(reader).await;
        return s.end(Cause::WriteFail, Some(e), None);
    }
    let mut hb = tokio::time::interval_at(tokio::time::Instant::now() + cfg.hb, cfg.hb);
    hb.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let step = cfg.pong_timeout.min(Duration::from_secs(4)) / 4;
    let mut check = tokio::time::interval(step.max(Duration::from_millis(10)));
    check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = s.close_req.cancelled() => {
                let why = s.st.lock().ok().and_then(|st| st.close_reason).unwrap_or(Cause::Shutdown);
                if reader.is_finished() {
                    // 同时已经断了：按真实断线记，不记成主动关闭
                    let r = reader.await.unwrap_or_default();
                    return finish(&s, Cause::Closed, r);
                }
                let frame = CloseFrame { code: CloseCode::Normal, reason: why.as_str().into() };
                let _ = tokio::time::timeout(CLOSE_WAIT, sink.send(Message::Close(Some(frame)))).await;
                // 等对面回关闭帧（读任务读到它以后自己结束）
                let _ = tokio::time::timeout(CLOSE_WAIT * 2, &mut reader).await;
                if !reader.is_finished() {
                    abort(reader).await;
                }
                return s.end(why, None, None);
            }
            r = &mut reader => {
                return finish(&s, Cause::Closed, r.unwrap_or_default());
            }
            Some(text) = out.recv() => {
                if let Err(e) = write(&mut sink, Message::text(text)).await {
                    abort(reader).await;
                    return s.end(Cause::WriteFail, Some(e), None);
                }
            }
            _ = hb.tick() => {
                let m = ping(&mut seq, &mut wait, &mut last_rtt);
                if let Err(e) = write(&mut sink, m).await {
                    abort(reader).await;
                    return s.end(Cause::WriteFail, Some(e), None);
                }
            }
            Some(n) = pong_rx.recv() => {
                let Some((w, at)) = wait else { continue };
                if n != w {
                    continue; // 超时以后才到的旧回复
                }
                let rtt = ms(at.elapsed());
                if let Ok(mut st) = s.st.lock() {
                    st.push_rtt(rtt);
                }
                s.push_recent(rtt);
                last_rtt = Some(rtt);
                wait = None;
                missed = 0;
                s.ready.cancel();
            }
            _ = check.tick() => {
                if let Some((_, at)) = wait
                    && at.elapsed() > cfg.pong_timeout
                {
                    missed += 1;
                    wait = None;
                    s.push_recent(2.0 * ms(cfg.ping_timeout));
                    s.degraded.notify_one();
                    if missed >= 2 {
                        abort(reader).await;
                        return s.end(Cause::HbTimeout, Some(format!("{missed} 个心跳没有回复")), None);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 会话挂再久，心跳样本也只占固定的内存；个数照实报，样本是最近的那些。
    #[test]
    fn rtt_samples_stay_bounded() {
        let mut st = State::default();
        for i in 0..MAX_RTTS * 40 + 3 {
            st.push_rtt(i as f64);
        }
        assert_eq!(st.pings, MAX_RTTS * 40 + 3);
        assert!(st.rtts.capacity() * size_of::<f64>() <= 4 << 10, "占了 {} 个", st.rtts.capacity());
        let oldest = st.rtts.iter().copied().fold(f64::INFINITY, f64::min);
        assert_eq!(oldest, (MAX_RTTS * 39 + 3) as f64);
    }
}

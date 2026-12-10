//! `ping`：经 Link 会话对 `serve` 挂的回显（`lp-echo`，协议不变，旧的 `probe` 照常能用）发小包，一个回显一行：序号、发出时
//! 的发送路由、往返时间（借鉴 `tailcat ping --until-direct`）。
//!
//! - 一个会话、一条回显流：每隔 `--interval` 写一个 16 字节的帧（序号加一个校验），对面原样写回来；流是有序可靠的，回来的帧
//!   和发出的一一对应。往返从**写之前**算起（写被流控挡住的时间也算进去），所以「没回」不会是丢包（Link 会重传、换路由），
//!   只会是慢：回显 3 秒没回就报一行「没回」，回来了再补一行带 `late` 的。
//! - 路由：每个回显发出之前取一次 `LinkNode::snapshot()`，记**本端**这一刻的发送路由（`relay` / `quic` / `pipe`；没有发送路由
//!   是 `-`）。回显的回程走对面的发送路由，两边不一定同时换，所以一行里的路由只说去程。**快照里没有对端地址**
//!   （`RouteSnapshot` 里有路由代号和种类、没有对端地址，`session/` 没留 `Transport::peer_addr`），所以 `quic` 后面带不出地址。
//! - `--until-direct`：每 100 毫秒取一次快照（和 `probe` 同一套跟踪），发送路由第一次是 `quic` 就打印 `direct after X ms via quic`
//!   并退出；`--timeout` 内没换上就退出码非 0。X 从会话被看到（拨号时）算起，和汇总里的 `direct_after_ms` 一个口径。
//! - 人看的表格走 stdout；JSONL（`start`、`session`、`route`、`tick`、每个回显的 `ping`、`summary`）只在给了 `--out` 时写。

use std::collections::{BTreeMap, VecDeque};
use std::io::Write as _;
use std::time::Duration;

use pa_link::RouteKind;
use pa_link::traits::Roster as _;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};
use tokio::time::{Instant, MissedTickBehavior, interval, sleep_until};
use tokio_util::sync::CancellationToken;

use super::{Agent, NodeOpts, SAMPLE, SVC_ECHO, dial, no_extra};
use crate::stat::rtt_json;
use crate::track::{ms_f, round1};
use crate::{Out, now_ms};

/// 帧长：序号（8 字节，大端）加序号异或 [`MAGIC`]（8 字节）。
const FRAME: usize = 16;
const MAGIC: u64 = 0x6c70_696e_6700_0001;
/// 一个回显等这么久还没回，就报一次「没回」。
const LATE: Duration = Duration::from_secs(3);
/// `--interval` 的下限（防止 `1ns` 这类值刷屏）。
pub const MIN_PING_INTERVAL: Duration = Duration::from_millis(1);

/// `ping` 的参数。
#[derive(Clone, Debug)]
pub struct PingOpts {
    pub peer: String,
    /// 发送路由第一次是 `quic` 就结束（成功）；`timeout` 内没换上算没通过
    pub until_direct: bool,
    /// 发几个回显；0 = 不限（要 `until_direct` 或者 Ctrl-C 才停）。`new` 给的是 10（和 `ping` 一样）；`until_direct` 通常配 0
    pub count: u64,
    /// 每隔多久发一个
    pub interval: Duration,
    /// `until_direct` 最多等多久（拨通以后算起）
    pub timeout: Duration,
    /// 对方还没上线时最多重拨多久
    pub dial_wait: Duration,
    /// 发完以后等剩下的回显最多多久
    pub drain_wait: Duration,
}

impl PingOpts {
    pub fn new(peer: impl Into<String>) -> PingOpts {
        PingOpts {
            peer: peer.into(),
            until_direct: false,
            count: 10,
            interval: Duration::from_millis(200),
            timeout: Duration::from_secs(30),
            dial_wait: Duration::from_secs(60),
            drain_wait: Duration::from_secs(3),
        }
    }
}

/// `ping` 的结果：`ok` 在 `until_direct` 时是「换上了直连」，不带的时候是「发完了、每个回显都按序回来了」；`summary` 就是写进
/// JSONL 的那行汇总。
#[derive(Clone, Debug)]
pub struct PingResult {
    pub ok: bool,
    pub summary: Value,
}

fn frame(seq: u64) -> [u8; FRAME] {
    let mut b = [0u8; FRAME];
    b[..8].copy_from_slice(&seq.to_be_bytes());
    b[8..].copy_from_slice(&(seq ^ MAGIC).to_be_bytes());
    b
}

/// 帧是完好的就返回序号。
fn parse_frame(b: &[u8; FRAME]) -> Option<u64> {
    let seq = u64::from_be_bytes(b[..8].try_into().ok()?);
    (u64::from_be_bytes(b[8..].try_into().ok()?) == seq ^ MAGIC).then_some(seq)
}

fn route_str(r: Option<RouteKind>) -> &'static str {
    r.map_or("-", RouteKind::as_str)
}

/// 写方向、读方向各自的结局。
type End = Result<(), String>;

enum Ev {
    /// 一个回显要写出去了（写之前发的，所以一定排在它的回显前面）：序号、写之前的时刻、这一刻本端的发送路由
    Sent {
        seq: u64,
        at: Instant,
        route: Option<RouteKind>,
    },
    /// 读回一个帧：序号（帧不完好是 `None`）、读到的时刻
    Reply {
        seq: Option<u64>,
        at: Instant,
    },
    WriterDone(End),
    ReaderDone(End),
}

/// 写方向：每隔 `every` 写一个帧，写满 `count` 个（0 = 不限）或者 `halt` 就关写方向。`route` 取这一刻本端的发送路由。
async fn writer<W: AsyncWrite + Unpin>(
    mut w: W,
    route: impl Fn() -> Option<RouteKind>,
    every: Duration,
    count: u64,
    tx: UnboundedSender<Ev>,
    halt: CancellationToken,
) {
    let mut iv = interval(every);
    iv.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut seq = 0u64;
    let r = loop {
        tokio::select! {
            _ = iv.tick() => {}
            _ = halt.cancelled() => break Ok(()),
        }
        if halt.is_cancelled() {
            break Ok(());
        }
        seq += 1;
        let _ = tx.send(Ev::Sent { seq, at: Instant::now(), route: route() });
        if let Err(e) = w.write_all(&frame(seq)).await {
            break Err(format!("回显写不出去：{e}"));
        }
        if count > 0 && seq >= count {
            break Ok(());
        }
    };
    let r = match r {
        Ok(()) => w.shutdown().await.map_err(|e| format!("回显关写方向：{e}")),
        e => e,
    };
    let _ = tx.send(Ev::WriterDone(r));
}

/// 读方向：一个帧一个帧地读，读到 EOF 就结束。
async fn reader<R: AsyncRead + Unpin>(mut r: R, tx: UnboundedSender<Ev>) {
    let mut buf = [0u8; FRAME];
    let end = loop {
        match r.read_exact(&mut buf).await {
            Ok(_) => {
                let _ = tx.send(Ev::Reply { seq: parse_frame(&buf), at: Instant::now() });
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break Ok(()),
            Err(e) => break Err(format!("回显读出错：{e}")),
        }
    };
    let _ = tx.send(Ev::ReaderDone(end));
}

struct Row {
    seq: u64,
    at: Instant,
    route: Option<RouteKind>,
    late: bool,
}

/// 发出和收到的回显的账：每个回显一行（stdout 的表格 + `--out` 的 `ping` 行）、往返时间、各路由发了几个。
struct Tally {
    cid: String,
    peer: String,
    out: Out,
    stdout: Box<dyn std::io::Write + Send>,
    pending: VecDeque<Row>,
    sent: u64,
    recv: u64,
    /// 回来的帧内容不对、或者没发过却收到
    bad: u64,
    /// 报过「没回」的个数
    late: u64,
    rtts: Vec<f64>,
    by_route: BTreeMap<&'static str, u64>,
}

impl Tally {
    #[cfg(test)]
    fn new(cid: &str, peer: &str, out: Out) -> Tally {
        Self::with_stdout(cid, peer, out, Box::new(std::io::stdout()))
    }

    fn with_stdout(cid: &str, peer: &str, out: Out, stdout: Box<dyn std::io::Write + Send>) -> Tally {
        Tally {
            cid: cid.to_owned(),
            peer: peer.to_owned(),
            out,
            stdout,
            pending: VecDeque::new(),
            sent: 0,
            recv: 0,
            bad: 0,
            late: 0,
            rtts: Vec::new(),
            by_route: BTreeMap::new(),
        }
    }

    fn line(&self, seq: u64, route: Option<RouteKind>, rtt: Option<f64>, extra: Value) {
        let mut v = json!({
            "ev": "ping", "t_ms": now_ms(), "node": self.cid, "peer": self.peer,
            "seq": seq, "route": route.map(RouteKind::as_str), "rtt_ms": rtt,
        });
        if let (Some(m), Value::Object(e)) = (v.as_object_mut(), extra) {
            m.extend(e);
        }
        self.out.line(&v);
    }

    fn on_sent(&mut self, seq: u64, at: Instant, route: Option<RouteKind>) {
        self.sent += 1;
        *self.by_route.entry(route_str(route)).or_default() += 1;
        self.pending.push_back(Row { seq, at, route, late: false });
    }

    /// 流是有序的：回来的帧对的是最早还没回的那个。内容对不上、或者没有在等的，记 `bad`。
    /// 写 stdout 忽略 `BrokenPipe` 等写入错误（`ping … | head -3` 时不 panic，`LinkHost` 照常收尾）。
    fn on_reply(&mut self, seq: Option<u64>, at: Instant) {
        let Some(row) = self.pending.pop_front() else {
            self.bad += 1;
            let _ = writeln!(self.stdout, "{:>5}  {:<6}  没发过的回显（收到序号 {seq:?}）", "?", "-");
            return;
        };
        if seq != Some(row.seq) {
            self.bad += 1;
            let _ = writeln!(self.stdout, "{:>5}  {:<6}  回显的内容对不上（收到序号 {seq:?}）", row.seq, route_str(row.route));
            self.line(row.seq, row.route, None, json!({ "bad": true }));
            return;
        };
        let rtt = ms_f(at.saturating_duration_since(row.at));
        self.recv += 1;
        self.rtts.push(rtt);
        let _ = writeln!(
            self.stdout,
            "{:>5}  {:<6}  {rtt:>8.1} ms{}",
            row.seq,
            route_str(row.route),
            if row.late { "  （迟到的）" } else { "" }
        );
        self.line(row.seq, row.route, Some(rtt), json!({ "late": row.late }));
    }

    /// 等了 `LATE` 还没回的，每个报一次。
    fn check_late(&mut self, now: Instant) {
        for row in self.pending.iter_mut().filter(|r| !r.late && now.saturating_duration_since(r.at) >= LATE) {
            row.late = true;
            self.late += 1;
            let _ = writeln!(self.stdout, "{:>5}  {:<6}  已经 {} 秒没回", row.seq, route_str(row.route), LATE.as_secs());
            self.out.line(&json!({
                "ev": "ping", "t_ms": now_ms(), "node": self.cid, "peer": self.peer, "seq": row.seq,
                "route": row.route.map(RouteKind::as_str), "rtt_ms": null, "late": true,
            }));
        }
    }
}

/// 这一刻本端和 `peer` 的会话的发送路由。
fn route_of(node: &pa_link::LinkNode, peer: &str) -> Option<RouteKind> {
    node.snapshot().into_iter().find(|s| s.peer == peer).and_then(|s| s.send_route)
}

/// 退出循环前补采一次最新快照（防止最后一次 100ms 采样后、`deadline` 或 `count` 完成前刚换上直连却误判）。
fn decide_exit(env: &mut impl PingEnv, until_direct: bool, peer: &str, fallback: &'static str) -> (&'static str, Option<Duration>, bool) {
    env.sample_once();
    let d = env.direct_after(peer);
    if until_direct && d.is_some() { ("direct", d, true) } else { (fallback, if until_direct { None } else { d }, true) }
}

trait PingEnv {
    fn cid(&self) -> &str;
    fn out(&self) -> &Out;
    fn on_sample_tick(&mut self);
    fn sample_once(&mut self);
    fn direct_after(&self, peer: &str) -> Option<Duration>;
    fn summary(&self) -> Value;
    fn hub_reconnect_stats(&self) -> (Option<f64>, Option<f64>, u64) {
        (None, None, 0)
    }
}

impl PingEnv for Agent {
    fn cid(&self) -> &str {
        &self.cid
    }
    fn out(&self) -> &Out {
        &self.out
    }
    fn on_sample_tick(&mut self) {
        self.sample(&mut no_extra);
    }
    fn sample_once(&mut self) {
        self.tracker.sample(self.node.snapshot(), Instant::now(), &self.out);
    }
    fn direct_after(&self, peer: &str) -> Option<Duration> {
        self.tracker.direct_after(peer)
    }
    fn summary(&self) -> Value {
        self.tracker.summary()
    }
    fn hub_reconnect_stats(&self) -> (Option<f64>, Option<f64>, u64) {
        (self.hub_reconnect.last_reconnect_ms, self.hub_reconnect.max_reconnect_ms, self.hub_reconnect.reconnects)
    }
}

/// 上线、拨对方的回显、发小包，到 `count`、换上直连（`until_direct`）、超时或者 `stop` 结束；写一行汇总。
pub async fn ping(o: NodeOpts, p: PingOpts, stop: CancellationToken) -> Result<PingResult, String> {
    if p.interval < MIN_PING_INTERVAL {
        return Err(format!("--interval 至少 1ms（收到 {:?}）", p.interval));
    }
    if p.peer == o.cid {
        return Err("不能拨自己".into());
    }
    let params = json!({
        "peer": p.peer, "until_direct": p.until_direct, "count": p.count, "interval_ms": ms_f(p.interval),
        "timeout_s": p.timeout.as_secs_f64(),
    });
    let Value::Object(params) = params else { unreachable!("json! 的对象") };
    let mut a = Agent::start(&o, "ping", params, &stop).await?;
    let r = run_ping(&mut a, &p, &stop).await;
    a.close().await;
    r
}

async fn run_ping(a: &mut Agent, p: &PingOpts, stop: &CancellationToken) -> Result<PingResult, String> {
    if a.roster.member(&p.peer).is_none() {
        return Err(format!("{} 不在测试名册里", p.peer));
    }
    eprintln!("linkprobe: 拨 {} …", p.peer);
    let ch = a.observe(dial(a.node.clone(), p.peer.clone(), SVC_ECHO, p.dial_wait, stop.clone(), a.out.clone()), &mut no_extra).await?;
    eprintln!("linkprobe: 通了，开始 ping {}（Ctrl-C 结束）", p.peer);
    let (rd, wr) = tokio::io::split(ch);
    let route = {
        let (node, peer) = (a.node.clone(), p.peer.clone());
        move || route_of(&node, &peer)
    };
    drive_ping(a, rd, wr, route, p, stop, Box::new(std::io::stdout())).await
}

async fn drive_ping<E, R, W>(
    env: &mut E,
    rd: R,
    wr: W,
    route: impl Fn() -> Option<RouteKind> + Send + 'static,
    p: &PingOpts,
    stop: &CancellationToken,
    mut stdout: Box<dyn std::io::Write + Send>,
) -> Result<PingResult, String>
where
    E: PingEnv,
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let t_run = Instant::now();
    let _ = writeln!(stdout, "{:>5}  {:<6}  {:>11}", "seq", "route", "rtt");

    let (tx, mut rx) = unbounded_channel::<Ev>();
    let halt = CancellationToken::new();
    let wt = tokio::spawn(writer(wr, route, p.interval, p.count, tx.clone(), halt.clone()));
    let rt = tokio::spawn(reader(rd, tx));

    let mut t = Tally::with_stdout(env.cid(), &p.peer, env.out().clone(), stdout);
    let mut iv = interval(SAMPLE);
    iv.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let deadline = p.until_direct.then(|| t_run + p.timeout);
    let (mut w_end, mut r_end): (Option<End>, Option<End>) = (None, None);
    let mut drain_at: Option<Instant> = None;
    let mut direct: Option<Duration> = None;
    let mut sampled_end = false;
    let far = || Instant::now() + Duration::from_secs(86_400 * 365);
    let end = loop {
        tokio::select! {
            ev = rx.recv() => match ev {
                None => {
                    let (e, d, s) = decide_exit(env, p.until_direct, &p.peer, "count");
                    direct = d;
                    sampled_end = s;
                    break e;
                }
                Some(Ev::Sent { seq, at, route }) => t.on_sent(seq, at, route),
                Some(Ev::Reply { seq, at }) => t.on_reply(seq, at),
                Some(Ev::WriterDone(r)) => {
                    drain_at = Some(Instant::now() + p.drain_wait);
                    w_end = Some(r);
                }
                Some(Ev::ReaderDone(r)) => r_end = Some(r),
            },
            _ = iv.tick() => {
                env.on_sample_tick();
                t.check_late(Instant::now());
                if p.until_direct && let Some(d) = env.direct_after(&p.peer) {
                    direct = Some(d);
                    sampled_end = true;
                    break "direct";
                }
            }
            _ = sleep_until(deadline.unwrap_or_else(far)), if deadline.is_some() => {
                let (e, d, s) = decide_exit(env, true, &p.peer, "timeout");
                direct = d;
                sampled_end = s;
                break e;
            }
            _ = sleep_until(drain_at.unwrap_or_else(far)), if drain_at.is_some() => {
                let (e, d, s) = decide_exit(env, p.until_direct, &p.peer, "count");
                direct = d;
                sampled_end = s;
                break e;
            }
            _ = stop.cancelled() => break "interrupted",
        }
        // 出错、或者对方在我们还没发完时就把流关了：没法再往下 ping
        if matches!(w_end, Some(Err(_))) || matches!(r_end, Some(Err(_))) || (r_end.is_some() && w_end.is_none()) {
            break "broken";
        }
        // 发完了、每个都回来了
        if w_end.is_some() && t.pending.is_empty() {
            let (e, d, s) = decide_exit(env, p.until_direct, &p.peer, "count");
            direct = d;
            sampled_end = s;
            break e;
        }
    };
    let run_s = t_run.elapsed().as_secs_f64();
    halt.cancel();
    wt.abort();
    rt.abort();
    // 已经在退出当刻判过直连的分支（direct / timeout / count）不再重采，避免退出后才换上直连导致结论和输出打架
    if !sampled_end {
        env.sample_once();
        if !p.until_direct && direct.is_none() {
            direct = env.direct_after(&p.peer);
        }
    }

    let err: Vec<&str> =
        [&w_end, &r_end].into_iter().filter_map(|r| r.as_ref().and_then(|r| r.as_ref().err()).map(String::as_str)).collect();
    let err = (!err.is_empty()).then(|| err.join("；"));
    let ok = verdict(p.until_direct, end, t.sent, t.pending.len(), t.bad);
    let (hub_reconnect_ms, hub_reconnect_max_ms, hub_reconnects) = env.hub_reconnect_stats();
    let summary = json!({
        "ev": "summary", "t_ms": now_ms(), "node": env.cid(), "mode": "ping", "peer": p.peer, "end": end,
        "until_direct": p.until_direct, "run_s": round1(run_s),
        "sent": t.sent, "recv": t.recv, "unanswered": t.pending.len(), "late": t.late, "bad": t.bad,
        "rtt_ms": rtt_json(&t.rtts), "routes": t.by_route, "direct_after_ms": direct.map(ms_f),
        "hub_reconnect_ms": hub_reconnect_ms, "hub_reconnect_max_ms": hub_reconnect_max_ms, "hub_reconnects": hub_reconnects,
        "err": err, "sessions": env.summary(), "ok": ok,
    });
    env.out().line(&summary);
    print_ping_to(&mut *t.stdout, p, &summary, direct);
    Ok(PingResult { ok, summary })
}

/// 整次 ping 的结论。`--until-direct`：等到了直连才算通过；否则发满了、没有没回的、没有对不上的回应才算通过
/// （中断、对端走了、一个都没发出去都不算）。
fn verdict(until_direct: bool, end: &str, sent: u64, unanswered: usize, bad: u64) -> bool {
    if until_direct { end == "direct" } else { end == "count" && sent > 0 && unanswered == 0 && bad == 0 }
}

fn print_ping_to(out: &mut dyn std::io::Write, p: &PingOpts, s: &Value, direct: Option<Duration>) {
    let rtt = &s["rtt_ms"];
    let rtt_txt = if rtt.is_null() {
        String::new()
    } else {
        format!("；往返 p50 {} ms、p90 {} ms、p99 {} ms、最长 {} ms", rtt["p50"], rtt["p90"], rtt["p99"], rtt["max"])
    };
    let _ = writeln!(
        out,
        "--- {}：发 {} 个，回 {} 个，没回 {} 个{}{rtt_txt}",
        p.peer,
        s["sent"],
        s["recv"],
        s["unanswered"],
        if s["bad"] == 0 { String::new() } else { format!("，内容不对 {} 个", s["bad"]) },
    );
    let routes: Vec<String> = s["routes"].as_object().into_iter().flatten().map(|(k, v)| format!("{k} {v} 个")).collect();
    if !routes.is_empty() {
        let _ = writeln!(out, "--- 发送路由（发出时）：{}", routes.join("、"));
    }
    match (s["end"].as_str(), direct) {
        (Some("direct"), Some(d)) => {
            let _ = writeln!(out, "direct after {:.0} ms via quic", d.as_secs_f64() * 1e3);
        }
        (_, _) if p.until_direct => {
            let _ = writeln!(out, "--- {:.0} 秒内没换上直连（{}）", s["run_s"].as_f64().unwrap_or(0.0), s["end"].as_str().unwrap_or("?"));
        }
        (_, Some(d)) => {
            let _ = writeln!(out, "--- 建会话后 {:.0} ms 换上了直连（quic）", d.as_secs_f64() * 1e3);
        }
        _ => {}
    }
    if let Some(e) = s["err"].as_str() {
        eprintln!("linkprobe: 出错：{e}");
    }
    let early = match s["end"].as_str() {
        Some("count" | "direct") | None => String::new(),
        Some(e) => format!("（没跑完：{e}）"),
    };
    eprintln!("linkprobe: 结论：{}{early}", if s["ok"] == true { "通过" } else { "没通过" });
}

#[cfg(test)]
mod tests;

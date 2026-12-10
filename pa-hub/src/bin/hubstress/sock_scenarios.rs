//! `hubstress` 内核缓冲与 linger 压测场景：`linger`、`unupgraded`、`orphan`、`plainflood`、`sockfull`。

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

use crate::net::{Env, Held, Stream, retry};
use crate::wire::{Live, OP_BINARY, OP_TEXT, Rv, frame, pub_frame, put, sleep_or};
use crate::ws_scenarios::fill_conv;
use crate::{Ready, Spec, for_n};

/// Relay 连接配对前发一个字节 → Hub 回 4400、发完关闭帧等 5 秒（这期间还占着 Relay 的总连接数），然后丢掉 socket、
/// 进入 linger（再最多 5 秒）。客户端不读、不回关闭帧、不关 TCP，cycle 之后才关掉重来。
pub(crate) async fn linger(env: &Arc<Env>, sp: &Spec, stop: &CancellationToken, ready: &Ready) -> Result<(), String> {
    let (n, cycle) = (sp.num("n", 64)?, sp.dur("cycle", Duration::from_secs(11))?);
    for_n(n, ready, |_, mut up| async move {
        while !stop.is_cancelled() {
            let c = match env.relay(&Rv::new(), "r", None).await {
                Ok(c) => c,
                Err(e) if retry(env, "linger 拨号", &e, stop).await => continue,
                Err(_) => return,
            };
            let _ = c.wr.send(OP_BINARY, &[1]).await;
            up.up();
            if !sleep_or(cycle, stop).await {
                return;
            }
        }
    })
    .await;
    Ok(())
}

/// TCP（wss 时做完 TLS 握手）之后发 header 字节的请求头、不发结尾的空行，挂着；被关（请求头 10 秒超时）就重连。
pub(crate) async fn unupgraded(env: &Arc<Env>, sp: &Spec, stop: &CancellationToken, ready: &Ready) -> Result<(), String> {
    let (n, size) = (sp.num("n", 64)?, sp.num("header", 15000)?);
    let mut req = format!("GET / HTTP/1.1\r\nHost: {}\r\nX-Pad: ", env.host).into_bytes();
    req.resize(size.max(req.len()), b'a');
    let req = Arc::new(req);
    for_n(n, ready, |_, mut up| {
        let req = req.clone();
        async move {
            while !stop.is_cancelled() {
                let mut s = match env.tcp(None).await {
                    Ok(s) => s,
                    Err(e) if retry(env, "unupgraded 拨号", &e, stop).await => continue,
                    Err(_) => return,
                };
                env.up.fetch_add(1, Ordering::Relaxed);
                if matches!(timeout(Duration::from_secs(10), put(&mut s, &req)).await, Ok(Ok(()))) {
                    up.up();
                    let mut sink = tokio::io::sink();
                    tokio::select! {
                        _ = tokio::io::copy(&mut s, &mut sink) => {}
                        _ = stop.cancelled() => {}
                    }
                }
                env.up.fetch_sub(1, Ordering::Relaxed);
                env.closes.fetch_add(1, Ordering::Relaxed);
            }
        }
    })
    .await;
    Ok(())
}

/// `orphan` 的计数。
#[derive(Default)]
pub(crate) struct OrphanCount {
    /// 连上（升级成功）的 socket，含重连
    pub(crate) conns: AtomicI64,
    /// Hub 断开时收到了 RST 的
    rst: AtomicI64,
    /// cycle 到了也没看到 RST 的（Hub 只发了 FIN、FIN 排在数据后面出不来，或者 Hub 根本没断）
    silent: AtomicI64,
    /// 停的时候还在等的（没看到 RST、也没等满 cycle）：`conns` = `rst` + `silent` + `waiting`
    waiting: AtomicI64,
    /// 现在还留着的（结束时是停的那一刻还留着的，关之前）
    pub(crate) held: AtomicI64,
}

impl OrphanCount {
    /// 等完一条（看到 RST、等满 cycle，或者停了）记在哪一栏。
    pub(crate) fn bucket(&self, reset: bool, waited_out: bool) -> &AtomicI64 {
        match (reset, waited_out) {
            (true, _) => &self.rst,
            (false, true) => &self.silent,
            (false, false) => &self.waiting,
        }
    }

    pub(crate) fn line(&self) -> String {
        let l = |a: &AtomicI64| a.load(Ordering::Relaxed);
        format!(
            "连上 {} 条（含重连），Hub 断开时收到 RST {} 条，cycle 到了也没看到 RST {} 条，停的时候还在等 {} 条；还留着 {} 条",
            l(&self.conns),
            l(&self.rst),
            l(&self.silent),
            l(&self.waiting),
            l(&self.held)
        )
    }
}

/// 被 Hub 断开以后把 socket 原样留着（见 `SCENARIOS` 里的 orphan）。每份循环：连上、让 Hub 往这边写
/// 一堆数据、自己不读；等到收到 RST 或者 cycle 到了，旧的留着、再连一条新的；留够 keep 的才关。
pub(crate) async fn orphan(env: &Arc<Env>, sp: &Spec, stop: &CancellationToken, ready: &Ready) -> Result<(), String> {
    let relay = match sp.str("path", "hub") {
        "hub" => false,
        "relay" => true,
        p => return Err(format!("orphan：path 只能是 hub / relay，不是 {p:?}")),
    };
    let n = sp.num("n", 64)?;
    // relay 的另一边要约 21 秒才 RST（见 `SCENARIOS`），cycle 留出余量
    let cycle = sp.dur("cycle", Duration::from_secs(if relay { 35 } else { 15 }))?;
    let keep = sp.dur("keep", Duration::ZERO)?;
    let rcvbuf = u32::try_from(sp.num("rcvbuf", 4096)?).map_err(|_| "orphan：rcvbuf 太大".to_string())?;
    let (msgs, size) = (sp.num("msgs", 2)?, sp.num("size", 65535)?);
    let conv = if relay { String::new() } else { fill_conv(env, sp.num("backlog", 4)?, 64 << 10).await? };
    let msg = Arc::new(frame(OP_BINARY, &vec![0x4fu8; size]));
    let ct = OrphanCount::default();
    let (ct_r, conv_r) = (&ct, conv.as_str());
    for_n(n, ready, |i, mut up| {
        let msg = msg.clone();
        async move {
            let mut held: std::collections::VecDeque<(Instant, Vec<Held>)> = std::collections::VecDeque::new();
            let mut k = 0usize;
            while !stop.is_cancelled() {
                k += 1;
                let r = if relay {
                    orphan_pair(env, &msg, msgs, rcvbuf).await
                } else {
                    orphan_hub(env, conv_r, &format!("hs-o{i}-{k}"), rcvbuf).await.map(|c| vec![c])
                };
                let mut socks = match r {
                    Ok(s) => s,
                    Err(e) if retry(env, "orphan", &e, stop).await => continue,
                    Err(_) => break,
                };
                up.up();
                ct_r.conns.fetch_add(socks.len() as i64, Ordering::Relaxed);
                ct_r.held.fetch_add(socks.len() as i64, Ordering::Relaxed);
                // 等 Hub 断开：发 RST 的话这边看得到；只发 FIN 的话 FIN 出不来，等满 cycle
                let t = Instant::now();
                while !socks.iter_mut().all(|c| c.reset(env)) && t.elapsed() < cycle {
                    if !sleep_or(Duration::from_millis(200), stop).await {
                        break;
                    }
                }
                // 停了的那一轮也记上（原来不记，几栏加起来对不上「连上」）
                let waited_out = t.elapsed() >= cycle;
                for c in socks.iter_mut() {
                    ct_r.bucket(c.reset(env), waited_out).fetch_add(1, Ordering::Relaxed);
                }
                if i == 0 && !stop.is_cancelled() {
                    env.log(&format!("orphan：{}", ct_r.line()));
                }
                held.push_back((Instant::now(), socks));
                // 留够了的关掉（keep = 0：一直留到结束）
                while !keep.is_zero() && held.front().is_some_and(|(at, _)| at.elapsed() >= keep) {
                    if let Some((_, old)) = held.pop_front() {
                        ct_r.held.fetch_sub(old.len() as i64, Ordering::Relaxed);
                    }
                }
            }
            // 不减 `held`：最后一行打的是停的那一刻还留着几条（原来先减掉了，结束时总是 0）。
            // 留着的 socket 随 `held` 一起丢掉、关闭
        }
    })
    .await;
    env.log(&format!("orphan：{}", ct.line()));
    Ok(())
}

/// 连 /hub、发 hello 从头订阅 `conv`（有积压），之后一个字节都不读：welcome 和积压的推送堵在 Hub 那边。
async fn orphan_hub(env: &Arc<Env>, conv: &str, cid: &str, rcvbuf: u32) -> Result<Held, String> {
    let mut c = env.upgrade("/hub", &[], Some(rcvbuf), &[]).await.map_err(|e| e.to_string())?;
    let h = serde_json::json!({"t": "hello", "cid": cid, "kind": "stress", "hb_ms": 100000, "subs": {conv: 0}});
    timeout(Duration::from_secs(15), put(&mut c.s, &frame(OP_TEXT, h.to_string().as_bytes())))
        .await
        .map_err(|_| "发 hello 超时".to_string())?
        .map_err(|e| format!("发 hello：{e}"))?;
    Ok(c)
}

/// 一对 Relay：配好对（两边各读掉 paired 那一帧）以后两边各发 msgs 条 `msg`，之后一个字节都不读：
/// Hub 往两边转发的都写不出去。
async fn orphan_pair(env: &Arc<Env>, msg: &[u8], msgs: usize, rcvbuf: u32) -> Result<Vec<Held>, String> {
    // 服务端的帧不带掩码：0x81、长度 14、{"t":"paired"}
    const PAIRED: &[u8] = b"\x81\x0e{\"t\":\"paired\"}";
    let rv = Rv::new();
    let dial = |role: &'static str| {
        let (k, v) = if role == "i" { ("jh", rv.jh.clone()) } else { ("j", rv.j.clone()) };
        let ip = env.fake_ip();
        let rid = rv.rid.clone();
        async move { env.upgrade("/relay", &[("r", &rid), ("role", role), (k, &v)], Some(rcvbuf), &[("Cf-Connecting-Ip", &ip)]).await }
    };
    let i = dial("i").await.map_err(|e| format!("发起方：{e}"))?;
    let r = dial("r").await.map_err(|e| format!("响应方：{e}"))?;
    let mut both = vec![i, r];
    for c in both.iter_mut() {
        let mut got = [0u8; PAIRED.len()];
        timeout(Duration::from_secs(15), c.s.read_exact(&mut got))
            .await
            .map_err(|_| "等 paired 超时".to_string())?
            .map_err(|e| format!("等 paired：{e}"))?;
        if got != PAIRED {
            return Err(format!("等 paired，收到 {:?}", String::from_utf8_lossy(&got)));
        }
    }
    for c in both.iter_mut() {
        for _ in 0..msgs {
            timeout(Duration::from_secs(15), put(&mut c.s, msg))
                .await
                .map_err(|_| "发消息超时".to_string())?
                .map_err(|e| format!("发消息：{e}"))?;
        }
    }
    Ok(both)
}

/// `plainflood`、`sockfull` 每一类的计数：连上几次 = 马上收到 RST + 过了一会儿才 RST + cycle 到了也没 RST + 停的时候还在等。
#[derive(Default)]
pub(crate) struct Cycles {
    pub(crate) conns: AtomicI64,
    /// 1 秒内就 RST 的（Hub 关的时候没 linger：名额满了，或者中止）
    fast: AtomicI64,
    /// 过了一会儿才 RST 的（linger 到点、写超时之类）
    slow: AtomicI64,
    silent: AtomicI64,
    waiting: AtomicI64,
}

/// 多久以内收到的 RST 算「马上」。
const FAST_RST: Duration = Duration::from_secs(1);

impl Cycles {
    /// 一条连接等完了：`rst` 是从开始等到收到 RST 用了多久（没收到是 None），`waited_out` 是等满了 cycle。
    pub(crate) fn record(&self, rst: Option<Duration>, waited_out: bool) {
        let b = match rst {
            Some(d) if d < FAST_RST => &self.fast,
            Some(_) => &self.slow,
            None if waited_out => &self.silent,
            None => &self.waiting,
        };
        b.fetch_add(1, Ordering::Relaxed);
    }

    /// 等完了的里面，「cycle 到了也没 RST」的超过一半（停的时候还在等的不算）。
    pub(crate) fn mostly_silent(&self) -> bool {
        let l = |a: &AtomicI64| a.load(Ordering::Relaxed);
        let silent = l(&self.silent);
        silent > 0 && silent * 2 > l(&self.fast) + l(&self.slow) + silent
    }

    pub(crate) fn line(&self) -> String {
        let l = |a: &AtomicI64| a.load(Ordering::Relaxed);
        format!(
            "连上 {} 条（含重连）：1 秒内 RST {}，过了一会儿才 RST {}，cycle 到了也没 RST {}，停的时候还在等 {}",
            l(&self.conns),
            l(&self.fast),
            l(&self.slow),
            l(&self.silent),
            l(&self.waiting)
        )
    }
}

/// 留着一组连接（不读）：等到都收到 RST、cycle 到了，或者停了。`trickle` 给了的话，等的时候每隔这么久往还没断的每条写
/// 512 字节垃圾（往 Hub 灌数据）。每条按 RST 来得早晚记进 `ct`。返回 false = 停了。
pub(crate) async fn hold(env: &Env, socks: &mut [Held], cycle: Duration, trickle: Duration, ct: &Cycles, stop: &CancellationToken) -> bool {
    const JUNK: [u8; 512] = [b'j'; 512];
    let t = Instant::now();
    let mut rst: Vec<Option<Duration>> = vec![None; socks.len()];
    let step = if trickle.is_zero() { Duration::from_millis(100) } else { trickle.min(Duration::from_millis(100)) };
    let mut last_trickle = Instant::now();
    let mut stopped = false;
    loop {
        for (k, c) in socks.iter_mut().enumerate() {
            if rst[k].is_none() && c.reset(env) {
                rst[k] = Some(t.elapsed());
            }
        }
        if rst.iter().all(Option::is_some) || t.elapsed() >= cycle {
            break;
        }
        if !trickle.is_zero() && last_trickle.elapsed() >= trickle {
            last_trickle = Instant::now();
            for (k, c) in socks.iter_mut().enumerate() {
                if rst[k].is_none() {
                    // 写不进去（对方不读了、缓冲满了）就算了，下一次再试；写出错的看 `write_saw_rst`
                    if let Ok(Err(e)) = timeout(Duration::from_millis(20), put(&mut c.s, &JUNK)).await
                        && write_saw_rst(&e)
                    {
                        c.reset = true;
                        rst[k] = Some(t.elapsed());
                    }
                }
            }
        }
        if !sleep_or(step, stop).await {
            stopped = true;
            break;
        }
    }
    let waited_out = t.elapsed() >= cycle;
    for r in rst {
        ct.record(r, waited_out);
    }
    !stopped
}

/// `hold` 的 trickle 写出的错是不是说明收到过 RST。ECONNRESET：这一次写最先看到 RST，内核报这个错的同时把 socket 上的
/// 错误清掉，之后 `Held::reset` 再也看不到；EPIPE：之前的哪一次已经吃掉了 RST（我们自己从不关
/// 写的一半）。只认 EPIPE 的话，最先看到 RST 的那次写漏掉，晚一个 trickle 才记上。
pub(crate) fn write_saw_rst(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe)
}

/// 一直往 `s` 里写 `chunk`，直到连着 `d` 写不进去（两边的缓冲都满了）或者一共写了 `max` 字节。返回写了多少。
/// 超时的那一次可能只写了一半（帧、请求不完整）：反正之后不再写，Hub 那边也读不到它了。
async fn push(s: &mut Stream, chunk: &[u8], d: Duration, max: usize) -> usize {
    let mut n = 0;
    while n < max {
        match timeout(d, put(s, chunk)).await {
            Ok(Ok(())) => n += chunk.len(),
            _ => break,
        }
    }
    n
}

/// 流水线的一串 GET：`target` 重复 `reqs` 遍，每个都带 `cf`（Cf-Connecting-Ip，None = 不带）；`close`：最后一个带
/// `Connection: close`。
pub(crate) fn pipeline(host: &str, target: &str, reqs: usize, cf: Option<&str>, close: bool) -> Vec<u8> {
    let cf = cf.map(|ip| format!("Cf-Connecting-Ip: {ip}\r\n")).unwrap_or_default();
    let mut out = String::new();
    for k in 0..reqs {
        let last = if close && k + 1 == reqs { "Connection: close\r\n" } else { "" };
        out.push_str(&format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: hubstress\r\n{cf}{last}\r\n"));
    }
    out.into_bytes()
}

/// 拨一条 TCP（wss 时做完 TLS 握手）、写 `req`，之后不读：包成 `Held` 留着（看得到 RST）。
pub(crate) async fn send_held(env: &Arc<Env>, req: &[u8], rcvbuf: u32) -> Result<Held, String> {
    let s = env.tcp(Some(rcvbuf)).await.map_err(|e| e.to_string())?;
    env.up.fetch_add(1, Ordering::Relaxed);
    let mut h = Held { s, reset: false, _live: Live(env.clone()) };
    timeout(Duration::from_secs(15), put(&mut h.s, req))
        .await
        .map_err(|_| "发请求超时".to_string())?
        .map_err(|e| format!("发请求：{e}"))?;
    Ok(h)
}

/// 第 `k` 个假的 Cf-Connecting-Ip（`cf` 个里轮流；0 = 不带）。
pub(crate) fn cf_ip(cf: usize, k: usize) -> Option<String> {
    (cf > 0).then(|| {
        let n = (k % cf) as u32 + 1;
        format!("198.{}.{}.{}", 18 + ((n >> 16) & 1), (n >> 8) & 255, n & 255)
    })
}

/// 没令牌灌 linger（见 `SCENARIOS` 里的 plainflood）。
pub(crate) async fn plain_flood(env: &Arc<Env>, sp: &Spec, stop: &CancellationToken, ready: &Ready) -> Result<(), String> {
    let (n, reqs, cf) = (sp.num("n", 32)?, sp.num("reqs", 40)?.max(1), sp.num("cf", 0)?);
    let rcvbuf = u32::try_from(sp.num("rcvbuf", 2048)?).map_err(|_| "plainflood：rcvbuf 太大".to_string())?;
    let (cycle, trickle) = (sp.dur("cycle", Duration::from_secs(8))?, sp.dur("trickle", Duration::ZERO)?);
    let target = format!("{}/nope", env.base);
    let ct = Cycles::default();
    let (ct_r, target) = (&ct, target.as_str());
    let seq = AtomicUsize::new(0);
    let seq = &seq;
    for_n(n, ready, |i, mut up| async move {
        while !stop.is_cancelled() {
            let ip = cf_ip(cf, seq.fetch_add(1, Ordering::Relaxed));
            let req = pipeline(&env.host, target, reqs, ip.as_deref(), true);
            let mut c = match send_held(env, &req, rcvbuf).await {
                Ok(c) => vec![c],
                Err(e) if retry(env, "plainflood", &e, stop).await => continue,
                Err(_) => return,
            };
            up.up();
            ct_r.conns.fetch_add(1, Ordering::Relaxed);
            if !hold(env, &mut c, cycle, trickle, ct_r, stop).await {
                return;
            }
            if i == 0 {
                env.log(&format!("plainflood：{}", ct_r.line()));
            }
        }
    })
    .await;
    env.log(&format!("plainflood：{}", ct.line()));
    Ok(())
}

/// `sockfull` 的几类（见 `SCENARIOS`），按这个顺序给 n 条分段。
pub(crate) const SOCKFULL: [&str; 5] = ["hub", "pairs", "linger", "plain", "unup"];
/// 每类默认开几条（pairs 是对数），都在 Hub 的名额以内：--max-conns 64、Relay 64 对、持令牌的 linger 52、
/// 一个监听没令牌的 linger 小池 4、直连口未升级 64。
pub(crate) const SOCKFULL_N: [usize; 5] = [64, 64, 52, 4, 64];
/// 每类默认的 cycle（Hub 多久会断开它们，留出余量）。
pub(crate) const SOCKFULL_CYCLE: [u64; 5] = [20, 35, 20, 10, 20];
/// plain 类默认流水线发多少个 GET /nope：要让 404 的响应整个装进 Hub 的内核、真的进 linger。原来是
/// 200：5.15 和 6.1 内核的直连口、6.1 的本机口都装不下（见 `SCENARIOS` 里 sockfull 的 plain）；150 在 5.15 和 6.1 的两个口上
/// 实测都进了，直连口的 `stress/stress-batch.sh` 另给 `reqs=100` 多留余量。
const SOCKFULL_REQS: usize = 150;

/// 第 `i` 份（0 起）属于哪一类：`counts` 按 `SOCKFULL` 的顺序。
pub(crate) fn class_at(counts: &[usize; 5], mut i: usize) -> usize {
    for (k, &n) in counts.iter().enumerate() {
        if i < n {
            return k;
        }
        i -= n;
    }
    counts.len() - 1
}

/// 所有几类连接同时不读、还往 Hub 灌（见 `SCENARIOS` 里的 sockfull）。
pub(crate) async fn sock_full(env: &Arc<Env>, sp: &Spec, stop: &CancellationToken, ready: &Ready) -> Result<(), String> {
    let mut counts = SOCKFULL_N;
    for (k, name) in SOCKFULL.iter().enumerate() {
        counts[k] = sp.num(name, SOCKFULL_N[k])?;
    }
    let rcvbuf = u32::try_from(sp.num("rcvbuf", 4096)?).map_err(|_| "sockfull：rcvbuf 太大".to_string())?;
    let (size, reps, reqs, unreqs) = (
        sp.num("size", 65535)?,
        sp.num("reps", SOCKFULL_REQS)?.max(1),
        sp.num("reqs", SOCKFULL_REQS)?.max(1),
        sp.num("unreqs", 2000)?.max(1),
    );
    let (trickle, cycle) = (sp.dur("trickle", Duration::from_millis(200))?, sp.dur("cycle", Duration::ZERO)?);
    let conv = if counts[0] > 0 { fill_conv(env, sp.num("backlog", 4)?, 64 << 10).await? } else { String::new() };
    let msg = frame(OP_BINARY, &vec![0x4fu8; size]);
    let authed_health = {
        let mut q = form_urlencoded::Serializer::new(String::new());
        q.append_pair("k", &env.token);
        format!("{}/healthz?{}", env.base, q.finish())
    };
    let nope = format!("{}/nope", env.base);
    // unup：一次灌 100 个请求，直到写不动
    let unup_chunk = pipeline(&env.host, &nope, 100, None, false);
    let cts: Vec<Cycles> = SOCKFULL.iter().map(|_| Cycles::default()).collect();
    let (cts_r, conv_r, msg_r, page_r, nope_r, unup_r) = (&cts, conv.as_str(), &msg, authed_health.as_str(), nope.as_str(), &unup_chunk);
    let total: usize = counts.iter().sum();
    for_n(total, ready, |i, mut up| async move {
        let cls = class_at(&counts, i);
        let cyc = if cycle.is_zero() { Duration::from_secs(SOCKFULL_CYCLE[cls]) } else { cycle };
        let mut k = 0usize;
        while !stop.is_cancelled() {
            k += 1;
            let r: Result<Vec<Held>, String> = match cls {
                0 => sf_hub(env, conv_r, &format!("hs-sf{i}-{k}"), rcvbuf).await.map(|c| vec![c]),
                1 => sf_pair(env, msg_r, rcvbuf).await,
                2 => {
                    let ip = env.fake_ip();
                    send_held(env, &pipeline(&env.host, page_r, reps, Some(&ip), true), rcvbuf).await.map(|c| vec![c])
                }
                3 => {
                    let ip = env.fake_ip();
                    send_held(env, &pipeline(&env.host, nope_r, reqs, Some(&ip), true), rcvbuf).await.map(|c| vec![c])
                }
                _ => match send_held(env, b"", rcvbuf).await {
                    Ok(mut c) => {
                        push(&mut c.s, unup_r, Duration::from_secs(2), unreqs.div_ceil(100) * unup_r.len()).await;
                        Ok(vec![c])
                    }
                    Err(e) => Err(e),
                },
            };
            let mut socks = match r {
                Ok(s) => s,
                Err(e) if retry(env, &format!("sockfull {}", SOCKFULL[cls]), &e, stop).await => continue,
                Err(_) => return,
            };
            up.up();
            cts_r[cls].conns.fetch_add(socks.len() as i64, Ordering::Relaxed);
            // 信箱、Relay 自己已经灌满了；linger、没令牌的等的时候慢慢灌（Hub 在读）；unup 灌满了
            let tr = if cls == 2 || cls == 3 { trickle } else { Duration::ZERO };
            if !hold(env, &mut socks, cyc, tr, &cts_r[cls], stop).await {
                return;
            }
        }
    })
    .await;
    for (name, ct) in SOCKFULL.iter().zip(&cts) {
        env.log(&format!("sockfull {name}：{}", ct.line()));
        // plain 的 cycle（10 秒）比写超时 RST 早：没进 linger 的连接都记成「cycle 到了也没 RST」
        if ct.mostly_silent() {
            env.log(&silent_hint(name));
        }
    }
    Ok(())
}

/// `sockfull` 某一类大多数「cycle 到了也没 RST」时的提示：只有 `plain`（默认 cycle 10 秒）没进 5 秒 linger 小池时会撞上
/// 10 秒写超时、表现为「cycle 到了也没 RST」；`linger` 类默认 cycle 是 20 秒，进没进 linger 都在约 10 秒时 RST（记在「过了一会儿
/// 才 RST」里），不会触发这里，真要看 `linger` 类进没进得用 `ss` 数挂在进程上的 FIN-WAIT。
pub(crate) fn silent_hint(name: &str) -> String {
    if name == "plain" {
        format!(
            "sockfull {name}：大多数「cycle 到了也没 RST」，Hub 没按 5 秒小池断开。多半是 404 响应没整个装进 Hub 的内核、没进 \
             linger（改走约 10 秒的写超时，晚于 10 秒的 cycle）：调小 reqs 再试，或者用 ss 数 Hub 端口上挂在进程上的 FIN-WAIT"
        )
    } else {
        format!(
            "sockfull {name}：大多数「cycle 到了也没 RST」，Hub 在 cycle 内没断开（核对 cycle 和 Hub 的写超时；注：linger 类默认 \
             cycle 20 秒，进没进 linger 都约 10 秒 RST，看它进没进要用 ss 数挂在进程上的 FIN-WAIT）"
        )
    }
}

/// 信箱：从头订阅有积压的 `conv`（推送写不出去，拿着写锁），1 秒后往自己的 conv 灌 1 字节的 pub，直到写不动：读循环
/// 处理第一条、回 ack 时等写锁，不再读，后面的都堆在 Hub 的接收缓冲里。最多灌 256 KiB（Hub 一直在读的话不再灌，
/// 免得往库里写一堆）。
async fn sf_hub(env: &Arc<Env>, conv: &str, cid: &str, rcvbuf: u32) -> Result<Held, String> {
    let mut c = orphan_hub(env, conv, cid, rcvbuf).await?;
    sleep(Duration::from_secs(1)).await;
    let mine = format!("stress/sf-{cid}");
    let mut sent = 0;
    for k in 1.. {
        let f = frame(OP_TEXT, &pub_frame(&mine, k, b"x"));
        if sent >= 256 << 10 || push(&mut c.s, &f, Duration::from_secs(2), f.len()).await == 0 {
            break;
        }
        sent += f.len();
    }
    Ok(c)
}

/// 一对 Relay：配好对以后两边各灌 `msg`（一条二进制消息）直到写不动（最多各 4 条）。
async fn sf_pair(env: &Arc<Env>, msg: &[u8], rcvbuf: u32) -> Result<Vec<Held>, String> {
    let mut both = orphan_pair(env, msg, 0, rcvbuf).await?;
    for c in both.iter_mut() {
        push(&mut c.s, msg, Duration::from_secs(2), 4 * msg.len()).await;
    }
    Ok(both)
}

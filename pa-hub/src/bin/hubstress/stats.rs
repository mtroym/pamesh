//! `hubstress` 管理口 `/hub/stats` 压测场景与 keep-alive HTTP/1.1 响应消费/统计。

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader};
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

use crate::net::{Env, Stream, retry};
use crate::wire::{OP_TEXT, contains, put, rand_hex, sleep_or};
use crate::{Ready, Spec, for_n};

/// 用一条信箱连接往 `hs-c0` … `hs-c<count-1>` 各发一条 1 字节的 pub（流水线发、按 ack 计数），造出 count 个 conv
/// （conv 永不删除：/hub/stats 要把它们全列出来）。cseq 接着 welcome 的 last_cseq 连续往下编。
async fn fill_convs(env: &Arc<Env>, count: usize) -> Result<(), String> {
    if count == 0 {
        return Ok(());
    }
    let (mut c, last) = env.hub(&format!("hs-cf-{}", rand_hex(4)), false, None, None).await.map_err(|e| format!("造 conv：{e}"))?;
    let wr = c.wr.clone();
    let sender = tokio::spawn(async move {
        for k in 0..count {
            let f = serde_json::json!({"t": "pub", "mid": format!("m{k}"), "conv": format!("hs-c{k}"), "cseq": last + 1 + k as i64,
                "body": "eA=="});
            if wr.send(OP_TEXT, f.to_string().as_bytes()).await.is_err() {
                return;
            }
        }
    });
    let t0 = Instant::now();
    let mut acks = 0;
    while acks < count {
        let (_, b) = match timeout(Duration::from_secs(60), c.rd.next()).await {
            Ok(Ok(x)) => x,
            Ok(Err(e)) => {
                sender.abort();
                return Err(format!("造 conv：等 ack（{acks}/{count}）：{e}"));
            }
            Err(_) => {
                sender.abort();
                return Err(format!("造 conv：等 ack 超时（{acks}/{count}）"));
            }
        };
        if contains(&b, br#""t":"ack""#) {
            acks += 1;
            if acks % 5000 == 0 {
                env.log(&format!("造 conv：{acks}/{count}（{:.1}s）", t0.elapsed().as_secs_f64()));
            }
        } else if contains(&b, br#""t":"nack""#) {
            sender.abort();
            return Err(format!("造 conv：第 {} 条被 nack：{:.120}", acks + 1, String::from_utf8_lossy(&b)));
        }
    }
    let _ = sender.await;
    env.log(&format!("造 conv：{count} 个，{:.1}s", t0.elapsed().as_secs_f64()));
    Ok(())
}

/// 报表接口一个路径上的计数。
#[derive(Default)]
struct HttpCount {
    ok: AtomicI64,
    busy: AtomicI64,
    other: AtomicI64,
    errs: AtomicI64,
    /// 新连接还没拿到响应行就断了
    noresp: AtomicI64,
    /// 连接活过了 Hub 给的寿命、读响应的中途被到点关掉
    aged: AtomicI64,
    max_body: AtomicUsize,
}

/// Hub 给还没升级的连接的寿命（pa-hub 的 `MAX_UNUPGRADED_LIFE`）：到点优雅关，手上的响应最多再写 10 秒。
pub(crate) const CONN_LIFE: Duration = Duration::from_secs(60);

/// 一次请求（`http_get` 的结果）怎么记。
#[derive(Debug, PartialEq)]
pub(crate) enum Tally {
    Code(u16),
    /// keep-alive 的连接上成功过：对方关了空闲的连接，换一条重发，不算数
    Reconnect,
    /// 新连接还没拿到响应行就断了：Hub 的未升级名额满了直接关、accept 之后马上断……（原来和
    /// keep-alive 被关一样只换一条连接重发，汇总里看不出来）
    NoResp,
    /// 读响应的中途断了，连接已经活过 `CONN_LIFE`：Hub 到点关的（慢读的 /hub/stats 到 70 秒），不是出错
    Aged,
    Err,
}

/// `served`：这条连接上已经完整收到过几个响应；`age`：这条连接连上多久了。
pub(crate) fn tally(r: &io::Result<Option<(u16, usize, bool)>>, served: usize, age: Duration) -> Tally {
    match r {
        Ok(Some((code, ..))) => Tally::Code(*code),
        Ok(None) if served > 0 => Tally::Reconnect,
        Ok(None) => Tally::NoResp,
        Err(_) if age >= CONN_LIFE => Tally::Aged,
        Err(_) => Tally::Err,
    }
}

/// n 个请求者在 keep-alive 连接上循环 GET 管理口（`--admin-url`）的 `/hub/stats`（`Authorization: Bearer`，禁 URL `?k=`），
/// 每次之间歇 pause。convs > 0：先造这么多个 conv（`/hub/stats` 一次要列全部）。slow=1：第一个请求者接收缓冲 4096、
/// 每 200ms 才读 512 字节，名额跟着响应体走，响应体写不完就被它占住（别的请求者应拿到 503）。
pub(crate) async fn stats(env: &Arc<Env>, sp: &Spec, stop: &CancellationToken, ready: &Ready) -> Result<(), String> {
    if sp.str("path", "hub") != "hub" {
        return Err("stats：仅支持 path=hub（/stats 老探针接口已移除）".into());
    }
    if env.admin_token.is_empty() {
        return Err("stats：需要设置环境变量 HUBSTRESS_ADMIN_TOKEN（经 --admin-url 走 Authorization: Bearer）".into());
    }
    let (n, pause, slow) = (sp.num("n", 8)?, sp.dur("pause", Duration::from_millis(20))?, sp.num("slow", 0)? == 1);
    fill_convs(env, sp.num("convs", 0)?).await?;
    let counts = HttpCount::default();
    let target = format!("{}/hub/stats", env.admin_base);
    let auth_hdr = format!("Bearer {}", env.admin_token);
    let (counts_r, target_r, auth_r) = (&counts, target.as_str(), auth_hdr.as_str());
    for_n(n, ready, |i, mut up| async move {
        let slow = slow && i == 0;
        let mut conn: Option<(BufReader<Stream>, Instant, usize)> = None;
        while !stop.is_cancelled() {
            let (s, born, served) = match conn.as_mut() {
                Some(c) => c,
                None => match env.admin_tcp(slow.then_some(4096)).await {
                    Ok(s) => conn.insert((BufReader::with_capacity(if slow { 512 } else { 16 << 10 }, s), Instant::now(), 0)),
                    Err(e) if retry(env, "stats 拨号", &e, stop).await => continue,
                    Err(_) => return,
                },
            };
            let r = tokio::select! {
                r = http_get(s, &env.admin_host, target_r, Some(auth_r), slow) => r,
                _ = stop.cancelled() => return,
            };
            let c = counts_r;
            let t = tally(&r, *served, born.elapsed());
            let n = match t {
                Tally::Code(200) => &c.ok,
                Tally::Code(503) => &c.busy,
                Tally::Code(_) => &c.other,
                Tally::Reconnect => {
                    conn = None;
                    continue;
                }
                Tally::NoResp => &c.noresp,
                Tally::Aged => &c.aged,
                Tally::Err => &c.errs,
            };
            n.fetch_add(1, Ordering::Relaxed);
            match r {
                Ok(Some((_, len, close))) => {
                    c.max_body.fetch_max(len, Ordering::Relaxed);
                    *served += 1;
                    if close {
                        conn = None;
                    }
                }
                Ok(None) => conn = None,
                Err(e) => {
                    if t == Tally::Err {
                        env.note("stats /hub/stats", &e);
                    }
                    conn = None;
                }
            }
            up.up();
            if !sleep_or(pause, stop).await {
                return;
            }
        }
    })
    .await;
    let l = |a: &AtomicI64| a.load(Ordering::Relaxed);
    env.log(&format!(
        "stats：/hub/stats 200×{} 503×{} 其他×{} 出错×{} 没响应行×{} 到点被关×{}，最大 body {} 字节",
        l(&counts.ok),
        l(&counts.busy),
        l(&counts.other),
        l(&counts.errs),
        l(&counts.noresp),
        l(&counts.aged),
        counts.max_body.load(Ordering::Relaxed)
    ));
    Ok(())
}

/// 在一条 keep-alive 连接上发一个 GET、把响应读完（body 只数字节，不留）。返回状态码、body 字节数、之后要不要关连接；
/// 还没收到响应行连接就断了（keep-alive 的连接被对方关了）返回 None。slow：每 200ms 才读 512 字节。
async fn http_get(
    s: &mut BufReader<Stream>,
    host: &str,
    target: &str,
    auth: Option<&str>,
    slow: bool,
) -> io::Result<Option<(u16, usize, bool)>> {
    let t = Duration::from_secs(30);
    let to = |_| io::Error::other("timeout");
    let auth_line = auth.map(|a| format!("Authorization: {a}\r\n")).unwrap_or_default();
    let req = format!("GET {target} HTTP/1.1\r\nHost: {host}\r\n{auth_line}User-Agent: hubstress\r\n\r\n");
    if timeout(t, put(s.get_mut(), req.as_bytes())).await.map_err(to)?.is_err() {
        return Ok(None);
    }
    let mut line = String::new();
    match timeout(t, s.read_line(&mut line)).await.map_err(to)? {
        Ok(0) | Err(_) => return Ok(None),
        Ok(_) => {}
    }
    let code = line.split_whitespace().nth(1).and_then(|c| c.parse().ok()).ok_or_else(|| io::Error::other(format!("响应行：{line:?}")))?;
    let (mut len, mut chunked, mut close) = (None, false, false);
    loop {
        line.clear();
        if timeout(t, s.read_line(&mut line)).await.map_err(to)?? == 0 {
            return Err(io::Error::other("响应头没收完"));
        }
        let l = line.trim_end();
        if l.is_empty() {
            break;
        }
        if let Some((k, v)) = l.split_once(':') {
            let v = v.trim().to_ascii_lowercase();
            match k.trim().to_ascii_lowercase().as_str() {
                "content-length" => len = v.parse::<usize>().ok(),
                "transfer-encoding" => chunked = v.contains("chunked"),
                "connection" => close = v.contains("close"),
                _ => {}
            }
        }
    }
    let mut body = 0usize;
    if chunked {
        loop {
            line.clear();
            if timeout(t, s.read_line(&mut line)).await.map_err(to)?? == 0 {
                return Err(io::Error::other("chunked 的 body 没收完"));
            }
            let size = usize::from_str_radix(line.trim().split(';').next().unwrap_or("").trim(), 16)
                .map_err(|_| io::Error::other(format!("chunk 长度：{line:?}")))?;
            if size == 0 {
                // trailer 读到空行为止
                loop {
                    line.clear();
                    if timeout(t, s.read_line(&mut line)).await.map_err(to)?? == 0 || line.trim_end().is_empty() {
                        break;
                    }
                }
                break;
            }
            body += size;
            if body > 1 << 30 {
                return Err(io::Error::other("body 超过 1 GiB"));
            }
            skip(s, size, slow).await?;
            line.clear();
            timeout(t, s.read_line(&mut line)).await.map_err(to)??;
        }
    } else if let Some(n) = len {
        skip(s, n, slow).await?;
        body = n;
    } else {
        // 没有长度：读到对方关
        let mut buf = vec![0u8; if slow { 512 } else { 16 << 10 }];
        loop {
            let got = timeout(t, s.read(&mut buf)).await.map_err(to)??;
            if got == 0 {
                break;
            }
            body += got;
            if slow {
                sleep(Duration::from_millis(200)).await;
            }
        }
        close = true;
    }
    Ok(Some((code, body, close)))
}

/// 读掉 n 字节（丢掉）。slow：每 200ms 才读 512 字节。
async fn skip<R: AsyncRead + Unpin>(rd: &mut R, mut n: usize, slow: bool) -> io::Result<()> {
    let mut buf = vec![0u8; if slow { 512 } else { 16 << 10 }];
    while n > 0 {
        let want = n.min(buf.len());
        let got = timeout(Duration::from_secs(30), rd.read(&mut buf[..want])).await.map_err(|_| io::Error::other("timeout"))??;
        if got == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        n -= got;
        if slow {
            sleep(Duration::from_millis(200)).await;
        }
    }
    Ok(())
}

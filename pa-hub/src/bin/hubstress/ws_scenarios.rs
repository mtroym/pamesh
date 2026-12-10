//! `hubstress` WebSocket 压测场景：`pingflood`、`relaypair`、`relaywait`、`hubbacklog`、`sigflood`、`bighello`、`hubworst`。

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

use crate::net::{Env, retry};
use crate::wire::{
    MBOX_READ_LIMIT, OP_BINARY, OP_PING, OP_TEXT, Rv, Ws, b64, contains, frags, frame, header, pub_frame, rand_hex, sleep_or,
};
use crate::{Ready, Spec, for_n};

/// 一直灌 ping、一个字节都不读。/hub 先发 hello（不然 15 秒没 hello 就被断）；/relay 默认用发起方，`role=r` 用响应方（等待时长都按 Hub 的配置）。
pub(crate) async fn ping_flood(env: &Arc<Env>, sp: &Spec, stop: &CancellationToken, ready: &Ready) -> Result<(), String> {
    let (path, n, role) = (sp.str("path", "hub").to_string(), sp.num("n", 16)?, sp.str("role", "i").to_string());
    if !["hub", "relay"].contains(&path.as_str()) {
        return Err("pingflood：path 只能是 hub / relay".into());
    }
    if role != "i" && role != "r" {
        return Err("pingflood：role 只能是 i / r".into());
    }
    let one = frame(OP_PING, &[b'p'; 125]);
    let chunk = Arc::new(one.repeat((1 << 20) / one.len()));
    for_n(n, ready, |i, mut up| {
        let (chunk, path, role) = (chunk.clone(), path.clone(), role.clone());
        async move {
            while !stop.is_cancelled() {
                let c = match path.as_str() {
                    "relay" => env.relay(&Rv::new(), &role, Some(4096)).await,
                    p => env.dial(&format!("/{p}"), &[], Some(4096), &[]).await,
                };
                let c = match c {
                    Ok(c) => c,
                    Err(e) if retry(env, "pingflood 拨号", &e, stop).await => continue,
                    Err(_) => return,
                };
                let hello = match path.as_str() {
                    "hub" => Some(serde_json::json!({"t": "hello", "cid": format!("hs-pf{i}-{}", rand_hex(3)), "hb_ms": 100000})),
                    _ => None,
                };
                if let Some(h) = hello
                    && let Err(e) = c.wr.send(OP_TEXT, h.to_string().as_bytes()).await
                {
                    if !retry(env, "pingflood hello", &e, stop).await {
                        return;
                    }
                    continue;
                }
                up.up();
                let t = Instant::now();
                loop {
                    tokio::select! {
                        r = c.wr.raw(&chunk) => if r.is_err() { break },
                        _ = stop.cancelled() => return,
                    }
                }
                // 一连上就被断的话别马上重连（不然几秒就把本机的临时端口用光）
                if t.elapsed() < Duration::from_secs(1) && !retry(env, "pingflood", &"连上不到 1 秒就断了", stop).await {
                    return;
                }
            }
        }
    })
    .await;
    Ok(())
}

/// n 对 Relay：配对后两个方向各转一条 size 字节的消息（两边的读写缓冲都撑到一条最大消息），然后挂着（空闲 120 秒会被关，
/// 挂得更久就重来）。给了 first 就先各转一条 first 字节的。frag > 1：每条消息拆成 frag 个分片发（Hub 那边拼出来的
/// 整条是另外一块内存，转发时它还攥着）。
pub(crate) async fn relay_pair(env: &Arc<Env>, sp: &Spec, stop: &CancellationToken, ready: &Ready) -> Result<(), String> {
    let (n, size, frag) = (sp.num("n", 64)?, sp.num("size", 65535)?, sp.num("frag", 1)?);
    let mut msgs = Vec::new();
    if let Some(first) = sp.p.get("first") {
        let first: usize = first.parse().map_err(|_| format!("relaypair：参数 first={first:?} 不是整数"))?;
        msgs.push(vec![0x5Au8; first]);
    }
    msgs.push(vec![0xA5u8; size]);
    let msgs = Arc::new(msgs);
    for_n(n, ready, |_, mut up| {
        let msgs = msgs.clone();
        async move {
            while !stop.is_cancelled() {
                match one_pair(env, &msgs, frag).await {
                    Ok((mut i, mut r)) => {
                        up.up();
                        tokio::join!(i.rd.drain(Duration::ZERO, stop), r.rd.drain(Duration::ZERO, stop));
                    }
                    Err(e) if retry(env, "relaypair", &e, stop).await => {}
                    Err(_) => return,
                }
            }
        }
    })
    .await;
    Ok(())
}

async fn one_pair(env: &Arc<Env>, msgs: &[Vec<u8>], frag: usize) -> Result<(Ws, Ws), String> {
    let v = Rv::new();
    let mut i = env.relay(&v, "i", None).await.map_err(|e| e.to_string())?;
    let mut r = env.relay(&v, "r", None).await.map_err(|e| e.to_string())?;
    for c in [&mut i, &mut r] {
        c.rd.want_text("\"paired\"", Duration::from_secs(10)).await?;
    }
    for msg in msgs {
        for to_r in [true, false] {
            let (a, b) = if to_r { (&i.wr, &mut r.rd) } else { (&r.wr, &mut i.rd) };
            a.raw(&frags(OP_BINARY, msg, frag)).await.map_err(|e| e.to_string())?;
            let (op, got) =
                timeout(Duration::from_secs(15), b.next()).await.map_err(|_| "转发超时".to_string())?.map_err(|e| e.to_string())?;
            if op != OP_BINARY || got.len() != msg.len() {
                return Err(format!("转发：op={op} len={}", got.len()));
            }
        }
    }
    Ok((i, r))
}

/// 等待中的连接发一个声明 decl 字节、只发了 sent 字节的二进制帧：tungstenite 读到帧头就按 decl 预留读缓冲，帧一直不完整、
/// 不会被当成 early。等到被关（响应方 10 秒 nopeer；回不了 pong 的发起方 10 秒左右被当成半开）就重连。
pub(crate) async fn relay_wait(env: &Arc<Env>, sp: &Spec, stop: &CancellationToken, ready: &Ready) -> Result<(), String> {
    let (n, role, decl, sent) = (sp.num("n", 32)?, sp.str("role", "r").to_string(), sp.num("decl", 65535)?, sp.num("sent", 32768)?);
    if role != "i" && role != "r" {
        return Err("relaywait：role 只能是 i / r".into());
    }
    let mut f = header(OP_BINARY, decl);
    f.extend(std::iter::repeat_n(0x5Au8, sent.min(decl)));
    let f = Arc::new(f);
    for_n(n, ready, |_, mut up| {
        let (f, role) = (f.clone(), role.clone());
        async move {
            while !stop.is_cancelled() {
                let mut c = match env.relay(&Rv::new(), &role, None).await {
                    Ok(c) => c,
                    Err(e) if retry(env, "relaywait 拨号", &e, stop).await => continue,
                    Err(_) => return,
                };
                if let Err(e) = c.wr.raw(&f).await {
                    if !retry(env, "relaywait 发半帧", &e, stop).await {
                        return;
                    }
                    continue;
                }
                up.up();
                // 读（丢掉）到断开：Hub 发的 ping 回不了（帧发了一半），关闭帧也回不了
                let mut sink = tokio::io::sink();
                tokio::select! {
                    _ = tokio::io::copy(&mut c.rd.rd, &mut sink) => {}
                    _ = stop.cancelled() => return,
                }
            }
        }
    })
    .await;
    Ok(())
}

/// 一个发布方往新 conv 里发 msgs 条 size 字节的消息，等全部 ack 之后关掉（不占 --max-conns 的名额）。
pub(crate) async fn fill_conv(env: &Arc<Env>, msgs: usize, size: usize) -> Result<String, String> {
    let conv = format!("stress/backlog-{}", rand_hex(4));
    let (mut c, last) = env.hub(&format!("hs-pub-{}", rand_hex(4)), false, None, None).await.map_err(|e| format!("发布方：{e}"))?;
    let body = vec![0x33u8; size];
    let wr = c.wr.clone();
    let conv2 = conv.clone();
    let sender = tokio::spawn(async move {
        for k in 1..=msgs as i64 {
            if wr.send(OP_TEXT, &pub_frame(&conv2, last + k, &body)).await.is_err() {
                return;
            }
        }
    });
    let mut acks = 0;
    while acks < msgs {
        let (_, b) = timeout(Duration::from_secs(60), c.rd.next())
            .await
            .map_err(|_| format!("发布方等 ack 超时（{acks}/{msgs}）"))?
            .map_err(|e| format!("发布方等 ack（{acks}/{msgs}）：{e}"))?;
        if contains(&b, br#""t":"ack""#) {
            acks += 1;
        }
    }
    let _ = sender.await;
    Ok(conv)
}

/// 发一条消息体 64 KiB 的 pub（帧约 87.4 KB，接近读上限），读到它的 ack 为止：这条连接的读缓冲撑到最大。
async fn big_pub(c: &mut Ws, cid: &str, last: i64) -> Result<(), String> {
    c.wr.send(OP_TEXT, &pub_frame(&format!("stress/{cid}"), last + 1, &[0x42; 64 << 10])).await.map_err(|e| e.to_string())?;
    loop {
        let (_, b) =
            timeout(Duration::from_secs(15), c.rd.next()).await.map_err(|_| "等 ack 超时".to_string())?.map_err(|e| e.to_string())?;
        if contains(&b, br#""t":"ack""#) || contains(&b, br#""t":"nack""#) {
            return Ok(());
        }
    }
}

/// 一个发布方往 conv 里发 msgs 条 size 字节的消息，然后 n 条接收缓冲很小的连接从头订阅、每隔 every 才读一帧：
/// Hub 的推送任务拿着一批消息、写缓冲里压着一条大帧在等（网络差的正常客户端就是这样）。
pub(crate) async fn hub_backlog(env: &Arc<Env>, sp: &Spec, stop: &CancellationToken, ready: &Ready) -> Result<(), String> {
    let (n, msgs, size) = (sp.num("n", 16)?, sp.num("msgs", 64)?, sp.num("size", 65536)?);
    let (every, rcvbuf, big) = (sp.dur("every", Duration::from_secs(3))?, sp.num("rcvbuf", 4096)? as u32, sp.num("bigpub", 1)? == 1);
    let conv = fill_conv(env, msgs, size).await?;
    for_n(n, ready, |i, mut up| {
        let conv = conv.clone();
        async move {
            while !stop.is_cancelled() {
                let cid = format!("hs-r{i}-{}", rand_hex(3));
                let (mut c, last) = match env.hub(&cid, false, Some(&conv), Some(rcvbuf)).await {
                    Ok(x) => x,
                    Err(e) if retry(env, "hubbacklog 拨号", &e, stop).await => continue,
                    Err(_) => return,
                };
                if big && let Err(e) = big_pub(&mut c, &cid, last).await {
                    env.note("hubbacklog bigpub", &e);
                }
                up.up();
                c.rd.drain(every, stop).await;
            }
        }
    })
    .await;
    Ok(())
}

/// receivers 条带 sig 的连接、接收缓冲很小、每隔 every 才读一帧（队列一直是满的）；senders 条连接按 rate/秒 轮流给它们
/// 发 body 字节的信令（令牌桶每秒 20、容量 40），正常读 sig_ack。backlog=K：收方再从头订阅一个有 K 条 64 KiB 消息的 conv
/// （推送也堵着）；bigpub=1：收方各发一条最大的 pub；mutual=1：收方互相发（不读 sig_ack，不计数）。
/// 一条信箱连接上能占的都占上。
pub(crate) async fn sig_flood(env: &Arc<Env>, sp: &Spec, stop: &CancellationToken, ready: &Ready) -> Result<(), String> {
    let (ns, nr, size, rate) = (sp.num("senders", 8)?, sp.num("receivers", 24)?, sp.num("body", 4096)?, sp.num("rate", 20)?.max(1));
    let (every, rcvbuf, big) = (sp.dur("every", Duration::from_secs(5))?, sp.num("rcvbuf", 4096)? as u32, sp.num("bigpub", 0)? == 1);
    let mutual = sp.num("mutual", 0)? == 1;
    let conv = match sp.num("backlog", 0)? {
        0 => None,
        k => Some(fill_conv(env, k, 64 << 10).await?),
    };
    let tag = rand_hex(3);
    let rcids: Vec<String> = (0..nr).map(|i| format!("hs-sr{i}-{tag}")).collect();
    let body = b64(&vec![0x77u8; size]);
    let (sent, queued, rated) = (AtomicI64::new(0), AtomicI64::new(0), AtomicI64::new(0));
    let rready = Ready::new("收方", mpsc::unbounded_channel().0);
    let sready = Ready::new("发方", mpsc::unbounded_channel().0);
    let (rcids, tag) = (&rcids, &tag);
    let rready = &rready;
    let receivers = for_n(nr, rready, |i, mut up| {
        let (conv, body, sent) = (conv.clone(), &body, &sent);
        async move {
            while !stop.is_cancelled() {
                let (mut c, last) = match env.hub(&rcids[i], true, conv.as_deref(), Some(rcvbuf)).await {
                    Ok(x) => x,
                    Err(e) if retry(env, "sigflood 收方拨号", &e, stop).await => continue,
                    Err(_) => return,
                };
                if big && let Err(e) = big_pub(&mut c, &rcids[i], last).await {
                    env.note("sigflood bigpub", &e);
                }
                up.up();
                if !mutual {
                    c.rd.drain(every, stop).await;
                    continue;
                }
                let wr = c.wr.clone();
                let send = async {
                    if nr < 2 {
                        return std::future::pending().await;
                    }
                    while rready.tx.lock().expect("rready mutex poisoned").is_some() {
                        sleep(Duration::from_millis(100)).await;
                    }
                    let mut tick = tokio::time::interval(Duration::from_secs(1) / rate as u32);
                    for k in (1..).map(|k| (i + k) % nr).filter(|&k| k != i) {
                        tick.tick().await;
                        let f = format!(r#"{{"t":"sig","rq":"q{k}","to":"{}","body":"{body}"}}"#, rcids[k]);
                        if wr.send(OP_TEXT, f.as_bytes()).await.is_err() {
                            return;
                        }
                        sent.fetch_add(1, Ordering::Relaxed);
                    }
                };
                tokio::select! {
                    _ = c.rd.drain(every, stop) => {}
                    _ = send => {}
                }
            }
        }
    });
    let senders = async {
        // 收方都连上了再发（之前发的 n:0，不进队列）
        while rready.tx.lock().expect("rready mutex poisoned").is_some() && !stop.is_cancelled() {
            sleep(Duration::from_millis(100)).await;
        }
        for_n(ns, &sready, |i, mut up| {
            let (body, sent, queued, rated) = (&body, &sent, &queued, &rated);
            async move {
                while !stop.is_cancelled() {
                    let (c, _) = match env.hub(&format!("hs-ss{i}-{tag}"), false, None, None).await {
                        Ok(x) => x,
                        Err(e) if retry(env, "sigflood 发方拨号", &e, stop).await => continue,
                        Err(_) => return,
                    };
                    up.up();
                    let Ws { mut rd, wr } = c;
                    let acks = async {
                        while let Ok((_, b)) = rd.next().await {
                            if contains(&b, br#""n":1"#) {
                                queued.fetch_add(1, Ordering::Relaxed);
                            } else if contains(&b, br#""why":"rate""#) {
                                rated.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    };
                    let send = async {
                        let mut tick = tokio::time::interval(Duration::from_secs(1) / rate as u32);
                        let mut k = i;
                        loop {
                            tick.tick().await;
                            let f = format!(r#"{{"t":"sig","rq":"q{k}","to":"{}","body":"{body}"}}"#, rcids[k % nr]);
                            k += ns;
                            if wr.send(OP_TEXT, f.as_bytes()).await.is_err() {
                                return;
                            }
                            sent.fetch_add(1, Ordering::Relaxed);
                        }
                    };
                    tokio::select! {
                        _ = acks => {}
                        _ = send => {}
                        _ = stop.cancelled() => return,
                    }
                }
            }
        })
        .await;
    };
    let both = async {
        tokio::join!(receivers, senders);
    };
    tokio::pin!(both);
    loop {
        tokio::select! {
            _ = &mut both => break,
            _ = sleep(Duration::from_millis(200)) => {
                if rready.tx.lock().expect("rready mutex poisoned").is_none() && sready.tx.lock().expect("sready mutex poisoned").is_none() {
                    ready.fire();
                }
            }
        }
    }
    let l = |a: &AtomicI64| a.load(Ordering::Relaxed);
    if mutual {
        // 收方互发时不读 sig_ack，放进队列的、限速的都没数
        env.log(&format!("sigflood：发了 {} 条（mutual：不读 sig_ack，放进队列的条数没数）", l(&sent)));
    } else {
        env.log(&format!(
            "sigflood：发了 {} 条，放进了队列的（n:1）{} 条，限速（why:rate）{} 条，其余是收方队列满（n:0）",
            l(&sent),
            l(&queued),
            l(&rated)
        ));
    }
    Ok(())
}

/// 第 k 个最短的合法 conv 名（字母和数字）：先 62 个一位的，再 62² 个两位的，然后三位的……
/// hello 里一个键 `"ab":0,` 只占 7 个字节，约 89 KB 的 hello 能带一万多个键。
fn short_conv(mut k: usize) -> String {
    const A: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let (mut len, mut span) = (1, 62usize);
    while k >= span {
        k -= span;
        len += 1;
        span = span.saturating_mul(62);
    }
    let mut out = vec![0u8; len];
    for c in out.iter_mut().rev() {
        *c = A[k % 62];
        k /= 62;
    }
    String::from_utf8(out).expect("都是 ASCII")
}

/// 最坏的信箱 hello：kind 是一个长串（Hub 只用前 16 字节），subs 是一大堆合法的短 conv（Hub 只收名字最小的 64 个），
/// 可选 caps:["sig"]、拆成 frag 个分片。读完 welcome 之后挂着：every 为 0 时不读（每 60 秒发一个 ping 帧，不然 Hub 300 秒
/// 读超时），否则每隔 every 读一帧。被关了就重连。
pub(crate) async fn big_hello(env: &Arc<Env>, sp: &Spec, stop: &CancellationToken, ready: &Ready) -> Result<(), String> {
    let (n, nsubs, caps, frag) = (sp.num("n", 64)?, sp.num("subs", 0)?, sp.num("caps", 1)? == 1, sp.num("frag", 1)?);
    let every = sp.dur("every", Duration::ZERO)?;
    let mut subs = String::new();
    if nsubs > 0 {
        subs.push_str(r#","subs":{"#);
        for k in 0..nsubs {
            if k > 0 {
                subs.push(',');
            }
            subs.push('"');
            subs.push_str(&short_conv(k));
            subs.push_str(r#"":0"#);
        }
        subs.push('}');
    }
    let caps = if caps { r#","caps":["sig"]"# } else { "" };
    let cid = |i: usize| format!("hs-bh{i:04}-{}", rand_hex(3));
    // kind 以外的部分有多长（按最长的 cid 算）
    let rest = format!(r#"{{"t":"hello","cid":"{}","hb_ms":100000{caps}{subs},"kind":""}}"#, cid(n.saturating_sub(1))).len();
    let kind = match sp.p.get("kind") {
        Some(_) => sp.num("kind", 0)?,
        None if rest >= MBOX_READ_LIMIT => 0,
        None => 88000.min(MBOX_READ_LIMIT - rest),
    };
    if rest + kind > MBOX_READ_LIMIT {
        return Err(format!(
            "bighello：hello 有 {} 字节（kind {kind}、subs {nsubs} 个键），超过信箱读上限 {MBOX_READ_LIMIT}：调小 kind 或 subs",
            rest + kind
        ));
    }
    env.log(&format!("bighello：每条 hello {} 字节（kind {kind} 字节、subs {nsubs} 个键、{} 个分片）", rest + kind, frag.max(1)));
    let tail = Arc::new(format!(r#","hb_ms":100000{caps}{subs},"kind":"{}"}}"#, "k".repeat(kind)));
    let cid = &cid;
    for_n(n, ready, |i, mut up| {
        let tail = tail.clone();
        async move {
            while !stop.is_cancelled() {
                let mut c = match env.dial("/hub", &[], None, &[]).await {
                    Ok(c) => c,
                    Err(e) if retry(env, "bighello 拨号", &e, stop).await => continue,
                    Err(_) => return,
                };
                let h = format!(r#"{{"t":"hello","cid":"{}"{tail}"#, cid(i));
                let r = match c.wr.raw(&frags(OP_TEXT, h.as_bytes(), frag)).await {
                    Ok(()) => c.rd.want_text("\"welcome\"", Duration::from_secs(15)).await,
                    Err(e) => Err(e.to_string()),
                };
                drop(h);
                if let Err(e) = r {
                    if !retry(env, "bighello", &e, stop).await {
                        return;
                    }
                    continue;
                }
                up.up();
                let t = Instant::now();
                if every.is_zero() {
                    let ping = frame(OP_TEXT, br#"{"t":"ping","seq":1,"cts":0}"#);
                    loop {
                        if !sleep_or(Duration::from_secs(60), stop).await {
                            return;
                        }
                        if c.wr.raw(&ping).await.is_err() {
                            break;
                        }
                    }
                } else {
                    c.rd.drain(every, stop).await;
                }
                if t.elapsed() < Duration::from_secs(1) && !retry(env, "bighello", &"连上不到 1 秒就断了", stop).await {
                    return;
                }
            }
        }
    })
    .await;
    Ok(())
}

/// 最坏的信箱连接：n 条带 sig、接收缓冲很小的慢读连接（每隔 read 才读一帧；0 = 一直不读），先从头订阅一个有 backlog 条
/// 64 KiB 消息的 conv，推送任务和写缓冲都堵着；然后每隔 every 给下一条连接发一条 rq 超长（rq 字节）的 sig，拆成 frag 个
/// 分片（Hub 那边拼出来的整条是另外一块内存）。bigpub=1：连上就发一条同样分片的最大 pub，不等 ack（ack 排在推送后面）。
/// Hub 应对超长 rq 回 `sig_ack` 的 why:"bad"、不断连接；读到的 why:"bad" 数一下，被断开的次数和原因打出来。
pub(crate) async fn hub_worst(env: &Arc<Env>, sp: &Spec, stop: &CancellationToken, ready: &Ready) -> Result<(), String> {
    let (n, rcvbuf, backlog) = (sp.num("n", 64)?, sp.num("rcvbuf", 4096)? as u32, sp.num("backlog", 64)?);
    let (every, read) = (sp.dur("every", Duration::from_secs(2))?, sp.dur("read", Duration::from_secs(5))?);
    let (rq, frag, big) = (sp.num("rq", 88000)?, sp.num("frag", 8)?, sp.num("bigpub", 1)? == 1);
    if every.is_zero() {
        return Err("hubworst：every 不能是 0".into());
    }
    let tag = rand_hex(3);
    let cids: Vec<String> = (0..n).map(|i| format!("hs-hw{i}-{tag}")).collect();
    let rqs = "r".repeat(rq);
    let sig = |to: &str| format!(r#"{{"t":"sig","rq":"{rqs}","to":"{to}","body":"eA=="}}"#);
    let longest = cids.iter().map(|c| sig(c).len()).max().unwrap_or(0);
    if longest > MBOX_READ_LIMIT {
        return Err(format!("hubworst：sig 帧有 {longest} 字节，超过信箱读上限 {MBOX_READ_LIMIT}：调小 rq"));
    }
    env.log(&format!("hubworst：每条 sig {longest} 字节、{} 个分片", frag.max(1)));
    let conv = match backlog {
        0 => None,
        k => Some(fill_conv(env, k, 64 << 10).await?),
    };
    let (sent, bad, cut) = (AtomicI64::new(0), AtomicI64::new(0), AtomicI64::new(0));
    let (cids, sig, sent_r, bad_r, cut_r) = (&cids, &sig, &sent, &bad, &cut);
    for_n(n, ready, |i, mut up| {
        let conv = conv.clone();
        async move {
            let sigf = frags(OP_TEXT, sig(&cids[(i + 1) % n]).as_bytes(), frag);
            while !stop.is_cancelled() {
                let (c, last) = match env.hub(&cids[i], true, conv.as_deref(), Some(rcvbuf)).await {
                    Ok(x) => x,
                    Err(e) if retry(env, "hubworst 拨号", &e, stop).await => continue,
                    Err(_) => return,
                };
                up.up();
                let Ws { mut rd, wr } = c;
                let reader = async {
                    if read.is_zero() {
                        return std::future::pending::<String>().await;
                    }
                    loop {
                        match rd.next().await {
                            Err(e) => return format!("读：{e}"),
                            Ok((_, b)) => {
                                if contains(&b, br#""t":"sig_ack""#) && contains(&b, br#""why":"bad""#) {
                                    bad_r.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                        sleep(read).await;
                    }
                };
                let send = async {
                    if big {
                        let p = pub_frame(&format!("stress/{}", cids[i]), last + 1, &[0x42; 64 << 10]);
                        if let Err(e) = wr.raw(&frags(OP_TEXT, &p, frag)).await {
                            return format!("发 bigpub：{e}");
                        }
                    }
                    let mut tick = tokio::time::interval(every);
                    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    loop {
                        tick.tick().await;
                        if let Err(e) = wr.raw(&sigf).await {
                            return format!("发 sig：{e}");
                        }
                        sent_r.fetch_add(1, Ordering::Relaxed);
                    }
                };
                let why = tokio::select! {
                    w = reader => w,
                    w = send => w,
                    _ = stop.cancelled() => return,
                };
                cut_r.fetch_add(1, Ordering::Relaxed);
                env.note("hubworst 被断开", &why);
                if !sleep_or(Duration::from_secs(1), stop).await {
                    return;
                }
            }
        }
    })
    .await;
    let l = |a: &AtomicI64| a.load(Ordering::Relaxed);
    env.log(&format!(
        "hubworst：发了 {} 条超长 rq 的 sig，读到 why:\"bad\" 的 sig_ack {} 条（慢读时排在推送后面，读不到不算错），被断开 {} 次",
        l(&sent),
        l(&bad),
        l(&cut)
    ));
    Ok(())
}

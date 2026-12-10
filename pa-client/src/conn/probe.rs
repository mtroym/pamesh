//! 探测一条路径：单独建一条短连接，发探测 hello（`kind: probe`），等 welcome 拿到落点，连发几个心跳，然后正常关闭（1000）。
//!
//! - 整轮探测超时时，已经拿到的样本照样打分（路很慢但通），没测完的心跳按超时计；
//! - 中途断开或者写失败直接判失败：对长连接来说这是最坏的信号；
//! - 关闭握手放到后台（`tasks`），不拖住探测结果。

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::score::{Probe, score};
use super::session::{CLOSE_WAIT, WRITE_TIMEOUT};
use super::{ms, now_ms};
use crate::dial::{DialOpts, Ws};
use crate::path::{Path, Token};

#[derive(Clone)]
pub(crate) struct ProbeCfg {
    /// 一条路径一次探测的总时长上限
    pub timeout: Duration,
    pub pings: usize,
    /// 单个心跳的超时
    pub ping_timeout: Duration,
    /// 心跳之间的间隔
    pub gap: Duration,
    /// 成员认证（有能用的挑战才带，探测不为它多跑一趟，`crate::auth`）
    pub auth: Option<crate::auth::MemberAuth>,
}

enum Wait {
    Got(i64),
    Welcome(String),
    Closed,
    Deadline,
    Stopped,
}

/// 读下一个 welcome 或 pong，最多到 `until`。成员认证过的探测被 Hub 用 4401 关了（cid 对不上、吊销、冻结）就记到 `auth`，
/// 下次先只用令牌。
async fn next(ws: &mut Ws, until: tokio::time::Instant, stop: &CancellationToken, auth: Option<&crate::auth::MemberAuth>) -> Wait {
    loop {
        let m = tokio::select! {
            m = ws.next() => m,
            _ = tokio::time::sleep_until(until) => return Wait::Deadline,
            _ = stop.cancelled() => return Wait::Stopped,
        };
        match m {
            Some(Ok(Message::Text(t))) => {
                let Ok(h) = pa_proto::bounded::parse_json_object::<pa_proto::bounded::Head>(t.as_bytes()) else { continue };
                match pa_proto::bounded::exact(&h.t) {
                    Some("welcome") => {
                        if let Ok(w) = serde_json::from_str::<pa_proto::down::Welcome>(t.as_str()) {
                            if let (Some(a), Some(c)) = (auth, w.chal.as_deref()) {
                                a.note_hex(c);
                            }
                            return Wait::Welcome(w.colo);
                        }
                    }
                    Some("pong") => {
                        if let Ok(p) = serde_json::from_str::<pa_proto::down::Pong>(t.as_str()) {
                            if let (Some(a), Some(c)) = (auth, p.chal.as_deref()) {
                                a.note_hex(c);
                            }
                            return Wait::Got(p.seq);
                        }
                    }
                    _ => {}
                }
            }
            Some(Ok(Message::Close(f))) => {
                if let (Some(a), Some(f)) = (auth, f)
                    && u16::from(f.code) == pa_proto::auth::CLOSE_AUTH
                {
                    a.kicked(&f.reason);
                }
                return Wait::Closed;
            }
            Some(Err(_)) | None => return Wait::Closed,
            Some(Ok(_)) => {}
        }
    }
}

async fn send(ws: &mut Ws, text: String) -> Result<(), String> {
    match tokio::time::timeout(WRITE_TIMEOUT, ws.send(Message::text(text))).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("写超时".into()),
    }
}

pub(crate) async fn probe(
    path: &Path,
    token: &Token,
    hello: String,
    cfg: &ProbeCfg,
    opts: &DialOpts,
    stop: &CancellationToken,
    tasks: &TaskTracker,
) -> Probe {
    let mut pr = Probe { path: path.name.clone(), ..Default::default() };
    let t0 = Instant::now();
    let deadline = tokio::time::Instant::now() + cfg.timeout;
    let target = match path.target() {
        Ok(t) => t,
        Err(e) => {
            pr.err = Some(e.to_string());
            return pr;
        }
    };
    let dopts = DialOpts { timeout: cfg.timeout, ..opts.clone() };
    let mut ws = tokio::select! {
        r = crate::auth::dial(&target, path.connect_ip, token, &dopts, cfg.auth.as_ref(), &crate::auth::DialPurpose::Hub, crate::auth::Mode::Probe) => match r {
            Ok(ws) => ws,
            Err(e) => {
                pr.connect_ms = ms(t0.elapsed());
                pr.err = Some(e.to_string());
                return pr;
            }
        },
        _ = stop.cancelled() => {
            pr.err = Some("停了".into());
            return pr;
        }
    };
    pr.connect_ms = ms(t0.elapsed());
    let out = run(&mut ws, &mut pr, hello, cfg, deadline, stop).await;
    // 关闭握手放到后台
    tasks.spawn(async move {
        let frame = CloseFrame { code: CloseCode::Normal, reason: "probe done".into() };
        if tokio::time::timeout(CLOSE_WAIT, ws.send(Message::Close(Some(frame)))).await.is_ok() {
            let _ = tokio::time::timeout(CLOSE_WAIT, async { while let Some(Ok(_)) = ws.next().await {} }).await;
        }
    });
    out
}

async fn run(
    ws: &mut Ws,
    pr: &mut Probe,
    hello: String,
    cfg: &ProbeCfg,
    deadline: tokio::time::Instant,
    stop: &CancellationToken,
) -> Probe {
    let penalty = 2.0 * ms(cfg.ping_timeout);
    // 中途超时：已经拿到的样本不作废，没测完的心跳按超时计，照样打分
    let partial = |pr: &mut Probe, why: &str| {
        if pr.rtts.len() <= pr.lost {
            pr.err = Some(why.into());
            return pr.clone();
        }
        while pr.rtts.len() < cfg.pings {
            pr.lost += 1;
            pr.rtts.push(penalty);
        }
        pr.err = Some(format!("{why}（按已有样本打分）"));
        pr.ok = true;
        pr.score = score(&pr.rtts, pr.connect_ms);
        pr.clone()
    };
    if let Err(e) = send(ws, hello).await {
        pr.err = Some(format!("hello: {e}"));
        return pr.clone();
    }
    loop {
        match next(ws, deadline, stop, cfg.auth.as_ref()).await {
            Wait::Welcome(colo) => {
                pr.colo = colo;
                break;
            }
            Wait::Got(_) => {}
            Wait::Closed => {
                pr.err = Some("连接在 welcome 前断开".into());
                return pr.clone();
            }
            Wait::Deadline | Wait::Stopped => {
                pr.err = Some("等 welcome 超时".into());
                return pr.clone();
            }
        }
    }
    for i in 1..=cfg.pings as i64 {
        let sent = Instant::now();
        let ping = pa_proto::up::Ping { seq: i, cts: now_ms(), rtt: None, probe: Some(true) };
        if let Err(e) = send(ws, pa_proto::Up::Ping(ping).to_text()).await {
            pr.err = Some(format!("ping: {e}"));
            return pr.clone();
        }
        let until = (tokio::time::Instant::now() + cfg.ping_timeout).min(deadline);
        loop {
            match next(ws, until, stop, cfg.auth.as_ref()).await {
                Wait::Got(n) if n == i => {
                    pr.rtts.push(ms(sent.elapsed()));
                    break;
                }
                Wait::Got(_) | Wait::Welcome(_) => {} // 上一个超时心跳迟到的回复
                Wait::Closed => {
                    pr.err = Some("探测中连接断开".into());
                    return pr.clone();
                }
                Wait::Stopped => return partial(pr, "停了"),
                Wait::Deadline if tokio::time::Instant::now() >= deadline => return partial(pr, "探测超时"),
                Wait::Deadline => {
                    pr.lost += 1;
                    pr.rtts.push(penalty);
                    break;
                }
            }
        }
        if i < cfg.pings as i64 {
            tokio::select! {
                _ = tokio::time::sleep(cfg.gap) => {}
                _ = tokio::time::sleep_until(deadline) => return partial(pr, "探测超时"),
                _ = stop.cancelled() => return partial(pr, "停了"),
            }
        }
    }
    if pr.lost == cfg.pings {
        pr.err = Some("心跳全部超时".into());
        return pr.clone();
    }
    pr.ok = true;
    pr.score = score(&pr.rtts, pr.connect_ms);
    pr.clone()
}

//! 信箱下行消息推送任务、信令队列写任务与 `kind=probe` 探测循环。

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use axum::extract::ws::WebSocket;
use futures_util::stream::SplitStream;
use pa_proto::bounded::exact;
use serde_json::json;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::frame::{OwnedMsg, msg_frame, parse_in};
use super::registry::{Conn, SigItem};
use super::{BATCH_BYTES, BATCH_MSGS, Hub, Meta, READ_LIMIT};
use crate::fields;
use crate::ws::{Wire, drain, read_msg};

impl Hub {
    /// 这条连接唯一的下行消息写者。
    pub(super) async fn pump(self: Arc<Self>, cn: Arc<Conn>, stop: CancellationToken, pushed: Arc<AtomicI64>) {
        loop {
            tokio::select! {
                _ = cn.wake.notified() => {}
                _ = stop.cancelled() => return,
            }
            loop {
                let mut more = false;
                for conv in cn.convs() {
                    let (after, generation) = cn.at(&conv);
                    let (msgs, m) = match self.st.after(&conv, after, BATCH_MSGS, BATCH_BYTES).await {
                        Ok(r) => r,
                        Err(e) => {
                            self.log("hub_store_err", fields! {"cid" => cn.cid, "err" => e});
                            cn.wire.close(1011, "store").await;
                            return;
                        }
                    };
                    let (n, last) = (msgs.len(), msgs.last().map(|x| x.seq));
                    // 按值取、连消息一起交出去：编完码就放掉它的 body，等这一帧写出去时手上只剩这一批里还没推的
                    for mut x in msgs {
                        // 防投毒死循环：mode=roster 遇到历史超大行（> MAX_ROSTER_ENTRY 16 KiB）发 `body: null` 占位，保持 seq 连续
                        if cn.roster_mode && x.body.len() > pa_proto::auth::MAX_ROSTER_ENTRY {
                            x.body.clear();
                        }
                        let size = msg_frame(&x, cn.space).size();
                        let r = tokio::select! {
                            r = cn.wire.write_owned(OwnedMsg(x, cn.space), size) => r,
                            _ = stop.cancelled() => return,
                        };
                        if r.is_err() {
                            cn.wire.abort();
                            return;
                        }
                    }
                    if let Some(seq) = last {
                        pushed.fetch_add(n as i64, Ordering::Relaxed);
                        if !cn.advance(&conv, generation, seq) {
                            more = true;
                        }
                    }
                    if m {
                        more = true;
                    }
                }
                if !more || stop.is_cancelled() {
                    break;
                }
            }
        }
    }

    /// kind=probe 的连接（hubconn 的探测）：只回 welcome 和 pong，不订阅、不发消息、不登记。
    pub(super) async fn probe(&self, rx: &mut SplitStream<WebSocket>, wire: &Arc<Wire>, meta: &Meta, sid: &str) {
        let w = json!({"t": "welcome", "sid": sid, "colo": meta.colo, "path": meta.path, "proto": 1});
        if wire.write(&w).await.is_err() {
            return;
        }
        loop {
            let Ok(b) = read_msg(rx, wire, Duration::from_secs(30), READ_LIMIT).await else { return };
            // 先算好回复、丢掉帧，再 await 写
            let pong = parse_in(&b).map(|(m, _)| {
                (exact(&m.t) == Some("ping"))
                    .then(|| json!({"t": "pong", "seq": m.seq.unwrap_or(0), "cts": m.cts.unwrap_or(0), "sts": crate::events::now_ms()}))
            });
            drop(b);
            match pong {
                Err(_) => {
                    wire.close(1007, "bad json").await;
                    drain(rx, wire).await;
                    return;
                }
                Ok(Some(p)) => {
                    let _ = wire.write(&p).await;
                }
                Ok(None) => {}
            }
        }
    }
}

/// 一条带 sig 的连接的信令写任务：从队列里取、按顺序写。写失败（含 10 秒写超时）和推送一样断开连接。
/// 退出时队列（`q`）跟着丢掉，里面剩下的帧和它们的额度一起还回去。
pub(super) async fn sig_pump(wire: Arc<Wire>, mut q: mpsc::Receiver<SigItem>, stop: CancellationToken) {
    loop {
        let it = tokio::select! {
            it = q.recv() => it,
            _ = stop.cancelled() => return,
        };
        let Some(SigItem { frame, budget, _class: class }) = it else { return };
        // 写完（拷进了写缓冲）才还额度：等上一帧写出去的这段时间里，这一帧还占着内存
        let r = tokio::select! {
            r = wire.write_text(frame) => r,
            _ = stop.cancelled() => return,
        };
        drop((budget, class));
        if r.is_err() {
            wire.abort();
            return;
        }
    }
}

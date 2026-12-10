//! `hubstress` 底层 WebSocket 编帧、分片、连接读写句柄与通用协议辅助。

use std::io;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use base64::Engine;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadHalf, WriteHalf};
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

use crate::net::{Env, Stream};

pub(crate) const OP_TEXT: u8 = 0x1;
pub(crate) const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
pub(crate) const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;
const OP_CONT: u8 = 0x0;

/// 信箱（/hub）一条消息的上限：Hub 的 `mailbox::READ_LIMIT`（64 KiB 的 base64 再加 4096）。
pub(crate) const MBOX_READ_LIMIT: usize = (64 << 10) * 4 / 3 + 4096;

/// 客户端帧头：FIN、掩码键是 0（掩码之后的内容和原文一样，灌大量数据时不用逐字节异或）。
pub(crate) fn header(op: u8, n: usize) -> Vec<u8> {
    header_fin(op, n, true)
}

/// 同 `header`，`fin` 为 false 时是分片消息里不是最后一个的分片。
fn header_fin(op: u8, n: usize, fin: bool) -> Vec<u8> {
    let mut h = vec![if fin { 0x80 } else { 0 } | op];
    match n {
        0..126 => h.push(0x80 | n as u8),
        126..65536 => {
            h.push(0x80 | 126);
            h.extend_from_slice(&(n as u16).to_be_bytes());
        }
        _ => {
            h.push(0x80 | 127);
            h.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    h.extend_from_slice(&[0; 4]);
    h
}

pub(crate) fn frame(op: u8, p: &[u8]) -> Vec<u8> {
    let mut f = header(op, p.len());
    f.extend_from_slice(p);
    f
}

/// 一条消息拆成 k 个分片（RFC 6455 §5.4）：第一个分片的 opcode 是 op、FIN=0，中间的是 continuation、FIN=0，
/// 最后一个是 continuation、FIN=1。服务端要先把分片拼成整条，拼出来的是另外一块内存。k ≤ 1 时就是一整帧；
/// 消息比 k 字节还短时按字节拆。
pub(crate) fn frags(op: u8, p: &[u8], k: usize) -> Vec<u8> {
    let k = k.clamp(1, p.len().max(1));
    if k == 1 {
        return frame(op, p);
    }
    let step = p.len().div_ceil(k);
    let count = p.len().div_ceil(step);
    let mut out = Vec::with_capacity(p.len() + 14 * count);
    for (j, c) in p.chunks(step).enumerate() {
        out.extend(header_fin(if j == 0 { op } else { OP_CONT }, c.len(), j + 1 == count));
        out.extend_from_slice(c);
    }
    out
}

/// 活着的连接计数：两半都丢掉时减回去。
pub(crate) struct Live(pub(crate) Arc<Env>);

impl Drop for Live {
    fn drop(&mut self) {
        self.0.up.fetch_sub(1, Ordering::Relaxed);
        self.0.closes.fetch_add(1, Ordering::Relaxed);
    }
}

pub(crate) struct Ws {
    pub(crate) rd: WsRead,
    pub(crate) wr: WsWrite,
}

pub(crate) struct WsRead {
    pub(crate) rd: BufReader<ReadHalf<Stream>>,
    /// 读到 ping 要回 pong
    pub(crate) wr: Arc<tokio::sync::Mutex<WriteHalf<Stream>>>,
    pub(crate) _live: Arc<Live>,
}

#[derive(Clone)]
pub(crate) struct WsWrite {
    pub(crate) wr: Arc<tokio::sync::Mutex<WriteHalf<Stream>>>,
    pub(crate) _live: Arc<Live>,
}

/// `write_all` 之后再 flush（TLS 时最后一截密文可能还在 rustls 里，见 `WsWrite::raw`）
pub(crate) async fn put<W: AsyncWrite + Unpin + ?Sized>(w: &mut W, b: &[u8]) -> io::Result<()> {
    w.write_all(b).await?;
    w.flush().await
}

impl WsWrite {
    /// 写完再 flush：走 TLS 时 `write_all` 返回只说明明文进了 rustls，内核发送缓冲满的时候，最后一截密文会留在 rustls 里，
    /// 要等下一次写或者 flush 才发出去（客户端的 --sndbuf 设小时，最后一条 pub 一直到不了 Hub）。
    pub(crate) async fn raw(&self, b: &[u8]) -> io::Result<()> {
        let mut w = self.wr.lock().await;
        timeout(Duration::from_secs(30), async {
            w.write_all(b).await?;
            w.flush().await
        })
        .await
        .map_err(|_| io::Error::other("write timeout"))?
    }

    pub(crate) async fn send(&self, op: u8, p: &[u8]) -> io::Result<()> {
        self.raw(&frame(op, p)).await
    }
}

impl WsRead {
    /// 读一帧（服务端的帧不带掩码）。分片的消息按帧返回，压测用不到重组。
    async fn frame(&mut self) -> io::Result<(u8, Vec<u8>)> {
        let mut h = [0u8; 2];
        self.rd.read_exact(&mut h).await?;
        let op = h[0] & 0x0F;
        let n = match h[1] & 0x7F {
            126 => self.rd.read_u16().await? as u64,
            127 => self.rd.read_u64().await?,
            n => n as u64,
        };
        if n > 64 << 20 {
            return Err(io::Error::other(format!("帧太大：{n}")));
        }
        let mut p = vec![0u8; n as usize];
        self.rd.read_exact(&mut p).await?;
        Ok((op, p))
    }

    /// 下一个数据帧：ping 回 pong（等待中的 Relay 连接不回 pong 会被断开），关闭帧当成错误。
    pub(crate) async fn next(&mut self) -> io::Result<(u8, Vec<u8>)> {
        loop {
            let (op, p) = self.frame().await?;
            match op {
                OP_PING => {
                    let mut w = self.wr.lock().await;
                    w.write_all(&frame(OP_PONG, &p)).await?;
                    w.flush().await?;
                }
                OP_PONG => {}
                OP_CLOSE => {
                    let code = if p.len() >= 2 { u16::from_be_bytes([p[0], p[1]]) } else { 1005 };
                    return Err(io::Error::other(format!("关闭帧 {code}")));
                }
                _ => return Ok((op, p)),
            }
        }
    }

    /// 一直读到出错或者 `stop`；`every` 不为 0 时每读一个数据帧停这么久（慢读）。
    pub(crate) async fn drain(&mut self, every: Duration, stop: &CancellationToken) {
        loop {
            tokio::select! {
                r = self.next() => if r.is_err() { return },
                _ = stop.cancelled() => return,
            }
            if !every.is_zero() && !sleep_or(every, stop).await {
                return;
            }
        }
    }

    /// 读到第一个数据帧，要求是文本、内容里有 `want`。
    pub(crate) async fn want_text(&mut self, want: &str, d: Duration) -> Result<(), String> {
        let (op, p) = timeout(d, self.next()).await.map_err(|_| format!("等 {want} 超时"))?.map_err(|e| e.to_string())?;
        if op != OP_TEXT || !String::from_utf8_lossy(&p).contains(want) {
            return Err(format!("等 {want}，收到 op={op} {:.80}", String::from_utf8_lossy(&p)));
        }
        Ok(())
    }
}

/// 睡 d，或者等到 stop（返回 false）。
pub(crate) async fn sleep_or(d: Duration, stop: &CancellationToken) -> bool {
    tokio::select! {
        _ = sleep(d) => true,
        _ = stop.cancelled() => false,
    }
}

pub(crate) fn rand_hex(n: usize) -> String {
    hex::encode((0..n).map(|_| rand::random::<u8>()).collect::<Vec<_>>())
}

/// 一次 Relay 约会（jh = SHA-256(j 的 16 个原始字节)，见 `docs/specs/link-protocol.md` §2.3）。
pub(crate) struct Rv {
    pub(crate) rid: String,
    pub(crate) j: String,
    pub(crate) jh: String,
}

impl Rv {
    pub(crate) fn new() -> Rv {
        let j: [u8; 16] = rand::random();
        Rv { rid: rand_hex(16), j: hex::encode(j), jh: hex::encode(Sha256::digest(j)) }
    }
}

pub(crate) fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

pub(crate) fn pub_frame(conv: &str, cseq: i64, body: &[u8]) -> Vec<u8> {
    serde_json::json!({"t": "pub", "mid": rand_hex(8), "conv": conv, "cseq": cseq, "body": b64(body)}).to_string().into_bytes()
}

pub(crate) fn contains(b: &[u8], pat: &[u8]) -> bool {
    b.windows(pat.len()).any(|w| w == pat)
}

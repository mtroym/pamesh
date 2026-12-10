//! Relay 拨号（`docs/specs/hub-protocol.md` §7；配对凭据 `j` 的算法见 `docs/specs/link-protocol.md` §2.3）：连 Hub 的 `/relay`、等配对、配对后收发二进制消息。
//!
//! 只管连接本身：`rid`（每次新的 16 字节随机数，失败一律换新的）和 `j`（`HMAC(K_AB, …)[:16]`）由 Link 层算好传进来，
//! 这里按角色拼出 `jh` / `j`。流程：发起方先 `connect`、再发信令；响应方收到信令后 `connect`；两边 `Waiting::paired`
//! 等到 Hub 的 `{"t":"paired"}` 之后得到 `Paired`。
//!
//! `connect` 返回时就有一个后台任务在读这条连接：等配对期间 Hub 每 5 秒发 ping，5 秒内不回 pong 就当半开断掉，所以
//! 不能等调用方想起来才读（发起方连上以后要先去发信令、等 `sig_ack`）。配对后不再有 ping，`Paired` 只在调用方读写时
//! 才碰连接。路径沿用信箱的那条（同一个 Hub、同一个入口、同样的固定 IP 和 TLS），只把路径换成 `/relay`。

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use pa_proto::relay::{self as proto, Pairing, Role};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_rustls::rustls;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

use crate::dial::{DialError, DialOpts, Ws};
use crate::path::{Path, Token};

/// 关闭时等对面回关闭帧的时间。
const CLOSE_WAIT: Duration = Duration::from_secs(3);

/// 拨号参数。
#[derive(Clone)]
pub struct Options {
    /// 建连（解析、TCP、TLS、握手）的超时
    pub timeout: Duration,
    /// 等 Hub 发 `paired` 的超时（防半开连接永久挂住）
    pub pair_timeout: Duration,
    /// 配对后单次发送的写超时
    pub write_timeout: Duration,
    /// `None` 用 webpki 的根证书
    pub tls: Option<Arc<rustls::ClientConfig>>,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            timeout: Duration::from_secs(20),
            pair_timeout: Duration::from_secs(35),
            write_timeout: Duration::from_secs(10),
            tls: None,
        }
    }
}

/// Relay 失败。除了 `TooBig`，出错以后这条连接就不能再用了；按协议要换一个新的 `rid` 从头来。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayError {
    /// 信箱没连上（`mailbox::Client::relay`）
    NotConnected,
    /// 当前会话的 Hub 没有通告 `relay`
    NoCap,
    /// 路径不对
    BadPath(String),
    /// 建连失败：`Http { status: 403 }` 令牌不对、`400` 参数不对、`503` 超限
    Dial(DialError),
    /// Hub 用关闭码关了（`pa_proto::relay::close` 里的那些，停机是 1001）
    Closed { code: u16, reason: String },
    /// 连接断了，没有关闭帧
    Disconnected(String),
    /// 要发的消息超过 65535 字节（没有发，连接还能用）
    TooBig(usize),
    /// Hub 发来了协议里没有的东西（配对前的数据、配对后的文本……）
    Protocol(String),
}

impl std::fmt::Display for RelayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RelayError::NotConnected => f.write_str("信箱没连上"),
            RelayError::NoCap => f.write_str("Hub 没有通告 relay 能力"),
            RelayError::BadPath(e) => write!(f, "路径不对：{e}"),
            RelayError::Dial(e) => write!(f, "连 Relay：{e}"),
            RelayError::Closed { code, reason } => write!(f, "Relay 关了：{code} {reason}"),
            RelayError::Disconnected(e) => write!(f, "Relay 断了：{e}"),
            RelayError::TooBig(n) => write!(f, "消息 {n} 字节，超过 {}", proto::MAX_MSG),
            RelayError::Protocol(e) => write!(f, "Relay 协议不对：{e}"),
        }
    }
}

impl std::error::Error for RelayError {}

fn closed(f: Option<CloseFrame>) -> RelayError {
    match f {
        Some(f) => RelayError::Closed { code: u16::from(f.code), reason: f.reason.to_string() },
        // 没带关闭码的关闭帧（1005）
        None => RelayError::Closed { code: 1005, reason: String::new() },
    }
}

fn ws_err(e: tokio_tungstenite::tungstenite::Error) -> RelayError {
    RelayError::Disconnected(crate::path::redact(&e.to_string()))
}

/// 连 `path` 所在 Hub 的 `/relay`，开始等配对。
pub async fn connect(path: &Path, token: &Token, rid: &[u8; 16], role: Role, j: &[u8; 16], o: &Options) -> Result<Waiting, RelayError> {
    connect_with(path, token, rid, &Pairing::from_j(role, j), o).await
}

/// 同 [`connect`]，配对凭据直接给：发起方只给 `jh`（`pa-link` 交给信令层的只有它，`j` 不出 Link 层）。
pub async fn connect_with(path: &Path, token: &Token, rid: &[u8; 16], pairing: &Pairing, o: &Options) -> Result<Waiting, RelayError> {
    connect_as(path, token, rid, pairing, o, None).await
}

/// 同 [`connect_with`]，`auth` 有值就带成员认证（`docs/specs/hub-protocol.md` §2 第 7 步，签名绑到这个 rid 和配对凭据）。
pub async fn connect_as(
    path: &Path,
    token: &Token,
    rid: &[u8; 16],
    pairing: &Pairing,
    o: &Options,
    auth: Option<&crate::auth::MemberAuth>,
) -> Result<Waiting, RelayError> {
    let t = path.sibling(&format!("{}?{}", proto::PATH, pairing.query(rid))).map_err(|e| RelayError::BadPath(e.to_string()))?;
    if !t.allows_credentials(path.connect_ip) {
        return Err(RelayError::BadPath(format!(
            "路径 {} 是非回环的明文 ws://，默认不允许连 Relay（会明文带令牌和配对凭据）；测试请连 127.0.0.1 / [::1] 或调 Path::allow_insecure_ws",
            path.name
        )));
    }
    let opts = DialOpts { timeout: o.timeout, max_message: proto::MAX_MSG, tls: o.tls.clone().unwrap_or_else(crate::dial::default_tls) };
    let (role, jh) = match pairing {
        Pairing::Initiator { jh } => (Role::Initiator, *jh),
        Pairing::Responder { j } => (Role::Responder, proto::jh(j)),
    };
    let p = crate::auth::DialPurpose::Relay { rid, role, jh: &jh };
    let ws = crate::auth::dial(&t, path.connect_ip, token, &opts, auth, &p, crate::auth::Mode::Dial).await.map_err(RelayError::Dial)?;
    let local = ws.get_ref().local_addr();
    let pair_timeout = o.pair_timeout;
    let write_timeout = o.write_timeout;
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        let r = match tokio::time::timeout(pair_timeout, wait_paired(ws)).await {
            Ok(r) => r,
            Err(_) => Err(RelayError::Disconnected(format!("等配对超时（{pair_timeout:?}）"))),
        };
        let _ = tx.send(r);
    });
    Ok(Waiting { rx, task, local, write_timeout })
}

/// 读到配对消息为止（读的时候 tungstenite 自动回 pong）。
async fn wait_paired(mut ws: Ws) -> Result<Ws, RelayError> {
    loop {
        match ws.next().await {
            None => return Err(RelayError::Disconnected("配对前连接断了".into())),
            Some(Err(e)) => return Err(ws_err(e)),
            Some(Ok(Message::Text(t))) if t.as_str() == proto::PAIRED => return Ok(ws),
            Some(Ok(Message::Text(t))) => return Err(RelayError::Protocol(format!("配对前收到文本：{:.64}", t.as_str()))),
            Some(Ok(Message::Binary(b))) => return Err(RelayError::Protocol(format!("配对前收到 {} 字节数据", b.len()))),
            Some(Ok(Message::Close(f))) => return Err(closed(f)),
            Some(Ok(_)) => {}
        }
    }
}

/// 连上了、在等另一边。丢掉它就断开（Hub 那边：发起方留墓碑，这个 `rid` 不能再用）。
pub struct Waiting {
    rx: oneshot::Receiver<Result<Ws, RelayError>>,
    task: JoinHandle<()>,
    local: Option<SocketAddr>,
    write_timeout: Duration,
}

impl Waiting {
    /// 这条连接的本地地址（拿不到是 `None`）。
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local
    }

    /// 等配对。Hub 会在发起方等 30 秒、响应方等 10 秒以后用 `4408 nopeer` 关掉；半开连接最长等 [`Options::pair_timeout`]。
    pub async fn paired(mut self) -> Result<Paired, RelayError> {
        let write_timeout = self.write_timeout;
        let r = (&mut self.rx).await.unwrap_or_else(|_| Err(RelayError::Disconnected("等配对的任务没了".into())));
        r.map(|ws| Paired { ws, write_timeout, broken: false })
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// 配好了：两边之间的一条二进制通道，Hub 原样转发、不落库。读写都要调用方驱动（`split` 以后可以分在两个任务里）。
pub struct Paired {
    ws: Ws,
    write_timeout: Duration,
    broken: bool,
}

async fn recv_from(
    s: &mut (impl futures_util::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin),
) -> Result<Vec<u8>, RelayError> {
    loop {
        match s.next().await {
            None => return Err(RelayError::Disconnected("连接断了".into())),
            Some(Err(e)) => return Err(ws_err(e)),
            Some(Ok(Message::Binary(b))) => return Ok(b.to_vec()),
            Some(Ok(Message::Text(_))) => return Err(RelayError::Protocol("配对后收到文本".into())),
            Some(Ok(Message::Close(f))) => return Err(closed(f)),
            Some(Ok(_)) => {}
        }
    }
}

fn binary(data: Vec<u8>) -> Result<Message, RelayError> {
    if data.len() > proto::MAX_MSG {
        return Err(RelayError::TooBig(data.len()));
    }
    Ok(Message::Binary(data.into()))
}

async fn send_to(
    s: &mut (impl SinkExt<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin),
    msg: Message,
    write_timeout: Duration,
    broken: &mut bool,
) -> Result<(), RelayError> {
    if *broken {
        return Err(RelayError::Disconnected("连接写失败后已不可用".into()));
    }
    match tokio::time::timeout(write_timeout, s.send(msg)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => {
            *broken = true;
            Err(ws_err(e))
        }
        Err(_) => {
            *broken = true;
            Err(RelayError::Disconnected(format!("写超时（{write_timeout:?}）")))
        }
    }
}

impl Paired {
    pub async fn send(&mut self, data: Vec<u8>) -> Result<(), RelayError> {
        let msg = binary(data)?;
        send_to(&mut self.ws, msg, self.write_timeout, &mut self.broken).await
    }

    /// 下一条消息。对面断开时是 `Closed { code: 4410 }`（Hub 转告的）。
    pub async fn recv(&mut self) -> Result<Vec<u8>, RelayError> {
        recv_from(&mut self.ws).await
    }

    /// 用 1000 关掉，写关闭帧、等对面回关闭帧各最多 3 秒。
    pub async fn close(mut self) {
        let close_msg = Message::Close(Some(CloseFrame { code: CloseCode::Normal, reason: "".into() }));
        if tokio::time::timeout(CLOSE_WAIT, self.ws.send(close_msg)).await.is_ok() {
            let _ = tokio::time::timeout(CLOSE_WAIT, async { while let Some(Ok(_)) = self.ws.next().await {} }).await;
        }
    }

    /// 拆成写、读两半。
    pub fn split(self) -> (PairedSender, PairedReceiver) {
        let (tx, rx) = self.ws.split();
        (PairedSender { tx, write_timeout: self.write_timeout, broken: self.broken }, PairedReceiver { rx })
    }
}

pub struct PairedSender {
    tx: SplitSink<Ws, Message>,
    write_timeout: Duration,
    broken: bool,
}

impl PairedSender {
    pub async fn send(&mut self, data: Vec<u8>) -> Result<(), RelayError> {
        let msg = binary(data)?;
        send_to(&mut self.tx, msg, self.write_timeout, &mut self.broken).await
    }

    /// 发 1000 关闭帧（最多等 3 秒；读的那一半随后读到对面的关闭帧、结束）。
    pub async fn close(mut self) {
        let close_msg = Message::Close(Some(CloseFrame { code: CloseCode::Normal, reason: "".into() }));
        let _ = tokio::time::timeout(CLOSE_WAIT, self.tx.send(close_msg)).await;
    }
}

pub struct PairedReceiver {
    rx: SplitStream<Ws>,
}

impl PairedReceiver {
    pub async fn recv(&mut self) -> Result<Vec<u8>, RelayError> {
        recv_from(&mut self.rx).await
    }
}

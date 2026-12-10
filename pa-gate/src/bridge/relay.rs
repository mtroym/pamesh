//! Relay 连接（`docs/specs/hub-protocol.md` §7）：把 `pa-client` 的 [`Waiting`] / [`Paired`] 包成 `pa-link` 的
//! [`RelayConn`]、[`RelaySink`]、[`RelayStream`]、[`RelayCloser`]。
//!
//! - 等配对：`pa-client` 连上就在后台读（回 Hub 的 ping），这里只是等它的结果。等的 future 被丢掉（`pa-link` 套的超时到了）
//!   就连同连接一起丢掉，Hub 那边看到断开。
//! - 配对以后拆成写、读两半。关闭句柄（`pa-link` 在 drop 或者别的锁里同步调用）先叫停正在读、写的那一半（读到
//!   `Closed(None)`、写返回错误，和 `pa-link` 的假 Relay 一样立刻返回），再在后台发关闭帧、丢掉连接。所以写的那一半放在
//!   一把异步锁里：关的时候要拿它发关闭帧，正在写的那次被叫停后马上放锁。
//! - 关闭码：`pa-client` 的写的一半只能发 1000（`PairedSender::close`）。`pa-link` 只用 1000（`transport::relay::CLOSE_NORMAL`），
//!   别的码照样按 1000 关、记一笔 debug。

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use pa_client::relay::{Paired, PairedReceiver, PairedSender, RelayError as CRelayError, Waiting};
use pa_link::traits::{RelayCloser, RelayConn, RelayError, RelayRecv, RelaySink, RelayStream};
use tokio_util::sync::CancellationToken;

/// 关的时候等关闭帧写出去最多多久（对端不读、写不进去时不一直挂着）。
const CLOSE_WRITE: Duration = Duration::from_secs(2);

/// `pa-client` 的 Relay 错误 → `pa-link` 的（关闭码原样交上去）。
pub(crate) fn map_err(e: CRelayError) -> RelayError {
    match e {
        CRelayError::Dial(pa_client::DialError::Http { status, .. }) => RelayError::Http(status),
        CRelayError::Closed { code, .. } => RelayError::Closed(Some(code)),
        CRelayError::Disconnected(_) => RelayError::Closed(None),
        e @ (CRelayError::NotConnected
        | CRelayError::NoCap
        | CRelayError::BadPath(_)
        | CRelayError::Dial(_)
        | CRelayError::TooBig(_)
        | CRelayError::Protocol(_)) => RelayError::Unavailable(e.to_string()),
    }
}

/// 一条连上了的 Relay 连接：先是在等配对，配上以后是 `Paired`。
pub(crate) struct Conn {
    waiting: Option<Waiting>,
    paired: Option<Paired>,
    local: Option<std::net::SocketAddr>,
}

impl Conn {
    pub(crate) fn new(w: Waiting) -> Conn {
        let local = w.local_addr();
        Conn { waiting: Some(w), paired: None, local }
    }
}

#[async_trait]
impl RelayConn for Conn {
    async fn paired(&mut self) -> Result<(), RelayError> {
        if self.paired.is_some() {
            return Ok(());
        }
        // 拿走 Waiting：这个 future 被丢掉时它也跟着丢掉，连接断开（rid 作废：任何失败都换新 rid）
        let w = self.waiting.take().ok_or(RelayError::Closed(None))?;
        self.paired = Some(w.paired().await.map_err(map_err)?);
        Ok(())
    }

    fn local_addr(&self) -> Option<std::net::SocketAddr> {
        self.local
    }

    fn split(self: Box<Self>) -> (Box<dyn RelaySink>, Box<dyn RelayStream>, Arc<dyn RelayCloser>) {
        let sh = Arc::new(Shared { stop: CancellationToken::new(), tx: tokio::sync::Mutex::new(None) });
        let rx = match self.paired {
            Some(p) => {
                let (tx, rx) = p.split();
                *sh.tx.try_lock().expect("刚建的锁") = Some(tx);
                Some(rx)
            }
            // 没配对就 split：给一对已经关了的（和 pa-link 的假 Relay 一样）
            None => {
                sh.stop.cancel();
                None
            }
        };
        (
            Box::new(Sink { sh: sh.clone() }),
            Box::new(Stream { sh: sh.clone(), rx }),
            Arc::new(Closer { sh, closing: AtomicBool::new(false) }),
        )
    }
}

struct Shared {
    /// 关了：读、写都立刻返回
    stop: CancellationToken,
    /// 写的那一半；关的时候拿走、发关闭帧
    tx: tokio::sync::Mutex<Option<PairedSender>>,
}

struct Sink {
    sh: Arc<Shared>,
}

#[async_trait]
impl RelaySink for Sink {
    async fn send(&mut self, msg: Bytes) -> Result<(), RelayError> {
        let stop = self.sh.stop.clone();
        tokio::select! {
            biased;
            _ = stop.cancelled() => Err(RelayError::Closed(None)),
            r = async {
                let mut g = self.sh.tx.lock().await;
                match g.as_mut() {
                    // pa-client 收 Vec：这里多拷一次（一条最多 64 KiB）
                    Some(tx) => tx.send(msg.to_vec()).await.map_err(map_err),
                    None => Err(RelayError::Closed(None)),
                }
            } => r,
        }
    }
}

struct Stream {
    sh: Arc<Shared>,
    rx: Option<PairedReceiver>,
}

#[async_trait]
impl RelayStream for Stream {
    async fn recv(&mut self) -> RelayRecv {
        let Some(rx) = self.rx.as_mut() else { return RelayRecv::Closed(None) };
        let stop = self.sh.stop.clone();
        tokio::select! {
            biased;
            _ = stop.cancelled() => RelayRecv::Closed(None),
            r = rx.recv() => match r {
                Ok(b) => RelayRecv::Binary(Bytes::from(b)),
                Err(CRelayError::Closed { code, .. }) => RelayRecv::Closed(Some(code)),
                // 配对后收到文本：pa-link 判违规、BYE proto
                Err(CRelayError::Protocol(_)) => RelayRecv::Text,
                Err(_) => RelayRecv::Closed(None),
            },
        }
    }
}

struct Closer {
    sh: Arc<Shared>,
    closing: AtomicBool,
}

impl RelayCloser for Closer {
    fn close(&self, code: u16) {
        if self.closing.swap(true, Ordering::SeqCst) {
            return;
        }
        if code != pa_link::transport::relay::CLOSE_NORMAL {
            tracing::debug!(code, "pa-gate::bridge: relay close code other than 1000 is sent as 1000");
        }
        self.sh.stop.cancel();
        let sh = self.sh.clone();
        // 同步、可能在 drop 或者别的锁里调用（trait 的约定）：发关闭帧放到后台。没有 runtime（进程在退出）就只叫停读写
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let tx = tokio::time::timeout(CLOSE_WRITE, sh.tx.lock()).await.ok().and_then(|mut g| g.take());
                if let Some(tx) = tx {
                    let _ = tokio::time::timeout(CLOSE_WRITE, tx.close()).await;
                }
            });
        }
    }
}

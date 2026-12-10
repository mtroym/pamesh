//! 网关入站请求与全双工通道包装（[`GateRequest`]、[`GateChannel`] 及 `AsyncRead`/`AsyncWrite`）。

use std::io;
use std::pin::Pin;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use pa_proto::id::{Fpr, Kind};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::derived::{ChannelGuard, DerivedCloseHook, DerivedKind, DerivedScope, DerivedSession};
use crate::error::{DerivedError, GateError};
use crate::idem::IdemHandle;
use crate::link::map_link;
use crate::policy::{GatePeer, PolicyDir, TicketGrant};
use crate::runtime::{GateInner, reject_reason_for, reset_reason_for};
use crate::service::ServiceId;

/// 对方开过来的、已经过了策略→名册新鲜度→幂等去重三步校验的一个请求：接受（[`GateRequest::accept`]）或拒绝（[`GateRequest::reject`]）。
pub struct GateRequest {
    pub(crate) inner: pa_link::OpenRequest,
    pub(crate) gate: Arc<GateInner>,
    pub(crate) node_closed: Arc<AtomicBool>,
    pub(crate) local: Fpr,
    pub(crate) local_kind: Kind,
    pub(crate) service: ServiceId,
    pub(crate) peer: GatePeer,
    pub(crate) idem: Option<IdemHandle>,
    pub(crate) ticket: Option<TicketGrant>,
    pub(crate) raw_ticket: Option<Vec<u8>>,
}

/// 保护 `GateRequest::accept` 在通道真正交出给应用前的幂等句柄：
/// 若 `accept` 因前置复核失败、传输错误或 Future 被取消而未能交出 `GateChannel`，自动标为 `FailedBeforeStart`，
/// 允许对端在恢复后持同一 `IdemToken` 重试；一旦交出 `GateChannel`，由 `IdemHandle::drop` 接管 fail-closed（`Completed`）。
struct AcceptIdemGuard(Option<IdemHandle>);

impl AcceptIdemGuard {
    fn take(&mut self) -> Option<IdemHandle> {
        self.0.take()
    }
}

impl Drop for AcceptIdemGuard {
    fn drop(&mut self) {
        if let Some(mut h) = self.0.take() {
            h.mark_failed_before_start();
        }
    }
}

impl GateRequest {
    pub fn service(&self) -> &ServiceId {
        &self.service
    }

    pub fn peer(&self) -> &GatePeer {
        &self.peer
    }

    /// OPEN 带的参数（空或 JSON）。
    pub fn params(&self) -> &[u8] {
        self.inner.params()
    }

    /// 若本次请求携带了幂等令牌，返回幂等句柄引用（应用须核对 `SHA-256(body) == request_hash()`，`docs/specs/gate-policy.md` §6）。
    pub fn idem(&self) -> Option<&IdemHandle> {
        self.idem.as_ref()
    }

    /// 可变访问幂等句柄，以便在 `reject` 前标记 `mark_failed_before_start()` 或 `mark_completed()`。
    pub fn idem_mut(&mut self) -> Option<&mut IdemHandle> {
        self.idem.as_mut()
    }

    /// 取出幂等句柄自行持有；未取出的会在 [`accept`](Self::accept) 时转移到 [`GateChannel`]，drop 时 fail-closed 按已完成处理。
    pub fn take_idem_handle(&mut self) -> Option<IdemHandle> {
        self.idem.take()
    }

    /// 跨人带票开流时验过的票据 ID；同人开流为 `None`。
    pub fn ticket_id(&self) -> Option<&str> {
        self.ticket.as_ref().map(|t| t.ticket_id.as_str())
    }

    /// 跨人带票开流时票据携带的内容级限制（原样交给应用，应用遇不认识的限制须 fail-closed，`docs/specs/gate-policy.md` §4.3）。
    pub fn ticket_constraints(&self) -> Option<&[u8]> {
        self.ticket.as_ref().map(|t| t.constraints.as_slice())
    }

    /// 接受，`result` 是空或 JSON（最多 8192 字节）。接受前后均同步全量复核关闭/锁中毒/在册/策略/人/票/新鲜度消除 TOCTOU 窗口，
    /// 并登记到活跃通道表供实时监控；若通道尚未交出给应用即失败或取消，幂等键标为 `FailedBeforeStart` 允许重试。
    pub async fn accept(self, result: &[u8]) -> Result<GateChannel, GateError> {
        let GateRequest { inner, gate, node_closed, local, local_kind, service, peer, idem, ticket: _, raw_ticket } = self;
        let mut idem_guard = AcceptIdemGuard(idem);

        // 接受前全量同步复核（策略 → 名册新鲜度）
        if let Err(e) =
            gate.verify_live_open(Some(&node_closed), local, local_kind, PolicyDir::Inbound, &service, &peer, None, raw_ticket.as_deref())
        {
            let _ = inner.reject(reject_reason_for(&e));
            return Err(e);
        }

        let ch = match inner.accept(result).await {
            Ok(ch) => ch,
            Err(e) => return Err(GateError::Transport(e.to_string())),
        };

        // 接受后立即全量同步复核，堵住 accept await 期间策略收紧、换人、票撤、吊销或名册失联窗口
        let fresh_ticket = match gate.verify_live_open(
            Some(&node_closed),
            local,
            local_kind,
            PolicyDir::Inbound,
            &service,
            &peer,
            Some(ch.peer()),
            raw_ticket.as_deref(),
        ) {
            Ok(t) => t,
            Err(e) => {
                let _ = ch.reset(reset_reason_for(&e));
                return Err(e);
            }
        };

        let mut gch = gate.register_channel(ch, local, local_kind, PolicyDir::Inbound, service, peer, fresh_ticket, raw_ticket)?;
        gch.idem = idem_guard.take();
        Ok(gch)
    }

    /// 拒绝，带应用自己的原因（不能用 Link 保留的词）。
    pub fn reject(self, reason: &str) -> Result<(), GateError> {
        self.inner.reject(reason).map_err(|e| GateError::Transport(e.to_string()))
    }
}

/// 一条开着的通道（全双工独立半关字节流：`AsyncRead` / `AsyncWrite`），挂载实时新鲜度监控与派生会话生命周期树。
pub struct GateChannel {
    pub(crate) id: u64,
    pub(crate) gate: Arc<GateInner>,
    pub(crate) inner: Arc<Mutex<pa_link::Channel>>,
    pub(crate) guard: Arc<ChannelGuard>,
    pub(crate) service: ServiceId,
    pub(crate) peer: GatePeer,
    pub(crate) data: Vec<u8>,
    pub(crate) idem: Option<IdemHandle>,
    pub(crate) ticket_id: Option<String>,
    /// 本端读方向已收到对端干净的半关 EOF（独立于写方向，单向 EOF 不关闭双向通道或派生会话）。
    pub(crate) rd_eof: bool,
    /// 本端写方向已完成 `poll_shutdown`（仅当 `rd_eof && wr_closed` 双向均收口，或遇错误/`reset`/`Drop` 时才关闭生命周期）。
    pub(crate) wr_closed: bool,
}

impl GateChannel {
    pub fn service(&self) -> &ServiceId {
        &self.service
    }

    pub fn peer(&self) -> &GatePeer {
        &self.peer
    }

    /// 开通道的一方：ACCEPT 带的结果；接的一方：OPEN 带的参数。
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// 本通道对应的幂等句柄（仅入站带幂等令牌且未提前 `take` 的通道持有）。
    pub fn idem(&self) -> Option<&IdemHandle> {
        self.idem.as_ref()
    }

    /// 可变访问本通道对应的幂等句柄（如在读完请求体并核对哈希后标记 `mark_completed` / `mark_failed_before_start`）。
    pub fn idem_mut(&mut self) -> Option<&mut IdemHandle> {
        self.idem.as_mut()
    }

    /// 取出本通道持有的幂等句柄。
    pub fn take_idem_handle(&mut self) -> Option<IdemHandle> {
        self.idem.take()
    }

    /// 跨人带票通道关联的票据 ID。
    pub fn ticket_id(&self) -> Option<&str> {
        self.ticket_id.as_deref()
    }

    /// 本通道允许派生的最大权限上界（[`DerivedScope`]）。
    pub fn effective_scope(&self) -> DerivedScope {
        self.guard.effective_scope()
    }

    /// 本通道是否已被关闭或 RESET（含实时新鲜度监控触发、锁中毒 fail-closed）。
    pub fn is_closed(&self) -> bool {
        self.guard.is_closed() || self.gate.is_security_poisoned()
    }

    /// 若通道已关闭，返回关闭原因。
    pub fn close_reason(&self) -> Option<String> {
        if self.gate.is_security_poisoned() {
            return Some("poisoned".into());
        }
        self.guard.close_reason()
    }

    /// 异步等待本通道被关闭或 RESET，返回原因。
    pub async fn closed(&self) -> String {
        self.guard.closed().await
    }

    /// 获取底层 Link 会话估算的时钟偏差（`本地墙钟 - 对方墙钟`，毫秒）。
    pub fn peer_clock_offset_ms(&self) -> Option<i64> {
        self.inner.lock().ok().and_then(|ch| ch.peer_clock_offset_ms())
    }

    /// 在本通道下创建一个派生会话（严格校验权限收敛与每通道配额/速率限制；父关子必关，`docs/specs/gate-policy.md` §7.1）。
    pub fn derive(
        &self,
        kind: DerivedKind,
        scope: DerivedScope,
        on_close: Option<DerivedCloseHook>,
    ) -> Result<DerivedSession, DerivedError> {
        if self.is_closed() {
            return Err(DerivedError::ParentClosed);
        }
        self.guard.derive(kind, scope, on_close)
    }

    /// 按该派生种类的默认收敛权限创建派生会话。
    pub fn derive_default(&self, kind: DerivedKind, on_close: Option<DerivedCloseHook>) -> Result<DerivedSession, DerivedError> {
        let scope = kind.default_scope(&self.guard.effective_scope());
        self.derive(kind, scope, on_close)
    }

    /// 以 `reason` RESET 这条通道，并立即关闭其下全部派生会话。
    pub fn reset(&self, reason: &str) -> Result<(), GateError> {
        let res = match self.inner.lock() {
            Ok(ch) => ch.reset(reason).map_err(map_link),
            Err(_) => {
                tracing::error!(service = %self.service, "pa-gate: channel mutex poisoned during reset; failing closed");
                Err(GateError::Closed)
            }
        };
        self.guard.close_all(reason);
        self.gate.unregister_channel(self.id);
        res
    }
}

impl Drop for GateChannel {
    fn drop(&mut self) {
        self.guard.close_all("channel_dropped");
        self.gate.unregister_channel(self.id);
    }
}

impl std::fmt::Debug for GateChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GateChannel")
            .field("id", &self.id)
            .field("service", &self.service)
            .field("peer", &self.peer.cid)
            .field("closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

impl AsyncRead for GateChannel {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.is_closed() {
            let reason = this.close_reason().unwrap_or_else(|| "closed".into());
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionReset, reason)));
        }
        let before = buf.filled().len();
        let poll_res = {
            let Ok(mut ch) = this.inner.lock() else {
                tracing::error!(service = %this.service, "pa-gate: channel mutex poisoned on read; failing closed");
                this.guard.close_all("poisoned");
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionReset, "channel lock poisoned")));
            };
            Pin::new(&mut *ch).poll_read(cx, buf)
        };
        match &poll_res {
            Poll::Ready(Ok(())) if buf.filled().len() == before && buf.remaining() > 0 => {
                this.rd_eof = true;
                if this.wr_closed {
                    this.guard.close_all("channel_closed");
                    this.gate.unregister_channel(this.id);
                }
            }
            Poll::Ready(Err(e)) => {
                this.guard.close_all(&e.to_string());
                this.gate.unregister_channel(this.id);
            }
            _ => {}
        }
        poll_res
    }
}

impl AsyncWrite for GateChannel {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.is_closed() {
            let reason = this.close_reason().unwrap_or_else(|| "closed".into());
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionReset, reason)));
        }
        let poll_res = {
            let Ok(mut ch) = this.inner.lock() else {
                tracing::error!(service = %this.service, "pa-gate: channel mutex poisoned on write; failing closed");
                this.guard.close_all("poisoned");
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionReset, "channel lock poisoned")));
            };
            Pin::new(&mut *ch).poll_write(cx, buf)
        };
        if let Poll::Ready(Err(e)) = &poll_res {
            this.guard.close_all(&e.to_string());
            this.gate.unregister_channel(this.id);
        }
        poll_res
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.is_closed() {
            let reason = this.close_reason().unwrap_or_else(|| "closed".into());
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionReset, reason)));
        }
        let Ok(mut ch) = this.inner.lock() else {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionReset, "channel lock poisoned")));
        };
        Pin::new(&mut *ch).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.is_closed() {
            let reason = this.close_reason().unwrap_or_else(|| "closed".into());
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionReset, reason)));
        }
        let poll_res = {
            let Ok(mut ch) = this.inner.lock() else {
                this.guard.close_all("poisoned");
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionReset, "channel lock poisoned")));
            };
            Pin::new(&mut *ch).poll_shutdown(cx)
        };
        match &poll_res {
            Poll::Ready(Ok(())) => {
                this.wr_closed = true;
                if this.rd_eof {
                    this.guard.close_all("channel_closed");
                    this.gate.unregister_channel(this.id);
                }
            }
            Poll::Ready(Err(e)) => {
                this.guard.close_all(&e.to_string());
                this.gate.unregister_channel(this.id);
            }
            Poll::Pending => {}
        }
        poll_res
    }
}

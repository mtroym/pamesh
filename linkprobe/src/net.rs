//! 网卡分类与 `--bind-if` 解析（统一复用 `pa-netenv` 权威实现），以及 Hub 重连耗时诊断跟踪。

#[cfg(test)]
use std::net::IpAddr;

use pa_netenv::IfAddr;
pub use pa_netenv::{IfClass, classify_if, is_fake_ip_v4, pick_bind_if, usable_v4, validate_corp_if_allowlist};
use tokio::time::Instant;

use crate::track::ms_f;

/// `--bind-if` 的值解析（无白名单便捷入口，等价于 [`resolve_bind_if_with_allowlist`] 传入空白名单）。
pub fn resolve_bind_if(spec: Option<&str>) -> Result<Option<String>, String> {
    resolve_bind_if_with_allowlist(spec, &[], None)
}

/// 带企业隧道精确白名单与可选网卡快照的 `--bind-if` 解析（委托 [`pa_netenv::resolve_bind_if_with_allowlist`]）。
pub fn resolve_bind_if_with_allowlist(
    spec: Option<&str>,
    allowlist: &[String],
    addrs: Option<&[IfAddr]>,
) -> Result<Option<String>, String> {
    let resolved = pa_netenv::resolve_bind_if_with_allowlist(spec, allowlist, addrs)?;
    if spec.map(str::trim) == Some("auto")
        && let Some(ref n) = resolved
    {
        eprintln!("linkprobe: --bind-if auto 选了 {n}");
    }
    Ok(resolved)
}

/// Hub 信箱连接的断线→重连耗时追踪器（供 JSONL `hub_reconnect` / `tick` / `summary` 诊断输出）。
#[derive(Clone, Debug, Default)]
pub struct HubReconnectTracker {
    last_session: Option<u64>,
    down_since: Option<Instant>,
    pub reconnects: u64,
    pub last_reconnect_ms: Option<f64>,
    pub max_reconnect_ms: Option<f64>,
}

impl HubReconnectTracker {
    /// 用当前信箱连接会话号（`pa_client::mailbox::Client::current().map(|c| c.session)`）推进状态。
    /// 当完成一次断线重连（或会话号切换）时，返回本次重连耗时（毫秒）。
    pub fn observe(&mut self, current_session: Option<u64>, now: Instant) -> Option<f64> {
        match current_session {
            None => {
                if self.last_session.is_some() && self.down_since.is_none() {
                    self.down_since = Some(now);
                }
                None
            }
            Some(sid) => {
                if let Some(down_at) = self.down_since.take() {
                    let ms = ms_f(now.saturating_duration_since(down_at));
                    self.record(sid, ms);
                    Some(ms)
                } else if self.last_session.is_some_and(|prev| prev != sid) {
                    self.record(sid, 0.0);
                    Some(0.0)
                } else {
                    self.last_session = Some(sid);
                    None
                }
            }
        }
    }

    fn record(&mut self, sid: u64, ms: f64) {
        self.last_session = Some(sid);
        self.reconnects += 1;
        self.last_reconnect_ms = Some(ms);
        self.max_reconnect_ms = Some(self.max_reconnect_ms.map_or(ms, |m| m.max(ms)));
    }
}

#[cfg(test)]
mod tests;

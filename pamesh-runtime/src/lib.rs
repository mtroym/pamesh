//! 可嵌入的成员组网运行时（Layer 3.5）：为 `pamesh daemon` 与把组网嵌进自己进程的上层宿主应用
//! 提供唯一的权威运行时基元，消除重复的 Hub 连接、名册热追平与健康状态看守实现。
//!
//! # 契约边界
//! - 全 crate 禁用 `unsafe`（`#![forbid(unsafe_code)]`）、禁用 `.into_inner()` 与 `.unwrap()`；
//! - 严禁直接依赖 `pa-link` 或 `pa-hub`，一切信令、名册事件翻译与人员目录更新均经 `pa-gate` / `pa-e2e` / `pa-client` / `pa-proto`；
//! - 访问令牌通过 `pa_client::Token` 传递，绝不写入错误字符串、日志或状态快照；
//! - 内部状态锁遇中毒一律 fail-closed，立即停止事件喂入并将受保护视图切入不可用态。
//! - Hub 上线 / 掉线、名册状态切换只在翻转时各记一条 info 日志（事件泵、热追平泵每个事件、每次轮询都会看，
//!   不翻转的不记），宿主在 info 级别就能看到网络层的状态变化。热追平泵起来时另记一条当时的名册状态：起泵前的首屏同步
//!   不算翻转，不记这条的话一切正常时日志里看不到名册状态。字段只有标识（hub id、区域、路径名、网络 id）、原因、关闭码
//!   和名册状态（状态、挂载、头序号、冻结原因），不含令牌、URL 和对面发来的错误原文。

#![forbid(unsafe_code)]

pub mod events;
pub mod hub_link;
pub mod live_roster;
pub mod watch;

#[cfg(test)]
#[path = "log_capture_tests.rs"]
mod log_capture;

/// 过滤终端输出、日志及状态快照中的控制字符与双向隔离控制符，防止终端或前端注入。
pub fn sanitize_display(raw: &str) -> String {
    raw.chars()
        .filter(|&c| {
            c == '\t'
                || (!c.is_control()
                    && !matches!(
                        c,
                        '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}' | '\u{2066}'..='\u{2069}' | '\u{feff}'
                    ))
        })
        .collect()
}

/// 判断 Hub URL 是否为 RFC 6761 `.invalid` 占位域名（如回环隧道或仅本地测试使用的占位宣称地址）。
pub fn is_placeholder_url(addr: &str) -> bool {
    let lower = addr.trim().to_ascii_lowercase();
    let rest = lower.strip_prefix("wss://").or_else(|| lower.strip_prefix("ws://")).unwrap_or(&lower);
    let authority = rest.split('/').next().unwrap_or("");
    let host = authority.split('@').next().unwrap_or("");
    let host_no_port =
        if let Some(b) = host.strip_prefix('[') { b.split(']').next().unwrap_or("") } else { host.split(':').next().unwrap_or("") };
    host_no_port == "invalid" || host_no_port.ends_with(".invalid")
}

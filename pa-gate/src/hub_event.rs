//! 信箱客户端事件 → 共享名册的连接事件。所有宿主（守护进程、命令行、网页网关这类上层应用，linkprobe，本 crate
//! 测试用的名册泵）共用这一份翻译：拿到 `pa-client` 的 [`ClientEvent`] 就交给 [`hub_link_event`]，结果原样喂
//! [`pa_e2e::SharedRoster::on_hub_event`]（共享名册还没建好时记进 [`pa_e2e::HubLinkLog`]）。welcome、`Up`、`Down` 谁先谁后、
//! 哪一段会话算数，全部由 `pa-e2e` 按会话号处理，宿主不要自己判断（`docs/specs/e2e.md` §4.1）。

use pa_client::conn::Event as ConnEvent;
use pa_client::mailbox::{ClientEvent, Note, Welcome};
use pa_e2e::HubLinkEvent;

/// 和共享名册有关的事件翻成 [`HubLinkEvent`]：各段会话的 welcome、连接层的 `Up` / `Down` / `AllFailed`、`cursor_ahead`；
/// 别的（探测、信令丢弃之类）返回 `None`。
pub fn hub_link_event(ev: &ClientEvent) -> Option<HubLinkEvent> {
    match ev {
        ClientEvent::Welcome(w) => Some(hub_welcome_event(w)),
        ClientEvent::Conn(ConnEvent::Up { session, .. }) => Some(HubLinkEvent::Up { session: *session }),
        ClientEvent::Conn(ConnEvent::Down { session, .. }) => Some(HubLinkEvent::Down { session: *session }),
        ClientEvent::Conn(ConnEvent::AllFailed) => Some(HubLinkEvent::AllFailed),
        ClientEvent::Note(Note::CursorAhead { conv, .. }) => Some(HubLinkEvent::CursorAhead { conv: conv.clone() }),
        _ => None,
    }
}

/// 一个 welcome 翻成 [`HubLinkEvent::Welcome`]（宿主先单独等到首个 welcome、再进事件循环的，用它喂那一个）。
pub fn hub_welcome_event(w: &Welcome) -> HubLinkEvent {
    HubLinkEvent::Welcome { session: w.session, heads: w.heads.clone() }
}

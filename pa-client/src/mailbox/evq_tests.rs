//! 事件队列满了，会话生命周期事件（welcome、`Up`、`Down`、`AllFailed`）照样按会话、按先后送到，
//! 被丢的只有普通事件。

use tokio::sync::mpsc;

use super::{EventOut, is_lifecycle};
use crate::conn::{Cause, Event, Segment, Why};
use crate::mailbox::{ClientEvent, Note, Welcome};

fn welcome(session: u64) -> ClientEvent {
    ClientEvent::Welcome(Welcome { session, path: "p".into(), last_cseq: 0, heads: None, caps: None })
}

fn up(session: u64) -> ClientEvent {
    ClientEvent::Conn(Event::Up { why: Why::Drop, fallback: false, path: "p".into(), colo: String::new(), session })
}

fn down(session: u64) -> ClientEvent {
    let segment = Segment {
        session,
        path: "p".into(),
        colo: String::new(),
        start_ms: 0,
        connect_ms: 0.0,
        dur_s: 0.0,
        cause: Cause::Closed,
        err: None,
        close_code: None,
        close_reason: None,
        pings: 0,
        rtt_p50: 0.0,
        rtt_p95: 0.0,
        rtt_max: 0.0,
    };
    ClientEvent::Conn(Event::Down { session, segment })
}

fn note() -> ClientEvent {
    ClientEvent::Note(Note::InboxClosed)
}

/// 生命周期事件写成 `W1` / `U1` / `D1` / `F`，普通事件写成 `n`。
fn tag(e: &ClientEvent) -> String {
    match e {
        ClientEvent::Welcome(w) => format!("W{}", w.session),
        ClientEvent::Conn(Event::Up { session, .. }) => format!("U{session}"),
        ClientEvent::Conn(Event::Down { session, .. }) => format!("D{session}"),
        ClientEvent::Conn(Event::AllFailed) => "F".into(),
        _ => "n".into(),
    }
}

fn drain(rx: &mut mpsc::Receiver<ClientEvent>, out: &mut EventOut, got: &mut Vec<String>) {
    loop {
        out.flush();
        match rx.try_recv() {
            Ok(e) => got.push(tag(&e)),
            Err(_) if !out.backlogged() => return,
            Err(_) => unreachable!("队列空了还有积压没补发"),
        }
    }
}

fn cursor_ahead() -> ClientEvent {
    ClientEvent::Note(Note::CursorAhead { conv: "sys/roster".into(), had: 5, hub_last_seq: 3 })
}

fn hub_lost() -> ClientEvent {
    ClientEvent::Note(Note::HubLost { lost_from: 3, lost_to: 4, n: 2 })
}

#[test]
fn lifecycle_kinds() {
    assert!(is_lifecycle(&welcome(1)) && is_lifecycle(&up(1)) && is_lifecycle(&down(1)));
    assert!(is_lifecycle(&ClientEvent::Conn(Event::AllFailed)));
    assert!(is_lifecycle(&cursor_ahead()) && is_lifecycle(&hub_lost()), "CursorAhead、HubLost 要按生命周期事件处理");
    assert!(!is_lifecycle(&note()));
}

/// 队列满时 `CursorAhead`、`HubLost` 和生命周期事件一样进积压、按先后补发，普通事件照样丢。修之前这两种算普通
/// 事件：丢了 `CursorAhead` 名册不开始影子重放（查不到在线回滚），丢了 `HubLost` 上层不标记名册过期。
#[test]
fn full_queue_keeps_cursor_ahead_and_hub_lost() {
    let (tx, mut rx) = mpsc::channel(1);
    let mut out = EventOut::new(tx);
    assert_eq!(out.emit(note()), 0);
    let mut drops = 0;
    for e in [cursor_ahead(), note(), hub_lost(), up(2)] {
        drops += out.emit(e);
    }
    assert_eq!(drops, 1, "只丢普通事件");
    let mut got = Vec::new();
    loop {
        out.flush();
        match rx.try_recv() {
            Ok(ClientEvent::Note(Note::CursorAhead { .. })) => got.push("CA".to_owned()),
            Ok(ClientEvent::Note(Note::HubLost { .. })) => got.push("HL".to_owned()),
            Ok(e) => got.push(tag(&e)),
            Err(_) if !out.backlogged() => break,
            Err(_) => unreachable!("队列空了还有积压没补发"),
        }
    }
    assert_eq!(got, ["n", "CA", "HL", "U2"]);
}

/// 队列（2 格）被普通事件占满：切换（新 welcome、新 `Up`、旧 `Down`）、failover（新 welcome、旧 `Down`、新 `Up`）、
/// 全部连不上，每个生命周期事件都按原来的先后送到；积压期间来的普通事件丢掉、不插队。修之前（直接 `try_send`）这些全丢。
#[test]
fn full_queue_keeps_lifecycle_in_order() {
    let (tx, mut rx) = mpsc::channel(2);
    let mut out = EventOut::new(tx);
    let mut drops = 0;
    drops += out.emit(note());
    drops += out.emit(note());
    assert_eq!(drops, 0);
    for e in [welcome(2), up(2), note(), down(1), welcome(3), note(), down(2), up(3), ClientEvent::Conn(Event::AllFailed)] {
        drops += out.emit(e);
    }
    assert_eq!(drops, 2, "只丢普通事件");
    assert!(out.backlogged());
    let mut got = Vec::new();
    drain(&mut rx, &mut out, &mut got);
    assert_eq!(got, ["n", "n", "W2", "U2", "D1", "W3", "D2", "U3", "F"]);
    // 积压补完以后普通事件照常送
    assert_eq!(out.emit(note()), 0);
    assert_eq!(rx.try_recv().map(|e| tag(&e)).ok().as_deref(), Some("n"));
}

/// 积压到上限才丢最老的（上层一直不读）；上层丢掉接收端以后积压清空、什么都不送。
#[test]
fn backlog_cap_drops_oldest_and_closed_clears() {
    let (tx, mut rx) = mpsc::channel(1);
    let mut out = EventOut::with_cap(tx, 2);
    assert_eq!(out.emit(note()), 0);
    assert_eq!(out.emit(welcome(1)), 0);
    assert_eq!(out.emit(up(1)), 0);
    assert_eq!(out.emit(down(1)), 1, "超过上限丢一条");
    let mut got = Vec::new();
    drain(&mut rx, &mut out, &mut got);
    assert_eq!(got, ["n", "U1", "D1"], "丢的是最老的 W1");
    drop(rx);
    assert_eq!(out.emit(up(2)), 1);
    assert!(!out.backlogged(), "接收端没了，不积压");
}

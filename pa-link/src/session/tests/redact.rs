//! `LinkEvent`、`WriteOut` 的 Debug 不打出 `cand` 里的 `pk`（`pk` 派生这次升级
//! 尝试的 `psk` / `hk`）。帧和事件都从真的 `Core` 里取（`send_ctrl` → `writer_next` → `ctrl_written` → `take_events`），
//! 不手搓：手搓的帧 `pt` 里要是没放 JSON，`pt` 漏不漏就测不出来。

use super::*;
use crate::types::AttemptId;
use crate::wire::json::{CandKind, Ctrl};

fn has(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[tokio::test(start_paused = true)]
async fn debug_of_ctrl_frame_and_event_hides_cand_pk() {
    let mut d = Duo::new();
    let pk = [0xa7u8; 32];
    let pk_hex = hex::encode(pk);
    let json = Ctrl::cand_json(AttemptId([3; 8]), &pk, &[(CandKind::Host, "192.0.2.1:4433".parse().unwrap())], None);
    assert!(has(&json, pk_hex.as_bytes()), "cand 的 JSON 里就是 pk 的十六进制");
    assert!(d.a.send_ctrl(json.clone()));
    let (ra, rb) = d.r[0];
    assert_eq!(d.a.send_route(), Some(ra));
    let mut written = None;
    for _ in 0..64 {
        let out = d.a.writer_next(ra, Instant::now(), 0);
        let dbg = format!("{out:?} {out:#?}");
        match out {
            WriteOut::Frame { pt, ctrl: Some(c), .. } => {
                assert!(has(&pt, pk_hex.as_bytes()), "这一帧的明文里带着 pk：测试有意义");
                assert_eq!(c, json);
                assert!(!dbg.contains(&pk_hex), "WriteOut 的 Debug 漏了 pk：{dbg}");
                assert!(dbg.contains(&format!("<{} bytes>", json.len())), "{dbg}");
                Duo::feed(&mut d.b, rb, &[pt]);
                written = Some(c);
                break;
            }
            WriteOut::Frame { pt, .. } => Duo::feed(&mut d.b, rb, &[pt]),
            _ => panic!("写协程没取到 CTRL 帧：{dbg}"),
        }
    }
    d.a.ctrl_written(written.expect("CTRL 帧写出"));
    let events = d.a.take_events();
    assert!(events.iter().any(|e| matches!(e, LinkEvent::CtrlWritten(j) if *j == json)), "报了 CtrlWritten");
    let dbg = format!("{events:?} {events:#?}");
    assert!(!dbg.contains(&pk_hex), "LinkEvent 的 Debug 漏了 pk：{dbg}");
    assert!(dbg.contains("CtrlWritten"), "{dbg}");
    // 对方收到的 `cand` 走 `Ctrl` 的 Debug（早就脱敏），连同事件一起再核一遍
    d.settle();
    let got = d.b.take_events();
    assert!(got.iter().any(|e| matches!(e, LinkEvent::Ctrl(Ctrl::Cand { .. }))), "{got:?}");
    let dbg = format!("{got:?}");
    assert!(!dbg.contains(&pk_hex) && dbg.contains("<redacted>"), "{dbg}");
}

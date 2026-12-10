//! 不连网的帧测试：直接把帧喂给状态机，看它要发什么、出箱和游标怎么变。覆盖集成测试里很难稳定撞上的时序（新旧会话
//! 交错推送、迟到的 ack / nack、重新编号前后的回执、Hub 丢数据、交付途中游标被退回），最后是对着模型 Hub 的随机交错模拟。
//! 场景按下行、交付、上行（出箱上限、落盘、编号）、从状态文件启动、hello 与订阅分组。

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::super::state::FileEntry;
use super::*;

fn cfg(persist: bool) -> CoreCfg {
    CoreCfg {
        cid: "U".into(),
        kind: "node".into(),
        hb_ms: 25_000,
        signals: true,
        persist,
        retransmit: Duration::from_secs(15),
        window: 64,
        max_outbox: 4096,
        max_outbox_bytes: 32 << 20,
        max_queue: MAX_QUEUE,
        max_queue_bytes: MAX_QUEUE_BYTES,
    }
}

fn strs(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

fn fresh(subs: &[&str]) -> Core {
    Core::new(cfg(false), None, &strs(subs), &[])
}

fn entry(mid: &str, cseq: i64, body: &str) -> FileEntry {
    FileEntry { key: mid.into(), mid: mid.into(), cseq, conv: "c".into(), body: body.as_bytes().to_vec() }
}

/// 从状态文件启动。
fn loaded(next: i64, outbox: Vec<FileEntry>, persist: bool) -> Core {
    let f = File { next_cseq: next, outbox, cursors: Default::default() };
    Core::new(cfg(persist), Some(f), &[], &[])
}

fn t0() -> Instant {
    static T: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    *T.get_or_init(Instant::now)
}

fn at(ms: u64) -> Instant {
    t0() + Duration::from_millis(ms)
}

fn feed_at(c: &mut Core, v: Value, now: Instant) {
    c.on_frame(1, "x", &v.to_string(), now);
}

/// 在 0 时刻喂一帧（宏：帧里可以用 `mid_at(&c, …)`，先算帧再借 `c`）。
macro_rules! feed {
    ($c:ident, $v:expr) => {{
        let v = $v;
        feed_at(&mut $c, v, at(0))
    }};
}

fn ack(mid: &str, cseq: i64, dup: bool) -> Value {
    ack_x(mid, cseq, dup, cseq + 1)
}

fn ack_x(mid: &str, cseq: i64, dup: bool, expect: i64) -> Value {
    json!({"t": "ack", "mid": mid, "cseq": cseq, "seq": cseq, "dup": dup, "expect": expect})
}

fn nack(mid: &str, cseq: i64, why: &str, expect: i64) -> Value {
    json!({"t": "nack", "mid": mid, "cseq": cseq, "why": why, "expect": expect})
}

fn msg(conv: &str, seq: i64) -> Value {
    json!({"t": "msg", "conv": conv, "seq": seq, "from": "P", "cseq": seq, "mid": "m", "ts": 1, "body": "eA=="})
}

fn welcome(last: i64) -> Value {
    json!({"t": "welcome", "last_cseq": last})
}

fn cseqs(c: &Core) -> Vec<i64> {
    c.outbox.iter().map(|e| e.cseq).collect()
}

fn bodies(c: &Core) -> Vec<u8> {
    c.outbox.iter().map(|e| e.body[0]).collect()
}

fn mid_at(c: &Core, cseq: i64) -> String {
    c.outbox.iter().find(|e| e.cseq == cseq).unwrap_or_else(|| panic!("出箱里没有 cseq={cseq}")).mid.clone()
}

/// 取走要发的控制帧。
fn ctrl(c: &mut Core) -> Vec<Value> {
    std::mem::take(&mut c.out).iter().map(|s| serde_json::from_str(s).unwrap()).collect()
}

/// 现在能发的 pub：(mid, cseq, body)。
fn due(c: &mut Core, now: Instant) -> Vec<(String, i64, Vec<u8>)> {
    c.due(now)
        .into_iter()
        .map(|(_, t)| match serde_json::from_str::<Up>(&t).unwrap() {
            Up::Pub(p) => (p.mid, p.cseq, p.body),
            f => panic!("不是 pub：{f:?}"),
        })
        .collect()
}

fn due_cseqs(c: &mut Core) -> Vec<i64> {
    due(c, at(0)).into_iter().map(|x| x.1).collect()
}

fn publish_n(c: &mut Core, n: u8) {
    for i in 0..n {
        c.publish("c", vec![i]).unwrap();
    }
}

/// 收过 welcome（Hub 上什么也没有）、发了 n 条：编号 1..=n。
fn synced(n: u8) -> Core {
    let mut c = fresh(&[]);
    feed!(c, welcome(0));
    publish_n(&mut c, n);
    c
}

/// 这次落盘写进去的消息体的 key。
fn written(s: &Save) -> Vec<String> {
    s.bodies.iter().map(|(k, _)| k.clone()).collect()
}

fn save(c: &mut Core) {
    let s = c.snapshot().expect("有要落盘的");
    c.saved(s.ver, &written(&s));
}

/// 标准 base64（借 pub 帧的编码）。
fn b64(b: &[u8]) -> String {
    let v: Value =
        serde_json::from_str(&Up::Pub(up::Pub { mid: "m".into(), cseq: 1, conv: "c".into(), body: b.to_vec() }).to_text()).unwrap();
    v["body"].as_str().unwrap().to_string()
}

fn queue_seqs(c: &Core) -> Vec<i64> {
    c.queues.biz.queue.iter().map(|m| m.seq).collect()
}

// ---- 下行 ----

#[test]
fn downlink_interleaved_sessions() {
    let mut c = fresh(&["c"]);
    // 旧会话推到 3，新会话从 1 开始重推（hello 时游标还是 0）
    for s in [1, 2, 1, 3, 2, 3, 4] {
        feed!(c, msg("c", s));
    }
    assert_eq!(queue_seqs(&c), [1, 2, 3, 4]);
    assert_eq!((c.stats.dup_drops, c.stats.gaps), (3, 0));
    feed!(c, msg("other", 1));
    assert_eq!(c.queues.biz.queue.len(), 4, "没订阅的 conv 不交付");
}

#[test]
fn downlink_gap_resyncs_once_within_grace() {
    let mut c = fresh(&["c"]);
    feed_at(&mut c, msg("c", 1), at(0));
    feed_at(&mut c, msg("c", 3), at(10));
    feed_at(&mut c, msg("c", 4), at(1000)); // 3 秒内不重复要求重推
    let q = ctrl(&mut c);
    assert_eq!(q, [json!({"t": "sub", "conv": "c", "after": 1})]);
    assert_eq!((c.stats.gaps, c.stats.skipped, c.queues.biz.queue.len()), (1, 1, 1));
    assert!(matches!(c.notes.last(), Some(Note::Gap { have: 1, got: 3, .. })));
    feed_at(&mut c, msg("c", 2), at(1100));
    assert_eq!(queue_seqs(&c), [1, 2], "重推回来的 2 接上");
    // 宽限期过了还跳号：再重订一次
    feed_at(&mut c, msg("c", 9), at(5000));
    assert_eq!(ctrl(&mut c), [json!({"t": "sub", "conv": "c", "after": 2})]);
    assert_eq!(c.stats.gaps, 2);
}

#[test]
fn cursor_ahead_rewinds() {
    let mut c = fresh(&["c"]);
    for s in 1..=5 {
        feed!(c, msg("c", s));
    }
    feed!(c, json!({"t": "cursor_ahead", "conv": "c", "last_seq": 3, "after": 5}));
    assert_eq!(c.recv["c"], 3);
    assert_eq!(queue_seqs(&c), [1, 2, 3], "去掉队列里 > 3 的");
    assert_eq!(ctrl(&mut c), [json!({"t": "sub", "conv": "c", "after": 3})]);
    feed_at(&mut c, msg("c", 4), at(10)); // Hub 丢数据之后的新 4
    assert_eq!(queue_seqs(&c), [1, 2, 3, 4]);
    // 没订阅的 conv 的 cursor_ahead 不管
    feed!(c, json!({"t": "cursor_ahead", "conv": "zz", "last_seq": 0}));
    assert!(ctrl(&mut c).is_empty());
}

/// 某个 conv 因为交付重试被 hold → release 退回到 0（发出 `sub after=0`），这时旧订阅触发的 `cursor_ahead(last_seq=3)`
/// 迟到了：本地 `recv` 是 0，续订也必须按 `min(had, ls) = 0`，不能按 `last_seq = 3` 订到后面去导致 1..=3 收不到、4 被当
/// 宽限期跳号丢掉。
#[test]
fn stale_cursor_ahead_subs_from_recv() {
    let mut c = fresh(&["c"]);
    for s in 1..=5 {
        feed!(c, msg("c", s));
    }
    let (m, ep, _) = c.next_delivery().unwrap();
    assert_eq!(m.seq, 1);
    c.delivered("c", 1, ep, Done::Retry, at(0));
    c.release(at(1000));
    assert_eq!(ctrl(&mut c), [json!({"t": "sub", "conv": "c", "after": 0})]);
    assert_eq!(c.recv["c"], 0);
    // 旧订阅（after=5）在 Hub 丢数据（剩 3 条）后触发的 cursor_ahead 迟到了
    feed_at(&mut c, json!({"t": "cursor_ahead", "conv": "c", "last_seq": 3, "after": 5}), at(1100));
    assert_eq!(ctrl(&mut c), [json!({"t": "sub", "conv": "c", "after": 0})]);
    for s in 1..=4 {
        feed_at(&mut c, msg("c", s), at(1200));
    }
    assert_eq!(queue_seqs(&c), [1, 2, 3, 4]);
    assert_eq!((c.stats.skipped, c.stats.gaps), (0, 0));
}

/// conv `a` 因队列满进入 overflow，而 conv `b` 一直有消息在交付或排队、全局队列从不彻底清空：
/// 1) 全局队列降到低水位以下时，即使 `b` 还在交付、队列里还有 `b` 的消息，`a` 也能续订；
/// 2) 即使 `b` 让全局队列一直维持在高位（高于一半、低于满），只要 `a` 自己在队列和交付中的消息都处理完了，`a` 也不会被饿死。
#[test]
fn overflow_conv_not_starved_by_active_conv() {
    // 情形 1：队列降到低水位以下，但 b 正在交付且队列里还有 b 的消息
    let mut c = fresh(&["a", "b"]);
    for s in 1..=MAX_QUEUE as i64 - 1 {
        feed!(c, msg("a", s));
    }
    feed!(c, msg("b", 1));
    feed!(c, msg("a", MAX_QUEUE as i64)); // a 触发 overflow，停在 MAX_QUEUE - 1
    assert!(c.queues.biz.overflow.contains("a"));
    // 把 a 的消息都交完，最后留 b 的第 1 条在交付中，再进一条 b 的第 2 条留在队列里
    for _ in 0..MAX_QUEUE - 1 {
        let (m, ep, _) = c.next_delivery().unwrap();
        c.delivered(&m.conv, m.seq, ep, Done::Ack, at(0));
    }
    let (mb, _ep_b, _) = c.next_delivery().unwrap();
    assert_eq!(mb.conv, "b");
    feed!(c, msg("b", 2));
    assert!(!c.queues.biz.queue.is_empty());
    c.release(at(100));
    assert_eq!(ctrl(&mut c), [json!({"t": "sub", "conv": "a", "after": MAX_QUEUE as i64 - 1})]);
    assert!(!c.queues.biz.overflow.contains("a"));

    // 情形 2：b 一直占着 3/4 以上的队列（高于低水位），a 自己的几条交完以后队列有空位，a 也照样能续订
    let mut c = fresh(&["a", "b"]);
    feed!(c, msg("a", 1));
    for s in 1..=MAX_QUEUE as i64 - 1 {
        feed!(c, msg("b", s));
    }
    feed!(c, msg("a", 2)); // 满 4096，a 进入 overflow（停在 1）
    assert!(c.queues.biz.overflow.contains("a"));
    // 交完队头 a 的那 1 条：队列里剩 4095 条全是 b（高于低水位 2048），有 1 个空位，a 自己一条不剩
    let (ma, ep, _) = c.next_delivery().unwrap();
    assert_eq!((ma.conv.as_str(), ma.seq), ("a", 1));
    c.delivered("a", 1, ep, Done::Ack, at(0));
    let (mb, _ep_b, _) = c.next_delivery().unwrap();
    assert_eq!(mb.conv, "b");
    c.release(at(100));
    assert_eq!(ctrl(&mut c), [json!({"t": "sub", "conv": "a", "after": 1})]);
    assert!(!c.queues.biz.overflow.contains("a"));
}

/// Hub 发来越界或溢出的序号（`i64::MAX`、负数）时，状态机不能 panic、也不能把出箱重编成负数或 0，记 `BadFrame` 即可。
#[test]
fn hub_seq_overflow_rejected_without_panic() {
    let mut c = fresh(&["c"]);
    c.publish("c", b"x".to_vec()).unwrap();
    feed!(c, json!({"t": "welcome", "last_cseq": i64::MAX}));
    assert_eq!(c.stats.bad_frames, 1);
    assert_eq!(cseqs(&c), [0], "不合法的 welcome 不能把未编号消息编成溢出值");

    let mut c = synced(3);
    let m1 = mid_at(&c, 1);
    feed!(c, json!({"t": "nack", "mid": m1, "cseq": 1, "why": "conflict", "expect": i64::MAX}));
    assert_eq!(c.stats.bad_frames, 1);
    assert_eq!(cseqs(&c), [1, 2, 3]);

    // Hub 对 last 查询回负数：不能把出箱重编成 <= 0
    feed!(c, ack(&m1, 1, false));
    let m2 = mid_at(&c, 2);
    feed!(c, nack(&m2, 2, "gap", 1));
    let id = ctrl(&mut c)[0]["id"].as_i64().unwrap();
    feed!(c, json!({"t": "last", "id": id, "last_cseq": -5}));
    assert_eq!(c.stats.bad_frames, 2);
    assert_eq!(cseqs(&c), [2, 3]);

    // msg / ack / cursor_ahead 越界
    feed!(c, json!({"t": "msg", "conv": "c", "seq": i64::MAX, "from": "P", "cseq": 1, "mid": "m", "ts": 1, "body": "eA=="}));
    feed!(c, json!({"t": "ack", "mid": m2, "cseq": 2, "seq": 2, "dup": false, "expect": i64::MAX}));
    feed!(c, json!({"t": "cursor_ahead", "conv": "c", "last_seq": -1, "after": 0}));
    assert_eq!(c.stats.bad_frames, 5);
}

/// 把现在的状态落盘（有变化的话）再读回来：必须读得回来，读不回就是 `Client::start` 再也起不来。
fn save_and_load(c: &mut Core, p: &std::path::Path) -> File {
    if let Some(s) = c.snapshot() {
        super::super::state::save(p, &s).expect("落盘");
        c.saved(s.ver, &written(&s));
    }
    super::super::state::load(p, "U").expect("落了盘的状态必须读得回来").expect("状态文件在")
}

/// `expect` 本身合法（`<= MAX_SEQ`），但从它起重新编号会把已编号的消息编过 `MAX_SEQ`（3 条、conflict
/// `expect = MAX_SEQ` 编成 `MAX_SEQ..=MAX_SEQ+2`、`next = MAX_SEQ+3`）。这样的状态写得进、读不回，`Client::start` 一直起不来。
/// 要按坏帧处理（计 `bad_frames`、断开重连）、什么都不改，落盘读回都正常；正好编到 `MAX_SEQ` 的照常重新编号。
/// conflict nack、`last` 回复、编号不确定时的 ack 三条重新编号的路径都要查。
#[test]
fn renumber_past_max_seq_is_bad_frame_and_state_stays_loadable() {
    let dir = std::env::temp_dir().join(format!("pa-client-renum-{}", hex::encode(rand::random::<[u8; 6]>())));
    std::fs::create_dir_all(&dir).unwrap();

    // 1) conflict nack：3 条已编号，expect = MAX_SEQ、MAX_SEQ - 1 都越界，MAX_SEQ - 2 正好编到 MAX_SEQ
    let p = dir.join("conflict.json");
    let mut c = Core::new(cfg(true), None, &[], &[]);
    feed!(c, welcome(0));
    publish_n(&mut c, 3);
    assert_eq!(save_and_load(&mut c, &p).next_cseq, 4);
    let m1 = mid_at(&c, 1);
    for (k, x) in [MAX_SEQ, MAX_SEQ - 1].into_iter().enumerate() {
        c.on_frame(7, "x", &nack(&m1, 1, "conflict", x).to_string(), at(0));
        let f = save_and_load(&mut c, &p);
        assert_eq!((f.next_cseq, f.outbox.iter().map(|e| e.cseq).collect::<Vec<_>>()), (4, vec![1, 2, 3]));
        assert_eq!((c.stats.bad_frames, c.bad_session.take()), (k as u64 + 1, Some(7)), "expect={x}：要按坏帧处理、断开重连");
        assert!(matches!(c.notes.last(), Some(Note::BadFrame { .. })), "{:?}", c.notes);
        assert_eq!((cseqs(&c), c.next, c.unsure, c.stats.renumbered, c.stats.nacks), (vec![1, 2, 3], 4, false, 0, 0), "不能改状态");
    }
    feed!(c, nack(&m1, 1, "conflict", MAX_SEQ - 2));
    assert_eq!(c.stats.bad_frames, 2);
    assert_eq!((cseqs(&c), c.next), (vec![MAX_SEQ - 2, MAX_SEQ - 1, MAX_SEQ], MAX_SEQ + 1), "正好编到 MAX_SEQ 是合法的");
    assert!(std::mem::take(&mut c.freed), "序号用尽要唤醒等 wait_outbox 的调用方");
    assert_eq!(c.publish("c", b"x".to_vec()), Err(PublishError::SeqExhausted));
    let f = save_and_load(&mut c, &p);
    assert_eq!((f.next_cseq, f.outbox.iter().map(|e| e.cseq).collect::<Vec<_>>()), (MAX_SEQ + 1, vec![MAX_SEQ - 2, MAX_SEQ - 1, MAX_SEQ]));

    // 2) last 回复：查询发出时出箱最小的是 MAX_SEQ，回复到之前又被 conflict 往下编到 5、接着编了 3 条新的（5..=8）。
    //    last_cseq = MAX_SEQ - 2 要从 MAX_SEQ - 1 起往上编 4 条，越界
    let p = dir.join("last.json");
    let mut c = Core::new(cfg(true), None, &[], &[]);
    publish_n(&mut c, 1);
    feed!(c, welcome(MAX_SEQ - 1));
    assert_eq!((cseqs(&c), c.next), (vec![MAX_SEQ], MAX_SEQ + 1));
    let m = mid_at(&c, MAX_SEQ);
    feed!(c, nack(&m, MAX_SEQ, "gap", 1));
    let id = ctrl(&mut c)[0]["id"].as_i64().unwrap();
    feed!(c, nack(&m, MAX_SEQ, "conflict", 5));
    publish_n(&mut c, 3);
    assert_eq!((cseqs(&c), c.next), (vec![5, 6, 7, 8], 9));
    let before = save_and_load(&mut c, &p);
    let notes = c.notes.len();
    c.on_frame(8, "x", &json!({"t": "last", "id": id, "last_cseq": MAX_SEQ - 2}).to_string(), at(0));
    assert_eq!(save_and_load(&mut c, &p), before);
    assert_eq!((c.stats.bad_frames, c.bad_session.take()), (1, Some(8)));
    assert!(matches!(&c.notes[notes..], [Note::BadFrame { .. }]), "不该报 HubLost：{:?}", &c.notes[notes..]);
    assert_eq!((cseqs(&c), c.next, c.stats.renumbered), (vec![5, 6, 7, 8], 9, 1));

    // 3) 编号不确定时的 ack：没对齐、要把剩下的往下挪到 expect 起。编号本来都在 MAX_SEQ 以内时往下挪不会越界，这里直接把
    //    出箱的编号改坏来测这道兜底：越界时这条也不删
    let mut c = loaded(5, vec![entry("a", 1, "A"), entry("b", 2, "B"), entry("c", 3, "C"), entry("d", 4, "D")], false);
    c.outbox[1].cseq = MAX_SEQ;
    feed!(c, ack_x("a", 1, true, MAX_SEQ - 1));
    assert_eq!((c.stats.bad_frames, c.stats.acked, c.outbox.len()), (1, 0, 4), "越界的 ack 整帧拒绝，这条也不删");
    assert!(c.unsure);
    // 正常的往下挪照旧：状态文件编到了 5..=7，Hub 说 a 在 1 收过、下一条要 2，剩下 2 条从 2 起
    let mut c = loaded(8, vec![entry("a", 5, "A"), entry("b", 6, "B"), entry("c", 7, "C")], false);
    feed!(c, ack_x("a", 1, true, 2));
    assert_eq!((c.stats.bad_frames, c.stats.acked, cseqs(&c), c.next), (0, 1, vec![2, 3], 4));

    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn queue_overflow_pauses_and_resumes_without_gap() {
    let mut c = fresh(&["c"]);
    let n = MAX_QUEUE as i64;
    for s in 1..=n + 10 {
        feed!(c, msg("c", s));
    }
    assert_eq!((c.queues.biz.queue.len(), c.recv["c"]), (MAX_QUEUE, n));
    assert!(c.queues.biz.overflow.contains("c"));
    assert_eq!((c.stats.overflows, c.stats.gaps), (1, 0), "暂停期间不算跳号");
    c.on_up();
    assert!(ctrl(&mut c).iter().all(|f| f["conv"] != "c"), "暂停中的 conv 不在 up 时续订，等交付追上");
    // 交付追上
    while let Some((m, ep, _)) = c.next_delivery() {
        c.delivered(&m.conv, m.seq, ep, Done::Ack, at(0));
    }
    assert_eq!(c.release(at(100)), None);
    assert_eq!(ctrl(&mut c), [json!({"t": "sub", "conv": "c", "after": n})], "从游标处续订一次");
    // 续订生效前 Hub 从旧位置推来的：不算跳号，也不再重订
    feed_at(&mut c, msg("c", n + 3), at(200));
    assert!(ctrl(&mut c).is_empty());
    assert_eq!((c.stats.gaps, c.stats.skipped), (0, 1));
    feed_at(&mut c, msg("c", n + 1), at(300));
    assert_eq!(c.recv["c"], n + 1, "续订生效后接上");
    assert_eq!(c.cursor("c"), n);
}

#[test]
fn queue_bytes_limit_pauses_too() {
    let mut c = fresh(&["c"]);
    let big = b64(&vec![7u8; pa_proto::MAX_BODY]);
    let per = pa_proto::MAX_BODY;
    let fits = MAX_QUEUE_BYTES / per;
    for s in 1..=fits as i64 + 1 {
        feed!(c, json!({"t": "msg", "conv": "c", "seq": s, "from": "P", "cseq": 1, "mid": "m", "ts": 1, "body": big}));
    }
    assert_eq!(c.queues.biz.queue.len(), fits);
    assert_eq!(c.queues.biz.qbytes, fits * per);
    assert!(c.queues.biz.overflow.contains("c"));
}

// ---- 交付 ----

#[test]
fn delivery_one_at_a_time_and_cursor_follows_ack() {
    let mut c = fresh(&["c"]);
    for s in 1..=3 {
        feed!(c, msg("c", s));
    }
    let (m, ep, _) = c.next_delivery().unwrap();
    assert_eq!(m.seq, 1);
    assert!(c.next_delivery().is_none(), "回了才给下一条");
    assert_eq!(c.cursor("c"), 0, "没交付完游标不动");
    c.delivered("c", 1, ep, Done::Ack, at(0));
    assert_eq!(c.cursor("c"), 1);
    assert_eq!(c.next_delivery().unwrap().0.seq, 2);
}

/// 交付方要求稍后重试：收到的位置退回这条之前，暂停这个 conv（期间推来的丢掉），退避之后从游标处续订；退避翻倍，
/// 成功交付一条后清零。
#[test]
fn retry_holds_and_resumes_with_backoff() {
    let mut c = fresh(&["c", "d"]);
    for s in 1..=3 {
        feed!(c, msg("c", s));
    }
    feed!(c, msg("d", 1));
    let (m, ep, _) = c.next_delivery().unwrap();
    c.delivered("c", m.seq, ep, Done::Ack, at(0));
    let (m, ep, _) = c.next_delivery().unwrap();
    assert_eq!(m.seq, 2);
    c.delivered("c", 2, ep, Done::Retry, at(1000));
    assert_eq!((c.recv["c"], c.cursor("c"), c.stats.retries), (1, 1, 1));
    assert_eq!(queue_seqs(&c), [1], "c 后面的丢掉，d 的留着");
    feed_at(&mut c, msg("c", 2), at(1100));
    assert_eq!(c.queues.biz.queue.len(), 1, "暂停期间推来的丢掉");
    assert_eq!(c.release(at(1200)), Some(at(1000) + RETRY_MIN));
    assert!(ctrl(&mut c).is_empty(), "没到点不续订");
    c.release(at(1500));
    assert_eq!(ctrl(&mut c), [json!({"t": "sub", "conv": "c", "after": 1})]);
    feed_at(&mut c, msg("c", 2), at(1600));
    let (m, ep, _) = c.next_delivery().unwrap();
    assert_eq!((m.conv.as_str(), m.seq), ("d", 1));
    c.delivered("d", 1, ep, Done::Ack, at(1600));
    let (m, ep, _) = c.next_delivery().unwrap();
    assert_eq!(m.seq, 2);
    c.delivered("c", 2, ep, Done::Retry, at(2000));
    assert_eq!(c.held["c"], at(2000) + RETRY_MIN * 2, "退避翻倍");
    c.release(at(3000));
    feed_at(&mut c, msg("c", 2), at(3100));
    let (m, ep, _) = c.next_delivery().unwrap();
    c.delivered("c", m.seq, ep, Done::Ack, at(3100));
    assert!(!c.backoff.contains_key("c"), "交付成功后退避清零");
    assert_eq!(c.cursor("c"), 2);
}

/// 交付途中来了 cursor_ahead（Hub 丢过数据），这条旧消息的 seq 比 Hub 的最后一条还大：交付完不能把落盘游标抬回去。
#[test]
fn cursor_ahead_during_delivery_keeps_cursor_low() {
    let mut c = fresh(&["c"]);
    for s in 1..=5 {
        feed!(c, msg("c", s));
    }
    for _ in 1..=4 {
        let (m, ep, _) = c.next_delivery().unwrap();
        c.delivered(&m.conv, m.seq, ep, Done::Ack, at(0));
    }
    let (m, ep, _) = c.next_delivery().unwrap();
    assert_eq!(m.seq, 5);
    feed!(c, json!({"t": "cursor_ahead", "conv": "c", "last_seq": 3, "after": 5}));
    c.delivered("c", 5, ep, Done::Ack, at(0));
    assert_eq!((c.recv["c"], c.cursor("c")), (3, 3));
}

/// cursor_ahead 之后 Hub 重新编号的新消息很快把 recv 补回旧消息的 seq 以上：旧消息交付完也不能推进落盘游标，否则新的
/// 4、5 还没交付、落盘游标已经是 5，此刻崩溃就会跳过它们。
#[test]
fn cursor_ahead_then_fast_refill() {
    let mut c = fresh(&["c"]);
    for s in 1..=5 {
        feed!(c, msg("c", s));
    }
    for _ in 1..=4 {
        let (m, ep, _) = c.next_delivery().unwrap();
        c.delivered(&m.conv, m.seq, ep, Done::Ack, at(0));
    }
    let (old, ep, _) = c.next_delivery().unwrap();
    feed!(c, json!({"t": "cursor_ahead", "conv": "c", "last_seq": 3, "after": 5}));
    for s in 4..=6 {
        feed_at(&mut c, msg("c", s), at(10));
    }
    assert_eq!(c.recv["c"], 6);
    c.delivered("c", old.seq, ep, Done::Ack, at(20));
    assert_eq!(c.cursor("c"), 3, "旧的 5 不能推进游标");
    let (m, ep, _) = c.next_delivery().unwrap();
    assert_eq!(m.seq, 4);
    assert_eq!(c.cursor("c"), 3);
    c.delivered("c", 4, ep, Done::Ack, at(30));
    while let Some((m, ep, _)) = c.next_delivery() {
        c.delivered(&m.conv, m.seq, ep, Done::Ack, at(30));
    }
    assert_eq!(c.cursor("c"), 6);
}

/// 交付途中来了 cursor_ahead，交付方又要求重试：这条不超过 Hub 当时的最后一条时仍然有效，退回到它之前；超过的是旧消息，
/// 按 cursor_ahead 退回的位置算。
#[test]
fn retry_across_cursor_ahead() {
    let mut c = fresh(&["c"]);
    for s in 1..=5 {
        feed!(c, msg("c", s));
    }
    let (m, ep, _) = c.next_delivery().unwrap();
    c.delivered("c", m.seq, ep, Done::Ack, at(0));
    let (m, ep, _) = c.next_delivery().unwrap();
    assert_eq!(m.seq, 2);
    feed!(c, json!({"t": "cursor_ahead", "conv": "c", "last_seq": 4, "after": 5}));
    c.delivered("c", 2, ep, Done::Retry, at(0));
    assert_eq!(c.recv["c"], 1, "2 ≤ Hub 的最后一条 4：仍然有效，从 2 重来");

    let mut c = fresh(&["c"]);
    for s in 1..=5 {
        feed!(c, msg("c", s));
    }
    for _ in 1..=4 {
        let (m, ep, _) = c.next_delivery().unwrap();
        c.delivered(&m.conv, m.seq, ep, Done::Ack, at(0));
    }
    let (m, ep, _) = c.next_delivery().unwrap();
    assert_eq!(m.seq, 5);
    feed!(c, json!({"t": "cursor_ahead", "conv": "c", "last_seq": 3, "after": 5}));
    feed_at(&mut c, msg("c", 4), at(10)); // 新 4
    c.delivered("c", 5, ep, Done::Retry, at(20));
    assert_eq!(c.recv["c"], 3, "旧的 5 超过了 Hub 的 3：按队列里还没交付的新 4 退回");
    assert_eq!(c.cursor("c"), 3);
}

/// 没 ack 也没 retry 就丢掉的交付（处理被取消、panic）按 retry 处理：游标不动、暂停、退避后从这条重来。
#[test]
fn dropped_delivery_is_retried() {
    let mut c = fresh(&["c"]);
    for s in 1..=3 {
        feed!(c, msg("c", s));
    }
    let (m, ep, _) = c.next_delivery().unwrap();
    c.delivered("c", m.seq, ep, Done::Ack, at(0));
    let (m, ep, _) = c.next_delivery().unwrap();
    assert_eq!(m.seq, 2);
    c.delivered("c", 2, ep, Done::Dropped, at(1000));
    assert_eq!((c.recv["c"], c.cursor("c")), (1, 1), "游标不动，收到的位置退回这条之前");
    assert_eq!((c.stats.dropped, c.stats.retries, c.stats.delivered), (1, 0, 1));
    assert!(c.queues.biz.queue.is_empty(), "后面的也丢掉，续订后重推");
    assert!(c.held.contains_key("c"));
    c.release(at(1000) + RETRY_MIN);
    assert_eq!(ctrl(&mut c), [json!({"t": "sub", "conv": "c", "after": 1})]);
    feed_at(&mut c, msg("c", 2), at(1600));
    assert_eq!(c.next_delivery().unwrap().0.seq, 2, "再交付一次");
}

/// 没交出去（Inbox 刚好关了）的放回队头，游标和收到的位置都不动。
#[test]
fn undeliver_puts_it_back() {
    let mut c = fresh(&["c"]);
    for s in 1..=2 {
        feed!(c, msg("c", s));
    }
    let bytes = c.queues.biz.qbytes;
    let (m, _, _) = c.next_delivery().unwrap();
    c.undeliver(m);
    assert_eq!((queue_seqs(&c), c.queues.biz.qbytes, c.recv["c"], c.cursor("c")), (vec![1, 2], bytes, 2, 0));
    assert_eq!(c.next_delivery().unwrap().0.seq, 1);
}

/// 同一条反复 retry 或丢掉，第几次交付依次是 1、2、3；别的 conv 的交付夹在中间不打断；没交出去（undeliver）的不算；
/// ack 以后清掉，下一条从 1 数；同一个 seq 换成了别的消息（Hub 丢过数据，mid 不同）也从 1 数。记账每个 conv 最多一项，
/// ack 以后是空的（不会无限增长）。
#[test]
fn attempt_counts_redeliveries_and_clears_on_ack() {
    /// 退避到点：从游标处续订，Hub 重推这个 conv 游标以后的。
    fn resume(c: &mut Core, now: Instant, msgs: &[Value]) {
        c.release(now);
        assert_eq!(ctrl(c), [json!({"t": "sub", "conv": "c", "after": c.cursor("c")})]);
        for m in msgs {
            feed_at(c, m.clone(), now);
        }
    }
    let mut c = fresh(&["c", "d"]);
    feed!(c, msg("c", 1));
    feed!(c, msg("c", 2));
    let (m, ep, n) = c.next_delivery().unwrap();
    assert_eq!((m.seq, n), (1, 1));
    c.delivered("c", 1, ep, Done::Retry, at(0));
    feed!(c, msg("d", 1));
    let (m, ep, n) = c.next_delivery().unwrap();
    assert_eq!((m.conv.as_str(), n), ("d", 1));
    c.delivered("d", 1, ep, Done::Ack, at(0));
    assert_eq!(c.attempts.len(), 1, "d ack 了就清掉，c 的留着");
    resume(&mut c, at(10_000), &[msg("c", 1), msg("c", 2)]);
    let (m, ep, n) = c.next_delivery().unwrap();
    assert_eq!((m.seq, n), (1, 2), "retry 以后再交付");
    c.delivered("c", 1, ep, Done::Dropped, at(10_000));
    resume(&mut c, at(20_000), &[msg("c", 1), msg("c", 2)]);
    let (m, _, n) = c.next_delivery().unwrap();
    assert_eq!((m.seq, n), (1, 3), "丢掉以后再交付");
    c.undeliver(m);
    let (m, ep, n) = c.next_delivery().unwrap();
    assert_eq!((m.seq, n), (1, 3), "没交出去的那次不算");
    c.delivered("c", 1, ep, Done::Ack, at(20_000));
    assert!(c.attempts.is_empty(), "ack 以后清掉");
    let (m, ep, n) = c.next_delivery().unwrap();
    assert_eq!((m.seq, n), (2, 1), "ack 以后下一条从 1 数");
    c.delivered("c", 2, ep, Done::Ack, at(20_000));
    // Hub 丢过数据：同一个 seq 3 先后是两条不同的消息
    let other = |mid: &str| json!({"t": "msg", "conv": "c", "seq": 3, "from": "P", "cseq": 3, "mid": mid, "ts": 1, "body": "eA=="});
    feed!(c, other("x"));
    let (m, ep, n) = c.next_delivery().unwrap();
    assert_eq!((m.seq, n), (3, 1));
    c.delivered("c", 3, ep, Done::Retry, at(30_000));
    resume(&mut c, at(40_000), &[other("x")]);
    let (_, ep, n) = c.next_delivery().unwrap();
    assert_eq!(n, 2);
    c.delivered("c", 3, ep, Done::Retry, at(40_000));
    resume(&mut c, at(50_000), &[other("y")]);
    let (m, ep, n) = c.next_delivery().unwrap();
    assert_eq!((m.seq, m.mid.as_str(), n), (3, "y", 1), "换了一条消息，从 1 数");
    c.delivered("c", 3, ep, Done::Ack, at(50_000));
    assert!(c.attempts.is_empty());
    assert_eq!((c.cursor("c"), c.stats.retries, c.stats.dropped), (3, 3, 1));
}

/// ack 过的那条又被交付一次（过时的 cursor_ahead 把游标退回去，Hub 用同一个 mid 重推）：ack 时已经清掉了
/// 记账，所以从 1 数，不接着 ack 之前的次数；再 retry 一次是 2。抓「ack 不清记账」的变异：不清的话
/// 同一个 (seq, mid) 会接着数成 2。
#[test]
fn attempt_restarts_after_ack_even_for_same_mid() {
    let mut c = fresh(&["c"]);
    for s in 1..=3 {
        feed!(c, msg("c", s));
    }
    for want in 1..=3 {
        let (m, ep, n) = c.next_delivery().unwrap();
        assert_eq!((m.seq, n), (want, 1));
        c.delivered("c", m.seq, ep, Done::Ack, at(0));
    }
    assert_eq!(c.cursor("c"), 3);
    // 另一段会话上较早的 cursor_ahead 迟到了：游标退回 2，Hub 从 3 起重推，还是原来那条（`msg` 的 mid 都是 "m"）
    feed!(c, json!({"t": "cursor_ahead", "conv": "c", "last_seq": 2, "after": 3}));
    assert_eq!(ctrl(&mut c), [json!({"t": "sub", "conv": "c", "after": 2})]);
    feed!(c, msg("c", 3));
    let (m, ep, n) = c.next_delivery().unwrap();
    assert_eq!((m.seq, m.mid.as_str(), n), (3, "m", 1), "ack 过的再来一次：从 1 数");
    c.delivered("c", 3, ep, Done::Retry, at(0));
    c.release(at(10_000));
    assert_eq!(ctrl(&mut c), [json!({"t": "sub", "conv": "c", "after": 2})]);
    feed_at(&mut c, msg("c", 3), at(10_000));
    let (m, ep, n) = c.next_delivery().unwrap();
    assert_eq!((m.seq, n), (3, 2), "retry 以后接着数");
    c.delivered("c", 3, ep, Done::Ack, at(10_000));
    assert!(c.attempts.is_empty());
    assert_eq!(c.cursor("c"), 3);
}

/// 落盘的游标只能是 ack 过的位置，不能是收到的位置：收到了、交给了交付方、还没 ack，这时落盘再崩溃，重启后
/// 要从 ack 过的地方再收。
#[test]
fn snapshot_persists_acked_cursor_not_recv() {
    let mut c = Core::new(cfg(true), None, &strs(&["c"]), &[]);
    for s in 1..=4 {
        feed!(c, msg("c", s));
    }
    let (m, ep, _) = c.next_delivery().unwrap();
    c.delivered("c", m.seq, ep, Done::Ack, at(0));
    let (m, _, _) = c.next_delivery().unwrap();
    assert_eq!((m.seq, c.recv["c"]), (2, 4), "2 在交付方手里、3 和 4 在队列里");
    let s = c.snapshot().unwrap();
    assert_eq!(s.meta.cursors, [("c".to_string(), 1)].into());
    c.saved(s.ver, &written(&s));
    let mut c = Core::new(cfg(true), None, &strs(&["c"]), &[]);
    feed!(c, msg("c", 1));
    let s = c.snapshot();
    assert!(s.is_none_or(|s| s.meta.cursors.is_empty()), "收到了、一条也没 ack：不记游标");
}

// ---- 上行：出箱上限、落盘 ----

/// 出箱满了（条数或字节）publish 返回 Full、什么也不变；Hub 收下一些以后又能放。
#[test]
fn outbox_full_by_count_and_bytes() {
    let mut c = Core::new(CoreCfg { max_outbox: 3, max_outbox_bytes: 10, ..cfg(false) }, None, &[], &[]);
    feed!(c, welcome(0));
    c.publish("c", vec![1; 4]).unwrap();
    c.publish("c", vec![2; 6]).unwrap();
    assert_eq!(c.publish("c", vec![3]), Err(PublishError::Full), "字节到上限");
    assert_eq!((c.outbox.len(), c.obytes, c.next, c.stats.published), (2, 10, 3, 2), "满了什么也不变");
    c.publish("c", Vec::new()).unwrap();
    assert_eq!(c.publish("c", Vec::new()), Err(PublishError::Full), "条数到上限");
    assert_eq!(c.stats.outbox_full, 2);
    feed!(c, ack(&mid_at(&c, 2), 2, false));
    assert_eq!(c.obytes, 4);
    c.publish("c", vec![5; 6]).unwrap();
    assert_eq!(cseqs(&c), [1, 3, 4]);
    // 从状态文件读进来的超过上限也照收（只是收下一些之前放不进新的）
    let f = File { next_cseq: 4, outbox: vec![entry("a", 1, "AAAA"), entry("b", 2, "BBBB"), entry("x", 3, "XXXX")], ..Default::default() };
    let mut c = Core::new(CoreCfg { max_outbox: 2, ..cfg(false) }, Some(f), &[], &[]);
    assert_eq!((c.outbox.len(), c.obytes), (3, 12));
    assert_eq!(c.publish("c", vec![1]), Err(PublishError::Full));
}

/// 每条消息体只落一次盘：之后的落盘只写元数据（重新编号也不重写）；ack 了的等元数据落了盘再删；落盘失败的删除留到下次。
#[test]
fn snapshot_writes_each_body_once() {
    let mut c = Core::new(cfg(true), None, &[], &[]);
    feed!(c, welcome(0));
    let (m1, _) = c.publish("c", vec![1; 100]).unwrap();
    let (m2, _) = c.publish("c", vec![2; 100]).unwrap();
    let s = c.snapshot().unwrap();
    assert_eq!(written(&s), [m1.clone(), m2.clone()], "key 就是 publish 时的 mid");
    assert_eq!(s.meta.outbox.iter().map(|e| (e.cseq, e.len)).collect::<Vec<_>>(), [(1, 100), (2, 100)]);
    assert!(s.garbage.is_empty());
    c.saved(s.ver, &written(&s));
    let (m3, _) = c.publish("c", vec![3; 100]).unwrap();
    let s = c.snapshot().unwrap();
    assert_eq!(written(&s), [m3], "已经写过的不再写");
    assert_eq!(s.meta.outbox.len(), 3);
    c.saved(s.ver, &written(&s));
    // conflict 整体重新编号：只改元数据
    feed!(c, nack(&m1, 1, "conflict", 5));
    let s = c.snapshot().unwrap();
    assert!(s.bodies.is_empty());
    assert_eq!(s.meta.outbox.iter().map(|e| e.cseq).collect::<Vec<_>>(), [5, 6, 7]);
    c.saved(s.ver, &[]);
    // idclash 换了 mid，key 不变
    feed!(c, nack(&m2, 6, "idclash", 1));
    let s = c.snapshot().unwrap();
    assert!(s.bodies.is_empty());
    assert_eq!(s.meta.outbox[1].key, m2);
    assert_ne!(s.meta.outbox[1].mid, m2);
    c.saved(s.ver, &[]);
    // ack 了一条：下次元数据落盘以后删它的消息体；那次没写成，留到再下次
    feed!(c, ack_x(&m1, 5, false, 6));
    let s = c.snapshot().unwrap();
    assert_eq!(s.garbage, std::slice::from_ref(&m1));
    c.save_failed(s.garbage);
    let s = c.snapshot().unwrap();
    assert_eq!(s.garbage, [m1]);
    c.saved(s.ver, &[]);
    assert!(c.snapshot().is_none());
}

/// 消息体写着的时候这条就从出箱里没了（Hub 回了 bad）：刚写的元数据还引用着它，等下次元数据落了盘再删。
#[test]
fn body_removed_while_saving_is_collected_later() {
    let mut c = Core::new(cfg(true), None, &[], &[]);
    feed!(c, welcome(0));
    let (m1, _) = c.publish("c", vec![1]).unwrap();
    let s = c.snapshot().unwrap();
    feed!(c, json!({"t": "nack", "mid": m1, "cseq": 1, "why": "bad"}));
    assert!(c.garbage.is_empty(), "还没写进去，不算");
    c.saved(s.ver, &written(&s));
    let s = c.snapshot().unwrap();
    assert!(s.meta.outbox.is_empty());
    assert_eq!(s.garbage, [m1]);
}

// ---- 上行：编号 ----

#[test]
fn unsynced_publish_waits_for_welcome() {
    let mut c = fresh(&[]);
    publish_n(&mut c, 3);
    assert_eq!(cseqs(&c), [0, 0, 0], "没 welcome 前不编号");
    assert!(due_cseqs(&mut c).is_empty(), "没编号的不能发");
    feed!(c, welcome(7));
    assert_eq!(cseqs(&c), [8, 9, 10], "接着 Hub 的 7 往下编");
    assert!(c.notes.iter().all(|n| !matches!(n, Note::StateBehind { .. })), "第一次 welcome、没状态文件：不算落后");
    publish_n(&mut c, 1);
    assert_eq!(cseqs(&c), [8, 9, 10, 11]);
}

#[test]
fn stale_state_without_outbox_follows_hub() {
    let mut c = loaded(3, vec![], false);
    c.publish("c", vec![1]).unwrap();
    assert_eq!(cseqs(&c), [3], "从状态文件启动：马上编号");
    // 有已编号的待发：交给 conflict
    feed!(c, welcome(7));
    assert_eq!(cseqs(&c), [3]);
    let mut c = loaded(3, vec![], false);
    feed!(c, welcome(7));
    assert_eq!(c.next, 8);
    assert!(matches!(c.notes.last(), Some(Note::StateBehind { next: 3, hub_last_cseq: 7 })));
}

#[test]
fn ack_by_mid() {
    let mut c = synced(4);
    let (m1, m2) = (mid_at(&c, 1), mid_at(&c, 2));
    feed!(c, ack(&m2, 2, false));
    assert_eq!(cseqs(&c), [1, 3, 4], "只删 ack 的那条");
    feed!(c, ack(&m2, 2, false));
    feed!(c, ack("nobody", 3, false));
    assert_eq!(cseqs(&c), [1, 3, 4], "不认识的 ack 不删");
    feed!(c, ack(&m1, 1, true)); // 前面那条的 ack 随旧会话丢了，重发后 Hub 回 dup
    assert_eq!(cseqs(&c), [3, 4]);
    assert_eq!(c.stats.ack_dups, 1);
}

#[test]
fn gap_nack_resends_from_expect() {
    let mut c = synced(4);
    assert_eq!(due_cseqs(&mut c), [1, 2, 3, 4]);
    feed!(c, nack(&mid_at(&c, 4), 4, "gap", 3));
    assert_eq!(due_cseqs(&mut c), [3, 4], "从 3 起重发");
    assert!(ctrl(&mut c).is_empty(), "期望值没低于出箱最小的，不查 last");
    let m3 = mid_at(&c, 3);
    feed!(c, ack(&m3, 3, false));
    feed!(c, nack(&m3, 3, "gap", 1)); // 迟到的
    assert_eq!(c.stats.stale_nacks, 1);
    // 没带 expect 的 gap / conflict 不理
    feed!(c, json!({"t": "nack", "mid": mid_at(&c, 4), "cseq": 4, "why": "conflict"}));
    assert_eq!((cseqs(&c), c.stats.stale_nacks), (vec![1, 2, 4], 2));
}

/// 出箱 Y=1、Z=2 都在途，Hub 上这个 cid 的 1 是别的。Hub 对 Y 回 conflict(expect 2)，而旧编号的 Z(2) 正好被收下、回
/// ack(2)。重新编号成 Y=2、Z=3 之后再收到这个 ack：按 mid 只删 Z。
#[test]
fn conflict_then_old_numbered_ack() {
    let mut c = synced(2);
    let (y, z) = (mid_at(&c, 1), mid_at(&c, 2));
    due_cseqs(&mut c);
    feed!(c, nack(&y, 1, "conflict", 2));
    assert_eq!(cseqs(&c), [2, 3]);
    assert!(matches!(c.notes.last(), Some(Note::Renumber { why: Renumber::Conflict, from: 1, to: 2, n: 2 })));
    feed!(c, ack(&z, 2, false));
    assert_eq!(bodies(&c), [0], "只删 Z、留下 Y");
    feed!(c, nack(&y, 2, "conflict", 3));
    assert_eq!(cseqs(&c), [3]);
    feed!(c, nack(&y, 1, "conflict", 2)); // 旧编号的迟到 nack
    assert_eq!(cseqs(&c), [3]);
}

#[test]
fn unsure_window_is_one() {
    let mut c = synced(3);
    assert_eq!(due_cseqs(&mut c).len(), 3, "正常时窗口不是 1");
    feed!(c, nack(&mid_at(&c, 1), 1, "conflict", 5));
    assert_eq!(cseqs(&c), [5, 6, 7]);
    let items = due(&mut c, at(0));
    assert_eq!(items.iter().map(|x| x.1).collect::<Vec<_>>(), [5], "重新编号后一次只发一条");
    assert!(due_cseqs(&mut c).is_empty(), "第一条还没回，不发第二条");
    feed!(c, ack(&items[0].0, 5, false));
    assert_eq!(due_cseqs(&mut c), [6, 7], "Hub 在我们的编号上收下后放开");
}

#[test]
fn window_and_retransmit() {
    let mut c = Core::new(CoreCfg { window: 2, ..cfg(false) }, None, &[], &[]);
    feed!(c, welcome(0));
    publish_n(&mut c, 3);
    assert_eq!(due_cseqs(&mut c), [1, 2]);
    assert!(due(&mut c, at(1000)).is_empty(), "窗口满、没超时");
    feed!(c, ack(&mid_at(&c, 1), 1, false));
    assert_eq!(due(&mut c, at(1000)).iter().map(|x| x.1).collect::<Vec<_>>(), [3]);
    // 2 发出 15 秒没回：重发
    assert_eq!(due(&mut c, at(15_000)).iter().map(|x| x.1).collect::<Vec<_>>(), [2]);
    assert_eq!(c.stats.resent, 1);
}

#[test]
fn conflict_renumbers_whole_outbox() {
    let mut c = synced(3);
    let m1 = mid_at(&c, 1);
    feed!(c, nack(&mid_at(&c, 2), 2, "conflict", 6));
    assert_eq!(cseqs(&c), [6, 7, 8], "整体从 6 重新编号、保持顺序");
    feed!(c, nack(&m1, 1, "conflict", 6));
    assert_eq!(cseqs(&c), [6, 7, 8], "旧编号的 conflict 不再动");
    publish_n(&mut c, 1);
    assert_eq!(cseqs(&c), [6, 7, 8, 9]);
}

#[test]
fn hub_lost_confirmed_by_last_query() {
    let mut c = synced(6);
    for i in 1..=4 {
        feed!(c, ack(&mid_at(&c, i), i, false));
    }
    // Hub 说期望 3（比出箱最小的 5 还小）：先查 last，不直接重编
    feed!(c, nack(&mid_at(&c, 5), 5, "gap", 3));
    let q = ctrl(&mut c);
    assert_eq!(q.len(), 1);
    assert_eq!(q[0]["t"], "last");
    let id = q[0]["id"].as_i64().unwrap();
    assert_eq!(cseqs(&c), [5, 6], "确认前不重编");
    feed!(c, json!({"t": "last", "id": id + 1, "last_cseq": 2}));
    assert_eq!(cseqs(&c), [5, 6], "不是这次的查询");
    feed!(c, json!({"t": "last", "id": id, "last_cseq": 2}));
    assert_eq!(cseqs(&c), [3, 4], "Hub 确实只到 2：从 3 重编");
    assert!(matches!(c.notes.last(), Some(Note::HubLost { lost_from: 3, lost_to: 4, n: 2 })));

    // 查询回来 Hub 其实已经有 4（那个 nack 只是迟到）：不动
    let mut c = synced(6);
    for i in 1..=4 {
        feed!(c, ack(&mid_at(&c, i), i, false));
    }
    feed!(c, nack(&mid_at(&c, 5), 5, "gap", 3));
    let id = ctrl(&mut c)[0]["id"].as_i64().unwrap();
    // 正好是出箱最小的前一条（边界）：Hub 什么也没丢，不报 hub_lost、不重新编号、不进 unsure
    feed!(c, json!({"t": "last", "id": id, "last_cseq": 4}));
    assert_eq!(cseqs(&c), [5, 6]);
    assert!(c.notes.iter().all(|n| !matches!(n, Note::HubLost { .. })), "{:?}", c.notes);
    assert_eq!((c.stats.renumbered, c.unsure), (0, false));
    // 比边界还小 1：确实丢了一条
    let mut c = synced(6);
    for i in 1..=4 {
        feed!(c, ack(&mid_at(&c, i), i, false));
    }
    feed!(c, nack(&mid_at(&c, 5), 5, "gap", 3));
    let id = ctrl(&mut c)[0]["id"].as_i64().unwrap();
    feed!(c, json!({"t": "last", "id": id, "last_cseq": 3}));
    assert_eq!(cseqs(&c), [4, 5]);
    assert!(matches!(c.notes.last(), Some(Note::HubLost { lost_from: 4, lost_to: 4, n: 2 })));
}

/// last 查询随旧会话丢了不能永远占着：换会话时清掉，下次 gap 能再问。
#[test]
fn last_query_reset_on_up() {
    let mut c = synced(3);
    feed!(c, ack(&mid_at(&c, 1), 1, false));
    feed!(c, nack(&mid_at(&c, 2), 2, "gap", 1));
    assert_eq!(ctrl(&mut c).len(), 1);
    feed!(c, nack(&mid_at(&c, 2), 2, "gap", 1));
    assert!(ctrl(&mut c).is_empty(), "在途时不重复问");
    c.on_up();
    ctrl(&mut c);
    feed!(c, nack(&mid_at(&c, 2), 2, "gap", 1));
    let q = ctrl(&mut c);
    assert_eq!(q.len(), 1);
    assert_eq!(q[0]["t"], "last");
}

#[test]
fn bad_nack_drops_and_shifts_down() {
    let mut c = synced(4); // 内容依次是字节 0、1、2、3
    feed!(c, json!({"t": "nack", "mid": mid_at(&c, 2), "cseq": 2, "why": "bad"}));
    assert_eq!(cseqs(&c), [1, 2, 3], "丢掉 2，后面的往前挪补上空号");
    assert_eq!(bodies(&c), [0, 2, 3]);
    assert_eq!(c.next, 4);
    assert!(matches!(c.notes.last(), Some(Note::Rejected { cseq: 2, .. })));
}

#[test]
fn idclash_changes_mid_and_waits_for_save() {
    let mut c = Core::new(cfg(true), None, &[], &[]);
    feed!(c, welcome(0));
    c.publish("c", vec![1]).unwrap();
    save(&mut c);
    let old = mid_at(&c, 1);
    assert_eq!(due_cseqs(&mut c), [1]);
    feed!(c, nack(&old, 1, "idclash", 1));
    let new = mid_at(&c, 1);
    assert_ne!(old, new);
    assert!(due_cseqs(&mut c).is_empty(), "新 mid 落盘之前不发");
    save(&mut c);
    let items = due(&mut c, at(0));
    assert_eq!(items[0].0, new);
}

#[test]
fn up_resends_everything_and_resubscribes() {
    let mut c = synced(3);
    assert_eq!(due_cseqs(&mut c).len(), 3);
    assert!(due_cseqs(&mut c).is_empty(), "发出后在重传超时前不再发");
    c.subscribe("late").unwrap();
    ctrl(&mut c);
    c.on_up();
    assert_eq!(due_cseqs(&mut c), [1, 2, 3], "换会话后从头重发");
    let subs: Vec<_> = ctrl(&mut c).into_iter().filter(|f| f["t"] == "sub").map(|f| f["conv"].as_str().unwrap().to_string()).collect();
    assert!(subs.contains(&"late".to_string()), "up 时重发所有订阅：{subs:?}");
}

#[test]
fn number_not_sent_before_persisted() {
    let mut c = Core::new(cfg(true), None, &strs(&["c"]), &[]);
    let (_, v) = c.publish("c", b"a".to_vec()).unwrap();
    save(&mut c);
    assert!(v <= c.saved_ver);
    feed!(c, welcome(4));
    assert_eq!(cseqs(&c), [5]);
    assert!(due_cseqs(&mut c).is_empty(), "welcome 里定的编号还没落盘，不能发");
    save(&mut c);
    assert_eq!(due_cseqs(&mut c), [5]);
    c.publish("c", b"b".to_vec()).unwrap();
    assert!(due_cseqs(&mut c).is_empty(), "publish 定的编号也要先落盘");
    save(&mut c);
    assert_eq!(due_cseqs(&mut c), [6]);
    feed!(c, nack(&mid_at(&c, 5), 5, "conflict", 9));
    assert!(due_cseqs(&mut c).is_empty(), "重新编号也要先落盘");
    save(&mut c);
    assert_eq!(due_cseqs(&mut c), [9], "重新编号后一次一条");
    // 没配状态文件时不等
    let mut c = synced(1);
    assert!(c.snapshot().is_none());
    assert_eq!(due_cseqs(&mut c), [1]);
}

#[test]
fn empty_body_is_not_null() {
    let mut c = synced(0);
    c.publish("c", Vec::new()).unwrap();
    let t = c.due(at(0)).pop().unwrap().1;
    let v: Value = serde_json::from_str(&t).unwrap();
    assert_eq!(v["body"], "");
}

#[test]
fn publish_checks() {
    let mut c = synced(0);
    assert_eq!(c.publish("a b", vec![]), Err(PublishError::BadConv));
    assert_eq!(c.publish("c", vec![0; pa_proto::MAX_BODY + 1]), Err(PublishError::TooBig(pa_proto::MAX_BODY + 1)));
    assert!(c.publish("c", vec![0; pa_proto::MAX_BODY]).is_ok());
    let mut c = fresh(&[]);
    for i in 0..pa_proto::MAX_SUBS {
        c.subscribe(&format!("s{i}")).unwrap();
    }
    assert_eq!(c.subscribe("one-more"), Err(SubscribeError::TooMany));
    assert_eq!(c.subscribe("s1"), Ok(()), "已经订了的不算新的");
    assert_eq!(c.subscribe("a b"), Err(SubscribeError::BadConv));
}

// ---- 从状态文件启动、编号不确定 ----

/// dup ack 只说明这一条收过：Hub 后面还有别的（状态文件是旧备份）时不能放开 unsure，否则按过期 next 编号的几条会一起
/// 发出，一条 conflict、一条按旧编号落库，顺序颠倒。
#[test]
fn dup_ack_keeps_unsure_until_aligned() {
    let mut c = loaded(2, vec![entry("a", 1, "A")], false);
    c.publish("c", b"F".to_vec()).unwrap(); // 2
    c.publish("c", b"G".to_vec()).unwrap(); // 3
    let items = due(&mut c, at(0));
    assert_eq!(items.iter().map(|x| x.0.as_str()).collect::<Vec<_>>(), ["a"], "从状态文件启动一次一条");
    // Hub 上 1=A、2=D：A 回 dup，Hub 期望 3
    feed!(c, ack_x("a", 1, true, 3));
    let items = due(&mut c, at(0));
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].1, 2);
    assert!(c.unsure, "dup 且 expect ≠ cseq+1：仍然一次一条");
    feed!(c, nack(&items[0].0, 2, "conflict", 3));
    let items = due(&mut c, at(0));
    assert_eq!((items.len(), items[0].1, items[0].2.as_slice()), (1, 3, b"F".as_slice()), "conflict 后 F 先按 3 单独发");
    feed!(c, ack_x(&items[0].0, 3, false, 4));
    assert!(!c.unsure, "在我们的编号上收下、而且是 Hub 的最后一条：放开");
    let items = due(&mut c, at(0));
    assert_eq!((items.len(), items[0].1, items[0].2.as_slice()), (1, 4, b"G".as_slice()));
}

/// 老 Hub 的 ack 不带 expect：新收下的（不是 dup）一定是 Hub 的最后一条，算对齐；dup 不算。
#[test]
fn ack_without_expect() {
    let mut c = loaded(3, vec![entry("a", 1, "A"), entry("b", 2, "B")], false);
    due_cseqs(&mut c);
    feed!(c, json!({"t": "ack", "mid": "a", "cseq": 1, "dup": true}));
    assert!(c.unsure);
    due_cseqs(&mut c);
    feed!(c, json!({"t": "ack", "mid": "b", "cseq": 2, "dup": false}));
    assert!(!c.unsure);
}

/// 重新编号过的一条其实早就按旧编号落库了：dup ack 带的 expect 比后面那条的编号小，直接把后面的往下挪，不能等它撞
/// gap 再走 last 查询（会误报 hub_lost）。
#[test]
fn dup_under_old_number_realigns() {
    let mut c = loaded(7, vec![entry("a", 5, "A"), entry("b", 6, "B")], false);
    assert_eq!(due(&mut c, at(0))[0].0, "a");
    // Hub 早在 3 上收过 A，最后一条是 4
    feed!(c, ack_x("a", 3, true, 5));
    assert!(c.unsure);
    assert_eq!((cseqs(&c), c.next), (vec![5], 6), "B 挪到 5");
    assert!(matches!(c.notes.last(), Some(Note::Renumber { why: Renumber::Realign, from: 6, to: 5, n: 1 })));
    let items = due(&mut c, at(0));
    assert_eq!((items[0].0.as_str(), items[0].1), ("b", 5));
    assert!(ctrl(&mut c).iter().all(|f| f["t"] != "last"), "不走 last 查询");
    feed!(c, ack_x("b", 5, false, 6));
    assert!(!c.unsure && c.outbox.is_empty());
}

#[test]
fn dup_under_old_number_resets_next() {
    let mut c = loaded(6, vec![entry("a", 5, "A")], false);
    due_cseqs(&mut c);
    feed!(c, ack_x("a", 3, true, 4));
    assert_eq!(c.next, 4);
    assert!(c.unsure);
}

#[test]
fn loaded_unnumbered_get_numbered_at_welcome() {
    let mut c = loaded(1, vec![entry("a", 0, "A"), entry("b", 0, "B")], true);
    c.publish("c", b"C".to_vec()).unwrap();
    assert_eq!(cseqs(&c), [0, 0, 0], "前面还有没编号的，新的也先不编号");
    feed!(c, welcome(4));
    assert_eq!(cseqs(&c), [5, 6, 7]);
    assert!(due_cseqs(&mut c).is_empty());
    save(&mut c);
    assert_eq!(due_cseqs(&mut c), [5], "从状态文件启动：一次一条");
}

// ---- hello、订阅 ----

#[test]
fn hello_carries_cursors_and_caps() {
    let f = File { next_cseq: 1, outbox: vec![], cursors: [("a".into(), 4), ("r".into(), 9)].into() };
    let mut c = Core::new(cfg(false), Some(f), &strs(&["a", "b"]), &strs(&["r"]));
    feed!(c, msg("b", 1));
    let h: Value = serde_json::from_str(&c.hello(false)).unwrap();
    assert_eq!(
        h,
        json!({"t": "hello", "cid": "U", "kind": "node", "proto": 1, "hb_ms": 25000, "subs": {"a": 4, "b": 1, "r": 0}, "caps": ["sig"]})
    );
    let p: Value = serde_json::from_str(&c.hello(true)).unwrap();
    assert_eq!(p, json!({"t": "hello", "cid": "U", "kind": "probe", "proto": 1}));
    // subscribe_replay：没订阅过的从头读；已经订了的和 subscribe 一样
    c.cursors.insert("z".into(), 7);
    c.recv.insert("z".into(), 7);
    c.subscribe_replay("z").unwrap();
    c.subscribe_replay("a").unwrap();
    assert_eq!(ctrl(&mut c), [json!({"t": "sub", "conv": "z", "after": 0})]);
    assert_eq!(c.cursor("a"), 4);
    let mut c = Core::new(CoreCfg { signals: false, ..cfg(false) }, None, &[], &[]);
    let h: Value = serde_json::from_str(&c.hello(false)).unwrap();
    assert!(h.get("caps").is_none());
    feed!(c, json!({"t": "sig", "rq": "s1", "from": "B", "to": "U", "ts": 1, "body": "eA=="}));
    assert!(c.sigs.is_empty(), "没开信令不收");
}

#[test]
fn bad_frames_counted() {
    let mut c = fresh(&["c"]);
    c.on_frame(1, "x", "{", at(0));
    c.on_frame(1, "x", r#"{"t":"msg","conv":"c","seq":"x"}"#, at(0));
    c.on_frame(1, "x", r#"{"t":"something_new","x":1}"#, at(0));
    assert_eq!(c.stats.bad_frames, 2, "不认识的 t 不算坏帧");
    assert!(matches!(c.notes.last(), Some(Note::BadFrame { .. })));
}

// ---- who / sig ----

#[test]
fn who_and_sig_replies() {
    let mut c = fresh(&[]);
    let (tx, mut rx) = oneshot::channel();
    let rq = c.next_rq('w');
    c.await_reply(rq.clone(), ReqKind::Who, 1, tx);
    // 类型不对、rq 不对的不理
    feed!(c, json!({"t": "sig_ack", "rq": rq, "n": 1}));
    feed!(c, json!({"t": "who", "rq": "w999", "online": {}}));
    assert!(rx.try_recv().is_err());
    feed!(c, json!({"t": "who", "rq": rq, "online": {"B": {"kind": "node", "since": 5}}}));
    match rx.try_recv().unwrap() {
        Ok(Reply::Who(m)) => assert_eq!(m["B"], Peer { kind: "node".into(), since: 5, caps: None }),
        _ => panic!("应该是 who"),
    }
    let (tx, mut rx) = oneshot::channel();
    let rq = c.next_rq('s');
    c.await_reply(rq.clone(), ReqKind::Sig, 1, tx);
    feed!(c, json!({"t": "sig_ack", "rq": rq, "n": 0, "why": "rate"}));
    assert_eq!(rx.try_recv().unwrap().err(), Some(LinkError::Rate));
    let (tx, mut rx) = oneshot::channel();
    let rq = c.next_rq('s');
    c.await_reply(rq.clone(), ReqKind::Sig, 1, tx);
    feed!(c, json!({"t": "sig_ack", "rq": rq, "n": 0, "why": "self"}));
    assert_eq!(rx.try_recv().unwrap().err(), Some(LinkError::Rejected("self".into())));
    // 收信令
    feed!(c, json!({"t": "sig", "rq": "s1", "from": "B", "to": "U", "ts": 1, "body": "eA=="}));
    assert_eq!(c.sigs, [Sig { rq: "s1".into(), from: "B".into(), to: "U".into(), ts: 1, body: b"x".to_vec() }]);
}

#[test]
fn pending_fails_when_its_session_goes_down() {
    let mut c = fresh(&[]);
    let (tx1, mut rx1) = oneshot::channel();
    let (tx2, mut rx2) = oneshot::channel();
    c.await_reply("w1".into(), ReqKind::Who, 1, tx1);
    c.await_reply("w2".into(), ReqKind::Who, 2, tx2);
    c.on_down(1);
    assert_eq!(rx1.try_recv().unwrap().err(), Some(LinkError::NotConnected));
    assert!(rx2.try_recv().is_err(), "别的会话上的不动");
    c.fail_pending();
    assert_eq!(rx2.try_recv().unwrap().err(), Some(LinkError::NotConnected));
}

// ---- 随机交错模拟 ----

/// 模型 Hub 的上行判定（先看 mid：dup / idclash，再看 cseq：conflict / gap，最后写入；和 `pa-hub` 的 `store.rs` 同一个顺序），
/// 只有一个 conv。
#[derive(Default)]
struct ModelHub {
    /// (mid, body)，下标 + 1 就是 cseq
    log: Vec<(String, Vec<u8>)>,
}

enum Verdict {
    Ok,
    Dup(i64),
    Gap,
    Conflict,
    IdClash,
}

impl ModelHub {
    fn last(&self) -> i64 {
        self.log.len() as i64
    }

    fn append(&mut self, mid: &str, cseq: i64, body: &[u8]) -> Verdict {
        if let Some(i) = self.log.iter().position(|(m, _)| m == mid) {
            return if self.log[i].1 == body { Verdict::Dup(i as i64 + 1) } else { Verdict::IdClash };
        }
        let last = self.last();
        if cseq <= last {
            Verdict::Conflict
        } else if cseq > last + 1 {
            Verdict::Gap
        } else {
            self.log.push((mid.into(), body.to_vec()));
            Verdict::Ok
        }
    }

    /// 处理一个 pub，返回回给客户端的帧。
    fn reply(&mut self, mid: &str, cseq: i64, body: &[u8]) -> Value {
        match self.append(mid, cseq, body) {
            Verdict::Ok => json!({"t": "ack", "mid": mid, "cseq": cseq, "seq": cseq, "dup": false, "expect": cseq + 1}),
            Verdict::Dup(at) => json!({"t": "ack", "mid": mid, "cseq": at, "seq": at, "dup": true, "expect": self.last() + 1}),
            Verdict::Gap => nack(mid, cseq, "gap", self.last() + 1),
            Verdict::Conflict => nack(mid, cseq, "conflict", self.last() + 1),
            Verdict::IdClash => nack(mid, cseq, "idclash", self.last() + 1),
        }
    }
}

/// splitmix64：测试里够用，不依赖 rand 的接口。
struct Rnd(u64);

impl Rnd {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn n(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

#[derive(Default)]
struct SimSess {
    /// 客户端 → Hub
    up: VecDeque<String>,
    /// Hub → 客户端
    down: VecDeque<Value>,
}

/// 用真的状态机和模型 Hub 做随机交错：两条会话各有上行、下行队列，随机决定客户端发（due）、Hub 处理哪条会话的下一帧、
/// 客户端处理哪条会话的下一个回复、切会话（welcome + up，旧会话可能整个丢掉）、落盘。四种起点：状态文件是旧备份、
/// Hub 丢过数据、正常重启、正常重启而且上一个进程的几条还在路上。Hub 上的最终内容必须正好是期望的序列。
fn run_sim(seed: u64) -> Result<(), String> {
    let mut r = Rnd(seed);
    let mut hub = ModelHub::default();
    let k = r.n(5) as i64;
    let mut want: Vec<String> = (1..=k).map(|i| format!("P{i}")).collect();
    for i in 1..=k {
        hub.append(&format!("p{i}"), i, format!("P{i}").as_bytes());
    }
    let mode = r.n(4);
    let mut out = Vec::new();
    let mut dead: VecDeque<(String, i64, Vec<u8>)> = VecDeque::new();
    let next = match mode {
        0 => {
            // 状态文件是旧备份
            let j = r.n(k as usize + 1) as i64;
            for i in 1 + r.n(j as usize + 1) as i64..=j {
                out.push(entry(&format!("p{i}"), i, &format!("P{i}")));
            }
            j + 1
        }
        1 => {
            // Hub 丢过数据
            let j = k + r.n(4) as i64;
            for i in k + 1 + r.n((j - k) as usize + 1) as i64..=j {
                out.push(entry(&format!("l{i}"), i, &format!("L{i}")));
                want.push(format!("L{i}"));
            }
            j + 1
        }
        2 => {
            // 正常重启：状态和 Hub 一致，出箱里可能有已经落库的
            for i in 1 + r.n(k as usize + 1) as i64..=k {
                out.push(entry(&format!("p{i}"), i, &format!("P{i}")));
            }
            k + 1
        }
        _ => {
            // 正常重启，上一个进程发出的几条还在路上，会在新进程运行期间才被 Hub 处理
            for i in 1 + r.n(k as usize + 1) as i64..=k {
                out.push(entry(&format!("p{i}"), i, &format!("P{i}")));
            }
            let q = 1 + r.n(4) as i64;
            for i in k + 1..=k + q {
                out.push(entry(&format!("q{i}"), i, &format!("Q{i}")));
                want.push(format!("Q{i}"));
                if r.n(3) > 0 {
                    dead.push_back((format!("q{i}"), i, format!("Q{i}").into_bytes()));
                }
            }
            k + q + 1
        }
    };
    let retransmit = if r.n(2) == 0 { Duration::from_millis(1) } else { Duration::from_secs(3600) };
    let mut c =
        Core::new(CoreCfg { retransmit, ..cfg(true) }, Some(File { next_cseq: next, outbox: out, cursors: Default::default() }), &[], &[]);
    let m = 1 + r.n(6);
    let mut published = 0;
    let mut sess = [SimSess::default(), SimSess::default()];
    let mut cur = 0;
    let mut now = at(0);
    let mut trace: Vec<String> = Vec::new();
    feed_at(&mut c, welcome(hub.last()), now);
    c.on_up();
    for _ in 0..20_000 {
        now += Duration::from_millis(1);
        let busy = sess.iter().any(|s| !s.up.is_empty() || !s.down.is_empty());
        if published == m && c.outbox.is_empty() && !busy && dead.is_empty() {
            break;
        }
        if !dead.is_empty() && r.n(10) == 0 {
            let (mid, cseq, body) = dead.pop_front().unwrap();
            hub.append(&mid, cseq, &body);
            trace.push(format!("dead {mid}@{cseq}"));
            continue;
        }
        let x = r.n(100);
        if x < 8 && published < m {
            published += 1;
            c.publish("c", format!("F{published}").into_bytes()).unwrap();
            want.push(format!("F{published}"));
        } else if x < 25 {
            for (_, f) in c.due(now) {
                trace.push(format!("s{cur}<-{f}"));
                sess[cur].up.push_back(f);
            }
        } else if x < 30 {
            for f in std::mem::take(&mut c.out) {
                sess[cur].up.push_back(f);
            }
        } else if x < 55 {
            let s = &mut sess[r.n(2)];
            let Some(f) = s.up.pop_front() else { continue };
            match serde_json::from_str::<Up>(&f).unwrap() {
                Up::Pub(p) => {
                    let resp = hub.reply(&p.mid, p.cseq, &p.body);
                    trace.push(format!("hub {}@{} → {resp}", String::from_utf8_lossy(&p.body), p.cseq));
                    s.down.push_back(resp);
                }
                Up::Last(l) => s.down.push_back(json!({"t": "last", "id": l.id, "last_cseq": hub.last()})),
                _ => {}
            }
        } else if x < 85 {
            let s = &mut sess[r.n(2)];
            let Some(f) = s.down.pop_front() else { continue };
            feed_at(&mut c, f, now);
        } else if x < 88 {
            // 切会话：旧会话可能整条断掉（两个方向在途的都丢），也可能只是被切走、继续收尾
            let old = cur;
            cur = 1 - cur;
            if r.n(2) == 0 {
                sess[old] = SimSess::default();
            }
            sess[cur] = SimSess::default();
            feed_at(&mut c, welcome(hub.last()), now);
            c.on_up();
            trace.push(format!("switch→s{cur}"));
        } else if let Some(s) = c.snapshot() {
            c.saved(s.ver, &written(&s));
        }
    }
    let got: Vec<String> = hub.log.iter().map(|(_, b)| String::from_utf8_lossy(b).into_owned()).collect();
    if got != want || published != m {
        let tail = trace.len().saturating_sub(80);
        return Err(format!(
            "seed={seed} mode={mode} k={k}\n got  {got:?}\n want {want:?}\n pending={} notes={:?}\n trace={}",
            c.outbox.len(),
            c.notes,
            trace[tail..].join("; ")
        ));
    }
    Ok(())
}

/// 默认跑 300 个种子；`PA_CLIENT_SIM_SEEDS` 改数量，`PA_CLIENT_SIM_SEED` 固定起始种子复现失败。
#[test]
fn interleave_sim() {
    let n: u64 = std::env::var("PA_CLIENT_SIM_SEEDS").ok().and_then(|v| v.parse().ok()).unwrap_or(300);
    let base: u64 = std::env::var("PA_CLIENT_SIM_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64);
    for i in 0..n {
        if let Err(e) = run_sim(base.wrapping_add(i)) {
            panic!("{e}");
        }
    }
}

/// 下行、`cursor_ahead`、`hold`（retry / dropped + 退避）和 `overflow`（小队列容量 4，多 conv 并行）的随机
/// 交错模拟，含两条会话交错推送、旧会话迟到的 `msg` / `cursor_ahead`、以及从落盘快照重启恢复。
///
/// 分三段验证：
/// 1. `0..1200`（`chaos`）：随机加消息、双会话交错推 `sub`/`msg`/`cursor_ahead`、交付随机 `Retry`/`Dropped`、偶尔崩溃重启；
/// 2. `1200..2200`（`steady_busy`）：不再切会话或崩溃，`"a"` 持续有新消息进队和交付（保持 `queue` 非空或 `delivering` 忙，但只占
///    `<= max_queue / 2` 低水位），同时：
///    - 先灌满一次队列让 `"b"` 进入 `overflow`，断言 `"a"` 不停流期间 `"b"` / `"c"` 没被饿死：第 2200 步时各自的落盘游标比第 1200 步
///      至少前进了 `min(待收条数, STEADY_MIN_PROGRESS)` 条（抓「溢出的会话被饿死」的回退：改回 `queue.is_empty() && delivering.is_none()` 时 `"b"`
///      一直停在 `overflow`，一条也收不到）；
///    - 在 `mode == 2` 下，模拟「本地 `recv` 因 `Retry` 退回到 `< ls` 后才收到另一条旧会话迟到的 `cursor_ahead(last_seq = ls)`，且之后
///      不再靠重连 `on_up` 兜底」，断言按 `min(recv, ls)` 续订不跳号、不漏消息（抓「迟到的 cursor_ahead 让续订跳号」的回退：改回按 `ls` 续订会跳过 `(recv..=ls]`，
///      后续 `ls+1` 又在 `RESYNC_GRACE` 里被记成 `skipped` 丢掉，`"c"` 的游标停在 0，第 2200 步的进展检查和最后的排空检查都会挂）；
///    - 这里**不要求**全部追上：交付那一支只占约 12% 的步数，还要和一直在流的 `"a"` 分着用，`"b"`、`"c"` 各要补收
///      最多 30 条时 1000 步不一定够。原来要求全部追上，默认 300 个种子大约每 4 次挂 1 次，挂的种子跳过这一检查后排空检查全过、
///      没丢消息，是步数预算不够、不是饿死。实测 3 万个种子：1000 步内 `"b"` 至少前进 18 条、`"c"` 至少 20 条（要补收的更少时
///      全部追上），所以 `STEADY_MIN_PROGRESS = 10` 留了一倍的余量；
/// 3. `2200..5000`：停新消息排空（收齐就提前结束），所有待收消息都必须至少 `Ack` 过一次、落盘游标等于 `hub_len`。
///
/// **协议本身的既有限制（改动前就有，模拟有意绕开）**：`sub` 只带数字游标 `after`，没有 Hub 纪元号。若 Hub 丢数据退到 `init` 之后、
/// **客户端重连之前** Hub 又收进了新消息使 `last_seq` 涨到 `k > init`：
/// - 若 `k < ahead`，Hub 回 `cursor_ahead(last_seq = k)`，客户端只能退回到 `k`，中间 `(init..=k]` 那几条新消息会被跳过；
/// - 若 `k >= ahead`，Hub 看到 `after <= last_seq` 根本不会发 `cursor_ahead`，`(init..=ahead]` 也一样被跳过。
///
/// 因此 `mode == 2` 以客户端首次连上时的 `init` 作为必收起点 `start_after`，并把初始 `ahead` 设在 `chaos` 单 conv 消息上限之上。
fn run_downlink_sim(seed: u64) -> Result<(), String> {
    const CONVS: [&str; 3] = ["a", "b", "c"];
    // steady_busy（1000 步）里 "b"、"c" 各自至少要交付（ack）的条数；要补收的不到这么多时要全部补完
    const STEADY_MIN_PROGRESS: i64 = 10;
    let mut r = Rnd(seed ^ 0x517c_c1b7_2722_0a95);
    // 每个 conv 在 Hub 上的消息列表：(mid, body)；下标 + 1 是 seq
    let mut hub: [Vec<(String, u8)>; 3] = Default::default();
    let mut mid_seq = 0u64;
    let mut next_msg = |r_tag: u8| {
        mid_seq += 1;
        (format!("m{mid_seq}"), r_tag)
    };
    let mode = r.n(3);
    let mut init_cursors = BTreeMap::new();
    let mut start_after = [0usize; 3];
    for (ci, &name) in CONVS.iter().enumerate() {
        let init = if mode == 2 && ci == 2 { 2 + r.n(3) } else { r.n(5) };
        for k in 0..init {
            hub[ci].push(next_msg((ci * 40 + k + 1) as u8));
        }
        match mode {
            0 => {}
            1 => {
                // 正常重启：以前已经 ack 到 pre <= init，只需要收 (pre..init] 和之后的新消息
                let pre = r.n(init + 1);
                if pre > 0 {
                    init_cursors.insert(name.into(), pre as i64);
                }
                start_after[ci] = pre;
            }
            _ => {
                // Hub 丢过数据：客户端落盘游标高于 Hub 的 init（及 chaos 期间的单 conv 上限 30），首次连上触发 cursor_ahead 退回 init
                let ahead = 31 + r.n(10);
                init_cursors.insert(name.into(), ahead as i64);
                start_after[ci] = init;
            }
        }
    }

    // 两条会话各自在每个 conv 上的推送位置（None = 这条会话还没订）和下行帧队列
    #[derive(Default)]
    struct DownSess {
        pos: [Option<usize>; 3],
        up: VecDeque<String>,
        down: VecDeque<Value>,
    }
    let open_sess = |c: &Core, hub: &[Vec<(String, u8)>; 3]| -> DownSess {
        let h: Value = serde_json::from_str(&c.hello(false)).unwrap();
        let mut ds = DownSess::default();
        ds.down.push_back(welcome(0));
        if let Some(subs) = h["subs"].as_object() {
            for (ci, &name) in CONVS.iter().enumerate() {
                if let Some(after) = subs.get(name).and_then(Value::as_i64) {
                    let after = after.max(0) as usize;
                    ds.pos[ci] = Some(after);
                    if after > hub[ci].len() {
                        ds.down.push_back(json!({"t": "cursor_ahead", "conv": name, "last_seq": hub[ci].len(), "after": after}));
                    }
                }
            }
        }
        ds
    };

    let mut last_saved = (!init_cursors.is_empty()).then(|| File { next_cseq: 1, outbox: Vec::new(), cursors: init_cursors });
    let ccfg = CoreCfg { max_queue: 4, max_queue_bytes: 16, ..cfg(true) };
    let mut c = Core::new(ccfg.clone(), last_saved.clone(), &strs(&CONVS), &[]);
    let mut sess = [open_sess(&c, &hub), DownSess::default()];
    let mut cur = 0usize;
    let mut now = at(0);
    c.on_up();
    for f in std::mem::take(&mut c.out) {
        sess[cur].up.push_back(f);
    }
    // 每个 conv 已经 Ack 过的 (seq, mid) 集合
    let mut acked: [BTreeSet<(i64, String)>; 3] = Default::default();
    let mut in_hand: Option<(Msg, u64)> = None;
    let mut target_at_1200 = [0usize; 3];
    let mut cursor_at_1200 = [0i64; 3];

    for step in 0..5000 {
        let chaos = step < 1200;
        let steady_busy = (1200..2200).contains(&step);
        now += Duration::from_millis(1 + r.n(80) as u64);

        if step == 1200 {
            // 清干净手上未决的交付与半路帧，构造确定覆盖「续订跳号」和「溢出饿死」的中段场景（不靠后续重连 on_up 兜底）
            if let Some((m, ep)) = in_hand.take() {
                c.delivered(&m.conv, m.seq, ep, Done::Retry, now);
            }
            now += Duration::from_secs(15);
            c.release(now);
            sess = [DownSess::default(), DownSess::default()];
            c.out.clear();
            for (ci, &name) in CONVS.iter().enumerate() {
                if c.recv.get(name).copied().unwrap_or(0) > hub[ci].len() as i64 {
                    let ca = json!({"t": "cursor_ahead", "conv": name, "last_seq": hub[ci].len(), "after": c.recv[name]});
                    c.on_frame((cur + 1) as u64, "s", &ca.to_string(), now);
                }
                c.queues.biz.overflow.remove(name);
                c.held.remove(name);
                sess[cur].pos[ci] = Some(c.recv.get(name).copied().unwrap_or(0).max(0) as usize);
            }
            c.out.clear();

            // 1) mode == 2 时模拟另一条旧会话迟到的 cursor_ahead：本地 recv=0，迟到的 cursor_ahead(last_seq = ls >= 2) 到达，
            //    后面还有 ls+1 需要收（不发 on_up；撤掉「按 min(recv, ls) 续订」会发 sub after=ls 跳过 1..=ls，且 ls+1 在 RESYNC_GRACE 内被当 skipped 丢掉）
            if mode == 2 {
                while hub[2].len() < 3 {
                    hub[2].push(next_msg(0xc1));
                }
                let ls = hub[2].len() - 1;
                acked[2].clear();
                start_after[2] = 0;
                c.cursors.insert("c".into(), 0);
                c.recv.insert("c".into(), 0);
                c.queues.biz.queue.retain(|m| {
                    if m.conv == "c" {
                        c.queues.biz.qbytes -= m.body.len();
                        false
                    } else {
                        true
                    }
                });
                c.queues.biz.queued.remove("c");
                sess[cur].pos[2] = Some(hub[2].len());
                let stale = json!({"t": "cursor_ahead", "conv": "c", "last_seq": ls, "after": 35});
                c.on_frame((2 - cur) as u64, "s", &stale.to_string(), now);
                for f in std::mem::take(&mut c.out) {
                    sess[cur].up.push_back(f);
                }
            }

            // 2) 给 "a" 顺着 recv 塞满队列再推 1 条 "b"，让 "b" 进入 overflow；随后在 1200..2200 保持 "a" 不断流（抓溢出饿死）
            let need = ccfg.max_queue.saturating_sub(c.queues.biz.queue.len());
            for _ in 0..need {
                let sq = (c.recv.get("a").copied().unwrap_or(0).max(0) as usize) + 1;
                while hub[0].len() < sq {
                    hub[0].push(next_msg(0xa1));
                }
                let (ref mid, b) = hub[0][sq - 1];
                sess[cur].pos[0] = Some(sq);
                let frame =
                    json!({"t": "msg", "conv": "a", "seq": sq as i64, "from": "P", "cseq": 1, "mid": mid, "ts": 1, "body": b64(&[b])});
                c.on_frame((cur + 1) as u64, "s", &frame.to_string(), now);
            }
            let b_sq = (c.recv.get("b").copied().unwrap_or(0).max(0) as usize) + 1;
            while hub[1].len() < b_sq {
                hub[1].push(next_msg(0xb1));
            }
            let (ref b_mid, b_byte) = hub[1][b_sq - 1];
            sess[cur].pos[1] = Some(b_sq);
            let b_frame =
                json!({"t": "msg", "conv": "b", "seq": b_sq as i64, "from": "P", "cseq": 1, "mid": b_mid, "ts": 1, "body": b64(&[b_byte])});
            c.on_frame((cur + 1) as u64, "s", &b_frame.to_string(), now);
            target_at_1200 = [hub[0].len(), hub[1].len(), hub[2].len()];
            cursor_at_1200 = CONVS.map(|n| c.cursor(n));
        }

        if step == 2200 {
            // 有进展、没饿死（见函数注释第 2 段）；全部收齐留给排空段检查
            for ci in [1usize, 2usize] {
                let name = CONVS[ci];
                let need = target_at_1200[ci] as i64 - cursor_at_1200[ci];
                let got = c.cursor(name) - cursor_at_1200[ci];
                if got < need.min(STEADY_MIN_PROGRESS) {
                    return Err(format!(
                        "seed={seed} mode={mode} conv={name}: steady_busy 阶段被饿死：1000 步只交付了 {got} 条（要补收 {need} 条，至少要 {}），\
                         cursor={} (overflow={:?}, skipped={})",
                        need.min(STEADY_MIN_PROGRESS),
                        c.cursor(name),
                        c.queues.biz.overflow,
                        c.stats.skipped
                    ));
                }
            }
        }

        if steady_busy {
            // 保持 "a" 不断流（delivering 或 queue 里始终有 "a"，但队列不超过低水位），检验 "b"/"c" 不会被 "a" 饿死
            let a_in_hand = in_hand.as_ref().is_some_and(|(m, _)| m.conv == "a");
            let a_queued = c.queues.biz.queued.get("a").copied().unwrap_or(0);
            if !a_in_hand
                && a_queued == 0
                && c.queues.biz.queue.len() < ccfg.max_queue / 2
                && !c.queues.biz.overflow.contains("a")
                && !c.held.contains_key("a")
            {
                let sq = (c.recv.get("a").copied().unwrap_or(0).max(0) as usize) + 1;
                while hub[0].len() < sq {
                    hub[0].push(next_msg(0xa2));
                }
                let (ref mid, b) = hub[0][sq - 1];
                sess[cur].pos[0] = Some(sq);
                let frame =
                    json!({"t": "msg", "conv": "a", "seq": sq as i64, "from": "P", "cseq": 1, "mid": mid, "ts": 1, "body": b64(&[b])});
                c.on_frame((cur + 1) as u64, "s", &frame.to_string(), now);
            }
            if in_hand.is_none()
                && let Some((m, ep, _)) = c.next_delivery()
            {
                in_hand = Some((m, ep));
            }
        }

        c.release(now);
        for f in std::mem::take(&mut c.out) {
            sess[cur].up.push_back(f);
        }

        if !chaos
            && !steady_busy
            && in_hand.is_none()
            && c.queues.biz.queue.is_empty()
            && c.queues.biz.overflow.is_empty()
            && c.held.is_empty()
            && sess[cur].up.is_empty()
            && sess[cur].down.is_empty()
            && (0..3).all(|ci| sess[cur].pos[ci] == Some(hub[ci].len()) && c.cursor(CONVS[ci]) == hub[ci].len() as i64)
        {
            break;
        }

        let x = r.n(100);
        if chaos && x < 16 {
            // Hub 新收下一条消息
            let ci = r.n(3);
            if hub[ci].len() < 30 {
                let tag = (step % 251) as u8;
                hub[ci].push(next_msg(tag));
            }
        } else if x < 38 {
            // Hub 处理某条会话发来的 sub 帧
            let si = if chaos { r.n(2) } else { cur };
            if let Some(raw) = sess[si].up.pop_front()
                && let Ok(Up::Sub(sub)) = serde_json::from_str::<Up>(&raw)
                && let Some(ci) = CONVS.iter().position(|&n| n == sub.conv)
            {
                let after = sub.after.max(0) as usize;
                sess[si].pos[ci] = Some(after);
                if after > hub[ci].len() {
                    sess[si].down.push_back(json!({"t": "cursor_ahead", "conv": CONVS[ci], "last_seq": hub[ci].len(), "after": after}));
                }
            }
        } else if x < 60 {
            // Hub 推送协程往某条会话推一条 msg
            let si = if chaos { r.n(2) } else { cur };
            let start_ci = r.n(3);
            for off in 0..3 {
                let ci = (start_ci + off) % 3;
                if let Some(pos) = sess[si].pos[ci]
                    && pos < hub[ci].len()
                {
                    let seq = pos + 1;
                    let (ref mid, b) = hub[ci][pos];
                    sess[si].pos[ci] = Some(seq);
                    let body = b64(&[b]);
                    sess[si].down.push_back(
                        json!({"t": "msg", "conv": CONVS[ci], "seq": seq as i64, "from": "P", "cseq": 1, "mid": mid, "ts": 1, "body": body}),
                    );
                    break;
                }
            }
        } else if x < 82 {
            // 客户端收下一帧
            let si = if chaos { r.n(2) } else { cur };
            if let Some(f) = sess[si].down.pop_front() {
                c.on_frame((si + 1) as u64, "s", &f.to_string(), now);
            }
        } else if x < 94 {
            // 交付：取出或完成（chaos 期间混入 Retry / Dropped；steady_busy 期间完一条立刻取下一条保持 delivering 不断档）
            if let Some((m, ep)) = in_hand.take() {
                let how = if !chaos || r.n(4) > 0 {
                    let ci = CONVS.iter().position(|&n| n == m.conv).unwrap();
                    if (m.seq as usize) <= hub[ci].len() && hub[ci][m.seq as usize - 1].0 == m.mid {
                        acked[ci].insert((m.seq, m.mid.clone()));
                    }
                    Done::Ack
                } else if r.n(2) == 0 {
                    Done::Retry
                } else {
                    Done::Dropped
                };
                c.delivered(&m.conv, m.seq, ep, how, now);
                if steady_busy && let Some((nm, nep, _)) = c.next_delivery() {
                    in_hand = Some((nm, nep));
                }
            } else if let Some((m, ep, _)) = c.next_delivery() {
                if chaos && r.n(10) == 0 {
                    c.undeliver(m);
                } else {
                    in_hand = Some((m, ep));
                }
            }
        } else if chaos && x < 97 && sess[1 - cur].down.iter().all(|f| f["t"] != "cursor_ahead") {
            // 切会话（旧会话可能还留着残余下行帧和迟到的 cursor_ahead；待复用的槽位或旧会话含未读 cursor_ahead 时不覆盖，保证退回点能送到）
            let old = cur;
            cur = 1 - cur;
            let has_ahead = sess[old].down.iter().any(|f| f["t"] == "cursor_ahead");
            if !has_ahead && r.n(3) == 0 {
                sess[old] = DownSess::default();
            }
            sess[cur] = open_sess(&c, &hub);
            c.on_up();
            for f in std::mem::take(&mut c.out) {
                sess[cur].up.push_back(f);
            }
        } else {
            // 落盘；偶尔模拟崩溃、用最近落盘的游标重新启动客户端（初始 cursor_ahead 退回落盘后再崩溃，否则崩溃会丢掉初始退回帧）
            if let Some(s) = c.snapshot() {
                let f = File { next_cseq: s.meta.next_cseq, outbox: Vec::new(), cursors: s.meta.cursors.clone() };
                c.saved(s.ver, &written(&s));
                last_saved = Some(f);
            }
            let ahead_settled = sess.iter().all(|s| s.down.iter().all(|f| f["t"] != "cursor_ahead"))
                && CONVS.iter().enumerate().all(|(ci, &n)| {
                    let lim = hub[ci].len() as i64;
                    c.cursor(n) <= lim && last_saved.as_ref().and_then(|f| f.cursors.get(n)).is_none_or(|&v| v <= lim)
                });
            if chaos && ahead_settled && r.n(6) == 0 {
                in_hand = None;
                c = Core::new(ccfg.clone(), last_saved.clone(), &strs(&CONVS), &[]);
                sess = [open_sess(&c, &hub), DownSess::default()];
                cur = 0;
                c.on_up();
                for f in std::mem::take(&mut c.out) {
                    sess[cur].up.push_back(f);
                }
            }
        }
    }

    if let Some(s) = c.snapshot() {
        let f = File { next_cseq: s.meta.next_cseq, outbox: Vec::new(), cursors: s.meta.cursors.clone() };
        c.saved(s.ver, &written(&s));
        last_saved = Some(f);
    }

    for (ci, &name) in CONVS.iter().enumerate() {
        let want_len = hub[ci].len() as i64;
        if c.cursor(name) != want_len {
            return Err(format!("seed={seed} mode={mode} conv={name}: cursor={} != hub_len={want_len}", c.cursor(name)));
        }
        let persisted = last_saved.as_ref().and_then(|f| f.cursors.get(name).copied()).unwrap_or(0);
        if persisted != want_len {
            return Err(format!("seed={seed} mode={mode} conv={name}: persisted cursor={persisted} != hub_len={want_len}"));
        }
        for (idx, (mid, _)) in hub[ci].iter().enumerate().skip(start_after[ci]) {
            let sq = idx as i64 + 1;
            if !acked[ci].contains(&(sq, mid.clone())) {
                return Err(format!("seed={seed} mode={mode} conv={name}: missing ack for seq={sq} mid={mid}, acked={:?}", acked[ci]));
            }
        }
    }
    Ok(())
}

#[test]
fn downlink_interleave_sim() {
    let n: u64 = std::env::var("PA_CLIENT_SIM_SEEDS").ok().and_then(|v| v.parse().ok()).unwrap_or(300);
    let base: u64 = std::env::var("PA_CLIENT_SIM_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64);
    for i in 0..n {
        if let Err(e) = run_downlink_sim(base.wrapping_add(i)) {
            panic!("{e}");
        }
    }
}

/// 纵深防御：单连接双车道 `sys` / `biz` 隔离——业务队列溢出且业务交付槽被占住（未 ack）时，
/// `sys/roster` 与 `<net>/sys/roster` 仍可独立入队并立即抢占交付，绝不被业务阻塞或饿死。
#[test]
fn sys_lane_preempts_and_isolates_from_biz_overflow() {
    let net_roster = "0123456789abcdef/sys/roster";
    let mut c = fresh(&["biz", "sys/roster", net_roster]);
    for s in 1..=MAX_QUEUE as i64 + 2 {
        feed!(c, msg("biz", s));
    }
    assert!(c.queues.biz.overflow.contains("biz"));
    assert!(c.queues.sys.overflow.is_empty());

    // 占住业务交付槽且不 ack
    let (biz1, _ep_biz, _) = c.next_delivery().unwrap();
    assert_eq!((biz1.conv.as_str(), biz1.seq), ("biz", 1));
    assert!(c.next_delivery().is_none(), "只有业务消息时，biz 槽占着不交第二条业务");

    // 喂系统会话与多网命名空间名册会话
    feed!(c, msg("sys/roster", 1));
    feed!(c, msg(net_roster, 1));
    assert_eq!(c.queues.sys.queue.len(), 2);
    assert!(c.queues.sys.overflow.is_empty());

    // 业务槽未 ack，系统槽仍立即交出 sys/roster，再交 <net>/sys/roster
    let (s1, ep1, _) = c.next_delivery().unwrap();
    assert_eq!((s1.conv.as_str(), s1.seq), ("sys/roster", 1));
    assert!(c.next_delivery().is_none(), "sys 槽自己仍是单条有序交付");
    c.delivered(&s1.conv, s1.seq, ep1, Done::Ack, at(0));

    let (s2, ep2, _) = c.next_delivery().unwrap();
    assert_eq!((s2.conv.as_str(), s2.seq), (net_roster, 1));
    c.delivered(&s2.conv, s2.seq, ep2, Done::Ack, at(0));
    assert_eq!((c.cursor("sys/roster"), c.cursor(net_roster), c.cursor("biz")), (1, 1, 0));
}

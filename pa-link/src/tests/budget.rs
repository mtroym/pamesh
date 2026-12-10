//! 会话额度的回归测试：没做决定的处理函数按对端算、CLOSE 结束而数据没读走时预留不放、换了 inc 的 `new` 不被自己的
//! 旧会话挡住。

use super::*;
use crate::node::Channel;
use crate::wire::sess::{self as sf, FrameKind};
use std::sync::atomic::AtomicUsize;
use tokio::sync::mpsc;

// ═════════════ 没做决定的处理函数按（本地身份，对端）算 ═════════════

/// c 这一侧手写的会话（对 b）：自己数 `seq`、发 OPEN / RESET / 违规帧，读 b 回的会话帧。
struct Raw {
    t: Transport,
    nt: Arc<NoiseTransport>,
    seq: u64,
}

impl Raw {
    async fn new(h: &Hs, inc: Inc) -> Raw {
        let mut m = h.msg1(Mode::New);
        m.inc = inc;
        let HsOut::Ok { mut t, nt, .. } = h.send(h.craft(&m)).await else { panic!("new") };
        Hs::confirm_ping(&mut t, &nt).await;
        Raw { t, nt, seq: 0 }
    }

    async fn frame(&mut self, f: &[u8]) {
        self.seq += 1;
        Hs::confirm(&mut self.t, &self.nt, rf::encode_sess(self.seq, 0, f)).await;
    }

    async fn open(&mut self, ch: u32) {
        self.frame(&sf::encode_open(ch, "hold", b"")).await;
    }

    async fn reset(&mut self, ch: u32) {
        self.frame(&sf::encode(FrameKind::Reset, ch, b"")).await;
    }

    /// 等 b 在 `ch` 上回的 REJECT，返回原因；3 秒没有新帧 → `None`。
    async fn reject_of(&mut self, ch: u32) -> Option<Vec<u8>> {
        loop {
            if let RouteFrame::Sess { frame, .. } = Hs::next(&mut self.t, &self.nt).await?
                && let Ok(f) = sf::check_arrival(&frame)
                && f.ch == ch
                && f.kind == FrameKind::Reject
            {
                return Some(f.content.to_vec());
            }
        }
    }
}

/// 不理取消、把句柄挪走攥着的处理函数 `hold`：返回（攥着的句柄，调过几次）。
fn hold(node: &LinkNode) -> (Arc<Mutex<Vec<OpenRequest>>>, Arc<AtomicUsize>) {
    let held: Arc<Mutex<Vec<OpenRequest>>> = Default::default();
    let calls = Arc::new(AtomicUsize::new(0));
    let (h, c) = (held.clone(), calls.clone());
    node.handle("hold", move |req: OpenRequest| {
        let (h, c) = (h.clone(), c.clone());
        async move {
            c.fetch_add(1, Ordering::SeqCst);
            h.lock().unwrap().push(req);
        }
    })
    .unwrap();
    (held, calls)
}

/// 对方在一个会话里让 32 个处理函数攥着句柄不放，再自己违规把会话拆掉，换个会话接着来——每会话 32 个的上限
/// 拦不住，没做决定的处理函数跟着会话数无限涨。修了以后按（本地身份，对端）合起来算，到 128 个新来的 OPEN 回 REJECT
/// `limit`、不调处理函数；攥着的句柄放掉以后恢复。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn undecided_handlers_capped_per_peer_across_sessions() {
    timeout(secs(60), async {
        let lim = Limits::default();
        let h = Hs::with(lim.clone()).await;
        let (held, calls) = hold(&h.env.b);
        let inc = Inc(crypto::random());
        let per = lim.handlers_undecided as u32;
        let rounds = lim.handlers_undecided_per_peer / lim.handlers_undecided;
        for round in 0..rounds {
            let mut r = Raw::new(&h, inc).await;
            // 等回应的 OPEN 最多 16 个：开一批、等处理函数攥住、RESET 掉，再开下一批
            let mut ch = 1;
            for batch in 0..per / 16 {
                for _ in 0..16 {
                    r.open(ch).await;
                    ch += 2;
                }
                let want = round * lim.handlers_undecided + (batch as usize + 1) * 16;
                wait_until("handlers hold the requests", secs(5), || held.lock().unwrap().len() == want).await;
                if batch + 1 < per / 16 {
                    for c in (ch - 32..ch).step_by(2) {
                        r.reset(c).await;
                    }
                }
            }
            // 违规（本端奇偶的号上发 OPEN）：b 拆掉这个会话，攥着的句柄还在
            r.open(2).await;
            wait_until("b tears the session down", secs(5), || h.b_sessions() == 0).await;
        }
        assert_eq!(held.lock().unwrap().len(), lim.handlers_undecided_per_peer);
        let mut r = Raw::new(&h, inc).await;
        r.open(1).await;
        assert_eq!(r.reject_of(1).await.as_deref(), Some(&b"limit"[..]), "到了每对端的上限：REJECT limit");
        sleep(ms(200)).await;
        assert_eq!(calls.load(Ordering::SeqCst), lim.handlers_undecided_per_peer, "到上限以后不调处理函数");
        // 放掉攥着的句柄：名额回来了
        drop(std::mem::take(&mut *held.lock().unwrap()));
        r.open(3).await;
        wait_until("handler runs again", secs(5), || calls.load(Ordering::SeqCst) == lim.handlers_undecided_per_peer + 1).await;
    })
    .await
    .unwrap();
}

// ═════════════ 两边 CLOSE 结束、接收缓冲里还有数据时预留不放 ═════════════

/// 服务 `sink`：接受、马上关掉自己的写方向，把通道交给测试（不读）。
fn sink(node: &LinkNode) -> mpsc::UnboundedReceiver<Channel> {
    let (tx, rx) = mpsc::unbounded_channel();
    node.handle("sink", move |req: OpenRequest| {
        let tx = tx.clone();
        async move {
            let Ok(mut ch) = req.accept(b"").await else { return };
            let _ = ch.shutdown().await;
            let _ = tx.send(ch);
        }
    })
    .unwrap();
    rx
}

/// a 往 b 的 `sink` 写 `n` 字节、关写方向；等到 b 这边通道两边都 CLOSE 了（数据一个字节没读）。返回 b 这边的通道句柄。
async fn closed_unread(env: &Env, sess: SessId, rx: &mut mpsc::UnboundedReceiver<Channel>, n: usize) -> Channel {
    let mut ca = env.a.dial("b", "sink", b"").await.expect("dial sink");
    ca.write_all(&vec![7u8; n]).await.unwrap();
    ca.shutdown().await.unwrap();
    let cb = timeout(secs(5), rx.recv()).await.unwrap().unwrap();
    let mut rest = vec![];
    timeout(secs(5), ca.read_to_end(&mut rest)).await.unwrap().unwrap();
    assert!(rest.is_empty());
    let a = env.fpr("a");
    wait_until("channel ended on b", secs(5), || env.b.with_core(&a, sess, |c| (c.open_channels(), c.chans_len())) == Some((0, 1))).await;
    sleep(ms(100)).await;
    cb
}

/// 建好会话、b 这边只剩会话预留以后返回（b 的 host，a 的 FPR，会话预留，通道预留）。
async fn reserve_env(env: &Env) -> (Arc<crate::node::host::Host>, Fpr, u64, u64) {
    let lim = Limits::default();
    let (host, a) = (env.b.node().host.clone(), env.fpr("a"));
    wait_until("only the session reserve", secs(5), || host.peer_used(&a) == lim.session_reserve).await;
    (host, a, lim.session_reserve, lim.channel_reserve)
}

/// 两边 CLOSE 结束、b 一个字节没读：预留一直占着，读空了才放。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closed_channel_keeps_reserve_until_drained() {
    timeout(secs(30), async {
        let env = Env::new(Carrier::Pipe).await;
        let mut rx = sink(&env.b);
        let sess = env.connect().await;
        let (host, a, sr, cr) = reserve_env(&env).await;
        let mut cb = closed_unread(&env, sess, &mut rx, 50_000).await;
        assert_eq!(host.peer_used(&a), sr + cr, "数据还在接收缓冲里：预留不放");
        let mut buf = vec![0u8; 20_000];
        let n = cb.read(&mut buf).await.unwrap();
        assert!(n > 0 && n < 50_000);
        assert_eq!(host.peer_used(&a), sr + cr, "没读空：还不放");
        let mut got = vec![];
        cb.read_to_end(&mut got).await.unwrap();
        assert_eq!(n + got.len(), 50_000);
        assert_eq!(host.peer_used(&a), sr, "读空了：放");
        drop(cb);
        sleep(ms(100)).await;
        assert_eq!(host.peer_used(&a), sr, "只放一次");
    })
    .await
    .unwrap();
}

/// 同上，没读空句柄就 drop 了：drop 时放。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closed_channel_releases_reserve_on_handle_drop() {
    timeout(secs(30), async {
        let env = Env::new(Carrier::Pipe).await;
        let mut rx = sink(&env.b);
        let sess = env.connect().await;
        let (host, a, sr, cr) = reserve_env(&env).await;
        let cb = closed_unread(&env, sess, &mut rx, 50_000).await;
        assert_eq!(host.peer_used(&a), sr + cr, "数据还在接收缓冲里：预留不放");
        drop(cb);
        assert_eq!(host.peer_used(&a), sr, "句柄 drop：放");
    })
    .await
    .unwrap();
}

/// 会话先结束了（计时协程已经退出）才读空：照样放回去，不漏。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closed_channel_drained_after_session_end_releases_reserve() {
    timeout(secs(30), async {
        let env = Env::new(Carrier::Pipe).await;
        let mut rx = sink(&env.b);
        let sess = env.connect().await;
        let (host, a, _sr, cr) = reserve_env(&env).await;
        let mut cb = closed_unread(&env, sess, &mut rx, 50_000).await;
        env.a.close().await;
        wait_until("b's session is gone", secs(10), || env.b.sessions().is_empty()).await;
        wait_until("session reserve back", secs(5), || host.peer_used(&a) <= cr).await;
        sleep(ms(200)).await;
        assert_eq!(host.peer_used(&a), cr, "会话结束了，没读的数据还在：通道预留不放");
        let mut got = vec![];
        cb.read_to_end(&mut got).await.unwrap();
        assert_eq!(got.len(), 50_000);
        assert_eq!(host.peer_used(&a), 0, "会话结束以后读空：照样放");
        drop(cb);
        assert_eq!(env.hosts[0].usage().0, 0);
    })
    .await
    .unwrap();
}

// ═════════════ 换了 inc 的 new 不被自己的旧会话挡住 ═════════════

/// 读到 BYE 为止，返回原因（中间的帧跳过）；断开、3 秒没有新帧 → `None`。
async fn bye_of(t: &mut Transport, nt: &NoiseTransport) -> Option<Vec<u8>> {
    loop {
        if let RouteFrame::Bye { reason } = Hs::next(t, nt).await? {
            return Some(reason.to_vec());
        }
    }
}

/// c 的旧实例和 b 的两个会话占满了 c 的份额（份额 = 2 个会话）。c 重启、换了 `inc` 来 `new`：修之前第 6 步按
/// 份额回 `busy`，要等旧会话自己结束；修了以后旧实例在 b 上的会话不算（确认之后第 4 条马上结束它们），建得起来，旧会话收到
/// BYE `newinc`，预留回落到一个会话。同一个实例再来照样 `busy`；c 的新实例去同一个 `LinkHost` 的另一个本地身份 d（d 上没有
/// 旧实例的会话）照样 `busy`。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_inc_not_blocked_by_own_old_sessions() {
    timeout(secs(40), async {
        let sr = Limits::default().session_reserve;
        let h = Hs::with(Limits { budget: 8 * sr, ..Limits::default() }).await;
        let idd = h.env.roster.add("d", Kind::Device);
        let _d = h.env.hosts[0].add_node(idd, None).unwrap();
        let with_inc = |inc: Inc| {
            let mut m = h.msg1(Mode::New);
            m.inc = inc;
            m
        };
        let (old, new) = (Inc(crypto::random()), Inc(crypto::random()));
        let mut held = Vec::new();
        for i in 0..2 {
            let HsOut::Ok { mut t, nt, .. } = h.send(h.craft(&with_inc(old))).await else { panic!("old {i}") };
            Hs::confirm_ping(&mut t, &nt).await;
            held.push((t, nt));
        }
        let (host, c) = (h.env.b.node().host.clone(), h.env.fpr("c"));
        assert_eq!(host.peer_used(&c), 2 * sr, "份额满了");
        let o = h.send(h.craft(&with_inc(old))).await;
        assert!(matches!(o, HsOut::Err(HsErr::Busy)), "同一个实例：{o:?}");
        let mut to_d = h.craft(&with_inc(new));
        to_d.to = "d".into();
        to_d.to_pub = h.env.roster.member("d").unwrap().kex_pub;
        let o = h.send(to_d).await;
        assert!(matches!(o, HsOut::Err(HsErr::Busy)), "d 上没有旧实例的会话：{o:?}");
        let o = h.send(h.craft(&with_inc(new))).await;
        let HsOut::Ok { mut t, nt, .. } = o else { panic!("新实例对 b：{o:?}") };
        Hs::confirm_ping(&mut t, &nt).await;
        for (t, nt) in &mut held {
            assert_eq!(bye_of(t, nt).await.as_deref(), Some(&b"newinc"[..]), "旧实例的会话");
        }
        wait_until("old sessions gone", secs(5), || h.b_sessions() == 1).await;
        wait_until("reserve back to one session", secs(5), || host.peer_used(&c) == sr).await;
    })
    .await
    .unwrap();
}

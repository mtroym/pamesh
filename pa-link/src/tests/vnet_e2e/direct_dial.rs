//! 直连接进 `LinkNode` 以后的几条回归：主控方拨号和尝试结束、判定的先后，
//! 起来时读不到网卡，名册变了当场结束尝试。
//! 复用 `vnet_e2e` 的两边（`VirtualNet`、`FakeHub`、暂停时钟），走完整的生产路径。

use super::*;
use crate::direct::attempt::{EndWhy, Scope};
use crate::transport::{MsgStream, RecvEnd, Transport};
use tokio::sync::{Notify, Semaphore};

/// 主控方第一条 QUIC 承载上收到的第一条消息（Noise 第 2 条）先扣住：收到时报 `got`，等 `go` 放行才交给握手。
/// 把「响应方已经收下第 1 条、回了第 2 条，主控方还没读到」这一刻钉住。
struct HoldFirst {
    inner: Box<dyn MsgStream>,
    hold: Option<(Arc<Notify>, Arc<Semaphore>)>,
}

#[async_trait::async_trait]
impl MsgStream for HoldFirst {
    async fn recv(&mut self) -> Result<Bytes, RecvEnd> {
        let m = self.inner.recv().await?;
        if let Some((got, go)) = self.hold.take() {
            got.notify_one();
            let _ = go.acquire().await;
        }
        Ok(m)
    }
}

/// host 0 的承载包装：Relay 照 `vnet_e2e` 加延迟，第一条 QUIC 承载套上 [`HoldFirst`]。
fn hold_first_quic(got: Arc<Notify>, go: Arc<Semaphore>) -> WrapFn {
    let armed = Arc::new(Mutex::new(Some((got, go))));
    let relay = relay_delay();
    Arc::new(move |k, t: Transport| {
        if k != RouteKind::Quic {
            return relay(k, t);
        }
        let Some(hold) = armed.lock().unwrap().take() else { return t };
        Transport { stream: Box::new(HoldFirst { inner: t.stream, hold: Some(hold) }), ..t }
    })
}

/// 这个节点上（唯一的那个会话）的尝试作用域。
fn scope_of(w: &World, n: &LinkNode, local: &str, peer: &str) -> Scope {
    let sess = n.sessions()[0].id;
    Scope { local: local.into(), peer: w.roster.member(peer).expect("member").fpr, sess }
}

/// 节点收到的 `route` CTRL 里，这个 `a` 的那几条的 `ok`（按处理先后）。
fn route_oks(n: &LinkNode, a: AttemptId) -> Vec<bool> {
    n.node().host.route_ctrls.lock().unwrap().iter().filter(|(x, _)| *x == a).map(|(_, ok)| *ok).collect()
}

#[tokio::test(start_paused = true)]
async fn dial_done_after_attempt_ended_is_not_attached() {
    timeout(secs(300), async {
        // 主控方的拨号握手到一半时尝试结束了（收到回复起 25 秒到点、正在拨的要放弃），已经发了
        // `route` `ok:false`、记了一档退避。握手走完以后这条直连不能再挂上：挂上就会验证、再发一次 `ok:true`，
        // 退避被 Ok 清零（同一个 `a` 先 fail 后 ok）
        let got = Arc::new(Notify::new());
        let go = Arc::new(Semaphore::new(0));
        let (g, o) = (got.clone(), go.clone());
        let w = lan_cfg(Plat::Linux, move |i, c| {
            if i == 0 {
                c.wrap = Some(hold_first_quic(g.clone(), o.clone()));
            }
        });
        let f = flow(&w.a).await;
        timeout(secs(60), got.notified()).await.expect("主控方第一次拨号读到了第 2 条");
        let d = w.a.node().host.direct.clone().unwrap();
        let scope = scope_of(&w, &w.a, "a", "b");
        let aid = AttemptId(d.gate().table().first_aid_and_hk().expect("拨号时尝试还在").0);
        d.table(|t, _, now, out| t.end(&scope, &aid, EndWhy::NoPath, now, out));
        assert!(d.gate().table().backoff_next(&scope).is_some(), "失败记了一档退避");
        wait_until("b 收到 route ok:false", secs(5), || route_oks(&w.b, aid) == [false]).await;
        // 主控方这时才读到第 2 条
        go.add_permits(1);
        sleep(secs(5)).await;
        // 正面证据：握手确实走完了、是在挂上之前的核对处被挡下的（不是别处先失败，比如握手超时）
        let errs = w.a.node().host.dial_errs.lock().unwrap().clone();
        assert!(errs.iter().any(|e| e.contains("direct attempt already ended")), "{errs:?}");
        assert_eq!(route_oks(&w.b, aid), [false], "同一个 a 先发了 route fail，不能再发 route ok");
        assert!(d.gate().table().backoff_next(&scope).is_some(), "失败的退避不能被这条晚到的直连清零");
        assert_eq!(state(&w.a).2, 0, "尝试结束以后才握完的直连不挂");
        let s = w.a.node().session(&scope.peer, &scope.sess).expect("session");
        assert!(s.net().quic.is_empty(), "没有挂上的直连的记录");
        f.check("dial after attempt end").await;
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn dial_attached_but_routes_full_sends_route_fail() {
    timeout(secs(300), async {
        // 主控方握手完、挂上之前的核对过了（尝试按挂上结束，不再发 `route`），会话的路由却在握手期间满了，
        // `Sess::attach` 回 BYE `busy`。补发 `route` `ok:false`：b 的应答方尝试当场结束，不用等它自己的 40 秒；a 不记退避
        let got = Arc::new(Notify::new());
        let go = Arc::new(Semaphore::new(0));
        let (g, o) = (got.clone(), go.clone());
        let w = lan_cfg(Plat::Linux, move |i, c| {
            if i == 0 {
                c.wrap = Some(hold_first_quic(g.clone(), o.clone()));
            }
        });
        let f = flow(&w.a).await;
        timeout(secs(60), got.notified()).await.expect("主控方第一次拨号读到了第 2 条");
        let d = w.a.node().host.direct.clone().unwrap();
        let scope = scope_of(&w, &w.a, "a", "b");
        let aid = AttemptId(d.gate().table().first_aid_and_hk().expect("拨号时尝试还在").0);
        assert_eq!(attempts(&w.b).1, 1, "b 的应答方尝试在进行");
        // 握手期间这个会话的路由满了：上限改成 1（已经有一条 Relay）
        let s = w.a.node().session(&scope.peer, &scope.sess).expect("session");
        let lim = s.lock().lim.clone();
        s.lock().lim = Arc::new(Limits { routes_per_session: 1, ..(*lim).clone() });
        go.add_permits(1);
        wait_until("b 收到 route ok:false", secs(5), || route_oks(&w.b, aid) == [false]).await;
        wait_until("b 的应答方尝试当场结束", secs(2), || attempts(&w.b).1 == 0).await;
        assert!(d.gate().table().backoff_next(&scope).is_none(), "挂上那一刻已经按成功结束，不记退避");
        assert_eq!(state(&w.a).2, 0, "没挂上");
        assert!(s.net().quic.is_empty());
        let errs = w.a.node().host.dial_errs.lock().unwrap().clone();
        assert!(errs.iter().any(|e| e.contains("Gone")), "挂上那一步被拒：{errs:?}");
        s.lock().lim = lim;
        sleep(secs(5)).await;
        f.check("dial attached but routes full").await;
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn verdict_while_dial_task_lags_still_sends_route_ok() {
    timeout(secs(300), async {
        // 多线程运行时里，拨号协程握手完、路由挂上以后可能迟迟没被调度；新直连在这期间照常验证、判过。
        // 判过的那一刻要查得到这条直连的尝试、地址、种类（`net.quic`），照常发 `route` `ok:true`。修之前 `net.quic`
        // 要等拨号协程回来才写，判定查不到就静默返回，`route ok` 不发、`verdict(Ok)` 不记
        let w = lan(Plat::Linux);
        let pause = Arc::new(Semaphore::new(0));
        *w.a.node().host.dial_pause.lock().unwrap() = Some(pause.clone());
        let f = flow(&w.a).await;
        wait_until("a 换上直连（拨号协程还停着）", secs(60), || state(&w.a).0 == Some(RouteKind::Quic)).await;
        wait_until("b 收到 route ok", secs(10), || w.b.node().host.route_ctrls.lock().unwrap().iter().any(|(_, ok)| *ok)).await;
        pause.add_permits(1);
        wait_direct(&w, "verdict while dial lags: direct", secs(30)).await;
        f.check("verdict while dial lags").await;
    })
    .await
    .unwrap();
}

/// 一开始读网卡就失败的假 `NetEnv`（`getifaddrs` 出错）；之后 `set` 成 `VirtualNet` 上这台机器的地址。
fn failing_env() -> Arc<FakeNetEnv> {
    let env = FakeNetEnv::new(Vec::new());
    env.fail();
    env
}

#[tokio::test(start_paused = true)]
async fn responder_without_local_addrs_replies_off_until_first_read() {
    timeout(secs(600), async {
        // b 起来时读网卡失败，候选过滤是按空列表建的、没有本机地址集合（挡不住对方报来的 b 自己的地址，见
        // 「候选过滤」）。第一次读成功之前 b 对 `cand` 当关着直连处理：回 `off`、不登记应答方的尝试；读回来以后照常升级
        let env = failing_env();
        let e = env.clone();
        let w = lan_cfg(Plat::Linux, move |i, c| {
            if i == 1 {
                c.net_env = Some(e.clone());
            }
        });
        assert!(!w.b.node().host.direct.as_ref().unwrap().gate().local_known(), "起来时没读到网卡");
        let starts = count_starts(&w.a);
        let f = flow(&w.a).await;
        let scope = scope_of(&w, &w.a, "a", "b");
        let t0 = Instant::now();
        while t0.elapsed() < secs(20) {
            assert_eq!(attempts(&w.b).1, 0, "b 还没读到过网卡，不登记应答方的尝试");
            assert_eq!(state(&w.a).0, Some(RouteKind::Relay), "照常走 Relay");
            sleep(ms(50)).await;
        }
        assert!(starts.load(Ordering::SeqCst) >= 1, "a 照常发起了");
        assert_eq!(attempts(&w.a).0, 0, "b 回了 `off`，这次当场失败");
        let d = w.a.node().host.direct.clone().unwrap();
        assert!(d.gate().table().backoff_next(&scope).is_some(), "`off` 算失败、记一档退避");
        // 读回来了：退避（30 秒 × 0.8–1.2）过后的下一次照常升级
        env.set(vec![if_addr("eth0", "192.168.1.3")]);
        wait_direct(&w, "b 读到网卡以后升级到直连", secs(120)).await;
        assert!(w.b.node().host.direct.as_ref().unwrap().gate().local_known());
        f.check("responder without local addrs").await;
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn initiator_without_local_addrs_does_not_start_until_first_read() {
    timeout(secs(600), async {
        // a（主控方）起来时读网卡失败：第一次读成功之前不发起尝试（不发 `cand`），会话照常走 Relay；读回来以后
        // 照常发起、升级
        let env = failing_env();
        let e = env.clone();
        let w = lan_cfg(Plat::Linux, move |i, c| {
            if i == 0 {
                c.net_env = Some(e.clone());
            }
        });
        let starts = count_starts(&w.a);
        let f = flow(&w.a).await;
        let t0 = Instant::now();
        while t0.elapsed() < secs(20) {
            assert_eq!(attempts(&w.a).0, 0, "a 还没读到过网卡，不发起");
            assert_eq!(state(&w.a).0, Some(RouteKind::Relay), "照常走 Relay");
            sleep(ms(50)).await;
        }
        assert_eq!(starts.load(Ordering::SeqCst), 0);
        assert_eq!(attempts(&w.b).1, 0, "b 没收到过 `cand`");
        env.set(vec![if_addr("eth0", "192.168.1.2")]);
        wait_direct(&w, "a 读到网卡以后升级到直连", secs(60)).await;
        assert!(starts.load(Ordering::SeqCst) >= 1);
        f.check("initiator without local addrs").await;
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn roster_change_ends_attempt_on_the_spot() {
    // 对方被吊销（或者种类变成不能建 Link）、本端被吊销、本端名册冻结（「结束」两端都那一条），
    // `recheck_roster` 当场结束对应的尝试，不等会话的计时协程下一圈。b 不理 `cand`，a 的尝试一直等回复（60 秒），
    // 中间改名册、直接调 `recheck_roster`，之间不让出：尝试表里当场就没了
    for case in ["revoke peer", "peer kind web", "revoke self", "frozen"] {
        timeout(secs(300), async {
            let w = lan(Plat::Linux);
            w.b.node().host.ignore_cand.store(true, Ordering::Relaxed);
            let _f = flow(&w.a).await;
            wait_until("a 的尝试在等回复", secs(10), || attempts(&w.a).0 == 1).await;
            let d = w.a.node().host.direct.clone().unwrap();
            let scope = scope_of(&w, &w.a, "a", "b");
            match case {
                "revoke peer" => w.roster.revoke("b"),
                "peer kind web" => w.roster.set_kind("b", Kind::Web),
                "revoke self" => w.roster.revoke("a"),
                _ => w.views[0].set_state(RosterState::Frozen),
            }
            w.a.node().recheck_roster();
            assert_eq!(attempts(&w.a).0, 0, "{case}: 尝试当场结束");
            assert!(d.gate().table().backoff_next(&scope).is_none(), "{case}: 不算失败、不记退避");
        })
        .await
        .unwrap();
    }
}

/// 名册持续不在 `CaughtUp` 超过多久两端握手就拒 `resume`（`Timing::roster_resume_limit` 的默认值）。
const ROSTER_LIMIT: Duration = Duration::from_secs(600);

#[tokio::test(start_paused = true)]
async fn initiator_stops_direct_attempts_after_roster_resume_limit() {
    timeout(secs(3600), async {
        // a（主控方）的名册落后。10 分钟之内照常发起；超过以后两端握手都会拒 `resume`，不再发起（原来照常
        // 打洞、拨号失败、记退避，周而复始）；追平以后恢复。b 不理 `cand`，a 的每次尝试都等满 60 秒回复再退避，一直在试
        let w = lan(Plat::Linux);
        w.b.node().host.ignore_cand.store(true, Ordering::Relaxed);
        let starts = count_starts(&w.a);
        let f = flow(&w.a).await;
        w.views[0].set_state(RosterState::Behind);
        let t0 = Instant::now();
        sleep(ROSTER_LIMIT - secs(10)).await;
        let within = starts.load(Ordering::SeqCst);
        assert!(within >= 3, "10 分钟之内照常发起、失败、退避、再发起：{within} 次");
        // 过了 10 分钟；限期之前开始的那次最多再等 60 多秒结束
        sleep(t0 + ROSTER_LIMIT + secs(70) - Instant::now()).await;
        let n = starts.load(Ordering::SeqCst);
        let t1 = Instant::now();
        while t1.elapsed() < secs(360) {
            assert_eq!(attempts(&w.a).0, 0, "超过 10 分钟不再发起");
            sleep(ms(500)).await;
        }
        assert_eq!(starts.load(Ordering::SeqCst), n, "6 分钟（3 个最长退避）里一次都没发起");
        assert_eq!(state(&w.a).0, Some(RouteKind::Relay), "会话照常走 Relay");
        // 追平了：照常发起
        w.views[0].set_state(RosterState::CaughtUp);
        wait_until("追平以后 a 又发起了", secs(900), || starts.load(Ordering::SeqCst) > n).await;
        f.check("initiator roster limit").await;
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn responder_replies_off_after_roster_resume_limit() {
    timeout(secs(3600), async {
        // b（应答方）的名册落后。10 分钟之内照常应答、升级；超过以后 b 握手会拒 `resume`，对 `cand` 当关着
        // 直连处理、回 `off`（不登记应答方的尝试）；追平以后照常升级
        {
            let w = lan(Plat::Linux);
            let f = flow(&w.a).await;
            w.views[1].set_state(RosterState::Behind);
            wait_direct(&w, "b 落后不到 10 分钟：照常升级", secs(120)).await;
            f.check("responder within roster limit").await;
        }
        let w = lan(Plat::Linux);
        // 前 10 分钟 b 不理 `cand`（不然 a 第一次就升级成直连、不再试了）；要在建会话之前设，a 的第一次尝试紧跟着会话
        w.b.node().host.ignore_cand.store(true, Ordering::Relaxed);
        let starts = count_starts(&w.a);
        let f = flow(&w.a).await;
        w.views[1].set_state(RosterState::Behind);
        sleep(ROSTER_LIMIT + secs(70)).await;
        w.b.node().host.ignore_cand.store(false, Ordering::Relaxed);
        let n = starts.load(Ordering::SeqCst);
        let t1 = Instant::now();
        while t1.elapsed() < secs(360) {
            assert_eq!(attempts(&w.b).1, 0, "b 落后超过 10 分钟：不登记应答方的尝试");
            assert_eq!(state(&w.a), (Some(RouteKind::Relay), 1, 0), "照常走 Relay");
            sleep(ms(50)).await;
        }
        assert!(starts.load(Ordering::SeqCst) > n, "这 6 分钟里 a 照常发起过（b 回了 `off`）");
        // 追平了：下一次照常升级
        w.views[1].set_state(RosterState::CaughtUp);
        wait_direct(&w, "b 追平以后升级到直连", secs(900)).await;
        f.check("responder roster limit").await;
    })
    .await
    .unwrap();
}

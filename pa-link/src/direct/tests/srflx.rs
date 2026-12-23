//! STUN 驱动（`srflx`、「网络变化」里 STUN 的那部分），纯状态机。

use std::net::SocketAddr;
use std::time::Duration;
use tokio::time::Instant;

use super::sa;
use crate::direct::srflx::{Purpose, StunCfg, StunDriver, StunEvent, StunSend};
use crate::stun::{self, BINDING_ERROR, TxId, attr};

const V4: &str = "198.51.100.200:3478";
const V6: &str = "[2001:db8::200]:3478";

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn s(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn txid(send: &StunSend) -> TxId {
    stun::parse_binding_request(&send.1).expect("Binding 请求")
}

fn ok(t: &TxId, mapped: &str) -> Vec<u8> {
    stun::binding_success(t, sa(mapped), None, false)
}

/// 起一次查询，返回发出去的请求。
fn ensure(d: &mut StunDriver, now: Instant, p: Purpose) -> Vec<StunSend> {
    let mut out = Vec::new();
    d.ensure(now, p, &mut out);
    out
}

fn reply(d: &mut StunDriver, now: Instant, from: &str, data: &[u8]) -> (Vec<StunSend>, Vec<StunEvent>) {
    let (mut out, mut ev) = (Vec::new(), Vec::new());
    d.on_packet(now, sa(from), data, &mut out, &mut ev);
    (out, ev)
}

fn poll(d: &mut StunDriver, now: Instant) -> (Vec<StunSend>, Vec<StunEvent>) {
    let (mut out, mut ev) = (Vec::new(), Vec::new());
    d.poll(now, &mut out, &mut ev);
    (out, ev)
}

#[tokio::test(start_paused = true)]
async fn one_query_per_server_and_cache() {
    let t0 = Instant::now();
    let mut d = StunDriver::new(&[sa(V4), sa(V6)], StunCfg::default());
    let q = ensure(&mut d, t0, Purpose::Own);
    assert_eq!(q.iter().map(|x| x.0).collect::<Vec<_>>(), vec![sa(V4), sa(V6)], "IPv4、IPv6 各一次");
    // 同一个服务器、同一个地址族同时只查一次：另一个 `cand` 也要现查，等它的结果
    assert!(ensure(&mut d, t0 + ms(100), Purpose::Peer).is_empty());
    assert!(ensure(&mut d, t0 + ms(100), Purpose::Own).is_empty());
    assert!(d.busy());
    let (_, ev) = reply(&mut d, t0 + ms(30), V4, &ok(&txid(&q[0]), "203.0.113.9:41000"));
    assert_eq!(ev, vec![StunEvent::Finished]);
    assert_eq!(d.cached(t0 + ms(30)), vec![sa("203.0.113.9:41000")]);
    // 缓存 60 秒：有缓存的不查，没有的（IPv6 那个还在查）不另起
    assert!(ensure(&mut d, t0 + s(59), Purpose::Peer).is_empty());
    assert!(d.cached(t0 + ms(30) + s(60)).is_empty());
    // IPv6 那个超时了（4.5 秒）
    let mut t = t0;
    let mut sent = 0;
    while t < t0 + s(5) {
        let (o, _) = poll(&mut d, t);
        sent += o.len();
        t += ms(100);
    }
    assert_eq!(sent, 2, "重试 2 次");
    assert!(!d.busy());
    // 60 秒过了：重新查（只查过期的那个、和没拿到的那个）
    let q = ensure(&mut d, t0 + s(61), Purpose::Peer);
    assert_eq!(q.len(), 2);
}

#[tokio::test(start_paused = true)]
async fn retransmits_reuse_the_txid() {
    // 三次重传用的是同一个事务 ID，回应晚到、对的是第一次发的那个也认
    let t0 = Instant::now();
    let mut d = StunDriver::new(&[sa(V4)], StunCfg::default());
    let q = ensure(&mut d, t0, Purpose::Own);
    let (r1, _) = poll(&mut d, t0 + ms(1500));
    let (r2, _) = poll(&mut d, t0 + ms(3000));
    assert_eq!(txid(&r1[0]), txid(&q[0]));
    assert_eq!(txid(&r2[0]), txid(&q[0]));
    assert!(d.awaited(sa(V4), &txid(&q[0])));
    assert!(d.awaited(sa("[::ffff:198.51.100.200]:3478"), &txid(&q[0])), "IPv4-mapped 的来源也认");
    let (_, ev) = reply(&mut d, t0 + ms(3200), V4, &ok(&txid(&q[0]), "203.0.113.9:41000"));
    assert_eq!(ev, vec![StunEvent::Finished]);
    assert!(!d.awaited(sa(V4), &txid(&q[0])), "结束了就不在等");
}

#[tokio::test(start_paused = true)]
async fn only_awaited_server_and_txid() {
    let t0 = Instant::now();
    let mut d = StunDriver::new(&[sa(V4)], StunCfg::default());
    let q = ensure(&mut d, t0, Purpose::Own);
    let id = txid(&q[0]);
    let mut other = id;
    other[11] ^= 1;
    assert!(!d.awaited(sa("198.51.100.201:3478"), &id));
    assert!(!d.awaited(sa(V4), &other));
    // 从别的地址来的回应、事务 ID 不对的：丢掉，查询照常
    assert!(reply(&mut d, t0, "198.51.100.201:3478", &ok(&id, "203.0.113.66:1")).1.is_empty());
    assert!(reply(&mut d, t0, V4, &ok(&other, "203.0.113.66:1")).1.is_empty());
    assert!(d.busy() && d.cached(t0).is_empty());
}

#[tokio::test(start_paused = true)]
async fn error_response_ends_the_query() {
    let t0 = Instant::now();
    let mut d = StunDriver::new(&[sa(V4)], StunCfg::default());
    let q = ensure(&mut d, t0, Purpose::Own);
    let ec = [0u8, 0, 4, 20];
    let err = stun::encode(BINDING_ERROR, &txid(&q[0]), &[(attr::ERROR_CODE, &ec)], false);
    let (_, ev) = reply(&mut d, t0 + ms(30), V4, &err);
    assert_eq!(ev, vec![StunEvent::Finished]);
    assert!(!d.busy() && d.cached(t0 + ms(30)).is_empty());
    let (o, _) = poll(&mut d, t0 + s(5));
    assert!(o.is_empty(), "不再重传");
    assert_eq!(d.next_wake(), None);
}

/// 让 `d` 的一次 `Own` 查询拿到 `mapped`，返回驱动报的事件（和要另发的请求）。
fn own_result(d: &mut StunDriver, now: Instant, q: &[StunSend], mapped: &str) -> (Vec<StunSend>, Vec<StunEvent>) {
    reply(d, now, V4, &ok(&txid(&q[0]), mapped))
}

#[tokio::test(start_paused = true)]
async fn ip_change_needs_two_queries() {
    let t0 = Instant::now();
    let mut d = StunDriver::new(&[sa(V4)], StunCfg::default());
    d.set_active(true, t0);
    let q = ensure(&mut d, t0, Purpose::Own);
    let (more, ev) = own_result(&mut d, t0, &q, "203.0.113.9:41000");
    assert!(more.is_empty() && ev == vec![StunEvent::Finished], "第一次只记下来");
    // 5 分钟重查（有直连或尝试时）
    assert_eq!(d.next_wake(), Some(t0 + s(300)));
    let (q, _) = poll(&mut d, t0 + s(300));
    assert_eq!(q.len(), 1);
    // 只是端口变了：只更新缓存
    let (more, ev) = own_result(&mut d, t0 + s(300), &q, "203.0.113.9:42000");
    assert!(more.is_empty() && ev == vec![StunEvent::Finished]);
    assert_eq!(d.cached(t0 + s(300)), vec![sa("203.0.113.9:42000")]);
    // IP 变了：马上再查一次；一次拿到别的 IP、下一次又是原来的：不算
    let (q, _) = poll(&mut d, t0 + s(600));
    let (q2, ev) = own_result(&mut d, t0 + s(600), &q, "203.0.113.77:42000");
    assert_eq!((q2.len(), ev.clone()), (1, vec![StunEvent::Finished]));
    assert_eq!(d.cached(t0 + s(600)), vec![sa("203.0.113.77:42000")], "缓存照样更新");
    let (q3, ev) = own_result(&mut d, t0 + s(600), &q2, "203.0.113.9:42000");
    assert!(q3.is_empty() && ev == vec![StunEvent::Finished]);
    // 两次拿到同一个新 IP 才算
    let (q, _) = poll(&mut d, t0 + s(900));
    let (q2, _) = own_result(&mut d, t0 + s(900), &q, "203.0.113.77:1");
    let (_, ev) = own_result(&mut d, t0 + s(900), &q2, "203.0.113.77:2");
    assert_eq!(ev, vec![StunEvent::Finished, StunEvent::IpChanged]);
    // 之后它就是新的基准
    let (q, _) = poll(&mut d, t0 + s(1200));
    let (q2, ev) = own_result(&mut d, t0 + s(1200), &q, "203.0.113.77:3");
    assert!(q2.is_empty() && ev == vec![StunEvent::Finished]);
}

#[tokio::test(start_paused = true)]
async fn peer_caused_queries_never_count() {
    // 对方的 `cand` 引起的现查只填候选、更新缓存，不参与网络变化的判断；假 STUN 每次回不同的 IP 也一样
    let t0 = Instant::now();
    let mut d = StunDriver::new(&[sa(V4)], StunCfg::default());
    let q = ensure(&mut d, t0, Purpose::Own);
    own_result(&mut d, t0, &q, "203.0.113.9:41000");
    for i in 1..=5u64 {
        let now = t0 + s(61 * i);
        let q = ensure(&mut d, now, Purpose::Peer);
        assert_eq!(q.len(), 1);
        let (more, ev) = reply(&mut d, now, V4, &ok(&txid(&q[0]), &format!("203.0.113.{}:41000", 100 + i)));
        assert!(more.is_empty() && ev == vec![StunEvent::Finished], "第 {i} 次");
        assert_eq!(d.cached(now), vec![sa(&format!("203.0.113.{}:41000", 100 + i))]);
    }
    // 基准还是原来那个：下一次本端起的查询拿到原来的 IP，不算变化
    let now = t0 + s(400);
    let q = ensure(&mut d, now, Purpose::Own);
    let (more, ev) = own_result(&mut d, now, &q, "203.0.113.9:41000");
    assert!(more.is_empty() && ev == vec![StunEvent::Finished]);
}

#[tokio::test(start_paused = true)]
async fn periodic_only_when_active() {
    let t0 = Instant::now();
    let mut d = StunDriver::new(&[sa(V4)], StunCfg::default());
    // 没有直连路由、也没有尝试时不查
    d.set_active(false, t0);
    assert_eq!(d.next_wake(), None);
    assert!(poll(&mut d, t0 + s(3600)).0.is_empty());
    d.set_active(true, t0 + s(3600));
    assert_eq!(d.next_wake(), Some(t0 + s(3900)));
    d.set_active(true, t0 + s(3700));
    assert_eq!(d.next_wake(), Some(t0 + s(3900)), "一直 active 不推迟");
    assert_eq!(poll(&mut d, t0 + s(3900)).0.len(), 1);
    d.set_active(false, t0 + s(3901));
    assert!(d.next_wake().is_some(), "进行中的那次照样等完");
}

#[tokio::test(start_paused = true)]
async fn invalidate_drops_everything() {
    // 网络变化：缓存作废、进行中的查询丢掉（之后的现查重新起，不用变化之前起的那次的结果）
    let t0 = Instant::now();
    let mut d = StunDriver::new(&[sa(V4), sa(V6)], StunCfg::default());
    let q = ensure(&mut d, t0, Purpose::Own);
    own_result(&mut d, t0, &q, "203.0.113.9:41000");
    assert_eq!(d.invalidate(), 1, "IPv6 那个还在查");
    assert!(d.cached(t0).is_empty() && !d.busy());
    assert!(!d.awaited(sa(V6), &txid(&q[1])));
    assert!(reply(&mut d, t0, V6, &ok(&txid(&q[1]), "[2001:db8::9]:1")).1.is_empty(), "变化之前那次的回应不认");
    let q = ensure(&mut d, t0 + s(1), Purpose::Own);
    assert_eq!(q.len(), 2);
    // 变化以后第一次查到的 IP 直接当新的基准（实现口径：变化已经报过了）
    let (more, ev) = own_result(&mut d, t0 + s(1), &q, "203.0.113.50:1");
    assert!(more.is_empty() && ev == vec![StunEvent::Finished]);
}

/// 第二个服务器（比如 Cloudflare 之外自建的那个）。
const V4B: &str = "198.51.100.201:3478";

/// 回 `q` 里的每个请求：发往 `V4` 的回 `a`，发往 `V4B` 的回 `b`；`rev` 就倒着回。返回驱动另发的请求和报的事件。
fn answer(d: &mut StunDriver, now: Instant, q: &[StunSend], a: &str, b: &str, rev: bool) -> (Vec<StunSend>, Vec<StunEvent>) {
    let (mut out, mut ev) = (Vec::new(), Vec::new());
    let mut q: Vec<&StunSend> = q.iter().collect();
    if rev {
        q.reverse();
    }
    for x in q {
        let m = if x.0 == sa(V4) { a } else { b };
        d.on_packet(now, x.0, &ok(&txid(x), m), &mut out, &mut ev);
    }
    (out, ev)
}

#[tokio::test(start_paused = true)]
async fn multi_exit_each_server_compared_on_its_own() {
    // 按目的地换出口的网络里，两个服务器对同一个套接字报不同的 IP（端口一样）。按服务器各比各的：
    // 反复定期重查都不算网络变化、也不马上再查；其中一个服务器的 IP 真变了（连续两次同一个新 IP），只报一次
    let t0 = Instant::now();
    let mut d = StunDriver::new(&[sa(V4), sa(V4B)], StunCfg::default());
    d.set_active(true, t0);
    let q = ensure(&mut d, t0, Purpose::Own);
    assert_eq!(q.iter().map(|x| x.0).collect::<Vec<_>>(), vec![sa(V4), sa(V4B)], "每个服务器各查一次");
    let (more, ev) = answer(&mut d, t0, &q, "203.0.113.9:41000", "203.0.113.77:41000", false);
    assert!(more.is_empty() && ev == vec![StunEvent::Finished; 2], "{more:?} {ev:?}");
    assert_eq!(d.cached(t0), vec![sa("203.0.113.9:41000"), sa("203.0.113.77:41000")], "两个都缓存，按服务器的顺序");
    // 6 次定期重查，两个服务器照旧各报各的（回应先后也换着来）：不马上再查、不报变化
    for k in 1..=6u64 {
        let now = t0 + s(300 * k);
        let (q, _) = poll(&mut d, now);
        assert_eq!(q.len(), 2, "第 {k} 次重查");
        let (more, ev) = answer(&mut d, now, &q, "203.0.113.9:41000", "203.0.113.77:41000", k % 2 == 0);
        assert!(more.is_empty() && ev == vec![StunEvent::Finished; 2], "第 {k} 次：{more:?} {ev:?}");
    }
    // 第二个服务器那边的出口真换了：第一次看到只马上再查它一个，第二次同一个新 IP 才报，只报一次
    let now = t0 + s(300 * 7);
    let (q, _) = poll(&mut d, now);
    let (more, ev) = answer(&mut d, now, &q, "203.0.113.9:41000", "203.0.113.88:41000", false);
    assert_eq!(more.iter().map(|x| x.0).collect::<Vec<_>>(), vec![sa(V4B)], "只再查换了 IP 的那个");
    assert_eq!(ev, vec![StunEvent::Finished; 2]);
    let (more2, ev) = answer(&mut d, now, &more, "-", "203.0.113.88:41000", false);
    assert!(more2.is_empty());
    assert_eq!(ev, vec![StunEvent::Finished, StunEvent::IpChanged]);
    assert_eq!(d.cached(now), vec![sa("203.0.113.9:41000"), sa("203.0.113.88:41000")]);
    // 之后新 IP 是它的基准，另一个服务器的照旧
    let now = t0 + s(300 * 8);
    let (q, _) = poll(&mut d, now);
    let (more, ev) = answer(&mut d, now, &q, "203.0.113.9:41000", "203.0.113.88:41000", true);
    assert!(more.is_empty() && ev == vec![StunEvent::Finished; 2], "{more:?} {ev:?}");
}

#[tokio::test(start_paused = true)]
async fn one_server_takes_the_others_ip_counts() {
    // 各比各的：第一个服务器连续两次拿到的是第二个服务器的 IP，对第一个服务器来说也是新 IP，照样算一次变化
    let t0 = Instant::now();
    let mut d = StunDriver::new(&[sa(V4), sa(V4B)], StunCfg::default());
    d.set_active(true, t0);
    let q = ensure(&mut d, t0, Purpose::Own);
    answer(&mut d, t0, &q, "203.0.113.9:41000", "203.0.113.77:41000", false);
    let (q, _) = poll(&mut d, t0 + s(300));
    let (more, _) = answer(&mut d, t0 + s(300), &q, "203.0.113.77:41000", "203.0.113.77:41000", false);
    assert_eq!(more.iter().map(|x| x.0).collect::<Vec<_>>(), vec![sa(V4)]);
    let (_, ev) = answer(&mut d, t0 + s(300), &more, "203.0.113.77:41000", "-", false);
    assert_eq!(ev, vec![StunEvent::Finished, StunEvent::IpChanged]);
}

#[tokio::test(start_paused = true)]
async fn duplicate_servers_counted_once() {
    // 调用方给了重复的地址（IPv4-mapped 的写法也算一样）：一个服务器地址一个槽、只查一次
    let t0 = Instant::now();
    let mut d = StunDriver::new(&[sa(V4), sa("[::ffff:198.51.100.200]:3478"), sa(V6), sa(V4)], StunCfg::default());
    assert_eq!(d.servers(), 2);
    let q = ensure(&mut d, t0, Purpose::Peer);
    assert_eq!(q.iter().map(|x| x.0).collect::<Vec<_>>(), vec![sa(V4), sa(V6)]);
}

#[tokio::test(start_paused = true)]
async fn pending_only_for_slots_without_fresh_cache() {
    // 现查只等没有新鲜缓存、又在查的服务器地址；缓存新鲜、正在定期重查或者确认新 IP 的不等，没在查的也不等
    let t0 = Instant::now();
    let cfg = StunCfg { recheck: s(20), ..StunCfg::default() };
    let mut d = StunDriver::new(&[sa(V4), sa(V4B)], cfg);
    d.set_active(true, t0);
    let q = ensure(&mut d, t0, Purpose::Own);
    assert!(d.pending(t0));
    reply(&mut d, t0, V4, &ok(&txid(&q[0]), "203.0.113.9:41000"));
    assert!(d.pending(t0), "第二个还没回");
    reply(&mut d, t0, V4B, &ok(&txid(&q[1]), "203.0.113.77:41000"));
    assert!(!d.pending(t0));
    // 20 秒：定期重查，两个的缓存都还新鲜（到 60 秒）：在查，但不用等
    let (q, _) = poll(&mut d, t0 + s(20));
    assert_eq!(q.len(), 2);
    assert!(d.busy() && !d.pending(t0 + s(20)));
    // 第二个拿到新 IP：缓存更新了、马上再查一次确认，照样不用等
    reply(&mut d, t0 + s(20), V4, &ok(&txid(&q[0]), "203.0.113.9:41000"));
    let (more, _) = reply(&mut d, t0 + s(20), V4B, &ok(&txid(&q[1]), "203.0.113.88:41000"));
    assert_eq!(more.len(), 1);
    assert!(d.busy() && !d.pending(t0 + s(20)));
    // 80 秒以后缓存过期了：确认那次还在查的要等，没在查的不等
    assert!(d.pending(t0 + s(81)));
    reply(&mut d, t0 + s(81), V4B, &ok(&txid(&more[0]), "203.0.113.88:41000"));
    assert!(!d.pending(t0 + s(81)), "第一个过期了、但没在查");
    // 作废以后（没缓存、也没在查）不等
    ensure(&mut d, t0 + s(90), Purpose::Peer);
    assert!(d.pending(t0 + s(90)));
    d.invalidate();
    assert!(!d.pending(t0 + s(90)));
}

#[tokio::test(start_paused = true)]
async fn servers_capped_at_max() {
    // STUN 服务器地址去重后最多保留 MAX_STUN_SERVERS（8）个，超出的截掉
    let t0 = Instant::now();
    let mut servers = vec![sa("[::ffff:198.51.100.1]:3478")];
    servers.extend((1..=12).map(|i| sa(&format!("198.51.100.{i}:3478"))));
    let mut d = StunDriver::new(&servers, StunCfg::default());
    assert_eq!(d.servers(), crate::direct::srflx::MAX_STUN_SERVERS);
    let q = ensure(&mut d, t0, Purpose::Own);
    assert_eq!(q.len(), 8);
    assert_eq!(q[0].0, sa("198.51.100.1:3478"));
    assert_eq!(q[7].0, sa("198.51.100.8:3478"));
}

#[tokio::test(start_paused = true)]
async fn dead_or_error_server_enters_negative_cache() {
    // 连续两次查询超时（排除单次丢包）或收到一次 Binding 错误回应后进 60 秒负缓存：
    // 负缓存期间 ensure 照常在后台查，但 pending 返回 false（0ms 等待）；后台一旦拿到回应立即恢复，invalidate 也清掉负缓存。
    let t0 = Instant::now();
    let mut d = StunDriver::new(&[sa(V4), sa(V4B)], StunCfg::default());
    // 第一次：V4 回了，V4B 4.5s 超时
    let q1 = ensure(&mut d, t0, Purpose::Own);
    reply(&mut d, t0 + ms(30), V4, &ok(&txid(&q1[0]), "203.0.113.9:41000"));
    for k in 1..=3 {
        poll(&mut d, t0 + ms(1500 * k));
    }
    assert!(!d.busy());
    // 单次超时（t = 5s）可能是偶然丢包：第二次现查还要等
    let q2 = ensure(&mut d, t0 + s(5), Purpose::Own);
    assert_eq!(q2.len(), 1);
    assert!(d.pending(t0 + s(5)), "单次超时后第二次查询仍应等待");
    for k in 1..=3 {
        poll(&mut d, t0 + s(5) + ms(1500 * k));
    }
    assert!(!d.busy());
    // 连续两次超时（t = 15s）：进 60 秒负缓存，ensure 仍在后台发请求，但 pending 为 false（不等）
    let q3 = ensure(&mut d, t0 + s(15), Purpose::Own);
    assert_eq!(q3.len(), 1, "负缓存期间后台仍尝试查询");
    assert!(d.busy());
    assert!(!d.pending(t0 + s(15)), "连续超时进负缓存后现查不应再阻塞等待");
    // 后台这次终于回了：填进缓存并清掉负缓存
    reply(&mut d, t0 + s(16), V4B, &ok(&txid(&q3[0]), "203.0.113.77:41000"));
    assert_eq!(d.cached(t0 + s(16)), vec![sa("203.0.113.9:41000"), sa("203.0.113.77:41000")]);

    // Binding 错误回应：一次即进持续负缓存；安静超过 60 秒（如 120 秒）仍保持负缓存，只有回包或 invalidate 才恢复等待
    let mut d2 = StunDriver::new(&[sa(V4)], StunCfg::default());
    let qe = ensure(&mut d2, t0, Purpose::Own);
    let ec = [0u8, 0, 5, 0];
    let err = stun::encode(BINDING_ERROR, &txid(&qe[0]), &[(attr::ERROR_CODE, &ec)], false);
    reply(&mut d2, t0 + ms(20), V4, &err);
    let qe2 = ensure(&mut d2, t0 + s(10), Purpose::Own);
    assert_eq!(qe2.len(), 1);
    assert!(!d2.pending(t0 + s(10)), "收到 Binding 错误回应后应进负缓存");
    for k in 1..=3 {
        poll(&mut d2, t0 + s(10) + ms(1500 * k));
    }
    ensure(&mut d2, t0 + s(120), Purpose::Own);
    assert!(!d2.pending(t0 + s(120)), "安静超过 60 秒后负缓存不应过期");
    d2.invalidate();
    ensure(&mut d2, t0 + s(121), Purpose::Own);
    assert!(d2.pending(t0 + s(121)), "网络变化作废后负缓存清零");
}

/// 跑一次后台预热（所有服务器都算可达），返回发出去的请求。
fn warmup(d: &mut StunDriver, now: Instant) -> Vec<StunSend> {
    let mut out = Vec::new();
    d.warmup_matching(now, |_| true, &mut out);
    out
}

/// 从 `at` 起按 1.5 秒一档 poll 三次：这期间没有回应的查询（4.5 秒）都超时结束。
fn time_out_all(d: &mut StunDriver, at: Instant) {
    for k in 1..=3 {
        poll(d, at + ms(1500 * k));
    }
    assert!(!d.busy());
}

#[tokio::test(start_paused = true)]
async fn warmup_only_judges_liveness_and_needs_another_answer_to_judge_dead() {
    // 预热只判服务器活不活（设或清 `dead`），查到的 srflx 不进缓存（NAT 映射 30 秒左右就过期，缓存 60 秒）。
    // 预热期间的超时，只有同一轮里有别的服务器回过包才计入 `dead`；一个都没回当成网络还没通，不判死。
    let t0 = Instant::now();

    // 1. 全都不回（启动时上游还没通）：两轮预热都超时，一个都不进负缓存，之后的现查照样等
    let mut d = StunDriver::new(&[sa(V4), sa(V4B)], StunCfg::default());
    assert_eq!(warmup(&mut d, t0).len(), 2);
    time_out_all(&mut d, t0);
    assert_eq!(warmup(&mut d, t0 + ms(4500)).len(), 2, "第 2 次确认查询");
    time_out_all(&mut d, t0 + ms(4500));
    assert!(warmup(&mut d, t0 + s(10)).is_empty(), "每个服务器最多预热 neg_after（2）次");
    assert_eq!(ensure(&mut d, t0 + s(10), Purpose::Own).len(), 2);
    assert!(d.pending(t0 + s(10)), "都没回过包时不能把服务器打成 dead");

    // 2. V4 回、V4B 不回：V4 的 srflx 不进缓存；V4B 两轮超时以后进负缓存
    let mut d = StunDriver::new(&[sa(V4), sa(V4B)], StunCfg::default());
    let w1 = warmup(&mut d, t0);
    assert_eq!(w1.iter().map(|x| x.0).collect::<Vec<_>>(), vec![sa(V4), sa(V4B)]);
    let (_, ev) = reply(&mut d, t0 + ms(30), V4, &ok(&txid(&w1[0]), "203.0.113.9:41000"));
    assert_eq!(ev, vec![StunEvent::Finished]);
    assert!(d.cached(t0 + ms(30)).is_empty() && d.results().is_empty(), "预热查到的 srflx 不进缓存");
    time_out_all(&mut d, t0);
    let w2 = warmup(&mut d, t0 + ms(4500));
    assert_eq!(w2.iter().map(|x| x.0).collect::<Vec<_>>(), vec![sa(V4B)], "回过包的不再预热，只给没回的发确认查询");
    time_out_all(&mut d, t0 + ms(4500));
    let q = ensure(&mut d, t0 + s(10), Purpose::Own);
    assert_eq!(q.len(), 2, "V4 没有缓存、现查；V4B 在负缓存里、照常在后台探活");
    assert!(d.pending(t0 + s(10)), "要等活的 V4 一个往返");
    let v4q = q.iter().find(|x| x.0 == sa(V4)).unwrap();
    reply(&mut d, t0 + s(10) + ms(30), V4, &ok(&txid(v4q), "203.0.113.9:41001"));
    assert!(!d.pending(t0 + s(10) + ms(30)), "V4B 已进负缓存，不等");
    assert_eq!(d.cached(t0 + s(10) + ms(30)), vec![sa("203.0.113.9:41001")]);

    // 3. 网络变化：负缓存清掉，预热次数重设成 neg_after，后台重新预热每个服务器
    d.invalidate();
    assert_eq!(warmup(&mut d, t0 + s(20)).len(), 2, "网络变化以后重新预热");
}

#[tokio::test(start_paused = true)]
async fn warmup_query_taken_over_by_ensure_is_cached_and_confirm_query_not_waited() {
    // 两个接缝：
    // 1. 现查碰上在途的预热查询：接手它（不另起），它的结果当现查的结果进缓存；
    // 2. 现查等着的时候，等的那笔查询超时、后台紧接着发的确认预热查询结果不进缓存，现查不等它。
    let t0 = Instant::now();
    let mut d = StunDriver::new(&[sa(V4)], StunCfg::default());
    let w = warmup(&mut d, t0);
    assert_eq!(w.len(), 1);
    assert!(ensure(&mut d, t0 + ms(5), Purpose::Own).is_empty(), "在途的预热查询由现查接手，不另起");
    assert!(d.pending(t0 + ms(5)));
    reply(&mut d, t0 + ms(30), V4, &ok(&txid(&w[0]), "203.0.113.9:41000"));
    assert_eq!(d.cached(t0 + ms(30)), vec![sa("203.0.113.9:41000")]);

    let mut d = StunDriver::new(&[sa(V4), sa(V4B)], StunCfg::default());
    let q = ensure(&mut d, t0, Purpose::Own);
    reply(&mut d, t0 + ms(30), V4, &ok(&txid(&q[0]), "203.0.113.9:41000"));
    time_out_all(&mut d, t0);
    assert_eq!(warmup(&mut d, t0 + ms(4500)).len(), 1, "V4B 第 1 次超时：后台紧接着发确认查询");
    assert!(!d.pending(t0 + ms(4500)), "确认查询是后台预热，现查不等它");
    time_out_all(&mut d, t0 + ms(4500));
    assert!(ensure(&mut d, t0 + s(10), Purpose::Own).len() == 1 && !d.pending(t0 + s(10)), "V4B 两次超时、V4 回过包：进负缓存");
}

#[tokio::test(start_paused = true)]
async fn resolve_stun_falls_back_on_dns_error_fake_ip_and_vpn_route() {
    // 域名解析失败、解析到 198.18.0.0/15 fake-ip、或解析地址的路由出口网卡偏离默认路由网卡（如 30.1.2.3 -> utun4 != en0）
    // 都告警并切换成内置兜底 IP；同时验证 FakeNetEnv 和 SystemNetEnv::with_routes 两种注入方式
    use crate::direct::srflx::{FALLBACK_STUN_SERVERS, resolve_stun_with};
    use crate::netenv::{POLL_EVERY, SystemNetEnv};
    use crate::testkit::{FakeNetEnv, if_addr};

    let env = FakeNetEnv::new(vec![if_addr("en0", "192.168.1.5"), if_addr("utun4", "10.9.0.2")]);
    env.set_routes(Some("en0"), Some("en0"), vec![("30.0.0.0".parse().unwrap(), 8, "utun4"), ("fd00:99::".parse().unwrap(), 32, "utun4")]);

    // 内置兜底列表只有 Cloudflare 的公共 STUN（IPv4、IPv6 各一个），不含任何自建 STUN 的地址，
    // 也不含国内大概率不通的 Google STUN
    assert_eq!(FALLBACK_STUN_SERVERS.to_vec(), vec![sa("162.159.207.0:3478"), sa("[2606:4700:49::]:3478")]);

    // 1. DNS 解析报错 → 用内置兜底 IP
    let got =
        resolve_stun_with(&["stun.cloudflare.com:3478"], &*env, &FALLBACK_STUN_SERVERS, |_| Err(std::io::Error::other("dns timeout")));
    assert_eq!(got, FALLBACK_STUN_SERVERS.to_vec(), "DNS 失败应启用内置兜底 IP");

    // 2. 企业 VPN fake-ip DNS 把域名解析到 30.1.2.3（走 utun4，而默认路由是 en0）→ 丢弃并改用内置兜底 IP
    let sys_env = SystemNetEnv::with_routes(
        Box::new(|| Ok(vec![if_addr("en0", "192.168.1.5"), if_addr("utun4", "10.9.0.2")])),
        Box::new(|_| Some("en0".into())),
        Box::new(|dst| {
            if let std::net::IpAddr::V4(v4) = dst.to_canonical()
                && v4.octets()[0] == 30
            {
                return Some("utun4".into());
            }
            Some("en0".into())
        }),
        POLL_EVERY,
    );
    let got2 = resolve_stun_with(&["stun.cloudflare.com:3478"], &*sys_env, &FALLBACK_STUN_SERVERS, |_| Ok(vec![sa("30.1.2.3:3478")]));
    assert_eq!(got2, FALLBACK_STUN_SERVERS.to_vec(), "走 utun4 的假 IP 解析结果应切回内置兜底 IP");

    // 3. Clash / Surge 的 198.18.0.0/15 fake-ip（哪怕路由查询返回 None）→ 同样识别并改用内置兜底 IP
    let no_rt_env = FakeNetEnv::new(vec![if_addr("en0", "192.168.1.5")]);
    let got3 = resolve_stun_with(&["stun.cloudflare.com:3478"], &*no_rt_env, &FALLBACK_STUN_SERVERS, |_| Ok(vec![sa("198.18.0.25:3478")]));
    assert_eq!(got3, FALLBACK_STUN_SERVERS.to_vec(), "198.18.0.0/15 fake-ip 应切回内置兜底 IP");

    // 4. 正常解析到走默认网卡 en0 的地址：照用解析结果，不用兜底替换
    let got4 = resolve_stun_with(&["stun.example.net:3478"], &*env, &FALLBACK_STUN_SERVERS, |_| {
        Ok(vec![sa("198.51.100.55:3478"), sa("[2001:db8::55]:3478")])
    });
    assert_eq!(got4, vec![sa("198.51.100.55:3478"), sa("[2001:db8::55]:3478")]);
}

#[test]
fn explicit_stun_list_forbids_public_fallback_and_keeps_valid_addresses() {
    // 显式列表（Forbid）：DNS 失败、无结果、fake-ip、分流路由只丢弃，合法自建地址保留；
    // 即使调用方传了 Cloudflare 兜底列表也绝不追加；全部失败/空/禁用返回空。
    use crate::direct::srflx::{
        FALLBACK_STUN_SERVERS, StunFallbackPolicy, resolve_stun_servers_without_fallback, resolve_stun_with_policy,
    };
    use crate::testkit::{FakeNetEnv, if_addr};

    let env = FakeNetEnv::new(vec![if_addr("en0", "192.168.1.5"), if_addr("utun4", "10.9.0.2")]);
    env.set_routes(Some("en0"), Some("en0"), vec![("30.0.0.0".parse().unwrap(), 8, "utun4")]);

    fn lookup(host: &str) -> std::io::Result<Vec<SocketAddr>> {
        match host {
            "failed.example:3478" => Err(std::io::Error::other("dns error")),
            "empty.example:3478" => Ok(Vec::new()),
            "fake.example:3478" => Ok(vec![sa("198.18.0.25:3478")]),
            "vpn.example:3478" => Ok(vec![sa("30.1.2.3:3478")]),
            "good.example:3478" => Ok(vec![sa("198.51.100.55:3478"), sa("[2001:db8::55]:3478")]),
            other => panic!("unexpected host {other}"),
        }
    }

    // 1. 混合成功：失败/空/fake-ip/分流路由项被丢弃，合法自建地址都在，且没有 Cloudflare 公共地址。
    let got = resolve_stun_with_policy(
        &["failed.example:3478", "good.example:3478", "empty.example:3478", "fake.example:3478", "vpn.example:3478", "203.0.113.77:3478"],
        &*env,
        &FALLBACK_STUN_SERVERS,
        StunFallbackPolicy::Forbid,
        lookup,
    );
    assert_eq!(
        got,
        vec![sa("198.51.100.55:3478"), sa("[2001:db8::55]:3478"), sa("203.0.113.77:3478")],
        "合法自建地址不能缺，显式禁回退不能混进公共地址"
    );
    assert!(got.iter().all(|a| !FALLBACK_STUN_SERVERS.contains(a)), "不得出现公共 Cloudflare 回退地址：{got:?}");

    // 2. 单项失败：整个列表只有失败项时返回空，不回退公共地址。
    let only_failed = resolve_stun_with_policy(&["failed.example:3478"], &*env, &FALLBACK_STUN_SERVERS, StunFallbackPolicy::Forbid, lookup);
    assert!(only_failed.is_empty(), "全部失败应返回空：{only_failed:?}");

    // 3. 空结果 / fake-ip / 分流路由：全部不可用也返回空，不回退公共地址。
    for spec in ["empty.example:3478", "fake.example:3478", "vpn.example:3478"] {
        let got = resolve_stun_with_policy(&[spec], &*env, &FALLBACK_STUN_SERVERS, StunFallbackPolicy::Forbid, lookup);
        assert!(got.is_empty(), "{spec} 应返回空而不是公共回退：{got:?}");
    }

    // 4. ["none"] / 空列表：不探测；字面量列表照用且不附加兜底。
    for specs in [&["none"][..], &[][..]] {
        assert!(
            resolve_stun_with_policy(specs, &*env, &FALLBACK_STUN_SERVERS, StunFallbackPolicy::Forbid, lookup).is_empty(),
            "{specs:?} 应返回空"
        );
    }
    assert_eq!(
        resolve_stun_with_policy(&["203.0.113.77:3478"], &*env, &FALLBACK_STUN_SERVERS, StunFallbackPolicy::Forbid, lookup),
        vec![sa("203.0.113.77:3478")]
    );

    // 5. 异步入口同样遵守禁回退策略（字面量和 none 不依赖真实 DNS）。
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        assert_eq!(resolve_stun_servers_without_fallback(&["none"], &*env).await, Vec::<SocketAddr>::new());
        assert_eq!(resolve_stun_servers_without_fallback(&["203.0.113.77:3478"], &*env).await, vec![sa("203.0.113.77:3478")]);
    });
}

#[test]
fn default_stun_resolution_still_allows_fallback_on_mixed_success() {
    // 默认/空配置路径（Allow）：合法地址保留，失败项触发兜底追加，既有行为不变。
    use crate::direct::srflx::{FALLBACK_STUN_SERVERS, StunFallbackPolicy, resolve_stun_with, resolve_stun_with_policy};
    use crate::testkit::{FakeNetEnv, if_addr};

    let env = FakeNetEnv::new(vec![if_addr("en0", "192.168.1.5")]);
    fn lookup(host: &str) -> std::io::Result<Vec<SocketAddr>> {
        match host {
            "good.example:3478" => Ok(vec![sa("198.51.100.55:3478")]),
            "failed.example:3478" => Err(std::io::Error::other("dns error")),
            other => panic!("unexpected host {other}"),
        }
    }

    let got = resolve_stun_with_policy(
        &["good.example:3478", "failed.example:3478"],
        &*env,
        &FALLBACK_STUN_SERVERS,
        StunFallbackPolicy::Allow,
        lookup,
    );
    assert_eq!(
        got,
        vec![sa("198.51.100.55:3478"), sa("162.159.207.0:3478"), sa("[2606:4700:49::]:3478")],
        "默认路径应保留合法地址并追加兜底"
    );
    // 旧入口 `resolve_stun_with` 等价于 Allow。
    assert!(resolve_stun_with(&["none"], &*env, &FALLBACK_STUN_SERVERS, lookup).is_empty());
}

#[test]
fn filter_vpn_srflx_drops_non_default_route_on_mismatch() {
    // 多个 STUN 服务器给的 srflx 不一致时，丢掉出口网卡不是默认路由网卡（走 VPN）的那个；
    // 多出口但都走默认路由网卡（如企业双 WAN）的不丢；绑了网卡（bound_if = Some）的不丢；一致的不丢。
    use crate::direct::srflx::filter_vpn_srflx;
    use crate::testkit::{FakeNetEnv, if_addr};

    let env = FakeNetEnv::new(vec![if_addr("en0", "192.168.1.5"), if_addr("utun4", "10.9.0.2")]);
    env.set_routes(Some("en0"), Some("en0"), vec![("30.0.0.0".parse().unwrap(), 8, "utun4")]);

    let entries = [
        (sa("30.1.2.3:3478"), sa("198.51.100.227:50000")),     // 走 utun4，返回企业 VPN 出口
        (sa("162.159.207.0:3478"), sa("203.0.113.115:50000")), // 走 en0，返回宽带真实公网
    ];
    assert_eq!(filter_vpn_srflx(&entries, &*env, None), vec![sa("203.0.113.115:50000")]);
    // 绑了网卡时不走全局路由表过滤
    assert_eq!(filter_vpn_srflx(&entries, &*env, Some("en0")), vec![sa("198.51.100.227:50000"), sa("203.0.113.115:50000")]);
    // 多出口 WAN（两个服务器都走默认路由 en0，只是上游网关选了不同公网出口）：两个都保留
    let wan_entries = [(sa("162.159.207.0:3478"), sa("203.0.113.101:50000")), (sa("203.0.113.186:3478"), sa("203.0.113.1:50000"))];
    assert_eq!(filter_vpn_srflx(&wan_entries, &*env, None), vec![sa("203.0.113.101:50000"), sa("203.0.113.1:50000")]);

    // 单次 filter_vpn_srflx 内每个地址族默认网卡只查一次，每个唯一服务器 IP 的路由只查一次；结果一致时一次都不查
    let def_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let rt_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (dc, rc) = (def_calls.clone(), rt_calls.clone());
    let rt = tokio::runtime::Builder::new_current_thread().enable_time().start_paused(true).build().unwrap();
    let cenv = rt.block_on(async move {
        crate::netenv::SystemNetEnv::with_routes(
            Box::new(|| Ok(vec![if_addr("en0", "192.168.1.5"), if_addr("utun4", "10.9.0.2")])),
            Box::new(move |_| {
                dc.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Some("en0".into())
            }),
            Box::new(move |dst| {
                rc.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if dst.to_string().starts_with("30.") { Some("utun4".into()) } else { Some("en0".into()) }
            }),
            crate::netenv::POLL_EVERY,
        )
    });
    let same = [(sa("162.159.207.0:3478"), sa("203.0.113.115:50000")), (sa("74.125.250.129:19302"), sa("203.0.113.115:50000"))];
    assert_eq!(filter_vpn_srflx(&same, &*cenv, None).len(), 2);
    assert_eq!((def_calls.load(std::sync::atomic::Ordering::SeqCst), rt_calls.load(std::sync::atomic::Ordering::SeqCst)), (0, 0));

    assert_eq!(filter_vpn_srflx(&entries, &*cenv, None), vec![sa("203.0.113.115:50000")]);
    assert_eq!(def_calls.load(std::sync::atomic::Ordering::SeqCst), 1, "同地址族默认网卡只查 1 次");
    assert_eq!(rt_calls.load(std::sync::atomic::Ordering::SeqCst), 2, "2 个服务器地址各只查 1 次路由");
}

/// 保活：调一次 `keepalive_matching`，返回发出去的。
fn keepalive(d: &mut StunDriver, now: Instant, waiting: bool, reachable: impl Fn(std::net::SocketAddr) -> bool) -> Vec<StunSend> {
    let mut out = Vec::new();
    d.keepalive_matching(now, waiting, reachable, &mut out);
    out
}

#[tokio::test(start_paused = true)]
async fn keepalive_only_while_waiting_every_15s_and_not_a_query() {
    // `srflx` 保活（`docs/specs/link-protocol.md` §6）：有挂着等回复的尝试时，从最后一次发包起满 15 秒发一个 Binding 请求；不等回复了就停。
    // 保活不是查询：回应不进缓存、不重传、没回应不算失败
    let t0 = Instant::now();
    let mut d = StunDriver::new(&[sa(V4)], StunCfg::default());
    let q = ensure(&mut d, t0, Purpose::Peer);
    reply(&mut d, t0 + ms(30), V4, &ok(&txid(&q[0]), "203.0.113.9:41000"));
    assert!(keepalive(&mut d, t0 + s(10), false, |_| true).is_empty(), "没有等回复的尝试：不发");
    assert_eq!(d.next_wake(), None);
    assert!(keepalive(&mut d, t0 + s(14), true, |_| true).is_empty(), "查询（t0 发的）以后还没满 15 秒");
    assert_eq!(d.next_wake(), Some(t0 + s(15)));
    let k = keepalive(&mut d, t0 + s(15), true, |_| true);
    assert_eq!(k.len(), 1);
    assert_eq!(k[0].0, sa(V4));
    let t1 = txid(&k[0]);
    assert!(d.awaited(sa(V4), &t1), "保活的回应分流时不丢");
    assert!(!d.busy(), "不是查询");
    assert_eq!(d.next_wake(), Some(t0 + s(30)));
    assert!(keepalive(&mut d, t0 + s(20), true, |_| true).is_empty());
    // 回应：只清掉事务 ID，缓存不动（映射的端口变了也不在这里认）、不报事件、不另发
    let (o, ev) = reply(&mut d, t0 + s(15) + ms(30), V4, &ok(&t1, "203.0.113.9:50000"));
    assert!(o.is_empty() && ev.is_empty());
    assert!(!d.awaited(sa(V4), &t1), "同一个回应再来就不认了");
    assert_eq!(d.cached(t0 + s(16)), vec![sa("203.0.113.9:41000")]);
    // 第 30、45 秒各一个，都没回应：不重传、不算失败
    assert_eq!(keepalive(&mut d, t0 + s(30), true, |_| true).len(), 1);
    assert!(poll(&mut d, t0 + s(40)).0.is_empty(), "不重传");
    assert_eq!(keepalive(&mut d, t0 + s(45), true, |_| true).len(), 1);
    // 回复到了：停
    assert!(keepalive(&mut d, t0 + s(60), false, |_| true).is_empty());
    assert_eq!(d.next_wake(), None);
    // 缓存过期以后的现查照常起、照常等（没进负缓存）
    assert_eq!(ensure(&mut d, t0 + s(61), Purpose::Peer).len(), 1);
    assert!(d.pending(t0 + s(61)));
}

#[tokio::test(start_paused = true)]
async fn keepalive_skips_uncached_unreachable_inflight_and_dead() {
    let t0 = Instant::now();
    let mut d = StunDriver::new(&[sa(V4), sa(V6)], StunCfg::default());
    assert!(keepalive(&mut d, t0 + s(100), true, |_| true).is_empty(), "没查过：没有映射要续");
    assert_eq!(d.next_wake(), None);
    // IPv4 那个查到了；IPv6 那个一直没回（重传到 4.5 秒超时，没有缓存）
    let q = ensure(&mut d, t0 + s(100), Purpose::Own);
    reply(&mut d, t0 + s(100) + ms(30), V4, &ok(&txid(&q[0]), "203.0.113.9:41000"));
    let mut t = t0 + s(100);
    while t < t0 + s(105) {
        poll(&mut d, t);
        t += ms(100);
    }
    assert!(!d.busy());
    let k = keepalive(&mut d, t0 + s(115), true, |_| true);
    assert_eq!(k.iter().map(|x| x.0).collect::<Vec<_>>(), vec![sa(V4)], "只给有缓存的发");
    // 本地不可达的不发
    assert!(keepalive(&mut d, t0 + s(130), true, |srv| srv != sa(V4)).is_empty());
    // 有查询在进行（它自己就续着映射）：不发
    let q = ensure(&mut d, t0 + s(161), Purpose::Own);
    assert_eq!(q.len(), 2);
    assert!(keepalive(&mut d, t0 + s(161) + ms(10), true, |_| true).is_empty());
    // 回了错误回应、进了负缓存：不发
    let ec = [0u8, 0, 4, 20];
    let err = stun::encode(BINDING_ERROR, &txid(&q[0]), &[(attr::ERROR_CODE, &ec)], false);
    reply(&mut d, t0 + s(161) + ms(30), V4, &err);
    assert!(keepalive(&mut d, t0 + s(200), true, |_| true).is_empty());
    // 网络变化：缓存清掉，之后要等新查到的
    let mut d = StunDriver::new(&[sa(V4)], StunCfg::default());
    let q = ensure(&mut d, t0, Purpose::Own);
    reply(&mut d, t0 + ms(30), V4, &ok(&txid(&q[0]), "203.0.113.9:41000"));
    let k = keepalive(&mut d, t0 + s(15), true, |_| true);
    d.invalidate();
    assert!(!d.awaited(sa(V4), &txid(&k[0])), "变化之前那次保活的回应不认");
    assert!(keepalive(&mut d, t0 + s(30), true, |_| true).is_empty());
    assert_eq!(d.next_wake(), None);
}

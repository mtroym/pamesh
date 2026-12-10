//! Wi-Fi 漫游以后多久回到直连：旧 IP 先没了、新 IP 4 秒后才到，量从新 IP
//! 到了起、到主控方的发送路由换回直连用了多久。复用 `vnet_e2e` 的两边（`VirtualNet` 同一个局域网、`FakeHub`、暂停时钟），走完整
//! 的生产路径。
//!
//! 修之前「两次网络变化的处理至少隔 30 秒」：旧 IP 没了的那次（约 1 秒）已经处理过、当场重试（没有 IP，按 nopath 失败、退避
//! 30 秒 × 0.8–1.2），新 IP 的那次要攒到约 31 秒才处理、重置退避。令牌桶突发 2 次以后，新 IP 的那次当场处理、重置退避，重试
//! 只等「同一个会话两次发起至少隔 10 秒」（从旧 IP 没了以后那次重试算）。
//!
//! 只量会话在 Relay 上、没有直连时的漫游（最初报告的场景）。已经有直连时，主控方的直连在本地 IP 没了的当场标可疑、当场发起
//! 一次（网络变化还没处理），这次被随后的网络变化放弃，下一次要等「至少隔 10 秒」，和令牌桶无关；回直连的时刻另受「因为可疑
//! 被换下的冷却」和「每个会话每 10 秒最多处理一个 `netchg`」管。

use super::*;

/// 主控方的发送路由是直连。
fn a_on_direct(w: &World) -> bool {
    state(&w.a).0 == Some(RouteKind::Quic)
}

#[tokio::test(start_paused = true)]
async fn initiator_roam_on_relay_back_to_direct() {
    timeout(secs(1200), async {
        // a（主控方）的 UDP 起初发不出去：第一次尝试失败、进 30 秒那一档退避，会话留在 Relay 上。12 秒后 a 漫游：旧 IP 没了、
        // UDP 好了，4 秒后新 IP 才到
        let w = lan(Plat::Linux);
        w.net.set_uplink(w.vh[0], LinkCfg::delay(ONE_WAY).with_blackhole(true));
        let f = flow(&w.a).await;
        let mut busy = false;
        wait_until("first attempt failed", secs(120), || {
            let b = attempts(&w.a).0 > 0;
            let failed = busy && !b;
            busy = b;
            failed
        })
        .await;
        sleep(secs(12)).await;
        assert_eq!(state(&w.a).0, Some(RouteKind::Relay));
        w.net.remove_iface(w.vh[0], ip("192.168.1.2"));
        w.net.set_uplink(w.vh[0], LinkCfg::delay(ONE_WAY));
        sleep(secs(4)).await;
        w.net.add_iface(w.vh[0], w.zones[0], ip("192.168.1.6"));
        let t = Instant::now();
        wait_until("a back on direct after roaming", secs(120), || a_on_direct(&w)).await;
        let took = t.elapsed();
        eprintln!("initiator roam on relay: direct {took:?} after the new IP");
        // 新 IP 到了以后约 7–8 秒：等的是「至少隔 10 秒」（旧 IP 没了以后那次重试起），不是 30 秒的处理间隔
        assert!(took <= secs(10), "主控方漫游：新 IP 到了 {took:?} 才回直连");
        f.check("initiator roam on relay").await;
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn roam_with_live_direct_measured() {
    timeout(secs(1200), async {
        // 已经有直连时漫游（同一个局域网里换了地址），两边各一次：只量、打印出来，上界按现在的规则放宽（见文件开头）
        for (side, old, new) in [(0usize, "192.168.1.2", "192.168.1.6"), (1, "192.168.1.3", "192.168.1.5")] {
            let w = lan(Plat::Linux);
            let f = up(&w, "roam with direct").await;
            w.net.remove_iface(w.vh[side], ip(old));
            sleep(secs(4)).await;
            w.net.add_iface(w.vh[side], w.zones[side], ip(new));
            let t = Instant::now();
            wait_until("a back on direct", secs(120), || a_on_direct(&w)).await;
            let took = t.elapsed();
            eprintln!("roam with live direct, side {side}: a back on direct {took:?} after the new IP");
            assert!(took <= secs(45), "side {side}：新 IP 到了 {took:?} 才回直连");
            f.check("roam with direct").await;
        }
    })
    .await
    .unwrap();
}

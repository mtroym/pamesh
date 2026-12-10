//! 网络变化的按项去抖、10 秒兜底和处理的令牌桶（`docs/specs/link-protocol.md` §7 第 1 条）：`NetWatch` 是纯状态机，假时间上逐秒喂网卡快照。
//!
//! 这里只用 `observe` / `stun_ip_changed` / `poll` / `next_wake`，不用新加的常量：同一份用例能原样放到修之前的代码上跑，
//! 量出修前修后的数字。

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Duration;
use tokio::time::Instant;

use super::ip;
use crate::direct::cand::NetWatch;

fn ips(list: &[&str]) -> BTreeSet<IpAddr> {
    list.iter().map(|a| ip(a)).collect()
}

fn s(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// 每秒一个只出现这一次的假 IPv6 地址（同一个局域网里有人每秒发一个新前缀、有效期很短的 RA）。
fn fake(i: u64) -> String {
    format!("2001:db8:f:{i:x}::1")
}

#[tokio::test(start_paused = true)]
async fn net_watch_real_change_not_starved_by_churning_addrs() {
    // 每秒都多一个没见过的假地址；第 14 秒真的换了网络：IPv4 从 192.168.1.5 换到 10.0.0.2，STUN 拿到的 IP 也变了。
    // 修之前整份指纹要连续两次一样才算，每次都夹着一个新的假地址，IPv4 的变化一直不报；STUN 那一路在 STUN 驱动里按服务器
    // 去抖、直接进令牌桶，不经过这里的比较，修之前也照报。按项去抖以后，IPv4 那两项（多了 10.0.0.2、没了 192.168.1.5）隔 1 秒
    // 的两次比较里都在，第 15 秒就报，不等 10 秒兜底
    let t0 = Instant::now();
    let real_v6 = "2001:db8::1";
    let mut w = NetWatch::new();
    assert!(!w.observe(t0, ips(&["192.168.1.5", real_v6])), "第一次只记下来");
    let (mut stun_at, mut host_at, mut later) = (None, None, Vec::new());
    for i in 10..50u64 {
        let t = t0 + s(i);
        if i == 14 && w.stun_ip_changed(t) {
            stun_at = Some(i);
        }
        let v4 = if i < 14 { "192.168.1.5" } else { "10.0.0.2" };
        let reported = w.observe(t, ips(&[v4, real_v6, &fake(i)])) | w.poll(t);
        match (reported, host_at) {
            (true, None) if i >= 14 => host_at = Some(i),
            (true, Some(_)) => later.push(i),
            _ => {}
        }
    }
    assert_eq!(stun_at, Some(14), "STUN 的 IP 变了：修前修后都当场报（不经过网卡的去抖）");
    assert_eq!(host_at, Some(15), "IPv4 换了网段：按项去抖 1 秒后报，不被一直在变的假地址拖住");
    // 之后假地址照样每秒一个：兜底每 10 秒想处理一次（第 25、36、47 秒），令牌桶里 2 个令牌已经在第 14、15 秒用掉，
    // 第 44 秒（14 + 30）补了 1 个才报一次
    assert_eq!(later, vec![44], "攻击者每秒一个假地址，本端处理的次数受令牌桶管");
}

#[tokio::test(start_paused = true)]
async fn net_watch_fallback_when_no_item_lasts() {
    // 兜底：差异一直在、可每一项都只出现一次（按项去抖永远凑不齐两次），满 10 秒处理一次；基线不动，差异还在的
    // 每 10 秒再兜一次底
    let t0 = Instant::now();
    let mut w = NetWatch::new();
    assert!(!w.observe(t0, ips(&["192.168.1.5"])));
    let mut reports = Vec::new();
    for i in 10..70u64 {
        let t = t0 + s(i);
        if w.observe(t, ips(&["192.168.1.5", &fake(i)])) | w.poll(t) {
            reports.push(i);
        }
    }
    // 第 10 秒起有差异：第 20 秒兜底报（令牌 1），第 30 秒再报（令牌 2），第 40 秒桶空攒着，第 50 秒（20 + 30）补了 1 个报出来，
    // 第 60 秒又攒着，第 80 秒才有下一个令牌
    assert_eq!(reports, vec![20, 30, 50], "满 10 秒兜底一次，次数受令牌桶管");
    assert_eq!(w.next_wake(), Some(t0 + s(70)), "第 69 秒的假地址 1 秒后再比、第 70 秒兜底，都早于第 80 秒的令牌");
}

#[tokio::test(start_paused = true)]
async fn net_watch_wifi_roam_second_change_not_held_30s() {
    // Wi-Fi 漫游。旧 IP 没了（第 100 秒看到，第 101 秒确认、处理），新 IP 第 104 秒才到（第 105 秒确认）。修之前
    // 「两次处理至少隔 30 秒」，新 IP 要攒到第 131 秒；令牌桶突发 2 次，第 105 秒当场处理
    let t0 = Instant::now();
    let mut w = NetWatch::new();
    assert!(!w.observe(t0, ips(&["192.168.1.5"])));
    assert!(!w.observe(t0 + s(100), ips(&[])));
    assert!(w.observe(t0 + s(101), ips(&[])), "旧 IP 没了：1 秒后确认、处理");
    assert!(!w.observe(t0 + s(104), ips(&["192.168.2.7"])));
    assert!(w.observe(t0 + s(105), ips(&["192.168.2.7"])), "新 IP 到了：当场处理，不等 30 秒");
    // 第三次变化：桶空了，攒到第一个令牌补回来（第 101 秒用掉第一个起 30 秒）
    assert!(!w.observe(t0 + s(110), ips(&["192.168.2.7", "10.0.0.9"])));
    assert!(!w.observe(t0 + s(111), ips(&["192.168.2.7", "10.0.0.9"])), "桶空：攒着");
    assert_eq!(w.next_wake(), Some(t0 + s(131)));
    assert!(!w.poll(t0 + s(130)));
    assert!(w.poll(t0 + s(131)));
    assert!(!w.poll(t0 + s(132)), "只报一次");
    assert_eq!(w.next_wake(), None);
}

#[tokio::test(start_paused = true)]
async fn net_watch_burst_after_long_idle_still_capped() {
    // 桶满着空闲很久以后再被诱发，任意半开 60 秒仍最多 3 次。桶满的时候「下一个令牌从哪算」跟着挪到当下；
    // 不挪的话停在最后一次补令牌的时刻，空闲时间不是 30 秒的整数倍时，突发 2 次以后不到 30 秒就又补回 1 个
    let t0 = Instant::now();
    let mut w = NetWatch::new();
    assert!(!w.observe(t0, ips(&["192.168.1.5"])));
    // 先处理 1 次（第 2 秒），桶里剩 1 个
    assert!(!w.observe(t0 + s(1), ips(&["192.168.1.5", "10.0.0.9"])));
    assert!(w.observe(t0 + s(2), ips(&["192.168.1.5", "10.0.0.9"])));
    // 空闲 970 秒（不是 30 秒的整数倍），之后网卡每 2 秒变一次、每次都过得了去抖，跑 300 秒
    let start = 2 + 970;
    let mut at = Vec::new();
    for i in start..start + 300 {
        let t = t0 + s(i);
        let set = if (i / 2) % 2 == 0 { ips(&["192.168.1.5"]) } else { ips(&["192.168.1.5", "10.0.0.9"]) };
        if w.observe(t, set) | w.poll(t) {
            at.push(i);
        }
    }
    let most = at.iter().map(|&x| at.iter().filter(|&&y| y >= x && y < x + 60).count()).max().unwrap_or(0);
    eprintln!("inducer after {}s idle: reports at {at:?}; max per [t, t+60) = {most}", start - 2);
    assert_eq!(most, 3, "空闲以后再诱发：任意半开 60 秒最多 3 次");
    assert_eq!(&at[..4], &[973, 975, 1003, 1033], "突发 2 次（第 973、975 秒），下一个令牌从第 973 秒起算 30 秒");
}

#[tokio::test(start_paused = true)]
async fn net_watch_inducer_capped_per_minute() {
    // 放宽了「两次处理至少隔 30 秒」以后：能诱发网络变化的人一直让网卡每 2 秒变一次（每次都过得了去抖），
    // 跑 10 分钟，数本端处理了几次、任意 60 秒里最多几次
    let t0 = Instant::now();
    let mut w = NetWatch::new();
    assert!(!w.observe(t0, ips(&["192.168.1.5"])));
    let mut at = Vec::new();
    for i in 1..=600u64 {
        let t = t0 + s(i);
        let set = if (i / 2) % 2 == 0 { ips(&["192.168.1.5"]) } else { ips(&["192.168.1.5", "10.0.0.9"]) };
        if w.observe(t, set) | w.poll(t) {
            at.push(i);
        }
    }
    let most = |closed: bool| {
        (0..=600u64)
            .map(|start| at.iter().filter(|&&x| x >= start && (x < start + 60 || (closed && x == start + 60))).count())
            .max()
            .unwrap_or(0)
    };
    let (open, closed) = (most(false), most(true));
    eprintln!("inducer: {} reports in 600s at {at:?}; max per [t, t+60) = {open}, per [t, t+60] = {closed}", at.len());
    assert_eq!(&at[..4], &[3, 5, 33, 63], "突发 2 次（第 3、5 秒），之后每 30 秒 1 次");
    assert_eq!(at.len(), 21, "10 分钟 21 次：2 次突发 + 19 次补的");
    assert_eq!(open, 3, "任意半开的 60 秒最多 3 次（修之前 2 次）");
    assert_eq!(closed, 4, "任意闭的 60 秒最多 4 次（修之前 3 次）");
}

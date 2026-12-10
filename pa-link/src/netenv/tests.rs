use super::*;
use std::net::IpAddr;

fn a(name: &str, ip: &str) -> IfAddr {
    let ip: IpAddr = ip.parse().unwrap();
    IfAddr {
        ifname: name.into(),
        index: 1,
        ip,
        prefix_len: 64,
        up: true,
        running: true,
        loopback: false,
        point_to_point: false,
        v6: ip.is_ipv6().then(V6Flags::default),
    }
}

#[test]
fn real_interfaces_include_loopback() {
    // 远端（Linux 容器）和本机都至少有回环
    let l = crate::sys::interfaces().unwrap();
    let lo = l.iter().find(|x| x.ip == IpAddr::from([127, 0, 0, 1])).expect("127.0.0.1");
    assert!(lo.loopback && lo.up, "{lo:?}");
    assert_eq!(lo.prefix_len, 8, "{lo:?}");
    assert!(lo.index > 0);
    assert!(lo.v6.is_none(), "IPv4 没有 v6 标志");
    // IPv6 回环 ::1 的前缀是 /128（掩码高 64 位和低 64 位都是全 1，少读后 12 字节会变成 /64）
    if let Some(lo6) = l.iter().find(|x| x.ip == IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)) {
        assert!(lo6.loopback && lo6.up, "{lo6:?}");
        assert_eq!(lo6.prefix_len, 128, "{lo6:?}");
    }
    // Linux 上 IPv6 地址（有的话）应当拿得到标志（/proc/net/if_inet6）
    #[cfg(target_os = "linux")]
    if std::path::Path::new("/proc/net/if_inet6").exists() {
        for x in l.iter().filter(|x| x.ip.is_ipv6()) {
            assert!(x.v6.is_some(), "{x:?}");
        }
    }
}

#[cfg(unix)]
#[test]
#[allow(unsafe_code)]
fn mask_prefix_v4_and_v6_beyond_64_bits() {
    // SAFETY: libc::sockaddr_in 与 sockaddr_in6 均为纯数据结构体，全 0 合法
    let (mut sa4, mut sa6): (libc::sockaddr_in, libc::sockaddr_in6) = unsafe { (std::mem::zeroed(), std::mem::zeroed()) };
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
    {
        sa4.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
        sa6.sin6_len = std::mem::size_of::<libc::sockaddr_in6>() as u8;
    }
    sa4.sin_family = libc::AF_INET as _;
    for (bits, want) in [(0xFF00_0000u32, 8u8), (0xFFFF_FF00, 24), (0xFFFF_FFFF, 32)] {
        sa4.sin_addr.s_addr = bits.to_be();
        // SAFETY: 指针指向有效栈上 sockaddr_in，v6 = false 匹配其布局
        assert_eq!(unsafe { crate::sys::mask_prefix((&sa4 as *const libc::sockaddr_in).cast(), false) }, want);
    }
    sa6.sin6_family = libc::AF_INET6 as _;
    for want in [48u8, 64, 96, 128] {
        sa6.sin6_addr.s6_addr = (u128::MAX << (128 - want as u32)).to_be_bytes();
        // SAFETY: 指针指向有效栈上 sockaddr_in6，v6 = true 匹配其布局
        assert_eq!(unsafe { crate::sys::mask_prefix((&sa6 as *const libc::sockaddr_in6).cast(), true) }, want);
    }
}

#[test]
fn proc_if_inet6_parsing() {
    // 内核 if6_seq_show 的格式：地址 序号 前缀 作用域 标志 网卡名（数字都是 hex）
    let s = "\
00000000000000000000000000000001 01 80 10 80       lo
20010db8000000000000000000000005 02 40 00 00     eth0
20010db800000000a1b2c3d4e5f60708 02 40 00 01     eth0
20010db800000000aaaaaaaaaaaaaaaa 02 40 00 21     eth0
fe800000000000000000000000000005 02 40 20 c0     eth0
garbage line
20010db8 02 40 00 00 eth1
";
    let m = crate::sys::parse_if_inet6(s);
    assert_eq!(m.len(), 5);
    let f = |name: &str, ip: &str| crate::sys::linux_flags(m[&(name.to_owned(), ip.parse().unwrap())]);
    assert_eq!(f("eth0", "2001:db8::5"), V6Flags::default());
    assert_eq!(f("eth0", "2001:db8::a1b2:c3d4:e5f6:708"), V6Flags { temporary: true, ..V6Flags::default() });
    assert_eq!(f("eth0", "2001:db8::aaaa:aaaa:aaaa:aaaa"), V6Flags { temporary: true, deprecated: true, ..V6Flags::default() });
    // 0xc0 = PERMANENT | TENTATIVE
    assert_eq!(f("eth0", "fe80::5"), V6Flags { tentative: true, ..V6Flags::default() });
    assert_eq!(crate::sys::linux_flags(0x08), V6Flags { duplicated: true, ..V6Flags::default() });
}

#[test]
fn boot_clock_is_monotonic_and_not_behind_instant() {
    let b0 = crate::sys::boot_ms();
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    assert!(b0.is_some());
    let i0 = std::time::Instant::now();
    std::thread::sleep(Duration::from_millis(30));
    let b1 = crate::sys::boot_ms();
    let di = i0.elapsed().as_millis() as u64;
    if let (Some(b0), Some(b1)) = (b0, b1) {
        // 含睡眠的钟至少走了单调钟那么多（毫秒取整差 1）
        assert!(b1 >= b0 + di.saturating_sub(2), "boot {b0}->{b1}, instant {di}");
        assert!(b1 - b0 < di + 1000);
    }
    let c = crate::traits::SystemClock;
    use crate::traits::Clock;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    assert!(c.boot_ms().is_some());
    assert!(c.wall_ms() > 1_700_000_000_000);
}

#[tokio::test(start_paused = true)]
async fn test_clock_boot_ms_can_be_unavailable() {
    use crate::traits::Clock;
    use std::sync::atomic::Ordering;
    let c = crate::testkit::TestClock::new();
    let b0 = c.boot_ms().expect("默认有含睡眠的钟");
    tokio::time::advance(Duration::from_secs(3)).await;
    assert_eq!(c.boot_ms(), Some(b0 + 3000), "跟着 tokio 的假时间走");
    c.boot_unavailable.store(true, Ordering::SeqCst);
    assert_eq!(c.boot_ms(), None, "平台没有含睡眠的钟：睡眠检测的退路");
    c.boot_unavailable.store(false, Ordering::SeqCst);
    assert_eq!(c.boot_ms(), Some(b0 + 3000));
}

#[tokio::test(start_paused = true)]
async fn testclock_and_fake_netenv_contracts() {
    // TestClock 的 shift / shift_boot / sleep / advance，FakeNetEnv 的 set / set_silently / fail
    use crate::testkit::{FakeNetEnv, TestClock};
    use crate::traits::Clock;
    let c = TestClock::new();
    let w0 = c.wall_ms();
    let b0 = c.boot_ms().unwrap();
    let m0 = tokio::time::Instant::now();
    // shift 只动墙钟，boot_ms 不动
    c.shift(5_000);
    assert!((4_900..=5_500).contains(&(c.wall_ms() - w0)));
    assert_eq!(c.boot_ms(), Some(b0));
    // shift_boot 只动含睡眠的钟，墙钟不跳
    let w1 = c.wall_ms();
    c.shift_boot(4_000);
    assert_eq!(c.boot_ms(), Some(b0 + 4_000));
    assert!(c.wall_ms().saturating_sub(w1) < 500);
    // sleep 同时拨墙钟和含睡眠的钟，tokio 单调钟不动
    c.sleep(Duration::from_secs(10));
    assert_eq!(c.boot_ms(), Some(b0 + 14_000));
    assert!((14_900..=16_000).contains(&(c.wall_ms() - w0)));
    assert_eq!(tokio::time::Instant::now(), m0);
    // tokio::time::advance 推进单调钟和含睡眠的钟，墙钟不跟着假时间跳
    let w2 = c.wall_ms();
    tokio::time::advance(Duration::from_millis(2_500)).await;
    assert_eq!(c.boot_ms(), Some(b0 + 16_500));
    assert!(c.wall_ms().saturating_sub(w2) < 500);

    // FakeNetEnv：set 通知，set_silently 不通知，fail 让 addrs() 报错
    let env = FakeNetEnv::new(vec![a("en0", "192.168.1.5")]);
    let mut rx = env.changed();
    assert_eq!(*rx.borrow_and_update(), 0);
    env.set(vec![a("en0", "192.168.1.6")]);
    assert!(rx.has_changed().unwrap(), "FakeNetEnv::set 应当通知");
    assert_eq!(*rx.borrow_and_update(), 1);
    assert_eq!(env.addrs().unwrap()[0].ip, "192.168.1.6".parse::<IpAddr>().unwrap());
    env.set_silently(vec![a("en0", "192.168.1.7")]);
    assert!(!rx.has_changed().unwrap(), "set_silently 不通知");
    assert_eq!(env.addrs().unwrap()[0].ip, "192.168.1.7".parse::<IpAddr>().unwrap());
    env.fail();
    assert!(env.addrs().is_err());
}

#[tokio::test(start_paused = true)]
async fn polling_detects_changes_and_skips_errors() {
    let cur = Arc::new(Mutex::new(Ok(vec![a("en0", "192.168.1.5"), a("en0", "2001:db8::5")])));
    let c2 = cur.clone();
    let src: Source = Box::new(move || match &*c2.lock().unwrap() {
        Ok(v) => Ok(v.clone()),
        Err(()) => Err(io::Error::other("boom")),
    });
    let env = SystemNetEnv::with_source(src, POLL_EVERY);
    let mut rx = env.changed();
    assert_eq!(*rx.borrow_and_update(), 0);
    assert_eq!(env.addrs().unwrap().len(), 2);
    // 顺序变了不算变化
    *cur.lock().unwrap() = Ok(vec![a("en0", "2001:db8::5"), a("en0", "192.168.1.5")]);
    tokio::time::sleep(POLL_EVERY * 2 + Duration::from_millis(10)).await;
    assert!(!rx.has_changed().unwrap());
    // 地址变了：下一次轮询（5 秒内）发通知
    *cur.lock().unwrap() = Ok(vec![a("en0", "192.168.1.6"), a("en0", "2001:db8::5")]);
    let t0 = tokio::time::Instant::now();
    rx.changed().await.unwrap();
    assert!(t0.elapsed() <= POLL_EVERY);
    assert_eq!(*rx.borrow_and_update(), 1);
    // 只有标志变了（临时地址被弃用）也算
    let mut d = a("en0", "2001:db8::5");
    d.v6 = Some(V6Flags { deprecated: true, ..V6Flags::default() });
    *cur.lock().unwrap() = Ok(vec![a("en0", "192.168.1.6"), d]);
    rx.changed().await.unwrap();
    assert_eq!(*rx.borrow_and_update(), 2);
    // 查失败：不算变化；恢复后和失败之前比，没变就不通知
    *cur.lock().unwrap() = Err(());
    tokio::time::sleep(POLL_EVERY * 2).await;
    assert!(!rx.has_changed().unwrap());
    assert!(env.addrs().is_err());
    let snapshot = env.last.lock().unwrap().clone().unwrap();
    *cur.lock().unwrap() = Ok(snapshot.addrs);
    tokio::time::sleep(POLL_EVERY * 2).await;
    assert!(!rx.has_changed().unwrap());
    // 丢掉 env 以后轮询任务退出（发送端没了）
    drop(env);
    tokio::time::sleep(POLL_EVERY * 2).await;
    assert!(rx.changed().await.is_err());
}

#[test]
fn route_parsers_v4_v6_and_macos_rt_dump() {
    // 核对 Linux /proc/net/route、/proc/net/ipv6_route 与 macOS sysctl(NET_RT_DUMP) 的默认路由和最长前缀匹配
    let v4_le = |a: u8, b: u8, c: u8, d: u8| format!("{:08X}", u32::from_ne_bytes([a, b, c, d]));
    let proc4 = format!(
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
             en0\t{}\t{}\t0003\t0\t0\t100\t{}\t0\t0\t0\n\
             utun4\t{}\t{}\t0001\t0\t0\t10\t{}\t0\t0\t0\n\
             utun4\t{}\t{}\t0001\t0\t0\t10\t{}\t0\t0\t0\n",
        v4_le(0, 0, 0, 0),
        v4_le(192, 168, 1, 1),
        v4_le(0, 0, 0, 0),
        v4_le(30, 0, 0, 0),
        v4_le(0, 0, 0, 0),
        v4_le(255, 0, 0, 0),
        v4_le(198, 18, 0, 0),
        v4_le(0, 0, 0, 0),
        v4_le(255, 254, 0, 0),
    );
    assert_eq!(crate::sys::proc_v4_default_iface(&proc4).as_deref(), Some("en0"));
    assert_eq!(crate::sys::proc_v4_route_iface(&proc4, "162.159.207.0".parse().unwrap()).as_deref(), Some("en0"));
    assert_eq!(crate::sys::proc_v4_route_iface(&proc4, "30.1.2.3".parse().unwrap()).as_deref(), Some("utun4"));
    assert_eq!(crate::sys::proc_v4_route_iface(&proc4, "198.19.1.2".parse().unwrap()).as_deref(), Some("utun4"));

    let proc6 = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000001 00000000 00000003 en0
fd000099000000000000000000000000 20 00000000000000000000000000000000 00 00000000000000000000000000000000 0000000a 00000001 00000000 00000001 utun4
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo
";
    assert_eq!(crate::sys::proc_v6_default_iface(proc6).as_deref(), Some("en0"));
    assert_eq!(crate::sys::proc_v6_route_iface(proc6, "2606:4700:49::".parse().unwrap()).as_deref(), Some("en0"));
    assert_eq!(crate::sys::proc_v6_route_iface(proc6, "fd00:99::1234".parse().unwrap()).as_deref(), Some("utun4"));

    // macOS rt_msghdr：构造默认路由（index 4）、RTF_IFSCOPE 干扰项（index 9）、/8 网段路由（index 7）和 RTF_HOST /32 路由（index 8）
    let mk_v4 = |idx: u16, flags: i32, dst: [u8; 4], mask: Option<&[u8]>| -> Vec<u8> {
        let mut m = vec![0u8; 92];
        m[2] = 5; // RTM_VERSION
        m[4..6].copy_from_slice(&idx.to_ne_bytes());
        m[8..12].copy_from_slice(&flags.to_ne_bytes());
        let mut addrs: i32 = 0x1; // RTA_DST
        let mut dsa = [0u8; 16];
        dsa[0] = 16;
        dsa[1] = 2; // AF_INET
        dsa[4..8].copy_from_slice(&dst);
        m.extend_from_slice(&dsa);
        if let Some(ms) = mask {
            addrs |= 0x4; // RTA_NETMASK
            let l = 4 + ms.len();
            let pad = (l + 3) & !3;
            let mut msa = vec![0u8; pad];
            msa[0] = l as u8;
            msa[4..4 + ms.len()].copy_from_slice(ms);
            m.extend_from_slice(&msa);
        }
        m[12..16].copy_from_slice(&addrs.to_ne_bytes());
        let total = m.len() as u16;
        m[0..2].copy_from_slice(&total.to_ne_bytes());
        m
    };
    let mut dump = Vec::new();
    dump.extend_from_slice(&mk_v4(9, 0x1 | 0x100_0000, [0, 0, 0, 0], None)); // RTF_IFSCOPE 跳过
    dump.extend_from_slice(&mk_v4(4, 0x1, [0, 0, 0, 0], None)); // 默认路由 en0=4
    dump.extend_from_slice(&mk_v4(7, 0x1, [30, 0, 0, 0], Some(&[255]))); // 30.0.0.0/8（截短掩码）-> utun=7
    dump.extend_from_slice(&mk_v4(8, 0x1 | 0x4, [30, 4, 5, 6], None)); // RTF_HOST /32 -> utun2=8
    assert_eq!(crate::sys::parse_rt_lookup(&dump, false, None), Some(4));
    assert_eq!(crate::sys::parse_rt_lookup(&dump, false, Some("162.159.207.0".parse().unwrap())), Some(4));
    assert_eq!(crate::sys::parse_rt_lookup(&dump, false, Some("30.1.2.3".parse().unwrap())), Some(7));
    assert_eq!(crate::sys::parse_rt_lookup(&dump, false, Some("30.4.5.6".parse().unwrap())), Some(8));

    // RTF_IFSCOPE 限定路由查询——utun4 接管全局默认路由（idx=7），en0 只有 RTF_IFSCOPE 默认路由（idx=4）
    let mut scoped_dump = Vec::new();
    scoped_dump.extend_from_slice(&mk_v4(4, 0x1 | 0x100_0000, [0, 0, 0, 0], None)); // en0 scoped default
    scoped_dump.extend_from_slice(&mk_v4(7, 0x1, [0, 0, 0, 0], None)); // utun4 global default
    assert_eq!(crate::sys::parse_rt_lookup_scoped(&scoped_dump, false, None, None), Some(7), "全局默认路由查询必须跳过 RTF_IFSCOPE");
    assert_eq!(
        crate::sys::parse_rt_lookup_scoped(&scoped_dump, false, Some("162.159.207.0".parse().unwrap()), None),
        Some(7),
        "不绑网卡时走全局路由 utun4"
    );
    assert_eq!(
        crate::sys::parse_rt_lookup_scoped(&scoped_dump, false, Some("162.159.207.0".parse().unwrap()), Some(4)),
        Some(4),
        "绑 en0 时应命中 en0 的 RTF_IFSCOPE 路由而非被 utun4 覆盖"
    );
    assert_eq!(
        crate::sys::parse_rt_lookup_scoped(&scoped_dump, false, None, Some(4)),
        Some(4),
        "查 en0 限定默认路由应优先返回 RTF_IFSCOPE"
    );
}

#[test]
fn os_route_msg_parsers_pf_route_and_netlink() {
    // macOS PF_ROUTE 消息解析（RTM_ADD / RTM_NEWADDR / RTM_IFANNOUNCE / 坏版本 / 截断）
    let mk_pf = |ver: u8, kind: u8| -> [u8; 8] {
        let mut b = [0u8; 8];
        b[0..2].copy_from_slice(&8u16.to_ne_bytes());
        b[2] = ver;
        b[3] = kind;
        b
    };
    let ev_rt = crate::sys::parse_pf_route_msg(&mk_pf(5, 0x1));
    assert!(ev_rt.route && !ev_rt.addr && !ev_rt.link);
    let ev_addr = crate::sys::parse_pf_route_msg(&mk_pf(5, 0xc));
    assert!(ev_addr.addr && !ev_addr.route && !ev_addr.link);
    let ev_link = crate::sys::parse_pf_route_msg(&mk_pf(5, 0x11));
    assert!(ev_link.link && !ev_link.route && !ev_link.addr);
    let mut batch = Vec::new();
    batch.extend_from_slice(&mk_pf(99, 0x1)); // 坏版本忽略
    batch.extend_from_slice(&mk_pf(5, 0xe)); // RTM_IFINFO
    batch.extend_from_slice(&mk_pf(5, 0x2)); // RTM_DELETE
    let ev_all = crate::sys::parse_pf_route_msg(&batch);
    assert!(ev_all.link && ev_all.route && !ev_all.addr);
    assert!(!crate::sys::parse_pf_route_msg(&[2, 0]).any(), "截断包安全忽略");

    // Linux NETLINK_ROUTE 消息解析（RTM_NEWLINK=16, RTM_NEWADDR=20, RTM_NEWROUTE=24）
    let mk_nl = |kind: u16| -> [u8; 16] {
        let mut b = [0u8; 16];
        b[0..4].copy_from_slice(&16u32.to_ne_bytes());
        b[4..6].copy_from_slice(&kind.to_ne_bytes());
        b
    };
    let nl_link = crate::sys::parse_netlink_route_msg(&mk_nl(16));
    assert!(nl_link.link && !nl_link.addr && !nl_link.route);
    let nl_addr = crate::sys::parse_netlink_route_msg(&mk_nl(20));
    assert!(nl_addr.addr && !nl_addr.link && !nl_addr.route);
    let mut nl_batch = Vec::new();
    nl_batch.extend_from_slice(&mk_nl(17)); // RTM_DELLINK
    nl_batch.extend_from_slice(&mk_nl(24)); // RTM_NEWROUTE
    let nl_both = crate::sys::parse_netlink_route_msg(&nl_batch);
    assert!(nl_both.link && nl_both.route && !nl_both.addr);
}

#[tokio::test(start_paused = true)]
async fn system_net_env_event_source_wakes_immediately_on_utun_and_default_route() {
    let cur = Arc::new(Mutex::new(vec![a("en0", "192.168.1.5")]));
    let def_v4 = Arc::new(Mutex::new(Some("en0".to_owned())));
    let (ev_tx, ev_rx) = tokio::sync::mpsc::unbounded_channel();
    let (c2, d2) = (cur.clone(), def_v4.clone());
    // 兜底轮询设成 1 小时，验证事件通道即时唤醒不依赖轮询
    let env = SystemNetEnv::with_event_source(
        Box::new(move || Ok(c2.lock().unwrap().clone())),
        Box::new(move |v6| if v6 { None } else { d2.lock().unwrap().clone() }),
        Box::new(|_| None),
        Duration::from_secs(3600),
        ev_rx,
    );
    let mut rx = env.changed();
    assert_eq!(*rx.borrow_and_update(), 0);

    // 1. 模拟 VPN 打开：新增 utun4 网卡并触发事件源 -> 立即唤醒，版本号 +1
    cur.lock().unwrap().push(a("utun4", "10.9.0.2"));
    ev_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(1), rx.changed()).await.unwrap().unwrap();
    assert_eq!(*rx.borrow_and_update(), 1);

    // 2. 模拟全局默认路由切到 utun4（网卡地址未变）-> 同样触发变化通知
    *def_v4.lock().unwrap() = Some("utun4".to_owned());
    ev_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(1), rx.changed()).await.unwrap().unwrap();
    assert_eq!(*rx.borrow_and_update(), 2);

    // 3. 模拟 VPN 关闭：utun4 消失、默认路由回 en0
    cur.lock().unwrap().retain(|x| x.ifname != "utun4");
    *def_v4.lock().unwrap() = Some("en0".to_owned());
    ev_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(1), rx.changed()).await.unwrap().unwrap();
    assert_eq!(*rx.borrow_and_update(), 3);
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios"))]
#[test]
fn drain_route_socket_reports_would_block_events_and_eof() {
    use std::io::Write;
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;

    let (mut tx, rx) = UnixStream::pair().unwrap();
    rx.set_nonblocking(true).unwrap();

    // 1. 空缓冲区：读到 WouldBlock，无事件且非 EOF
    let r0 = crate::sys::drain_route_socket(rx.as_fd()).unwrap();
    assert!(r0.would_block && !r0.eof && !r0.ev.any(), "{r0:?}");

    // 2. 写入一条符合当前平台格式的路由事件消息：解析到 route=true 且排空到 WouldBlock
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let msg = {
        let mut b = [0u8; 16];
        b[0..4].copy_from_slice(&16u32.to_ne_bytes());
        b[4..6].copy_from_slice(&24u16.to_ne_bytes()); // RTM_NEWROUTE
        b
    };
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    let msg = {
        let mut b = [0u8; 8];
        b[0..2].copy_from_slice(&8u16.to_ne_bytes());
        b[2] = 5; // RTM_VERSION
        b[3] = 0x1; // RTM_ADD
        b
    };
    tx.write_all(&msg).unwrap();
    let r1 = crate::sys::drain_route_socket(rx.as_fd()).unwrap();
    assert!(r1.ev.route && r1.would_block && !r1.eof, "{r1:?}");

    // 3. 对端关闭（EOF）：必须返回 eof=true（且 would_block=false），调用方据此关闭套接字退回轮询
    drop(tx);
    let r2 = crate::sys::drain_route_socket(rx.as_fd()).unwrap();
    assert!(r2.eof && !r2.would_block, "{r2:?}");
}

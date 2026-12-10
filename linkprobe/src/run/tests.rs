use super::*;

/// 怎么弄坏回显的字节流（模拟丢、重、乱序）。
#[derive(Clone, Copy, Debug, PartialEq)]
enum Mangle {
    None,
    Drop,
    Dup,
    Swap,
}

/// 一个假的回显对端：读到什么写回什么，流里第 100 个字节那儿按 `m` 弄坏一次。
async fn bad_echo(mut s: tokio::io::DuplexStream, m: Mangle) {
    let (mut seen, mut done) = (0usize, false);
    let mut buf = [0u8; 4096];
    loop {
        let n = match s.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        let mut out = buf[..n].to_vec();
        if !done && seen + n > 101 {
            let i = 100usize.saturating_sub(seen);
            match m {
                Mangle::None => {}
                Mangle::Drop => drop(out.remove(i)),
                Mangle::Dup => out.insert(i, out[i]),
                Mangle::Swap => out.swap(i, i + 1),
            }
            done = true;
        }
        seen += n;
        if s.write_all(&out).await.is_err() {
            return;
        }
    }
    let _ = s.shutdown().await;
}

/// 回显的核对：完好的流通过；丢一个字节、多一个字节、两个字节换位都不通过。
#[tokio::test]
async fn echo_check_catches_loss_dup_reorder() {
    for m in [Mangle::None, Mangle::Drop, Mangle::Dup, Mangle::Swap] {
        let (a, b) = tokio::io::duplex(1 << 16);
        tokio::spawn(bad_echo(b, m));
        let st = Arc::new(Mutex::new(Echo::default()));
        let halt = CancellationToken::new();
        let (r, w) = tokio::io::split(a);
        let wt = tokio::spawn(echo_writer(w, st.clone(), Duration::from_millis(2), 32, halt.clone()));
        let rt = tokio::spawn(echo_reader(r, st.clone()));
        sleep(Duration::from_millis(100)).await;
        halt.cancel();
        let (ew, er) = (join(wt).await, join(rt).await);
        let (v, ok) = echo_result(&lock(&st).unwrap(), errs(&[&ew, &er]));
        assert!(v["msgs"].as_u64().unwrap() >= 5, "{m:?}: {v}");
        assert_eq!(ok, m == Mangle::None, "{m:?}: {v}");
        assert_eq!(v["ok"], ok);
    }
}

/// 吞吐的核对：对方回的字节数和 SHA-256 都对才通过；不对、读不懂、出错都不通过。
#[test]
fn thru_check() {
    let mut s = Thru::default();
    s.sha.update(b"hello");
    s.sent = 5;
    let sha = hex::encode(Sha256::digest(b"hello"));
    let reply = |n: u64, h: &str| Ok(json!({ "bytes": n, "sha256": h }).to_string().into_bytes());
    assert!(thru_result(&s, 1, 1.0, &Ok(()), &reply(5, &sha)).1);
    assert!(!thru_result(&s, 1, 1.0, &Ok(()), &reply(4, &sha)).1, "少了字节");
    assert!(!thru_result(&s, 1, 1.0, &Ok(()), &reply(5, &hex::encode(Sha256::digest(b"hellp")))).1, "内容不一样");
    assert!(!thru_result(&s, 1, 1.0, &Ok(()), &Ok(b"{not json".to_vec())).1, "读不懂");
    assert!(!thru_result(&s, 1, 1.0, &Err("x".into()), &reply(5, &sha)).1, "写出过错");
    assert!(!thru_result(&s, 1, 1.0, &Ok(()), &Err("y".into())).1, "读出过错");
}

/// 对方没等到点就把回显的流正常关了（回了 160 字节就关写方向），要判没通过。要防的是：`Guard`
/// 写了一行 `error`、叫停了 probe，返回的却是 `Ok`，回显的核对照样通过（160 / 160 字节、两个 SHA-256 一样）。
#[tokio::test]
async fn early_close_by_peer_not_ok() {
    let (a, mut b) = tokio::io::duplex(1 << 16);
    tokio::spawn(async move {
        let (mut buf, mut echoed) = ([0u8; 4096], 0usize);
        loop {
            let n = match b.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            if echoed < 160 {
                b.write_all(&buf[..n]).await.unwrap();
                echoed += n;
                if echoed >= 160 {
                    b.shutdown().await.unwrap();
                }
            }
        }
    });
    let st = Arc::new(Mutex::new(Echo::default()));
    let (halt, broken) = (CancellationToken::new(), CancellationToken::new());
    let out = Out(Arc::new(Mutex::new(Box::new(std::io::sink()))));
    let g = Guard { halt: halt.clone(), broken: broken.clone(), out, node: "lp-a".into() };
    let (r, w) = tokio::io::split(a);
    let wt = tokio::spawn(g.clone().run("echo_writer", echo_writer(w, st.clone(), Duration::from_millis(50), 32, halt.clone())));
    let rt = tokio::spawn(g.clone().run("echo_reader", echo_reader(r, st.clone())));
    // 照 run_probe 的主循环：broken 一到就收尾
    timeout(Duration::from_secs(5), broken.cancelled()).await.expect("对方关了流，应该提前叫停");
    halt.cancel();
    let (ew, er) = (join(wt).await, join(rt).await);
    let (v, ok) = echo_result(&lock(&st).unwrap(), errs(&[&ew, &er]));
    assert!(!ok, "对方提前关了流，回显的核对却是通过：{v}");
    assert!(v["err"].as_str().is_some_and(|e| e.contains("关了")), "{v}");
}

#[test]
fn poisoned_verifier_lock_fails_closed() {
    let m = Arc::new(Mutex::new(Echo::default()));
    let m2 = m.clone();
    let _ = std::thread::spawn(move || {
        let _g = m2.lock().unwrap();
        panic!("poison");
    })
    .join();
    assert!(lock(&m).is_err(), "中毒的 SHA-256 校验锁必须 fail-closed");
}

/// `nat` 行：判断、端口映射的字段名和取值；一句话版本说得出是哪种。
#[test]
fn nat_line_fields() {
    use pa_link::NetChangeReason;
    use pa_link::direct::natcheck::NatCheck;
    use pa_link::direct::portmap::{PmMapping, PmStatus, PortmapSnapshot, Proto};
    let d = DirectSnapshot::default();
    assert_eq!(
        nat_json(&d),
        json!({
            "v4": {"verdict": "unknown"},
            "v6": {"verdict": "unknown"},
            "srflx": [],
            "portmap": null,
            "route_iface": null,
            "ifclass": null,
            "netchg_reason": null,
        })
    );
    let m = PmMapping {
        proto: Proto::NatPmp,
        gateway: "192.168.1.1".parse().unwrap(),
        internal: "192.168.1.2:5000".parse().unwrap(),
        external: "203.0.113.1:61000".parse().unwrap(),
        lifetime: Duration::from_secs(7200),
    };
    let d = DirectSnapshot {
        nat: NatCheck {
            v4: Verdict::Varies { ip: false, port: true },
            v6: Verdict::Fixed,
            srflx: vec![("198.51.100.1:3478".parse().unwrap(), "203.0.113.1:1000".parse().unwrap())],
        },
        portmap: Some(PortmapSnapshot {
            status: PmStatus::Mapped,
            gateway: Some(m.gateway),
            mapping: Some(m),
            failures: 0,
            renewals: 2,
            dropped: 1,
        }),
        route_iface: Some("utun4".into()),
        netchg_reason: Some(NetChangeReason::TunnelIface),
    };
    let j = nat_json(&d);
    assert_eq!(j["v4"], json!({"verdict": "varies", "ip": false, "port": true}));
    assert_eq!(j["v6"], json!({"verdict": "fixed"}));
    assert_eq!(j["srflx"][0], json!({"server": "198.51.100.1:3478", "addr": "203.0.113.1:1000"}));
    assert_eq!(j["route_iface"], "utun4");
    assert_eq!(j["ifclass"], "tunnel");
    assert_eq!(j["netchg_reason"], "tunnel_iface");
    assert_eq!(
        j["portmap"],
        json!({
            "status": "mapped", "gateway": "192.168.1.1", "failures": 0, "renewals": 2, "dropped": 1,
            "mapping": {"proto": "nat-pmp", "internal": "192.168.1.2:5000", "external": "203.0.113.1:61000", "lifetime_s": 7200, "usable": true},
        })
    );
    let l = nat_line(&d);
    assert!(l.contains("随目的地变（端口）") && l.contains("不随目的地变") && l.contains("nat-pmp"), "{l}");
}

/// 按 `Filter::allows` 完整发送过滤规则去掉发不出去的 STUN 地址（本机网卡地址、网段广播、
/// CGN `100.64/10`、端口 `< 1024`、未开 `allow_loopback` 时的回环），且「保留回环」只看 `allow_loopback` 而不绑死 `host_tweak.is_some()`。
#[tokio::test]
async fn stun_strips_local_interface_addresses() {
    let stun = crate::resolve_stun(
        "162.159.207.0:3478,[2606:4700:49::]:3478,203.0.113.186:3478,203.0.113.255:3478,100.64.0.1:3478,162.159.207.0:443,127.0.0.1:3478",
    )
    .await;
    // 挂了一个不改 allow_loopback 的 host_tweak：127.0.0.1:3478 照样应该被去掉
    let o = NodeOpts::new(
        PathBuf::from("/nonexistent"),
        "lp-vps",
        HubOpts { paths: Vec::new(), token: pa_client::Token::new("0123456789abcdef"), hub_id: None },
        Out::none(),
    )
    .with_host_tweak(Arc::new(|_| {}));
    let mut o = o;
    o.stun = stun;
    let vps_if = pa_link::IfAddr {
        ifname: "eth0".into(),
        index: 2,
        ip: "203.0.113.186".parse().unwrap(),
        prefix_len: 24,
        up: true,
        running: true,
        loopback: false,
        point_to_point: false,
        v6: None,
    };
    let (cfg, used, removed) = host_cfg_for(&o, std::slice::from_ref(&vps_if));
    let want: Vec<SocketAddr> = ["162.159.207.0:3478", "[2606:4700:49::]:3478"].iter().map(|s| s.parse().unwrap()).collect();
    assert_eq!(cfg.direct.stun_servers, want, "本机 IP、广播、CGN、低端口、未放开的回环都应去掉");
    assert_eq!(used, want);
    let want_removed: Vec<SocketAddr> =
        ["203.0.113.186:3478", "203.0.113.255:3478", "100.64.0.1:3478", "162.159.207.0:443", "127.0.0.1:3478"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
    assert_eq!(removed, want_removed);

    // 真正打开 allow_loopback 时，127.0.0.1:3478 保留
    let o_loop = o.with_host_tweak(Arc::new(|c| {
        c.direct.allow_loopback = true;
    }));
    let (_, used_loop, _) = host_cfg_for(&o_loop, std::slice::from_ref(&vps_if));
    assert!(used_loop.contains(&"127.0.0.1:3478".parse().unwrap()));
}

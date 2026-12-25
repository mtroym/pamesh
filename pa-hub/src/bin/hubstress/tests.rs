use std::io;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use tokio::io::AsyncWriteExt;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

use super::{Quit, Spec};
use crate::net::{Env, parse_srcs, read_head};
use crate::sampler::kb_field;
use crate::sock_scenarios::{
    Cycles, OrphanCount, SOCKFULL, SOCKFULL_CYCLE, SOCKFULL_N, cf_ip, class_at, hold, pipeline, send_held, silent_hint, write_saw_rst,
};
use crate::stats::{CONN_LIFE, Tally, tally};
use crate::wire::{OP_BINARY, OP_PING, OP_TEXT, frame, header, put};

#[test]
fn frame_headers() {
    assert_eq!(frame(OP_PING, b"ab"), [0x89, 0x82, 0, 0, 0, 0, b'a', b'b']);
    assert_eq!(header(OP_BINARY, 125)[..2], [0x82, 0x80 | 125]);
    assert_eq!(header(OP_BINARY, 126)[..4], [0x82, 0x80 | 126, 0, 126]);
    assert_eq!(header(OP_BINARY, 65535)[..4], [0x82, 0x80 | 126, 0xff, 0xff]);
    assert_eq!(header(OP_BINARY, 65536)[..10], [0x82, 0x80 | 127, 0, 0, 0, 0, 0, 1, 0, 0]);
    assert_eq!(header(OP_TEXT, 1 << 20).len(), 2 + 8 + 4);
}

#[test]
fn specs_and_srcs() {
    let s = Spec::parse("relaywait,n=3,role=i").unwrap();
    assert_eq!((s.num("n", 1).unwrap(), s.str("role", "r"), s.num("decl", 7).unwrap()), (3, "i", 7));
    assert!(Spec::parse("nope").is_err() && Spec::parse("idle,x").is_err());
    assert!(Spec::parse("idle,n=x").unwrap().num("n", 1).is_err());
    let v = parse_srcs("127.0.0.2-127.0.0.4, ::1").unwrap();
    assert_eq!(v.len(), 4);
    assert_eq!(v[2], "127.0.0.4".parse::<IpAddr>().unwrap());
    assert!(parse_srcs("127.0.0.9-127.0.0.2").is_err() && parse_srcs("127.0.0.1-127.0.1.2").is_err() && parse_srcs("x").is_err());
}

#[test]
fn urls() {
    let e = Env::new("wss://[::1]:8443/x/", "t".into(), true, "", 1, 0).unwrap();
    assert_eq!((e.host.as_str(), e.base.as_str()), ("[::1]:8443", "/x"));
    assert!(e.tls.is_some());
    let e = Env::new("ws://127.0.0.1:18700", "t".into(), false, "", 1, 0).unwrap();
    assert_eq!((e.host.as_str(), e.base.as_str(), e.tls.is_none()), ("127.0.0.1:18700", "", true));
    assert!(Env::new("http://h:1", "t".into(), false, "", 1, 0).is_err() && Env::new("ws://h", "t".into(), false, "", 1, 0).is_err());
}

/// `orphan` 的场景参数；`stats` 怎么记一次请求。
#[test]
fn orphan_spec_and_tally() {
    let s = Spec::parse("orphan,path=relay,n=2,keep=30s").unwrap();
    assert_eq!(
        (s.str("path", "hub"), s.num("n", 64).unwrap(), s.dur("keep", Duration::ZERO).unwrap()),
        ("relay", 2, Duration::from_secs(30))
    );
    let ok: io::Result<Option<(u16, usize, bool)>> = Ok(Some((503, 5, false)));
    let gone: io::Result<Option<(u16, usize, bool)>> = Ok(None);
    let err: io::Result<Option<(u16, usize, bool)>> = Err(io::ErrorKind::UnexpectedEof.into());
    let young = Duration::from_secs(1);
    assert_eq!(tally(&ok, 0, young), Tally::Code(503));
    // 响应行之前断开：新连接上算「没响应行」，成功过的 keep-alive 连接上换一条重发
    assert_eq!(tally(&gone, 0, young), Tally::NoResp);
    assert_eq!(tally(&gone, 3, CONN_LIFE * 2), Tally::Reconnect);
    // 读响应中途断开：连接活过了寿命是到点被关，否则是出错
    assert_eq!(tally(&err, 1, CONN_LIFE + young), Tally::Aged);
    assert_eq!(tally(&err, 1, young), Tally::Err);
    // orphan 的几栏：看到 RST 的不管等没等满都算 RST；没看到的，等满 cycle 是 silent，停的时候没等满是 waiting
    let ct = OrphanCount::default();
    for (reset, waited_out) in [(true, true), (true, false), (false, true), (false, false), (false, false)] {
        ct.conns.fetch_add(1, Ordering::Relaxed);
        ct.bucket(reset, waited_out).fetch_add(1, Ordering::Relaxed);
    }
    ct.held.fetch_add(5, Ordering::Relaxed);
    assert_eq!(ct.line(), "连上 5 条（含重连），Hub 断开时收到 RST 2 条，cycle 到了也没看到 RST 1 条，停的时候还在等 2 条；还留着 5 条");
}

/// `upgrade` 读响应头不多读（后面的帧留在流里）；对方发 RST 的话 `Held::reset` 看得到。
#[tokio::test]
async fn raw_upgrade_sees_rst() {
    let mut rd: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n\x81\x00";
    assert_eq!(read_head(&mut rd).await.unwrap(), 101);
    assert_eq!(rd, b"\x81\x00");
    let mut rd: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\n";
    assert!(read_head(&mut rd).await.is_err(), "响应头没收完");

    let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let env = Env::new(&format!("ws://{}", ln.local_addr().unwrap()), "t".into(), false, "", 1, 0).unwrap();
    let srv = tokio::spawn(async move {
        let (mut c, _) = ln.accept().await.unwrap();
        // 读完请求头（请求行不是状态行，解出来是错误，不管它）
        let _ = read_head(&mut c).await;
        c.write_all(b"HTTP/1.1 101 Switching Protocols\r\n\r\n").await.unwrap();
        c
    });
    let mut h = env.upgrade("/hub", &[], Some(4096), &[]).await.unwrap();
    assert!(!h.reset(&env));
    let c = srv.await.unwrap();
    socket2::SockRef::from(&c).set_linger(Some(Duration::ZERO)).unwrap();
    drop(c);
    let t = Instant::now();
    while !h.reset(&env) {
        assert!(t.elapsed() < Duration::from_secs(2), "收不到 RST");
        sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(env.up.load(Ordering::Relaxed), 1);
    drop(h);
    assert_eq!(env.up.load(Ordering::Relaxed), 0);
}

/// RST 被 trickle 写先看到了（写出 ECONNRESET 时内核顺手清掉 socket 上的错误，`take_error` 再也
/// 看不到；之后再写是 EPIPE），`hold` 也要记成 RST，不能记成「cycle 到了也没 RST」。这里先自己写一次把 RST 吃掉，
/// 再交给 `hold`（cycle 1 秒、每 50 毫秒 trickle）。
#[tokio::test]
async fn trickle_write_sees_rst() {
    let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let env = Env::new(&format!("ws://{}", ln.local_addr().unwrap()), "t".into(), false, "", 1, 0).unwrap();
    let srv = tokio::spawn(async move { ln.accept().await.unwrap().0 });
    let mut h = send_held(&env, b"x", 4096).await.unwrap();
    let c = srv.await.unwrap();
    socket2::SockRef::from(&c).set_linger(Some(Duration::ZERO)).unwrap();
    drop(c);
    sleep(Duration::from_millis(200)).await;
    let first = put(&mut h.s, b"y").await;
    assert!(first.is_err(), "对方 RST 以后第一次写应该出错：{first:?}");
    // macOS 上写只报 EPIPE，不清 socket 上的错误（`Held::reset` 照样看得到 RST）。这里先替它读走，后面 `hold` 才和 Linux 上一样，
    // 只能从 trickle 的写里知道对方 RST 了
    #[cfg(not(target_os = "linux"))]
    {
        let left = h.tcp().take_error().unwrap().map(|e| e.kind());
        assert_eq!(left, Some(io::ErrorKind::ConnectionReset), "写不清 socket 上的错误，RST 应该还在");
    }
    assert!(h.tcp().take_error().unwrap().is_none(), "RST 应该已经被写吃掉了");
    let ct = Cycles::default();
    ct.conns.fetch_add(1, Ordering::Relaxed);
    let stop = CancellationToken::new();
    assert!(hold(&env, std::slice::from_mut(&mut h), Duration::from_secs(1), Duration::from_millis(50), &ct, &stop).await);
    assert!(h.reset, "trickle 写出错没记成 RST");
    assert_eq!(ct.line(), "连上 1 条（含重连）：1 秒内 RST 1，过了一会儿才 RST 0，cycle 到了也没 RST 0，停的时候还在等 0");
}

/// 抓「trickle 只认 EPIPE」的变异：对方 RST 以后最先写的那一次是 ECONNRESET（内核同时把 socket
/// 上的错误清掉），再写才是 EPIPE，`write_saw_rst` 两种都要认。这里不先 `take_error`，直接写，用的是内核真给的两个错。
/// `hold` 里 ECONNRESET 轮到 trickle 那一支，要 RST 正好落在「查 socket 上的错误」和「trickle 写」之间，没法确定性地
/// 造出来，所以单测这个判断本身；`hold` 用没用上它由 `trickle_write_sees_rst`（EPIPE 那一支）管。
#[tokio::test]
async fn trickle_write_errors_after_rst() {
    let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let env = Env::new(&format!("ws://{}", ln.local_addr().unwrap()), "t".into(), false, "", 1, 0).unwrap();
    let srv = tokio::spawn(async move { ln.accept().await.unwrap().0 });
    let mut h = send_held(&env, b"x", 4096).await.unwrap();
    let c = srv.await.unwrap();
    socket2::SockRef::from(&c).set_linger(Some(Duration::ZERO)).unwrap();
    drop(c);
    sleep(Duration::from_millis(200)).await;
    let first = put(&mut h.s, b"y").await.expect_err("对方 RST 以后第一次写应该出错");
    #[cfg(target_os = "linux")]
    assert_eq!(first.kind(), io::ErrorKind::ConnectionReset, "{first}");
    assert!(write_saw_rst(&first), "最先看到 RST 的那次写（{first}）没记成 RST");
    let second = put(&mut h.s, b"y").await.expect_err("再写也应该出错");
    #[cfg(target_os = "linux")]
    assert_eq!(second.kind(), io::ErrorKind::BrokenPipe, "{second}");
    assert!(write_saw_rst(&second), "{second}");
    // 写超时、缓冲满之类不算
    for k in [io::ErrorKind::TimedOut, io::ErrorKind::WouldBlock, io::ErrorKind::UnexpectedEof] {
        assert!(!write_saw_rst(&k.into()), "{k:?}");
    }
}

#[allow(unsafe_code)]
fn kill_sigterm(pid: libc::pid_t) {
    // SAFETY: 仅向当前测试子进程发送 SIGTERM 验证信号处理，不涉及内存访问
    assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);
}

/// `Quit::new` 一返回信号处理即生效，在独立子进程中运行以免污染主进程。
fn check_quit_early_sigterm() {
    if std::env::var_os("HUBSTRESS_QUIT_CHILD").is_some() {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
            let mut q = Quit::new();
            assert!(q.term.is_some(), "SIGTERM 的处理没装上");
            kill_sigterm(std::process::id() as libc::pid_t);
            sleep(Duration::from_millis(200)).await;
            timeout(Duration::from_secs(2), q.recv()).await.expect("装好以后、开始等之前来的 SIGTERM 没收到");
        });
        return;
    }
    let st = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "tests::quit_catches_early_sigterm", "--nocapture"])
        .env("HUBSTRESS_QUIT_CHILD", "1")
        .status()
        .unwrap();
    assert!(st.success(), "子进程跑 quit_catches_early_sigterm 失败：{st:?}");
}

#[test]
fn quit_catches_early_sigterm() {
    check_quit_early_sigterm();
}

/// 跑过 `quit_catches_early_sigterm` 以后，测试主进程不能被永久装上吞掉 SIGTERM 的处理。
#[test]
fn test_runner_still_dies_on_sigterm() {
    use std::io::{BufRead, Write};
    use std::os::unix::process::ExitStatusExt;
    use std::process::{Command, Stdio};
    if std::env::var_os("HUBSTRESS_SIGTERM_PROBE").is_some() {
        check_quit_early_sigterm();
        println!("PROBE_READY");
        let _ = std::io::stdout().flush();
        std::thread::sleep(Duration::from_secs(10));
        return;
    }
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "tests::test_runner_still_dies_on_sigterm", "--nocapture"])
        .env("HUBSTRESS_SIGTERM_PROBE", "1")
        .env_remove("HUBSTRESS_QUIT_CHILD")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    loop {
        line.clear();
        assert!(out.read_line(&mut line).unwrap() > 0, "子进程没打出 PROBE_READY 就退出了");
        if line.trim() == "PROBE_READY" {
            break;
        }
    }
    let pid = child.id() as libc::pid_t;
    let t0 = Instant::now();
    kill_sigterm(pid);
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if t0.elapsed() >= Duration::from_secs(2) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("跑完 quit_catches_early_sigterm 以后测试进程 2 秒内没被 SIGTERM 杀掉（信号被吞了）");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status.signal(), Some(libc::SIGTERM), "子进程不是死于 SIGTERM：{status:?}");
}

/// `plainflood`、`sockfull` 的参数、请求和计数（只测解析和计数，不真的压）。
#[test]
fn flood_specs_and_counts() {
    let s = Spec::parse("plainflood,n=8,cf=4,reqs=3").unwrap();
    assert_eq!((s.num("n", 32).unwrap(), s.num("cf", 0).unwrap(), s.num("reqs", 40).unwrap()), (8, 4, 3));
    assert!(Spec::parse("sockfull,hub=0,unup=48").is_ok());
    // 流水线：reqs 个，只有最后一个带 Connection: close，每个都带 Cf-Connecting-Ip
    let req = String::from_utf8(pipeline("h:1", "/nope", 3, Some("198.18.0.1"), true)).unwrap();
    assert_eq!(req.matches("GET /nope HTTP/1.1\r\nHost: h:1\r\n").count(), 3);
    assert_eq!(req.matches("Cf-Connecting-Ip: 198.18.0.1\r\n").count(), 3);
    assert_eq!(req.matches("Connection: close").count(), 1);
    assert!(req.ends_with("Connection: close\r\n\r\n"), "{req}");
    let open = String::from_utf8(pipeline("h:1", "/nope", 2, None, false)).unwrap();
    assert!(!open.contains("Connection: close") && !open.contains("Cf-Connecting-Ip") && open.ends_with("\r\n\r\n"));
    // 假地址：cf 个里轮流，0 = 不带
    assert_eq!(cf_ip(0, 5), None);
    assert_eq!((cf_ip(2, 0), cf_ip(2, 1), cf_ip(2, 2)), (Some("198.18.0.1".into()), Some("198.18.0.2".into()), Some("198.18.0.1".into())));
    // 计数：1 秒内 RST / 过一会儿 RST / cycle 到了没 RST / 停的时候还在等
    let ct = Cycles::default();
    ct.conns.fetch_add(5, Ordering::Relaxed);
    for (rst, out) in
        [(Some(Duration::from_millis(10)), false), (Some(Duration::from_secs(5)), true), (None, true), (None, false), (None, false)]
    {
        ct.record(rst, out);
    }
    assert_eq!(ct.line(), "连上 5 条（含重连）：1 秒内 RST 1，过了一会儿才 RST 1，cycle 到了也没 RST 1，停的时候还在等 2");
    // 结束时的提示：等完了的里面「cycle 到了也没 RST」超过一半才提示，停的时候还在等的不算
    assert!(!ct.mostly_silent() && !Cycles::default().mostly_silent());
    let quiet = Cycles::default();
    for (rst, out) in [(None, true), (None, true), (Some(Duration::from_secs(5)), true), (None, false), (None, false)] {
        quiet.record(rst, out);
    }
    assert!(quiet.mostly_silent(), "{}", quiet.line());
    let half = Cycles::default();
    for (rst, out) in [(None, true), (Some(Duration::from_secs(5)), true)] {
        half.record(rst, out);
    }
    assert!(!half.mostly_silent(), "{}", half.line());
    // plain 的提示调小 reqs，别的类不把 linger 混进「调小 reps」里误导
    assert!(silent_hint("plain").contains("调小 reqs") && !silent_hint("plain").contains("plain、linger"));
    assert!(silent_hint("linger").contains("cycle 20 秒") && !silent_hint("linger").contains("调小 reqs"));
    // sockfull 按类分段；默认的条数都在 Hub 的名额以内
    let c = [2, 1, 0, 1, 3];
    assert_eq!((0..7).map(|i| class_at(&c, i)).collect::<Vec<_>>(), [0, 0, 1, 3, 4, 4, 4]);
    let [hub, pairs, linger, plain, unup] = SOCKFULL_N;
    assert!(hub <= 64 && pairs <= 64 && linger <= 52 && plain <= 4 && unup <= 64, "{SOCKFULL_N:?}");
    assert_eq!(SOCKFULL.len(), SOCKFULL_CYCLE.len());
}

#[test]
fn proc_status() {
    let s = "Name:\tpa-hub\nVmHWM:\t   10240 kB\nVmRSS:\t    2048 kB\n";
    assert_eq!((kb_field(s, "VmRSS:"), kb_field(s, "VmHWM:"), kb_field(s, "VmX:")), (Some(2 << 20), Some(10 << 20), None));
}

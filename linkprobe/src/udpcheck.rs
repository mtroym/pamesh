//! `udpcheck`：量一条 UDP 路径的丢包、往返时间、抖动和 `srflx`（比如企业网络到自建 Hub 的 UDP 上行丢包，不抓包很难确认）。
//!
//! 不上线、不经 Hub、不要名册：从本机**一个**UDP 套接字（和 Link 一样绑 `[::]:0` 双栈，IPv4 服务器走 IPv4-mapped）按固定
//! 速率向每个 STUN 服务器发 Binding 请求，用 `pa_link::stun` 现成的编码 / 解析（不另写一份）。这些请求和 Link 查 `srflx` 的是
//! 同一种包，服务器照常回应，所以量到的就是 Link 的 STUN 在这条路径上的丢包。
//!
//! - **丢包**：发了几个、收到几个回应。**每个请求用同一个判丢窗口**（`--timeout`，默认 2 秒）：发出以后 `timeout` 之内回来的
//!   算收到（进往返时间），没回、或者回得比这个晚的算丢（晚的另记 `late`，不进往返时间）。早发的和晚发的同一个规矩，所以丢包率
//!   不随「是不是最后几个请求」变。最终汇总在最后一个请求的窗口过完以后才算；每秒的 `tick` 里还在窗口内的请求单列 `in_flight`、
//!   不算丢。发送失败（比如没有路由）也算丢，另记 `send_err` 和最后一次的原因；服务器回了错误响应的也算丢，另记 `err_resp`。
//!   有一个回应都没收到的服务器、或者没跑完就被 Ctrl-C，整次结论是没通过（退出码 1，和 `probe` 同一个规矩）；丢包率高不算没通过，
//!   这个工具只量、不评判。
//! - **IPv6 服务器**：本机没有可用的 IPv6 地址（全局单播、没弃用，绑了网卡的话要在那块网卡上；判法同 `pa-link` 报 host 候选的）
//!   时，IPv6 的服务器标成「跳过：无 IPv6」，不发包、不算丢包、不影响结论；全部服务器都被跳过就报错。
//! - **往返时间**：每个回应从发出（`send_to` 之前）到收到；`min` / `avg` / `p50` / `p90` / `p99` / `max`。
//! - **抖动**：序号相邻、两个都有回应的往返时间差的平均（`stat::jitter`）。
//! - **`srflx`**：每个服务器自己看到的本机地址（`XOR-MAPPED-ADDRESS`）：这一次里出现过哪几个、IP 变没变、端口变没变。
//!   各服务器之间是否「随目的地变」不在这里判（那是 `pa-link` 里 NAT 映射判断的事），只报各自的。
//! - **别打太猛**：pa-hub 的 STUN 按来源限速每秒 20 个、容量 40（`pa-hub/src/stun.rs` 的 `Limits::PROD`），默认每个服务器每秒
//!   10 个；超过 20 会被限速、丢包率不准，启动时和表格里都提示。每个服务器每秒最多 [`MAX_RATE`] 个、一次最长 [`MAX_DURATION`]，
//!   超过的拒绝（要更久分几次跑）。
//! - **请求大小**：默认 20 字节（一个头，和 `pa-link` 发的一模一样）；`--size` 往请求里加一个 `SOFTWARE` 属性补到这个长度
//!   （24 到 548，4 的倍数），看大一点的包是不是丢得更多。

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::io::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use pa_link::IfAddr;
use pa_link::direct::filter::{Class, host_class};
use pa_link::stun::{self, Response, TxId, attr};
use pa_link::transport::udp::{IfBind, bind};
use serde_json::{Value, json};
use tokio::net::UdpSocket;
use tokio::time::{Instant, MissedTickBehavior, interval, interval_at, sleep_until};
use tokio_util::sync::CancellationToken;

use crate::net::classify_if;
use crate::stat::{jitter, rtt_json};
use crate::track::{ms_f, round1};
use crate::{Out, now_ms};

/// pa-hub 的 STUN 按来源限速的速率（每秒；容量 40）。这是 `pa-hub/src/stun.rs` 里 `Limits::PROD`（`rate: 20, burst: 40`）的抄本：
/// 那个常量在 pa-hub 里是 `pub(crate)`，这里引用不到，也没有测试把两边对在一起；pa-hub 改了限速，要手动同步这里。
pub const PA_HUB_STUN_RATE: u32 = 20;
/// 每个服务器每秒最多发几个：别把这个工具变成打别人服务器的东西。
pub const MAX_RATE: u32 = 200;
/// 请求最长多少字节（pa-hub 的 `MAX_REQ`：更长的它直接丢）。
pub const MAX_SIZE: usize = 548;
/// 一次最长发多久。别的上限（速率 [`MAX_RATE`]）都是每秒的，没有这个的话一次手误就能无限长地跑（`--duration 31y`），
/// 按 `rate × duration` 预分配的东西也会撑爆内存；要量更久的稳态，分几次跑。
pub const MAX_DURATION: Duration = Duration::from_secs(3600);
/// 判丢窗口的默认值：一个请求发出以后等这么久，没回的算丢。
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);
/// 判丢窗口最长多久：窗口是发完以后还要多等的时间，也决定账里的请求留多久。
pub const MAX_TIMEOUT: Duration = Duration::from_secs(60);
/// 每个服务器的往返时间表预先分配的上限（个）。不随时长涨：时长最长 [`MAX_DURATION`] 的话本来也不大，这里只是不按
/// `rate × duration` 一次性要好几 MB。
const PREALLOC: u32 = 1 << 16;
/// 过了窗口的请求在账里再留多久（窗口的几倍）：这段时间里回来的回应记成 `late`，再晚的当 `stray`；账不会一直涨。
const KEEP: u32 = 5;

/// `udpcheck` 的参数。
#[derive(Clone)]
pub struct UdpCheckOpts {
    /// STUN 服务器（已经解析好的，`resolve_stun` 的结果）
    pub servers: Vec<SocketAddr>,
    /// 每个服务器每秒发几个（1 到 [`MAX_RATE`]）
    pub rate: u32,
    /// 发多久：一共发 `rate × duration` 轮（最长 [`MAX_DURATION`]）
    pub duration: Duration,
    /// 请求的字节数：20，或者 24 到 [`MAX_SIZE`] 且是 4 的倍数
    pub size: usize,
    /// 判丢窗口：每个请求发出以后这么久之内回来的算收到，没回、回得更晚的算丢（1 毫秒到 [`MAX_TIMEOUT`]）；发完以后也等这么久
    pub timeout: Duration,
    /// 套接字绑到这块网卡（`resolve_bind_if` 的结果）
    pub bind_if: Option<String>,
    /// 企业/隧道接口白名单（用于 `IfBind::with_allowlist` 隧道接口换号重解析）
    pub corp_if_allowlist: Vec<String>,
    /// 本机有没有可用的 IPv6：`None` = 读网卡列表判断（正常用法）；给了就不读，测试用（IPv6 服务器在没有 IPv6 的机器上被跳过）
    pub v6: Option<bool>,
    /// JSONL 写到哪儿（`start`、每秒的 `tick`、`summary`）
    pub out: Out,
}

impl UdpCheckOpts {
    pub fn new(servers: Vec<SocketAddr>, out: Out) -> UdpCheckOpts {
        UdpCheckOpts {
            servers,
            rate: 10,
            duration: Duration::from_secs(20),
            size: stun::HEADER_LEN,
            timeout: DEFAULT_TIMEOUT,
            bind_if: None,
            corp_if_allowlist: Vec::new(),
            v6: None,
            out,
        }
    }
}

/// `udpcheck` 的结果：`ok` = 跑完了（没被中断）、每个没被跳过的服务器都至少回过一个；`summary` 就是写进 JSONL 的那行汇总。
#[derive(Clone, Debug)]
pub struct UdpCheckResult {
    pub ok: bool,
    pub summary: Value,
}

/// `--rate` 的值：每秒几个，可以带 `/s`（`10`、`50/s`），1 到 [`MAX_RATE`]。
pub fn parse_per_sec(s: &str) -> Result<u32, String> {
    let t = s.trim();
    let n = t.strip_suffix("/s").unwrap_or(t).trim();
    n.parse::<u32>()
        .ok()
        .filter(|n| (1..=MAX_RATE).contains(n))
        .ok_or_else(|| format!("速率要写成每秒几个（1 到 {MAX_RATE}），比如 10、50/s：{s:?}"))
}

fn check_size(size: usize) -> Result<(), String> {
    if size == stun::HEADER_LEN || ((stun::HEADER_LEN + 4..=MAX_SIZE).contains(&size) && size.is_multiple_of(4)) {
        Ok(())
    } else {
        Err(format!("--size 要么是 {}（一个头），要么是 {} 到 {MAX_SIZE} 之间 4 的倍数：{size}", stun::HEADER_LEN, stun::HEADER_LEN + 4))
    }
}

/// 时长、判丢窗口的范围。
fn check_times(duration: Duration, timeout: Duration) -> Result<(), String> {
    if duration.is_zero() {
        return Err("--duration 要大于 0".into());
    }
    if duration > MAX_DURATION {
        return Err(format!("--duration 最长 {:?}（一次手误不该无限长地发包），要量更久分几次跑：{duration:?}", MAX_DURATION));
    }
    if timeout < Duration::from_millis(1) || timeout > MAX_TIMEOUT {
        return Err(format!("--timeout 要在 1ms 到 {MAX_TIMEOUT:?} 之间：{timeout:?}"));
    }
    Ok(())
}

/// 本机有没有可用的 IPv6：有一个全局单播地址（稳定的、或者临时的，没弃用、重复地址检测没挂；不算回环、链路本地、ULA），网卡是开着的；绑了网卡
/// （`bound` 是名字）的话要在那块网卡上，套接字绑上以后别的网卡的地址用不了。判法用 `pa-link` 报 host 候选的那套（`host_class`）。
fn has_global_v6(addrs: &[IfAddr], bound: Option<&str>) -> bool {
    addrs.iter().any(|a| {
        a.up && bound.is_none_or(|n| a.ifname == n)
            && a.v6.is_none_or(|f| !f.tentative && !f.duplicated)
            && matches!(host_class(a), Some(Class::StableV6 | Class::TempV6))
    })
}

/// 一个 `size` 字节的 Binding 请求：20 字节就是不带属性的头；更长的加一个 `SOFTWARE`（可选属性，服务器不认识也该忽略）补齐。
fn request(txid: &TxId, size: usize) -> Vec<u8> {
    if size <= stun::HEADER_LEN {
        return stun::binding_request(txid).to_vec();
    }
    let pad = size - stun::HEADER_LEN - 4;
    let v: Vec<u8> = b"linkprobe".iter().copied().chain(std::iter::repeat(b'.')).take(pad).collect();
    stun::encode(stun::BINDING_REQUEST, txid, &[(attr::SOFTWARE, &v)], false)
}

/// IPv4 服务器在双栈套接字上要写成 IPv4-mapped。
fn target(a: SocketAddr) -> SocketAddr {
    match a.ip() {
        IpAddr::V4(v4) => SocketAddr::new(IpAddr::V6(v4.to_ipv6_mapped()), a.port()),
        _ => a,
    }
}

fn canonical(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(a.ip().to_canonical(), a.port())
}

fn round2(x: f64) -> f64 {
    (x * 100.0).round() / 100.0
}

/// 被跳过的服务器在 JSONL 里的原因。
const NO_IPV6: &str = "no_ipv6";

/// 一个服务器的账。
struct Srv {
    addr: SocketAddr,
    target: SocketAddr,
    /// 不发包的原因（`no_ipv6`）；`None` = 正常量
    skipped: Option<&'static str>,
    sent: u32,
    send_err: u32,
    send_err_last: Option<String>,
    /// 判丢窗口之内收到的回应
    recv: u32,
    /// 回得比窗口晚的回应（请求已经算丢）
    late: u32,
    err_resp: u32,
    /// 第 `i` 个请求的往返时间（毫秒），没回应的是 `None`
    rtts: Vec<Option<f64>>,
    /// 这一次里出现过的 `srflx`（按第一次出现的顺序，不重复）
    srflx: Vec<SocketAddr>,
    srflx_last: Option<SocketAddr>,
    /// 相邻两个回应报的 `srflx` 不一样的次数
    srflx_changes: u32,
    tick_sent: u32,
    tick_recv: u32,
    tick_sum: f64,
}

impl Srv {
    fn new(addr: SocketAddr, rounds: u32) -> Srv {
        Srv {
            addr,
            target: target(addr),
            skipped: None,
            sent: 0,
            send_err: 0,
            send_err_last: None,
            recv: 0,
            late: 0,
            err_resp: 0,
            rtts: Vec::with_capacity(rounds.min(PREALLOC) as usize),
            srflx: Vec::new(),
            srflx_last: None,
            srflx_changes: 0,
            tick_sent: 0,
            tick_recv: 0,
            tick_sum: 0.0,
        }
    }

    /// 最终的丢包率：窗口都过完以后调（`sent` 里没有还在路上的）。
    fn loss_pct(&self) -> Option<f64> {
        (self.sent > 0).then(|| round1((self.sent - self.recv) as f64 * 100.0 / self.sent as f64))
    }

    fn json(&self) -> Value {
        let answered: Vec<f64> = self.rtts.iter().flatten().copied().collect();
        let ips: HashSet<IpAddr> = self.srflx.iter().map(SocketAddr::ip).collect();
        let ports: HashSet<u16> = self.srflx.iter().map(SocketAddr::port).collect();
        json!({
            "server": self.addr.to_string(), "skipped": self.skipped,
            "sent": self.sent, "recv": self.recv, "lost": self.sent - self.recv, "late": self.late,
            "loss_pct": self.loss_pct(), "send_err": self.send_err, "send_err_last": self.send_err_last, "err_resp": self.err_resp,
            "rtt_ms": rtt_json(&answered), "jitter_ms": jitter(&self.rtts).map(round2),
            "srflx": self.srflx.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "srflx_ip_changed": ips.len() > 1, "srflx_port_changed": ports.len() > 1,
            "srflx_changes": self.srflx_changes,
        })
    }
}

/// 整次的账：每个服务器、还在等回应的请求（按事务 ID）、不是回应的包。
struct Book {
    srv: Vec<Srv>,
    /// 事务 ID → （第几个服务器，第几个请求，发出的时刻）。回了的拿掉；没回的留到 [`KEEP`] 个窗口以后（`gc`）
    pending: HashMap<TxId, (usize, usize, Instant)>,
    /// 判丢窗口：发出以后这么久之内回来的才算收到
    timeout: Duration,
    /// 收到的不是我们在等的回应：不是 STUN、事务 ID 不认识（含重复的、晚得连账都没了的）、来源不是我们发往的那个服务器
    stray: u32,
}

impl Book {
    /// 向每个没被跳过的服务器发一个请求。
    async fn send_round(&mut self, sock: &UdpSocket, size: usize) {
        for si in 0..self.srv.len() {
            if self.srv[si].skipped.is_some() {
                continue;
            }
            let txid: TxId = rand::random();
            let pkt = request(&txid, size);
            let s = &mut self.srv[si];
            let seq = s.rtts.len();
            s.rtts.push(None);
            s.sent += 1;
            s.tick_sent += 1;
            let at = Instant::now();
            match sock.send_to(&pkt, s.target).await {
                Ok(_) => {
                    self.pending.insert(txid, (si, seq, at));
                }
                Err(e) => {
                    s.send_err += 1;
                    s.send_err_last = Some(e.to_string());
                }
            }
        }
    }

    fn on_packet(&mut self, from: SocketAddr, data: &[u8], now: Instant) {
        let from = canonical(from);
        let Ok((txid, resp)) = stun::parse_response(data) else {
            self.stray += 1;
            return;
        };
        let Some(&(si, seq, at)) = self.pending.get(&txid) else {
            self.stray += 1;
            return;
        };
        if self.srv[si].addr != from {
            self.stray += 1;
            return;
        }
        self.pending.remove(&txid);
        let s = &mut self.srv[si];
        // 回得比判丢窗口晚：这个请求已经（或者马上）算丢，回应不进往返时间、不进 srflx
        if now.saturating_duration_since(at) > self.timeout {
            s.late += 1;
            return;
        }
        match resp {
            Response::Success(a) => {
                let (rtt, a) = (ms_f(now.saturating_duration_since(at)), canonical(a));
                s.rtts[seq] = Some(rtt);
                s.recv += 1;
                s.tick_recv += 1;
                s.tick_sum += rtt;
                if s.srflx_last.is_some_and(|l| l != a) {
                    s.srflx_changes += 1;
                }
                s.srflx_last = Some(a);
                if !s.srflx.contains(&a) {
                    s.srflx.push(a);
                }
            }
            Response::Error { .. } => s.err_resp += 1,
        }
    }

    /// 每个服务器还在窗口内、没回的请求有几个。
    fn in_flight(&self, now: Instant) -> Vec<u32> {
        let mut n = vec![0u32; self.srv.len()];
        for &(si, _, at) in self.pending.values() {
            if now.saturating_duration_since(at) <= self.timeout {
                n[si] += 1;
            }
        }
        n
    }

    /// 还有请求在窗口内等着回应吗（发完以后用它判断可以不可以提前收尾）。
    fn any_in_window(&self, now: Instant) -> bool {
        self.pending.values().any(|&(_, _, at)| now.saturating_duration_since(at) <= self.timeout)
    }

    /// 窗口过了很久的请求从账里拿掉（再回来的回应当 `stray`）：长时间跑时账不会跟着丢包数一直涨。
    fn gc(&mut self, now: Instant) {
        let keep = self.timeout * KEEP;
        self.pending.retain(|_, &mut (_, _, at)| now.saturating_duration_since(at) <= keep);
    }

    /// 每秒一行：每个服务器累计的发、收、还在窗口内的请求数（`in_flight`）、丢包率，和这一秒的平均往返时间。丢包率只算窗口已经
    /// 过完（或者已经回了）的请求：还在窗口内的不算丢，不然往返时间越长、前几行的丢包率越吓人。
    fn tick(&mut self, now: Instant, up_s: f64) -> Value {
        let fl = self.in_flight(now);
        let v: Vec<Value> = self
            .srv
            .iter_mut()
            .zip(fl)
            .filter(|(s, _)| s.skipped.is_none())
            .map(|(s, in_flight)| {
                let avg = (s.tick_recv > 0).then(|| round1(s.tick_sum / f64::from(s.tick_recv)));
                let resolved = s.sent.saturating_sub(in_flight);
                let loss = (resolved > 0).then(|| round1(resolved.saturating_sub(s.recv) as f64 * 100.0 / f64::from(resolved)));
                let j = json!({
                    "server": s.addr.to_string(), "sent": s.sent, "recv": s.recv, "in_flight": in_flight, "loss_pct": loss,
                    "tick_sent": s.tick_sent, "tick_recv": s.tick_recv, "rtt_ms_avg": avg,
                });
                (s.tick_sent, s.tick_recv, s.tick_sum) = (0, 0, 0.0);
                j
            })
            .collect();
        self.gc(now);
        json!({ "ev": "tick", "t_ms": now_ms(), "up_s": round1(up_s), "servers": v })
    }
}

/// 从本机一个 UDP 套接字向每个 STUN 服务器按固定速率发 Binding 请求，量丢包、往返时间、抖动和 `srflx`；发完（或者 `stop`）
/// 再等一个判丢窗口收最后几个的回应，写汇总、在 stdout 上打表格。
pub async fn udpcheck(o: UdpCheckOpts, stop: CancellationToken) -> Result<UdpCheckResult, String> {
    let mut servers: Vec<SocketAddr> = Vec::new();
    for a in o.servers.iter().copied().map(canonical) {
        if !servers.contains(&a) {
            servers.push(a);
        }
    }
    if servers.is_empty() {
        return Err("没有 STUN 服务器可查：--stun 给至少一个（none 或者全都解析不了就没有）".into());
    }
    if !(1..=MAX_RATE).contains(&o.rate) {
        return Err(format!("速率要在 1 到 {MAX_RATE} 之间（每个服务器每秒几个）：{}", o.rate));
    }
    check_times(o.duration, o.timeout)?;
    check_size(o.size)?;
    crate::net::validate_corp_if_allowlist(&o.corp_if_allowlist)?;
    let rate_over = o.rate > PA_HUB_STUN_RATE;
    if rate_over {
        eprintln!(
            "linkprobe: 每个服务器每秒 {} 个，超过 pa-hub 的 STUN 按来源的限速（每秒 {PA_HUB_STUN_RATE} 个、容量 40）：\
             对 pa-hub 自带的 STUN 会被限速，丢包率不准",
            o.rate
        );
    }

    let std_sock = bind(SocketAddr::from(([0u16; 8], 0))).map_err(|e| format!("UDP 套接字绑不上：{e}"))?;
    std_sock.set_nonblocking(true).map_err(|e| format!("UDP 套接字设不成非阻塞：{e}"))?;
    // 绑网卡：和 Link 同一个实现（`pa_link::transport::udp::IfBind`），尽力而为，没绑上照常跑
    let ifs = pa_link::sys::interfaces();
    let mut bound_if: Option<(String, u32)> = None;
    if let Some(n) = o.bind_if.as_deref() {
        let why = match (IfBind::with_allowlist(n, &std_sock, &o.corp_if_allowlist), &ifs) {
            (Some(ifb), Ok(ifs)) => {
                let outcome = ifb.refresh(ifs);
                bound_if = ifb.index().map(|i| (ifb.active_name().unwrap_or_else(|| n.to_owned()), i));
                format!("{outcome:?}")
            }
            (None, _) => "套接字复制不了".to_owned(),
            (_, Err(e)) => format!("读不了网卡列表：{e}"),
        };
        match &bound_if {
            Some((n, i)) => eprintln!("linkprobe: 绑在网卡 {n}（{i}）上"),
            None => eprintln!("linkprobe: 网卡 {n} 没绑上（{why}），照常跑"),
        }
    }
    // 本机没有可用的 IPv6：IPv6 的服务器不发包、不算丢包。网卡列表读不出来时当有（照常发，发不出去算 send_err）
    let have_v6 = o.v6.unwrap_or_else(|| ifs.as_ref().map_or(true, |a| has_global_v6(a, bound_if.as_ref().map(|(n, _)| n.as_str()))));
    let skipped: Vec<SocketAddr> = servers.iter().copied().filter(|a| a.is_ipv6() && !have_v6).collect();
    if skipped.len() == servers.len() {
        return Err("每个 STUN 服务器都是 IPv6、本机又没有可用的 IPv6 地址：没有可量的".into());
    }
    if !skipped.is_empty() {
        eprintln!(
            "linkprobe: 本机没有可用的 IPv6 地址，跳过 IPv6 的服务器（不算丢包）：{}",
            skipped.iter().map(ToString::to_string).collect::<Vec<_>>().join("、")
        );
    }
    let sock = UdpSocket::from_std(std_sock).map_err(|e| format!("UDP 套接字交给 tokio 失败：{e}"))?;
    let local = sock.local_addr().map_err(|e| e.to_string())?;

    let route_iface = bound_if.as_ref().map(|(n, _)| n.clone()).or_else(|| pa_link::sys::default_iface(false));
    let ifclass = route_iface.as_deref().map(|n| {
        let a = ifs.as_ref().ok().and_then(|list| list.iter().find(|x| x.ifname == n));
        classify_if(n, a).as_str()
    });
    let rounds = ((f64::from(o.rate) * o.duration.as_secs_f64()).round() as u32).max(1);
    o.out.line(&json!({
        "ev": "start", "t_ms": now_ms(), "mode": "udpcheck", "version": crate::VERSION,
        "udp": local.to_string(), "stun": servers.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "skipped": skipped.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "rate": o.rate, "rate_over_pa_hub_limit": rate_over, "rounds": rounds, "duration_s": o.duration.as_secs_f64(),
        "timeout_s": o.timeout.as_secs_f64(), "size": o.size,
        "bind_if": o.bind_if, "bound_if": bound_if.as_ref().map(|(n, i)| json!({ "name": n, "index": i })),
        "corp_if_allowlist": o.corp_if_allowlist, "route_iface": route_iface, "ifclass": ifclass,
    }));
    eprintln!(
        "linkprobe: udpcheck：本地 {local}，向 {} 个服务器各每秒发 {} 个（共 {rounds} 轮，请求 {} 字节），每个请求等 {:?} 判丢，发完再等这么久",
        servers.len() - skipped.len(),
        o.rate,
        o.size,
        o.timeout
    );

    let mut book = Book {
        srv: servers
            .iter()
            .map(|a| {
                let mut s = Srv::new(*a, rounds);
                s.skipped = skipped.contains(a).then_some(NO_IPV6);
                s
            })
            .collect(),
        pending: HashMap::new(),
        timeout: o.timeout,
        stray: 0,
    };
    let t0 = Instant::now();
    let mut send_iv = interval(Duration::from_secs_f64(1.0 / f64::from(o.rate)));
    send_iv.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut tick_iv = interval_at(t0 + Duration::from_secs(1), Duration::from_secs(1));
    tick_iv.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let far = || Instant::now() + Duration::from_secs(86_400 * 365);
    let (mut round, mut sending, mut interrupted) = (0u32, true, false);
    // 最后一个请求的窗口到头的时刻（停发的那一刻起算，比最后一个请求的发出时刻晚，所以每个请求的窗口都过完了）
    let mut end_at: Option<Instant> = None;
    let (mut buf, mut recv_errs) = (vec![0u8; 2048], 0u32);
    loop {
        tokio::select! {
            _ = send_iv.tick(), if sending => {
                book.send_round(&sock, o.size).await;
                round += 1;
                if round >= rounds {
                    sending = false;
                    end_at = Some(Instant::now() + o.timeout);
                }
            }
            r = sock.recv_from(&mut buf) => handle_recv(r, &buf, Instant::now(), &mut book, &mut recv_errs)?,
            _ = tick_iv.tick() => {
                let now = Instant::now();
                let line = book.tick(now, (now - t0).as_secs_f64());
                o.out.line(&line);
            }
            _ = stop.cancelled(), if sending => {
                sending = false;
                interrupted = true;
                end_at = Some(Instant::now() + o.timeout);
            }
            _ = sleep_until(end_at.unwrap_or_else(far)), if end_at.is_some() => break,
        }
        // 发完了、每个请求都有了结果（回了、发送就失败了、窗口过完了），不用再等
        if !sending && !book.any_in_window(Instant::now()) {
            break;
        }
    }
    let run_s = t0.elapsed().as_secs_f64();

    let ok = !interrupted && book.srv.iter().filter(|s| s.skipped.is_none()).all(|s| s.recv > 0);
    let end = if interrupted { "interrupted" } else { "duration" };
    let summary = json!({
        "ev": "summary", "t_ms": now_ms(), "mode": "udpcheck", "end": end,
        "run_s": round1(run_s), "udp": local.to_string(), "rate": o.rate, "rate_over_pa_hub_limit": rate_over,
        "timeout_s": o.timeout.as_secs_f64(), "rounds": rounds, "rounds_done": round, "size": o.size,
        "servers": book.srv.iter().map(Srv::json).collect::<Vec<_>>(), "stray": book.stray, "ok": ok,
    });
    o.out.line(&summary);
    let _ = std::io::stdout().write_all(render(&summary).as_bytes());
    Ok(UdpCheckResult { ok, summary })
}

fn num(v: &Value, prec: usize) -> String {
    v.as_f64().map_or_else(|| "-".to_owned(), |x| format!("{x:.prec$}"))
}

fn handle_recv(
    r: std::io::Result<(usize, SocketAddr)>,
    buf: &[u8],
    now: Instant,
    book: &mut Book,
    recv_errs: &mut u32,
) -> Result<(), String> {
    match r {
        Ok((n, from)) => {
            *recv_errs = 0;
            book.on_packet(from, &buf[..n], now);
            Ok(())
        }
        Err(e) => {
            // 对端回 ICMP 不可达在 Windows 上会让未连接 UDP 套接字报 ConnectionReset；这是按包的远端不可达，不是本地套接字坏了
            if matches!(e.kind(), std::io::ErrorKind::Interrupted | std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::WouldBlock) {
                return Ok(());
            }
            *recv_errs += 1;
            if *recv_errs > 100 {
                return Err(format!("UDP 套接字一直读出错：{e}"));
            }
            Ok(())
        }
    }
}

/// 人看的表格（stdout）：每个服务器一行，下面是要留意的几条。
fn render(s: &Value) -> String {
    let mut o = String::new();
    let _ = writeln!(
        o,
        "udpcheck：本地 {}，每个服务器每秒 {} 个，{} 轮（做了 {}），请求 {} 字节，每个请求等 {} 秒判丢，用时 {} 秒",
        s["udp"].as_str().unwrap_or("?"),
        s["rate"],
        s["rounds"],
        s["rounds_done"],
        s["size"],
        s["timeout_s"],
        s["run_s"]
    );
    let _ = writeln!(
        o,
        "{:<28} {:>5} {:>5} {:>6} {:>7} {:>7} {:>7} {:>7} {:>7}  srflx",
        "server", "sent", "recv", "loss%", "p50", "p90", "p99", "max", "jitter"
    );
    let mut notes: Vec<String> = Vec::new();
    let mut wire_loss = false;
    for x in s["servers"].as_array().into_iter().flatten() {
        let name = x["server"].as_str().unwrap_or("?");
        if x["skipped"] == NO_IPV6 {
            let _ = writeln!(o, "{name:<28} 跳过：无 IPv6");
            notes.push(format!("{name}：本机没有可用的 IPv6 地址，跳过（不算丢包，不影响结论）"));
            continue;
        }
        let sent = x["sent"].as_u64().unwrap_or(0);
        let recv = x["recv"].as_u64().unwrap_or(0);
        let send_err = x["send_err"].as_u64().unwrap_or(0);
        if sent > recv.saturating_add(send_err) {
            wire_loss = true;
        }
        let r = &x["rtt_ms"];
        let srflx: Vec<&str> = x["srflx"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        let _ = writeln!(
            o,
            "{name:<28} {:>5} {:>5} {:>6} {:>7} {:>7} {:>7} {:>7} {:>7}  {}",
            x["sent"],
            x["recv"],
            num(&x["loss_pct"], 1),
            num(&r["p50"], 1),
            num(&r["p90"], 1),
            num(&r["p99"], 1),
            num(&r["max"], 1),
            num(&x["jitter_ms"], 2),
            if srflx.is_empty() { "-".to_owned() } else { srflx.join(", ") },
        );
        if x["recv"] == 0 {
            notes.push(format!("{name}：一个回应都没收到（不通、被挡，或者不是 STUN 服务器）"));
        }
        if x["send_err"].as_u64().unwrap_or(0) > 0 {
            notes.push(format!(
                "{name}：发送失败 {} 次（最后一次：{}）；算丢包",
                x["send_err"],
                x["send_err_last"].as_str().unwrap_or("?")
            ));
        }
        if x["err_resp"].as_u64().unwrap_or(0) > 0 {
            notes.push(format!("{name}：回了 {} 个错误响应（算丢包）", x["err_resp"]));
        }
        if x["late"].as_u64().unwrap_or(0) > 0 {
            notes.push(format!(
                "{name}：{} 个回应比 {} 秒的判丢窗口（--timeout）晚到，算丢（往返本来就比这长的路径把 --timeout 调大）",
                x["late"], s["timeout_s"]
            ));
        }
        let (ip, port) = (x["srflx_ip_changed"] == true, x["srflx_port_changed"] == true);
        if ip || port {
            let what = match (ip, port) {
                (true, true) => "IP 和端口都",
                (true, false) => "IP",
                _ => "端口",
            };
            notes.push(format!("{name}：srflx 这一次里{what}变了（出现过 {}，相邻回应变了 {} 次）", srflx.join("、"), x["srflx_changes"]));
        }
    }
    if s["stray"].as_u64().unwrap_or(0) > 0 {
        notes.push(format!("收到 {} 个不是我们在等的包（重复的、别的来源的、晚得连账都没了的），没算进去", s["stray"]));
    }
    if s["rate_over_pa_hub_limit"] == true {
        notes.push(format!(
            "每秒 {} 个超过 pa-hub 的 STUN 按来源的限速（整个 IPv4 地址或 IPv6 /64 共用每秒 {PA_HUB_STUN_RATE} 个、容量 40）：\
             pa-hub 上的服务器会被限速，丢包率不准；公共 STUN 也有各自的限速",
            s["rate"]
        ));
    } else if wire_loss {
        notes.push(format!(
            "STUN 限速也会算进丢包：pa-hub 按整个 IPv4 地址或 IPv6 /64 限每秒 {PA_HUB_STUN_RATE} 个、容量 40\
             （企业 NAT 共享出口，或同机同时跑别的 udpcheck / serve / probe 查 srflx 会共用配额）；公共 STUN 的限速未知"
        ));
    }
    if s["end"] == "interrupted" {
        notes.push("被中断了，只统计到中断那一刻之前发的".to_owned());
    }
    for n in notes {
        let _ = writeln!(o, "注意：{n}");
    }
    o
}

#[cfg(test)]
mod tests;

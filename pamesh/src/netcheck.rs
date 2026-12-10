//! `pamesh netcheck`：独立的 UDP/STUN 网络可达性与丢包、延迟、抖动和 `srflx` 探测。
//!
//! 仅依赖 `pa-proto::stun`、`pa-netenv` 与 `pa-gate::resolve_stun_servers`，不依赖 `pa-link`。

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pa_gate::resolve_stun_servers;
use pa_netenv::{
    Class, IfAddr, allowlisted, classify_if, default_iface, host_class, interfaces, resolve_bind_if_with_allowlist,
    validate_corp_if_allowlist,
};
use pa_proto::stun::{
    AttrIter, BINDING_ERROR, BINDING_REQUEST, BINDING_SUCCESS, HEADER_LEN, MAGIC_COOKIE, TxId, attr, decode_xor_addr_raw,
    encode_binding_request,
};
use serde_json::{Value, json};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::time::{Instant, MissedTickBehavior, interval, interval_at, sleep_until};
use tokio_util::sync::CancellationToken;

use crate::error::PameshError;

/// `pa-hub` STUN 单来源默认限速提示阈值（每秒 20 个）。
pub const HUB_STUN_RATE_LIMIT: u32 = 20;
/// 每个服务器每秒最大探测速率。
pub const MAX_RATE: u32 = 200;
/// STUN 请求最大字节数。
pub const MAX_SIZE: usize = 548;
/// 单次探测最长持续时间。
pub const MAX_DURATION: Duration = Duration::from_secs(3600);
/// 判丢超时默认窗口。
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);
/// 判丢超时上限。
pub const MAX_TIMEOUT: Duration = Duration::from_secs(60);
const PREALLOC: u32 = 1 << 16;
const KEEP_WINDOWS: u32 = 5;
const NO_IPV6: &str = "no_ipv6";

/// JSONL 行输出目标（支持标准输出、文件追加或静音）。
#[derive(Clone)]
pub struct ProbeOut(Arc<Mutex<Box<dyn Write + Send>>>);

impl ProbeOut {
    pub fn none() -> Self {
        Self(Arc::new(Mutex::new(Box::new(std::io::sink()))))
    }

    pub fn append(path: &std::path::Path) -> Result<Self, PameshError> {
        let f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| PameshError::io(format!("打开 JSONL 输出 {}", path.display()), e))?;
        Ok(Self(Arc::new(Mutex::new(Box::new(f)))))
    }

    pub fn line(&self, v: &Value) {
        let mut s = v.to_string();
        s.push('\n');
        let Ok(mut g) = self.0.lock() else {
            eprintln!("pamesh: netcheck JSONL 输出锁中毒");
            return;
        };
        if let Err(e) = g.write_all(s.as_bytes()).and_then(|_| g.flush()) {
            eprintln!("pamesh: netcheck JSONL 写入失败：{e}");
        }
    }
}

/// `netcheck` 运行参数。
#[derive(Clone)]
pub struct NetcheckOpts {
    pub servers: Vec<SocketAddr>,
    pub rate: u32,
    pub duration: Duration,
    pub size: usize,
    pub timeout: Duration,
    pub bind_if: Option<String>,
    pub corp_if_allowlist: Vec<String>,
    pub v6: Option<bool>,
    pub json_output: bool,
    pub out: ProbeOut,
}

impl NetcheckOpts {
    pub fn new(servers: Vec<SocketAddr>, out: ProbeOut) -> Self {
        Self {
            servers,
            rate: 10,
            duration: Duration::from_secs(10),
            size: HEADER_LEN,
            timeout: DEFAULT_TIMEOUT,
            bind_if: None,
            corp_if_allowlist: Vec::new(),
            v6: None,
            json_output: false,
            out,
        }
    }
}

/// `netcheck` 运行结果。
#[derive(Clone, Debug)]
pub struct NetcheckResult {
    pub ok: bool,
    pub summary: Value,
}

/// 解析每秒速率参数（例如 `"10"` 或 `"50/s"`）。
pub fn parse_per_sec(s: &str) -> Result<u32, String> {
    let t = s.trim();
    let n = t.strip_suffix("/s").unwrap_or(t).trim();
    n.parse::<u32>()
        .ok()
        .filter(|n| (1..=MAX_RATE).contains(n))
        .ok_or_else(|| format!("速率须为每秒 1..={MAX_RATE} 个，例如 10 或 50/s：{s:?}"))
}

/// 解析逗号分隔的 STUN 服务器地址列表。
pub async fn resolve_stun_list(spec: &str) -> Result<Vec<SocketAddr>, PameshError> {
    let items: Vec<String> = spec.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned).collect();
    if items.is_empty() || (items.len() == 1 && items[0].eq_ignore_ascii_case("none")) {
        return Err(PameshError::Usage("请至少提供一个有效的 STUN 服务器（不可为 none）".into()));
    }
    let resolved = resolve_stun_servers(&items).await;
    if resolved.is_empty() {
        return Err(PameshError::Netcheck("没有可用的 STUN 服务器".into()));
    }
    Ok(resolved)
}

/// 验证并执行 `--bind-if` 与白名单参数。
pub fn resolve_bind_if_arg(bind_if: Option<&str>, allowlist: &[String]) -> Result<Option<String>, PameshError> {
    resolve_bind_if_with_allowlist(bind_if, allowlist, None).map_err(PameshError::Usage)
}

/// 构造（可选带 `SOFTWARE` 填充的）STUN Binding 请求报文。
pub fn encode_padded_binding_request(txid: &TxId, size: usize) -> Result<Vec<u8>, PameshError> {
    validate_size(size)?;
    if size == HEADER_LEN {
        return Ok(encode_binding_request(txid).to_vec());
    }
    let pad = size - HEADER_LEN - 4;
    let body_len = size - HEADER_LEN;
    let mut pkt = Vec::with_capacity(size);
    pkt.extend_from_slice(&BINDING_REQUEST.to_be_bytes());
    pkt.extend_from_slice(&(body_len as u16).to_be_bytes());
    pkt.extend_from_slice(&MAGIC_COOKIE);
    pkt.extend_from_slice(txid);
    pkt.extend_from_slice(&attr::SOFTWARE.to_be_bytes());
    pkt.extend_from_slice(&(pad as u16).to_be_bytes());
    for i in 0..pad {
        pkt.push(b"pamesh".get(i).copied().unwrap_or(b'.'));
    }
    Ok(pkt)
}

/// 解析 STUN Binding 回应。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StunResp {
    Success(SocketAddr),
    Error { code: u16 },
}

/// 解析来自 UDP 套接字的 STUN 响应（校验魔数、长度、可选 `FINGERPRINT` 并提取 `XOR-MAPPED-ADDRESS`）。
pub fn parse_binding_response(pkt: &[u8]) -> Option<(TxId, StunResp)> {
    let (hdr, iter) = AttrIter::new(pkt, 2048, 32).ok()?;
    if hdr.typ != BINDING_SUCCESS && hdr.typ != BINDING_ERROR {
        return None;
    }
    let mut mapped: Option<SocketAddr> = None;
    let mut err_code: Option<u16> = None;
    for item in iter {
        let a = item.ok()?;
        match a.typ {
            attr::XOR_MAPPED_ADDRESS if mapped.is_none() => {
                mapped = decode_xor_addr_raw(a.value, &hdr.txid);
            }
            attr::ERROR_CODE if a.value.len() >= 4 => {
                let class = u16::from(a.value[2] & 0x07);
                let num = u16::from(a.value[3]);
                err_code = Some(class * 100 + num);
            }
            _ => {}
        }
    }
    match hdr.typ {
        BINDING_SUCCESS => mapped.map(|addr| (hdr.txid, StunResp::Success(addr))),
        BINDING_ERROR => Some((hdr.txid, StunResp::Error { code: err_code.unwrap_or(500) })),
        _ => None,
    }
}

fn validate_size(size: usize) -> Result<(), PameshError> {
    if size == HEADER_LEN || ((HEADER_LEN + 4..=MAX_SIZE).contains(&size) && size.is_multiple_of(4)) {
        Ok(())
    } else {
        Err(PameshError::Usage(format!("--size 须为 {HEADER_LEN} 或 {}..={MAX_SIZE} 之间 4 的倍数（当前 {size}）", HEADER_LEN + 4)))
    }
}

fn validate_times(duration: Duration, timeout: Duration) -> Result<(), PameshError> {
    if duration.is_zero() || duration > MAX_DURATION {
        return Err(PameshError::Usage(format!("--duration 须在 1ms..={MAX_DURATION:?} 之间")));
    }
    if timeout < Duration::from_millis(1) || timeout > MAX_TIMEOUT {
        return Err(PameshError::Usage(format!("--timeout 须在 1ms..={MAX_TIMEOUT:?} 之间")));
    }
    Ok(())
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

fn ms_f(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

fn round2(x: f64) -> f64 {
    (x * 100.0).round() / 100.0
}

fn canonical(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(a.ip().to_canonical(), a.port())
}

fn target_addr(a: SocketAddr) -> SocketAddr {
    match a.ip() {
        IpAddr::V4(v4) => SocketAddr::new(IpAddr::V6(v4.to_ipv6_mapped()), a.port()),
        IpAddr::V6(_) => a,
    }
}

fn has_global_v6(addrs: &[IfAddr], bound: Option<&str>) -> bool {
    addrs.iter().any(|a| {
        a.up && bound.is_none_or(|n| a.ifname == n)
            && a.v6.is_none_or(|f| !f.tentative && !f.duplicated)
            && matches!(host_class(a), Some(Class::StableV6 | Class::TempV6))
    })
}

fn quantile(sorted: &[f64], q: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let idx = ((sorted.len() - 1) as f64 * q).round() as usize;
    Some(sorted[idx.min(sorted.len() - 1)])
}

fn jitter(rtts: &[Option<f64>]) -> Option<f64> {
    let (mut sum, mut n) = (0.0, 0u32);
    for w in rtts.windows(2) {
        if let [Some(a), Some(b)] = w {
            sum += (b - a).abs();
            n += 1;
        }
    }
    (n > 0).then(|| sum / f64::from(n))
}

fn rtt_json(samples: &[f64]) -> Value {
    if samples.is_empty() {
        return Value::Null;
    }
    let mut s = samples.to_vec();
    s.sort_by(f64::total_cmp);
    let avg = s.iter().sum::<f64>() / s.len() as f64;
    json!({
        "min": round1(s[0]),
        "avg": round1(avg),
        "p50": quantile(&s, 0.5).map(round1),
        "p90": quantile(&s, 0.9).map(round1),
        "p99": quantile(&s, 0.99).map(round1),
        "max": round1(s[s.len() - 1]),
    })
}

/// 建立双栈 UDP 套接字并按需绑定到指定网卡（零 `unsafe`）。
fn bind_udp_socket(
    bind_if: Option<&str>,
    allowlist: &[String],
    ifs: &Result<Vec<IfAddr>, std::io::Error>,
) -> Result<(UdpSocket, Option<(String, u32)>), PameshError> {
    let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| PameshError::Netcheck(format!("创建 UDP 套接字失败：{e}")))?;
    sock.set_only_v6(false).map_err(|e| PameshError::Netcheck(format!("开启双栈失败：{e}")))?;

    let mut bound_if: Option<(String, u32)> = None;
    if let Some(want_name) = bind_if
        && let Ok(list) = ifs
    {
        let matched = list.iter().find(|a| a.ifname == want_name && a.index != 0).or_else(|| {
            if allowlist.is_empty() || !allowlisted(want_name, allowlist) {
                return None;
            }
            list.iter()
                .filter(|a| a.up && a.index != 0 && allowlisted(&a.ifname, allowlist))
                .max_by_key(|a| (a.running, !a.ip.is_unspecified(), a.index))
        });
        if let Some(a) = matched
            && let Some(nz) = NonZeroU32::new(a.index)
        {
            if let Err(e) = bind_socket_to_if_v6(&sock, nz) {
                eprintln!("pamesh: netcheck 绑定网卡 {}({}) 失败（{e}），继续使用默认路由", a.ifname, a.index);
            } else {
                bound_if = Some((a.ifname.clone(), a.index));
            }
        }
    }

    let addr = SocketAddr::from(([0u16; 8], 0));
    sock.bind(&addr.into()).map_err(|e| PameshError::Netcheck(format!("绑定 UDP 套接字失败：{e}")))?;
    sock.set_nonblocking(true).map_err(|e| PameshError::Netcheck(format!("设置非阻塞失败：{e}")))?;
    let std_sock: std::net::UdpSocket = sock.into();
    let tokio_sock = UdpSocket::from_std(std_sock).map_err(|e| PameshError::Netcheck(format!("注册 tokio UDP 套接字失败：{e}")))?;
    Ok((tokio_sock, bound_if))
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios"))]
fn bind_socket_to_if_v6(sock: &Socket, idx: NonZeroU32) -> std::io::Result<()> {
    sock.bind_device_by_index_v6(Some(idx))
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios")))]
fn bind_socket_to_if_v6(_: &Socket, _: NonZeroU32) -> std::io::Result<()> {
    Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "当前平台不支持按网卡索引绑定套接字"))
}

struct SrvState {
    addr: SocketAddr,
    target: SocketAddr,
    skipped: Option<&'static str>,
    sent: u32,
    send_err: u32,
    send_err_last: Option<String>,
    recv: u32,
    late: u32,
    err_resp: u32,
    rtts: Vec<Option<f64>>,
    srflx: Vec<SocketAddr>,
    srflx_last: Option<SocketAddr>,
    srflx_changes: u32,
    tick_sent: u32,
    tick_recv: u32,
    tick_sum: f64,
}

impl SrvState {
    fn new(addr: SocketAddr, rounds: u32) -> Self {
        Self {
            addr,
            target: target_addr(addr),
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

    fn loss_pct(&self) -> Option<f64> {
        (self.sent > 0).then(|| round1((self.sent - self.recv) as f64 * 100.0 / f64::from(self.sent)))
    }

    fn json(&self) -> Value {
        let answered: Vec<f64> = self.rtts.iter().flatten().copied().collect();
        let ips: HashSet<IpAddr> = self.srflx.iter().map(SocketAddr::ip).collect();
        let ports: HashSet<u16> = self.srflx.iter().map(SocketAddr::port).collect();
        json!({
            "server": self.addr.to_string(),
            "skipped": self.skipped,
            "sent": self.sent,
            "recv": self.recv,
            "lost": self.sent - self.recv,
            "late": self.late,
            "loss_pct": self.loss_pct(),
            "send_err": self.send_err,
            "send_err_last": self.send_err_last,
            "err_resp": self.err_resp,
            "rtt_ms": rtt_json(&answered),
            "jitter_ms": jitter(&self.rtts).map(round2),
            "srflx": self.srflx.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "srflx_ip_changed": ips.len() > 1,
            "srflx_port_changed": ports.len() > 1,
            "srflx_changes": self.srflx_changes,
        })
    }
}

struct ProbeBook {
    srv: Vec<SrvState>,
    pending: HashMap<TxId, (usize, usize, Instant)>,
    timeout: Duration,
    stray: u32,
}

impl ProbeBook {
    async fn send_round(&mut self, sock: &UdpSocket, size: usize) -> Result<(), PameshError> {
        for si in 0..self.srv.len() {
            if self.srv[si].skipped.is_some() {
                continue;
            }
            let txid: TxId = rand::random();
            let pkt = encode_padded_binding_request(&txid, size)?;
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
        Ok(())
    }

    fn on_packet(&mut self, from: SocketAddr, data: &[u8], now: Instant) {
        let from = canonical(from);
        let Some((txid, resp)) = parse_binding_response(data) else {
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
        if now.saturating_duration_since(at) > self.timeout {
            s.late += 1;
            return;
        }
        match resp {
            StunResp::Success(a) => {
                let rtt = ms_f(now.saturating_duration_since(at));
                let a = canonical(a);
                s.rtts[seq] = Some(rtt);
                s.recv += 1;
                s.tick_recv += 1;
                s.tick_sum += rtt;
                if s.srflx_last.is_some_and(|last| last != a) {
                    s.srflx_changes += 1;
                }
                s.srflx_last = Some(a);
                if !s.srflx.contains(&a) {
                    s.srflx.push(a);
                }
            }
            StunResp::Error { .. } => s.err_resp += 1,
        }
    }

    fn any_in_window(&self, now: Instant) -> bool {
        self.pending.values().any(|&(_, _, at)| now.saturating_duration_since(at) <= self.timeout)
    }

    fn tick(&mut self, now: Instant, up_s: f64) -> Value {
        let mut in_flight = vec![0u32; self.srv.len()];
        for &(si, _, at) in self.pending.values() {
            if now.saturating_duration_since(at) <= self.timeout {
                in_flight[si] += 1;
            }
        }
        let servers: Vec<Value> = self
            .srv
            .iter_mut()
            .zip(in_flight)
            .filter(|(s, _)| s.skipped.is_none())
            .map(|(s, inflight)| {
                let avg = (s.tick_recv > 0).then(|| round1(s.tick_sum / f64::from(s.tick_recv)));
                let resolved = s.sent.saturating_sub(inflight);
                let loss = (resolved > 0).then(|| round1(resolved.saturating_sub(s.recv) as f64 * 100.0 / f64::from(resolved)));
                let row = json!({
                    "server": s.addr.to_string(),
                    "sent": s.sent,
                    "recv": s.recv,
                    "in_flight": inflight,
                    "loss_pct": loss,
                    "tick_sent": s.tick_sent,
                    "tick_recv": s.tick_recv,
                    "rtt_ms_avg": avg,
                });
                (s.tick_sent, s.tick_recv, s.tick_sum) = (0, 0, 0.0);
                row
            })
            .collect();
        let keep = self.timeout * KEEP_WINDOWS;
        self.pending.retain(|_, &mut (_, _, at)| now.saturating_duration_since(at) <= keep);
        json!({ "ev": "tick", "t_ms": now_ms(), "up_s": round1(up_s), "servers": servers })
    }
}

/// 运行 UDP/STUN 探测并返回汇总结果。
pub async fn run_netcheck(o: NetcheckOpts, stop: CancellationToken) -> Result<NetcheckResult, PameshError> {
    let mut servers = Vec::new();
    for a in o.servers.iter().copied().map(canonical) {
        if !servers.contains(&a) {
            servers.push(a);
        }
    }
    if servers.is_empty() {
        return Err(PameshError::Usage("请至少提供一个 STUN 服务器".into()));
    }
    if !(1..=MAX_RATE).contains(&o.rate) {
        return Err(PameshError::Usage(format!("--rate 须在 1..={MAX_RATE} 之间")));
    }
    validate_times(o.duration, o.timeout)?;
    validate_size(o.size)?;
    validate_corp_if_allowlist(&o.corp_if_allowlist).map_err(PameshError::Usage)?;

    let rate_over = o.rate > HUB_STUN_RATE_LIMIT;
    if rate_over && !o.json_output {
        eprintln!("pamesh: netcheck 速率 {} /s 超过 Hub 默认限速（{HUB_STUN_RATE_LIMIT}/s），自建 Hub 可能会限流", o.rate);
    }

    let ifs = interfaces();
    let (sock, bound_if) = bind_udp_socket(o.bind_if.as_deref(), &o.corp_if_allowlist, &ifs)?;
    let local = sock.local_addr().map_err(|e| PameshError::Netcheck(e.to_string()))?;

    let have_v6 = o.v6.unwrap_or_else(|| ifs.as_ref().map_or(true, |a| has_global_v6(a, bound_if.as_ref().map(|(n, _)| n.as_str()))));
    let skipped: Vec<SocketAddr> = servers.iter().copied().filter(|a| a.is_ipv6() && !have_v6).collect();
    if skipped.len() == servers.len() {
        return Err(PameshError::Netcheck("全部 STUN 服务器均为 IPv6，但本机当前没有可用全局 IPv6 地址".into()));
    }

    let route_iface = bound_if.as_ref().map(|(n, _)| n.clone()).or_else(|| default_iface(false));
    let ifclass = route_iface.as_deref().map(|n| {
        let a = ifs.as_ref().ok().and_then(|list| list.iter().find(|x| x.ifname == n));
        classify_if(n, a).as_str()
    });
    let rounds = ((f64::from(o.rate) * o.duration.as_secs_f64()).round() as u32).max(1);
    o.out.line(&json!({
        "ev": "start",
        "t_ms": now_ms(),
        "mode": "netcheck",
        "version": crate::VERSION,
        "udp": local.to_string(),
        "stun": servers.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "skipped": skipped.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "rate": o.rate,
        "rate_over_hub_limit": rate_over,
        "rounds": rounds,
        "duration_s": o.duration.as_secs_f64(),
        "timeout_s": o.timeout.as_secs_f64(),
        "size": o.size,
        "bind_if": o.bind_if,
        "bound_if": bound_if.as_ref().map(|(n, i)| json!({ "name": n, "index": i })),
        "corp_if_allowlist": o.corp_if_allowlist,
        "route_iface": route_iface,
        "ifclass": ifclass,
    }));

    let mut book = ProbeBook {
        srv: servers
            .iter()
            .map(|a| {
                let mut s = SrvState::new(*a, rounds);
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
    let mut end_at: Option<Instant> = None;
    let (mut buf, mut recv_errs) = (vec![0u8; 2048], 0u32);

    loop {
        tokio::select! {
            _ = send_iv.tick(), if sending => {
                book.send_round(&sock, o.size).await?;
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
        if !sending && !book.any_in_window(Instant::now()) {
            break;
        }
    }

    let run_s = t0.elapsed().as_secs_f64();
    let ok = !interrupted && book.srv.iter().filter(|s| s.skipped.is_none()).all(|s| s.recv > 0);
    let end = if interrupted { "interrupted" } else { "duration" };
    let summary = json!({
        "ev": "summary",
        "t_ms": now_ms(),
        "mode": "netcheck",
        "end": end,
        "run_s": round1(run_s),
        "udp": local.to_string(),
        "rate": o.rate,
        "rounds": rounds,
        "rounds_done": round,
        "timeout_s": o.timeout.as_secs_f64(),
        "size": o.size,
        "servers": book.srv.iter().map(SrvState::json).collect::<Vec<_>>(),
        "stray": book.stray,
        "ok": ok,
    });
    o.out.line(&summary);
    Ok(NetcheckResult { ok, summary })
}

fn handle_recv(
    r: std::io::Result<(usize, SocketAddr)>,
    buf: &[u8],
    now: Instant,
    book: &mut ProbeBook,
    recv_errs: &mut u32,
) -> Result<(), PameshError> {
    match r {
        Ok((n, from)) => {
            *recv_errs = 0;
            book.on_packet(from, &buf[..n], now);
            Ok(())
        }
        Err(e) => {
            if matches!(e.kind(), std::io::ErrorKind::Interrupted | std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::WouldBlock) {
                return Ok(());
            }
            *recv_errs += 1;
            if *recv_errs > 100 {
                return Err(PameshError::Netcheck(format!("UDP 套接字连续读取失败：{e}")));
            }
            Ok(())
        }
    }
}

/// 将 `summary` 渲染为终端人类可读表格。
pub fn render_summary(s: &Value) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "netcheck：本地 {}，{} 轮（完成 {}），每包 {} 字节，超时 {}s，耗时 {}s",
        s["udp"].as_str().unwrap_or("?"),
        s["rounds"],
        s["rounds_done"],
        s["size"],
        s["timeout_s"],
        s["run_s"]
    );
    let _ = writeln!(
        out,
        "{:<28} {:>5} {:>5} {:>6} {:>7} {:>7} {:>7} {:>7} {:>7}  srflx",
        "server", "sent", "recv", "loss%", "p50", "p90", "p99", "max", "jitter"
    );
    for row in s["servers"].as_array().into_iter().flatten() {
        let name = row["server"].as_str().unwrap_or("?");
        if row["skipped"] == NO_IPV6 {
            let _ = writeln!(out, "{name:<28} 跳过：无可用 IPv6");
            continue;
        }
        let r = &row["rtt_ms"];
        let srflx: Vec<&str> = row["srflx"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        let _ = writeln!(
            out,
            "{name:<28} {:>5} {:>5} {:>6} {:>7} {:>7} {:>7} {:>7} {:>7}  {}",
            row["sent"],
            row["recv"],
            fmt_num(&row["loss_pct"], 1),
            fmt_num(&r["p50"], 1),
            fmt_num(&r["p90"], 1),
            fmt_num(&r["p99"], 1),
            fmt_num(&r["max"], 1),
            fmt_num(&row["jitter_ms"], 2),
            if srflx.is_empty() { "-".to_owned() } else { srflx.join(", ") },
        );
    }
    out
}

fn fmt_num(v: &Value, prec: usize) -> String {
    v.as_f64().map_or_else(|| "-".to_owned(), |x| format!("{x:.prec$}"))
}

/// 命令行 `netcheck` 选项拆解辅助。
pub fn open_probe_out(path: Option<&PathBuf>) -> Result<ProbeOut, PameshError> {
    match path {
        Some(p) => ProbeOut::append(p),
        None => Ok(ProbeOut::none()),
    }
}

#[cfg(test)]
#[path = "netcheck_tests.rs"]
mod tests;

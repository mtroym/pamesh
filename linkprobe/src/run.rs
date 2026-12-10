//! 两端：`serve`（挂回显和吞吐两个服务）、`probe`（拨对方、跑定速回显和定速吞吐、按 SHA-256 核对）。两边都每 100 毫秒取一次
//! `LinkNode::snapshot()`、每秒写一行 `tick`（`track` 模块）。
//!
//! `ping`（`run/ping.rs`）也在这里：同样的上线、拨 `lp-echo`，只是换成小包定速回显、一个回显一行，换上直连就能退出。
//!
//! 接法：测试成员的 `pa-e2e` `SharedRoster` / `MemberSession` → `ProbeRoster`（信箱客户端 replay 名册会话、`pump` 同步）→
//! 等名册追平、自己在册 → `LinkHost`（生产默认配置，只填 UDP 端口和 STUN 服务器）→ `add_node`（`ProbeSignaling`）。

use std::collections::VecDeque;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use pa_client::mailbox::{Client, Config};
use pa_e2e::MemberSession;
use pa_link::direct::natcheck::Verdict;
use pa_link::direct::rt::DirectSnapshot;
use pa_link::traits::Roster as _;
use pa_link::{Channel, DialError, HostConfig, LinkHost, LinkNode, OpenRequest, RosterState, SystemClock};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior, interval, sleep, timeout};
use tokio_util::sync::CancellationToken;

use crate::net::{HubReconnectTracker, classify_if};
use crate::probe_bridge::{ProbeIdentity, ProbeRoster, ProbeSignaling};
use crate::track::{Tracker, ms_f, round1};
use crate::{HubOpts, Out, now_ms, roster};

mod ping;
pub use ping::{MIN_PING_INTERVAL, PingOpts, PingResult, ping};

/// 回显服务：读到什么写回什么，读到 EOF 后关写方向。
pub const SVC_ECHO: &str = "lp-echo";
/// 吞吐服务：只收，算 SHA-256；读到 EOF 后回一行 `{"bytes":N,"sha256":"…"}`、关写方向。
pub const SVC_SINK: &str = "lp-sink";
/// 多久取一次快照（换路由的时刻按这个精度记）。
const SAMPLE: Duration = Duration::from_millis(100);
/// 每几次快照写一行 `tick`（约每秒一行）。
const TICK_EVERY: u64 = 10;
/// 等名册追平、自己在册最多多久。
const READY_WAIT: Duration = Duration::from_secs(30);
/// 拨号没成以后隔多久再拨（Dial 自己的退避期更长就等到退避期之后）。
const DIAL_RETRY: Duration = Duration::from_secs(2);
/// 定速吞吐每一步的间隔：每步写 `rate × 20ms` 字节。
const THRU_STEP: Duration = Duration::from_millis(20);
/// 吞吐服务回的核对结果最多这么长。
const SINK_REPLY_MAX: u64 = 4096;

/// 改 `LinkHost` 的配置（只给进程内集成测试 `tests/` 用）：`host_cfg_for` 按生产默认配置建好以后，最后交给它改一次。
/// `NodeOpts::host_tweak` 设为私有字段、[`NodeOpts::new`] 恒置 `None`；本类型与 [`NodeOpts::with_host_tweak`] 标
/// `#[doc(hidden)]`（从公开文档隐藏、避免结构体字面量误填；未加 Cargo feature 门控，生产构建若显式调隐藏方法仍可调用）。
#[doc(hidden)]
pub type HostTweak = Arc<dyn Fn(&mut HostConfig) + Send + Sync>;

/// 一端的参数。
#[derive(Clone)]
pub struct NodeOpts {
    /// 测试名册的目录（`init` 建的；另一台机器上是拷过去的 `roster.json` 和自己那个成员的子目录）
    pub dir: PathBuf,
    /// 以哪个测试身份上线
    pub cid: String,
    pub hub: HubOpts,
    /// Link 的 UDP 端口（QUIC 和打洞，绑 `[::]:端口`，0 = 随便一个）。故障场景要挡这个端口。
    pub udp_port: u16,
    /// STUN 服务器（已经解析好的，IPv4、IPv6 各一个）；空的就不查 `srflx`
    pub stun: Vec<SocketAddr>,
    /// Link 的 UDP 套接字绑到这块网卡（开着 TUN 模式的 VPN / 代理时按这块网卡的路由发包、绕开 TUN；`auto` 已经换成了挑出来的
    /// 名字）；`None` = 不绑
    pub bind_if: Option<String>,
    /// 企业/隧道接口精确白名单（仅支持精确接口名如 `utun4,utun6`，禁止 `*` 通配符）：传给 `DirectCfg.corp_if_allowlist` 与 `IfBind` 重解析
    pub corp_if_allowlist: Vec<String>,
    /// 开端口映射（向默认网关要 PCP / NAT-PMP / UPnP-IGD 映射，拿到的外部地址当
    /// `srflx` 报）；默认关
    pub portmap: bool,
    pub out: Out,
    /// 只给进程内测试用，见 [`NodeOpts::with_host_tweak`]
    host_tweak: Option<HostTweak>,
}

impl NodeOpts {
    pub fn new(dir: PathBuf, cid: impl Into<String>, hub: HubOpts, out: Out) -> NodeOpts {
        NodeOpts {
            dir,
            cid: cid.into(),
            hub,
            udp_port: 0,
            stun: Vec::new(),
            bind_if: None,
            corp_if_allowlist: Vec::new(),
            portmap: false,
            out,
            host_tweak: None,
        }
    }

    #[doc(hidden)]
    pub fn with_host_tweak(mut self, tweak: HostTweak) -> NodeOpts {
        self.host_tweak = Some(tweak);
        self
    }
}

/// `probe` 的参数。
#[derive(Clone, Debug)]
pub struct ProbeOpts {
    pub peer: String,
    /// 跑多久（到点或者 Ctrl-C 结束）
    pub duration: Duration,
    /// 回显：每隔多久发一条、每条多少字节（打字那种小消息）
    pub echo_every: Duration,
    pub echo_size: usize,
    /// 定速吞吐，字节 / 秒；0 = 不跑
    pub rate: u64,
    /// 对方还没上线时最多重拨多久
    pub dial_wait: Duration,
    /// 结束时等回显读完、对方回吞吐的核对结果最多多久
    pub drain_wait: Duration,
}

impl ProbeOpts {
    pub fn new(peer: impl Into<String>) -> ProbeOpts {
        ProbeOpts {
            peer: peer.into(),
            duration: Duration::from_secs(60),
            echo_every: Duration::from_millis(100),
            echo_size: 32,
            rate: 64 << 10,
            dial_wait: Duration::from_secs(60),
            drain_wait: Duration::from_secs(30),
        }
    }
}

/// `probe` 的结果：`ok` = 跑到了点（`end` 是 `duration`，不是被中断、也不是哪条流提前出错或被对方关了）、两条字节流都核对
/// 通过、收尾没超时；`summary` 就是写进 JSONL 的那行汇总。
#[derive(Clone, Debug)]
pub struct ProbeResult {
    pub ok: bool,
    pub summary: Value,
}

fn lock<T>(m: &Mutex<T>) -> Result<MutexGuard<'_, T>, String> {
    m.lock().map_err(|_| "验证状态锁已中毒（fail-closed）".to_owned())
}

#[allow(clippy::field_reassign_with_default)]
fn host_cfg_for(o: &NodeOpts, addrs: &[pa_link::IfAddr]) -> (HostConfig, Vec<SocketAddr>, Vec<SocketAddr>) {
    // 逐个字段赋值（照 pa-bridge 的测试）：pa-link 开了 test-hooks 时 HostConfig 多一个字段
    let mut c = HostConfig::default();
    c.quic_bind = Some(SocketAddr::from(([0u16; 8], o.udp_port)));
    c.direct.stun_servers = o.stun.clone();
    c.direct.corp_if_allowlist = o.corp_if_allowlist.clone();
    c.bind_if = o.bind_if.clone();
    c.direct.portmap.enabled = o.portmap;
    if let Some(t) = &o.host_tweak {
        t(&mut c);
    }
    let f = c.direct.gate(addrs).filter();
    let (used, removed) = crate::strip_unusable_stun(&c.direct.stun_servers, &f);
    c.direct.stun_servers = used.clone();
    (c, used, removed)
}

fn verdict_json(v: &Verdict) -> Value {
    match v {
        Verdict::Varies { ip, port } => json!({"verdict": v.name(), "ip": ip, "port": port}),
        _ => json!({"verdict": v.name()}),
    }
}

/// 映射判断和端口映射的状态（`nat` 那一行、汇总里的 `nat`）。
fn nat_json(d: &DirectSnapshot) -> Value {
    let pm = d.portmap.as_ref().map(|p| {
        json!({
            "status": p.status.name(), "gateway": p.gateway.map(|g| g.to_string()),
            "mapping": p.mapping.as_ref().map(|m| json!({
                "proto": m.proto.name(), "internal": m.internal.to_string(), "external": m.external.to_string(),
                "lifetime_s": m.lifetime.as_secs(), "usable": m.usable(),
            })),
            "failures": p.failures, "renewals": p.renewals, "dropped": p.dropped,
        })
    });
    let srflx: Vec<Value> = d.nat.srflx.iter().map(|(s, a)| json!({"server": s.to_string(), "addr": a.to_string()})).collect();
    let ifclass = d.route_iface.as_deref().map(|n| classify_if(n, None).as_str());
    json!({
        "v4": verdict_json(&d.nat.v4),
        "v6": verdict_json(&d.nat.v6),
        "srflx": srflx,
        "portmap": pm,
        "route_iface": d.route_iface,
        "ifclass": ifclass,
        "netchg_reason": d.netchg_reason.map(|r| r.as_str()),
    })
}

/// `nat` 那一行的一句话版本（stderr）。
fn nat_line(d: &DirectSnapshot) -> String {
    let v = |v: &Verdict| match v {
        Verdict::Unknown => "还不知道".to_owned(),
        Verdict::Fixed => "不随目的地变".to_owned(),
        Verdict::Varies { ip, port } => {
            let what = match (ip, port) {
                (true, true) => "IP 和端口",
                (true, false) => "IP",
                _ => "端口",
            };
            format!("随目的地变（{what}）")
        }
    };
    let pm = match &d.portmap {
        None => String::new(),
        Some(p) => match &p.mapping {
            Some(m) => format!(
                "；端口映射 {}：{} → {}{}",
                m.proto.name(),
                m.external,
                m.internal,
                if m.usable() { "" } else { "（外部地址是私网的，不报）" }
            ),
            None => format!("；端口映射 {}", p.status.name()),
        },
    };
    format!("映射 IPv4 {}、IPv6 {}{pm}", v(&d.nat.v4), v(&d.nat.v6))
}

/// 一端：一个测试身份的信箱客户端、名册、`LinkHost` / `LinkNode`，加上快照的跟踪。
struct Agent {
    cid: String,
    /// 保持成员目录锁存活直至 `Agent` 关闭（`MemberSession` 持有 `DirStore`）。
    _member: Arc<MemberSession>,
    client: Client,
    roster: Arc<ProbeRoster>,
    host: LinkHost,
    node: LinkNode,
    pump: JoinHandle<()>,
    out: Out,
    tracker: Tracker,
    t0: Instant,
    samples: u64,
    /// 上一次写出去的映射判断 / 端口映射状态（变了才写 `nat` 行）
    nat: DirectSnapshot,
    /// Hub 断线→重连耗时追踪（JSONL `hub_reconnect` / `tick` / `summary`）
    hub_reconnect: HubReconnectTracker,
}

impl Agent {
    async fn start(o: &NodeOpts, mode: &str, params: Map<String, Value>, stop: &CancellationToken) -> Result<Agent, String> {
        crate::net::validate_corp_if_allowlist(&o.corp_if_allowlist)?;
        let t0 = Instant::now();
        let (member, rf) = roster::open(&o.dir, &o.cid)?;
        let mut conn = o.hub.conn();
        if let Some(h) = &o.hub.hub_id {
            conn.auth = Some(pa_gate::member_auth(h, member.identity())?);
        }
        let roster = ProbeRoster::from_shared(member.shared_roster().clone())?;
        let mut cfg = Config::new(o.cid.clone(), conn);
        cfg.signals = true;
        cfg.replay = roster.replay_convs();
        let (client, s) = Client::start(cfg).map_err(|e| format!("信箱客户端起不来：{e}"))?;
        let pump = tokio::spawn(roster.clone().pump(s.inbox, s.events));
        let bail = |client: Client, pump: JoinHandle<()>, why: String| async move {
            pump.abort();
            let _ = client.close().await;
            Err(why)
        };
        let ready = async {
            while !(roster.state() == RosterState::CaughtUp && ProbeIdentity::from_member(&member).is_ok()) {
                sleep(Duration::from_millis(50)).await;
            }
        };
        let r = tokio::select! {
            r = timeout(READY_WAIT, ready) => r.map_err(|_| format!("等了 {READY_WAIT:?} 名册还没追平、或者自己不在册（Hub 连得上吗？令牌对吗？名册 publish 了吗？）")),
            _ = stop.cancelled() => Err("被中断".to_owned()),
        };
        if let Err(e) = r {
            return bail(client, pump, e).await;
        }
        let ready_ms = ms_f(t0.elapsed());
        let ifs = pa_link::sys::interfaces().unwrap_or_default();
        let (hcfg, stun_used, stun_removed) = host_cfg_for(o, &ifs);
        for r in &stun_removed {
            eprintln!("linkprobe: STUN 服务器 {r} 会被发送路径过滤挡掉（本机网卡地址或保留地址/低端口），自动跳过");
        }
        let host = match LinkHost::new(roster.clone(), Arc::new(SystemClock), hcfg) {
            Ok(h) => h,
            Err(e) => return bail(client, pump, format!("LinkHost 起不来（UDP 绑 [::]:{}）：{e}", o.udp_port)).await,
        };
        let sig = match &o.hub.hub_id {
            Some(h) if !h.is_empty() => ProbeSignaling::with_meta(
                client.clone(),
                s.signals,
                pa_link::traits::HubMeta { hub_id: h.clone(), ..pa_link::traits::HubMeta::default() },
            ),
            _ => ProbeSignaling::new(client.clone(), s.signals),
        };
        let node = match ProbeIdentity::from_member(&member).and_then(|id| host.add_node(id, Some(sig)).map_err(|e| e.to_string())) {
            Ok(n) => n,
            Err(e) => {
                host.close().await;
                return bail(client, pump, e).await;
            }
        };
        let mut m = Map::new();
        m.insert("ev".into(), "start".into());
        m.insert("t_ms".into(), now_ms().into());
        m.insert("node".into(), o.cid.clone().into());
        m.insert("mode".into(), mode.into());
        m.insert("version".into(), crate::VERSION.into());
        m.insert("roster_conv".into(), rf.conv.into());
        m.insert("hub".into(), o.hub.paths.iter().map(|p| format!("{}={}", p.name, p.url)).collect::<Vec<_>>().into());
        m.insert("udp".into(), host.quic_addr().map(|a| a.to_string()).into());
        m.insert("stun".into(), stun_used.iter().map(|a| a.to_string()).collect::<Vec<_>>().into());
        let bound = host.bound_if();
        let route_iface = bound.as_ref().map(|(n, _)| n.clone()).or_else(|| pa_link::sys::default_iface(false));
        let ifclass = route_iface.as_deref().map(|n| classify_if(n, ifs.iter().find(|a| a.ifname == n)).as_str());
        m.insert("bind_if".into(), o.bind_if.clone().into());
        m.insert("bound_if".into(), bound.as_ref().map(|(n, i)| json!({"name": n, "index": i})).into());
        m.insert("corp_if_allowlist".into(), o.corp_if_allowlist.clone().into());
        m.insert("route_iface".into(), route_iface.into());
        m.insert("ifclass".into(), ifclass.into());
        m.insert("portmap".into(), o.portmap.into());
        m.insert("ready_ms".into(), ready_ms.into());
        m.extend(params);
        o.out.line(&Value::Object(m));
        let bind = match (&o.bind_if, &bound) {
            (None, _) => String::new(),
            (Some(_), Some((n, i))) => format!("，绑在网卡 {n}（{i}）上"),
            (Some(n), None) => format!("，网卡 {n} 没绑上（网卡不在或者设不上，加 --log warn 看原因），照常跑"),
        };
        eprintln!(
            "linkprobe: {} 上线了（名册追平用了 {ready_ms} ms，UDP {}{bind}）",
            o.cid,
            host.quic_addr().map_or_else(|| "没开".to_owned(), |a| a.to_string())
        );
        let mut hub_reconnect = HubReconnectTracker::default();
        hub_reconnect.observe(client.current().map(|c| c.session), Instant::now());
        Ok(Agent {
            cid: o.cid.clone(),
            _member: member,
            client,
            roster,
            host,
            node,
            pump,
            out: o.out.clone(),
            tracker: Tracker::new(&o.cid, t0),
            t0,
            samples: 0,
            nat: DirectSnapshot::default(),
            hub_reconnect,
        })
    }

    /// 取一次快照；每 `TICK_EVERY` 次写一行 `tick`（`extra` 往里加回显、吞吐的这一秒）。
    fn sample(&mut self, extra: &mut (dyn FnMut(&mut Map<String, Value>) + Send)) {
        let now = Instant::now();
        if let Some(ms) = self.hub_reconnect.observe(self.client.current().map(|c| c.session), now) {
            self.out.line(&json!({
                "ev": "hub_reconnect",
                "t_ms": now_ms(),
                "node": self.cid,
                "hub_reconnect_ms": ms,
                "hub_reconnects": self.hub_reconnect.reconnects,
            }));
        }
        self.tracker.sample(self.node.snapshot(), now, &self.out);
        let nat = self.host.direct_snapshot().unwrap_or_default();
        if nat != self.nat {
            let (old, new) = (nat_line(&self.nat), nat_line(&nat));
            if old != new {
                eprintln!("linkprobe: {new}");
            }
            let mut m = Map::new();
            m.insert("ev".into(), "nat".into());
            m.insert("t_ms".into(), now_ms().into());
            m.insert("node".into(), self.cid.clone().into());
            if let Value::Object(n) = nat_json(&nat) {
                m.extend(n);
            }
            self.out.line(&Value::Object(m));
            self.nat = nat;
        }
        self.samples += 1;
        if self.samples.is_multiple_of(TICK_EVERY) {
            let eff_if = self.nat.route_iface.clone().or_else(|| self.host.bound_if().map(|(n, _)| n));
            let ifclass = eff_if.as_deref().map(|n| classify_if(n, None).as_str());
            let mut m = Map::new();
            m.insert("ev".into(), "tick".into());
            m.insert("t_ms".into(), now_ms().into());
            m.insert("up_s".into(), round1((now - self.t0).as_secs_f64()).into());
            m.insert("node".into(), self.cid.clone().into());
            m.insert("route_iface".into(), eff_if.into());
            m.insert("ifclass".into(), ifclass.into());
            m.insert("netchg_reason".into(), self.nat.netchg_reason.map(|r| r.as_str()).into());
            m.insert("hub_reconnect_ms".into(), self.hub_reconnect.last_reconnect_ms.into());
            m.insert("hub_reconnects".into(), self.hub_reconnect.reconnects.into());
            m.insert("sessions".into(), self.tracker.tick(now));
            extra(&mut m);
            self.out.line(&Value::Object(m));
        }
    }

    /// 等 `fut` 的同时每 100 毫秒取快照。
    async fn observe<T>(&mut self, fut: impl Future<Output = T>, extra: &mut (dyn FnMut(&mut Map<String, Value>) + Send)) -> T {
        tokio::pin!(fut);
        let mut iv = interval(SAMPLE);
        iv.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                r = &mut fut => return r,
                _ = iv.tick() => self.sample(extra),
            }
        }
    }

    async fn close(self) {
        self.host.close().await;
        self.pump.abort();
        let _ = self.client.close().await;
    }
}

fn no_extra(_: &mut Map<String, Value>) {}

/// 挂上回显和吞吐两个服务。
fn register(node: &LinkNode) -> Result<(), String> {
    node.handle(SVC_ECHO, |req: OpenRequest| async move {
        let Ok(mut ch) = req.accept(b"").await else { return };
        let mut buf = vec![0u8; 64 << 10];
        loop {
            match ch.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if ch.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            }
        }
        let _ = ch.shutdown().await;
    })
    .map_err(|e| e.to_string())?;
    node.handle(SVC_SINK, |req: OpenRequest| async move {
        let Ok(mut ch) = req.accept(b"").await else { return };
        let (mut h, mut n, mut buf) = (Sha256::new(), 0u64, vec![0u8; 64 << 10]);
        loop {
            match ch.read(&mut buf).await {
                Ok(0) => break,
                Ok(k) => {
                    h.update(&buf[..k]);
                    n += k as u64;
                }
                Err(_) => return,
            }
        }
        let res = json!({ "bytes": n, "sha256": hex::encode(h.finalize()) }).to_string();
        let _ = ch.write_all(res.as_bytes()).await;
        let _ = ch.shutdown().await;
    })
    .map_err(|e| e.to_string())
}

/// 以一个测试身份上线、挂上两个服务，一直跑到 `stop`；返回写进 JSONL 的汇总（每个会话一份）。
pub async fn serve(o: NodeOpts, stop: CancellationToken) -> Result<Value, String> {
    let mut a = Agent::start(&o, "serve", Map::new(), &stop).await?;
    if let Err(e) = register(&a.node) {
        a.close().await;
        return Err(e);
    }
    eprintln!("linkprobe: 等对方来拨（服务 {SVC_ECHO}、{SVC_SINK}）；Ctrl-C 结束");
    a.observe(stop.cancelled(), &mut no_extra).await;
    a.tracker.sample(a.node.snapshot(), Instant::now(), &a.out);
    let summary = json!({
        "ev": "summary", "t_ms": now_ms(), "node": a.cid, "mode": "serve",
        "run_s": round1(a.t0.elapsed().as_secs_f64()), "sessions": a.tracker.summary(), "nat": nat_json(&a.nat),
        "hub_reconnect_ms": a.hub_reconnect.last_reconnect_ms,
        "hub_reconnect_max_ms": a.hub_reconnect.max_reconnect_ms,
        "hub_reconnects": a.hub_reconnect.reconnects,
    });
    a.out.line(&summary);
    print_sessions(&summary["sessions"]);
    a.close().await;
    Ok(summary)
}

/// 拨 `svc`：对方还没上线、Relay 一时建不起来这类可以重来的错，隔一会儿再拨，最多 `wait`。
async fn dial(
    node: LinkNode,
    peer: String,
    svc: &'static str,
    wait: Duration,
    stop: CancellationToken,
    out: Out,
) -> Result<Channel, String> {
    let end = Instant::now() + wait;
    loop {
        let r = tokio::select! {
            r = node.dial(&peer, svc, b"") => r,
            _ = stop.cancelled() => return Err("被中断".into()),
        };
        let e = match r {
            Ok(ch) => return Ok(ch),
            Err(e) => e,
        };
        out.line(&json!({ "ev": "dial_error", "t_ms": now_ms(), "node": node.cid(), "peer": peer, "service": svc, "err": e.to_string() }));
        let fatal = matches!(
            e,
            DialError::NotMember
                | DialError::WrongKind
                | DialError::KexClash
                | DialError::SelfDial
                | DialError::LocalRevoked
                | DialError::Invalid(_)
                | DialError::Version(_)
                | DialError::Closed
        );
        // Dial 在退避期里直接报同样的错，所以等到退避期之后
        let next = e.retry_at().map_or(Instant::now() + DIAL_RETRY, |t| t.max(Instant::now() + DIAL_RETRY));
        if fatal || next >= end {
            return Err(format!("拨 {peer} 的 {svc} 没成：{e}"));
        }
        eprintln!("linkprobe: 拨 {peer} 的 {svc} 没成（{e}），{:.1} 秒后再拨", (next - Instant::now()).as_secs_f64());
        tokio::select! {
            _ = tokio::time::sleep_until(next) => {}
            _ = stop.cancelled() => return Err("被中断".into()),
        }
    }
}

/// 确定的伪随机字节（xorshift64）：内容不重复，丢、重、乱序都会让哈希对不上。
struct Gen(u64);

impl Gen {
    fn fill(&mut self, b: &mut [u8]) {
        for c in b.chunks_mut(8) {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            c.copy_from_slice(&x.to_le_bytes()[..c.len()]);
        }
    }
}

/// 回显的计数。`pending`：发出去、还没全部读回来的消息（流里的结束位置、计划发出的时刻）。
#[derive(Default)]
struct Echo {
    msgs: u64,
    done: u64,
    sent: u64,
    recv: u64,
    pending: VecDeque<(u64, Instant)>,
    sha_sent: Sha256,
    sha_recv: Sha256,
    rtts: Vec<f64>,
    tick_max: f64,
    tick_sum: f64,
    tick_n: u64,
}

#[derive(Default)]
struct Thru {
    sent: u64,
    sha: Sha256,
    tick_sent: u64,
    tick_at: Option<Instant>,
}

/// 回显的写方向：每 `every` 写一条 `size` 字节。往返从**计划发出的时刻**算（写被 credit 挡住的时间也算进去，和打字的人感受到
/// 的一样）；写一直被挡住时跳过错过的那几次，不补发。
async fn echo_writer<W: AsyncWrite + Unpin>(
    mut w: W,
    st: Arc<Mutex<Echo>>,
    every: Duration,
    size: usize,
    halt: CancellationToken,
) -> Result<(), String> {
    let mut g = Gen(0x9e37_79b9_7f4a_7c15);
    let mut buf = vec![0u8; size];
    let mut iv = interval(every);
    iv.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        let at = tokio::select! {
            t = iv.tick() => t,
            _ = halt.cancelled() => break,
        };
        if halt.is_cancelled() {
            break;
        }
        g.fill(&mut buf);
        {
            let mut s = lock(&st)?;
            s.sha_sent.update(&buf);
            s.sent += size as u64;
            s.msgs += 1;
            let end = s.sent;
            s.pending.push_back((end, at));
        }
        w.write_all(&buf).await.map_err(|e| format!("回显写不出去：{e}"))?;
    }
    w.shutdown().await.map_err(|e| format!("回显关写方向：{e}"))
}

/// 回显的读方向：读到 EOF。
async fn echo_reader<R: AsyncRead + Unpin>(mut r: R, st: Arc<Mutex<Echo>>) -> Result<(), String> {
    let mut buf = vec![0u8; 64 << 10];
    loop {
        let n = r.read(&mut buf).await.map_err(|e| format!("回显读出错：{e}"))?;
        if n == 0 {
            return Ok(());
        }
        let now = Instant::now();
        let mut s = lock(&st)?;
        s.sha_recv.update(&buf[..n]);
        s.recv += n as u64;
        while let Some(&(end, at)) = s.pending.front() {
            if end > s.recv {
                break;
            }
            s.pending.pop_front();
            let rtt = ms_f(now - at);
            s.done += 1;
            s.rtts.push(rtt);
            s.tick_max = s.tick_max.max(rtt);
            s.tick_sum += rtt;
            s.tick_n += 1;
        }
    }
}

/// 定速吞吐的写方向：每 20 毫秒写 `rate × 20ms` 字节；写被挡住时跳过错过的那几步，不补发（速率是上限）。
async fn thru_writer<W: AsyncWrite + Unpin>(mut w: W, st: Arc<Mutex<Thru>>, rate: u64, halt: CancellationToken) -> Result<(), String> {
    let per = (rate as u128 * THRU_STEP.as_millis() / 1000).max(1) as usize;
    let mut g = Gen(0xd1b5_4a32_d192_ed03);
    let mut buf = vec![0u8; per];
    let mut iv = interval(THRU_STEP);
    iv.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = iv.tick() => {}
            _ = halt.cancelled() => break,
        }
        if halt.is_cancelled() {
            break;
        }
        g.fill(&mut buf);
        w.write_all(&buf).await.map_err(|e| format!("吞吐写不出去：{e}"))?;
        let mut s = lock(&st)?;
        s.sha.update(&buf);
        s.sent += per as u64;
        s.tick_sent += per as u64;
    }
    w.shutdown().await.map_err(|e| format!("吞吐关写方向：{e}"))
}

/// 吞吐的读方向：对方读到 EOF 以后回的核对结果。
async fn thru_reader<R: AsyncRead + Unpin>(r: R) -> Result<Vec<u8>, String> {
    let mut v = Vec::new();
    r.take(SINK_REPLY_MAX).read_to_end(&mut v).await.map_err(|e| format!("读对方的吞吐核对结果：{e}"))?;
    Ok(v)
}

/// 包住回显、吞吐的四个任务：出错、或者还没到点流就结束了（对方提前关了），写一行 `error`、叫停整个 probe。提前结束的
/// 当成出错返回（`Err`），这条流的核对就不通过。
#[derive(Clone)]
struct Guard {
    halt: CancellationToken,
    broken: CancellationToken,
    out: Out,
    node: String,
}

impl Guard {
    async fn run<T>(self, what: &'static str, f: impl Future<Output = Result<T, String>>) -> Result<T, String> {
        let r = match f.await {
            Ok(_) if !self.halt.is_cancelled() => Err("还没到点，对方就把流关了".to_owned()),
            r => r,
        };
        if let Err(err) = &r {
            self.out.line(&json!({ "ev": "error", "t_ms": now_ms(), "node": self.node, "what": what, "err": err }));
            eprintln!("linkprobe: {what}：{err}");
            self.broken.cancel();
        }
        r
    }
}

async fn join<T>(h: JoinHandle<Result<T, String>>) -> Result<T, String> {
    h.await.unwrap_or_else(|e| Err(format!("任务没跑完：{e}")))
}

/// 每秒那行 `tick` 里加上回显、吞吐这一秒的情况。
fn tick_extra(echo: Arc<Mutex<Echo>>, thru: Option<Arc<Mutex<Thru>>>) -> impl FnMut(&mut Map<String, Value>) + Send {
    move |m| {
        let now = Instant::now();
        let Ok(mut e) = lock(&echo) else { return };
        let oldest = e.pending.front().map(|&(_, at)| ms_f(now - at));
        let (max, avg) =
            if e.tick_n > 0 { (json!(e.tick_max), json!(round1(e.tick_sum / e.tick_n as f64))) } else { (Value::Null, Value::Null) };
        m.insert(
            "echo".into(),
            json!({ "msgs": e.msgs, "done": e.done, "pending": e.pending.len(), "oldest_ms": oldest, "rtt_ms_max": max, "rtt_ms_avg": avg }),
        );
        e.tick_max = 0.0;
        e.tick_sum = 0.0;
        e.tick_n = 0;
        drop(e);
        if let Some(mut t) = thru.as_ref().and_then(|t| lock(t).ok()) {
            let dt = t.tick_at.map_or(1.0, |a| (now - a).as_secs_f64());
            let bps = if dt > 0.0 { (t.tick_sent as f64 / dt).round() } else { 0.0 };
            m.insert("thru".into(), json!({ "bytes_sent": t.sent, "sent_bps": bps }));
            t.tick_sent = 0;
            t.tick_at = Some(now);
        }
    }
}

fn pct(sorted: &[f64], q: f64) -> Value {
    if sorted.is_empty() {
        return Value::Null;
    }
    let i = ((sorted.len() - 1) as f64 * q).round() as usize;
    json!(sorted[i.min(sorted.len() - 1)])
}

/// 回显的核对：发出去的和读回来的是同一条字节流（字节数、SHA-256 都一样），两个方向都没出错。
fn echo_result(s: &Echo, err: Option<String>) -> (Value, bool) {
    let (sha_s, sha_r) = (hex::encode(s.sha_sent.clone().finalize()), hex::encode(s.sha_recv.clone().finalize()));
    let ok = err.is_none() && s.msgs > 0 && s.sent == s.recv && sha_s == sha_r;
    let mut sorted = s.rtts.clone();
    sorted.sort_by(f64::total_cmp);
    let v = json!({
        "msgs": s.msgs, "done": s.done, "unanswered": s.pending.len(), "bytes_sent": s.sent, "bytes_recv": s.recv,
        "sha256_sent": sha_s, "sha256_recv": sha_r,
        "rtt_ms": { "p50": pct(&sorted, 0.5), "p90": pct(&sorted, 0.9), "p99": pct(&sorted, 0.99), "max": sorted.last() },
        "err": err, "ok": ok,
    });
    (v, ok)
}

/// 吞吐的核对：对方读到 EOF 时数的字节数、算的 SHA-256 和这边发的一样。`tr` 是对方回的那行 JSON。
fn thru_result(s: &Thru, rate: u64, run_s: f64, tw: &Result<(), String>, tr: &Result<Vec<u8>, String>) -> (Value, bool) {
    let sha = hex::encode(s.sha.clone().finalize());
    let peer: Option<Value> = tr.as_ref().ok().and_then(|b| serde_json::from_slice(b).ok());
    let pb = peer.as_ref().and_then(|v| v["bytes"].as_u64());
    let ps = peer.as_ref().and_then(|v| v["sha256"].as_str().map(str::to_owned));
    let tr_done: Result<(), String> = tr.as_ref().map(|_| ()).map_err(Clone::clone);
    let mut err = errs(&[tw, &tr_done]);
    if err.is_none() && peer.is_none() {
        err = Some("对方回的核对结果读不懂".into());
    }
    let ok = err.is_none() && pb == Some(s.sent) && ps.as_deref() == Some(sha.as_str());
    let avg = if run_s > 0.0 { (s.sent as f64 / run_s).round() } else { 0.0 };
    let v = json!({
        "rate": rate, "bytes_sent": s.sent, "sha256_sent": sha, "bytes_peer": pb, "sha256_peer": ps,
        "avg_bps": avg, "err": err, "ok": ok,
    });
    (v, ok)
}

fn errs(v: &[&Result<(), String>]) -> Option<String> {
    let e: Vec<&str> = v.iter().filter_map(|r| r.as_ref().err().map(String::as_str)).collect();
    (!e.is_empty()).then(|| e.join("；"))
}

/// 拨对方，跑定速回显和定速吞吐，到 `duration` 或者 `stop` 结束；收尾按 SHA-256 核对两条字节流，写一行汇总。
pub async fn probe(o: NodeOpts, p: ProbeOpts, stop: CancellationToken) -> Result<ProbeResult, String> {
    if p.echo_every.is_zero() || p.echo_size == 0 {
        return Err("回显的间隔和每条的字节数都要大于 0".into());
    }
    if p.peer == o.cid {
        return Err("不能拨自己".into());
    }
    let params = json!({
        "peer": p.peer, "duration_s": p.duration.as_secs_f64(), "echo_every_ms": ms_f(p.echo_every),
        "echo_size": p.echo_size, "rate": p.rate,
    });
    let Value::Object(params) = params else { unreachable!("json! 的对象") };
    let mut a = Agent::start(&o, "probe", params, &stop).await?;
    let r = run_probe(&mut a, &p, &stop).await;
    a.close().await;
    r
}

async fn run_probe(a: &mut Agent, p: &ProbeOpts, stop: &CancellationToken) -> Result<ProbeResult, String> {
    if a.roster.member(&p.peer).is_none() {
        return Err(format!("{} 不在测试名册里", p.peer));
    }
    eprintln!("linkprobe: 拨 {} …", p.peer);
    let echo_ch =
        a.observe(dial(a.node.clone(), p.peer.clone(), SVC_ECHO, p.dial_wait, stop.clone(), a.out.clone()), &mut no_extra).await?;
    let sink_ch = if p.rate > 0 {
        Some(a.observe(dial(a.node.clone(), p.peer.clone(), SVC_SINK, p.dial_wait, stop.clone(), a.out.clone()), &mut no_extra).await?)
    } else {
        None
    };
    eprintln!("linkprobe: 通了，跑 {:?}（Ctrl-C 提前结束）", p.duration);
    let t_run = Instant::now();
    // halt：到点了、叫写方向停下；broken：哪条流提前出错或者被对方关了，不用等到点
    let (halt, broken) = (CancellationToken::new(), CancellationToken::new());
    let g = Guard { halt: halt.clone(), broken: broken.clone(), out: a.out.clone(), node: a.cid.clone() };
    let echo = Arc::new(Mutex::new(Echo::default()));
    let (er, ew) = tokio::io::split(echo_ch);
    let ew_t = tokio::spawn(g.clone().run("echo_writer", echo_writer(ew, echo.clone(), p.echo_every, p.echo_size, halt.clone())));
    let er_t = tokio::spawn(g.clone().run("echo_reader", echo_reader(er, echo.clone())));
    let mut aborts = vec![ew_t.abort_handle(), er_t.abort_handle()];
    let (thru, tw_t, tr_t) = match sink_ch {
        Some(ch) => {
            let st = Arc::new(Mutex::new(Thru::default()));
            let (r, w) = tokio::io::split(ch);
            let tw = tokio::spawn(g.clone().run("thru_writer", thru_writer(w, st.clone(), p.rate, halt.clone())));
            let tr = tokio::spawn(g.clone().run("thru_reader", thru_reader(r)));
            aborts.extend([tw.abort_handle(), tr.abort_handle()]);
            (Some(st), Some(tw), Some(tr))
        }
        None => (None, None, None),
    };
    let mut extra = tick_extra(echo.clone(), thru.clone());
    let end = async {
        tokio::select! {
            _ = sleep(p.duration) => "duration",
            _ = stop.cancelled() => "interrupted",
            _ = broken.cancelled() => "broken",
        }
    };
    let why = a.observe(end, &mut extra).await;
    let run_s = t_run.elapsed().as_secs_f64();
    halt.cancel();
    eprintln!("linkprobe: 收尾：等回显读完、等对方回吞吐的核对结果（最多 {:?}）", p.drain_wait);
    let drain = async move {
        let ew = join(ew_t).await;
        let er = join(er_t).await;
        let tw = match tw_t {
            Some(t) => Some(join(t).await),
            None => None,
        };
        let tr = match tr_t {
            Some(t) => Some(join(t).await),
            None => None,
        };
        (ew, er, tw, tr)
    };
    let drained = a.observe(timeout(p.drain_wait, drain), &mut extra).await;
    let timed_out = drained.is_err();
    if timed_out {
        for h in &aborts {
            h.abort();
        }
    }
    let late = || Err::<(), String>("收尾超时".into());
    let (ew, er, tw, tr) = drained.unwrap_or_else(|_| (late(), late(), Some(late()), Some(Err("收尾超时".into()))));

    let (echo_json, echo_ok) = echo_result(&*lock(&echo)?, errs(&[&ew, &er]));
    let (thru_json, thru_ok) = match (&thru, tw, tr) {
        (Some(st), Some(tw), Some(tr)) => thru_result(&*lock(st)?, p.rate, run_s, &tw, &tr),
        _ => (Value::Null, true),
    };
    a.tracker.sample(a.node.snapshot(), Instant::now(), &a.out);
    // 没跑到点的（Ctrl-C、哪条流提前出错或者被对方关了）照样核对、写汇总，但结论是没通过
    let ok = why == "duration" && echo_ok && thru_ok && !timed_out;
    let summary = json!({
        "ev": "summary", "t_ms": now_ms(), "node": a.cid, "mode": "probe", "peer": p.peer, "end": why,
        "run_s": round1(run_s), "drain_timeout": timed_out, "echo": echo_json, "thru": thru_json,
        "sessions": a.tracker.summary(), "nat": nat_json(&a.nat),
        "hub_reconnect_ms": a.hub_reconnect.last_reconnect_ms,
        "hub_reconnect_max_ms": a.hub_reconnect.max_reconnect_ms,
        "hub_reconnects": a.hub_reconnect.reconnects,
        "ok": ok,
    });
    a.out.line(&summary);
    print_probe(&summary);
    Ok(ProbeResult { ok, summary })
}

fn yes(v: &Value) -> &'static str {
    if v.as_bool() == Some(true) { "通过" } else { "没通过" }
}

fn print_probe(s: &Value) {
    let e = &s["echo"];
    eprintln!(
        "linkprobe: 回显 {} 条（{} 字节），字节流核对{}；往返 p50 {} ms、p99 {} ms、最长 {} ms{}",
        e["msgs"],
        e["bytes_sent"],
        yes(&e["ok"]),
        e["rtt_ms"]["p50"],
        e["rtt_ms"]["p99"],
        e["rtt_ms"]["max"],
        e["err"].as_str().map(|x| format!("；出错：{x}")).unwrap_or_default()
    );
    let t = &s["thru"];
    if !t.is_null() {
        eprintln!(
            "linkprobe: 吞吐（上限 {} 字节/秒）平均 {} 字节/秒、共 {} 字节，对方核对{}{}",
            t["rate"],
            t["avg_bps"],
            t["bytes_sent"],
            yes(&t["ok"]),
            t["err"].as_str().map(|x| format!("；出错：{x}")).unwrap_or_default()
        );
    }
    print_sessions(&s["sessions"]);
    let early = if s["end"] == "duration" { String::new() } else { format!("（没跑到点：{}）", s["end"].as_str().unwrap_or("?")) };
    eprintln!("linkprobe: 结论：{}{early}", yes(&s["ok"]));
}

fn print_sessions(v: &Value) {
    for x in v.as_array().into_iter().flatten() {
        let direct =
            x["direct_after_ms"].as_f64().map_or_else(|| "一直没换上直连".to_owned(), |d| format!("建会话后 {:.1} 秒换上直连", d / 1e3));
        eprintln!(
            "linkprobe: 会话 {}（{}，对端 {}{}）最后走 {}；{direct}；切换 {} 次 {}，每分钟 {}，不算路由死了的任意 60 秒里最多 {} 次；新出现的 Relay 任意 60 秒里最多 {} 条；重写字节占 {:.3}%；结束时 Relay 路由 {} 条、直连 {} 条",
            x["sess"].as_str().unwrap_or("?"),
            if x["role"] == "initiator" { "主控方" } else { "响应方" },
            x["peer"].as_str().unwrap_or("?"),
            if x["gone"].as_bool() == Some(true) { "，中途没了" } else { "" },
            x["send_route"].as_str().unwrap_or("没有"),
            x["switches_total"],
            x["switches"],
            x["switches_per_min"],
            x["nondead_max_60s"],
            x["relay_added_max_60s"],
            x["dup_ratio"].as_f64().unwrap_or(0.0) * 100.0,
            x["relay_routes_end"],
            x["quic_routes_end"],
        );
    }
}

#[cfg(test)]
mod tests;

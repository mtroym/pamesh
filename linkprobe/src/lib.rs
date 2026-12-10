//! `linkprobe`：直连打洞的真网络验收和诊断用的最小探针（开发工具，不发布），用法见各子命令的 `--help`。
//!
//! - [`roster`]：只给测试用的名册（`init` 在本地目录里建测试身份和签好的条目，`publish` 把条目发到 Hub 的名册会话）；
//! - [`serve`]：以一个测试身份上线，挂回显（`lp-echo`）和吞吐（`lp-sink`）两个服务；
//! - [`probe`]：拨对方，跑定速回显（打字那种小消息）和定速吞吐，每秒一行 JSONL（数据来自 `LinkNode::snapshot`），结束时按
//!   SHA-256 核对两条字节流不丢、不重、不乱，写一行汇总。
//! - [`ping`]：经 Link 会话对 `serve` 的回显发小包，每个回显一行（发送路由、往返时间）；`--until-direct` 换上直连就退出。
//! - [`udpcheck`]：不上线、不经 Hub，从本机一个 UDP 套接字按固定速率向几个 STUN 服务器发 Binding 请求，量每个服务器的丢包、
//!   往返时间、抖动和 `srflx`。
//!
//! 接法：`pa-e2e` 的 `SharedRoster` / `MemberSession` → `probe_bridge::ProbeRoster`（名册从 Hub 信箱同步），
//! `pa-client` 的信箱客户端 → `probe_bridge::ProbeSignaling`，`LinkHost` 用生产的默认配置（不开 `pa-link` 的
//! `test-hooks`），只填 UDP 端口和 STUN 服务器。
//!
//! 秘密（成员私钥、Hub 令牌）只在测试目录和环境变量里：不进 JSONL、不打到 stdout / stderr。不做 soak 框架、指标系统、
//! 配置文件、交互界面（以后再做全）。

pub mod net;
mod probe_bridge;
pub mod roster;
mod run;
mod stat;
mod track;
mod udpcheck;

/// 当前 `linkprobe` 构建版本号（优先采用非空编译期 `PA_BUILD_VERSION`，否则回退 `CARGO_PKG_VERSION`）。
pub const VERSION: &str = pa_updater::build_version!();

pub use net::{
    HubReconnectTracker, IfClass, classify_if, pick_bind_if, resolve_bind_if, resolve_bind_if_with_allowlist, validate_corp_if_allowlist,
};
#[doc(hidden)]
pub use run::HostTweak;
pub use run::{MIN_PING_INTERVAL, NodeOpts, PingOpts, PingResult, ProbeOpts, ProbeResult, ping, probe, serve};
pub use udpcheck::{
    DEFAULT_TIMEOUT, MAX_DURATION, MAX_RATE, MAX_SIZE, MAX_TIMEOUT, PA_HUB_STUN_RATE, UdpCheckOpts, UdpCheckResult, parse_per_sec, udpcheck,
};

use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use pa_client::conn::ConnConfig;
use pa_client::{Path, Token};
use serde_json::Value;

/// 怎么连 Hub：路径（`name=wss://host/hub[@IP]`，可以几条，`pa-client` 多路择优）和令牌。令牌的 `Debug` 打成 `***`。
#[derive(Clone, Debug)]
pub struct HubOpts {
    pub paths: Vec<Path>,
    pub token: Token,
    /// Hub 的 `--hub-id`：给了就用测试成员自己的私钥做成员认证（`docs/specs/hub-protocol.md` §2 第 7 步，信箱和 Relay 都带）；不给只用令牌
    pub hub_id: Option<String>,
}

impl HubOpts {
    /// 信箱客户端的连接层参数：线上的默认值（心跳 25 秒……），只换路径和令牌。
    pub fn conn(&self) -> ConnConfig {
        ConnConfig { paths: self.paths.clone(), token: self.token.clone(), ..ConnConfig::default() }
    }
}

/// JSONL 写到哪儿（stdout 或者追加写一个文件）。每行写完就 flush，进程被杀也不丢已经写的行。
#[derive(Clone)]
pub struct Out(Arc<Mutex<Box<dyn Write + Send>>>);

impl Out {
    pub fn stdout() -> Out {
        Out(Arc::new(Mutex::new(Box::new(std::io::stdout()))))
    }

    /// 追加写：同一个文件跑几次，靠每次开头的 `"ev":"start"` 行分开。
    pub fn append(path: &std::path::Path) -> std::io::Result<Out> {
        let f = std::fs::OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Out(Arc::new(Mutex::new(Box::new(f)))))
    }

    /// 不写任何地方（`ping`、`udpcheck` 没给 `--out` 时：它们的人看的表格走 stdout，JSONL 只在 `--out` 时写）。
    pub fn none() -> Out {
        Out(Arc::new(Mutex::new(Box::new(std::io::sink()))))
    }

    pub fn line(&self, v: &Value) {
        let mut s = v.to_string();
        s.push('\n');
        let Ok(mut g) = self.0.lock() else {
            eprintln!("linkprobe: JSONL 输出锁已中毒");
            return;
        };
        if let Err(e) = g.write_all(s.as_bytes()).and_then(|_| g.flush()) {
            eprintln!("linkprobe: JSONL 写不进去：{e}");
        }
    }
}

/// 墙上时间（毫秒），JSONL 每行带一个，和故障注入时记下的时刻对得上。
pub fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

/// `--stun` 的默认值：`stun.cloudflare.com` 的两个真实地址（IPv4、IPv6），和 `pa-gate` 的
/// `DEFAULT_LINK_STUN_SPECS`（即 `pa-proto` 的默认列表）、`pa-link` 的内置兜底一致。直接写 IP：开着 VPN 或者 fake-ip 的代理时，域名会被解析成假地址。
/// 按目的地换出口的网络里，单个服务器查到的映射不一定是发往对端的那个，这时用 `--stun` 再加一个
/// 自建的 STUN（比如 Hub 上 `pa-hub --stun-listen` 开的那个）。
pub const DEFAULT_STUN: &str = "162.159.207.0:3478,[2606:4700:49::]:3478";

/// 解析 STUN 服务器：逗号分隔的几个 `host:port`，每一个解析出 IPv4、IPv6 各取一个，合起来按顺序去重（IPv4-mapped
/// 还原成 IPv4 再比）。`none` 或空的就不查 `srflx`；某一个解析失败就跳过它、打一行提示，别的照用。解析结果像 fake-ip
/// （[`fake_ip`]）的，在 stderr 上警告一行（照常用）。
pub async fn resolve_stun(spec: &str) -> Vec<SocketAddr> {
    let spec = spec.trim();
    if spec.is_empty() || spec == "none" {
        return Vec::new();
    }
    let mut out: Vec<SocketAddr> = Vec::new();
    for item in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        for a in resolve_one(item).await {
            let a = SocketAddr::new(a.ip().to_canonical(), a.port());
            if !out.contains(&a) {
                out.push(a);
            }
        }
    }
    out
}

/// 一个 STUN 服务器：IPv4、IPv6 各取一个。
async fn resolve_one(spec: &str) -> Vec<SocketAddr> {
    match tokio::net::lookup_host(spec).await {
        Ok(it) => {
            let all: Vec<SocketAddr> = it.collect();
            let v4 = all.iter().find(|a| a.is_ipv4());
            let v6 = all.iter().find(|a| a.is_ipv6());
            let out: Vec<SocketAddr> = v4.into_iter().chain(v6).copied().collect();
            if let Some(f) = out.iter().find(|a| fake_ip(a.ip())) {
                eprintln!(
                    "linkprobe: STUN 服务器 {spec} 解析成了 {f}（在 198.18.0.0/15 里），像是代理的 fake-ip DNS：查到的 srflx 会是代理出口\
                     （或者查不到），用 --stun <IP>:3478 直接给真实地址（dig @1.1.1.1 stun.cloudflare.com 查）"
                );
            }
            out
        }
        Err(e) => {
            eprintln!("linkprobe: STUN 服务器 {spec} 解析不了（{e}），不查它");
            Vec::new()
        }
    }
}

/// 去掉会被 `pa-link` 发送路径过滤（[`pa_link::direct::filter::Filter::allows`]）挡掉的 STUN 服务器
/// （本机网卡地址、网段广播、CGN `100.64/10`、端口 `< 1024`、未放开时的回环/未指定/组播/链路本地等；
/// 发往这些地址的请求会被静默拦下，留在列表里只会每次尝试白等满 2 秒）。返回（保留的，去掉的）。
pub fn strip_unusable_stun(stun: &[SocketAddr], f: &pa_link::direct::filter::Filter) -> (Vec<SocketAddr>, Vec<SocketAddr>) {
    stun.iter().copied().partition(|a| f.allows(*a))
}

/// 像不像 fake-ip DNS 给的地址：Clash、Surge 这类代理的 fake-ip 常用 `198.18.0.0/15`（RFC 2544 的测试段，公网上
/// 没有这个段）。只认这一段：别的代理用的段（比如有的企业代理用的 `30.x`）认不出来，是已知限制。
pub fn fake_ip(ip: IpAddr) -> bool {
    matches!(ip.to_canonical(), IpAddr::V4(v4) if pa_netenv::is_fake_ip_v4(v4))
}

/// 吞吐的速率：字节 / 秒，可以带 `k` / `m` 后缀（KiB / MiB）。`0` = 不跑吞吐。
pub fn parse_rate(s: &str) -> Result<u64, String> {
    let t = s.trim().to_ascii_lowercase();
    let (num, mul) = match t.as_bytes().last() {
        Some(b'k') => (&t[..t.len() - 1], 1u64 << 10),
        Some(b'm') => (&t[..t.len() - 1], 1u64 << 20),
        _ => (&t[..], 1),
    };
    num.parse::<u64>().ok().and_then(|n| n.checked_mul(mul)).ok_or_else(|| format!("速率要写成字节 / 秒，比如 65536、64k、1m：{s:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pa_link::IfAddr;

    fn ifa(name: &str, ip: &str) -> IfAddr {
        let ip: IpAddr = ip.parse().unwrap();
        IfAddr {
            ifname: name.into(),
            index: 7,
            ip,
            prefix_len: if ip.is_ipv4() { 24 } else { 64 },
            up: true,
            running: true,
            loopback: ip.is_loopback(),
            point_to_point: name.starts_with("utun"),
            v6: None,
        }
    }

    #[test]
    fn bind_if_auto_picks_the_only_usable_one() {
        // 一台 Mac 开着 TUN 模式的代理时的样子：Wi-Fi 在 en1；en0 是没插线的以太网口（只有链路本地 IPv6）；
        // utun4 是 TUN（fake-ip 段的地址）；bridge100 是共享网络；awdl0 只有链路本地；lo0 回环
        let home = vec![
            ifa("lo0", "127.0.0.1"),
            ifa("lo0", "::1"),
            ifa("en0", "fe80::1"),
            ifa("en1", "fe80::2"),
            ifa("en1", "192.168.1.173"),
            ifa("en1", "2001:db8:1::173"),
            ifa("awdl0", "fe80::3"),
            ifa("utun4", "198.18.0.1"),
            ifa("bridge100", "192.168.2.1"),
            ifa("br-1a2b", "172.18.0.1"),
        ];
        assert_eq!(pick_bind_if(&home), Ok("en1".to_owned()));
        // 只有一块网卡，但它只有 169.254（DHCP 没拿到）或者全局 IPv6：没有能用的 IPv4，一块都没有
        assert!(pick_bind_if(&[ifa("en0", "169.254.7.7"), ifa("en0", "2001:db8::5"), ifa("utun4", "198.18.0.1")]).is_err());
        // 网卡没起来（RUNNING 没了，比如网线拔了但还留着静态地址）：不算
        let mut down = ifa("en0", "192.168.1.5");
        down.running = false;
        assert!(pick_bind_if(&[down.clone()]).is_err());
        down.running = true;
        down.up = false;
        assert!(pick_bind_if(&[down]).is_err());
        // 零块：只有 VPN、网桥、回环
        let e = pick_bind_if(&[ifa("utun4", "198.18.0.1"), ifa("bridge0", "10.0.0.1"), ifa("lo0", "127.0.0.1")]).unwrap_err();
        assert!(e.contains("没找到"), "{e}");
        // 多块：有线、Wi-Fi 都有 IPv4，挑不出来，报出两个名字让用户明给
        let e = pick_bind_if(&[ifa("en0", "192.168.1.5"), ifa("en0", "192.168.1.6"), ifa("en7", "10.0.0.9")]).unwrap_err();
        assert!(e.contains("2 块") && e.contains("en0") && e.contains("en7"), "{e}");
        // 明给的名字、不给、空的原样
        assert_eq!(resolve_bind_if(None), Ok(None));
        assert_eq!(resolve_bind_if(Some("  ")), Ok(None));
        assert_eq!(resolve_bind_if(Some("en1")), Ok(Some("en1".to_owned())));
    }

    #[tokio::test]
    async fn stun_list() {
        // 默认值：Cloudflare 的 IPv4、IPv6，都是 IP、不查 DNS，按顺序；和 pa-proto 的默认列表一致
        let d = resolve_stun(DEFAULT_STUN).await;
        let want: Vec<SocketAddr> = ["162.159.207.0:3478", "[2606:4700:49::]:3478"].iter().map(|a| a.parse().unwrap()).collect();
        assert_eq!(d, want);
        assert_eq!(DEFAULT_STUN, pa_gate::DEFAULT_LINK_STUN_SPECS.join(","));
        // 合起来去重（IPv4-mapped 的写法也算一样）；空项、首尾空白不算
        let d = resolve_stun(" 192.0.2.1:3478 , [::ffff:192.0.2.1]:3478,,[2001:db8::1]:3478,192.0.2.1:3478 ").await;
        assert_eq!(d, vec!["192.0.2.1:3478".parse::<SocketAddr>().unwrap(), "[2001:db8::1]:3478".parse().unwrap()]);
        // 解析不了的那一项跳过，别的照用
        let d = resolve_stun("not a host,192.0.2.7:3478").await;
        assert_eq!(d, vec!["192.0.2.7:3478".parse::<SocketAddr>().unwrap()]);
        // none、空的：不查
        for s in ["none", " none ", "", " "] {
            assert!(resolve_stun(s).await.is_empty(), "{s:?}");
        }
    }

    #[test]
    fn fake_ip_range() {
        // TUN 模式代理的 fake-ip：DNS 198.18.0.2，stun.cloudflare.com → 198.18.1.35，Hub 域名 → 198.18.1.190
        for a in ["198.18.0.2", "198.18.1.35", "198.18.1.190", "198.19.255.255", "198.18.0.0", "::ffff:198.18.1.35"] {
            assert!(fake_ip(a.parse().unwrap()), "{a}");
        }
        // 真实地址、企业代理的段（认不出来，是已知限制）、紧挨着 /15 两边的
        for a in ["162.159.207.0", "30.1.2.3", "198.17.255.255", "198.20.0.0", "199.18.0.1", "2001:db8::1"] {
            assert!(!fake_ip(a.parse().unwrap()), "{a}");
        }
    }

    #[test]
    fn rate() {
        assert_eq!(parse_rate("65536"), Ok(65536));
        assert_eq!(parse_rate("64k"), Ok(64 << 10));
        assert_eq!(parse_rate("2M"), Ok(2 << 20));
        assert_eq!(parse_rate("0"), Ok(0));
        assert!(parse_rate("").is_err());
        assert!(parse_rate("k").is_err());
        assert!(parse_rate("1.5m").is_err());
    }

    /// `Out::line` 每行 JSONL 必须拼完后一次 `write` 写出，
    /// 避免无缓冲文件或 stdout/stderr 合并时一行被拆成几十段穿插。
    #[test]
    fn out_line_writes_each_json_in_one_call() {
        #[derive(Default)]
        struct Spy {
            writes: usize,
            flushes: usize,
            buf: Vec<u8>,
        }
        impl Write for Spy {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.writes += 1;
                self.buf.extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                self.flushes += 1;
                Ok(())
            }
        }
        let spy = Arc::new(Mutex::new(Spy::default()));
        struct Wrap(Arc<Mutex<Spy>>);
        impl Write for Wrap {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().write(b)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                self.0.lock().unwrap().flush()
            }
        }
        let out = Out(Arc::new(Mutex::new(Box::new(Wrap(spy.clone())))));
        let row = serde_json::json!({
            "ev": "route", "t_ms": 1_700_000_000_000u64, "sess": "01020304",
            "from": "relay", "to": "quic", "why": "better", "switches": {"better": 1},
        });
        out.line(&row);
        let g = spy.lock().unwrap();
        assert_eq!(g.writes, 1, "一行 JSONL 应只调 1 次 write，实际 {} 次", g.writes);
        assert_eq!(g.flushes, 1);
        assert!(g.buf.ends_with(b"\n"));
        let parsed: Value = serde_json::from_slice(&g.buf[..g.buf.len() - 1]).unwrap();
        assert_eq!(parsed, row);
    }
}

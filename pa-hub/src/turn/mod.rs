//! TURN 服务端（RFC 8656 + `docs/specs/hub-protocol.md` §8，默认不开；`--turn-listen`）：媒体中继。
//!
//! 结构：`server.rs`（sans-IO 核心）、`rate.rs`（限速与统计计数及 `MemberChecker`）、`net.rs`（UDP/TCP 套接字层与有界收包保护）、
//! `msg.rs`（编解码，零 `.to_canonical()`）、`frame.rs`（TCP 分帧）、`auth.rs`（`<exp>:<net_id>.<fpr>`、`MAX_TTL = 600s`、NONCE）、`peer.rs`（黑名单）。

mod auth;
mod frame;
mod msg;
mod net;
mod peer;
mod rate;
mod server;
#[cfg(test)]
mod tests;

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

pub(crate) use auth::parse_par2_member;
pub(crate) use net::open_with_checker;
pub(crate) use rate::{MemberChecker, MemberStatus};

use crate::stun;

/// 每个成员最多几个并发分配。
pub(crate) const USER_QUOTA: u32 = 20;
/// 全局最多几个分配。
pub(crate) const TOTAL_QUOTA: u32 = 60;
/// `--turn-total-quota` 上限。
pub(crate) const MAX_ALLOCS: u32 = 64;
/// 每分配每方向每秒最大字节（~5 Mbps）。
pub(crate) const MAX_BPS: u32 = 625_000;
/// 每成员每秒最大字节（~5 Mbps）。
pub(crate) const USER_BPS: u32 = 625_000;
/// 全局每秒最大字节（~10 Mbps）。
pub(crate) const BPS_CAPACITY: u32 = 1_250_000;
/// 分配最长生存期（秒；受 `al.expires <= al.exp` 约束）。
pub(crate) const MAX_LIFETIME: u32 = 3600;
pub(crate) const MAX_LISTEN: usize = 4;
pub(crate) const MAX_PORT_RANGE: usize = 1024;
pub(crate) const TCP_MAX: usize = 16;
pub(crate) const TCP_PER_SRC: usize = 4;
pub(crate) const MAX_REALM: usize = 32;
pub(crate) const LIMITS: stun::Limits = stun::Limits { rate: 20, burst: 40, global_rate: 1000, global_burst: 1000, sources: 1024 };

pub(crate) const KERNEL_BYTES: usize = MAX_ALLOCS as usize * 2 * (net::RELAY_RCVBUF + net::RELAY_SNDBUF)
    + MAX_LISTEN * 2 * 2 * net::LISTEN_BUF
    + TCP_MAX * 2 * 2 * crate::SOCK_BUF as usize;
pub(crate) const USER_BYTES: usize = HEAP_BOUND
    + TCP_MAX * (net::TCP_QUEUE * frame::MAX_FRAME + net::TCP_CTL_QUEUE * net::MAX_CTL_FRAME + frame::MAX_FRAME + 4096)
    + MAX_ALLOCS as usize * (msg::MAX_DATA + 1 + net::PERM_SNAP_BYTES)
    + MAX_LISTEN * (msg::MAX_MSG + 1);
pub(crate) const HEAP_BOUND: usize = 512 << 10;

const _: () = assert!(KERNEL_BYTES <= 9 << 20, "TURN 的内核缓冲上界超过 9 MiB");
const _: () = assert!(USER_BYTES <= 2 << 20, "TURN 的用户态上界超过 2 MiB");
const _: () = assert!(
    server::unauth_table_bytes(LIMITS.sources) + server::unauth_table_bytes(server::FAIL_SOURCES) <= HEAP_BOUND / 2,
    "TURN 的限速来源表太大"
);

#[derive(clap::Args, Clone, Debug, Default)]
pub(crate) struct TurnArgs {
    #[arg(id = "turn-listen", long = "turn-listen", value_name = "IP:端口")]
    pub(crate) listen: Vec<String>,
    #[arg(id = "turn-relay-ports", long = "turn-relay-ports", default_value = "49160-49259")]
    pub(crate) relay_ports: String,
    #[arg(id = "turn-public-ip", long = "turn-public-ip", default_value = "")]
    pub(crate) public_ip: String,
    #[arg(id = "turn-realm", long = "turn-realm", default_value = "pa-hub")]
    pub(crate) realm: String,
    #[arg(id = "turn-secret-file", long = "turn-secret-file", default_value = "")]
    pub(crate) secret_file: String,
    #[arg(id = "turn-user-quota", long = "turn-user-quota", default_value_t = USER_QUOTA)]
    pub(crate) user_quota: u32,
    #[arg(id = "turn-total-quota", long = "turn-total-quota", default_value_t = TOTAL_QUOTA)]
    pub(crate) total_quota: u32,
    #[arg(id = "turn-max-bps", long = "turn-max-bps", default_value_t = MAX_BPS)]
    pub(crate) max_bps: u32,
    #[arg(id = "turn-user-bps", long = "turn-user-bps", default_value_t = USER_BPS)]
    pub(crate) user_bps: u32,
    #[arg(id = "turn-bps-capacity", long = "turn-bps-capacity", default_value_t = BPS_CAPACITY)]
    pub(crate) bps_capacity: u32,
    #[arg(id = "turn-max-lifetime", long = "turn-max-lifetime", default_value_t = MAX_LIFETIME)]
    pub(crate) max_lifetime: u32,
}

pub(crate) struct Config {
    pub(crate) listen: Vec<SocketAddrV4>,
    pub(crate) core: server::Cfg,
    pub(crate) secret: auth::Secret,
}

fn parse_ports(s: &str) -> Result<(u16, u16), String> {
    let bad = || format!("--turn-relay-ports：{s:?} 不是「起-止」（如 49160-49259）");
    let (a, b) = s.trim().split_once('-').ok_or_else(bad)?;
    let (lo, hi): (u16, u16) = (a.trim().parse().map_err(|_| bad())?, b.trim().parse().map_err(|_| bad())?);
    if lo < 1024 || lo > hi {
        return Err(format!("--turn-relay-ports：{s:?} 要在 1024–65535 之间、起不大于止"));
    }
    if (hi - lo) as usize + 1 > MAX_PORT_RANGE {
        return Err(format!("--turn-relay-ports：最多 {MAX_PORT_RANGE} 个端口"));
    }
    Ok((lo, hi))
}

impl TurnArgs {
    pub(crate) fn config(&self) -> Result<Option<Config>, String> {
        let mut listen: Vec<SocketAddrV4> = Vec::new();
        for p in self.listen.iter().flat_map(|s| s.split(',')).map(str::trim).filter(|p| !p.is_empty()) {
            let a: SocketAddr = p.parse().map_err(|_| format!("--turn-listen：{p:?} 不是「IPv4:端口」"))?;
            let SocketAddr::V4(a) = a else { return Err(format!("--turn-listen：{p:?} 当前只收 IPv4")) };
            if listen.contains(&a) {
                return Err(format!("--turn-listen：{a} 写了两次"));
            }
            listen.push(a);
        }
        if listen.is_empty() {
            return Ok(None);
        }
        if listen.len() > MAX_LISTEN {
            return Err(format!("--turn-listen：最多 {MAX_LISTEN} 个地址"));
        }
        let ports = parse_ports(&self.relay_ports)?;
        if let Some(a) = listen.iter().find(|a| (ports.0..=ports.1).contains(&a.port())) {
            return Err(format!("--turn-listen：{a} 的端口在中继端口段里"));
        }
        let public_ip: Ipv4Addr = self
            .public_ip
            .trim()
            .parse()
            .map_err(|_| format!("--turn-public-ip：{:?} 不是 IPv4 地址（开 TURN 时必填）", self.public_ip))?;
        if public_ip.is_unspecified() || public_ip.is_multicast() || public_ip.is_broadcast() {
            return Err(format!("--turn-public-ip：{public_ip} 不能当中继地址"));
        }
        let r = &self.realm;
        if r.is_empty() || r.len() > MAX_REALM || !r.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')) {
            return Err(format!("--turn-realm：{r:?} 要是 1–{MAX_REALM} 个 A-Za-z0-9._-"));
        }
        let range = (ports.1 - ports.0) as u32 + 1;
        if self.total_quota == 0 || self.total_quota > MAX_ALLOCS || self.total_quota > range {
            return Err(format!("--turn-total-quota：要在 1 到 min({MAX_ALLOCS}, 中继端口数 {range}) 之间"));
        }
        if self.user_quota == 0 || self.user_quota > self.total_quota {
            return Err("--turn-user-quota：要在 1 到 --turn-total-quota 之间".into());
        }
        let min_bps = 2 * msg::MAX_DATA as u32;
        if self.max_bps < min_bps || self.user_bps < min_bps || self.bps_capacity < min_bps {
            return Err(format!("--turn-max-bps、--turn-user-bps、--turn-bps-capacity：至少 {min_bps}（字节每秒）"));
        }
        if !(server::DEFAULT_LIFETIME..=86400).contains(&self.max_lifetime) {
            return Err(format!("--turn-max-lifetime：要在 {}–86400 秒之间", server::DEFAULT_LIFETIME));
        }
        if self.secret_file.is_empty() {
            return Err("--turn-secret-file：开 TURN 时必填".into());
        }
        let secret = auth::read_secret(&self.secret_file)?;
        let core = server::Cfg {
            realm: r.clone(),
            policy: peer::Policy { public_ip, ports },
            user_quota: self.user_quota,
            total_quota: self.total_quota,
            max_bps: self.max_bps,
            user_bps: self.user_bps,
            bps_capacity: self.bps_capacity,
            max_lifetime: self.max_lifetime,
            lim: LIMITS,
            tcp_max: TCP_MAX,
            tcp_per_src: TCP_PER_SRC,
            nonce_life: auth::NONCE_LIFE,
            cred_max_ttl: auth::MAX_TTL,
        };
        Ok(Some(Config { listen, core, secret }))
    }
}

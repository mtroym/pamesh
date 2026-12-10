//! STUN 应答（RFC 8489 的 Binding，UDP；`--stun-listen`）：告诉客户端我们看到的它的公网地址（`XOR-MAPPED-ADDRESS`），
//! 给 Link（以及别的 WebRTC 客户端）查 `srflx` 用。
//!
//! 为什么 Hub 要自己开一个：按目的地选出口 IP 的网络（有的企业网络就是这样）里，问第三方公共 STUN（比如 Cloudflare 的）
//! 拿到的出口，和发往对端、发往 Hub 走的出口不一样，报出去的 srflx 是错的，打洞一直停在 ICE checking。问和 Hub 同一台机器
//! 的 STUN，拿到的就是往 Hub 那个方向真正走的出口。所以成员的默认 STUN 链把名册里 Hub 自带的 STUN 排在第一位。
//!
//! 只回格式正确的 Binding 请求（`parse_request`），回 Binding 成功（`XOR-MAPPED-ADDRESS` + `FINGERPRINT`，`encode_success`）。
//! 别的一律静默丢掉、不回错误：indication、别的方法、回应、没有 magic cookie 的 RFC 3489 请求、长度不对、属性越界、
//! `FINGERPRINT` 不对的、比 `MAX_REQ` 大的、垃圾。不认识的属性（包括「必须理解」的那类）不看：RFC 8489 §6.3.1 要回 420，
//! 我们不回错误；照常回地址对客户端无害（地址就是它自己的来源），丢掉反而会让带了这类属性的客户端白等超时。
//!
//! 防滥用（UDP 的来源能伪造，回应会打到被伪造的地址上，所以要限回应的量和大小，也要限收包的速率）：
//! - 放大倍数：请求至少 20 字节（一个头）；回应 IPv4 40 字节、IPv6 52 字节（`MAX_RESP`），STUN 层面最多 2 倍 / 2.6 倍，
//!   算上 IP 和 UDP 头（28 / 48 字节）是 68 / 48 ≈ 1.42 倍、100 / 68 ≈ 1.47 倍；一个请求最多一个回应，别的包不回。
//!   回应里不带 `SOFTWARE` 之类可有可无的属性，不让它变大；
//! - 每个地址族各有一份限速表和全局额度（`Shared::for_families`）：IPv4、IPv6 互不挤占，只开 IPv4 时根本不分配 IPv6
//!   的表。按来源限速（`Limits::PROD`）：令牌桶每秒 20 个、容量 40 个（IPv4 按整个地址，IPv6 先按 /64）；IPv6 在 /64 之外
//!   再按 /48 合计一层（`V6_NET48_RATE` 每秒 40 个、容量 80 个，表最多 `MAX_NET48` 个），一个 /48 里凑几百上千个 /64 也只能
//!   拿到 40/s、占不光全局额度和 /64 来源表。格式不对的包不进表、不扣令牌（反正不回）；
//! - 来源表有上限（`MAX_SOURCES` / `MAX_NET48` 个，满表的内存见 `table_bytes`、`net48_table_bytes`，编译期查）。满了先清掉
//!   令牌已经回满的项（等价于新来的，清掉不丢状态），最多每秒清一次；还是满的就不回新来源（`full`），表里已有的照常回；
//! - 全局（每个地址族各自一份）：令牌桶每秒 1000 个、容量 1000 个（任意一秒最多约 2000 个回应），按来源限速之后再扣。伪造大量
//!   来源的人能用光同族的全局额度，那时这一族拿不到回应，退回别的 STUN（客户端一般还配着别的公共 STUN）；单族回应流量封顶
//!   约 100 KB/s；
//! - 每个监听一个收包速率上限（`RecvGate`）：令牌桶每秒 `RECV_RATE`（20000）个、容量 `RECV_BURST`（2000）个；正常突发
//!   2000 个包以内零等待，被灌包用光桶时丢掉当前这个包、按批睡到攒回 `RECV_BATCH`（500）个令牌（25 毫秒）再接着收，期间多出来
//!   的包在 32 KiB 的 `SO_RCVBUF` 里由内核直接丢掉，不逐包系统调用和解析抢 Hub 的 CPU（取舍：闸门在解析之前、按监听统计，单个
//!   真实来源不用伪造地址只要发过 2 万包/秒、约 8 Mbit/s 也能触发，洪泛期间正常请求也和洪泛包一起在内核队列里丢包、退回同时问的
//!   Cloudflare STUN，换同进程的 `/hub` 和 `/relay` 不被抢 CPU）；
//! - 不按请求打日志：只有计数，每 `REPORT_EVERY` 记一行事件 `stun`（那段时间里的增量，含 `throttled`，没有变化就不记），停机时
//!   把剩下的记掉。
//!
//! 回包的来源地址（Linux）：监听通配地址（`0.0.0.0`、`[::]`）时，内核按路由给回包挑来源地址，机器上同一族有几个地址时
//! 可能不是客户端问的那个。RFC 8489 只要求客户端按事务 ID 对上，但 pa-link 的 `Query` 和 Chrome 还核对
//! 来源，来源不对的当成别人的包丢掉（实测过 Chrome：问 127.0.0.2、回包从 127.0.0.1 来，5 秒拿不到 srflx）。
//! 所以收包时取请求的目的地址（`IP_PKTINFO`、`IPV6_RECVPKTINFO`），回包时用它当来源（`pkt`）。别的系统上没做，
//! 照内核挑的发（线上和单测机都是 Linux）。
//!
//! IPv6 的套接字设了 `IPV6_V6ONLY`：`[::]:3478` 不收 IPv4，IPv4 要另开 `0.0.0.0:3478`（两个能绑同一个端口）。
//! 这样 IPv4 客户端拿到的 `XOR-MAPPED-ADDRESS` 一定是 IPv4 族；编码时也先把 IPv4-mapped 还原成 IPv4，双保险。

#![cfg_attr(not(feature = "stun"), allow(dead_code))]

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pa_proto::stun::{self, AttrIter, BINDING_REQUEST, HEADER_LEN as HEADER, ParseError};
pub(crate) use pa_proto::stun::{MAX_RESP, TxId};
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;

use crate::events::Events;
use crate::fields;

/// 请求最长多少字节（整个数据报）。548 = 576（IPv4 保证能重组的最小长度）减去 IP 头 20、UDP 头 8；客户端的 Binding 请求
/// 通常只有 20–28 字节。更长的丢掉。
pub(crate) const MAX_REQ: usize = 548;
// 放大倍数（见模块文档）：回应最多是最短请求的 2.6 倍。加属性之前先看这里
const _: () = assert!(MAX_RESP == 52 && MAX_RESP * 10 <= HEADER * 26, "STUN 回应变大了：先改模块文档里的放大倍数");

/// 请求为什么不回（单测核对用；线上只记一个 `bad` 计数）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Bad {
    /// 不到 20 字节
    Short,
    /// 超过 `MAX_REQ`
    TooBig,
    /// 首字节最高两位不是 0（不是 STUN，RFC 8489 §5）
    NotStun,
    /// 不是 Binding 请求：indication、回应、别的方法
    Type(u16),
    /// 没有 magic cookie（RFC 3489 的老请求，或者垃圾）
    Cookie,
    /// 头里的长度不是 4 的倍数，或者加 20 不等于数据报的长度
    Length,
    /// 属性的长度越界
    Attr,
    /// `FINGERPRINT` 不对、长度不对，或者不是最后一个属性
    Fingerprint,
}

fn map_err(e: ParseError) -> Bad {
    match e {
        ParseError::Short => Bad::Short,
        ParseError::TooBig => Bad::TooBig,
        ParseError::NotStun => Bad::NotStun,
        ParseError::Cookie => Bad::Cookie,
        ParseError::Length => Bad::Length,
        ParseError::TruncatedAttr | ParseError::TooManyAttrs => Bad::Attr,
        ParseError::BadFingerprint => Bad::Fingerprint,
    }
}

/// 是格式正确的 Binding 请求就返回事务 ID。复用 `pa_proto::stun::AttrIter`：属性只查边界和 `FINGERPRINT`
/// （有就验，必须是最后一个），别的不看。
///
/// 不许 panic：一个包就能打到这里，panic 了这个监听的收发循环就退出了。
pub(crate) fn parse_request(d: &[u8]) -> Result<TxId, Bad> {
    let (hdr, it) = AttrIter::new(d, MAX_REQ, usize::MAX).map_err(map_err)?;
    if hdr.typ != BINDING_REQUEST {
        return Err(Bad::Type(hdr.typ));
    }
    for item in it {
        item.map_err(map_err)?;
    }
    Ok(hdr.txid)
}

/// 把 Binding 成功回应写进 `out`，返回长度（IPv4 40、IPv6 52）：`XOR-MAPPED-ADDRESS`（`to` 显式 `.to_canonical()` 还原
/// IPv4-mapped 成 IPv4，RFC 8489 §14.2）、`FINGERPRINT`。
pub(crate) fn encode_success(txid: &TxId, to: SocketAddr, out: &mut [u8; MAX_RESP]) -> usize {
    let canonical = SocketAddr::new(to.ip().to_canonical(), to.port());
    stun::encode_binding_success(txid, canonical, out)
}

// —— 限速 ——

/// 来源表最多多少个来源。表按它的两倍分配（`TABLE_CAP`，8192 个桶），一次分配好、以后不再分配：项数永远不超过容量的
/// 一半，清表（`retain`）留下的墓碑在再填时由 hashbrown 原地整理。原来按 3584 分配（4096 个桶的 7/8），
/// 快满的表上删除多半留墓碑，清过一次再填就扩成两倍（峰值约 396 KiB）。满表的内存见 `table_bytes`。
pub(crate) const MAX_SOURCES: usize = 3584;
/// 来源表按多少项分配（`HashMap::with_capacity`）：`MAX_SOURCES` 的两倍，见上。
const TABLE_CAP: usize = 2 * MAX_SOURCES;
/// 来源表满了，最多隔多久清一次令牌回满的来源（被伪造来源灌满时不每个包都扫一遍表）。
const SWEEP_EVERY_MS: u64 = 1000;

/// 限速的参数。线上 `Limits::PROD`，单测用小的。
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    /// 每个来源每秒补多少个令牌、最多攒多少个
    pub rate: u32,
    pub burst: u32,
    /// 全局每秒补多少个、最多攒多少个
    pub global_rate: u32,
    pub global_burst: u32,
    /// 来源表最多多少个来源
    pub sources: usize,
}

impl Limits {
    pub(crate) const PROD: Limits = Limits { rate: 20, burst: 40, global_rate: 1000, global_burst: 1000, sources: MAX_SOURCES };
}

/// 一个令牌桶：令牌数和上次补的时刻（离 `Limiter::epoch` 的毫秒数）。来源表一项 `(u128, Bucket)` 32 字节。
#[derive(Clone, Copy, Debug)]
struct Bucket {
    tokens: f64,
    at: u64,
}

impl Bucket {
    fn full(burst: u32, now: u64) -> Bucket {
        Bucket { tokens: burst as f64, at: now }
    }

    /// 补到 `now`（不超过 `burst`）
    fn refill(&mut self, now: u64, rate: u32, burst: u32) {
        let dt = now.saturating_sub(self.at) as f64 / 1000.0;
        self.tokens = (self.tokens + dt * rate as f64).min(burst as f64);
        self.at = self.at.max(now);
    }

    /// 补好以后扣一个；不够一个就不扣、返回假
    fn take(&mut self, now: u64, rate: u32, burst: u32) -> bool {
        self.refill(now, rate, burst);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// 到 `now` 已经回满了（和新来的没有区别，可以清掉）
    fn idle(&self, now: u64, rate: u32, burst: u32) -> bool {
        let mut b = *self;
        b.refill(now, rate, burst);
        b.tokens >= burst as f64
    }
}

/// IPv6 按 /48 合计的令牌桶：一个 /48 里有 65536 个 /64，不用伪造来源就能凑出几千个 /64；给每个 /48 定在单个 /64 的
/// 两倍（每秒 40 个、容量 80 个），家庭或企业网络同一个 /48 下几个子网同时做 ICE 够用，一个 /48 灌包也吃不光全局的 1000/s。
pub(crate) const V6_NET48_RATE: u32 = 40;
pub(crate) const V6_NET48_BURST: u32 = 80;
/// IPv6 `/48` 表最多多少个前缀；同样按两倍容量一次分配好（`NET48_TABLE_CAP`）。
pub(crate) const MAX_NET48: usize = MAX_SOURCES;
const NET48_TABLE_CAP: usize = 2 * MAX_NET48;

/// 每个监听每秒最多收并解析多少个包、允许多少突发。容量用完以后按批睡到攒回 `RECV_BATCH` 个令牌（线上 500 / 20000 = 25 毫秒），
/// 不每 50 微秒醒一次；期间来的包排在 `SOCK_BUF` 里，满了由内核直接丢。
pub(crate) const RECV_RATE: u32 = 20_000;
pub(crate) const RECV_BURST: u32 = 2_000;
pub(crate) const RECV_BATCH: u32 = 500;

/// `with_capacity(cap)` 的来源表占多少内存（hashbrown：桶数 × (一项 32 字节 + 1 个控制字节) + 16 个控制字节）。线上按
/// `TABLE_CAP` 分配：8192 × 33 + 16 = 270352 字节，约 264 KiB（计入内存预算），以后不再分配（`table_does_not_grow_after_sweeps`）。
pub(crate) const fn table_bytes(cap: usize) -> usize {
    let buckets = if cap < 4 {
        4
    } else if cap < 8 {
        8
    } else {
        (cap * 8 / 7).next_power_of_two()
    };
    buckets * (32 + 1) + 16
}

/// IPv6 `/48` 表占多少内存：一项 `(u64, Bucket)` 是 24 字节，线上按 `NET48_TABLE_CAP` 分配：8192 × 25 + 16 = 204816 字节，约 200 KiB。
pub(crate) const fn net48_table_bytes(cap: usize) -> usize {
    let buckets = if cap < 4 {
        4
    } else if cap < 8 {
        8
    } else {
        (cap * 8 / 7).next_power_of_two()
    };
    buckets * (24 + 1) + 16
}

// 线上来源表、限速和收包上限：改大到超过预算编译不过，先重算内存预算再改这里
const _: () = {
    assert!(table_bytes(TABLE_CAP) <= 265 << 10, "STUN 来源表超过 265 KiB：先重算内存预算");
    assert!(net48_table_bytes(NET48_TABLE_CAP) <= 201 << 10, "STUN IPv6 /48 表超过 201 KiB：先重算内存预算");
    assert!(
        Limits::PROD.sources == MAX_SOURCES && MAX_SOURCES <= 3584 && MAX_NET48 <= 3584 && SOCK_BUF <= 32 << 10,
        "STUN 的来源表或收发缓冲变大了：先重算内存预算"
    );
    assert!(
        Limits::PROD.rate == 20
            && Limits::PROD.burst == 40
            && V6_NET48_RATE == 40
            && V6_NET48_BURST == 80
            && Limits::PROD.global_rate == 1000
            && Limits::PROD.global_burst == 1000
            && RECV_RATE == 20_000
            && RECV_BURST == 2_000
            && RECV_BATCH == 500
            && MAX_RESP <= 52,
        "STUN 的限速、收包上限或回应大小变了：先重算 --stun-listen 的放大倍数"
    );
};

/// 限速的结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Ok,
    /// 这个来源（或所属的 IPv6 /48）超了
    Source,
    /// 全局超了
    Global,
    /// 来源表满了，新来源不回
    Full,
}

/// 按来源和全局的令牌桶（IPv4 监听和 TURN 未认证回应共用这个结构）。时刻由调用方给，单测用假时间。
pub(crate) struct Limiter {
    lim: Limits,
    epoch: Instant,
    per: HashMap<u128, Bucket>,
    global: Bucket,
    /// 上一次清表的时刻（毫秒）
    swept: Option<u64>,
}

impl Limiter {
    pub(crate) fn new(lim: Limits, epoch: Instant) -> Limiter {
        // 按上限的两倍分配，清表以后再填不扩表（见 `MAX_SOURCES`）；线上是 `TABLE_CAP`
        let per = HashMap::with_capacity(2 * lim.sources);
        Limiter { lim, epoch, per, global: Bucket::full(lim.global_burst, 0), swept: None }
    }

    fn ms(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.epoch).as_millis() as u64
    }

    /// 来源 `key`（`crate::source_key`）在 `now` 来了一个格式正确的请求：回不回。先按来源扣，再按全局扣；
    /// 来源表满了的新来源两样都不扣。
    pub(crate) fn check(&mut self, key: u128, now: Instant) -> Verdict {
        let t = self.ms(now);
        let l = self.lim;
        if !self.per.contains_key(&key) && self.per.len() >= l.sources {
            if self.swept.is_none_or(|s| t.saturating_sub(s) >= SWEEP_EVERY_MS) {
                self.swept = Some(t);
                self.per.retain(|_, b| !b.idle(t, l.rate, l.burst));
            }
            if self.per.len() >= l.sources {
                return Verdict::Full;
            }
        }
        let b = self.per.entry(key).or_insert(Bucket::full(l.burst, t));
        if !b.take(t, l.rate, l.burst) {
            return Verdict::Source;
        }
        if !self.global.take(t, l.global_rate, l.global_burst) {
            return Verdict::Global;
        }
        Verdict::Ok
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.per.len()
    }
}

/// IPv6 专用的限速器：在每个 `/64`（`lim.rate` / `lim.burst`）和 IPv6 自己的全局桶之外，再按 `/48` 合计限速。
/// 先看 `/64` 和 `/48` 两边都有空位、都有令牌，最后才写表扣令牌：一个 `/48` 用光它那份额度以后，同一个 `/48` 下再换几千个新的
/// `/64` 也不会把 `/64` 来源表塞满。
pub(crate) struct V6Limiter {
    lim: Limits,
    net48_rate: u32,
    net48_burst: u32,
    net48_sources: usize,
    epoch: Instant,
    per64: HashMap<u128, Bucket>,
    per48: HashMap<u64, Bucket>,
    global: Bucket,
    swept64: Option<u64>,
    swept48: Option<u64>,
}

impl V6Limiter {
    pub(crate) fn new(lim: Limits, epoch: Instant) -> V6Limiter {
        let net48_sources = if lim.sources == MAX_SOURCES { MAX_NET48 } else { lim.sources };
        V6Limiter {
            lim,
            net48_rate: V6_NET48_RATE,
            net48_burst: V6_NET48_BURST,
            net48_sources,
            epoch,
            per64: HashMap::with_capacity(2 * lim.sources),
            per48: HashMap::with_capacity(2 * net48_sources),
            global: Bucket::full(lim.global_burst, 0),
            swept64: None,
            swept48: None,
        }
    }

    fn ms(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.epoch).as_millis() as u64
    }

    pub(crate) fn check(&mut self, v6: std::net::Ipv6Addr, now: Instant) -> Verdict {
        let t = self.ms(now);
        let l = self.lim;
        let key64 = crate::source_key(IpAddr::V6(v6));
        let key48 = (u128::from(v6) >> 80) as u64;
        if let Some(&b) = self.per64.get(&key64) {
            let mut preview = b;
            if !preview.take(t, l.rate, l.burst) {
                return Verdict::Source;
            }
        } else if self.per64.len() >= l.sources {
            if self.swept64.is_none_or(|s| t.saturating_sub(s) >= SWEEP_EVERY_MS) {
                self.swept64 = Some(t);
                self.per64.retain(|_, b| !b.idle(t, l.rate, l.burst));
            }
            if self.per64.len() >= l.sources {
                return Verdict::Full;
            }
        }
        if let Some(&b) = self.per48.get(&key48) {
            let mut preview = b;
            if !preview.take(t, self.net48_rate, self.net48_burst) {
                return Verdict::Source;
            }
        } else if self.per48.len() >= self.net48_sources {
            if self.swept48.is_none_or(|s| t.saturating_sub(s) >= SWEEP_EVERY_MS) {
                self.swept48 = Some(t);
                let (r48, b48) = (self.net48_rate, self.net48_burst);
                self.per48.retain(|_, b| !b.idle(t, r48, b48));
            }
            if self.per48.len() >= self.net48_sources {
                return Verdict::Full;
            }
        }
        let ok64 = self.per64.entry(key64).or_insert(Bucket::full(l.burst, t)).take(t, l.rate, l.burst);
        let ok48 = self.per48.entry(key48).or_insert(Bucket::full(self.net48_burst, t)).take(t, self.net48_rate, self.net48_burst);
        debug_assert!(ok64 && ok48);
        if !self.global.take(t, l.global_rate, l.global_burst) {
            return Verdict::Global;
        }
        Verdict::Ok
    }
}

/// 一个监听的收包令牌桶参数。线上 `RecvLim::PROD`，单测用小的。
#[derive(Clone, Copy, Debug)]
pub(crate) struct RecvLim {
    pub rate: u32,
    pub burst: u32,
    pub batch: u32,
}

impl RecvLim {
    pub(crate) const PROD: RecvLim = RecvLim { rate: RECV_RATE, burst: RECV_BURST, batch: RECV_BATCH };
}

/// 每个监听自己的收包闸门（无锁，归那个监听的 `serve` 任务独占；TURN 的 UDP 监听和中继套接字也复用）。
pub(crate) struct RecvGate {
    lim: RecvLim,
    epoch: Instant,
    bucket: Bucket,
}

impl RecvGate {
    pub(crate) fn new(lim: RecvLim, epoch: Instant) -> RecvGate {
        RecvGate { lim, epoch, bucket: Bucket::full(lim.burst, 0) }
    }

    /// 刚收下一个包：桶里还有至少 1 个令牌就扣掉、返回 `None`；不够了返回要睡多久（睡到攒回 `batch` 个令牌再收）。
    pub(crate) fn take(&mut self, now: Instant) -> Option<Duration> {
        let t = now.saturating_duration_since(self.epoch).as_millis() as u64;
        if self.bucket.take(t, self.lim.rate, self.lim.burst) {
            return None;
        }
        let target = self.lim.batch.clamp(1, self.lim.burst.max(1)) as f64;
        let need = (target - self.bucket.tokens).max(1.0);
        Some(Duration::from_secs_f64(need / self.lim.rate.max(1) as f64))
    }
}

// —— 计数和事件 ——

/// 多久记一行 `stun` 事件（这段时间的增量；没有变化不记）。
pub(crate) const REPORT_EVERY: Duration = Duration::from_secs(600);

/// 计数（从启动起累计；事件里记的是增量）。
#[derive(Default)]
struct Counters {
    /// 回了
    ok: AtomicU64,
    /// 格式不对、不是 Binding 请求、来源端口是 0
    bad: AtomicU64,
    /// 这个来源（或 IPv6 /48）超了速
    limited: AtomicU64,
    /// 全局超了
    global: AtomicU64,
    /// 来源表满了
    full: AtomicU64,
    /// 回应发不出去
    send_err: AtomicU64,
    /// 收包出错
    recv_err: AtomicU64,
    /// 收包速率触顶、暂停收包的批次数（每次丢掉触发的那个包并睡一个批次）
    throttled: AtomicU64,
}

const COUNTERS: usize = 8;

impl Counters {
    fn snapshot(&self) -> [u64; COUNTERS] {
        [&self.ok, &self.bad, &self.limited, &self.global, &self.full, &self.send_err, &self.recv_err, &self.throttled]
            .map(|a| a.load(Ordering::Relaxed))
    }
}

fn bump(a: &AtomicU64) {
    a.fetch_add(1, Ordering::Relaxed);
}

/// 几个监听共用的状态：按地址族分开的限速表和计数。
pub(crate) struct Shared {
    v4: Option<Mutex<Limiter>>,
    v6: Option<Mutex<V6Limiter>>,
    n: Counters,
}

impl Shared {
    #[cfg(test)]
    pub(crate) fn new(lim: Limits) -> Arc<Shared> {
        Shared::for_families(lim, true, true)
    }

    /// 只给实际开了的地址族建限速表：线上只开 `0.0.0.0:3478` 时 `has_v6` 为假，不分配 IPv6 的两张表（省约 464 KiB）。
    pub(crate) fn for_families(lim: Limits, has_v4: bool, has_v6: bool) -> Arc<Shared> {
        let epoch = Instant::now();
        Arc::new(Shared {
            v4: has_v4.then(|| Mutex::new(Limiter::new(lim, epoch))),
            v6: has_v6.then(|| Mutex::new(V6Limiter::new(lim, epoch))),
            n: Counters::default(),
        })
    }

    /// 处理一个数据报：该回就把回应写进 `out`、返回长度；不回返回 `None`（计数）。
    fn handle(&self, d: &[u8], from: SocketAddr, now: Instant, out: &mut [u8; MAX_RESP]) -> Option<usize> {
        let txid = match parse_request(d) {
            Ok(t) if from.port() != 0 => t,
            _ => {
                bump(&self.n.bad);
                return None;
            }
        };
        let v = match from.ip().to_canonical() {
            IpAddr::V4(v4) => {
                let m = self.v4.as_ref()?;
                let Ok(mut g) = m.lock() else {
                    bump(&self.n.limited);
                    return None;
                };
                g.check(crate::source_key(IpAddr::V4(v4)), now)
            }
            IpAddr::V6(v6) => {
                let m = self.v6.as_ref()?;
                let Ok(mut g) = m.lock() else {
                    bump(&self.n.limited);
                    return None;
                };
                g.check(v6, now)
            }
        };
        match v {
            Verdict::Ok => Some(encode_success(&txid, from, out)),
            Verdict::Source => {
                bump(&self.n.limited);
                None
            }
            Verdict::Global => {
                bump(&self.n.global);
                None
            }
            Verdict::Full => {
                bump(&self.n.full);
                None
            }
        }
    }
}

/// 解析 `--stun-listen`：逗号分隔的 `IP:端口`（IPv6 写成 `[::]:3478`），空的项跳过，不收域名、不收重复的。
pub(crate) fn parse_listen(s: &str) -> Result<Vec<SocketAddr>, String> {
    let mut v: Vec<SocketAddr> = Vec::new();
    for p in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let a: SocketAddr = p.parse().map_err(|_| format!("--stun-listen：{p:?} 不是「IP:端口」（IPv6 写成 [::]:3478）"))?;
        if v.contains(&a) {
            return Err(format!("--stun-listen：{a} 写了两次"));
        }
        v.push(a);
    }
    Ok(v)
}

/// UDP 收发缓冲（`SO_RCVBUF` / `SO_SNDBUF`）。Linux 按两倍记账（各 64 KiB），收队列按 skb 的 truesize 算，排得下几十个
/// 请求；我们处理得比全局上限快得多，排满了内核丢，正好。两个监听合计最多约 256 KiB（计入内存预算）。
pub(crate) const SOCK_BUF: usize = 32 << 10;

/// 开一个监听：IPv6 设 `IPV6_V6ONLY`，收发缓冲 `SOCK_BUF`，Linux 上开 pktinfo（回包的来源地址，见模块文档）。
/// 不设 `SO_REUSEADDR`（UDP 上它会让两个进程绑同一个端口、分着收包）：端口被占就报错。
pub(crate) fn bind(a: SocketAddr) -> io::Result<UdpSocket> {
    let s = socket2::Socket::new(socket2::Domain::for_address(a), socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    if a.is_ipv6() {
        s.set_only_v6(true)?;
    }
    s.set_recv_buffer_size(SOCK_BUF)?;
    s.set_send_buffer_size(SOCK_BUF)?;
    #[cfg(target_os = "linux")]
    pkt::enable(&s, a.is_ipv6())?;
    s.set_nonblocking(true)?;
    s.bind(&a.into())?;
    UdpSocket::from_std(s.into())
}

/// 收到的请求是发给本机哪个地址的（Linux 的 pktinfo）：回包用它当来源。TURN 的监听（`turn::net`）也用。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct Local {
    pub(crate) ip: IpAddr,
    /// 进来的网卡（IPv6 的链路本地地址回包要指定网卡）
    pub(crate) ifindex: u32,
}

pub(crate) async fn recv(sock: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, Option<Local>)> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let fd = sock.as_raw_fd();
        sock.async_io(tokio::io::Interest::READABLE, || pkt::recv(fd, buf)).await
    }
    #[cfg(not(target_os = "linux"))]
    {
        let (n, from) = sock.recv_from(buf).await?;
        Ok((n, from, None))
    }
}

async fn send(sock: &UdpSocket, d: &[u8], to: SocketAddr, local: Option<Local>) -> io::Result<usize> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let fd = sock.as_raw_fd();
        sock.async_io(tokio::io::Interest::WRITABLE, || pkt::send(fd, d, to, local)).await
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = local;
        sock.send_to(d, to).await
    }
}

/// 不等的发送（TURN 用，`turn::net`）：发送缓冲满了直接报 `WouldBlock`，调用方丢掉这个包（UDP 的语义）。来源地址的
/// 处理和 `send` 一样。
pub(crate) fn try_send(sock: &UdpSocket, d: &[u8], to: SocketAddr, local: Option<Local>) -> io::Result<usize> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let fd = sock.as_raw_fd();
        sock.try_io(tokio::io::Interest::WRITABLE, || pkt::send(fd, d, to, local))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = local;
        sock.try_send_to(d, to)
    }
}

/// 一个监听的收发循环，`stop` 取消就退出（停机时随监听一起停，`lib.rs` 的 `Tasks::conns`）。一次只处理一个包：
/// 收、过收包闸门（`RecvGate`）、判、回，回应写进内核才收下一个（UDP 发得很快；发送缓冲满了就等，期间来的包排在内核的
/// 接收队列里，排满了内核丢）。
pub(crate) async fn serve(sock: UdpSocket, sh: Arc<Shared>, stop: CancellationToken) {
    serve_with(sock, sh, stop, RecvLim::PROD).await;
}

async fn serve_with(sock: UdpSocket, sh: Arc<Shared>, stop: CancellationToken, recv_lim: RecvLim) {
    // 多一个字节：收满了就是超过 `MAX_REQ`（截断的数据报不当成短的那个来解析）
    let mut buf = [0u8; MAX_REQ + 1];
    let mut out = [0u8; MAX_RESP];
    let mut gate = RecvGate::new(recv_lim, Instant::now());
    loop {
        let r = tokio::select! {
            _ = stop.cancelled() => return,
            r = recv(&sock, &mut buf) => r,
        };
        let (n, from, local) = match r {
            Ok(x) => x,
            Err(_) => {
                // 未连接的 UDP 套接字上 Linux 不报 ICMP 错误，这里基本见不到；万一一直出错，别空转
                bump(&sh.n.recv_err);
                tokio::select! {
                    _ = stop.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_millis(50)) => continue,
                }
            }
        };
        let now = Instant::now();
        if let Some(wait) = gate.take(now) {
            bump(&sh.n.throttled);
            tokio::select! {
                _ = stop.cancelled() => return,
                _ = tokio::time::sleep(wait) => continue,
            }
        }
        // recvmsg / recv_from 不会给出比缓冲还长的长度；万一给了也不切越界
        let Some(len) = sh.handle(&buf[..n.min(buf.len())], from, now, &mut out) else { continue };
        match send(&sock, &out[..len], from, local).await {
            Ok(_) => bump(&sh.n.ok),
            Err(_) => bump(&sh.n.send_err),
        }
    }
}

/// 盯着一个监听的收发循环（`h` 是 `serve` 的任务）：不是因为停机退出的（哪里 panic 了，或者循环自己返回了），打一行 stderr、
/// 记一行 `stun_err`（`op` 是 `serve`，`err` 是原因）。不然监听死了和「没人用」在日志上分不出来：`stun` 事件没变化就不记
///。不重开、不用 `catch_unwind` 兜着：处理一个包本身不许 panic（`parse_request`、`junk_never_panics`），
/// 真出了就是 bug，记下来等修。
pub(crate) async fn watch(addr: SocketAddr, h: tokio::task::JoinHandle<()>, stop: CancellationToken, ev: Events) {
    let err = match h.await {
        Ok(()) if stop.is_cancelled() => return,
        Ok(()) => "收发循环退出了".to_string(),
        Err(e) if e.is_panic() => {
            let p = e.into_panic();
            let msg = p.downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| p.downcast_ref::<String>().cloned()).unwrap_or_default();
            format!("收发循环 panic：{}", msg.chars().take(200).collect::<String>())
        }
        // 运行时关掉时任务被取消：停机的一部分，不记
        Err(_) if stop.is_cancelled() => return,
        Err(e) => format!("收发循环被取消：{e}"),
    };
    eprintln!("pa-hub: STUN {addr} 停了：{err}");
    ev.log("stun_err", fields! {"op" => "serve", "addr" => addr.to_string(), "err" => err});
}

/// 每 `every` 记一行 `stun` 事件（这段时间的增量和秒数，都是 0 就不记）；`stop` 取消时把剩下的记掉再退出。
pub(crate) async fn report(sh: Arc<Shared>, ev: Events, stop: CancellationToken, every: Duration) {
    let mut last = [0u64; COUNTERS];
    let mut since = tokio::time::Instant::now();
    let mut tick = tokio::time::interval_at(since + every, every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let quit = tokio::select! {
            _ = stop.cancelled() => true,
            _ = tick.tick() => false,
        };
        let cur = sh.n.snapshot();
        if cur != last {
            let d: Vec<u64> = cur.iter().zip(last).map(|(c, l)| c - l).collect();
            ev.log(
                "stun",
                fields! {
                    "ok" => d[0], "bad" => d[1], "limited" => d[2], "global" => d[3], "full" => d[4], "send_err" => d[5],
                    "recv_err" => d[6], "throttled" => d[7], "dur_s" => since.elapsed().as_secs()
                },
            );
            last = cur;
            since = tokio::time::Instant::now();
        }
        if quit {
            return;
        }
    }
}

/// STUN 应答（`--stun-listen`）：每个地址一个 UDP 套接字，按实际开了的地址族建限速表，绑不上的记 `stun_err`、别的照开。
#[cfg(feature = "stun")]
pub(crate) fn open(addrs: &[SocketAddr], stop: &CancellationToken, ev: &Events, tasks: &tokio_util::task::TaskTracker) -> Vec<SocketAddr> {
    if addrs.is_empty() {
        return Vec::new();
    }
    let mut socks = Vec::new();
    for &a in addrs {
        match bind(a).and_then(|s| s.local_addr().map(|l| (l, s))) {
            Ok(pair) => socks.push(pair),
            Err(e) => {
                eprintln!("pa-hub: STUN 没开 {a}：{e}");
                ev.log("stun_err", fields! {"op" => "bind", "addr" => a.to_string(), "err" => e.to_string()});
            }
        }
    }
    if socks.is_empty() {
        return Vec::new();
    }
    let has_v4 = socks.iter().any(|(l, _)| l.is_ipv4());
    let has_v6 = socks.iter().any(|(l, _)| l.is_ipv6());
    let sh = Shared::for_families(Limits::PROD, has_v4, has_v6);
    let mut opened = Vec::with_capacity(socks.len());
    for (local, s) in socks {
        opened.push(local);
        let h = tasks.spawn(serve(s, sh.clone(), stop.clone()));
        tasks.spawn(watch(local, h, stop.clone(), ev.clone()));
    }
    tasks.spawn(report(sh, ev.clone(), stop.clone(), REPORT_EVERY));
    let list: Vec<String> = opened.iter().map(SocketAddr::to_string).collect();
    eprintln!("pa-hub stun on {}", list.join(", "));
    opened
}

/// Linux 的 pktinfo：收包时拿到请求的目的地址（`IP_PKTINFO` / `IPV6_RECVPKTINFO`），回包时用它当来源。
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod pkt {
    use std::io;
    use std::mem::{size_of, zeroed};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::os::fd::{AsRawFd, RawFd};

    use super::Local;

    /// 控制消息的缓冲：一条 `in6_pktinfo` 的 `CMSG_SPACE` 是 40 字节（`in_pktinfo` 32）；u64 数组保证 `cmsghdr` 的对齐
    const CTRL_WORDS: usize = 8;

    pub(super) fn enable(s: &socket2::Socket, v6: bool) -> io::Result<()> {
        let (level, opt) = if v6 { (libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO) } else { (libc::IPPROTO_IP, libc::IP_PKTINFO) };
        let one: libc::c_int = 1;
        // SAFETY:传进去的是一个活着的 c_int 和它的长度
        let r = unsafe {
            libc::setsockopt(s.as_raw_fd(), level, opt, (&one as *const libc::c_int).cast(), size_of::<libc::c_int>() as libc::socklen_t)
        };
        if r == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
    }

    /// recvmsg：长度、来源、请求的目的地址（控制消息里没有就是 `None`，回包时照内核挑的来源发）。
    pub(super) fn recv(fd: RawFd, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, Option<Local>)> {
        let mut ctrl = [0u64; CTRL_WORDS];
        let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
        // SAFETY:`try_init` 给的地址缓冲和长度、`iov`、`ctrl` 都活到 recvmsg 返回；recvmsg 只写到给的长度为止。
        // 全零的 msghdr 是合法的初值（字段逐个赋值，不用结构体字面量：各个 libc 的 msghdr 有不同的填充字段）
        let ((n, local), from) = unsafe {
            socket2::SockAddr::try_init(|name, namelen| {
                let mut m: libc::msghdr = zeroed();
                m.msg_name = name.cast();
                m.msg_namelen = *namelen;
                m.msg_iov = &mut iov;
                m.msg_iovlen = 1;
                m.msg_control = ctrl.as_mut_ptr().cast();
                m.msg_controllen = size_of::<[u64; CTRL_WORDS]>() as _;
                let n = libc::recvmsg(fd, &mut m, 0);
                if n < 0 {
                    return Err(io::Error::last_os_error());
                }
                *namelen = m.msg_namelen;
                Ok((n as usize, local_of(&m)))
            })?
        };
        let from = from.as_socket().ok_or_else(|| io::Error::other("来源地址不是 IP"))?;
        Ok((n, from, local))
    }

    /// 从 recvmsg 填好的控制消息里找 pktinfo。
    ///
    /// SAFETY（调用方）：`m` 是 recvmsg 刚填好的，`msg_control` / `msg_controllen` 指着活着的缓冲。
    unsafe fn local_of(m: &libc::msghdr) -> Option<Local> {
        let mut found = None;
        // SAFETY:CMSG_FIRSTHDR / CMSG_NXTHDR 按 `msg_controllen` 和每条的 `cmsg_len` 走，不越界；
        // 数据按长度核对过才读，按不对齐的读
        unsafe {
            let mut c = libc::CMSG_FIRSTHDR(m);
            while !c.is_null() {
                let h = &*c;
                let d = libc::CMSG_DATA(c);
                let fits = |len: usize| h.cmsg_len as usize >= libc::CMSG_LEN(len as u32) as usize;
                if h.cmsg_level == libc::IPPROTO_IP && h.cmsg_type == libc::IP_PKTINFO && fits(size_of::<libc::in_pktinfo>()) {
                    let p: libc::in_pktinfo = std::ptr::read_unaligned(d.cast());
                    // ipi_addr 是包头里的目的地址（ipi_spec_dst 是路由挑的本端地址，不一定是客户端问的那个）
                    let ip = Ipv4Addr::from(u32::from_be(p.ipi_addr.s_addr));
                    found = Some(Local { ip: IpAddr::V4(ip), ifindex: p.ipi_ifindex as u32 });
                } else if h.cmsg_level == libc::IPPROTO_IPV6 && h.cmsg_type == libc::IPV6_PKTINFO && fits(size_of::<libc::in6_pktinfo>()) {
                    let p: libc::in6_pktinfo = std::ptr::read_unaligned(d.cast());
                    found = Some(Local { ip: IpAddr::V6(Ipv6Addr::from(p.ipi6_addr.s6_addr)), ifindex: p.ipi6_ifindex });
                }
                c = libc::CMSG_NXTHDR(m, c);
            }
        }
        found
    }

    /// sendmsg：`local` 给了就带上 pktinfo，用它当来源（IPv4 填 `ipi_spec_dst`、不指定网卡；IPv6 只有链路本地地址才指定网卡，
    /// 别的按路由走）。
    pub(super) fn send(fd: RawFd, d: &[u8], to: SocketAddr, local: Option<Local>) -> io::Result<usize> {
        let to = socket2::SockAddr::from(to);
        let mut ctrl = [0u64; CTRL_WORDS];
        let mut iov = libc::iovec { iov_base: d.as_ptr() as *mut libc::c_void, iov_len: d.len() };
        // SAFETY:`to`、`iov`、`ctrl` 都活到 sendmsg 返回；控制消息写在 `ctrl` 里，长度按 CMSG_SPACE 算、不超过它
        // （`CTRL_WORDS` 个 u64 = 64 字节，两种 pktinfo 的 CMSG_SPACE 都不超过 40）；sendmsg 只读
        let n = unsafe {
            let mut m: libc::msghdr = zeroed();
            m.msg_name = to.as_ptr() as *mut libc::c_void;
            m.msg_namelen = to.len();
            m.msg_iov = &mut iov;
            m.msg_iovlen = 1;
            if let Some(l) = local {
                let (level, typ, len) = match l.ip {
                    IpAddr::V4(_) => (libc::IPPROTO_IP, libc::IP_PKTINFO, size_of::<libc::in_pktinfo>()),
                    IpAddr::V6(_) => (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, size_of::<libc::in6_pktinfo>()),
                };
                m.msg_control = ctrl.as_mut_ptr().cast();
                m.msg_controllen = libc::CMSG_SPACE(len as u32) as _;
                let c = libc::CMSG_FIRSTHDR(&m);
                (*c).cmsg_level = level;
                (*c).cmsg_type = typ;
                (*c).cmsg_len = libc::CMSG_LEN(len as u32) as _;
                let data = libc::CMSG_DATA(c);
                match l.ip {
                    IpAddr::V4(ip) => std::ptr::write_unaligned(
                        data.cast(),
                        libc::in_pktinfo {
                            ipi_ifindex: 0,
                            ipi_spec_dst: libc::in_addr { s_addr: u32::from(ip).to_be() },
                            ipi_addr: libc::in_addr { s_addr: 0 },
                        },
                    ),
                    IpAddr::V6(ip) => std::ptr::write_unaligned(
                        data.cast(),
                        libc::in6_pktinfo {
                            ipi6_addr: libc::in6_addr { s6_addr: ip.octets() },
                            ipi6_ifindex: if ip.is_unicast_link_local() { l.ifindex } else { 0 },
                        },
                    ),
                }
            }
            libc::sendmsg(fd, &m, 0)
        };
        if n < 0 { Err(io::Error::last_os_error()) } else { Ok(n as usize) }
    }
}

#[cfg(test)]
#[cfg(feature = "stun")]
pub(crate) mod tests;

//! NAT 与有状态防火墙模拟（RFC 4787 的分类）：映射、过滤、端口分配、空闲过期、重新绑定、回流（hairpin）。
//!
//! 一个 NAT 有一个外部地址，所有映射都在这个地址上，每个映射一个外部端口（不做端口复用）。纯状态机：
//! [`Nat::outbound`] / [`Nat::inbound`] 输入时刻和地址，输出改写后的地址或者丢掉的原因；回流在 `VirtualNet` 的路由里拼。
//!
//! - **按目的地换出口**（多出口：有的企业网络按目的地选出口 IP、端口原样保留）：给某些目的 IP 另配一个出口地址
//!   （`VirtualNet::nat_add_exit`），发往它们的包来源 IP 换成那个出口、端口照映射不变；往里的包只收「发来的人正好是这个
//!   出口的目的地」的（每个出口只认它自己带出去的流），别的丢掉（[`DropReason::NatWrongExit`]）。模型的三处边界：
//!   1. 往辅助出口地址发的回流包不走 `hairpin` 开关：它先绕到父区域，再从 `child_nats` 进来，一律按 `NatWrongExit` 丢，
//!      所以「同一个多出口 NAT 后面的两台机器靠辅助出口 `srflx` 互通」模拟不了；
//!   2. 出口检查排在过滤之前，不管过滤是什么类型都生效，全锥（EIF）也一样（真的全锥出口网关会放行，模型比现实严）；
//!   3. 映射的过期时刻 `last` 和 `sent_to` 是所有出口共用一份，真的几个出口网关各管各的。
//!
//! - **映射**（RFC 4787 §4.1）：与目的无关（EIM）= 同一个内部端点发往哪里都用同一个外部端口；与目的地址有关（ADM）=
//!   目的 IP 不同就换端口；与目的地址和端口有关（APDM，对称 NAT）= 目的 IP 或端口不同就换端口。
//! - **过滤**：不过滤（EIF）= 映射建了以后谁发来都放；按地址（ADF）= 只放内部端点发往过的 IP；按地址和端口（APDF）
//!   = 只放发往过的 IP 和端口。过滤按映射记每个目的地的最近往来时刻：默认（[`NatConfig::filter_expiry`] = `true`，像
//!   Linux conntrack）每个远端的放行单独按 `idle_timeout` 过期，即使映射本身被发往别的远端的包续着命；设成 `false` 则跟映射一起活。
//! - **端口**：按顺序、随机分配新端口，或者尽量保留内部端口（[`PortAlloc::Preserve`]：内部端口空着就直接用它，被占着退回顺序分配）。
//! - **有状态防火墙**（[`NatConfig::firewall`] + `VirtualNet::add_firewall`）：只过滤、不改写源地址和端口（模拟 IPv6 家庭路由器
//!   的 CPE 防火墙，等于 EIM + `filtering`，外部端点就是内部端点本身）。同一防火墙区域内的机器直接互通；从父区域往里的包没有
//!   未过期的出站状态或过不了过滤时，一律按 [`DropReason::NatFiltered`] 丢掉。
//! - **空闲过期**：映射在 `idle_timeout` 内没有往外的包（`inbound_refresh` 打开时往里的也算，同时刷新对应远端的过滤计时）就作废，
//!   之后再往外发换新端口（模拟定 30 秒）。
//! - **重新绑定**：[`Nat::rebind`] 丢掉所有映射（模拟 NAT 重启、换映射）；外部地址也能换（`VirtualNet::nat_set_external_ip`）。
//! - **端口映射**（NAT-PMP / PCP / UPnP 给的，「端口映射」）：[`Nat::port_map`] 把一个外部端口固定给一个内部端点。往外：
//!   这个内部端点发的包一律用这个外部端口（与目的无关，RFC 6886 §3.3、RFC 6887 §11.1 的语义，不管 `mapping` 怎么配）；往里：
//!   发到这个端口的谁来都放（不过滤），不按空闲过期。重新绑定（NAT 重启）时一起丢掉。

use rand::RngExt;
use rand::rngs::SmallRng;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::time::Instant;

use super::link::DropReason;

/// 映射行为（RFC 4787 §4.1）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mapping {
    /// 与目的无关（EIM）。
    EndpointIndependent,
    /// 与目的地址有关（ADM）。
    AddressDependent,
    /// 与目的地址和端口有关（APDM，对称 NAT）。
    AddressPortDependent,
}

/// 过滤行为（RFC 4787 §5）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Filtering {
    /// 不过滤（EIF）。
    EndpointIndependent,
    /// 按地址（ADF）。
    AddressDependent,
    /// 按地址和端口（APDF）。
    AddressPortDependent,
}

/// 外部端口怎么分。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortAlloc {
    /// 从 `ports.0` 起依次往上分（到头绕回来），跳过占着的。
    Sequential,
    /// 在 `ports` 范围里随机分（`VirtualNet` 的种子定了，结果就定了）。
    Random,
    /// 尽量保留内部端口：内部端口没被占就直接用它（不管在不在 `ports` 范围里），占着就退回从 `ports` 里顺序分。
    Preserve,
}

/// NAT（或有状态防火墙）的配置。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NatConfig {
    pub mapping: Mapping,
    pub filtering: Filtering,
    pub port_alloc: PortAlloc,
    /// 外部端口的范围（含两端）。
    pub ports: (u16, u16),
    /// 映射空闲多久作废（模拟定 30 秒）。
    pub idle_timeout: Duration,
    /// 往里的包也刷新映射和对应远端过滤的计时（RFC 4787 REQ-6 只要求往外的刷新）。
    pub inbound_refresh: bool,
    /// 支持回流：内部往自己的外部地址发，NAT 转回内部（RFC 4787 REQ-9；来源改写成发送方的外部地址）。
    pub hairpin: bool,
    /// 每个目的地的过滤放行单独按 `idle_timeout` 过期（默认 `true`；`false` 则跟着映射一起活）。
    pub filter_expiry: bool,
    /// 有状态防火墙模式：不改写地址和端口，只按 `filtering` 和 `idle_timeout` 过滤入站包。
    pub firewall: bool,
}

impl NatConfig {
    fn with(mapping: Mapping, filtering: Filtering) -> NatConfig {
        NatConfig {
            mapping,
            filtering,
            port_alloc: PortAlloc::Sequential,
            ports: (20000, 60000),
            idle_timeout: Duration::from_secs(30),
            inbound_refresh: false,
            hairpin: false,
            filter_expiry: true,
            firewall: false,
        }
    }
    /// 全锥：EIM + 不过滤。
    pub fn full_cone() -> NatConfig {
        Self::with(Mapping::EndpointIndependent, Filtering::EndpointIndependent)
    }
    /// 按地址受限的锥形：EIM + 按地址过滤。
    pub fn address_restricted() -> NatConfig {
        Self::with(Mapping::EndpointIndependent, Filtering::AddressDependent)
    }
    /// 端口受限的锥形：EIM + 按地址和端口过滤（家庭路由器最常见的那种）。
    pub fn port_restricted() -> NatConfig {
        Self::with(Mapping::EndpointIndependent, Filtering::AddressPortDependent)
    }
    /// 对称：APDM + 按地址和端口过滤。
    pub fn symmetric() -> NatConfig {
        Self::with(Mapping::AddressPortDependent, Filtering::AddressPortDependent)
    }
    /// 只过滤、不改写地址和端口的有状态防火墙（比如 IPv6 家庭路由器的 CPE 防火墙：等于 EIM + `filtering`）。
    /// 配给 `VirtualNet::add_firewall`。
    pub fn firewall(filtering: Filtering) -> NatConfig {
        let mut c = Self::with(Mapping::EndpointIndependent, filtering);
        c.firewall = true;
        c
    }
    /// 任意组合。
    pub fn new(mapping: Mapping, filtering: Filtering) -> NatConfig {
        Self::with(mapping, filtering)
    }
    pub fn with_hairpin(mut self, on: bool) -> NatConfig {
        self.hairpin = on;
        self
    }
    pub fn with_port_alloc(mut self, a: PortAlloc) -> NatConfig {
        self.port_alloc = a;
        self
    }
    pub fn with_ports(mut self, lo: u16, hi: u16) -> NatConfig {
        assert!(lo <= hi && lo > 0, "端口范围");
        self.ports = (lo, hi);
        self
    }
    pub fn with_idle_timeout(mut self, d: Duration) -> NatConfig {
        self.idle_timeout = d;
        self
    }
    pub fn with_inbound_refresh(mut self, on: bool) -> NatConfig {
        self.inbound_refresh = on;
        self
    }
    pub fn with_filter_expiry(mut self, on: bool) -> NatConfig {
        self.filter_expiry = on;
        self
    }
}

/// 映射的键：内部端点 + 映射行为要求区分的那部分目的地。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct MapKey {
    internal: SocketAddr,
    dst_ip: Option<IpAddr>,
    dst_port: Option<u16>,
}

#[derive(Debug)]
struct MapEntry {
    key: MapKey,
    last: Instant,
    /// 经这个映射发往过的目的地及其最近一次往来时刻（过滤用）。
    sent_to: HashMap<SocketAddr, Instant>,
}

/// 一个映射（检查用）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NatMapping {
    pub internal: SocketAddr,
    pub external: SocketAddr,
    /// ADM / APDM 的映射是给哪个目的地的（EIM 是 `None`；ADM 的端口是 0）。
    pub for_dst: Option<SocketAddr>,
}

/// 计数。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NatStats {
    pub created: u64,
    pub expired: u64,
    pub filtered: u64,
    pub no_mapping: u64,
    pub hairpinned: u64,
    pub rebinds: u64,
    /// 往里的包到的出口不是发往它的来源用的那个（按目的地换出口）。
    pub wrong_exit: u64,
}

#[derive(Debug)]
pub(crate) struct Nat {
    pub cfg: NatConfig,
    pub external_ip: IpAddr,
    /// 按目的地换出口：目的 IP → 出口地址（没配的走 `external_ip`）。
    pub exits: HashMap<IpAddr, IpAddr>,
    by_key: HashMap<MapKey, u16>,
    by_port: HashMap<u16, MapEntry>,
    /// 有状态防火墙模式下的表：内部端点（即外部端点）→ 状态。不用端口号做键，免得同区域多台机器绑同一端口时撞车。
    fw: HashMap<SocketAddr, MapEntry>,
    /// 端口映射：外部端口 → 内部端点。
    statics: HashMap<u16, SocketAddr>,
    next_port: u16,
    pub stats: NatStats,
}

impl Nat {
    pub fn new(cfg: NatConfig, external_ip: IpAddr) -> Nat {
        let next_port = cfg.ports.0;
        Nat {
            cfg,
            external_ip,
            exits: HashMap::new(),
            by_key: HashMap::new(),
            by_port: HashMap::new(),
            fw: HashMap::new(),
            statics: HashMap::new(),
            next_port,
            stats: NatStats::default(),
        }
    }

    /// 发往 `dst` 的包从哪个外部地址出去。
    pub fn exit_for(&self, dst: IpAddr) -> IpAddr {
        self.exits.get(&dst).copied().unwrap_or(self.external_ip)
    }

    /// 防火墙区域拿掉一块网卡地址时，把它的状态一起清掉。
    pub fn remove_internal_ip(&mut self, ip: IpAddr) {
        self.fw.retain(|k, _| k.ip() != ip);
    }

    fn expired(&self, e: &MapEntry, now: Instant) -> bool {
        now.saturating_duration_since(e.last) > self.cfg.idle_timeout
    }

    fn check_entry(cfg: &NatConfig, e: &MapEntry, now: Instant, src: SocketAddr) -> bool {
        let idle = cfg.idle_timeout;
        let alive = |t: Instant| !cfg.filter_expiry || now.saturating_duration_since(t) <= idle;
        match cfg.filtering {
            Filtering::EndpointIndependent => true,
            Filtering::AddressDependent => e.sent_to.iter().any(|(a, t)| a.ip() == src.ip() && alive(*t)),
            Filtering::AddressPortDependent => e.sent_to.get(&src).is_some_and(|t| alive(*t)),
        }
    }

    fn refresh_entry(cfg: &NatConfig, e: &mut MapEntry, now: Instant, src: SocketAddr) {
        let idle = cfg.idle_timeout;
        let alive = |t: Instant| !cfg.filter_expiry || now.saturating_duration_since(t) <= idle;
        e.last = now;
        match cfg.filtering {
            Filtering::EndpointIndependent => {}
            Filtering::AddressDependent => {
                for (a, t) in &mut e.sent_to {
                    if a.ip() == src.ip() && alive(*t) {
                        *t = now;
                    }
                }
            }
            Filtering::AddressPortDependent => {
                if let Some(t) = e.sent_to.get_mut(&src) {
                    *t = now;
                }
            }
        }
    }

    fn touch_outbound(cfg: &NatConfig, e: &mut MapEntry, now: Instant, dst: SocketAddr) {
        e.last = now;
        if cfg.filter_expiry {
            let idle = cfg.idle_timeout;
            e.sent_to.retain(|_, t| now.saturating_duration_since(*t) <= idle);
        }
        e.sent_to.insert(dst, now);
    }

    fn remove(&mut self, port: u16) {
        if let Some(e) = self.by_port.remove(&port) {
            self.by_key.remove(&e.key);
        }
    }

    /// 内部端点 `internal` 往 `dst` 发一个包：找到（或者新建）映射，返回改写后的来源（外部地址和端口；防火墙模式下原样返回）。
    pub fn outbound(&mut self, now: Instant, internal: SocketAddr, dst: SocketAddr, rng: &mut SmallRng) -> Result<SocketAddr, DropReason> {
        if self.cfg.firewall {
            if self.fw.get(&internal).is_some_and(|e| self.expired(e, now)) {
                self.fw.remove(&internal);
                self.stats.expired += 1;
            }
            if let Some(e) = self.fw.get_mut(&internal) {
                Self::touch_outbound(&self.cfg, e, now, dst);
                return Ok(internal);
            }
            let key = MapKey { internal, dst_ip: None, dst_port: None };
            self.fw.insert(internal, MapEntry { key, last: now, sent_to: HashMap::from([(dst, now)]) });
            self.stats.created += 1;
            return Ok(internal);
        }
        if let Some((&port, _)) = self.statics.iter().find(|(_, i)| **i == internal) {
            return Ok(SocketAddr::new(self.exit_for(dst.ip()), port));
        }
        let key = match self.cfg.mapping {
            Mapping::EndpointIndependent => MapKey { internal, dst_ip: None, dst_port: None },
            Mapping::AddressDependent => MapKey { internal, dst_ip: Some(dst.ip()), dst_port: None },
            Mapping::AddressPortDependent => MapKey { internal, dst_ip: Some(dst.ip()), dst_port: Some(dst.port()) },
        };
        if let Some(&port) = self.by_key.get(&key) {
            if self.by_port.get(&port).is_some_and(|e| self.expired(e, now)) {
                self.remove(port);
                self.stats.expired += 1;
            } else if let Some(e) = self.by_port.get_mut(&port) {
                Self::touch_outbound(&self.cfg, e, now, dst);
                return Ok(SocketAddr::new(self.exit_for(dst.ip()), port));
            }
        }
        let port = self.alloc(internal.port(), now, rng)?;
        self.by_key.insert(key, port);
        self.by_port.insert(port, MapEntry { key, last: now, sent_to: HashMap::from([(dst, now)]) });
        self.stats.created += 1;
        Ok(SocketAddr::new(self.exit_for(dst.ip()), port))
    }

    /// `src` 发往外部地址 `to`（主地址、某个出口，或防火墙后面的内部端点）的包：`to` 正好是发往 `src` 用的出口、映射还在、
    /// 过滤放行，就返回内部端点。
    pub fn inbound(&mut self, now: Instant, src: SocketAddr, to: SocketAddr) -> Result<SocketAddr, DropReason> {
        if self.cfg.firewall {
            let Some(e) = self.fw.get(&to) else {
                self.stats.filtered += 1;
                return Err(DropReason::NatFiltered);
            };
            if self.expired(e, now) {
                self.fw.remove(&to);
                self.stats.expired += 1;
                self.stats.filtered += 1;
                return Err(DropReason::NatFiltered);
            }
            if !Self::check_entry(&self.cfg, e, now, src) {
                self.stats.filtered += 1;
                return Err(DropReason::NatFiltered);
            }
            if self.cfg.inbound_refresh
                && let Some(e) = self.fw.get_mut(&to)
            {
                Self::refresh_entry(&self.cfg, e, now, src);
            }
            return Ok(to);
        }
        if to.ip() != self.exit_for(src.ip()) {
            self.stats.wrong_exit += 1;
            return Err(DropReason::NatWrongExit);
        }
        let port = to.port();
        if let Some(i) = self.statics.get(&port) {
            return Ok(*i);
        }
        let Some(e) = self.by_port.get(&port) else {
            self.stats.no_mapping += 1;
            return Err(DropReason::NatNoMapping);
        };
        if self.expired(e, now) {
            self.remove(port);
            self.stats.expired += 1;
            self.stats.no_mapping += 1;
            return Err(DropReason::NatNoMapping);
        }
        if !Self::check_entry(&self.cfg, e, now, src) {
            self.stats.filtered += 1;
            return Err(DropReason::NatFiltered);
        }
        let internal = e.key.internal;
        if self.cfg.inbound_refresh
            && let Some(e) = self.by_port.get_mut(&port)
        {
            Self::refresh_entry(&self.cfg, e, now, src);
        }
        Ok(internal)
    }

    /// 丢掉所有映射（NAT / 防火墙重启）。顺序分配的下一个端口照旧往后走，新映射不会拿到原来的端口。
    pub fn rebind(&mut self) {
        self.by_key.clear();
        self.by_port.clear();
        self.fw.clear();
        self.statics.clear();
        self.stats.rebinds += 1;
    }

    /// 还活着的映射。
    pub fn mappings(&self, now: Instant) -> Vec<NatMapping> {
        if self.cfg.firewall {
            let mut v: Vec<_> = self
                .fw
                .iter()
                .filter(|(_, e)| !self.expired(e, now))
                .map(|(&addr, _)| NatMapping { internal: addr, external: addr, for_dst: None })
                .collect();
            v.sort_by_key(|m| m.external);
            return v;
        }
        let mut v: Vec<_> = self
            .by_port
            .iter()
            .filter(|(_, e)| !self.expired(e, now))
            .map(|(&p, e)| NatMapping {
                internal: e.key.internal,
                external: SocketAddr::new(self.external_ip, p),
                for_dst: e.key.dst_ip.map(|ip| SocketAddr::new(ip, e.key.dst_port.unwrap_or(0))),
            })
            .collect();
        v.sort_by_key(|m| m.external.port());
        v
    }

    /// 端口映射：外部端口 `ext` 固定给 `internal`（这个内部端点原来的端口映射换掉）。`ext` 正被动态映射或者别的内部端点占着时
    /// 返回 `false`、什么都不改。
    pub fn port_map(&mut self, now: Instant, internal: SocketAddr, ext: u16) -> bool {
        let ok = match self.statics.get(&ext) {
            Some(i) => *i == internal,
            None => ext != 0 && self.free(ext, now),
        };
        if !ok {
            return false;
        }
        self.statics.retain(|_, i| *i != internal);
        self.statics.insert(ext, internal);
        true
    }

    /// 去掉 `internal` 的端口映射。返回原来有没有。
    pub fn port_unmap(&mut self, internal: SocketAddr) -> bool {
        let n = self.statics.len();
        self.statics.retain(|_, i| *i != internal);
        self.statics.len() != n
    }

    /// 现在的端口映射（外部端口，内部端点），按端口排。
    pub fn port_maps(&self) -> Vec<(u16, SocketAddr)> {
        let mut v: Vec<_> = self.statics.iter().map(|(p, i)| (*p, *i)).collect();
        v.sort();
        v
    }

    fn free(&mut self, port: u16, now: Instant) -> bool {
        if self.statics.contains_key(&port) {
            return false;
        }
        match self.by_port.get(&port) {
            None => true,
            Some(e) if self.expired(e, now) => {
                self.remove(port);
                self.stats.expired += 1;
                true
            }
            Some(_) => false,
        }
    }

    fn alloc(&mut self, internal_port: u16, now: Instant, rng: &mut SmallRng) -> Result<u16, DropReason> {
        if self.cfg.port_alloc == PortAlloc::Preserve && internal_port != 0 && self.free(internal_port, now) {
            return Ok(internal_port);
        }
        let (lo, hi) = self.cfg.ports;
        let n = hi as u32 - lo as u32 + 1;
        if self.cfg.port_alloc == PortAlloc::Random {
            for _ in 0..64 {
                let p = rng.random_range(lo..=hi);
                if self.free(p, now) {
                    return Ok(p);
                }
            }
        }
        let start = self.next_port.clamp(lo, hi);
        for i in 0..n {
            let p = (lo as u32 + (start as u32 - lo as u32 + i) % n) as u16;
            if self.free(p, now) {
                self.next_port = if p == hi { lo } else { p + 1 };
                return Ok(p);
            }
        }
        Err(DropReason::NatExhausted)
    }
}

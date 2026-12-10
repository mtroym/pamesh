//! 端口映射的测试件：
//!
//! - [`VnetPmNet`]：`direct::portmap::PmNet` 的 `vnet` 实现。默认路由是给定的网关，UDP 套接字绑在虚拟机器上；没有 TCP
//!   （`vnet` 只有 UDP），所以 UPnP 走不通，SSDP 发出去没人回；
//! - [`FakePmpGateway`]：只会 NAT-PMP 的假网关，放在 NAT 里面的区域里。给映射时在那个 NAT 上开一条端口映射
//!   （`VirtualNet::nat_port_map`），删映射时去掉；PCP 请求回 NAT-PMP 的「不支持的版本」（RFC 6886 §3.5）。

use async_trait::async_trait;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::task::JoinHandle;

use super::{HostId, VSocket, VirtualNet, ZoneId, any_v4};
use crate::direct::portmap::{PmNet, PmStream, PmUdp};

/// `vnet` 上的 [`PmNet`]：默认路由（`gateway`，网卡 `eth0`，和 `VirtualNet::net_env` 的第一个网卡名一样）。
pub struct VnetPmNet {
    net: VirtualNet,
    host: HostId,
    gateway: Ipv4Addr,
}

impl VnetPmNet {
    pub fn new(net: &VirtualNet, host: HostId, gateway: Ipv4Addr) -> Arc<VnetPmNet> {
        Arc::new(VnetPmNet { net: net.clone(), host, gateway })
    }
}

struct VUdp(Arc<VSocket>);

#[async_trait]
impl PmUdp for VUdp {
    async fn send_to(&self, data: &[u8], to: SocketAddr) -> io::Result<()> {
        self.0.send_to(data, to).map_err(|e| io::Error::other(format!("vnet: {e:?}")))
    }
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        // 和真的套接字一样：比缓冲长的截断
        let d = self.0.recv().await;
        let n = d.data.len().min(buf.len());
        buf[..n].copy_from_slice(&d.data[..n]);
        Ok((n, d.src))
    }
}

#[async_trait]
impl PmNet for VnetPmNet {
    fn default_routes(&self) -> io::Result<Vec<(Ipv4Addr, String)>> {
        Ok(vec![(self.gateway, "eth0".into())])
    }
    async fn udp(&self) -> io::Result<Box<dyn PmUdp>> {
        Ok(Box::new(VUdp(self.net.bind(self.host, any_v4(0))?)))
    }
    async fn tcp(&self, _: SocketAddr) -> io::Result<Box<dyn PmStream>> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "vnet has no TCP"))
    }
}

/// 假网关收到的请求（计数）。
#[derive(Debug, Default)]
pub struct PmpCounts {
    pub addr: AtomicU64,
    pub maps: AtomicU64,
    pub deletes: AtomicU64,
    pub pcp: AtomicU64,
}

/// 只会 NAT-PMP 的假网关。丢掉就停。
pub struct FakePmpGateway {
    task: JoinHandle<()>,
    pub counts: Arc<PmpCounts>,
    /// 给出去的映射（内部端点，外部端口）。
    pub maps: Arc<Mutex<Vec<(SocketAddr, u16)>>>,
}

impl Drop for FakePmpGateway {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// 给出去的外部端口从这里起（`NatConfig` 动态映射默认用 20000–60000）。
pub const FIRST_PORT: u16 = 61000;

impl FakePmpGateway {
    /// 在机器 `host`（NAT `zone` 里面的那台网关）的 `addr`（一般是 `网关:5351`）上起。
    pub fn spawn(net: &VirtualNet, zone: ZoneId, host: HostId, addr: SocketAddr) -> io::Result<FakePmpGateway> {
        let sock = net.bind(host, addr)?;
        let counts = Arc::new(PmpCounts::default());
        let maps = Arc::new(Mutex::new(Vec::new()));
        let task = tokio::spawn(serve(net.clone(), zone, sock, counts.clone(), maps.clone()));
        Ok(FakePmpGateway { task, counts, maps })
    }
}

async fn serve(net: VirtualNet, zone: ZoneId, sock: Arc<VSocket>, counts: Arc<PmpCounts>, maps: Arc<Mutex<Vec<(SocketAddr, u16)>>>) {
    let epoch = 100u32.to_be_bytes();
    loop {
        let d = sock.recv().await;
        let b = &d.data[..];
        let reply: Vec<u8> = match b {
            [0, 0] => {
                counts.addr.fetch_add(1, Ordering::SeqCst);
                let IpAddr::V4(ext) = net.nat_external_ip(zone) else { continue };
                [&[0, 128, 0, 0][..], &epoch, &ext.octets()].concat()
            }
            [0, 1, _, _, ip0, ip1, sg0, sg1, l0, l1, l2, l3] => {
                let internal_port = u16::from_be_bytes([*ip0, *ip1]);
                let suggest = u16::from_be_bytes([*sg0, *sg1]);
                let life = u32::from_be_bytes([*l0, *l1, *l2, *l3]);
                let internal = SocketAddr::new(d.src.ip(), internal_port);
                let Ok(mut m) = maps.lock() else { continue };
                let ext = if life == 0 {
                    counts.deletes.fetch_add(1, Ordering::SeqCst);
                    net.nat_port_unmap(zone, internal);
                    m.retain(|(i, _)| *i != internal);
                    0
                } else {
                    counts.maps.fetch_add(1, Ordering::SeqCst);
                    let have = m.iter().find(|(i, _)| *i == internal).map(|(_, p)| *p);
                    let mut ext = have.unwrap_or(if suggest >= FIRST_PORT { suggest } else { FIRST_PORT });
                    while !net.nat_port_map(zone, internal, ext) {
                        ext = ext.checked_add(1).unwrap_or(FIRST_PORT);
                    }
                    m.retain(|(i, _)| *i != internal);
                    m.push((internal, ext));
                    ext
                };
                [&[0, 129, 0, 0][..], &epoch, &internal_port.to_be_bytes(), &ext.to_be_bytes(), &life.to_be_bytes()].concat()
            }
            [2, op, ..] => {
                // PCP：只会 NAT-PMP，回「不支持的版本」（版本 0、opcode | 0x80、结果码 1）
                counts.pcp.fetch_add(1, Ordering::SeqCst);
                [&[0, 0x80 | (*op & 0x7f), 0, 1][..], &epoch].concat()
            }
            _ => continue,
        };
        let _ = sock.send_to(&reply, d.src);
    }
}

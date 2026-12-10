//! PCP（RFC 6887）的 MAP 请求和回应，只做 IPv4、UDP。纯编解码。
//!
//! 请求 60 字节 = 公共头 24（版本 2、`R=0|opcode`、保留、要的寿命、本端 IP 的 IPv4-mapped 形式）+ MAP 的 36（12 字节
//! nonce、协议 17、保留 3、内部端口、建议的外部端口、建议的外部 IP）。回应同样的布局，公共头里是 `R=1|opcode`、结果码、
//! 给的寿命、epoch（不用）。删映射是同一个 nonce、寿命 0 的 MAP（RFC 6887 §15）。

use std::net::{Ipv4Addr, SocketAddrV4};

pub const VERSION: u8 = 2;
pub const OP_MAP: u8 = 1;
pub const UDP: u8 = 17;
/// 请求、回应（不带选项）的长度。
pub const MAP_LEN: usize = 60;
/// 回应最长 1100 字节（RFC 6887 §7）。
pub const MAX_LEN: usize = 1100;

/// MAP 请求。`suggest`：建议的外部地址（续约时填上一次给的；`None` = 全 0，没有偏好）。
pub fn map_request(nonce: &[u8; 12], client: Ipv4Addr, internal_port: u16, lifetime: u32, suggest: Option<SocketAddrV4>) -> [u8; MAP_LEN] {
    let mut b = [0u8; MAP_LEN];
    b[0] = VERSION;
    b[1] = OP_MAP;
    b[4..8].copy_from_slice(&lifetime.to_be_bytes());
    b[8..24].copy_from_slice(&client.to_ipv6_mapped().octets());
    b[24..36].copy_from_slice(nonce);
    b[36] = UDP;
    b[40..42].copy_from_slice(&internal_port.to_be_bytes());
    let (ip, port) = suggest.map_or((Ipv4Addr::UNSPECIFIED, 0), |s| (*s.ip(), s.port()));
    b[42..44].copy_from_slice(&port.to_be_bytes());
    b[44..60].copy_from_slice(&ip.to_ipv6_mapped().octets());
    b
}

/// 解出来的回应。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply {
    /// 成功：网关给的寿命（秒）和外部地址。
    Ok { lifetime: u32, external: SocketAddrV4 },
    /// PCP 的结果码（非 0）。
    Err(u8),
    /// 回的是 NAT-PMP（版本 0）：网关只会 NAT-PMP（RFC 6887 §9），换 NAT-PMP 试。
    NotPcp,
}

/// 解 MAP 回应：不是给这个请求的（nonce、协议、内部端口对不上）、格式不对的返回 `None`（丢掉，接着等）。来源、长度上限
/// 由调用方先查。
pub fn parse_map(d: &[u8], nonce: &[u8; 12], internal_port: u16) -> Option<Reply> {
    if d.len() > MAX_LEN {
        return None;
    }
    // NAT-PMP 网关回「不支持的版本」：版本 0、opcode 的最高位是 1，至少 4 字节（RFC 6886 §3.5）
    if d.len() >= 4 && d[0] == 0 && d[1] & 0x80 != 0 {
        return Some(Reply::NotPcp);
    }
    if d.len() < MAP_LEN || !d.len().is_multiple_of(4) || d[0] != VERSION || d[1] != 0x80 | OP_MAP {
        return None;
    }
    if d[24..36] != nonce[..] || d[36] != UDP || u16::from_be_bytes([d[40], d[41]]) != internal_port {
        return None;
    }
    let result = d[3];
    if result != 0 {
        return Some(Reply::Err(result));
    }
    // 寿命 0、端口 0 照样解出来（删映射的回应就是这样），要映射的一方自己查
    let lifetime = u32::from_be_bytes([d[4], d[5], d[6], d[7]]);
    let port = u16::from_be_bytes([d[42], d[43]]);
    let ip = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&d[44..60]).ok()?).to_ipv4_mapped()?;
    Some(Reply::Ok { lifetime, external: SocketAddrV4::new(ip, port) })
}

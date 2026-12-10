//! NAT-PMP（RFC 6886）：问外部地址（opcode 0）、要 UDP 映射（opcode 1）。纯编解码。
//!
//! - 外部地址：请求 2 字节 `[0, 0]`；回应 12 字节 `[0, 128, 结果码 u16, epoch u32, 外部 IPv4]`。
//! - UDP 映射：请求 12 字节 `[0, 1, 保留 u16, 内部端口, 建议的外部端口, 寿命 u32]`；回应 16 字节
//!   `[0, 129, 结果码 u16, epoch u32, 内部端口, 给的外部端口, 寿命 u32]`。删映射：寿命 0、建议的外部端口 0。
//! - 结果码非 0 的回应可能只有 8 字节（头加 epoch，RFC 6886 §3.5）。

use std::net::Ipv4Addr;

pub const OP_ADDR: u8 = 0;
pub const OP_MAP_UDP: u8 = 1;
/// 回应最长多少字节（和 PCP 一样按 1100 算，再长的丢掉）。
pub const MAX_LEN: usize = 1100;

pub fn addr_request() -> [u8; 2] {
    [0, OP_ADDR]
}

pub fn map_request(internal_port: u16, suggest_port: u16, lifetime: u32) -> [u8; 12] {
    let mut b = [0u8; 12];
    b[1] = OP_MAP_UDP;
    b[4..6].copy_from_slice(&internal_port.to_be_bytes());
    b[6..8].copy_from_slice(&suggest_port.to_be_bytes());
    b[8..12].copy_from_slice(&lifetime.to_be_bytes());
    b
}

/// 公共的头：版本 0、opcode 对上（128 + 请求的 opcode），返回结果码。
fn header(d: &[u8], op: u8) -> Option<u16> {
    if d.len() < 8 || d.len() > MAX_LEN || d[0] != 0 || d[1] != 0x80 | op {
        return None;
    }
    Some(u16::from_be_bytes([d[2], d[3]]))
}

/// 外部地址的回应：`Ok(外部 IPv4)`、`Err(结果码)`；不是这种回应、格式不对返回 `None`。
pub fn parse_addr(d: &[u8]) -> Option<Result<Ipv4Addr, u16>> {
    match header(d, OP_ADDR)? {
        0 if d.len() >= 12 => Some(Ok(Ipv4Addr::new(d[8], d[9], d[10], d[11]))),
        0 => None,
        e => Some(Err(e)),
    }
}

/// UDP 映射的回应：`Ok((给的外部端口, 寿命秒))`、`Err(结果码)`；内部端口对不上、格式不对返回 `None`。
pub fn parse_map(d: &[u8], internal_port: u16) -> Option<Result<(u16, u32), u16>> {
    match header(d, OP_MAP_UDP)? {
        0 if d.len() >= 16 => {
            if u16::from_be_bytes([d[8], d[9]]) != internal_port {
                return None;
            }
            Some(Ok((u16::from_be_bytes([d[10], d[11]]), u32::from_be_bytes([d[12], d[13], d[14], d[15]]))))
        }
        0 => None,
        e => Some(Err(e)),
    }
}

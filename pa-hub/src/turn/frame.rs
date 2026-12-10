//! TCP 上的分帧（RFC 8656 §5、§12.5）：一条字节流里一个接一个地放 STUN 报文和 ChannelData，靠头两位分：
//! - `00`：STUN 报文，长度 = 20 + 头里的长度（必须是 4 的倍数），不超过 `MAX_MSG`；
//! - `01`：ChannelData，通道号要在 0x4000–0x4FFF，长度 = 4 + 头里的长度、补齐到 4 的倍数（TCP 上必须补），
//!   数据不超过 `MAX_DATA`；
//! - `10`、`11`：不是 TURN，流已经乱了，断开。
//!
//! 超长、保留的通道号也断开：TCP 上没法跳过一个说不清长度的帧。缓冲是定长的（`MAX_FRAME`，一条连接一份），
//! 粘在一起的几帧、半帧都在这里拼好，再一帧一帧交给 `Server`。以后在 TCP 前面套 TLS 也是同一个分帧器：它只看字节。

use crate::turn::msg::{CHAN_MAX, CHAN_MIN, HEADER, MAX_DATA, MAX_MSG};

/// 一帧最长多少字节（缓冲的大小）。
pub(crate) const MAX_FRAME: usize = if MAX_MSG > 4 + MAX_DATA { MAX_MSG } else { (4 + MAX_DATA).next_multiple_of(4) };

/// 流为什么断开。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FrameErr {
    /// 头两位是 `10` / `11`
    NotTurn,
    /// STUN 报文头里的长度不是 4 的倍数
    Length,
    /// 超过 `MAX_MSG` / `MAX_DATA`
    TooLong,
    /// 通道号在 0x5000–0x7FFF（保留）
    Channel,
}

/// 看缓冲的开头：够判断了就返回这一帧多长（含补齐），不够就是 `Ok(None)`。
fn frame_len(b: &[u8]) -> Result<Option<usize>, FrameErr> {
    let Some(&[a, c, l0, l1]) = b.first_chunk::<4>() else {
        // 一个字节也能看出是不是 TURN
        return match b.first() {
            Some(x) if x & 0x80 != 0 => Err(FrameErr::NotTurn),
            _ => Ok(None),
        };
    };
    let len = u16::from_be_bytes([l0, l1]) as usize;
    match a >> 6 {
        0b00 => {
            if !len.is_multiple_of(4) {
                return Err(FrameErr::Length);
            }
            if HEADER + len > MAX_MSG {
                return Err(FrameErr::TooLong);
            }
            Ok(Some(HEADER + len))
        }
        0b01 => {
            let num = u16::from_be_bytes([a, c]);
            if !(CHAN_MIN..=CHAN_MAX).contains(&num) {
                return Err(FrameErr::Channel);
            }
            if len > MAX_DATA {
                return Err(FrameErr::TooLong);
            }
            Ok(Some((4 + len).next_multiple_of(4)))
        }
        _ => Err(FrameErr::NotTurn),
    }
}

/// 一条连接的分帧器。
pub(crate) struct Deframer {
    buf: Box<[u8; MAX_FRAME]>,
    have: usize,
}

impl Deframer {
    pub(crate) fn new() -> Deframer {
        Deframer { buf: Box::new([0u8; MAX_FRAME]), have: 0 }
    }

    /// 收到一段字节：拼出来的每一帧交给 `f`（STUN 报文正好是一个报文；ChannelData 带着补齐）。出错就停（调用方断开）。
    pub(crate) fn feed(&mut self, mut d: &[u8], mut f: impl FnMut(&[u8])) -> Result<(), FrameErr> {
        loop {
            // 先把缓冲里能凑成的帧交出去
            while let Some(n) = frame_len(&self.buf[..self.have])? {
                if self.have < n {
                    break;
                }
                f(&self.buf[..n]);
                self.buf.copy_within(n..self.have, 0);
                self.have -= n;
            }
            if d.is_empty() {
                return Ok(());
            }
            // frame_len 已经把每一帧限在 MAX_FRAME 以内，缓冲里没凑成的一定装得下；多出来的下一轮再放
            let room = MAX_FRAME - self.have;
            let k = room.min(d.len());
            self.buf[self.have..self.have + k].copy_from_slice(&d[..k]);
            self.have += k;
            d = &d[k..];
        }
    }
}

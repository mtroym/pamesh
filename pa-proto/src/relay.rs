//! Relay（`docs/specs/hub-protocol.md` §7、`docs/specs/link-protocol.md` §2.3）：URL 参数、配对消息、关闭码。
//!
//! `j = HMAC-SHA256(K_AB, "pa/link/relay/v1" 0x00 ‖ rid)[:16]` 要用两个成员的 `K_AB` 算，那是 Link / e2e 的事；
//! 这里只拿算好的 `j`：发起方发 `jh = SHA-256(j)`，响应方发 `j`。

use sha2::{Digest, Sha256};

/// Hub 上 Relay 的路径。
pub const PATH: &str = "/relay";
/// 配对成功后 Hub 给两边各发的那条文本消息（就这 14 个字节）。
pub const PAIRED: &str = r#"{"t":"paired"}"#;
/// 配对后单条二进制消息的上限，超了 Hub 用 1009 关。
pub const MAX_MSG: usize = 65535;

/// Relay 的关闭码（原因的文字就是常量名的小写）。
pub mod close {
    /// 配对前就发了数据消息
    pub const EARLY: u16 = 4400;
    /// 响应方的 `j` 对不上
    pub const BADJ: u16 = 4403;
    /// 等不到另一边（发起方 30 秒、响应方 10 秒）
    pub const NOPEER: u16 = 4408;
    /// 这个 rid 已经有发起方、用过了（墓碑）、或者先到的响应方满了
    pub const BUSY: u16 = 4409;
    /// 另一边断了
    pub const PEER: u16 = 4410;
    /// 两个方向都 120 秒没有数据
    pub const IDLE: u16 = 4411;
    /// 转发写不出去（有一边读得太慢）
    pub const SLOW: u16 = 4412;
}

/// 路由的哪一边：发起方先连 Relay、再发信令；响应方收到信令后再连。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Initiator,
    Responder,
}

/// `jh = SHA-256(j)`。
pub fn jh(j: &[u8; 16]) -> [u8; 32] {
    Sha256::digest(j).into()
}

/// `/relay` 的查询参数（不含令牌 `k`）：`r=<32 hex>&role=i&jh=<64 hex>` 或 `r=<32 hex>&role=r&j=<32 hex>`，都是小写 hex。
pub fn query(rid: &[u8; 16], role: Role, j: &[u8; 16]) -> String {
    Pairing::from_j(role, j).query(rid)
}

/// 连 Relay 时带的配对凭据（`docs/specs/link-protocol.md` §2.3）：发起方只带 `jh`，响应方带 `j`。
///
/// `pa-link` 交给信令层的就是这个形状（`RelayRole::Initiator { jh }` / `Responder { j }`）：发起方那边只有 `jh`，`j` 只有
/// 响应方要用，`K_AB` 不出 Link 层。所以拨号要能直接收 `jh`，不能只收 `j`（`pa-gate` 桥接层对接 `pa-link` 时的接口约束）。
/// `Debug` 不打值：`j` 是配对凭据。也不实现 `Copy`、`PartialEq`：`j` 是一次性凭据，拷贝一份要明写 `clone()`；
/// 普通的 `==` 不是常数时间比较，凭据不该拿来比，测试里按字段比。
#[derive(Clone)]
pub enum Pairing {
    Initiator { jh: [u8; 32] },
    Responder { j: [u8; 16] },
}

impl Pairing {
    /// 从 `j` 按角色算：发起方 `jh = SHA-256(j)`，响应方原样。
    pub fn from_j(role: Role, j: &[u8; 16]) -> Pairing {
        match role {
            Role::Initiator => Pairing::Initiator { jh: jh(j) },
            Role::Responder => Pairing::Responder { j: *j },
        }
    }

    pub fn role(&self) -> Role {
        match self {
            Pairing::Initiator { .. } => Role::Initiator,
            Pairing::Responder { .. } => Role::Responder,
        }
    }

    /// `/relay` 的查询参数（不含令牌 `k`），同 [`query`]。
    pub fn query(&self, rid: &[u8; 16]) -> String {
        match self {
            Pairing::Initiator { jh } => format!("r={}&role=i&jh={}", hex::encode(rid), hex::encode(jh)),
            Pairing::Responder { j } => format!("r={}&role=r&j={}", hex::encode(rid), hex::encode(j)),
        }
    }
}

impl std::fmt::Debug for Pairing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Pairing::Initiator { .. } => f.write_str("Initiator { jh: <redacted> }"),
            Pairing::Responder { .. } => f.write_str("Responder { j: <redacted> }"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_format() {
        let rid = [0xabu8; 16];
        let j = [1u8; 16];
        let qi = query(&rid, Role::Initiator, &j);
        let qr = query(&rid, Role::Responder, &j);
        assert_eq!(qr, format!("r={}&role=r&j={}", "ab".repeat(16), "01".repeat(16)));
        assert!(qi.starts_with(&format!("r={}&role=i&jh=", "ab".repeat(16))));
        let jh_hex = qi.rsplit('=').next().unwrap();
        assert_eq!(jh_hex.len(), 64);
        assert_eq!(jh_hex, hex::encode(Sha256::digest([1u8; 16])));
        assert_eq!(PAIRED.len(), 14);
        // 直接给 jh（pa-link 的发起方）和从 j 算出来的一样；Debug 不打值
        let pi = Pairing::Initiator { jh: jh(&j) };
        assert_eq!(pi.query(&rid), qi);
        assert!(matches!(Pairing::from_j(Role::Initiator, &j), Pairing::Initiator { jh: h } if h == jh(&j)));
        assert!(matches!(Pairing::from_j(Role::Responder, &j), Pairing::Responder { j: x } if x == j));
        assert_eq!(Pairing::Responder { j }.query(&rid), qr);
        assert_eq!((pi.role(), Pairing::Responder { j }.role()), (Role::Initiator, Role::Responder));
        let d = format!("{pi:?} {:?}", Pairing::Responder { j });
        assert!(!d.contains("01") && d.contains("redacted"), "{d}");
    }
}

//! Hub 的成员认证（`docs/specs/hub-protocol.md` §2 第 7 步）：客户端用名册里自己的签名私钥过一次 Hub 出的挑战。
//!
//! - PAR1（[`AUTH_LABEL_V1`] / [`Purpose`] / [`transcript`]）：`/hub`、`/relay` 查询参数在令牌 `k` 之外多带
//!   `fpr`/`chal`/`cn`/`sig`，签名标签 `pa/hub-auth/v1`。
//! - PAR2（[`AUTH_LABEL_V2`] / [`PurposeV2`] / [`transcript_v2`]）：额外绑定连接角色（`Hub` / `HubRoster` / `Relay`）
//!   与完整 32 字节 [`NetGenesis`]，消除跨网与跨角色重放，并为独立只读名册连接（`/hub?mode=roster`）冻结帧限额。

use crate::id::NetGenesis;
use crate::relay::Role;

/// 查询参数名。
pub const Q_FPR: &str = "fpr";
pub const Q_CHAL: &str = "chal";
pub const Q_CN: &str = "cn";
pub const Q_SIG: &str = "sig";

/// 挑战的字节数（客户端当不透明的 32 字节，原样签进去）。
pub const CHAL_LEN: usize = 32;
/// 客户端随机数的字节数。
pub const CN_LEN: usize = 16;

/// PAR1 成员认证签名标签。
pub const AUTH_LABEL_V1: &str = "pa/hub-auth/v1";
/// PAR2 成员认证签名标签。
pub const AUTH_LABEL_V2: &str = "pa/hub-auth/v2";

/// PAR2 独立只读名册连接（`/hub?mode=roster`）的上行读上限（4 KiB）：客户端仅发轻量 `hello`/`sub`/`ping`。
pub const READ_LIMIT: usize = 4 << 10;
/// PAR2 单条名册条目上限（16 KiB）：`POST /hub/roster` 落库前强拒超限条目。
pub const MAX_ROSTER_ENTRY: usize = 16 << 10;
/// PAR2 独立只读名册连接的下行写缓冲上限（32 KiB）。
pub const ROSTER_WRITE_LIMIT: usize = 32 << 10;

const _: () =
    assert!(MAX_ROSTER_ENTRY * 4 / 3 + 2048 <= ROSTER_WRITE_LIMIT, "ROSTER_WRITE_LIMIT 必须容纳最大单条名册条目的 base64 推送帧与协议富余");

/// Hub 要求先拿挑战时的 401 响应体：`chal <64 位 hex>`（只看第一行）。
pub const CHAL_PREFIX: &str = "chal ";
/// 成员认证被拒的 403 响应体都以它开头（`auth frozen` / `auth member` / `auth web` / `auth sig` / `auth replay`），
/// 和令牌不对的 `forbidden` 区分：客户端见到它可以退回只用令牌。
pub const REJECT_PREFIX: &str = "auth ";
/// 这次认证不了的 503 响应体（这个周期的重放记录满了、这个成员认证太频繁、Hub 还没读完名册会话里刚存下的消息）：
/// 和名额满了的 `busy` 区分，客户端见到它这一次只用令牌，下次照常带认证。
pub const BUSY: &str = "auth busy";

/// 认证过的连接被 Hub 关掉的关闭码：原因 `revoked`（名册吊销了这个成员）、`frozen`（名册冻结）、
/// `cid`（hello 里的 cid 不是名册里这个成员的）。两个入口共用。
pub const CLOSE_AUTH: u16 = 4401;

/// Hub 的标识：`[A-Za-z0-9._:-]{1,64}`。两边各自配置（客户端不信 Hub 自己报的），签进 transcript，
/// 一个 Hub 收到的签名拿到别的 Hub 不能用。
pub fn is_hub_id(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c))
}

fn push_str8(b: &mut Vec<u8>, s: &[u8]) {
    let s = &s[..s.len().min(255)];
    b.push(s.len() as u8);
    b.extend_from_slice(s);
}

/// PAR1 认证入口用途。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose<'a> {
    /// `/hub`（信箱和信令）
    Hub,
    /// `/relay`：绑到这一次的 rid 和配对凭据（响应方的 j 先算成 jh = SHA-256(j)）
    Relay { rid: &'a [u8; 16], role: Role, jh: &'a [u8; 32] },
}

/// PAR1 签名内容：`str8 用途 ‖ str8 hub_id ‖ chal[32] ‖ cn[16] ‖ fpr[32]`，
/// `/relay` 再接 `rid[16] ‖ u8 角色（'i' / 'r'）‖ jh[32]`。
/// `str8` = 1 字节长度 + 内容；用途是 `hub` / `relay`。`hub_id` 超过 255 字节时截断（合法的最长 64）。
pub fn transcript(hub_id: &str, chal: &[u8; CHAL_LEN], cn: &[u8; CN_LEN], fpr: &[u8; 32], p: &Purpose<'_>) -> Vec<u8> {
    let mut b = Vec::with_capacity(1 + 5 + 1 + 64 + CHAL_LEN + CN_LEN + 32 + 16 + 1 + 32);
    push_str8(&mut b, if matches!(p, Purpose::Hub) { b"hub" } else { b"relay" });
    push_str8(&mut b, hub_id.as_bytes());
    b.extend_from_slice(chal);
    b.extend_from_slice(cn);
    b.extend_from_slice(fpr);
    if let Purpose::Relay { rid, role, jh } = p {
        b.extend_from_slice(&rid[..]);
        b.push(match role {
            Role::Initiator => b'i',
            Role::Responder => b'r',
        });
        b.extend_from_slice(&jh[..]);
    }
    b
}

/// PAR2 认证入口角色（配合 [`AUTH_LABEL_V2`] 与 [`transcript_v2`] 使用）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PurposeV2<'a> {
    /// `/hub`（正式信箱与信令连接）
    Hub,
    /// `/hub?mode=roster`（独立轻量只读名册连接）
    HubRoster,
    /// `/relay`：绑到这一次的 rid、角色与配对凭据（`jh = SHA-256(j)`）
    Relay { rid: &'a [u8; 16], role: Role, jh: &'a [u8; 32] },
}

/// PAR2 签名内容（标签 [`AUTH_LABEL_V2`]）：
/// `str8 用途（"hub" / "hub_roster" / "relay"）‖ genesis[32] ‖ str8 hub_id ‖ chal[32] ‖ cn[16] ‖ fpr[32]`，
/// `Relay` 再接 `rid[16] ‖ u8 角色（'i' / 'r'）‖ jh[32]`。
/// `str8` = 1 字节长度 + 内容；`hub_id` 须满足 [`is_hub_id`]（最长 64 字节），超过 255 字节会按 `str8` 截断。
pub fn transcript_v2(
    genesis: &NetGenesis,
    hub_id: &str,
    chal: &[u8; CHAL_LEN],
    cn: &[u8; CN_LEN],
    fpr: &[u8; 32],
    p: &PurposeV2<'_>,
) -> Vec<u8> {
    let mut b = Vec::with_capacity(1 + 10 + 32 + 1 + 64 + CHAL_LEN + CN_LEN + 32 + 16 + 1 + 32);
    let kind: &[u8] = match p {
        PurposeV2::Hub => b"hub",
        PurposeV2::HubRoster => b"hub_roster",
        PurposeV2::Relay { .. } => b"relay",
    };
    push_str8(&mut b, kind);
    b.extend_from_slice(&genesis.0);
    push_str8(&mut b, hub_id.as_bytes());
    b.extend_from_slice(chal);
    b.extend_from_slice(cn);
    b.extend_from_slice(fpr);
    if let PurposeV2::Relay { rid, role, jh } = p {
        b.extend_from_slice(&rid[..]);
        b.push(match role {
            Role::Initiator => b'i',
            Role::Responder => b'r',
        });
        b.extend_from_slice(&jh[..]);
    }
    b
}

/// 带签名的四个参数，拼成 `fpr=…&chal=…&cn=…&sig=…`。
pub fn query(fpr: &[u8; 32], chal: &[u8; CHAL_LEN], cn: &[u8; CN_LEN], sig: &[u8; 64]) -> String {
    format!("{Q_FPR}={}&{Q_CHAL}={}&{Q_CN}={}&{Q_SIG}={}", hex::encode(fpr), hex::encode(chal), hex::encode(cn), hex::encode(sig))
}

/// 401 响应体里的挑战（`chal <64 位 hex>`，前后空白不算）。
pub fn parse_chal(body: &str) -> Option<[u8; CHAL_LEN]> {
    let h = body.trim().strip_prefix(CHAL_PREFIX)?.trim();
    if h.len() != 2 * CHAL_LEN || !h.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; CHAL_LEN];
    hex::decode_to_slice(h, &mut out).ok()?;
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transcript_layout() {
        let (chal, cn, fpr) = ([1u8; 32], [2u8; 16], [3u8; 32]);
        let t = transcript("hub.a", &chal, &cn, &fpr, &Purpose::Hub);
        let mut want = vec![3u8];
        want.extend_from_slice(b"hub");
        want.push(5);
        want.extend_from_slice(b"hub.a");
        want.extend_from_slice(&chal);
        want.extend_from_slice(&cn);
        want.extend_from_slice(&fpr);
        assert_eq!(t, want);
        let (rid, jh) = ([4u8; 16], [5u8; 32]);
        let ri = transcript("hub.a", &chal, &cn, &fpr, &Purpose::Relay { rid: &rid, role: Role::Initiator, jh: &jh });
        let rr = transcript("hub.a", &chal, &cn, &fpr, &Purpose::Relay { rid: &rid, role: Role::Responder, jh: &jh });
        assert_eq!(&ri[..6], b"\x05relay");
        assert_eq!(ri.len(), 6 + 6 + 32 + 16 + 32 + 16 + 1 + 32);
        assert_ne!(ri, rr);
        assert_ne!(t, transcript("hub.b", &chal, &cn, &fpr, &Purpose::Hub));
        let rid2 = [6u8; 16];
        assert_ne!(ri, transcript("hub.a", &chal, &cn, &fpr, &Purpose::Relay { rid: &rid2, role: Role::Initiator, jh: &jh }));
    }

    #[test]
    fn transcript_v2_layout_and_domain_separation() {
        let g1 = NetGenesis([0xAA; 32]);
        let g2 = NetGenesis([0xBB; 32]);
        let (chal, cn, fpr) = ([1u8; 32], [2u8; 16], [3u8; 32]);
        let (rid, jh) = ([4u8; 16], [5u8; 32]);

        let hub = transcript_v2(&g1, "hub.a", &chal, &cn, &fpr, &PurposeV2::Hub);
        let roster = transcript_v2(&g1, "hub.a", &chal, &cn, &fpr, &PurposeV2::HubRoster);
        let ri = transcript_v2(&g1, "hub.a", &chal, &cn, &fpr, &PurposeV2::Relay { rid: &rid, role: Role::Initiator, jh: &jh });
        let rr = transcript_v2(&g1, "hub.a", &chal, &cn, &fpr, &PurposeV2::Relay { rid: &rid, role: Role::Responder, jh: &jh });

        assert_eq!(&hub[..4], b"\x03hub");
        assert_eq!(&hub[4..36], &g1.0);
        assert_eq!(&roster[..11], b"\x0ahub_roster");
        assert_eq!(&roster[11..43], &g1.0);
        assert_eq!(&ri[..6], b"\x05relay");
        assert_eq!(ri.len(), 6 + 32 + 6 + 32 + 16 + 32 + 16 + 1 + 32);

        // 角色、网络 genesis、hub_id、Relay 方向均严格隔离
        assert_ne!(hub, roster);
        assert_ne!(hub, ri);
        assert_ne!(ri, rr);
        assert_ne!(hub, transcript_v2(&g2, "hub.a", &chal, &cn, &fpr, &PurposeV2::Hub));
        assert_ne!(hub, transcript_v2(&g1, "hub.b", &chal, &cn, &fpr, &PurposeV2::Hub));
        assert_eq!(AUTH_LABEL_V2, "pa/hub-auth/v2");
        assert_eq!((READ_LIMIT, MAX_ROSTER_ENTRY, ROSTER_WRITE_LIMIT), (4096, 16384, 32768));
    }

    #[test]
    fn query_and_chal() {
        let q = query(&[0xab; 32], &[1; 32], &[2; 16], &[3; 64]);
        assert!(q.starts_with(&format!("fpr={}&chal={}&cn=", "ab".repeat(32), "01".repeat(32))));
        assert!(q.ends_with(&format!("sig={}", "03".repeat(64))));
        assert_eq!(parse_chal(&format!("chal {}\n", "0f".repeat(32))), Some([0x0f; 32]));
        assert_eq!(parse_chal(&format!("chal {}", "0F".repeat(32))), None);
        assert_eq!(parse_chal("chal 00"), None);
        assert_eq!(parse_chal("forbidden"), None);
        assert!(is_hub_id("hub.example.com") && is_hub_id("a:b_c") && !is_hub_id("") && !is_hub_id("a b") && !is_hub_id(&"x".repeat(65)));
    }
}

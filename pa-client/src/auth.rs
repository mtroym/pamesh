//! 带名册成员身份连 Hub（`docs/specs/hub-protocol.md` §2 第 7 步、`docs/specs/e2e.md` §4.3）：
//! - **PAR1（[`MemberAuth::new`]）**：签名标签 `pa/hub-auth/v1`，与老 Hub 兼容，403 `auth …` / 503 `auth busy` / 4401 允许退回纯令牌；
//! - **PAR2（[`MemberAuth::new_par2`]）**：签名标签 `pa/hub-auth/v2`（绑定 `PurposeV2::{Hub, HubRoster, Relay}` 与 32 字节
//!   [`NetGenesis`]），**硬禁任何静默 `plain()` 纯令牌回退**（无论探测、403、503 或 4401 均不退回纯令牌，交由上层按退避重试或切凭据）。

use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use pa_proto::auth::{self as proto, Purpose, PurposeV2};
use pa_proto::id::NetGenesis;

use crate::dial::{DialError, DialOpts, Ws};
use crate::path::{Target, Token};

/// 收到的挑战多久以内拿来用（Hub 每 60 秒换一个、当前的和上一个都认，所以收到后至少能用 60 秒）。
pub const CHAL_REUSE: Duration = Duration::from_secs(45);
/// PAR1 模式下成员认证被拒以后多久不再试（这段时间只用令牌；PAR2 模式下永不回退纯令牌）。
pub const REFUSED_BACKOFF: Duration = Duration::from_secs(60);

/// 名册里自己的那把签名私钥。`pa-gate` 给 `pa-e2e::Identity` 实现了它。
pub trait MemberKey: Send + Sync {
    /// 名册里自己的成员指纹。
    fn fpr(&self) -> [u8; 32];
    /// 签 PAR1 Hub 成员认证内容（`pa/hub-auth/v1`，`pa_proto::auth::transcript`）。
    fn sign(&self, transcript: &[u8]) -> [u8; 64];
    /// 签 PAR2 Hub 成员认证内容（`pa/hub-auth/v2`，`pa_proto::auth::transcript_v2`）。
    /// 未覆写时返回 `None`，仅支持 PAR1。
    fn sign_v2(&self, _transcript: &[u8]) -> Option<[u8; 64]> {
        None
    }
}

/// 成员认证凭据（clone 共用同一份挑战缓存）。
#[derive(Clone)]
pub struct MemberAuth(Arc<Inner>);

struct Inner {
    hub_id: String,
    /// `None` = PAR1（v1）；`Some(g)` = PAR2（v2，严禁回退纯令牌）。
    genesis: Option<NetGenesis>,
    key: Arc<dyn MemberKey>,
    st: Mutex<St>,
}

#[derive(Default)]
struct St {
    chal: Option<([u8; proto::CHAL_LEN], Instant)>,
    refused: Option<Instant>,
    /// 只对 PAR1 `/relay` 的被拒（403 `auth web`）：不连累 `/hub`。
    refused_relay: Option<Instant>,
}

const WHY_WEB: &str = "web";

impl fmt::Debug for MemberAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0.genesis {
            Some(g) => write!(f, "MemberAuth::v2({} net={} {})", self.0.hub_id, g.net_id(), hex::encode(&self.0.key.fpr()[..8])),
            None => write!(f, "MemberAuth({} {})", self.0.hub_id, hex::encode(&self.0.key.fpr()[..8])),
        }
    }
}

impl MemberAuth {
    /// 构造 PAR1 成员认证凭据（`pa/hub-auth/v1`）。`hub_id` 须满足 `[A-Za-z0-9._:-]{1,64}`。
    pub fn new(hub_id: &str, key: Arc<dyn MemberKey>) -> Result<MemberAuth, String> {
        if !proto::is_hub_id(hub_id) {
            return Err(format!("Hub 标识不对（要 1–64 个 [A-Za-z0-9._:-]）：{hub_id:?}"));
        }
        Ok(MemberAuth(Arc::new(Inner { hub_id: hub_id.to_string(), genesis: None, key, st: Mutex::new(St::default()) })))
    }

    /// 构造 PAR2 成员认证凭据（`pa/hub-auth/v2`，绑定 `genesis[32]`，**硬禁静默 `plain()` 回退**）。
    pub fn new_par2(hub_id: &str, genesis: NetGenesis, key: Arc<dyn MemberKey>) -> Result<MemberAuth, String> {
        if !proto::is_hub_id(hub_id) {
            return Err(format!("Hub 标识不对（要 1–64 个 [A-Za-z0-9._:-]）：{hub_id:?}"));
        }
        if key.sign_v2(&[]).is_none() {
            return Err("PAR2 成员认证要求 MemberKey 实现 sign_v2".into());
        }
        Ok(MemberAuth(Arc::new(Inner { hub_id: hub_id.to_string(), genesis: Some(genesis), key, st: Mutex::new(St::default()) })))
    }

    pub fn hub_id(&self) -> &str {
        &self.0.hub_id
    }

    pub fn fpr(&self) -> [u8; 32] {
        self.0.key.fpr()
    }

    pub fn is_par2(&self) -> bool {
        self.0.genesis.is_some()
    }

    pub fn genesis(&self) -> Option<NetGenesis> {
        self.0.genesis
    }

    fn lock_st(&self) -> MutexGuard<'_, St> {
        self.0.st.lock().expect("MemberAuth 状态锁已中毒（fail-closed）")
    }

    /// welcome / pong 里的 `chal`（64 位小写 hex）。
    pub(crate) fn note_hex(&self, h: &str) {
        if let Some(c) = proto::parse_chal(&format!("{}{h}", proto::CHAL_PREFIX)) {
            self.note(c);
        }
    }

    fn note(&self, c: [u8; proto::CHAL_LEN]) {
        self.lock_st().chal = Some((c, Instant::now()));
    }

    fn fresh(&self) -> Option<[u8; proto::CHAL_LEN]> {
        self.lock_st().chal.filter(|(_, at)| at.elapsed() < CHAL_REUSE).map(|(c, _)| c)
    }

    /// 仅 PAR1：检查当前是否在被拒退避窗内；PAR2 永不回退纯令牌，始终返回 `false`。
    fn refused(&self, p: &DialPurpose<'_>) -> bool {
        if self.is_par2() {
            return false;
        }
        let st = self.lock_st();
        let on = |at: Option<Instant>| at.is_some_and(|at| at.elapsed() < REFUSED_BACKOFF);
        on(st.refused) || (matches!(p, DialPurpose::Relay { .. }) && on(st.refused_relay))
    }

    fn refuse(&self) {
        if self.is_par2() {
            return;
        }
        self.lock_st().refused = Some(Instant::now());
    }

    fn refuse_for(&self, p: &DialPurpose<'_>, body: &str) {
        if self.is_par2() {
            return;
        }
        if body.strip_prefix(proto::REJECT_PREFIX) == Some(WHY_WEB) && matches!(p, DialPurpose::Relay { .. }) {
            self.lock_st().refused_relay = Some(Instant::now());
        } else {
            self.refuse();
        }
    }

    /// 认证过的连接被 Hub 用 4401 关掉：PAR1 记 60s 令牌退避，PAR2 严禁退回纯令牌（只告警）。
    pub(crate) fn kicked(&self, reason: &str) {
        if self.is_par2() {
            eprintln!("pa-client: PAR2 成员认证连接被 Hub 以 4401 {reason} 关闭（{self:?}），严禁回退纯令牌");
            return;
        }
        self.refuse();
        if reason == "cid" {
            eprintln!(
                "pa-client: Hub 以 4401 cid 关了成员认证过的连接：hello 的 cid 不是名册里这个成员的（{self:?}），{}s 内只用令牌",
                REFUSED_BACKOFF.as_secs()
            );
        }
    }

    /// 签好的四个查询参数（每次新的 cn）。
    pub(crate) fn signed(&self, chal: &[u8; proto::CHAL_LEN], p: &DialPurpose<'_>) -> String {
        let cn: [u8; proto::CN_LEN] = rand::random();
        let fpr = self.0.key.fpr();
        let sig = match self.0.genesis {
            Some(g) => {
                let pv2 = p.to_v2();
                let t = proto::transcript_v2(&g, &self.0.hub_id, chal, &cn, &fpr, &pv2);
                self.0.key.sign_v2(&t).expect("PAR2 MemberKey 已在构造时校验支持 sign_v2")
            }
            None => {
                let pv1 = p.to_v1();
                self.0.key.sign(&proto::transcript(&self.0.hub_id, chal, &cn, &fpr, &pv1))
            }
        };
        proto::query(&fpr, chal, &cn, &sig)
    }

    /// 只带 `fpr`：向 Hub 申请挑战。
    fn bare(&self) -> String {
        format!("{}={}", proto::Q_FPR, hex::encode(self.0.key.fpr()))
    }
}

/// 统一表示拨号用途，自动映射到 PAR1 [`Purpose`] 或 PAR2 [`PurposeV2`]。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DialPurpose<'a> {
    Hub,
    HubRoster,
    Relay { rid: &'a [u8; 16], role: pa_proto::relay::Role, jh: &'a [u8; 32] },
}

impl<'a> DialPurpose<'a> {
    fn to_v1(self) -> Purpose<'a> {
        match self {
            DialPurpose::Hub | DialPurpose::HubRoster => Purpose::Hub,
            DialPurpose::Relay { rid, role, jh } => Purpose::Relay { rid, role, jh },
        }
    }

    fn to_v2(self) -> PurposeV2<'a> {
        match self {
            DialPurpose::Hub => PurposeV2::Hub,
            DialPurpose::HubRoster => PurposeV2::HubRoster,
            DialPurpose::Relay { rid, role, jh } => PurposeV2::Relay { rid, role, jh },
        }
    }
}

/// 探测不为挑战多跑一趟（仅 PAR1）；PAR2 永不静默回退 `plain()`。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Probe,
    Dial,
}

pub(crate) fn with_query(t: &Target, q: &str) -> Target {
    let mut t = t.clone();
    t.path_query.push(if t.path_query.contains('?') { '&' } else { '?' });
    t.path_query.push_str(q);
    t
}

/// 带成员认证的 WebSocket 拨号。
/// - PAR1：保持原有行为（`403 auth …` / `503 auth busy` / 冷启动探测允许回退 `plain()`）；
/// - PAR2：**硬禁静默 `plain()` 回退**，绝不向 Hub 发送无成员签名的纯令牌连接，所有 403/503 错误原样返回给调用方。
pub(crate) async fn dial(
    t: &Target,
    ip: Option<IpAddr>,
    token: &Token,
    o: &DialOpts,
    auth: Option<&MemberAuth>,
    p: &DialPurpose<'_>,
    mode: Mode,
) -> Result<Ws, DialError> {
    let Some(a) = auth else {
        return crate::dial::dial(t, ip, token, o).await;
    };
    if a.is_par2() {
        // PAR2 严禁静默 plain() 回退（docs/specs/e2e.md §4.3）
        let q = match a.fresh() {
            Some(c) => a.signed(&c, p),
            None => a.bare(),
        };
        let mut r = crate::dial::dial(&with_query(t, &q), ip, token, o).await;
        if let Err(DialError::Http { status: 401, body }) = &r
            && let Some(c) = proto::parse_chal(body)
        {
            a.note(c);
            r = crate::dial::dial(&with_query(t, &a.signed(&c, p)), ip, token, o).await;
        }
        return r;
    }
    let plain = || crate::dial::dial(t, ip, token, o);
    if a.refused(p) {
        return plain().await;
    }
    let q = match (a.fresh(), mode) {
        (Some(c), _) => a.signed(&c, p),
        (None, Mode::Probe) => return plain().await,
        (None, Mode::Dial) => a.bare(),
    };
    let mut r = crate::dial::dial(&with_query(t, &q), ip, token, o).await;
    if let Err(DialError::Http { status: 401, body }) = &r
        && let Some(c) = proto::parse_chal(body)
    {
        a.note(c);
        r = crate::dial::dial(&with_query(t, &a.signed(&c, p)), ip, token, o).await;
    }
    match &r {
        Err(DialError::Http { status: 403, body }) if body.starts_with(proto::REJECT_PREFIX) => {
            a.refuse_for(p, body);
            plain().await
        }
        Err(DialError::Http { status: 503, body }) if body == proto::BUSY => plain().await,
        _ => r,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct K;
    impl MemberKey for K {
        fn fpr(&self) -> [u8; 32] {
            [0xab; 32]
        }
        fn sign(&self, t: &[u8]) -> [u8; 64] {
            let mut s = [0u8; 64];
            s[0] = t.len() as u8;
            s
        }
        fn sign_v2(&self, t: &[u8]) -> Option<[u8; 64]> {
            let mut s = [0u8; 64];
            s[0] = 2;
            s[1] = t.len() as u8;
            Some(s)
        }
    }

    #[test]
    fn chal_cache_and_query() {
        assert!(MemberAuth::new("a b", Arc::new(K)).is_err());
        let a = MemberAuth::new("hub.test", Arc::new(K)).unwrap();
        assert_eq!(a.fresh(), None);
        a.note_hex("zz");
        assert_eq!(a.fresh(), None);
        a.note_hex(&"01".repeat(32));
        assert_eq!(a.fresh(), Some([1; 32]));
        assert_eq!(a.bare(), format!("fpr={}", "ab".repeat(32)));
        let q = a.signed(&[1; 32], &DialPurpose::Hub);
        assert!(q.starts_with(&format!("fpr={}&chal={}&cn=", "ab".repeat(32), "01".repeat(32))), "{q}");
        let rp = DialPurpose::Relay { rid: &[2; 16], role: pa_proto::relay::Role::Initiator, jh: &[3; 32] };
        assert!(!a.refused(&DialPurpose::Hub) && !a.refused(&rp));
        a.refuse_for(&rp, "auth web");
        assert!(!a.refused(&DialPurpose::Hub) && a.refused(&rp), "auth web 只挡 /relay");
        a.refuse_for(&rp, "auth member");
        assert!(a.refused(&DialPurpose::Hub) && a.refused(&rp));
        // PAR2 模式：支持 PurposeV2::HubRoster 且永不进入 refused 令牌回退
        let v2 = MemberAuth::new_par2("hub.test", NetGenesis([0x55; 32]), Arc::new(K)).unwrap();
        assert!(v2.is_par2());
        v2.refuse_for(&DialPurpose::Hub, "auth member");
        v2.kicked("revoked");
        assert!(!v2.refused(&DialPurpose::Hub) && !v2.refused(&DialPurpose::HubRoster));
        let qr = v2.signed(&[1; 32], &DialPurpose::HubRoster);
        assert!(qr.contains("sig=02"), "v2 签名应走 sign_v2：{qr}");
    }
}

//! 用名册里自己的签名私钥连 Hub（`docs/specs/hub-protocol.md` §2 第 7 条）：把 `pa-e2e` 的身份当成 `pa-client` 的 [`MemberKey`]。
//! 有身份的进程把 [`member_auth`] / [`member_auth_v2`] 的结果放进 `ConnConfig::auth`，信箱会话、探测和经
//! `HubSignaling` 建的 Relay 就都带成员认证；Hub 没开的话照常只用令牌。

use std::sync::Arc;

use pa_client::auth::{MemberAuth, MemberKey};
use pa_e2e::{Identity, NetGenesis};

/// `pa-e2e` 身份的一份拷贝（`Identity` 不能 clone；私钥在它里面，drop 时清零）。
pub struct HubKey(Identity);

impl HubKey {
    pub fn new(id: &Identity) -> HubKey {
        let (sig, kex) = id.secret_bytes();
        HubKey(Identity::from_secret(id.cid(), &sig, &kex).expect("从一个合法的身份拷出来的私钥一定合法"))
    }
}

impl std::fmt::Debug for HubKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HubKey({} {})", self.0.cid(), self.0.fpr().short())
    }
}

impl MemberKey for HubKey {
    fn fpr(&self) -> [u8; 32] {
        self.0.fpr().0
    }

    fn sign(&self, transcript: &[u8]) -> [u8; 64] {
        self.0.sign_hub_auth(transcript)
    }

    fn sign_v2(&self, transcript: &[u8]) -> Option<[u8; 64]> {
        Some(self.0.sign_hub_auth_v2(transcript))
    }
}

/// PAR1 成员认证（`pa/hub-auth/v1`）：`hub_id` 是 Hub 的 `--hub-id`（自己配，不用 Hub 报的）。
pub fn member_auth(hub_id: &str, id: &Identity) -> Result<MemberAuth, String> {
    MemberAuth::new(hub_id, Arc::new(HubKey::new(id)))
}

/// PAR2 成员认证（`pa/hub-auth/v2`）：绑定 `genesis` 与 `hub_id`，硬禁静默 `plain()` 纯令牌回退。
pub fn member_auth_v2(hub_id: &str, genesis: NetGenesis, id: &Identity) -> Result<MemberAuth, String> {
    MemberAuth::new_par2(hub_id, genesis, Arc::new(HubKey::new(id)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_signs_as_identity() {
        let id = Identity::generate("n1").unwrap();
        let k = HubKey::new(&id);
        assert_eq!(k.fpr(), id.fpr().0);
        let sig = k.sign(b"t");
        assert!(pa_e2e::verify_hub_auth(&id.member(pa_e2e::Kind::Node).sig_pub, b"t", &sig));
        let sig2 = k.sign_v2(b"t2").unwrap();
        assert!(pa_e2e::verify_hub_auth_v2(&id.member(pa_e2e::Kind::Node).sig_pub, b"t2", &sig2));
        assert!(member_auth("bad id", &id).is_err());
        assert_eq!(member_auth("hub.test", &id).unwrap().hub_id(), "hub.test");
        let a2 = member_auth_v2("hub.test", NetGenesis([0x55; 32]), &id).unwrap();
        assert!(a2.is_par2());
        assert_eq!(a2.genesis(), Some(NetGenesis([0x55; 32])));
    }
}

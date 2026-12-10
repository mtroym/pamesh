//! PAR2 空间成员认证（`pa/hub-auth/v2` + 两级来源桶，`docs/specs/hub-protocol.md` §2 第 6 步）与 TURN 实时只读名册查询（同一文件 §8）。
//!
//! 从 `member.rs` 拆出以保持状态机文件在行数上限以内；与 `member.rs` 共享 `Auth` 与 `Par2Net` 状态。

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Instant;

use axum::http::StatusCode;
use axum::response::Response;
use pa_e2e::{Fpr, Kind, Roster};
use pa_proto::auth::{self as proto, PurposeV2};
#[cfg(feature = "turn")]
use tokio_util::sync::CancellationToken;

use super::{
    Auth, Grant, MAX_USED, PAGE, PAGE_BYTES, Par2Net, Slot, busy, parse_auth_params, reject, replay_key, roster_http, verify_hub_auth_v2,
};
use crate::fields;
use crate::ingress::Par2Lim;
use crate::space::Space;
use crate::{http_error, query_get};

impl Auth {
    /// 是否有任意 PAR2 网络处于未就绪或短暂存储错误状态（需后台重放恢复）。
    pub(super) fn par2_needs_recovery(&self) -> bool {
        self.nets.values().any(|net| {
            let st = net.st.lock().expect("par2 roster state mutex poisoned (fail-closed)");
            st.frozen.is_none() && (!st.ready || st.store_err)
        })
    }

    /// 对所有处于未就绪或短暂存储错误的 PAR2 网络重放 SQLite 恢复内存名册状态。
    pub(super) async fn recover_par2_nets(&self) {
        for net in self.nets.values() {
            let need = {
                let st = net.st.lock().expect("par2 roster state mutex poisoned (fail-closed)");
                st.frozen.is_none() && (!st.ready || st.store_err)
            };
            if need {
                self.replay_par2_net(net).await;
            }
        }
    }

    /// 重放单张 PAR2 网络存下的链与（仅 home）`roster_dead`（任何已存条目重放失败则冻结该网）。
    pub(super) async fn replay_par2_net(&self, net: &Par2Net) {
        let _w = net.write_lock.lock().await;
        let dead_vec = if net.is_home {
            match self.store.load_roster_dead(&net.net_id).await {
                Ok(v) => v,
                Err(e) => {
                    self.ev.log("hub_auth_store_err", fields! {"conv" => net.conv, "err" => e});
                    net.st.lock().expect("par2 roster state mutex poisoned (fail-closed)").store_err = true;
                    return;
                }
            }
        } else {
            Vec::new()
        };
        let dead: HashSet<[u8; 32]> = dead_vec.into_iter().collect();
        let mut r = Roster::with_m2_ops(net.genesis.0);
        let mut dev_growth: HashMap<Fpr, u32> = HashMap::new();
        let mut after = 0i64;
        let mut frozen = None;
        loop {
            match self.store.after(&net.conv, after, PAGE, PAGE_BYTES).await {
                Ok((msgs, more)) => {
                    let done = !more || msgs.is_empty();
                    for m in msgs {
                        after = after.max(m.seq);
                        match r.apply(&m.body) {
                            Ok(c) => {
                                if let Some(by) = roster_http::growth_signer(&c) {
                                    *dev_growth.entry(by).or_insert(0) += 1;
                                }
                            }
                            Err(e) => {
                                self.ev
                                    .log("hub_auth_par2_replay_err", fields! {"net" => net.net_id, "seq" => m.seq, "err" => e.to_string()});
                                frozen = Some("replay_err");
                                break;
                            }
                        }
                    }
                    if done || frozen.is_some() {
                        break;
                    }
                }
                Err(e) => {
                    self.ev.log("hub_auth_store_err", fields! {"conv" => net.conv, "err" => e});
                    net.st.lock().expect("par2 roster state mutex poisoned (fail-closed)").store_err = true;
                    return;
                }
            }
        }
        let n = r.len();
        let (kicked_revoked, kicked_frozen) = {
            let mut st = net.st.lock().expect("par2 roster state mutex poisoned (fail-closed)");
            let was_frozen = st.frozen;
            st.roster = Arc::new(r);
            st.dead = dead;
            st.dev_growth = dev_growth;
            st.ready = true;
            st.store_err = false;
            st.frozen = frozen;
            let mut kicked_revoked = Vec::new();
            let kicked_frozen = if let Some(why) = st.frozen {
                if was_frozen.is_none() {
                    for s in st.slots.values() {
                        s.kick.cancel();
                    }
                    Some(why)
                } else {
                    None
                }
            } else {
                let revoked_fprs: Vec<Fpr> =
                    st.slots.keys().copied().filter(|f| st.roster.lookup(f).is_none_or(|rec| rec.is_revoked())).collect();
                for f in revoked_fprs {
                    if let Some(slot) = st.slots.remove(&f) {
                        slot.kick.cancel();
                        kicked_revoked.push(f);
                    }
                }
                None
            };
            (kicked_revoked, kicked_frozen)
        };
        for f in &kicked_revoked {
            self.ev.log("hub_auth_kick", fields! {"net" => net.net_id, "fpr" => f.short(), "why" => "revoked"});
        }
        if let Some(why) = kicked_frozen {
            self.ev.log("hub_auth_kick", fields! {"net" => net.net_id, "fpr" => "*", "why" => "frozen", "frozen" => why});
        }
        self.ev.log("hub_auth_roster", fields! {"conv" => net.conv, "net" => net.net_id, "n" => n, "frozen" => frozen.unwrap_or("")});
    }
    /// PAR2 成员认证（`pa/hub-auth/v2` + 两级来源桶）：
    /// - 缺 `fpr` 直接回 `403 auth member`（绝不落回令牌空间）；
    /// - Tier 1 纯 `src` 桶挡 401 挑战与未知 `fpr`（绝不为未知 `fpr` 建 Tier 2 表项）；
    /// - O(1) 内存名册确认 `fpr` 在册且 `!is_revoked()` 后才查/罚 Tier 2 `(src, fpr)` 桶；
    /// - 锁外 Ed25519 验签 `AUTH_LABEL_V2` + `transcript_v2`；验签失败加罚 Tier 2；
    /// - 二次查状态、防重放、扣每成员认证桶，发带 `Space::Net(genesis)` 的 `Grant`。
    #[allow(clippy::result_large_err, reason = "同 `check`")]
    pub(crate) fn check_par2(
        &self,
        net_id: Option<&str>,
        q: &str,
        p: &PurposeV2<'_>,
        roster_mode: bool,
        src_key: u128,
        par2_lim: &Par2Lim,
    ) -> Result<Grant, Response> {
        let net = match net_id {
            Some(id) => self.nets.get(id).ok_or_else(|| http_error(StatusCode::FORBIDDEN, "forbidden"))?,
            None => self.sole_par2_net().ok_or_else(|| reject("member"))?,
        };
        // 第 4 步（参数 400）：若给了 fpr，先校验认证参数十六进制格式
        let parsed = match query_get(q, proto::Q_FPR) {
            Some(f) => Some(parse_auth_params(q, &f)?),
            None => None,
        };
        // 第 5 步（Tier 1 来源桶 503 rate）：挡 401、缺 fpr 与未知 fpr 洪泛，绝不写 Tier 2
        let now = Instant::now();
        if par2_lim.take_t1(src_key, now).is_err() {
            return Err(http_error(StatusCode::SERVICE_UNAVAILABLE, "rate"));
        }
        // 第 6 步（成员认证）：PAR2 缺 fpr 直接 403 auth member
        let Some((fpr, chal, cn, sig)) = parsed else {
            return Err(reject("member"));
        };

        let (chal, sig_pub, kind, cid) = {
            let mut st = net.st.lock().expect("par2 roster state mutex poisoned (fail-closed)");
            if st.frozen.is_some() {
                return Err(reject("frozen"));
            }
            if !st.ready || st.store_err {
                return Err(busy());
            }
            st.chal.roll(now, self.times.chal_rotate);
            let Some(c) = chal.filter(|c| st.chal.epoch(c).is_some()) else {
                return Err(self.need_chal(&st.chal));
            };
            match st.roster.lookup(&fpr) {
                Some(r) if !r.is_revoked() => {
                    if r.member.kind == Kind::Web && matches!(p, PurposeV2::Relay { .. }) {
                        return Err(reject("web"));
                    }
                    (c, r.member.sig_pub, r.member.kind, r.member.cid.clone())
                }
                _ => return Err(reject("member")),
            }
        };

        // Tier 2：确认在册且未吊销后、Ed25519 验签前查 `(src, fpr)` 桶
        if par2_lim.take_t2((src_key, fpr.0), now).is_err() {
            return Err(http_error(StatusCode::SERVICE_UNAVAILABLE, "rate"));
        }

        let tr = proto::transcript_v2(&net.genesis, &self.hub_id, &chal, &cn, &fpr.0, p);
        if !verify_hub_auth_v2(&sig_pub, &tr, &sig) {
            par2_lim.penalize_t2((src_key, fpr.0), Instant::now(), 4.0);
            return Err(reject("sig"));
        }

        // 提交：二次核对冻结、读库状态、吊销、挑战与重放
        let mut guard = net.st.lock().expect("par2 roster state mutex poisoned (fail-closed)");
        let st = &mut *guard;
        if st.frozen.is_some() {
            return Err(reject("frozen"));
        }
        if !st.ready || st.store_err {
            return Err(busy());
        }
        if st.roster.lookup(&fpr).is_none_or(|r| r.is_revoked()) {
            return Err(reject("member"));
        }
        let now = Instant::now();
        st.chal.roll(now, self.times.chal_rotate);
        let used = match st.chal.epoch(&chal) {
            Some(true) => &mut st.chal.used,
            Some(false) => &mut st.chal.used_prev,
            None => return Err(self.need_chal(&st.chal)),
        };
        let key = replay_key(&fpr, &cn);
        if used.contains(&key) {
            return Err(reject("replay"));
        }
        if used.len() >= MAX_USED {
            return Err(busy());
        }
        let slot = st.slots.entry(fpr).or_insert_with(|| Slot::for_kind(kind));
        if !slot.auth.take(now) {
            return Err(busy());
        }
        used.insert(key);
        if slot.kick.is_cancelled() {
            slot.kick = tokio_util::sync::CancellationToken::new();
        }
        Ok(Grant {
            space: Space::Net(net.genesis),
            fpr,
            kind,
            cid,
            kick: slot.kick.clone(),
            sig: slot.sig.clone(),
            sig_bytes: slot.sig_bytes.clone(),
            roster_mode,
        })
    }
}

#[cfg(feature = "turn")]
impl crate::turn::MemberChecker for Auth {
    fn check_turn_member(&self, member: &str) -> crate::turn::MemberStatus {
        use crate::turn::MemberStatus;
        if let Some((net_id, fpr)) = crate::turn::parse_par2_member(member) {
            let Some(net) = self.nets.get(net_id) else {
                return MemberStatus::Denied;
            };
            let st = net.st.lock().expect("par2 roster state mutex poisoned (fail-closed)");
            if st.frozen.is_some() {
                return MemberStatus::Denied;
            }
            if !st.ready || st.store_err {
                return MemberStatus::Unavailable;
            }
            return match st.roster.lookup(&fpr) {
                Some(r) if !r.is_revoked() && r.member.kind != Kind::Web => MemberStatus::Allowed,
                _ => MemberStatus::Denied,
            };
        }
        if self.has_legacy
            && let Some(raw_fpr) = crate::relay::lower_hex::<32>(member)
        {
            let fpr = Fpr(raw_fpr);
            let st = self.st.lock().expect("member auth state mutex poisoned (fail-closed)");
            if st.frozen.is_some() {
                return MemberStatus::Denied;
            }
            if !st.ready || st.store_err {
                return MemberStatus::Unavailable;
            }
            return match st.roster.lookup(&fpr) {
                Some(r) if !r.is_revoked() && r.member.kind != Kind::Web => MemberStatus::Allowed,
                _ => MemberStatus::Denied,
            };
        }
        MemberStatus::Denied
    }

    fn turn_kick_token(&self, member: &str) -> Option<CancellationToken> {
        if let Some((net_id, fpr)) = crate::turn::parse_par2_member(member) {
            let net = self.nets.get(net_id)?;
            let mut st = net.st.lock().expect("par2 roster state mutex poisoned (fail-closed)");
            if st.frozen.is_some() || !st.ready || st.store_err {
                return None;
            }
            let kind = {
                let r = st.roster.lookup(&fpr)?;
                if r.is_revoked() || r.member.kind == Kind::Web {
                    return None;
                }
                r.member.kind
            };
            let slot = st.slots.entry(fpr).or_insert_with(|| Slot::for_kind(kind));
            if slot.kick.is_cancelled() {
                slot.kick = CancellationToken::new();
            }
            return Some(slot.kick.clone());
        }
        if self.has_legacy
            && let Some(raw_fpr) = crate::relay::lower_hex::<32>(member)
        {
            let fpr = Fpr(raw_fpr);
            let mut st = self.st.lock().expect("member auth state mutex poisoned (fail-closed)");
            if st.frozen.is_some() || !st.ready || st.store_err {
                return None;
            }
            let kind = {
                let r = st.roster.lookup(&fpr)?;
                if r.is_revoked() || r.member.kind == Kind::Web {
                    return None;
                }
                r.member.kind
            };
            let slot = st.slots.entry(fpr).or_insert_with(|| Slot::for_kind(kind));
            if slot.kick.is_cancelled() {
                slot.kick = CancellationToken::new();
            }
            return Some(slot.kick.clone());
        }
        None
    }
}

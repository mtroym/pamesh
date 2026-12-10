//! PAR2 名册 HTTP 写入口与读头入口：`POST /hub/roster?net=<net_id>` / `GET /hub/roster?net=<net_id>[&at=<k>]`
//! （`docs/specs/hub-protocol.md` §6）。
//!
//! 核心不变量：
//! - 不带凭据也可写能生效的名册条目、问名册头，但不能读名册正文；
//! - 单条条目上限 `ROSTER_ENTRY_MAX`（16 KiB），批量请求体上限 `ROSTER_BATCH_BYTES`（64 KiB）且 ≤ `ROSTER_BATCH_ENTRIES`（64）条；
//! - 同一时刻全 Hub 最多 `ROSTER_POST_CONCURRENCY`（4）个并发 POST（超限 `503 busy`）；
//! - 读取请求体按进度计时，连续 `ROSTER_BODY_STALL`（10s）无字节即断；
//! - 限速严格按「来源桶 → 不验签预检（含 `n`、`prev`、在册 `Device` 签名者、签名个数）→ 分类全局合计桶（`device_global` 与独立 `recovery_global` 隔离）→ 惰性单次克隆并 Ed25519 验签（失败罚来源桶 16 次）→ 签名者桶」执行，
//!   恢复密钥条目不经过 `device_global` 桶，确保紧急吊销不被设备流量挤掉，同时仍受独立 `recovery_global` 护栏防伪造 `by = recovery_id` 打穿 Ed25519；
//! - 每张网一把写锁串行执行「验 → 落库（发送方 `<net_id>/~roster`、`mid = hex(hash)`）→ 原子换上新名册 → 吊销踢人 → 唤醒订阅者」，
//!   `check_par2` 成员认证只读已换上的只读快照，不等待写锁；
//! - 仅权威 home（`--net-home`）持久化 `roster_dead`；普通/备 Hub 严禁因乱序优先条目把合法条目写入 `roster_dead` 锁死同步；
//! - PAR2 条目（`docs/specs/e2e.md` §2.2）与 PAR1 条目走同一条流水线，只是不验签预检换成 PAR2 口径：
//!   op 接受本 Hub 实现的基础集合 1–7，以及经 `upgrade` 声明后的 M2 集合 16–19（`person_add`、`person_revoke`、`person_rotate`、`group_rotate`）；
//!   未知 op 或未经 `upgrade` 声明的 M2 op 一律 `no … op`（不验签、不占链位、不扣全局桶、不冻结）；签名块个数按 op 定，
//!   签名者角色（在册 device / 当前组密钥 / 在册人密钥 / 轮换新钥）先查内存名册；组/人密钥签的（含全部 M2 op 16–19）走 `recovery_global`、
//!   device 签的走 `device_global`；签名者桶与按 device 的增长额度（`add`、`set_home`）只在 home 上执行；
//! - 所有响应强制 `Cache-Control: no-store`。

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::body::Body;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use pa_e2e::{
    AddedBy, Change, Entry, Fpr, Kind, OP_GENESIS, OP_GROUP_ROTATE, OP_PERSON_ADD, OP_PERSON_REVOKE, OP_PERSON_ROTATE, OP_UPGRADE, Op,
    Par2Body, Par2Sig, Roster, RosterError, Rule, SigRole, Stale, kfpr,
};
use tokio::sync::Semaphore;

use crate::budget::{
    ROSTER_BATCH_BYTES, ROSTER_BATCH_ENTRIES, ROSTER_BODY_STALL, ROSTER_ENTRY_MAX, ROSTER_HTTP_SOURCES, ROSTER_POST_CONCURRENCY,
};
use crate::fields;
use crate::mailbox::Hub;
use crate::member::rate::{SampledLim, SingleLim, retry_after_secs};
use crate::member::{Auth, Par2Net};
use crate::space::Space;

/// Hub 实现的 PAR2 op 表版本（`GET /hub/roster` 回复末尾字段与 `welcome.caps` 的 `par2ops:1` 对齐）。
pub(crate) const OPS_VER: u32 = 1;
/// 名册软上限（与 pa-e2e 同一协议常数）：到达后拒绝 device 签的增长类条目（PAR1 `Add`；PAR2 `add`、`set_home`），恢复/组/人密钥与吊销照收。
pub(crate) const PAR2_SOFT_LIMIT: u32 = pa_e2e::PAR2_SOFT_LIMIT;
/// 名册硬上限（与 pa-e2e 同一协议常数）：到达后全部拒收。
pub(crate) const PAR2_HARD_LIMIT: u32 = pa_e2e::PAR2_HARD_LIMIT;
/// 单台 device 一生在 home 链上最多签发的增长类条目数（PAR1 `Add`；PAR2 `add`、`set_home`）。
pub(crate) const PAR2_DEV_GROWTH_CAP: u32 = 512;

/// 验签失败对来源 POST 桶的额外惩罚次数。
const BAD_SIG_PENALTY: f64 = 16.0;

/// `/hub/roster` HTTP 入口的限速与并发控制。
pub(crate) struct RosterHttp {
    post_sem: Arc<Semaphore>,
    post_src: Mutex<SampledLim<u128>>,
    get_src: Mutex<SampledLim<u128>>,
    device_global: Mutex<SingleLim>,
    recovery_global: Mutex<SingleLim>,
    signer_dev: Mutex<SampledLim<[u8; 32]>>,
    signer_rec: Mutex<SampledLim<[u8; 32]>>,
}

impl RosterHttp {
    pub(crate) fn new() -> Self {
        let now = Instant::now();
        Self {
            post_sem: Arc::new(Semaphore::new(ROSTER_POST_CONCURRENCY)),
            post_src: Mutex::new(SampledLim::new(ROSTER_HTTP_SOURCES, 4.0, 64.0, now)),
            get_src: Mutex::new(SampledLim::new(ROSTER_HTTP_SOURCES, 4.0, 32.0, now)),
            device_global: Mutex::new(SingleLim::new(40.0, 80.0, now)),
            recovery_global: Mutex::new(SingleLim::new(4.0, 16.0, now)),
            signer_dev: Mutex::new(SampledLim::new(ROSTER_HTTP_SOURCES, 4.0 / 60.0, 16.0, now)),
            signer_rec: Mutex::new(SampledLim::new(ROSTER_HTTP_SOURCES, 1.0, 16.0, now)),
        }
    }
}

pub(crate) fn no_store_text(code: StatusCode, body: String) -> Response {
    let mut r = (code, body).into_response();
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    r
}

fn rate_limited(wait_ms: u64) -> Response {
    let mut r = no_store_text(StatusCode::TOO_MANY_REQUESTS, format!("rate {wait_ms}\n"));
    let secs = retry_after_secs(wait_ms);
    if let Ok(v) = HeaderValue::from_str(&secs.to_string()) {
        r.headers_mut().insert(header::RETRY_AFTER, v);
    }
    r
}

fn head_pair(roster: &Roster) -> (u32, String) {
    match roster.head() {
        Some(h) => (h.n, hex::encode(h.h)),
        None => (0, "0".repeat(64)),
    }
}

/// `GET /hub/roster?net=<net_id>[&at=<k>]`：仅查内存名册头或第 k 条累积哈希，不读正文。
pub(crate) fn handle_get(auth: &Auth, net_id: Option<&str>, at_param: Option<&str>, src_key: u128) -> Response {
    let now = Instant::now();
    if let Err(wait_ms) = auth.roster_http.get_src.lock().expect("roster get_src mutex poisoned (fail-closed)").take(src_key, now) {
        return rate_limited(wait_ms);
    }
    let Some(net_id) = net_id.filter(|s| !s.is_empty()) else {
        return no_store_text(StatusCode::NOT_FOUND, "404 page not found\n".into());
    };
    let Some(net) = auth.par2_net(net_id) else {
        return no_store_text(StatusCode::NOT_FOUND, "404 page not found\n".into());
    };
    let at = match at_param {
        None => None,
        Some(s) => match s.parse::<u32>() {
            Ok(k) => Some(k),
            Err(_) => return no_store_text(StatusCode::BAD_REQUEST, "bad request\n".into()),
        },
    };
    let st = net.st.lock().expect("par2 roster state mutex poisoned (fail-closed)");
    if !st.ready || st.store_err {
        return no_store_text(StatusCode::SERVICE_UNAVAILABLE, format!("{}\n", pa_proto::auth::BUSY));
    }
    if let Some(k) = at
        && let Some(h) = st.roster.head_at(k)
    {
        return no_store_text(StatusCode::OK, format!("acc {k} {}\n", hex::encode(h.h)));
    }
    match st.roster.head() {
        Some(h) => no_store_text(StatusCode::OK, format!("head {} {} {OPS_VER}\n", h.n, hex::encode(h.h))),
        None => no_store_text(StatusCode::OK, format!("empty {OPS_VER}\n")),
    }
}

/// `POST /hub/roster?net=<net_id>`：按序校验并同步落库 1..=64 条连续名册条目。
pub(crate) async fn handle_post(auth: &Arc<Auth>, hub: &Arc<Hub>, net_id: Option<&str>, src_key: u128, body: Body) -> Response {
    let Ok(_slot) = auth.roster_http.post_sem.clone().try_acquire_owned() else {
        return no_store_text(StatusCode::SERVICE_UNAVAILABLE, "busy\n".into());
    };
    let now = Instant::now();
    if let Err(wait_ms) = auth.roster_http.post_src.lock().expect("roster post_src mutex poisoned (fail-closed)").take(src_key, now) {
        return rate_limited(wait_ms);
    }
    let Some(net_id) = net_id.filter(|s| !s.is_empty()) else {
        return no_store_text(StatusCode::NOT_FOUND, "404 page not found\n".into());
    };
    let Some(net) = auth.par2_net(net_id).cloned() else {
        return no_store_text(StatusCode::NOT_FOUND, "404 page not found\n".into());
    };

    let raw = match read_bounded_body(body).await {
        Ok(b) => b,
        Err(resp) => return *resp,
    };
    if raw.is_empty() {
        return no_store_text(StatusCode::BAD_REQUEST, "empty body\n".into());
    }

    let entries = match split_entries(&raw) {
        Ok(list) => list,
        Err(SplitErr::EntryTooBig) => return no_store_text(StatusCode::PAYLOAD_TOO_LARGE, "entry too large\n".into()),
        Err(SplitErr::TooMany) => return no_store_text(StatusCode::BAD_REQUEST, "too many entries\n".into()),
        Err(SplitErr::Malformed { good, bad_index }) => {
            if good.is_empty() {
                let head = {
                    let st = net.st.lock().expect("par2 roster state mutex poisoned (fail-closed)");
                    head_pair(&st.roster)
                };
                return no_at(0, bad_index, &head, "bad");
            }
            // 前面几条可分帧的先走，在 bad_index 处停并返回 `bad`
            return apply_batch(auth, hub, &net, src_key, &good, Some(bad_index)).await;
        }
    };

    apply_batch(auth, hub, &net, src_key, &entries, None).await
}

async fn apply_batch(
    auth: &Arc<Auth>,
    hub: &Arc<Hub>,
    net: &Arc<Par2Net>,
    src_key: u128,
    entries: &[&[u8]],
    trailing_bad_at: Option<usize>,
) -> Response {
    let _write_guard = net.write_lock.lock().await;
    let (base_roster, mut dead, mut dev_growth) = {
        let st = net.st.lock().expect("par2 roster state mutex poisoned (fail-closed)");
        if st.frozen.is_some() {
            return no_store_text(StatusCode::SERVICE_UNAVAILABLE, "frozen\n".into());
        }
        if !st.ready || st.store_err {
            return no_store_text(StatusCode::SERVICE_UNAVAILABLE, format!("{}\n", pa_proto::auth::BUSY));
        }
        let dead = if net.is_home { st.dead.clone() } else { Default::default() };
        (st.roster.clone(), dead, st.dev_growth.clone())
    };

    // 惰性单次克隆：未通过不验签预检、限流或去重的请求零拷贝；整批不再每条重复 `trial = work.clone()`。
    let mut work: Option<Roster> = None;
    let mut last_head = head_pair(&base_roster);
    let mut applied: usize = 0;
    let space = Space::Net(net.genesis);
    let store_sender = space.roster_store_sender();

    let rh: &RosterHttp = &auth.roster_http;

    for (i, raw) in entries.iter().enumerate() {
        if raw.len() > ROSTER_ENTRY_MAX {
            return no_store_text(StatusCode::PAYLOAD_TOO_LARGE, "entry too large\n".into());
        }
        let cur: &Roster = work.as_ref().unwrap_or(&base_roster);
        let Ok(e) = Entry::parse(raw) else {
            return no_at(applied, i, &last_head, "bad");
        };
        if cur.contains(&e.hash()).is_some() {
            continue;
        }
        if net.is_home && (dead.contains(&e.hash()) || cur.is_dead(&e.hash())) {
            return no_at(applied, i, &last_head, "rule");
        }

        // 不验签前置检查（`docs/specs/hub-protocol.md` §6 的处理顺序）：先于全局合计桶、克隆与 Ed25519 验签
        let len = cur.len();
        if over_cap(len, net.is_home, false, 0) {
            return no_at(applied, i, &last_head, "full");
        }
        // 链的格式由创世决定：PAR1 链上不收 PAR2 条目、PAR2 链上不收 PAR1 条目（pa-e2e 判 `Malformed`），不扣任何全局桶
        if len > 0 && cur.is_par2() != e.is_par2() {
            return no_at(applied, i, &last_head, "bad");
        }
        let pre = if e.is_par2() { precheck_par2(rh, net, cur, &e, &dev_growth) } else { precheck_par1(rh, net, cur, &e, &dev_growth) };
        let class = match pre {
            Ok(c) => c,
            Err(Reject::No(why)) => return no_at(applied, i, &last_head, why),
            Err(Reject::Rate(wait_ms)) => return rate_limited(wait_ms),
        };

        // 第 4 步：惰性单次克隆并按与客户端一致的 `pa_e2e::Roster` 规则原地尝试应用（失败分支立即返回丢弃 work，绝不污染 st.roster）
        let apply_res = {
            let w = work.get_or_insert_with(|| Roster::clone(&base_roster));
            w.apply(raw)
        };
        match apply_res {
            Ok(change) => {
                // 第 5 步：验签通过后扣签名者桶
                if class.signer_bucket {
                    let now = Instant::now();
                    if class.priority {
                        let _ = rh.signer_rec.lock().expect("signer_rec mutex poisoned (fail-closed)").take(e.by(), now);
                    } else {
                        let _ = rh.signer_dev.lock().expect("signer_dev mutex poisoned (fail-closed)").take(e.by(), now);
                    }
                }
                let mid = hex::encode(change.entry.hash());
                if let Err(err) = auth.store.append_roster(&store_sender, &mid, &net.conv, raw.to_vec()).await {
                    auth.ev.log("hub_auth_store_err", fields! {"conv" => net.conv, "err" => err});
                    net.st.lock().expect("par2 roster state mutex poisoned (fail-closed)").store_err = true;
                    auth.notify_par2_store_err();
                    return no_store_text(StatusCode::INTERNAL_SERVER_ERROR, "store error\n".into());
                }
                if let Some(f) = growth_signer(&change) {
                    *dev_growth.entry(f).or_insert(0) += 1;
                }
                let swapped = if i + 1 == entries.len() {
                    Arc::new(work.take().expect("work initialized"))
                } else {
                    Arc::new(work.as_ref().expect("work initialized").clone())
                };
                last_head = head_pair(&swapped);
                {
                    let mut st = net.st.lock().expect("par2 roster state mutex poisoned (fail-closed)");
                    st.roster = swapped;
                    st.dev_growth = dev_growth.clone();
                    st.store_err = false;
                    for f in &change.revoked {
                        if let Some(slot) = st.slots.remove(f) {
                            slot.kick.cancel();
                        }
                    }
                }
                for f in &change.revoked {
                    auth.ev.log("hub_auth_kick", fields! {"net" => net.net_id, "fpr" => f.short(), "why" => "revoked"});
                }
                hub.notify(&net.conv);
                applied += 1;
            }
            Err(RosterError::Stale(Stale::AlreadyApplied)) => {}
            Err(err) => {
                let why = why_of(&err);
                if why == "sig" {
                    rh.post_src.lock().expect("roster post_src mutex poisoned (fail-closed)").penalize(
                        src_key,
                        Instant::now(),
                        BAD_SIG_PENALTY,
                    );
                }
                // 作废只在 home 落库；非 home 副本直接丢弃 work（st.roster 保持干净），避免未认证抢跑锁死合法同步
                if matches!(err, RosterError::Dead(_)) && net.is_home {
                    let h = e.hash();
                    if let Err(err) = auth.store.insert_roster_dead(&net.net_id, h).await {
                        auth.ev.log("hub_auth_store_err", fields! {"conv" => net.conv, "err" => err});
                        return no_store_text(StatusCode::INTERNAL_SERVER_ERROR, "store error\n".into());
                    }
                    dead.insert(h);
                    net.st.lock().expect("par2 roster state mutex poisoned (fail-closed)").dead.insert(h);
                }
                return no_at(applied, i, &last_head, why);
            }
        }
    }

    if let Some(bad_i) = trailing_bad_at {
        return no_at(applied, bad_i, &last_head, "bad");
    }
    let (n, acc) = last_head;
    no_store_text(StatusCode::OK, format!("ok {applied} {n} {acc}\n"))
}

/// `no <k> <i> <n> <acc> <why>`：第 i 条没生效，前面存了 k 条，附处理后的名册头（`docs/specs/hub-protocol.md` §6）。
fn no_at(applied: usize, i: usize, head: &(u32, String), why: &str) -> Response {
    no_store_text(StatusCode::OK, format!("no {applied} {i} {} {} {why}\n", head.0, head.1))
}

/// 应用失败的原因 → 回复里的 `why`（`chain`/`rule`/`sig`/`full`/`op`/`bad`，`docs/specs/hub-protocol.md` §6）。
fn why_of(err: &RosterError) -> &'static str {
    match err {
        RosterError::BadSignature | RosterError::Rule(Rule::GenesisSigs | Rule::RotateNewSig) => "sig",
        RosterError::Stale(Stale::WrongN { .. })
        | RosterError::PrevMismatch
        | RosterError::FirstNotGenesis
        | RosterError::NotPinnedGenesis => "chain",
        RosterError::Malformed | RosterError::SigCount { .. } | RosterError::OldFormat => "bad",
        RosterError::UndeclaredOp(_) | RosterError::UpgradeRequired(_) => "op",
        RosterError::Rule(Rule::SoftLimit | Rule::HardLimit) => "full",
        _ => "rule",
    }
}

/// 不验签预检的拒绝：回 `no … <why>`，或回 `429`。
enum Reject {
    No(&'static str),
    Rate(u64),
}

/// 通过不验签预检的条目分类：决定验签通过后扣哪个签名者桶。
struct Class {
    /// 恢复 / 组 / 人密钥签（扣 `signer_rec`；否则扣 `signer_dev`）。
    priority: bool,
    /// 验签通过后是否扣签名者桶。
    signer_bucket: bool,
}

/// 名册条目生效后计入哪台 device 的增长额度（PAR1 device 签的 `Add`；PAR2 device 签的 `add`、`set_home`）。
/// 写入口与启动重放共用这一口径（条数上限按 home 链上的位置算，重启、重放都算得一样）。
pub(crate) fn growth_signer(c: &Change) -> Option<Fpr> {
    if let Some(sigs) = c.entry.par2_sigs() {
        let primary = sigs.first()?;
        let growth = matches!(c.entry.par2_body(), Some(Par2Body::Add { .. } | Par2Body::SetHome { .. }));
        return (primary.role == SigRole::Member && growth).then_some(Fpr(primary.fpr));
    }
    match c.added.as_ref().map(|r| r.added_by) {
        Some(AddedBy::Member(by)) => Some(by),
        _ => None,
    }
}

fn active_device(cur: &Roster, f: &Fpr) -> bool {
    matches!(cur.lookup(f), Some(r) if !r.is_revoked() && r.member.kind == Kind::Device)
}

/// 分类全局桶：`check_signer` 时先只读看签名者桶空没空，再扣分类合计桶
/// （组 / 人 / 恢复密钥签的走独立 `recovery_global`，device 签的走 `device_global`，互不挤占）。
fn take_class(rh: &RosterHttp, priority: bool, by: [u8; 32], check_signer: bool) -> Result<(), Reject> {
    let now = Instant::now();
    if priority {
        if check_signer {
            rh.signer_rec.lock().expect("signer_rec mutex poisoned (fail-closed)").peek_ok(by, now).map_err(Reject::Rate)?;
        }
        rh.recovery_global.lock().expect("recovery_global mutex poisoned (fail-closed)").take(now).map_err(Reject::Rate)
    } else {
        if check_signer {
            rh.signer_dev.lock().expect("signer_dev mutex poisoned (fail-closed)").peek_ok(by, now).map_err(Reject::Rate)?;
        }
        rh.device_global.lock().expect("device_global mutex poisoned (fail-closed)").take(now).map_err(Reject::Rate)
    }
}

/// PAR1 条目的不验签预检（签名个数、`n`/`prev`、在册 device 签名者、软上限与 device 增长额度、分类全局桶）。
fn precheck_par1(rh: &RosterHttp, net: &Par2Net, cur: &Roster, e: &Entry, dev_growth: &HashMap<Fpr, u32>) -> Result<Class, Reject> {
    let len = cur.len();
    let need_sigs = match e.op() {
        Op::Genesis | Op::Recovery => 2,
        Op::Add | Op::Revoke => 1,
    };
    if e.sigs().len() != need_sigs {
        return Err(Reject::No("bad"));
    }
    if len == 0 {
        if e.op() != Op::Genesis || e.n() != 0 || e.prev() != [0; 32] || e.hash() != net.genesis.0 {
            return Err(Reject::No("chain"));
        }
        return Ok(Class { priority: false, signer_bucket: false });
    }
    if e.op() == Op::Genesis {
        return Err(Reject::No("rule"));
    }
    if e.by() == cur.recovery_id() {
        // 恢复密钥条目：允许普通追加（n == len）或优先条目（1 <= n < len 且 prev == acc[n-1]），先于独立全局桶预检；
        // 签名者桶仅在 home 上执行（与 `precheck_par2` 对齐，避免副本同步被按签名者限速阻断）。
        if e.n() == 0 || e.n() > len || cur.head_at(e.n() - 1).map(|h| h.h) != Some(e.prev()) {
            return Err(Reject::No("chain"));
        }
        take_class(rh, true, e.by(), net.is_home)?;
        return Ok(Class { priority: true, signer_bucket: net.is_home });
    }
    if e.n() != len || cur.head().map(|h| h.h) != Some(e.prev()) {
        return Err(Reject::No("chain"));
    }
    if !active_device(cur, &Fpr(e.by())) {
        return Err(Reject::No("rule"));
    }
    let dev_growth_entry = e.op() == Op::Add;
    let used = if dev_growth_entry { dev_growth.get(&Fpr(e.by())).copied().unwrap_or(0) } else { 0 };
    if over_cap(len, net.is_home, dev_growth_entry, used) {
        return Err(Reject::No("full"));
    }
    take_class(rh, false, e.by(), net.is_home)?;
    Ok(Class { priority: false, signer_bucket: net.is_home })
}

/// PAR2 允许的签名块角色序列（含 M1 1–7 与 M2 16–19，`docs/specs/e2e.md` §2.2，与 `pa-e2e` `check_par2_rules` 一致；先于全局桶拦截角色错配洪泛）。
fn par2_roles_allowed(body: &Par2Body, sigs: &[Par2Sig]) -> bool {
    match body {
        Par2Body::Genesis { .. } => {
            matches!(sigs, [a, b, c] if a.role == SigRole::Member && b.role == SigRole::Group && c.role == SigRole::Person)
        }
        Par2Body::Add { .. } | Par2Body::SetHome { .. } => {
            matches!(sigs, [s] if matches!(s.role, SigRole::Member | SigRole::Person))
        }
        Par2Body::Revoke { .. } => {
            matches!(sigs, [s] if matches!(s.role, SigRole::Member | SigRole::Group | SigRole::Person))
        }
        Par2Body::Rotate { .. } | Par2Body::GroupRotate { .. } => {
            matches!(sigs, [a, b] if a.role == SigRole::Group && b.role == SigRole::NewKey)
        }
        Par2Body::PersonRotate { .. } => {
            matches!(sigs, [a, b] if a.role == SigRole::Person && b.role == SigRole::NewKey)
        }
        Par2Body::Hubs { .. } | Par2Body::Upgrade { .. } | Par2Body::PersonAdd { .. } | Par2Body::PersonRevoke { .. } => {
            matches!(sigs, [s] if s.role == SigRole::Group)
        }
        Par2Body::Unknown { .. } => false,
    }
}

/// PAR2 签名块在应用这条之前是否确有它声明的角色（通用检查中不验签的部分，与 pa-e2e 判定一致）。
fn par2_role_ok(cur: &Roster, body: &Par2Body, s: &Par2Sig) -> bool {
    s.slot == 0
        && match s.role {
            SigRole::Member => {
                active_device(cur, &Fpr(s.fpr))
                    && cur.member_owner(&Fpr(s.fpr)).and_then(|pid| cur.person(pid)).is_some_and(|p| !p.is_revoked())
            }
            SigRole::Group => s.fpr == cur.group_id(),
            SigRole::Person => cur.persons().iter().any(|p| !p.is_revoked() && p.kfpr == s.fpr),
            SigRole::NewKey => matches!(
                body,
                Par2Body::Rotate { new_pub } | Par2Body::PersonRotate { new_pub } | Par2Body::GroupRotate { new_pub }
                    if kfpr(new_pub) == s.fpr
            ),
        }
}

/// PAR2 条目的不验签预检：op 是否本 Hub 实现（M1 1–7 及经 `upgrade` 声明后的 M2 16–19）、
/// 签名块个数、签名者角色、`n`/`prev`、软上限与（仅 home）device 增长额度、（仅 home）签名者桶与分类全局桶。
fn precheck_par2(rh: &RosterHttp, net: &Par2Net, cur: &Roster, e: &Entry, dev_growth: &HashMap<Fpr, u32>) -> Result<Class, Reject> {
    let (Some(body), Some(sigs)) = (e.par2_body(), e.par2_sigs()) else {
        return Err(Reject::No("bad"));
    };
    let op = body.op_code();
    // 本 Hub 支持 M1 基础集合 1–7 及经 `upgrade` 声明后的 M2 集合 16–19（`Roster::with_m2_ops`）：
    // 未知 op 或尚未经 `upgrade` 声明的 M2 op 一律回 `no … op`，不验签、不扣全局桶、不冻结。
    let is_base = (OP_GENESIS..=OP_UPGRADE).contains(&op);
    let is_m2 = matches!(op, OP_PERSON_ADD | OP_PERSON_REVOKE | OP_PERSON_ROTATE | OP_GROUP_ROTATE);
    if !(is_base || is_m2 && cur.declared_ops().contains(&op)) {
        return Err(Reject::No("op"));
    }
    // 签名块个数：创世 3 块（成员 + 组 + 人），`rotate`/`person_rotate`/`group_rotate` 2 块（旧钥 + 新钥），其余支持 op 1 块；每条最多验 3 块
    let need_sigs = match body {
        Par2Body::Genesis { .. } => 3,
        Par2Body::Rotate { .. } | Par2Body::PersonRotate { .. } | Par2Body::GroupRotate { .. } => 2,
        _ => 1,
    };
    if sigs.len() != need_sigs {
        return Err(Reject::No("bad"));
    }
    let len = cur.len();
    if len == 0 {
        if op != OP_GENESIS || e.n() != 0 || e.prev() != [0; 32] || e.hash() != net.genesis.0 {
            return Err(Reject::No("chain"));
        }
        return Ok(Class { priority: false, signer_bucket: false });
    }
    if op == OP_GENESIS || !par2_roles_allowed(body, sigs) || !sigs.iter().all(|s| par2_role_ok(cur, body, s)) {
        return Err(Reject::No("rule"));
    }
    let primary = &sigs[0];
    let priority = matches!(primary.role, SigRole::Group | SigRole::Person);
    // device 签的只能接在头上；组 / 人密钥签的（含全部 M2 op 16–19）还可以是优先条目（1 <= n < len 且 prev == acc[n-1]，基准由 pa-e2e 判）
    let chained = if e.n() == len {
        cur.head().map(|h| h.h) == Some(e.prev())
    } else {
        priority && e.n() > 0 && e.n() < len && cur.head_at(e.n() - 1).map(|h| h.h) == Some(e.prev())
    };
    if !chained {
        return Err(Reject::No("chain"));
    }
    // 软上限只挡 device 签的增长类条目（`add`、`set_home`）；按 device 的增长额度是 home 的存储策略，副本不执行
    let dev_growth_entry = !priority && matches!(body, Par2Body::Add { .. } | Par2Body::SetHome { .. });
    let used = if dev_growth_entry { dev_growth.get(&Fpr(primary.fpr)).copied().unwrap_or(0) } else { 0 };
    if over_cap(len, net.is_home, dev_growth_entry, used) {
        return Err(Reject::No("full"));
    }
    // 签名者桶只在 home 上（副本从 home 的链一口气补，按签名者限速会补不上）；分类全局桶每台 Hub 都扣（M2 op 全部走 `recovery_global`）
    take_class(rh, priority, primary.fpr, net.is_home)?;
    Ok(Class { priority, signer_bucket: net.is_home })
}

/// 条数与增长额度检查：硬上限全拒；软上限与（仅 home）单 device 额度只挡 device 签的增长类条目。
fn over_cap(len: u32, is_home: bool, dev_growth_entry: bool, dev_used: u32) -> bool {
    len >= PAR2_HARD_LIMIT || (dev_growth_entry && (len >= PAR2_SOFT_LIMIT || (is_home && dev_used >= PAR2_DEV_GROWTH_CAP)))
}

/// 按进度限时读取 `POST /hub/roster` 请求体：连续 `ROSTER_BODY_STALL`（10s）无新字节即停，总字节上限 `ROSTER_BATCH_BYTES`（64 KiB）。
async fn read_bounded_body(body: Body) -> Result<Vec<u8>, Box<Response>> {
    let mut stream = body.into_data_stream();
    let mut out = Vec::new();
    while let Some(chunk) = match tokio::time::timeout(ROSTER_BODY_STALL, stream.next()).await {
        Ok(c) => c,
        Err(_) => return Err(Box::new(no_store_text(StatusCode::REQUEST_TIMEOUT, "body timeout\n".into()))),
    } {
        let bytes = match chunk {
            Ok(b) => b,
            Err(_) => return Err(Box::new(no_store_text(StatusCode::BAD_REQUEST, "bad body\n".into()))),
        };
        if out.len().saturating_add(bytes.len()) > ROSTER_BATCH_BYTES {
            return Err(Box::new(no_store_text(StatusCode::PAYLOAD_TOO_LARGE, "payload too large\n".into())));
        }
        out.extend_from_slice(&bytes);
    }
    Ok(out)
}

enum SplitErr<'a> {
    EntryTooBig,
    TooMany,
    Malformed { good: Vec<&'a [u8]>, bad_index: usize },
}

/// 拆分连续拼接的名册条目（支持 PAR1 与 PAR2 帧头定界），强制单条 ≤ `ROSTER_ENTRY_MAX`、总条数 ≤ `ROSTER_BATCH_ENTRIES`。
fn split_entries(buf: &[u8]) -> Result<Vec<&[u8]>, SplitErr<'_>> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < buf.len() {
        if out.len() >= ROSTER_BATCH_ENTRIES {
            return Err(SplitErr::TooMany);
        }
        let rest = &buf[off..];
        let len = if rest.starts_with(b"PAR1") {
            scan_par1_len(rest)
        } else if rest.starts_with(b"PAR2") {
            scan_par2_len(rest)
        } else {
            None
        };
        let Some(len) = len else {
            let idx = out.len();
            return Err(SplitErr::Malformed { good: out, bad_index: idx });
        };
        if len > ROSTER_ENTRY_MAX {
            return Err(SplitErr::EntryTooBig);
        }
        out.push(&rest[..len]);
        off += len;
    }
    Ok(out)
}

/// 按 `pa-e2e` PAR1 线格式精确扫描单条字节长度。
fn scan_par1_len(b: &[u8]) -> Option<usize> {
    // 4 magic + 4 n + 32 prev + 1 op + 8 ts = 49
    if b.len() < 49 || &b[..4] != b"PAR1" {
        return None;
    }
    let op = b[40];
    let mut p = 49usize;
    let skip_member = |p: &mut usize| -> Option<()> {
        let cid_len = *b.get(*p)? as usize;
        // 1 len + cid + 1 kind + 32 sig_pub + 32 kex_pub
        *p = p.checked_add(1 + cid_len + 1 + 32 + 32)?;
        (*p <= b.len()).then_some(())
    };
    match op {
        1 => {
            skip_member(&mut p)?;
            p = p.checked_add(32)?; // recovery_pub
        }
        2 => skip_member(&mut p)?,
        3 => p = p.checked_add(32 + 1)?, // target + flags
        4 => p = p.checked_add(32)?,     // new_pub
        _ => return None,
    }
    p = p.checked_add(32)?; // by
    let nsig = *b.get(p)? as usize;
    p = p.checked_add(1)?.checked_add(nsig.checked_mul(64)?)?;
    (p <= b.len()).then_some(p)
}

/// 按 PAR2 线格式（`docs/specs/e2e.md` §2.2）精确扫描单条字节长度。
fn scan_par2_len(b: &[u8]) -> Option<usize> {
    // 4 magic + 1 ver + 4 n + 32 prev + 2 op + 8 ts + 4 body_len = 55
    if b.len() < 55 || &b[..4] != b"PAR2" || b[4] != 1 {
        return None;
    }
    let body_len = u32::from_be_bytes(b[51..55].try_into().ok()?) as usize;
    let mut p = 55usize.checked_add(body_len)?;
    let nsig = *b.get(p)? as usize;
    // 每块签名：1 role + 1 slot + 32 fpr + 64 sig = 98
    p = p.checked_add(1)?.checked_add(nsig.checked_mul(98)?)?;
    (p <= b.len()).then_some(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pa_e2e::{Identity, Kind, RecoveryKey};

    #[test]
    fn split_par1_concatenated_entries() {
        let dev = Identity::generate("dev").unwrap();
        let rk = RecoveryKey::generate();
        let g = Entry::genesis(&dev, &rk, 1);
        let mut r = Roster::new(g.hash());
        r.apply(g.bytes()).unwrap();
        let n1 = Identity::generate("n1").unwrap();
        let e1 = r.new_add(&dev, n1.member(Kind::Node), 2).unwrap();

        let mut buf = Vec::new();
        buf.extend_from_slice(g.bytes());
        buf.extend_from_slice(e1.bytes());
        let parts = split_entries(&buf).ok().expect("两条 PAR1 应精确拆分");
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0], g.bytes());
        assert_eq!(parts[1], e1.bytes());
    }

    #[test]
    fn split_par2_concatenated_and_trailing_malformed() {
        use pa_e2e::{HubRecord, MailboxHome, Par2Key, SetHomeTarget};

        let dev = Identity::generate("dev1").unwrap();
        let node = Identity::generate("node1").unwrap();
        let rk = RecoveryKey::generate();
        let rk2 = RecoveryKey::generate();
        let home = HubRecord {
            hub_id: "hub.home".into(),
            addrs: vec!["wss://home.example/hub".into()],
            zone: None,
            pins: vec![],
            stun: vec![],
            turn: vec![],
            order_pub: None,
        };
        let g = Roster::par2_genesis("alice", &dev, &rk, &rk, home.clone(), 1).unwrap();
        let mut r = Roster::new(g.hash());
        r.apply(g.bytes()).unwrap();
        let e1 = r.new_par2_add(Par2Key::Member(&dev), node.member(Kind::Node), MailboxHome::default(), 2).unwrap();
        r.apply(e1.bytes()).unwrap();
        let mut corp = home;
        corp.hub_id = "hub.corp".into();
        let e2 = r.new_par2_hubs(&rk, vec![corp], 3).unwrap();
        r.apply(e2.bytes()).unwrap();
        let e3 = r.new_par2_set_home(Par2Key::Member(&dev), SetHomeTarget::Node(node.fpr()), "hub.corp".into(), 1, 4).unwrap();
        r.apply(e3.bytes()).unwrap();
        let e4 = r.new_par2_rotate(&rk, &rk2, 5).unwrap();

        let all = [&g, &e1, &e2, &e3, &e4];
        let mut buf = Vec::new();
        for e in all {
            buf.extend_from_slice(e.bytes());
        }
        let parts = split_entries(&buf).ok().expect("五条 PAR2 应精确拆分");
        assert_eq!(parts.len(), 5);
        for (got, want) in parts.iter().zip(all) {
            assert_eq!(*got, want.bytes());
        }

        buf.extend_from_slice(b"PAR2\x01truncated");
        match split_entries(&buf) {
            Err(SplitErr::Malformed { good, bad_index }) => {
                assert_eq!(good.len(), 5);
                assert_eq!(bad_index, 5);
            }
            _ => panic!("尾部残帧应返回 SplitErr::Malformed"),
        }
    }

    #[test]
    fn par2_over_cap_soft_hard_and_dev_growth_boundaries() {
        // 硬上限（16384）：任何条目（含组/人密钥与吊销）在 16383 放行、16384 拒收
        assert!(!over_cap(PAR2_HARD_LIMIT - 1, true, false, 0));
        assert!(over_cap(PAR2_HARD_LIMIT, true, false, 0));
        assert!(over_cap(PAR2_HARD_LIMIT, false, false, 0));

        // 软上限（4096）：仅挡 device 增长类条目，非增长类与恢复/人密钥在 4096..16383 照收
        assert!(!over_cap(PAR2_SOFT_LIMIT - 1, true, true, 0));
        assert!(over_cap(PAR2_SOFT_LIMIT, true, true, 0));
        assert!(over_cap(PAR2_SOFT_LIMIT, false, true, 0));
        assert!(!over_cap(PAR2_SOFT_LIMIT, true, false, PAR2_DEV_GROWTH_CAP));

        // 按签名者增长额度（512）：仅在 home 上挡 device 增长类条目，副本不挡
        assert!(!over_cap(10, true, true, PAR2_DEV_GROWTH_CAP - 1));
        assert!(over_cap(10, true, true, PAR2_DEV_GROWTH_CAP));
        assert!(!over_cap(10, false, true, PAR2_DEV_GROWTH_CAP));
    }
}

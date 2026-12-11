//! 真实 `pa-hub` 连接与 `pa-e2e`（`SharedRoster` / `MemberSession` / `pairing`）驱动桥接。
//!
//! - 通过 `pa-client::mailbox::Client` 与 Hub 通信（支持多路径、SPKI 证书钉与 PAR1/PAR2 成员认证）；
//! - 名册读写统一在 [`pa_e2e::SharedRoster`] + [`pa_e2e::MemberSession`] 上执行（PAR2 下启用 `enable_m2_ops`），
//!   配对与全设备丢失自举直接驱动 [`pa_e2e::pairing`]，遵守 `MemberSession -> SharedRoster` 单向锁序与 `Handled::Retry => delivery.retry()`；
//! - `open_synced_member` 强检 `RosterState::CaughtUp`；只看不改的命令用 [`DirAccess::ReadOnly`] 打开，不推进落盘的高水位；
//! - 绝不把令牌或恢复密钥写入日志或错误串。

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use pa_client::auth::MemberAuth;
use pa_client::conn::{ConnConfig, Event as ConnEvent};
use pa_client::mailbox::{Client as MailboxClient, ClientEvent, Config as MailboxConfig, Inbox, Peer, Welcome as HubWelcome};
use pa_client::{Path as HubPath, Token};
use pa_e2e::pairing::{AcceptMachine, BootstrapConfig, BootstrapMachine, JoinConfig, JoinMachine, PairAcceptSigner};
use pa_e2e::{
    Error as E2eError, Event as E2eEvent, Handled, HubLinkEvent, Identity, Incoming, Joined, Kind, MailboxHome, MemberConfig,
    MemberSession, PairCode, Proposal, ProposalStatus, Rec, RecoveryKey, Roster, RosterState, SharedRoster, SharedRosterConfig, Step,
    WELCOME_GRACE,
};
use pa_proto::id::NetGenesis;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::config::PameshConfig;
use crate::error::{PameshError, PameshResult};
use crate::mgmt::fs_io::{
    CliIo, FILE_PENDING_GENESIS, load_token_file, read_pending_genesis_bytes, read_pinned_genesis, verify_identity_file_0600,
};
use crate::mgmt::meta::{CliMeta, is_placeholder_addr, parse_spki_pins, resolve_hub_paths};
use crate::paths::expand_tilde;

/// Hub 成员认证模式。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum MemberAuthMode {
    /// 仅使用访问令牌（兼容未开成员认证或纯令牌 Hub）。
    #[default]
    None,
    /// PAR1 成员认证（`pa/hub-auth/v1`）。
    V1,
    /// PAR2 成员认证（`pa/hub-auth/v2`，绑定 `genesis[32]`，严禁静默回退纯令牌）。
    V2,
}

/// 建立真实 Hub 连接的统一参数。
#[derive(Clone)]
pub struct HubConnectOpts {
    pub cid: String,
    pub kind: String,
    pub paths: Vec<HubPath>,
    pub token: Token,
    pub replay: Vec<String>,
    pub subs: Vec<String>,
    pub signals: bool,
    pub spki_pins: Vec<[u8; 32]>,
    pub auth: Option<MemberAuth>,
    pub timeout: Duration,
}

/// 已启动的 `pa-client` 会话包装器。
pub struct LiveHub {
    pub client: MailboxClient,
    pub inbox: Inbox,
    pub events: mpsc::Receiver<ClientEvent>,
    pub last_welcome: Option<HubWelcome>,
    pub verbose: bool,
}

impl LiveHub {
    /// 启动 `pa-client::mailbox::Client` 连向 Hub。
    pub fn start(opts: HubConnectOpts, verbose: bool) -> PameshResult<Self> {
        let dialable: Vec<HubPath> = opts.paths.into_iter().filter(|p| !is_placeholder_addr(&p.url)).collect();
        if dialable.is_empty() {
            return Err(PameshError::InvalidArg(
                "Hub 地址均为 .invalid 占位地址，无法直拨；请通过 --hub 指定实际地址（例如 SSH 隧道 ws://127.0.0.1:18800/hub）".into(),
            ));
        }

        let mut conn = ConnConfig {
            paths: dialable,
            token: opts.token,
            probe_pings: 2,
            probe_gap: Duration::from_millis(60),
            ping_timeout: Duration::from_secs(2),
            probe_timeout: Duration::from_secs(5),
            dial_timeout: opts.timeout.min(Duration::from_secs(15)),
            auth: opts.auth,
            ..ConnConfig::default()
        };
        if !opts.spki_pins.is_empty() {
            conn = conn.with_spki_pins(opts.spki_pins).map_err(PameshError::Hub)?;
        }
        let mut mcfg = MailboxConfig::new(opts.cid, conn);
        mcfg.kind = opts.kind;
        mcfg.replay = opts.replay;
        mcfg.subs = opts.subs;
        mcfg.signals = opts.signals;
        mcfg.reply_timeout = opts.timeout.min(Duration::from_secs(15));

        let (client, streams) = MailboxClient::start(mcfg).map_err(|e| PameshError::Hub(e.to_string()))?;
        Ok(Self { client, inbox: streams.inbox, events: streams.events, last_welcome: None, verbose })
    }

    /// 等待收到首帧 `Welcome`（带 `heads`、`caps`）或超时。
    pub async fn wait_welcome(&mut self, timeout: Duration, io: &mut CliIo<'_>) -> PameshResult<HubWelcome> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err(PameshError::Timeout("等待 Hub welcome 超时".into()));
            }
            match tokio::time::timeout(deadline - now, self.events.recv()).await {
                Ok(Some(ClientEvent::Welcome(w))) => {
                    self.last_welcome = Some(w.clone());
                    return Ok(w);
                }
                Ok(Some(ClientEvent::Conn(ConnEvent::AllFailed))) => {
                    return Err(PameshError::Hub("所有候选 Hub 路径均连接失败".into()));
                }
                Ok(Some(ev)) => {
                    if self.verbose {
                        let _ = writeln!(io.stderr, "[hub] {ev:?}");
                    }
                }
                Ok(None) => return Err(PameshError::Hub("Hub 事件通道提前关闭".into())),
                Err(_) => return Err(PameshError::Timeout("等待 Hub welcome 超时".into())),
            }
        }
    }

    /// 等待 `who` 可用（建连完成）并查询在线对端。
    pub async fn query_who(&mut self, timeout: Duration, io: &mut CliIo<'_>) -> PameshResult<(HubWelcome, BTreeMap<String, Peer>)> {
        let welcome = match self.last_welcome.clone() {
            Some(w) => w,
            None => self.wait_welcome(timeout, io).await?,
        };
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            match self.client.who().await {
                Ok(peers) => return Ok((welcome, peers)),
                Err(pa_client::mailbox::LinkError::NotConnected) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                Err(e) => return Err(PameshError::Hub(format!("查询在线 peer（who）失败: {e}"))),
            }
        }
    }

    /// 等待出箱清空（最多 10 秒）后优雅关闭客户端。
    pub async fn flush_and_close(self, io: &mut CliIo<'_>) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while self.client.pending() > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let rem = self.client.pending();
        if rem > 0 {
            let _ = writeln!(io.stderr, "pamesh: 还有 {rem} 条消息未确认发出");
        }
        let _ = self.client.close().await;
    }
}

/// 将 Hub 事件交给名册或配对状态机（使用共享的 `pa_gate::hub_link_event` 适配层，保持同一会话内的事件顺序）。
fn feed_hub_event(
    ev: ClientEvent,
    verbose: bool,
    io: &mut CliIo<'_>,
    feed: impl FnOnce(&HubLinkEvent) -> Result<(), E2eError>,
) -> PameshResult<()> {
    match pa_gate::hub_link_event(&ev) {
        Some(le) => feed(&le)?,
        None => {
            if verbose {
                let _ = writeln!(io.stderr, "[hub] {ev:?}");
            }
        }
    }
    Ok(())
}

/// 将一条 Hub 事件交给 `SharedRoster`。
pub fn handle_hub_event_for_shared(shared: &SharedRoster, ev: ClientEvent, verbose: bool, io: &mut CliIo<'_>) -> PameshResult<()> {
    feed_hub_event(ev, verbose, io, |le| shared.on_hub_event(le))
}

/// 按优先级解析 SPKI SHA-256 证书钉：命令行 `--spki-pin` > `cli-meta.json` > 配置文件 `[[hub]].pins`。
pub fn resolve_spki_pins(
    cli_pins: &[String],
    meta: Option<&CliMeta>,
    cfg: Option<&PameshConfig>,
    hub_id: Option<&str>,
) -> PameshResult<Vec<[u8; 32]>> {
    if !cli_pins.is_empty() {
        return parse_spki_pins(cli_pins);
    }
    if let Some(m) = meta.filter(|m| !m.hub_pins.is_empty()) {
        return parse_spki_pins(&m.hub_pins);
    }
    if let Some(c) = cfg {
        let matched = match hub_id {
            Some(hid) => c.hub.iter().find(|h| h.id == hid),
            None if c.hub.len() == 1 => c.hub.first(),
            None => None,
        };
        if let Some(h) = matched.filter(|h| !h.pins.is_empty()) {
            return parse_spki_pins(&h.pins);
        }
    }
    Ok(Vec::new())
}

/// 解析 Hub 令牌：`--token-file` / `PAMESH_TOKEN_FILE` > `PAMESH_TOKEN` > 配置 `[[hub]].token_file`。
pub fn resolve_hub_token(
    token_file: Option<&Path>,
    allow_empty: bool,
    cfg: Option<&PameshConfig>,
    hub_id: Option<&str>,
) -> PameshResult<Token> {
    if let Some(p) = token_file {
        return load_token_file(p);
    }
    if let Ok(val) = std::env::var("PAMESH_TOKEN") {
        let raw = Zeroizing::new(val);
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            if trimmed.len() < 16 {
                return Err(PameshError::InvalidArg("环境变量 PAMESH_TOKEN 令牌长度不足 16 字符".into()));
            }
            if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                return Err(PameshError::InvalidArg("环境变量 PAMESH_TOKEN 令牌含非法空白或控制字符".into()));
            }
            return Ok(Token::new(trimmed));
        }
    }
    if let Some(c) = cfg {
        let matched = match hub_id {
            Some(hid) => c.hub.iter().find(|h| h.id == hid),
            None if c.hub.len() == 1 => c.hub.first(),
            None => c.hub.iter().find(|h| h.token_file.is_some()),
        };
        if let Some(tf) = matched.and_then(|h| h.token_file.as_deref()) {
            let path = expand_tilde(tf)?;
            return load_token_file(&path);
        }
    }
    if allow_empty {
        Ok(Token::default())
    } else {
        Err(PameshError::InvalidArg("需要 Hub 令牌：请提供 0600 权限的 --token-file（或设置 PAMESH_TOKEN_FILE / PAMESH_TOKEN）".into()))
    }
}

/// 按成员认证模式构造可选 `MemberAuth`。
pub fn build_member_auth(
    mode: MemberAuthMode,
    hub_id: Option<&str>,
    genesis: Option<NetGenesis>,
    id: &Identity,
) -> PameshResult<Option<MemberAuth>> {
    match mode {
        MemberAuthMode::None => Ok(None),
        MemberAuthMode::V1 => {
            let hid = hub_id.ok_or_else(|| PameshError::InvalidArg("--member-auth v1 需要提供 --auth-hub-id".into()))?;
            let auth = pa_gate::member_auth(hid, id).map_err(PameshError::InvalidArg)?;
            Ok(Some(auth))
        }
        MemberAuthMode::V2 => {
            let hid = hub_id.ok_or_else(|| PameshError::InvalidArg("--member-auth v2 需要提供 --auth-hub-id".into()))?;
            let genesis_val = genesis.ok_or_else(|| PameshError::InvalidArg("--member-auth v2 需要已钉住的创世哈希".into()))?;
            let auth = pa_gate::member_auth_v2(hid, genesis_val, id).map_err(PameshError::InvalidArg)?;
            Ok(Some(auth))
        }
    }
}

/// 打开已钉住创世的本地成员目录并重放名册，强制要求最终状态为 [`RosterState::CaughtUp`]。
#[allow(clippy::too_many_arguments)]
pub async fn open_synced_member(
    dir: &Path,
    roster_conv: &str,
    meta: Option<&CliMeta>,
    cfg: Option<&PameshConfig>,
    cli_paths: &[String],
    token_file: Option<&Path>,
    spki_pins_raw: &[String],
    auth_mode: MemberAuthMode,
    hub_id: Option<&str>,
    enable_m2_ops: bool,
    timeout: Duration,
    verbose: bool,
    io: &mut CliIo<'_>,
) -> PameshResult<(Arc<SharedRoster>, MemberSession, LiveHub)> {
    let (shared, member, hub, state) = open_member_allow_unsettled(
        dir,
        DirAccess::ReadWrite,
        roster_conv,
        meta,
        cfg,
        cli_paths,
        token_file,
        spki_pins_raw,
        auth_mode,
        hub_id,
        enable_m2_ops,
        timeout,
        verbose,
        io,
    )
    .await?;
    let (member, hub) = require_caught_up(&shared, member, hub, state, io).await?;
    Ok((shared, member, hub))
}

/// 同步完的名册要求是 [`RosterState::CaughtUp`]：冻结时报冻结原因，别的状态按等待追平超时报错（都先关掉 Hub 连接）。
pub async fn require_caught_up(
    shared: &SharedRoster,
    member: MemberSession,
    hub: LiveHub,
    state: RosterState,
    io: &mut CliIo<'_>,
) -> PameshResult<(MemberSession, LiveHub)> {
    match state {
        RosterState::CaughtUp => Ok((member, hub)),
        RosterState::Frozen => {
            let reason = shared.frozen().unwrap_or_else(|| "未知冻结原因".into());
            hub.flush_and_close(io).await;
            Err(PameshError::E2e(format!("名册已冻结: {reason}")))
        }
        other => {
            hub.flush_and_close(io).await;
            Err(PameshError::Timeout(format!("等待名册追平超时（当前状态: {other:?}，Hub 可能存在名册扣留或回滚）")))
        }
    }
}

/// 成员目录怎么打开。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirAccess {
    /// 照常（[`MemberSession::open_dir`]）：同步时把落盘的高水位推进到 Hub 给的名册头；离线建网留下的创世条目补发到 Hub。
    ReadWrite,
    /// 只读（[`MemberSession::open_dir_read_only`]）：落盘的高水位只核对、不推进，不改成员目录里的任何文件，也不往 Hub 补发
    /// 离线创世。照样拿目录锁：守护进程开着同一个目录时报「已经有进程在用」。
    ReadOnly,
}

/// 打开成员目录并尝试同步名册，允许返回非 `CaughtUp` 状态（供 `pamesh roster status` 诊断；`roster head` 只读打开以后
/// 自己经 [`require_caught_up`] 要求追平）。
#[allow(clippy::too_many_arguments)]
pub async fn open_member_allow_unsettled(
    dir: &Path,
    access: DirAccess,
    roster_conv: &str,
    meta: Option<&CliMeta>,
    cfg: Option<&PameshConfig>,
    cli_paths: &[String],
    token_file: Option<&Path>,
    spki_pins_raw: &[String],
    auth_mode: MemberAuthMode,
    hub_id: Option<&str>,
    enable_m2_ops: bool,
    timeout: Duration,
    verbose: bool,
    io: &mut CliIo<'_>,
) -> PameshResult<(Arc<SharedRoster>, MemberSession, LiveHub, RosterState)> {
    verify_identity_file_0600(dir)?;
    let genesis_arr = read_pinned_genesis(dir)?
        .ok_or_else(|| PameshError::E2e("成员目录尚未钉住创世（请先执行 `pamesh init` 或 `pamesh pair join`）".into()))?;
    let pending_genesis = match access {
        DirAccess::ReadWrite => read_pending_genesis_bytes(dir, genesis_arr)?,
        DirAccess::ReadOnly => None,
    };
    let genesis = NetGenesis(genesis_arr);

    let shared = Arc::new(SharedRoster::new(
        genesis,
        SharedRosterConfig { roster_conv: roster_conv.to_owned(), enable_m2_ops, events: None, ..SharedRosterConfig::default() },
    )?);
    let member = match access {
        DirAccess::ReadWrite => MemberSession::open_dir(dir, shared.clone(), MemberConfig::default())?,
        DirAccess::ReadOnly => MemberSession::open_dir_read_only(dir, shared.clone(), MemberConfig::default())?,
    };

    let paths = resolve_hub_paths(cli_paths, meta, cfg)?;
    let effective_hub_id = hub_id.or_else(|| meta.and_then(|m| m.hub_id.as_deref()));
    let spki_pins = resolve_spki_pins(spki_pins_raw, meta, cfg, effective_hub_id)?;
    let auth = build_member_auth(auth_mode, effective_hub_id, Some(genesis), member.identity())?;
    let token = resolve_hub_token(token_file, auth_mode == MemberAuthMode::V2, cfg, effective_hub_id)?;

    let mut hub = LiveHub::start(
        HubConnectOpts {
            cid: member.identity().cid().to_owned(),
            kind: meta.and_then(|m| m.kind.clone()).unwrap_or_else(|| "device".into()),
            paths,
            token,
            replay: vec![roster_conv.to_owned()],
            subs: Vec::new(),
            signals: false,
            spki_pins,
            auth,
            timeout,
        },
        verbose,
    )?;

    let state = sync_shared_roster(dir, pending_genesis.as_deref(), &shared, &member, &mut hub, timeout, io).await?;
    Ok((shared, member, hub, state))
}

/// 驱动 `LiveHub` 直到 `SharedRoster` 收到 `Welcome`（必要时自动补发离线 `genesis.bin`）并追平、冻结或超时。
pub async fn sync_shared_roster(
    dir: &Path,
    pending_genesis: Option<&[u8]>,
    shared: &SharedRoster,
    member: &MemberSession,
    hub: &mut LiveHub,
    timeout: Duration,
    io: &mut CliIo<'_>,
) -> PameshResult<RosterState> {
    let rconv = shared.roster_conv().to_owned();
    let welcome = hub.wait_welcome(timeout, io).await?;
    let head = welcome.heads.as_ref().and_then(|h| h.get(&rconv).copied());
    shared.on_hub_event(&pa_gate::hub_welcome_event(&welcome))?;

    if let Some(gbytes) = pending_genesis
        && head.unwrap_or(0) == 0
    {
        hub.client.publish(&rconv, gbytes.to_vec()).await.map_err(|e| PameshError::Hub(format!("补发离线创世条目失败: {e}")))?;
    }

    let genesis_hash = shared.genesis().0;
    let mut cleaned_pending = pending_genesis.is_none();

    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if !cleaned_pending && shared.with_roster(|r| r.contains(&genesis_hash).is_some())? {
            let _ = fs::remove_file(dir.join(FILE_PENDING_GENESIS));
            cleaned_pending = true;
        }
        let state = shared.roster_state();
        if matches!(state, RosterState::CaughtUp | RosterState::Frozen) {
            return Ok(state);
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Ok(shared.roster_state());
        }
        let rem = deadline - now;
        tokio::select! {
            ev = hub.events.recv() => {
                match ev {
                    Some(ev) => handle_hub_event_for_shared(shared, ev, hub.verbose, io)?,
                    None => return Err(PameshError::Hub("Hub 事件流关闭".into())),
                }
            }
            deliv = hub.inbox.recv() => {
                let Some(d) = deliv else {
                    return Err(PameshError::Hub("Hub 收件箱关闭".into()));
                };
                if d.msg.conv == rconv {
                    let inc = Incoming {
                        conv: &d.msg.conv,
                        seq: d.msg.seq,
                        cseq: d.msg.cseq,
                        from: &d.msg.from,
                        body: &d.msg.body,
                    };
                    match member.handle(&inc) {
                        Handled::Retry => d.retry(),
                        _ => d.ack(),
                    }
                } else {
                    d.ack();
                }
            }
            _ = tokio::time::sleep(rem) => {
                return Ok(shared.roster_state());
            }
        }
    }
}

/// 发布名册提案 `Proposal` 到 `roster_conv` 并等待 Hub 回显确认生效。
pub async fn publish_and_wait_proposal(
    shared: &SharedRoster,
    member: &MemberSession,
    hub: &mut LiveHub,
    proposal: Proposal,
    timeout: Duration,
    io: &mut CliIo<'_>,
) -> PameshResult<u32> {
    let rconv = shared.roster_conv().to_owned();
    let hash = proposal.hash();
    let body = proposal.body().to_vec();
    hub.client.publish(&rconv, body).await.map_err(|e| PameshError::Hub(format!("发布名册条目失败: {e}")))?;

    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        match shared.proposal_status(&hash) {
            ProposalStatus::Applied { pos } => {
                shared.proposal_forget(&hash);
                return Ok(pos);
            }
            ProposalStatus::LostRace => {
                shared.proposal_forget(&hash);
                return Err(PameshError::E2e("名册条目竞态落败（其他设备同时追加），请按最新名册重试".into()));
            }
            ProposalStatus::Rejected(err) => {
                shared.proposal_forget(&hash);
                return Err(PameshError::Roster(err.to_string()));
            }
            ProposalStatus::Frozen => {
                shared.proposal_forget(&hash);
                return Err(PameshError::E2e(format!("名册已冻结: {}", shared.frozen().unwrap_or_default())));
            }
            ProposalStatus::Pending => {}
        }

        let now = tokio::time::Instant::now();
        if now >= deadline {
            shared.proposal_forget(&hash);
            return Err(PameshError::Timeout("等待名册条目生效超时".into()));
        }
        let rem = deadline - now;
        tokio::select! {
            ev = hub.events.recv() => {
                match ev {
                    Some(ev) => handle_hub_event_for_shared(shared, ev, hub.verbose, io)?,
                    None => return Err(PameshError::Hub("Hub 事件流关闭".into())),
                }
            }
            deliv = hub.inbox.recv() => {
                let Some(d) = deliv else {
                    return Err(PameshError::Hub("Hub 收件箱关闭".into()));
                };
                if d.msg.conv == rconv {
                    let inc = Incoming {
                        conv: &d.msg.conv,
                        seq: d.msg.seq,
                        cseq: d.msg.cseq,
                        from: &d.msg.from,
                        body: &d.msg.body,
                    };
                    match member.handle(&inc) {
                        Handled::Retry => d.retry(),
                        _ => d.ack(),
                    }
                } else {
                    d.ack();
                }
            }
            _ = tokio::time::sleep(rem) => {
                shared.proposal_forget(&hash);
                return Err(PameshError::Timeout("等待名册条目生效超时".into()));
            }
        }
    }
}

/// 在 `Roster` 中按精确 `cid`、短指纹前缀或完整 hex 前缀唯一查找成员。
pub fn find_member_in_roster(r: &Roster, query: &str, with_revoked: bool) -> PameshResult<pa_e2e::Rec> {
    let q = query.trim();
    let hits: Vec<&pa_e2e::Rec> = r
        .all()
        .filter(|x| with_revoked || !x.is_revoked())
        .filter(|x| x.member.cid == q || x.fpr.short().starts_with(q) || x.fpr.to_hex().starts_with(q))
        .collect();
    match hits.as_slice() {
        [one] => Ok((*one).clone()),
        [] => Err(PameshError::Roster(format!("未找到匹配 {q:?} 的成员"))),
        many => Err(PameshError::Roster(format!("{q:?} 匹配到 {} 个成员，请提供更精确的 cid 或指纹", many.len()))),
    }
}

/// 辅助判断是否属于重要安全事件（供日志告警判断）。
pub fn is_critical_e2e_event(ev: &E2eEvent) -> bool {
    matches!(
        ev,
        E2eEvent::RosterFork { .. }
            | E2eEvent::SecondWelcome { .. }
            | E2eEvent::SelfRevoked { .. }
            | E2eEvent::AckForeignGenesis { .. }
            | E2eEvent::RosterWithheld { .. }
            | E2eEvent::RosterRollback { .. }
            | E2eEvent::RosterUpgradeRequired { .. }
            | E2eEvent::HomeUnreachable { .. }
    )
}

fn handle_hub_event_for_join(machine: &mut JoinMachine, ev: ClientEvent, verbose: bool, io: &mut CliIo<'_>) -> PameshResult<()> {
    feed_hub_event(ev, verbose, io, |le| machine.on_hub_event(le))
}

fn handle_hub_event_for_bootstrap(machine: &mut BootstrapMachine, ev: ClientEvent, verbose: bool, io: &mut CliIo<'_>) -> PameshResult<()> {
    feed_hub_event(ev, verbose, io, |le| machine.on_hub_event(le))
}

/// 通过 `LiveHub` 驱动 [`JoinMachine`] 完成 M1/M2 配对与 `settle` 泄露观察窗。
#[allow(clippy::too_many_arguments)]
pub async fn drive_pair_join(
    dir: &Path,
    id: Identity,
    code: PairCode,
    rconv: &str,
    hub: &mut LiveHub,
    initial_welcome: &HubWelcome,
    ttl: Duration,
    settle: Duration,
    timeout: Duration,
    verbose: bool,
    io: &mut CliIo<'_>,
) -> PameshResult<(Joined, Arc<SharedRoster>, u32)> {
    let mut machine =
        JoinMachine::new(id, code, JoinConfig { roster_conv: rconv.to_owned(), enable_m2_ops: true, ..JoinConfig::default() })?;
    machine.on_hub_event(&pa_gate::hub_welcome_event(initial_welcome))?;

    let total_wait = ttl.saturating_add(WELCOME_GRACE).min(timeout.max(ttl));
    let deadline = tokio::time::Instant::now() + total_wait;

    let joined = loop {
        machine.poll_timers()?;
        match machine.poll_pin_dir(dir) {
            Ok(Step::Done(joined)) => break joined,
            Ok(Step::Publish { conv, body }) => {
                hub.client.publish(&conv, body).await.map_err(|e| PameshError::Hub(format!("发送配对签名确认失败: {e}")))?;
                continue;
            }
            Ok(Step::SubscribeReplay { conv }) => {
                hub.client.subscribe_replay(&conv).await.map_err(|e| PameshError::Hub(format!("订阅会话 {conv} 失败: {e}")))?;
                continue;
            }
            Ok(Step::Wait) => {}
            Err(E2eError::RevokedDuringJoin) => {
                return Err(PameshError::Roster(E2eError::RevokedDuringJoin.to_string()));
            }
            Err(E2eError::PairCodeLeaked(detail)) => {
                return Err(PameshError::E2e(format!(
                    "警告：收到异常欢迎消息（{}），配对码可能已泄露！请删除 {} 重新配对",
                    detail.as_deref().unwrap_or("second welcome"),
                    dir.display()
                )));
            }
            Err(e) => return Err(e.into()),
        }

        let now = tokio::time::Instant::now();
        if now >= deadline {
            let prog = machine.progress();
            let fz = machine.frozen();
            return Err(PameshError::Timeout(format!(
                "等待配对完成超时（welcomes={}，second={}，frozen={fz:?}，last_err={:?}）",
                prog.welcomes, prog.second, prog.last_err
            )));
        }
        let rem = deadline - now;
        tokio::select! {
            ev = hub.events.recv() => {
                let Some(ev) = ev else {
                    return Err(PameshError::Hub("Hub 事件通道关闭".into()));
                };
                handle_hub_event_for_join(&mut machine, ev, verbose, io)?;
            }
            deliv = hub.inbox.recv() => {
                let Some(d) = deliv else {
                    return Err(PameshError::Hub("Hub 收件箱关闭".into()));
                };
                let inc = Incoming {
                    conv: &d.msg.conv,
                    seq: d.msg.seq,
                    cseq: d.msg.cseq,
                    from: &d.msg.from,
                    body: &d.msg.body,
                };
                match machine.handle(&inc) {
                    Handled::Retry => d.retry(),
                    _ => d.ack(),
                }
            }
            _ = tokio::time::sleep(rem) => {}
        }
    };

    // settle 观察窗：继续处理 Hub 事件与收件箱检测 SecondWelcome。
    if !settle.is_zero() && machine.second_welcomes() == 0 {
        let settle_end = tokio::time::Instant::now() + settle;
        while tokio::time::Instant::now() < settle_end && machine.second_welcomes() == 0 {
            let rem = settle_end.saturating_duration_since(tokio::time::Instant::now());
            tokio::select! {
                ev = hub.events.recv() => {
                    match ev {
                        Some(ev) => handle_hub_event_for_join(&mut machine, ev, verbose, io)?,
                        None => break,
                    }
                }
                deliv = hub.inbox.recv() => {
                    let Some(d) = deliv else { break };
                    let inc = Incoming {
                        conv: &d.msg.conv,
                        seq: d.msg.seq,
                        cseq: d.msg.cseq,
                        from: &d.msg.from,
                        body: &d.msg.body,
                    };
                    match machine.handle(&inc) {
                        Handled::Retry => d.retry(),
                        _ => d.ack(),
                    }
                }
                _ = tokio::time::sleep(rem) => break,
            }
        }
    }

    let second_welcomes = machine.second_welcomes();
    let shared = machine.into_shared_roster().ok_or_else(|| PameshError::E2e("配对内部状态缺失 SharedRoster".into()))?;
    Ok((joined, shared, second_welcomes))
}

/// 通过 `LiveHub` 驱动 [`AcceptMachine`] 完成 `PAS1` 同步栅栏、`add`、`Welcome` 与 `PairAck` 验签。
#[allow(clippy::too_many_arguments)]
pub async fn drive_pair_accept(
    shared: &SharedRoster,
    member: &MemberSession,
    hub: &mut LiveHub,
    code: &PairCode,
    final_kind: Kind,
    mhome: MailboxHome,
    signer: PairAcceptSigner<'_>,
    allow_other: bool,
    timeout: Duration,
    verbose: bool,
    io: &mut CliIo<'_>,
) -> PameshResult<Rec> {
    let rconv = shared.roster_conv().to_owned();
    let mut machine = AcceptMachine::new(code, final_kind, mhome, allow_other, &rconv)?;
    let deadline = tokio::time::Instant::now() + timeout;

    loop {
        match machine.poll(shared, member, signer) {
            Ok(Step::Done(rec)) => return Ok(rec),
            Ok(Step::SubscribeReplay { conv }) => {
                if let Err(e) = hub.client.subscribe_replay(&conv).await {
                    let _ = machine.cancel(shared);
                    return Err(PameshError::Hub(format!("订阅配对会话 {conv} 失败: {e}")));
                }
                continue;
            }
            Ok(Step::Publish { conv, body }) => {
                if let Err(e) = hub.client.publish(&conv, body).await {
                    let _ = machine.cancel(shared);
                    return Err(PameshError::Hub(format!("发布配对/名册消息至 {conv} 失败: {e}")));
                }
                continue;
            }
            Ok(Step::Wait) => {}
            Err(E2eError::AddedByOther { adder, at }) => {
                return Err(PameshError::Roster(format!(
                    "目标成员公钥已在第 {at} 条由 {adder} 加入名册；如确认需要重新配对覆盖历史归属，可加 `--already-added` 重试"
                )));
            }
            Err(E2eError::Roster(e)) => return Err(PameshError::Roster(e.to_string())),
            Err(e) => return Err(e.into()),
        }

        let now = tokio::time::Instant::now();
        if now >= deadline {
            let cancelled = machine.cancel(shared);
            let msg = if cancelled.welcome_sent {
                "等待新成员返回配对确认（PairAck）超时（add 与欢迎已发出，请用 `pamesh roster show` 核对）"
            } else if cancelled.entry_sent {
                "等待名册条目生效超时（add 已发出，请用 `pamesh roster show` 核对）"
            } else {
                "等待配对会话同步超时"
            };
            return Err(PameshError::Timeout(msg.into()));
        }
        let rem = deadline - now;
        tokio::select! {
            ev = hub.events.recv() => {
                let Some(ev) = ev else {
                    let _ = machine.cancel(shared);
                    return Err(PameshError::Hub("Hub 事件流关闭".into()));
                };
                if let Err(e) = handle_hub_event_for_shared(shared, ev, verbose, io) {
                    let _ = machine.cancel(shared);
                    return Err(e);
                }
            }
            deliv = hub.inbox.recv() => {
                let Some(d) = deliv else {
                    let _ = machine.cancel(shared);
                    return Err(PameshError::Hub("Hub 收件箱关闭".into()));
                };
                let inc = Incoming {
                    conv: &d.msg.conv,
                    seq: d.msg.seq,
                    cseq: d.msg.cseq,
                    from: &d.msg.from,
                    body: &d.msg.body,
                };
                match machine.handle(&inc, shared, member) {
                    Handled::Retry => d.retry(),
                    _ => d.ack(),
                }
            }
            _ = tokio::time::sleep(rem) => {}
        }
    }
}

/// 通过 `LiveHub` 驱动 [`BootstrapMachine`] 完成全设备丢失恢复自举。
#[allow(clippy::too_many_arguments)]
pub async fn drive_bootstrap(
    dir: &Path,
    id: Identity,
    rk: RecoveryKey,
    rconv: &str,
    hub: &mut LiveHub,
    initial_welcome: &HubWelcome,
    timeout: Duration,
    verbose: bool,
    io: &mut CliIo<'_>,
) -> PameshResult<(Rec, Arc<SharedRoster>)> {
    let mut machine = BootstrapMachine::new(
        id,
        rk,
        BootstrapConfig { roster_conv: rconv.to_owned(), enable_m2_ops: true, ..BootstrapConfig::default() },
    )?;
    machine.on_hub_event(&pa_gate::hub_welcome_event(initial_welcome))?;

    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        machine.poll_timers()?;
        match machine.poll_pin_dir(dir) {
            Ok(Step::Done(rec)) => {
                let shared = machine.into_shared_roster().ok_or_else(|| PameshError::E2e("自举内部状态缺失 SharedRoster".into()))?;
                return Ok((rec, shared));
            }
            Ok(Step::Publish { conv, body }) => {
                hub.client.publish(&conv, body).await.map_err(|e| PameshError::Hub(format!("发布自举 add 条目失败: {e}")))?;
                continue;
            }
            Ok(Step::SubscribeReplay { conv }) => {
                hub.client.subscribe_replay(&conv).await.map_err(|e| PameshError::Hub(format!("订阅会话 {conv} 失败: {e}")))?;
                continue;
            }
            Ok(Step::Wait) => {}
            Err(E2eError::LostRace) => {
                if tokio::time::Instant::now() < deadline {
                    continue;
                }
                return Err(PameshError::Timeout("自举条目持续竞态落败直至超时（使用同一身份目录重跑会继续）".into()));
            }
            Err(e) => return Err(e.into()),
        }

        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(PameshError::Timeout("等待自举条目生效超时（使用同一身份目录重跑会继续）".into()));
        }
        let rem = deadline - now;
        tokio::select! {
            ev = hub.events.recv() => {
                let Some(ev) = ev else {
                    return Err(PameshError::Hub("Hub 事件流关闭".into()));
                };
                handle_hub_event_for_bootstrap(&mut machine, ev, verbose, io)?;
            }
            deliv = hub.inbox.recv() => {
                let Some(d) = deliv else {
                    return Err(PameshError::Hub("Hub 收件箱关闭".into()));
                };
                let inc = Incoming {
                    conv: &d.msg.conv,
                    seq: d.msg.seq,
                    cseq: d.msg.cseq,
                    from: &d.msg.from,
                    body: &d.msg.body,
                };
                match machine.handle(&inc) {
                    Handled::Retry => d.retry(),
                    _ => d.ack(),
                }
            }
            _ = tokio::time::sleep(rem) => {}
        }
    }
}

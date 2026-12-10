//! 策略表、M2 人层接缝与 M3 授权票接缝（`docs/specs/gate-policy.md` §3、§4）。
//! 纯数据与纯同步判定，不碰网络。

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

use pa_proto::id::{Fpr, Kind, NetGenesis, RosterState};
use tokio::sync::watch;

use crate::error::{GateError, InvalidPersonId, PolicyError};
use crate::service::{
    SVC_APPROVE, SVC_FILES_PUSH, SVC_FWD_TCP, SVC_SCREEN_INPUT, SVC_SCREEN_VIEW, SVC_TASK_DISPATCH, SVC_TERM_ATTACH, SVC_TERM_INPUT,
    ServiceId,
};

/// 一个对端成员在网关里的只读视图（在册、未吊销）。
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct GatePeer {
    pub cid: String,
    pub fpr: Fpr,
    pub kind: Kind,
}

/// 对端和本端是不是同一个人（名册里人这一层，`docs/specs/gate-policy.md` §4.3）。M2 之前单人网恒为 [`PeerPerson::Same`]。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PeerPerson {
    Same,
    /// 不同的人；`ticket` = 这次连接/开流带了经 [`TicketVerifier`] 验过的有效授权票。
    Cross {
        ticket: bool,
    },
}

/// 策略行匹配哪些对端。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PeerSelector {
    /// 同一个人名下的任何可建 Link 成员（不含 `Kind::Web`）。
    SamePerson,
    /// 同一个人名下、这一种类的成员（不可选 `Kind::Web`）。
    SamePersonKind(Kind),
    /// 指定成员（按 FPR，不按 cid：cid 吊销后可以复用）。跨人时还要 [`CrossPerson::Ticket`] 和有效的票。
    Member(Fpr),
    /// 任何跨人的可建 Link 成员（必须配 [`CrossPerson::Ticket`]）。
    CrossPerson,
}

/// 跨人怎么办（`docs/specs/gate-policy.md` §3.1：每一行默认要求同一个人，哪一行允许带票就在哪一行写）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CrossPerson {
    /// 跨人拒（默认）。
    #[default]
    Deny,
    /// 跨人带有效授权票可以开（M3；跨人不可票清单里的服务不能配）。
    Ticket,
}

/// 策略行管哪个方向。入站、出站分开配、分开判：出站行绝不授权入站 [`crate::GateNode::serve`]，反之亦然
/// （`docs/specs/gate-policy.md` §3.2：device 往 node 推 `files.push` 不等于 device 收 node 推来的 `files.push`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PolicyDir {
    /// 对方开、本端收（[`crate::GateNode::serve`]）。
    Inbound,
    /// 本端开、对方收（[`crate::Gate::open`]）。
    Outbound,
}

/// 策略的键。`(net, local_identity)` 隔离：同一台机器上不同网、不同本地身份的策略互不相干；`dir` 区分方向。
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PolicyKey {
    pub net: NetGenesis,
    /// 本地身份的 FPR（一个节点守护进程可以同时有 node、device 两个身份，`Gate::open` 显式带，没有默认值）。
    pub local_identity: Fpr,
    pub dir: PolicyDir,
    pub service: ServiceId,
    pub peer: PeerSelector,
}

/// 一行策略：键 + 跨人规则。
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PolicyRule {
    pub key: PolicyKey,
    pub cross: CrossPerson,
}

impl PolicyRule {
    /// 同一个人的一行（最常见的写法）。
    pub fn same_person(net: NetGenesis, local_identity: Fpr, dir: PolicyDir, service: ServiceId, peer: PeerSelector) -> PolicyRule {
        PolicyRule { key: PolicyKey { net, local_identity, dir, service, peer }, cross: CrossPerson::Deny }
    }

    /// 跨人带票的一行（仅对可票服务如 `task.dispatch` 合法，`PolicyTable::insert` 会硬校验）。
    pub fn cross_ticket(net: NetGenesis, local_identity: Fpr, dir: PolicyDir, service: ServiceId, peer: PeerSelector) -> PolicyRule {
        PolicyRule { key: PolicyKey { net, local_identity, dir, service, peer }, cross: CrossPerson::Ticket }
    }

    fn matches(&self, ctx: &PolicyCtx) -> bool {
        match ctx.peer_person {
            PeerPerson::Same => match self.key.peer {
                PeerSelector::SamePerson => true,
                PeerSelector::SamePersonKind(k) => k == ctx.peer.kind,
                PeerSelector::Member(f) => f == ctx.peer.fpr,
                PeerSelector::CrossPerson => false,
            },
            PeerPerson::Cross { ticket } => {
                ticket
                    && self.cross == CrossPerson::Ticket
                    && ctx.service.cross_ticketable()
                    && match self.key.peer {
                        PeerSelector::CrossPerson => true,
                        PeerSelector::Member(f) => f == ctx.peer.fpr,
                        PeerSelector::SamePerson | PeerSelector::SamePersonKind(_) => false,
                    }
            }
        }
    }

    fn matches_cross_peer(&self, peer_fpr: &Fpr) -> bool {
        self.cross == CrossPerson::Ticket
            && self.key.service.cross_ticketable()
            && match self.key.peer {
                PeerSelector::CrossPerson => true,
                PeerSelector::Member(f) => f == *peer_fpr,
                PeerSelector::SamePerson | PeerSelector::SamePersonKind(_) => false,
            }
    }
}

/// 一次开流的判定输入。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyCtx {
    pub net: NetGenesis,
    pub local_identity: Fpr,
    /// 本地身份的种类（出站动作类要求本端是 device；`Kind::Web` 一律拒）。
    pub local_kind: Kind,
    pub dir: PolicyDir,
    pub service: ServiceId,
    pub peer: GatePeer,
    pub peer_person: PeerPerson,
    /// 动作类服务（[`ServiceId::is_action`]）。判定时和服务名本身取「或」：调用方填 `false` 也绕不过动作类的规则。
    pub action: bool,
}

impl PolicyCtx {
    pub fn new(
        net: NetGenesis,
        local_identity: Fpr,
        local_kind: Kind,
        dir: PolicyDir,
        service: ServiceId,
        peer: GatePeer,
        peer_person: PeerPerson,
    ) -> PolicyCtx {
        let action = service.is_action();
        PolicyCtx { net, local_identity, local_kind, dir, service, peer, peer_person, action }
    }
}

type Group = (NetGenesis, Fpr, PolicyDir, ServiceId);

/// 策略表：按 `(net, local_identity, dir, service)` 分组的若干行。默认拒（没有行 = 拒）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicyTable {
    rules: HashMap<Group, Vec<PolicyRule>>,
}

impl PolicyTable {
    pub fn new() -> PolicyTable {
        PolicyTable::default()
    }

    /// 构造某张网某个本地身份的默认策略表，严格对齐 `docs/specs/gate-policy.md` §3.2 的 8 个核心服务方向矩阵：
    /// - `Kind::Web`：返回空表（Web 成员绝不建 Link）。
    /// - `Kind::Node`：
    ///   - 入站：`term.attach` / `term.input` / `approve` / `screen.view` / `screen.input` 仅同人 `Device`；
    ///     `files.push` 同人 `Device` / `Node`；`task.dispatch` 同人 `Node` / `Device` 及跨人带票（无票仍拒）；`fwd.tcp` 默认关。
    ///   - 出站：`task.dispatch` 同人 `Node` 及跨人带票；`files.push` 仅同人 `Node`（**不含**向 `Device` 推文件）。
    /// - `Kind::Device`：
    ///   - 入站：仅 `files.push` 同人 `Device`（**绝不**默认收 `Node` 推来的文件，打开属放宽红线）；其余全拒。
    ///   - 出站：`term.attach` / `term.input` / `approve` / `screen.view` / `screen.input` 向同人 `Node`；
    ///     `task.dispatch` 向同人 `Node` 及跨人带票；`files.push` 向同人 `Node` / `Device`；`fwd.tcp` 默认关。
    pub fn default_for_net(net: NetGenesis, local_fpr: Fpr, local_kind: Kind) -> PolicyTable {
        let mut t = PolicyTable::new();
        t.add_defaults_for_identity(net, local_fpr, local_kind);
        t
    }

    /// 向已有策略表追加某个本地身份在某张网上的默认策略行（`docs/specs/gate-policy.md` §3.2）（供同机多身份共享同一张 `PolicyTable`）。
    /// 幂等：已存在的行自动跳过。
    pub fn add_defaults_for_identity(&mut self, net: NetGenesis, local_fpr: Fpr, local_kind: Kind) {
        use PolicyDir::{Inbound, Outbound};
        let mut push = |r: PolicyRule| {
            let _ = self.insert(r);
        };
        match local_kind {
            Kind::Web => {}
            Kind::Node => {
                // 入站（`docs/specs/gate-policy.md` §3.2）
                for svc in [SVC_TERM_ATTACH, SVC_TERM_INPUT, SVC_APPROVE, SVC_SCREEN_VIEW, SVC_SCREEN_INPUT] {
                    push(PolicyRule::same_person(net, local_fpr, Inbound, svc, PeerSelector::SamePersonKind(Kind::Device)));
                }
                push(PolicyRule::same_person(net, local_fpr, Inbound, SVC_FILES_PUSH, PeerSelector::SamePersonKind(Kind::Device)));
                push(PolicyRule::same_person(net, local_fpr, Inbound, SVC_FILES_PUSH, PeerSelector::SamePersonKind(Kind::Node)));
                push(PolicyRule::same_person(net, local_fpr, Inbound, SVC_TASK_DISPATCH, PeerSelector::SamePersonKind(Kind::Device)));
                push(PolicyRule::same_person(net, local_fpr, Inbound, SVC_TASK_DISPATCH, PeerSelector::SamePersonKind(Kind::Node)));
                push(PolicyRule::cross_ticket(net, local_fpr, Inbound, SVC_TASK_DISPATCH, PeerSelector::CrossPerson));
                // 出站（node 仅向同人 node 推产物与派活，可持有效票跨人派活；绝不默认向 device 推文件；无动作出站；fwd.tcp 默认关）
                push(PolicyRule::same_person(net, local_fpr, Outbound, SVC_TASK_DISPATCH, PeerSelector::SamePersonKind(Kind::Node)));
                push(PolicyRule::cross_ticket(net, local_fpr, Outbound, SVC_TASK_DISPATCH, PeerSelector::CrossPerson));
                push(PolicyRule::same_person(net, local_fpr, Outbound, SVC_FILES_PUSH, PeerSelector::SamePersonKind(Kind::Node)));
            }
            Kind::Device => {
                // 入站（device 默认只收同人 device 推来的 files.push；绝不收 node 推来的 files.push；绝不收 fwd.tcp）
                push(PolicyRule::same_person(net, local_fpr, Inbound, SVC_FILES_PUSH, PeerSelector::SamePersonKind(Kind::Device)));
                // 出站（device 向同人 node 开终端/输入/审批/屏幕/键鼠/派活/推文件，向同人 device 推文件，可持有效票跨人派活；fwd.tcp 默认关）
                for svc in [SVC_TERM_ATTACH, SVC_TERM_INPUT, SVC_APPROVE, SVC_SCREEN_VIEW, SVC_SCREEN_INPUT] {
                    push(PolicyRule::same_person(net, local_fpr, Outbound, svc, PeerSelector::SamePersonKind(Kind::Node)));
                }
                push(PolicyRule::same_person(net, local_fpr, Outbound, SVC_TASK_DISPATCH, PeerSelector::SamePersonKind(Kind::Node)));
                push(PolicyRule::cross_ticket(net, local_fpr, Outbound, SVC_TASK_DISPATCH, PeerSelector::CrossPerson));
                push(PolicyRule::same_person(net, local_fpr, Outbound, SVC_FILES_PUSH, PeerSelector::SamePersonKind(Kind::Node)));
                push(PolicyRule::same_person(net, local_fpr, Outbound, SVC_FILES_PUSH, PeerSelector::SamePersonKind(Kind::Device)));
            }
        }
    }

    /// 加一行。跨人不可票清单里的服务配 `Ticket` 报 [`PolicyError::NotTicketable`]；选择器和跨人规则对不上、选中 `Kind::Web`、
    /// 或违反硬编码服务方向种类不变量（如 `fwd.tcp` 反向或节点承载服务出站指 `Kind::Device`）报 [`PolicyError::Inconsistent`]；
    /// 重复报 [`PolicyError::Duplicate`]。出错时表不变。
    pub fn insert(&mut self, rule: PolicyRule) -> Result<(), PolicyError> {
        let k = &rule.key;
        if matches!(k.peer, PeerSelector::SamePersonKind(Kind::Web)) {
            return Err(PolicyError::Inconsistent);
        }
        match (k.peer, rule.cross) {
            (PeerSelector::SamePerson | PeerSelector::SamePersonKind(_), CrossPerson::Ticket)
            | (PeerSelector::CrossPerson, CrossPerson::Deny) => return Err(PolicyError::Inconsistent),
            _ => {}
        }
        if rule.cross == CrossPerson::Ticket && !k.service.cross_ticketable() {
            return Err(PolicyError::NotTicketable(k.service.clone()));
        }
        if k.service == SVC_FWD_TCP {
            match (k.dir, k.peer) {
                (PolicyDir::Inbound, PeerSelector::SamePersonKind(Kind::Node))
                | (PolicyDir::Outbound, PeerSelector::SamePersonKind(Kind::Device)) => return Err(PolicyError::Inconsistent),
                _ => {}
            }
        }
        if k.service.is_node_hosted() && k.dir == PolicyDir::Outbound && matches!(k.peer, PeerSelector::SamePersonKind(Kind::Device)) {
            return Err(PolicyError::Inconsistent);
        }
        let group = self.rules.entry((k.net, k.local_identity, k.dir, k.service.clone())).or_default();
        if group.contains(&rule) {
            return Err(PolicyError::Duplicate);
        }
        group.push(rule);
        Ok(())
    }

    /// 删掉一行策略（用于策略收紧，`docs/specs/gate-policy.md` §2 第 1 条、§5.2）。删到了返回 `true`。
    pub fn remove(&mut self, rule: &PolicyRule) -> bool {
        let k = &rule.key;
        let gk = (k.net, k.local_identity, k.dir, k.service.clone());
        let Some(group) = self.rules.get_mut(&gk) else { return false };
        let before = group.len();
        group.retain(|r| r != rule);
        let removed = group.len() != before;
        if group.is_empty() {
            self.rules.remove(&gk);
        }
        removed
    }

    /// 判断 `self` 是否是 `base` 的纯收紧（支持删行与选择器偏序收窄，如 `SamePerson` → `SamePersonKind` / `Member`，
    /// 绝不允许任何放宽；`docs/specs/gate-policy.md` §2 第 1 条）。
    pub fn is_tightening_of(&self, base: &PolicyTable) -> bool {
        self.rules().all(|r| {
            let k = &r.key;
            let Some(base_group) = base.rules.get(&(k.net, k.local_identity, k.dir, k.service.clone())) else {
                return false;
            };
            rule_covered_by_group(r, base_group)
        })
    }

    /// 这个本地身份在这张网上有没有这个服务的**入站**策略行（[`crate::GateNode::serve`] 用：没有入站行的服务不让注册；
    /// 出站行不算）。
    pub fn has_inbound(&self, net: &NetGenesis, local_identity: &Fpr, service: &ServiceId) -> bool {
        self.rules.contains_key(&(*net, *local_identity, PolicyDir::Inbound, service.clone()))
    }

    /// 全部策略行（诊断用，顺序不定）。
    pub fn rules(&self) -> impl Iterator<Item = &PolicyRule> {
        self.rules.values().flatten()
    }

    /// 连接级检查用：某 `(net, local_identity, dir)` 下是否存在允许跨人带票建连的策略行匹配 `peer`（同时核对服务承载种类不变量；`docs/specs/gate-policy.md` §4.1）。
    pub(crate) fn allows_cross_conn(
        &self,
        net: NetGenesis,
        local_identity: &Fpr,
        local_kind: Kind,
        dir: PolicyDir,
        peer_fpr: &Fpr,
        peer_kind: Kind,
    ) -> bool {
        self.rules.iter().any(|((n, loc, d, svc), rules)| {
            *n == net
                && loc == local_identity
                && *d == dir
                && svc.cross_ticketable()
                && service_kinds_allowed(svc, dir, local_kind, peer_kind)
                && rules.iter().any(|r| r.matches_cross_peer(peer_fpr))
        })
    }

    /// `GatedRoster` 用：某 `(net, local_identity)` 在入站或出站任一方向是否存在匹配 `(peer_fpr, peer_kind)` 的跨人带票策略行。
    pub(crate) fn cross_candidate_dirs(
        &self,
        net: NetGenesis,
        local_identity: &Fpr,
        local_kind: Kind,
        peer_fpr: &Fpr,
        peer_kind: Kind,
    ) -> (bool, bool) {
        let mut inbound = false;
        let mut outbound = false;
        for ((n, loc, d, svc), rules) in &self.rules {
            if *n == net
                && loc == local_identity
                && svc.cross_ticketable()
                && service_kinds_allowed(svc, *d, local_kind, peer_kind)
                && rules.iter().any(|r| r.matches_cross_peer(peer_fpr))
            {
                match d {
                    PolicyDir::Inbound => inbound = true,
                    PolicyDir::Outbound => outbound = true,
                }
            }
        }
        (inbound, outbound)
    }

    /// 只判策略层（不看名册新鲜度）：入站服务可见性（`ConnPolicy::allow_service`）和 [`decide`](Self::decide) 共用。
    /// 按 `ctx.dir` 只查这个方向的行；编进代码的不变量：
    /// 1. 双方必须都是可建 Link 的成员（`Kind::Web` 一律拒）；
    /// 2. `fwd.tcp` 硬禁反向（仅 `Device → Node`，禁止 `Node → Device` / `Node → Node` / `Device → Device`）；
    /// 3. 节点承载的核心服务（`term.*`、`approve`、`screen.*`、`task.dispatch`、`fwd.tcp`）入站本端为 `Kind::Node`、出站对端为 `Kind::Node`；
    /// 4. 动作类服务入站要求对端是 `Kind::Device`、出站要求本端是 `Kind::Device`；
    /// 5. 跨人不可票清单里的服务跨人一律拒。
    pub fn allows(&self, ctx: &PolicyCtx) -> bool {
        if !ctx.local_kind.can_link() || !ctx.peer.kind.can_link() {
            return false;
        }
        if !service_kinds_allowed(&ctx.service, ctx.dir, ctx.local_kind, ctx.peer.kind) {
            return false;
        }
        let action = ctx.action || ctx.service.is_action();
        let Some(rules) = self.rules.get(&(ctx.net, ctx.local_identity, ctx.dir, ctx.service.clone())) else { return false };
        let device = match ctx.dir {
            PolicyDir::Inbound => ctx.peer.kind,
            PolicyDir::Outbound => ctx.local_kind,
        };
        if action && device != Kind::Device {
            return false;
        }
        if matches!(ctx.peer_person, PeerPerson::Cross { .. }) && !ctx.service.cross_ticketable() {
            return false;
        }
        rules.iter().any(|r| r.matches(ctx))
    }

    /// 判一次开流：策略（[`allows`](Self::allows)）→ 名册新鲜。策略层的任何不过都是 [`GateError::Denied`]（防枚举），
    /// 过了才看名册：`HomeUnreachable` 只拒动作类（数据类照常，要新建会话时由 `pa-link` 拒，
    /// `docs/specs/gate-policy.md` §5.1）；`Frozen` 拒一切新开；`Behind` 只拒动作类。
    pub fn decide(&self, ctx: &PolicyCtx, state: RosterState) -> Result<(), GateError> {
        if !self.allows(ctx) {
            return Err(GateError::Denied);
        }
        let action = ctx.action || ctx.service.is_action();
        match state {
            RosterState::CaughtUp => Ok(()),
            RosterState::HomeUnreachable if action => Err(GateError::HomeUnreachable),
            RosterState::HomeUnreachable => Ok(()),
            RosterState::Frozen => Err(GateError::RosterStale),
            RosterState::Behind if action => Err(GateError::RosterStale),
            RosterState::Behind => Ok(()),
        }
    }
}

/// 编进代码的服务方向/种类不变量（`docs/specs/gate-policy.md` §2 第 3 条）：
/// - `fwd.tcp` 仅允许 `Device → Node`（严禁 `Node → Device` 反向与 `Node → Node` / `Device → Device`）；
/// - 节点承载的核心服务（`term.*`、`approve`、`screen.*`、`task.dispatch`、`fwd.tcp`）入站本端为 `Kind::Node`、出站对端为 `Kind::Node`。
fn service_kinds_allowed(service: &ServiceId, dir: PolicyDir, local_kind: Kind, peer_kind: Kind) -> bool {
    if service == &SVC_FWD_TCP {
        return match dir {
            PolicyDir::Inbound => local_kind == Kind::Node && peer_kind == Kind::Device,
            PolicyDir::Outbound => local_kind == Kind::Device && peer_kind == Kind::Node,
        };
    }
    if service.is_node_hosted() {
        let host_kind = match dir {
            PolicyDir::Inbound => local_kind,
            PolicyDir::Outbound => peer_kind,
        };
        if host_kind != Kind::Node {
            return false;
        }
    }
    true
}

/// 校验新规则 `r` 允许的全部同人/跨人集合是否为 `base_group` 的子集（偏序收窄判定）。
fn rule_covered_by_group(r: &PolicyRule, base_group: &[PolicyRule]) -> bool {
    let base_has_all_same = || {
        base_group.iter().any(|b| b.key.peer == PeerSelector::SamePerson)
            || (base_group.iter().any(|b| b.key.peer == PeerSelector::SamePersonKind(Kind::Device))
                && base_group.iter().any(|b| b.key.peer == PeerSelector::SamePersonKind(Kind::Node)))
    };
    let same_ok = match r.key.peer {
        PeerSelector::CrossPerson => true,
        PeerSelector::SamePerson => base_has_all_same(),
        PeerSelector::SamePersonKind(k) => {
            base_group.iter().any(|b| matches!(b.key.peer, PeerSelector::SamePerson) || b.key.peer == PeerSelector::SamePersonKind(k))
        }
        PeerSelector::Member(f) => base_has_all_same() || base_group.iter().any(|b| b.key.peer == PeerSelector::Member(f)),
    };
    let cross_ok = match (r.key.peer, r.cross) {
        (_, CrossPerson::Deny) => true,
        (PeerSelector::CrossPerson, CrossPerson::Ticket) => {
            base_group.iter().any(|b| b.key.peer == PeerSelector::CrossPerson && b.cross == CrossPerson::Ticket)
        }
        (PeerSelector::Member(f), CrossPerson::Ticket) => base_group
            .iter()
            .any(|b| b.cross == CrossPerson::Ticket && (b.key.peer == PeerSelector::CrossPerson || b.key.peer == PeerSelector::Member(f))),
        _ => false,
    };
    same_ok && cross_ok
}

// ═════════════ M2 人层接缝（docs/specs/gate-policy.md §4.3）═════════════

/// 名册里「人」的唯一标识（`[a-z0-9._-]{1,24}`）。
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PersonId(String);

impl PersonId {
    pub fn new(pid: impl Into<String>) -> Result<PersonId, InvalidPersonId> {
        let s = pid.into();
        let ok = !s.is_empty()
            && s.len() <= 24
            && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'));
        if ok { Ok(PersonId(s)) } else { Err(InvalidPersonId) }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PersonId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// 成员归属人查询器（M2 人层接缝）。
///
/// 必须同步、快速、无阻塞；无法确定归属或内部锁中毒时必须返回 `None`（fail-closed：按跨人无票处理，绝不误判为同人）。
pub trait PersonResolver: Send + Sync + 'static {
    /// 查询 `net` 中指纹为 `member` 的成员属于哪个人。
    fn owner_of(&self, net: NetGenesis, member: &Fpr) -> Option<PersonId>;

    /// 两个成员是否明确属于同一个人（任一侧未知或失败均返回 `false`，fail-closed）。
    fn is_same_person(&self, net: NetGenesis, a: &Fpr, b: &Fpr) -> bool {
        match (self.owner_of(net, a), self.owner_of(net, b)) {
            (Some(pa), Some(pb)) => pa == pb,
            _ => false,
        }
    }

    /// 可选的变化通知：人归属变更（如成员移至他人名下、人被吊销）时加一，驱动网关重判（`docs/specs/gate-policy.md` §5.2）。
    fn changes(&self) -> Option<watch::Receiver<u64>> {
        None
    }
}

/// M1 单人网默认解析器：同一张网内所有在册成员属于同一个人。
#[derive(Clone, Copy, Debug, Default)]
pub struct SinglePerson;

impl PersonResolver for SinglePerson {
    fn owner_of(&self, _net: NetGenesis, _member: &Fpr) -> Option<PersonId> {
        Some(PersonId("self".into()))
    }
}

/// 线程安全的多人归属目录（供 M2 接入与多人对抗测试）。
///
/// **安全状态锁**：严禁 `into_inner()`；一旦锁中毒，[`owner_of`](Self::owner_of) 恒返回 `None`（fail-closed），
/// 所有写操作返回 `Err(GateError::Closed)`。
pub struct PersonDirectory {
    owners: Mutex<HashMap<(NetGenesis, Fpr), PersonId>>,
    tx: watch::Sender<u64>,
}

impl Default for PersonDirectory {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for PersonDirectory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PersonDirectory").finish_non_exhaustive()
    }
}

impl PersonDirectory {
    pub fn new() -> PersonDirectory {
        let (tx, _) = watch::channel(0);
        PersonDirectory { owners: Mutex::new(HashMap::new()), tx }
    }

    /// 绑定或更新成员归属人，同时通知监听方触发运行中通道重判（`docs/specs/gate-policy.md` §5.2）。
    pub fn set_owner(&self, net: NetGenesis, member: Fpr, owner: PersonId) -> Result<(), GateError> {
        let mut g = self.owners.lock().map_err(|_| {
            tracing::error!(net = ?net, "pa-gate: person directory lock poisoned; failing closed");
            GateError::Closed
        })?;
        g.insert((net, member), owner);
        drop(g);
        self.tx.send_modify(|v| *v = v.wrapping_add(1));
        Ok(())
    }

    /// 移除成员归属（移除后该成员对任何人按未知/跨人处理，fail-closed）。
    pub fn remove_member(&self, net: NetGenesis, member: &Fpr) -> Result<bool, GateError> {
        let mut g = self.owners.lock().map_err(|_| {
            tracing::error!(net = ?net, "pa-gate: person directory lock poisoned; failing closed");
            GateError::Closed
        })?;
        let removed = g.remove(&(net, *member)).is_some();
        drop(g);
        if removed {
            self.tx.send_modify(|v| *v = v.wrapping_add(1));
        }
        Ok(removed)
    }

    /// 吊销某张网下某个人名下的全部成员归属（对应 M2 `person_revoke`）。
    pub fn revoke_person(&self, net: NetGenesis, owner: &PersonId) -> Result<usize, GateError> {
        let mut g = self.owners.lock().map_err(|_| {
            tracing::error!(net = ?net, "pa-gate: person directory lock poisoned; failing closed");
            GateError::Closed
        })?;
        let before = g.len();
        g.retain(|(n, _), p| !(*n == net && p == owner));
        let removed = before - g.len();
        drop(g);
        if removed > 0 {
            self.tx.send_modify(|v| *v = v.wrapping_add(1));
        }
        Ok(removed)
    }

    /// 单元测试注入锁中毒用（只在本 crate 单元测试编译，不暴露到公开 API）。
    #[cfg(test)]
    pub(crate) fn with_lock_for_test<R>(&self, f: impl FnOnce(&mut HashMap<(NetGenesis, Fpr), PersonId>) -> R) -> Result<R, GateError> {
        let mut g = self.owners.lock().map_err(|_| GateError::Closed)?;
        Ok(f(&mut g))
    }
}

impl PersonResolver for PersonDirectory {
    fn owner_of(&self, net: NetGenesis, member: &Fpr) -> Option<PersonId> {
        let Ok(g) = self.owners.lock() else {
            tracing::error!(net = ?net, "pa-gate: person directory lock poisoned; failing closed");
            return None;
        };
        g.get(&(net, *member)).cloned()
    }

    fn changes(&self) -> Option<watch::Receiver<u64>> {
        Some(self.tx.subscribe())
    }
}

// ═════════════ M3 授权票接缝（docs/specs/gate-policy.md §4.3）═════════════

/// 授权票验证请求：票必须绑定网创世（防跨网复用）和持票人 FPR（防转手）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TicketQuery<'a> {
    pub net: NetGenesis,
    pub local_identity: Fpr,
    pub peer: Fpr,
    pub dir: PolicyDir,
    /// 连接级检查（`ConnPolicy::check` / `GatedRoster`）为 `None`；开流级检查为 `Some(&ServiceId)`。
    pub service: Option<&'a ServiceId>,
    /// OPEN 参数携带的原始票据字节（连接级预存票据场景下可为 `None`）。
    pub raw_ticket: Option<&'a [u8]>,
}

/// 授权票验证通过后的授权结论（M3 接缝）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TicketGrant {
    /// 票据唯一标识（用于运行中撤销或到期重判，`docs/specs/gate-policy.md` §5.2）。
    pub ticket_id: String,
    /// 跨人带票连接是否允许交换候选/升级直连。**默认 `false`**（`docs/specs/gate-policy.md` §4.1：跨人会话默认只走中继）。
    pub direct: bool,
    /// 票据到期墙钟毫秒；到点后网关主动重判并 RESET 该票开的通道（`docs/specs/gate-policy.md` §5.2）。
    pub expires_at_ms: Option<u64>,
    /// 票据携带的内容级限制（原样交给应用，网关不解释；应用遇未知限制须 fail-closed，`docs/specs/gate-policy.md` §4.3）。
    pub constraints: Vec<u8>,
}

impl TicketGrant {
    /// 构造默认不直连（`direct = false`）的授权结论。
    pub fn new(ticket_id: impl Into<String>) -> TicketGrant {
        TicketGrant { ticket_id: ticket_id.into(), ..TicketGrant::default() }
    }
}

/// 跨人授权票验票器（M3 接缝，`docs/specs/gate-policy.md` §4.3）。
///
/// 必须同步、快速、无阻塞；验票失败、未知、过期、被撤销或内部锁中毒时必须返回 `None`（fail-closed）。
pub trait TicketVerifier: Send + Sync + 'static {
    /// 验证此次连接或开流是否有绑定 `(net, local_identity, peer, dir, service)` 的有效票据。
    fn verify(&self, query: &TicketQuery<'_>) -> Option<TicketGrant>;

    /// 检查已放行票据在当前时刻是否仍然有效（未过期、未撤销；用于运行中重判，`docs/specs/gate-policy.md` §5.2）。
    fn is_still_valid(&self, query: &TicketQuery<'_>, ticket_id: &str) -> bool {
        self.verify(query).is_some_and(|g| g.ticket_id == ticket_id)
    }

    /// 可选的变化通知：票据被撤销或更新时加一，驱动网关立即重判（`docs/specs/gate-policy.md` §5.2）。
    fn changes(&self) -> Option<watch::Receiver<u64>> {
        None
    }
}

/// 默认验票器：授权票校验还没有实现，一律拒绝跨人票据（fail-closed）。
#[derive(Clone, Copy, Debug, Default)]
pub struct DenyAllTickets;

impl TicketVerifier for DenyAllTickets {
    fn verify(&self, _query: &TicketQuery<'_>) -> Option<TicketGrant> {
        None
    }
}

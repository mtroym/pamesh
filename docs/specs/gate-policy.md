# `pa-gate` 安全网关与策略契约（L1 活规范）

> 本文件是 Layer 3 唯一应用安全网关 `pa-gate` 的 L1 活规范：策略模型、默认矩阵、判定顺序、幂等、派生会话和锁中毒处理的安全公理与行为契约都以本文为准。名册新鲜度的状态定义见 `docs/specs/e2e.md` §4.1。
>
> **活规范约束**：本文件只引用协议章节号或稳定路径，不写易失效的精确行号引用。

---

## 1. 定位与封装边界

### 1.1 五层 DAG 位置与封闭红线

`pa-gate` 位于架构 DAG 的 Layer 3，是产品层（守护进程、命令行、网页网关这类上层应用）使用 `pa-link` 的**唯一合法入口**：

- **一网一网关**：一张网（一个 32 字节 `NetGenesis`）对应一个 `Gate` 实例；`Gate` 独占该网的 `LinkHost` 与全部 `LinkNode`（per-net `LinkHost`）。
- **防误用封闭**：上层组件只能持有 `Gate` / `GateNode` / `GateRequest` / `GateChannel`，无法直接拿到 `LinkNode` 绕过策略注册服务或拨号。（该边界用于防误用，不防同一 OS 进程内的恶意代码。）
- **对外零底层类型泄漏**：`pa-gate` 强制 `#![forbid(unsafe_code)]`，对外绝不 `pub use`、绝不在任何公开函数/结构体/枚举/trait/impl/`where` 约束中出现任何 `pa_link::*` 类型（由 `scripts/check-arch.py` 机检与外部黑盒测试双重守门）。
- **产品层禁直依**：上层应用（守护进程、命令行、网页网关、测试工具）严禁直接依赖 `pa-link`（仅验收探针 `linkprobe` 允许直接调用底层 `pa-link`）。

### 1.2 职责分工

| 层级 | 管 | 不管 |
|---|---|---|
| **应用层**（守护进程 / 命令行 / 网页网关） | 业务协议、消息分帧、动作审批绑卡片 ID、请求体与幂等哈希 `h` 一致性核对、授权票内容级限制核对、放宽项的系统级带外确认 | 选路、打洞、重传、连接级名册过滤 |
| **网关层**（`pa-gate`） | 服务级精确白名单、入出站方向隔离、连接级跨人钩子与过滤名册、动作新鲜度与运行中实时 RESET、幂等键时间窗与去重、派生会话权限收敛与级联关闭、安全锁中毒 fail-closed | 候选探测、打洞、换路、Noise 握手、名册共识重放 |
| **数据面**（`pa-link`） | Noise 握手、名册绑定与吊销拆会话、多路承载与可靠有序流、会话预算与限流 | 服务权限、人层语义、幂等、派生会话 |
| **控制面**（`pa-e2e` / `pa-gate::bridge`） | 名册哈希链验签与重放、`SharedRoster` / `MemberSession` 隔离、home 失联计时 | 服务策略与流控 |

---

## 2. 威胁模型与安全公理

本规范显式承接以下不可配置覆盖的安全底线：

1. **同机 bot 威胁**：
   - 同一系统用户下运行的 bot 可访问本机回环并读写同 UID 文件。因此：
     - **策略放宽红线**：打开默认关闭的高危能力（`fwd.tcp`、允许 `node → device` 的 `files.push`、新增端口转发目标）绝不能仅靠改配置文件生效，必须经同机 bot 无法伪造的带外确认（本机配对码交互确认、系统级认证或 `Kind::Device` 签名配置）；策略**收紧**（纯删减规则）可直接执行（`Gate::tighten_policy`）。
     - **多用户同机 OS 硬隔离**：同一台物理机承载不同用户所属网络（如 `Net-Public-A` 与 `Net-Public-B`）时，强制分属不同 OS 用户、独立的节点守护进程与独立 `0700` 状态目录，杜绝同 UID 互读私钥与面板。
     - **Hub / Link 同机分进程降权**：同一台机器同时运行 Hub 与 Link 时必须分进程且 Hub 子进程不可读成员私钥目录。理由：Hub 对外监听、解析陌生人的数据，攻击面最大；成员私钥一旦随 Hub 进程失守，「Hub 不被信任」这条底线就破了。
2. **Web 安全档红线与 `Kind::Web` 禁入**：
   - `Kind::Web`（Hub 托管网页低权限身份）私钥在 Hub 失守时不可保，**任何时候都不得建立 Link、不得进入 `pa-gate`**；`pa-gate` 在四处强制拦截 `Kind::Web`：`PolicyTable::default_for_net` 返回空表、`PolicyTable::insert` 拒绝 `SamePersonKind(Kind::Web)`、`PolicyTable::allows` 硬校双方 `can_link()`、`Gate::add_node` 与 `GatedRoster` 硬拒 `Kind::Web`。
   - 网页网关（替浏览器代办的上层应用）须以已配对 `Kind::Device` 身份运行在独立 OS 用户下；浏览器本身不持名册私钥（这一档一律不做）；网关默认只读，要开写操作和动作须在目标机上带外确认。
3. **代码编死的硬不变量（配置不可覆盖）**：
   - **默认拒绝**：无匹配入站策略行禁止 `GateNode::serve` 注册；无匹配出站策略行禁止 `Gate::open`；入站与出站严格分离，出站行绝不授权入站，反之亦然。
   - **动作仅限 `Kind::Device`**：动作类服务（按服务目录的 `is_action` 属性划分，目前是 `term.input`、`screen.input`、`approve`、`agent.launch`、`agent.close`，口径见 §5.1 末尾）入站仅接受 `Kind::Device` 对端，出站仅允许 `Kind::Device` 本地身份发起。
   - **`fwd.tcp` 禁反向与节点承载约束**：`fwd.tcp` 编死仅允许 `Device → Node`（配置期与判定期双拒 `Node → Device`、`Node → Node`、`Device → Device`）；核心仅节点承载服务（`term.*`、`approve`、`screen.*`、`task.dispatch`、`fwd.tcp`）编死入站本端为 `Kind::Node`、出站对端为 `Kind::Node`（杜绝跨人向 `Kind::Device` 派活的权限倒挂）。
   - **默认同人、跨人默认全拒**：跨人仅允许对可票服务配 `CrossPerson::Ticket` 且须经 `TicketVerifier` 验票通过；跨人不可票清单（`term.attach`、`term.input`、`approve`、`files.push`、`screen.*`、`fwd.tcp`）在配置期和判定期双重硬拒。
   - **服务名精确匹配**：`ServiceId` 限定 1–64 字节 `[a-z0-9._-]`，绝不支持前缀或通配符匹配。
4. **防枚举不变量**：
   - 所有策略层拒绝（服务未注册、无策略行、方向不符、网不符、种类不符、跨人无票、不可票服务、对端不在册/已吊销、本地身份不在网关中）统一映射为 `GateError::Denied`；在 `pa-link` 接入 `ConnPolicy::allow_service` 后，入站策略拒绝在线上统一回 `nosvc`，与服务未注册逐字节不可区分。
   - 策略检查**恒先于**名册新鲜度检查和幂等检查：未过策略的请求绝不返回 `stale`、`busy` 或 `dup`，不泄露本端名册状态或历史请求。
   - 连接级过滤名册 `GatedRoster` 对策略隐藏的对端返回 `None`，与不在册或已吊销完全不可区分。

---

## 3. 策略模型与默认矩阵

### 3.1 策略键与规则

策略键为五元组：

`PolicyKey = (net: NetGenesis, local_identity: Fpr, dir: PolicyDir, service: ServiceId, peer: PeerSelector)`

- **`net`**：完整 32 字节网创世哈希，跨网彻底隔离。
- **`local_identity`**：本地身份指纹 `Fpr`（同机可挂载多个身份，如 `node` + `device`，`Gate::open` 显式传入，无默认值）。
- **`dir`**：`Inbound`（对端开、本端 `serve`）或 `Outbound`（本端 `open`、对端收）。
- **`peer`**：`SamePerson`、`SamePersonKind(Kind)`（禁 `Kind::Web`）、`Member(Fpr)`（按 FPR 而非可复用的 cid）、`CrossPerson`（必须配 `CrossPerson::Ticket`）。
- **`cross`**：`CrossPerson::Deny`（默认）或 `CrossPerson::Ticket`（仅可票服务合法）。

### 3.2 八个核心服务默认方向矩阵（`PolicyTable::default_for_net`）

| 核心服务 | 类别 | 跨人可票 | `Kind::Node` 入站 | `Kind::Node` 出站 | `Kind::Device` 入站 | `Kind::Device` 出站 |
|---|---|---|---|---|---|---|
| `term.attach` | 数据 | 不可票 | 同人 `Device` | 拒 | 拒 | 同人 `Node` |
| `term.input` | **动作** | 不可票 | 同人 `Device` | 拒 | 拒 | 同人 `Node` |
| `approve` | **动作 + 副作用** | 不可票 | 同人 `Device` | 拒 | 拒 | 同人 `Node` |
| `task.dispatch` | 数据 + 副作用 | **可带票** | 同人 `Device`/`Node`；跨人带票 | 同人 `Node`；跨人带票 | 拒 | 同人 `Node`；跨人带票 |
| `files.push` | 数据 + 副作用 | 不可票 | 同人 `Device`/`Node` | 仅同人 `Node` | 仅同人 `Device`（**拒 `Node`**） | 同人 `Node`/`Device` |
| `screen.view` | 数据 | 不可票 | 同人 `Device` | 拒 | 拒 | 同人 `Node` |
| `screen.input` | **动作** | 不可票 | 同人 `Device` | 拒 | 拒 | 同人 `Node` |
| `fwd.tcp` | 数据（默认关） | 不可票 | **拒**（默认关） | **拒** | **拒**（禁反向） | **拒**（默认关） |

说明：
- `Kind::Web` 的 `default_for_net` 恒为空表（全拒）。
- `files.push` 方向防提权：`Device` 默认允许向 `Node` 出站推文件，但**绝不默认接收 `Node` 入站推文件**；被攻破的 `Node` 无法向 `Device` 反向投毒。
- `fwd.tcp` 默认双向全关，且禁止 `Node → Device` 反向转发。
- 应用服务的例子：节点守护进程的标准策略表（`append_standard_policy`）在八个核心服务之外挂载同人 `Kind::Device → Kind::Node` 扩展服务：`agent.sessions`、`term.list`、`task.list`、`session.items`、`node.events`、`rtc.signal`（均属只读/信令发现，网页网关侧按只读放行）以及 `agent.launch`、`agent.close`（均属节点写/终止动作，网页网关侧强制带外确认，节点侧纵深强制 `Kind::Device` 且名册 `CaughtUp`，`Behind` / `HomeUnreachable` / `Frozen` 一律 fail-closed）；`task.dispatch` 在节点侧亦纵深校验名册 `CaughtUp` 并在网页网关侧强制带外确认。
- 守护进程加载配置时校验：`pamesh daemon` 启动时按本地身份种类检查 `[[service]]`，本地是 `Kind::Device` 时 `files.push` 的入站放行只接受同人 `Device`（`same-person:device`）；`same-person`、`same-person:node` 和 `member:<指纹>` 都可能放进 `Node`，一律拒绝启动，其中 `member:` 是因为加载时确认不了该成员的种类。理由：允许 `Node → Device` 推文件属 §2 第 1 条的策略放宽红线，配置文件同机 bot 也能改，不能只靠它打开。这项检查要知道本地身份，所以只在守护进程启动时做，`pamesh config validate` 不做。

---

## 4. 连接级钩子、过滤名册与 M2/M3 接缝

### 4.1 `GateConnPolicy` 与热路径零反锁名册

`Gate` 自维护叶子锁索引 `LocalIndex`（`cid <-> (Fpr, Kind)`），在 `Gate::add_node` 通过原始名册验明身份后写入、在 `GateNode::close` / `Gate::close` 清理。内部 `GateConnPolicy` 实现 `pa_link::ConnPolicy`，**不持有 `Roster` 引用**，彻底消除连接/开流热路径反锁名册的死锁与竞争风险：

- **`check(ConnReq) -> ConnDecision`**：
  - 校验 `req.net == gate.net`、`req.peer.net == gate.net`、双方 `can_link()`、本地身份在 `LocalIndex` 中且非自连、策略锁未中毒；任一不满足返回 `ConnDecision::deny()`。
  - **同人同网**（经 `PersonResolver::is_same_person` 确认）：返回 `ConnDecision { allow: true, direct: true }`，允许候选交换与直连升级。
  - **跨人**（含归属未知或人层锁中毒，fail-closed）：仅当策略表在对应 `dir` 存在匹配该对端的 `CrossPerson::Ticket` 行，且 `TicketVerifier::verify` 返回未过期的 `TicketGrant` 时，返回 `ConnDecision { allow: true, direct: grant.direct }`；其中 `TicketGrant::direct` **默认 `false`**（跨人会话默认只走中继、不交换候选、不升级直连）。
- **`allow_service(ServiceReq) -> bool`**：
  - 仅查 `LocalIndex`、`PersonResolver`、`TicketVerifier`（支持读取 OPEN 参数里的可选 `"ticket"` 字段）与 `PolicyTable::allows`（仅策略层、不查名册新鲜度），不通过返 `false`（由 `pa-link` 统一回 `nosvc`）。

### 4.2 `GatedRoster` 过滤规则

`GatedRoster` 包装底层名册交给 `LinkHost`：

1. **绝不过滤自己**：只要成员 `Fpr` 登记在 `LocalIndex` 中且底层名册未吊销它，永远返回 `Some(LinkPeer)`（即使人层归属暂缺也不误杀自己；若底层名册已吊销，底层先返 `None`，吊销照常生效）。
2. **按本地身份过滤远端成员**：`Kind::Web` 一律隐藏；对远端可建 Link 成员，仅当本网关至少一个已登记本地身份与该对端同人，或存在匹配策略行且验出未过期有效票时可见；否则返回 `None`（与不在册/吊销不可区分）。
3. **不隐藏密钥碰撞与变化通知**：`kex_clash` 透传底层名册（不让被隐藏成员掩盖 KexPub 撞车）；`changes()` 合并底层名册变化与策略收紧、人归属变化、票据撤销事件，确保 `pa-link` 立即重核全部会话。

### 4.3 M2 人层与 M3 授权票接缝

- **`PersonResolver`**：默认实现 `SinglePerson`（M1 单人网）；多人网使用 `PersonDirectory`（按 `(NetGenesis, Fpr) -> PersonId` 维护归属，支持变化订阅与安全锁中毒 fail-closed 返 `None`）。
- **`TicketVerifier`**：默认实现 `DenyAllTickets`：仓库里还没有真正校验授权票的实现，默认实现一律拒绝（返回 `None`，fail-closed）；`TicketQuery` 强制绑定 `NetGenesis`（防跨网复用）、`local_identity`、`peer`（持票人 FPR，防转手）、`dir`、可选 `service` 与 `raw_ticket`；`TicketGrant` 携带 `ticket_id`、`direct: bool`（默认 `false`）、`expires_at_ms` 与透传给应用的 `constraints`（应用遇未知限制须 fail-closed）。

---

## 5. 判定顺序、实时新鲜度监控与运行中重判

### 5.1 严格三步判定流水线

每次开流（入站 `GateNode::serve` 与出站 `Gate::open`）必须严格按以下顺序执行，任何前序失败立即终止：

1. **① 策略判定**：校验 `PolicyTable::allows`（含网、本地身份、方向、服务精确名、种类不变量、人层与票据）。不通过统一拒为 `Denied`（入站 `nosvc`/`denied`），绝不进入第 ②、③ 步。
2. **② 名册新鲜度判定**（状态定义见 `docs/specs/e2e.md` §4.1）：
   - `CaughtUp`：全部服务放行。
   - `Behind`：动作类（划分口径见本节末尾）拒新开（`RosterStale` / `stale`）；数据类照常放行。
   - `HomeUnreachable`：动作类拒新开（`HomeUnreachable` / `stale`）；数据类在已有 Link 会话上照常放行，需新建 Link 会话时由 `pa-link` 拒并映射为 `HomeUnreachable`。
   - `Frozen`（含安全锁中毒）：拒绝一切新开（`RosterStale` / `stale`）。
3. **③ 幂等去重**（§6）：仅前两步均通过后执行，防止未授权请求探测或污染幂等表。

入站 `accept` 与出站 `dial` 完成瞬间再次复核新鲜度，消除异步等待期间的 TOCTOU 窗口。

**动作类与数据类怎么划分**：网关不另抄服务清单，一律看 `pa-proto` 服务目录（`pa_proto::service::ALL_SERVICE_SPECS`）里该服务的 `is_action` 属性（`ServiceId::is_action` 委托过去）。第 ② 步、§2 第 3 条的 `Kind::Device` 限制、§5.2 的运行中监控和 §7.1 派生会话的权限上界（`DerivedScope::for_service` 给动作档）用的都是这一个属性。目前 `is_action` 为真的有 5 个：`term.input`、`screen.input`、`approve`、`agent.launch`、`agent.close`；其余已登记服务，以及没登记的服务名，都按数据类处理（没登记的服务照样要有精确匹配的策略行才放行）。理由：服务目录会增长，规范或代码里手抄的清单迟早和目录对不上；以目录属性为准，新加的动作类服务登记时标上 `is_action`，这些规则就自动套上。

### 5.2 运行中实时新鲜度监控与重判

`Gate` 后台监控任务订阅底层名册 `changes()`、人层变更、票据变更、策略更新与定时器，对全部活跃通道与派生会话实施实时监管：

| 触发事件 | 动作类通道（§5.1 末尾的 5 个服务：`term.input` / `screen.input` / `approve` / `agent.launch` / `agent.close`） | 数据类通道（其余服务，如 `term.attach` / `task.dispatch` / `files.push` / `screen.view` / `fwd.tcp`） | 派生会话 |
|---|---|---|---|
| 进入 `Frozen` 或安全锁中毒 | **立即 RESET**（`frozen`） | **立即 RESET**（`frozen`） | 全部立即关闭 |
| 进入 `HomeUnreachable` | **立即 RESET**（`home_unreachable`） | 保持打开、照常传输 | 动作通道派生会话立即关闭；数据通道不受影响 |
| 进入 `Behind` | 给 2 分钟宽限（`DEFAULT_BEHIND_GRACE`）；宽限内追平则重计时，超时仍落后则 **RESET**（`roster_behind`） | 保持打开、照常传输 | 随父动作通道超时一并关闭 |
| 对端或本端被名册吊销 | **立即 RESET**（`revoked`） | **立即 RESET**（`revoked`） | 全部立即关闭 |
| M2 人归属变更 / 策略收紧 | 重判不过即 **RESET**（`policy_revoked`） | 重判不过即 **RESET**（`policy_revoked`） | 随被关父通道立即关闭 |
| M3 授权票到期或被撤销 | —（动作类不可票） | **立即 RESET**（`ticket_expired`） | 随被关父通道立即关闭 |

通道被监控标记关闭后，本地 `GateChannel::poll_read` / `poll_write` 在访问底层缓冲前即返回 `ConnectionReset`，确保中断后不再交付任何后续按键或字节。

---

## 6. 幂等去重协议

- **参数载体**：OPEN 参数 JSON 顶层字段 `{"idem":{"at":<u64 ms>,"id":"<32 lower hex>","h":"<64 lower hex>"}}`；网关用零 AST、≤ 8192 字节、嵌套深度有界的 RFC 8259 流式解析器（`parse_open_params`）只取顶层的 `idem` 与可选 `ticket` 两个键，各层查的东西不一样：
  - 整体：空参数合法（当作没有 `idem`、`ticket`）；超过 8192 字节、不是合法 UTF-8 或 JSON、值后面还有尾随垃圾都拒；嵌套深度从顶层值算第 0 层，每进一层对象或数组加 1，第 33 层上出现任何值就拒（`MAX_JSON_DEPTH` = 32）。顶层不是对象（数组、数字、`null` 等）不算错，当作没有 `idem`、`ticket`。
  - 顶层对象：`idem`、`ticket` 各自只能出现一次，重复即拒（键名按 JSON 转义解码后比，`"\u0069dem"` 也算 `idem`）；其余顶层键是应用自己的参数，网关只做语法检查后跳过，不拒未知键，也不查它们重不重复。
  - `idem` 对象内：必须恰好是 `at`、`id`、`h` 三个键，重复、缺少、多出未知键都拒；`at` 是不带符号、小数、指数和前导零的 u64，`id`、`h` 必须是定长小写 hex（大写拒）。
  - `ticket`：只能是非空字符串（≤ 4096 字节）或 `null`。
  - 解析失败在 §5.1 第 ③ 步才报：入站回 `idem_invalid`，出站 `Gate::open` 报 `GateError::Transport`。
  - 理由：网关只为自己要读的两个键负责，这两个键不许重复，网关读到的 `idem`、`ticket` 就没有歧义（重复键是不同 JSON 解析器各取一个值的常见来源）；其余字段归应用解析，应用在意重复键的话要由它自己的解析器拒。
- **隔离键**：`(net, local_identity, peer_fpr, service, id)` —— 按 `(net, local_identity)` 严格隔离，使用对端 FPR（不用可复用的 cid）。
- **时钟偏差换算口径**：`pa-link` 的 `off_ms` 定义为 `本地墙钟 - 对方墙钟`，因此发送方签发时刻 `at` 换算到本地墙钟坐标为 **`at_local = at + off_ms`**（正偏差表示对方钟慢、负偏差表示对方钟快）。
- **时间窗与重启防重放（拒回 `stale`）**：
  - `at_local <= now_wall - ttl`（默认 `ttl = 10 分钟`，含精确等号边界，防止与过期回收差一重放）；
  - `at_local > now_wall + 120s`；
  - `at_local < boot_wall + 10s`（进程重启后内存表清空，无法分辨是否已执行，fail-closed 拒）；
  - 尚无 `off_ms` 估计且进程启动不足 `120s`（冷启动期一律 `stale`）；同对端存在多条活跃会话时 `off_ms` 取 `.min()`（与最小单程延迟样本一致）。
- **保留期与有界配额**：
  - 接收窗仍为 `ttl`（10 分钟），表项保留至 `max(inserted_wall, at_local, token.at) + ttl + max_future` 并叠加单调钟下界 `now_mono + ttl + max_future`（额外留出 `max_future` 护城河并纳入原始 `token.at`，防 `off_ms` 漂移增大或回退 `None` 导致提前清理已完成条目二次执行）；`InFlight` 条目永不过期回收。
  - 每个 `(net, local_identity, peer_fpr)` 默认配额 **1024 条**（全局默认 65536 条）；**满额拒新（`busy`），绝不淘汰他人或自己的活跃条目**。
- **同键判定与 fail-closed `Drop`**：
  - 同键不同 `h`：拒回 `idem_conflict` 并告警；
  - 同键同 `h`：`InFlight` 回 `busy`；`Completed` 回 `dup`（可带 ≤ 192 字节结果摘要 `dup:<summary>`）；`FailedBeforeStart` 允许重新执行；
  - 应用收到请求体后必须核对 `SHA-256(body) == IdemHandle::request_hash()`；`GateRequest::accept` 在通道真正交出给应用前若失败或取消则标 `FailedBeforeStart`（不阻断合法重试）；一旦 `GateChannel` 交出后未调用标记即 `Drop`（或未调 `accept` 直接放弃）按 **`Completed` 处理（fail-closed）**。

---

## 7. 派生会话与 `fwd.tcp` 安全红线

### 7.1 权限收敛（单调收窄）与级联关闭

- 每条 `GateChannel` 根据其服务名与可选票据到期时刻拥有不可逾越的权限上界 `DerivedScope { allow_read, allow_write, allow_action, max_expires_at_ms }`：
  - `screen.view` / `term.attach`：仅 `allow_read = true`；
  - 动作类服务（`is_action` 为真，口径见 §5.1 末尾；目前是 `term.input`、`screen.input`、`approve`、`agent.launch`、`agent.close`）：`allow_read = allow_write = allow_action = true`；
  - 其余服务（如 `fwd.tcp` / `files.push` / `task.dispatch`，也包括没登记的服务名）：`allow_read = allow_write = true, allow_action = false`。
- 派生会话（及多级子派生会话）必须满足 `child.scope ⊆ parent.scope`（含到期时刻不得晚于或消除父级上限）及种类兼容约束：
  - `WebRtcMedia`：仅允许挂在 `screen.view` / `screen.input` 下且 `allow_action = false`，每通道最多 **1 个**；
  - `WebRtcInput`：仅允许挂在 `screen.input` 下（只读 `screen.view` 硬拒），每通道最多 **1 个**；
  - `TcpForward`：仅允许挂在 `fwd.tcp` 下且 `allow_action = false`，每通道并发最多 **16 条**、新建速率最多 **4 条/秒**。
- **父关子必关与单向半关保护**：父通道支持独立全双工半关（对端读 EOF 不阻断本端回写、不销毁存活派生会话、不提前脱管监控）；仅当双向均收口（`rd_eof && wr_closed`）或发生错误、`reset`、`Drop`、实时新鲜度/策略/吊销中断、`GateNode::close` / `Gate::close` 时，其下全部派生会话与多级子孙立即收到关闭通知并在锁外 `catch_unwind` 执行清理回调。同时 `DerivedScope::max_expires_at_ms` 实时与 `GateClock::wall_ms()` 校验，已到期拒绝派生且到期自动关闭。

### 7.2 `fwd.tcp` 目标地址红线

- 所有目标 `(IP, 端口)` 先经 `canonicalize_addr`（将 IPv4-mapped IPv6 如 `::ffff:127.0.0.1`、`::ffff:169.254.169.254` 规范化为 IPv4）再校验。
- **无条件硬禁**：端口 0、`0.0.0.0/8`、`::`、链路本地（`169.254.0.0/16`、`fe80::/10`）、云厂商元数据（`169.254.169.254`、`fd00:ec2::254`）、组播/广播、以及登记为保留口的节点守护进程 / dashboard / `pa-hub` 本机监听端口（保留口属回环地址时自动跨地址族封禁 `127.0.0.0/8` 与 `::1` 同端口）。
- **逐个端口显式登记**：回环地址也不整段放开，仅允许命中白名单的精确 `(IP, 端口)` 对。

---

## 8. 锁中毒安全二分法

`pa-gate` 内全部安全/策略/幂等/本地身份/人层/活跃通道/派生会话状态锁（`GateInner::nodes`、`LocalIndex`、`PolicyStore`、`GateInner::active`、`IdemTable`、`PersonDirectory`、`ChannelGuard`、`DerivedNode`）**严禁使用 `into_inner()` 宽容锁中毒**：

- 一旦发生锁中毒，立即记 error 日志并进入 **fail-closed**：
  - `GateConnPolicy` 拒绝所有连接与服务；
  - `GatedRoster` 对外隐藏全部成员且上报 `RosterState::Frozen`；
  - `Gate::open` / `Gate::add_node` / `GateNode::serve` 返回 `GateError::Closed`；
  - `GateChannel::poll_read` / `poll_write` 返回 `ConnectionReset`，拒绝创建派生会话；
  - `IdemTable` 返回 `IdemDecision::Poisoned`，拒绝执行；
  - `PersonDirectory` 返回 `None`（按跨人无票拒绝）。

---

## 9. STUN 服务器解析与公共回退策略

`pa_gate::resolve_stun_servers_for_intent(specs, intent)` 和 `pa_gate::resolve_stun_servers(specs)` 是上层（`pamesh daemon`、`pamesh netcheck` 等）组装直连 STUN 服务器列表的入口；上层不得绕过它们直接依赖 `pa-link`。`StunListIntent` 明确区分调用方意图，不能只凭已装配的列表是否为空反推：

- **Default（默认路径）**：用户未显式配置 STUN。`specs` 为空（含全空白）时使用 `DEFAULT_LINK_STUN_SPECS`；`specs` 非空时按传入列表解析（例如 `pamesh daemon` 已拼入非隧道名册 Hub STUN 与内置 Cloudflare 兜底）。允许默认兜底：整次解析 4 秒超时或结果为空时回落到 `pa_link::direct::srflx::FALLBACK_STUN_SERVERS`（与 `DEFAULT_LINK_STUN_SPECS` 同一对）。
- **Disabled（显式禁用）**：用户配置只含 `"none"`（忽略首尾空白和 ASCII 大小写，可重复）时返回空列表，不解析、不探测。
- **Explicit（显式列表）**：用户显式配置非空列表时采用**禁止公共回退**策略（对应 `pa_link::direct::srflx::StunFallbackPolicy::Forbid`）。DNS 解析失败、无结果、解析地址落在 `198.18.0.0/15`（fake-ip）或路由出口偏离默认网卡的项/地址只丢弃，其余合法项照用；整次解析 4 秒超时则连有效字面量一起丢弃，与全部失败一样返回空列表。禁止隐式追加或改用 Cloudflare 公共 STUN。纯字面量 `IP:port` 直接接受（fake-ip / 分流路由只记 warn，发送路径另按 `docs/specs/link-protocol.md` §9.1 拦截 fake-ip 目的地址）。
- **结果上限**。解析器按逗号拆分，去掉每项首尾空白。正常解析完成后按首次出现顺序去重，最多保留 8 个地址，名册地址在前，后面的本机地址或默认字面量都可能被截掉。默认意图的超时或空结果兜底在这一步之外直接返回内置的一对地址。
- **隐私边界**。显式自建列表禁止隐式公共回退。符合条件的名册端点仍会参与解析，可能属于第三方。要关闭全部 STUN，须仅配置 `none` 或关闭直连。没有 `srflx` 候选时打洞成功率会下降，Hub 中继仍可用。

`StunListIntent::from_specs(specs)` 按列表自身推断意图（空/全空白为 `Default`，只含 `none` 为 `Disabled`，其他非空为 `Explicit`）；`pa_gate::resolve_stun_servers(specs)` 等价于 `resolve_stun_servers_for_intent(specs, StunListIntent::from_specs(specs))`，保持 `pamesh netcheck` 与直接库调用的输入推断语义。

上层约定：

- `pamesh daemon` 由 `resolve_effective_stun_specs` 组装列表：`[link].stun` 只含 `none` 时取 `["none"]`；显式非空时取「非隧道/非 overlay 名册 Hub STUN + `[link].stun`」并集（不追加默认 Cloudflare）；空配置时取「非隧道/非 overlay 名册 Hub STUN + 内置 Cloudflare 兜底」并集。意图必须从用户原始 `[link].stun` 判定（`StunListIntent::from_specs(&cfg.link.stun)`），不能拿组装后的非空有效列表反推，再把列表和意图一起交给 `resolve_stun_servers_for_intent`：默认路径即使名册 DNS 让有效列表非空且整次解析超时或结果为空，仍保留默认兜底这一对；显式非空列表不获得隐含公共回退；`none` 保持禁用。`direct_enabled = false` 时直接返回空。
- `pamesh netcheck` 不传 `--stun` 时默认探测 `DEFAULT_STUN_SERVERS_CSV` 对应的 Cloudflare 这一对；显式 `--stun` 列表走显式禁回退策略；重复传参或逗号分隔后只含 `none` 时按用法错误拒绝，混合列表忽略 `none`。严格内网不应使用默认探测。
- 直接使用库且不调用上述解析器时，`GateOptions::stun_servers` 默认为空，不联系任何 STUN 服务器。

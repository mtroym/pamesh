# E2E 线上契约与安全公理规范（L1 活规范）

> 文档分层：L1 线上契约与安全公理（身份、名册、信封、名册状态机与同机多身份隔离以本文为准）。
> 变更同步要求：任何涉及线上二进制格式、名册规则、隔离边界或安全公理的改动须同步更新本文；禁止出现代码行号引用或仓库外的内部文档路径。

---

## 1. 角色、密钥与密码学原语

### 1.1 身份与密钥体系

- **成员身份（`Identity`）**：每个成员持有两对独立密钥：
  - `sig_pub` / `sig_sec`：Ed25519 签名密钥，用于名册条目签名、信封认证与 Hub 成员认证；
  - `kex_pub` / `kex_sec`：X25519 密钥交换公钥/私钥，用于 HPKE 业务信封加密与 Link Noise 静态身份；
  - 成员指纹 `Fpr = SHA-256("pa/fpr/v1" ‖ 0x00 ‖ sig_pub ‖ kex_pub)`，32 字节不可伪造唯一标识；
  - 成员种类 `Kind`：`Device`（受控端设备，具名册管理权）、`Node`（被控节点，无名册管理权）、`Web`（浏览器端，仅限指定收件，不可收发 `/relay`）。
- **组密钥 / 恢复密钥（`RecoveryKey`）**：Ed25519 高权密钥，离线保管；PAR2 公钥指纹 `kfpr(pub) = SHA-256("pa/kfpr/v2" ‖ 0x00 ‖ pub)`（PAR1 恢复公钥指纹为 `rfpr(pub) = SHA-256("pa/rfpr/v1" ‖ 0x00 ‖ pub)`）。真名册的恢复密钥任何时候不得被协议或日志落盘，也不得进入版本库；CLI 仅允许用户显式指定的受控导出（如 `--recovery-key-out` 新建的 `0600` 文件）。
- **人密钥与人层（PAR2 M2）**：每位用户由唯一的 `PersonId`（`[a-z0-9._-]{1,24}`）与 Ed25519 人公钥标识，归属名册条目中的人层记录；每个成员可归属单一 `PersonId`。
- **网络标识（`NetGenesis`）**：由创世名册条目哈希 `h_0`（32 字节）唯一钉住；其短前缀 `net_id` 为 `h_0` 前 8 字节的小写 16 位 hex，用于 PAR2 多网会话命名空间 `<net_id>/...`。
- **CLI 秘密边界**：恢复密钥、人密钥和一次性配对码的隐式输出只允许写专用交互终端（`/dev/tty`），普通文本与 `--json` 模式一致，程序不得将秘密写入 stdout、stderr、管道或日志。即使重定向 stdout，控制终端的录制仍能捕获密钥和配对码，须使用不录制的会话或受控密钥导出。无可用交互终端时必须在创建或更改身份前拒绝。用户显式指定的受控导出保留并遵守既有文件权限约束。敏感交互输入必须在实际读取 stdin 的终端上保存并关闭回显，关闭失败即停止读取，正常退出、出错和阻塞读取时收到 Ctrl+C 均须恢复实际输入终端的原状态。中断后按 SIGINT 退出。

### 1.2 领域分离标签

所有跨协议哈希与签名严格使用独立领域分离标签（UTF-8 标签后接 `0x00` 字节）：

| 用途 | 标签 | 说明 |
| --- | --- | --- |
| 成员指纹 | `pa/fpr/v1` | `sig_pub ‖ kex_pub` |
| 恢复 / 组 / 人公钥指纹 | `pa/rfpr/v1`（PAR1）/ `pa/kfpr/v2`（PAR2） | 离线高权 Ed25519 公钥 |
| PAR1 名册条目签名 / 哈希 / 累积哈希 | `pa/roster/v1` / `pa/rhash/v1` / `pa/racc/v1` | PAR1 线性哈希链 |
| PAR2 名册条目签名 / 哈希 / 累积哈希 | `pa/roster/v2` / `pa/rhash/v2` / `pa/racc/v2` | PAR2 角色多签容器 |
| 业务信封签名 / HPKE `info` / 密钥派生 | `pa/env/v2` / `pa/e2e/v2 wrap` / `pa/e2e/v2 keys` | 覆盖规范化头部与收件人承诺 |
| Hub 成员认证 v1（PAR1） | `pa/hub-auth/v1` | `str8 purpose ‖ str8 hub_id ‖ chal ‖ cn ‖ fpr` |
| Hub 成员认证 v2（PAR2） | `pa/hub-auth/v2` | `str8 purpose_v2 ‖ genesis[32] ‖ str8 hub_id ‖ chal ‖ cn ‖ fpr`（`Relay` 再接 `rid ‖ role ‖ jh`） |

---

## 2. 线上名册格式（PAR1 与 PAR2）

名册以追加式哈希链存放在名册 home Hub 的名册会话中：PAR1 默认 `sys/roster`，PAR2 强制命名空间 `<net_id>/sys/roster`。客户端启动时名册会话必须从 `seq = 1` 全量重放，并校验创世哈希与单调累积哈希。

### 2.1 PAR1 容器（向后兼容）

- 魔数 `"PAR1"`，支持 `genesis`、`add`、`revoke`、`rotate` 四种操作；
- 第 `n` 条绑定上一条累积哈希 `acc_{n-1}`（创世条 `n = 0` 置全零），`acc_n = H("pa/racc/v1", acc_{n-1} ‖ h_n)`；
- 兼容保留单人名册与既有测试，且与 PAR2 不可在同一条名册链内混用。

### 2.2 PAR2 容器与 M1 基础操作（op 1–7）

- **二进制布局**：
  `"PAR2" ‖ u8 ver(1) ‖ u32 n ‖ [32] prev ‖ u16 op ‖ i64 ts_ms ‖ u32 body_len ‖ body ‖ u8 nsig ‖ nsig × (u8 role ‖ u8 slot ‖ [32] signer_fpr ‖ [64] sig)`
- **签名覆盖范围**：`"pa/roster/v2" ‖ 0x00 ‖ raw[..body_end] ‖ role ‖ slot ‖ signer_fpr`。签名块数组必须按 `(role, slot)` 严格升序且无重复；角色 `SigRole` 依次为 `Member(1)`、`Group(2)`、`Person(3)`、`NewKey(4)`。
- **M1 基础操作（op 1–7）**：
  1. `genesis(1)`：声明初始 `Device` 与 `Group` 密钥（及初始 `Person` 归属），必须依次带首台 `Device`（`Member`）、组密钥（`Group`）、人密钥（`Person`）三个签名块，固定创世 `NetGenesis`。三处各管一件事：解析时（`parse_par2`）签名块要有 1–16 个（`parse_par2` 里的字面量），`(role, slot)` 必须严格升序，否则整条判格式错（`Malformed`），所以三块顺序不对在解析时就拒；Hub 的不验签预检（`precheck_par2`）要求创世正好 3 块，不是的回 `no … bad`（`docs/specs/hub-protocol.md` §6）；名册规则（`check_par2_genesis`）要求三块的角色和槽位正好是 `(Member, 0)`、`(Group, 0)`、`(Person, 0)`，签名者指纹依次是首台 device 的成员指纹、`kfpr(组公钥)`、`kfpr(人公钥)`，三个签名都验得过，不符的判 `Rule::GenesisSigs`（客户端一侧块数不对的也落在这里）；
  2. `add(2)`：新增成员及初始 `MailboxHome { hub_id, generation }`；
  3. `revoke(3)`：吊销成员，支持 `Group` / `Person` 级联吊销标记；
  4. `rotate(4)`：单人网组+人恢复密钥轮换（由旧密钥 `Group` 与新密钥 `NewKey` 双签，同时更新组与人公钥）；
  5. `hubs(5)`：声明名册 `home` Hub 与普通 `hubs` 列表，每条 `HubRecord` 采用 TLV 编码（含 `hub_id`、`addrs`、可选 `zone`（标准规范标签 `"public"` / `"intranet"` / `"local"`，反序列化向后兼容旧别名 `"corp"` → `intranet`、`"home"` → `local`，权威定义见 `pa-proto::hub::HubZone`）、可选 `pins`（SPKI SHA-256 证书钉列表）、可选 `stun`/`turn`/`order_pub`，解析器必须跳过未知 TLV tag 以保持向前兼容）；
  6. `set_home(6)`：迁移成员或人的业务信箱 home（`hub_id` + 严格递增的会话代数 `generation`）；
  7. `upgrade(7)`：由组密钥声明后续允许启用的扩展 `op` 集合（收到 `upgrade` 本身不冻结）；当名册重放到已声明但本机未实现的新 `op` 条目时，立即触发升级冻结（`RosterUpgradeRequired`）并停机不再应用后续条目，防止新老客户端分叉。
- **M2 扩展操作（op 16–19，受 `upgrade` 门控）**：`person_add(16)`、`person_revoke(17)`、`person_rotate(18)`、`group_rotate(19)`。在名册未通过 `upgrade(7)` 显式启用对应操作号前，一律拒绝。
- **容量上限与双层抢占**：
  - 软上限 `PAR2_SOFT_LIMIT = 4096`：达到后拒绝 `Device` 签发的增长类条目（`add`、`set_home`），`revoke` 与高权密钥条目照常生效；
  - 硬上限 `PAR2_HARD_LIMIT = 16384`：达到后不再接受任何新条目；
  - 组级和人级两层基线/抢占规则（见下面「两级优先与基准」）保证恢复密钥操作不被低权条目卡死。
  - **home 上按 device 计的增长额度**（名册 home Hub 的存储策略，不是名册规则）：在名册 home Hub（`--net-home`）上，每台 device 签发并生效的增长类条目一共最多 `pa_hub::member::roster_http::PAR2_DEV_GROWTH_CAP = 512` 条。
    - 计数：只数主签名角色是 `SigRole::Member` 的 `add`、`set_home`（PAR1 链上是 device 签的 `Add`，即 `AddedBy::Member`），按签名者的成员指纹记。条目验签、生效、落库以后才加一。计数不随吊销清零，也没有别的清零途径。Hub 启动重放名册会话时按同一个口径（`pa_hub::member::roster_http::growth_signer`）从头重数，重启前后数得一样。
    - 判定：在 `POST /hub/roster` 的不验签预检里（`pa_hub::member::roster_http::over_cap`），先于全局合计桶和验签。这台 device 已经数到 512 时，它签的增长类条目回 `full`（`docs/specs/hub-protocol.md` §6 的 `no` 响应）。所以第 512 条照收，第 513 条起拒。
    - 不受影响：人密钥签的 `add`、`set_home`（PAR1 链上是恢复密钥签的 `Add`）不数也不挡；device 签的 `revoke` 照收。吊销这台 device、高权密钥的补救都不会被额度挡住。
    - 只有 home 执行：副本 Hub 不执行。客户端（`pa-e2e`）重放名册时不查这一条，满足名册规则的条目照样生效。
    - 效果：单台 device（包括被偷的）最多占软上限 `pa_e2e::par2::PAR2_SOFT_LIMIT`（4096）里 512 条增长类名额，一台占不满。
  - **两级优先与基准**（上一条「两层基线」的细节）：代码里的两层是组级和人级；device 签的条目没有优先权。
    - **只能接在名册头**：主签名角色是 `Member` 的条目，`n` 必须等于本端条数，`prev` 必须等于最后一条的累积哈希。`n` 不对回 `Stale::WrongN`，`prev` 不对回 `PrevMismatch`，都不记账，名册变了可以重签。
    - **优先条目**：主签名角色是 `Group` 或 `Person` 的条目，除了接在名册头，还可以基于更早的名册头签：`1 ≤ n < 本端条数`，`prev` 等于第 `n − 1` 条的累积哈希。它按本端当前状态核对规则，生效时接在末尾，落在第「本端条数」条，不是它自己写的 `n`。所有成员处理的是同一个序列，结果一致。用处：被偷的 device 一直抢着追加时，组密钥、人密钥的吊销不会因为名册头一直在变而永远接不上。
    - **基准不能太早**：优先条目写的 `n` 必须大于它这一级的基准，否则判 `RosterError::Dead(Rule::BaseTooEarly)`。组级基准是 `last_group`，即最近一条生效的组级条目的位置；人级基准是 `max(last_group, 这个人的 last_pos)`。
      - 推进 `last_group` 的：创世，组密钥签的 `revoke`、`rotate`、`hubs`、`upgrade`、`person_add`、`person_revoke`、`group_rotate`。
      - 推进某个人 `last_pos` 的：创世（创世的那个人），`person_add`（新加的人，记加入的位置），这个人的人密钥签的 `add`、`revoke`、`set_home`、`person_rotate`，以及 `rotate`（单人网里组密钥和人密钥是同一把，两级一起推进）。
      - 结果：一条组级条目生效以后，基准在它之前的组级、人级优先条目都作废；某个人的人级条目生效以后，这个人基准更早的人级优先条目作废；不同的人之间互不影响。理由：被扣着的高权条目，不能在之后同级或更高一级的操作生效以后再翻出来生效。
    - **优先的 `revoke` 不连带时**：组密钥或人密钥签的 `revoke` 没带 `FLAG_CASCADE`，目标的 add 子树里在第 `n` 条（它自己写的 `n`）及以后才加进来、还在册的成员一起吊销。理由：签的人看的是第 `n − 1` 条时的名册，决定不连带；条目按优先权接在更后面生效时，中间加进来的成员（比如小偷用被偷的 device 加的）没人看过，不能留下。带 `FLAG_CASCADE` 的照旧连带整棵子树。
    - **作废要记下**：主签名角色是 `Group` 或 `Person` 的条目，操作规则核对不过（含基准太早）时判 `RosterError::Dead`，接在名册头的也一样。条目哈希记进作废集合，之后再来一律回 `Stale::Dead`，不再核对。device 签的条目规则不过只回 `RosterError::Rule`，不记。名册 home Hub 把作废的哈希落盘（`roster_dead`，见 `docs/specs/hub-protocol.md` §6）。
    - **PAR1 只有一级**：当前恢复密钥签的条目有优先权，基准是上一条恢复密钥条目的位置（`last_rec`）。基准太早的不算优先条目，按普通条目回 `Stale::WrongN`，不记作废；恢复密钥条目规则核对不过的照样判 `Dead`、记作废。
- **信箱 home 与退回名册 home**：信箱 home 是名册里的记录 `MailboxHome { hub_id, generation }`（`pa_e2e::par2::MailboxHome`），`hub_id` 为空串表示名册 home。本条只规定名册上的记录和解析口径（`pa_e2e::roster::Roster::effective_mailbox_hub`），不规定宿主据此连哪台 Hub。
  - **谁带**：只有 `Kind::Node` 成员和人记录带有效的信箱 home。下面说的「`hub_id` 合法」都按 `has_hub` 判：空串、名册 home 的 `hub_id`、当前普通 Hub 清单里的一台，三者之一。`add` 一个 `Node` 时，`hub_id` 必须合法，代数必须是 0；`add` 一个 `Device` 或 `Web` 时（创世里的那台 `Device` 也一样），`hub_id` 必须是空串、代数是 0。创世里的人记录：`hub_id` 为空或等于名册 home 的 `hub_id`，代数是 0。`person_add` 的人记录：`hub_id` 合法，代数是 0。不合格的判 `Rule::InvalidMailboxHome`。
  - **迁移只走 `set_home`**：目标是签名者同一个人名下在册、没吊销的 `Node`，或者签名者自己这个人（`Person`，没吊销）。`hub_id` 必须合法（空串和名册 home 的 `hub_id` 也行），否则 `Rule::UnknownHub`。代数必须正好是当前代数加一（没有记录的节点按 0 算），加一溢出 `u16` 不合法。
  - **名册 home 本身**：`Roster::home()` 以创世里的 home 记录为底。最近一条生效的 `hubs` 里有同一个 `hub_id` 的记录时，用那条记录的 `addrs`、`zone`、`pins`、`stun`、`turn` 换掉底上的；每条 `hubs` 都从创世记录重算，不累积，没带这条记录的 `hubs` 让 home 回到创世里的样子。`hub_id` 换不了。`hubs` 里其余的记录整体替换普通 Hub 清单。
  - **解析**：`hub_id` 为空、等于名册 home 的 `hub_id`、或者不在当前普通 Hub 清单里（比如后来的 `hubs` 把它删了），一律退回名册 home（叠加过 `hubs` 更新的那份）；否则就是清单里那台。退回不改名册里的记录，`hub_id` 和代数原样留着；那台 Hub 之后重新进了清单，解析又回到它。PAR1 名册没有信箱 home（返回 `None`）。
  - **会话名里的代数**：`pa-e2e` 收发业务信封时，对 §3.1 的 `@g<gen>` 后缀只做语法检查（禁止 `@g0` 和前导零），不和名册里的代数核对。

---

## 3. 人层权限、业务信封与会话规则

### 3.1 会话命名空间与人层隔离（`may_author` / `recipients`）

- **PAR1**：`n/<cid>/...`（节点与所有 device）、`d/...`（所有 device）、`w/...`（device 与 web）。
- **PAR2**（强制携带 `<net_id>/` 前缀，代数后缀 `@g<gen>` 禁止 `@g0` 与前导零）：
  - `<net_id>/n/<cid>[@g<gen>]/...`：收件人仅限该 node 与**同人**在册 device；发信仅允许该 node 发 `Class::Data`，或**同人** device 发 `Class::Data` / `Class::Action`；跨人 device 默认拒绝（`RejectReason::CrossPerson`）；
  - `<net_id>/d/<pid>[@g<gen>]/...`：收件人与发信人均仅限归属 `pid` 的在册 device，跨人拒绝；
  - `<net_id>/g/...`：全组在册 device（仅 `Class::Data`）；
  - `<net_id>/w/<pid>/...`：固定在名册 home（禁止 `@g` 后缀），收件人仅限该人 device 与 web，发信仅限该人 device。

### 3.2 业务信封（`Envelope`）与接收校验顺序

业务消息经 HPKE（DHKEM-X25519-HKDF-SHA256 + HKDF-SHA256 + AES-256-GCM）按收件人列表逐个封装会话密钥，并以 AES-256-GCM 加密正文及发送方 Ed25519 私钥签名（`pa/env/v2`）。接收端（`MemberSession` 收件）按固定顺序校验，编号和代码注释一致（权限在名册头之前、防重放在名册头之后，和代码的顺序一样）：

0. **开头一道**：创世没钉住、名册冻结或锁中毒、本端不在追平（还在追名册、已经落后、影子重放还没追上 Hub 报的条数等，`caught_up` 为假），一律稍后重试（`Handled::Retry`），绝不解密交付。走不到第 6 步，信封里的名册头**不记**（条数记账和检查点都不记）。Hub 本来就可以根本不投这封信，所以这不算新的缺口；Link 握手报的名册头不受这一条限制：它由 Noise 握手认证（对方的静态公钥等于名册里它的 `KexPub`、没有撞车，密钥确认之后才交出来，相当于第 4 步的验签），交给 `SharedRoster::note_peer_head`，从第 3 步（在册、没吊销）起和信封走同一份规则（第 6 步的离谱、分叉、比本端新），比本端新的同样记检查点（§4.1「对端名册头检查点」）；这份证据不在信箱里，进程重启就没了，要等下一次和那个成员握手时它再报；
1. 严格解析信封（不合格式拒收 `Format`）；
2. 信封里的 `conv` 和投来的会话一致（`ConvMismatch`），且在允许的命名空间内（`Conv`）；
3. **签名者**：在名册里、没被吊销（`Revoked`）、`cid` 和发件人一致（`FromMismatch`）。不在名册里的：与 home 断开时稍后重试；连着时名册头离谱或不比本端新的拒收（`UnknownSigner`），比本端新的只在本地等名册，满 `ROSTER_WAIT` 拒收。这条分支还没验签，名册头**不记**；
4. **验签**（`BadSig`）；
5. **权限**，恒先于名册头（防止跨人借未知 `cid` 触发冻结或落后）：
   - PAR2 人层：在册 device 发往名册里还没有归属的节点会话（`n/<node>`）时，签名者不属于任何人、或者它的人已吊销，拒收（`Revoked`）；与 home 断开时稍后重试；名册头离谱拒收（`Conv`）；名册头比本端新的只在本地等名册（兼容同人 `add(node)` 的信封先于名册到达，满 `ROSTER_WAIT` 拒收），名册头**不记**（归属未明前不跨人推进全局的落后）；其余拒收（`Conv`）；
   - `may_author`：会话命名空间、人层归属、`Class` 不许的拒收。权限不过的 device 信封，名册头**不记**；
6. **名册头**（共享名册一侧的 `envelope_head`）：
   - 连着 home 时先判离谱：`n ≥ max(roster_target, roster_seq, roster.len()) + HEAD_SLACK` 的拒收（`HeadBogus`），不记；
   - 再按位置核对。分叉：在册 `Kind::Device` 报的触发全局冻结（稍后重试，信封留在信箱里等解除）；`Node` / `Web` 报的只发告警事件 `ForkClaim` 并拒收，不可冻结或拖慢其他成员；
   - 比本端新：`Kind::Device` 报的记账，名册落后（`Behind`，等 `ROSTER_WAIT = 2min`；等满放弃以后信封收发、`roster_state()` 都回到追平，只有 Link 握手到条目到达之前仍按落后处理，见 §4.1），`Node` / `Web` 报的不记。然后这封信：与 home 断开时稍后重试（不计 2 分钟）；连着时在本地等名册（按名册头位置和签名者计），从第一次在本地等起满 `ROSTER_WAIT` 拒收（`HeadAhead`）。`Kind::Device` 报的还按位置记一个检查点 `(n, h)`：在记账之前记，所以不管这次记不记账（下面「重投」里按处理过算、不再记账的也记）；名册长到第 n 条时核对本端那个位置的累积哈希，对不上按分叉冻结；同一台 device 对同一位置前后报了两个不同的哈希，当场冻结，这封信稍后重试（§4.1「对端名册头检查点」）；
   - **重投**：回 `Retry` 的信（第 0、3、5、6 步都会，第 7 步以后落盘失败也会）由宿主交回 pa-client（`Delivery::retry`）：pa-client 把这个会话已收到的位置退回这一条之前、丢掉本地队列，退避（0.5 秒起翻倍、封顶 10 秒）以后**向 Hub 重新要**，同一封信再交一次，次数不设上限；Hub 也可以在拒收以后再投同一封。所以投不投、什么时候投、投几次都由 Hub 决定。每次重投都从第 0 步重新走，走到这一步就再判一次名册头。**同一封信**按（签名者、`ctr`、名册头）认，三样都在签名里，Hub 定的会话 `seq` 不算。`ctr` 按身份全局单调（取 `unix_ns` 和上一封 + 1 的大者，下限落盘，跨会话、跨重启都不回退），不按会话计，诚实 device 不会发出三样都相同的两封信；作恶 device 自己签两封相同的，后一封当前一封的重投。「不回退」依赖落盘的下限（`state.json` 里的 `ctr_floor`）：状态文件丢了又碰上时钟回拨时 `ctr` 会回退，这台 device 之后的新信 `ctr` 可能不超过下面的水位，名册头超出窗口的按处理过算、少记；名册头在窗口内的照常记，不影响 §4.1 不变量（1）（除非新信的 `ctr` 恰好撞上以前某封名册头相同的信，要纳秒级的取值相同，不计）。
     **同一封信只按第一次处理记**：「处理」指走到这一步、判为比本端新；没追平稍后重试、按离谱拒收的那几次不算。第一次处理时按当时的 `roster.len() + HEAD_SLACK` 封顶记一段，之后不管投多少次、什么时候投都不再记账，名册长到这个名册头落进 `roster.len() + HEAD_SLACK` 以内了也不记。下面的去重记账只在内存里，进程重启以后清空，同一封信再投会再记一段：这是已接受的出口（Hub 触发不了重启；重启本来也清掉放弃过的名册头，见 §4.1「只拦 Link 握手」）。依据：重投由 Hub 决定，「再投时再记」只在 Hub 愿意重投时才有，扣着条目的 Hub 不投就能绕开；真正的保护来自这台 device 的下一封新信（`ctr` 不同）和下一次 Link 握手，这两种照旧每次报头都按当时的 `roster.len() + HEAD_SLACK` 封顶再记。哈希核对不靠重投：这封信第一次处理时检查点就记下了，之后每次走到这一步也照记（同一个位置、同一个哈希不重复占名额）。所以对信封入口来说，§4.1 不变量（1）的「报来那一刻」是这封信第一次被处理的那一刻。
     记法（内存有界）：第一次处理时名册头就在窗口（`roster.len() + HEAD_SLACK`）以内的不用记住，再记一次声称的条数还是 `n + 1`，抬不高（`max(ahead_n, withheld_n)` 一直不低于它，名册长到它以后又不再比本端新）。只记住超出窗口时记过账的：按签名者，每个签名者最多 16 封（名册长过它的名册头就清掉），加一个 `ctr` 水位（这些信里最大的 `ctr`）。走到这一步、判为比本端新时：
       - 在这份表里的：不记，在不在窗口里都一样；
       - 名册头超出窗口、`ctr` 不超过水位的：拿不准（被表丢掉的那几封的重投，或者同一签名者乱序来的、没处理过的信），按处理过算、不记，只少记一段本来不受（1）保护的头；
       - 其余照常记。名册头在窗口内的一律照常记，`ctr` 比水位小的也一样：同一签名者的信可能乱序到达（第 7 步防重放在这一步之后，`ctr` 小的信照样走得到这里），Hub 先投 `ctr` 大的离谱信抬高水位、再投 `ctr` 小、名册头在窗口内的真信（比如带着吊销），后者照常记、拦到那一条真的到。超出窗口的进表、抬水位。
       - 表满时先丢记账时没抬高 `ahead_n` 的（丢了以后再投、落进窗口时记一段，等于第一次处理推迟到那一刻，不多一段）；全是抬高过的，新来的抬高了就丢最早的一封，没抬高就不进表；
       - **剩下一种多一段**：同一个签名者有 17 封以上超出窗口时抬高过的信同时挂着（每次抬高声称的条数都要比上一次大，所以要在本端名册 17 个不同的长度上第一次处理，名册至少又长了 16 条），被丢掉的那封落进窗口以后再投，再记一段，到 `n + 1` 为止，不超过那一刻的 `roster.len() + HEAD_SLACK`；多出来的段数不超过这个签名者抬高过的远信封数减 16；
       - 只压记账：离谱判定、分叉核对、记检查点对每次投递照常做，在本地等名册（`wait_known`）和第 7 步防重放不动。代价见 §4.1 不变量（2）；
7. **防重放**：同一会话、同一签名者的 `ctr` 必须严格递增，不递增的当重复丢掉（`Consumed`）。走到这里的信（签名对、有权限、名册头不比本端新）一律推进 `ctr`（含下面第 8 步拒收的，`prev_ctr` 链不断），再解密，同步落盘以后才交付，满足至多一次语义；落盘失败退回 `ctr`、稍后重试；第 0–6 步回 `Retry` 或拒收的信都没推进 `ctr`，追平以后重投还能交付；
8. **动作**：`Class::Action` 只在目标是本机节点时额外校验：状态为 `HomeUnreachable`（含名册喂入方停摆）时拒收（`RejectReason::HomeUnreachable`）；时间戳偏移超出 `ACTION_MAX_SKEW` 拒收（`StaleAction`）；`prev_ctr` 和上一封对不上拒收（`ActionGap`）。`Class::Data` 在 `HomeUnreachable` 时照常收发。

### 3.3 配对（Pairing）

引导新成员入网采用短时带外配对码：`PA1-`（带口令/确认码绑定创世）、`PAW1`（Web 端配对）与 `PAK1`（密钥确认）。未钉住创世哈希前不得接受任何业务信封或建立 Link 会话；名册配对会话位于 `sys/pair/...`，与主名册会话 `sys/roster` 严格隔离。

---

## 4. `HomeUnreachable` 与名册同步

### 4.1 `HomeUnreachable` 状态机（`T = 10min`）

- 曾经追平名册后，若与名册 home Hub 断开连接或连上但持续未追平 home `welcome` 名册头，累计达到 `HOME_UNREACHABLE_AFTER = 10min`（按注入时钟计，处理墙钟回跳夹取），名册状态切入 `RosterState::HomeUnreachable` 并触发 `Event::HomeUnreachable`；
- 与 home 断开期间暂停 `ROSTER_WAIT`（2 分钟）滞后放弃计时，且对未知/领先名册头信封暂缓重试，不误判 `HeadBogus`；这期间 `Kind::Device` 报的领先名册头（信封第 6 步、`SharedRoster::note_peer_head`）照样记下、名册落后，但判不了离谱：声称的条数封顶到 `roster.len() + HEAD_SLACK` 再记，连回 home 以后从 welcome 起重新等满 `ROSTER_WAIT`（见下一条）。断开期间不放弃；
- **对端名册头的三条不变量**：（1）Hub 抹不掉真名册头：在册 `Kind::Device` 报的名册头，报来那一刻声称的条数不超过 `roster.len() + HEAD_SLACK` 的，Hub 造出的任何事件序列（断线重连、任意条数的 welcome 含回滚、`CursorAhead`、影子重放进行中又来 welcome、多段会话存着的 welcome）都不能把它丢掉或调低；信封入口的「报来那一刻」是这封信第一次被处理（§3.2 第 6 步判为比本端新）的那一刻，从没处理过、名册头在窗口内的信一律照常记；名册长到它报的位置时按哈希核对，Hub 在这个位置或之前换进另一条签名合法的条目，不算到达、按分叉冻结（本节「对端名册头检查点」）；（2）离谱名册头的代价有上界（按每次报头计；同一封信只按第一次处理记）：一次报头造成的拦握手最多到名册从放弃那一刻再长 `HEAD_SLACK` 条就解除，不用重启；放弃以后，从**上一次记下**这个名册头起名册没长的，同一个名册头再报不重新等（判据是上一次记下、不是放弃那一刻；记下和放弃之间名册长过的，放弃以后再报按新的 `roster.len() + HEAD_SLACK` 再等一轮，属于下面按次计的代价）；没有新报头时，名册长到 `withheld_n` 就解除拦握手。按次计的入口是 Link 握手（`note_peer_head`）和 device 新发的信（`ctr` 不同）：名册每长一条，持续重报同一个离谱名册头的 device 能按新的 `roster.len() + HEAD_SLACK` 再等一轮 `ROSTER_WAIT`、再拦一轮，和一个 `HEAD_SLACK` 以内的假名册头反复报一样（接受的代价）。**同一封信只记一段**：一封信不管被投多少次、什么时候投（诚实路径上宿主回 `Retry` 以后 pa-client 就会退避重投，Hub 还能在拒收以后再投），只在第一次处理时按当时的 `roster.len() + HEAD_SLACK` 封顶记一段，造成的拦握手最多到名册从放弃那一刻再长 `HEAD_SLACK` 条，和一次握手报头一样；除下面的例外，一个签名者经信封造成的段数不超过它签过的不同的信的封数，记账用的内存每个签名者有上界（16 封加一个 `ctr` 水位）。这份记账只在内存里，进程重启以后清空，同一封信再投会再记一段（已接受的出口）；水位靠诚实 device 的 `ctr` 不回退（落盘的下限），状态文件丢了又碰上时钟回拨时会回退，只让窗口外的少记，不影响（1）（§3.2 第 6 步）。例外（剩下的多一段）：同一个签名者有 17 封以上超出窗口时抬高过的信同时挂着（名册至少又长了 16 条），被丢掉的那封落进窗口以后再投，再记一段，到 `n + 1` 为止、不超过那一刻的 `roster.len() + HEAD_SLACK`；多出来的段数不超过这个签名者抬高过的远信封数减 16。记法见 §3.2 第 6 步「重投」。接受的代价：第一次处理时就超出窗口、被封顶的名册头本来不受（1）保护，名册长到它落进窗口以后，Hub 补齐前面、只扣着最后一条（比如吊销）再投这封信，不再记、不拦，要靠这台 device 的下一封新信或下一次 Link 握手（这时不再照常记一段，是因为那一段只在 Hub 愿意重投时才有，扣着条目的 Hub 不投就能绕开，挡不住作恶的 Hub；这段时间 Hub 只能扣着不给，换一条送来的话，检查点还在时名册长到第 n 条照样核对出来）。名册长到报的位置、哈希对不上的，按分叉冻结（窗口内的假名册头到那时冻结，不再只是拦握手；处置见本节「对端名册头检查点」）；名册没长到那里的，代价照旧是上面的上界；（3）Hub 送来的数据不能清掉或调低 `withheld_n`。做法：名册头一律不作废，`ahead_n` 只往高处记，放弃时清零，名册（不在影子重放时）长到它也清零（不清的话，之后一次 `CursorAhead` 开影子重放会按很久以前的报头时刻当场判放弃，误报 `RosterWithheld`）；连着 home 时的离谱判据是 `n ≥ max(roster_target, roster_seq, roster.len()) + HEAD_SLACK`（`roster.len()` 只增不减、Hub 调不低，回滚、影子重放期间基准也不低于它）；记下时（不分连没连着 home）和放弃进 `withheld_n` 时，声称的条数都按 `roster.len() + HEAD_SLACK` 封顶（`roster_target` 由 Hub 定，按它判不离谱的不一定在这以内）。不能只在断开时记下封顶、连着时到放弃才封顶：基准有余量（`roster_target` 或 `roster_seq` ≥ 本端 + `HEAD_SLACK`；PAR1 下落选或重复的提案、不生效的消息都会推高 `roster_seq`，Hub 老实时也会出现，一台 device 自己就能发出来；PAR2 的名册会话不许 `pub`，诚实 Hub 只存生效的条目）时，同一个名册头放弃以后连着 home 再报，没封顶的值比 `withheld_n` 大，又重新 `Behind` 2 分钟，次数没有上界，所以记下时一律封顶。**已知限制「被封顶的名册头只能事后核对」**：报来那一刻超出 `roster.len() + HEAD_SLACK` 的名册头，记账和放弃都封顶到 `roster.len() + HEAD_SLACK` 条，名册长到这个条数就解除拦握手。那一刻本端不知道对端在封顶位置上的累积哈希（线上只带第 n 条的），核对不了。对端报的 `(n, h)` 照样记成检查点，名册长到第 n 条时再核对；累积哈希覆盖第 0 到第 n 条，前面任何一条被换都核对得出来，对不上按分叉冻结。在那之前，Hub 可以在报来时的本端条数到 n 之间换条目、解除拦握手，被换掉的吊销在核对之前不生效。下面几种情况核对不到：Hub 一直不让名册长到 n；进程重启（检查点只在内存里；Hub 在第 n 条之前就换了条目的话，替换的那一段可能已经落成防回滚高水位，重启以后照样被接受）；这个检查点被同一报头者后来报的、位置更低的检查点挤掉（每个报头者最多记 `PEER_CHECKS_PER_SIGNER` 个，满了留位置低的，窗口以内的挤不掉，窗口以外的至少留 `PEER_FAR_PER_SIGNER` 个）；报来时连着 home、被判为离谱的（`n ≥ max(roster_target, roster_seq, roster.len()) + HEAD_SLACK`）根本不记，条数记账和检查点都没有，名册以后长到 n 也不核对。最后这种 Hub 能主动造出来：它在 welcome 里把条数报成本端已有的条数，PAR2 下（名册会话不许 `pub`，`roster_seq` 跟着本端条数走）本端 + `HEAD_SLACK` 及以外的真名册头就都判为离谱；PAR1 下 Hub 不投那些不生效的消息，`roster_seq` 也推不高。报来那一刻在窗口以内的名册头不受这条限制：只要进程不重启，名册长到它的那一刻当场核对。断开时报来的离谱名册头因此先让本端落后到连回 home、再等满 `ROSTER_WAIT`，放弃以后拦握手到名册再长 `HEAD_SLACK` 条，和连着时一个 `HEAD_SLACK` 以内的假名册头一样（只在名册长到它报的位置之前一样：长到那里时两者都按检查点核对，假的按分叉冻结）。重连 welcome 时**不**按 `max(roster_target, roster_seq) + HEAD_SLACK` 补判、丢掉离谱的：这个基准 Hub 用回滚式 welcome 加重放就能调低，Hub 能借它抹掉自己扣着的真名册头；
- 在 `HomeUnreachable` 期间：允许已有/业务 `Class::Data` 与可信数据面运行，**严禁执行发往本机节点的 `Class::Action`**；
- 仅在重新连上 home Hub 且经 `welcome` 追平最新名册头后解除失联并触发 `Event::HomeRecovered`；状态优先级始终为 `Frozen > HomeUnreachable > Behind > CaughtUp`。
- **名册头以本段连接的 `welcome` 为准，宿主按信箱会话号处理连接事件**：信箱客户端（pa-client）的 welcome、`Up`、`Down` 各带一个信箱会话号（每段会话一个，单调递增），不同会话的事件会交错到达，不能假定「同一段连接的 `welcome` 紧挨在它的 `Up` 前面」。会出现的交错：
  - 首连、正常重连：`Welcome(s)`、`Up(s)`（旧会话的 `Down(s-1)` 在前）；
  - 切换（先连新、再关旧）：`Welcome(新)`、`Up(新)`，旧会话的 `Down(旧)` 在后面，可能晚到下一次 `Up` 之后；
  - failover：`Welcome(新)`、`Down(旧)`、`Up(新)`；
  - 被弃用的拨号：只有 `Welcome(x)`，没有 `Up` / `Down`。

  所有宿主（节点守护进程、网页网关、命令行、测试工具、linkprobe、`pa-gate` 的名册泵）都用同一个适配层：`pa_gate::hub_link_event` 把客户端事件翻成 `HubLinkEvent`，交给 `SharedRoster::on_hub_event`；共享名册还没建好（配对状态机）或以后才挂上（节点守护进程）时记进 `HubLinkLog`，建好时补喂；补喂的名册在任何时刻都不比逐个喂的松（逐个喂不是 `CaughtUp` 时补喂的也不是，含丢了 `Up(s)` 又来 `Down(s)`：丢掉的 welcome 抬过的名册头照样补上），可能更严（没有「追平过」的历史时失联计时不开始）。宿主不自己判断先后，连没连着看 `SharedRoster::hub_session()`。规则：
  - `Welcome(s)`：`s` 是当前会话就当场生效；否则先存着（最多 8 段），并当场把目标条数**只往高处**抬（`Up(s)` 丢了时，不能按上一段的旧目标报 `CaughtUp`）；
  - `Up(s)`：有 `Welcome(s)` 就和它一步生效（重连、failover 中间不出现 `Behind`）；没有就报 `Behind`，上一段 `welcome` 报的名册头不算数，直到 `Welcome(s)` 到；比 `s` 老的存着的 welcome 作废；
  - `Down(s)`：只认当前会话（或者当前没有会话）；切走的旧会话补发的 `Down` 不算断线；`AllFailed` 算断线；
  - `welcome` 不带名册头（`None`）时报 `Behind`；以上各种「落后」期间失联计时照走（10 分钟转 `HomeUnreachable`）。

  pa-client 保证 welcome、`Up`、`Down`、`AllFailed`、`CursorAhead`、`HubLost` 不会被普通事件挤掉；万一还是丢了，按上面的规则都是 fail-closed：丢 welcome 报 `Behind`；丢 `Up` 时只抬目标、不算连上（Hub 没有新条目也当断着，10 分钟后 `HomeUnreachable`，到下一次重连）；丢切换里旧会话的 `Down` 没有影响。不带会话号的 `on_welcome` / `on_home_disconnected` 只留给独立名册连接（单连接、按序到达）、收件循环退出和测试。
  一份共享名册只能由一条信箱连接喂：会话号是各个 pa-client 自己从 1 编的，两条连接喂同一份名册，一条的 `Down(1)` 会断掉另一条的会话 1。`on_hub_event` 不带连接的标识，查不出来；能把多条连接挂到同一份名册的宿主（比如节点守护进程挂接共享名册时）用 `SharedRoster::link_events_guard()` 占住，同一时刻只给一个，第二个拿不到（`Error::FeederTaken`，挂接报错，名册和原来那条连接都不受影响）。别的宿主（网页网关的 `hub_pool`、linkprobe、命令行、测试工具、`pa-gate` 的名册泵）都在同一处建名册和它唯一的那条客户端，生产代码里没有把第二条连接挂上去的路径（网页网关的 `spawn_shared_roster_pump` 是公开函数，靠调用方守约）。
- **名册喂入方停摆**：生产上的收件循环（节点守护进程的热追平泵、网页网关的名册泵）在启动前用 `SharedRoster::feeder_guard()` 拿一份 `FeederGuard`（角色 `FeederRole::Inbox`；单独喂连接事件的 `hub_link` 事件泵拿 `link_events_guard()`，角色 `LinkEvents`：挂接时拿、交给事件泵持有，泵空闲时每秒定时 `beat()`；它停了 `Down` 进不来，名册会一直当连着），随循环一起走，每轮 `beat()` 报一次进度；每处理完一条名册消息也当场 `beat()`（网页网关在随后的健康检查之前，节点守护进程在挂身份之前），一次处理慢于阈值时卡着的那段报 `HomeUnreachable`，处理一返回就恢复，不会在返回之后的检查里被当成停摆。挂过喂入方以后，拿过凭据的角色里任何一个凭据全部释放（循环退出、panic、任务被中止），或者最近一次进度距今超过 `FEEDER_STALL_AFTER = 5s`（各角色分开记，一个角色的进度替不了另一个）（单调时钟，不受墙钟跳变影响，可用 `set_feeder_stall_after` 调），`roster_state()` 当场报 `HomeUnreachable`（`Frozen` 仍优先）并递增 `changes()`。处理和 home 失联相同：发往本机节点的 `Class::Action` 以 `HomeUnreachable` 拒收，`Class::Data` 与 `seal` 照常（本机收件停了，吊销同样进不来）。新的喂入方接上或卡住的恢复报进度即解除；这一路不发 `HomeUnreachable` / `HomeRecovered` 事件。从没挂过喂入方（测试、离线挂载）不受影响。
- **Link 对 `resume` 的 10 分钟上限**：`Behind`、`HomeUnreachable`（含喂入方停摆）期间 Link 照常放行 `mode:"resume"`，但名册超过 10 分钟没确认过追平，`resume` 也拒，断了路由的会话恢复不了、到恢复窗口结束。计时在 `pa-link` 里做（单调钟，从最近一次确认追平以后第一次确认不了算、只有确认才清零）；共享名册经 `SharedRoster::confirmed` 报「此刻确认没确认」：`CaughtUp`、连着 home（读到了这一段连接 welcome 报的名册头）、没有等满放弃了还没追上的对端名册头（`RosterWithheld` 放弃以后状态回到 `CaughtUp`，条目真的到了才算确认）、没在影子重放（或者重放已经追上本端已有的条数，Hub 回滚、本端又没有高水位时，重放到 Hub 报的旧头状态就报 `CaughtUp`，但本端已有、Hub 拿不出的那几条还没重新核对）。断开 home 那一刻 `confirmed()` 就是 `false`、`changes()` 递增；喂入方停摆恢复以后、积压的条目还没应用完的那一小段仍是 `true`（没有信号知道积压排完了，只有下一次 welcome 重新报名册头）。口径见 `docs/specs/link-protocol.md` §3.2。和上面「累计 10 分钟转 `HomeUnreachable`」是两件事，都从断开 home 起算：那个管 `Class::Action` 和 Link 的 `new`，这个管 Link 的 `resume`；从断开算拒 `resume` 在 max(T, 10 分钟)。
- **只拦 Link 握手**：`SharedRoster::handshake_hold()` 在两种情况下为真：（1）在册 `Kind::Device` 报了更新的名册头，等满 `ROSTER_WAIT` 名册还没长到那一条时放弃（`Event::RosterWithheld`，记下这个名册头），直到名册真的长到那一条（影子重放期间按重放的条数算）；（2）影子重放还没追上本端已经应用的条数。为真时 `confirmed()` 为假；变成真的那一刻（放弃、开始影子重放）`changes()` 递增；锁中毒时为真。这期间 `roster_state()` 报 `CaughtUp`，信封收发、`seal`、提案（`caught_up()`）照常按本地名册进行；Link 只在握手时把它当 `Behind`（`new` 拒，`resume` 按上面的 10 分钟上限，见 `docs/specs/link-protocol.md` §3.2），`Dial` 在已有会话上开新通道、Relay 信令、`idle_end` 照追平。等满放弃的情况里，从上一次记下这个名册头起名册没长的，同一个名册头再报不重新等（名册长了以后，握手入口和 device 新发的信按上面不变量（2）按次计；同一封信重投只按第一次处理记一段）；时间过去、断线重连拿到一个仍不含那一条的 welcome 都不解除（Hub 扣着条目时不能靠断一次线绕过）；只有条目到达（拦握手按条数解除；到达的那一刻按检查点核对累积哈希，Hub 在被扣的位置或之前换进另一条签名合法的条目的，按分叉冻结，见本节「对端名册头检查点」；被封顶的名册头见本节「对端名册头的三条不变量」里的已知限制「被封顶的名册头只能事后核对」）或进程重启（放弃过的名册头和检查点都只在内存里）才解除。声称的条数记下时、放弃时都按 `roster.len() + HEAD_SLACK` 封顶（见本节「对端名册头的三条不变量」），所以一次报头最多拦到名册从放弃那一刻再长 `HEAD_SLACK`（16）条。影子重放的情况要 Hub 补回本端已有的条数或进程重启。进程重启这个出口有代价：成员目录不落盘名册条目，重启以后名册从 Hub 从头重放，本端就忘了 Hub 拿不出的那几条；其中有吊销的话，这条吊销在本端失效（被吊销的成员重新算在册，能新建 Link 会话、发来的信封照收），直到 Hub 补回、或者有人重新吊销一次。所以重启解除之前，先核对 Hub 丢的条目里有没有吊销，有就重新吊销（device 或恢复密钥签）。**宿主照追平处理**：`pa-gate` 的动作类开流和宽限关闭、节点守护进程的本机节点服务放行（`is_roster_caught_up`）和延迟挂载身份、网页网关的名册健康（入册、吊销节点）、发往本机节点的信封 `Class::Action`，都看 `roster_state()`，放弃以后照常。理由：这些都是在已经建好的会话或本机上做事，和放行的「已有会话上开新通道」同一类；网页网关当成落后会拒吊销节点，连吊销撒谎的 device 这条补救都做不了；节点守护进程当成落后会无限期停本机节点服务，一台 device 报个假的名册头就能做到；信封那边 `ROSTER_WAIT` 放弃的本意就是不让一台 device 的名册头卡住收发。放弃以后宿主一直是照追平处理的。代价：一台 device 报了假的名册头、或 Hub 真把条目丢了，全体的 `new` 都会卡住，直到条目到达（假的名册头最多拦到名册从放弃那一刻再长 16 条）；报来时就在窗口以内的假名册头，名册长到它的位置时按分叉冻结（本节「对端名册头检查点」），要人工核对、重启进程才解除；Hub 回滚又补不回本端已有的条目时，`new` 卡到进程重启（重启的代价见上）。
- **状态变化回调**：`SharedRoster::add_change_listener` 注册的回调在 `changes()` 每次推进后、放开名册状态锁以后调用（回调里不许阻塞，返回 `false` 即注销），`pa-gate` 用它当场唤醒 Link 重新核对会话、放出排队信令，不等每秒一次的后台检查。
- **对端名册头检查点**：条数记账（`ahead_n`、`withheld_n`）只管拦不拦握手，不看哈希。Hub 扣着被报头的那一条、在同一位置或更早的位置送另一条签名合法的条目（落选的提案、本端放弃以后自己提的案、被吊销的 device 本人在同一位置签的一条都行），条数照样到了，被扣的那一条（比如吊销）其实没到。所以对端报的名册头还按位置记下 `(n, h)`，名册长到第 n 条时核对。累积哈希覆盖第 0 到第 n 条，前面任何一条被换都核对得出来。线格式不变：用的就是 Link 握手和信封里本来带的名册头。
  - **谁的记**：在册、没吊销的 `Kind::Device` 报的、比本端新的（`check_head` 判 `Ahead`）名册头，入口是 Link 握手（`SharedRoster::note_peer_head`）和信封第 6 步（§3.2）。在条数记账之前记，记账提前返回的情况（同一封信的重投、窗口外拿不准的信、旧格式冻结期间的握手）照样记。**不记**：`Node` / `Web` 报的（和分叉时只告警一样，不能让它们冻结全网）；连着 home 时判为离谱的（永远不核对，见上面的已知限制「被封顶的名册头只能事后核对」）；走不到信封第 6 步的；名册已经按分叉冻结以后报的。
  - **上界**：按报头者分开记，每个报头者最多 `PEER_CHECKS_PER_SIGNER` 个位置（`HEAD_SLACK` 加 `PEER_FAR_PER_SIGNER`，共 20 个），满了只留位置低的：新来的比已有的最高位置低，就挤掉最高的那个，否则不进。窗口（`roster.len() + HEAD_SLACK`）以内最多 16 个位置，总在最低的那批里，挤不掉；位置低的先核对到，诚实 device 新报的名册头只会更高，等老的核对完就腾出名额。一个报头者报得再多，也只占自己的名额，挤不掉别人的。
  - **只在内存里**：Hub 的事件（welcome 含回滚、`CursorAhead`、断线重连、影子重放、喂入方停摆）和等满放弃都清不掉，只有核对完、被上界挤掉、进程重启三种情况会去掉一项。
  - **核对**：主名册每处理完一条名册消息，位置小于本端条数的检查点到期，拿本端同一位置的累积哈希比，名册一次长好几条也一样；影子重放不改主名册，不核对。核对在推进防回滚高水位、判追平之前：第 n 条对不上时冻结，换进来的第 n 条不会落成高水位，名册也不按条数报到达；Hub 在第 n 条之前就换了条目的，前面那几条生效时没有检查点对得上，可能已经落成高水位。对不上的按分叉冻结（`Frozen`，和 `check_head` 判 `Forked` 一样，Link 拆掉全部会话），冻结原因是 `peer_check signer=<cid> n=<n> reported=<64 位十六进制> local=<64 位十六进制> via=link at_len=<记下时本端的条数>`（信封记下的，`via=link` 换成 `via=env ctr=<ctr>`），好几项同时对不上时取位置最低的那项。
  - **同一台 device 自相矛盾**：同一个报头者对同一位置前后报了两个不同的哈希，当场按分叉冻结，不等名册长到那里，冻结原因是 `peer_check signer=<cid> n=<n> 同一位置前后报了两个哈希（先 …，后 …）`，处置见下面「处置」第 4 条。不同 device 对同一位置报得不一样的，各自记着，名册长到那里时分别核对。
  - **报头者在核对之前被吊销**（吊销它的条目落在第 n 条及以前）：照样核对。证人的资格按报来那一刻本端已经认过的名册判，吊销它的那一条就在受审的这段历史里，不能拿来否定证人；否则 Hub 只要在替换分支里把报头者吊销掉，就能洗掉证据。冻结原因末尾写明 `报头者此后在第 <r> 条被吊销`。代价：被攻破、后来又被吊销的 device 事先埋下的假名册头（经 Link 只能埋给允许它握手的机器，经信封要通过第 0 到第 5 步），名册长到那里时会触发一次冻结。Hub 诚实时只会触发一次：重启以后名册补完时它已被吊销，再报的一律不理，以前签的信重投过来也在第 3 步按已吊销拒收。Hub 作恶、本端落盘的高水位又还没越过吊销它的位置时，重启以后 Hub 能只报到它还没被吊销的那段前缀、重投它以前签的信再埋一次，这和 Hub 重投旧的分叉证据让本端再冻结一次是同一种能力。
  - **处置**：假名册头和真分叉的冻结证据长得一样，重启之前先分清；冻结的这台先别重启，重启会丢掉检查点，证据就没了。比对用 `pamesh roster head <n>`：它输出那台 device 上第 n 条的完整累积哈希和落盘的高水位位置，拿来和冻结原因里的 `reported=`、`local=` 逐字比。这条命令只读：和 `pamesh roster show` 一样先从 Hub 同步名册（Hub 给什么就算出什么），但落盘的高水位只核对、不推进，不改成员目录里的任何文件，反复运行结论不变，也不会把那台 device 的防回滚状态推进到 Hub 现在给的分支上。输出里 `covered_by_prior_high_water` 为真，表示那台 device 这次运行之前落盘的高水位已不低于 n：第 n 条是它以前就钉住的那段历史上的，Hub 这次给了别的会被高水位核对出来（命令报名册已冻结、不给哈希）；它只说明这个哈希不是这次同步才拿到的，不说明独立于 Hub，当初落盘时 Hub 给的就可能是替换分支。命令要拿那个身份目录的锁：守护进程开着同一个目录时报「已经有进程在用」，先停掉那台 device 上的守护进程（停的是被比对的那台，不是冻结的这台；默认布局里守护进程用 `<state_dir>/node`、命令默认用 `<state_dir>/device`，不冲突）。按下面的顺序比：
    1. 先在报头的那台 device 上跑（冻结原因里的 `signer=`，`--dir` 指向这个身份的目录），和 `reported=` 比。一致：它那里第 n 条确实是它报的那条，同一位置有两段历史，是真分叉，不要重启。命令报名册已冻结、原因是和本地记下的不一致：Hub 现在给它的也和它以前钉住的不一样，同样按真分叉处理。不一致（通常等于 `local=`）：它现在的第 n 条不是它报的那条，多半是它编了假名册头（被攻破了，还没吊销的话要吊销）；`covered_by_prior_high_water` 为真时把握更大，但它在报头以后重启过的话，Hub 也可能给它改喂了替换分支，所以重启之前照第 2 步再核对一遍。
    2. 报头的那台用不了（丢了、被攻破、已经吊销），或者第 1 步不一致：到别的可信 device 上跑，多比几台，只认 `covered_by_prior_high_water` 为真的输出（为假时输出只是 Hub 这次给的，不能拿来当重启的依据）。和 `local=` 一致只说明 Hub 给它们的和给本端的一样，排除不了 Hub 一直给它们看替换分支，所以还要核对主人自己签过的条目（比如最近的吊销）在这些 device 的名册里有没有生效（用 `pamesh roster show` 看；它照常同步，会把那台的高水位推进到 Hub 现在给的名册头，所以放在 `roster head` 之后跑）：都生效了、哈希也一致，才按假名册头重启进程；哪台不一致、或者签过的条目没生效，按真分叉处理，不要重启。
    3. 重启的代价见上面「只拦 Link 握手」。真分叉时不要重启还有一个理由：Hub 在第 n 条之前就换了条目的话，替换的那一段已经落成高水位，重启以后它照样通过防回滚检查，真分支来了反而冻结。
    4. 冻结原因是「同一位置前后报了两个哈希」的（上面「同一台 device 自相矛盾」）不带 `reported=`、`local=`：本端名册还没长到第 n 条，没有本地哈希可比，第 1 到 3 步不适用。要比的是括号里的两个哈希（各自跟在 `via=link` 或 `via=env ctr=<ctr>` 后面）；「先」「后」只是本端收到的先后（Hub 可以在新的握手以后再投一封旧信），不说明哪个是那台 device 现在的名册头。诚实的 device 只报自己主名册的名册头，主名册在一个进程里只增不减，所以只有两种来历：这台 device 被攻破了（有人拿它的密钥报了另一个），或者 Hub 在它重启前后给它喂过两段历史（真分叉）。两样都严重，冻结的这台不要重启。先在报头的那台 device 上跑 `pamesh roster head <n>`：报名册已冻结、原因是和本地记下的不一致的，按真分叉处理；输出等于其中一个、或者两个都不等于，单凭这台分不出是哪种来历；跑不出哈希的（名册不到第 n 条、追不平）按用不了算。再到别的可信 device 上跑，只认 `covered_by_prior_high_water` 为真的输出，跑完用 `pamesh roster show` 核对主人签过的条目在这些 device 上有没有生效（理由和先后同第 2 步）。这些输出彼此一致、也和报头那台的输出一致（它用不了时不比这一项），主人签过的条目也都生效了，才按这台 device 被攻破处理：先吊销它，再重启冻结的这台（不吊销的话它还能再报一次、再冻结一次；吊销到了这台以后它再报的不再记，Hub 作恶时还能再埋一次，见上面「报头者在核对之前被吊销」）；哪台不一致、没有一台的 `covered_by_prior_high_water` 为真、或者签过的条目没生效，按真分叉处理，不要重启。

### 4.2 独立只读 `/hub?mode=roster` 与单连接双车道

- **独立名册通道**：每张网向其名册 home Hub 维持 1 条只读 `/hub?mode=roster` 连接（`RosterConn`），**绝不独立探路**，而是通过 watch 跟随主连接选出的 `SelectedPath`；仅用 `pa/hub-auth/v2`（`PurposeV2::HubRoster`）认证并从 `seq = 1` 重放单一名册会话；
- **多身份凭据自动轮换**：当主用身份在 `/hub?mode=roster` 遭遇 `4401 revoked` 或 HTTP `403 auth member` 时，自动切换至本机属于该网的下一份存活身份凭据，防止单身份被吊销导致共享名册通道失明；
- **单连接纵深防御**：普通信箱客户端仍维护独立的 `sys` 与 `biz` 双交付车道与独立溢出配额，所有 `sys/*` 与 `<net_id>/sys/*` 会话严格抢占业务交付槽，避免业务堆积或未 ack 阻塞名册吊销。

### 4.3 热重连、成员认证 v2 与 SPKI 证书钉

- **可打断退避（`kick`）**：连接层指数退避必须可由 `Conn::kick()` / 断开态 `Conn::reconnect()` / `HubSignaling::refresh()` 在亚秒级打断并重置退避，适配移动网络与 VPN 切换；
- **PAR2 严禁 `plain()` 回退**：PAR2 模式下，无论冷启动探测、`403`、`503` 或 `4401`，客户端一律**禁止静默回退纯令牌连接**；
- **SPKI SHA-256 证书钉**：内网自签或私有 CA Hub 通过名册 `HubRecord::pins` 分发叶证书 ASN.1 DER `SubjectPublicKeyInfo` 的 SHA-256 钉，校验时采用常数时间比对并支持多钉并存轮换；无钉 Hub 仅信任系统/webpki CA，拒绝自签证书。

---

## 5. 同机多身份隔离与安全公理

### 5.1 对象与数据所有权拆分

同一宿主上属于同一张网（同 `NetGenesis`）的多个本地身份（如工作机同时运行 `node` 与 `device`）实行物理与状态隔离：

| 组件 | 作用域 | 持有状态 | 权限边界 |
| --- | --- | --- | --- |
| `SharedRoster` | 按 `NetGenesis` 共享（`Arc`） | 只读 `Roster`、追平/落后/`HomeUnreachable`、`frozen`/`ahead`、联合防回滚高水位集合 | **零私钥、零签名能力**；单写者维护 `roster_high.json` |
| `MemberSession` | 每本地身份独占 | 独占 `Identity`（私钥）、`ctr_floor`/收发状态、等待表、独立 `EventSink` | 独立 `0700` 目录与文件锁；单写者维护 `state.json` |
| `E2eRoster` / `E2eIdentity` | `pa-gate` `bridge` 模块 | 包裹 `Arc<SharedRoster>` 与 `Arc<MemberSession>` 对接 `pa-link` | 一台 Hub 一个独立 `HubSignaling`，严禁聚合 `MultiHubSignaling` |

任一身份或 Link 握手收到的吊销、分叉证据、高水位推进与 `HomeUnreachable` 状态写入同一份 `SharedRoster`，立即同步生效于同机所有挂载身份与 Link 视图。

### 5.2 强制安全公理（红线）

1. **零不安全代码**：`pa-e2e` 与 `pa-gate` 强制 `#![forbid(unsafe_code)]`。
2. **单向锁序**：全栈严格遵守 **`MemberSession → SharedRoster`** 单向加锁顺序（`SharedRoster` 内部为「落盘锁 → 名册状态锁」）；`SharedRoster` 绝不持有或反向锁任何 `MemberSession`，且外部 `EventSink` 回调与状态变化回调一律在放锁后执行（防重入死锁）。**落盘不持名册状态锁**：`roster_high.json` 只在落盘锁里写（名册状态锁里只记下要推到的高水位，写成功后再短暂拿锁生效），`state.json` 只在本身份的 `MemberSession` 锁里写；慢盘、`fsync` 卡住不堵 Link 的 `state()` / `member()` 和其他身份。高水位写失败的处理不变：发 `Event::StateError`，高水位不前进，下一次名册推进再写；落盘锁中毒时这条名册消息按 `Retry` 重投。
3. **锁中毒全局 fail-closed（严禁 `into_inner()`）**：安全、信任、名册与成员认证互斥锁严禁调用 `into_inner()`。一旦锁中毒：
   - `SharedRoster` 与 `E2eRoster` 永久返回 `RosterState::Frozen` 并递增 `changes()`，`member`/`member_by_fpr` 返回 `None`，`kex_clash` 返回 `true`；
   - 全部挂载的 `MemberSession` 同步阻断 `seal`/`propose`（返回 `Error::Poisoned`）且 `handle` 返回 `Handled::Retry` 不交付消息。
4. **物理分文件单写者与防符号链接落盘**：
   - `state.json` 归各 `MemberSession` 独占目录（`0700`）单写，`roster_high.json` 归 `SharedRoster` 单写；
   - 所有状态文件权限 `0600`，打开读写均使用 `O_NOFOLLOW` 并校验常规文件，拒绝符号链接替换；
   - 从旧版合并 `state.json.roster_acc` 迁移时，必须先将新 `roster_high.json` 原子写入并 `fsync` 落盘，再清除旧 `state.json` 中的 `roster_acc`，保证掉电不丢失防回滚高水位。
   - 只读打开（`MemberSession::open_dir_read_only`，给只看不改的命令用，比如 `pamesh roster head`）照样拿目录锁，落盘的高水位（含旧版 `state.json.roster_acc`）只纳入防回滚核对、不挂写句柄，不迁移、不改目录里的任何文件，写 `state.json` 一律报错：反复运行结论不变，也不会把落盘的防回滚状态推进到 Hub 这次给的名册头。
5. **信任与聚合边界**：`pa-gate` 与 `pa-client` 保持「单 `Client` = 单 Hub」、「单 `HubSignaling` = 单 Hub」，通过 `ClientSupervisor` reconciler 按名册 `hubs` 列表动态起停，保留每条 `SigIn.hub` 来源标识，绝不聚合 `who`/`epoch`/`caps`。

---

## 6. 编码约定与公钥、签名校验

### 6.1 二进制编码

名册条目、业务信封、配对消息按同一套规则编解码（`pa-e2e` 内部的 `wire` 模块：`Writer` 写、`Reader` 读）：

- **整数一律大端**：`u8`、`u16`、`u32`、`u64`、`i64`（时间戳 `ts_ms` 是 `i64`）。
- **变长字节串带长度前缀**：`str8` = `u8 长度 ‖ 字节`，`str16` = `u16 长度 ‖ 字节`。长度放不进 `u8` / `u16`（超过 255 / 65535 字节）时，写入端报格式错，不截断。文本字段（cid、`pid`、`hub_id`、会话名等）还必须是合法 UTF-8，并各自过字符规则：cid 是 `pa_proto::id::is_hub_cid`（`[A-Za-z0-9._:@-]`，1–64 字节），PAR2 新成员的 cid 还要过 `pa_proto::id::is_par2_cid`（`[A-Za-z0-9._-]`，1–48 字节）；`pid` 是 `pa_proto::id::is_valid_pid`（`[a-z0-9._-]`，1 到 `pa_proto::id::MAX_PID_LEN = 24` 字节）；`hub_id` 见下面的信箱 home。cid 的两个长度上限是这两个函数里的字面量。
- **定长字段直接写、不带长度**：公钥、成员指纹、哈希 32 字节，签名 64 字节。
- **签名和哈希的输入**一律是 `标签 ‖ 0x00 ‖ 各段内容`（§1.2）。
- **解析一律严格**：截断、长度字段越界、读完还有多余字节、不认识的枚举值（成员种类、`set_home` 目标种类等），都按格式错拒收。长度字段只用来切片，不按它预分配内存。
- **常用布局**：
  - 成员记录：`str8 cid ‖ u8 kind ‖ [32] sig_pub ‖ [32] kex_pub`，`kind` 是 `Device(1)`、`Node(2)`、`Web(3)`（`pa_proto::id::Kind`）；
  - 信箱 home：`str8 hub_id ‖ u16 generation`，`hub_id` 非空时要满足 `pa_proto::auth::is_hub_id`（`[A-Za-z0-9._:-]{1,64}`）；PAR2 成员记录是成员记录后接信箱 home；
  - 人记录：`str8 pid ‖ [32] 人公钥 ‖ 信箱 home`；
  - Hub 记录（`hubs` 和创世里的 home）：外层一个 `str16`，里面是若干 TLV，每个 TLV 是 `u8 tag ‖ str16 value`。tag 是 `pa_e2e::par2::records` 里的 `HUB_F_ID = 1`、`HUB_F_ADDR = 2`、`HUB_F_ZONE = 3`、`HUB_F_PIN = 4`、`HUB_F_STUN = 5`、`HUB_F_TURN = 6`、`HUB_F_ORDER_PUB = 7`。不认识的 tag 跳过；`hub_id` 必须恰好一个，`addrs` 至少一个；`zone`、`order_pub` 出现两次算格式错；`pin`、`order_pub` 必须正好 32 字节。个数上限是 `HubRecord::decode` 里的字面量：`addrs`、`pins` 各最多 8 个，`stun`、`turn` 各最多 4 个（`HubRecord::validate` 按同样的上限核对）。一条 `hubs` 最多 64 条 Hub 记录（`Par2Body` 编解码里的字面量）；
  - `upgrade`：`u8 个数 ‖ 个数 × u16 op ‖ str8 min_version ‖ str16 desc`；业务信封头里的会话名是 `str16`。
- **Hub 成员认证的签名内容**（`pa_proto::auth::transcript`、`transcript_v2`，§1.2）也用 `str8`，但写入端超过 255 字节时截断、不报错。里面只放固定的用途串和 `hub_id`（`is_hub_id` 限 1–64 字节），碰不到截断。

### 6.2 公钥校验

- **Ed25519 公钥**（`pa_e2e::keys::check_sig_pub`），三条都要过：
  1. 能解成曲线上的点，否则 `KeyError::SigNotOnCurve`；
  2. 重新编码和原字节相同，否则 `SigNonCanonical`，拒的是 `y ≥ p`、`x = 0` 却带符号位这类非规范编码；
  3. 不是小阶点，否则 `SigSmallOrder`：乘以余因子后是单位元的一律拒，覆盖全部 8 个小阶点和它们的非规范编码。

  过它的有：成员的签名公钥（`Member::validate`，进名册、接受配对码时），组、人、恢复公钥（创世、`rotate`、`person_add`、`person_rotate`、`group_rotate`，以及 `NewKey` 签名块里的新公钥），Hub 记录里的 `order_pub`。每次验签前还会再过一次（§6.3）。
- **X25519 公钥**（`pa_e2e::keys::check_kex_pub`），两条都要过：
  1. 规范编码：最高位为 0，且 `u < 2^255 − 19`，否则 `KexNonCanonical`；
  2. 用固定的探测私钥 `pa_e2e::keys::KEX_PROBE`（32 个 `0x5a` 字节）做一次 X25519，结果不能全 0，否则 `KexSmallOrder`。

  X25519 私钥都会钳成 8 的倍数：小阶公钥和任何私钥做 DH 都得全 0，大阶的都不会。所以用固定私钥和用随机私钥结论一样，所有成员对同一把公钥的判断也一样（名册规则要求各成员结果一致）。过它的有：成员的收信公钥（`Member::validate`）；封业务信封时每个收件人的收信公钥，过不了的收件人跳过、不给它封。

### 6.3 Ed25519 验签口径

`pa-e2e` 的验签只有一个入口 `pa_e2e::keys::verify_sig`。名册条目（`pa/roster/v1`，以及 PAR2 签名块的 `pa/roster/v2`）、业务信封（`pa/env/v2`）、配对确认（`pa/pair-ack/v1`）、配对初始化持有证明（`pa/pair-init/v1`），以及 `pa-e2e` 提供的 Hub 成员认证验签 `pa_e2e::keys::verify_hub_auth`、`verify_hub_auth_v2`，都走它：

1. **公钥先过 `check_sig_pub`**（§6.2），不过直接判签名无效。挡的是「单位元当公钥加万能签名」：下面不查 R 的阶，公钥是小阶点时对任何消息都能凑出能过的签名。
2. **按 RFC 8032 §5.1.7 验，取不乘余因子（cofactorless）的检查**：`S` 必须是规范标量（`S < L`），否则拒；按 `[S]B − [k]A` 重算 R，压缩以后和签名里的 R 逐字节比，不相等就拒。所以非规范编码的 R 永远对不上。
3. **不查 R 的阶**：R 是小阶点（比如单位元）的签名，只要方程成立就接受。为此不用 `ed25519-dalek` 的 `verify_strict`，它还拒 R 是小阶点的签名。理由：名册规则要求所有成员对同一条条目判断一致，这个口径和 Go 的 `crypto/ed25519.Verify` 逐字节等价；哪一方的实现更严，就会和别的实现分叉。诚实的签名者签不出这种签名，但失守的 device 手里有私钥，能故意签一条「一边认、一边不认」的名册条目，让同一张名册的成员从这一条起分叉。`pa-e2e` 的名册测试 `identity_r_signature_accepted_cofactorless` 用一条 R 是单位元的 `add` 条目钉住这一点。

汇总。拒：不在曲线上、非规范编码或小阶的公钥；`S ≥ L` 的签名；R 和重算结果逐字节不等的签名（含 R 非规范编码）。收：R 是小阶点、方程成立的签名。

本节只约束 `verify_sig`。`pa-hub` 验 `pa/hub-auth/v2` 用它自己的函数：公钥同样先过 `check_sig_pub`，签名交给另一个 Ed25519 实现。自动升级的发布清单验签另有口径，见 `docs/specs/auto-upgrade.md` §3。

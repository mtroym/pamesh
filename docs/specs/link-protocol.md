# Link 协议活规范（L1 线上契约与安全公理）

> 本文件是 `pa-link` 与 `linkprobe` 的 **L1 活规范**：只记载线上线格式、状态机契约、多 Hub 选路、策略强制执行、VPN 网卡规则与安全公理；不写易失效的文件行号；名册、信封与名册状态机见 `docs/specs/e2e.md`，Hub 一侧的 `/relay` 契约见 `docs/specs/hub-protocol.md` §7，各 crate 代码级模块契约见 `pa-link/src/lib.rs`。

---

## 1. 分层与边界

1. **承载层（Transport）**：支持三种承载——本机管道（`pipe`，同进程两个本地身份）、经 Hub 中转的 WebSocket 字节流（`relay`）与 UDP/QUIC 直连（`quic`，与 STUN/打洞包共用单个通配 UDP 套接字 `[::]:port`）。
2. **认证与路由层（Handshake & Route）**：每条路由先发送明文路由头（含协议版本、发起方/目标方 `cid`、路由类型、可选 `hub_id` 关联的信令上下文），再完成 Noise IK（或带 `K_AB` 预共享的 IKpsk2）双端认证，交换 JSON 握手载荷 `Msg1` / `Msg2`，校验名册状态、实例号 `inc` 与时间窗（±120 秒）。
3. **会话层（Session Core）**：单会话内多路复用多个字节流通道（奇偶分离分配通道号），统一维护全局序号、确认、重传缓冲、重排缓冲、通道流控（credit）、空闲回收（`idle_end`）、优雅结束（`END`）与多路由存活/选择。
4. **控制与编排层（Node / Host / Direct）**：
   - `LinkHost` 对应一个网络（per-net 架构）：持有该网络的 `Roster`、全局内存/握手预算、策略钩子 `ConnPolicy`、可选的单个通配 UDP 套接字（`IfBind` + `DemuxSocket`）与 `DirectRuntime`。
   - `LinkNode` 对应一个本地身份：持有服务处理器表、会话表、多台按 Hub 拆分的 `Signaling` 槽位与按 Hub 隔离的监控/退避状态。
   - **明确边界**：保持单通配 UDP 套接字设计，不做每身份多 UDP 套接字，也不做逐包接口路由选择。

---

## 2. 线格式契约

### 2.1 路由帧与会话帧

- 路由层承载明文先经 Noise 加密传输，帧类型覆盖 `SESS`（带单调 `seq` / `ack` 与会话帧载荷）、`PING` / `PONG`（带探测标记与时间戳，量测 `srtt` / `rtt_idle`）与 `BYE`（携带规范化原因码，如 `lost`、`busy`、`roster`、`revoked`、`replaced`、`ended`、`upgrade`）。
- BYE 原因码是线上的，交给上层的本地原因另是一套（不上线）：收到对方的 BYE `revoked` / `newinc` 结束会话时，本地原因是 `peer_revoked` / `peer_newinc`（对方的说法），和本端名册看到的吊销（`revoked`）、本端看到对方换了实例号（`replaced`）分开；双方都看到吊销时先到的定。线上的原因码不变，其余路由照发 `revoked` / `newinc`。
- 会话帧在 `ch == 0` 上只允许 `CTRL`（JSON 控制消息：`cand`、`route`、`netchg`）与 `END`（会话优雅结束）；在 `ch > 0` 上承载 `OPEN`、`ACCEPT`、`REJECT`、`DATA`、`CREDIT`、`CLOSE`、`RESET`。
- 协议版本严格校验：主版本不兼容时直接拒绝并返回版本错误，不静默降级。

### 2.2 信令载荷（PAR1 `sig v1` 与 PAR2 `sig v2`）

- 发起方通过选定 Hub 的 `Signaling::sig` 发送 Relay 邀约载荷 `SigBody`：
  - **PAR2 `sig v2`（默认，当 `hub_id` 非空）**：字段包含 `v: 2`、`op: "link"`、`hub: "<hub_id>"`（1–128 字节非空 ASCII）、`rid`（16 字节一次性中继槽 ID，32 位小写十六进制）、`ts`（毫秒墙钟）与 `mac`（16 字节截断 HMAC-SHA256）。其中 `mac` 使用双端共享密钥 `K_AB`（HKDF 域标签 `"pa/link/k/v1\0"`）按 `HMAC-SHA256(K_AB, "pa/link/sig/v2\0" ‖ hub ‖ "\0" ‖ from ‖ "\0" ‖ to ‖ "\0" ‖ op ‖ "\0" ‖ rid ‖ ts_be64)[:16]` 计算，**强制将 `hub_id` 绑定进 MAC**。
  - **PAR1 `sig v1`（仅单匿名 Hub 兼容）**：字段不含 `hub`（`v: 1`、`op: "link"`），`mac` 按 `HMAC-SHA256(K_AB, "pa/link/sig/v1\0" ‖ from ‖ "\0" ‖ to ‖ "\0" ‖ op ‖ "\0" ‖ rid ‖ ts_be64)[:16]` 计算（与 v2 严格域分离，无法通过剥离 `hub` 将 v2 降级为 v1）。
- **跨 Hub 重放与版本降级防御公理**：
  - 节点挂载了命名 Hub（`hub_id` 非空）或挂载了多台 Hub（`hub_count > 1`）时，**强制要求 PAR2 `sig v2`**，任何 `v: 1` 信令一律丢弃（防止被攻陷的 Hub 跨 Hub 转发 `v: 1` 诱导响应方回连并暴露明文配对秘密 `j`）。
  - 收到 `sig v2` 时，其载荷内 `hub` 必须非空且与信令到达通道对应的本地 `hub_id` 完全一致，且使用该 `hub_id` 验签 `sig_mac_v2` 通过；任意不一致立即丢弃，绝不触发 Relay 连接。
  - 仅当节点只挂载唯一一台匿名 PAR1 Hub（`hub_id` 为空且 `hub_count == 1`）时才允许 `sig v1` 解码，同时拒绝 `sig v2` 混入。
- **响应方严格原路回连公理**：响应方验签并受理信令后，必须通过 `SigIn.hub` 查回对应的那台 `Signaling` 发起 `RelayRole::Responder` 连接，绝不跨 Hub 连向其他 Hub。

### 2.3 密钥派生的已知答案向量

`K_AB`、信令 `mac`（v1、v2）、Relay 的 `j` / `jh`、升级尝试的 `psk` / `hk` 是两端（以及 Hub 校验 `jh`）各自独立算的，算法就是下表第二列：

- `K_AB`：本端 kex 私钥与对端 `KexPub` 的 X25519 结果，以名册 genesis 为盐、以 `"pa/link/k/v1" 0x00` 接两个 cid（按字节序排好、中间用 `0x00` 隔开）为 `info` 做 HKDF-SHA256，输出 32 字节。两端不用交互就能各自算出，Hub 算不出；缓存规则见 §8。
- `mac`：拼接见 §2.2；`from` 取 Hub 帧里的 `from`，`to` 取本地身份的 cid（必须等于 Hub 帧里的 `to`）。Hub 只凭共享令牌接入时证明不了 `from`，所以信令内容靠 `mac` 自己带认证。
- `j` / `jh`：Relay 发起方带 `jh` 先连 `/relay`，响应方带 `j` 后连，Hub 把 `j` 从 hex 解回 16 字节算 SHA-256，和 `jh` 对上才配对；冒用别人 cid 收到信令的一方算不出 `j`，抢不到配对位置。
- `pk`：一次直连升级尝试的随机 32 字节种子，只在加密的会话里经 `cand` 交换；由它派生 `hk`（探测包的 HMAC 密钥）和 `psk`（QUIC 握手的预共享密钥）。

任何实现都必须对下表给出完全相同的结果（hex 小写；`ts` 在 `mac` 里按 u64 大端）。`pa-link` 的测试 `tests::hardening::handshake_and_keys::crypto_layouts_match_spec_text` 按这张表断言（表里的值和测试里的常量是同一组，改了一边测试就挂）。

| 项 | 输入 / 算法 | 值 |
| --- | --- | --- |
| A 的 kex 私钥（cid `alice`） | RFC 7748 §6.1 Alice | `77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a` |
| B 的 kex 私钥（cid `bob`） | RFC 7748 §6.1 Bob | `5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb` |
| 名册 genesis | `00 01 … 1f` | `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` |
| `rid` | `a0 a1 … af` | `a0a1a2a3a4a5a6a7a8a9aaabacadaeaf` |
| `ts` | 毫秒 | `1763520000000` |
| `hub` | `sig v2` 用 | `hub-a` |
| `pk` | 升级尝试 | `c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf` |
| A 的 KexPub | X25519(A 私钥, 9) | `8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a` |
| B 的 KexPub | X25519(B 私钥, 9) | `de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f` |
| X25519 结果 | X25519(A 私钥, B 的 KexPub) | `4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742` |
| `K_AB` | `HKDF-SHA256(salt = genesis, ikm = X25519 结果, info = "pa/link/k/v1\0alice\0bob")` | `8d55982912958ee1f81ea5ae0454196bb667243ed0d21fa99378d1dfcd0adb41` |
| `mac`（`sig v1`） | `from = alice`、`to = bob`、`op = link` | `a2a8c1f01dd1fdcece6435222d9b5647` |
| `mac`（`sig v2`） | `hub = hub-a`，其余同上 | `7b18b5be175b2a0fb5c56efc3a7440ff` |
| `j` | `HMAC-SHA256(K_AB, "pa/link/relay/v1\0" ‖ rid)[:16]` | `63a7b2e0aaead538d81b85c30653e627` |
| `jh` | `SHA-256(j 的 16 个原始字节)` | `abc6da1de28bb0947b0095ef2c9646c175374c7b2f84d6fa37e1a2cd454c158b` |
| `psk` | `HKDF-SHA256(salt = 空, ikm = pk, info = "pa/link/psk/v1")` | `fd751271e8f4674a5fa308b11af7157ffe9975665b2eeece5920d7bc13c7aa72` |
| `hk` | `HKDF-SHA256(salt = 空, ikm = pk, info = "pa/link/probe/v1")` | `e110b5c2e6a138a58e46aa68d925a7f5b5f1552405579743d55cdea126e78355` |

---

## 3. 会话状态机、防枚举与名册降级

### 3.1 `OPEN` 校验顺序与反枚举公理

收到对端 `OPEN(ch, service, params)` 时，会话层必须严格按以下顺序执行：

1. **未决 `OPEN` 队列硬上限**（协议流控义务）：对端未决 `OPEN`（含待发 `REJECT`）不得超过 `OPENS_WAITING_MAX`（16），超出按会话级协议违规关闭。
2. **会话结束状态校验**：本端会话正在结束中时直接回复 `REJECT("closing")`。
3. **服务名合法性、存在性与策略准入（`valid_service_name` + `svc_known` + `ConnPolicy::allow_service`）**：在检查 `params` 是否为合法 JSON、在检查对端通道数上限 `channels_open` **之前**，先联合检查服务名字符合法、本地已注册该服务处理器 **且** `ConnPolicy::allow_service(ServiceReq)` 返回 `true`。任一不满足时**统一回复 `REJECT("nosvc")`**。
4. **参数合法性与上限校验**：仅在服务名合法、服务存在且被策略放行后，才检查 `params` 长度与 JSON 合法性（失败回 `bad`）以及通道数/未决处理器上限（超出回 `limit`）。
   - **JSON 合法性口径**：`params`（以及 `ACCEPT` 结果）为空，或者整段是合法 UTF-8 且 `serde_json::from_slice::<serde::de::IgnoredAny>` 接受。两端、四个检查点（本端 `Dial` 参数、对端 `OPEN` 参数、本端 `accept` 结果、对端 `ACCEPT` 结果）用同一个判断：恰好一个 JSON 值、前后可有空白；重复的键不算错；嵌套不设层数上限，只受 8192 字节长度上限约束。
   - **通道数口径**：数对端已开、未结束的通道时**不算正在交付的这一个**，已达 `channels_open`（默认 64）才回 `limit`，即对端第 64 个通道放行、第 65 个回 `limit`。
5. **派发前二次复核**：`Effect::Incoming` 派发给异步服务处理器前再次复核服务注册与 `ConnPolicy::allow_service`，防止策略收紧或服务注销竞态。

> **安全公理（防服务枚举）**：未被授权访问某服务的对端，无法通过构造非法 JSON 参数触发 `bad`、或耗尽通道触发 `limit` 来探测目标节点是否注册了隐藏服务——它始终只看到与“服务不存在”完全不可区分的 `nosvc`。

### 3.2 `RosterState::HomeUnreachable` 语义

当所属网络的名册进入 `RosterState::HomeUnreachable`（主 Hub 失联、无法拉取新名册条目，但尚未冻结）：

- **进入条件**：与名册 home Hub 断开或连上但一直没追平，累计 10 分钟（`docs/specs/e2e.md` §4.1）；或本机的名册喂入方停摆——收件循环退出、panic、被中止，或超过 `FEEDER_STALL_AFTER`（5 秒）没报进度——当场进入，不等 10 分钟（同 §4.1）。名册喂入方停摆时和失联一样，新的吊销进不来，所以按同一状态处理；新的喂入方接上或卡住的恢复报进度即解除。
- **通知时延**：底层共享名册的状态一变，`pa-gate` 适配层当场递增 `changes()`（不等每秒一次的后台检查）；卡住的判定靠读状态时比对最近一次进度，最晚在阈值之后 1 秒（后台检查周期）内通知。

- **禁止新建会话**：出站 `Dial` 若无可用既有会话需要发起 `mode:"new"`，立即返回 `DialError::RosterNotReady`；入站握手收到 `mode:"new"` 立即以 `HsErr::Roster` 拒绝。
- **既有会话零中断**：已建立的活跃会话继续收发数据、允许复用既有会话打开新通道，且允许通过 `mode:"resume"` 建立新路由（Relay 恢复或 QUIC 直连切换），但 `resume` 受下面「10 分钟上限」约束。
- **`resume` 的 10 分钟上限**：名册不在 `CaughtUp`（`Behind`、`HomeUnreachable`、喂入方停摆）、而且已经超过 `Timing::roster_resume_limit`（默认 10 分钟）没确认过追平，`mode:"resume"` 也拒：入站握手第 4 步回 `HsErr::Roster`、确认时复核回 BYE `roster`，本端不再发起（`InitErr::Roster`，Relay 发起前同样拦），已经发出第 1 条的在收到第 2 条时复核、不过回 BYE `roster`（和确认时复核对称）。直连也跟着停：主控方不再发起直连尝试，应答方对 `cand` 回 `off`（握手反正会拒，免得白白打洞、拨号、记退避）。没到 10 分钟照常放行，名册报 `CaughtUp` 时（不管确认没确认）照常放行，`Roster::handshake_hold` 为真时除外（放弃等待以后、影子重放没追上本端时握手按 `Behind` 处理，见下面「只拦握手」）；`new` 照旧只在 `CaughtUp` 放行；`Frozen` 照旧一律拒；已经在跑、没断路由的会话不受影响（名册核对不因超时结束会话）。计时由 `pa-link` 做，名册实现只报「此刻确认没确认」：`Roster::confirmed`（trait 默认方法，默认等于 `state() == CaughtUp`，测试名册用默认）；共享名册（`pa-gate` 的 `E2eRoster` / `GatedRoster`、linkprobe）交 `SharedRoster::confirmed`：`CaughtUp`、连着 home、读到了这一段连接 welcome 报的名册头、没有等满放弃了还没追上的对端名册头、没在影子重放（或者重放已经追上本端已有的条数：Hub 回滚、本端又没有高水位挡着时，重放到 Hub 报的旧头名册就报 `CaughtUp`，但本端已有的那几条还没重新核对）。单调钟（tokio `Instant`），名册监视（`changes()`）和每次握手检查都观察一次，第一次看到没确认记下时刻、看到确认清零（落后、`HomeUnreachable`、`CaughtUp` 但没确认之间来回切换不重新计时）；名册实现由确认变成没确认时必须递增 `changes()`；两次观察之间的「没确认 → 确认 → 又没确认」看不见，按第一次算（偏向拒绝）。断开 home 的那一刻就没确认，共享名册还要在 `CaughtUp` 停 T（`HOME_UNREACHABLE_AFTER`，10 分钟，见 `docs/specs/e2e.md` §4.1）才转 `HomeUnreachable`，所以从断开算拒 `resume` 在 max(T, 10 分钟)；如果从离开 `CaughtUp` 起算，要约 T + 10 分钟。原因：放行 `resume` 有代价，被吊销、本端还不知道的成员能把断了路由的会话续上；名册一直确认不了（Hub 宕机、收件循环停了、丢了 welcome）时，靠这个上限给代价封顶。
- **暂停 `idle_end`**：处于 `HomeUnreachable` 期间暂停既有会话的空闲自动回收计时器，避免主 Hub 短暂失联时误拆原本还能通过其他 Hub 或直连通信的会话；名册恢复 `CaughtUp` 后恢复计时。
- **冻结与吊销优先**：若状态转为 `RosterState::Frozen`，或本地/对端被吊销，仍立即终止受影响会话。
- **对照 `RosterState::Behind`（名册落后）**：握手上和 `HomeUnreachable` 同一个口径，只拦新建——入站、出站 `mode:"new"` 都拒（入站回 `HsErr::Roster`），`mode:"resume"` 两个方向都放行（响应方握手第 4 步和确认时复核都不拒，本端也照样发起；持续超过 10 分钟同样受上面的上限约束），断了路由的会话不会因为名册推慢了被拖过恢复窗口。放行的只是「名册没追平」：对端或本地被吊销的握手照旧在身份检查和确认时复核被拒（BYE `revoked`），`Frozen` 时 `resume` 照旧回 `HsErr::Roster`；确认之后第 1 条的名册头检查也照旧——对端是 `Kind::Device` 且报的名册头比本端新时，`resume` 同样以 BYE `roster` 关掉这条路由（不分 `new` / `resume`，也不看名册状态）。拦的是**所有**领先的 device，不只是让本端进入落后的那一台：名册一更新，发起更新的 device 与已先收到推送的其他 device 都领先，和它们两个方向的 `resume` 都要等本端追平。和 `HomeUnreachable` 不同的几处照旧：`Dial` 拨号前检查直接报 `DialError::RosterNotReady`（不复用既有会话开新通道）；入站 Relay 信令先排队、追平后才连（信令不分 `new` / `resume`，所以对端经 Relay 发起的 `resume` 要等本端追平）；不暂停 `idle_end`。
- **只拦握手：对端名册头等满放弃以后、影子重放没追上本端时**：共享名册在两种情况下状态报 `CaughtUp`，但 Link 的握手要按 `Behind` 处理（`Roster::handshake_hold`，trait 的必选方法，没有默认实现：默认 `false` 时包着别的名册、忘了转交的实现编译照过，悄悄 fail-open；`pa-gate` 的 `E2eRoster` / `GatedRoster`、linkprobe 的 `ProbeRoster` 转交 `SharedRoster::handshake_hold`，包着别的名册的实现都必须转交，测试名册按语义返回）：（1）在册 device 报了更新的名册头（信封第 6 步或 Link 握手），Hub 等满 `ROSTER_WAIT`（2 分钟，`docs/specs/e2e.md` §3.2 第 6 步）还不给，`e2e` 放弃等它（`RosterWithheld`），名册还没真的长到那一条；（2）影子重放还没追上本端已经应用的条数（Hub 回滚、本端又没有高水位挡着时，重放到 Hub 报的旧头名册就报 `CaughtUp`）。握手闸门（入站第 4 步和确认时复核、出站发第 1 条之前和收到第 2 条时、建 Relay 之前、直连尝试，以及 `Dial` 要新建会话时）把它当 `Behind`：`new` 拒（出站 `Dial` 当场报 `DialError::RosterNotReady`，不问 Hub、不建 Relay；入站回 `HsErr::Roster`），`resume` 按上面的 10 分钟上限，计时照旧从第一次确认不了算（等满放弃的情况里，对端报头那一刻名册就落后、没确认，放弃不是确认，不清零，所以放弃以后 `resume` 只剩离报头 10 分钟减去等的 2 分钟）。其余照 `CaughtUp` 处理，和名册真的追平时一样：`Dial` 在已有会话上开新通道照常；入站 Relay 信令不排队、照常接通，真正握手时再由闸门判；`idle_end` 不暂停；名册变化时不因为它结束会话。理由：这三处管的是已经建好的会话和信令的投递，要拦的只是新建会话和换路由。整段都当 `Behind`（`roster_state()` 一直报落后）的话，`Dial` 在已有会话上也开不了新通道，对端经 Relay 发起的 `resume` 从报头起就连不上，本端的 Link 会渐渐只剩已经建好、没断路由的会话。出口：等满放弃的只有条目到达或进程重启（放弃过的名册头和检查点都只在内存里；条目到达时核对那个位置的累积哈希，Hub 在被扣的位置或之前送另一条签名合法的条目的，按分叉冻结，`Frozen` 会拆掉全部会话；报来时就超出本端 + 16 的名册头，拦握手在封顶处解除，哈希要等名册长到它报的位置才核对；连着 home 时被判为离谱的根本不记、永远不核对，Hub 在 welcome 里把条数报成本端已有的条数，就能让远处的真名册头落进这一类，见 `docs/specs/e2e.md` §4.1「对端名册头检查点」和已知限制「被封顶的名册头只能事后核对」），时间过去、同一个名册头再报、断线重连拿到仍不含那一条的 welcome 都不解除（Hub 扣着条目时不能靠断一次线绕过）；影子重放的要 Hub 补回本端已有的条数或进程重启（重启以后本端忘了 Hub 拿不出的条目，其中的吊销在本端失效，直到 Hub 补回或重新吊销，见 `docs/specs/e2e.md` §4.1）。接受的代价：一台 device 报了假的名册头、或 Hub 真把条目丢了，全体的 `new` 都卡到条目到达（`e2e` 记下和放弃时都按本端已应用的条数 + 16 封顶，每次报头最多拦到名册从放弃那一刻再长 16 条；和 home 断开时报来的同样封顶；按次计的是 Link 握手和 device 新发的信，同一封信被重投只按第一次处理记一段（记账只在内存里，进程重启以后会再记一段），进程不重启时唯一多一段的例外见 `docs/specs/e2e.md` §3.2 第 6 步，口径见 `docs/specs/e2e.md` §4.1 不变量（2））；16 条以内的假名册头，等名册长到它的位置时按分叉冻结（`docs/specs/e2e.md` §4.1「对端名册头检查点」）；空闲会话照常结束，结束以后要等解除才能重建。这两种情况下握手不拦的话，被那一条吊销、本端还不知道的成员能无限期 `new` / `resume`。宿主（`pa-gate` 的动作类开流、节点守护进程、网页网关、信封 `Class::Action`）照 `roster_state()`，也就是照追平处理，见 `docs/specs/e2e.md` §4.1。

---

## 4. 按 Hub 拆分的 Multi-Hub `Signaling` 契约

1. **每台 Hub 独立槽位**：`LinkHost::add_node_hubs` 与运行期 `LinkNode::add_hub` / `remove_hub` 按 `hub_id` 唯一管理多台 `Signaling`。**任意一台 Hub（含首台）均可运行期动态摘除**；摘除时立即停止该 Hub 的 `signal_loop` 与 `hub_loop` 并释放其独立运行态；并发 `who()` 期间若某台 Hub 被摘除，选路必须将其跳过而非当作回退候选。
2. **完全隔离的 per-Hub 状态**：每台 Hub 各自维护独立的 `HubGate`、`WhoPacer`、30 秒 `who` 在线缓存、`failed_peers`（10 分钟降权窗口）与 `hub_backoff`。
   - **退避不串台公理**：某台 Hub 触发 `HubEvent::Back`（重连成功或 `refresh()` 得出新连接结论）时，**仅重置该 Hub 自身的失败降权、按 Hub 退避及关联该 Hub 的对端退避/恢复计划**，绝不重置其他 Hub 的退避状态或仅属于其他 Hub 的失败对端。
   - `SigError::Stalled` 仅触发对应单台 Hub 的 `hub_refresh_one`，不影响其他 Hub 的 `HubGate`。
3. **共同 Hub 选路与无退避 Failover**：
   - 单台可用 Hub 直接使用，零额外 `who` 开销。
   - 多台可用 Hub 时，对 `who` 缓存缺失或超过 30 秒的可用 Hub 并行拉取 `who`，区分对端同时在线的共同 Hub（`common`）与其余可用回退 Hub（`fallback`，按登记顺序主 Hub 在前）。
   - 统一尝试顺序：**健康共同 Hub（先按区域 `Local < Intranet < Public < Unknown`，同区域按登记顺序；`rtt_ms` 是预留的排序键，见本节末尾）> 健康回退 Hub（只按登记顺序，含 `hub-home`）> 近期失败/退避的共同 Hub > 近期失败/退避的回退 Hub**。即使共同 Hub 表非空，也不丢弃健康回退 Hub，防止陈旧或撒谎 `who` 的故障 Hub 饿死健康的回退 Hub。
   - 选中的 Hub 发生 Hub 相关失败（`n:0`、`Stalled`、Relay 配对/连接失败）时，标记该 Hub 对该对端进入 10 分钟降权与按 Hub 退避、**立即从该 Hub 的 `who` 缓存驱逐该对端**，并**无退避立即切换下一台候选 Hub**；仅在全部候选 Hub 均失败后才进入对端级退避。
4. **高优 Hub 恢复后的受控 Relay 回切**：当某台优先级高于当前活跃发送 Relay 所在 Hub（和第 3 条共同 Hub 用同一个键比：先区域、再登记顺序）的 Hub 回来（`HubEvent::Back`，触发条件见本节末尾）且名册仍放行 `resume` 时，主控方且当前处于 `Phase::Active`、路由数未满、尚未连在该恢复 Hub 上的会话，触发受频率上限约束的 `Why::Failback` 建路探测（最多有界重试 3 次，失败按 10s/30s 间隔重试以覆盖两端重连错峰）；`Why::Failback` 仅针对严格更高优先级且尚未挂载到该会话的 Hub 建路，绝不重拨当前或更低优先级 Hub；新 Relay 挂入会话后由路由选择器按既有延迟门槛（`rtt_idle` 低至少 20% 且至少低 10ms）自动切换发送路由并回收慢路由。回切探测失败不抬升常规退避级别，也不污染常规 Hub 失败降权表。

**Hub 优先级与回切触发的口径和已知限制**：

- **`rtt_ms` 是预留键**：Hub 的优先级键是「区域 → `HubMeta::rtt_ms`（没有值的排在有值的后面）→ 登记顺序」，但 `pa-link` 自己不量到 Hub 的往返时延，`Signaling::hub_meta` 的实现（包括 `pa-gate` 的信箱桥接）也不量，只交出调用方给的值（不给就是默认值，`rtt_ms` 为 `None`）；仓库里非测试代码产生的 Hub 元数据（`pamesh-runtime` 交给信箱桥接的、`linkprobe` 自己用的）目前都填 `None`，所以实际就是先按区域（本机 < 内网 < 公网 < 未配置）、再按登记顺序。只有嵌入方自己给 `GateHubMeta` / `HubMeta` 填了值，同区域内才按它排。以后要是接上对 Hub 往返时延的测量，选路和回切的顺序都会变，要连同本条一起改。
- **回切只在「Hub 回来」那一刻预约**：`HubEvent::Back` 只在这几种情况下出现：信箱连接自己断线重连、换上了新连接；`refresh()` 有了结论且换上了新连接；`caps` 从不齐（缺 `sig` 或 `relay`）变成齐。同一台 Hub 30 秒（`Timing::hub_back_gap`）内第二次「回来」不算，也不预约回切。
- **已知限制：高优 Hub 卡顿但连接没断时不回切**：会话的发送路由因为高优 Hub 卡顿落到低优 Hub 的 Relay 上以后，只要高优 Hub 的信箱连接一直没断（心跳照常有回复），即使它后来恢复正常也不会有 `HubEvent::Back`，会话就一直留在低优 Relay 上；要等这条连接被判死（心跳连丢，或信令判半开后 `refresh()` 换上新连接）、重连上以后才回切。会话的发送 Relay 自己断了、重新建路时，照第 3 条的顺序选，可能回到高优 Hub，但这不是回切机制保证的。

---

## 5. `ConnPolicy` 全链路强制执行契约

`ConnPolicy` 提供两个策略入口，默认实现 `AllowAllPolicy` 放行全部连接与服务：

| 执行点 | `ConnDir` | `ConnStage` | 被拒（`allow == false`）行为 | `direct == false` 行为 |
| --- | --- | --- | --- | --- |
| `LinkNode::dial` 预检及 `dial_route`（含 `Mode::New` / `Mode::Resume` 本机管道与 Relay） | `Outbound` | `Dial` | 新建返回 `DialError::Rejected("denied")`；`Resume` 建路中止 | 继续建 Relay，禁止直连升级 |
| 本机管道 / QUIC / Relay 入站握手（含 `Mode::New` 与 `Mode::Resume`） | `Inbound` | `Dial` | 丢弃/拒绝握手（不注册会话、不挂载恢复路由） | 禁止直连升级 |
| 出站发起 Relay 建路 | `Outbound` | `Relay` | 拒绝发起 Relay | 允许 Relay |
| 入站 `on_signal`（**早于 `SigRx::admit`**） | `Inbound` | `Relay` | 立即丢弃信令，**不消耗去重/排队/等待配额** | 允许 Relay |
| 出站直连 `tick` 发起 `cand` | `Outbound` | `CandidateExchange` | 跳过直连升级 | 跳过候选交换与直连升级，保持 Relay-only |
| 入站收到 `cand` CTRL / 发起 QUIC 拨号 | `Inbound` / `Outbound` | `CandidateExchange` | 入站回 `cand(why:"off")`；出站中止 QUIC 拨号 | 入站回 `cand(why:"off")`；保持 Relay-only |
| `Core::on_open`（早于 `bad`/`limit`）及 `Effect::Incoming` | `Inbound` | `allow_service` | 统一回 `REJECT("nosvc")` | — |

---

## 6. 直连升级与有流退避缩短

- 主控方在有活跃路由且策略允许 `direct == true` 时周期尝试直连升级，验证通过后按延迟门槛切到 QUIC（并受每 60 秒换路预算与抖动冷却约束）。
- **有流退避缩短**：
  - 空闲会话（无打开通道）失败退避阶梯维持 `[30s, 2m, 10m]`（±20% 抖动）。
  - 会话存在活跃打开通道时，退避阶梯缩短为 `[30s, 1m, 2m]`（±20% 抖动）。
  - 从 0 通道转为有活跃通道时，若当前已在退避且剩余等待大于 2 分钟，立即截断到不超过 2 分钟。
  - 活跃通道降回 0 时，恢复普通退避阶梯并保持当前阶梯级数。
  - **双对称 NAT 保护**：若本端 IPv4 映射随目的地变化且无可用端口映射，且对端在候选回复中呈现多个不同 `srflx` 端点（双对称 NAT），自动禁用有流退避缩短，维持 10 分钟退避上限以免无效打洞风暴。「本端随目的地变化」的判定口径：同一地址族至少两个 STUN 服务器地址给出的 `srflx` 不同，且只比与最新结果相差不超过 10 秒的结果（隔得更久的两次之间 NAT 映射可能已空闲超时重建，不作比较）；拿不准时判「不知道」，不触发本保护。
- **回复挂着时 `srflx` 保活**：尝试表里有挂着等回复的尝试时（主控方从发起到收到回复，应答方从收到 `cand` 到回复第一次写到路由上），本端对每个有缓存、本地可达、不在负缓存里、没在查的 STUN 服务器地址，从往它最后一次发包起满 15 秒发一个 Binding 请求，让 `cand` 与回复里的 `srflx` 映射在写出之前不因 NAT 空闲（常见 30 秒）过期。回复到了、写出去了、尝试结束或放弃就停。保活不重传、不等回应、不计失败、不更新缓存、不参与网络变化判断，回应按事务 ID 认领。每个服务器地址每 15 秒最多一个包；挂多久由尝试的时限管：应答方到回复没写出 60 秒为止（一次尝试每个服务器地址最多 5 个），主控方到收到回复、或 `cand` 从最后一次写出起 60 秒等不到回复为止（重写一次重新计）；在册成员持续发 `cand` 并让本端回复写不出去时可持续，稳态每服务器地址每 15 秒 1 个。

---

## 7. VPN 与多网卡契约

1. **OS 路由/网卡实时事件驱动**：
   - `SystemNetEnv` 在 macOS 上监听 `PF_ROUTE` 套接字、在 Linux 上监听 `NETLINK_ROUTE` 套接字（覆盖链路、地址与路由变更），通过 `AsyncFd` 异步即时唤醒；非阻塞排空正确处理 `EINTR` 重试、`ENOBUFS` 溢出置位、`EOF` 自动降级，且仅在读到 `WouldBlock` 确认缓冲区排空后才 `clear_ready`，配合短微批去抖窗口（35ms）合并 VPN 切换时的消息爆发；在受限环境自动降级并始终保留 `POLL_EVERY`（5 秒）轮询安全网。
   - `NetWatch` 使用 `NetFingerprint` 同时追踪筛选后的 host IP 集合、隧道接口快照（`utun*`/`tun*`/`wg*` 等接口名与 ifindex）以及 v4/v6 默认路由出口网卡；`utun*` 开关、换号、默认路由切换或系统休眠唤醒均判定为有效网络变化（携带 `NetChangeReason`：`HostIps` / `TunnelIface` / `DefaultRoute` / `StunIp` / `Wake`），触发 `Event::NetChange` 并通知所有挂载 Hub 执行 `Signaling::refresh()`。
   - **按项去抖与 10 秒兜底**：指纹跟上一次处理过的基线比，每一项差异（某个 host IP 的增或减、某块隧道网卡的增删、v4/v6 默认路由换了网卡）各自去抖：隔至少 1 秒的连续两次比较里都还在就算数、并进基线，别的项变没变都不管；跟基线一直有差异满 10 秒（内容怎么变都算）就处理一次，基线不动。STUN 反射 IP 的变化按服务器在 STUN 驱动里去抖，不经过这里的比较。一直在变的输入（如每秒一个新前缀的伪造 RA）拖不住真的变化。
   - **处理过令牌桶**：网络变化的处理突发 2 次、之后每 30 秒补 1 次，桶空时攒着、下一个令牌到了一起处理一次；「本地 IP 不在了」与休眠唤醒不过桶。能诱发网络变化的一方在任意半开 60 秒里最多让本端处理 3 次，持续下来每 30 秒 1 次。
2. **企业隧道精确白名单**：
   - `DirectCfg.corp_if_allowlist` **仅接受精确接口名匹配**（如 `utun4`、`utun6`），严禁任何 `*` 通配符或模糊前缀匹配，避免误放行个人代理或系统其他 `utun` 接口。当绑定或收集的隧道接口精确命中白名单时，不再被 `EXCLUDED_IFACES` 清零 host 候选；即使命中白名单，仍必须通过地址发送过滤（如排除 `198.18.0.0/15`、链路本地、回环等）。
3. **`IfBind` 失效绑定清除与白名单内重解析**：
   - `IfBind::refresh` 在目标网卡消失或换号且重绑失败时，**必须清除内核套接字绑定（`index = 0`）并清空缓存的 `index`/`active_name`**，返回 `BindOutcome::Cleared` 或 `BindOutcome::Failed`，绝不保留失效 ifindex 形成静默发包黑洞。
   - 仅当原绑定的接口名本身属于 `corp_if_allowlist` 且原接口消失时，才允许在 `corp_if_allowlist` 内重解析存活替代接口（如 `["utun4", "utun6"]` 下 `utun4` → `utun6`），返回 `BindOutcome::Rebound { name, index }`；未在白名单内的隧道接口消失时一律直接清除绑定，禁止跨隧道改绑到白名单接口。
4. **`RTF_IFSCOPE` 作用域路由与 `198.18.0.0/15` 过滤**：
   - macOS 路由表解析区分全局路由与带 `RTF_IFSCOPE` 的接口限定路由：全局路由查询跳过 `RTF_IFSCOPE`；指定 `bound_if` 时通过 `route_iface_scoped` 匹配该接口的 `RTF_IFSCOPE` 限定路由。
   - 发送路径过滤的特殊保留网段包含 RFC 2544 / 代理 fake-ip 常用段 `198.18.0.0/15`，阻止向假 IP 发 STUN/打洞/QUIC 探测；同时保留 `bridge0` 不被 `br-` 前缀误排除。
5. **`linkprobe` 接口分类与诊断输出**：
   - 将网卡划分为四类：`Physical`、`Bridge`、`Virtual`、`Tunnel`（`IfClass`）。
   - `--bind-if auto` **只选唯一的 `Physical` 网卡，永不自动选 `Tunnel`/`Bridge`/`Virtual`**，并排除仅含 `198.18.0.0/15` 假 IP 的网卡。
   - `--corp-if-allowlist` 在入口校验拒绝任何含 `*` 的通配符与空项；显式 `--bind-if <tunnel>`（如 `utun4`）仅在精确命中 `--corp-if-allowlist` 时放行，否则直接报错拒绝。
   - 当传入 `--hub-id` 时，`linkprobe` 透传 `HubMeta { hub_id, .. }` 给 `HubSignaling::with_meta`，使节点自动走 PAR2 `sig v2` 协议。
   - JSONL 输出包含 `route_iface`、`ifclass`、`netchg_reason` 与 Hub 重连耗时指标（`hub_reconnect` 事件及 `tick`/`summary` 中的 `hub_reconnect_ms` / `hub_reconnect_max_ms` / `hub_reconnects`）。

---

## 8. 安全与工程公理清单

- **零 `unwrap()`（生产代码）**：所有生产路径错误通过类型化错误枚举或降级分支处理。
- **最小化且可审的 `unsafe`**：仅限系统调用与 `AsyncFd` 句柄托管边界，每个 `unsafe` 块必须紧贴 `// SAFETY:` 说明不变式。
- **不泄漏密钥与令牌**：`K_AB`、Noise 私钥、Hub 令牌均使用 `Zeroizing` 或受控存储，不进日志、JSONL 与错误文本。
- **`K_AB` 缓存与名册一致**：`K_AB` 按对端 FPR 缓存，每项连同算它用的对端 KexPub、cid 一起记，命中要求两样都与本次对端一致，否则重算；每次名册变化都核对缓存，对端不在册、被吊销、种类不能建 Link、KexPub 或 cid 与名册不符、名册冻结的项立即删除（释放即清零）。e2e 名册里 FPR 是 `SigPub ‖ KexPub` 的哈希（`docs/specs/e2e.md`），同一个 FPR 的 KexPub 本就不会变；pa-link 不依赖这一点。
- **认证前名额按来源 IP 计的已知限制**：QUIC accept 读完第 1 条之前的名额（每个来源 IP 同时 2 条，Retry 验过地址以后才占）和认证前限流（每个来源 IP 每分钟 60 次）都按 IP 计：IPv4 按整个地址，IPv6 按 /64，不带端口。与受害者共用出口 IPv4 或在同一个 /64 里的在册成员能占满这两样、挡掉受害者的直连（只影响可用性，会话留在 Relay）。按 Retry 验过的 IP:端口计（每个 2 条、每个 IP 总上限 8 条）评估过：同样挡得住，还把单个 IP 认证前能占的名额放宽到 8 条，所以不改。
- **状态机封装不变式**：`session::Core` 私有字段不向 `session` 模块外放宽可见性，通过模块内私有子模块 `impl Core` 分文件维护高内聚。

---

## 9. 直连候选的地址规则、分类与网络变化

本节是直连升级（§6）用的地址规则。地址规则在 `pa_netenv::filter`，候选的收集、截断和网络变化的比较在 `pa_link::direct::cand`。网卡事件、按项去抖、处理过令牌桶见 §7 第 1 条；企业隧道白名单、绑网卡见 §7 第 2、3 条，本节不重复。比较地址之前一律先还原 IPv4-mapped（`pa_netenv::filter::canonical`）。

### 9.1 候选过滤（`pa_netenv::filter::Filter`）

过滤按本机全部网卡地址建（含回环、VPN、容器网桥），每次重读网卡都重建。两个入口，规则相同，只差第 3 条：

- `Filter::allows`（全部规则）：对方报来的候选、prflx、打洞包的来源、STUN 服务器地址，以及发送路径的目的地址（UDP 套接字往外发的每个数据报，含 QUIC、STUN、打洞；过不了的丢掉、按发出去处理、记计数）。
- `Filter::allows_own`（不查第 3 条）：本端报出去的 host 和 `srflx` 候选。自己的 host 候选本来就是本机地址，查这一条就一个都不剩。

规则按顺序，命中一条就拒：

1. 端口小于 1024（`Filter::check` 里的字面量）。
2. 特殊地址（`pa_netenv::filter::special`）。IPv4：`0.0.0.0/8`、回环 `127.0.0.0/8`、组播、链路本地 `169.254.0.0/16`、`255.255.255.255`、CGN 段 `100.64.0.0/10`（RFC 6598）、`198.18.0.0/15`（RFC 2544，代理 TUN 模式常用的假 IP 段，§7 第 4 条）。IPv6：`::`、`::1`、组播 `ff00::/8`、链路本地 `fe80::/10`、废弃的 IPv4-compatible `::/96`。
3. 本机任何网卡上的地址（只有 `allows` 查）。
4. 本机 IPv4 子网的广播地址：只算前缀长度 1–30 的子网（`Filter::new` 里的字面量；/31、/32 没有广播地址）。
5. 本机 IPv6 前缀的 subnet-router anycast 地址（前缀加全 0 接口 ID，RFC 4291 §2.6.1）：只算前缀长度 1–126 的前缀（`Filter::new` 里的字面量；/127、/128 没有）。
6. NAT64 知名前缀 `64:ff9b::/96`（RFC 6052）里嵌的 IPv4：嵌的是第 2 条的特殊地址、RFC 1918 私网、本机地址（只有 `allows` 查）或本机子网广播地址的，整个拒。RFC 6052 §3.1 不许把这个前缀转到非全局地址。

不拒的：RFC 1918 私网 IPv4 和 ULA `fc00::/7`。回环只在测试构建（`cfg(test)` 或 `test-hooks` 特性）里能经 `Filter::allow_loopback` 放行，生产构建没有这个开关。

还没读到过网卡时（`pa_link::direct::Gate::local_known` 为假：建的时候读网卡失败，到第一次读成功为止），过滤里没有本机地址集合，挡不住对方报来的本机地址。这期间主控方不发起直连尝试，应答方对 `cand` 回 `off`。

### 9.2 本端报哪些地址（按网卡、按地址族分类）

本端报出去的比 §9.1 更严。host 候选由 `pa_netenv::filter::select_hosts_with_allowlist` 选，选完再过 `Filter::allows_own`。

- **按网卡**：
  - 网卡名按前缀命中排除表的，整块不报。排除表可配置（`pa_link::direct::rt::DirectCfg::excluded_ifaces`），默认是 `pa_netenv::filter::EXCLUDED_IFACES` 的 14 个前缀：`utun`、`ppp`、`ipsec`、`tun`、`tap`、`wg`、`tailscale`、`zt`、`docker`、`br-`、`veth`、`virbr`、`vmnet`、`cni`（`br-` 不匹配 macOS 的 `bridge0`）。精确命中 `DirectCfg::corp_if_allowlist` 的不排除（§7 第 2 条）。
  - 套接字绑了网卡（`IfBind`）时，只报这块网卡上的地址（`pa_link::direct::cand::on_bound_if`）：别的网卡来的包这个套接字收不到。
  - `pa_netenv::filter::TUNNEL_IFACES`（8 个前缀：`utun`、`tun`、`tap`、`wg`、`ppp`、`ipsec`、`tailscale`、`zt`）是另一张表，只用来认隧道网卡：VPN 开关检测（§7 第 1 条）和网卡分类（§7 第 5 条），不决定报不报。
- **按地址**（`pa_netenv::filter::host_class`），每个地址归进一类，或者不报：
  - 带弃用（`deprecated`）、DAD 未完（`tentative`）、DAD 失败（`duplicated`）标志的 IPv6 不报；
  - IPv4：不是 §9.1 第 2 条的特殊地址就报，归 `V4`（含私网）；
  - IPv6：IPv4-mapped、`::/96`、§9.1 第 2 条的特殊地址不报；ULA `fc00::/7` 归 `Ula`，但临时 ULA 不报；全局单播 `2000::/3` 里稳定的归 `StableV6`、临时的归 `TempV6`，Teredo `2001::/32` 不报；其余前缀不报。拿不到 IPv6 标志的（比如没挂 `/proc` 的容器）按稳定地址算。
- **同类里的取舍**：
  - 临时全局 IPv6 只在它那块网卡上没有稳定全局 IPv6 时报，每块网卡只报第一个；
  - `StableV6`、`Ula` 各自内部排序：确认非临时且不是 EUI-64 的（如 RFC 7217 地址）在前，其次是拿不到标志、不是 EUI-64 的，再次是确认非临时的 EUI-64，最后是拿不到标志的 EUI-64；同一档保持网卡列表的顺序。
- **`srflx` 候选**：开了端口映射且拿到外部地址的，这个地址排在 STUN 查到的前面；再是各 STUN 服务器查到的，去重。和某个 host 候选相同的不另报。
  - **分流 VPN**（`pa_link::direct::srflx::filter_vpn_srflx`）：同一地址族里各 STUN 服务器给的 `srflx` 不一致，而且这个地址族里既有走默认路由网卡的服务器、又有走别的网卡的服务器时，丢掉走别的网卡那些服务器的结果。绑了网卡时不做这一步（套接字按接口限定路由发包，不走全局路由表）。
  - **按地址族等 STUN**：现查 `srflx` 时，过不了 `Filter::allows` 的服务器地址不等；IPv6 服务器只在可用网卡（绑了网卡时只看那块，否则看排除表以外的）上有开着的全局单播 IPv6（`StableV6` 或 `TempV6`）时才等。

### 9.3 截断与按类份额

每边最多 `pa_link::direct::cand::MAX_CANDS = 16` 个候选。

本端按类截断（`pa_link::direct::cand::gather_with_allowlist` 调 `truncate`）：先每类取到份额，再按类的顺序补满 16 个。类的顺序是 `pa_link::direct::cand::truncate` 里的 `ORDER`，份额是 `pa_netenv::filter::Class::quota` 里的字面量，合计 16：

| 顺序 | 类 | 份额 |
| --- | --- | --- |
| 1 | `StableV6`（稳定全局 IPv6） | 4 |
| 2 | `V4` | 6 |
| 3 | `Ula` | 2 |
| 4 | `Srflx` | 3 |
| 5 | `TempV6`（临时全局 IPv6） | 1 |

`Srflx` 给 3 个：两个 STUN 服务器的 IPv4 结果在按目的地换映射的 NAT 后面各不相同，再留一个余量；IPv6 一般没有 NAT，查到的多半和 host 候选相同，去重时去掉。

对方的候选（`pa_link::direct::cand::clean_peer`）：还原 IPv4-mapped、按地址去重、过 `Filter::allows`，只用前 16 个。线上 `cand` 的 `c` 超过 16 项的，整条按格式错忽略（`pa_link::wire::json::Ctrl::parse` 里的字面量）。

### 9.4 收发两侧的分流过滤

QUIC、STUN、打洞包共用一个 UDP 套接字（§1），收包时按签名分流：长度是 `pa_link::transport::udp::PUNCH_LEN`（38）、以 `PUNCH_MAGIC` 开头的是打洞包，像 STUN 的是 STUN，其余交给 QUIC。生产构建在分流时就丢：

- 回环来源的打洞包和 STUN；
- 尝试 ID 在尝试表里查不到的打洞包，来源过不了 `Filter::allows` 的打洞包；
- 不是本端在等的服务器、事务 ID 的 STUN；
- 交给 QUIC 的长包头段，来源既不在进行中尝试的探测地址集合里、也不在刚结束的尝试的集合里（结束后保留 `AttemptCfg::linger`，默认 5 秒，`pa_link::direct::attempt::AttemptCfg::default` 里的字面量）。

发送一侧见 §9.1：每个数据报的目的地址过 `Filter::allows`。套接字是双栈的，往 IPv4 发时转成 IPv4-mapped（`pa_netenv::filter::outgoing`）。

### 9.5 网络变化时怎么处理已有会话和候选

- **重读网卡**：直连驱动至少每 `DirectCfg::poll_every` 重读一次（默认 5 秒，`DirectCfg::default` 里的字面量），`NetEnv::changed()` 通知时当场重读；`SystemNetEnv` 自己的兜底轮询间隔是 `pa_link::netenv::POLL_EVERY`（5 秒，§7 第 1 条）。每次重读：
  - 绑了网卡的按名字或白名单重新解析（§7 第 3 条）；
  - 按新的网卡列表重建候选过滤（§9.1）；
  - 用 §9.2 选出来的 host IP 集合（不含端口）、隧道网卡快照、v4 / v6 默认路由网卡组成网络指纹，按 §7 第 1 条去抖、过令牌桶。
  - 读网卡失败的这一次跳过，不当成地址全没了。
- **确认是网络变化以后**：
  - 直连驱动：STUN 缓存全部作废；主控方进行中的直连尝试全部放弃（放弃的不发 `route` 失败）；所有会话的直连退避重置，「对方是对称 NAT」的标记清掉；开了端口映射的马上重看一次网关。
  - 每个本地身份：对每台 Hub 调一次 `Signaling::refresh()`。
  - 每个会话：活着的直连路由各发一个探测 PING（不标可疑），直连换路的抖动冷却重置。不结束会话、不摘路由，路由好坏交给探测和路由选择。会话响应方处于 `Active`、有活路由时，发 CTRL `netchg`。主控方下一圈就能重新发起直连。
- **主控方收到 `netchg`**：每个会话每 10 秒最多处理一次（会话层是 `pa_link::session::NETCHG_GAP`，尝试表是 `AttemptCfg::netchg_gap`，默认值在 `AttemptCfg::default` 里，两处都是 10 秒）。处理时：直连路由各发一个探测 PING，放弃这个会话进行中的尝试，重置退避，随后立即重试。
- **休眠唤醒**（`pa_link::direct::rt::Direct::on_wake`）：当场作废 STUN 缓存，强制重读网卡，报一次原因为 `Wake` 的网络变化，不过令牌桶。
- **路由的本地 IP 不在了**：每个有 QUIC 的 `LinkHost` 另有一个检查，网卡变化通知时、或者每 `DirectCfg::poll_every` 看一次。某条路由（直连或 Relay，本机管道不算）记下的本地 IP 不在本机任何网卡上了，当场给这条路由发探测 PING、标可疑、重选发送路由，不去抖，也不过令牌桶。同一条路由只报一次，IP 回来以后清掉，之后再没了再报。读网卡失败的这一次跳过。
- **候选不缓存**：主控方每次发 `cand`、应答方每次回复，都现收候选：host 地址现读网卡，`srflx` 用 STUN 缓存。网络变化时缓存已经作废，现查最多等 `DirectCfg::stun_wait`（默认 2 秒，`DirectCfg::default` 里的字面量）。

### 9.6 STUN 服务器列表解析与回退策略

`pa_link::direct::srflx` 负责把 STUN 服务器配置解析为最终要查询的 `SocketAddr`（`resolve_stun_with_policy`、`resolve_stun_with`、`resolve_stun_servers`、`resolve_stun_servers_with_fallback`、`resolve_stun_servers_without_fallback`、`resolve_stun_servers_with_policy`）：

- 配置按逗号拆分并去掉每项首尾空白（空白本身不分隔地址），忽略空项与 `none`；字面量 `IP:port` 直接规范化（IPv4-mapped 还原）后去重加入，fake-ip 或分流路由只记 warn、不丢弃也不触发回退；域名每个取解析结果里的第一个 IPv4 与第一个 IPv6，去重后加入；总数超过 `MAX_STUN_SERVERS`（8 个）记 warn 并按首次出现顺序保留前 8 个。追加的默认字面量同样计入上限，没有预留位置。
- 域名解析报错、无结果、解析出的地址是 fake-ip（`198.18.0.0/15`）或走分流 VPN 网卡（`NetEnv::default_iface` 与 `NetEnv::route_iface` 不同）时，只丢弃该地址并标记需要回退，其余合法地址保留。
- 回退由 `StunFallbackPolicy` 明确控制：`Allow`（`resolve_stun_servers`、`resolve_stun_servers_with_fallback`、`resolve_stun_with` 的默认值，用于空配置/默认路径）在需要回退时把调用方给的 `fallback` 列表（跳过 fake-ip/分流路由项，除非全部兜底项都不可信）追加到结果；`Forbid`（`resolve_stun_servers_without_fallback`、`resolve_stun_with_policy(..., Forbid)`，用于显式自建列表）忽略任何 `fallback`，失败项只丢弃，全部失败返回空，绝不追加公共 STUN。
- `pa_gate::resolve_stun_servers` 按输入自身推断意图（显式非空列表走 `Forbid`，空列表走默认列表 + `Allow`，`none` 返回空）；`pa_gate::resolve_stun_servers_for_intent` 使用调用方显式给定的 `StunListIntent`（默认路径即使有效列表已拼入名册 Hub STUN 也走 `Default + Allow`，超时或空结果保留默认兜底；显式自定义走 `Forbid`，保留符合条件的名册地址；仅含 `none` 时禁用），整次解析超时 4 秒，显式列表超时丢弃全部结果，包括有效字面量（策略与上层约定见 `docs/specs/gate-policy.md` §9）。`linkprobe` 有自己的解析函数，显式/默认列表失败项直接跳过，不追加公共回退。

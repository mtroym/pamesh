# pamesh 本机 UDS 控制与数据面接口规范（Local API v1）

本规范定义 `pamesh daemon` 向同机上层应用暴露的本机 Unix 域套接字（UDS）控制与数据复用接口（`API_VERSION = 1`）。上层应用（含分布式协作应用、自动化工具或非 Rust 客户端）通过本接口即可获得完整的零信任身份校验、端到端加密多路通道、路由状态观测与实时名册健康事件，而无需直接触碰组网私钥或嵌入 `pa-gate` / `pa-link`。

名册与门控策略契约见 `docs/specs/gate-policy.md` §2–§6，E2E 名册状态机见 `docs/specs/e2e.md` §4，Link 会话契约见 `docs/specs/link-protocol.md` §3–§6。

---

## 1. 套接字安全边界与并发预算

1. **路径与权限**：
   - 默认路径优先取 `$XDG_RUNTIME_DIR/pamesh/api.sock`，回退 `<state_dir>/api.sock`；可通过 `[api].socket` 覆盖，配置为空字符串时禁用接口。
   - 父目录强制收紧为 `0700`，套接字文件强制收紧为 `0600`。
   - 绑定与连接前均须通过 `symlink_metadata` 拒绝符号链接及非套接字对象；绑定前若探测已有套接字可连通则拒绝启动，防止覆盖存活实例。
2. **并发上限**：
   - 受 `[api].max_connections`（默认 `512`，合法范围 `16..=4096`）信号量门控。一条挂起的 `serve` 等待器、一条 `events` 长订阅流或一条已切换的 `open` 数据流均各占用一个连接名额。
3. **首帧超时**：
   - 建连后服务端最多等待 `10s` 读取首条控制请求帧，超时或畸形帧即断开。

---

## 2. 帧格式与错误响应约定

1. **控制帧格式**：
   - 每条控制帧由 `4 字节大端无符号 u32 长度 + UTF-8 JSON 字节` 组成，单帧上限 `64 KiB`（`65536` 字节）。
2. **错误响应格式（结构化机器可读错误码）**：
   - 所有失败控制帧均满足：`{"ok": false, "code": "<错误码>", "error": "<可读说明>"}`。
   - 标准错误码映射：
     - `"denied"`：`pa-gate` 拒绝（含未配置服务、策略未放行、对端不在册、本地未挂载权限；遵循防枚举原则不细分内部原因，见 [gate-policy.md](gate-policy.md) §2）；
     - `"roster_stale"`：名册落后（`Behind`）或冻结（`Frozen`）；
     - `"home_unreachable"`：与名册权威 home Hub 连续失联、连接事件泵停转或 `CaughtUp` 前提被破坏；
     - `"duplicate_idem"`：幂等键冲突或配额耗尽；
     - `"closed"`：网关或服务监听已关闭；
     - `"transport"`：承载层失败（超时、Hub 不可用、对端应用显式 `reject`）；
     - `"invalid_arg"`：参数格式、服务名、`class` 或决策载荷不合法；
     - `"timeout"` / `"lock_poisoned"` / `"config_error"` / `"daemon_error"` / `"api_error"` / `"internal_error"`。

---

## 3. 服务策略与名册新鲜度（`class` 与 `require_fresh_roster`）

1. **服务类别声明（`[[service]].class`）**：
   - 支持 `"data"`（默认）与 `"action"`，`"action"` 仅限内置动作类服务（见第 3 条）。内置动作类服务若显式配置则必须为 `class = "action"`。
   - v0.0.1 继续保留拒绝配置或接入 `fwd.tcp` 与内置保留服务 `pamesh.ping`。
2. **通用新鲜度门控（`[[service]].require_fresh_roster`）**：
   - 允许任何自定义 `"data"` 服务通过 `require_fresh_roster = true` 显式启用严格新鲜度语义；内置动作类服务自动视为 `require_fresh_roster = true`。
   - 启用该约束的服务：
     - `open` 前与 `open` 后均强校验当前有效名册状态为 `CaughtUp`，否则立即重置通道并返回 `"roster_stale"` 或 `"home_unreachable"`；
     - `serve` 队列派发及两阶段 `accept` 前若状态不为 `CaughtUp`，立即向对端返回 `reject("stale")`，绝不在落后、失联或冻结期间放行写操作。
   - 同时保留与嵌入式宿主一致的 `Note::HubLost` 防线：Hub 报告历史消息丢失时立即触发 `on_cursor_ahead`，同步把有效名册状态压出 `CaughtUp`。
3. **自定义服务不能声明动作类**：
   - `"action"` 只能用于内置动作类服务（以 `pa_proto::service` 登记的动作类为准，如 `term.input`、`approve`、`screen.input`）；自定义服务名声明 `"action"` 时，配置加载拒绝（`config_error`），UDS `serve` 显式传入也拒绝（`invalid_arg`）。理由：`pa-gate` 只按内置服务名执行动作类约束（只收 `Kind::Device` 对端、出站只许 `Kind::Device` 发起，`docs/specs/gate-policy.md` §2 第 3 条），自定义名标成动作类在网关里不生效，节点照样能打开。自定义服务需要名册追平门控时用 `class = "data"` 加 `require_fresh_roster = true`，只让设备打开时把 `allow` 设为 `same-person:device`。

---

## 4. 控制与事件操作（`op`）

### 4.1 只读快照类（单请求单响应后关闭）

1. **`status`**：返回 `api_version`（当前为 `1`）、`version`、`roles`、`hub_worker` 与 `member` 快照；`member` 内含 `net_id`、`cid`、`fpr`、`fpr_hex`（完整 64 位小写 hex）、`kind`、`protocol_version`、`roster_state`、`mounted`、`frozen`、`head_n`、`active_channels` 与 `hubs`。
2. **`peers`**：触发向全部已配 Hub 刷新一次 `who` 并结合名册与本地路由表返回对端摘要列表（每项含 `cid`、`fpr_short`、`kind`、`person`、`online_hubs`、`link_path`、`hops`、`srtt_ms`、`route_count`、`has_direct_backup`、`has_relay_backup`，永不暴露对端原始 IP）。
3. **`roster`**：返回当前名册只读快照（`net_id`、`roster_conv`、`roster_state`、`head_n`、`members`、`hubs`）。
4. **`link_status`**：`{"op": "link_status", "peer": "<可选 cid>"}`。**纯本地只读查询**（不发任何网络 `who` 请求），返回当前 `roster_state` 与 `links` 数组（含 `peer_cid`、`path`、`hops`、`srtt_ms`、`route_count`、`has_direct_backup`、`has_relay_backup`）。

### 4.2 实时事件流（`events`）

- 请求：`{"op": "events"}`
- 服务端首先下发一帧全量初始快照：
  `{"ok": true, "event": "snapshot", "api_version": 1, "net_id": "...", "mounted": true, "roster_state": "...", "head_n": 3, "frozen": null, "hubs": [...]}`
- 之后持续阻塞推送增量状态变更帧（全带 `"ok": true`）：
  - `state_changed`：`{ "ok": true, "event": "state_changed", "roster_state": "...", "mounted": true, "head_n": 3, "frozen": null }`
  - `hub_changed`：`{ "ok": true, "event": "hub_changed", "hub_id": "...", "connected": true, "active_path": "...", "last_event": "..." }`
  - `roster_applied`：`{ "ok": true, "event": "roster_applied", "head_n": 4, "roster_state": "..." }`
- 若慢消费者发生内部环形缓冲区溢出（`Lagged`），服务端自动下发一帧带 `"lagged": <跳过条数>` 的新鲜 `snapshot` 帧供客户端对齐；客户端关闭连接即结束订阅。

### 4.3 端到端探活（`ping`）

- 请求：`{"op": "ping", "peer": "<cid>", "count": 10, "interval_ms": 200, "until_direct": false, "timeout_ms": 30000}`
- 流式返回多帧 `event = "pong"`（`seq`、`peer`、`route`、`rtt_ms`、`direct`）及末尾一帧 `event = "done"`。

---

## 5. 数据面建链与两阶段接流（`open` 与 `serve`）

### 5.1 主动建链（`open`）

- 请求：`{"op": "open", "peer": "<cid>", "service": "<name>", "params": <null 或 JSON>}`
- 校验服务、策略与名册新鲜度后向对端发起建链。成功时返回一帧响应：
  `{"ok": true, "peer": "<cid>", "service": "<name>", "result": <对端 accept 附带 JSON 或 null>, "link": <当前链路遥测或 null>}`
- 随后整条 UDS 连接立即切换为原始全双工字节流，直至任一端关闭或链路重置。

### 5.2 被动监听（`serve`）

- 请求：`{"op": "serve", "service": "<name>", "class": <可选 "data"|"action">, "manual_accept": <可选 bool，默认 false>}`
- 未传 `class` 时优先沿用本地 `[[service]]` 中的配置，未配置或未指定时按 `"data"` 校验；显式传值与配置冲突时拒绝监听。
- 服务端注册等待器后返回首帧：`{"ok": true, "event": "listening", "service": "<name>"}`（同服务可建立多条并发 `serve` 连接排队等待）。
- 收到对端 `OPEN` 且策略通过后：
  - **兼容单阶段模式（`manual_accept = false`）**：若满足新鲜度要求，服务端先调用 `req.accept(b"")`，成功后下发 `incoming` 元数据帧，紧接着切换为原始全双工字节流。
  - **两阶段人工决策模式（`manual_accept = true`）**：
    1. 服务端先下发完整的入站元数据帧（**尚未接受对端通道**）：
       `{"ok": true, "event": "incoming", "peer": "<cid>", "fpr": "<short>", "fpr_hex": "<64-hex>", "kind": "<device|node>", "person": <null|pid>, "service": "<name>", "params": <null|JSON>, "roster_state": "<CaughtUp|...>"}`
    2. 服务端等待最多 `10s` 接收上层应用的单帧决策（超时或断开连接自动以 `"unavailable"` 拒绝）：
       - 接受：`{"action": "accept", "result": <null 或 <= 8192 字节 JSON>}` → 再次复核新鲜度并通过 `req.accept(result)` 建链，回 `{"ok": true, "event": "accepted"}` 后立即切换为原始全双工字节流；
       - 拒绝：`{"action": "reject", "reason": "<1..=64 ASCII 可见字符>"}` → 调用 `req.reject(reason)` 向对端发回应用级拒绝原因，回 `{"ok": true, "event": "rejected", "reason": "..."}` 并结束连接。

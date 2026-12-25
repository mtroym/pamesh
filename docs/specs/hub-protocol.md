# Hub 线上协议与安全契约（L1 活规范）

> 本文是 `pa-hub` 的 L1 线上契约与安全公理（配合 `pa-hub/src/lib.rs` 的 L2 代码契约使用）。成员认证用到的身份、名册与域分离标签见 `docs/specs/e2e.md` §1；Relay 两端的配对凭据见 `docs/specs/link-protocol.md` §2.2、§2.3。
>
> 文中 `pa_hub::…` 这类路径是 crate 内部的位置，多数不是公开 API，列出来只为对照代码。数字能对上常量的写常量的完整路径和值；是函数里的字面量的，写明在哪个函数里。

## 1. 监听面、物理隔离与路由总表

`pa-hub` 只暴露三类清晰隔离的网络面：

1. **主入口（`--listen`）**：强制字面量回环 `SocketAddr::is_loopback()`（例如 `127.0.0.1:18700` 或 `[::1]:18700`），拒绝 `0.0.0.0`、公网地址和主机名（不做 DNS 解析），用于挂接 `cloudflared` 或本机反向代理。
2. **直连 TLS 入口（`--direct-listen`）**：公网或直连 HTTPS/WSS 监听（例如 `[::]:8443`），支持两种互斥的证书模式：
   - 静态 PEM 证书热重载：`--tls-cert-file` + `--tls-key-file`（成对提供，放宽不要求 `--acme-host`；`O_NOFOLLOW` 禁符号链接、仅普通文件、证书 ≤ 256 KiB、私钥 ≤ 64 KiB 且权限 `0o077 == 0`、解析后立刻清零私钥缓冲），支持 `SIGHUP` 与文件 `mtime/len/inode` 变化时原子校验热换证，坏证书不覆盖旧证书；
   - 自动 ACME：`--acme-host` + `--acme-http` + `--acme-cache`。
3. **独立运维管理口（`--admin-listen`）**：强制字面量回环 `SocketAddr::is_loopback()`（例如 `127.0.0.1:18701`），必须配套 `--admin-token` / `--admin-token-file` / `ADMIN_TOKEN`（未开 `--admin-listen` 时提供运维令牌同样启动报错，不静默忽略）。

| 监听面 | 路由与方法 | 鉴权与策略 |
|---|---|---|
| 主入口 / 直连入口 | `GET/HEAD /healthz` | 无需认证，返回 `200 ok` |
| 主入口 / 直连入口 | `GET /hub` | WebSocket 升级（PAR1 令牌 / PAR1 v1 / PAR2 v2） |
| 主入口 / 直连入口 | `GET /hub?mode=roster` | WebSocket 升级（强制成员认证 `PurposeV2::HubRoster`，独立 32 槽只读名册池） |
| 主入口 / 直连入口 | `GET /relay` | WebSocket 升级（拒一切 `Origin`，禁 `Kind::Web`） |
| 主入口 / 直连入口 | `GET/POST /hub/roster?net=<net_id>` | PAR2 名册读头与提交写入口，`Cache-Control: no-store` |
| 独立管理口 | `GET/HEAD /hub/stats` | 仅认 `Authorization: Bearer <admin-token>`（严禁 URL `?k=`），并发槽 `1`，流式分页，`Cache-Control: no-store` |
| 独立管理口 | `GET/HEAD /hub/version` | 仅认 `Authorization: Bearer <admin-token>`（严禁 URL `?k=`），只读返回运行版本与升级状态快照（`auto-upgrade` 默认特性），`Cache-Control: no-store` |
| 独立管理口 | `POST /hub/upgrade` | 仅认 `Authorization: Bearer <admin-token>`（严禁 URL `?k=`），按需触发一次签名清单核验与应用（`auto-upgrade` 默认特性），`Cache-Control: no-store` |
| 全部监听面 | 其他任意路径或非白名单 HTTP 方法 | 统一返回 `404` 纯文本，**不返回 `405` 或 `Allow` 头** |

老探针路径 `/ws`、`/stats`、`/` 以及主入口和直连入口上的 `/hub/stats`、`/hub/version`、`/hub/upgrade` 均不暴露（统一返回 `404`）。

## 2. 统一入口判定顺序

`/hub` 与 `/relay` 升级请求严格按以下顺序判定，前一步失败立即返回、不泄漏后一步状态：

1. **HTTP 方法**：非 `GET` 返回 `404`（无 `Allow`）。
2. **停机状态**：正在停机时返回 `503 shutting down`。
3. **Origin 校验**：
   - `/relay` 拒绝**一切**携带 `Origin` 请求头的连接，返回 `403 forbidden origin`（响应体严禁以 `"auth "` 开头）；
   - `/hub` 与 `/hub/roster` 在存在 `Origin` 时校验同源或 `--origins` 白名单；同源靠 `Host` 头判断（`Origin` 的主机部分等于 `Host`）。`--origins` 默认空：放行没有 `Origin` 头的请求和同源请求，其余带 `Origin` 的一律拒绝；白名单支持线性时间迭代 glob（杜绝正则/递归回溯）；经过直连 TLS、Cloudflare（`Cf-Ray` / `Cf-Connecting-Ip` / `Cf-Visitor`）或 `X-Forwarded-Proto: https` 的入口一律拒绝 `http://` 降级 `Origin`；未通过返回 `403`。
4. **空间路由与共享令牌**：
   - 携带 `?net=<net_id>` 时立即校验该网络已启用（未配置或未知 `net_id` 直接 `403 forbidden`，先于第 5 步参数校验）；
   - 未带 `?net=` 时，若为纯 PAR2 模式、未带 `k=`，或双模（仅开 `--net` 未开 `--roster-conv`）且携带 `fpr=`，均路由至唯一 PAR2 网络（绝不静默降级为纯令牌）；
   - 其余进入 `Space::LegacyToken` 路径并做常数时间共享令牌校验，失败返回 `403 forbidden`。
5. **PAR2 缺失 `fpr` 保护与路径参数校验**：PAR2 路径缺失 `fpr` 时先过 Tier 1 来源桶（超限 `503 rate`）并直接返回 `403 auth member`（先于 `/relay` 参数校验，防泄漏 `400`）；其余 `/relay` 参数（`r`、`role`、`j`/`jh`）或 `/hub` `mode` 非法返回 `400`。
6. **PAR2 两级入口来源桶**：
   - **Tier 1（纯来源键 `src_key`，IPv4 按地址、IPv6 按 `/64`）**：先于挑战下发与未知 `fpr` 查询，超限返回 `503 rate`；未知 `fpr` 绝不写入 Tier 2 表；
   - **Tier 2（`(src_key, fpr)`）**：仅在 O(1) 内存名册确认 `fpr` 在册且未吊销（`!is_revoked()`）后、Ed25519 验签前扣减；验签失败追加惩罚权重；超限返回 `503 rate`。
7. **成员认证**：
   - PAR2 路径缺 `fpr` 直接返回 `403 auth member`（绝不降级到令牌空间）；
   - PAR1 v1 使用标签 `pa/hub-auth/v1` 与 `transcript`；PAR2 v2 与 `mode=roster` 使用标签 `pa/hub-auth/v2` 与 `transcript_v2`（签名输入格式 `label || 0x00 || transcript`，绑定 `PurposeV2` 与完整 32 字节 `NetGenesis`）；
   - `Kind::Web` 全路径禁止接入 `/relay`（返回 `403 auth web`）；
   - 缺或过期 `chal` 返回 `401 chal <64 hex>`；名册冻结返回 `403 auth frozen`；吊销或不在册返回 `403 auth member`；重放返回 `403 auth replay`；验签失败返回 `403 auth sig`。
8. **连接配额**：全局/分池/按 `(Space, Fpr)` 或来源名额满时返回 `503 busy` 或 `503 busy fpr`。
9. **WebSocket 升级**：未升级的已认证 HTTP 响应仅置可被 Keep-Alive 下一次请求覆盖的 `REQ_AUTHED`；仅在真正完成 WebSocket 升级进入 `Wire::new` 后才置 `UPGRADED` 永久信任标记。

## 3. 空间隔离与成员约束

- **空间模型**：`Space = LegacyToken | Net(NetGenesis)`。当前版本 `--net <64-hex-genesis>` 允许重复参数但最多接受 1 个值，必须配套 `--hub-id`；仅权威 home 显式传入 `--net-home`。
- **强隔离范围**：认证名册、信箱注册表与 `who` / `sig`、SQLite `senders`（`cseq` 序列号）、`/relay` 槽位与墓碑哈希键 `(Space, Rid)`、以及按 `(Space, Fpr)` 派生的配额均按 `Space` 严格隔离，两张网络使用相同 `cid` 或相同 `rid` 互不干扰、互不可见。
- **系统会话识别**：统一调用 `pa_proto::id::is_sys_conv`，同时识别传统 `sys/…` 与 PAR2 `<net_id>/sys/…`（排序优先于普通会话）。
- **`who` 语义**：仅返回同一 `Space` 内的在线连接及其能力列表 `caps`，且绝不列出 `mode=roster` 连接；在 PAR2 空间（`Space::Net`）下只列出经过成员认证的连接，在 `Space::LegacyToken` 下保持 PAR1 兼容语义（列本空间携带 `caps: ["sig"]` 的正式连接）。
- **`Kind::Web` 会话约束**：`Kind::Web` 成员在 `/hub` 上仅允许订阅与发布本空间内的 `w/<pid>/…`（PAR2 为 `<net_id>/w/<pid>/…`）；发布越权会话返回 `nack bad`，通过 `hello.subs` 或 `sub` 订阅越权会话立即以关闭码 `1008`（`web conv`）断开；在 `/relay` 上全路径拒绝（`403 auth web`）。
- **PAR2 名册写保护**：PAR2 空间下 `<net_id>/sys/roster` 禁止经 `/hub` 的 `pub` 帧写入（返回 `nack bad`），必须走 `POST /hub/roster?net=<net_id>`。
- **名册会话在任何空间都不能 `pub`**：发往本 Hub 任一已配置网的 `<net_id>/sys/roster` 的 `pub` 一律回 `nack bad`，不分 `Space`（`pa_hub::member::Auth::is_par2_roster_conv`）。上一条是它在 `Space::Net` 里的情形。
- **令牌空间对 `<net>/…` 的写保护**（`pa_hub::mailbox::frame::legacy_par2_pub_forbidden`、`pa_hub::mailbox::frame::sub_forbid_reason`）：
  - 只管本 Hub 用 `--net` 配置了的网（`Auth::has_par2_net`）；会话名按 `pa_proto::id::parse_net_prefix` 认前缀（16 位小写 hex `net_id`、`/`、后面非空）。没配置的 `net_id` 前缀对令牌空间只是普通会话名。
  - `Space::LegacyToken` 的连接（纯令牌和 PAR1 成员认证的都算）`pub` 到 `<net_id>/…` 回 `nack bad`，只放行 `<net_id>/sys/pair/…`。理由：只持令牌的新设备还没有成员身份，配对要在名册 home 上的配对会话里做；这张网别的会话只给成员认证过的连接写。
  - 同一类连接订阅（`sub` 或 `hello.subs`）`<net_id>/…` 以 1008 `bad conv` 断开，只放行 `<net_id>/sys/roster` 和 `<net_id>/sys/pair/…`。读写不对称：名册只能读，配对会话可读可写。
- **`Space::Net` 的前缀边界**：会话名必须带本网 `<net_id>/` 前缀（`pa_hub::space::Space::owns_conv`）。`pub` 越界回 `nack bad`，订阅越界以 1008 `bad conv` 断开。
- **订阅权限的检查顺序**（`sub_forbid_reason`）：`mode=roster` 只许本网名册会话（`roster only`）→ 本空间前缀（`bad conv`）→ 令牌空间读 `<net>/…`（`bad conv`）→ `Kind::Web` 只许 `w/<pid>/…`（`web conv`）。

## 4. `/hub` 信箱与控制帧优写

- **帧限额与解码**：上行读上限 `READ_LIMIT = 64 KiB * 4/3 + 4096`，下行写缓冲上限 `WRITE_LIMIT = 96 KiB`；全路径使用 `pa_proto::bounded` 流式有界反序列化，严禁反序列化为无界 `serde_json::Value` 或 `pa_proto::Up`。
- **能力通告**：当 Hub 启用了 PAR2 `--net` 时，`welcome` 的 `caps` 列表包含 `"net"` 与 `"par2ops:1"`。
- **控制帧优写**：`Wire` 区分高优先级控制帧（`pong`、`ack`/`nack`、`sig_ack`、`who`、关闭帧）与批量历史推送帧（`msg`）；控制帧进入等待计数后，批量推送主动让步释放写锁，避免慢连接在补积压期间饿死心跳与控制响应。

### 4.1 帧编码与通用规则

- 一条 WebSocket 数据消息是一个 JSON 对象，`t` 是帧类型。Hub 发的每帧末尾带一个换行（`pa_hub::ws::encode_line`）。Hub 收到的二进制消息也按 JSON 文本处理（`pa_hub::ws::read_msg`）。
- Hub 按 `pa_proto::bounded` 的有界结构体解码：首个非空白字节必须是 `{`，未知字段忽略。`hello` 用 `ServerHello`。之后每帧先只读出 `t`：`who`、`sig` 用 `ServerLinkFrame` 按宽松规则解，字段不对不算 JSON 解不开（§4.7）；其余帧用 `ServerInFrame`，已知字段类型不对、`body` 不是合法 base64 都算 JSON 解不开（1007）。
- 消息体在线上是标准 base64（带填充、无空白、规范尾比特）。Hub 推送的 `msg` 里空消息体写成 `null`；客户端把 `null`、缺失和 `""` 都当空（`pa_proto::b64`）。
- `proto`：Hub 发的恒为 `pa_proto::PROTO` = 1，客户端发的 Hub 不看。
- 标识符（`pa_proto::id` 里的校验函数，长度上限是函数里的字面量）：

| 字段 | 函数 | 规则 |
|---|---|---|
| `cid` | `is_hub_cid` | 1–64 字节 `[A-Za-z0-9._:@-]` |
| `conv` | `is_conv` | 1–128 字节 `[A-Za-z0-9._:@/-]` |
| `mid` | `is_mid` | 1–64 字节 `[A-Za-z0-9_-]` |
| `rq` | `is_rq` | 1–64 字节 `[A-Za-z0-9_-]` |

### 4.2 `hello` 与 `welcome`

- 升级后的第一条数据消息必须是 `hello`。等它的超时是 `pa_hub::mailbox::Hub::serve` 里的字面量 15 秒，到点直接断开（RST，不发关闭帧）。
- 上行 `hello`：

| 字段 | 规则 |
|---|---|
| `t` | `"hello"` |
| `cid` | 合法 `cid`；成员认证过的连接必须等于名册里这个成员的 cid，否则 4401 `cid` |
| `kind` | 自报的类型，只用于展示和日志，Hub 截到 `pa_proto::bounded::KIND_MAX` = 16 字节；正好是 `"probe"` 的是探测连接（§10） |
| `proto` | Hub 不看 |
| `hb_ms` | 客户端心跳间隔（毫秒），Hub 只用它算读超时 |
| `subs` | `{conv: 游标}`，游标是客户端已经收到的最后一个 `seq`；`null` 按 0，负数按 0 |
| `caps` | 字符串数组；Hub 只认 `pa_proto::bounded::KNOWN_CAPS`（目前只有 `"sig"`），别的忽略（§4.7） |

- 判定顺序：JSON 解不开（包括 `caps` 不是字符串数组、`hb_ms` 不是整数）回 1007 `bad json`；`t` 不是 `hello` 或 `cid` 不合法回 1008 `bad hello`；cid 和成员不符回 4401 `cid`；Hub 正在停机回 1001 `hub shutting down`；读这个发送方的 `last_cseq` 出错回 1011 `store`。
- `subs` 边解边收（`pa_proto::bounded::BoundedSubs`）：不合法的 conv 丢掉；最多留按字节序最小的 `pa_proto::MAX_SUBS` = 64 个，多的丢掉、不报错。留下的每个都过 §3 的订阅权限，有一个不过就以 1008 断开（原因 `roster only` / `bad conv` / `web conv`）。
- 读超时：`hb_ms` 缺省或不大于 0 时按 25 秒；读超时 = 3 × `hb_ms` + 15 秒，夹在 5 到 300 秒之间（都是 `Hub::serve` 里的字面量）。只有数据消息算数，WebSocket 层的 ping / pong 不重置计时，所以客户端要按 `hb_ms` 发 `ping` 帧。读超时直接断开（RST，不发关闭帧）。
- 下行 `welcome`：

| 字段 | 含义 |
|---|---|
| `sid` | 这条连接的随机标识，12 位 hex（`pa_hub::mailbox::Hub::serve` 里调 `pa_hub::ws::rand_hex(6)`，6 字节是字面量） |
| `colo` | 经 Cloudflare 时是 `Cf-Ray` 最后一个 `-` 之后的部分；直连口是 `DIRECT` |
| `path` | 入口：`cf` / `direct` |
| `proto` | 1 |
| `last_cseq` | Hub 记的这个发送方的最后一个 `cseq`，没有时为 0 |
| `heads` | `hello.subs` 里被接受的各 conv 的 `last_seq`（空会话为 0）；读库出错的 conv 照样订上，但不在 `heads` 里（§4.6） |
| `caps` | `pa_proto::bounded::HUB_CAPS`（`["sig","relay"]`）；开了 PAR2 `--net` 时再加 `"net"`、`"par2ops:1"` |
| `chal` | 只在成员认证过的连接上带：本空间当前的挑战，64 位小写 hex，即 `pa_proto::auth::CHAL_LEN` = 32 字节（§2 第 7 步） |

- 发完 `welcome`，对 `hello.subs` 里游标超过 `last_seq` 的每个 conv 各发一帧 `cursor_ahead`（§4.4），然后开始推送。

### 4.3 `pub`、`ack`、`nack` 与 `cseq`

- 上行 `pub`：`{t, mid, cseq, conv, body}`。
- 先做不落库的检查，任一不过回 `nack bad`（不带 `expect`），不断开：`conv` 不合法或违反 §3 的空间、`Kind::Web`、`<net>/…` 规则；`mid` 不合法；`body` 解码后超过 `pa_proto::MAX_BODY` = 64 KiB；`cseq` 不大于 0。
- 再在一个 SQLite 写事务里按下面的顺序判定（`pa_hub::store::Store::append`）：
  1. 这个发送方用过这个 `mid`：`conv` 和消息体都一样（比 SHA-256(`conv` ‖ 0x00 ‖ `body`)）算重复，回 `ack` 且 `dup: true`，`cseq`、`seq` 是当初落库的；不一样回 `nack idclash`。
  2. `cseq` 不大于已记的最后一个：`nack conflict`。
  3. `cseq` 大于最后一个加 1：`nack gap`。
  4. 落库：`seq` 取这个 conv 的 `last_seq` 加 1，回 `ack`。
- 下行 `ack`：`{t:"ack", mid, cseq, conv, seq, dup, expect}`；下行 `nack`：`{t:"nack", mid, cseq, why, expect}`，`why` 是 `gap` / `conflict` / `idclash` / `bad`。`expect` 是 Hub 期望这个发送方的下一个 `cseq`（已记的最后一个加 1）。
- `cseq` 按发送方计，从 1 开始，每条新消息必须正好是上一条加 1。发送方的键按空间隔离（`pa_hub::space::Space::store_sender`：令牌空间是裸 `cid`，PAR2 是 `<net_id>/<cid>`）。经 `POST /hub/roster` 写入的名册条目一律用固定发送方 `<net_id>/~roster` 自动编号（`pa_hub::member::roster_http` 固定按 `Space::Net` 取 `Space::roster_store_sender`），不占任何成员的 `cseq`。推送时 `from` 怎么显示见 §4.4。
- `ack` 发出时消息已经落盘（WAL + `synchronous = FULL`，§9）。落库出错以 1011 `store` 断开。
- 客户端（`pa-client` 的信箱状态机）：编号先落盘再发；换了连接从头重发没 `ack` 的；`conflict` 从 `expect` 起重新编号；`gap` 从 `expect` 起重发；`expect` 比自己最早没 `ack` 的还小时用 `last` 问一次（§4.5）。

### 4.4 `sub`、`msg`、`cursor_ahead`、`seq` 与游标

- `seq` 按 conv 计，从 1 开始，每落一条加 1，不跳号、不复用（库里的消息不删）。`msg.ts` 是 Hub 落库时的墙钟毫秒，不保证单调。
- 游标是客户端已经收到的最后一个 `seq`。Hub 给每条连接的每个订阅记一个游标，只推 `seq` 大于游标的，同一个 conv 按 `seq` 递增、不跳号。
- 上行 `sub`：`{t:"sub", conv, after}`，`after` 缺省或为负按 0。`conv` 不合法的忽略、不回；越权的以 1008 断开（§3）。没订阅过的加上，一条连接最多 `pa_proto::MAX_SUBS` 个；满了新的订不上、不回错误，但游标超过这个 conv 的 `last_seq` 时照样回 `cursor_ahead`（`Hub::serve` 处理 `sub` 时不看订没订上，见本节末的已知限制）；订阅过的把游标挪到 `after`，可以往回挪，Hub 从新位置重推。没有退订帧。
- 下行 `msg`：`{t:"msg", conv, seq, from, cseq, mid, ts, body}`。`from` 由库里存的发送方键（§4.3）按**收方**所在的空间显示（`pa_hub::mailbox::frame::msg_frame` 调 `Space::display_sender`）：
  - `Space::Net` 的收方：去掉第一个 `/` 和它前面的部分，看到的是发送方 `hello` 里的 `cid`，名册条目是 `~roster`；没有 `/` 的键原样显示（令牌空间的连接写进 `<net_id>/sys/pair/…` 的就是这样）。
  - `Space::LegacyToken` 的收方：原样显示存的键。所以令牌空间读 `<net_id>/sys/roster`、`<net_id>/sys/pair/…`（§3）时，看到的 `from` 带前缀，比如 `<net_id>/~roster`、`<net_id>/<cid>`。
- 推送：每条连接只有一个推送任务。每一轮按会话名排序（`sys/…` 和 `<net_id>/sys/…` 在前，其余按字节序），每个 conv 从库里取一批：最多 `pa_hub::mailbox::BATCH_MSGS` = 100 条、消息体合计不超过 `pa_hub::mailbox::BATCH_BYTES` = 64 KiB（至少一条）。新消息落库只是唤醒推送任务，内容以库为准。
- `cursor_ahead`：游标比这个 conv 的 `last_seq` 还大时，Hub 发 `{t:"cursor_ahead", conv, last_seq, after}`：`hello.subs` 里的在 `welcome` 之后发，`sub` 的当场发。Hub 不替客户端改游标，新消息的 `seq` 超过 `after` 之前这个 conv 什么都不推。客户端收到后要以 min(本地游标, `last_seq`) 重新 `sub`（`pa-client` 这样做，并丢掉本地还没交付、`seq` 大于 `last_seq` 的消息）。
- 重连续传：客户端在新连接的 `hello.subs` 里带上各 conv 的游标，Hub 从游标之后接着推；`welcome.heads` 给出各 conv 当时的 `last_seq`。状态都在库里，Hub 重启后客户端按游标补齐。
- **已知限制**：订阅满了以后再 `sub` 一个新 conv，Hub 不订、不回错误，游标超前时却照样发 `cursor_ahead`。客户端照上面的规则以 min(本地游标, `last_seq`) 重新 `sub`，还是订不上，而新游标不再超前，之后什么都收不到，也没有任何提示。

### 4.5 `last`、`ping` / `pong` 与其余帧

- `last`：上行 `{t:"last", id}`，下行 `{t:"last", id, last_cseq}`，`last_cseq` 是 Hub 记的这个发送方的最后一个 `cseq`。读库出错时不回。
- `ping`：上行 `{t:"ping", seq, cts}`，下行 `{t:"pong", seq, cts, sts}`：`seq`、`cts` 原样带回，`sts` 是 Hub 墙钟毫秒；成员认证过的连接再带 `chal`。
- 不认识的 `t`：忽略，不回。

### 4.6 关闭码与上限

| 码 | 原因 | 什么时候 |
|---|---|---|
| 1001（`pa_proto::close::GOING_AWAY`） | `hub restart` / `hub shutting down` | 停机：已登记的连接收 `hub restart`，停机时才发 `hello` 的收 `hub shutting down`；客户端用 `pa_proto::is_hub_restart` 认 |
| 1007（`pa_proto::close::INVALID_DATA`） | `bad json` | JSON 解不开 |
| 1008（`pa_proto::close::POLICY`） | `bad hello` / `roster only` / `bad conv` / `web conv` | `hello` 不合规；违反 `mode=roster`（§5）或订阅权限（§3） |
| 1009（`pa_proto::close::TOO_BIG`） | `read limited at <上限加 1> bytes` | 一条消息超过读上限 |
| 1011（`pa_proto::close::INTERNAL`） | `store` | `hello` 时读这个发送方的 `last_cseq` 出错；落 `pub` 出错；推送时从库里取消息出错 |
| 4401（`pa_proto::auth::CLOSE_AUTH`） | `cid` / `revoked` / `frozen` | `hello` 的 cid 不是这个成员的；成员被吊销或名册冻结，`pa_hub::member::KICK_GRACE` = 500 毫秒内关不完就硬断 |

- 不发关闭帧、直接断开（RST）：`hello` 超时、读超时、写超时（连续 `pa_hub::ws::WRITE_TIMEOUT` = 10 秒没有写进展）、关闭帧本身写不出去。
- 别的读库出错不断开：`hello` 时读某个 conv 的 `last_seq` 出错，这个 conv 照样订上，但不在 `welcome.heads` 里、也不发 `cursor_ahead`；`sub` 时读 `last_seq` 出错不发 `cursor_ahead`；`last` 读库出错不回（§4.5）。
- Hub 发了关闭帧以后最多等 `pa_hub::ws::CLOSE_WAIT` = 5 秒让对方回关闭帧，再断开。

| 上限 | 常量 | 值 |
|---|---|---|
| 上行一条消息 | `pa_hub::mailbox::READ_LIMIT` = `MAX_BODY * 4 / 3 + 4096` | 91477 字节 |
| 下行写缓冲 | `pa_hub::mailbox::WRITE_LIMIT` | 96 KiB |
| 消息体（解码后） | `pa_proto::MAX_BODY` | 64 KiB |
| 每条连接的订阅 | `pa_proto::MAX_SUBS` | 64 个 |
| 推送一批 | `pa_hub::mailbox::BATCH_MSGS` / `BATCH_BYTES` | 100 条 / 64 KiB |
| 信令 `body`（解码后） | `pa_proto::MAX_SIG_BODY` | 1–4096 字节 |
| 信令 `body`（base64） | `pa_proto::bounded::SIG_B64_MAX` | 5464 字符 |
| `rq`、`to` | `pa_proto::bounded::RQ_MAX` | 64 字节 |
| 每条带 `sig` 的连接的信令队列 | `pa_hub::link::SIG_QUEUE` | 64 帧 |
| 全部信令队列合计 | `pa_hub::mailbox::SIG_BYTES` | 4 MiB |
| 普通 `/hub` 连接 | `pa_hub::budget::MAX_CONNS`（`--max-conns` 默认值） | 64 条 |
| 每个成员的 `/hub` 连接 | `pa_hub::member::FPR_MB` / `WEB_FPR_MB`（`web` 成员） | 8 / 4 条 |
| 只持令牌的 `/hub` 连接合计（开了成员认证时） | `--token-max-conns`，默认 `--max-conns` 除以 4、至少 1（`pa_hub::member::default_token_max_conns` 里的字面量） | 默认 16 条 |

### 4.7 `who`、`sig` 与 `caps` 协商

- **`caps` 协商**：
  - 客户端 `hello` 带 `caps:["sig"]` 才算在线（出现在 `who` 里）、才收信令；Hub 只认 `KNOWN_CAPS`。`mode=roster` 连接带了也不登记（§5），探测连接不处理（§10）。没带的连接照样能发 `who`、`sig`，只是收不到信令。
  - Hub 的 `welcome` 固定通告 `sig`、`relay`（`HUB_CAPS`）。客户端只在 `welcome` 带了 `sig` 时发 `who` / `sig`，带了 `relay` 时才连 `/relay`（`pa_client::mailbox::Client`）；没有 `caps` 的老 Hub 两样都当没有。
- **字段解码**：`who` / `sig` 的字段按宽松规则解（`pa_proto::bounded::Lax`）：超长的字符串、不是字符串的值都当缺失；整帧解不开（比如有重复键）当所有字段都缺失。这两种帧字段不对只回 `why:"bad"`、不断开；连 `t` 都读不出来的才 1007。
- **`who`**：上行 `{t:"who", rq}`；下行 `{t:"who", rq, online}`，`online` 是 `{cid: {kind, since, caps}}`，范围见 §3。同一个 cid 有几条连接时取最早登记的那条（PAR2 空间取最早登记的成员认证过的那条）；`since` 是那条登记时的 Hub 墙钟毫秒；`caps` 只有 Hub 认得的能力名，不是对端 `hello` 原样透传。`rq` 不合法回 `{t:"who", rq:"", why:"bad"}`。
- **`sig` 的检查顺序**（`pa_hub::link::check_sig`）：上行 `{t:"sig", rq, to, body}`，不过的回 `{t:"sig_ack", rq, n:0, why}`：
  1. 令牌桶，不够回 `rate`：每个 `sig` 帧（格式不对的也算）拿一个；
  2. `rq` 不合法回 `bad`，回复里的 `rq` 是空串；
  3. `to` 不是合法 `cid`、`body` 不是解码后 1 到 `MAX_SIG_BODY` 字节的标准 base64，回 `bad`；
  4. `to` 是自己，回 `self`。
- 开了成员认证（配了 `--roster-conv` 或 `--net`）时，只持令牌的连接过了这四步还要过令牌空间合计的桶，不够回 `rate`。
- **投递**：放进同一空间里 `to` 的每条带 `sig` 的连接的信令队列，各放一份；队列满了、合计额度不够的跳过，不等、不报错。回 `{t:"sig_ack", rq, n}`，`n` 是放进了几条连接的队列，`to` 不在线就是 `n:0`（不带 `why`）。投给对方的帧是 `{t:"sig", rq, from, to, ts, body}`：`from` 是发送方 `hello` 里的 `cid`，只持令牌时 Hub 证明不了它，所以信令内容要自己带认证（`docs/specs/link-protocol.md` §2.2）；`ts` 是 Hub 墙钟毫秒。
- **速率与额度**：

| 发送方 | 速率 / 突发 | 字节额度（收方认证过时扣这一份） |
|---|---|---|
| 没开成员认证时的每条连接 | `pa_hub::link::RATE` 20 个/秒、`pa_hub::link::BURST` 40 个，每条连接一个桶 | 没有分类额度，只有全局合计 `SIG_BYTES` |
| 开了成员认证时只持令牌的连接 | 先过本连接的桶（同上），再过所有只持令牌的连接共用的桶：`pa_hub::member::TOKEN_SIG_RATE` 40 个/秒、`pa_hub::member::TOKEN_SIG_BURST` 80 个 | 所有只持令牌的连接共用 `pa_hub::member::TOKEN_SIG_BYTES` = 1 MiB |
| 认证过的 `device` / `node` 成员 | `RATE` / `BURST`，但每个成员（`(Space, Fpr)`）一个桶，几条连接共用 | `pa_hub::member::FPR_SIG_BYTES` = 1 MiB |
| 认证过的 `web` 成员 | `pa_hub::member::WEB_SIG_RATE` 10 个/秒、`WEB_SIG_BURST` 20 个 | `pa_hub::member::WEB_FPR_SIG_BYTES` = 512 KiB |

每条带 `sig` 的连接一个信令队列，`SIG_QUEUE` = 64 帧；全部队列另有合计上限 `SIG_BYTES` = 4 MiB（按帧长计）。分类额度扣哪一份看收方：收方认证过扣发送方那一份（成员自己的，或令牌合计的），收方只持令牌扣令牌合计的。一帧写进写缓冲以后才还额度；连接关掉时队列里剩下的帧连同额度一起还。

### 4.8 `sig_ack` 与半开检测（客户端约定）

- Hub 对每个 `sig` 都回 `sig_ack`，但信箱连接半开时它永远到不了。客户端按进度等：发出 `sig` 以后，这条信箱连接上连续 `pa_gate::bridge::signaling::STALL` = 5 秒一帧都没收到（`pong`、`sig_ack` 和别的帧都算），就判定半开，报 `SigError::Stalled`；这期间收到过任何帧就接着等，直到等回复的超时（`pa_client::mailbox::Config::new` 里 `reply_timeout` 的字面量 10 秒）。实现每 `STALL_POLL` = 250 毫秒看一眼 `pa_client::mailbox::Client::received` 的帧数。
- `pa-link` 收到 `Stalled` 算这次失败，并对这台 Hub 调 `Signaling::refresh`：先在旧连接上问一次 `who`，`REFRESH_ASK` = 2.5 秒内回了算旧连接还通；没回就关掉当前会话重连，`REFRESH_RECONNECT` = 7 秒内换上新连接算有结论（两个都是 `pa_gate::bridge::signaling` 的常量）。`pa-link` 对一次 `refresh` 最多等 `pa_link::consts::Timing` 的 `refresh_wait`；发起方等 `paired` 另有 `relay_paired_wait` 兜底（默认 10 秒、35 秒，是 `Timing::default` 里的字面量）。多 Hub 时只刷新出事的那台，见 `docs/specs/link-protocol.md` §4。
- 理由：只看「连接上有没有收到东西」，网络慢但还通的连接不会被误判，半开的连接也不用等满兜底时间。

## 5. 独立 32 槽只读名册连接 `/hub?mode=roster`

- **认证与配额**：必须通过 `PurposeV2::HubRoster` 成员认证；使用独立于 `--max-conns` 的全局 `32` 槽池，且每 `(Space, Fpr)` 最多 `1` 条并发（超限返回 `503 busy fpr`），即使普通信箱池打满仍可稳定同步名册。
- **帧限额**：`READ_LIMIT = 4 KiB`、`ROSTER_WRITE_LIMIT = 32 KiB`。
- **只读与隔离**：不登记进 `online` / `sigs` / `who`；允许 `hello`（仅订阅本空间名册会话）、`sub`（仅本空间名册会话）与 `ping`；收到 `pub`、`sig`、`who`、`last` 或订阅非名册会话时立即以关闭码 `1008` 断开。
- **历史超大行兜底**：若历史库中存在超过 `16 KiB` 的名册行，在 `mode=roster` 推送帧中改以 `"body": null` 占位发送，避免撑破 `32 KiB` 写缓冲。

## 6. 名册 HTTP 接口 `/hub/roster?net=<net_id>`

- **`GET /hub/roster?net=<net_id>[&at=<k>]`**：仅查内存名册头或指定位置累积哈希，**不返回名册正文**，返回 `200 text/plain; charset=utf-8` 与 `Cache-Control: no-store`：
  - 链非空且未带 `at`（或 `at` 超出范围）：`head <n> <acc_hex> <ops_ver>\n`（当前 `ops_ver = 1`）；
  - 链为空：`empty <ops_ver>\n`；
  - 带有效 `&at=<k>`：`acc <k> <acc_k_hex>\n`；
  - 受来源桶限速保护（超限 `429 rate <wait_ms>\n` 并带 `Retry-After`）。
- **`POST /hub/roster?net=<net_id>`**：
  - 并发上限 `4`（超限 `503 busy`），读取请求体施加 10 秒卡顿超时；
  - 整包 ≤ `64 KiB`、单条 ≤ `16 KiB`、单批 ≤ `64` 条（超限返回 `413` 或 `400`）；
  - 顺序执行：来源桶 → 不验签前置校验（去重、硬/软上限、签名个数、`n`/`prev` 链头与在册 `Kind::Device` 签名者）→ 隔离的全局合计桶（`device_global` 仅限设备条目，恢复密钥条目走独立 `recovery_global` 既不被设备流量挤掉也防匿名伪造打穿 Ed25519）→ 惰性单次克隆并按 `pa-e2e` 共识规则验签与应用 → 坏签名对来源追加权重 `16` 惩罚 → 同步落库 `store.append_roster`（仅 `--net-home` 持久化 `roster_dead`，普通/备 Hub 不写 `roster_dead` 防未认证抢跑锁死同步）→ 原子替换内存快照 → 触发吊销/冻结 `Grant.kick` → `hub.notify` 唤醒 `/hub?mode=roster` 订阅者；
  - 返回 `text/plain; charset=utf-8` 与 `Cache-Control: no-store`：全批通过 `200 ok <applied> <n> <acc_hex>\n`；中途拒收 `200 no <applied> <bad_idx> <n> <acc_hex> <why>\n`（`why` 为 `bad|sig|chain|rule|full|op`）；限流 `429 rate <wait_ms>\n` 并带 `Retry-After`；幂等去重已生效条目。

## 7. `/relay` 中继契约

- 槽位表与墓碑表均以 `(Space, Rid)` 为键（墓碑存进程随机密钥哈希 `hash_one((Space, Rid))`），消除跨空间 `Rid` 碰撞。
- 维持 64 对 / 160 总连接 / 65535 字节单消息 / 68 KiB 写缓冲等 128 MiB 预算上限。
- 成员吊销或冻结触发 `Grant.kick` 时，`/relay` 独立启动 500ms 宽限强杀（`reap`），不拖延至 10 秒转发写超时。

### 7.1 配对与转发

- 查询参数（`pa_hub::relay::state::parse_req`，每个参数取第一个值）：`r` 是 rid（32 位小写 hex），`role` 是 `i` 或 `r`；发起方带 `jh`（64 位小写 hex），响应方带 `j`（32 位小写 hex）。不合规回 400。配对凭据怎么算见 `docs/specs/link-protocol.md` §2.3。
- 同一 `(Space, rid)` 上，发起方和 `SHA-256(j) == jh`（常数时间比较）的响应方配成一对。响应方可以先到，每个 rid 最多 `max_wait_r` 条在等；发起方到达时配最早到、`j` 对得上的那条，其余的收 4403。
- 配上以后 Hub 给两边各发一条文本消息 `{"t":"paired"}`（`pa_hub::relay::PAIRED`，14 字节、不带换行，和 `pa_proto::relay::PAIRED` 同值）。之后只转发二进制消息，不落库：每条最多 `pa_hub::relay::MAX_MSG` = 65535 字节（和 `pa_proto::relay::MAX_MSG` 同值；升级时设成 tungstenite 的上限，读到帧头就拒）。WebSocket 的 ping / pong 不转发、不算数据。每个方向一次只转一条，写完才读下一条。
- 配对过的 rid、发起方在配对前走了的 rid 都留墓碑，墓碑上的 rid 再来一律 4409；只有响应方来过的不留。墓碑留 `tomb`，最多 `pa_hub::relay::MAX_TOMBS` = 65536 个，满了淘汰最老的。

### 7.2 关闭码

Hub 一侧写的是字面量（`pa_hub::relay::Relay::arrive`、`Relay::wait`、`Relay::end_pair_locked`），值和 `pa_proto::relay::close` 的常量一致；44xx 的关闭原因是常量名的小写。

| 码 | 原因 | 什么时候 | 另一边 |
|---|---|---|---|
| 4400（`pa_proto::relay::close::EARLY`） | `early` | 配对前发了数据消息（二进制、文本、超长的都算） | 无 |
| 4403（`BADJ`） | `badj` | 响应方的 `j` 和发起方的 `jh` 对不上 | 无 |
| 4408（`NOPEER`） | `nopeer` | 等不到另一边：发起方等 `init_wait`、响应方等 `resp_wait` | 无 |
| 4409（`BUSY`） | `busy` | rid 在墓碑上；同一 rid 已经有发起方或已经配上；先到的响应方已满 `max_wait_r` | 无 |
| 4410（`PEER`） | `peer` | 配对后另一边断开、发了违规消息或被踢 | 无 |
| 4411（`IDLE`） | `idle` | 配对后两个方向连续 `idle` 没有数据，也没有正在写的转发 | 两边都收到 |
| 4412（`SLOW`） | `slow` | 转发一条消息连续 `write` 没有写进展 | 两边都定成 4412：快的一边收关闭帧，写不进去的一边直接 RST（§7.4） |
| 1003（`pa_hub::relay::Relay::forward` 里的字面量，`pa_proto` 没有对应常量） | `binary only` | 配对后发了文本消息（含不是合法 UTF-8 的） | 4410 |
| 1009（`pa_proto::close::TOO_BIG`） | `message too big` | 配对后一条消息超过 `MAX_MSG` | 4410 |
| 1001（`pa_proto::close::GOING_AWAY`） | `shutdown` | Hub 停机 | 两边都收到 |
| 4401（`pa_proto::auth::CLOSE_AUTH`） | `revoked` / `frozen` | 成员被吊销或名册冻结 | 4410 |

### 7.3 计时器

| 计时 | 常量 | 值 | 说明 |
|---|---|---|---|
| 发起方等响应方 | `pa_hub::relay::Cfg::DEFAULT.init_wait` | 30 秒 | 到点 4408 |
| 响应方等发起方 | `Cfg::DEFAULT.resp_wait` | 10 秒 | 到点 4408 |
| 等待中的 ping 间隔 | `Cfg::DEFAULT.ping` | 5 秒 | 必须短于 `resp_wait`（`pa_hub::budget` 编译期查），半开的连接才发现得了；载荷是 `pa_hub::relay::PING`（`pa`） |
| 写一个 ping 的超时 | `Cfg::DEFAULT.ping_write` | 5 秒 | 等于 `ping`（编译期查） |
| 配对后空闲 | `Cfg::DEFAULT.idle` | 120 秒 | 到点 4411 |
| 转发一条消息的写超时 | `Cfg::DEFAULT.write` | 10 秒 | 按写进展算，到点 4412 |
| 墓碑保留 | `Cfg::DEFAULT.tomb` | 600 秒 | |
| 踢人宽限 | `pa_hub::member::KICK_GRACE` | 500 毫秒 | 到点硬断 |
| 等对方回关闭帧 | `pa_hub::ws::CLOSE_WAIT` | 5 秒 | 之后断开 |
| 写关闭帧 | `pa_hub::ws::WRITE_TIMEOUT` | 10 秒 | 连续这么久没有写进展就 RST |

名额（`pa_hub::relay::Relay::admit` 在升级之前查，超了回 503 `busy`；PAR2 成员按 FPR 的份额满了回 `busy fpr`）：

| 名额 | 常量 | 值 |
|---|---|---|
| 有发起方的 rid（等待中或已配对） | `Cfg::DEFAULT.max_pairs` | 64 |
| Relay 连接总数（从放行到连接任务结束） | `Cfg::DEFAULT.max_conns` | 160 |
| 每个来源还没配对的连接 | `Cfg::DEFAULT.max_per_src` | 32 |
| 开了成员认证时，只持令牌的连接 / 对数合计 | `Cfg::DEFAULT.token_conns` / `token_pairs`（`--relay-token-conns`、`--relay-token-pairs` 可调） | 40 / 16 |
| 每个成员的连接 / 没配对的 / 对数 | `Cfg::DEFAULT.fpr_conns` / `fpr_wait` / `fpr_pairs` | 16 / 8 / 8 |

每个 rid 先到的响应方最多 `Cfg::DEFAULT.max_wait_r` = 4 条：这个不在升级之前查，是升级以后在 `Relay::arrive` 里查，超了 4409（§7.2）。

### 7.4 写超时与半开

- 写超时一律按进度算（`pa_hub::ws::stall`）：连续这么久内核没收下、对方也没确认任何字节才算超时。对方还在读，再慢也不断；一个字节都不读的，到点就断。
- 转发写超时：两边都定成 4412；写不进去的那一边连关闭帧也写不出去，所以不写关闭帧、直接 RST，另一边照常收 4412 关闭帧。配对消息写超时也按 4412 处理，写不进去的是自己这一边。
- 等待中的半开：上一个 ping 发出后一个 `ping` 间隔内没等到 pong、ping 在 `ping_write` 内写不出去、或者等待到点时 ping 还没写出去，都当半开：不发关闭帧，直接 RST。ping 写出去了、只是 pong 还没回的，到点照常 4408。
- 关闭帧本身连续 `WRITE_TIMEOUT` 写不出去：直接 RST，不进 lingering close。对方先发了关闭帧、我们的回复写不出去时也一样。
- 理由：写不进去说明对方不读或者已经不在了，关闭帧排在没写完的数据后面也发不出去；干等一个写超时只会让这条连接白占名额。
- `/hub` 同理：推送、控制帧、信令写超时直接 RST（关闭握手已经开始的除外）。

## 8. TURN 安全加固契约

- **凭据与用户名**：支持 `<exp>:<net_id>.<fpr>`（81 字节）与兼容格式；`MAX_MEMBER = 96`（`MAX_USER = 117`）；默认凭据最大 TTL 收紧至 `MAX_TTL = 600s`（10 分钟）。
- **生存期上界**：`Allocate` 与 `Refresh` 授予的分配到期时刻恒满足 `al.expires <= al.exp`，永不超出凭据到期时间。
- **四方法同步直查名册**：`Allocate`、`Refresh`、`CreatePermission`、`ChannelBind` 的快路径与慢路径均同步直查 `member::Auth` 只读内存快照（允许在册、未吊销、未冻结的 `Kind::Device` 与 `Kind::Node`，全路径拒绝 `Kind::Web`）：
  - 吊销/冻结/`Kind::Web`/不在册：立即返回 `403`（带 `MESSAGE-INTEGRITY`），同步删除已有分配并在 TCP 上发出 `Out::CloseTcp`；中继 UDP 端口按下面「中继端口的释放」异步关闭；
  - 名册未就绪或短暂读库异常：返回 `500`，不误删已有分配。
- **主动踢人**：监听 `Grant.kick`，触发时立即调用 `kick_member` 同步删除分配并断开 TURN/TCP 连接，中继端口按下一条异步释放。
- **中继端口的释放**：删分配时同步把端口交还空闲表、并取消这个端口的中继收包任务，但**套接字是异步关的**——它随这个任务退出时关闭（通常毫秒级）。所以端口回到空闲表和内核真正释放它之间有一小段窗口：这期间它又被新分配选中时，开端口会失败，只记一次 `PortBusy` 并随机换一个端口重试（最多 `OPEN_TRIES` 个），只有空闲端口几乎用完时 `Allocate` 才会失败。
- **中继 UDP 收包保护**：在权限 IP 快照过滤未授权来源后，对未授权洪泛施加独立无锁 `RecvGate` 节流与每 64 包协作式 `yield_now()`，防止无权限小包占满单核。
- **对端地址黑名单**（`pa_hub::turn::peer::Policy`）：持凭据的人能让中继往任意地址发 UDP，所以要拦住借中继打这台机器自己（回环、本机别的服务）、它所在的内网、云厂商的元数据地址、同机的容器网段，以及拿中继做组播或广播。
  - 当前只中继 IPv4。IPv6 对端一律拒：IPv4-mapped `::ffff:0:0/96`、NAT64 `64:ff9b::/96` 和 `64:ff9b:1::/48`、6to4 `2002::/16`、Teredo `2001::/32`（判断写在 `pa_hub::turn::peer::v6` 里）按「伪装的 IPv4」拒，不还原成 IPv4 再查，以后开 IPv6 时也不会漏。`CreatePermission` / `ChannelBind` 碰到这几种回 403、碰到其余 IPv6 回 443；收发包时碰到被拒的地址直接丢掉、只计数。
  - IPv4 拒以下网段（`pa_hub::turn::peer::v4` 里的 `NETS` 表）：`0.0.0.0/8`、`127.0.0.0/8`、`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`100.64.0.0/10`、`169.254.0.0/16`、`192.0.0.0/24`、`192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24`、`198.18.0.0/15`、`192.88.99.0/24`、`224.0.0.0/4`、`240.0.0.0/4`（含 `255.255.255.255`）；查端口时（`pa_hub::turn::peer::Policy::addr`）端口 0 也拒。
  - 本机公网 IP（`--turn-public-ip`）最先单独看，不管它在不在上面的网段里：端口必须在中继端口段里，而且当前有未到期的分配正用着这个端口（两端都走中继时，对端就是另一个分配的中继地址）；不然按 `self_port` 拒。理由：中继端口段以外是本机别的服务，段里没分出去的端口可能落在本机别的套接字上。
  - 什么时候查什么（`pa_hub::turn::server::Server::peer_of` 的 `with_port` 参数）：`CreatePermission` 只看 IP（`Policy::ip`），请求里的端口不查；`ChannelBind` 绑的是 IP 加端口，当场按 IP 加端口查（`Server::check_peer_addr`：端口 0、本机公网 IP 的端口规则都在内），过了才顺带建这个 IP 的权限。每次收发包再按 IP 加端口查一遍；只经 `CreatePermission` 建的权限，端口 0 和本机公网 IP 的端口规则要到那时才查。
- **和 RFC 不一致的地方**：TURN 端口上的 Binding 请求、`--stun-listen` 的 Binding 应答都不看不认识的属性，包括必须理解的那类，照常回地址、不回 420（RFC 8489 §6.3.1 要回 420）。地址就是客户端自己的来源，照回无害；丢掉反而让带了这类属性的客户端白等超时。
- **错误码出处**：TURN 的错误码都是 `pa_hub::turn::server::Server` 方法里的字面量：
  - `authenticate`：缺 `USERNAME`、`REALM`、`NONCE` 回 400；没有 `MESSAGE-INTEGRITY` 回 401；NONCE 不对或过期回 438。凭据、realm 或完整性校验不过时经 `reply_failed` 回 401。
  - `request`：成员被吊销、冻结、不在册或是 `web` 回 403，名册没就绪回 500（见上面「四方法同步直查名册」）；带了不认识的必须理解属性回 420（认得的属性见 `pa_hub::turn::rate::KNOWN`）；`Allocate` 以外的请求碰上同一个五元组里别的成员的分配回 441。
  - `requested_lifetime`：`LIFETIME` 长度不对回 400。
  - `allocate`：已有分配且不是同一请求的重发回 437；400、440、442、486、508 见下面「已知限制」；凭据已经到期回 401。
  - `refresh`：没有分配回 437；`REQUESTED-ADDRESS-FAMILY` 不是 IPv4 回 443、格式不对回 400；凭据已经到期时删掉分配并回 401。
  - `peer_of`：`XOR-PEER-ADDRESS` 解不开回 400；对端被拒回 403，普通 IPv6 回 443。
  - `create_permission`、`channel_bind`：没有分配回 437；缺属性、通道号不在范围、通道号和对端对不上回 400；权限或通道满了回 508。
- **已知限制**：
  - 格式不对的报文静默丢掉，不回错误（`pa_hub::turn::msg` 的解析规则）：回错误就是给伪造来源的包做放大。
  - 分配的生存期：请求的比默认生存期 `pa_hub::turn::server::DEFAULT_LIFETIME` = 600 秒短的按 600 秒给，比上限长的按上限给，再截到凭据到期时刻（上面的「生存期上界」；`Server::grant_capped`）。所以实际给的可以短于 600 秒。
  - 只有 IPv4：`--turn-listen` 只收 IPv4 地址，中继地址只有 IPv4。`Allocate` 的 `REQUESTED-ADDRESS-FAMILY` 不是 IPv4 回 440，`Refresh` 的回 443；`ADDITIONAL-ADDRESS-FAMILY` 单带时被忽略，照常只分 IPv4，回应里不说明；和 `REQUESTED-ADDRESS-FAMILY` 一起带回 400。
  - 中继只走 UDP：`REQUESTED-TRANSPORT` 不是 UDP（协议号 17，`allocate` 里的字面量）回 442。客户端到 TURN 走 UDP 或 TCP，没有 TLS / DTLS；TCP 连接合计 `pa_hub::turn::TCP_MAX` = 16 条、每个来源 `TCP_PER_SRC` = 4 条，空闲超时已认证 `pa_hub::turn::server::TCP_IDLE` = 30 秒、未认证 `TCP_UNAUTH_IDLE` = 5 秒。
  - 不支持 `EVEN-PORT`、`RESERVATION-TOKEN`：单带回 508；`RESERVATION-TOKEN` 和 `EVEN-PORT` 或地址族属性一起带回 400。
  - 不支持 DF：`Allocate` 带 `DONT-FRAGMENT` 按不认识的必须理解属性回 420；`Send` indication 带它的丢掉。
  - 只认 `MESSAGE-INTEGRITY`（HMAC-SHA1），不认 `MESSAGE-INTEGRITY-SHA256`：Hub 的 NONCE 不带「安全特性」前缀，照 RFC 8489 §9.2.3.1 客户端就只用 SHA1。
  - 一包应用数据最多 `pa_hub::turn::msg::MAX_DATA` = 1500 字节，一个报文最多 `pa_hub::turn::msg::MAX_MSG` = 2048 字节，超了丢掉（TCP 上断开）。
  - 名额：每个成员 `pa_hub::turn::USER_QUOTA` = 20 个分配，全局 `TOTAL_QUOTA` = 60 个（`--turn-total-quota` 最多 `MAX_ALLOCS` = 64，也不超过中继端口数）；每个分配最多 `pa_hub::turn::server::MAX_PERMS` = 32 个权限、`MAX_CHANS` = 32 个通道；成员的分配满了回 486；全局满了、或者没有空闲的中继端口回 508。中继端口段（`--turn-relay-ports`）要在 1024 到 65535 之间（1024 是 `pa_hub::turn::parse_ports` 里的字面量，65535 是端口号的上限），最多 `pa_hub::turn::MAX_PORT_RANGE` = 1024 个端口；不合规是启动时的配置错误，进程起不来，不是运行时的错误码。
  - 带宽：每个分配每个方向 `MAX_BPS`、每个成员 `USER_BPS` 各 625000 字节/秒，全局 `BPS_CAPACITY` = 1250000 字节/秒；超了的包丢掉。
  - 生存期：权限 `PERM_LIFETIME` = 300 秒，通道 `CHAN_LIFETIME` = 600 秒，分配最长 `pa_hub::turn::MAX_LIFETIME` = 3600 秒（`--turn-max-lifetime` 可在 `DEFAULT_LIFETIME` 到 86400 秒之间调，86400 是 `TurnArgs::config` 里的字面量），NONCE 有效期 `pa_hub::turn::auth::NONCE_LIFE` = 600 秒。

## 9. SQLite Schema v3 与并发安全公理

- `store.rs` `SCHEMA_VERSION` 由 `2` 升级为 `3`：启动时在事务内以幂等 O(1) DDL 新增 `roster_dead(net TEXT NOT NULL, hash BLOB NOT NULL, PRIMARY KEY (net, hash)) WITHOUT ROWID` 表并推进 `PRAGMA user_version = 3`，不重写历史 `msgs` / `convs` / `senders` 表。
- 所有安全、配额与核心状态锁采用 fail-closed 策略（禁止 `.into_inner()` 吞掉 poison 错误）；`pa-hub` 不直接依赖 `pa-client` / `pa-link` / `pa-gate`，不存在 Hub-to-Hub 自动通道。
- **库**：`rusqlite`，开 `bundled` 特性（根 `Cargo.toml` 的 `[workspace.dependencies]`）：SQLite 编进二进制，不用系统的 libsqlite3，版本跟着 `rusqlite` 走。表结构用到 `WITHOUT ROWID` 表和 upsert（`INSERT … ON CONFLICT … DO UPDATE`）；用别的工具打开 `hub.db` 时，它的 SQLite 要支持这两样和 WAL。
- **打开时的设置**（`pa_hub::store::open_conn`，按这个顺序）：`journal_mode = WAL`（设不成就报错、不启动）、`synchronous = FULL`、`busy_timeout` 5000 毫秒（函数里的字面量）、`foreign_keys = ON`、`cache_size = -CACHE_KIB`（`pa_hub::store::CACHE_KIB` = 1024，即页缓存 1 MiB）。WAL 加 `FULL` 保证 `ack` 发出前消息已经落盘（§4.3）。
- **版本与迁移**（读 `PRAGMA user_version`，目标是 `pa_hub::store::SCHEMA_VERSION` = 3）：
  - 没有 `msgs` 表（新库）：在一个 IMMEDIATE 事务里建全部的表、置 `user_version = 3`；
  - `user_version = 2`：在一个 IMMEDIATE 事务里只加 `roster_dead` 表、升到 3，不改已有的表；
  - `user_version = 3`：照常打开，`roster_dead` 不在就补建（幂等）；
  - 其余（有 `msgs` 表但版本是别的值，包括 0、1 和比 3 新的）：拒绝打开，要换新库或手动迁移。没有降级路径。
- **表**：`msgs`（主键 `(conv, seq)`，唯一索引 `(sender, cseq)` 和 `(sender, mid)`）、`convs`（`conv` → `last_seq`）、`senders`（`sender` → `last_cseq`）、`roster_dead`，都是 `WITHOUT ROWID`。`sender` 列的写法见 §4.3（令牌空间是裸 `cid`，PAR2 是 `<net_id>/<cid>`），所以老库不用改写。`msgs.hash` 存 SHA-256(`conv` ‖ 0x00 ‖ `body`)，判重复用（§4.3）。代码里没有删消息的路径。
- **单连接**：进程只开一条 SQLite 连接，放在单独的线程里，读写都经它排队。落消息（`append`、`append_roster`）和建表、迁移的事务用 `BEGIN IMMEDIATE`：一开始就拿写锁，同一个库的写锁被别的进程占着时按 `busy_timeout` 等，不会读完再升级写锁时直接报忙。
- **停机**：`pa_hub::store::Store::close` 关库时 SQLite 做 checkpoint、删掉 `-wal` 和 `-shm`，只剩 `hub.db`。进程没走到关库就退出时数据不丢，但还在 `-wal` 里，这时只拷 `hub.db` 做备份会丢消息。

## 10. 探测连接 `kind:"probe"`

- `hello` 的 `kind` 正好是 `"probe"`（被截断的不算）的是探测连接：客户端单独建一条短连接测一条路径（落点和往返时延），不收发消息。
- `hello` 照常校验：`cid` 不合法 1008 `bad hello`，成员认证过的 cid 对不上 4401 `cid`，Hub 正在停机 1001 `hub shutting down`；`mode=roster` 连接发探测 `hello` 以 1008 `roster only` 断开。`hello.subs` 直接丢掉，不做订阅权限检查。
- Hub 只回一个精简的 `welcome`：`{t:"welcome", sid, colo, path, proto:1}`，不带 `last_cseq`、`heads`、`caps`、`chal`。之后只对 `ping` 回 `pong`（不带 `chal`），别的合法帧忽略；JSON 解不开 1007 `bad json`，一条消息超过 `pa_hub::mailbox::READ_LIMIT` 1009。
- 不订阅、不推送、不登记在线、不收信令，也不算进 `who`。
- 读超时是 `pa_hub::mailbox::Hub::probe` 里的字面量 30 秒，不看 `hb_ms`；到点直接断开（RST）。
- 名额照算：升级之前还不知道它是探测，所以和正式连接一样占 `--max-conns` 和令牌 / 成员的份额（§2 第 8 步）。
- 停机时不发 1001，直接断开（已经开始发的关闭帧照样刷出去）。成员认证过的探测连接被吊销或冻结时照样 4401。
- 客户端（`pa-client` 的 `conn::probe`）：发探测 `hello`，等 `welcome` 拿落点，连发几个 `ping`，然后以 1000（`pa_proto::close::NORMAL`）关闭。

## 11. 内存预算

`pa_hub::budget` 按 128 MiB 的 cgroup 内存上限做预算。这个总额只写在模块文档里，代码里没有对应的常量，也没有断言各项相加不超过它；代码断言的是下表的逐项上界。下表就是断言消息里「先重算内存预算」指的那张表：改大任何一项，先改这里、重算，再改代码。

一条连接常驻的主要是 tungstenite 的读写缓冲：读缓冲从 `pa_hub::ws::READ_BUF` = 4 KiB 起，长到见过的最大一条上行消息；写缓冲按倍数增长，帧大小不一时会到见过的最大一帧下行的两倍左右。两者只涨不缩。下表里写缓冲的上界（`WRITE_LIMIT` 这类）限的是排队没写出去的字节数，不是缓冲分配到的容量。另加内核的收发缓冲。

| 项 | 常量 | 上界 | 编译期检查 |
|---|---|---|---|
| 普通 `/hub` 连接数 | `pa_hub::budget::MAX_CONNS` | 64 条 | `pa_hub::budget` |
| `/hub` 每条连接的读缓冲 | `pa_hub::mailbox::READ_LIMIT` | 91477 字节 | `pa_hub::budget`：不超过 90 KiB |
| `/hub` 每条连接的写缓冲 | `pa_hub::mailbox::WRITE_LIMIT` | 96 KiB | `pa_hub::budget` |
| `/hub` 推送任务手上的一批 | `pa_hub::mailbox::BATCH_BYTES`（`BATCH_MSGS` = 100 条） | 每条连接 64 KiB | `pa_hub::mailbox` |
| 全部信令队列合计 | `pa_hub::mailbox::SIG_BYTES`；每个队列 `pa_hub::link::SIG_QUEUE` 帧 | 4 MiB；64 帧 | `pa_hub::budget` |
| 信令分类额度 | `pa_hub::member::TOKEN_SIG_BYTES` + `pa_hub::member::FPR_SIG_BYTES` | 1 MiB + 1 MiB，不超过 `SIG_BYTES` | `pa_hub::budget` |
| `mode=roster` 池 | `pa_hub::budget::ROSTER_SLOTS` × `pa_proto::auth::ROSTER_WRITE_LIMIT`（读上限 `pa_proto::auth::READ_LIMIT` = 4 KiB） | 32 × 32 KiB，写缓冲合计不超过 1 MiB | `pa_hub::budget` |
| `POST /hub/roster` 请求体 | `pa_hub::budget::ROSTER_POST_CONCURRENCY` × `ROSTER_BATCH_BYTES` | 4 × 64 KiB | `pa_hub::budget` |
| PAR2 入口来源桶、名册 HTTP 来源桶 | `pa_hub::budget::PAR2_T1_SOURCES` = 1024、`PAR2_T2_SOURCES` = 2048、`ROSTER_HTTP_SOURCES` = 1024（GET、POST 各一张），按 `sampled_table_bytes` 估算 | 合计不超过 1 MiB | `pa_hub::budget` |
| 成员认证 | `pa_hub::member::MAX_ENTRIES` = 1024 条（PAR1 名册）、`MAX_USED` = 4096 条（每个挑战周期的重放记录）；读名册一页 `PAGE` = 100 条、`PAGE_BYTES` = 256 KiB | | `pa_hub::budget`、`pa_hub::member` |
| Relay 连接 | `pa_hub::relay::Cfg::DEFAULT.max_conns` 条；每条读上限 `pa_hub::relay::MAX_MSG`、写缓冲 `pa_hub::relay::WRITE_LIMIT` | 160 条；65535 字节、68 KiB | `pa_hub::budget` |
| Relay 墓碑 | `pa_hub::relay::MAX_TOMBS` = 65536 个，按 `tomb_bytes` 算（存 rid 的 64 位带密钥哈希，到期时刻按 `TOMB_TICK_MS` = 100 毫秒的刻度存） | 不超过 2.5 MiB | `pa_hub::relay::state` |
| 未升级的 HTTP 连接 | 每条读缓冲 `pa_hub::budget::MAX_HTTP_BUF` = 16 KiB；直连口 TLS 待发密文 `TLS_SEND_BUF` = 16 KiB；排队数 `LOCAL.pending` = 1024、`PUBLIC.pending` = 64（每来源 16）、`ACME.pending` = 32（每来源 8）、`ADMIN.pending` = 8 | | `pa_hub::budget` |
| lingering close 池 | `pa_hub::linger::AUTHED_SLOTS` = 52，加 `pa_hub::budget::LOCAL`、`PUBLIC`、`ACME` 各自的 `linger` = 4；管理口（`--admin-listen`）另有单独的 `pa_hub::budget::ADMIN.linger` = 2 | 主入口合计不超过 64 条（断言只管这四项）；开了管理口再加 2 条，共 66 条（`ADMIN.linger` 单独断言不超过 4） | `pa_hub::budget` |
| 内核 socket 缓冲 | `pa_hub::sock::SOCK_BUF`（`SO_SNDBUF`、`SO_RCVBUF`） | 每条连接各 32 KiB；macOS 上只有发送缓冲是这个数，接收缓冲由系统定，不受 `SOCK_BUF` 限制 | `pa_hub::budget` |
| SQLite 页缓存 | `pa_hub::store::CACHE_KIB` | 1 MiB | `pa_hub::budget` |
| `/hub/stats` 报表 | `pa_hub::budget::REPORTS_AT_ONCE` = 1 个在途请求，每页 `pa_hub::store::PAGE_ROWS` = 256 行 | | `pa_hub::budget` |
| STUN 来源表（每个地址族一张） | `pa_hub::stun::MAX_SOURCES` = 3584，按 `TABLE_CAP` = 2 × `MAX_SOURCES` 一次分配好、以后不再分配，按 `table_bytes` 算 | 每张不超过 265 KiB | `pa_hub::stun` |
| STUN IPv6 `/48` 表 | `pa_hub::stun::MAX_NET48` = 3584，按 `NET48_TABLE_CAP` = 2 × `MAX_NET48` 一次分配好，按 `net48_table_bytes` 算 | 不超过 201 KiB | `pa_hub::stun` |
| STUN 收发缓冲 | `pa_hub::stun::SOCK_BUF` | 每个监听各 32 KiB | `pa_hub::stun` |
| TURN 内核缓冲（给了 `--turn-listen` 才有） | `pa_hub::turn::KERNEL_BYTES` = `MAX_ALLOCS × 2 × (RELAY_RCVBUF + RELAY_SNDBUF) + MAX_LISTEN × 2 × 2 × LISTEN_BUF + TCP_MAX × 2 × 2 × SOCK_BUF` | 不超过 9 MiB | `pa_hub::turn` |
| TURN 用户态（给了 `--turn-listen` 才有） | `pa_hub::turn::USER_BYTES`，其中堆上的表 `HEAP_BOUND` = 512 KiB（未认证限速表不超过它的一半） | 不超过 2 MiB | `pa_hub::turn` |

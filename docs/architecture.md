# pamesh 架构说明

这份文档讲各个 crate 怎么分层、信令和数据怎么走、成员怎么连到 Hub。线上格式、状态机、安全公理与本机 UDS 接口契约以
[`docs/specs/`](specs/)（含 [本机 UDS 接口规范](specs/local-api.md)）为准，安装配置与本机接口说明见 [`docs/install.md`](install.md)，五种接入拓扑见 [`docs/access.md`](access.md)；规范与文档不一致时以规范为准。

## 1. crate 分层

依赖只能往下指（`scripts/check-arch.py` 机检，规则见 `AGENTS.md`「分层护栏」）。

| 层 | crate | 做什么 | 依赖的仓库内 crate（生产） |
|---|---|---|---|
| 0 | `pa-proto` | 线格式与共享常量：标识、Hub 帧、有界解码、成员认证、Relay 凭据、STUN 编解码、默认 STUN 列表 | 无 |
| 0.5 | `pa-netenv` | 网卡枚举、路由表与路由事件、候选地址过滤 | 无 |
| 0.5 | `pa-fs-sec` | Unix 文件安全原语：`0700` 目录、`O_NOFOLLOW` 读 `0600` 文件、原子落盘 | 无 |
| 0.5 | `pa-updater` | 签名自升级：Ed25519 签名清单、防降级、原子替换 | `pa-fs-sec`、`pa-proto`、`pa-netenv` |
| 1 | `pa-e2e` | 身份、签名名册（PAR1 / PAR2）、配对、信封、共享名册与身份会话；纯库，不碰网络 | `pa-proto`、`pa-fs-sec` |
| 2 | `pa-link` | 成员之间的会话：Noise 握手绑定名册、多路通道、多路由切换、直连升级 | `pa-proto`、`pa-netenv` |
| 2 | `pa-client` | 连 Hub 的客户端：多路径择优、心跳、信箱、只读名册连接、Relay 拨号 | `pa-proto` |
| 2 | `pa-hub` | Hub 服务端：信箱（SQLite）、信令转发、Relay、成员认证、STUN，可选 TURN | `pa-proto`、`pa-e2e`、`pa-fs-sec`、`pa-updater`（`auto-upgrade` 特性） |
| 3 | `pa-gate` | 应用安全网关：独占 `pa-link`，把 `pa-client` 和 `pa-e2e` 接到 `pa-link` 上，按策略默认拒 | `pa-proto`、`pa-e2e`、`pa-link`、`pa-client`、`pa-netenv` |
| 3.5 | `pamesh-runtime` | 可嵌入的成员组网运行时：Hub 长连接、名册热追平与 fail-closed 健康看守 | `pa-gate`、`pa-client`、`pa-e2e`、`pa-fs-sec`、`pa-proto` |
| 产品 | `pamesh` | 单一二进制：节点守护进程、隔离 `hub-worker`、本机 UDS 接口、名册管理 CLI、`cert`、`config`、`netcheck` | `pamesh-runtime`、`pa-gate`、`pa-client`、`pa-e2e`、`pa-fs-sec`、`pa-netenv`、`pa-proto`、`pa-updater`、`pa-hub`（可选 `hub` 特性） |
| 工具 | `linkprobe` | 真网络验收和诊断，不发布 | `pa-gate`、`pa-link`、`pa-client`、`pa-e2e`、`pa-netenv` |

几条硬规定：

- Layer 2 的三个引擎互不依赖。`pa-link` 不认识 Hub 协议，只认自己定义的 trait（`Roster`、`Signaling`、`RelayConn` 等）；
  `pa-client` 不认识 Link；`pa-hub` 不依赖 `pa-client`、`pa-link`、`pa-gate`，Hub 之间不建任何连接。
- 只有 `pa-gate` 和 `linkprobe` 能直接依赖 `pa-link`。上层应用（如 `pamesh` 及其守护进程与命令行）一律经 `pa-gate`，`pa-gate` 的公开签名里
  不出现、也不重导出 `pa_link` 的类型。
- `pa-interop-tests` 是独立 workspace（和 webrtc-rs 等的 STUN/TURN 互通测试），只许依赖 `pa-hub`、`pa-link`、`pa-proto`，
  不进默认 CI。

## 2. 信令和中转：`pa-hub`

Hub 是自建的服务端，做这几件事（契约见 `docs/specs/hub-protocol.md`）：

- **信箱**（`GET /hub`，WebSocket）：按会话存消息、分配序号、按游标补发，存储是 SQLite。名册本身也是一个会话，存在这张网的
  名册 home Hub 上。
- **在线和信令**：`who` 列出同一空间里在线的连接；`sig` 把一条信令推给对方在线的连接，不落库。Link 建立会话的邀约就走这里。
- **Relay**（`GET /relay`）：按一次性的 `rid` 把两条 WebSocket 配成一对，之后只原样转发二进制消息、不落库。打洞失败时会话就
  留在这上面。
- **名册写入口**（`/hub/roster?net=`）：PAR2 模式下读名册头、提交新条目，Hub 按 `pa-e2e` 的共识规则验签后才收。
- **STUN**（`--stun-listen`，UDP）和可选的 **TURN**：给成员拿公网地址、做中继候选。
- **运维口**（`--admin-listen`，只许回环）：统计、版本、触发签名升级。

Hub 看不到消息和 Link 的内容，看得到元数据；它能拒绝服务、拖延名册的传播，但伪造不了名册条目。完整的信任模型见 README
「信任模型和已知限制」，时间窗口见 `docs/specs/e2e.md` §4.1。

## 3. 数据面：`pa-link`

`pa-link` 管两个成员之间的一条会话（契约见 `docs/specs/link-protocol.md`）：

- **握手**：Noise IK，双方的静态公钥必须等于名册里各自的 `KexPub`，名册状态不对（落后、失联、冻结、吊销）就拒；
- **会话**：一条会话里多路复用字节流通道，有序号、确认、重传、流控、空闲回收；
- **路由**：同一条会话可以挂几条路由，按存活和延迟选，断了换另一条。承载有三种：同进程的本机管道、经 Hub 的 Relay、UDP 上的
  QUIC 直连；
- **直连升级**：会话建好以后，主控方在会话里发 `cand` 交换候选地址（本机地址、STUN 拿到的公网映射 `srflx`），两边打洞，
  通了就拨 QUIC，延迟够好才把会话切过去。

## 4. 把两者接起来：`pa-client` 和 `pa-gate`

`pa-client` 是 Hub 的客户端：一台 Hub 一个 `Client`，同时探测几条路径（比如域名和固定 IP）、连最好的那条、保持心跳、断了
重连；上面跑信箱协议（落盘出箱、按游标续收、系统会话优先）、只读名册连接（`/hub?mode=roster`）和 Relay 拨号。
`ClientSupervisor` 按名册里的 Hub 清单起停各台 Hub 的 `Client`。

`pa-gate` 是上层唯一的入口，一张网一个 `Gate`，独占这张网的 `pa-link`。它内部的桥接层把三样东西接到 `pa-link` 的 trait 上：

- `pa-e2e` 的共享名册（`SharedRoster`）当 `Roster`，每个本地身份（`MemberSession`）当本端身份；
- `pa-client` 的信箱连接当 `Signaling`（`who`、`sig`），一台 Hub 一个，不聚合；
- `pa-client` 的 Relay 拨号当 Relay 承载。

再加上策略：按（网，本地身份，方向，服务，对端）判，默认拒，策略、名册新鲜度、幂等依次检查（`docs/specs/gate-policy.md`）。

一次会话从无到有，大致是这样：

1. A 调 `Gate::open` 开一个服务，`pa-gate` 先判策略，再交给 `pa-link` 拨号；
2. `pa-link` 用 `who` 找 A、B 都连着的 Hub，生成一次性的 `rid` 和配对凭据，先带 `jh` 连上这台 Hub 的 `/relay`，再经信箱的
   `sig` 把邀约（带 `mac`）发给 B；
3. B 的 `pa-link` 核对 `mac` 和名册状态，带 `j` 连同一台 Hub 的 `/relay`，Hub 核对 `SHA-256(j) == jh` 后把两边配对；
4. 两边在 Relay 上做 Noise 握手，会话建立，服务通道打开，B 一侧再由 `pa-gate` 判一次入站策略；
5. 之后按第 3 节的直连升级尝试换到 QUIC 直连，打不通就一直走 Relay。

## 5. 成员怎么到达 Hub

### 5.1 Hub 一侧的两个入口

- `--listen`：明文 HTTP/WebSocket，**只许字面量回环地址**（默认 `127.0.0.1:18700`），给本机、SSH 隧道或本机反向代理用；
- `--direct-listen`：TLS 入口（比如 `[::]:8443`），证书二选一：`--acme-host <域名>`（Let's Encrypt HTTP-01，要能从外面
  连到 `--acme-http`，默认 `[::]:80`；证书缓存在 `--acme-cache`），或者 `--tls-cert-file` + `--tls-key-file`（PEM，可以是 CA
  签的，也可以是自签的；收到 `SIGHUP` 或文件变了会重新加载）。

接入令牌用 `--token-file`（v0.0.1 的 Hub 沿用令牌模式，见 README「信任模型和已知限制」）。

### 5.2 成员一侧怎么填

现在直接用 `pa-client`：每条候选路径是一个 `pa_client::Path`（`ws://` 或 `wss://` 的 URL，可以用 `Path::parse` 写成
`名字=wss://主机/hub@IP`，`@` 后面的 IP 固定 TCP 连接的地址，TLS 的 SNI 和 `Host` 仍用 URL 里的主机名），令牌是
`pa_client::Token`，证书钉用 `ConnConfig::with_spki_pins`（多台 Hub 时填 `HubSpec::spki_pins`）。规定：

- 令牌和成员凭据只能走 `wss://`，或者 URL 主机是回环 IP 字面量（`127.0.0.0/8`、`[::1]`，不认 `localhost`）的 `ws://`；
  其余明文 `ws://` 一律拒绝带凭据；
- 不配钉时只信内置的 webpki 根证书（`webpki-roots`），拒绝自签证书；配了钉时只比对叶证书 `SubjectPublicKeyInfo` 的 SHA-256（常数时间，
  可以同时配几个用来换证书），不再看证书上的名字；
- 名册里的 Hub 记录（`hubs` 条目，`docs/specs/e2e.md` §2.2）只收 `wss://` 地址，可以带最多 8 个钉；回环和 SSH 隧道这类
  `ws://` 地址只能写在本机配置里。

`pamesh daemon` 从本机 TOML 配置和名册 `HubRecord` 读取这些参数并完成接入（见 [`docs/install.md`](install.md) 与 [`docs/access.md`](access.md)）；名册管理由 `pamesh` CLI 使用 `<state_dir>/device`，与守护进程使用的 `<state_dir>/node` 物理分目录隔离。同时开启 `member` 与 `hub` 角色时，由守护进程以清环境变量的独立 `pamesh hub-worker` 子进程运行 Hub，严禁同进程持有私钥与公网 Hub 监听，也不会让 Hub 数据目录与身份目录重叠。

### 5.3 五种接法

| 接法 | Hub 怎么开 | 成员连哪里 | 适合 |
|---|---|---|---|
| 域名 + TLS | `--direct-listen [::]:8443 --acme-host hub.example.com`，或配 CA 签的 `--tls-cert-file` / `--tls-key-file` | `wss://hub.example.com:8443/hub`，不配钉 | 有域名的公网服务器 |
| IP + 自签证书 + 钉 | `--direct-listen [::]:8443 --tls-cert-file … --tls-key-file …`，证书自签 | `wss://203.0.113.10:8443/hub` 加钉 | 没有域名、只有公网 IP |
| 本机回环 | 默认的 `--listen 127.0.0.1:18700` | `ws://127.0.0.1:18700/hub` | 成员和 Hub 在同一台机器 |
| 自己跑 `ssh -L` | 同上，只开回环 | 先跑 `ssh -N -L 18700:127.0.0.1:18700 <用户>@<Hub 主机>`，再连 `ws://127.0.0.1:18700/hub` | 能 SSH 到 Hub、不想对外开端口 |
| overlay + 钉 | `--direct-listen` 绑在 overlay 网络（WireGuard、Tailscale 等）的地址上，证书自签 | `wss://<overlay 地址>:8443/hub` 加钉 | 设备已经在同一个 overlay 里 |

几点说明：

- **钉怎么算**：叶证书 DER 编码的 `SubjectPublicKeyInfo` 的 SHA-256。库里有 `pa_client::cert_spki_sha256`；也可以用
  `openssl x509 -in cert.pem -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256`。
- **IP 直接写进 URL**：钉的校验不看名字，所以 `wss://<IP>` 能用；测试里覆盖的是「主机名 + `@IP` 固定地址 + 钉」这种写法，
  两者在客户端走同一个校验器。
- **SSH 隧道**：隧道进程由你自己维护，pamesh 不管它的启停；隧道断了，客户端按正常的断线重连处理。Hub 的 STUN（UDP）不经
  TCP 隧道，这种接法下成员用不上 Hub 自带的 STUN。
- **overlay**：overlay 里也要走 `wss://` 加钉，客户端不许在非回环的明文 `ws://` 上带凭据。设备之间的 Link 直连不走 overlay
  的地址（README 的已知限制）。
- **反向代理、Cloudflare Tunnel**：Hub 只开 `--listen` 回环口，由本机的 `cloudflared` 或反向代理对外提供 `wss://`；成员按
  「域名 + TLS」那一行连。带 `Cf-Ray`、`X-Forwarded-Proto: https` 这类头进来的请求，Hub 当作安全入口，拒绝 `http://` 的
  `Origin`（`docs/specs/hub-protocol.md` §2 第 3 步）。

# pamesh

[中文](#中文) | [English](#english)

## 中文

pamesh 是一套给自己的设备组网用的网络层：几台机器（电脑、服务器、手机上的客户端）凭一份签名名册互相认识，经一台或几台
自建的 Hub 交换信令和离线消息，能打洞时走 QUIC 直连，打不通时经 Hub 中继，所有内容端到端加密，Hub 看不到明文。

> 状态：**0.0.1 预览实现（尚未正式发布）**。单一二进制 `pamesh`（`pamesh daemon`、`pamesh init`、`pamesh pair`、`pamesh roster`、`pamesh status`/`ping`、`pamesh cert`/`config`/`netcheck`/`upgrade` 等）及底层网络库均已可用；线上协议和本机接口在 0.x 期间仍可能不兼容调整。

### 由哪些部分组成

| crate | 作用 |
|---|---|
| `pamesh` | **单一二进制产品入口**：守护进程（`daemon`）、成员运行时与本机 UDS 接口、隔离 `hub-worker`、名册与配对管理（`init`/`pair`/`roster`/`hubs`/`person`/`recover`/`upgrade`）、自签证书（`cert`）、TOML 配置（`config`）与网络诊断（`netcheck`/`status`/`ping`） |
| `pa-proto` | 线格式与共享常量：标识、Hub 帧、有界解码、成员认证、Relay 凭据、STUN 编解码、默认 STUN 列表 |
| `pa-e2e` | 端到端加密：身份、签名名册（PAR1 / PAR2）、配对、会话、信封；纯库，不碰网络 |
| `pa-link` | 成员之间的通道：Noise 握手绑定名册、会话、多路通道、多路由切换，承载有本机管道、Relay、QUIC 直连 |
| `pa-client` | 连 Hub 的客户端：多路择优连接、信箱、Relay 拨号 |
| `pa-hub` | Hub 服务端：信箱（SQLite）、Relay、成员认证、STUN，可选 TURN |
| `pa-gate` | 应用安全网关：独占 `pa-link`，按（网络，本地身份，服务，对端）判策略，默认拒 |
| `pamesh-runtime` | 可嵌入的成员组网运行时：Hub 长连接、名册热追平、fail-closed 健康看守，经 `pa-gate` 使用链路，供 `pamesh daemon` 和上层应用复用 |
| `pa-netenv`、`pa-fs-sec`、`pa-updater` | 网卡与路由、Unix 文件安全原语、签名自升级 |
| `linkprobe` | 真网络验收和诊断用的开发工具，不发布 |
| `pa-interop-tests` | 和 webrtc-rs 等的互通测试，独立 workspace，不在默认 CI 里 |

协议和安全约定在 [`docs/specs/`](docs/specs/)（中文）；安装配置与运行指南见 [`docs/install.md`](docs/install.md)，Hub 接入拓扑见 [`docs/access.md`](docs/access.md)，架构与模块拼装见 [`docs/architecture.md`](docs/architecture.md)。

### 安装与构建

需要 stable Rust（最低版本见 `Cargo.toml` 的 `rust-version`）：

```bash
cargo build --release -p pamesh          # 单一二进制 pamesh，产物 target/release/pamesh
cargo test --workspace                   # 全部测试
scripts/verify.sh                        # 和 CI 一样的门禁：fmt、架构护栏、clippy、rustdoc、测试
```

或使用安装脚本预览/安装预编译产物（见 [`docs/install.md`](docs/install.md)）：

```bash
bash scripts/install.sh --dry-run
```

系统与用户级服务单元模板（systemd / macOS launchd）在 [`deploy/`](deploy/)。

### 默认值

- **默认会联系 Cloudflare 的公共 STUN**。直连打洞要问 STUN 服务器拿本机的公网地址，库里内置的兜底只有 Cloudflare 公共 STUN
  的一个 IPv4、一个 IPv6 字面量地址（`pa_proto::hub::DEFAULT_STUN_SERVERS`）。用到它的地方：
  - `pa_gate::resolve_stun_servers` 收到空列表时，用这一对；
  - 列表里写的是域名时，DNS 解析失败、没有结果、解析到 fake-ip（`198.18.0.0/15`）或走 VPN 路由的地址，或者整个解析超过
    4 秒，都回落到这一对，只记一条 warn；
  - `linkprobe` 的 `--stun` 默认值就是这一对。

  Cloudflare 因此能看到节点的公网地址，以及节点上线、换网的时间。直接用库、不调 `resolve_stun_servers` 时，`pa_gate::GateOptions`
  的 `stun_servers` 默认是空的，不问任何 STUN。
- **完全不联系第三方**，三种做法任选：
  - STUN 列表只写一项 `none`：不问 STUN，没有 `srflx` 候选，打洞成功率会下降；`linkprobe` 写 `--stun none`；
  - 只写自己 STUN 服务器的字面量 IP（`IP:端口`）：不做 DNS，也就不会回落；`pa-hub --stun-listen` 能让自己的 Hub 兼做 STUN；
  - 关掉直连（`pa_gate::GateConfig` 的 `direct_enabled = false`）：会话只走 Hub 中继。
- **STUN 解析链**：`pamesh daemon` 按「`["none"]` 禁用 → 显式非空 `[link].stun` 与非隧道名册 Hub STUN 并集 → 空配置时回落非隧道名册 Hub STUN 与 Cloudflare 兜底」规则装配直连探测列表。详情见 [`docs/install.md`](docs/install.md)。
- `pa-hub --origins` 默认为空：放行没有 `Origin` 头的请求和同源请求，同源靠 `Host` 头判断（`Origin` 的主机部分等于 `Host`）；
  别的带 `Origin` 的请求一律拒绝。要给别的域名下的网页前端用，显式写上它的来源，比如 `--origins app.example.com`。

### 信任模型和已知限制

Hub 是自建的，但协议不信任它看内容。具体来说：

- **Hub 看不到内容**：信箱消息和 Link 会话都端到端加密；名册条目都有签名、按哈希链追加，Hub 伪造不了条目，也冒充不了成员。
- **Hub 看得到元数据**：哪些成员（cid、指纹）在线、来源 IP、什么时候连上和断开、信箱会话名、消息的大小和时间、谁和谁交换
  信令、Relay 两端是谁和流量多大。
- **Hub 能拒绝服务、拖延传播**：投不投信、什么时候投、配不配 Relay 都由 Hub 决定，它可以扣住名册条目（包括吊销）。规范里的
  时间窗口（`docs/specs/e2e.md` §3.2、§4.1）：
  - 有在册 device 报来更新的名册头（经信封或 Link 握手）时，本端最多等 `ROSTER_WAIT`（2 分钟）；等满以后信封照常收发，
    但新建 Link 会话一直被拦住，直到那一条真的到达或进程重启；
  - 和名册的 home Hub 断开、或者连着但一直追不平它报的名册头，累计 10 分钟进入 `HomeUnreachable`：不再执行发往本机节点的
    动作类消息，不新建 Link 会话，数据类消息照常；名册超过 10 分钟没确认追平时，已有会话断了路由也不能再恢复；
  - 这些计时只在「有 device 报来更新的名册头」或「和 home 断开、追不平」时才开始。没有人报更新的名册头、home Hub 又一直报
    旧的名册头时，本端察觉不到自己落后，规范没有给这种情况定上限；
  - 被扣的条目到达时按 device 报的累积哈希核对，Hub 在那个位置或之前换进另一条签名合法的条目，按分叉冻结；真分叉还是报头的
    device 编了假名册头，要先在报头的那台 device 上用只读的 `pamesh roster head <N>` 比对，再决定重启（`docs/specs/e2e.md`
    §4.1「对端名册头检查点」）；
  - 已知缺口：报来时就远超本端条数的名册头（比本端多 16 条以上），拦截在封顶处解除，哈希要等名册长到它报的位置才核对，
    在那之前 Hub 能在中间换条目；连着 home 时这样的名册头还可能被判为离谱、根本不记，名册长到那里也不核对，Hub 在 welcome
    里把条数报成本端已有的条数就能做到（`docs/specs/e2e.md` §4.1「被封顶的名册头只能事后核对」）。
- **多 Hub 回切靠重连触发**：高优 Hub 卡顿但连接没断时，已经落到低优 Hub 中继上的会话不会自动切回，要等高优 Hub 的连接被
  心跳判死、重连上以后（`docs/specs/link-protocol.md` §4 末尾）。
- **接入 Hub 用共享令牌**：新成员配对时也要先拿到 Hub 的访问令牌才能连上 Hub。v0.0.1 的 Hub 沿用令牌模式（不配 `--net`），
  代价是：成员都持有 Hub 的共享令牌；按成员的隔离和连接名额不生效；`hub_id` 配错了不报错。以后切到成员认证要换掉整条写名册
  的路径。
- 协议和实现都**还没有经过外部安全审计**。
- 和 Tailscale 同时用时，设备之间的直连不走 tailnet 的地址，打不通就留在 Hub 中继上。
- 用户级安装（不用 root）开 Hub 时，Hub 进程没法降权运行，且同 UID 进程可访问本机 UDS 接口；公网 Hub 请按 [`docs/install.md`](docs/install.md) 采用系统级双服务单元。
- 首次安装脚本只信 GitHub 的 HTTPS：第一次下载的二进制有没有被换掉，只靠 GitHub 的 TLS 证书保证；安装后升级请走 `pamesh upgrade`（Ed25519 签名清单验签）。
- 默认会联系 Cloudflare 的公共 STUN，见上面「默认值」。

### 许可证

MIT 或 Apache-2.0，二选一（[LICENSE-MIT](LICENSE-MIT)、[LICENSE-APACHE](LICENSE-APACHE)）。第三方依赖的许可证见
[THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md)。安全问题请按 [SECURITY.md](SECURITY.md) 私下报告。

## English

pamesh is a networking layer for meshing your own devices. A few machines (desktops, servers, mobile clients) know each
other through a signed roster, exchange signaling and offline messages through one or more self-hosted Hubs, connect
directly over QUIC when hole punching works and fall back to relaying through a Hub when it does not. Everything is
end-to-end encrypted; Hubs never see plaintext.

> Status: **0.0.1 preview implementation (not released yet)**. The single binary `pamesh` (`pamesh daemon`, `pamesh init`, `pamesh pair`, `pamesh roster`, `pamesh status`/`ping`, `pamesh cert`/`config`/`netcheck`/`upgrade`) and all underlying crates are implemented; wire protocols and APIs may still change incompatibly during 0.x.

### Components

| crate | purpose |
|---|---|
| `pamesh` | **Single product binary**: daemon (`daemon`), member runtime & local UDS API, isolated `hub-worker`, roster/pairing CLI (`init`/`pair`/`roster`/`hubs`/`person`/`recover`/`upgrade`), self-signed cert helper (`cert`), TOML config (`config`), and diagnostics (`netcheck`/`status`/`ping`) |
| `pa-proto` | Wire formats and shared constants: identifiers, Hub frames, member auth, Relay credentials, STUN codec, default STUN list |
| `pa-e2e` | End-to-end crypto: identities, signed rosters (PAR1 / PAR2), pairing, sessions, envelopes; pure library, no networking |
| `pa-link` | Member-to-member channels: Noise handshake bound to the roster, sessions, multiplexed channels, multi-route failover over local pipes, Relay and direct QUIC |
| `pa-client` | Hub client: best-path connection, mailbox, Relay dialing |
| `pa-hub` | Hub server: mailbox (SQLite), Relay, member auth, STUN, optional TURN |
| `pa-gate` | Application security gate: owns `pa-link`, default-deny policy keyed by (network, local identity, service, peer) |
| `pamesh-runtime` | Embeddable member runtime: Hub connections, live roster catch-up and a fail-closed health watch; uses links through `pa-gate` and is shared by `pamesh daemon` and host applications |
| `pa-netenv`, `pa-fs-sec`, `pa-updater` | Interfaces and routes, Unix file-safety primitives, signed self-update |
| `linkprobe` | Developer tool for real-network acceptance and diagnostics; not released |
| `pa-interop-tests` | Interop tests against webrtc-rs and others; separate workspace, not in default CI |

Protocol and security specs live in [`docs/specs/`](docs/specs/) (in Chinese). See [`docs/install.md`](docs/install.md) for installation and daemon setup, [`docs/access.md`](docs/access.md) for Hub access topologies, and [`docs/architecture.md`](docs/architecture.md) for how the crates fit together.

### Installation & Building

Requires stable Rust (minimum version in `rust-version` of `Cargo.toml`):

```bash
cargo build --release -p pamesh          # single binary at target/release/pamesh
cargo test --workspace                   # all tests
scripts/verify.sh                        # same gates as CI: fmt, architecture guardrails, clippy, rustdoc, tests
```

Or preview prebuilt installation with:

```bash
bash scripts/install.sh --dry-run
```

Service unit templates (systemd and macOS launchd) live in [`deploy/`](deploy/).

### Defaults

- **By default nodes contact Cloudflare's public STUN.** Hole punching asks a STUN server for the node's public address. The
  only built-in fallback is one IPv4 and one IPv6 literal address of Cloudflare's public STUN
  (`pa_proto::hub::DEFAULT_STUN_SERVERS`). It is used when:
  - `pa_gate::resolve_stun_servers` is given an empty list;
  - a configured hostname fails to resolve, resolves to nothing, resolves to a fake-ip (`198.18.0.0/15`) or VPN-routed
    address, or resolution as a whole takes longer than 4 seconds; the fallback is applied with only a warning in the log;
  - `linkprobe --stun` is left at its default.

  Cloudflare can therefore see the node's public address and when it comes online or changes networks. When you use the
  libraries directly and do not call `resolve_stun_servers`, `pa_gate::GateOptions::stun_servers` is empty by default and no
  STUN server is contacted.
- **To contact no third party at all**, pick one:
  - set the STUN list to the single entry `none`: no STUN queries, no `srflx` candidates, lower hole-punching success; for
    `linkprobe` use `--stun none`;
  - list only literal IPs (`IP:port`) of your own STUN servers: no DNS lookup, so no fallback; `pa-hub --stun-listen` lets
    your own Hub answer STUN;
  - turn direct connections off (`direct_enabled = false` in `pa_gate::GateConfig`): sessions only use the Hub relay.
- **STUN resolution chain**: `pamesh daemon` selects `["none"]`, explicit `[link].stun + non-tunnel roster STUNs`, or `[non-tunnel roster STUNs + Cloudflare fallback]` when `[link].stun` is empty; see [`docs/install.md`](docs/install.md).
- `pa-hub --origins` is empty by default: requests without an `Origin` header and same-origin requests are allowed, where
  same-origin is decided by the `Host` header (the host part of `Origin` equals `Host`); every other request carrying an
  `Origin` is rejected. To serve a web front end on another domain, list its origin explicitly, e.g.
  `--origins app.example.com`.

### Trust model and known limitations

Hubs are self-hosted, but the protocol does not trust them with content. Specifically:

- **Hubs cannot see content**: mailbox messages and Link sessions are end-to-end encrypted; roster entries are signed and
  appended to a hash chain, so a Hub can neither forge entries nor impersonate members.
- **Hubs can see metadata**: which members (cid, fingerprint) are online, source IPs, when they connect and disconnect,
  mailbox conversation names, message sizes and timing, who exchanges signaling with whom, and the two ends and volume of
  each Relay.
- **Hubs can deny service and delay propagation**: the Hub decides whether and when to deliver messages and whether to pair
  Relays, so it can withhold roster entries, including revocations. The windows defined by the spec
  (`docs/specs/e2e.md` §3.2, §4.1):
  - when an enrolled device reports a newer roster head (in an envelope or a Link handshake), the node waits at most
    `ROSTER_WAIT` (2 minutes); after that envelopes flow again, but new Link sessions stay blocked until that entry arrives or the process restarts;
  - after a cumulative 10 minutes disconnected from the roster's home Hub, or connected but never catching up to the head
    it reports, the node enters `HomeUnreachable`: action messages to the local node are no longer executed and no new Link
    sessions are created, while data messages continue; once the roster has gone 10 minutes without being confirmed caught
    up, existing sessions that lose their route can no longer be resumed;
  - these clocks only start when a device reports a newer head, or when home is disconnected or not caught up. If nobody
    reports a newer head and the home Hub keeps reporting the old one, the node cannot tell it is behind; the spec sets no
    bound for that case;
  - when a withheld entry arrives, it is checked against the cumulative hash the device reported; if the Hub served a
    different validly signed entry at or before that position, the roster freezes as a fork. Before restarting, compare
    with the read-only `pamesh roster head <N>`, first on the reporting device, to tell a real fork from a fake head made
    up by the reporting device (`docs/specs/e2e.md` §4.1, "peer roster head checkpoints");
  - known gap: for a head that was already far ahead when reported (more than 16 entries beyond the local roster), the
    block lifts at the cap and the hash is only checked once the roster reaches the reported position, so until then the
    Hub can swap entries in between; while connected to home such a head may even be judged bogus and not recorded at
    all, so it is never checked, and the Hub can arrange that by reporting the local entry count in its welcome
    (`docs/specs/e2e.md` §4.1, the "capped heads can only be checked after the fact" limitation).
- **Hub access uses a shared token**: a new member also needs the Hub's access token to connect while pairing. The v0.0.1 Hub
  stays in token mode (no `--net`), which means every member holds the Hub's shared token, per-member isolation and
  connection quotas do not apply, and a misconfigured `hub_id` is not reported. Moving to member authentication later
  replaces the whole roster write path.
- The protocol and implementation have **not been externally audited**.
- When used alongside Tailscale, direct connections between devices do not use tailnet addresses; if hole punching fails
  the session stays on the Hub relay.
- A user-level (non-root) install cannot drop privileges for the Hub process and shares UID access to the local UDS socket; prefer the split system units in [`deploy/`](deploy/) for public Hubs.
- The first install relies on GitHub HTTPS transport security; subsequent updates use `pamesh upgrade` with Ed25519 signature verification.
- Nodes contact Cloudflare's public STUN by default; see Defaults above.

### License

Dual-licensed under MIT or Apache-2.0, at your option ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)).
Third-party licenses are listed in [THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md). Please report security issues
privately as described in [SECURITY.md](SECURITY.md).

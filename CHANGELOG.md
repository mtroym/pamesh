# Changelog

本文件记录对外可见的变更，格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循
[语义化版本](https://semver.org/lang/zh-CN/)。0.x 期间线上协议和接口都可能不兼容地改，改了会在这里写明。

## [Unreleased] - 0.0.1

第一个版本，还没有发布。

### 新增

- 提交护栏与 CI 秘密检查共用 [scripts/check-secrets.py](scripts/check-secrets.py)：覆盖全仓敏感环境变量赋值（含 `PA_*` 旧名）、带引号/空白的赋值、常见令牌与私钥头、`PAK1-` 恢复密钥和 `PA1-` 配对码长文本、敏感路径；[.githooks/pre-commit](.githooks/pre-commit) 改为调用该脚本并保留 `hooks.expectedEmail`/`hooks.secretFiles`，CI 新增 `secret-scan` 作业检查当前分支历史和 PR 新增内容，[.gitignore](.gitignore) 补上本地令牌、恢复密钥、身份/状态文件、私钥后缀和身份临时文件规则；自测见 [scripts/check-secrets-tests.py](scripts/check-secrets-tests.py)。
- 发布脚本 [scripts/release-local.sh](scripts/release-local.sh)：收取发布人提供的 Linux 版、在 macOS 上构建并临时签名 macOS 版，生成并验签发布清单与 `SHA256SUMS`。
- 发布构建脚本 [scripts/release-build.sh](scripts/release-build.sh)：把构建机的家目录、`CARGO_HOME`、`RUSTUP_HOME`、仓库路径重映射成固定前缀并去掉调试信息；构建完用 [scripts/check-artifact-strings.py](scripts/check-artifact-strings.py) 查产物里有没有家目录路径、构建机的账号名和主机名、调用方词表里的词，有就不收。`release-local.sh` 的两个平台产物都过这道检查。
- [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt)：编进发布二进制的第三方依赖的许可证全文和版权声明，随发布产物附上。`scripts/third-party-licenses.py --check` 在依赖找不到许可证全文或版权行、许可证不在允许范围、清单过期时失败，接进了 `scripts/verify.sh` 和 CI。
- 可选的定期签名升级单元 [deploy/pamesh-upgrade@.service](deploy/pamesh-upgrade@.service) 和 [deploy/pamesh-upgrade.timer](deploy/pamesh-upgrade.timer)：默认升级 `pamesh` 本身；渠道只在设了 `PA_UPGRADE_CHANNEL` 时才传，否则跟 `pamesh upgrade apply` 的默认值走。安装脚本不装、不启用它们。
- 新增可嵌入运行时库 crate `pamesh-runtime`（收口 `HubConnection`、`LiveRoster`、`DaemonEventBus` 与 `RosterWatchState`），供 `pamesh daemon` 与上层应用默认单进程嵌入复用，消除各宿主重复的网络胶水代码。
- 单一二进制 `pamesh`（v0.0.1 第一版），整合名册/成员管理命令行（`init`、`join-info`、`pair`、`roster`、`hubs`、`person`、`recover`、`upgrade`）、
  守护进程（`daemon`）、本机查询与诊断（`status`、`ping`），以及与成员隔离运行的内置 Hub 子进程 `hub-worker`
  （支持 `--no-default-features --features link` 构建不含 Hub 引擎的轻量客户端）。
- `pamesh daemon` 完整实现「名册里 Hub 自带的 STUN → 本机配置 → 内置兜底」STUN 解析链、`pamesh.ping` 端到端探活、
  基于 `0600` UDS 套接字的本机控制与事件接口 Local API v1（`status` / `peers` / `roster` / `link_status` / `events` / `ping` / `open` / `serve` 两阶段 `manual_accept`、机器可读错误码、`Note::HubLost` 对齐与 `[api].max_connections` 配置），
  支持按服务声明 `class = "data" | "action"`（`action` 仅限内置动作类服务，见下一条）与通用 `require_fresh_roster` 名册新鲜度门控（详见 [docs/specs/local-api.md](docs/specs/local-api.md)），并保留禁用 `fwd.tcp`；内置 `tracing` 日志订阅器（支持 `PAMESH_LOG` / `RUST_LOG` 与 `-v`）。
- `pamesh daemon` 加载 `[[service]]` 时拒绝违反安全公理的配置：本机身份是设备时，`files.push` 的入站放行只接受 `same-person:device`，
  `same-person`、`same-person:node`、`member:<指纹>` 都可能放进节点，启动即报错，因为允许节点向设备推文件是放宽红线，不能只靠改配置文件打开；
  自定义服务名不能声明 `class = "action"`（配置加载和 UDS `serve` 都拒），因为网关只按内置服务名执行「动作类只收设备」，自定义名标成动作类在网关里不生效
  （详见 [docs/specs/gate-policy.md](docs/specs/gate-policy.md) §3.2、[docs/specs/local-api.md](docs/specs/local-api.md) §3）。
- `pamesh daemon` 在 info 级别就能看到网络层的关键状态变化，每次变化只记一条：Hub 上线、掉线（hub id、区域、原因；
  从没连上过的 Hub 第一次连不上也记一条，之后每轮重试不再记）；中继会话从一台 Hub 的 Relay 换到另一台（旧、新 hub id 和换路由的原因）；
  名册状态切换（旧 → 新，带挂载状态、头序号和冻结原因），热追平泵起来时记一次当时的状态。日志里只有标识（hub id、区域、路径名、
  本端 / 对端 cid、会话号、网络 id）、原因、关闭码和名册状态，不含令牌、URL 和对面发来的错误原文。守护进程的日志过滤以前漏了 `pamesh-runtime`，它的日志被当成第三方封顶在 WARN，现在按选定级别输出。
- 支持全局 `--recovery-key-file`（从 `0600` 文件读取离线恢复/组/人密钥）与 `--recovery-key-out`（`0600` 原子新建落盘），
  确保 `--json` 模式输出纯净可解析 JSON；`pamesh join-info` 在未传 Hub 令牌时回退展示本地已缓存名册摘要。
- 恢复密钥和一次性配对码的隐式输出统一只写专用交互终端 `/dev/tty`（普通文本与 `--json` 模式一致），程序不把秘密写入 stdout、stderr 或日志。重定向 stdout 时控制终端的录制仍可捕获秘密，请使用不录制的会话或受控导出。无可用交互终端时在创建或更改身份前拒绝，`init` / `recover rotate` / `person add` 请用 `--recovery-key-out` 显式导出，`pair join` 需在交互终端运行（相关提示和 [docs/install.md](docs/install.md) 已同步）。敏感输入在真正读取 stdin 的终端上保存并关闭回显，关闭失败即停止读取且不消费输入，正常退出、出错或按 Ctrl+C 中断时恢复原终端状态（`docs/specs/e2e.md` §1.1）。
- 名册头到达按哈希核对：在册 device 经 Link 握手或业务信封报来的、比本端新的名册头，除了按条数记账，还按报头者和位置记成检查点（只在内存里，每个报头者最多 20 个，满了留位置低的），名册长到那一条时核对累积哈希，对不上按分叉冻结；同一台 device 对同一位置前后报了两个不同的哈希，当场冻结。以前到达只按条数判，Hub 在被扣的位置送另一条签名合法的条目（比如落选的提案）就能解除拦握手、报已确认，被扣的吊销其实没到。行为上的变化：报来时在本端条数 + 16 以内的假名册头，以前最多拦握手到名册再长 16 条，现在名册长到那里时冻结；报头的 device 在核对之前被吊销的照样核对，所以被攻破又被吊销的 device 事先埋下的假名册头会触发一次冻结，要人工比对以后重启（[docs/specs/e2e.md](docs/specs/e2e.md) §3.2 第 6 步、§4.1「对端名册头检查点」，[docs/specs/link-protocol.md](docs/specs/link-protocol.md) §3.2）。线格式不变。
- `pamesh roster head <N>`：输出本端名册第 N 条的完整 64 位累积哈希和落盘的高水位位置；`covered_by_prior_high_water` 表示这次运行之前落盘的高水位已不低于 N（第 N 条不是这次同步才拿到的，但不说明独立于 Hub）。只读：照样从 Hub 同步名册，但落盘的高水位只核对、不推进，不改成员目录里的文件，反复运行结论不变（`pa-e2e` 为此新增 `MemberSession::open_dir_read_only`）；要拿身份目录的锁，守护进程开着同一个目录时先停掉它。名册因为对端名册头核对不上而冻结时，先在报头的那台 device 上用它和冻结原因里的 `reported=` 比对，分清是真分叉（不要重启）还是假名册头；因为同一台 device 对同一位置前后报了两个哈希而冻结时（说明它被攻破、或者 Hub 给它喂过两段历史），在报头的那台和别的可信 device 上用它和那两个哈希比对，只有这些 device 的输出一致、自己签过的条目也都生效了，才先吊销报头的那台再重启，否则按真分叉处理、不要重启。用法见 [docs/install.md](docs/install.md)。
- 多 Hub 环境下的 Relay 回切：比会话当前发送 Relay 所在 Hub 优先（先按区域、再按登记顺序）的 Hub 回来时，主控方在所有比当前更优先、还没挂进会话的 Hub 里，按选路顺序经第一台连得上的建一条 Relay 挂进会话（不一定是回来的那台；一次最多试 3 次），发送路由切不切仍按既有的延迟门槛判。「回来」指这台 Hub 换上了新连接、或能力从不齐变齐（`HubEvent::Back`）；Hub 卡顿但连接没断时不触发，见下方「已知限制」。
- `pamesh netcheck` 修复全局 `--timeout` 与子命令 `--timeout` 的参数定义冲突，并支持重复或逗号分隔传入 `--stun`，去掉每项首尾空白。只含 `none` 的列表统一按用法错误拒绝，混合列表忽略 `none`。
- `pamesh config validate <路径>` 修复全局 `--path` 与位置参数的参数定义冲突（以前一解析就 panic）。
- 部署单元模板（[deploy/pamesh.service](deploy/pamesh.service)、[deploy/pamesh-node.service](deploy/pamesh-node.service)、
  [deploy/pamesh-hub.service](deploy/pamesh-hub.service)、[deploy/com.pamesh.daemon.plist](deploy/com.pamesh.daemon.plist)）、
  在线安装与引导脚本 [scripts/install.sh](scripts/install.sh)，以及中英双语文档 [docs/install.md](docs/install.md) 与 [docs/access.md](docs/access.md)。
- 网络层的各个库：`pa-proto`（线格式与共享常量）、`pa-e2e`（端到端加密与名册）、`pa-link`（会话、多路由、直连升级）、
  `pa-client`（Hub 客户端）、`pa-gate`（应用安全网关）、`pa-hub`（信箱、Relay、STUN/TURN 服务端）、
  `pa-netenv`、`pa-fs-sec`、`pa-updater`，以及开发工具 `linkprobe` 和独立的互通测试 `pa-interop-tests`。
- `pamesh daemon` 按原始 `[link].stun` 选择回退策略。默认在符合条件的名册 Hub STUN 后追加 Cloudflare IPv4、IPv6 字面量。
  按出现顺序去重后最多保留 8 个地址，两个默认地址都可能被截掉。默认路径整次解析超时（4 秒）或结果为空仍返回内置这一对。
  显式自建列表禁止隐式公共回退，保留符合条件的名册端点，整次超时会丢弃全部结果（包括有效字面量）。仅配置 `none` 或关闭直连可禁用 STUN。
  `pamesh netcheck` 默认探测 Cloudflare 这一对，显式列表也禁止公共回退。
- 秘密扫描覆盖同一行的多处赋值及 JSON/YAML 引号键。历史扫描分别报告不同文件版本和提交说明，未变的同路径内容只报一次。自测只读检查所有已跟踪路径，Git 写入限于临时仓库。
- `pa-hub --origins` 默认为空：放行没有 `Origin` 头的请求和同源请求，同源靠 `Host` 头判断；要给别的域名下的网页前端用，
  显式列出它的来源。
- 降低常驻内存：到 Hub 的每条连接（信箱、Relay、名册）的读缓冲从 128 KiB 降到 8 KiB、写缓冲最多 256 KiB（以前不设上限），每个网络不再预留用不上的 QUIC 会话缓存，
  握手缓冲按消息的实际长度分配；守护进程和 Hub 最多开 4 条工作线程（以前每核一条；设了 `TOKIO_WORKER_THREADS` 就按它）；
  长时间不断的 Hub 会话只留最近 512 个心跳样本（会话总结里 `pings` 仍是总数，`rtt_*` 按留下的样本算），信箱积压交付完就释放队列。
  25 个对端经 Relay 空闲时，守护进程的物理内存占用（macOS `footprint`）从约 8.2 MiB 降到约 4.8 MiB，吞吐不变；传过大消息的连接，缓冲会长到一百多 KiB，断开才放。

### 修复

- 跑在 macOS 上的 Hub 发完 `Connection: close` 的响应不再把连接 RST 掉：以前对方可能收不全，或者读到 `connection reset`。
- 跑在 macOS 上的 Hub，每条 TCP 连接（HTTP 口和 TURN 的 TCP 口）的内核发送缓冲现在真的是 32 KiB：macOS 不把监听口设的缓冲传给接受的连接，
  以前本机回环上每条是约 64 KiB，对方不读时多压一倍数据。接收缓冲在 macOS 上仍由系统定，接受以后再设内核收下的反而更多。Linux 不受影响。

### 文档

- [README](README.md) 和 [安装指南](docs/install.md) 提供中英文源码构建和安装步骤，标明预编译包尚未发布。

- [docs/install.md](docs/install.md) §5（中英文）、[docs/specs/gate-policy.md](docs/specs/gate-policy.md) §9、[docs/specs/link-protocol.md](docs/specs/link-protocol.md) §9.6 与 README 写明显式 STUN 列表禁止公共回退策略、超时/空结果边界，以及 `pamesh netcheck`、`pamesh daemon` 和直接调用库等入口的默认行为。
- 规范补全（数字尽量写出代码里对应的具名常量，没有常量的标出所在位置）：
  - [docs/specs/hub-protocol.md](docs/specs/hub-protocol.md)：令牌空间 `<net>/…` 的写保护；`/hub` 信箱的完整线协议（帧、seq 和游标、关闭码和上限、who/sig 信令和 `sig_ack` 半开检测）；`/relay` 的关闭码、计时器和写超时；TURN 的对端黑名单、和 RFC 不一致处与已知限制；SQLite 要求；探测连接（§10）；Hub 内存预算表（§11）。
  - [docs/specs/e2e.md](docs/specs/e2e.md)：home 上每台设备的名册增长配额、组级和人级两级优先与基准、信箱 home 的解析；编码约定和公钥、签名校验规则（§6）。创世条目的签名要求按实现改正为 Member、Group、Person 三个签名块。
  - [docs/specs/link-protocol.md](docs/specs/link-protocol.md)：候选地址的过滤、通告、截断、收发过滤和网络变化处理（§9）；§6 标题改为「直连升级与有流退避缩短」，节号不变。
- 规范按实现改正（只改说法，行为不变）：
  - [docs/specs/gate-policy.md](docs/specs/gate-policy.md) §6：OPEN 参数解析只对顶层的 `idem`、`ticket` 和 `idem` 对象内部从严（重复、未知、缺少都拒），其余顶层键是应用参数，不拒未知键也不查重复；嵌套深度按 `MAX_JSON_DEPTH` 的实际边界写。
  - [docs/specs/gate-policy.md](docs/specs/gate-policy.md) §2、§5.1、§5.2、§7.1：动作类服务按服务目录的 `is_action` 属性划分，清单补上 `agent.launch`、`agent.close`，共 5 个；§7.1 派生会话权限上界的动作档也按这个属性给，只读档（`screen.view`、`term.attach`）以外的其余服务（含没登记的服务名）都是读写档。
  - [docs/specs/link-protocol.md](docs/specs/link-protocol.md) §4：多 Hub 选路和回切的优先级实际是先按区域、再按登记顺序，`rtt_ms` 是预留字段（`pa-link` 不量，仓库里非测试代码构造时都填 `None`）；节末写明回切只在 `HubEvent::Back` 时触发和由此带来的限制。

### 已知限制

完整的信任模型见 [README](README.md)「信任模型和已知限制」，要点：

- Hub 看不到内容，但看得到元数据，能拒绝服务、在规范定的窗口内拖延名册和吊销的传播。
- v0.0.1 的 Hub 沿用令牌模式：成员都持有 Hub 共享令牌，按成员的隔离和名额不生效，`hub_id` 配错不报错。
- 协议和实现都还没有经过外部安全审计。
- 和 Tailscale 同时用时，设备之间的直连不走 tailnet 的地址。
- 同机双角色在用户级服务或 `--user` 模式下无法向独立 UID 降权；首次安装依赖 GitHub HTTPS 与 `SHA256SUMS` 校验，后续升级通过 `pamesh upgrade` 校验 Ed25519 签名清单。
- 多 Hub 时，高优 Hub 卡顿但信箱连接没断，会话落到低优 Hub 的 Relay 上以后不会自动回切，要等高优 Hub 的连接被判死、重连上以后（见 [docs/specs/link-protocol.md](docs/specs/link-protocol.md) §4 末尾）。
- 被封顶的名册头只能事后核对：报来时就比本端多 16 条以上的名册头，拦握手在封顶处解除，哈希要等名册长到它报的位置才核对，在那之前 Hub 能在中间换条目；Hub 一直不让名册长到那里、进程重启、检查点被同一报头者后来报的更低位置挤掉时核对不到；连着 home 时被判为离谱的名册头根本不记、永远不核对，Hub 在 welcome 里把条数报成本端已有的条数就能让远处的真名册头落进这一类（见 [docs/specs/e2e.md](docs/specs/e2e.md) §4.1「被封顶的名册头只能事后核对」）。

# Changelog

本文件记录对外可见的变更，格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循
[语义化版本](https://semver.org/lang/zh-CN/)。0.x 期间线上协议和接口都可能不兼容地改，改了会在这里写明。

## [Unreleased] - 0.0.1

第一个版本，还没有发布。

### 新增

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
  支持按服务声明 `class = "data" | "action"` 与通用 `require_fresh_roster` 名册新鲜度门控（详见 [docs/specs/local-api.md](docs/specs/local-api.md)），并保留禁用 `fwd.tcp`；内置 `tracing` 日志订阅器（支持 `PAMESH_LOG` / `RUST_LOG` 与 `-v`）。
- 支持全局 `--recovery-key-file`（从 `0600` 文件读取离线恢复/组/人密钥）与 `--recovery-key-out`（`0600` 原子新建落盘），
  确保 `--json` 模式输出纯净可解析 JSON；`pamesh join-info` 在未传 Hub 令牌时回退展示本地已缓存名册摘要。
- 多 Hub 环境下，高优 Hub 恢复在线后由主控方按受控单次 `Failback` 建路探测并将既有慢速 Relay 会话平滑回切至高优 Hub。
- `pamesh netcheck` 修复全局 `--timeout` 与子命令 `--timeout` 的参数定义冲突，并支持重复或逗号分隔传入 `--stun`。
- `pamesh config validate <路径>` 修复全局 `--path` 与位置参数的参数定义冲突（以前一解析就 panic）。
- 部署单元模板（[deploy/pamesh.service](deploy/pamesh.service)、[deploy/pamesh-node.service](deploy/pamesh-node.service)、
  [deploy/pamesh-hub.service](deploy/pamesh-hub.service)、[deploy/com.pamesh.daemon.plist](deploy/com.pamesh.daemon.plist)）、
  在线安装与引导脚本 [scripts/install.sh](scripts/install.sh)，以及中英双语文档 [docs/install.md](docs/install.md) 与 [docs/access.md](docs/access.md)。
- 网络层的各个库：`pa-proto`（线格式与共享常量）、`pa-e2e`（端到端加密与名册）、`pa-link`（会话、多路由、直连升级）、
  `pa-client`（Hub 客户端）、`pa-gate`（应用安全网关）、`pa-hub`（信箱、Relay、STUN/TURN 服务端）、
  `pa-netenv`、`pa-fs-sec`、`pa-updater`，以及开发工具 `linkprobe` 和独立的互通测试 `pa-interop-tests`。
- 内置兜底 STUN 只有 Cloudflare 公共 STUN 的一个 IPv4、一个 IPv6 字面量地址：`pa_gate::resolve_stun_servers` 收到空列表、
  或者配置的域名解析失败（含解析到 fake-ip、走 VPN 路由的地址）时用它，所以默认会联系 Cloudflare。STUN 列表只写 `none`、
  只写自己 STUN 的字面量 IP、或者关掉直连，就完全不联系第三方。
- `pa-hub --origins` 默认为空：放行没有 `Origin` 头的请求和同源请求，同源靠 `Host` 头判断；要给别的域名下的网页前端用，
  显式列出它的来源。

### 文档

- 规范补全（数字尽量写出代码里对应的具名常量，没有常量的标出所在位置）：
  - [docs/specs/hub-protocol.md](docs/specs/hub-protocol.md)：令牌空间 `<net>/…` 的写保护；`/hub` 信箱的完整线协议（帧、seq 和游标、关闭码和上限、who/sig 信令和 `sig_ack` 半开检测）；`/relay` 的关闭码、计时器和写超时；TURN 的对端黑名单、和 RFC 不一致处与已知限制；SQLite 要求；探测连接（§10）；Hub 内存预算表（§11）。
  - [docs/specs/e2e.md](docs/specs/e2e.md)：home 上每台设备的名册增长配额、组级和人级两级优先与基准、信箱 home 的解析；编码约定和公钥、签名校验规则（§6）。创世条目的签名要求按实现改正为 Member、Group、Person 三个签名块。
  - [docs/specs/link-protocol.md](docs/specs/link-protocol.md)：候选地址的过滤、通告、截断、收发过滤和网络变化处理（§9）；§6 标题改为「直连升级与有流退避缩短」，节号不变。

### 已知限制

完整的信任模型见 [README](README.md)「信任模型和已知限制」，要点：

- Hub 看不到内容，但看得到元数据，能拒绝服务、在规范定的窗口内拖延名册和吊销的传播。
- v0.0.1 的 Hub 沿用令牌模式：成员都持有 Hub 共享令牌，按成员的隔离和名额不生效，`hub_id` 配错不报错。
- 协议和实现都还没有经过外部安全审计。
- 和 Tailscale 同时用时，设备之间的直连不走 tailnet 的地址。
- 同机双角色在用户级服务或 `--user` 模式下无法向独立 UID 降权；首次安装依赖 GitHub HTTPS 与 `SHA256SUMS` 校验，后续升级通过 `pamesh upgrade` 校验 Ed25519 签名清单。

# pamesh 安装与运行指南 / Installation & Operations Guide

[中文](#中文) | [English](#english)

---

## 中文

### 1. 安装

#### 从源码安装（当前预览版）

在 Linux 或 macOS 上安装 stable Rust（最低版本见根目录 `Cargo.toml` 的 `rust-version`）。以下命令将程序安装到当前用户的 `~/.local/bin`。

```bash
git clone https://github.com/mtroym/pamesh.git
cd pamesh
cargo install --locked --path pamesh --root "$HOME/.local"
export PATH="$HOME/.local/bin:$PATH"
pamesh --version
```

#### 预编译包安装脚本（尚未发布）

目前没有可下载的预编译包。等 [GitHub Releases](https://github.com/mtroym/pamesh/releases) 提供对应平台的 `alpha` 产物后，再使用以下命令。

```bash
curl -fsSL https://raw.githubusercontent.com/mtroym/pamesh/main/scripts/install.sh | bash
```

可用参数（或下载后运行 `bash scripts/install.sh --dry-run` 预览）：

- `--channel <alpha|beta|stable>`：发布渠道（默认 `alpha`）；
- `--version <tag>`：指定版本标签（如 `v0.0.1`）；
- `--dir <path>`：安装目录（默认 `~/.local/bin`）。

> 首次安装仅依赖 GitHub HTTPS 证书保证二进制未被篡改；安装完成后，后续升级请使用 `pamesh upgrade`（强制校验发布方 Ed25519 签名清单与 SHA-256 摘要，并保留防降级棘轮）。

---

### 2. 配置、目录结构与双身份隔离

生成默认配置文件（`$XDG_CONFIG_HOME/pamesh/config.toml` 或 `~/.config/pamesh/config.toml`）并校验：

```bash
pamesh config init
pamesh config validate
```

状态目录（默认 `$XDG_DATA_HOME/pamesh`，Linux 回落 `~/.local/share/pamesh`，macOS 回落 `~/Library/Application Support/pamesh`）按职责物理隔离为以下子目录：

- `<state_dir>/device`：CLI 成员身份（`pamesh init`、`pamesh pair`、`pamesh roster` 等命令默认使用，权限 `0700`）；
- `<state_dir>/node`：守护进程节点身份（`pamesh pair join --kind node` 与 `pamesh daemon` 默认使用，与 CLI 分目录，避免独占文件锁冲突）；
- `<state_dir>/hub`：Hub 角色数据目录（SQLite `hub.db` 与事件日志，严禁与成员身份目录重叠）；
- `<state_dir>/tls`：自签或静态 TLS 证书与私钥默认存放目录；
- `<state_dir>/upgrade`：自升级防降级棘轮状态目录。

---

### 3. 初始化网络与配对流程

1. 准备至少 16 字节的非空白访问令牌文件并收紧为 `0600`：

   ```bash
   umask 077
   openssl rand -hex 24 > ~/.config/pamesh/hub.token
   ```

2. 在管理设备（`device`）上创建 PAR2 名册并生成创世条目：

   ```bash
   pamesh init --cid owner-cli --hub wss://hub.example.com:8443/hub --token-file ~/.config/pamesh/hub.token --recovery-key-out ~/.config/pamesh/recovery.key
   ```

   > **安全与运维提示**：
   > - 未传 `--recovery-key-out` 时，首次创世只把离线恢复密钥输出到专用交互终端（`/dev/tty`，普通文本与 `--json` 模式一致）；程序不会把密钥写入 stdout、stderr 或日志。即使重定向 stdout，控制终端的录制也能捕获密钥或一次性配对码，请使用不录制的会话。没有可用的交互终端时命令会在创建或更改身份前拒绝；自动化脚本请显式传 `--recovery-key-out <0600 文件>`，后续用 `--recovery-key-file <0600 文件>` 签名。
   > - 创世指定的 **home Hub 不可静默迁移**——它承载永久的名册主链。请将 home Hub 部署在长期在线的主机上，并定期备份 Hub 数据目录（尤其是 `hub.db`）。

3. 为本机或远端节点申请加入名册（未指定 `--dir` 时 `--kind node` 自动落盘到 `<state_dir>/node`）：

   ```bash
   # 在待加入节点执行：
   pamesh pair join --cid node-a --kind node --net-id <net_id> --hub wss://hub.example.com:8443/hub --token-file ~/.config/pamesh/hub.token

   # 在管理设备粘贴一次性配对码并确认：
   pamesh pair accept --as node
   ```

   > `pair join` 的一次性配对码同样只输出到专用交互终端，没有可用终端时会在创建身份前拒绝；`pair accept` 在实际读取 stdin 的终端上关闭回显，关闭失败即停止读取，正常退出或出错时恢复原终端状态。`pair join` 需要交互终端来输出配对码；读取密钥的命令在自动化或非交互环境中请改用 `--recovery-key-file <0600 文件>`。

4. 查看名册与导出快照：

   ```bash
   pamesh roster show
   pamesh roster status
   pamesh hubs list
   ```

   名册因为对端报的名册头而冻结时（冻结原因里有 `peer_check`），冻结的这台先别重启，重启会丢掉证据。用
   `pamesh roster head <N>`（`N` 取冻结原因里的 `n=`）到别的 device 上看第 `N` 条的累积哈希，逐字比对。冻结原因里有 `reported=`
   和 `local=` 的（对端报的和本端核对不上）：
   - 先在报头的那台 device（`signer=`）上跑，`--dir` 指向这个身份的目录。输出等于 `reported=`，或者命令报名册已冻结、和本地
     记下的不一致：是真分叉，不要重启。不等于 `reported=`：多半是它编了假名册头，还要照下一条再核对；
   - 报头的那台用不了或者上一条不一致时，到别的可信 device 上跑，多比几台，只认输出里 `covered_by_prior_high_water` 为真的
     （这次运行之前落盘的高水位已不低于 `N`）。跑完以后再用 `pamesh roster show` 看自己最近签的条目（比如吊销）在这些 device
     上有没有生效（`roster show` 照常同步、会推进高水位，所以放在 `roster head` 之后）：都生效了、哈希也等于 `local=`，才按假名册头
     重启；否则按真分叉处理，不要重启。

   冻结原因里是「同一位置前后报了两个哈希（先 …，后 …）」的：同一台 device（`signer=`）对第 `N` 条报过两个不同的哈希（括号里
   `via=…` 后面的两串），本端还没有第 `N` 条，没有 `local=` 可比。这只会是它被攻破了、或者 Hub 给它喂过两段历史，都很严重，
   同样别重启：
   - 先在报头的那台上跑。命令报名册已冻结、和本地记下的不一致：是真分叉，不要重启。输出等于其中一个、或者两个都不等于：单凭它
     分不清是哪种，接着照下一条核对；跑不出哈希的按用不了算；
   - 到别的可信 device 上跑，只认 `covered_by_prior_high_water` 为真的输出，跑完再用 `pamesh roster show` 看自己最近签的条目有没有
     生效（同样放在 `roster head` 之后）。这些输出彼此一致、也和报头那台的一致（它用不了时不比），签的条目也都生效了，才先吊销
     报头的那台、再重启；否则按真分叉处理，不要重启。

   这条命令只读：照样从 Hub 同步名册，但落盘的高水位只核对、不推进，反复运行结论不变。它要拿身份目录的锁，守护进程开着同一个
   目录时会报「已经有进程在用」，先停掉那台 device 上的守护进程再跑（默认布局里守护进程用 `<state_dir>/node`，不冲突）。详见
   [specs/e2e.md](specs/e2e.md) §4.1「对端名册头检查点」。

---

### 4. 部署运行模式与服务单元

[`deploy/`](../deploy/) 目录提供开箱即用的服务模板（macOS 与 Linux systemd）：

- **用户级成员守护（同机个人使用）**：[`deploy/pamesh.service`](../deploy/pamesh.service)（`systemctl --user enable --now pamesh`）与 macOS [`deploy/com.pamesh.daemon.plist`](../deploy/com.pamesh.daemon.plist)。
  - 允许在用户级配置 `[node].roles = ["member", "hub"]` 同时拉起隔离的 `pamesh hub-worker` 子进程；但请注意，**用户级同 UID 运行时 Hub 进程无法降权，且同一 UID 下进程均可访问本机 UDS 接口**。
  - Linux 上用户级安装绑不了 80 这类特权端口，而 `acme_host` 用的 Let's Encrypt HTTP-01 验证要求公网能经 80 端口访问到 `acme_http`（默认 `[::]:80`），所以用户级 Hub 一般用不了 ACME；改用自备证书（`tls_cert_file` / `tls_key_file`）、自签证书加 SPKI 钉，或者换成系统级单元。
- **公网/生产服务器系统级双单元拆分（推荐）**：
  - 独立 Hub 服务端：[`deploy/pamesh-hub.service`](../deploy/pamesh-hub.service)（默认 `DynamicUser=yes` + `StateDirectory=pamesh-hub`；如使用静态证书并需要 `SIGHUP`/mtime 零停机热重载，请按单元文件内注释切换为固定系统用户 `User=pamesh-hub`）。
  - 节点成员守护：[`deploy/pamesh-node.service`](../deploy/pamesh-node.service)（固定 `User=pamesh`、`ProtectSystem=strict`、`UMask=0077`）。
- **可选的定期签名升级**：[`deploy/pamesh-upgrade@.service`](../deploy/pamesh-upgrade@.service) 加 [`deploy/pamesh-upgrade.timer`](../deploy/pamesh-upgrade.timer)。安装脚本不装、不启用；alpha 阶段自动升级默认关，要的机器自己装上，写好 `/etc/pamesh-upgrade/pamesh.env`（变量见单元文件注释）后 `systemctl enable --now pamesh-upgrade.timer`。手动 `pamesh upgrade apply` 和定时器验的是同一把发布公钥。

启动后可通过本机 UDS 接口命令行工具自检（支持 `PAMESH_LOG=debug` / `RUST_LOG=debug` 或 `-v` 调节日志级别）：

```bash
pamesh status
pamesh ping <peer_cid>
```

---

### 5. STUN 解析链与第三方隐私控制

守护进程在启用 `[link].direct_enabled = true` 时，按如下顺序组装并解析 STUN 服务器：

1. `[link].stun = ["none"]`：立即关闭全部 STUN 查询，完全不联系第三方与名册 Hub 的 STUN（仅用本地主机候选与 Hub 中继）。
2. 指定自建服务器时，先用符合条件的名册 Hub STUN，再追加本机配置，禁止隐式公共回退。名册仍可能包含第三方地址，请核对这些地址。单个域名解析失败、无结果或解析地址落在 `198.18.0.0/15`（fake-ip）、走分流 VPN 时，只丢弃失败项或被过滤的地址。**整次解析超时（4 秒）会丢弃所有地址，包括有效字面量**，与全部失败一样不产生 `srflx` 候选。
3. 留空（默认 `[]`）时，先用符合条件的名册 Hub STUN，再追加内置 Cloudflare IPv4、IPv6 字面量。整次解析超时或结果为空时直接使用这两个默认地址。

解析器按逗号分隔，去掉每项首尾空白，空白本身不能分隔地址。正常完成时按出现顺序去重，只保留前 8 个地址。名册已有 7 个不同地址时，排在后面的两个新字面量只能保留一个，已有 8 个时都可能被截掉。

本机配置了对应 `[[hub]]` 时，`disable_stun = true` 或全部路由都是回环 `ws://`的 Hub 不提供名册 STUN。没有对应配置时，跳过地址全部为 `invalid` 或 `.invalid` 占位地址的 Hub。

其他入口的边界：

- `pamesh netcheck`：不传 `--stun` 时默认探测内置的 Cloudflare 公共 STUN 这一对；显式传 `--stun` 时按上面的显式列表规则，解析失败不回退公共地址；重复传参或逗号分隔后只含 `none` 时按用法错误拒绝，混合列表忽略 `none`。严格内网不要用默认探测，需要诊断时显式指定自建 STUN 地址。
- 直接调用库：`pa_gate::resolve_stun_servers` 收到空列表时使用内置默认列表（Cloudflare 这一对，允许兜底），收到非空显式列表时禁止公共回退，只含 `none` 时返回空；显式列表全部失败或整次解析超时（4 秒）返回空。需要按实际用户意图区分默认/显式时用 `pa_gate::resolve_stun_servers_for_intent` 加 `StunListIntent`：默认意图即使有效列表非空，4 秒超时或空结果也保留内置兜底；显式意图永不回退；`none` 禁用。直接使用库而不调用这些解析器时，`pa_gate::GateOptions` 的 `stun_servers` 默认为空，不会联系任何 STUN 服务器。

---

### 6. 本机 UDS 接口契约（Local API v1）

守护进程按 `[api].socket`（默认 `$XDG_RUNTIME_DIR/pamesh/api.sock` 或 `<state_dir>/api.sock`，权限 `0600`，拒绝符号链接，并发上限 `[api].max_connections` 默认 `512`）提供本机控制与数据面复用接口，完整规范见 [`docs/specs/local-api.md`](specs/local-api.md)：

- **帧格式与错误码**：每条控制帧为 `4 字节大端 u32 长度 + UTF-8 JSON 字节`（单帧上限 `64 KiB`）；失败响应统一带机器可读 `"code"`（如 `"denied"`、`"roster_stale"`、`"home_unreachable"`、`"transport"`）。
- **只读与诊断请求**：
  - `{"op":"status"}` → 返回 `api_version`（`1`）、版本、启用角色、`protocol_version`、成员 `fpr_hex`/挂载/名册状态与 Hub 状态；
  - `{"op":"peers"}` → 触发 Hub `who` 并返回在册在线对端、脱敏路由分类、`has_direct_backup`/`has_relay_backup` 与 RTT；
  - `{"op":"roster"}` → 返回当前只读名册快照；
  - `{"op":"link_status","peer":"<可选 cid>"}` → **纯本地只读**查询路由与 RTT 快照（不发远端 `who`）；
  - `{"op":"events"}` → 先推送一帧初始 `snapshot`，随后实时流式推送 `state_changed`、`hub_changed` 与 `roster_applied`；
  - `{"op":"ping","peer":"<cid>","count":10,"interval_ms":200,"until_direct":false,"timeout_ms":30000}` → 流式返回 `event="pong"` 与末尾 `event="done"`。
- **数据流切接**：
  - `{"op":"open","peer":"<cid>","service":"<name>","params":...}` → 校验策略与新鲜度后回 `{"ok":true,"peer":...,"service":...,"result":...,"link":...}`，随后整条 UDS 连接切换为原始全双工字节流；
  - `{"op":"serve","service":"<name>","class":"<可选 data|action>","manual_accept":<可选 bool>}` → 先回 `{"ok":true,"event":"listening",...}`；收到入站请求时推送含 `peer`/`fpr`/`fpr_hex`/`kind`/`person`/`params`/`roster_state` 的 `incoming` 帧，支持自动接受或 `manual_accept=true` 两阶段人工 `{"action":"accept","result":...}` / `{"action":"reject","reason":...}`，接受后切为原始全双工字节流。
- **服务类别与新鲜度门控**：`[[service]]` 支持 `class = "data" | "action"` 与 `require_fresh_roster = true|false`（`action` 类与内置动作服务自动开启实时 `CaughtUp` 强校；`action` 只能用于内置动作类服务，自定义服务要追平门控请用 `data` 加 `require_fresh_roster = true`；v0.0.1 继续禁止 `fwd.tcp` 与保留服务 `pamesh.ping`）。本机身份是设备时，`files.push` 的入站放行只能写 `same-person:device`，否则守护进程拒绝启动（设备不收节点推来的文件）。

---

## English

### 1. Installation

#### Install from source (current preview)

On Linux or macOS, install stable Rust (minimum version in the workspace `Cargo.toml`). These commands install the binary into `~/.local/bin` for the current user.

```bash
git clone https://github.com/mtroym/pamesh.git
cd pamesh
cargo install --locked --path pamesh --root "$HOME/.local"
export PATH="$HOME/.local/bin:$PATH"
pamesh --version
```

#### Installer for prebuilt binaries (not yet available)

Use this command only once [GitHub Releases](https://github.com/mtroym/pamesh/releases) provides an `alpha` build for your platform.

```bash
curl -fsSL https://raw.githubusercontent.com/mtroym/pamesh/main/scripts/install.sh | bash
```

Supported flags (pass `--dry-run` first to inspect the resolved target and URLs):

- `--channel <alpha|beta|stable>`: release channel (default `alpha`);
- `--version <tag>`: pin a release tag (for example `v0.0.1`);
- `--dir <path>`: destination directory (default `~/.local/bin`).

> The initial install relies on GitHub HTTPS transport security. Once installed, use `pamesh upgrade` for subsequent updates, which enforces Ed25519-signed release manifests, SHA-256 verification, and anti-downgrade ratchet state.

---

### 2. Configuration & Dual-Directory Isolation

Generate and validate the starter TOML config (`$XDG_CONFIG_HOME/pamesh/config.toml` or `~/.config/pamesh/config.toml`):

```bash
pamesh config init
pamesh config validate
```

Under `<state_dir>` (default `$XDG_DATA_HOME/pamesh`, `~/.local/share/pamesh` on Linux, `~/Library/Application Support/pamesh` on macOS), identities and Hub storage are kept strictly separate:

- `<state_dir>/device`: CLI management identity (`pamesh init`, `pamesh pair`, `pamesh roster`, etc., mode `0700`);
- `<state_dir>/node`: daemon member identity (`pamesh pair join --kind node` and `pamesh daemon`), isolated from `<state_dir>/device` so CLI commands and the running daemon never contend on directory locks;
- `<state_dir>/hub`: Hub role storage (`hub.db` and event logs; must never overlap with identity directories);
- `<state_dir>/tls` & `<state_dir>/upgrade`: default TLS certificate directory and upgrade anti-downgrade state.

---

### 3. Initializing a Network & Enrolling Nodes

1. Create a `0600` shared Hub token file (at least 16 non-whitespace characters):

   ```bash
   umask 077
   openssl rand -hex 24 > ~/.config/pamesh/hub.token
   ```

2. Initialize the PAR2 genesis from your management `device`:

   ```bash
   pamesh init --cid owner-cli --hub wss://hub.example.com:8443/hub --token-file ~/.config/pamesh/hub.token --recovery-key-out ~/.config/pamesh/recovery.key
   ```

   > **Important**:
   > - If `--recovery-key-out` is omitted, `init` writes the offline recovery key only to the dedicated interactive terminal (`/dev/tty`, identically in text and `--json` modes). The CLI keeps the key out of stdout, stderr and application logs. A recording of the controlling terminal can capture keys and pairing codes even if stdout is redirected. Use an unrecorded session. Without a usable interactive terminal the command refuses before creating or changing an identity; for automation pass `--recovery-key-out <0600 file>` explicitly and later sign with `--recovery-key-file <0600 file>`.
   > - The genesis **home Hub is permanent and cannot be silently migrated**. Deploy it on an always-on host and back up `hub.db` regularly.

3. Enroll a daemon node (omitting `--dir` with `--kind node` writes into `<state_dir>/node`):

   ```bash
   # On the node being enrolled:
   pamesh pair join --cid node-a --kind node --net-id <net_id> --hub wss://hub.example.com:8443/hub --token-file ~/.config/pamesh/hub.token

   # On your management device, paste the one-time pairing code:
   pamesh pair accept --as node
   ```

   > `pair join` also writes its one-time pairing code only to the dedicated interactive terminal and refuses before creating an identity when no terminal is available. `pair accept` disables echo on the terminal it actually reads stdin from, stops reading if that fails, and restores the original terminal state on normal exit or error. `pair join` requires an interactive terminal for its pairing code; commands that read secrets can use `--recovery-key-file <0600 file>` in automation or non-interactive environments.

4. Inspect roster state at any time:

   ```bash
   pamesh roster show
   pamesh roster status
   pamesh hubs list
   ```

   If the roster freezes because of a roster head a peer reported (the freeze reason contains `peer_check`), do not restart
   the frozen machine: a restart throws the evidence away. Run `pamesh roster head <N>` (`N` is the `n=` from the freeze
   reason) on other devices and compare the cumulative hash it prints character by character. If the freeze reason contains
   `reported=` and `local=` (the peer's head did not match the local roster):
   - first on the reporting device (`signer=`), with `--dir` pointing at that identity's directory. If the output equals
     `reported=`, or the command fails because the roster froze on a mismatch with what it recorded locally, it is a real
     fork: do not restart. If it differs from `reported=`, the reporter most likely made up a fake head; check further as
     below;
   - if the reporting device is unavailable or the step above did not match, run it on other trusted devices, compare
     several, and only count outputs with `covered_by_prior_high_water` true (the persisted high-water mark was already at
     least `N` before this run). Afterwards use `pamesh roster show` to check that the entries you signed recently (for
     example a revocation) took effect on those devices (`roster show` syncs normally and advances the high-water mark, so
     run it after `roster head`). Restart as for a fake head only if they all took effect and the hashes equal `local=`;
     otherwise treat it as a real fork and do not restart.

   If the freeze reason instead says `同一位置前后报了两个哈希（先 …，后 …）` (the same device reported two different hashes
   for the same position), the device `signer=` reported two hashes for entry `N` (the two strings after `via=…` in the
   parentheses), and the local roster has no entry `N` yet, so there is no `local=` to compare with. This only happens if
   that device was compromised or the Hub fed it two histories; both are serious, so do not restart here either:
   - first run it on the reporting device. If the command fails because the roster froze on a mismatch with what it
     recorded locally, it is a real fork: do not restart. If the output equals one of the two hashes, or neither, that
     alone cannot tell which case it is; continue as below. If it cannot print a hash, count the device as unavailable;
   - run it on other trusted devices, only count outputs with `covered_by_prior_high_water` true, and afterwards use
     `pamesh roster show` to check that the entries you signed recently took effect (again after `roster head`). Only if
     those outputs agree with each other and with the reporting device's output (skip that comparison if it is
     unavailable), and your signed entries all took effect, revoke the reporting device first and then restart; otherwise
     treat it as a real fork and do not restart.

   The command is read-only: it still syncs the roster from the Hub, but the persisted high-water mark is only checked,
   never advanced, so running it again gives the same verdict. It takes the identity directory's lock, so if a daemon has
   the same directory open it fails with `<dir> 已经有进程在用` (the directory is in use by another process); stop the daemon
   on that device first (in the default layout the daemon uses `<state_dir>/node`, so they do not clash). See
   [specs/e2e.md](specs/e2e.md) §4.1, "peer roster head checkpoints".

---

### 4. Service Units & Privilege Split

Ready-to-edit unit templates are under [`deploy/`](../deploy/):

- **User-level daemon**: [`deploy/pamesh.service`](../deploy/pamesh.service) (`systemctl --user enable --now pamesh`) and macOS [`deploy/com.pamesh.daemon.plist`](../deploy/com.pamesh.daemon.plist). Running `[node].roles = ["member", "hub"]` under a single user account spawns an isolated `pamesh hub-worker` child process, but **a same-UID Hub process cannot drop privileges and shares UID access to the local UDS socket**.
  On Linux a user-level install cannot bind privileged ports such as 80, while the Let's Encrypt HTTP-01 challenge used by `acme_host` must reach `acme_http` (default `[::]:80`) on public port 80. A user-level Hub therefore usually cannot use ACME; use your own certificate (`tls_cert_file` / `tls_key_file`), a self-signed certificate with SPKI pins, or the system-level units.
- **System-level split for public Hubs (recommended)**: run [`deploy/pamesh-hub.service`](../deploy/pamesh-hub.service) (uses `DynamicUser=yes`, or switch to fixed `User=pamesh-hub` per comments inside the unit file for `SIGHUP`/mtime TLS cert hot reload) separately from [`deploy/pamesh-node.service`](../deploy/pamesh-node.service) (`User=pamesh`, `ProtectSystem=strict`, `UMask=0077`).
- **Optional periodic signed upgrades**: [`deploy/pamesh-upgrade@.service`](../deploy/pamesh-upgrade@.service) with [`deploy/pamesh-upgrade.timer`](../deploy/pamesh-upgrade.timer). The install script neither installs nor enables them; automatic upgrades are off by default during alpha. To opt in, install both units, write `/etc/pamesh-upgrade/pamesh.env` (variables are documented in the unit file), then run `systemctl enable --now pamesh-upgrade.timer`. Manual `pamesh upgrade apply` and the timer verify against the same release public key.

Verify daemon health via local UDS CLI commands (set `PAMESH_LOG=debug` / `RUST_LOG=debug` or `-v` for verbose logs):

```bash
pamesh status
pamesh ping <peer_cid>
```

---

### 5. STUN Chain & Third-Party Privacy

When `[link].direct_enabled = true`, `pamesh daemon` assembles and resolves STUN servers as follows:

1. `[link].stun = ["none"]`: disables STUN completely (zero third-party or Hub STUN packets).
2. With custom servers, the daemon appends the configured list after eligible roster Hub STUN entries and disables implicit public fallback. Check the roster for third-party endpoints. DNS failures, empty answers, fake IPs (`198.18.0.0/15`) and DNS results routed through a split-tunnel VPN only remove the affected entries. **A four-second overall timeout discards all addresses, including valid literals.** As with total failure, there are no `srflx` candidates.
3. With an empty list (the default `[]`), the daemon appends the built-in Cloudflare IPv4 and IPv6 literals after eligible roster Hub STUN entries. An overall timeout or empty result returns the built-in pair directly.

The resolver splits entries on commas and trims surrounding whitespace. Whitespace alone does not separate entries. A completed resolution keeps the first eight distinct addresses in order. Seven distinct roster addresses leave room for only one new literal. Eight can displace both defaults.

For a locally configured `[[hub]]`, the daemon skips roster STUN when `disable_stun = true` or all routes are loopback `ws://` URLs. For a Hub without local configuration it skips roster STUN when all addresses are `invalid` or `.invalid` placeholders.

Boundaries of other entry points:

- `pamesh netcheck`: without `--stun` it probes the built-in Cloudflare pair by default; an explicit `--stun` list follows the explicit-list rule above and does not fall back to public STUN; an all-`none` list is a usage error across repeated flags and comma-separated entries. Mixed lists ignore `none`. Do not use the default probe on strict intranets; pass your own STUN server explicitly when diagnosing.
- Direct library use: `pa_gate::resolve_stun_servers` given an empty list uses the built-in default list (the Cloudflare pair, fallback allowed); a non-empty explicit list forbids public fallback; a list containing only `none` returns empty; an explicit list that fails to resolve or times out after 4 seconds returns empty. To distinguish actual user intent from a non-empty assembled list, use `pa_gate::resolve_stun_servers_for_intent` with `StunListIntent`: the default intent keeps the built-in fallback on a 4-second timeout or empty result even with non-empty specs, the explicit intent never falls back, and `none` stays disabled. When using the library without calling these resolvers, `pa_gate::GateOptions::stun_servers` is empty by default and no STUN server is contacted.

---

### 6. Local UDS API Contract (v1)

The daemon listens on a `0600` Unix domain socket (`[api].socket`, defaulting to `$XDG_RUNTIME_DIR/pamesh/api.sock` or `<state_dir>/api.sock`, symlinks rejected, bounded by `[api].max_connections` defaulting to `512`); see [`docs/specs/local-api.md`](specs/local-api.md) for the full normative specification:

- **Framing & error codes**: control messages use a 4-byte big-endian `u32` length prefix followed by UTF-8 JSON (max 64 KiB per frame). Failures include machine-readable `"code"` (`"denied"`, `"roster_stale"`, `"home_unreachable"`, `"transport"`, etc.).
- **Control, event & diagnostic ops**:
  - `{"op":"status"}` → `api_version` (`1`), binary version, active roles, `protocol_version`, `fpr_hex`, mount/roster status, and `hub_worker` status;
  - `{"op":"peers"}` → triggers Hub `who` and returns active roster peers with sanitized route classification, backup flags, and RTT;
  - `{"op":"roster"}` → read-only roster snapshot;
  - `{"op":"link_status","peer":"<optional cid>"}` → local-only link telemetry snapshot (no remote `who`);
  - `{"op":"events"}` → emits an initial `snapshot` frame followed by real-time `state_changed`, `hub_changed`, and `roster_applied` events;
  - `{"op":"ping","peer":"<cid>","count":10,"interval_ms":200,"until_direct":false,"timeout_ms":30000}` → streams `pong` frames followed by a final `done` summary.
- **Stream handoff ops**:
  - `{"op":"open","peer":"<cid>","service":"<name>","params":...}` → checks policy & roster freshness, writes `{"ok":true,"peer":...,"service":...,"result":...,"link":...}`, then hands off the UDS socket as a raw full-duplex byte stream;
  - `{"op":"serve","service":"<name>","class":"<optional data|action>","manual_accept":<optional bool>}` → writes `{"ok":true,"event":"listening",...}`, emits `incoming` with `peer`/`fpr`/`fpr_hex`/`kind`/`person`/`params`/`roster_state`, and either auto-accepts or waits for `{"action":"accept","result":...}` / `{"action":"reject","reason":...}` when `manual_accept=true`.
- **Service classes & freshness guard**: `[[service]]` supports `class = "data" | "action"` and `require_fresh_roster = true|false` (enforced both pre- and post-open as well as on `serve`); `action` is only accepted for built-in action services, so custom services that need the freshness guard use `data` plus `require_fresh_roster = true`; `fwd.tcp` and reserved `pamesh.ping` remain disallowed. When the local identity is a device, inbound `files.push` may only allow `same-person:device`; anything else makes the daemon refuse to start (devices never accept files pushed by nodes).

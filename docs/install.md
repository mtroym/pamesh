# pamesh 安装与运行指南 / Installation & Operations Guide

[中文](#中文) | [English](#english)

---

## 中文

### 1. 安装

#### 方式 A：使用安装脚本（Alpha 预编译产物）

```bash
curl -fsSL https://raw.githubusercontent.com/mtroym/pamesh/main/scripts/install.sh | bash
```

可用参数（或下载后运行 `bash scripts/install.sh --dry-run` 预览）：

- `--channel <alpha|beta|stable>`：发布渠道（默认 `alpha`）；
- `--version <tag>`：指定版本标签（如 `v0.0.1`）；
- `--dir <path>`：安装目录（默认 `~/.local/bin`）。

> 首次安装仅依赖 GitHub HTTPS 证书保证二进制未被篡改；安装完成后，后续升级请使用 `pamesh upgrade`（强制校验发布方 Ed25519 签名清单与 SHA-256 摘要，并保留防降级棘轮）。

#### 方式 B：从源码构建

需要满足根 `Cargo.toml` 中 `rust-version` 要求的 stable Rust：

```bash
cargo build --release -p pamesh
# 产物位于 target/release/pamesh
```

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
   > - 未传 `--recovery-key-out` 时，首次创世会把离线恢复密钥打印到交互终端，后续可用 `--recovery-key-file <0600 文件>` 在自动化脚本中签名。
   > - 创世指定的 **home Hub 不可静默迁移**——它承载永久的名册主链。请将 home Hub 部署在长期在线的主机上，并定期备份 Hub 数据目录（尤其是 `hub.db`）。

3. 为本机或远端节点申请加入名册（未指定 `--dir` 时 `--kind node` 自动落盘到 `<state_dir>/node`）：

   ```bash
   # 在待加入节点执行：
   pamesh pair join --cid node-a --kind node --net-id <net_id> --hub wss://hub.example.com:8443/hub --token-file ~/.config/pamesh/hub.token

   # 在管理设备粘贴一次性配对码并确认：
   pamesh pair accept --as node
   ```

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

守护进程在启用 `[link].direct_enabled = true` 时，按如下顺序组装 STUN 服务器列表：

1. `[link].stun = ["none"]`：立即关闭全部 STUN 查询，完全不联系第三方与名册 Hub 的 STUN（仅用本地主机候选与 Hub 中继）。
2. `[link].stun` 为非空列表：取**「非隧道/非 overlay 名册 Hub 的 STUN + `[link].stun`」**并集，不再追加内置 Cloudflare 兜底。
3. `[link].stun` 为空列表 `[]`（默认）：取**「非隧道/非 overlay 名册 Hub 的 STUN + 内置 Cloudflare STUN 兜底」**并集。

凡在 `[[hub]]` 设置 `disable_stun = true`、仅配置回环 `ws://` 路由、或名册中仅记录 `.invalid` 占位域名的 Hub，均自动跳过其名册自带的 STUN（避免经 TCP 隧道接入时无意义的 UDP 探测）。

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

#### Option A: Installer script (alpha prebuilt binaries)

```bash
curl -fsSL https://raw.githubusercontent.com/mtroym/pamesh/main/scripts/install.sh | bash
```

Supported flags (pass `--dry-run` first to inspect the resolved target and URLs):

- `--channel <alpha|beta|stable>`: release channel (default `alpha`);
- `--version <tag>`: pin a release tag (for example `v0.0.1`);
- `--dir <path>`: destination directory (default `~/.local/bin`).

> The initial install relies on GitHub HTTPS transport security. Once installed, use `pamesh upgrade` for subsequent updates, which enforces Ed25519-signed release manifests, SHA-256 verification, and anti-downgrade ratchet state.

#### Option B: Build from source

Requires stable Rust matching `rust-version` in the workspace `Cargo.toml`:

```bash
cargo build --release -p pamesh
# Binary at target/release/pamesh
```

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
   > - If `--recovery-key-out` is omitted, `init` prints the offline recovery key to an interactive terminal once; later management commands accept `--recovery-key-file <0600 file>`.
   > - The genesis **home Hub is permanent and cannot be silently migrated**. Deploy it on an always-on host and back up `hub.db` regularly.

3. Enroll a daemon node (omitting `--dir` with `--kind node` writes into `<state_dir>/node`):

   ```bash
   # On the node being enrolled:
   pamesh pair join --cid node-a --kind node --net-id <net_id> --hub wss://hub.example.com:8443/hub --token-file ~/.config/pamesh/hub.token

   # On your management device, paste the one-time pairing code:
   pamesh pair accept --as node
   ```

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

When `[link].direct_enabled = true`, `pamesh daemon` builds STUN servers as follows:

1. `[link].stun = ["none"]`: disables STUN completely (zero third-party or Hub STUN packets).
2. Non-empty `[link].stun`: union of `[non-tunnel roster Hub STUNs + [link].stun]`, with **no** third-party Cloudflare fallback added.
3. Empty `[link].stun = []` (default): union of `[non-tunnel roster Hub STUNs + built-in Cloudflare fallback]`.

Hubs configured with `disable_stun = true`, loopback-only `ws://` routes, or `.invalid` placeholder roster addresses are automatically excluded from roster STUN collection.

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

# 运行时签名自升级与发布契约（L1 活规范）

> 本文件定义各个可执行组件（`pa-hub`，以及以后的单一二进制 `pamesh`）的运行时签名自升级、防降级持久化、原子替换回滚、连接优雅排空与发布签发契约。权威核心实现位于 `pa-updater` crate。
>
> **活规范约束**：本文件只引用协议章节号或稳定路径，不写易失效的精确行号引用。

---

## 1. 架构边界与安全公理

### 1.1 分层隔离（`pa-updater`）

- `pa-updater` 为独立自升级底座，全 crate 强制 `#![forbid(unsafe_code)]`，生产代码零 `.unwrap()`、零 `.into_inner()`。
- 内部依赖严格收敛于 [`pa-fs-sec`](../../pa-fs-sec/src/lib.rs) 与基础密码学/TLS 原语，`[dependencies]` 严禁反向依赖 `pa-link`、`pa-hub`、`pa-gate`、`pa-e2e` 或任何上层二进制（由 [`scripts/check-arch.py`](../../scripts/check-arch.py) v3 强制机检）。
- `pa-updater` 只负责验签、防降级判定、流式校验下载、`--version` 自检、原子替换与回滚，不直接接管宿主进程的重启调度；宿主进程通过监听协调器的 `CancellationToken` 执行各自协议层的优雅排空后退出，交由 `systemd` / `launchd` 拉起新二进制。

### 1.2 官方目标平台与编译期版本注入

- 官方发布矩阵固定为 4 个目标三元组（`pa_updater::current_target_triple`）：
  - `x86_64-unknown-linux-gnu`
  - `aarch64-unknown-linux-gnu`
  - `aarch64-apple-darwin`
  - `x86_64-apple-darwin`
- 全部官方二进制（现在是 `pa-hub`，以后加上 `pamesh`）在编译期优先读取非空环境变量 `PA_BUILD_VERSION`，未设置时回退到 `CARGO_PKG_VERSION`，保证发布产物 `--version` 输出与清单版本严格一致。

---

## 2. 发布清单 Schema v1（`release-manifest.json`）

单次发布生成唯一规范清单 `release-manifest.json`（上限 256 KiB）与分离签名 `release-manifest.json.sig`：

| 字段 | 类型 | 校验规则 |
|---|---|---|
| `schema_version` | `u32` | 固定为 `1`，未知版本一律 fail-closed 拒绝 |
| `version` | `string` | 严格 SemVer 2.0.0（禁数字段前导零、**禁止包含 `+build` 元数据**以避免版本序歧义） |
| `min_protocol_version` | `u32` | 最低兼容协议版本（对齐 `pa-link` 的 `LINK_PROTOCOL_VERSION`，超出本地支持上限时拒绝升级） |
| `published_at` | `string` | 发布时间戳（1..=64 字节可见 ASCII，标准 UTC RFC 3339 格式） |
| `channel` | `string` | 发布通道标识（1..=32 字节 `[a-z0-9._-]`，如 `stable`、`beta`、`nightly`） |
| `artifacts` | `map<string, ArtifactEntry>` | 非空确定性有序映射，键名固定为 `<component>-<triple>` |

### 2.1 产物键名与条目校验

- `artifacts` 键名统一采用 **`<component>-<triple>`**，每个组件每个平台一项（如 `pa-hub-<triple>`、`pamesh-<triple>`），运行时查找严格匹配对应组件键名，绝不静默回退到裸 `<triple>`。
- 每个 `ArtifactEntry` 包含：
  - `url`：默认强制 `https://`（显式绑定 `rustls` `ring` `CryptoProvider` + `webpki-roots`），严禁 `@` userinfo、`#fragment` 与 `https -> http` 重定向降级（最多跟随 5 次 3xx 重定向）；仅集成测试显式开启开关时放行字面回环地址（`127.0.0.1` 或 `[::1]`）的明文 HTTP。
  - `sha256`：64 位小写十六进制 SHA-256 摘要；下载流式写入 `0700` 状态目录下的 `0600` 临时文件（`O_NOFOLLOW`），边写边算摘要并以 `subtle::ConstantTimeEq` 恒定时间比对，任一步失败自动清理临时文件。
  - `size`：精确字节数（允许范围 `1..=134_217_728`，即上限 128 MiB），响应长度与实际写入字节数不一致立即中止。
  - `format`：固定为 `"raw"`（裸可执行文件，不引入归档解压攻击面）。

---

## 3. Ed25519 域分离签名与先验签准则

1. **先验签再解析（Verify-Before-Parse）**：`ReleaseManifest::parse_verified` 必须先对网络收到的原始字节流完成严格 Ed25519 验签，通过后才调用 `serde_json` 解析清单结构，杜绝未授权输入触达 JSON 解析器。
2. **协议域分离前缀**：签名原像固定为 `MANIFEST_SIGN_DOMAIN || raw_manifest_bytes`，其中域分离常量为字面字节串 `pa-release-manifest-v1\n`，与名册签名、成员认证及配对令牌彻底隔离。
3. **严格曲线校验与多钥轮换**：
   - `TrustedReleaseKeys` 支持配置 1 把或多把受信任公钥（64 位 hex 或逗号分隔列表），构造期即拒绝空集合、全零公钥、非曲线点、非规范编码及小阶弱点，验签统一调用 `ed25519_dalek::VerifyingKey::verify_strict`。
   - `.sig` 签名文件兼容 64 字节原始二进制、128 字符十六进制与标准 Base64 编码。
   - 离线签名密钥种子在内存中全程以 `zeroize::Zeroizing` 托管，`Debug` 实现与错误消息绝不回显私钥内容。

---

## 4. 防降级与防重放状态机（`upgrade-state.json`）

- 升级状态通过 `pa-fs-sec` 持久化于 `0700` 目录下的 `0600` 文件 `upgrade-state.json`（拒绝符号链接、权限过宽与半写损坏，异常一律 fail-closed）。
- 状态字段包含：`highest_seen_version`、`active_version`、`previous_version`、`applied_pending_restart`、`rolled_back_from`、`last_check_unix`、`consecutive_failures`。
- **单调棘轮与防回滚死循环不变量**：
  - 每次成功验签的远程检查都会单调抬升 `highest_seen_version = max(highest_seen_version, manifest_version)`。
  - 应用升级前强制执行 `check_anti_rollback`：凡满足 `manifest_ver <= current_ver` 或 `manifest_ver < highest_seen_version` 的候选清单，一律以 `RollbackRejected` 拒绝，防止攻击者重放历史合法签名的旧版本清单将节点降级回含已知漏洞的版本。
  - **本地回滚不降棘轮且防自动升级死循环**：管理员或守护进程从 `<exe>.prev` 回滚可执行文件时，`active_version` 更新为实测回滚目标版本，`highest_seen_version` **绝不下调**，同时记录 `rolled_back_from` 为刚撤下的故障版本；后台 `auto_apply` 巡检自动跳过等于 `rolled_back_from` 的清单版本（仅在发布严格更高的修复版本 `ver > rolled_back_from` 或管理员显式升级时清除），避免回滚后立即重复装回同一坏版本。
- 后台巡检默认周期 6 小时（带 ±10% 随机抖动），连续失败按 `5m * 2^(n-1)` 指数退避（封顶 6 小时）。

---

## 5. AMFI / `ETXTBSY` 安全原子替换与 `.prev` 回滚

为同时消除 Linux 写运行中二进制触发的 `ETXTBSY` 与 macOS Apple Mobile File Integrity（AMFI）因就地改写活跃 Mach-O inode 页面哈希缓存而直接下发的 `SIGKILL`，安装器严格遵循**全新 inode 替换协议**：

1. **创建全新 staging inode**：校验父目录与目标槽位均非符号链接后，在目标可执行文件同目录以 `O_CREAT | O_EXCL | O_NOFOLLOW` 新建隐藏临时文件（模式 `0755`），完整拷贝已校验下载内容、`fsync` 文件并**先关闭所有写文件描述符**。
2. **空环境 `--version` 自检**：在 `env_clear()` 干净环境变量与 `Stdio::null()` 标准输入下启动 staging 二进制并传入 `--version`（默认 5 秒超时），核验退出码为 `0` 且标准输出包含目标版本号；自检失败立即删除 staging 文件，原可执行文件与 inode 毫发无损。
   - **`ETXTBSY` 有界重试**：本进程写 staging 文件期间，同进程别的线程 fork 出的子进程会继承写句柄的副本（`O_CLOEXEC` 要等它 exec 才关），这段时间里启动 staging 文件会被 Linux 拒绝（`ETXTBSY`）。启动时遇到 `ETXTBSY` 按 5 ms 起翻倍、封顶 200 ms 退避重试，总共最多 2 秒（`EXEC_BUSY_RETRY_BUDGET`，不计入自检超时）；超时仍忙按自检失败处理。版本探测（`probe_binary_version`）同样适用。
3. **原子备份 `<exe>.prev`**：若原 `<exe>` 存在，先将其拷贝至同目录全新临时 inode（`0755` + `fsync`），再 `rename` 为 `<exe>.prev` 并 `fsync` 父目录。
4. **原子切换目标路径**：调用同文件系统 `rename(staged, <exe>)` 并 `fsync` 父目录，旧进程继续持有旧 inode 安全排空，新拉起进程加载全新 inode。
5. **紧急回滚（`rollback_executable`）**：校验 `<exe>.prev` 为非符号链接常规文件后，同样复制到全新 staging inode、执行 `--version` 自检（`ETXTBSY` 重试同第 2 步），再原子 `rename` 覆盖 `<exe>` 并 `fsync` 父目录。

---

## 6. 优雅排空重启与管理面接口

### 6.1 `pa-link` / `pa-gate` 升级排空（`BYE("upgrade")`）

- `pa-link` 定义协议级关闭原因常量 `BYE_REASON_UPGRADE = "upgrade"`，并在 `LinkNode` / `LinkHost`（及上层封装 [`pa-gate`](gate-policy.md) 的 `Gate` / `GateNode`）暴露有界超时的 `prepare_upgrade_drain(timeout)`。
- 跑 `pa-link` 的上层守护进程在完成新二进制原子替换并落盘 `upgrade-state.json` 后：
  1. 调用 `prepare_upgrade_drain` 向所有活跃确认会话发送携带 `"upgrade"` 原因的通道结束帧与 `BYE` 帧并刷新发送队列，使对端立即感知有序升级并快速重连，无需等待 45 秒心跳超时或 60–90 秒恢复窗口；
  2. 释放端口映射、QUIC 端点与后台轮询任务（有子进程的同步优雅终止子进程）；
  3. 干净退出进程，由宿主服务管理器拉起新版本。

### 6.2 `pa-hub` `1001` 重启与独立运维路由

- `pa-hub` 默认启用 `auto-upgrade` 特性（同时保持 `--no-default-features` 纯核心编译兼容）：后台协调器完成原子替换后触发服务重启信号，向所有在线客户端发送 WebSocket `1001 ("hub restart")` 关闭帧（`pa-client` 收到这个关闭码时不退避、立即重连），排空活跃连接与 linger 任务、干净关闭 SQLite 后退出。
- **管理端点物理隔离**：
  - `GET /hub/version`（只读查询当前运行版本、升级状态快照与最近检查结果）与 `POST /hub/upgrade`（按需触发一次验签检查与应用）**仅注册在独立的 `admin_router` 上**；主客户端入口与直连入口一律返回 `404`。
  - 强制校验 `Authorization: Bearer <admin-token>` 请求头（恒定时间比对），**全路径拒绝 URL `?k=` 查询串传参**，响应固定携带 `Cache-Control: no-store`。

### 6.3 命令行自升级与离线签发子命令

命令行（单一二进制 `pamesh` 的 `upgrade` 子命令）在保留 PAR2 名册协议升级子命令（`show`、`declare`）的基础上，提供二进制自升级与离线发布工具链。下面是要守的约定：

- 运行时运维：`upgrade check`、`upgrade apply`、`upgrade rollback`（支持 `--component` 指定目标组件，默认是命令行自己）。
- 离线发布签发：
  - `upgrade keygen --out-key <path>`：以 `pa_fs_sec::atomic_write_0600` 生成 `0600` 私钥种子文件，仅向标准输出打印 64 位公钥 hex。
  - `upgrade sign-manifest --manifest <path> --out <sig>`：从环境变量（默认 `PAMESH_RELEASE_SIGNING_KEY`）或 `0600` 私钥文件（`--signing-key-file`）读取种子，生成域分离签名文件。
  - `upgrade verify-manifest --manifest <path> --sig <sig> --pubkey <hex>`：使用受信任公钥执行 `ReleaseManifest::parse_verified` 全量严格复核，失败返回非零退出码。

### 6.4 `systemd` `ProtectSystem=strict` 与两种升级执行模型

仓库内长期运行的 `systemd` 服务单元模板（[`deploy/pa-hub@.service`](../../deploy/pa-hub@.service)）默认启用 `ProtectSystem=strict` 与 `DynamicUser=yes`，使二进制目录（模板里是 `/usr/local/bin`）对长生命周期网络暴露进程保持**严格只读**。生产部署明确区分两种受控升级执行路径：

1. **推荐默认硬化模型（进程外特权 `oneshot` 升级器）**：
   - 业务服务自身**不开启** `--auto-upgrade-manifest`，运行期进程对自身二进制目录零写权限，即使遭遇应用层逻辑缺陷也无法篡改磁盘可执行文件；
   - 由独立的 [`deploy/pamesh-upgrade@.service`](../../deploy/pamesh-upgrade@.service) 与 [`deploy/pamesh-upgrade.timer`](../../deploy/pamesh-upgrade.timer)（读取 `/etc/pamesh-upgrade/<instance>.env`，仅对 `/usr/local/bin` 与 `/var/lib/pamesh-upgrade` 开放 `ReadWritePaths=`）定期或按需执行 `pamesh --json upgrade apply --component <comp> --exe <path>`，仅在返回 `"status": "applied"` 时调用 `systemctl try-restart` 触发目标服务优雅排空重启。渠道只在配置了 `PA_UPGRADE_CHANNEL` 时才传，否则用 `pamesh upgrade apply` 自己的默认渠道；定时器不随安装启用。
2. **显式进程内自升级模型（`--auto-upgrade-manifest` / `POST /hub/upgrade`）**：
   - 仅适用于**非 `DynamicUser`** 的固定系统用户部署（或用户态 `launchd` 守护进程）；
   - 必须将该服务的可执行文件放置在该系统用户独占的专用二进制目录中（严禁多服务不同用户混放同一可写目录），并在对应单元的 `ReadWritePaths=` 中显式加入该专用二进制目录与升级状态目录。

---

## 7. 发布签名工作流（还没有）

仓库现在只有 [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) 门禁，没有发布工作流：签名私钥放哪、首装信任根、构建方式等到转公开、发第一个版本时再定。以后的发布工作流必须守住：

1. **第三方 Action 全部固定到经核验的不可变完整 Commit SHA**。
2. **门禁前置与渠道防呆**：`channel = auto` 把正式 SemVer 映射为 `stable`、预发布版本映射为 `beta`，**硬拒绝把预发布版本发布到 `stable` 渠道**；非演练模式下标签不存在立即 fail-closed 中止（绝不静默回退 `HEAD`），在检出的目标提交上跑完整门禁（`scripts/check-arch.py --all` 等）再构建。
3. **四平台锁版本构建**：在 Linux x86_64/ARM64 与 macOS arm64/x86_64 上按精确提交、`--locked` 和 `PA_BUILD_VERSION` 构建全部官方二进制；Apple Mach-O 产物执行 `codesign --force -s -` ad-hoc 签名以满足 AMFI 校验，原生运行器逐一执行 `--version` 冒烟核验。
4. **确定性清单签发与双阶段最小权限隔离**：
   - 打包签名作业只持 `contents: read`，汇总全部 `<component>-<triple>` 裸二进制产物，生成 `https://` 下载 URL，输出字节确定性的 `release-manifest.json`；
   - 演练步骤与正式 `PA_RELEASE_SIGNING_KEY` 签名步骤拆成互斥的步骤，保证演练进程环境中绝不注入正式签名私钥；正式步骤签发后立即用发布公钥执行 `upgrade verify-manifest` 复核并生成 `SHA256SUMS`；
   - 下游独立的发布作业（只在非演练时运行，独占 `contents: write`，**运行环境零接触 `PA_RELEASE_SIGNING_KEY`**）复核 `SHA256SUMS` 后创建 GitHub Release 并挂载全部产物。

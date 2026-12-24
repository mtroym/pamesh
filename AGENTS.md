# 开发约定（pamesh）

给在这个仓库里写代码的人和 agent。文档和注释用中文写，代码标识保持原样。

## 门禁

- 提交前跑 `scripts/verify.sh`（和 CI 一样：`cargo fmt --check`、`python3 scripts/check-arch.py --all`、秘密扫描
  `scripts/check-secrets.py --history` 与 `scripts/check-secrets-tests.py` 自测、clippy `-D warnings` 含 pa-hub 特性矩阵、
  rustdoc 坏链接、测试）。只想快速看一遍用 `--quick`；改了 `pa-interop-tests` 加 `--interop`。
- 可选的提交钩子：`git config --local core.hooksPath .githooks`。钩子调用 [scripts/check-secrets.py](scripts/check-secrets.py)
  扫描暂存内容和敏感路径，保留 `hooks.expectedEmail` 身份检查和 `hooks.secretFiles` 密钥文件内容比对；只报规则和位置，
  不回显秘密原文。钩子和 CI 共用同一套规则：全仓实际读取的敏感环境变量（`PAMESH_TOKEN`、`PAMESH_RELEASE_SIGNING_KEY`、
  `HUBSTRESS_TOKEN`、`HUBSTRESS_ADMIN_TOKEN`、`WSPROBE_TOKEN`、`ADMIN_TOKEN`、`TURN_SECRET`）及 `PA_*` 旧名兼容、
  带引号/空白的赋值、常见令牌和私钥头、`PAK1-` 恢复密钥与 `PA1-` 配对码长文本、敏感文件名/私钥后缀/身份临时文件。
- CI 的 `secret-scan` 作业在仓库转公开后自动生效（私有期按既有 `if` 条件跳过），检查当前分支历史和 PR 新增内容；
  规则里没有整目录排除测试，确认为测试误报时只允许精确到文件/行或把输入改成运行时拼接的合成占位值。
- `.gitignore` 忽略本地令牌（`hub.token`、`hub-token`、`admin-token`、`turn-secret` 等）、`recovery.key`、
  `identity.json`/`state.json` 等身份状态文件、TLS 私钥后缀（`*.key`、`*.pem` 等）和 `.identity.json.*` 等原子写入残留；
  不要为了绕过忽略规则把真实密钥或身份文件强行加入仓库。
- 令牌、私钥、恢复密钥、签名私钥种子任何时候都不进仓库、不打印、不写进测试快照。测试用的地址用文档段
  （`192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24`、`2001:db8::/32`）和 `example.com`。

## 分层护栏（`scripts/check-arch.py` 机检）

- Layer 0 `pa-proto`；Layer 0.5 `pa-netenv`、`pa-fs-sec`、`pa-updater`；Layer 1 `pa-e2e`；Layer 2 `pa-link`、`pa-client`、`pa-hub`；
  Layer 3 `pa-gate`；Layer 3.5 `pamesh-runtime`；应用 `pamesh`；工具 `linkprobe`。依赖只能往下指。
- Layer 2 的三个引擎互不依赖（开发依赖的例外登记在 `arch-allowlist.toml`，要写根因和收敛条件）；`pa-hub` 不依赖 `pa-client`、`pa-link`、`pa-gate`。
- 只有 `pa-link`、`pa-gate`、`linkprobe` 能直接依赖 `pa-link`；上层应用一律经 `pa-gate`，`pa-gate` 的公开签名不出现、不重导出 `pa_link` 类型。
- `pa-updater` 只能依赖 `pa-fs-sec`、`pa-proto`、`pa-netenv`。
- `pa-proto`、`pa-e2e`、`pa-fs-sec`、`pa-gate`、`pa-updater`、`pamesh-runtime`、`pamesh` 必须 `#![forbid(unsafe_code)]`（机检）；别的 crate 里的 `unsafe` 只用在
  系统调用边界，每处写清为什么安全。生产代码不用 `.into_inner()` 吞锁中毒。
- 依赖版本在根 `Cargo.toml` 的 `[workspace.dependencies]` 里统一声明，成员用 `workspace = true` 继承；`Cargo.lock` 里出现新的多主版本要先登记豁免。
- 尺寸：生产 `.rs` 里内联 `#[cfg(test)] mod` 块不超过 150 行；入口和胶水文件生产行数不超过 600 行，其余生产模块不超过 1,000 行。
  `arch-baseline.toml` 里的存量只降不升。

## 代码

- 格式按仓库的 `rustfmt.toml`（`max_width = 140`）；clippy 零告警。
- 协议行为以 Rust 实现和测试为准。改线上格式、名册规则、隔离边界或安全公理的，同一个提交里同步改 `docs/specs/` 对应的规范。
- 修 bug 先写能复现的测试，修完留作回归测试；关键检查做变异检查（把修法反过来，确认测试会挂）。
- 内存：每条连接、每个进程空闲时占的内存压到最小；缓冲和队列都要有上限、按实际需要定大小，用到库的默认缓冲也要核对。
  改了就用 `footprint <pid>` 量（macOS 的 RSS 不算换出去的页），不凭估计。
- 注释写「为什么」：理由用普通的话写在原处，不引用 issue 号、审查意见的编号、仓库外的文档或日期。

## 文档

- 四层：线上契约与安全公理在 `docs/specs/`；代码契约在各 crate `src/lib.rs` 顶部；架构说明在 `docs/architecture.md`（只写分层和各部分怎么配合，
  协议细节以规范为准）；对外变更记录在 `CHANGELOG.md`。
- `docs/specs/` 自成一体：规范之间可以互相引用（写法 `docs/specs/<文件>.md §N`），不引用仓库外的文档。代码注释引用规范时也用这个写法；
  规范里已有的小节号不重排，要补的内容加在小节末尾或文末新起一节。
- 活规范（`README.md`、`AGENTS.md`、`docs/specs/`）不写 `文件:行号`、`#L行号` 这类易失效的引用，引用协议用章节号或稳定路径；
  文档里的相对链接要能解析到仓库里的文件（`check-arch.py` 会查）。
- 对外可见的改动在 `CHANGELOG.md` 的 Unreleased 一节记一笔。

#!/usr/bin/env bash
# 本地或任意一台构建机上跑和 CI（.github/workflows/ci.yml）同样的门禁。在仓库根目录执行：
#
#   scripts/verify.sh               fmt、架构护栏、第三方许可证、秘密扫描与自测、clippy（含 pa-hub 特性矩阵）、rustdoc、测试（含 pa-hub 特性矩阵）
#   scripts/verify.sh --quick       只跑 fmt、架构护栏、第三方许可证、秘密扫描与自测和 clippy -D warnings
#   scripts/verify.sh --interop     另外跑独立 workspace pa-interop-tests 的 clippy 和测试（不在默认 CI 里）
#   scripts/verify.sh --workflows   另外用 scripts/check-workflows.py 校验工作流（要 actionlint 或 PyYAML）
#   scripts/verify.sh --cargo-only  跳过 fmt、架构护栏、许可证和秘密扫描检查，只跑 cargo 那几步。给只收到源码副本、没有 .git 的构建机用；
#                                   这时 fmt、check-arch.py、third-party-licenses.py 和 check-secrets.py 要在有 .git 的那份工作区里另跑
#
# 需要 stable Rust（rust-version 见 Cargo.toml）和 python3。任何一步失败就停下、退出非零。
set -euo pipefail
cd "$(dirname "$0")/.."

quick=0 interop=0 workflows=0 cargo_only=0
for a in "$@"; do
  case "$a" in
    --quick) quick=1 ;;
    --interop) interop=1 ;;
    --workflows) workflows=1 ;;
    --cargo-only) cargo_only=1 ;;
    -h | --help) sed -n '2,11p' "$0"; exit 0 ;;
    *) echo "verify.sh：不认识的参数 $a" >&2; exit 2 ;;
  esac
done

step() { printf '\n==> %s\n' "$*"; }

if [ "$cargo_only" = 0 ]; then
  step "cargo fmt --check"
  cargo fmt --all -- --check
  step "架构护栏 check-arch.py --all"
  python3 scripts/check-arch.py --all
  step "第三方许可证清单和全文 third-party-licenses.py --check"
  python3 scripts/third-party-licenses.py --check
  step "秘密扫描 check-secrets.py --history 与自测"
  python3 scripts/check-secrets.py --history
  python3 scripts/check-secrets-tests.py
fi
if [ "$workflows" = 1 ]; then
  step "工作流校验 check-workflows.py"
  python3 scripts/check-workflows.py
fi

step "clippy（workspace + 特性矩阵）"
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy -p pa-hub --no-default-features --all-targets --locked -- -D warnings
cargo clippy -p pa-hub --no-default-features --features turn --all-targets --locked -- -D warnings
cargo clippy -p pamesh --no-default-features --features link --all-targets --locked -- -D warnings
[ "$quick" = 1 ] && { step "完成（--quick）"; exit 0; }

step "rustdoc（intra-doc 链接坏了算失败）"
RUSTDOCFLAGS="-D rustdoc::broken-intra-doc-links" cargo doc --workspace --no-deps --locked

step "测试（workspace + 特性矩阵）"
cargo test --workspace --no-fail-fast --locked
cargo test -p pa-hub --no-default-features --no-fail-fast --locked
cargo test -p pa-hub --no-default-features --features turn --no-fail-fast --locked
cargo test -p pamesh --no-default-features --features link --no-fail-fast --locked

if [ "$interop" = 1 ]; then
  step "pa-interop-tests（独立 workspace）"
  cargo fmt --manifest-path pa-interop-tests/Cargo.toml --all -- --check
  cargo clippy --manifest-path pa-interop-tests/Cargo.toml --all-targets --locked -- -D warnings
  cargo test --manifest-path pa-interop-tests/Cargo.toml --no-fail-fast --locked
fi
step "全部通过"

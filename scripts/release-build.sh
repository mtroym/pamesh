#!/usr/bin/env bash
# 按发布口径构建 pamesh：把构建机上的绝对路径重映射成固定前缀、去掉调试信息，再用 check-artifact-strings.py 查一遍。
# 不这样做的话，panic 位置和依赖的源码路径会把构建机的家目录、账号名、crates 镜像目录名原样编进二进制。
#
# 用法（在要出产物的那台机器上，仓库根目录或任意子目录执行）：
#   scripts/release-build.sh --target <triple> [--version <x.y.z>] [--deny-file <私有词表>]...
#
# 例：scripts/release-build.sh --target x86_64-unknown-linux-gnu --version 0.0.1
# 成功时最后一行是产物路径。--deny-file 原样传给 check-artifact-strings.py。
set -euo pipefail

target=""
version=""
deny_args=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    --target) target="${2:?--target 缺参数}"; shift 2 ;;
    --version) version="${2:?--version 缺参数}"; shift 2 ;;
    --deny-file) deny_args+=(--deny-file "${2:?--deny-file 缺参数}"); shift 2 ;;
    -h | --help) sed -n '2,8p' "$0"; exit 0 ;;
    *) echo "release-build：不认识的参数 $1" >&2; exit 2 ;;
  esac
done
[ -n "$target" ] || { echo "release-build：缺少 --target" >&2; exit 2; }

cd "$(dirname "$0")/.."
root=$(pwd -P)
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
rustup_home="${RUSTUP_HOME:-$HOME/.rustup}"

# rustc 对多条 --remap-path-prefix 从后往前找第一个匹配的，所以从宽到窄排：家目录兜底，
# 然后是工具链、crates 源码、仓库本身。每个路径的原样和解析掉符号链接后的形式都映射。
flags=()
add_map() {
  local from="$1" to="$2" p
  # 目录不存在时第二项是空串，跳过；用 if 而不是 `&&`，免得最后一条判断为假时函数返回非零、在 set -e 下静默退出
  for p in "$from" "$(cd "$from" 2>/dev/null && pwd -P || true)"; do
    if [ -n "$p" ]; then
      flags+=("--remap-path-prefix=${p%/}=${to}")
    fi
  done
  return 0
}
add_map "$HOME" "~"
add_map "$rustup_home" "/rustup"
add_map "$cargo_home" "/cargo"
# registry/src 下的目录名带着 crates 镜像的域名，统一成一个名字
if [ -d "$cargo_home/registry/src" ]; then
  for d in "$cargo_home"/registry/src/*/; do
    if [ -d "$d" ]; then add_map "${d%/}" "/cargo/registry/src/crates"; fi
  done
fi
# 构建脚本生成的文件（OUT_DIR）在 target 目录下；target 放在仓库外时单独映射
if [ -n "${CARGO_TARGET_DIR:-}" ]; then add_map "$CARGO_TARGET_DIR" "/target"; fi
add_map "$root" "/pamesh"

# 用 CARGO_ENCODED_RUSTFLAGS（\x1f 分隔）是为了路径里有空格也不被拆开；调用方原有的 rustflags 接在前面。
sep=$'\x1f'
encoded="${CARGO_ENCODED_RUSTFLAGS:-}"
if [ -z "$encoded" ] && [ -n "${RUSTFLAGS:-}" ]; then
  read -r -a rf <<<"$RUSTFLAGS"
  # RUSTFLAGS 只有空白时 rf 是空数组，bash 3.2 在 set -u 下展开 ${rf[*]} 会报未定义
  if [ "${#rf[@]}" -gt 0 ]; then encoded=$(IFS="$sep"; echo "${rf[*]}"); fi
fi
for f in "${flags[@]}"; do
  encoded="${encoded:+${encoded}${sep}}${f}"
done

echo "release-build：构建 ${target}${version:+（version=${version}）}，路径重映射 ${#flags[@]} 条" >&2
env -u RUSTFLAGS \
  CARGO_ENCODED_RUSTFLAGS="$encoded" \
  CARGO_PROFILE_RELEASE_STRIP=debuginfo \
  ${version:+PA_BUILD_VERSION="$version"} \
  cargo build --release --locked --target "$target" -p pamesh --bin pamesh

out="${CARGO_TARGET_DIR:-$root/target}/${target}/release/pamesh"
# macOS 自带 bash 3.2 下空数组配 set -u 会报未定义，用 ${a[@]+…} 的写法绕开
python3 scripts/check-artifact-strings.py "$out" ${deny_args[@]+"${deny_args[@]}"}
echo "$out"

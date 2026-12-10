#!/usr/bin/env bash
# 用调用方给的 Linux 版加上本机构建并临时签名的 macOS 版 pamesh，生成发布清单（Schema v1）、签名和 SHA256SUMS。
#
# 用法：
#   scripts/release-local.sh \
#     --version 0.0.1 --channel alpha \
#     --asset-base-url https://github.com/<owner>/<repo>/releases/download \
#     --linux-bin <x86_64-unknown-linux-gnu 的 pamesh 二进制> \
#     --signing-key-file <0600 发布私钥种子文件> \
#     --pubkey-file <发布公钥 hex 文件> \
#     --out-dir /tmp/pamesh-release-0.0.1 \
#     [--deny-file <仓库外的私有词表>]...
#
# 产物放在 --out-dir：pamesh-<target>、THIRD-PARTY-NOTICES.txt、release-manifest.json、release-manifest.json.sig、SHA256SUMS。
# 清单里的下载地址由 --asset-base-url 和 v<version> 拼出，脚本里不写死任何地址。
# Linux 版在哪台机器构建由发布人决定，但要用 `scripts/release-build.sh --target x86_64-unknown-linux-gnu --version <版本>`
# 构建；这里核对它是 x86_64 ELF，并和本机构建的 macOS 版一样过 scripts/check-artifact-strings.py，带着构建机路径的不收。
# 本机检查只认得本机的家目录、账号名和主机名；Linux 构建机的账号名、主机名要写进 --deny-file 的词表，才查得到。
set -euo pipefail

version=""
channel=""
asset_base_url=""
linux_bin=""
signing_key_file=""
pubkey_file=""
out_dir=""
deny_args=()

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version) version="$2"; shift 2 ;;
    --channel) channel="$2"; shift 2 ;;
    --asset-base-url) asset_base_url="$2"; shift 2 ;;
    --linux-bin) linux_bin="$2"; shift 2 ;;
    --signing-key-file) signing_key_file="$2"; shift 2 ;;
    --pubkey-file) pubkey_file="$2"; shift 2 ;;
    --out-dir) out_dir="$2"; shift 2 ;;
    --deny-file) deny_args+=(--deny-file "$2"); shift 2 ;;
    -h | --help) sed -n '2,18p' "$0"; exit 0 ;;
    *) echo "release-local：不认识的参数 $1" >&2; exit 2 ;;
  esac
done

[ -n "$version" ] || { echo "release-local：缺少 --version" >&2; exit 2; }
# 渠道不给默认值：客户端默认只收 alpha，静默落到别的渠道会让已装的机器永远看不到这一版
[ -n "$channel" ] || { echo "release-local：缺少 --channel" >&2; exit 2; }
[ -n "$asset_base_url" ] || { echo "release-local：缺少 --asset-base-url" >&2; exit 2; }
[ -n "$linux_bin" ] || { echo "release-local：缺少 --linux-bin" >&2; exit 2; }
[ -n "$signing_key_file" ] || { echo "release-local：缺少 --signing-key-file" >&2; exit 2; }
[ -n "$pubkey_file" ] || { echo "release-local：缺少 --pubkey-file" >&2; exit 2; }
[ -n "$out_dir" ] || { echo "release-local：缺少 --out-dir" >&2; exit 2; }

if [[ "$version" == v* ]] || [[ "$version" == *+* ]]; then
  echo "release-local：--version 不能带前缀 v 或 +build 元数据：$version" >&2
  exit 2
fi
if [[ "$version" == *-* ]] && [ "$channel" = "stable" ]; then
  echo "release-local：预发布版本 $version 不能发到 stable 渠道" >&2
  exit 2
fi
if [[ "$asset_base_url" != https://* ]]; then
  echo "release-local：--asset-base-url 必须是 https:// 地址" >&2
  exit 2
fi
[ -f "$linux_bin" ] || { echo "release-local：--linux-bin 不是文件：$linux_bin" >&2; exit 2; }
case "$(file -b "$linux_bin")" in
  *ELF\ 64-bit*x86-64*) ;;
  *) echo "release-local：--linux-bin 不是 x86_64 ELF：$(file -b "$linux_bin")" >&2; exit 2 ;;
esac

cd "$(dirname "$0")/.."

# 许可证全文要和这次编进去的依赖对得上，过期了先重新生成再发
python3 scripts/third-party-licenses.py --check

mkdir -p "$out_dir"
out_dir=$(cd "$out_dir" && pwd -P)

linux_target="x86_64-unknown-linux-gnu"
mac_target="aarch64-apple-darwin"

echo "release-local：[1/4] 收取 ${linux_target}"
dst="${out_dir}/pamesh-${linux_target}"
rm -f "$dst"
cp "$linux_bin" "$dst"
chmod 0755 "$dst"
# 本机跑不了 Linux 版，版本号只能靠二进制里嵌的字符串粗查；真正的版本自检在目标机升级时做
if ! LC_ALL=C grep -a -q -F "$version" "$dst"; then
  echo "release-local：${linux_bin} 里找不到版本号 ${version}，是否忘了设 PA_BUILD_VERSION？" >&2
  exit 1
fi
python3 scripts/check-artifact-strings.py "$dst" ${deny_args[@]+"${deny_args[@]}"}

echo "release-local：[2/4] 本机构建 ${mac_target}（version=${version}）"
mac_built=$(scripts/release-build.sh --target "$mac_target" --version "$version" ${deny_args[@]+"${deny_args[@]}"} | tail -n 1)
mac_dst="${out_dir}/pamesh-${mac_target}"
rm -f "$mac_dst"
cp "$mac_built" "$mac_dst"
chmod 0755 "$mac_dst"
# macOS 上替换二进制前要先删再拷，并做临时签名，否则内核会拒绝运行
codesign --force -s - "$mac_dst"
codesign --verify --verbose=2 "$mac_dst"
ver_out=$("$mac_dst" --version)
echo "  已验证：$(basename "$mac_dst") -> ${ver_out}"
case "$ver_out" in
  *"$version"*) ;;
  *) echo "release-local：--version 输出里没有 ${version}：${ver_out}" >&2; exit 1 ;;
esac

echo "release-local：[3/4] 生成 release-manifest.json 并签名、验签"
export RL_OUT_DIR="$out_dir" RL_VER="$version" RL_CHAN="$channel" RL_BASE="$asset_base_url"
python3 - <<'PY'
import datetime, hashlib, json, os, pathlib, sys

out_dir = pathlib.Path(os.environ["RL_OUT_DIR"])
version = os.environ["RL_VER"]
channel = os.environ["RL_CHAN"]
tag = f"v{version}"
base = os.environ["RL_BASE"].strip().rstrip("/")
if "{tag}" in base:
    prefix = base.replace("{tag}", tag).rstrip("/")
elif base.endswith(f"/{tag}"):
    prefix = base
else:
    prefix = f"{base}/{tag}"

# 与 pa-updater 的单个产物上限一致，超了客户端会拒收
max_bytes = 128 * 1024 * 1024
artifacts = {}
for target in ("aarch64-apple-darwin", "x86_64-unknown-linux-gnu"):
    key = f"pamesh-{target}"
    fp = out_dir / key
    size = fp.stat().st_size
    if size <= 0 or size > max_bytes:
        sys.exit(f"产物 {key} 大小不合法：{size}")
    artifacts[key] = {
        "url": f"{prefix}/{key}",
        "sha256": hashlib.sha256(fp.read_bytes()).hexdigest(),
        "size": size,
        "format": "raw",
    }

manifest = {
    "schema_version": 1,
    "version": version,
    "min_protocol_version": 1,
    "published_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "channel": channel,
    "artifacts": dict(sorted(artifacts.items())),
}
raw = json.dumps(manifest, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
(out_dir / "release-manifest.json").write_bytes(raw)
print(f"已写 release-manifest.json（{len(raw)} 字节，{len(artifacts)} 个产物，前缀 {prefix}）")
PY

manifest_path="${out_dir}/release-manifest.json"
sig_path="${out_dir}/release-manifest.json.sig"
"$mac_dst" upgrade sign-manifest --manifest "$manifest_path" --signing-key-file "$signing_key_file" --out "$sig_path"
"$mac_dst" upgrade verify-manifest --manifest "$manifest_path" --sig "$sig_path" --pubkey-file "$pubkey_file"

echo "release-local：[4/4] 附上第三方许可证全文，生成并校验 SHA256SUMS"
cp THIRD-PARTY-NOTICES.txt "${out_dir}/THIRD-PARTY-NOTICES.txt"
(
  cd "$out_dir"
  LC_ALL=C shasum -a 256 pamesh-* THIRD-PARTY-NOTICES.txt release-manifest.json release-manifest.json.sig > SHA256SUMS
  shasum -a 256 -c SHA256SUMS
)
echo "release-local：全部完成 -> $out_dir"

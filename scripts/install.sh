#!/usr/bin/env bash
set -euo pipefail

# pamesh 二进制安装脚本（默认安装至 ~/.local/bin）。
# 说明：首次安装依赖 GitHub HTTPS 通道完整性；安装完成后的升级建议改用 `pamesh upgrade` 的 Ed25519 签名验证。

REPO="mtroym/pamesh"
CHANNEL="alpha"
VERSION=""
BIN_DIR="${HOME}/.local/bin"
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: install.sh [options]
  --version <tag>     Install a specific release tag (e.g. v0.0.1)
  --channel <name>    Release channel when --version is omitted (default: alpha)
  --dir <path>        Destination directory for pamesh binary (default: ~/.local/bin)
  --dry-run           Print detected platform, URLs, and target path without downloading
  -h, --help          Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      VERSION="${2:?--version requires an argument}"
      shift 2
      ;;
    --channel)
      CHANNEL="${2:?--channel requires an argument}"
      shift 2
      ;;
    --dir)
      BIN_DIR="${2:?--dir requires an argument}"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

detect_triple() {
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"
  case "${os}:${arch}" in
    Linux:x86_64|Linux:amd64)
      echo "x86_64-unknown-linux-gnu"
      ;;
    Linux:aarch64|Linux:arm64)
      echo "aarch64-unknown-linux-gnu"
      ;;
    Darwin:arm64|Darwin:aarch64)
      echo "aarch64-apple-darwin"
      ;;
    Darwin:x86_64)
      echo "x86_64-apple-darwin"
      ;;
    *)
      echo "Unsupported OS/arch: ${os}/${arch}" >&2
      exit 1
      ;;
  esac
}

sha256_check() {
  local file="$1"
  local expected="$2"
  local actual
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$file" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$file" | awk '{print $1}')"
  else
    echo "Neither sha256sum nor shasum found; cannot verify download." >&2
    exit 1
  fi
  if [[ "$actual" != "$expected" ]]; then
    echo "SHA-256 mismatch: expected ${expected}, got ${actual}" >&2
    exit 1
  fi
}

TRIPLE="$(detect_triple)"
ARTIFACT="pamesh-${TRIPLE}"

if [[ -n "$VERSION" ]]; then
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
else
  BASE_URL="https://github.com/${REPO}/releases/download/${CHANNEL}"
fi

BIN_URL="${BASE_URL}/${ARTIFACT}"
SUMS_URL="${BASE_URL}/SHA256SUMS"

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "target_triple=${TRIPLE}"
  echo "artifact_url=${BIN_URL}"
  echo "checksum_url=${SUMS_URL}"
  echo "install_path=${BIN_DIR}/pamesh"
  exit 0
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading ${BIN_URL} ..."
curl -fsSL --proto '=https' --tlsv1.2 "$BIN_URL" -o "${TMP_DIR}/pamesh"
curl -fsSL --proto '=https' --tlsv1.2 "$SUMS_URL" -o "${TMP_DIR}/SHA256SUMS"

EXPECTED_SHA="$(awk -v name="$ARTIFACT" '$2 == name || $2 == ("*" name) {print $1; exit}' "${TMP_DIR}/SHA256SUMS")"
if [[ -z "$EXPECTED_SHA" ]]; then
  echo "Checksum entry for ${ARTIFACT} not found in SHA256SUMS" >&2
  exit 1
fi
sha256_check "${TMP_DIR}/pamesh" "$EXPECTED_SHA"

mkdir -p "$BIN_DIR"
chmod 0755 "${TMP_DIR}/pamesh"
STAGE_BIN="${BIN_DIR}/.pamesh.new.$$"
trap 'rm -rf "$TMP_DIR" "$STAGE_BIN"' EXIT
cp "${TMP_DIR}/pamesh" "$STAGE_BIN"
chmod 0755 "$STAGE_BIN"
mv -f "$STAGE_BIN" "${BIN_DIR}/pamesh"

echo "Installed pamesh to ${BIN_DIR}/pamesh"
echo "Reminder: initial install relies on GitHub HTTPS; use 'pamesh upgrade' for Ed25519-verified updates."

#!/usr/bin/env python3
"""架构护栏：零编译、零外部依赖（只用标准库 tomllib）。

两种用法：
  python3 scripts/check-arch.py --all [--base-ref <ref>]  全库扫描（CI 自动识别 PR merge-base 或 main 的 HEAD~1）
  python3 scripts/check-arch.py --staged                  只查暂存内容（给 .githooks/pre-commit 用）

检查项（规则说明见 AGENTS.md「分层护栏」）：
  分层依赖：Layer 0（pa-proto）依赖白名单；pa-updater 只许依赖底层原语；Layer 2（pa-link、pa-client、pa-hub）
  生产零互依、开发依赖只许登记项；pa-hub 禁依赖 pa-client（没有 Hub 到 Hub 的通道）；除 pa-gate 和 linkprobe 以外的
  成员禁止直接依赖 pa-link；pa-gate 公开 API 禁止出现 pa_link 类型；pa-hub 禁止导入 pa_proto::Up；
  核心成员禁 webrtc/rtc 直接依赖；pa-interop-tests 的依赖边界与主版本对齐；
  #![forbid(unsafe_code)]（覆盖 lib.rs 与 main.rs）与受控 crate 零 unsafe；
  核心成员外部直接依赖必须继承 [workspace.dependencies]；tokio-tungstenite 禁 default-features = true 和内置 TLS；
  直接依赖与 Cargo.lock 全量传递依赖多主版本校验；全仓零 Go；
  活规范禁行号和本地笔记目录外链、文档相对链接断链检查；
  内联 #[cfg(test)] ≤ 150 行、生产行数硬上限（入口 600、其余 1000）与棘轮；
  生产代码 `.into_inner(` 棘轮（受控 crate 硬上限 0）。

设计取舍：
  - 不解析 Rust AST，只做按行/按块的文本检查；测试块用带字符串和注释处理的花括号
    配对，避免 JSON 字符串里的括号把范围算错。
  - 所有“历史超标”都记在 arch-baseline.toml，只降不升；清零后删条目。
  - --staged 读取 index 里的内容（git show :path），不是工作区文件，避免“暂存一份、
    工作区另一份”绕过；--all 支持 --base-ref（CI 下自动识别 PR merge-base / push HEAD~1），封堵 --no-verify 绕过。
"""

from __future__ import annotations

import argparse
import hashlib
import os
import posixpath
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GIT = ["git", "-C", str(ROOT)]
STAGE = 2
GUARD_VERSION = 3

LAYER2 = ("pa-link", "pa-client", "pa-hub")
UNSAFE_CRATES = (
    "pa-proto", "pa-e2e", "pa-gate", "pa-fs-sec", "pa-updater", "pamesh-runtime", "pamesh", "pa-interop-tests",
)
# 允许直接依赖 pa-link 的 workspace 成员：pa-link 自己、Layer 3 的 pa-gate，以及诊断工具 linkprobe（白名单）。
# 其余成员（包括 pamesh 等产品层 crate）只能经 pa-gate 用 Link。
LINK_DIRECT_ALLOWED = {"pa-link", "pa-gate", "linkprobe"}
# pa-interop-tests 是独立 excluded 互操作测试包，仅允许路径依赖 pa-hub / pa-link / pa-proto。
INTEROP_ALLOWED_INTERNAL = {"pa-hub", "pa-link", "pa-proto"}
TUNGSTENITE_FORBIDDEN_FEATURES_RE = re.compile(r"^(?:native-tls|rustls-tls|__rustls-tls)")
# pa-updater 是独立自升级底座，只许依赖这几个底层原语；任何其他仓库内 crate（网络引擎、E2E、网关、
# 产品层，包括以后新增的）一律不许反向拉入，开发和构建依赖也算。
UPDATER_ALLOWED_INTERNAL = {"pa-fs-sec", "pa-proto", "pa-netenv"}
# 已清零 `.into_inner(` 的生产受控 crate 集合：硬上限为 0，出现一次立即违规，且禁止记入基线。
ZERO_INTO_INNER_CRATES = {
    "pa-proto", "pa-e2e", "pa-gate", "pa-fs-sec", "pa-netenv",
    "pa-updater", "pa-hub", "pa-client", "pa-link", "pamesh-runtime", "pamesh", "linkprobe",
}
INTO_INNER_RE = re.compile(r"\.into_inner\s*\(")

# pa-proto 的生产依赖：sha2 是唯一允许的密码学/哈希依赖；其余是纯编解码工具。
LAYER0_ALLOWED_DEPS = {"sha2", "base64", "hex", "serde", "serde_json"}
LAYER0_RISKY = re.compile(
    r"^(?:tokio|axum|quinn|tungstenite|tokio-tungstenite|rustls|tokio-rustls|"
    r"snow|ring|hmac|sha1|md-5|sha2-asm|aes-gcm|chacha20poly1305|"
    r"ed25519-dalek|x25519-dalek|curve25519-dalek|hkdf|hpke|zeroize)$"
)

LIVE_SPEC_PATTERNS = (
    ("行号引用 #L<行号>", re.compile(r"#L\d+")),
    ("行号引用 <文件>:<行号>", re.compile(
        r"\b[A-Za-z0-9_./-]+\.(?:rs|go|py|sh|md|toml|ya?ml|json|html|js|mjs|ts|css|"
        r"service|tmpl|lock):\d+\b")),
    ("裸行号 :<行号>", re.compile(r"(?:^|[\s（(]):\d{1,5}(?=$|[\s，。；、)）])")),
    (".omc/ 外链", re.compile(r"\.omc/")),
)

# 测试 cfg 的候选属性：#[cfg(test)]、#[cfg(all(test, unix))]、#[cfg(any(test, ...))] 等。
# 属性内容在 test_spans 里去掉字符串字面量后再判断有没有独立的 test 标识符。
cfg_header_re = re.compile(r"^[ \t]*#\[cfg\(([^\]]*)\]", re.MULTILINE)


def cfg_is_test(attr: str) -> bool:
    attr = re.sub(r'"(?:\\.|[^"\\])*"', '""', attr)
    return re.search(r"\btest\b", attr) is not None


class Report:
    def __init__(self) -> None:
        self.violations: list[tuple[str, int | None, str]] = []
        self.warnings: list[tuple[str, int | None, str]] = []

    def fail(self, path: str, line: int | None, msg: str) -> None:
        self.violations.append((path, line, msg))

    def warn(self, path: str, line: int | None, msg: str) -> None:
        self.warnings.append((path, line, msg))

    def emit(self) -> int:
        for path, line, msg in self.warnings:
            loc = f"{path}:{line}" if line else path
            print(f"check-arch: 提示 {loc}: {msg}")
        for path, line, msg in self.violations:
            loc = f"{path}:{line}" if line else path
            print(f"check-arch: 违规 {loc}: {msg}", file=sys.stderr)
        if self.violations:
            print(f"check-arch: {len(self.violations)} 条违规", file=sys.stderr)
            return 1
        return 0


def git(*args: str, check: bool = True) -> bytes:
    p = subprocess.run(GIT + list(args), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if check and p.returncode != 0:
        err = p.stderr.decode("utf-8", "replace").strip()
        raise SystemExit(f"check-arch: git {' '.join(args)} 失败：{err}")
    return p.stdout


def branch_name() -> str:
    """直接读 .git/HEAD，省一次 git 子进程；CI detached HEAD 下回退识别 GITHUB_HEAD_REF / GITHUB_REF。"""
    dotgit = ROOT / ".git"
    try:
        if dotgit.is_file():
            text = dotgit.read_text(errors="replace").strip()
            if text.startswith("gitdir:"):
                dotgit = (ROOT / text.split(":", 1)[1].strip()).resolve()
        head = (dotgit / "HEAD").read_text(errors="replace").strip()
        if head.startswith("ref: refs/heads/"):
            return head[len("ref: refs/heads/"):]
    except OSError:
        pass
    out = git("rev-parse", "--abbrev-ref", "HEAD", check=False).decode().strip()
    if out and out != "HEAD":
        return out
    gh_head = os.environ.get("GITHUB_HEAD_REF", "").strip()
    if gh_head:
        return gh_head
    gh_ref = os.environ.get("GITHUB_REF", "").strip()
    if gh_ref.startswith("refs/heads/"):
        return gh_ref[len("refs/heads/"):]
    return out or "HEAD"


def _parse_name_status(raw: bytes) -> tuple[list[tuple[str, str]], dict[str, tuple[str, str]]]:
    """解析 git diff --name-status -z，返回 (entries, renames)。

    entries 是 [(首字母, path)]，改名/复制时另补一条旧路径的 D；
    renames 是 {new_path: (完整状态如 R100, old_path)}，仅记录 R。
    """
    parts = raw.decode("utf-8", "surrogateescape").split("\0")
    entries: list[tuple[str, str]] = []
    renames: dict[str, tuple[str, str]] = {}
    i = 0
    while i < len(parts) and parts[i]:
        st = parts[i]
        i += 1
        if st[0] in ("R", "C"):
            old, new = parts[i], parts[i + 1]
            i += 2
            entries.append((st[0], new))
            entries.append(("D", old))
            if st[0] == "R":
                renames[new] = (st, old)
        else:
            entries.append((st[0], parts[i]))
            i += 1
    return entries, renames


def staged_entries() -> tuple[list[tuple[str, str]], dict[str, tuple[str, str]]]:
    """返回 ([(status, path)], {new_path: (R100, old_path)})；显式 -M 保证纯搬迁可识别。"""
    raw = git("diff", "--cached", "-M", "--name-status", "-z")
    return _parse_name_status(raw)


def worktree_changes(paths: list[str] | None = None) -> list[tuple[str, str]]:
    """--all 模式下看未提交改动（index + 工作区）。paths 给定时只查这些路径。"""
    extra = ["--"] + paths if paths else []
    raw = git("diff", "HEAD", "-M", "--name-status", "-z", *extra, check=False)
    entries, _ = _parse_name_status(raw)
    # 未跟踪文件不在 git diff 里；--all 的全库扫描（.rs / legacy/go-ref / .go）会直接读工作区。
    return entries


def _resolve_base_ref(explicit_base: str | None, staged: bool) -> str | None:
    """解析对比基线提交：显式 --base-ref 优先；CI 下自动识别 PR merge-base 或 push HEAD~1。"""
    if staged:
        return None
    if explicit_base is not None:
        ref = explicit_base.strip()
        if not ref:
            raise SystemExit("check-arch: --base-ref 不能为空")
        out = git("rev-parse", "--verify", "-q", f"{ref}^{{commit}}", check=False).decode().strip()
        if not out:
            raise SystemExit(f"check-arch: --base-ref {ref!r} 无法解析为合法提交")
        return out
    if os.environ.get("GITHUB_ACTIONS") == "true":
        event = os.environ.get("GITHUB_EVENT_NAME", "").strip()
        gh_base = os.environ.get("GITHUB_BASE_REF", "").strip()
        if event == "pull_request" and gh_base:
            mb = git("merge-base", "HEAD", f"origin/{gh_base}", check=False).decode().strip()
            if mb:
                return mb
            fb = git("rev-parse", "--verify", "-q", f"origin/{gh_base}^{{commit}}", check=False).decode().strip()
            if fb:
                return fb
            raise SystemExit(f"check-arch: CI PR 模式无法解析对比基线 origin/{gh_base}（需 fetch-depth: 0）")
        if event == "push":
            before = os.environ.get("GITHUB_EVENT_BEFORE", "").strip()
            if before and set(before) != {"0"}:
                bf = git("rev-parse", "--verify", "-q", f"{before}^{{commit}}", check=False).decode().strip()
                if bf:
                    return bf
            p1 = git("rev-parse", "--verify", "-q", "HEAD~1^{commit}", check=False).decode().strip()
            if p1:
                return p1
    return None


def base_ref_changes(base_ref: str) -> list[tuple[str, str]]:
    """对比指定基线提交与当前工作树/HEAD（封堵 git commit --no-verify 绕过）。"""
    raw = git("diff", "-M", "--name-status", "-z", base_ref, check=False)
    entries, _ = _parse_name_status(raw)
    return entries


def read_staged_bytes(path: str) -> bytes | None:
    """只读 index 里的原始字节（用于 SHA-256 校验，绝不回退工作区）。"""
    p = subprocess.run(GIT + ["show", f":{path}"], stdout=subprocess.PIPE,
                       stderr=subprocess.DEVNULL)
    return p.stdout if p.returncode == 0 else None


_READ_CACHE: dict[tuple[str, bool], str | None] = {}
_BYTES_CACHE: dict[str, bytes | None] = {}


def read_bytes(path: str) -> bytes | None:
    if path not in _BYTES_CACHE:
        fp = ROOT / path
        _BYTES_CACHE[path] = fp.read_bytes() if fp.is_file() else None
    return _BYTES_CACHE[path]


def read_text(path: str, staged: bool) -> str | None:
    """staged 时只读 index 里的版本（读不到就返回 None，绝不回退工作区）；结果缓存。"""
    key = (path, staged)
    if key in _READ_CACHE:
        return _READ_CACHE[key]
    text: str | None = None
    if staged:
        # --staged 只认 index：index 里删掉的文件绝不能回退读工作区，否则
        # `git rm --cached` + 保留工作区就能绕过整个门禁。
        p = subprocess.run(GIT + ["show", f":{path}"], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL)
        if p.returncode == 0:
            text = p.stdout.decode("utf-8", "surrogateescape")
    else:
        data = read_bytes(path)
        if data is not None:
            text = data.decode("utf-8", "surrogateescape")
    _READ_CACHE[key] = text
    return text


def load_toml(path: str, staged: bool) -> dict:
    text = read_text(path, staged)
    if text is None:
        raise SystemExit(f"check-arch: 找不到 {path}")
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise SystemExit(f"check-arch: {path} 不是合法 TOML：{exc}") from exc


def load_optional_toml(path: str, staged: bool) -> dict:
    text = read_text(path, staged)
    if text is None:
        return {}
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise SystemExit(f"check-arch: {path} 不是合法 TOML：{exc}") from exc


def dep_tables(manifest: dict):
    for key in ("dependencies", "dev-dependencies", "build-dependencies"):
        table = manifest.get(key)
        if isinstance(table, dict):
            yield key, table
    for target in (manifest.get("target") or {}).values():
        if not isinstance(target, dict):
            continue
        for key in ("dependencies", "dev-dependencies", "build-dependencies"):
            table = target.get(key)
            if isinstance(table, dict):
                yield key, table


def dep_name(key: str, spec) -> str:
    if isinstance(spec, dict) and isinstance(spec.get("package"), str):
        return spec["package"]
    return key


def dep_req(key: str, spec, workspace_deps: dict) -> str | None:
    if isinstance(spec, str):
        return spec
    if not isinstance(spec, dict):
        return None
    if isinstance(spec.get("version"), str):
        return spec["version"]
    if spec.get("workspace"):
        # `foo = { workspace = true }` 没有 package 字段，要用依赖键回查。
        base = workspace_deps.get(spec.get("package") or key)
        if isinstance(base, str):
            return base
        if isinstance(base, dict):
            return base.get("version")
    return None


def major_of(req: str | None) -> str | None:
    """按 Cargo SemVer 归一：>=1 取 major；0.<m> 取 0.<m>；0.0.<p> 取 0.0.<p>。

    Rust 的 0.x 语义是 minor 不兼容，所以 hmac 0.12 / 0.13、base64 0.21 / 0.22
    必须被当成两个不同主版本，不能折叠成 "0"。
    """
    if not req:
        return None
    m = re.match(r"\s*(?:[=^~]|>=|<=|>|<)?\s*(\d+)(?:\.(\d+))?(?:\.(\d+))?", req)
    if not m:
        return None
    major, minor, patch = m.group(1), m.group(2), m.group(3)
    if int(major) > 0:
        return str(int(major))
    if minor is None:
        return "0.0"
    if int(minor) > 0:
        return f"0.{int(minor)}"
    if patch is not None:
        return f"0.0.{int(patch)}"
    return "0.0"


def production_deps(manifest: dict) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, table in dep_tables(manifest):
        if key == "dependencies":
            for k, v in table.items():
                out[dep_name(k, v)] = v
    return out


def dev_deps(manifest: dict) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, table in dep_tables(manifest):
        if key == "dev-dependencies":
            for k, v in table.items():
                out[dep_name(k, v)] = v
    return out


# ---------- 测试块扫描 ----------

def _skip_string(s: str, i: int) -> int:
    i += 1
    n = len(s)
    while i < n:
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if c == '"':
            return i + 1
        i += 1
    return i


def _skip_raw(s: str, i: int) -> int:
    j = i + 1
    hashes = 0
    while j < len(s) and s[j] == "#":
        hashes += 1
        j += 1
    if j >= len(s) or s[j] != '"':
        return i + 1
    end = '"' + "#" * hashes
    k = s.find(end, j + 1)
    return len(s) if k == -1 else k + len(end)


# 只找会改变配对状态的位置：注释、字符串/raw string、字符字面量、花括号、分号。
# 逐字符循环在 4 MB 源码上约 100 ms；用正则跳跃后只剩结构字符，扫描时间降到十分之一。
_BLOCK_TOKEN = re.compile(r'//|/\*|br#*"|r#*"|"|\'|[{};]')
_CHAR_LIT = re.compile(r"'(?:\\.|[^\\'])'")


def mask_rust(text: str) -> str:
    """把 Rust 注释、字符串和字符字面量替换成空格（保留换行和位置）。

    行首正则只适合看代码，不适合看注释/字符串里的文本；`check_unsafe` 和
    `_up_hits` 都先过这一层，块注释（可嵌套）里的 `#![forbid]`、`Up` 不会误判。
    """
    out = list(text)
    n = len(text)

    def blank(a: int, b: int) -> None:
        for k in range(a, min(b, n)):
            if out[k] != "\n":
                out[k] = " "

    i = 0
    while True:
        m = _BLOCK_TOKEN.search(text, i)
        if m is None:
            break
        i = m.start()
        tok = m.group()
        if tok == "//":
            j = text.find("\n", i)
            j = n if j == -1 else j
            blank(i, j)
            i = j
        elif tok == "/*":
            j = i + 2
            depth = 1
            while j < n and depth:
                if text.startswith("/*", j):
                    depth += 1
                    j += 2
                elif text.startswith("*/", j):
                    depth -= 1
                    j += 2
                else:
                    j += 1
            blank(i, j)
            i = j
        elif tok != '"' and tok.endswith('"'):
            # r"..." / r#"..."# / br#"..."#；b 前缀时 r 的位置后移一位。
            rpos = i if tok.startswith("r") else i + 1
            j = _skip_raw(text, rpos)
            blank(i, j)
            i = j
        elif tok == '"':
            j = _skip_string(text, i)
            blank(i, j)
            i = j
        elif tok == "'":
            cm = _CHAR_LIT.match(text, i)
            j = cm.end() if cm else i + 1
            blank(i, j)
            i = j
        else:
            i += 1
    return "".join(out)


def _block_end(text: str, start: int) -> int | None:
    """从 #[cfg(test)] 行开始，找到对应条目的结束位置；只有带花括号的条目才算。

    返回 None 表示这是 `#[cfg(test)] use ...;` / `mod tests;` / 单行声明，不是内联测试块。
    """
    i = start
    depth = 0
    opened = False
    n = len(text)
    while i < n:
        m = _BLOCK_TOKEN.search(text, i)
        if m is None:
            return None
        i = m.start()
        tok = m.group()
        if tok == "//":
            j = text.find("\n", i)
            if j == -1:
                return None
            i = j
            continue
        if tok == "/*":
            d = 1
            i += 2
            while i < n and d:
                if text.startswith("/*", i):
                    d += 1
                    i += 2
                elif text.startswith("*/", i):
                    d -= 1
                    i += 2
                else:
                    i += 1
            continue
        if tok != '"' and tok.endswith('"'):
            # r"..." / r#"..."# / br#"..."#；b 前缀时 r 的位置后移一位。
            rpos = i if tok.startswith("r") else i + 1
            i = _skip_raw(text, rpos)
            continue
        if tok == '"':
            i = _skip_string(text, i)
            continue
        if tok == "'":
            cm = _CHAR_LIT.match(text, i)
            i = cm.end() if cm else i + 1
            continue
        if tok == "{":
            depth += 1
            opened = True
            i += 1
            continue
        if tok == "}":
            depth -= 1
            if opened and depth == 0:
                return i + 1
            i += 1
            continue
        if tok == ";" and not opened:
            return None
        i += 1
    return None


def test_spans(text: str) -> list[tuple[int, int, int]]:
    spans: list[tuple[int, int, int]] = []
    covered_until = 0
    for m in cfg_header_re.finditer(text):
        if m.start() < covered_until:
            continue
        if not cfg_is_test(m.group(1)):
            continue
        head = text[m.end():m.end() + 200]
        brace = head.find("{")
        semi = head.find(";")
        if brace == -1 or (semi != -1 and semi < brace) or not re.search(r"\bmod\b", head[:brace]):
            continue
        end = _block_end(text, m.start())
        if end is None:
            continue
        start_line = text.count("\n", 0, m.start()) + 1
        end_line = text.count("\n", 0, end) + 1
        spans.append((start_line, end_line, end_line - start_line + 1))
        covered_until = end
    return spans


def is_test_only_file(path: str) -> bool:
    parts = Path(path).parts
    name = Path(path).name
    return (
        "tests" in parts
        or name in ("tests.rs", "hubtests.rs", "testutil.rs", "memtest.rs")
        or name.endswith("_tests.rs")
        or name.endswith("_test.rs")
        or (len(parts) > 0 and parts[0] == "pa-interop-tests")
    )


def size_kind(path: str, governed_crates: set[str] | None = None) -> str | None:
    parts = Path(path).parts
    if not parts:
        return None
    if governed_crates is not None and parts[0] not in governed_crates:
        return None
    name = Path(path).name
    if name in ("lib.rs", "main.rs", "app.rs", "ingress.rs"):
        return "entry"
    parts_set = set(parts)
    stem = Path(path).stem
    if parts_set & {"session", "roster", "hs", "member", "machine"} or stem in {
            "session", "roster", "hs", "member", "machine"}:
        return "state"
    if path.endswith("/turn/server.rs"):
        return "state"
    return "module"


_RS_FILES: list[str] | None = None


def _should_skip_walk_dir(base: str, dirname: str, root_s: str) -> bool:
    if dirname.startswith(".") or dirname == "target":
        return True
    if base == root_s and dirname in ("bin", "output"):
        return True
    return False


def rs_files() -> list[str]:
    global _RS_FILES
    if _RS_FILES is not None:
        return _RS_FILES
    out: list[str] = []
    root_s = str(ROOT)
    for base, dirs, files in os.walk(ROOT):
        # 跳过隐藏/工具目录、target 与根目录 bin/output（src/bin 仍要扫描）。
        dirs[:] = [d for d in dirs if not _should_skip_walk_dir(base, d, root_s)]
        for f in files:
            if f.endswith(".rs"):
                p = Path(base, f).relative_to(ROOT).as_posix()
                if not is_test_only_file(p):
                    out.append(p)
    out.sort()
    _RS_FILES = out
    return out


# ---------- 检查 ----------

def feature_closure(features: dict, roots) -> set[str]:
    """从 feature 列表出发做闭包；`w1 = ["demo-web"]` 这种传递开启也要能看见。"""
    seen: set[str] = set()
    stack = list(roots) if isinstance(roots, list) else []
    while stack:
        item = stack.pop()
        if not isinstance(item, str):
            continue
        name = item.split("/", 1)[0].lstrip("?")
        if name.startswith("dep:"):
            name = name[4:]
        if name in seen:
            continue
        seen.add(name)
        deps = features.get(name)
        if isinstance(deps, list):
            stack.extend(deps)
    return seen


def check_workspace(report: Report, root_manifest: dict, manifests: dict[str, dict],
                    baseline: dict, staged: bool, changed: list[tuple[str, str]]) -> None:
    members = (root_manifest.get("workspace") or {}).get("members") or []
    if not isinstance(members, list):
        report.fail("Cargo.toml", None, "[workspace] members 不是数组")
        return
    allowed = baseline.get("webrtc_direct") or {}
    for member in members:
        if staged:
            if member not in manifests:
                report.fail("Cargo.toml", None,
                            f"workspace 成员 {member} 在 index 里没有 Cargo.toml")
                continue
        elif not (ROOT / member / "Cargo.toml").is_file() and member not in manifests:
            report.fail("Cargo.toml", None, f"workspace 成员 {member} 不存在")
            continue
        manifest = manifests.get(member) or {}
        count = 0
        where: list[str] = []
        for section, table in dep_tables(manifest):
            for k, v in table.items():
                name = dep_name(k, v)
                if name in ("webrtc", "rtc"):
                    count += 1
                    where.append(f"{section}:{name}")
        if count:
            limit = allowed.get(member)
            if limit is None:
                report.fail("Cargo.toml", None,
                            f"{member} 新增 webrtc/rtc 直接依赖（{', '.join(where)}）；"
                            "核心 workspace 成员不能直接依赖 webrtc/rtc，互操作测试放 pa-interop-tests")
            elif count > int(limit):
                report.fail(f"{member}/Cargo.toml", None,
                            f"webrtc/rtc 直接依赖从 {limit} 处增到 {count} 处（只降不升）")
    for member in allowed:
        if member not in members:
            report.warn("arch-baseline.toml", None,
                        f"webrtc_direct 里的 {member} 已不在 workspace，删掉这条基线")


def check_layer0(report: Report, manifests: dict[str, dict]) -> None:
    manifest = manifests.get("pa-proto")
    if manifest is None:
        return
    for section, table in dep_tables(manifest):
        for k, v in table.items():
            name = dep_name(k, v)
            if LAYER0_RISKY.match(name):
                report.fail("pa-proto/Cargo.toml", None,
                            f"pa-proto 禁止网络/异步/密钥/签名/HMAC/AEAD/TLS/旧哈希依赖："
                            f"{name}（{section}）")
            elif section == "dependencies" and name not in LAYER0_ALLOWED_DEPS:
                report.fail("pa-proto/Cargo.toml", None,
                            f"pa-proto 生产依赖白名单外：{name}；只允许 "
                            f"{', '.join(sorted(LAYER0_ALLOWED_DEPS))}")


def check_updater(report: Report, manifests: dict[str, dict]) -> None:
    """pa-updater 是独立自升级底座，只许依赖 UPDATER_ALLOWED_INTERNAL 里的底层原语（含开发/构建依赖）。"""
    manifest = manifests.get("pa-updater")
    if manifest is None:
        report.fail("Cargo.toml", None, "根 [workspace].members 缺少受控自升级库 pa-updater")
        return
    internal = set(manifests) | {"pa-interop-tests"}
    for section, table in dep_tables(manifest):
        for k, v in table.items():
            name = dep_name(k, v)
            is_internal = name in internal or (isinstance(v, dict) and "path" in v)
            if is_internal and name not in UPDATER_ALLOWED_INTERNAL:
                report.fail(
                    "pa-updater/Cargo.toml",
                    None,
                    f"pa-updater ({section}) 严禁依赖 {name}（仓库内只允许依赖 "
                    f"{', '.join(sorted(UPDATER_ALLOWED_INTERNAL))}）",
                )


def check_layer2(report: Report, manifests: dict[str, dict], allowlist: dict) -> None:
    allowed_pairs = allowlist.get("layer2_dev_deps") or {}
    seen_pairs: set[str] = set()
    for crate in LAYER2:
        manifest = manifests.get(crate)
        if manifest is None:
            continue
        prod = production_deps(manifest)
        for other in LAYER2:
            if other != crate and other in prod:
                report.fail(f"{crate}/Cargo.toml", None,
                            f"Layer 2 生产 [dependencies] 不能依赖 {other}（生产零互依）")
        for other in LAYER2:
            if other == crate:
                continue
            if other in dev_deps(manifest):
                pair = f"{crate} -> {other}"
                seen_pairs.add(pair)
                if pair not in allowed_pairs:
                    report.fail(f"{crate}/Cargo.toml", None,
                                f"Layer 2 新增 dev-dependency {pair}；"
                                "只允许 arch-allowlist.toml 登记的既有项")
    for pair in allowed_pairs:
        if pair not in seen_pairs:
            report.warn("arch-allowlist.toml", None,
                        f"layer2_dev_deps 里的 {pair} 已不存在，删掉这条豁免")

    # pa-client -> pa-hub 必须关默认特性（pa-hub 一旦有默认特性，demo-web 不能漏进来）。
    client = manifests.get("pa-client") or {}
    hub = manifests.get("pa-hub") or {}
    hub_default = (hub.get("features") or {}).get("default") or []
    for section, table in dep_tables(client):
        for k, v in table.items():
            if dep_name(k, v) == "pa-hub" and isinstance(v, dict):
                if hub_default and not v.get("default-features") is False:
                    report.fail("pa-client/Cargo.toml", None,
                                "pa-client 的 pa-hub 依赖必须 default-features = false")


def check_layer4(report: Report, manifests: dict[str, dict]) -> None:
    """产品层不直接依赖 pa-link：除 LINK_DIRECT_ALLOWED 以外的成员（任何依赖表）都只能经 pa-gate。"""
    for crate in sorted(manifests):
        if crate in LINK_DIRECT_ALLOWED:
            continue
        manifest = manifests.get(crate) or {}
        for section, table in dep_tables(manifest):
            for k, v in table.items():
                name = dep_name(k, v)
                if name in ("pa-link", "pa-bridge"):
                    report.fail(f"{crate}/Cargo.toml", None,
                                f"禁止直接依赖 {name}（{section}）；只能经 pa-gate（linkprobe 白名单除外）")


def check_unsafe(
    report: Report,
    manifests: dict[str, dict],
    baseline: dict,
    staged: bool,
    idx_cache: list[set[str]] | None = None,
) -> None:
    allowed = baseline.get("unsafe_forbid") or {}
    cache = idx_cache if idx_cache is not None else []
    indexed_files: set[str] = set()
    if staged:
        indexed_files, _ = _indexed_paths_cache(cache)

    for crate in UNSAFE_CRATES:
        if crate not in manifests and read_text(f"{crate}/Cargo.toml", staged) is None:
            report.fail(f"{crate}/Cargo.toml", None, f"找不到受控 crate {crate}/Cargo.toml")
            continue

        lib_path = f"{crate}/src/lib.rs"
        lib_text = read_text(lib_path, staged)
        if lib_text is None:
            report.fail(lib_path, None, "找不到 lib.rs")
        elif re.search(r"^[ \t]*#!\[forbid\(unsafe_code\)\]", mask_rust(lib_text), re.MULTILINE):
            if crate in allowed:
                report.warn("arch-baseline.toml", None,
                            f"{crate} 已有 forbid(unsafe_code)，删掉 unsafe_forbid 基线")
        elif crate in allowed:
            report.warn(lib_path, None,
                        "待补 #![forbid(unsafe_code)]（已记基线）")
        else:
            report.fail(lib_path, None, "缺少 #![forbid(unsafe_code)]")

        # 二进制目标 src/main.rs 是独立 Cargo 编译根，若存在必须同样声明 #![forbid(unsafe_code)]。
        main_path = f"{crate}/src/main.rs"
        main_text = read_text(main_path, staged)
        if main_text is not None:
            if not re.search(r"^[ \t]*#!\[forbid\(unsafe_code\)\]", mask_rust(main_text), re.MULTILINE):
                report.fail(main_path, None, "缺少 #![forbid(unsafe_code)]")

        # 进一步扫描 {crate}/src/** 全部 .rs，确保零 unsafe 关键字。
        src_prefix = f"{crate}/src/"
        if staged:
            crate_rs = sorted(p for p in indexed_files if p.startswith(src_prefix) and p.endswith(".rs"))
        else:
            src_dir = ROOT / crate / "src"
            crate_rs = (
                sorted(p.relative_to(ROOT).as_posix() for p in src_dir.rglob("*.rs") if p.is_file())
                if src_dir.is_dir() else []
            )
        for rs_path in crate_rs:
            rs_text = read_text(rs_path, staged)
            if rs_text is None or "unsafe" not in rs_text:
                continue
            masked_rs = mask_rust(rs_text)
            for m in re.finditer(r"\bunsafe\b", masked_rs):
                lineno = masked_rs.count("\n", 0, m.start()) + 1
                report.fail(rs_path, lineno, f"{crate} 严禁出现 unsafe 代码")


def _up_hits(text: str) -> list[int]:
    """找出 pa-hub 里对 pa_proto::Up 的引用，覆盖分组、空格、别名、glob 和跨行 use。

    先剥注释/字符串/字符字面量；rustfmt 常把 `use pa_proto::{ ... Up ... };` 拆成多行，
    所以再按 `use ...;` 把跨行语句拼起来，不能只看单行。
    """
    masked = mask_rust(text)
    lines = masked.splitlines()
    statements: list[tuple[int, str]] = []
    start = 0
    buf = ""
    for lineno, line in enumerate(lines, 1):
        if start == 0:
            if re.search(r"\buse\b", line):
                start = lineno
                buf = line
                if ";" in line:
                    statements.append((start, buf))
                    start = 0
                    buf = ""
        else:
            buf += " " + line
            if ";" in line:
                statements.append((start, buf))
                start = 0
                buf = ""
    if start:
        statements.append((start, buf))

    direct_re = re.compile(
        r"\bpa_proto\s*(?:::\s*\w+\s*)*::\s*(?:\{[^}]*\bUp\b|Up\b)")
    aliases: set[str] = set()
    has_glob = False
    direct_hits: list[int] = []
    for lineno, stmt in statements:
        if not re.search(r"\bpa_proto\b", stmt):
            continue
        if direct_re.search(stmt):
            direct_hits.append(lineno)
        for m in re.finditer(r"\bpa_proto(?:\s*::\s*\w+)*\s+as\s+(\w+)", stmt):
            aliases.add(m.group(1))
        for m in re.finditer(r"\bself\s+as\s+(\w+)", stmt):
            aliases.add(m.group(1))
        if re.search(r"\bpa_proto(?:\s*::\s*\w+)*\s*::\s*\*\s*;", stmt):
            has_glob = True

    alias_res = [
        re.compile(rf"\b{re.escape(a)}\s*(?:::\s*\w+\s*)*::\s*(?:\{{[^}}]*\bUp\b|Up\b)")
        for a in aliases
    ]
    hits: set[int] = set(direct_hits)
    for i, line in enumerate(lines, 1):
        if any(r.search(line) for r in alias_res):
            hits.add(i)
    if has_glob:
        for i, line in enumerate(lines, 1):
            if re.search(r"\bUp\b", line) and not re.search(r"\buse\b", line):
                hits.add(i)
    return sorted(hits)


def check_pa_hub_up(report: Report, staged: bool, changed: list[tuple[str, str]],
                    all_rs: list[str]) -> None:
    if staged:
        paths = [p for st, p in changed if st != "D" and p.startswith("pa-hub/src/")
                 and p.endswith(".rs")]
    else:
        paths = [p for p in all_rs if p.startswith("pa-hub/src/")]
    for path in paths:
        text = read_text(path, staged)
        if text is None:
            continue
        for line_no in _up_hits(text):
            report.fail(path, line_no, "pa-hub 禁止导入或反序列化 pa_proto::Up（无界 AST）")


def lock_major_of(version: str) -> str:
    """按 Cargo.lock 版本计算主版本线：major == "0" 时取 "0.<minor>"，否则取 "<major>"。"""
    core = version.split("-", 1)[0].split("+", 1)[0]
    parts = core.split(".")
    if parts[0] == "0" and len(parts) >= 2:
        return f"0.{parts[1]}"
    return parts[0]


def _sort_majors(versions: set[str] | list[str]) -> list[str]:
    return sorted(
        versions,
        key=lambda v: (tuple(int(x) if x.isdigit() else 0 for x in v.split(".")), v),
    )


def _load_lock_multi_majors(report: Report | None, staged: bool) -> dict[str, set[str]]:
    """解析 Cargo.lock 中所有 [[package]]，返回出现 >= 2 个不同主版本线的 `{crate: {majors}}`。"""
    lock_text = read_text("Cargo.lock", staged)
    if lock_text is None:
        if report is not None:
            report.fail("Cargo.lock", None, "找不到 Cargo.lock")
        return {}
    try:
        lock_data = tomllib.loads(lock_text)
    except tomllib.TOMLDecodeError as exc:
        if report is not None:
            report.fail("Cargo.lock", None, f"Cargo.lock 不是合法 TOML：{exc}")
        return {}
    by_name: dict[str, set[str]] = {}
    for pkg in lock_data.get("package") or []:
        if not isinstance(pkg, dict):
            continue
        name = pkg.get("name")
        ver = pkg.get("version")
        if isinstance(name, str) and isinstance(ver, str):
            by_name.setdefault(name, set()).add(lock_major_of(ver))
    return {name: ms for name, ms in by_name.items() if len(ms) >= 2}


def _parse_transitive_allowlist(report: Report | None, trans: dict) -> dict[str, set[str]]:
    """解析 arch-allowlist.toml 的 [transitive_multi_major]：
    同时兼容结构化 `name = { versions = [...], reason = "..." }`、`name = [...]` 与 `crate@major = "reason"`。
    """
    allowed_trans: dict[str, set[str]] = {}
    for key, val in trans.items():
        if "@" in key:
            crate, _, ver = key.partition("@")
            if not crate or not ver:
                if report is not None:
                    report.fail("arch-allowlist.toml", None,
                                f"[transitive_multi_major] 键 {key!r} 格式非法")
                continue
            if not isinstance(val, str) or not val.strip():
                if report is not None:
                    report.fail("arch-allowlist.toml", None,
                                f"[transitive_multi_major] {key} 必须填写非空豁免理由")
                continue
            allowed_trans.setdefault(crate, set()).add(ver.strip())
        elif isinstance(val, dict):
            vers = val.get("versions")
            reason = val.get("reason")
            if (not isinstance(vers, list) or len(vers) < 2
                    or not all(isinstance(x, str) and x.strip() for x in vers)):
                if report is not None:
                    report.fail("arch-allowlist.toml", None,
                                f"[transitive_multi_major] {key}.versions 必须是 >=2 个主版本字符串数组")
                continue
            if not isinstance(reason, str) or not reason.strip():
                if report is not None:
                    report.fail("arch-allowlist.toml", None,
                                f"[transitive_multi_major] {key}.reason 必须填写非空豁免理由")
                continue
            allowed_trans.setdefault(key, set()).update(x.strip() for x in vers)
        elif isinstance(val, list) and len(val) >= 2 and all(isinstance(x, str) and x.strip() for x in val):
            allowed_trans.setdefault(key, set()).update(x.strip() for x in val)
        else:
            if report is not None:
                report.fail("arch-allowlist.toml", None,
                            f"[transitive_multi_major] {key} 格式非法：应为 {{ versions = [...], reason = \"...\" }}")
    return allowed_trans


def check_double_major(report: Report, manifests: dict[str, dict], root_manifest: dict,
                       baseline: dict, allowlist: dict, staged: bool) -> dict[str, set[str]]:
    workspace_deps = (root_manifest.get("workspace") or {}).get("dependencies") or {}
    majors: dict[str, set[str]] = {}
    for crate, manifest in manifests.items():
        for section, table in dep_tables(manifest):
            for k, v in table.items():
                name = dep_name(k, v)
                if name.startswith("pa-") and isinstance(v, dict) and "path" in v:
                    continue
                req = dep_req(k, v, workspace_deps)
                major = major_of(req)
                if major:
                    majors.setdefault(name, set()).add(major)
    allowed = allowlist.get("direct_multi_major") or {}
    baselined = baseline.get("direct_multi_major") or {}
    for name, versions in sorted(majors.items()):
        if len(versions) < 2:
            continue
        if name in allowed:
            entry = allowed[name]
            allowed_versions = set(entry if isinstance(entry, list) else entry.get("versions", []))
            if allowed_versions and not versions <= allowed_versions:
                report.fail("arch-allowlist.toml", None,
                            f"{name} 出现未登记的主版本：{_sort_majors(versions)}；登记的是 "
                            f"{_sort_majors(allowed_versions)}")
            continue
        if name in baselined:
            entry = baselined[name]
            allowed_versions = set(entry if isinstance(entry, list) else entry.get("versions", []))
            if allowed_versions and not versions <= allowed_versions:
                report.fail("arch-baseline.toml", None,
                            f"{name} 的主版本从 {_sort_majors(allowed_versions)} 变成 "
                            f"{_sort_majors(versions)}（只降不升）")
            continue
        report.fail("Cargo.lock", None,
                    f"直接依赖 {name} 同时出现主版本 {_sort_majors(versions)}；"
                    "统一版本，或在 arch-allowlist.toml 显式登记")

    # v3 全量 Cargo.lock 传递依赖多主版本真校验：任何 >=2 主版本的 [[package]] 必须显式豁免。
    actual_lock_multi = _load_lock_multi_majors(report, staged)
    trans = allowlist.get("transitive_multi_major") or {}
    allowed_trans = _parse_transitive_allowlist(report, trans)
    for name, lock_vers in sorted(actual_lock_multi.items()):
        if name not in allowed_trans:
            report.fail(
                "Cargo.lock",
                None,
                f"传递依赖 {name} 在 Cargo.lock 同时出现多个主版本 {_sort_majors(lock_vers)}；"
                "请收敛依赖，或在 arch-allowlist.toml [transitive_multi_major] 显式登记",
            )
        elif not lock_vers <= allowed_trans[name]:
            report.fail(
                "Cargo.lock",
                None,
                f"传递依赖 {name} 出现未豁免的主版本 {_sort_majors(lock_vers)}"
                f"（arch-allowlist.toml 仅允许 {_sort_majors(allowed_trans[name])}）",
            )
    for name, allowed_vers in sorted(allowed_trans.items()):
        actual_vers = actual_lock_multi.get(name)
        if actual_vers is None:
            report.warn(
                "arch-allowlist.toml",
                None,
                f"transitive_multi_major 里的 {name} 在 Cargo.lock 已不再多主版本共存，删掉这条豁免",
            )
        elif actual_vers < allowed_vers:
            report.warn(
                "arch-allowlist.toml",
                None,
                f"transitive_multi_major 里的 {name} 已收敛为 {_sort_majors(actual_vers)}"
                f"（登记为 {_sort_majors(allowed_vers)}），请收紧 versions",
            )
    return actual_lock_multi


def _check_tungstenite_spec(
    report: Report, manifest_path: str, section: str, name: str, spec, verbose: bool = False
) -> None:
    """拦截 tokio-tungstenite / tungstenite 意外开启 default-features = true 或内置 TLS 特性。"""
    if name not in ("tokio-tungstenite", "tungstenite"):
        return
    if isinstance(spec, dict):
        if spec.get("default-features") is True:
            if section in ("dependencies", "workspace.dependencies"):
                report.fail(
                    manifest_path,
                    None,
                    f"{name}（{section}）严禁设置 default-features = true（防止引入未受控 TLS/默认特性）",
                )
            elif verbose:
                report.warn(
                    manifest_path,
                    None,
                    f"{name}（{section}）建议改用 features = [\"connect\"] 而非 default-features = true",
                )
        feats = spec.get("features") or []
        if isinstance(feats, list):
            for feat in feats:
                if isinstance(feat, str) and TUNGSTENITE_FORBIDDEN_FEATURES_RE.match(feat):
                    report.fail(
                        manifest_path,
                        None,
                        f"{name}（{section}）禁止启用内置 TLS 特性 {feat!r}（统一由 rustls+ring 显式承载）",
                    )


def check_workspace_inherit(
    report: Report, manifests: dict[str, dict], root_manifest: dict, verbose: bool = False
) -> None:
    """核心 workspace 成员的外部直接依赖必须写成 `{ workspace = true }`（版本、特性集中在根
    [workspace.dependencies]，杜绝成员各写一份版本漂移）。仓库内 crate（path 依赖）不管。"""
    ws_deps = (root_manifest.get("workspace") or {}).get("dependencies") or {}
    for k, v in ws_deps.items():
        _check_tungstenite_spec(report, "Cargo.toml", "workspace.dependencies", dep_name(k, v), v, verbose)
    for member, manifest in sorted(manifests.items()):
        for section, table in dep_tables(manifest):
            for k, v in table.items():
                name = dep_name(k, v)
                if isinstance(v, dict) and "path" in v:
                    continue
                if isinstance(v, dict) and v.get("workspace") is True:
                    if k not in ws_deps:
                        report.fail(f"{member}/Cargo.toml", None,
                                    f"{k}（{section}）写了 workspace = true，但根 [workspace.dependencies] 没有它")
                    _check_tungstenite_spec(report, f"{member}/Cargo.toml", section, name, v, verbose)
                    continue
                report.fail(f"{member}/Cargo.toml", None,
                            f"外部直接依赖 {name}（{section}）必须继承根 [workspace.dependencies]："
                            f"写成 {k} = {{ workspace = true }}（成员里只加 features / optional / default-features）")


def check_hub_no_client(report: Report, manifests: dict[str, dict]) -> None:
    """pa-hub 禁止依赖 pa-client（任何依赖表）：Hub 之间不建任何连接（docs/specs/hub-protocol.md §9）。"""
    hub = manifests.get("pa-hub") or {}
    for section, table in dep_tables(hub):
        for k, v in table.items():
            if dep_name(k, v) == "pa-client":
                report.fail("pa-hub/Cargo.toml", None,
                            f"pa-hub 禁止依赖 pa-client（{section}）：Hub 之间没有 Hub-to-Hub 通道")


GATE_FORBIDDEN = ("pa_link", "pa_bridge")


def _split_top(s: str) -> list[str]:
    out, depth, cur = [], 0, []
    for c in s:
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
        if c == "," and depth == 0:
            out.append("".join(cur))
            cur = []
        else:
            cur.append(c)
    out.append("".join(cur))
    return [x for x in out if x.strip()]


def _use_leaves(tree: str) -> tuple[list[str], bool]:
    """use 树里引入的名字（取 `as` 别名或最后一段）；第二项表示有没有 glob。"""
    tree = " ".join(tree.split())
    m = re.match(r"^(.*?)::\s*\{(.*)\}$", tree)
    if m:
        prefix, names, glob = m.group(1), [], False
        for part in _split_top(m.group(2)):
            if part.strip() == "self":
                names.append(prefix.split("::")[-1].strip())
                continue
            sub, g = _use_leaves(part)
            names += sub
            glob = glob or g
        return names, glob
    m = re.match(r"^(.*?)\s+as\s+(\w+)$", tree)
    if m:
        return ([] if m.group(2) == "_" else [m.group(2)]), False
    if tree.endswith("*"):
        return [], True
    return [tree.split("::")[-1].strip()], False


def _decl_text(masked: str, i: int) -> str:
    """从 `pub` 之后取出这条公开声明：到深度 0 的 `;` / `{` / `,` / 收尾括号为止；
    `enum` / `trait` 连同花括号体（变体、方法都是公开的）一起取。"""
    n = len(masked)
    depth = 0
    j = i
    body = re.match(r"\s*(?:(?:unsafe|async|const|extern\s*(?:\"[^\"]*\")?)\s+)*(enum|trait)\b", masked[i:])
    while j < n:
        c = masked[j]
        if c in "([":
            depth += 1
        elif c in ")]":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and c in ";,}":
            break
        elif depth == 0 and c == "{":
            if body:
                k, d = j, 0
                while k < n:
                    if masked[k] == "{":
                        d += 1
                    elif masked[k] == "}":
                        d -= 1
                        if d == 0:
                            return masked[i:k + 1]
                    k += 1
            break
        j += 1
    return masked[i:j]


def _gate_masked(text: str) -> str:
    masked = mask_rust(text)
    spans = test_spans(text)
    if not spans:
        return masked
    lines = masked.split("\n")
    for start, end, _ in spans:
        for k in range(start - 1, min(end, len(lines))):
            lines[k] = ""
    return "\n".join(lines)


def check_gate_closed(report: Report, staged: bool, changed: list[tuple[str, str]],
                      all_rs: list[str]) -> None:
    """pa-gate 对外绝不暴露 pa_link / pa_bridge。
    1. 禁 `pub use` / `pub extern crate` 引入 pa_link / pa_bridge（含别名、分组），禁 glob 导入它们（无法判泄漏）；
    2. 任何 `pub` 声明（fn 签名、字段、type、const、enum 变体、trait 方法）里不能出现 pa_link:: / pa_bridge::，
       也不能出现带着它们的名字：跨全部 pa-gate 生产文件做不动点传播（use / pub(crate) use 再导入 / extern crate 别名 /
       顶层 type 别名），`pub use` 命中这些名字同样拒；
    3. 公开类型上的 trait impl：trait 部分、关联类型不能带它们；也不能给它们的类型实现带公开类型的 trait（From 之类）。
    只看生产代码（tests/、tests.rs、内联 #[cfg(test)] 块不算公开 API）。"""
    if staged:
        if not any(p.startswith("pa-gate/") for _, p in changed):
            return
        listed = git("ls-files", "-z", "--", "pa-gate/src").decode("utf-8", "surrogateescape").split("\0")
        paths = [p for p in listed if p.endswith(".rs") and not is_test_only_file(p)]
    else:
        paths = [p for p in all_rs if p.startswith("pa-gate/src/")]
    files: dict[str, str] = {}
    for path in paths:
        text = read_text(path, staged)
        if text is not None:
            files[path] = _gate_masked(text)
    pub_types: set[str] = set()
    for masked in files.values():
        for m in re.finditer(r"\bpub\s+(?:struct|enum|trait|type|union)\s+(\w+)", masked):
            pub_types.add(m.group(1))

    def line_of(masked: str, pos: int) -> int:
        return masked.count("\n", 0, pos) + 1

    # 不动点：从 pa_link / pa_bridge 出发，跨全部 pa-gate 生产文件传播「带着底层类型的名字」——use 引入的名字（含别名、
    # 分组、跨模块的 pub(crate) use 再导入）、extern crate 别名、顶层 type 别名（含 pub(crate)）。只按名字传播，不分模块，
    # 宁可严一点。
    use_re = re.compile(r"(\bpub\b\s*(?:\([^)]*\)\s*)?)?\buse\s+([^;]+);")
    type_re = re.compile(r"^[ \t]*(?:pub\s*(?:\([^)]*\)\s*)?)?type\s+(\w+)(?:<[^=;]*>)?\s*=\s*([^;]+);", re.MULTILINE)
    extern_re = re.compile(r"(\bpub\b\s*)?\bextern\s+crate\s+(\w+)(?:\s+as\s+(\w+))?")
    leaked: set[str] = set(GATE_FORBIDDEN)

    def mentions(text: str) -> re.Match | None:
        return re.search(r"\b(?:" + "|".join(sorted(re.escape(x) for x in leaked)) + r")\b", text)

    changed_any = True
    while changed_any:
        changed_any = False
        for masked in files.values():
            found: list[str] = []
            for m in use_re.finditer(masked):
                if mentions(m.group(2)):
                    found += _use_leaves(m.group(2))[0]
            for m in type_re.finditer(masked):
                if mentions(m.group(2)):
                    found.append(m.group(1))
            for m in extern_re.finditer(masked):
                if m.group(2) in leaked or m.group(2) in GATE_FORBIDDEN:
                    found.append(m.group(3) or m.group(2))
            for name in found:
                if name and name != "self" and name not in leaked:
                    leaked.add(name)
                    changed_any = True

    leak_re = re.compile(r"\b(?:" + "|".join(sorted(re.escape(x) for x in leaked)) + r")\b")
    pub_re = re.compile(r"\b(?:" + "|".join(sorted(re.escape(x) for x in pub_types)) + r")\b") if pub_types else None
    for path, masked in sorted(files.items()):
        for m in use_re.finditer(masked):
            body = m.group(2)
            hit = mentions(body)
            if not hit:
                continue
            vis = (m.group(1) or "").strip()
            if vis == "pub":
                report.fail(path, line_of(masked, m.start()),
                            f"pa-gate 禁止 pub use pa_link / pa_bridge（含经 {hit.group(0)} 转手的再导出；不 re-export 底层类型）")
            if _use_leaves(body)[1]:
                report.fail(path, line_of(masked, m.start()), "pa-gate 禁止 glob 导入 pa_link / pa_bridge（无法判公开签名泄漏）")
        for m in extern_re.finditer(masked):
            if m.group(1) and (m.group(2) in GATE_FORBIDDEN or m.group(2) in leaked):
                report.fail(path, line_of(masked, m.start()), "pa-gate 禁止 pub extern crate pa_link / pa_bridge")
        for m in re.finditer(r"\bpub\b(?!\s*\()", masked):
            decl = _decl_text(masked, m.end())
            if re.match(r"\s*(?:use|extern)\b", decl):
                continue
            hit = leak_re.search(decl)
            if hit:
                report.fail(path, line_of(masked, m.start()),
                            f"pa-gate 公开声明里出现 {hit.group(0)}（pa_link / pa_bridge 的类型不能出现在 pub 签名里）："
                            f"pub {' '.join(decl.split())[:100]}")
        for m in re.finditer(r"\bimpl\b", masked):
            brace = masked.find("{", m.end())
            if brace == -1:
                continue
            header = " ".join(masked[m.end():brace].split())
            parts = re.split(r"\s+for\s+", header, maxsplit=1)
            if len(parts) != 2:
                continue
            trait_part, self_part = parts
            w = re.split(r"\bwhere\b", self_part, maxsplit=1)
            self_target = w[0]
            where_part = w[1] if len(w) > 1 else ""
            on_pub = pub_re is not None and pub_re.search(self_target) is not None
            k, d = brace, 0
            while k < len(masked):
                if masked[k] == "{":
                    d += 1
                elif masked[k] == "}":
                    d -= 1
                    if d == 0:
                        break
                k += 1
            assoc = " ".join(re.findall(r"\btype\s+\w+\s*=\s*[^;]+;", masked[brace:k]))
            bad = (on_pub and (leak_re.search(trait_part) or leak_re.search(where_part) or leak_re.search(assoc))) or (
                pub_re is not None and leak_re.search(self_target) and (pub_re.search(trait_part) or leak_re.search(where_part)))
            if bad:
                report.fail(path, line_of(masked, m.start()),
                            f"pa-gate 公开类型的 trait impl 暴露了 pa_link / pa_bridge：impl {header[:100]}")


def _is_go_artifact(path: str) -> bool:
    """.go（大小写不敏感，防 `X.GO` 绕过）与 go.mod / go.sum / go.work / go.work.sum。"""
    name = Path(path).name.lower()
    return name.endswith(".go") or name in ("go.mod", "go.sum", "go.work", "go.work.sum")


def check_interop_tests(report: Report, root_manifest: dict, staged: bool, verbose: bool) -> None:
    """检查独立 excluded 互操作测试包 `pa-interop-tests` 的依赖边界、主版本对齐与特性护栏：
    1. 必须在根 Cargo.toml [workspace].exclude 且不得进 members；
    2. 内部路径依赖仅允许 pa-hub / pa-link / pa-proto，且 pa-hub 必须 default-features = false；
    3. 与根 [workspace.dependencies] 共享的外部依赖主版本必须严格一致；
    4. tokio-tungstenite / tungstenite 禁止设置 default-features = true 或启用内置 TLS 特性。
    """
    ws = root_manifest.get("workspace") or {}
    excludes = ws.get("exclude") or []
    members = ws.get("members") or []
    if "pa-interop-tests" in members:
        report.fail("Cargo.toml", None, "pa-interop-tests 含 webrtc/rtc 依赖，严禁加入根 [workspace].members")
    if "pa-interop-tests" not in excludes:
        report.fail("Cargo.toml", None, "pa-interop-tests 必须登记在根 [workspace].exclude 中")

    manifest_path = "pa-interop-tests/Cargo.toml"
    manifest_text = read_text(manifest_path, staged)
    if manifest_text is None:
        report.fail(manifest_path, None, "找不到 pa-interop-tests/Cargo.toml")
        return
    try:
        interop_manifest = tomllib.loads(manifest_text)
    except tomllib.TOMLDecodeError as exc:
        report.fail(manifest_path, None, f"pa-interop-tests/Cargo.toml 不是合法 TOML：{exc}")
        return

    ws_deps = ws.get("dependencies") or {}
    for section, table in dep_tables(interop_manifest):
        for k, v in table.items():
            name = dep_name(k, v)
            if isinstance(v, dict) and v.get("workspace") is True:
                report.fail(manifest_path, None,
                            f"{name}（{section}）不得在独立 excluded crate 里使用 workspace = true")
                continue
            if isinstance(v, dict) and "path" in v:
                if name not in INTEROP_ALLOWED_INTERNAL:
                    report.fail(
                        manifest_path,
                        None,
                        f"pa-interop-tests 仅允许路径依赖 {sorted(INTEROP_ALLOWED_INTERNAL)}，"
                        f"禁止依赖 {name}（{section}）",
                    )
                if name == "pa-hub" and v.get("default-features") is not False:
                    report.fail(manifest_path, None,
                                "pa-interop-tests 的 pa-hub 依赖必须设置 default-features = false")
                continue
            if name not in INTEROP_ALLOWED_INTERNAL and name.startswith(("pa-", "linkprobe")):
                report.fail(manifest_path, None,
                            f"pa-interop-tests 禁止依赖内部 crate {name}（{section}）")
                continue
            _check_tungstenite_spec(report, manifest_path, section, name, v, verbose)
            if name == "tokio-tungstenite" and isinstance(v, str):
                if section == "dependencies":
                    report.fail(
                        manifest_path,
                        None,
                        "tokio-tungstenite（dependencies）必须显式设置 default-features = false",
                    )
                elif verbose and not staged:
                    report.warn(
                        manifest_path,
                        None,
                        "tokio-tungstenite（dev-dependencies）建议显式写 default-features = false，与根 workspace 保持一致",
                    )
            if name in ws_deps:
                interop_major = major_of(dep_req(k, v, {}))
                root_spec = ws_deps[name]
                root_req = root_spec if isinstance(root_spec, str) else (
                    root_spec.get("version") if isinstance(root_spec, dict) else None
                )
                root_major = major_of(root_req)
                if interop_major and root_major and interop_major != root_major:
                    report.fail(
                        manifest_path,
                        None,
                        f"共享依赖 {name}（{section}）主版本 {interop_major} 与根 [workspace.dependencies] "
                        f"主版本 {root_major} 不一致",
                    )

    interop_lock = read_text("pa-interop-tests/Cargo.lock", staged)
    if interop_lock:
        try:
            lock_doc = tomllib.loads(interop_lock)
        except tomllib.TOMLDecodeError as exc:
            report.fail("pa-interop-tests/Cargo.lock", None, f"Cargo.lock 不是合法 TOML：{exc}")
            lock_doc = {}
        for pkg in lock_doc.get("package") or []:
            if isinstance(pkg, dict) and pkg.get("name") == "tokio-tungstenite":
                deps = pkg.get("dependencies") or []
                for d in deps:
                    d_name = d.split()[0] if isinstance(d, str) and d.split() else ""
                    if d_name in ("native-tls", "tokio-native-tls", "tokio-rustls", "aws-lc-rs"):
                        report.fail(
                            "pa-interop-tests/Cargo.lock",
                            None,
                            f"pa-interop-tests 的 tokio-tungstenite 禁止拉入 TLS 依赖 {d_name}",
                        )


def check_zero_go(report: Report, staged: bool, changed: list[tuple[str, str]]) -> None:
    """全仓零 Go 护栏（--staged 与 --all 双重强制）：
    禁止根路径及任何子目录保留或新增 `.go` / `go.mod` / `go.sum` / `go.work` / `go.work.sum`。
    """
    if staged:
        for st, path in changed:
            if st != "D" and _is_go_artifact(path):
                report.fail(path, None,
                            "全仓禁止新增或保留 Go 文件（.go / go.mod / go.sum / go.work / go.work.sum）")
        return

    seen: set[str] = set()
    root_s = str(ROOT)
    for base, dirs, files in os.walk(ROOT, followlinks=False):
        keep = []
        for d in dirs:
            if _should_skip_walk_dir(base, d, root_s):
                continue
            dp = Path(base, d)
            rel_d = dp.relative_to(ROOT).as_posix()
            if dp.is_symlink() and _is_go_artifact(rel_d):
                if rel_d not in seen:
                    seen.add(rel_d)
                    report.fail(rel_d, None, "全仓禁止保留或新增 Go 文件符号链接")
                continue
            keep.append(d)
        dirs[:] = keep
        for f in files:
            fp = Path(base, f)
            rel = fp.relative_to(ROOT).as_posix()
            if _is_go_artifact(rel) and rel not in seen:
                seen.add(rel)
                report.fail(rel, None,
                            "全仓禁止保留或新增 Go 文件（.go / go.mod / go.sum / go.work / go.work.sum）")
    # 同步扫描全部已跟踪文件，防止 tracked Go 文件藏在隐藏目录或被跳过的目录中绕过 `--all`。
    for raw in git("ls-files", "-z").split(b"\0"):
        if not raw:
            continue
        rel = raw.decode("utf-8", "replace")
        if _is_go_artifact(rel) and rel not in seen:
            seen.add(rel)
            report.fail(rel, None,
                        "全仓禁止保留或新增 Go 文件（.go / go.mod / go.sum / go.work / go.work.sum）")


def check_live_specs(report: Report, staged: bool, changed: list[tuple[str, str]],
                     baseline: dict) -> None:
    if staged:
        paths = [p for st, p in changed if st != "D"
                 and (p in ("README.md", "AGENTS.md") or p.startswith("docs/specs/"))]
    else:
        # --all 必须扫已提交的活规范，不能只看未提交改动；否则 --no-verify 的坏引用永远查不到。
        paths = ["README.md", "AGENTS.md"]
        specs = ROOT / "docs/specs"
        if specs.is_dir():
            paths += sorted(p.relative_to(ROOT).as_posix() for p in specs.rglob("*.md"))
    if staged:
        for path in paths:
            diff = git("diff", "--cached", "-U0", "--", path)
            for line in diff.decode("utf-8", "surrogateescape").splitlines():
                if not line.startswith("+") or line.startswith("+++"):
                    continue
                body = line[1:]
                for why, pat in LIVE_SPEC_PATTERNS:
                    if pat.search(body):
                        report.fail(path, None,
                                    f"活规范不能新增{why}：{body.strip()[:120]}")
                        break
        return
    allowed_counts = baseline.get("live_spec_refs") or {}
    for path in paths:
        fp = ROOT / path
        if not fp.is_file():
            continue
        count = 0
        for line in fp.read_text(encoding="utf-8", errors="surrogateescape").splitlines():
            if any(pat.search(line) for _, pat in LIVE_SPEC_PATTERNS):
                count += 1
        limit = int(allowed_counts.get(path, 0))
        if count > limit:
            report.fail(path, None,
                        f"活规范里的行号/本地笔记目录引用从 {limit} 增到 {count}；"
                        "改为章节号或稳定路径，不加行号")


_FENCE_OPEN_RE = re.compile(r"^[ \t]*(`{3,}|~{3,})")
_INLINE_CODE_RE = re.compile(r"(`+)[^`]*?\1")
_MD_LINK_RE = re.compile(r"!?\[(?:\\.|[^\[\]\\])*\]\(([^)]+)\)")
_URI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


def _indexed_paths_cache(cache: list[set[str]]) -> tuple[set[str], set[str]]:
    if not cache:
        files = {
            p for p in git("ls-files", "-z").decode("utf-8", "surrogateescape").split("\0") if p
        }
        dirs: set[str] = set()
        for f in files:
            parent = posixpath.dirname(f)
            while parent and parent not in dirs:
                dirs.add(parent)
                parent = posixpath.dirname(parent)
        cache.append(files)
        cache.append(dirs)
    return cache[0], cache[1]


def check_docs_links(
    report: Report,
    staged: bool,
    changed: list[tuple[str, str]],
    idx_cache: list[set[str]] | None = None,
) -> None:
    """扫描 README.md、AGENTS.md、CHANGELOG.md、SECURITY.md、docs/*.md、docs/specs/*.md、docs/adr/*.md、
    docs/ops/*.md 的相对 Markdown 链接（跳过围栏代码块与行内反引号），剥离 #anchor/?query 后
    解析相对路径，断链即判违规。
    """
    cache = idx_cache if idx_cache is not None else []
    indexed_files: set[str] = set()
    indexed_dirs: set[str] = set()
    if staged:
        indexed_files, indexed_dirs = _indexed_paths_cache(cache)
        doc_paths = sorted(
            p for p in indexed_files
            if p in ("README.md", "AGENTS.md", "CHANGELOG.md", "SECURITY.md")
            or (
                p.endswith(".md")
                and (
                    posixpath.dirname(p) == "docs"
                    or p.startswith(("docs/specs/", "docs/adr/", "docs/ops/"))
                )
            )
        )
    else:
        found_docs: set[str] = {p for p in ("README.md", "AGENTS.md", "CHANGELOG.md", "SECURITY.md") if (ROOT / p).is_file()}
        docs_root = ROOT / "docs"
        if docs_root.is_dir():
            for p in docs_root.glob("*.md"):
                if p.is_file():
                    found_docs.add(p.relative_to(ROOT).as_posix())
        for sub in ("docs/specs", "docs/adr", "docs/ops"):
            d = ROOT / sub
            if d.is_dir():
                for p in d.rglob("*.md"):
                    if p.is_file():
                        found_docs.add(p.relative_to(ROOT).as_posix())
        doc_paths = sorted(found_docs)

    for doc_path in doc_paths:
        text = read_text(doc_path, staged)
        if text is None:
            continue
        doc_dir = posixpath.dirname(doc_path)
        in_fence: tuple[str, int] | None = None
        for lineno, line in enumerate(text.splitlines(), 1):
            if in_fence is None:
                fm = _FENCE_OPEN_RE.match(line)
                if fm:
                    tok = fm.group(1)
                    in_fence = (tok[0], len(tok))
                    continue
            else:
                fchar, flen = in_fence
                if re.match(rf"^[ \t]*{re.escape(fchar)}{{{flen},}}[ \t]*$", line):
                    in_fence = None
                continue

            cleaned = _INLINE_CODE_RE.sub(lambda m: " " * len(m.group(0)), line)
            for lm in _MD_LINK_RE.finditer(cleaned):
                raw = lm.group(1).strip()
                if raw.startswith("<") and ">" in raw:
                    raw = raw[1:raw.index(">")].strip()
                else:
                    raw = raw.split()[0] if raw else ""
                if not raw or raw.startswith("#") or raw.startswith("//") or _URI_SCHEME_RE.match(raw):
                    continue
                clean = raw.split("#", 1)[0].split("?", 1)[0]
                if not clean:
                    continue
                if clean.startswith("/"):
                    report.fail(doc_path, lineno, f"文档链接禁止使用以 / 开头的绝对路径：{raw}")
                    continue
                joined = posixpath.join(doc_dir, clean) if doc_dir else clean
                norm = posixpath.normpath(joined)
                if norm == ".." or norm.startswith("../"):
                    report.fail(doc_path, lineno, f"文档相对链接越出仓库根目录：{raw}")
                    continue
                if staged:
                    exists = norm == "." or norm in indexed_files or norm in indexed_dirs
                else:
                    exists = (ROOT / norm).exists()
                if not exists:
                    report.fail(
                        doc_path,
                        lineno,
                        f"文档相对链接断链：{raw}（解析目标 {norm} 不存在）",
                    )


def _into_inner_hits_in_text(text: str) -> list[int]:
    if ".into_inner" not in text:
        return []
    masked = mask_rust(text)
    spans = test_spans(text)
    lines = masked.split("\n")
    for start, end, _ in spans:
        for k in range(start - 1, min(end, len(lines))):
            lines[k] = ""
    hits: list[int] = []
    for lineno, line in enumerate(lines, 1):
        for _ in INTO_INNER_RE.finditer(line):
            hits.append(lineno)
    return hits


def _measure_crate_into_inner(
    crates: set[str],
    staged: bool,
    all_rs: list[str],
    idx_cache: list[set[str]] | None = None,
) -> tuple[dict[str, int], dict[str, list[tuple[str, int]]]]:
    counts: dict[str, int] = {c: 0 for c in crates}
    hits_by_crate: dict[str, list[tuple[str, int]]] = {c: [] for c in crates}
    if not crates:
        return counts, hits_by_crate
    if staged:
        cache = idx_cache if idx_cache is not None else []
        indexed_files, _ = _indexed_paths_cache(cache)
        cand_paths = sorted(
            p for p in indexed_files
            if p.endswith(".rs") and Path(p).parts and Path(p).parts[0] in crates
            and not is_test_only_file(p)
        )
    else:
        cand_paths = [p for p in all_rs if Path(p).parts and Path(p).parts[0] in crates]

    for path in cand_paths:
        crate = Path(path).parts[0]
        text = read_text(path, staged)
        if text is None:
            continue
        for lineno in _into_inner_hits_in_text(text):
            counts[crate] += 1
            hits_by_crate[crate].append((path, lineno))
    return counts, hits_by_crate


def check_into_inner(
    report: Report,
    staged: bool,
    changed: list[tuple[str, str]],
    baseline: dict,
    verbose: bool,
    all_rs: list[str],
    governed_crates: set[str],
    idx_cache: list[set[str]] | None = None,
) -> dict[str, int]:
    """扫描受控 crate 生产代码中的 `.into_inner(`：
    - 全部 16 个已清零 crate（ZERO_INTO_INNER_CRATES）及未登记 crate 硬上限为 0；
    - 历史存量登记在 arch-baseline.toml [lock_into_inner]，只降不升（当前已清空）。
    """
    lock_base = baseline.get("lock_into_inner") or {}
    for crate in sorted(lock_base):
        if crate in ZERO_INTO_INNER_CRATES:
            report.fail(
                "arch-baseline.toml",
                None,
                f"[lock_into_inner] 禁止为已清零 crate {crate} 登记基线（硬上限固定为 0）",
            )
        elif not staged and crate not in governed_crates:
            report.warn(
                "arch-baseline.toml",
                None,
                f"lock_into_inner 里的 {crate} 已不在受控 crate 集合，删掉这条基线",
            )

    if staged:
        baseline_touched = any(p == "arch-baseline.toml" for _, p in changed)
        if baseline_touched:
            scan_crates = set(governed_crates)
        else:
            scan_crates = {
                Path(p).parts[0]
                for st, p in changed
                if st != "D" and p.endswith(".rs") and Path(p).parts
                and Path(p).parts[0] in governed_crates
            }
    else:
        scan_crates = set(governed_crates)

    counts, hits_by_crate = _measure_crate_into_inner(scan_crates, staged, all_rs, idx_cache)
    for crate in sorted(scan_crates):
        actual = counts.get(crate, 0)
        hits = hits_by_crate.get(crate, [])
        if crate in ZERO_INTO_INNER_CRATES or crate not in lock_base:
            for path, lineno in hits:
                report.fail(
                    path,
                    lineno,
                    f"{crate} 生产代码禁止 .into_inner()（硬上限 0，互斥锁中毒必须 fail-closed）",
                )
            continue

        limit = int(lock_base[crate])
        if actual > limit:
            sample_path, sample_line = hits[0] if hits else (f"{crate}/src/lib.rs", None)
            report.fail(
                sample_path,
                sample_line,
                f"{crate} 生产代码 .into_inner() 数量从基线 {limit} 增至 {actual}（只降不升）",
            )
        elif not staged and actual == 0:
            report.warn(
                "arch-baseline.toml",
                None,
                f"lock_into_inner 里的 {crate} 已清零，删掉这条基线",
            )
        elif not staged and verbose and actual < limit:
            report.warn(
                "arch-baseline.toml",
                None,
                f"lock_into_inner 里的 {crate} 已从 {limit} 降到 {actual}，可收紧这条基线",
            )
    return counts


def _prod_limit_for_kind(kind: str) -> int:
    return 600 if kind == "entry" else 1000


def check_sizes(report: Report, staged: bool, changed: list[tuple[str, str]],
                baseline: dict, verbose: bool, all_rs: list[str],
                governed_crates: set[str]) -> dict[str, int]:
    """扫描全部非测试 .rs 文件的内联测试块（≤150 行），并对全部核心 crate 的
    所有生产 .rs 文件（彻底封堵旧 size_kind 白名单漏洞）强制执行生产行数上限与只降不升棘轮。
    返回已扫描文件的 `{path: prod_lines}` 映射供基线升级核验使用。
    """
    inline = baseline.get("inline_tests") or {}
    prod_base = baseline.get("prod_lines") or {}
    if prod_base:
        for path in sorted(prod_base):
            report.fail("arch-baseline.toml", None,
                        f"[prod_lines] 禁止保留或新增超标生产行数基线 {path}（已全仓清零，须保持为空）")
    if staged:
        paths = [p for st, p in changed if st != "D" and p.endswith(".rs")
                 and not is_test_only_file(p)]
    else:
        paths = all_rs
    seen_inline: set[str] = set()
    seen_prod: set[str] = set()
    measured_prod: dict[str, int] = {}
    for path in paths:
        kind = size_kind(path, governed_crates)
        if not staged:
            data = read_bytes(path)
            if data is None:
                continue
            if b"#[cfg(" not in data and kind is None:
                continue
            text = data.decode("utf-8", "surrogateescape")
        else:
            text = read_text(path, True)
            if text is None:
                continue
            if "#[cfg(" not in text and kind is None:
                continue
        spans = test_spans(text)
        total_lines = text.count("\n") + (0 if text.endswith("\n") else 1)
        test_lines = sum(n for _, _, n in spans)
        max_block = max((n for _, _, n in spans), default=0)
        entry = inline.get(path)
        if entry:
            seen_inline.add(path)
            limit_block = int(entry.get("max_block", 150))
            limit_total = int(entry.get("total", limit_block))
            if max_block > limit_block:
                report.fail(path, None,
                            f"内联 #[cfg(test)] 块 {max_block} 行，超过基线 {limit_block}（只降不升）")
            elif max_block > 150 and max_block == limit_block and verbose:
                report.warn(path, None,
                            f"内联测试块 {max_block} 行，需剥离到 ≤150 行")
            if test_lines > limit_total:
                report.fail(path, None,
                            f"内联测试总行数 {test_lines}，超过基线 {limit_total}（只降不升）")
        elif max_block > 150:
            report.fail(path, None,
                        f"内联 #[cfg(test)] 块 {max_block} 行，超过 150 行硬上限；"
                        "剥到同级 tests.rs / tests/")

        if kind is None:
            continue
        prod = total_lines - test_lines
        measured_prod[path] = prod
        threshold = _prod_limit_for_kind(kind)
        entry_prod = prod_base.get(path)
        if entry_prod is not None:
            seen_prod.add(path)
            limit = int(entry_prod)
            if prod > limit:
                report.fail(path, None,
                            f"生产行数 {prod}，超过基线 {limit}（只降不升）")
            elif prod <= threshold and verbose:
                report.warn("arch-baseline.toml", None,
                            f"{path} 生产行数已降到 {prod} ≤ {threshold}，可删掉这条 prod_lines 基线")
            elif prod > threshold and verbose:
                report.warn(path, None,
                            f"生产行数 {prod} > {threshold}（当前基线 {limit}，待拆分）")
        elif prod > threshold:
            label = {"entry": "入口/胶水", "state": "状态机", "module": "生产模块"}[kind]
            report.fail(path, None,
                        f"{label}生产行数 {prod} > {threshold}（禁止新增超标文件，请拆分模块）")

    if not staged:
        # --all 才掌握全库视图；--staged 里没改的文件本来就不会被扫描，不能当成基线过期。
        for path in inline:
            if path not in seen_inline:
                report.warn("arch-baseline.toml", None,
                            f"inline_tests 里的 {path} 不再被扫描（已删除或已达标），删掉这条基线")
        for path in prod_base:
            if path not in seen_prod:
                report.warn("arch-baseline.toml", None,
                            f"prod_lines 里的 {path} 不再被扫描（已删除或已达标），删掉这条基线")
    return measured_prod


def _ratchet_value(report: Report, path: str, section: str, key: str,
                   old_val, new_val) -> None:
    if isinstance(old_val, int) and isinstance(new_val, int):
        if new_val > old_val:
            report.fail(path, None,
                        f"[{section}] {key} 从 {old_val} 升到 {new_val}（棘轮只降不升）")
    elif isinstance(old_val, list) and isinstance(new_val, list):
        if not set(new_val) <= set(old_val):
            report.fail(path, None,
                        f"[{section}] {key} 从 {old_val} 变成 {new_val}"
                        "（棘轮不允许加宽）")
    elif isinstance(old_val, str) and isinstance(new_val, str):
        if new_val != old_val:
            report.fail(path, None,
                        f"[{section}] {key} 从 {old_val!r} 改成 {new_val!r}"
                        "（棘轮不允许改宽）")
    elif isinstance(old_val, dict) and isinstance(new_val, dict):
        for k in ("max_block", "total"):
            if k in old_val and k in new_val and int(new_val[k]) > int(old_val[k]):
                report.fail(path, None,
                            f"[{section}] {key}.{k} 从 {old_val[k]} 升到 "
                            f"{new_val[k]}（棘轮只降不升）")


def _actual_prod_lines(path: str, staged: bool, measured_prod: dict[str, int]) -> int | None:
    if path in measured_prod:
        return measured_prod[path]
    text = read_text(path, staged)
    if text is None:
        return None
    spans = test_spans(text)
    total_lines = text.count("\n") + (0 if text.endswith("\n") else 1)
    return total_lines - sum(n for _, _, n in spans)


def check_baseline_ratchet(
    report: Report,
    staged: bool,
    measured_prod: dict[str, int],
    measured_into_inner: dict[str, int],
    actual_lock_multi: dict[str, set[str]],
    governed_crates: set[str],
    all_rs: list[str],
    idx_cache: list[set[str]] | None = None,
    base_ref: str | None = None,
) -> None:
    """baseline/allowlist 自身只降不升；基线提交没有对应文件时（首次落地）放行。"""
    compare_ref = base_ref or "HEAD"
    try:
        cur = load_toml("arch-baseline.toml", staged)
    except SystemExit:
        cur = {}
    cur_gv = int(cur.get("guard_version", 1))
    if cur and cur_gv < GUARD_VERSION:
        report.fail("arch-baseline.toml", None,
                    f"v{GUARD_VERSION} 护栏要求 guard_version >= {GUARD_VERSION}（当前 {cur_gv}）")

    head_gv = cur_gv
    head_text = git("show", f"{compare_ref}:arch-baseline.toml", check=False)
    if head_text and not cur:
        report.fail("arch-baseline.toml", None,
                    "禁止在普通提交里删除架构护栏文件 arch-baseline.toml；确需删除请单独提交并写明理由")
    if head_text and cur:
        try:
            head = tomllib.loads(head_text.decode("utf-8", "surrogateescape"))
        except tomllib.TOMLDecodeError:
            head = {}
        head_gv = int(head.get("guard_version", 1))
        if cur_gv < head_gv:
            report.fail("arch-baseline.toml", None,
                        f"guard_version 从 {head_gv} 降到 {cur_gv}（禁止降级护栏版本）")
        # 自过期一次过渡：基线提交仍为 guard_version < 3 且本次升级到 guard_version == 3 时，
        # 仅放行按当前精确测量值首次登记 [lock_into_inner] 与 Cargo.lock [transitive_multi_major]；
        # 一旦 v3 合入基线提交，head_gv >= 3，此过渡分支永久关闭。
        upgrading_to_v3 = head_gv < 3 and cur_gv == 3
        sections = (
            "inline_tests", "prod_lines", "lock_into_inner",
            "webrtc_direct", "direct_multi_major", "unsafe_forbid", "live_spec_refs",
        )
        for section in sections:
            old = head.get(section) or {}
            new = cur.get(section) or {}
            if not isinstance(old, dict) or not isinstance(new, dict):
                continue
            for key, old_val in old.items():
                if key in new:
                    _ratchet_value(report, "arch-baseline.toml", section, key,
                                   old_val, new[key])
            for key in new:
                if key not in old:
                    if upgrading_to_v3 and section == "lock_into_inner":
                        if key in governed_crates and key not in ZERO_INTO_INNER_CRATES:
                            if key not in measured_into_inner:
                                extra_counts, _ = _measure_crate_into_inner(
                                    {key}, staged, all_rs, idx_cache
                                )
                                measured_into_inner.update(extra_counts)
                            actual = measured_into_inner.get(key, 0)
                            if isinstance(new[key], int) and actual > 0 and new[key] == actual:
                                continue
                            report.fail(
                                "arch-baseline.toml",
                                None,
                                f"[lock_into_inner] v3 升级登记 {key}={new[key]} 非法（当前实际计数={actual}）",
                            )
                            continue
                    report.fail("arch-baseline.toml", None,
                                f"[{section}] 新增基线 {key}；只允许删除，不允许新增")
    else:
        upgrading_to_v3 = False

    head_allow_text = git("show", f"{compare_ref}:arch-allowlist.toml", check=False)
    if head_allow_text:
        try:
            head_allow = tomllib.loads(head_allow_text.decode("utf-8", "surrogateescape"))
        except tomllib.TOMLDecodeError:
            head_allow = {}
        try:
            cur_allow = load_toml("arch-allowlist.toml", staged)
        except SystemExit:
            report.fail("arch-allowlist.toml", None,
                        "禁止在普通提交里删除架构护栏文件 arch-allowlist.toml；确需删除请单独提交并写明理由")
            cur_allow = None
        if cur_allow is not None:
            for section in ("layer2_dev_deps", "direct_multi_major", "transitive_multi_major"):
                old_pairs = head_allow.get(section) or {}
                new_pairs = cur_allow.get(section) or {}
                if not isinstance(old_pairs, dict) or not isinstance(new_pairs, dict):
                    continue
                label = "Layer 2 dev-dep" if section == "layer2_dev_deps" else section
                for key in new_pairs:
                    if key not in old_pairs:
                        if upgrading_to_v3 and section == "transitive_multi_major":
                            val = new_pairs[key]
                            vers = set(val.get("versions", [])) if isinstance(val, dict) else set()
                            if key in actual_lock_multi and vers == actual_lock_multi[key]:
                                continue
                        report.fail("arch-allowlist.toml", None,
                                    f"新增 {label} 豁免 {key}；只允许删除，不允许新增")
                for key, old_val in old_pairs.items():
                    if key not in new_pairs:
                        continue
                    new_val = new_pairs[key]
                    if section == "transitive_multi_major":
                        old_versions = old_val.get("versions") if isinstance(old_val, dict) else old_val
                        new_versions = new_val.get("versions") if isinstance(new_val, dict) else new_val
                        if (isinstance(old_versions, list) and isinstance(new_versions, list)
                                and not set(new_versions) <= set(old_versions)):
                            report.fail("arch-allowlist.toml", None,
                                        f"[{section}] {key} 版本集从 {old_versions} 变成 "
                                        f"{new_versions}（棘轮不允许加宽）")
                    elif isinstance(old_val, list) and isinstance(new_val, list):
                        if not set(new_val) <= set(old_val):
                            report.fail("arch-allowlist.toml", None,
                                        f"[{section}] {key} 从 {old_val} 变成 {new_val}"
                                        "（棘轮不允许加宽）")
                    elif isinstance(old_val, dict) and isinstance(new_val, dict):
                        old_versions = old_val.get("versions")
                        new_versions = new_val.get("versions")
                        if (isinstance(old_versions, list) and isinstance(new_versions, list)
                                and not set(new_versions) <= set(old_versions)):
                            report.fail("arch-allowlist.toml", None,
                                        f"[{section}] {key}.versions 从 {old_versions} 变成 "
                                        f"{new_versions}（棘轮不允许加宽）")


def main() -> int:
    ap = argparse.ArgumentParser(description="零编译架构护栏")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--all", action="store_true", help="全库扫描")
    g.add_argument("--staged", action="store_true", help="只查暂存内容（pre-commit）")
    ap.add_argument("--base-ref", default=None, help="对比基线 git ref（仅 --all；CI 下自动识别 PR merge-base 或 push HEAD~1）")
    ap.add_argument("--verbose", action="store_true", help="打印可收紧的基线提示")
    args = ap.parse_args()
    if args.staged and args.base_ref is not None:
        ap.error("--base-ref 仅用于 --all 模式")

    report = Report()
    staged = args.staged
    base_ref = _resolve_base_ref(args.base_ref, staged)
    if staged:
        changed, _ = staged_entries()
    elif base_ref is not None:
        changed = base_ref_changes(base_ref)
    else:
        changed = worktree_changes()
    all_rs = [] if staged else rs_files()
    idx_cache: list[set[str]] = []

    status = {p: st for st, p in changed}
    for guard in ("arch-baseline.toml", "arch-allowlist.toml"):
        if status.get(guard) == "D":
            report.fail(guard, None,
                        "禁止在普通提交里删除架构护栏文件；确需删除请单独提交并写明理由")

    root_manifest = load_toml("Cargo.toml", staged)
    members = (root_manifest.get("workspace") or {}).get("members") or []
    manifests: dict[str, dict] = {}
    for member in members:
        path = f"{member}/Cargo.toml"
        if staged:
            if read_text(path, True) is not None:
                manifests[member] = load_toml(path, True)
        elif (ROOT / path).is_file():
            manifests[member] = load_toml(path, False)
    baseline = load_optional_toml("arch-baseline.toml", staged)
    allowlist = load_optional_toml("arch-allowlist.toml", staged)
    if not baseline:
        report.fail("arch-baseline.toml", None, "基线文件不存在；必须提交它")
    if not allowlist:
        report.fail("arch-allowlist.toml", None, "豁免文件不存在")

    governed_crates = set(members) | {"pa-updater"}

    check_workspace(report, root_manifest, manifests, baseline, staged, changed)
    check_layer0(report, manifests)
    check_updater(report, manifests)
    check_layer2(report, manifests, allowlist)
    check_layer4(report, manifests)
    check_workspace_inherit(report, manifests, root_manifest, args.verbose)
    check_hub_no_client(report, manifests)
    check_unsafe(report, manifests, baseline, staged, idx_cache)
    check_interop_tests(report, root_manifest, staged, args.verbose)
    check_pa_hub_up(report, staged, changed, all_rs)
    check_gate_closed(report, staged, changed, all_rs)
    actual_lock_multi = check_double_major(
        report, manifests, root_manifest, baseline, allowlist, staged
    )
    check_zero_go(report, staged, changed)
    check_live_specs(report, staged, changed, baseline)
    check_docs_links(report, staged, changed, idx_cache)
    measured_prod = check_sizes(report, staged, changed, baseline, args.verbose, all_rs, governed_crates)
    measured_into_inner = check_into_inner(
        report, staged, changed, baseline, args.verbose, all_rs, governed_crates, idx_cache
    )
    check_baseline_ratchet(
        report, staged, measured_prod, measured_into_inner,
        actual_lock_multi, governed_crates, all_rs, idx_cache, base_ref,
    )

    return report.emit()


if __name__ == "__main__":
    sys.exit(main())

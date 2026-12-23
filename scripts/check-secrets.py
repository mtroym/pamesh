#!/usr/bin/env python3
"""共享秘密扫描：提交钩子、CI 和 scripts/verify.sh 用同一套规则。

用法：
  python3 scripts/check-secrets.py --staged [--quiet]
  python3 scripts/check-secrets.py --history [--quiet]
  python3 scripts/check-secrets.py --base-ref <ref> [--quiet]
  python3 scripts/check-secrets.py --ci [--quiet]

  --staged     只查暂存区新增/修改的内容和路径（.githooks/pre-commit 调用）。
  --history    查当前分支（HEAD 可达）的全部提交：提交说明和每个提交树里的文件内容、路径。
  --base-ref   查指定基线到当前工作树的新增/修改内容和路径（PR 基线用 merge-base）。
  --ci         查当前分支历史；在 GitHub Actions 的 PR/push 事件下再按 check-arch.py 同样的
               基线规则查新增内容（PR 用 origin/<base> 的 merge-base，push 用 GITHUB_EVENT_BEFORE
               或 HEAD~1）。

只输出规则名和文件/行位置（历史扫描带提交号），绝不打印匹配到的秘密原文。
现有测试里的合成常量（例如 turn 测试的固定输入）不匹配这里的赋值/格式/路径规则，所以不需要按
目录或文件排除测试；以后若出现确认为测试的误报，只允许精确到具体文件/行，或把测试输入改成运行时
拼接的合成占位值，不能整目录排除。
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GIT = ["git", "-C", str(ROOT)]


@dataclass(frozen=True)
class Finding:
    rule: str
    detail: str
    location: str

    def render(self) -> str:
        if self.detail:
            return f"check-secrets: 规则 {self.rule}（{self.detail}）命中 {self.location}"
        return f"check-secrets: 规则 {self.rule} 命中 {self.location}"


def fail(msg: str) -> None:
    print(f"check-secrets: {msg}", file=sys.stderr)
    sys.exit(2)


def run_git(args: list[str], check: bool = True) -> subprocess.CompletedProcess[bytes]:
    p = subprocess.run(GIT + args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if check and p.returncode != 0:
        err = p.stderr.decode("utf-8", "replace").strip()
        fail(f"git {' '.join(args)} 失败：{err}")
    return p


# 全仓核对过的敏感环境变量名；阈值沿用旧钩子：令牌 8 字符起，签名/钩子密钥 16 字符起。
# 实际读取位置：
#   pamesh/src/mgmt/hub_io.rs、pamesh/src/mgmt/cmd_init_pair.rs: PAMESH_TOKEN
#   pamesh/src/mgmt/cmd_upgrade.rs: PAMESH_RELEASE_SIGNING_KEY
#   pa-hub/src/bin/hubstress.rs: HUBSTRESS_TOKEN、HUBSTRESS_ADMIN_TOKEN
#   pa-hub/src/cli.rs、linkprobe/src/main.rs: WSPROBE_TOKEN、ADMIN_TOKEN
# 旧名兼容：旧钩子/旧文档里的 PA_RELEASE_SIGNING_KEY、PA_HOOK_TOKEN，以及 PA_ 前缀的等价旧名。
SECRET_ENV_MIN_LEN = {
    "PAMESH_TOKEN": 8,
    "PAMESH_RELEASE_SIGNING_KEY": 16,
    "HUBSTRESS_TOKEN": 8,
    "HUBSTRESS_ADMIN_TOKEN": 8,
    "WSPROBE_TOKEN": 8,
    "ADMIN_TOKEN": 8,
    "TURN_SECRET": 8,
    "PA_TOKEN": 8,
    "PA_HUB_TOKEN": 8,
    "PA_ADMIN_TOKEN": 8,
    "PA_TURN_SECRET": 8,
    "PA_RELEASE_SIGNING_KEY": 16,
    "PA_SIGNING_KEY": 16,
    "PA_HOOK_TOKEN": 16,
}

_ENV_ALT = "|".join(re.escape(name) for name in sorted(SECRET_ENV_MIN_LEN, key=len, reverse=True))
# 赋值允许 `=`、`:`、`:=`，变量名可带成对引号（JSON/YAML 键），分隔符两边可有空白，值可以带单/双引号（引号内允许空白）。
_ENV_ASSIGN_RE = re.compile(
    rf"(?<![A-Za-z0-9_])(?P<key_quote>['\"]?)(?P<var>{_ENV_ALT})(?P=key_quote)\s*(?::=|[:=])\s*"
    r"(?:(?P<q>['\"])(?P<qval>[^'\"\r\n]+)(?P=q)|(?P<uval>[A-Za-z0-9_%+/=.\-]+))",
    re.ASCII,
)


def _check_env_assignment(m: re.Match[str]) -> tuple[bool, str]:
    var = m.group("var")
    quoted = m.group("qval")
    value = (quoted if quoted is not None else m.group("uval") or "").strip()
    if len(value) < SECRET_ENV_MIN_LEN[var]:
        return False, ""
    if not any(c.isalnum() for c in value):
        return False, ""
    # 命令替换、模板占位符和纯省略号不算字面秘密；引号内带空格的字面值仍会命中。
    if value[0] in "$<{(":
        return False, ""
    if value in ("...", "…", "***"):
        return False, ""
    return True, var


PROVIDER_TOKEN_PATTERNS = (
    ("github", re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}")),
    ("github-fine-grained", re.compile(r"github_pat_[A-Za-z0-9_]{20,}")),
    ("openai-style", re.compile(r"sk-[A-Za-z0-9_-]{20,}")),
    ("aws-access-key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("slack", re.compile(r"xox[bpas]-[A-Za-z0-9-]{10,}")),
)
PRIVATE_KEY_RE = re.compile(r"(?:-----)?BEGIN [A-Z0-9 ]*PRIVATE KEY(?:-----)?")
# 恢复密钥正文是 36 字节的 Base32（58 字符）；配对码更长。用 32 字符下限避开测试里
# 像 `PAK1-AAAA`、`PA1-AA` 这种短前缀样例，同时仍能拦住长文本；字符集放宽到字母数字，
# 这样合成占位值即便混入 0/1/8/9 也会被拦住。
RECOVERY_KEY_RE = re.compile(r"PAK1-[A-Za-z0-9]{32,}")
PAIR_CODE_RE = re.compile(r"PA1-[A-Za-z0-9]{32,}")


def _simple_detail(detail: str):
    def check(_m: re.Match[str]) -> tuple[bool, str]:
        return True, detail

    return check


@dataclass(frozen=True)
class LineRule:
    rule: str
    regex: re.Pattern[str]
    check: object = None

    def findings(self, line: str, location: str) -> list[Finding]:
        # 同一行可能有多处赋值（例如前面是短值/占位符等豁免项、后面才是真正的字面秘密），必须逐个匹配，
        # 不能只检查第一个匹配。诊断只带规则、变量名和位置，不回显任何匹配值。
        out: list[Finding] = []
        for m in self.regex.finditer(line):
            if self.check is None:
                ok, detail = True, ""
            else:
                ok, detail = self.check(m)  # type: ignore[operator]
            if not ok:
                continue
            finding = Finding(self.rule, detail, location)
            if finding not in out:
                out.append(finding)
        return out


LINE_RULES = (
    LineRule("env-assignment", _ENV_ASSIGN_RE, _check_env_assignment),
    *(LineRule("provider-token", rx, _simple_detail(name)) for name, rx in PROVIDER_TOKEN_PATTERNS),
    LineRule("private-key-header", PRIVATE_KEY_RE, _simple_detail("PEM 私钥头")),
    LineRule("recovery-key-text", RECOVERY_KEY_RE, _simple_detail("PAK1 恢复密钥")),
    LineRule("pair-code-text", PAIR_CODE_RE, _simple_detail("PA1 配对码")),
)

# 敏感路径规则与 .gitignore 的新增条目对应：本地令牌、恢复密钥、身份/状态文件、私钥后缀和
# 原子写入残留的身份临时文件。只匹配明确文件名/后缀，不按目录或关键词泛匹配。
SENSITIVE_PATH_RULES = (
    ("sensitive-path-token", re.compile(r"(?:^|/)(?:[^/]+\.token|hub-token|admin-token|turn-secret)$", re.I)),
    ("sensitive-path-recovery-key", re.compile(r"(?:^|/)recovery\.key$", re.I)),
    ("sensitive-path-identity", re.compile(r"(?:^|/)(?:identity\.json|state\.json|roster_high\.json|cli-meta\.json)$", re.I)),
    ("sensitive-path-private-key", re.compile(r"\.(?:key|pem|p12|pfx)$", re.I)),
    ("sensitive-path-identity-temp", re.compile(r"(?:^|/)\.(?:identity\.json|state\.json|roster_high\.json)\.[^/]+$", re.I)),
)


def scan_line(line: str, location: str) -> list[Finding]:
    out: list[Finding] = []
    for rule in LINE_RULES:
        out.extend(rule.findings(line, location))
    return out


def scan_path(path: str, prefix: str = "") -> list[Finding]:
    out: list[Finding] = []
    for rule_id, rx in SENSITIVE_PATH_RULES:
        if rx.search(path):
            out.append(Finding(rule_id, "", f"{prefix}{path}"))
    return out


def scan_text(text: str, label: str, prefix: str = "") -> list[Finding]:
    out: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        out.extend(scan_line(line, f"{prefix}{label}:{lineno}"))
    return out


def _diff_base_args(staged: bool, base_ref: str | None) -> list[str]:
    args = ["diff", "--no-color", "--no-ext-diff", "--unified=0", "--diff-filter=ACMR"]
    if staged:
        args.append("--cached")
    elif base_ref is not None:
        args.append(base_ref)
    return args


HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def _added_lines(diff_text: str):
    path: str | None = None
    in_hunk = False
    new_line = 0
    for line in diff_text.splitlines():
        if in_hunk and line[:1] in ("+", "-", " ", "\\"):
            if line.startswith("+"):
                yield path, new_line, line[1:]
                new_line += 1
            elif line.startswith(" "):
                new_line += 1
            continue
        if line.startswith("diff --git "):
            path = None
            in_hunk = False
        elif line.startswith("+++ "):
            raw = line[4:]
            if raw == "/dev/null":
                path = None
            elif raw.startswith("b/"):
                path = raw[2:]
            else:
                path = raw
        elif line.startswith("@@ "):
            m = HUNK_RE.match(line)
            if m:
                new_line = int(m.group(1))
                in_hunk = True
            else:
                in_hunk = False


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, str]] = set()
    out: list[Finding] = []
    for f in findings:
        key = (f.rule, f.detail, f.location)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def scan_diff(staged: bool, base_ref: str | None) -> list[Finding]:
    diff_text = run_git(_diff_base_args(staged, base_ref)).stdout.decode("utf-8", "replace")
    findings: list[Finding] = []
    for path, lineno, line in _added_lines(diff_text):
        if not path:
            continue
        findings.extend(scan_line(line, f"{path}:{lineno}"))

    name_args = ["diff", "--name-only", "-z", "--diff-filter=ACMR"]
    if staged:
        name_args.append("--cached")
    elif base_ref is not None:
        name_args.append(base_ref)
    raw_paths = run_git(name_args).stdout.decode("utf-8", "surrogateescape")
    for path in (p for p in raw_paths.split("\0") if p):
        findings.extend(scan_path(path))
    return _dedupe(findings)


def _parse_tree(raw: bytes) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    for item in raw.split(b"\0"):
        if not item:
            continue
        meta, _, path_b = item.partition(b"\t")
        parts = meta.split()
        if len(parts) != 3 or parts[1] != b"blob":
            continue
        entries.append((path_b.decode("utf-8", "surrogateescape"), parts[2].decode("ascii")))
    return entries


def scan_history() -> list[Finding]:
    rev = run_git(["rev-list", "HEAD"], check=False)
    commits = [c for c in rev.stdout.decode("ascii", "replace").splitlines() if c]
    if rev.returncode != 0 or not commits:
        fail("无法读取 HEAD 历史（需要在有提交的 Git 仓库里运行）")

    findings: list[Finding] = []
    # 同一内容沿历史传递时每个路径只报一次；文件换版和不同提交说明不能因行号相同而互相遮住。
    seen: set[tuple[str, str]] = set()
    blob_findings: dict[str, list[tuple[str, str, int]]] = {}

    for commit in commits:
        message = run_git(["log", "-1", "--format=%B", commit]).stdout.decode("utf-8", "replace")
        findings.extend(scan_text(message, "commit-message", prefix=f"{commit}:"))

        tree = run_git(["ls-tree", "-r", "-z", commit]).stdout
        for path, blob_sha in _parse_tree(tree):
            if (path, blob_sha) in seen:
                continue
            seen.add((path, blob_sha))
            findings.extend(scan_path(path, prefix=f"{commit}:"))
            if blob_sha not in blob_findings:
                data = run_git(["cat-file", "blob", blob_sha]).stdout
                text = data.decode("utf-8", "replace")
                hits: list[tuple[str, str, int]] = []
                for lineno, line in enumerate(text.splitlines(), 1):
                    for f in scan_line(line, ""):
                        hits.append((f.rule, f.detail, lineno))
                blob_findings[blob_sha] = hits
            for rule, detail, lineno in blob_findings[blob_sha]:
                findings.append(Finding(rule, detail, f"{commit}:{path}:{lineno}"))
    return findings


def _resolve_base_ref(explicit: str | None) -> str | None:
    """与 scripts/check-arch.py 相同的基线解析：PR 用 merge-base，push 用 before/HEAD~1。"""
    if explicit is not None:
        ref = explicit.strip()
        if not ref:
            fail("--base-ref 不能为空")
        out = run_git(["rev-parse", "--verify", "-q", f"{ref}^{{commit}}"], check=False).stdout.decode().strip()
        if not out:
            fail(f"--base-ref {ref!r} 无法解析为合法提交")
        return out
    if os.environ.get("GITHUB_ACTIONS") == "true":
        event = os.environ.get("GITHUB_EVENT_NAME", "").strip()
        gh_base = os.environ.get("GITHUB_BASE_REF", "").strip()
        if event == "pull_request" and gh_base:
            mb = run_git(["merge-base", "HEAD", f"origin/{gh_base}"], check=False).stdout.decode().strip()
            if mb:
                return mb
            fb = run_git(["rev-parse", "--verify", "-q", f"origin/{gh_base}^{{commit}}"], check=False).stdout.decode().strip()
            if fb:
                return fb
            fail(f"CI PR 模式无法解析对比基线 origin/{gh_base}（需 fetch-depth: 0）")
        if event == "push":
            before = os.environ.get("GITHUB_EVENT_BEFORE", "").strip()
            if before and set(before) != {"0"}:
                bf = run_git(["rev-parse", "--verify", "-q", f"{before}^{{commit}}"], check=False).stdout.decode().strip()
                if bf:
                    return bf
            p1 = run_git(["rev-parse", "--verify", "-q", "HEAD~1^{commit}"], check=False).stdout.decode().strip()
            if p1:
                return p1
    return None


def emit(findings: list[Finding], scope: str, quiet: bool) -> int:
    if findings:
        for f in findings:
            print(f.render(), file=sys.stderr)
        print(f"check-secrets: 发现 {len(findings)} 处疑似秘密（{scope}；只报规则和位置，不回显内容）", file=sys.stderr)
        return 1
    if not quiet:
        print(f"check-secrets: {scope}通过（未发现疑似秘密）")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="共享秘密扫描（只输出规则和位置，不回显秘密原文）")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--staged", action="store_true", help="扫描暂存区新增/修改内容和路径")
    mode.add_argument("--history", action="store_true", help="扫描当前分支历史（提交说明与文件内容/路径）")
    mode.add_argument("--base-ref", metavar="REF", help="扫描 REF 到当前工作树的新增/修改内容和路径")
    mode.add_argument("--ci", action="store_true", help="扫描历史，并按 CI 事件解析基线扫描新增内容")
    ap.add_argument("--quiet", action="store_true", help="通过时不打印摘要")
    args = ap.parse_args()

    if args.staged:
        return emit(scan_diff(True, None), "暂存内容", args.quiet)
    if args.history:
        return emit(scan_history(), "当前分支历史", args.quiet)
    if args.base_ref is not None:
        base = _resolve_base_ref(args.base_ref)
        assert base is not None
        return emit(scan_diff(False, base), f"相对基线 {args.base_ref} 的新增内容", args.quiet)
    if args.ci:
        findings = scan_history()
        base = _resolve_base_ref(None)
        if base is not None:
            findings.extend(scan_diff(False, base))
        return emit(_dedupe(findings), "当前分支历史与 CI 新增内容", args.quiet)
    return 2


if __name__ == "__main__":
    sys.exit(main())

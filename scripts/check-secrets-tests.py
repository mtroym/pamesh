#!/usr/bin/env python3
"""自测提交钩子、忽略规则和共享秘密扫描。

除只读检查真实仓库的已跟踪路径外，所有测试都在临时 Git 仓库里运行，不改当前仓库的分支、提交历史或工作树。测试输入全部是运行时拼接的
合成占位值，源码里不写完整的敏感赋值或长文本，避免测试自己触发扫描规则。
"""

from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOOK = ROOT / ".githooks" / "pre-commit"
SCANNER = ROOT / "scripts" / "check-secrets.py"
GITIGNORE = ROOT / ".gitignore"

SYNTH_TOKEN = "synthetic" + "-token-" + "0123456789"
SYNTH_ADMIN = "synthetic" + "-admin-" + "0123456789"
SYNTH_SIGN = "synthetic" + "-signing-" + "0123456789abcdef"
SYNTH_RECOVERY = "PAK1-" + "A" * 58
SYNTH_PAIR = "PA1-" + "B" * 120
SYNTH_GITHUB = "ghp_" + "A" * 24
SYNTH_PEM = "-----BEGIN " + "PRIVATE KEY-----"


def fail(msg: str) -> None:
    print(f"check-secrets-tests: {msg}", file=sys.stderr)
    sys.exit(1)


def git_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    # 不能继承调用方的 GIT_DIR/GIT_WORK_TREE/GIT_INDEX_FILE/GIT_CONFIG_* 等：fixture 里的 git 命令必须只认
    # cwd 下的临时仓库，不能落到外面的仓库、索引或工作树。
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_AUTHOR_NAME": "Guard Test",
            "GIT_AUTHOR_EMAIL": "guard-test@example.com",
            "GIT_COMMITTER_NAME": "Guard Test",
            "GIT_COMMITTER_EMAIL": "guard-test@example.com",
        }
    )
    if extra:
        env.update(extra)
    return env


def run(args: list[str], cwd: Path, env: dict[str, str] | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    p = subprocess.run(args, cwd=cwd, env=git_env(env), capture_output=True, text=True, errors="replace")
    if check and p.returncode != 0:
        fail(f"{' '.join(args)} 失败：{(p.stdout + p.stderr).strip()}")
    return p


def load_scanner():
    spec = importlib.util.spec_from_file_location("check_secrets_module", SCANNER)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def make_repo(tmp: Path, name: str, with_hook: bool = True, with_gitignore: bool = True, initial_commit: bool = True) -> Path:
    repo = tmp / name
    repo.mkdir()
    run(["git", "init", "-q", "-b", "main"], repo)
    run(["git", "config", "user.name", "Guard Test"], repo)
    run(["git", "config", "user.email", "guard-test@example.com"], repo)
    run(["git", "config", "commit.gpgsign", "false"], repo)
    if with_gitignore:
        shutil.copy2(GITIGNORE, repo / ".gitignore")
    if with_hook:
        (repo / ".githooks").mkdir()
        shutil.copy2(HOOK, repo / ".githooks" / "pre-commit")
        (repo / ".githooks" / "pre-commit").chmod(0o755)
        (repo / "scripts").mkdir()
        shutil.copy2(SCANNER, repo / "scripts" / "check-secrets.py")
        (repo / "scripts" / "check-secrets.py").chmod(0o755)
        run(["git", "config", "core.hooksPath", ".githooks"], repo)
    if initial_commit:
        run(["git", "add", "-A"], repo)
        run(["git", "commit", "--no-verify", "-q", "-m", "init"], repo)
    return repo


def env_line(name: str, value: str, quote: str = "", spaces: bool = False, sep: str = "=") -> str:
    if sep == "=":
        sep_text = " = " if spaces else "="
    elif sep == ":":
        sep_text = " : " if spaces else ":"
    elif sep == ":=":
        sep_text = " := " if spaces else ":="
    else:
        fail(f"未知分隔符 {sep}")
        sep_text = sep
    return f"{name}{sep_text}{quote}{value}{quote}"


def commit_case(
    repo: Path,
    relpath: str,
    content: str,
    expect_blocked: bool,
    *,
    secret: str | None = None,
    rule: str | None = None,
    force: bool = False,
) -> str:
    path = repo / relpath
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    add_args = ["git", "add"] + (["-f"] if force else []) + ["--", relpath]
    run(add_args, repo)
    r = run(["git", "commit", "-q", "-m", f"test {relpath}"], repo, check=False)
    out = r.stdout + r.stderr
    if expect_blocked:
        if r.returncode == 0:
            fail(f"应被钩子拦截但提交成功：{relpath}")
        if rule is not None and rule not in out:
            fail(f"拦截输出缺少规则 {rule}：{out.strip()}")
        if secret is not None and secret in out:
            fail(f"拦截输出回显了秘密原文：{relpath}")
        run(["git", "reset", "-q"], repo, check=False)
        path.unlink(missing_ok=True)
    elif r.returncode != 0:
        fail(f"应放行但提交失败：{relpath}：{out.strip()}")
    return out


def test_hook_inputs(tmp: Path, scanner) -> int:
    repo = make_repo(tmp, "hook_repo")
    count = 0

    # 全仓核对过的敏感环境变量名逐个验证；合成值按各自最小长度拼接。
    for i, (var, min_len) in enumerate(sorted(scanner.SECRET_ENV_MIN_LEN.items())):
        value = SYNTH_SIGN if min_len >= 16 else SYNTH_TOKEN
        commit_case(repo, f"env-{i}.txt", env_line(var, value) + "\n", True, secret=value, rule="env-assignment")
        count += 1

    quoted_cases = [
        (env_line("PAMESH_TOKEN", "synthetic token with spaces", quote='"', spaces=True), "synthetic token with spaces"),
        (env_line("PAMESH_TOKEN", SYNTH_TOKEN, quote="'", spaces=True), SYNTH_TOKEN),
        ("export " + env_line("HUBSTRESS_TOKEN", SYNTH_TOKEN, quote='"', spaces=True), SYNTH_TOKEN),
        (env_line("PAMESH_TOKEN", SYNTH_TOKEN, quote='"', sep=":"), SYNTH_TOKEN),
        (env_line("PAMESH_TOKEN", SYNTH_TOKEN, quote="'", sep=":="), SYNTH_TOKEN),
        ("{" + env_line('"PAMESH_TOKEN"', SYNTH_TOKEN, quote='"', sep=":", spaces=True) + "}", SYNTH_TOKEN),
        (env_line("'HUBSTRESS_TOKEN'", SYNTH_ADMIN, quote="'", sep=":", spaces=True), SYNTH_ADMIN),
    ]
    for i, (line, secret) in enumerate(quoted_cases):
        commit_case(repo, f"quoted-{i}.txt", line + "\n", True, secret=secret, rule="env-assignment")
        count += 1

    multi_cases = [
        (env_line("PAMESH_TOKEN", "short") + " " + env_line("PAMESH_TOKEN", SYNTH_TOKEN, quote='"', spaces=True), SYNTH_TOKEN),
        (env_line("PAMESH_TOKEN", "…", quote="'", spaces=True) + " " + env_line("HUBSTRESS_TOKEN", SYNTH_ADMIN, quote='"', spaces=True), SYNTH_ADMIN),
        (env_line("PAMESH_TOKEN", SYNTH_TOKEN) + " " + env_line("HUBSTRESS_TOKEN", SYNTH_ADMIN), SYNTH_TOKEN),
    ]
    for i, (line, secret) in enumerate(multi_cases):
        out = commit_case(repo, f"multi-{i}.txt", line + "\n", True, secret=secret, rule="env-assignment")
        if SYNTH_TOKEN in out or SYNTH_ADMIN in out:
            fail(f"多赋值拦截输出回显了秘密原文：multi-{i}.txt")
        if i == 2 and ("PAMESH_TOKEN" not in out or "HUBSTRESS_TOKEN" not in out):
            fail("同一行多个敏感赋值应逐个报出变量名")
        count += 1

    format_cases = [
        ("recovery: " + SYNTH_RECOVERY, SYNTH_RECOVERY, "recovery-key-text"),
        ("pair: " + SYNTH_PAIR, SYNTH_PAIR, "pair-code-text"),
        ("token: " + SYNTH_GITHUB, SYNTH_GITHUB, "provider-token"),
        (SYNTH_PEM, SYNTH_PEM, "private-key-header"),
    ]
    for i, (line, secret, rule) in enumerate(format_cases):
        commit_case(repo, f"format-{i}.txt", line + "\n", True, secret=secret, rule=rule)
        count += 1

    allowed = [
        "ordinary text without credentials\n",
        "short prefixes: PAK1-AAAA and PA1-AA are not long keys\n",
        env_line("PAMESH_TOKEN", "…") + "\n" + env_line("HUBSTRESS_TOKEN", "$(cat token)") + "\n",
        env_line("PAMESH_TOKEN", "short")
        + " "
        + env_line("HUBSTRESS_TOKEN", "***", quote='"', spaces=True)
        + " "
        + env_line("ADMIN_TOKEN", "$(cat token)")
        + "\n",
        env_line("PAMESH_TOKEN", "…", quote="'", spaces=True) + " " + env_line("TURN_SECRET", "short", quote='"') + "\n",
    ]
    for i, text in enumerate(allowed):
        commit_case(repo, f"allowed-{i}.txt", text, False)
        count += 1

    sensitive_paths = [
        "hub.token",
        "recovery.key",
        "identity.json",
        "tls/key.pem",
        "hub-token",
        "admin-token",
        "turn-secret",
        ".identity.json.tmp0102030405060708",
        ".state.json.linkprobe",
    ]
    for i, relpath in enumerate(sensitive_paths):
        commit_case(repo, relpath, "harmless content\n", True, rule="sensitive-path", force=True)
        count += 1

    # 既有 hooks.secretFiles 功能：文件内容（去空白）出现在暂存内容里就拦，且不回显内容。
    secret_file = tmp / "secret-file.txt"
    secret_file.write_text(SYNTH_TOKEN + "\n", encoding="utf-8")
    run(["git", "config", "hooks.secretFiles", str(secret_file)], repo)
    out = commit_case(repo, "secret-files.txt", f"prefix {SYNTH_TOKEN} suffix\n", True, secret=SYNTH_TOKEN)
    if "hooks.secretFiles" not in out:
        fail(f"hooks.secretFiles 拦截输出缺少配置名：{out.strip()}")
    run(["git", "config", "--unset", "hooks.secretFiles"], repo)
    count += 1

    # 既有 hooks.expectedEmail 功能：身份不对就拦，改对后放行。
    run(["git", "config", "hooks.expectedEmail", "expected@example.com"], repo)
    out = commit_case(repo, "email-blocked.txt", "ordinary text\n", True)
    if "hooks.expectedEmail" not in out:
        fail(f"hooks.expectedEmail 拦截输出缺少配置名：{out.strip()}")
    run(["git", "config", "user.email", "expected@example.com"], repo)
    commit_case(repo, "email-allowed.txt", "ordinary text\n", False)
    run(["git", "config", "--unset", "hooks.expectedEmail"], repo)
    run(["git", "config", "user.email", "guard-test@example.com"], repo)
    count += 1

    return count


def test_gitignore(tmp: Path) -> int:
    repo = tmp / "ignore_repo"
    repo.mkdir()
    run(["git", "init", "-q", "-b", "main"], repo)
    shutil.copy2(GITIGNORE, repo / ".gitignore")

    ignored = [
        "hub.token",
        "recovery.key",
        "identity.json",
        "tls/key.pem",
        "tls/hub.key.pem",
        "release.key",
        "server.pem",
        "hub-token",
        "admin-token",
        "turn-secret",
        ".identity.json.tmp0102030405060708",
        ".state.json.tmpaabbccddeeff0011",
        ".state.json.linkprobe",
        ".roster_high.json.tmp0102030405060708",
        "nested/hub.token",
    ]
    for path in ignored:
        r = run(["git", "check-ignore", "-nv", "--no-index", "--", path], repo, check=False)
        if r.returncode != 0 or not r.stdout.strip():
            fail(f"敏感路径应被忽略但没有匹配规则：{path}")

    not_ignored = [
        "docs/install.md",
        "docs/access.md",
        "deploy/pamesh-hub.service",
        "pamesh/src/config.rs",
        "pamesh/src/mgmt/cmd_upgrade.rs",
        "pa-hub/src/cli.rs",
        "pa-hub/src/bin/hubstress.rs",
        "scripts/check-secrets.py",
        "scripts/check-secrets-tests.py",
        "AGENTS.md",
        ".githooks/pre-commit",
        "Cargo.toml",
    ]
    for path in not_ignored:
        r = run(["git", "check-ignore", "-q", "--no-index", "--", path], repo, check=False)
        if r.returncode != 1:
            fail(f"正常源码/模板不应被忽略：{path}")
    # 对真实索引只读，禁止可选写锁和 fsmonitor。只判断是否有命中，不回显用户路径。
    r = run(["git", "--no-optional-locks", "-c", "core.fsmonitor=false", "ls-files", "-z", "-ci", "--exclude-standard"], ROOT, check=False)
    if r.returncode != 0:
        fail("无法检查真实仓库的已跟踪文件")
    if r.stdout:
        fail("已跟踪文件被忽略规则命中")
    return len(ignored) + len(not_ignored) + 1


def test_scanner_multi_assignments(scanner) -> int:
    # 同一行的所有相关赋值都要检查：前面的短值/占位符等豁免项不能遮住后面的秘密。只构造合成值。
    cases = [
        (
            "short-first",
            env_line("PAMESH_TOKEN", "short") + " " + env_line("PAMESH_TOKEN", SYNTH_TOKEN),
            {"PAMESH_TOKEN"},
            (SYNTH_TOKEN,),
        ),
        (
            "ellipsis-whitespace",
            env_line("PAMESH_TOKEN", "…", quote='"', spaces=True) + " " + env_line("HUBSTRESS_TOKEN", SYNTH_ADMIN, quote='"', spaces=True),
            {"HUBSTRESS_TOKEN"},
            (SYNTH_ADMIN,),
        ),
        (
            "unquoted-ellipsis-then-quoted-spaces",
            env_line("PAMESH_TOKEN", "...") + " " + env_line("PAMESH_TOKEN", "synthetic token with spaces", quote="'", spaces=True),
            {"PAMESH_TOKEN"},
            ("synthetic token with spaces",),
        ),
        (
            "command-substitution-then-secret",
            env_line("HUBSTRESS_TOKEN", "$(cat token)") + " " + env_line("PAMESH_TOKEN", SYNTH_TOKEN, quote='"', spaces=True),
            {"PAMESH_TOKEN"},
            (SYNTH_TOKEN,),
        ),
        (
            "placeholder-then-signing-key",
            env_line("PA_TOKEN", "***", quote='"', spaces=True)
            + " "
            + env_line("PAMESH_RELEASE_SIGNING_KEY", SYNTH_SIGN, quote="'", spaces=True),
            {"PAMESH_RELEASE_SIGNING_KEY"},
            (SYNTH_SIGN,),
        ),
        (
            "two-secrets-one-line",
            env_line("PAMESH_TOKEN", SYNTH_TOKEN) + " " + env_line("HUBSTRESS_TOKEN", SYNTH_ADMIN, quote='"', spaces=True),
            {"PAMESH_TOKEN", "HUBSTRESS_TOKEN"},
            (SYNTH_TOKEN, SYNTH_ADMIN),
        ),
        (
            "colon-separators",
            env_line("PAMESH_TOKEN", "short", sep=":")
            + " "
            + env_line("TURN_SECRET", SYNTH_TOKEN, quote="'", sep=":=", spaces=True),
            {"TURN_SECRET"},
            (SYNTH_TOKEN,),
        ),
    ]
    count = 0
    for name, line, expected_vars, secret_values in cases:
        findings = scanner.scan_line(line, "synthetic:1")
        details = {f.detail for f in findings if f.rule == "env-assignment"}
        missing = expected_vars - details
        if missing:
            fail(f"同一行多赋值漏检（{name}）：缺 {', '.join(sorted(missing))}")
        rendered = "\n".join(f.render() for f in findings)
        for secret in secret_values:
            if secret in rendered:
                fail(f"扫描诊断回显了秘密原文（{name}）")
        count += 1

    allowed_lines = [
        env_line("PAMESH_TOKEN", "…")
        + " "
        + env_line("HUBSTRESS_TOKEN", "$(cat token)")
        + " "
        + env_line("ADMIN_TOKEN", "***", quote='"', spaces=True),
        env_line("PAMESH_TOKEN", "short") + " " + env_line("WSPROBE_TOKEN", "<placeholder>", quote="'", spaces=True),
        env_line("PAMESH_TOKEN", "${TOKEN}", quote='"', spaces=True) + " " + env_line("TURN_SECRET", "...", quote="'"),
        env_line('"PAMESH_TOKEN"', "${TOKEN}", quote='"', sep=":"),
        env_line("'TURN_SECRET'", "short", quote="'", sep=":"),
    ]
    for i, line in enumerate(allowed_lines):
        findings = scanner.scan_line(line, f"synthetic:allowed-{i}")
        if any(f.rule == "env-assignment" for f in findings):
            fail(f"现有豁免值应放行：allowed-{i}")
        count += 1

    format_findings = scanner.scan_line("x " + SYNTH_GITHUB + " y " + SYNTH_RECOVERY + " z " + SYNTH_PAIR, "synthetic:formats")
    format_rules = {f.rule for f in format_findings}
    if not {"provider-token", "recovery-key-text", "pair-code-text"} <= format_rules:
        fail("同一行的多种格式规则应全部命中")
    format_rendered = "\n".join(f.render() for f in format_findings)
    for secret in (SYNTH_GITHUB, SYNTH_RECOVERY, SYNTH_PAIR):
        if secret in format_rendered:
            fail("格式规则诊断回显了秘密原文")
    count += 1
    return count


def repo_snapshot(repo: Path) -> dict[str, bytes]:
    snap: dict[str, bytes] = {}
    for p in sorted(repo.rglob("*")):
        if p.is_symlink() or not p.is_file():
            continue
        rel = p.relative_to(repo).as_posix()
        snap[rel] = p.read_bytes()
    return snap


def test_outer_repo_isolation(tmp: Path) -> int:
    # 用一个一次性的外部仓库充当“宿主仓库”，注入 GIT_DIR/GIT_WORK_TREE/GIT_INDEX_FILE 等环境变量后运行夹具，
    # 断言外部仓库的 config、index、HEAD 和文件内容都不变。
    outer = make_repo(tmp, "outer_repo", with_hook=False, with_gitignore=False, initial_commit=False)
    (outer / "tracked.txt").write_text("outer content\n", encoding="utf-8")
    run(["git", "add", "--", "tracked.txt"], outer)
    run(["git", "commit", "-q", "--no-verify", "-m", "outer"], outer)
    before_files = repo_snapshot(outer)
    before_head = run(["git", "rev-parse", "HEAD"], outer).stdout.strip()
    before_index = run(["git", "ls-files", "--stage"], outer).stdout
    before_config = run(["git", "config", "--local", "--list"], outer).stdout

    hostile = {
        "GIT_DIR": str(outer / ".git"),
        "GIT_WORK_TREE": str(outer),
        "GIT_INDEX_FILE": str(outer / ".git" / "index"),
        "GIT_COMMON_DIR": str(outer / ".git"),
        "GIT_OBJECT_DIRECTORY": str(outer / ".git" / "objects"),
    }
    saved = {k: os.environ.get(k) for k in hostile}
    os.environ.update(hostile)
    try:
        fixture = make_repo(tmp, "outer_isolation_fixture")
        (fixture / "tracked.txt").write_text("fixture\n", encoding="utf-8")
        run(["git", "add", "--", "tracked.txt"], fixture)
        run(["git", "commit", "-q", "-m", "fixture"], fixture)
        run([sys.executable, "scripts/check-secrets.py", "--history"], fixture)
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    after_files = repo_snapshot(outer)
    after_head = run(["git", "rev-parse", "HEAD"], outer).stdout.strip()
    after_index = run(["git", "ls-files", "--stage"], outer).stdout
    after_config = run(["git", "config", "--local", "--list"], outer).stdout
    if before_head != after_head:
        fail("夹具子进程改动了外部仓库 HEAD")
    if before_index != after_index:
        fail("夹具子进程改动了外部仓库 index")
    if before_config != after_config:
        fail("夹具子进程改动了外部仓库 config")
    if before_files != after_files:
        changed = sorted(
            (set(before_files) ^ set(after_files))
            | {p for p in set(before_files) & set(after_files) if before_files[p] != after_files[p]}
        )
        fail(f"夹具子进程改动了外部仓库内容：{', '.join(changed[:10])}")
    return 1


def test_history_and_ci(tmp: Path) -> int:
    repo = make_repo(tmp, "history_repo")
    r = run([sys.executable, "scripts/check-secrets.py", "--history"], repo)
    if "通过" not in r.stdout:
        fail("干净历史应通过 --history")
    run([sys.executable, "scripts/check-secrets.py", "--base-ref", "HEAD"], repo)

    base = run(["git", "rev-parse", "HEAD"], repo).stdout.strip()
    (repo / "leak.txt").write_text(env_line("PAMESH_TOKEN", SYNTH_TOKEN) + "\n", encoding="utf-8")
    run(["git", "add", "--", "leak.txt"], repo)
    run(["git", "commit", "--no-verify", "-q", "-m", "add leak"], repo)

    r = run([sys.executable, "scripts/check-secrets.py", "--history"], repo, check=False)
    out = r.stdout + r.stderr
    if r.returncode != 1 or "env-assignment" not in out or "leak.txt:1" not in out:
        fail(f"--history 应发现历史里的秘密赋值：{out.strip()}")
    if SYNTH_TOKEN in out:
        fail("--history 回显了秘密原文")

    r = run([sys.executable, "scripts/check-secrets.py", "--base-ref", base], repo, check=False)
    out = r.stdout + r.stderr
    if r.returncode != 1 or "env-assignment" not in out or "leak.txt:1" not in out:
        fail(f"--base-ref 应发现新增的秘密赋值：{out.strip()}")
    if SYNTH_TOKEN in out:
        fail("--base-ref 回显了秘密原文")

    run(["git", "update-ref", "refs/remotes/origin/main", base], repo)
    pr_env = {"GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "pull_request", "GITHUB_BASE_REF": "main"}
    r = run([sys.executable, "scripts/check-secrets.py", "--ci"], repo, env=pr_env, check=False)
    out = r.stdout + r.stderr
    if r.returncode != 1 or "env-assignment" not in out or "leak.txt:1" not in out:
        fail(f"--ci 应发现 PR 新增内容里的秘密赋值：{out.strip()}")
    if SYNTH_TOKEN in out:
        fail("--ci 回显了秘密原文")

    # 提交说明里的秘密同样只报规则和位置。
    msg_repo = make_repo(tmp, "msg_repo")
    run(["git", "commit", "--no-verify", "--allow-empty", "-q", "-m", env_line("PAMESH_TOKEN", SYNTH_TOKEN)], msg_repo)
    r = run([sys.executable, "scripts/check-secrets.py", "--history"], msg_repo, check=False)
    out = r.stdout + r.stderr
    if r.returncode != 1 or "env-assignment" not in out or "commit-message:1" not in out:
        fail(f"--history 应发现提交说明里的秘密赋值：{out.strip()}")
    if SYNTH_TOKEN in out:
        fail("提交说明扫描回显了秘密原文")
    # 同一文件同一行换值是不同版本，未变的 blob 只报一次。每条提交说明单独定位。
    first = run(["git", "rev-parse", "HEAD"], repo).stdout.strip()
    (repo / "leak.txt").write_text(env_line("PAMESH_TOKEN", SYNTH_ADMIN) + "\n", encoding="utf-8")
    run(["git", "add", "--", "leak.txt"], repo)
    revisions = []
    for value in (SYNTH_TOKEN, SYNTH_ADMIN):
        run(["git", "commit", "--no-verify", "--allow-empty", "-q", "-m", env_line("PAMESH_TOKEN", value)], repo)
        revisions.append(run(["git", "rev-parse", "HEAD"], repo).stdout.strip())
    r = run([sys.executable, "scripts/check-secrets.py", "--history"], repo, check=False)
    out = r.stdout + r.stderr
    if r.returncode != 1 or SYNTH_TOKEN in out or SYNTH_ADMIN in out:
        fail("多版本历史扫描失败或回显了秘密")
    if out.count(":leak.txt:1") != 2 or f"{first}:leak.txt:1" not in out or f"{revisions[-1]}:leak.txt:1" not in out:
        fail("同路径、同行号的不同 blob 应分别报告，相同 blob 应去重")
    if any(f"{rev}:commit-message:1" not in out for rev in revisions):
        fail("相同行号的不同提交说明应分别报告")
    return 5


def main() -> int:
    for path in (HOOK, SCANNER, GITIGNORE):
        if not path.is_file():
            fail(f"缺少被测文件：{path}")
    scanner = load_scanner()
    with tempfile.TemporaryDirectory(prefix="pamesh-secret-tests.") as tmp_s:
        tmp = Path(tmp_s)
        hook_cases = test_hook_inputs(tmp, scanner)
        scanner_cases = test_scanner_multi_assignments(scanner)
        ignore_cases = test_gitignore(tmp)
        isolation_cases = test_outer_repo_isolation(tmp)
        history_cases = test_history_and_ci(tmp)
    print(
        f"check-secrets-tests: 全部通过（{hook_cases} 组钩子输入、{scanner_cases} 组扫描器多匹配、"
        f"{ignore_cases} 条忽略规则断言、{isolation_cases} 组外部仓库隔离、{history_cases} 组历史/PR 扫描）"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

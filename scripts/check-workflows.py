#!/usr/bin/env python3
"""校验 GitHub 工作流（.github/workflows/ 下的 *.yml、*.yaml），有问题就退出非零（fail-closed）。

  python3 scripts/check-workflows.py            校验工作区里的全部工作流（scripts/verify.sh 调用）
  python3 scripts/check-workflows.py --staged   只校验暂存区里的工作流内容（.githooks/pre-commit 调用）；
                                                没暂存工作流和 .github/actionlint.yaml 就直接通过

为什么要有：工作流解析失败时 GitHub 只生成一个 0 作业的失败运行，PR 上一个检查都没有，合进 main 以后 main 上所有
CI 作业都跑不起来。所以门禁和提交钩子都先查一遍工作流。

怎么查：
  1. 有 actionlint（PATH 里，或环境变量 ACTIONLINT 指定路径）就用它，配置固定用 .github/actionlint.yaml
     （--staged 时用暂存区里的那份）。它查 YAML 语法、工作流结构、表达式、runner 标签，装了 shellcheck 还查 run: 脚本。
  2. 没有 actionlint，退到 python3 + PyYAML：只查 YAML 语法和顶层结构（是映射、有 jobs），报文件和行号。
  3. 两样都没有就报错退出，不静默跳过。
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

WORKFLOW_DIR = ".github/workflows/"
CONFIG = ".github/actionlint.yaml"
SUFFIXES = (".yml", ".yaml")


def fail(msg: str) -> None:
    print(f"check-workflows: {msg}", file=sys.stderr)
    sys.exit(1)


def git(root: Path, *args: str) -> bytes:
    r = subprocess.run(["git", *args], cwd=root, capture_output=True)
    if r.returncode != 0:
        fail(f"git {' '.join(args)} 失败：{r.stderr.decode(errors='replace').strip()}")
    return r.stdout


def is_workflow(path: str) -> bool:
    # GitHub 只认 .github/workflows/ 这一层的文件，子目录里的不算工作流
    return path.startswith(WORKFLOW_DIR) and "/" not in path[len(WORKFLOW_DIR):] and path.endswith(SUFFIXES)


def collect(root: Path, staged: bool) -> tuple[list[tuple[str, bytes]], bytes | None]:
    """返回 [(相对路径, 内容)] 和 actionlint 配置内容（没有配置为 None）。"""
    if not staged:
        d = root / WORKFLOW_DIR
        files = sorted(p for p in d.iterdir() if p.is_file() and p.name.endswith(SUFFIXES)) if d.is_dir() else []
        cfg = root / CONFIG
        return [(p.relative_to(root).as_posix(), p.read_bytes()) for p in files], (cfg.read_bytes() if cfg.is_file() else None)
    touched = [p for p in git(root, "diff", "--cached", "--name-only", "-z").decode().split("\0") if p]
    changed = [p for p in git(root, "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z").decode().split("\0") if p]
    if CONFIG in touched:
        # 配置改了或删了，暂存区里的全部工作流都按新配置重查
        names = git(root, "ls-files", "--cached", "-z", "--", WORKFLOW_DIR).decode().split("\0")
        targets = sorted(p for p in names if p and is_workflow(p))
    else:
        targets = sorted(p for p in changed if is_workflow(p))
    if not targets:
        return [], None
    cfg_listed = git(root, "ls-files", "--cached", "--", CONFIG).strip()
    cfg = git(root, "show", f":{CONFIG}") if cfg_listed else None
    return [(p, git(root, "show", f":{p}")) for p in targets], cfg


def run_actionlint(exe: str, files: list[tuple[str, bytes]], cfg: bytes | None) -> bool:
    ok = True
    with tempfile.TemporaryDirectory(prefix="check-workflows.") as tmp:
        # 配置写到临时文件再显式传：--staged 时要用暂存区里的那份；没有配置时传空文件，不让 actionlint 去找别处的
        cfg_path = os.path.join(tmp, "actionlint.yaml")
        with open(cfg_path, "wb") as f:
            f.write(cfg or b"")
        for path, content in files:
            # 内容走 stdin、-stdin-filename 给相对路径：报错带原文件名和行号，配置里按路径的 ignore 也照样生效
            r = subprocess.run([exe, "-no-color", "-config-file", cfg_path, "-stdin-filename", path, "-"], input=content)
            if r.returncode != 0:
                ok = False
    return ok


def run_pyyaml(files: list[tuple[str, bytes]]) -> bool:
    try:
        import yaml  # noqa: PLC0415 只有退到这一步才需要
    except ImportError:
        fail("没找到 actionlint（PATH 里没有，也没设 ACTIONLINT），也没有 PyYAML，没法校验工作流。"
             "装一个再来：brew install actionlint（推荐）或 python3 -m pip install pyyaml")
    ok = True
    for path, content in files:
        try:
            doc = yaml.safe_load(content)
        except yaml.YAMLError as e:
            mark = getattr(e, "problem_mark", None)
            where = f"{path}:{mark.line + 1}:{mark.column + 1}" if mark is not None else path
            problem = getattr(e, "problem", None) or str(e)
            print(f"{where}: YAML 解析失败：{problem}", file=sys.stderr)
            ok = False
            continue
        if not isinstance(doc, dict) or not isinstance(doc.get("jobs"), dict):
            print(f"{path}: 顶层不是映射或没有 jobs 映射，不像一份工作流", file=sys.stderr)
            ok = False
    return ok


def main() -> None:
    args = sys.argv[1:]
    if args not in ([], ["--staged"]):
        fail(f"未知参数 {' '.join(args)}（只认 --staged）")
    staged = args == ["--staged"]
    root = Path(git(Path.cwd(), "rev-parse", "--show-toplevel").decode().strip())
    files, cfg = collect(root, staged)
    if not files:
        if not staged:
            print("check-workflows: 没有工作流文件")
        return
    exe = os.environ.get("ACTIONLINT") or shutil.which("actionlint")
    if exe:
        if not (os.path.isfile(exe) and os.access(exe, os.X_OK)):
            fail(f"ACTIONLINT={exe} 不是可执行文件")
        tool = "actionlint"
        ok = run_actionlint(exe, files, cfg)
    else:
        print("check-workflows: 没找到 actionlint，退到 python3 + PyYAML，只查 YAML 语法和顶层结构", file=sys.stderr)
        tool = "PyYAML"
        ok = run_pyyaml(files)
    if not ok:
        fail(f"工作流没过校验（{tool}，见上面的文件和行号）")
    print(f"check-workflows: {len(files)} 个工作流通过（{tool}）")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""发布产物的字符串门禁：二进制里不能带构建机的路径、账号名、主机名，也不能有调用方词表里的词。

  python3 scripts/check-artifact-strings.py <产物>... [--deny <词>]... [--deny-file <词表>]...

查三类：
  1. 家目录形状的绝对路径：`/Users/me/`、`/home/me/` 这种（me 是任意账号名）和 `/root/`。发布构建会把这些前缀重映射掉
     （见 scripts/release-build.sh），还能看到就说明这个产物不是按发布口径构建的。
  2. 当前构建环境里的值：家目录、CARGO_HOME、RUSTUP_HOME、仓库所在目录、登录名、主机名。
     不分大小写；短于 3 个字符的和 root、localhost 这类通用名不查，免得误中。
  3. 调用方给的 `--deny` 和 `--deny-file`（每行一个词，空行和 # 开头的行跳过）。
     要查的私有词放在仓库外的词表里，这个脚本不写任何具体的词。

任何一条命中就退出 1。词表里的词不回显：只报第几行，上下文里的命中处换成 <词表>。
"""
from __future__ import annotations

import getpass
import os
import re
import socket
import sys
from pathlib import Path

MIN_LEN = 3
GENERIC_NAMES = {'root', 'admin', 'user', 'users', 'home', 'runner', 'ubuntu', 'localhost', 'build', 'builder'}
HOME_PATH = re.compile(rb'/(?:Users|home)/[^/\x00\s"\']{1,64}/|/root/')


def usage() -> None:
    sys.stderr.write(__doc__)
    sys.exit(2)


def parse_args(argv: list[str]) -> tuple[list[Path], list[tuple[str, str]]]:
    files: list[Path] = []
    words: list[tuple[str, str]] = []  # (词, 来源说明)
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ('-h', '--help'):
            usage()
        if a in ('--deny', '--deny-file'):
            if i + 1 >= len(argv):
                sys.exit(f'check-artifact-strings：{a} 缺参数')
            v = argv[i + 1]
            if a == '--deny':
                words.append((v, '--deny'))
            else:
                p = Path(v)
                if not p.is_file():
                    sys.exit(f'check-artifact-strings：词表不存在：{v}')
                for n, line in enumerate(p.read_text(encoding='utf-8').splitlines(), 1):
                    w = line.strip()
                    if w and not w.startswith('#'):
                        words.append((w, f'词表 {p.name} 第 {n} 行'))
            i += 2
            continue
        if a.startswith('-'):
            sys.exit(f'check-artifact-strings：不认识的参数 {a}')
        files.append(Path(a))
        i += 1
    if not files:
        usage()
    return files, words


def env_words() -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    home = os.path.expanduser('~')
    paths = {
        '家目录': home,
        'CARGO_HOME': os.environ.get('CARGO_HOME') or os.path.join(home, '.cargo'),
        'RUSTUP_HOME': os.environ.get('RUSTUP_HOME') or os.path.join(home, '.rustup'),
        '仓库目录': str(Path(__file__).resolve().parent.parent),
    }
    for label, p in paths.items():
        for v in {p, os.path.realpath(p)}:
            out.append((v.rstrip('/') + '/', label))
    try:
        out.append((getpass.getuser(), '登录名'))
    except Exception:  # noqa: BLE001 - 拿不到登录名时只少查一项，别的照查
        pass
    host = socket.gethostname()
    out.append((host, '主机名'))
    out.append((host.split('.')[0], '主机名'))
    return out


def snippet(data: bytes, start: int, end: int, mask: bool) -> str:
    lo, hi = max(0, start - 24), min(len(data), end + 24)
    mid = b'<\xe8\xaf\x8d\xe8\xa1\xa8>' if mask else data[start:end]
    raw = data[lo:start] + mid + data[end:hi]
    return ''.join(c if c.isprintable() else '.' for c in raw.decode('utf-8', 'replace'))


def main() -> None:
    files, extra = parse_args(sys.argv[1:])
    checks: list[tuple[bytes, str, bool]] = []
    seen: set[bytes] = set()
    for w, src in env_words() + extra:
        b = w.strip().lower().encode('utf-8')
        if len(b) < MIN_LEN or b.decode() in GENERIC_NAMES:
            if src.startswith('词表') or src == '--deny':
                print(f'check-artifact-strings：{src} 的词太短或太通用，没查', file=sys.stderr)
            continue
        if b in seen:
            continue
        seen.add(b)
        checks.append((b, src, src.startswith('词表') or src == '--deny'))
    failed = 0
    for f in files:
        if not f.is_file():
            print(f'{f}：不是文件', file=sys.stderr)
            failed += 1
            continue
        data = f.read_bytes()
        low = data.lower()
        hits: list[str] = []
        m = list(HOME_PATH.finditer(data))
        if m:
            hits.append(f'家目录形状的绝对路径 {len(m)} 处，例：{snippet(data, m[0].start(), m[0].end(), False)}')
        for b, src, mask in checks:
            n = low.count(b)
            if n:
                i = low.find(b)
                hits.append(f'{src} {n} 处，例：{snippet(data, i, i + len(b), mask)}')
        if hits:
            failed += 1
            print(f'{f}：不合格', file=sys.stderr)
            for h in hits:
                print(f'  - {h}', file=sys.stderr)
        else:
            print(f'{f}：通过（查了 {len(checks)} 个词和家目录路径）')
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()

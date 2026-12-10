#!/usr/bin/env python3
"""生成第三方依赖的许可证清单和随二进制分发的许可证全文。在仓库根目录执行：

  python3 scripts/third-party-licenses.py           重新生成 THIRD-PARTY-LICENSES.md 和 THIRD-PARTY-NOTICES.txt
  python3 scripts/third-party-licenses.py --check   只检查：许可证不在允许范围、编进发布二进制的依赖找不到许可证全文或
                                                    版权行、两个文件和重新生成的不一致，任何一条都退出非零

THIRD-PARTY-LICENSES.md 列 cargo 解析出的全部依赖（含开发依赖、所有平台），只写名字、版本、许可证表达式和仓库地址。
THIRD-PARTY-NOTICES.txt 只收编进发布二进制（pamesh，见 RELEASE_TARGETS）的依赖：沿普通依赖边走，不含开发依赖、
构建依赖和过程宏。MIT、BSD、ISC 这类许可证要求随二进制附上版权声明和许可证全文，所以：
  - 依赖允许选 Apache-2.0 时选它，全文用仓库根目录的 LICENSE-APACHE（Apache-2.0 的条款不随项目变），
    依赖自带的 NOTICE 文件照 Apache-2.0 第 4(d) 条原样附上；
  - 其他许可证从依赖自己的发布包里按内容认出对应的许可证文件，原样附上；要求版权声明的，文件里必须有版权行。
    找不到就报错，不拿标准文本凑。
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TABLE = ROOT / 'THIRD-PARTY-LICENSES.md'
NOTICES = ROOT / 'THIRD-PARTY-NOTICES.txt'
# 和 scripts/release-local.sh 出的产物一致
RELEASE_TARGETS = ('x86_64-unknown-linux-gnu', 'aarch64-apple-darwin')
RELEASE_PACKAGE = 'pamesh'

# 和 MIT OR Apache-2.0 分发兼容的宽松许可证。表达式里每一个 OR 分支只要有一个全在这里就算通过。
PERMISSIVE = {
    'MIT', 'MIT-0', 'Apache-2.0', 'Apache-2.0 WITH LLVM-exception', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC', 'Zlib',
    'Unicode-3.0', 'Unicode-DFS-2016', 'CC0-1.0', 'Unlicense', '0BSD', 'BSL-1.0', 'CDLA-Permissive-2.0', 'MPL-2.0',
}
# 按内容认许可证文件：小写、空白压成一个空格以后，必须同时含有这些片段
SIGNATURES = {
    'MIT': ('permission is hereby granted, free of charge',),
    'MIT-0': ('permission is hereby granted, free of charge',),
    'BSD-2-Clause': ('redistribution and use in source and binary forms',),
    'BSD-3-Clause': ('redistribution and use in source and binary forms', 'neither the name'),
    'ISC': ('permission to use, copy, modify, and',),
    'Zlib': ("this software is provided 'as-is'",),
    'Unicode-3.0': ('unicode', 'permission is hereby granted'),
    'Unicode-DFS-2016': ('unicode', 'permission is hereby granted'),
    'CDLA-Permissive-2.0': ('community data license agreement',),
    'BSL-1.0': ('boost software license',),
    'MPL-2.0': ('mozilla public license',),
    'Unlicense': ('free and unencumbered software released into the public domain',),
    'CC0-1.0': ('cc0',),
    '0BSD': ('permission to use, copy, modify, and',),
}
# 条款要求随分发附上版权声明的
NEEDS_COPYRIGHT = {'MIT', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC', 'Zlib', 'Unicode-3.0', 'Unicode-DFS-2016'}
# 行首的版权行；排除正文里「copyright notice」「copyright holders」这种说法
COPYRIGHT_LINE = re.compile(r'(?im)^[\s*#/]*(?:copyright\b(?!\s+(?:notice|holders?|and|owner)\b)|\(c\)\s|©)')
# 上游许可证文件本身就没有版权行的，逐个登记理由；照样原样附上上游文件，NOTICES 里注明。新出现的不在这里就报错。
# 按「包名@版本」登记，升级以后要重新确认上游是否补了版权行。
NO_UPSTREAM_COPYRIGHT = {
    'winnow@1.0.5': '上游 LICENSE-MIT 只有许可证正文，没有版权行',
    'zmij@1.0.23': '上游 LICENSE-MIT 只有许可证正文，没有版权行',
}
LICENSE_FILE = re.compile(r'(?i)^(licen[cs]e|copying|unlicense)')
NOTICE_FILE = re.compile(r'(?i)^notice')


def cargo_metadata(target: str | None) -> dict:
    cmd = ['cargo', 'metadata', '--format-version', '1', '--locked']
    if target:
        cmd += ['--filter-platform', target]
    out = subprocess.run(cmd, cwd=ROOT, check=True, capture_output=True, text=True).stdout
    return json.loads(out)


def alternatives(expr: str) -> list[list[str]]:
    """把 SPDX 表达式展开成「OR 的每一支是一组必须同时满足的许可证」。

    按 SPDX 的优先级解析：括号最高，其次 WITH、AND，OR 最低；`A AND (B OR C)` 展开成 `[[A, B], [A, C]]`。
    旧写法里的 `/` 当 OR。解析不了的表达式返回空列表，调用方当作不可接受。
    """
    toks = re.findall(r'\(|\)|[^\s()]+', expr.replace('/', ' OR '))
    pos = 0

    def peek() -> str | None:
        return toks[pos] if pos < len(toks) else None

    def take() -> str:
        nonlocal pos
        pos += 1
        return toks[pos - 1]

    def parse_or() -> list[list[str]]:
        out = parse_and()
        while peek() == 'OR':
            take()
            out = out + parse_and()
        return out

    def parse_and() -> list[list[str]]:
        out = parse_atom()
        while peek() == 'AND':
            take()
            rhs = parse_atom()
            out = [a + b for a in out for b in rhs]
        return out

    def parse_atom() -> list[list[str]]:
        t = peek()
        if t is None or t in ('AND', 'OR', 'WITH', ')'):
            raise ValueError(expr)
        take()
        if t == '(':
            inner = parse_or()
            if peek() != ')':
                raise ValueError(expr)
            take()
            return inner
        if peek() == 'WITH':
            take()
            exc = peek()
            if exc is None or exc in ('AND', 'OR', 'WITH', '(', ')'):
                raise ValueError(expr)
            take()
            t = f'{t} WITH {exc}'
        return [[t]]

    try:
        out = parse_or()
    except ValueError:
        return []
    return out if pos == len(toks) else []


def acceptable(expr: str) -> bool:
    return any(all(t in PERMISSIVE for t in alt) for alt in alternatives(expr))


def shipped_packages() -> dict[tuple[str, str], dict]:
    """编进发布二进制的非 workspace 依赖：从 RELEASE_PACKAGE 出发只走普通依赖边，去掉过程宏。"""
    shipped: dict[tuple[str, str], dict] = {}
    for target in RELEASE_TARGETS:
        meta = cargo_metadata(target)
        pkgs = {p['id']: p for p in meta['packages']}
        nodes = {n['id']: n for n in meta['resolve']['nodes']}
        members = set(meta['workspace_members'])
        root = next(i for i in members if pkgs[i]['name'] == RELEASE_PACKAGE)
        stack, seen = [root], set()
        while stack:
            i = stack.pop()
            if i in seen:
                continue
            # 过程宏只在编译期运行，它和只被它依赖的包都不进二进制，所以不往下走
            if i != root and any('proc-macro' in t['kind'] for t in pkgs[i]['targets']):
                continue
            seen.add(i)
            stack += [d['pkg'] for d in nodes[i]['deps'] if any(k['kind'] is None for k in d['dep_kinds'])]
        for i in seen - members:
            p = pkgs[i]
            if any('proc-macro' in t['kind'] for t in p['targets']):
                continue
            shipped[(p['name'], p['version'])] = p
    return shipped


def norm(text: str) -> str:
    return ' '.join(text.lower().split())


def crate_files(p: dict) -> list[tuple[str, str]]:
    d = Path(p['manifest_path']).parent
    names = sorted(f.name for f in d.iterdir() if f.is_file() and (LICENSE_FILE.match(f.name) or NOTICE_FILE.match(f.name)))
    if p.get('license_file'):
        lf = (d / p['license_file']).resolve()
        if lf.is_file() and lf.parent == d and lf.name not in names:
            names.append(lf.name)
    return [(n, (d / n).read_text(encoding='utf-8', errors='replace')) for n in names]


def resolve_term(name: str, term: str, files: list[tuple[str, str]]) -> tuple[list[tuple[str, str]], str | None]:
    """返回 (要附的文件, 错误)。Apache-2.0 用仓库的全文，不附依赖的文件。"""
    if term in ('Apache-2.0', 'Apache-2.0 WITH LLVM-exception'):
        return [], None
    sig = SIGNATURES.get(term)
    if not sig:
        return [], f'不认识怎么找 {term} 的全文'
    lic = [(n, t) for n, t in files if LICENSE_FILE.match(n)]
    hits = [(n, t) for n, t in lic if all(s in norm(t) for s in sig)]
    # 一个包同时带 MIT 和别的文件时，优先文件名里写着这个许可证的
    named = [(n, t) for n, t in hits if term.split('-')[0].lower() in n.lower()]
    hits = named or hits
    if not hits:
        return [], f'发布包里找不到 {term} 的许可证文件'
    if term in NEEDS_COPYRIGHT:
        with_c = [(n, t) for n, t in hits if COPYRIGHT_LINE.search(t)]
        if not with_c and name not in NO_UPSTREAM_COPYRIGHT:
            return [], f'{term} 的许可证文件（{", ".join(n for n, _ in hits)}）里没有版权行'
        hits = with_c or hits
    return hits, None


def pick(p: dict) -> tuple[list[str], list[tuple[str, str]], str | None]:
    """选一个能附齐全文的 OR 分支：先选只有 Apache-2.0 的分支，其余按表达式里的顺序。"""
    alts = [a for a in alternatives(p.get('license') or '') if all(t in PERMISSIVE for t in a)]
    alts.sort(key=lambda a: 0 if a == ['Apache-2.0'] else 1 if 'Apache-2.0' in a else 2)
    files = crate_files(p)
    errors = []
    for alt in alts:
        attached, err = [], None
        for term in alt:
            got, err = resolve_term(f"{p['name']}@{p['version']}", term, files)
            if err:
                break
            attached += [f for f in got if f not in attached]
        if not err:
            return alt, attached, None
        errors.append(err)
    return [], [], '；'.join(errors) or '许可证表达式里没有允许的分支'


def render_table(meta: dict) -> str:
    members = set(meta['workspace_members'])
    pkgs = sorted((p for p in meta['packages'] if p['id'] not in members), key=lambda p: (p['name'], p['version']))
    out = [
        '# 第三方依赖的许可证 / Third-party licenses\n',
        '由 `scripts/third-party-licenses.py` 从 `cargo metadata` 生成，不要手改。列的是 cargo 解析出的全部依赖',
        '（含开发依赖、所有平台），比实际编进二进制的多。编进发布二进制的那部分依赖，许可证全文和版权声明见',
        '[THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt)，发布时随二进制一起附上。\n',
        f'共 {len(pkgs)} 个包。\n',
        '| 包 | 版本 | 许可证 | 仓库 |',
        '|---|---|---|---|',
    ]
    out += [f"| {p['name']} | {p['version']} | {p.get('license') or ''} | {p.get('repository') or ''} |" for p in pkgs]
    return '\n'.join(out) + '\n'


def render_notices(shipped: dict[tuple[str, str], dict]) -> tuple[str, list[str]]:
    errors: list[str] = []
    body: list[str] = []
    uses_apache = False
    for (name, ver), p in sorted(shipped.items()):
        alt, attached, err = pick(p)
        if err:
            errors.append(f'{name} {ver}（{p.get("license") or "没有 license 字段"}）：{err}')
            continue
        uses_apache |= any(t.startswith('Apache-2.0') for t in alt)
        notices = [(n, t) for n, t in crate_files(p) if NOTICE_FILE.match(n)] if 'Apache-2.0' in alt else []
        body.append('=' * 80)
        body.append(f'{name} {ver}')
        body.append(f'License: {p.get("license")}')
        body.append(f'Distributed under: {" AND ".join(alt)}')
        if p.get('repository'):
            body.append(f'Repository: {p["repository"]}')
        if f'{name}@{ver}' in NO_UPSTREAM_COPYRIGHT:
            authors = ', '.join(p.get('authors') or []) or '见仓库'
            body.append(f'Note: {NO_UPSTREAM_COPYRIGHT[f"{name}@{ver}"]}；作者 / authors: {authors}')
        for n, t in attached + notices:
            body.append(f'\n--- {n} ---\n')
            body.append(t.rstrip('\n'))
        body.append('')
    head = [
        'pamesh 发布二进制所含第三方依赖的许可证全文和版权声明',
        'Third-party license texts and copyright notices for software included in pamesh release binaries',
        '',
        '由 scripts/third-party-licenses.py 生成，不要手改。 Generated by scripts/third-party-licenses.py; do not edit.',
        f'共 {len(shipped)} 个包。 {len(shipped)} packages.',
        '',
    ]
    tail = []
    if uses_apache:
        tail = ['=' * 80, 'Apache License, Version 2.0（上面标 Distributed under: Apache-2.0 的依赖适用）', '',
                (ROOT / 'LICENSE-APACHE').read_text(encoding='utf-8').rstrip('\n'), '']
    return '\n'.join(head + body + tail), errors


def main() -> None:
    check = '--check' in sys.argv[1:]
    meta = cargo_metadata(None)
    members = set(meta['workspace_members'])
    errors = [
        f"{p['name']} {p['version']}：许可证不在允许范围：{p.get('license') or '没有 license 字段'}"
        for p in meta['packages']
        if p['id'] not in members and not (p.get('license') and acceptable(p['license']))
    ]
    table = render_table(meta)
    notices, notice_errors = render_notices(shipped_packages())
    errors += notice_errors
    if check:
        for path, want in ((TABLE, table), (NOTICES, notices)):
            have = path.read_text(encoding='utf-8') if path.exists() else ''
            if have != want:
                errors.append(f'{path.name} 和重新生成的不一致，跑一遍 python3 scripts/third-party-licenses.py')
    for e in errors:
        print(e, file=sys.stderr)
    if errors:
        sys.exit(1)
    if not check:
        TABLE.write_text(table, encoding='utf-8')
        NOTICES.write_text(notices, encoding='utf-8')
        print(f'已写 {TABLE.name} 和 {NOTICES.name}')


if __name__ == '__main__':
    main()

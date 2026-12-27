#!/usr/bin/env python3
"""
check_outputs.py — read the finished lists back, as the apps do.

Runs after the build and before the commit; a problem stops the run, and the
last good lists stay online. It shares no code with build.py on purpose: a
mistake in the converter must not be repeated by its check.

  - all 49 files are there (seven editions in dist/ and in six formats), and
    no other shieldnova-*.txt that a subscriber could still be reading
  - every line is a rule of its app or a comment, no rule comes twice, and
    the header's total is right
  - every file of an edition blocks exactly the domains its sources name,
    less those the allowlist keeps
  - dist/stats.json has the same totals
  - no edition lost 20% or more of its rules since the last commit (allowed
    with --allow-shrink, for a list that shrank for a good reason)

Usage:
  python3 scripts/check_outputs.py [--allow-shrink]
"""
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

NAME = r'([a-z0-9-]+(?:\.[a-z0-9-]+)+)'
# How each file writes "block this domain and everything under it".
RULE_LINE = {
    'dist': rf'\|\|{NAME}\^',
    'formats/adguard': rf'\|\|{NAME}\^',
    'formats/clash': rf'  - DOMAIN-SUFFIX,{NAME}',
    'formats/surge': rf'DOMAIN-SUFFIX,{NAME},REJECT',
    'formats/shadowrocket': rf'DOMAIN-SUFFIX,{NAME},REJECT',
    'formats/loon': rf'DOMAIN-SUFFIX,{NAME},REJECT',
    'formats/quantumultx': rf'HOST-SUFFIX,{NAME},reject',
}
SECURITY = ('security/phishing', 'security/malware', 'security/cryptojacking')
FULL = ('privacy/core', 'advertising/core', *SECURITY)
EDITIONS = {
    'privacy': ('privacy/core',),
    'ads': ('advertising/core',),
    'security': SECURITY,
    'full': FULL,
    'full-cn': (*FULL, 'privacy/cn', 'advertising/cn'),
    'full-hktw': (*FULL, 'privacy/hktw', 'advertising/hktw'),
    'full-aggressive': (*FULL, 'privacy/aggressive'),
}
SHRINK_SHARE = 0.20  # weekly runs: 5% at most since May 2026
SHRINK_MIN = 10


def source_domains(root: Path, name: str) -> set[str]:
    path = root / 'src' / f'{name}.txt'
    if not path.exists():
        return set()
    lines = (line.strip().lower() for line in path.read_text(encoding='utf-8').splitlines())
    return {line[2:].split('^', 1)[0] for line in lines if line.startswith('||')}


def above(name: str) -> set[str]:
    """The name and every domain above it: a rule for any of them blocks it."""
    labels = name.split('.')
    return {'.'.join(labels[i:]) for i in range(len(labels))}


def expected(root: Path) -> dict[str, set[str]]:
    allowed = source_domains(root, 'allowlist/core') | source_domains(root, 'allowlist/custom')
    keep = set().union(*(above(d) for d in allowed)) if allowed else set()
    return {edition: set().union(*(source_domains(root, s) for s in sources)) - keep
            for edition, sources in EDITIONS.items()}


def read_list(text: str, folder: str) -> tuple[list[str], list[str]]:
    """The domains a file blocks, and what is wrong with it."""
    rule = re.compile(RULE_LINE[folder])
    comment = '!' if folder in ('dist', 'formats/adguard') else '#'
    clash = folder == 'formats/clash'
    domains, problems, payload = [], [], False
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith(comment):
            continue
        if clash and line == 'payload:' and not payload:
            payload = True
            continue
        m = rule.fullmatch(line)
        if m and (payload or not clash):
            domains.append(m.group(1))
        else:
            problems.append(f'line {number} is not a rule: {line[:80]!r}')
    total = re.search(r'^[!#] Total: (\d+)$', text, re.M)
    if not total or int(total.group(1)) != len(domains):
        problems.append(f'holds {len(domains)} rules, its header says {total.group(1) if total else "nothing"}')
    if len(set(domains)) != len(domains):
        problems.append(f'{len(domains) - len(set(domains))} rules come twice')
    return domains, problems


def some(names: set[str]) -> str:
    listed = sorted(names)
    return ', '.join(listed[:5]) + (f' and {len(listed) - 5} more' if len(listed) > 5 else '')


def check(root: Path) -> list[str]:
    problems = []
    want = expected(root)
    files = {f'{folder}/shieldnova-{edition}.txt': (folder, edition) for folder in RULE_LINE for edition in EDITIONS}
    found = {p.relative_to(root).as_posix() for d in ('dist', 'formats') for p in (root / d).rglob('shieldnova-*.txt')}
    problems += [f'{name}: not one of the published lists' for name in sorted(found - set(files))]
    for name, (folder, edition) in files.items():
        if name not in found:
            problems.append(f'{name}: missing')
            continue
        domains, wrong = read_list((root / name).read_text(encoding='utf-8'), folder)
        problems += [f'{name}: {w}' for w in wrong[:5]]
        if not domains:
            problems.append(f'{name}: blocks nothing')
        extra, missing = set(domains) - want[edition], want[edition] - set(domains)
        if extra:
            problems.append(f'{name}: blocks {some(extra)}, which its sources do not say')
        if missing:
            problems.append(f'{name}: does not block {some(missing)}')
    try:
        bundles = json.loads((root / 'dist' / 'stats.json').read_text(encoding='utf-8'))['bundles']
        totals = {b['filename']: b['total'] for b in bundles}
    except (OSError, ValueError, KeyError, TypeError) as e:
        return problems + [f'dist/stats.json: {type(e).__name__}: {e}']
    right = {f'shieldnova-{edition}.txt': len(names) for edition, names in want.items()}
    if totals != right:
        problems.append(f'dist/stats.json: totals {totals}, the sources say {right}')
    return problems


def committed(root: Path) -> dict[str, int]:
    """Rules per edition in the last commit; {} outside a git checkout."""
    out = {}
    for edition in EDITIONS:
        p = subprocess.run(['git', '-C', str(root), 'show', f'HEAD:dist/shieldnova-{edition}.txt'],
                           capture_output=True, text=True, encoding='utf-8')
        if p.returncode == 0:
            out[edition] = sum(line.startswith('||') for line in p.stdout.splitlines())
    return out


def check_shrink(root: Path, before: dict[str, int]) -> list[str]:
    problems = []
    for edition, old in before.items():
        path = root / 'dist' / f'shieldnova-{edition}.txt'
        text = path.read_text(encoding='utf-8') if path.exists() else ''
        new = sum(line.startswith('||') for line in text.splitlines())
        if old - new >= max(SHRINK_MIN, SHRINK_SHARE * old):
            problems.append(f'dist/shieldnova-{edition}.txt: {old} -> {new} rules since the last commit; '
                            '--allow-shrink if that is right')
    return problems


def main(argv: list[str]) -> int:
    problems = check(ROOT)
    before = committed(ROOT)
    if not before:
        print('[check] No git history here: list sizes are not compared')
    shrunk = check_shrink(ROOT, before)
    if '--allow-shrink' in argv:
        for p in shrunk:
            print(f'[check] {p} (allowed)')
    else:
        problems += shrunk
    for p in problems:
        print(f'::error::{p}')
    if not problems:
        print(f'[check] PASS — {len(RULE_LINE) * len(EDITIONS)} lists block what their sources say')
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

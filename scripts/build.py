#!/usr/bin/env python3
"""
ShieldNova Build Script
Merges source rule files (src/) into distributable combo files (dist/)
and generates multi-client output files under formats/.

Design goals:
- Conservative, compatibility-first output
- Deterministic rule ordering
- Every source is checked before anything is written: a missing or empty
  file, or a line that is not a ||domain^ rule, stops the build
- Allowlist guardrail
- Per-bundle statistics for maintenance visibility
"""

import json
import os
import re
import sys
from collections import OrderedDict
from datetime import datetime, timezone

# Shared primitives (RULE_RE, LABEL_RE, IPV4_RE, is_valid_domain).
# Single source of truth across scripts/ — previously each script
# carried a private copy that could drift silently.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import (  # noqa: E402
    RULE_RE,
    is_valid_domain,
    is_within,
)

HEADER_TEMPLATE = """! Title: ShieldNova - {title}
! Description: {description}
! Author: Harry (https://github.com/harryheros)
! Homepage: https://github.com/harryheros/shieldnova
! License: CC BY-NC-SA 4.0
! Profile: Conservative / Compatibility-First
! Built: {date}
! Total: {count}
{extra}"""

SRC_DIR = os.path.join(os.path.dirname(__file__), '..', 'src')
DIST_DIR = os.path.join(os.path.dirname(__file__), '..', 'dist')
FORMATS_DIR = os.path.join(os.path.dirname(__file__), '..', 'formats')


# ── Generic helpers ─────────────────────────────────────────────────────────

def utc_now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')


# Lines that only carry the build time. A file whose other lines are
# unchanged is not rewritten, so its time stays that of the last real
# change: otherwise every build changed some 50 files with the same rules.
STAMP_LINE_RE = re.compile(r'^(?:[!#] (?:Built|Version): .*|Built: .*|\s*"built": ".*",?)$', re.M)


def write_stable(filepath, text):
    """Write text to filepath unless only the build time would change."""
    try:
        with open(filepath, encoding='utf-8') as f:
            old = f.read()
    except FileNotFoundError:
        old = None
    if old is not None and STAMP_LINE_RE.sub('', old) == STAMP_LINE_RE.sub('', text):
        return False
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    with open(filepath, 'w', encoding='utf-8') as f:
        f.write(text)
    return True


def split_inline_comment(line):
    """Return (content, comment) for a rule line while preserving inline notes."""
    if '!' not in line:
        return line.rstrip(), ''
    content, comment = line.split('!', 1)
    return content.rstrip(), '!' + comment.rstrip()


def parse_rule(rule):
    """Parse an AdGuard-style domain rule into canonical parts."""
    content, comment = split_inline_comment(rule.strip())
    match = RULE_RE.match(content)
    if not match:
        return None

    domain = match.group('domain').lower().strip('.')
    options = match.group('options') or ''
    if not is_valid_domain(domain):
        return None

    return {
        'domain': domain,
        'options': options,
        'comment': comment,
        'rule': f'||{domain}^{options}',
    }


def format_rule(parsed, comment_column=44):
    """Render a normalized rule while keeping the project's annotation style."""
    rule = parsed['rule']
    comment = parsed.get('comment', '')
    if not comment:
        return rule
    padding = ' ' * max(1, comment_column - len(rule))
    return f'{rule}{padding}{comment}'


def rule_key(line):
    parsed = parse_rule(line)
    return parsed['rule'] if parsed else None


# ── File loading and validation ─────────────────────────────────────────────

def read_rules(filepath, keep_lines=False):
    """Read a rule file while stripping generated file-level metadata headers
    (left blank with keep_lines, so that line numbers hold)."""
    rules = []
    if not os.path.exists(filepath):
        return rules

    # "! NOTE:" is not among them: builds never write one, and src uses it
    # for notes on what is deliberately not blocked (dropped through 2.2.4).
    generated_headers = (
        '! Title:', '! Description:', '! Author:', '! Homepage:',
        '! License:', '! Updated:', '! Built:', '! Total:',
        '! STATUS:', '! PURPOSE:', '! Profile:',
        '! Breakdown:'
    )

    with open(filepath, 'r', encoding='utf-8') as f:
        for line in f:
            line = line.rstrip('\n')
            if line.startswith(generated_headers):
                if keep_lines:
                    rules.append('')
                continue
            rules.append(line)
    return rules


def count_active_rules(rules):
    return sum(1 for r in rules if rule_key(r))


def count_unique_rules(rules):
    return len({key for key in (rule_key(r) for r in rules) if key})


def active_rules_only(rules):
    return [r.strip() for r in rules if rule_key(r)]


def dedupe_preserve_order(items):
    seen = set()
    output = []
    for item in items:
        if item not in seen:
            seen.add(item)
            output.append(item)
    return output


def extract_domain(rule):
    parsed = parse_rule(rule)
    return parsed['domain'] if parsed else None


def validate_rule(rule):
    return parse_rule(rule) is not None


def normalize_rules(rules):
    """Normalize valid rules, keep comments/blanks, and report invalid active lines."""
    cleaned = []
    invalid = []

    for line in rules:
        stripped = line.strip()
        if not stripped:
            cleaned.append('')
            continue
        if stripped.startswith(('!', '#')):
            cleaned.append(line.rstrip())
            continue

        parsed = parse_rule(stripped)
        if parsed:
            cleaned.append(format_rule(parsed))
        else:
            invalid.append(stripped)

    return cleaned, invalid


class SourceError(Exception):
    """src/ cannot be built as it is; str(e) names every problem."""


def source_problems(path, needs_rules=True):
    """What keeps a source file from being built.

    Only ||domain^ (with a note) has the same meaning in dist/ and in all
    six formats. An option such as $third-party was dropped in formats/, so
    the rule blocked more there than written; any other line was skipped
    with a warning in the log, so a typo quietly removed a rule, or a name
    from the allowlist."""
    shown = os.path.relpath(path, os.path.join(SRC_DIR, '..'))
    if not os.path.isfile(path):
        return [f'{shown}: missing']
    problems, rules = [], 0
    for number, line in enumerate(read_rules(path, keep_lines=True), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith(('!', '#')):
            continue
        parsed = parse_rule(stripped)
        if not parsed:
            problems.append(f'{shown}:{number}: not a ||domain^ rule: {stripped}')
        elif parsed['options']:
            problems.append(f'{shown}:{number}: options cannot be kept in every format: {stripped}')
        else:
            rules += 1
    if needs_rules and not rules and not problems:
        problems.append(f'{shown}: has no rules')
    return problems


def allowlist_paths():
    """core.txt must exist, if only with comments; custom.txt is optional."""
    core, custom = (os.path.join(SRC_DIR, 'allowlist', f'{n}.txt') for n in ('core', 'custom'))
    return [core, custom] if os.path.exists(custom) else [core]


def load_allowlist():
    """The domains no list may block."""
    rules = [r for path in allowlist_paths() for r in read_rules(path)]
    return {d for d in (extract_domain(r) for r in rules) if d}


def apply_allowlist(rules, allowed):
    """Drop every rule that would block an allowlisted domain: the rule for
    it and the rule for any domain above it (||example.com^ also blocks
    login.example.com; 2.2.6 and before kept that one)."""
    if not allowed:
        return rules, 0

    filtered = []
    removed = 0
    for rule in rules:
        domain = extract_domain(rule)
        if domain and any(is_within(name, domain) for name in allowed):
            removed += 1
            continue
        filtered.append(rule)
    return filtered, removed


def compact_rule_block(rules):
    """Drop duplicate rules, keep comments, collapse repeated blank lines."""
    output = []
    seen_rules = set()
    previous_blank = True

    for line in rules:
        stripped = line.strip()
        if not stripped:
            if not previous_blank:
                output.append('')
            previous_blank = True
            continue

        if stripped.startswith(('!', '#')):
            output.append(line.rstrip())
            previous_blank = False
            continue

        key = rule_key(stripped)
        if not key:
            continue
        if key not in seen_rules:
            parsed = parse_rule(stripped)
            output.append(format_rule(parsed))
            seen_rules.add(key)
        previous_blank = False

    while output and output[-1] == '':
        output.pop()
    return output


def dist_lines(rules):
    """The lines of a dist/ list. Blockers read a whole line as one rule:
    only a line that starts with "!" is a comment, so AdGuard Home and
    AdGuard DNS took a note after a rule ("||a.com^   ! tracker") as part
    of its pattern, and the rule never matched (2.2.3 and before). Each
    rule's note goes on its own line above it; rules in a row with the same
    note ("! auto: urlhaus") share one."""
    out = []
    last_note = None
    for line in rules:
        stripped = line.strip()
        parsed = None
        if stripped and not stripped.startswith(('!', '#')):
            parsed = parse_rule(stripped)
        if parsed is None:
            out.append(line)
            last_note = None
            continue
        note = parsed['comment']
        if note and note != last_note:
            out.append(note)
        last_note = note or None
        out.append(parsed['rule'])
    return out


def format_breakdown(breakdown):
    parts = [f'{k}={v}' for k, v in breakdown.items() if v is not None]
    return '! Breakdown: ' + ', '.join(parts)


# ── Writers ─────────────────────────────────────────────────────────────────

def write_dist(filename, title, description, rules, breakdown):
    count = count_active_rules(rules)
    extra = format_breakdown(breakdown)
    header = HEADER_TEMPLATE.format(
        title=title,
        description=description,
        date=utc_now(),
        count=count,
        extra=extra,
    )
    text = header.strip() + '\n\n'
    if rules:
        text += '\n'.join(dist_lines(rules)) + '\n'
    changed = write_stable(os.path.join(DIST_DIR, filename), text)
    print(f'  Built dist: {filename} ({count} rules){"" if changed else ", unchanged"}')


def convert_rule(rule, tool):
    domain = extract_domain(rule)
    if not domain:
        return None

    if tool == 'adguard':
        return f'||{domain}^'
    if tool in ('surge', 'shadowrocket', 'loon'):
        return f'DOMAIN-SUFFIX,{domain},REJECT'
    if tool == 'quantumultx':
        return f'HOST-SUFFIX,{domain},reject'
    if tool == 'clash':
        return f'DOMAIN-SUFFIX,{domain}'
    return None


def format_header_lines(title, description, count, tool, breakdown):
    date = utc_now()
    if tool == 'adguard':
        return [
            f'! Title: ShieldNova - {title}',
            f'! Description: {description}',
            f'! Version: {date}',
            '! Author: Harry (https://github.com/harryheros)',
            '! Homepage: https://github.com/harryheros/shieldnova',
            '! License: CC BY-NC-SA 4.0',
            f'! Total: {count}',
        ]

    if tool == 'clash':
        return [
            f'# ShieldNova - {title}',
            '# Homepage: https://github.com/harryheros/shieldnova',
            f'# Built: {date}',
            f'# Total: {count}',
            'payload:',
        ]

    return [
        f'# ShieldNova - {title}',
        '# Author: Harry (https://github.com/harryheros)',
        '# Homepage: https://github.com/harryheros/shieldnova',
        '# License: CC BY-NC-SA 4.0',
        f'# Built: {date}',
        f'# Total: {count}',
    ]


def convert_rules_for_tool(rules, tool):
    converted = []
    for rule in active_rules_only(rules):
        converted_rule = convert_rule(rule, tool)
        if converted_rule:
            converted.append(converted_rule)
    return dedupe_preserve_order(converted)


def write_format(tool, filename, title, description, rules, breakdown):
    converted = convert_rules_for_tool(rules, tool)
    count = len(converted)
    header_lines = format_header_lines(title, description, count, tool, breakdown)

    text = '\n'.join(header_lines) + '\n'
    if tool == 'clash':
        # payload: is the last header line; rules follow immediately
        text += ''.join(f'  - {rule}\n' for rule in converted)
    elif converted:
        text += '\n' + '\n'.join(converted) + '\n'

    changed = write_stable(os.path.join(FORMATS_DIR, tool, filename), text)
    print(f'  Built {tool}: {filename} ({count} rules){"" if changed else ", unchanged"}')


def write_all_formats(filename, title, description, rules, breakdown):
    for tool in ('adguard', 'surge', 'shadowrocket', 'clash', 'quantumultx', 'loon'):
        write_format(tool, filename, title, description, rules, breakdown)


def bundle_stats(filename, title, description, rules, breakdown):
    return OrderedDict([
        ('filename', filename),
        ('title', title),
        ('description', description),
        ('total', count_active_rules(rules)),
        ('breakdown', breakdown),
    ])


def write_stats_report(report):
    json_path = os.path.join(DIST_DIR, 'stats.json')
    md_path = os.path.join(DIST_DIR, 'stats.md')

    write_stable(json_path, json.dumps(report, indent=2, ensure_ascii=False))

    lines = [
        '# ShieldNova Build Stats',
        '',
        f'Built: {report["built"]}',
        '',
        '| File | Total | Breakdown |',
        '|---|---:|---|',
    ]
    for item in report['bundles']:
        breakdown = ', '.join(f'{k}={v}' for k, v in item['breakdown'].items())
        lines.append(f"| `{item['filename']}` | {item['total']} | {breakdown} |")

    write_stable(md_path, '\n'.join(lines) + '\n')

    print('  Built dist: stats.json')
    print('  Built dist: stats.md')


# ── Build pipeline ──────────────────────────────────────────────────────────

def build():
    print('ShieldNova Build')
    print('=' * 50)

    source_paths = OrderedDict([
        ('privacy_core', os.path.join(SRC_DIR, 'privacy', 'core.txt')),
        ('privacy_aggressive', os.path.join(SRC_DIR, 'privacy', 'aggressive.txt')),
        ('privacy_cn', os.path.join(SRC_DIR, 'privacy', 'cn.txt')),
        ('privacy_hktw', os.path.join(SRC_DIR, 'privacy', 'hktw.txt')),
        ('ads_core', os.path.join(SRC_DIR, 'advertising', 'core.txt')),
        ('ads_cn', os.path.join(SRC_DIR, 'advertising', 'cn.txt')),
        ('ads_hktw', os.path.join(SRC_DIR, 'advertising', 'hktw.txt')),
        ('sec_phishing', os.path.join(SRC_DIR, 'security', 'phishing.txt')),
        ('sec_malware', os.path.join(SRC_DIR, 'security', 'malware.txt')),
        ('sec_crypto', os.path.join(SRC_DIR, 'security', 'cryptojacking.txt')),
    ])

    # All of it before the first file is written: seven editions, always
    # from complete sources. The published files stay as they are otherwise.
    problems = [p for path in source_paths.values() for p in source_problems(path)]
    problems += [p for path in allowlist_paths() for p in source_problems(path, needs_rules=False)]
    if problems:
        raise SourceError('\n'.join(problems))

    os.makedirs(DIST_DIR, exist_ok=True)
    os.makedirs(FORMATS_DIR, exist_ok=True)

    allowed = load_allowlist()

    normalized_sources = {}
    for name, path in source_paths.items():
        normalized_sources[name], _ = normalize_rules(read_rules(path))
        for rule in active_rules_only(normalized_sources[name]):
            kept = sorted(n for n in allowed if is_within(n, extract_domain(rule)))
            if kept:
                print(f'  Allowlist: {rule_key(rule)} ({name}) left out, it would block {", ".join(kept)}')

    privacy_core = normalized_sources['privacy_core']
    privacy_cn = normalized_sources['privacy_cn']
    privacy_hktw = normalized_sources['privacy_hktw']
    ads_core = normalized_sources['ads_core']
    ads_cn = normalized_sources['ads_cn']
    ads_hktw = normalized_sources['ads_hktw']
    sec_phishing = normalized_sources['sec_phishing']
    sec_malware = normalized_sources['sec_malware']
    sec_crypto = normalized_sources['sec_crypto']

    bundles = []

    def finalize_rules(rules):
        filtered, removed = apply_allowlist(rules, allowed)
        compacted = compact_rule_block(filtered)
        return compacted, removed

    privacy_title = 'Privacy Protection'
    privacy_desc = 'Low-risk analytics, attribution, fingerprinting, and telemetry blocking.'
    privacy_rules, privacy_allow_removed = finalize_rules(privacy_core)
    privacy_breakdown = OrderedDict([('privacy', count_active_rules(privacy_rules)), ('allowlist_removed', privacy_allow_removed)])
    write_dist('shieldnova-privacy.txt', privacy_title, privacy_desc, privacy_rules, privacy_breakdown)
    write_all_formats('shieldnova-privacy.txt', privacy_title, privacy_desc, privacy_rules, privacy_breakdown)
    bundles.append(bundle_stats('shieldnova-privacy.txt', privacy_title, privacy_desc, privacy_rules, privacy_breakdown))

    ads_title = 'Ads Protection'
    ads_desc = 'Low-risk ad networks, exchanges, and ad-serving domains.'
    ads_rules, ads_allow_removed = finalize_rules(ads_core)
    ads_breakdown = OrderedDict([('ads', count_active_rules(ads_rules)), ('allowlist_removed', ads_allow_removed)])
    write_dist('shieldnova-ads.txt', ads_title, ads_desc, ads_rules, ads_breakdown)
    write_all_formats('shieldnova-ads.txt', ads_title, ads_desc, ads_rules, ads_breakdown)
    bundles.append(bundle_stats('shieldnova-ads.txt', ads_title, ads_desc, ads_rules, ads_breakdown))

    security_title = 'Security Protection'
    security_desc = 'Conservative phishing, malware, scam, and cryptojacking domains.'
    security_source = sec_phishing + sec_malware + sec_crypto
    security_rules, security_allow_removed = finalize_rules(security_source)
    security_breakdown = OrderedDict([
        ('phishing', count_unique_rules(sec_phishing)),
        ('malware', count_unique_rules(sec_malware)),
        ('cryptojacking', count_unique_rules(sec_crypto)),
        ('deduped_total', count_active_rules(security_rules)),
        ('allowlist_removed', security_allow_removed),
    ])
    write_dist('shieldnova-security.txt', security_title, security_desc, security_rules, security_breakdown)
    write_all_formats('shieldnova-security.txt', security_title, security_desc, security_rules, security_breakdown)
    bundles.append(bundle_stats('shieldnova-security.txt', security_title, security_desc, security_rules, security_breakdown))

    global_source = privacy_core + ads_core + sec_phishing + sec_malware + sec_crypto
    global_rules, global_allow_removed = finalize_rules(global_source)
    full_title = 'Full (Global)'
    full_desc = 'Complete protection with a conservative compatibility-first profile.'
    global_breakdown = OrderedDict([
        ('privacy', count_unique_rules(privacy_core)),
        ('ads', count_unique_rules(ads_core)),
        ('security', count_active_rules(security_rules)),
        ('deduped_total', count_active_rules(global_rules)),
        ('allowlist_removed', global_allow_removed),
    ])
    write_dist('shieldnova-full.txt', full_title, full_desc, global_rules, global_breakdown)
    write_all_formats('shieldnova-full.txt', full_title, full_desc, global_rules, global_breakdown)
    bundles.append(bundle_stats('shieldnova-full.txt', full_title, full_desc, global_rules, global_breakdown))

    cn_source = global_source + privacy_cn + ads_cn
    cn_rules, cn_allow_removed = finalize_rules(cn_source)
    full_cn_title = 'Full (China Mainland)'
    full_cn_desc = 'Complete protection with additional China mainland trackers and ad domains.'
    cn_breakdown = OrderedDict([
        ('privacy_global', count_unique_rules(privacy_core)),
        ('privacy_cn', count_unique_rules(privacy_cn)),
        ('ads_global', count_unique_rules(ads_core)),
        ('ads_cn', count_unique_rules(ads_cn)),
        ('security', count_active_rules(security_rules)),
        ('deduped_total', count_active_rules(cn_rules)),
        ('allowlist_removed', cn_allow_removed),
    ])
    write_dist('shieldnova-full-cn.txt', full_cn_title, full_cn_desc, cn_rules, cn_breakdown)
    write_all_formats('shieldnova-full-cn.txt', full_cn_title, full_cn_desc, cn_rules, cn_breakdown)
    bundles.append(bundle_stats('shieldnova-full-cn.txt', full_cn_title, full_cn_desc, cn_rules, cn_breakdown))

    hktw_source = global_source + privacy_hktw + ads_hktw
    hktw_rules, hktw_allow_removed = finalize_rules(hktw_source)
    full_hktw_title = 'Full (Hong Kong & Taiwan)'
    full_hktw_desc = 'Complete protection with additional Hong Kong and Taiwan domains.'
    hktw_breakdown = OrderedDict([
        ('privacy_global', count_unique_rules(privacy_core)),
        ('privacy_hktw', count_unique_rules(privacy_hktw)),
        ('ads_global', count_unique_rules(ads_core)),
        ('ads_hktw', count_unique_rules(ads_hktw)),
        ('security', count_active_rules(security_rules)),
        ('deduped_total', count_active_rules(hktw_rules)),
        ('allowlist_removed', hktw_allow_removed),
    ])
    write_dist('shieldnova-full-hktw.txt', full_hktw_title, full_hktw_desc, hktw_rules, hktw_breakdown)
    write_all_formats('shieldnova-full-hktw.txt', full_hktw_title, full_hktw_desc, hktw_rules, hktw_breakdown)
    bundles.append(bundle_stats('shieldnova-full-hktw.txt', full_hktw_title, full_hktw_desc, hktw_rules, hktw_breakdown))

    # ── Aggressive Privacy profile ────────────────────────────────────────
    # src/privacy/aggressive.txt contains stricter rules that MAY break
    # some app functionality. A list of its own, so users who want maximum
    # privacy can opt in without affecting the default profile. Built like the
    # others every time: skipped when its source was missing, the published
    # list would stay and go stale.
    privacy_aggressive = normalized_sources['privacy_aggressive']
    agg_source = global_source + privacy_aggressive
    agg_rules, agg_allow_removed = finalize_rules(agg_source)
    agg_title = 'Full + Aggressive Privacy'
    agg_desc = 'Full protection with stricter privacy rules. May affect some app functionality.'
    agg_breakdown = OrderedDict([
        ('privacy_global', count_unique_rules(privacy_core)),
        ('privacy_aggressive', count_unique_rules(privacy_aggressive)),
        ('ads', count_unique_rules(ads_core)),
        ('security', count_active_rules(security_rules)),
        ('deduped_total', count_active_rules(agg_rules)),
        ('allowlist_removed', agg_allow_removed),
    ])
    write_dist('shieldnova-full-aggressive.txt', agg_title, agg_desc, agg_rules, agg_breakdown)
    write_all_formats('shieldnova-full-aggressive.txt', agg_title, agg_desc, agg_rules, agg_breakdown)
    bundles.append(bundle_stats('shieldnova-full-aggressive.txt', agg_title, agg_desc, agg_rules, agg_breakdown))

    report = OrderedDict([
        ('profile', 'Conservative / Compatibility-First'),
        ('built', utc_now()),
        ('allowlist_entries', len(allowed)),
        ('invalid_rules_skipped', 0),  # one stops the build since 2.2.7
        ('bundles', bundles),
    ])
    write_stats_report(report)

    print('\nDone.')


if __name__ == '__main__':
    try:
        build()
    except SourceError as e:
        for problem in str(e).splitlines():
            print(f'::error::{problem}')
        print('Build stopped; nothing was written.')
        sys.exit(1)

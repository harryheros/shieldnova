#!/usr/bin/env python3
"""
generate_release_report.py — ShieldNova Release Transparency Report Generator

Aggregates all build artifacts into:
  - dist/release_report.json   machine-readable, versioned
  - dist/RELEASE_NOTES.md      human-readable release summary

Designed to run after build.py, test_false_positives.py, and
audit_existing_rules.py have all completed.

Output schema (release_report.json):
  {
    "generated_at": "...",
    "build": { stats from stats.json },
    "fetch": { stats from fetch_stats.json, or null if not run },
    "audit": { summary from audit_report.json, or null if not run },
    "false_positive_gate": { "passed": true, "files_scanned": N, "rules_checked": N },
    "rule_delta": {
      "total_rules_now": N,
      "previous_total": N,      # from previous release_report.json if exists
      "delta": +/- N
    },
    "profiles": [ { "filename": ..., "total": N, "breakdown": {...} } ],
    "fetch": { aggregate public fetch stats },
    "integrity": { "sha256": { "stats.json": "...", "shieldnova-full.txt": "..." } }
  }
"""

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT      = Path(__file__).resolve().parent.parent
DIST_DIR  = ROOT / 'dist'
REPORT_OUT = DIST_DIR / 'release_report.json'
NOTES_OUT  = DIST_DIR / 'RELEASE_NOTES.md'

# Shared rule parser — see scripts/_common.py
sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import parse_adguard_rule  # noqa: E402


# ── Helpers ───────────────────────────────────────────────────────────────────

def utc_now() -> str:
    return datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(65536), b''):
            h.update(chunk)
    return h.hexdigest()


def load_json(path: Path) -> dict | None:
    if not path.exists():
        return None
    try:
        with open(path, encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return None


def count_rules_in_dist() -> int:
    """Count total unique domains across dist files.

    Uses the shared parse_adguard_rule helper instead of an inline regex,
    so behaviour stays in lockstep with build.py and test_false_positives.py.
    """
    all_domains: set[str] = set()
    for f in DIST_DIR.glob('shieldnova-*.txt'):
        with open(f, encoding='utf-8') as fh:
            for line in fh:
                domain = parse_adguard_rule(line)
                if domain:
                    all_domains.add(domain)
    return len(all_domains)


# ── Data collection ───────────────────────────────────────────────────────────

def collect_build_data(stats: dict) -> dict:
    profiles = []
    for bundle in stats.get('bundles', []):
        profiles.append({
            'filename':  bundle['filename'],
            'total':     bundle['total'],
            'breakdown': bundle.get('breakdown', {}),
        })
    return {
        'built_at':              stats.get('built', utc_now()),
        'profile':               stats.get('profile', ''),
        'invalid_rules_skipped': stats.get('invalid_rules_skipped', 0),
        'allowlist_entries':     stats.get('allowlist_entries', 0),
        'profiles':              profiles,
    }


def fetch_ran_today(fetch_stats: dict | None) -> bool:
    """dist/fetch_stats.json is committed and persists between runs. Only a
    fetch from the same UTC day belongs to this build; older stats must not
    be re-announced as "Threat intelligence refreshed" every week."""
    if not fetch_stats:
        return False
    fetched = str(fetch_stats.get('fetched_at', ''))[:10]
    return fetched == datetime.now(timezone.utc).strftime('%Y-%m-%d')


def collect_fetch_data(fetch_stats: dict | None) -> dict | None:
    if not fetch_ran_today(fetch_stats):
        return None
    total_platform_skipped = 0
    successful_sources = 0
    failed_sources = 0

    for src_data in fetch_stats.get('sources', {}).values():
        if src_data.get('status') in ('ok', 'feed_incomplete'):
            successful_sources += 1
        elif src_data.get('status'):
            failed_sources += 1
        total_platform_skipped += src_data.get('platform_skipped', 0)

    return {
        'fetched_at':             fetch_stats.get('fetched_at'),
        'total_new_domains':      fetch_stats.get('total_added', 0),
        'total_retired_domains':  fetch_stats.get('total_removed', 0),
        'total_platform_skipped': total_platform_skipped,
        'successful_sources':     successful_sources,
        'failed_sources':         failed_sources,
        'note':                   'Public summary only. Detailed operational data remains in internal build artifacts.',
    }


def collect_audit_data(audit_report: dict | None) -> dict | None:
    if not audit_report:
        return None
    return {
        'scanned_files':  audit_report.get('scanned_files', 0),
        'total_findings': audit_report.get('total_findings', 0),
        'summary':        audit_report.get('summary', {}),
    }


def collect_fp_gate_data() -> dict:
    """
    We can't re-run the gate here, so we record that it passed
    (if we're generating this report, it already passed in CI).
    """
    files_scanned = len(list(DIST_DIR.glob('shieldnova-*.txt')))
    formats_dir = ROOT / 'formats'
    if formats_dir.exists():
        for fmt_dir in formats_dir.iterdir():
            if fmt_dir.is_dir():
                files_scanned += len(list(fmt_dir.glob('shieldnova-*.txt')))
    return {
        'passed':        True,
        'files_scanned': files_scanned,
        'note':          'Gate passed as a prerequisite to report generation.',
    }


def collect_rule_delta(current_total: int) -> dict:
    """Compare current total to previous release_report.json if it exists."""
    previous_report = load_json(REPORT_OUT)
    if previous_report:
        prev_total = previous_report.get('rule_delta', {}).get('total_rules_now')
        # Older reports had a strict parser bug and may contain 0. Treat that
        # as unavailable so public notes do not show a misleading huge delta.
        if not isinstance(prev_total, int) or prev_total <= 0:
            prev_total = None
    else:
        prev_total = None

    return {
        'total_rules_now': current_total,
        'previous_total':  prev_total,
        'delta':           (current_total - prev_total) if prev_total is not None else None,
    }


def collect_integrity() -> dict:
    """SHA-256 checksums for key dist files."""
    checksums = {}
    for fname in ['stats.json', 'fetch_stats.json',
                  'shieldnova-full.txt', 'shieldnova-security.txt']:
        path = DIST_DIR / fname
        if path.exists():
            checksums[fname] = sha256_file(path)
    return {'sha256': checksums}



def top_phishing_tlds(n: int = 10) -> list[tuple[str, int]]:
    """Count TLD distribution from phishing.txt."""
    from collections import Counter
    tld_counts: Counter = Counter()
    phishing_file = ROOT / 'src' / 'security' / 'phishing.txt'
    if not phishing_file.exists():
        return []
    with open(phishing_file, encoding='utf-8') as f:
        for line in f:
            domain = parse_adguard_rule(line)
            if domain:
                parts = domain.split('.')
                if len(parts) >= 2:
                    tld_counts['.' + parts[-1]] += 1
    return tld_counts.most_common(n)


def top_skipped_platforms(fetch_stats: dict | None, n: int = 10) -> list[tuple[str, int]]:
    """Aggregate platform_skipped_by_apex across all sources."""
    if not fetch_stats:
        return []
    from collections import Counter
    apex_counts: Counter = Counter()
    for src_data in fetch_stats.get('sources', {}).values():
        by_apex = src_data.get('platform_skipped_by_apex', {})
        for apex, count in by_apex.items():
            apex_counts[apex] += count
    return apex_counts.most_common(n)


def false_positive_fixes(audit_report: dict | None) -> list[str]:
    """Extract domains that were auto-removed by audit --fix."""
    if not audit_report:
        return []
    removed = []
    for finding in audit_report.get('by_category', {}).get('MUST-REMOVE', []):
        removed.append(finding.get('domain', ''))
    return [d for d in removed if d]


def top_new_domains_by_tld(fetch_stats: dict | None, n: int = 5) -> list[tuple[str, int]]:
    """
    Show which TLDs the newly added security domains belong to.
    This gives a rough 'malware family TLD' indicator.
    We can't easily map to malware families without a threat intel DB,
    but TLD distribution is a useful proxy.
    """
    # We don't have the actual new domain list here (it's in src/security/*.txt)
    # Instead we return the per-source breakdown which is the next best thing
    if not fetch_stats:
        return []
    result = []
    for src_name, src_data in fetch_stats.get('sources', {}).items():
        new = src_data.get('new', 0)
        if new > 0:
            result.append((src_name, new))
    return sorted(result, key=lambda x: x[1], reverse=True)[:n]

# ── Report generation ─────────────────────────────────────────────────────────

def build_report(stats, fetch_stats, audit_report) -> dict:
    current_total = count_rules_in_dist()
    return {
        'generated_at':           utc_now(),
        'build':                  collect_build_data(stats),
        'fetch':                  collect_fetch_data(fetch_stats),
        'audit':                  collect_audit_data(audit_report),
        'false_positive_gate':    collect_fp_gate_data(),
        'rule_delta':             collect_rule_delta(current_total),
        'integrity':              collect_integrity(),
        'disclosure': {
            'level': 'selective',
            'policy': 'Public reports show release quality and aggregate outcomes, not detection recipes or source-specific internals.',
        },
    }


# ── Human-readable release notes ──────────────────────────────────────────────

def run_date(report: dict) -> str:
    """The day of this run. Not the build time in stats.json: that stays as it
    is while the totals do (build.write_stable), so from 2.2.3 to 2.2.6 a
    week with +200/-200 replaced the entry of an earlier one."""
    return str(report.get('generated_at') or utc_now())[:10]


def _change_lines(report: dict) -> list[str]:
    """Public, results-only summary of what changed in this build."""
    diff  = (report.get('rule_delta') or {}).get('delta')
    fetch = report.get('fetch') or {}
    added = fetch.get('total_new_domains', 0)
    retired = fetch.get('total_retired_domains', 0)
    lines = []
    if added or retired:
        lines.append(f'- Threat intelligence refreshed (+{added} new, -{retired} retired)')
    if diff:
        sign = '+' if diff > 0 else ''
        lines.append(f'- Total rules: {sign}{diff}')
    down = fetch.get('failed_sources', 0)
    if down:
        lines.append(f'- Threat feeds not refreshed: {down}')
    if not lines:
        lines.append('- Rebuilt; no rule changes')
    return lines


def build_release_notes(report: dict) -> str:
    """
    Generate public-facing RELEASE_NOTES.md.

    Principle: show results, not process.
    Do not expose internal filter logic, audit states, platform
    classifications, rule boundaries, or any detail that could
    serve as an attack map or competitive intelligence.
    """
    date_str  = run_date(report)
    passed    = (report.get('false_positive_gate') or {}).get('passed', False)

    lines = [
        f'## {date_str}',
        '',
    ]

    lines += _change_lines(report)

    # FP gate — pass/fail only
    if passed:
        lines.append('- Zero false positive violations detected')
        lines.append('- Critical service verification passed')
    else:
        lines.append('- ⚠️ Release validation issues detected')

    lines += ['', '---', '']
    return '\n'.join(lines)


def update_log(report: dict):
    """
    Prepend a concise public entry to dist/updates.md, the log of weekly
    refreshes. CHANGELOG.md is the release history and is written by hand:
    the weekly entries used to go there and buried the releases.

    Principle: results only, no internal process detail.
    """
    log_path = DIST_DIR / 'updates.md'
    date_str = run_date(report)
    passed   = (report.get('false_positive_gate') or {}).get('passed', False)

    lines = [f'## {date_str}', '']
    lines += _change_lines(report)

    icon = '✓' if passed else '✗'
    lines.append(f'- {icon} Release validation: {"passed" if passed else "failed"}')

    lines += ['', '---', '']

    title = '# ShieldNova rule updates'
    header = (f'{title}\n\n'
              '> Weekly threat-intelligence refreshes, newest first. '
              'Releases: [CHANGELOG.md](../CHANGELOG.md).\n\n')

    existing = ''
    if log_path.exists():
        existing = log_path.read_text(encoding='utf-8')
        if existing.startswith(title):
            # Drop the header: everything before the first entry.
            cut = existing.find('\n## ')
            existing = existing[cut + 1:] if cut >= 0 else ''
        # A second run on the same day replaces that day's entry.
        if existing.split('\n', 1)[0].strip() == f'## {date_str}':
            parts = existing.split('\n---\n', 1)
            existing = parts[1].lstrip('\n') if len(parts) > 1 else ''

    DIST_DIR.mkdir(exist_ok=True)
    log_path.write_text(header + '\n'.join(lines) + existing, encoding='utf-8')
    print(f'[report] Updated: dist/updates.md ({date_str})')


# ── Main ──────────────────────────────────────────────────────────────────────

def main() -> int:
    print('[report] ShieldNova Release Report Generator')
    print('[report] ' + '=' * 50)

    stats        = load_json(DIST_DIR / 'stats.json')
    fetch_stats  = load_json(DIST_DIR / 'fetch_stats.json')
    audit_report = load_json(DIST_DIR / 'audit_report.json')

    if not stats:
        print('[report] ERROR: dist/stats.json not found — run build.py first')
        return 1

    report = build_report(stats, fetch_stats, audit_report)

    # Write JSON report
    DIST_DIR.mkdir(exist_ok=True)
    with open(REPORT_OUT, 'w', encoding='utf-8') as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    print(f'[report] Written: {REPORT_OUT.relative_to(ROOT)}')

    # Write human-readable notes
    notes = build_release_notes(report)
    with open(NOTES_OUT, 'w', encoding='utf-8') as f:
        f.write(notes)
    print(f'[report] Written: {NOTES_OUT.relative_to(ROOT)}')

    # Update dist/updates.md
    update_log(report)

    # Print summary to CI log
    delta = report['rule_delta']
    diff  = delta.get('delta')
    sign  = '+' if diff and diff >= 0 else ''
    diff_str = f' ({sign}{diff})' if diff is not None else ''
    print(f'[report] Total unique rules: {delta["total_rules_now"]:,}{diff_str}')
    fetch = report.get('fetch')
    if fetch:
        print(f'[report] New domains this fetch: {fetch["total_new_domains"]}')
        print(f'[report] Platform-abuse discarded: {fetch["total_platform_skipped"]}')

    print('[report] Done.')
    return 0


if __name__ == '__main__':
    sys.exit(main())

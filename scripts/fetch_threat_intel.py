#!/usr/bin/env python3
"""
fetch_threat_intel.py — ShieldNova Threat Intelligence Fetcher

Pulls high-confidence malicious domains from public threat feeds,
deduplicates against existing rules, and appends verified entries
to the security source files.

Sources:
  - abuse.ch URLhaus (malware distribution domains)
  - abuse.ch ThreatFox (malware C2 IOCs)
  - adblock-nocoin-list (cryptojacking domains)
  - Phishing.Database (confirmed phishing domains)

Design principles:
  - Source-aware extraction: URLhaus/ThreatFox record malicious URLs,
    not malicious domains. Attackers abuse legitimate platforms (GitHub,
    Google Drive, OneDrive, Firebase, etc.) to host payloads. We extract
    the domain but skip any domain that belongs to a known hosting platform,
    CDN, or major service provider. This is not a whitelist patch — it is
    correct threat modelling: a malicious URL on GitHub does not make
    GitHub a malicious domain.
  - Conservative: only high-confidence entries
  - Trusted-platform-aware: hosting providers are classified and skipped
  - Deduplicate against ALL existing src/ rules
  - Rolling window (v2.2): auto-fetched entries are rotated, hand-curated
    entries are never touched. An auto entry is removed when
      * its feed lists *currently active* threats, was fetched successfully
        and looks complete, and no longer lists the domain; or
      * it is older than MAX_AGE_DAYS (ThreatFox itself expires IOCs
        after 6 months); or
      * the file is full and the oldest auto entries must make room for
        the per-run freshness quota.
    v2.1 was append-only with a 500-per-file cap: malware.txt and
    phishing.txt filled up on 2026-05-02 and no new threat intel entered
    them afterwards.
  - Capped per source per run and per file to keep client lists small
  - Full audit trail in fetch_stats.json

Usage:
  python3 scripts/fetch_threat_intel.py [--dry-run]
  python3 scripts/fetch_threat_intel.py --check-feeds   (1 if a feed stays down)
"""

import csv
import hashlib
import http.client
import io
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

# Shared primitives (LABEL_RE, IPV4_RE, is_valid_domain).
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _psl
from _common import (  # noqa: E402
    __version__,
    functional_hosts_blocked,
    is_valid_domain,
    load_functional_hosts,
)

USER_AGENT = f'ShieldNova/{__version__} (+https://github.com/harryheros/shieldnova)'

# ── Config ──────────────────────────────────────────────────────────────────

REPO_ROOT  = Path(__file__).resolve().parent.parent
SRC_DIR    = REPO_ROOT / 'src'
STATS_FILE = REPO_ROOT / 'dist' / 'fetch_stats.json'
CONFIG     = REPO_ROOT / 'config' / 'critical_domains.json'

MAX_PER_SOURCE = 250   # new domains one source may add in one run
MAX_PER_FILE   = 500   # hard size limit per security file (mobile clients)
FRESH_QUOTA    = 100   # new domains per file per run, making room if needed
MAX_AGE_DAYS   = 180   # auto entries older than this are always removed
THREATFOX_MIN_CONFIDENCE = 75

# abuse.ch (URLhaus, ThreatFox) retired its keyless /downloads/ and /export/
# URLs around 2026-10-21 — they answer HTTP 410 Gone. Files are now served
# only from URLs that carry a free Auth-Key (https://auth.abuse.ch/) in the
# path. Set it as the repository secret ABUSECH_AUTH_KEY. Without it both
# sources are skipped (status "no_auth_key") instead of failing the run.
ABUSECH_AUTH_KEY = os.environ.get('ABUSECH_AUTH_KEY', '').strip()
DRY_RUN = '--dry-run' in sys.argv

# Feeds that list *currently active* threats, so "no longer listed" means
# "no longer active". ThreatFox's CSV export is a short recent-additions
# window, so absence there says nothing — its entries rotate by age only.
LIVENESS_SOURCES = frozenset({'urlhaus', 'nocoin', 'phishing_database'})

# A feed smaller than this is treated as truncated/broken: its entries are
# NOT evicted for "no longer listed" in that run (new ones may still be added).
MIN_FEED_SIZE = {
    'urlhaus': 100,
    'threatfox': 0,
    'nocoin': 50,
    'phishing_database': 100000,  # some 390,000 in Dec 2026
}

# A feed that fails this many runs in a row fails the job after the lists are
# published, so that an issue is opened. A failure used to be a line in the
# log of a green run.
FEED_DOWN_RUNS = 2

# v2.1 tagged auto entries with the target name ("! auto: malware") rather
# than the source. Map those legacy tags to the feed they came from.
LEGACY_TAG_SOURCE = {
    'malware': 'urlhaus',
    'phishing': 'phishing_database',
    'cryptojacking': 'nocoin',
}

AUTO_HEADER_RE = re.compile(
    r'^!\s*---\s*Auto-fetched from (\S+) \((\d{4}-\d{2}-\d{2})\)\s*---\s*$')
AUTO_TAG_RE = re.compile(r'!\s*auto:\s*([A-Za-z0-9_-]+)')

HOSTS_PREFIX_RE = re.compile(r'^(?:0\.0\.0\.0|127\.0\.0\.1|::1)\s+')

# ── Upstream Sources ────────────────────────────────────────────────────────

SOURCES = {
    'urlhaus': {
        # recent.csv: URLs added in the last 30 days with url_status
        # online/offline; only online rows are used (= the old text_online).
        'url': 'https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/recent.csv',
        'auth': True,
        'target': 'malware',
        'description': 'abuse.ch URLhaus - active malware distribution URLs',
    },
    'threatfox': {
        'url': 'https://threatfox-api.abuse.ch/v2/files/exports/{auth_key}/recent.csv',
        'auth': True,
        'target': 'malware',
        'description': 'abuse.ch ThreatFox - recent malware IOCs',
    },
    'nocoin': {
        'url': 'https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/nocoin.txt',
        'target': 'cryptojacking',
        'description': 'adblock-nocoin-list - actively maintained cryptojacking domain list',
    },
    'phishing_database': {
        # On 2026-12-21 the single file was replaced by a folder of parts,
        # named by a manifest. The project's own site has the whole file, but
        # limits downloads per address, which CI runners share.
        'url': 'https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/'
               'phishing-domains-ACTIVE/phishing-domains-ACTIVE.manifest.txt',
        'manifest': True,
        'fallback': 'https://phish.co.za/latest/phishing-domains-ACTIVE.txt',
        'target': 'phishing',
        'description': 'Phishing.Database - confirmed active phishing domains',
    },
}

TARGET_FILES = {
    'malware':       SRC_DIR / 'security' / 'malware.txt',
    'cryptojacking': SRC_DIR / 'security' / 'cryptojacking.txt',
    'phishing':      SRC_DIR / 'security' / 'phishing.txt',
}

# ── Platform Hosting Classification ─────────────────────────────────────────
#
# URLhaus and ThreatFox record malicious *URLs*, not malicious *domains*.
# Attackers routinely abuse legitimate hosting platforms to distribute
# malware or exfiltrate data. Extracting only the domain and blocking it
# would cause severe collateral damage to innocent users.
#
# The correct response is to classify the domain as belonging to a
# "hosting provider" and skip the record entirely. The threat is the
# specific URL/path/payload — not the platform.
#
# This classification covers:
#   - Source code / file hosting (GitHub, GitLab, Bitbucket, Pastebin)
#   - Cloud storage (Google Drive, OneDrive, Dropbox, Box)
#   - User-generated content platforms (WordPress.com, Blogger, Weebly, Wix)
#   - Serverless / PaaS platforms (Firebase, Vercel, Cloudflare Pages, Netlify)
#   - CDN edge networks (Cloudflare, Fastly, Akamai, jsDelivr)
#   - Major cloud providers (AWS, Azure, GCP)
#   - Communication / collaboration platforms (Telegram, Discord, Slack)
#   - Payment processors (Stripe, PayPal)
#   - Identity / auth providers (Okta, Auth0, Microsoft identity)
#   - OS / device update infrastructure (Apple, Microsoft, Google updates)
#
# This is NOT a "never block" list for end users — ShieldNova's privacy
# and ads modules may legitimately block subdomains of some of these
# for tracking purposes. This classification applies ONLY to the threat
# intelligence fetch pipeline.

# Apex domains whose subdomains are hosting surfaces for attacker-controlled
# content. Any domain that is a subdomain of one of these should be skipped
# during threat intel extraction.
HOSTING_PLATFORM_APEXES: frozenset[str] = frozenset({
    # ── Code / file hosting ──
    "github.com",
    "githubusercontent.com",
    "githubassets.com",
    "gitlab.com",
    "gitlab.io",            # GitLab Pages
    "bitbucket.org",
    "bitbucket.io",
    "sourceforge.net",
    "pastebin.com",
    "paste.ee",
    "hastebin.com",
    "gist.github.com",      # redundant but explicit

    # ── Cloud storage / file sharing ──
    "drive.google.com",
    "docs.google.com",
    "onedrive.live.com",
    "1drv.ms",
    "sharepoint.com",
    "dropbox.com",
    "dl.dropboxusercontent.com",
    "box.com",
    "app.box.com",
    "mediafire.com",
    "mega.nz",
    "mega.co.nz",
    "4shared.com",
    "sendspace.com",
    "zippyshare.com",
    "anonfiles.com",
    "gofile.io",

    # ── User-generated content / website builders ──
    "wordpress.com",
    "wp.com",
    "blogspot.com",
    "blogger.com",
    "tumblr.com",
    "weebly.com",
    "wix.com",
    "wixsite.com",
    "squarespace.com",
    "webflow.io",
    "cargo.site",
    "sites.google.com",
    "notion.site",
    "notion.so",

    # ── Serverless / PaaS / edge compute ──
    "pages.dev",            # Cloudflare Pages
    "workers.dev",          # Cloudflare Workers
    "web.app",              # Firebase Hosting
    "firebaseapp.com",
    "firebasestorage.googleapis.com",
    "vercel.app",
    "now.sh",
    "netlify.app",
    "netlify.com",
    "render.com",
    "onrender.com",
    "fly.dev",
    "railway.app",
    "heroku.com",
    "herokuapp.com",
    "appspot.com",          # Google App Engine
    "azurewebsites.net",    # Azure App Service
    "azurefd.net",          # Azure Front Door
    "cloudapp.net",         # Azure
    "cloudapp.azure.com",
    "blob.core.windows.net",
    "s3.amazonaws.com",
    "s3-website.amazonaws.com",
    "execute-api.amazonaws.com",
    "lambda-url.amazonaws.com",
    "storage.googleapis.com",
    "run.app",              # Google Cloud Run

    # ── CDN / edge delivery ──
    "cloudflare.com",
    "cloudflaressl.com",
    "cdn.cloudflare.net",
    "fastly.net",
    "fastly.com",
    "akamai.net",
    "akamaized.net",
    "edgekey.net",
    "akamaihd.net",
    "edgesuite.net",
    "llnwd.net",
    "jsdelivr.net",
    "unpkg.com",
    "cdnjs.cloudflare.com",
    "statically.io",

    # ── Major cloud infrastructure ──
    "amazonaws.com",
    "awsstatic.com",
    "aws.amazon.com",
    "azure.com",
    "azureedge.net",
    "microsoftonline.com",
    "live.com",
    "outlook.com",
    "office.com",
    "office365.com",
    "windows.com",
    "windowsupdate.com",
    "googleapis.com",
    "googleusercontent.com",
    "gstatic.com",
    "google.com",

    # ── Communication / collaboration (attackers use for C2 / exfil) ──
    "telegram.org",
    "t.me",
    "discord.com",
    "discordapp.com",
    "discord.gg",
    "slack.com",
    "slack-edge.com",
    "slackb.com",
    "teams.microsoft.com",
    "zoom.us",
    "zoomgov.com",

    # ── Social / content platforms ──
    "twitter.com",
    "twimg.com",
    "x.com",
    "t.co",
    "facebook.com",
    "fbcdn.net",
    "instagram.com",
    "cdninstagram.com",
    "reddit.com",
    "redd.it",
    "redditmedia.com",
    "linkedin.com",
    "licdn.com",
    "tiktok.com",
    "tiktokcdn.com",
    "tiktokv.com",
    "youtube.com",
    "youtu.be",
    "ytimg.com",
    "googlevideo.com",

    # ── Apple / iOS ecosystem ──
    "apple.com",
    "icloud.com",
    "icloud-content.com",
    "aaplimg.com",
    "mzstatic.com",
    "itunes.apple.com",
    "apple-cloudkit.com",
    "me.com",

    # ── Payment / fintech ──
    "paypal.com",
    "paypalobjects.com",
    "stripe.com",
    "stripe.network",
    "squareup.com",
    "squareupsandbox.com",

    # ── Identity / auth ──
    "okta.com",
    "okta-emea.com",
    "auth0.com",
    "login.microsoftonline.com",
    "accounts.google.com",
    "signin.aws.amazon.com",

    # ── Developer tools / CI ──
    "github.io",            # GitHub Pages
    "raw.githubusercontent.com",
    "codeload.github.com",
    "objects.githubusercontent.com",
    "media.githubusercontent.com",
    "avatars.githubusercontent.com",
    "npmjs.com",
    "pypi.org",
    "pypi.io",
    "registry.npmjs.org",
    "docker.com",
    "hub.docker.com",
    "ghcr.io",
    "replit.com",
    "glitch.me",
    "codepen.io",
    "codesandbox.io",
    "jsfiddle.net",
    "plnkr.co",

    # ── URL shorteners / redirect services (high abuse rate) ──
    "bit.ly",
    "bitly.com",
    "tinyurl.com",
    "goo.gl",
    "ow.ly",
    "buff.ly",
    "dlvr.it",
    "is.gd",
    "v.gd",
    "rb.gy",
    "cutt.ly",
    "short.io",
    "rebrand.ly",
    "linktr.ee",
    "lnkd.in",
})


def _load_hosting_apexes() -> frozenset[str]:
    """
    Load hosting platform classification.

    Two-tier defence:
      1. HOSTING_PLATFORM_APEXES (this file) is the curated baseline.
         It cannot be accidentally truncated by editing JSON, and ships
         with every release so a misconfigured environment still has
         platform-abuse protection.
      2. config/critical_domains.json supplements the baseline at runtime
         with entries from tier2_roots and tier0_core_only. Operators can
         expand coverage without touching code.

    The two sets are unioned. If the config file is missing or malformed,
    a warning is emitted and only the baseline is used — the pipeline
    never runs without platform-abuse protection.
    """
    if CONFIG.exists():
        try:
            with open(CONFIG, encoding='utf-8') as f:
                cfg = json.load(f)
            from_config: set[str] = set()
            for d, _ in cfg.get('tier2_roots', {}).get('domains', []):
                from_config.add(d)
            for d in cfg.get('tier0_core_only', {}).get('hosting_subdomains', []):
                from_config.add(d)
            # Also pull hosting apexes from tier0_core_only domains themselves
            for d, _ in cfg.get('tier0_core_only', {}).get('domains', []):
                from_config.add(d)
            if from_config:
                return HOSTING_PLATFORM_APEXES | frozenset(from_config)
            # Config parsed but no hosting entries — warn and fall back to baseline
            log('WARN: config/critical_domains.json has no hosting entries; using baseline only')
        except Exception as e:
            log(f'WARN: failed to load config/critical_domains.json: {e}; using baseline only')
    else:
        log('WARN: config/critical_domains.json not found; using baseline only')
    return HOSTING_PLATFORM_APEXES


# Runtime set — config-authoritative, built-in as emergency fallback
_HOSTING_APEXES_MERGED: frozenset[str] = _load_hosting_apexes()


def is_hosting_platform(domain: str) -> bool:
    """
    Return True if the domain is a known hosting platform or a subdomain of one.

    Rationale: threat intel feeds record malicious *URLs*, not malicious *domains*.
    When an attacker hosts malware on github.com/user/repo or distributes phishing
    via pages.dev subdomains, blocking the entire apex domain causes massive
    collateral damage. The correct response is to skip these records entirely.
    """
    domain = domain.lower().strip('.')
    if domain in _HOSTING_APEXES_MERGED:
        return True
    parts = domain.split('.')
    for i in range(1, len(parts)):
        parent = '.'.join(parts[i:])
        if parent in _HOSTING_APEXES_MERGED:
            return True
    return False


# ── Helpers ──────────────────────────────────────────────────────────────────

def log(msg: str):
    print(f'[fetch] {msg}')


def mask_secret(text: str) -> str:
    """Never print the abuse.ch Auth-Key (it is part of the URL)."""
    if ABUSECH_AUTH_KEY:
        return str(text).replace(ABUSECH_AUTH_KEY, '<ABUSECH_AUTH_KEY>')
    return str(text)


def decode_payload(data: bytes) -> str:
    """Response body as text; a ZIP archive is unpacked (first member)."""
    if data[:2] == b'PK':
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                names = zf.namelist()
                if not names:
                    return ''
                data = zf.read(names[0])
        except zipfile.BadZipFile:
            return ''
    return data.decode('utf-8', errors='replace')


def fetch_url(url: str, timeout: int = 30) -> str:
    """Fetch URL content as text. Returns empty string on failure."""
    try:
        req = urllib.request.Request(url, headers={'User-Agent': USER_AGENT})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return decode_payload(resp.read())
    except (urllib.error.URLError, http.client.HTTPException, OSError, TimeoutError) as e:
        log(mask_secret(f'  WARN: failed to fetch {url}: {e}'))
        return ''


def fetch_manifest(url: str) -> str:
    """A feed split into parts, from the manifest that names them. All parts
    or nothing: with one missing, the entries in it would look retired."""
    names = list(dict.fromkeys(fetch_url(url).split()))
    if not names or not all(re.fullmatch(r'[A-Za-z0-9_-]+\.txt', n) for n in names):
        log(f'  WARN: no usable list of parts at {url}')
        return ''
    parts = []
    for name in names:
        part = fetch_url(urllib.parse.urljoin(url, name), timeout=120)
        if not part:
            return ''
        parts.append(part)
    return '\n'.join(parts)


def fetch_feed(cfg: dict, url: str) -> str:
    content = fetch_manifest(url) if cfg.get('manifest') else fetch_url(url)
    if not content and cfg.get('fallback'):
        log(f"  Trying {cfg['fallback']}")
        content = fetch_url(cfg['fallback'], timeout=120)
    return content


def previous_failures() -> dict[str, int]:
    """Runs in a row each feed had failed before this one."""
    try:
        sources = json.loads(STATS_FILE.read_text(encoding='utf-8'))['sources']
        return {name: int(s.get('failed_runs', 0)) for name, s in sources.items()}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {}


def feeds_down(sources: dict) -> list[str]:
    return [f"{name}: {s['status']} {s['failed_runs']} runs in a row"
            for name, s in sources.items() if s.get('failed_runs', 0) >= FEED_DOWN_RUNS]


def strip_rule_syntax(value: str) -> str:
    line = value.strip().lower()
    if not line:
        return ''
    for marker in (' #', ' ;'):
        if marker in line:
            line = line.split(marker, 1)[0].strip()
    if '!' in line and not line.startswith('!'):
        line = line.split('!', 1)[0].strip()
    line = HOSTS_PREFIX_RE.sub('', line).strip()
    if ' ' in line or '\t' in line:
        tokens = [t for t in re.split(r'\s+', line) if t]
        line = tokens[-1] if tokens else ''
    if line.startswith('||'):
        line = line[2:]
    if line.startswith('*.'):
        line = line[2:]
    if '://' in line:
        parsed = urllib.parse.urlsplit(line)
        line = parsed.hostname or ''
    else:
        line = line.split('/')[0].split('^')[0].split('$')[0]
        if ':' in line:
            line = line.split(':', 1)[0]
    return line.strip().strip('.')


def extract_domain(url_or_line: str) -> str:
    """Extract a clean domain from a URL, hosts entry, or AdGuard-style rule."""
    line = url_or_line.strip()
    if not line or line.startswith(('#', '//', ';', '!')):
        return ''
    if line.startswith('@@'):
        return ''  # an exception: the feed allows this name
    domain = strip_rule_syntax(line)
    if is_valid_domain(domain):
        return domain
    return ''


def is_eligible(domain: str) -> bool:
    """
    Return True if the domain is eligible for inclusion in a block list.

    A domain is NOT eligible if:
    - It is invalid (IP, malformed, too short)
    - It belongs to a hosting platform (see HOSTING_PLATFORM_APEXES)

    This is the central quality gate for the threat intel pipeline.
    """
    if not is_valid_domain(domain):
        return False
    if is_hosting_platform(domain):
        return False
    return True


def load_existing_domains() -> set:
    """Load all domains from src/ rule files."""
    existing = set()
    for txt_file in SRC_DIR.rglob('*.txt'):
        with open(txt_file, 'r', encoding='utf-8') as f:
            for line in f:
                domain = extract_domain(line)
                if domain:
                    existing.add(domain)
    return existing


def load_file_domain_count(filepath: Path) -> int:
    if not filepath.exists():
        return 0
    domains = set()
    with open(filepath, 'r', encoding='utf-8') as f:
        for line in f:
            domain = extract_domain(line)
            if domain:
                domains.add(domain)
    return len(domains)


def append_domains(filepath: Path, domains: list, source_name: str):
    """Append new domains to a source file with attribution comment."""
    unique_domains = sorted(set(domains))
    if not unique_domains:
        return
    with open(filepath, 'a', encoding='utf-8') as f:
        f.write(f"\n! --- Auto-fetched from {source_name} ({datetime.now(timezone.utc).strftime('%Y-%m-%d')}) ---\n")
        for domain in unique_domains:
            rule = f'||{domain}^'
            f.write(f'{rule:<44}! auto: {source_name}\n')


def _matched_hosting_apex(domain: str) -> str:
    """Return the hosting apex this domain belongs to.

    Resolution order:
      1. If the domain itself is in _HOSTING_APEXES_MERGED, return it.
         (e.g. 'raw.githubusercontent.com' which is listed in its own
         right because it deserves separate accounting from its parent
         'githubusercontent.com'.)
      2. Otherwise walk up the labels and return the first apex match.
      3. Return 'unknown' if neither — should not happen when called
         after is_hosting_platform() returns True, but guarded for safety.

    Earlier code preferred parent matches even when the domain itself
    was a listed apex, which lumped 'raw.githubusercontent.com' hits
    under 'githubusercontent.com' and lost the distinction in
    fetch_stats.json. Self-first match preserves per-subdomain accounting
    while still falling back to parent for genuine subdomains like
    'user1.github.io' → 'github.io'.
    """
    if domain in _HOSTING_APEXES_MERGED:
        return domain
    parts = domain.split('.')
    for i in range(1, len(parts)):
        parent = '.'.join(parts[i:])
        if parent in _HOSTING_APEXES_MERGED:
            return parent
    return 'unknown'


def _record_skip(skipped: dict, domain: str) -> None:
    """Bump the per-apex counter for a domain skipped due to hosting-platform
    classification. Mutates `skipped` in place."""
    apex = _matched_hosting_apex(domain)
    skipped[apex] = skipped.get(apex, 0) + 1


# ── Source Parsers ────────────────────────────────────────────────────────────

URLHAUS_DEFAULT_HEADER = [
    'id', 'dateadded', 'url', 'url_status', 'last_online', 'threat', 'tags',
    'urlhaus_link', 'reporter',
]


def urlhaus_online_urls(content: str) -> list[str]:
    """URLs from a URLhaus feed that are currently online.

    Accepts the keyed recent.csv export (quoted CSV, '#' comment lines, one
    of them the header; only url_status == online is kept) and the retired
    plain-text text_online list (one URL per line, all online).
    """
    lines = [l.strip() for l in content.splitlines() if l.strip()]
    header = None
    rows = []
    for line in lines:
        if line.startswith('#'):
            body = line.lstrip('#').strip()
            if body.replace('"', '').startswith('id,dateadded'):
                header = [h.strip() for h in next(csv.reader([body], skipinitialspace=True))]
            continue
        rows.append(line)
    if not rows:
        return []
    if not rows[0].startswith('"') and header is None:
        return rows  # plain-text list
    idx = {n: i for i, n in enumerate(header or URLHAUS_DEFAULT_HEADER)}
    i_url, i_status = idx.get('url'), idx.get('url_status')
    if i_url is None:
        log('  WARN: URLhaus header has no url column; skipping feed')
        return []
    out = []
    for row in csv.reader(rows, skipinitialspace=True):
        if len(row) <= i_url:
            continue
        if i_status is not None and len(row) > i_status and row[i_status].strip().lower() != 'online':
            continue
        out.append(row[i_url].strip())
    return out


def parse_urlhaus(content: str) -> tuple[set, dict]:
    """
    Parse URLhaus feed (keyed recent.csv, online rows only).

    URLhaus records full malicious URLs (e.g. https://compromised-site.com/payload.exe).
    We extract the hostname. Entries where the hostname belongs to a hosting
    platform are discarded — the threat is the specific URL, not the platform.

    Returns (domains, platform_skipped_count).
    """
    domains: set = set()
    skipped_by_platform: dict[str, int] = {}
    for line in urlhaus_online_urls(content):
        domain = extract_domain(line)
        if not domain:
            continue
        if is_hosting_platform(domain):
            _record_skip(skipped_by_platform, domain)
            continue
        # extract_domain has already validated, but keep the guard for safety
        if is_valid_domain(domain):
            domains.add(domain)
    total_skipped = sum(skipped_by_platform.values())
    if total_skipped:
        log(f'  [platform-skip] urlhaus: {total_skipped} hosting-platform URLs discarded')
    return domains, skipped_by_platform


THREATFOX_DEFAULT_HEADER = [
    'first_seen_utc', 'ioc_id', 'ioc_value', 'ioc_type', 'threat_type',
    'fk_malware', 'malware_alias', 'malware_printable', 'last_seen_utc',
    'confidence_level', 'is_compromised', 'reference', 'tags', 'anonymous',
    'reporter',
]


def parse_threatfox(content: str) -> tuple[set, dict]:
    """
    Parse ThreatFox CSV export. Returns (domains, platform_skipped_by_apex).

    The export separates fields with '", "' (comma + space). v2.1 used
    csv.reader without skipinitialspace, so the quotes stayed attached and
    virtually nothing parsed (raw=1 in fetch_stats). It also scanned every
    column after index 2 and took the first domain-looking value, which —
    once quoting works — would pick the *reference* URL (bazaar.abuse.ch,
    honeylabs.net, ...) for ip:port IOCs. Now only the ioc_value column is
    used, only for ioc_type domain/url, with a minimum confidence level.
    """
    domains: set = set()
    skipped_by_platform: dict[str, int] = {}
    header: list[str] | None = None
    data_lines: list[str] = []
    for raw in content.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith('#'):
            body = line.lstrip('#').strip()
            if body.startswith('"first_seen_utc"'):
                header = next(csv.reader([body], skipinitialspace=True))
            continue
        data_lines.append(line)
    idx = {name: i for i, name in enumerate(header or THREATFOX_DEFAULT_HEADER)}
    i_val, i_type = idx.get('ioc_value'), idx.get('ioc_type')
    i_conf = idx.get('confidence_level')
    if i_val is None or i_type is None:
        log('  WARN: ThreatFox header missing ioc_value/ioc_type; skipping feed')
        return domains, skipped_by_platform

    for row in csv.reader(data_lines, skipinitialspace=True):
        if len(row) <= max(i_val, i_type):
            continue
        if row[i_type].strip().lower() not in ('domain', 'url'):
            continue
        if i_conf is not None and len(row) > i_conf:
            try:
                if int(row[i_conf]) < THREATFOX_MIN_CONFIDENCE:
                    continue
            except ValueError:
                pass
        domain = extract_domain(row[i_val])
        if not domain:
            continue  # e.g. URL on a bare IP
        if is_hosting_platform(domain):
            _record_skip(skipped_by_platform, domain)
            continue
        domains.add(domain)
    total_skipped = sum(skipped_by_platform.values())
    if total_skipped:
        log(f'  [platform-skip] threatfox: {total_skipped} hosting-platform IOCs discarded')
    return domains, skipped_by_platform


# ||domain^ with nothing after it but options.
WHOLE_DOMAIN_RULE_RE = re.compile(r'^\|\|([^\^/*$|]+)\^(?:\$(.*))?$')


def nocoin_rule_domain(line: str) -> str:
    """The domain an adblock rule blocks as a whole, or '' for a rule that
    blocks only some addresses on it. `||ddns.net^*=ws://$third-party`
    blocks mining proxies' websocket URLs on a dynamic DNS service, not the
    service; 2.2.3 and before blocked all of ddns.net and myeffect.net
    (every No-IP user), kinokongo.cc, wallpoper.com and dekoder.ws.

    The same goes for options that leave part of the domain alone, such as
    $websocket (2.2.6 and before blocked nahnoji.cz and directprimal.com
    whole). $third-party stays: most of the feed's miners carry it, a domain
    list cannot express it, and the feed means the miner's own domain. So
    does domain=~a.com, which only spares one site.

    A line that is not ||domain^ is never a rule for a domain. Exceptions
    (@@||) name what the feed wants to work: 2.2.6 and before read them as
    blocks, quiknode.pro among them."""
    m = WHOLE_DOMAIN_RULE_RE.match(line.strip())
    if not m:
        return ''
    for option in (m.group(2) or 'third-party').split(','):
        spares_sites = option.startswith('domain=') and all(
            site.startswith('~') for site in option[len('domain='):].split('|'))
        if option != 'third-party' and not spares_sites:
            return ''
    return m.group(1).strip('.')


def parse_nocoin(content: str) -> tuple[set, dict]:
    """
    Parse adblock-nocoin-list (AdBlock syntax: ||domain^).

    Cryptojacking domains are almost always purpose-built malicious
    infrastructure, not hosted on legitimate platforms. Platform-hosting
    check is still applied for correctness. Which rules count:
    nocoin_rule_domain().
    """
    domains: set = set()
    skipped_by_platform: dict[str, int] = {}
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith('!') or line.startswith('#'):
            continue
        domain = nocoin_rule_domain(line)
        if not domain:
            continue
        if is_hosting_platform(domain):
            _record_skip(skipped_by_platform, domain)
            continue
        if is_valid_domain(domain):
            domains.add(domain.lower())
    return domains, skipped_by_platform


def parse_phishing_database(content: str) -> tuple[set, dict]:
    """
    Parse Phishing.Database active phishing domain list. Returns (domains, skipped_by_platform).
    """
    domains: set = set()
    skipped_by_platform: dict[str, int] = {}
    for line in content.splitlines():
        domain = extract_domain(line)
        if not domain:
            continue
        if is_hosting_platform(domain):
            _record_skip(skipped_by_platform, domain)
            continue
        if is_valid_domain(domain):
            domains.add(domain)
    total_skipped = sum(skipped_by_platform.values())
    if total_skipped:
        log(f'  [platform-skip] phishing_database: {total_skipped} hosting-platform entries discarded')
    return domains, skipped_by_platform


PARSERS = {
    'urlhaus':           parse_urlhaus,
    'threatfox':         parse_threatfox,
    'nocoin':            parse_nocoin,
    'phishing_database': parse_phishing_database,
}


# ── Rolling window ───────────────────────────────────────────────────────────

def live_domains(content: str, source: str = '') -> set:
    """Every valid domain a feed currently lists — including
    hosting-platform subdomains, so manually reviewed hosting entries are
    judged against the feed too."""
    out = set()
    lines = urlhaus_online_urls(content) if source == 'urlhaus' else content.splitlines()
    for line in lines:
        if source == 'nocoin':
            d = nocoin_rule_domain(line)  # as parse_nocoin reads it
            d = d if is_valid_domain(d) else ''
        else:
            d = extract_domain(line)
        if d:
            out.add(d)
    return out


def _load_functional_hosts() -> dict[str, str]:
    """Hosts no rule may block (config/critical_domains.json, functional_hosts)."""
    try:
        with open(CONFIG, encoding='utf-8') as f:
            return load_functional_hosts(json.load(f))
    except (OSError, ValueError, TypeError, AttributeError) as e:
        log(f'WARN: functional hosts not loaded from {CONFIG}: {e}')
        return {}


FUNCTIONAL_HOSTS: dict[str, str] = _load_functional_hosts()


def drop_functional_hosts(domains: set, hosts: dict | None = None) -> tuple[set, list]:
    """Never block a host people use: a feed that lists one file on a
    package mirror (URLhaus listed repo.huaweicloud.com) names a threat on
    the host, not the host. Drops every domain whose rule would block a
    functional host. -> (domains kept, domains dropped)."""
    hosts = FUNCTIONAL_HOSTS if hosts is None else hosts
    dropped = sorted(d for d in domains if functional_hosts_blocked(d, hosts))
    return domains - set(dropped), dropped


def drop_public_suffixes(domains: set) -> tuple[set, list]:
    """Never block a public suffix (Public Suffix List, both sections):
    blocking `ddns.net` or `github.io` blocks every user under it.
    -> (domains kept, public suffixes dropped)."""
    dropped = sorted(d for d in domains if _psl.is_public_suffix(d))
    return domains - set(dropped), dropped


def _parse_date(value: str):
    try:
        return datetime.strptime(value, '%Y-%m-%d').date()
    except (TypeError, ValueError):
        return None


def classify_lines(lines: list[str], target: str) -> list[dict]:
    """Annotate each line of a security source file.

    Returns one dict per line: {'line', 'kind', 'domain', 'source', 'date'}
    where kind is 'auto' (auto-fetched rule), 'header' (auto section
    header) or 'other' (hand-curated rules, comments, blanks — never
    modified by the rotation).
    """
    out = []
    section_date = None
    for line in lines:
        m = AUTO_HEADER_RE.match(line.strip())
        if m:
            section_date = _parse_date(m.group(2))
            out.append({'line': line, 'kind': 'header', 'domain': None,
                        'source': m.group(1), 'date': section_date})
            continue
        tag = AUTO_TAG_RE.search(line)
        domain = extract_domain(line) if tag else None
        if tag and domain:
            source = tag.group(1)
            source = LEGACY_TAG_SOURCE.get(source, source) if source == target else source
            out.append({'line': line, 'kind': 'auto', 'domain': domain,
                        'source': source, 'date': section_date})
        else:
            out.append({'line': line, 'kind': 'other', 'domain': None,
                        'source': None, 'date': None})
    return out


def cleanup_lines(entries: list[dict]) -> list[str]:
    """Drop auto section headers left without rules; collapse blank runs."""
    lines: list[str] = []
    for i, e in enumerate(entries):
        if e['kind'] == 'evicted':
            continue
        if e['kind'] == 'header':
            has_rule = False
            for nxt in entries[i + 1:]:
                if nxt['kind'] == 'header':
                    break
                if nxt['kind'] == 'auto' or (
                        nxt['kind'] == 'other' and nxt['line'].strip().startswith('||')):
                    has_rule = True
                    break
            if not has_rule:
                continue
        lines.append(e['line'])
    out: list[str] = []
    for line in lines:
        if not line.strip() and out and not out[-1].strip():
            continue
        out.append(line)
    while out and not out[-1].strip():
        out.pop()
    return out


def pick(candidates: set, k: int, seed: str) -> list[str]:
    """Deterministic, alphabet-neutral selection of k candidates.

    v2.1 took the alphabetically first N, which systematically favoured
    names starting with digits/'a' (e.g. '01activar-...'). Ranking by a
    hash seeded with the run date spreads picks across the feed and still
    reproduces exactly for a given day.
    """
    ranked = sorted(candidates,
                    key=lambda d: hashlib.sha256(f'{seed}|{d}'.encode()).hexdigest())
    return sorted(ranked[:max(0, k)])


def rotate_target(target: str, path: Path, fetched: dict, existing_all: set,
                  today) -> tuple[list[str], dict, dict]:
    """Apply eviction + admission to one security file.

    Returns (new_file_lines, target_stats, new_by_source).
    """
    lines = path.read_text(encoding='utf-8').splitlines() if path.exists() else []
    entries = classify_lines(lines, target)
    sources = [s for s, cfg in SOURCES.items() if cfg['target'] == target]

    live = {s: fetched[s]['live'] for s in sources
            if s in LIVENESS_SOURCES and fetched.get(s, {}).get('sane')}

    evicted = {'age': [], 'not_in_feed': [], 'fifo': []}
    for e in entries:
        if e['kind'] != 'auto':
            continue
        if e['date'] and (today - e['date']).days > MAX_AGE_DAYS:
            e['kind'] = 'evicted'
            evicted['age'].append(e['domain'])
        elif e['source'] in live and e['domain'] not in live[e['source']]:
            e['kind'] = 'evicted'
            evicted['not_in_feed'].append(e['domain'])

    removed = set(evicted['age']) | set(evicted['not_in_feed'])
    known = existing_all - removed

    def file_domains():
        doms = set()
        for e in entries:
            if e['kind'] == 'auto':
                doms.add(e['domain'])
            elif e['kind'] == 'other':
                d = extract_domain(e['line'])
                if d:
                    doms.add(d)
        return doms

    candidates = {s: set(fetched[s]['eligible']) - known
                  for s in sources if fetched.get(s, {}).get('ok')}
    total_candidates = len(set().union(*candidates.values())) if candidates else 0
    wanted = min(total_candidates, FRESH_QUOTA, MAX_PER_FILE)

    # Make room for the freshness quota by retiring the oldest auto entries.
    shortfall = wanted - (MAX_PER_FILE - len(file_domains()))
    if shortfall > 0:
        autos = [e for e in entries if e['kind'] == 'auto']
        autos.sort(key=lambda e: e['date'] or today)  # stable: file order within a day
        for e in autos[:shortfall]:
            e['kind'] = 'evicted'
            evicted['fifo'].append(e['domain'])

    capacity = MAX_PER_FILE - len(file_domains())
    new_by_source: dict[str, list[str]] = {}
    taken: set = set()
    seed = today.isoformat()
    for s in sources:
        if capacity <= 0 or s not in candidates:
            continue
        k = min(MAX_PER_SOURCE, capacity)
        chosen = pick(candidates[s] - taken, k, f'{seed}|{s}')
        if chosen:
            new_by_source[s] = chosen
            taken.update(chosen)
            capacity -= len(chosen)

    new_lines = cleanup_lines(entries)
    for s, doms in new_by_source.items():
        new_lines.append('')
        new_lines.append(f'! --- Auto-fetched from {s} ({seed}) ---')
        for d in doms:
            rule = f'||{d}^'
            new_lines.append(f'{rule:<44}! auto: {s}')

    stats = {
        'evicted_age': len(evicted['age']),
        'evicted_not_in_feed': len(evicted['not_in_feed']),
        'evicted_fifo': len(evicted['fifo']),
        'liveness_checked_sources': sorted(live),
        'added': sum(len(v) for v in new_by_source.values()),
        'total_after': len(file_domains()) + sum(len(v) for v in new_by_source.values()),
    }
    return new_lines, stats, new_by_source


# ── Main ─────────────────────────────────────────────────────────────────────

def main():
    log('ShieldNova Threat Intelligence Fetch')
    log('=' * 50)
    if DRY_RUN:
        log('*** DRY-RUN MODE — no files will be modified ***')

    existing = load_existing_domains()
    log(f'Loaded {len(existing)} existing domains across all modules')
    today = datetime.now(timezone.utc).date()

    stats = {
        'fetched_at': datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC'),
        'dry_run': DRY_RUN,
        'policy': {
            'max_per_source': MAX_PER_SOURCE,
            'max_per_file': MAX_PER_FILE,
            'fresh_quota': FRESH_QUOTA,
            'max_age_days': MAX_AGE_DAYS,
        },
        'sources': {},
        'targets': {},
    }

    failed_before = previous_failures()
    fetched: dict[str, dict] = {}
    for source_name, source_config in SOURCES.items():
        url = source_config['url']
        log(f"\nFetching: {source_config['description']}")
        if source_config.get('auth'):
            if not ABUSECH_AUTH_KEY:
                log('  SKIPPED: needs the ABUSECH_AUTH_KEY repository secret '
                    '(free key from https://auth.abuse.ch/)')
                print(f'::warning::{source_name} skipped: set the ABUSECH_AUTH_KEY secret '
                      '(abuse.ch retired its keyless downloads in Oct 2026)')
                fetched[source_name] = {'ok': False, 'sane': False, 'eligible': set(), 'live': set()}
                stats['sources'][source_name] = {'status': 'no_auth_key', 'new': 0}
                continue
            url = url.format(auth_key=urllib.parse.quote(ABUSECH_AUTH_KEY, safe=''))
        log(mask_secret(f'  URL: {url}'))
        content = fetch_feed(source_config, url)
        if not content:
            fetched[source_name] = {'ok': False, 'sane': False, 'eligible': set(), 'live': set()}
            stats['sources'][source_name] = {
                'status': 'fetch_failed', 'new': 0, 'failed_runs': failed_before.get(source_name, 0) + 1}
            print(f'::warning::{source_name} could not be downloaded; its entries stay as they are')
            continue
        eligible, platform_skipped = PARSERS[source_name](content)
        eligible, suffixes = drop_public_suffixes(eligible)
        if suffixes:
            log(f'  Skipped {len(suffixes)} public suffix(es): {", ".join(suffixes[:10])}')
        eligible, functional = drop_functional_hosts(eligible)
        if functional:
            log(f'  Skipped {len(functional)} functional host(s): {", ".join(functional[:10])}')
        live = live_domains(content, source_name) if source_name in LIVENESS_SOURCES else set()
        sane = len(live) >= MIN_FEED_SIZE.get(source_name, 0) if source_name in LIVENESS_SOURCES else True
        if source_name in LIVENESS_SOURCES and not sane:
            log(f'  WARN: {source_name} lists only {len(live)} domains '
                f'(< {MIN_FEED_SIZE[source_name]}); treating as incomplete — '
                'no liveness eviction for this source this run')
        fetched[source_name] = {'ok': True, 'sane': sane, 'eligible': eligible, 'live': live}
        log(f'  Parsed: {len(eligible)} eligible domains (hosting-platform URLs already discarded)')
        good = sane and bool(eligible)  # a feed with nothing to use has changed its format
        stats['sources'][source_name] = {
            'status': 'ok' if good else 'feed_incomplete',
            'failed_runs': 0 if good else failed_before.get(source_name, 0) + 1,
            'raw': len(eligible),
            'platform_skipped': sum(platform_skipped.values()),
            'platform_skipped_by_apex': platform_skipped,
            'public_suffix_skipped': suffixes,
            'functional_host_skipped': functional,
            'new': 0,
        }

    total_added = 0
    for target, path in TARGET_FILES.items():
        new_lines, tstats, new_by_source = rotate_target(target, path, fetched, existing, today)
        stats['targets'][target] = tstats
        for s, doms in new_by_source.items():
            stats['sources'][s]['new'] = stats['sources'][s].get('new', 0) + len(doms)
            existing.update(doms)
        total_added += tstats['added']
        log(f"\n{path.name}: -{tstats['evicted_not_in_feed']} no longer listed, "
            f"-{tstats['evicted_age']} expired (> {MAX_AGE_DAYS}d), "
            f"-{tstats['evicted_fifo']} rotated out, +{tstats['added']} new "
            f"→ {tstats['total_after']} domains")
        if DRY_RUN:
            for s, doms in new_by_source.items():
                for d in doms[:5]:
                    log(f'  [DRY-RUN] + {d}  ({s})')
            continue
        path.write_text('\n'.join(new_lines) + '\n', encoding='utf-8')

    stats['total_added'] = total_added
    stats['total_removed'] = sum(
        t['evicted_age'] + t['evicted_not_in_feed'] + t['evicted_fifo']
        for t in stats['targets'].values())

    if not DRY_RUN:
        os.makedirs(STATS_FILE.parent, exist_ok=True)
        with open(STATS_FILE, 'w', encoding='utf-8') as f:
            json.dump(stats, f, indent=2)
            f.write('\n')
        log('\nStats written to dist/fetch_stats.json')

    log(f"\n{'=' * 50}")
    log(f"Total new domains added: {total_added}, removed: {stats['total_removed']}")
    log('Done.')
    return 0


def check_feeds() -> int:
    sources = json.loads(STATS_FILE.read_text(encoding='utf-8')).get('sources', {})
    down = feeds_down(sources)
    for line in down:
        print(f'::error::threat feed {line}; the lists were published without it')
    return 1 if down else 0


if __name__ == '__main__':
    sys.exit(check_feeds() if '--check-feeds' in sys.argv else main())

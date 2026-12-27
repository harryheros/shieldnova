# ShieldNova

> Compatibility-first domain filter lists for privacy, ad blocking and security.

[![Version](https://img.shields.io/badge/version-v2.2.7-blue.svg)](https://github.com/harryheros/shieldnova/releases)
[![License](https://img.shields.io/badge/license-CC%20BY--NC--SA%204.0-blue.svg)](#license)
[![Weekly update](https://github.com/harryheros/shieldnova/actions/workflows/update.yml/badge.svg)](https://github.com/harryheros/shieldnova/actions/workflows/update.yml)

[Subscribe](#subscribe) · [Why ShieldNova](#why-shieldnova) · [How it is built](#how-it-is-built) · [Changelog](./CHANGELOG.md) · [License](#license)

Conservative rules for minimal breakage, with dedicated editions for mainland China and for Hong Kong and Taiwan. The goal is not maximum blocking, but **maximum usable protection**. Rule counts per list: [`dist/stats.json`](dist/stats.json).

> [!NOTE]
> **License**: [CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/) for ShieldNova's own curation and value-added work, in all versions. Third-party source data keeps its original licenses — see [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md). Commercial use requires a separate written license.

## Subscribe

Pick **one** list:

| List | What it blocks |
|---|---|
| `shieldnova-full.txt` | Privacy + ads + security (**recommended**) |
| `shieldnova-full-cn.txt` | Full + mainland China trackers and ads |
| `shieldnova-full-hktw.txt` | Full + Hong Kong and Taiwan trackers and ads |
| `shieldnova-full-aggressive.txt` | Full + stricter privacy rules (may break sites) |
| `shieldnova-privacy.txt` | Privacy module only |
| `shieldnova-ads.txt` | Ads module only |
| `shieldnova-security.txt` | Security module only |

AdGuard format:

```text
https://raw.githubusercontent.com/harryheros/shieldnova/main/dist/shieldnova-full.txt
```

Other apps:

```text
https://raw.githubusercontent.com/harryheros/shieldnova/main/formats/<app>/shieldnova-full.txt
```

`dist/` holds the AdGuard-format lists, which most filtering software reads, with each rule's note on the line above it. `formats/` has ready-made files for six apps; `<app>` is the folder name: `adguard`, `clash`, `surge`, `shadowrocket`, `loon` or `quantumultx`.

## Why ShieldNova

One rule where one rule suffices. Where other lists add hundreds of subdomains of one tracker, ShieldNova blocks the domain once, with a note:

```text
! Act-On - marketing automation tracking
||actonservice.com^
```

| | ShieldNova | Typical aggregated lists |
|---|---|---|
| Subscriptions | 1 | 10–100+ |
| Rules | ~1,300 | 40,000+ |
| Every rule explained | Yes | Rarely |
| Regional editions | Yes | No |
| False positives | Near zero | Frequent |

The ~1,300 rules are hand-curated privacy and ad rules plus a rolling window of security rules. Each one is annotated or attributed to its source feed, and every build is checked for false positives.

## How it is built

```text
src/  hand-curated privacy / ads / security rules + allowlist
  +   weekly threat intel: abuse.ch URLhaus & ThreatFox, Phishing.Database, NoCoin
  →   validate → normalize → dedupe → allowlist
  →   dist/ (AdGuard format) and formats/ (six apps)
  →   false-positive check → all 49 files read back → published
```

- **Security lists** are rolling windows of at most 500 auto-fetched domains per file, alongside hand-curated ones. A fetched entry is retired when its feed stops listing it, after 180 days, or to make room for fresh entries (up to 100 per file per run). Hand-curated rules are never touched, and a failed or truncated feed never triggers removals; one that fails two runs in a row opens a GitHub issue. Every change is logged in `dist/fetch_stats.json`.
- **Hosts people use**: hosts that carry map tiles, push registration, media, package mirrors or cloud consoles are listed in `config/critical_domains.json`. No rule may block one, directly or through a domain above it; a build that would fails. Rules under a company name the tracker (`beacon.qq.com`), never the company (`qq.com`).
- **Allowlist**: no output blocks a domain in `src/allowlist/core.txt`: rules for it, and for any domain above it, are left out.
- **Checked before publishing**: a missing or empty source, or a line that is not a plain `||domain^` rule, stops the build. The finished lists are then read back: every app's file must hold the same domains as its sources, and none may have lost 20% or more of its rules (a manual run with `allow_shrink=yes` accepts that). Otherwise the last good lists stay online.
- **Updates**: every Monday 02:00 UTC, or on demand. A failed run opens a GitHub issue. What each update changed: [`dist/updates.md`](dist/updates.md); release history: [CHANGELOG.md](./CHANGELOG.md).

> [!IMPORTANT]
> **Maintainers — abuse.ch Auth-Key.** abuse.ch serves URLhaus and ThreatFox only with a free Auth-Key (keyless URLs return HTTP 410 since October 2026). Create one at [auth.abuse.ch](https://auth.abuse.ch/) and add it as the Actions secret `ABUSECH_AUTH_KEY`. Without it both feeds are skipped and their entries expire after 180 days.

## License

- **Non-commercial use**: permitted under [CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/).
- **Commercial use** (SaaS, API resale, redistribution, paid products, use inside a company beyond research): requires prior written authorization — see [COMMERCIAL_LICENSE.md](./COMMERCIAL_LICENSE.md), or ask at [novaod.com/licensing](https://novaod.com/licensing).
- **In DNSNova**: free to use as a filter list in [DNSNova](https://github.com/harryheros/dnsnova), commercial deployments included; see COMMERCIAL_LICENSE.md for the exact terms.
- **Third-party data** (abuse.ch URLhaus and ThreatFox, adblock-nocoin-list, Phishing.Database) remains with its owners and licenses. ShieldNova's license covers only its own curation, classification, annotations, formatting and allowlists. Commercial use of the abuse.ch data may need a Spamhaus subscription of its own — see [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md).

Part of the [Nova family](https://github.com/harryheros).

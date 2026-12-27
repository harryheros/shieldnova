#!/usr/bin/env python3
"""
test_threat_parsing.py — feed rules become domain rules only when the feed
blocks the whole domain, and no list ever blocks a public suffix.

adblock-nocoin-list blocks a few URLs on otherwise ordinary services, e.g.
`||ddns.net^*=ws://$third-party` (mining proxies' websocket URLs on No-IP's
dynamic DNS). Through 2.2.3 ShieldNova cut such a rule at the ^ and blocked
all of ddns.net: every No-IP user's host name.

Run:
  python3 scripts/test_threat_parsing.py
"""
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import fetch_threat_intel as fti
import test_false_positives as fp

REPO = Path(__file__).resolve().parent.parent

# Lines as adblock-nocoin-list has them (2026-11-30).
NOCOIN = """\
! Title: NoCoin Filter List
@@||quiknode.pro^$websocket
@@||live.api.stream^$websocket
@@||broadcastt.xyz/apps/$websocket
@@||plain-exception.com^
||nahnoji.cz^$websocket
||framed-only.com^$subdocument
||on-one-site.com^$domain=site.com
||coin-have.com^$third-party
||authedwebmine.cz^$third-party,domain=~webmine.cz
||go.megabanners.cf^$third-party
||go.megabanners.cf^$websocket
||minexmr.com^
||dekoder.ws^*?proxy=
||ddns.net^*=ws://$third-party
||ddns.net^*=wss://$third-party
||myeffect.net^*=ws://$third-party
||myeffect.net^*=wss://$third-party
||kinokongo.cc^*.php
||wallpoper.com^*/c.js
||35.194.26.233^$third-party
"""

PATH_RULE_DOMAINS = {'dekoder.ws', 'ddns.net', 'myeffect.net', 'kinokongo.cc', 'wallpoper.com'}


class TestNocoin(unittest.TestCase):
    def test_whole_domain_rules_only(self):
        domains, _ = fti.parse_nocoin(NOCOIN)
        self.assertEqual(domains, {'coin-have.com', 'authedwebmine.cz', 'go.megabanners.cf', 'minexmr.com'})

    def test_url_rules_do_not_keep_old_entries_alive(self):
        # An entry no longer in the feed's live set is evicted on the next
        # run, so the five domains blocked by mistake leave by themselves.
        live = fti.live_domains(NOCOIN, 'nocoin')
        self.assertEqual(live & PATH_RULE_DOMAINS, set())
        self.assertIn('coin-have.com', live)
        self.assertEqual(live, fti.parse_nocoin(NOCOIN)[0])  # nor exceptions, nor websocket-only rules

    def test_an_exception_is_never_a_block(self):
        for line in ('@@||quiknode.pro^$websocket', '@@||quiknode.pro^', '@@quiknode.pro'):
            with self.subTest(line=line):
                self.assertEqual(fti.extract_domain(line), '')
                self.assertEqual(fti.nocoin_rule_domain(line), '')


class TestSplitFeed(unittest.TestCase):
    """Phishing.Database as it is since 2026-12-21: a manifest and parts."""
    CFG = fti.SOURCES['phishing_database']
    BASE = CFG['url'].rsplit('/', 1)[0] + '/'

    def fetch(self, pages):
        asked = []
        with mock.patch.object(fti, 'fetch_url', lambda url, timeout=30: asked.append(url) or pages.get(url, '')), \
                redirect_stdout(StringIO()):
            return fti.fetch_feed(self.CFG, self.CFG['url']), asked

    def pages(self, **over):
        return {self.CFG['url']: 'p1.txt\np1.txt\np2.txt\n', self.BASE + 'p1.txt': 'a.example\n',
                self.BASE + 'p2.txt': 'b.example\n', **over}

    def test_every_part_once(self):
        text, asked = self.fetch(self.pages())
        self.assertEqual(text.split(), ['a.example', 'b.example'])
        self.assertEqual(len(asked), 3)

    def test_a_missing_part_is_no_feed(self):
        # With part 2 alone, 471 of our 498 entries would have been retired.
        text, asked = self.fetch(self.pages(**{self.BASE + 'p1.txt': ''}))
        self.assertEqual(text, '')
        self.assertEqual(asked[-1], self.CFG['fallback'])

    def test_the_projects_own_site_is_the_fallback(self):
        self.assertEqual(self.fetch({self.CFG['fallback']: 'c.example\n'})[0], 'c.example\n')

    def test_a_manifest_names_files_only(self):
        for page in ('<!DOCTYPE html>', '../../other/repo.txt', 'https://evil.example/x.txt'):
            with self.subTest(page=page):
                self.assertEqual(self.fetch({self.CFG['url']: page})[0], '')


class TestFeedsDown(unittest.TestCase):
    def run_fetch(self, stats_file, feeds):
        sources = {name: fti.SOURCES[name] for name in ('urlhaus', 'nocoin')}
        with mock.patch.object(fti, 'fetch_feed', lambda cfg, url: feeds), \
                mock.patch.object(fti, 'SOURCES', sources), mock.patch.object(fti, 'STATS_FILE', stats_file), \
                mock.patch.object(fti, 'ABUSECH_AUTH_KEY', ''), mock.patch.object(fti, 'DRY_RUN', False), \
                mock.patch.object(fti, 'TARGET_FILES', {}), redirect_stdout(StringIO()):
            fti.main()
            return json.loads(stats_file.read_text())['sources'], fti.check_feeds()

    def test_two_runs_in_a_row(self):
        good = ''.join(f'||miner{i}.com^\n' for i in range(60))
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / 'fetch_stats.json'
            expect = [(good, 0, 0), ('', 1, 0), ('<html>', 2, 1), (good, 0, 0), ('', 1, 0)]
            for i, (feeds, runs, code) in enumerate(expect):
                with self.subTest(run=i + 1):
                    sources, exit_code = self.run_fetch(f, feeds)
                    self.assertEqual(sources['nocoin']['failed_runs'], runs)
                    self.assertEqual(exit_code, code)
            self.assertNotIn('failed_runs', sources['urlhaus'])  # skipped without its key, on purpose


class TestPublicSuffixes(unittest.TestCase):
    def test_dropped_from_feeds(self):
        kept, dropped = fti.drop_public_suffixes({'ddns.net', 'load09.ddns.net', 'github.io', 'evil.example'})
        self.assertEqual(kept, {'load09.ddns.net', 'evil.example'})
        self.assertEqual(dropped, ['ddns.net', 'github.io'])

    def test_gate_rejects_a_public_suffix(self):
        cfg = json.loads((REPO / 'config' / 'critical_domains.json').read_text(encoding='utf-8'))
        with redirect_stdout(StringIO()) as out:
            n = fp.run_checks({'dist/x.txt': {'ddns.net', 'load09.ddns.net', 'evil.example'}}, cfg)
        self.assertEqual(n, 1)
        self.assertIn("'ddns.net'", out.getvalue())


class TestPublishedRules(unittest.TestCase):
    """The committed lists and sources."""

    def test_no_public_suffix_or_url_rule_domain(self):
        found = set()
        for f in list((REPO / 'dist').glob('shieldnova-*.txt')) + list((REPO / 'src').rglob('*.txt')):
            for line in f.read_text(encoding='utf-8').splitlines():
                d = fp.extract_domain_from_line(line.split(' !')[0])
                if d and (d in PATH_RULE_DOMAINS or fti._psl.is_public_suffix(d)):
                    found.add((f.name, d))
        self.assertEqual(sorted(found), [])


if __name__ == '__main__':
    unittest.main(verbosity=2)

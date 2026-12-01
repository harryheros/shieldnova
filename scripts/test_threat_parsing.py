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
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import fetch_threat_intel as fti
import test_false_positives as fp

REPO = Path(__file__).resolve().parent.parent

# Lines as adblock-nocoin-list has them (2026-11-30).
NOCOIN = """\
! Title: NoCoin Filter List
||coin-have.com^$third-party
||authedwebmine.cz^$third-party,domain=~webmine.cz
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

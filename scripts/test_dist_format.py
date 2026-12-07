#!/usr/bin/env python3
"""
test_dist_format.py — every rule in dist/ is a whole line on its own.

Blockers read each line as one rule; only a line that starts with "!" is a
comment. AdGuard Home and AdGuard DNS took the note after a rule
("||a.com^   ! tracker") as part of its pattern, so through 2.2.3 no rule
of the recommended dist/ lists ever matched there. Notes now go on their
own line above the rule.

Run:
  python3 scripts/test_dist_format.py
"""
import re
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import build

REPO = Path(__file__).resolve().parent.parent

# A rule line exactly as AdGuard Home matches it: nothing after the rule.
WHOLE_RULE = re.compile(r'^(?:@@)?\|\|[a-z0-9.-]+\^(?:\$[a-z0-9,=~|._-]+)?$')


def rule_problems(text):
    """Active lines that are not a rule alone."""
    bad = []
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith('!'):
            continue
        if not WHOLE_RULE.match(line):
            bad.append(f'{n}: {line}')
    return bad


class TestDistLines(unittest.TestCase):
    def test_note_moves_above_its_rule(self):
        out = build.dist_lines([
            '! --- Section ---',
            '||a.example^                              ! Tracker A',
            '||b.example^',
            '||c.example^                              ! auto: urlhaus',
            '||d.example^                              ! auto: urlhaus',
            '',
            '||e.example^                              ! auto: urlhaus',
        ])
        self.assertEqual(out, [
            '! --- Section ---',
            '! Tracker A',
            '||a.example^',
            '||b.example^',
            '! auto: urlhaus',
            '||c.example^',
            '||d.example^',
            '',
            '! auto: urlhaus',
            '||e.example^',
        ])

    def test_note_repeats_after_a_rule_without_one(self):
        out = build.dist_lines(['||a.example^ ! x', '||b.example^', '||c.example^ ! x'])
        self.assertEqual(out, ['! x', '||a.example^', '||b.example^', '! x', '||c.example^'])


class TestBuiltLists(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        shutil.copytree(REPO / 'src', self.tmp / 'src')
        for name, path in (('SRC_DIR', 'src'), ('DIST_DIR', 'dist'), ('FORMATS_DIR', 'formats')):
            p = mock.patch.object(build, name, str(self.tmp / path))
            p.start()
            self.addCleanup(p.stop)
        with redirect_stdout(StringIO()):
            build.build()

    def test_every_rule_is_a_whole_line(self):
        files = sorted((self.tmp / 'dist').glob('shieldnova-*.txt'))
        self.assertGreaterEqual(len(files), 7)
        for f in files:
            with self.subTest(file=f.name):
                self.assertEqual(rule_problems(f.read_text(encoding='utf-8')), [])

    def test_notes_and_rules_kept(self):
        built = (self.tmp / 'dist' / 'shieldnova-full.txt').read_text(encoding='utf-8')
        self.assertIn('! Google AdSense / ad delivery\n||googlesyndication.com^\n', built)
        rules = [ln for ln in built.splitlines() if ln.startswith('||')]
        adguard = (self.tmp / 'formats' / 'adguard' / 'shieldnova-full.txt').read_text(encoding='utf-8')
        self.assertEqual(sorted(rules), sorted(ln for ln in adguard.splitlines() if ln.startswith('||')))
        self.assertIn(f'! Total: {len(rules)}\n', built)

    def test_notes_on_what_is_not_blocked_kept(self):
        # src notes such as "! NOTE: hubspot.com NOT blocked — ..." explain a
        # choice; through 2.2.4 the build took every "! NOTE:" line for an old
        # generated header and dropped it, leaving the rest of a two-line note.
        notes = sorted({ln.rstrip() for f in sorted((REPO / 'src').rglob('*.txt'))
                        for ln in f.read_text(encoding='utf-8').splitlines()
                        if ln.startswith('! NOTE:')})
        self.assertGreater(len(notes), 10)
        built = '\n'.join((self.tmp / 'dist' / name).read_text(encoding='utf-8')
                          for name in ('shieldnova-full-cn.txt', 'shieldnova-full-hktw.txt',
                                       'shieldnova-full-aggressive.txt'))
        self.assertEqual([n for n in notes if n not in built], [])


class TestPublishedLists(unittest.TestCase):
    """The committed dist/ files themselves (what subscribers download)."""

    def test_every_rule_is_a_whole_line(self):
        for f in sorted((REPO / 'dist').glob('shieldnova-*.txt')):
            with self.subTest(file=f.name):
                self.assertEqual(rule_problems(f.read_text(encoding='utf-8'))[:5], [])


if __name__ == '__main__':
    unittest.main(verbosity=2)

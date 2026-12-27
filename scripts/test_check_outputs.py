#!/usr/bin/env python3
"""
test_check_outputs.py — sources are checked before the build writes, and the
finished lists are read back after it (2.2.7).

Run:
  python3 scripts/test_check_outputs.py
"""
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import build  # noqa: E402
import check_outputs as check  # noqa: E402

REPO = Path(__file__).resolve().parent.parent


class Case(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        self.src = self.root / 'src'
        for name in ('privacy/core', 'privacy/aggressive', 'privacy/cn', 'privacy/hktw', 'advertising/core',
                     'advertising/cn', 'advertising/hktw', 'security/phishing', 'security/malware',
                     'security/cryptojacking'):
            tag = name.replace('/', '-')
            self.write(name, f'! {name}\n||{tag}.example.com^    ! a note\n||shared.example.org^\n')
        self.write('allowlist/core', '! nothing allowed\n')
        for name, path in (('SRC_DIR', 'src'), ('DIST_DIR', 'dist'), ('FORMATS_DIR', 'formats')):
            p = mock.patch.object(build, name, str(self.root / path))
            p.start()
            self.addCleanup(p.stop)

    def write(self, name, text):
        path = self.src / f'{name}.txt'
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')

    def add(self, name, line):
        path = self.src / f'{name}.txt'
        path.write_text(path.read_text(encoding='utf-8') + line + '\n', encoding='utf-8')

    def build(self):
        with redirect_stdout(StringIO()) as out:
            build.build()
        return out.getvalue()

    def files(self):
        return {str(p.relative_to(self.root)): p.read_bytes()
                for d in ('dist', 'formats') for p in (self.root / d).rglob('*') if p.is_file()}


class Sources(Case):
    def assertStops(self, *words):
        before = self.files()
        with self.assertRaises(build.SourceError) as e:
            self.build()
        for word in words:
            self.assertIn(word, str(e.exception))
        self.assertEqual(self.files(), before, 'something was written')

    def test_a_missing_or_empty_source(self):
        self.build()
        for name in ('privacy/core', 'privacy/aggressive', 'security/malware'):
            path = self.src / f'{name}.txt'
            text = path.read_text(encoding='utf-8')
            for state in ('missing', 'empty', 'only comments'):
                with self.subTest(source=name, state=state):
                    path.unlink() if state == 'missing' else path.write_text('! x\n' if 'only' in state else '')
                    self.assertStops(f'{name}.txt: ', 'missing' if state == 'missing' else 'has no rules')
                    path.write_text(text, encoding='utf-8')

    def test_a_line_that_is_not_a_plain_rule(self):
        for line in ('||media.example.com^$third-party', '||typo.example.com', 'typo.example.com', '@@||ok.example.com^'):
            with self.subTest(line=line):
                self.write('privacy/cn', f'||a.example.com^\n{line}\n')
                self.assertStops('privacy/cn.txt:2: ', line)

    def test_all_problems_at_once(self):
        (self.src / 'security' / 'malware.txt').unlink()
        self.add('advertising/core', '||x.example.com^$script')
        self.assertStops('malware.txt: missing', 'advertising/core.txt:4: ')

    def test_the_allowlist_is_read_strictly(self):
        self.add('allowlist/core', 'login.example.com')
        self.assertStops('allowlist/core.txt:2: ')
        (self.src / 'allowlist' / 'core.txt').unlink()
        self.assertStops('allowlist/core.txt: missing')

    def test_the_repositorys_sources_are_fine(self):
        with mock.patch.object(build, 'SRC_DIR', str(REPO / 'src')):
            self.assertEqual([p for f in (REPO / 'src').rglob('*.txt')
                              for p in build.source_problems(str(f), needs_rules='allowlist' not in str(f))], [])


class Allowlist(Case):
    def test_covers_the_name_and_the_domains_above_it(self):
        self.add('allowlist/custom' if (self.src / 'allowlist/custom.txt').exists() else 'allowlist/core',
                 '||login.shop.example.net^')
        for rule in ('||example.net^', '||shop.example.net^', '||login.shop.example.net^',
                     '||ads.shop.example.net^', '||other-example.net^'):
            self.add('privacy/core', rule)
        log = self.build()
        got = set(check.read_list((self.root / 'dist/shieldnova-full.txt').read_text(encoding='utf-8'), 'dist')[0])
        self.assertEqual({d for d in got if d.endswith('example.net')}, {'ads.shop.example.net', 'other-example.net'})
        self.assertIn('||example.net^ (privacy_core) left out, it would block login.shop.example.net', log)
        self.assertEqual(check.check(self.root), [])


class FinishedLists(Case):
    def setUp(self):
        super().setUp()
        self.build()

    def spoil(self, name, old, new):
        path = self.root / name
        text = path.read_text(encoding='utf-8')
        self.assertIn(old, text)
        path.write_text(text.replace(old, new, 1), encoding='utf-8')
        return ' '.join(check.check(self.root))

    def test_good_lists_pass(self):
        self.assertEqual(check.check(self.root), [])
        self.assertEqual(len(check.RULE_LINE) * len(check.EDITIONS), 49)

    def test_one_rule_missing_in_one_app(self):
        self.assertIn('formats/loon/shieldnova-ads.txt: does not block shared.example.org',
                      self.spoil('formats/loon/shieldnova-ads.txt', 'DOMAIN-SUFFIX,shared.example.org,REJECT\n', ''))

    def test_a_rule_nobody_wrote(self):
        self.assertIn('blocks extra.example.com, which its sources do not say',
                      self.spoil('formats/surge/shieldnova-full.txt', 'DOMAIN-SUFFIX,shared.example.org,REJECT',
                                 'DOMAIN-SUFFIX,shared.example.org,REJECT\nDOMAIN-SUFFIX,extra.example.com,REJECT'))

    def test_a_line_its_app_cannot_read(self):
        for name, old, new in (
                ('formats/quantumultx/shieldnova-ads.txt', 'HOST-SUFFIX,shared', 'DOMAIN-SUFFIX,shared'),
                ('formats/clash/shieldnova-ads.txt', 'payload:\n', ''),
                ('dist/shieldnova-ads.txt', '||shared.example.org^', '||shared.example.org^   ! note')):
            with self.subTest(file=name):
                self.assertIn('is not a rule', self.spoil(name, old, new))

    def test_total_and_stats(self):
        self.assertIn('its header says 7', self.spoil('dist/shieldnova-ads.txt', '! Total: 2', '! Total: 7'))
        self.assertIn('dist/stats.json: totals', self.spoil('dist/stats.json', '"total": 2', '"total": 3'))

    def test_a_missing_and_a_left_over_file(self):
        (self.root / 'formats/clash/shieldnova-full.txt').unlink()
        (self.root / 'dist/shieldnova-old.txt').write_text('||a.example.com^\n')
        found = ' '.join(check.check(self.root))
        self.assertIn('formats/clash/shieldnova-full.txt: missing', found)
        self.assertIn('dist/shieldnova-old.txt: not one of the published lists', found)

    def test_shrink_against_the_last_commit(self):
        self.assertEqual(check.committed(self.root), {})  # no history: nothing to compare
        self.write('security/malware', ''.join(f'||m{i}.example.com^\n' for i in range(100)))
        self.build()
        for args in (['init', '-q'], ['add', '.'], ['commit', '-qm', 'x']):
            subprocess.run(['git', '-C', str(self.root), '-c', 'user.name=t', '-c', 'user.email=t@t', *args], check=True)
        before = check.committed(self.root)
        for left, stops in ((100, False), (85, False), (70, True)):
            with self.subTest(left=left):
                self.write('security/malware', ''.join(f'||m{i}.example.com^\n' for i in range(left)))
                self.build()
                self.assertEqual(bool(check.check_shrink(self.root, before)), stops)
        with mock.patch.object(check, 'ROOT', self.root), redirect_stdout(StringIO()):
            self.assertEqual(check.main([]), 1)
            self.assertEqual(check.main(['--allow-shrink']), 0)


class Workflow(unittest.TestCase):
    def test_order(self):
        wf = (REPO / '.github' / 'workflows' / 'update.yml').read_text(encoding='utf-8')
        order = [wf.index(s) for s in ('scripts/build.py', 'scripts/check_outputs.py',
                                       'scripts/generate_release_report.py', 'git push', '--check-feeds')]
        self.assertEqual(order, sorted(order))
        for test in REPO.glob('scripts/test_*.py'):
            self.assertIn(f'scripts/{test.name}', wf)


if __name__ == '__main__':
    unittest.main(verbosity=2)

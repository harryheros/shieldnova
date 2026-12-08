#!/usr/bin/env python3
"""
test_rule_precision.py — block the trackers, never the things people use.

Two directions:

1. Hosts that carry a function people use (map tiles, push registration,
   media storage, open-source mirrors, cloud consoles) are listed under
   "functional_hosts" in config/critical_domains.json. No rule may block
   one: not a hand-curated rule, not a feed entry. A rule under the same
   company is fine as long as it names the tracker, not the company:
   `beacon.qq.com` yes, `qq.com` no.
   Through 2.2.4 the lists blocked repo.huaweicloud.com (Huawei Cloud's
   package mirror; URLhaus listed one file on it), all of volcengine.com
   (the Volcengine cloud console, for its analytics service) and
   obs.line-scdn.net (LINE's media storage).

2. The trackers and ad SDK endpoints verified for 2.2.5 are blocked in
   the bundles they belong to, in every output format.

Run:
  python3 scripts/test_rule_precision.py
"""
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import audit_existing_rules as audit
import fetch_threat_intel as fti
import test_false_positives as fp

REPO = Path(__file__).resolve().parent.parent

# Each must stay in config/critical_domains.json "functional_hosts".
FUNCTIONAL = [
    'gtimg.cn',                          # Tencent static files, map tiles
    'is.autonavi.com',                   # Amap map tiles
    'xx.fbcdn.net',                      # Meta photos and videos
    'obs.line-scdn.net',                 # LINE media storage
    'fcmtoken.googleapis.com',           # push registration
    'firebaseinstallations.googleapis.com',
    'firebaseremoteconfig.googleapis.com',
    'repo.huaweicloud.com',              # package mirrors
    'mirrors.huaweicloud.com',
    'mirrors.aliyun.com',
    'mirrors.cloud.tencent.com',
    'console.volcengine.com',            # cloud console
    'ark.cn-beijing.volces.com',         # Volcengine model API
    'weixin.qq.com',
    'acs4public.m.taobao.com',           # Alibaba Cloud push connection
]

# Blocked in shieldnova-full (and so in every full edition).
FULL = [
    # ad SDKs and exchanges
    'd.applvn.com', 'cdn-adn.rayjump.com', 'init.supersonicads.com',
    'supply.inmobicdn.net', 'sdk.ad.smaato.net', 'ntusus.bidease.com',
    'tradplusad.com', 'sdk-api-usa.maticooads.com',
    'event-us.ssp.taxssp.com', 'config.ssp.taxsdk.com', 'config.ssp.taxsdkgo.com',
    'ssdk-sg.pangle.io', 'api16-access-ttp-b.tiktokpangle.us',
    'tiktokpangle-b.us', 'tiktokpangle-cdn-us.com', 'analytics.pangle-ads.com',
    'app-ads-services.com',
    # attribution, declared as tracking domains by the SDKs themselves
    'att-launches.appsflyersdk.com', 'att-attr.appsflyer-cn.com',
    'att-conversions.whappsflyer.com', 'consent.adjust.io', 'consent.adjust.cn',
    # telemetry
    'firebaselogging-pa.googleapis.com',
]

# Blocked in shieldnova-full-cn on top of FULL.
CN = [
    'api-access.pangolin-sdk-toutiao-b.com', 'api-access.pangolin-sdk-toutiao1.com',
    'api-access.pangolin-sdk-toutiao2.com', 'api-access.pangolin-sdk-toutiao3.com',
    'api-access.pangolin-sdk-toutiao4.com',
]

# Added in 2.2.5, removed in 2.2.6: in some apps video playback stopped
# after a few minutes. Not to be blocked again in any edition.
REMOVED = [
    'ios.bugly.tencent.com', 'galileotelemetry.tencent.com', 'sg.tgalileo.com',
    'vibeacon.onezapp.com', 'svibeacon.onezapp.com', 'vibeaconstr.onezapp.com',
    'adash.m.taobao.com', 'mcs.tobsnssdk.com', 'gator.uba.ap-southeast-1.volces.com',
    'www.turingfraud.net', 'gator.volces.com', 'datasail01-cn-beijing.volceapplog.com',
]

# Only in the aggressive edition: blocking them may cost something.
AGGRESSIVE_ONLY = ['imasdk.googleapis.com']

BUNDLES = ['shieldnova-full.txt', 'shieldnova-full-cn.txt',
           'shieldnova-full-hktw.txt', 'shieldnova-full-aggressive.txt']


def quiet(fn, *a, **kw):
    with redirect_stdout(StringIO()):
        return fn(*a, **kw)


def within(host, domain):
    return host == domain or host.endswith('.' + domain)


class Outputs:
    blocked = None

    @classmethod
    def load(cls):
        if cls.blocked is None:
            cls.blocked = fp.load_blocked_domains(REPO / 'dist')
        return cls.blocked

    @classmethod
    def files(cls, bundle):
        out = {k: v for k, v in cls.load().items() if Path(k).name == bundle}
        assert len(out) >= 7, f'{bundle}: expected dist/ and six formats, found {sorted(out)}'
        return out

    @classmethod
    def missing(cls, bundle, hosts):
        """(file, host) pairs where no rule in the file blocks the host."""
        return [(f, h) for f, doms in sorted(cls.files(bundle).items())
                for h in hosts if not any(within(h, d) for d in doms)]

    @classmethod
    def present(cls, bundle, hosts):
        """(file, host, rule) for every rule that blocks one of the hosts."""
        return [(f, h, d) for f, doms in sorted(cls.files(bundle).items())
                for h in hosts for d in doms if within(h, d)]


class TestFunctionalHosts(unittest.TestCase):
    def setUp(self):
        self.cfg = fp.load_config()
        self.hosts = {h for h, _ in self.cfg.get('functional_hosts', {}).get('hosts', [])}

    def test_listed(self):
        self.assertEqual(sorted(set(FUNCTIONAL) - self.hosts), [])

    def test_gate_rejects_a_rule_over_a_functional_host(self):
        for rule in ['qq.com', 'weixin.qq.com', 'huaweicloud.com', 'volcengine.com',
                     'line-scdn.net', 'autonavi.com', 'gtimg.cn']:
            with self.subTest(rule=rule):
                out = StringIO()
                with redirect_stdout(out):
                    n = fp.run_checks({'dist/x.txt': {rule}}, self.cfg)
                self.assertGreater(n, 0)
                self.assertIn('[FUNCTIONAL]', out.getvalue())

    def test_gate_accepts_trackers_under_the_same_company(self):
        rules = {'beacon.qq.com', 'gdt.qq.com', 'gator.volces.com', 'ad.line-scdn.net',
                 'adash.m.taobao.com', 'ios.bugly.tencent.com', 'pgdt.gtimg.cn'}
        self.assertEqual(quiet(fp.run_checks, {'dist/x.txt': rules}, self.cfg), 0)

    def test_no_edition_blocks_one(self):
        for bundle in BUNDLES + ['shieldnova-security.txt', 'shieldnova-privacy.txt',
                                 'shieldnova-ads.txt']:
            with self.subTest(bundle=bundle):
                self.assertEqual(Outputs.present(bundle, sorted(self.hosts | set(FUNCTIONAL))), [])


class TestFeedsSkipFunctionalHosts(unittest.TestCase):
    URLS = ('https://repo.huaweicloud.com/repository/pypi/x/payload.sh\n'
            'http://payload-host.example.net/a.exe\n')

    def test_fetch_drops_them(self):
        domains, _ = quiet(fti.parse_urlhaus, self.URLS)
        self.assertIn('repo.huaweicloud.com', domains)   # the parser sees it ...
        kept, dropped = fti.drop_functional_hosts(domains)
        self.assertEqual(dropped, ['repo.huaweicloud.com'])  # ... and it never becomes a rule
        self.assertEqual(kept, {'payload-host.example.net'})

    def test_fetch_run_never_adds_them(self):
        # The whole fetch, dry-run, with URLhaus answering and every other feed down.
        orig = fti.ABUSECH_AUTH_KEY, fti.fetch_url, fti.DRY_RUN
        out = StringIO()
        try:
            fti.ABUSECH_AUTH_KEY, fti.DRY_RUN = 'k', True
            fti.fetch_url = lambda url, timeout=30: self.URLS if 'urlhaus' in url else ''
            with redirect_stdout(out):
                fti.main()
        finally:
            fti.ABUSECH_AUTH_KEY, fti.fetch_url, fti.DRY_RUN = orig
        added = [line for line in out.getvalue().splitlines() if '[DRY-RUN] +' in line]
        self.assertTrue(any('payload-host.example.net' in line for line in added), added)
        self.assertFalse(any('huaweicloud' in line for line in added), added)

    def test_audit_removes_existing_entries(self):
        cfg = fp.load_config()
        classifiers = audit.build_classifiers(cfg)
        functional = audit.load_functional_hosts(cfg)
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / 'malware.txt'
            src.write_text('||repo.huaweicloud.com^                     ! auto: urlhaus\n'
                           '||payload-host.example.net^                ! auto: urlhaus\n')
            old_root = audit.ROOT
            audit.ROOT = Path(tmp)
            try:
                findings = audit.audit_file(src, *classifiers, functional_hosts=functional)
            finally:
                audit.ROOT = old_root
        self.assertEqual([(f['domain'], f['category']) for f in findings],
                         [('repo.huaweicloud.com', 'MUST-REMOVE')])


class TestVerifiedRules(unittest.TestCase):
    def test_full_editions(self):
        for bundle in BUNDLES:
            with self.subTest(bundle=bundle):
                self.assertEqual(Outputs.missing(bundle, FULL), [])

    def test_cn_edition(self):
        self.assertEqual(Outputs.missing('shieldnova-full-cn.txt', CN), [])
        self.assertEqual(Outputs.present('shieldnova-full.txt', CN), [])

    def test_aggressive_only(self):
        self.assertEqual(Outputs.missing('shieldnova-full-aggressive.txt', AGGRESSIVE_ONLY), [])
        for bundle in ['shieldnova-full.txt', 'shieldnova-full-cn.txt', 'shieldnova-full-hktw.txt']:
            with self.subTest(bundle=bundle):
                self.assertEqual(Outputs.present(bundle, AGGRESSIVE_ONLY), [])

    def test_removed_in_226(self):
        for bundle in BUNDLES + ['shieldnova-privacy.txt']:
            with self.subTest(bundle=bundle):
                self.assertEqual(Outputs.present(bundle, REMOVED), [])

    def test_volcengine_console_not_blocked(self):
        self.assertEqual(Outputs.present('shieldnova-full-cn.txt',
                                         ['console.volcengine.com', 'www.volcengine.com',
                                          'ark.cn-beijing.volces.com']), [])


if __name__ == '__main__':
    unittest.main(verbosity=2)

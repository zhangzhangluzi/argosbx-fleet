import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import yaml

import recovery_drill as r
import test_bestcf_refresh
import test_subscription_health


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.seven = self.base / 'sub-seven-lkg/current'
        self.unified = self.base / 'sub-lkg/active'
        self.seven.mkdir(parents=True)
        self.unified.mkdir(parents=True)
        for family in ('geo', 'ad'):
            (self.base / (family + '-rules')).mkdir()

        def reference(kind, raw, extension):
            scope = 'ad' if kind == 'ads' else 'geo'
            name = kind + '-' + hashlib.sha256(raw).hexdigest() + '.' + extension
            path = self.base / (scope + '-rules') / name
            path.write_bytes(raw)
            return 'https://fixture.invalid/rules/' + scope + '/' + name

        urls = {key: {'url': reference(k, r.ad_rules.MRS_MAGIC + k.encode(), 'mrs')}
                for key, k in r.PROVIDERS.items()}
        domains = b'example.test\n' * r.geo_rules.MIN_COUNTS['chinamax']
        china = reference('chinamax', domains, 'list')

        def body_with_rules(name, body):
            if name.endswith('.yaml'):
                value = yaml.safe_load(body)
                value['rule-providers'] = urls
                return yaml.safe_dump(value).encode()
            if name.endswith('.conf'):
                rule = 'DOMAIN-SET,' + china + ',DIRECT\n'
                return body.replace(b'GEOIP,CN,DIRECT', rule.encode() + b'GEOIP,CN,DIRECT')
            return body

        profile = test_subscription_health.VariantAndLkgTests()
        profile.setUp()
        for name, body in profile._matrix().items():
            (self.unified / name).write_bytes(body_with_rules(name, body))
        for variant, data in test_bestcf_refresh.matrix(3).items():
            name = r.seven_lkg.VARIANTS[variant][1]
            (self.seven / name).write_bytes(body_with_rules(name, data))
        headers = {k: {'ETag': '"test"'} for k in r.seven_lkg.VARIANTS}
        (self.seven / r.seven_lkg.HEADERS_FILENAME).write_text(json.dumps(headers))

    def test_private_restore_does_not_touch_inputs_or_use_network(self):
        def inputs():
            return {p: p.read_bytes() for p in self.base.rglob('*') if p.is_file()}

        before = inputs()
        with patch('socket.socket', side_effect=AssertionError), patch('subprocess.run', side_effect=AssertionError):
            status = r.drill(self.base)
        self.assertTrue(status['passed'])
        self.assertEqual(status['public_assets_verified'], 4)
        self.assertEqual(status['unified_formats'], 8)
        self.assertEqual(status['seven_formats'], 6)
        self.assertEqual(status['seven_nodes'], 9)
        for positive in ('primary_ok', 'fallback_ok'):
            self.assertEqual(status[positive], 6)
        for negative in ('revoked_denied', 'missing_db_denied', 'corrupt_db_denied', 'expired_denied'):
            self.assertEqual(status[negative], 12)
        self.assertEqual(inputs(), before)
        for private in ('fixture', 'private-', 'token', '://'):
            self.assertNotIn(private, repr(status))

    def test_incomplete_and_corrupt_inputs_fail_with_sanitized_stage(self):
        for stage, path in (('unified', self.unified / 'shadowrocket-tw.txt'),
                            ('seven', self.seven / 'raw.txt'),
                            ('seven', self.seven / 'response-headers.json'),
                            ('rules', next((self.base / 'ad-rules').glob('*.mrs'))),
                            ('rules', next((self.base / 'geo-rules').glob('*.list')))):
            original = path.read_bytes()
            with self.subTest(stage=stage, name=path.name):
                path.write_bytes(b'invalid: [private-secret')
                with self.assertRaisesRegex(ValueError, 'failed in ' + stage) as caught:
                    r.drill(self.base)
                self.assertNotIn('private-secret', str(caught.exception))
                path.write_bytes(original)

    def test_missing_assets_and_links_cannot_borrow_from_live_storage(self):
        path = next((self.base / 'ad-rules').glob('*.mrs'))
        original = path.rename(path.parent / 'other')
        with self.assertRaisesRegex(ValueError, 'failed in rules'):
            r.drill(self.base)
        path.symlink_to(original)
        with self.assertRaisesRegex(ValueError, 'failed in rules'):
            r.drill(self.base)

    def test_an_unauthorized_body_is_a_failed_drill_even_with_error_status(self):
        response = r.gateway.response

        def leaks(*args, **kwargs):
            code, body = response(*args, **kwargs)
            return code, b'should-not-leak' if code == 404 else body

        with patch.object(r.gateway, 'response', side_effect=leaks):
            with self.assertRaisesRegex(ValueError, 'failed in authorization'):
                r.drill(self.base)

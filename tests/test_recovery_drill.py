import hashlib
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import yaml

import fleetctl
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
        for name, body in profile._matrix(retired=True).items():
            (self.unified / name).write_bytes(body_with_rules(name, body))
        for variant, data in test_bestcf_refresh.matrix(3).items():
            name = r.seven_lkg.VARIANTS[variant][1]
            if variant == 'shadowrocket-config':
                data = data.replace(b'DOMAIN-SET,x,DIRECT', b'DOMAIN-SET,https://fixture.invalid/seven,REJECT')
                data = r.seven.shadowrocket_play_policy(data.decode()).encode()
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
        self.assertEqual(status['unified_formats'], 7)
        self.assertEqual(status['seven_formats'], 6)
        self.assertEqual(status['seven_nodes'], 9)
        self.assertFalse(status['original_snapshots_fresh'])
        self.assertEqual(status['original_snapshots']['unified']['state'], 'unknown')
        self.assertEqual(status['original_snapshots']['seven']['state'], 'unknown')
        self.assertEqual(status['domain_sets_verified'], 0)
        self.assertFalse(status['live_authorization_verified'])
        self.assertFalse(status['takeover_ready'])
        for positive in ('primary_ok', 'fallback_ok'):
            self.assertEqual(status[positive], 6)
        for negative in ('revoked_denied', 'missing_db_denied', 'corrupt_db_denied', 'expired_denied'):
            self.assertEqual(status[negative], 12)
        self.assertEqual(inputs(), before)
        for private in ('fixture', 'private-', 'token', '://'):
            self.assertNotIn(private, repr(status))

    def _manifests(self, created):
        hashes = {name: hashlib.sha256((self.unified / name).read_bytes()).hexdigest()
                  for name in r.UNIFIED_NAMES}
        (self.unified / 'manifest.json').write_text(json.dumps({
            'schema': 1, 'files': hashes, 'created': created, 'batch': 'a' * 32}))
        meta = self.base / 'manifest.json'
        meta.write_text(json.dumps({'schema': 2, 'unified_layout': 'generation', 'seven_created_at': created}))
        return meta

    def test_original_clocks_never_refresh_through_replay_or_authorize_takeover(self):
        now = int(time.time())
        for created, state in ((now, 'fresh'), (now - 7200, 'expired'), (now + 300, 'future')):
            with self.subTest(state=state):
                report = r.drill(self.base, backup_manifest=self._manifests(created))
                self.assertTrue(report['passed'])
                self.assertEqual(report['primary_ok'], 6)
                self.assertEqual(report['original_snapshots_fresh'], state == 'fresh')
                for window in report['original_snapshots'].values():
                    self.assertEqual(window['state'], state)
                self.assertFalse(report['takeover_ready'])
        (self.unified / 'clash.yaml').write_bytes((self.unified / 'clash.yaml').read_bytes() + b'\n')
        with self.assertRaisesRegex(ValueError, 'failed in unified'):
            r.drill(self.base)

    def test_expiry_is_truncated_to_the_original_serving_slots(self):
        created = 10001
        def windows(now):
            return r.original_status(created, created, now=now)['original_snapshots']
        self.assertEqual(windows(12700)['seven']['primary_remaining_seconds'], 1)
        self.assertEqual(windows(12701)['seven']['primary_remaining_seconds'], 0)
        self.assertEqual(windows(16999)['seven']['remaining_seconds'], 1)
        self.assertEqual(windows(17000)['seven']['state'], 'expired')
        self.assertEqual(windows(17199)['unified']['remaining_seconds'], 1)
        self.assertEqual(windows(17200)['unified']['state'], 'expired')
        self.assertFalse(r.original_status(True, '10001', now=10010)['original_snapshots_fresh'])

    def test_only_complete_valid_and_fresh_archives_may_rotate(self):
        now = int(time.time())
        def report(created, omit=None):
            meta = self._manifests(created)
            files = {'remote/srv/argosbx/' + p.relative_to(self.base).as_posix(): p.read_bytes()
                     for p in self.base.rglob('*') if p.is_file() and p != meta}
            files.update({'remote/manifest.json': meta.read_bytes(),
                          'local/servers.json': b'{"coordinator":"us"}',
                          'remote/var/lib/sub-store/sub-store.json': b'{"subs":[]}',
                          'remote/etc/caddy-sub/Caddyfile': b':8443 {}',
                          fleetctl.PREFERRED: b'{"schema":1,"rows":[{}]}'})
            if omit:
                files = {k: v for k, v in files.items() if not k.startswith(omit)}
                metadata = json.loads(meta.read_bytes())
                metadata.pop('unified_layout' if omit == fleetctl.UNIFIED_PREFIX else 'seven_created_at')
                files['remote/manifest.json'] = json.dumps(metadata).encode()
            return fleetctl._backup_recovery(files, fleetctl._backup_coverage(files))

        full = report(now)
        self.assertTrue(full['archive_complete'], full)
        self.assertTrue(full['rotation_eligible'])
        self.assertFalse(full['takeover_ready'])
        stale = report(now - 7200)
        self.assertTrue(stale['archive_complete'])
        self.assertFalse(stale['rotation_eligible'])
        for prefix in (fleetctl.UNIFIED_PREFIX, fleetctl.SEVEN_PREFIX):
            partial = report(now, prefix)
            self.assertFalse(partial['archive_complete'])
            self.assertFalse(partial['rotation_eligible'])
        raw = self.seven / 'raw.txt'
        raw.write_bytes(raw.read_bytes().replace(b':443?', b':444?', 1))
        self.assertIn('snapshot_validation', report(now)['coverage_issues'])

    def test_optional_captures_must_be_private_bound_to_the_url_and_valid(self):
        directory = self.base / 'captures'
        directory.mkdir(mode=0o700)
        manifest = {}
        for kind, url in (('unified', b'https://sub.example.com/ads'), ('seven', b'https://fixture.invalid/seven')):
            path = directory / (kind + '.list')
            path.write_bytes(b'.ads.example\nexample.org\n')
            path.chmod(0o600)
            manifest[kind] = {'url_sha256': hashlib.sha256(url).hexdigest(),
                              'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
        index = directory / 'manifest.json'
        index.write_text(json.dumps(manifest))
        index.chmod(0o600)
        with patch('socket.socket', side_effect=AssertionError):
            report = r.drill(self.base, domain_sets=directory)
        self.assertEqual(report['domain_set_lines'], {'unified': 2, 'seven': 2})
        self.assertEqual(report['domain_sets_verified'], 2)
        self.assertNotIn('example', repr(report))
        self.assertFalse(report['takeover_ready'])
        def refused():
            with self.assertRaisesRegex(ValueError, 'failed in domain_sets'):
                r.drill(self.base, domain_sets=directory)
        directory.chmod(0o755)
        refused()
        directory.chmod(0o700)
        path.chmod(0o644)
        refused()
        path.chmod(0o600)
        index.write_text(json.dumps({'unified': manifest['seven'], 'seven': manifest['unified']}))
        refused()
        index.write_text(json.dumps(manifest))
        path.write_bytes(b'other.example\n')
        refused()
        path.write_bytes(b'not a domain\n')
        manifest['seven']['sha256'] = hashlib.sha256(path.read_bytes()).hexdigest()
        index.write_text(json.dumps(manifest))
        refused()
        path.unlink()
        refused()

    def test_incomplete_and_corrupt_inputs_fail_with_sanitized_stage(self):
        for stage, path in (('unified', self.unified / 'shadowrocket-jp.txt'),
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

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import subscription_health


class SubscriptionHealthTests(unittest.TestCase):
    def setUp(self):
        self.config = {'url': 'https://subscription.example:8443/fixture-private',
                       'observer': 'us', 'minimum_by_prefix': {'JP-': 1}}

    def test_partial_http_200_is_reported_as_body_transfer_failure(self):
        response = subprocess.CompletedProcess([], 18, b'truncated\n200 0 0.01 0.02 0.03 0.04 0.05')
        with patch.object(subscription_health.subprocess, 'run', return_value=response) as run:
            result = subscription_health.measure(self.config, 'caddy-origin')
        self.assertFalse(result['passed'])
        self.assertEqual(result['stage'], 'body_transfer')
        self.assertIn('subscription.example:8443:127.0.0.1', run.call_args.args[0])
        self.assertNotIn('fixture-private', repr(run.call_args.args[0]))
        self.assertNotIn('fixture-private', json.dumps(result))

    def test_valid_yaml_needs_registered_source_coverage(self):
        body = b'proxies: [{name: US-test}]\nproxy-groups: [{name: Daily, proxies: [US-test]}]\nrules: [MATCH]'
        with patch.object(subscription_health, 'check_profile'):
            with self.assertRaises(ValueError):
                subscription_health.check_body(body, self.config['minimum_by_prefix'])

    def test_batch_links_all_three_paths_and_preserves_loopback_http_semantics(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config, state = root / 'config.json', root / 'state.json'
            config.write_text(json.dumps({**self.config,
                'substore_url': 'http://127.0.0.1:3001/private-token/api/file/clash'}))
            profile = b'proxies: [{name: JP-test}]\n'

            def curl(args, **kwargs):
                self.assertNotIn('private-token', repr(args))
                body = profile + b'\n200 0 .01 .02 '
                return subprocess.CompletedProcess([], 0, body + (b'0' if '=http' in args else b'.03') + b' .04 .05')

            with patch.object(subscription_health, 'check_profile'), \
                    patch.object(subscription_health.subprocess, 'run', side_effect=curl):
                self.assertEqual(subscription_health.main(config, state), 0)
            recorded = json.loads(state.read_text())
            self.assertEqual([x['path'] for x in recorded['observations']], ['public', 'caddy-origin', 'sub-store'])
            self.assertEqual({x['batch'] for x in recorded['observations']}, {recorded['batch']})
            self.assertTrue(recorded['profile_consistent'])
            self.assertNotIn('private-token', state.read_text())

            with patch.object(subscription_health, 'measure', side_effect=lambda c, path, batch: {
                    'passed': True, 'profile_sha256': path, 'batch': batch}):
                self.assertEqual(subscription_health.main(config, state, force=True), 1)
            self.assertFalse(json.loads(state.read_text())['profile_consistent'])

    def test_timeout_phase_and_loopback_credential_validation(self):
        for status, detail, stage in ((6, '0 0 0 0 5', 'dns'),
                                      (28, '0 0 0 0 5', 'dns_or_connect'),
                                      (28, '.1 0 0 0 5', 'connect'),
                                      (28, '.1 .2 .3 0 12', 'first_byte')):
            response = subprocess.CompletedProcess([], status, ('\n000 0 ' + detail).encode())
            with patch.object(subscription_health.subprocess, 'run', return_value=response):
                self.assertEqual(subscription_health.measure(self.config, 'public')['stage'], stage)
        for url in ('http://example.com:3001/private/api/file/clash',
                    'http://127.0.0.1:3001/private/api/subs',
                    'http://127.0.0.1:3001/private/api/file/clash?fake=1'):
            with self.assertRaises(ValueError):
                subscription_health.backend_url(url)


class VariantAndLkgTests(unittest.TestCase):
    def setUp(self):
        self.cfg = {
            'url': 'https://sub.example.com:8443/s/' + 'a' * 24 + '?format=clash',
            'observer': 'us',
            'minimum_by_prefix': {'JP-': 2, 'US-': 1},
            'substore_url': 'http://127.0.0.1:3001/secretbackend/api/file/clash',
        }
        self.clash_yaml = (
            'proxies:\n'
            '  - {name: JP-1, type: hysteria2, server: a.example, port: 443}\n'
            '  - {name: JP-2, type: vless, network: xhttp, server: b.example, port: 443}\n'
            '  - {name: US-1, type: vless, server: c.example, port: 443}\n'
            'proxy-groups:\n  - {name: Auto, type: url-test, proxies: [JP-1]}\n'
            'rules:\n  - MATCH,Auto\n'
            'rule-providers:\n  国内域名: {type: http, behavior: domain, format: mrs}\n'
        ).encode()
        self.legacy_yaml = (
            'proxies:\n'
            '  - {name: JP-1, type: hysteria2, server: a.example, port: 443}\n'
            '  - {name: US-1, type: vless, server: c.example, port: 443}\n'
            'proxy-groups:\n  - {name: Auto, type: url-test, proxies: [JP-1]}\n'
            'rules:\n  - GEOSITE,cn,DIRECT\n  - MATCH,Auto\n'
            'rule-providers:\n  国内域名: {type: http, behavior: domain, format: mrs}\n'
        ).encode()
        self.sr_plain = (
            'hysteria2://pw@a.example:443#JP-1\n'
            'vless://id@b.example:443#JP-2\n'
            'vless://id@c.example:443#US-1\n'
            'trojan://pw@d.example:443#TW-1\n'
        ).encode()
        self.sr_config = (
            '[General]\ninclude = local.conf\n'
            '[Proxy Group]\nAuto = url-test\n'
            '[Rule]\nDOMAIN-SET,https://sub.example.com/ads,REJECT\nGEOIP,CN,DIRECT\nFINAL,Auto\n'
        ).encode()

    def test_checked_variant_rules_and_legacy_enforcement(self):
        import base64
        _, count = subscription_health.checked_variant(self.clash_yaml, 'clash', self.cfg['minimum_by_prefix'])
        self.assertEqual(count, 3)
        _, leg_count = subscription_health.checked_variant(self.legacy_yaml, 'stash-legacy', self.cfg['minimum_by_prefix'])
        self.assertEqual(leg_count, 2)
        with self.assertRaisesRegex(ValueError, 'xhttp'):
            subscription_health.checked_variant(self.clash_yaml, 'stash-legacy', self.cfg['minimum_by_prefix'])
        sr_b64 = base64.b64encode(self.sr_plain)
        self.assertEqual(subscription_health.checked_variant(sr_b64, 'shadowrocket', self.cfg['minimum_by_prefix'])[1], 4)
        self.assertEqual(subscription_health.checked_variant(self.sr_config, 'shadowrocket-config', self.cfg['minimum_by_prefix'])[1], 8)
        self.assertEqual(subscription_health.checked_variant(b'trojan://pw@d.example:443#TW-1\n', 'shadowrocket-tw', {})[1], 1)

    def test_matrix_lkg_staging_sync_and_preserves_good_cache_on_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cfg_path = root / 'sub.json'
            cfg_path.write_text(json.dumps(self.cfg))
            state_path = root / 'state.json'
            lkg_stage = root / 'stage'
            lkg_pub = root / 'pub'

            def fake_run(cmd, **_kwargs):
                url = cmd[-1]
                ua = cmd[cmd.index('-A') + 1] if '-A' in cmd else ''
                footer = b'\n200 0 0.01 0.02 0.03 0.04 0.05'
                if 'format=stash' in url:
                    body = self.legacy_yaml if 'Stash/3.4.0' in ua else self.clash_yaml
                elif 'format=shadowrocket-config' in url:
                    body = self.sr_config
                elif 'format=shadowrocket-jp' in url:
                    body = b'hysteria2://pw@a.example:443#JP-1\n'
                elif 'format=shadowrocket' in url:
                    body = self.sr_plain
                else:
                    body = self.clash_yaml
                return subprocess.CompletedProcess(cmd, 0, body + footer, b'')

            with patch.object(subscription_health.subprocess, 'run', side_effect=fake_run), \
                    patch.object(subscription_health, 'check_profile'):
                rc = subscription_health.main(cfg_path, state_path, force=True, lkg_dir=lkg_stage, countries=('jp',))
                self.assertEqual(rc, 0)
                for fname in ('clash.yaml', 'stash-modern.yaml', 'stash-legacy.yaml',
                              'shadowrocket.txt', 'shadowrocket-config.conf', 'shadowrocket-jp.txt'):
                    p = lkg_stage / fname
                    self.assertTrue(p.exists(), fname)
                    self.assertEqual(p.stat().st_mode & 0o777, 0o644)
                (lkg_stage / 'evil.txt').write_text('ignore')
                synced = subscription_health.sync_lkg(lkg_stage, lkg_pub)
                self.assertEqual(synced['synced'], 6)
                self.assertFalse((lkg_pub / 'evil.txt').exists())

                prev_legacy = (lkg_stage / 'stash-legacy.yaml').read_bytes()

                def fail_legacy(cmd, **kw):
                    ua = cmd[cmd.index('-A') + 1] if '-A' in cmd else ''
                    if 'Stash/3.4.0' in ua:
                        return subprocess.CompletedProcess(cmd, 0, b'bad\n502 0 0.01 0.02 0.03 0.04 0.05', b'')
                    return fake_run(cmd, **kw)

                with patch.object(subscription_health.subprocess, 'run', side_effect=fail_legacy):
                    rc2 = subscription_health.main(cfg_path, state_path, force=True, lkg_dir=lkg_stage, countries=('jp',))
                    self.assertEqual(rc2, 1)
                self.assertEqual((lkg_stage / 'stash-legacy.yaml').read_bytes(), prev_legacy)

    def test_static_fallback_is_never_captured_as_fresh(self):
        footer = b'\n200 0 0.01 0.02 0.03 0.04 0.05 lkg-cache'
        reply = subprocess.CompletedProcess([], 0, self.clash_yaml + footer, b'')
        captured = {}
        with patch.object(subscription_health.subprocess, 'run', return_value=reply):
            row = subscription_health.measure_variant(self.cfg, 'public', capture=captured)
            basic = subscription_health.measure(self.cfg, 'public')
        self.assertEqual(row['stage'], 'static_fallback')
        self.assertEqual(basic['stage'], 'static_fallback')
        self.assertEqual(captured, {})

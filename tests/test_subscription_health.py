import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import bestcf_refresh
import seven_lkg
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

    def test_public_observations_keep_only_normalized_cloudflare_metadata(self):
        footer = b'\n522 0 0.01 0.02 0.03 0.04 0.05\t\t0123456789abcdef-hkg\tDynamic'
        reply = subprocess.CompletedProcess([], 0, b'Cloudflare error' + footer)
        with patch.object(subscription_health.subprocess, 'run', return_value=reply):
            public = subscription_health.measure(self.config, 'public')
            local = subscription_health.measure(self.config, 'caddy-origin')
        self.assertEqual(public['stage'], 'http_status')
        self.assertEqual((public['cf_colo'], public['cf_cache_status']), ('HKG', 'DYNAMIC'))
        self.assertNotIn('0123456789abcdef', json.dumps(public))
        self.assertNotIn('cf_colo', local)

        footer = b'\n200 0 0.01 0.02 0.03 0.04 0.05\t\tprivate-header\tprivate-cache-value'
        reply = subprocess.CompletedProcess([], 0, b'subscription profile' + footer)
        with patch.object(subscription_health.subprocess, 'run', return_value=reply):
            row, body = subscription_health.probe_profile(self.config['url'], 'public', 'us', 'batch', 'Fixture',
                                                         lambda data: ('digest', 1))
        self.assertTrue(row['passed'])
        self.assertEqual(body, b'subscription profile')
        self.assertNotIn('cf_colo', row)
        self.assertNotIn('cf_cache_status', row)
        self.assertNotIn('private-header', json.dumps(row))

    def test_seven_region_public_variants_rotate_without_changing_the_clash_pair(self):
        alternatives = ['stash-modern', 'stash-legacy', 'shadowrocket', 'shadowrocket-config', 'raw']
        database = {'tokens': [{'name': 'external-seven-shadowrocket-config', 'type': 'file',
                                'token': 'fixture-policy-token'}]}
        source = {'path': 'sub-store', 'passed': True}

        def probe(url, path, observer, batch, agent, validate, **kwargs):
            return {'path': path, 'passed': True}, b'fixture'

        with patch.object(bestcf_refresh, 'read_config', return_value=self.config), \
                patch.object(bestcf_refresh, 'probe_profile', side_effect=probe) as run, \
                patch.object(bestcf_refresh, 'log') as log:
            for hour, variant in enumerate(alternatives):
                run.reset_mock()
                log.reset_mock()
                with patch.object(bestcf_refresh.time, 'time', return_value=hour * 3600 + 60):
                    bestcf_refresh.observe_paths('fixture.json', 'fixture-collection-token', 'batch', source,
                                                 database=database)
                self.assertEqual(run.call_count, 3)
                self.assertEqual({call.args[1] for call in run.call_args_list[:2]}, {'caddy-origin', 'public'})
                for call in run.call_args_list:
                    self.assertEqual(call.kwargs['fallback_source'], seven_lkg.FALLBACK_SOURCE)
                    self.assertEqual(call.kwargs['primary_source'], seven_lkg.PRIMARY_SOURCE)
                self.assertEqual(log.call_args_list[0].args, ('seven-region-probe-batch',))
                self.assertEqual(len(log.call_args_list[0].kwargs['observations']), 3)
                extra = run.call_args
                path, _, target, agent = seven_lkg.VARIANTS[variant]
                token = 'fixture-policy-token' if path == seven_lkg.POLICY else 'fixture-collection-token'
                expected = 'https://subscription.example:8443' + path + '?token=' + token
                if target:
                    expected += '&target=' + target
                self.assertEqual(extra.args[:5], (expected, 'public', 'us', 'batch', agent))
                self.assertEqual(extra.kwargs['timeout'], 5)
                self.assertEqual(log.call_args.args, ('seven-region-format-probe',))
                self.assertEqual(log.call_args.kwargs['variant'], variant)
                self.assertNotIn('fixture-policy-token', repr(log.call_args_list))
                self.assertNotIn('fixture-collection-token', repr(log.call_args_list))

            for now, previous, previous_passed in ((1800, 0, True), (3620, 3600, True), (3601, 0, False)):
                run.reset_mock()
                with patch.object(bestcf_refresh.time, 'time', return_value=now):
                    bestcf_refresh.observe_paths('fixture.json', 'fixture-collection-token', 'batch',
                                                 {**source, 'passed': previous_passed},
                                                 database=database, previous_checked_at=previous)
                self.assertEqual(run.call_count, 2)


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

            def fake_run(cmd, **kwargs):
                url = json.loads(kwargs['input'].decode().split('=', 1)[1])
                ua = cmd[cmd.index('--user-agent') + 1]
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
                    ua = cmd[cmd.index('--user-agent') + 1]
                    if 'Stash/3.4.0' in ua:
                        return subprocess.CompletedProcess(cmd, 0, b'bad\n502 0 0.01 0.02 0.03 0.04 0.05', b'')
                    return fake_run(cmd, **kw)

                with patch.object(subscription_health.subprocess, 'run', side_effect=fail_legacy):
                    rc2 = subscription_health.main(cfg_path, state_path, force=True, lkg_dir=lkg_stage, countries=('jp',))
                    self.assertEqual(rc2, 1)
                self.assertEqual((lkg_stage / 'stash-legacy.yaml').read_bytes(), prev_legacy)

    def test_static_fallback_is_never_captured_as_fresh(self):
        footer = b'\n200 0 0.01 0.02 0.03 0.04 0.05\tlkg-cache\t\t'
        reply = subprocess.CompletedProcess([], 0, self.clash_yaml + footer, b'')
        captured = {}
        with patch.object(subscription_health.subprocess, 'run', return_value=reply):
            row = subscription_health.measure_variant(self.cfg, 'public', capture=captured)
            basic = subscription_health.measure(self.cfg, 'public')
        self.assertEqual(row['stage'], 'static_fallback')
        self.assertEqual(basic['stage'], 'static_fallback')
        self.assertTrue(row['servable'])
        self.assertFalse(row['passed'])
        self.assertEqual(captured, {})

    def test_seven_static_primary_is_servable_without_being_harvested(self):
        footer = ('\n200 0 0.01 0.02 0.03 0.04 0.05\t\t0123456789abcdef-hkg\tDynamic\t'
                  + seven_lkg.PRIMARY_SOURCE).encode()
        reply = subprocess.CompletedProcess([], 0, self.clash_yaml + footer)
        digest, count = subscription_health.checked_variant(self.clash_yaml, 'clash', {})
        for path in ('caddy-origin', 'public'):
            with self.subTest(path=path), patch.object(subscription_health.subprocess, 'run', return_value=reply):
                row, fresh = subscription_health.probe_profile(
                    self.cfg['url'], path, 'us', 'batch', 'Fixture',
                    lambda body: subscription_health.checked_variant(body, 'clash', {}),
                    fallback_source=seven_lkg.FALLBACK_SOURCE, primary_source=seven_lkg.PRIMARY_SOURCE,
                )
                self.assertEqual((row['stage'], row['passed'], row['servable'], fresh),
                                 ('static_primary', True, True, None))
                self.assertEqual((row['primary_source'], row['profile_sha256'], row['nodes']),
                                 (seven_lkg.PRIMARY_SOURCE, digest, count))
                self.assertNotIn('fallback_source', row)
                if path == 'public':
                    self.assertEqual((row['cf_colo'], row['cf_cache_status']), ('HKG', 'DYNAMIC'))
        captured = {}
        with patch.object(subscription_health.subprocess, 'run', return_value=reply):
            unopted = subscription_health.measure_variant(self.cfg, 'public', capture=captured)
        self.assertEqual(unopted['stage'], 'unexpected_primary_scope')
        self.assertEqual(captured, {})

    def test_static_primary_markers_require_scope_and_valid_body(self):
        seven = seven_lkg.PRIMARY_SOURCE
        scope = seven_lkg.FALLBACK_SOURCE
        cases = (
            ('sub-store', scope, seven, '', seven, self.clash_yaml, 'unexpected_primary_scope'),
            ('public', 'lkg-cache', seven, '', seven, self.clash_yaml, 'unexpected_primary_scope'),
            ('public', scope, None, '', seven, self.clash_yaml, 'unexpected_primary_scope'),
            ('caddy-origin', scope, seven, scope, seven, self.clash_yaml, 'conflicting_response_sources'),
            ('public', scope, seven, '', 'unexpected-marker', self.clash_yaml, 'unknown_response_source'),
            ('public', scope, seven, '', seven, b'bad', 'body_validation'),
        )
        for path, fallback, trusted, fallback_marker, primary, body, stage in cases:
            with self.subTest(path=path, stage=stage):
                footer = f'\n200 0 0.01 0.02 0.03 0.04 0.05\t{fallback_marker}\t\t\t{primary}'.encode()
                reply = subprocess.CompletedProcess([], 0, body + footer)
                url = 'http://127.0.0.1:3001/fixture' if path == 'sub-store' else self.cfg['url']
                with patch.object(subscription_health.subprocess, 'run', return_value=reply):
                    row, fresh = subscription_health.probe_profile(
                        url, path, 'us', 'batch', 'Fixture',
                        lambda data: subscription_health.checked_variant(data, 'clash', {}),
                        fallback_source=fallback, primary_source=trusted,
                    )
                self.assertEqual((row['stage'], row['passed'], row['servable'], fresh),
                                 (stage, False, False, None))
                self.assertNotIn('profile_sha256', row)
                self.assertNotIn('unexpected-marker', json.dumps(row))

    def test_seven_fallback_requires_valid_content_and_the_expected_scope(self):
        fixtures = [
            ('seven-lkg-cache', 'seven-lkg-cache', 200, 0, self.clash_yaml, 'static_fallback', True),
            ('seven-lkg-cache', 'lkg-cache', 200, 0, self.clash_yaml, 'unexpected_fallback_scope', False),
            ('lkg-cache', 'seven-lkg-cache', 200, 0, self.clash_yaml, 'unexpected_fallback_scope', False),
            ('unknown-source', 'seven-lkg-cache', 200, 0, self.clash_yaml, 'unknown_response_source', False),
            ('seven-lkg-cache', 'seven-lkg-cache', 403, 0, self.clash_yaml, 'http_status', False),
            ('seven-lkg-cache', 'seven-lkg-cache', 200, 18, self.clash_yaml, 'body_transfer', False),
            ('seven-lkg-cache', 'seven-lkg-cache', 200, 0, b'bad', 'body_validation', False),
        ]
        for marker, expected, status, curl_exit, body, stage, servable in fixtures:
            with self.subTest(marker=marker, status=status, stage=stage):
                footer = f'\n{status} 0 0.01 0.02 0.03 0.04 0.05\t{marker}\t\t'.encode()
                reply = subprocess.CompletedProcess([], curl_exit, body + footer, b'')
                with patch.object(subscription_health.subprocess, 'run', return_value=reply) as run:
                    result, fresh = subscription_health.probe_profile(
                        'https://test.invalid/private-fixture?token=probe-fixture', 'caddy-origin', 'us',
                        'batch', 'FlClash/0.9.1',
                        lambda data: subscription_health.checked_variant(data, 'clash', {}), fallback_source=expected,
                    )
                self.assertEqual((result['stage'], result['servable'], result['passed'], fresh),
                                 (stage, servable, False, None))
                args = run.call_args.args[0]
                self.assertEqual(args[:2], ['curl', '--disable'])
                self.assertEqual(args[args.index('--noproxy') + 1], '*')
                self.assertEqual(args[args.index('--proto') + 1], '=https')
                self.assertIn('test.invalid:443:127.0.0.1', args)
                self.assertNotIn('probe-fixture', ' '.join(args))
                self.assertIn(b'probe-fixture', run.call_args.kwargs['input'])
                self.assertNotIn('probe-fixture', json.dumps(result))

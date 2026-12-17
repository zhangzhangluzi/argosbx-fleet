import contextlib
import base64
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import bestcf_refresh
import seven_lkg
import subscription_health
import stash_refresh
import unified_lkg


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

            with patch.object(subscription_health, 'measure', side_effect=lambda c, path, batch, **kw: {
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

    def test_xhttp_uri_projection(self):
        node = dict(type='vless', network='xhttp', tls=True, servername='a.example')
        node['xhttp-opts'] = dict(path='/test', host='a.example', mode='packet-up')
        line = 'vless://id@a.example:443?type=xhttp&security=tls&sni=a.example&host=a.example&path=%2Ftest&mode=packet-up'
        subscription_health._check_xhttp(node, line)
        for bad in ('type=xhttp', 'security=tls', 'sni=a.example', 'host=a.example', 'path=%2Ftest', 'mode=packet-up'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                subscription_health._check_xhttp(node, line.replace(bad, bad + 'x'))
        with self.assertRaises(ValueError):
            subscription_health._check_xhttp(node, line + '&sni=a.example')

    def test_unified_transport_drift(self):
        matrix = self._matrix()
        key = 'stash-modern.yaml'
        for field, change in [('sni','wrong.invalid'), ('tls',True), ('network','ws'),
                              ('xhttp-opts',{'path':'/other'}), ('skip-cert-verify',True)]:
            obj = yaml.safe_load(matrix[key])
            obj['proxies'][1][field] = change
            changed = matrix[key].splitlines(keepends=True)[0] + yaml.safe_dump(obj).encode()
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'transport mismatch'):
                subscription_health.validate_matrix(self.cfg, {**matrix, key:changed})
        transport = subscription_health._transport
        self.assertEqual(transport({'sni':'EXAMPLE.org'}), transport({'servername':'example.org'}))
        with self.assertRaises(ValueError):
            transport({'sni':'example.org', 'servername':'wrong.invalid'})

    def _matrix(self, retired=False):
        self.cfg['country_prefixes'] = {'jp': ['JP-', 'tokyo-'], 'us': ['US-'], 'tw': ['TW-']}
        self.cfg['minimum_by_prefix'].update({'TW-': 1, 'tokyo-': 1})
        self.cfg['original_stash_url'] = 'https://raw.example.com:8443/' + 's' * 24 + '/download/collection/all?target=Stash'
        profile = yaml.safe_load(self.clash_yaml)
        profile['proxies'].extend([
            {'name': 'TW-1', 'type': 'trojan', 'server': 'd.example', 'port': 443},
            {'name': 'tokyo-1', 'type': 'vless', 'server': 'e.example', 'port': 443},
        ])
        for node in profile['proxies']:
            if node['type'] == 'vless':
                node['uuid'] = 'id'
            else:
                node['password'] = 'pw'
        members = {'地区-日本': ['JP-1', 'JP-2', 'tokyo-1'], '地区-美国': ['US-1'], '地区-台湾': ['TW-1']}
        if retired:
            profile['proxies'] = profile['proxies'][:3]
            members.pop('地区-台湾')
            members['地区-日本'].remove('tokyo-1')
        profile['proxy-groups'].extend({'name': k, 'proxies': v, 'type': 'url-test'} for k,v in members.items())
        groups = '\n'.join(k + ' = url-test, ' + ', '.join(v) + ', url=https://test.invalid/x, interval=1800'
                           for k,v in members.items())
        text = self.sr_config.decode().replace('Auto = url-test', 'Auto = select, 地区-日本\n' + groups)
        uris = self.sr_plain.splitlines() + [b'vless://id@e.example:443#tokyo-1']
        if retired:
            uris = uris[:3]
        full = yaml.safe_dump(profile).encode()
        header = (stash_refresh.MARKER + stash_refresh.update_url('stash', self.cfg['url']) + '\n').encode()
        profile['proxies'][0]['auth'] = profile['proxies'][0].pop('password')
        modern = header + yaml.safe_dump(profile).encode()
        profile['proxies'].pop(1)
        members['地区-日本'].remove('JP-2')
        return {'clash.yaml': full, 'stash-modern.yaml': modern, 'stash-legacy.yaml': header + yaml.safe_dump(profile).encode(),
                'shadowrocket.txt': b'\n'.join(uris), 'shadowrocket-config.conf': text.encode(),
                'shadowrocket-jp.txt': b'\n'.join(uris[:2] + uris[4:]), 'shadowrocket-us.txt': uris[2],
                **({} if retired else {'shadowrocket-tw.txt': uris[3]})}

    def test_per_country_membership_disallows_duplicates_mixed_or_incomplete_sources(self):
        matrix = self._matrix()
        minimum = self.cfg['minimum_by_prefix']
        japan = matrix['shadowrocket-jp.txt']
        for sample in (japan + b'\n' + matrix['shadowrocket-us.txt'], japan.splitlines()[0],
                       japan + b'\n' + japan, b'\n'.join(japan.splitlines()[:2])):
            with self.assertRaises(ValueError):
                subscription_health.checked_variant(sample, 'shadowrocket-jp', minimum)
        no_tw = b'\n'.join(x for x in matrix['shadowrocket.txt'].splitlines() if b'#TW-' not in x)
        with self.assertRaises(ValueError):
            subscription_health.checked_variant(no_tw, 'shadowrocket', minimum)

    def test_cross_format_membership_and_country_uri_credentials(self):
        matrix = self._matrix()
        subscription_health.validate_matrix(self.cfg, matrix)
        for key, before, after in [('shadowrocket-jp.txt', b'pw@', b'other@'),
                                   ('shadowrocket-config.conf', b', tokyo-1', b''),
                                   ('stash-modern.yaml', b'tokyo-1', b'tokyo-2'),
                                   ('stash-modern.yaml', b'e.example', b'f.example'),
                                   ('stash-legacy.yaml', b'e.example', b'f.example'),
                                   ('stash-legacy.yaml', b'TW-1', b'JP-1')]:
            candidate = matrix[key].replace(before, after)
            self.assertNotEqual(candidate, matrix[key])
            with self.subTest(key=key), self.assertRaises(ValueError):
                subscription_health.validate_matrix(self.cfg, {**matrix, key: candidate})

    def test_country_and_unified_uri_cannot_drift_together_from_yaml(self):
        matrix = self._matrix()
        for replacement in (b'id@other.example:443', b'id@c.example:80', b'other@c.example:443',
                            b'id@c.example:0', b'id@c.example:99999', b'id@c.example:bad',
                            b'id@c.example', b'@c.example:443', b'id@:443'):
            changed = {k: v.replace(b'id@c.example:443', replacement) if k.endswith('.txt') else v
                       for k, v in matrix.items()}
            with self.subTest(replacement=replacement), self.assertRaises(ValueError):
                subscription_health.validate_matrix(self.cfg, changed)
        for key, before, after in [('clash.yaml', b'uuid: id', b'uuid: different'),
                                   ('stash-modern.yaml', b'auth: pw', b'auth: bad'),
                                   ('stash-legacy.yaml', b'auth: pw', b'auth: changed'),
                                   ('clash.yaml', b'type: vless', b'type: vmess'),
                                   ('stash-modern.yaml', b'uuid: id', b'uuid: other')]:
            changed = matrix[key].replace(before, after)
            self.assertNotEqual(changed, matrix[key])
            with self.subTest(key=key, before=before), self.assertRaises(ValueError):
                subscription_health.validate_matrix(self.cfg, {**matrix, key: changed})

    def test_endpoint_formats_preserve_common_identity(self):
        def encoded(value):
            return base64.urlsafe_b64encode(value.encode()).decode().rstrip('=')

        vmess = encoded(json.dumps({'ps': 'JP-1', 'add': 'A.example', 'port': '443', 'id': 'identifier'}))
        self.assertEqual(subscription_health.decode_uri_lines(('vmess://' + vmess).encode())[1], ['JP-1'])
        for line, kind, value in [
            ('vmess://' + vmess, 'vmess', 'identifier'),
            ('vmess://identifier@a.example:443?type=ws#JP-1', 'vmess', 'identifier'),
            ('ss://' + encoded('method:pw:@') + '@A.example:443#JP-1', 'ss', 'pw:@'),
            ('ss://' + encoded('method:pw@a.example:443') + '#JP-1', 'ss', 'pw'),
            ('ss://method:p%40ss@A.example:443#JP-1', 'ss', 'p@ss'),
            ('hy2://p%40ss@a.example:443#JP-1', 'hysteria2', 'p@ss'),
            ('anytls://pw@a.example:443#JP-1', 'anytls', 'pw')]:
            with self.subTest(kind=kind):
                self.assertEqual(subscription_health.uri_identity(line), (kind, 'a.example', 443, value))
        self.assertEqual(subscription_health.uri_identity('hysteria2://pw@[2001:db8::2]:443#JP-1'),
                         subscription_health.yaml_identity({'type': 'hysteria2', 'auth': 'pw',
                                                            'server': '2001:0db8::2', 'port': 443}))
        with self.assertRaises(ValueError):
            subscription_health.yaml_identity({'type': 'hysteria2', 'auth': 'pw', 'password': 'other',
                                               'server': 'a.example', 'port': 443})

    def test_rule_and_policy_references_are_resolved(self):
        matrix = self._matrix()
        key = 'shadowrocket-config.conf'
        for before, after in [('FINAL,Auto', 'FINAL,unknown'), ('[Rule]', '# [Rule]'),
                              ('FINAL,Auto', 'FINAL,Auto\nFINAL,DIRECT'),
                              ('Auto = select, 地区-日本', 'Auto = select, unknown'),
                              ('Auto = select, 地区-日本', 'Auto = select, Auto'),
                              ('GEOIP,CN,DIRECT', '# GEOIP,CN,DIRECT')]:
            changed = matrix[key].replace(before.encode(), after.encode())
            self.assertNotEqual(changed, matrix[key])
            with self.subTest(case=after), self.assertRaises(ValueError):
                subscription_health.validate_matrix(self.cfg, {**matrix, key: changed})

    def test_stash_directive_checked_on_each_entry_before_yaml_normalization(self):
        matrix = self._matrix()
        for fmt in ['stash-modern', 'stash-legacy']:
            first, body = matrix[fmt + '.yaml'].split(b'\n', 1)
            for header in [first + b'\n', b'', first + b'\n' + first + b'\n',
                           first.replace(b'a' * 24, b'b' * 24) + b'\n']:
                expected = header == first + b'\n'
                reply = subprocess.CompletedProcess([], 0, header + body +
                        b'\n200 0 0.01 0.02 0.03 0.04 0.05\t\t0123456789abcdef-hkg\tDynamic\t')
                for path in ('public', 'original-download'):
                    capture = {}
                    with self.subTest(path=path, fmt=fmt, expected=expected), \
                            patch.object(subscription_health.subprocess, 'run', return_value=reply):
                        result = subscription_health.measure_variant(
                            self.cfg, path, variant=fmt, capture=capture)
                        self.assertEqual((result['cf_colo'], result['cf_cache_status']), ('HKG', 'DYNAMIC'))
                        self.assertIs(result['passed'], expected)
                        self.assertEqual(bool(capture), expected)
                        self.assertNotIn('https://', json.dumps(result))

    def test_bad_original_url_and_missing_prefix_minimum(self):
        self._matrix()
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / 'config.json'
            for override in [
                {'minimum_by_prefix': {'JP-': 2, 'US-': 1, 'tokyo-': 1}},
                {'original_stash_url': self.cfg['original_stash_url'] + '&target=URI'},
                {'country_prefixes': {'jp': ['JP-', 'tokyo-'], 'us': ['US-', 'TW-'], 'tw': ['TW-']}},
            ]:
                file.write_text(json.dumps({**self.cfg, **override}))
                with self.assertRaises(ValueError):
                    subscription_health.read_config(file)

    def test_one_existing_timer_retries_failed_batches_earlier(self):
        with tempfile.TemporaryDirectory() as directory:
            config, state = Path(directory) / 'cfg', Path(directory) / 'state'
            config.write_text(json.dumps(self.cfg))
            for last_ok, age, expected in ((False, 299, False), (False, 300, True),
                                           (True, 300, False), (True, 1800, True)):
                state.write_text(json.dumps({'last_started': 100, 'passed': last_ok}))
                before = state.read_bytes()
                with patch.object(subscription_health.time, 'time', return_value=100 + age), \
                        patch.object(subscription_health, 'measure', return_value={
                            'passed': True, 'profile_sha256': 'good'}) as measure:
                    self.assertEqual(subscription_health.main(config, state), 0)
                self.assertEqual(measure.called, expected)
                if not expected:
                    self.assertEqual(state.read_bytes(), before)

    def test_deadline_stops_network_calls(self):
        with patch.object(subscription_health.time, 'monotonic', return_value=99), \
                patch.object(subscription_health, 'measure') as request:
            row = subscription_health._probe(self.cfg, 'public', 'batch', 100)
        request.assert_not_called()
        self.assertEqual(row['stage'], 'batch_deadline')
        self.assertFalse(row['passed'])

    def test_publish_failure_and_missing_public_generation_retry_full_batch_after_five_minutes(self):
        matrix = self._matrix()
        with tempfile.TemporaryDirectory() as temp, patch.object(subscription_health, 'emit'):
            root = Path(temp)
            state, config, src, dest = root/'last.json', root/'config.json', root/'lkg', root/'public'
            config.write_text(json.dumps(self.cfg))

            def read(config, path, batch, *, timeout, variant, capture, override_url):
                if capture is not None:
                    asset = subscription_health.variant_spec(variant)[2]
                    capture[asset] = matrix[asset]
                return {'variant': variant, 'path': path, 'passed': True, 'profile_sha256': 'good'}

            def run(now, expected_calls, *, fail=False):
                with patch.object(subscription_health.time, 'time', return_value=now), \
                        patch.dict(os.environ, INVOCATION_ID='i' + str(now)), \
                        patch.object(subscription_health, 'measure_variant', side_effect=read) as probe, \
                        patch.object(subscription_health, 'measure', return_value={
                            'passed': True, 'profile_sha256': 'good'}) as measure:
                    unified_lkg.observe_public(root, dest)
                    self.assertEqual(subscription_health.main(config, state, lkg_dir=src,
                                                              countries=('jp', 'us', 'tw')), 0)
                    self.assertEqual(measure.call_count + probe.call_count, expected_calls)
                    if fail:
                        with patch.object(unified_lkg, '_publish', side_effect=OSError), self.assertRaises(OSError):
                            unified_lkg.sync(src, dest)
                    else:
                        response = unified_lkg.sync(src, dest)
                        self.assertEqual(response['synced'], 8 if expected_calls else 0)
                        unified_lkg.observe_public(root, dest)
                    return json.loads(state.read_text())['batch']

            first = run(100000, 13)
            self.assertEqual(run(100300, 0), first)
            failed = run(101800, 13, fail=True)
            self.assertNotEqual(failed, first)
            self.assertEqual(run(102099, 0), failed)
            self.assertEqual(unified_lkg.load(dest)[0]['batch'], first)
            fresh = run(102100, 13)
            self.assertNotEqual(failed, fresh)
            self.assertEqual(unified_lkg.load(dest)[0]['batch'], fresh)
            (dest / 'active').unlink()
            self.assertNotEqual(run(102400, 13), fresh)

    def test_both_stash_downloads_must_agree(self):
        matrix = self._matrix()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / 'config.json'
            config.write_text(json.dumps(self.cfg))

            def read(config, path, batch, *, timeout, variant, capture, override_url):
                if capture is not None:
                    capture.update(matrix)
                digest = 'changed' if path == 'original-download' else 'good'
                return {'variant': variant, 'path': path, 'passed': True, 'profile_sha256': digest}

            with patch.object(subscription_health, 'measure_variant', side_effect=read), \
                    patch.object(subscription_health, 'measure', return_value={
                        'passed': True, 'profile_sha256': 'good'}), patch('unified_lkg.stage') as stage:
                self.assertEqual(subscription_health.main(config, root/'state.json', lkg_dir=root/'stage',
                                                          countries=('jp', 'us', 'tw')), 1)
            stage.assert_not_called()
            self.assertEqual(json.loads((root/'state.json').read_text())['reason'], 'profile_mismatch')

    def test_matrix_lkg_staging_sync_and_preserves_good_cache_on_failure(self):
        import unified_lkg
        matrix = self._matrix()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cfg_path = root / 'sub.json'
            cfg_path.write_text(json.dumps(self.cfg))
            state = root / 'state.json'
            stage = root / 'stage'
            pub = root / 'pub'
            calls = []
            log = io.StringIO()

            def fake_run(cmd, **kwargs):
                url = json.loads(kwargs['input'].decode().split('=', 1)[1])
                self.assertNotIn('s' * 24, repr(cmd))
                ua = cmd[cmd.index('--user-agent') + 1]
                calls.append(url)
                footer = b'\n200 0 0.01 0.02 0.03 0.04 0.05'
                if url == self.cfg['original_stash_url'] and calls.count(url) == 1:
                    return subprocess.CompletedProcess(cmd, 28, b'\n000 0 0.01 0.02 0 0 5', b'')
                if 'format=stash' in url or url == self.cfg['original_stash_url']:
                    name = 'stash-legacy.yaml' if 'Stash/3.4.0' in ua else 'stash-modern.yaml'
                elif '?format=shadowrocket' in url:
                    name = subscription_health.variant_spec(url.split('format=')[1])[2]
                else:
                    name = 'clash.yaml'
                return subprocess.CompletedProcess(cmd, 0, matrix[name] + footer, b'')

            def run(force):
                return subscription_health.main(cfg_path, state, force=force, lkg_dir=stage,
                                                countries=('jp', 'us', 'tw'))

            with patch.object(subscription_health.subprocess, 'run', side_effect=fake_run), \
                    patch.object(subscription_health.time, 'sleep'), contextlib.redirect_stdout(log):
                self.assertEqual(run(True), 0, log.getvalue())
                report = json.loads(state.read_text())
                self.assertTrue(report['staged'])
                self.assertEqual(report['recovered'], 1)
                row = next(r for r in report['variants'] if r['path'] == 'original-download')
                self.assertEqual(row['first_attempt']['stage'], 'tls')
                self.assertEqual(row['first_attempt']['elapsed_ms']['total'], 5000)
                self.assertEqual(calls.count(self.cfg['original_stash_url']), 3)
                self.assertEqual([r['variant'] for r in report['variants'] if r['path'] == 'original-download'],
                                 ['stash-modern', 'stash-legacy'])
                self.assertNotIn('s' * 24, state.read_text() + log.getvalue())
                self.assertIn('"stage":"tls"', log.getvalue())
                previous = (stage / 'active').resolve()
                for name in matrix:
                    self.assertEqual((stage / 'active' / name).read_bytes(), matrix[name])
                    self.assertEqual((stage / 'active' / name).stat().st_mode & 0o777, 0o600)
                (stage / 'evil.txt').write_text('ignore')
                synced = unified_lkg.sync(stage, pub)
                self.assertEqual(synced['synced'], 8)
                self.assertFalse((pub / 'active' / 'evil.txt').exists())
                for name in matrix:
                    self.assertEqual((pub / 'active' / name).read_bytes(), matrix[name])
                    self.assertEqual((pub / 'active' / name).stat().st_mode & 0o777, 0o640)

                matrix['shadowrocket-jp.txt'] = matrix['shadowrocket-jp.txt'].replace(b'pw@', b'changed@')
                self.assertEqual(run(True), 1)
                self.assertEqual(json.loads(state.read_text())['reason'], 'country_or_client_projection')
                matrix['stash-legacy.yaml'] = b'invalid'
                self.assertEqual(run(True), 1)
                self.assertFalse(json.loads(state.read_text())['staged'])
                call_count = len(calls)
                self.assertEqual(run(False), 0)
                self.assertEqual(len(calls), call_count)
                self.assertEqual((stage / 'active').resolve(), previous)
                self.assertEqual(unified_lkg.sync(stage, pub)['synced'], 0)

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

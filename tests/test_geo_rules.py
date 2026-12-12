import copy
import json
import re
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import ad_delivery
import country_routes
import geo_rules
import standard_rule_source


def make_mrs(header_hex, count):
    payload = bytes.fromhex(header_hex) + struct.pack('>q', count) + b'\x00'
    return subprocess.check_output(
        ['node', '-e', 'const fs=require("node:fs"),zlib=require("node:zlib");'
                       'process.stdout.write(zlib.zstdCompressSync(fs.readFileSync(0)));'],
        input=payload,
    )


class GeoRulesTests(unittest.TestCase):
    def setUp(self):
        self.config = {
            'subscription': {
                'backend_url': 'https://sub-tg01.example.com:8443',
                'public_url': 'https://sub.example.com:8443/s/token-fixture-1234567890',
            }
        }
        self.blobs = {
            'cn-domain': make_mrs('4d52530100', geo_rules.MIN_COUNTS['cn-domain']),
            'cn-ip': make_mrs('4d52530101', geo_rules.MIN_COUNTS['cn-ip']),
            'chinamax': (''.join(f'example{i}.cn\n' for i in range(geo_rules.MIN_COUNTS['chinamax']))).encode(),
        }
        self.snapshot = {
            kind: {
                'sha256': geo_rules.sha(raw),
                'count': geo_rules.MIN_COUNTS[kind],
                'bytes': len(raw),
            }
            for kind, raw in self.blobs.items()
        }

    def test_validate_mrs_and_chinamax(self):
        self.assertEqual(geo_rules.validate_mrs(self.blobs['cn-domain'], 'domain', 10000), 10000)
        self.assertEqual(geo_rules.validate_mrs(self.blobs['cn-ip'], 'ipcidr', 1000), 1000)
        with self.assertRaises(ValueError):
            geo_rules.validate_mrs(self.blobs['cn-ip'], 'domain', 1000)
        with self.assertRaises(ValueError):
            geo_rules.validate_mrs(make_mrs('4d52530100', 5), 'domain', 10000)
        with self.assertRaises(ValueError):
            geo_rules.validate_mrs(b'not-zstd', 'domain', 1)

        with_comments = b'# comment\n\n.baidu.com\n' + self.blobs['chinamax']
        self.assertEqual(geo_rules.validate_chinamax(with_comments), geo_rules.MIN_COUNTS['chinamax'] + 1)
        for bad in (b'<!doctype html><html>blocked</html>', b'example.cn\n', b'DOMAIN-SUFFIX,baidu.com\n' * 10000):
            with self.assertRaises(ValueError):
                geo_rules.validate_chinamax(bad)

    def test_store_assets_preserves_prior_digests_and_rejects_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            old_names = []
            for idx in range(4):
                name = f'cn-domain-{idx:064x}.mrs'
                old = root / name
                old.write_bytes(b'old')
                old_names.append(old)
            written = geo_rules.store_assets(self.snapshot, self.blobs, root=root)
            active = root / written['cn-domain']
            self.assertTrue(active.exists())
            self.assertEqual(active.stat().st_mode & 0o777, 0o644)
            remaining = [p for p in root.iterdir() if p.name.startswith('cn-domain-')]
            self.assertCountEqual(remaining, [active, *old_names])
            self.assertTrue(all(path.read_bytes() == b'old' for path in old_names))

            bad_blobs = dict(self.blobs, chinamax=b'tampered')
            with self.assertRaises(ValueError):
                geo_rules.store_assets(self.snapshot, bad_blobs, root=root)

    def test_pending_delivery_leaves_rule_assets_and_routes_untouched(self):
        previous = copy.deepcopy(self.snapshot)
        previous['cn-domain']['sha256'] = '0' * 64
        active = {'content': json.dumps({'snapshot': previous})}
        settings = {'backend_url': self.config['subscription']['backend_url']}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            journal = root / 'geo-delivery-journal.json'
            journal.write_text('{}')
            with patch.object(ad_delivery, 'CONFIG', root / 'ad-publisher.json'), \
                    patch.object(ad_delivery, 'get', return_value=active), \
                    patch.object(geo_rules, 'fetch', return_value=(self.snapshot, self.blobs)), \
                    patch.object(geo_rules, 'store_assets') as store, \
                    patch.object(country_routes, 'stage_geo') as stage:
                with self.assertRaisesRegex(ValueError, '未完成发布事务'):
                    geo_rules.refresh_if_configured(settings)
            store.assert_not_called()
            stage.assert_not_called()
            self.assertEqual(journal.read_text(), '{}')

    def test_rewrite_providers_and_shadowrocket_chinamax(self):
        profile = {
            'rule-providers': {
                '国内域名': {'url': 'https://raw.githubusercontent.com/old/cn.mrs', 'path': './rules/cn.mrs'},
                '国内IP': {'url': 'https://raw.githubusercontent.com/old/ip.mrs', 'path': './rules/ip.mrs'},
            }
        }
        geo_rules.use_providers(profile, self.config, self.snapshot)
        expected_domain = geo_rules.asset_url(self.config, 'cn-domain', self.snapshot)
        expected_ip = geo_rules.asset_url(self.config, 'cn-ip', self.snapshot)
        self.assertEqual(profile['rule-providers']['国内域名']['url'], expected_domain)
        self.assertEqual(profile['rule-providers']['国内IP']['url'], expected_ip)
        self.assertTrue(profile['rule-providers']['国内域名']['path'].endswith('.mrs'))

        sr_raw = f"[Rule]\nDOMAIN-SET,{geo_rules.UPSTREAM['chinamax']},DIRECT\nGEOIP,CN,DIRECT\n"
        updated = geo_rules.replace_shadowrocket_chinamax(sr_raw, self.config, self.snapshot)
        expected_china = geo_rules.asset_url(self.config, 'chinamax', self.snapshot)
        self.assertIn(f'DOMAIN-SET,{expected_china},DIRECT', updated)
        # Re-applying stays idempotent and handles already hosted geo asset URLs cleanly.
        self.assertEqual(geo_rules.replace_shadowrocket_chinamax(updated, self.config, self.snapshot), updated)

    def test_refresh_if_configured_updates_and_recovers(self):
        old_blobs = {
            'cn-domain': make_mrs('4d52530100', geo_rules.MIN_COUNTS['cn-domain'] + 1),
            'cn-ip': make_mrs('4d52530101', geo_rules.MIN_COUNTS['cn-ip'] + 1),
            'chinamax': (''.join(f'old{i}.cn\n' for i in range(geo_rules.MIN_COUNTS['chinamax']))).encode(),
        }
        old_snap = {
            k: {'sha256': geo_rules.sha(v), 'count': geo_rules.MIN_COUNTS[k] + (0 if k == 'chinamax' else 1), 'bytes': len(v)}
            for k, v in old_blobs.items()
        }
        origin = 'https://sub-tg01.example.com:8443'
        ads_url = f'{origin}/rules/ad/ads-' + 'a' * 64 + '.mrs'
        sr_ads_url = f'{origin}/api/file/shadowrocket-ads'
        jp_sr_ads_url = f'{origin}/share/file/jp-shadowrocket-ads?token=abc'
        china_old = geo_rules.UPSTREAM['chinamax']
        clash_js = (
            "function operator(input) { const config="
            + json.dumps({
                'rule-providers': {
                    '广告域名': {'url': ads_url, 'path': './rules/ads.mrs'},
                    '国内域名': {'url': geo_rules.UPSTREAM['cn-domain'], 'path': './rules/cn.mrs'},
                    '国内IP': {'url': geo_rules.UPSTREAM['cn-ip'], 'path': './rules/ip.mrs'},
                }
            }, ensure_ascii=False)
            + "; return config; }"
        )
        sr_js = (
            "function operator(input) {\n"
            "  input.$content = "
            + json.dumps(f"[General]\nbypass-system = true\n[Rule]\nDOMAIN-SET,{jp_sr_ads_url},REJECT\nDOMAIN-SET,{china_old},DIRECT\n")
            + ";\n  return input;\n}"
        )
        files = {
            geo_rules.STATE_FILE: {'name': geo_rules.STATE_FILE, 'content': json.dumps({'snapshot': old_snap})},
            'clash': {'name': 'clash', 'process': [{'type': 'Script Operator', 'args': {'content': clash_js}}]},
            'stash': {'name': 'stash', 'process': [{'type': 'Script Operator', 'args': {'content': clash_js}}]},
            'shadowrocket-config': {
                'name': 'shadowrocket-config',
                'content': f"[Rule]\nDOMAIN-SET,{sr_ads_url},REJECT\nDOMAIN-SET,{china_old},DIRECT\n",
            },
            'jp-clash': {'name': 'jp-clash', 'process': [{'type': 'Script Operator', 'args': {'content': clash_js}}]},
            'jp-stash': {'name': 'jp-stash', 'process': [{'type': 'Script Operator', 'args': {'content': clash_js}}]},
            'jp-shadowrocket-config': {'name': 'jp-shadowrocket-config', 'process': [{'type': 'Script Operator', 'args': {'content': sr_js}}]},
        }

        def fake_api(_cfg, path, body=None, method=None):
            name = path.rsplit('/', 1)[-1]
            if method == 'PATCH':
                files[name] = copy.deepcopy(body)
                return body
            raise AssertionError(path)

        settings = {
            'backend_url': origin,
            'aggregates': [
                {'prefix': ''},
                {'prefix': 'jp-', 'ads_url': f'{origin}/share/file/jp-shadowrocket-ads?token=abc'},
            ],
        }
        initial_files = copy.deepcopy(files)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.object(ad_delivery, 'CONFIG', root / 'ad-publisher.json'), \
                    patch.object(geo_rules, 'GEO_ROOT', root / 'geo-rules'), \
                    patch.object(geo_rules, 'fetch', return_value=(self.snapshot, self.blobs)), \
                    patch.object(geo_rules, 'check_assets'), \
                    patch.object(country_routes, 'stage_geo'), \
                    patch.object(country_routes, 'geo_finish'), \
                    patch.object(ad_delivery, 'get', side_effect=lambda _a, _k, n: copy.deepcopy(files.get(n))), \
                    patch.object(ad_delivery, 'request', side_effect=fake_api):
                out = geo_rules.refresh_if_configured(settings)
                self.assertTrue(out['changed'])
                self.assertTrue((root / 'geo-rules' / geo_rules.asset_name('cn-domain', self.snapshot['cn-domain'])).exists())
                self.assertIn(geo_rules.asset_name('chinamax', self.snapshot['chinamax']), files['shadowrocket-config']['content'])
                self.assertIn(geo_rules.asset_name('cn-ip', self.snapshot['cn-ip']), files['jp-stash']['process'][0]['args']['content'])
                self.assertEqual(json.loads(files[geo_rules.STATE_FILE]['content'])['snapshot'], self.snapshot)

                # Simulate failure on last PATCH so publication recovery restores all previous files.
                files = copy.deepcopy(initial_files)
                calls = 0

                def fail_patch(cfg, path, body=None, method=None):
                    nonlocal calls
                    if method == 'PATCH':
                        calls += 1
                        if calls == 7:
                            raise RuntimeError('injected patch abort')
                    return fake_api(cfg, path, body, method)

                with patch.object(ad_delivery, 'request', side_effect=fail_patch):
                    with self.assertRaisesRegex(RuntimeError, 'injected'):
                        geo_rules.refresh_if_configured(settings)
                self.assertEqual(files, initial_files)

    def test_standard_rule_source_accepts_hosted_geo_urls(self):
        origin = 'https://sub-tg01.example.com:8443'
        h = '0' * 64
        profile = {
            'rules': ['DOMAIN,example.com,DIRECT'] * 20,
            'rule-providers': {
                '广告域名': {'type': 'http', 'behavior': 'domain', 'format': 'mrs',
                             'url': f'{origin}/rules/ad/ads-{h}.mrs', 'path': './rules/ads.mrs'},
                '国内域名': {'type': 'http', 'behavior': 'domain', 'format': 'mrs',
                             'url': f'{origin}/rules/geo/cn-domain-{h}.mrs', 'path': './rules/cn.mrs'},
                '国内IP': {'type': 'http', 'behavior': 'ipcidr', 'format': 'mrs',
                           'url': f'{origin}/rules/geo/cn-ip-{h}.mrs', 'path': './rules/ip.mrs'},
            },
        }
        cleaned = standard_rule_source.sanitize(profile, origin)
        self.assertEqual(cleaned['rule-providers']['国内域名']['url'], f'{origin}/rules/geo/cn-domain-{h}.mrs')
        profile['rule-providers']['国内IP']['url'] = 'https://evil.example.com/cn.mrs'
        with self.assertRaises(ValueError):
            standard_rule_source.sanitize(profile, origin)

    def test_caddy_geo_and_lkg_render(self):
        base = (
            'sub.example.com:8443 {\n'
            ' import /etc/caddy-sub/argosbx.caddy\n'
            ' # BEGIN FLEET AD RULES\n'
            ' handle /rules/ad/* { file_server }\n'
            ' # END FLEET AD RULES\n'
            ' # BEGIN TI UNIFIED SUBSCRIPTION\n'
            ' @ti_unified path_regexp ti_unified ^/s/SECRET_TOKEN_1234567890$\n'
            ' handle @ti_unified {\n'
            '  reverse_proxy 127.0.0.1:3001\n'
            ' }\n'
            ' # END TI UNIFIED SUBSCRIPTION\n'
            '}\n'
        )
        geo = country_routes.geo_render(base)
        self.assertIn('/rules/geo/', geo)
        self.assertEqual(country_routes.geo_render(geo), geo)

        lkg = country_routes.lkg_render(geo)
        self.assertIn('@ti_unified path_regexp ti_unified ^/s/SECRET_TOKEN_1234567890$', lkg)
        self.assertIn('vars fleet_lkg_format {query.format}', lkg)
        self.assertIn('import fleet_lkg_upstream_errors', lkg)
        self.assertIn('X-Subscription-Fallback lkg-cache', lkg)
        self.assertIn('status 200', lkg)
        self.assertIn('fleet_lkg_file stash-legacy.yaml', lkg)
        self.assertIn('fleet_lkg_file stash-modern.yaml', lkg)
        self.assertIn('fleet_lkg_file shadowrocket-config.conf', lkg)
        self.assertIn('fleet_lkg_file {http.vars.fleet_lkg_format}.txt', lkg)
        # Ensure Stash legacy regex matches legacy UAs and NOT Stash/3.6.0.
        pat = re.compile(country_routes.LKG_LEGACY_STASH)
        self.assertTrue(pat.search('Stash/3.4.0 CFNetwork'))
        self.assertTrue(pat.search('Stash/3.5.0'))
        self.assertTrue(pat.search('StashMac/4.2.0'))
        self.assertTrue(pat.search('Stash/4.2.0 Darwin'))
        self.assertIsNone(pat.search('Stash/3.6.0'))
        self.assertIsNone(pat.search('StashMac/4.3.0'))
        # Replacing an existing LKG block stays idempotent.
        self.assertEqual(country_routes.lkg_render(lkg), lkg)
        raw = '/PRIVATE_DOWNLOAD_TOKEN_1234567890/download/collection/all'
        with_raw = country_routes.lkg_render(geo, raw_path=raw)
        self.assertIn('handle ' + raw + ' {', with_raw)
        self.assertLess(with_raw.index('handle ' + raw), with_raw.index('import /etc/caddy-sub/argosbx.caddy'))
        self.assertEqual(country_routes.lkg_render(with_raw, raw_path=raw), with_raw)


if __name__ == '__main__':
    unittest.main()

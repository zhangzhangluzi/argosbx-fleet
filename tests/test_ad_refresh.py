"""Regression tests for managed ad exceptions and failed rule releases."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import ad_delivery
import ad_rules
from dns_policy import (console_dns, shadowrocket_play_policy, use_lark_docs,
                        use_shadowrocket_lark_docs)
from unified_external import patch_shadowrocket


class AdRefreshTests(unittest.TestCase):
    def test_external_shadowrocket_updates_only_the_managed_assignment(self):
        prefix = 'external-seven-'
        settings = {'backend_url': 'https://subscriptions.example/fixture',
                    'external_ads_url': 'https://subscriptions.example/share/file/external-seven-shadowrocket-ads'}
        anchor = 'DOMAIN-SET,' + ad_delivery.ads_url(settings, prefix) + ',REJECT'
        old = use_shadowrocket_lark_docs(
            '[General]\n[Rule]\nDOMAIN,old.example,DIRECT\n' + anchor + '\nGEOIP,CN,DIRECT\nMATCH,日常线路\n')
        decode = ' input.$content = ' + json.dumps(old, ensure_ascii=False)
        tail = "+'\\n'+lines.join('\\n');\n input.$content=input.$content.replace(/^example$/m,'');\n"
        unrelated = ' input.$content = ' + json.dumps(old.replace(anchor, 'DOMAIN,other.example,REJECT')) + ';\n'
        script = unrelated + decode + tail
        original = {'process': [{'type': 'Script Operator', 'args': {'content': script}}]}
        after = ad_delivery.candidate(original, settings, {'old.example': 'DIRECT'},
                                      {'new.example': '日常线路'}, {}, prefix, 'shadowrocket-config')
        expected = old.replace('DOMAIN,old.example,DIRECT', 'DOMAIN,new.example,日常线路')
        self.assertEqual(shadowrocket_play_policy(expected), expected)
        self.assertEqual(after['process'][0]['args']['content'],
                         unrelated + ' input.$content = ' + json.dumps(expected, ensure_ascii=False) + tail)
        self.assertEqual(original['process'][0]['args']['content'], script)
        for other in (unrelated, script + decode + ';\n'):
            with self.subTest(has_ambiguous_profile=other != unrelated), self.assertRaisesRegex(
                    ValueError, '托管广告配置不唯一或缺失'):
                ad_delivery.patch_shadowrocket_literal(other, anchor, lambda value: value)

    def test_native_shadowrocket_refreshes_static_and_dynamic_profiles(self):
        settings = {'backend_url': 'https://subscriptions.example/fixture'}
        anchor = 'DOMAIN-SET,' + ad_delivery.ads_url(settings, '') + ',REJECT'
        original = {'content': '[General]\n[Rule]\n' + anchor + '\nMATCH,日常线路\n[Proxy Group]\n'}
        dynamic = patch_shadowrocket(original, {'日本': ['JP']}, ['地区-日本'], 1800)
        for before, key in ((original, 'content'), (dynamic, 'process')):
            with self.subTest(profile=key):
                after = ad_delivery.candidate(before, settings, {}, {'new.example': 'DIRECT'},
                                              {}, '', 'shadowrocket-config')
                self.assertIn('DOMAIN,new.example,DIRECT', str(after[key]))
                self.assertNotIn('DOMAIN,new.example,DIRECT', str(before[key]))

    def test_route_and_dns_add_remove_and_retarget_in_both_yaml_formats(self):
        old = {'old.example': 'DIRECT', 'move.example': '日常线路'}
        new = {'analytics.google.com': '日常线路', 'move.example': 'DIRECT'}
        before = ['DST-PORT,53,REJECT', 'DOMAIN,old.example,DIRECT',
                  'DOMAIN,move.example,日常线路', 'DOMAIN,unrelated.example,DIRECT',
                  ad_rules.AD_RULE, 'MATCH,日常线路']
        expected = ['DST-PORT,53,REJECT', 'DOMAIN,analytics.google.com,日常线路',
                    'DOMAIN,move.example,DIRECT', 'DOMAIN,unrelated.example,DIRECT',
                    ad_rules.AD_RULE, 'MATCH,日常线路']
        self.assertEqual(ad_delivery.replace_exceptions(before, old, new, ad_rules.AD_RULE), expected)
        for client in ('clash', 'stash'):
            unrelated = {'unrelated.example': ['https://example.test/dns-query']}
            policy = {**unrelated, **console_dns(client, old)}
            ad_delivery.replace_dns(policy, client, old, new)
            self.assertEqual(policy, {**unrelated, **console_dns(client, new)})
        with self.assertRaises(ValueError):
            ad_delivery.replace_exceptions(['DOMAIN,old.example,REJECT', ad_rules.AD_RULE],
                                           old, new, ad_rules.AD_RULE)

    def test_kuku_template_migration_and_scheduled_refresh(self):
        import dns_policy as dp
        for client in ('clash', 'stash'):
            for prefix in ('', 'external-seven-'):
                profile = {'rules': ['DST-PORT,53,REJECT', ad_rules.AD_RULE, 'MATCH,日常线路'],
                           'dns': {'nameserver-policy': {}},
                           'rule-providers': {'广告域名': {'url': 'https://example.test/old.mrs'}}}
                script = 'const config=' + json.dumps(profile) + ';input.$content=config;'
                obj = {'process': [{'type': 'Script Operator', 'args': {'content': script}}]}
                upgraded = ad_delivery.upgrade_download_template(obj, client)
                self.assertEqual(ad_delivery.upgrade_download_template(upgraded, client), upgraded)
                refreshed = ad_delivery.candidate(upgraded, {'backend_url': 'https://example.test/sub'},
                                                  {}, {'new.example': 'DIRECT'}, {'mrs_sha256': 'a'*64},
                                                  prefix, client)
                script = refreshed['process'][0]['args']['content']
                value, _ = json.JSONDecoder().raw_decode(script.removeprefix('const config='))
                rules = value['rules']
                self.assertLess(rules.index(dp.KUKU_RULE), rules.index(ad_rules.AD_RULE))
                self.assertEqual(rules.count(dp.REMOTE_CONTROL_RULE), int(client == 'clash'))
                self.assertIn('+.kukuvm.com', value['dns']['fake-ip-filter'])
                self.assertEqual(value['dns']['fake-ip-filter'].count(dp.SCHOLAR_VALIDATION_HOST),
                                 int(client == 'clash'))
                self.assertEqual(value['dns']['nameserver-policy']['+.kukuvm.com'],
                                 [u + ('#DIRECT' if client == 'clash' else '') for u in dp.DOMESTIC_RESOLVERS])

    def test_ad_refresh_preserves_lark_routes_and_dns_in_both_yaml_formats(self):
        settings = {'backend_url': 'https://subscriptions.example/fixture'}
        previous = {'old.example': 'DIRECT'}
        desired = {'new.example': '日常线路'}
        snapshot = {'mrs_sha256': 'a' * 64}
        for client in ('clash', 'stash'):
            with self.subTest(client=client):
                profile = use_lark_docs({
                    'rules': ['DOMAIN,old.example,DIRECT', ad_rules.AD_RULE, 'RULE-SET,国内域名,DIRECT'],
                    'dns': {'nameserver-policy': console_dns(client, previous)},
                    'rule-providers': {'广告域名': {'url': 'https://example.test/old.mrs'}},
                }, client)
                original = {'process': [{'type': 'Script Operator', 'args': {
                    'content': 'const config=' + json.dumps(profile, ensure_ascii=False) + ';',
                }}]}
                for prefix in ('', 'external-seven-'):
                    refreshed = ad_delivery.candidate(original, settings, previous, desired, snapshot, prefix, client)
                    script = refreshed['process'][0]['args']['content']
                    result, _ = json.JSONDecoder().raw_decode(script.removeprefix('const config='))
                    self.assertEqual(result['rules'], ['DOMAIN,new.example,日常线路', *profile['rules'][1:]])
                    lark_dns = {host: resolvers for host, resolvers in profile['dns']['nameserver-policy'].items()
                                if host not in previous}
                    self.assertEqual(result['dns']['nameserver-policy'], {**lark_dns, **console_dns(client, desired)})
                    self.assertEqual(result['rule-providers']['广告域名']['url'],
                                     ad_rules.asset_url(ad_delivery.asset_config(settings), snapshot))

    def test_earlier_suffix_cannot_hide_exact_business_exception(self):
        rows = ['DOMAIN-SUFFIX,google.com,REJECT', 'DOMAIN,analytics.google.com,日常线路']
        self.assertEqual(ad_rules.first_domain_target(rows, 'analytics.google.com'), 'REJECT')
        self.assertFalse(ad_rules.matches('other.adsdk.vivo.com.cn', {'adsdk.vivo.com.cn'}))
        self.assertTrue(ad_rules.matches('ms.applovin.com', {'.applovin.com'}))

    def test_refresh_skips_same_domains_and_refuses_broken_upstream(self):
        domains = ('.applovin.com\n.doubleclick.net\n.google-analytics.com\n'
                   'pixel.facebook.com\nanalytics.tiktok.com\napi.appsflyersdk.com\n')
        before = {'domains': domains + '\n'.join(ad_rules.EXTRA_ADS) + '\n'}
        with patch.object(ad_rules, 'upstream_domains', return_value=('1'*40, domains)), \
                patch.object(ad_rules, 'compile_snapshot') as compile_rules:
            self.assertIs(ad_rules.refresh(before, 'mihomo'), before)
            compile_rules.assert_not_called()
        with patch.object(ad_rules, 'upstream_domains', return_value=('1'*40, '.applovin.com\n')), \
                patch.object(ad_rules, 'compile_snapshot') as compile_rules, self.assertRaises(ValueError):
            ad_rules.refresh(before, 'mihomo')
            compile_rules.assert_not_called()

    def test_refresh_adds_exact_hongguo_ad_hosts(self):
        additions = {
            'ads3-normal-lq.zijieapi.com', 'ads5-normal-lq.zijieapi.com',
            'api-access.pangolin-sdk-toutiao2.com', 'api-access.pangolin-sdk-toutiao3.com',
            'api-access.pangolin-sdk-toutiao4.com',
            *(f'v{index}-reading-ad.qznovelvod.com' for index in (5, 6, 9, 11, 13, 26, 96)),
            'v5-bd-daily-reading-ad.qznovelvod.com', 'v5-se-sjy-daily-reading-ad.qznovelvod.com',
        }
        upstream = ('.applovin.com\n.doubleclick.net\n.google-analytics.com\n'
                    'pixel.facebook.com\nanalytics.tiktok.com\napi.appsflyersdk.com\n')
        previous = set(upstream.splitlines()) | {
            'ads-video-al.xhscdn.com', 'ads-video-qc.xhscdn.com', 'adsdk.vivo.com.cn',
            'ads3-normal-lf.zijieapi.com', 'ads5-normal-lf.zijieapi.com',
        }
        with patch.object(ad_rules, 'upstream_domains', return_value=('1' * 40, upstream)), \
                patch.object(ad_rules, 'compile_snapshot') as compile_rules:
            ad_rules.refresh({'domains': '\n'.join(sorted(previous)) + '\n'}, 'mihomo')
        compile_rules.assert_called_once()
        entries = set(compile_rules.call_args.args[1].splitlines())
        self.assertEqual(entries - previous, additions)
        self.assertEqual(previous - entries, set())
        for host in ('ads0-normal-lq.zijieapi.com', 'ads4-normal-lq.zijieapi.com',
                     'api-access.pangolin-sdk-toutiao5.com', 'sample.ads3-normal-lq.zijieapi.com',
                     'sample.v11-reading-ad.qznovelvod.com', *ad_rules.HONGGUO_PLAYBACK_SAMPLES):
            self.assertFalse(ad_rules.matches(host, entries), host)

    def test_snapshot_rejects_exact_or_suffix_blocking_hongguo_playback(self):
        for domain in ('api5-normal-lf.fqnovel.com', '.qznovelvod.com', '.fqnovelvod.com'):
            with self.subTest(domain=domain), self.assertRaisesRegex(ValueError, '广告名单覆盖红果播放域名'):
                ad_rules.snapshot('1' * 40, domain + '\n', ad_rules.MRS_MAGIC)
        ad_rules.snapshot('1' * 40, 'v11-reading-ad.qznovelvod.com\n', ad_rules.MRS_MAGIC)

    def test_snapshot_protects_lark_direct_routes_without_blocking_unrelated_entries(self):
        for domain in ('login.larksuite.com', 'accounts-jp.larksuite.com', 'accounts.larksuite.com',
                       '.larksuite.com', '.larksuitecdn.com', 'static.larksuitecdn.com',
                       '.tenant.jp.larksuite.com', 'jp.larksuite.com'):
            with self.subTest(domain=domain), self.assertRaisesRegex(ValueError, ad_rules.LARK_BLOCKED):
                ad_rules.snapshot('1' * 40, domain + '\n', ad_rules.MRS_MAGIC)
        ad_rules.snapshot('1' * 40, 'telemetry.larksuite.com\nnotlarksuitecdn.com\n', ad_rules.MRS_MAGIC)

    def test_legacy_lark_pollution_can_be_read_but_only_clean_upstream_can_replace_it(self):
        clean = ('.applovin.com\n.doubleclick.net\n.google-analytics.com\n'
                 'pixel.facebook.com\nanalytics.tiktok.com\napi.appsflyersdk.com\n')
        polluted = clean + '.larksuitecdn.com\n'
        legacy_domains = polluted + '\n'.join(ad_rules.EXTRA_ADS) + '\n'
        with patch.object(ad_rules, 'check_lark_domains'):
            legacy = ad_rules.snapshot('1' * 40, legacy_domains, ad_rules.MRS_MAGIC)
        state = json.dumps({'snapshot': legacy, 'console_routes': ad_delivery.console_routes()})
        self.assertEqual(ad_delivery.read_state(state, check_exclusions=False)['snapshot'], legacy)
        with self.assertRaisesRegex(ValueError, ad_rules.LARK_BLOCKED):
            ad_delivery.read_state(state)

        with patch.object(ad_rules, 'upstream_domains', return_value=('2' * 40, polluted)), \
                patch.object(ad_rules, 'compile_snapshot') as compile_rules:
            with self.assertRaisesRegex(ValueError, ad_rules.LARK_BLOCKED):
                ad_rules.refresh(legacy, 'mihomo')
            compile_rules.assert_not_called()
        with patch.object(ad_rules, 'upstream_domains', return_value=('2' * 40, clean)), \
                patch.object(ad_rules, 'compile_snapshot',
                             side_effect=lambda rev, domains, _: ad_rules.snapshot(rev, domains, ad_rules.MRS_MAGIC)):
            refreshed = ad_rules.refresh(legacy, 'mihomo')
        self.assertNotIn('.larksuitecdn.com', refreshed['domains'].splitlines())

    def test_failed_readback_restores_both_scopes_and_active_state(self):
        api = {'subscription': {'backend_url': 'http://127.0.0.1:3001/fixture'}}
        names = [prefix + fmt for prefix in ad_delivery.PREFIXES for fmt in ad_delivery.FORMATS]
        original = {name: {'name': name, 'content': 'old'} for name in names}
        original[ad_rules.STATE_FILE] = {'name': ad_rules.STATE_FILE, 'content': 'previous'}
        live = dict(original)

        def rpc(config, path, value=None, method=None):
            if method == 'POST':
                live[value['name']] = value
            elif method == 'PATCH':
                live[path.rsplit('/', 1)[1]] = value
            elif method == 'DELETE':
                del live[path.rsplit('/', 1)[1]]
            elif path == '/api/files':
                return list(live.values())
            else:
                raise AssertionError(path)

        with tempfile.TemporaryDirectory() as directory, \
                patch.object(ad_delivery, 'JOURNAL', Path(directory)/'journal.json'), \
                patch.object(ad_delivery, 'get', side_effect=lambda _, kind, name: live.get(name)), \
                patch.object(ad_delivery, 'request', side_effect=rpc), \
                patch.object(ad_delivery, 'candidate', side_effect=lambda before, *_: {**before, 'content': 'new'}), \
                patch.object(ad_delivery, 'store_ad_asset'), \
                patch.object(ad_delivery, 'verify', side_effect=[{}, ValueError('readback failed')]):
            with self.assertRaisesRegex(ValueError, 'readback failed'):
                ad_delivery.publish({'external_ads_url': 'fixture'}, api, {}, {}, {}, original[ad_rules.STATE_FILE])
            self.assertEqual(live, original)
            self.assertFalse(ad_delivery.JOURNAL.exists())

    def test_refresh_and_setup_exclude_douyin_shared_cdn_and_api_shards(self):
        base_rules = ('.applovin.com\n.doubleclick.net\n.google-analytics.com\n'
                      'pixel.facebook.com\nanalytics.tiktok.com\napi.appsflyersdk.com\n')
        upstream = (base_rules + '.sf3-ttcdn-tos.pstatp.com\n.i.snssdk.com\n.bds.snssdk.com\n'
                    '.extlog.snssdk.com\np3-ad-sign.byteimg.com\n')
        previous = {'domains': base_rules + '\n'.join(ad_rules.EXTRA_ADS) + '\n.sf3-ttcdn-tos.pstatp.com\n'}
        with patch.object(ad_rules, 'upstream_domains', return_value=('1' * 40, upstream)), \
                patch.object(ad_rules, 'compile_snapshot',
                             side_effect=lambda rev, text, _m: ad_rules.snapshot(rev, text, ad_rules.MRS_MAGIC)):
            snap = ad_rules.refresh(previous, 'mihomo')
        entries = set(snap['domains'].splitlines())
        for host in ad_rules.DOUYIN_RESOURCE_SAMPLES:
            self.assertFalse(ad_rules.matches(host, entries), host)
        for keep in ('extlog.snssdk.com', 'p3-ad-sign.byteimg.com', 'ms.applovin.com'):
            self.assertTrue(ad_rules.matches(keep, entries), keep)
        for bad in ('sf3-ttcdn-tos.pstatp.com', '.pstatp.com', 'i.snssdk.com', '.snssdk.com', '.bds.snssdk.com'):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, '广告名单覆盖(?:红果|抖音)'):
                ad_rules.snapshot('1' * 40, bad + '\n', ad_rules.MRS_MAGIC)
        with patch.object(ad_rules, 'upstream_domains', return_value=('1' * 40, upstream)), \
                patch.object(ad_rules, 'compile_snapshot',
                             side_effect=lambda rev, text, _m: ad_rules.snapshot(rev, text, ad_rules.MRS_MAGIC)):
            import ad_setup
            setup_snap = ad_setup.candidate_snapshot('mihomo')
        for host in ad_rules.DOUYIN_RESOURCE_SAMPLES:
            self.assertFalse(ad_rules.matches(host, set(setup_snap['domains'].splitlines())), host)

    def test_delivery_refresh_upgrades_legacy_state_with_excluded_douyin_domains(self):
        legacy_domains = ('.applovin.com\n.doubleclick.net\n.sf3-ttcdn-tos.pstatp.com\n'
                          + '\n'.join(ad_rules.EXTRA_ADS) + '\n')
        legacy_snap = {
            'revision': '1' * 40,
            'domains': legacy_domains,
            'domain_count': len(legacy_domains.splitlines()),
            'domains_sha256': ad_rules.sha(legacy_domains.encode()),
            'mrs_sha256': ad_rules.sha(ad_rules.MRS_MAGIC),
            'mrs': ad_rules.base64.b64encode(ad_rules.MRS_MAGIC).decode(),
        }
        desired = ad_delivery.console_routes()
        active = {'name': ad_rules.STATE_FILE,
                  'content': json.dumps({'snapshot': legacy_snap, 'console_routes': desired})}
        clean_domains = '.applovin.com\n.doubleclick.net\n' + '\n'.join(ad_rules.EXTRA_ADS) + '\n'
        clean_snap = ad_rules.snapshot('1' * 40, clean_domains, ad_rules.MRS_MAGIC)
        settings = {'backend_url': 'https://sub.example:8443/private', 'mihomo': '/usr/bin/mihomo'}
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(ad_delivery, 'JOURNAL', Path(directory) / 'journal.json'), \
                patch.object(ad_delivery, 'AD_JOURNAL', Path(directory) / 'ad-route-journal.json'), \
                patch.object(ad_delivery, 'get', return_value=active), \
                patch.object(ad_delivery, 'request'), \
                patch.object(ad_delivery.publication, 'recover'), \
                patch.object(ad_rules, 'refresh', return_value=clean_snap) as refreshed, \
                patch.object(ad_delivery, 'publish', return_value={'native': {'FlClash/0.8.99': 35}}) as published:
            with self.assertRaisesRegex(ValueError, '广告名单覆盖抖音静态或接口域名'):
                ad_delivery.refresh(settings, verify_only=True)
            result = ad_delivery.refresh(settings, verify_only=False)
        self.assertTrue(result['changed'])
        refreshed.assert_called_once()
        published.assert_called_once()

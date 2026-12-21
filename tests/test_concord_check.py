import copy
from pathlib import Path
import unittest
from unittest.mock import patch

import yaml
import concord_check as check
import geo_rules


class ConcordTests(unittest.TestCase):
    def test_templates_and_refresh(self):
        for fmt in ('clash', 'stash'):
            profile = yaml.safe_load((Path(__file__).parents[1]/'templates'/f'base-{fmt}.yaml').read_text())
            providers = profile['rule-providers']
            cn = providers['国内域名']
            if fmt == 'clash':
                self.assertEqual(cn['size-limit'], 16777216)
                cn['size-limit'] = 2097152
            old = copy.deepcopy(providers)
            snap = {k: {'sha256': 'a'*64, 'bytes': 300, 'count': 100000} for k in geo_rules.UPSTREAM}
            geo_rules.use_providers(profile, {'subscription': {'backend_url': 'https://test.invalid'}}, snap)
            for name, value in providers.items():
                expected = 16777216 if fmt == 'clash' and name == '国内域名' else old[name].get('size-limit')
                self.assertEqual(value.get('size-limit'), expected)

    def test_reject_non_http_or_unbounded(self):
        for config in ({}, {'type': 'http', 'format': 'mrs', 'behavior': 'domain', 'size-limit': 0}):
            with self.assertRaises(ValueError):
                check.validate('/missing', config, b'x')

    def test_real_check_failure_blocks_publish(self):
        import ad_delivery
        with patch.object(ad_delivery,'get',return_value={'content':'{"snapshot":{}}'}), \
             patch.object(ad_delivery,'api_config'), patch.object(ad_delivery,'asset_config'), \
             patch.object(geo_rules,'validate_snapshot'), patch.object(geo_rules,'fetch',return_value=({}, {'cn-domain': b'x'})), \
             patch.object(check,'BINARY') as binary, patch.object(check,'validate',side_effect=ValueError('bad window')), \
             patch.object(geo_rules,'store_assets') as store:
            binary.is_file.return_value = True
            with self.assertRaisesRegex(ValueError,'bad window'):
                geo_rules.refresh_if_configured({'backend_url':'https://test.invalid'})
            store.assert_not_called()


class ProfileTests(unittest.TestCase):
    def test_dns_override_and_route(self):
        import concord_profile as cp
        import dns_policy as dp
        for client in ['clash','stash']:
            doc = yaml.safe_load((Path(__file__).parents[1]/'templates'/f'base-{client}.yaml').read_text())
            p = dp.harden_config(doc,client,hosts={})
            self.assertLess(p['rules'].index(dp.KUKU_RULE), p['rules'].index('RULE-SET,广告域名,去广告'))
            self.assertEqual(p['rules'].count(dp.KUKU_RULE),1)
            if client=='clash':
                cp.check_dns(p,copy.deepcopy(p))
                for key,val in [('enable',False),('append-system',True),('nameserver-policy',{}),('nameserver',[]),
                                ('fake-ip-filter-mode','whitelist'), ('fake-ip-filter',[])]:
                    changed=copy.deepcopy(p)
                    changed['dns'][key]=val
                    with self.assertRaises(ValueError):
                        cp.check_dns(p,changed)
                for item in p['rule-providers'].values():
                    self.assertEqual(item['proxy'],dp.DOWNLOAD)
            else:
                self.assertNotIn(dp.DOWNLOAD,str(p))

    def test_real_dns_migration_and_validation(self):
        import concord_profile as cp
        import dns_policy as dp
        base = yaml.safe_load((Path(__file__).parents[1]/'templates/base-clash.yaml').read_text())
        old = dp.harden_config(base, 'clash', hosts={})
        old.pop('sniffer')
        old['dns'].update({'enhanced-mode':'fake-ip', 'fake-ip-range':'198.18.0.1/16',
                           'fake-ip-range6':'fc00::/18', 'fake-ip-ttl':1})
        old['profile']['store-fake-ip'] = True
        new = dp.apply_download_policy(copy.deepcopy(old), 'clash')
        cp.check_dns(new)
        self.assertEqual(new['rules'], old['rules'])
        self.assertEqual(new['dns']['nameserver-policy'], old['dns']['nameserver-policy'])
        self.assertTrue(new['sniffer']['force-dns-mapping'])
        self.assertTrue(new['sniffer']['override-destination'])
        self.assertFalse(new['sniffer']['parse-pure-ip'])
        self.assertNotIn('fake-ip-ttl', new['dns'])
        self.assertEqual(dp.apply_download_policy(copy.deepcopy(new),'clash'), new)
        for section, key in [('dns', 'enhanced-mode'), ('dns','fake-ip-range'),
                             ('dns','fake-ip-range6'), ('profile','store-fake-ip')]:
            bad = copy.deepcopy(new)
            bad[section][key] = old[section][key]
            with self.assertRaises(ValueError):
                cp.check_dns(bad)

    def test_upgrade_is_idempotent(self):
        import ad_delivery, dns_policy as dp, json
        value={'dns':{'nameserver-policy':{}},'rules':['MATCH,日常线路'],'rule-providers':{'国内域名':{}}}
        script='const config='+json.dumps(value)+';input.$content=ProxyUtils.yaml.safeDump(config);'
        obj={'process':[{'args':{'content':script}}]}
        result=ad_delivery.upgrade_download_template(obj,'clash')
        self.assertEqual(result,ad_delivery.upgrade_download_template(result,'clash'))
        self.assertEqual(str(result['process'][0]['args']['content']).count(dp.DOWNLOAD_JS),1)
        self.assertNotIn('kukuvm',str(obj))
        sr={'content':'[Rule]\nDOMAIN-SET,ads,REJECT\nFINAL,PROXY\n'}
        result=ad_delivery.upgrade_download_template(sr,'shadowrocket-config')
        self.assertEqual(result['content'].splitlines()[1],dp.KUKU_RULE)
        self.assertEqual(result,ad_delivery.upgrade_download_template(result,'shadowrocket-config'))

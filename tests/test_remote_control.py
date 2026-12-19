"""Remote applications must not fall through to foreign relays or remote DNS."""
import sys
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import dns_policy as policy
from routing_policy import LAN_DIRECT_RULE


class RemoteControlTests(unittest.TestCase):
    def test_helpers_match_but_unrelated_apps_do_not(self):
        for name in ('kuku-remote-app', 'kuku-remote-app.exe', 'KuKu-Relay', 'kuku-remote-agent',
                     'kuku-remote-lite.exe', 'kuku', 'UURemote', 'UURemoteDaemon', 'UURemoteServer', 'uuyc-cli',
                     'ToDesk.exe', 'ToDesk_Service', 'ToDesk_Session',
                     'SunloginClient', 'SunloginClient_Desktop', 'sunloginclient',
                     'oray-sunloginservice', 'stars', 'Stars', 'stars.exe', 'STARS.EXE'):
            self.assertRegex(name, policy.REMOTE_CONTROL_PROCESS)
        for name in ('kuku-browser.exe', 'kuku-remote-app.exe.old', 'not-kuku', 'curl', 'Safari', 'FlClashCore', 'not-ToDesk', 'remoteagent',
                     'starship', 'StarsHelper', 'not-stars', 'starsXexe', 'stars.exe.bak'):
            self.assertNotRegex(name, policy.REMOTE_CONTROL_PROCESS)

    def test_upgrade_existing_kuku_routes(self):
        for client in ('clash', 'stash'):
            cfg = {'rules': ['DST-PORT,53,REJECT', 'MATCH,DIRECT'],
                   'dns': {'nameserver-policy': {}, 'fake-ip-filter': ['+.lan']}}
            if client == 'clash':
                cfg['rules'].insert(1,policy._PRE_KUKU_RULE)
            for _ in range(2):
                policy.apply_download_policy(cfg,client)
            expected = ['+.lan', '+.kukuvm.com'] + ([policy.SCHOLAR_VALIDATION_HOST] if client == 'clash' else [])
            self.assertEqual(cfg['dns']['fake-ip-filter'], expected)
            self.assertEqual(cfg['rules'].count(policy.KUKU_RULE),1)
            self.assertNotIn(policy._PRE_KUKU_RULE,cfg['rules'])
            self.assertEqual(cfg['rules'].count(policy.REMOTE_CONTROL_RULE),int(client=='clash'))
            self.assertFalse(any('17690' in r or '3478' in r for r in cfg['rules']))

    def test_clash_replaces_only_the_legacy_remote_rule_once(self):
        base = yaml.safe_load((ROOT / 'templates/base-clash.yaml').read_text())
        legacy = 'PROCESS-NAME-REGEX,(?i)^(uuremote|uuyc|todesk|sunlogin|oray-sunlogin).*$,DIRECT'
        custom = 'PROCESS-NAME-REGEX,^example$,DIRECT'
        base['rules'][:0] = [legacy, custom]
        result = policy.harden_config(base, 'clash', hosts={})
        rules = result['rules']
        self.assertEqual([r for r in rules if r.startswith('PROCESS-NAME-REGEX,')],
                         [policy.REMOTE_CONTROL_RULE, custom])
        self.assertNotEqual(rules[2], legacy)
        self.assertEqual(rules[2], 'PROCESS-NAME-REGEX,' + policy.REMOTE_CONTROL_PROCESS + ',DIRECT')
        self.assertEqual(policy.harden_config(result, 'clash', hosts={}), result)

    def test_priority_and_dns_remain_consistent_and_idempotent(self):
        for client in ('clash', 'stash'):
            base = yaml.safe_load((ROOT / 'templates' / ('base-'+client+'.yaml')).read_text())
            result = policy.harden_config(base, client, hosts={})
            rules = result['rules']
            self.assertEqual(rules[:2], [LAN_DIRECT_RULE, 'DST-PORT,53,REJECT'])
            for domain in policy.REMOTE_CONTROL_DOMAINS:
                self.assertLess(rules.index('DOMAIN-SUFFIX,'+domain+',DIRECT'),
                                rules.index('RULE-SET,广告域名,去广告'))
                self.assertEqual(result['dns']['nameserver-policy']['+.'+domain],
                                 [url + ('#DIRECT' if client == 'clash' else '') for url in policy.DOMESTIC_RESOLVERS])
                if client == 'clash':
                    self.assertIn('+.'+domain, result['dns']['fake-ip-filter'])
            self.assertEqual(policy.harden_config(result, client, hosts={}), result)
            process_rules = [r for r in rules if r.startswith('PROCESS-NAME-REGEX,')]
            self.assertEqual(process_rules, [policy.REMOTE_CONTROL_RULE] if client == 'clash' else [])
            if client == 'clash':
                self.assertEqual(rules[2], policy.REMOTE_CONTROL_RULE)
                self.assertEqual(result['find-process-mode'], 'strict')
            else:
                self.assertNotIn('find-process-mode', result)
                self.assertNotIn('tun', result)
            self.assertEqual(result['dns']['nameserver'],
                             [u+('#日常线路' if client == 'clash' else '') for u in policy.REMOTE])
            self.assertIn('DOMAIN-SUFFIX,chatgpt.com,AI线路', rules)

    def test_shadowrocket_gets_only_compatible_domain_rules(self):
        original = (ROOT / 'templates/base-shadowrocket.conf').read_text()
        result = policy.harden_shadowrocket(original, hosts={})
        for domain in policy.REMOTE_CONTROL_DOMAINS:
            self.assertIn('\nDOMAIN-SUFFIX,'+domain+',DIRECT\n', result)
        self.assertNotIn('PROCESS-NAME-REGEX', result)
        self.assertNotIn('route-exclude-address', result)
        self.assertNotIn('find-process-mode', result)
        self.assertEqual(policy.harden_shadowrocket(result, hosts={}), result)

    def test_template_upgrade_repairs_missing_and_mixed_process_rules(self):
        custom = 'PROCESS-NAME-REGEX,^example$,DIRECT'
        for old in ([], [policy._LEGACY_REMOTE_RULE, policy._PRE_KUKU_RULE, policy.REMOTE_CONTROL_RULE]):
            cfg = {'rules': [LAN_DIRECT_RULE, 'DST-PORT,53,REJECT', *old, custom, 'MATCH,日常线路'],
                   'dns': {'nameserver-policy': {}}, 'find-process-mode': 'always'}
            for _ in range(2):
                policy.apply_download_policy(cfg, 'clash')
            self.assertEqual(cfg['rules'][:4], [LAN_DIRECT_RULE, 'DST-PORT,53,REJECT',
                                                policy.REMOTE_CONTROL_RULE, custom])
            self.assertEqual(cfg['rules'].count(policy.REMOTE_CONTROL_RULE), 1)
            self.assertEqual(cfg['find-process-mode'], 'always')
            self.assertNotIn('tun', cfg)

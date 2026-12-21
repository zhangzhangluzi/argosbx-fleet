"""Minos validates Scholar's real IP without changing other DNS routes."""
import copy
from pathlib import Path
import unittest

import yaml
import dns_policy as policy


class ScholarDnsTests(unittest.TestCase):
    def profile(self, client):
        base = yaml.safe_load((Path(__file__).parents[1] / 'templates' /
                               f'base-{client}.yaml').read_text())
        return policy.harden_config(base, client, hosts={})

    def test_only_clash_adds_exact_host_and_remains_idempotent(self):
        clash, stash = self.profile('clash'), self.profile('stash')
        dns = clash['dns']
        self.assertEqual(dns['enhanced-mode'], 'redir-host')
        self.assertNotIn('fake-ip-range', dns)
        self.assertFalse(clash['profile']['store-fake-ip'])
        self.assertNotIn('enhanced-mode', stash['dns'])
        self.assertNotIn('sniffer', stash)
        self.assertEqual(dns.get('fake-ip-filter-mode', 'blacklist'), 'blacklist')
        self.assertEqual(dns['fake-ip-filter'].count(policy.SCHOLAR_VALIDATION_HOST), 1)
        self.assertNotIn('+.google.com', dns['fake-ip-filter'])
        self.assertNotIn(policy.SCHOLAR_VALIDATION_HOST, stash['dns']['fake-ip-filter'])
        self.assertEqual(policy.harden_config(copy.deepcopy(clash), 'clash', hosts={}), clash)
        self.assertEqual(dns['nameserver-policy']['+.google.com'],
                         [u + '#日常线路' for u in policy.REMOTE])
        self.assertIn('DOMAIN-SUFFIX,google.com,日常线路', clash['rules'])

    def test_non_blacklist_fails_closed(self):
        cfg = {'rules': ['MATCH,DIRECT'],
               'dns': {'nameserver-policy': {}, 'fake-ip-filter-mode': 'whitelist'}}
        with self.assertRaisesRegex(ValueError, 'blacklist mode'):
            policy.apply_download_policy(cfg, 'clash')


if __name__ == '__main__':
    unittest.main()

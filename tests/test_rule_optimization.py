import sys,unittest
from pathlib import Path
import yaml
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import dns_policy as policy
from routing_policy import (AI_DOMAINS, AI_EXACT_DOMAINS, DIAGNOSTIC_DOMAINS,
                            LAN_DIRECT_RULE, LOCAL_DISCOVERY_RULES, OVERSEAS_DOMAINS,
                            TELEGRAM_DOMAINS, UDP_REJECT)

class RuleOptimizationTests(unittest.TestCase):
    def profile(self,client):
        base=yaml.safe_load((ROOT/'templates'/('base-'+client+'.yaml')).read_text())
        return policy.harden_config(base,client,hosts={})

    def test_explicit_remote_dns_beats_broad_cn_set(self):
        for client in ('clash','stash'):
            v=self.profile(client)
            for domain in DIAGNOSTIC_DOMAINS+OVERSEAS_DOMAINS:
                self.assertLess(v['rules'].index('DOMAIN-SUFFIX,'+domain+',日常线路'),v['rules'].index('RULE-SET,国内域名,DIRECT'))
                self.assertIn('1.1.1.1',v['dns']['nameserver-policy']['+.'+domain][0])
            self.assertLess(v['rules'].index('RULE-SET,广告域名,去广告'),v['rules'].index('DOMAIN-SUFFIX,github.com,日常线路'))
            self.assertIn('RULE-SET,国内IP,DIRECT',v['rules'])
            self.assertEqual(v,policy.harden_config(v,client,hosts={}))

    def test_ai_dns_matches_selected_egress_without_bootstrap_recursion(self):
        for client in ('clash','stash'):
            v=self.profile(client)
            for domain in AI_DOMAINS:
                dns=v['dns']['nameserver-policy']['+.'+domain]
                self.assertEqual(dns,[u+'#AI线路' for u in policy.REMOTE] if client=='clash' else policy.STASH_AI_DNS)
            if client=='stash':
                for ip in ('8.8.8.8','8.8.4.4'):
                    self.assertIn('IP-CIDR,'+ip+'/32,AI线路,no-resolve',v['rules'])
                self.assertIn('IP-CIDR,1.1.1.1/32,日常线路,no-resolve',v['rules'])
                self.assertEqual(v['dns']['proxy-server-nameserver'],policy.BOOTSTRAP)

    def test_lan_names_bypass_fake_ip_and_use_system_dns(self):
        for client in ('clash', 'stash'):
            with self.subTest(client=client):
                dns = self.profile(client)['dns']
                for pattern in ('*', '+.lan'):
                    self.assertEqual(dns['fake-ip-filter'].count(pattern), 1)
                    self.assertEqual(dns['nameserver-policy'][pattern], ['system'])
                self.assertIn('*.local', dns['fake-ip-filter'])
                self.assertIn('+.chatgpt.com', dns['nameserver-policy'])
                self.assertNotIn('system', dns['nameserver'])

    def test_application_hosts_have_scoped_rules_and_dns(self):
        for client in ('clash', 'stash'):
            with self.subTest(client=client):
                profile = self.profile(client)
                rules, dns = profile['rules'], profile['dns']['nameserver-policy']
                ad_at = rules.index('RULE-SET,广告域名,去广告')
                cn_at = rules.index('RULE-SET,国内域名,DIRECT')
                for host in AI_EXACT_DOMAINS:
                    self.assertLess(ad_at, rules.index(f'DOMAIN,{host},AI线路'))
                    self.assertLess(rules.index(f'DOMAIN,{host},AI线路'), cn_at)
                    self.assertNotIn(f'DOMAIN-SUFFIX,{host},AI线路', rules)
                    self.assertNotIn('+.' + host, dns)
                    expected = [url + '#AI线路' for url in policy.REMOTE] if client == 'clash' else policy.STASH_AI_DNS
                    self.assertEqual(dns[host], expected)
                expected = [url + '#Telegram' for url in policy.REMOTE] if client == 'clash' else policy.STASH_TELEGRAM_DNS
                for host in TELEGRAM_DOMAINS:
                    rule = f'DOMAIN-SUFFIX,{host},Telegram'
                    self.assertEqual(rules.count(rule), 1)
                    self.assertLess(rules.index(rule), cn_at)
                    self.assertEqual(dns['+.' + host], expected)
                tg_ips = [r for r in rules if r.startswith(('IP-CIDR,', 'IP-CIDR6,')) and ',Telegram,' in r]
                self.assertEqual(len(tg_ips), 14 + (2 if client == 'stash' else 0))
                for rule in policy.STASH_TELEGRAM_DNS_RULES:
                    if client == 'stash':
                        self.assertLess(rules.index(rule), cn_at)
                    else:
                        self.assertNotIn(rule, rules)

    def test_resolver_backup_and_udp_guard_preserve_direct_and_ad_rules(self):
        for client in ('clash', 'stash'):
            with self.subTest(client=client):
                profile = self.profile(client)
                rules, dns = profile['rules'], profile['dns']
                self.assertEqual(rules[0], LAN_DIRECT_RULE)
                self.assertEqual(rules[-2:], [UDP_REJECT, 'MATCH,日常线路'])
                udp_at = rules.index(UDP_REJECT)
                self.assertLess(rules.index('RULE-SET,国内IP,DIRECT'), udp_at)
                for rule in (*LOCAL_DISCOVERY_RULES, 'RULE-SET,广告域名,去广告',
                             'DST-PORT,53,REJECT', policy.DOMESTIC_DOH_ROUTE):
                    self.assertLess(rules.index(rule), udp_at)
                    self.assertEqual(rules.count(rule), 1)
                self.assertNotIn('DOMAIN,doh.pub,日常线路', rules)
                expected = [url + ('#DIRECT' if client == 'clash' else '') for url in policy.DOMESTIC_RESOLVERS]
                for name in ('+.cn', 'rule-set:国内域名', '+.feishu.cn', '+.todesk.com'):
                    self.assertEqual(dns['nameserver-policy'][name], expected)
                if client == 'clash':
                    self.assertEqual(dns['direct-nameserver'], expected)
                self.assertEqual(dns['default-nameserver'], policy.BOOTSTRAP)

    def test_lark_japan_docs_login_and_assets_have_local_dns_and_direct_routes(self):
        expected_routes = [
            'DOMAIN-SUFFIX,jp.larksuite.com,DIRECT',
            'DOMAIN-SUFFIX,larksuitecdn.com,DIRECT',
            'DOMAIN,accounts-jp.larksuite.com,DIRECT',
            'DOMAIN,login.larksuite.com,DIRECT',
            'DOMAIN,accounts.larksuite.com,DIRECT',
        ]
        expected_dns = ('+.jp.larksuite.com', '+.larksuitecdn.com', 'accounts-jp.larksuite.com',
                        'login.larksuite.com', 'accounts.larksuite.com')
        for client in ('clash', 'stash'):
            with self.subTest(client=client):
                profile = self.profile(client)
                rules, dns = profile['rules'], profile['dns']['nameserver-policy']
                ad_at = rules.index('RULE-SET,广告域名,去广告')
                cn_at = rules.index('RULE-SET,国内域名,DIRECT')
                self.assertEqual([r for r in rules if 'larksuite' in r], expected_routes)
                for rule in expected_routes:
                    self.assertLess(ad_at, rules.index(rule))
                    self.assertLess(rules.index(rule), cn_at)
                resolver = [url + ('#DIRECT' if client == 'clash' else '')
                            for url in policy.DOMESTIC_RESOLVERS]
                self.assertEqual({k: v for k, v in dns.items() if 'larksuite' in k},
                                 dict.fromkeys(expected_dns, resolver))
                self.assertEqual(dns['+.feishu.cn'], resolver)
                self.assertEqual(profile, policy.use_lark_docs(profile, client))

    def test_shadowrocket_lark_rules_preserve_ads_and_direct_resolvers(self):
        source = (ROOT / 'templates/base-shadowrocket.conf').read_text()
        ads = 'https://sub.example/ads'
        china = 'https://sub.example/china'
        text = policy.harden_shadowrocket(source, hosts={}, ads_url=ads, china_url=china)
        rules = text.split('[Rule]\n', 1)[1].split('\n[', 1)[0].splitlines()
        ad_at = rules.index(f'DOMAIN-SET,{ads},REJECT')
        cn_at = rules.index(f'DOMAIN-SET,{china},DIRECT')
        self.assertEqual([rule for rule in rules if 'larksuite' in rule], list(policy.LARK_DOC_RULES))
        for rule in policy.LARK_DOC_RULES:
            self.assertLess(ad_at, rules.index(rule))
            self.assertLess(rules.index(rule), cn_at)
        self.assertIn('dns-server = ' + policy.LOCAL_DOH + '\n', text)
        self.assertIn('fallback-dns-server = ' + policy.BACKUP_LOCAL_DOH + '\n', text)
        self.assertEqual(policy.lark_doc_rules(rules), rules)
        self.assertEqual(policy.shadowrocket_play_policy(text), text)
        self.assertEqual(text, policy.update_shadowrocket_policy(text))

    def test_shadowrocket_tailnet_and_ads_are_native_and_scoped(self):
        src=(ROOT/'templates/base-shadowrocket.conf').read_text()
        args={'hosts':{},'tailscale':{'magic_dns_suffix':'tail-example.ts.net'},'ads_url':'https://sub.example/ads'}
        text=policy.harden_shadowrocket(src,**args)
        self.assertEqual(text,policy.harden_shadowrocket(text,**args))
        self.assertIn('*.tail-example.ts.net = server:100.100.100.100',text)
        self.assertNotIn('*.ts.net =',text)
        self.assertIn('fd7a:115c:a1e0::/48',text)
        self.assertIn(policy.MAGIC_DNS_RULE,text)
        ads='DOMAIN-SET,https://sub.example/ads,REJECT'
        self.assertIn(ads,text)
        self.assertLess(text.index('DOMAIN,ads.applovin.com,日常线路'),text.index(ads))
        self.assertLess(text.index(ads),text.index('GEOIP,CN,DIRECT'))
        self.assertNotIn('PASS',text)
        self.assertIn('dns-server = ' + policy.LOCAL_DOH + '\n', text)
        self.assertIn('fallback-dns-server = ' + policy.BACKUP_LOCAL_DOH + '\n', text)
        self.assertIn('udp-policy-not-supported-behaviour = REJECT\n', text)
        for host in AI_EXACT_DOMAINS:
            self.assertLess(text.index(ads), text.index(f'DOMAIN,{host},AI线路\n'))
        self.assertLess(text.index('DOMAIN-SUFFIX,telegram.dog,Telegram'), text.index('GEOIP,CN,DIRECT'))
        self.assertIn('ff02::c/128', text)

    def test_shadowrocket_play_only_moves_the_exact_download_host(self):
        host = 'redirector.gvt1.com'
        rule = f'DOMAIN,{host},日常线路\n'
        source = ('[General]\n' + '[Rule]\n' + 'DOMAIN-SET,https://sub.example/ads,REJECT\n'
                  + 'DOMAIN-SET,https://sub.example/cn,DIRECT\nGEOIP,CN,DIRECT\nFINAL,日常线路\n'
                  + '[Proxy Group]\n日常线路 = select, 地区-日本\n')
        after = policy.shadowrocket_play_policy(source)
        self.assertEqual(after.replace(rule, ''), source)
        self.assertEqual(after, policy.shadowrocket_play_policy(after))
        self.assertLess(after.index(',REJECT'), after.index(rule))
        self.assertLess(after.index(rule), after.index('https://sub.example/cn'))
        self.assertEqual(policy.shadowrocket_play_policy(source.replace('[Rule]\n',
                         f'[Rule]\nDOMAIN,{host},DIRECT\n')), after)
        for client in ('clash', 'stash'):
            self.assertNotIn(rule.strip(), self.profile(client)['rules'])

    def test_douyin_comment_dns_and_direct_are_exact_and_ordered_after_ads(self):
        host = 'aweme.snssdk.com'
        direct = f'DOMAIN,{host},DIRECT'
        for client in ('clash', 'stash'):
            with self.subTest(client=client):
                profile = self.profile(client)
                rules = profile['rules']
                dns = profile['dns']['nameserver-policy']
                expected = [url + ('#DIRECT' if client == 'clash' else '') for url in policy.DOMESTIC_RESOLVERS]
                self.assertEqual(dns[host], expected)
                self.assertEqual({key for key in dns if key.endswith('snssdk.com')}, {host})
                self.assertEqual([r for r in rules if 'snssdk.com,' in r], [direct])
                self.assertLess(rules.index('RULE-SET,广告域名,去广告'), rules.index(direct))
                self.assertLess(rules.index(direct), rules.index('RULE-SET,国内域名,DIRECT'))
                rules.insert(0, f'DOMAIN,{host},日常线路')
                self.assertEqual(policy.douyin_comment_rules(rules), rules[1:])

        src = (ROOT/'templates/base-shadowrocket.conf').read_text()
        ads_url = 'https://sub.example/ads'
        text = policy.harden_shadowrocket(src, hosts={}, ads_url=ads_url)
        self.assertEqual([line for line in text.splitlines() if 'snssdk.com' in line], [direct])
        self.assertLess(text.index(f'DOMAIN-SET,{ads_url},REJECT'), text.index(direct))
        self.assertLess(text.index(direct), text.index('GEOIP,CN,DIRECT'))
        self.assertIn('dns-server = ' + policy.LOCAL_DOH + '\n', text)
        self.assertIn('fallback-dns-server = ' + policy.BACKUP_LOCAL_DOH + '\n', text)
        self.assertIn('dns-direct-system = false\n', text)

    def test_bootstrap_ips_direct_and_whoami_diagnostic_proxy(self):
        self.assertIn('whoami.akamai.net', DIAGNOSTIC_DOMAINS)
        for client in ('clash', 'stash'):
            profile = self.profile(client)
            rules = profile['rules']
            for ip in policy.BOOTSTRAP_IPS:
                self.assertIn(f'IP-CIDR,{ip}/32,DIRECT,no-resolve', rules)
                self.assertNotIn(f'IP-CIDR,{ip}/32,日常线路,no-resolve', rules)
            self.assertEqual(rules.count('DOMAIN,dns.alidns.com,DIRECT'), 1)
            self.assertNotIn('DOMAIN,dns.alidns.com,日常线路', rules)
            self.assertIn('DOMAIN-SUFFIX,whoami.akamai.net,日常线路', rules)
            self.assertLess(rules.index('DOMAIN-SUFFIX,whoami.akamai.net,日常线路'), rules.index('RULE-SET,国内域名,DIRECT'))

    def test_alidns_replaces_the_stale_exact_rule_without_moving_other_doh(self):
        output = policy.guarded_rules(['DOMAIN,dns.alidns.com,日常线路', 'MATCH,日常线路'])
        self.assertEqual([rule for rule in output if rule.startswith('DOMAIN,dns.alidns.com,')],
                         ['DOMAIN,dns.alidns.com,DIRECT'])
        self.assertIn('DOMAIN,dot.pub,日常线路', output)

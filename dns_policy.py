"""DNS policy shared by the deployed Sub-Store templates and their generator."""
import copy
import re
import sys
from pathlib import Path


from fleet import host_map
from routing_policy import (LAN_DIRECT_RULE, AI_DOMAINS, AI_EXACT_DOMAINS, DIAGNOSTIC_DOMAINS, GOOGLE_AI_DOMAINS,
                            OVERSEAS_DOMAINS, TELEGRAM_DOMAINS, ai_rules, google_daily_rules, overseas_rules,
                            prioritize_lan_direct, protect_udp_fallback, telegram_rules)

BOOTSTRAP = ['https://223.5.5.5/dns-query', 'https://223.6.6.6/dns-query']
REMOTE = ['https://1.1.1.1/dns-query', 'https://1.0.0.1/dns-query']
# A distinct resolver destination lets Stash's native follow-rule route AI DNS
# without Mihomo-only URL fragments or recursion through a resolver hostname.
STASH_AI_DNS = ['https://8.8.8.8/dns-query', 'https://8.8.4.4/dns-query']
STASH_TELEGRAM_IPS = ('9.9.9.10', '149.112.112.10')
STASH_TELEGRAM_DNS = [f'https://{ip}/dns-query' for ip in STASH_TELEGRAM_IPS]
# Only stable, self-owned origin addresses are pinned; CDN ingress remains dynamic.
FEISHU = ['feishu.cn','feishucdn.com']
LARK_DOC_SUFFIXES = ('jp.larksuite.com', 'larksuitecdn.com')
LARK_LOGIN_HOSTS = ('accounts-jp.larksuite.com', 'login.larksuite.com', 'accounts.larksuite.com')
LARK_DOC_RULES = tuple(f'DOMAIN-SUFFIX,{host},DIRECT' for host in LARK_DOC_SUFFIXES) + tuple(
    f'DOMAIN,{host},DIRECT' for host in LARK_LOGIN_HOSTS)
DOUYIN_COMMENT_HOST = 'aweme.snssdk.com'
SCHOLAR_VALIDATION_HOST = 'scholar.google.com'
SHADOWROCKET_PLAY_HOST = 'redirector.gvt1.com'
# Exact login, console, and report hosts. SDK and tracking hosts have separate rules.
BUSINESS_CONSOLES = [
    'ads.applovin.com', 'ads.tiktok.com',
    'max.applovin.com', 'dash.applovin.com',
    'r.applovin.com',  # MAX revenue and Axon campaign reporting.
    'developers.applovin.com', 'support.applovin.com',
    'analytics.google.com',
]
# Verified public console pages, their UI bundles and application bootstrap API.
# Do not include platform-wide suffixes, telemetry or conversion endpoints.
DOMESTIC_BUSINESS_HOSTS = [
    'e.qq.com', 'ad.qq.com',
    'ad.e.kuaishou.com', 'ad-m.e.kuaishou.com', 'dapi.e.kuaishou.com',
    'p4-ad.adkwai.com', 'p5-ad.adkwai.com',
    'lf3-ad-platform.byteadverts.com',
]
LOCAL_DOH = 'https://223.6.6.6/dns-query'
BACKUP_LOCAL_DOH = 'https://doh.pub/dns-query'
BOOTSTRAP_IPS = ('223.6.6.6', '223.5.5.5')
DOMESTIC_RESOLVERS = (LOCAL_DOH, BACKUP_LOCAL_DOH)
DOMESTIC_DOH_ROUTE = 'DOMAIN,doh.pub,DIRECT'
STASH_TELEGRAM_DNS_RULES = tuple(f'IP-CIDR,{ip}/32,Telegram,no-resolve' for ip in STASH_TELEGRAM_IPS)
# Remote-control signaling, relays and app-owned P2P must keep the local exit.
REMOTE_CONTROL_DOMAINS = [
    'nrd.nie.163.com', 'uuyc.163.com', 'uuyc.webapp.163.com',
    'nrd-ugc.fp.ps.netease.com', 'todesk.com', 'oray.com', 'oray.net',
    'orayimg.com',
]
STARS_CIDR = '192.168.188.0/24'
_REMOTE_PREFIX = r'(uuremote|uuyc|todesk|sunlogin|oray-sunlogin).*'
_LEGACY_REMOTE_RULE = 'PROCESS-NAME-REGEX,(?i)^' + _REMOTE_PREFIX + '$,DIRECT'
_PRE_KUKU_RULE = 'PROCESS-NAME-REGEX,(?i)^(' + _REMOTE_PREFIX + r'|stars([.]exe)?)$,DIRECT'
_KUKU_PROCESS = r'kuku(-remote(-app|-agent|-lite)?|-relay)?'
REMOTE_CONTROL_PROCESS = r'(?i)^(' + _REMOTE_PREFIX + r'|(stars|' + _KUKU_PROCESS + r')([.]exe)?)$'
REMOTE_CONTROL_RULE = 'PROCESS-NAME-REGEX,' + REMOTE_CONTROL_PROCESS + ',DIRECT'
DNS_DOMAINS = ['doh.pub', 'dot.pub', 'dns.google',
               'cloudflare-dns.com', 'one.one.one.one', 'dns.quad9.net']
DNS_IPS = ['1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4',
           '119.29.29.29', '9.9.9.9', '149.112.112.112']
DNS_IPV6 = ['2606:4700:4700::1111', '2606:4700:4700::1001',
            '2001:4860:4860::8888', '2001:4860:4860::8844',
            '2400:3200::1', '2400:3200:baba::1']
TAILSCALE_CIDRS = ['100.64.0.0/10', 'fd7a:115c:a1e0::/48']
MAGIC_DNS_RULE = 'IP-CIDR,100.100.100.100/32,DIRECT,no-resolve'
LAN_DNS_PATTERNS = ('*', '+.lan')


def merge_lan_dns(dns):
    filters = dns.setdefault('fake-ip-filter', [])
    filters.extend(pattern for pattern in LAN_DNS_PATTERNS if pattern not in filters)
    dns.setdefault('nameserver-policy', {}).update({pattern: ['system'] for pattern in LAN_DNS_PATTERNS})


def console_routes():
    return {**dict.fromkeys(BUSINESS_CONSOLES, '日常线路'),
            **dict.fromkeys(DOMESTIC_BUSINESS_HOSTS, 'DIRECT')}


def console_rules(routes):
    return [f'DOMAIN,{host},{route}' for host, route in routes.items()]


def console_dns(client, routes):
    return {host: [url + ('#' + route if client == 'clash' else '')
                   for url in (REMOTE if route == '日常线路' else DOMESTIC_RESOLVERS)]
            for host, route in routes.items()}


def douyin_comment_rules(rules):
    prefix = f'DOMAIN,{DOUYIN_COMMENT_HOST},'
    rules = [rule for rule in rules if not rule.startswith(prefix)]
    domestic_sites = 'DOMAIN-SUFFIX,cn,DIRECT'
    if domestic_sites in rules:
        # Keep the rule in the domestic site block, after the ad classifier.
        index = rules.index(domestic_sites) + 1
    else:
        index = next((i for i, rule in enumerate(rules)
                      if rule.startswith(('RULE-SET,国内域名,', 'GEOIP,CN,', 'MATCH,', 'FINAL,'))), len(rules))
    return rules[:index] + [prefix + 'DIRECT'] + rules[index:]


def lark_doc_rules(rules):
    """Keep Japan Docs, login, and first-party assets on the same direct route."""
    managed = {rule.rsplit(',', 1)[0] for rule in LARK_DOC_RULES}
    rules = [rule for rule in rules if rule.rsplit(',', 1)[0] not in managed]
    index = next((i for i, rule in enumerate(rules)
                  if rule.startswith(('RULE-SET,国内域名,', 'GEOIP,CN,', 'MATCH,', 'FINAL,'))
                  or rule == f'DOMAIN,{SHADOWROCKET_PLAY_HOST},日常线路'
                  or (rule.startswith('DOMAIN-SET,') and rule.endswith(',DIRECT'))), len(rules))
    return rules[:index] + list(LARK_DOC_RULES) + rules[index:]


def use_lark_docs(config, client):
    config['rules'] = lark_doc_rules(config['rules'])
    resolvers = [url + ('#DIRECT' if client == 'clash' else '') for url in DOMESTIC_RESOLVERS]
    policy = config['dns']['nameserver-policy']
    for host in (*(f'+.{suffix}' for suffix in LARK_DOC_SUFFIXES), *LARK_LOGIN_HOSTS):
        policy[host] = list(resolvers)
    return config


def guarded_rules(original, tailscale=None):
    guards = ['DST-PORT,53,REJECT', 'DST-PORT,853,日常线路']
    if tailscale:
        # Only the local MagicDNS stub bypasses the plaintext DNS guard.
        guards.insert(0, MAGIC_DNS_RULE)
        guards += ['DOMAIN-SUFFIX,' + tailscale['magic_dns_suffix'] + ',DIRECT',
                   'IP-CIDR,' + TAILSCALE_CIDRS[0] + ',DIRECT,no-resolve',
                   'IP-CIDR6,' + TAILSCALE_CIDRS[1] + ',DIRECT,no-resolve']
    guards += ['DOMAIN-SUFFIX,'+d+',DIRECT' for d in REMOTE_CONTROL_DOMAINS]
    guards += ['DOMAIN-SUFFIX,'+d+',DIRECT' for d in FEISHU]
    guards += ['DOMAIN-SUFFIX,'+d+',日常线路' for d in DIAGNOSTIC_DOMAINS]
    guards += console_rules(console_routes())
    guards += ['IP-CIDR,' + ip + '/32,DIRECT,no-resolve' for ip in BOOTSTRAP_IPS]
    guards.append('DOMAIN,dns.alidns.com,DIRECT')
    guards += ['DOMAIN,' + d + ',日常线路' for d in DNS_DOMAINS]
    guards += ['IP-CIDR,' + ip + '/32,日常线路,no-resolve' for ip in DNS_IPS]
    guards += ['IP-CIDR6,' + ip + '/128,日常线路,no-resolve' for ip in DNS_IPV6]
    # Remove old broad DNS exceptions, keeping application routing intact.
    managed = {r.split(',')[0] + ',' + r.split(',')[1] for r in guards}
    return guards + [r for r in original if ','.join(r.split(',')[:2]) not in managed]


def use_google_daily(config, client):
    """Move only the existing Google AI routes and DNS overrides."""
    config['rules'] = google_daily_rules(config['rules'])
    policy = config['dns']['nameserver-policy']
    resolvers = [url + ('#日常线路' if client == 'clash' else '') for url in REMOTE]
    for host in GOOGLE_AI_DOMAINS:
        policy['+.' + host] = list(resolvers)
        if host in policy:
            policy[host] = list(resolvers)
    return config


def update_profile_policy(config, client):
    """Apply app DNS and UDP policy while preserving other rendered settings."""
    dns = config['dns']
    policy = dns['nameserver-policy']
    local = [u + ('#DIRECT' if client == 'clash' else '') for u in DOMESTIC_RESOLVERS]
    for key in ('+.cn', 'rule-set:国内域名', *('+.' + d for d in FEISHU + REMOTE_CONTROL_DOMAINS)):
        policy[key] = list(local)
    policy[DOUYIN_COMMENT_HOST] = list(local)
    if client == 'clash':
        dns['direct-nameserver'] = list(local)
        ai = [u + '#AI线路' for u in REMOTE]
        telegram = [u + '#Telegram' for u in REMOTE]
    else:
        ai, telegram = STASH_AI_DNS, STASH_TELEGRAM_DNS
    for host in AI_EXACT_DOMAINS:
        policy[host] = list(ai)
    rules = [DOMESTIC_DOH_ROUTE if rule == 'DOMAIN,doh.pub,日常线路' else rule
             for rule in config['rules'] if rule not in STASH_TELEGRAM_DNS_RULES]
    rules = telegram_rules(ai_rules(rules))
    if 'DOMAIN-SUFFIX,telegram.org,Telegram' in rules:
        for host in TELEGRAM_DOMAINS:
            policy['+.' + host] = list(telegram)
        if client == 'stash':
            at = rules.index(DOMESTIC_DOH_ROUTE)
            rules[at:at] = STASH_TELEGRAM_DNS_RULES
    config['rules'] = protect_udp_fallback(douyin_comment_rules(rules))
    return use_lark_docs(use_google_daily(config, client), client)


def _ensure_remote_process(config):
    """Upgrade the managed rule in place without re-rendering deployed profiles."""
    rules = [r for r in config['rules'] if r not in (_LEGACY_REMOTE_RULE, _PRE_KUKU_RULE, REMOTE_CONTROL_RULE)]
    # The DNS guard still wins. Match only named remote-control processes.
    guard = 'DST-PORT,53,REJECT'
    pos = rules.index(guard) + 1 if guard in rules else int(rules[:1] == [LAN_DIRECT_RULE])
    rules.insert(pos, REMOTE_CONTROL_RULE)
    config['rules'] = rules
    if config.get('find-process-mode') not in ('strict', 'always'):
        config['find-process-mode'] = 'strict'


def update_clash_remote_access(config):
    _ensure_remote_process(config)
    tun = config.setdefault('tun', {})
    tun['route-exclude-address'] = list(dict.fromkeys(tun.get('route-exclude-address', []) + [STARS_CIDR]))
    return config


def harden_config(original, client, hosts=None, tailscale=None):
    config = copy.deepcopy(original)
    config.setdefault('hosts', {}).update(host_map() if hosts is None else hosts)
    # Resolve only the final domestic IP fallback. Earlier IP rules intentionally
    # avoid DNS so explicit app/domain policies remain first and DNS cannot loop.
    config['rules'] = guarded_rules([
        'RULE-SET,国内IP,DIRECT' if r == 'RULE-SET,国内IP,DIRECT,no-resolve' else r
        for r in overseas_rules(config['rules'])], tailscale)
    dns = config['dns']
    dns['default-nameserver'] = list(BOOTSTRAP)
    dns.pop('fallback', None)
    dns.pop('fallback-filter', None)
    if client == 'clash':
        dns['nameserver'] = [u + '#日常线路' for u in REMOTE]
        dns['proxy-server-nameserver'] = [u + '#DIRECT' for u in BOOTSTRAP]
        from ech import PUBLIC_NAME, DNS
        dns['proxy-server-nameserver-policy'] = {PUBLIC_NAME: [DNS+'#DIRECT']}
        dns.pop('direct-nameserver', None)
        dns.pop('direct-nameserver-follow-policy', None)
        dns['nameserver-policy'] = {'+.'+d:[u+'#日常线路' for u in REMOTE] for d in ['googleapis.cn','xn--ngstr-lra8j.com']}
        dns['nameserver-policy'].update({'+.'+d:[u+'#AI线路' for u in REMOTE] for d in AI_DOMAINS})
        dns['direct-nameserver-follow-policy']=True
        dns['use-hosts'] = True
        tun = config.setdefault('tun', {})
        tun['dns-hijack'] = list(dict.fromkeys(tun.get('dns-hijack', []) + ['any:53', 'tcp://any:53']))
        tun['strict-route'] = True
    else:
        assert client == 'stash'
        dns['nameserver'] = list(REMOTE)
        dns['proxy-server-nameserver'] = list(BOOTSTRAP)
        dns['nameserver-policy'] = {'+.'+d:list(REMOTE) for d in ['googleapis.cn','xn--ngstr-lra8j.com']}
        dns['nameserver-policy'].update({'+.'+d:list(STASH_AI_DNS) for d in AI_DOMAINS})
        config['rules'] = [r.replace(',日常线路', ',AI线路') if r in
            ('IP-CIDR,8.8.8.8/32,日常线路,no-resolve', 'IP-CIDR,8.8.4.4/32,日常线路,no-resolve') else r
            for r in config['rules']]
        dns['follow-rule'] = True
    dns['nameserver-policy'].update({'+.'+d: [u + ('#日常线路' if client == 'clash' else '') for u in REMOTE]
                                    for d in DIAGNOSTIC_DOMAINS + OVERSEAS_DOMAINS})
    dns['nameserver-policy'].update(console_dns(client, console_routes()))
    if client == 'clash':
        dns['fake-ip-filter'] = list(dict.fromkeys(dns.get('fake-ip-filter', []) +
                                                 ['+.'+d for d in REMOTE_CONTROL_DOMAINS]))
    if tailscale:
        suffix = '+.' + tailscale['magic_dns_suffix']
        dns['nameserver-policy'][suffix] = ['100.100.100.100' + ('#DIRECT' if client == 'clash' else '')]
        dns['fake-ip-filter'] = list(dict.fromkeys(dns.get('fake-ip-filter', []) + [suffix]))
        if client == 'clash':
            tun['route-exclude-address'] = list(dict.fromkeys(tun.get('route-exclude-address', []) + TAILSCALE_CIDRS))
    if client == 'clash':
        update_clash_remote_access(config)
    merge_lan_dns(dns)
    config['rules'] = prioritize_lan_direct(config['rules'])
    return apply_download_policy(update_profile_policy(config, client), client)


def shadowrocket_play_policy(content):
    start = content.index('[Rule]\n') + len('[Rule]\n')
    end = content.find('\n[', start)
    end = len(content) if end < 0 else end
    prefix = 'DOMAIN,' + SHADOWROCKET_PLAY_HOST + ','
    rules = [rule for rule in content[start:end].split('\n') if not rule.startswith(prefix)]
    anchor = next((i for i, rule in enumerate(rules)
                   if rule.startswith('DOMAIN-SET,') and rule.endswith(',DIRECT')), None)
    if anchor is None:
        anchor = next((i for i, rule in enumerate(rules) if rule == 'GEOIP,CN,DIRECT'), None)
    if anchor is None:
        raise ValueError('Shadowrocket 国内直连规则缺失')
    rules.insert(anchor, prefix + '日常线路')
    return content[:start] + '\n'.join(rules) + content[end:]


def use_shadowrocket_lark_docs(content):
    content = shadowrocket_play_policy(content)
    start = content.index('[Rule]\n') + len('[Rule]\n')
    end = content.find('\n[', start)
    end = len(content) if end < 0 else end
    rules = lark_doc_rules(content[start:end].split('\n'))
    return content[:start] + '\n'.join(rules) + content[end:]


def update_shadowrocket_policy(content):
    content, count = re.subn(r'^fallback-dns-server\s*=.*$',
                             'fallback-dns-server = ' + BACKUP_LOCAL_DOH, content, flags=re.M)
    if count != 1:
        raise ValueError('Shadowrocket 备用 DNS 设置缺失或重复')
    start = content.index('[Rule]\n') + len('[Rule]\n')
    end = content.find('\n[', start)
    end = len(content) if end < 0 else end
    rules = [DOMESTIC_DOH_ROUTE if rule == 'DOMAIN,doh.pub,日常线路' else rule
             for rule in content[start:end].split('\n')]
    rules = douyin_comment_rules(telegram_rules(ai_rules(rules)))
    rules = google_daily_rules(rules)
    return use_shadowrocket_lark_docs(content[:start] + '\n'.join(rules) + content[end:])


def harden_shadowrocket(original, hosts=None, tailscale=None, ads_url=None, china_url=None):
    node_hosts=dict(host_map() if hosts is None else hosts)
    if tailscale:
        suffix=tailscale['magic_dns_suffix']
        node_hosts.update({suffix:'server:100.100.100.100', '*.'+suffix:'server:100.100.100.100'})
    replacements = {'dns-server': LOCAL_DOH,
                    'proxy-dns-server': ', '.join(BOOTSTRAP), 'dns-direct-system': 'false',
                    'use-local-host-item-for-proxy': 'true'}
    result = original
    for key, value in replacements.items():
        result, count = re.subn(r'^' + re.escape(key) + r'\s*=.*$', key + ' = ' + value, result, flags=re.M)
        assert count == 1, 'Unexpected Shadowrocket setting: ' + key
    result = re.sub(r'^GEOIP,CN,DIRECT,no-resolve$', 'GEOIP,CN,DIRECT', result, flags=re.M)
    target_china = china_url or 'https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Shadowrocket/ChinaMax/ChinaMax_Domain.list'
    direct_set='DOMAIN-SET,'+target_china+',DIRECT'
    if direct_set not in result:result=result.replace('GEOIP,CN,DIRECT',direct_set+'\nGEOIP,CN,DIRECT')
    rule_start = result.index('[Rule]') + len('[Rule]')
    next_section = result.find('\n[', rule_start)
    rule_end = next_section if next_section >= 0 else len(result)
    rules = [s for s in result[rule_start:rule_end].splitlines() if s.strip()]
    ads='DOMAIN-SET,'+ads_url+',REJECT' if ads_url else None
    rules=[r for r in rules if r != ads]
    result = result[:rule_start] + '\n' + '\n'.join(guarded_rules(([ads] if ads else [])+overseas_rules(rules), tailscale)) + '\n' + result[rule_end:]
    if tailscale:
        result=re.sub(r'^tun-excluded-routes\s*=\s*(.*)$',
                      lambda m:'tun-excluded-routes = '+', '.join(dict.fromkeys([s.strip() for s in m[1].split(',')]+TAILSCALE_CIDRS)),result,flags=re.M)
    host_section = '[Host]\n' + '\n'.join(k + ' = ' + v for k, v in node_hosts.items()) + '\n'
    if '[Host]' not in result:
        result += '\n' + host_section
    else:
        start = result.index('[Host]') + len('[Host]')
        end = result.find('\n[', start)
        end = end if end >= 0 else len(result)
        lines = [s for s in result[start:end].splitlines() if s.strip()
                 and s.split('=', 1)[0].strip() not in node_hosts]
        result = result[:start] + '\n' + ''.join(s + '\n' for s in lines) + host_section[len('[Host]\n'):] + result[end:]
    return kuku_shadowrocket(update_shadowrocket_policy(result))

STAR_HOST = '+.starvpn.cn'
STAR_RULE = 'DOMAIN-SUFFIX,starvpn.cn,DIRECT'
# DNS snapshot for clients dialing the relay by IP. Never include cloud ranges.
STAR_RELAYS = ('106.54.199.236', '111.229.141.225', '124.222.30.215', '124.223.11.209', '124.223.84.97')
STAR_IP_RULES = tuple(f'IP-CIDR,{ip}/32,DIRECT,no-resolve' for ip in STAR_RELAYS)
KUKU_RULE = 'DOMAIN-SUFFIX,kukuvm.com,DIRECT'
DOWNLOAD = '规则下载'
DOWNLOAD_JS = """config['proxy-groups'].push({name:'规则下载',type:'fallback',hidden:true,proxies:['日常线路','DIRECT'],url:config['rule-providers']['国内IP'].url,interval:1800,lazy:false,timeout:5000});"""


def kuku_routes(rules):
    rules = [r for r in rules if r not in STAR_IP_RULES and not r.startswith((
        'DOMAIN-SUFFIX,kukuvm.com,', 'DOMAIN-SUFFIX,starvpn.cn,'))]
    pos = next((i for i,r in enumerate(rules) if r.startswith(('RULE-SET,广告域名,','DOMAIN-SET,','FINAL,','MATCH,'))),len(rules))
    return rules[:pos]+[KUKU_RULE, STAR_RULE, *STAR_IP_RULES]+rules[pos:]


def use_real_dns(config):
    dns = config['dns']
    dns['enhanced-mode'] = 'redir-host'
    for key in ('fake-ip-range', 'fake-ip-range6', 'fake-ip-ttl'):
        dns.pop(key, None)
    config.setdefault('profile', {})['store-fake-ip'] = False
    # Recover the requested host when different domains resolve to one CDN IP.
    # Leave explicit IP connections and user-defined sniffers alone.
    config.setdefault('sniffer', {
        'enable': True, 'force-dns-mapping': True, 'parse-pure-ip': False,
        'override-destination': True,
        'sniff': {'HTTP': {'ports': [80]}, 'TLS': {'ports': [443]}, 'QUIC': {'ports': [443]}},
    })


def apply_download_policy(config, client):
    config['rules'] = kuku_routes(config['rules'])
    # Kuku discards synthetic STUN addresses. Keep shared STUN providers
    # subject to normal routing outside the selected desktop processes.
    filters = config['dns'].setdefault('fake-ip-filter', [])
    if '+.kukuvm.com' not in filters:
        filters.append('+.kukuvm.com')
    if client == 'clash':
        _ensure_remote_process(config)
    config['dns']['nameserver-policy']['+.kukuvm.com'] = [
        url + ('#DIRECT' if client == 'clash' else '') for url in DOMESTIC_RESOLVERS]
    config['dns']['nameserver-policy'][STAR_HOST] = list(config['dns']['nameserver-policy']['+.kukuvm.com'])
    if client == 'clash':
        use_real_dns(config)
        # Keep existing exceptions for clients that override DNS mode locally.
        if config['dns'].get('fake-ip-filter-mode', 'blacklist') != 'blacklist':
            raise ValueError('Scholar real-IP exception requires blacklist mode')
        if SCHOLAR_VALIDATION_HOST not in filters:
            filters.append(SCHOLAR_VALIDATION_HOST)
        from concord_check import LIMIT
        providers = config.get('rule-providers', {})
        for key in ('国内域名', '国内IP', '广告域名'):
            if key in providers:
                providers[key]['proxy'] = DOWNLOAD
        if '国内域名' in providers:
            providers['国内域名']['size-limit'] = LIMIT
    return config


def kuku_shadowrocket(content):
    header, sep, rest = content.partition('[Rule]\n')
    if not sep:
        raise ValueError('Missing Shadowrocket Rule section')
    rules, tail, other = rest.partition('\n[')
    return header + sep + '\n'.join(kuku_routes(rules.split('\n'))) + tail + other

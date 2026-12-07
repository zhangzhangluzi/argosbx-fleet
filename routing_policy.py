"""Shared application routing; no broad platform or login-domain bypasses."""
LAN_DIRECT_RULE = 'IP-CIDR,192.168.0.0/16,DIRECT,no-resolve'
AI_DOMAINS = (
    'chatgpt.com', 'openai.com', 'oaistatic.com', 'oaiusercontent.com', 'claude.ai', 'anthropic.com',
    'copilot.microsoft.com', 'copilot.com', 'copilot.cloud.microsoft',
    'grok.com', 'grok.x.ai', 'accounts.x.ai', 'api.x.ai', 'console.x.ai',
)
GOOGLE_AI_DOMAINS = (
    'gemini.google.com', 'aistudio.google.com', 'generativelanguage.googleapis.com',
    'notebooklm.google.com', 'notebooklm.google', 'notebook.google',
)
AI_EXACT_DOMAINS = ('platform.claude.com', 'docs.claude.com')
TELEGRAM_DOMAINS = ('telegram.org', 't.me', 'telegram.me', 'telegra.ph', 'telesco.pe', 'telegram.dog')

DIAGNOSTIC_DOMAINS = ['browserleaks.com', 'dnsleaktest.com', 'ipleak.net', 'whoami.akamai.net']
# Small explicit fast path, after purpose/ad rules and before resolving IP rules.
# Do not capture shared CDNs or all Microsoft/Apple domains.
OVERSEAS_DOMAINS = ['google.com', 'youtube.com', 'youtu.be', 'ytimg.com',
                    'googlevideo.com', 'github.com', 'githubusercontent.com',
                    'githubassets.com', 'x.com', 'twitter.com', 't.co', 'twimg.com']


def prioritize_lan_direct(rules):
    return [LAN_DIRECT_RULE, *(rule for rule in rules if rule != LAN_DIRECT_RULE)]


def overseas_rules(rules):
    additions = ['DOMAIN-SUFFIX,'+d+',日常线路' for d in OVERSEAS_DOMAINS]
    result = [r for r in rules if r not in additions]
    index = next((i for i,r in enumerate(result) if r == 'RULE-SET,国内域名,DIRECT'
                  or r.startswith('DOMAIN-SET,') or r == 'GEOIP,CN,DIRECT'), len(result)-1)
    return result[:index] + additions + result[index:]


def google_daily_rules(rules):
    """Keep Google AI services in the same route group as Google sign-in."""
    prefixes = tuple(f'{kind},{domain},' for domain in GOOGLE_AI_DOMAINS
                     for kind in ('DOMAIN', 'DOMAIN-SUFFIX'))
    kept = [rule for rule in rules if not rule.startswith(prefixes)]
    google_route = 'DOMAIN-SUFFIX,google.com,日常线路'
    if google_route in kept:
        index = kept.index(google_route) + 1
    else:
        index = next((i for i, rule in enumerate(kept)
                      if rule.startswith(('RULE-SET,国内域名,', 'GEOIP,CN,', 'MATCH,', 'FINAL,'))), len(kept))
    routes = [f'DOMAIN-SUFFIX,{domain},日常线路' for domain in GOOGLE_AI_DOMAINS]
    return kept[:index] + routes + kept[index:]


def ai_rules(rules):
    rules=list(rules)
    managed = ([f'DOMAIN,{host},AI线路' for host in AI_EXACT_DOMAINS]
               + [f'DOMAIN-SUFFIX,{host},AI线路' for host in AI_DOMAINS])
    at = next((i for i, rule in enumerate(rules) if rule.endswith(',AI线路')), None)
    if at is None:
        at = next((i for i, rule in enumerate(rules)
                   if rule.startswith(('RULE-SET,国内', 'GEOIP,CN', 'MATCH,', 'FINAL,'))), len(rules))
    return rules[:at] + managed + [rule for rule in rules[at:] if not rule.endswith(',AI线路')]


def telegram_rules(rules):
    managed = [f'DOMAIN-SUFFIX,{host},Telegram' for host in TELEGRAM_DOMAINS]
    at = next((i for i, rule in enumerate(rules) if rule in managed), None)
    if at is None:
        return rules
    return rules[:at] + managed + [rule for rule in rules[at:] if rule not in managed]


LOCAL_DISCOVERY_RULES = (
    'IP-CIDR,224.0.0.251/32,DIRECT,no-resolve',
    'IP-CIDR,239.255.255.250/32,DIRECT,no-resolve',
    'IP-CIDR6,ff02::fb/128,DIRECT,no-resolve',
    'IP-CIDR6,ff02::c/128,DIRECT,no-resolve',
)
UDP_REJECT = 'NETWORK,UDP,REJECT'


def protect_udp_fallback(rules):
    if 'NETWORK,UDP,日常线路' not in rules and 'NETWORK,UDP,UDP线路' not in rules:
        return rules
    rules = [rule for rule in rules if rule not in LOCAL_DISCOVERY_RULES and rule != UDP_REJECT]
    if rules[-1:] != ['MATCH,日常线路']:
        raise ValueError('缺少末尾的日常线路兜底')
    # The engine skips a rule whose selected outbound cannot forward UDP.
    # Local discovery needs to stay ahead of that final catch-all.
    before = rules.index('RULE-SET,国内IP,DIRECT')
    return rules[:before] + list(LOCAL_DISCOVERY_RULES) + rules[before:-1] + [UDP_REJECT, rules[-1]]

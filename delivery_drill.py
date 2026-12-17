"""Verify real standby downloads offline. Read approved share tokens only on stdin."""
import json
from pathlib import Path
import sys
import yaml

import dns_policy as policy
import ha_bridge
import ha_delivery as delivery
import ha_watch
from routing_policy import LAN_DIRECT_RULE
import seven_lkg


def audit(name, body):
    if name.endswith('.yaml'):
        obj = yaml.safe_load(body)
        rules = obj['rules']
        clash = name.endswith('clash.yaml')
        local = [url + ('#DIRECT' if clash else '') for url in policy.DOMESTIC_RESOLVERS]
        if (rules[0] != LAN_DIRECT_RULE or obj['dns']['nameserver-policy'].get(policy.STAR_HOST) != local
                or (clash and policy.STARS_CIDR not in obj['tun']['route-exclude-address'])):
            raise ValueError('LAN or DNS policy mismatch')
    elif name.endswith('.conf'):
        rules = body.decode().splitlines()
        if 'dns-server = ' + policy.LOCAL_DOH not in rules or 'DOMAIN,redirector.gvt1.com,日常线路' not in rules:
            raise ValueError('Shadowrocket DNS or download mismatch')
    else:
        return
    expected = (LAN_DIRECT_RULE, policy.KUKU_RULE, policy.STAR_RULE, *policy.STAR_IP_RULES,
                'DOMAIN,aweme.snssdk.com,DIRECT', 'DOMAIN-SUFFIX,jp.larksuite.com,DIRECT',
                'DOMAIN-SUFFIX,gemini.google.com,日常线路', 'DOMAIN-SUFFIX,notebooklm.google,日常线路',
                'DOMAIN-SUFFIX,browserleaks.com,日常线路')
    end = next(i for i, r in enumerate(rules) if r.startswith(('FINAL,', 'MATCH,')))
    if any(rules.count(r) != 1 or rules.index(r) >= end for r in expected):
        raise ValueError('client routing mismatch')
    ads = next(i for i, r in enumerate(rules) if r.startswith(('RULE-SET,广告域名,', 'DOMAIN-SET,')))
    if any(rules.index(r) >= ads for r in (policy.STAR_RULE, *policy.STAR_IP_RULES)):
        raise ValueError('rule precedence mismatch')


def drill(settings, tokens):
    status, pair = ha_watch._ready(settings)
    if status != 'ready':
        raise ValueError('standby unavailable')
    folder, meta = pair
    public, backend = delivery._settings(settings)
    cases = []
    for fmt, filename in delivery.PUBLIC.items():
        cases.append((public, public.path + '?format=' + fmt, '', 'unified/' + filename))
    for ver, variant in [('3.6', 'modern'), ('3.5', 'legacy')]:
        cases.append((public, public.path + '?format=stash', 'Stash/' + ver, 'unified/stash-' + variant + '.yaml'))
    for path, filename, target, agent in seven_lkg.VARIANTS.values():
        scope = 'policy' if path == seven_lkg.POLICY else 'collection'
        uri = path + '?token=' + tokens[scope] + ('&target=' + target if target else '')
        cases.append((public, uri, agent, 'seven/' + filename))
    cases += [(public, uri, '', key) for key, uri in meta['paths'].items()]
    cases += [(backend, backend.path + '/api/file/shadowrocket-ads', '', 'assets/unified.list'),
              (public, delivery.payload.ADS + '?token=' + tokens['ads'], '', 'assets/seven.list')]
    denied = 0
    for origin, uri, agent, name in cases:
        args = (settings['root'], settings, origin.hostname, uri, agent)
        code, _, body = delivery.resolve(*args, lambda s, h: ha_bridge.authorize(s, h, Path(settings['ledger'])))
        if code != 200 or body != delivery._checked(folder, meta, name):
            raise ValueError('standby download mismatch')
        audit(name, body)
        if name.startswith('seven/') or name == 'assets/seven.list':
            if delivery.resolve(*args, lambda *_: False)[0] != 404:
                raise ValueError('deny mismatch')
            denied += 1
    if not ha_watch._current(settings, pair):
        raise ValueError('standby changed')
    return dict(downloads=len(cases), denied=denied)


if __name__ == '__main__':
    try:
        print(json.dumps(drill(json.loads(Path('/etc/argosbx-ha/watch.json').read_bytes()), json.load(sys.stdin))))
    except Exception as error:
        print('Standby drill failed:', type(error).__name__)
        sys.exit(1)

#!/usr/bin/env python3
"""Private server-side SOCKS5 exits. No dependency on live subscription generators."""
import argparse
import base64
import getpass
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
from urllib.parse import unquote, urlsplit
import uuid

import yaml


def check_id(key):
    if not re.fullmatch(r'[a-z][a-z0-9]{0,10}(?:-[a-z0-9]{1,12}){1,3}', key):
        raise ValueError('invalid route id')
    return key


def upstream(uri):
    if any(c.isspace() for c in uri):
        raise ValueError('invalid URI')
    p = urlsplit(uri)
    if (p.scheme != 'socks5' or not p.port or p.path not in ('', '/') or p.query or p.fragment
            or not p.username or not p.password or p.netloc.count('@') != 1):
        raise ValueError('expected authenticated SOCKS5')
    if p.hostname == 'proxy.ipdeep.com':
        addr = p.hostname
    else:
        addr = ipaddress.ip_address(p.hostname)
        if not addr.is_global or addr.is_multicast:
            raise ValueError('public upstream required')
    user, password = [unquote(x, errors='strict') for x in (p.username, p.password)]
    if any(not 1 <= len(x.encode()) <= 255 or not x.isprintable() for x in (user, password)):
        raise ValueError('invalid credential')
    return dict(type='socks', tag='exit', version='5', server=str(addr),
                server_port=p.port, username=user, password=password)


def new_route(key, host, address, port):
    if (not re.fullmatch(r'[a-z0-9.-]+', host) or not ipaddress.IPv4Address(address).is_global
            or not 1024 <= port < 65536):
        raise ValueError('invalid ingress')
    return dict(key=check_id(key), host=host, address=address, port=port, uid=str(uuid.uuid4()),
                path='/mws/' + secrets.token_urlsafe(24), token=secrets.token_urlsafe(32))


def inbound(r, upstream_config):
    config = {'log': {'disabled': True},
            'inbounds': [dict(type='vmess', listen='127.0.0.1', listen_port=r['port'],
                              users=[dict(name=r['key'], uuid=r['uid'])],
                              transport=dict(type='ws', path=r['path']))],
            'outbounds': [upstream_config],
            'route': {'rules': [{'network': 'udp', 'action': 'reject'},
                                {'ip_is_private': True, 'action': 'reject'}], 'final': 'exit'}}


    if upstream_config['server'] == 'proxy.ipdeep.com':
        config['dns'] = {'servers': [{'type': 'local', 'tag': 'gateway-dns'}]}
        resolver = {'server': 'gateway-dns', 'strategy': 'ipv4_only'}
        config['outbounds'] = [dict(upstream_config, domain_resolver=resolver)]
    # Only the original T1 batch has dedicated US WS listeners. T1-61 uses
    # the legacy us-01 authentication name, not the subscription display label.
    ws_labels = {'t1-46', 't1-11', 't1-32', 't1-22', 't1-19', 't1-16', 't1-2', 't1-61'}
    label = r.get('label', r['key'])
    legacy_t1 = r.get('collection_only') and (r['key'], label) == ('us-01', 't1-61')
    if (r['key'] == label and label in ws_labels) or legacy_t1:
        config.setdefault('dns', {'servers': [{'type': 'local', 'tag': 'gateway-dns'}]})
        # The US WebSocket listener has its own service. Keep private-IP rejection after resolution.
        config['route']['rules'].insert(1, dict(auth_user=[r['key']],
            domain=['pubmed.ncbi.nlm.nih.gov', 'pmc.ncbi.nlm.nih.gov'],
            action='resolve', server='gateway-dns', strategy='ipv4_only'))
    return config


def title(r):
    return 'Minos-' + check_id(r.get('label', r['key'])).upper()


def link(r):
    return 'https://' + r['host'] + ':8443/minos/' + r['token']


def profile(r, stash=False):
    node = dict(name=title(r), type='vmess', server=r['address'], port=8443, uuid=r['uid'],
                alterId=0, cipher='auto', tls=True, servername=r['host'], network='ws', udp=False)
    node['ws-opts'] = {'path': r['path'], 'headers': {'Host': r['host']}}
    dns = {'enable': True, 'ipv6': False, 'nameserver': ['https://1.1.1.1/dns-query',
                                                         'https://8.8.8.8/dns-query']}
    if stash:
        dns['follow-rule'] = True
    else:
        dns['enhanced-mode'] = 'redir-host'
        dns['nameserver'] = [x + '#Minos' for x in dns['nameserver']]
    rules = ['DOMAIN,localhost,DIRECT', 'DOMAIN-SUFFIX,local,DIRECT', 'DOMAIN-SUFFIX,lan,DIRECT']
    for block in ('127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16',
                  '169.254.0.0/16', '100.64.0.0/10', '::1/128', 'fc00::/7', 'fe80::/10'):
        rules.append(('IP-CIDR6' if ':' in block else 'IP-CIDR') + ',' + block + ',DIRECT,no-resolve')
    if not stash:
        rules.append('NETWORK,UDP,REJECT')
    rules.append('MATCH,Minos')
    return {'mode': 'rule', 'ipv6': False, 'allow-lan': False, 'log-level': 'warning',
            'dns': dns, 'proxies': [node], 'proxy-groups': [dict(name='Minos', type='select',
            proxies=[node['name']])], 'rules': rules}


def shadowrocket(r):
    node = dict(v='2', ps=title(r), add=r['address'], port='8443', id=r['uid'], aid='0',
                scy='auto', net='ws', type='none', host=r['host'], path=r['path'], tls='tls', sni=r['host'])
    uri = b'vmess://' + base64.b64encode(json.dumps(node).encode())
    return base64.b64encode(uri).decode() + '\n'


def files(r):
    return {'clash.yaml': yaml.safe_dump(profile(r), sort_keys=False),
            'stash.yaml': yaml.safe_dump(profile(r, True), sort_keys=False),
            'shadowrocket.txt': shadowrocket(r)}


def collection_files(routes):
    if len(routes) < 2:
        raise ValueError('multiple routes required')
    for values in ([title(r) for r in routes], [r['uid'] for r in routes],
                   [r['path'] for r in routes]):
        if len(set(values)) != len(routes):
            raise ValueError('duplicate member')
    result = {}
    for name, stash in [('clash.yaml', False), ('stash.yaml', True)]:
        cfg = profile(routes[0], stash)
        cfg['proxies'] = [profile(r, stash)['proxies'][0] for r in routes]
        cfg['proxy-groups'][0]['proxies'] = [p['name'] for p in cfg['proxies']]
        result[name] = yaml.safe_dump(cfg, sort_keys=False)
    uris = [base64.b64decode(shadowrocket(r)) for r in routes]
    result['shadowrocket.txt'] = base64.b64encode(b'\n'.join(uris)).decode() + '\n'
    return result


def snippet(r):
    key = r['key']
    lines = [f"@mw_{key} {{", f" host {r['host']}", f" path {r['path']}", "}",
             f"handle @mw_{key} {{", f" reverse_proxy 127.0.0.1:{r['port']} {{",
             "  stream_close_delay 24h", " }", "}"]
    ws = '\n'.join(lines) + '\n'
    return ws if r.get('collection_only') else ws + subscription_snippet(r, key)


def subscription_snippet(r, key):
    lines = [f"@ms_{key} {{", f" host {r['host']}", f" path /minos/{r['token']}", " method GET HEAD", "}",
             f"handle @ms_{key} {{", " header Cache-Control \"private, no-store\"",
             " header Referrer-Policy no-referrer", " header Vary User-Agent",
             f" header Profile-Title {title(r)}", f" root * /etc/caddy-sub/minos/{key}",
             " route {"]
    for i, (match, name) in enumerate([('query format=shadowrocket', 'shadowrocket.txt'),
                                      ('query format=stash', 'stash.yaml'), ('query format=clash', 'clash.yaml'),
                                      ('header_regexp User-Agent (?i)shadowrocket', 'shadowrocket.txt'),
                                      ('header_regexp User-Agent (?i)stash', 'stash.yaml'), ('', 'clash.yaml')]):
        tag = f'@mf_{key}_{i}'
        if match:
            lines.append(f'  {tag} {match}')
        lines += ['  handle ' + (tag if match else '') + ' {',
                  f'   header Content-Disposition "attachment; filename={title(r)}.{name.split(".")[-1]}"',
                  '   header Content-Type "text/plain; charset=utf-8"', f'   rewrite * /{name}',
                  '   file_server', '  }']
    return '\n'.join(lines + [' }', '}', ''])


def batch_labels(spec):
    labels = []
    for item in spec.lower().split(','):
        label, sep, key = item.partition('=')
        labels.append((check_id(label), check_id(key if sep else label)))
    if len(labels) > 16 or any(len(set(col)) != len(labels) for col in zip(*labels)):
        raise ValueError('duplicate or too many routes')
    return labels


def main():
    import fleet
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('action', choices=['add', 'link', 'list', 'remove', 'batch', 'collection', 'collection-only'])
    p.add_argument('--ids', help='comma-separated labels for batch, optionally label=existing-id')
    p.add_argument('--inventory', required=True)
    p.add_argument('--server', required=True)
    p.add_argument('--id')
    p.add_argument('--output', type=Path)
    args = p.parse_args()
    d = fleet.read(args.inventory)
    s = fleet.servers(d)[args.server]
    src = urlsplit(s['subscription']['url'])
    if src.scheme != 'https' or src.port != 8443:
        p.error('requires HTTPS subscription on 8443')
    if args.action not in ('batch', 'list'):
        check_id(args.id or '')
    if args.action in ('link', 'add', 'batch', 'collection') and (not args.output or args.output.exists() or not args.output.parent.is_dir()):
        p.error('provide a new private --output file')
    request = dict(action=args.action, key=args.id, host=src.hostname, address=s['ipv4'])
    if args.action == 'collection':
        batch_labels(args.ids or '')
        request['ids'] = args.ids
    if args.action == 'batch':
        if not sys.stdin.isatty():
            p.error('interactive terminal required')
        try:
            labels = batch_labels(args.ids or '')
            rows = []
            for label, key in labels:
                uri = getpass.getpass(label + ' SOCKS5 URI (hidden): ')
                rows.append(dict(label=label, key=key, socks=upstream(uri)))
            request['rows'] = rows
        except ValueError:
            p.error('invalid label or SOCKS5 URI')
    if args.action == 'add':
        if not sys.stdin.isatty():
            p.error('use an interactive terminal for secret input')
        try:
            request['socks'] = upstream(getpass.getpass('SOCKS5 URI (hidden): '))
        except ValueError:
            p.error('invalid SOCKS5 URI')
    code = Path(__file__).read_text().split('\n# REMOTE END')[0] + '\n' + Path(__file__).with_name('minos_server.py').read_text()
    body = json.dumps(request).encode() + b'\n' + code.encode()
    cmd = """python3 -c 'import json,sys;request=json.loads(sys.stdin.buffer.readline());exec(sys.stdin.buffer.read())'"""
    a = fleet.ssh_args(args.server, d)
    a[2] = 'none'
    proc = subprocess.run(a + [cmd], input=body, capture_output=True, timeout=480)
    if proc.returncode or not proc.stdout:
        raise SystemExit('SSH or remote execution failed. Check list before retrying.')
    response = json.loads(proc.stdout)
    if 'error' in response:
        raise SystemExit('failed at ' + response['error'])
    if 'links' in response:
        links = response.pop('links')
        args.output.mkdir(mode=0o700)
        for label, url in links.items():
            path = args.output / ('Minos-' + check_id(label).upper() + '.txt')
            with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'w') as f:
                f.write(url + '\n')
    if 'link' in response:
        with os.fdopen(os.open(args.output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'w') as f:
            f.write(response.pop('link') + '\n')
    print(json.dumps(response))


# REMOTE END
if __name__ == '__main__':
    main()

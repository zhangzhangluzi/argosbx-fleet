"""Read-only subscription comparison from macOS and the installed US observer."""
import argparse
import ipaddress
import socket
import sys
from contextlib import contextmanager
import json
from pathlib import Path
import re
import select
import shlex
import subprocess
import time
from urllib.parse import urlencode, parse_qsl, urlsplit, urlunsplit
from uuid import uuid4

from fleet import read
from lease import close_process, ssh_candidates
from subscription_health import measure, measure_variant, variant_spec, variant_url

PATHS = ('public', 'caddy-origin', 'sub-store')

FORMATS = ('clash', 'stash-modern', 'stash-legacy', 'shadowrocket', 'shadowrocket-config',
           'shadowrocket-jp', 'shadowrocket-us', 'shadowrocket-tw',
           'original-stash-modern', 'original-stash-legacy')
RETRIABLE = {'tls','dns','dns_or_connect','connect','first_byte','body_transfer','probe_deadline'}
REMOTE = """
import json, sys
from pathlib import Path
sys.path.insert(0, '/opt/argosbx-fleet/current')
from subscription_health import read_config
from paired_subscription_health import remote_round
cfg=read_config(Path('/etc/argosbx-fleet/subscription-health.json'))
if cfg['observer']!='us' or 'substore_url' not in cfg:
    raise ValueError('缺少美国三段订阅探针')
print(json.dumps({'minimum_by_prefix':cfg['minimum_by_prefix'],
                  'country_prefixes':cfg.get('country_prefixes',{})}),flush=True)
for line in sys.stdin:
    print(json.dumps(remote_round(cfg,json.loads(line)),separators=(',',':')),flush=True)
"""


def remote_round(cfg, run):
    from subscription_health import checked_variant, probe_profile
    variant = run.get('variant', 'clash')
    timeout = run.get('timeout', 6)
    if (variant not in FORMATS + ('stash',) or type(timeout) != int or not 5 <= timeout <= 12
            or not re.fullmatch(r'[0-9a-f]{32}', run['batch'])):
        raise ValueError('invalid probe request')
    kind = variant.removeprefix('original-')
    original = variant != kind
    expected = cfg['original_stash_url'] if original else variant_url(cfg['url'], kind)
    if run['url'] != expected:
        raise ValueError('unregistered subscription address')
    def one(path):
        if original:
            # Compare the same download route through public HTTPS, local
            # Caddy with its real SNI, and the loopback collection renderer.
            u = urlsplit(expected)
            target = urlunsplit(('http', '127.0.0.1:3001', u.path, u.query, '')) if path == 'sub-store' else expected
            def validate(body):
                return checked_variant(body, kind, cfg['minimum_by_prefix'],
                                       country_prefixes=cfg.get('country_prefixes'),
                                       stash_update_url=variant_url(cfg['url'], 'stash'))
            row,_ = probe_profile(target, path, cfg['observer'], run['batch'],
                                  variant_spec(kind)[1], validate, timeout=timeout)
            return row
        return (measure({**cfg, 'url':expected}, path, run['batch'], timeout=timeout) if kind=='clash'
                else measure_variant(cfg, path, run['batch'], variant=kind, timeout=timeout))
    return [one(path) for path in PATHS]


def original_download(inventory):
    u = urlsplit(inventory['subscription']['backend_url'])
    if u.scheme != 'https' or u.username is not None or u.fragment or u.query or not u.hostname:
        raise ValueError('invalid download address')
    return urlunsplit(u._replace(path=u.path.rstrip('/')+'/download/collection/all', query='target=Stash'))


def path_hint(url):
    """Classify the resolver result after the request. Never record host or address."""
    try:
        u = urlsplit(url)
        values = {ipaddress.ip_address(r[4][0]) for r in socket.getaddrinfo(
            u.hostname, u.port or 443, type=socket.SOCK_STREAM)}
        virtual = any(ip in ipaddress.ip_network('198.18.0.0/15') for ip in values)
        info = {'address_families': sorted({v.version for v in values}), 'benchmark_range':virtual}
        if sys.platform == 'darwin' and values:
            result = subprocess.run(['/sbin/route','-n','get',str(sorted(values,key=str)[0])],
                                    capture_output=True,text=True,timeout=3)
            info['tunnel_route'] = bool(re.search(r'interface:\s+utun[0-9]+',result.stdout))
        return info
    except (OSError, ValueError, subprocess.SubprocessError):
        return {'unavailable':True}


def public_url(inventory):
    url = urlsplit(inventory['subscription']['public_url'])
    if not re.fullmatch(r'/s/[A-Za-z0-9_-]{20,}', url.path):
        raise ValueError('缺少原统一订阅地址')
    # Probe the same Clash output regardless of the imported URL's default format.
    base = dict(parse_qsl(url.query))
    if set(base) - {'format'}:
        raise ValueError('统一订阅地址带有其他查询字段')
    return urlunsplit(url._replace(query=urlencode({'format': 'clash'})))


def receive(process, timeout):
    if not select.select([process.stdout], [], [], timeout)[0]:
        raise TimeoutError('美国订阅探针未在时限内回传')
    line = process.stdout.readline(65536)
    if not line.endswith('\n'):
        raise ValueError('美国订阅探针结果不完整')
    return json.loads(line)


@contextmanager
def observer(inventory):
    selected = None
    for args in ssh_candidates(inventory, inventory['coordinator']):
        with_fresh_socket = args.copy()
        with_fresh_socket[2] = 'none'
        peer = subprocess.Popen(with_fresh_socket + [shlex.join(['python3', '-B', '-c', REMOTE])],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                text=True, bufsize=1)
        try:
            greeting = receive(peer, 18)
            if not isinstance(greeting.get('minimum_by_prefix'), dict) or not greeting['minimum_by_prefix']:
                raise ValueError('美国订阅探针缺少校验前缀')
        except (OSError, ValueError, AttributeError):
            close_process(peer)
            continue
        selected = peer
        break
    if selected is None:
        raise RuntimeError('未能与协调机建立已验证的订阅观测会话')
    try:
        yield selected, greeting
    finally:
        close_process(selected)


def collect(peer, mac, timeout, variant='clash'):
    batch = uuid4().hex
    kind = variant.removeprefix('original-')
    original = kind != variant
    target_url = mac['original_stash_url'] if original else variant_url(mac['url'], kind)
    payload = {'batch': batch, 'url': target_url}
    if timeout != 6:
        payload['timeout'] = timeout
    if variant != 'clash':
        payload['variant'] = variant
    peer.stdin.write(json.dumps(payload) + '\n')
    peer.stdin.flush()
    local = (measure(mac, 'public', batch, timeout=timeout) if variant == 'clash'
             else measure_variant(mac, 'original-download' if original else 'public', batch, variant=kind, timeout=timeout))
    others = receive(peer, 42)
    if (not isinstance(others, list) or len(others) != len(PATHS)
            or [r.get('path') for r in others] != list(PATHS)
            or any(r.get('observer') != 'us' or r.get('batch') != batch for r in others)):
        raise ValueError('美国观测不属于本批次')
    observations = [local, *others]
    hashes = {r['profile_sha256'] for r in observations if r['passed']}
    return {'batch': batch, 'variant': variant,
            'profile_consistent': (len(hashes) == 1 if all(r['passed'] for r in observations) else None),
            'mac_timeout_seconds': timeout, 'observations': observations}


def main(args):
    inventory = read(args.inventory)
    variants = (FORMATS
                if getattr(args, 'all_formats', False) else [getattr(args, 'format', 'clash')])
    with observer(inventory) as (peer, greeting):
        mac = {'url': public_url(inventory), 'observer': 'mac', **greeting}
        if any(v.startswith('original-') for v in variants):
            mac['original_stash_url'] = original_download(inventory)
        for count in range(args.rounds):
            started = time.monotonic()
            cohort = uuid4().hex
            hashes = {}
            for fmt in variants:
                first = collect(peer, mac, args.timeout, variant=fmt)
                address = mac['original_stash_url'] if fmt.startswith('original-') else mac['url']
                first.update(attempt=1, round_id=cohort, mac_resolver_sample=path_hint(address))
                local = first['observations'][0]
                if local['passed']:
                    hashes[fmt] = local['profile_sha256']
                if fmt.startswith('original-'):
                    base = fmt.removeprefix('original-')
                    first['same_as_unified'] = (hashes[fmt]==hashes[base]
                                                 if base in hashes and fmt in hashes else None)
                print(json.dumps(first, separators=(',', ':')), flush=True)
                if any(row.get('stage') in RETRIABLE or row.get('http_status') in (502,503,504,522,524)
                       for row in first['observations']):
                    time.sleep(.5)
                    retry = collect(peer, mac, args.timeout, variant=fmt)
                    retry.update(attempt=2, round_id=cohort, first_batch=first['batch'],
                                 mac_resolver_sample=path_hint(address))
                    if retry['observations'][0]['passed']:
                        hashes[fmt]=retry['observations'][0]['profile_sha256']
                    if fmt.startswith('original-') and fmt in hashes and base in hashes:
                        retry['same_as_unified'] = hashes[fmt]==hashes[base]
                    print(json.dumps(retry, separators=(',', ':')), flush=True)
            if count+1 < args.rounds:
                time.sleep(max(0, args.interval - (time.monotonic() - started)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('inventory', type=Path)
    parser.add_argument('--rounds', type=int, default=12, choices=range(1, 181), metavar='1..180')
    parser.add_argument('--interval', type=int, default=15, choices=range(8, 61), metavar='8..60')
    parser.add_argument('--timeout', type=int, default=6, choices=range(5, 13), metavar='5..12')
    parser.add_argument('--format', default='clash',
                        choices=FORMATS+('stash',))
    parser.add_argument('--all-formats', action='store_true')
    options = parser.parse_args()
    try:
        main(options)
    except Exception as error:
        print(json.dumps({'error_type': type(error).__name__}), flush=True)
        raise SystemExit(1)

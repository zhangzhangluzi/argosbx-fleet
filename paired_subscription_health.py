"""Read-only subscription comparison from macOS and the installed US observer."""
import argparse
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

# Only a scoped, authenticated SSH session can send rounds. The VPS uses
# its installed collector, so a local upgrade does not interrupt its timer.
REMOTE = """
import json, re, sys
from pathlib import Path
from urllib.parse import urlsplit
sys.path.insert(0, '/opt/argosbx-fleet/current')
from subscription_health import measure_variant, read_config, measure, variant_spec
cfg=read_config(Path('/etc/argosbx-fleet/subscription-health.json'))
origin=urlsplit(cfg['url'])
if cfg['observer']!='us' or 'substore_url' not in cfg:
    raise ValueError('缺少美国三段订阅探针')
print(json.dumps({'minimum_by_prefix':cfg['minimum_by_prefix']}),flush=True)
for line in sys.stdin:
    run=json.loads(line)
    variant=run.get('variant','clash')
    expected_query,_,_=variant_spec(variant)
    u=urlsplit(run['url'])
    if ((u.scheme,u.netloc)!=(origin.scheme,origin.netloc)
        or not re.fullmatch(r'/s/[A-Za-z0-9_-]{20,}',u.path)
        or u.query!=expected_query or u.fragment
        or not re.fullmatch(r'[0-9a-f]{32}',run['batch'])):
        raise ValueError('同批探针须使用原统一订阅 HTTPS 地址')
    cfg['url']=run['url']
    observations=[measure(cfg,p,run['batch']) if variant=='clash'
                  else measure_variant(cfg,p,run['batch'],variant=variant)
                  for p in ('public','caddy-origin','sub-store')]
    print(json.dumps(observations,separators=(',',':')),flush=True)
"""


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
        yield selected, greeting['minimum_by_prefix']
    finally:
        close_process(selected)


def collect(peer, mac, timeout, variant='clash'):
    batch = uuid4().hex
    target_url = mac['url'] if variant == 'clash' else variant_url(mac['url'], variant)
    payload = {'batch': batch, 'url': target_url}
    if variant != 'clash':
        payload['variant'] = variant
    peer.stdin.write(json.dumps(payload) + '\n')
    peer.stdin.flush()
    local = (measure(mac, 'public', batch, timeout=timeout) if variant == 'clash'
             else measure_variant(mac, 'public', batch, variant=variant, timeout=timeout))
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
    variants = (['clash', 'stash-modern', 'stash-legacy', 'shadowrocket', 'shadowrocket-config']
                if getattr(args, 'all_formats', False) else [getattr(args, 'format', 'clash')])
    with observer(inventory) as (peer, minimum):
        mac = {'url': public_url(inventory), 'observer': 'mac', 'minimum_by_prefix': minimum}
        for count in range(args.rounds):
            started = time.monotonic()
            for fmt in variants:
                print(json.dumps(collect(peer, mac, args.timeout, variant=fmt), separators=(',', ':')), flush=True)
            if count+1 < args.rounds:
                time.sleep(max(0, args.interval - (time.monotonic() - started)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('inventory', type=Path)
    parser.add_argument('--rounds', type=int, default=12, choices=range(1, 181), metavar='1..180')
    parser.add_argument('--interval', type=int, default=15, choices=range(8, 61), metavar='8..60')
    parser.add_argument('--timeout', type=int, default=6, choices=range(5, 13), metavar='5..12')
    parser.add_argument('--format', default='clash',
                        choices=['clash', 'stash', 'stash-modern', 'stash-legacy', 'shadowrocket', 'shadowrocket-config'])
    parser.add_argument('--all-formats', action='store_true')
    options = parser.parse_args()
    try:
        main(options)
    except Exception as error:
        print(json.dumps({'error_type': type(error).__name__}), flush=True)
        raise SystemExit(1)

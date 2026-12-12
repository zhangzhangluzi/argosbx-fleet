"""Confirm current attached-host exports without transferring subscription bodies."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import re
import sys
import urllib.request
from urllib.parse import urlsplit
import time

from storage import atomic

RECEIPTS = Path('/var/lib/argosbx-upstream-health/verified-exports.json')


def content_digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, ensure_ascii=False,
                                     separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def corroborate(proofs, sources, now, *, rendered=None):
    """Bind observations to exact local content. Never backdate historical snapshots."""
    import yaml
    receipts = {}
    for name, record in proofs.items():
        source = sources[name]
        if source['kind'] != 'snapshot' or set(record) != {'sha256', 'regenerated_at'}:
            raise ValueError('invalid source proof')
        ts = record['regenerated_at']
        if type(ts) is not int or not now-300 <= ts <= now+30:
            raise ValueError('invalid generation clock')
        raw = source['content']
        projection = yaml.safe_load(raw) if rendered is None else rendered[name]
        if content_digest(projection) != record['sha256']:
            raise ValueError('attached source mismatch')
        receipts[name] = {'content_sha256':hashlib.sha256(raw.encode()).hexdigest(),
                          'regenerated_at':ts}
    if not receipts:
        raise ValueError('no matched source proof')
    return receipts


def protected_inputs(database, proofs, expected):
    import upstream_health as health
    entries = health.named_items(json.loads(database.read_bytes())['subs'])
    if not proofs or set(proofs) != set(expected):
        raise ValueError('missing source protection')
    out = {}
    for name in proofs:
        item = entries[name]
        digest = hashlib.sha256(json.dumps(item, sort_keys=True).encode()).hexdigest()
        if (not health.SOURCE_NAME.fullmatch(name) or item.get('source') != 'local'
                or not item.get('enabled') or item.get('process') or digest != expected[name]
                or item.get('mergeSources') in ('localFirst','remoteFirst')):
            raise ValueError('protected source changed')
        out[name] = item['content']
    return out


def render(prefix, name, content):
    # Match attached_publish.parsed_source, including the existing URI import.
    import upstream_health as health
    import yaml
    if not re.fullmatch(r'/[A-Za-z0-9_-]{8,256}', prefix) or not health.SOURCE_NAME.fullmatch(name):
        raise ValueError('invalid local export route')
    count = health.check_body(content.encode())
    url = 'http://127.0.0.1:3001' + prefix + '/download/' + name + '?target=ClashMeta&noCache=true'
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), health.NoRedirect())
    request = urllib.request.Request(url, headers={'User-Agent':'FlClash/0.8.99','Accept-Encoding':'identity'})
    with opener.open(request, timeout=health.TIMEOUT) as response:
        if response.status != 200:
            raise ValueError('local export failed')
        raw = response.read(health.MAX_BODY + 1)
    if health.check_body(raw) != count:
        raise ValueError('local export count changed')
    return {'proxies': yaml.safe_load(raw)['proxies']}


def verify_local(request):
    import upstream_health as health
    from storage import lock
    instance = request['observer']
    if not isinstance(instance, str) or not health.INSTANCE.fullmatch(instance):
        raise ValueError('invalid observer')
    with lock(health.STATE_DIR/(instance+'.lock'),timeout=5):
        proofs, expected = request['proofs'], request['protected']
        current = protected_inputs(health.DATABASE, proofs, expected)
        rows = {r['name']:r for r in health.source_rows(health.DATABASE, instance)}
        if any(rows[n]['content'] != raw for n, raw in current.items()):
            raise ValueError('local source changed during verification')
        projections = {n:render(request['prefix'], n, raw) for n, raw in current.items()}
        receipts = corroborate(proofs, rows, int(time.time()), rendered=projections)
        if current != protected_inputs(health.DATABASE, proofs, expected):
            raise ValueError('source changed during export')
        if request.get('record') is True:
            # Store in the existing state directory under the health service's UID.
            atomic(RECEIPTS, json.dumps(receipts), 0o600)
    return {'verified':len(receipts),'recorded':request.get('record') is True}


def collect(config, record):
    from fleetctl import remote
    from lease import reachable_ssh_args
    proofs = {}
    for host, spec in config.get('external_hosts',{}).items():
        if 'protocols' not in spec:
            continue
        result = remote(config, host, 'inspect')
        if (not result.get('source_matches') or result.get('unfinished_transactions')
                or result.get('server_id') != host):
            raise ValueError('unverified attached source')
        proofs[spec['source']] = result['export_proof']
    args = reachable_ssh_args(config,config['coordinator'])
    subscription = config['subscription']
    request = {'proofs':proofs, 'observer':config['coordinator'], 'record':record,
               'prefix':urlsplit(subscription['backend_url']).path.rstrip('/'),
               'protected':{n:subscription['protected_sources'][n] for n in proofs}}
    proc = subprocess.run(args+['/usr/sbin/runuser -u substore -- /usr/bin/python3 -B /opt/argosbx-fleet/current/source_proof.py --local'],
                          text=True,input=json.dumps(request),capture_output=True,timeout=35)
    if proc.returncode:
        raise RuntimeError('coordinator did not confirm sources')
    return json.loads(proc.stdout)


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('inventory', nargs='?', type=Path)
    parser.add_argument('--record',action='store_true')
    parser.add_argument('--local',action='store_true',help=argparse.SUPPRESS)
    args=parser.parse_args()
    try:
        if not args.local:
            from fleet import read
        print(json.dumps(verify_local(json.load(sys.stdin)) if args.local else collect(read(args.inventory),args.record)))
    except Exception as error:
        print(json.dumps({'error_type':type(error).__name__}))
        raise SystemExit(1)

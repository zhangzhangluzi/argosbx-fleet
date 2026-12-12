"""Build a private, non-routable recovery rehearsal from an explicitly selected Fleet v2 archive."""
import argparse
import base64
import gzip
import hashlib
import hmac
import http.client
import io
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tarfile
import tempfile
from urllib.parse import urlencode, urlsplit

import yaml

import fleet
import fleetctl
import recovery_drill as recovery
import seven_lkg
import standby_probe
from servers import check_sr_ads

PREFIX = 'remote/srv/argosbx/'
SCOPE = {'unified': 'sub-lkg/active/', 'seven': 'sub-seven-lkg/current/'}
SEVEN_FILES = {value[1] for value in seven_lkg.VARIANTS.values()}
REQUIRED = ({SCOPE['unified'] + name for name in recovery.UNIFIED_NAMES | {'manifest.json'}}
            | {SCOPE['seven'] + name for name in SEVEN_FILES | {seven_lkg.HEADERS_FILENAME}}
            | {'manifest.json', 'domain-sets/manifest.json', 'domain-sets/unified.list', 'domain-sets/seven.list'})
MAX_BUNDLE = 192 * 1024 * 1024


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _json(value):
    return json.dumps(value, separators=(',', ':'), sort_keys=True).encode()


def _open(backup, passphrase_file):
    source = Path(backup).expanduser()
    if source.is_symlink() or not source.is_file() or not 0 < source.stat().st_size <= MAX_BUNDLE:
        raise ValueError('invalid input archive')
    key = fleetctl.resolve_passphrase_file({}, passphrase_file)
    encrypted = source.read_bytes()
    stream = subprocess.run(['openssl', 'enc', '-d', '-aes-256-cbc', '-pbkdf2', '-iter', '200000',
                             '-pass', 'file:' + str(key)], input=encrypted, check=True,
                            capture_output=True, timeout=60).stdout
    with tarfile.open(fileobj=io.BytesIO(stream), mode='r:gz') as archive:
        files = fleetctl._read_backup(archive)
    integrity = json.loads(files.pop(fleetctl.BACKUP_INTEGRITY))
    salt = bytes.fromhex(integrity['salt'])
    expected = fleetctl._backup_integrity(files, key, salt)
    if (len(salt) != 16 or integrity.get('schema') != 2 or integrity['sha256'] != expected['sha256']
            or not hmac.compare_digest(integrity['hmac'], expected['hmac'])):
        raise ValueError('unauthenticated archive')
    report = fleetctl._backup_recovery(files, fleetctl._backup_coverage(files))
    if not report['archive_complete']:
        raise ValueError('incomplete archive')
    return files, _digest(encrypted)


def _approved_feed(scope, url, settings):
    trusted = {urlsplit(settings[key]).netloc for key in ('public_url', 'backend_url')}
    uri = urlsplit(url)
    if (uri.scheme != 'https' or uri.netloc not in trusted or uri.port not in (None, 443, 8443)
            or uri.username is not None or uri.fragment or '\\' in url or any(ord(c) <= 32 for c in url)):
        raise ValueError('invalid feed origin')
    if scope == 'unified':
        if url != settings['backend_url'].rstrip('/') + '/api/file/shadowrocket-ads':
            raise ValueError('wrong unified feed')
    elif (scope != 'seven' or uri.path != '/share/file/external-seven-shadowrocket-ads'
          or not re.fullmatch('token=' + seven_lkg.TOKEN, uri.query)):
        raise ValueError('wrong seven-region feed')
    return uri


def _capture(uri):
    # HTTPSConnection never follows redirects and keeps the secret path off argv.
    request = uri.path + ('?' + uri.query if uri.query else '')
    for attempt in range(2):
        connection = http.client.HTTPSConnection(uri.hostname, uri.port or 443, timeout=15)
        try:
            connection.request('GET', request, headers={'User-Agent': 'Shadowrocket/2.2.72',
                                                        'Accept-Encoding': 'identity', 'Cache-Control': 'no-cache'})
            response = connection.getresponse()
            if response.status != 200:
                raise ValueError('feed status rejected')
            body = response.read(recovery.ad_rules.MAX_BYTES + 1)
            if not 0 < len(body) <= recovery.ad_rules.MAX_BYTES:
                raise ValueError('feed size rejected')
            check_sr_ads(body.decode())
            return body
        except (OSError, http.client.HTTPException):
            if attempt:
                raise
        finally:
            connection.close()


def _projection(scope, original, ad_url, hosts):
    """Only copy validated public rule URLs. Rebuild all private fields and labels."""
    modern = yaml.safe_load(original['stash-modern'])
    old = {p['name'] for p in yaml.safe_load(original['stash-legacy'])['proxies']}
    region = scope == 'seven'
    areas = recovery.seven.REGIONS if region else ('地区-日本', '地区-美国', '地区-台湾')
    groups = {g['name']: g['proxies'] for g in modern['proxy-groups'] if g['name'] in areas}
    prefixes = tuple(prefix for _, prefix in recovery.seven.REGION_PREFIXES) + ('tokyo-',)
    policy = original['shadowrocket-config'].decode()
    china, = [line.split(',')[1] for line in policy.splitlines()
              if line.startswith('DOMAIN-SET,') and '/rules/geo/' in line]
    standby_probe._resource(china, hosts)
    nodes, labels, lines, legacy = [], {}, {}, set()
    for area in areas:
        labels[area] = []
        for real_name in groups[area]:
            number = len(nodes) + 1
            japan = area == recovery.seven.JAPAN
            prefix = 'JP-' if japan else next(p for p in prefixes if real_name.startswith(p))
            name = f'{prefix}drill-{number}'
            labels[area].append(name)
            node = {'type': 'vless', 'name': name, 'uuid': f'00000000-0000-4000-8000-{number:012d}',
                    'server': f'drill-{number}.invalid', 'port': 443}
            fields = {}
            if real_name in old:
                legacy.add(name)
            else:
                node['encryption'] = fields['encryption'] = 'drill'
            if japan:
                origin = recovery.seven.JAPAN_HOST
                node.update(network='ws', tls=True, servername=origin,
                            **{'ws-opts': {'path': '/', 'headers': {'Host': origin}}})
                fields.update(type='ws', security='tls', sni=origin, host=origin, path='/')
            nodes.append(node)
            query = '?' + urlencode(fields) if fields else ''
            lines[name] = f"vless://{node['uuid']}@{node['server']}:443{query}#{name}"
    result = {}
    for fmt in ('clash', 'stash-modern', 'stash-legacy'):
        providers = {}
        references = yaml.safe_load(original[fmt])['rule-providers']
        for label in recovery.PROVIDERS:
            url = references[label]['url']
            standby_probe._resource(url, hosts)
            providers[label] = {'type': 'http', 'url': url}
        keep = legacy if fmt == 'stash-legacy' else set(lines)
        groups = [{'name': area, 'proxies': [x for x in values if x in keep],
                   'type': 'select', 'interval': 1800} for area, values in labels.items()]
        dns = 'geosite:cn' if fmt == 'stash-legacy' else 'rule-set:国内域名'
        body = {'proxies': [p for p in nodes if p['name'] in keep], 'proxy-groups': groups,
                'rule-providers': providers, 'rules': ['MATCH,DIRECT'], 'dns': {'nameserver-policy': {dns: 'system'}}}
        header = '' if fmt == 'clash' else f'#SUBSCRIBED https://{hosts[int(region)]}:8443/drill/{scope}/stash\n'
        result[fmt + '.yaml'] = (header + yaml.safe_dump(body, allow_unicode=True)).encode()
    result['shadowrocket.txt'] = '\n'.join(lines.values()).encode()
    if region:
        result['raw.txt'] = result['shadowrocket.txt']
        result[seven_lkg.HEADERS_FILENAME] = _json({key: {} for key in seven_lkg.VARIANTS})
    else:
        for country, allowed in recovery.COUNTRIES.items():
            result[f'shadowrocket-{country}.txt'] = '\n'.join(
                line for name, line in lines.items() if name.startswith(tuple(allowed))).encode()
    groups = '\n'.join(name + ' = select, ' + ', '.join(values) for name, values in labels.items())
    rules = (f'[General]\n[Proxy Group]\n日常线路 = select, {areas[0]}\n{groups}\n[Rule]\n'
             f'DOMAIN-SET,{ad_url},REJECT\nDOMAIN-SET,{china},DIRECT\nGEOIP,CN,DIRECT\nFINAL,日常线路\n')
    result['shadowrocket-config.conf'] = recovery.seven.shadowrocket_play_policy(rules).encode()
    return result


def _build(files, settings):
    hosts = tuple(urlsplit(settings[k]).hostname for k in ('public_url', 'backend_url'))
    created = json.loads(files[fleetctl.UNIFIED_PREFIX + 'manifest.json'])['created']
    seven_created = json.loads(files['remote/manifest.json'])['seven_created_at']
    if any(type(value) is not int or value <= 0 for value in (created, seven_created)):
        raise ValueError('missing original timestamps')
    original = {scope: {Path(name).stem: files[PREFIX + folder + name]
                        for name in (SEVEN_FILES if scope == 'seven' else recovery.UNIFIED_NAMES)}
                for scope, folder in SCOPE.items()}
    bundle = {}

    def asset(name):
        body = files[PREFIX + name]
        bundle[name] = body
        return body

    _, feeds = recovery.validate_rules(original, asset)
    sources = {scope: _approved_feed(scope, entries[0][1], settings) for scope, entries in feeds.items()}
    captures = {}
    for scope, uri in sources.items():
        body = _capture(uri)
        url = f'https://{uri.netloc}/drill/{scope}/ads'
        captures[scope] = {'url_sha256': _digest(url.encode()), 'sha256': _digest(body)}
        bundle['domain-sets/' + scope + '.list'] = body
        projected = _projection(scope, original[scope], url, hosts)
        if scope == 'unified':
            projected['manifest.json'] = _json({'schema': 1, 'created': created, 'batch': '0' * 32,
                                                'files': {k: _digest(v) for k, v in projected.items()}})
        bundle.update({SCOPE[scope] + name: body for name, body in projected.items()})
    bundle['domain-sets/manifest.json'] = _json(captures)
    bundle['manifest.json'] = _json({'schema': 2, 'seven_created_at': seven_created})
    _allow(bundle)
    return bundle, hosts


def _allow(files):
    if not REQUIRED <= files.keys() or any(not re.fullmatch(
            r'(?:ad-rules/ads|geo-rules/(?:cn-domain|cn-ip|chinamax))-[a-f0-9]{64}\.(?:mrs|list)', path)
            for path in files.keys() - REQUIRED):
        raise ValueError('unexpected rehearsal file')
    for name, body in files.items():
        if name.startswith(('sub-', 'domain-sets/')) and re.search(
                rb'[?&]token=|/download/collection/|/api/file/|/share/|/s/[a-zA-Z0-9_-]{20,}', body, re.I):
            raise ValueError('sensitive route in rehearsal set')


def _run(files, hosts, *, remote=False):
    _allow(files)
    prior = tempfile.tempdir
    with tempfile.TemporaryDirectory(prefix='fleet-standby-', dir='/run' if remote else None) as tmp:
        root = Path(tmp).resolve()
        try:
            tempfile.tempdir = str(root)
            for name, body in files.items():
                path = root / name
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                with path.open('xb') as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    stream.write(body)
            check = recovery.drill(root, backup_manifest=root / 'manifest.json', domain_sets=root / 'domain-sets')
            tls = standby_probe.drill(root, *hosts)
            if not check['passed'] or not tls['passed'] or check['takeover_ready'] or tls['takeover_ready']:
                raise ValueError('incomplete standby rehearsal')
        finally:
            tempfile.tempdir = prior
    if root.exists():
        raise RuntimeError('rehearsal cleanup failed')
    return {'scratch_removed': True, 'recovery': check, 'tls': tls, 'takeover_ready': False}


def _receive(wire):
    digest, data = wire.split(b'\n', 1)
    if not hmac.compare_digest(digest, _digest(data).encode()):
        raise ValueError('rehearsal transport mismatch')
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
        raw = stream.read(MAX_BUNDLE + 1)
    if len(raw) > MAX_BUNDLE:
        raise ValueError('rehearsal too large')
    payload = json.loads(raw)
    files = {k: base64.b64decode(v, validate=True) for k, v in payload['files'].items()}
    return {'verified_transfer': True, **_run(files, payload['hosts'], remote=True)}


def receive():
    os.umask(0o077)
    try:
        print(json.dumps(_receive(sys.stdin.buffer.read(MAX_BUNDLE + 1))))
    except Exception:
        sys.exit('isolated rehearsal failed')


def _send(config, target, files, hosts):
    if (target != 'jp' or target == config['coordinator'] or fleet.servers(config)[target]['country'] != 'JP'):
        raise ValueError('not the specified standby')
    _allow(files)
    args = fleet.ssh_args(target, config)
    args[2] = 'none'
    args[1:1] = ['-F', '/dev/null', '-o', 'ForwardAgent=no', '-o', 'UpdateHostKeys=no',
                 '-o', 'ClearAllForwardings=yes', '-o', 'GlobalKnownHostsFile=/dev/null']
    command = "import sys;sys.path.insert(0,'/opt/argosbx-fleet/current');import standby_bundle;standby_bundle.receive()"
    data = gzip.compress(_json({'hosts': hosts, 'files': {k: base64.b64encode(v).decode() for k,v in files.items()}}))
    if len(data) > MAX_BUNDLE - 65:
        raise ValueError('rehearsal too large')
    process = subprocess.run(args + ['/usr/bin/python3 -IB -c ' + shlex.quote(command)],
                             input=_digest(data).encode() + b'\n' + data, capture_output=True,
                             timeout=150, check=True)
    report = json.loads(process.stdout)
    if (not report.get('verified_transfer') or not report.get('scratch_removed') or report['takeover_ready']
            or not report['recovery']['passed'] or not report['tls']['passed']):
        raise ValueError('standby did not confirm rehearsal')
    return report


def rehearse(backup, *, config, passphrase_file, send=None):
    stage = 'authenticated backup'
    try:
        settings = fleet.read(config)
        files, digest = _open(backup, passphrase_file)
        stage = 'restricted projection'
        bundle, hosts = _build(files, settings['subscription'])
        del files
        stage = 'local drill'
        result = {'backup_sha256': digest, 'synthetic_nodes': True, 'takeover_ready': False,
                  'local': _run(bundle, hosts), 'ssh_sent': False}
        if send is not None:
            stage = 'standby drill'
            result.update(remote=_send(settings, send, bundle, hosts), ssh_sent=True)
        return result
    except Exception as err:
        raise ValueError(f'rehearsal failed in {stage} ({type(err).__name__})') from None


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('backup', type=Path)
    cli.add_argument('--config', type=Path, default=fleet.DEFAULT)
    cli.add_argument('--passphrase-file', type=Path, required=True)
    cli.add_argument('--send', choices=('jp',), help='Opt in to an isolated Panstar drill. Default is local only.')
    print(json.dumps(rehearse(**vars(cli.parse_args()))))

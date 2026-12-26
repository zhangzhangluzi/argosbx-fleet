"""Replicate only the approved, public-facing T1 aggregate over the HA bridge."""
import base64
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import socket
import time
from urllib.parse import urlsplit

from ha_certs import _read
from storage import atomic, lock

PIN = Path('/etc/argosbx-ha/s5.json')
SOURCE = Path('/etc/argosbx-minos/collection-t1-all.json')
FILES = Path('/etc/caddy-sub/minos/collection_t1-all')
MAGIC = b'FLEET-S5-v1\n'
FORMATS = {'clash': 'clash.yaml', 'stash': 'stash.yaml', 'shadowrocket': 'shadowrocket.txt'}
MAX_FILE = 256 * 1024
LIMIT = 5 * MAX_FILE
TTL = 86400
TOKEN = re.compile(r'[A-Za-z0-9_-]{43}')


def require(ok):
    if not ok:
        raise ValueError('S5 replication rejected')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pin():
    value = json.loads(_read(PIN, private=True, owner=os.geteuid(), limit=1024))
    require(value.keys() == {'url', 'files'} and value['files'].keys() == FORMATS.keys()
            and all(re.fullmatch('[a-f0-9]{64}', s) for s in [value['url'], *value['files'].values()]))
    return value


def address(cfg):
    origin = urlsplit(cfg['backend_url'])
    require(origin.scheme == 'https' and origin.hostname and origin.port == 8443
            and origin.netloc == origin.hostname + ':8443')
    return origin.netloc


def approved(host, path, policy):
    return hmac.compare_digest(sha(('https://' + host + path).encode()), policy['url'])


def fetch(host, path, fmt):
    client = http.client.HTTPSConnection(host.split(':')[0], 8443, timeout=6)
    client._create_connection = lambda *a, **kw: socket.create_connection(('127.0.0.1', 8443), 6)
    try:
        client.request('GET', path + '?format=' + fmt, headers={'User-Agent': 'Fleet-S5-HA'})
        response = client.getresponse()
        if response.status in (404, 410):
            return None
        require(response.status == 200 and 'no-store' in response.getheader('Cache-Control', ''))
        return response.read(MAX_FILE + 1)
    finally:
        client.close()


def capture(cfg, policy):
    try:
        raw = _read(SOURCE, private=True, owner=os.geteuid(), limit=65536)
    except FileNotFoundError:
        return {}
    record = json.loads(raw)
    host = address(cfg)
    require(record['key'] == 't1-all' and TOKEN.fullmatch(record['token']))
    path = '/minos/' + record['token']
    if record['host'] != host.split(':')[0] or not approved(host, path, policy):
        return {}
    docs = {}
    for fmt, name in FORMATS.items():
        body = fetch(host, path, fmt)
        if body is None:
            return {}
        require(body == _read(FILES / name, limit=MAX_FILE)
                and sha(body) == policy['files'][fmt])
        docs[fmt] = base64.b64encode(body).decode('ascii')
    require(raw == _read(SOURCE, private=True, owner=os.geteuid(), limit=65536) and pin() == policy)
    return docs


def publish(cfg, revoke=False):
    from ha_bridge import send, encode
    policy = pin()
    stamp = int(time.time())
    files = {} if revoke else capture(cfg, policy)
    packet = MAGIC + encode(dict(url=policy['url'], created=stamp, files=files))
    ack = send(cfg, 'bundle', packet)
    require(ack == dict(accepted=True, created=stamp, files=len(files), digest=sha(packet)))
    print('S5 aggregate replica acknowledged:', len(files), 'files')
    if not revoke:
        require(files)


def validate(packet, policy):
    require(packet.startswith(MAGIC) and len(packet) <= LIMIT)
    value = json.loads(packet[len(MAGIC):])
    require(value.keys() == {'url', 'created', 'files'} and value['url'] == policy['url']
            and type(value['created']) is int and isinstance(value['files'], dict))
    docs = value['files']
    if docs:
        require(docs.keys() == FORMATS.keys())
        for fmt, encoded in docs.items():
            body = base64.b64decode(encoded, validate=True)
            require(0 < len(body) <= MAX_FILE and sha(body) == policy['files'][fmt])
    return value


def paths(root, policy):
    stem = root / ('s5-' + policy['url'])
    return stem.with_suffix('.snapshot'), stem.with_suffix('.revoked')


def sealed(cfg, packet):
    return hmac.digest(bytes.fromhex(cfg['push_key']), packet, 'sha256') + packet


def load(cfg, file, policy):
    data = _read(file, private=True, owner=os.geteuid(), limit=LIMIT + 32)
    require(hmac.compare_digest(sealed(cfg, data[32:]), data))
    return validate(data[32:], policy)


def install(packet, root, cfg):
    policy = pin()
    value = validate(packet, policy)
    stamp = value['created']
    snapshot, denied = paths(root, policy)
    with lock(root / 's5.lock', timeout=3):
        require(abs(time.time() - stamp) <= 90 and pin() == policy)
        if not value['files']:
            atomic(denied, b'revoked\n')
            snapshot.unlink(missing_ok=True)
        else:
            require(not os.path.lexists(denied))
            if os.path.lexists(snapshot):
                # Never replace a newer generation. A re-approved file set may
                # differ, so authenticate the previous timestamp independently.
                old = _read(snapshot, private=True, owner=os.geteuid(), limit=LIMIT + 32)
                require(hmac.compare_digest(old, sealed(cfg, old[32:])))
                require(json.loads(old[32 + len(MAGIC):])['created'] <= stamp)
            atomic(snapshot, sealed(cfg, packet))
            require(load(cfg, snapshot, policy) == value)
    return dict(accepted=True, created=stamp, files=len(value['files']), digest=sha(packet))


def resolve(root, cfg, host, uri, agent):
    path, sep, query = uri.partition('?')
    if (host.lower() != address(cfg) or not path.startswith('/minos/')
            or not TOKEN.fullmatch(path[7:])):
        return None
    try:
        policy = pin()
    except FileNotFoundError:
        return None
    if not approved(address(cfg), path, policy):
        return None
    if sep:
        key, _, fmt = query.partition('=')
        if key != 'format' or fmt not in FORMATS:
            return None
    else:
        fmt = next((s for s in ('shadowrocket', 'stash') if s in agent.lower()), 'clash')
    snapshot, denied = paths(root, policy)
    if os.path.lexists(denied):
        return None
    value = load(cfg, snapshot, policy)
    body = base64.b64decode(value['files'][fmt], validate=True)
    require(-90 <= time.time() - value['created'] < TTL)
    if os.path.lexists(denied) or pin() != policy:
        return None
    return {'Content-Type': 'text/plain; charset=utf-8', 'Profile-Title': 'Minos-T1-ALL',
            'Content-Disposition': 'attachment; filename=Minos-T1-ALL.' + FORMATS[fmt].split('.')[-1],
            'X-Subscription-Fallback': 's5-lkg-cache'}, body

"""Replicate verified download assets over an independently authenticated channel.

The three token hashes identify content. They never authorize a request.
"""
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
import time
from urllib.parse import urlencode, urlsplit
import zlib

import yaml

import recovery_drill as recovery
import seven_fallback
import seven_lkg
import unified_lkg
from servers import check_sr_ads
from storage import atomic, lock

MAX_BLOB = 32 * 1024 * 1024
MAX_META = 16384
ADS = '/share/file/external-seven-shadowrocket-ads'
ROUTES = {**seven_fallback.SCOPE, 'ads': (ADS, 'file', 'files')}
GROUPS = {'unified': unified_lkg.SLOT, 'seven': seven_lkg.SLOT_SECONDS}
GENERATION = re.compile(r'gen-ha-[a-z0-9_]{8,48}')
FIELDS = {'schema', 'created', 'captured', 'batch', 'expires', 'tokens', 'paths', 'files'}
SEVEN = {key: spec[1] for key, spec in seven_lkg.VARIANTS.items()}
HEADERS = 'seven/' + seven_lkg.HEADERS_FILENAME
SELF = 'seven/jpself.txt'
BASE = ({'unified/' + name for name in unified_lkg.PUBLIC_FILES}
        | {'seven/' + name for name in SEVEN.values()}
        | {HEADERS, SELF, 'assets/unified.list', 'assets/seven.list'})


if recovery.seven.SIX_ONLY:
    BASE.discard(SELF)


def _sha(body):
    return hashlib.sha256(body).hexdigest()


def _json(data):
    return json.dumps(data, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def _hashes(files):
    return {name: _sha(body) for name, body in files.items()}


def _tokens(raw):
    db = json.loads(raw)
    tokens = {}
    for scope, (path, kind, table) in ROUTES.items():
        name = path.rsplit('/', 1)[1]
        row, = [r for r in db['tokens'] if r.get('name') == name and r.get('type') == kind]
        if (row.keys() - seven_fallback.PLAIN_TOKEN or not re.fullmatch(seven_lkg.TOKEN, row['token'])
                or sum(r.get('name') == name for r in db[table]) != 1):
            raise ValueError('unsupported share')
        tokens[scope] = row['token']
    return tokens


def _get(path, limit):
    # Do not use an HTTP proxy, follow redirects, or expose private URLs in argv.
    conn = http.client.HTTPConnection('127.0.0.1', 3001, timeout=20)
    try:
        conn.request('GET', path, headers={'User-Agent': 'Shadowrocket/2.2.72',
                                           'Accept-Encoding': 'identity', 'Cache-Control': 'no-cache'})
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError('local response rejected')
        body = response.read(limit + 1)
        if not 0 < len(body) <= limit:
            raise ValueError('local body size rejected')
        return body
    finally:
        conn.close()


def _expires(scope, created):
    age = unified_lkg.MAX_AGE if scope == 'unified' else seven_lkg.MAX_AGE
    slot = GROUPS[scope]
    return (created + age) // slot * slot


def _check_time(meta):
    now = int(time.time())
    if (type(meta['captured']) is not int or meta['captured'] > now
            or any(meta[key].keys() != GROUPS.keys() for key in ('created', 'expires', 'batch'))):
        raise ValueError('invalid payload clock')
    for scope in GROUPS:
        created = meta['created'][scope]
        if (type(created) is not int or not 0 < created <= meta['captured']
                or type(meta['expires'][scope]) is not int
                or meta['expires'][scope] != _expires(scope, created)
                or now >= meta['expires'][scope] or not re.fullmatch('[0-9a-f]{32}', meta['batch'][scope])):
            raise ValueError('expired or invalid snapshot')


def _dependencies(files, settings, *, capture=False):
    unified = {name: files['unified/' + name] for name in unified_lkg.PUBLIC_FILES}
    seven = {key: files['seven/' + name] for key, name in SEVEN.items()}
    recovery.validate_unified(unified)
    recovery.validate_seven(seven)
    seven_lkg.validate_snapshot_headers(json.loads(files[HEADERS]))
    bundles = {'unified': {k.rsplit('.', 1)[0]: v for k, v in unified.items()}, 'seven': seven}
    hosts = {urlsplit(settings[key]).hostname for key in ('public_url', 'backend_url')}
    paths = {}

    def origin(url):
        parsed = urlsplit(url)
        if (parsed.scheme != 'https' or parsed.hostname not in hosts or parsed.port not in (None, 443, 8443)
                or parsed.username is not None or parsed.fragment or re.search(r'[\s\\\x00-\x1f]', url)):
            raise ValueError('untrusted origin')
        return parsed

    def read_asset(relative):
        name = 'assets/' + Path(relative).name
        family = relative.split('-')[0]
        paths[name] = '/rules/' + family + '/' + Path(relative).name
        if capture:
            files[name] = recovery._read(unified_lkg.PUBLIC.parent / relative, recovery.geo_rules.MAX_BYTES)
        return files[name]

    count, feeds = recovery.validate_rules(bundles, read_asset)
    if count != 4:
        raise ValueError('ambiguous rule set')
    for bundle in bundles.values():
        for fmt in ('clash', 'stash-modern', 'stash-legacy'):
            providers = yaml.safe_load(bundle[fmt])['rule-providers']
            for key in recovery.PROVIDERS:
                if origin(providers[key]['url']).query:
                    raise ValueError('unexpected rule query')
        for line in bundle['shadowrocket-config'].decode().splitlines():
            fields = line.strip().split(',')
            if fields[0] == 'DOMAIN-SET':
                uri = origin(fields[1])
                if uri.path.startswith('/rules/') and uri.query:
                    raise ValueError('unexpected domain set query')
    requests = {}
    for scope, entries in feeds.items():
        ((_, url, action),) = entries
        uri = origin(url)
        if action != 'REJECT':
            raise ValueError('invalid domain set action')
        if scope == 'unified':
            if url != settings['backend_url'].rstrip('/') + '/api/file/shadowrocket-ads':
                raise ValueError('invalid unified feed')
        elif uri.path != ADS or not re.fullmatch('token=' + seven_lkg.TOKEN, uri.query):
            raise ValueError('invalid seven feed')
        requests[scope] = uri.path + ('?' + uri.query if uri.query else '')
    return paths, requests


def _check_extras(files, meta, requests):
    if (_sha(requests['seven'].split('token=')[1].encode()) != meta['tokens']['ads']
            or files.keys() != BASE | meta['paths'].keys()):
        raise ValueError('unexpected asset or share')
    for scope in GROUPS:
        body = files['assets/' + scope + '.list']
        if len(body) > recovery.ad_rules.MAX_BYTES:
            raise ValueError('oversized ad list')
        check_sr_ads(body.decode())
    if recovery.seven.SIX_ONLY:
        return
    expected = recovery.seven.uri_members(files['seven/shadowrocket.txt'])[recovery.seven.JAPAN]
    observed = recovery.seven.uri_members(files[SELF])
    if (not expected or observed[recovery.seven.JAPAN] != expected
            or any(rows for k, rows in observed.items() if k != recovery.seven.JAPAN)):
        raise ValueError('Japan URI projection mismatch')


def source_id(settings):
    # No credentials or subscription payloads in the receipt.
    raw = recovery._read(seven_fallback.DATABASE, seven_fallback.MAX_DATABASE)
    unified, files = unified_lkg.load(unified_lkg.PUBLIC)
    slot = seven_lkg.ROOT / 'epochs' / str(int(time.time()) // seven_lkg.SLOT_SECONDS)
    folder = seven_lkg._generation(slot)
    other = recovery._read(folder / seven_lkg.MANIFEST, MAX_META)
    return _sha(_json([_tokens(raw), unified, _sha(other), _sha(_json(settings))]))


def confirm(root, digest):
    import ha_delivery
    folder, meta = ha_delivery._snapshot(root)
    if digest != _sha(_json(meta)):
        return False
    for name in meta['files']:
        ha_delivery._checked(folder, meta, name)
    _check_time(meta)
    return min(meta['expires'].values()) > time.time()+1200 and (root/'active').resolve() == folder


def _build(settings):
    db = seven_fallback.DATABASE
    raw = recovery._read(db, seven_fallback.MAX_DATABASE)
    tokens = _tokens(raw)
    root = unified_lkg.PUBLIC
    initial = unified_lkg._generation(root)
    unified, bodies = unified_lkg.load(root)
    files = {'unified/' + name: body for name, body in bodies.items()}
    slot = seven_lkg.ROOT / 'epochs' / str(int(time.time()) // seven_lkg.SLOT_SECONDS)
    folder = seven_lkg._generation(slot)
    regions = json.loads(recovery._read(folder / seven_lkg.MANIFEST, MAX_META))
    for path, name, _, _ in seven_lkg.VARIANTS.values():
        scope = seven_lkg.scope(path)
        files['seven/' + name] = recovery._read(folder / scope / tokens[scope] / name, recovery.health.MAX_BODY)
    files[HEADERS] = recovery._read(folder / seven_lkg.HEADERS_FILENAME, seven_lkg.MAX_HEADERS_FILE)
    if regions['schema'] != 1 or regions['files'] != _hashes(
            {k.split('/')[1]: v for k, v in files.items() if k.startswith('seven/')}):
        raise ValueError('seven manifest mismatch')
    created = {'unified': unified['created'], 'seven': regions['created']}
    meta = {'schema': 1, 'created': created, 'captured': int(time.time()),
            'batch': {'unified': unified['batch'], 'seven': regions['batch']},
            'expires': {scope: _expires(scope, created[scope]) for scope in GROUPS},
            'tokens': {scope: _sha(token.encode()) for scope, token in tokens.items()}}
    _check_time(meta)
    meta['paths'], requests = _dependencies(files, settings, capture=True)
    if requests['seven'] != ADS + '?token=' + tokens['ads']:
        raise ValueError('wrong ads share')
    for scope, target in requests.items():
        files['assets/' + scope + '.list'] = _get(target, recovery.ad_rules.MAX_BYTES)
    if not recovery.seven.SIX_ONLY:
        query = urlencode({'token': tokens['collection'], 'target': 'URI', 'only': 'jpself'})
        files[SELF] = _get(seven_lkg.COLLECTION + '?' + query, recovery.health.MAX_BODY)
    _check_extras(files, meta, requests)
    if (initial != unified_lkg._generation(root) or folder != seven_lkg._generation(slot)
            or raw != recovery._read(db, seven_fallback.MAX_DATABASE)):
        raise CaptureChanged('source changed during capture')
    meta['files'] = _hashes(files)
    _check_time(meta)
    return _pack(meta, files)


def _pack(meta, files):
    header = _json([meta, {k: len(data) for k, data in files.items()}])
    body = header + b'\n' + b''.join(files[k] for k in sorted(files))
    if len(header) > MAX_META or len(body) > MAX_BLOB:
        raise ValueError('oversized package')
    return zlib.compress(body, 3)


def _unpack(blob, settings):
    if not 0 < len(blob) <= MAX_BLOB:
        raise ValueError('invalid transfer length')
    stream = zlib.decompressobj()
    raw = stream.decompress(blob, MAX_BLOB + 1)
    if not stream.eof or stream.unused_data or len(raw) > MAX_BLOB:
        raise ValueError('invalid compression')
    header, sep, body = raw.partition(b'\n')
    if not sep or len(header) > MAX_META:
        raise ValueError('invalid header')
    meta, sizes = json.loads(header)
    if (header != _json([meta, sizes]) or type(meta['schema']) is not int or meta['schema'] != 1
            or set(meta) != FIELDS
            or meta['tokens'].keys() != ROUTES.keys() or any(
                not re.fullmatch('[0-9a-f]{64}', value) for value in meta['tokens'].values())
            or len(sizes) != len(BASE) + 4 or not BASE <= sizes.keys()):
        raise ValueError('invalid manifest')
    _check_time(meta)
    files = {}
    start = 0
    for name, size in sorted(sizes.items()):
        limit = recovery.geo_rules.MAX_BYTES if name.startswith('assets/') else recovery.health.MAX_BODY
        if type(size) is not int or not 0 < size <= limit:
            raise ValueError('invalid file size')
        files[name] = body[start:start + size]
        start += size
    if start != len(body) or meta['files'] != _hashes(files):
        raise ValueError('invalid asset hashes')
    paths, requests = _dependencies(files, settings)
    if paths != meta['paths']:
        raise ValueError('asset route mismatch')
    _check_extras(files, meta, requests)
    return meta, files


def _previous(folder):
    old = json.loads(recovery._read(folder / 'manifest.json', MAX_META))
    if not isinstance(old, dict) or old.keys() != FIELDS or old['schema'] != 1:
        raise ValueError('unknown generation')
    return old


def _commit(root, meta, files):
    active = root / 'active'
    previous = None
    if active.is_symlink() or active.exists():
        previous = active.readlink().as_posix()
        if not GENERATION.fullmatch(previous):
            raise ValueError('invalid destination')
        old = _previous(root / previous)
        if meta['captured'] < old['captured']:
            raise ValueError('capture rollback')
        for scope in GROUPS:
            same = meta['batch'][scope] == old['batch'][scope]
            if (meta['created'][scope] < old['created'][scope]
                    or same != (meta['created'][scope] == old['created'][scope])):
                raise ValueError('generation rollback')
            if same and any(meta['files'][key] != old['files'][key] for key in BASE
                            if key.startswith(scope + '/') and key != SELF):
                raise ValueError('changed immutable generation')
    folder = Path(tempfile.mkdtemp(prefix='gen-ha-', dir=root))
    pending = root / ('.next-' + folder.name)
    try:
        for name, body in files.items():
            atomic(folder / name, body)
        atomic(folder / 'manifest.json', _json(meta))
        unified_lkg._fsync(folder)
        pending.symlink_to(folder.name)
        _check_time(meta)
        os.replace(pending, active)
        unified_lkg._fsync(root)
    finally:
        pending.unlink(missing_ok=True)
        if not active.is_symlink() or active.readlink().name != folder.name:
            shutil.rmtree(folder)
    for path in root.glob('gen-ha-*'):
        if not GENERATION.fullmatch(path.name) or path.is_symlink() or path.name in (previous, folder.name):
            continue
        try:
            _previous(path)
        except (ValueError, OSError):
            continue
        shutil.rmtree(path, ignore_errors=True)


class CaptureChanged(ValueError):
    pass


def build(settings: dict) -> bytes:
    try:
        try:
            return _build(settings)
        except CaptureChanged:
            # Discard the entire mixed generation. Read authorization again.
            return _build(settings)
    except Exception as error:
        raise ValueError('HA capture rejected (' + type(error).__name__ + ')') from None


def install(blob: bytes, root: Path, settings: dict) -> dict:
    try:
        meta, files = _unpack(blob, settings)
        root = Path(root)
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        if root.is_symlink():
            raise ValueError('invalid destination root')
        root = root.resolve(strict=True)
        with lock(root / '.install.lock'):
            _commit(root, meta, files)
        return meta
    except Exception as error:
        raise ValueError('HA payload rejected (' + type(error).__name__ + ')') from None

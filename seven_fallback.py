"""Serve seven-region snapshots only while the durable share remains authorized."""
import argparse
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import re
from socketserver import ThreadingMixIn, UnixStreamServer
import time
from urllib.parse import parse_qs, urlsplit

import seven_lkg

SOCKET = Path('/run/argosbx-seven-fallback/http.sock')
PRIMARY_SOURCE = seven_lkg.PRIMARY_SOURCE
DATABASE = Path('/var/lib/sub-store/sub-store.json')
SCOPE = {'collection': (seven_lkg.COLLECTION, 'col', 'collections'),
         'policy': (seven_lkg.POLICY, 'file', 'files')}
ASSETS = {(seven_lkg.scope(spec[0]), spec[1]) for spec in seven_lkg.VARIANTS.values()}
PLAIN_TOKEN = {'token', 'name', 'type', 'createdAt'}
MAX_DATABASE = 16 * 1024 * 1024
MAX_ASSET = 8 * 1024 * 1024
PRIMARY_MAX_AGE = 45 * 60


def identity(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def authorized(database, scope, token):
    path, kind, objects = SCOPE[scope]
    name = path.rsplit('/', 1)[-1]
    # Sub-Store 2.44.52 writes the current database synchronously before
    # acknowledging mutations. Each request opens it afresh, even on outage.
    with database.open('rb') as stream:
        before = identity(os.fstat(stream.fileno()))
        data = stream.read(MAX_DATABASE + 1)
        after = identity(os.fstat(stream.fileno()))
    if before != after or after != identity(database.stat()) or not 0 < len(data) <= MAX_DATABASE:
        raise ValueError('invalid Sub-Store database size')
    state = json.loads(data)
    tokens = state['tokens']
    items = state[objects]
    if not isinstance(tokens, list) or not isinstance(items, list):
        raise ValueError('invalid Sub-Store share metadata')
    rows = [row for row in tokens if row.get('type') == kind and row.get('name') == name
            and row.get('token') == token]
    # Count-limited, time-limited, and encrypted shares must use Sub-Store.
    return (len(rows) == 1 and rows[0].keys() <= PLAIN_TOKEN
            and sum(row.get('name') == name for row in items) == 1)


def response(cache, database, uri, scope, asset, *, primary=False, headers_out=None):
    def miss(reason):
        if headers_out is not None:
            headers_out['X-Fleet-Miss'] = reason
        return 503, b''

    if (scope, asset) not in ASSETS or uri.path != SCOPE[scope][0] or len(uri.query) > 512:
        return 404, b''
    parameters = parse_qs(uri.query, keep_blank_values=True)
    tokens = parameters.get('token', [])
    if len(tokens) != 1 or not re.fullmatch(seven_lkg.TOKEN, tokens[0]):
        return 404, b''
    token = tokens[0]
    try:
        now = int(time.time())
        epoch = str(now // seven_lkg.SLOT_SECONDS)
        target = (cache / 'epochs' / epoch).readlink()
        if not re.fullmatch(r'\.\./gen-[A-Za-z0-9_-]+', str(target)):
            raise ValueError('invalid snapshot generation')
        generation = cache / target.name
        if primary and (cache / 'degraded').exists():
            return miss('degraded')
        if primary and now - generation.stat().st_mtime >= PRIMARY_MAX_AGE:
            return miss('aged')
        asset_path = generation / scope / token / asset
        if asset_path.resolve() != asset_path:
            raise ValueError('invalid snapshot path')
        with asset_path.open('rb') as stream:
            body = stream.read(MAX_ASSET + 1)
        if not body or len(body) > MAX_ASSET:
            raise ValueError('invalid subscription asset size')
        if primary:
            with (generation / seven_lkg.HEADERS_FILENAME).open('rb') as stream:
                metadata = stream.read(seven_lkg.MAX_HEADERS_FILE + 1)
            if len(metadata) > seven_lkg.MAX_HEADERS_FILE:
                raise ValueError('subscription metadata is too large')
            headers = seven_lkg.validate_snapshot_headers(json.loads(metadata))
            variant = next(key for key, info in seven_lkg.VARIANTS.items() if info[1] == asset)
        # Read authorization last so concurrent snapshot rotation cannot reuse
        # permission obtained before a completed revocation.
        try:
            if not authorized(database, scope, token):
                return 404, b''
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            return miss('state_unavailable')
        if headers_out is not None:
            headers_out['X-Fleet-Generation'] = seven_lkg.generation_id(generation)
            if primary:
                headers_out.update(headers[variant])
    except (OSError, ValueError, RuntimeError, TypeError, KeyError):
        return miss('snapshot_unavailable')
    return 200, body


class Download(BaseHTTPRequestHandler):
    def log_message(self, *args):
        # Request paths include private share tokens.
        pass

    def do_GET(self):
        asset = self.headers.get('X-Fleet-Snapshot-Asset', '')
        scope = self.headers.get('X-Fleet-Snapshot-Scope', '')
        primary = self.headers.get('X-Fleet-Snapshot-Role') == 'primary'
        headers = {}
        try:
            code, body = response(self.server.cache, self.server.database, urlsplit(self.path), scope, asset,
                                  primary=primary, headers_out=headers)
        except ValueError:
            code, body = 404, b''
        if primary and code == 200:
            condition = self.headers.get('If-None-Match', '')
            tag = headers.get('ETag', '').removeprefix('W/')
            if condition.strip() == '*' or (tag and tag in re.findall(r'"[^"]*"', condition)):
                code, body = 304, b''
        self.send_response(code)
        self.send_header('Cache-Control', 'private, no-store')
        self.send_header('CDN-Cache-Control', 'no-store')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('X-Content-Type-Options', 'nosniff')
        if primary and code >= 400:
            self.send_header('X-Fleet-Miss', headers.get('X-Fleet-Miss', 'ineligible'))
        if code in (200, 304):
            content = 'text/yaml' if asset.endswith('.yaml') else 'text/plain'
            headers.setdefault('Content-Type', content + '; charset=utf-8')
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header('Profile-Update-Interval', '3')
            self.send_header('Vary', 'User-Agent, Accept-Encoding')
            if primary:
                self.send_header('X-Subscription-Source', PRIMARY_SOURCE)
            else:
                self.send_header('X-Subscription-Fallback', seven_lkg.FALLBACK_SOURCE)
        if code != 304:
            self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)


class SnapshotServer(ThreadingMixIn, UnixStreamServer):
    daemon_threads = True

    def __init__(self, socket_path, cache, database):
        self.cache = cache.resolve()
        self.database = database
        super().__init__(str(socket_path), Download)
        socket_path.chmod(0o660)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--socket', type=Path, default=SOCKET)
    cli.add_argument('--cache', type=Path, default=seven_lkg.ROOT)
    cli.add_argument('--database', type=Path, default=DATABASE)
    args = cli.parse_args()
    with SnapshotServer(args.socket, args.cache, args.database) as server:
        server.serve_forever()

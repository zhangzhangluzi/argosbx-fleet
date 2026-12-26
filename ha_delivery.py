"""Read-only Unix HTTP service for immutable, short-lived standby downloads."""
import hmac
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import re
import socket
import socketserver
import stat
import threading
from urllib.parse import urlsplit

import ha_payload as payload
import seven_lkg

SAFE_HEADERS = {
    'Cache-Control': 'private, no-store',
    'CDN-Cache-Control': 'no-store',
    'Referrer-Policy': 'no-referrer',
    'X-Content-Type-Options': 'nosniff',
    'Vary': 'User-Agent, Accept-Encoding',
}
PUBLIC = {Path(f).stem: f for f in payload.unified_lkg.PUBLIC_FILES
          if not f.startswith('stash-')}
HASH = re.compile('[0-9a-f]{64}')
RAW = '/download/collection/all'
CLASH = {'clashmeta', 'meta', 'clash.meta', 'mihomo'}
STATIC = {'ads': 'ad', 'cn-domain': 'geo', 'cn-ip': 'geo', 'chinamax': 'geo'}


class _Denied(Exception):
    pass


def _allow(condition):
    if not condition:
        raise _Denied()


def _settings(settings):
    public, backend = (urlsplit(settings[key]) for key in ('public_url', 'backend_url'))
    for origin in (public, backend):
        if (origin.scheme != 'https' or not origin.hostname or origin.port != 8443
                or origin.username is not None or origin.fragment or not re.fullmatch(
                    r'[a-z0-9.-]+:8443', origin.netloc.lower())):
            raise ValueError('invalid download origin')
    if (public.hostname == backend.hostname or backend.query
            or not re.fullmatch(r'/s/[A-Za-z0-9_-]{16,256}', public.path)
            or not re.fullmatch(r'/[A-Za-z0-9_-]{20,256}', backend.path)):
        raise ValueError('invalid download path')
    expected = backend.geturl() + RAW + '?target=Stash'
    if settings.get('original_stash_url', expected) != expected:
        raise ValueError('unmatched original download')
    return public, backend


def _stash(agent, unified):
    match = re.search(r'\bstash(?:[\s_-]?mac)?[/\s]+([0-9]+)\.([0-9]+)', agent)
    if match:
        version = tuple(map(int, match.groups()))
        mac = re.search(r'stash[\s_-]?mac|macos|mac os x', agent) or (
            version[0] >= 4 and not re.search('iphone|ipad|ios|tvos', agent))
        modern = version >= ((4, 3) if mac else (3, 6))
    else:
        modern = unified
    return 'stash-modern' if modern else 'stash-legacy'


def _auto(agent, default, unified):
    if 'stash' in agent:
        return _stash(agent, unified)
    if 'clash' in agent or 'mihomo' in agent:
        return 'clash'
    if 'shadowrocket' in agent:
        return 'shadowrocket'
    return default


def _params(uri):
    # No decoding, aliases for reserved characters, duplicates or ignored fields.
    _allow(0 < len(uri) <= 2048 and uri.startswith('/') and not uri.startswith('//')
           and re.fullmatch(r'[a-zA-Z0-9?&=._/-]+', uri))
    path, sep, query = uri.partition('?')
    params = {}
    if sep:
        for pair in query.split('&'):
            key, eq, value = pair.partition('=')
            _allow(eq and key not in params and re.fullmatch('[a-z]+', key)
                   and re.fullmatch('[a-zA-Z0-9_.-]*', value))
            params[key] = value
    return path, params


def _route(settings, host, uri, agent):
    """Return a whitelisted asset, optional authorization scope and token hash."""
    public, backend = _settings(settings)
    _allow(isinstance(host, str) and isinstance(uri, str) and isinstance(agent, str)
           and len(agent) <= 2048 and not re.search(r'[\x00-\x1f\x7f]', agent))
    host, agent = host.lower(), agent.lower()
    front = host in (public.hostname, public.netloc.lower())
    back = host in (backend.hostname, backend.netloc.lower())
    _allow(front or back)
    path, args = _params(uri)
    if path.startswith('/rules/'):
        _allow(not args and re.fullmatch(r'/rules/(?:ad|geo)/[a-z-]+-[0-9a-f]{64}\.(?:mrs|list)', path))
        return 'assets/' + path.split('/')[-1], None, None
    if front and hmac.compare_digest(path, public.path):
        _allow(args.keys() <= {'format'})
        fmt = args.get('format', 'auto')
        if fmt in ('auto', ''):
            fmt = _auto(agent, 'clash', True)
        elif fmt == 'stash':
            fmt = _stash(agent, True)
        else:
            _allow(fmt in PUBLIC)
        return 'unified/' + PUBLIC.get(fmt, fmt + '.yaml'), None, None
    if back and path.startswith(backend.path + '/'):
        suffix = path[len(backend.path):]
        if suffix == '/api/file/shadowrocket-ads' and not args:
            return 'assets/unified.list', None, None
        if suffix in ('/api/file/stash', RAW + '/Stash') and not args:
            fmt = _stash(agent, True)
        else:
            _allow(suffix == RAW and args.keys() <= {'target'})
            target = args.get('target', '').lower()
            if target == '':
                fmt = _auto(agent, 'shadowrocket', True)
            elif target == 'stash':
                fmt = _stash(agent, True)
            elif target in CLASH | {'clash'}:
                fmt = 'clash'
            else:
                _allow(target in ('uri', 'shadowrocket'))
                fmt = 'shadowrocket'
        return 'unified/' + PUBLIC.get(fmt, fmt + '.yaml'), None, None

    token = args.pop('token', '')
    _allow(re.fullmatch(seven_lkg.TOKEN, token))
    digest = payload._sha(token.encode())
    if path == payload.ADS and not args:
        return 'assets/seven.list', 'ads', digest
    if path == seven_lkg.POLICY and not args:
        return 'seven/' + payload.SEVEN['shadowrocket-config'], 'policy', digest
    if path == seven_lkg.COLLECTION + '/Stash' and not args:
        args['target'] = 'Stash'
    else:
        _allow(path == seven_lkg.COLLECTION)
    _allow(args.keys() <= {'target', 'platform', 'only'} and not {'target', 'platform'} <= args.keys())
    target = args.get('target', args.get('platform', '')).lower()
    if 'only' in args:
        _allow(payload.SELF in payload.BASE and args['only'] == 'jpself' and target in ('', 'uri', 'shadowrocket'))
        return payload.SELF, 'collection', digest
    if not target:
        fmt = _auto(agent, 'raw', False)
    elif target == 'stash':
        fmt = _stash(agent, False)
    elif target in CLASH:
        fmt = 'clash'
    else:
        _allow(target in ('uri', 'shadowrocket'))
        fmt = 'shadowrocket'
    return 'seven/' + payload.SEVEN[fmt], 'collection', digest


def _read(folder, name, limit):
    # The active link is pinned once. Never follow links inside the generation.
    path = folder / name
    if path.resolve(strict=True) != path:
        raise ValueError('unexpected link')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= limit:
            raise ValueError('invalid file')
        body = stream.read(limit + 1)
        if len(body) != info.st_size:
            raise ValueError('incomplete file')
        return body


def _snapshot(root):
    root = Path(root)
    if root.is_symlink():
        raise ValueError('invalid root')
    root = root.resolve(strict=True)
    current = os.readlink(root / 'active')
    if not payload.GENERATION.fullmatch(current):
        raise ValueError('unrecognized generation')
    folder = root / current
    raw = _read(folder, 'manifest.json', payload.MAX_META)
    meta = json.loads(raw)
    if (meta.keys() != payload.FIELDS or type(meta['schema']) is not int or meta['schema'] != 1
            or raw != payload._json(meta) or meta['tokens'].keys() != payload.ROUTES.keys()
            or any(not HASH.fullmatch(d) for d in (*meta['tokens'].values(), *meta['files'].values()))
            or meta['files'].keys() != payload.BASE | meta['paths'].keys() or len(meta['paths']) != len(STATIC)):
        raise ValueError('malformed manifest')
    payload._check_time(meta)
    for kind, family in STATIC.items():
        ext = 'list' if kind == 'chinamax' else 'mrs'
        candidates = [n for n in meta['paths'] if n.startswith('assets/' + kind + '-')]
        name, = candidates
        expected = f"{kind}-{meta['files'][name]}.{ext}"
        if name != 'assets/' + expected or meta['paths'][name] != '/rules/' + family + '/' + expected:
            raise ValueError('untrusted rule')
    return folder, meta


def _checked(folder, meta, name):
    if name == payload.HEADERS:
        limit = seven_lkg.MAX_HEADERS_FILE
    elif name in ('assets/unified.list', 'assets/seven.list'):
        limit = payload.recovery.ad_rules.MAX_BYTES
    elif name.startswith('assets/'):
        limit = payload.recovery.geo_rules.MAX_BYTES
    else:
        limit = payload.recovery.health.MAX_BODY
    body = _read(folder, name, limit)
    if not hmac.compare_digest(payload._sha(body), meta['files'][name]):
        raise ValueError('download digest mismatch')
    return body


def _error(code):
    return code, dict(SAFE_HEADERS), b''


def resolve(root, settings, host, uri, agent, authorize):
    """Resolve one origin-form request without querying or forwarding to Sub-Store."""
    try:
        if uri.startswith('/minos/'):
            import ha_s5
            result = ha_s5.resolve(root.parent, settings, host, uri, agent)
            if result is None:
                return _error(404)
            headers, body = result
            return 200, {**SAFE_HEADERS, **headers}, body
        name, scope, digest = _route(settings, host, uri, agent)
        folder, meta = _snapshot(root)
        if uri.startswith('/rules/'):
            _allow(meta['paths'].get(name) == uri)
        if scope:
            _allow(hmac.compare_digest(digest, meta['tokens'][scope]))
        body = _checked(folder, meta, name)
        headers = dict(SAFE_HEADERS)
        if name.startswith('seven/') and name != payload.SELF:
            stored = seven_lkg.validate_snapshot_headers(json.loads(_checked(folder, meta, payload.HEADERS)))
            variant = next(k for k, filename in payload.SEVEN.items() if name == 'seven/' + filename)
            headers.update(stored[variant])
        kind = 'text/yaml' if name.endswith('.yaml') else 'text/plain'
        headers.setdefault('Content-Type', 'application/octet-stream' if name.endswith('.mrs')
                           else kind + '; charset=utf-8')
        if not name.startswith('assets/'):
            headers['Profile-Update-Interval'] = '3'
            headers['X-Subscription-Fallback'] = 'seven-lkg-cache' if scope else 'lkg-cache'
        # Re-check the original time window and generation after potentially slow authorization.
        if scope:
            permission = authorize(scope, digest)
            if permission is not True:
                return _error(404 if permission is False else 503)
        payload._check_time(meta)
        if os.readlink(folder.parent / 'active') != folder.name:
            return _error(503)
        return 200, headers, body
    except _Denied:
        return _error(404)
    except Exception:
        # Include failures in the caller's authorization source. Do not log request data.
        return _error(503)


class _Download(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, headers, body):
        self.close_connection = True
        self.send_response_only(code)
        self.send_header('Connection', 'close')
        self.send_header('Content-Length', str(len(body)))
        for key, value in headers.items():
            self.send_header(key, value)
        self.end_headers()
        if body and self.command == 'GET':
            self.wfile.write(body)

    def send_error(self, code, *args, **kwargs):
        self._send(*_error(405 if code == 501 else 400))

    def do_GET(self):
        fields = self.requestline.split()
        if (len(fields) != 3 or fields[1] != self.path
                or len(self.headers.get_all('Host', [])) != 1
                or len(self.headers.get_all('User-Agent', [])) > 1
                or self.headers.get_all('Content-Length', []) not in ([], ['0'])
                or 'Transfer-Encoding' in self.headers):
            self._send(*_error(400))
            return
        self._send(*resolve(self.server.root, self.server.settings, self.headers['Host'],
                            self.path, self.headers.get('User-Agent', ''), self.server.authorize))

    do_HEAD = do_GET


class _Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    request_queue_size = 32

    def get_request(self):
        conn, addr = super().get_request()
        conn.settimeout(6)
        return conn, addr

    def handle_error(self, request, client_address):
        pass

    def process_request(self, request, client_address):
        if not self.limit.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.limit.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.limit.release()


def serve(sock: Path, root: Path, settings: dict, authorize):
    """Bind only a Unix socket in a service-owned runtime directory."""
    _settings(settings)
    sock = Path(sock)
    if sock.is_symlink():
        raise ValueError('refusing socket link')
    if sock.exists():
        old = sock.lstat()
        if not stat.S_ISSOCK(old.st_mode) or old.st_uid != os.geteuid():
            raise ValueError('refusing unrelated socket path')
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as test:
            test.settimeout(1)
            try:
                test.connect(str(sock))
            except ConnectionRefusedError:
                if not os.path.samestat(old, sock.lstat()):
                    raise ValueError('socket replaced')
                sock.unlink()
            else:
                raise ValueError('socket in use')
    with _Server(str(sock), _Download, bind_and_activate=False) as server:
        server.root, server.settings, server.authorize = root, dict(settings), authorize
        server.limit = threading.BoundedSemaphore(8)
        server.server_bind()
        owned = sock.lstat()
        try:
            sock.chmod(0o660)
            server.server_activate()
            server.serve_forever()
        finally:
            if sock.exists() and os.path.samestat(owned, sock.lstat()):
                sock.unlink()

"""Isolated Caddy acceptance for the seven-region fallback paths."""
from contextlib import contextmanager
import http.client
import http.server
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlsplit
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from country_routes import seven_lkg_error_handler, seven_lkg_routes
import seven_lkg as lkg
from seven_fallback import PRIMARY_SOURCE, SnapshotServer
from subscription_health import checked_variant, probe_profile

CADDY = os.environ.get('FLEET_CADDY', '/usr/local/bin/caddy')
TOKENS = {lkg.COLLECTION: 'test-collection-secret', lkg.POLICY: 'test-policy-secret-24'}
BODIES = {key: ('cached-' + key).encode() for key in lkg.VARIANTS}
BODIES['clash'] = (b'proxies: [{name: fixture}]\nproxy-groups: [{name: group, proxies: [fixture]}]\n'
                   b'rules: ["MATCH,DIRECT"]\nrule-providers: {fixture: {type: http}}\n')
RESPONSE_HEADERS = {
    variant: {'Content-Type': 'application/yaml; charset=utf-8' if asset.endswith('.yaml') else 'text/plain; charset=utf-8',
              'Profile-Title': 'base64:Zml4dHVyZQ==',
              'Content-Disposition': f'attachment; filename="{asset}"',
              'ETag': f'W/"fixture-{variant}"'}
    for variant, (_, asset, _, _) in lkg.VARIANTS.items()
}
RESPONSE_HEADERS['clash']['Subscription-Userinfo'] = 'upload=100; download=200; total=10000'
WRONG = 'wrong-authorization-24'
MODE = 'ok'


class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        path = urlsplit(self.path)
        values = parse_qs(path.query)
        if MODE == 'failure':
            status, body = 500, b'origin-failure'
        elif (values.get('token') != [TOKENS.get(path.path)]
              or TOKENS.get(path.path) in self.server.revoked_tokens):
            status, body = 401, b'origin-auth'
        elif values.get('only'):
            status, body = 200, b'filtered-origin'
        elif MODE in ('unity-marker', 'truncated'):
            status, body = 200, BODIES['clash']
        else:
            status, body = 200, b'dynamic-origin'
        self.send_response(status)
        if MODE == 'unity-marker':
            self.send_header('X-Subscription-Fallback', 'lkg-cache')
        elif MODE == 'truncated':
            self.send_header('X-Subscription-Fallback', 'seven-lkg-cache')
            self.send_header('Content-Length', str(len(body) + 50))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def request_response(port, path, agent='curl', method='GET', headers=None):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=4)
    try:
        conn.request(method, path, headers={'User-Agent': agent, **(headers or {})})
        with conn.getresponse() as result:
            return result.status, {name.lower(): value for name, value in result.getheaders()}, result.read()
    finally:
        conn.close()


def request(port, path, agent='curl', method='GET', headers=None):
    status, received, body = request_response(port, path, agent, method, headers)
    return status, received.get('x-subscription-fallback'), body


def primary_request(port, path, agent='curl', headers=None):
    status, received, body = request_response(port, path, agent, headers=headers)
    return status, received.get('x-subscription-source'), body


def check_primary(port, collection, policy, root, database, token_db, origin, fallback_socket):
    global MODE
    for path, agent, variant in (
        (collection, 'FlClash/0.9.1', 'clash'),
        (collection + '&platform=mihomo', 'curl', 'clash'),
        (collection + '&target=Stash', 'Stash/3.6.0', 'stash-modern'),
        (collection, 'Stash/3.4.0', 'stash-legacy'),
        (collection, 'Shadowrocket/2.2.72', 'shadowrocket'),
        (policy, 'Shadowrocket/2.2.72', 'shadowrocket-config'),
        (collection, 'curl', 'raw'),
    ):
        status, headers, body = request_response(port, path, agent)
        assert (status, headers.get('x-subscription-source'), body) == (200, PRIMARY_SOURCE, BODIES[variant]), variant
        assert headers['x-fleet-generation'] == lkg.generation_id(lkg._latest(root))
        assert all(headers.get(name.lower()) == value for name, value in RESPONSE_HEADERS[variant].items())

    status, headers, body = request_response(port, collection, 'FlClash/0.9.1', headers={
        'X-Fleet-Snapshot-Scope': 'policy',
        'X-Fleet-Snapshot-Asset': 'shadowrocket-config.conf',
        'X-Fleet-Snapshot-Role': 'fallback',
    })
    assert status == 200 and body == BODIES['clash']
    assert headers.get('x-subscription-source') == PRIMARY_SOURCE
    assert 'x-subscription-fallback' not in headers
    assert 'private' in headers['cache-control'] and 'no-store' in headers['cache-control']
    assert headers['cdn-cache-control'] == 'no-store'
    etag = RESPONSE_HEADERS['clash']['ETag']
    for request_tag in (etag, etag.removeprefix('W/'), '"a-different-entry", ' + etag, '*'):
        status, headers, body = request_response(port, collection, 'FlClash/0.9.1',
                                                 headers={'If-None-Match': request_tag})
        assert (status, headers.get('x-subscription-source'), body) == (304, PRIMARY_SOURCE, b'')
        assert headers['etag'] == etag and 'no-store' in headers['cache-control']
    assert primary_request(port, collection, 'FlClash/0.9.1', headers={'If-None-Match': '"a-different-entry"'}) == (
        200, PRIMARY_SOURCE, BODIES['clash'])
    assert primary_request(port, collection + '&only=jpself') == (200, None, b'filtered-origin')
    assert primary_request(port, collection + '&target=Surge') == (200, None, b'dynamic-origin')

    current = root / 'epochs' / str(int(time.time()) // lkg.SLOT_SECONDS)
    generation = current.resolve(strict=True)
    metadata = generation / 'response-headers.json'
    header_record = metadata.read_bytes()
    try:
        metadata.unlink()
        assert request_response(port, collection)[1].get('x-fleet-miss') == 'snapshot_unavailable'
        assert primary_request(port, collection) == (200, None, b'dynamic-origin')
        MODE = 'failure'
        assert request(port, collection) == (200, lkg.FALLBACK_SOURCE, BODIES['raw'])
        MODE = 'ok'
        metadata.write_text('{')
        assert primary_request(port, collection) == (200, None, b'dynamic-origin')
    finally:
        MODE = 'ok'
        metadata.write_bytes(header_record)
    original_time = generation.stat()
    try:
        os.utime(generation, (original_time.st_atime, time.time() - 46 * 60))
        assert request_response(port, collection)[1].get('x-fleet-miss') == 'aged'
        assert primary_request(port, collection) == (200, None, b'dynamic-origin')
        MODE = 'failure'
        assert request(port, collection, headers={'X-Fleet-Snapshot-Role': 'primary'}) == (
            200, lkg.FALLBACK_SOURCE, BODIES['raw'])
    finally:
        MODE = 'ok'
        os.utime(generation, ns=(original_time.st_atime_ns, original_time.st_mtime_ns))

    inactive_socket = fallback_socket.with_suffix('.inactive')
    fallback_socket.rename(inactive_socket)
    try:
        assert primary_request(port, collection) == (200, None, b'dynamic-origin')
    finally:
        inactive_socket.rename(fallback_socket)

    lkg.mark_degraded(root, (os.getuid(), os.getgid()))
    try:
        assert request(port, collection) == (200, lkg.FALLBACK_SOURCE, BODIES['raw'])
        assert primary_request(port, collection) == (200, None, BODIES['raw'])
    finally:
        (root / 'degraded').unlink()

    time_limited = dict(token_db['tokens'][0], expiresAt=int(time.time()) + 300)
    database.write_text(json.dumps({**token_db, 'tokens': [time_limited, token_db['tokens'][1]]}))
    try:
        assert primary_request(port, collection) == (200, None, b'dynamic-origin')
    finally:
        database.write_text(json.dumps(token_db))

    MODE = 'failure'
    try:
        assert primary_request(port, collection, 'Stash/3.6.0') == (200, PRIMARY_SOURCE, BODIES['stash-modern'])
        assert primary_request(port, policy) == (200, PRIMARY_SOURCE, BODIES['shadowrocket-config'])
        database.write_text(json.dumps({**token_db, 'tokens': token_db['tokens'][1:]}))
        origin.revoked_tokens.add(TOKENS[lkg.COLLECTION])
        for mode in ('failure', 'ok'):
            MODE = mode
            for request_tag in (etag, '*'):
                status, headers, body = request_response(port, collection, 'FlClash/0.9.1',
                                                         headers={'If-None-Match': request_tag})
                assert status in (401, 404) and body in (b'', b'origin-auth'), (status, body)
                assert 'x-subscription-source' not in headers and 'x-subscription-fallback' not in headers
            assert primary_request(port, policy) == (200, PRIMARY_SOURCE, BODIES['shadowrocket-config'])
    finally:
        database.write_text(json.dumps(token_db))
        origin.revoked_tokens.clear()
        MODE = 'ok'


@contextmanager
def caddy(config):
    result = subprocess.run([CADDY, 'validate', '--config', str(config), '--adapter', 'caddyfile'],
                            text=True, capture_output=True, check=False, timeout=15)
    if result.returncode:
        raise RuntimeError(result.stderr)
    with (config.parent / 'caddy.log').open('w+') as log:
        process = subprocess.Popen([CADDY, 'run', '--config', str(config), '--adapter', 'caddyfile'],
                                   stdout=log, stderr=log)
        try:
            yield process
        except Exception:
            log.seek(0)
            print(log.read()[-4000:], file=sys.stderr)
            raise
        finally:
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


@contextmanager
def gateway(path, root, database):
    with SnapshotServer(path, root, database) as service:
        thread = threading.Thread(target=service.serve_forever, daemon=True)
        thread.start()
        try:
            yield
        finally:
            service.shutdown()
            thread.join(timeout=5)


def main():
    global MODE
    with (tempfile.TemporaryDirectory(prefix='fleet-ci-seven-') as folder,
          http.server.ThreadingHTTPServer(('127.0.0.1', 0), Origin) as origin):
        origin.revoked_tokens = set()
        thread = threading.Thread(target=origin.serve_forever, daemon=True)
        thread.start()
        try:
            root = Path(folder) / 'lkg'
            database = Path(folder) / 'sub-store.json'
            fallback_socket = Path(folder) / 'fallback.sock'
            collection_name, policy_name = (path.rsplit('/', 1)[-1] for path in (lkg.COLLECTION, lkg.POLICY))
            token_db = {'tokens': [
                {'type': 'col', 'name': collection_name, 'token': TOKENS[lkg.COLLECTION]},
                {'type': 'file', 'name': policy_name, 'token': TOKENS[lkg.POLICY]},
            ], 'collections': [{'name': collection_name}], 'files': [{'name': policy_name}]}
            database.write_text(json.dumps(token_db))
            owner = (os.getuid(), os.getgid())
            lkg.publish(root, BODIES, TOKENS, owner, headers=RESPONSE_HEADERS)
            with socket.socket() as sock:
                sock.bind(('127.0.0.1', 0))
                port = sock.getsockname()[1]
                with socket.socket() as tls_socket:
                    tls_socket.bind(('127.0.0.1', 0))
                    tls_port = tls_socket.getsockname()[1]
                    with socket.socket() as primary_socket:
                        primary_socket.bind(('127.0.0.1', 0))
                        primary_port = primary_socket.getsockname()[1]
            upstream = '127.0.0.1:' + str(origin.server_port)
            config = Path(folder) / 'Caddyfile'
            extra_routes = [
                f'handle {lkg.COLLECTION} {{ reverse_proxy {upstream} }}',
                f'handle {lkg.POLICY} {{ reverse_proxy {upstream} }}',
                'handle { respond "outside" 404 }',
            ]
            # Expand one-line site directives so this also checks the normal Caddyfile adapter.
            extra_routes = [line.replace(' { ', ' {\n ').replace(' }', '\n}') for line in extra_routes]
            cert, key = Path(folder) / 'cert.pem', Path(folder) / 'key.pem'
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                            '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                            '-out', str(cert), '-keyout', str(key)], check=True, capture_output=True, timeout=15)
            routes = [
                *seven_lkg_routes(root, upstream),
                'handle_errors 5xx {', ' route {', *seven_lkg_error_handler(root, fallback_socket),
                '  handle {\n   respond "" {err.status_code}\n  }', ' }', '}', *extra_routes,
            ]
            primary_routes = [
                *seven_lkg_routes(root, upstream, primary=True, socket_path=fallback_socket),
                'handle_errors 5xx {', ' route {',
                *seven_lkg_error_handler(root, fallback_socket, primary=True, upstream=upstream),
                '  handle {\n   respond "" {err.status_code}\n  }', ' }', '}', *extra_routes,
            ]
            config.write_text('\n'.join(['{', ' admin off', ' auto_https disable_redirects', '}',
                                         f'http://127.0.0.1:{port} {{', *routes, '}',
                                         f'http://127.0.0.1:{primary_port} {{', *primary_routes, '}',
                                         f'https://localhost:{tls_port} {{', f'tls {cert} {key}', *routes, '}\n']))
            collection = lkg.COLLECTION + '?token=' + TOKENS[lkg.COLLECTION]
            policy = lkg.POLICY + '?token=' + TOKENS[lkg.POLICY]

            with gateway(fallback_socket, root, database), caddy(config) as process:
                for _ in range(100):
                    if process.poll() is not None:
                        raise RuntimeError('Caddy fixture exited')
                    try:
                        if request(port, '/outside')[0] == 404:
                            break
                    except OSError:
                        time.sleep(.05)
                else:
                    raise RuntimeError('Caddy fixture did not bind')
                assert request(port, collection) == (200, None, b'dynamic-origin')
                assert request(port, policy) == (200, None, b'dynamic-origin')
                check_primary(primary_port, collection, policy, root, database, token_db, origin, fallback_socket)

                def cached(path, agent, variant):
                    assert request(port, path, agent) == (200, 'seven-lkg-cache', BODIES[variant]), variant

                MODE = 'failure'
                cached(collection, 'FlClash/0.9.1', 'clash')
                cached(collection + '&target=ClashMeta', 'curl', 'clash')
                cached(collection + '&platform=mihomo', 'curl', 'clash')
                cached(collection, 'Stash/3.6.0', 'stash-modern')
                cached(collection, 'Stash/3.4.0', 'stash-legacy')
                cached(collection, 'Stash/4.2.0 macOS', 'stash-legacy')
                cached(collection, 'StashMac/4.3.0', 'stash-modern')
                cached(collection, 'Stash', 'stash-legacy')
                cached(collection + '&target=Stash', 'curl', 'stash-legacy')
                cached(collection, 'Shadowrocket/2.2.72', 'shadowrocket')
                cached(collection + '&target=URI', 'curl', 'shadowrocket')
                cached(collection, 'curl', 'raw')
                cached(policy, 'Shadowrocket/2.2.72', 'shadowrocket-config')

                def measure_path(path=collection, expected=lkg.FALLBACK_SOURCE):
                    (Path(folder) / '.curlrc').write_text('invalid-option-for-native-probe\n')
                    with patch.dict(os.environ, {'CURL_CA_BUNDLE': str(cert), 'CURL_HOME': folder,
                                                 'https_proxy': 'http://127.0.0.1:9', 'NO_PROXY': ''}):
                        row, fresh = probe_profile(
                            f'https://localhost:{tls_port}' + path, 'caddy-origin', 'us',
                            'isolated-seven', 'FlClash/0.9.1', lambda body: checked_variant(body, 'clash', {}),
                            timeout=5, fallback_source=expected,
                        )
                    assert fresh is None and not row['passed'], row
                    return row

                seven = measure_path()
                assert seven['stage'] == 'static_fallback' and seven['servable'], seven
                MODE = 'unity-marker'
                unified = measure_path(expected='lkg-cache')
                assert unified['fallback_source'] == 'lkg-cache' and unified['servable'], unified
                wrong_scope = measure_path()
                assert wrong_scope['stage'] == 'unexpected_fallback_scope' and not wrong_scope['servable'], wrong_scope
                MODE = 'truncated'
                truncated = measure_path()
                assert truncated['stage'] == 'body_transfer' and not truncated['servable'], truncated
                MODE = 'ok'
                rejected = measure_path(lkg.COLLECTION + '?token=' + WRONG)
                assert rejected['stage'] == 'http_status' and rejected['http_status'] == 401, rejected
                MODE = 'failure'
                for path in (lkg.COLLECTION, lkg.COLLECTION + '?token=' + WRONG,
                             lkg.COLLECTION + '?token=' + TOKENS[lkg.POLICY],
                             lkg.POLICY + '?token=' + TOKENS[lkg.COLLECTION],
                             collection + '&only=jpself', collection + '&target=Surge',
                             collection + '&token=' + WRONG, collection + '&token=' + TOKENS[lkg.COLLECTION]):
                    status, fallback, _ = request(port, path)
                    assert status // 100 == 5 and fallback is None
                assert request(port, '/outside')[0] == 404
                assert request(port, collection, method='HEAD')[1] is None

                MODE = 'ok'
                lkg.mark_degraded(root, owner)
                cached(collection, 'FlClash/0.9.1', 'clash')
                assert request(port, lkg.COLLECTION + '?token=' + WRONG) == (401, None, b'origin-auth')
                assert request(port, collection + '&only=jpself') == (200, None, b'filtered-origin')
                lkg.publish(root, BODIES, TOKENS, owner, headers=RESPONSE_HEADERS)
                assert request(port, collection) == (200, None, b'dynamic-origin')
                MODE = 'failure'
                now = int(time.time()) // lkg.SLOT_SECONDS
                (root / 'epochs' / str(now)).unlink()
                assert request(port, collection)[0:2] == (503, None)
                expired = measure_path()
                assert expired['http_status'] == 503 and not expired['servable'], expired
                MODE = 'ok'
                assert primary_request(primary_port, collection) == (200, None, b'dynamic-origin')
                lkg.publish(root, BODIES, TOKENS, owner, headers=RESPONSE_HEADERS)
                origin.shutdown()
                origin.server_close()
                cached(collection, 'Stash/3.6.0', 'stash-modern')
                assert primary_request(primary_port, collection, 'Stash/3.6.0') == (
                    200, PRIMARY_SOURCE, BODIES['stash-modern'])
                database.write_text(json.dumps({**token_db, 'tokens': token_db['tokens'][1:]}))
                for agent in ('FlClash/0.9.1', 'Stash/3.6.0', 'Stash/3.4.0', 'Shadowrocket/2.2.72', 'curl'):
                    for headers in ({}, {'If-None-Match': '*'}):
                        assert request(port, collection, agent, headers=headers) == (404, None, b'')
                cached(policy, 'Shadowrocket/2.2.72', 'shadowrocket-config')
                database.write_text(json.dumps({**token_db, 'tokens': [dict(token_db['tokens'][1], mode='count')]}))
                assert request(port, policy) == (404, None, b'')
                database.write_text('{')
                assert request(port, policy) == (503, None, b'')
                database.write_text(json.dumps(token_db))
                cached(policy, 'Shadowrocket/2.2.72', 'shadowrocket-config')
                print('PASS native seven-region fallback variants, authentication, expiry and recovery')
        finally:
            if thread.is_alive():
                origin.shutdown()
            thread.join(timeout=5)


if __name__ == '__main__':
    main()

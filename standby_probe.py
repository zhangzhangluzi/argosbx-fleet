"""One-shot, loopback-only TLS rehearsal of a private, unpacked recovery set."""
import argparse
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler
import json
from pathlib import Path
import re
import secrets
import socket
from socketserver import TCPServer
import ssl
import subprocess
import tempfile
import threading
from urllib.parse import urlsplit

import yaml

import recovery_drill as recovery
from servers import check_sr_ads


def _contexts(root, hosts):
    # A short-lived, private trust anchor shared by this client and listener only.
    config, cert, key = [root / name for name in ('openssl.cnf', 'cert.pem', 'key.pem')]
    config.write_text('[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n'
                      '[dn]\nCN=standby-drill\n[ext]\nbasicConstraints=critical,CA:FALSE\n'
                      'keyUsage=critical,digitalSignature,keyEncipherment\n'
                      'extendedKeyUsage=serverAuth,clientAuth\nsubjectAltName='
                      + ','.join('DNS:' + h for h in hosts) + '\n')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                    '-config', str(config), '-keyout', str(key), '-out', str(cert)],
                   check=True, timeout=20, stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    for context in (server, client):
        context.load_cert_chain(cert, key)
        context.load_verify_locations(cafile=str(cert))
        context.verify_mode = ssl.CERT_REQUIRED

    def verify_sni(connection, name, _context):
        if name not in hosts:
            return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
        connection.drill_host = name

    server.sni_callback = verify_sni
    return server, client


class _Listener(TCPServer):
    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(5)
        try:
            return self.context.wrap_socket(connection, server_side=True), address
        except BaseException:
            connection.close()
            raise

    def handle_error(self, *_):
        # Do not emit request paths, source bytes or the client certificate.
        pass


class _Download(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        host = self.headers.get('Host', '')
        token = self.headers.get('Authorization', '')
        route = self.server.routes.get((host, self.path))
        status, body = 404, b''
        if host.partition(':')[0] != self.connection.drill_host:
            status = 421
        elif route is not None:
            path, limit, private = route
            if private and (not self.server.grant or not secrets.compare_digest(self.server.grant, token)):
                status = 403
            else:
                body = recovery._read(path, limit)
                status = 200
        self.send_response(status)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'private, no-store')
        self.end_headers()
        self.wfile.write(body)


def _get(port, context, route, grant='', *, sni=None):
    host, path = route
    request = (f'GET {path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: {grant}\r\n'
               'Cache-Control: no-cache\r\nConnection: close\r\n\r\n').encode('ascii')
    # Never resolve a production hostname, use a proxy, follow a redirect or reuse a connection.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
        raw.settimeout(5)
        raw.connect(('127.0.0.1', port))
        with context.wrap_socket(raw, server_hostname=sni or host.partition(':')[0]) as tls:
            tls.sendall(request)
            with http.client.HTTPResponse(tls) as response:
                response.begin()
                if response.getheader('Cache-Control') != 'private, no-store':
                    raise ValueError('unexpected caching policy')
                return response.status, response.read()


def _resource(url, hosts):
    parts = urlsplit(url)
    if (parts.scheme != 'https' or parts.hostname not in hosts or parts.port not in (None, 443, 8443)
            or parts.username is not None or parts.fragment or parts.query
            or any(c.isspace() or ord(c) < 32 for c in url)):
        raise ValueError('out-of-scope dependency')
    return parts.netloc.lower(), parts.path


def _routes(base, hosts, captures):
    unified, _ = recovery._unified(base)
    seven, _, _ = recovery._seven(base)
    bundles = {'unified': {name.rsplit('.', 1)[0]: body for name, body in unified.items()}, 'seven': seven}
    assets, feeds = recovery.validate_rules(bundles, lambda name: recovery._read(base / name, recovery.geo_rules.MAX_BYTES))
    if captures is not None:
        recovery._domain_sets(captures, feeds)
        captures = captures.resolve(strict=True)
    routes, jobs = {}, {}

    def add(route, path, limit, private, group, name):
        record = (path, limit, private)
        if routes.setdefault(route, record) != record:
            raise ValueError('ambiguous dependency')
        jobs[route] = (group, name)

    for scope, host in zip(('unified', 'seven'), hosts):
        folder = base / ('sub-lkg/active' if scope == 'unified' else 'sub-seven-lkg/current')
        for variant in bundles[scope]:
            if scope == 'unified':
                filename, = [name for name in unified if name.rsplit('.', 1)[0] == variant]
            else:
                filename = recovery.seven_lkg.VARIANTS[variant][1]
            add((host + ':8443', '/drill/' + scope + '/' + filename), folder / filename,
                recovery.health.MAX_BODY, True, scope, variant)
        static = set()
        for name in ('clash', 'stash-modern', 'stash-legacy'):
            providers = yaml.safe_load(bundles[scope][name])['rule-providers']
            static.update(providers[key]['url'] for key in recovery.PROVIDERS)
        for line in bundles[scope]['shadowrocket-config'].decode().splitlines():
            fields = line.strip().split(',')
            if fields[0] == 'DOMAIN-SET' and urlsplit(fields[1]).path.startswith('/rules/geo/'):
                static.add(fields[1])
        for url in static:
            route = _resource(url, hosts)
            _, _, family, filename = route[1].split('/')
            asset = family + '-rules/' + filename
            add(route, base / asset, recovery.geo_rules.MAX_BYTES, False, 'rules', asset)
        if captures is not None:
            (entry,) = feeds[scope]
            route = _resource(entry[1], hosts)
            if route[1] != '/drill/' + scope + '/ads':
                raise ValueError('unsanitized domain set reference')
            add(route, captures / (scope + '.list'), recovery.ad_rules.MAX_BYTES, True, 'domain_sets', scope)
    return routes, jobs, bundles, assets


def _exercise(server, client, jobs, expected, assets):
    port = server.server_address[1]
    received = {scope: {} for scope in ('unified', 'seven', 'rules', 'domain_sets')}
    private = []
    for route, (scope, name) in jobs.items():
        if server.routes[route][2]:
            private.append(route)
        status, body = _get(port, client, route, server.grant if route in private else '')
        if status != 200 or not body or (scope in expected and body != expected[scope][name]):
            raise ValueError('delivery mismatch')
        received[scope][name] = body
    recovery.validate_unified({name: received['unified'][name.rsplit('.', 1)[0]] for name in recovery.UNIFIED_NAMES})
    recovery.validate_seven(received['seven'])
    verified, _ = recovery.validate_rules({key: received[key] for key in expected}, received['rules'].__getitem__)
    if verified != assets or len(received['rules']) != assets:
        raise ValueError('incomplete rule closure')
    for scope, body in received['domain_sets'].items():
        check_sr_ads(body.decode())
        route, = [route for route, job in jobs.items() if job == ('domain_sets', scope)]
        path, limit, _ = server.routes[route]
        index = json.loads(recovery._read(path.parent / 'manifest.json', 4096))
        if hashlib.sha256(body).hexdigest() != index[scope]['sha256']:
            raise ValueError('domain list changed')
    token = server.grant
    mismatch = next(route for route in private if jobs[route][0] == 'seven')[0].partition(':')[0]
    if _get(port, client, private[0], token, sni=mismatch) != (421, b''):
        raise ValueError('Host and SNI mismatch accepted')
    for grant in ('', 'Bearer invalid', token):
        if grant == token:
            server.grant = None
        for route in private:
            if _get(port, client, route, grant) != (403, b''):
                raise ValueError('private asset leaked')
    return {'passed': len(received['domain_sets']) == 2, 'loopback_only': True, 'host_sni_verified': 2,
            'host_sni_mismatch_denied': 1, 'unified_formats': len(received['unified']),
            'seven_formats': len(received['seven']), 'public_assets_verified': verified,
            'domain_sets_verified': len(received['domain_sets']), 'missing_denied': len(private),
            'invalid_denied': len(private), 'revoked_denied': len(private), 'temporary_certificate': True,
            'synthetic_authorization': True, 'production_certificate_verified': False,
            'live_authorization_verified': False, 'takeover_ready': False}


def drill(base, subscription_host, download_host, *, domain_sets=None):
    """Replay only private drill fixtures. No public routing, live credentials or certificate use."""
    stage = 'inputs'
    try:
        hosts = (subscription_host.lower(), download_host.lower())
        if len(set(hosts)) != 2 or any(not re.fullmatch(
                r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}', h) for h in hosts):
            raise ValueError('invalid DNS hosts')
        base = Path(base).resolve(strict=True)
        captures = Path(domain_sets).absolute() if domain_sets is not None else base / 'domain-sets'
        if domain_sets is None and not captures.exists():
            captures = None
        routes, jobs, expected, assets = _routes(base, hosts, captures)
        stage = 'temporary TLS'
        with tempfile.TemporaryDirectory(prefix='fleet-standby-') as scratch:
            context, client = _contexts(Path(scratch), hosts)
            with _Listener(('127.0.0.1', 0), _Download) as listener:
                listener.context = context
                listener.routes = routes
                listener.grant = 'Bearer ' + secrets.token_urlsafe(32)
                worker = threading.Thread(target=listener.serve_forever, args=(0.02,), daemon=True)
                worker.start()
                stage = 'loopback HTTPS'
                try:
                    return _exercise(listener, client, jobs, expected, assets)
                finally:
                    listener.shutdown()
                    worker.join()
    except Exception as error:
        raise ValueError(f'standby probe failed in {stage} ({type(error).__name__})') from None


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('base', type=Path)
    parser.add_argument('subscription_host')
    parser.add_argument('download_host')
    parser.add_argument('--domain-sets', type=Path)
    print(json.dumps(drill(**vars(parser.parse_args()))))

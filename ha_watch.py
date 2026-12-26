"""One bounded standby observation. No persisted probe URLs, bodies or secrets."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import errno
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
import time

import ha_bridge
import ha_certs
import ha_delivery as delivery
import ha_dns
import subscription_health as health


MIN_LIFE = 15 * 60
MIN_TLS = 3 * 86400
MIN_COUNTS = {'JP-': 1, 'US-': 1}
FAILURES = {'network', 'timeout', 'server_error'}
NETWORK = {errno.ECONNREFUSED, errno.ECONNRESET, errno.ETIMEDOUT, errno.ENETUNREACH,
           errno.EHOSTUNREACH, errno.ECONNABORTED, errno.EPIPE}


def _ledger(path, tokens):
    data = ha_bridge.ledger(Path(path))
    if not data['armed'] or data['approved'] != tokens:
        return 'unarmed'
    return 'revoked' if set(tokens.values()) & data['denied'].keys() else 'ready'


def _ready(settings, diagnostics=None):
    info = diagnostics if diagnostics is not None else {}
    stage = 'manifest'
    try:
        folder, meta = delivery._snapshot(settings['root'])
        info['remaining_seconds'] = {name:int(end-time.time()) for name,end in meta['expires'].items()}
        if min(meta['expires'].values()) - time.time() < MIN_LIFE:
            return 'expiring', None
        stage = 'file_digest'
        files = {name:delivery._checked(folder,meta,name) for name in meta['files']}
        stage = 'formats_and_rules'
        paths, requests = delivery.payload._dependencies(files, settings)
        if paths != meta['paths']:
            raise ValueError('asset route mismatch')
        delivery.payload._check_extras(files, meta, requests)
        info['verified_files'] = len(files)
        stage = 'ledger'
        status = _ledger(settings['ledger'], meta['tokens'])
        if status != 'ready':
            return status, None
        return status, (folder, meta)
    except Exception as error:
        if stage == 'manifest' and str(error) == 'expired or invalid snapshot':
            stage = 'expiry_or_clock'
        info.update(stage=stage, error_type=type(error).__name__)
        return 'unavailable', None


def _change(settings, ready):
    folder, meta = ready
    try:
        new_folder, new_meta = delivery._snapshot(settings['root'])
    except Exception as error:
        return 'expiry_or_clock' if str(error) == 'expired or invalid snapshot' else 'snapshot_unavailable'
    if meta['tokens'] != new_meta['tokens']:
        return 'authorization_changed'
    if min(new_meta['expires'].values()) - time.time() < MIN_LIFE:
        return 'expiring'
    if new_folder == folder and new_meta != meta:
        return 'manifest_changed'
    try:
        status = _ledger(settings['ledger'], new_meta['tokens'])
    except Exception:
        return 'ledger_unavailable'
    if status != 'ready':
        return status
    return 'generation' if new_folder != folder else None


def _current(settings, ready):
    return bool(ready) and _change(settings, ready) is None


def _cert_matches(directory, hostname, der):
    root = Path(directory)
    name = os.readlink(root / 'active')
    if not ha_certs.GEN.fullmatch(name):
        return False
    chain = ha_certs._read(root / name / (hostname + '.crt'), limit=49152)
    cert = ha_certs.CERT.match(chain)
    return cert is not None and der == ssl.PEM_cert_to_DER_cert(cert.group().decode())


def _fetch(host, ip, uri, cert_root):
    # Keep HTTP Host and TLS SNI on the published name. Never resolve it, follow
    # a redirect, invoke a proxy, or transparently reconnect to the public DNS.
    context = ssl.create_default_context()
    conn = http.client.HTTPSConnection(host, port=8443, timeout=6, context=context)
    conn.auto_open = False
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
        raw.settimeout(6)
        raw.connect((ip, 8443))
        try:
            conn.sock = context.wrap_socket(raw, server_hostname=host)
            if cert_root is not None:
                end = ssl.cert_time_to_seconds(conn.sock.getpeercert()['notAfter'])
                if end - time.time() < MIN_TLS or not _cert_matches(
                        cert_root, host, conn.sock.getpeercert(binary_form=True)):
                    return 'standby_certificate', b''
            conn.request('GET', uri, headers={'Host': host + ':8443', 'Accept-Encoding': 'identity',
                     'User-Agent': 'FlClash/0.9.1', 'Cache-Control': 'no-cache', 'Connection': 'close'})
            response = conn.getresponse()
            if 500 <= response.status < 600:
                return 'server_error', b''
            if response.status != 200:
                return ('client_error' if 400 <= response.status < 500 else 'unexpected_http'), b''
            source = response.getheader('X-Subscription-Fallback')
            if cert_root is not None and source != 'lkg-cache':
                return 'wrong_source', b''
            if cert_root is None and source is not None:
                return 'origin_fallback', b''
            expected = response.length
            body = response.read(health.MAX_BODY + 1)
            if not 0 < len(body) <= health.MAX_BODY or (expected is not None and expected != len(body)):
                return 'invalid_body', b''
            return 'ok', body
        finally:
            conn.close()


def _probe(settings, origin, uri, side, ready):
    local = side == 'jp'
    address = '127.0.0.1' if local else settings['dns']['us_ipv4']
    try:
        status, body = _fetch(origin.hostname, address, uri, settings['cert_root'] if local else None)
    except ssl.SSLError:
        return 'tls_error'
    except TimeoutError:
        return 'timeout'
    except http.client.RemoteDisconnected:
        return 'network'
    except OSError as err:
        return 'network' if err.errno in NETWORK else 'unknown'
    except Exception:
        return 'unknown'
    if status != 'ok':
        return status
    try:
        minimum = {**MIN_COUNTS, **settings.get('minimum_by_prefix', {})}
        if not all(type(v) is int and v > 0 for v in minimum.values()):
            return 'invalid_config'
        health.checked_variant(body, 'clash', minimum)
        if local:
            if not ready:
                return 'not_ready'
            if delivery.payload._sha(body) != ready[1]['files']['unified/clash.yaml']:
                return 'standby_mismatch'
    except Exception:
        return 'invalid_profile'
    return 'ok'


def _pair(settings, origin, uri, side, ready):
    first = _probe(settings, origin, uri, side, ready)
    if side != 'us' or first not in FAILURES:
        return first
    # A fresh, separately validated connection must agree. A recovered first
    # failure breaks both failure and recovery streaks for this minute.
    second = _probe(settings, origin, uri, side, ready)
    return first if second in FAILURES else 'unconfirmed'


def s5_readiness(settings, backend, check_tls=False):
    # Validate as the service identity. The watchdog never receives a URL token.
    import subprocess
    if not Path('/etc/argosbx-ha/s5.json').exists():
        return {'status':'disabled'}
    try:
        data = json.loads(subprocess.check_output([
            '/usr/sbin/runuser', '-u', 'argosbx-ha', '--', '/usr/bin/python3', '-E', '-B',
            str(Path(__file__).resolve().with_name('ha_bridge.py')), 's5-status'],
            timeout=8, stderr=subprocess.DEVNULL))
        if data['host'] != backend.netloc or not MIN_LIFE <= data['remaining'] <= 86490:
            return {'status':'ineligible'}
        if check_tls:
            status, _ = _fetch(backend.hostname, '127.0.0.1', '/minos/', settings['cert_root'])
            if status != 'client_error':
                return {'status':'tls_or_delivery'}
        return {'status':'ready', 'remaining':data['remaining'],
                'warning':data['remaining'] < 86400-900}
    except Exception:
        return {'status':'unavailable'}


def run(settings, *, enabled=False):
    dns = settings['dns']
    ha_dns._validate(dns)
    public, backend = delivery._settings(settings)
    if (type(enabled) is not bool or not all(Path(settings[k]).is_absolute()
            for k in ('ledger', 'root', 'cert_root'))):
        raise ValueError('invalid settings')
    endpoints = {'public': (public, public.path + '?format=clash'),
                 'backend': (backend, backend.path + delivery.RAW + '?target=ClashMeta')}
    mapping = {}
    for kind, (origin, _) in endpoints.items():
        key, = [key for key, rec in dns['records'].items()
                if rec['name'] == origin.hostname and rec['proxied'] is (kind == 'public')]
        mapping[kind] = key
    diagnostics = {}
    readiness, ready = _ready(settings, diagnostics)
    with ThreadPoolExecutor(max_workers=4) as pool:
        tasks = {(kind, side): pool.submit(_pair, settings, origin, uri, side, ready)
                 for kind, (origin, uri) in endpoints.items() for side in ('us', 'jp')}
        probes = {kind: {side: tasks[kind, side].result() for side in ('us', 'jp')} for kind in endpoints}
    reason = _change(settings, ready) if ready else None
    if reason:
        diagnostics['change'] = reason
        readiness = 'changed'
        # Re-validate a rotated standby once. Preserve both original US observations
        # and make only one DNS decision. Never retry a revoked or altered grant.
        if reason == 'generation':
            detail = diagnostics['recheck'] = {}
            status, fresh = _ready(settings, detail)
            detail['status'] = status
            if fresh and fresh[1]['tokens'] == ready[1]['tokens']:
                with ThreadPoolExecutor(max_workers=2) as pool:
                    retry = {k: pool.submit(_pair, settings, origin, uri, 'jp', fresh)
                             for k,(origin,uri) in endpoints.items()}
                    for kind in endpoints:
                        probes[kind]['jp'] = retry[kind].result()
                detail['change'] = _change(settings, fresh)
                if not detail['change']:
                    readiness = 'ready'
            elif fresh:
                detail['change'] = 'authorization_changed'
    observations = {}
    for kind, record in mapping.items():
        us, jp = probes[kind]['us'], probes[kind]['jp']
        observations[record] = {'us': True if us == 'ok' else False if us in FAILURES else None,
                                'jp': readiness == 'ready' and jp == 'ok'}
    # The shared backend can be rescued by a valid S5 replica only when
    # the ordinary snapshots aged out AND the US host is unreachable.
    # Never bypass a ledger error or redirect a healthy domain on a 404.
    rescue = ((readiness == 'expiring' or diagnostics.get('stage') == 'expiry_or_clock')
              and probes['backend']['us'] in ('network', 'timeout'))
    s5 = s5_readiness(settings, backend, rescue)
    diagnostics['s5'] = s5
    if rescue and s5['status'] == 'ready':
        observations[mapping['backend']]['jp'] = True
        diagnostics['s5_only'] = True
    result = ha_dns.run(dns, observations, enabled=enabled)
    return {**result, 'probes': probes, 'readiness': readiness, 'diagnostics': diagnostics}


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('config', type=Path)
    parser.add_argument('--enable', action='store_true')
    args = parser.parse_args()
    try:
        settings = json.loads(ha_dns._read(args.config, 65536))
        result = run(settings, enabled=args.enable)
        # Never output custom record labels, which may themselves be hostnames.
        result['records'] = {('public' if settings['dns']['records'][key]['proxied'] else 'backend'): value
                             for key, value in result['records'].items()}
        print(json.dumps(result, separators=(',', ':')), flush=True)
        return int('error' in result or any(
            r['status'] not in {'stable', 'dry_run', 'observing', 'switched', 'not_ready'}
            for r in result['records'].values()))
    except Exception:
        print('{"error":"watch_unavailable"}', flush=True)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())

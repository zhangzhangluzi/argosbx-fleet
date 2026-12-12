"""Guarded, per-host A record failover. No network or writes on import."""
import fcntl
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import tempfile
import time


HOST = 'api.cloudflare.com'
ID = re.compile(r'[0-9a-f]{32}')
LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')


class GuardError(Exception):
    """Only fixed, non-sensitive status codes may leave this module."""


def _check(ok, reason='invalid_config'):
    if not ok:
        raise GuardError(reason)


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                     allow_nan=False).encode()).hexdigest()


def _validate(c):
    _check(ID.fullmatch(c['zone_id']))
    for key in ('expected_ipv4', 'us_ipv4', 'jp_ipv4'):
        addr = ipaddress.IPv4Address(c[key])
        _check(str(addr) == c[key] and not addr.is_unspecified and not addr.is_multicast)
    _check(c['expected_ipv4'] == c['jp_ipv4'] != c['us_ipv4'])
    records = c['records']
    _check(isinstance(records, dict) and len(records) == 2)
    for key, rec in records.items():
        _check(re.fullmatch(r'[a-zA-Z0-9_.-]{1,64}', key) and ID.fullmatch(rec['id']))
        _check(len(rec['name']) <= 253 and all(LABEL.fullmatch(x) for x in rec['name'].split('.')))
        _check(type(rec['proxied']) is bool and type(rec['ttl']) is int and rec['ttl'] > 0)
    for field in ('id', 'name', 'proxied'):
        _check(len({rec[field] for rec in records.values()}) == 2)
    _check(type(c.get('max_gap', 150)) is int and 0 < c.get('max_gap', 150) <= 3600)
    _check(Path(c['state_file']).is_absolute())
    return _digest([c[k] for k in ('zone_id', 'us_ipv4', 'jp_ipv4', 'records')])


def _read(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        st = os.fstat(fd)
        _check(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid in (0, os.geteuid())
               and not st.st_mode & 0o077 and 0 < st.st_size <= limit, 'unsafe_file')
        data = f.read(limit + 1)
        _check(len(data) == st.st_size, 'unsafe_file')
        return data


def _token(config):
    try:
        path = (Path(config['token_file']) if 'token_file' in config else
                Path(os.environ['CREDENTIALS_DIRECTORY']) / 'cf_token')
        _check(path.is_absolute(), 'credential_error')
        token = _read(path, 4096).rstrip(b'\r\n')
        _check(re.fullmatch(rb'[A-Za-z0-9._~-]{20,4096}', token), 'credential_error')
        return token.decode('ascii')
    except (GuardError, OSError, ValueError, KeyError, TypeError):
        raise GuardError('credential_error') from None


class _IPv4HTTPS(http.client.HTTPSConnection):
    def connect(self):
        # No proxy, address-family fallback or transparent reconnect after trace.
        addresses = socket.getaddrinfo(HOST, 443, socket.AF_INET, socket.SOCK_STREAM)
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            raw.settimeout(self.timeout)
            raw.connect(addresses[0][4])
            self.sock = self._context.wrap_socket(raw, server_hostname=HOST)
            self.auto_open = False
        except BaseException:
            raw.close()
            raise


def _body(response, limit):
    _check(response.status == 200, 'credential_error' if response.status in (401, 403) else 'api_error')
    expected = response.length
    data = response.read(limit + 1)
    _check(len(data) <= limit and (expected is None or len(data) == expected), 'api_error')
    return data


class _Cloudflare:
    def __init__(self, config):
        self.config = config
        self.ids = {r['id'] for r in config['records'].values()}

    def get(self, record_id):
        return self._call(record_id, None)

    def patch(self, record_id, address):
        _check(address in (self.config['us_ipv4'], self.config['jp_ipv4']))
        return self._call(record_id, json.dumps({'content': address}).encode())

    def _call(self, record_id, payload):
        _check(record_id in self.ids and ID.fullmatch(self.config['zone_id']))
        token = _token(self.config)
        conn = _IPv4HTTPS(HOST, timeout=6, context=ssl.create_default_context())
        try:
            conn.connect()
            verified = conn.sock
            conn.request('GET', '/cdn-cgi/trace')
            trace = _body(conn.getresponse(), 16384).decode('ascii')
            ips = [line[3:] for line in trace.splitlines() if line.startswith('ip=')]
            _check(ips == [self.config['expected_ipv4']] and verified is not None
                   and conn.sock is verified, 'unverified_exit')
            url = '/client/v4/zones/' + self.config['zone_id'] + '/dns_records/' + record_id
            conn.request('GET' if payload is None else 'PATCH', url, body=payload,
                         headers={'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'})
            value = json.loads(_body(conn.getresponse(), 65536))
            _check(isinstance(value, dict) and value.get('success') is True and
                   value.get('errors', []) == [] and isinstance(value.get('result'), dict), 'api_error')
            return value['result']
        except (OSError, http.client.HTTPException, ValueError, TypeError, IndexError):
            raise GuardError('transport_error') from None
        finally:
            conn.close()


def _save(path, state):
    fd, name = tempfile.mkstemp(prefix='.ha-dns-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(state, f, sort_keys=True, allow_nan=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(name, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(name).unlink(missing_ok=True)


def _fresh():
    return {'target': 'us', 'count': 0, 'last': 0, 'stamp': None, 'blocked': None}


def _load(path, fingerprint, keys):
    try:
        data = json.loads(_read(path, 32768))
    except FileNotFoundError:
        return {'schema': 1, 'config': fingerprint, 'records': {k: _fresh() for k in keys}}
    _check(data['schema'] == 1 and data['config'] == fingerprint and
           set(data['records']) == set(keys), 'state_conflict')
    for state in data['records'].values():
        _check(state['target'] in ('us', 'jp') and type(state['count']) is int
               and 0 <= state['count'] < (3 if state['target'] == 'us' else 5)
               and type(state['last']) is int and state['last'] >= 0
               and state['blocked'] in (None, 'conflict', 'uncertain')
               and (state['stamp'] is None and state['target'] == 'us' and not state['count']
                    or re.fullmatch('[0-9a-f]{64}', state['stamp'])), 'state_conflict')
    return data


def _verify(config, spec, record, target):
    _check(isinstance(record, dict) and record.get('type') == 'A'
           and record.get('zone_id', config['zone_id']) == config['zone_id']
           and record.get('id') == spec['id'] and record.get('name') == spec['name']
           and record.get('proxied') is spec['proxied'] and type(record.get('ttl')) is int
           and record['ttl'] == spec['ttl'] and record.get('content') == config[target + '_ipv4']
           and isinstance(record.get('modified_on'), str) and record['modified_on'], 'conflict')
    return _digest(record)


def _result(status, target='unknown', count=0):
    return {'status': status, 'target': target, 'count': count}


def _advance(c, key, probe, state, now, api, enabled, save):
    spec = c['records'][key]
    target = state['target']
    if state['blocked']:
        return _result(state['blocked'])
    record = api.get(spec['id'])
    stamp = _verify(c, spec, record, target)
    _check(state['stamp'] in (None, stamp), 'conflict')
    if not enabled:
        return _result('dry_run', target, state['count'])
    state['stamp'] = stamp
    if now <= state['last']:
        state['count'] = 0
        return _result('clock_error', target)
    if now - state['last'] > c.get('max_gap', 150):
        state['count'] = 0
    state['last'] = now
    us = probe.get('us') if isinstance(probe, dict) else None
    jp = probe.get('jp') if isinstance(probe, dict) else None
    eligible = (us is False and jp is True) if target == 'us' else (us is True)
    if not eligible:
        state['count'] = 0
        healthy = (us is True) if target == 'us' else (jp is True)
        return _result('stable' if healthy else 'not_ready', target)
    state['count'] += 1
    if state['count'] < (3 if target == 'us' else 5):
        return _result('observing', target, state['count'])

    destination = 'jp' if target == 'us' else 'us'
    _check(_verify(c, spec, api.get(spec['id']), target) == stamp, 'conflict')
    # A crash or an inconclusive response must never replay a write or claim ownership.
    state.update(count=0, blocked='uncertain')
    save()
    try:
        changed = api.patch(spec['id'], c[destination + '_ipv4'])
    finally:
        observed = api.get(spec['id'])
    new_stamp = _verify(c, spec, changed, destination)
    _check(new_stamp == _verify(c, spec, observed, destination), 'conflict')
    _check(changed['modified_on'] != record['modified_on'], 'conflict')
    unchanged = lambda obj: {k: v for k, v in obj.items() if k not in ('content', 'modified_on')}
    _check(unchanged(record) == unchanged(observed), 'conflict')
    state.update(target=destination, stamp=new_stamp, blocked=None)
    save()
    return _result('switched', destination)


def run(config, observations, *, enabled=False, now=None, client=None):
    """Run one sample. The caller supplies trusted per-host us/jp booleans.

    Only an explicit True writes. Missing probes break streaks. State conflicts
    and uncertain PATCH outcomes require independent reconciliation. Use an
    existing private state directory and a separate 0600 token file or systemd
    LoadCredential=cf_token. No credential, hostname or address is logged.
    """
    keys = ()
    lock = None
    def failed(reason):
        return {'enabled': enabled is True, 'error': reason,
                'records': {key: _result(reason) for key in keys}}
    try:
        _check(type(enabled) is bool and isinstance(observations, dict))
        fingerprint = _validate(config)
        keys = tuple(config['records'])
        now = int(time.time() if now is None else now)
        _check(now > 0)
        path = Path(config['state_file'])
        parent = path.parent.stat()
        _check(parent.st_uid in (0, os.geteuid()) and not parent.st_mode & 0o022, 'unsafe_directory')
        if enabled:
            lock = os.open(str(path) + '.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return failed('busy')
        data = _load(path, fingerprint, keys)
        api = client if client is not None else _Cloudflare(config)
        result = {}
        for key in keys:
            item = data['records'][key]
            try:
                result[key] = _advance(config, key, observations.get(key), item, now, api,
                                       enabled, lambda: _save(path, data))
            except (GuardError, OSError, ValueError, http.client.HTTPException, TimeoutError) as error:
                reason = str(error) if isinstance(error, GuardError) else 'transport_error'
                if item['blocked'] == 'uncertain':
                    reason = 'uncertain'
                elif reason == 'conflict':
                    item['blocked'] = reason
                item['count'] = 0
                result[key] = _result(reason)
            if enabled:
                _save(path, data)
        return {'enabled': enabled, 'records': result}
    except GuardError as error:
        return failed(str(error))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError):
        return failed('invalid_config' if not keys else 'state_error')
    finally:
        if lock is not None:
            os.close(lock)

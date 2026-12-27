"""Check the actual published source memberships and record verified freshness."""
import argparse
import base64
import binascii
import concurrent.futures
from email.utils import parsedate_to_datetime
import hashlib
import json
import math
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import yaml

from storage import lock, save
from local_source import is_local_url

DATABASE = Path('/var/lib/sub-store/sub-store.json')
STATE_DIR = Path('/var/lib/argosbx-upstream-health')
INTERVAL = 1800
RETRY_INTERVAL = 300
FAILURE_THRESHOLD = 2
MAX_BODY = 512 * 1024
MAX_SOURCES = 24
TIMEOUT = 8
NAME = re.compile(r'argo-[a-z0-9][a-z0-9-]{0,30}\Z')
INSTANCE = re.compile(r'[a-z][a-z0-9-]{0,30}\Z')
SOURCE_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z')
COLLECTION = re.compile(r'(?:all|external-seven|shadowrocket-[a-z]{2})\Z')
URI_NODE = re.compile(r'(?:vless|vmess|ss|ssr|trojan|hysteria2?|hy2|tuic|anytls|wireguard|socks5?)://[^\s]+\Z', re.I)
KINDS = ('remote', 'local-export', 'snapshot')
TIME_BASES = ('generated', 'object_updated', 'http_modified')
NUMERIC_FIELDS = ('last_attempt', 'last_success', 'last_fresh_success', 'snapshot_at',
                  'content_seen_since', 'last_change_observed',
                  'consecutive_failures', 'http_status', 'nodes', 'elapsed_ms', 'attempts', 'headers_ms', 'body_ms', 'first_ms')
ERRORS = ('ValueError', 'HTTPError', 'URLError', 'TimeoutError', 'ConnectionError',
          'OSError', 'ParserError', 'ScannerError', 'UnicodeDecodeError')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def named_items(entries):
    entries = list(entries.values()) if isinstance(entries, dict) else entries
    if (not isinstance(entries, list) or any(not isinstance(item, dict)
            or not isinstance(item.get('name'), str) for item in entries)):
        raise ValueError('invalid Sub-Store objects')
    names = {item['name']: item for item in entries}
    if len(names) != len(entries):
        raise ValueError('duplicate Sub-Store object')
    return names


def memberships(document, sources, instance):
    if 'collections' not in document:
        # Legacy installations may have only standalone native sources.
        return {name: [] for name, item in sources.items()
                if NAME.fullmatch(name) and name != 'argo-' + instance and item.get('source') == 'remote'}
    selected = {}
    for name, row in named_items(document['collections']).items():
        if not COLLECTION.fullmatch(name):
            continue
        members = row.get('subscriptions')
        if (not isinstance(members, list) or not members
                or any(not isinstance(m, str) or not SOURCE_NAME.fullmatch(m) or m not in sources for m in members)
                or len(members) != len(set(members))):
            raise ValueError('invalid published source membership')
        for member in members:
            selected.setdefault(member, []).append(name)
    return selected


def source_rows(database, instance):
    if not INSTANCE.fullmatch(instance):
        raise ValueError('invalid instance')
    document = database if isinstance(database, dict) else json.loads(Path(database).read_text())
    entries = named_items(document['subs'])
    members = memberships(document, entries, instance)
    if len(members) > MAX_SOURCES:
        raise ValueError('too many monitored sources')
    selected = []
    for name, scopes in sorted(members.items()):
        item = entries[name]
        row = {'name': name, 'collections': sorted(scopes)}
        if item.get('source') == 'local' and item.get('mergeSources') not in ('localFirst', 'remoteFirst'):
            content = item.get('content')
            if not isinstance(content, str):
                raise ValueError('invalid local snapshot')
            snap_ts = item.get('snapshot_at')
            basis = 'generated'
            if snap_ts is None and type(item.get('updatedAt')) in (int, float) and item['updatedAt'] > 1e12:
                snap_ts = item['updatedAt'] / 1000.0
                basis = 'object_updated'
            entry = {**row, 'kind': 'snapshot', 'content': content}
            if type(snap_ts) in (int, float) and math.isfinite(snap_ts) and snap_ts > 0:
                entry['snapshot_at'] = snap_ts
                entry['snapshot_time_basis'] = basis
            selected.append(entry)
            continue
        if item.get('source') != 'remote':
            raise ValueError('unsupported source mode')
        urls = item.get('url', '')
        urls = urls if isinstance(urls, list) else urls.splitlines() if isinstance(urls, str) else []
        urls = [u.strip() for u in urls if isinstance(u, str) and u.strip()]
        if len(urls) != 1:
            raise ValueError('unsupported source URL count')
        kind = 'local-export' if name == 'argo-' + instance and is_local_url(urls[0]) else 'remote'
        selected.append({**row, 'kind': kind, 'url': urls[0],
                         'ua': item.get('ua') or 'clash.meta/v1.19.23'})
    return selected


def check_body(body):
    if len(body) > MAX_BODY:
        raise ValueError('response too large')
    data = yaml.safe_load(body)
    if isinstance(data, str):
        text = body.decode('utf-8-sig').strip()
        if '://' not in text:
            compact = ''.join(text.split())
            try:
                text = base64.b64decode(compact + '=' * (-len(compact) % 4), altchars=b'-_', validate=True).decode()
            except (binascii.Error, UnicodeDecodeError):
                raise ValueError('invalid encoded node list') from None
        uris = [row.strip() for row in text.splitlines() if row.strip()]
        if (1 <= len(uris) <= 5000 and len(set(uris)) == len(uris)
                and all(URI_NODE.fullmatch(uri) for uri in uris)):
            return len(uris)
        raise ValueError('invalid source URI list')
    nodes = data.get('proxies') if isinstance(data, dict) else None
    if not isinstance(nodes, list) or not 1 <= len(nodes) <= 5000:
        raise ValueError('invalid source body')
    names = []
    for node in nodes:
        if not isinstance(node, dict) or not isinstance(node.get('name'), str) or not node['name']:
            raise ValueError('invalid source node')
        if not isinstance(node.get('server'), str) or not node['server']:
            raise ValueError('invalid source node')
        port = node.get('port')
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError('invalid source node')
        names.append(node['name'])
    if len(names) != len(set(names)):
        raise ValueError('duplicate source nodes')
    return len(nodes)


def _attempt(source, opener=None, timeout=TIMEOUT, *, capture=None):
    """Fetch directly, verify TLS and never follow a redirect carrying a private URL."""
    started = time.monotonic()
    result = {'name': source['name'], 'passed': False}
    try:
        kind = source.get('kind', 'remote')
        if kind == 'snapshot':
            body = source['content'].encode()
            result.update(nodes=check_body(body), passed=True, content_sha256=hashlib.sha256(body).hexdigest())
            if type(source.get('snapshot_at')) in (int, float) and math.isfinite(source['snapshot_at']) and source['snapshot_at'] > 0:
                result['snapshot_at'] = source['snapshot_at']
                result['snapshot_time_basis'] = source.get('snapshot_time_basis', 'generated')
            return result
        raw = source['url']
        url, _ = urllib.parse.urldefrag(raw)
        parsed = urllib.parse.urlsplit(url)
        local = kind == 'local-export' and is_local_url(raw)
        if (not (parsed.scheme == 'https' or local) or not parsed.hostname or parsed.username is not None
                or parsed.password is not None or '\\' in url
                or any(c.isspace() or ord(c) < 32 for c in url)):
            raise ValueError('invalid source URL')
        request = urllib.request.Request(url, headers={'User-Agent': source['ua'], 'Accept-Encoding': 'identity',
                                                       'Cache-Control': 'no-cache'})
        opener = opener or urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        with opener.open(request, timeout=timeout) as response:
            opened = time.monotonic()
            result['headers_ms'] = round(1000*(opened-started))
            result['http_status'] = response.status
            if response.status != 200:
                raise ValueError('unexpected source status')
            body = response.read(MAX_BODY + 1)
            result['nodes'] = check_body(body)
            if response.headers.get('Last-Modified'):
                try:
                    result['snapshot_at'] = parsedate_to_datetime(response.headers['Last-Modified']).timestamp()
                    result['snapshot_time_basis'] = 'http_modified'
                except (ValueError, OverflowError, TypeError, OSError):
                    pass
        result['body_ms'] = round(1000*(time.monotonic()-opened))
        result['content_sha256'] = hashlib.sha256(body).hexdigest()
        if capture is not None:
            capture.append(body)
        result['passed'] = True
    except urllib.error.HTTPError as error:
        try:
            result.update(error_type='HTTPError', http_status=error.code)
        finally:
            error.close()
    except Exception as error:
        # Neither exception text nor request/response content may enter logs or state.
        result['error_type'] = type(error).__name__
    finally:
        result['elapsed_ms'] = round((time.monotonic() - started) * 1000)
    return result


def input_id(source):
    return hashlib.sha256(json.dumps([source['name'],source['url'],source['ua']]).encode()).hexdigest()


def check_source(source, opener=None):
    # Retain only a validated response for the next isolated batch. Never journal the body.
    capture = source.get('_capture')
    options = {} if capture is None else {'capture': capture}
    previous = source.get('_budget', TIMEOUT)
    first = _attempt(source, opener, previous, **options)
    first['attempts'] = 1
    if (first['passed'] or source.get('kind','remote') != 'remote' or
            first.get('error_type') not in ('TimeoutError','ConnectionError','URLError')
            and first.get('http_status') not in (502,503,504)):
        return first
    time.sleep(.5)
    retry = _attempt(source, opener, min(15,previous+3), **options)
    retry.update(attempts=2, first_ms=first['elapsed_ms'])
    return retry


def read_state(path):
    path = Path(path)
    if not path.exists():
        return {}
    value = json.loads(path.read_text())
    if not isinstance(value, dict) or value.get('schema') != 1 or not isinstance(value.get('sources'), list):
        raise ValueError('invalid monitor state')
    return value


def safe_row(row, *, private=False):
    if not isinstance(row, dict) or not SOURCE_NAME.fullmatch(str(row.get('name', ''))):
        raise ValueError('invalid source status')
    safe = {'name': row['name'], 'passed': row.get('passed') is True}
    for key in NUMERIC_FIELDS:
        item = row.get(key)
        if type(item) in (int, float) and math.isfinite(item) and item >= 0:
            safe[key] = item
    if row.get('kind') in KINDS:
        safe['kind'] = row['kind']
    if row.get('snapshot_time_basis') in TIME_BASES:
        safe['snapshot_time_basis'] = row['snapshot_time_basis']
    # Digests are confined to the existing 0600 state file, never logged.
    digest = row.get('content_sha256')
    if private and isinstance(digest, str) and re.fullmatch(r'[0-9a-f]{64}', digest):
        safe['content_sha256'] = digest
    if row.get('error_type') in ERRORS:
        safe['error_type'] = row['error_type']
    scopes = row.get('collections', [])
    if isinstance(scopes, list) and all(isinstance(s, str) and COLLECTION.fullmatch(s) for s in scopes):
        safe['collections'] = scopes
    return safe


def previous_rows(value):
    result = {}
    for row in value.get('sources', []):
        try:
            safe = safe_row(row, private=True)
            result[safe['name']] = safe
        except ValueError:
            continue
    return result


def due(source, before, now, force):
    last = before.get('last_attempt', 0)
    interval = INTERVAL if before.get('passed') else RETRY_INTERVAL
    if before.get('http_status') == 404 and not before.get('passed'):
        interval = min(INTERVAL, RETRY_INTERVAL * (2 ** min(3, max(0, int(before.get('consecutive_failures', 1))-1))))
    return (force or before.get('kind') != source['kind'] or 'last_attempt' not in before
            or not 0 <= now - last < interval)


def update_row(source, item, before, now):
    clean = safe_row(item, private=True)
    passed = clean['passed']
    before = before if before.get('kind', source['kind']) == source['kind'] else {}
    row = {**clean, 'kind': source['kind'], 'collections': source['collections'], 'last_attempt': now,
           'last_success': now if passed else before.get('last_success'),
           'consecutive_failures': 0 if passed else int(before.get('consecutive_failures', 0)) + 1}
    if source['kind'] != 'snapshot':
        row['last_fresh_success'] = now if passed else before.get('last_fresh_success')
    if not passed:
        for key in ('nodes', 'snapshot_at', 'snapshot_time_basis', 'content_sha256',
                    'content_seen_since', 'last_change_observed'):
            if key in before:
                row[key] = before[key]
            else:
                row.pop(key, None)
    elif 'content_sha256' in clean:
        # First sighting establishes a baseline; it cannot date generation.
        old_digest = before.get('content_sha256')
        if old_digest == clean['content_sha256']:
            row['content_seen_since'] = before.get('content_seen_since', now)
            row['last_change_observed'] = before.get('last_change_observed')
        else:
            row['content_seen_since'] = now
            row['last_change_observed'] = now if old_digest else None
    return row


def snapshot_evidence(rows, state_dir, now, preferred=Path('/var/lib/argosbx-seven-preferred/japan.json')):
    """Separate template age, re-export verification and the live preferred input."""
    try:
        verified = json.loads((Path(state_dir)/'verified-exports.json').read_bytes())
    except (OSError, ValueError):
        verified = {}
    for row in rows:
        if row.get('kind') != 'snapshot':
            continue
        r = verified.get(row['name']) if isinstance(verified, dict) else None
        stamp = r.get('regenerated_at') if isinstance(r, dict) else None
        if (type(stamp) is int and 0 < stamp <= now and row.get('passed')
            and r.get('content_sha256') and r['content_sha256'] == row.get('content_sha256')):
            row['verified_regeneration_at'] = stamp
            row['regeneration_age_seconds'] = int(now-stamp)
        if row['name'] == 'external-seven-de':
            try:
                data = json.loads(preferred.read_bytes())
                stamp = data['checked_at']
                if (data['schema']!=1 or type(stamp) is not int or not 0 < stamp <= now
                        or not isinstance(data['rows'], list) or not data['rows']):
                    raise ValueError('invalid input age')
                row['preferred_checked_at'] = stamp
                row['preferred_age_seconds'] = int(now-stamp)
                row['preferred_status'] = 'stale' if now-stamp >= 2700 else 'current'
            except (KeyError, ValueError, OSError, TypeError):
                row['preferred_status'] = 'unknown'
    return rows


def with_ages(row, now):
    visible = dict(row)
    visible.pop('content_sha256', None)
    # Sub-Store's expiry and replay cache do not identify the time of its origin fetch.
    visible['cache_age_seconds'] = None
    for key, field in (('last_fresh_success', 'fresh_age_seconds'), ('snapshot_at', 'snapshot_age_seconds'),
                       ('last_success', 'verified_age_seconds'),
                       ('last_change_observed', 'change_observed_age_seconds')):
        when = row.get(key)
        visible[field] = round(now - when) if when is not None and 0 <= now - when else None
        visible[key] = when
    since = row.get('content_seen_since')
    last = row.get('last_success')
    visible['content_seen_since'] = since
    visible['matching_sample_span_seconds'] = (round(last - since)
                                               if since is not None and last is not None and since <= last <= now
                                               else None)
    basis = row.get('snapshot_time_basis') if visible['snapshot_age_seconds'] is not None else None
    visible['snapshot_time_basis'] = basis or 'unknown'
    visible['generated_at'] = visible['snapshot_at'] if basis == 'generated' else None
    visible['generation_age_seconds'] = visible['snapshot_age_seconds'] if basis == 'generated' else None
    return visible


def run(instance, database=DATABASE, state_dir=STATE_DIR, now=None, checker=check_source, force=False):
    if not INSTANCE.fullmatch(instance):
        raise ValueError('invalid instance')
    now = time.time() if now is None else now
    state_dir = Path(state_dir)
    # Both the lock and replacement JSON are private to the service user.
    # Reject a root maintenance run before creating either file.
    if state_dir == STATE_DIR and os.geteuid() == 0:
        raise PermissionError('run the source check as substore')
    if state_dir.exists() and state_dir.stat().st_uid != os.geteuid():
        raise PermissionError('source state belongs to another user')
    path = state_dir / (instance + '.json')
    with lock(state_dir / (instance + '.lock')):
        previous = read_state(path)
        old = previous_rows(previous)
        try:
            sources = source_rows(database, instance)
            pending = [s for s in sources if due(s, old.get(s['name'], {}), now, force)]
            live_names = {s['name'] for s in sources}
            scopes_changed = any(s['collections'] != old.get(s['name'], {}).get('collections') for s in sources)
            last = previous.get('last_attempt')
            if (not pending and not scopes_changed and live_names == old.keys()
                    and previous.get('status') in ('healthy', 'degraded', 'failed', 'not_required')
                    and type(last) in (int, float) and 0 <= now - last < INTERVAL):
                return {'skipped': True, 'status': previous['status']}
            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                if checker is check_source:
                    pending = [dict(row, _budget=min(12,max(TIMEOUT,2+int(
                        old.get(row['name'],{}).get('elapsed_ms',0)/1000*1.5)))) for row in pending]
                    for row in pending:
                        if row['kind']=='remote' and 'external-seven' in row['collections']:
                            row['_capture'] = []
                results = list(pool.map(checker, pending))
            for source, result in zip(pending, results, strict=True):
                if source.get('_capture') and result.get('passed'):
                    save(state_dir/('input-'+source['name']+'.json'),
                         dict(identity=input_id(source),at=now,
                              body=base64.b64encode(source['_capture'][0]).decode()))
            if [r.get('name') for r in results] != [s['name'] for s in pending]:
                raise ValueError('source result mismatch')
            refreshed = {s['name']: update_row(s, item, old.get(s['name'], {}), now)
                         for s, item in zip(pending, results, strict=True)}
            rows = [{**(refreshed[s['name']] if s['name'] in refreshed else old[s['name']]),
                     'collections': s['collections']} for s in sources]
            failures = [r for r in rows if not r['passed']]
            status = 'not_required' if not rows else 'healthy' if not failures else (
                'failed' if any(r['consecutive_failures'] >= FAILURE_THRESHOLD for r in failures) else 'degraded')
            value = {'schema': 1, 'observer': instance, 'last_attempt': now, 'status': status, 'sources': rows}
        except Exception as error:
            value = {'schema': 1, 'observer': instance, 'last_attempt': now, 'status': 'failed',
                     'error_type': type(error).__name__, 'sources': list(old.values())}
        save(path, value)
        value['sources'] = [with_ages(row, now) for row in snapshot_evidence(value['sources'], state_dir, now)]
        return value


def summary(instance, state_dir=STATE_DIR, now=None):
    """Expose only names, timestamps, counts and predefined status values."""
    if not INSTANCE.fullmatch(instance):
        return {'configured': False}
    path = Path(state_dir) / (instance + '.json')
    if not path.exists():
        return {'configured': False}
    try:
        value = read_state(path)
        now = time.time() if now is None else now
        status = value.get('status')
        last = value.get('last_attempt')
        if (status not in ('healthy', 'degraded', 'failed', 'not_required')
                or type(last) not in (int, float) or not math.isfinite(last)):
            raise ValueError('invalid status')
        if now - last > 2 * INTERVAL or last > now + 300:
            status = 'stale'
        normalized = [safe_row(row, private=True) for row in value['sources']]
        rows = [with_ages(r,now) for r in snapshot_evidence(normalized,state_dir,now)]
        return {'configured': True, 'status': status, 'last_attempt': last, 'sources': rows}
    except Exception:
        return {'configured': True, 'status': 'unknown'}


def main():
    parser = argparse.ArgumentParser(description='Check remote fleet source freshness')
    parser.add_argument('action', choices=('run', 'status'))
    parser.add_argument('instance')
    parser.add_argument('--force', action='store_true')
    args = parser.parse_args()
    try:
        value = run(args.instance, force=args.force) if args.action == 'run' else summary(args.instance)
        print(json.dumps(value, ensure_ascii=False))
        return 1 if value.get('status') == 'failed' and not value.get('skipped') else 0
    except Exception as error:
        print(json.dumps({'status': 'failed', 'error_type': type(error).__name__}))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())

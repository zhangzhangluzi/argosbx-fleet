"""Check fresh remote fleet sources without retaining URLs or source contents."""
import argparse
import concurrent.futures
import json
import math
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import yaml

from storage import lock, save

DATABASE = Path('/var/lib/sub-store/sub-store.json')
STATE_DIR = Path('/var/lib/argosbx-upstream-health')
INTERVAL = 1800
RETRY_INTERVAL = 300
FAILURE_THRESHOLD = 2
MAX_BODY = 512 * 1024
MAX_SOURCES = 8
TIMEOUT = 8
NAME = re.compile(r'argo-[a-z0-9][a-z0-9-]{0,30}\Z')
INSTANCE = re.compile(r'[a-z][a-z0-9-]{0,30}\Z')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def source_rows(database, instance):
    if not INSTANCE.fullmatch(instance):
        raise ValueError('invalid instance')
    document = json.loads(Path(database).read_text())
    entries = document['subs']
    entries = list(entries.values()) if isinstance(entries, dict) else entries
    if not isinstance(entries, list):
        raise ValueError('invalid sources')
    selected = []
    for item in entries:
        if not isinstance(item, dict):
            raise ValueError('invalid source')
        name = item.get('name')
        if not isinstance(name, str) or not NAME.fullmatch(name) or name == 'argo-' + instance:
            continue
        if item.get('source') != 'remote':
            continue
        urls = item.get('url', '')
        urls = urls if isinstance(urls, list) else urls.splitlines() if isinstance(urls, str) else []
        urls = [u.strip() for u in urls if isinstance(u, str) and u.strip()]
        if len(urls) != 1:
            raise ValueError('unsupported source URL count')
        selected.append({'name': name, 'url': urls[0], 'ua': item.get('ua') or 'clash.meta/v1.19.23'})
    if len(selected) > MAX_SOURCES or len({r['name'] for r in selected}) != len(selected):
        raise ValueError('too many or duplicate sources')
    return sorted(selected, key=lambda row: row['name'])


def check_body(body):
    if len(body) > MAX_BODY:
        raise ValueError('response too large')
    data = yaml.safe_load(body)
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


def check_source(source, opener=None):
    """Fetch directly, verify TLS and never follow a redirect carrying a private URL."""
    started = time.monotonic()
    result = {'name': source['name'], 'passed': False}
    try:
        raw = source['url']
        url, _ = urllib.parse.urldefrag(raw)
        parsed = urllib.parse.urlsplit(url)
        if (parsed.scheme != 'https' or not parsed.hostname or parsed.username is not None
                or parsed.password is not None or '\\' in url
                or any(c.isspace() or ord(c) < 32 for c in url)):
            raise ValueError('invalid source URL')
        request = urllib.request.Request(url, headers={'User-Agent': source['ua'], 'Accept-Encoding': 'identity'})
        opener = opener or urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        with opener.open(request, timeout=TIMEOUT) as response:
            result['http_status'] = response.status
            if response.status != 200:
                raise ValueError('unexpected source status')
            body = response.read(MAX_BODY + 1)
        result['nodes'] = check_body(body)
        result['passed'] = True
    except urllib.error.HTTPError as error:
        try:
            result.update(error_type='HTTPError', http_status=error.code)
        finally:
            error.close()
    except Exception as error:
        # Neither exception text nor request/response content may enter logs or state.
        result['error_type'] = type(error).__name__
    result['elapsed_ms'] = round((time.monotonic() - started) * 1000)
    return result


def read_state(path):
    path = Path(path)
    if not path.exists():
        return {}
    value = json.loads(path.read_text())
    if not isinstance(value, dict) or value.get('schema') != 1 or not isinstance(value.get('sources'), list):
        raise ValueError('invalid monitor state')
    return value


def previous_rows(value):
    """Never copy unknown or potentially sensitive state fields into output."""
    result = {}
    for row in value.get('sources', []):
        if not isinstance(row, dict) or not NAME.fullmatch(str(row.get('name', ''))):
            continue
        previous = {'name': row['name'], 'passed': row.get('passed') is True}
        for key in ('last_success', 'consecutive_failures', 'http_status', 'nodes', 'elapsed_ms'):
            item = row.get(key)
            if type(item) in (int, float) and math.isfinite(item) and item >= 0:
                previous[key] = item
        result[row['name']] = previous
    return result


def run(instance, database=DATABASE, state_dir=STATE_DIR, now=None, checker=check_source, force=False):
    if not INSTANCE.fullmatch(instance):
        raise ValueError('invalid instance')
    now = time.time() if now is None else now
    state_dir = Path(state_dir)
    path = state_dir / (instance + '.json')
    with lock(state_dir / (instance + '.lock')):
        previous = read_state(path)
        last = previous.get('last_attempt')
        interval = RETRY_INTERVAL if previous.get('status') in ('degraded', 'failed') else INTERVAL
        if not force and type(last) in (int, float) and math.isfinite(last) and 0 <= now - last < interval:
            return {'skipped': True, 'status': previous.get('status', 'unknown')}
        old = previous_rows(previous)
        try:
            sources = source_rows(database, instance)
            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                results = list(pool.map(checker, sources))
            if [r.get('name') for r in results] != [s['name'] for s in sources]:
                raise ValueError('source result mismatch')
            rows = []
            for item in results:
                name = item['name']
                before = old.get(name, {})
                passed = item.get('passed') is True
                failures = 0 if passed else int(before.get('consecutive_failures', 0)) + 1
                row = {'name': name, 'passed': passed, 'consecutive_failures': failures,
                       'last_success': now if passed else before.get('last_success')}
                for key in ('http_status', 'nodes', 'elapsed_ms', 'error_type'):
                    if key in item:
                        row[key] = item[key]
                rows.append(row)
            failures = [r for r in rows if not r['passed']]
            status = 'not_required' if not rows else 'healthy' if not failures else (
                'failed' if any(r['consecutive_failures'] >= FAILURE_THRESHOLD for r in failures) else 'degraded')
            value = {'schema': 1, 'observer': instance, 'last_attempt': now, 'status': status, 'sources': rows}
        except Exception as error:
            value = {'schema': 1, 'observer': instance, 'last_attempt': now, 'status': 'failed',
                     'error_type': type(error).__name__, 'sources': list(old.values())}
        save(path, value)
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
        rows = []
        for row in value['sources']:
            if not isinstance(row, dict) or not NAME.fullmatch(str(row.get('name', ''))):
                raise ValueError('invalid source status')
            safe = {'name': row['name'], 'passed': row.get('passed') is True}
            for key in ('last_success', 'consecutive_failures', 'http_status', 'nodes', 'elapsed_ms'):
                item = row.get(key)
                if type(item) in (int, float) and math.isfinite(item) and item >= 0:
                    safe[key] = item
            rows.append(safe)
        return {'configured': True, 'status': status, 'last_attempt': last, 'sources': rows}
    except Exception:
        return {'configured': True, 'status': 'unknown'}


def main():
    parser = argparse.ArgumentParser(description='Check remote fleet source freshness')
    parser.add_argument('action', choices=('run', 'status'))
    parser.add_argument('instance')
    args = parser.parse_args()
    try:
        value = run(args.instance) if args.action == 'run' else summary(args.instance)
        print(json.dumps(value, ensure_ascii=False))
        return 1 if value.get('status') == 'failed' else 0
    except Exception as error:
        print(json.dumps({'status': 'failed', 'error_type': type(error).__name__}))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())

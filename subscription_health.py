"""Compare the same unified profile across the public, Caddy and backend paths."""
import argparse
import datetime
import hashlib
import json
from pathlib import Path
import re
import subprocess
import time
from urllib.parse import urlsplit
import uuid

import yaml

from servers import check_profile
from storage import lock, save

INTERVAL = 1800
MAX_BODY = 512 * 1024
TIMINGS = ('dns', 'tcp', 'tls', 'first_byte', 'total')
WRITE_OUT = '\n%{http_code} %{ssl_verify_result} %{time_namelookup} %{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total}'
BACKEND_PATH = re.compile(r'/[A-Za-z0-9_-]+/(?:api/file/clash|download/collection/all)\Z')


def backend_url(url):
    parsed = urlsplit(url)
    if (parsed.scheme != 'http' or parsed.netloc != '127.0.0.1:3001'
            or not BACKEND_PATH.fullmatch(parsed.path) or parsed.query or parsed.fragment):
        raise ValueError('Sub-Store 探针须使用原订阅的环回读取入口')
    return url


def read_config(path):
    config = json.loads(path.read_text())
    url = config['url']
    origin = urlsplit(url)
    groups = config['minimum_by_prefix']
    if (origin.scheme != 'https' or not origin.hostname or origin.username is not None
            or origin.port not in (None, 443, 8443) or origin.fragment or '\\' in url
            or any(c.isspace() or ord(c) < 32 for c in url)
            or config['observer'] not in ('jp', 'us') or not isinstance(groups, dict) or not groups
            or any(not prefix or type(n) is not int or n < 1 for prefix, n in groups.items())):
        raise ValueError('无效的订阅健康检查配置')
    if 'substore_url' in config:
        if config['observer'] != 'us':
            raise ValueError('此观测机没有本地 Sub-Store')
        backend_url(config['substore_url'])
    return config


def checked_profile(body, minimum_by_prefix):
    profile = yaml.safe_load(body)
    check_profile(profile)
    names = [proxy['name'] for proxy in profile['proxies']]
    if len(set(names)) != len(names) or any(
            sum(n.startswith(prefix) for n in names) < minimum for prefix, minimum in minimum_by_prefix.items()):
        raise ValueError('订阅节点缺失或重复')
    return profile, len(names)


def check_body(body, minimum_by_prefix):
    return checked_profile(body, minimum_by_prefix)[1]


def measure(config, path, batch=None, *, timeout=12):
    local = path == 'sub-store'
    url = backend_url(config['substore_url']) if local else config['url']
    args = ['curl', '--disable', '--silent', '--noproxy', '*', '--proto', '=http' if local else '=https',
            '--connect-timeout', str(min(5, timeout)), '--max-time', str(timeout), '--max-filesize', str(MAX_BODY),
            '--user-agent', 'FlClash/0.8.99', '--write-out', WRITE_OUT, '--config', '-']
    if path == 'caddy-origin':
        origin = urlsplit(url)
        args += ['--resolve', f'{origin.hostname}:{origin.port or 443}:127.0.0.1']
    result = {'time_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds'),
              'observer': config['observer'], 'path': path, 'passed': False, 'stage': 'probe'}
    if batch:
        result['batch'] = batch
    try:
        probe = subprocess.run(args, input=('url = '+json.dumps(url)+'\n').encode(),
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout+1)
        body, _, summary = probe.stdout.rpartition(b'\n')
        status, verify, *times = summary.decode('ascii').split()
        timings = dict(zip(TIMINGS, map(float, times), strict=True))
        result.update(curl_exit=probe.returncode, http_status=int(status),
                      elapsed_ms={k: round(v*1000, 2) for k,v in timings.items()}, bytes=len(body))
        if probe.returncode == 6:
            result['stage'] = 'dns'
        elif not timings['tcp'] and probe.returncode == 28 and not (local or timings['dns']):
            result['stage'] = 'dns_or_connect'
        elif not timings['tcp']:
            result['stage'] = 'connect'
        elif not local and (not timings['tls'] or int(verify) != 0):
            result['stage'] = 'tls'
        elif not timings['first_byte']:
            result['stage'] = 'first_byte'
        elif int(status) != 200:
            result['stage'] = 'http_status'
        elif probe.returncode or len(body) > MAX_BODY:
            result['stage'] = 'body_transfer'
        else:
            result['stage'] = 'body_validation'
            profile, count = checked_profile(body, config['minimum_by_prefix'])
            normalized = json.dumps(profile, sort_keys=True, separators=(',', ':')).encode()
            result.update(stage='complete', passed=True, nodes=count,
                          profile_sha256=hashlib.sha256(normalized).hexdigest())
    except Exception as error:
        result['error_type'] = type(error).__name__
    return result


def main(config_path, state, force=False):
    try:
        config = read_config(config_path)
        with lock(state.with_suffix('.lock')):
            now = time.time()
            if state.exists() and not force:
                last = json.loads(state.read_text())['last_started']
                if 0 <= now-last < INTERVAL:
                    return 0
            paths = ['public']
            if config['observer'] == 'us':
                paths.append('caddy-origin')
            if 'substore_url' in config:
                paths.append('sub-store')
            batch = uuid.uuid4().hex
            # Keep the reads close together without tripling a cold-source cache miss.
            results = [measure(config, path, batch) for path in paths]
            successful = all(item['passed'] for item in results)
            consistent = len({r['profile_sha256'] for r in results}) == 1 if successful and len(results)>1 else None
            summary = {'batch': batch, 'passed': successful and consistent is not False,
                       'profile_consistent': consistent}
            save(state, {'last_started': now, **summary, 'observations': results})
        for result in results:
            print(json.dumps(result, separators=(',', ':')))
        print(json.dumps({'event': 'subscription-health-batch', **summary}))
        return 0 if summary['passed'] else 1
    except Exception as error:
        print(json.dumps({'passed': False, 'stage': 'setup', 'error_type': type(error).__name__}))
        return 1


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('config', type=Path)
    parser.add_argument('state', type=Path)
    parser.add_argument('--force', action='store_true')
    args = parser.parse_args()
    raise SystemExit(main(args.config, args.state, force=args.force))

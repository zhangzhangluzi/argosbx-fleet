"""Observe the original unified subscription over public HTTPS and local Caddy."""
import datetime
import json
from pathlib import Path
import subprocess
import sys
import time
from urllib.parse import urlsplit

import yaml

from servers import check_profile
from storage import save

INTERVAL = 1800
MAX_BODY = 512 * 1024
TIMINGS = ('dns', 'tcp', 'tls', 'first_byte', 'total')
WRITE_OUT = '\n%{http_code} %{ssl_verify_result} %{time_namelookup} %{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total}'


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
    return config


def check_body(body, minimum_by_prefix):
    profile = yaml.safe_load(body)
    check_profile(profile)
    names = [proxy['name'] for proxy in profile['proxies']]
    if len(set(names)) != len(names) or any(
            sum(n.startswith(prefix) for n in names) < minimum for prefix, minimum in minimum_by_prefix.items()):
        raise ValueError('订阅节点缺失或重复')
    return len(names)


def measure(config, path):
    url = config['url']
    args = ['curl', '--disable', '--silent', '--noproxy', '*', '--proto', '=https',
            '--connect-timeout', '5', '--max-time', '15', '--max-filesize', str(MAX_BODY),
            '--user-agent', 'FlClash/0.8.99', '--write-out', WRITE_OUT, '--config', '-']
    if path == 'caddy-origin':
        origin = urlsplit(url)
        args += ['--resolve', f'{origin.hostname}:{origin.port or 443}:127.0.0.1']
    result = {'time_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds'),
              'observer': config['observer'], 'path': path, 'passed': False, 'stage': 'probe'}
    try:
        probe = subprocess.run(args, input=('url = '+json.dumps(url)+'\n').encode(),
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=17)
        body, _, summary = probe.stdout.rpartition(b'\n')
        status, verify, *times = summary.decode('ascii').split()
        timings = dict(zip(TIMINGS, map(float, times), strict=True))
        result.update(curl_exit=probe.returncode, http_status=int(status),
                      elapsed_ms={k: round(v*1000, 2) for k,v in timings.items()}, bytes=len(body))
        if not timings['tcp']:
            result['stage'] = 'connect'
        elif not timings['tls'] or int(verify) != 0:
            result['stage'] = 'tls'
        elif not timings['first_byte']:
            result['stage'] = 'first_byte'
        elif int(status) != 200:
            result['stage'] = 'http_status'
        elif probe.returncode or len(body) > MAX_BODY:
            result['stage'] = 'body_transfer'
        else:
            result['stage'] = 'body_validation'
            result['nodes'] = check_body(body, config['minimum_by_prefix'])
            result.update(stage='complete', passed=True)
    except Exception as error:
        result['error_type'] = type(error).__name__
    return result


def main(config_path, state):
    try:
        config = read_config(config_path)
        now = time.time()
        if state.exists():
            last = json.loads(state.read_text())['last_started']
            if 0 <= now-last < INTERVAL:
                return 0
        paths = ('public', 'caddy-origin') if config['observer'] == 'us' else ('public',)
        results = [measure(config, path) for path in paths]
        save(state, {'last_started': now, 'observations': results})
        for result in results:
            print(json.dumps(result, separators=(',', ':')))
        return 0 if all(r['passed'] for r in results) else 1
    except Exception as error:
        print(json.dumps({'passed': False, 'stage': 'setup', 'error_type': type(error).__name__}))
        return 1


if __name__ == '__main__':
    raise SystemExit(main(Path(sys.argv[1]), Path(sys.argv[2])))

"""Move a coordinator's own source to its existing export via loopback Caddy."""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

import yaml

import ad_delivery
import publication
from servers import digest, get, request
from storage import atomic, lock, save

HOME = Path('/etc/argosbx-fleet')
CADDY = Path('/etc/caddy-sub/Caddyfile')
JOURNAL = HOME / 'local-source-journal.json'
TIMER = 'argosbx-local-source-rollback'
LOCAL_ORIGIN = 'http://127.0.0.1:18086'
SOURCE_PATH = re.compile(r'/argo-source/[A-Za-z0-9_-]{20,128}\Z')
SOURCE_HOST = re.compile(r'(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,63}\Z')
MARKER = '# BEGIN FLEET LOCAL EXPORT'


def local_url(original):
    url = urlsplit(original)
    if (url.scheme != 'https' or not SOURCE_HOST.fullmatch(url.hostname or '')
            or url.username is not None or url.port not in (443, 8443, None)
            or not SOURCE_PATH.fullmatch(url.path) or url.query or url.fragment):
        raise ValueError('本机取源需要现有私有 HTTPS 导出地址')
    return LOCAL_ORIGIN + url.path


def is_local_url(raw):
    return (isinstance(raw, str) and raw.startswith(LOCAL_ORIGIN)
            and SOURCE_PATH.fullmatch(raw[len(LOCAL_ORIGIN):]) is not None)


def render(before, original):
    url = urlsplit(original)
    target = local_url(original)
    if MARKER in before or LOCAL_ORIGIN in before:
        raise ValueError('本机取源路由已经存在')
    # Reuse the original private exporter, its exact route and verified TLS.
    port = url.port or 443
    return before.rstrip() + f'''

{MARKER}
{LOCAL_ORIGIN} {{
 bind 127.0.0.1
 handle {urlsplit(target).path} {{
  reverse_proxy https://127.0.0.1:{port} {{
   header_up Host {url.hostname}
   transport http {{
    tls_server_name {url.hostname}
   }}
  }}
 }}
 respond 404
}}
# END FLEET LOCAL EXPORT
'''


def command(*args):
    return subprocess.run(args, capture_output=True, check=True, timeout=25).stdout


def caddy_pid():
    pid = int(command('systemctl', 'show', 'caddy-sub.service', '-p', 'MainPID', '--value'))
    if pid <= 1:
        raise ValueError('Caddy 进程未运行')
    return pid


def caddy_write(journal, text):
    if caddy_pid() != journal['caddy_pid']:
        raise ValueError('Caddy 进程变化，需重新核对配置')
    mode, uid, gid = journal['caddy_permissions']
    atomic(CADDY, text, mode, owner=(uid, gid))
    os.kill(journal['caddy_pid'], signal.SIGUSR1)


def raw(url, origin=False):
    args = ['curl', '--disable', '--silent', '--fail', '--noproxy', '*', '--max-time', '4',
            '--max-filesize', '524288', '--proto', '=https' if origin else '=http', '--config', '-']
    if origin:
        value = urlsplit(url)
        args += ['--resolve', f'{value.hostname}:{value.port or 443}:127.0.0.1']
    return subprocess.run(args, input=('url = ' + json.dumps(url) + '\n').encode(), check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5).stdout


def verify_export(original, target):
    expected = raw(original, origin=True)
    nodes = yaml.safe_load(expected)['proxies']
    if not isinstance(nodes, list) or not nodes:
        raise ValueError('原导出没有节点')
    for _ in range(5):
        try:
            if raw(target) == expected:
                return len(nodes)
        except subprocess.SubprocessError:
            pass
        time.sleep(.4)
    raise ValueError('原导出与环回读回不一致')


def processed(api, name):
    return yaml.safe_load(request(api, '/download/' + name + '?target=ClashMeta&noFlow=true&noCache=true', raw=True))


def recover(api):
    if not JOURNAL.exists():
        return {'recovered': False}
    journal = json.loads(JOURNAL.read_text())
    before, after = journal.get('caddy_before'), journal.get('caddy_after')
    if before is not None and (CADDY.read_text() not in (before, after) or caddy_pid() != journal['caddy_pid']):
        raise ValueError('Caddy 有其他修改，保留本机取源恢复日志')
    publication.recover(JOURNAL, api, get, request, digest, finish=False)
    if before is not None and CADDY.read_text() == after:
        caddy_write(journal, before)
    JOURNAL.unlink()
    return {'recovered': True}


def stage(api, host):
    if any(HOME.glob('*journal.json')) or ad_delivery.ONBOARDING.exists():
        raise ValueError('有未完成维护事务')
    ident = json.loads((HOME / 'server.json').read_text())['server_id']
    if not re.fullmatch(r'[a-z][a-z0-9-]{0,30}', ident):
        raise ValueError('无效的本机服务器标识')
    name = 'argo-' + ident
    before = get(api, 'sub', name)
    if not before or before.get('source') != 'remote':
        raise ValueError('未找到本机的原订阅源')
    original = before['url']
    if urlsplit(original).hostname != host:
        raise ValueError('原取源地址与本机订阅域名不一致')
    target = local_url(original)
    reference = processed(api, name)
    if not isinstance(reference, dict) or not reference.get('proxies'):
        raise ValueError('原始来源无可用节点')
    old_caddy = CADDY.read_text()
    new_caddy = render(old_caddy, original)
    with tempfile.NamedTemporaryFile(mode='w', suffix='.caddy') as fixture:
        fixture.write(new_caddy)
        fixture.flush()
        command('/usr/local/bin/caddy', 'validate', '--config', fixture.name, '--adapter', 'caddyfile')
    info = CADDY.stat()
    journal = publication.begin(JOURNAL, api, digest)
    journal.update(caddy_before=old_caddy, caddy_after=new_caddy, caddy_pid=caddy_pid(),
                   caddy_permissions=[info.st_mode & 0o777, info.st_uid, info.st_gid])
    save(JOURNAL, journal)
    try:
        command('systemd-run', '--quiet', '--unit=' + TIMER, '--on-active=480s', '--collect',
                '--property=Restart=on-failure', '--property=RestartSec=10s',
                '/usr/bin/python3', '-B', str(Path(__file__).resolve()), 'recover')
        if CADDY.read_text() != old_caddy or before != get(api, 'sub', name):
            raise ValueError('来源或 Caddy 配置发生并发变更')
        caddy_write(journal, new_caddy)
        raw_nodes = verify_export(original, target)
        alias = 'server-check-local-' + secrets.token_hex(6)
        after = {**before, 'url': target}
        journal['temporary'].append(['sub', alias])
        save(JOURNAL, journal)
        request(api, '/api/subs', {**after, 'name': alias}, 'POST')
        if processed(api, alias) != reference:
            raise ValueError('环回候选的节点输出与原来源不一致')
        publication.cleanup(JOURNAL, journal, api, request)
        if before != get(api, 'sub', name):
            raise ValueError('候选验收时来源已变化')
        journal['attempted'].append({'kind': 'sub', 'name': name, 'before': before, 'after': after})
        save(JOURNAL, journal)
        request(api, '/api/sub/' + name, after, 'PATCH')
        if get(api, 'sub', name) != after or processed(api, name) != reference:
            raise ValueError('正式来源回读与候选不一致')
    except BaseException:
        recover(api)
        stop_timer()
        raise
    return {'staged': True, 'source': name, 'raw_nodes': raw_nodes,
            'nodes': len(reference['proxies']), 'caddy_pid': journal['caddy_pid']}


def stop_timer():
    subprocess.run(['systemctl', 'stop', TIMER + '.timer'], capture_output=True, timeout=20)


def commit(api):
    journal = json.loads(JOURNAL.read_text())
    items = journal['attempted']
    if (len(items) != 1 or caddy_pid() != journal['caddy_pid'] or CADDY.read_text() != journal['caddy_after']
            or get(api, 'sub', items[0]['name']) != items[0]['after'] or journal['temporary']):
        raise ValueError('本机取源尚未通过回读')
    JOURNAL.unlink()
    stop_timer()
    return {'committed': True, 'source': items[0]['name']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('stage', 'commit', 'recover'))
    args = parser.parse_args()
    try:
        settings = ad_delivery.read_config(ad_delivery.CONFIG)
        api = ad_delivery.api_config(settings)
        with lock(HOME / 'agent.lock', timeout=35), lock('/run/argosbx-publisher.lock', timeout=35):
            if args.action == 'stage':
                value = stage(api, urlsplit(settings['backend_url']).hostname)
            elif args.action == 'commit':
                value = commit(api)
            else:
                value = recover(api)
                stop_timer()
        print(json.dumps(value))
    except Exception as error:
        # Caddy data and the API path both contain private values.
        print(json.dumps({'error_type': type(error).__name__}), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

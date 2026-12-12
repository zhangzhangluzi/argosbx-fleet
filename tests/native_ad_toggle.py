"""Replay generated ad selectors in Mihomo using local HTTP destinations."""
import base64
from contextlib import closing
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import secrets
import socket
import subprocess
from threading import Thread
import time
from urllib.parse import quote

import yaml

from test_stash_download import StashDownloadTests


DOMESTIC_AD = 'ads3-normal-lq.zijieapi.com'
FOREIGN_AD = 'googleads.g.doubleclick.net'
DIRECT = ('baidu.com', 'login.larksuite.com', 'workspace.jp.larksuite.com', 'assets.larksuitecdn.com')
DAILY = 'ads.applovin.com'
GROUP = '/proxies/' + quote('去广告')


class Origin(BaseHTTPRequestHandler):
    via_proxy = False

    def do_CONNECT(self):
        self.via_proxy = True
        self.send_response(200, 'Connection established')
        self.end_headers()
        self.handle_one_request()
        self.close_connection = True

    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'daily' if self.via_proxy else b'direct')

    def log_message(self, *_):
        pass


def request(port, path, method='GET', payload=None, headers=None):
    with closing(HTTPConnection('127.0.0.1', port, timeout=3)) as connection:
        connection.request(method, path, payload, headers or {})
        response = connection.getresponse()
        return response.status, response.read()


def replay(compiler, root, profile, origin_port, snapshot, domestic_off):
    with socket.socket() as listener, socket.socket() as controller:
        listener.bind(('127.0.0.1', 0))
        controller.bind(('127.0.0.1', 0))
        mixed, api = listener.getsockname()[1], controller.getsockname()[1]
    token = secrets.token_hex(16)
    headers = {'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'}
    # Replay selector choices in Mihomo without Stash-only health-check settings.
    groups = [{key: group[key] for key in ('name', 'type', 'proxies')}
              if group['name'] in ('去广告', '开启去广告', '关闭去广告') else
              {'name': group['name'], 'type': 'select', 'proxies': ['fixture-daily']}
              for group in profile['proxy-groups']]
    config = {
        'mixed-port': mixed, 'bind-address': '127.0.0.1', 'allow-lan': False, 'mode': 'rule',
        'external-controller': f'127.0.0.1:{api}', 'secret': token, 'find-process-mode': 'off',
        'tun': {'enable': False}, 'profile': {'store-selected': False},
        'hosts': dict.fromkeys((*DIRECT, DAILY, DOMESTIC_AD, FOREIGN_AD), '127.0.0.1'),
        'dns': {'enable': True, 'use-hosts': True, 'nameserver': ['127.0.0.1:9']},
        'proxies': [{'name': 'fixture-daily', 'type': 'http', 'server': '127.0.0.1', 'port': origin_port}],
        'proxy-groups': groups,
        # Loopback fixtures must reach the domain rules instead of the private IP bypass.
        'rules': [rule for rule in profile['rules'] if rule != 'IP-CIDR,127.0.0.0/8,DIRECT,no-resolve'],
        'rule-providers': {
            '广告域名': {'type': 'file', 'behavior': 'domain', 'format': 'mrs', 'path': './ads.mrs'},
            '国内域名': {'type': 'inline', 'behavior': 'domain', 'payload': [DOMESTIC_AD]},
            '国内IP': {'type': 'inline', 'behavior': 'ipcidr', 'payload': ['192.0.2.0/24']},
        },
    }
    root.mkdir()
    (root/'ads.mrs').write_bytes(base64.b64decode(snapshot['mrs']))
    path = root/'config.yaml'
    path.write_text(yaml.safe_dump(config, allow_unicode=True))
    log_path = root/'mihomo.log'
    with log_path.open('w') as log:
        proc = subprocess.Popen([str(compiler), '-d', str(root), '-f', str(path)], stdout=log, stderr=log)
        try:
            for _ in range(80):
                try:
                    status, body = request(api, '/providers/rules', headers=headers)
                    counts = json.loads(body).get('providers', {}) if status == 200 else {}
                    if all(counts.get(name, {}).get('ruleCount', 0) for name in ('广告域名', '国内域名')):
                        break
                except (OSError, HTTPException):
                    pass
                if proc.poll() is not None:
                    raise AssertionError('Mihomo quit before rule providers loaded')
                time.sleep(.1)
            else:
                raise AssertionError('Mihomo rule providers never loaded')
            status, body = request(api, GROUP, headers=headers)
            assert status == 200 and json.loads(body)['now'] == '开启去广告'
            for choice in ('开启去广告', '关闭去广告', '开启去广告'):
                status, _ = request(api, GROUP, 'PUT', json.dumps({'name': choice}), headers)
                assert status == 204, (choice, status)
                for host in (*DIRECT, DAILY, DOMESTIC_AD, FOREIGN_AD):
                    try:
                        result = request(mixed, f'http://{host}:{origin_port}/')
                    except (OSError, HTTPException):
                        result = None
                    if choice == '开启去广告' and host in (DOMESTIC_AD, FOREIGN_AD):
                        assert result in (None, (502, b'')), (choice, host, result)
                    else:
                        expected = (domestic_off if host == DOMESTIC_AD else
                                    b'direct' if host in DIRECT else b'daily')
                        assert result == (200, expected), (choice, host, result)
        except Exception:
            print(log_path.read_text()[-3000:])
            raise
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


def check_ad_toggle(compiler, root, snapshot):
    StashDownloadTests.setUpClass()
    fixture = StashDownloadTests()
    with ThreadingHTTPServer(('127.0.0.1', 0), Origin) as origin:
        thread = Thread(target=origin.serve_forever, daemon=True)
        thread.start()
        try:
            for name, agent, domestic_off in (('flclash', 'FlClash/1', b'direct'),
                                             ('stash', 'Stash/3.6.0', b'daily')):
                rendered = fixture.render({'headers': {'User-Agent': agent}})
                replay(compiler, root/name, json.loads(rendered['result']['body']), origin.server_port,
                       snapshot, domestic_off)
        finally:
            origin.shutdown()
            thread.join()

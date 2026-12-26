"""Run macOS Store Clash's route matcher without enabling a tunnel.

Reads the YAML from stdin, passes only the rules to the test process. Tests
routing given process metadata, not the availability of that metadata.
"""
import contextlib
import json
from pathlib import Path
import os
import selectors
import time
import subprocess
import sys
import tempfile
from urllib.parse import urlencode

import yaml

FRAMEWORKS = Path('/Applications/Clash.app/Contents/Frameworks')
REMOTE = ('kuku-remote-app', 'kuku-remote-agent', 'kuku', 'kuku-mux',
          'ToDesk', 'ToDesk_Service', 'ToDesk_Session_Proxy',
          'UURemote', 'UURemoteServer', 'UURemoteService', 'UURemoteDaemon')
OTHERS = ('Minos', 'minos-worker', 'codex', 'kuku-other')


@contextlib.contextmanager
def matcher(profile):
    if profile['mode'] != 'rule' or profile.get('find-process-mode', 'strict') != 'strict':
        raise ValueError('Expected T1 rule mode and strict process matching')
    with tempfile.TemporaryDirectory(dir='/private/tmp', prefix='t1-rule-') as root:
        binary = Path(root) / 'probe'
        subprocess.run(['clang', '-fobjc-arc', str(Path(__file__).with_name('minos_store_rules.m')),
                        '-F' + str(FRAMEWORKS), '-framework', 'Clash', '-framework', 'Foundation',
                        '-Wl,-rpath,' + str(FRAMEWORKS), '-o', str(binary)], check=True)
        with subprocess.Popen([binary], cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              text=True) as proc:
            try:
                proc.stdin.write(json.dumps(profile['rules']) + '\n')
                proc.stdin.flush()
                with selectors.DefaultSelector() as sel:
                    sel.register(proc.stdout, selectors.EVENT_READ)
                    until = time.monotonic() + 15
                    progress = b''
                    while b'READY' not in progress.splitlines():
                        if not sel.select(max(0, until - time.monotonic())):
                            raise RuntimeError('Store core startup timed out')
                        chunk = os.read(proc.stdout.fileno(), 4096)
                        if not chunk:
                            raise RuntimeError('Store core did not start')
                        progress = (progress + chunk)[-8192:]
                yield Path(root) / 'clash.sock'
            finally:
                proc.stdin.close()
                try:
                    proc.wait(5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                if proc.returncode:
                    raise RuntimeError(f'Store probe exit {proc.returncode}')


def lookup(sock, **query):
    url = 'http://localhost/clash/v1/rules/match?' + urlencode(query)
    raw = subprocess.check_output(['curl', '-q', '-fsS', '--max-time', '3', '--noproxy', '*',
                                   '--unix-socket', str(sock), url], timeout=5)
    return json.loads(raw)


def verify(profile):
    n = 0
    with matcher(profile) as sock:
        for binary in (*REMOTE, *OTHERS, ''):
            for protocol in ('tcp', 'udp'):
                for port in (443, 43567):
                    r = lookup(sock, process=binary, network=protocol, ip='192.0.2.7', port=port)
                    expected = 'DIRECT' if binary in REMOTE else ('Minos' if protocol == 'tcp' else 'REJECT')
                    if (r['proxy'] != expected or r['decided'] != bool(binary)
                            or not binary and 'process' not in r.get('missing', [])):
                        raise RuntimeError(f'Unexpected route: {binary} {protocol} {port}')
                    n += 1
        for domain in ('app.theminos.ai', 'api.openai.com', 'chatgpt.com', 'scholar.google.com'):
            result = lookup(sock, process='Minos', host=domain, network='tcp', port=443)
            if result['proxy'] != 'Minos' or not result['decided']:
                raise RuntimeError('Minos route changed')
            n += 1
    print(f'Store routing checks passed: {n}')


if __name__ == '__main__':
    verify(yaml.safe_load(sys.stdin))

"""Exercise the HTTP MRS loader, never the user's listeners, DNS or proxies."""
import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time

import yaml

LIMIT = 16 * 1024 * 1024
BINARY = Path('/usr/local/bin/concord')


def validate(binary, provider, data, timeout=12):
    if (provider.get('type'), provider.get('behavior'), provider.get('format')) != ('http', 'domain', 'mrs'):
        raise ValueError('expected HTTP domain MRS')
    limit = provider['size-limit']
    if type(limit) is not int or not 0 < limit <= LIMIT or not 0 < len(data) <= LIMIT:
        raise ValueError('invalid MRS size budget')

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path != '/rules.mrs':
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    with tempfile.TemporaryDirectory() as temp, HTTPServer(('127.0.0.1', 0), Handler) as server:
        root = Path(temp)
        with socket.socket() as reserve:
            reserve.bind(('127.0.0.1', 0))
            port = reserve.getsockname()[1]
        source = {k: provider[k] for k in ('type', 'format', 'behavior', 'size-limit')}
        source.update(url=f'http://127.0.0.1:{server.server_port}/rules.mrs', path='cn.mrs', interval=86400)
        config = {'mixed-port': port, 'allow-lan': False, 'mode': 'rule', 'log-level': 'info',
                  'dns': {'enable': False}, 'tun': {'enable': False}, 'rule-providers': {'cn': source},
                  'rules': ['IP-CIDR,127.0.0.1/32,DIRECT,no-resolve', 'RULE-SET,cn,REJECT', 'MATCH,REJECT-DROP']}
        (root/'probe.yaml').write_text(yaml.safe_dump(config))
        thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        log = root/'probe.log'
        try:
            with log.open('wb') as output:
                proc = subprocess.Popen([str(Path(binary).resolve()), 'run', '-d', '.', '-c', 'probe.yaml'],
                                        cwd=root, stdout=output, stderr=subprocess.STDOUT,
                                        env={'HOME': temp, 'PATH': '/usr/bin:/bin'})
                try:
                    deadline = time.monotonic() + timeout
                    while time.monotonic() < deadline:
                        text = log.read_text(errors='replace')
                        if 'length limit exceeded' in text:
                            raise ValueError('Concord MRS length limit exceeded')
                        if '[ERROR]' in text or proc.poll() is not None:
                            raise ValueError('Concord failed to load HTTP provider')
                        if (root/'cn.mrs').is_file():
                            if 'www.baidu.com:443 match RuleSet(cn) using REJECT' in text:
                                if (root/'cn.mrs').read_bytes() != data:
                                    raise ValueError('Concord cache mismatch')
                                return
                            try:
                                with socket.create_connection(('127.0.0.1', port), timeout=.5) as conn:
                                    conn.sendall(b'CONNECT www.baidu.com:443 HTTP/1.1\r\nHost: www.baidu.com:443\r\n\r\n')
                                    conn.recv(256)
                            except OSError:
                                pass
                        time.sleep(.1)
                    raise ValueError('Concord failed to match cn provider')
                finally:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
        finally:
            server.shutdown()
            thread.join()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('mrs', type=Path)
    parser.add_argument('--binary', type=Path, default=BINARY)
    args = parser.parse_args()
    source = yaml.safe_load((Path(__file__).parent/'templates/base-clash.yaml').read_text())['rule-providers']['国内域名']
    validate(args.binary, source, args.mrs.read_bytes())
    print('Concord HTTP MRS and RuleSet(cn) verified')

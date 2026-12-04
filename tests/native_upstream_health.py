"""CI-only systemd/HTTPS acceptance on a disposable Linux host."""
import http.server
import json
import os
from pathlib import Path
import pwd
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading

assert os.geteuid() == 0
sys.path.insert(0, '/opt/argosbx-fleet/current')
import upstream_health_setup as setup


def command(*args, check=True):
    return subprocess.run(args, text=True, capture_output=True, timeout=40, check=check)


def identities():
    return {unit: command('systemctl', 'show', unit, '-p', 'MainPID', '-p', 'NRestarts',
                          '-p', 'ActiveState').stdout for unit in ('xr', 'sb', 'argo', 'caddy-sub')}


class Handler(http.server.BaseHTTPRequestHandler):
    healthy = True
    def do_GET(self):
        body = b'proxies:\n- name: fixture\n  server: example.org\n  port: 443\n  type: vless\n'
        self.send_response(200 if self.healthy else 503)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass


source_unit = Path('/etc/systemd/system/argosbx-source.service')
database_dir = Path('/var/lib/sub-store')
fixture_dropin = Path('/etc/systemd/system/argosbx-upstream-health@ci.service.d/10-fixture.conf')
state_dir = Path('/var/lib/argosbx-upstream-health')
assert not any(p.exists() for p in (source_unit, database_dir, setup.UNIT, setup.DROPIN, setup.JOURNAL, state_dir))
try:
    pwd.getpwnam('substore')
except KeyError:
    command('useradd', '--system', '--user-group', '--no-create-home', '--shell', '/usr/sbin/nologin', 'substore')
account = pwd.getpwnam('substore')
before = identities()
with tempfile.TemporaryDirectory(prefix='fleet-source-ci-', dir='/run') as temp:
    folder = Path(temp)
    folder.chmod(0o755)
    key, cert = folder/'key.pem', folder/'cert.pem'
    command('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
            '-nodes', '-days', '2', '-keyout', str(key), '-out', str(cert), '-subj', '/CN=127.0.0.1',
            '-addext', 'subjectAltName=IP:127.0.0.1')
    cert.chmod(0o644)
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        database_dir.mkdir(mode=0o700)
        os.chown(database_dir, account.pw_uid, account.pw_gid)
        database = database_dir/'sub-store.json'
        database.write_text(json.dumps({'subs': [
            {'name': 'argo-ci', 'source': 'remote', 'url': 'https://example.org/self'},
            {'name': 'argo-jp', 'source': 'remote', 'url': f'https://127.0.0.1:{server.server_port}/fixture-secret'},
        ]}))
        os.chmod(database, 0o600)
        os.chown(database, account.pw_uid, account.pw_gid)
        source_unit.write_text('[Unit]\nDescription=CI fixture\n[Service]\nType=oneshot\nExecStart=/bin/true\n')
        command('systemctl', 'daemon-reload')
        fixture_dropin.parent.mkdir(parents=True)
        fixture_dropin.write_text('[Service]\nEnvironment=SSL_CERT_FILE=' + str(cert) + '\n')
        command('systemctl', 'daemon-reload')
        assert setup.stage()['pending_acceptance']
        state_path = state_dir/'ci.json'
        monitor = 'argosbx-upstream-health@ci.service'

        def start(should_succeed):
            result = command('systemctl', 'start', monitor, check=False)
            assert (result.returncode == 0) == should_succeed, result.stderr
            state = json.loads(state_path.read_text())
            assert 'fixture-secret' not in json.dumps(state)
            assert state_path.stat().st_uid == account.pw_uid and state_path.stat().st_mode & 0o777 == 0o600
            return state

        def reset_clock():
            state = json.loads(state_path.read_text())
            state['last_attempt'] = 0
            for source in state['sources']:
                source['last_attempt'] = 0
            state_path.write_text(json.dumps(state))

        success = start(True)
        assert success['status'] == 'healthy' and success['sources'][0]['name'] == 'argo-jp'
        last_success = success['sources'][0]['last_success']
        Handler.healthy = False
        reset_clock()
        assert start(True)['status'] == 'degraded'
        reset_clock()
        failed = start(False)
        assert failed['status'] == 'failed' and failed['sources'][0]['last_success'] == last_success
        Handler.healthy = True
        reset_clock()
        assert start(True)['status'] == 'healthy'
        assert setup.commit()['committed'] and not setup.JOURNAL.exists()
        assert identities() == before
        print('PASS real systemd, verified HTTPS source, failure and recovery without proxy restart', flush=True)
    finally:
        server.shutdown()
        server.server_close()
        command('systemctl', 'stop', 'argosbx-upstream-health@ci.service', check=False)
        if setup.JOURNAL.exists():
            setup.recover()
        fixture_dropin.unlink(missing_ok=True)
        fixture_dropin.parent.rmdir()
        setup.DROPIN.unlink(missing_ok=True)
        setup.UNIT.unlink(missing_ok=True)
        source_unit.unlink(missing_ok=True)
        command('systemctl', 'daemon-reload')
        shutil.rmtree(database_dir, ignore_errors=True)
        shutil.rmtree(state_dir, ignore_errors=True)

"""Optional offline DNS isolation test. Run with a trusted local Mihomo binary."""
from contextlib import ExitStack, contextmanager
from pathlib import Path
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from minos_dual import apply_t1_dns, remote_controls


class Answer(socketserver.BaseRequestHandler):
    def handle(self):
        request, sock = self.request
        end = request.index(b'\x00', 12)
        name = []
        pos = 12
        while pos < end:
            n = request[pos]
            name.append(request[pos + 1:pos + n + 1].decode('ascii'))
            pos += n + 1
        self.server.seen.add('.'.join(name))
        data = request[:2] + struct.pack('!5H', 0x8180, 1, 1, 0, 0) + request[12:end+5]
        data += struct.pack('!3HIH', 0xc00c, 1, 1, 0, 4)
        sock.sendto(data + socket.inet_aton(self.server.answer), self.client_address)


@contextmanager
def resolver(address):
    with socketserver.UDPServer(('127.0.0.1', 0), Answer) as server:
        server.seen = set()
        server.answer = address
        thread = threading.Thread(target=server.serve_forever, args=(0.03,), daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


def check(binary, subnet, outage):
    with ExitStack() as stack:
        public = stack.enter_context(resolver('203.0.113.15'))
        lan = stack.enter_context(resolver(subnet))
        work = stack.enter_context(tempfile.TemporaryDirectory())
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(('127.0.0.1', 0))
            port = s.getsockname()[1]
        cfg = {'mode':'rule','tun':{'enable':False},'allow-lan':False,
               'rules':['IP-CIDR,127.0.0.0/8,DIRECT,no-resolve','MATCH,Minos'],
               'proxy-groups':[{'name':'Minos','type':'select','proxies':['REJECT']}]}
        apply_t1_dns(cfg, False, remote_controls())
        dns = cfg['dns']
        dns['listen'] = '127.0.0.1:' + str(port)
        for key, value in dns['nameserver-policy'].items():
            assert value == ['system']
            dns['nameserver-policy'][key] = ['127.0.0.1:' + str(lan.server_address[1])]
        if not outage:
            dns['nameserver'] = ['127.0.0.1:' + str(public.server_address[1])]
        path = Path(work)/'test.yaml'
        path.write_text(yaml.safe_dump(cfg))
        with subprocess.Popen([str(binary), '-d', work, '-f', str(path)], cwd=work,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as proc:
            try:
                for _ in range(60):
                    try:
                        with socket.create_connection(('127.0.0.1',port), timeout=.1):
                            break
                    except OSError:
                        time.sleep(.05)
                else:
                    raise RuntimeError('DNS listener did not start')
                local = ['nas.lan','printer.local','desk.home.arpa','api.kukuvm.com',
                         'edge.todesk.com','uuyc.163.com','free.sh.starvpn.cn','auth.oray.com']
                remote = ['scholar.google.com','app.theminos.ai','chatgpt.com','api.openai.com',
                          'upload.example.org','nas.lan.example.org','notkukuvm.com','baidu.com']
                for domain in local + remote:
                    out = subprocess.run(['dig','@127.0.0.1','-p',str(port),'+tries=1','+time=8',
                                          '+noall','+comments','+answer',domain+'.','A'],
                                         capture_output=True, text=True, timeout=10)
                    answers = [line.split()[-1] for line in out.stdout.splitlines()
                               if ' IN A ' in ' '.join(line.split())]
                    if outage and domain in remote:
                        assert not answers and 'SERVFAIL' in out.stdout, domain
                    else:
                        assert answers == [lan.answer if domain in local else public.answer], domain
                assert lan.seen == set(local)
                assert public.seen == (set() if outage else set(remote))
                print('DNS isolation passed', len(local), len(remote), 'outage', outage)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    proc.kill()


if __name__ == '__main__':
    binary = Path(sys.argv[1]).resolve()
    check(binary, '192.168.1.22', False)
    check(binary, '10.11.12.22', False)
    check(binary, '192.168.1.22', True)

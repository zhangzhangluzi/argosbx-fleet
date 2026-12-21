"""Run with unshare -n on Linux. Read a private rendered profile from stdin."""
import copy
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import socket
from pathlib import Path
import re
import subprocess as sp
import sys
import tempfile
import threading
import time
from urllib.parse import quote, urlsplit
from urllib.request import build_opener, ProxyHandler, Request
import yaml
from concord_check import LIMIT, BINARY
from dns_policy import DOWNLOAD, KUKU_RULE, STAR_RULE, STAR_HOST, DOMESTIC_RESOLVERS, SCHOLAR_VALIDATION_HOST

MIN = {'国内域名': 10000, '国内IP': 1000, '广告域名': 100}


def check_dns(profile, effective=None):
    dns = profile['dns']
    local = [u+'#DIRECT' for u in DOMESTIC_RESOLVERS]
    policy = dns['nameserver-policy']
    if (dns.get('enable') is not True or dns.get('enhanced-mode') != 'redir-host'
            or any(key in dns for key in ('fake-ip-range', 'fake-ip-range6'))
            or profile.get('profile', {}).get('store-fake-ip') is not False
            or dns.get('fake-ip-filter-mode', 'blacklist') != 'blacklist'
            or SCHOLAR_VALIDATION_HOST not in dns.get('fake-ip-filter', [])
            or dns.get('append-system') or dns.get('direct-nameserver') != local
            or any(policy.get(key) != local for key in ('+.kukuvm.com', STAR_HOST, 'rule-set:国内域名'))
            or not dns.get('nameserver') or not all(s.endswith('#日常线路') for s in dns['nameserver'])
            or STAR_RULE not in profile["rules"][:profile["rules"].index("RULE-SET,广告域名,去广告")]
            or KUKU_RULE not in profile["rules"][:profile["rules"].index("RULE-SET,广告域名,去广告")]):
        raise ValueError('DNS or Kuku policy mismatch')
    if effective is not None:
        actual = effective['dns']
        for key in set(dns) | set(actual):
            if key != 'listen' and dns.get(key) != actual.get(key):
                raise ValueError('DNS override: '+key)


def assets(profile):
    providers = profile['rule-providers']
    if set(providers) != set(MIN):
        raise ValueError('unexpected providers')
    out = {}
    for name, provider in providers.items():
        file = Path(urlsplit(provider['url']).path).name
        if not re.fullmatch(r'(cn-domain|cn-ip|ads)-[a-f0-9]{64}\.mrs', file):
            raise ValueError('unrecognized MRS')
        path = Path('/srv/argosbx') / ('ad-rules' if name == '广告域名' else 'geo-rules') / file
        data = path.read_bytes()
        if (provider['proxy'] != DOWNLOAD or provider['size-limit'] != (LIMIT if name == '国内域名' else 1048576)
                or hashlib.sha256(data).hexdigest() not in file):
            raise ValueError('incorrect provider: '+name)
        out[name] = data
    return out


def verify(original):
    if {name for _,name in socket.if_nameindex()} != {'lo'} or not sys.platform.startswith('linux'):
        raise RuntimeError('requires an isolated network namespace')
    sp.run(['ip','link','set','lo','up'], check=True)
    check_dns(original)
    blobs = assets(original)
    config = copy.deepcopy(original)
    group = next(g for g in config['proxy-groups'] if g['name'] == DOWNLOAD)
    if (group['type'] != 'fallback' or group['proxies'] != ['日常线路','DIRECT']
            or group.get('hidden') is not True or group['url'] != config['rule-providers']['国内IP']['url']):
        raise ValueError('provider fallback mismatch')
    bodies = {}
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):
            pass
        def do_GET(self):
            data = bodies.get(self.path)
            if data is None:
                return self.send_error(503)
            self.send_response(200)
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        do_HEAD = do_GET
    with tempfile.TemporaryDirectory() as tmp, ThreadingHTTPServer(('127.0.0.1',0), Handler) as server:
        root = Path(tmp)
        for i,(name,provider) in enumerate(config['rule-providers'].items()):
            bodies['/'+str(i)] = blobs[name]
            provider.update(path=str(i)+'.mrs',url='http://127.0.0.1:%d/%d'%(server.server_port,i))
        group['url'] = config['rule-providers']['国内IP']['url']
        config.update({'external-controller':'127.0.0.1:19090','mixed-port':17896,'allow-lan':False,
                       'tun':{'enable':False},'log-level':'error','profile':{'store-selected':False}})
        (root/'test.yaml').write_text(yaml.safe_dump(config,allow_unicode=True))
        threading.Thread(target=server.serve_forever,daemon=True).start()
        opener = build_opener(ProxyHandler({}))
        def api(path, method='GET'):
            with opener.open(Request('http://127.0.0.1:19090/'+quote(path),method=method),timeout=2) as resp:
                return json.load(resp) if method=='GET' else None
        try:
            for stage in ['cold','offline']:
                with (root/'log').open('wb') as log:
                    proc = sp.Popen([str(BINARY),'run','-d','.','-c','test.yaml'],cwd=root,stdout=log,stderr=log,
                                    env={'HOME':tmp,'PATH':'/usr/bin:/bin'})
                    try:
                        deadline = time.monotonic()+38
                        while time.monotonic()<deadline:
                            if proc.poll() is not None:
                                raise ValueError('Concord exited')
                            time.sleep(.25)
                            try:
                                proxies = api('proxies')['proxies']
                                counts = {n:p['ruleCount'] for n,p in api('providers/rules')['providers'].items()}
                            except OSError:
                                continue
                            if stage=='cold' and proxies[DOWNLOAD]['now']!='DIRECT':
                                continue
                            missing = [k for k in MIN if counts.get(k,0)<MIN[k]]
                            if not missing:
                                break
                        else:
                            raise ValueError('Concord '+stage+' provider/fallback timeout')
                        for item in config['proxies']+config['proxy-groups']:
                            live = proxies[item['name']]
                            if 'proxies' in item and live['all'] != item['proxies']:
                                raise ValueError('group membership mismatch')
                        if len(api('rules')['rules']) != len(config['rules']):
                            raise ValueError('rule count mismatch')
                        for name,p in config['rule-providers'].items():
                            if (root/p['path']).read_bytes()!=blobs[name]:
                                raise ValueError('cached MRS mismatch')
                        print(stage,len(config['proxies']),len(config['proxy-groups']),len(config['rules']),counts,flush=True)
                    finally:
                        proc.terminate()
                        try:
                            proc.wait(timeout=3)
                        except sp.TimeoutExpired:
                            proc.kill()
                            proc.wait()
                    bodies.clear()
        finally:
            server.shutdown()


def preflight(profile):
    """Gate a staged template on publishing hosts with the installed core."""
    check_dns(profile)
    result = sp.run(['unshare','-n',sys.executable,'-B',str(Path(__file__).resolve())],
                    input=yaml.safe_dump(profile).encode(), stdout=sp.DEVNULL, stderr=sp.DEVNULL,
                    timeout=90)
    if result.returncode:
        raise ValueError('Concord isolated profile check failed')


if __name__ == '__main__':
    profile = yaml.safe_load(sys.stdin.buffer)
    if len(sys.argv)==3 and sys.argv[1]=='--effective':
        check_dns(profile,yaml.safe_load(Path(sys.argv[2]).read_bytes()))
    else:
        verify(profile)

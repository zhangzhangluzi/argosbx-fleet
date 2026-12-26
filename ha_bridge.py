"""Authenticated one-way delivery of verified snapshots and permanent revocations."""
import hashlib
import hmac
import http.client
from http.server import BaseHTTPRequestHandler
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time
from urllib.parse import urlsplit
from storage import atomic, lock

CONFIG = Path('/etc/argosbx-ha')
DATA = Path('/var/lib/argosbx-ha')
RUN = Path('/run/argosbx-ha')
DB = DATA/'authority.json'
LIMITS = {'deny': 2048, 'check':2048, 'bundle':32*1024**2, 'cert':131072}
SHA = re.compile('[a-f0-9]{64}')
SCOPES = {'collection','policy','ads'}


def expect(ok):
    if not ok:
        raise ValueError('invalid replication data')


def encode(value):
    return json.dumps(value, separators=(',',':'), sort_keys=True).encode()


def proof(key, *parts):
    return hmac.new(bytes.fromhex(key), b'\0'.join(parts), hashlib.sha256).hexdigest()


def ledger(path):
    import ha_certs
    record = json.loads(ha_certs._read(path, private=True, limit=1024 * 1024))
    expect(record.keys()=={'schema','armed','denied','approved'} and type(record['schema']) is int and record['schema']==1
           and record['approved'].keys()==SCOPES and all(SHA.fullmatch(d) for d in record['approved'].values())
           and type(record['armed']) is bool and isinstance(record['denied'],dict)
           and all(SHA.fullmatch(k) and type(v) is int and v>0 for k,v in record['denied'].items()))
    return record


def authorize(scope, digest, path=DB):
    try:
        if scope not in SCOPES or not SHA.fullmatch(digest):
            return False
        state=ledger(path)
        if not state['armed']:
            return None
        return hmac.compare_digest(digest, state['approved'][scope]) and digest not in state['denied']
    except Exception:
        return None


def deny(path, revoked):
    expect(isinstance(revoked,dict) and revoked and revoked.keys() <= SCOPES
           and all(isinstance(d,str) and SHA.fullmatch(d) for d in revoked.values()))
    with lock(path.with_suffix('.lock'), timeout=3):
        state=ledger(path)
        for digest in revoked.values():
            state['denied'].setdefault(digest,int(time.time()))
        atomic(path,encode(state))
        expect(set(revoked.values()) <= ledger(path)['denied'].keys())


def validate(cfg, uri, stamp, nonce, signature, body, now):
    action=uri.rsplit('/',1)[-1]
    expect(action in LIMITS and uri==cfg['prefix']+'/'+action and 0<len(body)<=LIMITS[action])
    expect(re.fullmatch('[0-9]{10}',stamp) and abs(int(stamp)-now)<=90 and re.fullmatch('[a-f0-9]{32}',nonce))
    key=cfg['deny_key' if action in ('deny','check') else 'push_key']
    wanted=proof(key, uri.encode(), stamp.encode(), nonce.encode(), body)
    expect(hmac.compare_digest(wanted, signature))
    return action,key


def _connect(address, timeout):
    # Only the signed primary -> standby requests. A larger SYN MSS stalled
    # mid-upload across an asymmetric path. Never change the host or VPN MTU.
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, 1200)
        sock.connect((str(ipaddress.IPv4Address(address)), 8443))
        return sock
    except BaseException:
        sock.close()
        raise


def send(cfg, action, body):
    expect(action in LIMITS and 0<len(body)<=LIMITS[action])
    target=cfg['peer']
    uri=cfg['prefix']+'/'+action
    stamp=str(int(time.time()))
    nonce=secrets.token_hex(16)
    key=cfg['deny_key' if action in ('deny','check') else 'push_key']
    sig=proof(key,uri.encode(),stamp.encode(),nonce.encode(),body)
    client=http.client.HTTPSConnection(target,8443,timeout=10 if action in ('deny','check') else 50)
    try:
        # Use a pinned address independently of both production DNS names.
        client._create_connection = lambda _, timeout, *a, **k: _connect(cfg['peer_ip'], timeout)
        client.request('POST',uri,body,{'Content-Type':'application/octet-stream',
            'X-Ti-Time':stamp,'X-Ti-Nonce':nonce,'X-Ti-Proof':sig})
        r=client.getresponse()
        answer=r.read(1025)
        expect(r.status==200 and 0<len(answer)<=1024 and hmac.compare_digest(
            proof(key,b'ack',sig.encode(),answer),r.getheader('X-Ti-Ack','')))
        value=json.loads(answer)
        expect(value.get('accepted') is True)
        return value
    finally:
        client.close()


def receive(action,body,cfg):
    if action=='deny':
        deny(DB,json.loads(body))
    elif action=='check':
        query=json.loads(body)
        expect(query.keys()=={'challenge'} and SHA.fullmatch(query['challenge']))
        return {'accepted':True,'denied':query['challenge'] in ledger(DB)['denied']}
    elif action=='bundle':
        import ha_s5
        if body.startswith(ha_s5.SUSPEND):
            return ha_s5.hold(body, DATA)
        if body.startswith(ha_s5.MAGIC):
            return ha_s5.install(body, DATA, cfg)
        import ha_payload
        if body.startswith(b'CHECK-HA-1:'):
            digest = body[11:].decode('ascii')
            expect(SHA.fullmatch(digest))
            try:
                valid = ha_payload.confirm(DATA/'snapshots', digest)
            except Exception:
                valid = False
            return {'accepted': True, 'confirmed': valid}
        meta=ha_payload.install(body, DATA/'snapshots',cfg)
        return {'accepted':True,'files':len(meta['files']), 'created':meta['created'],
                'proof':ha_payload._sha(ha_payload._json(meta))}
    elif action=='cert':
        atomic(DATA/'tls.inbox',body)
    else:
        raise ValueError('unknown action')
    return {'accepted':True}


class Replication(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(40)

    def log_message(self,*args):
        pass

    def do_POST(self):
        try:
            expect('Transfer-Encoding' not in self.headers)
            n=int(self.headers.get('Content-Length','0'))
            expect(0<n<=LIMITS.get(self.path.rsplit('/',1)[-1],0))
            data=self.rfile.read(n)
            expect(len(data)==n)
            action,key=validate(self.server.config,self.path,self.headers['X-Ti-Time'],
                self.headers['X-Ti-Nonce'],self.headers['X-Ti-Proof'],data,time.time())
            result=encode(receive(action,data,self.server.config))
            self.send_response(200)
            self.send_header('X-Ti-Ack',proof(key,b'ack',self.headers['X-Ti-Proof'].encode(),result))
            self.send_header('Cache-Control','no-store')
            self.send_header('Content-Length',str(len(result)))
            self.end_headers()
            self.wfile.write(result)
        except Exception as exc:
            print('replication rejected '+type(exc).__name__,file=sys.stderr,flush=True)
            self.send_error(403)


class Server(socketserver.ThreadingMixIn,socketserver.UnixStreamServer):
    daemon_threads=True
    def handle_error(self,*args):
        pass


def serve(cfg):
    import ha_delivery
    ledger(DB)
    sock=RUN/'receive.sock'
    if sock.exists():
        expect(sock.is_socket() and not sock.is_symlink() and sock.stat().st_uid == os.geteuid())
        sock.unlink()
    with Server(str(sock),Replication) as server:
        sock.chmod(0o660)
        server.config=cfg
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        try:
            ha_delivery.serve(RUN/'download.sock',DATA/'snapshots',cfg,authorize)
        finally:
            server.shutdown()


def protected():
    result=subprocess.run(['systemctl','show','sub-store.service','-p','MainPID','--value'],
                          check=True,capture_output=True,text=True,timeout=5)
    pid=int(result.stdout)
    expect(pid>1)
    opts=(Path('/proc')/str(pid)/'environ').read_bytes().split(b'\0')
    env = dict(o.split(b'=', 1) for o in opts if b'=' in o)
    expect(b'--require=/opt/argosbx-fleet/current/ha_guard.cjs' in env.get(b'NODE_OPTIONS', b'').split())
    base = Path('/var/lib/sub-store')
    expect(Path(os.fsdecode(env.get(b'SUB_STORE_DATA_BASE_PATH', bytes(base)))).resolve() == base
           and (Path('/proc')/str(pid)/'cwd').resolve() == base)
    return pid


def _send_bundle(cfg, packet, source):
    # A duplicate immutable generation is safe, including after a lost ACK.
    # Re-sign on the fresh connection. Do not retry a rejection or an auth change.
    try:
        return send(cfg, 'bundle', packet)
    except (TimeoutError, ConnectionError, http.client.IncompleteRead):
        print('Snapshot transport interrupted. Retrying once.', file=sys.stderr, flush=True)
    time.sleep(1)
    expect(protected() == source)
    return send(cfg, 'bundle', packet)


def reuse_bundle(cfg, source, identity, receipt):
    try:
        old = json.loads(receipt.read_bytes())
        if not (old['identity'] == identity and 0 <= time.time()-old['time'] < 720
                and SHA.fullmatch(old['proof'])):
            return None
        response = send(cfg, 'bundle', b'CHECK-HA-1:'+old['proof'].encode())
        if response.get('confirmed') is True and protected() == source:
            return {'accepted':True,'unchanged':True}
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return None


def publish(cfg):
    import ha_payload,ha_certs
    source=protected()
    receipt = CONFIG/'last-ha-proof'
    identity = ha_payload.source_id(cfg)
    answer = reuse_bundle(cfg, source, identity, receipt)
    if answer and ha_payload.source_id(cfg) != identity:
        answer = None
    if not answer:
        answer = transfer(cfg, source, identity, receipt)
    hosts=[urlsplit(cfg[k]).hostname for k in ('public_url','backend_url')]
    sync_certs(cfg, hosts)
    print(json.dumps({k:v for k,v in answer.items() if k!='proof'}))


def transfer(cfg, source, identity, receipt):
    import ha_payload
    try:
        packet=ha_payload.build(cfg)
    except ValueError as error:
        cause = error.__context__
        print('HA capture failed:',type(cause).__name__,file=sys.stderr)
        raise
    expect(protected()==source)
    answer=_send_bundle(cfg,packet,source)
    if SHA.fullmatch(answer.get('proof','')) and ha_payload.source_id(cfg)==identity:
        atomic(receipt, encode(dict(proof=answer['proof'], identity=identity, time=int(time.time()))))
    return answer


def sync_certs(cfg, hosts):
    import ha_certs
    certs=ha_certs.read_pair(hosts)
    sent=CONFIG/'last-certificate'
    digest=hashlib.sha256(certs).hexdigest()
    if not sent.is_file() or sent.read_text()!=digest or time.time()-sent.stat().st_mtime>86400:
        send(cfg,'cert',certs)
        atomic(sent,digest)



def main(action):
    config=CONFIG/({'deny':'guard','test-deny':'guard','serve':'receive','s5-status':'receive','publish':'push','publish-s5':'push','revoke-s5':'push'}[action]+'.json')
    cfg=json.loads(config.read_bytes())
    if action=='s5-status':
        import ha_s5
        print(json.dumps(ha_s5.status(DATA, cfg)))
    elif action=='serve':
        serve(cfg)
    elif action in ('publish-s5', 'revoke-s5'):
        import ha_s5
        ha_s5.publish(cfg, revoke=action == 'revoke-s5')
    elif action=='publish':
        publish(cfg)
    elif action=='deny':
        data=sys.stdin.buffer.read(2049)
        send(cfg,action,data)
    elif action=='test-deny':
        challenge=secrets.token_hex(32)
        body=encode({'challenge':challenge})
        expect(not send(cfg,'check',body)['denied'])
        send(cfg,'deny',encode({'ads':challenge}))
        expect(send(cfg,'check',body)['denied'])
        print('synthetic revocation acknowledged')


if __name__=='__main__':
    try:
        main(sys.argv[1])
    except Exception as exc:
        print('HA transfer failed '+type(exc).__name__,file=sys.stderr)
        raise SystemExit(1)

"""CF-only HTTPS through the verified, short-lived management SSH channel."""
import atexit
import base64
import http.client
import ipaddress
import json
import shlex
import socket
import ssl
import subprocess
import threading
import time

HOST='api.cloudflare.com'
LIMIT=4*1024*1024
PREFLIGHT_TIMEOUT=8
REQUEST_TIMEOUT=30
PREFLIGHT_EDGES=2

# Executed only on the pinned management host over authenticated SSH. The token
# and request body arrive on stdin, never in argv, logs, or a remote file.
REMOTE_REQUEST=r'''import base64,http.client,ipaddress,json,sys
conn=None
try:
    p=json.load(sys.stdin)
    conn=http.client.HTTPSConnection('api.cloudflare.com',timeout=20)
    conn.request('GET','/cdn-cgi/trace')
    response=conn.getresponse()
    trace=dict(x.split('=',1) for x in response.read(16385).decode().splitlines() if '=' in x)
    observed=str(ipaddress.IPv4Address(trace.get('ip','')))
    if response.status!=200 or observed!=p['expected'] or not conn.sock:
        print(json.dumps({'ok':False,'error':'unverified_exit'}));raise SystemExit(31)
    body=None if p['body'] is None else base64.b64decode(p['body'],validate=True)
    conn.request(p['method'],p['path'],body=body,headers=p['headers'])
    response=conn.getresponse();result=response.read(4194305)
    if len(result)>4194304:raise ValueError('response too large')
    print(json.dumps({'ok':True,'status':response.status,'body':base64.b64encode(result).decode(),'observed':observed}))
except Exception as error:
    print(json.dumps({'ok':False,'error':type(error).__name__}));raise SystemExit(1)
finally:
    if conn:conn.close()
'''


class ForwardHTTPS(http.client.HTTPSConnection):
    def __init__(self,port,timeout=30,context=None):
        super().__init__(HOST,443,timeout=timeout,context=context or ssl.create_default_context())
        self.forward_port=port
    def connect(self):
        raw=socket.create_connection(('127.0.0.1',self.forward_port),self.timeout)
        try:self.sock=self._context.wrap_socket(raw,server_hostname=HOST)
        except Exception:raw.close();raise


class SSHTransport:
    def __init__(self,config,server_id):
        from fleet import servers
        from lease import ssh_candidates
        server=servers(config).get(server_id)
        if not server or server.get('status','active')!='active' or not server.get('ipv4'):
            raise ValueError('CF 管理出口必须是已启用且有 IPv4 的服务器')
        self.server_id=server_id;self.expected_ip=str(ipaddress.IPv4Address(server['ipv4']))
        self.candidates=list(ssh_candidates(config,server_id))
        # A shared master would retain forwarding after this client exits.
        for candidate in self.candidates:
            candidate[candidate.index('-S')+1]='none'
        self.args=self.candidates[0]
        self.proc=None;self.port=None;self.observed_ip=None;self.closed=False
        self.connection=None;self.io_lock=threading.RLock()
        self.exec_mode=False;self.exec_verified=False
        atexit.register(self.close)

    def resolve(self):
        script="import json,socket;print(json.dumps(sorted({r[4][0] for r in socket.getaddrinfo('api.cloudflare.com',443,socket.AF_INET,socket.SOCK_STREAM)})))"
        for candidate in self.candidates:
            command=candidate+[shlex.join(['python3','-B','-c',script])]
            try:
                result=subprocess.run(command,capture_output=True,text=True,timeout=20,check=True)
            except (OSError,subprocess.SubprocessError):
                continue
            try:
                addresses=json.loads(result.stdout)
                if not isinstance(addresses,list) or not 1<=len(addresses)<=16:raise ValueError()
                if any(not isinstance(a,str) or not ipaddress.IPv4Address(a).is_global for a in addresses):raise ValueError()
                return addresses
            except (ValueError,TypeError):
                raise RuntimeError('CF 管理出口 DNS/SSH 验证失败；未回退本机出口') from None
        raise RuntimeError('CF 管理出口 DNS/SSH 验证失败；未回退本机出口') from None

    def _drop_connection(self):
        connection=self.connection;self.connection=None
        if connection:connection.close()

    def _stop(self):
        self._drop_connection()
        proc=self.proc;self.proc=None;self.port=None;self.observed_ip=None
        if proc:
            if proc.poll() is None:proc.terminate()
            try:proc.wait(timeout=5)
            except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=5)

    def close(self):
        with self.io_lock:
            self._stop();self.exec_verified=False;self.closed=True

    def _exec_request(self,path,method,body,headers):
        self.exec_verified=False
        selected=None
        for candidate in self.candidates:
            args=candidate[:-1]+['-C',candidate[-1]]
            try:
                probe=subprocess.run(args+['true'],capture_output=True,timeout=20)
                if probe.returncode==0:
                    selected=args;break
            except (OSError,subprocess.SubprocessError):
                continue
        if selected is None:raise RuntimeError('CF 管理 SSH 通道不可用；未回退本机出口')
        payload={'expected':self.expected_ip,'path':path,'method':method,
                 'body':None if body is None else base64.b64encode(body).decode(),
                 'headers':headers or {}}
        command=selected+[shlex.join(['python3','-B','-c',REMOTE_REQUEST])]
        try:
            proc=subprocess.run(command,input=json.dumps(payload).encode(),capture_output=True,timeout=45)
            result=json.loads(proc.stdout)
        except (OSError,ValueError,subprocess.SubprocessError):
            raise OSError('CF 管理远端请求未完成') from None
        if result.get('error')=='unverified_exit':
            self.closed=True
            raise RuntimeError('CF 管理出口与登记的 IPv4 不符；未发送管理令牌')
        if proc.returncode or result.get('ok') is not True or result.get('observed')!=self.expected_ip:
            raise OSError('CF 管理远端请求未完成')
        try:
            content=base64.b64decode(result['body'],validate=True)
            status=int(result['status'])
            if len(content)>LIMIT or not 100<=status<=599:raise ValueError()
        except (ValueError,TypeError,KeyError):
            raise OSError('CF 管理远端响应无效') from None
        self.exec_verified=True;self.observed_ip=self.expected_ip
        return status,content

    def _request(self,path,method='GET',body=None,headers=None):
        if not self.proc or self.proc.poll() is not None:raise RuntimeError('CF 管理 SSH 通道已断开；未回退本机出口')
        timeout=PREFLIGHT_TIMEOUT if path=='/cdn-cgi/trace' else REQUEST_TIMEOUT
        if not self.connection or self.connection.sock is None:
            self._drop_connection();self.connection=ForwardHTTPS(self.port,timeout=timeout)
        conn=self.connection
        try:
            conn.timeout=timeout
            if conn.sock is not None:conn.sock.settimeout(timeout)
            conn.request(method,path,body=body,headers=headers or {})
            response=conn.getresponse();data=response.read(LIMIT+1)
            if len(data)>LIMIT:raise ValueError('CF API 响应超过大小限制')
            return response.status,data
        except BaseException:
            self._drop_connection();raise

    def _verify_connection(self):
        # A token is sent only over the very TLS connection checked by trace.
        status,body=self._request('/cdn-cgi/trace')
        trace=dict(line.split('=',1) for line in body.decode().splitlines() if '=' in line)
        observed=str(ipaddress.IPv4Address(trace.get('ip','')))
        if status!=200:raise OSError('CF source trace unavailable')
        if observed!=self.expected_ip:
            self._stop();self.closed=True
            raise RuntimeError('CF 管理出口与登记的 IPv4 不符；未发送管理令牌')
        if not self.connection or self.connection.sock is None:
            raise OSError('CF source trace connection closed')
        self.observed_ip=observed

    def ensure(self):
        if self.closed:raise RuntimeError('CF 管理通道已关闭；未回退本机出口')
        if self.observed_ip:
            if not self.proc or self.proc.poll() is not None:
                raise RuntimeError('CF 管理 SSH 通道已断开；未回退本机出口')
            if self.connection and self.connection.sock is not None:return
            self.observed_ip=None
            self._verify_connection()
            return
        if self.proc:
            if self.proc.poll() is not None:
                raise RuntimeError('CF 管理 SSH 通道已断开；未回退本机出口')
            self._verify_connection()
            return
        addresses=self.resolve()
        for candidate in self.candidates:
            for address in addresses[:PREFLIGHT_EDGES]:
                try:
                    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as reservation:
                        reservation.bind(('127.0.0.1',0));port=reservation.getsockname()[1]
                    forward='127.0.0.1:'+str(port)+':'+address+':443'
                    args=candidate[:-1]+['-N','-T','-o','ControlMaster=no','-o','ControlPersist=no',
                          '-o','ExitOnForwardFailure=yes','-o','ServerAliveInterval=15','-o','ServerAliveCountMax=2',
                          '-L',forward,candidate[-1]]
                    self.port=port
                    self.proc=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                    for _ in range(200):
                        if self.proc.poll() is not None:raise OSError('SSH forward unavailable')
                        try:
                            with socket.create_connection(('127.0.0.1',port),.1):break
                        except OSError:time.sleep(.05)
                    else:raise OSError('SSH forward timeout')
                    self._verify_connection()
                    return
                except RuntimeError:raise
                except (OSError,ValueError,UnicodeError,http.client.HTTPException):
                    # A failed SSH connection is independent of the CF edge;
                    # try the configured jump instead of repeating every IP.
                    ssh_dead=self.proc is not None and self.proc.poll() is not None
                    self._stop()
                    if ssh_dead:break
        raise RuntimeError('CF 管理 SSH/TLS 通道无法建立；未回退本机出口')

    def request(self,path,method='GET',body=None,headers=None):
        if not path.startswith('/client/v4/'):raise ValueError('CF 管理通道仅允许 Cloudflare API 路径')
        with self.io_lock:
            if self.closed:raise RuntimeError('CF 管理通道已关闭；未回退本机出口')
            # A failed write may already have reached Cloudflare: never replay it.
            # Two verified-forward reads, then one memory-only remote read.
            # A write is attempted once even if its outcome is unknown.
            attempts=3 if method.upper()=='GET' else 1
            for attempt in range(attempts):
                try:
                    if self.exec_mode:return self._exec_request(path,method,body,headers)
                    try:self.ensure()
                    except RuntimeError:
                        # Only before the API request and never after an egress
                        # mismatch or an established SSH channel has died.
                        if self.closed or self.proc is not None:raise
                        self.exec_mode=True
                        return self._exec_request(path,method,body,headers)
                    return self._request(path,method,body,headers)
                except (OSError,http.client.HTTPException):
                    if attempt+1==attempts:raise
                    if attempt>=1 and not self.exec_mode:
                        self._stop();self.exec_mode=True

    def info(self):
        if self.exec_mode:
            return {'mode':'ssh_exec','server':self.server_id,'expected_ipv4':self.expected_ip,
                    'observed_ipv4':self.observed_ip,'verified':not self.closed and self.exec_verified,
                    'tls_server_name':HOST,'direct_fallback':False,'token_stored_on_relay':False,
                    'token_present_in_relay_memory':True}
        live=bool(not self.closed and self.proc and self.proc.poll() is None and self.connection and self.connection.sock is not None)
        return {'mode':'ssh_forward','server':self.server_id,'expected_ipv4':self.expected_ip,
                'observed_ipv4':self.observed_ip,'verified':live and self.observed_ip==self.expected_ip,
                'tls_server_name':HOST,'direct_fallback':False,'token_stored_on_relay':False}

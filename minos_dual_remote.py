"""Server half of minos_dual. Transfer only inside verified SSH, never log payloads."""
import fcntl
import grp
import shutil
import signal
import socket
import tempfile
import time

ROOT=Path('/etc/argosbx-t1')
LIB=Path('/usr/local/lib/argosbx-t1')
BASE=Path('/etc/argosbx-minos')
MAIN=Path('/etc/caddy-sub/Caddyfile')
CONF=MAIN.parent/'argosbx.caddy'
COL=MAIN.parent/'minos/collection_t1-all'
BIN=Path('/root/agsbx/sing-box')
UNITS=Path('/etc/systemd/system')
UNIT='argosbx-t1.service'
stage='start'


def run(*args,data=None,timeout=25):
    return subprocess.run(args,input=data,capture_output=True,check=True,timeout=timeout).stdout


def put(path,body,mode=0o600,web=False):
    f = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    try:
        with f:
            f.write(body if isinstance(body, bytes) else body.encode())
            if web:
                os.fchown(f.fileno(), 0, grp.getgrnam('caddy-sub').gr_gid)
            os.fchmod(f.fileno(), mode)
            f.flush()
            os.fsync(f.fileno())
        os.replace(f.name, path)
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    finally:
        Path(f.name).unlink(missing_ok=True)


def sources(meta):
    require(meta['side']=='us')
    entry=json.loads((BASE/('collection-'+T1+'.json')).read_text())
    require(entry['host']==meta['host'] and entry['key']==T1)
    mapping,ws={},{}
    for key,name,uid in entry['members']:
        require(key in (*LABELS,'us-01'))
        root=BASE/key
        r=json.loads((root/'route.json').read_text())
        label=r.get('label',key)
        require(label in LABELS and label not in mapping and name=='Minos-'+label.upper()
                and uid==r['uid'] and r['host']==entry['host'] and r['address']==meta['address']
                and r.get('collection_only') and 'token' not in r)
        run('systemctl','is-active','argosbx-minos-'+key+'.service')
        cfg=json.loads((root/'config.json').read_text())
        require(cfg['inbounds'][0]['users'][0]['uuid']==uid and len(cfg['outbounds'])==1)
        mapping[label]=cfg['outbounds'][0]
        ws[label]=dict(type='vmess',port=8443,uuid=uid,server=r['address'],network='ws',
                       tls=True,udp=False,cipher='auto',alterId=0,servername=r['host'])
        ws[label]['ws-opts']=dict(path=r['path'],headers={'Host':r['host']})
    require(tuple(mapping)==LABELS and len(set(s['username'] for s in mapping.values()))==len(LABELS))
    return mapping,ws,entry


def unit_files():
    return {UNIT:"""[Unit]
Description=Minos T1 private multi-user relay
After=network-online.target
[Service]
DynamicUser=yes
RuntimeDirectory=argosbx-t1
RuntimeDirectoryMode=0700
LoadCredential=config.json:/etc/argosbx-t1/config.json
ExecStartPre=+/usr/bin/python3 -I /usr/local/lib/argosbx-t1/sync.py
ExecStart=/usr/local/lib/argosbx-t1/sing-box run -c %d/config.json
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
CapabilityBoundingSet=
UMask=0077
StandardOutput=null
StandardError=null
[Install]
WantedBy=multi-user.target
""",
    'argosbx-t1-cert.service':"""[Unit]
Description=Refresh TLS material of the Minos T1 relay
[Service]
Type=oneshot
UMask=0077
ExecStart=/usr/bin/python3 -I /usr/local/lib/argosbx-t1/sync.py
""",
    'argosbx-t1-cert.timer':"""[Unit]
Description=Check for renewed Minos T1 certificate
[Timer]
OnBootSec=10min
OnUnitActiveSec=1h
[Install]
WantedBy=timers.target
"""}


def preflight(meta):
    global stage
    stage='check existing listeners'
    for p in [REAL_PORT, AT_PORT]+([WS_PORT] if meta['side']=='jp' else []):
        with socket.socket() as s:
            s.bind(('',p))
    require(not ROOT.exists() and not LIB.exists() and not any((UNITS/f).exists() for f in unit_files()))
    require(not (MAIN.parent/'minos-t1.caddy').exists())
    stage='TLS identity'
    run('openssl','x509','-in','/root/ygkkkca/cert.crt','-checkend','86400','-noout')
    require(b'does match' in run('openssl','x509','-in','/root/ygkkkca/cert.crt','-checkhost',meta['at_sni'],'-noout'))


def cid():
    v=int(run('systemctl','show','caddy-sub','-p','MainPID','--value'))
    require(v>1)
    return v


def ws_install(identity):
    global stage
    stage='JP WS Caddy staging'
    port=identity['path']
    snippet=f"""@t1_ws {{
 host {identity['host']}
 path {port}
}}
handle @t1_ws {{
 reverse_proxy 127.0.0.1:{WS_PORT} {{
  stream_close_delay 24h
 }}
}}
"""
    inc=MAIN.parent/'minos-t1.caddy'
    prev=CONF.read_bytes()
    require(MAIN.read_text().count('import '+str(CONF))==1)
    old=cid()
    put(inc,snippet,0o640,True)
    try:
        put(CONF,b'import /etc/caddy-sub/minos-t1.caddy\n'+prev,0o640,True)
        run('caddy','validate','--config',MAIN,'--adapter','caddyfile')
        require(cid()==old)
        os.kill(old,signal.SIGUSR1)
        time.sleep(1)
        require(cid()==old)
    except Exception:
        put(CONF,prev,0o640,True)
        inc.unlink(missing_ok=True)
        if cid()==old:
            os.kill(old,signal.SIGUSR1)
        raise


EXTRA_NAME='argosbx-t1-extra'
EXTRA_ROOT=Path('/etc')/EXTRA_NAME
EXTRA_LIB=Path('/usr/local/lib')/EXTRA_NAME


def extra_units():
    return {name.replace('argosbx-t1',EXTRA_NAME):body.replace('argosbx-t1',EXTRA_NAME)
            for name,body in unit_files().items()}


def read_extra(meta):
    raw=json.loads((EXTRA_ROOT/'identity.json').read_text())
    require(all(raw[k]==v for k,v in meta.items()))
    run('systemctl','is-active',EXTRA_NAME+'.service')
    run('systemctl','is-active',EXTRA_NAME+'-cert.timer')
    cfg=json.loads((EXTRA_ROOT/'config.json').read_text())
    upstreams={v['tag'][4:]:v for v in cfg['outbounds']}
    require(cfg==server_config(raw,upstreams,extra=True))
    return client_endpoints(raw,extra=True)


def install_extra(meta,upstreams,sync):
    global stage
    stage='verify extra upstreams'
    require(set(upstreams)==set(EXTRA))
    old=json.loads((ROOT/'config.json').read_text())['outbounds']
    require(len({x['username'] for x in [*old,*upstreams.values()]})==len(LABELS+EXTRA))
    for x in upstreams.values():
        if x['server']=='proxy.ipdeep.com':
            require(x.get('domain_resolver')==dict(server='gateway-dns',strategy='ipv4_only'))
        else:
            require(ipaddress.IPv4Address(x['server']).is_global)
        require(x['type']=='socks' and x['version']=='5' and x['username'] and x['password'])
    if EXTRA_ROOT.exists():
        raw=json.loads((EXTRA_ROOT/'identity.json').read_text())
        require(json.loads((EXTRA_ROOT/'config.json').read_text())==server_config(raw,upstreams,True))
        read_extra(meta)
        return {'created':False}
    stage='preflight extra listeners'
    files=extra_units()
    require(not EXTRA_LIB.exists() and not any((UNITS/k).exists() for k in files))
    rules=run('ufw','status').decode()
    require('Status: active' in rules)
    for port in EXTRA_PORTS.values():
        require(str(port) not in rules)
        with socket.socket() as sock:
            sock.bind(('0.0.0.0',port))
    stage='preflight extra TLS'
    cert='/root/ygkkkca/cert.crt'
    run('openssl','x509','-in',cert,'-checkend','86400','-noout')
    require(b'does match' in run('openssl','x509','-in',cert,'-checkhost',meta['at_sni'],'-noout'))
    binary=LIB/'sing-box'
    pair=run(binary,'generate','reality-keypair').decode().strip().splitlines()
    identity=new_identity(meta,[v.split(':',1)[1].strip() for v in pair],extra=True)
    cfg=server_config(identity,upstreams,extra=True)
    stage='extra sing-box check'
    with tempfile.TemporaryDirectory(dir='/run') as tmp:
        test=copy.deepcopy(cfg)
        for i in test['inbounds'][1:]:
            i['tls'].update(certificate_path=cert,key_path='/root/ygkkkca/private.key')
        file=Path(tmp)/'check.json'
        put(file,json.dumps(test))
        run(binary,'check','-c',file)
    stage='extra unit creation'
    opened=[]
    EXTRA_ROOT.mkdir(mode=0o700)
    try:
        EXTRA_LIB.mkdir(mode=0o755)
        EXTRA_LIB.chmod(0o755)
        put(EXTRA_ROOT/'config.json',json.dumps(cfg))
        put(EXTRA_ROOT/'identity.json',json.dumps(identity))
        put(EXTRA_LIB/'sync.py',sync.replace('/run/argosbx-t1','/run/'+EXTRA_NAME),0o755)
        require('/run/argosbx-t1-extra' in (EXTRA_LIB/'sync.py').read_text())
        shutil.copyfile(binary,EXTRA_LIB/'sing-box')
        (EXTRA_LIB/'sing-box').chmod(0o755)
        for name,body in files.items():
            put(UNITS/name,body,0o644)
        run('systemctl','daemon-reload')
        stage='start extra unit'
        run('systemctl','enable','--now',EXTRA_NAME+'.service',EXTRA_NAME+'-cert.timer')
        for _ in range(50):
            try:
                for port in EXTRA_PORTS.values():
                    with socket.create_connection(('127.0.0.1',port),.5):
                        pass
                break
            except OSError:
                time.sleep(.15)
        else:
            raise RuntimeError('startup')
        read_extra(meta)
        stage='extra IPv4 rules'
        for p in EXTRA_PORTS.values():
            result=run('ufw','allow','proto','tcp','from','0.0.0.0/0','to','any','port',str(p),
                       'comment',EXTRA_NAME+'-'+str(p))
            require(b'Skipping' not in result)
            opened.append(p)
        put(EXTRA_ROOT/'opened.json',json.dumps(opened))
        return {'created':True}
    except Exception:
        for p in opened:
            run('ufw','--force','delete','allow','proto','tcp','from','0.0.0.0/0','to','any','port',str(p))
        subprocess.run(['systemctl','disable','--now',EXTRA_NAME+'-cert.timer',EXTRA_NAME+'.service'],capture_output=True)
        for name in files:
            (UNITS/name).unlink(missing_ok=True)
        run('systemctl','daemon-reload')
        shutil.rmtree(EXTRA_ROOT)
        shutil.rmtree(EXTRA_LIB,ignore_errors=True)
        raise


def preserve_existing(old,docs):
    for fmt in FORMATS[:2]:
        before,after=(yaml.safe_load(x[fmt]) for x in (old,docs))
        nodes=before.pop('proxies')
        groups=before.pop('proxy-groups')
        target=after.pop('proxies')
        next_groups=after.pop('proxy-groups')
        require(len(nodes) in (len(LABELS)*6,len(LABELS+EXTRA)*6))
        require(nodes==target[:len(nodes)] and before==after)
        require(groups[1:]==next_groups[1:len(groups)])
        selector=copy.deepcopy(next_groups[0])
        selector['proxies']=selector['proxies'][:len(groups)-1]
        require(selector==groups[0])
    require(base64.b64decode(docs[FORMATS[2]]).splitlines()[:len(nodes)]==
            base64.b64decode(old[FORMATS[2]]).splitlines())


def endpoints(meta):
    raw=json.loads((ROOT/'identity.json').read_text())
    require(all(raw[k]==v for k,v in meta.items()))
    run('systemctl','is-active',UNIT)
    routes=client_endpoints(raw)
    if meta['side']=='us':
        _,ws,_=sources(meta)
        for k in LABELS:
            routes[k]['WS']=ws[k]
    if EXTRA_ROOT.exists():
        routes.update(read_extra(meta))
    return routes


def install(meta,upstreams,sync):
    global stage
    if (ROOT/'identity.json').exists():
        identity=json.loads((ROOT/'identity.json').read_text())
        require(json.loads((ROOT/'config.json').read_text())==server_config(identity,upstreams))
        return {'endpoints':endpoints(meta),'created':False}
    preflight(meta)
    pair=run(BIN,'generate','reality-keypair').decode().strip().splitlines()
    identity=new_identity(meta,[v.split(':',1)[1].strip() for v in pair])
    cfg=server_config(identity,upstreams)
    stage='sing-box pre-check'
    with tempfile.TemporaryDirectory(dir='/run') as tmp:
        test=copy.deepcopy(cfg)
        tls=test['inbounds'][1]['tls']
        tls.update(certificate_path='/root/ygkkkca/cert.crt',key_path='/root/ygkkkca/private.key')
        tmpcfg=Path(tmp)/'test.json'
        put(tmpcfg,json.dumps(test))
        run(BIN,'check','-c',tmpcfg)
    stage='relay install'
    ROOT.mkdir(mode=0o700)
    LIB.mkdir(mode=0o755)
    LIB.chmod(0o755)
    opened=[]
    try:
        put(ROOT/'config.json',json.dumps(cfg))
        put(ROOT/'identity.json',json.dumps(identity))
        put(LIB/'sync.py',sync,0o755)
        shutil.copyfile(BIN, LIB/'sing-box')
        (LIB/'sing-box').chmod(0o755)
        for name,body in unit_files().items():
            put(UNITS/name,body,0o644)
        run('systemctl','daemon-reload')
        stage='private relay startup'
        run('systemctl','enable','--now',UNIT,'argosbx-t1-cert.timer')
        for _ in range(40):
            try:
                for item in cfg['inbounds']:
                    with socket.create_connection(('127.0.0.1',item['listen_port']),.4):
                        pass
                break
            except OSError:
                time.sleep(.15)
        else:
            raise RuntimeError('listeners')
        stage='validate relay identity'
        out=endpoints(meta)
        stage='IPv4 relay firewall'
        for p in [REAL_PORT,AT_PORT]:
            result=run('ufw','allow','proto','tcp','from','0.0.0.0/0','to','any','port',str(p),
                       'comment','argosbx-t1-'+str(p))
            if b'Skipping' not in result:
                opened.append(p)
        put(ROOT/'opened.json',json.dumps(opened))
        if meta['side']=='jp':
            ws_install(identity)
        return {'endpoints':out,'created':True}
    except Exception:
        for p in opened:
            subprocess.run(['ufw','--force','delete','allow','proto','tcp','from','0.0.0.0/0','to','any','port',str(p)],capture_output=True)
        subprocess.run(['systemctl','disable','--now','argosbx-t1-cert.timer',UNIT],capture_output=True)
        for name in unit_files():
            (UNITS/name).unlink(missing_ok=True)
        run('systemctl','daemon-reload')
        shutil.rmtree(ROOT)
        shutil.rmtree(LIB)
        raise


FORMATS=('clash.yaml','stash.yaml','shadowrocket.txt')


def read_docs(root):
    require(root.is_dir() and not root.is_symlink())
    require({p.name for p in root.iterdir()}==set(FORMATS))
    require(all(not (root/n).is_symlink() and (root/n).is_file() for n in FORMATS))
    return {n:(root/n).read_text() for n in FORMATS}


def hash_docs(docs):
    return {k:hashlib.sha256(v.encode()).hexdigest() for k,v in docs.items()}


def exchange(a,b):
    import ctypes
    libc=ctypes.CDLL(None,use_errno=True)
    require(a.is_dir() and b.is_dir() and not a.is_symlink() and not b.is_symlink())
    if libc.renameat2(-100,os.fsencode(a),-100,os.fsencode(b),2):
        raise OSError(ctypes.get_errno(),'atomic directory exchange failed')


def local_verify(entry,docs):
    for ua,name in [('Clash/1.0.21',FORMATS[0]), ('Stash/3.6',FORMATS[1]), ('Shadowrocket',FORMATS[2])]:
        data=run('curl','--noproxy','*','--resolve',entry['host']+':8443:127.0.0.1',
                 '--max-time','6','-fsS','-A',ua,'--config','-',
                 data=('url = "https://'+entry['host']+':8443/minos/'+entry['token']+'"\n').encode())
        require(data==docs[name].encode())


def switch_snapshot(stage_dir, entry, docs, marker, new_marker):
    old_marker=marker.read_bytes() if marker.exists() else None
    before=cid()
    exchange(stage_dir,COL)
    try:
        local_verify(entry,docs)
        require(cid()==before)
        if new_marker is None:
            marker.unlink()
        else:
            put(marker,json.dumps(new_marker))
    except Exception:
        exchange(stage_dir,COL)
        if old_marker is None:
            marker.unlink(missing_ok=True)
        else:
            put(marker,old_marker)
        raise


def finish_collection(entry, verified=None):
    """Reconcile a torn exchange under both publication locks, using only file hashes."""
    import re
    journal = ROOT/'collection.pending.json'
    marker = ROOT/'live.json'
    if not os.path.lexists(journal):
        return False
    require(not journal.is_symlink() and not marker.is_symlink())
    tx = json.loads(journal.read_bytes())
    require(re.fullmatch(r'\.publish-[0-9a-f]{24}', tx['stage']))
    dest = ROOT/tx['stage']
    require(not dest.is_symlink() and dest.resolve() != COL.resolve())
    for hashes in (tx['old'], tx['new']):
        require(set(hashes) == set(FORMATS))
        require(all(re.fullmatch('[0-9a-f]{64}', h) for h in hashes.values()))
    require(tx['old'] != tx['new'])
    docs = read_docs(COL)
    active = hash_docs(docs)
    require(active in (tx['old'], tx['new']))
    other = tx['new'] if active == tx['old'] else tx['old']
    files = list(dest.iterdir()) if dest.exists() else []
    for f in files:
        require(f.name in FORMATS and not f.is_symlink() and f.is_file())
        require(hashlib.sha256(f.read_bytes()).hexdigest() == other[f.name])
    if marker.exists():
        require(json.loads(marker.read_bytes())['active'] in (tx['old'], tx['new']))
    # No cleanup until the original URL has served the current three formats.
    if active != verified:
        local_verify(entry, docs)
    if active == tx['new'] or marker.exists():
        put(marker, json.dumps({'active': active}))
    for f in files:
        f.unlink()
    if dest.exists():
        dest.rmdir()
    journal.unlink()
    return True


def publish_collection(entry, old, docs):
    marker = ROOT/'live.json'
    journal = ROOT/'collection.pending.json'
    require(not os.path.lexists(journal) and not marker.is_symlink())
    dest = ROOT/('.publish-' + secrets.token_hex(12))
    require(not os.path.lexists(dest))
    tx = {'stage': dest.name, 'old': hash_docs(old), 'new': hash_docs(docs)}
    put(journal, json.dumps(tx))
    verified = None
    try:
        dest.mkdir(mode=0o700)
        os.chown(dest, 0, grp.getgrnam('caddy-sub').gr_gid)
        dest.chmod(0o750)
        for name in FORMATS:
            put(dest/name, docs[name], 0o640, True)
        require(read_docs(dest) == docs and read_docs(COL) == old)
        switch_snapshot(dest, entry, docs, marker, {'active': tx['new']})
        verified = tx['new']
    finally:
        # A failed reverse exchange, unexpected file or unavailable service
        # leaves the transaction for the next locked recovery attempt.
        finish_collection(entry, verified)


def publish(req):
    global stage
    stage='preflight original collection'
    meta=req['meta']
    _,ws,entry=sources(meta)
    recovered = finish_collection(entry)
    if req['action'] == 'recover':
        return {'recovered': recovered}
    old=read_docs(COL)
    local_verify(entry,old)
    marker=ROOT/'live.json'
    entries=req['entries']
    require(endpoints(meta)==entries['us'])
    require(hashlib.sha256(json.dumps(entries,sort_keys=True).encode()).hexdigest()==req['proof']['hash'])
    if not marker.exists():
        for name in FORMATS[:2]:
            raw=yaml.safe_load(old[name])
            require(len(raw['proxies'])==8)
            for k,node in zip(LABELS,raw['proxies']):
                require(node==dict(ws[k],name='Minos-'+k.upper()))
    else:
        require(hash_docs(old)==json.loads(marker.read_text())['active'])
    base={name:yaml.safe_load(old[name]) for name in FORMATS[:2]}
    docs=render(base,entries,req['proof']['locations'],req['controls'])
    require(hash_docs(docs)==req['expected'])
    if marker.exists() and collection_labels(entries)==LABELS+EXTRA:
        preserve_existing(old,docs)
    if docs==old:
        return {'updated':False}
    stage='atomic collection publication'
    publish_collection(entry,old,docs)
    return {'updated':True,'nodes':6*len(entries['us']),'groups':1+len(entries['us']),'interval':1800}


def execute(req):
    global stage
    os.umask(0o077)
    meta,action=req['meta'],req['action']
    require(meta['side'] in SIDES)
    with open('/etc/argosbx-fleet/agent.lock','a') as f, open(MAIN.parent/'.subscription-deploy.lock','a') as g:
        for lock in (f,g):
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if action in ('publish','recover'):
            return publish(req)
        if action=='install-extra':
            return install_extra(meta,req['upstreams'],req['sync'])
        if action=='sources':
            return {'upstreams':sources(meta)[0]}
        if action=='install':
            return install(meta,req['upstreams'],req['sync'])
        if action=='read':
            return {'endpoints':endpoints(meta)}
        raise ValueError()


if __name__=='__main__':
    try:
        print(json.dumps(execute(request)))
    except Exception as exc:
        print(json.dumps({'error':stage+' '+type(exc).__name__}))

"""Pin the seven input bodies for one isolated, network-free Sub-Store render."""
import base64
from concurrent.futures import ThreadPoolExecutor
import copy
import hashlib
import json
import os
from pathlib import Path
import pwd
import secrets
import socket
import subprocess
import sys
import tempfile
import time

import seven_lkg
import upstream_health as upstream
from storage import save

COL = 'external-seven'
POLICY = COL + '-shadowrocket-config'
SOURCES = {COL + '-' + code for code in ('hk','jp','us','sg','kr','tw','t26')}
CACHE_LIFE = 10 * 3600  # Plus at most two hours of remaining publication lifetime.
BUNDLE = '/opt/sub-store/sub-store.bundle.js'
NODE = '/opt/sub-store/node'


def identity(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(',',':')).encode()).hexdigest()


def projection(db):
    cols = [x for x in db['collections'] if x['name']==COL]
    if len(cols)!=1 or set(cols[0]['subscriptions'])!=SOURCES or len(cols[0]['subscriptions'])!=len(SOURCES):
        raise ValueError('unexpected frozen source membership')
    subs = [s for s in db['subs'] if s['name'] in SOURCES]
    names = {COL+'-'+f for f in ('clash','stash','shadowrocket-config')}
    files = [f for f in db['files'] if f['name'] in names]
    if (len(files)!=len(names) or {f['name'] for f in files}!=names or len(subs)!=len(SOURCES)
            or {s['name'] for s in subs}!=SOURCES or any(s['source']!='remote' for s in subs)):
        raise ValueError('incomplete frozen inputs')
    tokens = [{'type':t, 'name':n, 'token':seven_lkg.share_token(db,n,t)}
              for n,t in [(COL,'col'),(POLICY,'file')]]
    return {'schemaVersion':1,'subs':subs,'files':files,'collections':cols,'tokens':tokens,
            'settings':{},'rules':[],'modules':[],'artifacts':[],'archives':[]}


def choose(result, raw, prior, source_id, now):
    if result['passed']:
        if upstream.check_body(raw)!=result['nodes']:
            raise ValueError('invalid new input')
        return dict(source_id=source_id, at=now, text=raw.decode('utf-8-sig'), nodes=result['nodes'])
    # Authorization errors and malformed bodies are never cache hits.
    if not (result.get('http_status') in (404,408,429,500,502,503,504)
            or result.get('error_type') in ('TimeoutError','ConnectionError','URLError')):
        raise ValueError('source rejected')
    if not prior or prior['source_id']!=source_id or not 0 <= now-prior['at'] < CACHE_LIFE:
        raise ValueError('no eligible input')
    if upstream.check_body(prior['text'].encode())!=prior['nodes']:
        raise ValueError('invalid cached input')
    return prior


def recent_input(root, source, row, now):
    # The private monitor and the renderer are separate users. Bind the bytes
    # to a successful check of the exact URL and UA, never to object mtime.
    if not row.get('passed') or 'last_attempt' not in row or not 0 <= now-row['last_attempt'] <= upstream.INTERVAL:
        return None
    path = root/('input-'+source['name']+'.json')
    try:
        with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as stream:
            info=os.fstat(stream.fileno())
            if info.st_mode & 0o077 or info.st_size > 2*upstream.MAX_BODY:
                return None
            data=json.loads(stream.read(2*upstream.MAX_BODY))
        if data['identity']!=upstream.input_id(source) or data['at']!=row['last_attempt']:
            return None
        raw=base64.b64decode(data['body'],validate=True)
        if hashlib.sha256(raw).hexdigest()==row.get('content_sha256'):
            return raw
    except (OSError,ValueError,KeyError,TypeError):
        pass
    return None


def freeze(database, cache_file, batch, log):
    doc = projection(database)
    key = identity(doc)
    doc = copy.deepcopy(doc)
    sources = {x['name']:x for x in upstream.source_rows(database,'us') if x['name'] in SOURCES}
    now = int(time.time())
    if cache_file.is_symlink() or (cache_file.exists() and (cache_file.stat().st_mode & 0o077
                                    or cache_file.stat().st_uid!=os.geteuid())):
        raise ValueError('unsafe private inputs')
    previous = json.loads(cache_file.read_bytes()) if cache_file.exists() else {}
    root = upstream.STATE_DIR
    try:
        health = upstream.previous_rows(upstream.read_state(root/'us.json'))
    except (ValueError,OSError):
        health = {}
    def read(sub):
        name = sub['name']
        src = sources[name]
        last = health.get(name,{})
        checked = recent_input(root,src,last,now)
        if checked is not None:
            row,captured,stamp,basis = last,[checked],last['last_attempt'],'health-probe'
        else:
            captured,stamp,basis = [],now,'download'
            row = upstream._attempt(src, timeout=14, capture=captured)
            if not row['passed'] and row.get('error_type') in ('TimeoutError','ConnectionError','URLError'):
                row = upstream._attempt(src, timeout=18, capture=captured)
        try:
            data = choose(row, captured[0] if captured else None, previous.get(name), identity(sub), stamp)
        except Exception:
            log('seven-input', batch=batch, source=name, level='warning', basis='unavailable',
                http_status=row.get('http_status'), error=row.get('error_type'))
            raise
        log('seven-input', batch=batch, source=name, level='info' if row['passed'] else 'warning',
            basis=basis if row['passed'] else 'verified-cache', http_status=row.get('http_status'),
            nodes=data['nodes'], last_success=data['at'], age_seconds=now-data['at'])
        data = dict(data, cached=not row['passed'])
        sub.update(source='local',url='',content=data['text'])
        return name,data
    with ThreadPoolExecutor(max_workers=4) as pool:
        inputs = dict(pool.map(read,doc['subs']))
    return doc,inputs,key


def unchanged(state, key):
    if identity(projection(json.loads(Path(state).read_bytes()))) != key:
        raise ValueError('seven authorization or inputs changed during render')


def render(doc):
    """Use a separate PID and network namespace. No writes to the live backend."""
    with tempfile.TemporaryDirectory(prefix='fleet-render-',dir='/run') as temp:
        cmd=['unshare','--net','--pid','--fork','--kill-child',sys.executable,'-B',
             str(Path(__file__).resolve()),temp]
        p=subprocess.run(cmd,input=json.dumps(doc).encode(),stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL,timeout=70,cwd='/',env={'PATH':'/usr/sbin:/usr/bin:/bin'})
        if p.returncode:
            raise ValueError('isolated render failed step '+str(p.returncode))
        result=json.loads(p.stdout)
    if set(result)!=set(seven_lkg.VARIANTS):
        raise ValueError('incomplete frozen render')
    return {k:(base64.b64decode(v[0],validate=True),v[1]) for k,v in result.items()}


def _worker(directory):
    import bestcf_refresh as seven
    # The caller creates the private namespace. Refuse a standalone host invocation.
    if os.getpid()!=1 or {name for _,name in socket.if_nameindex()}!={'lo'}:
        return 10
    subprocess.run(['ip','link','set','lo','up'],check=True)
    uid=pwd.getpwnam('nobody')
    os.chown(directory,uid.pw_uid,uid.pw_gid)
    os.setgroups([])
    os.setgid(uid.pw_gid)
    os.setuid(uid.pw_uid)
    os.umask(0o077)
    doc=json.load(sys.stdin)
    save(directory/'sub-store.json',doc)
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0))
        port=sock.getsockname()[1]
    origin='http://127.0.0.1:'+str(port)
    env={'PATH':'/usr/bin:/bin','HOME':str(directory),'SUB_STORE_BACKEND_API_HOST':'127.0.0.1',
         'SUB_STORE_BACKEND_API_PORT':str(port),'SUB_STORE_BACKEND_MERGE':'true',
         'SUB_STORE_FRONTEND_BACKEND_PATH':'/'+secrets.token_hex(20),'SUB_STORE_DATA_BASE_PATH':str(directory)}
    opts=dict(cwd=directory,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    proc=subprocess.Popen([NODE,'--max-old-space-size=192',BUNDLE],**opts)
    try:
        for _ in range(220):
            if proc.poll() is not None:
                return 11
            try:
                with socket.create_connection(('127.0.0.1',port),.2):
                    break
            except OSError:
                time.sleep(.08)
        else:
            return 12
        result={}
        for i,(kind,(path,_,target,ua)) in enumerate(seven_lkg.VARIANTS.items()):
            token=seven_lkg.share_token(doc,POLICY,'file') if path==seven_lkg.POLICY else seven.token_for_collection(doc)
            headers={}
            try:
                data=seven.fetch(token,target=target,agent=ua,base=origin+path,headers_out=headers)
                if not 0<len(data)<=seven.MAX_BODY:
                    return 30+i
            except Exception:
                return 20+i
            result[kind]=[base64.b64encode(data).decode(),headers]
        print(json.dumps(result))
        return 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


if __name__=='__main__':
    raise SystemExit(_worker(Path(sys.argv[1])))

"""Appended to minos.py via SSH stdin. Never prints credentials."""
import fcntl
import grp
import hashlib
import shutil
import signal
import socket
import tempfile
import time

BASE = Path('/etc/argosbx-minos')
WEB = Path('/etc/caddy-sub/minos')
CONF = WEB.parent / 'argosbx.caddy'
MAIN = WEB.parent / 'Caddyfile'
BIN = Path('/root/agsbx/sing-box')
IMPORT = 'import /etc/caddy-sub/minos/*.caddy\n'
stage = 'preflight'


def run(*args, data=None, timeout=15):
    return subprocess.run(args, input=data, check=True, capture_output=True, timeout=timeout).stdout


def atomic(path, content, web=False):
    f = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    try:
        with f:
            f.write(content.encode())
            if web:
                os.fchown(f.fileno(), 0, grp.getgrnam('caddy-sub').gr_gid)
                os.fchmod(f.fileno(), 0o640)
        os.replace(f.name, path)
    finally:
        Path(f.name).unlink(missing_ok=True)


def webdir(p):
    p.mkdir(exist_ok=True)
    os.chown(p, 0, grp.getgrnam('caddy-sub').gr_gid)
    p.chmod(0o750)


def unit(key, binary):
    return f"""[Unit]
Description=Minos fixed exit {key}
After=network-online.target
[Service]
DynamicUser=yes
LoadCredential=config.json:{BASE}/{key}/config.json
ExecStart={binary} run -c %d/config.json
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
"""


def pid():
    v = int(run('systemctl', 'show', 'caddy-sub', '-p', 'MainPID', '--value'))
    if v <= 1:
        raise RuntimeError()
    return v


def reload(expected):
    run('caddy', 'validate', '--config', MAIN, '--adapter', 'caddyfile')
    if pid() != expected:
        raise RuntimeError()
    os.kill(expected, signal.SIGUSR1)


def download(r, ua, suffix=''):
    return run('curl', '-fsS', '--noproxy', '*', '--max-time', '4',
               '--resolve', r['host'] + ':8443:127.0.0.1', '-A', ua, '--config', '-',
               data=('url = "' + link(r) + suffix + '"\n').encode())


def verify(r, present=True, expected=None):
    expected = files(r) if expected is None else expected
    for _ in range(20):
        time.sleep(.25)
        try:
            ok = download(r, 'FlClash') == expected['clash.yaml'].encode()
        except subprocess.CalledProcessError as e:
            if not present and e.returncode == 22:
                return
            continue
        if present and ok:
            for ua, name, suffix in [('Stash/3', 'stash.yaml', ''), ('Shadowrocket/2', 'shadowrocket.txt', ''),
                                     ('Stash', 'clash.yaml', '?format=clash')]:
                if download(r, ua, suffix) != expected[name].encode():
                    raise RuntimeError()
            return
    raise RuntimeError()


def available():
    reserved = {json.loads(p.read_text())['port'] for p in BASE.glob('*/route.json')}
    for port in range(19386, 19986):
        if port in reserved:
            continue
        with socket.socket() as sock:
            try:
                sock.bind(('127.0.0.1', port))
                return port
            except OSError:
                pass
    raise RuntimeError()


def install_unit(r, socks, service):
    global stage
    validate_gateway(socks)
    root = BASE / r['key']
    root.mkdir(mode=0o700)
    atomic(root / 'route.json', json.dumps(r))
    atomic(root / 'config.json', json.dumps(inbound(r, socks)))
    stage = 'sing-box check'
    run(BIN, 'check', '-c', root / 'config.json')
    lib = Path('/usr/local/lib/argosbx-minos')
    lib.mkdir(mode=0o755, exist_ok=True)
    lib.chmod(0o755)
    digest = hashlib.file_digest(BIN.open('rb'), 'sha256').hexdigest()
    dest = lib / ('sing-box-' + digest)
    if not dest.exists():
        shutil.copyfile(BIN, dest)
        dest.chmod(0o755)
    if hashlib.file_digest(dest.open('rb'), 'sha256').hexdigest() != digest:
        raise RuntimeError()
    stage = 'loopback service'
    atomic(service, unit(r['key'], dest))
    service.chmod(0o644)
    run('systemctl', 'daemon-reload')
    run('systemctl', 'enable', '--now', service.name)
    for _ in range(50):
        time.sleep(.1)
        try:
            with socket.create_connection(('127.0.0.1', r['port']), .4):
                run('systemctl', 'is-active', service.name)
                return
        except OSError:
            continue
    raise RuntimeError()


def cleanup(root, public, service):
    if service.exists():
        run('systemctl', 'disable', '--now', service.name)
        service.unlink()
        run('systemctl', 'daemon-reload')
    for folder in [root, public]:
        if folder.exists():
            shutil.rmtree(folder)


def validate_gateway(socks):
    host = socks['server']
    if host != 'proxy.ipdeep.com':
        return
    answers = socket.getaddrinfo(host, socks['server_port'], socket.AF_INET, socket.SOCK_STREAM)
    if not answers or not all(ipaddress.ip_address(x[4][0]).is_global and
                              not ipaddress.ip_address(x[4][0]).is_multicast for x in answers):
        raise ValueError('invalid gateway answer')


def batch(req):
    global stage
    original = CONF.read_text()
    if MAIN.read_text().count('import ' + str(CONF)) != 1:
        raise ValueError()
    rows = req['rows']
    pairs = batch_labels(','.join(x['label'] + '=' + x['key'] for x in rows))
    if pairs != [(x['label'], x['key']) for x in rows]:
        raise ValueError()
    old_pid = pid()
    webdir(WEB)
    routes = {}
    previous = {}
    created = []
    changed = False
    active = {p.parent.name: json.loads(p.read_text()) for p in BASE.glob('*/route.json')}
    for row in rows:
        label, key = row['label'], row['key']
        stage = 'ownership and upstream check ' + label
        validate_gateway(row['socks'])
        if any(other != key and (other == label or x.get('label') == label)
               for other, x in active.items()):
            raise ValueError()
        if key in active:
            r = active[key]
            if r.get('collection_only'):
                stage = 'individual subscription retired for ' + label
                raise ValueError()
            if (r['key'] != key or r.get('label', label) != label or r['host'] != req['host']
                    or r['address'] != req['address']):
                raise ValueError()
            current = json.loads((BASE / key / 'config.json').read_text())
            if current != inbound(r, row['socks']):
                raise ValueError()
            run('systemctl', 'is-active', 'argosbx-minos-' + key + '.service')
        elif label != key or any(path.exists() for path in (
                BASE / key, WEB / key, WEB / (key + '.caddy'),
                Path('/etc/systemd/system') / ('argosbx-minos-' + key + '.service'))):
            raise ValueError()

    def replace(path, content, web):
        if path.exists():
            old = path.read_text()
            if old == content:
                return
            previous[path] = (old, web)
        else:
            previous[path] = (None, web)
        atomic(path, content, web)

    try:
        for row in rows:
            label, key = row['label'], row['key']
            if key in active:
                r = dict(active[key], label=label)
                replace(BASE / key / 'route.json', json.dumps(r), False)
            else:
                r = new_route(key, req['host'], req['address'], available())
                service = Path('/etc/systemd/system') / ('argosbx-minos-' + key + '.service')
                created.append((BASE / key, WEB / key, service))
                install_unit(r, row['socks'], service)
            routes[label] = r
        stage = 'batch profiles'
        for r in routes.values():
            key = r['key']
            webdir(WEB / key)
            for name, content in files(r).items():
                replace(WEB / key / name, content, True)
            replace(WEB / (key + '.caddy'), snippet(r), True)
        if IMPORT not in original:
            replace(CONF, IMPORT + original, True)
        if any(web for _, web in previous.values()):
            stage = 'batch Caddy validation'
            run('caddy', 'validate', '--config', MAIN, '--adapter', 'caddyfile')
            changed = True
            reload(old_pid)
        for label, r in routes.items():
            stage = 'batch local TLS ' + label
            verify(r)
        if pid() != old_pid:
            raise RuntimeError()
    except Exception:
        for path, (old, web) in reversed(list(previous.items())):
            if old is None:
                path.unlink(missing_ok=True)
            else:
                atomic(path, old, web)
        if changed:
            reload(old_pid)
        for item in reversed(created):
            cleanup(*item)
        raise
    return {'links': {k: link(r) for k, r in routes.items()}, 'count': len(routes),
            'new': len(created), 'caddy_pid_unchanged': True, 'reloaded': changed}


def active_collection(key, routes):
    marker = Path('/etc/argosbx-t1/live.json')
    if key != 't1-all' or not marker.exists():
        return collection_files(routes)
    expected = json.loads(marker.read_text())['active']
    require_names = {'clash.yaml','stash.yaml','shadowrocket.txt'}
    if set(expected) != require_names:
        raise ValueError('invalid snapshot files')
    docs = {name:(WEB / ('collection_'+key) / name).read_text() for name in require_names}
    if any(hashlib.sha256(body.encode()).hexdigest() != expected[name] for name,body in docs.items()):
        raise ValueError('snapshot changed')
    return docs


def publish_collection(req):
    global stage
    stage = 'collection preflight'
    key = check_id(req['key'])
    pairs = batch_labels(req['ids'])
    routes = []
    for label, route_key in pairs:
        r = json.loads((BASE / route_key / 'route.json').read_text())
        if (r['key'] != route_key or r.get('label', route_key) != label
                or r['host'] != req['host'] or r['address'] != req['address']):
            raise ValueError('member mismatch')
        run('systemctl', 'is-active', 'argosbx-minos-' + route_key + '.service')
        routes.append(r)
    docs = active_collection(key, routes)
    metadata = BASE / ('collection-' + key + '.json')
    public = WEB / ('collection_' + key)
    inc = WEB / ('collection_' + key + '.caddy')
    members = [[r['key'], title(r), r['uid']] for r in routes]
    old_pid = pid()
    if metadata.exists():
        entry = json.loads(metadata.read_text())
        if entry['members'] != members or entry['host'] != req['host']:
            raise ValueError('existing membership differs')
        verify(entry, expected=docs)
    else:
        if public.exists() or inc.exists() or IMPORT not in CONF.read_text():
            raise ValueError('collection path or import conflict')
        entry = dict(key=key, host=req['host'], members=members, token=secrets.token_urlsafe(32))
        stage = 'collection publication'
        changed = False
        try:
            webdir(public)
            for name, content in docs.items():
                atomic(public / name, content, True)
            atomic(metadata, json.dumps(entry))
            atomic(inc, subscription_snippet(entry, public.name), True)
            run('caddy', 'validate', '--config', MAIN, '--adapter', 'caddyfile')
            changed = True
            reload(old_pid)
            stage = 'collection TLS verification'
            verify(entry, expected=docs)
            if pid() != old_pid:
                raise RuntimeError()
        except Exception:
            inc.unlink(missing_ok=True)
            if changed:
                reload(old_pid)
            metadata.unlink(missing_ok=True)
            for name in docs:
                (public / name).unlink(missing_ok=True)
            if public.exists():
                public.rmdir()
            raise
    return {'link': link(entry), 'name': title(entry), 'nodes': len(routes), 'formats': len(docs)}


def check_gone(r):
    for _ in range(15):
        status = run('curl', '-sS', '--noproxy', '*', '--max-time', '4', '-o', '/dev/null',
                     '-w', '%{http_code}', '--resolve', r['host'] + ':8443:127.0.0.1',
                     '--config', '-', data=('url = "' + link(r) + '"\n').encode())
        if status in (b'404', b'410'):
            return
        time.sleep(.2)
    raise RuntimeError('old download still active')


def collection_only(req):
    """Retire the individual downloads, leaving the existing WS inbounds intact."""
    global stage
    stage = 'validate collection before revocation'
    key = check_id(req['key'])
    entry = json.loads((BASE / ('collection-' + key + '.json')).read_text())
    if entry['key'] != key or entry['host'] != req['host']:
        raise ValueError('collection mismatch')
    routes = []
    updates = {}
    for member, name, uid in entry['members']:
        member = check_id(member)
        path = BASE / member / 'route.json'
        inc = WEB / (member + '.caddy')
        r = json.loads(path.read_text())
        if (r['key'] != member or r['uid'] != uid or title(r) != name or
                r['host'] != entry['host'] or r['address'] != req['address'] or
                inc.read_text() != snippet(r)):
            raise ValueError('stale member')
        run('systemctl', 'is-active', 'argosbx-minos-' + member + '.service')
        routes.append(r)
        if r.get('collection_only'):
            continue
        restricted = dict(r, collection_only=True)
        del restricted['token']
        updates[path] = (path.read_text(), json.dumps(restricted), False)
        updates[inc] = (inc.read_text(), snippet(restricted), True)
        for filename, content in files(r).items():
            file = WEB / member / filename
            if file.read_text() != content:
                raise ValueError('unmanaged profile')
            updates[file] = (content, None, True)
    docs = active_collection(key, routes)
    verify(entry, expected=docs)
    before = pid()
    if updates:
        stage = 'retire individual download routes'
        changed = False
        try:
            for path, (_, new, web) in updates.items():
                if new is None:
                    path.unlink()
                else:
                    atomic(path, new, web)
            run('caddy', 'validate', '--config', MAIN, '--adapter', 'caddyfile')
            changed = True
            reload(before)
            stage = 'verify aggregate and retired URLs'
            for r in routes:
                if not r.get('collection_only'):
                    check_gone(r)
            verify(entry, expected=docs)
            if pid() != before:
                raise RuntimeError()
        except Exception:
            for path, (old, _, web) in updates.items():
                atomic(path, old, web)
            if changed:
                reload(before)
            raise
    return {'retired': sum(not r.get('collection_only') for r in routes),
            'nodes': len(routes), 'collection': title(entry), 'reloaded': bool(updates)}


def apply(req):
    global stage
    os.umask(0o077)
    BASE.mkdir(mode=0o700, exist_ok=True)
    if req['action'] == 'collection-only':
        return collection_only(req)
    if req['action'] == 'collection':
        return publish_collection(req)
    if req['action'] == 'batch':
        return batch(req)
    if req['action'] == 'list':
        return {'routes': [p.parent.name for p in sorted(BASE.glob('*/route.json'))]}
    key = check_id(req['key'])
    root, public = BASE / key, WEB / key
    service = Path('/etc/systemd/system') / ('argosbx-minos-' + key + '.service')
    inc = WEB / (key + '.caddy')
    if req['action'] in ('link', 'remove'):
        r = json.loads((root / 'route.json').read_text())
        if req['action'] == 'link':
            if r.get('collection_only'):
                stage = 'individual subscription retired'
                raise ValueError()
            verify(r)
            return {'link': link(r), 'name': title(r)}
    else:
        if any(p.exists() for p in (service, root, public, inc)):
            raise ValueError()
        r = new_route(key, req['host'], req['address'], available())
    original = CONF.read_text()
    if MAIN.read_text().count('import ' + str(CONF)) != 1:
        raise RuntimeError()
    old_pid = pid()
    webdir(WEB)
    adding = req['action'] == 'add'
    saved = None if adding else inc.read_text()
    changed = False
    try:
        if adding:
            install_unit(r, req['socks'], service)
            stage = 'profiles'
            webdir(public)
            for name, content in files(r).items():
                atomic(public / name, content, True)
            atomic(inc, snippet(r), True)
            if IMPORT not in original:
                atomic(CONF, IMPORT + original, True)
        else:
            inc.unlink()
        stage = 'Caddy validation'
        run('caddy', 'validate', '--config', MAIN, '--adapter', 'caddyfile')
        stage = 'Caddy live reload'
        changed = True
        reload(old_pid)
        stage = 'local TLS download'
        if not r.get('collection_only'):
            verify(r, adding)
        elif inc.exists():
            raise RuntimeError()
        if pid() != old_pid:
            raise RuntimeError()
    except Exception:
        if adding:
            inc.unlink(missing_ok=True)
        else:
            atomic(inc, saved, True)
        if CONF.read_text() != original:
            atomic(CONF, original, True)
        if changed:
            reload(old_pid)
        if adding:
            cleanup(root, public, service)
        raise
    if not adding:
        cleanup(root, public, service)
        return {'removed': key}
    return {'link': link(r), 'name': title(r), 'caddy_pid_unchanged': True, 'formats': 3}


def remote(req):
    with open('/etc/argosbx-fleet/agent.lock', 'a') as lock, open(WEB.parent / '.subscription-deploy.lock', 'a') as sub:
        for f in (lock, sub):
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return apply(req)


if __name__ == '__main__':
    try:
        print(json.dumps(remote(request)))
    except Exception as e:
        print(json.dumps({'error': stage + ' (' + type(e).__name__ + ')'}))

"""Mac coordinator only. Mirror authenticated ciphertext, never the decryption key."""
import datetime as dt
import hashlib
import io
import sys
import shlex
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

import fleet
import fleetctl
import lease
import storage
import standby_bundle

COLLECT = """
from pathlib import Path
import tarfile,sys
paths=set()
for glob in ('root/agsbx/*.json','root/agsbx/*.key','root/agsbx/*.crt','root/agsbx/*.yaml',
             'root/agsbx/sbargotoken.log','root/argo-migration/cf-tunnel.token',
             'root/.ssh/authorized_keys','etc/ssh/sshd_config','etc/ssh/sshd_config.d/*.conf',
             'etc/argosbx-six-regions','etc/argosbx-t26-standard',
             'etc/argosbx*/**/*','etc/caddy-sub/**/*','var/lib/argosbx-ha/authority.json',
             'var/lib/argosbx-ha/s5-*.revoked','var/lib/argosbx-ha/s5-*.hold',
             'etc/sysctl.d/*argo*.conf'):
    paths.update(Path('/').glob(glob))
for name in ['argo','xr','sb','argosbx-*','fleet-ha-*','fleet-relay-health','apt-daily','logrotate','dpkg-db-backup','caddy-sub','sub-store']:
    for ext in ['.timer','.timer.d/*.conf','.service','.service.d/*.conf']:
        paths.update(Path('/etc/systemd/system').glob(name+ext))
with tarfile.open(fileobj=sys.stdout.buffer,mode='w|gz') as tar:
    for p in sorted(paths):
        if p.is_file() and not p.is_symlink() and p.resolve()==p:
            if p.stat().st_size>8*1024*1024:raise ValueError('oversized config')
            tar.add(p,arcname='remote/'+str(p).lstrip('/'),recursive=False)
"""
MIRROR = """
from pathlib import Path
import sys,hashlib,tempfile,os,re
root=Path('/var/backups/fleet-managed')
root.mkdir(mode=0o700,exist_ok=True)
assert not root.is_symlink() and not root.stat().st_mode & 0o077
data=sys.stdin.buffer.read()
assert hashlib.sha256(data).hexdigest()==digest
with tempfile.NamedTemporaryFile(dir=root,delete=False) as f:
    f.write(data);f.flush();os.fsync(f.fileno())
if globals().get('repair'):
    try:
        os.link(f.name,root/name)
    finally:
        os.unlink(f.name)
else:
    os.replace(f.name,root/name)
assert hashlib.sha256((root/name).read_bytes()).hexdigest()==digest
for p in root.glob('managed-*.enc'):
    if p.name in retire and p.is_file() and not p.is_symlink():p.unlink()
"""
PATTERN = re.compile(r'managed-(\d{8})-(\d{6})-[a-f0-9]{8}\.enc')


def keep_names(names):
    keep, days, weeks = set(), set(), set()
    for name in sorted(names, reverse=True):
        m = PATTERN.fullmatch(name)
        if not m:
            continue
        day = dt.datetime.strptime(m[1], '%Y%m%d').date()
        week = day.isocalendar()[:2]
        if (day not in days and len(days)<7) or (week not in weeks and len(weeks)<4):
            keep.add(name)
        days.add(day)
        weeks.add(week)
    return keep


def material(config):
    extra = {}
    for host in ('jp','us'):
        lease.ensure_owned()
        blob = subprocess.check_output(lease.reachable_ssh_args(config,host)+['python3 -B -'], input=COLLECT.encode(),timeout=65)
        with tarfile.open(fileobj=io.BytesIO(blob),mode='r:gz') as tar:
            files = fleetctl._read_backup(tar)
        for path,data in files.items():
            extra['remote/nodes/'+host+'/'+path[7:]] = data
    check_nodes(extra)
    return extra


def check_nodes(files):
    modes = []
    for host in ('jp','us'):
        root='remote/nodes/'+host+'/'
        flags = tuple(root + 'etc/' + name in files for name in
                      ('argosbx-six-regions', 'argosbx-t26-standard'))
        if flags == (False, True):
            raise ValueError('inconsistent node region flags')
        modes.append(flags)
        for item in ['root/agsbx/xr.json','root/agsbx/sb.json','root/agsbx/xr-xhttp.json',
                     'etc/argosbx-ha/'+('watch.json' if host=='jp' else 'push.json')]:
            if not json.loads(files[root+item]):
                raise ValueError('empty recovery configuration')
        for item in ['etc/systemd/system/argo.service','etc/caddy-sub/Caddyfile','root/.ssh/authorized_keys',
                     'root/argo-migration/cf-tunnel.token' if host=='jp' else 'root/agsbx/sbargotoken.log']:
            if not files[root+item].strip():
                raise ValueError('missing node recovery material')
    if modes[0] != modes[1]:
        raise ValueError('node region modes differ')


def configuration_fingerprint(inventory, node_files, database_digest):
    """Detect protected configuration changes without recording any credentials."""
    if not re.fullmatch(r'[a-f0-9]{64}', database_digest):
        raise ValueError('invalid database digest')
    digest = hashlib.sha256()
    entries = {'local/servers.json': inventory if isinstance(inventory, bytes) else Path(inventory).read_bytes()}
    entries.update({k: v for k, v in node_files.items()
                    if k.startswith('remote/nodes/') and not k.endswith('.lock')})
    for name, body in sorted(entries.items()):
        digest.update(name.encode() + b'\0' + hashlib.sha256(body).digest())
    digest.update(b'sub-store\0' + bytes.fromhex(database_digest))
    return digest.hexdigest()


def live_fingerprint(config, inventory):
    files = material(config)
    code = ("import hashlib,pathlib;print(hashlib.sha256("
            "pathlib.Path('/var/lib/sub-store/sub-store.json').read_bytes()).hexdigest())")
    for args in lease.ssh_candidates(config, config['coordinator']):
        lease.ensure_owned()
        try:
            result = subprocess.run(args + ['python3 -B -c ' + shlex.quote(code)],
                                    capture_output=True, text=True, timeout=30)
            if result.returncode == 0:
                return configuration_fingerprint(inventory, files, result.stdout.strip())
            if result.returncode != 255:
                raise ValueError('coordinator database fingerprint unavailable')
        except subprocess.TimeoutExpired:
            continue
    raise ValueError('coordinator database fingerprint unavailable')


CHECK_REPLICA = """
import hashlib, os, stat
from pathlib import Path
root = Path('/var/backups/fleet-managed')
if root.is_symlink() or (root.exists() and (not root.is_dir() or root.stat().st_mode & 0o077)):
    raise ValueError('unsafe mirror root')
path = root / name
try:
    detail = path.lstat()
except FileNotFoundError:
    print('missing')
else:
    if not stat.S_ISREG(detail.st_mode) or detail.st_mode & 0o077 or detail.st_size != size:
        raise ValueError('invalid replica')
    if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        raise ValueError('replica digest mismatch')
    print('verified')
"""


def verify_replicas(config, root, previous):
    name, digest = previous['file'], previous['sha256']
    path = root / name
    if not PATTERN.fullmatch(name) or path.is_symlink():
        raise ValueError('invalid local archive')
    blob = path.read_bytes()
    if hashlib.sha256(blob).hexdigest() != digest:
        raise ValueError('local archive changed')
    prefix = f'name={name!r}\ndigest={digest!r}\nsize={len(blob)}\n'
    repaired = []
    for host in ('jp','us'):
        lease.ensure_owned()
        args = lease.reachable_ssh_args(config, host)
        def invoke(code, data=b''):
            return subprocess.run(args+['python3 -B -c '+shlex.quote(prefix+code)], input=data,
                                  capture_output=True, timeout=90, check=True).stdout.strip()
        status = invoke(CHECK_REPLICA)
        if status == b'missing':
            lease.ensure_owned()
            # Exclusive link prevents a race from clobbering an existing archive.
            invoke('retire=[]\nrepair=True\n'+MIRROR, blob)
            status = invoke(CHECK_REPLICA)
            repaired.append(host)
        if status != b'verified':
            raise ValueError('replica verification failed')
    return repaired


def run(config, inventory, *, force=False, allow_backup=False):
    # Old timers (including --force) must not recreate local or mirrored copies.
    if allow_backup is not True:
        return {'status': 'disabled', 'mirrors': 0}
    inventory=Path(inventory).resolve()
    key=inventory.parent/'backup-passphrase'
    root=inventory.parent/'backups'
    root.mkdir(mode=0o700,exist_ok=True)
    if root.is_symlink() or root.stat().st_mode & 0o077:
        raise ValueError('private backup directory required')
    status=root/'managed.json'
    with storage.lock(root/'.managed.lock',timeout=4):
        previous=json.loads(status.read_bytes()) if status.exists() else {}
        now=dt.datetime.now()
        if (not force and verified_today(inventory) and previous.get('fingerprint')
                and previous['fingerprint'] == live_fingerprint(config, inventory)):
            repaired = verify_replicas(config, root, previous)
            return {'repaired': repaired, 'mirrors': 2} if repaired else 'already verified'
        name=now.strftime('managed-%Y%m%d-%H%M%S-')+os.urandom(4).hex()+'.enc'
        target=root/name
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            path=Path(tmp)/name
            result=fleetctl.create_backup(config, inventory, path, key, extra_files=material(config))
            if not result['rotation_eligible']:
                raise ValueError('incomplete coordinator backup')
            files,digest,schema=fleetctl._open_backup(path,key)
            check_nodes(files)
            if schema!=3:raise ValueError('invalid schema')
            fingerprint = configuration_fingerprint(files['local/servers.json'], files,
                hashlib.sha256(files['remote/var/lib/sub-store/sub-store.json']).hexdigest())
            week=now.strftime('%G-%V')
            if force or previous.get('drill')!=week:
                trial=standby_bundle.rehearse(path,config=inventory,passphrase_file=key)
                if not trial['local']['tls']['passed'] or not trial['local']['scratch_removed']:
                    raise ValueError('restore drill failed')
            if fingerprint != live_fingerprint(config, inventory):
                raise ValueError('configuration changed during backup')
            os.replace(path,target)
        names={p.name for p in root.iterdir() if PATTERN.fullmatch(p.name)}
        retire=[] if force else sorted(names-keep_names(names)-{name})
        code='name='+repr(name)+'\ndigest='+repr(digest)+'\nretire='+repr(retire)+'\n'+MIRROR
        for host in ('jp','us'):
            lease.ensure_owned()
            subprocess.run(lease.reachable_ssh_args(config,host)+['python3 -B -c '+shlex.quote(code)],
                           input=target.read_bytes(),check=True,timeout=90)
        for old in retire:
            (root/old).unlink()
        report=dict(file=name,date=str(now.date()),drill=week,sha256=digest,members=len(files),
                    mirrors=2,fingerprint=fingerprint)
        storage.save(status,report)
        return report


def verified_today(inventory):
    folder = Path(inventory).resolve().parent/'backups'
    try:
        info = json.loads((folder/'managed.json').read_bytes())
        path = folder/info['file']
        return (info['date'] == str(dt.date.today()) and info['mirrors'] == 2
                and bool(PATTERN.fullmatch(info['file'])) and not path.is_symlink()
                and hashlib.sha256(path.read_bytes()).hexdigest() == info['sha256'])
    except (OSError, KeyError, TypeError, ValueError):
        return False


def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--force', action='store_true')
    parser.add_argument('--allow-backup', action='store_true',
                        help='Explicitly create and mirror an archive for this invocation')
    args = parser.parse_args(argv)
    if not args.allow_backup:
        print(json.dumps({'status': 'disabled', 'mirrors': 0}))
        return
    with lease.coordinator(config := fleet.read()):
        print(json.dumps(run(config, fleet.DEFAULT, force=args.force, allow_backup=True)), flush=True)


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print('Fleet backup failed:', type(error).__name__, flush=True)
        raise SystemExit(1)

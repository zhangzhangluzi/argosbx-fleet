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
             'etc/argosbx*/**/*','etc/caddy-sub/**/*','var/lib/argosbx-ha/authority.json',
             'etc/sysctl.d/*argo*.conf'):
    paths.update(Path('/').glob(glob))
for name in ['argo','xr','sb','argosbx-*','fleet-ha-*','caddy-sub','sub-store']:
    for ext in ['.timer','.service','.service.d/*.conf']:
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
    for host in ('jp','us'):
        root='remote/nodes/'+host+'/'
        for item in ['root/agsbx/xr.json','root/agsbx/sb.json','root/agsbx/xr-xhttp.json',
                     'etc/argosbx-ha/'+('watch.json' if host=='jp' else 'push.json')]:
            if not json.loads(files[root+item]):
                raise ValueError('empty recovery configuration')
        for item in ['etc/systemd/system/argo.service','etc/caddy-sub/Caddyfile','root/.ssh/authorized_keys',
                     'root/argo-migration/cf-tunnel.token' if host=='jp' else 'root/agsbx/sbargotoken.log']:
            if not files[root+item].strip():
                raise ValueError('missing node recovery material')


def run(config, inventory, *, force=False):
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
        if not force and verified_today(inventory):
            return 'already verified'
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
            week=now.strftime('%G-%V')
            if force or previous.get('drill')!=week:
                trial=standby_bundle.rehearse(path,config=inventory,passphrase_file=key)
                if not trial['local']['tls']['passed'] or not trial['local']['scratch_removed']:
                    raise ValueError('restore drill failed')
            os.replace(path,target)
        names={p.name for p in root.iterdir() if PATTERN.fullmatch(p.name)}
        retire=sorted(names-keep_names(names)-{name})
        code='name='+repr(name)+'\ndigest='+repr(digest)+'\nretire='+repr(retire)+'\n'+MIRROR
        for host in ('jp','us'):
            lease.ensure_owned()
            subprocess.run(lease.reachable_ssh_args(config,host)+['python3 -B -c '+shlex.quote(code)],
                           input=target.read_bytes(),check=True,timeout=90)
        for old in retire:
            (root/old).unlink()
        report=dict(file=name,date=str(now.date()),drill=week,sha256=digest,members=len(files),mirrors=2)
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


if __name__=='__main__':
    try:
        if '--force' not in sys.argv and verified_today(fleet.DEFAULT):
            sys.exit(0)
        with lease.coordinator(config:=fleet.read()):
            print(json.dumps(run(config,fleet.DEFAULT,force='--force' in sys.argv)),flush=True)
    except Exception as error:
        print('Fleet backup failed:',type(error).__name__,flush=True)
        raise SystemExit(1)

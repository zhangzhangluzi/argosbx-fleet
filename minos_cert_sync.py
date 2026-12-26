#!/usr/bin/python3
import os,subprocess,tempfile
from pathlib import Path
source=Path('/root/ygkkkca')
dest=Path('/run/argosbx-t1')
if not dest.exists():
    raise SystemExit(0)
cert=source/'cert.crt'
key=source/'private.key'
def pub(*args):
    return subprocess.check_output(['openssl',*args],stderr=subprocess.DEVNULL)
if pub('x509','-in',str(cert),'-pubkey','-noout') != pub('pkey','-in',str(key),'-pubout'):
    raise SystemExit(1)
for src in (key,cert):
    path=dest/src.name
    body=src.read_bytes()
    if path.is_file() and path.read_bytes()==body:
        continue
    with tempfile.NamedTemporaryFile(dir=dest,delete=False) as f:
        f.write(body)
        os.fchown(f.fileno(),dest.stat().st_uid,dest.stat().st_gid)
    os.replace(f.name,path)

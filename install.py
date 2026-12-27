#!/usr/bin/env python3
"""Verify and install maintenance code; never restart data-plane services."""
import argparse,fcntl,hashlib,json,os,re,tarfile,tempfile
from pathlib import Path

_VERSION = re.compile(r'v[0-9]+\.[0-9]+\.[0-9]+')


def _verified_tree(folder, digest):
    """Never prune a directory containing edits, symlinks, mounts or private files."""
    if not _VERSION.fullmatch(folder.name) or folder.is_symlink() or folder.is_mount():
        return False
    try:
        manifest = folder/'manifest.json'
        if manifest.is_symlink() or not manifest.is_file():
            return False
        raw = manifest.read_bytes()
        if hashlib.sha256(raw).hexdigest() != digest:
            return False
        meta = json.loads(raw)
        files = meta['files']
        if meta['version'] != folder.name or not {'install.py','versions.json','fleet.py'} <= files.keys():
            return False
        expected = set(files) | {'manifest.json'}
        directories = {str(d) for n in files for d in Path(n).parents if str(d) != '.'}
        for p in folder.rglob('*'):
            name = str(p.relative_to(folder))
            if p.is_symlink() or p.is_mount():
                return False
            if p.is_dir():
                if name not in directories:
                    return False
                continue
            if name not in expected or not p.is_file() or p.stat().st_nlink != 1:
                return False
            if name != 'manifest.json' and hashlib.sha256(p.read_bytes()).hexdigest() != files[name]:
                return False
            expected.remove(name)
        return not expected
    except (OSError, KeyError, ValueError, AttributeError, TypeError):
        return False


def _busy(folder):
    """Fail closed for a production Linux install when process visibility is restricted."""
    path = str(folder.resolve())
    if not Path('/proc/self').is_dir():
        import subprocess
        import sys
        if sys.platform != 'darwin':
            return True
        try:
            result = subprocess.run(['/usr/sbin/lsof', '-nP', '-F0n', '-u', str(os.getuid())],
                                    capture_output=True, timeout=30)
            prefix = b'n' + os.fsencode(path)
            return bool(result.returncode or not result.stdout or any(
                f == prefix or f.startswith(prefix + b'/') for f in result.stdout.split(b'\0')))
        except (OSError, subprocess.TimeoutExpired):
            return True
    def inside(name):
        return name == path or name.startswith(path + '/')
    for proc in Path('/proc').iterdir():
        if not proc.name.isdigit():
            continue
        try:
            args = (proc/'cmdline').read_bytes().split(b'\0')
            if any(inside(os.fsdecode(arg)) for arg in args):
                return True
            for link in [proc/'cwd', proc/'exe', *(proc/'fd').iterdir()]:
                try:
                    if inside(os.readlink(link)):
                        return True
                except FileNotFoundError:
                    continue
            if os.fsencode(path + '/') in (proc/'maps').read_bytes():
                return True
        except (FileNotFoundError, ProcessLookupError):
            continue
        except OSError:
            return True
    if folder.parent.resolve() == Path('/opt/argosbx-fleet'):
        for base in ('/etc/systemd/system', '/etc/cron.d'):
            for unit in Path(base).rglob('*'):
                if unit.is_symlink() and inside(str(unit.resolve())):
                    return True
                if unit.is_file() and os.fsencode(path + '/') in unit.read_bytes():
                    return True
    return False


def _retire(destination, current):
    # Only visit predecessors recorded by this installer, never all sibling directories.
    import shutil
    retired, deferred = [], []
    for receipt in sorted(destination.glob('.retire-v*')):
        name = receipt.name[len('.retire-'):]
        if not _VERSION.fullmatch(name) or receipt.is_symlink() or not receipt.is_file():
            continue
        folder = destination/name
        if folder == current or not os.path.lexists(folder):
            receipt.unlink()
            continue
        try:
            digest = receipt.read_text().strip()
            if not _verified_tree(folder, digest) or _busy(folder):
                deferred.append(name)
                continue
            if (destination/'current').resolve(strict=True) != current.resolve(strict=True):
                raise RuntimeError('Fleet current changed during cleanup')
            shutil.rmtree(folder)
            receipt.unlink()
            retired.append(name)
        except OSError:
            deferred.append(name)
    return retired, deferred


def _switch(destination, target, accept):
    link = destination/'current'
    previous = os.readlink(link) if link.is_symlink() else None
    receipt = None
    skipped = []
    if previous and _VERSION.fullmatch(previous) and previous != target.name:
        old = destination/previous
        skipped.append(previous)
        mf = old/'manifest.json'
        if not old.is_symlink() and mf.is_file() and not mf.is_symlink():
            digest = hashlib.sha256(mf.read_bytes()).hexdigest()
            if _verified_tree(old, digest):
                skipped.clear()
                receipt = destination/('.retire-' + previous)
                with tempfile.NamedTemporaryFile(mode='w', dir=destination, delete=False) as tmp:
                    tmp.write(digest)
                    tmp.flush()
                    os.fsync(tmp.fileno())
                os.replace(tmp.name, receipt)

    def point(name):
        nxt = destination/'current.next'
        nxt.unlink(missing_ok=True)
        nxt.symlink_to(name)
        os.replace(nxt, link)
        fd = os.open(destination, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    try:
        point(target.name)
        if accept is not None:
            accept(link)
    except BaseException:
        if link.is_symlink() and os.readlink(link) == target.name:
            if previous is None:
                link.unlink()
            else:
                point(previous)
        if receipt is not None:
            receipt.unlink(missing_ok=True)
        raise
    retired, deferred = _retire(destination, target)
    return retired, sorted(set(skipped + deferred) - set(retired))


def install(archive,expected,destination,*,accept=None):
    archive=Path(archive);destination=Path(destination)
    destination=destination.resolve()
    if hashlib.sha256(archive.read_bytes()).hexdigest()!=expected:raise ValueError('Release archive SHA256 mismatch')
    destination.mkdir(parents=True,exist_ok=True)
    with (destination/'.install.lock').open('a+b') as held:
        os.chmod(held.name,0o600)
        fcntl.flock(held,fcntl.LOCK_EX)
        return _install_locked(archive,destination,accept)

def _install_locked(archive,destination,accept):
    with tempfile.TemporaryDirectory(prefix='.install-',dir=destination) as scratch:
        tmp=Path(scratch)/'candidate';tmp.mkdir()
        with tarfile.open(archive) as t:
            members=t.getmembers()
            if len(members)>160 or sum(m.size for m in members)>8*1024*1024:raise ValueError('Unexpected release size')
            if any(not m.isfile() or m.name.startswith('/') or '..' in Path(m.name).parts for m in members):raise ValueError('Unsafe archive member')
            for m in members:
                p=tmp/m.name;p.parent.mkdir(parents=True,exist_ok=True)
                with p.open('wb') as output:
                    output.write(t.extractfile(m).read());output.flush();os.fsync(output.fileno())
        manifest=json.loads((tmp/'manifest.json').read_text());version=manifest['version']
        if not re.fullmatch(r'v\d+\.\d+\.\d+',version):raise ValueError('Invalid release version')
        files=manifest['files']
        if {str(p.relative_to(tmp)) for p in tmp.rglob('*') if p.is_file()}!=set(files)|{'manifest.json'}:raise ValueError('Unexpected release contents')
        for name,digest in files.items():
            if hashlib.sha256((tmp/name).read_bytes()).hexdigest()!=digest:raise ValueError('Release file checksum mismatch')
        target=destination/version
        if target.is_symlink():raise ValueError('Installed release path must not be a symlink')
        if target.exists():
            if (target/'manifest.json').read_bytes()!=(tmp/'manifest.json').read_bytes():raise ValueError('Immutable version already exists with different content')
            if any(not (target/name).is_file() or (target/name).is_symlink() or hashlib.sha256((target/name).read_bytes()).hexdigest()!=digest for name,digest in files.items()):
                raise ValueError('Installed release file checksum mismatch; current was not changed')
        else:
            # Rename only the fully verified tree on the same filesystem.
            for directory in sorted((p for p in tmp.rglob('*') if p.is_dir()),key=lambda p:len(p.parts),reverse=True):
                fd=os.open(directory,os.O_RDONLY)
                try:os.fsync(fd)
                finally:os.close(fd)
            fd=os.open(tmp,os.O_RDONLY)
            try:os.fsync(fd)
            finally:os.close(fd)
            os.rename(tmp,target)
            fd=os.open(destination,os.O_RDONLY)
            try:os.fsync(fd)
            finally:os.close(fd)
        retired, deferred = _switch(destination,target,accept)
    return {'installed':version, 'service_restarts':0, 'retired':retired, 'deferred':deferred}

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('archive');p.add_argument('--sha256',required=True);p.add_argument('--destination',default='/opt/argosbx-fleet');a=p.parse_args()
    print(json.dumps(install(a.archive,a.sha256,a.destination)))

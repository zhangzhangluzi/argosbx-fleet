"""Promote complete verified subscription generations, never loose files."""
import grp
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile
import time

from storage import atomic, lock, save

BASE = frozenset(('clash.yaml', 'stash-modern.yaml', 'stash-legacy.yaml',
                  'shadowrocket.txt', 'shadowrocket-config.conf'))
PUBLIC = Path('/srv/argosbx/sub-lkg')
GEN = re.compile(r'gen-[a-zA-Z0-9_-]{8,48}\Z')
MAX_BODY = 512 * 1024
MAX_AGE = 7200
SLOT = 100  # Match the last two digits stripped by the Caddy time map.


def _files(names):
    if not BASE <= names or len(names) > 64 or any(
            not re.fullmatch(r'shadowrocket-[a-z]{2}\.txt', n) for n in names - BASE):
        raise ValueError('incomplete or unknown unified assets')


def _generation(root):
    target = os.readlink(root / 'active')
    if not GEN.fullmatch(target):
        raise ValueError('invalid unified generation')
    return target


def _read(fd, name, limit=MAX_BODY):
    with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd), 'rb') as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise ValueError('invalid unified asset')
        body = f.read(limit + 1)
        if not 0 < len(body) <= limit:
            raise ValueError('invalid unified asset length')
        return body


def load(root):
    """The publisher runs as root. Pin the dynamic user's generation without following symlinks."""
    root = Path(root)
    flags = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW
    base = os.open(root, flags)
    try:
        name = os.readlink('active', dir_fd=base)
        if not GEN.fullmatch(name):
            raise ValueError('invalid unified generation')
        folder = os.open(name, flags, dir_fd=base)
    finally:
        os.close(base)
    try:
        data = json.loads(_read(folder, 'manifest.json', 16384))
        if (data['schema'] != 1 or not isinstance(data['files'], dict)
                or not re.fullmatch('[a-f0-9]{32}', data['batch'])
                or type(data['created']) is not int):
            raise ValueError('invalid unified manifest')
        _files(set(data['files']))
        contents = {k: _read(folder, k) for k in data['files']}
        if any(hashlib.sha256(v).hexdigest() != data['files'][k] for k, v in contents.items()):
            raise ValueError('unified asset digest mismatch')
        return data, contents
    finally:
        os.close(folder)


def _fsync(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _publish(root, data, contents, *, public):
    # Versions must be complete before switching a single directory reference.
    previous = _generation(root) if (root / 'active').is_symlink() else None
    folder = Path(tempfile.mkdtemp(dir=root, prefix='gen-'))
    tmp = root / ('.next-' + folder.name)
    owner = None
    try:
        if public:
            if root == PUBLIC:
                owner = (0, grp.getgrnam('caddy-sub').gr_gid)
                os.chown(root, *owner)
                os.chown(folder, *owner)
            root.chmod(0o750)
            folder.chmod(0o750)
        for name, body in contents.items():
            atomic(folder / name, body, 0o640 if public else 0o600, owner=owner)
        save(folder / 'manifest.json', data)
        if public:
            # Time-limited directory aliases avoid a timer dependency during outages.
            payload = folder / 'payload'
            payload.mkdir(mode=0o750)
            if owner:
                os.chown(payload, *owner)
            payload.chmod(0o750)
            for name in contents:
                os.link(folder / name, payload / name)
            _fsync(payload)
            for slot in range(data['created'] // SLOT, (data['created'] + MAX_AGE) // SLOT):
                (folder / str(slot)).symlink_to('payload')
        _fsync(folder)
        tmp.symlink_to(folder.name)
        os.replace(tmp, root / 'active')
    except BaseException:
        tmp.unlink(missing_ok=True)
        if not (root / 'active').is_symlink() or _generation(root) != folder.name:
            shutil.rmtree(folder)
        raise
    _fsync(root)
    # Keep the previous generation for concurrent readers. Only remove directories
    # with a Fleet manifest. Never follow an untrusted directory symlink.
    for p in root.glob('gen-*'):
        if (p.name not in (folder.name, previous) and GEN.fullmatch(p.name)
                and not p.is_symlink() and (p / 'manifest.json').is_file()):
            shutil.rmtree(p)


def stage(root, captured, batch, timestamp):
    root = Path(root)
    _files(set(captured))
    if not re.fullmatch('[a-f0-9]{32}', batch) or any(not 0 < len(b) <= MAX_BODY for b in captured.values()):
        raise ValueError('invalid unified candidate')
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    data = {'schema': 1, 'created': int(timestamp), 'batch': batch,
            'invocation': os.environ.get('INVOCATION_ID', ''),
            'files': {k: hashlib.sha256(v).hexdigest() for k, v in captured.items()}}
    with lock(root / '.generation.lock'):
        _publish(root, data, captured, public=False)
    return sorted(captured)


def sync(src, dest):
    """ExecStartPost may run after a no-op check, never revalidate old data by copying it."""
    src, dest = Path(src), Path(dest)
    skipped = {'synced': 0, 'files': []}
    if dest == PUBLIC:
        warn_expiry(dest)
    if not (src / 'active').is_symlink():
        return skipped
    dest.mkdir(mode=0o750, parents=True, exist_ok=True)
    with lock(dest / '.generation.lock'):
        data, files = load(src)
        now = int(time.time())
        if data.get('invocation') != os.environ.get('INVOCATION_ID', ''):
            return skipped
        if not 0 <= now - data['created'] <= 300:
            raise ValueError('stale unified candidate')
        if dest == PUBLIC and set(files) != BASE | {'shadowrocket-' + cc + '.txt' for cc in ('jp','us','tw')}:
            raise ValueError('missing production country assets')
        if (dest / 'active').is_symlink():
            current = json.loads((dest / _generation(dest) / 'manifest.json').read_bytes())
            if current['batch'] == data['batch']:
                return skipped
            if data['created'] < current['created']:
                raise ValueError('unified publication time regression')
        _publish(dest, data, files, public=True)
        return {'synced': len(files), 'files': sorted(files), 'batch': data['batch'],
                'expires': (data['created'] + MAX_AGE) // SLOT * SLOT}


def status(root=PUBLIC):
    try:
        data, files = load(root)
        now = int(time.time())
        expiry = (data['created'] + MAX_AGE) // SLOT * SLOT
        slot = Path(root) / 'active' / str(now // SLOT)
        return {'available': data['created'] <= now < expiry and slot.is_dir(),
                'remaining_seconds': max(0, expiry-now), 'age_seconds': now-data['created'],
                'batch': data['batch'], 'files': len(files)}
    except (OSError, ValueError, KeyError, TypeError):
        return {'available': False}


def warn_expiry(root):
    current = status(root)
    if not current['available'] or current['remaining_seconds'] < 1800:
        print(json.dumps({'event': 'unified-fallback-expiry', 'level': 'warning', **current}), flush=True)


def check_failed_unit(root=PUBLIC):
    # ExecStartPost is skipped when the probe fails. This hook only observes
    # the existing public generation and never publishes a staged candidate.
    result = os.environ.get('SERVICE_RESULT')
    if result and result != 'success':
        warn_expiry(root)


if __name__ == '__main__':
    check_failed_unit()

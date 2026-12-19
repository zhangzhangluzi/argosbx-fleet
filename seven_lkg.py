"""Private, expiring snapshots for the existing seven-region share routes."""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import time

from storage import atomic, lock

ROOT = Path('/srv/argosbx/sub-seven-lkg')
COLLECTION = '/share/col/external-seven'
POLICY = '/share/file/external-seven-shadowrocket-config'
TOKEN = r'[A-Za-z0-9_-]{16,128}'
SLOT_SECONDS = 1000
MAX_AGE = 2 * 60 * 60
FALLBACK_SOURCE = 'seven-lkg-cache'
PRIMARY_SOURCE = 'seven-static-primary'
HEADER_NAMES = ('Content-Type', 'Content-Disposition', 'Profile-Title', 'Subscription-Userinfo',
                'Profile-Web-Page-Url', 'Support-Url', 'ETag')
HEADERS_FILENAME = 'response-headers.json'
MANIFEST = 'generation.json'
MAX_HEADER_VALUE = 2048
MAX_HEADERS_FILE = 256 * 1024
VARIANTS = {
    'clash': (COLLECTION, 'clash.yaml', 'ClashMeta', 'FlClash/0.9.1'),
    'stash-modern': (COLLECTION, 'stash-modern.yaml', 'Stash', 'Stash/3.6.0'),
    'stash-legacy': (COLLECTION, 'stash-legacy.yaml', 'Stash', 'Stash/3.4.0'),
    'shadowrocket': (COLLECTION, 'shadowrocket.txt', 'URI', 'Shadowrocket/2.2.72'),
    'shadowrocket-config': (POLICY, 'shadowrocket-config.conf', '', 'Shadowrocket/2.2.72'),
    'raw': (COLLECTION, 'raw.txt', '', 'curl'),
}


def validate_response_headers(headers):
    if not isinstance(headers, dict) or not headers.keys() <= set(HEADER_NAMES):
        raise ValueError('invalid seven-region response header names')
    for value in headers.values():
        if (not isinstance(value, str) or len(value) > MAX_HEADER_VALUE
                or not re.fullmatch(r'[\x20-\x7e\xa0-\xff]*', value)):
            raise ValueError('invalid seven-region response header value')
    return dict(headers)


def validate_snapshot_headers(headers):
    if not isinstance(headers, dict) or headers.keys() != VARIANTS.keys():
        raise ValueError('incomplete seven-region response headers')
    return {variant: validate_response_headers(values) for variant, values in headers.items()}


def share_token(state, name, kind):
    values = state.get('tokens', [])
    if isinstance(values, dict):
        values = values.values()
    matches = [row['token'] for row in values if row.get('name') == name
               and row.get('type') == kind and row.get('token')]
    if len(matches) != 1:
        raise ValueError('ambiguous share token')
    return matches[0]


def scope(path):
    return 'policy' if path == POLICY else 'collection'


def directory(p, owner):
    p.mkdir(mode=0o750, exist_ok=True)
    if p.is_symlink() or not p.is_dir():
        raise ValueError('invalid seven-region cache directory')
    os.chown(p, *owner)
    p.chmod(0o750)


def slots(now):
    # Caddy selects a 1000-second slot from the current Unix timestamp.
    # Publish only slots that end before the snapshot's hard expiry.
    return range(now // SLOT_SECONDS, (now + MAX_AGE) // SLOT_SECONDS)


def generation_id(directory):
    return hashlib.sha256(directory.name.encode()).hexdigest()[:16]


def _generation(link):
    target = os.readlink(link)
    if not re.fullmatch(r'\.\./gen-[A-Za-z0-9_-]+', target):
        raise ValueError('invalid seven-region generation')
    folder = link.parent.parent / Path(target).name
    if folder.is_symlink() or not folder.is_dir():
        raise ValueError('missing seven-region generation')
    return folder


def _latest(root):
    """After expiry the last slot remains useful for comparison, never for serving."""
    epochs = Path(root) / 'epochs'
    if epochs.is_symlink():
        raise ValueError('invalid seven-region epochs')
    if not epochs.exists():
        return None
    candidates = [slot for slot in epochs.iterdir() if slot.name.isdecimal()]
    if not candidates:
        return None
    current = epochs / str(int(time.time()) // SLOT_SECONDS)
    return _generation(current if current.is_symlink() else max(candidates, key=lambda p: int(p.name)))


def published_clash(root):
    """Bootstrap the release baseline from the real slot, including pre-manifest releases."""
    folder = _latest(root)
    if folder is None:
        return None
    name = VARIANTS['clash'][1]
    paths = list((folder / 'collection').glob('*/' + name))
    if len(paths) != 1 or paths[0].resolve() != folder.resolve() / paths[0].relative_to(folder):
        raise ValueError('invalid published Clash asset')
    with paths[0].open('rb') as stream:
        body = stream.read(8 * 1024 * 1024 + 1)
    if not 0 < len(body) <= 8 * 1024 * 1024:
        raise ValueError('invalid published Clash size')
    if (folder / MANIFEST).exists():
        data = json.loads((folder / MANIFEST).read_bytes())
        if data['schema'] != 1 or data['files'][name] != hashlib.sha256(body).hexdigest():
            raise ValueError('published Clash digest mismatch')
    return body


def snapshot_status(root, now=None):
    """Report the active generation's remaining contiguous serving window."""
    now = int(time.time()) if now is None else now
    epochs = Path(root) / 'epochs'
    slot = now // SLOT_SECONDS
    active = epochs / str(slot)
    if not active.is_symlink() or not active.is_dir():
        return {'available': False}
    generation = _generation(active)
    target = '../' + generation.name
    end = slot + 1
    for next_slot in slots(now):
        if next_slot < end:
            continue
        link = epochs / str(next_slot)
        if not link.is_symlink() or os.readlink(link) != target:
            break
        end = next_slot + 1
    files = {path.name for path in generation.glob('*/*/*') if path.is_file()}
    expected = {spec[1] for spec in VARIANTS.values()}
    status = {'available': expected <= files, 'formats': len(expected & files),
              'age_seconds': max(0, now - int(generation.stat().st_mtime)),
              'remaining_seconds': end * SLOT_SECONDS - now}
    if (generation / MANIFEST).exists():
        manifest = json.loads((generation / MANIFEST).read_bytes())
        if manifest.get('batch') is not None:
            if not re.fullmatch(r'[a-f0-9]{32}', manifest['batch']):
                raise ValueError('invalid seven-region batch')
            status['batch'] = manifest['batch']
    return status


def mark_degraded(root, owner):
    directory(root, owner)
    atomic(root / 'degraded', b'degraded\n', 0o640, owner=owner)


def _sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _switch(staged, epochs):
    """Keep epochs a real directory and each ../gen-* readlink valid for old gateways."""
    if not epochs.exists():
        os.rename(staged, epochs)
        return
    libc = ctypes.CDLL(None, use_errno=True)
    src, dst = os.fsencode(staged), os.fsencode(epochs)
    if sys.platform.startswith('linux') and hasattr(libc, 'renameat2'):
        result = libc.renameat2(-100, src, -100, dst, 2)  # AT_FDCWD, RENAME_EXCHANGE
    elif sys.platform == 'darwin' and hasattr(libc, 'renamex_np'):
        result = libc.renamex_np(src, dst, 2)  # RENAME_SWAP
    else:
        raise RuntimeError('atomic directory exchange unavailable')
    if result:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


def publish(root, bodies, tokens, owner, now=None, *, headers=None, batch=None):
    root = Path(root)
    now = int(time.time()) if now is None else now
    if batch is not None and not re.fullmatch(r'[a-f0-9]{32}', batch):
        raise ValueError('invalid seven-region batch')
    if set(bodies) != VARIANTS.keys() or set(tokens) != {COLLECTION, POLICY} or any(
            not isinstance(token, str) or not re.fullmatch(TOKEN, token) for token in tokens.values()):
        raise ValueError('incomplete seven-region snapshot or invalid share token')
    if headers is not None:
        headers = validate_snapshot_headers(headers)
    directory(root, owner)
    with lock(root / '.publish.lock'):
        return _publish(root, bodies, tokens, owner, now, headers, batch)


def _publish(root, bodies, tokens, owner, now, headers, batch):
    epochs = root / 'epochs'
    previous = _latest(root)
    if epochs.exists() and any(not p.is_symlink() or not (p.name.isdecimal() or p.name.startswith('.gen-'))
                               for p in epochs.iterdir()):
        raise ValueError('unexpected seven-region slot entry')
    generation = Path(tempfile.mkdtemp(prefix='gen-', dir=root))
    staged = None
    try:
        directory(generation, owner)
        files = {}
        for variant, body in bodies.items():
            path, filename, _, _ = VARIANTS[variant]
            family = generation / scope(path)
            directory(family, owner)
            auth = family / tokens[path]
            directory(auth, owner)
            atomic(auth / filename, body, 0o640, owner=owner)
            files[filename] = hashlib.sha256(body).hexdigest()
        if headers is not None:
            document = json.dumps(headers, ensure_ascii=False, separators=(',', ':')) + '\n'
            atomic(generation / HEADERS_FILENAME, document, 0o640, owner=owner)
            files[HEADERS_FILENAME] = hashlib.sha256(document.encode()).hexdigest()
        manifest = {'schema': 1, 'batch': batch, 'created': now, 'files': files}
        atomic(generation / MANIFEST, json.dumps(manifest) + '\n', 0o600)
        for family in ('collection', 'policy'):
            _sync_directory(generation / family)
        staged = Path(tempfile.mkdtemp(prefix='.epochs-', dir=root))
        directory(staged, owner)
        for slot in slots(now):
            (staged / str(slot)).symlink_to('../' + generation.name, target_is_directory=True)
        _sync_directory(staged)
        _sync_directory(root)
        _switch(staged, epochs)
    except BaseException:
        # Even an interruption right after the syscall must not erase the new live generation.
        if _latest(root) != generation:
            shutil.rmtree(generation)
        if staged is not None and staged.exists():
            shutil.rmtree(staged)
        raise
    # A failure after the commit must not be reported as a withheld publication.
    try:
        _sync_directory(root)
        (root / 'degraded').unlink(missing_ok=True)
        if staged.exists():
            shutil.rmtree(staged)
        for path in root.glob('gen-*'):
            if path not in (generation, previous) and not path.is_symlink() and path.is_dir():
                shutil.rmtree(path)
    except OSError as error:
        return type(error).__name__
    return None

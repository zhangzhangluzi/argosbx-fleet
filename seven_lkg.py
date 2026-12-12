"""Private, expiring snapshots for the existing seven-region share routes."""
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
import time

from storage import atomic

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


def snapshot_status(root, now=None):
    """Report the active generation's remaining contiguous serving window."""
    now = int(time.time()) if now is None else now
    epochs = Path(root) / 'epochs'
    slot = now // SLOT_SECONDS
    active = epochs / str(slot)
    if not active.is_symlink() or not active.is_dir():
        return {'available': False}
    target = os.readlink(active)
    generation = epochs / target
    if not re.fullmatch(r'\.\./gen-[A-Za-z0-9_-]+', target) or generation.is_symlink():
        raise ValueError('invalid seven-region generation')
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
    return {'available': expected <= files, 'formats': len(expected & files),
            'age_seconds': max(0, now - int(generation.stat().st_mtime)),
            'remaining_seconds': end * SLOT_SECONDS - now}


def mark_degraded(root, owner):
    directory(root, owner)
    atomic(root / 'degraded', b'degraded\n', 0o640, owner=owner)


def publish(root, bodies, tokens, owner, now=None, *, headers=None):
    root = Path(root)
    now = int(time.time()) if now is None else now
    if set(bodies) != VARIANTS.keys() or set(tokens) != {COLLECTION, POLICY} or any(
            not isinstance(token, str) or not re.fullmatch(TOKEN, token) for token in tokens.values()):
        raise ValueError('incomplete seven-region snapshot or invalid share token')
    if headers is not None:
        headers = validate_snapshot_headers(headers)
    directory(root, owner)
    epochs = root / 'epochs'
    directory(epochs, owner)
    generation = Path(tempfile.mkdtemp(prefix='gen-', dir=root))
    directory(generation, owner)
    try:
        for variant, body in bodies.items():
            path, filename, _, _ = VARIANTS[variant]
            family = generation / scope(path)
            directory(family, owner)
            auth = family / tokens[path]
            directory(auth, owner)
            atomic(auth / filename, body, 0o640, owner=owner)
        if headers is not None:
            document = json.dumps(headers, ensure_ascii=False, separators=(',', ':')) + '\n'
            atomic(generation / HEADERS_FILENAME, document, 0o640, owner=owner)
    except BaseException:
        shutil.rmtree(generation)
        raise

    for slot in slots(now):
        temp = epochs / ('.' + generation.name)
        try:
            temp.symlink_to('../' + generation.name, target_is_directory=True)
            os.replace(temp, epochs / str(slot))
        finally:
            temp.unlink(missing_ok=True)
    (root / 'degraded').unlink(missing_ok=True)

    for path in epochs.iterdir():
        if path.is_symlink() and path.name.isdecimal() and int(path.name) < now // SLOT_SECONDS:
            path.unlink()
    pinned = {os.readlink(path).removeprefix('../') for path in epochs.iterdir() if path.is_symlink()}
    generations = sorted((path for path in root.glob('gen-*') if path.is_dir() and not path.is_symlink()),
                         key=lambda path: path.stat().st_mtime, reverse=True)
    # Keep one previous generation for concurrent reads during replacement.
    for path in generations[2:]:
        if path.name not in pinned:
            shutil.rmtree(path)

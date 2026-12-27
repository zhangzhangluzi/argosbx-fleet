"""Opt-in integration for an existing standalone CLI updater. No service restarts."""
import argparse
import hashlib
import json
import os
import stat
import textwrap
from pathlib import Path

import storage

ROOT = Path('/opt/cli-us')
TEMP_LINKS = ('CLIProxyAPI.previous', '.cli-previous', '.cli-rollback')
BODY = """        pending = read_json('pending.json')
        if pending:
            result = rollback(pending)
        elif args.recover:
            return
        else:
            result = update()
        result['checked_at'] = time.time()
        write_json('last-result.json', result)
        print(json.dumps(result))"""
WRAPPED = '        try:\n' + textwrap.indent(BODY, '    ') + """
        finally:
            if not os.path.lexists(STATE / 'pending.json'):
                PREVIOUS.unlink(missing_ok=True)
                (RUNTIME / '.cli-previous').unlink(missing_ok=True)
                (RUNTIME / '.cli-rollback').unlink(missing_ok=True)"""


def guarded_source(source):
    """Recognize the managed lock scope. Refuse other updater implementations."""
    for item in ("STATE = ROOT / 'ops/update-state'", "RUNTIME = ROOT / 'runtime'",
                 "PREVIOUS = RUNTIME / 'CLIProxyAPI.previous'",
                 "    with open(STATE / 'update.lock', 'a') as lock:",
                 '            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)'):
        if source.count(item) != 1:
            raise ValueError('unsupported updater')
    suffix = "\n\n\nif __name__ == '__main__':"
    if source.count(WRAPPED + suffix) == 1:
        return source
    if source.count(BODY + suffix) != 1:
        raise ValueError('unknown updater body')
    result = source.replace(BODY + suffix, WRAPPED + suffix)
    compile(result, 'auto-update.py', 'exec')
    return result


def maintain(root=ROOT, *, apply=False):
    root = Path(root)
    updater = root/'ops/auto-update.py'
    state = root/'ops/update-state'
    runtime = root/'runtime'
    binary = runtime/'CLIProxyAPI'
    for path in (updater, state/'update.lock', state/'installed.json', binary):
        st = path.lstat()
        if (not stat.S_ISREG(st.st_mode) or path.resolve() != path or
                st.st_uid != os.geteuid() or st.st_mode & 0o022):
            raise ValueError('unsafe CLI path')
    with storage.lock(state/'update.lock'):
        if os.path.lexists(state/'pending.json'):
            raise RuntimeError('CLI update pending')
        expected = json.loads((state/'installed.json').read_bytes())['sha256']
        digest = hashlib.sha256()
        with binary.open('rb') as stream:
            for block in iter(lambda: stream.read(1024*1024), b''):
                digest.update(block)
        if digest.hexdigest() != expected:
            raise ValueError('CLI binary differs from installed version')
        source = updater.read_text()
        target = guarded_source(source)
        leftovers = [runtime/n for n in TEMP_LINKS if os.path.lexists(runtime/n)]
        if any(p.is_symlink() or not p.is_file() for p in leftovers):
            raise ValueError('unexpected CLI rollback entry')
        if apply:
            if source != target:
                storage.atomic(updater, target.encode(), mode=stat.S_IMODE(updater.stat().st_mode))
            if updater.read_text() != target:
                raise RuntimeError('updater verification failed')
            for p in leftovers:
                p.unlink()
        return {'guarded': updater.read_text() == target,
                'retained': sum(os.path.lexists(runtime/n) for n in TEMP_LINKS)}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply', action='store_true')
    print(json.dumps(maintain(apply=parser.parse_args().apply)))

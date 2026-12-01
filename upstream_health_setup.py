"""Stage, commit or remove only the upstream monitor's own systemd files."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import subprocess
import tempfile

import upstream_health
from storage import lock, save

ROOT = Path(__file__).resolve().parent
HOME = Path('/etc/argosbx-fleet')
SERVER = HOME / 'server.json'
JOURNAL = HOME / 'upstream-health-setup-journal.json'
UNIT = Path('/etc/systemd/system/argosbx-upstream-health@.service')
DROPIN = Path('/etc/systemd/system/argosbx-source.service.d/40-upstream-health.conf')
TEMPLATE = ROOT / 'systemd/argosbx-upstream-health@.service'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def specification(instance):
    if not isinstance(instance, str) or not upstream_health.INSTANCE.fullmatch(instance):
        raise ValueError('invalid server identity')
    return {UNIT: TEMPLATE.read_bytes(),
            DROPIN: ('[Unit]\nWants=argosbx-upstream-health@' + instance + '.service\n').encode()}


def file_state(path, expected):
    if path.is_symlink():
        raise ValueError('systemd file is a symlink')
    if not path.exists():
        return False
    if not path.is_file() or path.read_bytes() != expected:
        raise ValueError('systemd file belongs to another configuration')
    return True


def create_only(path, body):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    if path.parent.is_symlink() or not path.parent.is_dir():
        raise ValueError('invalid systemd directory')
    fd, name = tempfile.mkstemp(prefix='.' + path.name + '.', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as output:
            os.fchmod(output.fileno(), 0o644)
            output.write(body)
            output.flush()
            os.fsync(output.fileno())
        os.link(name, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(name).unlink(missing_ok=True)


def systemctl(*args):
    return subprocess.run(['systemctl', *args], capture_output=True, text=True, check=True, timeout=30).stdout


def verify_loaded(instance):
    target = 'argosbx-upstream-health@' + instance + '.service'
    wants = systemctl('show', 'argosbx-source.service', '-p', 'Wants', '--value').split()
    properties = systemctl('show', target, '-p', 'LoadState', '-p', 'User', '-p', 'Group')
    values = dict(line.split('=', 1) for line in properties.splitlines() if '=' in line)
    if target not in wants or values.get('LoadState') != 'loaded' or values.get('User') != 'substore' or values.get('Group') != 'substore':
        raise ValueError('monitor unit is not loaded as intended')


def read_journal():
    value = json.loads(JOURNAL.read_text())
    instance = value.get('instance')
    expected = specification(instance)
    files = value.get('files')
    if not isinstance(files, dict) or set(files) != {str(p) for p in expected}:
        raise ValueError('invalid setup journal')
    for path, body in expected.items():
        row = files[str(path)]
        if not isinstance(row, dict) or type(row.get('created')) is not bool or row.get('sha256') != digest(body):
            raise ValueError('setup journal does not match release')
    return instance, expected, files


def stage():
    if JOURNAL.exists() or JOURNAL.is_symlink():
        raise ValueError('upstream monitor has a pending transaction')
    instance = json.loads(SERVER.read_text())['server_id']
    expected = specification(instance)
    pwd.getpwnam('substore')
    if not upstream_health.DATABASE.is_file():
        raise ValueError('Sub-Store database is missing')
    status = systemctl('show', 'argosbx-source.service', '-p', 'LoadState', '--value').strip()
    if status != 'loaded':
        raise ValueError('source timer service is unavailable')
    files = {str(p): {'created': not file_state(p, body), 'sha256': digest(body)} for p, body in expected.items()}
    save(JOURNAL, {'instance': instance, 'files': files})
    try:
        for path, body in expected.items():
            if files[str(path)]['created']:
                create_only(path, body)
        systemctl('daemon-reload')
        verify_loaded(instance)
    except Exception:
        # Keep the journal if another actor changed a file or recovery fails.
        recover()
        raise
    return {'staged': True, 'instance': instance, 'files_created': sum(r['created'] for r in files.values()),
            'services_restarted': False, 'pending_acceptance': True}


def commit():
    instance, expected, _ = read_journal()
    if not all(file_state(path, body) for path, body in expected.items()):
        raise ValueError('monitor files are missing')
    verify_loaded(instance)
    JOURNAL.unlink()
    return {'committed': True, 'instance': instance, 'services_restarted': False}


def recover():
    if not JOURNAL.exists():
        return {'recovered': False}
    instance, expected, files = read_journal()
    # Verify the full set before deleting any file. Missing owned files are safe.
    for path, body in expected.items():
        if files[str(path)]['created'] and (path.exists() or path.is_symlink()):
            file_state(path, body)
    for path in expected:
        if files[str(path)]['created']:
            path.unlink(missing_ok=True)
    systemctl('daemon-reload')
    JOURNAL.unlink()
    return {'recovered': True, 'instance': instance, 'services_restarted': False}


def main():
    parser = argparse.ArgumentParser(description='Safely install source freshness monitoring')
    parser.add_argument('action', choices=('stage', 'commit', 'recover'))
    args = parser.parse_args()
    try:
        with lock(HOME / 'agent.lock'):
            value = {'stage': stage, 'commit': commit, 'recover': recover}[args.action]()
        print(json.dumps(value, ensure_ascii=False))
        return 0
    except Exception as error:
        print(json.dumps({'error_type': type(error).__name__, 'pending': JOURNAL.exists()}))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())

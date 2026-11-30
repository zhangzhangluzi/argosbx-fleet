"""Read the health of a host whose subscription is published separately."""
import json
from pathlib import Path
import platform
import re
import shutil
import socket
import subprocess
import sys


def validate_target(hostname, services):
    if not isinstance(hostname, str) or not re.fullmatch(r'[a-z0-9][a-z0-9.-]{0,252}', hostname):
        raise ValueError('外部主机 hostname 无效')
    if (not isinstance(services, list) or not services
            or any(not isinstance(unit, str) or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,119}\.service', unit)
                   for unit in services)):
        raise ValueError('外部主机需要明确的 systemd 服务名称')
    if len(set(services)) != len(services):
        raise ValueError('外部主机服务名称重复')


def inspect(hostname, services):
    validate_target(hostname, services)
    if socket.gethostname() != hostname:
        raise ValueError('SSH 主机名与 Fleet 登记不符')
    command = ['systemctl', 'show', '--property=Id,LoadState,ActiveState,SubState,MainPID', '--', *services]
    output = subprocess.run(command, check=True, text=True, capture_output=True, timeout=10).stdout.strip()
    units = {}
    for block in output.split('\n\n'):
        values = dict(line.split('=', 1) for line in block.splitlines() if '=' in line)
        unit = values.get('Id')
        if unit in services:
            units[unit] = {field: values.get(field) for field in ('LoadState', 'ActiveState', 'SubState', 'MainPID')}
    state = {unit: units.get(unit, {}) for unit in services}
    version = json.loads(Path(__file__).with_name('versions.json').read_text())['version']
    return {
        'hostname': hostname,
        'fleet_version': version,
        'kernel': platform.release(),
        'disk_free_mib': shutil.disk_usage('/').free // (1024 * 1024),
        'services': state,
        'services_active': all(unit.get('LoadState') == 'loaded' and unit.get('ActiveState') == 'active'
                               for unit in state.values()),
    }


if __name__ == '__main__':
    try:
        print(json.dumps(inspect(**json.load(sys.stdin)), ensure_ascii=False))
    except (OSError, ValueError, TypeError, subprocess.SubprocessError) as error:
        print(str(error) if isinstance(error, ValueError) else type(error).__name__, file=sys.stderr)
        raise SystemExit(1)

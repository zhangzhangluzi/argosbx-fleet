"""US-only systemd overlays. No data plane restarts or vendor unit replacements."""
from pathlib import Path
import argparse
import subprocess
from storage import atomic

ROOT = Path('/etc/systemd/system')
RETRY = 'argosbx-ad-retry.timer'


def overlays():
    files = {}
    for unit, at in [('logrotate','00:17:00'),('dpkg-db-backup','00:52:00')]:
        files[unit+'.timer.d/80-fleet.conf'] = (
            '[Timer]\nOnCalendar=\nOnCalendar=*-*-* '+at+' UTC\nRandomizedDelaySec=0\n')
        files[unit+'.service.d/80-fleet.conf'] = (
            '[Service]\nNice=19\nCPUWeight=10\nIOWeight=10\nIOSchedulingClass=idle\n')
    # A full outage may take 36 first checks and 32 confirmations on two workers.
    files['fleet-relay-health.service.d/80-fleet.conf'] = '[Service]\nTimeoutStartSec=9min\n'
    files['argosbx-ad-retry.service'] = """[Unit]
Description=Retry a transient rules failure within the daily budget
[Service]
Type=oneshot
ExecCondition=/usr/bin/python3 -B /opt/argosbx-fleet/current/ad_monitor.py retry-due
ExecStart=/usr/bin/systemctl --no-block start argosbx-ad-refresh.service
"""
    files[RETRY] = """[Unit]
Description=Check whether the last rules refresh requires a retry
[Timer]
OnCalendar=*-*-* *:06,21,36,51:00 UTC
AccuracySec=15s
[Install]
WantedBy=timers.target
"""
    files['argosbx-bestcf-refresh.service.d/80-fleet.conf'] = (
        '[Service]\nTimeoutStartSec=180\nExecStart=\nExecStart=/usr/bin/python3 -B /opt/argosbx-fleet/current/bestcf_refresh.py --freeze\n')
    return files


def apply(undo=False):
    if not all(Path(p).is_file() for p in ('/etc/argosbx-ha/push.json','/etc/argosbx-t26-standard','/etc/argosbx-six-regions')):
        raise ValueError('requires US primary with standard seven-region mode')
    files = overlays()
    for name, value in files.items():
        path = ROOT/name
        if path.parent.is_symlink() or path.is_symlink() or (path.exists() and path.read_text()!=value):
            raise ValueError('conflicting systemd configuration: '+name)
    def system(*args):
        subprocess.run(['systemctl',*args],check=True,timeout=40)
    if undo and (ROOT/RETRY).exists():
        system('disable','--now',RETRY)
    for name, value in files.items():
        path = ROOT/name
        if undo:
            path.unlink(missing_ok=True)
        elif not path.exists():
            path.parent.mkdir(mode=0o755,parents=True,exist_ok=True)
            atomic(path,value.encode(),0o644)
    system('daemon-reload')
    if not undo:
        system('enable','--now',RETRY)
    system('is-active','logrotate.timer','dpkg-db-backup.timer','argosbx-bestcf-refresh.timer')


if __name__ == '__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('action',choices=('apply','undo'))
    apply(cli.parse_args().action=='undo')

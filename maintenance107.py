"""Install reversible systemd scheduling overrides on the US coordinator only."""
from pathlib import Path
import os
import subprocess
import sys
from storage import atomic

UNITS=Path('/etc/systemd/system')
BASE=Path(__file__).resolve().parent
TIMER='fleet-relay-health.timer'


def schedule():
    result={}
    for service,nice,weight in [('apt-daily',15,15), ('fleet-ha-publish',8,40),
                                 ('argosbx-bestcf-refresh',10,30), ('fleet-ha-s5',5,60),
                                 ('argosbx-subscription-health',5,60)]:
        result[service+'.service.d/70-fleet-maintenance.conf']=(
            f'[Service]\nNice={nice}\nCPUWeight={weight}\nIOWeight={weight}\n')
    for timer,at in [('argosbx-bestcf-refresh','08,38:22'),('fleet-ha-publish','01/3:35'),
                     ('fleet-ha-s5','02/3:18')]:
        result[timer+'.timer.d/70-fleet-maintenance.conf']=(
            '[Timer]\nOnBootSec=\nOnUnitActiveSec=\nOnCalendar=\n'
            f'OnCalendar=*-*-* *:{at}\nRandomizedDelaySec=0\nAccuracySec=1s\n')
    for unit in (TIMER,'fleet-relay-health.service'):
        result[unit]=(BASE/'ha'/unit).read_text()
    return result


def change(undo=False):
    if not Path('/etc/argosbx-ha/push.json').is_file():
        raise ValueError('primary only')
    targets=schedule()
    timers=[k.split('.d/')[0] for k in targets if '.timer.d/' in k]
    def run(*args):
        subprocess.run(args,check=True,timeout=45)
    missing=[]
    for k,body in targets.items():
        path=UNITS/k
        if path.parent.is_symlink() or path.is_symlink():
            raise ValueError('invalid systemd path')
        if os.path.lexists(path):
            if path.read_text()!=body:
                raise ValueError('existing override differs')
        else:
            missing.append(k)
    for timer in timers:
        run('systemctl','is-active',timer)
    if undo:
        if missing:
            raise ValueError('incomplete installation')
        run('systemctl','disable','--now',TIMER)
        for k in targets:
            (UNITS/k).unlink()
    else:
        for k in missing:
            (UNITS/k).parent.mkdir(mode=0o755, exist_ok=True)
            atomic(UNITS/k,targets[k],mode=0o644)
    try:
        run('systemctl','daemon-reload')
        if not undo:
            run('systemd-analyze','verify',TIMER,'fleet-relay-health.service',*timers)
            run('systemctl','enable','--now',TIMER)
        run('systemctl','restart',*timers)
        run('systemctl','is-active',*timers)
    except Exception:
        if not undo:
            if TIMER in missing:
                run('systemctl','disable','--now',TIMER)
            for k in missing:
                (UNITS/k).unlink(missing_ok=True)
            run('systemctl','daemon-reload')
            run('systemctl','restart',*timers)
        raise


if __name__=='__main__':
    if sys.argv[1:] not in (['apply'],['rollback']):
        raise SystemExit('specify apply or rollback')
    change(sys.argv[1]=='rollback')

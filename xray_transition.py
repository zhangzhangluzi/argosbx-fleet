"""Read-only rehearsal for the Xray Freedom field transition."""
import copy
import json
from pathlib import Path
import subprocess


def candidate(source):
    cfg=copy.deepcopy(source)
    count=0
    for outbound in cfg.get('outbounds', []):
        if outbound.get('protocol')!='freedom':
            continue
        values=outbound.get('settings', {})
        if 'domainStrategy' in values:
            sock=outbound.setdefault('streamSettings',{}).setdefault('sockopt',{})
            if 'domainStrategy' in sock or 'targetStrategy' in outbound or 'targetStrategy' in values:
                raise ValueError('ambiguous Freedom strategy')
            sock['domainStrategy']=values.pop('domainStrategy')
            count+=1
        if 'finalRules' in values:
            if 'firewall' in values:
                raise ValueError('ambiguous Freedom rules')
            values['firewall']=values.pop('finalRules')
            count+=1
    return cfg,count


def verify(binary, source):
    changed,count=candidate(source)
    results=[]
    for config in (source,changed):
        test=subprocess.run([str(binary),'run','-test','-format','json','-config','stdin:'],
                            input=json.dumps(config).encode(),capture_output=True,timeout=15)
        if test.returncode:
            raise ValueError('Xray rejected configuration')
        output=(test.stdout+test.stderr).lower()
        results.append(output.count(b'deprecated'))
    if results[-1]:
        raise ValueError('review remaining deprecations')
    return dict(renamed=count,warnings=results)


if __name__=='__main__':
    folder=Path('/root/agsbx')
    for name in ('xr.json','xr-xhttp.json','xr-hy2-udp443.json'):
        if (folder/name).is_file():
            print(name,verify(folder/'xray',json.loads((folder/name).read_bytes())))

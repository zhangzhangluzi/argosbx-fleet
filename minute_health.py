"""Minute correlation for Fleet. Journal only, no routing decisions."""
import argparse
import http.client
import json
import math
from pathlib import Path
import subprocess
import time

import resource_health
from storage import lock, save

STATE = Path('/var/lib/argosbx-minute-health/last.json')
COUNTERS = {'cloudflared_tunnel_ha_connections': 'connections',
            'cloudflared_tunnel_tunnel_register_success': 'registrations',
            'cloudflared_tunnel_request_errors': 'errors',
            'process_start_time_seconds': 'started'}


def metrics():
    # Fixed local Fleet connector endpoint. Do not follow redirects or use system proxies.
    conn = http.client.HTTPConnection('127.0.0.1', 20241, timeout=2)
    try:
        conn.request('GET', '/metrics')
        response = conn.getresponse()
        data = response.read(1048577)
        if response.status != 200 or len(data) > 1048576:
            return {}
        result = {}
        tagged = None
        for row in data.decode().splitlines():
            key, _, value = row.partition(' ')
            name, brace, _ = key.partition('{')
            if name not in COUNTERS:
                continue
            field = COUNTERS[name]
            if brace:
                if field != 'registrations' or '}' not in row:
                    continue
                # Label values may contain spaces. Never store the labels.
                value = row.rpartition('}')[2]
                if not value.startswith((' ', '\t')):
                    continue
            try:
                number = float(value.strip())
            except ValueError:
                continue
            if not math.isfinite(number) or number < 0:
                continue
            if brace:
                tagged = (tagged or 0) + int(number)
            else:
                result[field] = int(number)
        # If both representations appear, avoid adding the total twice.
        if tagged is not None:
            result.setdefault('registrations', tagged)
        return result
    except (OSError, http.client.HTTPException, ValueError):
        return {}
    finally:
        conn.close()


def cpu_alert(steal, previous):
    # A short host stall disappears into a five-minute mean.
    if steal is None:
        return False
    return steal >= 30 or (steal >= 15 and (previous or 0) >= 15)


def observe(path=STATE):
    with lock(path.with_suffix('.lock')):
        try:
            last = json.loads(path.read_bytes())
        except (OSError, ValueError):
            last = {}
        sample = resource_health.sample()
        current = metrics()
        minute = int(time.time() // 60)
        prior = last.get('resource', {})
        if minute - last.get('minute', -1) != 1:
            prior = {}
        state, report = resource_health.evaluate(sample, prior)
        before = last.get('connector', {})
        same = (prior.get('sample', {}).get('boot') == sample['boot']
                and current.get('started') == before.get('started'))
        row = dict(event='fleet-minute', minute=minute, steal=report['cpu_steal_percent'],
                   memory_psi=sample['psi']['some'], connections=current.get('connections'))
        try:
            fields = Path('/proc/pressure/cpu').read_text().splitlines()[0].split()
            row['cpu_psi']=float(dict(pair.split('=') for pair in fields[1:])['avg60'])
        except (OSError, ValueError, IndexError, KeyError):
            row['cpu_psi']=None
        for name in ('registrations', 'errors'):
            row[name] = (current[name] - before[name] if same and name in before
                         and current.get(name, -1) >= before[name] else None)
        row['steal_warning'] = cpu_alert(row['steal'], last.get('steal') if prior else None)
        row['level'] = 'warning' if (row['connections'] != 4 or row['registrations'] or row['steal_warning']) else 'info'
        save(path, dict(minute=minute, resource=state, connector=current, steal=row['steal']))
        return row


def timeline(hours):
    """Project only safe fields. Keep direct HA checks distinct from tunnel counters."""
    units = ['argosbx-minute-health', 'fleet-ha-watch', 'argosbx-subscription-health', 'argo']
    args = ['journalctl', '--since', f'{hours} hours ago', '-o', 'json',
            '--output-fields=MESSAGE,_SYSTEMD_UNIT', '--no-pager']
    rows = {}
    with subprocess.Popen(args + [a for u in units for a in ('-u',u+'.service')],
                          stdout=subprocess.PIPE) as source:
        for line in source.stdout:
            item = json.loads(line)
            minute = int(item['__REALTIME_TIMESTAMP']) // 60000000
            msg = item.get('MESSAGE')
            if not isinstance(msg, str):
                continue
            unit = item.get('_SYSTEMD_UNIT', '').removesuffix('.service')
            if unit == 'argo' and 'Registered tunnel connection' in msg:
                bucket = rows.setdefault(minute, {})
                bucket['registered'] = bucket.get('registered', 0) + 1
            if not msg.startswith('{'):
                continue
            try:
                data = json.loads(msg)
            except ValueError:
                continue
            if unit == units[0] and data.get('event') == 'fleet-minute':
                rows.setdefault(data['minute'], {}).update({k:data.get(k) for k in (
                    'steal','cpu_psi','memory_psi','connections','registrations','errors','steal_warning')})
            elif unit == units[1] and 'probes' in data:
                for kind in ('public','backend'):
                    status = data['probes'][kind]['us']
                    rows.setdefault(minute, {})['direct_'+kind] = status if status in (
                        'ok','timeout','network','server_error','unconfirmed') else 'other'
            elif unit == units[2] and data.get('event') == 'subscription-health-batch':
                rows.setdefault(minute, {})['delivery'] = data.get('delivery', 'unknown')
            elif unit == units[2] and data.get('stage') == 'static_fallback':
                bucket = rows.setdefault(minute, {})
                bucket['fallback_reads'] = bucket.get('fallback_reads', 0) + 1
            elif unit == units[2] and data.get('passed') is False:
                bucket = rows.setdefault(minute,{})
                bucket['download_errors'] = bucket.get('download_errors',0) + 1
        if source.wait():
            raise RuntimeError('journal unavailable')
    return rows


def report(hours):
    import fleet
    config = fleet.read()
    merged = {}
    for host in ('us','jp'):
        cmd = f'python3 -B /opt/argosbx-fleet/current/minute_health.py --journal {hours}'
        data = json.loads(subprocess.check_output(fleet.ssh_args(host, config)+[cmd], timeout=40))
        for minute,row in data.items():
            merged.setdefault(int(minute), {})[host] = row
    for minute, row in sorted(merged.items()):
        print(json.dumps(dict(utc=time.strftime('%Y-%m-%dT%H:%MZ',time.gmtime(minute*60)), **row)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group()
    for flag in ('--journal','--report'):
        group.add_argument(flag, type=int, choices=range(1,25))
    options = parser.parse_args()
    if options.report:
        report(options.report)
    else:
        print(json.dumps(timeline(options.journal) if options.journal else observe()))

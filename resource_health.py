#!/usr/bin/env python3
"""Observe Linux host resource pressure in the local journal. Never alter the host."""
import argparse
import json
import math
from pathlib import Path

from storage import lock, save


STATE = Path('/var/lib/argosbx-resource-health/last.json')
INTERVAL = 300
MAX_GAP = INTERVAL * 1.5
CONDITIONS = ('low_memory', 'memory_pressure', 'cpu_steal', 'oom_kill')


def _pressure(proc):
    # Some kernels lack PSI or expose only the "some" line.
    values = {'some': None, 'full': None}
    try:
        for row in (proc / 'pressure/memory').read_text().splitlines():
            which, *fields = row.split()
            if which in values:
                avg = float(dict(field.split('=', 1) for field in fields)['avg300'])
                if 0 <= avg <= 100:
                    values[which] = avg
    except (OSError, KeyError, ValueError):
        pass
    return values


def sample(proc=Path('/proc')):
    mem = {}
    for line in (proc / 'meminfo').read_text().splitlines():
        key, _, value = line.partition(':')
        if key in ('MemAvailable', 'MemTotal'):
            number, unit = value.split()
            if unit != 'kB':
                raise ValueError('invalid memory unit')
            mem[key] = int(number)
    if not 0 <= mem['MemAvailable'] <= mem['MemTotal'] or mem['MemTotal'] <= 0:
        raise ValueError('invalid memory sample')
    with (proc / 'stat').open() as f:
        label, *counts = f.readline().split()
    if label != 'cpu' or len(counts) < 8:
        raise ValueError('invalid CPU sample')
    # guest and guest_nice are already included in user and nice.
    ticks = [int(n) for n in counts[:8]]
    oom = None
    try:
        with (proc / 'vmstat').open() as f:
            oom = next((int(row.split()[1]) for row in f if row.startswith('oom_kill ')), None)
    except (OSError, IndexError, ValueError):
        pass
    uptime = float((proc / 'uptime').read_text().split()[0])
    boot = (proc / 'sys/kernel/random/boot_id').read_text().strip()
    if not boot or not math.isfinite(uptime) or uptime < 0 or min(ticks) < 0:
        raise ValueError('invalid counter baseline')
    return {'uptime': uptime, 'boot': boot, 'total_ticks': sum(ticks), 'steal_ticks': ticks[7],
            'oom_kills': oom, 'available_kib': mem['MemAvailable'], 'total_kib': mem['MemTotal'],
            'psi': _pressure(proc)}


def evaluate(current, previous=None):
    """Track independent warning streaks. Missing measurements cannot signal recovery."""
    previous = previous or {}
    before = previous.get('sample', {})
    same_boot = before.get('boot') == current['boot']
    elapsed = current['uptime'] - before['uptime'] if same_boot else None
    consecutive = same_boot and 0 < elapsed <= MAX_GAP
    steal = None
    if consecutive:
        total = current['total_ticks'] - before['total_ticks']
        stolen = current['steal_ticks'] - before['steal_ticks']
        if total > 0 and 0 <= stolen <= total:
            steal = 100 * stolen / total
    oom = None
    if same_boot and elapsed > 0 and before.get('oom_kills') is not None and current['oom_kills'] is not None:
        delta = current['oom_kills'] - before['oom_kills']
        if delta >= 0:
            oom = delta
    available = current['available_kib']
    percent = 100 * available / current['total_kib']
    some, full = current['psi']['some'], current['psi']['full']
    pressure = (some is not None and some >= 10) or (full is not None and full >= 2)
    observed = {
        'low_memory': available < 64 * 1024 or percent < 15,
        'memory_pressure': pressure if pressure or None not in (some, full) else None,
        'cpu_steal': None if steal is None else steal >= 10,
        'oom_kill': None if oom is None else oom > 0,
    }
    active = set(previous.get('active', ())) & set(CONDITIONS) if same_boot else set()
    streaks, alerts, recovered = {}, [], []
    for name, bad in observed.items():
        streak = previous['streaks'][name] if consecutive else 0
        if bad is None or bad == (name in active):
            streak = 0
        else:
            streak += 1
            threshold = 2 if not bad else (1 if name == 'oom_kill' else 3)
            if streak >= threshold:
                if bad:
                    active.add(name)
                    alerts.append(name)
                else:
                    active.remove(name)
                    recovered.append(name)
                streak = 0
        streaks[name] = streak
    state = {'schema': 1, 'sample': current, 'streaks': streaks, 'active': sorted(active)}
    window = previous.get('steal_window', [])[-5:] if consecutive else []
    window = window + [observed['cpu_steal']] if steal is not None else []
    warning = len(window) == 6 and sum(window) >= 3
    state.update(steal_window=window, steal_warning=warning)
    report = {'event': 'resource-health', 'steal_hits': sum(window),
              'steal_samples': len(window), 'steal_warning': warning,
              'steal_warning_started': warning and not previous.get('steal_warning', False), 'level': 'warning' if active or warning else 'info',
              'alerts': alerts, 'active': state['active'], 'recovered': recovered,
              'unknown': [name for name, value in observed.items() if value is None],
              'elapsed_seconds': round(elapsed, 2) if elapsed is not None else None,
              'available_mib': round(available / 1024, 1), 'available_percent': round(percent, 2),
              'psi_memory_avg300': current['psi'], 'oom_kill_delta': oom,
              'cpu_steal_percent': round(steal, 2) if steal is not None else None}
    return state, report


def run(proc=Path('/proc'), path=STATE, *, observe=False):
    if observe:
        return evaluate(sample(proc))[1]
    with lock(path.with_suffix('.lock')):
        current = sample(proc)
        try:
            previous = json.loads(path.read_bytes()) if path.exists() else None
            if previous is not None and previous.get('schema') != 1:
                raise ValueError('unknown state')
            state, report = evaluate(current, previous)
        except (KeyError, TypeError, AttributeError, ValueError, OverflowError):
            state, report = evaluate(current)
            report['baseline_reset'] = True
        save(path, state)
        return report


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--observe', action='store_true', help='Print one sample without reading or updating state')
    try:
        print(json.dumps(run(observe=cli.parse_args().observe), separators=(',', ':')))
    except (OSError, ValueError, IndexError, KeyError, RuntimeError) as error:
        print(json.dumps({'event': 'resource-health', 'level': 'error', 'reason': type(error).__name__}))
        raise SystemExit(1)

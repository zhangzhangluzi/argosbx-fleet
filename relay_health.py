"""Bounded, low-priority relay checks. Persist no proxy credentials or exit IPs."""
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor
import yaml

import ha_s5
import minos_check
import minos_dual
from storage import atomic, lock, save
import unified_lkg

ROOT = Path('/var/lib/argosbx-relay-health')
KERNEL = Path('/opt/argosbx-fleet/tools/mihomo-1.19.36')
PROTOCOLS = ('REAL', 'AT', 'WS')


def edge(host, port):
    """Test the public CF edge separately from authenticated tunnel traffic."""
    start = time.monotonic()
    stage, row = 'dns', {}
    def elapsed():
        return round((time.monotonic()-start)*1000)
    try:
        addresses = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
        row['dns_ms'] = elapsed()
        stage = 'tcp'
        address = addresses[0][4]
        if not ipaddress.ip_address(address[0]).is_global:
            raise ValueError('non-public edge')
        with socket.create_connection(address, timeout=6) as raw:
            row['tcp_ms'] = elapsed()-row['dns_ms']
            stage = 'tls'
            before = elapsed()
            with ssl.create_default_context().wrap_socket(raw, server_hostname=host) as sock:
                row['tls_ms'] = elapsed()-before
                stage = 'http'
                sock.sendall(('GET /cdn-cgi/trace HTTP/1.1\r\nHost: '+host+
                              '\r\nConnection: close\r\n\r\n').encode('ascii'))
                with http.client.HTTPResponse(sock) as response:
                    response.begin()
                    row['status'] = response.status
                    if response.status == 200 and b'colo=' in response.read(4096):
                        stage = 'ok'
    except Exception as error:
        row['error'] = type(error).__name__
    return dict(row, stage=stage, total_ms=elapsed())


def select(profile, aggregate, slot):
    expected = {s.upper() for s in minos_dual.LABELS+minos_dual.EXTRA}
    selected = {}
    for node in aggregate['proxies']:
        label, route, proto = node['name'].split(' · ')
        side = route.split('→')[0]
        if label not in expected or side not in ('US','JP') or proto not in PROTOCOLS:
            raise ValueError('unexpected binding')
        if proto == PROTOCOLS[slot % 3]:
            selected[label+'/'+side+'/'+proto] = node
    if len(selected) != 2*len(expected):
        raise ValueError('missing binding')
    for node in profile['proxies']:
        name = node['name']
        if re.fullmatch(r'(US|JP)-T-CF-(VMess-WS|VLESS-XHTTP)-TLS', name):
            if node['servername'] != node['server'] or not re.fullmatch('[a-z0-9.-]+', node['server']):
                raise ValueError('unexpected edge')
            selected[name] = node
    if len(selected) != 2*len(expected)+4:
        raise ValueError('missing CF binding')
    return selected


def probe(nodes, binary, interface=None):
    import subprocess
    import tempfile
    ports = {}
    config = {'mode':'rule', 'log-level':'silent', 'allow-lan':False, 'tun':{'enable':False},
              'dns':{'enable':False}, 'listeners':[], 'proxies':[], 'rules':['MATCH,REJECT']}
    if interface:
        config['interface-name'] = interface
    for key, raw in nodes.items():
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
            while port in ports:
                with socket.socket() as other:
                    other.bind(('127.0.0.1',0))
                    port = other.getsockname()[1]
        ports[port] = key
        config['proxies'].append(dict(raw, name=key))
        config['listeners'].append(dict(name='p'+str(port),type='mixed',listen='127.0.0.1',
                                        port=port,proxy=key))
    def once(port):
        started = time.monotonic()
        try:
            result = minos_check.trace(port)
        except Exception:
            result = None
        return result, round((time.monotonic()-started)*1000)
    with tempfile.TemporaryDirectory() as directory:
        args = [str(binary),'-d','.', '-f','profile.yaml']
        atomic(Path(directory)/'profile.yaml',yaml.safe_dump(config))
        with subprocess.Popen(args, cwd=directory, env={'PATH':'/usr/bin:/bin','HOME':directory},
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as core:
            try:
                time.sleep(1)
                if core.poll() is not None:
                    raise ValueError('isolated client failed')
                with ThreadPoolExecutor(2) as pool:
                    results = dict(zip(ports.values(), pool.map(once, ports)))
                if core.poll() is not None:
                    raise ValueError('isolated client stopped')
                return results
            finally:
                if core.poll() is None:
                    core.terminate()
                    try:
                        core.wait(4)
                    except subprocess.TimeoutExpired:
                        core.kill()


def evaluate(previous, results, secret, now):
    state = dict(previous)
    changes, failures, exits = [], [], {}
    anchors = {}
    for name, saved in previous.items():
        if '/' in name and saved.get('baseline'):
            anchors.setdefault(name.split('/')[0],saved['baseline'])
    sides = {}
    for key, (value, ms) in results.items():
        old = previous.get(key, {})
        digest = old.get('baseline')
        if value:
            current = hmac.digest(secret, value[0].encode(), 'sha256').hex()
            if '/' in key:
                label,side,_ = key.split('/')
                sides.setdefault(label,set()).add(side)
                digest = anchors.setdefault(label,current)
            digest = digest or current
            if current != digest:
                changes.append(key)
            if '/' in key:
                exits.setdefault(key.split('/')[0], set()).add(current)
        else:
            failures.append(key)
        state[key] = dict(baseline=digest, ms=ms, failures=0 if value else old.get('failures',0)+1,
                          last_success=now if value else old.get('last_success'), checked=now)
    unique = {v for group in exits.values() for v in group}
    matched = len(unique)==len(exits) and all(len(v)==1 for v in exits.values())
    matched = matched and all(sides.get(k.split('/')[0]) == {'US','JP'} for k in results if '/' in k)
    report = dict(event='relay-health', checked=len(results), failed=failures, changed=changes,
                  distinct=len(unique), paired=matched,
                  repeated=[k for k in failures if state[k]['failures']>=2],
                  ms={k:state[k]['ms'] for k in results})
    return state, report


def confirm_failures(nodes, results, kernel):
    # Keep the first evidence. A changed exit is never hidden by a retry.
    failed = {k:nodes[k] for k,(address,_) in results.items() if not address and '/' in k}
    if not failed:
        return results, {}
    time.sleep(1)
    retry = probe(failed, kernel)
    if retry.keys() != failed.keys():
        raise ValueError('incomplete retry')
    return {**results, **retry}, {k:results[k][1] for k in failed}


def run():
    ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    with lock(ROOT/'lock'):
        now = int(time.time())
        key, history = ROOT/'salt', ROOT/'history.json'
        if not key.exists() and not history.exists():
            atomic(key, secrets.token_bytes(32))
        previous = json.loads(history.read_bytes()) if history.exists() else {}
        raw = ha_s5._read(ha_s5.FILES/'clash.yaml', limit=ha_s5.MAX_FILE)
        ha_s5.require(ha_s5.sha(raw)==ha_s5.approved_hashes(ha_s5.pin())['clash'])
        meta, files = unified_lkg.load(unified_lkg.PUBLIC)
        if not 0 <= now-meta['created'] < unified_lkg.MAX_AGE:
            raise ValueError('expired unified profile')
        nodes = select(yaml.safe_load(files['clash.yaml']),yaml.safe_load(raw),now//1800)
        edges = {k[:2]:edge(n['server'], n['port']) for k,n in nodes.items() if 'XHTTP' in k}
        results = probe(nodes,KERNEL)
        results, initial = confirm_failures(nodes, results, KERNEL)
        state, report = evaluate(previous,results,key.read_bytes(),now)
        report['first_failure_ms'] = initial
        report['retry_recovered'] = [k for k in initial if results[k][0]]
        report['edges'] = edges
        report['level'] = 'warning' if (report['failed'] or report['changed'] or not report['paired']
            or any(e['stage']!='ok' for e in edges.values())) else 'info'
        save(history,state)
        print(json.dumps(report,separators=(',',':')))


if __name__=='__main__':
    try:
        run()
    except Exception as error:
        print('relay-health failed '+type(error).__name__,file=sys.stderr)
        raise SystemExit(1)

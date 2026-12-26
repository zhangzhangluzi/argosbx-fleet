"""Check membership and reachability without ranking candidates or changing the host VPN."""
import concurrent.futures
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time

import yaml
from minos_dual import collection_labels, SIDES, PROTOCOLS, require


def trace(port):
    p=subprocess.run(['curl','-q','-fsS','--max-time','12','--noproxy','',
                      '--proxy','http://127.0.0.1:'+str(port),
                      'https://www.cloudflare.com/cdn-cgi/trace'],capture_output=True,timeout=16)
    if p.returncode:
        return None
    data=dict(line.split('=',1) for line in p.stdout.decode().splitlines() if '=' in line)
    if not data.get('ip') or not ipaddress.ip_address(data['ip']).is_global or not data.get('loc'):
        return None
    return data['ip'],data['loc']


def receipt(entries,results):
    labels=collection_labels(entries)
    locations={s:{} for s in SIDES}
    for k in labels:
        for side in SIDES:
            addresses={results[side,k,proto] for proto in PROTOCOLS}
            require(None not in addresses and len(addresses)==1)
            locations[side][k]=next(iter(addresses))[1]
    for side in SIDES:
        require(len({results[side,k,'WS'][0] for k in labels})==len(labels))
    for k in labels:
        require(results['us',k,'WS']==results['jp',k,'WS'])
    digest=hashlib.sha256(json.dumps(entries,sort_keys=True).encode()).hexdigest()
    return {'hash':digest,'locations':locations}


def check(entries,kernel,interface=None,*,expected=None,progress=None,only=None):
    labels=collection_labels(entries)
    if only is not None:
        require(only in labels)
        labels=(only,)
    config={'mode':'rule','allow-lan':False,'log-level':'silent','tun':{'enable':False},
            'dns':{'enable':False},'listeners':[],'proxies':[],'rules':['MATCH,REJECT']}
    if interface:
        socket.if_nametoindex(interface)
        config['interface-name']=interface
    ports={}
    with tempfile.TemporaryDirectory() as tmp:
        for k in labels:
            for side in SIDES:
                for proto in PROTOCOLS:
                    n=dict(entries[side][k][proto],name=k+'-'+side+'-'+proto)
                    port=None
                    while not port or port in ports:
                        with socket.socket() as sock:
                            sock.bind(('127.0.0.1',0))
                            port=sock.getsockname()[1]
                    ports[port]=(side,k,proto)
                    config['listeners'].append(dict(name='l'+str(port),type='mixed',
                        listen='127.0.0.1',port=port,proxy=n['name']))
                    config['proxies'].append(n)
        (Path(tmp)/'profile.yaml').write_text(yaml.safe_dump(config))
        proc=subprocess.Popen([str(kernel.resolve()),'-d','.','-f','profile.yaml'],cwd=tmp,
            env={'HOME':tmp,'PATH':'/usr/bin:/bin'},stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            time.sleep(1)
            require(proc.poll() is None)
            with concurrent.futures.ThreadPoolExecutor(3) as pool:
                results={ports[p]:v for p,v in zip(ports,pool.map(trace,ports))}
                retries=[p for p in ports if not results[ports[p]]]
                for p,v in zip(retries,pool.map(trace,retries)):
                    print('retry',*ports[p],bool(v))
                    results[ports[p]]=v
            if progress:
                progress(results)
            if expected is not None:
                for (side,key,proto),result in results.items():
                    require(result is not None and result[0]==expected[key])
            if only is not None:
                require(expected is not None and len(results)==6 and len(set(results.values()))==1)
                return
            return receipt(entries,results)
        finally:
            proc.terminate()
            try:
                proc.wait(4)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

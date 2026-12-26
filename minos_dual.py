"""Minos dual ingress. Only client endpoints are included in subscription data."""
import argparse
import base64
import copy
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import uuid
from urllib.parse import quote, urlencode, urlsplit

import yaml

LABELS = ('t1-61','t1-46','t1-11','t1-32','t1-22','t1-19','t1-16','t1-2')
EXTRA = ('t1-1','t1-4','t1-8','t1-9','t1-10','t1-12','t1-14','t1-17')
EXTRA_PORTS = {'REAL':2453, 'AT':2454, 'WS':2455}
SIDES = ('us', 'jp')
PROTOCOLS = ('WS', 'REAL', 'AT')
REAL_PORT, AT_PORT, WS_PORT = 2451, 2452, 19385
CHECK_URL = 'https://www.gstatic.com/generate_204'
T1 = 't1-all'


def require(value):
    if not value:
        raise ValueError('Minos binding validation failed')


def collection_labels(entries):
    require(set(entries)==set(SIDES))
    for labels in (LABELS, LABELS+EXTRA):
        if all(set(entries[s])==set(labels) for s in SIDES):
            return labels
    raise ValueError('Incomplete or inconsistent relay membership')


def new_identity(meta, keypair, extra=False):
    return dict(meta, private=keypair[0], public=keypair[1], short=secrets.token_hex(8),
                path='/mws/' + secrets.token_urlsafe(24),
                users={k: dict(real=str(uuid.uuid4()), at=secrets.token_urlsafe(32),
                               ws=str(uuid.uuid4())) for k in (EXTRA if extra else LABELS)})


def server_config(identity, upstreams, extra=False):
    labels = EXTRA if extra else LABELS
    require(set(upstreams) == set(identity['users']) == set(labels))
    users = identity['users']
    real = dict(type='vless', tag='real', listen='0.0.0.0', listen_port=REAL_PORT,
                users=[dict(name=k, uuid=users[k]['real'], flow='xtls-rprx-vision') for k in labels],
                tls=dict(enabled=True, server_name=identity['sni'], reality=dict(
                    enabled=True, handshake=dict(server=identity['sni'], server_port=443),
                    private_key=identity['private'], short_id=[identity['short']])))
    at = dict(type='anytls', tag='at', listen='0.0.0.0', listen_port=AT_PORT,
              users=[dict(name=k, password=users[k]['at']) for k in labels],
              tls=dict(enabled=True, certificate_path='/run/argosbx-t1/cert.crt',
                       key_path='/run/argosbx-t1/private.key'))
    ins = [real, at]
    if extra or identity['side'] == 'jp':
        ins.append(dict(type='vmess', tag='ws', listen='127.0.0.1', listen_port=WS_PORT,
                        users=[dict(name=k, uuid=users[k]['ws']) for k in labels],
                        transport=dict(type='ws', path=identity['path'])))
    if extra:
        # Dedicated TLS listeners leave Caddy and all existing streams untouched.
        for item in ins:
            item.update(listen='0.0.0.0',listen_port=EXTRA_PORTS[item['tag'].upper()])
        at['tls'].update(certificate_path='/run/argosbx-t1-extra/cert.crt',
                         key_path='/run/argosbx-t1-extra/private.key')
        ins[-1]['tls']=dict(at['tls'],alpn=['http/1.1'])
    outs, rules = [], [dict(network='udp', action='reject'), dict(ip_is_private=True, action='reject')]
    # Keep the private-address check after resolution and before the per-user routes.
    rules.insert(1, dict(auth_user=list(labels),
        domain=['pubmed.ncbi.nlm.nih.gov', 'pmc.ncbi.nlm.nih.gov'],
        action='resolve', server='gateway-dns', strategy='ipv4_only'))
    for k in labels:
        require(upstreams[k]['type']=='socks' and upstreams[k]['version']=='5')
        out = dict(upstreams[k], tag='out-'+k)
        outs.append(out)
        rules.append(dict(auth_user=[k], action='route', outbound=out['tag']))
    rules.append(dict(action='reject'))
    return dict(log=dict(disabled=True), dns=dict(servers=[dict(type='local',tag='gateway-dns')]),
                inbounds=ins, outbounds=outs, route=dict(rules=rules))


def client_endpoints(identity, extra=False):
    labels = EXTRA if extra else LABELS
    require(set(identity['users']) == set(labels))
    routes = {}
    for k in labels:
        u = identity['users'][k]
        base = dict(server=identity['address'], udp=False)
        real = dict(base, type='vless', port=REAL_PORT, uuid=u['real'], network='tcp',
                    flow='xtls-rprx-vision', tls=True, servername=identity['sni'])
        real['client-fingerprint']='chrome'
        real['reality-opts']={'public-key':identity['public'], 'short-id':identity['short']}
        at = dict(base, type='anytls', port=AT_PORT, password=u['at'], sni=identity['at_sni'])
        at['client-fingerprint']='chrome'
        routes[k]={'REAL':real,'AT':at}
        if extra or identity['side']=='jp':
            ws=dict(base,type='vmess',port=8443,uuid=u['ws'],network='ws',tls=True,
                    cipher='auto',alterId=0,servername=identity['host'])
            ws['ws-opts']=dict(path=identity['path'], headers={'Host':identity['host']})
            routes[k]['WS']=ws
        if extra:
            for protocol, node in routes[k].items():
                node['port']=EXTRA_PORTS[protocol]
            ws['servername']=identity['at_sni']
            ws['ws-opts']['headers']['Host']=ws['servername']
            ws['alpn']=['http/1.1']
    return routes


def sr_uri(n):
    host=n['server']+':'+str(n['port'])
    name=quote(n['name'],safe='')
    if n['type']=='vmess':
        data=dict(v='2',ps=n['name'],add=n['server'],port=str(n['port']),id=n['uuid'],aid='0',
                  scy='auto',net='ws',type='none',host=n['servername'],path=n['ws-opts']['path'],
                  tls='tls',sni=n['servername'])
        return 'vmess://'+base64.b64encode(json.dumps(data,ensure_ascii=False).encode()).decode()
    if n['type']=='anytls':
        return 'anytls://'+quote(n['password'],safe='')+'@'+host+'?'+urlencode(
            {'sni':n['sni'],'allowInsecure':0,'fp':'chrome'})+'#'+name
    opts=n['reality-opts']
    return 'vless://'+n['uuid']+'@'+host+'?'+urlencode(dict(
        encryption='none',security='reality',type='tcp',flow=n['flow'],sni=n['servername'],
        fp='chrome',pbk=opts['public-key'],sid=opts['short-id']))+'#'+name


def remote_controls():
    from dns_policy import REMOTE_CONTROL_DOMAINS, REMOTE_CONTROL_RULE, STAR_HOST
    return dict(domains=[*REMOTE_CONTROL_DOMAINS, 'kukuvm.com', STAR_HOST.removeprefix('+.')],
                process=REMOTE_CONTROL_RULE)


def apply_t1_dns(config, stash, controls):
    # Called by both the local builder and the remote snapshot renderer.
    # Never merge a previous fallback or stale resolver into T1.
    domains = ('localhost', 'local', 'lan', 'home.arpa', *controls['domains'])
    policy = {'+.' + domain: ['system'] for domain in domains}
    upstreams = ['https://' + ip + '/dns-query' + ('' if stash else '#Minos')
                 for ip in ('1.1.1.1', '8.8.8.8')]
    dns = {'enable': True, 'ipv6': False, 'nameserver': upstreams,
           'nameserver-policy': policy}
    if stash:
        dns['follow-rule'] = True
    else:
        dns['enhanced-mode'] = 'redir-host'
        dns['prefer-h3'] = False
    config['dns'] = dns

    # Local resolution and direct connections use the same suffixes. Keep the
    # existing IP exceptions, including LAN DNS, before the public DNS guard.
    original = config['rules']
    require(original[-1] == 'MATCH,Minos' and not config.get('rule-providers'))
    local = ['DOMAIN-SUFFIX,' + domain + ',DIRECT' for domain in domains]
    networks = [r for r in original if r.startswith(('IP-CIDR,', 'IP-CIDR6,'))]
    require(networks and all(r.endswith(',DIRECT,no-resolve') for r in networks))
    config['rules'] = local + networks + ['DST-PORT,53,REJECT']
    if not stash:
        # Protect app-owned P2P without exempting shared STUN domains or ports.
        config['rules'].extend([controls['process'], 'PROCESS-NAME,kuku-mux,DIRECT',
                                'NETWORK,UDP,REJECT'])
    config['rules'].append('MATCH,Minos')


def render(base, entries, locations, controls=None):
    if controls is None:
        controls = remote_controls()
    labels=collection_labels(entries)
    require(set(locations)==set(SIDES))
    for side in SIDES:
        require(set(entries[side])==set(labels)==set(locations[side]))
    result, nodes, groups = {}, [], []
    seen=set()
    for key in labels:
        names=[]
        for proto in PROTOCOLS:
            for side in SIDES:
                parts=entries[side][key]
                require(set(parts)==set(PROTOCOLS))
                n=copy.deepcopy(parts[proto])
                require(n['type']=={'WS':'vmess','AT':'anytls','REAL':'vless'}[proto])
                # DoH via Minos must never need a DNS lookup to bootstrap Minos.
                require(isinstance(n['server'], str) and ipaddress.IPv4Address(n['server']).is_global)
                ident=n.get('uuid') or n.get('password')
                require(ident and ident not in seen and n['udp'] is False)
                seen.add(ident)
                loc=locations[side][key]
                require(len(loc)==2 and loc.isascii() and loc.isalpha() and loc.isupper())
                n['name']=f'{key.upper()} · {side.upper()}→{loc} · {proto}'
                names.append(n['name'])
                nodes.append(n)
        groups.append(dict(name=key.upper(),type='url-test',proxies=names,url=CHECK_URL,
                           interval=1800,lazy=True,timeout=6000,tolerance=150))
    selector=dict(name='Minos',type='select',proxies=[k.upper() for k in labels])
    for name in ('clash.yaml','stash.yaml'):
        config=copy.deepcopy(base[name])
        config['proxies']=nodes
        # Stash otherwise tests every nested node on the parent's 600 s schedule.
        root=dict(selector, interval=-1, lazy=True) if name=='stash.yaml' else selector
        config['proxy-groups']=[root]+groups
        apply_t1_dns(config, name=='stash.yaml', controls)
        result[name]=yaml.safe_dump(config,sort_keys=False,allow_unicode=True)
    result['shadowrocket.txt']=base64.b64encode('\n'.join(map(sr_uri,nodes)).encode()).decode()+'\n'
    return result


def public_meta(d,side):
    import fleet
    s=fleet.servers(d)[side]
    sub=urlsplit(s['subscription']['url'])
    require(side in SIDES and sub.port==8443 and sub.scheme=='https')
    return dict(side=side,host=sub.hostname,address=s['ipv4'],
                sni=s['protocols']['reality']['sni'],at_sni=s['protocols']['anytls']['sni'])


def rpc(d,side,action,**data):
    import fleet
    import gzip
    req=dict(action=action,meta=public_meta(d,side),**data)
    folder=Path(__file__).parent
    code=(Path(__file__).read_text().split('\n# END SHARED')[0]+'\n'+
          (folder/'minos_dual_remote.py').read_text())
    a=fleet.ssh_args(side,d)
    a[2]='none'
    cmd="""python3 -c 'import json,sys,gzip;r=gzip.decompress(sys.stdin.buffer.read());q,c=r.split(bytes([10]),1);request=json.loads(q);exec(c)'"""
    proc=subprocess.run(a+[cmd],input=gzip.compress(json.dumps(req).encode()+b'\n'+code.encode()),
                        capture_output=True,timeout=150)
    if proc.returncode:
        raise RuntimeError(side+' SSH failure '+str(proc.returncode))
    resp=json.loads(proc.stdout)
    if 'error' in resp:
        raise RuntimeError(side+' '+resp['error'])
    return resp


# END SHARED


def get_entries(d):
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(2) as pool:
        results=pool.map(lambda i:rpc(d,i,'read')['endpoints'],SIDES)
        entries=dict(zip(SIDES,results))
    labels=collection_labels(entries)
    for side in SIDES:
        meta=public_meta(d,side)
        for k in labels:
            for p in PROTOCOLS:
                node=entries[side][k][p]
                require(node['server']==meta['address'])
                ports=EXTRA_PORTS if k in EXTRA else dict(WS=8443,REAL=REAL_PORT,AT=AT_PORT)
                require(node['port']==ports[p])
    return entries


def make_docs(entries,proof):
    import minos
    digest=hashlib.sha256(json.dumps(entries,sort_keys=True).encode()).hexdigest()
    require(proof['hash']==digest)
    first=entries['us'][LABELS[0]]['WS']
    route=dict(key=LABELS[0],address=first['server'],host=first['servername'],
               uid=first['uuid'],path=first['ws-opts']['path'])
    base={name:minos.profile(route,stash=stash) for name,stash in [('clash.yaml',False),('stash.yaml',True)]}
    return render(base,entries,proof['locations'])


def validate_profile(docs,validator):
    if not validator.is_file():
        raise ValueError('Store framework checker required')
    result=subprocess.run([str(validator.resolve())],input=docs['clash.yaml'].encode(),capture_output=True,timeout=40)
    require(result.returncode==0)


def main():
    import fleet
    import time
    parser=argparse.ArgumentParser()
    parser.add_argument('action',choices=('setup','setup-extra','prepare','publish','rollback','check'))
    parser.add_argument('--inventory',required=True)
    parser.add_argument('--proof',type=Path)
    parser.add_argument('--validator',type=Path)
    parser.add_argument('--kernel',type=Path)
    parser.add_argument('--interface')
    args=parser.parse_args()
    d=fleet.read(args.inventory)
    if args.action=='setup-extra':
        import getpass
        import minos
        src={}
        for k in EXTRA:
            item=minos.upstream(getpass.getpass(k+' SOCKS5 URI (hidden): '))
            if item['server']=='proxy.ipdeep.com':
                item['domain_resolver']=dict(server='gateway-dns',strategy='ipv4_only')
            src[k]=item
        sync=Path(__file__).with_name('minos_cert_sync.py').read_text()
        for side in SIDES:
            print(side,rpc(d,side,'install-extra',upstreams=src,sync=sync)['created'])
        return
    if args.action=='setup':
        src=rpc(d,'us','sources')['upstreams']
        sync=Path(__file__).with_name('minos_cert_sync.py').read_text()
        for side in SIDES:
            v=rpc(d,side,'install',upstreams=src,sync=sync)
            print(side,'installed' if v['created'] else 'already installed')
        return
    if args.action=='rollback':
        print(rpc(d,'us','rollback'))
        return
    if not args.proof:
        parser.error('provide a private --proof path')
    entries=get_entries(d)
    if args.action=='check':
        from minos_check import check
        if not args.kernel:
            parser.error('--kernel is required')
        proof=check(entries,args.kernel,args.interface)
        with os.fdopen(os.open(args.proof,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),'w') as f:
            json.dump(proof,f)
        print('verified',len(collection_labels(entries))*6,'routes')
        return
    if not args.validator:
        parser.error('--validator is required')
    require(0<=time.time()-args.proof.stat().st_mtime<3600)
    proof=json.loads(args.proof.read_text())
    docs=make_docs(entries,proof)
    validate_profile(docs,args.validator)
    print('Store parser OK')
    if args.action=='publish':
        print(rpc(d,'us','publish',entries=entries,proof=proof,controls=remote_controls(),expected={
            k:hashlib.sha256(v.encode()).hexdigest() for k,v in docs.items()}))


if __name__=='__main__':
    main()

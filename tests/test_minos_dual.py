import unittest
import json
import base64
import copy
import yaml
import minos
from minos_dual import (LABELS, SIDES, server_config, client_endpoints, new_identity, render,
                        CHECK_URL)


class Dual(unittest.TestCase):
    def setUp(self):
        self.r=minos.new_route('us-01','example.com','1.1.1.1',19386)
        self.base={name:yaml.safe_load(text) for name,text in minos.files(self.r).items() if name.endswith('.yaml')}
        self.p={}
        self.locs={}
        self.ids={}
        self.up={k:minos.upstream('socks5://user-'+k+':sample@proxy.ipdeep.com:7085') for k in LABELS}
        for side in SIDES:
            m=dict(side=side,sni='example.org',at_sni='example.com',host='example.com',address='1.1.1.1')
            identity=new_identity(m,('example-private','example-public'))
            self.ids[side]=identity
            self.p[side]=client_endpoints(identity)
            self.locs[side]=dict.fromkeys(LABELS,'US')
        for k in LABELS:
            r=minos.new_route(k,'example.com','1.1.1.1',19386)
            self.p['us'][k]['WS']=minos.profile(r)['proxies'][0]

    def test_mapping(self):
        for side in SIDES:
            config=server_config(self.ids[side],self.up)
            self.assertEqual(len(config['inbounds']),2 if side=='us' else 3)
            for item in config['inbounds']:
                self.assertEqual([x['name'] for x in item['users']],list(LABELS))
            self.assertEqual(config['route']['rules'][-1],{'action':'reject'})
            by_tag={r['tag']:r['username'] for r in config['outbounds']}
            for rule in config['route']['rules'][3:-1]:
                key,=rule['auth_user']
                self.assertEqual(by_tag[rule['outbound']],'user-'+key)

    def test_groups(self):
        docs=render(self.base,self.p,self.locs)
        self.assertNotIn('example-private',str(docs))
        self.assertNotIn('user-t1-',str(docs))
        for fmt in self.base:
            c=yaml.safe_load(docs[fmt])
            sel,*groups=c['proxy-groups']
            if fmt=='stash.yaml':
                self.assertEqual(sel.pop('interval'),-1)
                self.assertTrue(sel.pop('lazy'))
            self.assertEqual(sel,dict(type='select',name='Minos',proxies=[k.upper() for k in LABELS]))
            self.assertEqual(len(groups),8)
            self.assertEqual(len(c['proxies']),48)
            self.assertEqual(c['rules'][-1], 'MATCH,Minos')
            self.assertNotIn('rule-providers',c)
            self.assertNotIn('fake-ip',docs[fmt])
            for k,g in zip(LABELS,groups):
                self.assertEqual(g['type'],'url-test')
                self.assertEqual((g['interval'],g['timeout'],g['lazy'],g['tolerance'],g['url']),(1800,6000,True,150,CHECK_URL))
                self.assertEqual(len(g['proxies']),6)
                self.assertTrue(all(n.startswith(k.upper()+' · ') for n in g['proxies']))
            self.assertEqual([n for g in groups for n in g['proxies']],[n['name'] for n in c['proxies']])
        sr=base64.b64decode(docs['shadowrocket.txt']).splitlines()
        for scheme in (b'vmess',b'anytls',b'vless'):
            self.assertEqual(sum(s.startswith(scheme+b'://') for s in sr),16)

    def test_dns_and_remote(self):
        import re
        docs = render(self.base, self.p, self.locs)
        for name in self.base:
            stash = name == 'stash.yaml'
            cfg = yaml.safe_load(docs[name])
            dns, rules = cfg['dns'], cfg['rules']
            self.assertEqual(dns['nameserver'], [
                'https://' + ip + '/dns-query' + ('' if stash else '#Minos')
                for ip in ('1.1.1.1', '8.8.8.8')])
            self.assertFalse(dns['ipv6'])
            self.assertNotIn('fallback', dns)
            self.assertNotIn('direct-nameserver', dns)
            policy = dns['nameserver-policy']
            for host in ('lan','local','localhost','home.arpa','kukuvm.com','todesk.com',
                         'uuyc.163.com','oray.com','starvpn.cn'):
                self.assertEqual(policy['+.' + host], ['system'])
                self.assertIn('DOMAIN-SUFFIX,' + host + ',DIRECT', rules)
            for host in ('app.theminos.ai','chatgpt.com','scholar.google.com','api.openai.com',
                         'baidu.com','upload.example.org','kukuvm.com.example.org','ts.net'):
                self.assertFalse(any(('.' + host).endswith(k[1:]) for k in policy))
            self.assertEqual(len(set(rules)),len(rules))
            guard=rules.index('DST-PORT,53,REJECT')
            self.assertLess(rules.index('IP-CIDR,192.168.0.0/16,DIRECT,no-resolve'),guard)
            proc=[r for r in rules if r.startswith('PROCESS-')]
            if stash:
                self.assertTrue(dns['follow-rule'])
                self.assertFalse(proc)
            else:
                self.assertEqual(dns['enhanced-mode'],'redir-host')
                self.assertFalse(dns['prefer-h3'])
                expr=proc[0].split(',')[1]
                for binary in ('kuku-remote-app','UURemoteDaemon','ToDesk_Service','Sunlogin','stars'):
                    self.assertRegex(binary,expr)
                for binary in ('Minos','Codex','Google Chrome','starsHelper','kuku-fake'):
                    self.assertNotRegex(binary,expr)
                self.assertLess(guard,rules.index(proc[0]))
                self.assertLess(rules.index(proc[-1]),rules.index('NETWORK,UDP,REJECT'))

    def test_snapshot_rebuild(self):
        from minos_dual import remote_controls
        docs = render(self.base,self.p,self.locs)
        previous = {name:yaml.safe_load(docs[name]) for name in self.base}
        for profile in previous.values():
            profile['dns']['fallback']=['system']
            profile['dns']['nameserver-policy']['+.com']=['system']
        self.assertEqual(docs,render(previous,self.p,self.locs,remote_controls()))
        self.p['us'][LABELS[0]]['WS']['server']='entry.example.com'
        with self.assertRaises(ValueError):
            render(previous,self.p,self.locs)

    def test_invalid(self):
        for change in ('duplicate','missing','location'):
            p=copy.deepcopy(self.p)
            locs=copy.deepcopy(self.locs)
            if change=='duplicate':
                p['jp']['t1-2']['AT']=p['us']['t1-61']['AT']
            elif change=='missing':
                del p['jp']['t1-2']['WS']
            else:
                locs['us']['t1-61']=''
            with self.assertRaises(ValueError):
                render(self.base,p,locs)

    def test_proof(self):
        from minos_check import receipt
        results={(s,k,p):(str(i),'US') for i,k in enumerate(LABELS) for s in SIDES
                 for p in ('REAL','AT','WS')}
        r=receipt(self.p,results)
        self.assertEqual(r['locations'],self.locs)
        for val in (None,('42','US'),('0','US')):
            changed=dict(results)
            changed['jp','t1-2','WS']=val
            with self.assertRaises(ValueError):
                receipt(self.p,changed)
        for proto in ('REAL','AT','WS'):
            results['jp','t1-2',proto]=('42','US')
        with self.assertRaises(ValueError):
            receipt(self.p,results)

    def test_rollback(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        ns={'__name__':'dual_test'}
        code=Path('minos_dual.py').read_text().split('\n# END SHARED')[0]
        exec(code+'\n'+Path('minos_dual_remote.py').read_text(),ns)
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            old=root/'current'
            old.mkdir()
            new=root/'stage'
            new.mkdir()
            (old/'content').write_text('old')
            (new/'content').write_text('new')
            def exchange(a,b):
                t=root/'x'
                a.rename(t)
                b.rename(a)
                t.rename(b)
            def failed(*args):
                raise RuntimeError()
            ns.update(COL=old,cid=lambda:42,exchange=exchange,local_verify=failed)
            marker=root/'live.json'
            with self.assertRaises(RuntimeError):
                ns['switch_snapshot'](new,{},{},marker,{'active':'new'})
            self.assertFalse(marker.exists())
            self.assertEqual((old/'content').read_text(),'old')
            ns['local_verify']=lambda *args:None
            ns['switch_snapshot'](new,{},{},marker,{'active':'new'})
            self.assertEqual((old/'content').read_text(),'new')
            ns['switch_snapshot'](new,{},{},marker,None)
            self.assertFalse(marker.exists())
            self.assertEqual((old/'content').read_text(),'old')

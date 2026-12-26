import base64
import copy
import json
from pathlib import Path
import unittest
import yaml
import minos
import minos_dual as m
import minos_check as mc


class Extra(unittest.TestCase):
    def setUp(self):
        self.ns={'__name__':'test'}
        exec(Path('minos_dual.py').read_text().split('\n# END SHARED')[0]+'\n'+
             Path('minos_dual_remote.py').read_text(),self.ns)
        entries={}; loc={}; self.ident={}
        for side in m.SIDES:
            meta=dict(side=side,host='example.com',address='1.1.1.1',
                      at_sni='example.com',sni='example.org')
            identity=m.new_identity(meta,('priv','pub'))
            entries[side]=m.client_endpoints(identity)
            self.ident[side]=m.new_identity(meta,('priv2','pub2'),True)
            loc[side]=dict.fromkeys(m.LABELS,'US')
        for k in m.LABELS:
            r=minos.new_route(k,'example.com','1.1.1.1',19386)
            entries['us'][k]['WS']=minos.profile(r)['proxies'][0]
        self.base={n:yaml.safe_load(t) for n,t in minos.files(r).items() if n.endswith('yaml')}
        self.old=m.render(self.base,entries,loc)
        for s in m.SIDES:
            entries[s].update(m.client_endpoints(self.ident[s],True))
            loc[s].update(dict.fromkeys(m.EXTRA,'US'))
        self.entries=entries
        self.loc=loc
        self.docs=m.render(self.base,entries,loc)

    def test_additive(self):
        preserve=self.ns['preserve_existing']
        preserve(self.old,self.docs)
        for fmt in self.base:
            profile=yaml.safe_load(self.docs[fmt])
            groups=profile['proxy-groups']
            self.assertEqual(len(groups),17)
            self.assertEqual(len(profile['proxies']),96)
            self.assertEqual(groups[0]['proxies'],[k.upper() for k in m.LABELS+m.EXTRA])
            self.assertEqual([p for g in groups[1:] for p in g['proxies']],
                             [n['name'] for n in profile['proxies']])
            for g in groups[1:]:
                self.assertEqual(len(g['proxies']),6)
                self.assertTrue(all(p.startswith(g['name']+' · ') for p in g['proxies']))
        uris=base64.b64decode(self.docs['shadowrocket.txt']).splitlines()
        self.assertEqual(len(uris),96)
        for i,uri in enumerate(uris):
            if uri.startswith(b'vmess://'):
                node=json.loads(base64.b64decode(uri.split(b'://')[1]))
                self.assertEqual(node['port'],'8443' if i<48 else '2455')
        corrupt=self.docs.copy()
        profile=yaml.safe_load(corrupt['stash.yaml'])
        profile['proxies'][0]['uuid']='changed'
        corrupt['stash.yaml']=yaml.safe_dump(profile)
        with self.assertRaises(ValueError):
            preserve(self.old,corrupt)
        with self.assertRaises(ValueError):
            preserve(self.docs,self.old)

    def test_extra_unit(self):
        files=self.ns['extra_units']()
        self.assertEqual(len(files),3)
        self.assertTrue(set(files).isdisjoint(self.ns['unit_files']()))
        self.assertNotIn('argosbx-t1/',str(files))
        ups={k:minos.upstream('socks5://user-'+k+':sample@proxy.ipdeep.com:7085') for k in m.EXTRA}
        for s in m.SIDES:
            cfg=m.server_config(self.ident[s],ups,True)
            self.assertEqual([x['listen_port'] for x in cfg['inbounds']],[2453,2454,2455])
            for inbound in cfg['inbounds']:
                self.assertTrue(inbound['tls']['enabled'])
                for user in inbound['users']:
                    k=user['name']
                    node=self.entries[s][k][inbound['tag'].upper()]
                    self.assertEqual(node['port'],inbound['listen_port'])
                    self.assertEqual(user.get('uuid',user.get('password')),node.get('uuid',node.get('password')))
            self.assertEqual([(r['auth_user'][0],r['outbound']) for r in cfg['route']['rules'][3:-1]],
                             [(k,'out-'+k) for k in m.EXTRA])
            self.assertEqual(cfg['route']['rules'][-1],{'action':'reject'})

    def test_incomplete_and_duplicate(self):
        r={(s,k,p):(str(i),'US') for i,k in enumerate(m.LABELS+m.EXTRA)
           for s in m.SIDES for p in m.PROTOCOLS}
        self.assertEqual(mc.receipt(self.entries,r)['locations'],self.loc)
        for s in m.SIDES:
            for p in m.PROTOCOLS:r[s,m.EXTRA[0],p]=('0','US')
        with self.assertRaises(ValueError):mc.receipt(self.entries,r)
        del self.entries['jp'][m.EXTRA[0]]
        with self.assertRaises(ValueError):m.render(self.base,self.entries,self.loc)


class PaperResolution(unittest.TestCase):
    def verify_policy(self,cfg,users):
        rules=cfg['route']['rules']
        self.assertEqual(rules[:3],[
            {'network':'udp','action':'reject'},
            {'action':'resolve','domain':['pubmed.ncbi.nlm.nih.gov','pmc.ncbi.nlm.nih.gov'],
             'auth_user':list(users),'strategy':'ipv4_only','server':'gateway-dns'},
            {'ip_is_private':True,'action':'reject'}])
        self.assertEqual(cfg['dns'],{'servers':[{'type':'local','tag':'gateway-dns'}]})
        self.assertEqual(sum(r['action']=='resolve' for r in rules),1)

    def test_both_batches_both_sites(self):
        for extra,labels in ((False,m.LABELS),(True,m.EXTRA)):
            for side in m.SIDES:
                meta=dict(side=side,host='example.com',address='1.1.1.1',sni='example.org',at_sni='example.com')
                identity=m.new_identity(meta,('private','public'),extra)
                ups={k:minos.upstream('socks5://user-'+k+':sample@8.8.8.8:7085') for k in labels}
                cfg=m.server_config(identity,ups,extra)
                self.verify_policy(cfg,labels)
                self.assertEqual([r['outbound'] for r in cfg['route']['rules'][3:-1]],['out-'+k for k in labels])
                self.assertEqual(cfg['route']['rules'][-1],{'action':'reject'})

    def test_dedicated_ws(self):
        for k in m.LABELS:
            key='us-01' if k=='t1-61' else k
            route=dict(minos.new_route(key,'example.org','1.1.1.1',19386),label=k,collection_only=True)
            for addr in ('8.8.8.8','proxy.ipdeep.com'):
                cfg=minos.inbound(route,minos.upstream('socks5://example:sample@'+addr+':8080'))
                self.verify_policy(cfg,[key])
                self.assertEqual(cfg['route']['final'],'exit')
                self.assertEqual(cfg['inbounds'][0]['users'][0]['name'],key)
                self.assertEqual('domain_resolver' in cfg['outbounds'][0],addr=='proxy.ipdeep.com')
        for key in ('us-01','us-02','t1-110','test-11','t1-17'):
            route=minos.new_route(key,'example.org','1.1.1.1',19386)
            cfg=minos.inbound(route,minos.upstream('socks5://example:sample@8.8.8.8:8080'))
            self.assertFalse(any(r['action']=='resolve' for r in cfg['route']['rules']))

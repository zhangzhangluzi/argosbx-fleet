import base64
import json
import unittest
import yaml
import minos


class Minos(unittest.TestCase):
    def setUp(self):
        self.a = minos.new_route('us-01', 'example.net', '1.1.1.1', 19386)
        self.b = minos.new_route('us-02', 'example.net', '1.1.1.1', 19387)
        self.up = minos.upstream('socks5://bob:private%40pass@8.8.8.8:9999')

    def test_private(self):
        self.assertEqual(self.up['password'], 'private@pass')
        s = json.dumps(minos.files(self.a)) + minos.snippet(self.a)
        for secret in ('bob', 'private@pass', '8.8.8.8:9999', self.b['uid'], self.b['token']):
            self.assertNotIn(secret, s)
        self.assertNotIn(self.a['token'], json.dumps(minos.files(self.a)))

    def test_bad(self):
        for uri in ('http://u:p@1.1.1.1:1', 'socks5://u:p@127.0.0.1:123',
                    'socks5://u:p@10.0.0.1:123','socks5://8.8.8.8:1', 'socks5://u:p@1.1.1.1:1?q=1'):
            with self.assertRaises(ValueError):
                minos.upstream(uri)
        for key in ('/tmp', 'ab.1', 'us-0\n', 'a','us-1/../../etc'):
            with self.assertRaises(ValueError):
                minos.check_id(key)

    def test_many(self):
        self.assertNotEqual(minos.link(self.a), minos.link(self.b))
        for k in ('path', 'uid', 'port', 'token'):
            self.assertNotEqual(self.a[k], self.b[k])
        for r in (self.a, self.b):
            c = minos.inbound(r, self.up)
            self.assertEqual(c['outbounds'], [self.up])
            self.assertEqual(c['route']['final'], 'exit')
            self.assertEqual(c['inbounds'][0]['listen'], '127.0.0.1')
            self.assertEqual(c['inbounds'][0]['users'][0]['uuid'], r['uid'])
            self.assertEqual(c['route']['rules'][0], {'network':'udp','action':'reject'})
            self.assertIn('127.0.0.1:' + str(r['port']), minos.snippet(r))

    def test_clients(self):
        f = minos.files(self.a)
        uri = base64.b64decode(f['shadowrocket.txt'])
        self.assertTrue(uri.startswith(b'vmess://'))
        sr = json.loads(base64.b64decode(uri[8:]))
        for flavor in ('clash.yaml', 'stash.yaml'):
            self.assertNotIn('fake-ip', f[flavor])
            c = yaml.safe_load(f[flavor])
            node, = c['proxies']
            self.assertEqual(node['uuid'], sr['id'])
            self.assertEqual(node['ws-opts']['path'], sr['path'])
            self.assertEqual(node['servername'], sr['sni'])
            self.assertEqual(c['rules'][-1], 'MATCH,Minos')
            self.assertEqual(c['proxy-groups'][0]['proxies'], [node['name']])
            self.assertIn('IP-CIDR,192.168.0.0/16,DIRECT,no-resolve', c['rules'])
            self.assertNotIn('url-test', f[flavor])
            self.assertFalse(node['udp'])
        self.assertEqual(yaml.safe_load(f['clash.yaml'])['dns']['enhanced-mode'], 'redir-host')

    def test_named_gateway(self):
        gw = minos.upstream('socks5://a:example@proxy.ipdeep.com:7085')
        second = dict(gw, username='b')
        a = minos.inbound(self.a, gw)
        b = minos.inbound(self.b, second)
        self.assertEqual(a['dns']['servers'][0]['tag'], a['outbounds'][0]['domain_resolver']['server'])
        self.assertEqual(a['outbounds'][0]['server'], 'proxy.ipdeep.com')
        self.assertNotEqual(a['outbounds'][0]['username'], b['outbounds'][0]['username'])
        self.assertNotIn('domain_resolver', gw)
        self.assertNotIn('dns', minos.inbound(self.a, self.up))
        for host in ('proxy.ipdeep.com.other', 'other.test', 'localhost', 'proxy.ipdeep.com.'):
            with self.assertRaises(ValueError):
                minos.upstream('socks5://a:example@' + host + ':7085')

    def test_relabel(self):
        changed = dict(self.a, label='t1-61')
        self.assertEqual(minos.title(changed), 'Minos-T1-61')
        self.assertEqual(minos.link(changed), minos.link(self.a))
        self.assertEqual(minos.inbound(changed, self.up), minos.inbound(self.a, self.up))
        self.assertNotIn('Minos-US-01', minos.snippet(changed))
        self.assertIn('Minos-T1-61', minos.files(changed)['clash.yaml'])

    def test_batch_ids(self):
        self.assertEqual(minos.batch_labels('T1-61=us-01,T1-2'), [('t1-61','us-01'),('t1-2','t1-2')])
        for spec in ('a-b,a-b', 'a-b=us-01,a-c=us-01', '../tmp', 'a-b,', 'x=a-1'):
            with self.assertRaises(ValueError):
                minos.batch_labels(spec)


class Batch(unittest.TestCase):
    def setUp(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        ns = {'__name__': 'minos_batch_test'}
        src = Path(minos.__file__).read_text().split('\n# REMOTE END')[0]
        exec(src + '\n' + Path(minos.__file__).with_name('minos_server.py').read_text(), ns)
        self.ns = ns
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        t = Path(folder.name)
        ns.update(BASE=t/'etc', WEB=t/'web', CONF=t/'main', MAIN=t/'site',
                  webdir=lambda p: p.mkdir(exist_ok=True), pid=lambda: 999,
                  run=lambda *a: None, verify=lambda r: None,
                  atomic=lambda path,s,web=False: path.write_text(s))
        ns['MAIN'].write_text('import ' + str(ns['CONF']))
        ns['CONF'].write_text('old')
        self.loaded = []
        ns['reload'] = self.loaded.append
        r = minos.new_route('us-01', 'example.net', '1.1.1.1', 19386)
        up = minos.upstream('socks5://a:test@8.8.8.8:8080')
        self.req = dict(host=r['host'], address=r['address'],
                        rows=[dict(key=r['key'], label='t1-61', socks=up)])
        self.r = r
        self.root = ns['BASE']/r['key']
        self.root.mkdir(parents=True)
        (self.root/'route.json').write_text(json.dumps(r))
        (self.root/'config.json').write_text(json.dumps(minos.inbound(r,up)))

    def test_repeat(self):
        for _ in range(2):
            result = self.ns['batch'](self.req)
            self.assertEqual(result['links']['t1-61'], minos.link(self.r))
            self.assertEqual(result['new'], 0)
        self.assertEqual(self.loaded,[999])

    def test_reject_existing_mismatch(self):
        self.req['rows'][0]['socks']['password'] = 'different'
        with self.assertRaises(ValueError):
            self.ns['batch'](self.req)
        self.assertFalse(self.loaded)

    def test_rollback(self):
        def fail(r):
            raise RuntimeError('simulated TLS failure')
        self.ns['verify'] = fail
        with self.assertRaises(RuntimeError):
            self.ns['batch'](self.req)
        self.assertEqual(self.ns['CONF'].read_text(),'old')
        self.assertEqual(json.loads((self.root/'route.json').read_text()),self.r)
        self.assertEqual(self.loaded,[999,999])


class Collection(unittest.TestCase):
    def setUp(self):
        Batch.setUp(self)
        self.ns['CONF'].write_text(self.ns['IMPORT'])
        self.ns['WEB'].mkdir()
        self.ns['verify'] = lambda r, expected: None
        self.r['label'] = 't1-61'
        self.other = minos.new_route('t1-2', 'example.net', '1.1.1.1', 19387)
        for route in [self.r, self.other]:
            folder = self.ns['BASE'] / route['key']
            folder.mkdir(exist_ok=True)
            (folder/'route.json').write_text(json.dumps(route))
        self.request = dict(host='example.net', address='1.1.1.1', key='t1-all', ids='t1-61=us-01,t1-2')

    def test_profiles(self):
        data = minos.collection_files([self.r,self.other])
        for name in ('clash.yaml','stash.yaml'):
            c = yaml.safe_load(data[name])
            group, = c['proxy-groups']
            self.assertEqual(group,dict(name='Minos',type='select',proxies=['Minos-T1-61','Minos-T1-2']))
            self.assertEqual(c['rules'][-1],'MATCH,Minos')
            self.assertNotIn('fake-ip',data[name])
            self.assertNotIn(self.r['token'],data[name])
        uris = base64.b64decode(data['shadowrocket.txt']).splitlines()
        self.assertEqual([json.loads(base64.b64decode(u[8:]))['id'] for u in uris],
                         [self.r['uid'],self.other['uid']])
        with self.assertRaises(ValueError):
            minos.collection_files([self.r,self.r])

    def test_collection(self):
        fn=self.ns['publish_collection']
        result=fn(self.request)
        self.assertEqual(fn(self.request),result)
        self.assertNotEqual(result['link'],minos.link(self.r))
        self.assertEqual(self.loaded,[999])
        snippet=(self.ns['WEB']/'collection_t1-all.caddy').read_text()
        self.assertNotIn('reverse_proxy',snippet)
        self.assertIn('collection_t1-all',snippet)
        with self.assertRaises(ValueError):
            fn(dict(self.request,ids='t1-2,t1-61=us-01'))

    def test_failed_tls(self):
        def fail(*args, **kwargs):
            raise RuntimeError()
        self.ns['verify']=fail
        with self.assertRaises(RuntimeError):
            self.ns['publish_collection'](self.request)
        self.assertEqual(self.loaded,[999,999])
        self.assertFalse(list(self.ns['WEB'].iterdir()))
        self.assertFalse(list(self.ns['BASE'].glob('collection-*.json')))

    def prepare_singles(self):
        ns = self.ns
        ns['check_gone'] = lambda r: None
        for r in (self.r, self.other):
            d = ns['WEB']/r['key']
            d.mkdir()
            (ns['WEB']/(r['key']+'.caddy')).write_text(minos.snippet(r))
            for name, body in minos.files(r).items():
                (d/name).write_text(body)
        return ns['publish_collection'](self.request)

    def test_retire_only_downloads(self):
        ns = self.ns
        before = self.prepare_singles()
        self.assertEqual(ns['collection_only'](self.request)['retired'], 2)
        self.assertEqual(ns['collection_only'](self.request)['retired'], 0)
        self.assertEqual(ns['publish_collection'](self.request), before)
        self.assertEqual(self.loaded,[999,999])
        for r in (self.r, self.other):
            snippet=(ns['WEB']/(r['key']+'.caddy')).read_text()
            self.assertIn(r['path'],snippet)
            self.assertIn('reverse_proxy',snippet)
            self.assertNotIn(r['token'],snippet)
            self.assertNotIn('file_server',snippet)
            self.assertFalse(list((ns['WEB']/r['key']).iterdir()))
            self.assertNotIn('token',json.loads((ns['BASE']/r['key']/'route.json').read_text()))
        with self.assertRaises(ValueError):
            ns['batch'](self.req)
        with self.assertRaises(ValueError):
            ns['apply']({'action':'link','key':self.r['key']})

    def test_revocation_rollback(self):
        self.prepare_singles()
        def fail(r):
            raise RuntimeError('stale route')
        self.ns['check_gone']=fail
        with self.assertRaises(RuntimeError):
            self.ns['collection_only'](self.request)
        for r in (self.r,self.other):
            self.assertEqual(json.loads((self.ns['BASE']/r['key']/'route.json').read_text()),r)
            self.assertEqual((self.ns['WEB']/(r['key']+'.caddy')).read_text(),minos.snippet(r))
            for name, body in minos.files(r).items():
                self.assertEqual((self.ns['WEB']/r['key']/name).read_text(), body)

    def test_collection_no_ads(self):
        data=minos.collection_files([self.r,self.other])
        for name in ('clash.yaml','stash.yaml'):
            c=yaml.safe_load(data[name])
            self.assertEqual([g['name'] for g in c['proxy-groups']],['Minos'])
            self.assertNotIn('rule-providers',c)
            self.assertTrue(all(x.endswith((',DIRECT', ',DIRECT,no-resolve', ',Minos')) or
                                x=='NETWORK,UDP,REJECT' for x in c['rules']))

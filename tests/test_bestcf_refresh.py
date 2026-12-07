import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import yaml

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import bestcf_refresh as b


def seven_profile(japan=15):
    nodes = [{'name': 'sample-' + str(i), 'server': 'node.invalid'} for i in range(6)]
    groups = [{'name': group, 'proxies': [n['name']]} for group, n in zip(b.REGIONS, nodes)]
    host = 'alllllcccd.pages.dev'
    self_hosted = [{'name': 'private-name-' + str(i), 'type': 'vless', 'network': 'ws',
                    'tls': True, 'servername': host, 'port': 443, 'server': 'private.invalid',
                    'uuid': 'private-credential', 'ws-opts': {'path': '/', 'headers': {'Host': host}}}
                   for i in range(japan)]
    groups.append({'name': b.JAPAN, 'interval': 1800, 'proxies': [n['name'] for n in self_hosted]})
    return {'proxies': nodes + self_hosted, 'proxy-groups': groups}


class RefreshTests(unittest.TestCase):
    def test_token_must_be_unique(self):
        good={'name':'external-seven','type':'col','token':'fixture'}
        self.assertEqual(b.token_for_collection({'tokens':[good]}),'fixture')
        with self.assertRaises(ValueError):b.token_for_collection({'tokens':[good,good]})
        with self.assertRaises(ValueError):b.token_for_collection({'tokens':[]})

    def test_nodes_and_references_are_checked(self):
        entries=[{'name':'CF入口-Mia-1'},{'name':'CF入口-Qilin-1'}]
        exits=[{'name':label,'dialer-proxy':'CF入口-'+source+'-1','reality-opts':{'public-key':'fixture'}}
               for source,label in [('Mia','Mia优选 | TW'),('Qilin','麒麟优选 | 电信')]]
        data={'proxies':entries+exits,'proxy-groups':[{'name':'地区-日本自建','interval':1800,
                                                     'proxies':[p['name'] for p in exits]}]}
        self.assertEqual(b.check(yaml.safe_dump(data,allow_unicode=True)),(2,2))
        data['proxies']=entries[:1]+exits[:1]
        data['proxy-groups'][0]['proxies']=[exits[0]['name']]
        self.assertEqual(b.check(yaml.safe_dump(data,allow_unicode=True)),(1,1))
        del exits[0]['dialer-proxy']
        with self.assertRaises(ValueError):b.check(yaml.safe_dump(data,allow_unicode=True))

    def test_accepts_single_t26_route_but_rejects_legacy_path_and_reality(self):
        host='alllllcccd.pages.dev'
        node={'name':'原名','type':'vless','network':'ws','tls':True,'servername':host,
              'ws-opts':{'path':'/','headers':{'Host':host}}}
        doc={'proxies':[node],'proxy-groups':[{'name':'地区-日本自建','interval':1800,'proxies':['原名']}]}
        self.assertEqual(b.check(yaml.safe_dump(doc)),(1,1))
        node['ws-opts']['path']='/proxyip=old.example'
        with self.assertRaises(ValueError):b.check(yaml.safe_dump(doc))
        node['ws-opts']['path']='/'
        node['reality-opts']={}
        with self.assertRaises(ValueError):b.check(yaml.safe_dump(doc))

    def test_duplicate_nodes_members_and_missing_region_are_distinguished(self):
        doc = seven_profile()
        doc['proxies'].append(dict(doc['proxies'][0]))
        with self.assertRaisesRegex(b.RefreshError, 'duplicate-node'):
            b.profile(yaml.safe_dump(doc))
        doc['proxies'].pop()
        doc['proxy-groups'][0]['proxies'] *= 2
        _, nodes, groups = b.profile(yaml.safe_dump(doc))
        with self.assertRaisesRegex(b.RefreshError, 'duplicate-member'):
            b.observation(nodes, groups, b'test')
        del groups[b.REGIONS[0]]
        with self.assertRaisesRegex(b.RefreshError, 'missing-region'):
            b.observation(nodes, groups, b'test')

    def test_group_order_entrance_and_membership_have_separate_counts(self):
        doc = seven_profile(3)
        _, nodes, groups = b.profile(yaml.safe_dump(doc))
        before = b.observation(nodes, groups, b'test')
        one, two, three = groups[b.JAPAN]['proxies']
        nodes[two]['server'] = 'changed.invalid'
        nodes['new'] = dict(nodes[three])
        groups[b.JAPAN]['proxies'] = [two, one, 'new']
        observed = b.observation(nodes, groups, b'test')
        self.assertEqual(b.compare(before, observed), {b.JAPAN: {
            'before': 3, 'after': 3, 'added': 1, 'removed': 1, 'entrances_changed': 1,
            'order_changed': True,
        }})

    def test_major_drop_warns_and_preserves_last_healthy_state(self):
        with tempfile.TemporaryDirectory() as folder:
            state, history = [Path(folder) / name for name in ('sub-store.json', 'last.json')]
            state.write_text(json.dumps({'tokens': [
                {'name': 'external-seven', 'type': 'col', 'token': 'private-fixture'},
            ]}))
            messages = io.StringIO()
            with contextlib.redirect_stdout(messages), patch.object(b, 'fetch') as fetch:
                fetch.return_value = yaml.safe_dump(seven_profile()).encode()
                self.assertEqual(b.refresh(state, history), (15, 15))
                good = history.read_bytes()
                fetch.return_value = yaml.safe_dump(seven_profile(japan=1)).encode()
                with self.assertRaisesRegex(b.RefreshError, 'material-node-drop'):
                    b.refresh(state, history)
            self.assertEqual(history.read_bytes(), good)
            self.assertIn('seven-region-drop', messages.getvalue())
            for private in ('private-name', 'private-fixture', 'private-credential', 'private.invalid'):
                self.assertNotIn(private, messages.getvalue() + good.decode())

    def test_incomplete_render_keeps_the_previous_snapshot_until_recovery(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            state, history, cache = root / 'substore.json', root / 'last.json', root / 'cache'
            token = 'fixture-collection-token'
            state.write_text(json.dumps({'tokens': [{'name': 'external-seven', 'type': 'col', 'token': token}]}))
            bodies = {name: name.encode() for name in b.seven_lkg.VARIANTS}
            tokens = {b.seven_lkg.COLLECTION: token, b.seven_lkg.POLICY: 'fixture-policy-token'}
            owner = (root.stat().st_uid, root.stat().st_gid)
            with (contextlib.redirect_stdout(io.StringIO()),
                  patch.object(b, 'fetch', return_value=yaml.safe_dump(seven_profile()).encode()),
                  patch.object(b, 'capture_variants', return_value=(bodies, tokens)) as capture):
                b.refresh(state, history, cache=cache, owner=owner)
                old_state = history.read_bytes()
                old_generation = sorted(p.readlink() for p in (cache / 'epochs').iterdir())
                capture.side_effect = b.RefreshError('incomplete-variant-region', region=b.JAPAN)
                with self.assertRaisesRegex(b.RefreshError, 'incomplete-variant-region'):
                    b.refresh(state, history, cache=cache, owner=owner)
                self.assertTrue((cache / 'degraded').exists())
                self.assertEqual(history.read_bytes(), old_state)
                self.assertEqual(sorted(p.readlink() for p in (cache / 'epochs').iterdir()), old_generation)
                capture.side_effect = None
                b.refresh(state, history, cache=cache, owner=owner)
                self.assertFalse((cache / 'degraded').exists())


if __name__=='__main__': unittest.main()

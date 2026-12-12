import contextlib
from email.message import Message
import io
import json
import sys
import tempfile
import unittest
from urllib.parse import quote, urlencode
from pathlib import Path
from unittest.mock import DEFAULT, patch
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


def matrix(size=15):
    value = seven_profile(size)
    for index, (_, prefix) in enumerate(b.REGION_PREFIXES):
        name = prefix + 'sample'
        value['proxies'][index] = {'name': name, 'server': 'node.invalid', 'port': 443,
                                   'type': 'vless', 'network': 'ws', 'tls': True,
                                   'uuid': 'fixture-id',
                                   'ws-opts': {'path': '/example', 'headers': {'Host': 'front.invalid'}}}
        value['proxy-groups'][index]['proxies'] = [name]
    value.update(rules=['MATCH,DIRECT'], **{'rule-providers': {'国内域名': {'type': 'http'}}})
    encoded = {'clash': yaml.safe_dump(value).encode()}
    for variant, key in (('stash-modern', 'rule-set:国内域名'), ('stash-legacy', 'geosite:cn')):
        encoded[variant] = yaml.safe_dump({**value, 'dns': {'nameserver-policy': {key: 'dns.invalid'}}}).encode()
    for variant in ('shadowrocket', 'raw'):
        lines = []
        for node in value['proxies']:
            name = node['name']
            if variant == 'raw' and node.get('servername') == b.JAPAN_HOST:
                name = 'different-label-' + name.rsplit('-', 1)[1]
            ws = node['ws-opts']
            query = urlencode({'host': ws['headers']['Host'], 'path': ws['path'], 'type': 'ws',
                               'sni': node.get('servername', ''), 'security': 'tls'})
            lines.append(f"vless://{quote(node['uuid'], safe='')}@{node['server']}:{node['port']}?{query}#{quote(name)}")
        encoded[variant] = '\n'.join(lines).encode()
    groups = '\n'.join(g['name'] + ' = select, ' + ', '.join(g['proxies']) for g in value['proxy-groups'])
    policy = f'[General]\n\n[Proxy Group]\n{groups}\n[Rule]\nDOMAIN-SET,x,DIRECT\nGEOIP,CN,DIRECT\nFINAL,日常线路\n'
    encoded['shadowrocket-config'] = b.shadowrocket_play_policy(policy).encode()
    return encoded


def capture_metadata_fixture(*args, headers_out):
    headers_out.update({variant: {'Content-Type': 'text/plain; charset=utf-8'} for variant in b.seven_lkg.VARIANTS})
    return DEFAULT


class RefreshTests(unittest.TestCase):
    def test_fetch_records_only_safe_exact_headers(self):
        reply = io.BytesIO(b'fixture body')
        reply.headers = Message()
        reply.headers['content-type'] = 'text/plain; charset=utf-8'
        reply.headers['Profile-Title'] = 'base64:Zml4dHVyZQ=='
        reply.headers['Content-Disposition'] = 'attachment; filename="caf\xe9.txt"'
        reply.headers['ETag'] = 'W/"fixture"'
        reply.headers['Set-Cookie'] = 'internal-value=private'
        captured = {'Support-Url': 'stale-previous-capture'}
        with patch.object(b, 'urlopen', return_value=reply):
            self.assertEqual(b.fetch('fixture-token', headers_out=captured), b'fixture body')
        self.assertEqual(captured, {
            'Content-Type': 'text/plain; charset=utf-8',
            'Profile-Title': 'base64:Zml4dHVyZQ==',
            'Content-Disposition': 'attachment; filename="caf\xe9.txt"',
            'ETag': 'W/"fixture"',
        })
        for values in (['invalid\r\nvalue'], ['duplicate', 'duplicate'], ['v' * 2049]):
            with self.subTest(count=len(values)):
                reply = io.BytesIO(b'fixture body')
                reply.headers = Message()
                for value in values:
                    reply.headers['Profile-Title'] = value
                with patch.object(b, 'urlopen', return_value=reply), self.assertRaises(ValueError):
                    b.fetch('fixture-token', headers_out=captured)
                self.assertEqual(captured['Profile-Title'], 'base64:Zml4dHVyZQ==')

    def test_fixed_reference_warns_only_on_new_low_and_reports_recovery(self):
        first, second = b.REGIONS[:2]
        with tempfile.TemporaryDirectory() as folder, patch.object(b, 'log') as log:
            history = Path(folder) / 'last.json'
            state = history.with_suffix('.p1.json')
            reference = {'recorded_at': 100, 'version': 'fixture',
                         'counts': {'clash': {first: 6, second: 9}}}
            state.write_text(json.dumps({'schema': 1, 'reference': reference}))
            samples = (
                {first: 4, second: 8}, {first: 4}, {first: 5}, {first: 4}, {first: 3}, {},
                {first: 6}, {first: 6}, {first: 5},
            )
            for index, counts in enumerate(samples, 1):
                b.record_observation(history, f'batch-{index}', 100 + index, counts, {}, {}, None, False)

            expected = [
                ('seven-region-reference-drop', 'batch-1', {first, second}),
                ('seven-region-reference-drop', 'batch-5', {first}),
                ('seven-region-reference-recovered', 'batch-7', {first}),
                ('seven-region-reference-drop', 'batch-9', {first}),
            ]
            events = [(call.args[0], call.kwargs['batch'], set(call.kwargs['formats']['clash']))
                      for call in log.call_args_list if call.args[0].startswith('seven-region-reference-')]
            self.assertEqual(events, expected)
            self.assertEqual(sum(call.args[0] == 'seven-region-observation' for call in log.call_args_list),
                             len(samples))
            saved = json.loads(state.read_text())
            self.assertEqual(saved['reference'], reference)
            self.assertEqual(saved['latest_observed']['clash'][first]['alerted_low'], 5)
            self.assertEqual(saved['latest_observed']['clash'][second]['observed'], 8)

    def test_fixed_reference_uses_pre_upgrade_observation_without_repeating_alert(self):
        region = b.REGIONS[0]
        with tempfile.TemporaryDirectory() as folder, patch.object(b, 'log') as log:
            history = Path(folder) / 'last.json'
            state = history.with_suffix('.p1.json')
            state.write_text(json.dumps({
                'schema': 1, 'reference': {'recorded_at': 100, 'counts': {'clash': {region: 6}}},
                'latest_observed': {'clash': {region: {'observed': 4, 'declines': 0, 'counted_at': 101}}},
            }))
            b.record_observation(history, 'reloaded', 102, {region: 4}, {}, {}, None, False)
            b.record_observation(history, 'worse', 103, {region: 3}, {}, {}, None, False)
            alerts = [call.kwargs['batch'] for call in log.call_args_list
                      if call.args[0] == 'seven-region-reference-drop']
            self.assertEqual(alerts, ['worse'])
            saved = json.loads(state.read_text())
            self.assertEqual(saved['latest_observed']['clash'][region]['alerted_low'], 3)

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
            bodies = matrix()
            tokens = {b.seven_lkg.COLLECTION: token, b.seven_lkg.POLICY: 'fixture-policy-token'}
            owner = (root.stat().st_uid, root.stat().st_gid)
            with (contextlib.redirect_stdout(io.StringIO()),
                  patch.object(b, 'fetch', return_value=bodies['clash']),
                  patch.object(b, 'capture_variants', return_value=(bodies, tokens),
                               side_effect=capture_metadata_fixture) as capture):
                b.refresh(state, history, cache=cache, owner=owner)
                old_state = history.read_bytes()
                old_generation = sorted(p.readlink() for p in (cache / 'epochs').iterdir())
                capture.side_effect = b.RefreshError('incomplete-variant-region', region=b.JAPAN)
                with self.assertRaisesRegex(b.RefreshError, 'incomplete-variant-region'):
                    b.refresh(state, history, cache=cache, owner=owner)
                self.assertTrue((cache / 'degraded').exists())
                self.assertEqual(history.read_bytes(), old_state)
                self.assertEqual(sorted(p.readlink() for p in (cache / 'epochs').iterdir()), old_generation)
                capture.side_effect = capture_metadata_fixture
                b.refresh(state, history, cache=cache, owner=owner)
                self.assertFalse((cache / 'degraded').exists())

    def test_mismatched_snapshot_is_withheld_without_disabling_dynamic_output(self):
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()) as messages:
            root = Path(folder)
            state, history, cache = root / 'substore.json', root / 'last.json', root / 'cache'
            token = 'fixture-collection-token'
            state.write_text(json.dumps({'tokens': [{'name': 'external-seven', 'type': 'col', 'token': token}]}))
            bodies = matrix()
            mismatch = {**bodies, 'stash-modern': bodies['stash-modern'].replace(b'node.invalid', b'changed.invalid')}
            tokens = {b.seven_lkg.COLLECTION: token, b.seven_lkg.POLICY: 'fixture-policy-token'}
            owner = (root.stat().st_uid, root.stat().st_gid)

            with (patch.object(b, 'fetch', return_value=bodies['clash']),
                  patch.object(b, 'capture_variants', return_value=(mismatch, tokens),
                               side_effect=capture_metadata_fixture) as capture):
                self.assertEqual(b.refresh(state, history, cache=cache, owner=owner), (15, 15))
                self.assertTrue(history.is_file())
                self.assertEqual(b.seven_lkg.snapshot_status(cache), {'available': False})

                capture.return_value = bodies, tokens
                b.refresh(state, history, cache=cache, owner=owner)
                expected_slots = {path.name: path.readlink() for path in (cache / 'epochs').iterdir()}
                expected_generations = set(cache.glob('gen-*'))
                self.assertTrue(b.seven_lkg.snapshot_status(cache)['available'])

                capture.return_value = mismatch, tokens
                self.assertEqual(b.refresh(state, history, cache=cache, owner=owner), (15, 15))
                capture.return_value = bodies, tokens
                with patch.object(b, 'compare_formats', side_effect=RuntimeError):
                    self.assertEqual(b.refresh(state, history, cache=cache, owner=owner), (15, 15))
                self.assertEqual({path.name: path.readlink() for path in (cache / 'epochs').iterdir()}, expected_slots)
                self.assertEqual(set(cache.glob('gen-*')), expected_generations)
                self.assertFalse((cache / 'degraded').exists())
                observation = json.loads(history.with_suffix('.p1.json').read_text())
                self.assertFalse(observation['published'])
                self.assertIsNone(observation['formats_consistent'])

                b.refresh(state, history, cache=cache, owner=owner)
                self.assertNotEqual(set(cache.glob('gen-*')), expected_generations)

            events = [json.loads(line) for line in messages.getvalue().splitlines()]
            self.assertEqual([row['reason'] for row in events if row['event'] == 'seven-region-snapshot-withheld'],
                             ['format-mismatch', 'format-mismatch', 'comparison-incomplete'])
            self.assertEqual([row['snapshot_variants'] for row in events if row['event'] == 'seven-region-healthy'],
                             [0, 6, 0, 0, 6])

    def test_format_comparison_requires_every_region_and_diff_field(self):
        bodies = matrix()
        _, nodes, groups = b.profile(bodies['clash'])
        comparisons = b.compare_formats(nodes, groups, bodies)
        self.assertIs(b.formats_consistency(comparisons), True)
        self.assertIsNone(b.formats_consistency({**comparisons, 'raw': {}}))
        self.assertIsNone(b.formats_consistency({name: rows for name, rows in comparisons.items() if name != 'raw'}))
        comparisons['raw'][b.JAPAN]['endpoints_unchecked'] = None
        self.assertIsNone(b.formats_consistency(comparisons))
        del comparisons['raw'][b.JAPAN]['endpoints_unchecked']
        self.assertIsNone(b.formats_consistency(comparisons))

    def test_format_comparison_uses_endpoints_and_only_known_legacy_filters(self):
        bodies = matrix(3)
        _, nodes, groups = b.profile(bodies['clash'])
        comparisons = b.compare_formats(nodes, groups, bodies)
        self.assertEqual(comparisons['raw'][b.JAPAN]['aliases'], 3)
        self.assertEqual(comparisons['shadowrocket-config'][b.JAPAN]['endpoints_checked'], 0)
        self.assertEqual(comparisons['shadowrocket'][b.JAPAN]['endpoints_checked'], 3)
        bodies['stash-modern'] = bodies['stash-modern'].replace(b'node.invalid', b'different.invalid')
        bodies['raw'] = bodies['raw'].replace(b'private.invalid', b'different.invalid', 1)
        comparisons = b.compare_formats(nodes, groups, bodies)
        self.assertEqual(comparisons['stash-modern'][b.REGIONS[0]]['endpoint_changes'], 1)
        self.assertEqual(comparisons['raw'][b.JAPAN]['missing'], 1)
        self.assertEqual(comparisons['raw'][b.JAPAN]['extra'], 1)

        _, nodes, groups = b.profile(bodies['clash'])
        one, two, _ = groups[b.JAPAN]['proxies']
        nodes[one]['network'] = 'xhttp'
        nodes[two]['encryption'] = 'mlkem768x25519plus'
        legacy, _, _ = b.profile(bodies['stash-legacy'])
        legacy['proxies'] = [p for p in legacy['proxies'] if p['name'] not in (one, two)]
        legacy['proxy-groups'][-1]['proxies'] = groups[b.JAPAN]['proxies'][2:]
        bodies['stash-legacy'] = yaml.safe_dump(legacy).encode()
        comparisons = b.compare_formats(nodes, groups, bodies)
        self.assertEqual(comparisons['stash-legacy'][b.JAPAN]['missing'], 0)
        self.assertEqual(comparisons['stash-legacy'][b.JAPAN]['expected'], 1)
        self.assertEqual(comparisons['stash-modern'][b.JAPAN]['expected'], 3)

    def test_capture_compares_legacy_stash_against_compatible_nodes(self):
        bodies = matrix(3)
        region = b.REGIONS[0]
        clash, nodes, groups = b.profile(bodies['clash'])
        original = nodes[groups[region]['proxies'][0]]
        additions = [{**original, 'name': 'HK-xhttp', 'network': 'xhttp'},
                     {**original, 'name': 'HK-encrypted', 'encryption': 'mlkem768x25519plus'}]
        clash['proxies'].extend(additions)
        groups[region]['proxies'].extend(node['name'] for node in additions)
        population = {area: len(group['proxies']) for area, group in groups.items()}
        tokens = {'tokens': [{'name': 'external-seven-shadowrocket-config', 'type': 'file',
                              'token': 'synthetic-policy-fixture'}]}
        variants = {key: b.seven_lkg.VARIANTS[key] for key in ('clash', 'stash-legacy')}
        with (patch.object(b.seven_lkg, 'VARIANTS', variants),
              patch.object(b, 'fetch', return_value=bodies['stash-legacy']) as fetch):
            captured, _ = b.capture_variants(yaml.safe_dump(clash).encode(), tokens, 'fixture', population)
            self.assertEqual(captured['stash-legacy'], bodies['stash-legacy'])
            additions[0]['network'] = 'ws'
            del additions[1]['encryption']
            with self.assertRaisesRegex(b.RefreshError, 'incomplete-variant-region'):
                b.capture_variants(yaml.safe_dump(clash).encode(), tokens, 'fixture', population)
            emptied, _, region_groups = b.profile(bodies['stash-legacy'])
            region_groups[region]['proxies'].clear()
            fetch.return_value = yaml.safe_dump(emptied).encode()
            with self.assertRaisesRegex(b.RefreshError, 'invalid-variant'):
                b.capture_variants(yaml.safe_dump(clash).encode(), tokens, 'fixture', population)

    def test_vless_uri_compares_auth_and_reality_with_normalized_defaults(self):
        _, nodes, groups = b.profile(matrix(3)['clash'])
        region = b.REGIONS[0]
        name = groups[region]['proxies'][0]
        uuid = 'abcdef12-0000-4000-8000-000000000000'
        nodes[name].update(uuid=uuid, network='tcp', servername='front.invalid', flow='xtls-rprx-vision',
                           **{'reality-opts': {'public-key': 'fixture-key', 'short-id': '00ab'}})
        query = {'type': 'tcp', 'security': 'reality', 'sni': 'front.invalid', 'pbk': 'fixture-key',
                 'sid': '00AB', 'flow': 'xtls-rprx-vision', 'encryption': 'none'}

        def compare(credential, fields):
            uri = f'vless://{credential}@node.invalid:443?{urlencode(fields)}#{quote(name)}'
            return b.compare_formats(nodes, groups, {'shadowrocket': uri.encode()})['shadowrocket'][region]

        encoded_uuid = '%41' + uuid[1:].upper()
        baseline = compare(encoded_uuid, query)
        self.assertEqual((baseline['endpoints_checked'], baseline['endpoint_changes']), (1, 0))
        self.assertEqual(compare('fixture-other-id', query)['endpoint_changes'], 1)
        for key, value in [('pbk', 'other-key'), ('sid', '00cd'), ('flow', ''), ('encryption', 'other-encryption')]:
            with self.subTest(field=key):
                change = compare(encoded_uuid, {**query, key: value})
                self.assertEqual((change['endpoints_checked'], change['endpoint_changes']), (1, 1))
                self.assertTrue(all(isinstance(item, int) for item in change.values()))

    def test_fixed_reference_records_decline_while_existing_publication_continues(self):
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()) as messages:
            root = Path(folder)
            state, history, cache = root / 'state.json', root / 'last.json', root / 'cache'
            state.write_text(json.dumps({'tokens': [
                {'name': 'external-seven', 'type': 'col', 'token': 'collection-fixture-value'},
                {'name': 'external-seven-shadowrocket-config', 'type': 'file', 'token': 'policy-fixture-value'},
            ]}))
            owner = (root.stat().st_uid, root.stat().st_gid)

            def fetch(_token, *, target='ClashMeta', agent='', base=b.BASE, headers_out=None):
                variant = next(name for name, (path, _, mode, ua) in b.seven_lkg.VARIANTS.items()
                               if mode == target and base == b.ORIGIN + path
                               and (target != 'Stash' or agent == ua))
                if variant == absent:
                    raise TimeoutError
                if headers_out is not None:
                    headers_out['Content-Type'] = 'text/plain; charset=utf-8'
                    if variant != 'shadowrocket-config':
                        headers_out['Profile-Title'] = f'fixture title {variant}'
                return bodies[variant]

            absent = None
            with patch.object(b, 'fetch', side_effect=fetch):
                for size in (15, 11, 8, 5, 3):
                    bodies = matrix(size)
                    self.assertEqual(b.refresh(state, history, cache=cache, owner=owner), (size, size))
                current = cache / 'epochs' / str(int(b.time.time()) // b.seven_lkg.SLOT_SECONDS)
                recorded_headers = json.loads((current / b.seven_lkg.HEADERS_FILENAME).read_text())
                self.assertEqual(set(recorded_headers), set(bodies))
                for variant, data in recorded_headers.items():
                    self.assertEqual(data['Content-Type'], 'text/plain; charset=utf-8')
                    if variant == 'shadowrocket-config':
                        self.assertNotIn('Profile-Title', data)
                    else:
                        self.assertEqual(data['Profile-Title'], f'fixture title {variant}')
                observed = json.loads(history.with_suffix('.p1.json').read_text())
                self.assertTrue(observed['published'])
                self.assertEqual(observed['reference']['counts']['clash'][b.JAPAN], 15)
                trend = observed['latest_observed']['clash'][b.JAPAN]
                self.assertEqual((trend['observed'], trend['loss_percent'], trend['declines']), (3, 80.0, 4))
                self.assertFalse((cache / 'degraded').exists())
                absent = 'stash-modern'
                bodies = matrix(2)
                with self.assertRaises(TimeoutError):
                    b.refresh(state, history, cache=cache, owner=owner)
                incomplete = json.loads(history.with_suffix('.p1.json').read_text())
                self.assertFalse(incomplete['published'])
                self.assertIsNone(incomplete['formats_consistent'])
                self.assertEqual(incomplete['latest_observed']['clash'][b.JAPAN]['observed'], 2)
                self.assertEqual(incomplete['latest_observed']['stash-modern'][b.JAPAN]['observed'], 3)
                self.assertEqual(incomplete['reference'], observed['reference'])
                bodies = matrix(1)
                with self.assertRaisesRegex(b.RefreshError, 'material-node-drop'):
                    b.refresh(state, history, cache=cache, owner=owner)
                self.assertTrue((cache / 'degraded').exists())
                self.assertNotIn('private.invalid', messages.getvalue())

    def test_refresh_checks_the_shared_input_once_before_any_export(self):
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()):
            root = Path(folder)
            state, history, config = root / 'state.json', root / 'last.json', root / 'private-source.json'
            state.write_text(json.dumps({'tokens': [
                {'name': 'external-seven', 'type': 'col', 'token': 'fixture-token'},
            ]}))
            calls = []
            body = matrix()['clash']

            def update(path):
                self.assertEqual(path, config)
                calls.append('input')
                return {'nodes': 15, 'checked_at': 100}

            def export(_token):
                calls.append('export')
                return body

            with patch.object(b.bestcf_source, 'refresh', side_effect=update), patch.object(b, 'fetch', side_effect=export):
                self.assertEqual(b.refresh(state, history, preferred_config=config), (15, 15))
            self.assertEqual(calls, ['input', 'export'])
            previous = history.read_bytes()
            with patch.object(b.bestcf_source, 'refresh', side_effect=TimeoutError), patch.object(b, 'fetch') as fetch:
                with self.assertRaises(TimeoutError):
                    b.refresh(state, history, preferred_config=config)
            fetch.assert_not_called()
            self.assertEqual(history.read_bytes(), previous)


if __name__=='__main__': unittest.main()

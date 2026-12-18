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
    @contextlib.contextmanager
    def refresh_fixture(self):
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()) as messages:
            root = Path(folder)
            history, cache, state = root / 'last.json', root / 'cache', root / 'state.json'
            state.write_text(json.dumps({'tokens': [
                {'name': 'external-seven', 'type': 'col', 'token': 'collection-fixture-value'},
                {'name': 'external-seven-shadowrocket-config', 'type': 'file', 'token': 'policy-fixture-value'},
            ]}))
            owner = (root.stat().st_uid, root.stat().st_gid)

            def run(size, *, preferred=None, mismatch=False):
                bodies = matrix(size)
                if mismatch:
                    bodies['stash-modern'] = bodies['stash-modern'].replace(b'node.invalid', b'changed.invalid', 1)

                def fetch(_token, *, target='ClashMeta', agent='', base=b.BASE, headers_out=None):
                    headers_out['Content-Type'] = 'text/plain; charset=utf-8'
                    return next(bodies[name] for name, (path, _, mode, ua) in b.seven_lkg.VARIANTS.items()
                                if mode == target and base == b.ORIGIN + path and (target != 'Stash' or agent == ua))

                with (patch.object(b, 'fetch', side_effect=fetch),
                      patch.object(b.bestcf_source, 'refresh', return_value=preferred)):
                    b.refresh(state, history, cache=cache, owner=owner,
                              preferred_config='fixture' if preferred else None)

            yield run, history, cache, messages

    def test_withheld_batch_never_becomes_the_drop_baseline_even_on_upgrade(self):
        with self.refresh_fixture() as (run, history, cache, messages):
            run(15)
            healthy = history.read_bytes()
            prior = b.seven_lkg.published_clash(cache)
            run(8, mismatch=True)
            self.assertEqual(history.read_bytes(), healthy)
            self.assertEqual(b.seven_lkg.published_clash(cache), prior)
            with self.assertRaisesRegex(b.RefreshError, 'material-node-drop'):
                run(5)
            # v1.2.82 could leave a newer but unpublished observation in last.json.
            b.seven_lkg._latest(cache).joinpath(b.seven_lkg.MANIFEST).unlink()
            legacy = json.loads(healthy)
            legacy.pop('published_batch')
            legacy['groups'][b.JAPAN] = legacy['groups'][b.JAPAN][:8]
            history.write_text(json.dumps(legacy))
            with self.assertRaisesRegex(b.RefreshError, 'material-node-drop'):
                run(5)
            self.assertEqual(b.seven_lkg.published_clash(cache), prior)
            run(14)
            self.assertEqual(len(json.loads(history.read_bytes())['groups'][b.JAPAN]), 14)
            self.assertFalse((cache / 'degraded').exists())
            self.assertNotIn('private.invalid', messages.getvalue())

    def test_source_subset_and_same_count_substitution_cannot_publish_even_when_formats_agree(self):
        with self.refresh_fixture() as (run, history, cache, messages):
            selected = {'nodes': 15, 'checked_at': 100, 'endpoints': [('private.invalid', 443)] * 15}
            run(15, preferred=selected)
            prior = b.seven_lkg.published_clash(cache)
            for size, selected_endpoints in (
                (11, [('private.invalid', 443)] * 15),
                (15, [('private.invalid', 443)] * 14 + [('private.invalid', 8443)]),
                (15, [('private.invalid', 443)] * 14 + [('other.invalid', 443)]),
            ):
                with self.assertRaisesRegex(b.RefreshError, 'preferred-source-mismatch'):
                    run(size, preferred={**selected, 'endpoints': selected_endpoints})
                self.assertEqual(b.seven_lkg.published_clash(cache), prior)
            run(11, preferred={**selected, 'nodes': 11, 'endpoints': [('private.invalid', 443)] * 11})
            self.assertEqual(len(json.loads(history.read_bytes())['groups'][b.JAPAN]), 11)
            self.assertNotIn('.invalid', messages.getvalue())
            self.assertNotIn('endpoints":', messages.getvalue())

    def test_reference_recovery_identifies_unpublished_observation(self):
        with self.refresh_fixture() as (run, history, cache, messages):
            run(15)
            run(11)
            published = json.loads(history.read_bytes())['published_batch']
            run(15, mismatch=True)
            events = [json.loads(line) for line in messages.getvalue().splitlines()]
            event, = [e for e in events if e['event'] == 'seven-region-reference-recovered']
            self.assertEqual(event['scope'], 'observation')
            self.assertFalse(event['published'])
            self.assertEqual(event['published_batch'], published)
            self.assertNotEqual(event['batch'], published)

    def test_history_write_interrupted_after_commit_uses_real_slot_on_next_round(self):
        with self.refresh_fixture() as (run, history, cache, _):
            run(8)
            previous = history.read_bytes()
            with patch.object(b, 'save', side_effect=OSError('fixture')), self.assertRaises(OSError):
                run(15)
            self.assertEqual(history.read_bytes(), previous)
            batch = b.seven_lkg.snapshot_status(cache)['batch']
            with self.assertRaisesRegex(b.RefreshError, 'material-node-drop'):
                run(5)
            self.assertEqual(json.loads(history.with_suffix('.p1.json').read_bytes())['published_batch'], batch)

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

    def test_timeout_identifies_batch_and_stage_and_retains_verified_snapshot(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            state, history, cache = root / 'substore.json', root / 'last.json', root / 'cache'
            token = 'fixture-secret-collection-token'
            state.write_text(json.dumps({'tokens': [{'name': 'external-seven', 'type': 'col', 'token': token}]}))
            bodies = matrix()
            tokens = {b.seven_lkg.COLLECTION: token, b.seven_lkg.POLICY: 'fixture-policy-token'}
            owner = (root.stat().st_uid, root.stat().st_gid)
            messages = io.StringIO()
            with (contextlib.redirect_stdout(messages), patch.object(b, 'fetch', return_value=bodies['clash']) as fetch,
                  patch.object(b, 'capture_variants', return_value=(bodies, tokens),
                               side_effect=capture_metadata_fixture)):
                b.refresh(state, history, cache=cache, owner=owner)
                previous = b.seven_lkg.published_clash(cache)
                fetch.side_effect = TimeoutError('fixture-secret-timeout')
                with self.assertRaises(TimeoutError):
                    b.refresh(state, history, cache=cache, owner=owner)
                self.assertEqual(b.seven_lkg.published_clash(cache), previous)
            events = [json.loads(line) for line in messages.getvalue().splitlines() if line.startswith('{')]
            failed, = [event for event in events if event['event'] == 'seven-region-stage-failed']
            self.assertRegex(failed['batch'], r'^[a-f0-9]{32}$')
            self.assertEqual(failed['stage'], 'substore_clash_fetch')
            self.assertEqual(failed['error_type'], 'TimeoutError')
            self.assertNotIn('fixture-secret', messages.getvalue())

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
                             [6, 6])
            partial = [row for row in events if row['event'] == 'seven-region-partial']
            self.assertEqual([row['snapshot_variants'] for row in partial], [0, 0, 0])
            obs = [row for row in events if row['event'] == 'seven-region-observation']
            self.assertEqual([row['previous_retained'] for row in obs], [False, False, True, True, False])
            self.assertEqual([row['published_batch'] for row in obs],
                             [None, obs[1]['batch'], obs[1]['batch'], obs[1]['batch'], obs[4]['batch']])

    def test_region_partition_covers_every_node_once_in_all_formats(self):
        for variant in b.seven_lkg.VARIANTS:
            with self.subTest(variant=variant):
                bodies = matrix(3)
                if variant in ('raw', 'shadowrocket'):
                    bodies[variant] += b'\nvless://private-id@extra.invalid:443#secret-label'
                elif variant == 'shadowrocket-config':
                    bodies[variant] = bodies[variant].replace(b'TW-sample', b'TW-sample, HK-sample')
                else:
                    doc = yaml.safe_load(bodies[variant])
                    doc['proxies'].append({**doc['proxies'][0], 'name': 'secret-label'})
                    bodies[variant] = yaml.safe_dump(doc).encode()
                _, nodes, groups = b.profile(bodies['clash'])
                with self.assertRaisesRegex(b.RefreshError, 'partition') as detected:
                    b.compare_formats(nodes, groups, bodies)
                self.assertNotIn('secret-label', str(detected.exception.details))
                if variant != 'clash':
                    with self.assertRaisesRegex(b.RefreshError, 'partition'):
                        b.variant_counts(bodies[variant], variant)

        bodies = matrix(3)
        _, nodes, groups = b.profile(bodies['clash'])
        groups[b.REGIONS[1]]['proxies'].append(groups[b.REGIONS[0]]['proxies'][0])
        with self.assertRaisesRegex(b.RefreshError, 'partition') as mismatch:
            b.compare_formats(nodes, groups, bodies)
        self.assertEqual(mismatch.exception.details['overlap'], 1)

    def test_same_batch_compares_normalized_output_at_both_hops_and_all_rotated_formats(self):
        bodies = matrix(3)
        config = {'observer': 'us', 'url': 'https://fixture.invalid/s/test'}
        database = {'tokens': [{'name': 'external-seven-shadowrocket-config', 'type': 'file',
                                'token': 'private-policy-token'}]}

        def probe(url, path, observer, batch, agent, validate, **options):
            self.assertEqual(options['timeout'], 5)
            variant = 'clash' if 'target=ClashMeta' in url else rotated
            body = bodies[variant]
            if path == 'public' and stale:
                body = body.replace(b'node.invalid', b'other.invalid').replace(b'MATCH,DIRECT', b'MATCH,REJECT')
                body = body.replace(b'FINAL,', b'DOMAIN,extra.invalid,DIRECT\nFINAL,')
            if variant.startswith('stash') or variant == 'clash':
                body += b'\n# equivalent YAML\n'
            digest, count = validate(body)
            return {'path': path, 'passed': True, 'servable': True, 'stage': 'static_primary',
                    'profile_sha256': digest, 'nodes': count}, None

        with (patch.object(b, 'read_config', return_value=config),
              patch.object(b, 'probe_profile', side_effect=probe), patch.object(b, 'log') as log):
            for hour, rotated in enumerate(k for k in b.seven_lkg.VARIANTS if k != 'clash'):
                for stale in (False, True):
                    with self.subTest(variant=rotated, stale=stale), patch.object(b.time, 'time', return_value=hour * 3600):
                        result = b.observe_paths('fixture', 'private-token', 'batch', {'passed': True},
                                                 database=database, bodies=bodies, published=True)
                        self.assertTrue(result['caddy-origin']['current_delivery'])
                        for path in ('public', 'public/' + rotated):
                            self.assertTrue(result[path]['passed'])
                            self.assertEqual(result[path]['current_delivery'], not stale)
                            self.assertEqual(result[path]['matches_rendered'], not stale)
            self.assertNotIn('private-', repr(log.call_args_list))

    def test_previous_snapshot_is_servable_but_does_not_count_as_current_delivery(self):
        body = matrix(3)['clash']
        expected = b.checked_variant(body, 'clash', {})[0]

        def probe(url, path, observer, batch, agent, validate, **kwargs):
            if stage != 'first_byte':
                validate(body)
            return {'stage': stage, 'passed': stage in ('static_primary', 'complete'),
                    'servable': stage != 'first_byte'}, None

        with patch.object(b, 'probe_profile', side_effect=probe):
            for stage, published in (('static_primary', False), ('static_fallback', False),
                                     ('complete', True), ('first_byte', True)):
                with self.subTest(stage=stage):
                    result = b.delivery_probe('fixture', 'public', 'batch', 'test', 'clash', expected, published)
                    self.assertFalse(result['current_delivery'])
                    self.assertEqual(result['servable'], stage != 'first_byte')
                    self.assertIs(result['matches_rendered'], None if stage == 'first_byte' else True)

    def test_missing_rotated_policy_authorization_preserves_primary_measurements(self):
        config = {'observer': 'us', 'url': 'https://fixture.invalid/s/test'}

        def probe(url, path, batch, *args):
            return {'path': path, 'passed': True, 'servable': True, 'stage': 'static_primary',
                    'current_delivery': True, 'matches_rendered': True}

        with (patch.object(b, 'read_config', return_value=config), patch.object(b.time, 'time', return_value=10800),
              patch.object(b, 'delivery_probe', side_effect=probe), patch.object(b, 'log') as log):
            result = b.observe_paths('fixture', 'private-token', 'batch', {'passed': True}, database={},
                                     bodies=matrix(3), published=True)
        self.assertTrue(result['caddy-origin']['current_delivery'])
        self.assertTrue(result['public']['current_delivery'])
        self.assertEqual(result['public/shadowrocket-config']['stage'], 'setup')
        self.assertFalse(result['public/shadowrocket-config']['current_delivery'])
        self.assertNotIn('private-token', repr(log.call_args_list))

    def test_unassigned_entries_withhold_publication_without_trashing_last_good_generation(self):
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()) as messages:
            root = Path(folder)
            state, history, cache = root / 'substore.json', root / 'last.json', root / 'cache'
            state.write_text(json.dumps({'tokens': [
                {'name': 'external-seven', 'type': 'col', 'token': 'collection-fixture-value'},
                {'name': 'external-seven-shadowrocket-config', 'type': 'file', 'token': 'policy-fixture-value'},
            ]}))
            bodies = matrix(3)

            def fetch(_token, *, target='ClashMeta', agent='', base=b.BASE, headers_out=None):
                variant = next(name for name, (path, _, mode, ua) in b.seven_lkg.VARIANTS.items()
                               if mode == target and base == b.ORIGIN + path and (target != 'Stash' or agent == ua))
                return bodies[variant]

            owner = (root.stat().st_uid, root.stat().st_gid)
            with patch.object(b, 'fetch', side_effect=fetch):
                b.refresh(state, history, cache=cache, owner=owner)
                original = {p.name: p.readlink() for p in (cache / 'epochs').iterdir()}
                bodies['raw'] += b'\nvless://private-id@extra.invalid:443#secret-label'
                b.refresh(state, history, cache=cache, owner=owner)
                self.assertEqual({p.name: p.readlink() for p in (cache / 'epochs').iterdir()}, original)
                self.assertFalse((cache / 'degraded').exists())
            saved = json.loads(history.with_suffix('.p1.json').read_text())
            self.assertTrue(saved['previous_retained'])
            self.assertFalse(saved['published'])
            self.assertIn('invalid-uri-partition', messages.getvalue())
            self.assertNotIn('secret-label', messages.getvalue())

    def test_failed_public_probe_does_not_claim_healthy_or_cancel_valid_publication(self):
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()) as messages:
            root = Path(folder)
            state, history, cache = root / 'substore.json', root / 'last.json', root / 'cache'
            token = 'fixture-collection-token'
            state.write_text(json.dumps({'tokens': [{'name': 'external-seven', 'type': 'col', 'token': token}]}))
            bodies = matrix(3)
            tokens = {b.seven_lkg.COLLECTION: token, b.seven_lkg.POLICY: 'fixture-policy-token'}
            delivery = {'caddy-origin': {'current_delivery': True}, 'public': {'current_delivery': False}}
            with (patch.object(b, 'fetch', return_value=bodies['clash']),
                  patch.object(b, 'capture_variants', return_value=(bodies, tokens),
                               side_effect=capture_metadata_fixture),
                  patch.object(b, 'observe_paths', return_value=delivery)):
                b.refresh(state, history, cache=cache, owner=(root.stat().st_uid, root.stat().st_gid),
                          probe_config='fixture')
            saved = json.loads(history.with_suffix('.p1.json').read_text())
            self.assertTrue(saved['published'])
            self.assertTrue(saved['renderer_complete'])
            self.assertEqual(saved['delivery'], delivery)
            self.assertIn('seven-region-partial', messages.getvalue())
            self.assertNotIn('seven-region-healthy', messages.getvalue())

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
                return {'nodes': 15, 'checked_at': 100, 'endpoints': [('private.invalid', 443)] * 15}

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

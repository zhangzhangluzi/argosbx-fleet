import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from bestcf_source import JAPAN_HOST, current_preferred_url, fetch_rows, publish_rows, render_operator, resolve_node


class PreferredSourceTests(unittest.TestCase):
    def test_reuses_one_input_then_adopts_a_complete_new_selection(self):
        seed = {'type': 'vless', 'network': 'ws', 'tls': True, 'uuid': 'fixture-id',
                'servername': JAPAN_HOST, 'ws-opts': {'path': '/'}}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'preferred' / 'japan.json'
            owner = (os.getuid(), os.getgid())
            render = render_operator(path) + '\nconsole.log(JSON.stringify(operator(' + json.dumps([seed]) + ')))'

            def nodes():
                result = subprocess.check_output([resolve_node(), '-e', render], timeout=10)
                return json.loads(result)

            rows = ['first.example:8443#日本 原名', 'second.example#日本 備份',
                    'second.example#重复地址', '192.168.0.1#私网', 'third.example:0#坏端口']
            selected = []
            result = publish_rows(rows, path, owner=owner, now=100, endpoints_out=selected)
            self.assertEqual(result, {'nodes': 2, 'checked_at': 100})
            self.assertEqual(selected, [('first.example', 8443), ('second.example', 443)])
            previous = nodes()
            self.assertEqual(previous, nodes())
            self.assertEqual([(n['server'], n['port']) for n in previous],
                             [('first.example', 8443), ('second.example', 443)])
            self.assertTrue(all(n['ws-opts'] == {'path': '/', 'headers': {'Host': JAPAN_HOST}}
                                and n['uuid'] == seed['uuid'] and not n['skip-cert-verify']
                                and not n['udp'] for n in previous))
            self.assertTrue(previous[0]['name'].endswith('%E6%97%A5%E6%9C%AC%20%E5%8E%9F%E5%90%8D'))
            before = path.read_bytes()
            with self.assertRaisesRegex(ValueError, 'no valid entries'):
                publish_rows(['127.0.0.1#坏地址'], path, owner=owner, now=101)
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual(path.stat().st_mode & 0o777, 0o640)
            publish_rows(['next.example#日本 新优选'], path, owner=owner, now=102)
            self.assertEqual([node['server'] for node in nodes()], ['next.example'])

    def test_normalized_selection_is_the_actual_js_projection(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'preferred' / 'japan.json'
            selected = []
            rows = ['Upper.EXAMPLE:443#A', 'Upper.EXAMPLE#B', 'other.example#A',
                    '[2606:4700:0000:0000:0000:0000:0000:1111]:8443#C', '10.0.0.1#local']
            publish_rows(rows, path, owner=(os.getuid(), os.getgid()), endpoints_out=selected)
            self.assertEqual(selected, [('upper.example', 443), ('2606:4700::1111', 8443)])

    def test_migration_only_reads_the_existing_preferred_url(self):
        marker = 'return bestcfPreferredEntries(rows).map(f);'
        example = 'https://preferences.example/list?scope=fixture'
        self.assertEqual(current_preferred_url(f'const preferredUrl = {json.dumps(example)};\n{marker}'), example)
        with self.assertRaises(ValueError):
            current_preferred_url('const preferredUrl = "https://prefs.example";')
        with self.assertRaises(ValueError):
            current_preferred_url(f'const preferredUrl = "https://user:pass@prefs.example";\n{marker}')

    def test_private_preferred_url_is_only_sent_to_the_existing_fetch_client_over_stdin(self):
        url = 'https://prefs.example/list?key=fixture-secret'
        completed = subprocess.CompletedProcess([], 0, b'["first.example"]')
        with patch('bestcf_source.subprocess.run', return_value=completed) as request:
            self.assertEqual(fetch_rows(url, node='fixture-node'), ['first.example'])
        self.assertEqual(request.call_args.args[0][0], 'fixture-node')
        self.assertNotIn(url, ' '.join(request.call_args.args[0]))
        self.assertEqual(json.loads(request.call_args.kwargs['input'])['url'], url)

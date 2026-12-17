import http.server
import base64
import json
import ssl
import subprocess
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path

import upstream_health as health


class UpstreamHealthTests(unittest.TestCase):
    def test_wrong_writer_cannot_create_lock_or_private_state(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.object(health.os, 'geteuid', return_value=root.stat().st_uid + 1):
                with self.assertRaises(PermissionError):
                    health.run('us', state_dir=root)
            self.assertEqual(list(root.iterdir()), [])
        with patch.object(health.os, 'geteuid', return_value=0), self.assertRaises(PermissionError):
            health.run('us', force=True)

    def database(self, root):
        path = root / 'sub-store.json'
        path.write_text(json.dumps({'subs': [
            {'name': 'argo-us', 'source': 'remote', 'url': 'https://local.example/private'},
            {'name': 'argo-jp', 'source': 'remote', 'url': 'https://source.example/fixture-secret#cacheKey=x'},
            {'name': 'other', 'source': 'remote', 'url': 'https://other.example/private'},
        ]}))
        return path

    def test_selects_only_other_remote_fleet_sources(self):
        with tempfile.TemporaryDirectory() as directory:
            rows = health.source_rows(self.database(Path(directory)), 'us')
            self.assertEqual([r['name'] for r in rows], ['argo-jp'])
            self.assertEqual(health.source_rows(self.database(Path(directory)), 'jp')[0]['name'], 'argo-us')

    def test_unexpected_multi_url_or_duplicate_source_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.database(Path(directory))
            doc = json.loads(path.read_text())
            doc['subs'][1]['url'] = 'https://one.example\nhttps://two.example'
            path.write_text(json.dumps(doc))
            with self.assertRaises(ValueError):
                health.source_rows(path, 'us')
            doc['subs'][1]['url'] = 'https://one.example'
            doc['subs'].append(doc['subs'][1])
            path.write_text(json.dumps(doc))
            with self.assertRaises(ValueError):
                health.source_rows(path, 'us')

    def test_body_requires_complete_unique_node_records(self):
        good = b'proxies:\n  - {name: JP-one, server: example.org, port: 443, type: vless}\n'
        self.assertEqual(health.check_body(good), 1)
        for bad in (b'<html>ok</html>', b'proxies: []', b'proxies: [{name: x, port: 443}]',
                    b'proxies: [{name: x, server: a, port: 1}, {name: x, server: b, port: 2}]',
                    b'x' * (health.MAX_BODY + 1)):
            with self.subTest(size=len(bad)), self.assertRaises(ValueError):
                health.check_body(bad)

    def test_failures_preserve_verified_success_and_retry_without_secrets(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            database = self.database(root)
            good = lambda item: {'name': item['name'], 'passed': True, 'nodes': 7, 'elapsed_ms': 10}
            bad = lambda item: {'name': item['name'], 'passed': False, 'error_type': 'TimeoutError'}
            first = health.run('us', database, root, now=10000, checker=good)
            self.assertEqual(first['status'], 'healthy')
            self.assertEqual(first['sources'][0]['last_success'], 10000)
            self.assertEqual(health.run('us', database, root, now=10001, checker=bad)['skipped'], True)
            failed_once = health.run('us', database, root, now=11800, checker=bad)
            self.assertEqual(failed_once['status'], 'degraded')
            self.assertEqual(failed_once['sources'][0]['last_success'], 10000)
            self.assertEqual(health.run('us', database, root, now=12000, checker=good)['skipped'], True)
            failed_twice = health.run('us', database, root, now=12100, checker=bad)
            self.assertEqual(failed_twice['status'], 'failed')
            self.assertEqual(failed_twice['sources'][0]['last_success'], 10000)
            self.assertNotIn('fixture-secret', (root / 'us.json').read_text())
            self.assertEqual((root / 'us.json').stat().st_mode & 0o777, 0o600)
            recovered = health.run('us', database, root, now=12400, checker=good)
            self.assertEqual(recovered['status'], 'healthy')
            self.assertEqual(recovered['sources'][0]['last_success'], 12400)

    def test_cache_is_never_consulted_and_missing_success_remains_unknown(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            database = self.database(root)
            (root / 'root.json').write_text(json.dumps({'cached': 'fixture-private-cache'}))
            failed = health.run('us', database, root, now=10000,
                                checker=lambda s: {'name': s['name'], 'passed': False, 'error_type': 'TimeoutError'})
            self.assertEqual(failed['sources'][0]['last_success'], None)
            self.assertNotIn('fixture-private-cache', json.dumps(failed))

    def test_removed_remote_sources_do_not_create_a_false_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            database = self.database(root)
            doc = json.loads(database.read_text())
            doc['subs'][1]['source'] = 'local'
            database.write_text(json.dumps(doc))
            result = health.run('us', database, root, now=10000)
            self.assertEqual(result['status'], 'not_required')
            self.assertEqual(result['sources'], [])

    def test_invalid_database_preserves_prior_verified_success(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            database = self.database(root)
            health.run('us', database, root, now=1, checker=lambda s: {'name': s['name'], 'passed': True})
            database.write_text('{ invalid')
            result = health.run('us', database, root, now=2000)
            self.assertEqual(result['status'], 'failed')
            self.assertEqual(result['sources'][0]['last_success'], 1)
            self.assertNotIn('invalid', json.dumps(result))

    def test_corrupt_previous_extra_fields_are_not_republished(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            database = self.database(root)
            (root / 'us.json').write_text(json.dumps({'schema': 1, 'last_attempt': 1,
                'status': 'healthy', 'sources': [{'name': 'argo-jp', 'passed': True,
                'last_success': 1, 'secret': 'fixture-secret'}]}))
            database.write_text('{ invalid')
            result = health.run('us', database, root, now=2000)
            self.assertEqual(result['sources'][0]['last_success'], 1)
            self.assertNotIn('fixture-secret', json.dumps(result))

    def test_summary_rejects_stale_and_untrusted_extra_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'us.json').write_text(json.dumps({'schema': 1, 'last_attempt': 100,
                'status': 'healthy', 'sources': [{'name': 'argo-jp', 'passed': True,
                'last_success': 100, 'secret': 'fixture-secret'}]}))
            result = health.summary('us', root, now=100 + 2 * health.INTERVAL + 1)
            self.assertEqual(result['status'], 'stale')
            self.assertNotIn('fixture-secret', json.dumps(result))
            self.assertEqual(health.summary('../us', root), {'configured': False})

    def test_published_membership_and_per_source_retry(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            database = self.database(root)
            doc = json.loads(database.read_text())
            doc['subs'][0]['url'] = 'http://127.0.0.1:18086/argo-source/' + 'x' * 22
            doc['subs'].append({'name': 'external-seven-de', 'source': 'local',
                                'content': 'trojan://secret@test.example:443#demo'})
            doc['collections'] = [
                {'name': 'all', 'subscriptions': ['argo-us', 'argo-jp']},
                {'name': 'shadowrocket-us', 'subscriptions': ['argo-us']},
                {'name': 'external-seven', 'subscriptions': ['external-seven-de']},
                {'name': 'server-check-candidate', 'subscriptions': ['other']},
            ]
            database.write_text(json.dumps(doc))

            def check(source):
                if source['name'] == 'external-seven-de':
                    return health.check_source(source)
                if source['kind'] == 'local-export':
                    return {'name': source['name'], 'passed': True, 'nodes': 7, 'snapshot_at': 990}
                return {'name': source['name'], 'passed': False, 'error_type': 'TimeoutError'}

            first = health.run('us', database, root, now=1000, checker=check)
            jp, us, snapshot = first['sources']
            self.assertEqual(first['status'], 'degraded')
            self.assertIsNone(jp['last_fresh_success'])
            self.assertEqual(us['collections'], ['all', 'shadowrocket-us'])
            self.assertEqual(us['snapshot_age_seconds'], 10)
            self.assertIsNone(us['cache_age_seconds'])
            self.assertEqual(snapshot['kind'], 'snapshot')
            self.assertEqual(snapshot['nodes'], 1)
            self.assertIsNone(snapshot['last_fresh_success'])

            def retry(source):
                self.assertEqual(source['name'], 'argo-jp')
                return {'name': 'argo-jp', 'passed': True, 'nodes': 8}

            recovered = health.run('us', database, root, now=1300, checker=retry)
            self.assertEqual(recovered['status'], 'healthy')
            self.assertEqual(recovered['sources'][0]['consecutive_failures'], 0)
            self.assertEqual(recovered['sources'][1]['fresh_age_seconds'], 300)
            self.assertNotIn('trojan://', (root / 'us.json').read_text())

    def test_supported_serialized_sources_and_constrained_local_export(self):
        links = b'trojan://key@example.test:443#one\nvless://uuid@example.test:443#two\n'
        self.assertEqual(health.check_body(links), 2)
        self.assertEqual(health.check_body(base64.b64encode(links)), 2)
        with self.assertRaises(ValueError):
            health.check_body(b'https://example.test/subscription')
        for url in ('http://127.0.0.1:3001/private', 'http://example.test:18086/argo-source/' + 'x' * 22):
            self.assertFalse(health.check_source({'name': 'argo-us', 'kind': 'local-export', 'url': url})['passed'])

    def test_invalid_instance_and_source_urls_do_not_leak(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                health.run('../us', self.database(Path(directory)), Path(directory))
        for url in ['http://source.example/fixture-secret', 'https://user:fixture-secret@source.example/',
                    'https://source.example/fixture-secret\nother']:
            result = health.check_source({'name': 'argo-jp', 'url': url, 'ua': 'test'})
            self.assertFalse(result['passed'])
            self.assertNotIn('fixture-secret', json.dumps(result))

    def test_real_https_validates_tls_and_rejects_redirect(self):
        requests = []
        body = b'proxies:\n  - {name: JP-one, server: example.org, port: 443, type: vless}\n'

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append(self.path)
                if self.path.startswith('/redirect'):
                    self.send_response(302)
                    self.send_header('Location', f'https://127.0.0.1:{self.server.server_port}/leaked')
                    self.end_headers()
                else:
                    self.send_response(200)
                    self.send_header('Content-Type', 'text/yaml')
                    self.end_headers()
                    self.wfile.write(body)
            def log_message(self, *args):
                pass

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cert, key = root / 'cert.pem', root / 'key.pem'
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt',
                'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', str(key), '-out', str(cert),
                '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1'],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            server.socket = context.wrap_socket(server.socket, server_side=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                url = f'https://127.0.0.1:{server.server_port}/private?token=fixture-secret#cacheKey=fixture'
                source = {'name': 'argo-jp', 'url': url, 'ua': 'test'}
                self.assertFalse(health.check_source(source)['passed'])
                verified = ssl.create_default_context(cafile=str(cert))
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), health.NoRedirect(),
                                                     urllib.request.HTTPSHandler(context=verified))
                result = health.check_source(source, opener)
                self.assertTrue(result['passed'])
                self.assertEqual(result['nodes'], 1)
                self.assertEqual(requests[-1], '/private?token=fixture-secret')
                self.assertNotIn('fixture-secret', json.dumps(result))
                source['url'] = f'https://127.0.0.1:{server.server_port}/redirect?token=fixture-secret'
                redirected = health.check_source(source, opener)
                self.assertFalse(redirected['passed'])
                self.assertEqual(redirected['http_status'], 302)
                self.assertFalse(any(item.startswith('/leaked') for item in requests))
            finally:
                server.shutdown()
                server.server_close()
                thread.join(5)

    def test_snapshot_metadata_timestamp_reports_snapshot_age(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            database = root / 'sub-store.json'
            database.write_text(json.dumps({
                'subs': [
                    {'name': 'gcp-proxy', 'source': 'local', 'content': 'vless://id@example.org:443#tokyo-1',
                     'updatedAt': 1_700_000_000_000},
                ],
                'collections': [{'name': 'all', 'subscriptions': ['gcp-proxy']}],
            }))
            result = health.run('us', database, root, now=1_700_000_060)
            self.assertEqual(result['status'], 'healthy')
            self.assertEqual(result['sources'][0]['kind'], 'snapshot')
            self.assertEqual(result['sources'][0]['snapshot_at'], 1_700_000_000.0)
            self.assertEqual(result['sources'][0]['snapshot_age_seconds'], 60)
            self.assertEqual(result['sources'][0]['snapshot_time_basis'], 'object_updated')
            self.assertIsNone(result['sources'][0]['generated_at'])



    def test_content_observations_do_not_invent_generation_or_hide_failures(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            database = root / 'db.json'

            def observe(now, content, **metadata):
                database.write_text(json.dumps({
                    'subs': [{'name': 'test', 'source': 'local', 'content': content, **metadata}],
                    'collections': [{'name': 'all', 'subscriptions': ['test']}],
                }))
                result = health.run('us', database, root, now=now, force=True)
                view = health.summary('us', root, now=now)
                for output in (result, view):
                    self.assertNotIn('content_sha256', json.dumps(output))
                    self.assertNotIn('fixture-token', json.dumps(output))
                self.assertEqual(result['sources'], view['sources'])
                return result['sources'][0]

            raw = 'vless://fixture-token@example.org:443#one'
            first = observe(100, raw)
            self.assertEqual(first['content_seen_since'], 100)
            self.assertIsNone(first['last_change_observed'])
            self.assertIsNone(first['generated_at'])
            self.assertIsNone(first['generation_age_seconds'])
            self.assertEqual(first['snapshot_time_basis'], 'unknown')
            same = observe(200, raw)
            self.assertEqual(same['last_success'], 200)
            self.assertEqual(same['matching_sample_span_seconds'], 100)
            self.assertEqual(same['content_seen_since'], 100)
            self.assertIsNone(same['generated_at'])
            changed = observe(300, raw + '-new', snapshot_at=40)
            self.assertEqual(changed['last_change_observed'], 300)
            self.assertEqual(changed['generation_age_seconds'], 260)
            self.assertEqual(changed['content_seen_since'], 300)
            failed = observe(400, 'bad-body', snapshot_at=399)
            self.assertFalse(failed['passed'])
            self.assertEqual(failed['last_success'], 300)
            self.assertEqual(failed['verified_age_seconds'], 100)
            self.assertEqual(failed['generated_at'], 40)
            self.assertEqual(failed['matching_sample_span_seconds'], 0)
            fixed = observe(500, raw + '-new', snapshot_at=40)
            self.assertTrue(fixed['passed'])
            self.assertEqual(fixed['last_change_observed'], 300)
            self.assertEqual(fixed['generated_at'], 40)
            self.assertEqual(fixed['generation_age_seconds'], 460)
            future = observe(600, raw, snapshot_at=601)
            self.assertEqual(future['snapshot_time_basis'], 'unknown')
            self.assertIsNone(future['generated_at'])
            self.assertIsNone(future['generation_age_seconds'])
            self.assertNotIn('fixture-token', (root/'us.json').read_text())

    def test_mtime_is_not_upstream_generation(self):
        item = {'name': 'argo-us', 'kind': 'local-export', 'passed': True, 'nodes': 7,
                'snapshot_time_basis': 'http_modified', 'snapshot_at': 1}
        row = health.update_row({'kind': 'local-export', 'collections': ['all']}, item, {}, 6000000)
        receive = health.with_ages(row, 6000120)
        self.assertTrue(receive['passed'])
        self.assertEqual(receive['snapshot_age_seconds'], 6000119)
        self.assertEqual(receive['verified_age_seconds'], 120)
        self.assertIsNone(receive['generated_at'])
        self.assertIsNone(receive['generation_age_seconds'])


if __name__ == '__main__':
    unittest.main()

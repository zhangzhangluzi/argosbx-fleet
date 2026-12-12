import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

import ha_delivery as h
import test_ha_payload


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        fixture = test_ha_payload.PayloadTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.root = fixture.dest
        self.front, self.back = 'sub.example.com:8443', 'fixture.invalid:8443'
        self.public = '/s/' + 'a' * 32
        self.prefix = '/' + 'b' * 32
        self.raw = self.prefix + h.RAW
        self.settings = dict(fixture.settings, original_stash_url='https://' + self.back + self.raw + '?target=Stash')
        self.meta = h.payload.install(h.payload.build(self.settings), self.root, self.settings)
        self.active = self.root / 'active'
        self.authorize = Mock(return_value=True)
        self.tokens = fixture.share
        self.urls = {k: v[0] + '?token=' + self.tokens[k] for k, v in h.payload.ROUTES.items()}

    def request(self, uri, agent='', host=None):
        return h.resolve(self.root, self.settings, host or self.front, uri, agent, self.authorize)

    def check(self, uri, name, agent='', host=None):
        status, headers, data = self.request(uri, agent, host)
        self.assertEqual(status, 200)
        self.assertEqual(headers['Cache-Control'], 'private, no-store')
        self.assertEqual(headers['CDN-Cache-Control'], 'no-store')
        self.assertEqual(data, (self.active / name).read_bytes())
        self.assertEqual(hashlib.sha256(data).hexdigest(), self.meta['files'][name])

    def deny(self, uri, host=None, code=404):
        status, headers, data = self.request(uri, host=host)
        self.assertEqual((status, data), (code, b''))
        self.assertIn('no-store', headers['Cache-Control'])
        self.assertNotIn('ETag', headers)

    def test_unified_eight_variants_and_agents(self):
        for name in h.payload.unified_lkg.PUBLIC_FILES:
            fmt = 'stash' if name.startswith('stash') else Path(name).stem
            ua = 'Stash/3.4' if name == 'stash-legacy.yaml' else 'curl'
            self.check(self.public + '?format=' + fmt, 'unified/' + name, ua)
        for ua, name in [('Stash/3.4', 'stash-legacy.yaml'), ('Stash/3.6', 'stash-modern.yaml'),
                         ('StashMac/4.2', 'stash-legacy.yaml'), ('Stash/4.2 iOS', 'stash-modern.yaml'),
                         ('Stash Mac/4.3', 'stash-modern.yaml'), ('Stash', 'stash-modern.yaml'),
                         ('FlClash/1', 'clash.yaml'), ('Shadowrocket/2.2', 'shadowrocket.txt')]:
            self.check(self.public, 'unified/' + name, ua)
            self.check(self.public + '?format=auto', 'unified/' + name, ua)
            self.check(self.raw, 'unified/' + name, ua, self.back)
        self.authorize.assert_not_called()

    def test_original_and_file_download(self):
        for suffix, ua, name in [
                ('?target=URI', 'Stash/3.4', 'shadowrocket.txt'),
                ('?target=ClashMeta', 'Stash/3.4', 'clash.yaml'),
                ('?target=Stash', 'Stash/3.4', 'stash-legacy.yaml'),
                ('?target=stash', 'curl', 'stash-modern.yaml'),
                ('/Stash', 'Stash/3.6', 'stash-modern.yaml')]:
            self.check(self.raw + suffix, 'unified/' + name, ua, self.back)
        self.check(self.prefix + '/api/file/stash', 'unified/stash-legacy.yaml', 'Stash/3.5', self.back)
        self.check(self.prefix + '/api/file/stash', 'unified/stash-modern.yaml', host=self.back)
        self.authorize.assert_not_called()

    def test_seven_six_variants_and_filtered_download(self):
        for host in (self.front, self.back, 'fixture.invalid', 'sub.example.com'):
            for variant, (path, name, target, agent) in h.seven_lkg.VARIANTS.items():
                scope = h.seven_lkg.scope(path)
                url = self.urls[scope]
                if target:
                    url += '&target=' + target
                self.check(url, 'seven/' + name, agent, host)
                self.authorize.assert_called_with(scope, self.meta['tokens'][scope])
            col = self.urls['collection']
            for suffix, ua, name in [('', 'Stash', 'stash-legacy.yaml'),
                                     ('', 'Shadowrocket', 'shadowrocket.txt'),
                                     ('&platform=Mihomo', 'curl', 'clash.yaml'),
                                     ('&target=Stash', 'Stash/4.3', 'stash-modern.yaml'),
                                     ('&target=URI&only=jpself', 'Shadowrocket', 'jpself.txt')]:
                self.check(col + suffix, 'seven/' + name, ua, host)
            self.check(h.seven_lkg.COLLECTION + '?target=Stash&token=' + self.tokens['collection'],
                       'seven/stash-legacy.yaml', 'Stash/3.4', host)

    def test_rule_dependencies(self):
        for host in (self.front, self.back):
            for name, url in self.meta['paths'].items():
                self.check(url, name, host=host)
                self.deny(url + '?x=1', host)
            self.check(self.urls['ads'], 'assets/seven.list', host=host)
            self.authorize.assert_called_with('ads', self.meta['tokens']['ads'])
        self.check(self.prefix + '/api/file/shadowrocket-ads', 'assets/unified.list', host=self.back)

    def test_cross_scope_and_revocation(self):
        for scope, uri in self.urls.items():
            self.authorize.reset_mock()
            self.deny(uri.replace(self.tokens[scope], 'y' * 32))
            self.deny(uri.replace(self.tokens[scope], self.tokens['policy' if scope != 'policy' else 'ads']))
            self.authorize.assert_not_called()
            for permission, code in ((False, 404), (None, 503), (1, 503)):
                self.authorize.return_value = permission
                self.deny(uri, code=code)
            self.authorize.side_effect = OSError('unavailable')
            self.deny(uri, code=503)
            self.authorize.side_effect = None

    def test_strict_inputs_and_management_boundary(self):
        col = self.urls['collection']
        for uri in (self.public + '?format=shadowrocket-gb', self.public + '?format=stash&format=clash',
                    self.public + '/x', self.public + '?format=%63lash', self.public + '#',
                    'https://' + self.front + self.public, '/' + self.public, self.public + '?',
                    col + '&platform=stash&target=URI', col + '&token=' + self.tokens['collection'],
                    col + '&target=surge', col + '&only=jpself&target=Stash', col + '&unknown=1',
                    self.urls['ads'] + '&target=URI', self.urls['policy'] + '&only=jpself', self.raw,
                    h.seven_lkg.POLICY, '/rules/geo/../../manifest.json', self.public + '?format=../manifest'):
            self.deny(uri)
        for suffix in ('', '/api/tokens', '/api/file/stash/sub', '/api/file/stash?x=1',
                       '/api/file/shadowrocket-ads?foo=bar', '/download/collection/all?target=URI&noCache=1'):
            self.deny(self.prefix + suffix, self.back)
        self.deny(self.public, self.back)
        self.deny(self.public, 'other.invalid')
        self.deny(col, 'sub.example.com:443')
        self.deny(col, 'sub.example.com:8443@evil.invalid')
        self.authorize.assert_not_called()

    def test_expiry_during_authorization_and_generation_change(self):
        with patch.object(h.payload.time, 'time', side_effect=[
                self.meta['captured'], min(self.meta['expires'].values())]):
            self.deny(self.urls['collection'], code=503)
        with patch.object(h.payload.time, 'time', return_value=self.meta['captured'] - 1):
            self.deny(self.public, code=503)
        def rotate(*args):
            self.active.unlink()
            self.active.symlink_to('gen-ha-12345678')
            return True
        self.authorize.side_effect = rotate
        self.deny(self.urls['policy'], code=503)

    def test_changed_header_size_digest_and_links(self):
        path = self.active / h.payload.HEADERS
        path.write_bytes(b'{}')
        self.deny(self.urls['collection'], code=503)
        path = self.active / 'unified/clash.yaml'
        before = path.read_bytes()
        path.write_bytes(b'invalid')
        self.deny(self.public, code=503)
        path.write_bytes(b'x' * (h.payload.recovery.health.MAX_BODY + 1))
        self.deny(self.public, code=503)
        outside = self.root / 'other'
        outside.write_bytes(before)
        path.unlink()
        path.symlink_to(outside)
        self.deny(self.public, code=503)
        path.unlink()
        path.write_bytes(before)
        meta = json.loads((self.active / 'manifest.json').read_bytes())
        meta['paths'][next(iter(meta['paths']))] = '/admin'
        (self.active / 'manifest.json').write_bytes(h.payload._json(meta))
        self.deny(self.public, code=503)
        self.active.unlink()
        self.active.symlink_to('../outside')
        self.deny(self.public, code=503)

    def test_unix_get_head_and_rejections(self):
        with tempfile.TemporaryDirectory(dir='/tmp') as directory:
            sock = Path(directory) / 'ha.sock'
            ready = threading.Event()
            live = []
            original = h._Server.serve_forever
            def started(server):
                live.append(server)
                ready.set()
                original(server, poll_interval=0.02)
            with patch.object(h._Server, 'serve_forever', started):
                thread = threading.Thread(target=h.serve, args=(sock, self.root, self.settings, self.authorize),
                                          daemon=True)
                thread.start()
                self.assertTrue(ready.wait(3))
                try:
                    self.assertEqual(sock.stat().st_mode & 0o777, 0o660)
                    for verb, uri, expected in [('GET', self.public, 200), ('HEAD', self.public, 200),
                                                ('GET', '/' + self.public, 400), ('POST', self.public, 405),
                                                ('GET', '/api', 404), ('HEAD', self.urls['ads'], 200)]:
                        with socket.socket(socket.AF_UNIX) as wire:
                            wire.settimeout(2)
                            wire.connect(str(sock))
                            wire.sendall((f'{verb} {uri} HTTP/1.1\r\nHost: {self.front}\r\n'
                                          'If-None-Match: *\r\n\r\n').encode())
                            response = http.client.HTTPResponse(wire, method=verb)
                            response.begin()
                            self.assertEqual(response.status, expected)
                            self.assertIn('no-store', response.getheader('Cache-Control'))
                            actual = response.read()
                            if verb == 'GET' and expected == 200:
                                self.assertEqual(actual, (self.active / 'unified/clash.yaml').read_bytes())
                            else:
                                self.assertEqual(actual, b'')
                            if verb == 'HEAD' and expected == 200:
                                self.assertGreater(int(response.getheader('Content-Length')), 0)
                    with self.assertRaises(ValueError):
                        h.serve(sock, self.root, self.settings, self.authorize)
                finally:
                    live[0].shutdown()
                    thread.join(2)
                self.assertFalse(sock.exists())
                sock.write_bytes(b'unrelated')
                with self.assertRaises(ValueError):
                    h.serve(sock, self.root, self.settings, self.authorize)
                self.assertEqual(sock.read_bytes(), b'unrelated')

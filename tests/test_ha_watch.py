import contextlib
import io
import json
from pathlib import Path
import socket
import ssl
import sys
import unittest
from unittest.mock import Mock, patch

import ha_watch as w
import test_ha_payload
import test_ha_dns


class WatchTests(unittest.TestCase):
    def setUp(self):
        fixture = test_ha_payload.PayloadTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.root = fixture.dest
        self.meta = w.delivery.payload.install(w.delivery.payload.build(fixture.settings),
                                               self.root, fixture.settings)
        self.body = (self.root / 'active/unified/clash.yaml').read_bytes()
        self.ledger = fixture.base / 'ledger'
        self.write_ledger()
        self.front, self.back = 'sub.example.com', 'fixture.invalid'
        self.us, self.jp = '192.0.2.8', '198.51.100.5'
        dns = dict(zone_id='c' * 32, expected_ipv4=self.jp, us_ipv4=self.us, jp_ipv4=self.jp,
                   state_file=str(fixture.base / 'state'), records={
                       'A': dict(id='a' * 32, name=self.front, proxied=True, ttl=1),
                       'B': dict(id='b' * 32, name=self.back, proxied=False, ttl=300)})
        self.settings = dict(fixture.settings, dns=dns, root=str(self.root), ledger=str(self.ledger),
                             cert_root=str(fixture.base / 'certs'))
        self.api = test_ha_dns.Fake(dns)
        self.status = {}
        self.fetch = fixture.enter_patch(patch.object(w, '_fetch', side_effect=self.response))
        fixture.enter_patch(patch.object(w.ha_dns, '_Cloudflare', return_value=self.api))
        self.clock = fixture.enter_patch(patch.object(w.time, 'time', return_value=fixture.now))

    def write_ledger(self, armed=True, denied=None):
        self.ledger.write_text(json.dumps(dict(schema=1, approved=self.meta["tokens"], armed=armed, denied=denied or {})))
        self.ledger.chmod(0o600)

    def response(self, host, ip, uri, cert_root):
        result = self.status.get((host, ip), 'ok')
        if isinstance(result, list):
            result = result.pop(0)
        if isinstance(result, Exception):
            raise result
        return result if isinstance(result, tuple) else (result, self.body)

    def sample(self):
        self.clock.return_value += 60
        return w.run(self.settings, enabled=True)

    def test_full_delivery_matrix(self):
        import delivery_drill
        from unittest.mock import patch
        with patch.object(delivery_drill, 'audit') as audit:
            result = delivery_drill.drill(self.settings, dict(collection='c'*32, policy='p'*32, ads='x'*32))
            self.assertEqual(result, dict(downloads=19, denied=7))
            self.assertEqual(audit.call_count,19)
        diagnostics = {}
        (self.root/'active/seven/stash-modern.yaml').write_bytes(b'bad')
        self.assertEqual(w._ready(self.settings,diagnostics)[0],'unavailable')
        self.assertEqual(diagnostics['stage'],'file_digest')

    def test_dry_run_and_explicit_fixed_targets(self):
        data = w.run(self.settings)
        self.assertFalse(data['enabled'])
        self.assertEqual(data['readiness'], 'ready')
        self.assertTrue(all(v == {'us': 'ok', 'jp': 'ok'} for v in data['probes'].values()))
        self.assertFalse(Path(self.settings['dns']['state_file']).exists())
        self.assertEqual(self.fetch.call_count, 4)
        for host, uri in [(self.front, '/s/' + 'a'*32 + '?format=clash'),
                          (self.back, '/' + 'b'*32 + '/download/collection/all?target=ClashMeta')]:
            self.fetch.assert_any_call(host, self.us, uri, None)
            self.fetch.assert_any_call(host, '127.0.0.1', uri, self.settings['cert_root'])

    def test_confirmed_errors_only_and_recovery(self):
        self.status[self.front, self.us] = TimeoutError()
        for _ in range(3):
            data = self.sample()
        self.assertEqual(data['records']['A']['target'], 'jp')
        self.assertEqual(data['records']['B']['target'], 'us')
        self.assertEqual(self.fetch.call_count, 15)
        self.status.clear()
        for _ in range(5):
            data = self.sample()
        self.assertEqual(data['records']['A']['target'], 'us')
        self.assertEqual(self.api.writes, [('a'*32, self.jp), ('a'*32, self.us)])

    def test_unknowns_and_invalid_profiles_break_streak(self):
        for value in (['network', 'ok'], ['server_error', 'client_error'], ssl.SSLCertVerificationError(),
                      'client_error', 'origin_fallback', ('ok', b'bad'), OSError('not a known error')):
            self.status[self.front, self.us] = value
            self.assertEqual(self.sample()['records']['A']['count'], 0)
        self.status[self.front, self.us] = 'server_error'
        self.status[self.front, '127.0.0.1'] = ('ok', self.body + b'\n')
        self.assertEqual(self.sample()['probes']['public']['jp'], 'standby_mismatch')
        self.status[self.front, '127.0.0.1'] = 'wrong_source'
        self.assertEqual(self.sample()['records']['A']['count'], 0)
        self.assertFalse(self.api.writes)

    def test_rotation_rechecks_only_japan_once_and_still_fails_closed(self):
        for second, expected in [(None,'ready'),('generation','changed'),('revoked','changed')]:
            self.fetch.reset_mock()
            with patch.object(w, '_change', side_effect=['generation',second]):
                result = self.sample()
            self.assertEqual(result['readiness'],expected)
            self.assertEqual(result['diagnostics']['change'],'generation')
            self.assertEqual(self.fetch.call_count,6)
            self.assertEqual(sum(c.args[1]==self.us for c in self.fetch.call_args_list),2)
            self.assertFalse(self.api.writes)

    def test_ledger_gate_and_stale_window(self):
        self.status[self.back, self.us] = 'network'
        self.write_ledger(armed=False)
        self.assertEqual(self.sample()['readiness'], 'unarmed')
        self.write_ledger(denied={self.meta['tokens']['ads']: 100})
        self.assertEqual(self.sample()['readiness'], 'revoked')
        self.ledger.unlink()
        self.assertEqual(self.sample()['readiness'], 'unavailable')
        self.write_ledger()
        self.clock.return_value = min(self.meta['expires'].values()) - 920
        self.assertEqual(self.sample()['readiness'], 'expiring')
        self.assertFalse(self.api.writes)

    def test_recheck_ledger_and_all_download_digests(self):
        self.status[self.back, self.us] = 'network'
        def revoke(*args):
            if args[:2] == (self.front, self.us):
                self.write_ledger(armed=False)
            return self.response(*args)
        self.fetch.side_effect = revoke
        data = self.sample()
        self.assertEqual(data['readiness'], 'changed')
        self.assertEqual(data['diagnostics']['change'], 'unarmed')
        self.assertNotIn('recheck',data['diagnostics'])
        self.assertEqual(data['records']['B']['count'], 0)
        self.write_ledger()
        (self.root / 'active/seven/raw.txt').write_bytes(b'invalid')
        self.assertEqual(self.sample()['readiness'], 'unavailable')

    def test_no_connections_for_mismatched_record(self):
        self.settings['dns']['records']['B']['name'] = 'wrong.invalid'
        with self.assertRaises(ValueError):
            self.sample()
        self.fetch.assert_not_called()
        self.assertFalse(self.api.calls)

    def test_sanitized_cli(self):
        config = self.root / 'test-settings'
        config.write_text(json.dumps(self.settings))
        config.chmod(0o600)
        out = io.StringIO()
        with patch.object(sys, 'argv', ['ha_watch.py', str(config)]), contextlib.redirect_stdout(out):
            self.assertEqual(w.main(), 0)
        result = json.loads(out.getvalue())
        self.assertEqual(set(result['records']), {'public', 'backend'})
        for secret in [self.front, self.us, self.back, self.jp, 'https://', '/s/', 'target=', 'a'*32]:
            self.assertNotIn(secret, out.getvalue())


class TransportTests(unittest.TestCase):
    def test_ssl_verification_and_status_gate(self):
        with patch.object(w.socket, 'socket') as connections, patch.object(w.ssl, 'create_default_context') as tls, \
                patch.object(w.http.client, 'HTTPSConnection') as https, patch.object(w, '_cert_matches') as match:
            raw = connections.return_value.__enter__.return_value
            wire = tls.return_value.wrap_socket.return_value
            wire.getpeercert.return_value = {'notAfter': 'Dec 31 12:00:00 2099 GMT'}
            conn = https.return_value
            response = conn.getresponse.return_value
            response.length = 2
            response.read.return_value = b'ok'
            response.status = 200
            response.getheader.return_value = 'lkg-cache'
            match.return_value = True
            def call():
                return w._fetch('example.invalid', '127.0.0.1', '/test', '/test/certs')
            self.assertEqual(call(), ('ok', b'ok'))
            connections.assert_called_once_with(socket.AF_INET, socket.SOCK_STREAM)
            raw.connect.assert_called_once_with(('127.0.0.1', 8443))
            tls.return_value.wrap_socket.assert_called_once_with(raw, server_hostname='example.invalid')
            self.assertFalse(conn.auto_open)
            self.assertEqual(conn.request.call_args.kwargs['headers']['Host'], 'example.invalid:8443')
            for code, expected in [(301, 'unexpected_http'), (401, 'client_error'),
                                   (403, 'client_error'), (503, 'server_error')]:
                response.status = code
                self.assertEqual(call(), (expected, b''))
            response.status = 200
            response.getheader.return_value = None
            self.assertEqual(call()[0], 'wrong_source')
            match.return_value = False
            self.assertEqual(call()[0], 'standby_certificate')
            match.return_value = True
            wire.getpeercert.return_value = {'notAfter': 'Dec 31 12:00:00 2020 GMT'}
            self.assertEqual(call()[0], 'standby_certificate')

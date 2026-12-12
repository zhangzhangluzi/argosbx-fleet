import hashlib
import json
import socket
import unittest
from unittest.mock import patch

import standby_probe as probe
import test_recovery_drill


class StandbyTests(unittest.TestCase):
    HOSTS = ('sub.example.com', 'fixture.invalid')

    def setUp(self):
        fixture = test_recovery_drill.RecoveryTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.base = fixture.base.resolve()
        self.feeds = self.base / 'domain-sets'
        self.feeds.mkdir(mode=0o700)
        manifest = {}
        for scope, path, before, host in (
            ('unified', fixture.unified, 'https://sub.example.com/ads', self.HOSTS[0]),
            ('seven', fixture.seven, 'https://fixture.invalid/seven', self.HOSTS[1]),
        ):
            policy = path / 'shadowrocket-config.conf'
            url = f'https://{host}:8443/drill/{scope}/ads'
            policy.write_text(policy.read_text().replace(before, url))
            feed = self.feeds / (scope + '.list')
            feed.write_bytes(b'.ads.example\nexample.org\n')
            feed.chmod(0o600)
            manifest[scope] = {'url_sha256': hashlib.sha256(url.encode()).hexdigest(),
                               'sha256': hashlib.sha256(feed.read_bytes()).hexdigest()}
        index = self.feeds / 'manifest.json'
        index.write_text(json.dumps(manifest))
        index.chmod(0o600)

    def test_all_downloads_are_new_loopback_connections_with_private_tls(self):
        connections = []
        connect = socket.socket.connect

        def record(sock, address):
            self.assertEqual(address[0], '127.0.0.1')
            self.assertNotIn(address[1], (0, 443, 8443))
            connections.append(address)
            return connect(sock, address)

        with patch.object(socket.socket, 'connect', record), patch('socket.getaddrinfo', side_effect=AssertionError):
            report = probe.drill(self.base, *self.HOSTS)
        self.assertTrue(report['passed'])
        self.assertTrue(report['temporary_certificate'])
        self.assertEqual(report['host_sni_verified'], 2)
        self.assertEqual(report['host_sni_mismatch_denied'], 1)
        self.assertEqual(report['unified_formats'], 8)
        self.assertEqual(report['seven_formats'], 6)
        self.assertEqual(report['public_assets_verified'], 4)
        self.assertEqual(report['domain_sets_verified'], 2)
        for key in ('invalid_denied', 'missing_denied', 'revoked_denied'):
            self.assertEqual(report[key], 16)
        for key in ('production_certificate_verified', 'live_authorization_verified', 'takeover_ready'):
            self.assertFalse(report[key])
        self.assertEqual(len(connections), 20 + 1 + 16 * 3)
        self.assertEqual(len(set(connections)), 1)
        for text in ('fixture.invalid', 'private-', 'https://', 'Bearer'):
            self.assertNotIn(text, repr(report))

    def test_missing_dynamic_captures_do_not_claim_a_full_rehearsal(self):
        self.feeds.rename(self.base / 'unused')
        result = probe.drill(self.base, *self.HOSTS)
        self.assertFalse(result['passed'])
        self.assertEqual(result['domain_sets_verified'], 0)

    def test_unknown_host_or_changed_capture_fails_before_a_listener_is_opened(self):
        with patch('socket.socket', side_effect=AssertionError):
            with self.assertRaisesRegex(ValueError, 'failed in inputs'):
                probe.drill(self.base, 'other.example', self.HOSTS[1])
            (self.feeds / 'seven.list').write_bytes(b'private-error')
            with self.assertRaisesRegex(ValueError, 'failed in inputs') as failure:
                probe.drill(self.base, *self.HOSTS)
            self.assertNotIn('private-error', str(failure.exception))

    def test_wire_corruption_and_denial_with_a_body_are_rejected(self):
        request = probe._get

        def failure(*args, **kwargs):
            status, body = request(*args, **kwargs)
            return status, b'private-error' if status == code else body

        for code in (200, 403):
            with self.subTest(code=code), patch.object(probe, '_get', side_effect=failure):
                with self.assertRaisesRegex(ValueError, 'failed in loopback HTTPS') as result:
                    probe.drill(self.base, *self.HOSTS)
                self.assertNotIn('private-error', str(result.exception))

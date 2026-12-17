import io
import json
import subprocess
import tarfile
import time
import unittest
from unittest.mock import patch

import standby_bundle as b
import test_recovery_drill


class BundleTests(unittest.TestCase):
    def setUp(self):
        fixture = test_recovery_drill.RecoveryTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.root = fixture.base.resolve()
        self.settings = {'public_url': 'https://sub.example.com:8443/s/' + 'a'*32,
                         'backend_url': 'https://fixture.invalid:8443/' + 'b'*32}
        self.config = {'subscription': self.settings, 'coordinator': 'us',
                       'servers': [{'id': 'jp', 'country': 'JP'}]}
        self.feed1 = self.settings['backend_url'] + '/api/file/shadowrocket-ads'
        self.feed2 = 'https://sub.example.com:8443/share/file/external-seven-shadowrocket-ads?token=' + 'x'*32
        for path, before, url in ((fixture.unified, 'https://sub.example.com/ads', self.feed1),
                                  (fixture.seven, 'https://fixture.invalid/seven', self.feed2)):
            policy = path / 'shadowrocket-config.conf'
            policy.write_text(policy.read_text().replace(before, url))
        self.created = int(time.time()) - 9000
        meta = fixture._manifests(self.created)
        self.files = {b.PREFIX + p.relative_to(self.root).as_posix(): p.read_bytes()
                      for p in self.root.rglob('*') if p.is_file() and p != meta.resolve()}
        self.files.update({'remote/manifest.json': meta.read_bytes(),
                           'local/servers.json': b'{"coordinator":"us","secret":"fixture-inventory"}',
                           'remote/var/lib/sub-store/sub-store.json': b'{"subs":[],"keys":"private-database"}',
                           'remote/etc/caddy-sub/Caddyfile': b'private-Caddy-configuration',
                           b.fleetctl.PREFERRED: b'{"schema":1,"rows":["private-selection"]}'})
        self.key = self.root / 'key'
        self.key.write_bytes(b'fixture-passphrase')
        self.key.chmod(0o600)

    def archive(self, corrupt=False, schema=2):
        files = dict(self.files)
        files[b.fleetctl.BACKUP_INTEGRITY] = b._json(b.fleetctl._backup_integrity(files, self.key, b's'*16, schema))
        if corrupt:
            files[b.fleetctl.PREFERRED] = b'{"schema":1,"rows":["changed"]}'
        payload = io.BytesIO()
        with tarfile.open(fileobj=payload, mode='w:gz') as tar:
            for name, body in files.items():
                item = tarfile.TarInfo(name)
                item.size = len(body)
                tar.addfile(item, io.BytesIO(body))
        path = self.root / 'archive.gz.enc'
        path.write_bytes(subprocess.run(['openssl', 'enc', '-aes-256-cbc', '-pbkdf2', '-iter', '200000',
                                         '-pass', 'file:' + str(self.key)], input=payload.getvalue(),
                                        check=True, capture_output=True).stdout)
        if schema == 3:
            path.write_bytes(b.fleetctl._seal_backup(path.read_bytes(), self.key))
        return path

    def test_v3_uses_same_authenticated_reader(self):
        archive = self.archive(schema=3)
        files, digest = b._open(archive, self.key)
        self.assertEqual(files, self.files)
        self.assertEqual(digest, b._digest(archive.read_bytes()))
        archive.write_bytes(archive.read_bytes()[:-1])
        with self.assertRaisesRegex(ValueError, 'authentication'):
            b._open(archive, self.key)

    def test_local_encrypted_archive_drill_preserves_original_age_and_does_not_send(self):
        archive = self.archive()
        with (patch.object(b.fleet, 'read', return_value=self.config), patch.object(b, '_send') as send,
              patch.object(b, '_capture', return_value=b'ads.example\n') as capture):
            result = b.rehearse(archive, config='fixture', passphrase_file=self.key)
        send.assert_not_called()
        self.assertEqual(capture.call_count, 2)
        self.assertTrue(result['local']['tls']['passed'])
        self.assertTrue(result['local']['scratch_removed'])
        self.assertFalse(result['ssh_sent'])
        self.assertFalse(result['takeover_ready'])
        for info in result['local']['recovery']['original_snapshots'].values():
            self.assertEqual(info['state'], 'expired')
        self.assertNotIn('fixture', repr(result))

    def test_projection_never_copies_secret_data_or_unreferenced_files(self):
        self.files[b.PREFIX + 'ad-rules/foreign'] = b'not-a-valid-asset'
        with patch.object(b, '_capture', return_value=b'ads.example\n'):
            files, hosts = b._build(self.files, self.settings)
        self.assertEqual(set(files) - b.REQUIRED, {p for p in files if p.startswith(('ad-rules/', 'geo-rules/'))})
        merged = b'\n'.join(files.values())
        for secret in (b'fixture-inventory', b'private-', b'fixture-id', b'private.invalid', b'node.invalid',
                       b'?token=', b'/api/file/', b'not-a-valid-asset', b'vless://id@', b'auth: pw'):
            self.assertNotIn(secret, merged)
        with self.assertRaises(ValueError):
            b._allow({**files, '../untrusted': b'bad'})
        with self.assertRaises(ValueError):
            b._send(self.config, 'us', files, hosts)
        ssh = ['ssh', '-S', 'ignored', '-o', 'StrictHostKeyChecking=yes', 'fixture']
        expected = {'verified_transfer': True, 'scratch_removed': True, 'takeover_ready': False,
                    'recovery': {'passed': True}, 'tls': {'passed': True}}
        with (patch.object(b.fleet, 'ssh_args', return_value=ssh),
              patch.object(b.subprocess, 'run', return_value=subprocess.CompletedProcess([],0,b._json(expected))) as run):
            self.assertEqual(b._send(self.config, 'jp', files, hosts), expected)
        args = run.call_args.args[0]
        self.assertIn('StrictHostKeyChecking=yes', args)
        self.assertIn('ForwardAgent=no', args)
        self.assertNotIn('https://', str(args))
        wire = run.call_args.kwargs['input']
        with patch.object(b, '_run', return_value={}) as remote:
            self.assertTrue(b._receive(wire)['verified_transfer'])
            self.assertEqual(remote.call_args.args[0], files)
            self.assertTrue(remote.call_args.kwargs['remote'])
            with self.assertRaises(ValueError):
                b._receive(wire + b'!')

    def test_bad_archive_and_redirect_fail_closed(self):
        archive = self.archive(corrupt=True)
        with (patch.object(b.fleet, 'read', return_value=self.config),
              patch.object(b, '_capture') as fetch, patch.object(b, '_send') as send):
            with self.assertRaisesRegex(ValueError, 'authenticated backup'):
                b.rehearse(archive, config='fixture', passphrase_file=self.key, send='jp')
            fetch.assert_not_called()
            send.assert_not_called()
        for url in (self.feed1 + '?redirect=1', self.feed1.replace('fixture.invalid', 'other.invalid')):
            with self.assertRaises(ValueError):
                b._approved_feed('unified', url, self.settings)
        with patch.object(b.http.client, 'HTTPSConnection') as connection:
            connection.return_value.getresponse.return_value.status = 302
            with self.assertRaises(ValueError):
                b._capture(b._approved_feed('seven', self.feed2, self.settings))
            self.assertEqual(connection.call_count, 1)

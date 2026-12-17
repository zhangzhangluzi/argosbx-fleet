import hashlib
import io
import json
import os
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import ad_monitor
import fleetctl


class AlertTests(unittest.TestCase):
    def test_unconfigured_and_telegram_cooldown_and_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cfg = root / 'alert-webhook.json'
            state = root / 'alert-state.json'
            self.assertEqual(
                ad_monitor.send_alert('argosbx-ad-refresh.service', config_path=cfg, state_path=state)['configured'],
                False,
            )
            cfg.write_text(json.dumps({'type': 'telegram', 'bot_token': '123:secret-tok', 'chat_id': '999', 'host_label': 'us'}))
            sent = []

            class FakeResp:
                status = 200
                def __enter__(self):
                    return self
                def __exit__(self, *args):
                    return False

            def opener(req, timeout=10):
                sent.append((req.full_url, json.loads(req.data.decode())))
                return FakeResp()

            res1 = ad_monitor.send_alert('argosbx-ad-refresh.service', config_path=cfg, state_path=state, now=1000, opener=opener)
            self.assertTrue(res1['sent'])
            self.assertEqual(len(sent), 1)
            self.assertIn('/bot123:secret-tok/sendMessage', sent[0][0])
            self.assertNotIn('123:secret-tok', json.dumps(res1))
            self.assertNotIn('123:secret-tok', state.read_text())

            # Throttled within cooldown window.
            res2 = ad_monitor.send_alert('argosbx-ad-refresh.service', config_path=cfg, state_path=state, now=1500, opener=opener)
            self.assertFalse(res2['sent'])
            self.assertTrue(res2['throttled'])
            self.assertEqual(len(sent), 1)

            # Reject insecure non-HTTPS webhook URL.
            cfg.write_text(json.dumps({'type': 'webhook', 'url': 'http://insecure.example/hook'}))
            with self.assertRaisesRegex(ValueError, 'HTTPS'):
                ad_monitor.send_alert('argosbx-ad-refresh.service', config_path=cfg, state_path=state, now=3000, opener=opener)


class BackupTests(unittest.TestCase):
    def test_snapshot_collection_pins_data_without_archiving_token_paths(self):
        import seven_lkg as seven
        import unified_lkg
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()

            def put(path, data):
                target = root / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
                return target

            now = 1234567890
            tokens = {seven.COLLECTION: 'fixture-collection-token', seven.POLICY: 'fixture-policy-token'}
            put('var/lib/sub-store/sub-store.json', json.dumps({'subs': [], 'tokens': [
                {'type': 'col', 'name': 'external-seven', 'token': tokens[seven.COLLECTION]},
                {'type': 'file', 'name': 'external-seven-shadowrocket-config', 'token': tokens[seven.POLICY]},
            ]}).encode())
            put('etc/caddy-sub/Caddyfile', b':8443 {}')
            put('etc/systemd/system/argosbx-source.service.d/40-health.conf', b'[Unit]\nWants=check.service')
            put('var/lib/argosbx-seven-preferred/japan.json', b'{"schema":1,"rows":[{}]}')
            rule = bytes.fromhex('28b52ffd') + b'payload'
            name = 'cn-ip-' + hashlib.sha256(rule).hexdigest() + '.mrs'
            put('srv/argosbx/geo-rules/' + name, rule)
            yaml = (b'proxies: [{name: JP-one}]\nproxy-groups: [{name: Auto, proxies: [JP-one]}]\n'
                    b'rules: ["MATCH,DIRECT"]\nrule-providers: {demo: {url: https://example.org/rules/geo/'
                    + name.encode() + b'}}\n')
            policy = b'[General]\n[Proxy Group]\n[Rule]\nDOMAIN-SET,x,REJECT\nGEOIP,CN,DIRECT\nFINAL,DIRECT'
            countries = {'shadowrocket-' + cc + '.txt': b'vless://x@example.org:443#' + cc.upper().encode() + b'-one'
                         for cc in ('jp', 'us')}
            profiles = {'clash.yaml': yaml, 'stash-modern.yaml': yaml, 'stash-legacy.yaml': yaml,
                        'shadowrocket.txt': b'\n'.join(countries.values()), 'shadowrocket-config.conf': policy}
            unified = root / 'srv/argosbx/sub-lkg'
            unified_lkg.stage(unified, {**profiles, **countries}, 'a' * 32, now)
            (unified / 'active' / '1234').symlink_to('.')
            regions = root / 'srv/argosbx/sub-seven-lkg'
            with patch('seven_lkg.os.chown'), patch('storage.os.fchown'):
                seven.publish(regions, {key: profiles.get(row[1], profiles['shadowrocket.txt'])
                                       for key, row in seven.VARIANTS.items()}, tokens, (0, 0),
                              now=now, headers={key: {} for key in seven.VARIANTS})
            arc = fleetctl._collect_backup(root, now)
            with tarfile.open(fileobj=io.BytesIO(arc), mode='r:gz') as tar:
                files = fleetctl._read_backup(tar)
            self.assertFalse(any('fixture-' in path or '/epochs/' in path or '/1234' in path for path in files))
            self.assertIn(fleetctl.UNIFIED_PREFIX + 'manifest.json', files)
            self.assertIn(fleetctl.SEVEN_PREFIX + 'response-headers.json', files)
            self.assertEqual(json.loads(files['remote/manifest.json'])['seven_created_at'], now)
            files['local/servers.json'] = b'{"coordinator":"us"}'
            self.assertEqual(fleetctl._backup_coverage(files), {
                'rules': 1, 'seven': 6, 'unified': 7, 'preferred': True, 'dropins': 1, 'unified_manifest': True})
            changed = {**files, fleetctl.UNIFIED_PREFIX + 'clash.yaml': yaml + b'\n'}
            with self.assertRaises(ValueError):
                fleetctl._backup_coverage(changed)
            del files['remote/srv/argosbx/geo-rules/' + name]
            with self.assertRaisesRegex(ValueError, '规则资产'):
                fleetctl._backup_coverage(files)
            slot = regions / 'epochs' / str(now // seven.SLOT_SECONDS)
            generation = slot.resolve() / 'generation.json'
            generation.write_text('{"schema":1,"created":123,"files":{}}')
            with self.assertRaisesRegex(ValueError, 'manifest'):
                fleetctl._collect_backup(root, now)
            generation.unlink()
            # Backups collected while the previous publisher is installed remain readable.
            with tarfile.open(fileobj=io.BytesIO(fleetctl._collect_backup(root, now)), mode='r:gz') as tar:
                metadata = json.loads(fleetctl._read_backup(tar)['remote/manifest.json'])
            self.assertEqual(metadata['seven_created_at'], int(slot.stat().st_mtime))
            slot.unlink()
            slot.symlink_to('../../out-of-bounds')
            with self.assertRaisesRegex(ValueError, 'generation'):
                fleetctl._collect_backup(root, now)

    def test_integrity_and_legacy_classification(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key = root / 'key'
            key.write_bytes(b'safe-fixture-key')
            key.chmod(0o600)
            files = {'remote/var/lib/sub-store/sub-store.json': b'{"subs":[]}',
                     'remote/etc/caddy-sub/Caddyfile': b':8443 {}', 'local/servers.json': b'{"coordinator":"us"}'}

            def write():
                plain = root / 'contents.tar.gz'
                encrypted = root / 'backup.enc'
                with tarfile.open(plain, mode='w:gz') as tar:
                    for name, body in files.items():
                        header = tarfile.TarInfo(name)
                        header.size = len(body)
                        tar.addfile(header, io.BytesIO(body))
                subprocess.run(['openssl', 'enc', '-aes-256-cbc', '-pbkdf2', '-iter', '200000', '-salt',
                                '-in', str(plain), '-out', str(encrypted), '-pass', 'file:' + str(key)], check=True)
                return encrypted

            legacy = fleetctl.verify_backup(write(), key)
            self.assertFalse(legacy['verified'])
            self.assertEqual(legacy['format'], 'legacy')
            self.assertFalse(legacy['takeover_ready'])
            self.assertFalse(legacy['rotation_eligible'])
            files['remote/manifest.json'] = b'{"schema":2}'
            with self.assertRaisesRegex(ValueError, '完整性清单'):
                fleetctl.verify_backup(write(), key)
            files[fleetctl.BACKUP_INTEGRITY] = json.dumps(fleetctl._backup_integrity(files, key, os.urandom(16))).encode()
            files['remote/etc/caddy-sub/Caddyfile'] += b'\ntruncated'
            with self.assertRaisesRegex(ValueError, '完整性'):
                fleetctl.verify_backup(write(), key)

    def test_backup_rejects_duplicate_escaping_and_link_members(self):
        for name, kind in (('remote/etc/../secret', tarfile.REGTYPE),
                           ('remote/file', tarfile.SYMTYPE), ('remote/existing', tarfile.REGTYPE)):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode='w:gz') as tar:
                tar.addfile(tarfile.TarInfo('remote/existing'))
                bad = tarfile.TarInfo(name)
                bad.type = kind
                tar.addfile(bad)
            with self.subTest(name=name), tarfile.open(fileobj=io.BytesIO(buf.getvalue()), mode='r:gz') as tar:
                with self.assertRaises(ValueError):
                    fleetctl._read_backup(tar)

    def test_missing_or_expired_exports_never_displace_the_last_full_or_legacy_archive(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            previous = root / 'fleet-backup-20241211-101011Z.tar.gz.enc'
            previous.write_bytes(b'legacy')
            incoming = root / 'temporary'
            def retain(data, eligible, requested=None):
                incoming.write_bytes(data)
                return fleetctl._retain_backup(incoming, root, requested, eligible, 1)

            full = retain(b'good', True)
            for index in range(7):
                retain(str(index).encode(), False)
            self.assertEqual(len(list((root / 'partial').glob('*.enc'))), 1)
            self.assertEqual(full.read_bytes(), b'good')
            for target in (full, previous):
                with self.assertRaisesRegex(ValueError, '拒绝覆盖'):
                    retain(b'not complete', False, target)
            self.assertEqual(full.read_bytes(), b'good')
            next_full = retain(b'new good', True)
            self.assertFalse(full.exists())
            self.assertEqual(next_full.read_bytes(), b'new good')
            self.assertEqual(previous.read_bytes(), b'legacy')

    def test_encrypted_backup_and_verify_roundtrip(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / 'state'
            state.mkdir(mode=0o700)
            inv = root / 'servers.json'
            inv.write_text(json.dumps({'coordinator': 'us', 'servers': []}))
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode='w:gz') as tar:
                for arc, body in (
                    ('remote/var/lib/sub-store/sub-store.json', b'{"subs":[]}'),
                    ('remote/etc/caddy-sub/Caddyfile', b':8443 {}\n'),
                ):
                    ti = tarfile.TarInfo(arc)
                    ti.size = len(body)
                    ti.mode = 0o600
                    tar.addfile(ti, io.BytesIO(body))
            remote_gz = buf.getvalue()
            backup_path = root / 'backups' / 'test.tar.gz.enc'

            with patch.object(fleetctl, 'STATE', state), \
                    patch('lease.reachable_ssh_args', return_value=['ssh', 'us']), \
                    patch.object(fleetctl.subprocess, 'check_output', return_value=remote_gz):
                out = fleetctl.create_backup({'coordinator': 'us'}, str(inv), backup_file=str(backup_path))
                self.assertTrue(out['verified'])
                self.assertEqual(out['members'], 4)
                self.assertTrue(out['integrity_verified'])
                self.assertEqual(out['format'], 'v3')
                self.assertEqual(out['coverage']['seven'], 0)
                self.assertFalse(out['archive_complete'])
                self.assertIn('seven', out['coverage_issues'])
                self.assertFalse(out['rotation_eligible'])
                self.assertFalse(out['takeover_ready'])
                self.assertEqual(backup_path.stat().st_mode & 0o777, 0o600)
                key = Path(out['passphrase_file'])
                self.assertEqual(key.stat().st_mode & 0o777, 0o600)
                self.assertTrue(fleetctl.verify_backup(backup_path, key)['verified'])

                # Wide key permissions must be rejected cleanly.
                os.chmod(key, 0o644)
                with self.assertRaisesRegex(ValueError, '0600'):
                    fleetctl.verify_backup(backup_path, key)
                os.chmod(key, 0o600)

                original = backup_path.read_bytes()
                offset = len(fleetctl.BACKUP_MAGIC)
                for i in (0, offset, offset+16, offset+64, -1):
                    data = bytearray(original)
                    data[i] ^= 0xff
                    backup_path.write_bytes(data)
                    with self.subTest(i=i), patch.object(fleetctl.subprocess, 'run') as decrypt:
                        with self.assertRaises(ValueError):
                            fleetctl.verify_backup(backup_path, key)
                        decrypt.assert_not_called()
                for data in (original[:-1], original+b'x', original[offset+48:]):
                    backup_path.write_bytes(data)
                    with self.assertRaises(ValueError):
                        fleetctl.verify_backup(backup_path, key)

    def test_tar_end_does_not_replace_gzip_verification(self):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode='w:gz') as tar:
            tar.addfile(tarfile.TarInfo('remote/test'))
        raw = buf.getvalue()
        self.assertEqual(fleetctl._strict_archive(raw), {'remote/test':b''})
        corrupt = raw[:-8]+bytes([raw[-8]^1])+raw[-7:]
        # Reproduce the prior false success deterministically without relying on CBC padding.
        with tarfile.open(fileobj=io.BytesIO(corrupt), mode='r:gz') as tar:
            self.assertEqual(fleetctl._read_backup(tar), {'remote/test':b''})
        for damaged in (corrupt, raw[:-1], raw+b'junk', raw+raw):
            with self.assertRaises(ValueError):
                fleetctl._strict_archive(damaged)


if __name__ == '__main__':
    unittest.main()

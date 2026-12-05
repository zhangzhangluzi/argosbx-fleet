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
                self.assertEqual(out['members'], 3)
                self.assertEqual(backup_path.stat().st_mode & 0o777, 0o600)
                key = Path(out['passphrase_file'])
                self.assertEqual(key.stat().st_mode & 0o777, 0o600)
                self.assertTrue(fleetctl.verify_backup(backup_path, key)['verified'])

                # Wide key permissions must be rejected cleanly.
                os.chmod(key, 0o644)
                with self.assertRaisesRegex(ValueError, '0600'):
                    fleetctl.verify_backup(backup_path, key)
                os.chmod(key, 0o600)

                # Tampered ciphertext fails verification.
                data = bytearray(backup_path.read_bytes())
                data[-1] ^= 0xFF
                backup_path.write_bytes(bytes(data))
                with self.assertRaises(subprocess.CalledProcessError):
                    fleetctl.verify_backup(backup_path, key)


if __name__ == '__main__':
    unittest.main()

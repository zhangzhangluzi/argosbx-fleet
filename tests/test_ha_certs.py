import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import ha_certs as ha


class CertTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.hosts = ['sub.example.test', 'download.example.test']
        self.root = self.base / 'destination'
        self.source = self.base / 'source'
        self.settings = self.base / 'settings'
        self.inbox = self.base / 'inbox'
        self.gid = os.getgid()
        self.settings.write_text(json.dumps(dict(public_url='https://' + self.hosts[0] + '/private',
                                                  backend_url='https://' + self.hosts[1] + '/backend')))
        self.settings.chmod(0o600)
        openssl = shutil.which('openssl')
        for attr, value in [('OPENSSL', openssl), ('TRUST', self.base / 'ca.pem'),
                            ('OWNER', os.geteuid()), ('SOURCE', self.source)]:
            ctx = patch.object(ha, attr, value)
            ctx.start()
            self.addCleanup(ctx.stop)
        self.run_ssl('req', '-x509', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
                     '-nodes', '-days', '365', '-subj', '/CN=Offline test root', '-keyout', 'ca.key',
                     '-addext', 'basicConstraints=critical,CA:TRUE', '-out', 'ca.pem')
        for host in self.hosts:
            self.issue(host)
        self.blob = ha.read_pair(self.hosts)

    def run_ssl(self, *args):
        subprocess.run([ha.OPENSSL, *args], cwd=self.base, check=True, capture_output=True, timeout=8)

    def issue(self, host, *, days=15, extra='', append_ca=True):
        folder = self.source / host
        folder.mkdir(exist_ok=True, parents=True)
        key = folder / (host + '.key')
        crt = folder / (host + '.crt')
        self.run_ssl('req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
                     '-nodes', '-keyout', key, '-out', 'leaf.csr', '-subj', '/CN=' + host)
        key.chmod(0o600)
        (self.base / 'ext').write_text('subjectAltName=DNS:' + host + extra + '\nextendedKeyUsage=serverAuth\n')
        self.run_ssl('x509', '-req', '-in', 'leaf.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key',
                     '-CAcreateserial', '-days', str(days), '-extfile', 'ext', '-out', crt)
        if append_ca:
            crt.write_bytes(crt.read_bytes() + ha.TRUST.read_bytes())

    def write_inbox(self, blob):
        self.inbox.write_bytes(blob)
        self.inbox.chmod(0o600)

    def install(self):
        self.assertTrue(ha.install(self.blob, self.root, self.hosts, self.gid))
        return (self.root / 'active').resolve()

    def apply(self):
        with patch.object(ha.grp, 'getgrnam', return_value=SimpleNamespace(gr_gid=self.gid)):
            return ha.apply(self.settings, self.inbox, self.root)

    def test_bootstrap_pins_permissions_and_forbids_rollback(self):
        old = self.install()
        self.assertFalse(ha.install(self.blob, self.root, self.hosts, self.gid))
        self.assertEqual((self.root / 'active').resolve(), old)
        for path in (self.root, old, *old.iterdir()):
            self.assertEqual(path.stat().st_mode & 0o777, 0o750 if path.is_dir() else 0o640)
            self.assertEqual(path.stat().st_gid, self.gid)
        self.issue(self.hosts[0], days=30, append_ca=False)
        self.assertTrue(ha.install(ha.read_pair(self.hosts), self.root, self.hosts, self.gid))
        new = (self.root / 'active').resolve()
        self.assertNotEqual(old, new)
        with self.assertRaises(ValueError):
            ha.install(self.blob, self.root, self.hosts, self.gid)
        self.assertEqual((self.root / 'active').resolve(), new)

    def test_san_trust_expiry_and_keys_are_independently_checked(self):
        host, other = self.hosts
        for updates in ({'days': 7}, {'extra': ',DNS:extra.invalid'}, {'extra': ',IP:127.0.0.1'}):
            self.issue(host, **updates)
            with self.assertRaises(ValueError):
                ha.read_pair(self.hosts)
        data = {k: v.encode() for k, v in json.loads(self.blob).items()}
        for bad in ({**data, host + '.key': data[other + '.key']},
                    {**data, '../secret': b'bad'}, {**data, host + '.key': data[host + '.key'] * 2}):
            with self.assertRaises(ValueError):
                ha.install(ha._encode(bad), self.root, self.hosts, self.gid)
        with patch.object(ha, 'TRUST', self.base / 'unknown'):
            with self.assertRaises(ValueError):
                ha.install(self.blob, self.root, self.hosts, self.gid)
        self.assertFalse(self.root.exists())

    def test_ignore_unchanged_and_reload_only_once_both_hosts(self):
        self.install()
        self.write_inbox(self.blob)
        with (patch.object(ha, '_pid', return_value=123), patch.object(ha, '_validate') as validate,
              patch.object(ha.os, 'kill') as kill, patch.object(ha, '_observe') as observe):
            self.assertFalse(self.apply())
            validate.assert_not_called()
            kill.assert_not_called()
            self.issue(self.hosts[1], days=31)
            self.write_inbox(ha.read_pair(self.hosts))
            self.assertTrue(self.apply())
            validate.assert_called_once()
            kill.assert_called_once_with(123, signal.SIGUSR1)
            self.assertEqual(set(observe.call_args.args[0]), set(self.hosts))

    def test_failed_validation_and_readback_restore_prior_generation(self):
        old = self.install()
        self.issue(self.hosts[1], days=31)
        self.write_inbox(ha.read_pair(self.hosts))
        with (patch.object(ha, '_pid', return_value=123), patch.object(ha.os, 'kill') as kill,
              patch.object(ha, '_validate', side_effect=OSError)):
            with self.assertRaises(ValueError):
                self.apply()
            kill.assert_not_called()
            self.assertEqual((self.root / 'active').resolve(), old)
        with (patch.object(ha, '_pid', return_value=123), patch.object(ha.os, 'kill') as kill,
              patch.object(ha, '_validate'), patch.object(ha, '_observe', side_effect=[OSError, None]) as observe):
            with self.assertRaises(ValueError):
                self.apply()
            self.assertEqual(kill.call_count, 2)
            self.assertEqual((self.root / 'active').resolve(), old)
            for host in self.hosts:
                before = ha._inspect(host, {k: v.encode() for k, v in json.loads(self.blob).items()}, verify=False)
                self.assertEqual(observe.call_args.args[0][host], before[2])

    def test_interruption_before_live_readback_does_not_skip_reload(self):
        old = self.install()
        self.issue(self.hosts[0], days=27)
        newer = ha.read_pair(self.hosts)
        self.assertTrue(ha.install(newer, self.root, self.hosts, self.gid))
        marker = self.root / '.rollback'
        marker.symlink_to(old.name)
        self.write_inbox(newer)
        with (patch.object(ha, '_pid', return_value=123), patch.object(ha, '_validate'),
              patch.object(ha, '_reload') as reload):
            self.assertTrue(self.apply())
            self.assertFalse(marker.is_symlink())
            self.assertEqual(reload.call_count, 2)
            self.assertNotEqual(reload.call_args_list[0], reload.call_args_list[1])

    def test_live_readback_uses_both_local_sni_names_and_exact_peer_der(self):
        with (patch.object(ha.socket, 'create_connection') as connect, patch.object(ha.ssl, 'create_default_context') as ctx):
            wrap = ctx.return_value.wrap_socket
            wrap.return_value.__enter__.return_value.getpeercert.side_effect = [b'first', b'second']
            ha._observe(dict(zip(self.hosts, [hashlib.sha256(value).digest() for value in (b'first', b'second')])))
            self.assertEqual([call.kwargs['server_hostname'] for call in wrap.call_args_list], self.hosts)
            self.assertEqual([call.args[0] for call in connect.call_args_list], [('127.0.0.1', 8443)] * 2)

    def test_reject_paths_links_devices_and_public_input(self):
        for hosts in (self.hosts[:1], [self.hosts[0]] * 2, ['../invalid.test', self.hosts[0]]):
            with self.assertRaises(ValueError):
                ha.read_pair(hosts)
        self.install()
        for bad in (self.settings, Path('/dev/null')):
            self.inbox.symlink_to(bad)
            with self.assertRaises(ValueError):
                self.apply()
            self.inbox.unlink()
        os.mkfifo(self.inbox, 0o600)
        with self.assertRaises(ValueError):
            self.apply()
        self.inbox.unlink()
        self.write_inbox(self.blob)
        self.inbox.chmod(0o644)
        with self.assertRaises(ValueError):
            self.apply()
        self.inbox.chmod(0o600)
        self.settings.chmod(0o644)
        with self.assertRaises(ValueError):
            self.apply()
        with self.assertRaises(ValueError):
            ha._read(Path('/dev/null'))

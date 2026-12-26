"""The installed archive must be self-contained for on-demand relay management."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

import release


class RelayReleaseTests(unittest.TestCase):
    def test_relay_tools_shipped_and_importable(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = release.package(Path(tmp))
            with tarfile.open(bundle) as archive:
                manifest = json.load(archive.extractfile('manifest.json'))
                names = set(archive.getnames())
                relay = {'minos.py', 'minos_server.py', 'minos_cert_sync.py',
                         'minos_dual.py', 'minos_dual_remote.py', 'minos_check.py', 'MINOS.md'}
                self.assertTrue(relay <= names)
                for name in relay:
                    data = archive.extractfile(name).read()
                    self.assertEqual(hashlib.sha256(data).hexdigest(), manifest['files'][name])
                for item in archive:
                    self.assertTrue(item.isfile() and not Path(item.name).is_absolute())
                    self.assertNotIn('..', Path(item.name).parts)
                    path = Path(tmp, item.name)
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(archive.extractfile(item).read())
            for script in ('minos.py', 'minos_dual.py'):
                subprocess.run([sys.executable, '-B', script, '--help'], cwd=tmp,
                               env={'PATH': '/usr/bin:/bin'}, check=True,
                               capture_output=True, timeout=15)

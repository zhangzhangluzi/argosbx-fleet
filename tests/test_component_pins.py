"""Ensure new-machine downloads use the same tested versions on both architectures."""
import json
from pathlib import Path
import unittest


class ComponentPins(unittest.TestCase):
    def test_validated_versions_and_official_artifact_digests(self):
        root = Path(__file__).resolve().parents[1]
        builds = json.loads((root / 'binaries.json').read_bytes())
        versions = json.loads((root / 'versions.json').read_bytes())
        expected = {
            'xray': ('26.12.22', {
                'amd64': '70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e',
                'arm64': '8285bb6947cd549abdee391ec022860bdf1230a410b4fc57bd2ecbedbe9c4bd6',
            }),
            'sing-box': ('1.14.11', {
                'amd64': '4ee312005becc6cdb9315508f42238d2908eac62cde895d2000aa278ec7feeec',
                'arm64': 'ec4d676f4f92b6f75065eb9b8e5ea9a3f4181d0624ba1517b5bebd4409bf4182',
            }),
            'cloudflared': ('2026.12.2', {
                'amd64': '758796d8fdea3c095a6899865e50a7a80b99d12d63a6e0e881ac14dcb1da51c2',
                'arm64': '4dcab96c353485a9b7f3919c2762f2875560553469460c821a696b6f16e2d947',
            }),
        }
        for component, (version, checksums) in expected.items():
            self.assertEqual(versions['validated_stable'][component], version)
            for arch, checksum in checksums.items():
                with self.subTest(component=component, arch=arch):
                    item = builds[component][arch]
                    self.assertEqual(item['sha256'], checksum)
                    self.assertIn('/' + ('v' if component in ('sing-box','xray') else '') + version + '/', item['url'])
                    self.assertIn('linux-' + ('64' if arch == 'amd64' and component == 'xray' else arch), item['url'])
        self.assertFalse(versions['updates_proxy_binaries'])


if __name__ == '__main__':
    unittest.main()

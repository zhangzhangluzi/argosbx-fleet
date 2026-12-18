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
            'sing-box': ('1.14.10', {
                'amd64': '735c69efe07748af75f29ab5cb6c75b233980cc8591cb8439b037e2d1d1d00ef',
                'arm64': '93eb704158172adbc85b44670a3dc547db43efd4613a99400e84fdc079de7578',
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
                    self.assertIn('/' + ('v' if component == 'sing-box' else '') + version + '/', item['url'])
                    self.assertIn('linux-' + arch, item['url'])
        self.assertFalse(versions['updates_proxy_binaries'])


if __name__ == '__main__':
    unittest.main()

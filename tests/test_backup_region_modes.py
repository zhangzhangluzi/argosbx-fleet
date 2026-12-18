import json
import unittest
from urllib.parse import quote, urlencode
from unittest.mock import patch

import yaml

import bestcf_refresh as regions
import fleetctl
import managed_backup
import standby_bundle
import test_standby_bundle


class BackupRegionModes(unittest.TestCase):
    def setUp(self):
        self.fixture = test_standby_bundle.BundleTests()
        self.fixture.setUp()
        self.addCleanup(lambda: self.fixture.doCleanups())

    def select_mode(self, mode):
        files = self.fixture.files
        metadata = json.loads(files['remote/manifest.json'])
        metadata['region_mode'] = mode
        files['remote/manifest.json'] = json.dumps(metadata).encode()
        if mode != 'legacy':
            files.pop(fleetctl.PREFERRED, None)
            files['remote/etc/argosbx-six-regions'] = b''
        if mode == 'standard':
            files['remote/etc/argosbx-t26-standard'] = b''
        if mode == 'legacy':
            return
        prefix = fleetctl.SEVEN_PREFIX
        added = {'name': 'T26-T-fixture', 'server': 'node.invalid', 'port': 443,
                 'uuid': 'fixture-id', 'type': 'vless', 'network': 'ws', 'tls': True,
                 'servername': regions.JAPAN_HOST,
                 'ws-opts': {'path': '/', 'headers': {'Host': regions.JAPAN_HOST}}}
        for name in ('clash.yaml', 'stash-modern.yaml', 'stash-legacy.yaml'):
            doc = yaml.safe_load(files[prefix + name])
            old = next(g for g in doc['proxy-groups'] if g['name'] == regions.JAPAN)
            old_names = set(old['proxies'])
            doc['proxy-groups'].remove(old)
            doc['proxies'] = [p for p in doc['proxies'] if p['name'] not in old_names]
            if mode == 'standard':
                doc['proxies'].append(added)
                doc['proxy-groups'].append({'name': regions.STANDARD, 'type': 'select',
                                            'proxies': [added['name']]})
            files[prefix + name] = yaml.safe_dump(doc, allow_unicode=True).encode()
        query = urlencode({'host': regions.JAPAN_HOST, 'path': '/', 'type': 'ws',
                           'sni': regions.JAPAN_HOST, 'security': 'tls'})
        uri = f"vless://fixture-id@node.invalid:443?{query}#{quote(added['name'])}"
        for name in ('shadowrocket.txt', 'raw.txt'):
            lines = files[prefix + name].decode().splitlines()
            lines = [line for line in lines if regions.JAPAN_HOST not in line]
            if mode == 'standard':
                lines.append(uri)
            files[prefix + name] = '\n'.join(lines).encode()
        policy = files[prefix + 'shadowrocket-config.conf'].decode().splitlines()
        policy = [line for line in policy if not line.startswith(regions.JAPAN + ' = ')]
        if mode == 'standard':
            policy.insert(policy.index('[Rule]'), regions.STANDARD + ' = select, ' + added['name'])
        files[prefix + 'shadowrocket-config.conf'] = '\n'.join(policy).encode()

    def test_backup_recovery_and_isolated_tls_for_all_three_modes(self):
        for mode in regions.REGION_MODES:
            with self.subTest(mode=mode):
                self.fixture.doCleanups()
                self.fixture = test_standby_bundle.BundleTests()
                self.fixture.setUp()
                self.select_mode(mode)
                path = self.fixture.archive(schema=3)
                report = fleetctl.verify_backup(path, self.fixture.key)
                self.assertTrue(report['archive_complete'], report['coverage_issues'])
                with (patch.object(standby_bundle.fleet, 'read', return_value=self.fixture.config),
                      patch.object(standby_bundle, '_capture', return_value=b'ads.example\n')):
                    drill = standby_bundle.rehearse(path, config='fixture', passphrase_file=self.fixture.key)
                self.assertTrue(drill['local']['recovery']['passed'])
                self.assertTrue(drill['local']['tls']['passed'])
                self.assertEqual(drill['local']['recovery']['seven_formats'], 6)
                self.assertEqual(drill['local']['recovery']['revoked_denied'], 12)
                self.assertTrue(drill['local']['scratch_removed'])

    def test_markers_must_match_and_legacy_archives_remain_legacy(self):
        files = {'remote/manifest.json': b'{"schema":2}'}
        self.assertEqual(fleetctl._backup_region_mode(files), 'legacy')
        files['remote/manifest.json'] = b'{"schema":2,"region_mode":"standard"}'
        with self.assertRaisesRegex(ValueError, 'flags'):
            fleetctl._backup_region_mode(files)
        for prefix in ('remote/', 'remote/nodes/us/', 'remote/nodes/jp/'):
            files[prefix + 'etc/argosbx-six-regions'] = b''
            files[prefix + 'etc/argosbx-t26-standard'] = b''
        self.assertEqual(fleetctl._backup_region_mode(files), 'standard')
        del files['remote/nodes/jp/etc/argosbx-t26-standard']
        with self.assertRaisesRegex(ValueError, 'flags'):
            fleetctl._backup_region_mode(files)

    def test_collector_includes_both_flags(self):
        self.assertIn("'etc/argosbx-six-regions'", managed_backup.COLLECT)
        self.assertIn("'etc/argosbx-t26-standard'", managed_backup.COLLECT)

    def test_mode_is_transferred_for_isolated_remote_drill(self):
        files = {'fixture': b'safe'}
        hosts = ('one.invalid', 'two.invalid')
        with (regions.use_region_mode('standard'), patch.object(standby_bundle, '_allow'),
              patch.object(standby_bundle.fleet, 'ssh_args', return_value=['ssh', '-S', 'old', 'host']),
              patch.object(standby_bundle.fleet, 'servers', return_value={'jp': {'country': 'JP'}}),
              patch.object(standby_bundle.subprocess, 'run') as run):
            run.return_value.stdout = standby_bundle._json({'verified_transfer': True, 'scratch_removed': True,
                'takeover_ready': False, 'recovery': {'passed': True}, 'tls': {'passed': True}})
            standby_bundle._send({'coordinator': 'us'}, 'jp', files, hosts)
            wire = run.call_args.kwargs['input']
        def observe(*args, **kwargs):
            self.assertEqual(regions.current_region_mode(), 'standard')
            return {}
        with patch.object(standby_bundle, '_run', side_effect=observe):
            self.assertTrue(standby_bundle._receive(wire)['verified_transfer'])
        self.assertEqual(regions.current_region_mode(), 'legacy')

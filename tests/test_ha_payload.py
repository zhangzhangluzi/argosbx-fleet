import json
import os
from pathlib import Path
import time
import unittest
from unittest.mock import patch
import zlib

import ha_payload as ha
import test_standby_bundle


class PayloadTests(unittest.TestCase):
    def setUp(self):
        fixture = test_standby_bundle.BundleTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.base = fixture.root
        self.settings = fixture.settings
        self.source = self.base / 'source'
        self.dest = self.base / 'receiver'
        self.db = self.base / 'database.json'
        self.now = int(time.time())
        self.share = {'collection': 'c'*32, 'policy': 'p'*32, 'ads': 'x'*32}
        state = {'tokens': [], 'files': [], 'collections': [], 'unrelated': 'do-not-copy'}
        for scope, (path, kind, table) in ha.ROUTES.items():
            name = Path(path).name
            state[table].append({'name': name})
            state['tokens'].append({'name': name, 'type': kind, 'token': self.share[scope]})
        self.db.write_text(json.dumps(state))
        uni = self.base / 'sub-lkg/active'
        seven = self.base / 'sub-seven-lkg/current'
        unified = {name: (uni / name).read_bytes() for name in ha.unified_lkg.PUBLIC_FILES}
        self.seven = {key: (seven / name).read_bytes() for key, name in ha.SEVEN.items()}
        self.self_uri = b'\n'.join(self.seven['shadowrocket'].splitlines()[-3:])
        self.seven_root = self.base / 'regions'
        ha.unified_lkg.stage(self.source, unified, 'a'*32, self.now - 90)
        ha.seven_lkg.publish(self.seven_root, self.seven,
                             {ha.ROUTES[k][0]: self.share[k] for k in ('collection', 'policy')},
                             (os.getuid(), os.getgid()), now=self.now - 30,
                             headers=json.loads((seven / 'response-headers.json').read_bytes()), batch='b'*32)
        for module, attr, value in ((ha.unified_lkg, 'PUBLIC', self.source),
                                    (ha.seven_lkg, 'ROOT', self.seven_root),
                                    (ha.seven_fallback, 'DATABASE', self.db)):
            self.enter_patch(patch.object(module, attr, value))
        self.fetch = self.enter_patch(patch.object(ha, '_get', side_effect=self.local))

    def enter_patch(self, context):
        value = context.start()
        self.addCleanup(context.stop)
        return value

    def local(self, path, limit):
        if path.endswith('target=URI&only=jpself'):
            return self.self_uri
        return b'ads.example\n'

    def test_roundtrip_preserves_clocks_and_references(self):
        blob = ha.build(self.settings)
        self.assertNotIn(b'do-not-copy', zlib.decompress(blob))
        self.assertEqual(self.fetch.call_count, 3)
        self.assertEqual(self.fetch.call_args_list[0].args[0], '/' + 'b'*32 + '/api/file/shadowrocket-ads')
        result = ha.install(blob, self.dest, self.settings)
        active = self.dest / 'active'
        self.assertTrue(active.is_symlink())
        self.assertEqual(result, json.loads((active / 'manifest.json').read_bytes()))
        self.assertEqual(result['created'], {'unified': self.now - 90, 'seven': self.now - 30})
        self.assertEqual(result['tokens'], {k: ha._sha(v.encode()) for k, v in self.share.items()})
        self.assertEqual(set(result['files']), ha.BASE | set(result['paths']))
        self.assertEqual(len(result['paths']), 4)
        for scope, slot in ha.GROUPS.items():
            self.assertEqual(result['expires'][scope], (result['created'][scope] + 7200) // slot * slot)
        for name, digest in result['files'].items():
            path = active / name
            self.assertEqual(ha._sha(path.read_bytes()), digest)
            self.assertEqual(path.stat().st_mode & 0o077, 0)
        self.assertEqual(self.fetch.call_count, 3)

    def test_bad_transfer_expiry_path_and_rollback_keep_previous(self):
        blob = ha.build(self.settings)
        meta, files = ha._unpack(blob, self.settings)
        ha.install(blob, self.dest, self.settings)
        active = self.dest / 'active'
        before = active.readlink()
        bad = {**files, '../outside': files['assets/unified.list']}
        del bad['assets/unified.list']
        for invalid in (blob[:-1], blob + b'x', ha._pack(meta, bad),
                        ha._pack(meta, {**files, ha.SELF: b'bad'})):
            with self.assertRaises(ValueError):
                ha.install(invalid, self.dest, self.settings)
        with patch.object(ha.time, 'time', return_value=min(meta['expires'].values())):
            with self.assertRaises(ValueError):
                ha.install(blob, self.dest, self.settings)
        meta['created']['seven'] -= 1000
        meta['expires']['seven'] -= 1000
        with self.assertRaises(ValueError):
            ha.install(ha._pack(meta, files), self.dest, self.settings)
        with patch.object(ha, 'atomic', side_effect=OSError):
            with self.assertRaises(ValueError):
                ha.install(blob, self.dest, self.settings)
        self.assertEqual(active.readlink(), before)
        self.assertEqual(len(list(self.dest.glob('gen-ha-*'))), 1)

    def test_mixed_or_revoked_inputs_fail_without_leaking(self):
        self.self_uri = self.seven['shadowrocket']
        with self.assertRaisesRegex(ValueError, '^HA capture rejected'):
            ha.build(self.settings)
        self.fetch.reset_mock()
        db = json.loads(self.db.read_text())
        db['tokens'].pop()
        self.db.write_text(json.dumps(db))
        with self.assertRaisesRegex(ValueError, '^HA capture rejected'):
            ha.build(self.settings)
        self.fetch.assert_not_called()

    def test_replacement_and_retention_apply_only_to_owned_generations(self):
        blob = ha.build(self.settings)
        meta = ha.install(blob, self.dest, self.settings)
        active = self.dest / 'active'
        first = active.resolve()
        unrelated = self.dest / 'gen-ha-unrelated'
        unrelated.mkdir()
        (unrelated / 'manifest.json').write_text('{}')
        self.assertEqual(meta, ha.install(blob, self.dest, self.settings))
        second = active.resolve()
        self.assertNotEqual(first, second)
        self.assertTrue(first.is_dir())
        ha.install(blob, self.dest, self.settings)
        self.assertFalse(first.exists())
        self.assertTrue(second.is_dir())
        self.assertTrue(unrelated.is_dir())

    def test_same_batch_cannot_be_redated_or_silently_modified(self):
        blob = ha.build(self.settings)
        meta, files = ha._unpack(blob, self.settings)
        ha.install(blob, self.dest, self.settings)
        meta['created']['seven'] += 1
        meta['expires']['seven'] = ha._expires('seven', meta['created']['seven'])
        with self.assertRaises(ValueError):
            ha.install(ha._pack(meta, files), self.dest, self.settings)
        meta, files = ha._unpack(blob, self.settings)
        files[ha.HEADERS] += b'\n'
        meta['files'] = ha._hashes(files)
        with self.assertRaises(ValueError):
            ha.install(ha._pack(meta, files), self.dest, self.settings)

    def test_capture_rejects_changed_database_or_unrelated_origin(self):
        def change(path, limit):
            self.db.write_bytes(self.db.read_bytes() + b'\n')
            return self.local(path, limit)
        self.fetch.side_effect = change
        with self.assertRaisesRegex(ValueError, '^HA capture rejected'):
            ha.build(self.settings)
        self.fetch.reset_mock()
        with self.assertRaisesRegex(ValueError, '^HA capture rejected'):
            ha.build({**self.settings, 'backend_url': 'https://other.invalid/secret'})
        self.fetch.assert_not_called()

    def test_local_fetch_cannot_redirect(self):
        with patch.object(ha.http.client, 'HTTPConnection') as connection:
            connection.return_value.getresponse.return_value.status = 302
            with self.assertRaises(ValueError):
                self.original_get('/local', 1024)
            connection.assert_called_once_with('127.0.0.1', 3001, timeout=20)

    original_get = staticmethod(ha._get)

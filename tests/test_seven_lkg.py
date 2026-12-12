import json
import os
from pathlib import Path
import stat
import tempfile
import time
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

import country_routes
import seven_fallback
import seven_lkg as lkg


COL_TOKEN = 'collection-fixture-secret'
POLICY_TOKEN = 'policy-fixture-secret'
TOKENS = {lkg.COLLECTION: COL_TOKEN, lkg.POLICY: POLICY_TOKEN}
PAYLOADS = {variant: ('snapshot-' + variant).encode() for variant in lkg.VARIANTS}
NOW = 1_790_123_456


class SevenLkgTests(unittest.TestCase):
    def test_every_partial_stage_and_exchange_failure_leave_all_live_slots_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'cache'
            owner = (os.getuid(), os.getgid())
            lkg.publish(root, PAYLOADS, TOKENS, owner, NOW)
            epochs = root / 'epochs'
            before = {p.name: p.readlink() for p in epochs.iterdir()}
            generation = next(root.glob('gen-*'))
            (generation / lkg.MANIFEST).unlink()  # old layout
            self.assertEqual(lkg.published_clash(root), PAYLOADS['clash'])
            symlink = Path.symlink_to
            started = NOW + 1800
            replacement = {k: body + b'-new' for k, body in PAYLOADS.items()}
            for blocked in lkg.slots(started):
                def fail(link, *args, **kwargs):
                    if link.name == str(blocked):
                        raise OSError('synthetic interrupted slot')
                    symlink(link, *args, **kwargs)
                with (self.subTest(slot=blocked), patch.object(Path, 'symlink_to', fail),
                      self.assertRaisesRegex(OSError, 'interrupted slot')):
                    lkg.publish(root, replacement, TOKENS, owner, started)
                self.assertEqual({p.name: p.readlink() for p in epochs.iterdir()}, before)
                self.assertEqual(list(root.glob('gen-*')), [generation])
            with patch.object(lkg, '_switch', side_effect=OSError), self.assertRaises(OSError):
                lkg.publish(root, replacement, TOKENS, owner, started)
            self.assertEqual({p.name: p.readlink() for p in epochs.iterdir()}, before)
            self.assertFalse(list(root.glob('.epochs-*')))
            lkg.publish(root, replacement, TOKENS, owner, started, batch='a' * 32)
            self.assertFalse(epochs.is_symlink())
            self.assertEqual({p.name for p in epochs.iterdir()}, set(map(str, lkg.slots(started))))
            self.assertEqual(len({p.readlink() for p in epochs.iterdir()}), 1)
            for slot in lkg.slots(started):
                current = epochs / str(slot)
                self.assertRegex(str(current.readlink()), r'^\.\./gen-[a-z0-9_-]+$')
                self.assertNotEqual(current.resolve(), generation.resolve())
                self.assertEqual((current / 'collection' / COL_TOKEN / 'clash.yaml').read_bytes(), replacement['clash'])
            self.assertEqual(lkg.snapshot_status(root, started)['batch'], 'a' * 32)
            self.assertTrue(generation.is_dir())
            self.assertFalse(lkg.snapshot_status(root, started + lkg.MAX_AGE)['available'])

    def test_post_commit_interruption_never_deletes_a_live_generation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'cache'
            owner = (os.getuid(), os.getgid())
            lkg.publish(root, PAYLOADS, TOKENS, owner, NOW)
            switch = lkg._switch

            def interrupted(*args):
                switch(*args)
                raise KeyboardInterrupt

            replacement = {k: body + b'-new' for k, body in PAYLOADS.items()}
            with patch.object(lkg, '_switch', interrupted), self.assertRaises(KeyboardInterrupt):
                lkg.publish(root, replacement, TOKENS, owner, NOW + 1800)
            self.assertEqual(lkg.published_clash(root), replacement['clash'])
            for slot in (root / 'epochs').iterdir():
                self.assertTrue(slot.is_dir())
            with patch.object(lkg.shutil, 'rmtree', side_effect=OSError):
                self.assertEqual(lkg.publish(root, PAYLOADS, TOKENS, owner, NOW + 3600), 'OSError')
            self.assertEqual(lkg.published_clash(root), PAYLOADS['clash'])

    def test_existing_gateway_observes_atomic_swap_expiry_and_revocation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve() / 'cache'
            database = Path(tmp) / 'state.json'
            owner = (os.getuid(), os.getgid())
            now = int(time.time())
            headers = {key: {} for key in lkg.VARIANTS}
            state = {'collections': [{'name': 'external-seven'}],
                     'tokens': [{'name': 'external-seven', 'type': 'col', 'token': COL_TOKEN}]}
            database.write_text(json.dumps(state))
            uri = urlsplit(lkg.COLLECTION + '?token=' + COL_TOKEN)

            def read(primary=True):
                return seven_fallback.response(root, database, uri, 'collection', 'clash.yaml', primary=primary)

            lkg.publish(root, PAYLOADS, TOKENS, owner, now, headers=headers)
            self.assertEqual(read(), (200, PAYLOADS['clash']))
            replacement = {**PAYLOADS, 'clash': b'fixture-replacement'}
            lkg.publish(root, replacement, TOKENS, owner, now, headers=headers)
            self.assertEqual(read(), (200, replacement['clash']))
            with patch.object(time, 'time', return_value=now + 46 * 60):
                self.assertEqual(read(), (503, b''))
                self.assertEqual(read(False), (200, replacement['clash']))
            with patch.object(time, 'time', return_value=now + lkg.MAX_AGE):
                self.assertEqual(read(False), (503, b''))
            database.write_text(json.dumps({**state, 'tokens': []}))
            self.assertEqual(read(), (404, b''))
            self.assertEqual(read(False), (404, b''))

    def test_complete_safe_headers_are_published_with_their_generation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'cache'
            owner = (os.getuid(), os.getgid())
            slot = root / 'epochs' / str(NOW // lkg.SLOT_SECONDS)
            lkg.publish(root, PAYLOADS, TOKENS, owner, NOW)
            self.assertFalse((slot / lkg.HEADERS_FILENAME).exists())
            headers = {variant: {} for variant in lkg.VARIANTS}
            headers['clash'] = {
                'Content-Type': 'text/yaml; charset=utf-8',
                'Content-Disposition': 'attachment; filename="caf\xe9.yaml"',
                'ETag': 'W/"fixture"',
            }
            lkg.publish(root, PAYLOADS, TOKENS, owner, NOW, headers=headers)
            stored = slot / lkg.HEADERS_FILENAME
            self.assertEqual(json.loads(stored.read_text()), headers)
            self.assertEqual(stat.S_IMODE(stored.stat().st_mode), 0o640)
            previous = slot.readlink()
            for invalid in (
                {'clash': headers['clash']},
                {**headers, 'clash': {'Set-Cookie': 'private'}},
                {**headers, 'clash': {'Profile-Title': 'first\r\nsecond'}},
                {**headers, 'clash': {'Profile-Title': 'control-\x85'}},
                {**headers, 'clash': {'Profile-Title': 'Unicode-\u4e2d'}},
                {**headers, 'clash': {'Profile-Title': 'x' * (lkg.MAX_HEADER_VALUE + 1)}},
            ):
                with self.subTest(headers=invalid), self.assertRaises(ValueError):
                    lkg.publish(root, PAYLOADS, TOKENS, owner, NOW, headers=invalid)
                self.assertEqual(slot.readlink(), previous)
                self.assertEqual(json.loads(stored.read_text()), headers)

    def test_all_formats_are_private_and_publish_under_their_own_token(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'cache'
            owner = (os.getuid(), os.getgid())
            lkg.mark_degraded(root, owner)
            lkg.publish(root, PAYLOADS, TOKENS, owner, NOW)
            self.assertFalse((root / 'degraded').exists())
            slot = root / 'epochs' / str(NOW // lkg.SLOT_SECONDS)
            self.assertTrue(slot.is_symlink())
            self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o750)
            for variant, body in PAYLOADS.items():
                path, fname, _, _ = lkg.VARIANTS[variant]
                file = slot / lkg.scope(path) / TOKENS[path] / fname
                self.assertEqual(file.read_bytes(), body)
                self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o640)
            self.assertFalse((slot / 'collection' / POLICY_TOKEN).exists())
            self.assertFalse((slot / 'policy' / COL_TOKEN).exists())
            before = slot.readlink()
            with self.assertRaises(ValueError):
                lkg.publish(root, {'clash': b'incomplete'}, TOKENS, owner, NOW)
            self.assertEqual(slot.readlink(), before)
            with self.assertRaises(ValueError):
                lkg.publish(root, PAYLOADS, {**TOKENS, lkg.COLLECTION: '../../unsafe'}, owner, NOW)
            self.assertEqual(slot.readlink(), before)

    def test_slots_cannot_outlive_the_validated_body(self):
        for now in (NOW, 1_790_123_000, 1_790_123_999):
            slots = lkg.slots(now)
            self.assertEqual(slots.start, now // lkg.SLOT_SECONDS)
            self.assertLessEqual(slots.stop * lkg.SLOT_SECONDS, now + lkg.MAX_AGE)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'cache'
            owner = (os.getuid(), os.getgid())
            lkg.publish(root, PAYLOADS, TOKENS, owner, NOW)
            status = lkg.snapshot_status(root, NOW)
            self.assertTrue(status['available'])
            self.assertEqual(status['formats'], 6)
            self.assertEqual(status['remaining_seconds'], lkg.slots(NOW).stop * lkg.SLOT_SECONDS - NOW)
            last = NOW + lkg.MAX_AGE + 1
            self.assertFalse((root / 'epochs' / str(last // lkg.SLOT_SECONDS)).exists())
            self.assertEqual(lkg.snapshot_status(root, last), {'available': False})
            new_token = 'replacement-collection-fixture'
            lkg.publish(root, PAYLOADS, {**TOKENS, lkg.COLLECTION: new_token}, owner, NOW + 35)
            slot = root / 'epochs' / str(NOW // lkg.SLOT_SECONDS)
            self.assertTrue((slot / 'collection' / new_token / 'clash.yaml').is_file())
            self.assertFalse((slot / 'collection' / COL_TOKEN).exists())

    def test_existing_unified_renderer_preserves_seven_region_scope(self):
        fixture = '''{
 admin off
}
example.test {
 import /etc/caddy-sub/argosbx.caddy
# BEGIN TI UNIFIED SUBSCRIPTION
@ti_unified path_regexp ti_unified ^/s/private$
handle @ti_unified {
 reverse_proxy 127.0.0.1:3001
}
# END TI UNIFIED SUBSCRIPTION
}
'''
        raw = '/ABCDEFGHIJKLMNOPQRSTUV/download/collection/all'
        after = country_routes.lkg_render(fixture, raw_path=raw, seven_root=lkg.ROOT)
        self.assertLess(after.index('handle @fleet_seven_full'), after.index('import /etc/caddy-sub/argosbx.caddy'))
        self.assertEqual(after, country_routes.lkg_render(after, raw_path=raw))
        self.assertEqual(after.count('handle_errors 5xx'), 1)
        self.assertNotIn(COL_TOKEN, after)
        self.assertNotIn(POLICY_TOKEN, after)
        primary = country_routes.lkg_render(after, raw_path=raw, seven_primary=True)
        self.assertIn(country_routes.SEVEN_PRIMARY_MARKER, primary)
        self.assertEqual(primary, country_routes.lkg_render(primary, raw_path=raw))
        self.assertEqual(after, country_routes.lkg_render(primary, raw_path=raw, seven_primary=False))


if __name__ == '__main__':
    unittest.main()

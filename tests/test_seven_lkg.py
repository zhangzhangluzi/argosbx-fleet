import json
import os
from pathlib import Path
import stat
import tempfile
import unittest

import country_routes
import seven_lkg as lkg


COL_TOKEN = 'collection-fixture-secret'
POLICY_TOKEN = 'policy-fixture-secret'
TOKENS = {lkg.COLLECTION: COL_TOKEN, lkg.POLICY: POLICY_TOKEN}
PAYLOADS = {variant: ('snapshot-' + variant).encode() for variant in lkg.VARIANTS}
NOW = 1_790_123_456


class SevenLkgTests(unittest.TestCase):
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

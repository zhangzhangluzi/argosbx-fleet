import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import time
import unified_lkg as u


class Generations(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.work = Path(folder.name)
        self.src, self.dst = self.work / 'stage', self.work / 'served'
        self.now = int(time.time())
        self.files = {name: name.encode() for name in u.BASE | {'shadowrocket-jp.txt'}}
        u.stage(self.src, self.files, 'a'*32, self.now)
        self.assertEqual(u.sync(self.src, self.dst)['synced'], 6)

    def test_expiry_is_not_extended_by_noop(self):
        active = self.dst / 'active'
        name = active.readlink()
        with patch.dict(os.environ, INVOCATION_ID='new-invocation'), patch('time.time',return_value=self.now+7300):
            self.assertEqual(u.sync(self.src, self.dst)['synced'], 0)
            self.assertFalse(u.status(self.dst)['available'])
        self.assertEqual(active.readlink(), name)
        self.assertTrue(u.status(self.dst)['available'])
        self.assertFalse((active / str((self.now+u.MAX_AGE)//u.SLOT)).exists())
        self.assertEqual((active / str(self.now//u.SLOT) / 'clash.yaml').read_bytes(),b'clash.yaml')

    def test_crash_keeps_entire_previous_generation(self):
        previous = (self.dst/'active').resolve()
        u.stage(self.src, dict(self.files, **{'clash.yaml':b'new'}), 'b'*32, self.now)
        original = os.replace
        def fail_switch(src,dst):
            if dst == self.dst/'active':
                raise OSError('simulated interruption')
            return original(src,dst)
        with patch('os.replace',side_effect=fail_switch), self.assertRaises(OSError):
            u.sync(self.src,self.dst)
        self.assertEqual(u.load(self.dst)[1],self.files)
        u.sync(self.src,self.dst)
        self.assertEqual(u.load(self.dst)[1]['clash.yaml'],b'new')
        self.assertEqual((previous/'clash.yaml').read_bytes(),b'clash.yaml')

    def test_reject_tamper_incomplete_and_traversal(self):
        with self.assertRaises(ValueError):
            u.stage(self.src, {'clash.yaml':b'bad'}, 'c'*32, self.now)
        with self.assertRaises(ValueError):
            u.stage(self.src, {**self.files,'../foo':b'bad'}, 'd'*32, self.now)
        entry = self.src/'active'/'clash.yaml'
        entry.write_bytes(b'corrupt')
        with self.assertRaises(ValueError):
            u.sync(self.src,self.dst)
        entry.unlink()
        entry.symlink_to(self.dst/'active'/'clash.yaml')
        with self.assertRaises(OSError):
            u.sync(self.src,self.dst)
        self.assertEqual(u.load(self.dst)[1],self.files)

    def test_stale_scenario(self):
        u.stage(self.src, self.files, 'b'*32, self.now-400)
        with self.assertRaises(ValueError):
            u.sync(self.src,self.dst)
        self.assertEqual(u.load(self.dst)[0]['batch'],'a'*32)

    def test_stop_hook_does_not_read_successful_or_unspecified_unit(self):
        with patch.object(u, 'status') as read, patch.dict(os.environ, {}, clear=True):
            u.check_failed_unit(self.dst)
            os.environ['SERVICE_RESULT'] = 'success'
            u.check_failed_unit(self.dst)
            read.assert_not_called()

    def test_failed_probe_warns_only_when_unavailable_or_due_and_never_refreshes(self):
        expires = (self.now + u.MAX_AGE) // u.SLOT * u.SLOT
        active = (self.dst / 'active').readlink()
        for result, remaining in [('exit-code', 1800), ('timeout', 1799), ('signal', 0)]:
            with self.subTest(result=result), patch.dict(os.environ, SERVICE_RESULT=result), \
                    patch('time.time', return_value=expires-remaining), patch('builtins.print') as log:
                u.check_failed_unit(self.dst)
                if remaining >= 1800:
                    log.assert_not_called()
                else:
                    log.assert_called_once()
                    row = json.loads(log.call_args.args[0])
                    self.assertEqual(row['event'], 'unified-fallback-expiry')
                    self.assertEqual(row['remaining_seconds'], remaining)
                    self.assertEqual(row['available'], remaining > 0)
                    self.assertNotIn('clash.yaml', str(row))
                self.assertEqual((self.dst / 'active').readlink(), active)
                self.assertEqual(u.load(self.dst)[0]['created'], self.now)

    def test_stop_hook_missing_generation_and_ignored_hook_failure(self):
        unit = Path(u.__file__).parent / 'systemd/argosbx-subscription-health.service'
        self.assertIn('ExecStopPost=+-/usr/bin/python3 -B /opt/argosbx-fleet/current/unified_lkg.py',
                      unit.read_text().splitlines())
        with patch.dict(os.environ, SERVICE_RESULT='exit-code'), patch('builtins.print') as log:
            u.check_failed_unit(self.work/'missing')
        self.assertEqual(json.loads(log.call_args.args[0]),
                         {'event': 'unified-fallback-expiry', 'level': 'warning', 'available': False})

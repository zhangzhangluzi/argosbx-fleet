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

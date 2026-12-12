import json
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock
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

    def test_readback_requires_the_files_at_the_actual_slot(self):
        active = self.dst / 'active'
        member = active / 'payload' / 'clash.yaml'
        member.unlink()
        self.assertFalse(u.status(self.dst)['available'])
        self.assertEqual(u.load(self.dst)[1], self.files)
        member.symlink_to('../clash.yaml')
        self.assertFalse(u.status(self.dst)['available'])
        member.unlink()
        os.link(active / 'clash.yaml', member)
        self.assertTrue(u.status(self.dst)['available'])

    def test_dynamic_receipt_is_current_private_and_does_not_follow_symlinks(self):
        unit = (Path(u.__file__).parent / 'systemd/argosbx-subscription-health.service').read_text()
        self.assertIn('ExecStartPre=+/usr/bin/python3 -B /opt/argosbx-fleet/current/unified_lkg.py '
                      '--observe-public /var/lib/argosbx-subscription-health', unit.splitlines())
        receipt = self.work / u.RECEIPT
        unrelated = self.work / 'other'
        unrelated.write_text('keep')
        receipt.symlink_to(unrelated)
        with patch.dict(os.environ, INVOCATION_ID='one'):
            self.assertFalse(u.published(self.work, 'a'*32))
            u.observe_public(self.work, self.dst)
            self.assertTrue(u.published(self.work, 'a'*32))
            self.assertFalse(u.published(self.work, 'b'*32))
            self.assertEqual(receipt.stat().st_mode & 0o777, 0o600)
            self.assertNotIn('clash.yaml', receipt.read_text())
            self.assertEqual(unrelated.read_text(), 'keep')
            self.assertFalse(receipt.is_symlink())
            os.environ['INVOCATION_ID'] = 'two'
            self.assertFalse(u.published(self.work, 'a'*32))
            with patch('time.time', return_value=self.now + u.MAX_AGE):
                u.observe_public(self.work, self.dst)
                self.assertFalse(u.published(self.work, 'a'*32))

    def test_real_path_uses_subscription_service_identity_and_checks_all_eight(self):
        slot = self.dst / 'active' / str(self.now // u.SLOT)
        data = {'files': {n: hashlib.sha256(n.encode()).hexdigest() for n in u.PUBLIC_FILES}}
        with patch.object(u.subprocess, 'run', return_value=Mock(returncode=0)) as run:
            self.assertTrue(u._caddy_verified(slot, data))
            self.assertEqual(run.call_args.kwargs['user'], 'caddy-sub')
            self.assertEqual(run.call_args.kwargs['group'], 'caddy-sub')
            self.assertEqual(len(run.call_args.kwargs['input'].splitlines()), 8)
            self.assertIn(str(slot / 'clash.yaml').encode(), run.call_args.kwargs['input'])
            run.return_value.returncode = 1
            self.assertFalse(u._caddy_verified(slot, data))
            run.reset_mock()
            data['files'].pop('shadowrocket-us.txt')
            self.assertFalse(u._caddy_verified(slot, data))
            run.assert_not_called()

    def test_publication_ack_requires_readable_candidate_and_active_slot(self):
        data = {name: name.encode() for name in u.PUBLIC_FILES}
        old = (self.dst / 'active').readlink()
        with patch.object(u, 'PUBLIC', self.dst), patch.dict(os.environ, INVOCATION_ID='new'), \
                patch('os.chown'), patch('os.fchown'), patch.object(u, 'warn_expiry'), \
                patch.object(u.grp, 'getgrnam', return_value=Mock(gr_gid=1)), \
                patch.object(u, '_caddy_verified', return_value=False) as verify:
            u.stage(self.src, data, 'b'*32, self.now)
            with self.assertRaisesRegex(ValueError, 'not readable'):
                u.sync(self.src, self.dst)
            self.assertEqual((self.dst / 'active').readlink(), old)
            self.assertFalse(u.published(self.work, 'b'*32))
            verify.side_effect = [True, False]
            with self.assertRaisesRegex(ValueError, 'readback failed'):
                u.sync(self.src, self.dst)
            self.assertFalse(u.published(self.work, 'b'*32))
            verify.side_effect = None
            verify.return_value = True
            u.stage(self.src, data, 'c'*32, self.now)
            self.assertTrue(u.sync(self.src, self.dst)['published'])
            self.assertTrue(u.published(self.work, 'c'*32))
            self.assertEqual(json.loads((self.work/u.RECEIPT).read_text())['files'], 8)
            os.environ['INVOCATION_ID'] = 'another'
            self.assertEqual(u.sync(self.src, self.dst)['synced'], 0)
            self.assertFalse(u.published(self.work, 'c'*32))
            os.environ['INVOCATION_ID'] = ''
            u.stage(self.src, data, 'd'*32, self.now)
            self.assertEqual(u.sync(self.src, self.dst)['synced'], 0)
            self.assertEqual(u.load(self.dst)[0]['batch'], 'c'*32)

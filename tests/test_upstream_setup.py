import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import upstream_health
import upstream_health_setup as setup


class UpstreamSetupTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        root = Path(self.folder.name)
        self.unit = root / 'systemd/argosbx-upstream-health@.service'
        self.dropin = root / 'systemd/argosbx-source.service.d/40-upstream-health.conf'
        self.journal = root / 'etc/upstream-health-setup-journal.json'
        self.server = root / 'etc/server.json'
        self.server.parent.mkdir()
        self.server.write_text(json.dumps({'server_id': 'us'}))
        self.database = root / 'sub-store.json'
        self.database.write_text('{"subs": []}')
        for name, value in {'UNIT': self.unit, 'DROPIN': self.dropin,
                            'JOURNAL': self.journal, 'SERVER': self.server}.items():
            patcher = patch.object(setup, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = patch.object(upstream_health, 'DATABASE', self.database)
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch.object(setup.pwd, 'getpwnam')
        patcher.start()
        self.addCleanup(patcher.stop)
        self.calls = []
        def systemctl(*args):
            self.calls.append(args)
            if args == ('show', 'argosbx-source.service', '-p', 'LoadState', '--value'):
                return 'loaded\n'
            if args == ('show', 'argosbx-source.service', '-p', 'Wants', '--value'):
                return 'argosbx-upstream-health@us.service\n'
            if args and args[0] == 'show' and args[1] == 'argosbx-upstream-health@us.service':
                return 'LoadState=loaded\nUser=substore\nGroup=substore\n'
            if args == ('daemon-reload',):
                return ''
            raise AssertionError(args)
        patcher = patch.object(setup, 'systemctl', side_effect=systemctl)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_stage_and_commit_only_install_monitor_files(self):
        result = setup.stage()
        self.assertTrue(result['pending_acceptance'])
        self.assertEqual(result['files_created'], 2)
        self.assertFalse(result['services_restarted'])
        self.assertEqual(self.unit.stat().st_mode & 0o777, 0o644)
        self.assertEqual(self.dropin.stat().st_mode & 0o777, 0o644)
        self.assertEqual(self.journal.stat().st_mode & 0o777, 0o600)
        self.assertIn('Wants=argosbx-upstream-health@us.service', self.dropin.read_text())
        self.assertTrue(setup.commit()['committed'])
        self.assertFalse(self.journal.exists())
        self.assertEqual(sum(c == ('daemon-reload',) for c in self.calls), 1)
        self.assertFalse(any(c and c[0] in ('restart', 'stop') for c in self.calls))

    def test_recover_removes_only_files_created_by_this_transaction(self):
        self.unit.parent.mkdir(parents=True)
        self.unit.write_bytes(setup.TEMPLATE.read_bytes())
        setup.stage()
        self.assertTrue(setup.recover()['recovered'])
        self.assertTrue(self.unit.exists())
        self.assertFalse(self.dropin.exists())
        self.assertFalse(self.journal.exists())

    def test_existing_foreign_file_is_never_overwritten(self):
        self.dropin.parent.mkdir(parents=True)
        self.dropin.write_text('other owner')
        with self.assertRaises(ValueError):
            setup.stage()
        self.assertEqual(self.dropin.read_text(), 'other owner')
        self.assertFalse(self.unit.exists())
        self.assertFalse(self.journal.exists())
        self.assertNotIn(('daemon-reload',), self.calls)

    def test_concurrent_edit_preserves_both_files_and_recovery_journal(self):
        setup.stage()
        self.dropin.write_text('concurrent edit')
        with self.assertRaises(ValueError):
            setup.commit()
        with self.assertRaises(ValueError):
            setup.recover()
        self.assertEqual(self.dropin.read_text(), 'concurrent edit')
        self.assertTrue(self.unit.exists())
        self.assertTrue(self.journal.exists())

    def test_failed_load_recovers_new_files_without_stopping_services(self):
        with patch.object(setup, 'verify_loaded', side_effect=ValueError('not loaded')):
            with self.assertRaises(ValueError):
                setup.stage()
        self.assertFalse(self.unit.exists())
        self.assertFalse(self.dropin.exists())
        self.assertFalse(self.journal.exists())
        self.assertEqual(sum(c == ('daemon-reload',) for c in self.calls), 2)
        self.assertFalse(any(c and c[0] in ('restart', 'stop') for c in self.calls))


if __name__ == '__main__':
    unittest.main()

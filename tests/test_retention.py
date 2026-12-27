import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

import backend_transport
import cli_retention as cli
import fleetctl
import install
import lease
import managed_backup as managed
import release
import servers


class Temp(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()


class OptIn(Temp):
    def test_stale_marker_and_force_do_not_collect(self):
        (self.root/'managed-backup.enabled').touch()
        inv = self.root/'servers.json'
        with patch.object(managed.fleet, 'read', side_effect=AssertionError), \
                patch.object(fleetctl, '_transfer_backup', side_effect=AssertionError):
            for args in ([], ['--force']):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    managed.main(args)
                self.assertEqual(json.loads(buf.getvalue())['status'], 'disabled')
            self.assertEqual(managed.run({}, inv, force=True)['mirrors'], 0)
            with self.assertRaisesRegex(ValueError, 'backup-file'):
                fleetctl.create_backup({}, inv)
        self.assertFalse((self.root/'backups').exists())

    def test_publish_ignores_historical_marker(self):
        (self.root/'managed-backup.enabled').touch()
        with (patch.dict(os.environ, ARGOSBX_SERVERS_FILE=str(self.root/'servers.json')),
              patch.object(sys, 'argv', ['servers.py','publish']),
              patch.object(servers, 'STATE', self.root),
              patch.object(servers, 'read', return_value={}),
              patch.object(servers, 'publish', return_value={}) as publish,
              patch.object(servers, 'sync_standard_rules', return_value={'status':'ok'}),
              patch.object(servers, 'sync_retired_countries', return_value={'status':'ok'}),
              patch.object(lease, 'coordinator', return_value=contextlib.nullcontext()),
              patch.object(backend_transport, 'connection', return_value=contextlib.nullcontext()),
              patch.object(managed, 'run') as backup, contextlib.redirect_stdout(io.StringIO())):
            servers.main()
            publish.assert_called_once()
            backup.assert_not_called()


class Install(Temp):
    def setUp(self):
        super().setUp()
        self.pkg = Path(release.package(self.root/'build'))
        self.digest = hashlib.sha256(self.pkg.read_bytes()).hexdigest()
        self.dest = self.root/'install'
        self.old = self.dest/'v0.1.0'
        self.old.mkdir(parents=True)
        self.link = self.dest/'current'
        self.link.symlink_to(self.old.name)
        files = {'install.py':b'old', 'versions.json':b'{}', 'fleet.py':b''}
        for f, data in files.items():
            (self.old/f).write_bytes(data)
        (self.old/'manifest.json').write_text(json.dumps(dict(version=self.old.name,
            files={k:hashlib.sha256(v).hexdigest() for k,v in files.items()})))

    def run_install(self, **kwargs):
        return install.install(self.pkg, self.digest, self.dest, **kwargs)

    def test_accept_before_pruning(self):
        def check(link):
            self.assertTrue(self.old.exists())
            self.assertNotEqual(self.old, link.resolve())
        with patch.object(install,'_busy',return_value=False):
            self.assertEqual(self.run_install(accept=check)['retired'],[self.old.name])
            self.assertFalse(self.old.exists())
            self.assertEqual(self.run_install()['retired'],[])
        self.assertEqual(list(self.dest.glob('.retire-*')),[])

    def test_accept_failure_restores_pointer(self):
        def fail(link):
            raise RuntimeError('smoke')
        with self.assertRaisesRegex(RuntimeError,'smoke'):
            self.run_install(accept=fail)
        self.assertEqual(self.link.resolve(),self.old)
        self.assertTrue((self.old/'manifest.json').is_file())
        self.assertFalse(list(self.dest.glob('.retire-*')))

    def test_in_use_defers_then_retry(self):
        with patch.object(install,'_busy',return_value=True):
            self.assertEqual(self.run_install()['deferred'],[self.old.name])
        with patch.object(install,'_busy',return_value=False):
            self.assertEqual(self.run_install()['retired'],[self.old.name])
        self.assertFalse(self.old.exists())

    def test_changed_during_accept_and_unrelated_directories(self):
        unrelated = self.dest/'v0.0.1'
        unrelated.mkdir()
        with patch.object(install,'_busy',return_value=False):
            result = self.run_install(accept=lambda link:(self.old/'fleet.py').write_text('modified'))
            self.assertIn(self.old.name,result['deferred'])
            self.assertEqual((self.old/'fleet.py').read_text(),'modified')
            self.assertTrue(unrelated.exists())

    def test_symlinks_and_unknown_payload_not_pruned(self):
        extra=self.old/'local-config'
        extra.symlink_to(self.pkg)
        with patch.object(install,'_busy',return_value=False):
            self.assertEqual(self.run_install()['retired'],[])
        self.assertTrue(extra.is_symlink())
        self.assertTrue(self.pkg.exists())


class Collection(Temp):
    def setUp(self):
        super().setUp()
        self.live = self.root/'active'
        self.live.mkdir()
        self.marker = self.root/'live.json'
        self.journal = self.root/'collection.pending.json'
        ns = {'__name__':'retention_test'}
        code = Path('minos_dual.py').read_text().split('\n# END SHARED')[0]
        exec(code+'\n'+Path('minos_dual_remote.py').read_text(), ns)
        self.ns = ns
        self.old = {k:'old'+k for k in ns['FORMATS']}
        self.new = {k:'new'+k for k in ns['FORMATS']}
        for name, body in self.old.items():
            (self.live/name).write_text(body)
        self.marker.write_text(json.dumps({'active':ns['hash_docs'](self.old)}))
        def swap(a,b):
            t = self.root/'swap'
            a.rename(t)
            b.rename(a)
            t.rename(b)
        ns.update(ROOT=self.root, COL=self.live, cid=lambda:42, exchange=swap,
                  local_verify=lambda entry,docs:None,
                  grp=types.SimpleNamespace(getgrnam=lambda name:types.SimpleNamespace(gr_gid=os.getgid())))
        for name in ('chown','fchown'):
            m=patch.object(os,name)
            m.start()
            self.addCleanup(m.stop)

    def assert_finished(self,docs):
        self.assertEqual(self.ns['read_docs'](self.live),docs)
        self.assertEqual(json.loads(self.marker.read_bytes()),{'active':self.ns['hash_docs'](docs)})
        self.assertFalse(self.journal.exists())
        self.assertFalse(list(self.root.glob('.publish-*')))
        self.assertFalse(list(self.root.glob('snapshot-*')))

    def test_commit_and_idempotent_recovery(self):
        self.ns['publish_collection']({},self.old,self.new)
        self.assert_finished(self.new)
        self.assertFalse(self.ns['finish_collection']({}))

    def test_delivery_failure_restores_old(self):
        def verify(entry,docs):
            if docs==self.new:
                raise ValueError('delivery failed')
        self.ns['local_verify']=verify
        with self.assertRaisesRegex(ValueError,'delivery failed'):
            self.ns['publish_collection']({},self.old,self.new)
        self.assert_finished(self.old)

    def interrupted(self):
        with patch.dict(self.ns,finish_collection=lambda *args:None):
            self.ns['publish_collection']({},self.old,self.new)
        return self.root/json.loads(self.journal.read_bytes())['stage']

    def test_crash_after_exchange(self):
        self.interrupted()
        self.marker.write_text(json.dumps({'active':self.ns['hash_docs'](self.old)}))
        self.assertTrue(self.ns['finish_collection']({}))
        self.assert_finished(self.new)

    def test_partial_stage_recovery(self):
        dest=self.interrupted()
        self.ns['exchange'](dest,self.live)
        (dest/'clash.yaml').unlink()
        self.assertTrue(self.ns['finish_collection']({}))
        self.assert_finished(self.old)

    def test_conflict_preserves_data(self):
        dest=self.interrupted()
        (dest/'stash.yaml').write_text('different')
        with self.assertRaises(ValueError):
            self.ns['finish_collection']({})
        self.assertTrue(self.journal.exists())
        self.assertEqual(self.ns['read_docs'](self.live),self.new)
        self.assertEqual((dest/'stash.yaml').read_text(),'different')

    def test_recovery_rejects_outside_path(self):
        self.interrupted()
        obj=json.loads(self.journal.read_bytes())
        obj['stage']='../other'
        self.journal.write_text(json.dumps(obj))
        with self.assertRaises(ValueError):
            self.ns['finish_collection']({})


class CliRetention(Temp):
    def setUp(self):
        super().setUp()
        state=self.root/'ops/update-state'
        state.mkdir(parents=True)
        self.pending=state/'pending.json'
        (state/'update.lock').touch()
        (state/'installed.json').write_text(json.dumps({'sha256':hashlib.sha256(b'current').hexdigest()}))
        self.file=self.root/'ops/auto-update.py'
        (self.root/'runtime').mkdir()
        self.binary=self.root/'runtime/CLIProxyAPI'
        self.binary.write_bytes(b'current')
        self.prev=self.binary.with_name('CLIProxyAPI.previous')
        self.prev.write_bytes(b'previous')
        self.file.write_text("""STATE = ROOT / 'ops/update-state'
RUNTIME = ROOT / 'runtime'
PREVIOUS = RUNTIME / 'CLIProxyAPI.previous'
def main():
    with open(STATE / 'update.lock', 'a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
"""+cli.BODY+"\n\n\nif __name__ == '__main__':\n    main()\n")

    def test_apply_repeat_and_no_service_change(self):
        self.assertFalse(cli.maintain(self.root)['guarded'])
        self.assertTrue(self.prev.is_file())
        for i in range(2):
            self.assertEqual(cli.maintain(self.root,apply=True),{'guarded':True,'retained':0})
        self.assertEqual(self.binary.read_bytes(),b'current')

    def test_pending_and_mismatch_keep_previous(self):
        self.pending.touch()
        with self.assertRaises(RuntimeError):
            cli.maintain(self.root,apply=True)
        self.pending.unlink()
        self.binary.write_bytes(b'other')
        with self.assertRaises(ValueError):
            cli.maintain(self.root,apply=True)
        self.assertTrue(self.prev.is_file())

    def test_unknown_updater_refused(self):
        self.file.write_text('unknown')
        with self.assertRaises(ValueError):
            cli.maintain(self.root,apply=True)
        self.assertTrue(self.prev.is_file())

    def test_hook_retains_only_while_pending(self):
        cli.maintain(self.root,apply=True)
        ns={'ROOT':self.root, '__name__':'isolated'}
        exec(compile(self.file.read_text(),'standalone','exec'),ns)
        import fcntl
        ns.update(fcntl=fcntl,os=os,read_json=lambda key:None,
                  args=types.SimpleNamespace(recover=True))
        self.prev.write_bytes(b'older')
        self.pending.touch()
        ns['main']()
        self.assertTrue(self.prev.exists())
        self.pending.unlink()
        ns['main']()
        self.assertFalse(self.prev.exists())
        self.assertEqual(self.binary.read_bytes(),b'current')

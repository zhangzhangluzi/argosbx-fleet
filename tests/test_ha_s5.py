import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import ha_bridge as bridge
import ha_delivery
import ha_s5 as s


class AggregateHA(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.host = 'backend.example:8443'
        self.path = '/minos/' + 'z' * 43
        self.cfg = dict(backend_url='https://' + self.host + '/unused', push_key='ab'*32)
        self.record = dict(key='t1-all', host='backend.example', token='z'*43)
        self.files = {k: ('test-' + k).encode() for k in s.FORMATS}
        self.policy = dict(url=s.sha(('https://' + self.host + self.path).encode()),
                           files={k:s.sha(v) for k, v in self.files.items()})
        self.snap, self.denied = s.paths(self.root, self.policy)
        for mod, name, value in [(s,'PIN',self.root/'pin'), (s,'SOURCE',self.root/'meta'),
                                 (s,'FILES',self.root), (bridge,'DATA',self.root)]:
            p = patch.object(mod, name, value)
            p.start()
            self.addCleanup(p.stop)
        for k, file in s.FORMATS.items():
            s.atomic(self.root/file, self.files[k])
        s.atomic(s.SOURCE, json.dumps(self.record))
        s.atomic(s.PIN, json.dumps(self.policy))
        with patch.object(s, 'fetch', side_effect=lambda h,p,k:self.files[k]), patch.object(
                bridge, 'send', side_effect=lambda c,a,b:bridge.receive(a,b,c)) as send:
            s.publish(self.cfg)
            self.packet = send.call_args.args[2]
        self.stamp = s.load(self.cfg, self.snap, self.policy)['created']

    def get(self, suffix='', ua='Clash', host=None, path=None):
        return ha_delivery.resolve(self.root/'snapshots', self.cfg, host or self.host,
                                   (path or self.path) + suffix, ua, None)

    def test_offline_origin_and_format_parity(self):
        s.SOURCE.unlink()
        for file in s.FORMATS.values():
            (s.FILES/file).unlink()
        with patch.object(s, 'fetch', side_effect=AssertionError):
            for fmt in s.FORMATS:
                for q, ua in [('',fmt.upper()+'/1'),('?format='+fmt,'FlClash')]:
                    code, headers, body = self.get(q, ua)
                    self.assertEqual((code, body), (200, self.files[fmt]))
                    self.assertIn('no-store', headers['Cache-Control'])
                    self.assertEqual(headers['Profile-Title'], 'Minos-T1-ALL')
        self.assertEqual(self.snap.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(self.record['token'].encode(), self.snap.read_bytes())

    def test_deny_other_paths_and_hosts(self):
        for uri in [self.path[:-1]+'a', self.path+'/', self.path+'?format=xx',
                    self.path+'?format=clash&format=stash','/minos/'+'x'*43]:
            self.assertEqual(self.get(path=uri)[0],404)
        self.assertEqual(self.get(host='other.example:8443')[0],404)
        s.PIN.unlink()
        self.assertEqual(self.get()[0],404)

    def test_expiry_tampering_and_replay(self):
        with patch.object(s.time,'time',return_value=self.stamp+s.TTL):
            self.assertEqual(self.get()[0],503)
            with self.assertRaises(ValueError):
                s.install(self.packet,self.root,self.cfg)
        bad = json.loads(self.packet[len(s.MAGIC):])
        bad['created'] -= 1
        with self.assertRaises(ValueError):
            s.install(s.MAGIC+bridge.encode(bad),self.root,self.cfg)
        bad['created'] += 2
        del bad['files']['stash']
        with self.assertRaises(ValueError):
            s.install(s.MAGIC+bridge.encode(bad),self.root,self.cfg)
        self.assertEqual(self.get()[0],200)
        s.atomic(self.snap, b'x'*32+self.packet)
        self.assertEqual(self.get()[0],503)

    def test_rotation_deletion_and_revocation(self):
        s.atomic(s.SOURCE,json.dumps(dict(self.record,token='a'*43)))
        self.assertEqual(s.capture(self.cfg,self.policy),{})
        s.SOURCE.unlink()
        self.assertEqual(s.capture(self.cfg,self.policy),{})
        with patch.object(bridge,'send',side_effect=lambda c,a,b:bridge.receive(a,b,c)):
            s.publish(self.cfg,revoke=True)
            with self.assertRaises(ValueError):
                s.publish(self.cfg)
        self.assertEqual(self.get()[0],404)
        self.assertFalse(self.snap.exists())
        with self.assertRaises(ValueError):
            s.install(self.packet,self.root,self.cfg)

    def test_transient_error_keeps_last_good_but_cannot_extend(self):
        old = self.snap.read_bytes()
        with patch.object(s,'fetch',side_effect=TimeoutError):
            with self.assertRaises(TimeoutError):
                s.publish(self.cfg)
        with patch.object(s,'fetch',return_value=b'wrong'):
            with self.assertRaises(ValueError):
                s.publish(self.cfg)
        self.assertEqual(old,self.snap.read_bytes())
        self.assertEqual(self.get()[0],200)
        with patch.object(s,'fetch',return_value=None):
            self.assertEqual(s.capture(self.cfg,self.policy),{})

    def test_traverse_private_directory_without_listing(self):
        directory = self.root / 'config'
        directory.mkdir()
        s.PIN = directory / 's5.json'
        s.atomic(s.PIN, json.dumps(self.policy))
        directory.chmod(0o711)
        import ha_certs
        try:
            with patch.object(ha_certs,'_directory',wraps=ha_certs._directory) as opened:
                self.assertEqual(s.pin(),self.policy)
                opened.assert_called_once_with(directory,search_only=True)
        finally:
            directory.chmod(0o700)

    def test_missing_origin_recoverable_hold_and_signed_renewal(self):
        from unittest.mock import patch
        with patch.object(bridge,'send',side_effect=lambda c,a,b:bridge.receive(a,b,c)), patch.object(
                s,'fetch',return_value=None),patch.object(s.time,'time',return_value=self.stamp+1):
            with self.assertRaises(ValueError):
                s.publish(self.cfg)
            self.assertFalse(self.denied.exists())
            self.assertEqual(self.get()[0],404)
            with self.assertRaises(ValueError):
                s.install(self.packet,self.root,self.cfg)
        with patch.object(s.time,'time',return_value=self.stamp+2),patch.object(
                bridge,'send',side_effect=lambda c,a,b:bridge.receive(a,b,c)),patch.object(
                s,'fetch',side_effect=lambda h,p,k:self.files[k]):
            s.publish(self.cfg)
            self.assertEqual(self.get()[0],200)
            self.assertEqual(s.status(self.root,self.cfg)['remaining'],s.TTL)

    def test_approved_update_checks_all_files_and_url_anchor(self):
        self.files['stash']=b'approved'
        s.atomic(s.FILES/'stash.yaml',self.files['stash'])
        hashes={k:s.sha(v) for k,v in self.files.items()}
        with patch.object(s,'approved_hashes',return_value=hashes),patch.object(
                bridge,'send',side_effect=lambda c,a,b:bridge.receive(a,b,c)),patch.object(
                s,'fetch',side_effect=lambda h,p,k:self.files[k]),patch.object(
                s.time,'time',return_value=self.stamp+2):
            s.publish(self.cfg)
            self.assertEqual(self.get('?format=stash')[2],b'approved')
            with self.assertRaises(ValueError):
                s.install(self.packet,self.root,self.cfg)
            s.atomic(s.PIN,json.dumps(dict(self.policy,url='0'*64)))
            self.assertEqual(self.get()[0],404)

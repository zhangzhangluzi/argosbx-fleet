import datetime as dt
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import managed_backup as m
import upstream_health as health
import dns_policy as dp
import delivery_drill
from routing_policy import LAN_DIRECT_RULE
import yaml


class ManagedTests(unittest.TestCase):
    def test_configuration_fingerprint_detects_real_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            inventory = Path(directory) / 'servers.json'
            inventory.write_bytes(b'inventory-one')
            nodes = {'remote/nodes/us/etc/argosbx-six-regions': b'',
                     'remote/nodes/jp/root/agsbx/sb.json': b'config',
                     'remote/nodes/jp/etc/argosbx-fleet/agent.lock': b'a'}
            database = hashlib.sha256(b'database-one').hexdigest()
            original = m.configuration_fingerprint(inventory, nodes, database)
            self.assertEqual(original, m.configuration_fingerprint(b'inventory-one', dict(reversed(list(nodes.items()))), database))
            self.assertEqual(original, m.configuration_fingerprint(inventory, {**nodes,
                'remote/nodes/jp/etc/argosbx-fleet/agent.lock': b'b'}, database))
            self.assertNotEqual(original, m.configuration_fingerprint(inventory, {**nodes,
                'remote/nodes/jp/root/agsbx/sb.json': b'changed'}, database))
            self.assertNotEqual(original, m.configuration_fingerprint(inventory, nodes,
                hashlib.sha256(b'database-two').hexdigest()))
            inventory.write_bytes(b'inventory-two')
            self.assertNotEqual(original, m.configuration_fingerprint(inventory, nodes, database))

    def test_same_day_backup_restarts_when_configuration_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inventory = root / 'servers.json'
            inventory.write_text('{}')
            folder = root / 'backups'
            folder.mkdir(mode=0o700)
            (folder / 'managed.json').write_text(json.dumps({'fingerprint': 'old'}))
            with (patch.object(m, 'verified_today', return_value=True),
                  patch.object(m, 'live_fingerprint', return_value='old'),
                  patch.object(m, 'verify_replicas', return_value=[]) as verify,
                  patch.object(m.fleetctl, 'create_backup') as create):
                self.assertEqual(m.run({}, inventory, allow_backup=True), 'already verified')
                verify.assert_called_once()
                create.assert_not_called()
            with (patch.object(m, 'verified_today', return_value=True),
                  patch.object(m, 'live_fingerprint', return_value='new'),
                  patch.object(m, 'material', return_value={}),
                  patch.object(m.fleetctl, 'create_backup', side_effect=RuntimeError('new backup attempted'))):
                with self.assertRaisesRegex(RuntimeError, 'new backup attempted'):
                    m.run({}, inventory, allow_backup=True)

    def test_rotation(self):
        names = [f'managed-{dt.date(2026,12,18)-dt.timedelta(days=i):%Y%m%d}-010101-12345678.enc'
                 for i in range(50)]
        keep = m.keep_names(names + ['unrelated.enc',names[0].replace('010101','000000')])
        self.assertTrue(set(names[:7]) <= keep)
        self.assertEqual(len(keep),9)
        self.assertNotIn('unrelated.enc', keep)

    def test_retry(self):
        source = dict(name='demo',kind='remote')
        with patch.object(health.time,'sleep'), patch.object(health,'_attempt') as check:
            check.side_effect = [dict(passed=False,error_type='TimeoutError',elapsed_ms=8100),dict(passed=True)]
            self.assertEqual(health.check_source(source),dict(passed=True,attempts=2,first_ms=8100))
            self.assertEqual(check.call_args.args[-1],11)
            check.side_effect = [dict(passed=False,http_status=403)]
            self.assertEqual(health.check_source(source)['attempts'],1)

    def test_star_relay(self):
        for fmt in ('clash','stash'):
            c = yaml.safe_load((m.Path(__file__).parents[1]/'templates'/f'base-{fmt}.yaml').read_text())
            c = dp.harden_config(c,fmt,hosts={})
            for rule in (dp.STAR_RULE,*dp.STAR_IP_RULES):
                self.assertEqual(c['rules'].count(rule),1)
                self.assertLess(c['rules'].index(rule),c['rules'].index('RULE-SET,广告域名,去广告'))
            self.assertEqual(c['rules'][0],LAN_DIRECT_RULE)
            self.assertIn(dp.STAR_HOST,c['dns']['nameserver-policy'])
            if fmt=='clash':
                self.assertIn('192.168.188.0/24',c['tun']['route-exclude-address'])
            c['rules'].remove(dp.STAR_RULE)
            with self.assertRaises(ValueError):
                delivery_drill.audit(fmt+'.yaml',yaml.safe_dump(c).encode())

    def test_stash_sni_preserves_identity(self):
        import bestcf_refresh as b
        from test_bestcf_refresh import seven_profile
        _, nodes, groups = b.profile(yaml.safe_dump(seven_profile(1)).encode())
        node = nodes[groups[b.JAPAN]['proxies'][0]]
        node['sni'] = node.pop('servername')
        self.assertEqual(b.check_japan(nodes, groups, stash=True), (1, 1))
        with self.assertRaises(b.RefreshError):
            b.check_japan(nodes, groups)
        node['servername'] = node['sni']
        for field, value in [('sni','bad.invalid'),('servername','bad.invalid'),('skip-cert-verify',True)]:
            with patch.dict(node,{field:value}),self.assertRaises(b.RefreshError):
                b.check_japan(nodes, groups, stash=True)

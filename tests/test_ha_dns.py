import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import ha_dns as dns


class Fake:
    def __init__(self, config):
        self.records = {v['id']: dict(v, content=config['us_ipv4'], type='A', modified_on='start')
                        for v in config['records'].values()}
        self.writes = []
        self.calls = []

    def get(self, rid):
        self.calls.append(('GET', rid))
        return self.records[rid].copy()

    def patch(self, rid, address):
        self.calls.append(('PATCH', rid))
        self.writes.append((rid, address))
        self.records[rid].update(content=address, modified_on=str(len(self.writes)))
        return self.records[rid].copy()


class TestDns(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'state'
        self.us, self.jp = '192.0.2.8', '198.51.100.5'
        self.a, self.b = 'a' * 32, 'b' * 32
        self.config = dict(zone_id='c' * 32, expected_ipv4=self.jp, us_ipv4=self.us, jp_ipv4=self.jp,
                           state_file=str(self.path), records={
                               'public': dict(id=self.a, name='one.example', proxied=True, ttl=1),
                               'backend': dict(id=self.b, name='two.example', proxied=False, ttl=300)})
        self.api = Fake(self.config)
        self.now = 1000
        self.probes = {'public': dict(us=False, jp=True), 'backend': dict(us=True, jp=True)}

    def run_once(self, enabled=True, gap=60):
        self.now += gap
        return dns.run(self.config, self.probes, now=self.now, enabled=enabled, client=self.api)

    def sample(self, **kwargs):
        return self.run_once(**kwargs)['records']['public']

    def test_failover_and_recovery_are_independent(self):
        for count in (1, 2):
            self.assertEqual(self.sample()['count'], count)
            self.assertFalse(self.api.writes)
        self.assertEqual(self.sample(), dict(status='switched', target='jp', count=0))
        self.assertEqual(self.api.writes, [(self.a, self.jp)])
        self.assertEqual(self.api.calls[-5:-1], [('GET', self.a), ('GET', self.a),
                                              ('PATCH', self.a), ('GET', self.a)])
        self.probes['public'] = dict(us=True, jp=False)
        self.probes['backend'] = dict(us=False, jp=True)
        for count in range(1, 5):
            self.assertEqual(self.sample()['count'], count)
        self.assertEqual(self.sample()['target'], 'us')
        self.assertEqual(self.api.writes, [(self.a, self.jp), (self.b, self.jp), (self.a, self.us)])
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_dry_run_has_no_state_or_streak_effect(self):
        self.assertEqual(self.sample(enabled=False)['status'], 'dry_run')
        self.assertEqual(list(self.path.parent.iterdir()), [])
        self.sample()
        self.sample()
        before = self.path.read_bytes()
        self.assertEqual(self.sample(enabled=False)['count'], 2)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertFalse(self.api.writes)
        self.assertEqual(self.sample()['status'], 'switched')

    def test_missing_probes_downtime_and_clock_reset(self):
        self.sample()
        self.probes['public']['jp'] = False
        self.assertEqual(self.sample()['count'], 0)
        self.probes['public']['jp'] = True
        self.sample()
        self.assertEqual(self.sample(gap=151)['count'], 1)
        self.assertEqual(self.sample(gap=0)['status'], 'clock_error')
        self.sample()
        self.probes.clear()
        self.assertEqual(self.sample()['count'], 0)
        self.assertFalse(self.api.writes)

    def test_expired_credential_breaks_streak(self):
        self.sample()
        self.sample()
        with mock.patch.object(self.api, 'get', side_effect=dns.GuardError('credential_error')):
            self.assertEqual(self.sample()['status'], 'credential_error')
        self.assertEqual(self.sample()['count'], 1)
        self.assertFalse(self.api.writes)

    def test_never_claim_an_existing_jp_record(self):
        self.api.records[self.a]['content'] = self.jp
        self.probes['public']['us'] = True
        for _ in range(6):
            self.assertEqual(self.sample()['status'], 'conflict')
        self.assertFalse(self.api.writes)

    def test_all_pins_and_state_file(self):
        for k, value in [('type', 'AAAA'), ('id', self.b), ('name', 'alien.example'),
                         ('zone_id', 'd' * 32), ('content', '203.0.113.5'), ('ttl', 200),
                         ('proxied', False), ('modified_on', None)]:
            with self.subTest(key=k), mock.patch.dict(self.api.records[self.a], {k: value}):
                self.assertEqual(self.sample(enabled=False)['status'], 'conflict')
        self.sample()
        self.config['records']['backend']['ttl'] = 299
        self.assertEqual(self.run_once()['error'], 'state_conflict')
        self.path.write_text('{')
        self.assertEqual(self.run_once()['error'], 'state_error')
        self.assertFalse(self.api.writes)

    def test_external_change_prevents_restore(self):
        for _ in range(3):
            self.sample()
        self.api.records[self.a]['modified_on'] = 'other'
        self.probes['public']['us'] = True
        for _ in range(6):
            self.assertEqual(self.sample()['status'], 'conflict')
        self.assertEqual(len(self.api.writes), 1)

    def test_last_moment_change(self):
        self.sample()
        self.sample()
        original = self.api.get
        reads = []
        def changed(rid):
            if rid == self.a:
                reads.append(rid)
                if len(reads) == 2:
                    self.api.records[rid]['ttl'] = 30
            return original(rid)
        with mock.patch.object(self.api, 'get', changed):
            self.assertEqual(self.sample()['status'], 'conflict')
        self.assertFalse(self.api.writes)

    def test_timeout_after_committed_write_never_replays(self):
        self.sample()
        self.sample()
        original = self.api.patch
        def timeout(rid, address):
            self.assertEqual(json.loads(self.path.read_text())['records']['public']['blocked'], 'uncertain')
            original(rid, address)
            raise TimeoutError()
        with mock.patch.object(self.api, 'patch', timeout):
            self.assertEqual(self.sample()['status'], 'uncertain')
        for _ in range(6):
            self.assertEqual(self.sample()['status'], 'uncertain')
        self.assertEqual(len(self.api.writes), 1)

    def test_failed_readback_blocks_record(self):
        self.sample()
        self.sample()
        with mock.patch.object(self.api, 'patch', return_value=dict(self.api.records[self.a],
                               content=self.jp, modified_on='new')):
            self.assertEqual(self.sample()['status'], 'uncertain')
        self.assertEqual(self.sample()['status'], 'uncertain')

    def test_config_guard_and_default_read_only(self):
        for update in (dict(expected_ipv4=self.us), dict(jp_ipv4=self.us),
                       dict(zone_id='../other'), dict(records={})):
            result = dns.run(dict(self.config, **update), self.probes, enabled=True, client=self.api)
            self.assertEqual(result['error'], 'invalid_config')
        self.assertFalse(self.api.calls)
        self.assertFalse(dns.run(self.config, self.probes, client=self.api)['enabled'])
        self.assertFalse(self.path.exists())

    def test_private_credentials_only(self):
        path = self.path.parent / 'cf_token'
        path.write_text('x' * 32 + '\n')
        path.chmod(0o644)
        with mock.patch.dict(os.environ, CREDENTIALS_DIRECTORY=str(path.parent)):
            with self.assertRaises(dns.GuardError):
                dns._token({})
            path.chmod(0o400)
            self.assertEqual(dns._token({}), 'x' * 32)
            alias = path.parent / 'alias'
            alias.symlink_to(path)
            with self.assertRaises(dns.GuardError):
                dns._token(dict(token_file=alias))

    def test_trace_and_patch_on_same_connection(self):
        def response(body, status=200):
            return mock.Mock(status=status, length=len(body), read=lambda n: body)
        with mock.patch.object(dns, '_token', return_value='placeholder'), \
             mock.patch.object(dns, '_IPv4HTTPS') as connection:
            api = dns._Cloudflare(self.config)
            wire = connection.return_value
            for address, code in [(self.us, 200), (self.jp, 302)]:
                wire.reset_mock()
                wire.getresponse.return_value = response(('ip=' + address).encode(), code)
                with self.assertRaises(dns.GuardError):
                    api.get(self.a)
                self.assertEqual(wire.request.call_args_list, [mock.call('GET', '/cdn-cgi/trace')])
            wire.reset_mock()
            wire.getresponse.side_effect = [response(('ip=' + self.jp).encode()),
                response(json.dumps(dict(success=True, result={})).encode())]
            api.patch(self.a, self.jp)
            self.assertEqual(wire.connect.call_count, 1)
            self.assertEqual(wire.request.call_count, 2)
            args, kwargs = wire.request.call_args
            self.assertEqual(args, ('PATCH', '/client/v4/zones/' + 'c'*32 + '/dns_records/' + self.a))
            self.assertEqual(json.loads(kwargs['body']), {'content': self.jp})

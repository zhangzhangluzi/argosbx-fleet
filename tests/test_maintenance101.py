import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import ad_rules
import bestcf_refresh as regions
import managed_backup as backup
import minute_health
import seven_lkg
import subscription_health as health


class MaintenanceTests(unittest.TestCase):
    def test_523_one_retry_only_and_first_attempt_retained(self):
        for code, budget, calls in [(523, 20, 2), (523, 3, 1), (403, 20, 1)]:
            failure = dict(passed=False, stage='http_status', http_status=code)
            with (patch.object(health, 'measure', side_effect=[failure.copy(), failure.copy()]) as measure,
                  patch.object(health, 'emit'), patch.object(health.time, 'sleep')):
                result = health._probe(dict(observer='us'), 'public', 'b', time.monotonic()+budget)
            self.assertEqual(measure.call_count, calls)
            if calls == 2:
                self.assertEqual(result['first_attempt']['http_status'], 523)
                self.assertFalse(result['recovered'])

    def test_raw_generation_match_and_header_allowlist(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)/'snapshot'
            tokens = {seven_lkg.COLLECTION:'a'*32, seven_lkg.POLICY:'b'*32}
            for body in (b'prior', b'active'):
                seven_lkg.publish(root, dict.fromkeys(seven_lkg.VARIANTS,body), tokens,
                                  (os.getuid(),os.getgid()), int(time.time()))
            for body, match, reason in [(b'prior','previous','aged'),(b'active','current','secret-marker')]:
                trailer = b'\n200 0 .01 .02 .03 .04 .05\t\t\t\t\t0123456789abcdef\t'+reason.encode()
                with patch.object(health.subprocess,'run',return_value=subprocess.CompletedProcess([],0,body+trailer)):
                    row,_ = health.probe_profile('https://fixture.invalid', 'public','us','b','agent',
                        lambda b: ('semantic',1), primary_source=seven_lkg.PRIMARY_SOURCE)
                regions.trace_generations([row],root,'clash')
                self.assertEqual(row['body_matches'],[match])
                self.assertEqual(row['generation'],'0123456789abcdef')
                self.assertNotIn('secret-marker',json.dumps(row))
                self.assertEqual(row['bypass_reason'],'aged' if match=='previous' else 'no_source_header')

    def test_retired_groups_only_archived_on_verified_publication(self):
        with tempfile.TemporaryDirectory() as tmp, regions.use_region_mode('standard'), patch.object(regions,'log'):
            history=Path(tmp)/'last.json'
            state=history.with_suffix('.p1.json')
            counts=dict.fromkeys(regions.region_names(),9)
            fields=dict(missing=0,extra=0,endpoint_changes=0,endpoints_unchecked=0,observed=9)
            comparisons={v:dict.fromkeys(counts,fields) for v in seven_lkg.VARIANTS if v!='clash'}
            reference={v:{**counts,'地区-T26':13} for v in seven_lkg.VARIANTS}
            state.write_text(json.dumps(dict(schema=1,reference=dict(recorded_at=1,counts=reference),
                 latest_observed={v:{'地区-T26':{'observed':13}} for v in seven_lkg.VARIANTS})))
            for publish in (False,True):
                regions.record_observation(history,'batch',10,counts,{},comparisons,None,publish)
                saved=json.loads(state.read_bytes())
                for variant in seven_lkg.VARIANTS:
                    self.assertEqual('地区-T26' in saved['latest_observed'][variant],not publish)
                    if publish:
                        self.assertEqual(saved['reference']['counts'][variant],counts)
                        self.assertEqual(saved['retired']['observed'][variant]['地区-T26']['observed'],13)

    def test_comment_host_and_parent_blocked_before_ad_publication(self):
        for entry in ('aweme.snssdk.com','.snssdk.com'):
            with self.assertRaisesRegex(ValueError,'抖音' if entry.startswith('aweme') else '红果'):
                ad_rules.snapshot('a'*40,entry+'\n',ad_rules.MRS_MAGIC)

    def test_rpc_label_series_are_summed_without_persisting_labels(self):
        with patch.object(minute_health.http.client, 'HTTPConnection') as cls:
            response = cls.return_value.getresponse.return_value
            response.status = 200
            response.read.return_value = (
                b'cloudflared_tunnel_tunnel_register_success{rpcName="register"} 4\n'
                b'cloudflared_tunnel_tunnel_register_success{rpcName="retry"} 3\n'
                b'cloudflared_tunnel_ha_connections 4\n')
            self.assertEqual(minute_health.metrics(), {'connections': 4, 'registrations': 7})

    def test_counter_formats_and_unrelated_labels(self):
        prefix = 'cloudflared_tunnel_tunnel_register_success'
        with patch.object(minute_health.http.client, 'HTTPConnection') as cls:
            response = cls.return_value.getresponse.return_value
            response.status = 200
            cases = [
                ([' 4'], 4),
                (['{rpcName="register"} 0'], 0),
                (['{rpcName="a b",node="x"} 3', '{rpcName="c"} 4'], 7),
                ([' 7', '{rpcName="register"} 4'], 7),
                (['{rpcName="register"} 4', ' 7'], 7),
                (['{rpcName="x"} NaN', ' -1', '  inf', 'broken 3'], None),
            ]
            for suffixes, expected in cases:
                with self.subTest(suffixes=suffixes):
                    lines = [prefix + suffix for suffix in suffixes]
                    lines += ['cloudflared_tunnel_request_errors 2',
                              'cloudflared_tunnel_request_errors{label="ignore"} 20']
                    response.read.return_value = '\n'.join(lines).encode()
                    actual = minute_health.metrics()
                    self.assertEqual(actual.get('registrations'), expected)
                    self.assertEqual(actual['errors'], 2)

    def test_register_baseline_after_upgrade_or_connector_restart(self):
        with (tempfile.TemporaryDirectory() as tmp,
              patch.object(minute_health, 'metrics') as fetch,
              patch.object(minute_health.time, 'time') as clock,
              patch.object(minute_health.resource_health, 'sample') as sample):
            for i, (started, total, expected) in enumerate([
                    (1, None, None), (1, 31, None), (1, 31, 0),
                    (1, 35, 4), (2, 40, None), (2, 41, 1)], 1):
                sample.return_value = dict(boot='a', uptime=60*i, total_ticks=100*i, steal_ticks=0,
                    oom_kills=0, available_kib=100000, total_kib=200000, psi={'some':0,'full':0})
                fetch.return_value = dict(started=started, connections=4, errors=0)
                if total is not None:
                    fetch.return_value['registrations'] = total
                clock.return_value = i*60
                report = minute_health.observe(Path(tmp)/'state.json')
                self.assertEqual(report['registrations'], expected)
                self.assertEqual(report['level'], 'warning' if expected else 'info')

    def test_minute_counter_reset_and_missing_sample(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(minute_health,'metrics') as fetch, \
                patch.object(minute_health.time,'time') as clock, patch.object(minute_health.resource_health,'sample') as sample:
            for minute, ticks, n, expected in [(1,1,5,None),(2,2,9,4),(3,3,1,None),(5,5,2,None)]:
                sample.return_value=dict(boot='a',uptime=60*ticks,total_ticks=ticks*100,steal_ticks=ticks*11,
                    oom_kills=0,available_kib=100000,total_kib=200000,psi={'some':0,'full':0})
                fetch.return_value=dict(started=12,connections=4,registrations=n,errors=0)
                clock.return_value=minute*60
                report=minute_health.observe(Path(tmp)/'minute.json')
                self.assertEqual(report['registrations'],expected)
                self.assertEqual(report['steal'],11 if minute in (2,3) else None)

    def test_only_missing_replica_is_repaired_and_mismatch_is_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            name='managed-20261219-140000-12345678.enc'
            blob=b'ciphertext'
            info=dict(file=name,sha256=hashlib.sha256(blob).hexdigest())
            (root/name).write_bytes(blob)
            for host in ('us','jp'):
                (root/host).mkdir(mode=0o700)
            us=root/'us'/name
            us.write_bytes(blob)
            us.chmod(0o600)
            before=us.stat().st_ino
            original=subprocess.run
            def execute(args,**kw):
                import shlex
                code=shlex.split(args[-1])[-1].replace('/var/backups/fleet-managed',str(root/args[0]))
                return original([sys.executable,'-B','-c',code],**kw)
            with (patch.object(backup.lease,'ensure_owned'),
                  patch.object(backup.lease,'reachable_ssh_args',side_effect=lambda c,h:[h]),
                  patch.object(backup.subprocess,'run',side_effect=execute)):
                self.assertEqual(backup.verify_replicas({},root,info),['jp'])
                self.assertEqual(backup.verify_replicas({},root,info),[])
                self.assertEqual(us.stat().st_ino,before)
                us.write_bytes(b'corrupted!')
                with self.assertRaises(subprocess.CalledProcessError):
                    backup.verify_replicas({},root,info)
                self.assertEqual(us.read_bytes(),b'corrupted!')

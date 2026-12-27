import contextlib
import copy
import io
import json
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

import yaml
import ad_monitor as ad
import geo_rules
import bestcf_refresh as seven
import frozen_seven as frozen
import maintenance109
import minute_health
import relay_health
import subscription_health as health
import upstream_health
import test_bestcf_refresh as fixtures
import test_subscription_health as profiles


class Controls(unittest.TestCase):
    def test_minute_spike_and_sustained(self):
        self.assertTrue(minute_health.cpu_alert(30,None))
        self.assertTrue(minute_health.cpu_alert(16,15))
        for values in [(None,50),(16,None),(6,40),(16,12)]:
            self.assertFalse(minute_health.cpu_alert(*values))

    def test_background_only(self):
        config=maintenance109.overlays()
        self.assertIn('00:17:00 UTC',config['logrotate.timer.d/80-fleet.conf'])
        self.assertIn('00:52:00 UTC',config['dpkg-db-backup.timer.d/80-fleet.conf'])
        self.assertIn('--freeze',config['argosbx-bestcf-refresh.service.d/80-fleet.conf'])
        self.assertIn('retry-due',config['argosbx-ad-retry.service'])
        self.assertNotIn('restart',str(config))

    def test_404_backoff_does_not_change_timeouts(self):
        src={'kind':'remote'}
        row=dict(src, last_attempt=100, passed=False, http_status=404, consecutive_failures=8)
        self.assertFalse(upstream_health.due(src,row,400,False))
        self.assertTrue(upstream_health.due(src,row,1900,False))
        self.assertTrue(upstream_health.due(src,row,110,True))
        row['http_status']=503
        self.assertTrue(upstream_health.due(src,row,400,False))

    def test_rules_delayed_retry_respects_rate_limit_and_budget(self):
        r=dict(result='failed',last_attempt='1970-01-01T00:00:00+00:00',error={'http_status':503})
        for idx,interval in enumerate((900,3600,10800),1):
            r['daily_attempt']=idx
            self.assertFalse(ad.retry_due(r,interval-1))
            self.assertTrue(ad.retry_due(r,interval))
        self.assertFalse(ad.retry_due(dict(r,daily_attempt=4),30000))
        self.assertFalse(ad.retry_due(dict(r,result='success'),11000))
        self.assertFalse(ad.retry_due(dict(r,error={'type':'ValueError'}),11000))
        self.assertFalse(ad.retry_due(dict(r,error={'http_status':429,'retry_not_before':11111}),11000))

    def test_failed_geo_resource_does_not_leak(self):
        exc=urllib.error.HTTPError('https://secret.invalid/sensitive',503,'secret',{},None)
        def broken(*a,**kw):
            raise exc
        with self.assertRaises(urllib.error.HTTPError):
            geo_rules.download('cn-domain','secret',broken)
        detail=ad.error_detail(exc)
        exc.close()
        self.assertEqual(detail['resource'],'source-cn-domain')
        self.assertNotIn('secret',str(detail))

    def test_retest_only_failed_s5(self):
        first={'a/JP/AT':(None,5000),'a/US/AT':(('ok','US'),25),'CF':(None,5000)}
        nodes={k:object() for k in first}
        with patch.object(relay_health,'probe',return_value={'a/JP/AT':(('ok','US'),160)}) as probe, patch.object(relay_health.time,'sleep'):
            final,errors=relay_health.confirm_failures(nodes,first,'binary')
            probe.assert_called_once_with({'a/JP/AT':nodes['a/JP/AT']},'binary')
            self.assertEqual(errors,{'a/JP/AT':5000})
            self.assertEqual(final['CF'],first['CF'])
            self.assertEqual(final['a/JP/AT'][1],160)
            self.assertEqual(relay_health.confirm_failures(nodes,final,'binary'),(final,{}))
            self.assertEqual(probe.call_count,1)

    def test_verified_fallback_not_promoted(self):
        with tempfile.TemporaryDirectory() as tmp,contextlib.redirect_stdout(io.StringIO()):
            root=Path(tmp)
            cfg={'url':'https://example.org/x','observer':'jp','minimum_by_prefix':{'JP-':1}}
            (root/'config').write_text(json.dumps(cfg))
            good={'path':'public','stage':'complete','passed':True,'profile_sha256':'a'}
            def fake(config,path,*a,**kw):
                return dict(good,variant=kw.get('variant')) if not kw.get('variant') else dict(
                    path=path,variant=kw['variant'],stage='static_fallback',passed=False,servable=True)
            with patch.object(health,'_probe',side_effect=fake),patch('unified_lkg.stage') as stage:
                self.assertEqual(health.main(root/'config',root/'status',lkg_dir=root/'candidate'),0)
                record=json.loads((root/'status').read_bytes())
                self.assertEqual(record['delivery'],'fallback')
                self.assertFalse(record['fresh'] or record['passed'] or record['staged'])
                stage.assert_not_called()
            self.assertEqual(health.delivery_status([good],[dict(path='public',stage='tls')]),'failed')

    def test_jp_us_live_policy_mutations(self):
        case=profiles.VariantAndLkgTests()
        case.setUp()
        m={k:v.replace(b'JP-2',b'JP-T-CF-WS') for k,v in case._matrix(retired=True).items()}
        case.cfg["country_prefixes"].pop("tw")
        for key in ('clash.yaml','stash-modern.yaml','stash-legacy.yaml'):
            head,sep,tail=m[key].partition(b'\n')
            obj=yaml.safe_load(m[key])
            g=next(g for g in obj['proxy-groups'] if g['name']=='地区-日本')
            g.update(type='fallback',lazy=False,interval=1800)
            m[key]=(head+sep if key.startswith('stash') else b'')+yaml.safe_dump(obj).encode()
        sr='shadowrocket-config.conf'
        m[sr]=m[sr].replace('地区-日本 = url-test'.encode(),'地区-日本 = fallback'.encode())
        health.validate_matrix(case.cfg,m)
        for change in ('order','lazy','interval','kind','sr'):
            sample=copy.deepcopy(m)
            if change=='sr':
                sample[sr]=sample[sr].replace(b'fallback',b'url-test')
            else:
                y=yaml.safe_load(sample['clash.yaml'])
                g=next(g for g in y['proxy-groups'] if g['name']=='地区-日本')
                if change=='order':g['proxies'].reverse()
                if change=='lazy':g['lazy']=True
                if change=='interval':g['interval']=900
                if change=='kind':g['type']='url-test'
                sample['clash.yaml']=yaml.safe_dump(y).encode()
            with self.subTest(change=change),self.assertRaises(ValueError):
                health.validate_matrix(case.cfg,sample)

    def test_cached_input_has_hard_age_and_identity(self):
        raw=b'proxies: [{name: fixture, type: ss, server: example.org, port: 443}]'
        data=frozen.choose({'passed':True,'nodes':1},raw,None,'key',200)
        down=dict(passed=False,http_status=404)
        self.assertEqual(frozen.choose(down,None,data,'key',300)['at'],200)
        for code,source,now in [(403,'key',300),(401,'key',300),(404,'other',300),
                                (404,'key',200+frozen.CACHE_LIFE),(200,'key',300),(404,'key',199)]:
            with self.assertRaises(ValueError):
                frozen.choose(dict(down,http_status=code),None,data,source,now)

    def test_snapshot_from_one_render_no_fetch(self):
        bodies=fixtures.matrix()
        state={'tokens':[dict(name=frozen.POLICY,type='file',token='policy-token')]}
        captured={k:(v,{}) for k,v in bodies.items()}
        sizes=seven.variant_counts(bodies['stash-modern'],'stash-modern')
        with patch.object(seven,'fetch',side_effect=AssertionError('live reread')):
            result,_=seven.capture_variants(bodies['clash'],state,'fixture',sizes,headers_out={},frozen=captured)
        self.assertEqual(result,bodies)

    def test_revoke_during_render_stops_promotion(self):
        db={'collections':[dict(name=frozen.COL,subscriptions=sorted(frozen.SOURCES))],
            'subs':[dict(name=n,source='remote') for n in frozen.SOURCES],
            'files':[dict(name=frozen.COL+'-'+v) for v in ['clash','stash','shadowrocket-config']],
            'tokens':[dict(name=frozen.COL,type='col',token='current'),dict(name=frozen.POLICY,type='file',token='other')]}
        token=frozen.identity(frozen.projection(db))
        with tempfile.TemporaryDirectory() as root:
            path=Path(root)/'db'
            path.write_text(json.dumps(db))
            frozen.unchanged(path,token)
            db['tokens'].pop()
            path.write_text(json.dumps(db))
            with self.assertRaises(ValueError):frozen.unchanged(path,token)

    def test_monitor_payload_private_and_pinned(self):
        import base64, hashlib
        raw=b'validated-body'
        src=dict(url='https://example.invalid/secret',name='external-seven-jp',ua='agent')
        stamp=dict(passed=True,last_attempt=100,content_sha256=hashlib.sha256(raw).hexdigest())
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            p=root/'input-external-seven-jp.json'
            p.write_text(json.dumps(dict(identity=upstream_health.input_id(src),at=100,
                                         body=base64.b64encode(raw).decode())))
            p.chmod(0o600)
            self.assertEqual(frozen.recent_input(root,src,stamp,200),raw)
            for changed in (dict(passed=False),dict(last_attempt=101),dict(content_sha256='wrong')):
                self.assertIsNone(frozen.recent_input(root,src,dict(stamp,**changed),200))
            self.assertIsNone(frozen.recent_input(root,dict(src,ua='other'),stamp,200))
            self.assertIsNone(frozen.recent_input(root,src,stamp,2000))
            p.chmod(0o644)
            self.assertIsNone(frozen.recent_input(root,src,stamp,200))

    def test_source_capture_excluded_from_public_report(self):
        class Response(io.BytesIO):
            status=200
            headers={}
        body=b'proxies: [{name: tested, type: ss, server: example.org, port: 443}]'
        with patch('urllib.request.build_opener') as op:
            op.return_value.open.return_value=Response(body)
            src={'url':'https://example.invalid/sample','name':'external-seven-us','kind':'remote','ua':'proxy','_capture':[]}
            row=upstream_health.check_source(src)
        self.assertEqual(src['_capture'],[body])
        self.assertNotIn('_capture',row)
        self.assertNotIn('tested',json.dumps(row))

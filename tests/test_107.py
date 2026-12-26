import json
import unittest
from unittest.mock import patch
import bestcf_refresh as seven
import maintenance107
import relay_health as relay
import xray_transition as transition
import ha_payload,ha_bridge,ha_watch
import test_ha_watch,test_ha_payload


class Tests(unittest.TestCase):
    def test_rescue_expired_only_on_backend_outage(self):
        w=test_ha_watch.WatchTests()
        w.setUp()
        self.addCleanup(w.doCleanups)
        w.clock.return_value+=7500
        w.status[w.front,w.us]='timeout'
        w.status[w.back,w.us]='timeout'
        with patch.object(ha_watch,'s5_readiness',return_value={'status':'unavailable'}):
            for _ in range(3):
                self.assertEqual(w.sample()['records']['B']['target'],'us')
        with patch.object(ha_watch,'s5_readiness',return_value={'status':'ready'}):
            for _ in range(3):
                data=w.sample()
                self.assertEqual(data['records']['A']['target'],'us')
            self.assertEqual(data['records']['B']['target'],'jp')
            w.status.clear()
            for _ in range(5):
                data=w.sample()
            self.assertEqual(data['records']['B']['target'],'us')

    def test_receipt_revalidates_standby_without_extending_life(self):
        f=test_ha_payload.PayloadTests()
        f.setUp()
        self.addCleanup(f.doCleanups)
        meta=ha_payload.install(ha_payload.build(f.settings),f.dest,f.settings)
        proof=ha_payload._sha(ha_payload._json(meta))
        self.assertTrue(ha_payload.confirm(f.dest,proof))
        receipt=f.base/'receipt'
        receipt.write_text(json.dumps(dict(identity='same',time=f.now,proof=proof)))
        with patch.object(ha_bridge,'protected',return_value=23),patch.object(
                ha_bridge,'send',return_value={'confirmed':True}) as send:
            self.assertIsNone(ha_bridge.reuse_bundle({},23,'changed',receipt))
            self.assertTrue(ha_bridge.reuse_bundle({},23,'same',receipt)['unchanged'])
            self.assertEqual(send.call_args.args[-1][11:],proof.encode())
        self.assertEqual(meta,json.loads((f.dest/'active/manifest.json').read_text()))
        (f.dest/'active/unified/clash.yaml').write_bytes(b'damaged')
        with self.assertRaises(ValueError):
            ha_payload.confirm(f.dest,proof)

    def test_seven_limits_differences(self):
        row=dict(missing=0,extra=0,endpoint_changes=0,endpoints_unchecked=0)
        source={k:{r:row.copy() for r in seven.region_names()} for k in seven.seven_lkg.VARIANTS if k!='clash'}
        self.assertEqual(list(seven.differences(source)),[])
        first=next(iter(source))
        country=next(iter(source[first]))
        source[first][country].update(endpoint_changes=1,sensitive='private')
        diffs=list(seven.differences(source))
        self.assertEqual(len(diffs),1)
        self.assertNotIn('private',str(diffs))
        self.assertFalse(seven.formats_consistency(source))

    def test_xray_transition_preserves_rules_and_refuses_collision(self):
        rule={'network':'udp','port':53,'action':'allow'}
        config={'outbounds':[dict(protocol='freedom',settings={'finalRules':[rule],'domainStrategy':'ForceIPv4v6'})]}
        after,n=transition.candidate(config)
        self.assertEqual(n,2)
        outbound=after['outbounds'][0]
        self.assertEqual(outbound['settings']['firewall'],[rule])
        self.assertEqual(outbound['streamSettings']['sockopt']['domainStrategy'],'ForceIPv4v6')
        self.assertEqual(transition.candidate(after),(after,0))
        config['outbounds'][0]['settings']['firewall']=[]
        with self.assertRaises(ValueError):
            transition.candidate(config)

    def test_streaks_exit_change_and_no_raw_address(self):
        values={'a/US/AT':(('192.0.2.1','CA'),300),'a/JP/AT':(('192.0.2.1','CA'),1700)}
        state,r=relay.evaluate({},values,b'x',1)
        self.assertTrue(r['paired'])
        self.assertEqual(r['distinct'],1)
        values['a/JP/AT']=(('192.0.2.3','CA'),900)
        values['a/US/AT']=(None,10000)
        for i in (2,3):
            state,r=relay.evaluate(state,values,b'x',i)
            self.assertNotIn('192.0.2',str((state,r)))
        self.assertEqual(r['changed'],['a/JP/AT'])
        self.assertEqual(r['repeated'],['a/US/AT'])

    def test_scoped_maintenance(self):
        data=maintenance107.schedule()
        self.assertEqual(len(data),10)
        self.assertNotIn('apt-daily.timer',str(data))
        self.assertNotIn('ExecStart=',data['apt-daily.service.d/70-fleet-maintenance.conf'])

    def test_keep_local_export_in_publisher(self):
        import servers,local_source
        remote='https://example.org:8443/argo-source/'+'a'*32
        old={'url':local_source.local_url(remote)}
        candidate={'url':remote}
        servers.preserve_loopback(old,candidate)
        self.assertEqual(candidate,old)
        with self.assertRaises(ValueError):
            servers.preserve_loopback(old,{'url':remote+'b'})

    def test_rotation_shares_exit_and_requires_both_sides(self):
        state,_=relay.evaluate({},{'a/US/AT':(('first',),50)},b'x',1)
        _,report=relay.evaluate(state,{'a/JP/WS':(('second',),20),'a/US/WS':(None,5000)},b'x',2)
        self.assertFalse(report['paired'])
        self.assertEqual(report['changed'],['a/JP/WS'])

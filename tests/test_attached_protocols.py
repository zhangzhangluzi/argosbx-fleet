import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import agent
import attached
import attached_publish as publisher
import fleet
from storage import save


class AttachedAgentTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.config = root/'native.json'
        self.nodes = [
            {'type':'hysteria2','name':'custom default','server':'example.net','sni':'example.net','port':2446,'password':'original'},
            {'type':'hysteria2','name':'custom second','server':'example.net','sni':'example.net','port':443,'password':'second'},
        ]
        self.original = {'inbounds':[
            {'type':'hysteria2','tag':f'udp-{node["port"]}','listen':'0.0.0.0','listen_port':node['port'],
             'users':[{'password':node['password']}],
             'tls':{'server_name':node['sni'],'certificate_path':'/etc/example/cert','key_path':'/etc/example/key','alpn':['h3']}}
            for node in self.nodes], 'outbounds':[{'type':'direct'}]}
        self.config.write_text(json.dumps(self.original))
        self.config.chmod(0o640)
        self.health = {'hostname':'test-vm','services_active':True,'services':{'proxy.service':{'MainPID':'123'}}}
        self.envelope = {'hostname':'test-vm','services':['proxy.service']}
        self.inputs = {'nodes':self.nodes,'server_id':'test','engines':{str(self.config):'proxy.service'}}
        self.addCleanup(patch.stopall)
        patch.object(attached,'HOME',root/'state').start()
        patch.multiple(agent,HOME=agent.HOME,STATE=agent.STATE,PLAN=agent.PLAN,JOURNAL=agent.JOURNAL,TARGET=agent.TARGET).start()
        patch.object(attached,'service_status',return_value=self.health).start()
        patch.object(attached,'checked_engines',return_value={str(self.config):{'service':'proxy.service','core':'sing-box','binary':'/usr/bin/sing-box'}}).start()
        self.cmd = patch.object(agent,'cmd',return_value='').start()
        patch.object(agent,'certificate_health',return_value={'tls1':{'usable':True}}).start()

    def call(self, command, parameters=None, allow=False):
        return attached.run(command,{**self.envelope,'parameters':parameters},allow)

    def test_adopt_preserves_duplicate_protocols_and_native_only_delta_recovery(self):
        adopted = self.call('adopt',self.inputs)
        baseline = {k:adopted[k] for k in ('protocols','certificates')}
        self.assertEqual(baseline['protocols']['hy2-443']['type'],'hy2')
        self.assertEqual(baseline['protocols']['hy2-443']['port'],443)
        before = self.config.read_bytes()
        self.assertEqual(self.call('plan',baseline)['changed_files'],0)
        planned = self.call('planned')
        self.assertEqual(planned['source_after'],self.nodes)
        self.call('apply',{'plan_id':planned['plan_id'],'defer_commit':True})
        self.call('commit')
        self.assertEqual(self.config.read_bytes(),before)
        self.assertTrue(self.call('inspect')['source_matches'])

        desired = copy.deepcopy(baseline)
        desired['protocols']['hy2-443']['alpn'] = ['h3','h3-29']
        self.assertEqual(self.call('plan',desired)['restart_required'],['proxy.service'])
        planned = self.call('planned')
        with self.assertRaisesRegex(ValueError,'需重启'):
            self.call('apply',{'plan_id':planned['plan_id'],'defer_commit':True})
        self.assertEqual(self.config.read_bytes(),before)
        with self.assertRaisesRegex(ValueError,'计划已更新'):
            self.call('apply',{'plan_id':'stale','defer_commit':True},allow=True)
        self.call('apply',{'plan_id':planned['plan_id'],'defer_commit':True},allow=True)
        values = json.loads(self.config.read_bytes())['inbounds']
        self.assertEqual(values[0],self.original['inbounds'][0])
        self.assertEqual(values[1]['tls']['alpn'],['h3','h3-29'])
        self.assertEqual(self.config.stat().st_mode & 0o777,0o640)
        with self.assertRaisesRegex(ValueError,'需要重启'):
            self.call('recover')
        self.call('recover',allow=True)
        self.assertEqual(self.config.read_bytes(),before)
        self.assertEqual(self.config.stat().st_mode & 0o777,0o640)
        self.assertEqual(self.call('inspect')['protocols'],baseline['protocols'])

    def test_adopt_rejects_a_different_password(self):
        nodes = copy.deepcopy(self.nodes)
        nodes[1]['password']='wrong'
        with self.assertRaisesRegex(ValueError,'认证'):
            self.call('adopt',{**self.inputs,'nodes':nodes})
        self.assertFalse(agent.STATE.exists())


class AttachedPublicationTest(unittest.TestCase):
    def test_apply_native_only_does_not_open_subscription_relay(self):
        cfg = {'external_hosts':{'vm':{'source':'kept','protocols':{},'certificates':{}}}}
        plan = {'protocols':{},'certificates':{},'previous_protocols':{},'restart_required':[],
                'plan_id':'matched','source_before':[{'name':'kept'}],'source_after':[{'name':'kept'}]}
        calls = []
        def remote(config, ident, action, payload=None, allow_restart=False):
            calls.append((action,payload))
            return plan if action=='planned' else {'applied':True,'verification_pending':False,'restarted':[]}
        with tempfile.TemporaryDirectory() as temp, patch.object(fleet,'STATE',Path(temp)), \
                patch.object(publisher,'coordinator') as coordinator:
            result = publisher.manage(cfg,Path(temp)/'inventory','vm','protocol-apply',remote,False)
            coordinator.assert_not_called()
        self.assertEqual(calls,[('planned',None),('apply',{'plan_id':'matched','defer_commit':False})])
        self.assertFalse(result['subscription_updated'])

    def test_preserve_source_without_identical_uri_reformatting(self):
        desired = [{'name':'original','port':443}]
        source = {'name':'kept','source':'local','enabled':True,'content':'original URI\n'}
        cfg = {'subscription':{'backend_url':'https://sub.example.net/hidden',
                               'public_url':'https://sub.example.net/share',
                               'protected_sources':{'kept':publisher.digest(source)}}}
        checked = {'protocols':{},'certificates':{},'source_before':desired,'source_after':desired,'plan_id':'same'}
        with tempfile.TemporaryDirectory() as temp, \
                patch.object(publisher,'confirm_source',return_value=source), \
                patch.object(publisher,'get',return_value={'subscriptions':['kept']}), \
                patch.object(publisher,'cf_plan'), patch.object(publisher,'finalize'), \
                patch.object(publisher,'request') as request:
            path = Path(temp)/'journal'
            remote = lambda *args: {'applied':True,'restarted':[]}
            result=publisher.apply_checked(cfg,Path(temp)/'inventory','vm','kept',path,Path(temp)/'cf',checked,remote,False)
            self.assertFalse(result['subscription_updated'])
            self.assertFalse(path.exists())
            request.assert_not_called()

    def test_fleet_requires_explicit_restart_before_obtaining_publisher(self):
        cfg = {'external_hosts':{'vm':{'source':'kept','protocols':{},'certificates':{}}}}
        with tempfile.TemporaryDirectory() as temp, patch.object(fleet,'STATE',Path(temp)), \
                patch.object(publisher,'coordinator') as coordinator:
            def remote(*args):
                return {'protocols':{},'certificates':{},'restart_required':['proxy.service']}
            with self.assertRaisesRegex(ValueError,'明确允许重启'):
                publisher.manage(cfg,Path(temp)/'inventory','vm','protocol-apply',remote,False)
            coordinator.assert_not_called()

    def test_commit_readback_updates_only_owned_source_digest(self):
        base = Path(__file__).resolve().parents[1]
        cfg = json.loads((base/'templates/servers.example.json').read_text())
        old,new='a'*64,'b'*64
        cfg['subscription']['protected_sources']={'kept':old,'other':'c'*64}
        cfg['external_hosts']={'vm':{'hostname':'test','source':'kept','services':['proxy.service'],
                                    'ssh':{'host':'192.0.2.25','user':'operator','port':22,
                                           'identity_file':'/tmp/key','known_hosts':'/tmp/known'}}}
        with tempfile.TemporaryDirectory() as temp:
            file = Path(temp)/'servers.json'
            save(file,cfg)
            journal = {'inventory_path':str(file.resolve()),'owner':'vm','backend_sha256':publisher.digest(cfg['subscription']['backend_url']),
                       'source':'kept','source_sha256':[old,new],'public_url':cfg['subscription']['public_url'],
                       'protocols':{},'certificates':{},'attempted':[]}
            actions = []
            def remote(config, ident, command):
                actions.append(command)
                return {'protocols':{},'certificates':{},'services_active':True,
                        'native_configuration_matches':True,'source_matches':True}
            publisher.finalize(cfg,file,'vm',journal,remote)
            publisher.finalize(cfg,file,'vm',journal,remote)
            self.assertEqual(actions,['inspect','commit','inspect','commit'])
            cfg['subscription']['protected_sources']['kept']=new
            self.assertEqual(fleet.read(file),cfg)

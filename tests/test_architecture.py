import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import bestcf_refresh
import paired_subscription_health as paired
import source_proof
import upstream_health
import stash_refresh


class ArchitectureTests(unittest.TestCase):
    def setUp(self):
        self.primary='https://test.example/s/'+'a'*24+'?format=clash'
        self.original='https://download.example:8443/'+'b'*32+'/download/collection/all?target=Stash'
        self.config={'observer':'us','url':self.primary, 'minimum_by_prefix':{'US-':1},
                     'original_stash_url':self.original}
        self.batch='1'*32

    def test_pair_uses_same_sni_and_route_and_deadline(self):
        r=dict(variant='original-stash-legacy',url=self.original,batch=self.batch,timeout=7)
        with patch('subscription_health.probe_profile',side_effect=lambda url,path,*a,**k:({'path':path},None)) as call:
            rows=paired.remote_round(self.config,r)
        self.assertEqual([x['path'] for x in rows],list(paired.PATHS))
        self.assertEqual([c.args[0] for c in call.call_args_list],
                         [self.original,self.original,self.original.replace('https://download.example:8443','http://127.0.0.1:3001')])
        self.assertEqual([c.kwargs['timeout'] for c in call.call_args_list],[7]*3)
        self.assertNotIn(self.original,json.dumps(rows))
        for bad in (dict(url=self.primary),dict(url=self.original+'&extra=1'),dict(variant='original-clash'),dict(timeout=20)):
            with self.assertRaises(ValueError):paired.remote_round(self.config,{**r,**bad})
        self.assertIn('shadowrocket-tw',paired.FORMATS)
        self.assertEqual(len(paired.FORMATS),10)

    def test_approved_country_queries_and_explicit_host(self):
        r={'batch':self.batch,'variant':'shadowrocket-tw',
           'url':self.primary.replace('format=clash','format=shadowrocket-tw')}
        with patch.object(paired,'measure_variant',return_value={}) as mock:
            paired.remote_round(self.config,r)
            self.assertEqual(mock.call_count,3)
            with self.assertRaises(ValueError):
                paired.remote_round(self.config,{**r,'url':r['url'].replace('test.example','unregistered.example')})

    def test_both_refresh_directives_checked(self):
        token='k'*32
        expected=stash_refresh.seven_url(self.original,token)
        raw=('#SUBSCRIBED '+expected+'\n').encode()
        cases={'stash-modern':raw,'stash-legacy':raw}
        bestcf_refresh.validate_stash_updates(cases,self.original,token)
        for key in cases:
            with self.assertRaises(bestcf_refresh.RefreshError):
                bestcf_refresh.validate_stash_updates({**cases,key:raw*2},self.original,token)

    def test_source_proof_requires_current_content_and_time(self):
        m={'proxies':[{'name':'one'}]}
        raw=json.dumps(m)
        source={'s':{'kind':'snapshot','content':raw}}
        r={'s':{'regenerated_at':800,'sha256':source_proof.content_digest(m)}}
        with self.assertRaises(ValueError):source_proof.corroborate(r,source,1200)
        receipt=source_proof.corroborate(r,source,1000)
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            (root/'verified-exports.json').write_text(json.dumps(receipt))
            row={'kind':'snapshot','name':'s','passed':True,'content_sha256':hashlib.sha256(raw.encode()).hexdigest()}
            good,bad=upstream_health.snapshot_evidence([row.copy(),{**row,'content_sha256':'1'*64}],root,1000)
            self.assertEqual(good['regeneration_age_seconds'],200)
            self.assertNotIn('verified_regeneration_at',bad)
            self.assertIsNone(upstream_health.with_ages(good,1000)['generated_at'])
            preferred=root/'japan.json'
            preferred.write_text(json.dumps(dict(schema=1,checked_at=100,rows=['entry'])))
            old=upstream_health.snapshot_evidence([{**row,'name':'external-seven-de'}],root,3400,preferred)[0]
            self.assertEqual(old['preferred_status'],'stale')
        with self.assertRaises(ValueError):
            source_proof.corroborate(r,{'s':{'kind':'snapshot','content':'{}'}},1000)

    def test_source_proof_observer_cannot_escape_state_dir(self):
        for invalid in (None,'../other','us/../../other',''):
            with self.assertRaises(ValueError):
                source_proof.verify_local({'observer':invalid})

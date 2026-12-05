import contextlib
import copy
import io
import json
from pathlib import Path
import runpy
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import fleet
import servers


class ProtectedCountryTests(unittest.TestCase):
    def setUp(self):
        self.config = json.loads((ROOT/'templates/servers.example.json').read_text())
        self.config['subscription'].update(
            protected_sources={'fixture-tw': '3'*64},
            protected_countries={'TW': {'label':'台湾','sources':['fixture-tw'],'node_prefixes':['TW']}},
        )

    def test_single_country_uses_protected_source_and_region_prefix(self):
        fleet.validate(self.config)
        with patch('storage.save') as save, contextlib.redirect_stdout(io.StringIO()):
            runpy.run_path(str(ROOT/'generate.py'), init_globals={'inventory_override':self.config})
        payload = save.call_args.args[1]
        self.assertEqual(payload['collections'][0]['subscriptions'].count('fixture-tw'), 1)
        tw = next(c for c in payload['collections'] if c['name']=='shadowrocket-tw')
        self.assertEqual(tw['subscriptions'], ['fixture-tw'])
        self.assertIn('"shadowrocket-tw": "ArgoSBX TW"', tw['process'][0]['args']['content'])
        clash = next(f for f in payload['files'] if f['name']=='clash')
        self.assertIn('"台湾": ["TW"]', clash['process'][0]['args']['content'])

    def test_unverified_or_duplicate_country_references_are_rejected(self):
        for field, value in [('sources',['missing']), ('sources',['fixture-tw','fixture-tw']),
                             ('node_prefixes',[self.config['servers'][0]['name']]), ('label',',danger')]:
            trial = copy.deepcopy(self.config)
            trial['subscription']['protected_countries']['TW'][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                fleet.validate(trial)

    def test_preserve_live_transformer_and_only_allow_the_declared_creation(self):
        tw = {'name':'shadowrocket-tw','subscriptions':['fixture-tw'],'process':[]}
        live = {'name':'all','subscriptions':['jp','fixture-tw']}
        payload = {'collections':[{},tw], 'subscriptions':[], 'files':[]}
        with patch.object(servers,'get',return_value=None):
            self.assertEqual(servers.preserve_profile_objects(self.config,payload,live), {'shadowrocket-tw'})
            payload['collections'].append({'name':'shadowrocket-jp'})
            with self.assertRaises(ValueError):
                servers.preserve_profile_objects(self.config,payload,live)
        payload['collections'].pop()
        original = {**tw,'process':[{'type':'installed transformer'}]}
        with patch.object(servers,'get',return_value=original):
            self.assertEqual(servers.preserve_profile_objects(self.config,payload,live), set())
            self.assertIs(payload['collections'][1],original)
        with patch.object(servers,'get',return_value={**original,'subscriptions':['jp']}), self.assertRaises(ValueError):
            servers.preserve_profile_objects(self.config,payload,live)

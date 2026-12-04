import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import subscription_health


class SubscriptionHealthTests(unittest.TestCase):
    def setUp(self):
        self.config = {'url': 'https://subscription.example:8443/fixture-private',
                       'observer': 'us', 'minimum_by_prefix': {'JP-': 1}}

    def test_partial_http_200_is_reported_as_body_transfer_failure(self):
        response = subprocess.CompletedProcess([], 18, b'truncated\n200 0 0.01 0.02 0.03 0.04 0.05')
        with patch.object(subscription_health.subprocess, 'run', return_value=response) as run:
            result = subscription_health.measure(self.config, 'caddy-origin')
        self.assertFalse(result['passed'])
        self.assertEqual(result['stage'], 'body_transfer')
        self.assertIn('subscription.example:8443:127.0.0.1', run.call_args.args[0])
        self.assertNotIn('fixture-private', repr(run.call_args.args[0]))
        self.assertNotIn('fixture-private', json.dumps(result))

    def test_valid_yaml_needs_registered_source_coverage(self):
        body = b'proxies: [{name: US-test}]\nproxy-groups: [{name: Daily, proxies: [US-test]}]\nrules: [MATCH]'
        with patch.object(subscription_health, 'check_profile'):
            with self.assertRaises(ValueError):
                subscription_health.check_body(body, self.config['minimum_by_prefix'])

    def test_batch_links_all_three_paths_and_preserves_loopback_http_semantics(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config, state = root / 'config.json', root / 'state.json'
            config.write_text(json.dumps({**self.config,
                'substore_url': 'http://127.0.0.1:3001/private-token/api/file/clash'}))
            profile = b'proxies: [{name: JP-test}]\n'

            def curl(args, **kwargs):
                self.assertNotIn('private-token', repr(args))
                body = profile + b'\n200 0 .01 .02 '
                return subprocess.CompletedProcess([], 0, body + (b'0' if '=http' in args else b'.03') + b' .04 .05')

            with patch.object(subscription_health, 'check_profile'), \
                    patch.object(subscription_health.subprocess, 'run', side_effect=curl):
                self.assertEqual(subscription_health.main(config, state), 0)
            recorded = json.loads(state.read_text())
            self.assertEqual([x['path'] for x in recorded['observations']], ['public', 'caddy-origin', 'sub-store'])
            self.assertEqual({x['batch'] for x in recorded['observations']}, {recorded['batch']})
            self.assertTrue(recorded['profile_consistent'])
            self.assertNotIn('private-token', state.read_text())

            with patch.object(subscription_health, 'measure', side_effect=lambda c, path, batch: {
                    'passed': True, 'profile_sha256': path, 'batch': batch}):
                self.assertEqual(subscription_health.main(config, state, force=True), 1)
            self.assertFalse(json.loads(state.read_text())['profile_consistent'])

    def test_timeout_phase_and_loopback_credential_validation(self):
        for status, detail, stage in ((6, '0 0 0 0 5', 'dns'),
                                      (28, '0 0 0 0 5', 'dns_or_connect'),
                                      (28, '.1 0 0 0 5', 'connect'),
                                      (28, '.1 .2 .3 0 12', 'first_byte')):
            response = subprocess.CompletedProcess([], status, ('\n000 0 ' + detail).encode())
            with patch.object(subscription_health.subprocess, 'run', return_value=response):
                self.assertEqual(subscription_health.measure(self.config, 'public')['stage'], stage)
        for url in ('http://example.com:3001/private/api/file/clash',
                    'http://127.0.0.1:3001/private/api/subs',
                    'http://127.0.0.1:3001/private/api/file/clash?fake=1'):
            with self.assertRaises(ValueError):
                subscription_health.backend_url(url)

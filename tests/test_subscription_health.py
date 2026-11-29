import json
from pathlib import Path
import subprocess
import sys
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

import contextlib
import copy
import io
import json
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import external_host
import fleet
import fleetctl
import servers


ROOT = Path(__file__).resolve().parents[1]


class ExternalHostsTest(unittest.TestCase):
    def setUp(self):
        self.config = json.loads((ROOT / 'templates/servers.example.json').read_text())
        self.config['subscription']['protected_sources'] = {'external-example': 'a' * 64}
        self.host = {
            'hostname': 'extra-vm',
            'source': 'external-example',
            'services': ['proxy.service', 'tunnel.service'],
            'ssh': {
                'host': '192.0.2.80', 'port': 22, 'user': 'operator',
                'identity_file': '/keys/example', 'known_hosts': '/keys/known',
                'jump_server': self.config['servers'][0]['id'],
            },
        }

    def test_inventory_and_publisher_preserve_existing_source(self):
        candidate = {**self.config, 'external_hosts': {'extra': self.host}}
        fleet.validate(candidate)
        self.assertNotIn('extra', fleet.servers(candidate))
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(fleet, 'STATE', Path(directory)), \
                patch.object(servers, 'STATE', Path(directory)), contextlib.redirect_stdout(io.StringIO()):
            original = servers.generate(self.config)
            result = servers.generate(candidate)
        self.assertEqual(result, original)
        aggregate = next(item for item in result['collections'] if item['name'] == 'all')
        self.assertEqual(aggregate['subscriptions'].count('external-example'), 1)

    def test_inventory_requires_existing_source_and_valid_jump(self):
        for field, value in (('source', 'unknown'), ('hostname', '; shell'), ('services', ['--help'])):
            with self.subTest(field=field), self.assertRaises(ValueError):
                fleet.validate({**self.config, 'external_hosts': {'extra': {**self.host, field: value}}})
        invalid = copy.deepcopy(self.host)
        invalid['ssh']['jump_server'] = 'extra'
        with self.assertRaises(ValueError):
            fleet.validate({**self.config, 'external_hosts': {'extra': invalid}})
        with self.assertRaises(ValueError):
            fleet.validate({**self.config, 'external_hosts': {self.config['servers'][0]['id']: self.host}})

    def test_external_ssh_keeps_host_pins_and_uses_configured_jump(self):
        config = {**self.config, 'external_hosts': {'extra': self.host}}
        args = fleet.ssh_args('extra', config)
        self.assertEqual(args[-1], 'operator@192.0.2.80')
        self.assertIn('UserKnownHostsFile=/keys/known', args)
        self.assertIn('StrictHostKeyChecking=yes', args)
        self.assertIn('-C', args)
        self.assertIn('ServerAliveInterval=8', args)
        proxy = shlex.split(next(arg.split('=', 1)[1] for arg in args if arg.startswith('ProxyCommand=')))
        self.assertEqual(proxy[2], 'none')
        self.assertIn('StrictHostKeyChecking=yes', proxy)
        self.assertEqual(proxy[-3:-1], ['-W', '%h:%p'])

    def test_inspect_uses_external_agent_and_rejects_native_mutations(self):
        config = {**self.config, 'external_hosts': {'extra': self.host}}
        reply = subprocess.CompletedProcess([], 0, '{"services_active":true}', '')
        with patch.object(fleetctl.subprocess, 'run', return_value=reply) as run:
            self.assertTrue(fleetctl.remote(config, 'extra', 'inspect')['services_active'])
            self.assertEqual(run.call_args.args[0][-1], 'sudo -n /usr/bin/python3 -B /opt/argosbx-fleet/current/external_host.py')
            self.assertEqual(json.loads(run.call_args.kwargs['input']),
                             {'hostname': self.host['hostname'], 'services': self.host['services']})
            with self.assertRaises(ValueError):
                fleetctl.remote(config, 'extra', 'apply', allow_restart=True)
            self.assertEqual(run.call_count, 1)
        with patch.object(sys, 'argv', ['fleetctl.py', 'inspect', '--server', 'extra']), \
                patch.object(fleetctl, 'read', return_value=config), \
                patch.object(fleetctl, 'remote', return_value={'services_active': False}), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(fleetctl.main(), 2)

    def test_agent_reports_failed_unit_and_checks_hostname_first(self):
        status = ('Id=proxy.service\nLoadState=loaded\nActiveState=active\nSubState=running\nMainPID=12\n\n'
                  'Id=tunnel.service\nLoadState=loaded\nActiveState=failed\nSubState=failed\nMainPID=0\n')
        with patch.object(external_host.socket, 'gethostname', return_value='extra-vm'), \
                patch.object(external_host.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, status, '')) as run:
            health = external_host.inspect('extra-vm', self.host['services'])
            self.assertFalse(health['services_active'])
            self.assertEqual(health['services']['proxy.service']['MainPID'], '12')
            with self.assertRaisesRegex(ValueError, '主机名'):
                external_host.inspect('wrong-vm', self.host['services'])
            self.assertEqual(run.call_count, 1)

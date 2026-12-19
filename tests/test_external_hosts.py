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
import lease
import servers


ROOT = Path(__file__).resolve().parents[1]


class ExternalHostsTest(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.enterContext(patch.object(fleet, 'WORKSPACE', Path(workspace.name)))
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

    def inspection_config(self):
        config = fleet.Inventory(copy.deepcopy(self.config))
        config.workspace = fleet.WORKSPACE / 'private inventory'
        config['servers'][0]['ssh']['known_hosts'] = 'primary.known'
        spare = copy.deepcopy(config['servers'][0])
        spare.update(id='alt', name='ALT', ipv4='192.0.2.20', ipv6=None,
                     domains={'ipv4': 'alt.example.net', 'ipv6': None, 'cf': None})
        spare['subscription']['name'] = 'argo-alt'
        spare['ssh'].update(host=spare['ipv4'], known_hosts='jump.known', identity_file='jump.key')
        config['servers'].append(spare)
        host = copy.deepcopy(self.host)
        host['ssh'].update(inspection_jump_server='alt', known_hosts='target.known', identity_file='target.key')
        config['external_hosts'] = {'extra': host}
        return fleet.validate(config)

    def test_optional_inspection_jump_is_distinct_active_and_native(self):
        for jump in ('jp', 'extra', 'unknown', None, '', ['alt']):
            cfg = self.inspection_config()
            cfg['external_hosts']['extra']['ssh']['inspection_jump_server'] = jump
            with self.subTest(jump=jump), self.assertRaisesRegex(ValueError, '巡检跳板'):
                fleet.validate(cfg)
        cfg = self.inspection_config()
        cfg['servers'][-1]['status'] = 'pending'
        with self.assertRaisesRegex(ValueError, '巡检跳板'):
            fleet.validate(cfg)
        cfg = self.inspection_config()
        cfg['servers'][0]['ssh']['inspection_jump_server'] = 'alt'
        with self.assertRaisesRegex(ValueError, '巡检跳板'):
            fleet.validate(cfg)

    def test_optional_route_keeps_host_pins_workspace_and_normal_deployment_path(self):
        cfg = self.inspection_config()
        before = copy.deepcopy(cfg)
        routes = list(lease.ssh_candidates(cfg, 'extra', inspection=True))
        self.assertEqual(len(routes), 2)
        primary, backup = routes
        self.assertEqual(list(lease.ssh_candidates(cfg, 'extra')), [primary])
        self.assertEqual(lease.reachable_ssh_args(cfg, 'extra'), primary)
        self.assertEqual(fleet.ssh_args('extra', cfg), primary)
        self.assertEqual(cfg, before)
        self.assertNotEqual(primary, backup)
        for args, expected, pin in zip(routes, ('root@192.0.2.10', 'root@192.0.2.20'), ('primary.known', 'jump.known')):
            self.assertEqual(args[2], 'none')
            self.assertEqual(args[-1], 'operator@192.0.2.80')
            self.assertEqual(sum(arg.startswith('ProxyCommand=') for arg in args), 1)
            self.assertIn('ForwardAgent=no', args)
            self.assertIn('StrictHostKeyChecking=yes', args)
            target_known = next(arg.partition('=')[2] for arg in args if arg.startswith('UserKnownHostsFile='))
            self.assertEqual(shlex.split(target_known), [str(cfg.workspace / 'target.known')])
            hop = shlex.split(next(arg.partition('=')[2] for arg in args if arg.startswith('ProxyCommand=')))
            self.assertEqual(hop[2], 'none')
            self.assertIn('StrictHostKeyChecking=yes', hop)
            self.assertEqual(hop[-3:], ['-W', '%h:%p', expected])
            jump_known = next(arg.partition('=')[2] for arg in hop if arg.startswith('UserKnownHostsFile='))
            self.assertEqual(shlex.split(jump_known), [str(cfg.workspace / pin)])
        del cfg['external_hosts']['extra']['ssh']['inspection_jump_server']
        self.assertEqual(list(lease.ssh_candidates(cfg, 'extra', inspection=True)), [primary])

    def test_transport_retry_is_limited_to_inspect_on_both_external_agent_types(self):
        failed = subprocess.CompletedProcess([], 255, '', 'connection timed out')
        success = subprocess.CompletedProcess([], 0, '{"services_active":true}', '')
        cfg = self.inspection_config()
        for attached in (False, True):
            if attached:
                cfg['external_hosts']['extra']['protocols'] = {}
            for fault in (failed, subprocess.TimeoutExpired('ssh', 35)):
                with self.subTest(attached=attached, fault=type(fault)), \
                        patch.object(fleetctl.subprocess, 'run', side_effect=[fault, success]) as run:
                    self.assertTrue(fleetctl.remote(cfg, 'extra', 'inspect')['services_active'])
                    self.assertEqual(run.call_count, 2)
                    first, second = run.call_args_list
                    self.assertIn('root@192.0.2.10', ' '.join(first.args[0]))
                    self.assertIn('root@192.0.2.20', ' '.join(second.args[0]))
                    self.assertEqual(first.args[0][-1], second.args[0][-1])
                    self.assertEqual(first.kwargs['input'], second.kwargs['input'])
        for action in ('plan', 'planned', 'apply', 'commit', 'recover'):
            with self.subTest(action=action), patch.object(fleetctl.subprocess, 'run', return_value=failed) as run:
                with self.assertRaises(RuntimeError):
                    fleetctl.remote(cfg, 'extra', action, {})
                self.assertEqual(run.call_count, 1)
                self.assertNotIn('root@192.0.2.20', ' '.join(run.call_args.args[0]))

    def test_agent_errors_and_identity_failures_do_not_try_another_route(self):
        cfg = self.inspection_config()
        for code, text in ((1, 'failed agent'), (255, 'Host key verification failed.'),
                           (255, 'Permission denied (publickey).')):
            failure = subprocess.CompletedProcess([], code, '', text)
            with self.subTest(text=text), patch.object(fleetctl.subprocess, 'run', return_value=failure) as run:
                with self.assertRaises(RuntimeError):
                    fleetctl.remote(cfg, 'extra', 'inspect')
                self.assertEqual(run.call_count, 1)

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

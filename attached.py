"""Adopt existing listeners into the native agent without replacing services."""
import argparse
import json
import os
from pathlib import Path
import sys
import time
from source_proof import content_digest

import yaml

import agent
from external_host import inspect as service_status
from protocols import adopt, classify, export, inbound_protocol, validate_settings
from storage import lock, save


HOME = Path('/etc/argosbx-fleet/attached')
COMMANDS = ('adopt', 'inspect', 'plan', 'planned', 'apply', 'commit', 'recover')


def checked_engines(index, health):
    if not isinstance(index, dict) or not index or len(set(index.values())) != len(index):
        raise ValueError('每个原生配置需要唯一的 systemd 服务')
    result = {}
    for filename, unit in index.items():
        path = Path(filename)
        details = health['services'].get(unit, {})
        pid = int(details.get('MainPID') or 0)
        if details.get('ActiveState') != 'active' or pid <= 0 or not path.is_file() or path.resolve() != path:
            raise ValueError('入站必须绑定已运行服务及其真实配置文件')
        proc = Path('/proc') / str(pid)
        args = [os.fsdecode(arg) for arg in (proc/'cmdline').read_bytes().split(b'\0') if arg]
        binary = (proc/'exe').resolve(strict=True)
        direct = [Path(args[i+1]) for i, arg in enumerate(args[:-1]) if arg in ('-c', '-config', '--config')]
        dirs = [Path(args[i+1]) for i, arg in enumerate(args[:-1]) if arg in ('-C', '-confdir', '--config-directory')]
        if dirs and (len(dirs) != 1 or sorted(dirs[0].glob('*.json')) != [path]):
            raise ValueError('配置目录包含多个文件，须先明确生效配置')
        if not ((direct == [path] and not dirs) or (not direct and dirs == [path.parent])):
            raise ValueError('登记配置与服务启动参数不符')
        if binary.name not in ('sing-box', 'xray'):
            raise ValueError('入站服务不是已支持的内核')
        result[str(path)] = {'service': unit, 'core': binary.name, 'binary': str(binary)}
    return result


def bindings(values, nodes):
    candidates = [(path, n) for path, document in values.items() for n in document['inbounds']
                  if inbound_protocol(n)]
    mapping = {}
    for node in nodes:
        kind = classify(node)
        found = [(path, n) for path, n in candidates if inbound_protocol(n) == kind
                 and (kind in ('cf', 'xhttp') or n.get('listen_port', n.get('port')) == node['port'])]
        if len(found) != 1:
            raise ValueError('公开节点必须唯一匹配已经运行的入站')
        path, inbound = found[0]
        candidates.remove(found[0])
        ident = kind if kind not in mapping else kind+'-'+str(node['port'])
        if ident in mapping:
            raise ValueError('入站登记标识冲突')
        mapping[ident] = {'name': node['name'], 'path': path, 'tag': inbound['tag']}
    if candidates or not mapping:
        raise ValueError('公开节点和现有入站集合不一致')
    return mapping


def verify_identity(original, derived):
    fields = {'port', 'uuid', 'password', 'servername', 'sni', 'obfs', 'obfs-password', 'reality-opts'}
    if any(original.get(key) != derived.get(key) for key in fields):
        raise ValueError('现有客户端认证或公网引用与已运行配置不符')
    for field, keys in (('ws-opts', ('path',)), ('xhttp-opts', ('path', 'mode', 'host')),
                        ('plugin-opts', ('host', 'password', 'version'))):
        left, right = original.get(field, {}), derived.get(field, {})
        if any(left.get(key) != right.get(key) for key in keys):
            raise ValueError('现有客户端传输参数与已运行配置不符')


def register(hostname, health, parameters):
    if agent.STATE.exists() or agent.JOURNAL.exists():
        raise ValueError('现有登记或事务不能覆盖')
    if not health['services_active']:
        raise ValueError('全部登记服务须处于运行状态')
    native = checked_engines(parameters['engines'], health)
    raw = {path: Path(path).read_text() for path in native}
    values = {path: json.loads(body) for path, body in raw.items()}
    nodes = parameters['nodes']
    if not isinstance(nodes, list) or any(not isinstance(n, dict) or not n.get('name') for n in nodes):
        raise ValueError('订阅源缺少有效节点')
    mapping = bindings(values, nodes)
    state = adopt(values, nodes, {path: engine['service'] for path, engine in native.items()}, mapping)
    state.update(server_id=parameters['server_id'], hostname=hostname, engines=native,
                 native_sha256={path: agent.sha(body) for path, body in raw.items()}, baseline_exports={})
    validate_settings(state['protocols'], complete=True)
    baseline = export(values, state)['proxies']
    for original, derived in zip(nodes, baseline, strict=True):
        verify_identity(original, derived)
    state['baseline_exports'] = dict(zip(state['templates'], baseline, strict=True))
    if export(values, state) != {'proxies': nodes}:
        raise ValueError('接管默认值不能无损还原现有订阅')
    agent.validate_native(state, values)
    if any(not cert['usable'] for cert in agent.certificate_health(state).values()):
        raise ValueError('接管时 TLS 证书校验未通过')
    if any(Path(path).read_text() != body for path, body in raw.items()):
        raise ValueError('登记过程中发现原生配置变化')
    save(agent.TARGET, {'proxies': nodes})
    save(agent.STATE, state)
    return {'adopted': True, 'protocols': state['protocols'], 'certificates': state['certificates'],
            'services_restarted': []}


def inspect_protocols(state, health):
    matches = all(agent.sha(Path(path).read_text()) == expected for path, expected in state['native_sha256'].items())
    current = yaml.safe_load(agent.TARGET.read_text())
    consistent = matches and current == export(agent.configs(state), state)
    return {**health, 'server_id': state['server_id'], 'protocols': state['protocols'],
            'certificates': state['certificates'], 'native_sha256': state['native_sha256'],
            'native_configuration_matches': matches, 'certificate_health': agent.certificate_health(state),
            'source_matches': consistent,
            'export_proof': {'sha256': content_digest(current), 'regenerated_at': int(time.time())} if consistent else None,
            'unfinished_transactions': [agent.JOURNAL.name] if agent.JOURNAL.exists() else []}


def run(command, payload, allow_restart):
    hostname = payload['hostname']
    health = service_status(hostname, payload['services'])
    agent.HOME = HOME
    agent.STATE, agent.PLAN, agent.JOURNAL = (HOME/name for name in ('server.json', 'plan.json', 'apply-journal.json'))
    agent.TARGET = HOME/'source.yaml'
    parameters = payload.get('parameters') or {}
    with lock(HOME/'agent.lock'):
        if command == 'adopt':
            return register(hostname, health, parameters)
        state = agent.load()
        if state['hostname'] != hostname or not {engine['service'] for engine in state['engines'].values()} <= set(payload['services']):
            raise ValueError('主机或服务登记不一致')
        if command == 'inspect':
            return inspect_protocols(state, health)
        if command in ('plan','apply'):
            bindings = {path: engine['service'] for path,engine in state['engines'].items()}
            if checked_engines(bindings,health)!=state['engines']:
                raise ValueError('原生服务、内核或配置映射已变化')
        if command == 'plan':
            return agent.plan(parameters)
        if command == 'planned':
            result = agent.planned()
            raw = agent.PLAN.read_text()
            return {**result, 'plan_id': agent.sha(raw), 'source_before': yaml.safe_load(agent.TARGET.read_text())['proxies'],
                    'source_after': agent.planned_source(json.loads(raw))['proxies']}
        if command == 'apply':
            if agent.sha(agent.PLAN.read_text()) != parameters['plan_id']:
                raise ValueError('事务计划已更新，请重新核对')
            return agent.apply(allow_restart, defer_commit=parameters['defer_commit'])
        if command == 'commit':
            return agent.commit() if agent.JOURNAL.exists() else {'committed': False}
        return agent.restore(allow_restart)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('command', choices=COMMANDS)
    parser.add_argument('--allow-restart', action='store_true')
    args = parser.parse_args()
    try:
        print(json.dumps(run(args.command, json.load(sys.stdin), args.allow_restart), ensure_ascii=False))
    except Exception as error:
        # Core check output can contain private paths or credentials.
        print(str(error) if isinstance(error, (ValueError, RuntimeError)) else type(error).__name__, file=sys.stderr)
        sys.exit(1)

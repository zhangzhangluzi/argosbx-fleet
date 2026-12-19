"""Validated private inventory shared by SSH, DNS and subscription generation."""
import ipaddress
import json
import os
import re
import shlex
from pathlib import Path
from urllib.parse import urlsplit

WORKSPACE = Path(os.environ.get('ARGOSBX_WORKSPACE', Path.cwd())).resolve()
STATE = Path(os.environ.get('ARGOSBX_STATE', Path.home()/'.local/state/argosbx-fleet'))
DEFAULT = Path(os.environ.get('ARGOSBX_SERVERS_FILE', Path.home()/'.config/argosbx-fleet/servers.json'))


class Inventory(dict):
    """Dict-compatible configuration with its non-serialized path context."""


def read(path=None):
    path = Path(path or os.environ.get('ARGOSBX_SERVERS_FILE', DEFAULT)).expanduser().resolve()
    if path.stat().st_mode & 0o077:
        raise ValueError('服务器配置含私有链接，文件权限必须为 0600')
    data=Inventory(validate(json.loads(path.read_text())))
    data.workspace=(path.parent.parent if 'ARGOSBX_WORKSPACE' not in os.environ and path.parent.name=='.vpn-deploy'
                    else WORKSPACE)
    return data


def validate(data):
    if data.get('schema') not in (1,2,3) or not isinstance(data.get('servers'), list) or not data['servers']:
        raise ValueError('需要 schema=1/2/3 和非空 servers')
    def check(value, pattern, label):
        if not isinstance(value, str) or not re.fullmatch(pattern, value):
            raise ValueError('无效字段：' + label)
    def url(value, label):
        p = urlsplit(value)
        if p.scheme != 'https' or not p.hostname or p.username or p.password or p.fragment:
            raise ValueError(label + ' 必须为不含用户名密码的 HTTPS 地址')
        if any(c.isspace() for c in value):
            raise ValueError(label + ' 不能包含空白')
    def domain(value):
        check(value, r'(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}', '域名')
    def validate_ssh(ssh):
        ipaddress.ip_address(ssh['host'])
        check(ssh['user'], r'[a-z_][a-z0-9_-]{0,31}', 'SSH user')
        if type(ssh['port']) is not int or not 1 <= ssh['port'] <= 65535: raise ValueError('SSH port 无效')
        for field in ('known_hosts', 'identity_file'):
            value = ssh.get(field)
            if value is not None and (not isinstance(value, str) or not value or '\n' in value):
                raise ValueError('SSH 文件路径无效')
        if not ssh.get('known_hosts'): raise ValueError('必须指定可信 known_hosts')
    ids, names, sources, domains, regions = set(), set(), set(), set(), {}
    for s in data['servers']:
        if s.get('status','active') not in ('active','pending'):raise ValueError('服务器 status 仅支持 active / pending')
        check(s['id'], r'[a-z][a-z0-9_-]{0,31}', 'id')
        check(s['name'], r'[A-Z][A-Z0-9]{0,31}', 'name')
        check(s['country'], r'[A-Z]{2}', 'country')
        check(s['country_name'], r'[^,=\[\]#;\r\n]{1,40}', 'country_name')
        for value, seen in [(s['id'], ids), (s['name'], names), (s['subscription']['name'], sources)]:
            if value in seen: raise ValueError('服务器 id、节点前缀或订阅源名称重复')
            seen.add(value)
        if s['country'] in regions and regions[s['country']] != s['country_name']:
            raise ValueError('同一国家的显示名称必须一致')
        if s['country_name'] in regions.values() and regions.get(s['country']) != s['country_name']:
            raise ValueError('不同国家不能使用相同显示名称')
        regions[s['country']] = s['country_name']
        for family in ('ipv4', 'ipv6'):
            value, host = s[family], s['domains'][family]
            if bool(value) != bool(host): raise ValueError(f'{family} 地址和域名必须同时设置或同时为 null')
            if value:
                ip = ipaddress.ip_address(value)
                if ip.version != (4 if family == 'ipv4' else 6): raise ValueError('IP 地址族不符')
                domain(host)
                if host in domains: raise ValueError('入口域名重复')
                domains.add(host)
        if not s['ipv4'] and not s['ipv6']: raise ValueError('至少需要一种 IP 地址')
        if s['domains']['cf']:
            domain(s['domains']['cf'])
            if s['domains']['cf'] in domains: raise ValueError('CF 域名重复')
            domains.add(s['domains']['cf'])
        validate_ssh(s['ssh'])
        if 'inspection_jump_server' in s['ssh']:
            raise ValueError('备用巡检跳板仅支持外部主机')
        check(s['subscription']['name'], r'[a-zA-Z0-9_-]{1,64}', 'subscription.name')
        url(s['subscription']['url'], 'subscription.url')
        if 'cache_key' in s['subscription']:
            check(s['subscription']['cache_key'], r'[a-zA-Z0-9_-]{1,64}', 'subscription.cache_key')
        if type(s['salamander_ipv6']) is not bool: raise ValueError('salamander_ipv6 必须为布尔值')
        if 'onboarding' in s:
            onboarding=s['onboarding']
            if set(onboarding)!={'zone','certificate_host'}:raise ValueError('onboarding 需要 zone 和 certificate_host')
            domain(onboarding['zone']);domain(onboarding['certificate_host'])
            if not onboarding['certificate_host'].endswith('.'+onboarding['zone']):raise ValueError('证书域名不在所选 zone 下')
    for key in ('backend_url', 'public_url'):
        url(data['subscription'][key], key)
    protected = data['subscription'].get('protected_sources', {})
    if not isinstance(protected, dict):
        raise ValueError('subscription.protected_sources 需要源名称和对象摘要')
    for name, sha256 in protected.items():
        check(name, r'[a-zA-Z0-9_-]{1,64}', 'subscription.protected_sources name')
        check(sha256, r'[0-9a-f]{64}', 'subscription.protected_sources SHA256')
    if sources.intersection(protected):
        raise ValueError('受保护订阅源不能同时由服务器清单生成')
    protected_countries = data['subscription'].get('protected_countries', {})
    if not isinstance(protected_countries, dict):
        raise ValueError('受保护国家集合须按国家代码登记')
    declared_sources, declared_prefixes = set(), set(names)
    country_labels = dict(regions)
    for code, country in protected_countries.items():
        check(code, r'[A-Z]{2}', 'protected_countries country')
        if not isinstance(country, dict) or set(country) != {'label', 'sources', 'node_prefixes'}:
            raise ValueError('受保护国家集合需要显示名称、来源和节点前缀')
        label, members, prefixes = (country[k] for k in ('label', 'sources', 'node_prefixes'))
        check(label, r'[^,=\[\]#;\r\n]{1,40}', 'protected_countries label')
        if (code in country_labels and country_labels[code] != label
                or any(other != code and value == label for other, value in country_labels.items())):
            raise ValueError('受保护国家的显示名称与清单冲突')
        country_labels[code] = label
        for values, existing, pattern in ((members, declared_sources, r'[a-zA-Z0-9_-]{1,64}'),
                                          (prefixes, declared_prefixes, r'[a-zA-Z][a-zA-Z0-9]{0,31}')):
            if not isinstance(values, list) or not values:
                raise ValueError('受保护国家的来源和节点前缀需要非空列表')
            for value in values:
                check(value, pattern, 'protected_countries member')
                if value in existing:
                    raise ValueError('受保护国家的来源或前缀重复')
                existing.add(value)
        if not set(members) <= protected.keys():
            raise ValueError('国家集合只能引用已登记的受保护订阅源')
    external_hosts = data.get('external_hosts', {})
    if not isinstance(external_hosts, dict):
        raise ValueError('external_hosts 必须按主机 ID 登记')
    if external_hosts:
        from external_host import validate_target
        from protocols import validate_settings
        active_ids = {s['id'] for s in data['servers'] if s.get('status','active') == 'active'}
        managed_sources=set()
        for ident, host in external_hosts.items():
            check(ident, r'[a-z][a-z0-9_-]{0,31}', 'external_hosts id')
            if ident in ids or ident == 'all':
                raise ValueError('外部主机 ID 与原生清单或保留名称冲突')
            base={'hostname','source','services','ssh'}
            if not isinstance(host, dict) or set(host) not in (base,base|{'protocols','certificates'}):
                raise ValueError('外部主机需要 hostname、source、services 和 ssh')
            validate_target(host['hostname'], host['services'])
            if not isinstance(host['source'], str) or host['source'] not in protected:
                raise ValueError('外部主机必须关联已保护的在线订阅源')
            if host['source'] in managed_sources:raise ValueError('外部主机须各自关联独立订阅源')
            managed_sources.add(host['source'])
            if 'protocols' in host:
                validate_settings(host['protocols'],complete=True)
                certificates=host['certificates']
                if not isinstance(certificates,dict) or not any(p['enabled'] for p in host['protocols'].values()):
                    raise ValueError('接管主机需要证书映射和至少一个启用入站')
                for ref,pair in certificates.items():
                    check(ref,r'[a-zA-Z0-9_-]{1,64}','证书引用')
                    if (not isinstance(pair,dict) or set(pair)!={'certificate_file','key_file'}
                            or any(not isinstance(path,str) or not path.startswith('/') or '\n' in path for path in pair.values())):
                        raise ValueError('接管主机的证书文件须为绝对路径')
                if any(p.get('certificate') not in certificates for p in host['protocols'].values() if 'certificate' in p):
                    raise ValueError('接管主机的入站缺少证书引用')
            ssh = host['ssh']
            required = {'host','port','user','identity_file','known_hosts'}
            optional = {'jump_server', 'inspection_jump_server'}
            if not isinstance(ssh, dict) or not required <= ssh.keys() or ssh.keys() - required - optional:
                raise ValueError('外部主机的 SSH 字段无效')
            validate_ssh(ssh)
            if not ssh['identity_file'] or not isinstance(ssh['host'], str):
                raise ValueError('外部主机需要专用 SSH 身份文件及 IP 地址')
            if 'jump_server' in ssh and (not isinstance(ssh['jump_server'], str) or ssh['jump_server'] not in active_ids):
                raise ValueError('外部主机 SSH 跳板必须是已启用的原生服务器')
            if 'inspection_jump_server' in ssh:
                fallback = ssh['inspection_jump_server']
                if not isinstance(fallback, str) or fallback not in active_ids or fallback == ssh.get('jump_server'):
                    raise ValueError('备用巡检跳板必须是另一台已启用的原生服务器')
    if 'external_aggregate' in data['subscription']:
        from unified_external import validate as validate_external
        external=validate_external(data['subscription']['external_aggregate'])
        if (sources | protected.keys()).intersection(external['sources']):
            raise ValueError('外部订阅源与自建服务器订阅源重名')
    backend_relay=data['subscription'].get('backend_relay')
    if backend_relay is not None:
        if (not isinstance(backend_relay,dict) or not {'port'}<=set(backend_relay) or set(backend_relay)-{'port','jump_server'}
                or type(backend_relay['port']) is not int or not 1<=backend_relay['port']<=65535
                or urlsplit(data['subscription']['backend_url']).query):
            raise ValueError('订阅管理 SSH 中继配置无效')
        coordinator=data.get('coordinator')
        if not isinstance(coordinator,str) or not any(s['id']==coordinator and s.get('status','active')=='active' for s in data['servers']):
            raise ValueError('订阅管理 SSH 中继需要已启用的协调服务器')
        jump=backend_relay.get('jump_server')
        if jump is not None and (not isinstance(jump,str) or jump==coordinator or not any(s['id']==jump and s.get('status','active')=='active' for s in data['servers'])):
            raise ValueError('订阅管理 SSH 跳板必须是另一台已启用服务器')
    for key in ('ad_rules_snapshot', 'geo_rules_snapshot'):
        if key in data['subscription']:
            check(data['subscription'][key], r'[^\r\n]+', 'subscription.' + key)
    cache_keys = [s['subscription']['cache_key'] for s in data['servers'] if 'cache_key' in s['subscription']]
    if len(cache_keys) != len(set(cache_keys)):
        raise ValueError('各订阅源需要独立缓存键')
    if not isinstance(data['purpose_order'], list) or len(set(data['purpose_order'])) != len(data['purpose_order']):
        raise ValueError('purpose_order 必须为不重复的国家代码列表')
    if set(data['purpose_order']) != set(regions): raise ValueError('purpose_order 必须包含所有国家且只包含已有国家')
    relay=data.get('cloudflare',{}).get('management_server')
    if relay is not None:
        selected=next((s for s in data['servers'] if s['id']==relay),None)
        if not isinstance(relay,str) or not selected or selected.get('status','active')!='active' or not selected.get('ipv4'):
            raise ValueError('cloudflare.management_server 必须引用已启用且有 IPv4 的服务器')
    interval=data.get('health',{}).get('interval',1800)
    if type(interval) is not int or interval not in (900,1800): raise ValueError('health.interval 只支持 900 或 1800 秒')
    tolerance=data.get('health',{}).get('tolerance',100)
    if type(tolerance) is not int or not 0<=tolerance<=300:raise ValueError('health.tolerance 需为 0 到 300 毫秒')
    tailnet = data.get('tailscale')
    if tailnet is not None:
        if not isinstance(tailnet, dict) or set(tailnet) != {'magic_dns_suffix'}:
            raise ValueError('tailscale 仅接受 magic_dns_suffix；未使用时省略 tailscale')
        check(tailnet['magic_dns_suffix'], r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.ts\.net', 'Tailscale MagicDNS 域名')
    from protocols import validate_settings,protocol_type,families
    for server in data['servers']:
        protocols=server.get('protocols',{})
        validate_settings(protocols,complete=data['schema']>=2)
        ingress=server.get('ipv6_hy2_ingress')
        if ingress is not None:
            if (not isinstance(ingress,dict) or set(ingress)!={'port','target_port'} or not server.get('ipv6')
                    or any(type(ingress[k]) is not int or not 1<=ingress[k]<=65535 for k in ('port','target_port'))
                    or ingress['port']==ingress['target_port']):raise ValueError('IPv6 HY2 入口配置无效')
            hy2=protocols.get('hy2',{})
            if hy2.get('enabled') is not True or hy2.get('port')!=ingress['target_port'] or 'ipv6' not in families('hy2',hy2,server):
                raise ValueError('IPv6 HY2 转发目标与已登记服务不一致')
            for ident,p in protocols.items():
                if p.get('enabled') and protocol_type(ident,p) in ('hy2','salamander') and p.get('port')==ingress['port'] and 'ipv6' in families(ident,p,server):
                    raise ValueError('IPv6 HY2 入口与原生 UDP 监听冲突')
        if data['schema']>=2 and (not protocols or not any(p['enabled'] for p in protocols.values())):
            raise ValueError('每台已登记服务器至少保留一个启用协议；移除整机请从汇总配置中移除')
        certs=server.get('certificates',{})
        for p in protocols.values():
            if 'certificate' in p:
                cert=certs.get(p['certificate'],{})
                if set(cert)!={'certificate_file','key_file'} or any(not isinstance(v,str) or not v.startswith('/') or '\n' in v for v in cert.values()):
                    raise ValueError('证书引用缺失或路径不是绝对路径')
    return data


def servers(data=None):
    return {s['id']: s for s in (data or read())['servers']}


def active_config(data):
    import copy
    result=copy.deepcopy(data)
    result['servers']=[s for s in result['servers'] if s.get('status','active')=='active']
    countries={s['country'] for s in result['servers']}
    result['purpose_order']=[c for c in result.get('purpose_order',[]) if c in countries]
    if not result['servers']:raise ValueError('没有已验收启用的服务器')
    return result

def host_map(data=None):
    return {s['domains'][f]: s[f] for s in active_config(data or read())['servers'] for f in ('ipv4', 'ipv6') if s[f]}


def region_spec(server):
    return {'country': server['country'], 'name': server['name'],
            'IPv4': server['domains']['ipv4'], 'IPv6': server['domains']['ipv6'],
            'cf': server['domains']['cf'], 'salamanderIPv6': server['salamander_ipv6'],
            'ipv6Hy2Ingress':server.get('ipv6_hy2_ingress'),'protocols':server.get('protocols',{})}


def resolve_path(value, data=None):
    path = Path(value).expanduser()
    return path if path.is_absolute() else getattr(data,'workspace',WORKSPACE) / path


def ssh_args(server_id, data=None):
    data = data or read()
    external = data.get('external_hosts', {}).get(server_id)
    s = (external if external is not None else servers(data)[server_id])['ssh']
    args = ['ssh', '-S', 'none', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=8',
            '-o', 'StrictHostKeyChecking=yes', '-o', 'UserKnownHostsFile=' + shlex.quote(str(resolve_path(s['known_hosts'],data))),
            '-p', str(s['port'])]
    # A multiplexed master ignores a changed destination. Reuse it only when
    # its separately recorded connection identity still matches the inventory.
    sessions = getattr(data,'workspace',WORKSPACE) / '.vpn-deploy/ssh-sessions.json'
    saved = json.loads(sessions.read_text()).get(server_id, {}) if external is None and sessions.exists() else {}
    if all(saved.get(k) == s[k] for k in ('host', 'port', 'user')) and saved.get('socket'):
        args[2] = str(resolve_path(saved['socket'],data))
    if s.get('identity_file'): args += ['-i', str(resolve_path(s['identity_file'],data)), '-o', 'IdentitiesOnly=yes']
    if external is not None:
        args += ['-C', '-o', 'ServerAliveInterval=8', '-o', 'ServerAliveCountMax=3',
                 '-o', 'ForwardAgent=no', '-o', 'UpdateHostKeys=no']
        if s.get('jump_server'):
            hop = ssh_args(s['jump_server'], data)
            hop[2] = 'none'
            proxy = shlex.join(hop[:-1] + ['-W', '%h:%p', hop[-1]])
            args += ['-o', 'ProxyCommand=' + proxy]
    return args + [s['user'] + '@' + s['host']]

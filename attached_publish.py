"""Publish an adopted host's candidate to its existing Sub-Store source."""
import base64
import copy
import json
import secrets
import time
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit

import yaml

import backend_transport
import fleet
from lease import coordinator, ensure_owned
import publication
from servers import check_profile, digest, get, read_public, request
import stash_refresh
from storage import lock, save


def parsed_source(config, name):
    raw = request(config, '/download/'+name+'?target=ClashMeta&noCache=true', raw=True)
    return yaml.safe_load(raw)['proxies']


def confirm_source(config, source, nodes):
    live = get(config, 'sub', source)
    if (not live or live.get('source') != 'local' or not live.get('enabled')
            or live.get('process') or digest(live) != config['subscription']['protected_sources'][source]):
        raise ValueError('受保护的本地订阅源已改变，请先核对')
    if parsed_source(config, source) != nodes:
        raise ValueError('接管入站与实际订阅源不一致')
    return live


def stage_source(config, path, journal, source, nodes):
    temporary = 'server-check-'+secrets.token_hex(8)
    journal['temporary'].append(['sub', temporary])
    save(path, journal)
    request(config, '/api/subs', {**source, 'name': temporary}, 'POST')
    if parsed_source(config, temporary) != nodes:
        raise ValueError('Sub-Store 无法无损导出候选入站')
    publication.cleanup(path, journal, config, request)


def uri_names(body):
    if '://' not in body:
        encoded = ''.join(body.split())
        body = base64.b64decode(encoded+'='*(-len(encoded)%4), altchars=b'-_', validate=True).decode()
    result = []
    for line in body.splitlines():
        if not line.strip():
            continue
        node = urlsplit(line)
        if node.fragment:
            result.append(unquote(node.fragment))
        elif node.scheme == 'vmess':
            value = line.removeprefix('vmess://')
            result.append(json.loads(base64.b64decode(value+'='*(-len(value)%4), altchars=b'-_'))['ps'])
        else:
            raise ValueError('Shadowrocket 节点缺少名称')
    return result


def assert_member(before, after, previous, desired):
    managed = {n['name'] for n in previous}
    expected = {n['name'] for n in desired}
    result = set(after)
    if len(result) != len(after) or result != ((set(before)-managed)|expected):
        raise ValueError('统一订阅节点与候选或原来源不一致')


def profiles(config):
    public = config['subscription']['public_url']
    request(config,'/download/collection/all?target=URI&noCache=true',raw=True)
    files = {}
    for label,url,ua in (('clash',public,'FlClash/0.8.99'),
                         ('stash',stash_refresh.update_url('stash',public),'Stash/3.6.0')):
        value = yaml.safe_load(read_public(url,ua,timeout=12))
        check_profile(value)
        files[label] = {n['name']:n for n in value['proxies']}
    parts = urlsplit(public)
    query = urlencode([(k,v) for k,v in parse_qsl(parts.query,keep_blank_values=True)
                       if k not in ('format','target','platform')])
    rocket_url = parts._replace(query=query).geturl()
    names = uri_names(read_public(rocket_url,'Shadowrocket/2.2.72',timeout=12))
    if len(names)!=len(set(names)):raise ValueError('Shadowrocket 统一订阅节点重名')
    files['shadowrocket'] = dict.fromkeys(names)
    return files


def verify_profile_settings(before, after, previous, desired):
    originals = {n['name']:n for n in previous}
    missing = object()
    for node in desired:
        name=node['name']
        if name not in after:raise ValueError('新版订阅缺少管理的入站')
        old=originals.get(name,{})
        # Formats may already adapt some options. Require propagation of fields
        # reproduced by the original export, without imposing new format rules.
        for field in old.keys()|node.keys():
            original=old.get(field,missing);candidate=node.get(field,missing)
            if (original!=candidate and before.get(name,{}).get(field,missing)==original
                    and after[name].get(field,missing)!=candidate):
                raise ValueError('原 FlClash 订阅尚未读到新的入站参数')


def cf_plan(config, ident, checked, path):
    import tunnels
    from domains import Cloudflare, stage
    old, new = checked['previous_protocols'], checked['protocols']
    if tunnels.routes({'protocols':old}) == tunnels.routes({'protocols':new}):
        return
    cf = Cloudflare.from_config(config)
    try:
        plan = tunnels.change_plan(cf, {'id':ident,'domains':{'cf':None},'protocols':new}, old)
        if plan:
            stage(cf, plan, path)
    finally:
        cf.close()


def validate_journal(config, file, journal, ident):
    host = config['external_hosts'][ident]
    protected = config['subscription']['protected_sources'][host['source']]
    if (journal['inventory_path'] != str(file.resolve()) or journal['owner'] != ident
            or journal['backend_sha256'] != digest(config['subscription']['backend_url'])
            or journal['source'] != host['source'] or protected not in journal['source_sha256']
            or config['subscription']['public_url'] != journal['public_url']):
        raise ValueError('协议事务与当前主机、发布地址或清单不匹配')


def finalize(config, file, ident, journal, remote):
    live = remote(config, ident, 'inspect')
    if (live['protocols'] != journal['protocols'] or live['certificates'] != journal['certificates']
            or not all(live.get(k) for k in ('services_active','native_configuration_matches','source_matches'))):
        raise ValueError('原生入站尚未达到提交状态')
    for item in journal['attempted']:
        if get(config, item['kind'], item['name']) != item['after']:
            raise ValueError('原订阅回读与待提交内容不符')
    validate_journal(fleet.read(file), file, journal, ident)
    ensure_owned()
    remote(config, ident, 'commit')
    current = fleet.read(file)
    validate_journal(current, file, journal, ident)
    protected = current['subscription']['protected_sources']
    if protected[journal['source']] != journal['source_sha256'][-1]:
        protected[journal['source']] = journal['source_sha256'][-1]
        save(file, current)


def manage(config, file, ident, command, remote, allow_restart):
    host = config['external_hosts'][ident]
    selected = {key:host[key] for key in ('protocols','certificates')}
    source = host['source']
    path = fleet.STATE/(ident+'-attached-publication.json')
    cf_path = fleet.STATE/(ident+'-attached-cf.json')
    if command == 'protocol-plan':
        if allow_restart or path.exists() or cf_path.exists():
            raise ValueError('计划阶段不接受重启；若有事务请先 protocol-recover')
        return remote(config, ident, 'plan', selected)
    if command == 'protocol-recover':
        if not path.exists():
            if cf_path.exists():raise ValueError('找到未归属的 CF 事务，保留日志')
            return remote(config, ident, 'recover', allow_restart=allow_restart)
        journal = json.loads(path.read_text())
        validate_journal(config,file,journal,ident)
        if (not cf_path.exists() and not journal['attempted'] and not journal['temporary']
                and len(set(journal['source_sha256']))==1):
            # A prior release may have created a publication journal even
            # though nothing outside this host was written.
            if journal.get('commit_ready'):
                finalize(config,file,ident,journal,remote)
                result = {'recovery':'committed'}
            else:
                result = remote(config,ident,'recover',allow_restart=allow_restart)
            path.unlink()
            return result
    if command == 'protocol-apply':
        if path.exists() or cf_path.exists():
            raise ValueError('先恢复上次协议事务')
        checked = remote(config, ident, 'planned')
        if any(checked[k]!=v for k,v in selected.items()):
            raise ValueError('清单在计划后变化，请重新 protocol-plan')
        if checked['restart_required'] and not allow_restart:
            raise ValueError('本次会重启 '+','.join(checked['restart_required'])+'；未应用，须在维护窗口明确允许重启')
        from tunnels import routes
        changed_routes=routes({'protocols':checked['previous_protocols']})!=routes({'protocols':checked['protocols']})
        if not allow_restart and changed_routes:
            raise ValueError('本次会切换 CF 路由；未应用，须在维护窗口明确允许')
        if not changed_routes and checked['source_after']==checked['source_before']:
            result = remote(config,ident,'apply',{'plan_id':checked['plan_id'],'defer_commit':False},allow_restart)
            return {**result,'subscription_updated':False,'original_subscription_preserved':True}
    with lock(fleet.STATE/'publisher.lock'), coordinator(config), backend_transport.connection(config):
        if command == 'protocol-recover':
            journal = json.loads(path.read_text())
            validate_journal(config,file,journal,ident)
            if journal.get('commit_ready'):
                finalize(config,file,ident,journal,remote)
                cf_path.unlink(missing_ok=True)
                path.unlink()
                return {'recovery':'committed'}
            remote(config,ident,'recover',allow_restart=allow_restart)
            if cf_path.exists():
                from domains import Cloudflare, recover
                cf = Cloudflare.from_config(config)
                try:
                    recover(cf,cf_path)
                finally:
                    cf.close()
            return publication.recover(path,config,get,request,digest,owner=ident)
        return apply_checked(config, file, ident, source, path, cf_path, checked, remote, allow_restart)


def apply_checked(config, file, ident, source, path, cf_path, checked, remote, allow_restart):
    before_nodes, nodes = checked['source_before'], checked['source_after']
    before = confirm_source(config, source, before_nodes)
    all_before = get(config,'collection','all')
    if not all_before or all_before.get('subscriptions',[]).count(source)!=1:
        raise ValueError('原统一订阅须唯一引用此来源')
    after = before if nodes == before_nodes else {**before,'snapshot_at':int(time.time()),'content':yaml.safe_dump({'proxies':nodes},allow_unicode=True,sort_keys=False)}
    old_profiles = profiles(config) if after != before else None
    if path.exists():raise ValueError('先恢复上次协议事务')
    journal = {'backend_sha256':digest(config['subscription']['backend_url']),'attempted':[],
               'temporary':[],'owner':ident,'inventory_path':str(file.resolve()),
               'public_url':config['subscription']['public_url'], 'protocols':checked['protocols'],
               'certificates':checked['certificates'],'source':source,
               'source_sha256':[digest(before),digest(after)]}
    save(path,journal)
    try:
        if after != before:
            stage_source(config,path,journal,after,nodes)
        cf_plan(config,ident,checked,cf_path)
        ensure_owned()
        result = remote(config,ident,'apply',{'plan_id':checked['plan_id'],'defer_commit':True},allow_restart)
        if after != before:
            if get(config,'sub',source)!=before:
                raise ValueError('来源在应用过程中被外部修改')
            journal['attempted'].append({'kind':'sub','name':source,'before':before,'after':after})
            save(path,journal)
            request(config,'/api/sub/'+source,after,'PATCH')
            if parsed_source(config,source)!=nodes:
                raise ValueError('原订阅源回读与候选不一致')
            new_profiles = profiles(config)
            for name, nodes_by_name in new_profiles.items():
                assert_member(old_profiles[name],nodes_by_name,before_nodes,nodes)
            verify_profile_settings(old_profiles['clash'],new_profiles['clash'],before_nodes,nodes)
        if get(config,'collection','all') != all_before:
            raise ValueError('原统一集合发生外部配置变化')
        journal['commit_ready'] = True
        save(path,journal)
        finalize(config,file,ident,journal,remote)
    except Exception:
        raise RuntimeError('应用尚未确认；已保留事务，运行 protocol-recover 继续恢复') from None
    cf_path.unlink(missing_ok=True)
    path.unlink()
    return {**result,'verification_pending':False,'subscription_updated':after!=before,
            'original_subscription_preserved':True}

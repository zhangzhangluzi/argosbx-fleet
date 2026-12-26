"""Prepare native Sub-Store source processors and client configuration templates."""
import json,pathlib,re,yaml,sys

from fleet import read, region_spec, host_map, active_config
from storage import save
from protocols import LABELS, IDS, node_label, protocol_type, families as node_families
from dns_policy import harden_config, harden_shadowrocket
import ad_rules
import geo_rules
import stash_refresh
root=pathlib.Path(__file__).parent
stash_compat=(root/'stash-compat.js').read_text()
inventory=active_config(globals().get('inventory_override') or read())
ad_snapshot=ad_rules.load(inventory)
geo_snapshot=geo_rules.load(inventory)
node_hosts=host_map(inventory)
specs={s['id']:s for s in inventory['servers']}
countries={s['country']:s['country_name'] for s in specs.values()}
country_prefixes={label:[s['name'] for s in specs.values() if s['country']==code] for code,label in countries.items()}
protected_countries=inventory['subscription'].get('protected_countries', {})
for country in protected_countries.values():
    country_prefixes.setdefault(country['label'], []).extend(country['node_prefixes'])
purpose_groups=['地区-'+countries[c] for c in inventory['purpose_order']]
# Keep the same group type after legacy clients filter unsupported protocols.
direct_first=[label for code,label in countries.items() if code in ('JP','US')]
subscriptions=[]
for country,server in specs.items():
    script=(root/'region-processor.js').read_text().replace('SPEC',json.dumps(region_spec(server),ensure_ascii=False))
    source = server['subscription']
    source_url = source['url']
    if source.get('cache_key'):
        source_url += '#cacheKey=' + source['cache_key']
    subscriptions.append({'name':source['name'],'displayName':server['name']+' · ArgoSBX','source':'remote','url':source_url,'ua':'ClashMeta','process':[{'type':'Script Operator','args':{'mode':'script','content':script}}]})
files=[]
for fmt in ('clash','stash'):
    base=yaml.safe_load((root/'templates'/('base-'+fmt+'.yaml')).read_text())
    base.pop('proxies',None);base.pop('proxy-groups',None)
    base['rules']=[r.replace(',UDP线路', ',日常线路') for r in base['rules']]
    base=harden_config(base,fmt,hosts=node_hosts,tailscale=inventory.get('tailscale'))
    if ad_snapshot:
        ad_rules.use_provider(base,inventory,ad_snapshot)
    if geo_snapshot:
        geo_rules.use_providers(base,inventory,geo_snapshot)
    health={'url':'https://www.gstatic.com/generate_204','interval':inventory.get('health',{}).get('interval',1800),'tolerance':inventory.get('health',{}).get('tolerance',100),'lazy':True}
    if fmt == 'clash':
        base['unified-delay']=True
        health.update({'timeout':5000,'max-failed-times':2,'expected-status':'204'})
    script='''function operator(input) {
 const source=ProxyUtils.yaml.safeLoad(input.$content);
 const proxies=CONVERSION;
 const config=BASE;
 config.proxies=proxies;
 const names=proxies.map(p=>p.name);
 const countryCodes=COUNTRY_PREFIXES;
 const inCountry=(n,c)=>countryCodes[c].some(prefix=>n.startsWith(prefix+'-T-')||n.startsWith(prefix+'-U-'));
 const countries=Object.keys(countryCodes).filter(c=>names.some(n=>inCountry(n,c)));
 const regions=countries.map(c=>'地区-'+c);
 const orderedCountries=DIRECT_FIRST;
 const countryGroup=c=>{
  const members=names.filter(n=>inCountry(n,c));
  const proxies=members.filter(n=>!n.includes('-T-CF-')).concat(members.filter(n=>n.includes('-T-CF-')));
  const group={name:'地区-'+c,type:'url-test',proxies,...HEALTHCHECK};
  if (orderedCountries.includes(c)) {
   group.type='fallback';
   group.lazy=false;
   delete group.tolerance;
  }
  return group;
 };
 config['proxy-groups']=[
  {name:'日常线路',type:'select',proxies:regions},
  {name:'AI线路',type:'select',proxies:['日常线路',...PURPOSE_GROUPS.filter(n=>regions.includes(n))]},
  {name:'Telegram',type:'select',proxies:['日常线路',...PURPOSE_GROUPS].filter(n=>n==='日常线路'||regions.includes(n))},
  ...countries.map(countryGroup),
  {name:'去广告',type:'select',proxies:['开启去广告','关闭去广告']},
  {name:'开启去广告',type:'select',proxies:['REJECT'],hidden:true},
  {name:'关闭去广告',type:'select',proxies:['PASS'],hidden:true}
 ];
 for(const g of config['proxy-groups'])if(!g.proxies.length)throw new Error('Missing country '+g.name);
 input.$content=ProxyUtils.yaml.safeDump(config);
 return input;
}'''.replace('COUNTRY_PREFIXES',json.dumps(country_prefixes,ensure_ascii=False)).replace('PURPOSE_GROUPS',json.dumps(purpose_groups,ensure_ascii=False)).replace('BASE',json.dumps(base,ensure_ascii=False)).replace('DIRECT_FIRST',json.dumps(direct_first,ensure_ascii=False)).replace('HEALTHCHECK',json.dumps(health,ensure_ascii=False)).replace('CONVERSION',"ProxyUtils.produce(ProxyUtils.parse(ProxyUtils.yaml.safeDump(source)), 'Stash', 'internal')" if fmt=='stash' else 'source.proxies')
    if fmt == 'clash':
        from dns_policy import DOWNLOAD_JS
        script = script.replace(' for(const g of config', DOWNLOAD_JS + '\n for(const g of config', 1)
        script = (root/'ech-policy.js').read_text().replace('CF_HOSTS',json.dumps(list(dict.fromkeys([s['domains']['cf'] for s in specs.values() if s['domains']['cf']]+[p['sni'] for s in specs.values() for i,p in s.get('protocols',{}).items() if protocol_type(i,p) in ('cf','xhttp') and p['enabled']])))) + '\n' + script.replace('const proxies=source.proxies;', 'const proxies=applyCfEch(source.proxies);')
    if fmt == 'stash':
        # Stash does not use Mihomo's PASS. Off explicitly follows the user's
        # daily route; all ad-block controls travel in the main subscription.
        script=script.replace("proxies:['PASS']", "proxies:['日常线路']")
        script=script.replace(" for(const g of config['proxy-groups'])", " stashCompatibleConfig(config,input.$options?._req);\n for(const g of config['proxy-groups'])",1)
        # Only country health-check groups own the timer. Stash otherwise recursively
        # tests select groups every 600 seconds, ignoring the configured cadence.
        script=script.replace("for(const g of config['proxy-groups'])if(!g.proxies.length)", "for(const g of config['proxy-groups'])if(g.type==='select')g.interval=-1;\n for(const g of config['proxy-groups'])if(!g.proxies.length)")
        script=stash_compat+'\n'+script.replace('const proxies=', 'const converted=',1).replace(' const config=',' const proxies=stashCompatibleProxies(converted,input.$options?._req);\n input.$options ??= {};\n input.$options._res ??= {};\n input.$options._res.headers=stashResponseHeaders(input.$options._res.headers);\n const config=',1)
        script=stash_refresh.template(stash_refresh.unified_file(script), fmt, inventory['subscription']['public_url'])
    files.append({'name':fmt,'displayName':'ArgoSBX · '+fmt,'type':'mihomoConfig','sourceType':'collection','sourceName':'all','process':[{'type':'Script Operator','args':{'mode':'script','content':script}}]})
# Shadowrocket configuration keeps the accepted DNS, Play and Telegram rules.
sr=harden_shadowrocket((root/'templates'/'base-shadowrocket.conf').read_text(),hosts=node_hosts,tailscale=inventory.get('tailscale'),ads_url=inventory['subscription']['backend_url'].rstrip('/')+'/api/file/shadowrocket-ads',china_url=geo_rules.shadowrocket_chinamax_url(inventory,geo_snapshot) if geo_snapshot else None)
sr+='\n[Proxy Group]\n';start=sr.index('[Proxy Group]');end=len(sr)
groups=['[Proxy Group]','日常线路 = select, '+', '.join('地区-'+label for label in countries.values()),'AI线路 = select, 日常线路, '+', '.join(purpose_groups),'Telegram = select, 日常线路, '+', '.join(purpose_groups)]
for code,label in countries.items():
    names=[]
    for server in (s for s in specs.values() if s['country']==code):
        def node_name(protocol,family):
            transport='U' if protocol.startswith('Hysteria2') else 'T'
            return f"{server['name']}-{transport}-{family.replace('IP','')}-{protocol}"
        configured=server.get('protocols',{}) or {k:{'enabled':True} for k in IDS}
        families=[family for family,key in [('IPv4','ipv4'),('IPv6','ipv6')] if server[key]]
        for ident,p in sorted(configured.items(),key=lambda pair:IDS.index(protocol_type(*pair))):
            kind=protocol_type(ident,p)
            if not p.get('enabled'):continue
            label_name=node_label(ident,p)
            if kind in ('cf','xhttp'):
                if p.get('sni') or server['domains']['cf']:names.append(server['name']+'-T-'+label_name)
            else:
                names += [node_name(label_name,{'ipv4':'IPv4','ipv6':'IPv6'}[f]) for f in node_families(ident,p,server)]
    names.sort(key=lambda n: '-T-CF-' in n)
    policy='fallback' if label in direct_first else 'url-test'
    options=f", url=https://www.gstatic.com/generate_204, interval={inventory.get('health',{}).get('interval',1800)}, timeout=5"
    if policy=='url-test':
        options+=f", tolerance={inventory.get('health',{}).get('tolerance',100)}"
    groups.append('地区-'+label+' = '+policy+', '+', '.join(names)+options)
sr=sr[:start]+'\n'.join(groups)+'\n'+sr[end:]
sr=sr.replace('PROTOCOL,UDP,UDP线路', 'PROTOCOL,UDP,日常线路')
files.append({'name':'shadowrocket-config','displayName':'Shadowrocket 自动策略','source':'local','content':sr,'process':[]})
if ad_snapshot:
    files.insert(0,ad_rules.file_object('shadowrocket-ads','Shadowrocket · 广告域名集',ad_snapshot))
else:
    files.insert(0,{'name':'shadowrocket-ads','displayName':'Shadowrocket · 广告域名集','source':'remote','url':'https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-ads-all.list','process':[{'type':'Script Operator','args':{'mode':'script','content':(root/'templates/shadowrocket-ads.js').read_text()}}]})
payload={'subscriptions':subscriptions,'collections':[{'name':'all','displayName':' · '.join(countries.values()),'subscriptions':[s['subscription']['name'] for s in specs.values()],'process':[]}],'files':files}
collection_labels = {**countries, **{code: item['label'] for code, item in protected_countries.items()}}
for code, label in collection_labels.items():
    members = [s['subscription']['name'] for s in specs.values() if s['country'] == code]
    members.extend(protected_countries.get(code, {}).get('sources', []))
    payload['collections'].append({'name':'shadowrocket-'+code.lower(),'displayName':'ArgoSBX · '+label,
                                   'subscriptions':members,'process':[]})
export_processor={'type':'Response Transformer','customName':'FlClash / Stash 完整配置导出','args':{'mode':'script','content':(root/'flclash-response-transformer.js').read_text().replace('CF_HOSTS',json.dumps(list(dict.fromkeys([s['domains']['cf'] for s in specs.values() if s['domains']['cf']]+[p['sni'] for s in specs.values() for i,p in s.get('protocols',{}).items() if protocol_type(i,p) in ('cf','xhttp') and p['enabled']])))).replace('PROFILE_TITLES',json.dumps({'all':'ArgoSBX '+'-'.join(countries),**{'shadowrocket-'+code.lower():'ArgoSBX '+code for code in collection_labels},**{s['subscription']['name']:'ArgoSBX '+s['name'] for s in specs.values()}},ensure_ascii=False)),'arguments':{'profile':'clash','stash_profile':'stash'}}}
export_processor['args']['content']=stash_compat+'\n'+export_processor['args']['content']
payload['collections'][0]['process'].append(stash_refresh.unified_export(export_processor, 'all'))
for item in payload['subscriptions']+payload['collections'][1:]:
    item['process'].append(export_processor)
if inventory['subscription'].get('external_aggregate'):
    import unified_external
    payload=unified_external.apply(payload,inventory['subscription']['external_aggregate'],
                                   interval=inventory.get('health',{}).get('interval',1800), direct_first=direct_first)
payload['collections'][0]['subscriptions'].extend(inventory['subscription'].get('protected_sources', {}))
from fleet import STATE
p=STATE/'substore-payload.json';save(p,payload)
print(json.dumps({'subscriptions':len(subscriptions),'collections':len(payload['collections']),'files':len(files),'groups_per_yaml':len(countries)+6,'visible_groups_per_yaml':len(countries)+4}))

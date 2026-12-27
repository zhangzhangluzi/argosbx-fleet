"""Self-host verified CN MRS and ChinaMax DOMAIN-SET assets on local Caddy."""
import argparse
import base64
import json
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import urlsplit

import ad_rules
import concord_check
from storage import atomic, lock, save


NODE = '/opt/sub-store/node'
MAX_BYTES = 4 * 1024 * 1024
DECOMPRESS_LIMIT = 8 * 1024 * 1024
STATE_FILE = 'fleet-geo-state'
GEO_ROOT = Path('/srv/argosbx/geo-rules')
UPSTREAM = {
    'cn-domain': 'https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/cn.mrs',
    'cn-ip': 'https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/cn.mrs',
    'chinamax': 'https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Shadowrocket/ChinaMax/ChinaMax_Domain.list',
}
MIN_COUNTS = {'cn-domain': 10000, 'cn-ip': 1000, 'chinamax': 10000}
PROVIDERS = {
    'cn-domain': ('domain', 'mrs', '国内域名'),
    'cn-ip': ('ipcidr', 'mrs', '国内IP'),
}


def resolve_node(node=None):
    if node:
        return node
    return NODE if Path(NODE).exists() else 'node'


def sha(data):
    return ad_rules.sha(data)


def asset_name(kind, meta):
    digest = meta['sha256']
    if not isinstance(digest, str) or not re.fullmatch(r'[0-9a-f]{64}', digest):
        raise ValueError('国内规则资产校验和无效：' + kind)
    ext = 'list' if kind == 'chinamax' else 'mrs'
    return f'{kind}-{digest}.{ext}'


def asset_url(config, kind, snapshot):
    origin = urlsplit(config['subscription']['backend_url'])
    return f'{origin.scheme}://{origin.netloc}/rules/geo/{asset_name(kind, snapshot[kind])}'


def validate_mrs(raw, behavior, min_count, node=None):
    if not raw or len(raw) > MAX_BYTES or not raw.startswith(ad_rules.MRS_MAGIC):
        raise ValueError('国内规则 MRS 头部或大小无效')
    header = '4d52530101' if behavior == 'ipcidr' else '4d52530100'
    script = (
        "const fs = require('node:fs'), zlib = require('node:zlib');\n"
        f"const dec = zlib.zstdDecompressSync(fs.readFileSync(0), {{maxOutputLength: {DECOMPRESS_LIMIT}}});\n"
        f"if (dec.length < 13 || dec.subarray(0, 5).toString('hex') !== '{header}') process.exit(2);\n"
        "process.stdout.write(String(dec.readBigInt64BE(5)));\n"
    )
    proc = subprocess.run([resolve_node(node), '-e', script], input=raw, capture_output=True, timeout=15)
    if proc.returncode:
        raise ValueError('国内规则 MRS 解压或格式校验失败')
    count = int(proc.stdout.decode().strip())
    if count < min_count:
        raise ValueError('国内规则 MRS 条目数量异常偏低')
    return count


def validate_chinamax(raw):
    if not raw or len(raw) > MAX_BYTES:
        raise ValueError('ChinaMax 规则大小无效')
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError as error:
        raise ValueError('ChinaMax 规则编码无效') from error
    if re.search(r'<(?:!doctype|html)\b', text, re.I):
        raise ValueError('ChinaMax 返回非规则网页内容')
    entries = 0
    for line in text.splitlines():
        value = line.strip()
        if not value or value.startswith('#'):
            continue
        if not re.fullmatch(r'\.?' + ad_rules.DOMAIN, value.lower()):
            raise ValueError('ChinaMax 包含无法识别的条目')
        entries += 1
    if entries < MIN_COUNTS['chinamax']:
        raise ValueError('ChinaMax 规则条目数量异常偏低')
    return entries


def validate_snapshot(snapshot):
    if not isinstance(snapshot, dict) or set(snapshot) != set(UPSTREAM):
        raise ValueError('国内规则快照缺少必要条目')
    for kind, meta in snapshot.items():
        if not isinstance(meta, dict) or not {'sha256', 'count', 'bytes'} <= set(meta):
            raise ValueError('国内规则快照字段不完整：' + kind)
        asset_name(kind, meta)
        if type(meta['count']) is not int or meta['count'] < MIN_COUNTS[kind]:
            raise ValueError('国内规则数量校验失败：' + kind)
        if type(meta['bytes']) is not int or not 0 < meta['bytes'] <= MAX_BYTES:
            raise ValueError('国内规则体积校验失败：' + kind)
    return snapshot


def download(kind, url, fetcher, *, asset=False):
    try:
        return fetcher(url, 'application/octet-stream' if kind != 'chinamax' else 'text/plain', max_bytes=MAX_BYTES)
    except Exception as error:
        error.fleet_resource = ('asset-' if asset else 'source-') + kind
        raise


def fetch(node=None, fetcher=ad_rules.get):
    blobs = {}
    meta = {}
    for kind, url in UPSTREAM.items():
        raw = download(kind, url, fetcher)
        if kind == 'chinamax':
            count = validate_chinamax(raw)
        else:
            count = validate_mrs(raw, PROVIDERS[kind][0], MIN_COUNTS[kind], node=node)
        blobs[kind] = raw
        meta[kind] = {'sha256': sha(raw), 'count': count, 'bytes': len(raw)}
    return validate_snapshot(meta), blobs


def store_assets(snapshot, blobs, root=None):
    # Previously delivered profiles and fallback snapshots can still reference older digests.
    validate_snapshot(snapshot)
    root = Path(GEO_ROOT if root is None else root)
    root.mkdir(mode=0o755, parents=True, exist_ok=True)
    written = {}
    for kind, meta in snapshot.items():
        body = blobs[kind]
        if sha(body) != meta['sha256'] or len(body) != meta['bytes']:
            raise ValueError('国内规则资产校验和不符：' + kind)
        name = asset_name(kind, meta)
        path = root / name
        if path.exists() and path.read_bytes() != body:
            raise ValueError('同摘要国内规则文件内容冲突：' + name)
        if not path.exists():
            atomic(path, body, 0o644)
        written[kind] = name
    return written


def check_assets(config, snapshot):
    validate_snapshot(snapshot)
    for kind in UPSTREAM:
        url = asset_url(config, kind, snapshot)
        body = download(kind, url, ad_rules.get, asset=True)
        if sha(body) != snapshot[kind]['sha256']:
            raise ValueError('已发布的国内规则资产与快照不符：' + kind)


def use_providers(profile, config, snapshot):
    if not snapshot:
        return profile
    validate_snapshot(snapshot)
    providers = profile['rule-providers']
    for kind, (_, _, key) in PROVIDERS.items():
        if key in providers:
            name = asset_name(kind, snapshot[kind])
            if kind == 'cn-domain' and providers[key].get('type') == 'http' and providers[key].get('format') == 'mrs':
                providers[key]['size-limit'] = concord_check.LIMIT
            providers[key]['url'] = asset_url(config, kind, snapshot)
            providers[key]['path'] = './rules/' + name
    return profile


def shadowrocket_chinamax_url(config, snapshot):
    return asset_url(config, 'chinamax', snapshot) if snapshot else UPSTREAM['chinamax']


def replace_shadowrocket_chinamax(content, config, snapshot):
    url = shadowrocket_chinamax_url(config, snapshot)
    pattern = (r'(?m)^DOMAIN-SET,(?:' + re.escape(UPSTREAM['chinamax'])
               + r'|https://[^,\s]+/rules/geo/chinamax-[0-9a-f]{64}\.list),DIRECT$')
    updated, count = re.subn(pattern, 'DOMAIN-SET,' + url + ',DIRECT', content)
    if count != 1:
        raise ValueError('Shadowrocket ChinaMax 规则集唯一匹配失败')
    return updated


def load(config):
    path = config['subscription'].get('geo_rules_snapshot')
    if not path:
        return None
    if path == ad_rules.MANAGED_SNAPSHOT:
        import backend_transport
        url = config['subscription']['backend_url'].rstrip('/') + '/api/file/' + STATE_FILE
        raw = (backend_transport.request(config, '/api/file/' + STATE_FILE, raw=True).encode()
               if backend_transport.active(config) else ad_rules.get(url, 'application/json'))
        return validate_snapshot(json.loads(raw)['snapshot'])
    from fleet import resolve_path
    return validate_snapshot(json.loads(resolve_path(path, config).read_text()))


def refresh_if_configured(settings, verify_only=False):
    if not isinstance(settings, dict) or not settings.get('backend_url'):
        return {'configured': False}
    import ad_delivery
    import country_routes
    import publication

    api = ad_delivery.api_config(settings)
    active = ad_delivery.get(api, 'file', STATE_FILE)
    if active is None:
        return {'configured': False}
    previous = validate_snapshot(json.loads(active['content'])['snapshot'])
    asset_cfg = ad_delivery.asset_config(settings)
    if verify_only:
        check_assets(asset_cfg, previous)
        return {'configured': True, 'verified': True, 'changed': False,
                'counts': {k: v['count'] for k, v in previous.items()}}
    snapshot, blobs = fetch()
    if concord_check.BINARY.is_file():
        provider = {'type': 'http', 'behavior': 'domain', 'format': 'mrs', 'size-limit': concord_check.LIMIT}
        concord_check.validate(concord_check.BINARY, provider, blobs['cn-domain'])
    if snapshot == previous:
        check_assets(asset_cfg, snapshot)
        return {'configured': True, 'verified': True, 'changed': False,
                'counts': {k: v['count'] for k, v in snapshot.items()}}
    journal = ad_delivery.CONFIG.with_name('geo-delivery-journal.json')
    pub = publication.begin(journal, api, ad_delivery.digest)
    try:
        store_assets(snapshot, blobs)
        country_routes.stage_geo()
        try:
            country_routes.geo_finish(restore=False)
        except Exception:
            country_routes.geo_finish(restore=True)
            raise
        check_assets(asset_cfg, snapshot)
        if concord_check.BINARY.is_file():
            import concord_profile, yaml
            for scope in ad_delivery.aggregates(settings):
                body = ad_delivery.request(api, '/api/file/' + scope['prefix'] + 'clash',
                                           raw=True, user_agent='FlClash/0.9.6')
                profile = use_providers(yaml.safe_load(body), asset_cfg, snapshot)
                profile_group = next(g for g in profile['proxy-groups'] if g['name'] == '规则下载')
                profile_group['url'] = profile['rule-providers']['国内IP']['url']
                concord_profile.preflight(profile)
        items = []
        for scope in ad_delivery.aggregates(settings):
            prefix = scope['prefix']
            for fmt in ('clash', 'stash'):
                name = prefix + fmt
                before = ad_delivery.get(api, 'file', name)
                if before is None:
                    raise ValueError('原订阅文件缺失：' + name)
                after = json.loads(json.dumps(before))
                args = after['process'][0]['args']
                args['content'] = ad_delivery.patch_literal(
                    args['content'], 'const config=',
                    lambda p, cfg=asset_cfg, snap=snapshot: use_providers(p, cfg, snap),
                )
                items.append({'kind': 'file', 'name': name, 'before': before, 'after': after})
            sr_name = prefix + 'shadowrocket-config'
            before_sr = ad_delivery.get(api, 'file', sr_name)
            if before_sr is None:
                raise ValueError('原 Shadowrocket 配置缺失：' + sr_name)
            after_sr = json.loads(json.dumps(before_sr))
            if not prefix and not after_sr.get('process'):
                after_sr['content'] = replace_shadowrocket_chinamax(after_sr['content'], asset_cfg, snapshot)
            else:
                after_sr['process'][0]['args']['content'] = ad_delivery.patch_shadowrocket_literal(
                    after_sr['process'][0]['args']['content'],
                    'DOMAIN-SET,' + ad_delivery.ads_url(settings, prefix) + ',REJECT',
                    lambda text, cfg=asset_cfg, snap=snapshot: replace_shadowrocket_chinamax(text, cfg, snap),
                )
            items.append({'kind': 'file', 'name': sr_name, 'before': before_sr, 'after': after_sr})
        state_body = json.dumps({'snapshot': snapshot}, ensure_ascii=False)
        items.append({'kind': 'file', 'name': STATE_FILE, 'before': active,
                      'after': {**active, 'content': state_body}})
        for item in items:
            if ad_delivery.get(api, 'file', item['name']) != item['before']:
                raise ValueError('发布期间文件发生变化：' + item['name'])
            if item['after'] != item['before']:
                pub['attempted'].append(item)
                save(journal, pub)
                ad_delivery.request(api, '/api/file/' + item['name'], item['after'], 'PATCH')
                if ad_delivery.get(api, 'file', item['name']) != item['after']:
                    raise ValueError('发布回读不一致：' + item['name'])
    except Exception:
        publication.recover(journal, api, ad_delivery.get, ad_delivery.request, ad_delivery.digest)
        raise
    journal.unlink()
    return {'configured': True, 'verified': True, 'changed': True,
            'counts': {k: v['count'] for k, v in snapshot.items()}}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='抓取并校验国内规则 MRS 与 ChinaMax 快照')
    parser.add_argument('output', type=Path)
    parser.add_argument('--node', default=None)
    args = parser.parse_args()
    snapshot, blobs = fetch(args.node)
    encoded = {k: base64.b64encode(v).decode('ascii') for k, v in blobs.items()}
    save(args.output, {'snapshot': snapshot, 'blobs': encoded})
    print(json.dumps(snapshot, ensure_ascii=False))

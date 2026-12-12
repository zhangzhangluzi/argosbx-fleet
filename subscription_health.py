"""Compare the same unified profile across the public, Caddy and backend paths."""
import argparse
import base64
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time
from urllib.parse import urlsplit
import urllib.parse
import uuid

import yaml

from servers import check_profile
from seven_lkg import FALLBACK_SOURCE as SEVEN_FALLBACK_SOURCE, PRIMARY_SOURCE as SEVEN_PRIMARY_SOURCE
from storage import atomic, lock, save

INTERVAL = 1800
MAX_BODY = 512 * 1024
TIMINGS = ('dns', 'tcp', 'tls', 'first_byte', 'total')
WRITE_OUT = ('\n%{http_code} %{ssl_verify_result} %{time_namelookup} %{time_connect} '
             '%{time_appconnect} %{time_starttransfer} %{time_total}\t%header{x-subscription-fallback}'
             '\t%header{cf-ray}\t%header{cf-cache-status}\t%header{x-subscription-source}')
BACKEND_PATH = re.compile(r'/[A-Za-z0-9_-]+/(?:api/file/clash|download/collection/all)\Z')
FALLBACK_SOURCES = frozenset({'lkg-cache', SEVEN_FALLBACK_SOURCE})
CF_RAY_COLO = re.compile(r'[0-9a-f]{16,32}-([A-Z]{3})\Z', re.IGNORECASE | re.ASCII)
CF_CACHE_STATES = frozenset({'BYPASS', 'DYNAMIC', 'EXPIRED', 'HIT', 'MISS', 'REVALIDATED', 'STALE',
                             'UPDATING', 'NONE', 'UNKNOWN', 'NONE/UNKNOWN'})


def backend_url(url):
    parsed = urlsplit(url)
    if (parsed.scheme != 'http' or parsed.netloc != '127.0.0.1:3001'
            or not BACKEND_PATH.fullmatch(parsed.path) or parsed.query or parsed.fragment):
        raise ValueError('Sub-Store 探针须使用原订阅的环回读取入口')
    return url


def read_config(path):
    config = json.loads(path.read_text())
    url = config['url']
    origin = urlsplit(url)
    groups = config['minimum_by_prefix']
    if (origin.scheme != 'https' or not origin.hostname or origin.username is not None
            or origin.port not in (None, 443, 8443) or origin.fragment or '\\' in url
            or any(c.isspace() or ord(c) < 32 for c in url)
            or config['observer'] not in ('jp', 'us') or not isinstance(groups, dict) or not groups
            or any(not prefix or type(n) is not int or n < 1 for prefix, n in groups.items())):
        raise ValueError('无效的订阅健康检查配置')
    if 'substore_url' in config:
        if config['observer'] != 'us':
            raise ValueError('此观测机没有本地 Sub-Store')
        backend_url(config['substore_url'])
    return config


def checked_profile(body, minimum_by_prefix):
    profile = yaml.safe_load(body)
    check_profile(profile)
    names = [proxy['name'] for proxy in profile['proxies']]
    if len(set(names)) != len(names) or any(
            sum(n.startswith(prefix) for n in names) < minimum for prefix, minimum in minimum_by_prefix.items()):
        raise ValueError('订阅节点缺失或重复')
    return profile, len(names)


def check_body(body, minimum_by_prefix):
    return checked_profile(body, minimum_by_prefix)[1]


def probe_profile(url, path, observer, batch, agent, validate, *, timeout=12,
                  fallback_source='lkg-cache', primary_source=None):
    """Return a sanitized observation and a body only for a fresh, valid response."""
    local = path == 'sub-store'
    result = {'time_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds'),
              'observer': observer, 'path': path, 'passed': False, 'servable': False, 'stage': 'probe'}
    if batch:
        result['batch'] = batch
    try:
        parsed = urlsplit(url)
        scheme = 'http' if local else 'https'
        if (parsed.scheme != scheme or not parsed.hostname or parsed.username is not None
                or parsed.password is not None or parsed.fragment or '\\' in url
                or any(c.isspace() or ord(c) < 32 for c in url)
                or (local and parsed.netloc != '127.0.0.1:3001')):
            raise ValueError('invalid probe URL')
        args = ['curl', '--disable', '--silent', '--noproxy', '*', '--proto', '=' + scheme,
                '--max-redirs', '0', '--connect-timeout', str(min(5, timeout)), '--max-time', str(timeout),
                '--max-filesize', str(MAX_BODY), '--user-agent', agent, '-H', 'Cache-Control: no-cache',
                '-H', 'Accept-Encoding: identity', '--write-out', WRITE_OUT, '--config', '-']
        if path == 'caddy-origin':
            args += ['--resolve', f'{parsed.hostname}:{parsed.port or 443}:127.0.0.1']
        probe = subprocess.run(args, input=('url = '+json.dumps(url)+'\n').encode(),
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout+1)
        body, _, summary = probe.stdout.rpartition(b'\n')
        metrics, *headers = summary.decode('ascii', errors='replace').split('\t')
        if len(headers) not in (0, 3, 4):
            raise ValueError('invalid probe headers')
        source, ray, cache_status, primary = (headers + ['', '', '', ''])[:4]
        source = source.strip().casefold()
        primary = primary.strip().casefold()
        status, verify, *times = metrics.split()
        timings = dict(zip(TIMINGS, map(float, times), strict=True))
        result.update(curl_exit=probe.returncode, http_status=int(status),
                      elapsed_ms={k: round(v*1000, 2) for k,v in timings.items()}, bytes=len(body))
        if path == 'public':
            if (colo := CF_RAY_COLO.fullmatch(ray)):
                result['cf_colo'] = colo[1].upper()
            if (cache_status := cache_status.upper()) in CF_CACHE_STATES:
                result['cf_cache_status'] = cache_status
        if probe.returncode == 6:
            result['stage'] = 'dns'
        elif not timings['tcp'] and probe.returncode == 28 and not (local or timings['dns']):
            result['stage'] = 'dns_or_connect'
        elif not timings['tcp']:
            result['stage'] = 'connect'
        elif not local and (not timings['tls'] or int(verify) != 0):
            result['stage'] = 'tls'
        elif not timings['first_byte']:
            result['stage'] = 'first_byte'
        elif int(status) != 200:
            result['stage'] = 'http_status'
        elif probe.returncode or len(body) > MAX_BODY:
            result['stage'] = 'body_transfer'
        elif source and primary:
            result['stage'] = 'conflicting_response_sources'
        elif (source and source not in FALLBACK_SOURCES) or (primary and primary != SEVEN_PRIMARY_SOURCE):
            result['stage'] = 'unknown_response_source'
        elif source and source != fallback_source:
            result.update(stage='unexpected_fallback_scope', fallback_source=source)
        elif primary and (primary != primary_source or fallback_source != SEVEN_FALLBACK_SOURCE
                          or path not in ('public', 'caddy-origin')):
            result['stage'] = 'unexpected_primary_scope'
        else:
            result['stage'] = 'body_validation'
            if source:
                result['fallback_source'] = source
            digest, count = validate(body)
            result.update(servable=True, nodes=count)
            if source:
                result['stage'] = 'static_fallback'
            elif primary:
                result.update(stage='static_primary', passed=True, primary_source=primary, profile_sha256=digest)
            else:
                result.update(stage='complete', passed=True, profile_sha256=digest)
                return result, body
    except Exception as error:
        result['error_type'] = type(error).__name__
    return result, None


def measure(config, path, batch=None, *, timeout=12):
    url = backend_url(config['substore_url']) if path == 'sub-store' else config['url']

    def validate(body):
        profile, count = checked_profile(body, config['minimum_by_prefix'])
        normalized = json.dumps(profile, sort_keys=True, separators=(',', ':')).encode()
        return hashlib.sha256(normalized).hexdigest(), count

    result, _ = probe_profile(url, path, config['observer'], batch, 'FlClash/0.8.99', validate, timeout=timeout)
    return result

VARIANT_DEFS = {
    'clash': ('format=clash', 'FlClash/0.9.1', 'clash.yaml'),
    'stash': ('format=stash', 'Stash/3.6.0', 'stash-modern.yaml'),
    'stash-modern': ('format=stash', 'Stash/3.6.0', 'stash-modern.yaml'),
    'stash-legacy': ('format=stash', 'Stash/3.4.0', 'stash-legacy.yaml'),
    'shadowrocket': ('format=shadowrocket', 'Shadowrocket/2140', 'shadowrocket.txt'),
    'shadowrocket-config': ('format=shadowrocket-config', 'Shadowrocket/2140', 'shadowrocket-config.conf'),
}
COUNTRY_VARIANT = re.compile(r'shadowrocket-([a-z]{2})\Z')
URI_LINE = re.compile(r'(?:vless|vmess|ss|ssr|trojan|hysteria2?|hy2|tuic|anytls|wireguard|socks5?)://\S+\Z', re.I)
LKG_ASSET = re.compile(r'(?:(?:clash|stash-modern|stash-legacy)\.yaml|shadowrocket\.txt|shadowrocket-config\.conf|shadowrocket-[a-z]{2}\.txt)\Z')


def variant_spec(variant):
    if variant in VARIANT_DEFS:
        return VARIANT_DEFS[variant]
    match = COUNTRY_VARIANT.fullmatch(variant)
    if match:
        return f'format={variant}', 'Shadowrocket/2140', f'{variant}.txt'
    raise ValueError('unsupported subscription variant: ' + str(variant))


def variant_url(url, variant):
    query, _, _ = variant_spec(variant)
    parts = urllib.parse.urlsplit(url)
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, query, ''))


def substore_variant_url(base_clash_url, variant):
    match = BACKEND_PATH.search(urllib.parse.urlsplit(base_clash_url).path)
    if not match:
        raise ValueError('invalid substore url')
    prefix = base_clash_url[:base_clash_url.index('/api/') if '/api/' in base_clash_url else base_clash_url.index('/download/')]
    if variant in ('clash', 'shadowrocket-config'):
        return f'{prefix}/api/file/{variant}'
    if variant in ('stash', 'stash-modern', 'stash-legacy'):
        return f'{prefix}/api/file/stash'
    if variant == 'shadowrocket':
        return f'{prefix}/download/collection/all?target=URI'
    variant_spec(variant)
    return f'{prefix}/download/collection/{variant}?target=URI'


def decode_uri_lines(body):
    if not 0 < len(body) <= MAX_BODY:
        raise ValueError('invalid subscription body size')
    text = body.decode('utf-8').strip()
    if not text or re.search(r'<(?:!doctype|html)\b', text, re.I):
        raise ValueError('unexpected HTML response')
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not all(URI_LINE.fullmatch(line) for line in lines):
        padded = text + '=' * (-len(text) % 4)
        decoded = base64.b64decode(padded, validate=True).decode('utf-8').strip()
        lines = [line.strip() for line in decoded.splitlines() if line.strip()]
    if not lines or not all(URI_LINE.fullmatch(line) for line in lines):
        raise ValueError('invalid proxy URI line')
    names = []
    for line in lines:
        name = ''
        if '#' in line:
            name = urllib.parse.unquote(line.split('#', 1)[1].strip())
        elif line.lower().startswith('vmess://'):
            raw_b64 = line[8:] + '=' * (-len(line[8:]) % 4)
            try:
                name = str(json.loads(base64.b64decode(raw_b64)).get('ps', ''))
            except Exception:
                name = ''
        names.append(name)
    return lines, names


def checked_variant(body, variant, minimum_by_prefix):
    if variant in ('clash', 'stash', 'stash-modern'):
        profile, count = checked_profile(body, minimum_by_prefix)
        if not profile.get('rule-providers'):
            raise ValueError('missing rule-providers')
        digest = hashlib.sha256(json.dumps(profile, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        return digest, count
    if variant == 'stash-legacy':
        legacy_min = {k: max(1, v - 1) for k, v in minimum_by_prefix.items()}
        profile, count = checked_profile(body, legacy_min)
        if any(p.get('network') == 'xhttp' or 'xhttp-opts' in p for p in profile['proxies']):
            raise ValueError('legacy stash leaked xhttp proxy')
        digest = hashlib.sha256(json.dumps(profile, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        return digest, count
    if variant == 'shadowrocket':
        lines, names = decode_uri_lines(body)
        for prefix, minimum in minimum_by_prefix.items():
            if sum(1 for n in names if n.startswith(prefix)) < minimum:
                raise ValueError('missing nodes for prefix ' + prefix)
        return hashlib.sha256('\n'.join(lines).encode()).hexdigest(), len(lines)
    if variant == 'shadowrocket-config':
        if not 0 < len(body) <= MAX_BODY:
            raise ValueError('invalid shadowrocket-config size')
        text = body.decode('utf-8')
        if re.search(r'<(?:!doctype|html)\b', text, re.I):
            raise ValueError('unexpected HTML response')
        for marker in ('[General]', '[Proxy Group]', '[Rule]', 'DOMAIN-SET,', 'GEOIP,CN,DIRECT', 'FINAL,'):
            if marker not in text:
                raise ValueError('missing shadowrocket-config marker: ' + marker)
        return hashlib.sha256(text.strip().encode()).hexdigest(), len(text.splitlines())
    match = COUNTRY_VARIANT.fullmatch(variant)
    if match:
        lines, names = decode_uri_lines(body)
        cc_prefix = match.group(1).upper() + '-'
        if not any(n.upper().startswith(cc_prefix) for n in names):
            raise ValueError('missing country nodes for ' + variant)
        return hashlib.sha256('\n'.join(lines).encode()).hexdigest(), len(lines)
    raise ValueError('unsupported subscription variant')


def measure_variant(config, path, batch=None, *, variant='clash', timeout=12, capture=None, override_url=None):
    batch = batch or uuid.uuid4().hex
    _, ua, lkg_name = variant_spec(variant)
    target = (variant_url(override_url, variant) if override_url else
              (substore_variant_url(config['substore_url'], variant)
               if path == 'sub-store' else variant_url(config['url'], variant)))
    result, body = probe_profile(
        target, path, config['observer'], batch, ua,
        lambda data: checked_variant(data, variant, config['minimum_by_prefix']), timeout=timeout,
    )
    result['variant'] = variant
    if capture is not None and body is not None:
        capture[lkg_name] = body
    return result


def stage_lkg(lkg_dir, captured):
    root = Path(lkg_dir)
    root.mkdir(mode=0o755, parents=True, exist_ok=True)
    written = []
    for name, body in captured.items():
        if not LKG_ASSET.fullmatch(name):
            raise ValueError('invalid LKG filename: ' + name)
        atomic(root / name, body, 0o644)
        written.append(name)
    return written


def sync_lkg(src, dest):
    src, dest = Path(src), Path(dest)
    if not src.exists():
        return {'synced': 0, 'files': []}
    dest.mkdir(mode=0o755, parents=True, exist_ok=True)
    synced = []
    for entry in sorted(src.iterdir()):
        if not entry.is_file() or entry.is_symlink() or not LKG_ASSET.fullmatch(entry.name):
            continue
        with entry.open('rb') as source:
            body = source.read(MAX_BODY + 1)
            source_times = os.fstat(source.fileno())
        if not 0 < len(body) <= MAX_BODY:
            continue
        target = dest / entry.name
        if not target.is_file() or target.read_bytes() != body:
            atomic(target, body, 0o644)
        if target.stat().st_mtime_ns != source_times.st_mtime_ns:
            os.utime(target, ns=(source_times.st_atime_ns, source_times.st_mtime_ns))
        synced.append(entry.name)
    return {'synced': len(synced), 'files': synced}


def main(config_path, state, force=False, *, lkg_dir=None, countries=(), probe_matrix=False, direct_url=None):
    try:
        config = read_config(config_path)
        lkg_missing = bool(lkg_dir) and (not Path(lkg_dir).exists() or not any(Path(lkg_dir).iterdir()))
        with lock(state.with_suffix('.lock')):
            now = time.time()
            if state.exists() and not force and not lkg_missing:
                last = json.loads(state.read_text())['last_started']
                if 0 <= now-last < INTERVAL:
                    return 0
            paths = ['public']
            if config['observer'] == 'us':
                paths.append('caddy-origin')
            if 'substore_url' in config:
                paths.append('sub-store')
            batch = uuid.uuid4().hex
            # Keep the reads close together without tripling a cold-source cache miss.
            results = [measure(config, path, batch) for path in paths]
            successful = all(item['passed'] for item in results)
            consistent = len({r['profile_sha256'] for r in results}) == 1 if successful and len(results)>1 else None
            variants = []
            captured = {}
            if probe_matrix or lkg_dir:
                ordered = ['clash', 'stash-modern', 'stash-legacy', 'shadowrocket', 'shadowrocket-config'] + [
                    f'shadowrocket-{c}' for c in countries
                ]
                for fmt in ordered:
                    obs = measure_variant(config, 'public', batch, variant=fmt, capture=captured)
                    variants.append(obs)
                    if direct_url:
                        d_obs = measure_variant(config, 'direct-origin', batch, variant=fmt, override_url=direct_url)
                        variants.append(d_obs)
                if lkg_dir and captured:
                    stage_lkg(lkg_dir, captured)
            variants_ok = all(item['passed'] for item in variants)
            summary = {'batch': batch, 'passed': successful and consistent is not False and variants_ok,
                       'profile_consistent': consistent,
                       'variants_passed': variants_ok if variants else None}
            payload = {'last_started': now, **summary, 'observations': results}
            if variants:
                payload['variants'] = variants
            save(state, payload)
        for result in results + variants:
            print(json.dumps(result, separators=(',', ':')))
        print(json.dumps({'event': 'subscription-health-batch', **summary}))
        return 0 if summary['passed'] else 1
    except Exception as error:
        print(json.dumps({'passed': False, 'stage': 'setup', 'error_type': type(error).__name__}))
        return 1


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('config', type=Path, nargs='?')
    parser.add_argument('state', type=Path, nargs='?')
    parser.add_argument('--force', action='store_true')
    parser.add_argument('--probe-matrix', action='store_true')
    parser.add_argument('--lkg-dir', type=Path, default=None)
    parser.add_argument('--countries', default='')
    parser.add_argument('--direct-url', default=None)
    parser.add_argument('--sync-lkg', nargs=2, type=Path, metavar=('SRC', 'DEST'))
    args = parser.parse_args()
    if args.sync_lkg:
        print(json.dumps(sync_lkg(args.sync_lkg[0], args.sync_lkg[1]), separators=(',', ':')))
        raise SystemExit(0)
    if args.config is None or args.state is None:
        parser.error('config and state are required unless --sync-lkg is used')
    countries = [c.strip().lower() for c in args.countries.split(',') if c.strip()]
    raise SystemExit(main(args.config, args.state, force=args.force, lkg_dir=args.lkg_dir,
                          countries=countries, probe_matrix=args.probe_matrix, direct_url=args.direct_url))

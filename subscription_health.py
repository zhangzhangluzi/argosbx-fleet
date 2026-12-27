"""Compare the same unified profile across the public, Caddy and backend paths."""
import argparse
import base64
import datetime
import hashlib
import json
from pathlib import Path
import re
import subprocess
import time
from urllib.parse import urlsplit
import urllib.parse
import uuid

import yaml

import stash_refresh
from servers import check_profile, check_direct_first
from seven_consistency import host, vless_id, yaml_endpoint
from seven_lkg import FALLBACK_SOURCE as SEVEN_FALLBACK_SOURCE, PRIMARY_SOURCE as SEVEN_PRIMARY_SOURCE
from storage import lock, save

INTERVAL = 1800
FAILURE_INTERVAL = 300
# Leave room for parsing, fsync and ExecStartPost within TimeoutStartSec=90.
BATCH_BUDGET = 75
COUNTRY_LABELS = {'jp': '日本', 'us': '美国', 'tw': '台湾'}
MAX_BODY = 512 * 1024
TIMINGS = ('dns', 'tcp', 'tls', 'first_byte', 'total')
WRITE_OUT = ('\n%{http_code} %{ssl_verify_result} %{time_namelookup} %{time_connect} '
             '%{time_appconnect} %{time_starttransfer} %{time_total}\t%header{x-subscription-fallback}'
             '\t%header{cf-ray}\t%header{cf-cache-status}\t%header{x-subscription-source}'
             '\t%header{x-fleet-generation}\t%header{x-fleet-miss}')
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
    if 'country_labels' in config:
        labels = config['country_labels']
        if (not isinstance(labels, dict) or not labels.keys() <= config.get('country_prefixes', {}).keys()
                or not all(isinstance(x, str) and x.strip() for x in labels.values())):
            raise ValueError('invalid country labels')
    if 'country_prefixes' in config:
        mapping = config['country_prefixes']
        if not isinstance(mapping, dict) or not mapping:
            raise ValueError('invalid country mapping')
        prefixes = []
        for key, members in mapping.items():
            if (not re.fullmatch('[a-z]{2}', key) or not isinstance(members, list)
                    or not members or not all(isinstance(x, str) and x in groups for x in members)):
                raise ValueError('missing country source minimum')
            prefixes.extend(members)
        if (set(prefixes) != set(groups) or len(prefixes) != len(set(prefixes))
                or any(a != b and a.startswith(b) for a in prefixes for b in prefixes)):
            raise ValueError('unassigned or ambiguous country prefix')
    if 'original_stash_url' in config:
        raw = config['original_stash_url']
        u = urlsplit(raw)
        if (u.scheme != 'https' or not u.hostname or u.username is not None
                or u.port not in (None, 443, 8443) or u.fragment or '\\' in raw
                or any(c.isspace() or ord(c) < 32 for c in raw)
                or not re.fullmatch(r'/[A-Za-z0-9_-]{20,}/download/collection/all', u.path)
                or u.query != 'target=Stash'):
            raise ValueError('invalid original Stash probe URL')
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
        if len(headers) not in (0, 3, 4, 6):
            raise ValueError('invalid probe headers')
        source, ray, cache_status, primary = (headers + ['', '', '', ''])[:4]
        if primary_source and len(headers) == 6:
            generation, reason = headers[4:]
            if re.fullmatch('[a-f0-9]{16}', generation):
                result['generation'] = generation
            if reason in {'aged','degraded','ineligible','state_unavailable','snapshot_unavailable',
                          'slot_miss','gateway_dial'}:
                result['bypass_reason'] = reason
        source = source.strip().casefold()
        primary = primary.strip().casefold()
        status, verify, *times = metrics.split()
        timings = dict(zip(TIMINGS, map(float, times), strict=True))
        result.update(curl_exit=probe.returncode, http_status=int(status),
                      elapsed_ms={k: round(v*1000, 2) for k,v in timings.items()}, bytes=len(body))
        if path in ('public', 'original-download'):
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
            if primary_source:
                result['body_sha256'] = hashlib.sha256(body).hexdigest()
            if source:
                result['stage'] = 'static_fallback'
            elif primary:
                result.update(stage='static_primary', passed=True, primary_source=primary, profile_sha256=digest)
            else:
                result.update(stage='complete', passed=True, profile_sha256=digest)
                return result, body
    except subprocess.TimeoutExpired:
        result.update(stage='probe_deadline', error_type='TimeoutExpired')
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


def _base64_text(value):
    return base64.b64decode(value + '=' * (-len(value) % 4), altchars=b'-_', validate=True).decode()


def _vmess_record(line):
    record = json.loads(_base64_text(line.split('://', 1)[1].split('#', 1)[0]))
    if not isinstance(record, dict):
        raise ValueError('invalid VMess record')
    return record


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
            try:
                name = str(_vmess_record(line).get('ps', ''))
            except ValueError:
                name = ''
        names.append(name)
    return lines, names


def _identity(kind, server, port, credential):
    # Compare fields preserved by every client. Protocol-specific transport
    # details may legitimately be rendered differently by Sub-Store.
    if (not isinstance(server, str) or not host(server) or re.search(r'[\s/@?#\\]', server)
            or not re.fullmatch(r'[0-9]{1,5}', str(port)) or not 1 <= int(port) <= 65535
            or not isinstance(credential, str) or not credential.strip()):
        raise ValueError('missing or invalid subscription endpoint')
    if kind in ('vless', 'vmess'):
        credential = vless_id(credential)
    return ('hysteria2' if kind == 'hy2' else kind, host(server), int(port), credential)


def uri_identity(line):
    try:
        parsed = urlsplit(line)
        kind = parsed.scheme
        if kind == 'vmess' and '@' not in parsed.netloc:
            record = _vmess_record(line)
            return _identity(kind, record['add'], record['port'], record['id'])
        if kind == 'ss' and '@' not in parsed.netloc:
            # Legacy whole-URI base64, as well as SIP002 userinfo below.
            parsed = urlsplit('ss://' + _base64_text((parsed.netloc + parsed.path).rstrip('/')))
        user = urllib.parse.unquote(parsed.username or '', errors='strict')
        if kind == 'ss':
            if parsed.password is None:
                _, _, secret = _base64_text(user).partition(':')
            else:
                secret = urllib.parse.unquote(parsed.password, errors='strict')
        elif kind == 'tuic' and parsed.password is not None:
            secret = (vless_id(user), urllib.parse.unquote(parsed.password, errors='strict'))
            if not all(secret):
                raise ValueError('missing TUIC credentials')
            secret = json.dumps(secret)
        elif parsed.password is not None:
            raise ValueError('unexpected userinfo')
        else:
            secret = user
        return _identity(kind, parsed.hostname, parsed.port, secret)
    except (KeyError, ValueError, TypeError):
        raise ValueError('invalid unified URI endpoint') from None


def yaml_identity(node):
    kind = node['type']
    if kind in ('vless', 'vmess'):
        secret = node.get('uuid')
    elif kind == 'tuic' and node.get('uuid') and node.get('password'):
        secret = json.dumps((vless_id(node['uuid']), node['password']))
    elif kind in ('hysteria2', 'hy2', 'hysteria'):
        fields = {node[key] for key in ('auth', 'password', 'auth-str') if node.get(key)}
        if len(fields) != 1:
            raise ValueError('missing or conflicting Hysteria identity')
        secret = fields.pop()
    else:
        secret = node.get('password') or node.get('token')
    return _identity(kind, node['server'], node['port'], secret)


def legacy_stash_supported(node):
    # Mirrors stashCompatibleProxies in stash-compat.js.
    return (node.get('network') != 'xhttp'
            and (node.get('type') != 'vless' or not node.get('encryption') or node['encryption'] == 'none'))


def checked_variant(body, variant, minimum_by_prefix, *, country_prefixes=None, stash_update_url=None):
    if stash_update_url is not None and variant in ('stash', 'stash-modern', 'stash-legacy'):
        # This directive is a YAML comment. The normalized profile hash omits it.
        stash_refresh.check(body.decode(), stash_update_url)
    if variant in ('clash', 'stash', 'stash-modern'):
        profile, count = checked_profile(body, minimum_by_prefix)
        if not profile.get('rule-providers'):
            raise ValueError('missing rule-providers')
        digest = hashlib.sha256(json.dumps(profile, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        return digest, count
    if variant == 'stash-legacy':
        # Strict batches check the actual legacy projection against modern Stash below.
        legacy_min = {} if country_prefixes else {k: max(1, v - 1) for k, v in minimum_by_prefix.items()}
        profile, count = checked_profile(body, legacy_min)
        if any(not legacy_stash_supported(p) or 'xhttp-opts' in p for p in profile['proxies']):
            raise ValueError('legacy stash leaked xhttp or encrypted VLESS proxy')
        digest = hashlib.sha256(json.dumps(profile, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        return digest, count
    match = COUNTRY_VARIANT.fullmatch(variant)
    if variant == 'shadowrocket' or match:
        lines, names = decode_uri_lines(body)
        if not all(names) or len(names) != len(set(names)):
            raise ValueError('missing or duplicate URI node name')
        if country_prefixes is not None:
            for line in lines:
                uri_identity(line)
        minima = minimum_by_prefix
        if match:
            code = match.group(1)
            # Older standalone probes do not have the inventory. Tokyo is the
            # independent Japanese source in the original unified subscription.
            if country_prefixes is None:
                allowed = ('JP-', 'tokyo-') if code == 'jp' and 'tokyo-' in minimum_by_prefix else (code.upper() + '-',)
            else:
                allowed = tuple(country_prefixes.get(code, ()))
            if not all(name.startswith(allowed) for name in names):
                raise ValueError('unregistered country node')
            minima = {k: v for k, v in minima.items() if k in allowed}
        for prefix, minimum in minima.items():
            if sum(n.startswith(prefix) for n in names) < minimum:
                raise ValueError('country or source count below minimum')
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
    raise ValueError('unsupported subscription variant')


def measure_variant(config, path, batch=None, *, variant='clash', timeout=12, capture=None, override_url=None):
    batch = batch or uuid.uuid4().hex
    _, ua, lkg_name = variant_spec(variant)
    target = (config['original_stash_url'] if path == 'original-download' else
              variant_url(override_url, variant) if override_url else
              (substore_variant_url(config['substore_url'], variant)
               if path == 'sub-store' else variant_url(config['url'], variant)))
    update_url = None
    if variant in ('stash', 'stash-modern', 'stash-legacy'):
        update_url = stash_refresh.update_url('stash', config['url'])
    result, body = probe_profile(
        target, path, config['observer'], batch, ua,
        lambda data: checked_variant(data, variant, config['minimum_by_prefix'],
                                     country_prefixes=config.get('country_prefixes'),
                                     stash_update_url=update_url), timeout=timeout,
    )
    result['variant'] = variant
    if capture is not None and body is not None:
        capture[lkg_name] = body
    return result


def _policy_groups(body, nodes):
    sections = {}
    section = None
    for line in body.decode().splitlines():
        line = line.strip()
        if not line or line.startswith(('#', ';', '//')):
            continue
        if line.startswith('[') and line.endswith(']'):
            if line in sections:
                raise ValueError('duplicate policy section')
            section = sections[line] = []
        elif section is not None:
            section.append(line)
    if not {'[General]', '[Proxy Group]', '[Rule]'} <= sections.keys():
        raise ValueError('missing policy section')
    groups = {}
    builtins = {'DIRECT', 'REJECT', 'REJECT-DROP', 'PASS'}
    for line in sections['[Proxy Group]']:
        key, sep, members = line.partition('=')
        key = key.strip()
        if not sep or not key or key in groups or key in nodes or key in builtins:
            raise ValueError('invalid policy group')
        kind, *parts = [v.strip() for v in members.split(',')]
        choices = [v for v in parts if '=' not in v]
        if kind not in ('select', 'url-test', 'fallback', 'load-balance') or not choices or not all(choices):
            raise ValueError('invalid policy members')
        groups[key] = choices
    allowed = nodes | groups.keys() | builtins
    if any(member not in allowed for members in groups.values() for member in members):
        raise ValueError('unknown policy member')
    pending = {key: set(choices) & groups.keys() for key, choices in groups.items()}
    while pending:
        ready = [k for k, refs in pending.items() if not refs & pending.keys()]
        if not ready:
            raise ValueError('cycle in policy groups')
        for key in ready:
            del pending[key]
    rules = []
    for line in sections['[Rule]']:
        fields = [v.strip() for v in line.split(',')]
        if fields[-1] == 'no-resolve':
            fields.pop()
        if len(fields) < 2 or fields[-1] not in allowed:
            raise ValueError('unknown policy rule target')
        rules.append(fields)
    if (not rules or rules[-1][0] != 'FINAL' or len(rules[-1]) != 2
            or sum(rule[0] == 'FINAL' for rule in rules) != 1
            or not any(rule[0] == 'DOMAIN-SET' and len(rule) == 3 for rule in rules)
            or ['GEOIP', 'CN', 'DIRECT'] not in rules):
        raise ValueError('missing or invalid policy rules')
    return {k: v for k, v in groups.items() if k.startswith('地区-')}


def _transport(node):
    """Compare shared YAML transport fields without exposing endpoint data."""
    sni = {host(node[k]) for k in ('sni', 'servername') if k in node}
    if len(sni) > 1:
        raise ValueError('conflicting TLS names')
    opts = ('ws-opts', 'xhttp-opts', 'grpc-opts', 'reality-opts', 'flow', 'obfs',
            'obfs-password', 'plugin', 'plugin-opts', 'cipher', 'alpn')
    return (node.get('network') or 'tcp', node.get('tls', False), sni.pop() if sni else '',
            node.get('skip-cert-verify', False), node.get('encryption') or 'none',
            tuple(node.get(k) for k in opts))


def _check_xhttp(node, line):
    if node.get('type') != 'vless':
        return
    opts = node.get('xhttp-opts')
    query = urllib.parse.parse_qs(urlsplit(line).query, keep_blank_values=True)
    if not opts and 'xhttp' not in query.get('type', []):
        return
    if not isinstance(opts, dict) or node.get('network') != 'xhttp':
        raise ValueError('XHTTP network mismatch')
    expected = {'type': 'xhttp', 'sni': node.get('servername') or node.get('sni') or '',
                'security': 'tls' if node.get('tls') else 'none',
                'mode': opts.get('mode') or 'auto', 'host': opts.get('host') or '',
                'path': opts.get('path') or '/'}
    defaults = {'mode': 'auto', 'path': '/', 'security': 'none'}
    if any(query.get(k, [defaults.get(k, '')]) != [v] for k, v in expected.items()):
        raise ValueError('XHTTP URI mismatch')


def validate_matrix(config, captured):
    """Verify membership across clients and exact country URI projections, including credentials."""
    mapping = config['country_prefixes']
    labels = {cc: '地区-' + config.get('country_labels', {}).get(cc, COUNTRY_LABELS.get(cc, cc.upper()))
              for cc in mapping}
    if len(set(labels.values())) != len(labels):
        raise ValueError('ambiguous country label')
    lines, names = decode_uri_lines(captured['shadowrocket.txt'])
    if not all(names) or len(set(names)) != len(names):
        raise ValueError('duplicate or empty unified name')
    expected = {}
    for cc, prefixes in mapping.items():
        members = {n: uri for n, uri in zip(names, lines) if n.startswith(tuple(prefixes))}
        uris, country_names = decode_uri_lines(captured[f'shadowrocket-{cc}.txt'])
        if not members or len(uris) != len(members) or dict(zip(country_names, uris)) != members:
            raise ValueError('country URI projection mismatch')
        expected[labels[cc]] = set(members)
    if set.union(*expected.values()) != set(names):
        raise ValueError('unassigned unified node')

    # The same check protects staging, current HA captures and restore drills.
    ordered = {labels[cc] for cc in ('jp','us') if cc in labels
               and any('-T-CF-' in n for n in expected[labels[cc]])}
    policy = []
    intervals = set()
    for line in captured['shadowrocket-config.conf'].decode().splitlines():
        name, sep, spec = line.partition('=')
        if sep and name.strip() in ordered:
            kind, *args = [s.strip() for s in spec.split(',')]
            periods = [v for v in args if v.startswith('interval=')]
            if len(periods)!=1 or periods[0] not in ('interval=900','interval=1800'):
                raise ValueError('missing or invalid regional interval')
            intervals.add(int(periods[0].split('=')[1]))
            policy.append(dict(name=name.strip(), type=kind,
                               proxies=[s for s in args if '=' not in s]))
    check_direct_first(policy, ordered, shadowrocket=True)

    def check_groups(groups, wanted):
        expected_groups = {key: group & wanted for key, group in expected.items()}
        if set(groups) != set(expected_groups):
            raise ValueError('missing or unexpected regional group')
        for key, members in expected_groups.items():
            if not members or len(groups[key]) != len(members) or set(groups[key]) != members:
                raise ValueError('regional members mismatch')

    check_groups(_policy_groups(captured['shadowrocket-config.conf'], set(names)), set(names))
    wanted = set(names)
    endpoints = {name: uri_identity(line) for name, line in zip(names, lines)}
    transports = {}
    compatible = {}
    for fmt in ('clash', 'stash-modern', 'stash-legacy'):
        if fmt.startswith('stash') and config.get('url'):
            stash_refresh.check(captured[fmt + '.yaml'].decode(), stash_refresh.update_url('stash', config['url']))
        profile = yaml.safe_load(captured[fmt + '.yaml'])
        nodes = {p['name']: p for p in profile['proxies']}
        if set(nodes) != wanted or len(nodes) != len(profile['proxies']):
            raise ValueError('client projection mismatch')
        groups = {g['name']: g['proxies'] for g in profile['proxy-groups'] if g['name'].startswith('地区-')}
        check_groups(groups, wanted)
        check_direct_first(profile['proxy-groups'], ordered)
        for g in profile['proxy-groups']:
            if g['name'] in ordered and (len(intervals)!=1 or g.get('interval') not in intervals):
                raise ValueError('regional interval mismatch')
        if any(yaml_identity(node) != endpoints[n] for n, node in nodes.items()):
            raise ValueError('client endpoint mismatch')
        if fmt == 'clash':
            transports = {n: _transport(node) for n, node in nodes.items()}
            for name, line in zip(names, lines):
                _check_xhttp(nodes[name], line)
        elif any(_transport(node) != transports[n] for n, node in nodes.items()):
            raise ValueError('client transport mismatch')
        if fmt == 'stash-modern':
            compatible = {n: yaml_endpoint(node) for n, node in nodes.items() if legacy_stash_supported(node)}
            wanted = set(compatible)
        elif fmt == 'stash-legacy' and any(yaml_endpoint(node) != compatible[n] for n, node in nodes.items()):
            raise ValueError('legacy Stash endpoint mismatch')


def delivery_status(results, variants):
    rows = [r for r in results + variants if r.get('path') in ('public', 'original-download')]
    if not rows or any(not (r.get('passed') or (r.get('servable') and r.get('stage') == 'static_fallback')) for r in rows):
        return 'unconfirmed' if not rows or any(r.get('stage') == 'batch_deadline' for r in rows) else 'failed'
    return 'fallback' if any(r.get('stage') == 'static_fallback' for r in rows) else 'live'


def emit(row):
    print(json.dumps(row, separators=(',', ':')), flush=True)


def _probe(config, path, batch, deadline, *, variant=None, capture=None, override_url=None):
    first = None
    for attempt in (1, 2):
        remaining = int(deadline - time.monotonic())
        if remaining < 2:
            row = {'batch': batch, 'observer': config['observer'], 'path': path,
                   'passed': False, 'stage': 'batch_deadline'}
            if variant:
                row['variant'] = variant
        elif variant:
            row = measure_variant(config, path, batch, timeout=min(12, remaining - 1), variant=variant,
                                  capture=capture, override_url=override_url)
        else:
            row = measure(config, path, batch, timeout=min(12, remaining - 1))
        row['attempt'] = attempt
        if first is not None:
            row.update(first_attempt=first, recovered=row['passed'])
        # Never defer first-attempt evidence until the end of a slow batch.
        emit(row)
        if attempt == 2 or row['passed'] or row['stage'] not in (
                'dns', 'dns_or_connect', 'connect', 'tls', 'first_byte', 'body_transfer', 'http_status', 'probe_deadline'):
            return row
        if row['stage'] == 'http_status' and row.get('http_status') not in (502, 503, 504, 522, 523, 524):
            return row
        if deadline - time.monotonic() < 4:
            return row
        first = row.copy()
        time.sleep(.5)


def main(config_path, state, force=False, *, lkg_dir=None, countries=(), probe_matrix=False, direct_url=None):
    try:
        config = read_config(config_path)
        matrix = bool(probe_matrix or lkg_dir)
        if matrix and ('country_prefixes' in config or (lkg_dir and countries)):
            if sorted(countries) != sorted(config.get('country_prefixes', {})):
                raise ValueError('missing or inconsistent country configuration')
        lkg_missing = bool(lkg_dir) and not (Path(lkg_dir) / 'active').is_dir()
        with lock(state.with_suffix('.lock')):
            now = time.time()
            if state.exists() and not force:
                previous = json.loads(state.read_text())
                failed = previous.get('passed') is False
                if lkg_dir and not failed:
                    import unified_lkg
                    failed = not (previous.get('staged') and
                                  unified_lkg.published(Path(lkg_dir).parent, previous.get('batch')))
                interval = FAILURE_INTERVAL if failed else INTERVAL
                if (failed or not lkg_missing) and 0 <= now - previous['last_started'] < interval:
                    return 0
            paths = ['public']
            if config['observer'] == 'us':
                paths.append('caddy-origin')
            if 'substore_url' in config:
                paths.append('sub-store')
            batch = uuid.uuid4().hex
            deadline = time.monotonic() + BATCH_BUDGET
            # Keep the reads close together without tripling a cold-source cache miss.
            results = [_probe(config, path, batch, deadline) for path in paths]
            successful = all(item['passed'] for item in results)
            consistent = len({r['profile_sha256'] for r in results}) == 1 if successful and len(results)>1 else None
            variants = []
            captured = {}
            if matrix:
                ordered = ['clash', 'stash-modern', 'stash-legacy', 'shadowrocket', 'shadowrocket-config'] + [
                    f'shadowrocket-{c}' for c in countries
                ]
                for fmt in ordered:
                    variants.append(_probe(config, 'public', batch, deadline, variant=fmt, capture=captured))
                    if fmt in ('stash-modern', 'stash-legacy') and config.get('original_stash_url'):
                        variants.append(_probe(config, 'original-download', batch, deadline, variant=fmt))
                    if direct_url:
                        variants.append(_probe(config, 'direct-origin', batch, deadline, variant=fmt,
                                               override_url=direct_url))
            variants_ok = all(item['passed'] for item in variants)
            reason = None
            if variants_ok and matrix:
                # Each original entry must render the same profile as its public counterpart.
                hashes = {row['variant']: row['profile_sha256'] for row in variants if row['path'] == 'public'}
                if (successful and hashes['clash'] != results[0]['profile_sha256']) or any(
                        row['profile_sha256'] != hashes[row['variant']] for row in variants):
                    reason = 'profile_mismatch'
                elif 'country_prefixes' in config:
                    try:
                        validate_matrix(config, captured)
                    except (ValueError, TypeError, KeyError, IndexError, yaml.YAMLError):
                        reason = 'country_or_client_projection'
                variants_ok = reason is None
            passed = successful and consistent is not False and variants_ok
            if passed and time.monotonic() >= deadline:
                passed, reason = False, 'batch_deadline'
            if passed and lkg_dir:
                import unified_lkg
                try:
                    unified_lkg.stage(Path(lkg_dir), captured, batch, int(now))
                except (OSError, ValueError, RuntimeError):
                    passed, reason = False, 'stage_failed'
            delivery = delivery_status(results, variants)
            if reason in ('profile_mismatch', 'country_or_client_projection'):
                delivery = 'invalid'
            fallback_only = (delivery == 'fallback' and reason is None and consistent is not False
                             and all(r.get('passed') or (r.get('stage') == 'static_fallback' and r.get('servable'))
                                     for r in results + variants))
            summary = {'batch': batch, 'passed': passed, 'profile_consistent': consistent,
                       'delivery': delivery, 'fresh': passed, 'fallback_only': fallback_only,
                       'variants_passed': variants_ok if variants else None,
                       'staged': bool(passed and lkg_dir), 'recovered': sum(
                           row.get('recovered', False) for row in results + variants)}
            if lkg_dir:
                summary['candidate_passed'] = passed
                summary['publication_receipt'] = unified_lkg.RECEIPT if passed else None
            if reason:
                summary['reason'] = reason
            payload = {'last_started': now, **summary, 'observations': results}
            if variants:
                payload['variants'] = variants
            save(state, payload)
        emit({'event': 'subscription-health-batch', **summary})
        # A validated fallback can serve clients but must never refresh its own TTL.
        return 0 if summary['passed'] or summary['fallback_only'] else 1
    except Exception as error:
        emit({'passed': False, 'stage': 'setup', 'error_type': type(error).__name__})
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
        import unified_lkg
        emit(unified_lkg.sync(*args.sync_lkg))
        raise SystemExit(0)
    if args.config is None or args.state is None:
        parser.error('config and state are required unless --sync-lkg is used')
    countries = [c.strip().lower() for c in args.countries.split(',') if c.strip()]
    raise SystemExit(main(args.config, args.state, force=args.force, lkg_dir=args.lkg_dir,
                          countries=countries, probe_matrix=args.probe_matrix, direct_url=args.direct_url))

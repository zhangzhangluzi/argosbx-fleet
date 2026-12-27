#!/usr/bin/env python3
"""Verify the existing private seven-region subscription and report regressions."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from contextvars import ContextVar
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import time
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit
from urllib.request import Request, urlopen
from uuid import uuid4

import yaml

import bestcf_source
import stash_refresh
from dns_policy import shadowrocket_play_policy
from seven_consistency import compare_members, host, uri_endpoint, vless_endpoint, yaml_endpoint
import seven_lkg
from storage import atomic, lock, save
from subscription_health import checked_variant, decode_uri_lines, legacy_stash_supported, probe_profile, read_config

STATE = Path('/var/lib/sub-store/sub-store.json')
ORIGIN = 'http://127.0.0.1:3001'
BASE = ORIGIN + seven_lkg.COLLECTION
HISTORY = Path('/var/lib/argosbx-seven-health/last.json')
CADDY_CONFIG = Path('/etc/caddy-sub/Caddyfile')
HEALTH_CONFIG = Path('/etc/argosbx-fleet/subscription-health.json')
MAX_BODY = 8 * 1024 * 1024
JAPAN = '地区-日本自建'
REGIONS = tuple('地区-' + label for label in ('香港', '台湾', '新加坡', '日本', '美国', '韩国', '日本自建'))
# The historical collection slug is also used for installations with T26 retired.
SIX_ONLY = Path('/etc/argosbx-six-regions').is_file()
if SIX_ONLY:
    REGIONS = tuple(region for region in REGIONS if region != JAPAN)
REGION_PREFIXES = tuple(zip(REGIONS, ('HK-', 'TW-', 'SG-', 'JP-', 'US-', 'KR-')))
JAPAN_HOST = bestcf_source.JAPAN_HOST
STANDARD = '地区-日本Ⅱ'
if SIX_ONLY and Path('/etc/argosbx-t26-standard').is_file():
    REGIONS += (STANDARD,)
    REGION_PREFIXES += ((STANDARD, 'T26-'),)

_REGION_MODE = ContextVar('fleet_recovery_region_mode', default=None)
REGION_MODES = ('legacy', 'six', 'standard')


def current_region_mode():
    override = _REGION_MODE.get()
    if override is not None:
        return override
    return 'standard' if SIX_ONLY and STANDARD in REGIONS else 'six' if SIX_ONLY else 'legacy'


def region_names():
    mode = _REGION_MODE.get()
    if mode is None:
        return REGIONS
    base = tuple('地区-' + label for label in ('香港', '台湾', '新加坡', '日本', '美国', '韩国'))
    return base + ((JAPAN,) if mode == 'legacy' else (STANDARD,) if mode == 'standard' else ())


def region_prefixes():
    if _REGION_MODE.get() is None:
        return REGION_PREFIXES
    base = tuple(zip(region_names()[:6], ('HK-', 'TW-', 'SG-', 'JP-', 'US-', 'KR-')))
    return base + (((STANDARD, 'T26-'),) if current_region_mode() == 'standard' else ())


@contextmanager
def use_region_mode(mode):
    if mode not in REGION_MODES:
        raise ValueError('invalid region mode')
    token = _REGION_MODE.set(mode)
    try:
        yield
    finally:
        _REGION_MODE.reset(token)



class RefreshError(ValueError):
    def __init__(self, reason, **details):
        super().__init__(reason)
        self.details = {'reason': reason, **details}


def token_for_collection(state):
    return seven_lkg.share_token(state, 'external-seven', 'col')


def named(items, kind):
    if not isinstance(items, list) or any(not isinstance(item, dict) or
            not isinstance(item.get('name'), str) or not item['name'].strip() for item in items):
        raise RefreshError('invalid-' + kind)
    names = {item['name']: item for item in items}
    if len(names) != len(items):
        raise RefreshError('duplicate-' + kind, duplicates=len(items) - len(names))
    return names


def profile(body):
    if not 0 < len(body) <= MAX_BODY:
        raise RefreshError('invalid-profile-size')
    doc = yaml.safe_load(body)
    if not isinstance(doc, dict):
        raise RefreshError('invalid-profile')
    return doc, named(doc.get('proxies'), 'node'), named(doc.get('proxy-groups'), 'group')


def members_of(group, groups, nodes):
    if group not in groups:
        raise RefreshError('missing-region', region=group)
    members = groups[group].get('proxies')
    if not isinstance(members, list) or not members:
        raise RefreshError('empty-region', region=group)
    if any(not isinstance(name, str) or name not in nodes for name in members):
        raise RefreshError('invalid-member', region=group)
    if len(members) != len(set(members)):
        raise RefreshError('duplicate-member', region=group)
    return members


def check_partition(members, variant, nodes=None):
    """Each user-visible node belongs to exactly one region, including after projection."""
    seen = Counter(name for region in members.values() for name in region)
    unassigned = set(nodes or ()) - seen.keys()
    if nodes:
        # Historical chain exports also have internal dialers. Only allow
        # dialers actually used by a verified Japan chain, never prefix alone.
        dialers = {nodes[name].get('dialer-proxy') for name in members.get(JAPAN, ())}
        unassigned = {n for n in unassigned if not (n.startswith('CF入口-') and n in dialers)}
    overlap = sum(count > 1 for count in seen.values())
    if unassigned or overlap:
        raise RefreshError('invalid-region-partition', variant=variant, unassigned=len(unassigned),
                           overlap=overlap)


def regions_of(nodes, groups, variant):
    members = {region: members_of(region, groups, nodes) for region in region_names()}
    check_partition(members, variant, nodes)
    return members


def check_japan(nodes, groups, *, stash=False):
    if JAPAN not in region_names():
        if STANDARD in region_names():
            for name in members_of(STANDARD, groups, nodes):
                row = nodes[name]
                if (not name.startswith('T26-T-') or row.get('type') != 'vless'
                        or row.get('network') != 'ws' or not row.get('tls')
                        or row.get('dialer-proxy') or row.get('underlying-proxy')
                        or (row.get('servername') or row.get('sni')) not in (JAPAN_HOST, 't26.yungu.ccwu.cc')
                        or row.get('ws-opts', {}).get('headers', {}).get('Host') != (row.get('servername') or row.get('sni'))):
                    raise RefreshError('invalid-standard-source')
        if JAPAN in groups or any((JAPAN_HOST in str(row) and not (
                STANDARD in region_names() and name in groups[STANDARD]['proxies'])) or 'JP-T-v4-CF-自建-' in name
                                  for name, row in nodes.items()):
            raise RefreshError('retired-source-present')
        regions_of(nodes, groups, 'six-region')
        return 0, 0
    entries = {name for name in nodes if name.startswith('CF入口-')}
    exits = [nodes[name] for name in members_of(JAPAN, groups, nodes)]
    if groups[JAPAN].get('interval') != 1800:
        raise RefreshError('invalid-japan-interval', region=JAPAN)
    if entries:
        if any(not p.get('reality-opts') or p.get('dialer-proxy') not in entries for p in exits):
            raise RefreshError('invalid-japan-chain', region=JAPAN)
        return len(entries), len(exits)
    for node in exits:
        ws = node.get('ws-opts') or {}
        # Sub-Store 2.46.1 renders VLESS TLS names as sni for Stash.
        # A second field must agree. Clash still needs servername.
        expected = node.get('servername', node.get('sni') if stash else None)
        if (node.get('type') != 'vless' or node.get('network') != 'ws' or node.get('tls') is not True or
                expected != JAPAN_HOST or node.get('sni', JAPAN_HOST) != JAPAN_HOST or
                node.get('skip-cert-verify') is True or
                ws.get('path') != '/' or ws.get('headers', {}).get('Host') != JAPAN_HOST or
                {'reality-opts', 'dialer-proxy', 'underlying-proxy', 'flow'} & node.keys()):
            raise RefreshError('invalid-japan-transport', region=JAPAN)
    return len(exits), len(exits)


def check(body):
    _, nodes, groups = profile(body)
    return check_japan(nodes, groups)


def check_preferred(source, nodes, groups):
    """Compare the selected shared input to Clash before using Clash as the six-format reference."""
    expected = Counter(source['endpoints'])
    actual = Counter((host(nodes[name].get('server')), int(nodes[name].get('port') or 0))
                     for name in members_of(JAPAN, groups, nodes))
    if not expected or source['nodes'] != expected.total() or expected != actual:
        raise RefreshError('preferred-source-mismatch', region=JAPAN, expected=source['nodes'],
                           observed=actual.total(), missing=(expected - actual).total(),
                           extra=(actual - expected).total())


def fetch(token, *, target='ClashMeta', agent='FlClash/0.8.99', base=BASE, headers_out=None):
    query = {'token': token}
    if target:
        query['target'] = target
    req = Request(base + '?' + urlencode(query), headers={'User-Agent': agent})
    with urlopen(req, timeout=15) as response:
        body = response.read(MAX_BODY + 1)
        if headers_out is not None:
            values = {}
            for name in seven_lkg.HEADER_NAMES:
                entries = response.headers.get_all(name, [])
                if len(entries) > 1:
                    raise ValueError('ambiguous seven-region response header')
                if entries:
                    values[name] = entries[0]
            validated = seven_lkg.validate_response_headers(values)
            headers_out.clear()
            headers_out.update(validated)
        return body


def fingerprint(key, value):
    raw = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':')).encode()
    return hmac.new(key, raw, hashlib.sha256).hexdigest()


def observation(nodes, groups, key, *, prior=False):
    observed = {}
    for group in region_names():
        if prior and group == STANDARD and group not in groups:
            continue
        observed[group] = [
            [fingerprint(key, name), fingerprint(key, {k: nodes[name].get(k) for k in (
                'server', 'port', 'type', 'network', 'servername', 'ws-opts', 'dialer-proxy')})]
            for name in members_of(group, groups, nodes)
        ]
    return observed


def compare(previous, observed):
    changes = {}
    for group, current in observed.items():
        old = previous.get(group)
        if old is None or old == current:
            continue
        before, after = dict(old), dict(current)
        shared = before.keys() & after.keys()
        changes[group] = {
            'before': len(old), 'after': len(current),
            'added': len(after.keys() - before.keys()), 'removed': len(before.keys() - after.keys()),
            'entrances_changed': sum(before[name] != after[name] for name in shared),
            'order_changed': ([name for name, _ in old if name in shared] !=
                              [name for name, _ in current if name in shared]),
        }
    return changes


def log(event, **fields):
    print(json.dumps({'event': event, **fields}, ensure_ascii=False), flush=True)


def state_key(history):
    path = history.with_suffix('.key')
    if not path.exists():
        atomic(path, secrets.token_bytes(32))
    return path.read_bytes()


def policy_members(body, *, strict=True):
    checked_variant(body, 'shadowrocket-config', {})
    text = body.decode('utf-8')
    if shadowrocket_play_policy(text) != text:
        raise RefreshError('shadowrocket-play-policy-missing')
    section = text.split('[Proxy Group]\n', 1)[1].split('\n[', 1)[0]
    groups = {}
    for line in section.splitlines():
        name, _, entries = line.partition(' = ')
        if name == JAPAN and JAPAN not in region_names():
            raise RefreshError('retired-policy-present')
        if name not in region_names():
            continue
        if name in groups:
            raise RefreshError('duplicate-group', region=name)
        names = entries.split(', url=', 1)[0].split(', ')[1:]
        if any(not member.strip() for member in names) or len(names) != len(set(names)):
            raise RefreshError('invalid-policy-members', region=name)
        groups[name] = names
    if strict:
        check_partition(groups, 'shadowrocket-config')
    return groups


def policy_counts(body):
    return {region: len(names) for region, names in policy_members(body).items()}


def uri_members(body, *, strict=True):
    lines, names = decode_uri_lines(body)
    if not all(names) or len(names) != len(set(names)):
        raise RefreshError('invalid-or-duplicate-uri-node')
    members = {region: {} for region in region_names()}
    for line, name in zip(lines, names):
        url = urlsplit(line)
        options = parse_qs(url.query) if url.scheme == 'vless' else {}
        if STANDARD in members and name.startswith('T26-T-'):
            members[STANDARD][name] = line
        elif JAPAN_HOST in options.get('sni', ()) or JAPAN_HOST in options.get('host', ()):
            if JAPAN not in members:
                raise RefreshError('retired-uri-present')
            members[JAPAN][name] = line
        else:
            for group, prefix in region_prefixes():
                if name.startswith(prefix):
                    members[group][name] = line
                    break
    if strict:
        unassigned = len(names) - sum(len(items) for items in members.values())
        if unassigned:
            raise RefreshError('invalid-uri-partition', unassigned=unassigned)
    return members


def uri_counts(body):
    return {region: len(names) for region, names in uri_members(body).items()}


def compare_formats(nodes, groups, bodies):
    reference = regions_of(nodes, groups, 'clash')
    results = {}
    for variant, body in bodies.items():
        if variant == 'clash':
            continue
        if variant.startswith('stash-'):
            _, exported, exported_groups = profile(body)
            members = regions_of(exported, exported_groups, variant)
            expected = {
                region: {name: yaml_endpoint(nodes[name]) for name in names
                         if variant != 'stash-legacy' or legacy_stash_supported(nodes[name])}
                for region, names in reference.items()
            }
            actual = {
                region: {name: yaml_endpoint(exported[name]) for name in members[region]} for region in region_names()
            }
        elif variant == 'shadowrocket-config':
            policy = policy_members(body)
            expected = {region: dict.fromkeys(names) for region, names in reference.items()}
            actual = {region: dict.fromkeys(policy.get(region, ())) for region in region_names()}
        else:
            try:
                exported = uri_members(body)
            except RefreshError as error:
                error.details['variant'] = variant
                raise
            expected = {region: {name: vless_endpoint(nodes[name]) for name in names}
                        for region, names in reference.items()}
            actual = {region: {name: uri_endpoint(uri) for name, uri in items.items()}
                      for region, items in exported.items()}
        results[variant] = {
            region: compare_members(expected[region], actual[region], endpoints=variant != 'shadowrocket-config',
                                    aliases=variant == 'raw' and region == JAPAN)
            for region in region_names()
        }
    return results


def variant_counts(body, variant, *, strict=True):
    if variant.startswith('stash-'):
        checked_variant(body, variant, {})
        doc, nodes, groups = profile(body)
        check_japan(nodes, groups, stash=True)
        dns = doc['dns']['nameserver-policy']
        required = 'geosite:cn' if variant == 'stash-legacy' else 'rule-set:国内域名'
        if required not in dns:
            raise RefreshError('invalid-stash-version-policy')
        if strict:
            return {r: len(m) for r, m in regions_of(nodes, groups, variant).items()}
        return {region: len(members_of(region, groups, nodes)) for region in region_names()}
    if variant == 'shadowrocket-config':
        return {r: len(m) for r, m in policy_members(body, strict=strict).items()}
    return {r: len(m) for r, m in uri_members(body, strict=strict).items()}


def capture_variants(body, state, token, expected, *, headers_out=None, frozen=None):
    tokens = {
        seven_lkg.COLLECTION: token,
        seven_lkg.POLICY: seven_lkg.share_token(state, 'external-seven-shadowrocket-config', 'file'),
    }
    try:
        checked_variant(body, 'clash', {})
        _, clash_nodes, clash_groups = profile(body)
        legacy_expected = {
            region: sum(legacy_stash_supported(clash_nodes[name])
                        for name in members_of(region, clash_groups, clash_nodes))
            for region in expected
        }
    except (KeyError, TypeError, ValueError, yaml.YAMLError) as error:
        raise RefreshError('invalid-variant', variant='clash', error_type=type(error).__name__) from None

    def capture(variant):
        path, _, target, agent = seven_lkg.VARIANTS[variant]
        metadata = {}
        options = {} if headers_out is None else {'headers_out': metadata}
        if frozen is None:
            data = fetch(tokens[path], target=target, agent=agent, base=ORIGIN + path, **options)
        else:
            data, metadata = frozen[variant]
        try:
            # Extra/overlapping entries withhold publication in compare_formats.
            # Do not mark a previously verified snapshot as degraded for that.
            counts = variant_counts(data, variant, strict=False)
            reference_counts = legacy_expected if variant == 'stash-legacy' else expected
            for region, count in reference_counts.items():
                seen = counts.get(region, 0)
                if not seen or 2 * seen <= count:
                    raise RefreshError('incomplete-variant-region', region=region, before=count, after=seen)
        except RefreshError as error:
            error.details['variant'] = variant
            raise
        except (KeyError, TypeError, ValueError, yaml.YAMLError) as error:
            raise RefreshError('invalid-variant', variant=variant, error_type=type(error).__name__) from None
        return variant, data, metadata

    with ThreadPoolExecutor(max_workers=2) as pool:
        captured = list(pool.map(capture, (name for name in seven_lkg.VARIANTS if name != 'clash')))
    bodies = {variant: data for variant, data, _ in captured}
    bodies['clash'] = body
    if headers_out is not None:
        metadata = {'clash': headers_out.get('clash', {})}
        metadata.update({variant: values for variant, _, values in captured})
        validated = seven_lkg.validate_snapshot_headers(metadata)
        headers_out.clear()
        headers_out.update(validated)
    return bodies, tokens


def differences(comparisons):
    for variant in sorted(seven_lkg.VARIANTS.keys() - {'clash'}):
        for region in region_names():
            row = comparisons.get(variant, {}).get(region)
            keys = ('missing','extra','endpoint_changes','endpoints_unchecked')
            if not row or any(type(row.get(k)) is not int for k in keys):
                yield variant, region, {'incomplete':True}
            elif any(row[k] for k in keys):
                yield variant, region, {k:row[k] for k in keys}


def formats_consistency(comparisons):
    regions = set(region_names())
    if (comparisons.keys() != seven_lkg.VARIANTS.keys() - {'clash'}
            or any(rows.keys() != regions for rows in comparisons.values())):
        return None
    metrics = ('missing', 'extra', 'endpoint_changes', 'endpoints_unchecked')
    counts = [row.get(field) for rows in comparisons.values() for row in rows.values() for field in metrics]
    if any(type(value) is not int or value < 0 for value in counts):
        return None
    return not any(counts)


def record_observation(history, batch, now, counts, previous, comparisons, cache, published, *,
                       rendered=False, delivery=None):
    """Persist an observation-only baseline separate from the existing release checks."""
    location = history.with_suffix('.p1.json')
    old = json.loads(location.read_text()) if location.exists() else {'schema': 1}
    if old.get('schema') != 1:
        raise ValueError('unknown seven-region observation schema')
    samples = {'clash': counts} if counts else {}
    samples.update({variant: {region: row['observed'] for region, row in rows.items()}
                    for variant, rows in comparisons.items()})
    consistent = formats_consistency(comparisons) if counts.keys() == set(region_names()) else None
    reference = old.get('reference')
    initialized = (reference is None and published and consistent is True
                   and all(counts[region] >= len(rows) for region, rows in previous.items() if region in counts))
    if initialized:
        version = json.loads(Path(__file__).with_name('versions.json').read_text())['version']
        reference = {'recorded_at': now, 'version': version, 'counts': samples}
    latest = old.get('latest_observed', {}).copy()
    retired = old.get('retired', {})
    if reference and published and consistent is True and set(counts) == set(region_names()):
        active = set(region_names())
        for kind, variants in [('counts', reference['counts']), ('observed', latest)]:
            for variant, groups in variants.items():
                for key in groups.keys() - active:
                    retired.setdefault(kind, {}).setdefault(variant, {})[key] = groups.pop(key)
                for key in active - groups.keys():
                    archived = retired.get(kind, {}).get(variant, {})
                    if key in archived:
                        groups[key] = archived.pop(key)
    drops, recoveries = {}, {}
    if reference:
        for variant, groups in samples.items():
            previous_rows = latest.get(variant, {})
            latest[variant] = previous_rows.copy()
            for region, count in groups.items():
                if region == STANDARD and region not in reference['counts'][variant]:
                    # Add a baseline for the new source only after a verified publication.
                    if not published or consistent is not True or count <= 0:
                        continue
                    reference['counts'][variant][region] = count
                initial = reference['counts'][variant][region]
                before = previous_rows.get(region, {})
                previous_count = before.get('observed', count)
                streak = before.get('declines', 0)
                if count < previous_count:
                    streak += 1
                elif count != before.get('observed') or now - before.get('counted_at', 0) >= 1800:
                    streak = 0
                counted_at = (before.get('counted_at', now)
                              if count == before.get('observed') and streak else now)
                # Legacy observations already warned on every recorded drop.
                alerted_low = before.get('alerted_low', min(initial, before.get('observed', initial)))
                row = {
                    'reference': initial, 'observed': count, 'declines': streak, 'counted_at': counted_at,
                    'loss_percent': round(100 * max(0, initial - count) / initial, 1),
                }
                if count < alerted_low:
                    drops.setdefault(variant, {})[region] = row
                    alerted_low = count
                elif count >= initial:
                    if alerted_low < initial:
                        recoveries.setdefault(variant, {})[region] = {
                            'reference': initial, 'observed': count,
                            'previous': previous_count, 'lowest': alerted_low,
                        }
                    alerted_low = initial
                latest[variant][region] = {**row, 'alerted_low': alerted_low}
    snapshot = seven_lkg.snapshot_status(cache) if cache is not None else None
    retained = bool(snapshot and snapshot['available'] and not published)
    published_batch = batch if published else None
    if retained:
        published_batch = snapshot.get('batch') or old.get('published_batch') or (
            old.get('batch') if old.get('published') else None)
    status = {'renderer_complete': rendered, 'published': published, 'snapshot': snapshot,
              'previous_retained': retained, 'published_batch': published_batch, 'delivery': delivery}
    # A partial round leaves unsampled formats untouched and visible as missing.
    log('seven-region-observation', batch=batch, mode='observe', counts=samples,
        reference_at=reference['recorded_at'] if reference else None, reference_initialized=initialized,
        formats_consistent=consistent, **status)
    if consistent is not True:
        # Keep the useful difference below journald's line limit. No names,
        # credentials, URIs or raw endpoint values.
        for variant, region, changes in differences(comparisons):
            log('seven-region-difference', batch=batch, level='warning',
                variant=variant, region=region, **changes)
    if comparisons:
        log('seven-region-format-consistency', batch=batch, level='info' if consistent else 'warning',
            formats=comparisons, policy_coverage='membership')
    save(location, {'schema': 1, 'reference': reference, 'checked_at': now, 'batch': batch,
                    'latest_observed': latest, 'retired': retired, 'formats_consistent': consistent, 'differences': list(differences(comparisons)) if consistent is not True else [], **status})
    scope = {'scope': 'observation', 'published': published, 'published_batch': published_batch,
             'current_delivery': all(row['current_delivery'] for row in delivery.values()) if delivery else None}
    if drops:
        log('seven-region-reference-drop', batch=batch, level='warning', formats=drops, **scope)
    if recoveries:
        log('seven-region-reference-recovered', batch=batch, level='info', formats=recoveries, **scope)


def delivery_probe(url, path, batch, agent, variant, expected, published):
    """Separate transport success from equality with this batch, even on fallback."""
    observed = None

    def validate(body):
        nonlocal observed
        kind = 'shadowrocket' if variant == 'raw' else variant
        digest, count = checked_variant(body, kind, {})
        if variant == 'clash':
            _, nodes, groups = profile(body)
            check_japan(nodes, groups)
            regions_of(nodes, groups, variant)
        else:
            counts = variant_counts(body, variant)
            if not all(counts.get(region) for region in region_names()):
                raise RefreshError('incomplete-variant-regions')
            count = sum(counts.values())
        observed = digest
        return digest, count

    result, _ = probe_profile(url, path, 'us', batch, agent, validate, timeout=5,
                              fallback_source=seven_lkg.FALLBACK_SOURCE,
                              primary_source=seven_lkg.PRIMARY_SOURCE)
    # The content can equal a retained snapshot when nothing changed. Do not
    # report that as a fresh publication, or replace the old latency cohort.
    matches = observed == expected if observed is not None and expected is not None else None
    result.update(matches_rendered=matches, current_delivery=bool(
        published and matches and result['passed'] and result.get('stage') == 'static_primary'))
    return result


def trace_generations(rows, cache, variant):
    """Resolve opaque gateway IDs against the two retained raw file digests."""
    candidates = {}
    try:
        current = seven_lkg._latest(cache)
        others = sorted((p for p in cache.glob('gen-*') if p != current and not p.is_symlink()),
                        key=lambda p: p.stat().st_mtime, reverse=True)
        for role, folder in zip(('current', 'previous'), [current, *others[:1]]):
            if folder is None:
                continue
            meta = json.loads((folder / seven_lkg.MANIFEST).read_bytes())
            digest = meta['files'][seven_lkg.VARIANTS[variant][1]]
            if len(digest) == 64 and all(ch in '0123456789abcdef' for ch in digest):
                candidates[role] = dict(id=seven_lkg.generation_id(folder), sha256=digest)
    except (KeyError, OSError, TypeError, ValueError):
        pass
    for row in rows:
        row['snapshots'] = candidates
        row['body_matches'] = [k for k,v in candidates.items() if row.get('body_sha256') == v['sha256']]
        if row.get('stage') == 'complete':
            row.setdefault('bypass_reason', 'no_source_header')


def observe_paths(config_path, token, batch, source, *, database, previous_checked_at=0,
                  bodies=None, published=False, cache=seven_lkg.ROOT):
    config = read_config(config_path)
    if config['observer'] != 'us':
        return
    origin = urlsplit(config['url'])
    url = urlunsplit((origin.scheme, origin.netloc, seven_lkg.COLLECTION,
                     urlencode({'token': token, 'target': 'ClashMeta'}), ''))

    def expected_digest(variant):
        if not bodies or variant not in bodies:
            return None
        try:
            return checked_variant(bodies[variant], 'shadowrocket' if variant == 'raw' else variant, {})[0]
        except Exception as error:
            log('seven-region-digest-failed', batch=batch, level='warning', variant=variant,
                error_type=type(error).__name__)
            return None

    expected = expected_digest('clash')

    def check_path(path):
        return delivery_probe(url, path, batch, 'FlClash/0.9.1', 'clash', expected, published)

    def status(row):
        return {k: row.get(k) for k in ('stage', 'passed', 'servable', 'matches_rendered', 'current_delivery')}

    with ThreadPoolExecutor(max_workers=2) as pool:
        observations = list(pool.map(check_path, ('caddy-origin', 'public')))
    if cache is not None:
        trace_generations(observations, Path(cache), 'clash')
    delivery = {row['path']: status(row) for row in observations}
    log('seven-region-probe-batch', batch=batch, observations=[source, *observations],
        level='info' if all(row['current_delivery'] for row in observations) else 'warning')

    # Keep the original per-batch Clash comparison and sample only one additional public format per hour.
    slot = int(time.time()) // 1800
    if not source['passed'] or slot % 2 or (previous_checked_at and previous_checked_at // 1800 == slot):
        return delivery
    alternatives = tuple(name for name in seven_lkg.VARIANTS if name != 'clash')
    variant = alternatives[slot // 2 % len(alternatives)]
    share, _, target, agent = seven_lkg.VARIANTS[variant]
    try:
        query = {'token': (token if share == seven_lkg.COLLECTION else
                           seven_lkg.share_token(database, share.rsplit('/', 1)[-1], 'file'))}
        if target:
            query['target'] = target
        variant_url = urlunsplit((origin.scheme, origin.netloc, share, urlencode(query), ''))
        result = delivery_probe(variant_url, 'public', batch, agent, variant, expected_digest(variant), published)
    except Exception as error:
        # Missing policy authorization must not erase the already observed Clash pair.
        result = {'path': 'public', 'observer': 'us', 'batch': batch, 'stage': 'setup',
                  'passed': False, 'servable': False, 'current_delivery': False,
                  'matches_rendered': None, 'error_type': type(error).__name__}
    if cache is not None:
        trace_generations([result], Path(cache), variant)
    delivery['public/' + variant] = status(result)
    log('seven-region-format-probe', batch=batch, variant=variant, observation=result,
        level='info' if result['current_delivery'] else 'warning')
    return delivery


def validate_stash_updates(bodies, original_url, token):
    try:
        expected = stash_refresh.seven_url(original_url, token)
        for variant in ('stash-modern', 'stash-legacy'):
            stash_refresh.check_seven(bodies[variant], expected)
    except (ValueError, KeyError, TypeError):
        raise RefreshError('invalid-stash-refresh-address') from None


def refresh(state=STATE, history=HISTORY, *, cache=None, owner=None, probe_config=None, preferred_config=None,
            original_stash_url=None, freeze=False):
    history = Path(history)
    batch = uuid4().hex
    token = None
    counts, comparisons, bodies = {}, {}, {}
    published = rendered = observation_failed = False
    publication_warning = None
    delivery = None
    phase = 'read_state'
    with lock(history.with_suffix('.lock'), timeout=2):
        previous = json.loads(history.read_text()) if history.exists() else {}
        if cache is not None and owner is None:
            owner = (0, CADDY_CONFIG.stat().st_gid)
        try:
            database = json.loads(Path(state).read_text())
            token = token_for_collection(database)
            key = state_key(history)
            if cache is not None:
                # last.json on older versions could contain a withheld candidate. Also
                # recover from a crash between the directory exchange and history save.
                phase = 'previous_snapshot'
                previous_body = seven_lkg.published_clash(cache)
                if previous_body is not None:
                    _, prior_nodes, prior_groups = profile(previous_body)
                    previous['groups'] = observation(prior_nodes, prior_groups, key, prior=True)
                elif not previous.get('published_batch'):
                    previous['groups'] = {}
            if current_region_mode() == 'legacy' and preferred_config is not None:
                phase = 'preferred_source'
                try:
                    preferred = bestcf_source.refresh(preferred_config)
                except Exception as error:
                    log('seven-region-preferred-refresh-failed', batch=batch, level='warning',
                        error_type=type(error).__name__)
                    raise
                log('seven-region-preferred-source', batch=batch, nodes=preferred['nodes'],
                    checked_at=preferred['checked_at'])
            started = time.monotonic()
            metadata = {}
            phase = 'substore_clash_fetch'
            frozen = None
            cached_sources = []
            if freeze:
                import frozen_seven
                if cache is None or current_region_mode() != 'standard' or not original_stash_url:
                    raise ValueError('frozen inputs require standard private snapshots')
                phase = 'freeze_inputs'
                inputs_file = history.with_name('verified-inputs.json')
                doc, inputs, input_key = frozen_seven.freeze(database, inputs_file, batch, log)
                phase = 'isolated_render'
                frozen = frozen_seven.render(doc)
                body, metadata = frozen['clash']
                cached_sources = [name for name, row in inputs.items() if row['cached']]
            else:
                body = fetch(token, headers_out=metadata) if cache is not None else fetch(token)
            phase = 'clash_validation'
            _, nodes, groups = profile(body)
            entrances, exits = check_japan(nodes, groups)
            observed = observation(nodes, groups, key)
            counts = {k: len(v) for k, v in observed.items()}
            source_ms = round(1000 * (time.monotonic() - started), 1)
            bodies['clash'] = body
            changes = compare(previous.get('groups', {}), observed)
            if changes:
                log('seven-region-members', batch=batch, changes=changes)
            drops = {group: row for group, row in changes.items() if row['after'] < row['before']}
            if drops:
                log('seven-region-drop', batch=batch, level='warning', changes=drops)
            if any(2 * row['after'] <= row['before'] for row in drops.values()):
                raise RefreshError('material-node-drop', regions=list(drops))
            if current_region_mode() == 'legacy' and preferred_config is not None:
                check_preferred(preferred, nodes, groups)
            if cache is not None:
                headers = {'clash': metadata}
                phase = 'other_formats_fetch'
                bodies, tokens = capture_variants(body, database, token, counts, headers_out=headers,
                                                  **({'frozen': frozen} if freeze else {}))
                if original_stash_url is not None:
                    phase = 'stash_update_validation'
                    validate_stash_updates(bodies, original_stash_url, token)
                rendered = True
                try:
                    comparisons = compare_formats(nodes, groups, bodies)
                except Exception as error:
                    details = error.details if isinstance(error, RefreshError) else {}
                    log('seven-region-comparison-failed', batch=batch, level='warning',
                        error_type=type(error).__name__, **details)
                consistent = formats_consistency(comparisons)
                if consistent is True:
                    if freeze:
                        phase = 'recheck_authorization'
                        frozen_seven.unchanged(state, input_key)
                    phase = 'snapshot_publish'
                    publication_warning = seven_lkg.publish(cache, bodies, tokens, owner, headers=headers, batch=batch)
                    published = True
                    if freeze:
                        # A failed comparison or publication cannot promote input data.
                        save(inputs_file, inputs)
                        log('seven-frozen-batch', batch=batch, level='warning' if cached_sources else 'info',
                            cached=cached_sources, fresh=len(inputs)-len(cached_sources),
                            max_age=max(int(time.time())-item['at'] for item in inputs.values()))
                    if publication_warning:
                        log('seven-region-post-publication-failed', batch=batch, level='warning',
                            error_type=publication_warning)
                else:
                    # Keep the last verified generation on its original expiry schedule.
                    log('seven-region-snapshot-withheld', batch=batch, level='warning',
                        reason='comparison-incomplete' if consistent is None else 'format-mismatch')
            else:
                rendered = True
            if published or cache is None:
                phase = 'history_save'
                save(history, {'checked_at': int(time.time()), 'groups': observed,
                               'published_batch': batch if published else None})
            elif not history.exists():
                save(history, {'checked_at': 0, 'groups': previous.get('groups', {})})
        except (RefreshError, yaml.YAMLError) as error:
            log('seven-region-stage-failed', batch=batch, level='warning', stage=phase,
                error_type=type(error).__name__)
            if cache is not None:
                seven_lkg.mark_degraded(cache, owner)
            raise
        except Exception as error:
            log('seven-region-stage-failed', batch=batch, level='warning', stage=phase,
                error_type=type(error).__name__)
            raise
        finally:
            if probe_config is not None and token is not None:
                source = {'path': 'sub-store', 'passed': bool(counts), 'batch': batch,
                          'renderer_complete': rendered, 'snapshot_published': published,
                          'stage': 'profile' if counts else phase}
                if counts:
                    source.update(nodes=len(nodes), elapsed_ms={'profile': source_ms})
                try:
                    delivery = observe_paths(probe_config, token, batch, source, database=database,
                                             previous_checked_at=previous.get('checked_at', 0),
                                             bodies=bodies, published=published, cache=cache)
                except Exception as error:
                    log('seven-region-probe-failed', batch=batch, level='warning',
                        error_type=type(error).__name__)
            if cache is not None:
                try:
                    record_observation(history, batch, int(time.time()), counts, previous.get('groups', {}),
                                       comparisons, cache, published, rendered=rendered, delivery=delivery)
                except Exception as error:
                    observation_failed = True
                    log('seven-region-observation-failed', batch=batch, level='warning',
                        error_type=type(error).__name__)
        delivered = all(row['current_delivery'] for row in delivery.values()) if delivery else None
        healthy = (not cached_sources and not observation_failed and not publication_warning and (cache is None or published)
                   and (probe_config is None or delivered is True))
        public_ok = (all(item.get('servable') for key, item in delivery.items() if key.startswith('public'))
                     if delivery and 'public' in delivery else None)
        log('seven-region-healthy' if healthy else 'seven-region-partial', batch=batch,
            public_servable=public_ok, inputs_cached=len(cached_sources) if freeze else None,
            level='info' if healthy else 'warning', nodes=len(nodes), regions=counts,
            renderer_complete=rendered, current_delivery=delivered,
            snapshot_variants=len(seven_lkg.VARIANTS) if published else 0, snapshot_published=published)
        return entrances, exits


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--freeze', action='store_true')
    parser.add_argument('--prime-lkg', action='store_true', help='prepare the six private fallback formats')
    args = parser.parse_args()
    try:
        cache = seven_lkg.ROOT if args.prime_lkg or seven_lkg.ROOT.is_dir() else None
        probe_config = HEALTH_CONFIG if cache is not None and HEALTH_CONFIG.is_file() else None
        preferred_config = bestcf_source.CONFIG if current_region_mode() == 'legacy' and bestcf_source.CONFIG.is_file() else None
        original = read_config(probe_config).get('original_stash_url') if probe_config else None
        entries, exits = refresh(cache=cache, probe_config=probe_config, preferred_config=preferred_config,
                                 original_stash_url=original, freeze=args.freeze)
        if current_region_mode() != 'legacy':
            print('Aggregate refresh verified:', len(region_names()), 'groups')
        else:
            print('Japan CF source refresh verified:', entries, 'entrances,', exits, 'nodes')
    except RefreshError as error:
        log('seven-region-degraded', level='warning', **error.details)
        raise SystemExit(1)
    except Exception as error:
        log('seven-region-refresh-failed', level='warning', error_type=type(error).__name__)
        raise SystemExit(1)

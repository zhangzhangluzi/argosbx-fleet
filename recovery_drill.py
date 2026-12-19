"""Offline-only verification of private, unpacked Fleet recovery artifacts."""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import tempfile
import time
from urllib.parse import urlencode, urlsplit

import yaml

import ad_rules
import bestcf_refresh as seven
import geo_rules
import seven_fallback as gateway
import seven_lkg
import subscription_health as health
import unified_lkg
from storage import save

COUNTRIES = {'jp': ['JP-'], 'us': ['US-']}
PROVIDERS = {'广告域名': 'ads', '国内域名': 'cn-domain', '国内IP': 'cn-ip'}
UNIFIED_NAMES = unified_lkg.BASE | {f'shadowrocket-{cc}.txt' for cc in COUNTRIES}


def original_status(unified_created, seven_created, *, now=None):
    """Evaluate the original time slots. Synthetic replay never grants authorization."""
    now = int(time.time()) if now is None else now

    def window(created, interval, lifetime):
        if type(created) is not int or created <= 0:
            return {'state': 'unknown', 'age_seconds': None, 'remaining_seconds': 0}
        if created > now:
            return {'state': 'future', 'age_seconds': None, 'remaining_seconds': 0}
        remaining = max(0, (created + lifetime) // interval * interval - now)
        return {'state': 'fresh' if remaining else 'expired',
                'age_seconds': now - created, 'remaining_seconds': remaining}

    unified = window(unified_created, unified_lkg.SLOT, unified_lkg.MAX_AGE)
    regions = window(seven_created, seven_lkg.SLOT_SECONDS, seven_lkg.MAX_AGE)
    regions['primary_remaining_seconds'] = (max(0, gateway.PRIMARY_MAX_AGE - regions['age_seconds'])
                                            if regions['state'] == 'fresh' else 0)
    return {'original_snapshots': {'unified': unified, 'seven': regions},
            'original_snapshots_fresh': unified['state'] == regions['state'] == 'fresh',
            'live_authorization_verified': False, 'takeover_ready': False}


def _read(path, limit):
    if path.resolve(strict=True) != path or not path.is_file():
        raise ValueError('unexpected link or non-file')
    with path.open('rb') as stream:
        data = stream.read(limit + 1)
    if not 0 < len(data) <= limit:
        raise ValueError('invalid artifact size')
    return data


def _unified(base):
    root = base / 'sub-lkg'
    if (root / 'active').is_symlink():
        manifest, files = unified_lkg.load(root)
    else:
        files = {name: _read(root / 'active' / name, health.MAX_BODY) for name in UNIFIED_NAMES}
        path = root / 'active' / 'manifest.json'
        manifest = {}
        if path.exists() or path.is_symlink():
            manifest = json.loads(_read(path, 16384))
            if manifest.get('schema') != 1 or manifest.get('files') != {
                    name: hashlib.sha256(data).hexdigest() for name, data in files.items()}:
                raise ValueError('unified manifest mismatch')
    validate_unified(files)
    return files, manifest.get('created')


def validate_unified(files):
    if set(files) != UNIFIED_NAMES:
        raise ValueError('incomplete unified restore')
    for name, body in files.items():
        health.checked_variant(body, name.rsplit('.', 1)[0], {}, country_prefixes=COUNTRIES)
    health.validate_matrix({'country_prefixes': COUNTRIES}, files)


def _seven(base):
    root = base / 'sub-seven-lkg' / 'current'
    files = {kind: _read(root / spec[1], health.MAX_BODY) for kind, spec in seven_lkg.VARIANTS.items()}
    metadata = _read(root / seven_lkg.HEADERS_FILENAME, seven_lkg.MAX_HEADERS_FILE)
    headers = seven_lkg.validate_snapshot_headers(json.loads(metadata))
    return files, headers, validate_seven(files)


def validate_seven(files):
    health.checked_variant(files['clash'], 'clash', {})
    _, nodes, groups = seven.profile(files['clash'])
    seven.check_japan(nodes, groups)
    for name, body in files.items():
        if name != 'clash':
            seven.variant_counts(body, name)
    if seven.formats_consistency(seven.compare_formats(nodes, groups, files)) is not True:
        raise ValueError('inconsistent seven-region restore')
    return len(nodes)


def validate_rules(bundles, read_asset):
    """Verify content-addressed dependencies without following any URL."""
    assets = set()
    feeds = {}

    def verify(url, kind):
        parsed = urlsplit(url)
        scope = 'ad' if kind == 'ads' else 'geo'
        ext = 'list' if kind == 'chinamax' else 'mrs'
        match = re.fullmatch(r'/rules/' + scope + '/' + kind + r'-([a-f0-9]{64})\.' + ext, parsed.path)
        if not match or parsed.scheme != 'https' or not parsed.hostname or parsed.username is not None:
            raise ValueError('invalid rule reference')
        filename = Path(parsed.path).name
        if filename in assets:
            return
        data = read_asset(scope + '-rules/' + filename)
        if hashlib.sha256(data).hexdigest() != match[1]:
            raise ValueError('asset digest mismatch')
        if ext == 'list':
            geo_rules.validate_chinamax(data)
        elif not data.startswith(ad_rules.MRS_MAGIC):
            raise ValueError('missing MRS container header')
        assets.add(filename)

    for scope, files in bundles.items():
        for name in ('clash', 'stash-modern', 'stash-legacy'):
            providers = yaml.safe_load(files[name])['rule-providers']
            for key, kind in PROVIDERS.items():
                verify(providers[key]['url'], kind)
        feeds[scope] = []
        geo = 0
        for line in files['shadowrocket-config'].decode().splitlines():
            fields = line.strip().split(',')
            if fields[0] != 'DOMAIN-SET':
                continue
            if urlsplit(fields[1]).path.startswith('/rules/geo/'):
                verify(fields[1], 'chinamax')
                geo += 1
            else:
                feeds[scope].append(fields)
        if geo != 1:
            raise ValueError('missing or ambiguous ChinaMax reference')
    return len(assets), feeds


def _domain_sets(directory, feeds):
    """Check two local captures bound to the exact referenced URLs. Never fetch them."""
    from servers import check_sr_ads
    root = Path(directory).absolute()
    if root.is_symlink() or root.stat().st_mode & 0o077:
        raise ValueError('unsafe capture directory')
    root = root.resolve(strict=True)

    def read(name, limit):
        path = root / name
        if path.lstat().st_mode & 0o077:
            raise ValueError('unsafe capture permissions')
        return _read(path, limit)

    manifest = json.loads(read('manifest.json', 4096))
    if set(manifest) != {'unified', 'seven'}:
        raise ValueError('incomplete capture manifest')
    counts = {}
    for scope, entries in feeds.items():
        (fields,) = entries
        _, url, action = fields
        parsed = urlsplit(url)
        if (action != 'REJECT' or parsed.scheme != 'https' or not parsed.hostname
                or parsed.username is not None or parsed.fragment):
            raise ValueError('invalid ad list reference')
        body = read(scope + '.list', ad_rules.MAX_BYTES)
        if manifest[scope] != {'url_sha256': hashlib.sha256(url.encode()).hexdigest(),
                               'sha256': hashlib.sha256(body).hexdigest()}:
            raise ValueError('capture digest mismatch')
        check_sr_ads(body.decode())
        counts[scope] = len(body.splitlines())
    return counts


def _exercise(files, headers):
    """Authorize and revoke only synthetic shares, inside a fresh private directory."""
    with tempfile.TemporaryDirectory(prefix='fleet-drill-') as tmp:
        scratch = Path(tmp).resolve()
        cache, db = scratch / 'cache', scratch / 'synthetic.json'
        state = {'tokens': []}
        tokens = {}
        for path, kind, objects in gateway.SCOPE.values():
            name = path.rsplit('/', 1)[-1]
            tokens[path] = secrets.token_urlsafe(32)
            state[objects] = [{'name': name}]
            state['tokens'].append({'type': kind, 'name': name, 'token': tokens[path]})
        save(db, state)
        owner = (os.getuid(), os.getgid())
        seven_lkg.publish(cache, files, tokens, owner, headers=headers)

        def verify(primary, expected, reason=None):
            for variant, (path, asset, target, _) in seven_lkg.VARIANTS.items():
                query = {'token': tokens[path]}
                if target:
                    query['target'] = target
                uri = urlsplit(path + '?' + urlencode(query))
                metadata = {}
                code, body = gateway.response(cache, db, uri, seven_lkg.scope(path), asset,
                                              primary=primary, headers_out=metadata)
                required = {}
                if expected == 200:
                    required['X-Fleet-Generation'] = seven_lkg.generation_id(seven_lkg._latest(cache))
                    if primary:
                        required.update(headers[variant])
                elif reason:
                    required['X-Fleet-Miss'] = reason
                if (code != expected or body != (files[variant] if expected == 200 else b'')
                        or metadata != required):
                    raise ValueError('unexpected isolated gateway response')
            return len(files)

        result = {'primary_ok': verify(True, 200), 'fallback_ok': verify(False, 200)}
        save(db, {**state, 'tokens': []})
        result['revoked_denied'] = verify(True, 404) + verify(False, 404)
        db.unlink()
        result['missing_db_denied'] = verify(True, 503, 'state_unavailable') + verify(False, 503, 'state_unavailable')
        db.write_bytes(b'{')
        result['corrupt_db_denied'] = verify(True, 503, 'state_unavailable') + verify(False, 503, 'state_unavailable')
        save(db, state)
        expired = scratch / 'expired'
        seven_lkg.publish(expired, files, tokens, owner, int(time.time()) - seven_lkg.MAX_AGE - 1,
                          headers=headers)
        cache = expired
        result['expired_denied'] = verify(True, 503, 'snapshot_unavailable') + verify(False, 503, 'snapshot_unavailable')
        return result


def drill(base, *, backup_manifest=None, domain_sets=None):
    """Return counts only. No public listener, real token store, or runtime activation."""
    started = time.monotonic()
    stage = 'unified'
    try:
        root = Path(base).resolve(strict=True)
        unified, created = _unified(root)
        stage = 'seven'
        files, headers, count = _seven(root)
        stage = 'rules'
        normalized = {name.rsplit('.', 1)[0]: body for name, body in unified.items()}
        assets, feeds = validate_rules({'unified': normalized, 'seven': files},
                                       lambda name: _read(root / name, geo_rules.MAX_BYTES))
        stage = 'domain_sets'
        counts = _domain_sets(domain_sets, feeds) if domain_sets is not None else {}
        stage = 'manifest'
        metadata = {}
        if backup_manifest is not None:
            path = Path(backup_manifest).absolute()
            metadata = json.loads(_read(path.parent.resolve(strict=True) / path.name, 16384))
            if metadata.get('schema') != 2:
                raise ValueError('unknown backup manifest')
        stage = 'authorization'
        checks = _exercise(files, headers)
    except Exception as error:
        # Never expose filenames, URLs, raw YAML parser diagnostics or credentials.
        raise ValueError(f'recovery drill failed in {stage} ({type(error).__name__})') from None
    return {'passed': True, 'unified_formats': len(unified), 'seven_formats': len(files),
            'seven_nodes': count, 'synthetic_authorization': True,
            'public_assets_verified': assets, 'additional_domain_set_references': sum(map(len, feeds.values())),
            'domain_sets_verified': len(counts), 'domain_set_lines': counts, **checks,
            **original_status(created, metadata.get('seven_created_at')),
            'elapsed_ms': round((time.monotonic() - started) * 1000)}


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('base', type=Path, help='Private subscription assets root from a verified backup')
    parser.add_argument('--backup-manifest', type=Path, help='Verified remote/manifest.json with original times')
    parser.add_argument('--domain-sets', type=Path, help='Private captures with URL and content digests')
    args = parser.parse_args()
    print(json.dumps(drill(args.base, backup_manifest=args.backup_manifest, domain_sets=args.domain_sets)))

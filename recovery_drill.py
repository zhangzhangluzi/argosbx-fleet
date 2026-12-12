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

COUNTRIES = {'jp': ['JP-', 'tokyo-'], 'us': ['US-'], 'tw': ['TW-']}
PROVIDERS = {'广告域名': 'ads', '国内域名': 'cn-domain', '国内IP': 'cn-ip'}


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
    names = unified_lkg.BASE | {f'shadowrocket-{cc}.txt' for cc in COUNTRIES}
    if (root / 'active').is_symlink():
        _, files = unified_lkg.load(root)
    else:
        files = {name: _read(root / 'active' / name, health.MAX_BODY) for name in names}
    if set(files) != names:
        raise ValueError('incomplete unified restore')
    for name, body in files.items():
        health.checked_variant(body, name.rsplit('.', 1)[0], {}, country_prefixes=COUNTRIES)
    health.validate_matrix({'country_prefixes': COUNTRIES}, files)
    return files


def _seven(base):
    root = base / 'sub-seven-lkg' / 'current'
    files = {kind: _read(root / spec[1], health.MAX_BODY) for kind, spec in seven_lkg.VARIANTS.items()}
    metadata = _read(root / seven_lkg.HEADERS_FILENAME, seven_lkg.MAX_HEADERS_FILE)
    headers = seven_lkg.validate_snapshot_headers(json.loads(metadata))
    health.checked_variant(files['clash'], 'clash', {})
    _, nodes, groups = seven.profile(files['clash'])
    seven.check_japan(nodes, groups)
    for name, body in files.items():
        if name != 'clash':
            seven.variant_counts(body, name)
    if seven.formats_consistency(seven.compare_formats(nodes, groups, files)) is not True:
        raise ValueError('inconsistent seven-region restore')
    return files, headers, len(nodes)


def _rules(base, bundles):
    """Verify content-addressed dependencies without following any URL."""
    assets = set()
    other_sets = 0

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
        data = _read(base / (scope + '-rules') / filename, geo_rules.MAX_BYTES)
        if hashlib.sha256(data).hexdigest() != match[1]:
            raise ValueError('asset digest mismatch')
        if ext == 'list':
            geo_rules.validate_chinamax(data)
        elif not data.startswith(ad_rules.MRS_MAGIC):
            raise ValueError('missing MRS container header')
        assets.add(filename)

    for files in bundles:
        for name in ('clash', 'stash-modern', 'stash-legacy'):
            providers = yaml.safe_load(files[name])['rule-providers']
            for key, kind in PROVIDERS.items():
                verify(providers[key]['url'], kind)
        for line in files['shadowrocket-config'].decode().splitlines():
            fields = line.strip().split(',')
            if fields[0] != 'DOMAIN-SET':
                continue
            if urlsplit(fields[1]).path.startswith('/rules/geo/'):
                verify(fields[1], 'chinamax')
            else:
                other_sets += 1  # Dynamic feeds are not part of a public rule-files backup.
    return {'public_assets_verified': len(assets), 'additional_domain_set_references': other_sets}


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

        def verify(primary, expected):
            for variant, (path, asset, target, _) in seven_lkg.VARIANTS.items():
                query = {'token': tokens[path]}
                if target:
                    query['target'] = target
                uri = urlsplit(path + '?' + urlencode(query))
                metadata = {}
                code, body = gateway.response(cache, db, uri, seven_lkg.scope(path), asset,
                                              primary=primary, headers_out=metadata)
                if (code != expected or body != (files[variant] if expected == 200 else b'')
                        or metadata != (headers[variant] if expected == 200 and primary else {})):
                    raise ValueError('unexpected isolated gateway response')
            return len(files)

        result = {'primary_ok': verify(True, 200), 'fallback_ok': verify(False, 200)}
        save(db, {**state, 'tokens': []})
        result['revoked_denied'] = verify(True, 404) + verify(False, 404)
        db.unlink()
        result['missing_db_denied'] = verify(True, 503) + verify(False, 503)
        db.write_bytes(b'{')
        result['corrupt_db_denied'] = verify(True, 503) + verify(False, 503)
        save(db, state)
        expired = scratch / 'expired'
        seven_lkg.publish(expired, files, tokens, owner, int(time.time()) - seven_lkg.MAX_AGE - 1,
                          headers=headers)
        cache = expired
        result['expired_denied'] = verify(True, 503) + verify(False, 503)
        return result


def drill(base):
    """Return counts only. No public listener, real token store, or runtime activation."""
    started = time.monotonic()
    stage = 'unified'
    try:
        root = Path(base).resolve(strict=True)
        unified = _unified(root)
        stage = 'seven'
        files, headers, count = _seven(root)
        stage = 'rules'
        normalized = {name.rsplit('.', 1)[0]: body for name, body in unified.items()}
        assets = _rules(root, [normalized, files])
        stage = 'authorization'
        checks = _exercise(files, headers)
    except Exception as error:
        # Never expose filenames, URLs, raw YAML parser diagnostics or credentials.
        raise ValueError(f'recovery drill failed in {stage} ({type(error).__name__})') from None
    return {'passed': True, 'unified_formats': len(unified), 'seven_formats': len(files),
            'seven_nodes': count, 'synthetic_authorization': True, **assets, **checks,
            'elapsed_ms': round((time.monotonic() - started) * 1000)}


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('base', type=Path, help='Private subscription assets root from a verified backup')
    print(json.dumps(drill(parser.parse_args().base)))

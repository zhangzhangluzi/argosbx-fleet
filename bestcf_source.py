"""Refresh the shared preferred-address input for the existing Japan source."""
import grp
import json
from pathlib import Path
import re
import subprocess
import time
from urllib.parse import urlsplit

from geo_rules import resolve_node
from seven_consistency import host
from seven_lkg import directory
from storage import atomic

CONFIG = Path('/etc/argosbx-fleet/seven-japan-source.json')
SNAPSHOT = Path('/var/lib/argosbx-seven-preferred/japan.json')
TEMPLATE = Path(__file__).with_name('bestcf-preferred.js')
JAPAN_HOST = 'alllllcccd.pages.dev'
MAX_BODY = 250_000
PRIVATE_URL = re.compile(r'\bconst preferredUrl = ("(?:[^"\\]|\\.)+");')
FETCH_SCRIPT = """
const {url, maxBody} = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
(async () => {
  const response = await fetch(url, {redirect: 'error', signal: AbortSignal.timeout(15000),
    headers: {'Accept': 'application/json', 'Cache-Control': 'no-cache'}});
  if (!response.ok) throw new Error('preferred source HTTP error');
  const body = await response.text();
  if (!body || Buffer.byteLength(body) > maxBody) throw new Error('invalid preferred source body');
  process.stdout.write(body);
})().catch(() => { process.exitCode = 1; });
"""


def validate_url(url):
    if not isinstance(url, str) or '\\' in url or any(c.isspace() or ord(c) < 32 for c in url):
        raise ValueError('invalid preferred source URL')
    parsed = urlsplit(url)
    if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        raise ValueError('invalid preferred source URL')
    return url


def current_preferred_url(operator):
    matches = PRIVATE_URL.findall(operator)
    if len(matches) != 1 or 'bestcfPreferredEntries(rows).map' not in operator:
        raise ValueError('unexpected existing Japan source operator')
    return validate_url(json.loads(matches[0]))


def render_operator(snapshot=SNAPSHOT):
    return (TEMPLATE.read_text()
            .replace('__JAPAN_PREFERRED_HOST__', json.dumps(JAPAN_HOST))
            .replace('__JAPAN_PREFERRED_SNAPSHOT__', json.dumps(str(snapshot))))


def fetch_rows(url, *, node=None):
    # The panel accepts the existing Sub-Store Node client. Keep the URL out of
    # command arguments and use the same HTTP client when fetching once per batch.
    params = json.dumps({'url': validate_url(url), 'maxBody': MAX_BODY}).encode()
    result = subprocess.run([resolve_node(node), '-e', FETCH_SCRIPT], input=params, capture_output=True, timeout=17)
    if result.returncode != 0 or not 0 < len(result.stdout) <= MAX_BODY:
        raise ValueError('preferred source fetch failed')
    return json.loads(result.stdout)


def publish_rows(rows, snapshot=SNAPSHOT, *, owner=None, node=None, now=None, endpoints_out=None):
    if not isinstance(rows, list):
        raise ValueError('preferred source must return a list')
    script = render_operator(snapshot) + '\nconst fs = require("node:fs");\n' + (
        'const rows = JSON.parse(fs.readFileSync(0, "utf8"));\n'
        'process.stdout.write(JSON.stringify(bestcfPreferredEntries(rows).map(({address, port}) => [address, port])));\n'
    )
    raw = json.dumps(rows, ensure_ascii=False, separators=(',', ':')).encode()
    if len(raw) > MAX_BODY:
        raise ValueError('preferred source response too large')
    result = subprocess.run([resolve_node(node), '-e', script], input=raw, capture_output=True, timeout=10)
    endpoints = json.loads(result.stdout) if not result.returncode else None
    if not endpoints:
        raise ValueError('preferred source has no valid entries')
    selected = [(host(address), port) for address, port in endpoints]
    checked_at = int(time.time()) if now is None else now
    owner = owner if owner is not None else (0, grp.getgrnam('substore').gr_gid)
    snapshot = Path(snapshot)
    directory(snapshot.parent, owner)
    atomic(snapshot, json.dumps({'schema': 1, 'checked_at': checked_at, 'rows': rows},
                               ensure_ascii=False, separators=(',', ':')) + '\n', 0o640, owner=owner)
    if endpoints_out is not None:
        endpoints_out.extend(selected)
    return {'nodes': len(selected), 'checked_at': checked_at}


def refresh(config=CONFIG, snapshot=SNAPSHOT):
    url = json.loads(Path(config).read_text())['url']
    endpoints = []
    result = publish_rows(fetch_rows(url), snapshot, endpoints_out=endpoints)
    # In-memory only. The refresh log receives counts and time, never the addresses.
    return {**result, 'endpoints': endpoints}

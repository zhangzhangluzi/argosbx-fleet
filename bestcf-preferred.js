function bestcfPreferredEntries(rows) {
  if (!Array.isArray(rows) || rows.length > 2000) return [];
  const publicIPv4 = (value) => {
    const fields = value.split('.');
    if (fields.length !== 4 || fields.some(x => !/^\d{1,3}$/.test(x) || Number(x) > 255)) return false;
    const [a,b,c] = fields.map(Number);
    if (a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b <= 127) ||
        (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
        (a === 192 && (b === 168 || (b === 0 && (c === 0 || c === 2)))) ||
        (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
        (a === 203 && b === 0 && c === 113)) return false;
    return true;
  };
  const output = [];
  const addresses = new Set();
  const labels = new Set();
  for (const row of rows) {
    if (typeof row !== 'string') continue;
    const parts = /^(\[[0-9a-f:]+\]|[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)(?::(\d{1,5}))?(?:#(.+))?$/i.exec(row.trimStart());
    if (!parts) continue;
    const [, host, portText, remark] = parts;
    const address = host.startsWith('[') ? host.slice(1,-1) : host;
    if (/^[\d.]+$/.test(address) && !publicIPv4(address)) continue;
    if (host.startsWith('[') && !/^[23][0-9a-f]{0,3}:/i.test(address)) continue;
    const port = Number(portText ?? 443);
    const label = remark ?? host;
    if (port < 1 || port > 65535 || !label.trim() || /BestCF\.pages\.dev|[\x00-\x1f\x7f]/i.test(label)) continue;
    const key = encodeURIComponent(address) + '-' + port;
    if (addresses.has(key) || labels.has(label)) continue;
    addresses.add(key);
    labels.add(label);
    output.push({address, port, label, key});
  }
  return output;
}

// Every client export reads one complete selection from the coordinator.
function operator(proxies) {
  const entry = proxies.find(p => p.type === 'vless' && p.network === 'ws' && p.tls && p.uuid &&
    (p.servername || p.sni) && p['ws-opts']?.path && p['skip-cert-verify'] !== true);
  if (!entry) return [];
  const origin = entry.servername || entry.sni;
  if (origin !== __JAPAN_PREFERRED_HOST__ || entry['reality-opts'] || entry.flow ||
      entry['dialer-proxy'] || entry['underlying-proxy']) return [];
  let snapshot;
  try {
    snapshot = JSON.parse(require('node:fs').readFileSync(__JAPAN_PREFERRED_SNAPSHOT__, 'utf8'));
  } catch (_) {
    return [];
  }
  if (snapshot?.schema !== 1) return [];
  return bestcfPreferredEntries(snapshot.rows).map(({address, port, label, key}) => ({
    ...entry, name: 'JP-T-v4-CF-自建-T26-' + key + '~bestcf~' + encodeURIComponent(label),
    server: address, port, udp: false, 'skip-cert-verify': false,
    'ws-opts': {path: '/', headers: {Host: origin}},
  }));
}

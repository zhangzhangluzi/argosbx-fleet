// Shared by Stash file generation and download response headers.
function stashVersionCheck(req = {}) {
  const ua = String(Object.entries(req.headers || {}).find(([k]) => k.toLowerCase() === 'user-agent')?.[1] || '').toLowerCase();
  // XHTTP / VLESS Encryption: iOS/tvOS 3.6+, macOS 4.3+.
  const version = ua.match(/\bstash(?:[\s_-]?mac)?[\/\s]+(\d+)\.(\d+)(?:\.(\d+))?/);
  if (!version) return { known: false, modern: false };
  const mac = /stash[\s_-]?mac|macos|mac os x/.test(ua) || (Number(version[1]) >= 4 && !/iphone|ipad|ios|tvos/.test(ua));
  const minimum = mac ? [4, 3] : [3, 6];
  const modern = Number(version[1]) > minimum[0] || (Number(version[1]) === minimum[0] && Number(version[2]) >= minimum[1]);
  return { known: true, modern };
}

function stashModern(req = {}) {
  return stashVersionCheck(req).modern;
}

function stashUseComplete(req = {}) {
  return stashModern(req);
}

function stashCompatibleConfig(config, req = {}) {
  // Stash benchmarks nodes, not Mihomo's group-level url/timeout fields.
  // HTTP avoids adding an unrelated TLS handshake to the tunnel health check.
  for (const node of config.proxies) {
    node['benchmark-url'] = 'http://www.gstatic.com/generate_204';
    node['benchmark-timeout'] = 8; // seconds; Mihomo uses milliseconds.
  }
  if (!stashUseComplete(req)) {
    const policy = config.dns['nameserver-policy'];
    policy['geosite:cn'] = policy['rule-set:国内域名'];
    delete policy['rule-set:国内域名'];
  }
  return config;
}

function stashCompatibleProxies(proxies, req = {}) {
  const compatible = stashUseComplete(req) ? proxies : proxies.filter(p =>
    p.network !== 'xhttp' && !(p.type === 'vless' && p.encryption && p.encryption !== 'none'));
  if (!compatible.length) throw new Error('No proxies compatible with this Stash version');
  return compatible;
}

function stashResponseHeaders(headers = {}) {
  const vary = Object.entries(headers).filter(([k]) => k.toLowerCase() === 'vary')
    .flatMap(([,v]) => String(v).split(',').map(s => s.trim())).filter(Boolean);
  const result = {...headers};
  for (const key of Object.keys(result)) {
    if (['cache-control','vary','content-type','content-length'].includes(key.toLowerCase())) delete result[key];
  }
  return {...result, 'content-type': 'text/yaml; charset=utf-8',
    'cache-control': 'private, no-store', vary: [...new Set([...vary, 'User-Agent'])].join(', ')};
}

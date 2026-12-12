"""Compare the parts of the existing seven-region formats that preserve node identity."""
from collections import Counter
import ipaddress
from urllib.parse import parse_qs, unquote, urlsplit
from uuid import UUID


def host(value):
    value = str(value or '').strip().removeprefix('[').removesuffix(']')
    try:
        return ipaddress.ip_address(value).compressed
    except ValueError:
        return value.casefold().rstrip('.')


def vless_id(value):
    value = str(value or '')
    try:
        return str(UUID(value))
    except ValueError:
        return value


def vless_endpoint(node):
    if node.get('type') != 'vless':
        return None
    transport = node.get('network') or 'tcp'
    ws = node.get('ws-opts') or {}
    headers = {k.casefold(): v for k, v in (ws.get('headers') or {}).items()} if transport == 'ws' else {}
    reality = node.get('reality-opts') or {}
    return (host(node.get('server')), int(node.get('port') or 0), transport,
            'reality' if reality else 'tls' if node.get('tls') else 'none',
            host(node.get('servername') or node.get('sni')), host(headers.get('host')),
            (ws.get('path') or '/') if transport == 'ws' else '',
            node.get('dialer-proxy') or node.get('underlying-proxy') or '',
            vless_id(node.get('uuid')), node.get('flow') or '', node.get('encryption') or 'none',
            reality.get('public-key') or '', str(reality.get('short-id') or '').casefold())


def uri_endpoint(value):
    uri = urlsplit(value)
    if uri.scheme != 'vless':
        return None
    options = parse_qs(uri.query, keep_blank_values=True)
    fields = ('type', 'security', 'sni', 'host', 'path', 'chain', 'flow', 'encryption', 'pbk', 'sid')
    if any(len(options.get(key, ())) > 1 for key in fields):
        raise ValueError('ambiguous VLESS transport')
    transport, security, sni, ws_host, path, chain, flow, encryption, public_key, short_id = (
        options.get(key, [''])[0] for key in fields)
    transport = transport or 'tcp'
    return (host(uri.hostname), uri.port or 0, transport, security or 'none', host(sni),
            host(ws_host) if transport == 'ws' else '', (path or '/') if transport == 'ws' else '', chain,
            vless_id(unquote(uri.username or '')), flow, encryption or 'none',
            public_key if security == 'reality' else '', short_id.casefold() if security == 'reality' else '')


def yaml_endpoint(node):
    """Include extra same-format settings without putting values in observations."""
    core = vless_endpoint(node)
    if core is None:
        core = (host(node.get('server')), node.get('port'), node.get('network') or 'tcp',
                node.get('tls'), host(node.get('servername') or node.get('sni')))
    fields = ('type', 'uuid', 'password', 'flow', 'reality-opts', 'xhttp-opts', 'grpc-opts',
              'obfs', 'obfs-password', 'skip-cert-verify', 'dialer-proxy', 'underlying-proxy')
    return core, {key: node.get(key) for key in fields}


def compare_members(expected, actual, *, endpoints=True, aliases=False):
    missing = expected.keys() - actual.keys()
    extra = actual.keys() - expected.keys()
    shared = expected.keys() & actual.keys()
    comparable = {name for name in shared if expected[name] is not None and actual[name] is not None}
    alias_matches = 0
    if aliases:
        # The raw Japan export can retain upstream display names. Match its
        # renamed entries by endpoint multiplicity, not by count or position.
        previous = Counter(expected[name] for name in missing if expected[name] is not None)
        current = Counter(actual[name] for name in extra if actual[name] is not None)
        alias_matches = sum((previous & current).values())
    return {
        'expected': len(expected), 'observed': len(actual),
        'missing': len(missing) - alias_matches, 'extra': len(extra) - alias_matches,
        'endpoint_changes': sum(expected[name] != actual[name] for name in comparable),
        'endpoints_checked': len(comparable) + alias_matches,
        'endpoints_unchecked': len(shared - comparable) if endpoints else 0,
        'aliases': alias_matches,
    }

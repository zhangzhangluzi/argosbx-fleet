"""Add exact HA ingress routes without reformatting existing Caddy sites."""
import ipaddress
import re


HOST = re.compile(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}')
MARK = 'FLEET HA '
MATCHER = '@fleet_ha_receive'
RECEIVE = 'unix//run/argosbx-ha/receive.sock'
DOWNLOAD = 'unix//run/argosbx-ha/download.sock'


def _check(ok):
    if not ok:
        raise ValueError('invalid or conflicting HA routes')


def _placement(text, peer, hosts):
    # Only standalone block braces count. Caddy placeholders, expressions and
    # quoted values can contain braces that are not Caddyfile block delimiters.
    depth = offset = matches = 0
    inside = False
    point = start = None
    unified = False
    names = set(hosts) | {peer}
    for line in text.splitlines(keepends=True):
        offset += len(line)
        stripped = re.split(r'(?:^|\s)#', line, maxsplit=1)[0].strip()
        if not stripped:
            continue
        if stripped == '}':
            depth -= 1
            _check(depth >= 0)
            if not depth:
                inside = False
            continue
        opening = re.search(r'(?:^|\s)\{$', stripped)
        if depth == 0:
            header = stripped[:opening.start()].strip() if opening else stripped
            for site in re.split(r'[,\s]+', header.lower()):
                address = re.sub('^https?://', '', site)
                name, sep, port = address.partition(':')
                if name in names and (not sep or port == '8443'):
                    _check(name == peer and header == 'https://' + peer + ':8443' and opening)
                    matches += 1
                    inside = True
                    start = offset
        elif depth == 1 and inside and stripped == 'handle @ti_unified {':
            unified = True
        elif depth == 1 and inside and point is None and re.fullmatch(r'route[ \t]+\{', stripped):
            _check(line.endswith('\n'))
            point = (offset, re.match(r'[ \t]*', line).group() + ' ')
        if opening:
            depth += 1
    if point is None and unified:
        point = (start, ' ')
    _check(not depth and matches == 1 and point is not None)
    return point


def render(original: str, peer: str, prefix: str, us_ip: str, hosts: list[str],
           cert_root: str = '/var/lib/argosbx-ha-tls') -> str:
    _check(isinstance(original, str) and isinstance(hosts, list) and len(hosts) == 2
           and all(isinstance(h, str) and HOST.fullmatch(h) for h in [peer, *hosts])
           and len(set([peer, *hosts])) == 3)
    _check(isinstance(prefix, str) and re.fullmatch('/[a-zA-Z0-9_-]{1,256}', prefix)
           and isinstance(cert_root, str) and re.fullmatch(r'(?:/[a-zA-Z0-9_.-]+)+', cert_root)
           and not {'..', '.'}.intersection(cert_root.split('/')))
    ip = ipaddress.IPv4Address(us_ip)
    _check(str(ip) == us_ip and not (ip.is_multicast or ip.is_unspecified or ip.is_loopback))
    nl = '\r\n' if '\r\n' in original else '\n'
    sites = ['', '# BEGIN FLEET HA DOWNLOAD']
    for host in hosts:
        cert = cert_root + '/active/' + host
        sites += ['https://' + host + ':8443 {', f' tls {cert}.crt {cert}.key',
                  ' route {', '  reverse_proxy ' + DOWNLOAD + ' {',
                  '   header_up Host {http.request.hostport}', '  }', ' }', '}']
    sites += ['# END FLEET HA DOWNLOAD', '']
    suffix = nl.join(sites)
    installed = MARK in original
    if installed:
        _check(original.endswith(suffix))
        text = original[:-len(suffix)]
    else:
        text = original
    offset, indent = _placement(text, peer, hosts)
    paths = ' '.join(prefix + '/' + op for op in ('deny', 'check', 'bundle', 'cert'))
    nested = re.search(r'(?m)^\s*route[ \t]+\{[ \t]*(?:#[^\n]*)?\r?\n\Z', text[:offset])
    proxy = (['reverse_proxy ' + MATCHER + ' ' + RECEIVE] if nested else
             ['handle ' + MATCHER + ' {', ' reverse_proxy ' + RECEIVE, '}'])
    receive = nl.join(indent + line for line in (
        '# BEGIN FLEET HA RECEIVE',
        MATCHER + ' {',
        ' remote_ip ' + us_ip,
        ' method POST',
        ' path ' + paths,
        '}',
        *proxy,
        '# END FLEET HA RECEIVE',
    )) + nl
    if installed:
        _check(text.startswith(receive, offset))
        text = text[:offset] + text[offset + len(receive):]
    _check(not any(s in text for s in (MARK, MATCHER, RECEIVE, DOWNLOAD)))
    _check(not re.search(re.escape(prefix) + r'(?:/|\s|\*|$)', text))
    return text[:offset] + receive + text[offset:] + suffix

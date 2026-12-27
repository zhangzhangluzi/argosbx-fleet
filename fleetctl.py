#!/usr/bin/env python3
"""Single inventory to native agents and the unchanged Sub-Store publication."""
import argparse
import copy
import hashlib
import hmac
import io
import re
import tarfile
import zlib
import json
import os
from pathlib import Path
import subprocess
import sys
from fleet import read,servers,ssh_args,STATE,DEFAULT
from storage import save,lock
from domains import Cloudflare,build,stage,recover

def remote(config,server,command,payload=None,allow_restart=False):
    # Only an inspection may be repeated after a failed transport. A write with
    # an unknown outcome must be recovered through its transaction journal.
    external=config.get('external_hosts',{}).get(server)
    if external is not None:
        envelope={key:external[key] for key in ('hostname','services')}
        if 'protocols' in external:
            if command not in ('inspect','plan','planned','apply','commit','recover'):
                raise ValueError('已接管主机仅支持巡检和协议管理')
            if allow_restart and command not in ('apply','recover'):
                raise ValueError('仅应用与恢复阶段可显式允许重启')
            invocation='sudo -n /usr/bin/python3 -B /opt/argosbx-fleet/current/attached.py '+command
            if allow_restart:invocation+=' --allow-restart'
            if payload is not None:envelope['parameters']=payload
        else:
            if command != 'inspect' or payload is not None or allow_restart:
                raise ValueError('外部主机通过 inspect 巡检，原生协议与域名命令需要本机接管状态')
            invocation='sudo -n /usr/bin/python3 -B /opt/argosbx-fleet/current/external_host.py'
        payload=envelope
    else:
        invocation='python3 -B /opt/argosbx-fleet/current/agent.py '+command+(' --allow-restart' if allow_restart else '')
    if command=='inspect':
        from lease import ssh_candidates
        candidates=list(ssh_candidates(config,server,inspection=True))
    else:candidates=[ssh_args(server,config)]
    for index,candidate in enumerate(candidates):
        args=candidate+[invocation]
        timeout=35 if external is not None and 'protocols' not in external else 180
        try:p=subprocess.run(args,input=json.dumps(payload) if payload is not None else '',text=True,capture_output=True,timeout=timeout)
        except subprocess.TimeoutExpired:
            if index+1<len(candidates):continue
            raise
        if p.returncode==255 and index+1<len(candidates):
            if external is not None and re.search(
                    r'host key verification failed|host identification has changed|permission denied|'
                    r'authentication failed|too many authentication failures|no matching host key', p.stderr, re.I):
                raise RuntimeError(server+': SSH 身份或授权检查失败，停止巡检')
            continue
        if p.returncode:raise RuntimeError(server+': '+p.stderr.strip()[:400])
        return json.loads(p.stdout)

def resolve_passphrase_file(config, explicit=None):
    if explicit:
        path = Path(explicit).expanduser()
    elif os.environ.get('ARGOSBX_BACKUP_PASSPHRASE_FILE'):
        path = Path(os.environ['ARGOSBX_BACKUP_PASSPHRASE_FILE']).expanduser()
    else:
        import secrets
        path = STATE / 'backup-passphrase'
        if not path.exists():
            STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(fd, (secrets.token_urlsafe(36) + '\n').encode())
            finally:
                os.close(fd)
            os.chmod(path, 0o600)
    if not path.is_file() or path.is_symlink():
        raise ValueError('备份密钥文件不存在或为符号链接')
    if path.stat().st_mode & 0o077:
        raise ValueError('备份密钥文件权限过宽，须为 0600')
    if not path.read_text().strip():
        raise ValueError('备份密钥文件为空')
    return path


BACKUP_INTEGRITY = 'integrity-v2.json'
UNIFIED_PREFIX = 'remote/srv/argosbx/sub-lkg/active/'
SEVEN_PREFIX = 'remote/srv/argosbx/sub-seven-lkg/current/'
PREFERRED = 'remote/var/lib/argosbx-seven-preferred/japan.json'


def _collect_backup(root='/', now=None):
    """Executed on the coordinator over SSH stdin. Never archive slot aliases or token paths."""
    import gzip, hashlib, io, json, re, tarfile, time
    from pathlib import Path
    import seven_lkg

    now = int(time.time()) if now is None else now
    root = Path(root)
    assets = root / 'srv/argosbx'
    systemd = root / 'etc/systemd/system'
    db = root / 'var/lib/sub-store/sub-store.json'
    preferred = root / 'var/lib/argosbx-seven-preferred/japan.json'
    metadata = {'schema': 2, 'created_at': now}
    files = {}

    def capture(path, name=None):
        if not path.is_file() or path.resolve() != path or path.stat().st_size > 32 * 1024 * 1024:
            raise ValueError('unsafe backup input')
        files['remote/' + (name or str(path.relative_to(root)))] = path.read_bytes()

    capture(db)
    six = root / 'etc/argosbx-six-regions'
    standard = root / 'etc/argosbx-t26-standard'
    if standard.exists() and not six.exists():
        raise ValueError('inconsistent region flags')
    for flag in (six, standard):
        if flag.exists() or flag.is_symlink():
            capture(flag)
    metadata['region_mode'] = 'standard' if standard.exists() else 'six' if six.exists() else 'legacy'
    database = json.loads(files['remote/var/lib/sub-store/sub-store.json'])
    for p in [*(root / 'etc/caddy-sub').glob('*'), *(root / 'etc/argosbx-fleet').glob('*.json'),
              *systemd.glob('argosbx-*.service'), *systemd.glob('argosbx-*.timer'),
              *systemd.glob('argosbx-*.service.d/*.conf'), *(assets / 'ad-rules').glob('*.mrs'),
              *(assets / 'geo-rules').glob('*.mrs'), *(assets / 'geo-rules').glob('*.list')]:
        if p.is_file() and not p.is_symlink():
            capture(p)
    if preferred.exists():
        capture(preferred)

    unified = assets / 'sub-lkg'
    if unified.is_dir():
        folder = unified
        active = unified / 'active'
        if active.is_symlink():
            target = str(active.readlink())
            if not re.fullmatch(r'gen-[A-Za-z0-9_-]+', target):
                raise ValueError('invalid unified generation')
            folder = unified / target
            capture(folder / 'manifest.json', 'srv/argosbx/sub-lkg/active/manifest.json')
        metadata['unified_layout'] = 'generation' if folder != unified else 'legacy-flat'
        for name in ('clash.yaml', 'stash-modern.yaml', 'stash-legacy.yaml', 'shadowrocket.txt',
                     'shadowrocket-config.conf', 'shadowrocket-jp.txt', 'shadowrocket-us.txt'):
            capture(folder / name, 'srv/argosbx/sub-lkg/active/' + name)
        if folder != unified and str(active.readlink()) != target:
            raise ValueError('unified generation changed during backup')

    seven = assets / 'sub-seven-lkg'
    slot = seven / 'epochs' / str(now // seven_lkg.SLOT_SECONDS)
    if slot.is_symlink():
        target = str(slot.readlink())
        if not re.fullmatch(r'\.\./gen-[A-Za-z0-9_-]+', target):
            raise ValueError('invalid seven-region generation')
        folder = seven / Path(target).name
        prefix = 'srv/argosbx/sub-seven-lkg/current/'
        for path, asset, _, _ in seven_lkg.VARIANTS.values():
            scope = seven_lkg.scope(path)
            token = seven_lkg.share_token(database, path.rsplit('/', 1)[1], 'col' if scope == 'collection' else 'file')
            if not re.fullmatch(seven_lkg.TOKEN, token):
                raise ValueError('invalid share identity')
            capture(folder / scope / token / asset, prefix + asset)
        capture(folder / seven_lkg.HEADERS_FILENAME, prefix + seven_lkg.HEADERS_FILENAME)
        generation = folder / 'generation.json'
        if generation.exists() or generation.is_symlink():
            capture(generation, prefix + 'generation.json')
            manifest = json.loads(files.pop('remote/' + prefix + 'generation.json'))
            hashes = {Path(k).name: hashlib.sha256(body).hexdigest()
                      for k, body in files.items() if k.startswith('remote/' + prefix)}
            if (manifest.get('schema') != 1 or type(manifest.get('created')) is not int
                    or manifest.get('files') != hashes):
                raise ValueError('invalid seven-region manifest')
            metadata['seven_created_at'] = manifest['created']
        else:
            # The previous publisher used the original generation mtime.
            metadata['seven_created_at'] = int(folder.stat().st_mtime)
        if str(slot.readlink()) != target:
            raise ValueError('seven-region generation changed during backup')
    if db.read_bytes() != files['remote/var/lib/sub-store/sub-store.json']:
        raise ValueError('coordinator database changed during backup')
    files['remote/manifest.json'] = json.dumps(metadata).encode()
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode='wb', mtime=0) as stream, tarfile.open(fileobj=stream, mode='w') as tar:
        for name, body in sorted(files.items()):
            info = tarfile.TarInfo(name)
            info.mode, info.size = 0o600, len(body)
            tar.addfile(info, io.BytesIO(body))
    return buf.getvalue()


def _read_backup(tar):
    files = {}
    size = 0
    for entry in tar:
        name = entry.name
        size += entry.size
        if (not entry.isfile() or entry.issparse() or entry.size < 0 or size > 128 * 1024 * 1024
                or len(files) >= 2048 or name in files or str(Path(name)) != name
                or '..' in Path(name).parts or '\\' in name
                or (not name.startswith('remote/') and name not in ('local/servers.json', BACKUP_INTEGRITY))):
            raise ValueError('备份目录包含异常条目')
        files[name] = tar.extractfile(entry).read()
    return files


def _backup_integrity(files, key, salt, schema=2):
    hashes = {name: hashlib.sha256(body).hexdigest() for name, body in files.items()}
    raw = json.dumps(hashes, sort_keys=True, separators=(',', ':')).encode()
    secret = hashlib.pbkdf2_hmac('sha256', key.read_bytes().splitlines()[0], f'fleet-v{schema}:'.encode() + salt, 200000)
    return {'schema': schema, 'salt': salt.hex(), 'sha256': hashes,
            'hmac': hmac.digest(secret, raw, 'sha256').hex()}


def _backup_coverage(files):
    import seven_lkg
    from subscription_health import checked_variant
    inventory = json.loads(files['local/servers.json'])
    db = json.loads(files['remote/var/lib/sub-store/sub-store.json'])
    if (not isinstance(inventory, dict) or not inventory.get('coordinator')
            or not isinstance(db, dict) or not isinstance(db.get('subs'), (dict, list))
            or not files['remote/etc/caddy-sub/Caddyfile'].strip()):
        raise ValueError('备份核心配置无效')
    unified = {k[len(UNIFIED_PREFIX):]: v for k, v in files.items() if k.startswith(UNIFIED_PREFIX)}
    seven = {k[len(SEVEN_PREFIX):]: v for k, v in files.items() if k.startswith(SEVEN_PREFIX)}
    metadata = json.loads(files.get('remote/manifest.json', b'{}'))
    if unified or metadata.get('unified_layout'):
        manifest = unified.pop('manifest.json', None)
        if manifest or metadata.get('unified_layout') == 'generation':
            if not manifest or json.loads(manifest)['files'] != {
                    k: hashlib.sha256(v).hexdigest() for k, v in unified.items()}:
                raise ValueError('统一订阅备份代次校验失败')
        for name in ('clash.yaml', 'stash-modern.yaml', 'stash-legacy.yaml', 'shadowrocket.txt',
                     'shadowrocket-config.conf', 'shadowrocket-jp.txt', 'shadowrocket-us.txt'):
            checked_variant(unified[name], Path(name).stem, {})
    if seven or 'seven_created_at' in metadata:
        seven_lkg.validate_snapshot_headers(json.loads(seven.pop(seven_lkg.HEADERS_FILENAME)))
        for variant, (_, name, _, _) in seven_lkg.VARIANTS.items():
            checked_variant(seven[name], 'shadowrocket' if variant == 'raw' else variant, {})
    if PREFERRED in files:
        preferred = json.loads(files[PREFERRED])
        if preferred.get('schema') != 1 or not isinstance(preferred.get('rows'), list) or not preferred['rows']:
            raise ValueError('日本优选清单校验失败')
    rules = {}
    for path, body in files.items():
        if path.startswith(('remote/srv/argosbx/ad-rules/', 'remote/srv/argosbx/geo-rules/')):
            name = Path(path).name
            match = re.fullmatch(r'(?:ads|cn-domain|cn-ip|chinamax)-([0-9a-f]{64})\.(mrs|list)', name)
            if (not match or not body or hashlib.sha256(body).hexdigest() != match[1]
                    or match[2] == 'mrs' and not body.startswith(bytes.fromhex('28b52ffd'))):
                raise ValueError('备份规则资产校验失败')
            rules[name] = match[2]
    for body in (*unified.values(), *seven.values()):
        for ref in re.findall(rb'/rules/(?:geo|ad)/([a-z-]+-[0-9a-f]{64}\.(?:mrs|list))', body):
            if ref.decode() not in rules:
                raise ValueError('快照引用的规则资产未备份')
    return {'unified': len(unified), 'seven': len(seven), 'rules': len(rules),
            'dropins': sum('.service.d/' in k and k.endswith('.conf') for k in files),
            'preferred': PREFERRED in files, 'unified_manifest': metadata.get('unified_layout') == 'generation'}


def _backup_region_mode(files):
    """Read the authenticated source mode and reject inconsistent host markers."""
    metadata = json.loads(files.get('remote/manifest.json', b'{}'))
    mode = metadata.get('region_mode', 'legacy')
    expected = {'legacy': (False, False), 'six': (True, False), 'standard': (True, True)}
    if mode not in expected:
        raise ValueError('invalid backup region mode')
    # Archives made before region modes were introduced have no marker metadata.
    if 'region_mode' not in metadata:
        return mode
    for prefix in ('remote/', 'remote/nodes/us/', 'remote/nodes/jp/'):
        if prefix != 'remote/' and not any(name.startswith(prefix) for name in files):
            continue
        flags = tuple(prefix + 'etc/' + name in files for name in
                      ('argosbx-six-regions', 'argosbx-t26-standard'))
        if flags != expected[mode]:
            raise ValueError('inconsistent backup region flags')
    return mode


def _backup_recovery(files, coverage):
    """Require the current fleet's complete, validated exports before rotating backups."""
    import recovery_drill as drill
    import seven_lkg
    metadata = json.loads(files.get('remote/manifest.json', b'{}'))
    mode = _backup_region_mode(files)
    manifest = json.loads(files.get(UNIFIED_PREFIX + 'manifest.json', b'{}'))
    problems = []
    if metadata.get('schema') != 2:
        problems.append('backup_manifest')
    if not coverage['unified_manifest'] or coverage['unified'] != len(drill.UNIFIED_NAMES) or manifest.get('schema') != 1:
        problems.append('unified')
    if coverage['seven'] != len(seven_lkg.VARIANTS):
        problems.append('seven')
    if mode == 'legacy' and not coverage['preferred']:
        problems.append('preferred')
    if not problems:
        try:
            unified = {name: files[UNIFIED_PREFIX + name] for name in drill.UNIFIED_NAMES}
            regions = {key: files[SEVEN_PREFIX + spec[1]] for key, spec in seven_lkg.VARIANTS.items()}
            drill.validate_unified(unified)
            with drill.seven.use_region_mode(mode):
                drill.validate_seven(regions)
            _, feeds = drill.validate_rules(
                {'unified': {Path(k).stem: v for k, v in unified.items()}, 'seven': regions},
                lambda name: files['remote/srv/argosbx/' + name])
            if any(len(entries) != 1 for entries in feeds.values()):
                problems.append('domain_set_references')
        except Exception:
            # Existing, authenticated backups remain inspectable across validator upgrades.
            problems.append('snapshot_validation')
    status = drill.original_status(manifest.get('created'), metadata.get('seven_created_at'))
    return {'archive_complete': not problems, 'coverage_issues': problems,
            'rotation_eligible': not problems and status['original_snapshots_fresh'], **status}


BACKUP_MAGIC = b'Fleet-v3\x00'
MAX_ENCRYPTED = 192 * 1024 * 1024


def _envelope_tag(key, salt, ciphertext):
    secret = hashlib.pbkdf2_hmac('sha256', key.read_bytes().splitlines()[0],
                                 b'fleet-envelope-v3:' + salt, 200000)
    tag = hmac.new(secret, BACKUP_MAGIC + salt, 'sha256')
    tag.update(ciphertext)
    return tag.digest()


def _seal_backup(ciphertext, key):
    salt = os.urandom(16)
    return BACKUP_MAGIC + salt + _envelope_tag(key, salt, ciphertext) + ciphertext


def _strict_archive(data):
    # tarfile stops at the end-of-archive marker before gzip necessarily checks CRC/ISIZE.
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        raw = decoder.decompress(data, 136 * 1024 * 1024 + 1)
    except zlib.error:
        raise ValueError('invalid gzip checksum or data') from None
    if not decoder.eof or decoder.unused_data or len(raw) > 136 * 1024 * 1024:
        raise ValueError('truncated, trailing or oversized gzip data')
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as archive:
        return _read_backup(archive)


def _open_backup(src, key):
    if src.is_symlink() or not src.is_file() or not 0 < src.stat().st_size <= MAX_ENCRYPTED:
        raise ValueError('invalid backup file')
    encrypted = src.read_bytes()
    digest = hashlib.sha256(encrypted).hexdigest()
    schema = 2
    if encrypted.startswith(BACKUP_MAGIC):
        schema = 3
        start = len(BACKUP_MAGIC)
        salt = encrypted[start:start+16]
        tag = encrypted[start+16:start+48]
        encrypted = encrypted[start+48:]
        if not encrypted or not hmac.compare_digest(tag, _envelope_tag(key, salt, encrypted)):
            raise ValueError('backup ciphertext authentication failed')
    if not encrypted.startswith(b'Salted__'):
        raise ValueError('invalid backup header')
    stream = subprocess.run(
        ['openssl', 'enc', '-d', '-aes-256-cbc', '-pbkdf2', '-iter', '200000',
         '-pass', 'file:' + str(key)], input=encrypted, check=True,
        capture_output=True, timeout=60).stdout
    files = _strict_archive(stream)
    if BACKUP_INTEGRITY not in files:
        if schema == 3:
            raise ValueError('备份缺少完整性清单')
        return files, digest, None
    try:
        received = json.loads(files.pop(BACKUP_INTEGRITY))
        salt = bytes.fromhex(received['salt'])
        expected = _backup_integrity(files, key, salt, schema)
        if (len(salt) != 16 or received['schema'] != schema or expected['sha256'] != received['sha256']
                or not hmac.compare_digest(received['hmac'], expected['hmac'])):
            raise ValueError
    except (ValueError, KeyError, TypeError):
        raise ValueError('备份完整性或内容校验失败 (unauthenticated archive)') from None
    return files, digest, schema


def verify_backup(backup_file, passphrase_file):
    src = Path(backup_file).expanduser()
    key = resolve_passphrase_file({}, passphrase_file)
    files, digest, schema = _open_backup(src, key)
    required = ('local/servers.json', 'remote/var/lib/sub-store/sub-store.json', 'remote/etc/caddy-sub/Caddyfile')
    if not all(name in files for name in required):
        raise ValueError('备份缺少关键文件')
    report = {'file': str(src), 'sha256': digest, 'members': len(files) + int(schema is not None)}
    if schema is None:
        if json.loads(files.get('remote/manifest.json', b'{}')).get('schema') == 2:
            raise ValueError('备份缺少完整性清单')
        return {**report, 'verified': False, 'format': 'legacy', 'integrity_verified': False,
                'status': 'required_paths_only', 'archive_complete': False, 'rotation_eligible': False,
                'takeover_ready': False, 'live_authorization_verified': False}
    try:
        coverage = _backup_coverage(files)
        recovery = _backup_recovery(files, coverage)
    except Exception:
        raise ValueError('备份完整性或内容校验失败') from None
    return {**report, 'verified': True, 'format': f'v{schema}', 'integrity_verified': True,
            'coverage': coverage, **recovery}


def _send_backup_part(stamp, offset, window):
    """Run on the coordinator. Never leave a plaintext export on the remote disk."""
    import hashlib, sys, time
    stamp = stamp or int(time.time())
    payload = _collect_backup(now=stamp)
    digest = hashlib.sha256(payload).hexdigest()
    stream = sys.stdout.buffer
    stream.write(f'{stamp} {len(payload)} {digest} {offset}\n'.encode('ascii'))
    stream.flush()
    end = min(len(payload), offset + window)
    for i in range(offset, end, 4096):
        stream.write(payload[i:min(i + 4096, end)])
        stream.flush()
        time.sleep(.02)


def _transfer_backup(config):
    """Only this read-only collector may be retried, never a remote change."""
    import inspect, time
    from lease import ensure_owned, reachable_ssh_args, ssh_candidates
    coord = config['coordinator']
    primary = reachable_ssh_args(config, coord)
    prefix = ("import sys\nsys.path.insert(0, '/opt/argosbx-fleet/current')\n" +
              inspect.getsource(_collect_backup) + '\n')

    def download(route, code, timeout):
        ensure_owned()
        try:
            return subprocess.check_output(route + ['python3 -B -'], input=(prefix + code).encode(),
                                           stderr=subprocess.PIPE, timeout=timeout)
        except subprocess.TimeoutExpired:
            return None
        except subprocess.CalledProcessError as error:
            if error.returncode == 255:
                return None
            raise ValueError('协调机备份采集失败，已停止') from None

    data = download(primary, 'sys.stdout.buffer.write(_collect_backup())\n', 30)
    if data is not None:
        return data
    routes = [r for r in ssh_candidates(config, coord) if r != primary] + [primary]
    deadline = time.monotonic() + 180
    identity = None
    received = bytearray()
    window = 128 * 1024
    failures = 0
    while True:
        left = deadline - time.monotonic()
        if left < 2 or failures >= 4:
            raise RuntimeError('备份传输中断，未替换已有备份')
        offset = len(received)
        stamp = identity[0] if identity else 0
        code = inspect.getsource(_send_backup_part) + f'\n_send_backup_part({stamp}, {offset}, {window})\n'
        packet = download(routes[0], code, min(left, 20))
        if packet is None:
            failures += 1
            routes = routes[1:] + routes[:1]
            continue
        header, sep, block = packet.partition(b'\n')
        if not sep or not re.fullmatch(rb'[0-9]{1,12} [0-9]{1,10} [0-9a-f]{64} [0-9]{1,10}', header):
            raise ValueError('备份分段头无效')
        created, total, digest, start = header.split()
        current = (int(created), int(total), digest)
        if identity is not None and current != identity:
            raise ValueError('回传期间备份内容发生变化，拒绝合并')
        identity = current
        if (not 0 < identity[1] <= 128 * 1024 * 1024 or int(start) != offset or not block
                or len(block) != min(window, identity[1] - offset)):
            raise ValueError('备份分段长度或偏移无效')
        received.extend(block)
        if len(received) == identity[1]:
            if hashlib.sha256(received).hexdigest().encode('ascii') != digest:
                raise ValueError('备份回传完整摘要不匹配')
            ensure_owned()
            return bytes(received)


def _retain_backup(tmp_path, out_dir, requested, eligible, keep):
    """Separate incomplete exports from rotation. Never prune pre-policy or named archives."""
    import time
    if requested is not None:
        if eligible:
            os.replace(tmp_path, requested)
        else:
            try:
                os.link(tmp_path, requested)
            except FileExistsError:
                raise ValueError('新备份缺项或已过期，拒绝覆盖原文件') from None
            tmp_path.unlink()
        return requested
    directory = out_dir if eligible else out_dir / 'partial'
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if directory.is_symlink() or directory.stat().st_mode & 0o077:
        raise ValueError('备份目录权限过宽或为符号链接')
    stamp = time.strftime('%Y%m%d-%H%M%SZ', time.gmtime())
    with lock(out_dir / '.rotation.lock', timeout=10):
        target = directory / f'fleet-backup-{stamp}-{os.urandom(6).hex()}.tar.gz.enc'
        os.replace(tmp_path, target)
        if keep > 0:
            # The previous naming scheme has no random suffix and may hold the only
            # readable backup for an older key. Only this policy's files may rotate.
            pattern = re.compile(r'fleet-backup-\d{8}-\d{6}Z-[0-9a-f]{12}\.tar\.gz\.enc')
            older = (p for p in directory.iterdir() if p != target and pattern.fullmatch(p.name)
                     and not p.is_symlink() and p.is_file())
            for stale in sorted(older, key=lambda p: p.stat().st_mtime_ns, reverse=True)[keep - 1:]:
                stale.unlink(missing_ok=True)
    return target


def create_backup(config, config_path, backup_file=None, passphrase_file=None, keep=5, *, extra_files=None):
    if not backup_file:
        raise ValueError('Automatic backup disabled. Supply an explicit --backup-file for manual export.')
    import tempfile
    key = resolve_passphrase_file(config, passphrase_file)
    coord = config['coordinator']
    remote_gz = _transfer_backup(config)
    out_dir = STATE / 'backups'
    requested = Path(backup_file).expanduser()
    parent = requested.parent
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    inv_path = Path(config_path or os.environ.get('ARGOSBX_SERVERS_FILE', DEFAULT)).expanduser().resolve()
    with tempfile.NamedTemporaryFile(mode='wb', delete=True) as plain, \
         tempfile.NamedTemporaryFile(mode='wb', dir=parent, delete=False) as tmp_enc:
        tmp_path = Path(tmp_enc.name)
        try:
            os.chmod(tmp_path, 0o600)
            with tarfile.open(fileobj=io.BytesIO(remote_gz), mode='r:gz') as src_tar, \
                 tarfile.open(plain.name, mode='w:gz') as dst_tar:
                files = _read_backup(src_tar)
                if not all(k.startswith('remote/') for k in files):
                    raise ValueError('备份来源目录异常')
                for name, body in (extra_files or {}).items():
                    if not name.startswith('remote/nodes/') or '..' in Path(name).parts or name in files:
                        raise ValueError('unsafe recovery path')
                    files[name] = body
                files['local/servers.json'] = inv_path.read_bytes()
                files[BACKUP_INTEGRITY] = json.dumps(_backup_integrity(files, key, os.urandom(16), schema=3)).encode()
                for name, body in sorted(files.items()):
                    info = tarfile.TarInfo(name)
                    info.mode, info.size = 0o600, len(body)
                    dst_tar.addfile(info, io.BytesIO(body))
            subprocess.run(
                ['openssl', 'enc', '-aes-256-cbc', '-pbkdf2', '-iter', '200000', '-salt',
                 '-in', plain.name, '-out', str(tmp_path), '-pass', 'file:' + str(key)],
                check=True, capture_output=True,
            )
            tmp_path.write_bytes(_seal_backup(tmp_path.read_bytes(), key))
            verified = verify_backup(tmp_path, key)
            if not verified['integrity_verified']:
                raise ValueError('新备份缺少完整性证明')
            target = _retain_backup(tmp_path, out_dir, requested, verified['rotation_eligible'], keep)
            verified['file'] = str(target)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise
    return {**verified, 'coordinator': coord, 'passphrase_file': str(key)}


def main():
    p=argparse.ArgumentParser();p.add_argument('command',choices=['inspect','protocol-plan','protocol-apply','protocol-recover','domain-plan','domain-stage','domain-commit','domain-recover','xhttp-stage','xhttp-commit','xhttp-recover','diagnose','certificate-audit','cf-audit','dependency-audit','backup','verify-backup']);p.add_argument('--config');p.add_argument('--server');p.add_argument('--allow-restart',action='store_true');p.add_argument('--observer');p.add_argument('--output');p.add_argument('--backup-file');p.add_argument('--passphrase-file');checks=p.add_mutually_exclusive_group();checks.add_argument('--verify-writes',action='store_true');checks.add_argument('--recover-writes',action='store_true');a=p.parse_args()
    if a.command=='verify-backup':
        if not a.backup_file:p.error('--backup-file is required for verify-backup')
        result = verify_backup(a.backup_file, a.passphrase_file)
        print(json.dumps(result, ensure_ascii=False))
        return 0 if result['verified'] else 2
    if a.command=='backup' and not a.backup_file:
        p.error('Automatic backup disabled. Supply --backup-file for an explicit export.')
    config=read(a.config)
    if a.command=='backup':
        print(json.dumps(create_backup(config,a.config,a.backup_file,a.passphrase_file),ensure_ascii=False));return 0
    if not a.server:
        p.error('--server is required for '+a.command)
    if a.server in config.get('external_hosts',{}):
        if a.observer or a.output or a.verify_writes or a.recover_writes:
            raise ValueError('外部主机不使用诊断专用选项')
        host=config['external_hosts'][a.server]
        if 'protocols' in host and a.command in ('protocol-plan','protocol-apply','protocol-recover'):
            from attached_publish import manage
            file=Path(a.config or os.environ.get('ARGOSBX_SERVERS_FILE',DEFAULT)).expanduser().resolve()
            result=manage(config,file,a.server,a.command,remote,a.allow_restart)
        else:
            result=remote(config,a.server,a.command,allow_restart=a.allow_restart)
        print(json.dumps(result,ensure_ascii=False))
        return 2 if a.command=='inspect' and not result['services_active'] else 0
    if a.command=='dependency-audit':
        import dependency_audit
        from fleet import resolve_path
        if a.allow_restart or a.observer or a.recover_writes:raise ValueError('依赖验收不接受重启、observer 或恢复参数；恢复写测试请用 cf-audit --recover-writes')
        if a.output:
            protected={Path(a.config or os.environ.get('ARGOSBX_SERVERS_FILE',DEFAULT)).expanduser().resolve()}
            protected|={resolve_path(v,config).resolve() for k,v in config.get('cloudflare',{}).items() if k in ('token_file','policy_snapshot')}
            protected|={resolve_path(s['ssh'][k],config).resolve() for s in config['servers'] for k in ('identity_file','known_hosts') if s['ssh'].get(k)}
            output=Path(a.output).expanduser()
            if output.resolve() in protected or output.is_dir() or output.is_symlink():raise ValueError('报告不能覆盖配置、凭据或 SSH 信任文件，也不能写到目录或符号链接')
        targets=[s for s in config['servers'] if s.get('status','active')=='active' and (a.server=='all' or s['id']==a.server)]
        if not targets:raise ValueError('没有选中已启用服务器')
        result=dependency_audit.run(config,targets,remote,a.verify_writes)
        if a.output:save(Path(a.output).expanduser(),result)
        print(json.dumps(result,ensure_ascii=False));return 0 if result['passed'] else 2
    if a.server=='all' or a.output:raise ValueError('--server all 和 --output 仅用于 dependency-audit')
    server=servers(config)[a.server]
    if a.observer and a.command not in ('diagnose','certificate-audit'):raise ValueError('--observer 只用于独立诊断或证书验收')
    if (a.verify_writes or a.recover_writes) and a.command!='cf-audit':raise ValueError('写权限验证只适用于 cf-audit')
    if a.command in ('diagnose','certificate-audit','cf-audit'):
        if a.allow_restart:raise ValueError('维护验收不接受 --allow-restart')
        if a.command=='diagnose':
            import diagnostics
            result=diagnostics.run(config,server,remote,a.observer)
        elif a.command=='certificate-audit':
            import certificates
            result=certificates.run(config,server,remote,a.observer)
        else:
            import cf_audit,cf_probe
            from fleet import resolve_path
            cf=Cloudflare.from_config(config)
            journal=STATE/(a.server+'-cf-permission-check.json')
            if a.recover_writes:result={**cf_probe.recover(cf,journal),'read_only':False}
            else:
                policy=config['cloudflare'].get('policy_snapshot')
                result=cf_audit.audit(cf,server,resolve_path(policy,config) if policy else None)
                if a.verify_writes:
                    result['write_verification']=cf_probe.verify(cf,server,journal)
                    result['writes_tested']=True;result['read_only']=False
    elif a.command.startswith('xhttp-'):
        import tunnels
        cf=Cloudflare.from_config(config);journal=STATE/(a.server+'-xhttp-cf-journal.json')
        if a.command=='xhttp-stage':
            previous=remote(config,a.server,'inspect')['protocols']
            result=remote(config,a.server,'xhttp-stage',server['protocols']['xhttp'])
            if not journal.exists():
                scoped=copy.deepcopy(server);scoped['protocols']={**previous,'xhttp':server['protocols']['xhttp']}
                plan=tunnels.change_plan(cf,scoped,previous)
                if plan:stage(cf,plan,journal)
            result['verification_pending']=True
        elif a.command=='xhttp-commit':
            if not journal.exists():raise ValueError('CF 路由验收日志缺失')
            j=json.loads(journal.read_text());plan=j['plan']
            if not j['ready'] or cf.call(plan['tunnel_path'])['result']['config']!=plan['after']:raise ValueError('CF 路由尚未就绪或已变化')
            live=remote(config,a.server,'inspect')
            if 'xhttp-journal.json' not in live['unfinished_transactions']:
                if live['protocols'].get('xhttp')!=server['protocols']['xhttp'] or not all(live.get(k) for k in ('native_configuration_matches','services_active','source_matches')):
                    raise ValueError('XHTTP 提交状态不匹配，保留 CF 日志')
                result={'committed':True,'existing_services_restarted':False}
            else:result=remote(config,a.server,'xhttp-commit')
            journal.unlink()
        else:
            # Restore only owned CF changes, then remove only the staged service.
            if journal.exists():recover(cf,journal)
            result=remote(config,a.server,'xhttp-recover')
    elif a.command=='inspect':result=remote(config,a.server,'inspect')
    elif a.command=='protocol-plan':result=remote(config,a.server,'plan',{'protocols':server['protocols'],'certificates':server['certificates']})
    elif a.command=='protocol-apply':
        import tunnels
        checked=remote(config,a.server,'planned')
        if checked['protocols']!=server['protocols'] or checked['certificates']!=server['certificates']:raise ValueError('资料在计划后变化，请重新 protocol-plan')
        previous=checked['previous_protocols']
        if checked['restart_required'] and not a.allow_restart:raise ValueError('新入站需要原生服务重启；未修改服务或 Cloudflare，请在维护窗口使用 --allow-restart')
        cf_changed=tunnels.routes({'protocols':previous})!=tunnels.routes(server)
        cf=None;cf_journal=STATE/(a.server+'-protocol-cf.json')
        if cf_changed:
            cf=Cloudflare.from_config(config)
            if cf_journal.exists():raise ValueError('CF 入站有未完成事务，先执行 protocol-recover')
            cf_plan=tunnels.change_plan(cf,server,previous)
            if cf_plan:
                cf_plan.update(protocols_before=previous,protocols_after=server['protocols'])
                stage(cf,cf_plan,cf_journal)
        try:result=remote(config,a.server,'apply',allow_restart=a.allow_restart)
        except Exception:
            # Unknown SSH result: retain CF changes until native state is recovered.
            raise RuntimeError('应用结果未确认；保留 CF/原生恢复日志，请执行 protocol-recover') from None
        cf_journal.unlink(missing_ok=True)
        result['cf_synchronized']=cf_changed
    elif a.command=='protocol-recover':
        cf_journal=STATE/(a.server+'-protocol-cf.json')
        result=remote(config,a.server,'recover',allow_restart=a.allow_restart)
        if cf_journal.exists():
            cf=Cloudflare.from_config(config)
            # If the native apply committed but its SSH reply was lost, keep the matching routes.
            current=remote(config,a.server,'inspect')['protocols']
            saved=json.loads(cf_journal.read_text())['plan']
            if current==saved['protocols_after']:cf_journal.unlink()
            elif current==saved['protocols_before']:recover(cf,cf_journal)
            else:raise ValueError('原生入站被其他操作修改，保留 CF 恢复日志')
    else:
        domain_plan=STATE/(a.server+'-domain-plan.json');journal=STATE/(a.server+'-domain-journal.json')
        cf=Cloudflare.from_config(config)
        if a.command=='domain-plan':
            if journal.exists():raise ValueError('域名迁移未完成，请先恢复；未覆盖原计划')
            desired=server['domain_migration'];plan=build(cf,desired['zone'],server,desired['names'],desired['tunnel_id'])
            plan['inventory']=copy.deepcopy(config);save(domain_plan,plan)
            result={'dns_changes':len(plan['records']),'tunnel_changes':plan['before']!=plan['after'],'original_subscription_preserved':True}
        elif a.command=='domain-stage':
            plan=json.loads(domain_plan.read_text())
            if plan['inventory']!=config:raise ValueError('资料已变化，重新 domain-plan')
            result=stage(cf,plan,journal)
            if plan['names'].get('certificate'):
                try:result['certificate']=remote(config,a.server,'certificate',{'hostname':plan['names']['certificate']})
                except Exception:recover(cf,journal);raise
            saved=json.loads(journal.read_text());saved['certificate']=result.get('certificate');save(journal,saved)
        elif a.command=='domain-commit':
            j=json.loads(journal.read_text());plan=j['plan']
            if not j['ready'] or config!=plan['inventory']:raise ValueError('迁移计划未就绪或已过期')
            if plan['names'].get('certificate') and not (j.get('certificate') or {}).get('ready'):
                raise ValueError('证书阶段未完成，请先 domain-recover；未修改协议或订阅')
            updated=copy.deepcopy(config)
            from protocols import migrate_references
            target=migrate_references(server,plan['names'],j['certificate']['certificate'] if j.get('certificate') else None)
            updated['servers']=[target if s['id']==a.server else s for s in updated['servers']]
            import socket,ipaddress
            # Confirm DNS before touching protocol identities or subscription objects.
            for role in ('ipv4','ipv6'):
                host=target['domains'][role]
                if not host:continue
                family=socket.AF_INET if role=='ipv4' else socket.AF_INET6
                addresses=socket.getaddrinfo(host,None,family)
                if not any(ipaddress.ip_address(x[4][0])==ipaddress.ip_address(target[role]) for x in addresses):raise ValueError('DNS 尚未指向目标服务器')
            planned=remote(config,a.server,'plan',{'protocols':target['protocols'],'certificates':target['certificates']})
            if planned['restart_required'] and not a.allow_restart:raise ValueError('新证书需重载协议进程；已保留旧入口，待维护窗口加 --allow-restart 后提交')
            j['protocol_commit_attempted']=True;j['target_inventory']=updated;save(journal,j)
            original_path=Path(a.config or os.environ.get('ARGOSBX_SERVERS_FILE',DEFAULT))
            candidate=STATE/(a.server+'-domain-candidate.json');save(candidate,updated)
            os.environ['ARGOSBX_SERVERS_FILE']=str(candidate)
            import servers as publisher
            from lease import coordinator
            try:
                remote(config,a.server,'apply',allow_restart=a.allow_restart)
                with lock(STATE/'publisher.lock'),coordinator(config):
                    prepared=publisher.prepare(updated)
                    j['publication_plan']=prepared;save(journal,j)
                    publisher.publish(updated)
                save(original_path,updated)
            except Exception:
                # Keep the durable migration journal. Explicit recovery must first
                # restore the subscription transaction, then the native parameters.
                raise RuntimeError('提交未完成；保留域名日志，执行 domain-recover 恢复') from None
            j['committed']=True;save(journal,j)
            domain_plan.unlink(missing_ok=True);candidate.unlink(missing_ok=True);journal.unlink()
            result={'inventory_updated':True,'subscription_preserved':True,'publication_verified':True,'old_dns_retained':True}
        else:
            if journal.exists() and json.loads(journal.read_text()).get('committed'):raise ValueError('已提交域名引用，不能单独删除 DNS；先恢复配置与订阅')
            if journal.exists():
                j=json.loads(journal.read_text())
                if j.get('protocol_commit_attempted'):
                    from lease import coordinator
                    import servers as publisher,publication
                    with lock(STATE/'publisher.lock'),coordinator(config):
                        publication.recover(publisher.JOURNAL,config,publisher.get,publisher.request,publisher.digest)
                        publication.recover(publisher.STAGING,config,publisher.get,publisher.request,publisher.digest)
                        if j.get('publication_plan'):
                            recovery=STATE/(a.server+'-domain-publication-restore.json')
                            save(recovery,{'backend_sha256':publisher.digest(config['subscription']['backend_url']),'attempted':j['publication_plan']['items'],'temporary':[]})
                            publication.recover(recovery,config,publisher.get,publisher.request,publisher.digest)
                    old=j['plan']['inventory'];original=servers(old)[a.server]
                    # If the native apply was interrupted, recover its file journal first.
                    remote(old,a.server,'recover',allow_restart=a.allow_restart)
                    p=remote(old,a.server,'plan',{'protocols':original['protocols'],'certificates':original['certificates']})
                    if p['restart_required'] and not a.allow_restart:raise ValueError('恢复原证书需维护窗口 --allow-restart；DNS 尚未删除')
                    remote(old,a.server,'apply',allow_restart=a.allow_restart)
                    save(Path(a.config or os.environ.get('ARGOSBX_SERVERS_FILE',DEFAULT)),old)
            remote(config,a.server,'certificate-recover');recover(cf,journal);result={'restored':True}
    print(json.dumps(result,ensure_ascii=False))

if __name__=='__main__':
    try:
        with lock(STATE/'fleet.lock'):code=main()
        sys.exit(code or 0)
    except Exception as e:
        print(str(e) if isinstance(e,(ValueError,RuntimeError)) else type(e).__name__,file=sys.stderr);sys.exit(1)

"""Replicate exactly two validated Caddy certificate pairs over a private channel."""
import argparse
import contextlib
import fcntl
import grp
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import tempfile
import time
from urllib.parse import urlsplit

SOURCE = Path('/var/lib/caddy-sub/.local/share/caddy/certificates/acme-v02.api.letsencrypt.org-directory')
TRUST = Path('/etc/ssl/certs/ca-certificates.crt')
OPENSSL = '/usr/bin/openssl'
CADDY = '/usr/local/bin/caddy'
CONFIG = '/etc/caddy-sub/Caddyfile'
MAX_BLOB = 128 * 1024
OWNER = 0
WEEK = 7 * 86400
HOST = re.compile(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}')
GEN = re.compile(r'cert-gen-[a-z0-9_]{8,48}')
CERT = re.compile(rb'-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----')
KEY = re.compile(rb'-----BEGIN ((?:EC |RSA )?PRIVATE KEY)-----\r?\n[A-Za-z0-9+/=\r\n]+-----END \1-----\s*')


def _require(value):
    if not value:
        raise ValueError('certificate transaction rejected')


def _names(hosts):
    _require(isinstance(hosts, list) and len(hosts) == 2 and len(set(hosts)) == 2
             and all(isinstance(host, str) and HOST.fullmatch(host) for host in hosts))
    return [host + suffix for host in hosts for suffix in ('.crt', '.key')]


@contextlib.contextmanager
def _directory(path, *, search_only=False):
    path = Path(path).absolute()
    _require('..' not in path.parts)
    # Private HA configuration directories permit traversal, not listing.
    access = getattr(os, "O_PATH", os.O_RDONLY) if search_only else os.O_RDONLY
    flags = access | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open('/', flags)
    try:
        for part in path.parts[1:]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def _read(path, *, private=False, owner=None, limit=MAX_BLOB):
    """Never open an untrusted device. Pin the inode with O_PATH on Linux."""
    path = Path(path)
    with _directory(path.parent, search_only=True) as parent, contextlib.ExitStack() as stack:
        before = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        _require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size <= limit
                 and (not private or not before.st_mode & 0o077)
                 and (owner is None or before.st_uid == owner))
        if hasattr(os, 'O_PATH'):
            pin = os.open(path.name, os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
            stack.callback(os.close, pin)
            _require(os.fstat(pin) == before)
            fd = os.open('/proc/self/fd/' + str(pin), os.O_RDONLY | os.O_NONBLOCK)
        else:
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        stream = stack.enter_context(os.fdopen(fd, 'rb'))
        _require(os.fstat(fd) == before)
        data = stream.read(limit + 1)
        after = os.fstat(fd)
        _require(len(data) == before.st_size and before.st_ctime_ns == after.st_ctime_ns
                 and before.st_mtime_ns == after.st_mtime_ns)
        return data


def _openssl(*arguments, body):
    result = subprocess.run([OPENSSL, *arguments], input=body, capture_output=True, timeout=8,
                            env={'LC_ALL': 'C', 'PATH': '/usr/bin:/bin'})
    _require(result.returncode == 0)
    return result.stdout


def _inspect(host, files, *, verify):
    cert, key = files[host + '.crt'], files[host + '.key']
    _require(len(cert) <= 49152 and len(key) <= 8192 and KEY.fullmatch(key))
    chain = CERT.findall(cert)
    _require(1 <= len(chain) <= 6 and not CERT.sub(b'', cert).strip())
    leaf = chain[0] + b'\n'
    dates = _openssl('x509', '-noout', '-startdate', '-enddate', body=leaf)
    start, end = [ssl.cert_time_to_seconds(line.split('=', 1)[1]) for line in dates.decode().splitlines()]
    fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(leaf.decode())).digest()
    if verify:
        now = int(time.time())
        _require(start <= now and end > now + WEEK)
        san = _openssl('x509', '-noout', '-ext', 'subjectAltName', body=leaf).decode().splitlines()
        _require(len(san) == 2 and san[1].strip() == 'DNS:' + host)
        _require(_openssl('x509', '-noout', '-pubkey', body=leaf)
                 == _openssl('pkey', '-pubout', '-passin', 'pass:', body=key))
        _openssl('pkey', '-check', '-noout', '-passin', 'pass:', body=key)
        with tempfile.TemporaryDirectory(prefix='fleet-verify-') as scratch:
            args = ['verify', '-trusted', str(TRUST), '-purpose', 'sslserver', '-verify_hostname', host]
            if len(chain) > 1:
                bundle = Path(scratch) / 'intermediates.pem'
                bundle.write_bytes(b'\n'.join(chain[1:]) + b'\n')
                args.extend(['-untrusted', str(bundle)])
            _openssl(*args, body=leaf)
            _openssl(*args, '-attime', str(now + WEEK), body=leaf)
    return start, end, fingerprint


def _encode(files):
    return json.dumps({k: v.decode('ascii') for k, v in files.items()},
                      sort_keys=True, separators=(',', ':')).encode()


def read_pair(hosts: list[str]) -> bytes:
    """Return sensitive bytes only. No discovery, wildcard, or arbitrary source paths."""
    try:
        files = {name: _read(SOURCE / name.rsplit('.', 1)[0] / name, private=name.endswith('.key'))
                 for name in _names(hosts)}
        for host in hosts:
            _inspect(host, files, verify=True)
        blob = _encode(files)
        _require(len(blob) <= MAX_BLOB)
        return blob
    except Exception:
        raise ValueError('certificate source rejected') from None


def _decode(blob, hosts):
    _require(isinstance(blob, bytes) and 0 < len(blob) <= MAX_BLOB)
    data = json.loads(blob)
    _require(isinstance(data, dict) and data.keys() == set(_names(hosts)))
    files = {name: text.encode('ascii') for name, text in data.items()}
    _require(_encode(files) == blob)
    return files, {host: _inspect(host, files, verify=True) for host in hosts}


def _generation(root, name, hosts, gid):
    _require(GEN.fullmatch(name))
    folder = root / name
    files = {}
    st = folder.lstat()
    _require(stat.S_ISDIR(st.st_mode) and st.st_uid == OWNER and st.st_gid == gid
             and stat.S_IMODE(st.st_mode) == 0o750)
    for file in _names(hosts):
        st = (folder / file).lstat()
        _require(st.st_uid == OWNER and st.st_gid == gid and stat.S_IMODE(st.st_mode) == 0o640)
        files[file] = _read(folder / file, owner=OWNER)
    return files


def _active(root, hosts, gid):
    link = root / 'active'
    if not link.is_symlink() and not link.exists():
        return None, {}
    name = os.readlink(link)
    files = _generation(root, name, hosts, gid)
    return name, files


def _write(root, files, gid):
    folder = Path(tempfile.mkdtemp(dir=root, prefix='cert-gen-'))
    try:
        os.chown(folder, OWNER, gid)
        for name, data in files.items():
            with (folder / name).open('xb') as stream:
                os.fchown(stream.fileno(), OWNER, gid)
                os.fchmod(stream.fileno(), 0o640)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
        folder.chmod(0o750)
        with _directory(folder) as fd:
            os.fsync(fd)
    except BaseException:
        shutil.rmtree(folder)
        raise
    return folder.name


def _switch(root, name, fd):
    pending = root / ('.link-' + name + '-' + os.urandom(6).hex())
    pending.symlink_to(name)
    try:
        os.replace(pending, root / 'active')
        os.fsync(fd)
    finally:
        pending.unlink(missing_ok=True)


def _pid():
    result = subprocess.run(['/usr/bin/systemctl', 'show', 'caddy-sub.service', '-p', 'MainPID', '--value'],
                            capture_output=True, timeout=5, check=True)
    pid = int(result.stdout.strip())
    _require(pid > 1 and Path('/proc', str(pid), 'exe').samefile(CADDY))
    return pid


def _validate():
    subprocess.run([CADDY, 'validate', '--config', CONFIG, '--adapter', 'caddyfile'], check=True,
                   capture_output=True, timeout=15, user='caddy-sub', group='caddy-sub', extra_groups=[],
                   env={'HOME': '/var/lib/caddy-sub', 'PATH': '/usr/local/bin:/usr/bin:/bin'})


def _observe(expected):
    context = ssl.create_default_context(cafile=str(TRUST))
    deadline = time.monotonic() + 15
    while True:
        try:
            for host, fingerprint in expected.items():
                with socket.create_connection(('127.0.0.1', 8443), timeout=2) as raw:
                    with context.wrap_socket(raw, server_hostname=host) as stream:
                        if hashlib.sha256(stream.getpeercert(binary_form=True)).digest() != fingerprint:
                            break
            else:
                return
        except OSError:
            pass
        _require(time.monotonic() < deadline)
        time.sleep(0.25)


def _reload(pid, fingerprints):
    _require(_pid() == pid)
    os.kill(pid, signal.SIGUSR1)
    _observe(fingerprints)
    _require(_pid() == pid)


def _recover(root, fd, hosts, gid, marker):
    # A crash after switching "active" must not turn the next retry into a no-op.
    previous = os.readlink(marker)
    old = _generation(root, previous, hosts, gid)
    fingerprints = {host: _inspect(host, old, verify=False)[2] for host in hosts}
    _switch(root, previous, fd)
    _validate()
    _reload(_pid(), fingerprints)
    marker.unlink()
    os.fsync(fd)


def _install(blob, root, hosts, gid, *, live):
    _require(type(gid) is int and gid >= 0)
    files, values = _decode(blob, hosts)
    root = Path(root).absolute()
    _require(root != Path('/') and '..' not in root.parts)
    root.mkdir(mode=0o750, exist_ok=True, parents=True)
    with _directory(root) as fd:
        fcntl.flock(fd, fcntl.LOCK_EX)
        st = os.fstat(fd)
        _require(st.st_uid == OWNER and not st.st_mode & 0o022)
        if st.st_gid != gid or stat.S_IMODE(st.st_mode) != 0o750:
            os.fchown(fd, OWNER, gid)
            os.fchmod(fd, 0o750)
        marker = root / '.rollback'
        if marker.is_symlink() or marker.exists():
            _require(live)
            _recover(root, fd, hosts, gid, marker)
        previous, old = _active(root, hosts, gid)
        _require(not live or previous)
        if files == old:
            return False
        prior = {}
        if previous:
            for host in hosts:
                start, end, prior[host] = _inspect(host, old, verify=False)
                new_start, new_end, fingerprint = values[host]
                if fingerprint != prior[host]:
                    _require(new_start >= start and new_end > end)
        pid = _pid() if live else None
        name = _write(root, files, gid)
        attempted = False
        try:
            if live:
                marker.symlink_to(previous)
                os.fsync(fd)
            _switch(root, name, fd)
            _require(_active(root, hosts, gid) == (name, files))
            if live:
                _validate()
                attempted = True
                _reload(pid, {host: values[host][2] for host in hosts})
                marker.unlink()
                os.fsync(fd)
        except BaseException:
            if previous:
                _switch(root, previous, fd)
            elif (root / 'active').is_symlink() and os.readlink(root / 'active') == name:
                (root / 'active').unlink()
                os.fsync(fd)
            shutil.rmtree(root / name)
            if attempted:
                _reload(pid, prior)
            if live:
                marker.unlink(missing_ok=True)
                os.fsync(fd)
            raise
        for folder in root.glob('cert-gen-*'):
            if (GEN.fullmatch(folder.name) and folder.name not in (name, previous)
                    and not folder.is_symlink() and folder.is_dir()
                    and {p.name for p in folder.iterdir()} == files.keys()):
                shutil.rmtree(folder, ignore_errors=True)
        return True


def install(blob: bytes, root: Path, hosts: list[str], gid: int) -> bool:
    """Bootstrap or stage private pairs, with no Caddy interaction."""
    try:
        return _install(blob, root, hosts, gid, live=False)
    except Exception:
        raise ValueError('certificate installation rejected') from None


def apply(settings: Path, inbox: Path, root: Path) -> bool:
    try:
        config = json.loads(_read(settings, private=True, owner=OWNER))
        urls = [urlsplit(config[key]) for key in ('public_url', 'backend_url')]
        _require(all(url.scheme == 'https' and url.username is None and not url.fragment for url in urls))
        hosts = [url.hostname for url in urls]
        return _install(_read(inbox, private=True), root, hosts, grp.getgrnam('caddy-sub').gr_gid, live=True)
    except Exception:
        raise ValueError('certificate update failed') from None


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['apply'])
    for key in ('settings', 'inbox', 'root'):
        parser.add_argument(key, type=Path)
    args = parser.parse_args()
    try:
        result = apply(args.settings, args.inbox, args.root)
    except Exception:
        raise SystemExit('certificate update failed') from None
    print(json.dumps({'changed': result}))

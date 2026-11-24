#!/usr/bin/env python3
"""Named Linux keyring profile; reuse the registered bootstrap safety policy."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import resource
import signal
import stat
import subprocess
import sys
import threading

BOOTSTRAP = Path('/usr/local/lib/linux-agent-bootstrap/linux_network.py')
BINARY = Path('/usr/local/bin/sing-box')
MANIFEST = Path('/etc/resilient-personal-network/linux-node.json')
MAX_INPUT = 1024 * 1024


class Rejected(Exception):
    pass


def canonical(config):
    return (json.dumps(config, sort_keys=True, separators=(',', ':'), ensure_ascii=False) + '\n').encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def protected(path, owner=0):
    path = Path(path)
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise Rejected('PATH_REDIRECTED')
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_mode & 0o022:
        raise Rejected('FILE_UNTRUSTED')
    for parent in path.parents:
        info = parent.lstat()
        if info.st_uid not in (0, owner) or info.st_mode & 0o022:
            raise Rejected('PARENT_UNTRUSTED')
    return path.read_bytes()


def validate_registration(data):
    fields = {'schema', 'username', 'profile', 'bootstrap_sha256', 'binary_sha256', 'config_sha256'}
    if not isinstance(data, dict) or set(data) != fields or data['schema'] != 'rpn.linux-node.v1':
        raise Rejected('REGISTRATION_INVALID')
    if not isinstance(data['username'], str) or not re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', data['username']):
        raise Rejected('USER_INVALID')
    if not isinstance(data['profile'], str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,47}', data['profile']):
        raise Rejected('PROFILE_INVALID')
    for key in ('bootstrap_sha256', 'binary_sha256', 'config_sha256'):
        if not isinstance(data[key], str) or not re.fullmatch(r'[0-9a-f]{64}', data[key]):
            raise Rejected('DIGEST_INVALID')
    return data


def load_helper(registration):
    validate_registration(registration)
    raw = protected(BOOTSTRAP)
    if sha(raw) != registration['bootstrap_sha256']:
        raise Rejected('BOOTSTRAP_DRIFT')
    # Execute the already verified bytes rather than reopening a mutable path.
    spec = importlib.util.spec_from_loader('rpn_registered_bootstrap', loader=None)
    helper = importlib.util.module_from_spec(spec)
    helper.__file__ = str(BOOTSTRAP)
    exec(compile(raw, str(BOOTSTRAP), 'exec'), helper.__dict__)
    helper.validate_host()
    helper.validate_binary(BINARY)
    if sha(protected(BINARY)) != registration['binary_sha256']:
        raise Rejected('BINARY_DRIFT')
    return helper


def run(args, data=None, env=None, timeout=20):
    try:
        return subprocess.run(args, input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              env=env, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        raise Rejected('DEPENDENCY_UNAVAILABLE') from None


def session(registration):
    account = pwd.getpwnam(registration['username'])
    if account.pw_uid == 0 or os.geteuid() not in (0, account.pw_uid):
        raise Rejected('USER_MISMATCH')
    root = Path('/run/user') / str(account.pw_uid)
    bus = root / 'bus'
    root_stat, bus_stat = root.lstat(), bus.lstat()
    if (not stat.S_ISDIR(root_stat.st_mode) or root_stat.st_uid != account.pw_uid
            or root_stat.st_mode & 0o077 or not stat.S_ISSOCK(bus_stat.st_mode)
            or bus_stat.st_uid != account.pw_uid):
        raise Rejected('SESSION_UNTRUSTED')
    prefix = []
    if os.geteuid() == 0:
        prefix = ['/usr/sbin/runuser', '-u', account.pw_name, '--']
    # Only necessary non-secret environment crosses the privilege boundary.
    prefix += ['/usr/bin/env', '-i', 'PATH=/usr/bin:/bin', 'HOME=' + account.pw_dir,
               'XDG_RUNTIME_DIR=' + str(root), 'DBUS_SESSION_BUS_ADDRESS=unix:path=' + str(bus)]
    return prefix


def attributes(registration):
    return ['project', 'resilient-personal-network', 'kind', 'network', 'profile', registration['profile']]


def keyring_status(prefix, registration):
    # Query only this exact item; never enumerate the old bootstrap credential.
    query = "{'project': 'resilient-personal-network', 'kind': 'network', 'profile': '" + registration['profile'] + "'}"
    result = run(prefix + ['/usr/bin/gdbus', 'call', '--session', '--dest', 'org.freedesktop.secrets',
                 '--object-path', '/org/freedesktop/secrets', '--method', 'org.freedesktop.Secret.Service.SearchItems', query])
    if result.returncode:
        raise Rejected('KEYRING_UNAVAILABLE')
    raw = result.stdout.strip()
    if re.fullmatch(rb"\(\[objectpath '[A-Za-z0-9_/]+'\],\s*@ao\s*\[\]\)", raw):
        return 'one_unlocked'
    if re.fullmatch(rb'\(@ao\s*\[\],\s*@ao\s*\[\]\)', raw):
        return 'absent'
    raise Rejected('KEYRING_LOCKED_OR_AMBIGUOUS')


def parse_source(raw, registration, helper):
    if not raw or len(raw) > MAX_INPUT:
        raise Rejected('CONFIG_SIZE')
    try:
        source = json.loads(raw)
        if not isinstance(source, dict):
            raise ValueError()
    except (ValueError, UnicodeError):
        raise Rejected('CONFIG_INVALID') from None
    if sha(canonical(source)) != registration['config_sha256']:
        raise Rejected('CONFIG_IDENTITY_MISMATCH')
    source_tuns = [item for item in source.get('inbounds', []) if item.get('type') == 'tun']
    if len(source_tuns) != 1 or not all(subnet in source_tuns[0].get('route_exclude_address', [])
            for subnet in ('100.64.0.0/10', 'fd7a:115c:a1e0::/48')):
        raise Rejected('TAILSCALE_EXCLUSION_REQUIRED')
    adapted = helper.adapt_config(source, 'auto')
    # Preserve Tailscale in addition to helper-derived physical LAN exclusions.
    tun = next(item for item in adapted['inbounds'] if item.get('type') == 'tun')
    exclusions = tun['route_exclude_address']
    for subnet in ('100.64.0.0/10', 'fd7a:115c:a1e0::/48'):
        if subnet not in exclusions:
            raise Rejected('TAILSCALE_EXCLUSION_LOST')
    return source, adapted


def store(registration, raw):
    if os.geteuid() == 0:
        raise Rejected('STORE_REQUIRES_OWNER_SESSION')
    helper = load_helper(registration)
    source, _ = parse_source(raw, registration, helper)
    prefix = session(registration)
    if keyring_status(prefix, registration) != 'absent':
        raise Rejected('KEYRING_ITEM_EXISTS')
    locked = run(prefix + ['/usr/bin/gdbus', 'call', '--session', '--dest', 'org.freedesktop.secrets',
                  '--object-path', '/org/freedesktop/secrets/aliases/default', '--method',
                  'org.freedesktop.DBus.Properties.Get', 'org.freedesktop.Secret.Collection', 'Locked'])
    if locked.returncode or locked.stdout.strip() != b'(<false>,)':
        raise Rejected('KEYRING_COLLECTION_LOCKED')
    saved = run(prefix + ['/usr/bin/secret-tool', 'store', '--label=RPN inactive network profile',
                *attributes(registration)], data=canonical(source))
    if saved.returncode or keyring_status(prefix, registration) != 'one_unlocked':
        raise Rejected('KEYRING_STORE_FAILED')
    result = run(prefix + ['/usr/bin/secret-tool', 'lookup', *attributes(registration)])
    if result.returncode or sha(canonical(json.loads(result.stdout))) != registration['config_sha256']:
        raise Rejected('KEYRING_ROUNDTRIP_FAILED')
    return {'store': 'pass', 'activation': 'not_performed'}


def configuration(registration):
    helper = load_helper(registration)
    prefix = session(registration)
    if keyring_status(prefix, registration) != 'one_unlocked':
        raise Rejected('KEYRING_ENTRY_UNAVAILABLE')
    result = run(prefix + ['/usr/bin/secret-tool', 'lookup', *attributes(registration)])
    if result.returncode:
        raise Rejected('KEYRING_LOOKUP_FAILED')
    _, adapted = parse_source(result.stdout, registration, helper)
    return canonical(adapted)


def check(registration):
    payload = configuration(registration)
    result = run([str(BINARY), 'check', '-c', 'stdin'], data=payload, timeout=30)
    if result.returncode:
        raise Rejected('SING_BOX_CHECK_FAILED')
    return payload


def error_category(raw):
    data = raw.lower()
    for phrase, code in ((b'permission denied', 'RUNTIME_PERMISSION'),
                         (b'address already in use', 'RUNTIME_LISTENER_BUSY'),
                         (b'file exists', 'RUNTIME_ROUTE_EXISTS'),
                         (b'rule-set', 'RUNTIME_RULESET'),
                         (b'certificate', 'RUNTIME_TLS'),
                         (b'network is unreachable', 'RUNTIME_NETWORK_UNREACHABLE'),
                         (b'timeout', 'RUNTIME_TIMEOUT')):
        if phrase in data:
            return code
    return 'SING_BOX_RUNTIME_EXIT'


def rule_set_detail(raw):
    """Classify only complete bounded tail lines; return fixed observations, never text."""
    if not isinstance(raw, bytes) or len(raw) > 8192 or error_category(raw) != 'RUNTIME_RULESET':
        return None
    # A full tail may start mid-line. Discard its first fragment, even if it looks valid.
    if len(raw) == 8192:
        raw = raw.partition(b'\n')[2]
    for line in raw.split(b'\n')[:-1]:
        data = re.sub(rb'\x1b\[[0-9;]*m', b'', line).lower()
        if b'rule-set' not in data:
            continue
        # A URL/tag is not an error cause. Never match words contained in URI values.
        data = re.sub(rb'"https?://[^"\n]*"', b'<url>', data)
        data = re.sub(rb'https?://[^\s"<>]+', b'<url>', data)
        for pattern, category in (
            (rb'\blookup [^\s:]+(?::| on [^\s]+:)|no such host|server misbehaving|temporary failure in name resolution', 'RULESET_DNS'),
            (rb'x509:|tls handshake|certificate verify failed', 'RULESET_TLS'),
            (rb'bad status|unexpected status|invalid status|http status|status code', 'RULESET_HTTP'),
            (rb'invalid magic|unsupported version|invalid rule-set version|decode rule-set|invalid binary rule-set', 'RULESET_FORMAT'),
            (rb'network is unreachable|no route to host', 'RULESET_NETWORK_UNREACHABLE'),
            (rb'i/o timeout|context deadline exceeded|timed out', 'RULESET_TIMEOUT'),
            (rb'connect: connection refused', 'RULESET_CONNECTION_REFUSED'),
            (rb': (?:unexpected )?eof$|connection reset by peer$', 'RULESET_CONNECTION_CLOSED'),
        ):
            if re.search(pattern, data):
                return category
    return 'RULESET_UNCLASSIFIED'


def serve(registration):
    if os.geteuid() != 0:
        raise Rejected('ROOT_REQUIRED')
    payload = check(registration)
    child = subprocess.Popen([str(BINARY), 'run', '-c', 'stdin'], stdin=subprocess.PIPE,
                             stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    tail = bytearray()
    def drain():
        while True:
            part = child.stderr.read(4096)
            if not part:
                break
            tail.extend(part)
            if len(tail) > 8192:
                del tail[:-8192]
    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    previous = {}
    def forward(signum, frame):
        if child.poll() is None:
            child.send_signal(signum)
    try:
        for sig in (signal.SIGINT, signal.SIGTERM):
            previous[sig] = signal.signal(sig, forward)
        child.stdin.write(payload)
        child.stdin.close()
        code = child.wait()
        reader.join(timeout=2)
        if code:
            detail = rule_set_detail(bytes(tail))
            if detail is not None:
                print('NETWORK_DETAIL:' + detail, file=sys.stderr)
            raise Rejected(error_category(bytes(tail)))
        return 0
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                raise Rejected('OWNED_CHILD_STOP_FAILED') from None
        tail.clear()


def main(argv=None):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('store', 'check', 'run'))
    parser.add_argument('--manifest', type=Path, default=MANIFEST)
    parser.add_argument('--username')
    parser.add_argument('--profile')
    for name in ('bootstrap', 'binary', 'config'):
        parser.add_argument('--' + name + '-sha256')
    args = parser.parse_args(argv)
    try:
        if args.action == 'store':
            registration = validate_registration(dict(schema='rpn.linux-node.v1', username=args.username,
                profile=args.profile, bootstrap_sha256=args.bootstrap_sha256,
                binary_sha256=args.binary_sha256, config_sha256=args.config_sha256))
            if sys.stdin.isatty():
                raise Rejected('PROTECTED_INPUT_PIPE_REQUIRED')
            result = store(registration, sys.stdin.buffer.read(MAX_INPUT + 1))
        else:
            if args.manifest != MANIFEST:
                raise Rejected('MANIFEST_PATH_UNREGISTERED')
            registration = validate_registration(json.loads(protected(MANIFEST)))
            if args.action == 'run':
                return serve(registration)
            check(registration)
            result = {'check': 'pass', 'activation': 'not_performed'}
        print(json.dumps(result))
        return 0
    except Exception as exc:
        code = str(exc) if isinstance(exc, Rejected) and re.fullmatch('[A-Z_]+', str(exc)) else 'ADAPTER_FAILED'
        print('NETWORK_ERROR:' + code, file=sys.stderr)
        return 78


if __name__ == '__main__':
    sys.exit(main())

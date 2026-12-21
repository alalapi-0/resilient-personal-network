#!/usr/bin/env python3
"""First-install-only Xray provisioner; secret bytes stay in OS credentials.

Run on the new VPS, not the management workstation. Preflight is read-only.
The caller supplies a pinned, independently verified official archive digest.
This module does not download, configure SSH/firewalls, or switch clients.
"""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import resource
import socket
import time
import stat
import subprocess
import sys
import uuid
import secrets
import zipfile

UNIT = 'rpn-xray.service'
CHECK_UNIT = 'rpn-xray-check.service'
BINARY = Path('/usr/local/lib/resilient-personal-network/xray')
UNIT_PATH = Path('/etc/systemd/system') / UNIT
STORE = Path('/etc/credstore.encrypted')
SERVER_CRED = STORE / 'rpn-xray-config'
CLIENT_CRED = STORE / 'rpn-xray-client'
STATE = Path('/var/lib/resilient-personal-network/secure-install.json')
FORBIDDEN = (BINARY.parent, UNIT_PATH, SERVER_CRED, CLIENT_CRED, STATE.parent,
             Path('/usr/local/etc/xray/config.json'), Path('/usr/local/bin/xray'),
             Path('/etc/systemd/system/xray.service'))


class SafeError(Exception):
    """Messages must be static and must never contain subprocess diagnostics."""


def run(args, *, data=None, timeout=45, ok=(0,)):
    try:
        result = subprocess.run(args, input=data, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=timeout, check=False,
                                env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin',
                                     'LANG': 'C', 'LC_ALL': 'C'})
    except (OSError, subprocess.TimeoutExpired):
        raise SafeError('command unavailable or timed out') from None
    if result.returncode not in ok:
        raise SafeError('command failed; sensitive diagnostics suppressed')
    return result


def digest(data):
    return hashlib.sha256(data).hexdigest()


def safe_parent(path):
    """Reject redirected or non-root-controlled installation ancestors."""
    for parent in (path, *path.parents):
        if not parent.exists() and not parent.is_symlink():
            continue
        info = parent.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise SafeError('installation parent is redirected or not a directory')
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise SafeError('installation parent is not root-controlled')


def preflight():
    if sys.platform != 'linux' or os.geteuid() != 0:
        raise SafeError('requires root on the new Linux VPS')
    if not Path('/run/systemd/system').is_dir():
        raise SafeError('requires the system systemd manager')
    for path in FORBIDDEN:
        if path.exists() or path.is_symlink():
            raise SafeError('existing node or installation state; automatic overwrite refused')
    for path in (BINARY.parent.parent, UNIT_PATH.parent, STORE, STATE.parent.parent):
        safe_parent(path)
    if STORE.exists() and STORE.stat().st_mode & 0o077:
        raise SafeError('credential store must already be private or absent')
    for unit in (UNIT, CHECK_UNIT, 'xray.service'):
        state = run(['systemctl', 'show', unit, '--property=LoadState', '--value']).stdout.strip()
        if state != b'not-found':
            raise SafeError('existing service identity; automatic overwrite refused')
    run(['systemd-creds', '--version'])
    run(['systemd-analyze', '--version'])
    return {'preflight': 'pass', 'changes': 'none'}


def parse_keypair(output):
    fields = {}
    for line in output.decode('ascii', errors='strict').splitlines():
        if ':' not in line:
            continue
        label, value = line.split(':', 1)
        label = re.sub(r'\s+', '', label).lower()
        if label in {'privatekey', 'publickey', 'password(publickey)'}:
            kind = 'private' if label == 'privatekey' else 'public'
            if kind in fields:
                raise SafeError('ambiguous Xray key output')
            value = value.strip()
            if not re.fullmatch(r'[A-Za-z0-9_-]{43}', value):
                raise SafeError('invalid Xray key output')
            fields[kind] = value
    if fields.keys() != {'private', 'public'}:
        raise SafeError('unsupported Xray key output')
    return fields


def metadata(env):
    host = env.get('NODE_HOST', '')
    name = env.get('NODE_NAME', '')
    server_name = env.get('XRAY_SERVER_NAME', '')
    try:
        address = ipaddress.IPv4Address(host)
    except ipaddress.AddressValueError:
        raise SafeError('NODE_HOST must be an IPv4 address') from None
    if not address.is_global:
        raise SafeError('NODE_HOST must be public')
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,47}', name):
        raise SafeError('NODE_NAME must be a short safe label')
    if not re.fullmatch(r'(?=.{1,253}\Z)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}', server_name):
        raise SafeError('XRAY_SERVER_NAME must be a DNS hostname')
    return host, name, server_name


def build_configs(template, keypair, host, name, server_name, *, dual_stack=False):
    client_id = str(uuid.uuid4())
    short_id = secrets.token_hex(8)
    values = {
        'XRAY_LOG_LEVEL': 'none', 'XRAY_PORT': 443,
        'XRAY_UUID': client_id, 'XRAY_FLOW': 'xtls-rprx-vision',
        'XRAY_CLIENT_NAME': name, 'XRAY_REALITY_DEST': server_name + ':443',
        'XRAY_SERVER_NAME': server_name,
        'XRAY_REALITY_PRIVATE_KEY': keypair['private'],
        'XRAY_REALITY_SHORT_ID': short_id,
    }
    rendered = template
    for key, value in values.items():
        token = '${' + key + '}'
        if isinstance(value, str):
            rendered = rendered.replace('"' + token + '"', json.dumps(value))
        else:
            rendered = rendered.replace(token, json.dumps(value))
    if '${' in rendered:
        raise SafeError('unresolved server template fields')
    try:
        server = json.loads(rendered)
    except (ValueError, TypeError):
        raise SafeError('invalid server template') from None
    server['log'] = {'loglevel': 'none', 'access': 'none', 'error': 'none'}
    server['inbounds'][0]['listen'] = '::' if dual_stack else '0.0.0.0'
    server['outbounds'][0]['settings'] = {'domainStrategy': 'UseIPv4'}
    # Resolve destination names before the IP filter; no geoip/geosite downloads.
    server['routing'] = {'domainStrategy': 'IPIfNonMatch', 'rules': [{
        'type': 'field', 'ip': ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10',
                              '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
                              '192.168.0.0/16', '224.0.0.0/4', '240.0.0.0/4',
                              '::/128', '::1/128', 'fc00::/7', 'fe80::/10'],
        'outboundTag': 'blocked'}]}
    client = {'schema': 'rpn.node.v1', 'host': host, 'name': name, 'port': 443,
              'uuid': client_id, 'flow': values['XRAY_FLOW'], 'server_name': server_name,
              'public_key': keypair['public'], 'short_id': short_id}
    return json.dumps(server).encode(), json.dumps(client).encode()


def archive_binary(archive, expected_hash):
    if not re.fullmatch('[0-9a-fA-F]{64}', expected_hash):
        raise SafeError('explicit archive SHA256 required')
    if archive.is_symlink() or not archive.is_file():
        raise SafeError('archive must be a regular non-symlink file')
    data = archive.read_bytes()
    if digest(data) != expected_hash.lower():
        raise SafeError('archive checksum mismatch')
    import io
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as package:
            matches = [entry for entry in package.infolist() if entry.filename == 'xray']
            if len(matches) != 1 or matches[0].file_size > 256 * 1024 * 1024:
                raise SafeError('archive binary missing, duplicated or too large')
            kind = (matches[0].external_attr >> 16) & 0o170000
            if kind not in (0, stat.S_IFREG):
                raise SafeError('archive binary is not a regular file')
            binary = package.read(matches[0])
    except (zipfile.BadZipFile, RuntimeError, OSError):
        raise SafeError('invalid archive') from None
    if not binary.startswith(b'\x7fELF'):
        raise SafeError('archive does not contain a Linux binary')
    return binary


class Transaction:
    def __init__(self):
        self.owned = {}
        self.created_dirs = []

    def mkdir(self, path, mode):
        if path.exists():
            safe_parent(path)
            return
        safe_parent(path.parent)
        path.mkdir(mode=mode)
        path.chmod(mode)
        self.created_dirs.append(path)

    def write(self, path, data, mode):
        safe_parent(path.parent)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
        try:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(data)
                os.fchmod(stream.fileno(), mode)
                stream.flush()
                os.fsync(stream.fileno())
        except BaseException:
            # Partial writes are never reused. Remember exact bytes for scoped cleanup.
            self.owned[path] = digest(path.read_bytes())
            raise
        self.owned[path] = digest(data)

    def unchanged(self, path):
        return (path in self.owned and not path.is_symlink() and path.is_file()
                and digest(path.read_bytes()) == self.owned[path])

    def rollback(self):
        # Only stop the exact unit whose content this transaction installed.
        if UNIT_PATH in self.owned and not self.unchanged(UNIT_PATH):
            raise SafeError('service changed concurrently; rollback refused')
        if self.unchanged(UNIT_PATH):
            run(['systemctl', 'disable', '--now', UNIT], ok=(0, 1, 5))
        retained = False
        for path in reversed(self.owned):
            if path in (SERVER_CRED, CLIENT_CRED):
                retained = True  # encrypted recovery material, never plaintext backups
                continue
            if self.unchanged(path):
                path.unlink()
            else:
                retained = True
        run(['systemctl', 'daemon-reload'])
        for path in reversed(self.created_dirs):
            try:
                path.rmdir()
            except OSError:
                retained = True
        return retained


def verify_dual_stack(port):
    """A wildcard owned by this exact unit must accept TCP over both loopbacks."""
    wildcard = {f'{address}:{port}'.encode() for address in ('*', '[::]', '0.0.0.0')}
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        pid = run(['systemctl', 'show', UNIT, '--property=MainPID', '--value'], timeout=3).stdout.strip()
        lines = run(['ss', '-Hlnpt', 'sport', '=', ':' + str(port)], timeout=3).stdout.splitlines()
        if pid.isdigit() and int(pid) > 1 and lines and all(
                len(line.split()) >= 5 and line.split()[3] in wildcard and
                re.findall(rb'pid=(\d+),', line) == [pid] for line in lines):
            try:
                for family, address in ((socket.AF_INET, '127.0.0.1'), (socket.AF_INET6, '::1')):
                    with socket.socket(family, socket.SOCK_STREAM) as probe:
                        probe.settimeout(1)
                        probe.connect((address, port))
                return
            except OSError:
                pass
        time.sleep(.2)
    raise SafeError('candidate service did not accept both IPv4 and IPv6 locally')


def encrypt_credential(name, cleartext):
    encrypted = run(['systemd-creds', 'encrypt', '--with-key=host', '--name=' + name,
                     '-', '-'], data=cleartext).stdout
    if not encrypted or len(encrypted) > 1024 * 1024:
        raise SafeError('credential encryption returned invalid output')
    return encrypted


def apply(args):
    preflight()
    host, name, server_name = metadata(os.environ)
    if not re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+', args.version):
        raise SafeError('fixed release version required')
    binary = archive_binary(args.archive, args.sha256)
    template = args.server_template.read_text(encoding='utf-8')
    unit = args.unit_template.read_bytes()
    # The service is deliberately fixed rather than accepting arbitrary unit content.
    if b'LoadCredentialEncrypted=xray.json:/etc/credstore.encrypted/rpn-xray-config' not in unit:
        raise SafeError('unit missing the protected credential reference')
    transaction = Transaction()
    try:
        transaction.mkdir(BINARY.parent, 0o755)
        transaction.write(BINARY, binary, 0o755)
        version = run([str(BINARY), 'version']).stdout.decode('ascii', errors='replace').splitlines()[0]
        if not re.match(r'^Xray ' + re.escape(args.version[1:]) + r'(?:\s|$)', version):
            raise SafeError('installed binary version mismatch')
        keypair = parse_keypair(run([str(BINARY), 'x25519']).stdout)
        config, client = build_configs(template, keypair, host, name, server_name, dual_stack=args.dual_stack)
        server_encrypted = encrypt_credential('xray.json', config)
        client_encrypted = encrypt_credential('client.json', client)
        # Explicit decryption roundtrip, captured only in memory.
        if run(['systemd-creds', 'decrypt', '--name=xray.json', '-', '-'],
               data=server_encrypted).stdout != config:
            raise SafeError('server credential roundtrip failed')
        if run(['systemd-creds', 'decrypt', '--name=client.json', '-', '-'],
               data=client_encrypted).stdout != client:
            raise SafeError('client credential roundtrip failed')
        transaction.mkdir(STORE, 0o700)
        transaction.write(SERVER_CRED, server_encrypted, 0o600)
        transaction.write(CLIENT_CRED, client_encrypted, 0o600)
        transaction.write(UNIT_PATH, unit, 0o644)
        run(['systemd-analyze', 'verify', str(UNIT_PATH)])
        run(['systemctl', 'daemon-reload'])
        # The check runs with the same OS credential boundary and service identity.
        run(['systemd-run', '--unit=' + CHECK_UNIT, '--wait', '--collect', '--quiet',
             '--property=DynamicUser=yes', '--property=User=rpn-xray',
             '--property=LimitCORE=0', '--property=StandardOutput=null',
             '--property=StandardError=null',
             '--property=LoadCredentialEncrypted=xray.json:' + str(SERVER_CRED),
             '/bin/sh', '-c',
             'case "$(stat -f -c %T "$CREDENTIALS_DIRECTORY")" in ramfs|tmpfs) ;; *) exit 78;; esac; '
             'exec /usr/local/lib/resilient-personal-network/xray run -test '
             '-config "$CREDENTIALS_DIRECTORY/xray.json"'], timeout=60)
        run(['systemctl', 'enable', '--now', UNIT], timeout=60)
        if run(['systemctl', 'is-active', UNIT]).stdout.strip() != b'active':
            raise SafeError('new service did not become active')
        if run(['systemctl', 'is-enabled', UNIT]).stdout.strip() != b'enabled':
            raise SafeError('new service was not enabled')
        if args.dual_stack:
            verify_dual_stack(json.loads(client)['port'])
        transaction.mkdir(STATE.parent, 0o700)
        transaction.write(STATE, json.dumps({'schema': 'rpn.secure-install.v1',
            'version': args.version, 'archive_sha256': args.sha256.lower(),
            'binary_sha256': digest(binary), 'unit_sha256': digest(unit),
            'server_credential_sha256': digest(server_encrypted),
            'client_credential_sha256': digest(client_encrypted),
            'preimages': 'owned installation paths absent', 'status': 'active',
            'firewall': 'not_managed', 'client_adoption': 'not_performed'}).encode(), 0o600)
    except BaseException as error:
        reason = str(error) if isinstance(error, SafeError) else 'internal operation failed'
        try:
            retained = transaction.rollback()
        except BaseException:
            raise SafeError('installation failed; scoped rollback incomplete; inspect owned state') from None
        recovery = ('encrypted recovery state retained' if retained else 'owned files rolled back')
        raise SafeError('installation failed: ' + reason + '; ' + recovery) from None
    return {'installation': 'pass', 'service': 'active', 'enabled': True,
            'configuration_storage': 'systemd_encrypted_credentials',
            'firewall': 'not_managed', 'client_adoption': 'not_performed'}


def protected_file(path, *, private=True):
    info = path.lstat()
    forbidden = 0o077 if private else 0o022
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & forbidden:
        raise SafeError('protected file ownership or mode invalid')
    return path.read_bytes()


def export_client():
    if sys.platform != 'linux' or os.geteuid() != 0:
        raise SafeError('requires root on the node')
    if sys.stdout.isatty():
        raise SafeError('refusing credential output to a terminal; use a direct protected-store pipe')
    safe_parent(STORE)
    state = json.loads(protected_file(STATE))
    for path, field, private in ((CLIENT_CRED, 'client_credential_sha256', True),
                                 (SERVER_CRED, 'server_credential_sha256', True),
                                 (UNIT_PATH, 'unit_sha256', False),
                                 (BINARY, 'binary_sha256', False)):
        if digest(protected_file(path, private=private)) != state.get(field):
            raise SafeError('owned service or credential state changed; export refused')
    if run(['systemctl', 'is-active', UNIT]).stdout.strip() != b'active':
        raise SafeError('client export requires the active owned service')
    payload = run(['systemd-creds', 'decrypt', '--name=client.json', str(CLIENT_CRED), '-']).stdout
    try:
        data = json.loads(payload)
        expected = {'schema', 'host', 'port', 'uuid', 'flow', 'server_name',
                    'public_key', 'short_id', 'name'}
        if set(data) != expected or data.get('schema') != 'rpn.node.v1':
            raise ValueError
        server_raw = run(['systemd-creds', 'decrypt', '--name=xray.json',
                          str(SERVER_CRED), '-']).stdout
        server = json.loads(server_raw)['inbounds'][0]
        reality = server['streamSettings']['realitySettings']
        if (data['port'] != server['port']
                or data['uuid'] != server['settings']['clients'][0]['id']
                or data['flow'] != server['settings']['clients'][0]['flow']
                or reality['serverNames'] != [data['server_name']]
                or reality['shortIds'] != [data['short_id']]):
            raise ValueError
        if state.get('active_backend') == 'sing-box':
            active_binary = BINARY.parent / 'sing-box'
            active_credential = STORE / 'rpn-singbox-config'
            if (digest(protected_file(active_binary, private=False)) != state['active_binary_sha256']
                    or digest(protected_file(active_credential)) != state['active_credential_sha256']):
                raise ValueError
            active = json.loads(run(['systemd-creds', 'decrypt', '--name=singbox.json',
                                     str(active_credential), '-']).stdout)['inbounds'][0]
            if (active['listen_port'] != data['port'] or active['users'][0]['uuid'] != data['uuid']
                    or active['users'][0]['flow'] != data['flow']
                    or active['tls']['server_name'] != data['server_name']
                    or active['tls']['reality']['short_id'] != [data['short_id']]
                    or active['tls']['reality']['private_key'] != reality['privateKey']):
                raise ValueError
    except (ValueError, TypeError, KeyError, IndexError):
        raise SafeError('client credential schema or active-server consistency invalid') from None
    sys.stdout.buffer.write(payload)
    sys.stdout.buffer.flush()


def main():
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command')
    commands.add_parser('preflight')
    commands.add_parser('export-client')
    install = commands.add_parser('apply')
    install.add_argument('--archive', type=Path, required=True)
    install.add_argument('--sha256', required=True)
    install.add_argument('--version', required=True)
    install.add_argument('--server-template', type=Path, required=True)
    install.add_argument('--dual-stack', action='store_true', help='require IPv4 and IPv6 TCP ingress')
    install.add_argument('--unit-template', type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == 'export-client':
            export_client()
        else:
            result = apply(args) if args.command == 'apply' else preflight()
            print(json.dumps(result))
    except SafeError as error:
        print('[error] ' + str(error), file=sys.stderr)
        return 1
    except (OSError, ValueError, IndexError, KeyError, UnicodeError):
        # Do not print caught exception text: paths and subprocess diagnostics may be sensitive.
        print('[error] secure VPS operation failed; no credential diagnostics emitted', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

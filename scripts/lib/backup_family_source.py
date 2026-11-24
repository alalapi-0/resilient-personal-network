"""Discover an optional IPv6 SSH address on the registered VPS; never change connectivity.

discover() returns private in-process transport input. Expose only status to humans.
The remote branch uses only the Python standard library, iproute2 and ssh-keyscan.
"""
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import selectors
import shutil
import subprocess
import sys
import tempfile
import time

UNAVAILABLE = {
    'management_interface_unknown', 'no_global_ipv6', 'ambiguous_global_ipv6',
    'ipv6_listener_absent', 'ipv6_ssh_unverified', 'vps_probe_unavailable',
}
REMOTE_PATH = '/usr/sbin:/usr/bin:/sbin:/bin'
REMOTE_ARG = '--internal-vps-family-source'
SSH_KEY_PREFIX = b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20'


def global_v6(text):
    if not isinstance(text, str) or '%' in text:
        return None
    try:
        addr = ipaddress.IPv6Address(text)
    except ValueError:
        return None
    if (addr not in ipaddress.IPv6Network('2000::/3') or addr in ipaddress.IPv6Network('3fff::/20')
            or not addr.is_global or addr.sixtofour or addr.teredo):
        return None
    return str(addr)


def interface_v6(interfaces, local):
    """Select only from the interface which owns the server end of this authenticated SSH session."""
    interfaces = [row for row in interfaces if 'UP' in row.get('flags', ()) and 'LOOPBACK' not in row['flags']
                  and any(info.get('local') == local and info.get('family') == 'inet'
                          for info in row.get('addr_info', ()))]
    if len(interfaces) != 1:
        return 'management_interface_unknown', None
    addresses = set()
    for info in interfaces[0]['addr_info']:
        if info.get('family') != 'inet6' or info.get('scope') != 'global':
            continue
        unstable = ('temporary', 'secondary', 'deprecated', 'tentative', 'dadfailed', 'optimistic')
        if any(info.get(flag) or flag in info.get('flags', ()) for flag in unstable):
            continue
        if any(info.get(field) in (0, '0') for field in ('preferred_life_time', 'valid_life_time')):
            continue
        addr = global_v6(info.get('local'))
        if addr:
            addresses.add(addr)
    if len(addresses) != 1:
        return ('ambiguous_global_ipv6' if addresses else 'no_global_ipv6'), None
    return 'candidate', addresses.pop()


def has_listener(output, addr, port):
    for row in output.splitlines():
        fields = row.split()
        if len(fields) < 5 or fields[0] != 'LISTEN':
            continue
        host, sep, service = fields[3].rpartition(':')
        if sep and service == str(port):
            host = host.strip('[]')
            if host in ('::', '*') or global_v6(host) == addr:
                return True
    return False


def scanned_key(output, addr, port):
    digests = set()
    labels = {f'[{addr}]:{port}'.encode()}
    if port == 22:
        labels.add(addr.encode())
    for row in output.splitlines():
        if not row or row.startswith(b'#'):
            continue
        fields = row.split()
        if len(fields) != 3 or fields[0] not in labels or fields[1] != b'ssh-ed25519':
            return None
        try:
            blob = base64.b64decode(fields[2], validate=True)
        except ValueError:
            return None
        if len(blob) != len(SSH_KEY_PREFIX) + 32 or not blob.startswith(SSH_KEY_PREFIX):
            return None
        digests.add(hashlib.sha256(blob).hexdigest())
    return digests.pop() if len(digests) == 1 else None


def host_run(program, *args):
    binary = shutil.which(program, path=REMOTE_PATH)
    if not binary:
        raise ValueError('vps_probe_unavailable')
    return subprocess.run([binary, *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, env={'LC_ALL': 'C', 'PATH': REMOTE_PATH}, timeout=5)


def observe(ssh_connection, run=host_run):
    parts = ssh_connection.split()
    if len(parts) != 4 or not parts[3].isascii() or not parts[3].isdecimal():
        return {'status': 'management_interface_unknown'}
    try:
        address = ipaddress.ip_address(parts[2])
        if address.version == 6:
            address = address.ipv4_mapped
        if address is None:
            return {'status': 'management_interface_unknown'}
        local, port = str(address), int(parts[3])
    except ValueError:
        return {'status': 'management_interface_unknown'}
    if not 1 <= port <= 65535:
        return {'status': 'management_interface_unknown'}
    rows = run('ip', '-j', 'address', 'show')
    if rows.returncode or len(rows.stdout) > 1024 * 1024:
        return {'status': 'vps_probe_unavailable'}
    status, addr = interface_v6(json.loads(rows.stdout), local)
    if not addr:
        return {'status': status}
    socks = run('ss', '-H', '-6', '-lnt', 'sport = :' + str(port))
    if socks.returncode or len(socks.stdout) > 65536:
        return {'status': 'vps_probe_unavailable'}
    if not has_listener(socks.stdout.decode('ascii'), addr, port):
        return {'status': 'ipv6_listener_absent'}
    # This is a local probe of the VPS's own selected IPv6 address. Its answer is
    # evidence to compare against the existing approved key, never a new trust source.
    offer = run('ssh-keyscan', '-6', '-T', '3', '-p', str(port), '-t', 'ed25519', addr)
    key = scanned_key(offer.stdout, addr, port) if not offer.returncode and len(offer.stdout) <= 8192 else None
    if not key:
        return {'status': 'ipv6_ssh_unverified'}
    return {'status': 'observed', 'ipv6': addr, 'ssh_port': port, 'ed25519_sha256': key}


def read_reply(argv):
    """Only the fixed read-only helper goes to the remote shell. Bound time and stdout bytes."""
    with Path(__file__).open('rb') as code, subprocess.Popen(
            argv, stdin=code, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
        try:
            deadline = time.monotonic() + 22
            buf = bytearray()
            with selectors.DefaultSelector() as ready:
                ready.register(proc.stdout, selectors.EVENT_READ)
                while ready.select(max(0, deadline - time.monotonic())):
                    part = os.read(proc.stdout.fileno(), 4097)
                    if not part:
                        if proc.wait(timeout=max(0, deadline - time.monotonic())) == 0:
                            return json.loads(buf)
                        return None
                    buf.extend(part)
                    if len(buf) > 4096 or time.monotonic() >= deadline:
                        return None
            return None
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    proc.kill()


def verified(reply, keys, port):
    if not isinstance(reply, dict):
        return 'management_ssh_unavailable', None
    status = reply.get('status')
    if isinstance(status, str) and status in UNAVAILABLE and set(reply) == {'status'}:
        return status, None
    if (status != 'observed' or set(reply) != {'status', 'ipv6', 'ssh_port', 'ed25519_sha256'}
            or type(reply['ssh_port']) is not int or reply['ssh_port'] != port):
        return 'response_unverified', None
    addr = global_v6(reply.get('ipv6'))
    if not addr or addr != reply['ipv6'] or not isinstance(reply['ed25519_sha256'], str):
        return 'response_unverified', None
    if reply['ed25519_sha256'] not in {hashlib.sha256(key).hexdigest() for key in keys}:
        return 'ipv6_host_key_mismatch', None
    return 'verified', addr


def discover(directory, generation):
    from . import backup_release, vps_registry as registry
    directory = Path(directory)

    def bound():
        if backup_release.current_candidate() != (directory, generation):
            raise registry.RegistryError('STALE_FAMILY_SOURCE')
        entry, sha = registry.load()
        registry.expected_hash(generation['vps_registry_sha256'], sha)
        return entry

    entry = bound()
    # Compare the actual public pin bytes against the immutable candidate, including
    # immediately before returning; content of an external reference can drift without a new SHA.
    def pins():
        raw = registry.public_host_pins(entry)
        if raw != registry.check_file(directory / 'vps_known_hosts', nonempty=True).read_bytes():
            raise registry.RegistryError('FAMILY_SOURCE_PIN_CHANGED')
        return raw

    approved = pins()
    try:
        keys = backup_release.endpoint_keys(entry, approved)
    except (ValueError, OSError, subprocess.SubprocessError):
        keys = set()
    try:
        with tempfile.TemporaryDirectory(prefix='rpn-family-') as temp:
            tmp = Path(temp).resolve()
            registry.replace(tmp, 'pins', approved)
            registry.replace(tmp, 'ssh.conf', registry.render(dict(entry, known_hosts_file=str(tmp / 'pins'))))
            reply = (read_reply(['/usr/bin/ssh', '-T', '-o', 'ConnectTimeout=6', '-F', str(tmp / 'ssh.conf'),
                                 'rpn-vps', '/usr/bin/python3 -I -B - ' + REMOTE_ARG]) if keys else None)
    except (OSError, ValueError, subprocess.SubprocessError, RecursionError):
        reply = None
    status, addr = verified(reply, keys, entry['ssh_port']) if keys else ('approved_ipv6_pin_unavailable', None)
    bound()
    if pins() != approved:
        raise registry.RegistryError('FAMILY_SOURCE_PIN_CHANGED')
    return {'schema': 1, 'vps_registry_sha256': generation['vps_registry_sha256'],
            'manifest_sha256': generation['manifest_sha256'], 'status': status,
            'ipv6': addr, 'ssh_port': entry['ssh_port']}


if __name__ == '__main__':
    if sys.argv[1:] != [REMOTE_ARG] or sys.stdin.isatty() or sys.stdout.isatty() or 'SSH_CONNECTION' not in os.environ:
        raise SystemExit('Internal read-only VPS probe; use the management entry point.')
    try:
        reply = observe(os.environ['SSH_CONNECTION'])
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.SubprocessError):
        reply = {'status': 'vps_probe_unavailable'}
    sys.stdout.buffer.write(json.dumps(reply, separators=(',', ':')).encode())

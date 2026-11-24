#!/usr/bin/env python3
"""Explicit first activation of a registered Linux node; run only after review."""
import argparse
import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import resource
import stat
import subprocess
import sys
import time

SERVICE = 'linux-agent-network.service'
ROOT = Path('/usr/local/lib/resilient-personal-network-linux')
RUNTIME = ROOT / 'linux_node_runtime.py'
CONFIG_DIR = Path('/etc/resilient-personal-network')
MANIFEST = CONFIG_DIR / 'linux-node.json'
STATE_DIR = Path('/var/lib/resilient-personal-network-linux')
DROPIN = Path('/etc/systemd/system/linux-agent-network.service.d/50-rpn-node.conf')
DROPIN_BYTES = (b'[Service]\nExecStart=\nExecStart=/usr/bin/python3 -I -B '
                b'/usr/local/lib/resilient-personal-network-linux/linux_node_runtime.py run\n'
                b'LimitCORE=0\n')


class Rejected(Exception):
    pass


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(args, timeout=20, codes=(0,)):
    try:
        result = subprocess.run(args, capture_output=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        raise Rejected('COMMAND_UNAVAILABLE') from None
    if result.returncode not in codes:
        raise Rejected('COMMAND_FAILED')
    return result


def safe_parent(path):
    for candidate in (path, *path.parents):
        if not candidate.exists() and not candidate.is_symlink():
            continue
        info = candidate.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise Rejected('INSTALL_PARENT_UNTRUSTED')


def composition():
    value = run(['systemctl', 'cat', SERVICE]).stdout
    # Only known public unit composition may become a non-secret recovery record.
    if any(re.match(rb'\s*' + key + rb'\s*=', line) for line in value.splitlines()
           for key in (b'Environment', b'EnvironmentFile', b'SetCredential', b'SetCredentialEncrypted')):
        raise Rejected('UNIT_REQUIRES_SEPARATE_SECRET_REVIEW')
    return value


def properties():
    fields = ('FragmentPath', 'DropInPaths', 'LoadState', 'UnitFileState', 'ActiveState',
              'SubState', 'MainPID', 'ExecMainStartTimestampMonotonic', 'NRestarts')
    raw = run(['systemctl', 'show', SERVICE, *['--property=' + k for k in fields]]).stdout.decode()
    return dict(line.split('=', 1) for line in raw.splitlines() if '=' in line)


def unit_sections(raw):
    result = {}
    name = None
    lines = []
    for line in raw.splitlines():
        if line.startswith(b'# /'):
            if name is not None:
                result[name] = b'\n'.join(lines).strip()
            name, lines = line[2:], []
        else:
            lines.append(line)
    if name is not None:
        result[name] = b'\n'.join(lines).strip()
    if not result:
        raise Rejected('UNIT_COMPOSITION_UNRECOGNIZED')
    return result


def baseline_unchanged(raw, old):
    current = unit_sections(raw)
    current.pop(str(DROPIN).encode(), None)
    return current == unit_sections(old)


def management(peer):
    try:
        address = ipaddress.ip_address(peer)
    except ValueError:
        raise Rejected('MANAGEMENT_PEER_INVALID') from None
    if address not in ipaddress.ip_network('100.64.0.0/10') and address not in ipaddress.ip_network('fd7a:115c:a1e0::/48'):
        raise Rejected('MANAGEMENT_PEER_NOT_TAILSCALE')
    routes = json.loads(run(['/usr/bin/ip', '-j', 'route', 'get', peer]).stdout)
    if len(routes) != 1 or routes[0].get('dev') != 'tailscale0':
        raise Rejected('MANAGEMENT_ROUTE_UNSAFE')
    if run(['systemctl', 'is-active', 'tailscaled.service']).stdout.strip() != b'active':
        raise Rejected('TAILSCALE_NOT_ACTIVE')
    return {'device': 'tailscale0', 'table': str(routes[0].get('table', 'main'))}


def desktops_absent(desktop_pid, app_server_pid):
    # These identities must come from the incident's verified desktop/child
    # ownership record, never a process-name search. PID reuse fails closed;
    # this check never terminates anything, including standalone CLI daemons.
    if desktop_pid == app_server_pid:
        raise Rejected('VERIFIED_CODEX_PROCESS_ID_REQUIRED')
    for pid in (desktop_pid, app_server_pid):
        if type(pid) is not int or pid <= 1:
            raise Rejected('VERIFIED_CODEX_PROCESS_ID_REQUIRED')
        if (Path('/proc') / str(pid)).exists():
            raise Rejected('VERIFIED_CODEX_PROCESS_NOT_ABSENT')
    for directory in Path('/proc').iterdir():
        if not directory.name.isdigit():
            continue
        try:
            target = os.readlink(directory / 'exe')
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            continue
        if target == '/usr/lib/chatgpt/ChatGPT':
            raise Rejected('LINUX_CODEX_DESKTOP_MUST_REMAIN_CLOSED')


def network_probe(payload):
    config = json.loads(payload)
    nodes = [item for item in config['outbounds'] if item.get('type') == 'vless']
    if len(nodes) != 1:
        raise Rejected('NODE_IDENTITY_AMBIGUOUS')
    base = ['/usr/bin/curl', '-4', '--silent', '--show-error', '--noproxy', '*',
            '--connect-timeout', '8', '--max-time', '15', '--max-filesize', '1048576',
            '--write-out', '\n%{http_code}']
    raw = run(base + ['https://api.ipify.org'], timeout=18).stdout
    body, status = raw.rsplit(b'\n', 1)
    if status != b'200' or body.decode().strip() != nodes[0]['server']:
        raise Rejected('NEW_NODE_EGRESS_MISMATCH')
    raw = run(base + ['https://api.openai.com/v1/models'], timeout=18).stdout
    if raw.rsplit(b'\n', 1)[-1] != b'401':
        raise Rejected('OPENAI_PATH_NOT_VERIFIED')
    return {'egress': 'new_node', 'openai_https': 'unauthenticated_401', 'account_auth': 'not_tested'}


def load_runtime(raw):
    spec = importlib.util.spec_from_loader('rpn_linux_candidate', loader=None)
    module = importlib.util.module_from_spec(spec)
    module.__file__ = str(RUNTIME)
    exec(compile(raw, str(RUNTIME), 'exec'), module.__dict__)
    return module


class OwnedFiles:
    def __init__(self):
        self.files = {}
        self.directories = []
    def mkdir(self, path, mode):
        if path.exists():
            safe_parent(path)
            return
        safe_parent(path.parent)
        path.mkdir(mode=mode)
        path.chmod(mode)
        self.directories.append(path)
    def write(self, path, data, mode):
        safe_parent(path.parent)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
        with os.fdopen(fd, 'wb') as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        path.chmod(mode)
        self.files[path] = sha(data)
    def unchanged(self, path):
        return (path in self.files and not path.is_symlink() and path.is_file()
                and sha(path.read_bytes()) == self.files[path])
    def rollback(self, old_composition, restarted):
        # Never stop a service if another writer changed our drop-in.
        if DROPIN in self.files:
            if not self.unchanged(DROPIN):
                raise Rejected('ROLLBACK_CONCURRENT_DROPIN')
            if not baseline_unchanged(composition(), old_composition):
                raise Rejected('ROLLBACK_BASELINE_DRIFT')
            if restarted:
                run(['systemctl', 'stop', SERVICE], timeout=30)
            DROPIN.unlink()
            del self.files[DROPIN]
            run(['systemctl', 'daemon-reload'])
            if composition() != old_composition:
                raise Rejected('ROLLBACK_BASELINE_DRIFT')
            if restarted:
                # Restore the prior service behavior; an already failing baseline
                # is retained as failure, not falsely reported as network recovery.
                run(['systemctl', 'start', SERVICE], timeout=30, codes=(0, 1))
        for path in reversed(self.files):
            if path.parent == STATE_DIR:
                continue  # non-secret recovery evidence
            if not self.unchanged(path):
                raise Rejected('ROLLBACK_CONCURRENT_FILE')
            path.unlink()
        for path in reversed(self.directories):
            if path == STATE_DIR:
                continue
            try:
                path.rmdir()
            except OSError:
                pass


def activate(args):
    if os.geteuid() != 0 or sys.platform != 'linux':
        raise Rejected('ROOT_LINUX_REQUIRED')
    for path in (ROOT, CONFIG_DIR, STATE_DIR, DROPIN):
        if path.exists() or path.is_symlink():
            raise Rejected('EXISTING_OWNED_PATH_REVIEW_REQUIRED')
        safe_parent(path.parent)
    if args.runtime_source.is_symlink() or not args.runtime_source.is_file():
        raise Rejected('CANDIDATE_SOURCE_INVALID')
    raw = args.runtime_source.read_bytes()
    if not re.fullmatch('[0-9a-f]{64}', args.runtime_sha256) or sha(raw) != args.runtime_sha256:
        raise Rejected('CANDIDATE_SOURCE_MISMATCH')
    module = load_runtime(raw)
    registration = module.validate_registration(dict(schema='rpn.linux-node.v1', username=args.username,
        profile=args.profile, bootstrap_sha256=args.bootstrap_sha256,
        binary_sha256=args.binary_sha256, config_sha256=args.config_sha256))
    desktops_absent(args.closed_desktop_pid, args.closed_app_server_pid)
    baseline_routes = management(args.management_peer)
    baseline = composition()
    before = properties()
    if before.get('LoadState') != 'loaded' or before.get('UnitFileState') not in ('enabled', 'enabled-runtime'):
        raise Rejected('BASE_SERVICE_NOT_REGISTERED')
    # Reads only the new credential and validates all host, route, binary and config
    # guards before changing or stopping the old service.
    payload = module.check(registration)
    if composition() != baseline:
        raise Rejected('BASELINE_CHANGED_BEFORE_APPLY')
    owned = OwnedFiles()
    restarted = False
    try:
        owned.mkdir(STATE_DIR, 0o700)
        owned.write(STATE_DIR / 'unit.preimage', baseline, 0o600)
        owned.write(STATE_DIR / 'properties.preimage.json', json.dumps(before, sort_keys=True).encode(), 0o600)
        owned.mkdir(ROOT, 0o755)
        owned.write(RUNTIME, raw, 0o644)
        owned.mkdir(CONFIG_DIR, 0o700)
        owned.write(MANIFEST, json.dumps(registration, sort_keys=True).encode(), 0o600)
        owned.mkdir(DROPIN.parent, 0o755)
        owned.write(DROPIN, DROPIN_BYTES, 0o644)
        run(['systemctl', 'daemon-reload'])
        run(['systemd-analyze', 'verify', SERVICE])
        # Re-check from the installed artifact before the sole activation restart.
        run(['/usr/bin/python3', '-I', '-B', str(RUNTIME), 'check'], timeout=40)
        if not baseline_unchanged(composition(), baseline):
            raise Rejected('BASELINE_CHANGED_BEFORE_RESTART')
        desktops_absent(args.closed_desktop_pid, args.closed_app_server_pid)
        restarted = True
        run(['systemctl', 'restart', SERVICE], timeout=40)
        time.sleep(3)
        after = properties()
        if after.get('ActiveState') != 'active' or after.get('SubState') != 'running' or int(after.get('MainPID', '0')) <= 0:
            raise Rejected('NEW_NODE_NOT_RUNNING')
        if management(args.management_peer) != baseline_routes:
            raise Rejected('MANAGEMENT_ROUTE_CHANGED')
        if after.get('UnitFileState') != before.get('UnitFileState'):
            raise Rejected('ENABLEMENT_STATE_CHANGED')
        network = network_probe(payload)
        if management(args.management_peer) != baseline_routes:
            raise Rejected('MANAGEMENT_ROUTE_CHANGED')
        desktops_absent(args.closed_desktop_pid, args.closed_app_server_pid)
        record = {'schema': 'rpn.linux-activation.v1', 'status': 'active_pending_external_probe',
                  'runtime_sha256': sha(raw), 'dropin_sha256': sha(DROPIN_BYTES),
                  'manifest_sha256': sha(MANIFEST.read_bytes()), 'preimage_sha256': sha(baseline),
                  'service_pid': int(after['MainPID']), 'management_route': 'preserved',
                  'credential': 'new_named_keyring_item', 'old_credential': 'not_accessed',
                  'task_resume': 'not_performed', 'network': network,
                  'external_ssh': 'not_yet_verified'}
        owned.write(STATE_DIR / 'activation.json', json.dumps(record, sort_keys=True).encode(), 0o600)
        return record
    except BaseException:
        try:
            owned.rollback(baseline, restarted)
        except BaseException:
            raise Rejected('ACTIVATION_FAILED_ROLLBACK_REQUIRES_INSPECTION') from None
        raise Rejected('ACTIVATION_FAILED_ORIGINAL_SERVICE_RESTORED') from None


def main(argv=None):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply', action='store_true', required=True)
    parser.add_argument('--runtime-source', type=Path, required=True)
    for name in ('runtime', 'bootstrap', 'binary', 'config'):
        parser.add_argument('--' + name + '-sha256', required=True)
    parser.add_argument('--username', required=True)
    parser.add_argument('--profile', required=True)
    parser.add_argument('--management-peer', required=True)
    parser.add_argument('--closed-desktop-pid', type=int, required=True)
    parser.add_argument('--closed-app-server-pid', type=int, required=True)
    args = parser.parse_args(argv)
    try:
        print(json.dumps(activate(args)))
        return 0
    except Exception as exc:
        code = str(exc) if isinstance(exc, Rejected) and re.fullmatch('[A-Z_]+', str(exc)) else 'ACTIVATION_FAILED'
        print('[error] ' + code, file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
